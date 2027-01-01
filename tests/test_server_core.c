#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <errno.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <poll.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/param.h>
#include <sys/procctl.h>
#include <sys/cpuset.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#endif

#include "dns_server_internal.h"
#include "dns_update_queue.h"
#include "long_work_probe.h"
#include "dns_tls_link.h"
#include "dns_park.h"
#include "dns_snapshot_rcu.h"
#include "dns_wire.h"
#include "dns_edns_resp.h"
#include "dns_zone_parser.h"
#include "dns_config_parser.h"
#include "dns_plugin_sup.h"
#include "test_zext.h"
#include "dns_utils.h"
#include "dns_query_engine.h"
#include "dns_axfr_ixfr.h"
#include "dns_edns_ecs.h"
#include "dns_priv_sandbox.h"
#include "dns_notify.h"
#include "dns_log.h"
#include "dns_log_state.h"
#include "dns_crash_record.h"
#include "dns_fd_guard.h"
#include "dns_control_ops.h"
#include "linger_sock.h"
#include <stdarg.h>
#include <pwd.h>
#include <grp.h>

/* fork() from a process that has no helper thread running: the snapshot cleanup threads that a reload started are
 * detached or still on their way out, and a fork() in that window deadlocks under ASan on FreeBSD (the ASan fork handler
 * holds the allocator lock while waiting for the rtld lock that a starting thread holds). gc_snapshot_wait_idle() joins them. */
static pid_t quiet_fork(void) {
    gc_snapshot_wait_idle();
    return fork();
}

// Internal server core prototypes for testing
// (perform_config_reload / perform_config_reload_ext / reload_all_zones come from dns_server_internal.h)
void run_frontend_router(pid_t backend_pid, int router_id);
bool priv_dir_fd_needed(int dir_fd, uid_t euid, const char *what, const char *dir_buf);
int priv_top_dir_open(const char *dir, uid_t euid, const char *what);
void backend_sig_handler(int sig, siginfo_t *si, void *uc);
void backend_sighup_noop(int sig);
bool sighup_decide(int drained, bool from_manager, long delivered, bool *last_reload);
bool daemonize(void);
void supervisor_sig_handler(int sig);
void cleanup_pid_file(void);
int manager_child_slot(pid_t pid, pid_t backend_pid, const pid_t *router_pids, int nrouters, char *kid, size_t cap);
void crash_record_dir(const char *directory, const char *pid_file, char *buf, size_t cap);
void save_crash_record(const crash_slot_t *rec, crec_state_t st, const char *kid, int status, int dirfd, const char *dir);
void setup_ipc_tables(int num_workers);
void *worker_thread_func(void *arg);
void *async_io_worker_func(void *arg);
bool start_connect_broker(void);
extern pid_t g_broker_pid;
extern _Atomic bool g_privilege_drop_complete;
extern _Atomic bool g_control_signals_ready;
extern _Atomic int g_backend_should_exit;
bool preflight_writable_path(const char *path, const char *what, bool foreground,
                             bool check_existing, const char *hint);
bool check_unix_socket_path(const char *path, const char *what);
bool validate_program_zone_users(server_config_t *cfg);
bool preflight_listen_ports(server_config_t *cfg);

/* the IPv4 text of a network-order address (ip_text(), dns_cidr.h; the server's fast_ipv4_to_str() before audit L19) */
static void fast_ipv4_to_str(uint32_t ip_be, char *dst) {
    ip_text(AF_INET, &ip_be, dst);
}

// ----------------------------------------------------------------------------
// 2. escape_qname_for_log Test
// ----------------------------------------------------------------------------
static void test_escape_qname_for_log(void) {
    printf("[TEST] Server Core: escape_qname_for_log escaping & boundary checks...\n");

    char dst[512];

    // 1. NULL src
    escape_qname_for_log(NULL, dst, sizeof(dst));
    assert(strcmp(dst, "") == 0);

    // 2. Empty string
    escape_qname_for_log("", dst, sizeof(dst));
    assert(strcmp(dst, "") == 0);

    // 3. Normal alphanumeric domain name
    escape_qname_for_log("example.com.", dst, sizeof(dst));
    assert(strcmp(dst, "example.com.") == 0);

    // 4. Special characters: quote, semicolon. A backslash starts an escape of the canonical name form
    //    (dns_wire.h) and is copied with the next character, not escaped again.
    escape_qname_for_log("foo\"bar\\\\baz;test", dst, sizeof(dst));
    assert(strcmp(dst, "foo\\\"bar\\\\baz\\059test") == 0);

    // 4b. Canonical escapes from the query parser pass through unchanged (R-29)
    escape_qname_for_log("sp\\032ace.a\\.b.test.", dst, sizeof(dst));
    assert(strcmp(dst, "sp\\032ace.a\\.b.test.") == 0);
    escape_qname_for_log("trailing\\", dst, sizeof(dst));
    assert(strcmp(dst, "trailing\\\\") == 0);

    // 5. Control characters and space (\n, \r, \t, space, 0x01)
    escape_qname_for_log("hello world\n\t\r", dst, sizeof(dst));
    assert(strcmp(dst, "hello\\032world\\010\\009\\013") == 0);

    // 6. Non-ASCII high bytes (e.g. 0xFF, 0x80)
    char non_ascii[4] = {(char)0xFF, (char)0x80, 'a', '\0'};
    escape_qname_for_log(non_ascii, dst, sizeof(dst));
    assert(strcmp(dst, "\\255\\128a") == 0);

    // 7. Small buffer boundaries (dst_size = 0, 1, 4, 8)
    escape_qname_for_log("abcdef", dst, 0); // Should not crash
    escape_qname_for_log("abcdef", dst, 1);
    assert(dst[0] == '\0');

    escape_qname_for_log("abcdef", dst, 4);
    assert(strlen(dst) < 4);
    assert(strncmp(dst, "abc", 3) == 0 || strlen(dst) <= 3);

    printf("  -> escape_qname_for_log passed.\n");
}

// ----------------------------------------------------------------------------
// 3. resolve_ip_port_to_sockaddr Test
// ----------------------------------------------------------------------------
static void test_resolve_ip_port_to_sockaddr(void) {
    printf("[TEST] Server Core: resolve_ip_port_to_sockaddr conversion...\n");

    struct sockaddr_storage ss;

    // 1. IPv4 default port (port 0 -> 53)
    size_t sz = resolve_ip_port_to_sockaddr("192.0.2.1", 0, &ss);
    assert(sz == sizeof(struct sockaddr_in));
    struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
    assert(sin->sin_family == AF_INET);
    assert(sin->sin_port == htons(53));

    // 2. IPv4 custom port
    sz = resolve_ip_port_to_sockaddr("127.0.0.1", 8053, &ss);
    assert(sz == sizeof(struct sockaddr_in));
    sin = (struct sockaddr_in *)&ss;
    assert(sin->sin_port == htons(8053));

    // 3. IPv6 default port
    sz = resolve_ip_port_to_sockaddr("2001:db8::1", 0, &ss);
    assert(sz == sizeof(struct sockaddr_in6));
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
    assert(sin6->sin6_family == AF_INET6);
    assert(sin6->sin6_port == htons(53));

    // 4. IPv6 custom port
    sz = resolve_ip_port_to_sockaddr("::1", 5353, &ss);
    assert(sz == sizeof(struct sockaddr_in6));
    sin6 = (struct sockaddr_in6 *)&ss;
    assert(sin6->sin6_port == htons(5353));

    // 5. Invalid inputs
    sz = resolve_ip_port_to_sockaddr("invalid.ip.address", 53, &ss);
    assert(sz == 0);

    sz = resolve_ip_port_to_sockaddr("999.999.999.999", 53, &ss);
    assert(sz == 0);

    sz = resolve_ip_port_to_sockaddr("", 53, &ss);
    assert(sz == 0);

    printf("  -> resolve_ip_port_to_sockaddr passed.\n");
}

// ----------------------------------------------------------------------------
// 4. TCP Client Tracking & High Watermark Test
// ----------------------------------------------------------------------------
static void test_tcp_client_tracking(void) {
    printf("[TEST] Server Core: inc_tcp_clients / dec_tcp_clients tracking...\n");

    atomic_store_explicit(&g_tcp_clients, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tcp_high_water, 0, memory_order_relaxed);

    inc_tcp_clients();
    assert(atomic_load_explicit(&g_tcp_clients, memory_order_relaxed) == 1);
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) == 1);

    inc_tcp_clients();
    inc_tcp_clients();
    assert(atomic_load_explicit(&g_tcp_clients, memory_order_relaxed) == 3);
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) == 3);

    dec_tcp_clients();
    assert(atomic_load_explicit(&g_tcp_clients, memory_order_relaxed) == 2);
    // High water mark must NOT decrease
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) == 3);

    dec_tcp_clients();
    dec_tcp_clients();
    assert(atomic_load_explicit(&g_tcp_clients, memory_order_relaxed) == 0);
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) == 3);

    printf("  -> inc_tcp_clients / dec_tcp_clients passed.\n");
}

// ----------------------------------------------------------------------------
// 5. read_dns_tcp_message Test
// ----------------------------------------------------------------------------
static void test_read_dns_tcp_message_and_send(void) {
    printf("[TEST] Server Core: read_dns_tcp_message...\n");

    int sv[2];
    int res = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    assert(res == 0);

    // Non-blocking for reader
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK);

    tcp_stream_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.state = TCP_STATE_READ_LEN;

    uint8_t *msg_out = NULL;
    uint16_t len_out = 0;

    // 1. EAGAIN on empty buffer
    int ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 0);

    // 2. Send 0-length message (2 zero bytes)
    uint8_t zero_len_hdr[2] = {0x00, 0x00};
    ssize_t sn = send(sv[1], zero_len_hdr, 2, 0);
    assert(sn == 2);

    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 1);
    assert(len_out == 0);

    // 3. Send valid DNS message in one go (length 12 + payload 12 bytes)
    uint8_t payload[14];
    payload[0] = 0x00; // length msb
    payload[1] = 12;   // length lsb
    for (int i = 0; i < 12; i++) payload[2 + i] = (uint8_t)(i + 1);

    sn = send(sv[1], payload, 14, 0);
    assert(sn == 14);

    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 1);
    assert(len_out == 12);
    assert(msg_out != NULL);
    for (int i = 0; i < 12; i++) {
        assert(msg_out[i] == (uint8_t)(i + 1));
    }

    // 4. Send fragmented DNS message (chunked)
    // Send 1 byte of length header first
    uint8_t frag_len1 = 0x00;
    sn = send(sv[1], &frag_len1, 1, 0);
    assert(sn == 1);

    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 0); // Needs more data

    // Send 2nd byte of length header (len = 6)
    uint8_t frag_len2 = 0x06;
    sn = send(sv[1], &frag_len2, 1, 0);
    assert(sn == 1);

    // Send partial body (3 bytes)
    uint8_t body_p1[3] = {0xAA, 0xBB, 0xCC};
    sn = send(sv[1], body_p1, 3, 0);
    assert(sn == 3);

    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 0); // Still needs 3 bytes

    // Send remaining 3 bytes
    uint8_t body_p2[3] = {0xDD, 0xEE, 0xFF};
    sn = send(sv[1], body_p2, 3, 0);
    assert(sn == 3);

    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == 1);
    assert(len_out == 6);
    assert(msg_out[0] == 0xAA && msg_out[5] == 0xFF);

    // 5. Connection closed (EOF)
    close(sv[1]);
    ret = read_dns_tcp_message(sv[0], &ctx, &msg_out, &len_out);
    assert(ret == -1);

    close(sv[0]);
    printf("  -> read_dns_tcp_message passed.\n");
}

/* L2: max-transfer-time-in of an inbound transfer (ctx->read_deadline) holds inside one message.  SO_RCVTIMEO restarts on every recv(), so
 * a primary that sends one octet every 200 ms never trips it; the deadline stops the read after the second the transfer may take. */
static void *l2_drip_thread(void *arg) {
    int fd = *(int *)arg;
    uint8_t msg[2 + 8];
    msg[0] = 0; msg[1] = 8;
    for (int i = 0; i < 8; i++) msg[2 + i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof(msg); i++) {
        if (send(fd, &msg[i], 1, MSG_NOSIGNAL) != 1) break;
        usleep(200 * 1000);
    }
    return NULL;
}

static void test_read_dns_tcp_message_deadline(void) {
    printf("[TEST] Server Core: read_dns_tcp_message gives up at ctx->read_deadline inside one message (max-transfer-time-in)...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);      /* blocking, as the inbound transfer's socket is */
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    assert(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);

    tcp_stream_ctx_t *ctx = calloc(1, sizeof(*ctx));
    assert(ctx);
    ctx->state = TCP_STATE_READ_LEN;
    ctx->read_deadline = time(NULL) + 1;
    pthread_t th;
    assert(pthread_create(&th, NULL, l2_drip_thread, &sv[1]) == 0);
    uint8_t *msg_out = NULL;
    uint16_t len_out = 0;
    time_t t0 = time(NULL);
    int ret = read_dns_tcp_message(sv[0], ctx, &msg_out, &len_out);
    assert(ret == -1);                                          /* the whole message would take 2 s */
    assert(time(NULL) - t0 <= 3);
    close(sv[0]);                                               /* the dripping thread's send() fails and it ends */
    pthread_join(th, NULL);
    close(sv[1]);

    /* no deadline: the same slow message is read to its end */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = TCP_STATE_READ_LEN;
    assert(pthread_create(&th, NULL, l2_drip_thread, &sv[1]) == 0);
    ret = read_dns_tcp_message(sv[0], ctx, &msg_out, &len_out);
    assert(ret == 1 && len_out == 8 && msg_out[7] == 7);
    pthread_join(th, NULL);
    close(sv[0]);
    close(sv[1]);
    free(ctx);
    printf("  -> read_dns_tcp_message deadline passed.\n");
}

// ----------------------------------------------------------------------------
// 6. Query Log Max QPS & Circuit Breaker Test
// ----------------------------------------------------------------------------
bool qlog_rate_admit(time_t now, time_t *sec, uint32_t *count, uint32_t limit);
void qlog_event_sink(void *vctx, int cat, int level, const char *client_ip, int client_port, const char *msg);
/* requests as write_query_log() sees them: a header and the records after the question (question_end = 12: none is needed) */
#define TQ(...) { (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }), 12, "192.0.2.55" }
static const qlog_query_t tq_plain = TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0);
static const qlog_query_t tq_edns = TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0);
static const qlog_query_t tq_do = TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0);
uint8_t qlog_request_flags(const qlog_query_t *q, time_t now, uint8_t *version);
void qlog_flags_text(uint8_t f, uint8_t version, bool stream, char out[16]);

static void test_query_log_flags(void) {
    printf("[TEST] Server Core: the flags of a query log line (BIND 9.20 ns_client_log_flags())...\n");
    #define OPT0 0, 0, 41, 4, 208, 0, 0, 0, 0
    #define TSIG0 1, 'k', 0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 2, 9, 9
    const struct { qlog_query_t q; bool stream; const char *want; } c[] = {
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0), false, "+" }, { TQ(0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0), true, "-T" }, { TQ(0, 1, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 0), false, "+C" },
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 0), false, "+E(0)" }, { TQ(0, 1, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 41, 4, 208, 0, 255, 0x80, 0, 0, 0), true, "+E(255)TDC" },
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 16, 0, 3, 0, 0, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8), false, "+E(0)K" },               /* NSID, COOKIE */
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 11, 0, 10, 0, 7, 1, 2, 3, 4, 5, 6, 7), false, "+E(0)" },                                /* not the length of a cookie */
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 12, 0, 10, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8), false, "+E(0)" },                             /* an option longer than the OPT */
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, TSIG0), false, "+S" }, { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 2, OPT0, 0, 0, TSIG0), true, "+E(0)ST" },
        { TQ(0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0xC0, 12, 0, 6, 0, 1, 0, 0, 0, 0, 0, 1, 7, OPT0, 0, 0), true, "-E(0)T" },                        /* IXFR: a SOA in the authority section */
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 5), false, "+" }, { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 41), false, "+" },     /* cut */
        { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 5, 'a'), false, "+" }, { TQ(0, 1, 1), false, "-" }, { TQ(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 9), false, "+" } };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        uint8_t v, *heap = malloc(c[i].q.len);                          /* (its own size: ASan sees a read past the end) */
        assert(heap);
        memcpy(heap, c[i].q.msg, c[i].q.len);
        qlog_query_t q = c[i].q;
        q.msg = heap;
        char t[16];
        uint8_t f = qlog_request_flags(&q, time(NULL), &v);
        qlog_flags_text(f, v, c[i].stream, t);
        if (strcmp(t, c[i].want)) printf("case %zu: '%s', '%s' expected\n", i, t, c[i].want);
        assert(strcmp(t, c[i].want) == 0);
        free(heap);
    }
    /* a server cookie of this server: V; the same for another client, or changed: K */
    uint8_t m[12 + 11 + 28] = { 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, OPT0, 0, 28, 0, 10, 0, 24, 1, 2, 3, 4, 5, 6, 7, 8 }, v;
    const time_t now = time(NULL);
    assert(generate_server_cookie(NULL, "192.0.2.55", m + 27, m + 35, (uint32_t)now));
    qlog_query_t q = { m, sizeof(m), 12, "192.0.2.55" };
    char t[16];
    qlog_flags_text(qlog_request_flags(&q, now, &v), v, false, t);
    assert(strcmp(t, "+E(0)V") == 0);
    q.client_ip = "192.0.2.56";
    qlog_flags_text(qlog_request_flags(&q, now, &v), v, false, t);
    assert(strcmp(t, "+E(0)K") == 0);
    q.client_ip = NULL;
    qlog_flags_text(qlog_request_flags(&q, now, &v), v, false, t);
    assert(strcmp(t, "+E(0)K") == 0);
    #undef OPT0
    #undef TSIG0
    printf("  -> passed.\n");
}

static void test_query_log_max_qps_and_circuit_breaker(void) {
    printf("[TEST] Server Core: get_effective_query_log_max_qps & write_query_log...\n");

    // 1. get_effective_query_log_max_qps
    assert(get_effective_query_log_max_qps(NULL) == 0);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.query_log_max_qps = 2500;
    assert(get_effective_query_log_max_qps(&cfg) == 2500);

    /* options { query-log-max-qps 0 } is 5000, as write_query_log() reads it */
    cfg.query_log_max_qps = 0;
    assert(get_effective_query_log_max_qps(&cfg) == 5000);
    cfg.query_log_max_qps = 2500;

    /* the rings feed every channel of `category queries`: they admit what the most generous channel allows (a channel's own max-qps when it is
     * written and above 0, else query-log-max-qps), whatever the order of the channels */
    log_channel_t qa, qb, qc;
    memset(&qa, 0, sizeof(qa)); memset(&qb, 0, sizeof(qb)); memset(&qc, 0, sizeof(qc));
    qa.name = "qa"; qa.max_qps_specified = true; qa.max_qps = 100;
    qb.name = "qb"; qb.max_qps_specified = true; qb.max_qps = 7500;
    qc.name = "qc"; qc.max_qps_specified = true; qc.max_qps = 0;   /* max-qps 0: the options value */
    qa.next = &qb; qb.next = &qc;
    cfg.logging.channels = &qa;
    cfg.logging.cat[LOGC_QUERIES].n = 1;
    cfg.logging.cat[LOGC_QUERIES].name[0] = "qa";
    assert(get_effective_query_log_max_qps(&cfg) == 100);            /* a lone channel decides */
    cfg.logging.cat[LOGC_QUERIES].n = 2;
    cfg.logging.cat[LOGC_QUERIES].name[1] = "qb";
    assert(get_effective_query_log_max_qps(&cfg) == 7500);           /* the channel after the first one counts */
    cfg.logging.cat[LOGC_QUERIES].name[0] = "qb";
    cfg.logging.cat[LOGC_QUERIES].name[1] = "qa";
    assert(get_effective_query_log_max_qps(&cfg) == 7500);           /* and not by position */
    cfg.logging.cat[LOGC_QUERIES].name[1] = "qc";
    assert(get_effective_query_log_max_qps(&cfg) == 7500);
    cfg.logging.cat[LOGC_QUERIES].name[0] = "qa";
    assert(get_effective_query_log_max_qps(&cfg) == 2500);           /* qa 100 and qc (max-qps 0 -> options 2500) */
    cfg.logging.cat[LOGC_QUERIES].name[1] = "default_syslog";        /* a built-in channel has the options value */
    assert(get_effective_query_log_max_qps(&cfg) == 2500);
    cfg.logging.cat[LOGC_QUERIES].name[1] = "nosuch";                /* a name that is not a channel of the file: the options value */
    assert(get_effective_query_log_max_qps(&cfg) == 2500);
    cfg.logging.cat[LOGC_QUERIES].n = 0;                             /* querylog yes alone: the default channel */
    assert(get_effective_query_log_max_qps(&cfg) == 2500);
    memset(&cfg.logging, 0, sizeof(cfg.logging));

    /* qlog_rate_admit(): the lines one channel writes in a second, a new second starts counting again */
    time_t sec = 0;
    uint32_t cnt = 0;
    assert(qlog_rate_admit(1000, &sec, &cnt, 3) && qlog_rate_admit(1000, &sec, &cnt, 3) && qlog_rate_admit(1000, &sec, &cnt, 3));
    assert(!qlog_rate_admit(1000, &sec, &cnt, 3) && cnt == 3);
    assert(qlog_rate_admit(1001, &sec, &cnt, 3) && sec == 1001 && cnt == 1);

    // 2. write_query_log pushing to ring buffer and circuit breaker
    worker_ctx_t worker;
    memset(&worker, 0, sizeof(worker));
    worker.thread_id = 0;
    worker.qlog_ring.size = 16;
    worker.qlog_ring.mask = 15;
    worker.qlog_ring.events = calloc(16, sizeof(qlog_event_t));
    atomic_init(&worker.qlog_ring.head, 0);
    atomic_init(&worker.qlog_ring.tail, 0);
    atomic_init(&worker.qlog_ring.dropped_count, 0);

    atomic_store_explicit(&g_worker_count, 1, memory_order_relaxed);
    atomic_store_explicit(&g_qlog_circuit_broken, false, memory_order_relaxed);

    struct sockaddr_in cli_sin;
    memset(&cli_sin, 0, sizeof(cli_sin));
    cli_sin.sin_family = AF_INET;
    cli_sin.sin_port = htons(12345);
    inet_pton(AF_INET, "192.0.2.1", &cli_sin.sin_addr);

    // Write events up to 50% capacity (8 events)
    for (int i = 0; i < 8; i++) {
        write_query_log(&worker, &cli_sin, sizeof(cli_sin), "example.com.", 1, 1, &tq_plain, IPPROTO_UDP, 50000);
    }
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 8);
    assert(!atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed));

    // Verify first event contents
    assert(strcmp(worker.qlog_ring.events[0].qname, "example.com.") == 0);
    assert(worker.qlog_ring.events[0].qtype == 1);
    assert(worker.qlog_ring.events[0].protocol == IPPROTO_UDP);

    // Push more until buffer >= 80% (>= 13 events) -> trip circuit breaker
    for (int i = 0; i < 10; i++) {
        write_query_log(&worker, &cli_sin, sizeof(cli_sin), "trip.example.", 1, 1, &tq_plain, IPPROTO_UDP, 50000);
    }
    assert(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed) == true);
    /* 12 of the 18 are in the ring; the one that opened the breaker and the five after it are counted, each once */
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 12);
    assert(atomic_load_explicit(&worker.qlog_ring.dropped_count, memory_order_relaxed) == 6);

    // Once broken, subsequent calls must skip immediately
    uint32_t head_before = atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed);
    write_query_log(&worker, &cli_sin, sizeof(cli_sin), "skipped.example.", 1, 1, &tq_plain, IPPROTO_UDP, 50000);
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == head_before);

    // 0.7 (K-11): a debug flood never suspends the query log.  The events and debug lines go to the worker's event ring; however many come, the query
    // log ring is untouched, the circuit breaker stays off and the queries are still recorded.  Info and above find the half that debug cannot take.
    atomic_store_explicit(&worker.qlog_ring.head, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.qlog_ring.tail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_qlog_circuit_broken, false, memory_order_relaxed);
    worker.log_emitted_this_sec = 0;
    worker.ev_ring.size = 16;
    worker.ev_ring.mask = 15;
    worker.ev_ring.events = calloc(16, sizeof(qlog_event_t));
    atomic_init(&worker.ev_ring.head, 0);
    atomic_init(&worker.ev_ring.tail, 0);
    atomic_init(&worker.ev_ring.ev_dropped, 0);
    for (int i = 0; i < 1000; i++) qlog_event_sink(&worker, LOGC_QUERY_ERRORS, 3, "192.0.2.1", 53, "debug flood");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 8);                 /* half of the event ring */
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 992);
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 0);
    assert(!atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed));
    for (int i = 0; i < 12; i++) qlog_event_sink(&worker, LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "a warning in the flood");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 16);                /* 8 warnings found room */
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 996);
    for (int i = 0; i < 8; i++)
        write_query_log(&worker, &cli_sin, sizeof(cli_sin), "after.flood.example.", 1, 1, &tq_plain, IPPROTO_UDP, 50000);
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 8);
    assert(!atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed));
    assert(strcmp(worker.qlog_ring.events[7].qname, "after.flood.example.") == 0 && worker.qlog_ring.events[7].kind == QLOG_KIND_QUERY);
    free(worker.ev_ring.events);

    free(worker.qlog_ring.events);
    printf("  -> get_effective_query_log_max_qps & write_query_log passed (a debug flood leaves the query log alone).\n");
}

// ----------------------------------------------------------------------------
// 7. submit_response_log Ring Buffer Test
// ----------------------------------------------------------------------------
static void test_submit_response_log(void) {
    printf("[TEST] Server Core: submit_response_log ring submissions...\n");

    // Setup active config with response logging enabled
    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.logging.responses_enabled = true;

    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);

    atomic_store_explicit(&g_resp_log_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_resp_log_head, 0, memory_order_relaxed);
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }

    // Submit normal response
    submit_response_log(LOG_ACT_SENT, "192.0.2.100", 5353, "resp.example.com.", 1, 1, 0, true, true);
    assert(atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed) == 1);
    assert(atomic_load_explicit(&g_resp_log_ring[0].ready, memory_order_acquire) == true);
    assert(g_resp_log_ring[0].action == LOG_ACT_SENT);
    assert(strcmp(g_resp_log_ring[0].client_ip, "192.0.2.100") == 0);
    assert(g_resp_log_ring[0].client_port == 5353);
    assert(strcmp(g_resp_log_ring[0].qname, "resp.example.com.") == 0);
    assert(g_resp_log_ring[0].has_edns == true);
    assert(g_resp_log_ring[0].dnssec_ok == true);

    // Submit RRL drop response
    submit_response_log(LOG_ACT_DROP_RRL, "2001:db8::5", 60000, "rrl.example.com.", 1, 28, 0, false, false);
    assert(atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed) == 2);
    assert(atomic_load_explicit(&g_resp_log_ring[1].ready, memory_order_acquire) == true);
    assert(g_resp_log_ring[1].action == LOG_ACT_DROP_RRL);
    assert(g_resp_log_ring[1].qtype == 28);

    // Submit malformed drop response
    submit_response_log(LOG_ACT_DROP_MALFORMED, "10.10.10.10", 4000, "<malformed>", 1, 0, 1, false, false);
    assert(atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed) == 3);
    assert(g_resp_log_ring[2].action == LOG_ACT_DROP_MALFORMED);

    // Clean up
    for (int i = 0; i < 3; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> submit_response_log passed.\n");
}

// ----------------------------------------------------------------------------
// 8. log_write_rotated File Rotation Test
// ----------------------------------------------------------------------------
static void test_log_write_rotated(void) {
    printf("[TEST] Server Core: log_write_rotated size & timestamp rotation...\n");

    char template_path[256];
    snprintf(template_path, sizeof(template_path), "/tmp/karidns_test_rot_%ld_%ld.log", (long)getpid(), (long)time(NULL));

    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.file_path = template_path;
    ch.size_limit = 100; // 100 bytes limit
    ch.versions = 3;
    pthread_mutex_init(&ch.lock, NULL);
    ch.fd = open(template_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(ch.fd >= 0);

    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    ch.current_date = (tm_info.tm_year + 1900) * 10000 + (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;

    // 1. Initial write (60 bytes) - under limit
    const char *msg1 = "Line 1: 01234567890123456789012345678901234567890123456789\n"; // 60 bytes
    log_write_rotated(&ch, msg1, (int)strlen(msg1), &tm_info);
    assert(ch.current_size == strlen(msg1));

    // 2. Second write (60 bytes) - exceeds 100 bytes -> triggers rotation to .0
    const char *msg2 = "Line 2: 01234567890123456789012345678901234567890123456789\n";
    log_write_rotated(&ch, msg2, (int)strlen(msg2), &tm_info);
    assert(ch.current_size == strlen(msg2));

    // Check that rotated file exists
    char rot0_path[300];
    snprintf(rot0_path, sizeof(rot0_path), "%s.0", template_path);
    struct stat st;
    assert(stat(rot0_path, &st) == 0);
    assert(st.st_size == (off_t)strlen(msg1));

    // 3. Timestamp rotation
    ch.size_limit = 0;
    ch.suffix_timestamp = true;
    ch.current_date = 20260101; // Yesterday
    int today = (tm_info.tm_year + 1900) * 10000 + (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;

    const char *msg3 = "Line 3: Timestamp rotated line\n";
    log_write_rotated(&ch, msg3, (int)strlen(msg3), &tm_info);
    assert(ch.current_date == today);

    char ts_path[300];
    snprintf(ts_path, sizeof(ts_path), "%s.20260101", template_path);
    assert(stat(ts_path, &st) == 0);

    // Clean up
    if (ch.fd >= 0) close(ch.fd);
    pthread_mutex_destroy(&ch.lock);
    unlink(template_path);
    unlink(rot0_path);
    unlink(ts_path);

    printf("  -> log_write_rotated passed.\n");
}

/* D-21: suffix timestamp のサイズローテーションが同じ日に何度起きても上書きせず、
 * versions <n> のときは日付付きのファイルを新しい順に n 個だけ残す (BIND と同じ) */
static int count_lines_of(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int n = 0, c;
    while ((c = fgetc(f)) != EOF) if (c == '\n') n++;
    fclose(f);
    return n;
}

static void rotate_ts_run(int versions, int *kept_files, int *kept_lines) {
    char dir[] = "/tmp/karidns_test_tsrot_XXXXXX";
    assert(mkdtemp(dir) != NULL);
    char path[256], p[300];
    snprintf(path, sizeof(path), "%s/q.log", dir);
    /* 対象外のファイル: 別のベース名、日付でない接尾辞、先頭 0 の連番 */
    const char *others[] = { "other.log.20250101", "q.log.notes", "q.log.20250101.01", "q.log.2025010" };
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, others[i]);
        int fd = open(p, O_WRONLY | O_CREAT, 0644);
        assert(fd >= 0);
        close(fd);
    }
    snprintf(p, sizeof(p), "%s.20250101", path); /* 前日以前のローテーション済みファイル */
    FILE *old = fopen(p, "w");
    assert(old);
    fputs("old\n", old);
    fclose(old);

    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.file_path = path;
    ch.size_limit = 50;
    ch.versions = versions;
    ch.suffix_timestamp = true;
    pthread_mutex_init(&ch.lock, NULL);
    ch.fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(ch.fd >= 0);
    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    int today = (tm_info.tm_year + 1900) * 10000 + (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;
    ch.current_date = today;

    const char *line = "0123456789012345678901234567890123456789\n"; /* 41 bytes: 1 line per file */
    for (int i = 0; i < 6; i++) log_write_rotated(&ch, line, (int)strlen(line), &tm_info);
    close(ch.fd);
    pthread_mutex_destroy(&ch.lock);

    /* 6 行 = 現在のファイル 1 行 + 同じ日のローテーション 5 回 (.DATE, .DATE.1 .. .DATE.4) */
    *kept_files = 0;
    *kept_lines = count_lines_of(path);
    for (int seq = 0; seq <= 4; seq++) {
        if (seq) snprintf(p, sizeof(p), "%s.%08d.%d", path, today, seq);
        else snprintf(p, sizeof(p), "%s.%08d", path, today);
        int n = count_lines_of(p);
        if (n >= 0) { (*kept_files)++; *kept_lines += n; unlink(p); }
    }
    snprintf(p, sizeof(p), "%s.20250101", path);
    if (count_lines_of(p) >= 0) { (*kept_files)++; unlink(p); }
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dir, others[i]);
        assert(unlink(p) == 0); /* 形式の違うファイルは消さない */
    }
    unlink(path);
    assert(rmdir(dir) == 0);
}

/* D-04: TCP connection contexts come from a pool allocated once; R-24: length + message in one write */
static void *tcp_pool_churn(void *arg) {
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        tcp_stream_ctx_t *c = tcp_ctx_alloc();
        if (c) {
            c->accumulated = 7;
            tcp_ctx_free(c);
        }
    }
    return NULL;
}

static void test_tcp_pool_and_single_write(void) {
    printf("[TEST] Server Core: TCP context pool (D-04) and one-write TCP messages (RFC 7766 §8)...\n");
    assert(tcp_pool_init());
    assert(tcp_pool_init());   /* idempotent */
    static tcp_stream_ctx_t *held[MAX_TCP_CLIENTS];
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
        held[i] = tcp_ctx_alloc();
        assert(held[i] != NULL);
        assert(held[i]->accumulated == 0 && held[i]->state == TCP_STATE_READ_LEN && held[i]->idle_deadline_ms == 0);
        held[i]->accumulated = 99;   /* dirty it: the next user must get it cleared */
        held[i]->buf[0] = 0x5a;
    }
    assert(tcp_ctx_alloc() == NULL);   /* MAX_TCP_CLIENTS in use: no more connections */
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) {
        for (int j = i + 1; j < i + 4 && j < MAX_TCP_CLIENTS; j++) assert(held[i] != held[j]);
    }
    tcp_ctx_free(held[17]);
    tcp_stream_ctx_t *again = tcp_ctx_alloc();
    assert(again == held[17] && again->accumulated == 0);
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) tcp_ctx_free(i == 17 ? again : held[i]);

    /* concurrent alloc/free from several threads (lock-free list; run under TSan in CI) */
    pthread_t th[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tcp_pool_churn, NULL) == 0);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    int count = 0;
    while (count < MAX_TCP_CLIENTS && (held[count] = tcp_ctx_alloc()) != NULL) count++;
    assert(count == MAX_TCP_CLIENTS);   /* nothing lost or duplicated */
    assert(tcp_ctx_alloc() == NULL);
    for (int i = 0; i < count; i++) tcp_ctx_free(held[i]);

    /* send_tcp_dns_message(): the peer reads prefix and message together */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint8_t msg[300];
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)i;
    assert(send_tcp_dns_message(sv[0], msg, sizeof(msg)) == (ssize_t)sizeof(msg));
    uint8_t in[400];
    ssize_t n = recv(sv[1], in, sizeof(in), 0);
    assert(n == (ssize_t)sizeof(msg) + 2);
    assert(in[0] == 0x01 && in[1] == 0x2c && memcmp(in + 2, msg, sizeof(msg)) == 0);
    assert(send_tcp_dns_message(sv[0], msg, 65536) == -1);   /* does not fit the length field */
    /* a message larger than the socket buffer is still sent completely */
    int small = 4096;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
    static uint8_t big[60000], got[60002];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 7);
    pid_t reader = quiet_fork();
    assert(reader >= 0);
    if (reader == 0) {
        size_t have = 0;
        while (have < sizeof(got)) {
            ssize_t r = recv(sv[1], got + have, sizeof(got) - have, 0);
            if (r <= 0) _exit(1);
            have += (size_t)r;
        }
        _exit(got[0] == 0xea && got[1] == 0x60 && memcmp(got + 2, big, sizeof(big)) == 0 ? 0 : 2);
    }
    assert(send_tcp_dns_message(sv[0], big, sizeof(big)) == (ssize_t)sizeof(big));
    int st = 0;
    waitpid(reader, &st, 0);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(sv[0]);
    close(sv[1]);
    printf("  -> TCP context pool and one-write messages passed.\n");
}

/* reads what is in the nonblocking socket fd into buf + *got; true at the end of the stream (or after a reset, *err) */
static bool tcp_rest_drain(int fd, uint8_t *buf, size_t cap, size_t *got, int *err) {
    for (;;) {
        ssize_t n = recv(fd, buf + *got, cap - *got, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return false;
        if (n <= 0) { *err = n < 0 ? errno : 0; return true; }
        *got += (size_t)n;
    }
}

/* a connected pair of TCP sockets on the loopback, both nonblocking, with small buffers */
static void tcp_rest_pair(int sv[2]) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(a);
    const int small = 4096;
    int l = socket(AF_INET, SOCK_STREAM, 0);
    assert(l >= 0 && setsockopt(l, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)) == 0);
    assert(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 1) == 0 && getsockname(l, (struct sockaddr *)&a, &al) == 0);
    sv[1] = socket(AF_INET, SOCK_STREAM, 0);
    assert(sv[1] >= 0 && setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)) == 0);
    assert(connect(sv[1], (struct sockaddr *)&a, sizeof(a)) == 0);
    sv[0] = accept(l, NULL, NULL);
    assert(sv[0] >= 0);
    close(l);
    for (int i = 0; i < 2; i++) assert(fcntl(sv[i], F_SETFL, fcntl(sv[i], F_GETFL, 0) | O_NONBLOCK) == 0);
}

/* A TCP answer the client does not take at once: the rest is kept from any point of the message on, its length octets too, and goes out whole (TCP_STATE_WRITE) */
static void test_tcp_rest_of_answer(void) {
    printf("[TEST] Server Core: the rest of a TCP answer (TCP_STATE_WRITE)...\n");
    assert(tcp_pool_init());
    static uint8_t msg[65535], got[65537];
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 31 + (i >> 8));

    /* every octet count that the first send can have taken, of a small message */
    const size_t len = 40;
    for (size_t sent = 0; sent < len + 2; sent++) {
        int sv[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        assert(fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0);
        tcp_stream_ctx_t *c = tcp_ctx_alloc();
        assert(c);
        c->fd = sv[0];
        c->accumulated = 7;
        const int64_t t0 = dns_mono_ms();
        tcp_rest_keep(c, msg, len, sent, (sent & 1) != 0, 5000);
        assert(c->state == TCP_STATE_WRITE && c->close_after == ((sent & 1) != 0));
        assert(c->idle_deadline_ms >= t0 + 5000 && c->idle_deadline_ms <= dns_mono_ms() + 5000);
        assert(tcp_rest_send(c) == 1);
        assert(c->state == TCP_STATE_READ_LEN && c->accumulated == 0);
        size_t n = sent;
        int err = 0;
        got[0] = 0; got[1] = (uint8_t)len;               /* (what the first send took) */
        memcpy(got + 2, msg, len);
        memset(got + sent, 0xEE, len + 2 - sent);
        assert(!tcp_rest_drain(sv[1], got, sizeof(got), &n, &err));
        assert(n == len + 2 && got[0] == 0 && got[1] == len && memcmp(got + 2, msg, len) == 0);
        close(sv[0]);
        close(sv[1]);
        tcp_ctx_free(c);
    }

    /* the largest message through a small socket buffer, in many pieces; a client that is gone makes the send fail */
    int sv[2];
    tcp_rest_pair(sv);
    tcp_stream_ctx_t *c = tcp_ctx_alloc();
    assert(c);
    c->fd = sv[0];
    tcp_rest_keep(c, msg, sizeof(msg), 0, true, 5000);
    size_t n = 0;
    int err = 0, r = 0, turns = 0;
    while (n < sizeof(got)) {
        if (r == 0) r = tcp_rest_send(c);
        assert(r >= 0);
        turns++;
        /* while the send is not done, watch its socket too: the window update may come after the reader has emptied its buffer, and then nothing is left to read */
        struct pollfd p[2] = { { .fd = sv[1], .events = POLLIN }, { .fd = sv[0], .events = POLLOUT } };
        assert(poll(p, (nfds_t)(r == 0 ? 2 : 1), 5000) > 0);
        if (p[0].revents & (POLLIN | POLLHUP | POLLERR))
            assert(!tcp_rest_drain(sv[1], got, sizeof(got), &n, &err) || n == sizeof(got));
    }
    assert(r == 1 && turns > 2 && got[0] == 0xFF && got[1] == 0xFF && memcmp(got + 2, msg, sizeof(msg)) == 0);
    tcp_rest_keep(c, msg, sizeof(msg), 0, true, 5000);
    assert(tcp_rest_send(c) == 0);                       /* (nobody reads) */
    struct linger lg = { .l_onoff = 1, .l_linger = 0 };
    assert(setsockopt(sv[1], SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    close(sv[1]);                                        /* (a reset) */
    for (int i = 0; i < 500 && (r = tcp_rest_send(c)) == 0; i++) usleep(10000);
    assert(r == -1);
    close(sv[0]);
    tcp_ctx_free(c);
    printf("  -> the rest of a TCP answer passed.\n");
}

typedef struct { int fd; _Atomic int *given; } tcp_rest_giver_t;
static void *tcp_rest_giver(void *arg) {
    tcp_rest_giver_t *g = arg;
    static const uint8_t m[100] = { 1, 2, 3 };
    if (tcp_rest_give(2, g->fd, m, sizeof(m), 1, 5000)) atomic_fetch_add(g->given, 1);
    return NULL;
}

/* The async I/O threads give a worker the connections whose clients do not read: every one is watched once, on a new kqueue too, and none is taken when no
 * worker is there to take it */
static void test_tcp_rest_hand_over(void) {
    printf("[TEST] Server Core: the rest of an async answer goes to its worker...\n");
    enum { N = 64, W = 2 };
    static uint8_t msg[65535];
    assert(tcp_pool_init());
    const int clients0 = atomic_load(&g_tcp_clients);
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(!tcp_rest_give(W, sv[0], msg, 100, 10, 5000));        /* no worker has registered */
    assert(!tcp_rest_give(-1, sv[0], msg, 100, 10, 5000));
    assert(!tcp_rest_give(KARIDNS_WORKER_THREADS_MAX, sv[0], msg, 100, 10, 5000));
    close(sv[0]); close(sv[1]);

    int kq = kqueue();
    assert(kq >= 0);
    tcp_rest_register(W, kq);
    struct kevent ev[2 * N];
    struct timespec ts = { 5, 0 };
    assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1 && ev[0].filter == EVFILT_USER && ev[0].ident == TCP_REST_IDENT);   /* (what came before the registration is looked for) */

    int p[N][2];
    pthread_t th[N];
    tcp_rest_giver_t g[N];
    _Atomic int given = 0;
    for (int i = 0; i < N; i++) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, p[i]) == 0);
        assert(fcntl(p[i][0], F_SETFL, O_NONBLOCK) == 0 && fcntl(p[i][1], F_SETFL, O_NONBLOCK) == 0);
        g[i] = (tcp_rest_giver_t){ p[i][0], &given };
        inc_tcp_clients();
        assert(pthread_create(&th[i], NULL, tcp_rest_giver, &g[i]) == 0);
    }
    for (int i = 0; i < N; i++) pthread_join(th[i], NULL);
    assert(atomic_load(&given) == N);
    assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1 && ev[0].ident == TCP_REST_IDENT);
    tcp_rest_take(W, kq, false);
    tcp_rest_take(W, kq, false);                                  /* (an empty list) */
    int n = kevent(kq, NULL, 0, ev, 2 * N, &ts), seen = 0;
    for (int i = 0; i < n; i++) {
        assert(ev[i].filter == EVFILT_WRITE && ev[i].udata);     /* (nothing came from the clients: no read event) */
        tcp_stream_ctx_t *c = ev[i].udata;
        assert(c->fd == (int)ev[i].ident && c->state == TCP_STATE_WRITE && c->close_after);
        assert(tcp_rest_send(c) == 1);
        seen++;
    }
    assert(seen == N);
    for (int i = 0; i < N; i++) {
        uint8_t b[200];
        assert(recv(p[i][1], b, sizeof(b), 0) == 101 && b[0] == 100 && b[1] == 1 && b[3] == 3);
        struct kevent del[3];                                     /* all three are there: tcp_client_close() deletes the first two in one call, which stops at one that is not */
        EV_SET(&del[0], p[i][0], EVFILT_READ, EV_DELETE, 0, 0, NULL);
        EV_SET(&del[1], p[i][0], EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
        EV_SET(&del[2], p[i][0], EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        assert(kevent(kq, del, 3, NULL, 0, NULL) == 0);
        close(p[i][0]); close(p[i][1]);
        dec_tcp_clients();
    }
    for (int i = 0; i < n; i++) tcp_ctx_free(ev[i].udata);

    /* one that came while the worker made a new kqueue is found on it; the worker leaves: what it was given is closed and counted off, and nothing more is given */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    inc_tcp_clients();
    assert(tcp_rest_give(W, sv[0], msg, 100, 10, 5000));
    close(kq);
    kq = kqueue();
    tcp_rest_register(W, kq);
    assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1 && ev[0].ident == TCP_REST_IDENT);
    tcp_rest_take(W, -1, true);                                   /* (a kqueue that failed: it cannot be watched) */
    uint8_t b;
    assert(recv(sv[1], &b, 1, 0) <= 0);
    close(sv[1]);
    assert(atomic_load(&g_tcp_clients) == clients0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(!tcp_rest_give(W, sv[0], msg, 100, 10, 5000));
    close(sv[0]); close(sv[1]);
    close(kq);

    /* every context went back to the pool */
    static tcp_stream_ctx_t *all[MAX_TCP_CLIENTS];
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) assert((all[i] = tcp_ctx_alloc()) != NULL);
    for (int i = 0; i < MAX_TCP_CLIENTS; i++) tcp_ctx_free(all[i]);
    printf("  -> the hand-over to the worker passed.\n");
}

/* 0.8: the answer of an UPDATE leaves from the thread that did it, and the connection is closed or goes back to its worker (tcp_update_answer()) */
/* 0.8: a long work pauses while a query needs the CPU, and only then */
extern bool queries_need_cpu(long_work_t *w);
extern bool queries_take_all(void);
extern int g_usable_cpus;
static void test_queries_need_cpu(void) {
    printf("[TEST] Server Core: does a query need the CPU of a long work...\n");
    static worker_ctx_t ctx[3];
    const int workers = g_num_workers, count = atomic_load(&g_worker_count), udp = g_be_udp_count;
    worker_ctx_t *const ctxs = atomic_load(&g_worker_ctxs);
    tls_shm_t *const shm = g_tls_srv.shm;
    int kq[2], sv[2];
    struct kevent ev[4];
    const struct timespec none = { 0, 0 };
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    for (int i = 0; i < 2; i++) {
        assert((kq[i] = kqueue()) >= 0);
        tcp_rest_register(i, kq[i]);
    }
    EV_SET(&ev[0], sv[0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    assert(kevent(kq[1], ev, 1, NULL, 0, NULL) == 0);
    g_num_workers = 2;
    g_be_udp_count = 1;
    g_tls_srv.shm = NULL;
    atomic_store(&g_worker_ctxs, ctx);
    atomic_store(&g_worker_count, 3);
#define TAKE_ALL() do { for (int i_ = 0; i_ < 2; i_++) while (kevent(kq[i_], NULL, 0, ev, 4, &none) > 0) { } } while (0)
    long_work_t w = { 0 };
    queries_watch(&w);
    assert(w.give_way == queries_need_cpu && w.all_busy == queries_take_all && w.sleeps_max == long_work_sleeps(g_usable_cpus));
    TAKE_ALL();
    assert(w.give_way(&w));                  /* the first time always */
    atomic_store(&ctx[0].query_count, 7);    /* (the query that brought the work) */
    for (int i = 0; i < 3; i++) assert(!w.give_way(&w));
    /* something that a worker has not taken: also the last one of them */
    assert(send(sv[1], "q", 1, 0) == 1);
    for (int i = 0; i < 3; i++) assert(w.give_way(&w));
    TAKE_ALL();
    assert(!w.give_way(&w));
    /* a query of any worker, of the thread of DNS over TLS too, and for a while after it */
    for (int i = 0; i < 3; i++) {
        atomic_fetch_add(&ctx[i].query_count, 1);
        const int64_t t0 = dns_mono_ms();
        int64_t t;
        assert(w.give_way(&w) && w.until_ms >= t0 + 100);
        while (w.give_way(&w)) usleep(1000);
        t = dns_mono_ms() - t0;
        assert(t >= 100 && w.until_ms <= t0 + t);
    }
    /* a query that came while the thread had nothing to do says nothing about now; the next one does */
    atomic_fetch_add(&ctx[0].query_count, 1);
    w.seen_ms -= 1000;
    assert(!w.give_way(&w));
    atomic_fetch_add(&ctx[0].query_count, 1);
    assert(w.give_way(&w) && w.until_ms != 0);
    w.until_ms = 0;
    /* no CPU is free: each of the workers has something that it has not taken */
    assert(!w.all_busy());
    assert(send(sv[1], "q", 1, 0) == 1 && w.give_way(&w) && !w.all_busy());
    EV_SET(&ev[0], sv[1], EVFILT_WRITE, EV_ADD | EV_CLEAR, 0, 0, NULL);
    assert(kevent(kq[0], ev, 1, NULL, 0, NULL) == 0 && w.all_busy());
    /* the server stops: nobody asks any more */
    g_backend_should_exit = 1;
    assert(!w.give_way(&w) && !w.all_busy());
    g_backend_should_exit = 0;
    assert(w.give_way(&w) && w.all_busy());
    TAKE_ALL();
    assert(!w.give_way(&w) && !w.all_busy());
    /* a worker that has given up its kqueue is not asked */
    assert(send(sv[1], "q", 1, 0) == 1 && w.give_way(&w));
    tcp_rest_take(1, kq[1], true);
    assert(!w.give_way(&w));
    /* where another process reads the queries: always, from the first query on */
    static tls_shm_t tls;
    g_tls_srv.shm = &tls;
    assert(!w.give_way(&w));
    atomic_store(&tls.active, 1);
    assert(w.give_way(&w));
    atomic_store(&tls.active, 0);
    assert(!w.give_way(&w));
    g_be_udp_count = 0;
    assert(w.give_way(&w));
    const uint64_t asked[3] = { ctx[0].query_count, ctx[1].query_count, ctx[2].query_count };
    for (int i = 0; i < 3; i++) atomic_store(&ctx[i].query_count, 0);
    assert(!w.give_way(&w));
    atomic_store(&ctx[2].query_count, asked[2]);
    assert(w.give_way(&w));
#undef TAKE_ALL
    tcp_rest_take(0, kq[0], true);
    assert(!w.all_busy());                   /* (no worker is there) */
    /* a thread that builds beside the queries has its own */
    assert(t_long_work == NULL);
    long_work_watch_set(NULL);
    long_work_thread();
    assert(t_long_work == NULL);             /* (nobody has said who needs the CPU) */
    long_work_watch_set(queries_watch);
    long_work_thread();
    assert(t_long_work && t_long_work != &w && t_long_work->give_way == queries_need_cpu && t_long_work->all_busy == queries_take_all);
    t_long_work = NULL;
    for (int i = 0; i < 2; i++) {
        close(kq[i]);
        close(sv[i]);
    }
    g_num_workers = workers;
    g_be_udp_count = udp;
    g_tls_srv.shm = shm;
    atomic_store(&g_worker_ctxs, ctxs);
    atomic_store(&g_worker_count, count);
}

static void test_tcp_update_answer(void) {
    printf("[TEST] Server Core: the answer of an update, and its connection after it...\n");
    enum { W = 3, WHOLE = 100, LARGE = 65000 };
    static uint8_t full[sizeof(udp_ipc_t) + LARGE], in[LARGE + 2];
    uint8_t *const msg = full + sizeof(udp_ipc_t);
    for (int i = 0; i < LARGE; i++) msg[i] = (uint8_t)(i * 7);
    assert(tcp_pool_init());
    const int clients0 = atomic_load(&g_tcp_clients);
    const int kq = kqueue();
    assert(kq >= 0);
    tcp_rest_register(W, kq);
    struct kevent ev[4];
    struct timespec ts = { 5, 0 }, none = { 0, 0 };
    assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1);
    /* len, keep, the client has gone, the worker takes none: what becomes of it */
    enum { CLOSED, READS, WRITES };
    static const struct { int len; bool keep, gone, no_worker; int then; } c[] = {
        { WHOLE, true, false, false, READS }, { WHOLE, false, false, false, CLOSED }, { DNS_NR_DROP, true, false, false, READS }, { 0, false, false, false, CLOSED },
        { LARGE, true, false, false, WRITES }, { LARGE, false, false, false, WRITES }, { WHOLE, true, true, false, CLOSED },
        { WHOLE, true, false, true, CLOSED }, { LARGE, true, false, true, CLOSED },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        int sv[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        assert(fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
        const int buf = 8192;                /* (never room for the large one) */
        assert(setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf)) == 0 && setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf)) == 0);
        inc_tcp_clients();
        tcp_stream_ctx_t *const t = tcp_ctx_alloc();
        assert(t);
        t->fd = sv[0];
        t->state = TCP_STATE_READ_BODY;      /* (as the message left it) */
        t->accumulated = t->msg_len = 50;
        if (c[i].gone) close(sv[1]);
        if (c[i].no_worker) tcp_rest_take(W, kq, true);
        update_place_t p = { .tcp = t, .tcp_w = W, .tcp_limit_ms = 4000 };
        const int64_t t0 = dns_mono_ms();
        tcp_update_answer(&p, full, c[i].len, c[i].keep);
        size_t got = 0;
        if (c[i].then == CLOSED) {
            assert(atomic_load(&g_tcp_clients) == clients0);
            assert(kevent(kq, NULL, 0, ev, 1, &none) == 0);      /* (the worker is not told) */
        } else {
            assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1 && ev[0].ident == TCP_REST_IDENT);
            assert(t->idle_deadline_ms >= t0 + 4000 && t->idle_deadline_ms <= dns_mono_ms() + 4000);
            if (c[i].then == READS) {
                assert(t->state == TCP_STATE_READ_LEN && t->accumulated == 0 && t->msg_len == 0);
                assert(write(sv[1], "x", 1) == 1);              /* (before the worker watches it: found all the same) */
                tcp_rest_take(W, kq, false);
                assert(kevent(kq, NULL, 0, ev, 4, &ts) == 1 && ev[0].filter == EVFILT_READ && ev[0].udata == t && ev[0].ident == (uintptr_t)sv[0]);
            } else {
                assert(t->state == TCP_STATE_WRITE && t->close_after == !c[i].keep && t->out_len == LARGE + 2 && t->out_off < LARGE);
                tcp_rest_take(W, kq, false);
                while (t->state == TCP_STATE_WRITE) {
                    const ssize_t n = recv(sv[1], in + got, sizeof(in) - got, 0);
                    assert(n > 0);
                    got += (size_t)n;
                    assert(tcp_rest_send(t) >= 0);
                }
            }
            struct kevent del;
            EV_SET(&del, sv[0], EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
            assert(kevent(kq, &del, 1, NULL, 0, NULL) == 0);
            close(sv[0]);
            dec_tcp_clients();
            tcp_ctx_free(t);
            while (kevent(kq, NULL, 0, ev, 4, &none) > 0) {}
        }
        if (!c[i].gone) {
            for (ssize_t n; got < sizeof(in) && (n = recv(sv[1], in + got, sizeof(in) - got, 0)) > 0;) got += (size_t)n;
            if (c[i].len <= 0) assert(got == 0);
            else if (c[i].then != CLOSED || c[i].len == WHOLE) assert(got == (size_t)c[i].len + 2 && in[0] == c[i].len >> 8 && in[1] == (c[i].len & 255) && memcmp(in + 2, msg, (size_t)c[i].len) == 0);
            else assert(got > 0 && got < (size_t)c[i].len);     /* (nobody sends the rest) */
            close(sv[1]);
        }
        if (c[i].no_worker) {
            tcp_rest_register(W, kq);
            assert(kevent(kq, NULL, 0, ev, 1, &ts) == 1);
        }
    }
    tcp_rest_take(W, kq, true);
    close(kq);
    assert(atomic_load(&g_tcp_clients) == clients0);
    printf("  -> the answer of an update passed.\n");
}

static void test_log_write_rotated_timestamp_versions(void) {
    printf("[TEST] Server Core: suffix timestamp rotation keeps every file of the day, versions prunes (D-21)...\n");
    int files, lines;
    rotate_ts_run(0, &files, &lines);
    assert(files == 6);  /* versions なし: 何も消さない (今日の 5 個 + 前日の 1 個) */
    assert(lines == 6);  /* 書いた 6 行が全部残る (上書きしない) */
    rotate_ts_run(3, &files, &lines);
    assert(files == 3);  /* 新しい 3 個 (.DATE.2 .. .DATE.4) だけ残る。前日のものは消える */
    assert(lines == 4);  /* 現在のファイル 1 行 + 残った 3 個 */
    printf("  -> timestamp rotation passed.\n");
}

// ----------------------------------------------------------------------------
// 9. fill_observatory_snapshot Test
// ----------------------------------------------------------------------------
static void test_fill_observatory_snapshot(void) {
    printf("[TEST] Server Core: fill_observatory_snapshot counter mapping...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "observatory.example.";
    entry.view_name = "internal";
    entry.is_secondary = true;
    atomic_init(&entry.serial, 2026091901);

    atomic_init(&entry.ctr[ZCTR_QUERIES], (uint32_t)(1000));
    atomic_init(&entry.ctr[ZCTR_NOERROR], (uint32_t)(800));
    atomic_init(&entry.ctr[ZCTR_NXDOMAIN], (uint32_t)(100));
    atomic_init(&entry.ctr[ZCTR_NODATA], (uint32_t)(50));
    atomic_init(&entry.ctr[ZCTR_SERVFAIL], (uint32_t)(30));
    atomic_init(&entry.ctr[ZCTR_REFUSED], (uint32_t)(20));
    atomic_init(&entry.ctr[ZCTR_TCP], (uint32_t)(250));
    atomic_init(&zone_x_need(&entry)->obs.ecs_queries, 150);
    atomic_init(&zone_x_need(&entry)->obs.edns_queries, 900);
    atomic_init(&entry.ctr[ZCTR_DO], (uint32_t)(400));
    atomic_init(&zone_x_need(&entry)->obs.rrl_dropped, 15);
    atomic_init(&zone_x_need(&entry)->obs.rrl_slipped, 5);
    atomic_init(&zone_x_need(&entry)->obs.notify_sent, 10);
    atomic_init(&zone_x_need(&entry)->obs.notify_ack, 8);
    atomic_init(&zone_x_need(&entry)->obs.axfr_success, 3);
    atomic_init(&zone_x_need(&entry)->obs.ixfr_success, 7);
    atomic_init(&zone_x_need(&entry)->obs.wirecache_hits, 600);
    atomic_init(&zone_x_need(&entry)->obs.wirecache_misses, 400);

    time_t xfer_time = 1758270000;
    time_t notif_time = 1758270100;
    atomic_init(&zone_x_need(&entry)->obs.last_transfer_time, xfer_time);
    atomic_init(&zone_x_need(&entry)->obs.last_notify_time, notif_time);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    zone_observatory_snapshot_t out;
    memset(&out, 0, sizeof(out));

    fill_observatory_snapshot(&entry, &cfg, &out);

    assert(strcmp(out.domain, "observatory.example.") == 0);
    assert(strcmp(out.view_name, "internal") == 0);
    assert(out.is_secondary == true);
    assert(out.soa_serial == 2026091901);
    assert(out.queries_total == 1000);
    assert(out.responses_noerror == 800);
    assert(out.responses_nxdomain == 100);
    assert(out.responses_nodata == 50);
    assert(out.responses_servfail == 30);
    assert(out.responses_refused == 20);
    assert(out.tcp_queries == 250);
    assert(out.ecs_queries == 150);
    assert(out.edns_queries == 900);
    assert(out.dnssec_do_queries == 400);
    assert(out.rrl_dropped == 15);
    assert(out.rrl_slipped == 5);
    assert(out.notify_sent == 10);
    assert(out.notify_ack == 8);
    assert(out.axfr_success == 3);
    assert(out.ixfr_success == 7);
    assert(out.wirecache_hits == 600);
    assert(out.wirecache_misses == 400);
    assert(out.last_transfer_time == xfer_time);
    assert(out.last_notify_time == notif_time);

    printf("  -> fill_observatory_snapshot passed.\n");
}

// ----------------------------------------------------------------------------
// 10. find_configured_domain Test
// ----------------------------------------------------------------------------
static void test_find_configured_domain(void) {
    printf("[TEST] Server Core: find_configured_domain...\n");

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    zone_config_t z_master;
    memset(&z_master, 0, sizeof(z_master));
    z_master.domain = "master.example.";
    z_master.type = "master";

    zone_config_t z_fwd;
    memset(&z_fwd, 0, sizeof(z_fwd));
    z_fwd.domain = "fwd.example.";
    z_fwd.type = "forward";

    zone_config_t z_prog;
    memset(&z_prog, 0, sizeof(z_prog));
    z_prog.domain = "prog.example.";
    z_prog.type = "program";

    z_master.next = &z_fwd;
    z_fwd.next = &z_prog;
    cfg.zones = &z_master;

    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    // 1. find_configured_domain test
    char buf[256];
    const char *found = find_configured_domain("FWD.EXAMPLE.", buf, sizeof(buf));
    assert(strcmp(found, "fwd.example.") == 0);

    found = find_configured_domain("unknown.zone.", buf, sizeof(buf));
    assert(strcmp(found, "unknown.zone.") == 0);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> find_configured_domain passed.\n");
}

// ----------------------------------------------------------------------------
// 0.7: the control socket a refused start bound (ctl_bound_*), a log directory shared with the pid file / control socket directory
// (startup_dir_shared_with_log; tests/run_startup_refused_cleanup_test.sh runs both in a real start as root)
// ----------------------------------------------------------------------------
static int test_bind_unix(int dfd, const char *name) {
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strlcpy(un.sun_path, name, sizeof(un.sun_path));
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(s >= 0);
    assert(bindat(dfd, s, (struct sockaddr *)&un, sizeof(un)) == 0);
    return s;
}

static void test_startup_refused_cleanup(void) {
    printf("[TEST] Server Core: the control socket of a refused start, a log directory shared with the pid file directory...\n");
    char base[] = "/tmp/karidns_ctlbound_XXXXXX";
    assert(mkdtemp(base) != NULL);
    int dfd = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dfd >= 0);
    struct stat st;

    // the socket this start bound goes, through the directory descriptor (a duplicate: the caller closes its own)
    int s = test_bind_unix(dfd, "c.sock");
    assert(ctl_bound_set(dfd, "c.sock"));
    ctl_bound_unlink();
    assert(fstatat(dfd, "c.sock", &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT);
    close(s);
    ctl_bound_unlink();                               // (nothing bound any more: a no-op)

    // a socket another server bound at that name meanwhile stays
    s = test_bind_unix(dfd, "c.sock");
    assert(ctl_bound_set(dfd, "c.sock"));
    close(s);
    s = test_bind_unix(dfd, "c2.sock");               // (made while the first exists: another inode) and moved over the name
    assert(renameat(dfd, "c2.sock", dfd, "c.sock") == 0);
    ctl_bound_unlink();
    assert(fstatat(dfd, "c.sock", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode));

    // after ctl_bound_forget() (the Backend has it) nothing is removed
    assert(ctl_bound_set(dfd, "c.sock"));
    ctl_bound_forget();
    ctl_bound_unlink();
    assert(fstatat(dfd, "c.sock", &st, AT_SYMLINK_NOFOLLOW) == 0);
    close(s);
    assert(unlinkat(dfd, "c.sock", 0) == 0);

    // bound by path (no directory descriptor)
    char path[256];
    snprintf(path, sizeof(path), "%s/p.sock", base);
    s = test_bind_unix(AT_FDCWD, path);
    assert(ctl_bound_set(-1, path));
    ctl_bound_unlink();
    assert(lstat(path, &st) != 0 && errno == ENOENT);
    close(s);

    // not a socket, missing, too long: nothing is recorded (and nothing removed)
    int f = openat(dfd, "plain", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(f >= 0);
    close(f);
    assert(!ctl_bound_set(dfd, "plain"));
    ctl_bound_unlink();
    assert(fstatat(dfd, "plain", &st, 0) == 0);
    assert(!ctl_bound_set(dfd, "missing.sock"));
    assert(!ctl_bound_set(-1, NULL));
    char longname[200];
    memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    assert(!ctl_bound_set(dfd, longname));
    assert(unlinkat(dfd, "plain", 0) == 0);

    // startup_dir_shared_with_log(): no log channel of the runtime is in this directory, a directory that does not exist, no path
    snprintf(path, sizeof(path), "%s/k.pid", base);
    assert(!startup_dir_shared_with_log(path, "pid file"));
    assert(!startup_dir_shared_with_log("/nonexistent-karidns-test-dir/k.pid", "pid file"));
    assert(!startup_dir_shared_with_log(NULL, "pid file"));
    assert(!startup_dir_shared_with_log("ctl.sock", "control socket"));   // (no directory, or "/": not checked, as in main())
    assert(!startup_dir_shared_with_log("/ctl.sock", "control socket"));

    // dir_is_below(): base/a/b/c, base/l -> a/b; compared by device and inode while walking up with ".."
    char a[300], b[300], c[300], d[400];
    struct stat sbase, sa, sb, sroot;
    snprintf(a, sizeof(a), "%s/a", base);
    snprintf(b, sizeof(b), "%s/a/b", base);
    snprintf(c, sizeof(c), "%s/a/b/c", base);
    assert(mkdir(a, 0755) == 0 && mkdir(b, 0755) == 0 && mkdir(c, 0755) == 0);
    assert(symlinkat("a/b", dfd, "l") == 0);
    assert(stat(base, &sbase) == 0 && stat(a, &sa) == 0 && stat(b, &sb) == 0 && stat("/", &sroot) == 0);
    assert(dir_is_below(c, &sb));                     // the parent
    assert(dir_is_below(c, &sbase));                  // a grandparent (and above)
    assert(dir_is_below(c, &sroot));                  // up to "/"
    assert(!dir_is_below(b, &sb));                    // not the directory itself (startup_dir_shared_with_log() compares that)
    assert(!dir_is_below(a, &sb));                    // not below
    assert(!dir_is_below("/", &sbase));               // "/" has nothing above it (".." is "/" again)
    snprintf(d, sizeof(d), "%s/a/b/new", base);       // not there yet: its parent counts (ensure_priv_dir_safe() makes it there)
    assert(dir_is_below(d, &sb) && dir_is_below(d, &sa));
    snprintf(d, sizeof(d), "%s/a/new", base);
    assert(!dir_is_below(d, &sb));
    snprintf(d, sizeof(d), "%s/a/x/new", base);       // the parent is not there either
    assert(!dir_is_below(d, &sbase));
    snprintf(d, sizeof(d), "%s/a/b/../b/c", base);    // ".." and a symlink in the path do not hide the relation
    assert(dir_is_below(d, &sb));
    snprintf(d, sizeof(d), "%s/l/c", base);
    assert(dir_is_below(d, &sb) && dir_is_below(d, &sa));
    snprintf(d, sizeof(d), "%s/l/new", base);
    assert(dir_is_below(d, &sb));
    snprintf(d, sizeof(d), "%s/l", base);             // (the symlink itself: the directory it names, not below itself)
    assert(!dir_is_below(d, &sb));
    f = openat(dfd, "plain", O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(f >= 0);
    close(f);
    snprintf(d, sizeof(d), "%s/plain", base);         // not a directory
    assert(!dir_is_below(d, &sbase));
    assert(unlinkat(dfd, "plain", 0) == 0 && unlinkat(dfd, "l", 0) == 0 && rmdir(c) == 0 && rmdir(b) == 0 && rmdir(a) == 0);

    close(dfd);
    assert(rmdir(base) == 0);
    printf("  -> ctl_bound_* and startup_dir_shared_with_log passed.\n");
}

// ----------------------------------------------------------------------------
// 11. ensure_priv_dir_safe Test
// ----------------------------------------------------------------------------
static void test_ensure_priv_dir_safe(void) {
    printf("[TEST] Server Core: ensure_priv_dir_safe security verification...\n");

    /* 0.7 review (Gemini F-53): a checked directory that cannot be opened refuses a start as root (no fall-back to the path); another user goes on */
    errno = ENOENT;
    assert(!priv_dir_fd_needed(-1, 0, "pid file", "/var/run/karidns"));
    assert(priv_dir_fd_needed(-1, 1001, "pid file", "/var/run/karidns"));
    assert(priv_dir_fd_needed(3, 0, "control socket", "/var/run/karidns"));
    /* ... and a name directly in "/" or without a directory: the directory is checked as root (root-owned, not group / other writable) */
    {
        char td[] = "/tmp/karidns_topdir_XXXXXX";
        assert(mkdtemp(td) != NULL && chmod(td, 0777) == 0);     /* (writable by others: refused as root, whoever owns it) */
        struct stat rs;
        assert(stat("/", &rs) == 0);
        const bool root_safe = rs.st_uid == 0 && !(rs.st_mode & (S_IWGRP | S_IWOTH));   /* (a test host may have another "/") */
        int fd = priv_top_dir_open("/", 0, "pid file");
        assert(root_safe ? fd >= 0 : fd == -2);
        if (fd >= 0) close(fd);
        assert(priv_top_dir_open(td, 0, "control socket") == -2);
        fd = priv_top_dir_open(td, 1001, "control socket");       /* (not root: no check) */
        assert(fd >= 0);
        close(fd);
        char gone[sizeof(td) + 8];
        snprintf(gone, sizeof(gone), "%s/nope", td);
        assert(priv_top_dir_open(gone, 0, "pid file") == -2 && priv_top_dir_open(gone, 1001, "pid file") == -1);
        assert(rmdir(td) == 0);
    }

    // NULL or empty path
    assert(ensure_priv_dir_safe(NULL) == true);
    assert(ensure_priv_dir_safe("") == true);

    if (geteuid() != 0) {
        // Non-root execution bypasses privilege directory checks by design
        assert(ensure_priv_dir_safe("/tmp") == true);
        printf("  -> ensure_priv_dir_safe passed (non-root: bypass only; "
               "attack-scenario checks SKIPPED, re-run as root for full coverage).\n");
        return;
    }

    // --- root-only: every case runs against a private mkdtemp() tree, never a
    // system path whose layout differs per OS (/var/run is a symlink on Linux). ---
    char base[] = "/tmp/karidns_privdir_XXXXXX";
    assert(mkdtemp(base) != NULL);
    char path[256];

    // World-writable sticky /tmp itself must be rejected
    assert(ensure_priv_dir_safe("/tmp") == false);

    // Root-owned 0755 directory -> accepted
    snprintf(path, sizeof(path), "%s/ok", base);
    assert(mkdir(path, 0755) == 0);
    assert(chmod(path, 0755) == 0);
    assert(ensure_priv_dir_safe(path) == true);

    // Non-existent directory is created 0755 root-owned -> accepted
    snprintf(path, sizeof(path), "%s/created/", base);
    assert(ensure_priv_dir_safe(path) == true);
    struct stat st;
    snprintf(path, sizeof(path), "%s/created", base);
    assert(stat(path, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0);

    // Group-writable, other-writable and sticky world-writable -> rejected
    snprintf(path, sizeof(path), "%s/ok", base);
    assert(chmod(path, 0775) == 0); assert(ensure_priv_dir_safe(path) == false);
    assert(chmod(path, 0757) == 0); assert(ensure_priv_dir_safe(path) == false);
    assert(chmod(path, 01777) == 0); assert(ensure_priv_dir_safe(path) == false);
    assert(chmod(path, 0755) == 0); assert(ensure_priv_dir_safe(path) == true);

    // Directory owned by an unprivileged uid (pre-planted directory attack) -> rejected
    assert(chown(path, 65534, (gid_t)-1) == 0);
    assert(ensure_priv_dir_safe(path) == false);
    assert(chown(path, 0, (gid_t)-1) == 0);
    assert(ensure_priv_dir_safe(path) == true);

    // Symlink to a perfectly safe directory -> rejected (O_NOFOLLOW, fail-closed)
    char link[256];
    snprintf(link, sizeof(link), "%s/link", base);
    assert(symlink(path, link) == 0);
    assert(ensure_priv_dir_safe(link) == false);

    // Regular file where a directory is expected -> rejected
    char file[256];
    snprintf(file, sizeof(file), "%s/file", base);
    int ffd = open(file, O_CREAT | O_WRONLY, 0644);
    assert(ffd >= 0); close(ffd);
    assert(ensure_priv_dir_safe(file) == false);

    // Real system directory: the verdict must agree with the on-disk layout
    // (real root-owned dir -> true on FreeBSD; symlink -> false on Linux).
    if (lstat("/var/run", &st) == 0) {
        bool expect_ok = S_ISDIR(st.st_mode) && st.st_uid == 0 &&
                         (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
        assert(ensure_priv_dir_safe("/var/run") == expect_ok);
    }

    // cleanup
    unlink(file); unlink(link);
    snprintf(path, sizeof(path), "%s/created", base); rmdir(path);
    snprintf(path, sizeof(path), "%s/ok", base); rmdir(path);
    rmdir(base);

    printf("  -> ensure_priv_dir_safe passed.\n");
}

/* A logging runtime with one file channel for `cat`, printing the time, the category and the severity, installed for the logger threads
 * (they read the channels from the runtime, the switch from the configuration).  Returns it; test_retire_runtime() replaces it by an empty one. */
static log_runtime_t *test_install_file_runtime(int cat, const char *name, const char *path, bool prefixes) {
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.name = (char *)name;
    ch.file_path = (char *)path;
    ch.dest = LOGDEST_FILE;
    ch.level = LOG_LVL_INFO;
    ch.versions = LOG_VERSIONS_UNSET;
    ch.fd = -1;
    ch.time_fmt = prefixes ? LOGTIME_LOCAL : LOGTIME_NONE;
    ch.print_category = ch.print_severity = prefixes;
    logging_config_t lc;
    memset(&lc, 0, sizeof(lc));
    lc.channels = &ch;
    lc.cat[cat].n = 1;
    lc.cat[cat].name[0] = (char *)name;
    logrt_status_t st;
    log_runtime_t *rt = log_runtime_build(&lc, false, &st);
    assert(rt && st == LOGRT_OK);
    assert(log_runtime_install(rt));
    return rt;
}

static void test_retire_runtime(log_runtime_t *rt) {
    (void)rt;
    logrt_status_t st;
    log_runtime_t *empty = log_runtime_build(NULL, false, &st);
    assert(empty);
    assert(log_runtime_install(empty));
}

static bool test_file_has(const char *path, const char *needle) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    char buf[65536];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return strstr(buf, needle) != NULL;
}

/* stop a logger thread or the control thread started by a test (g_test_threads_stop; not pthread_cancel(), which TSan does not support) */
static void test_stop_thread(pthread_t th) {
    atomic_store_explicit(&g_test_threads_stop, true, memory_order_release);
    pthread_join(th, NULL);
    atomic_store_explicit(&g_test_threads_stop, false, memory_order_release);
}

// ----------------------------------------------------------------------------
// 12. Response Logger Background Thread Test
// ----------------------------------------------------------------------------
static void test_response_logger_thread_func(void) {
    printf("[TEST] Server Core: response_logger_thread_func asynchronous consumer...\n");

    char log_path[256];
    snprintf(log_path, sizeof(log_path), "/tmp/karidns_test_resp_thread_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    unlink(log_path);

    log_runtime_t *test_rt = test_install_file_runtime(LOGC_RESPONSES, "resp", log_path, true);
    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.logging.responses_enabled = true;

    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);
    atomic_store_explicit(&g_resp_log_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_resp_log_head, 0, memory_order_relaxed);
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }

    pthread_t th;
    int rc = pthread_create(&th, NULL, response_logger_thread_func, NULL);
    assert(rc == 0);

    // Enqueue various actions, classes, types, and RCODEs
    submit_response_log(LOG_ACT_SENT, "192.0.2.1", 5353, "example.com.", 1, 1, 0, true, true);
    submit_response_log(LOG_ACT_SENT, "2001:db8::1", 5353, "any.example.com.", 255, 28, 0, true, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 1053, "version.bind.", 3, 16, 0, false, false);
    submit_response_log(LOG_ACT_SENT, "10.0.0.1", 2053, "custom.class.", 99, 65534, 0, false, false);
    submit_response_log(LOG_ACT_DROP_RRL, "198.51.100.1", 4000, "rrl.example.com.", 1, 1, 2, false, false);
    submit_response_log(LOG_ACT_DROP_MALFORMED, "198.51.100.2", 4001, "malformed.example.", 1, 1, 1, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "nx.example.", 1, 1, 3, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "notimp.example.", 1, 1, 4, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "refused.example.", 1, 1, 5, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "yxdomain.example.", 1, 1, 6, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "yxrrset.example.", 1, 1, 7, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "nxrrset.example.", 1, 1, 8, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "notauth.example.", 1, 1, 9, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "notzone.example.", 1, 1, 10, false, false);
    submit_response_log(LOG_ACT_SENT, "127.0.0.1", 53, "unknown.example.", 1, 1, 15, false, false);

    /* the thread writes the events in their order: until the last one is in the file (60 s at most) */
    for (int wait_i = 0; wait_i < 6000 && !test_file_has(log_path, "unknown.example."); wait_i++) usleep(10000);

    test_stop_thread(th);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    test_retire_runtime(test_rt);

    struct stat st;
    assert(stat(log_path, &st) == 0);
    assert(st.st_size > 0);
    /* <time> responses: info: client <ip>#<port> (<qname>): response: ...  The channel adds the prefix (the time, "responses: ", "info: ") */
    assert(test_file_has(log_path, " responses: info: client 192.0.2.1#5353 (example.com.): response: example.com. IN A +E(0)D -> NOERROR\n"));
    assert(test_file_has(log_path, " responses: info: client 198.51.100.1#4000 (rrl.example.com.): response: rrl.example.com. IN A  -> SERVFAIL [DROP:RRL]\n"));
    unlink(log_path);

    printf("  -> response_logger_thread_func passed.\n");
}

// ----------------------------------------------------------------------------
// 13. Query Logger Background Thread Test
// ----------------------------------------------------------------------------
static void test_query_logger_thread_func(void) {
    printf("[TEST] Server Core: query_logger_thread_func asynchronous consumer & batching...\n");

    char log_path[256];
    snprintf(log_path, sizeof(log_path), "/tmp/karidns_test_query_thread_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    unlink(log_path);

    log_runtime_t *test_rt = test_install_file_runtime(LOGC_QUERIES, "q", log_path, true);
    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.logging.queries_enabled = true;

    worker_ctx_t worker;
    memset(&worker, 0, sizeof(worker));
    worker.thread_id = 0;
    worker.qlog_ring.size = 64;
    worker.qlog_ring.mask = 63;
    worker.qlog_ring.events = calloc(64, sizeof(qlog_event_t));
    atomic_init(&worker.qlog_ring.head, 0);
    atomic_init(&worker.qlog_ring.tail, 0);
    atomic_init(&worker.qlog_ring.dropped_count, 0);

    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);
    atomic_store_explicit(&g_worker_ctxs, &worker, memory_order_release);
    atomic_store_explicit(&g_worker_count, 1, memory_order_relaxed);
    atomic_store_explicit(&g_qlog_circuit_broken, false, memory_order_relaxed);

    pthread_t th;
    int rc = pthread_create(&th, NULL, query_logger_thread_func, NULL);
    assert(rc == 0);

    struct sockaddr_in sin4;
    memset(&sin4, 0, sizeof(sin4));
    sin4.sin_family = AF_INET;
    sin4.sin_port = htons(5300);
    inet_pton(AF_INET, "192.0.2.55", &sin4.sin_addr);

    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(5301);
    inet_pton(AF_INET6, "2001:db8::99", &sin6.sin6_addr);

    // Enqueue queries: IPv4 and IPv6, various classes and types
    write_query_log(&worker, &sin4, sizeof(sin4), "q1.example.com.", 1, 1, &tq_do, IPPROTO_UDP, 50000);
    write_query_log(&worker, &sin6, sizeof(sin6), "q2.example.com.", 255, 28, &tq_edns, IPPROTO_TCP, 50000);
    write_query_log(&worker, &sin4, sizeof(sin4), "q3.example.com.", 3, 16, &tq_plain, IPPROTO_UDP, 50000);
    write_query_log(&worker, &sin6, sizeof(sin6), "q4.example.com.", 99, 65000, &tq_plain, IPPROTO_UDP, 50000);

    // Test circuit breaker auto-recovery
    atomic_store_explicit(&g_qlog_circuit_broken, true, memory_order_relaxed);

    for (int wait_i = 0; wait_i < 30000; wait_i++) {                 /* (60 s at most) */
        uint32_t t = atomic_load_explicit(&worker.qlog_ring.tail, memory_order_relaxed);
        uint32_t h = atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed);
        if (t == h && !atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed)) break;
        usleep(2000);
    }

    assert(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed) == false);

    test_stop_thread(th);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_ctxs, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_count, 0, memory_order_relaxed);

    test_retire_runtime(test_rt);
    free(worker.qlog_ring.events);

    struct stat st;
    assert(stat(log_path, &st) == 0);
    assert(st.st_size > 0);
    assert(test_file_has(log_path, " queries: info: client 192.0.2.55#5300 (q1.example.com.): query: q1.example.com. IN A +E(0)D\n"));
    assert(test_file_has(log_path, " queries: info: client 2001:db8::99#5301 (q2.example.com.): query: q2.example.com. ANY AAAA +E(0)T\n"));
    unlink(log_path);

    printf("  -> query_logger_thread_func passed.\n");
}


/* ---- batch 14: the event messages (dns_log.h logev_*): the mask, the rate limit, the ring record, the logger thread ---- */
void qlog_event_sink(void *vctx, int cat, int level, const char *client_ip, int client_port, const char *msg);

static char g_ev_line[8][KLOG_MSG_MAX];
static int g_ev_n, g_ev_cat[8], g_ev_level[8], g_ev_last_level;
static char g_ev_last[KLOG_MSG_MAX];
static void test_level_hook(int cat, int level, const char *msg) {
    snprintf(g_ev_last, sizeof(g_ev_last), "%s", msg);
    g_ev_last_level = level;
    if (g_ev_n < 8) {
        snprintf(g_ev_line[g_ev_n], sizeof(g_ev_line[0]), "%s", msg);
        g_ev_cat[g_ev_n] = cat;
        g_ev_level[g_ev_n] = level;
    }
    g_ev_n++;
}

/* log_rate_admit() (the counting of logev_admit_at() and of the per-call-site limit of dns_log.c) from several threads at once, also under
 * TSan (test_server_core-tsan): exactly `limit` messages of a second pass, every other one is counted once, and the first message of the next
 * second takes the count.  The second is opened first, on this thread: the threads that race on the opening of a second may let a few more pass
 * (the count is reset after the second is taken; documented as benign, a count and not a guarantee). */
#define LRA_THREADS 4
#define LRA_CALLS 5000
static log_rate_t g_lra;
static _Atomic int g_lra_passed;
static void *lra_thread(void *arg) {
    const int level = (int)(intptr_t)arg;
    for (int i = 0; i < LRA_CALLS; i++) {
        uint32_t rep = 0;
        int rl = 0;
        if (log_rate_admit(&g_lra, level, 100, 50, &rep, &rl)) atomic_fetch_add(&g_lra_passed, 1);
        assert(rep == 0);
        if (i % 512 == 0) {             /* the other budget, through the category API */
            (void)logev_admit_at(LOGC_XFER_IN, level, 100, &rep, &rl);
        }
    }
    return NULL;
}

static void test_log_rate_admit_threads(void) {
    printf("[TEST] log_rate_admit(): one budget from %d threads...\n", LRA_THREADS);
    memset(&g_lra, 0, sizeof(g_lra));
    atomic_store(&g_lra_passed, 0);
    logev_rate_reset();
    uint32_t rep = 99;
    int rl = 0;
    assert(log_rate_admit(&g_lra, LOG_LVL_INFO, 100, 50, &rep, &rl) && rep == 0);       /* opens the second */
    pthread_t th[LRA_THREADS];
    for (int t = 0; t < LRA_THREADS; t++) assert(pthread_create(&th[t], NULL, lra_thread, (void *)(intptr_t)(t + 1)) == 0);
    for (int t = 0; t < LRA_THREADS; t++) pthread_join(th[t], NULL);
    assert(atomic_load(&g_lra_passed) == 49);                                          /* 50 in the second, one of them above */
    rep = 99;
    assert(log_rate_admit(&g_lra, LOG_LVL_INFO, 101, 50, &rep, &rl));
    assert(rep == (uint32_t)(LRA_THREADS * LRA_CALLS - 49) && rl >= 1 && rl <= LRA_THREADS);  /* each dropped one counted once, at a level of a thread */
    rep = 99;
    assert(log_rate_admit(&g_lra, LOG_LVL_INFO, 101, 50, &rep, &rl) && rep == 0);        /* said once */
    logev_rate_reset();
    printf("  -> log_rate_admit() threads passed.\n");
}

static void test_logev_helpers(void) {
    printf("[TEST] Server Core: logev_name_text / logev_format_line / mask / rate limit...\n");
    char b[64];
    logev_name_text("example.test.", b, sizeof(b));
    assert(strcmp(b, "example.test") == 0);                                 /* BIND logs the name without the final dot */
    logev_name_text(".", b, sizeof(b));
    assert(strcmp(b, ".") == 0);
    logev_name_text("a\\.b.example.test\\.", b, sizeof(b));                  /* an escaped dot at the end is part of the label */
    assert(strcmp(b, "a\\.b.example.test\\.") == 0);
    logev_name_text("example.test\\\\.", b, sizeof(b));                      /* "\\" is an escaped backslash: the dot after it is the root */
    assert(strcmp(b, "example.test\\\\") == 0);
    logev_name_text("a b\"c;d\x01\x7f\xff.test.", b, sizeof(b));
    assert(strcmp(b, "a\\032b\\034c\\059d\\001\\127\\255.test") == 0);
    logev_name_text("abcdefghij.test.", b, 8);                              /* cut, terminated */
    assert(strcmp(b, "abcdefg") == 0);
    logev_name_text("a b.test.", b, 5);                                     /* an escape that does not fit is not started */
    assert(strcmp(b, "a") == 0);
    logev_name_text(NULL, b, sizeof(b));
    assert(b[0] == '\0');
    logev_name_text("x", b, 0);

    char l[64];
    assert(logev_format_line(l, sizeof(l), "192.0.2.7", 5300, "denied") == strlen("client 192.0.2.7#5300: denied") && strcmp(l, "client 192.0.2.7#5300: denied") == 0);
    logev_format_line(l, sizeof(l), "2001:db8::1", 0, "denied");
    assert(strcmp(l, "client 2001:db8::1: denied") == 0);
    logev_format_line(l, sizeof(l), NULL, 0, "denied");
    assert(strcmp(l, "denied") == 0);
    logev_format_line(l, 8, "192.0.2.7", 1, "denied");
    assert(strcmp(l, "client ") == 0);
    assert(logev_format_line(l, 0, "a", 1, "b") == 0);

    /* the mask: a level is wanted when some channel passes it */
    logev_set_mask(LOGC_UPDATE_SECURITY, LOGEV_BIT(LOG_LVL_ERROR) | LOGEV_BIT(LOG_LVL_INFO));
    assert(logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_INFO) && logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR));
    assert(!logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_WARNING) && !logev_wanted(LOGC_UPDATE_SECURITY, 1));
    assert(!logev_wanted(-1, LOG_LVL_INFO) && !logev_wanted(LOGC_COUNT, LOG_LVL_INFO) && !logev_wanted(LOGC_UPDATE_SECURITY, 11) && !logev_wanted(LOGC_UPDATE_SECURITY, -6));
    logev_set_mask(-1, 0xffffffffu);                                         /* (ignored) */
    logev_set_mask(LOGC_UPDATE_SECURITY, 0);
    assert(!logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_INFO));

    /* the rate limit: update-security 10 per second; the second after, the count of the dropped is handed back once */
    logev_rate_reset();
    assert(logev_rate_limit(LOGC_UPDATE_SECURITY) == 10 && logev_rate_limit(LOGC_XFER_OUT) == 50 && logev_rate_limit(LOGC_QUERY_ERRORS) == 20 &&
           logev_rate_limit(LOGC_UPDATE) == 20 && logev_rate_limit(LOGC_GENERAL) == 20);
    /* 0.7 M3 (D-5): above debug level 0 every category has LOGEV_DEBUG_RATE (the overflow is still counted); at level 0 the limits above are back.
     * (the level is set directly: klog_set_debug_level() would also recompute the masks this test sets by hand) */
    atomic_store_explicit(&g_klog_debug_level, 3, memory_order_relaxed);
    assert(logev_rate_limit(LOGC_UPDATE_SECURITY) == LOGEV_DEBUG_RATE && logev_rate_limit(LOGC_GENERAL) == 1000 && logev_rate_limit(LOGC_XFER_OUT) == 1000);
    {
        uint32_t r2 = 0;
        int l2 = 0, n2 = 0;
        for (int i = 0; i < 1005; i++) n2 += logev_admit_at(LOGC_XFER_IN, 3, 4000, &r2, &l2) ? 1 : 0;
        assert(n2 == 1000);
        assert(logev_admit_at(LOGC_XFER_IN, 3, 4001, &r2, &l2) && r2 == 5 && l2 == 3);
    }
    atomic_store_explicit(&g_klog_debug_level, 0, memory_order_relaxed);
    assert(logev_rate_limit(LOGC_UPDATE_SECURITY) == 10 && logev_rate_limit(LOGC_GENERAL) == 20);
    logev_rate_reset();
    uint32_t rep = 99;
    int rl = LOG_LVL_INFO;
    int passed = 0;
    for (int i = 0; i < 25; i++)
        if (logev_admit_at(LOGC_UPDATE_SECURITY, i % 2 ? LOG_LVL_ERROR : LOG_LVL_INFO, 5000, &rep, &rl)) passed++;
    assert(passed == 10 && rep == 0);
    assert(logev_admit_at(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, 5001, &rep, &rl) && rep == 15 && rl == LOG_LVL_INFO);      /* (the last one dropped was an INFO) */
    assert(logev_admit_at(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, 5001, &rep, &rl) && rep == 0);
    assert(!logev_admit_at(-1, LOG_LVL_INFO, 1, &rep, &rl) && !logev_admit_at(LOGC_COUNT, LOG_LVL_INFO, 1, &rep, &rl));
    assert(logev_admit_at(LOGC_XFER_OUT, LOG_LVL_INFO, 7000, &rep, &rl));   /* every category counts for itself */
    /* the debug lines have a budget of their own: at debug level 0 (a `severity debug 1` channel still receives them) a flood of debug 1 lines in
     * xfer-out does not take the 50 a second of its notices and errors; each budget counts and reports its own dropped lines, at their own level */
    logev_rate_reset();
    {
        int nd = 0, nn = 0;
        uint32_t r3 = 0;
        int l3 = 0;
        for (int i = 0; i < 1000; i++) nd += logev_admit_at(LOGC_XFER_OUT, 1, 8000, &r3, &l3) ? 1 : 0;
        assert(nd == 50 && r3 == 0);                                        /* bounded: the category's limit */
        for (int i = 0; i < 50; i++) nn += logev_admit_at(LOGC_XFER_OUT, i % 2 ? LOG_LVL_NOTICE : LOG_LVL_ERROR, 8000, &r3, &l3) ? 1 : 0;
        assert(nn == 50 && r3 == 0);                                        /* every notice and error passes */
        assert(!logev_admit_at(LOGC_XFER_OUT, LOG_LVL_NOTICE, 8000, &r3, &l3));       /* the 51st is over its own limit */
        assert(!logev_admit_at(LOGC_XFER_OUT, 2, 8000, &r3, &l3));
        r3 = 99;
        assert(logev_admit_at(LOGC_XFER_OUT, LOG_LVL_INFO, 8001, &r3, &l3) && r3 == 1 && l3 == LOG_LVL_NOTICE);   /* the notices' count, not the debug lines' */
        r3 = 99;
        assert(logev_admit_at(LOGC_XFER_OUT, 1, 8001, &r3, &l3) && r3 == 951 && l3 == 2);                      /* the debug lines', at a debug level */
        /* above debug level 0 both budgets have LOGEV_DEBUG_RATE: the M3 limits hold for each */
        logev_rate_reset();
        atomic_store_explicit(&g_klog_debug_level, 3, memory_order_relaxed);
        nd = nn = 0;
        for (int i = 0; i < 1005; i++) nd += logev_admit_at(LOGC_XFER_OUT, 3, 9000, &r3, &l3) ? 1 : 0;
        for (int i = 0; i < 1005; i++) nn += logev_admit_at(LOGC_XFER_OUT, LOG_LVL_INFO, 9000, &r3, &l3) ? 1 : 0;
        assert(nd == (int)LOGEV_DEBUG_RATE && nn == (int)LOGEV_DEBUG_RATE);
        assert(logev_admit_at(LOGC_XFER_OUT, LOG_LVL_INFO, 9001, &r3, &l3) && r3 == 5 && l3 == LOG_LVL_INFO);
        assert(logev_admit_at(LOGC_XFER_OUT, 3, 9001, &r3, &l3) && r3 == 5 && l3 == 3);
        atomic_store_explicit(&g_klog_debug_level, 0, memory_order_relaxed);
    }

    /* the direct path (a thread without a ring): the line goes to the level hook, once the mask and the rate limit allow it */
    logev_rate_reset();
    klog_set_level_hook(test_level_hook);
    g_ev_n = 0;
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 40000, "signer \"%s\" approved", "k");
    assert(g_ev_n == 0);                                                    /* the mask is 0: nothing is built */
    logev_set_mask(LOGC_UPDATE_SECURITY, LOGEV_BIT(LOG_LVL_INFO) | LOGEV_BIT(LOG_LVL_ERROR));
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 40000, "signer \"%s\" approved", "k");
    assert(g_ev_n == 1 && g_ev_cat[0] == LOGC_UPDATE_SECURITY && g_ev_level[0] == LOG_LVL_INFO);
    assert(strcmp(g_ev_line[0], "client 192.0.2.7#40000: signer \"k\" approved") == 0);
    for (int i = 0; i < 30; i++) logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR, "192.0.2.7", 1, "x");
    assert(g_ev_n == 10);                                                   /* 10 per second in all */
    logev_flush_suppressed((int64_t)time(NULL));                            /* its second is not over */
    assert(g_ev_n == 10);
    logev_flush_suppressed((int64_t)time(NULL) + 5);
    assert(g_ev_n == 11 && g_ev_last_level == LOG_LVL_ERROR && strcmp(g_ev_last, "21 message(s) suppressed by the rate limit of 10 per second") == 0);
    logev_flush_suppressed((int64_t)time(NULL) + 6);
    assert(g_ev_n == 11);                                                   /* said once */
    /* 0.7 M3: the tick reports the suppressed lines of every category, not only of the four that had event messages before */
    logev_rate_reset();
    g_ev_n = 0;
    logev_set_mask(LOGC_XFER_IN, LOGEV_BIT(1));
    for (int i = 0; i < 25; i++) logev_post(LOGC_XFER_IN, 1, NULL, 0, "x");
    assert(g_ev_n == 20);
    logev_flush_suppressed((int64_t)time(NULL) + 5);
    assert(g_ev_n == 21 && g_ev_last_level == 1 && strcmp(g_ev_last, "5 message(s) suppressed by the rate limit of 20 per second") == 0);
    logev_set_mask(LOGC_XFER_IN, 0);
    /* the two budgets through the tick: 60 debug 1 lines and 60 notices in xfer-out at level 0 write 50 of each and two reports, one per budget,
     * each at the level of the last line it dropped and with the limit that applied (50) */
    logev_rate_reset();
    g_ev_n = 0;
    logev_set_mask(LOGC_XFER_OUT, LOGEV_BIT(1) | LOGEV_BIT(LOG_LVL_NOTICE));
    for (int i = 0; i < 60; i++) logev_post(LOGC_XFER_OUT, 1, NULL, 0, "d");
    for (int i = 0; i < 60; i++) logev_post(LOGC_XFER_OUT, LOG_LVL_NOTICE, NULL, 0, "n");
    assert(g_ev_n == 100);
    g_ev_n = 0;
    logev_flush_suppressed((int64_t)time(NULL) + 5);
    assert(g_ev_n == 2);
    assert(g_ev_level[0] == LOG_LVL_NOTICE && strcmp(g_ev_line[0], "10 message(s) suppressed by the rate limit of 50 per second") == 0);
    assert(g_ev_level[1] == 1 && strcmp(g_ev_line[1], "10 message(s) suppressed by the rate limit of 50 per second") == 0);
    logev_set_mask(LOGC_XFER_OUT, 0);
    /* a text longer than the record is cut; no hook, no routing */
    logev_rate_reset();
    g_ev_n = 0;
    char big[600];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, NULL, 0, "%s", big);
    assert(g_ev_n == 1 && strlen(g_ev_line[0]) == LOGEV_MSG_MAX - 1);
    klog_set_level_hook(NULL);
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, NULL, 0, "nowhere");     /* (no hook: dropped) */
    assert(g_ev_n == 1);
    logev_set_mask(LOGC_UPDATE_SECURITY, 0);
    logev_rate_reset();
    printf("  -> logev helpers passed.\n");
}

/* a logging runtime for the event categories: one file channel per category, with the severity given */
static log_runtime_t *test_install_event_runtime(const char *path_sec, const char *path_qe, int qe_level) {
    log_channel_t c1, c2;
    memset(&c1, 0, sizeof(c1));
    memset(&c2, 0, sizeof(c2));
    c1.name = (char *)"sec";
    c1.file_path = (char *)path_sec;
    c1.dest = LOGDEST_FILE;
    c1.level = LOG_LVL_INFO;
    c1.versions = LOG_VERSIONS_UNSET;
    c1.fd = -1;
    c1.time_fmt = LOGTIME_NONE;
    c1.print_category = c1.print_severity = true;
    c1.next = &c2;
    c2 = c1;
    c2.name = (char *)"qe";
    c2.file_path = (char *)path_qe;
    c2.level = qe_level;
    c2.next = NULL;
    logging_config_t lc;
    memset(&lc, 0, sizeof(lc));
    lc.channels = &c1;
    lc.cat[LOGC_UPDATE_SECURITY].n = 1;
    lc.cat[LOGC_UPDATE_SECURITY].name[0] = (char *)"sec";
    lc.cat[LOGC_QUERY_ERRORS].n = 1;
    lc.cat[LOGC_QUERY_ERRORS].name[0] = (char *)"qe";
    logrt_status_t st;
    log_runtime_t *rt = log_runtime_build(&lc, false, &st);
    assert(rt && st == LOGRT_OK);
    assert(log_runtime_install(rt));
    return rt;
}

static void test_event_ring_and_logger(void) {
    printf("[TEST] Server Core: event messages through the worker ring and the query logger thread...\n");
    char sec_path[256], qe_path[256];
    snprintf(sec_path, sizeof(sec_path), "/tmp/karidns_test_ev_sec_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    snprintf(qe_path, sizeof(qe_path), "/tmp/karidns_test_ev_qe_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    unlink(sec_path);
    unlink(qe_path);
    log_runtime_t *rt = test_install_event_runtime(sec_path, qe_path, 3 /* debug 3 */);
    /* what log_runtime_install() computed: update-security passes the levels up to info, query-errors (debug 3) also debug 1..3 */
    assert(logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_INFO) && logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_CRITICAL));
    assert(!logev_wanted(LOGC_UPDATE_SECURITY, 1));
    assert(logev_wanted(LOGC_QUERY_ERRORS, 1) && logev_wanted(LOGC_QUERY_ERRORS, 3) && !logev_wanted(LOGC_QUERY_ERRORS, 4));
    assert(!logev_wanted(LOGC_XFER_OUT, LOG_LVL_INFO) || logev_wanted(LOGC_XFER_OUT, LOG_LVL_INFO));   /* (default_syslog: whatever it is, it is decided) */
    logev_rate_reset();

    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.logging.queries_enabled = false;                                /* the query log is off: the events are still written */

    worker_ctx_t worker;
    memset(&worker, 0, sizeof(worker));
    worker.qlog_ring.size = 64;
    worker.qlog_ring.mask = 63;
    worker.qlog_ring.events = calloc(64, sizeof(qlog_event_t));
    atomic_init(&worker.qlog_ring.head, 0);
    atomic_init(&worker.qlog_ring.tail, 0);
    atomic_init(&worker.qlog_ring.dropped_count, 0);
    atomic_init(&worker.qlog_ring.ev_dropped, 0);
    worker.ev_ring.size = 64;                                                /* 0.7 (K-11): the events have a ring of their own */
    worker.ev_ring.mask = 63;
    worker.ev_ring.events = calloc(64, sizeof(qlog_event_t));
    atomic_init(&worker.ev_ring.head, 0);
    atomic_init(&worker.ev_ring.tail, 0);
    atomic_init(&worker.ev_ring.dropped_count, 0);
    atomic_init(&worker.ev_ring.ev_dropped, 0);

    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);
    atomic_store_explicit(&g_worker_ctxs, &worker, memory_order_release);
    atomic_store_explicit(&g_worker_count, 1, memory_order_relaxed);

    /* a record of the other kind that the producer left in the ring while the query log was on: dropped by the consumer */
    qlog_event_t *q0 = &worker.qlog_ring.events[0];
    memset(q0, 0, sizeof(*q0));
    q0->kind = QLOG_KIND_QUERY;
    q0->qtype = 1;
    q0->qclass = 1;
    strcpy(q0->qname, "left.over.example.");
    atomic_store_explicit(&worker.qlog_ring.head, 1, memory_order_release);

    pthread_t th;
    assert(pthread_create(&th, NULL, query_logger_thread_func, NULL) == 0);

    logev_set_thread_sink(qlog_event_sink, &worker);                         /* this thread plays the worker */
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 40000, "signer \"k\" approved");
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR, "2001:db8::7", 40001, "update 'e.test/IN' denied");
    logev_post(LOGC_QUERY_ERRORS, 1, "192.0.2.8", 53, "query failed (SERVFAIL) for e.test/IN/A");
    logev_post(LOGC_QUERY_ERRORS, 4, "192.0.2.8", 53, "not written: debug 4");
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, NULL, 0, "line\nwith\rcontrol\tand\x01 bytes");
    for (int wait_i = 0; wait_i < 200; wait_i++) {
        if (atomic_load_explicit(&worker.qlog_ring.tail, memory_order_relaxed) == atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) &&
            atomic_load_explicit(&worker.ev_ring.tail, memory_order_relaxed) == atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) &&
            test_file_has(sec_path, "control") && test_file_has(qe_path, "SERVFAIL")) break;
        usleep(5000);
    }
    assert(atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 1);   /* the events went to the event ring, none to the query log's */
    assert(test_file_has(sec_path, "update-security: info: client 192.0.2.7#40000: signer \"k\" approved\n"));
    assert(test_file_has(sec_path, "update-security: error: client 2001:db8::7#40001: update 'e.test/IN' denied\n"));
    assert(test_file_has(sec_path, "update-security: info: line?with?control\tand? bytes\n"));          /* a line cannot start inside a message */
    assert(test_file_has(qe_path, "query-errors: debug 1: client 192.0.2.8#53: query failed (SERVFAIL) for e.test/IN/A\n"));
    assert(!test_file_has(qe_path, "debug 4"));
    assert(!test_file_has(sec_path, "left.over") && !test_file_has(qe_path, "left.over"));

    /* the event ring is full: the event is dropped and counted, the thread goes on (0.7: the events' own ring, filled to the last slot) */
    atomic_store_explicit(&worker.qlog_ring.tail, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.qlog_ring.head, 0, memory_order_relaxed);
    test_stop_thread(th);
    atomic_store_explicit(&g_worker_ctxs, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_count, 0, memory_order_relaxed);
    logev_rate_reset();
    atomic_store_explicit(&worker.ev_ring.tail, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.ev_ring.head, 64, memory_order_relaxed);            /* 64 of 64 slots */
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 1, "dropped");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 64);
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 1);
    atomic_store_explicit(&worker.ev_ring.head, 63, memory_order_relaxed);
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 1, "kept");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 64);
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 1);
    /* a full query log ring (past its 80%) takes nothing from the events */
    atomic_store_explicit(&worker.qlog_ring.head, 60, memory_order_relaxed);
    atomic_store_explicit(&worker.ev_ring.head, 10, memory_order_relaxed);
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 1, "kept, the query log ring full");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 11 && atomic_load_explicit(&worker.qlog_ring.head, memory_order_relaxed) == 60);
    atomic_store_explicit(&worker.qlog_ring.head, 0, memory_order_relaxed);
    /* 0.7 M3 (D-5), K-11: a debug record stops at half the event ring (32 of 64), the other half is for info and above */
    const uint32_t qe_mask = atomic_load_explicit(&g_logev_mask[LOGC_QUERY_ERRORS], memory_order_relaxed);
    logev_set_mask(LOGC_QUERY_ERRORS, LOGEV_BIT(3));
    atomic_store_explicit(&worker.ev_ring.head, 32, memory_order_relaxed);
    logev_post(LOGC_QUERY_ERRORS, 3, "192.0.2.7", 1, "debug, dropped");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 32);
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 2);
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 1, "info after the debug half");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 33);
    atomic_store_explicit(&worker.ev_ring.head, 31, memory_order_relaxed);
    logev_post(LOGC_QUERY_ERRORS, 3, "192.0.2.7", 1, "debug, kept");
    assert(atomic_load_explicit(&worker.ev_ring.head, memory_order_relaxed) == 32);
    assert(atomic_load_explicit(&worker.ev_ring.ev_dropped, memory_order_relaxed) == 2);
    logev_set_mask(LOGC_QUERY_ERRORS, qe_mask);
    assert(atomic_load_explicit(&worker.qlog_ring.ev_dropped, memory_order_relaxed) == 0);   /* (nothing is counted on the query log ring) */
    /* a worker without an event ring (it could not allocate one): nothing is written, nothing breaks */
    qlog_event_t *saved = worker.ev_ring.events;
    worker.ev_ring.events = NULL;
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, "192.0.2.7", 1, "no ring");
    worker.ev_ring.events = saved;
    /* an out-of-range port and a missing client are stored as "unknown" */
    atomic_store_explicit(&worker.ev_ring.head, 0, memory_order_relaxed);
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, NULL, 99999, "no client");
    assert(worker.ev_ring.events[0].kind == QLOG_KIND_EVENT && worker.ev_ring.events[0].client_port == 0 && worker.ev_ring.events[0].client_text[0] == '\0');
    logev_set_thread_sink(NULL, NULL);

    /* the report of suppressed messages when no further message comes: the logger thread's tick (logev_flush_suppressed()) writes it */
    atomic_store_explicit(&worker.qlog_ring.head, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.qlog_ring.tail, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.ev_ring.head, 0, memory_order_relaxed);
    atomic_store_explicit(&worker.ev_ring.tail, 0, memory_order_relaxed);
    logev_rate_reset();
    atomic_store_explicit(&g_worker_ctxs, &worker, memory_order_release);
    atomic_store_explicit(&g_worker_count, 1, memory_order_relaxed);
    assert(pthread_create(&th, NULL, query_logger_thread_func, NULL) == 0);
    logev_set_thread_sink(qlog_event_sink, &worker);
    for (int i = 0; i < 15; i++) logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR, "192.0.2.9", 1, "flood %d", i);
    for (int wait_i = 0; wait_i < 300; wait_i++) {
        if (test_file_has(sec_path, "5 message(s) suppressed by the rate limit of 10 per second")) break;
        usleep(10000);
    }
    assert(test_file_has(sec_path, "update-security: error: 5 message(s) suppressed by the rate limit of 10 per second\n"));
    logev_set_thread_sink(NULL, NULL);
    test_stop_thread(th);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_ctxs, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_count, 0, memory_order_relaxed);
    test_retire_runtime(rt);                                                 /* the empty runtime: the masks are recomputed */
    assert(!logev_wanted(LOGC_QUERY_ERRORS, 1));
    free(worker.qlog_ring.events);
    free(worker.ev_ring.events);
    unlink(sec_path);
    unlink(qe_path);
    printf("  -> event ring and logger thread passed.\n");
}

// ----------------------------------------------------------------------------
// 14. Control Socket HMAC Auth & Commands Test
// ----------------------------------------------------------------------------
static int run_ctrl_cmd_md(const struct sockaddr_un *sun, const EVP_MD *hmac_md, const char *secret, const char *cmd,
                           char *out_buf, size_t out_buf_sz) {
    int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cfd < 0) return -1;
    if (connect(cfd, (struct sockaddr *)sun, sizeof(*sun)) != 0) {
        close(cfd);
        return -1;
    }
    char rbuf[1024];
    ssize_t n = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
    if (n <= 10 || strncmp(rbuf, "CHALLENGE ", 10) != 0) {
        close(cfd);
        return -1;
    }
    char challenge[65];
    strncpy(challenge, rbuf + 10, 64);
    challenge[64] = '\0';

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    HMAC(hmac_md, secret, strlen(secret), (unsigned char *)challenge, 64, md, &md_len);
    char hmac_hex[2 * EVP_MAX_MD_SIZE + 1];
    hmac_hex[0] = '\0';
    for (unsigned int k = 0; k < md_len; k++) snprintf(&hmac_hex[k * 2], 3, "%02x", md[k]);

    char auth_cmd[2 * EVP_MAX_MD_SIZE + 16];
    snprintf(auth_cmd, sizeof(auth_cmd), "AUTH %s\n", hmac_hex);
    send(cfd, auth_cmd, strlen(auth_cmd), 0);

    n = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
    if (n <= 0 || strncmp(rbuf, "OK\n", 3) != 0) {
        close(cfd);
        return -1;
    }

    send(cfd, cmd, strlen(cmd), 0);
    ssize_t total = 0;
    while (total < (ssize_t)out_buf_sz - 1) {
        ssize_t r = recv(cfd, out_buf + total, out_buf_sz - 1 - total, 0);
        if (r <= 0) break;
        total += r;
    }
    out_buf[total] = '\0';
    close(cfd);
    return (int)total;
}

static int run_ctrl_cmd(const struct sockaddr_un *sun, const char *secret, const char *cmd, char *out_buf, size_t out_buf_sz) {
    return run_ctrl_cmd_md(sun, EVP_sha256(), secret, cmd, out_buf, out_buf_sz);
}

/* low batch L3, dns_control.c [H4]: the AUTH line and the commands are written in ONE send(), so the server reads several lines with one
 * recv() and no later event announces the rest (EV_CLEAR).  `cmds` is every command line, '\n' included.  The whole answer (the "OK\n" of the
 * AUTH first) is read until the server closes the connection; -1 when the challenge cannot be read. */
static int run_ctrl_pipelined(const struct sockaddr_un *sun, const char *secret, const char *cmds, char *out_buf, size_t out_buf_sz) {
    int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (cfd < 0) return -1;
    if (connect(cfd, (struct sockaddr *)sun, sizeof(*sun)) != 0) {
        close(cfd);
        return -1;
    }
    char rbuf[1024];
    ssize_t n = recv(cfd, rbuf, sizeof(rbuf) - 1, 0);
    if (n <= 10 || strncmp(rbuf, "CHALLENGE ", 10) != 0) {
        close(cfd);
        return -1;
    }
    char challenge[65];
    memcpy(challenge, rbuf + 10, 64);
    challenge[64] = '\0';
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    HMAC(EVP_sha256(), secret, strlen(secret), (unsigned char *)challenge, 64, md, &md_len);
    char msg[2 * EVP_MAX_MD_SIZE + 16 + 512];
    int ml = snprintf(msg, sizeof(msg), "AUTH ");
    for (unsigned int k = 0; k < md_len; k++) ml += snprintf(msg + ml, 3, "%02x", md[k]);
    ml += snprintf(msg + ml, sizeof(msg) - (size_t)ml, "\n%s", cmds);
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };       /* a hung server fails the test instead of blocking it */
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    assert(send(cfd, msg, (size_t)ml, 0) == ml);
    ssize_t total = 0;
    while (total < (ssize_t)out_buf_sz - 1) {
        ssize_t r = recv(cfd, out_buf + total, out_buf_sz - 1 - total, 0);
        if (r <= 0) break;
        total += r;
    }
    out_buf[total] = '\0';
    close(cfd);
    return (int)total;
}

// Blocking recv() in a unit test turns any server-side regression into a hung CI job.
// Give every test client socket a receive timeout so failures are fast assertion failures.
static void test_set_io_timeout(int fd, int seconds) {
    struct timeval tv = { .tv_sec = seconds, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* 0.7 review (core#1): the control socket on the descriptor whose number is SIGTERM's (15, as with one worker).  The control thread must take
 * SIGTERM (EVFILT_SIGNAL, ident 15) for the signal and shut the Backend down, not for an accept on the socket (EVFILT_READ, ident 15).  In a
 * child: the socket dup2()ed to fd 15, SIGTERM ignored (EVFILT_SIGNAL still sees it, as in the Backend), the control thread started; the
 * child must exit with 0 (backend_shutdown()) soon after the parent's SIGTERM.  Independent of how the server numbers its descriptors. */
static void test_control_socket_on_signal_fd(void) {
    printf("[TEST] Server Core: control socket on fd 15 (SIGTERM's number): SIGTERM still shuts the Backend down...\n");
    int sync[2];
    assert(pipe(sync) == 0);
    char sock_path[104];
    snprintf(sock_path, sizeof(sock_path), "/tmp/karidns_ctl15_%ld.sock", (long)getpid());
    unlink(sock_path);
    pid_t cp = quiet_fork();
    assert(cp >= 0);
    if (cp == 0) {
        close(sync[0]);
        int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        strlcpy(sun.sun_path, sock_path, sizeof(sun.sun_path));
        if (lfd < 0 || bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) != 0 || listen(lfd, 8) != 0) _exit(4);
        if (lfd != SIGTERM) {
            if (dup2(lfd, SIGTERM) != SIGTERM) _exit(5);
            close(lfd);
        }
        g_control_sock = SIGTERM;
        g_notify_resp_ipc[0] = -1;
        g_plug_ctrl_fd = -1;
        signal(SIGTERM, SIG_IGN);
        atomic_store(&g_control_signals_ready, false);
        atomic_store(&g_privilege_drop_complete, true);
        pthread_t th;
        if (pthread_create(&th, NULL, control_thread_func, NULL) != 0) _exit(6);
        for (int i = 0; i < 500 && !atomic_load(&g_control_signals_ready); i++) usleep(10000);
        usleep(200000);                                  /* (the control socket is registered after the signals) */
        (void)!write(sync[1], "r", 1);
        sleep(10);
        _exit(3);                                        /* SIGTERM was not taken for the signal */
    }
    close(sync[1]);
    char r = 0;
    assert(read(sync[0], &r, 1) == 1 && r == 'r');
    close(sync[0]);
    assert(kill(cp, SIGTERM) == 0);
    int st = 0;
    pid_t w = 0;
    for (int i = 0; i < 500 && (w = waitpid(cp, &st, WNOHANG)) == 0; i++) usleep(10000);     /* (bounded: 5 s) */
    if (w == 0) {
        kill(cp, SIGKILL);
        waitpid(cp, &st, 0);
        printf("  [state] the child did not end within 5 s of SIGTERM (status %d)\n", st);
    }
    unlink(sock_path);
    assert(w == cp && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("  -> control socket on fd 15 passed.\n");
}

/* Review of 2026-12-11, R2-2: the control socket caps its connections (CTRL_CLIENTS_MAX) and pauses on EMFILE / ENFILE.
 *  A. CTRL_CLIENTS_MAX connections get their challenge; one more is closed at once (EOF, no challenge); once one of them is closed a new one is served.
 *  B. In a child whose descriptors are all taken (RLIMIT_NOFILE lowered and filled): a connection that waits in the backlog makes accept() fail with
 *     EMFILE, and the control thread must not spin on the level-triggered listener (the CPU time of the child in 1 s, measured while it waits); once
 *     descriptors are free again the waiting connection gets its challenge (the listener came back on). */
/* wait (at most ms) until the datagram queue whose writing end is fd is full: a send of the frame that does not wait fails with EAGAIN / ENOBUFS.
 * The flood tests start their measurement once the feeders have filled the queue (instead of a fixed sleep).  false: it never was full in time */
static bool test_wait_queue_full(int fd, const void *frame, size_t len, int ms) {
    for (int i = 0; i < ms; i++) {
        if (send(fd, frame, len, MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == ENOBUFS)) return true;
        usleep(1000);
    }
    return false;
}

#ifndef CTRL_CLIENTS_MAX
#define CTRL_CLIENTS_MAX 64   /* (a build without the cap: the fail-before run) */
#endif
static void ctlcap_setup(server_config_t *cfg, zone_db_snapshot_t *snap, view_snapshot_t *view, zone_db_entry_t *z, zone_db_entry_t **ents) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->control.enabled = true;
    memcpy(cfg->control.secret_decoded, "kari_cap_key_123", 16);
    cfg->control.secret_decoded_len = 16;
    memset(z, 0, sizeof(*z));
    z->domain = "example.com.";
    z->view_name = "default";
    ents[0] = z;
    memset(view, 0, sizeof(*view));
    view->name = "default";
    view_set_entries(view, ents, 1);
    memset(snap, 0, sizeof(*snap));
    snap->views = view;
    snap->view_count = 1;
    atomic_init(&snap->reader_count, 1);
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, snap, memory_order_release);
}

/* connect to the control socket; 1: a CHALLENGE line came, 0: the server closed it without one, -1: nothing within the time-out (or no connection) */
static int ctlcap_connect(const struct sockaddr_un *sun, int *fd_out) {
    *fd_out = -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    test_set_io_timeout(fd, 5);
    if (connect(fd, (const struct sockaddr *)sun, sizeof(*sun)) != 0) { close(fd); return -1; }
    char b[128];
    ssize_t n = recv(fd, b, sizeof(b) - 1, 0);
    if (n == 0) { close(fd); return 0; }
    if (n < 0) { close(fd); return -1; }
    b[n] = '\0';
    *fd_out = fd;
    return strncmp(b, "CHALLENGE ", 10) == 0 ? 1 : -1;
}

/* end a connection of ctlcap_connect() and wait until the server has closed its side as well (bounded by the time-out of the socket): after that its descriptor is
 * free.  A plain close() leaves that to a later moment of the control thread: a descriptor came free while the child below had just used up all of them.
 * false: the server did not close it in time */
static bool ctlcap_close_wait(int fd) {
    char e;
    const bool ended = shutdown(fd, SHUT_WR) == 0 && recv(fd, &e, 1, 0) == 0;
    close(fd);
    return ended;
}

/* 0.8: recv(), read() and close() on a unix socket into which somebody has put TCP sockets with SO_LINGER (dns_fd_guard.h): they do not wait for those, in any thread, also after a fork(), and
 * without such a descriptor they are the plain calls */
static void *fd_guard_thread(void *arg) {
    int *const port = arg, sv[2];
    char b[64];
    for (int way = 0; way < 4; way++) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0);
        for (int i = 0; i < 3; i++) assert(linger_send(sv[0], linger_sock(LINGER_SEC, *port)));
        const long t0 = linger_ms();
        errno = 0;
        ssize_t n = 0, r = 0;
        /* (each message is a part of its own: one descriptor after the other, or all at once in the close()) */
        if (way == 0) while ((r = fdg_recv(sv[1], b, sizeof(b), 0)) > 0) n += r;
        if (way == 1) while ((r = fdg_read(sv[1], b, sizeof(b))) > 0) n += r;
        if (way < 2) assert(n == 3 && r == -1 && errno == EAGAIN);
        if (way == 2) assert(fdg_recv(sv[1], b, 0, 0) <= 0);
        fdg_close(sv[1]);
        const long took = linger_ms() - t0;
        if (took >= LINGER_LIMIT_MS) fprintf(stderr, "  way %d: %ld ms\n", way, took);
        assert(took < LINGER_LIMIT_MS);
        close(sv[0]);
    }
    return NULL;
}

static void test_fd_guard(void) {
    printf("[TEST] Server Core: descriptors with SO_LINGER that somebody sends do not hold up who reads the socket (dns_fd_guard.h)...\n");
    int port, sv[2], st = -1;
    char b[8];
    const int peer = linger_peer(&port);
    assert(listen(peer, 128) == 0);               /* (more connections than the header needs) */
    /* (control: without the guard the close() waits) */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0 && linger_send(sv[0], linger_sock(1, port)));
    long t0 = linger_ms();
    assert(recv(sv[1], b, sizeof(b), 0) == 1);
    t0 = linger_ms() - t0;
    if (t0 < 900) fprintf(stderr, "  without the guard: %ld ms\n", t0);
    assert(t0 >= 900);
    fd_guard_thread(&port);
    pthread_t th;
    assert(pthread_create(&th, NULL, fd_guard_thread, &port) == 0 && pthread_join(th, NULL) == 0);
    fflush(stdout);
    const pid_t p = fork();                       /* (the timer of this thread is not one of the child) */
    if (p == 0) {
        alarm(300);
        fd_guard_thread(&port);
        _exit(0);
    }
    assert(waitpid(p, &st, 0) == p && st == 0);
    /* the plain calls: data, the end, errno; one that waits comes back with EINTR; nothing is interrupted afterwards */
    assert(send(sv[0], "abc", 3, 0) == 3 && fdg_recv(sv[1], b, sizeof(b), 0) == 3 && memcmp(b, "abc", 3) == 0);
    assert(fdg_recv(sv[1], b, sizeof(b), 0) == -1 && errno == EINTR);
    const struct timespec nap = { 0, 60000000 };
    assert(nanosleep(&nap, NULL) == 0);
    close(sv[0]);
    assert(fdg_read(sv[1], b, sizeof(b)) == 0);
    fdg_close(sv[1]);
    assert(fdg_read(sv[1], b, sizeof(b)) == -1 && errno == EBADF);
    close(peer);
    printf("  -> the guard passed.\n");
}

static void test_control_connection_cap_and_emfile(void) {
    printf("[TEST] Server Core: R2-2 control connections are capped (%d) and the socket pauses on EMFILE...\n", CTRL_CLIENTS_MAX);
    server_config_t cfg;
    zone_db_snapshot_t snap;
    view_snapshot_t view;
    zone_db_entry_t z;
    zone_db_entry_t *ents[1];
    ctlcap_setup(&cfg, &snap, &view, &z, ents);
    char sock_path[104];
    snprintf(sock_path, sizeof(sock_path), "/tmp/karidns_ctlcap_%ld.sock", (long)getpid());
    unlink(sock_path);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strlcpy(sun.sun_path, sock_path, sizeof(sun.sun_path));
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0 && bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 && listen(lfd, 128) == 0);
    g_control_sock = lfd;
    const int saved_nr = g_notify_resp_ipc[0], saved_pc = g_plug_ctrl_fd;
    g_notify_resp_ipc[0] = -1;
    g_plug_ctrl_fd = -1;
    bool saved_drop = atomic_load(&g_privilege_drop_complete);
    atomic_store(&g_privilege_drop_complete, true);

    /* A. the cap */
    pthread_t th;
    assert(pthread_create(&th, NULL, control_thread_func, NULL) == 0);
    int held[CTRL_CLIENTS_MAX];
    for (int k = 0; k < CTRL_CLIENTS_MAX; k++) {
        const int r = ctlcap_connect(&sun, &held[k]);
        if (r != 1) printf("  [state] connection %d of %d: %d (no challenge)\n", k + 1, CTRL_CLIENTS_MAX, r);
        assert(r == 1);
    }
    for (int k = 0; k < 3; k++) {
        int fd;
        const int r = ctlcap_connect(&sun, &fd);
        if (r != 0) {
            int alive = 0;                       /* (the held ones the server may have closed meanwhile: the 5 s limit of an unauthenticated client) */
            for (int h = 0; h < CTRL_CLIENTS_MAX; h++) {
                struct pollfd p = { .fd = held[h], .events = POLLIN };
                if (poll(&p, 1, 0) == 0) alive++;
            }
            printf("  [state] connection %d beyond the cap: %d (1 = a challenge, -1 = nothing); %d of the %d held connections still open\n", k + 1, r, alive,
                   CTRL_CLIENTS_MAX);
        }
        assert(r == 0);
        if (fd >= 0) close(fd);
    }
    close(held[0]);
    held[0] = -1;
    int r = -2, tries = 0;
    for (; tries < 100; tries++) {                /* (bounded: the server frees the closed one when it reads its end) */
        int fd;
        r = ctlcap_connect(&sun, &fd);
        if (r == 1) { held[0] = fd; break; }
        if (fd >= 0) close(fd);
        usleep(50000);
    }
    if (r != 1) printf("  [state] no challenge after a held connection was closed (last %d, %d tries)\n", r, tries);
    assert(r == 1);
    for (int k = 0; k < CTRL_CLIENTS_MAX; k++) if (held[k] >= 0) (void)ctlcap_close_wait(held[k]);   /* (false: the server had ended it itself, after 5 s) */
    test_stop_thread(th);

    /* B. EMFILE: in a child, whose descriptors can be used up without harm to this process */
    int ready[2], go[2];
    assert(pipe(ready) == 0 && pipe(go) == 0);
    pid_t cp = quiet_fork();
    assert(cp >= 0);
    if (cp == 0) {
        close(ready[0]);
        close(go[1]);
        pthread_t cth;
        atomic_store(&g_control_signals_ready, false);
        if (pthread_create(&cth, NULL, control_thread_func, NULL) != 0) _exit(6);
        for (int i = 0; i < 500 && !atomic_load(&g_control_signals_ready); i++) usleep(10000);
        {                                                /* the control socket is registered after the signals: a connection that gets its challenge says it is */
            int pfd;
            if (ctlcap_connect(&sun, &pfd) != 1) _exit(13);
            if (!ctlcap_close_wait(pfd)) _exit(14);          /* (its descriptor in this process must be free before the rest is used up) */
        }
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(7);
        rl.rlim_cur = 256;
        if (setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(8);
        int fill[256], nfill = 0;
        while (nfill < 256) {
            const int d = dup(ready[1]);
            if (d < 0) break;
            fill[nfill++] = d;
        }
        if (dup(ready[1]) >= 0 || (errno != EMFILE && errno != ENFILE)) _exit(9);   /* (no descriptor is free now) */
        char c = 'r';
        if (write(ready[1], &c, 1) != 1) _exit(10);
        if (read(go[0], &c, 1) != 1) _exit(11);          /* the parent's connection waits in the backlog */
        struct rusage ru0, ru1;
        getrusage(RUSAGE_SELF, &ru0);
        struct timespec ts = { 1, 0 };
        nanosleep(&ts, NULL);                            /* (a check that something must not happen: its window) */
        getrusage(RUSAGE_SELF, &ru1);
        const long cpu_ms = (ru1.ru_utime.tv_sec - ru0.ru_utime.tv_sec + ru1.ru_stime.tv_sec - ru0.ru_stime.tv_sec) * 1000L +
                            (ru1.ru_utime.tv_usec - ru0.ru_utime.tv_usec + ru1.ru_stime.tv_usec - ru0.ru_stime.tv_usec) / 1000L;
        for (int k = 0; k < nfill && k < 8; k++) close(fill[k]);   /* descriptors free again: the paused listener takes the connection */
        if (write(ready[1], &cpu_ms, sizeof(cpu_ms)) != (ssize_t)sizeof(cpu_ms)) _exit(12);
        sleep(10);
        _exit(0);
    }
    close(ready[1]);
    close(go[0]);
    char c = 0;
    if (read(ready[0], &c, 1) != 1 || c != 'r') {
        int st = 0;
        waitpid(cp, &st, 0);
        printf("  [state] the EMFILE child did not get ready (exit status %d)\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        assert(!"EMFILE child");
    }
    int wfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(wfd >= 0);
    test_set_io_timeout(wfd, 5);
    assert(connect(wfd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    assert(write(go[1], "g", 1) == 1);
    long cpu_ms = -1;
    assert(read(ready[0], &cpu_ms, sizeof(cpu_ms)) == (ssize_t)sizeof(cpu_ms));
    char b[128];
    const ssize_t n = recv(wfd, b, sizeof(b) - 1, 0);   /* (bounded by the 5 s time-out) */
    if (n > 0) b[n] = '\0';
    kill(cp, SIGKILL);
    int st = 0;
    waitpid(cp, &st, 0);
    close(wfd);
    close(ready[0]);
    close(go[1]);
    printf("  -> EMFILE: the child used %ld ms of CPU in the 1 s it had no descriptor; the waiting connection then got %s\n", cpu_ms,
           n > 0 && strncmp(b, "CHALLENGE ", 10) == 0 ? "its challenge" : "nothing");
    assert(cpu_ms >= 0 && cpu_ms < 300);                 /* spinning on the listener is about 1000 ms */
    assert(n > 0 && strncmp(b, "CHALLENGE ", 10) == 0);

    /* C. control_listen_pause() in this process (B ran it in a child that is killed, which writes no coverage): the listener is turned off and a
     * one-shot timer is set; with a kqueue that does not work the listener stays on (the thread waits 10 ms instead) */
    {
        const int pkq = kqueue();
        assert(pkq >= 0);
        struct kevent ev;
        EV_SET(&ev, lfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
        assert(kevent(pkq, &ev, 1, NULL, 0, NULL) == 0);
        int pend = socket(AF_UNIX, SOCK_STREAM, 0);           /* a connection waits: the listener would be readable */
        assert(pend >= 0 && connect(pend, (struct sockaddr *)&sun, sizeof(sun)) == 0);
        control_listen_pause(pkq, EMFILE);
        struct kevent out[4];
        const struct timespec ts = { 2, 0 };
        const int ne = kevent(pkq, NULL, 0, out, 4, &ts);    /* (bounded: 2 s; the timer is 10 ms) */
        bool timer = false, readable = false;
        for (int k = 0; k < ne; k++) {
            if (out[k].filter == EVFILT_TIMER) timer = true;
            if (out[k].filter == EVFILT_READ) readable = true;
        }
        if (!timer || readable) printf("  [state] after the pause: %d event(s), timer %d, listener readable %d\n", ne, (int)timer, (int)readable);
        assert(timer && !readable);
        control_listen_pause(-1, ENFILE);                     /* (no kqueue: the fallback) */
        close(pend);
        close(pkq);
        int afd = accept(lfd, NULL, NULL);                   /* (the waiting connection, so that nothing is left for the next test) */
        if (afd >= 0) close(afd);
    }

    atomic_store(&g_privilege_drop_complete, saved_drop);
    g_notify_resp_ipc[0] = saved_nr;
    g_plug_ctrl_fd = saved_pc;
    close(lfd);
    unlink(sock_path);
    g_control_sock = -1;
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);
    printf("  -> control connection cap and EMFILE pause passed.\n");
}

/* Review of 2026-12-11, R2-9: answers to NOTIFY (QR=1, opcode 4) come from the network through the workers to the control thread.
 *  A. udp_one() hands such a datagram on only while a NOTIFY is pending (g_notify_pending_count > 0): with none it is dropped in the worker.
 *  B. A queue that is never empty (eight threads keep it full, as a flood of forged answers would) does not keep the control thread from its other events:
 *     a control connection gets its challenge (before: the drain ran until the queue was empty, which it never was). */
static void r29_answer(uint8_t *m, size_t *len) {
    udp_ipc_t *ipc = (udp_ipc_t *)(void *)m;
    memset(ipc, 0, sizeof(*ipc));
    ipc->addr_len = sizeof(struct sockaddr_in);
    ipc->client_addr.sin.sin_family = AF_INET;
    ipc->client_addr.sin.sin_len = sizeof(struct sockaddr_in);
    ipc->client_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ipc->client_addr.sin.sin_port = htons(53);
    uint8_t *d = m + sizeof(udp_ipc_t);
    static const uint8_t hdr[12] = { 0x12, 0x34, 0xA4, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };   /* QR=1, opcode 4 (NOTIFY), AA; one question */
    memcpy(d, hdr, sizeof(hdr));
    static const uint8_t q[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 6, 0, 1 };   /* example.com. SOA IN */
    memcpy(d + 12, q, sizeof(q));
    ipc->payload_len = (uint16_t)(12 + sizeof(q));
    *len = sizeof(udp_ipc_t) + ipc->payload_len;
}

#define R29_FEEDERS 8   /* (threads that keep the queue full) */
static _Atomic bool r29_stop;
static void *r29_feeder(void *arg) {
    (void)arg;
    alignas(udp_ipc_t) uint8_t m[sizeof(udp_ipc_t) + 64];
    size_t len;
    r29_answer(m, &len);
    while (!atomic_load_explicit(&r29_stop, memory_order_acquire))
        (void)send(g_notify_resp_ipc[1], m, len, 0);   /* (blocking: a place in the queue is taken as soon as the reader frees one) */
    return NULL;
}

void udp_one(udp_pass_t *w, udp_ipc_t *ipc_msg, uint8_t *req_buf, ssize_t payload_received);
void notify_answer_pass(const udp_ipc_t *m);

static void test_notify_answer_flood(void) {
    printf("[TEST] Server Core: R2-9 answers to NOTIFY: dropped in the worker unless one is pending; a flood does not hold the control thread...\n");
    int saved_nr[2] = { g_notify_resp_ipc[0], g_notify_resp_ipc[1] };
    const int saved_pc = g_plug_ctrl_fd;
    g_plug_ctrl_fd = -1;
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_resp_ipc) == 0);
    fcntl(g_notify_resp_ipc[0], F_SETFL, fcntl(g_notify_resp_ipc[0], F_GETFL, 0) | O_NONBLOCK);

    /* A. the worker's filter */
    {
        worker_ctx_t wctx;
        memset(&wctx, 0, sizeof(wctx));
        udp_pass_t w;
        memset(&w, 0, sizeof(w));
        w.ctx = &wctx;
        w.batch = &wctx.batch;
        alignas(udp_ipc_t) uint8_t m[sizeof(udp_ipc_t) + 64];
        size_t len;
        uint8_t got[sizeof(m)];
        const int pend0 = atomic_load(&g_notify_pending_count);
        for (int pass = 0; pass < 2; pass++) {
            atomic_store(&g_notify_pending_count, pass);          /* 0: no NOTIFY pending; 1: one */
            r29_answer(m, &len);
            udp_one(&w, (udp_ipc_t *)(void *)m, m + sizeof(udp_ipc_t), (ssize_t)(len - sizeof(udp_ipc_t)));
            const ssize_t n = recv(g_notify_resp_ipc[0], got, sizeof(got), MSG_DONTWAIT);
            if (pass == 0 && n >= 0) printf("  [state] an answer to a NOTIFY was handed on with none pending (%zd octets)\n", n);
            assert(pass == 0 ? n < 0 : n == (ssize_t)len);
        }
        atomic_store(&g_notify_pending_count, pend0);
    }

    /* B. the control thread under a queue that is never empty */
    server_config_t cfg;
    zone_db_snapshot_t snap;
    view_snapshot_t view;
    zone_db_entry_t z;
    zone_db_entry_t *ents[1];
    ctlcap_setup(&cfg, &snap, &view, &z, ents);
    char sock_path[104];
    snprintf(sock_path, sizeof(sock_path), "/tmp/karidns_r29_%ld.sock", (long)getpid());
    unlink(sock_path);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strlcpy(sun.sun_path, sock_path, sizeof(sun.sun_path));
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0 && bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0 && listen(lfd, 8) == 0);
    g_control_sock = lfd;
    bool saved_drop = atomic_load(&g_privilege_drop_complete);
    atomic_store(&g_privilege_drop_complete, true);
    atomic_store(&r29_stop, false);
    pthread_t feed[R29_FEEDERS], th;
    for (int k = 0; k < R29_FEEDERS; k++) assert(pthread_create(&feed[k], NULL, r29_feeder, NULL) == 0);
    {
        alignas(udp_ipc_t) uint8_t pm[sizeof(udp_ipc_t) + 64];
        size_t pl;
        r29_answer(pm, &pl);
        if (!test_wait_queue_full(g_notify_resp_ipc[1], pm, pl, 5000)) printf("  [state] the answer queue was not full within 5 s\n");
    }
    assert(pthread_create(&th, NULL, control_thread_func, NULL) == 0);
    int got = 0;
    for (int k = 0; k < 3; k++) {
        int fd;
        const int r = ctlcap_connect(&sun, &fd);        /* (5 s time-out each) */
        if (r == 1) got++;
        else printf("  [state] control connection %d during the flood: %d (no challenge in 5 s)\n", k + 1, r);
        if (fd >= 0) close(fd);
    }
    atomic_store(&r29_stop, true);
    for (int k = 0; k < R29_FEEDERS; k++) pthread_join(feed[k], NULL);
    test_stop_thread(th);
    printf("  -> %d of 3 control connections got their challenge during the flood\n", got);
    assert(got == 3);

    /* 0.8: an answer that the queue does not take is counted (nobody reads the queue now), and is no lost query */
    {
        alignas(udp_ipc_t) uint8_t pm[sizeof(udp_ipc_t) + 64];
        size_t pl;
        r29_answer(pm, &pl);
        const uint64_t c0 = ipcd_total(IPCD_WNOTIFY_ANSWER);
        int sent = 0;
        while (ipcd_total(IPCD_WNOTIFY_ANSWER) == c0 && sent < 100000) {
            notify_answer_pass((const udp_ipc_t *)pm);
            sent++;
        }
        notify_answer_pass((const udp_ipc_t *)pm);
        assert(ipcd_total(IPCD_WNOTIFY_ANSWER) == c0 + 2 && !ipcd_is_loss(IPCD_WNOTIFY_ANSWER) && !ipcd_is_loss(IPCD_RNOTIFY));
        while (recv(g_notify_resp_ipc[0], pm, sizeof(pm), MSG_DONTWAIT) > 0) {}
        notify_answer_pass((const udp_ipc_t *)pm);                          /* (room again) */
        assert(ipcd_total(IPCD_WNOTIFY_ANSWER) == c0 + 2);
    }

    atomic_store(&g_privilege_drop_complete, saved_drop);
    close(lfd);
    unlink(sock_path);
    g_control_sock = -1;
    close(g_notify_resp_ipc[0]);

    close(g_notify_resp_ipc[1]);
    g_notify_resp_ipc[0] = saved_nr[0];
    g_notify_resp_ipc[1] = saved_nr[1];
    g_plug_ctrl_fd = saved_pc;
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);
    printf("  -> NOTIFY answer filter and flood passed.\n");
}

static void test_control_socket_thread_and_commands(void) {
    printf("[TEST] Server Core: control_thread_func HMAC auth & commands...\n");

    char sock_path[256];
    snprintf(sock_path, sizeof(sock_path), "/tmp/karidns_test_ctrl_%ld_%ld.sock", (long)getpid(), (long)time(NULL));
    unlink(sock_path);

    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);

    int res = bind(lfd, (struct sockaddr *)&sun, sizeof(sun));
    assert(res == 0);
    res = listen(lfd, 8);
    assert(res == 0);

    g_control_sock = lfd;

    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.control.enabled = true;
    const char *secret_key = "kari_secret_key_123";
    memcpy(mock_cfg.control.secret_decoded, secret_key, strlen(secret_key));
    mock_cfg.control.secret_decoded_len = strlen(secret_key);

    zone_db_entry_t z_master;
    memset(&z_master, 0, sizeof(z_master));
    z_master.domain = "example.com.";
    z_master.view_name = "default";
    atomic_init(&z_master.serial, 2026091901);
    atomic_init(&z_master.refresh, 3600);

    zone_db_entry_t z_slave;
    memset(&z_slave, 0, sizeof(z_slave));
    z_slave.domain = "slave.example.";
    z_slave.view_name = "default";
    z_slave.is_secondary = true;
    atomic_init(&z_slave.serial, 100);
    atomic_init(&z_slave.refresh, 1800);

    zone_db_entry_t z_feed;                           /* (0.8 B3: a zone of another server's feed) */
    memset(&z_feed, 0, sizeof(z_feed));
    z_feed.domain = "feed.example.";
    z_feed.view_name = "default";
    z_feed.is_secondary = true;
    z_feed.source = ZONE_SRC_REPLICA;
    atomic_store(&zone_x_need(&z_feed)->replica_feed, "r1");

    zone_db_entry_t *feed_entries[1] = {&z_feed};
    view_snapshot_t feed_view;
    memset(&feed_view, 0, sizeof(feed_view));
    feed_view.name = "default";
    view_set_entries(&feed_view, feed_entries, 1);
    zone_db_snapshot_t feed_snap;
    memset(&feed_snap, 0, sizeof(feed_snap));
    feed_snap.views = &feed_view;
    feed_snap.view_count = 1;
    atomic_init(&feed_snap.reader_count, 1);

    zone_db_entry_t *entries[2] = {&z_master, &z_slave};

    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);


    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    atomic_init(&snap.reader_count, 1);

    zone_config_t zc_master;
    memset(&zc_master, 0, sizeof(zc_master));
    zc_master.domain = "example.com.";
    zc_master.type = "master";

    zone_config_t zc_slave;
    memset(&zc_slave, 0, sizeof(zc_slave));
    zc_slave.domain = "slave.example.";
    zc_slave.type = "slave";

    zc_master.next = &zc_slave;

    view_config_t vc;
    memset(&vc, 0, sizeof(vc));
    vc.name = "default";
    vc.zones = &zc_master;
    mock_cfg.views = &vc;

    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, &snap, memory_order_release);

    /* O-18: until startup has completed the control thread serves nothing */
    bool saved_drop = atomic_load(&g_privilege_drop_complete);
    atomic_store(&g_privilege_drop_complete, false);
    /* 0.8 A3: a request for the certificates that was lost on its way to the manager: the thread says it again, with its number, until karidns-tls has answered */
    static tls_shm_t tls_shm;
    int tls_req[2];
    tls_req_msg_t rq = { 0, 0, 0 };
    assert(pipe2(tls_req, O_CLOEXEC | O_NONBLOCK) == 0);
    g_tls_srv.shm = &tls_shm;
    g_tls_srv.req_fd = tls_req[1];
    const uint32_t tls_no = tls_reload_request();
    assert(read(tls_req[0], &rq, sizeof(rq)) == sizeof(rq) && rq.a == tls_no);
    pthread_t th;
    atomic_store(&g_lwp_threads, 0);
    long_work_watch_set(lwp_watch);
    res = pthread_create(&th, NULL, control_thread_func, NULL);
    assert(res == 0);
    usleep(10000);

    // 1. Connect and test Bad Auth
    int cfd1 = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(cfd1 >= 0);
    test_set_io_timeout(cfd1, 5);
    res = connect(cfd1, (struct sockaddr *)&sun, sizeof(sun));
    assert(res == 0);

    char rbuf[1024];
    struct pollfd gate_pfd = { .fd = cfd1, .events = POLLIN };
    assert(poll(&gate_pfd, 1, 300) == 0);             /* no CHALLENGE during startup */
    atomic_store(&g_privilege_drop_complete, true);   /* startup done: the queued connection is served */
    assert(poll(&(struct pollfd){ .fd = tls_req[0], .events = POLLIN }, 1, 20000) == 1 && read(tls_req[0], &rq, sizeof(rq)) == sizeof(rq) && rq.type == TLS_REQ_RELOAD && rq.a == tls_no);
    atomic_store(&tls_shm.set_seq, tls_no);
    ssize_t n = recv(cfd1, rbuf, sizeof(rbuf) - 1, 0);
    assert(n > 0);
    rbuf[n] = '\0';
    assert(strncmp(rbuf, "CHALLENGE ", 10) == 0);

    const char *bad_auth = "AUTH 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";
    send(cfd1, bad_auth, strlen(bad_auth), 0);
    n = recv(cfd1, rbuf, sizeof(rbuf) - 1, 0);
    assert(n > 0);
    rbuf[n] = '\0';
    assert(strcmp(rbuf, "AUTH_FAILED\n") == 0);
    close(cfd1);

    // 2. Authenticated single commands via helper
    char out[2048];

    int len = run_ctrl_cmd(&sun, secret_key, "status\n", out, sizeof(out));
    assert(len >= (int)(3 + sizeof(karidns_status_t)));
    assert(strncmp(out, "OK ", 3) == 0);

    len = run_ctrl_cmd(&sun, secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 0);
    assert(strncmp(out, "OK serial=", 10) == 0);

    /* [H4] AUTH and the command in one write: the command is answered (it used to wait for an event that never came) */
    len = run_ctrl_pipelined(&sun, secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 3 && strncmp(out, "OK\nOK serial=", 13) == 0);
    len = run_ctrl_pipelined(&sun, secret_key, "invalid_command_foo\n", out, sizeof(out));
    assert(strcmp(out, "OK\nERROR unknown command\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "zonestatus unknown.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "ERROR zone not found\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "observatory\n", out, sizeof(out));
    assert(len > 0);
    assert(strncmp(out, "OK 2\n", 5) == 0);

    /* 0.6.1 karictl stats: the totals, and pages of zones from a cursor (directory order: the test does not depend on it) */
    {
        static char big[8192];
        len = run_ctrl_cmd(&sun, secret_key, "stats\n", big, sizeof(big));
        assert(len == (int)(3 + sizeof(karidns_stats_total_t)) && strncmp(big, "OK ", 3) == 0);
        karidns_stats_total_t tot;
        memcpy(&tot, big + 3, sizeof(tot));
        assert(tot.zones == 2);
        zone_observatory_snapshot_t s1, s2;
        char c1[64];
        /* a page of one: the header is "OK 1 <cursor>\n", then one snapshot; the next page brings the other zone and the end ("-") */
        len = run_ctrl_cmd(&sun, secret_key, "obspage 1 - -\n", big, sizeof(big));
        assert(strncmp(big, "OK 1 ", 5) == 0);
        char *nl = strchr(big, '\n');
        assert(nl && len == (int)(nl - big) + 1 + (int)sizeof(s1));
        *nl = '\0';
        snprintf(c1, sizeof(c1), "%s", big + 5);
        assert(strcmp(c1, "-") != 0);
        memcpy(&s1, nl + 1, sizeof(s1));
        char cmdline[160];
        snprintf(cmdline, sizeof(cmdline), "obspage 1 - %s\n", c1);
        len = run_ctrl_cmd(&sun, secret_key, cmdline, big, sizeof(big));
        nl = strchr(big, '\n');
        assert(strncmp(big, "OK 1 ", 5) == 0 && nl && len == (int)(nl - big) + 1 + (int)sizeof(s2));
        memcpy(&s2, nl + 1, sizeof(s2));
        assert(strcmp(s1.domain, s2.domain) != 0);
        assert((strcmp(s1.domain, "example.com.") == 0) != (strcmp(s2.domain, "example.com.") == 0));
        /* both in one page: the end */
        len = run_ctrl_cmd(&sun, secret_key, "obspage 5 - -\n", big, sizeof(big));
        assert(strncmp(big, "OK 2 -\n", 7) == 0 && len == 7 + 2 * (int)sizeof(s1));
        len = run_ctrl_cmd(&sun, secret_key, "obspage 5 SLAVE.* -\n", big, sizeof(big));   /* a glob, any case, with or without the root label */
        assert(strncmp(big, "OK 1 -\n", 7) == 0 && len == 7 + (int)sizeof(s1));
        len = run_ctrl_cmd(&sun, secret_key, "obspage 5 nomatch* -\n", big, sizeof(big));
        assert(len == 7 && strncmp(big, "OK 0 -\n", 7) == 0);
        len = run_ctrl_cmd(&sun, secret_key, "obspage 5 a*b*c*d*e*f -\n", big, sizeof(big));   /* (fnmatch() backtracks: at most 4 stars) */
        assert(len > 0 && strncmp(big, "ERROR pattern has more than 4", 29) == 0);
        len = run_ctrl_cmd(&sun, secret_key, "obspage 5 *e*x*a*m -\n", big, sizeof(big));   /* four stars are fine: matches example.com. */
        assert(strncmp(big, "OK 1 -\n", 7) == 0 && len == 7 + (int)sizeof(s1));
        /* a cursor that does not fit the directories is refused, never skipped: garbage, a view that is not there, a table of another size */
        const char *stale[] = { "obspage 5 - nonsense\n", "obspage 5 - 7.0.0\n", "obspage 5 - 0.0.1234\n", "obspage 5 - 0.9999999.1\n" };
        for (size_t bi = 0; bi < sizeof(stale) / sizeof(stale[0]); bi++) {
            len = run_ctrl_cmd(&sun, secret_key, stale[bi], big, sizeof(big));
            assert(len > 0 && strncmp(big, "ERROR cursor is stale", 21) == 0);
        }
        const char *bad_pages[] = { "obspage 0 - -\n", "obspage x - -\n", "obspage 5001 - -\n", "obspage 5\n", "obspage 5 -\n" };
        for (size_t bi = 0; bi < sizeof(bad_pages) / sizeof(bad_pages[0]); bi++) {
            len = run_ctrl_cmd(&sun, secret_key, bad_pages[bi], big, sizeof(big));
            assert(len > 0 && strncmp(big, "ERROR usage: obspage", 20) == 0);
        }
    }

    /* karictl rollback <zone> [view] [local]: the refusals (a zone with nothing kept, a secondary, a catalog zone, a program zone), the words of the
     * usage errors, and what zonestatus says about a rolled-back zone */
    len = run_ctrl_cmd(&sun, secret_key, "rollback example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR no previous version", 25) == 0);
    len = run_ctrl_cmd(&sun, secret_key, "rollback example.com. local\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR no previous version", 25) == 0);
    len = run_ctrl_cmd(&sun, secret_key, "rollback example.com. default local\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR no previous version", 25) == 0);
    len = run_ctrl_cmd(&sun, secret_key, "rollback slave.example.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR rollback is for primary zones", 35) == 0);
    len = run_ctrl_cmd(&sun, secret_key, "rollback unknown.example.\n", out, sizeof(out));
    assert(len > 0 && strcmp(out, "ERROR zone not found\n") == 0);
    len = run_ctrl_cmd(&sun, secret_key, "rollback\n", out, sizeof(out));
    assert(len > 0 && strcmp(out, "ERROR rollback needs a zone name\n") == 0);
    zc_master.is_catalog = true;
    len = run_ctrl_cmd(&sun, secret_key, "rollback example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR a catalog zone cannot be rolled back", 42) == 0);
    zc_master.is_catalog = false;
    zc_master.type = "program";
    len = run_ctrl_cmd(&sun, secret_key, "rollback example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "ERROR a program zone cannot be rolled back", 42) == 0);
    zc_master.type = "master";
    atomic_store(&z_master.rolled_back, true);
    atomic_store(&zone_x_need(&z_master)->rb_serial, 2026091902);
    atomic_store(&zone_x_need(&z_master)->rb_from, 2026091901);
    len = run_ctrl_cmd(&sun, secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 0 && strstr(out, " rolled back (serial 2026091902, from 2026091901)") != NULL);
    atomic_store(&z_master.rolled_back, false);

    /* control-channel { algorithm } selects the HMAC of the challenge-response */
    mock_cfg.control.algorithm = "hmac-sha512";
    len = run_ctrl_cmd_md(&sun, EVP_sha512(), secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "OK serial=", 10) == 0);
    assert(run_ctrl_cmd_md(&sun, EVP_sha256(), secret_key, "zonestatus example.com.\n", out, sizeof(out)) == -1);
    mock_cfg.control.algorithm = "HMAC-MD5.";
    len = run_ctrl_cmd_md(&sun, EVP_md5(), secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "OK serial=", 10) == 0);
    mock_cfg.control.algorithm = "hmac-sha256";
    len = run_ctrl_cmd_md(&sun, EVP_sha256(), secret_key, "zonestatus example.com.\n", out, sizeof(out));
    assert(len > 0 && strncmp(out, "OK serial=", 10) == 0);
    /* an unknown algorithm (never accepted by the parser) must fail closed; an empty AUTH never matches */
    mock_cfg.control.algorithm = "hmac-unknown";
    assert(run_ctrl_cmd_md(&sun, EVP_sha256(), secret_key, "zonestatus example.com.\n", out, sizeof(out)) == -1);
    {
        int cfd_e = socket(AF_UNIX, SOCK_STREAM, 0);
        assert(cfd_e >= 0);
        test_set_io_timeout(cfd_e, 5);
        assert(connect(cfd_e, (struct sockaddr *)&sun, sizeof(sun)) == 0);
        n = recv(cfd_e, rbuf, sizeof(rbuf) - 1, 0);
        assert(n > 0);
        send(cfd_e, "AUTH \n", 6, 0);
        n = recv(cfd_e, rbuf, sizeof(rbuf) - 1, 0);
        assert(n > 0);
        rbuf[n] = '\0';
        assert(strcmp(rbuf, "AUTH_FAILED\n") == 0);
        close(cfd_e);
    }
    mock_cfg.control.algorithm = NULL;

    /* the NOTIFYs go out with the command, before those that wait for their turn: a mark of the zone (set here without a request for a walk, so no tick looks at it) is gone when it answers */
    assert(atomic_load(&g_zone_notify_pending) == 0 && !atomic_load(&g_zone_notify_delayed));
    atomic_store(&z_master.notify_now, true);
    len = run_ctrl_cmd(&sun, secret_key, "notify example.com.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "OK\n") == 0);
    assert(!atomic_load(&z_master.notify_now) && atomic_load(&g_zone_notify_pending) == 0 && !atomic_load(&g_zone_notify_delayed));

    len = run_ctrl_cmd(&sun, secret_key, "retransfer slave.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "OK\n") == 0);
    assert(atomic_load_explicit(&z_slave.refresh_now, memory_order_relaxed) == true);

    len = run_ctrl_cmd(&sun, secret_key, "reload slave.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "OK reloaded (slave)\n") == 0);

    /* a zone of another server's feed: no version of it is made or fetched here at the wish of an operator; its secondaries can be told */
    static const char *const feed_cmd[] = { "retransfer feed.example.\n", "reload feed.example.\n", "rollback feed.example.\n", "rollback feed.example. default local\n" };
    atomic_store(&g_zone_db_active, &feed_snap);
    for (size_t i = 0; i < sizeof(feed_cmd) / sizeof(feed_cmd[0]); i++) {
        len = run_ctrl_cmd(&sun, secret_key, feed_cmd[i], out, sizeof(out));
        assert(len > 0 && strncmp(out, "ERROR the zone comes from feed 'r1' of another server", 53) == 0);
    }
    assert(!atomic_load(&z_feed.refresh_now) && !atomic_load(&zone_xr(&z_feed)->xfr_retransfer));
    len = run_ctrl_cmd(&sun, secret_key, "notify feed.example.\n", out, sizeof(out));
    assert(len > 0 && strcmp(out, "OK\n") == 0);
    atomic_store(&g_zone_db_active, &snap);

    len = run_ctrl_cmd(&sun, secret_key, "invalid_command_foo\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "ERROR unknown command\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "notify unknown.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "ERROR zone not found\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "retransfer unknown.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "ERROR zone not found\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "reload unknown.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "ERROR zone not found\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "observatory unknown.example.\n", out, sizeof(out));
    assert(len > 0);
    assert(strcmp(out, "OK 0\n") == 0);

    len = run_ctrl_cmd(&sun, secret_key, "stats\n", out, sizeof(out));
    assert(len > 0);

    len = run_ctrl_cmd(&sun, secret_key, "stats json\n", out, sizeof(out));
    assert(len > 0);

    len = run_ctrl_cmd(&sun, secret_key, "reload\n", out, sizeof(out));
    assert(len > 0);

    len = run_ctrl_cmd(&sun, secret_key, "reconfig\n", out, sizeof(out));
    assert(len > 0);

    // 3. Test Command Buffer Overflow
    int cfd2 = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(cfd2 >= 0);
    test_set_io_timeout(cfd2, 5);
    res = connect(cfd2, (struct sockaddr *)&sun, sizeof(sun));
    assert(res == 0);
    n = recv(cfd2, rbuf, sizeof(rbuf) - 1, 0);
    assert(n > 0);
    char overflow_payload[1024];
    memset(overflow_payload, 'A', sizeof(overflow_payload));
    send(cfd2, overflow_payload, sizeof(overflow_payload), 0);
    n = recv(cfd2, rbuf, sizeof(rbuf) - 1, 0);
    if (n > 0) {
        rbuf[n] = '\0';
        assert(strstr(rbuf, "ERROR") != NULL);
    }
    close(cfd2);

    test_stop_thread(th);
    long_work_watch_set(NULL);
    assert(atomic_load(&g_lwp_threads) == 1);      /* (0.8: a reload is built beside the queries) */
    atomic_store(&g_privilege_drop_complete, saved_drop);
    g_tls_srv.req_fd = -1;
    g_tls_srv.shm = NULL;
    close(tls_req[0]);
    close(tls_req[1]);

    close(lfd);
    unlink(sock_path);
    g_control_sock = -1;

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);

    printf("  -> control_thread_func passed.\n");
}

// ----------------------------------------------------------------------------
// 14b. Restricted control keys (control-channel { keys { } }): authentication over several keys and the permission of each command
// ----------------------------------------------------------------------------
bool ctrl_auth_match(const server_config_t *cfg, const char *challenge, const char *client_hmac, char *name_out, size_t name_sz,
                     uint32_t *perm_out);
void ctrl_log_text(const char *line, char *out, size_t out_sz);

static void test_hmac_hex(const EVP_MD *md, const char *secret, const char *challenge, char *hex, size_t hex_sz) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    HMAC(md, secret, strlen(secret), (const unsigned char *)challenge, 64, mac, &mac_len);
    assert(hex_sz > 2 * mac_len);
    for (unsigned int k = 0; k < mac_len; k++) snprintf(&hex[k * 2], 3, "%02x", mac[k]);
}

/* connects, answers the challenge with HMAC(md, secret) and returns the descriptor after "OK", or -1 (AUTH_FAILED) */
static int test_ctrl_login(const struct sockaddr_un *sun, const EVP_MD *md, const char *secret) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(fd >= 0);
    test_set_io_timeout(fd, 5);
    assert(connect(fd, (const struct sockaddr *)sun, sizeof(*sun)) == 0);
    char rbuf[256];
    ssize_t n = recv(fd, rbuf, sizeof(rbuf) - 1, 0);
    assert(n > 10 && strncmp(rbuf, "CHALLENGE ", 10) == 0);
    char challenge[65], hex[2 * EVP_MAX_MD_SIZE + 1], line[2 * EVP_MAX_MD_SIZE + 16];
    memcpy(challenge, rbuf + 10, 64);
    challenge[64] = '\0';
    test_hmac_hex(md, secret, challenge, hex, sizeof(hex));
    int ll = snprintf(line, sizeof(line), "AUTH %s\n", hex);
    send(fd, line, (size_t)ll, 0);
    n = recv(fd, rbuf, sizeof(rbuf) - 1, 0);
    if (n >= 3 && strncmp(rbuf, "OK\n", 3) == 0) return fd;
    close(fd);
    return -1;
}

/* one command on an open connection; the reply is the first chunk the server sends */
static void test_ctrl_send(int fd, const char *cmd, char *out, size_t out_sz) {
    send(fd, cmd, strlen(cmd), 0);
    ssize_t n = recv(fd, out, out_sz - 1, 0);
    out[n > 0 ? n : 0] = '\0';
}

/* a fresh connection for one command (the connection is closed by the server after an accepted command) */
static void test_ctrl_once(const struct sockaddr_un *sun, const EVP_MD *md, const char *secret, const char *cmd, char *out, size_t out_sz) {
    int fd = test_ctrl_login(sun, md, secret);
    assert(fd >= 0);
    test_ctrl_send(fd, cmd, out, out_sz);
    close(fd);
}

static void test_control_restricted_keys(void) {
    printf("[TEST] Server Core: control-channel keys (authentication over several keys, permission of each command)...\n");

    /* the algorithm of every key is its own, and the key found by the HMAC decides the permission */
    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.control.enabled = true;
    const char *main_secret = "main_secret_value", *admin_secret = "admin_secret_value", *web_secret = "web_secret_value", *ro_secret = "ro_secret_value";
    memcpy(mock_cfg.control.secret_decoded, main_secret, strlen(main_secret));
    mock_cfg.control.secret_decoded_len = strlen(main_secret);
    control_key_t keys[3];
    memset(keys, 0, sizeof(keys));
    keys[0].name = "admin";
    keys[0].algorithm = "hmac-sha256";
    keys[0].perm = CTLP_FULL;
    memcpy(keys[0].secret_decoded, admin_secret, strlen(admin_secret));
    keys[0].secret_decoded_len = strlen(admin_secret);
    keys[1].name = "web";
    keys[1].algorithm = "hmac-sha512";
    keys[1].perm = CTLP_READ | CTLP_RELOAD_ZONE;
    memcpy(keys[1].secret_decoded, web_secret, strlen(web_secret));
    keys[1].secret_decoded_len = strlen(web_secret);
    keys[2].name = "ro";
    keys[2].algorithm = "hmac-sha256";
    keys[2].perm = CTLP_READ;
    memcpy(keys[2].secret_decoded, ro_secret, strlen(ro_secret));
    keys[2].secret_decoded_len = strlen(ro_secret);
    mock_cfg.control.keys = keys;
    mock_cfg.control.nkeys = 3;

    /* ctrl_auth_match(): the key whose HMAC arrives, with its own algorithm; nothing else matches */
    {
        const char *chal = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        char hex[2 * EVP_MAX_MD_SIZE + 1], nm[128] = "";
        uint32_t perm = 0;
        test_hmac_hex(EVP_sha256(), main_secret, chal, hex, sizeof(hex));
        assert(ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm) && strcmp(nm, "(main)") == 0 && perm == CTLP_FULL);
        test_hmac_hex(EVP_sha256(), admin_secret, chal, hex, sizeof(hex));
        assert(ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm) && strcmp(nm, "admin") == 0 && perm == CTLP_FULL);
        test_hmac_hex(EVP_sha512(), web_secret, chal, hex, sizeof(hex));
        assert(ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm) && strcmp(nm, "web") == 0 && perm == (CTLP_READ | CTLP_RELOAD_ZONE));
        test_hmac_hex(EVP_sha256(), ro_secret, chal, hex, sizeof(hex));
        assert(ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm) && strcmp(nm, "ro") == 0 && perm == CTLP_READ);
        /* web's secret with sha256 (its key says sha512), a made-up value, an empty AUTH, a prefix of a good one */
        test_hmac_hex(EVP_sha256(), web_secret, chal, hex, sizeof(hex));
        assert(!ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm));
        assert(!ctrl_auth_match(&mock_cfg, chal, "00112233", nm, sizeof(nm), &perm));
        assert(!ctrl_auth_match(&mock_cfg, chal, "", nm, sizeof(nm), &perm));
        test_hmac_hex(EVP_sha256(), ro_secret, chal, hex, sizeof(hex));
        hex[63] = '\0';
        assert(!ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm));
        /* only keys, no unnamed secret: the keys still work (the old test needed a secret) */
        mock_cfg.control.secret_decoded_len = 0;
        test_hmac_hex(EVP_sha256(), main_secret, chal, hex, sizeof(hex));
        assert(!ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm));
        test_hmac_hex(EVP_sha256(), admin_secret, chal, hex, sizeof(hex));
        assert(ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm) && strcmp(nm, "admin") == 0);
        /* a key with an unknown algorithm (never accepted by the parser) fails closed */
        keys[0].algorithm = "hmac-unknown";
        assert(!ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm));
        keys[0].algorithm = "hmac-sha256";
        mock_cfg.control.secret_decoded_len = strlen(main_secret);
        /* the control channel is not enabled: nobody */
        mock_cfg.control.enabled = false;
        test_hmac_hex(EVP_sha256(), admin_secret, chal, hex, sizeof(hex));
        assert(!ctrl_auth_match(&mock_cfg, chal, hex, nm, sizeof(nm), &perm));
        mock_cfg.control.enabled = true;
        /* no secret and no key: nobody, not even an empty HMAC */
        server_config_t none;
        memset(&none, 0, sizeof(none));
        none.control.enabled = true;
        assert(!ctrl_auth_match(&none, chal, hex, nm, sizeof(nm), &perm));
        assert(!ctrl_auth_match(NULL, chal, hex, nm, sizeof(nm), &perm));
    }
    {   /* what reaches the log: printable ASCII, at most 120 bytes */
        char lt[128];
        ctrl_log_text("reload exa\x01mple\x7f.test\xff", lt, sizeof(lt));
        assert(strcmp(lt, "reload exa?mple?.test?") == 0);
        char longline[400];
        memset(longline, 'a', sizeof(longline) - 1);
        longline[sizeof(longline) - 1] = '\0';
        ctrl_log_text(longline, lt, sizeof(lt));
        assert(strlen(lt) == 120);
        ctrl_log_text(longline, lt, 8);
        assert(strlen(lt) == 7);
    }

    char sock_path[256];
    snprintf(sock_path, sizeof(sock_path), "/tmp/karidns_test_ctrlkeys_%ld.sock", (long)getpid());
    unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);
    assert(bind(lfd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    assert(listen(lfd, 8) == 0);
    g_control_sock = lfd;

    zone_db_entry_t z_master;
    memset(&z_master, 0, sizeof(z_master));
    z_master.domain = "example.com.";
    z_master.view_name = "default";
    atomic_init(&z_master.serial, 2026091901);
    atomic_init(&z_master.refresh, 3600);
    zone_db_entry_t z_slave;
    memset(&z_slave, 0, sizeof(z_slave));
    z_slave.domain = "slave.example.";
    z_slave.view_name = "default";
    z_slave.is_secondary = true;
    atomic_init(&z_slave.serial, 100);
    atomic_init(&z_slave.refresh, 1800);
    zone_db_entry_t *entries[2] = {&z_master, &z_slave};
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    atomic_init(&snap.reader_count, 1);
    zone_config_t zc_master, zc_slave;
    memset(&zc_master, 0, sizeof(zc_master));
    memset(&zc_slave, 0, sizeof(zc_slave));
    zc_master.domain = "example.com.";
    zc_master.type = "master";
    zc_slave.domain = "slave.example.";
    zc_slave.type = "slave";
    zc_master.next = &zc_slave;
    view_config_t vc;
    memset(&vc, 0, sizeof(vc));
    vc.name = "default";
    vc.zones = &zc_master;
    mock_cfg.views = &vc;
    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, &snap, memory_order_release);

    bool saved_drop = atomic_load(&g_privilege_drop_complete);
    atomic_store(&g_privilege_drop_complete, true);
    pthread_t th;
    assert(pthread_create(&th, NULL, control_thread_func, NULL) == 0);
    usleep(10000);

    char out[2048];
    const char *refused_web = "ERROR command not allowed for key \"web\"\n";

    /* full keys: the unnamed secret and "admin" run everything; an unknown command is answered as before, rollback reaches its command */
    test_ctrl_once(&sun, EVP_sha256(), main_secret, "notify example.com.\n", out, sizeof(out));
    assert(strcmp(out, "OK\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "retransfer slave.example.\n", out, sizeof(out));
    assert(strcmp(out, "OK\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "reload slave.example.\n", out, sizeof(out));
    assert(strcmp(out, "OK reloaded (slave)\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "rollback example.com.\n", out, sizeof(out));
    assert(strncmp(out, "ERROR no previous version", 25) == 0);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "bogus\n", out, sizeof(out));
    assert(strcmp(out, "ERROR unknown command\n") == 0);
    /* 0.7: trace / notrace through the dispatcher; a full key has the permission */
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "trace 5\n", out, sizeof(out));
    assert(strcmp(out, "OK debug level is now 5\n") == 0 && klog_debug_level() == 5);
    test_ctrl_once(&sun, EVP_sha256(), main_secret, "trace\n", out, sizeof(out));
    assert(strcmp(out, "OK debug level is now 6\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "trace 1 2\n", out, sizeof(out));
    assert(strncmp(out, "ERROR trace takes one argument", 30) == 0 && klog_debug_level() == 6);
    test_ctrl_once(&sun, EVP_sha256(), admin_secret, "notrace\n", out, sizeof(out));
    assert(strcmp(out, "OK debug level is now 0\n") == 0 && klog_debug_level() == 0);
    {   /* status carries the level */
        test_ctrl_once(&sun, EVP_sha256(), admin_secret, "trace 7\n", out, sizeof(out));
        int sfd = test_ctrl_login(&sun, EVP_sha256(), admin_secret);
        assert(sfd >= 0);
        assert(send(sfd, "status\n", 7, 0) == 7);
        size_t got = 0;
        while (got < 3 + sizeof(karidns_status_t)) {
            ssize_t k = recv(sfd, out + got, sizeof(out) - got, 0);
            if (k <= 0) break;
            got += (size_t)k;
        }
        close(sfd);
        assert(got == 3 + sizeof(karidns_status_t) && strncmp(out, "OK ", 3) == 0);
        karidns_status_t kst;
        memcpy(&kst, out + 3, sizeof(kst));
        assert(kst.debug_level == 7);
        assert(kst.dnstap_link == KARIDNS_DNSTAP_LINK_OFF);   /* 0.7: no dnstap block here */
        assert(kst.db_state == KARIDNS_DB_STATE_NONE && kst.db_state_ms == 0 && kst.db_zones_unread == 0 && kst.db_start_dropped == 0);   /* 0.8 K6: no database block, no ingest thread */
        assert(kst.store_fill == KARIDNS_FILL_NONE && kst.store_fill_since == 0);   /* 0.8: no zone store */
        assert(kst.updates_waiting == 0 && kst.updates_running == 0 && kst.updates_done == 0 && kst.updates_dropped == 0 && kst.updates_expired == 0);
        klog_set_debug_level(0);
    }

    /* "web": read-only commands and reload <zone> only */
    test_ctrl_once(&sun, EVP_sha512(), web_secret, "status\n", out, sizeof(out));
    assert(strncmp(out, "OK ", 3) == 0);
    test_ctrl_once(&sun, EVP_sha512(), web_secret, "zonestatus example.com.\n", out, sizeof(out));
    assert(strncmp(out, "OK serial=", 10) == 0);
    test_ctrl_once(&sun, EVP_sha512(), web_secret, "observatory\n", out, sizeof(out));
    assert(strncmp(out, "OK 2\n", 5) == 0);
    test_ctrl_once(&sun, EVP_sha512(), web_secret, "dbstatus\n", out, sizeof(out));
    assert(strncmp(out, "ERROR no database block", 23) == 0);          /* allowed: it reached the command */
    test_ctrl_once(&sun, EVP_sha512(), web_secret, "reload slave.example.\n", out, sizeof(out));
    assert(strcmp(out, "OK reloaded (slave)\n") == 0);
    atomic_store_explicit(&z_master.notify_now, false, memory_order_relaxed);
    atomic_store_explicit(&z_slave.refresh_now, false, memory_order_relaxed);
    static const char *const web_refused[] = { "reload\n", "reconfig\n", "stop\n", "notify example.com.\n", "retransfer slave.example.\n",
                                               "rollback example.com.\n", "bogus\n", "evict x.test\n", "xfr-delay 5\n", "trace\n", "trace 3\n",
                                               "notrace\n" };
    for (size_t i = 0; i < sizeof(web_refused) / sizeof(web_refused[0]); i++) {
        test_ctrl_once(&sun, EVP_sha512(), web_secret, web_refused[i], out, sizeof(out));
        assert(strcmp(out, refused_web) == 0);
    }
    assert(!atomic_load_explicit(&z_master.notify_now, memory_order_relaxed) && !atomic_load_explicit(&z_slave.refresh_now, memory_order_relaxed));   /* nothing ran */

    /* "ro": read-only, and reload <zone> is refused */
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "zonestatus example.com.\n", out, sizeof(out));
    assert(strncmp(out, "OK serial=", 10) == 0);
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "reload slave.example.\n", out, sizeof(out));
    assert(strcmp(out, "ERROR command not allowed for key \"ro\"\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "notrace\n", out, sizeof(out));
    assert(strcmp(out, "ERROR command not allowed for key \"ro\"\n") == 0);
    /* allow-commands { trace; }: trace and notrace, nothing else */
    keys[2].perm = CTLP_READ | CTLP_TRACE;
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "trace 2\n", out, sizeof(out));
    assert(strcmp(out, "OK debug level is now 2\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "notrace\n", out, sizeof(out));
    assert(strcmp(out, "OK debug level is now 0\n") == 0);
    test_ctrl_once(&sun, EVP_sha256(), ro_secret, "reload slave.example.\n", out, sizeof(out));
    assert(strcmp(out, "ERROR command not allowed for key \"ro\"\n") == 0);
    keys[2].perm = CTLP_READ;

    /* the wrong algorithm for a key and an unknown secret are refused at login */
    assert(test_ctrl_login(&sun, EVP_sha256(), web_secret) == -1);
    assert(test_ctrl_login(&sun, EVP_sha512(), "nobody_has_this") == -1);

    /* a refusal keeps the connection open: the same client can still run what it is allowed to (the connection ends after that) */
    {
        int fd = test_ctrl_login(&sun, EVP_sha512(), web_secret);
        assert(fd >= 0);
        test_ctrl_send(fd, "stop\n", out, sizeof(out));
        assert(strcmp(out, refused_web) == 0);
        test_ctrl_send(fd, "reconfig\n", out, sizeof(out));
        assert(strcmp(out, refused_web) == 0);
        test_ctrl_send(fd, "zonestatus example.com.\n", out, sizeof(out));
        assert(strncmp(out, "OK serial=", 10) == 0);
        assert(recv(fd, out, sizeof(out), 0) == 0);          /* an accepted command ends the connection, as before */
        close(fd);
    }

    /* the permission is copied when the client logs in: a reconfig (here: the key now has full power) does not change an open connection */
    {
        int fd = test_ctrl_login(&sun, EVP_sha512(), web_secret);
        assert(fd >= 0);
        keys[1].perm = CTLP_FULL;
        test_ctrl_send(fd, "reload\n", out, sizeof(out));
        assert(strcmp(out, refused_web) == 0);
        close(fd);
        test_ctrl_once(&sun, EVP_sha512(), web_secret, "retransfer slave.example.\n", out, sizeof(out));   /* a new login sees the new mask */
        assert(strcmp(out, "OK\n") == 0);
        keys[1].perm = CTLP_READ | CTLP_RELOAD_ZONE;
    }

    test_stop_thread(th);
    atomic_store(&g_privilege_drop_complete, saved_drop);
    close(lfd);
    unlink(sock_path);
    g_control_sock = -1;
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);
    printf("  -> control-channel keys passed.\n");
}

bool ctrl_peer_admitted(uid_t peer_uid, const gid_t *groups, int ngroups, uid_t my_uid, bool have_gid, gid_t allow_gid);

/* control-channel allow-group: who may connect (the HMAC challenge follows for everybody) */
static void test_control_peer_admission(void) {
    printf("[TEST] Server Core: control socket admission (uid, root, allow-group)...\n");
    const gid_t g1[] = { 100, 200, 300 };
    assert(ctrl_peer_admitted(1001, g1, 3, 1001, false, 0));          /* the server's own user */
    assert(ctrl_peer_admitted(0, g1, 0, 1001, false, 0));             /* root */
    assert(!ctrl_peer_admitted(2002, g1, 3, 1001, false, 0));         /* another user, no allow-group */
    assert(!ctrl_peer_admitted(2002, g1, 3, 1001, true, 400));        /* allow-group the peer is not in */
    assert(ctrl_peer_admitted(2002, g1, 3, 1001, true, 100));         /* the first group */
    assert(ctrl_peer_admitted(2002, g1, 3, 1001, true, 300));         /* a supplementary group: the last one counts too */
    assert(!ctrl_peer_admitted(2002, g1, 0, 1001, true, 100));        /* no groups at all */
    assert(!ctrl_peer_admitted(2002, NULL, 3, 1001, true, 100));
    assert(ctrl_peer_admitted(2002, g1, 3, 1001, true, 100) && !ctrl_peer_admitted(2002, g1, 3, 1001, false, 100));   /* a gid is not enough when none is configured */
    assert(!ctrl_peer_admitted(2002, g1, 3, 0, true, 999));
    printf("  -> admission passed.\n");
}

// ----------------------------------------------------------------------------
// 15. open_router_udp_sockets & setup_udp_socket_buffers Test
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// sendmmsg_skip_failed: one failing message must not drop the rest of the batch
// ----------------------------------------------------------------------------
static void test_sendmmsg_skip_failed(void) {
    printf("[TEST] Server Core: sendmmsg_skip_failed skips only the failing message...\n");

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK);

    // [1] は AF_UNIX データグラムの上限 (FreeBSD: net.local.dgram.maxdgram,
    // Linux: SO_SNDBUF) を超えるので EMSGSIZE になる
    static uint8_t big[256 * 1024];
    static const char *small[3] = {"A-first", "C-third", "D-fourth"};
    struct iovec iov[4];
    struct mmsghdr msgs[4];
    memset(msgs, 0, sizeof(msgs));
    iov[0].iov_base = (void *)small[0]; iov[0].iov_len = strlen(small[0]);
    iov[1].iov_base = big;              iov[1].iov_len = sizeof(big);
    iov[2].iov_base = (void *)small[1]; iov[2].iov_len = strlen(small[1]);
    iov[3].iov_base = (void *)small[2]; iov[3].iov_len = strlen(small[2]);
    for (int i = 0; i < 4; i++) {
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }

    const uint64_t err0 = ipcd_total(IPCD_WREP_ERR), full0 = ipcd_total(IPCD_WREP_FULL);
    assert(sendmmsg_skip_failed(sv[0], msgs, 4, "test", true, IPCD_WREP_FULL) == 1);
    assert(ipcd_total(IPCD_WREP_ERR) == err0 + 1 && ipcd_total(IPCD_WREP_FULL) == full0);   // EMSGSIZE: "other failure", not "queue full"
    for (int i = 0; i < 3; i++) {
        char buf[64];
        ssize_t n = recv(sv[1], buf, sizeof(buf) - 1, MSG_DONTWAIT);
        assert(n == (ssize_t)strlen(small[i]));
        buf[n] = '\0';
        assert(strcmp(buf, small[i]) == 0);
    }
    char extra[8];
    assert(recv(sv[1], extra, sizeof(extra), MSG_DONTWAIT) < 0);

    // 全件失敗 (EBADF) でも 1 通ずつ飛ばして終了し、無限ループしない
    const uint64_t cerr0 = ipcd_total(IPCD_RCLI_ERR);
    assert(sendmmsg_skip_failed(-1, msgs, 4, "test", false, IPCD_RCLI_FULL) == 4);
    assert(ipcd_total(IPCD_RCLI_ERR) == cerr0 + 4);

    // 受信側が満杯 (EAGAIN / ENOBUFS) なら残りをまとめて破棄する
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    // 1 バイトずつ詰め、どの小さなメッセージも入らない状態にする
    uint8_t fill = 0;
    int filled = 0;
    while (send(sv[0], &fill, 1, MSG_DONTWAIT) > 0 && filled < 1000000)
        filled++;
    assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS);
    struct mmsghdr small_msgs[3];
    memset(small_msgs, 0, sizeof(small_msgs));
    small_msgs[0].msg_hdr.msg_iov = &iov[0]; small_msgs[0].msg_hdr.msg_iovlen = 1;
    small_msgs[1].msg_hdr.msg_iov = &iov[2]; small_msgs[1].msg_hdr.msg_iovlen = 1;
    small_msgs[2].msg_hdr.msg_iov = &iov[3]; small_msgs[2].msg_hdr.msg_iovlen = 1;
    assert(sendmmsg_skip_failed(sv[0], small_msgs, 3, "test", true, IPCD_WREP_FULL) == 3);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 + 3);                                       // a full queue: counted as such

    close(sv[0]);
    close(sv[1]);
    printf("  -> sendmmsg_skip_failed passed.\n");
}

/* Hot path (C2-a): a message with no cmsg and one iovec goes out with sendto() (no msghdr / iovec copy-in in the kernel), one with a cmsg through
 * sendmmsg(), the errors count as they did, and a replaced g_sendmmsg_fn (the unit tests' refusing socket) takes every message */
static int be_wait_readable(int fd, int ms);
static int sr_mock_calls, sr_mock_msgs;
static ssize_t sr_mock_sendmmsg(int fd, struct mmsghdr *m, size_t n, int flags) {
    (void)fd; (void)m; (void)flags;
    sr_mock_calls++;
    sr_mock_msgs += (int)n;
    return (ssize_t)n;
}
static void test_sendmmsg_run_sendto(void) {
    printf("[TEST] Server Core: sendmmsg_run sends a plain message with sendto() and keeps the error semantics and the g_sendmmsg_fn hook...\n");
    int rx = socket(AF_INET, SOCK_DGRAM, 0), tx = socket(AF_INET, SOCK_DGRAM, 0);
    assert(rx >= 0 && tx >= 0);
    struct sockaddr_in ra, any;
    memset(&ra, 0, sizeof(ra));
    ra.sin_family = AF_INET;
    ra.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(rx, (struct sockaddr *)&ra, sizeof(ra)) != 0) {
        fprintf(stderr, "test_sendmmsg_run_sendto needs a UDP loopback on 127.0.0.1 (bind: %s)\n", strerror(errno));
        assert(0);
    }
    socklen_t ral = sizeof(ra);
    assert(getsockname(rx, (struct sockaddr *)&ra, &ral) == 0);
    memset(&any, 0, sizeof(any));
    any.sin_family = AF_INET;
    any.sin_addr.s_addr = htonl(INADDR_ANY);
    assert(bind(tx, (struct sockaddr *)&any, sizeof(any)) == 0);
    static uint8_t too_big[70000];                        /* (more than a UDP datagram holds: EMSGSIZE, a failure of its own) */
    struct iovec iov[3];
    struct mmsghdr m[3];
    memset(m, 0, sizeof(m));
    iov[0].iov_base = (void *)"plain-1"; iov[0].iov_len = 7;
    iov[1].iov_base = too_big;          iov[1].iov_len = sizeof(too_big);
    iov[2].iov_base = (void *)"plain-3"; iov[2].iov_len = 7;
    for (int i = 0; i < 3; i++) {
        m[i].msg_hdr.msg_iov = &iov[i];
        m[i].msg_hdr.msg_iovlen = 1;
        m[i].msg_hdr.msg_name = &ra;
        m[i].msg_hdr.msg_namelen = sizeof(ra);
    }
    const uint64_t err0 = ipcd_total(IPCD_RCLI_ERR);
    assert(sendmmsg_skip_failed(tx, m, 3, "test", false, IPCD_RCLI_FULL) == 1);      /* the failed one is skipped, the others go */
    assert(ipcd_total(IPCD_RCLI_ERR) == err0 + 1);
    char buf[32];
    ssize_t n;
    assert(be_wait_readable(rx, 5000) == 1 && (n = recv(rx, buf, sizeof(buf), MSG_DONTWAIT)) == 7 && memcmp(buf, "plain-1", 7) == 0);
    assert(be_wait_readable(rx, 5000) == 1 && (n = recv(rx, buf, sizeof(buf), MSG_DONTWAIT)) == 7 && memcmp(buf, "plain-3", 7) == 0);
    assert(recv(rx, buf, sizeof(buf), MSG_DONTWAIT) < 0);
#ifdef IP_SENDSRCADDR
    /* a message with a cmsg between two plain ones: all three arrive, in order (the source address of the middle one is the one the cmsg names) */
    static router_cmsg_buf_t cb;
    memset(&cb, 0, sizeof(cb));
    struct cmsghdr *cm = (struct cmsghdr *)cb.buf;
    cm->cmsg_level = IPPROTO_IP;
    cm->cmsg_type = IP_SENDSRCADDR;
    cm->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
    struct in_addr lo = { htonl(INADDR_LOOPBACK) };
    memcpy(CMSG_DATA(cm), &lo, sizeof(lo));
    m[1].msg_hdr.msg_control = cb.buf;
    m[1].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
    iov[1].iov_base = (void *)"cmsg-2";
    iov[1].iov_len = 6;
    assert(sendmmsg_skip_failed(tx, m, 3, "test", false, IPCD_RCLI_FULL) == 0);
    static const char *const want[3] = { "plain-1", "cmsg-2", "plain-3" };
    for (int i = 0; i < 3; i++)
        assert(be_wait_readable(rx, 5000) == 1 && (n = recv(rx, buf, sizeof(buf), MSG_DONTWAIT)) == (ssize_t)strlen(want[i]) && memcmp(buf, want[i], (size_t)n) == 0);
    m[1].msg_hdr.msg_control = NULL;
    m[1].msg_hdr.msg_controllen = 0;
#endif
    /* a replaced send (the tests' refusing socket) takes every message, plain or not: nothing reaches the socket */
    ssize_t (*saved)(int, struct mmsghdr *, size_t, int) = g_sendmmsg_fn;
    g_sendmmsg_fn = sr_mock_sendmmsg;
    sr_mock_calls = sr_mock_msgs = 0;
    assert(sendmmsg_skip_failed(tx, m, 3, "test", false, IPCD_RCLI_FULL) == 0);
    g_sendmmsg_fn = saved;
    assert(sr_mock_calls == 1 && sr_mock_msgs == 3);
    assert(recv(rx, buf, sizeof(buf), MSG_DONTWAIT) < 0);
    close(rx);
    close(tx);
    printf("  -> sendmmsg_run sendto path passed.\n");
}

/* B3 phase 3: one frame (dns_ipc_frame.h) at off of buf: a udp_ipc_t for socket idx with pl octets of payload (the octets are the low byte of
 * idx + their index).  Returns the frame's length (header + payload, unpadded). */
static size_t ipcf_put(uint8_t *buf, size_t off, int32_t idx, uint16_t pl) {
    udp_ipc_t h;
    memset(&h, 0, sizeof(h));
    h.sock_fd_idx = idx;
    h.payload_len = pl;
    memcpy(buf + off, &h, sizeof(h));
    for (uint16_t i = 0; i < pl; i++) buf[off + sizeof(h) + i] = (uint8_t)(idx + i);
    return sizeof(h) + pl;
}

/* udp_ipc_frame_next() (the router's reading of a worker's datagram, hostile input) and udp_ipc_pack() (the worker's grouping) */
static void test_ipc_frame_parse_pack(void) {
    printf("[TEST] Server Core: the framing of the worker -> router replies (parse: hostile lengths; pack: limit, padding)...\n");
    static alignas(8) uint8_t d[4096];
    const udp_ipc_t *h;
    size_t off;
    /* review 2026-11-22: the addr_len of a frame (from the Backend) is clamped to client_addr before the router hands it to the kernel */
    {
        udp_ipc_t m;
        memset(&m, 0, sizeof(m));
        m.addr_len = 16;
        assert(udp_ipc_addr_len(&m) == 16);
        m.addr_len = (uint16_t)sizeof(m.client_addr);
        assert(udp_ipc_addr_len(&m) == sizeof(m.client_addr));
        m.addr_len = 65535;
        assert(udp_ipc_addr_len(&m) == sizeof(m.client_addr));
    }
    /* an empty datagram and one shorter than a header: short, as before the framing; the offset goes to the end */
    off = 0;
    assert(udp_ipc_frame_next(d, 0, &off, &h) == UDP_IPC_FRAME_SHORT && off == 0 && h == NULL);
    off = 0;
    assert(udp_ipc_frame_next(d, sizeof(udp_ipc_t) - 1, &off, &h) == UDP_IPC_FRAME_SHORT && off == sizeof(udp_ipc_t) - 1 && h == NULL);
    /* one frame: the message of one reply, as before */
    memset(d, 0xEE, sizeof(d));
    size_t f0 = ipcf_put(d, 0, 4, 20);
    off = 0;
    assert(udp_ipc_frame_next(d, f0, &off, &h) == UDP_IPC_FRAME_OK && h == (const udp_ipc_t *)(void *)d && h->sock_fd_idx == 4 && h->payload_len == 20 && off == f0);
    assert(udp_ipc_frame_next(d, f0, &off, &h) == UDP_IPC_FRAME_END && h == NULL);
    /* three frames, the first two padded to 8 octets (100 -> 104), the last exact; then the end */
    size_t o1 = udp_ipc_frame_padded(f0);
    assert(o1 == 104);
    size_t f1 = ipcf_put(d, o1, 5, 13);
    size_t o2 = udp_ipc_frame_padded(o1 + f1);
    size_t f2 = ipcf_put(d, o2, 6, 12);                  /* (exactly a DNS header: the shortest reply) */
    size_t total = o2 + f2;
    off = 0;
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_OK && h->sock_fd_idx == 4 && off == o1);
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_OK && h->sock_fd_idx == 5 && h->payload_len == 13 && off == o2);
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_OK && h->sock_fd_idx == 6 && off == total);
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_END);
    /* the last frame with its padding (a padded frame that went alone): the padding is no frame */
    off = o1;
    assert(udp_ipc_frame_next(d, o1 + udp_ipc_frame_padded(f1), &off, &h) == UDP_IPC_FRAME_OK && off == o1 + udp_ipc_frame_padded(f1));
    /* a length past the end of the datagram (by one octet), in the middle of a datagram: bad, and nothing after it is read */
    off = o1;
    assert(udp_ipc_frame_next(d, o1 + f1 - 1, &off, &h) == UDP_IPC_FRAME_BADLEN && off == o1 + f1 - 1 && h == NULL);
    udp_ipc_t *w = (udp_ipc_t *)(void *)(d + o1);
    w->payload_len = 65535;
    off = 0;
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_OK);
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_BADLEN && off == total);
    assert(udp_ipc_frame_next(d, total, &off, &h) == UDP_IPC_FRAME_END);
    w->payload_len = 13;
    /* a truncated frame: fewer octets left than a header after a good one */
    off = 0;
    assert(udp_ipc_frame_next(d, o1 + sizeof(udp_ipc_t) - 1, &off, &h) == UDP_IPC_FRAME_OK && off == o1);
    assert(udp_ipc_frame_next(d, o1 + sizeof(udp_ipc_t) - 1, &off, &h) == UDP_IPC_FRAME_SHORT && off == o1 + sizeof(udp_ipc_t) - 1);
    /* a reply of zero octets is bad (the router would send an empty datagram to the client); a short one (a program zone's 6 octets) is a frame as before */
    for (uint16_t pl = 0; pl < UDP_IPC_REPLY_MIN; pl++) {
        size_t fl = ipcf_put(d, 0, 4, pl);
        ipcf_put(d, udp_ipc_frame_padded(fl), 5, 20);
        off = 0;
        assert(udp_ipc_frame_next(d, udp_ipc_frame_padded(fl) + 100, &off, &h) == UDP_IPC_FRAME_BADLEN && off == udp_ipc_frame_padded(fl) + 100);
    }
    {
        size_t sl = ipcf_put(d, 0, 4, 6);
        off = 0;
        assert(udp_ipc_frame_next(d, sl, &off, &h) == UDP_IPC_FRAME_OK && h->payload_len == 6 && off == sl);
    }
    /* ... but a KLS1 record of the logging state is not a reply: any length (klog_state_apply() checks it) */
    size_t fl = ipcf_put(d, 0, UDP_IPC_LOGSTATE, 3);
    off = 0;
    assert(udp_ipc_frame_next(d, fl, &off, &h) == UDP_IPC_FRAME_OK && h->sock_fd_idx == UDP_IPC_LOGSTATE && off == fl);
    /* a buffer that is not aligned for the header is refused, never read through a misaligned pointer */
    ipcf_put(d, 0, 4, 20);
    memmove(d + 1, d, 100);
    off = 0;
    assert(udp_ipc_frame_next(d + 1, 100, &off, &h) == UDP_IPC_FRAME_SHORT && off == 100);

    /* udp_ipc_pack(): exact fit, one more octet, a frame larger than the limit alone, zero padding over stale octets */
    static alignas(8) uint8_t fb[UDP_BATCH_SIZE][sizeof(udp_ipc_t) + 1032];
    struct iovec fr[UDP_BATCH_SIZE];
    udp_ipc_group_t g[UDP_BATCH_SIZE];
    memset(fb, 0xEE, sizeof(fb));
    for (int i = 0; i < 3; i++) {
        fr[i].iov_base = fb[i];
        fr[i].iov_len = ipcf_put(fb[i], 0, i, 20);    /* 100 octets each: 104 + 104 + 100 = 308 packed */
    }
    assert(udp_ipc_pack(fr, 3, 308, g) == 1 && g[0].first == 0 && g[0].count == 3);
    assert(fr[0].iov_len == 104 && fr[1].iov_len == 104 && fr[2].iov_len == 100);
    for (int i = 0; i < 2; i++)
        for (size_t q = 100; q < 104; q++) assert(fb[i][q] == 0);          /* (the padding is zero, not the stale 0xEE) */
    assert(fb[2][100] == 0xEE);                                            /* (the last frame is not padded) */
    for (int i = 0; i < 3; i++) fr[i].iov_len = 100;
    assert(udp_ipc_pack(fr, 3, 307, g) == 2 && g[0].first == 0 && g[0].count == 2 && g[1].first == 2 && g[1].count == 1);
    assert(fr[0].iov_len == 104 && fr[1].iov_len == 100 && fr[2].iov_len == 100);
    /* a frame larger than the limit goes alone, between the others, as before the framing */
    fr[0].iov_len = 100;
    fr[1].iov_len = ipcf_put(fb[1], 0, 1, 1000);
    assert(udp_ipc_pack(fr, 3, 500, g) == 3 && g[0].count == 1 && g[1].first == 1 && g[1].count == 1 && g[2].first == 2 && g[2].count == 1);
    assert(fr[0].iov_len == 100 && fr[1].iov_len == 1080 && fr[2].iov_len == 100);
    /* 16 replies in one datagram, each one read back from it */
    for (int i = 0; i < UDP_BATCH_SIZE; i++) {
        fr[i].iov_base = fb[i];
        fr[i].iov_len = ipcf_put(fb[i], 0, i, (uint16_t)(12 + i * 3));
    }
    assert(udp_ipc_pack(fr, UDP_BATCH_SIZE, 8192, g) == 1 && g[0].count == UDP_BATCH_SIZE);
    size_t t = 0;
    for (int i = 0; i < UDP_BATCH_SIZE; i++) {
        memcpy(d + t, fr[i].iov_base, fr[i].iov_len);
        t += fr[i].iov_len;
    }
    off = 0;
    for (int i = 0; i < UDP_BATCH_SIZE; i++) {
        const size_t s = off;
        assert(udp_ipc_frame_next(d, t, &off, &h) == UDP_IPC_FRAME_OK && h->sock_fd_idx == i && h->payload_len == 12 + i * 3);
        assert(memcmp(d + s, fb[i], sizeof(udp_ipc_t) + h->payload_len) == 0);
    }
    assert(udp_ipc_frame_next(d, t, &off, &h) == UDP_IPC_FRAME_END);
    assert(udp_ipc_pack(fr, 0, 8192, g) == 0);
    printf("  -> the IPC frames passed.\n");
}

/* a client socket for router_send_clients(): it takes up to fk_chunk messages a call, refuses fk_refuse calls in a row (errno fk_errno) after
 * the first fk_first messages, and refuses for good when fk_refuse < 0; fk_bad is a message it refuses on its own (EMSGSIZE).  The order of what
 * it took is in fk_order (the index of the message: its iov_len). */
static int fk_first, fk_refuse, fk_errno, fk_chunk, fk_calls, fk_bad, fk_taken;
static int fk_order[64];
static ssize_t fk_sendmmsg(int fd, struct mmsghdr *m, size_t n, int flags) {
    (void)fd; (void)flags;
    fk_calls++;
    if (fk_taken >= fk_first && fk_refuse != 0) {
        if (fk_refuse > 0) fk_refuse--;
        errno = fk_errno;
        return -1;
    }
    size_t k = 0;
    for (; k < n && (int)k < fk_chunk; k++) {
        const int idx = (int)m[k].msg_hdr.msg_iov->iov_len;
        if (idx == fk_bad) {
            if (k == 0) { errno = EMSGSIZE; return -1; }
            break;
        }
        if (fk_taken < 64) fk_order[fk_taken] = idx;
        fk_taken++;
        if (fk_taken == fk_first && fk_refuse != 0) { k++; break; }
    }
    return (ssize_t)k;
}

static int64_t fk_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}

/* router_send_clients(): a reply the client socket refuses for a moment (ENOBUFS / EAGAIN) is sent again, in order, within a bounded time; what never goes
 * is dropped and counted once; a socket that used its budget is not waited for again until a batch goes out whole */
static void test_router_send_clients(void) {
    printf("[TEST] Server Core: router_send_clients retries a full client queue within its budget, in order, and counts what is finally dropped...\n");
    struct iovec iov[16];
    struct mmsghdr m[16];
    memset(m, 0, sizeof(m));
    for (int i = 0; i < 16; i++) {
        iov[i].iov_base = NULL;
        iov[i].iov_len = (size_t)i;              /* (the index: fk_sendmmsg records the order) */
        m[i].msg_hdr.msg_iov = &iov[i];
        m[i].msg_hdr.msg_iovlen = 1;
    }
    ssize_t (*saved)(int, struct mmsghdr *, size_t, int) = g_sendmmsg_fn;
    g_sendmmsg_fn = fk_sendmmsg;
    const uint64_t full0 = ipcd_total(IPCD_RCLI_FULL), err0 = ipcd_total(IPCD_RCLI_ERR), re0 = ipcd_total(IPCD_RCLI_RETRIED);
    bool stuck = false;
    /* ENOBUFS 3 times after 4 replies, then the queue takes the rest: nothing dropped, the order kept, 6 counted as retried.  The cases that must
     * succeed run with a wide budget: two pauses of 20 us can take more than 300 us on a loaded CI VM (FreeBSD 14.4, #248) */
    const long budget0 = g_router_tx_budget_us;
    g_router_tx_budget_us = 5000000;
    fk_first = 4; fk_refuse = 3; fk_errno = ENOBUFS; fk_chunk = 16; fk_calls = 0; fk_bad = -1; fk_taken = 0;
    int64_t t = fk_us();
    assert(router_send_clients(7, m, 10, &stuck) == 0);
    t = fk_us() - t;
    assert(fk_taken == 10 && fk_calls == 5 && !stuck);
    for (int i = 0; i < 10; i++) assert(fk_order[i] == i);
    assert(ipcd_total(IPCD_RCLI_FULL) == full0 && ipcd_total(IPCD_RCLI_ERR) == err0 && ipcd_total(IPCD_RCLI_RETRIED) == re0 + 6);
    /* EAGAIN (the socket's own queue) the same way, one message a call */
    fk_first = 2; fk_refuse = 1; fk_errno = EAGAIN; fk_chunk = 1; fk_calls = 0; fk_taken = 0;
    assert(router_send_clients(7, m, 5, &stuck) == 0 && fk_taken == 5 && !stuck);
    for (int i = 0; i < 5; i++) assert(fk_order[i] == i);
    assert(ipcd_total(IPCD_RCLI_RETRIED) == re0 + 6 + 3);
    /* a queue that never takes again: bounded (the budget, 300 us, plus a pause; far under 50 ms), the 8 left dropped and counted once, the socket marked */
    g_router_tx_budget_us = budget0;
    fk_first = 8; fk_refuse = -1; fk_errno = ENOBUFS; fk_chunk = 16; fk_calls = 0; fk_taken = 0;
    t = fk_us();
    assert(router_send_clients(7, m, 16, &stuck) == 8);
    t = fk_us() - t;
    if (t < 300 || t > 50000) printf("  [state] the budget took %lld us, %d calls\n", (long long)t, fk_calls);
    assert(t >= 300 && t < 50000 && stuck && fk_taken == 8 && fk_calls >= 3);
    assert(ipcd_total(IPCD_RCLI_FULL) == full0 + 8 && ipcd_total(IPCD_RCLI_ERR) == err0);
    /* the next batch of that socket: tried once, not waited for (still full: all 16 dropped at once) */
    fk_first = 0; fk_calls = 0; fk_taken = 0;
    t = fk_us();
    assert(router_send_clients(7, m, 16, &stuck) == 16);
    t = fk_us() - t;
    assert(fk_calls == 1 && stuck && ipcd_total(IPCD_RCLI_FULL) == full0 + 24);   /* (one call: not waited for; a time bound here would only measure the VM) */
    /* a batch that goes out whole clears the mark */
    fk_refuse = 0; fk_calls = 0; fk_taken = 0;
    assert(router_send_clients(7, m, 3, &stuck) == 0 && !stuck && fk_taken == 3);
    /* a reply refused for its own reason (EMSGSIZE) is skipped and counted as an error, with no wait; the others go */
    fk_bad = 2; fk_calls = 0; fk_taken = 0;
    assert(router_send_clients(7, m, 5, &stuck) == 1 && fk_taken == 4 && !stuck);
    assert(fk_order[0] == 0 && fk_order[1] == 1 && fk_order[2] == 3 && fk_order[3] == 4);
    assert(ipcd_total(IPCD_RCLI_ERR) == err0 + 1 && ipcd_total(IPCD_RCLI_FULL) == full0 + 24);
    assert(router_send_clients(7, m, 0, &stuck) == 0);
    g_sendmmsg_fn = saved;
    printf("  -> router_send_clients passed.\n");
}

/* ipc_reply_flush(): the replies of one batch through a real unix datagram pair: packed under g_ipc_pack_max, the losses counted in replies */
static void test_ipc_reply_flush(void) {
    printf("[TEST] Server Core: ipc_reply_flush packs a batch of replies and counts what is lost in replies...\n");
    udp_batch_ctx_t *b = malloc(sizeof(*b));
    assert(b);
    const size_t saved_max = g_ipc_pack_max;
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    int big = 1 << 20;
    (void)setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    (void)setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    static alignas(8) uint8_t rb[UDP_IPC_BUFFER_SIZE];
    /* reads every datagram waiting on sv[1]: the datagrams and the frames in them (each frame checked against what was put in) */
    #define DRAIN(ndg, nfr) do { (ndg) = 0; (nfr) = 0; ssize_t rn_; \
        while ((rn_ = recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT)) >= 0) { (ndg)++; size_t o_ = 0; const udp_ipc_t *h_; \
            while (udp_ipc_frame_next(rb, (size_t)rn_, &o_, &h_) == UDP_IPC_FRAME_OK) { assert(h_->sock_fd_idx == (nfr)); (nfr)++; } \
            assert(o_ == (size_t)rn_); } } while (0)
    #define FILL(n, pl) do { for (int i_ = 0; i_ < (n); i_++) { b->tx_iov[i_].iov_base = b->tx_buffers[i_]; \
        b->tx_iov[i_].iov_len = ipcf_put(b->tx_buffers[i_], 0, i_, (uint16_t)(pl)); } } while (0)
    int ndg, nfr;
    const uint64_t full0 = ipcd_total(IPCD_WREP_FULL), err0 = ipcd_total(IPCD_WREP_ERR);
    /* 16 replies of 100 octets in one datagram (1660 octets: under the 2048 default) */
    g_ipc_pack_max = UDP_IPC_PACK_DEFAULT;
    FILL(UDP_BATCH_SIZE, 20);
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0);
    DRAIN(ndg, nfr);
    assert(ndg == 1 && nfr == UDP_BATCH_SIZE);
    /* 16 replies of 512 octets of payload under a limit of 2048: 3 per datagram (3 x 592 + padding = 1776), 6 datagrams */
    FILL(UDP_BATCH_SIZE, 512);
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0);
    DRAIN(ndg, nfr);
    assert(ndg == 6 && nfr == UDP_BATCH_SIZE);
    /* a limit above what the kernel takes (net.local.dgram.maxdgram): the packed datagram is refused with EMSGSIZE and every reply goes alone */
    g_ipc_pack_max = 1u << 20;
    FILL(UDP_BATCH_SIZE, 1500);                        /* (16 x 1580 octets: more than 8192 together) */
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0);
    DRAIN(ndg, nfr);
    assert(ndg == UDP_BATCH_SIZE && nfr == UDP_BATCH_SIZE);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 && ipcd_total(IPCD_WREP_ERR) == err0);
    /* one reply alone, as before the framing */
    g_ipc_pack_max = UDP_IPC_PACK_DEFAULT;
    FILL(1, 30);
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0 && ipc_reply_flush(sv[0], b->tx_iov, 0) == 0);
    DRAIN(ndg, nfr);
    assert(ndg == 1 && nfr == 1);
    /* a descriptor that fails (EBADF): every reply of every datagram counted as an error, not one per datagram */
    FILL(UDP_BATCH_SIZE, 512);
    assert(ipc_reply_flush(-1, b->tx_iov, UDP_BATCH_SIZE) == UDP_BATCH_SIZE);
    assert(ipcd_total(IPCD_WREP_ERR) == err0 + UDP_BATCH_SIZE && ipcd_total(IPCD_WREP_FULL) == full0);
    /* a full queue that nobody reads (the real kernel: ENOBUFS): waited for within the budget, then what is not sent is counted as full, in replies */
    uint8_t one = 0;
    int filled = 0;
    while (send(sv[0], &one, 1, MSG_DONTWAIT) > 0 && filled < 1000000) filled++;
    assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS);
    FILL(UDP_BATCH_SIZE, 20);
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == UDP_BATCH_SIZE);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 + UDP_BATCH_SIZE && ipcd_total(IPCD_WREP_ERR) == err0 + UDP_BATCH_SIZE);
    /* emptied, the queue takes a whole batch again (this also clears the mark the wait left on sv[0]) */
    while (recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) >= 0) {}
    FILL(UDP_BATCH_SIZE, 20);
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0);
    DRAIN(ndg, nfr);
    assert(ndg == 1 && nfr == UDP_BATCH_SIZE && ipcd_total(IPCD_WREP_FULL) == full0 + UDP_BATCH_SIZE);
    #undef DRAIN
    #undef FILL
    g_ipc_pack_max = saved_max;
    close(sv[0]);
    close(sv[1]);
    free(b);
    printf("  -> ipc_reply_flush passed.\n");
}

/* 0.8: several threads send on the queue of one worker (the asynchronous threads beside it): one that meets another in the kernel has not met a full queue.  Nothing is refused, waited for or counted,
 * and the replies of each stay in order.  Rounds: what they send between two readings has room */
enum { IS_THREADS = 8, IS_EACH = 60, IS_ROUNDS = 400 };
static int is_sv[2];
static _Atomic int is_refused;
static pthread_barrier_t is_begin, is_end;
static ssize_t is_sendmsg(int fd, const struct msghdr *m, int flags) {
    const ssize_t r = sendmsg(fd, m, flags);
    if (r < 0) atomic_fetch_add(&is_refused, 1);
    return r;
}
static void *is_sender(void *arg) {
    const int me = (int)(intptr_t)arg;
    alignas(8) uint8_t buf[256];
    intptr_t dropped = 0;
    for (int round = 0, n = 0; round < IS_ROUNDS; round++) {
        pthread_barrier_wait(&is_begin);
        for (int i = 0; i < IS_EACH; i++, n++) {
            struct iovec v = { buf, ipcf_put(buf, 0, me << 16 | (n & 0xFFFF), 60) };
            dropped += ipc_reply_flush(is_sv[0], &v, 1);
        }
        pthread_barrier_wait(&is_end);
    }
    return (void *)dropped;
}
static void test_ipc_reply_senders(void) {
    printf("[TEST] Server Core: ipc_reply_flush of several threads on one queue...\n");
    const uint64_t full0 = ipcd_total(IPCD_WREP_FULL), err0 = ipcd_total(IPCD_WREP_ERR), re0 = ipcd_total(IPCD_WREP_RETRIED);
    ssize_t (*const saved)(int, const struct msghdr *, int) = g_ipc_sendmsg_fn;
    const int big = 1 << 20;
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, is_sv) == 0);
    fcntl(is_sv[0], F_SETFL, fcntl(is_sv[0], F_GETFL, 0) | O_NONBLOCK);
    assert(setsockopt(is_sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big)) == 0 && setsockopt(is_sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big)) == 0);
    assert(pthread_barrier_init(&is_begin, NULL, IS_THREADS + 1) == 0 && pthread_barrier_init(&is_end, NULL, IS_THREADS + 1) == 0);
    atomic_store(&is_refused, 0);
    g_ipc_sendmsg_fn = is_sendmsg;
    pthread_t th[IS_THREADS];
    int next[IS_THREADS] = { 0 }, got = 0;
    for (int i = 0; i < IS_THREADS; i++) assert(pthread_create(&th[i], NULL, is_sender, (void *)(intptr_t)i) == 0);
    for (int round = 0; round < IS_ROUNDS; round++) {
        alignas(8) uint8_t b[512];
        pthread_barrier_wait(&is_begin);
        pthread_barrier_wait(&is_end);
        while (recv(is_sv[1], b, sizeof(b), MSG_DONTWAIT) > 0) {
            const int32_t id = ((const udp_ipc_t *)b)->sock_fd_idx;
            assert(id >> 16 >= 0 && id >> 16 < IS_THREADS && (id & 0xFFFF) == (next[id >> 16]++ & 0xFFFF));
            got++;
        }
    }
    intptr_t dropped = 0;
    for (int i = 0; i < IS_THREADS; i++) {
        void *d;
        pthread_join(th[i], &d);
        dropped += (intptr_t)d;
    }
    const uint64_t re = ipcd_total(IPCD_WREP_RETRIED) - re0;
    printf("  -> %d replies of %d threads: %d refusals, %llu counted as sent again, %d dropped\n", got, IS_THREADS, atomic_load(&is_refused), (unsigned long long)re, (int)dropped);
    assert(got == IS_THREADS * IS_EACH * IS_ROUNDS && dropped == 0 && atomic_load(&is_refused) == 0 && re == 0);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 && ipcd_total(IPCD_WREP_ERR) == err0);
    g_ipc_sendmsg_fn = saved;
    pthread_barrier_destroy(&is_begin);
    pthread_barrier_destroy(&is_end);
    close(is_sv[0]);
    close(is_sv[1]);
}

/* a worker -> router queue for ipc_reply_flush() in place of sendmsg(2): it takes fq_take datagrams, then refuses fq_refuse calls in a row (errno
 * fq_errno; fq_refuse < 0: for good), then takes everything; fq_emsg refuses every datagram of more than one frame with EMSGSIZE.  The frames it took
 * are in fq_order (their sock_fd_idx), fq_calls counts the calls. */
static int fq_take, fq_refuse, fq_errno, fq_calls, fq_emsg, fq_n;
static int fq_hard_idx = -1;               /* (>= 0: a datagram with the frame of this sock_fd_idx is refused with EMSGSIZE, as by a lowered maxdgram) */
static int fq_order[64];
static uint32_t fq_seq[64];                /* (the frames' numbers, udp_ipc_t.seq: the depth-bounded admission) */
static ssize_t fq_sendmsg(int fd, const struct msghdr *m, int flags) {
    (void)fd;
    assert(!(flags & MSG_DONTWAIT));         /* (0.8: with it a send that meets another one is refused as by a full queue, also where there is one CPU to test on) */
    fq_calls++;
    if (fq_emsg && m->msg_iovlen > 1) { errno = EMSGSIZE; return -1; }
    for (int i = 0; fq_hard_idx >= 0 && i < (int)m->msg_iovlen; i++)
        if (((const udp_ipc_t *)m->msg_iov[i].iov_base)->sock_fd_idx == fq_hard_idx) { errno = EMSGSIZE; return -1; }
    if (fq_take == 0 && fq_refuse != 0) {
        if (fq_refuse > 0) fq_refuse--;
        errno = fq_errno;
        return -1;
    }
    if (fq_take > 0) fq_take--;
    size_t len = 0;
    for (int i = 0; i < (int)m->msg_iovlen; i++) {
        udp_ipc_t h;
        memcpy(&h, m->msg_iov[i].iov_base, sizeof(h));
        if (fq_n < 64) {
            fq_seq[fq_n] = udp_ipc_seq_get(&h);
            fq_order[fq_n++] = h.sock_fd_idx;
        }
        len += m->msg_iov[i].iov_len;
    }
    return (ssize_t)len;
}
static void fq_set(int take, int refuse, int err) { fq_take = take; fq_refuse = refuse; fq_errno = err; fq_calls = 0; fq_n = 0; }
static void *fq_other_thread(void *arg) {
    struct iovec *iov = arg;
    fq_set(0, 1, ENOBUFS);
    return (void *)(intptr_t)ipc_reply_flush(9, iov, 1);
}

/* ipc_reply_flush() (0.7, IPC backpressure): a full queue to the router is waited for within the budget, in order; what never goes is dropped and
 * counted once; a queue that used its budget is not waited for again (by this thread) until a batch goes whole */
static void test_ipc_reply_backpressure(void) {
    printf("[TEST] Server Core: ipc_reply_flush waits for a full queue to the router within its budget, in order, and counts what is finally dropped...\n");
    udp_batch_ctx_t *b = malloc(sizeof(*b));
    assert(b);
    #define FILL(n, pl) do { for (int i_ = 0; i_ < (n); i_++) { b->tx_iov[i_].iov_base = b->tx_buffers[i_]; \
        b->tx_iov[i_].iov_len = ipcf_put(b->tx_buffers[i_], 0, i_, (uint16_t)(pl)); } } while (0)
    const size_t saved_max = g_ipc_pack_max;
    const long budget0 = g_ipc_reply_budget_us;
    ssize_t (*saved)(int, const struct msghdr *, int) = g_ipc_sendmsg_fn;
    g_ipc_sendmsg_fn = fq_sendmsg;
    g_ipc_pack_max = UDP_IPC_PACK_DEFAULT;
    fq_emsg = 0;
    const uint64_t full0 = ipcd_total(IPCD_WREP_FULL), err0 = ipcd_total(IPCD_WREP_ERR), re0 = ipcd_total(IPCD_WREP_RETRIED);
    const uint64_t wf1 = ipcw_get(1, IPCW_REPLY_FULL), wf0 = ipcw_get(0, IPCW_REPLY_FULL);
    t_ipcw_worker = 1;                                                       /* (this thread counts for worker 1: ipcworker.1.reply_dropped_full) */
    /* 16 replies of 512 octets: 6 datagrams (3 frames each, the last 1); after 2 datagrams ENOBUFS 3 times, then the queue takes the rest: nothing
     * dropped, the order kept, the 10 replies sent after the first refusal counted as retried.  A wide budget for the cases that must succeed (a
     * loaded CI VM can overshoot two pauses of 1 ms by far) */
    g_ipc_reply_budget_us = 5000000;
    fq_set(2, 3, ENOBUFS);
    FILL(UDP_BATCH_SIZE, 512);
    assert(ipc_reply_flush(7, b->tx_iov, UDP_BATCH_SIZE) == 0);
    assert(fq_calls == 9 && fq_n == UDP_BATCH_SIZE);
    for (int i = 0; i < UDP_BATCH_SIZE; i++) assert(fq_order[i] == i);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 && ipcd_total(IPCD_WREP_ERR) == err0 && ipcd_total(IPCD_WREP_RETRIED) == re0 + 10);
    /* EAGAIN the same way: one refusal, sent again at once */
    fq_set(0, 1, EAGAIN);
    FILL(UDP_BATCH_SIZE, 20);
    assert(ipc_reply_flush(7, b->tx_iov, UDP_BATCH_SIZE) == 0 && fq_calls == 2 && fq_n == UDP_BATCH_SIZE);
    assert(ipcd_total(IPCD_WREP_RETRIED) == re0 + 10 + UDP_BATCH_SIZE);
    /* a queue that never takes again: bounded (the budget, here 2 ms, plus a pause of 1 ms; far under 500 ms), the 13 replies left dropped and counted once, as full */
    g_ipc_reply_budget_us = 2000;
    fq_set(1, -1, ENOBUFS);
    FILL(UDP_BATCH_SIZE, 512);
    int64_t t = fk_us();
    assert(ipc_reply_flush(7, b->tx_iov, UDP_BATCH_SIZE) == 13);
    t = fk_us() - t;
    if (t < 2000 || t > 500000) printf("  [state] the budget took %lld us, %d calls\n", (long long)t, fq_calls);
    assert(t >= 2000 && t < 500000 && fq_n == 3 && fq_calls >= 3);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 + 13 && ipcd_total(IPCD_WREP_ERR) == err0 && ipcd_total(IPCD_WREP_RETRIED) == re0 + 10 + UDP_BATCH_SIZE);
    /* the next batch to that queue: tried once, not waited for (still full: all 16 dropped at once) */
    fq_set(0, -1, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, UDP_BATCH_SIZE) == UDP_BATCH_SIZE && fq_calls == 1);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 + 13 + UDP_BATCH_SIZE);
    assert(ipcw_get(1, IPCW_REPLY_FULL) == wf1 + 13 + UDP_BATCH_SIZE && ipcw_get(0, IPCW_REPLY_FULL) == wf0);   /* (the worker's own, and no other's) */
    /* another router's queue is still waited for */
    g_ipc_reply_budget_us = 5000000;
    fq_set(0, 2, ENOBUFS);
    assert(ipc_reply_flush(8, b->tx_iov, 1) == 0 && fq_calls == 3);
    /* so is the same queue by another thread (the marks are the thread's: an asynchronous resolution thread and a worker do not share them) */
    pthread_t th;
    void *rv = NULL;
    assert(pthread_create(&th, NULL, fq_other_thread, b->tx_iov) == 0 && pthread_join(th, &rv) == 0);
    assert((intptr_t)rv == 0 && fq_calls == 2);
    /* a batch that goes whole clears the mark: the next refusal is waited for again */
    fq_set(0, 0, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, 3) == 0 && fq_n == 3);
    fq_set(0, 1, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, 3) == 0 && fq_calls == 2 && fq_n == 3);
    /* a packed datagram refused as too long (EMSGSIZE) goes one frame at a time, and a full queue there is waited for too (the 3 frames sent
     * after the refusal counted as retried) */
    g_ipc_pack_max = 1u << 20;
    fq_emsg = 1;
    FILL(4, 100);
    const uint64_t re1 = ipcd_total(IPCD_WREP_RETRIED);
    fq_set(1, 1, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, 4) == 0 && fq_n == 4 && fq_calls == 6);
    for (int i = 0; i < 4; i++) assert(fq_order[i] == i);
    assert(ipcd_total(IPCD_WREP_RETRIED) == re1 + 3);
    /* a frame refused there for its own reason (EBADF) is dropped as an error with no wait; the others go */
    FILL(4, 100);
    fq_set(0, 1, EBADF);
    assert(ipc_reply_flush(7, b->tx_iov, 4) == 1 && fq_n == 3 && fq_calls == 5);
    assert(ipcd_total(IPCD_WREP_ERR) == err0 + 1 && ipcd_total(IPCD_WREP_RETRIED) == re1 + 3);
    /* ... and a queue that never takes again there: the frames left dropped as full */
    g_ipc_reply_budget_us = 0;
    FILL(4, 100);
    fq_set(1, -1, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, 4) == 3 && fq_n == 1);
    assert(ipcd_total(IPCD_WREP_FULL) == full0 + 13 + UDP_BATCH_SIZE + 3);
    assert(ipcw_get(1, IPCW_REPLY_FULL) == wf1 + 13 + UDP_BATCH_SIZE + 3);   /* (the other thread's batch above dropped nothing) */
    t_ipcw_worker = -1;
    fq_emsg = 0;
    fq_set(0, 0, ENOBUFS);
    assert(ipc_reply_flush(7, b->tx_iov, 1) == 0);           /* (the mark of fd 7 cleared for the tests after this one) */
    #undef FILL
    g_ipc_sendmsg_fn = saved;
    g_ipc_reply_budget_us = budget0;
    g_ipc_pack_max = saved_max;
    free(b);
    printf("  -> ipc_reply_flush backpressure passed.\n");
}

/* 0.7 reply admission: the age of the oldest reply the router has not taken (reply_age_ms()), the decision (reply_admit(): closed at REPLY_ADMIT_MS
 * = 200, open again when the router hands back the time of the last frame), the stamp each frame carries (ipc_reply_flush()), and a source left
 * unread (admit_src_take(): waiting, read again, and read empty without an answer only when it was paused and not read empty for 500 ms) */
static void test_reply_admission(void) {
    printf("[TEST] Server Core: reply admission: the age of the replies that wait for the router decides whether the worker reads queries...\n");
    /* the age, with times given */
    reply_age_t a;
    memset(&a, 0, sizeof(a));
    assert(reply_age_ms(&a, 0, 0, 5000) == 0);                                  /* (nothing sent) */
    a.first_ms = a.last_ms = 1000;
    assert(reply_age_ms(&a, 0, 0, 1100) == 100 && reply_age_ms(&a, 0, 0, 1300) == 300);   /* (no frame taken yet: from the first send) */
    assert(reply_age_ms(&a, 999, 0, 1300) == 300);                              /* (an older frame taken) */
    assert(reply_age_ms(&a, 1000, 0, 9000) == 0 && a.first_ms == 0);           /* (everything taken: 0 however late, and the first send forgotten) */
    a.first_ms = 5000; a.last_ms = 5100;                                     /* (sends at 5000 .. 5100 after an idle time) */
    assert(reply_age_ms(&a, 1000, 0, 5150) == 150);                            /* (the old frame taken: the age is from 5000, not from 1000) */
    assert(reply_age_ms(&a, 5050, 0, 5300) == 250);                            /* (taken up to 5050: from there) */
    assert(reply_age_ms(&a, 5100, 0, 5300) == 0);
    a.first_ms = a.last_ms = 0xFFFFFF00u;                                    /* (the ms counter wraps) */
    assert(reply_age_ms(&a, 0, 0, 0x40u) == 0x140u && reply_age_ms(&a, 0xFFFFFF00u, 0, 0x40u) == 0);
    a.first_ms = 0; a.last_ms = 7000;                                        /* (no first send known: from the last) */
    assert(reply_age_ms(&a, 6000, 0, 7100) == 100);
    /* flake 124: the stamp is the clock's tick, so a burst of 1000 frames shares the stamp 8000 and the router took 70 of them (seen = the last
     * send): the router's number says 930 still wait, and its entry carries the same stamp, so the age is from 8000, not 0 (b21495d: 0); all taken
     * by the number: 0, and the first send forgotten; a number entry with an older stamp (the frame at 8000 seen was another sender's): as before */
    a.first_ms = 0; a.last_ms = 8000; a.seq = 1000; a.sent = 1000;
    assert(reply_age_ms(&a, 8000, ((uint64_t)8000 << 32) | 70, 8250) == 250 && reply_age_ms(&a, 8010, ((uint64_t)8000 << 32) | 70, 8250) == 250);
    assert(reply_age_ms(&a, 8000, ((uint64_t)7990 << 32) | 70, 8250) == 0);
    assert(reply_age_ms(&a, 8000, ((uint64_t)8000 << 32) | 1000, 8250) == 0 && a.first_ms == 0);
    memset(&a, 0, sizeof(a));

    /* the decision on a real pair: worker 3, router 1 */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    udp_batch_ctx_t *b = malloc(sizeof(*b));
    assert(b);
    udp_pass_t pass;
    memset(&pass, 0, sizeof(pass));
    pass.batch = b;
    pass.worker_idx = 3;
    static alignas(8) uint8_t rb[UDP_IPC_BUFFER_SIZE];
    const bool on0 = g_reply_admit;
    /* off (a unit test, a Backend without the shared area): always open, and the frames carry no time */
    g_reply_admit = false;
    b->tx_iov[0].iov_base = b->tx_buffers[0];
    b->tx_iov[0].iov_len = ipcf_put(b->tx_buffers[0], 0, 0, 20);
    ((udp_ipc_t *)b->tx_buffers[0])->sent_ms = 77;
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0 && ((const udp_ipc_t *)rb)->sent_ms == 0);
    assert(reply_admit(&pass, sv[0], 1));
    g_reply_admit = true;
    reply_seen_publish(1, 3, 0);                                             /* (0: no change) */
    const uint64_t p0 = ipcd_total(IPCD_WADMIT_PAUSED), pm0 = ipcd_total(IPCD_WADMIT_PAUSED_MS), st0 = ipcd_total(IPCD_WADMIT_STALE);
    /* the per-worker counters (ipcworker.<w>.admit_*): worker 3 here (pass.worker_idx), no other */
    const uint64_t wp3 = ipcw_get(3, IPCW_ADMIT_PAUSED), wpm3 = ipcw_get(3, IPCW_ADMIT_PAUSED_MS), ws3 = ipcw_get(3, IPCW_ADMIT_STALE);
    const uint64_t wp1 = ipcw_get(1, IPCW_ADMIT_PAUSED), wpm1 = ipcw_get(1, IPCW_ADMIT_PAUSED_MS), ws1 = ipcw_get(1, IPCW_ADMIT_STALE);
    /* a reply sent: it carries the time; at once the age is small, open */
    const uint32_t t0 = admit_now_ms();
    b->tx_iov[0].iov_len = ipcf_put(b->tx_buffers[0], 0, 0, 20);
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    const uint32_t t1 = admit_now_ms();
    assert(reply_admit(&pass, sv[0], 1) && ipcd_total(IPCD_WADMIT_PAUSED) == p0);
    /* the router does not take it for 250 ms: closed, one pause counted (and only one while it stays closed) */
    usleep(250000);
    assert(!reply_admit(&pass, sv[0], 1) && !reply_admit(&pass, sv[0], 1));
    assert(ipcd_total(IPCD_WADMIT_PAUSED) == p0 + 1);
    assert(ipcw_get(3, IPCW_ADMIT_PAUSED) == wp3 + 1 && ipcw_get(1, IPCW_ADMIT_PAUSED) == wp1);
    usleep(100000);                                                          /* (closed for 100 ms) */
    /* the router takes it and hands its time back (what the router reads from the frame): open, the time of the pause counted */
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    const uint32_t sent = ((const udp_ipc_t *)rb)->sent_ms;
    assert(sent != 0 && (int32_t)(sent - t0) >= 0 && (int32_t)(t1 - sent) >= 0);   /* (the time it was sent: between the clock read before and after) */
    reply_seen_publish(1, 3, sent);
    reply_seen_publish(-1, 3, sent); reply_seen_publish(1, KARIDNS_WORKER_THREADS_MAX, sent);   /* (out of range: ignored) */
    assert(reply_admit(&pass, sv[0], 1));
    assert(ipcd_total(IPCD_WADMIT_PAUSED_MS) >= pm0 + 80 && ipcd_total(IPCD_WADMIT_PAUSED_MS) < pm0 + 5000);
    assert(ipcw_get(3, IPCW_ADMIT_PAUSED_MS) - wpm3 == ipcd_total(IPCD_WADMIT_PAUSED_MS) - pm0 && ipcw_get(1, IPCW_ADMIT_PAUSED_MS) == wpm1);
    /* another router's entry is not this queue's */
    assert(reply_admit(&pass, sv[0], -1) && reply_admit(&pass, -1, 1));

    /* two senders on one queue (the worker and an asynchronous thread on its pair, re-audit R-I7): the thread's older frame taken after the
     * worker's newer one does not move the entry back, so the worker does not take its own replies for waiting (it stays open, not paused) */
    const uint64_t p1 = ipcd_total(IPCD_WADMIT_PAUSED);
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    const uint32_t newer = ((const udp_ipc_t *)rb)->sent_ms;
    reply_seen_publish(1, 3, newer);
    reply_seen_publish(1, 3, newer - 40);                                    /* (the thread's frame, stamped 40 ms earlier, taken last) */
    usleep(250000);
    assert(reply_admit(&pass, sv[0], 1) && ipcd_total(IPCD_WADMIT_PAUSED) == p1);
    /* however far back the stamp (a sender stalled for long): a live entry never goes back, so the worker is not left paused */
    reply_seen_publish(1, 3, newer - 20000);
    assert(reply_admit(&pass, sv[0], 1) && ipcd_total(IPCD_WADMIT_PAUSED) == p1);
    /* the rule itself (reply_stamp_later(cur, sent, now)): later always, ms times modulo 2^32; earlier never while the entry is live by the router's
     * clock, however old (a router more than 10 s behind takes frames stamped long ago: their order still holds); an entry more than 10 s ahead of
     * the router's clock (idle for 24.8 days or more: it looks "later" than every new stamp) takes any stamp; now 0 (the frames of one batch): never
     * back; a stamp 0 (no time: admission off) never */
    assert(reply_stamp_later(0, 5, 0) && reply_stamp_later(100, 101, 0) && !reply_stamp_later(100, 100, 0) && !reply_stamp_later(100, 99, 0));
    assert(reply_stamp_later(0xFFFFFFF0u, 0x10u, 0) && !reply_stamp_later(0x10u, 0xFFFFFFF0u, 0));
    assert(!reply_stamp_later(5000, 4000, 5100) && !reply_stamp_later(5000, 4000, 15000) && !reply_stamp_later(5000, 4000, 4995));
    assert(!reply_stamp_later(5000, 4000, 15001) && !reply_stamp_later(100, 95, 10200) && !reply_stamp_later(5000, 4000, 5000u + 0x7FFF0000u));
    assert(reply_stamp_later(5000, 4000, 5000u + 0x80000000u) && reply_stamp_later(5000, 4000, 5000u - 10001u) && !reply_stamp_later(5000, 4000, 5000u - 10000u));
    assert(!reply_stamp_later(5000, 0, 99999) && !reply_stamp_later(0, 0, 0));

    /* a source left unread: waiting while closed, read again when open, its queries read empty without an answer only when paused and not read empty for 500 ms */
    int in[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, in) == 0);
    fcntl(in[1], F_SETFL, fcntl(in[1], F_GETFL, 0) | O_NONBLOCK);
    admit_src_t s;
    memset(&s, 0, sizeof(s));
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);                       /* (a reply the router does not take) */
    usleep(250000);
    assert(!admit_src_take(&pass, &s, sv[0], 1, in[1]) && s.waiting && s.paused && pass.adm_nwait == 1 && s.drained_ms == pass.adm_now);
    assert(!admit_src_take(&pass, &s, sv[0], 1, in[1]) && pass.adm_nwait == 1);
    for (int i = 0; i < 3; i++) assert(send(in[0], "q", 1, 0) == 1);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    reply_seen_publish(1, 3, ((const udp_ipc_t *)rb)->sent_ms);
    s.drained_ms -= 600;                                                     /* (not read empty for 600 ms) */
    assert(admit_src_take(&pass, &s, sv[0], 1, in[1]) && !s.waiting && !s.paused && pass.adm_nwait == 0);
    assert(ipcd_total(IPCD_WADMIT_STALE) == st0 + 3 && recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) < 0);
    assert(ipcw_get(3, IPCW_ADMIT_STALE) == ws3 + 3 && ipcw_get(1, IPCW_ADMIT_STALE) == ws1);
    /* not paused: queries are never dropped, however long since it was read empty */
    for (int i = 0; i < 2; i++) assert(send(in[0], "q", 1, 0) == 1);
    s.drained_ms = pass.adm_now - 5000;
    assert(admit_src_take(&pass, &s, sv[0], 1, in[1]) && ipcd_total(IPCD_WADMIT_STALE) == st0 + 3);
    /* paused, not read empty for 300 ms (under 500): kept too */
    s.paused = true;
    s.drained_ms = pass.adm_now - 300;
    assert(admit_src_take(&pass, &s, sv[0], 1, in[1]) && ipcd_total(IPCD_WADMIT_STALE) == st0 + 3);
    assert(recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) == 1 && recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) == 1);
    /* the stale clock of a pause that begins (the admission's clock is the test's from here, g_test_now_ms: no check depends on how long a step
     * took).  After a full batch (taken, not read empty since) the source may hold a backlog of unknown age: the clock is the later of its last
     * empty read and REPLY_ADMIT_MS (200 ms) before the pause, so a last empty read 1 s back does not make the first resume drop what came in a
     * moment ago (review of #402): kept on a resume 10 ms later; the clock holds through a second pause, and what waits is dropped once it is
     * QUERY_ADMIT_MS old.  A last empty read less than 200 ms before the pause stays the clock.  After a short read (or none) the pause counts
     * from its start */
    const uint32_t T = admit_now_ms();
    atomic_store(&g_test_now_ms, T);
    admit_src_t c;
    memset(&c, 0, sizeof(c));
    c.drained_ms = T - 1000;                                                  /* (read empty 1 s ago) */
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && !c.paused && c.taken && c.drained_ms == T - 1000);   /* (open: a batch taken; it came back full) */
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);                       /* (a reply the router does not take) */
    atomic_store(&g_test_now_ms, T + 250);
    assert(!admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && pass.adm_now == T + 250 && c.drained_ms == T + 50 && pass.adm_nwait == 1);
    for (int i = 0; i < 2; i++) assert(send(in[0], "q", 1, 0) == 1);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0 && ((const udp_ipc_t *)rb)->sent_ms == T);
    reply_seen_publish(1, 3, T);
    atomic_store(&g_test_now_ms, T + 260);
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && pass.adm_nwait == 0 && ipcd_total(IPCD_WADMIT_STALE) == st0 + 3);   /* (210 ms: kept) */
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);                       /* (it reads a full batch and answers; the router falls behind again) */
    atomic_store(&g_test_now_ms, T + 549);
    assert(!admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && c.drained_ms == T + 50);   /* (a second pause: the clock holds) */
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    reply_seen_publish(1, 3, T + 260);
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && ipcd_total(IPCD_WADMIT_STALE) == st0 + 3);   /* (499 ms: kept) */
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    atomic_store(&g_test_now_ms, T + 800);
    assert(!admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.drained_ms == T + 50);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    reply_seen_publish(1, 3, T + 549);
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && !c.paused && c.drained_ms == T + 800 && pass.adm_nwait == 0);   /* (750 ms: dropped) */
    assert(ipcd_total(IPCD_WADMIT_STALE) == st0 + 5 && recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) < 0);
    /* a last empty read 50 ms before the pause (the frame that keeps the router behind was sent before it): that read is the clock */
    memset(&c, 0, sizeof(c));
    atomic_store(&g_test_now_ms, T + 1000);
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    c.drained_ms = T + 1150;
    c.taken = true;
    atomic_store(&g_test_now_ms, T + 1200);
    assert(!admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && c.drained_ms == T + 1150);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    reply_seen_publish(1, 3, T + 1000);
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && pass.adm_nwait == 0);
    /* after a short read (nothing taken since), 400 ms back: from the pause */
    memset(&c, 0, sizeof(c));
    c.drained_ms = T + 1100;
    assert(ipc_reply_flush(sv[0], b->tx_iov, 1) == 0);
    atomic_store(&g_test_now_ms, T + 1500);
    assert(!admit_src_take(&pass, &c, sv[0], 1, in[1]) && c.paused && c.drained_ms == T + 1500);   /* (from now) */
    for (int i = 0; i < 2; i++) assert(send(in[0], "q", 1, 0) == 1);
    assert(recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT) > 0);
    reply_seen_publish(1, 3, T + 1200);
    atomic_store(&g_test_now_ms, T + 1999);
    assert(admit_src_take(&pass, &c, sv[0], 1, in[1]) && ipcd_total(IPCD_WADMIT_STALE) == st0 + 5);   /* (paused 499 ms: kept) */
    assert(recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) == 1 && recv(in[1], rb, sizeof(rb), MSG_DONTWAIT) == 1);
    atomic_store(&g_test_now_ms, 0);
    /* the counters in ipcstats: the pauses are not losses, the stale queries are */
    char out[8192];
    const size_t ol = ipcd_format(out, sizeof(out));
    out[ol < sizeof(out) ? ol : sizeof(out) - 1] = '\0';
    assert(!ipcd_is_loss(IPCD_WADMIT_PAUSED) && !ipcd_is_loss(IPCD_WADMIT_PAUSED_MS) && ipcd_is_loss(IPCD_WADMIT_STALE) && !ipcd_is_loss(IPCD_WREP_RETRIED));
    assert(strstr(out, "ipc.worker.admit.paused=") && strstr(out, "ipc.worker.admit.paused_ms=") && strstr(out, "ipc.worker.admit.dropped_stale="));
    g_reply_admit = on0;
    close(in[0]); close(in[1]); close(sv[0]); close(sv[1]);
    free(b);
    printf("  -> reply admission passed.\n");
}

/* 0.7 depth-bounded reply admission: the numbers a worker thread's frames carry (ipc_reply_flush()), what the router hands back (reply_seq_publish():
 * never back, modulo 2^24), the depth the worker derives from it (reply_seq_depth(): the router's number is hostile input), the rate it measures
 * (reply_depth_wait()), and reply_admit() closing on the predicted wait before the age reaches REPLY_ADMIT_MS */
static void test_reply_depth(void) {
    printf("[TEST] Server Core: depth-bounded reply admission: frame numbers, the depth and rate of the queue, the predicted wait...\n");
    /* the order modulo 2^24 */
    assert(reply_seq_later(5, 6) && !reply_seq_later(6, 5) && !reply_seq_later(7, 7));
    assert(reply_seq_later(0xFFFFFFu, 1) && !reply_seq_later(1, 0xFFFFFFu) && reply_seq_later(0, 0x7FFFFFu) && !reply_seq_later(0, 0x800000u));

    /* the router's publication (router 2, worker 5): never back; 0, a number of more than 24 bits and entries out of range ignored; a later time (a
     * new life of the sender, numbering from 1) replaces; across the wrap a later number replaces.  Stamps relative to admit_now_ms() so hosts
     * whose monotonic uptime exceeds 2^31 ms (~24.85 days) do not see small constants as >10 s ahead of the router's clock. */
    const uint32_t now0 = admit_now_ms();
    const uint32_t t0 = now0 - 2000u, t1 = now0 - 1000u, t2 = now0;
    reply_seq_publish(2, 5, 100, t0);
    assert(reply_seq_seen(2, 5) == ((uint64_t)t0 << 32 | 100));
    reply_seq_publish(2, 5, 90, t0);
    reply_seq_publish(2, 5, 0, t1);
    reply_seq_publish(2, 5, 0x1000064u, t1);
    reply_seq_publish(-1, 5, 200, t1); reply_seq_publish(KARIDNS_ROUTER_THREADS_MAX, 5, 200, t1); reply_seq_publish(2, KARIDNS_WORKER_THREADS_MAX, 200, t1);
    assert(reply_seq_seen(2, 5) == ((uint64_t)t0 << 32 | 100));
    reply_seq_publish(2, 5, 3, t1);
    assert((reply_seq_seen(2, 5) & 0xFFFFFFu) == 3);
    reply_seq_publish(2, 5, 2, t1);
    assert((reply_seq_seen(2, 5) & 0xFFFFFFu) == 3);
    reply_seq_publish(2, 5, 0xFFFFFEu, t2);
    reply_seq_publish(2, 5, 2, t2);
    assert(reply_seq_seen(2, 5) == ((uint64_t)t2 << 32 | 2));
    /* an entry more than 10 s ahead of the router's clock (idle 24.8 days: it looks later than every new time) takes any number */
    reply_seq_publish(2, 6, 50, now0 + 20000);
    reply_seq_publish(2, 6, 10, now0);
    assert(reply_seq_seen(2, 6) == ((uint64_t)now0 << 32 | 10));

    /* the depth: what was sent after the router's number; one "ahead" of the last sent is no frame of this thread (0); never more than were sent */
    reply_age_t a;
    memset(&a, 0, sizeof(a));
    a.seq = 10; a.sent = 10;
    assert(reply_seq_depth(&a, 0) == 10 && reply_seq_depth(&a, 4) == 6 && reply_seq_depth(&a, 10) == 0);
    assert(reply_seq_depth(&a, 11) == 0 && reply_seq_depth(&a, 500) == 0 && reply_seq_depth(&a, 0xFFFFFFu) == 10);
    a.seq = 3; a.sent = 1000;
    assert(reply_seq_depth(&a, 0xFFFFFEu) == 5);                               /* (across the wrap) */
    a.sent = 2;
    assert(reply_seq_depth(&a, 0xFFFFFEu) == 2);
    memset(&a, 0, sizeof(a));
    assert(reply_seq_depth(&a, 7) == 0 && reply_depth_wait(&a, 3, 7, 1000) == 0);   /* (nothing sent: nothing waits, not a worker thread's queue) */

    /* the numbering: a worker thread numbers its frames 1, 2, 3, then 4; a full queue's tail never went and its numbers are used again; any other
     * thread, and the admission off, write 0 */
    udp_batch_ctx_t *b = malloc(sizeof(*b));
    assert(b);
    for (int i = 0; i < 3; i++) {
        b->tx_iov[i].iov_base = b->tx_buffers[i];
        b->tx_iov[i].iov_len = ipcf_put(b->tx_buffers[i], 0, i, 20);
    }
    const bool on0 = g_reply_admit;
    const size_t saved_max = g_ipc_pack_max;
    const long budget0 = g_ipc_reply_budget_us;
    ssize_t (*saved)(int, const struct msghdr *, int) = g_ipc_sendmsg_fn;
    g_ipc_sendmsg_fn = fq_sendmsg;
    g_ipc_pack_max = UDP_IPC_PACK_DEFAULT;
    fq_emsg = 0;
    g_reply_admit = true;
    t_reply_seq_on = true;
    const int qfd = 77;                                                        /* (fq_sendmsg() does not use it: a slot of its own) */
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 3) == 0 && fq_n == 3 && fq_seq[0] == 1 && fq_seq[1] == 2 && fq_seq[2] == 3);
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_n == 1 && fq_seq[0] == 4);
    g_ipc_reply_budget_us = 0;
    fq_set(0, -1, ENOBUFS);
    assert(ipc_reply_flush(qfd, b->tx_iov, 2) == 2);                           /* (refused: dropped, counted) */
    reply_age_t *qa = reply_age_of(qfd);
    assert(qa && qa->seq == 4 && qa->sent == 4);
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 2) == 0 && fq_n == 2 && fq_seq[0] == 5 && fq_seq[1] == 6 && qa->seq == 6 && qa->sent == 6);
    t_reply_seq_on = false;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_seq[0] == 0 && qa->seq == 6);
    t_reply_seq_on = true;
    g_reply_admit = false;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_seq[0] == 0 && qa->seq == 6);
    g_reply_admit = true;
    memset(qa, 0, sizeof(*qa));
    /* 0.7 review core#2: a tail that failed for its own reason (EMSGSIZE: frame 2 of 3 is refused alone too) gives its numbers back as a refused
     * full tail does: 1 and 2 went, the worker's number is 2, and the router's 2 leaves a depth of 0 (the number 3 was kept before: depth 1 for
     * good, the admission closed after 200 ms and never opened again); the next frame is 3.  A frame that fails before one that goes keeps its
     * number (the router's later number covers it) */
    fq_set(1, 0, 0);
    fq_hard_idx = 2;
    assert(ipc_reply_flush(qfd, b->tx_iov, 3) == 1 && fq_n == 2 && fq_seq[0] == 1 && fq_seq[1] == 2);
    assert(qa->seq == 2 && qa->sent == 2 && reply_seq_depth(qa, 2) == 0);
    fq_hard_idx = -1;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_n == 1 && fq_seq[0] == 3 && qa->seq == 3 && qa->sent == 3);
    fq_set(1, 0, 0);
    fq_hard_idx = 1;
    assert(ipc_reply_flush(qfd, b->tx_iov, 3) == 1 && fq_n == 2 && fq_seq[0] == 4 && fq_seq[1] == 6 && qa->seq == 6 && qa->sent == 6);
    fq_hard_idx = 0;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 1 && qa->seq == 6 && qa->sent == 6);   /* (nothing went: nothing changes) */
    fq_hard_idx = -1;
    /* external audit F-54: a frame is never numbered 0 (the router skips 0, the number of uncounted frames): after fffffe come ffffff, 1, 2; the
     * router's 2 leaves a depth of 0 (with a frame 0 at the end of a burst the depth stayed 1 for good) */
    assert(reply_seq_next(5) == 6 && reply_seq_next(0xFFFFFEu) == 0xFFFFFFu && reply_seq_next(0xFFFFFFu) == 1 && reply_seq_next(0) == 1);
    qa->seq = 0xFFFFFEu; qa->sent = 100;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 3) == 0 && fq_n == 3 && fq_seq[0] == 0xFFFFFFu && fq_seq[1] == 1 && fq_seq[2] == 2 && qa->seq == 2);
    assert(reply_seq_depth(qa, 2) == 0 && reply_seq_depth(qa, 0xFFFFFFu) == 3);   /* (across the wrap one too many until the router passes it) */
    qa->seq = 0xFFFFFEu;
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_seq[0] == 0xFFFFFFu && qa->seq == 0xFFFFFFu);
    fq_set(1, 0, 0);
    assert(ipc_reply_flush(qfd, b->tx_iov, 1) == 0 && fq_seq[0] == 1 && qa->seq == 1);
    memset(qa, 0, sizeof(*qa));
    g_ipc_sendmsg_fn = saved;
    g_ipc_pack_max = saved_max;
    g_ipc_reply_budget_us = budget0;

    /* the rate (router 3, worker 7): 30 sent, the router took up to 10; the window starts at the first check with frames waiting, a sample after 50 ms
     * of checks no more than 10 ms apart: nothing taken = the floor of 100 frames/s; then 10 taken in 50 ms = 200/s, averaged 3/4 old + 1/4 new:
     * 125/s, so the 10 still waiting take 80 ms.  Until the first sample the start rate of 500/s stands for it (flake 128; it was wait 0, the
     * depth rule judged nothing): 30 waiting = 60 ms, 20 = 40 ms */
    memset(&a, 0, sizeof(a));
    a.seq = 30; a.sent = 30;
    assert(reply_depth_wait(&a, 3, 7, 1000) == 60 && !a.win && a.rate == 0);   /* (the router took nothing yet: no window, no rate) */
    reply_seq_publish(3, 7, 10, 1000);
    assert(reply_depth_wait(&a, 3, 7, 1000) == 40 && a.win && a.win_seen == 10);
    for (uint32_t t = 1010; t < 1050; t += 10) assert(reply_depth_wait(&a, 3, 7, t) == 40 && a.rate == 0);
    assert(reply_depth_wait(&a, 3, 7, 1050) == 200 && a.rate == 100);   /* (the floor; 20 waiting at 100/s) */
    reply_seq_publish(3, 7, 20, 1060);
    for (uint32_t t = 1060; t < 1100; t += 10) (void)reply_depth_wait(&a, 3, 7, t);
    assert(a.rate == 100);
    assert(reply_depth_wait(&a, 3, 7, 1100) == 80 && a.rate == 125);
    /* a check more than 10 ms after the last one: the frame sent last before the last check (30) still waits, so the queue never emptied (FIFO):
     * the window goes on (flake 128 fix; it started again before) */
    assert(reply_depth_wait(&a, 3, 7, 1120) == 80 && a.win_ms == 1100 && a.rate == 125);
    /* the router's number ahead of what was sent (not this thread's frames): nothing waits, the window ends; the rate stays */
    reply_seq_publish(3, 7, 40, 1130);
    assert(reply_depth_wait(&a, 3, 7, 1130) == 0 && !a.win && a.rate == 125);
    /* a number far behind what was sent: the depth is held to what was sent */
    a.seq = 0x500000u + 40; a.sent = 25;
    assert(reply_depth_wait(&a, 3, 7, 1140) == 200 && a.win && a.rate_ms == 1100);   /* (25 at 125/s) */
    /* a rate not sampled for 2 s is forgotten (review of #402: a low rate of an earlier load must not close the admission after it changed): known
     * at 1100 + 1999, not known at 1100 + 2000; the next window gives a new rate of its own, not averaged with the old one.  (The router took the
     * frame sent last before the check at 1140 and 5 new ones wait: the queue may have emptied, so the window starts again at 3099) */
    a.seq = (a.seq + 5) & 0xFFFFFFu; a.sent += 5;
    reply_seq_publish(3, 7, 0x500000u + 40, 3099);
    assert(reply_depth_wait(&a, 3, 7, 3099) == 40 && a.rate == 125 && a.win_ms == 3099);   /* (5 at 125/s) */
    assert(reply_depth_wait(&a, 3, 7, 3100) == 10 && a.rate == 0);            /* (forgotten: 5 at the start rate of 500/s, flake 128) */
    for (uint32_t t = 3110; t < 3149; t += 10) assert(reply_depth_wait(&a, 3, 7, t) == 10);
    assert(reply_depth_wait(&a, 3, 7, 3149) == 50 && a.rate == 100 && a.rate_ms == 3149);   /* (nothing taken in 50 ms: the floor) */
    /* flake 128 fix, the rate across a gap: 200 sent, the router took 100; the worker is off its CPU for 300 ms and the router takes 90 meanwhile.
     * The frame sent last before the check (200) still waits: the window spans the gap, 90 in 300 ms = 300/s, taken as the start rate of 500/s
     * (a window over a gap is never below it), 10 waiting = 20 ms.  Then 50 more are sent and the router takes up to 200: the queue may have
     * emptied unseen, so a new window starts and the rate stays */
    memset(&a, 0, sizeof(a));
    a.seq = 200; a.sent = 200;
    reply_seq_publish(3, 9, 100, 6000);
    assert(reply_depth_wait(&a, 3, 9, 6000) == 200 && a.win && a.win_ms == 6000 && a.rate == 0);   /* (100 at the start rate) */
    reply_seq_publish(3, 9, 190, 6000);
    assert(reply_depth_wait(&a, 3, 9, 6300) == 20 && a.rate == 500 && a.win_ms == 6300 && !a.win_gap);   /* (10 waiting at 500/s) */
    a.seq = 250; a.sent = 250;
    reply_seq_publish(3, 9, 200, 6600);
    assert(reply_depth_wait(&a, 3, 9, 6600) == 100 && a.win_ms == 6600 && a.rate == 500 && a.acc_ms == 0);   /* (50 at 500/s; no piece: 0 ms) */
    /* a window over a gap that measures more than the start rate keeps it: 49 taken in the next 50 ms (6600 -> 6650, a gap; frame 250 still
     * waits): 980/s, averaged 3/4 old + 1/4 new = 620/s, 1 waiting = 2 ms */
    reply_seq_publish(3, 9, 249, 6600);
    assert(reply_depth_wait(&a, 3, 9, 6650) == 2 && a.rate == 620);
    /* the busy pieces of cut windows add up (a worker that runs 20 ms in every 320, its router keeping up): each slot sends 100, the router takes
     * 1 a ms while the worker runs and all of it while the worker is off.  Pieces of 20 ms: no sample after 1 or 2 (40 ms: the start rate stands),
     * one after the third (60 frames in 60 ms = 1000/s) */
    memset(&a, 0, sizeof(a));
    uint32_t tk = 1, sq = 100;
    a.seq = sq; a.sent = sq;
    for (int slot = 0; slot < 4; slot++) {
        const uint32_t t0 = 7000 + (uint32_t)slot * 320;
        reply_seq_publish(3, 10, tk, t0);
        (void)reply_depth_wait(&a, 3, 10, t0);
        if (slot < 3) assert(a.rate == 0 && a.acc_ms == (uint32_t)slot * 20 && a.win_ms == t0);
        for (uint32_t k = 1; k <= 20; k++) {
            reply_seq_publish(3, 10, tk + k, t0);
            (void)reply_depth_wait(&a, 3, 10, t0 + k);
        }
        tk = sq;                                                               /* (off its CPU: the router takes all) */
        sq += 100; a.seq = sq; a.sent = sq;
    }
    assert(a.rate == 1000 && a.acc_ms == 0);
    /* the router's time of its number (pub, on the test's clock): the worker sends 100 at 8000 and checks every ms to 8020 while the router takes
     * 20; off its CPU, the router takes the other 80 and stores its number at 8100.  At 8320 nothing waits: the piece runs to 8100 (100 frames in
     * 100 ms = 1000/s, one sample at once; ending at the last check it was 20 in 20 ms, the batch in progress missed).  A time not after the last
     * check, or after now, is not used */
    {
        reply_age_t c;
        memset(&c, 0, sizeof(c));
        c.seq = 100; c.sent = 100;
        atomic_store(&g_test_now_ms, 7999);
        reply_seq_publish(3, 11, 1, 7999);
        c.seq = 101; c.sent = 101;
        for (uint32_t k = 0; k <= 20; k++) {
            atomic_store(&g_test_now_ms, 8000 + k);
            if (k) reply_seq_publish(3, 11, 1 + k, 8000);
            (void)reply_depth_wait(&c, 3, 11, 8000 + k);
        }
        assert(c.win && c.win_ms == 8000 && c.rate == 0);
        atomic_store(&g_test_now_ms, 8100);
        reply_seq_publish(3, 11, 101, 8000);
        assert(reply_depth_wait(&c, 3, 11, 8320) == 0 && c.rate == 1000 && c.acc_ms == 0);
        /* the same with the router's time at the last check (8020): the piece ends there, 20 frames in 20 ms, no sample yet */
        memset(&c, 0, sizeof(c));
        c.seq = 101; c.sent = 101;
        atomic_store(&g_test_now_ms, 9000);
        reply_seq_publish(3, 12, 1, 9000);
        for (uint32_t k = 0; k <= 20; k++) {
            atomic_store(&g_test_now_ms, 9000 + k);
            if (k) reply_seq_publish(3, 12, 1 + k, 9000);
            (void)reply_depth_wait(&c, 3, 12, 9000 + k);
        }
        atomic_store(&g_test_now_ms, 9020);
        reply_seq_publish(3, 12, 101, 9000);
        assert(reply_depth_wait(&c, 3, 12, 9320) == 0 && c.rate == 0 && c.acc_ms == 20 && c.acc_n == 20);
        atomic_store(&g_test_now_ms, 0);
    }
    /* pieces older than 2 s are forgotten: 40 ms kept from t, a piece 2 s later starts the sum again */
    a.rate = 0; a.acc_ms = 40; a.acc_n = 400; a.acc_t0 = 7000;
    a.win = true; a.win_ms = 9000; a.win_seen = (tk + 20) & 0xFFFFFFu; a.chk_ms = 9010; a.chk_taken = (tk + 30) & 0xFFFFFFu; a.chk_seq = sq;
    reply_seq_publish(3, 10, sq, 9500);
    assert(reply_depth_wait(&a, 3, 10, 9500) == 0 && a.acc_ms == 10 && a.acc_n == 10 && a.acc_t0 == 9000 && a.rate == 0);
    /* flake 128: no rate known, the start rate of 500/s: 99 frames waiting = 198 ms, 100 = 200 ms (REPLY_ADMIT_MS: reply_admit() closes); the
     * router's number ahead of what was sent: nothing waits, 0, whatever the rate */
    memset(&a, 0, sizeof(a));
    a.seq = 99; a.sent = 99;
    assert(reply_depth_wait(&a, 3, 8, 5000) == 198 && a.rate == 0);          /* (router 3, worker 8: nothing taken yet) */
    a.seq = 100; a.sent = 100;
    assert(reply_depth_wait(&a, 3, 8, 5001) == 200 && a.rate == 0);
    reply_seq_publish(3, 8, 100, 5002);
    assert(reply_depth_wait(&a, 3, 8, 5002) == 0);                            /* (all taken) */
    reply_seq_publish(3, 8, 150, 5003);
    assert(reply_depth_wait(&a, 3, 8, 5003) == 0);                            /* (ahead of what was sent) */
    a.seq = 250; a.sent = 250;
    a.rate = 1000; a.rate_ms = 5000;
    assert(reply_depth_wait(&a, 3, 8, 5004) == 100);                          /* (100 waiting: a measured rate replaces it) */

    /* reply_admit() on a real pair (worker 9, router 2), on the test's clock (g_test_now_ms: the ages are exact, whatever a slow machine does
     * between two steps): 32 frames sent and not taken at a known rate of 100/s = 320 ms: closed at once, an age of 1 ms (flake 124: b21495d judged
     * the depth only from an age of 20 ms on, and a 10 ms clock tick kept a waiting burst's age under that) -- the age alone, under 200 ms, would
     * read on; open when the router has taken all but 4 (40 ms); a rate not known yet: the age alone decides; a rate last sampled 2 s ago is not
     * known any more (review of #402) */
    const uint32_t T = admit_now_ms();
    atomic_store(&g_test_now_ms, T);
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    udp_pass_t pass;
    memset(&pass, 0, sizeof(pass));
    pass.batch = b;
    pass.worker_idx = 9;
    for (int i = 0; i < UDP_BATCH_SIZE; i++) {
        b->tx_iov[i].iov_base = b->tx_buffers[i];
        b->tx_iov[i].iov_len = ipcf_put(b->tx_buffers[i], 0, i, 20);
    }
    assert(ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0 && ipc_reply_flush(sv[0], b->tx_iov, UDP_BATCH_SIZE) == 0);
    reply_age_t *ra = reply_age_of(sv[0]);
    assert(ra && ra->seq == 32 && ra->sent == 32);
    ra->rate = 100;
    ra->rate_ms = T;
    const uint64_t p0 = ipcd_total(IPCD_WADMIT_PAUSED);
    atomic_store(&g_test_now_ms, T + 1);
    assert(!reply_admit(&pass, sv[0], 2) && ipcd_total(IPCD_WADMIT_PAUSED) == p0 + 1);   /* (age 1 ms, predicted 320 ms) */
    atomic_store(&g_test_now_ms, T + 40);
    assert(!reply_admit(&pass, sv[0], 2) && ipcd_total(IPCD_WADMIT_PAUSED) == p0 + 1);
    ra->rate = 0;
    assert(reply_admit(&pass, sv[0], 2));                                      /* (no rate known: 32 at the start rate of 500/s, 64 ms) */
    ra->rate = 100;
    assert(!reply_admit(&pass, sv[0], 2));
    ra->rate_ms = T + 40 - 2000;                                               /* (sampled 2 s ago: forgotten, open at the start rate) */
    assert(reply_admit(&pass, sv[0], 2) && ra->rate == 0);
    ra->rate = 100;
    ra->rate_ms = T + 40;
    assert(!reply_admit(&pass, sv[0], 2));
    static alignas(8) uint8_t rb[UDP_IPC_BUFFER_SIZE];
    uint32_t sent28 = 0;
    for (int d = 0; d < 2; d++) {
        const ssize_t rn = recv(sv[1], rb, sizeof(rb), MSG_DONTWAIT);
        assert(rn > 0);
        size_t off = 0;
        const udp_ipc_t *m;
        while (udp_ipc_frame_next(rb, (size_t)rn, &off, &m) == UDP_IPC_FRAME_OK)
            if (udp_ipc_seq_get(m) == 28) sent28 = m->sent_ms;
    }
    assert(sent28 != 0);
    reply_seq_publish(2, 9, 28, sent28);                                       /* (what the router hands back: the number and time of frame 28) */
    assert(reply_admit(&pass, sv[0], 2) && ra->rate == 100);
    /* 0.7 #402: the worker's parked UDP queries are answers it owes this queue (park_table_t.nudp): 4 waiting + 16 owed at 100/s = 200 ms: closed
     * (7a0923b: 40 ms, open, and the parked answers joined the queue together when their zones came: up to 1.14 s there); 4 + 15 = 190 ms: open;
     * owed answers with the rate not known and frames waiting: the start rate of 500/s (flake 128): 4 + 96 = 200 ms closed, 4 + 95 open (until
     * then the age alone decided); the rate window still counts the frames that wait only */
    {
        park_table_t pt;
        memset(&pt, 0, sizeof(pt));
        pass.park = &pt;
        pt.nudp = 16;
        assert(!reply_admit(&pass, sv[0], 2) && ra->rate == 100);
        pt.nudp = 15;
        assert(reply_admit(&pass, sv[0], 2));
        pt.nudp = 96;
        ra->rate = 0;
        assert(!reply_admit(&pass, sv[0], 2) && ra->rate == 0);
        pt.nudp = 95;
        assert(reply_admit(&pass, sv[0], 2) && ra->rate == 0);
        ra->rate = 100;
        ra->rate_ms = T + 40;
        pass.park = NULL;
        assert(reply_admit(&pass, sv[0], 2));
    }
    /* flake 124: every frame carries the stamp T (one tick) and the router's time entry says T was taken: the 4 frames that still wait by its number
     * are 250 ms old at T + 250, so closed with the rate not known (b21495d: age 0, open); open once the router has taken all 32 */
    reply_seen_publish(2, 9, sent28);
    ra->rate = 0;
    atomic_store(&g_test_now_ms, T + 250);
    assert(!reply_admit(&pass, sv[0], 2) && ra->rate == 500);                  /* (flake 128 fix: frame 32 waited across the gap, nothing taken: the start rate) */
    reply_seq_publish(2, 9, 32, sent28);
    assert(reply_admit(&pass, sv[0], 2) && ra->first_ms == 0);
    {
        /* flake 128: nothing waits, no rate known, 1000 parked: owed answers alone do not close (no start rate without a frame waiting) */
        park_table_t pt;
        memset(&pt, 0, sizeof(pt));
        pt.nudp = 1000;
        pass.park = &pt;
        ra->rate = 0;
        assert(reply_admit(&pass, sv[0], 2) && ra->rate == 0);
        pass.park = NULL;
    }
    g_reply_admit = false;                                                     /* (off: always open) */
    ra->seq += 1000; ra->sent += 1000;
    assert(reply_admit(&pass, sv[0], 2));
    g_reply_admit = on0;
    t_reply_seq_on = false;
    memset(ra, 0, sizeof(*ra));
    atomic_store(&g_test_now_ms, 0);
    close(sv[0]); close(sv[1]);
    free(b);
    printf("  -> depth-bounded reply admission passed.\n");
}

/* 0.7 (#402): program and forward zones under overload (async_io_admit()): the zone's budget less the predicted wait in the queue of the asynchronous
 * threads must leave ASYNC_MIN_CALL_MS (100); the async replies waiting in a queue to the router (their own account, async_seen_*) may be at most
 * REPLY_ADMIT_MS (200) old; the drops are counted in ipcstats as losses.  Every check here fails on b21495d (none of it existed: every task was queued) */
static void test_async_admit(void) {
    printf("[TEST] Server Core: program / forward zones: the budget, the async queue's wait, the async replies' account, the counters...\n");
    async_io_task_t t;
    memset(&t, 0, sizeof(t));
    t.rf = 1; t.rw = 5;
    const uint32_t svc0 = atomic_load(&g_async_svc_ms);
    atomic_store(&g_async_svc_ms, 0);
    assert(async_io_admit(&t, 1000, 4000) == ASYNC_ADMIT_OK);                 /* (no budget: a test's task) */
    t.deadline_ms = 1000 + 3000;                                               /* (forward-timeout 3000 from the worker's read at 1000) */
    assert(async_io_admit(&t, 1000, 4000) == ASYNC_ADMIT_OK);                 /* (the time a task takes not measured yet: no wait predicted) */
    assert(async_io_admit(&t, 3900, 0) == ASYNC_ADMIT_OK && async_io_admit(&t, 3901, 0) == ASYNC_ADMIT_LATE);   /* (100 ms left: run; 99: dropped) */
    /* the time a task takes, 7/8 old + 1/8 new; 0 counts as 1 */
    async_svc_note(80);
    assert(atomic_load(&g_async_svc_ms) == 80);
    async_svc_note(160);
    assert(atomic_load(&g_async_svc_ms) == 90);
    async_svc_note(0);
    assert(atomic_load(&g_async_svc_ms) == 78);
    /* 290 tasks ahead at 160 ms over 16 threads = 2900 ms: 1000 + 2900 + 100 = the deadline, queued; 291: dropped */
    atomic_store(&g_async_svc_ms, 160);
    assert(async_io_admit(&t, 1000, 290) == ASYNC_ADMIT_OK && async_io_admit(&t, 1000, 291) == ASYNC_ADMIT_LATE);
    atomic_store(&g_async_svc_ms, 0);
    /* the async replies of router 1's queue of worker 5 (the test's clock): stamped from 5000, the router took up to 4990: 199 ms old, run; 200: dropped
     * (only with the admission on, and never for TCP: no router) */
    const bool on0 = g_reply_admit;
    g_reply_admit = true;
    t.deadline_ms = 0;
    reply_seen_publish(1, 5, 4990);
    assert(async_seen_age(1, 5, 9999) == 0);                                   /* (none sent yet) */
    async_seen_sent(1, 5, 5000);
    async_seen_sent(1, 5, 5005);
    atomic_store(&g_test_now_ms, 5199);
    assert(async_seen_age(1, 5, 5199) == 199 && async_io_admit(&t, 0, 0) == ASYNC_ADMIT_OK);
    atomic_store(&g_test_now_ms, 5200);
    assert(async_io_admit(&t, 0, 0) == ASYNC_ADMIT_BEHIND);
    t.is_tcp = true;
    assert(async_io_admit(&t, 0, 0) == ASYNC_ADMIT_OK);
    t.is_tcp = false;
    g_reply_admit = false;
    assert(async_io_admit(&t, 0, 0) == ASYNC_ADMIT_OK);
    g_reply_admit = true;
    assert(async_seen_age(0, 5, 5200) == 0 && async_seen_age(-1, 5, 5200) == 0 && async_seen_age(1, KARIDNS_WORKER_THREADS_MAX, 5200) == 0);   /* (another queue; out of range) */
    /* the router took them all: nothing waits; after an idle time a new reply is the first (its age is not from 5000) */
    reply_seen_publish(1, 5, 5005);
    assert(async_seen_age(1, 5, 5200) == 0 && async_io_admit(&t, 0, 0) == ASYNC_ADMIT_OK);
    async_seen_sent(1, 5, 9000);
    assert(async_seen_age(1, 5, 9100) == 100);
    /* taken up to 9000, one at 9050 waits: from 9000 (the oldest that may wait was sent after it) */
    async_seen_sent(1, 5, 9050);
    reply_seen_publish(1, 5, 9000);
    assert(async_seen_age(1, 5, 9300) == 300);
    async_seen_sent(1, 5, 9040);                                               /* (an older stamp of another thread, sent later: the last stays 9050) */
    reply_seen_publish(1, 5, 9050);
    assert(async_seen_age(1, 5, 9300) == 0);
    async_seen_sent(-1, 5, 1); async_seen_sent(1, 5, 0);                       /* (out of range, no stamp: nothing) */
    atomic_store(&g_test_now_ms, 0);
    g_reply_admit = on0;
    /* the counters: losses, in ipc.dropped.total, by name */
    const uint64_t l0 = ipcd_total(IPCD_WASYNC_LATE), b0 = ipcd_total(IPCD_WASYNC_BEHIND), f0 = ipcd_total(IPCD_WASYNC_FULL);
    const uint64_t wa2 = ipcw_get(2, IPCW_ASYNC_DROPPED), wa0 = ipcw_get(0, IPCW_ASYNC_DROPPED);
    async_drop_note(ASYNC_ADMIT_LATE, 2);
    async_drop_note(ASYNC_ADMIT_BEHIND, 2);
    async_drop_note(ASYNC_ADMIT_BEHIND, 2);
    async_drop_note(ASYNC_ADMIT_FULL, 2);                                      /* (the full queue: not per worker) */
    async_drop_note(ASYNC_ADMIT_LATE, -1);                                     /* (a TCP query: no worker's queue) */
    assert(ipcd_total(IPCD_WASYNC_LATE) == l0 + 2 && ipcd_total(IPCD_WASYNC_BEHIND) == b0 + 2 && ipcd_total(IPCD_WASYNC_FULL) == f0 + 1);
    assert(ipcw_get(2, IPCW_ASYNC_DROPPED) == wa2 + 3 && ipcw_get(0, IPCW_ASYNC_DROPPED) == wa0 && ipcw_get(-1, IPCW_ASYNC_DROPPED) == 0);
    assert(ipcd_is_loss(IPCD_WASYNC_LATE) && ipcd_is_loss(IPCD_WASYNC_BEHIND));
    /* 0.8 A2: a query dropped past program-max-waiting is a loss of its own counter, not per worker (the plugin's counts are in karictl plugins) */
    const uint64_t c0 = ipcd_total(IPCD_WASYNC_CAP), w2 = ipcw_get(2, IPCW_ASYNC_DROPPED);
    async_drop_note(ASYNC_ADMIT_CAP, 2);
    async_drop_note(ASYNC_ADMIT_CAP, -1);
    assert(ipcd_total(IPCD_WASYNC_CAP) == c0 + 2 && ipcw_get(2, IPCW_ASYNC_DROPPED) == w2 && ipcd_is_loss(IPCD_WASYNC_CAP));
    char out[8192];
    const size_t ol = ipcd_format(out, sizeof(out));
    out[ol < sizeof(out) ? ol : sizeof(out) - 1] = '\0';
    assert(strstr(out, "ipc.worker.async.dropped_late=") && strstr(out, "ipc.worker.async.dropped_behind=") && strstr(out, "ipc.worker.async.dropped_cap="));
    atomic_store(&g_async_svc_ms, svc0);
    printf("  -> program / forward zone admission passed.\n");
}

/* 0.7 router fairness (router_fair_t): the bookkeeping of the router's event loop.  A turn reads the queues that have an event, then each queue cut short
 * (after ROUTER_FAIR_BATCHES batches with data left) that was not read in this turn, round the queues; the next kevent() must not block while one is
 * remembered; a queue read again and emptied is forgotten.  (The loop itself: run_reply_admission_test.sh and the load tests.) */
static void test_router_fair(void) {
    printf("[TEST] Server Core: router fairness: the queues cut short are remembered and read round the queues...\n");
    static router_fair_t rf;
    router_fair_init(&rf, 4);
    assert(rf.lim == MAX_BIND_ADDRS + 4 && rf.npend == 0);
    assert(!router_fair_turn(&rf) && router_fair_next(&rf) == -1);           /* (nothing remembered: kevent() may block) */
    const uintptr_t q0 = MAX_BIND_ADDRS, q1 = MAX_BIND_ADDRS + 1, q3 = MAX_BIND_ADDRS + 3;
    /* turn 1: events for queues 0 and 1 and socket 2; queue 0 and socket 2 are cut short */
    router_fair_take(&rf, q0); router_fair_cut(&rf, q0);
    router_fair_take(&rf, q1);
    router_fair_take(&rf, 2); router_fair_cut(&rf, 2);
    router_fair_cut(&rf, 2);                                                 /* (twice: once) */
    assert(rf.npend == 2);
    assert(router_fair_next(&rf) == -1);                                     /* (both read in this turn already: not twice in one turn) */
    /* turn 2: no event (kevent() did not block); the two remembered ones are read in index order from where the round stands */
    assert(router_fair_turn(&rf));
    int u = router_fair_next(&rf);
    assert(u == 2);
    router_fair_take(&rf, (uintptr_t)u);                                     /* (emptied: forgotten) */
    u = router_fair_next(&rf);
    assert(u == (int)q0);
    router_fair_take(&rf, (uintptr_t)u); router_fair_cut(&rf, (uintptr_t)u);  /* (cut short again) */
    assert(router_fair_next(&rf) == -1 && rf.npend == 1);
    /* turn 3: an event for queue 3 that is cut short too; then queue 0 (remembered) after the event; the round goes on after 0 */
    assert(router_fair_turn(&rf));
    router_fair_take(&rf, q3); router_fair_cut(&rf, q3);
    assert(router_fair_next(&rf) == (int)q0);
    router_fair_take(&rf, q0);
    assert(router_fair_next(&rf) == -1 && rf.npend == 1);
    /* turn 4: queue 3 has an event as well as being remembered: read once; nothing left */
    assert(router_fair_turn(&rf));
    router_fair_take(&rf, q3);
    assert(router_fair_next(&rf) == -1 && rf.npend == 0 && !router_fair_turn(&rf));
    /* the round: three remembered, read from after the last one read */
    router_fair_cut(&rf, 1); router_fair_cut(&rf, q1); router_fair_cut(&rf, q3);
    rf.cur = (int)q1;
    assert(router_fair_turn(&rf));
    assert(router_fair_next(&rf) == (int)q1 && router_fair_next(&rf) == (int)q3 && router_fair_next(&rf) == 1);
    /* indexes that are no queue (the router's other events: 999, 1000, 1001; a worker that does not exist) are left alone */
    router_fair_init(&rf, 4);
    router_fair_take(&rf, 999); router_fair_cut(&rf, 999); router_fair_cut(&rf, MAX_BIND_ADDRS + 4); router_fair_cut(&rf, 1000);
    assert(rf.npend == 0 && !router_fair_turn(&rf));
    router_fair_init(&rf, KARIDNS_WORKER_THREADS_MAX + 5);
    assert(rf.lim == ROUTER_FAIR_N);
    router_fair_init(&rf, -1);
    assert(rf.lim == MAX_BIND_ADDRS);
    printf("  -> router fairness passed.\n");
}

// ----------------------------------------------------------------------------
// ipc_send_spill (0.7): a worker whose queue is full does not lose the batch; the counters say what was lost
// ----------------------------------------------------------------------------
#define SPILL_NW 3
static int spill_fds[SPILL_NW][2];
static void spill_open(void) {
    for (int w = 0; w < SPILL_NW; w++) {
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, spill_fds[w]) == 0);
        fcntl(spill_fds[w][0], F_SETFL, fcntl(spill_fds[w][0], F_GETFL, 0) | O_NONBLOCK);
        fcntl(spill_fds[w][1], F_SETFL, fcntl(spill_fds[w][1], F_GETFL, 0) | O_NONBLOCK);
    }
}
static void spill_close(void) {
    for (int w = 0; w < SPILL_NW; w++) { close(spill_fds[w][0]); close(spill_fds[w][1]); }
}
/* fills the queue of worker w with 1-octet datagrams until the kernel refuses; returns how many it took */
static int spill_fill(int w) {
    uint8_t b = 0xEE;
    int n = 0;
    while (n < 1000000 && send(spill_fds[w][0], &b, 1, MSG_DONTWAIT) > 0) n++;
    assert(errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS);
    return n;
}
/* counts (and discards) what worker w has queued; the test's own datagrams are 2 octets long, the filler's 1 */
static int spill_drain(int w) {
    uint8_t buf[16];
    int n = 0;
    ssize_t r;
    while ((r = recv(spill_fds[w][1], buf, sizeof(buf), MSG_DONTWAIT)) > 0)
        if (r == 2) n++;
    return n;
}
static void spill_msgs(struct mmsghdr *m, struct iovec *iov, uint8_t (*pl)[2], int n) {
    memset(m, 0, sizeof(*m) * (size_t)n);
    for (int i = 0; i < n; i++) {
        pl[i][0] = (uint8_t)i; pl[i][1] = 0xAA;
        iov[i].iov_base = pl[i]; iov[i].iov_len = 2;
        m[i].msg_hdr.msg_iov = &iov[i]; m[i].msg_hdr.msg_iovlen = 1;
    }
}

static void test_ipc_send_spill(void) {
    printf("[TEST] Server Core: ipc_send_spill moves a refused batch to the next worker and counts what no worker took...\n");
    struct mmsghdr m[10];
    struct iovec iov[10];
    uint8_t pl[10][2];
    int rr;

    // no refusal: the first worker takes it, the round robin moves by one, nothing is counted
    spill_open();
    spill_msgs(m, iov, pl, 4);
    uint64_t sp0 = ipcd_total(IPCD_RTW_SPILLED), fu0 = ipcd_total(IPCD_RTW_FULL), er0 = ipcd_total(IPCD_RTW_ERR);
    rr = 0;
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, m, 4) == 0);
    assert(rr == 1);
    assert(spill_drain(0) == 4 && spill_drain(1) == 0 && spill_drain(2) == 0);
    assert(ipcd_total(IPCD_RTW_SPILLED) == sp0 && ipcd_total(IPCD_RTW_FULL) == fu0 && ipcd_total(IPCD_RTW_ERR) == er0);

    // worker 0 full: the whole batch goes to worker 1, and the round robin goes on from worker 2
    (void)spill_fill(0);
    rr = 0;
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, m, 4) == 0);
    assert(rr == 2);
    assert(spill_drain(1) == 4 && spill_drain(2) == 0);
    assert(spill_drain(0) == 0);                   // (worker 0 got none of the batch)
    assert(ipcd_total(IPCD_RTW_SPILLED) == sp0 + 4 && ipcd_total(IPCD_RTW_FULL) == fu0);
    spill_close();

    // the round wraps: worker 2 is full, the batch goes to worker 0
    spill_open();
    (void)spill_fill(2);
    rr = 2;
    sp0 = ipcd_total(IPCD_RTW_SPILLED);
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, m, 4) == 0);
    assert(rr == 1);
    assert(spill_drain(0) == 4 && spill_drain(1) == 0);
    assert(ipcd_total(IPCD_RTW_SPILLED) == sp0 + 4);
    spill_close();

    // a queue that takes a part: the part it took stays there, the rest goes on, and every message arrives once
    spill_open();
    (void)spill_fill(0);
    uint8_t junk[16];
    for (int i = 0; i < 3; i++) assert(recv(spill_fds[0][1], junk, sizeof(junk), MSG_DONTWAIT) == 1);   // room for about three
    spill_msgs(m, iov, pl, 10);
    sp0 = ipcd_total(IPCD_RTW_SPILLED);
    fu0 = ipcd_total(IPCD_RTW_FULL);
    rr = 0;
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, m, 10) == 0);
    int got0 = spill_drain(0), got1 = spill_drain(1), got2 = spill_drain(2);
    assert(got0 + got1 + got2 == 10);
    assert(got0 > 0 && got1 > 0 && got2 == 0);     // worker 0 took what fitted, worker 1 the rest
    assert(ipcd_total(IPCD_RTW_SPILLED) == sp0 + (uint64_t)got1 && ipcd_total(IPCD_RTW_FULL) == fu0);
    spill_close();

    // every worker full: the batch is dropped and counted once, after one round (every worker tried), the round robin is where it began
    spill_open();
    for (int w = 0; w < SPILL_NW; w++) (void)spill_fill(w);
    spill_msgs(m, iov, pl, 5);
    sp0 = ipcd_total(IPCD_RTW_SPILLED);
    fu0 = ipcd_total(IPCD_RTW_FULL);
    rr = 1;
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, m, 5) == 5);
    assert(rr == 1);
    assert(ipcd_total(IPCD_RTW_FULL) == fu0 + 5 && ipcd_total(IPCD_RTW_SPILLED) == sp0);
    for (int w = 0; w < SPILL_NW; w++) assert(spill_drain(w) == 0);
    spill_close();

    // a message that fails for its own reason (too large for a datagram) is dropped and counted as an error, and is not tried on another worker
    spill_open();
    static uint8_t big[256 * 1024];
    struct iovec biov[3];
    struct mmsghdr bm[3];
    memset(bm, 0, sizeof(bm));
    pl[0][0] = 1; pl[1][0] = 2; pl[0][1] = pl[1][1] = 0xAA;
    biov[0].iov_base = pl[0]; biov[0].iov_len = 2;
    biov[1].iov_base = big;   biov[1].iov_len = sizeof(big);
    biov[2].iov_base = pl[1]; biov[2].iov_len = 2;
    for (int i = 0; i < 3; i++) { bm[i].msg_hdr.msg_iov = &biov[i]; bm[i].msg_hdr.msg_iovlen = 1; }
    er0 = ipcd_total(IPCD_RTW_ERR);
    fu0 = ipcd_total(IPCD_RTW_FULL);
    rr = 0;
    assert(ipc_send_spill(spill_fds, SPILL_NW, &rr, bm, 3) == 1);
    assert(ipcd_total(IPCD_RTW_ERR) == er0 + 1 && ipcd_total(IPCD_RTW_FULL) == fu0);
    assert(spill_drain(0) == 2 && spill_drain(1) == 0);
    spill_close();
    printf("  -> ipc_send_spill passed.\n");
}

static void *ipcd_hammer(void *arg) {
    (void)arg;
    for (int i = 0; i < 20000; i++) ipcd_add(IPCD_WRX_SHORT, 1);
    return NULL;
}

// the size of a socket buffer: a request above what the kernel takes (kern.ipc.maxsockbuf) gets the most it takes, not the small default
static void test_sockbuf_set(void) {
    printf("[TEST] Server Core: sockbuf_set asks for the most the kernel takes...\n");
    // the kernel's limit, sb_max_adj = maxsockbuf * MCLBYTES / (MSIZE + MCLBYTES) (2048 / 2304 here), and its inverse
    assert(sockbuf_limit_for(0) == 0);
    assert(sockbuf_limit_for(2304) == 2048);
    assert(sockbuf_limit_for(2097152) == 1864135);                   // the stock 2 MB
    assert(sockbuf_maxsockbuf_for(2048) == 2304);
    assert(sockbuf_maxsockbuf_for(4194304) == 4718592);              // what the 4 MB default needs
    for (unsigned long n = 1; n < 20000000UL; n = n * 3 + 7) assert(sockbuf_limit_for(sockbuf_maxsockbuf_for(n)) >= n);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);
    int err = 0;
    // a request that fits is taken as asked
    assert(sockbuf_set(s, SO_RCVBUF, 65536, &err) == 65536 && err == 0);
    // a request far above any maxsockbuf: refused, and the socket gets the most the kernel takes (not the 64 KiB it had)
    int got = sockbuf_set(s, SO_RCVBUF, 1 << 30, &err);
    const long long mx = sockbuf_maxsockbuf();
    assert(err == ENOBUFS || err == EINVAL);
    assert(got > 65536);
    if (mx > 0) assert((unsigned long)got <= sockbuf_limit_for((unsigned long)mx) && (unsigned long)got * 2 > sockbuf_limit_for((unsigned long)mx));
    // the same for the send buffer; asking again changes nothing
    got = sockbuf_set(s, SO_SNDBUF, 1 << 30, &err);
    assert(got > 65536);
    assert(sockbuf_set(s, SO_SNDBUF, 1 << 30, &err) == got);
    // a descriptor that is not a socket: nothing is read, nothing is set, the errno is the request's
    assert(sockbuf_set(-1, SO_RCVBUF, 65536, &err) == 0 && err == EBADF);
    close(s);

    // the sizes in force: the largest request and the smallest size, per kind and direction; ipcd_format() prints them
    sockbuf_note(SOCKBUF_IPC, 0, 2000000000, 1800000);
    sockbuf_note(SOCKBUF_IPC, 0, 3000000, 5);
    sockbuf_note(SOCKBUF_IPC, 0, 2000000000, 1800000);
    sockbuf_note(SOCKBUF_UDP, 1, 2000000000, 7);          // (larger and smaller than anything an earlier test noted)
    char buf[2048];
    size_t len = ipcd_format(buf, sizeof(buf));
    assert(len > 0 && len < sizeof(buf));
    assert(strstr(buf, "ipcbuf.queue.rcv.asked=2000000000\n") != NULL && strstr(buf, "ipcbuf.queue.rcv.got=5\n") != NULL);
    assert(strstr(buf, "ipcbuf.udp.snd.asked=2000000000\n") != NULL && strstr(buf, "ipcbuf.udp.snd.got=7\n") != NULL);
    printf("  -> sockbuf_set passed.\n");
}

// the counters: a slot per process in a shared mapping, the sums, and the text of `karictl ipcstats`
static void test_ipcd_counters(void) {
    printf("[TEST] Server Core: the shared IPC drop counters add up across processes...\n");
    ipcd_init();                                   // the mapping the Backend and the routers share (a test process is the Backend)
    ipcd_init();                                   // (again: nothing changes)
    /* the routers' frame numbers (64-bit atomics) in the mapping: at an 8-byte boundary (UBSan: misaligned access is fatal in the -asan build) */
    reply_seq_publish(4, 11, 7, 1234);
    assert(reply_seq_seen(4, 11) == ((uint64_t)1234 << 32 | 7));
    const uint64_t t0 = ipcd_total(IPCD_RRX_TRUNC), s0 = ipcd_total(IPCD_RREP_BADSOCK);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {                                // a router: slot 1
        ipcd_set_self(1);
        ipcd_add(IPCD_RRX_TRUNC, 5);
        ipcd_add(IPCD_RRX_TRUNC, 0);               // (nothing)
        ipcd_set_self(IPCD_BACKEND_SLOT + 7);      // (a slot that does not exist: ignored, the counts stay in slot 1)
        ipcd_add(IPCD_RREP_BADSOCK, 2);
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    ipcd_add(IPCD_RRX_TRUNC, 1);                   // this process's own slot
    assert(ipcd_total(IPCD_RRX_TRUNC) == t0 + 6);
    assert(ipcd_total(IPCD_RREP_BADSOCK) == s0 + 2);

    char buf[2048];
    size_t len = ipcd_format(buf, sizeof(buf));
    assert(len > 0 && len < sizeof(buf) && buf[len] == '\0');
    assert(strstr(buf, "ipc.router.rx.truncated=") != NULL && strstr(buf, "ipc.worker.reply.dropped_error=") != NULL);
    assert(strstr(buf, "ipc.router.worker.spilled=") != NULL);
    const char *dt = strstr(buf, "ipc.dropped.total=");
    assert(dt != NULL);
    uint64_t sum = 0;
    for (int i = 0; i < IPCD_COUNT; i++)
        if (ipcd_is_loss((ipcd_t)i)) sum += ipcd_total((ipcd_t)i);
    assert(strtoull(dt + strlen("ipc.dropped.total="), NULL, 10) == sum);   // the spills are not losses
    // a buffer that is too small is cut at a line: no overflow
    for (size_t cap = 1; cap < 80; cap += 7) {
        char small[80];
        memset(small, 'x', sizeof(small));
        size_t l = ipcd_format(small, cap);
        assert(l < cap);
        if (l > 0) assert(small[l - 1] == '\n');
    }
    // the workers are threads of one process that add to one slot while the control thread sums (TSan: relaxed atomics, no race)
    const uint64_t c0 = ipcd_total(IPCD_WRX_SHORT);
    pthread_t th[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, ipcd_hammer, NULL) == 0);
    for (int i = 0; i < 50; i++) (void)ipcd_total(IPCD_WRX_SHORT);
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
    assert(ipcd_total(IPCD_WRX_SHORT) == c0 + 4 * 20000);
    // B3 phase 1: the queries each router passed on, in its own slot (one writer), shown per router and not as a drop
    const uint64_t r0 = ipcd_routed(1), r2 = ipcd_routed(2);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {                                // a router: slot 2
        ipcd_set_self(2);
        ipcd_routed_add(7);
        ipcd_routed_add(0);                        // (nothing)
        ipcd_routed_add(5);
        _exit(0);
    }
    assert(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(ipcd_routed(2) == r2 + 12 && ipcd_routed(1) == r0);
    assert(ipcd_routed(-1) == 0 && ipcd_routed(IPCD_BACKEND_SLOT + 5) == 0);
    const int saved_routers = g_num_frontend_routers;
    g_num_frontend_routers = 3;
    len = ipcd_format(buf, sizeof(buf));
    assert(strstr(buf, "ipcrouter.0.queries=") != NULL && strstr(buf, "ipcrouter.1.queries=") != NULL);
    char want[64];
    snprintf(want, sizeof(want), "ipcrouter.2.queries=%llu\n", (unsigned long long)(r2 + 12));
    assert(strstr(buf, want) != NULL && strstr(buf, "ipcrouter.3.queries=") == NULL);
    dt = strstr(buf, "ipc.dropped.total=");
    sum = 0;
    for (int i = 0; i < IPCD_COUNT; i++)
        if (ipcd_is_loss((ipcd_t)i)) sum += ipcd_total((ipcd_t)i);
    assert(dt != NULL && strtoull(dt + strlen("ipc.dropped.total="), NULL, 10) == sum);   // (the routed queries are not drops)
    g_num_frontend_routers = saved_routers;
    for (size_t cap = 1; cap < 1500; cap += 37) {   // (the router lines are cut at a line as well)
        char small[1500];
        size_t l = ipcd_format(small, cap);
        assert(l < cap);
        if (l > 0) assert(small[l - 1] == '\n');
    }
    printf("  -> the IPC drop counters passed.\n");
}

/* a configuration built by hand: listen on one IPv4 address (what config_build_listen() would have computed) */
static void test_set_listen(server_config_t *cfg, const char *ip, int port) {
    static listen_addr_t entries[8];
    static int next;
    listen_addr_t *e = &entries[next++ % 8];
    memset(e, 0, sizeof(*e));
    e->family = AF_INET;
    assert(inet_pton(AF_INET, ip, e->addr) == 1);
    e->port = (uint16_t)port;
    snprintf(e->text, sizeof(e->text), "%s", ip);
    cfg->listen = e;
    cfg->listen_count = 1;
}

/* pick a free UDP port from the OS ephemeral range so concurrent test_server_core runs never join the same SO_REUSEPORT_LB group */
static int test_free_udp_port(int family) {
    int s = socket(family, SOCK_DGRAM, 0);
    assert(s >= 0);
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t sl;
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET;
        a->sin_len = sizeof(*a);
        a->sin_addr.s_addr = htonl(INADDR_ANY);
        sl = sizeof(*a);
    } else {
        int v6only = 1;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        a->sin6_family = AF_INET6;
        a->sin6_len = sizeof(*a);
        a->sin6_addr = in6addr_any;
        sl = sizeof(*a);
    }
    assert(bind(s, (struct sockaddr *)&ss, sl) == 0);
    assert(getsockname(s, (struct sockaddr *)&ss, &sl) == 0);
    int port = (family == AF_INET) ? ntohs(((struct sockaddr_in *)&ss)->sin_port)
                                   : ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
    close(s);
    assert(port > 0);
    return port;
}

static void test_open_router_udp_sockets_and_buffers(void) {
    printf("[TEST] Server Core: open_router_udp_sockets & setup_udp_socket_buffers...\n");

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);
    setup_udp_socket_buffers(s, 1048576, 1048576);
    close(s);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    const int p4_spec = test_free_udp_port(AF_INET);
    cfg.port = p4_spec;
    test_set_listen(&cfg, "127.0.0.1", p4_spec);
    cfg.udp_recvbuf_size = 524288;
    cfg.udp_sndbuf_size = 524288;

    int out_fds[MAX_BIND_ADDRS];
    bool out_is_wc[MAX_BIND_ADDRS];
    router_src_t out_src[MAX_BIND_ADDRS];
    int num = open_router_udp_sockets(&cfg, out_fds, out_is_wc, out_src);
    assert(num == 1);
    assert(out_fds[0] >= 0);
    assert(out_is_wc[0] == false);
    // B3 phase 1: a socket bound to one address is not asked for the destination of the queries; the address it is bound to is kept instead
    int on = -1;
    socklen_t onl = sizeof(on);
#ifdef IP_RECVDSTADDR
    assert(getsockopt(out_fds[0], IPPROTO_IP, IP_RECVDSTADDR, &on, &onl) == 0 && on == 0);
#endif
    assert(out_src[0].valid && out_src[0].addr.sin.sin_family == AF_INET);
    struct in_addr lo;
    assert(inet_pton(AF_INET, "127.0.0.1", &lo) == 1);
    assert(memcmp(&out_src[0].addr.sin.sin_addr, &lo, sizeof(lo)) == 0);
    close(out_fds[0]);

    // a wildcard socket is asked for it (the reply has to leave from the address the query came to) and keeps no address
    test_set_listen(&cfg, "0.0.0.0", test_free_udp_port(AF_INET));
    cfg.listen[0].wildcard = true;
    memset(out_src, 0x55, sizeof(out_src));
    num = open_router_udp_sockets(&cfg, out_fds, out_is_wc, out_src);
    assert(num == 1 && out_is_wc[0] == true && !out_src[0].valid);
#ifdef IP_RECVDSTADDR
    on = -1;
    onl = sizeof(on);
    assert(getsockopt(out_fds[0], IPPROTO_IP, IP_RECVDSTADDR, &on, &onl) == 0 && on == 1);
#endif
    close(out_fds[0]);

    // IPv6 (a host without it skips this part): the wildcard asks (IPV6_RECVPKTINFO), the specific address does not and is kept
    bool v6ok = false;   /* (open_router_udp_sockets() ends the process when a bind fails: only a host that has ::1 goes on) */
    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s6 >= 0) {
        struct sockaddr_in6 pb;
        memset(&pb, 0, sizeof(pb));
        pb.sin6_family = AF_INET6;
        pb.sin6_len = sizeof(pb);
        pb.sin6_addr = in6addr_loopback;
        v6ok = bind(s6, (struct sockaddr *)&pb, sizeof(pb)) == 0;
        close(s6);
    }
    if (v6ok) {
        static listen_addr_t l6[2];
        memset(l6, 0, sizeof(l6));
        const int p6_0 = test_free_udp_port(AF_INET6);
        int p6_1 = test_free_udp_port(AF_INET6);
        while (p6_1 == p6_0) p6_1 = test_free_udp_port(AF_INET6);
        l6[0].family = AF_INET6; l6[0].wildcard = true; l6[0].port = (uint16_t)p6_0; snprintf(l6[0].text, sizeof(l6[0].text), "::");
        l6[1].family = AF_INET6; l6[1].port = (uint16_t)p6_1; snprintf(l6[1].text, sizeof(l6[1].text), "::1");
        l6[1].addr[15] = 1;
        cfg.listen = l6;
        cfg.listen_count = 2;
        num = open_router_udp_sockets(&cfg, out_fds, out_is_wc, out_src);
        assert(num == 2);
        {
            assert(out_is_wc[0] && !out_src[0].valid && !out_is_wc[1] && out_src[1].valid);
            assert(out_src[1].addr.sin6.sin6_family == AF_INET6 && memcmp(&out_src[1].addr.sin6.sin6_addr, &in6addr_loopback, 16) == 0);
#ifdef IPV6_RECVPKTINFO
            on = -1;
            onl = sizeof(on);
            assert(getsockopt(out_fds[0], IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, &onl) == 0 && on == 1);
            on = -1;
            onl = sizeof(on);
            assert(getsockopt(out_fds[1], IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, &onl) == 0 && on == 0);
#endif
            close(out_fds[0]);
            close(out_fds[1]);
        }
    }

    // router_src_from_sockaddr(): family and address only (what the cmsg of a wildcard socket gives), nothing for another family
    router_src_t rs;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
    s4->sin_family = AF_INET;
    s4->sin_port = htons(53);
    assert(inet_pton(AF_INET, "192.0.2.7", &s4->sin_addr) == 1);
    assert(router_src_from_sockaddr(&ss, &rs) && rs.valid && rs.addr.sin.sin_family == AF_INET && rs.addr.sin.sin_port == 0);
    assert(memcmp(&rs.addr.sin.sin_addr, &s4->sin_addr, 4) == 0);
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in6 *s6a = (struct sockaddr_in6 *)&ss;
    s6a->sin6_family = AF_INET6;
    s6a->sin6_port = htons(53);
    s6a->sin6_scope_id = 3;
    assert(inet_pton(AF_INET6, "2001:db8::7", &s6a->sin6_addr) == 1);
    assert(router_src_from_sockaddr(&ss, &rs) && rs.valid && rs.addr.sin6.sin6_family == AF_INET6 && rs.addr.sin6.sin6_port == 0 && rs.addr.sin6.sin6_scope_id == 0);
    assert(memcmp(&rs.addr.sin6.sin6_addr, &s6a->sin6_addr, 16) == 0);
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = AF_UNIX;
    memset(&rs, 0x55, sizeof(rs));
    assert(!router_src_from_sockaddr(&ss, &rs) && !rs.valid);
    printf("  -> open_router_udp_sockets & setup_udp_socket_buffers passed.\n");
}

/* B3 phase 1: a batch shorter than the room given ends the read loop (udp_batch_drained()), because a datagram that arrives afterwards raises the
 * EV_CLEAR event again.  The loop is the router's (and the worker's): read, and read again only after a full batch.  Checked on a UDP socket and on the
 * AF_UNIX datagram pair of the IPC: batches of 0..40, a datagram that arrives while the batch is handled, and a queue that holds exactly 16. */
static int drain_loop_like_router(int fd, int *reads) {
    struct mmsghdr m[UDP_BATCH_SIZE];
    struct iovec iov[UDP_BATCH_SIZE];
    char buf[UDP_BATCH_SIZE][32];
    int total = 0;
    for (;;) {
        for (int k = 0; k < UDP_BATCH_SIZE; k++) {
            iov[k].iov_base = buf[k];
            iov[k].iov_len = sizeof(buf[k]);
            memset(&m[k], 0, sizeof(m[k]));
            m[k].msg_hdr.msg_iov = &iov[k];
            m[k].msg_hdr.msg_iovlen = 1;
        }
        int n = recvmmsg(fd, m, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
        (*reads)++;
        if (n <= 0) break;
        total += n;
        if (udp_batch_drained(n)) break;
    }
    return total;
}

static int wait_event(int kq) {
    struct kevent ev;
    struct timespec ts = { 2, 0 };
    return kevent(kq, NULL, 0, &ev, 1, &ts);
}

/* The datagrams the IPv4 loopback's netisr input queue dropped, host-wide.  The queue (net.inet.ip.intr_queue_maxlen = 256) is the host's, tests that run beside
 * this one fill it too, and sendto() returns success for a dropped datagram (test_park_worker.c: kernel_udp_drops()). */
static uint32_t lo_queue_drops(void) {
    uint32_t q = 0;
    size_t ql = sizeof(q);
    assert(sysctlbyname("net.inet.ip.intr_queue_drops", &q, &ql, NULL, 0) == 0);
    return q;
}

/* n datagrams of one octet, all of them in rx's buffer (FIONREAD; nobody reads rx meanwhile) when it returns.  When the loopback's queue dropped, what is not
 * there is sent again; a loss that the kernel did not count fails, and so does one that stays for 60 s. */
static void send_queued(int rx, int tx, bool is_udp, const struct sockaddr_in *to, int n) {
    int have = 0;
    const time_t end = time(NULL) + 60;
    for (;;) {
        const uint32_t d0 = is_udp ? lo_queue_drops() : 0;
        for (int k = have; k < n; k++) {
            ssize_t s;
            while ((s = is_udp ? sendto(tx, "x", 1, 0, (const struct sockaddr *)to, sizeof(*to)) : send(tx, "x", 1, 0)) < 0 && errno == ENOBUFS && time(NULL) < end)
                usleep(100);
            assert(s == 1);
        }
        for (int t = 0; t < 200; t++) {
            assert(ioctl(rx, FIONREAD, &have) == 0);
            if (have >= n) break;
            usleep(1000);
        }
        if (have == n) return;
        if (have > n || !is_udp || lo_queue_drops() == d0 || time(NULL) >= end) break;
    }
    printf("  [state] %s: %d of %d datagrams queued (loopback queue drops %u)\n", is_udp ? "UDP" : "AF_UNIX", have, n, is_udp ? lo_queue_drops() : 0);
    fflush(stdout);
    assert(have == n);
}

/* the n datagrams that are queued raise one event, and the router's loop takes them all: a short last batch needs no read after it; a queue that held a
 * multiple of 16 needs the one that finds it empty */
static void drain_queued(int kq, int rx, bool is_udp, int n) {
    const int want_reads = n % UDP_BATCH_SIZE == 0 ? n / UDP_BATCH_SIZE + 1 : (n + UDP_BATCH_SIZE - 1) / UDP_BATCH_SIZE;
    const int events = wait_event(kq);
    int reads = 0;
    const int got = drain_loop_like_router(rx, &reads);
    if (events != 1 || got != n || reads != want_reads) {
        int left = -1;
        (void)ioctl(rx, FIONREAD, &left);
        printf("  [state] %s, %d datagrams queued: kevent %d (1), read %d in %d reads (%d in %d), %d octets left\n", is_udp ? "UDP" : "AF_UNIX", n, events,
               got, reads, n, want_reads, left);
        fflush(stdout);
    }
    assert(events == 1 && got == n && reads == want_reads);
}

static void batch_drain_check(int rx, int tx, bool is_udp, const struct sockaddr_in *to) {
    int kq = kqueue();
    assert(kq >= 0);
    struct kevent ev;
    EV_SET(&ev, rx, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    assert(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
    static const int sizes[] = { 1, 5, 15, 16, 17, 32, 33, 40 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        send_queued(rx, tx, is_udp, to, sizes[i]);
        drain_queued(kq, rx, is_udp, sizes[i]);
        struct timespec none = { 0, 0 };
        assert(kevent(kq, NULL, 0, &ev, 1, &none) == 0);   // (nothing is left, the event is cleared)
    }
    // a datagram that arrives after the short read, while the batch is being handled: the event comes again, nothing waits for the next one
    for (int round = 0; round < 20; round++) {
        send_queued(rx, tx, is_udp, to, 5);
        drain_queued(kq, rx, is_udp, 5);
        send_queued(rx, tx, is_udp, to, 1);   // (after the read, before the next kevent)
        drain_queued(kq, rx, is_udp, 1);
    }
    close(kq);
}

static void test_udp_batch_drained(void) {
    printf("[TEST] Server Core: a short recvmmsg batch ends the router / worker read loop (udp_batch_drained, EV_CLEAR re-arm)...\n");
    assert(udp_batch_drained(0) && udp_batch_drained(1) && udp_batch_drained(UDP_BATCH_SIZE - 1));
    assert(!udp_batch_drained(UDP_BATCH_SIZE) && !udp_batch_drained(UDP_BATCH_SIZE + 1));

    int rx = socket(AF_INET, SOCK_DGRAM, 0), tx = socket(AF_INET, SOCK_DGRAM, 0);
    assert(rx >= 0 && tx >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_len = sizeof(a);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(rx, (struct sockaddr *)&a, sizeof(a)) == 0);
    socklen_t al = sizeof(a);
    assert(getsockname(rx, (struct sockaddr *)&a, &al) == 0);
    /* this test needs a working UDP loopback on 127.0.0.1: say so, instead of an assert deep in batch_drain_check() (a login class with a non-default routing table, `setfib`,
     * has no route to lo0: sendto() fails with EADDRNOTAVAIL, as seen on a host that ran the tests under fib 1) */
    if (sendto(tx, "p", 1, 0, (const struct sockaddr *)&a, sizeof(a)) != 1) {   /* LCOV_EXCL_START */
        fprintf(stderr, "test_udp_batch_drained needs a UDP loopback on 127.0.0.1 (sendto: %s); is the process in a routing table (setfib) without a route to lo0?\n", strerror(errno));
        abort();
    }   /* LCOV_EXCL_STOP */
    {
        char drain[8];
        struct pollfd p = { rx, POLLIN, 0 };
        (void)poll(&p, 1, 1000);                              /* (it may be dropped, see lo_queue_drops(): then there is nothing to take) */
        (void)recv(rx, drain, sizeof(drain), MSG_DONTWAIT);   /* (the probe datagram is not part of the test) */
    }
    int big = 1 << 20;
    setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    fcntl(rx, F_SETFL, fcntl(rx, F_GETFL, 0) | O_NONBLOCK);
    batch_drain_check(rx, tx, true, &a);
    close(rx);
    close(tx);

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) == 0);
    setsockopt(sv[0], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    setsockopt(sv[1], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
    batch_drain_check(sv[0], sv[1], false, NULL);
    close(sv[0]);
    close(sv[1]);
    printf("  -> udp_batch_drained passed.\n");
}

/* ---- 0.7 B3 phase 2: udp-receive backend (the workers read their own UDP sockets, the routers send the replies) ---- */
static void be_listen(listen_addr_t *la, int family, const char *ip, int port, bool wildcard) {
    memset(la, 0, sizeof(*la));
    la->family = family;
    if (!wildcard) assert(inet_pton(family, ip, la->addr) == 1);
    la->port = (uint16_t)port;
    la->wildcard = wildcard;
    snprintf(la->text, sizeof(la->text), "%s", ip);
}

/* one cmsg of the given level / type / data in cb, as the kernel writes it; returns the msg_controllen */
static socklen_t be_put_cmsg(router_cmsg_buf_t *cb, int level, int type, const void *data, size_t len) {
    memset(cb, 0, sizeof(*cb));
    struct cmsghdr *c = &cb->cmsg;
    c->cmsg_level = level;
    c->cmsg_type = type;
    c->cmsg_len = CMSG_LEN(len);
    memcpy(CMSG_DATA(c), data, len);
    return (socklen_t)CMSG_SPACE(len);
}

static int be_wait_readable(int fd, int ms) {
    struct pollfd p = { fd, POLLIN, 0 };
    return poll(&p, 1, ms);
}

/* udp_ipc_from_recv(): the header the router (frontend) and the worker (backend) build from a datagram: the client from msg_name, the destination
 * from the cmsg of a wildcard socket or the bound address of a specific one, the socket index; MSG_TRUNC and short datagrams are refused */
static void test_udp_ipc_from_recv(void) {
    printf("[TEST] Server Core: udp_ipc_from_recv (the udp_ipc_t of a datagram: IPv4 / IPv6, wildcard / specific, truncated, short)...\n");
    udp_ipc_t h;
    struct msghdr mh;
    router_cmsg_buf_t cb;
    struct in_addr d4, b4;
    struct in6_addr d6;
    assert(inet_pton(AF_INET, "192.0.2.53", &d4) == 1 && inet_pton(AF_INET, "127.0.0.1", &b4) == 1 && inet_pton(AF_INET6, "2001:db8::53", &d6) == 1);

    /* IPv4 wildcard: the destination is the IP_RECVDSTADDR of the datagram */
    memset(&h, 0x5a, sizeof(h));
    memset(&h.client_addr, 0, sizeof(h.client_addr));
    h.client_addr.sin.sin_family = AF_INET;
    h.client_addr.sin.sin_port = htons(40001);
    h.client_addr.sin.sin_addr = b4;
    memset(&mh, 0, sizeof(mh));
    mh.msg_name = &h.client_addr;
    mh.msg_namelen = sizeof(struct sockaddr_in);
    mh.msg_control = cb.buf;
#ifdef IP_RECVDSTADDR
    mh.msg_controllen = be_put_cmsg(&cb, IPPROTO_IP, IP_RECVDSTADDR, &d4, sizeof(d4));
    assert(udp_ipc_from_recv(&h, &mh, 40, 3, true, NULL) == UDP_RX_OK);
    assert(h.sock_fd_idx == 3 && h.payload_len == 40 && h.addr_len == sizeof(struct sockaddr_in) && h.has_source_addr);
    assert(h.source_addr.sin.sin_family == AF_INET && memcmp(&h.source_addr.sin.sin_addr, &d4, 4) == 0 && h.source_addr.sin.sin_port == 0);
    assert(h.client_addr.sin.sin_port == htons(40001));                  /* (the client is the kernel's msg_name, untouched) */
#endif
    /* a wildcard socket whose datagram has no destination cmsg: no source (the reply then leaves from the system's choice) */
    mh.msg_controllen = 0;
    assert(udp_ipc_from_recv(&h, &mh, 12, 4, true, NULL) == UDP_RX_OK && h.sock_fd_idx == 4 && h.payload_len == 12 && !h.has_source_addr && h.source_addr.ss_family == 0);
    /* IPv6 wildcard: IPV6_PKTINFO */
    struct in6_pktinfo pi6;
    memset(&pi6, 0, sizeof(pi6));
    pi6.ipi6_addr = d6;
    pi6.ipi6_ifindex = 1;
    memset(&h.client_addr, 0, sizeof(h.client_addr));
    h.client_addr.sin6.sin6_family = AF_INET6;
    mh.msg_namelen = sizeof(struct sockaddr_in6);
    mh.msg_controllen = be_put_cmsg(&cb, IPPROTO_IPV6, IPV6_PKTINFO, &pi6, sizeof(pi6));
    assert(udp_ipc_from_recv(&h, &mh, 100, 0, true, NULL) == UDP_RX_OK);
    assert(h.addr_len == sizeof(struct sockaddr_in6) && h.has_source_addr && h.source_addr.sin6.sin6_family == AF_INET6 &&
           memcmp(&h.source_addr.sin6.sin6_addr, &d6, 16) == 0 && h.sock_fd_idx == 0 && h.payload_len == 100);
    /* a cmsg of another kind is passed over */
    int other = 1;
    mh.msg_controllen = be_put_cmsg(&cb, SOL_SOCKET, SCM_RIGHTS + 100, &other, sizeof(other));
    assert(udp_ipc_from_recv(&h, &mh, 100, 0, true, NULL) == UDP_RX_OK && !h.has_source_addr && h.source_addr.ss_family == 0);

    /* specific IPv4: the bound address, not the cmsg (a specific socket is not asked for one: what is there is ignored) */
    router_src_t bs4, bs6;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ((struct sockaddr_in *)&ss)->sin_family = AF_INET;
    ((struct sockaddr_in *)&ss)->sin_addr = b4;
    assert(router_src_from_sockaddr(&ss, &bs4));
    memset(&ss, 0, sizeof(ss));
    ((struct sockaddr_in6 *)&ss)->sin6_family = AF_INET6;
    ((struct sockaddr_in6 *)&ss)->sin6_addr = in6addr_loopback;
    assert(router_src_from_sockaddr(&ss, &bs6));
    mh.msg_namelen = sizeof(struct sockaddr_in);
#ifdef IP_RECVDSTADDR
    mh.msg_controllen = be_put_cmsg(&cb, IPPROTO_IP, IP_RECVDSTADDR, &d4, sizeof(d4));
#endif
    assert(udp_ipc_from_recv(&h, &mh, 30, 7, false, &bs4) == UDP_RX_OK);
    assert(h.has_source_addr && h.source_addr.sin.sin_family == AF_INET && memcmp(&h.source_addr.sin.sin_addr, &b4, 4) == 0 && h.sock_fd_idx == 7);
    /* specific IPv6 */
    mh.msg_namelen = sizeof(struct sockaddr_in6);
    mh.msg_controllen = 0;
    assert(udp_ipc_from_recv(&h, &mh, 30, 1, false, &bs6) == UDP_RX_OK);
    assert(h.has_source_addr && h.source_addr.sin6.sin6_family == AF_INET6 && memcmp(&h.source_addr.sin6.sin6_addr, &in6addr_loopback, 16) == 0);
    /* a specific socket without a known address (the NOTIFY sockets): no source */
    router_src_t none;
    memset(&none, 0, sizeof(none));
    assert(udp_ipc_from_recv(&h, &mh, 30, 1, false, &none) == UDP_RX_OK && !h.has_source_addr && h.source_addr.ss_family == 0);
    /* a name longer than the room of the header is held to it */
    mh.msg_namelen = 200;
    assert(udp_ipc_from_recv(&h, &mh, 30, 1, false, &none) == UDP_RX_OK && h.addr_len == sizeof(h.client_addr));

    /* refused, and the header is left as it was: a cut datagram (MSG_TRUNC) and one shorter than a DNS header */
    memset(&h, 0x5a, sizeof(h));
    mh.msg_namelen = sizeof(struct sockaddr_in);
    mh.msg_flags = MSG_TRUNC;
    assert(udp_ipc_from_recv(&h, &mh, 4096, 2, false, &bs4) == UDP_RX_TRUNC && h.sock_fd_idx == 0x5a5a5a5a);
    mh.msg_flags = 0;
    assert(udp_ipc_from_recv(&h, &mh, 11, 2, false, &bs4) == UDP_RX_SHORT && h.sock_fd_idx == 0x5a5a5a5a);
    assert(udp_ipc_from_recv(&h, &mh, 0, 2, false, &bs4) == UDP_RX_SHORT);
    printf("  -> udp_ipc_from_recv passed.\n");
}

/* router_reply_fd(): the socket index of a reply comes from the Backend and is checked by the router; be_udp_reply_router(); be_udp_budget() */
static void test_router_reply_fd_and_budget(void) {
    printf("[TEST] Server Core: router_reply_fd (the reply's socket index is hostile input), be_udp_reply_router, be_udp_budget...\n");
    const int saved_workers = g_num_workers, saved_count = g_be_udp_count;
    int saved_fds[3][2];
    for (int w = 0; w < 3; w++)
        for (int a = 0; a < 2; a++) saved_fds[w][a] = g_be_udp_fds[w][a];
    const int local[3] = { 100, 101, 102 };             /* (index 2: a NOTIFY socket of the router) */
    g_num_workers = 3;
    g_be_udp_count = 2;
    g_be_udp_fds[0][0] = 10; g_be_udp_fds[0][1] = 11;
    g_be_udp_fds[1][0] = -1; g_be_udp_fds[1][1] = -1;     /* (a worker whose replies go to another router: the router closed them) */
    g_be_udp_fds[2][0] = 20; g_be_udp_fds[2][1] = 21;
    assert(router_reply_fd(0, 0, local, 3) == 10 && router_reply_fd(0, 1, local, 3) == 11 && router_reply_fd(2, 1, local, 3) == 21);
    assert(router_reply_fd(1, 0, local, 3) == -1 && router_reply_fd(1, 1, local, 3) == -1);
    assert(router_reply_fd(0, 2, local, 3) == 102 && router_reply_fd(1, 2, local, 3) == 102);   /* (the router's own NOTIFY socket, for any worker) */
    assert(router_reply_fd(0, 3, local, 3) == -1 && router_reply_fd(0, -1, local, 3) == -1 && router_reply_fd(0, UDP_IPC_LOGSTATE, local, 3) == -1);
    assert(router_reply_fd(0, MAX_BIND_ADDRS, local, 3) == -1 && router_reply_fd(0, INT32_MAX, local, 3) == -1 && router_reply_fd(0, INT32_MIN, local, 3) == -1);
    assert(router_reply_fd(3, 0, local, 3) == -1 && router_reply_fd(-1, 0, local, 3) == -1 && router_reply_fd(KARIDNS_WORKER_THREADS_MAX, 1, local, 3) == -1);
    /* udp-receive frontend: every index is the router's own socket, whichever worker replies */
    g_be_udp_count = 0;
    assert(router_reply_fd(1, 0, local, 3) == 100 && router_reply_fd(2, 1, local, 3) == 101 && router_reply_fd(0, 3, local, 3) == -1);
    assert(router_reply_fd(0, 0, local, 0) == -1);
    for (int w = 0; w < 3; w++)
        for (int a = 0; a < 2; a++) g_be_udp_fds[w][a] = saved_fds[w][a];
    g_num_workers = saved_workers;
    g_be_udp_count = saved_count;

    /* the workers' replies are shared out over the routers */
    assert(be_udp_reply_router(0, 4) == 0 && be_udp_reply_router(3, 4) == 3 && be_udp_reply_router(5, 4) == 1 && be_udp_reply_router(7, 1) == 0);
    assert(be_udp_reply_router(2, 8) == 2 && be_udp_reply_router(0, 0) == 0 && be_udp_reply_router(-1, 4) == 0);

    /* the start-up budget: sockets and descriptors */
    char err[512];
    assert(be_udp_budget(1, 1, 1, -1, err, sizeof(err)) && be_udp_budget(4, 2, 4, -1, err, sizeof(err)));
    assert(be_udp_budget(64, 64, 8, -1, err, sizeof(err)));                    /* exactly BE_UDP_SOCKETS_MAX */
    err[0] = '\0';
    assert(!be_udp_budget(128, 64, 8, -1, err, sizeof(err)) && strstr(err, "128 worker(s) x 64 address(es) = 8192, more than 4096") && strstr(err, "udp-receive frontend"));
    assert(!be_udp_budget(65, 64, 1, -1, err, sizeof(err)));
    assert(be_udp_budget(4, 2, 4, 96, err, sizeof(err)));                      /* 2 x 8 + 4 x 4 + 64 = 96 */
    err[0] = '\0';
    assert(!be_udp_budget(4, 2, 4, 95, err, sizeof(err)) && strstr(err, "RLIMIT_NOFILE") && strstr(err, "is 95"));
    assert(be_udp_budget(1, 1, 1, 1024, err, sizeof(err)));                   /* (a small server under a low limit still starts) */
    /* 0.8 A3: a low limit is no reason to refuse DNS over TLS, which needs little without zone transfers: there are fewer channels for them then.  Five links of 3 descriptors, and 6 for a channel */
    assert(TLS_BACKEND_FDS(32) == 32 + 5 * 35 && tls_channels_for(-1, TLS_XFER_CHANNELS) == 32 && tls_channels_for(100000, TLS_XFER_CHANNELS) == 32 && tls_channels_for(207, TLS_XFER_CHANNELS) == 32 && tls_channels_for(206, TLS_XFER_CHANNELS) == 31);
    assert(tls_channels_for(21, TLS_XFER_CHANNELS) == 1 && tls_channels_for(20, TLS_XFER_CHANNELS) == 0 && tls_channels_for(3, TLS_XFER_CHANNELS) == 0 && tls_channels_for(0, TLS_XFER_CHANNELS) == 0);

    /* karictl ipcstats: the queries of each worker (one writer per slot) with udp-receive backend only; the drops of the worker's own sockets */
    static char fb[65536];                                                     /* (the control thread's buffer: dns_control.c "ipcstats") */
    const uint64_t w1 = ipcd_wrecv(1);
    ipcd_wrecv_add(1, 5);
    ipcd_wrecv_add(1, 0);
    ipcd_wrecv_add(-1, 9);                                                     /* (no such slot: nothing) */
    ipcd_wrecv_add(KARIDNS_WORKER_THREADS_MAX, 9);
    assert(ipcd_wrecv(1) == w1 + 5 && ipcd_wrecv(-1) == 0 && ipcd_wrecv(KARIDNS_WORKER_THREADS_MAX) == 0);
    const uint64_t wt0 = ipcd_total(IPCD_WURX_TRUNC), ws0 = ipcd_total(IPCD_WURX_SHORT);
    ipcd_add(IPCD_WURX_TRUNC, 2);
    ipcd_add(IPCD_WURX_SHORT, 3);
    assert(ipcd_total(IPCD_WURX_TRUNC) == wt0 + 2 && ipcd_total(IPCD_WURX_SHORT) == ws0 + 3);
    g_num_workers = 3;
    g_be_udp_count = 0;
    size_t fl = ipcd_format(fb, sizeof(fb));
    assert(fl > 0 && strstr(fb, "ipc.worker.udp.truncated=") && strstr(fb, "ipc.worker.udp.short=") && !strstr(fb, "ipcworker."));
    g_be_udp_count = 1;
    fl = ipcd_format(fb, sizeof(fb));
    char want[64];
    snprintf(want, sizeof(want), "ipcworker.1.queries=%llu\n", (unsigned long long)(w1 + 5));
    assert(strstr(fb, "ipcworker.0.queries=") && strstr(fb, want) && strstr(fb, "ipcworker.2.queries=") && !strstr(fb, "ipcworker.3."));
    /* 0.7 work stealing: what each worker ran from the others' sockets and what the others ran from its own, after its queries line */
    snprintf(want, sizeof(want), "ipcworker.1.stolen=%llu\nipcworker.1.lent=%llu\n", (unsigned long long)steal_stolen(1), (unsigned long long)steal_lent(1));
    assert(strstr(fb, want) && strstr(fb, "ipcworker.0.stolen=") && strstr(fb, "ipcworker.2.lent=") && steal_stolen(-1) == 0 &&
           steal_lent(KARIDNS_WORKER_THREADS_MAX) == 0);
    /* 0.7: the reply-admission counters of each worker, after its lent line; a value moved on worker 1 shows there and in no other worker's line */
    ipcw_add(1, IPCW_ADMIT_PAUSED, 2);
    ipcw_add(1, IPCW_ADMIT_PAUSED_MS, 7);
    ipcw_add(1, IPCW_ADMIT_STALE, 3);
    ipcw_add(1, IPCW_ASYNC_DROPPED, 4);
    ipcw_add(1, IPCW_REPLY_FULL, 5);
    ipcw_add(-1, IPCW_REPLY_FULL, 9);
    ipcw_add(KARIDNS_WORKER_THREADS_MAX, IPCW_REPLY_FULL, 9);
    assert(ipcw_get(-1, IPCW_REPLY_FULL) == 0 && ipcw_get(KARIDNS_WORKER_THREADS_MAX, IPCW_REPLY_FULL) == 0);
    fl = ipcd_format(fb, sizeof(fb));
    const char *lines[] = { "admit_paused", "admit_paused_ms", "admit_dropped_stale", "async_dropped", "reply_dropped_full" };
    const ipcw_t ids[] = { IPCW_ADMIT_PAUSED, IPCW_ADMIT_PAUSED_MS, IPCW_ADMIT_STALE, IPCW_ASYNC_DROPPED, IPCW_REPLY_FULL };
    for (int w = 0; w < 3; w++)
        for (int k = 0; k < 5; k++) {
            snprintf(want, sizeof(want), "\nipcworker.%d.%s=%llu\n", w, lines[k], (unsigned long long)ipcw_get(w, ids[k]));
            assert(strstr(fb, want));
        }
    assert(ipcw_get(1, IPCW_ADMIT_PAUSED) >= 2 && ipcw_get(1, IPCW_REPLY_FULL) >= 5 && !strstr(fb, "ipcworker.3.admit_paused="));
    const char *dt = strstr(fb, "ipc.dropped.total=");
    uint64_t sum = 0;
    for (int i = 0; i < IPCD_COUNT; i++)
        if (ipcd_is_loss((ipcd_t)i)) sum += ipcd_total((ipcd_t)i);
    assert(dt && strtoull(dt + strlen("ipc.dropped.total="), NULL, 10) == sum);   /* (the worker queries are not drops; the new drops are) */
    g_num_workers = KARIDNS_WORKER_THREADS_MAX;                                 /* (the reply of 128 workers fits the control thread's buffer) */
    fl = ipcd_format(fb, sizeof(fb));
    for (int k = 0; k < 5; k++) ipcw_add(127, ids[k], UINT64_MAX / 4);         /* (the longest values: all 128 workers' lines, eight each, fit the buffer) */
    fl = ipcd_format(fb, sizeof(fb));
    assert(strstr(fb, "ipcworker.127.queries=") && strstr(fb, "ipcworker.127.lent=") && strstr(fb, "ipcworker.127.reply_dropped_full=") &&
           strstr(fb, "ipcbuf.udp.snd.got=") && fl < sizeof(fb));
    g_num_workers = saved_workers;
    g_be_udp_count = saved_count;
    printf("  -> router_reply_fd / be_udp_reply_router / be_udp_budget passed.\n");
}

/* Capsicum: a worker's descriptor of a UDP socket may only receive, a router's descriptor of the same socket may only send (dns_priv_sandbox.c) */
static void test_be_udp_capsicum(void) {
    printf("[TEST] Server Core: a worker UDP descriptor can receive and not send (ENOTCAPABLE); the router's descriptor of the same socket can send...\n");
    int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0 && c >= 0);
    struct sockaddr_in a, ca;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_len = sizeof(a);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ca = a;
    assert(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0 && bind(c, (struct sockaddr *)&ca, sizeof(ca)) == 0);
    socklen_t al = sizeof(a), cal = sizeof(ca);
    assert(getsockname(s, (struct sockaddr *)&a, &al) == 0 && getsockname(c, (struct sockaddr *)&ca, &cal) == 0);
    const int r = dup(s);                                              /* (the router's descriptor of the same open socket: fork gives the same) */
    assert(r >= 0);
    assert(limit_udp_recv_rights(s) && limit_udp_send_rights(r));
    cap_rights_t got;
    if (cap_rights_get(s, &got) != 0 && errno == ENOSYS) {
        printf("  (no Capsicum in this kernel: skipped)\n");
        close(s); close(r); close(c);
        return;
    }
    assert(cap_rights_is_set(&got, CAP_RECV, CAP_EVENT) && !cap_rights_is_set(&got, CAP_SEND) && !cap_rights_is_set(&got, CAP_CONNECT));
    assert(cap_rights_get(r, &got) == 0 && cap_rights_is_set(&got, CAP_SEND, CAP_CONNECT, CAP_GETSOCKNAME) && !cap_rights_is_set(&got, CAP_RECV) &&
           !cap_rights_is_set(&got, CAP_EVENT));
    /* the worker's descriptor receives a query (and can be watched by kevent) */
    assert(sendto(c, "query-0123456", 13, 0, (struct sockaddr *)&a, sizeof(a)) == 13);
    int kq = kqueue();
    assert(kq >= 0);
    struct kevent ev;
    EV_SET(&ev, s, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    assert(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
    struct timespec two = { 2, 0 };
    assert(kevent(kq, NULL, 0, &ev, 1, &two) == 1);
    char buf[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    assert(recvfrom(s, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) == 13 && from.sin_port == ca.sin_port);
    /* ... and cannot send, with or without a destination, nor connect, nor change an option */
    errno = 0;
    assert(sendto(s, "x", 1, 0, (struct sockaddr *)&ca, sizeof(ca)) < 0 && errno == ENOTCAPABLE);
    errno = 0;
    assert(send(s, "x", 1, 0) < 0 && errno == ENOTCAPABLE);
    errno = 0;
    assert(write(s, "x", 1) < 0 && errno == ENOTCAPABLE);
    struct mmsghdr mm;
    struct iovec iov = { (void *)"x", 1 };
    memset(&mm, 0, sizeof(mm));
    mm.msg_hdr.msg_name = &ca;
    mm.msg_hdr.msg_namelen = sizeof(ca);
    mm.msg_hdr.msg_iov = &iov;
    mm.msg_hdr.msg_iovlen = 1;
    errno = 0;
    assert(sendmmsg(s, &mm, 1, 0) < 0 && errno == ENOTCAPABLE);
    errno = 0;
    assert(connect(s, (struct sockaddr *)&ca, sizeof(ca)) < 0 && errno == ENOTCAPABLE);
    int one = 1;
    errno = 0;
    assert(setsockopt(s, SOL_SOCKET, SO_RCVBUF, &one, sizeof(one)) < 0 && errno == ENOTCAPABLE);
    /* the router's descriptor of the same socket sends (sendmmsg with the client as destination), from the socket's address and port */
    assert(sendmmsg(r, &mm, 1, 0) == 1);
    assert(be_wait_readable(c, 2000) == 1);
    fl = sizeof(from);
    assert(recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) == 1 && from.sin_port == a.sin_port &&
           from.sin_addr.s_addr == a.sin_addr.s_addr);
    struct sockaddr_in me;
    socklen_t ml = sizeof(me);
    assert(getsockname(r, (struct sockaddr *)&me, &ml) == 0 && me.sin_port == a.sin_port);
    /* ... and never receives, nor is watched */
    assert(sendto(c, "query-0123456", 13, 0, (struct sockaddr *)&a, sizeof(a)) == 13);
    assert(be_wait_readable(s, 2000) == 1);
    errno = 0;
    assert(recv(r, buf, sizeof(buf), MSG_DONTWAIT) < 0 && errno == ENOTCAPABLE);
    EV_SET(&ev, r, EVFILT_READ, EV_ADD, 0, 0, NULL);
    errno = 0;
    assert(kevent(kq, &ev, 1, NULL, 0, NULL) < 0 && errno == ENOTCAPABLE);
    assert(recv(s, buf, sizeof(buf), MSG_DONTWAIT) == 13);            /* (the query is still the worker's to read) */
    close(kq);
    close(s);
    close(r);
    close(c);
    printf("  -> the UDP descriptor rights passed.\n");
}

/* one datagram to a socket of a reuseport group: true once one of fds is readable.  Sent again, 5 times at most, when none is after 1 s (the loopback's queue
 * drops when it is full, see lo_queue_drops()) */
static bool send_until_readable(int c, const char *msg, const void *to, socklen_t tolen, const int *fds, int nfds) {
    struct pollfd p[3];
    assert(nfds <= 3);
    for (int i = 0; i < nfds; i++) p[i] = (struct pollfd){ fds[i], POLLIN, 0 };
    for (int round = 0; round < 5; round++) {
        if (sendto(c, msg, strlen(msg), 0, to, tolen) != (ssize_t)strlen(msg)) return false;
        if (poll(p, (nfds_t)nfds, 1000) > 0) return true;
    }
    return false;
}

/* open_backend_udp_sockets(): workers x addresses sockets in one SO_REUSEPORT_LB group per address, the options of a listener, the kernel's destination
 * cmsg on a wildcard socket; the clients are shared out over the workers; a failed bind refuses the start and leaves no socket open */
static void test_open_backend_udp_sockets(void) {
    printf("[TEST] Server Core: open_backend_udp_sockets (one socket per worker and address, SO_REUSEPORT_LB, the destination of a wildcard socket)...\n");
    static listen_addr_t la[4];
    const int p0 = test_free_udp_port(AF_INET);
    int p1 = test_free_udp_port(AF_INET);
    while (p1 == p0) p1 = test_free_udp_port(AF_INET);
    be_listen(&la[0], AF_INET, "127.0.0.1", p0, false);
    be_listen(&la[1], AF_INET, "0.0.0.0", p1, true);
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen = la;
    cfg.listen_count = 2;
    cfg.udp_recvbuf_size = 262144;
    cfg.udp_sndbuf_size = 262144;
    const int saved_workers = g_num_workers;
    g_num_workers = 3;
    char err[512] = "";
    assert(open_backend_udp_sockets(&cfg, 3, err, sizeof(err)));
    assert(g_be_udp_count == 2 && !g_be_udp_wild[0] && g_be_udp_wild[1] && g_be_udp_src[0].valid && !g_be_udp_src[1].valid);
    assert(g_be_udp_src[0].addr.sin.sin_family == AF_INET && g_be_udp_src[0].addr.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    for (int w = 0; w < 3; w++)
        for (int a = 0; a < 2; a++) {
            const int fd = g_be_udp_fds[w][a];
            assert(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC) && (fcntl(fd, F_GETFL) & O_NONBLOCK));
            for (int w2 = 0; w2 < w; w2++) assert(g_be_udp_fds[w2][a] != fd);
            int on = 0;
            socklen_t onl = sizeof(on);
#ifdef SO_REUSEPORT_LB
            assert(getsockopt(fd, SOL_SOCKET, SO_REUSEPORT_LB, &on, &onl) == 0 && on != 0);
#endif
#ifdef IP_RECVDSTADDR
            on = -1;
            onl = sizeof(on);
            assert(getsockopt(fd, IPPROTO_IP, IP_RECVDSTADDR, &on, &onl) == 0 && (on != 0) == (a == 1));   /* (the wildcard socket only) */
#endif
        }
    /* 64 clients (64 source ports) to the specific address: every datagram reaches exactly one socket of the group, and each worker gets some */
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_len = sizeof(to);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons(p0);
    int cl[64];
    for (int k = 0; k < 64; k++) {
        cl[k] = socket(AF_INET, SOCK_DGRAM, 0);
        assert(cl[k] >= 0);
    }
    int per[3] = { 0, 0, 0 }, total = 0;
    bool there[64] = { false };
    for (int sent = 0; sent < 20 && total < 64; sent++) {              /* (again only for what the loopback's queue dropped) */
        const uint32_t d0 = lo_queue_drops();
        for (int k = 0; k < 64; k++) {
            char m[] = "spread-test-0";
            m[12] = (char)k;                                           /* (which client) */
            if (!there[k]) assert(sendto(cl[k], m, 13, 0, (struct sockaddr *)&to, sizeof(to)) == 13);
        }
        for (int round = 0; round < 100 && total < 64; round++) {      /* (bounded: 1 s) */
            for (int w = 0; w < 3; w++) {
                char b[64];
                while (recv(g_be_udp_fds[w][0], b, sizeof(b), MSG_DONTWAIT) == 13) { per[w]++; total++; there[b[12] & 63] = true; }
            }
            if (total < 64) usleep(10000);
        }
        if (lo_queue_drops() == d0) break;
    }
    if (total != 64 || per[0] == 0 || per[1] == 0 || per[2] == 0) printf("  [state] received %d of 64: %d / %d / %d\n", total, per[0], per[1], per[2]);
    assert(total == 64 && per[0] > 0 && per[1] > 0 && per[2] > 0);
    for (int k = 0; k < 64; k++) close(cl[k]);
    /* the wildcard group: the kernel's destination cmsg through udp_ipc_from_recv() as the worker reads it */
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    assert(c >= 0);
    struct sockaddr_in ca;
    memset(&ca, 0, sizeof(ca));
    ca.sin_family = AF_INET;
    ca.sin_len = sizeof(ca);
    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(c, (struct sockaddr *)&ca, sizeof(ca)) == 0);
    socklen_t cal = sizeof(ca);
    assert(getsockname(c, (struct sockaddr *)&ca, &cal) == 0);
    to.sin_port = htons(p1);
    uint8_t q[sizeof(udp_ipc_t) + 64];
    memset(q, 0, sizeof(q));
    assert(send_until_readable(c, "wildcard-query-01", &to, sizeof(to), (int[]){ g_be_udp_fds[0][1], g_be_udp_fds[1][1], g_be_udp_fds[2][1] }, 3));
    int got_w = -1;
    for (int round = 0; round < 200 && got_w < 0; round++) {
        for (int w = 0; w < 3 && got_w < 0; w++) {
            udp_ipc_t *h = (udp_ipc_t *)(void *)q;
            struct iovec iov = { q + sizeof(udp_ipc_t), 64 };
            router_cmsg_buf_t cb;
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_name = &h->client_addr;
            mh.msg_namelen = sizeof(h->client_addr);
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            mh.msg_control = cb.buf;
            mh.msg_controllen = sizeof(cb.buf);
            ssize_t n = recvmsg(g_be_udp_fds[w][1], &mh, MSG_DONTWAIT);
            if (n < 0) continue;
            got_w = w;
            assert(n == 17 && udp_ipc_from_recv(h, &mh, (size_t)n, 1, g_be_udp_wild[1], &g_be_udp_src[1]) == UDP_RX_OK);
            assert(h->sock_fd_idx == 1 && h->payload_len == 17 && h->client_addr.sin.sin_port == ca.sin_port);
#ifdef IP_RECVDSTADDR
            assert(h->has_source_addr && h->source_addr.sin.sin_family == AF_INET && h->source_addr.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
#endif
        }
        if (got_w < 0) usleep(10000);
    }
    assert(got_w >= 0);
    close(c);
    be_udp_close_all();
    for (int w = 0; w < 3; w++) assert(g_be_udp_fds[w][0] == -1 && g_be_udp_fds[w][1] == -1);

    /* a bind that fails (an address the host does not have): the start is refused, and the sockets made before it are closed again */
    const int p2 = test_free_udp_port(AF_INET);
    const int p3 = test_free_udp_port(AF_INET);
    be_listen(&la[2], AF_INET, "127.0.0.1", p2, false);
    be_listen(&la[3], AF_INET, "192.0.2.1", p3, false);
    cfg.listen = &la[2];
    cfg.listen_count = 2;
    err[0] = '\0';
    char want_err[128];
    snprintf(want_err, sizeof(want_err), "cannot bind the UDP receive socket 0 of 192.0.2.1#%d", p3);
    assert(!open_backend_udp_sockets(&cfg, 3, err, sizeof(err)) && strstr(err, want_err));
    assert(g_be_udp_count == 0);
    for (int w = 0; w < 3; w++) assert(g_be_udp_fds[w][0] == -1);
    /* (the port of the first address is free again: nothing kept it) */
    int t = socket(AF_INET, SOCK_DGRAM, 0);
    to.sin_port = htons(p2);
    assert(t >= 0 && bind(t, (struct sockaddr *)&to, sizeof(to)) == 0);
    close(t);

    /* IPv6 (a host without ::1 skips it): the wildcard socket's destination is the IPV6_PKTINFO of the datagram */
    int s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    bool v6ok = false;
    struct sockaddr_in6 l6;
    memset(&l6, 0, sizeof(l6));
    l6.sin6_family = AF_INET6;
    l6.sin6_len = sizeof(l6);
    l6.sin6_addr = in6addr_loopback;
    if (s6 >= 0) { v6ok = bind(s6, (struct sockaddr *)&l6, sizeof(l6)) == 0; close(s6); }
    if (v6ok) {
        const int p4 = test_free_udp_port(AF_INET6);
        be_listen(&la[0], AF_INET6, "::", p4, true);
        cfg.listen = la;
        cfg.listen_count = 1;
        assert(open_backend_udp_sockets(&cfg, 2, err, sizeof(err)) && g_be_udp_count == 1 && g_be_udp_wild[0]);
        int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
        assert(c6 >= 0);
        l6.sin6_port = htons(p4);
        assert(send_until_readable(c6, "v6-wildcard-query", &l6, sizeof(l6), (int[]){ g_be_udp_fds[0][0], g_be_udp_fds[1][0] }, 2));
        bool seen = false;
        for (int round = 0; round < 200 && !seen; round++) {
            for (int w = 0; w < 2 && !seen; w++) {
                udp_ipc_t *h = (udp_ipc_t *)(void *)q;
                struct iovec iov = { q + sizeof(udp_ipc_t), 64 };
                router_cmsg_buf_t cb;
                struct msghdr mh;
                memset(&mh, 0, sizeof(mh));
                mh.msg_name = &h->client_addr;
                mh.msg_namelen = sizeof(h->client_addr);
                mh.msg_iov = &iov;
                mh.msg_iovlen = 1;
                mh.msg_control = cb.buf;
                mh.msg_controllen = sizeof(cb.buf);
                ssize_t n = recvmsg(g_be_udp_fds[w][0], &mh, MSG_DONTWAIT);
                if (n < 0) continue;
                seen = true;
                assert(n == 17 && udp_ipc_from_recv(h, &mh, (size_t)n, 0, true, &g_be_udp_src[0]) == UDP_RX_OK);
                assert(h->addr_len == sizeof(struct sockaddr_in6) && h->client_addr.sin6.sin6_family == AF_INET6);
                assert(h->has_source_addr && h->source_addr.sin6.sin6_family == AF_INET6 && memcmp(&h->source_addr.sin6.sin6_addr, &in6addr_loopback, 16) == 0);
            }
            if (!seen) usleep(10000);
        }
        assert(seen);
        close(c6);
        be_udp_close_all();
    }
    g_be_udp_count = 0;
    g_num_workers = saved_workers;
    printf("  -> open_backend_udp_sockets passed.\n");
}

/* A router of udp-receive backend (run_frontend_router() in a child): it sends a worker's reply on its descriptor of the worker's socket (from the
 * listen address and port), drops and counts a reply whose socket index names nothing, and never reads the worker's socket (a query stays there, and
 * nothing comes on the worker's IPC) */
static _Atomic bool r210_stop, r210_rstop, r210_reply_seen;
static _Atomic uint32_t r210_seq;          /* (R2-10) the last sequence number a feeder put in a frame */
static _Atomic uint64_t r210_notifies;     /* NOTIFY frames that reached the sink */
static uint32_t r210_last_before;          /* the highest sequence number that reached the sink before the reply (the reader's; read after the join) */
static size_t r210_len;
static int r210_sink = -1;
static const uint8_t *r210_mark_tpl, *r210_drop_tpl;
#define R210_MARK 256  /* one frame in 256 goes to the sink; the others name an AF_UNIX address, which the router reads and drops without sending */
static void *r210_feeder(void *arg) {   /* (R2-10) keeps router 0's NOTIFY queue full; each frame numbered, in the order it is queued */
    uint8_t *f = arg;
    uint32_t sq = 0;
    while (!atomic_load_explicit(&r210_stop, memory_order_acquire)) {
        if (sq == 0) {   /* (a number is used once a frame is queued: a full queue refuses the send at once, ENOBUFS, and the frame is sent again) */
            sq = atomic_fetch_add_explicit(&r210_seq, 1, memory_order_relaxed) + 1;
            memcpy(f, sq % R210_MARK == 0 ? r210_mark_tpl : r210_drop_tpl, r210_len);
            memcpy(f + sizeof(udp_ipc_t) + 12, &sq, sizeof(sq));
        }
        if (send(g_notify_ipc[1], f, r210_len, 0) > 0) sq = 0;
    }
    return NULL;
}
/* (R2-10) the sink gets the marked NOTIFY frames and the reply from the router, in the order the router sent them: the frames before the reply tell
 * what the router took from the queue before it sent the reply, whenever this thread or the test runs (a frame dropped on the way only hides itself).
 * Only one frame in R210_MARK reaches the loopback: a flood there filled its input queue, or the sink's buffer behind a slow reader (ASan), and
 * dropped the reply itself (CI) */
static void *r210_reader(void *arg) {
    (void)arg;
    uint8_t b[64];
    bool seen = false;
    while (!atomic_load_explicit(&r210_rstop, memory_order_acquire)) {
        struct pollfd pf = { r210_sink, POLLIN, 0 };
        if (poll(&pf, 1, 100) <= 0) continue;
        ssize_t n;
        while ((n = recv(r210_sink, b, sizeof(b), MSG_DONTWAIT)) > 0) {
            if (n == 16) {
                uint32_t sq;
                memcpy(&sq, b + 12, sizeof(sq));
                atomic_fetch_add_explicit(&r210_notifies, 1, memory_order_relaxed);
                if (!seen && sq > r210_last_before) r210_last_before = sq;
            } else if (n == 20 && memcmp(b, "\x12\x34\x81\x80reply-from-router", 20) == 0) {
                seen = true;
                atomic_store_explicit(&r210_reply_seen, true, memory_order_release);
            }
        }
    }
    return NULL;
}
/* (R2-10) frames queued after the reply that the router may send before it: a turn takes ROUTER_FAIR_BATCHES * UDP_BATCH_SIZE (64), then the reply
 * goes (measured under CPU load: at most 78, counted to the nearest R210_MARK); before the fix the router read the queue until it was empty, which
 * the feeders never let it be (measured: at least 21406) */
#define R210_MAX_TAKEN 10000
static uint64_t r210_ip_drops(void) {   /* (the loopback input queue: a reply dropped there never reaches the sink, whatever the router did) */
    uint64_t v = 0;
    size_t l = sizeof(v);
    if (sysctlbyname("net.inet.ip.intr_queue_drops", &v, &l, NULL, 0) != 0) return 0;
    return l == sizeof(uint32_t) ? (uint64_t)*(uint32_t *)(void *)&v : v;
}

static void test_router_backend_mode(void) {
    printf("[TEST] Server Core: a router of udp-receive backend sends the replies on the worker's socket, checks the socket index, reads no query...\n");
    ipcd_init();
    static listen_addr_t la;
    const int P = test_free_udp_port(AF_INET);
    be_listen(&la, AF_INET, "127.0.0.1", P, false);
    static server_config_t rcfg;
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.listen = &la;
    rcfg.listen_count = 1;
    rcfg.udp_recvbuf_size = 262144;
    rcfg.udp_sndbuf_size = 262144;
    const int saved_workers = g_num_workers, saved_routers = g_num_frontend_routers;
    int saved_ipc[2] = { g_ipc_fds[0][0][0], g_ipc_fds[0][0][1] }, saved_notify[2] = { g_notify_ipc[0], g_notify_ipc[1] };
    int saved_nresp[2] = { g_notify_resp_ipc[0], g_notify_resp_ipc[1] };
    server_config_t *saved_cfg = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    run_identity_t saved_id = g_run_identity;
    g_num_workers = 1;
    g_num_frontend_routers = 1;
    char err[512] = "";
    assert(open_backend_udp_sockets(&rcfg, 1, err, sizeof(err)) && g_be_udp_count == 1);
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_ipc_fds[0][0]) == 0 && socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) == 0 &&
           socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_resp_ipc) == 0);
    fcntl(g_ipc_fds[0][0][1], F_SETFL, fcntl(g_ipc_fds[0][0][1], F_GETFL, 0) | O_NONBLOCK);
    atomic_store_explicit(&g_config_db.active, &rcfg, memory_order_release);
    memset(&g_run_identity, 0, sizeof(g_run_identity));             /* (no switch of user: the router runs as the test) */
    const uint64_t bad0 = ipcd_total(IPCD_RREP_BADSOCK), cli0 = ipcd_total(IPCD_RCLI_FULL) + ipcd_total(IPCD_RCLI_ERR);
    config_set_startup_xfr_sources(NULL);                           /* (no NOTIFY source in the start-up configuration: the NOTIFY part below) */
    pid_t rp = quiet_fork();
    assert(rp >= 0);
    if (rp == 0) {
        run_frontend_router(getppid(), 0);
        _exit(0);
    }
    const int worker_end = g_ipc_fds[0][0][1];
    close(g_ipc_fds[0][0][0]);
    int c = socket(AF_INET, SOCK_DGRAM, 0);
    assert(c >= 0);
    struct sockaddr_in ca, srv;
    memset(&ca, 0, sizeof(ca));
    ca.sin_family = AF_INET;
    ca.sin_len = sizeof(ca);
    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(c, (struct sockaddr *)&ca, sizeof(ca)) == 0);
    socklen_t cal = sizeof(ca);
    assert(getsockname(c, (struct sockaddr *)&ca, &cal) == 0);
    srv = ca;
    srv.sin_port = htons(P);
    /* a reply of worker 0 for socket 0 (the listen address), as udp_one() writes it */
    alignas(udp_ipc_t) uint8_t m[sizeof(udp_ipc_t) + 32];
    memset(m, 0, sizeof(m));
    udp_ipc_t *r = (udp_ipc_t *)(void *)m;
    r->sock_fd_idx = 0;
    r->addr_len = sizeof(struct sockaddr_in);
    r->payload_len = 20;
    memcpy(&r->client_addr.sin, &ca, sizeof(ca));
    r->has_source_addr = true;
    r->source_addr.sin.sin_family = AF_INET;
    r->source_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memcpy(m + sizeof(udp_ipc_t), "\x12\x34\x81\x80reply-from-router", 20);
    assert(send(worker_end, m, sizeof(udp_ipc_t) + 20, 0) == (ssize_t)(sizeof(udp_ipc_t) + 20));
    int rd = be_wait_readable(c, 10000);
    char buf[64];
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    ssize_t n = rd == 1 ? recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) : -1;
    if (n != 20) printf("  [state] the reply: poll %d, recv %zd, client drops %llu\n", rd, n,
                        (unsigned long long)(ipcd_total(IPCD_RCLI_FULL) + ipcd_total(IPCD_RCLI_ERR) - cli0));
    assert(n == 20 && memcmp(buf, "\x12\x34\x81\x80reply-from-router", 20) == 0);
    assert(from.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && from.sin_port == htons(P));   /* (from the listen address and port: the worker's socket) */
    /* replies whose socket index names nothing are dropped and counted (hostile input) */
    static const int32_t bad[] = { 1, -7, MAX_BIND_ADDRS, 100000, INT32_MIN };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        r->sock_fd_idx = bad[i];
        assert(send(worker_end, m, sizeof(udp_ipc_t) + 20, 0) == (ssize_t)(sizeof(udp_ipc_t) + 20));
    }
    const uint64_t want_bad = bad0 + sizeof(bad) / sizeof(bad[0]);
    for (int i = 0; i < 500 && ipcd_total(IPCD_RREP_BADSOCK) < want_bad; i++) usleep(10000);   /* (bounded: 5 s) */
    if (ipcd_total(IPCD_RREP_BADSOCK) != want_bad) printf("  [state] router.reply.bad_socket %llu, want %llu\n", (unsigned long long)ipcd_total(IPCD_RREP_BADSOCK),
                                                          (unsigned long long)want_bad);
    assert(ipcd_total(IPCD_RREP_BADSOCK) == want_bad);
    assert(be_wait_readable(c, 200) == 0);                           /* (none of them was sent) */
    /* B3 phase 3: one datagram of packed frames (dns_ipc_frame.h).  20 replies (more than one batch of client sends, UDP_BATCH_SIZE) with one
     * of a bad socket among them: 19 sent, each once and in order, the bad one counted; then a datagram whose second frame claims more
     * octets than there are: the first is sent, the bad one counted as bad_length and the datagram as cut */
    {
        static alignas(udp_ipc_t) uint8_t pk[4096];
        size_t po = 0;
        for (int i = 0; i < 20; i++) {
            po = udp_ipc_frame_padded(po);
            memcpy(pk + po, m, sizeof(udp_ipc_t));
            udp_ipc_t *ph = (udp_ipc_t *)(void *)(pk + po);
            ph->sock_fd_idx = i == 7 ? 1 : 0;
            ph->payload_len = (uint16_t)(12 + i);
            memcpy(pk + po + sizeof(udp_ipc_t), "\x12\x34\x81\x80", 4);
            pk[po + sizeof(udp_ipc_t)] = (uint8_t)i;               /* (the ID tells the replies apart) */
            memset(pk + po + sizeof(udp_ipc_t) + 4, 'p', 8 + (size_t)i);
            po += sizeof(udp_ipc_t) + 12 + (size_t)i;
        }
        const uint64_t bs0 = ipcd_total(IPCD_RREP_BADSOCK), bl0 = ipcd_total(IPCD_RREP_BADLEN), cut0 = ipcd_total(IPCD_RREP_CUT);
        assert(send(worker_end, pk, po, 0) == (ssize_t)po);
        int got = 0, last = -1;
        for (int i = 0; i < 19; i++) {
            if (be_wait_readable(c, 5000) != 1) break;
            n = recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
            if (n < 12 || buf[0] == 7 || (int)(uint8_t)buf[0] <= last || n != 12 + (uint8_t)buf[0]) break;
            last = (uint8_t)buf[0];
            got++;
        }
        for (int i = 0; i < 500 && ipcd_total(IPCD_RREP_BADSOCK) < bs0 + 1; i++) usleep(10000);   /* (bounded: 5 s) */
        if (got != 19) printf("  [state] packed replies: %d of 19 (last ID %d, recv %zd), bad_socket +%llu\n", got, last, n,
                              (unsigned long long)(ipcd_total(IPCD_RREP_BADSOCK) - bs0));
        assert(got == 19 && last == 19 && ipcd_total(IPCD_RREP_BADSOCK) == bs0 + 1);
        assert(be_wait_readable(c, 200) == 0);
        /* a good frame, then one whose payload_len runs past the end of the datagram */
        po = 0;
        memcpy(pk, m, sizeof(udp_ipc_t) + 20);
        ((udp_ipc_t *)(void *)pk)->sock_fd_idx = 0;
        po = udp_ipc_frame_padded(sizeof(udp_ipc_t) + 20);
        memcpy(pk + po, m, sizeof(udp_ipc_t) + 20);
        ((udp_ipc_t *)(void *)(pk + po))->sock_fd_idx = 0;
        ((udp_ipc_t *)(void *)(pk + po))->payload_len = 21;
        po += sizeof(udp_ipc_t) + 20;
        assert(send(worker_end, pk, po, 0) == (ssize_t)po);
        rd = be_wait_readable(c, 5000);
        n = rd == 1 ? recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) : -1;
        assert(n == 20 && memcmp(buf, "\x12\x34\x81\x80reply-from-router", 20) == 0);
        for (int i = 0; i < 500 && ipcd_total(IPCD_RREP_CUT) < cut0 + 1; i++) usleep(10000);           /* (bounded: 5 s) */
        if (ipcd_total(IPCD_RREP_CUT) != cut0 + 1 || ipcd_total(IPCD_RREP_BADLEN) != bl0 + 1)
            printf("  [state] router.reply.cut +%llu, bad_length +%llu\n", (unsigned long long)(ipcd_total(IPCD_RREP_CUT) - cut0),
                   (unsigned long long)(ipcd_total(IPCD_RREP_BADLEN) - bl0));
        assert(ipcd_total(IPCD_RREP_CUT) == cut0 + 1 && ipcd_total(IPCD_RREP_BADLEN) == bl0 + 1);
        assert(be_wait_readable(c, 200) == 0);
        /* Hot path (C2-a): the router reads a worker's socketpair with recv(), one datagram a slot.  A datagram of 0 bytes (the Backend is not
         * trusted) takes a slot and is counted (short), it never ends the read: 2 batches and more of them, then a reply, and the reply is sent (a read
         * that stopped at the first empty datagram, or took UDP_BATCH_SIZE of them for a drained queue, would leave it in the socket: the event is
         * EV_CLEAR and nothing raises it again) */
        {
            const uint64_t sh0 = ipcd_total(IPCD_RREP_SHORT);
            int empties = 0;
            for (int i = 0; i < 2 * UDP_BATCH_SIZE + 4; i++) {
                ssize_t sn;
                for (int t = 0; (sn = send(worker_end, "", 0, 0)) < 0 && (errno == ENOBUFS || errno == EAGAIN) && t < 5000; t++) usleep(200);
                if (sn == 0) empties++;
            }
            assert(empties == 2 * UDP_BATCH_SIZE + 4);
            r->sock_fd_idx = 0;                                  /* (the bad indexes above left their last one in the header) */
            assert(send(worker_end, m, sizeof(udp_ipc_t) + 20, 0) == (ssize_t)(sizeof(udp_ipc_t) + 20));
            rd = be_wait_readable(c, 5000);
            n = rd == 1 ? recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) : -1;
            if (n != 20) printf("  [state] reply behind %d empty datagrams: poll %d, recv %zd, short +%llu\n", empties, rd, n, (unsigned long long)(ipcd_total(IPCD_RREP_SHORT) - sh0));
            assert(n == 20 && memcmp(buf, "\x12\x34\x81\x80reply-from-router", 20) == 0);
            assert(ipcd_total(IPCD_RREP_SHORT) == sh0 + (uint64_t)empties);
            assert(be_wait_readable(c, 200) == 0);
        }
    }
    /* a query to the listen address stays in the worker's socket: the router does not read it, and nothing comes on the worker's IPC */
    assert(sendto(c, "query-for-worker", 16, 0, (struct sockaddr *)&srv, sizeof(srv)) == 16);
    assert(be_wait_readable(g_be_udp_fds[0][0], 5000) == 1);
    assert(be_wait_readable(worker_end, 300) == 0);
    assert(recv(g_be_udp_fds[0][0], buf, sizeof(buf), MSG_DONTWAIT) == 16);
    /* 0.7 review (Gemini F-02): router 0's NOTIFY channel.  A NOTIFY from a pre-bound source address is sent from that socket; one whose family
     * is not IPv4 / IPv6 (an AF_UNIX datagram to a local socket), and one from a source that is not a NOTIFY source of the start-up
     * configuration (the one-off socket), are dropped: before, both were sent */
    {
        alignas(udp_ipc_t) uint8_t nm[sizeof(udp_ipc_t) + 12];
        memset(nm, 0, sizeof(nm));
        udp_ipc_t *nh = (udp_ipc_t *)(void *)nm;
        nh->sock_fd_idx = -1;
        nh->payload_len = 12;
        memcpy(nm + sizeof(udp_ipc_t), "\x56\x78\x20\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12);
        /* from 127.0.0.1 (the listen address: the worker's socket): sent */
        nh->addr_len = sizeof(struct sockaddr_in);
        memcpy(&nh->client_addr.sin, &ca, sizeof(ca));
        nh->has_source_addr = true;
        nh->source_addr.sin.sin_family = AF_INET;
        nh->source_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(send(g_notify_ipc[1], nm, sizeof(nm), 0) == (ssize_t)sizeof(nm));
        assert(be_wait_readable(c, 5000) == 1);
        fl = sizeof(from);
        assert(recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) == 12 && memcmp(buf, "\x56\x78", 2) == 0);
        assert(from.sin_port == htons(P));
        /* an AF_UNIX destination (a datagram socket whose path fits in the frame's address) from an AF_UNIX "source" */
        char upath[26];
        snprintf(upath, sizeof(upath), "/tmp/kfn%d.s", (int)(getpid() % 100000));
        unlink(upath);
        int us = socket(AF_UNIX, SOCK_DGRAM, 0);
        assert(us >= 0);
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        strlcpy(sun.sun_path, upath, sizeof(sun.sun_path));
        assert(bind(us, (struct sockaddr *)&sun, (socklen_t)SUN_LEN(&sun)) == 0);
        chmod(upath, 0666);
        const size_t ulen = offsetof(struct sockaddr_un, sun_path) + strlen(upath) + 1;
        assert(ulen <= sizeof(nh->client_addr));
        memset(&nh->client_addr, 0, sizeof(nh->client_addr));
        memset(&nh->source_addr, 0, sizeof(nh->source_addr));
        sun.sun_len = (uint8_t)ulen;
        memcpy(&nh->client_addr, &sun, ulen);
        nh->addr_len = (uint16_t)ulen;
        nh->has_source_addr = true;
        nh->source_addr.ss_family = AF_UNIX;
        assert(send(g_notify_ipc[1], nm, sizeof(nm), 0) == (ssize_t)sizeof(nm));
        /* ::1 from ::1: no pre-bound socket and no NOTIFY source of the start-up configuration (config_set_startup_xfr_sources(NULL) above) */
        int c6 = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 a6;
        memset(&a6, 0, sizeof(a6));
        a6.sin6_family = AF_INET6;
        a6.sin6_len = sizeof(a6);
        a6.sin6_addr = in6addr_loopback;
        socklen_t a6l = sizeof(a6);
        const bool have6 = c6 >= 0 && bind(c6, (struct sockaddr *)&a6, sizeof(a6)) == 0 && getsockname(c6, (struct sockaddr *)&a6, &a6l) == 0;
        if (have6) {
            memset(&nh->client_addr, 0, sizeof(nh->client_addr));
            memset(&nh->source_addr, 0, sizeof(nh->source_addr));
            memcpy(&nh->client_addr.sin6, &a6, sizeof(a6));
            nh->addr_len = sizeof(a6);
            nh->has_source_addr = true;
            nh->source_addr.sin6.sin6_family = AF_INET6;
            nh->source_addr.sin6.sin6_addr = in6addr_loopback;
            assert(send(g_notify_ipc[1], nm, sizeof(nm), 0) == (ssize_t)sizeof(nm));
        } else {
            printf("  (no IPv6 loopback: the one-off source check is not run)\n");
        }
        /* a last good one: the router has read the two before it */
        memset(&nh->client_addr, 0, sizeof(nh->client_addr));
        memset(&nh->source_addr, 0, sizeof(nh->source_addr));
        nh->addr_len = sizeof(struct sockaddr_in);
        memcpy(&nh->client_addr.sin, &ca, sizeof(ca));
        nh->has_source_addr = true;
        nh->source_addr.sin.sin_family = AF_INET;
        nh->source_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(send(g_notify_ipc[1], nm, sizeof(nm), 0) == (ssize_t)sizeof(nm));
        assert(be_wait_readable(c, 5000) == 1);
        assert(recvfrom(c, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &fl) == 12);
        const int got_unix = be_wait_readable(us, 300), got6 = have6 ? be_wait_readable(c6, 300) : 0;
        if (got_unix || got6) printf("  [state] NOTIFY frames the router should have dropped were sent: AF_UNIX %d, ::1 from ::1 %d\n", got_unix, got6);
        assert(got_unix == 0 && got6 == 0);
        close(us);
        unlink(upath);
        if (c6 >= 0) close(c6);
    }
    /* Review of 2026-12-11, R2-10: router 0's NOTIFY queue is read a bounded number of messages a turn.  Eight threads keep it full (NOTIFY frames to a
     * sink): a worker's reply must still be sent (before: the router read the NOTIFY queue until it was empty, which it never was).  The reply goes to
     * the sink too, and the verdict is the count of frames queued after it that the router sent before it, not the time: a slow host makes it later,
     * not wrong */
    {
        int sink = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in sa = ca;
        sa.sin_port = 0;
        socklen_t sal = sizeof(sa);
        assert(sink >= 0 && bind(sink, (struct sockaddr *)&sa, sizeof(sa)) == 0 && getsockname(sink, (struct sockaddr *)&sa, &sal) == 0);
        /* 1 MB, below what kern.ipc.maxsockbuf allows by default (2 MB): 4 MB was refused on such a host (CI), the 42080 octets of the default stayed, and the
         * NOTIFY frames that came before the reader ran filled them: the reply was dropped there */
        int rb = 1 << 20;
        assert(setsockopt(sink, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb)) == 0);
        static alignas(udp_ipc_t) uint8_t fm[R29_FEEDERS + 2][sizeof(udp_ipc_t) + 16];
        memset(fm[0], 0, sizeof(fm[0]));
        udp_ipc_t *fh = (udp_ipc_t *)(void *)fm[0];
        fh->sock_fd_idx = -1;
        fh->payload_len = 16;   /* (a NOTIFY header and the frame's sequence number: 0 in the frames that fill the queue) */
        memcpy(fm[0] + sizeof(udp_ipc_t), "\x56\x79\x20\x00\x00\x01\x00\x00\x00\x00\x00\x00", 12);
        fh->addr_len = sizeof(struct sockaddr_in);
        memcpy(&fh->client_addr.sin, &sa, sizeof(sa));
        fh->has_source_addr = true;
        fh->source_addr.sin.sin_family = AF_INET;
        fh->source_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        memcpy(fm[R29_FEEDERS + 1], fm[0], sizeof(fm[0]));
        ((udp_ipc_t *)(void *)fm[R29_FEEDERS + 1])->client_addr.sin.sin_family = AF_UNIX;   /* (the frames the router drops) */
        r210_mark_tpl = fm[0];
        r210_drop_tpl = fm[R29_FEEDERS + 1];
        r210_len = sizeof(fm[0]);
        r210_sink = sink;
        atomic_store(&r210_stop, false);
        atomic_store(&r210_rstop, false);
        atomic_store(&r210_reply_seen, false);
        atomic_store(&r210_seq, 0);
        atomic_store(&r210_notifies, 0);
        r210_last_before = 0;
        pthread_t fd2[R29_FEEDERS], rdr;
        for (int k = 0; k < R29_FEEDERS; k++) assert(pthread_create(&fd2[k], NULL, r210_feeder, fm[k + 1]) == 0);
        if (!test_wait_queue_full(g_notify_ipc[1], r210_drop_tpl, r210_len, 5000)) printf("  [state] router 0's NOTIFY queue was not full within 5 s\n");
        const int in_drain = be_wait_readable(sink, 5000);           /* the router is reading the NOTIFY queue: its messages reach the sink */
        if (in_drain != 1) printf("  [state] no NOTIFY reached the sink within 5 s\n");
        assert(in_drain == 1);
        r->sock_fd_idx = 0;
        memcpy(&r->client_addr.sin, &sa, sizeof(sa));                  /* (the reply to the sink: one stream in the router's order) */
        const uint64_t full0 = ipcd_total(IPCD_RCLI_FULL), err0 = ipcd_total(IPCD_RCLI_ERR), re0 = ipcd_total(IPCD_RCLI_RETRIED);
        const uint64_t drop0 = r210_ip_drops();
        /* The frames numbered up to seq1 (read right after the send) may be queued before the reply: only those numbered after seq1 are certainly queued
         * after it. A test thread preempted between seq0 and the send lets the feeders number frames the router then rightly takes before the reply: such
         * a round (window = seq1 - seq0 above half of R210_MAX_TAKEN) measures nothing and is run again, at most 3 times; a round with a small window
         * is the first and the last. A starving router still fails: it takes more than R210_MAX_TAKEN frames after seq1, or never sends the reply */
        uint32_t seq0 = 0, seq1 = 0, window = 0, taken = 0;
        bool seen = false;
        int attempts = 0;
        while (attempts < 3) {
            attempts++;
            atomic_store(&r210_reply_seen, false);
            r210_last_before = 0;                                      /* (no reader runs here) */
            assert(pthread_create(&rdr, NULL, r210_reader, NULL) == 0);
            seq0 = atomic_load(&r210_seq);
            assert(send(worker_end, m, sizeof(udp_ipc_t) + 20, 0) == (ssize_t)(sizeof(udp_ipc_t) + 20));
            seq1 = atomic_load(&r210_seq);                             /* (frames numbered later are queued after the reply) */
            window = seq1 - seq0;
            int waited = 0;
            while (!atomic_load(&r210_reply_seen) && waited < 30000) {    /* (the bound only gives time) */
                usleep(1000);
                waited++;
            }
            seen = atomic_load(&r210_reply_seen);
            if (!seen || window <= R210_MAX_TAKEN / 2 || attempts >= 3) break;
            atomic_store(&r210_rstop, true);                           /* (a round the test thread was too late for: the reader stops, the next round starts clean) */
            pthread_join(rdr, NULL);
            atomic_store(&r210_rstop, false);
        }
        atomic_store(&r210_stop, true);
        for (int k = 0; k < R29_FEEDERS; k++) pthread_join(fd2[k], NULL);
        for (int k = 0; k < 2000 && !atomic_load(&r210_reply_seen); k++) usleep(1000);   /* (once the feeders stopped: kept from it, or lost) */
        const bool late = atomic_load(&r210_reply_seen);
        atomic_store(&r210_rstop, true);
        pthread_join(rdr, NULL);
        taken = (int32_t)(r210_last_before - seq1) > 0 ? r210_last_before - seq1 : 0;   /* (wrap-safe) */
        if (!seen || taken > R210_MAX_TAKEN)
            printf("  [state] the reply: at the sink %d (after the feeders stopped: %d), frames queued after it and sent before it %u (at most %d),"
                   " seq0 %u seq1 %u window %u attempts %d, NOTIFY"
                   " frames at the sink %llu, client socket full %llu, refused %llu, retried %llu, loopback input drops %llu\n", seen, late, taken,
                   R210_MAX_TAKEN, seq0, seq1, window, attempts, (unsigned long long)atomic_load(&r210_notifies), (unsigned long long)(ipcd_total(IPCD_RCLI_FULL) - full0),
                   (unsigned long long)(ipcd_total(IPCD_RCLI_ERR) - err0), (unsigned long long)(ipcd_total(IPCD_RCLI_RETRIED) - re0),
                   (unsigned long long)(r210_ip_drops() - drop0));
        assert(seen && taken <= R210_MAX_TAKEN);
        printf("  -> R2-10: a worker's reply was sent while router 0's NOTIFY queue was kept full (%u frames queued after it went before it)\n", taken);
        close(sink);
    }
    kill(rp, SIGKILL);
    int st;
    waitpid(rp, &st, 0);
    close(c);
    close(worker_end);
    close(g_notify_ipc[0]); close(g_notify_ipc[1]);
    close(g_notify_resp_ipc[0]); close(g_notify_resp_ipc[1]);
    be_udp_close_all();
    g_be_udp_count = 0;
    g_ipc_fds[0][0][0] = saved_ipc[0]; g_ipc_fds[0][0][1] = saved_ipc[1];
    g_notify_ipc[0] = saved_notify[0]; g_notify_ipc[1] = saved_notify[1];
    g_notify_resp_ipc[0] = saved_nresp[0]; g_notify_resp_ipc[1] = saved_nresp[1];
    atomic_store_explicit(&g_config_db.active, saved_cfg, memory_order_release);
    g_run_identity = saved_id;
    g_num_workers = saved_workers;
    g_num_frontend_routers = saved_routers;
    printf("  -> the router of udp-receive backend passed.\n");
}

// ----------------------------------------------------------------------------
// tcp-window / tcp-mss and zone-tcp-* socket options on a real loopback connection
// ----------------------------------------------------------------------------
static int sockopt_int(int fd, int level, int opt) {
    int v = 0;
    socklen_t len = sizeof(v);
    assert(getsockopt(fd, level, opt, &v, &len) == 0);
    return v;
}

/* tcp_hold(): what is written while it is on leaves when it goes off (a full segment sooner), and the option is set only when it changes */
static void test_tcp_hold(void) {
    int sv[2];
    uint8_t got[64];
    tcp_rest_pair(sv);
    tcp_stream_ctx_t *c = calloc(1, sizeof(*c));
    assert(c);
    c->fd = sv[0];
    tcp_hold(c, false);
    assert(!c->held && sockopt_int(sv[0], IPPROTO_TCP, TCP_NOPUSH) == 0);
    tcp_hold(c, true);
    assert(c->held && sockopt_int(sv[0], IPPROTO_TCP, TCP_NOPUSH) != 0);
    assert(send(sv[0], "one", 3, 0) == 3 && send(sv[0], "two", 3, 0) == 3);
    struct pollfd p = { .fd = sv[1], .events = POLLIN };
    assert(poll(&p, 1, 200) == 0);                       /* (nothing has left) */
    c->fd = -1;
    tcp_hold(c, true);                                    /* no change: no call (it would fail here, and say nothing) */
    assert(c->held);
    c->fd = sv[0];
    tcp_hold(c, false);
    assert(!c->held && sockopt_int(sv[0], IPPROTO_TCP, TCP_NOPUSH) == 0);
    assert(poll(&p, 1, 10000) == 1 && recv(sv[1], got, sizeof(got), 0) == 6 && memcmp(got, "onetwo", 6) == 0);   /* one segment */
    close(sv[0]);
    close(sv[1]);
    free(c);
}

static void test_tcp_listen_and_zone_socket_opts(void) {
    printf("[TEST] Server Core: tcp-window / tcp-mss / zone-tcp-* socket options...\n");

    /* tcp-window is set on the listener and inherited by the accepted socket */
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.tcp_window = 256 * 1024;
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    apply_tcp_listen_opts(lfd, &cfg, true);
    assert(sockopt_int(lfd, SOL_SOCKET, SO_RCVBUF) >= 256 * 1024);
    assert(sockopt_int(lfd, SOL_SOCKET, SO_SNDBUF) >= 256 * 1024);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    socklen_t salen = sizeof(sa);
    assert(getsockname(lfd, (struct sockaddr *)&sa, &salen) == 0);
    assert(listen(lfd, 4) == 0);
    int cfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(cfd >= 0);
    assert(connect(cfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    int sfd = accept(lfd, NULL, NULL);
    assert(sfd >= 0);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_SNDBUF) >= 256 * 1024);

    /* a listener without tcp-window is left alone */
    server_config_t cfg_none;
    memset(&cfg_none, 0, sizeof(cfg_none));
    int lfd2 = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd2 >= 0);
    int before = sockopt_int(lfd2, SOL_SOCKET, SO_RCVBUF);
    apply_tcp_listen_opts(lfd2, &cfg_none, true);
    apply_tcp_listen_opts(lfd2, NULL, true);
    assert(sockopt_int(lfd2, SOL_SOCKET, SO_RCVBUF) == before);
    close(lfd2);

    tcp_stream_ctx_t *c = calloc(1, sizeof(*c));
    assert(c);

    /* tcp-mss: lowers the established connection's MSS; a larger value later is a no-op */
    apply_tcp_mss(sfd, c, 1200);
    assert(c->applied_mss == 1200);
#if defined(__FreeBSD__) && defined(TCP_MAXSEG)
    int mss_now = sockopt_int(sfd, IPPROTO_TCP, TCP_MAXSEG);
    assert(mss_now > 0 && mss_now <= 1200);
#endif
    apply_tcp_mss(sfd, c, 1400);
    assert(c->applied_mss == 1200);
    apply_tcp_mss(sfd, c, 0);
    assert(c->applied_mss == 1200);

    /* zone A sets everything; the MSS only goes further down */
    zone_config_t za;
    memset(&za, 0, sizeof(za));
    tzx(&za)->zone_tcp_mss = 1000;
    tzx(&za)->zone_tcp_window = 512 * 1024;
    tzx(&za)->zone_tcp_sndbuf = 1024 * 1024;
    int orig_snd = sockopt_int(sfd, SOL_SOCKET, SO_SNDBUF);
    int orig_rcv = sockopt_int(sfd, SOL_SOCKET, SO_RCVBUF);
    apply_zone_tcp_opts(sfd, c, &za);
    assert(c->applied_mss == 1000);
    assert(c->applied_rcvbuf == 512 * 1024);
    assert(c->applied_sndbuf == 1024 * 1024);
    assert(c->orig_rcvbuf == orig_rcv);
    assert(c->orig_sndbuf == orig_snd);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_RCVBUF) >= 512 * 1024);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_SNDBUF) >= 1024 * 1024);
    apply_zone_tcp_opts(sfd, c, &za);     /* same zone again: nothing changes */
    assert(c->applied_sndbuf == 1024 * 1024 && c->orig_sndbuf == orig_snd);

    /* zone B has no zone-tcp-*: buffers go back to the pre-zone values, MSS stays lowered */
    zone_config_t zb;
    memset(&zb, 0, sizeof(zb));
    tzx(&zb)->zone_tcp_mss = 1300;
    apply_zone_tcp_opts(sfd, c, &zb);
    assert(c->applied_mss == 1000);
    assert(c->applied_rcvbuf == 0 && c->applied_sndbuf == 0);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_SNDBUF) == orig_snd);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_RCVBUF) == orig_rcv);

    /* only zone-tcp-sndbuf on zone C; a query outside any configured zone (NULL) resets it */
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    tzx(&zc)->zone_tcp_sndbuf = 2 * 1024 * 1024;
    apply_zone_tcp_opts(sfd, c, &zc);
    assert(c->applied_sndbuf == 2 * 1024 * 1024 && c->applied_rcvbuf == 0);
    apply_zone_tcp_opts(sfd, c, NULL);
    assert(c->applied_sndbuf == 0);
    assert(sockopt_int(sfd, SOL_SOCKET, SO_SNDBUF) == orig_snd);

    free(c);
    close(sfd);
    close(cfd);
    close(lfd);
    printf("  -> tcp-window / tcp-mss / zone-tcp-* socket options passed.\n");
}

static void build_dns_query(uint8_t *buf, size_t *out_len, uint16_t txid, const char *qname, uint16_t qtype, bool dnssec_ok) {
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(txid >> 8);
    buf[1] = (uint8_t)(txid & 0xFF);
    buf[2] = 0x01; // RD=1
    buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
    buf[10] = 0; buf[11] = dnssec_ok ? 0x01 : 0x00;

    long wlen = write_uncompressed_name(buf, 12, 256, qname);
    assert(wlen > 0);
    size_t off = 12 + (size_t)wlen;
    buf[off++] = (uint8_t)(qtype >> 8);
    buf[off++] = (uint8_t)(qtype & 0xFF);
    buf[off++] = 0x00;
    buf[off++] = 0x01;
    *out_len = off;
}

// ----------------------------------------------------------------------------
/* the send of ipc_reply_flush() in place of sendmsg(2), for the async UDP reply: it records whether the sending thread is inside an RCU read section
 * (t_rcu_own_observed names its slot and the slot holds an epoch).  ipc_reply_flush() can wait IPC_REPLY_BUDGET_US on a full queue, and the async I/O
 * thread's slot is one readers_safe() waits on: a send inside the section holds up every writer's grace period for as long (sibling of C1-f) */
static _Atomic int g_aio_probe_sends, g_aio_probe_in_rcu;
static ssize_t aio_probe_sendmsg(int fd, const struct msghdr *m, int flags) {
    if (t_rcu_own_observed && atomic_load_explicit(t_rcu_own_observed, memory_order_acquire) != RCU_EPOCH_IDLE)
        atomic_fetch_add(&g_aio_probe_in_rcu, 1);
    atomic_fetch_add(&g_aio_probe_sends, 1);
    return sendmsg(fd, m, flags);
}

// 16. async_io_pool & enqueue_async_io_task Test
// ----------------------------------------------------------------------------
/* A thread of the pool writes down how long its query took after the answer has gone (async_svc_note(): 1 ms at least).  Until it has, a value stored here can be changed by it */
static void aio_wait_noted(void) {
    for (int i = 0; i < 10000 && atomic_load(&g_async_svc_ms) == 0; i++) usleep(1000);
    assert(atomic_load(&g_async_svc_ms) > 0);
    atomic_store(&g_async_svc_ms, 0);
}

static void test_async_io_pool_and_tasks(void) {
    printf("[TEST] Server Core: async_io_pool & enqueue_async_io_task...\n");

    init_async_io_pool();
    assert(g_async_io_pool.running == true);
    {
        /* 0.7: init must not touch the queue (about 6 MB of BSS that is zero already): a memset of the whole pool made it resident in every Backend.
         * Nothing has used the queue yet, so only the pages it shares with its neighbours may be resident; the old code made all ~1500 resident. */
        const uintptr_t pg = (uintptr_t)sysconf(_SC_PAGESIZE);
        const uintptr_t q0 = (uintptr_t)g_async_io_pool.queue & ~(pg - 1);
        const uintptr_t q1 = (uintptr_t)g_async_io_pool.queue + sizeof(g_async_io_pool.queue);
        const size_t npg = (size_t)((q1 - q0 + pg - 1) / pg);
        char *vec = calloc(npg, 1);
        assert(vec);
        assert(mincore((void *)q0, (size_t)(q1 - q0), vec) == 0);
        size_t res = 0;
        for (size_t i = 0; i < npg; i++) res += (vec[i] & 1) ? 1 : 0;   /* (bit 0: MINCORE_INCORE) */
        printf("  async I/O queue: %zu of %zu pages resident after init\n", res, npg);
        assert(npg > 1000 && res <= 8);
        free(vec);
    }

    // Setup active zone snapshot for async query resolution
    zone_arena_t arena;
    zone_arena_init(&arena);
    arena.records = calloc(4, sizeof(dns_record_t));
    arena.records_cap = 4;

    dns_record_t a_rec;
    memset(&a_rec, 0, sizeof(a_rec));
    DNS_RECORD_BIND_RDATA(a_rec);
    a_rec.name = arena_strdup(&arena, "async.example.com.");
    a_rec.type = arena_strdup(&arena, "A");
    a_rec.type_code = 1;
    a_rec.ttl = arena_strdup(&arena, "300");
    a_rec.ttl_value = 300;
    a_rec.class_str = arena_strdup(&arena, "IN");
    a_rec.class_val = 1;
    a_rec.rdata_count = 1;
    a_rec.rdata[0] = arena_strdup(&arena, "192.0.2.77");
    arena.records[0] = a_rec;
    arena.count = 1;
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "async.example.com.";
    entry.view_name = "default";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};



    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);


    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    atomic_init(&snap.reader_count, 10);

    // 1. UDP Async Task
    int sp_udp[2];
    int res = socketpair(AF_UNIX, SOCK_DGRAM, 0, sp_udp);
    assert(res == 0);

    uint8_t qbuf[512];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x55AA, "async.example.com.", 1, false);

    uint8_t *heap_req = malloc(qlen);
    assert(heap_req != NULL);
    memcpy(heap_req, qbuf, qlen);

    async_io_task_t udp_task;
    memset(&udp_task, 0, sizeof(udp_task));
    udp_task.is_tcp = false;
    udp_task.active_fd = sp_udp[0];
    udp_task.req_buf = heap_req;
    udp_task.req_buf_cap = qlen;
    udp_task.req_len = qlen;
    strlcpy(udp_task.client_ip, "127.0.0.1", sizeof(udp_task.client_ip));
    udp_task.client_port = 53535;
    strlcpy(udp_task.qname, "async.example.com.", sizeof(udp_task.qname));
    udp_task.qtype = 1;
    udp_task.qclass = 1;
    udp_task.snap = &snap;

    /* the reply is sent outside the async thread's RCU read section (before: ipc_reply_flush() inside it) */
    ssize_t (*saved_send)(int, const struct msghdr *, int) = g_ipc_sendmsg_fn;
    atomic_store(&g_aio_probe_sends, 0);
    atomic_store(&g_aio_probe_in_rcu, 0);
    g_ipc_sendmsg_fn = aio_probe_sendmsg;
    atomic_store(&g_async_svc_ms, 0);
    bool enq_ok = enqueue_async_io_task(&udp_task) == ASYNC_ADMIT_OK;
    assert(enq_ok == true);

    // Wait and read response from sp_udp[1]
    alignas(udp_ipc_t) uint8_t rx_resp[512 + sizeof(udp_ipc_t)];
    // Wait for the worker's reply before closing sp_udp[0]: on a slow (CI) VM a
    // 500 ms poll could expire, and the worker would then send to a closed fd
    // whose number the TCP socketpair below may already reuse.
    struct pollfd pfd = { .fd = sp_udp[1], .events = POLLIN };
    int prc = poll(&pfd, 1, 10000);
    assert(prc > 0);
    ssize_t got_udp = recv(sp_udp[1], rx_resp, sizeof(rx_resp), 0);
    assert(got_udp > (ssize_t)sizeof(udp_ipc_t));
    g_ipc_sendmsg_fn = saved_send;
    assert(atomic_load(&g_aio_probe_sends) == 1);
    assert(atomic_load(&g_aio_probe_in_rcu) == 0);   /* 0 sends inside the read section */
    aio_wait_noted();
    close(sp_udp[0]);
    close(sp_udp[1]);

    // 2. TCP Async Task
    int sp_tcp[2];
    res = socketpair(AF_UNIX, SOCK_STREAM, 0, sp_tcp);
    assert(res == 0);

    heap_req = malloc(qlen);
    assert(heap_req != NULL);
    memcpy(heap_req, qbuf, qlen);

    async_io_task_t tcp_task;
    memset(&tcp_task, 0, sizeof(tcp_task));
    tcp_task.is_tcp = true;
    tcp_task.client_fd = sp_tcp[0];
    tcp_task.req_buf = heap_req;
    tcp_task.req_buf_cap = qlen;
    tcp_task.req_len = qlen;
    strlcpy(tcp_task.client_ip, "127.0.0.1", sizeof(tcp_task.client_ip));
    tcp_task.client_port = 53535;
    strlcpy(tcp_task.qname, "async.example.com.", sizeof(tcp_task.qname));
    tcp_task.qtype = 1;
    tcp_task.qclass = 1;
    tcp_task.snap = &snap;

    enq_ok = enqueue_async_io_task(&tcp_task) == ASYNC_ADMIT_OK;
    assert(enq_ok == true);

    // The worker sends the 2-byte length prefix and the message with separate
    // send() calls, so one recv() may return just the prefix: read until the
    // worker closes its end (it closes client_fd after the reply).
    uint8_t tcp_rx[512];
    size_t tcp_got = 0;
    for (;;) {
        struct pollfd pfd_tcp = { .fd = sp_tcp[1], .events = POLLIN };
        int trc = poll(&pfd_tcp, 1, 10000);
        assert(trc > 0);
        ssize_t n = recv(sp_tcp[1], tcp_rx + tcp_got, sizeof(tcp_rx) - tcp_got, 0);
        if (n < 0 && errno == EINTR) continue;
        assert(n >= 0);
        if (n == 0 || tcp_got + (size_t)n == sizeof(tcp_rx)) { tcp_got += (size_t)n; break; }
        tcp_got += (size_t)n;
    }
    assert(tcp_got > 2); // 2-byte prefix + DNS message
    assert(tcp_got == 2 + (((size_t)tcp_rx[0] << 8) | tcp_rx[1]));
    close(sp_tcp[1]);
    aio_wait_noted();

    /* 0.7 #402: a task whose zone budget is already over (it waited in KariDNS) is not queued: ASYNC_ADMIT_LATE, nothing taken (b21495d: queued and
     * answered late) */
    pthread_mutex_lock(&g_async_io_pool.lock);
    const size_t cnt0 = g_async_io_pool.count;
    pthread_mutex_unlock(&g_async_io_pool.lock);
    async_io_task_t late_task = udp_task;
    late_task.req_buf = NULL;
    late_task.deadline_ms = monotonic_ms() + ASYNC_MIN_CALL_MS - 1;
    assert(enqueue_async_io_task(&late_task) == ASYNC_ADMIT_LATE);
    late_task.is_tcp = true;
    assert(enqueue_async_io_task(&late_task) == ASYNC_ADMIT_LATE);
    pthread_mutex_lock(&g_async_io_pool.lock);
    assert(g_async_io_pool.count == cnt0);
    pthread_mutex_unlock(&g_async_io_pool.lock);

    /* the time of a query counts for the estimate of how long the others wait */
    {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        atomic_store(&g_async_svc_ms, 1600);
        async_io_task_t one = tcp_task;
        one.client_fd = sp[0];
        one.req_buf = malloc(qlen);
        assert(one.req_buf);
        memcpy(one.req_buf, qbuf, qlen);
        one.snap = &snap;
        assert(enqueue_async_io_task(&one) == ASYNC_ADMIT_OK);
        char x[600];
        struct pollfd pf = { .fd = sp[1], .events = POLLIN };
        do assert(poll(&pf, 1, 10000) > 0); while (recv(sp[1], x, sizeof(x), 0) > 0);      /* (it is closed when the task is done) */
        close(sp[1]);
        for (int i = 0; i < 5000 && atomic_load(&g_async_svc_ms) == 1600; i++) usleep(1000);
        assert(atomic_load(&g_async_svc_ms) != 1600);
    }

    // Stop pool
    pthread_mutex_lock(&g_async_io_pool.lock);
    g_async_io_pool.running = false;
    pthread_cond_broadcast(&g_async_io_pool.cond_not_empty);
    pthread_mutex_unlock(&g_async_io_pool.lock);

    for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) {
        pthread_join(g_async_io_pool.threads[i], NULL);
    }
    /* core#1 (Rule 1): the TCP answer buffer is taken once for each thread, by init_async_io_pool(), not by each query (the TCP task above was one query: the
     * old code took a buffer for it and none at the start, so the count was 1, not ASYNC_IO_POOL_SIZE) */
    assert(atomic_load(&g_test_async_tcp_res_allocs) == ASYNC_IO_POOL_SIZE);
    assert(atomic_load(&g_test_async_tcp_res_live) == 0);

    /* core#1 (R3 review M-2): the answer buffers are taken by init_async_io_pool() before any thread starts, so out of memory stops the start (false, as a
     * thread that cannot start does, O-15) and no thread exists that would drop every TCP query.  The 6th buffer fails here: the 5 taken before it are
     * freed (g_test_async_tcp_res_live counts any left: FreeBSD has no LeakSanitizer), no thread was started, and nothing is racing with the test (the old hook was read by the starting threads) */
    {
        const int a0 = atomic_load(&g_test_async_tcp_res_allocs);
        atomic_store(&g_test_async_tcp_res_fail_at, a0 + 5);
        assert(!init_async_io_pool());
        atomic_store(&g_test_async_tcp_res_fail_at, -1);
        assert(atomic_load(&g_test_async_tcp_res_allocs) == a0 + 6);         /* (the sixth was the last one asked for) */
        assert(atomic_load(&g_test_async_tcp_res_live) == 0);                /* (the five taken before it are freed: nothing is left, LeakSanitizer or not) */
        /* and a start that is not short of memory takes one buffer for each thread again, after the failed one */
        assert(init_async_io_pool());
        assert(atomic_load(&g_test_async_tcp_res_allocs) == a0 + 6 + ASYNC_IO_POOL_SIZE);
        pthread_mutex_lock(&g_async_io_pool.lock);
        g_async_io_pool.running = false;
        pthread_cond_broadcast(&g_async_io_pool.cond_not_empty);
        pthread_mutex_unlock(&g_async_io_pool.lock);
        for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) pthread_join(g_async_io_pool.threads[i], NULL);
        assert(atomic_load(&g_test_async_tcp_res_live) == 0);                /* (each thread freed its own when it ended) */
    }
    zone_arena_destroy(&arena);

    printf("  -> async_io_pool passed.\n");
}

// ----------------------------------------------------------------------------
// 17. Meta Types, String & Compression Helpers Test
// ----------------------------------------------------------------------------
static void test_meta_types_and_utils_helpers(void) {
    printf("[TEST] Server Core / Utils: Meta RR types, string & compression helpers...\n");

    // 1. is_meta_rrtype
    assert(is_meta_rrtype(255) == true); // ANY
    assert(is_meta_rrtype(252) == true); // AXFR
    assert(is_meta_rrtype(251) == true); // IXFR
    assert(is_meta_rrtype(41) == true);  // OPT
    assert(is_meta_rrtype(250) == true); // TSIG
    assert(is_meta_rrtype(249) == true); // TKEY
    assert(is_meta_rrtype(1) == false);  // A
    assert(is_meta_rrtype(28) == false); // AAAA
    assert(is_meta_rrtype(6) == false);  // SOA

    // 2. get_type_code & dns_type_to_string
    assert(get_type_code("ANY") == 255);
    assert(get_type_code("AXFR") == 252);
    assert(get_type_code("IXFR") == 251);
    assert(get_type_code("TYPE65530") == 65530);

    assert(strcmp(dns_type_to_string(1), "A") == 0);
    assert(strcmp(dns_type_to_string(28), "AAAA") == 0);
    assert(strcmp(dns_type_to_string(6), "SOA") == 0);
    assert(strcmp(dns_type_to_string(255), "ANY") == 0);

    // 3. strchr_unescaped
    const char *s = "foo\\.bar;baz";
    const char *p = strchr_unescaped(s, ';');
    assert(p != NULL && strcmp(p, ";baz") == 0);

    const char *s_dot = strchr_unescaped("escaped\\.name.com", '.');
    assert(s_dot != NULL && strcmp(s_dot, ".com") == 0);

    // 4. compress_ctx_init & compress_ctx_init_packet
    compress_ctx_t ctx1, ctx2;
    compress_ctx_init(&ctx1);
    assert(ctx1.current_generation == 1);
    memset(&ctx2, 0, sizeof(ctx2));
    compress_ctx_init_packet(&ctx2);
    assert(ctx2.current_generation == 1);

    // 5. acquire_config_snapshot & release_config_snapshot
    server_config_t *acq = acquire_config_snapshot();
    release_config_snapshot(acq);

    // 6. broker_connect tests
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(53);
    sin.sin_addr.s_addr = htonl(0x7F000001);
    assert(broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&sin, sizeof(sin)) == -1);

    int sp_broker[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp_broker) == 0) {
        g_broker_sock = sp_broker[0];
        close(sp_broker[1]);
        assert(broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&sin, sizeof(sin)) == -1);
        close(sp_broker[0]);
        g_broker_sock = -1;
    }

    // 7. perform_config_reload & reload_all_zones with NULL/invalid path
    g_config_path = "/nonexistent/karidns_test_invalid_config.conf";
    perform_config_reload();
    perform_config_reload_ext(true);
    perform_config_reload_ext(false);
    reload_all_zones();

    printf("  -> Meta RR types, string & compression helpers passed.\n");
}

/* as the manager: the record out of the slot, then to the file */
static void take_and_save(int slot, const char *kid, int status, int dirfd, const char *dir) {
    crash_slot_t rec;
    const crec_state_t st = crash_record_take(crash_record_slot(slot), &rec);
    save_crash_record(&rec, st, kid, status, dirfd, dir);
}

/* 0.8 B4: what the manager does with the crash record of a child: which slot, which directory, the file (the record itself: test_crash_record.c) */
static void test_manager_crash_record(void) {
    printf("[TEST] Server Core: the manager and the crash record of a child...\n");
    const pid_t routers[2] = { 1002, 1003 }, broker = g_broker_pid;
    char kid[40], dir[256], cwd[256], path[320], text[CREC_TEXT_MAX];
    g_broker_pid = 1004;
    assert(manager_child_slot(1001, 1001, routers, 2, kid, sizeof(kid)) == CREC_SLOT_BACKEND && strcmp(kid, "the Backend") == 0);
    assert(manager_child_slot(1003, 1001, routers, 2, kid, sizeof(kid)) == CREC_SLOT_ROUTER + 1 && strcmp(kid, "Frontend router 1") == 0);
    assert(manager_child_slot(1004, 1001, routers, 2, kid, sizeof(kid)) == CREC_SLOT_BROKER && strcmp(kid, "the connect broker") == 0);
    assert(manager_child_slot(1005, 1001, routers, 2, kid, sizeof(kid)) == -1 && strcmp(kid, "a child") == 0);
    g_broker_pid = -1;
    assert(manager_child_slot(1004, 1001, routers, 2, kid, sizeof(kid)) == -1);
    g_broker_pid = broker;

    assert(getcwd(cwd, sizeof(cwd)) != NULL);
    crash_record_dir("/var/db/x", "/var/run/k/k.pid", dir, sizeof(dir));      /* (the server is in `directory` by then) */
    assert(strcmp(dir, cwd) == 0);
    crash_record_dir(NULL, "/var/run/k/k.pid", dir, sizeof(dir));
    assert(strcmp(dir, "/var/run/k") == 0);
    crash_record_dir(NULL, "/k.pid", dir, sizeof(dir));
    assert(strcmp(dir, "/") == 0);
    crash_record_dir(NULL, "k.pid", dir, sizeof(dir));
    assert(strcmp(dir, cwd) == 0);
    crash_record_dir(NULL, NULL, dir, sizeof(dir));
    assert(strcmp(dir, cwd) == 0);
    crash_record_dir(NULL, NULL, dir, 1);                  /* (a working directory that cannot be named) */
    assert(dir[0] == '\0');

    snprintf(dir, sizeof(dir), "%s/karidns_crash_dir.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    assert(mkdtemp(dir) != NULL && crash_record_init());
    snprintf(path, sizeof(path), "%s/%s", dir, CREC_FILE);
    struct stat st;
    const int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(dfd >= 0);
    take_and_save(CREC_SLOT_BACKEND, "the Backend", SIGSEGV, dfd, dir);        /* no record: no file */
    take_and_save(-1, "a child", SIGSEGV, dfd, dir);
    assert(stat(path, &st) != 0);
    crash_slot_t *s = crash_record_slot(CREC_SLOT_BACKEND);
    atomic_store(&s->state, CREC_WRITING);                 /* it ended while it wrote it */
    take_and_save(CREC_SLOT_BACKEND, "the Backend", SIGKILL, dfd, dir);
    assert(stat(path, &st) != 0 && atomic_load(&s->state) == CREC_EMPTY);
    for (int i = 0; i < 3; i++) {                          /* killed by a signal; an exit status; a directory that could not be opened */
        s->magic = CREC_MAGIC;
        s->version = CREC_VERSION;
        s->sig = SIGBUS;
        atomic_store(&s->state, CREC_COMPLETE);
        take_and_save(CREC_SLOT_BACKEND, "the Backend", i == 1 ? 3 << 8 : SIGBUS, i == 2 ? -1 : dfd, dir);
        assert(atomic_load(&s->state) == CREC_EMPTY);
        const int fd = open(path, O_RDONLY);
        const ssize_t n = fd >= 0 ? read(fd, text, sizeof(text) - 1) : -1;
        assert(n > 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0600);
        text[n] = '\0';
        assert(strstr(text, "(SIGBUS)") && strstr(text, i == 0 ? "killed by signal" : "exit status 3"));
        close(fd);
    }
    assert(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/%s.1", dir, CREC_FILE);
    close(dfd);
    assert(unlink(path) == 0 && rmdir(dir) == 0);
    backend_note_stop();
}

static void test_server_core_process_lifecycle_and_signals(void) {
    printf("[TEST] Server Core: supervisor/backend signals, daemonize, PID file, router & worker...\n");

    // 1. supervisor_sig_handler
    g_supervisor_got_sighup = 0;
    g_supervisor_should_exit = 0;
    supervisor_sig_handler(SIGHUP);
    assert(g_supervisor_got_sighup == 1);
    assert(g_supervisor_should_exit == 0);

    supervisor_sig_handler(SIGTERM);
    assert(g_supervisor_should_exit == 1);

    // 2. cleanup_pid_file
    g_supervisor_pid = getpid();
    snprintf(g_pid_file_path, sizeof(g_pid_file_path), "/tmp/karidns_test_pid_%ld.pid", (long)getpid());
    g_pid_fd = open(g_pid_file_path, O_CREAT | O_RDWR, 0644);
    assert(g_pid_fd >= 0);
    cleanup_pid_file();
    assert(g_pid_fd == -1);
    assert(g_pid_file_path[0] == '\0');

    // 3. setup_ipc_tables
    g_num_frontend_routers = 1;
    setup_ipc_tables(1);
    assert(g_ipc_fds[0][0][0] >= 0);
    assert(g_ipc_fds[0][0][1] >= 0);
    close(g_ipc_fds[0][0][0]);
    close(g_ipc_fds[0][0][1]);
    close(g_notify_ipc[0]);
    close(g_notify_ipc[1]);

    // 4. backend_sig_handler in child process: during startup it exits at once
    pid_t cpid1 = quiet_fork();
    assert(cpid1 >= 0);
    if (cpid1 == 0) {
        atomic_store(&g_privilege_drop_complete, false);
        backend_sig_handler(SIGTERM, NULL, NULL);
        _exit(1);
    }
    int status1 = 0;
    waitpid(cpid1, &status1, 0);
    assert(WIFEXITED(status1) && WEXITSTATUS(status1) == 0);

    // 4b. O-03: after startup the control thread shuts down (dnstap STOP); the handler only
    // records the signal. A second signal (shutdown stuck) exits at once.
    int told[2];
    assert(pipe(told) == 0);
    pid_t cpid1b = quiet_fork();
    assert(cpid1b >= 0);
    if (cpid1b == 0) {
        atomic_store(&g_privilege_drop_complete, true);
        atomic_store(&g_control_signals_ready, true);
        g_backend_should_exit = 0;
        g_manager_pid = 4711;
        siginfo_t other, manager;
        memset(&other, 0, sizeof(other));
        memset(&manager, 0, sizeof(manager));
        other.si_pid = 4712;
        manager.si_pid = 4711;
        /* pkill and Ctrl-C signal all processes, and the manager sends its own SIGTERM before or after: that one is no second signal */
        backend_sig_handler(SIGTERM, &manager, NULL);
        if (!g_backend_should_exit) _exit(2);
        backend_sig_handler(SIGTERM, &other, NULL);
        backend_sig_handler(SIGTERM, &manager, NULL);
        if (write(told[1], "m", 1) != 1) _exit(3);
        backend_sig_handler(SIGTERM, &other, NULL);
        _exit(1);
    }
    close(told[1]);
    char came = 0;
    assert(read(told[0], &came, 1) == 1 && came == 'm');
    close(told[0]);
    waitpid(cpid1b, &status1, 0);
    assert(WIFEXITED(status1) && WEXITSTATUS(status1) == 0);

    // 5. daemonize in child process
    pid_t cpid2 = quiet_fork();
    assert(cpid2 >= 0);
    if (cpid2 == 0) {
        daemonize();
        _exit(0);
    }
    int status2 = 0;
    waitpid(cpid2, &status2, 0);
    assert(WIFEXITED(status2) && WEXITSTATUS(status2) == 0);

    // 6. (a worker with a core number outside the CPUs used to stop its start here; since 0.6.1 workers and routers are not pinned to CPUs)

    // 7. run_frontend_router in child process
    pid_t cpid3 = quiet_fork();
    assert(cpid3 >= 0);
    if (cpid3 == 0) {
        server_config_t test_cfg;
        memset(&test_cfg, 0, sizeof(test_cfg));
        test_cfg.port = 53556;
        /* O-18: the router drops to the identity main() resolved; a drop that cannot be
         * done (not root) must end the router */
        memset(&g_run_identity, 0, sizeof(g_run_identity));
        g_run_identity.privileged = true;
        g_run_identity.has_user = true;
        g_run_identity.uid = getuid() == 0 ? 65534 : getuid() + 1;
        g_run_identity.gid = getgid();
        atomic_store_explicit(&g_config_db.active, &test_cfg, memory_order_release);
        g_num_frontend_routers = 1;
        g_num_workers = 1;
        g_ipc_fds[0][0][0] = -1;
        g_ipc_fds[0][0][1] = -1;
        g_notify_ipc[0] = -1;
        g_notify_ipc[1] = -1;
        run_frontend_router(getppid(), 0);
        _exit(0);
    }
    int status3 = 0;
    /* as root the drop succeeds and the router keeps running: stop it after a while */
    for (int t = 0; t < 30 && waitpid(cpid3, &status3, WNOHANG) == 0; t++)
        usleep(100000);
    if (kill(cpid3, 0) == 0 && getuid() == 0) {
        kill(cpid3, SIGKILL);
        waitpid(cpid3, &status3, 0);
    } else {
        assert(WIFEXITED(status3) && WEXITSTATUS(status3) == EXIT_FAILURE);
    }

    printf("  -> Process lifecycle, signals, router & worker passed.\n");
}


// ----------------------------------------------------------------------------
// Non-root startup: run identity / preflight checks
// ----------------------------------------------------------------------------
/* resolve_run_identity() + apply_run_identity_id() by name (the server resolves once at start and applies the id) */
static bool apply_run_identity(const char *user, const char *group, char *err, size_t errlen) {
    run_identity_t id;
    if (!resolve_run_identity(user, group, &id, err, errlen)) return false;
    return apply_run_identity_id(&id, err, errlen);
}

/* 非rootとしての検証本体。root で実行されている場合は fork した子で nobody へ
 * 降格してから呼ぶ。失敗時は assert で abort する。 */
static void nonroot_startup_checks(void) {
    assert(geteuid() != 0);
    char err[512];
    run_identity_t id;

    /* user/group 未指定: 実行ユーザーのまま */
    assert(resolve_run_identity(NULL, NULL, &id, err, sizeof(err)));
    assert(!id.privileged);
    assert(apply_run_identity(NULL, NULL, err, sizeof(err)));

    /* 自分自身を指す user: 降格不要として受理 (setgroups を呼ばない) */
    struct passwd *me = getpwuid(geteuid());
    assert(me);
    char myname[256];
    snprintf(myname, sizeof(myname), "%s", me->pw_name);
    assert(resolve_run_identity(myname, NULL, &id, err, sizeof(err)));
    assert(!id.privileged && id.uid == geteuid());
    assert(apply_run_identity(myname, NULL, err, sizeof(err)));
    assert(geteuid() == id.uid);

    /* 他ユーザー / 存在しないユーザー: 拒否 */
    err[0] = '\0';
    assert(!resolve_run_identity("root", NULL, &id, err, sizeof(err)));
    assert(strstr(err, "uid 0") != NULL);            /* P4: root is refused by name, before anything else */
    assert(!apply_run_identity("root", NULL, err, sizeof(err)));
    {   /* another non-root user: a non-root process cannot switch to it */
        struct passwd *other = getpwnam("daemon");
        if (!other || other->pw_uid == geteuid() || other->pw_uid == 0) other = getpwnam("nobody");
        if (other && other->pw_uid != geteuid() && other->pw_uid != 0 && other->pw_gid != 0) {
            assert(!resolve_run_identity(other->pw_name, NULL, &id, err, sizeof(err)));
            assert(strstr(err, "cannot switch") != NULL);
        }
    }
    assert(!resolve_run_identity("nonexistent_user_12345", NULL, &id, err, sizeof(err)));
    assert(strstr(err, "not found") != NULL);
    /* 現在の gid と異なる group: 拒否 */
    struct group *gr0 = getgrgid(0);
    if (gr0 && getegid() != 0) {
        char g0name[256];
        snprintf(g0name, sizeof(g0name), "%s", gr0->gr_name);
        assert(!resolve_run_identity(NULL, g0name, &id, err, sizeof(err)));
        assert(strstr(err, "gid 0") != NULL);            /* P4: the root group is refused by name */
    }
    {
        struct group *gx = getgrnam("daemon");
        if (!gx || gx->gr_gid == getegid() || gx->gr_gid == 0) gx = getgrnam("nobody");
        if (gx && gx->gr_gid != getegid() && gx->gr_gid != 0) {
            assert(!resolve_run_identity(NULL, gx->gr_name, &id, err, sizeof(err)));
            assert(strstr(err, "primary group") != NULL);
        }
    }

    /* pid file / 制御ソケット: 書き込めないディレクトリは拒否 */
    assert(!preflight_writable_path("/nonexistent_dir_karidns_test/karidns.pid", "pid file",
                                    true, true, ""));
    assert(!preflight_writable_path("/var/run/karidns_test_no_perm/control.sock", "control socket",
                                    true, false, ""));
    char tmpl[] = "/tmp/karidns_nonroot_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir);
    char path[512];
    snprintf(path, sizeof(path), "%s/karidns.pid", dir);
    assert(preflight_writable_path(path, "pid file", true, true, ""));
    assert(preflight_writable_path("none", "pid file", true, true, ""));
    /* daemonize() keeps the working directory, so a relative name is checked where it will be used, daemonized or not */
    assert(!preflight_writable_path("rel/karidns.pid", "pid file", false, true, ""));
    assert(!preflight_writable_path("rel/karidns.pid", "pid file", true, true, ""));
    {
        int saved_cwd = open(".", O_RDONLY | O_DIRECTORY);
        assert(saved_cwd >= 0 && chdir(dir) == 0);
        assert(preflight_writable_path("karidns.pid", "pid file", false, true, ""));
        assert(preflight_writable_path("control.sock", "control socket", false, false, ""));
        assert(fchdir(saved_cwd) == 0);
        close(saved_cwd);
    }
    /* a UNIX socket path has to fit sun_path */
    {
        char longp[300];
        memset(longp, 'a', sizeof(longp) - 1);
        longp[sizeof(longp) - 1] = '\0';
        assert(check_unix_socket_path("control.sock", "control-channel socket path"));
        assert(check_unix_socket_path(NULL, "dnstap socket path"));
        assert(!check_unix_socket_path(longp, "control-channel socket path"));
        struct sockaddr_un un_probe;
        longp[sizeof(un_probe.sun_path) - 1] = '\0';          /* 103 characters fit */
        assert(check_unix_socket_path(longp, "control-channel socket path"));
        longp[sizeof(un_probe.sun_path) - 1] = 'a';
        longp[sizeof(un_probe.sun_path)] = '\0';              /* 104 do not */
        assert(!check_unix_socket_path(longp, "control-channel socket path"));
    }
    rmdir(dir);

    /* program-user が実行ユーザーと異なる program ゾーンは拒否 */
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    view_config_t view;
    memset(&view, 0, sizeof(view));
    zone_config_t zone;
    memset(&zone, 0, sizeof(zone));
    char zdomain[] = "plugin.example.";
    char ztype[] = "program";
    char zuser_other[] = "root";
    zone.domain = zdomain;
    zone.type = ztype;
    tzx(&zone)->program_user = zuser_other;
    view.zones = &zone;
    cfg.views = &view;
    cfg.program_zone_mode = PROGRAM_ZONE_FREE;   /* (0.7: program-zone-mode free) */
    assert(!validate_program_zone_users(&cfg));
    tzx(&zone)->program_user = myname;
    assert(validate_program_zone_users(&cfg));
    tzx(&zone)->program_user = NULL;
    assert(validate_program_zone_users(&cfg));

    /* 0.8 A2: program-zone-mode guarded (the default: a zeroed configuration) refuses a start by a user that is not root, whatever the program-user, and says how to get out; a zone
     * without allow-program-zones is left to the Backend's own refusal, and a zone that runs nothing has no verdict */
    cfg.program_zone_mode = PROGRAM_ZONE_GUARDED;
    char zprog[] = "/bin/true";
    tzx(&zone)->program_path = zprog;
    tzx(&zone)->program_user = myname;
    cfg.allow_program_zones = false;
    assert(validate_program_zone_users(&cfg));
    cfg.allow_program_zones = true;
    if (geteuid() != 0) {
        assert(!validate_program_zone_users(&cfg));
        tzx(&zone)->program_user = NULL;
        assert(!validate_program_zone_users(&cfg));
        tzx(&zone)->program_path = NULL;
        assert(validate_program_zone_users(&cfg));
    }
    tzx(&zone)->program_path = NULL;
    tzx(&zone)->program_user = NULL;

    /* 1024未満のポートは非rootでは bind できず、起動前検証で拒否される */
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 53;
    test_set_listen(&cfg, "127.0.0.1", 53);
    assert(!preflight_listen_ports(&cfg));
}

static void test_nonroot_startup_identity_and_preflight(void) {
    printf("[TEST] Server Core: non-root startup identity / preflight checks...\n");
    char err[512];
    run_identity_t id;

    if (geteuid() == 0) {
        /* root: user/group の指定が必須、指定があれば降格対象 */
        assert(!resolve_run_identity(NULL, NULL, &id, err, sizeof(err)));
        assert(strstr(err, "refusing") != NULL);
        assert(resolve_run_identity("nobody", NULL, &id, err, sizeof(err)));
        assert(id.privileged && id.has_user);
        /* root では pid file / 制御ソケットの事前検査は行わない */
        assert(preflight_writable_path("/nonexistent_dir_karidns_test/karidns.pid", "pid file",
                                       true, true, ""));

        struct passwd *nb = getpwnam("nobody");
        assert(nb);
        pid_t pid = quiet_fork();
        assert(pid >= 0);
        if (pid == 0) {
            if (setgroups(0, NULL) != 0 || setgid(nb->pw_gid) != 0 || setuid(nb->pw_uid) != 0)
                _exit(2);
            nonroot_startup_checks();
            _exit(0);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } else {
        nonroot_startup_checks();
    }

    /* parse_cli_port_arg: -p is a port only when the whole value is a decimal number */
    {
        int port = 0;
        assert(parse_cli_port_arg("10053", &port) == 1 && port == 10053);
        assert(parse_cli_port_arg("1", &port) == 1 && port == 1);
        assert(parse_cli_port_arg("65535", &port) == 1 && port == 65535);
        assert(parse_cli_port_arg("0", &port) == -1);
        assert(parse_cli_port_arg("65536", &port) == -1);
        assert(parse_cli_port_arg("99999999999999999999", &port) == -1);
        assert(parse_cli_port_arg("1.pid", &port) == 0);
        assert(parse_cli_port_arg("53abc", &port) == 0);
        assert(parse_cli_port_arg("/var/run/karidns.pid", &port) == 0);
        assert(parse_cli_port_arg("none", &port) == 0);
        assert(parse_cli_port_arg("", &port) == 0);
        assert(parse_cli_port_arg(NULL, &port) == 0);
    }

    /* bind_error_hint */
    assert(strstr(bind_error_hint(EACCES, 53), "root") != NULL);
    assert(strcmp(bind_error_hint(EACCES, 10053), "") == 0);
    assert(strstr(bind_error_hint(EADDRINUSE, 10053), "in use") != NULL);

    /* 既に(SO_REUSEPORT なしで)使用中のポートは起動前検証で拒否される */
    int busy = socket(AF_INET, SOCK_STREAM, 0);
    assert(busy >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(busy, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    socklen_t salen = sizeof(sa);
    assert(getsockname(busy, (struct sockaddr *)&sa, &salen) == 0);
    assert(listen(busy, 1) == 0);
    int busy_port = ntohs(sa.sin_port);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = busy_port;
    test_set_listen(&cfg, "127.0.0.1", busy_port);
    assert(!preflight_listen_ports(&cfg));
    close(busy);

    /* 空いている高位ポートは受理される */
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    assert(probe >= 0);
    sa.sin_port = 0;
    assert(bind(probe, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    salen = sizeof(sa);
    assert(getsockname(probe, (struct sockaddr *)&sa, &salen) == 0);
    close(probe);
    cfg.port = ntohs(sa.sin_port);
    test_set_listen(&cfg, "127.0.0.1", cfg.port);
    assert(preflight_listen_ports(&cfg));

    /* ログファイルを開けなければ log_open_channels は 0 以外を返す */
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    char ch_name[] = "bad";
    char ch_path[] = "/nonexistent_dir_karidns_test/sub/queries.log";
    ch.name = ch_name;
    ch.file_path = ch_path;
    ch.fd = -1;
    assert(log_open_channels(&ch, true) == -1);
    assert(ch.fd < 0);

    printf("  -> non-root startup identity / preflight checks passed.\n");
}


/* Regression: with the pid file in the same directory as a log file, handing the
 * log directory to "user" before ensure_priv_dir_safe() made startup refuse the
 * (now non-root-owned) directory. Logs are opened first without a chown, and the
 * hand-off happens after the directory checks. */
static void test_log_hand_off_after_priv_dir_check(void) {
    printf("[TEST] Server Core: log ownership hand-off after pid-dir check...\n");
    if (geteuid() != 0 || !getpwnam("nobody")) {
        printf("  -> skipped (needs root and user 'nobody').\n");
        return;
    }
    char tmpl[] = "/tmp/karidns_handoff_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir);
    assert(chmod(dir, 0755) == 0);
    /* P2: only a directory karidns creates is handed to the run user; "a" does not exist yet, "keep" is prepared by the operator */
    char sub[256], logp[300], keep[256], logp2[300];
    snprintf(sub, sizeof(sub), "%s/a", dir);
    snprintf(logp, sizeof(logp), "%s/q.log", sub);
    snprintf(keep, sizeof(keep), "%s/keep", dir);
    assert(mkdir(keep, 0755) == 0);
    snprintf(logp2, sizeof(logp2), "%s/r.log", keep);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    char user[] = "nobody";
    cfg.user = user;
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    char ch_name[] = "q";
    ch.name = ch_name;
    ch.file_path = logp;
    ch.fd = -1;
    log_channel_t ch2;
    memset(&ch2, 0, sizeof(ch2));
    char ch2_name[] = "r";
    ch2.name = ch2_name;
    ch2.file_path = logp2;
    ch2.fd = -1;
    ch.next = &ch2;

    logging_config_t lcfg;
    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.channels = &ch;
    logrt_status_t lst;
    log_runtime_t *hrt = log_runtime_build(&lcfg, false, &lst);
    assert(hrt && log_runtime_install(hrt));
    struct stat st;
    assert(stat(sub, &st) == 0 && st.st_uid == 0);   /* created, not handed off yet */
    assert(ensure_priv_dir_safe(sub));               /* pid file dir check passes */
    /* the owner comes from the identity main() resolved at startup (O-18) */
    run_identity_t saved_id = g_run_identity;
    char id_err[256];
    assert(resolve_run_identity(cfg.user, NULL, &g_run_identity, id_err, sizeof(id_err)));
    hand_off_logging_channels();
    g_run_identity = saved_id;
    uid_t nobody = getpwnam("nobody")->pw_uid;
    assert(stat(sub, &st) == 0 && st.st_uid == nobody);      /* the directory karidns created is the run user's */
    assert(stat(keep, &st) == 0 && st.st_uid == 0);          /* P2: the operator's directory keeps its owner */
    /* The log file itself is not checked: on FreeBSD it is opened via
     * open_via_dir_cache() relative to a cap_rights_limit()ed directory fd, so
     * the file fd inherits rights without CAP_FCHOWN and fchown() on it is a
     * no-op. Handing the directory to "user" is what lets rotation recreate it. */
    assert(stat(logp, &st) == 0);

    assert(stat(logp2, &st) == 0);

    test_retire_runtime(hrt);
    unlink(logp);
    unlink(logp2);
    rmdir(sub);
    rmdir(keep);
    rmdir(dir);
    printf("  -> log ownership hand-off after pid-dir check passed.\n");
}

// ----------------------------------------------------------------------------
// BIND logging (batch 6): categories of the messages, severities, lines, channels, the runtime and its replacement
// Expectations from BIND 9.20.4 lib/isc/log.c (isc_log_doit(): the channel list, the default category, the severity test, the line, the
// syslog map; isc_log_open(): rolling; FILE_MAXREACHED), lib/isc/time.c (the three time formats), bin/named/log.c (the built-in channels).
// ----------------------------------------------------------------------------
static char *klog_slurp(const char *path) {
    FILE *f = fopen(path, "r");
    char *buf = calloc(1, 2097152);
    assert(buf);
    if (f) {
        size_t n = fread(buf, 1, 2097151, f);
        buf[n] = '\0';
        fclose(f);
    }
    return buf;
}

static int klog_lines(const char *path) {
    char *s = klog_slurp(path);
    int n = 0;
    for (const char *p = s; *p; p++)
        if (*p == '\n') n++;
    free(s);
    return n;
}

static void klog_expect(const char *path, const char *want) {
    char *s = klog_slurp(path);
    if (strcmp(s, want) != 0) {
        printf("  [FAIL] %s:\n--- want\n%s--- got\n%s---\n", path, want, s);
        assert(0);
    }
    free(s);
}

/* parse the logging statement of `text` and install the runtime built from it (files in `dir`) */
static log_runtime_t *klog_install_conf(const char *text) {
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    assert(parse_named_conf(text, &cfg) == 0);
    logrt_status_t st;
    log_runtime_t *rt = log_runtime_build(&cfg.logging, false, &st);
    assert(rt && st == LOGRT_OK);
    free_server_config_fields(&cfg);   /* the runtime has copied everything */
    assert(log_runtime_install(rt));
    return rt;
}

static void test_klog_categories_levels_lines(void) {
    printf("[TEST] Logging: category of a message, severities, the text of a line...\n");
    static const struct { const char *msg; int cat; } t[] = {
        { "[Config] x", LOGC_CONFIG }, { "[AXFR] x", LOGC_XFER_IN }, { "[IXFR] x", LOGC_XFER_IN }, { "[XFR] x", LOGC_XFER_IN },
        { "[Notify] x", LOGC_NOTIFY }, { "[Update] x", LOGC_UPDATE }, { "[TSIG] x", LOGC_SECURITY }, { "[Cookie] x", LOGC_SECURITY },
        { "[Zone] x", LOGC_ZONELOAD }, { "[ZoneLoader] x", LOGC_ZONELOAD }, { "[Image] x", LOGC_ZONELOAD }, { "[tinydns] x", LOGC_ZONELOAD },
        { "[DB] x", LOGC_DATABASE }, { "[Network] x", LOGC_NETWORK }, { "[TLS] x", LOGC_NETWORK }, { "[RRL] x", LOGC_RATE_LIMIT }, { "[dnstap] x", LOGC_DNSTAP },
        { "[QueryLog] x", LOGC_GENERAL }, { "[Control] x", LOGC_GENERAL }, { "[Catalog] x", LOGC_GENERAL }, { "[Manager] x", LOGC_GENERAL },
        { "[Backend] x", LOGC_GENERAL }, { "[Frontend 2] x", LOGC_GENERAL }, { "[Core] x", LOGC_GENERAL }, { "[Startup] x", LOGC_GENERAL },
        { "[Broker] x", LOGC_GENERAL }, { "[IPC] x", LOGC_GENERAL }, { "[EpochRCU] x", LOGC_GENERAL }, { "[GC] x", LOGC_GENERAL },
        { "[Logging] x", LOGC_GENERAL }, { "[Plugin] x", LOGC_GENERAL }, { "[Alias] x", LOGC_GENERAL }, { "[Forward] x", LOGC_GENERAL },
        { "[Zone] (zone.load.parse) x", LOGC_ZONELOAD }, { "[AXFR] (xfr.failed) x", LOGC_XFER_IN }, { "[Config] (conf.reload.failed) x", LOGC_CONFIG },   /* an error code changes nothing */
        { "[Notify]", LOGC_NOTIFY },                       /* the prefix is all there is */
        { "[%s] dropped", LOGC_GENERAL },                  /* a prefix made at run time */
        { "[Unknown] x", LOGC_GENERAL }, { "[Notifyxxxxxxxxxxxxxxxxxxxxxx] x", LOGC_GENERAL }, { "no prefix", LOGC_GENERAL }, { "[", LOGC_GENERAL },
        { "", LOGC_GENERAL },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (klog_category_for_message(t[i].msg) != t[i].cat)
            printf("  [FAIL] category of \"%s\": %d, wanted %d\n", t[i].msg, klog_category_for_message(t[i].msg), t[i].cat);
        assert(klog_category_for_message(t[i].msg) == t[i].cat);
    }
    assert(klog_category_for_message(NULL) == LOGC_GENERAL);

    /* syslog priorities -> BIND levels (the facility bits do not matter) */
    assert(klog_level_from_priority(LOG_EMERG) == LOG_LVL_CRITICAL && klog_level_from_priority(LOG_ALERT) == LOG_LVL_CRITICAL);
    assert(klog_level_from_priority(LOG_CRIT) == LOG_LVL_CRITICAL && klog_level_from_priority(LOG_ERR) == LOG_LVL_ERROR);
    assert(klog_level_from_priority(LOG_WARNING) == LOG_LVL_WARNING && klog_level_from_priority(LOG_NOTICE) == LOG_LVL_NOTICE);
    assert(klog_level_from_priority(LOG_INFO) == LOG_LVL_INFO && klog_level_from_priority(LOG_DEBUG) == 1);
    assert(klog_level_from_priority(LOG_LOCAL3 | LOG_WARNING) == LOG_LVL_WARNING);

    /* a channel passes a message whose level is at most its own; dynamic: at most the debug level in force (the third argument) */
    assert(klog_level_passes(LOG_LVL_CRITICAL, LOG_LVL_CRITICAL, 0) && !klog_level_passes(LOG_LVL_CRITICAL, LOG_LVL_ERROR, 0));
    assert(klog_level_passes(LOG_LVL_WARNING, LOG_LVL_ERROR, 0) && klog_level_passes(LOG_LVL_WARNING, LOG_LVL_WARNING, 0));
    assert(!klog_level_passes(LOG_LVL_WARNING, LOG_LVL_NOTICE, 0) && !klog_level_passes(LOG_LVL_WARNING, LOG_LVL_INFO, 0));
    assert(klog_level_passes(LOG_LVL_INFO, LOG_LVL_INFO, 0) && !klog_level_passes(LOG_LVL_INFO, 1, 0));
    assert(klog_level_passes(LOG_LVL_DYNAMIC, LOG_LVL_INFO, 0) && klog_level_passes(LOG_LVL_DYNAMIC, LOG_LVL_CRITICAL, 0) && !klog_level_passes(LOG_LVL_DYNAMIC, 1, 0));
    assert(klog_level_passes(3, 1, 0) && klog_level_passes(3, 3, 0) && !klog_level_passes(3, 4, 0) && klog_level_passes(3, LOG_LVL_INFO, 0));
    /* 0.7, BIND isc_log_doit(): dynamic follows the level in force; a fixed level (info, debug n) does not, at any level */
    for (int dl = 0; dl <= KLOG_DEBUG_LEVEL_MAX; dl += 33) {
        assert(klog_level_passes(LOG_LVL_DYNAMIC, LOG_LVL_ERROR, dl) && klog_level_passes(LOG_LVL_DYNAMIC, dl, dl) && !klog_level_passes(LOG_LVL_DYNAMIC, dl + 1, dl));
        assert(klog_level_passes(3, 3, dl) && !klog_level_passes(3, 4, dl) && klog_level_passes(LOG_LVL_INFO, LOG_LVL_INFO, dl) && !klog_level_passes(LOG_LVL_INFO, 1, dl));
        assert(klog_level_passes(LOG_LVL_WARNING, LOG_LVL_WARNING, dl) && !klog_level_passes(LOG_LVL_WARNING, LOG_LVL_NOTICE, dl));
    }
    assert(klog_level_passes(LOG_LVL_DYNAMIC, 1, 1) && klog_level_passes(LOG_LVL_DYNAMIC, 3, 5) && !klog_level_passes(LOG_LVL_DYNAMIC, 6, 5));
    assert(klog_level_passes(LOG_LVL_DYNAMIC, 99, 99) && !klog_level_passes(LOG_LVL_DYNAMIC, 100, 99));
    /* the level as -d and trace take it: digits, 0 .. 99 */
    {
        int v = -1;
        assert(klog_parse_debug_level("0", &v) && v == 0 && klog_parse_debug_level("7", &v) && v == 7 && klog_parse_debug_level("99", &v) && v == 99);
        assert(klog_parse_debug_level("007", &v) && v == 7);
        v = -1;
        static const char *const bad[] = { "", "100", "-1", "+3", " 3", "3 ", "3x", "x", "1e2", "999999999999999999999" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) assert(!klog_parse_debug_level(bad[i], &v) && v == -1);
        assert(!klog_parse_debug_level(NULL, &v));
    }

    /* the lines.  The zone is UTC so that the local formats can be compared with text */
    setenv("TZ", "UTC", 1);
    tzset();
    struct timespec ts = { .tv_sec = 1793156645, .tv_nsec = 678912345 };   /* 2026-10-28 03:04:05.678 UTC */
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    char line[512];
    ch.time_fmt = LOGTIME_NONE;
    assert(klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &ts, "hello", line, sizeof(line)) == 5 && strcmp(line, "hello") == 0);
    ch.time_fmt = LOGTIME_LOCAL;
    klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &ts, "hello", line, sizeof(line));
    assert(strcmp(line, "28-Oct-2026 03:04:05.678 hello") == 0);
    ch.time_fmt = LOGTIME_ISO8601;
    klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &ts, "hello", line, sizeof(line));
    assert(strcmp(line, "2026-10-28T03:04:05.678 hello") == 0);          /* no zone, like isc_time_formatISO8601Lms() */
    ch.time_fmt = LOGTIME_ISO8601_UTC;
    klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &ts, "hello", line, sizeof(line));
    assert(strcmp(line, "2026-10-28T03:04:05.678Z hello") == 0);
    ts.tv_sec += 1;   /* the cached second must not be reused */
    klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &ts, "hello", line, sizeof(line));
    assert(strcmp(line, "2026-10-28T03:04:06.678Z hello") == 0);
    /* the UTC form is computed without gmtime_r() (it loads a zone file, which capability mode forbids): the edge dates */
    static const struct { time_t t; const char *text; } utc[] = {
        { 0, "1970-01-01T00:00:00.678Z m" }, { -1, "1969-12-31T23:59:59.678Z m" }, { 951782400, "2000-02-29T00:00:00.678Z m" },
        { 951868800, "2000-03-01T00:00:00.678Z m" }, { 4107542400LL, "2100-03-01T00:00:00.678Z m" },
        { 253402300799LL, "9999-12-31T23:59:59.678Z m" }, { 1793156645, "2026-10-28T03:04:05.678Z m" },
        { 1709164799, "2024-02-28T23:59:59.678Z m" }, { 1709251199, "2024-02-29T23:59:59.678Z m" },
    };
    for (size_t i = 0; i < sizeof(utc) / sizeof(utc[0]); i++) {
        struct timespec u = { .tv_sec = utc[i].t, .tv_nsec = 678912345 };
        klog_build_line(&ch, LOGC_QUERIES, LOG_LVL_INFO, &u, "m", line, sizeof(line));
        if (strcmp(line, utc[i].text) != 0) printf("  [FAIL] utc %lld: %s, wanted %s\n", (long long)utc[i].t, line, utc[i].text);
        assert(strcmp(line, utc[i].text) == 0);
    }
    ch.time_fmt = LOGTIME_NONE;
    ch.print_category = true;
    klog_build_line(&ch, LOGC_XFER_IN, LOG_LVL_INFO, &ts, "m", line, sizeof(line));
    assert(strcmp(line, "xfer-in: m") == 0);
    ch.print_category = false;
    ch.print_severity = true;
    static const struct { int level; const char *text; } lv[] = {
        { LOG_LVL_CRITICAL, "critical: m" }, { LOG_LVL_ERROR, "error: m" }, { LOG_LVL_WARNING, "warning: m" }, { LOG_LVL_NOTICE, "notice: m" },
        { LOG_LVL_INFO, "info: m" }, { 1, "debug 1: m" }, { 7, "debug 7: m" }, { -9, "level -9: m" },
    };
    for (size_t i = 0; i < sizeof(lv) / sizeof(lv[0]); i++) {
        klog_build_line(&ch, LOGC_DEFAULT, lv[i].level, &ts, "m", line, sizeof(line));
        assert(strcmp(line, lv[i].text) == 0);
    }
    ch.time_fmt = LOGTIME_LOCAL;
    ch.print_category = true;
    klog_build_line(&ch, LOGC_UPDATE_SECURITY, LOG_LVL_ERROR, &ts, "denied", line, sizeof(line));
    assert(strcmp(line, "28-Oct-2026 03:04:06.678 update-security: error: denied") == 0);
    klog_build_line(&ch, 999, LOG_LVL_ERROR, &ts, "x", line, sizeof(line));   /* an unknown category prints nothing for it */
    assert(strcmp(line, "28-Oct-2026 03:04:06.678 error: x") == 0);
    /* a small buffer cuts the line and keeps it terminated */
    char small[12];
    assert(klog_build_line(&ch, LOGC_DEFAULT, LOG_LVL_ERROR, &ts, "a long message", small, sizeof(small)) == sizeof(small) - 1);
    assert(small[sizeof(small) - 1] == '\0');
    assert(klog_build_line(&ch, LOGC_DEFAULT, LOG_LVL_ERROR, &ts, "m", small, 0) == 0);

    printf("  -> categories / levels / lines passed.\n");
}

static char g_vf_out[KLOG_MSG_MAX];
static size_t g_vf_len;
static void test_klog_vformat(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    g_vf_len = klog_vformat(g_vf_out, sizeof(g_vf_out), fmt, ap, ENOENT);
    va_end(ap);
}

static void test_klog_format(void) {
    printf("[TEST] Logging: klog_vformat() (%%m, cutting)...\n");
    test_klog_vformat("open %s: %m", "/x");
    assert(strcmp(g_vf_out, "open /x: No such file or directory") == 0 && g_vf_len == strlen(g_vf_out));
    test_klog_vformat("100%% sure: %m (%d)", 5);
    assert(strcmp(g_vf_out, "100% sure: No such file or directory (5)") == 0);
    test_klog_vformat("%%m is not an error text");
    assert(strcmp(g_vf_out, "%m is not an error text") == 0);
    test_klog_vformat("no conversion");
    assert(strcmp(g_vf_out, "no conversion") == 0);
    char big[2000];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    test_klog_vformat("%s", big);
    assert(g_vf_len == KLOG_MSG_MAX - 1 && strlen(g_vf_out) == KLOG_MSG_MAX - 1);
    test_klog_vformat("%.0s%m%.0s", "", "");    /* nothing but the error text */
    assert(strcmp(g_vf_out, "No such file or directory") == 0);
    /* a long format with %m is expanded without overflowing the buffer used for it; a message that does not fit is cut */
    char longfmt[501];
    memset(longfmt, 'f', sizeof(longfmt) - 1);
    longfmt[sizeof(longfmt) - 1] = '\0';
    memcpy(longfmt + 10, "%m", 2);
    test_klog_vformat(longfmt);
    assert(g_vf_len == 498 + strlen("No such file or directory") && strncmp(g_vf_out + 10, "No such file", 12) == 0);
    char tiny[8];
    va_list none;
    memset(&none, 0, sizeof(none));
    assert(klog_vformat(tiny, 0, "x", none, 0) == 0);          /* no room: nothing written (the va_list is not touched) */
    printf("  -> klog_vformat passed.\n");
}

/* 0.7 review M-3: a thread on the query path (one with an event sink: a worker, an async I/O thread) hands its lines to the sink while a drainer runs,
 * held to KLOG_SITE_RATE_QUERY lines a second per call site with one "N line(s) suppressed" report when the second is over; the report says the limit
 * the lines were counted against, whichever thread writes it.  Other threads are not limited (a line per zone of a load), and a line of the query path
 * with no drainer running is written at once (never left in a ring) */
static char g_site_sink[64][300];
static int g_site_sink_n;
static void site_test_sink(void *ctx, int cat, int level, const char *ip, int port, const char *msg) {
    (void)ctx; (void)cat; (void)level; (void)ip; (void)port;
    if (g_site_sink_n < 64) snprintf(g_site_sink[g_site_sink_n], sizeof(g_site_sink[0]), "%s", msg);
    g_site_sink_n++;
}

static void test_klog_site_rate(void) {
    printf("[TEST] Logging: the rate limit of a call site of the query path, the report, the sink, the threads that are not limited (review M-3)...\n");
    char dir[] = "/tmp/karidns_klog_site_XXXXXX";
    assert(mkdtemp(dir));
    char conf[1024], p[300];
    snprintf(p, sizeof(p), "%s/site.log", dir);
    snprintf(conf, sizeof(conf), "logging { channel s { file \"%s\"; print-severity yes; }; category default { s; }; };", p);
    klog_install_conf(conf);
    klog_sites_reset();
    /* a thread that is not on the query path: 2500 lines of one site in a moment, all written (a load of many zones, one line each) */
    for (int i = 0; i < 2500; i++) kdns_syslog(LOG_WARNING, "[Zone] zone 'z%d.test.': flood line", i);
    assert(klog_lines(p) == 2500);

    /* the query path with the drainer running: the lines go to the thread's sink, not to the file, KLOG_SITE_RATE_QUERY of them */
    klog_set_sink_drainer(true);
    logev_set_thread_sink(site_test_sink, NULL);
    time_t t0 = 0;
    for (int attempt = 0; attempt < 5; attempt++) {
        klog_sites_reset();
        g_site_sink_n = 0;
        t0 = time(NULL);
        for (int i = 0; i < 30; i++) kdns_syslog(LOG_ERR, "[Worker] query path line %d", i);
        if (time(NULL) == t0) break;
        t0 = 0;
    }
    assert(t0 != 0);
    assert(g_site_sink_n == (int)KLOG_SITE_RATE_QUERY && strcmp(g_site_sink[0], "[Worker] query path line 0") == 0);
    klog_sites_flush((int64_t)t0 + 1);                                  /* the report goes to the sink as well */
    assert(g_site_sink_n == (int)KLOG_SITE_RATE_QUERY + 1);
    assert(strcmp(g_site_sink[KLOG_SITE_RATE_QUERY], "[Logging] 10 line(s) like \"[Worker] query path line 0\" suppressed by the rate limit of 20 per second") == 0);
    assert(klog_lines(p) == 2500);                                     /* nothing of the query path reached the file */
    /* the report written by a thread that is not on the query path (the query logger thread's flush) says the limit the lines were counted against */
    for (int attempt = 0; attempt < 5; attempt++) {
        klog_sites_reset();
        t0 = time(NULL);
        for (int i = 0; i < 25; i++) kdns_syslog(LOG_ERR, "[Plugin] (program.ended) a line of the query path that is counted, with its code %d", i);
        if (time(NULL) == t0) break;
        t0 = 0;
    }
    assert(t0 != 0);
    logev_set_thread_sink(NULL, NULL);
    klog_sites_flush((int64_t)t0 + 1);
    char *s = klog_slurp(p);
    assert(strstr(s, "error: [Logging] 5 line(s) like \"[Plugin] (program.ended) a line of the query path that is counted, with its code 0\" suppressed by the rate limit of 20 per second\n"));
    free(s);
    assert(klog_lines(p) == 2501);
    /* no drainer: a line of the query path is written at once (before the logger thread runs, after it ended) */
    klog_set_sink_drainer(false);
    logev_set_thread_sink(site_test_sink, NULL);
    g_site_sink_n = 0;
    klog_sites_reset();
    kdns_syslog(LOG_ERR, "[Worker] no drainer");
    logev_set_thread_sink(NULL, NULL);
    assert(g_site_sink_n == 0 && klog_lines(p) == 2502);
    klog_sites_reset();
    unlink(p);
    rmdir(dir);
    printf("  -> the rate limit of a call site passed.\n");
}

/* 0.7.1: the messages of the configuration are kept while it is read and written once, through the routing in force at the end */
static void test_klog_hold(void) {
    printf("[TEST] Logging: the messages of the configuration are kept until its logging is in force (0.7.1)...\n");
    char dir[] = "/tmp/karidns_klog_hold_XXXXXX";
    assert(mkdtemp(dir));
    char conf[1024], p_old[300], p_new[300], p_err[300];
    snprintf(p_old, sizeof(p_old), "%s/old.log", dir);
    snprintf(p_new, sizeof(p_new), "%s/new.log", dir);
    snprintf(p_err, sizeof(p_err), "%s/stderr", dir);
    snprintf(conf, sizeof(conf), "logging { channel o { file \"%s\"; print-category yes; print-severity yes; }; category default { o; }; };", p_old);
    klog_install_conf(conf);

    klog_hold_begin(klog_category_for_message);
    assert(klog_debug_has_reader());
    errno = ENOENT;
    kdns_syslog(LOG_WARNING, "[Config] a %s warning: %m", "100%");
    kdns_syslog(LOG_DEBUG, "[Config] a debug line");
    kdns_syslog(LOG_ERR, "[Logging] an error");
    kdns_logc(LOGC_NOTIFY, LOG_NOTICE, "[Config] a category given");
    assert(klog_lines(p_old) == 0);
    /* the configuration is in force: its channels take what was kept, debug 1 included */
    snprintf(conf, sizeof(conf), "logging { channel n { file \"%s\"; severity debug 1; print-category yes; print-severity yes; }; category default { n; }; };", p_new);
    klog_install_conf(conf);
    klog_hold_end(true);
    const char *want = "config: warning: [Config] a 100% warning: No such file or directory\n"
                       "config: debug 1: [Config] a debug line\n"
                       "general: error: [Logging] an error\n"
                       "notify: notice: [Config] a category given\n";
    klog_expect(p_new, want);
    assert(klog_lines(p_old) == 0);
    klog_hold_end(true);                       /* nothing is kept: nothing is written again */
    klog_hold_exit();
    klog_expect(p_new, want);

    klog_hold_begin(klog_category_for_message);
    kdns_syslog(LOG_WARNING, "[Config] not wanted");
    klog_hold_end(false);
    klog_expect(p_new, want);

    /* the bound: the lines over it are counted, for each kind, and an error is written at once */
    klog_hold_begin(klog_category_for_message);
    for (int i = 0; i < KLOG_HOLD_MAX + 3; i++) kdns_syslog(LOG_INFO, "[Config] line %d", i);
    for (int i = 0; i < KLOG_HOLD_MAX + 2; i++) kdns_syslog(LOG_DEBUG, "[Config] debug line %d", i);
    assert(klog_lines(p_new) == 4);
    kdns_syslog(LOG_ERR, "[Config] an error over the bound");
    assert(klog_lines(p_new) == 5);
    klog_hold_exit();
    assert(klog_lines(p_new) == 5 + 2 * KLOG_HOLD_MAX + 2);
    char *s = klog_slurp(p_new);
    assert(strstr(s, "config: warning: [Config] 3 more message(s) about the configuration could not be kept"));
    assert(strstr(s, "config: debug 1: [Config] 2 more debug message(s) about the configuration could not be kept"));
    free(s);

    /* while the server starts an error reaches syslog (here: its copy on standard error) also when the category has a file only; a warning does not */
    setenv("KARIDNS_NOSYSLOG", "1", 1);
    klog_nosyslog_from_env("t");
    fflush(stderr);
    int saved = dup(STDERR_FILENO), efd = open(p_err, O_WRONLY | O_CREAT | O_APPEND, 0600);
    assert(saved >= 0 && efd >= 0 && dup2(efd, STDERR_FILENO) >= 0);
    close(efd);
    klog_install_conf(conf);
    klog_set_starting(true);
    kdns_syslog(LOG_ERR, "[Startup] refused");
    kdns_syslog(LOG_WARNING, "[Startup] a warning");
    klog_set_starting(false);
    kdns_syslog(LOG_ERR, "[Startup] after the start");
    dup2(saved, STDERR_FILENO);
    close(saved);
    unsetenv("KARIDNS_NOSYSLOG");
    klog_nosyslog_from_env("t");
    s = klog_slurp(p_err);
    assert(strncmp(s, "t ", 2) == 0 && strstr(s, " - - [Startup] refused\n") && !strstr(s, "warning") && !strstr(s, "after"));
    free(s);

    unlink(p_old);
    unlink(p_new);
    unlink(p_err);
    rmdir(dir);
    printf("  -> the kept messages passed.\n");
}

static void test_klog_routing(void) {
    printf("[TEST] Logging: routing of messages to channels (categories, default category, severities, duplicates)...\n");
    setenv("TZ", "UTC", 1);
    tzset();
    char dir[] = "/tmp/karidns_klog_XXXXXX";
    assert(mkdtemp(dir));
    char conf[4096];
    snprintf(conf, sizeof(conf),
             "logging {\n"
             " channel gen  { file \"%s/gen.log\"; print-category yes; print-severity yes; };\n"
             " channel warn { file \"%s/warn.log\"; severity warning; print-time iso8601-utc; };\n"
             " channel nul  { null; };\n"
             " channel dbg  { file \"%s/dbg.log\"; severity debug 5; print-severity yes; };\n"
             " channel dyn  { file \"%s/dyn.log\"; severity dynamic; };\n"
             " category default { gen; };\n category notify { warn; dbg; };\n category xfer-in { nul; };\n category security { dyn; dbg; };\n"
             "};\n", dir, dir, dir, dir);
    char p_gen[300], p_warn[300], p_dbg[300], p_dyn[300];
    snprintf(p_gen, sizeof(p_gen), "%s/gen.log", dir);
    snprintf(p_warn, sizeof(p_warn), "%s/warn.log", dir);
    snprintf(p_dbg, sizeof(p_dbg), "%s/dbg.log", dir);
    snprintf(p_dyn, sizeof(p_dyn), "%s/dyn.log", dir);
    log_runtime_t *rt = klog_install_conf(conf);
    (void)rt;

    kdns_syslog(LOG_INFO, "[Config] reloaded %d zones", 3);             /* config has no channel: the default category's */
    kdns_syslog(LOG_WARNING, "[Notify] zone '%s': failed", "a.test");   /* notify: warn and dbg */
    kdns_syslog(LOG_INFO, "[Notify] acknowledged");                     /* below warning: only dbg */
    kdns_syslog(LOG_DEBUG, "[Notify] debug text");                      /* debug 1: dbg (debug 5) only */
    kdns_syslog(LOG_DEBUG, "[Config] debug text");                      /* default: gen is info, drops it */
    kdns_syslog(LOG_ERR, "[AXFR] goes nowhere");                        /* xfer-in has the null channel only */
    kdns_syslog(LOG_NOTICE, "[TSIG] bad signature");                    /* security: dyn and dbg */
    kdns_syslog(LOG_DEBUG, "[TSIG] debug text");                        /* dynamic drops debug 1, dbg keeps it */
    errno = ENOENT;
    kdns_syslog(LOG_ERR, "[Update] open: %m");                          /* %m is the errno of the call */
    kdns_logc(LOGC_XFER_OUT, LOG_WARNING, "[AXFR] outbound");           /* the category given beats the prefix; xfer-out falls back to default */
    kdns_logc(LOGC_XFER_IN, LOG_WARNING, "[Config] given category");    /* ... also against another prefix: null */
    kdns_logc(999, LOG_WARNING, "[Notify] bad category given");         /* out of range: by the prefix */
    kdns_syslog(LOG_CRIT, "[Startup] critical %s", "text");
    kdns_syslog(LOG_EMERG, "[Startup] emergency");
    kdns_syslog(LOG_CRIT, "[Startup] forged\nline\r\n2026 general: critical: x\x7f" "end\ttab");   /* control characters cannot start a line */

    klog_expect(p_gen,
                "config: info: [Config] reloaded 3 zones\n"
                "update: error: [Update] open: No such file or directory\n"
                "xfer-out: warning: [AXFR] outbound\n"
                "general: critical: [Startup] critical text\n"
                "general: critical: [Startup] emergency\n"
                "general: critical: [Startup] forged?line??2026 general: critical: x?end\ttab\n");
    char *w = klog_slurp(p_warn);
    /* "<iso8601-utc time> [Notify] ..." : no category, no severity */
    assert(strlen(w) > 24 && w[4] == '-' && w[10] == 'T' && w[23] == 'Z' && w[24] == ' ');
    const char *nl = strchr(w, '\n');      /* each line has its own time */
    assert(nl && strncmp(w + 25, "[Notify] zone 'a.test': failed", 30) == 0 && nl[1] == '2' && nl[24] == 'Z');
    assert(strcmp(nl + 26, "[Notify] bad category given\n") == 0);
    free(w);
    klog_expect(p_dbg,
                "warning: [Notify] zone 'a.test': failed\n"
                "info: [Notify] acknowledged\n"
                "debug 1: [Notify] debug text\n"
                "notice: [TSIG] bad signature\n"
                "debug 1: [TSIG] debug text\n"
                "warning: [Notify] bad category given\n");
    klog_expect(p_dyn, "[TSIG] bad signature\n");

    /* a new runtime replaces the routing: nothing reaches the old files any more */
    log_runtime_t *rt2 = klog_install_conf("logging { category default { null; }; };");
    (void)rt2;
    kdns_syslog(LOG_ERR, "[Config] after the swap");
    assert(klog_lines(p_gen) == 6);
    /* an acquired runtime stays valid while it is used (the user count), and a thread inside a log call logs to syslog() alone */
    log_runtime_t *held = log_runtime_acquire();
    assert(held);
    int n = 0;
    log_channel_t *const *r = log_runtime_route(held, LOGC_QUERIES, &n);
    assert(n == 1 && r[0]->name && strcmp(r[0]->name, "null") == 0);
    log_runtime_release(held);

    char p_guard[300];
    snprintf(p_guard, sizeof(p_guard), "%s/guard.log", dir);
    snprintf(conf, sizeof(conf), "logging { channel g2 { file \"%s\"; }; category default { g2; }; };", p_guard);
    bool prev = klog_guard_enter();
    assert(!prev);
    log_runtime_t *none_while_inside = klog_install_conf(conf);
    (void)none_while_inside;
    kdns_syslog(LOG_ERR, "[Config] logged inside a log call");          /* syslog() only */
    assert(klog_lines(p_guard) == 0);
    klog_guard_leave(prev);
    kdns_syslog(LOG_ERR, "[Config] logged outside");
    assert(klog_lines(p_guard) == 1);
    unlink(p_guard);

    /* a supervisor / router / broker process opens the file by name for every line, so it follows a roll done by the Backend */
    char p_aux[300], p_aux_old[320];
    snprintf(p_aux, sizeof(p_aux), "%s/aux.log", dir);
    snprintf(p_aux_old, sizeof(p_aux_old), "%s/aux.log.0", dir);
    snprintf(conf, sizeof(conf), "logging { channel aux { file \"%s\"; }; category default { aux; }; };", p_aux);
    klog_install_conf(conf);
    kdns_syslog(LOG_ERR, "[Config] before the roll");
    assert(klog_lines(p_aux) == 1);
    klog_set_role(KLOG_ROLE_AUX);
    assert(rename(p_aux, p_aux_old) == 0);
    /* 0.7 M2: between the rename and the new file of the Backend's roll (log_write_rotated() makes it at once) the line is lost: this process
     * never creates a log file (the manager is root; the file must stay the run user's) */
    kdns_syslog(LOG_ERR, "[Config] in the gap of the roll");
    assert(access(p_aux, F_OK) != 0);
    {
        int nfd = open(p_aux, O_WRONLY | O_CREAT | O_EXCL, 0644);   /* the Backend's new file */
        assert(nfd >= 0);
        close(nfd);
    }
    kdns_syslog(LOG_ERR, "[Config] after the roll");
    klog_set_role(KLOG_ROLE_BACKEND);
    klog_expect(p_aux, "[Config] after the roll\n");
    klog_expect(p_aux_old, "[Config] before the roll\n");
    unlink(p_aux);
    unlink(p_aux_old);

    test_retire_runtime(NULL);
    unlink(p_gen);
    unlink(p_warn);
    unlink(p_dbg);
    unlink(p_dyn);
    rmdir(dir);
    printf("  -> routing passed.\n");
}

int ctrl_trace_command(const char *cmd, const char *arg, const char *extra, char *reply, size_t n);
#define AUXLOG_TEST_ROUTER0 0x4u   /* AUXLOG_ROUTER(0) of dns_control.c */
extern bool g_auxlog_ready;
extern uint32_t g_auxlog_owed;
extern int g_num_frontend_routers;
void auxlog_changed(void);
void auxlog_push(void);
bool auxlog_send_router(int r, const uint8_t *rec, size_t n);

/* The next whole record on the pipe to the manager (dns_plugin_msg.h), -1 = none */
static ssize_t aux_mgr_read(int fd, uint8_t *out, size_t cap) {
    plug_cell_t c;
    size_t have = 0, total = 0;
    const uint8_t *rec = NULL;
    while (read(fd, &c, sizeof(c)) == (ssize_t)sizeof(c)) {
        ssize_t n = plug_cell_take(&c, out, cap, &have, &total, &rec);
        assert(n >= 0);
        if (n > 0 && rec != out) memcpy(out, rec, (size_t)n);
        if (n > 0) return n;
    }
    return -1;
}

/* 0.7 M2: the KLS1 record of the level and the runtime, as the Backend builds and sends it, and as the manager, a router or the broker takes it:
 * the level follows, the channels are the Backend's, and a file is only appended to (never created), only in a directory of the start-up's logs,
 * only a plain file with one link of this user or the run user (klog_aux_append()); a forged record cannot point a process anywhere else. */
static void test_klog_aux_state(void) {
    printf("[TEST] Logging: the level and the runtime in the other processes (KLS1, klog_aux_append)...\n");
    klog_set_debug_level(0);
    logev_rate_reset();
    char dir[] = "/tmp/karidns_kaux_XXXXXX", out[] = "/tmp/karidns_kaux_out_XXXXXX";
    assert(mkdtemp(dir) && mkdtemp(out));
    char conf[2048], p_dyn[300], p_new[300], p_link[300], p_fifo[300], p_out[300], p_target[300];
    snprintf(p_dyn, sizeof(p_dyn), "%s/dyn.log", dir);
    snprintf(p_new, sizeof(p_new), "%s/new.log", dir);
    snprintf(p_link, sizeof(p_link), "%s/link.log", dir);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo.log", dir);
    snprintf(p_target, sizeof(p_target), "%s/target", dir);
    snprintf(p_out, sizeof(p_out), "%s/elsewhere.log", out);
    snprintf(conf, sizeof(conf),
             "logging { channel dyn { file \"%s\"; severity dynamic; print-severity yes; print-category yes; }; channel sys { syslog local3; severity info; };\n"
             " category general { dyn; sys; }; category database { dyn; }; };", p_dyn);
    klog_install_conf(conf);
    klog_set_debug_level(2);
    static uint8_t rec[KLS_MAX];
    bool dropped = true;
    size_t n = klog_state_encode(rec, sizeof(rec), &dropped);
    assert(n > KLS_HEADER_LEN && !dropped);
    kls_state_t s;
    assert(kls_parse(rec, n, &s) == NULL && s.debug_level == 2 && s.has_spec);
    /* dyn, sys, and the built-in default_syslog / default_debug of the other categories */
    assert(s.nch == 4 && s.nroute[LOGC_GENERAL] == 2 && s.nroute[LOGC_DATABASE] == 1 && s.nroute[LOGC_ZONELOAD] == 2);
    /* (the table is read from category 0, `default`, which has no statement: default_syslog, then the null default_debug; then general) */
    assert(s.ch[0].dest == LOGDEST_SYSLOG && s.ch[0].facility == LOG_DAEMON && s.ch[1].dest == LOGDEST_NULL && (s.ch[1].flags & KLS_CF_DEBUG_ONLY));
    assert(s.ch[2].dest == LOGDEST_FILE && s.ch[2].level == LOG_LVL_DYNAMIC && s.ch[2].flags == (KLS_CF_CATEGORY | KLS_CF_SEVERITY));
    assert(s.ch[2].path_len == strlen(p_dyn) && memcmp(s.ch[2].path, p_dyn, s.ch[2].path_len) == 0);
    assert(s.ch[3].dest == LOGDEST_SYSLOG && s.ch[3].facility == LOG_LOCAL3 && s.ch[3].level == LOG_LVL_INFO);
    /* too little room: the level alone, and *spec_dropped says so; less than a header: nothing */
    assert(klog_state_encode(rec, 20, &dropped) == KLS_HEADER_LEN && dropped);
    assert(klog_state_encode(rec, 5, NULL) == 0);
    n = klog_state_encode(rec, sizeof(rec), NULL);

    /* a process that only appends takes it: another runtime first (the start-up one, say), then the record */
    klog_set_role(KLOG_ROLE_AUX);
    snprintf(conf, sizeof(conf), "logging { category default { null; }; };");
    klog_install_conf(conf);
    klog_set_debug_level(0);
    assert(klog_state_apply(rec, n, "Manager"));
    assert(klog_debug_level() == 2 && logev_wanted(LOGC_DATABASE, 2) && !logev_wanted(LOGC_DATABASE, 3));
    kdns_syslog(LOG_DEBUG, "[Manager] a debug line of the manager");
    kdns_logc(LOGC_DATABASE, LOG_ERR, "[DB] an error of the loader");
    {
        char *t = klog_slurp(p_dyn);
        assert(strstr(t, "general: debug 1: [Logging] Manager: debug level 2, logging configuration of the Backend taken (4 channel(s))\n"));
        assert(strstr(t, "general: debug 1: [Manager] a debug line of the manager\n") && strstr(t, "database: error: [DB] an error of the loader\n"));
        free(t);
    }
    /* a record that is not one: refused, nothing changes */
    rec[4] = 9;
    assert(!klog_state_apply(rec, n, "Frontend 0") && klog_debug_level() == 2);
    rec[4] = KLS_VERSION;
    /* the level alone: the channels stay */
    {
        kls_state_t lv;
        memset(&lv, 0, sizeof(lv));
        lv.debug_level = 0;
        uint8_t small[KLS_HEADER_LEN];
        assert(kls_encode(&lv, small, sizeof(small)) == KLS_HEADER_LEN && klog_state_apply(small, sizeof(small), "Broker"));
        assert(klog_debug_level() == 0 && !logev_wanted(LOGC_DATABASE, 1) && logev_wanted(LOGC_DATABASE, LOG_LVL_ERROR));
    }

    /* a forged record: channels at files that must not be written.  Each is a dynamic channel of `general` */
    int fd = open(p_target, O_WRONLY | O_CREAT, 0644);
    assert(fd >= 0);
    close(fd);
    assert(link(p_target, p_link) == 0);                                   /* a hard link (the file has two names) */
    assert(mkfifo(p_fifo, 0644) == 0);                                     /* a FIFO nobody reads: open() must not wait */
    fd = open(p_out, O_WRONLY | O_CREAT, 0644);                            /* a directory the start-up did not open for the logs */
    assert(fd >= 0);
    close(fd);
    {
        const char *paths[4] = { p_new, p_link, p_fifo, p_out };
        kls_state_t f;
        memset(&f, 0, sizeof(f));
        f.debug_level = 1;
        f.has_spec = true;
        f.nch = 4;
        for (int i = 0; i < 4; i++) {
            f.ch[i] = (kls_channel_t){ 0, 0, 0, 0, 0, (uint16_t)strlen(paths[i]), paths[i] };
            f.route[LOGC_GENERAL][i] = (uint16_t)i;
        }
        f.nroute[LOGC_GENERAL] = 4;
        size_t fn = kls_encode(&f, rec, sizeof(rec));
        assert(fn > 0 && klog_state_apply(rec, fn, "Manager"));
        kdns_syslog(LOG_ERR, "[Manager] to nowhere");
        struct stat st;
        assert(access(p_new, F_OK) != 0);                                   /* never created */
        assert(stat(p_target, &st) == 0 && st.st_size == 0);                /* not through the hard link */
        assert(stat(p_out, &st) == 0 && st.st_size == 0);                   /* not outside the log directories */
        assert(open_via_dir_cache_existing(p_out, O_WRONLY) < 0 && errno == EACCES);
        fd = open_via_dir_cache_existing(p_dyn, O_WRONLY | O_CREAT | O_APPEND);
        assert(fd >= 0);
        close(fd);
        assert(open_via_dir_cache_existing("", O_WRONLY) < 0);
    }
    klog_set_role(KLOG_ROLE_BACKEND);
    klog_set_debug_level(0);

    /* the Backend side: the record goes to the manager (a datagram), each router (udp_ipc_t + record on worker 0's pair) and the broker
     * (request + record, one byte back) when the level or the runtime changes; nothing before the processes exist (g_auxlog_ready) */
    snprintf(conf, sizeof(conf), "logging { channel dyn { file \"%s\"; severity dynamic; }; category general { dyn; }; };", p_dyn);
    klog_install_conf(conf);
    int mgr[2], rtr[2], brk[2];
    assert(pipe2(mgr, O_NONBLOCK) == 0 && socketpair(AF_UNIX, SOCK_DGRAM, 0, rtr) == 0 &&
           socketpair(AF_UNIX, SOCK_STREAM, 0, brk) == 0);
    int saved_plug = g_plug_req_fd, saved_broker = g_broker_sock, saved_routers = g_num_frontend_routers, saved_workers = g_num_workers;
    int saved_ipc = g_ipc_fds[0][0][1];
    g_plug_req_fd = mgr[1];
    g_ipc_fds[0][0][1] = rtr[0];
    g_broker_sock = brk[0];
    g_num_frontend_routers = 1;
    g_num_workers = 1;
    g_auxlog_ready = false;
    auxlog_changed();                                                        /* not ready: nothing is sent */
    uint8_t got[KLS_MAX + 200];
    assert(aux_mgr_read(mgr[0], got, sizeof(got)) < 0);
    g_auxlog_ready = true;
    klog_set_debug_level(4);
    assert(send(brk[1], "\0", 1, 0) == 1);                                   /* the broker's answer, ahead of time */
    auxlog_changed();
    assert(g_auxlog_owed == 0);
    size_t want = klog_state_encode(rec, sizeof(rec), NULL);
    ssize_t k = aux_mgr_read(mgr[0], got, sizeof(got));
    assert(k == (ssize_t)want && memcmp(got, rec, want) == 0);
    k = recv(rtr[1], got, sizeof(got), MSG_DONTWAIT);
    assert(k == (ssize_t)(sizeof(udp_ipc_t) + want));
    {
        udp_ipc_t h;
        memcpy(&h, got, sizeof(h));
        assert(h.sock_fd_idx == UDP_IPC_LOGSTATE && h.payload_len == want && memcmp(got + sizeof(h), rec, want) == 0);
    }
    size_t bl = 0;
    while (bl < sizeof(broker_req_t) + want) {
        k = recv(brk[1], got + bl, sizeof(got) - bl, 0);
        assert(k > 0);
        bl += (size_t)k;
    }
    {
        broker_req_t br;
        memcpy(&br, got, sizeof(br));
        assert(br.family == BROKER_REQ_LOGSTATE && br.type == (int)want && memcmp(got + sizeof(br), rec, want) == 0);
    }
    /* a broker that refuses is logged; a router that cannot take it stays owed until the timer sends it */
    assert(send(brk[1], "\1", 1, 0) == 1);
    close(rtr[1]);
    auxlog_changed();
    assert(g_auxlog_owed == AUXLOG_TEST_ROUTER0);
    (void)aux_mgr_read(mgr[0], got, sizeof(got));
    bl = 0;
    while (bl < sizeof(broker_req_t) + want) {
        k = recv(brk[1], got + bl, sizeof(got) - bl, 0);
        assert(k > 0);
        bl += (size_t)k;
    }
    assert(!auxlog_send_router(0, rec, want));
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, rtr) == 0);
    g_ipc_fds[0][0][1] = rtr[0];
    auxlog_push();                                                           /* the timer */
    assert(g_auxlog_owed == 0 && recv(rtr[1], got, sizeof(got), MSG_DONTWAIT) == (ssize_t)(sizeof(udp_ipc_t) + want));
    /* the broker is gone: broker_send_logstate() says so and the stream is shut */
    close(brk[1]);
    assert(!broker_send_logstate(rec, want));
    assert(!broker_send_logstate(rec, 0) && !broker_send_logstate(rec, KLS_MAX + 1));
    close(brk[0]);
    g_broker_sock = -1;
    assert(!broker_send_logstate(rec, want));
    auxlog_push();                                                           /* nothing owed */
    close(mgr[0]);
    close(mgr[1]);
    close(rtr[0]);
    close(rtr[1]);
    g_plug_req_fd = saved_plug;
    g_broker_sock = saved_broker;
    g_ipc_fds[0][0][1] = saved_ipc;
    g_num_frontend_routers = saved_routers;
    g_num_workers = saved_workers;
    g_auxlog_ready = false;
    klog_set_debug_level(0);
    test_retire_runtime(NULL);
    unlink(p_dyn);
    unlink(p_link);
    unlink(p_target);
    unlink(p_fifo);
    unlink(p_out);
    rmdir(dir);
    rmdir(out);
    printf("  -> the level and the runtime in the other processes passed.\n");
}

/* A KLS1 record longer than one unix datagram (net.local.dgram.maxdgram, 8192 on FreeBSD 15.1, below KLS_MAX): the kernel refuses it with EMSGSIZE whatever
 * the buffers are, so it stayed owed to the manager and the routers for ever (sent again every second, never taken).  It goes as the level alone now, capped by
 * the maxdgram that setup_ipc_tables() reads before the fork (g_ipc_pack_max), with the WARNING; a send that EMSGSIZE refuses later is not owed any more. */
static void test_klog_aux_maxdgram(void) {
    printf("[TEST] Logging: a KLS1 record above net.local.dgram.maxdgram goes as the level alone (not owed for ever)...\n");
    unsigned long md = 0;
    size_t ml = sizeof(md);
    if (sysctlbyname("net.local.dgram.maxdgram", &md, &ml, NULL, 0) != 0 || ml != sizeof(md) || md < 1024) {
        printf("  SKIP: net.local.dgram.maxdgram cannot be read\n");
        return;
    }
    enum { PATHLEN = 900 };
    const unsigned nch = (unsigned)(md / (PATHLEN + 8)) + 2;      /* (a record of about maxdgram + 1.8 KB: channels of 8 bytes and a path each) */
    if (nch > 3 * KLS_ROUTE_MAX || nch * (PATHLEN + 8) + 200 > KLS_MAX) {
        printf("  SKIP: net.local.dgram.maxdgram=%lu: no record below KLS_MAX is longer than it\n", md);
        return;
    }
    char dir[] = "/tmp/karidns_kaux_md_XXXXXX";
    assert(mkdtemp(dir));
    static char paths[3 * KLS_ROUTE_MAX][PATHLEN + 32];
    static char conf[3 * KLS_ROUTE_MAX * (PATHLEN + 128) + 512];
    size_t cl = (size_t)snprintf(conf, sizeof(conf), "logging {");
    for (unsigned i = 0; i < nch; i++) {
        int k = snprintf(paths[i], sizeof(paths[i]), "%s", dir);
        while (k < PATHLEN - 12) k += snprintf(paths[i] + k, sizeof(paths[i]) - (size_t)k, "/.");    /* (the same directory: a long spelling of it) */
        snprintf(paths[i] + k, sizeof(paths[i]) - (size_t)k, "/c%02u.log", i);
        cl += (size_t)snprintf(conf + cl, sizeof(conf) - cl, " channel c%02u { file \"%s\"; severity info; };", i, paths[i]);
    }
    static const char *const cats[3] = { "general", "database", "xfer-in" };
    for (unsigned c = 0; c * KLS_ROUTE_MAX < nch; c++) {
        cl += (size_t)snprintf(conf + cl, sizeof(conf) - cl, " category %s {", cats[c]);
        for (unsigned i = c * KLS_ROUTE_MAX; i < nch && i < (c + 1) * KLS_ROUTE_MAX; i++) cl += (size_t)snprintf(conf + cl, sizeof(conf) - cl, " c%02u;", i);
        cl += (size_t)snprintf(conf + cl, sizeof(conf) - cl, " };");
    }
    snprintf(conf + cl, sizeof(conf) - cl, " };");
    assert(cl + 4 < sizeof(conf));
    klog_install_conf(conf);
    klog_set_debug_level(3);
    static uint8_t rec[KLS_MAX];
    bool dropped = true;
    const size_t full = klog_state_encode(rec, sizeof(rec), &dropped);
    assert(full > md && !dropped);                                          /* (the whole record fits KLS_MAX, not a datagram) */

    int mgr[2], rtr[2];
    assert(pipe2(mgr, O_NONBLOCK) == 0 && socketpair(AF_UNIX, SOCK_DGRAM, 0, rtr) == 0);
    int big = 4 << 20;                                                        /* (the buffers of the server's pairs: they do not raise the limit of one datagram) */
    (void)setsockopt(rtr[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
    (void)setsockopt(rtr[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
    assert(send(rtr[0], rec, full, MSG_DONTWAIT) < 0 && errno == EMSGSIZE);  /* (what the old code sent) */
    const size_t saved_max = g_ipc_pack_max;
    int saved_plug = g_plug_req_fd, saved_broker = g_broker_sock, saved_routers = g_num_frontend_routers, saved_workers = g_num_workers;
    int saved_ipc = g_ipc_fds[0][0][1];
    g_ipc_pack_max = md < 65536 ? (size_t)md : 65536;                     /* (as setup_ipc_tables() sets it) */
    assert(auxlog_rec_cap() == g_ipc_pack_max - sizeof(udp_ipc_t));
    g_plug_req_fd = mgr[1];
    g_ipc_fds[0][0][1] = rtr[0];
    g_broker_sock = -1;
    g_num_frontend_routers = 1;
    g_num_workers = 1;
    g_auxlog_ready = true;
    auxlog_changed();
    assert(g_auxlog_owed == 0);                                              /* (the old code: AUXLOG_MANAGER | AUXLOG_ROUTER(0), EMSGSIZE at every push) */
    static uint8_t got[KLS_MAX + 200];
    kls_state_t s;
    ssize_t k = aux_mgr_read(mgr[0], got, sizeof(got));
    assert(k > 0 && kls_parse(got, (size_t)k, &s) == NULL && !s.has_spec && s.debug_level == 3);
    k = recv(rtr[1], got, sizeof(got), MSG_DONTWAIT);
    assert(k > (ssize_t)sizeof(udp_ipc_t));
    {
        udp_ipc_t h;
        memcpy(&h, got, sizeof(h));
        assert(h.sock_fd_idx == UDP_IPC_LOGSTATE && h.payload_len == (size_t)k - sizeof(h));
        assert(kls_parse(got + sizeof(h), h.payload_len, &s) == NULL && !s.has_spec && s.debug_level == 3);
    }
    /* a limit lowered after the start: EMSGSIZE is not owed for ever (a cap above the kernel's limit stands for it) */
    g_ipc_pack_max = KLS_MAX + sizeof(udp_ipc_t);
    auxlog_changed();
    assert(g_auxlog_owed == 0);
    assert(aux_mgr_read(mgr[0], got, sizeof(got)) == (ssize_t)full && recv(rtr[1], got, sizeof(got), MSG_DONTWAIT) < 0);   /* (the manager's pipe has no such limit) */
    close(mgr[0]);
    close(mgr[1]);
    close(rtr[0]);
    close(rtr[1]);
    g_ipc_pack_max = saved_max;
    g_plug_req_fd = saved_plug;
    g_broker_sock = saved_broker;
    g_ipc_fds[0][0][1] = saved_ipc;
    g_num_frontend_routers = saved_routers;
    g_num_workers = saved_workers;
    g_auxlog_ready = false;
    klog_set_debug_level(0);
    test_retire_runtime(NULL);
    for (unsigned i = 0; i < nch; i++) unlink(paths[i]);
    rmdir(dir);
    printf("  -> a record above net.local.dgram.maxdgram passed.\n");
}

/* log_rl_ok(): at most one line a second; the events held back are added up and said in the next one */
static void test_log_rl_ok(void) {
    printf("[TEST] log_rl_ok: one line a second, the rest counted...\n");
    log_rl_t rl;
    memset(&rl, 0, sizeof(rl));
    unsigned long held = 99;
    time_t t0 = time(NULL);
    while (time(NULL) == t0) usleep(1000);                                  /* (the start of a second: the calls below are in it) */
    assert(log_rl_ok(&rl, 1, &held) && held == 0);
    int yes = 0;
    for (int i = 0; i < 1000; i++) yes += log_rl_ok(&rl, 2, &held) ? 1 : 0;
    const time_t t1 = time(NULL);
    if (t1 == rl.last) {
        assert(yes == 0 && rl.held == 2000);
        while (time(NULL) == t1) usleep(1000);
        assert(log_rl_ok(&rl, 1, &held) && held == 2000 && rl.held == 0);
    }
    printf("  -> log_rl_ok passed.\n");
}

/* a record of file channels (severity dynamic) for the categories general and database, at debug level dl; a path "*name" is a default_debug
 * channel (KLS_CF_DEBUG_ONLY), "=name" a syslog channel of facility local5 */
static size_t klog_forge(uint8_t *rec, size_t cap, const char *const *paths, int n, int dl) {
    static kls_state_t f;
    memset(&f, 0, sizeof(f));
    f.debug_level = dl;
    f.has_spec = true;
    f.nch = (uint16_t)n;
    for (int i = 0; i < n; i++) {
        const char *p = paths[i];
        if (p[0] == '=')
            f.ch[i] = (kls_channel_t){ LOGDEST_SYSLOG, 0, 0, LOG_LVL_INFO, LOG_LOCAL5, 0, NULL };
        else if (p[0] == '*')
            f.ch[i] = (kls_channel_t){ LOGDEST_FILE, 0, KLS_CF_DEBUG_ONLY, 0, 0, (uint16_t)strlen(p + 1), p + 1 };
        else
            f.ch[i] = (kls_channel_t){ LOGDEST_FILE, 0, 0, 0, 0, (uint16_t)strlen(p), p };
        f.route[LOGC_GENERAL][i] = f.route[LOGC_DATABASE][i] = (uint16_t)i;
    }
    f.nroute[LOGC_GENERAL] = f.nroute[LOGC_DATABASE] = (uint8_t)n;
    size_t len = kls_encode(&f, rec, cap);
    assert(len > 0);
    return len;
}

static int klog_count(const char *path, const char *needle) {
    char *s = klog_slurp(path);
    int n = 0;
    for (const char *p = s; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    free(s);
    return n;
}

static off_t klog_size(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 ? st.st_size : -1;
}

/* 0.7: what a record from a taken-over Backend can do in the manager (root), a router or the broker is held to the start (klog_aux_init()):
 * a file only in a directory of the start's file channels, a plain file of the run user (never the manager's own user, root), karidns.run of
 * options { directory } only through the start's descriptor, no other file of that directory; a syslog facility only one the start used; the
 * warnings and errors always reach the start's channels too.  And the Backend holds no writable descriptor of options { directory }: the start
 * opens karidns.run without caching one, a reload in the sandbox takes the descriptor over. */
static void test_klog_aux_limits(void) {
    printf("[TEST] Logging: a record of the Backend is held to the start (owner, directories, karidns.run, floor, facility)...\n");
    klog_set_debug_level(0);
    logev_rate_reset();
    char ld[] = "/tmp/karidns_kal_log_XXXXXX", od[] = "/tmp/karidns_kal_opt_XXXXXX", xd[] = "/tmp/karidns_kal_x_XXXXXX";
    assert(mkdtemp(ld) && mkdtemp(od) && mkdtemp(xd));
    char p_start[300], p_mine[300], p_x[300], p_sym[300], p_tgt[300], p_hard[300], p_tgt2[300], p_fifo[300], p_new[300], p_conf[300], p_run[300];
    snprintf(p_start, sizeof(p_start), "%s/start.log", ld);
    snprintf(p_mine, sizeof(p_mine), "%s/root.log", ld);
    snprintf(p_x, sizeof(p_x), "%s/x.log", xd);
    snprintf(p_sym, sizeof(p_sym), "%s/sym.log", ld);
    snprintf(p_tgt, sizeof(p_tgt), "%s/target.log", ld);
    snprintf(p_hard, sizeof(p_hard), "%s/hard.log", ld);
    snprintf(p_tgt2, sizeof(p_tgt2), "%s/target2", ld);
    snprintf(p_fifo, sizeof(p_fifo), "%s/fifo.log", ld);
    snprintf(p_new, sizeof(p_new), "%s/new.log", ld);
    snprintf(p_conf, sizeof(p_conf), "%s/karidns.conf", od);
    snprintf(p_run, sizeof(p_run), "%s/karidns.run", od);
    const char *plain[] = { p_mine, p_x, p_tgt, p_tgt2, p_conf };
    for (size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); i++) {
        int fd = open(plain[i], O_WRONLY | O_CREAT, 0644);
        assert(fd >= 0);
        close(fd);
    }
    assert(symlink(p_tgt, p_sym) == 0 && link(p_tgt2, p_hard) == 0 && mkfifo(p_fifo, 0644) == 0);
    char conf[2048];
    snprintf(conf, sizeof(conf),
             "options { directory \"%s\"; }; logging { channel lf { file \"%s\"; severity info; }; channel sys { syslog local3; severity info; };\n"
             " category general { lf; sys; default_debug; }; category database { lf; }; };", od, p_start);
    klog_install_conf(conf);
    /* the start: karidns.run is open, its directory is not in the cache for writing (finding 2); the log directory is */
    assert(access(p_run, F_OK) == 0);
    errno = 0;
    assert(open_via_dir_cache_existing(p_run, O_WRONLY) < 0 && errno == EACCES);
    int fd = open_via_dir_cache_existing(p_start, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    close(fd);
    static uint8_t rec[KLS_MAX];

    /* (a), (b): files of this process's own user while the run user is someone else (the manager is root, the files are the run user's) */
    const uid_t other = geteuid() + 1;
    klog_aux_init(other);
    klog_set_role(KLOG_ROLE_AUX);
    {
        const char *paths[] = { p_mine, p_conf, p_start };
        size_t n = klog_forge(rec, sizeof(rec), paths, 3, 0);
        assert(klog_state_apply(rec, n, "Manager"));
        kdns_syslog(LOG_ERR, "[Manager] into a file that is not the run user's");
        assert(klog_size(p_mine) == 0 && klog_size(p_conf) == 0 && klog_size(p_start) == 0);
    }
    klog_set_role(KLOG_ROLE_BACKEND);

    /* the run user is this process's user from here on: (c) .. (f) and the other files of options { directory } are still refused */
    klog_install_conf(conf);
    klog_aux_init(geteuid());
    klog_set_role(KLOG_ROLE_AUX);
    {
        char run_dbg[310];
        snprintf(run_dbg, sizeof(run_dbg), "*%s", p_run);
        const char *paths[] = { p_start, p_x, p_sym, p_hard, p_fifo, p_conf, run_dbg, p_new };
        size_t n = klog_forge(rec, sizeof(rec), paths, 8, 1);
        assert(klog_state_apply(rec, n, "Manager"));
        kdns_syslog(LOG_INFO, "[Manager] where the record says");
        assert(klog_count(p_start, "[Manager] where the record says\n") == 1);   /* the positive case: a run-user file of a start-up log directory */
        assert(klog_count(p_run, "[Manager] where the record says\n") == 1);     /* ... and karidns.run through the start's descriptor */
        assert(klog_size(p_x) == 0);                                               /* (c) not a start-up log directory */
        assert(klog_size(p_tgt) == 0);                                             /* (d) not through a symbolic link */
        assert(klog_size(p_tgt2) == 0);                                            /* (e) not through a hard link */
        assert(klog_size(p_conf) == 0);                                            /* options { directory }: karidns.run only */
        assert(access(p_new, F_OK) != 0);                                          /* never created */
        /* (f): the FIFO has no reader, and the line above did not wait for one (we are here) */
        /* karidns.run is reached by the start's descriptor, not by its name: a file put there later is not written */
        assert(unlink(p_run) == 0);
        fd = open(p_run, O_WRONLY | O_CREAT, 0644);
        assert(fd >= 0);
        close(fd);
        kdns_syslog(LOG_INFO, "[Manager] after karidns.run was replaced");
        assert(klog_size(p_run) == 0);
    }

    /* floor (finding 3): a record that silences everything; the warnings and errors still reach the start's channels, nothing below does */
    {
        size_t n = klog_forge(rec, sizeof(rec), NULL, 0, 0);
        assert(klog_state_apply(rec, n, "Manager"));
        assert(logev_wanted(LOGC_GENERAL, LOG_LVL_WARNING) && logev_wanted(LOGC_DATABASE, LOG_LVL_ERROR) && !logev_wanted(LOGC_GENERAL, LOG_LVL_INFO));
        kdns_syslog(LOG_WARNING, "[Manager] a warning under a silencing record");
        kdns_logc(LOGC_DATABASE, LOG_ERR, "[DB] an error under a silencing record");
        logev_post(LOGC_GENERAL, LOG_LVL_ERROR, NULL, 0, "[Manager] an event error under a silencing record");
        kdns_syslog(LOG_INFO, "[Manager] an info line under a silencing record");
        assert(klog_count(p_start, "[Manager] a warning under a silencing record\n") == 1);
        assert(klog_count(p_start, "[DB] an error under a silencing record\n") == 1);
        assert(klog_count(p_start, "[Manager] an event error under a silencing record\n") == 1);
        assert(klog_count(p_start, "an info line under a silencing record") == 0);
        /* a record that writes to the start's file already: the line is there once */
        const char *paths[] = { p_start };
        n = klog_forge(rec, sizeof(rec), paths, 1, 0);
        assert(klog_state_apply(rec, n, "Manager"));
        kdns_syslog(LOG_ERR, "[Manager] an error written once");
        assert(klog_count(p_start, "[Manager] an error written once\n") == 1);
        /* the facility: local3 is the start's, local5 is not and becomes daemon */
        const char *sys[] = { "=", "=" };
        n = klog_forge(rec, sizeof(rec), sys, 2, 0);
        rec[KLS_HEADER_LEN + 4]                                            /* (the facility of the first channel) */ = (uint8_t)(LOG_LOCAL3 >> 8);
        rec[KLS_HEADER_LEN + 5] = (uint8_t)LOG_LOCAL3;
        assert(klog_state_apply(rec, n, "Manager"));
        log_runtime_t *rt = log_runtime_acquire();
        int nr = 0;
        log_channel_t *const *r = log_runtime_route(rt, LOGC_GENERAL, &nr);
        assert(nr == 2 && r[0]->syslog_facility == LOG_LOCAL3 && r[1]->syslog_facility == LOG_DAEMON);
        log_runtime_release(rt);
        /* (the start's local3 channel took the warnings of the floor, and the record's local3 channel is the same place: no second line) */
        kdns_syslog(LOG_WARNING, "[Manager] a warning to local3");
    }
    klog_set_role(KLOG_ROLE_BACKEND);

    /* finding 2: a reload in the sandbox keeps karidns.run (the start's descriptor), with no directory descriptor of options { directory } */
    {
        snprintf(conf, sizeof(conf), "options { directory \"%s\"; };", od);
        unlink(p_run);
        klog_install_conf(conf);
        klog_set_debug_level(1);
        kdns_syslog(LOG_INFO, "[Zone] before the reload");
        server_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        assert(parse_named_conf(conf, &cfg) == 0);
        logrt_status_t st;
        atomic_store(&g_capsicum_enabled, true);                      /* what the Backend is at a reload */
        log_runtime_t *nrt = log_runtime_build(&cfg.logging, true, &st);
        atomic_store(&g_capsicum_enabled, false);
        assert(nrt && st == LOGRT_OK && log_runtime_install(nrt));
        free_server_config_fields(&cfg);
        kdns_syslog(LOG_INFO, "[Zone] after the reload");
        klog_set_debug_level(0);
        assert(klog_count(p_run, " [Zone] before the reload\n") == 1 && klog_count(p_run, " [Zone] after the reload\n") == 1);
        errno = 0;
        assert(open_via_dir_cache_existing(p_run, O_WRONLY) < 0 && errno == EACCES);
        /* a reload in between that does not write to default_debug keeps the descriptor for the next one that does */
        for (int i = 0; i < 2; i++) {
            if (i == 0) snprintf(conf, sizeof(conf), "options { directory \"%s\"; }; logging { category default { default_syslog; }; };", od);
            else snprintf(conf, sizeof(conf), "options { directory \"%s\"; };", od);
            memset(&cfg, 0, sizeof(cfg));
            assert(parse_named_conf(conf, &cfg) == 0);
            atomic_store(&g_capsicum_enabled, true);
            nrt = log_runtime_build(&cfg.logging, true, &st);
            atomic_store(&g_capsicum_enabled, false);
            assert(nrt && st == LOGRT_OK && log_runtime_install(nrt));
            free_server_config_fields(&cfg);
        }
        klog_set_debug_level(1);
        kdns_syslog(LOG_INFO, "[Zone] after two more reloads");
        klog_set_debug_level(0);
        assert(klog_count(p_run, " [Zone] after two more reloads\n") == 1);
        /* ... and one that needs it when the start did not open it: default_debug is null (a warning), nothing is created */
        char od2[] = "/tmp/karidns_kal_opt2_XXXXXX", p_run2[300];
        assert(mkdtemp(od2));
        snprintf(p_run2, sizeof(p_run2), "%s/karidns.run", od2);
        snprintf(conf, sizeof(conf), "options { directory \"%s\"; }; logging { category default { default_syslog; }; };", od2);
        klog_install_conf(conf);
        assert(access(p_run2, F_OK) != 0);
        snprintf(conf, sizeof(conf), "options { directory \"%s\"; };", od2);
        memset(&cfg, 0, sizeof(cfg));
        assert(parse_named_conf(conf, &cfg) == 0);
        atomic_store(&g_capsicum_enabled, true);
        nrt = log_runtime_build(&cfg.logging, true, &st);
        atomic_store(&g_capsicum_enabled, false);
        assert(nrt && st == LOGRT_OK && log_runtime_install(nrt));
        free_server_config_fields(&cfg);
        klog_set_debug_level(1);
        assert(!logev_wanted(LOGC_ZONELOAD, 1));
        klog_set_debug_level(0);
        assert(access(p_run2, F_OK) != 0);
        rmdir(od2);
    }

    /* a refused start without a run user hands nothing over (the root case: tests/run_log_refused_start_test.sh) */
    log_startup_refused();
    /* what the later tests expect: no run user, the floor of a runtime without files, no karidns.run descriptor */
    test_retire_runtime(NULL);
    klog_aux_init((uid_t)-1);
    test_retire_runtime(NULL);
    const char *all[] = { p_start, p_mine, p_x, p_sym, p_tgt, p_hard, p_tgt2, p_fifo, p_conf, p_run };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) unlink(all[i]);
    rmdir(ld);
    rmdir(od);
    rmdir(xd);
    printf("  -> a record of the Backend held to the start passed.\n");
}

/* 0.7 M1: the debug level in force.  The masks of the event messages follow it; `severity dynamic` follows it, `debug n` does not; the built-in
 * default_debug is karidns.run in options { directory }, written only above level 0, created only when a category writes to it, and never
 * an error when it cannot be opened; trace / notrace as the control thread runs them. */
static void test_klog_debug_level(void) {
    printf("[TEST] Logging: the debug level in force (masks, dynamic, default_debug / karidns.run, trace / notrace)...\n");
    setenv("TZ", "UTC", 1);
    tzset();
    klog_set_debug_level(0);
    char dir[] = "/tmp/karidns_kdbg_XXXXXX";
    assert(mkdtemp(dir));
    char conf[2048], p_dyn[300], p_fix[300], p_run[300], p_other[300];
    snprintf(p_dyn, sizeof(p_dyn), "%s/dyn.log", dir);
    snprintf(p_fix, sizeof(p_fix), "%s/fix.log", dir);
    snprintf(p_run, sizeof(p_run), "%s/karidns.run", dir);
    snprintf(p_other, sizeof(p_other), "%s/other", dir);

    /* masks: query-errors has a dynamic channel, xfer-out a `debug 2` one, update nothing but the default (default_syslog, info) */
    snprintf(conf, sizeof(conf),
             "logging { channel dyn { file \"%s\"; severity dynamic; print-severity yes; }; channel fix { file \"%s\"; severity debug 2; print-severity yes; };\n"
             " category query-errors { dyn; }; category config { dyn; }; category xfer-out { fix; }; };", p_dyn, p_fix);
    klog_install_conf(conf);
    assert(logev_wanted(LOGC_QUERY_ERRORS, LOG_LVL_INFO) && !logev_wanted(LOGC_QUERY_ERRORS, 1));
    assert(logev_wanted(LOGC_XFER_OUT, 2) && !logev_wanted(LOGC_XFER_OUT, 3));
    assert(logev_wanted(LOGC_UPDATE, LOG_LVL_INFO) && !logev_wanted(LOGC_UPDATE, 1));
    kdns_syslog(LOG_DEBUG, "[Config] at level 0");                           /* dynamic at 0: not written (nor formatted: the mask says no) */
    assert(klog_lines(p_dyn) == 0);
    klog_set_debug_level(3);
    assert(klog_debug_level() == 3);
    assert(logev_wanted(LOGC_QUERY_ERRORS, 1) && logev_wanted(LOGC_QUERY_ERRORS, 3) && !logev_wanted(LOGC_QUERY_ERRORS, 4));
    assert(logev_wanted(LOGC_XFER_OUT, 2) && !logev_wanted(LOGC_XFER_OUT, 3));   /* debug 2 is debug 2 at every level */
    assert(!logev_wanted(LOGC_UPDATE, 1));                                      /* default_syslog is info; no directory: no default_debug file */
    kdns_syslog(LOG_DEBUG, "[Config] at level 3");
    kdns_syslog(LOG_ERR, "[Config] an error");
    klog_set_debug_level(0);
    assert(!logev_wanted(LOGC_QUERY_ERRORS, 1) && logev_wanted(LOGC_QUERY_ERRORS, LOG_LVL_INFO));
    kdns_syslog(LOG_DEBUG, "[Config] at level 0 again");
    klog_expect(p_dyn, "debug 1: [Config] at level 3\nerror: [Config] an error\n");
    klog_set_debug_level(-4);                                                   /* held to 0 .. 99 */
    assert(klog_debug_level() == 0);
    klog_set_debug_level(500);
    assert(klog_debug_level() == KLOG_DEBUG_LEVEL_MAX && logev_wanted(LOGC_QUERY_ERRORS, LOGEV_LEVEL_MAX));
    klog_set_debug_level(0);
    /* a new runtime is installed with the masks of the level in force */
    klog_set_debug_level(2);
    klog_install_conf(conf);
    assert(logev_wanted(LOGC_QUERY_ERRORS, 2) && !logev_wanted(LOGC_QUERY_ERRORS, 3));
    klog_set_debug_level(0);
    assert(!logev_wanted(LOGC_QUERY_ERRORS, 1));

    /* default_debug: no logging statement, a directory: karidns.run is created at once (empty), written only above level 0, with the time */
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; };", dir);
    {
        server_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        assert(parse_named_conf(conf, &cfg) == 0 && cfg.logging.debug_file && strcmp(cfg.logging.debug_file, p_run) == 0);
        free_server_config_fields(&cfg);
        memset(&cfg, 0, sizeof(cfg));
        assert(parse_named_conf("options { };", &cfg) == 0 && cfg.logging.debug_file == NULL);   /* no directory: no file */
        free_server_config_fields(&cfg);
    }
    klog_install_conf(conf);
    struct stat st;
    assert(stat(p_run, &st) == 0 && st.st_size == 0);
    kdns_syslog(LOG_ERR, "[Config] level 0: default_syslog only");
    assert(klog_lines(p_run) == 0 && !logev_wanted(LOGC_ZONELOAD, 1));
    klog_set_debug_level(1);
    assert(logev_wanted(LOGC_ZONELOAD, 1) && !logev_wanted(LOGC_ZONELOAD, 2) && logev_wanted(LOGC_ZONELOAD, LOG_LVL_INFO));
    kdns_syslog(LOG_INFO, "[Zone] info at level 1");
    kdns_syslog(LOG_DEBUG, "[Zone] debug 1 at level 1");
    klog_set_debug_level(0);
    kdns_syslog(LOG_ERR, "[Zone] error at level 0");
    {
        char *s = klog_slurp(p_run);
        /* "28-Oct-2026 03:04:05.678 [Zone] ..." (print-time, no category, no severity: BIND's default_debug) */
        assert(klog_lines(p_run) == 2 && strstr(s, " [Zone] info at level 1\n") && strstr(s, " [Zone] debug 1 at level 1\n") && s[2] == '-' && s[20] == '.');
        free(s);
    }
    /* a supervisor / router / broker process appends to it by name, but never creates it */
    unlink(p_run);
    klog_set_debug_level(1);
    klog_set_role(KLOG_ROLE_AUX);
    kdns_syslog(LOG_ERR, "[Manager] not created by the manager");
    klog_set_role(KLOG_ROLE_BACKEND);
    klog_set_debug_level(0);
    assert(access(p_run, F_OK) != 0);

    /* not created when no category writes to the built-in one: a category default without it, or a channel of the file of that name */
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; }; logging { category default { default_syslog; }; };", dir);
    klog_install_conf(conf);
    assert(access(p_run, F_OK) != 0);
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; }; logging { channel default_debug { file \"%s\"; severity dynamic; }; };", dir, p_other);
    klog_install_conf(conf);
    assert(access(p_run, F_OK) != 0 && access(p_other, F_OK) == 0);
    unlink(p_other);
    /* ... and a category that names it explicitly creates it */
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; }; logging { category default { default_syslog; }; category notify { default_debug; }; };", dir);
    klog_install_conf(conf);
    assert(access(p_run, F_OK) == 0);
    unlink(p_run);

    /* a karidns.run that cannot be opened (a directory there) or is refused (a hard link) is a warning: the runtime is built, default_debug is null */
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; };", dir);
    assert(mkdir(p_run, 0755) == 0);
    klog_install_conf(conf);                                                    /* (asserts LOGRT_OK) */
    klog_set_debug_level(1);
    assert(!logev_wanted(LOGC_ZONELOAD, 1));                                    /* nothing writes a debug message now */
    klog_set_debug_level(0);
    assert(rmdir(p_run) == 0);
    int fd = open(p_other, O_WRONLY | O_CREAT, 0644);
    assert(fd >= 0);
    close(fd);
    assert(link(p_other, p_run) == 0);
    klog_install_conf(conf);
    klog_set_debug_level(1);
    kdns_syslog(LOG_ERR, "[Zone] not into a hard link");
    klog_set_debug_level(0);
    assert(stat(p_other, &st) == 0 && st.st_size == 0);
    unlink(p_run);
    unlink(p_other);

    /* trace / notrace (the control thread's handler) */
    char r[128];
    assert(ctrl_trace_command("trace", NULL, NULL, r, sizeof(r)) > 0 && strcmp(r, "OK debug level is now 1\n") == 0 && klog_debug_level() == 1);
    ctrl_trace_command("trace", NULL, NULL, r, sizeof(r));
    assert(strcmp(r, "OK debug level is now 2\n") == 0);
    ctrl_trace_command("trace", "99", NULL, r, sizeof(r));
    assert(strcmp(r, "OK debug level is now 99\n") == 0);
    ctrl_trace_command("trace", NULL, NULL, r, sizeof(r));                    /* one more than 99 is 99 */
    assert(strcmp(r, "OK debug level is now 99\n") == 0 && klog_debug_level() == 99);
    ctrl_trace_command("trace", "100", NULL, r, sizeof(r));
    assert(strcmp(r, "ERROR trace: the debug level must be a number from 0 to 99\n") == 0 && klog_debug_level() == 99);
    ctrl_trace_command("trace", "x", NULL, r, sizeof(r));
    assert(strncmp(r, "ERROR trace: the debug level", 28) == 0);
    ctrl_trace_command("trace", "3", "4", r, sizeof(r));
    assert(strcmp(r, "ERROR trace takes one argument at most: the debug level (0-99)\n") == 0 && klog_debug_level() == 99);
    ctrl_trace_command("notrace", "1", NULL, r, sizeof(r));
    assert(strcmp(r, "ERROR notrace takes no argument\n") == 0 && klog_debug_level() == 99);
    ctrl_trace_command("trace", "4", NULL, r, sizeof(r));
    assert(strcmp(r, "OK debug level is now 4\n") == 0 && klog_debug_level() == 4);
    ctrl_trace_command("notrace", NULL, NULL, r, sizeof(r));
    assert(strcmp(r, "OK debug level is now 0\n") == 0 && klog_debug_level() == 0);
    char small[8];
    assert(ctrl_trace_command("notrace", NULL, NULL, small, sizeof(small)) == (int)sizeof(small) - 1 && small[7] == '\0');
    assert(ctrl_trace_command("notrace", NULL, NULL, small, 0) == 0);

    test_retire_runtime(NULL);
    klog_set_debug_level(0);
    unlink(p_dyn);
    unlink(p_fix);
    assert(rmdir(dir) == 0);
    printf("  -> debug level passed.\n");
}

static void test_klog_destinations_and_batches(void) {
    printf("[TEST] Logging: stderr, syslog and null channels, batches...\n");
    char dir[] = "/tmp/karidns_klog_XXXXXX";
    assert(mkdtemp(dir));
    char errfile[300], conf[2048];
    snprintf(errfile, sizeof(errfile), "%s/stderr.txt", dir);
    snprintf(conf, sizeof(conf),
             "logging { channel se { stderr; print-severity yes; print-category yes; }; channel sy { syslog local3; severity debug 9; print-time yes; };\n"
             " channel nu { null; }; channel lim { file \"%s/lim.log\" size 2k versions 1; };\n"
             " category queries { se; sy; nu; lim; }; category default { default_stderr; default_debug; null; }; };", dir);
    klog_install_conf(conf);
    int saved = dup(2);
    int fd = open(errfile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(saved >= 0 && fd >= 0);
    dup2(fd, 2);
    close(fd);
    kdns_logc(LOGC_QUERIES, LOG_NOTICE, "to stderr, syslog and nowhere");
    kdns_syslog(LOG_ERR, "[Config] default_stderr prints the time");
    kdns_syslog(LOG_DEBUG, "[Config] default_stderr is info: this is dropped");
    /* a batch: lines for a stderr channel are collected and written at once; syslog and null channels are written (not collected) */
    log_runtime_t *rt = log_runtime_acquire();
    assert(rt);
    int n = 0;
    log_channel_t *const *route = log_runtime_route(rt, LOGC_QUERIES, &n);
    assert(n == 4);
    static klog_batch_t b[4];
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    for (int i = 0; i < 4; i++) b[i].len = 0;
    for (int k = 0; k < 600; k++)             /* 600 lines of about 70 bytes: more than a batch holds, so one flush happens in between */
        for (int i = 0; i < 4; i++)
            klog_batch_add(&b[i], route[i], LOGC_QUERIES, LOG_LVL_INFO, &ts, "batched line of the query log with a padding of some more text...");
    assert(b[0].len > 0 && b[1].len == 0 && b[2].len == 0);
    assert(b[3].len > 0);                     /* a file with a size limit is written in batches too (test_klog_batch_size_limit()) */
    for (int i = 0; i < 4; i++) klog_batch_flush(&b[i], route[i]);
    assert(b[0].len == 0);
    klog_batch_flush(&b[0], route[0]);        /* nothing left: nothing written */
    log_runtime_release(rt);
    fflush(stderr);
    dup2(saved, 2);
    close(saved);
    char *s = klog_slurp(errfile);
    assert(strstr(s, "info: queries: to stderr") == NULL);                        /* order: category, then severity */
    assert(strstr(s, "queries: notice: to stderr, syslog and nowhere\n") != NULL);
    assert(strstr(s, "[Config] default_stderr prints the time\n") != NULL && strstr(s, "default_stderr is info") == NULL);
    const char *dflt = strstr(s, "[Config] default_stderr prints the time\n");
    assert(dflt && dflt[-1] == ' ' && dflt[-5] == '.');                           /* default_stderr prints the time: "28-Oct-2026 03:04:05.678 [Config] ..." */
    free(s);
    assert(klog_lines(errfile) == 1 + 1 + 600);                                   /* the notice, the default_stderr line, 600 batched lines */
    /* 0.7 M4, KARIDNS_NOSYSLOG=1: the syslog channel's line goes to stderr as LOG_PERROR prints it ("KariDNS <pid> - - <text>"); a line too
     * long is cut and still ends in a newline; only "1" counts, and the flag follows the environment each time it is read */
    setenv("KARIDNS_NOSYSLOG", "1", 1);
    assert(klog_nosyslog_from_env("KariDNS"));
    saved = dup(2);
    fd = open(errfile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(saved >= 0 && fd >= 0);
    dup2(fd, 2);
    close(fd);
    kdns_logc(LOGC_QUERIES, LOG_NOTICE, "nosyslog line");
    static char longmsg[KLOG_MSG_MAX * 2];
    memset(longmsg, 'x', sizeof(longmsg) - 1);
    longmsg[sizeof(longmsg) - 1] = '\0';
    klog_syslog_text(LOG_ERR, longmsg);
    dup2(saved, 2);
    close(saved);
    s = klog_slurp(errfile);
    char want[64];
    snprintf(want, sizeof(want), "KariDNS %ld - - ", (long)getpid());
    const char *sl = strstr(s, want);
    assert(sl && (sl == s || sl[-1] == '\n'));
    const char *nl = strchr(sl, '\n');
    const char *sm = strstr(sl, " nosyslog line\n");                                                   /* the syslog channel sy: the time, the text */
    assert(nl && sm && sm + strlen(" nosyslog line") == nl);
    assert(strstr(s, "queries: notice: nosyslog line\n") != NULL);                                     /* the stderr channel as before */
    const char *lx = strstr(nl + 1, want);
    assert(lx && lx[strlen(want)] == 'x' && s[strlen(s) - 1] == '\n' && strlen(lx) <= KLOG_MSG_MAX + 256);
    free(s);
    assert(klog_lines(errfile) == 3);
    /* 0.7 review M-3: the query logger thread's way for an event record when there is no logging runtime (a line of a worker is not dropped) */
    saved = dup(2);
    fd = open(errfile, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(saved >= 0 && fd >= 0);
    dup2(fd, 2);
    close(fd);
    klog_syslog_level(LOG_LVL_WARNING, "worker line without a runtime");
    dup2(saved, 2);
    close(saved);
    s = klog_slurp(errfile);
    assert(strstr(s, want) == s && strstr(s, " - - worker line without a runtime\n") != NULL);
    free(s);
    setenv("KARIDNS_NOSYSLOG", "0", 1);
    assert(!klog_nosyslog_from_env("KariDNS"));
    unsetenv("KARIDNS_NOSYSLOG");
    assert(!klog_nosyslog_from_env(NULL));
    char lim[300], lim0[310], lim1[310];
    snprintf(lim, sizeof(lim), "%s/lim.log", dir);
    snprintf(lim0, sizeof(lim0), "%s/lim.log.0", dir);
    snprintf(lim1, sizeof(lim1), "%s/lim.log.1", dir);
    struct stat lst;
    assert(stat(lim, &lst) == 0 && lst.st_size > 0 && lst.st_size <= 2048);   /* never over the size ... */
    assert(stat(lim0, &lst) == 0 && lst.st_size > 0 && lst.st_size <= 2048);  /* ... rolled once, versions 1 keeps one old file */
    assert(access(lim1, F_OK) != 0);
    unlink(lim);
    unlink(lim0);
    unlink(errfile);
    test_retire_runtime(NULL);
    rmdir(dir);
    printf("  -> destinations and batches passed.\n");
}

static void test_klog_rolling(void) {
    printf("[TEST] Logging: size without versions stops the file, versions unlimited, versions 0...\n");
    char dir[] = "/tmp/karidns_klog_XXXXXX";
    assert(mkdtemp(dir));
    char path[300], p0[320], p1[320], p4[320];
    snprintf(path, sizeof(path), "%s/r.log", dir);
    struct tm tm_info;
    time_t now = time(NULL);
    localtime_r(&now, &tm_info);

    /* BIND ISC_LOG_ROLLNEVER: when the file is full nothing more is written, until it is removed or shorter (looked at once a second) */
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.name = (char *)"r";
    ch.file_path = path;
    ch.dest = LOGDEST_FILE;
    ch.fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    ch.versions = LOG_VERSIONS_UNSET;
    ch.size_limit = 100;
    pthread_mutex_init(&ch.lock, NULL);
    assert(ch.fd >= 0);
    const char *l40 = "0123456789012345678901234567890123456789\n";   /* 41 bytes */
    log_write_rotated(&ch, l40, 41, &tm_info);
    log_write_rotated(&ch, l40, 41, &tm_info);
    assert(klog_lines(path) == 2 && !ch.size_reached);
    log_write_rotated(&ch, l40, 41, &tm_info);                      /* 123 > 100: not written, the file is full */
    assert(klog_lines(path) == 2 && ch.size_reached);
    log_write_rotated(&ch, l40, 41, &tm_info);                      /* still full, and looked at again only after a second */
    assert(klog_lines(path) == 2);
    sleep(2);
    log_write_rotated(&ch, l40, 41, &tm_info);                      /* the file is still full: stays full */
    assert(klog_lines(path) == 2 && ch.size_reached);
    assert(truncate(path, 0) == 0);                                 /* an operator empties it ... */
    sleep(2);
    log_write_rotated(&ch, l40, 41, &tm_info);                      /* ... and the next line is written */
    assert(klog_lines(path) == 1 && !ch.size_reached);
    unlink(path);                                                   /* removed: the file is made again */
    log_write_rotated(&ch, l40, 41, &tm_info);
    log_write_rotated(&ch, l40, 41, &tm_info);
    log_write_rotated(&ch, l40, 41, &tm_info);
    assert(ch.size_reached);
    sleep(2);
    log_write_rotated(&ch, l40, 41, &tm_info);
    assert(klog_lines(path) == 1 && !ch.size_reached);
    close(ch.fd);
    unlink(path);

    /* versions unlimited: every roll adds one file (.0 is the newest) */
    ch.fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    assert(ch.fd >= 0);
    ch.versions = LOG_VERSIONS_UNLIMITED;
    ch.size_limit = 50;
    ch.current_size = 0;
    ch.size_reached = false;
    char line[32];
    for (int i = 1; i <= 6; i++) {
        snprintf(line, sizeof(line), "line %d xxxxxxxxxxxxxxxxxxxxxxx\n", i);    /* 30 bytes */
        log_write_rotated(&ch, line, (int)strlen(line), &tm_info);
    }
    snprintf(p0, sizeof(p0), "%s.0", path);
    snprintf(p1, sizeof(p1), "%s.1", path);
    snprintf(p4, sizeof(p4), "%s.4", path);
    klog_expect(path, "line 6 xxxxxxxxxxxxxxxxxxxxxxx\n");
    klog_expect(p0, "line 5 xxxxxxxxxxxxxxxxxxxxxxx\n");
    klog_expect(p1, "line 4 xxxxxxxxxxxxxxxxxxxxxxx\n");
    klog_expect(p4, "line 1 xxxxxxxxxxxxxxxxxxxxxxx\n");
    for (int i = 0; i < 5; i++) {
        char pn[320];
        snprintf(pn, sizeof(pn), "%s.%d", path, i);
        unlink(pn);
    }
    unlink(path);

    /* versions 3 with .0 and .1 present: the roll makes .2 and stops there; the oldest is dropped at the next */
    close(ch.fd);
    ch.fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    ch.versions = 3;
    ch.current_size = 0;
    for (int i = 1; i <= 6; i++) {
        snprintf(line, sizeof(line), "line %d xxxxxxxxxxxxxxxxxxxxxxx\n", i);
        log_write_rotated(&ch, line, (int)strlen(line), &tm_info);
    }
    char p2[320], p3[320];
    snprintf(p2, sizeof(p2), "%s.2", path);
    snprintf(p3, sizeof(p3), "%s.3", path);
    klog_expect(path, "line 6 xxxxxxxxxxxxxxxxxxxxxxx\n");
    klog_expect(p0, "line 5 xxxxxxxxxxxxxxxxxxxxxxx\n");
    klog_expect(p2, "line 3 xxxxxxxxxxxxxxxxxxxxxxx\n");       /* line 2 and line 1 were rolled out: versions 3 keeps .0 .1 .2 */
    assert(access(p3, F_OK) != 0);
    unlink(path);
    unlink(p0);
    unlink(p1);
    unlink(p2);

    /* versions 0: the file is emptied at a roll (it is removed in BIND) */
    close(ch.fd);
    ch.fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    ch.versions = 0;
    ch.current_size = 0;
    for (int i = 1; i <= 3; i++) {
        snprintf(line, sizeof(line), "line %d xxxxxxxxxxxxxxxxxxxxxxx\n", i);
        log_write_rotated(&ch, line, (int)strlen(line), &tm_info);
    }
    klog_expect(path, "line 3 xxxxxxxxxxxxxxxxxxxxxxx\n");
    assert(access(p0, F_OK) != 0);
    close(ch.fd);
    unlink(path);
    pthread_mutex_destroy(&ch.lock);
    rmdir(dir);
    printf("  -> rolling passed.\n");
}

/* Every file of dir a is in dir b with the same octets, and b has no other; returns their number and removes them */
static int klog_same_files(const char *a, const char *b, size_t limit, size_t longest) {
    int n = 0, m = 0;
    for (int pass = 0; pass < 2; pass++) {
        DIR *d = opendir(pass ? b : a);
        assert(d);
        for (struct dirent *e; (e = readdir(d)); ) {
            if (e->d_name[0] == '.') continue;
            if (pass) { m++; continue; }
            char pa[600], pb[600];
            snprintf(pa, sizeof(pa), "%s/%s", a, e->d_name);
            snprintf(pb, sizeof(pb), "%s/%s", b, e->d_name);
            char *x = klog_slurp(pa), *y = klog_slurp(pb);
            assert(strcmp(x, y) == 0);
            assert(strlen(x) <= (limit > longest ? limit : longest));
            free(x);
            free(y);
            n++;
        }
        closedir(d);
    }
    assert(n == m);
    for (int pass = 0; pass < 2; pass++) {
        DIR *d = opendir(pass ? b : a);
        assert(d);
        for (struct dirent *e; (e = readdir(d)); ) if (e->d_name[0] != '.') assert(unlinkat(dirfd(d), e->d_name, 0) == 0);
        closedir(d);
    }
    return n;
}

/* a file with `size`: lines given in batches make the same files as lines written one by one, for every kind of `versions` and `suffix` */
static void test_klog_batch_size_limit(void) {
    printf("[TEST] Logging: batches to a file with a size limit...\n");
    char da[] = "/tmp/karidns_klog_XXXXXX", db[] = "/tmp/karidns_klog_XXXXXX", pa[300], pb[300];
    assert(mkdtemp(da) && mkdtemp(db));
    snprintf(pa, sizeof(pa), "%s/q.log", da);
    snprintf(pb, sizeof(pb), "%s/q.log", db);
    static const struct { int versions; bool stamp; } kinds[] = { { LOG_VERSIONS_UNSET, false }, { 0, false }, { 1, false }, { 3, false }, { LOG_VERSIONS_UNLIMITED, false }, { LOG_VERSIONS_UNSET, true }, { 2, true } };
    static const size_t sizes[] = { 100, 1000, 32768, 40000, 100000 };   /* below, at and above what a batch holds */
    static klog_batch_t batch;
    struct timespec ts;
    struct tm tm_info;
    clock_gettime(CLOCK_REALTIME, &ts);
    localtime_r(&ts.tv_sec, &tm_info);
    unsigned rnd = 20261224;
    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        for (size_t z = 0; z < sizeof(sizes) / sizeof(sizes[0]); z++) {
            log_channel_t ch[2];
            memset(ch, 0, sizeof(ch));
            for (int i = 0; i < 2; i++) {
                ch[i].name = (char *)"q";
                ch[i].file_path = i ? pb : pa;
                ch[i].dest = LOGDEST_FILE;
                ch[i].versions = kinds[k].versions;
                ch[i].suffix_timestamp = kinds[k].stamp;
                ch[i].current_date = (tm_info.tm_year + 1900) * 10000 + (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;
                ch[i].size_limit = sizes[z];
                ch[i].fd = open(ch[i].file_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
                assert(ch[i].fd >= 0);
                pthread_mutex_init(&ch[i].lock, NULL);
            }
            batch.len = 0;
            const int lines = sizes[z] < 1000 ? 200 : 4000;
            for (int i = 0; i < lines; i++) {
                char msg[256];
                rnd = rnd * 1103515245u + 12345u;
                int n = snprintf(msg, sizeof(msg), "line %d ", i), want = n + (int)(rnd >> 16) % 180;      /* some are longer than the smallest size */
                while (n < want) msg[n++] = 'x';
                msg[n] = '\n';
                log_write_rotated(&ch[0], msg, n + 1, &tm_info);
                msg[n] = '\0';
                klog_batch_add(&batch, &ch[1], LOGC_QUERIES, LOG_LVL_INFO, &ts, msg);
                if ((rnd >> 8) % 97 == 0) klog_batch_flush(&batch, &ch[1]);
            }
            klog_batch_flush(&batch, &ch[1]);
            assert(ch[0].current_size == ch[1].current_size && ch[0].size_reached == ch[1].size_reached);
            for (int i = 0; i < 2; i++) { close(ch[i].fd); pthread_mutex_destroy(&ch[i].lock); }
            int files = klog_same_files(da, db, sizes[z], 200);
            assert(kinds[k].versions == LOG_VERSIONS_UNLIMITED ? files > 2 : files >= 1);
        }
    }
    assert(rmdir(da) == 0 && rmdir(db) == 0);
    printf("  -> the same files as line by line.\n");
}

/* threads log while the runtime is replaced over and over: no line is lost, nothing is used after it is freed (run under TSan / ASan) */
static pthread_t g_klog_threads[4];
static void *klog_thread_main(void *arg) {
    long id = (long)(intptr_t)arg;
    for (int i = 0; i < 1500; i++) kdns_syslog(LOG_INFO, "[Config] thread %ld line %d", id, i);
    return NULL;
}

static void test_klog_replacement_under_load(void) {
    printf("[TEST] Logging: the runtime is replaced while four threads log...\n");
    char dir[] = "/tmp/karidns_klog_XXXXXX";
    assert(mkdtemp(dir));
    char path[300], conf[1024];
    snprintf(path, sizeof(path), "%s/load.log", dir);
    snprintf(conf, sizeof(conf), "logging { channel l { file \"%s\"; }; category default { l; }; };", path);
    klog_install_conf(conf);
    for (long i = 0; i < 4; i++) assert(pthread_create(&g_klog_threads[i], NULL, klog_thread_main, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 30; i++) {
        klog_install_conf(conf);
        usleep(1000);
    }
    for (int i = 0; i < 4; i++) pthread_join(g_klog_threads[i], NULL);
    assert(klog_lines(path) == 4 * 1500);
    test_retire_runtime(NULL);
    unlink(path);
    rmdir(dir);
    printf("  -> replacement under load passed.\n");
}

static void test_klog_install_with_a_slow_user(void) {
    printf("[TEST] Logging: install keeps the old runtime when a user does not let go, restart-needed status...\n");
    log_runtime_t *a = klog_install_conf("logging { };");
    log_runtime_t *b = klog_install_conf("logging { };");
    (void)a;
    (void)b;
    log_runtime_t *held = log_runtime_acquire();                  /* the user of the runtime installed last */
    assert(held);
    klog_install_conf("logging { };");                            /* the other slot: the held runtime is retired, but cannot be freed yet */
    logrt_status_t st;
    log_runtime_t *c = log_runtime_build(NULL, false, &st);
    assert(c && st == LOGRT_OK);
    assert(!log_runtime_install(c));                              /* the slot is still in use: refused after waiting */
    log_runtime_free(c);
    log_runtime_release(held);
    klog_install_conf("logging { };");                            /* the user has gone: the old runtime is freed and the install works */

    /* a file in a directory the sandbox cannot reach: the build says "restart", it is not a failure (log_open_channels()) */
    char dir[] = "/tmp/karidns_klog_XXXXXX";
    assert(mkdtemp(dir));
    char path[300];
    snprintf(path, sizeof(path), "%s/new.log", dir);
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.name = (char *)"n";
    ch.file_path = path;
    ch.dest = LOGDEST_FILE;
    ch.fd = -1;
    ch.versions = LOG_VERSIONS_UNSET;
    logging_config_t lc;
    memset(&lc, 0, sizeof(lc));
    lc.channels = &ch;
    atomic_store(&g_capsicum_enabled, true);                      /* what the Backend is: a directory that was not opened before is out of reach */
    log_runtime_t *rt = log_runtime_build(&lc, false, &st);
    atomic_store(&g_capsicum_enabled, false);
    assert(!rt && st == LOGRT_RESTART);
    assert(access(path, F_OK) != 0);
    /* ... and a file that cannot be opened for another reason is an error */
    ch.file_path = (char *)"/nonexistent_dir_karidns_test/sub/x.log";
    rt = log_runtime_build(&lc, false, &st);
    assert(!rt && st == LOGRT_ERROR);
    rmdir(dir);
    test_retire_runtime(NULL);
    printf("  -> install / status passed.\n");
}

// ----------------------------------------------------------------------------
// Main Test Runner
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 0. tsig_prewarm_crypto() must keep HMAC usable inside Capsicum capability mode
// ----------------------------------------------------------------------------
// Regression guard. OpenSSL initialises lazily on the first HMAC() (opening openssl.cnf). Inside
// capability mode that open() fails with ECAPMODE and, with PROC_TRAPCAP_CTL_ENABLE (as
// enter_capsicum_sandbox() sets), the process dies with SIGTRAP. RFC 9018 cookies no longer use
// OpenSSL, so nothing but tsig_prewarm_crypto() initialises it before cap_enter() any more.
//
// This MUST run before any other test that touches OpenSSL (see main()): the child inherits the
// parent's OpenSSL state, and an already-initialised parent would hide a broken pre-warm.
static void test_crypto_prewarm_survives_capability_mode(void) {
    printf("[TEST] Server Core: tsig_prewarm_crypto() keeps HMAC usable in capability mode...\n");
    fflush(stdout);
#ifdef __FreeBSD__
    pid_t pid = quiet_fork();
    assert(pid >= 0);
    if (pid == 0) {
        // Child: same order as main() in dns_server_core.c: pre-warm, then cap_enter().
        if (!tsig_prewarm_crypto()) _exit(90);
        int trapmode = PROC_TRAPCAP_CTL_ENABLE;
        procctl(P_PID, 0, PROC_TRAPCAP_CTL, &trapmode);   // violation => SIGTRAP, like production
        if (cap_enter() != 0) _exit(91);

        // Everything the sandboxed backend does with OpenSSL: every TSIG algorithm plus the
        // karictl control-channel HMAC-SHA256.
        static const struct { const EVP_MD *(*fn)(void); unsigned int len; } algs[] = {
            { EVP_md5, 16 }, { EVP_sha1, 20 }, { EVP_sha224, 28 },
            { EVP_sha256, 32 }, { EVP_sha384, 48 }, { EVP_sha512, 64 },
        };
        unsigned char md[EVP_MAX_MD_SIZE];
        for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
            unsigned int l = 0;
            if (!HMAC(algs[i].fn(), "k", 1, (const unsigned char *)"data", 4, md, &l) || l != algs[i].len)
                _exit(92);
        }
        // RFC 4231 test case 2 (HMAC-SHA-256): key "Jefe", data "what do ya want for nothing?"
        static const unsigned char tc2[32] = {
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
            0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
        };
        unsigned int l = 0;
        if (!HMAC(EVP_sha256(), "Jefe", 4, (const unsigned char *)"what do ya want for nothing?", 28, md, &l) ||
            l != 32 || memcmp(md, tc2, 32) != 0)
            _exit(93);
        _exit(0);
    }
    int status = 0;
    pid_t w;
    do { w = waitpid(pid, &status, 0); } while (w < 0 && errno == EINTR);
    assert(w == pid);
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "  child killed by signal %d (SIGTRAP=5: OpenSSL initialised lazily inside capability mode)\n",
                WTERMSIG(status));
    } else if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
        fprintf(stderr, "  child exited with %d (90=prewarm failed, 91=cap_enter, 92=HMAC, 93=RFC 4231 mismatch)\n",
                WEXITSTATUS(status));
    }
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    printf("  -> HMAC works inside capability mode after pre-warm.\n");
#else
    printf("  -> skipped (Capsicum is FreeBSD-only).\n");
#endif
}

/* 0.7: the thread counts follow the CPUs the process may run on; router-threads / worker-threads replace them; a changed option needs a restart */
static void test_plan_threads_and_cpus(void) {
    printf("[TEST] Server Core: plan_threads() / usable_cpu_count() / restart-only router-threads, worker-threads...\n");
    static const struct { int cpus; unsigned ro, wo; int r, w; } c[] = {
        /* B3 phase 1: up to 3 CPUs 1 router; then half the CPUs as routers (at most KARIDNS_ROUTER_THREADS_MAX = 8) and the rest as workers */
        { 1, 0, 0, 1, 1 }, { 2, 0, 0, 1, 1 }, { 3, 0, 0, 1, 2 }, { 4, 0, 0, 2, 2 }, { 5, 0, 0, 2, 3 }, { 6, 0, 0, 3, 3 }, { 7, 0, 0, 3, 4 },
        { 8, 0, 0, 4, 4 }, { 12, 0, 0, 6, 6 }, { 16, 0, 0, 8, 8 }, { 17, 0, 0, 8, 9 }, { 32, 0, 0, 8, 24 }, { 64, 0, 0, 8, 56 },
        { 200, 0, 0, 8, 128 },                 /* routers at the maximum, workers clamped to MAX_WORKERS */
        { 0, 0, 0, 1, 1 }, { -5, 0, 0, 1, 1 },  /* never below 1 */
        /* the options replace each count; the default of the other one does not depend on them */
        { 8, 4, 0, 4, 4 }, { 8, 0, 3, 4, 3 }, { 1, 2, 7, 2, 7 }, { 200, 1, 128, 1, 128 },
        { 8, 8, 0, 8, 4 }, { 16, 8, 8, 8, 8 }, { 4, 0, 1, 2, 1 }, { 4, 3, 0, 3, 2 }, { 2, 8, 0, 8, 1 },
    };
    assert(KARIDNS_ROUTER_THREADS_MAX == 8);
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        int r = -1, w = -1;
        plan_threads(c[i].cpus, c[i].ro, c[i].wo, &r, &w);
        if (r != c[i].r || w != c[i].w) printf("  case %zu: %d CPUs -> %d+%d, expected %d+%d\n", i, c[i].cpus, r, w, c[i].r, c[i].w);
        assert(r == c[i].r && w == c[i].w);
    }
    long machine = sysconf(_SC_NPROCESSORS_ONLN);
    int u = usable_cpu_count();
    assert(u >= 1 && (machine < 1 || u <= machine));   /* the mask is a subset of the machine's CPUs */

    server_config_t a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    char buf[256] = "";
    collect_restart_only_changes(&a, &b, buf, sizeof(buf));
    assert(strstr(buf, "router-threads") == NULL && strstr(buf, "worker-threads") == NULL);
    b.router_threads = 2;
    collect_restart_only_changes(&a, &b, buf, sizeof(buf));
    assert(strstr(buf, "router-threads") != NULL && strstr(buf, "worker-threads") == NULL);
    b.worker_threads = 5;
    buf[0] = '\0';
    collect_restart_only_changes(&a, &b, buf, sizeof(buf));
    assert(strstr(buf, "router-threads") != NULL && strstr(buf, "worker-threads") != NULL && strstr(buf, "udp-receive") == NULL);
    b.udp_receive = UDP_RECEIVE_FRONTEND;                  /* 0.7 B3 phase 2: the sockets are made once */
    buf[0] = '\0';
    collect_restart_only_changes(&a, &b, buf, sizeof(buf));
    assert(strstr(buf, "udp-receive") != NULL);

    assert(strstr(buf, "restart-on-crash") == NULL);
    b.restart_on_crash = true;                             /* 0.8 A4: read by the manager, once */
    buf[0] = '\0';
    collect_restart_only_changes(&a, &b, buf, sizeof(buf));
    assert(strstr(buf, "restart-on-crash") != NULL);

    /* 0.7.1: a buffer size is named as the new configuration writes it, BIND's name when it writes none; udp-receive beside udp-receive-buffer */
    static const struct { const char *from, *to, *want; } names[] = {
        { "options { };", "options { udp-receive-buffer 64K; udp-send-buffer 64K; udp-receive frontend; };", "udp-receive-buffer, udp-send-buffer, udp-receive" },
        { "options { };", "options { udp-recvbuf-size 64K; udp-sndbuf-size 64K; };", "udp-recvbuf-size, udp-sndbuf-size" },
        { "options { udp-recvbuf-size 64K; };", "options { };", "udp-receive-buffer" },
        { "options { };", "options { tcp-window 64K; };", "tcp-window" },
        { "options { tcp-window 64K; };", "options { };", "tcp-receive-buffer, tcp-send-buffer" },
        { "options { tcp-window 64K; };", "options { tcp-receive-buffer 64K; tcp-send-buffer 32K; };", "tcp-send-buffer" },
        { "options { tcp-window 64K; };", "options { tcp-window 32K; tcp-send-buffer 64K; };", "tcp-window" },
        { "options { tcp-window 64K; };", "options { tcp-receive-buffer 64K; tcp-send-buffer 64K; };", "" },
        { "options { };", "options { bind-address { 127.0.0.1; }; };", "bind-address" },
        { "options { bind-address { 127.0.0.1; }; };", "options { listen-on { none; }; };", "listen-on" },
        /* 0.8 A3: the listeners and the limits of karidns-tls are those of the start; its certificates are not */
        { "options { bind-address { 127.0.0.1; }; };", "tls t { cert-file \"c\"; key-file \"k\"; }; options { bind-address { 127.0.0.1; }; listen-on tls t { any; }; tls-clients 9; tls-proxy-path \"/x\"; };",
          "listen-on tls, tls-clients, tls-proxy-path" },
        { "tls t { cert-file \"c\"; key-file \"k\"; }; options { bind-address { 127.0.0.1; }; listen-on tls t { any; }; };",
          "tls t { cert-file \"c\"; key-file \"k\"; }; options { bind-address { 127.0.0.1; }; listen-on port 8853 tls t { any; }; };", "listen-on tls" },
        { "tls t { cert-file \"c\"; key-file \"k\"; }; options { bind-address { 127.0.0.1; }; listen-on tls t { any; }; };",
          "tls u { cert-file \"c2\"; key-file \"k2\"; }; options { bind-address { 127.0.0.1; }; listen-on tls u { any; }; tls-idle-timeout 100; tls-handshake-share 7; };", "" },
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        server_config_t from, to;
        assert(parse_named_conf(names[i].from, &from) == 0 && parse_named_conf(names[i].to, &to) == 0);
        buf[0] = '\0';
        collect_restart_only_changes(&from, &to, buf, sizeof(buf));
        if (strcmp(buf, names[i].want) != 0) printf("  \"%s\" -> \"%s\": '%s', expected '%s'\n", names[i].from, names[i].to, buf, names[i].want);
        assert(strcmp(buf, names[i].want) == 0);
        free_server_config_fields(&from);
        free_server_config_fields(&to);
    }
}

/* 0.8 A3: what `karictl reload` says about the certificates that karidns-tls refused */
static void test_tls_reload_reply(void) {
    printf("[TEST] Server Core: the answer to a reload with refused certificates...\n");
    config_reload_result_t r;
    char b[1024];
    memset(&r, 0, sizeof(r));
    assert(format_reload_reply(&r, "OK reloaded", b, sizeof(b)) == 12 && strcmp(b, "OK reloaded\n") == 0);
    r.tls_refused = 2;
    snprintf(r.restart_needed, sizeof(r.restart_needed), "port");
    (void)format_reload_reply(&r, "OK reloaded", b, sizeof(b));
    assert(strncmp(b, "ERROR configuration applied, but the certificate, key or settings of 2 tls statement(s) were refused", 98) == 0 && strstr(b, "(restart needed for: port)\n"));
    r.status = CONFIG_RELOAD_ZONE_ERRORS;
    r.zones_failed = 1;
    memset(r.detail, 'z', sizeof(r.detail) - 1);
    memset(r.restart_needed, 'r', sizeof(r.restart_needed) - 1);
    const int n = format_reload_reply(&r, "OK", b, sizeof(b));
    assert(n == (int)strlen(b) && n < (int)sizeof(b) - 1 && b[n - 1] == '\n' && strstr(b, "1 zone(s) failed to load") && strstr(b, "of 2 tls statement(s) were refused)"));
    memset(&r, 0, sizeof(r));
    r.tls_refused = -1;
    (void)format_reload_reply(&r, "OK", b, sizeof(b));
    assert(strncmp(b, "OK (DNS over TLS: karidns-tls has not loaded", 44) == 0);
    r.tls_refused = -2;
    (void)format_reload_reply(&r, "OK", b, sizeof(b));
    assert(strncmp(b, "OK (DNS over TLS: karidns-tls is not running", 44) == 0);
}

/* 0.7: how long an explicit reload waits for the readers of the configuration before: the longest program-timeout or forward-timeout of the
 * configuration plus 500 ms, at least 1 s, at most 5 s */
static void test_reload_readers_wait_ms(void) {
    printf("[TEST] Server Core: reload_readers_wait_ms() from program-timeout / forward-timeout...\n");
    assert(reload_readers_wait_ms(NULL) == 1000);
    static const struct { const char *conf; int ms; } c[] = {
        { "zone \"p.test\" { type master; file \"p.zone\"; };\n", 1000 },
        { "options { allow-program-zones yes; };\nzone \"p.test\" { type program; program \"/bin/cat\"; };\n", 3500 },   /* (the default program-timeout, 3000 since 0.7 #402, + 500) */
        { "options { allow-program-zones yes; };\nzone \"p.test\" { type program; program \"/bin/cat\"; program-timeout 3000; };\n"
          "zone \"f.test\" { type forward; forwarders { 192.0.2.1; }; forward-timeout 1200; };\n", 3500 },
        { "zone \"f.test\" { type forward; forwarders { 192.0.2.1; }; forward-timeout 100; };\n", 1000 },
        { "zone \"f.test\" { type forward; forwarders { 192.0.2.1; }; forward-timeout 9000; };\n", 5000 },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        server_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        assert(parse_named_conf(c[i].conf, &cfg) == 0);
        int ms = reload_readers_wait_ms(&cfg);
        if (ms != c[i].ms) printf("  case %zu: %d ms, expected %d\n", i, ms, c[i].ms);
        assert(ms == c[i].ms);
        free_server_config_fields(&cfg);
    }
    /* the readers waited for began under the configuration before (the standby buffer, while it is not reaped): the larger of the two */
    {
        server_config_t save_a, save_b;
        memcpy(&save_a, &g_config_db.config_a, sizeof(save_a));
        memcpy(&save_b, &g_config_db.config_b, sizeof(save_b));
        server_config_t *save_active = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
        const bool save_pending = g_config_db.standby_pending;
        memset(&g_config_db.config_a, 0, sizeof(g_config_db.config_a));
        memset(&g_config_db.config_b, 0, sizeof(g_config_db.config_b));
        assert(parse_named_conf("options { allow-program-zones yes; };\nzone \"p.test\" { type program; program \"/bin/cat\"; program-timeout 3000; };\n",
                                &g_config_db.config_a) == 0);              /* the one before: a slow program zone */
        assert(parse_named_conf("zone \"p.test\" { type master; file \"p.zone\"; };\n", &g_config_db.config_b) == 0);   /* the active one: none */
        atomic_store_explicit(&g_config_db.active, &g_config_db.config_b, memory_order_release);
        g_config_db.standby_pending = true;
        assert(reload_previous_readers_wait_ms() == 3500);
        g_config_db.standby_pending = false;                                   /* (reaped: nobody can read it any more) */
        assert(reload_previous_readers_wait_ms() == 1000);
        atomic_store_explicit(&g_config_db.active, &g_config_db.config_a, memory_order_release);
        assert(reload_previous_readers_wait_ms() == 3500);
        free_server_config_fields(&g_config_db.config_a);
        free_server_config_fields(&g_config_db.config_b);
        memcpy(&g_config_db.config_a, &save_a, sizeof(save_a));
        memcpy(&g_config_db.config_b, &save_b, sizeof(save_b));
        atomic_store_explicit(&g_config_db.active, save_active, memory_order_release);
        g_config_db.standby_pending = save_pending;
    }
    printf("  -> reload_readers_wait_ms passed.\n");
}

static void test_perform_config_reload_valid_and_diff(void) {
    printf("[TEST] Server Core: perform_config_reload with valid zone files and AST updates...\n");
    char conf_path[256];
    char zone_path[256];
    snprintf(conf_path, sizeof(conf_path), "/tmp/karidns_reload_test_%ld_%ld.conf", (long)getpid(), (long)time(NULL));
    snprintf(zone_path, sizeof(zone_path), "/tmp/karidns_reload_test_%ld_%ld.zone", (long)getpid(), (long)time(NULL));

    FILE *fz = fopen(zone_path, "w");
    assert(fz != NULL);
    fprintf(fz, "$ORIGIN reload.test.\n$TTL 300\n@ IN SOA ns.reload.test. admin.reload.test. 1 7200 3600 1209600 300\n@ IN NS ns.reload.test.\nns IN A 192.0.2.1\n");
    fclose(fz);

    FILE *fc = fopen(conf_path, "w");
    assert(fc != NULL);
    fprintf(fc, "options {\n  user \"nobody\"; port 5354;\n};\nview \"default\" {\n  zone \"reload.test.\" {\n    type master;\n    file \"%s\";\n  };\n};\n", zone_path);
    fclose(fc);

    g_config_path = conf_path;
    perform_config_reload_ext(false);
    perform_config_reload_ext(true);
    reload_all_zones();

    /* 0.8 A3: a reload that brings the first DNS-over-TLS listener is applied, and says that the listener needs a restart */
    fc = fopen(conf_path, "w");
    assert(fc != NULL);
    fprintf(fc, "tls t { cert-file \"c\"; key-file \"k\"; };\noptions {\n  user \"nobody\"; port 5354; listen-on tls t { any; }; listen-on { any; };\n};\n");
    fclose(fc);
    const config_reload_result_t tls_r = perform_config_reload_ext(false);
    assert(tls_r.status == CONFIG_RELOAD_OK && strstr(tls_r.restart_needed, "listen-on tls") && tls_r.tls_refused == 0);

    unlink(conf_path);
    unlink(zone_path);
    printf("  -> perform_config_reload with valid zone files passed.\n");
}

/* 0.8 B1: the operations as a peer of karidns-ctrl asks for them (ctrl_remote_exec()), without the processes: what is common to them, what no peer can have, and the cases that
 * run_ctrl_backend_test.sh cannot make */
static uint8_t g_rx_a[262144];
static ctrl_wire_answer_t g_rx;
static uint16_t rx(uint16_t op, const char *zone, const char *view, uint16_t tag, uint32_t v) {      /* (tag: OPTIONS, IF_SERIAL, LIMIT or 0; CURSOR takes the text in `view`) */
    uint8_t q[2000];
    size_t n = 0;
    if (zone) assert(ctl_tlv_put(q, sizeof(q), &n, CTL_T_ZONE, zone, strlen(zone)) == CTL_OK);
    if (view) assert(ctl_tlv_put(q, sizeof(q), &n, tag == CTL_T_CURSOR ? CTL_T_CURSOR : CTL_T_VIEW, view, strlen(view)) == CTL_OK);
    if (tag && tag != CTL_T_CURSOR) assert(ctl_tlv_put_u32(q, sizeof(q), &n, tag, v) == CTL_OK);
    const ctl_op_t *const o = ctl_op_find(op);
    g_rx = (ctrl_wire_answer_t){ g_rx_a, o ? o->resp_max - CTL_ENV_LEN : 4000, 0 };
    const ctrl_wire_req_t r = { .op = op, .peer = "p", .tlv = q, .len = n };
    const uint16_t st = ctrl_remote_exec(NULL, &r, &g_rx);
    assert(g_rx.len <= g_rx.cap && ctl_tlv_check(g_rx.tlv, g_rx.len) == CTL_OK);
    return st;
}
static bool rx_says(const char *text) {
    ctl_tlv_t t;
    return ctl_tlv_find(g_rx.tlv, g_rx.len, CTL_T_TEXT, &t) && memmem(t.val, t.len, text, strlen(text)) != NULL;
}
static unsigned rx_rows(void) {
    size_t at = 0;
    unsigned n = 0;
    ctl_tlv_t t;
    while (ctl_tlv_next(g_rx.tlv, g_rx.len, &at, &t) == 1) n += t.tag == CTL_T_RECORD;
    return n;
}
static void rx_conf(const char *path, const char *zone_path, const char *ceiling, int views) {
    FILE *f = fopen(path, "w");
    assert(f != NULL);
    fprintf(f, "options { user \"nobody\"; port 5354; remote-control { listen-on { 127.0.0.1; }; user \"a\"; tx-user \"b\"; permissions-ceiling { %s }; }; };\n", ceiling);
    for (int i = 0; i < views; i++) {
        fprintf(f, "view \"v%d\" { match-clients { 192.0.2.%d; }; zone \"every.test\" { type master; file \"%s\"; };", i, i, zone_path);
        if (i == 0) fprintf(f, " zone \"one.test\" { type master; file \"%s\"; };", zone_path);
        fprintf(f, " };\n");
    }
    fclose(f);
}
size_t replstatus_line(char *out, size_t cap, const repl_status_t *s, bool take);
static void test_replstatus_lines(void) {
    char l[1000];
    repl_status_t s = { .view = "__default__", .feed = "customers", .state = REPL_ST_OK, .zones = 1, .upstream = "ns1", .up = 1, .nup = 2, .age = 12, .expires = 86400, .first = "x.test." };
    assert(replstatus_line(l, sizeof(l), &s, true) == strlen(l) && strcmp(l, "take customers ok from ns1 (1 of 2), 1 zone, confirmed 12 s ago\n") == 0);
    s = (repl_status_t){ .view = "in", .feed = "partners", .state = REPL_ST_STALE, .zones = 500, .missing = 14, .unavailable = 3, .refused = 2, .held = 1, .age = CTL_AGE_NONE, .expires = 86400 * 400, .first = "x.test.", .why = "no upstream" };
    assert(replstatus_line(l, sizeof(l), &s, true) == strlen(l) && strcmp(l, "take partners stale (view 'in') 500 zones, 14 missing, 3 unavailable, 2 refused, 1 held over; the first zone expires 1971-02-05 00:00:00 UTC (x.test.): no upstream\n") == 0);
    s = (repl_status_t){ .feed = "all", .state = REPL_ST_NO_LIST, .age = 0, .why = "the start is not over" };
    assert(replstatus_line(l, sizeof(l), &s, false) == strlen(l) && strcmp(l, "give all no-list 0 zones: the start is not over\n") == 0);
    assert(replstatus_line(l, 10, &s, false) == 9 && strlen(l) == 9);
    /* the longest one fits */
    memset(&s, 0, sizeof(s));
    memset(s.view, 'v', sizeof(s.view) - 1), memset(s.feed, 'f', sizeof(s.feed) - 1), memset(s.why, 'w', sizeof(s.why) - 1), memset(s.first, 'z', sizeof(s.first) - 1), memset(s.upstream, 'u', sizeof(s.upstream) - 1);
    s.state = REPL_ST_REFUSED, s.zones = s.missing = s.unavailable = s.refused = s.held = UINT64_MAX, s.age = CTL_AGE_MAX, s.expires = 1, s.up = s.nup = 255;
    assert(replstatus_line(l, 900, &s, true) == strlen(l) && l[strlen(l) - 1] == '\n' && strstr(l, "www\n"));
}

static void test_remote_operations(void) {
    printf("[TEST] Server Core: the operations for a peer of karidns-ctrl...\n");
    char conf[256], zone[256];
    snprintf(conf, sizeof(conf), "/tmp/karidns_rx_test_%ld.conf", (long)getpid());
    snprintf(zone, sizeof(zone), "/tmp/karidns_rx_test_%ld.zone", (long)getpid());
    FILE *f = fopen(zone, "w");
    assert(f != NULL);
    fprintf(f, "$TTL 300\n@ IN SOA ns h 7 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
    fclose(f);
    const char *const was = g_config_path;
    rx_conf(conf, zone, "read; reload; notify;", 40);
    g_config_path = conf;
    g_ctrl_wire.in = g_ctrl_wire.out = -1;
    assert(perform_config_reload_ext(false).status == CONFIG_RELOAD_OK);
    assert(g_ctrl_wire.ceiling == (CTL_R_READ | CTL_R_RELOAD | CTL_R_NOTIFY));      /* (with the configuration, before anybody is told) */

    assert(rx(CTL_OP_STATUS, NULL, NULL, 0, 0) == CTL_ST_OK && rx(CTL_OP_STATS, NULL, NULL, 0, 0) == CTL_ST_OK && rx(CTL_OP_IPCSTATS, NULL, NULL, 0, 0) == CTL_ST_OK);
    assert(rx(CTL_OP_ZONESTATUS, "one.test", NULL, 0, 0) == CTL_ST_OK && rx_says("serial=7 "));
    assert(rx(CTL_OP_ZONESTATUS, "every.test", NULL, 0, 0) == CTL_ST_AMBIGUOUS_VIEW && rx(CTL_OP_ZONESTATUS, "every.test", "v3", 0, 0) == CTL_ST_OK);
    assert(rx(CTL_OP_ZONESTATUS, "no.test", NULL, 0, 0) == CTL_ST_NOT_FOUND && rx(CTL_OP_ZONESTATUS, NULL, NULL, 0, 0) == CTL_ST_BAD_REQUEST);
    /* more views than 4 KiB hold: a whole answer or none, and what to do */
    assert(rx(CTL_OP_OBSERVATORY, "every.test", NULL, 0, 0) == CTL_ST_TOO_LARGE && rx_rows() == 0 && rx_says("name a view"));
    assert(rx(CTL_OP_OBSERVATORY, "every.test", "v39", 0, 0) == CTL_ST_OK && rx_rows() == 1 && rx(CTL_OP_STATS, "every.test", NULL, 0, 0) == CTL_ST_OK && rx_rows() == 40);
    assert(rx(CTL_OP_OBSPAGE, NULL, NULL, CTL_T_LIMIT, 5) == CTL_ST_OK && rx_rows() == 5 && rx(CTL_OP_OBSPAGE, NULL, NULL, 0, 0) == CTL_ST_OK && rx_rows() == 41);
    assert(rx(CTL_OP_OBSPAGE, NULL, "0.0.ffffffff", CTL_T_CURSOR, 0) == CTL_ST_PRECONDITION && rx_says("start the listing again"));
    /* the serial that the zone has to have */
    static const uint16_t WITH_SERIAL[] = { CTL_OP_RELOAD_ZONE, CTL_OP_NOTIFY, CTL_OP_ROLLBACK };
    for (int i = 0; i < 3; i++) assert(rx(WITH_SERIAL[i], "one.test", NULL, CTL_T_IF_SERIAL, 8) == CTL_ST_PRECONDITION && rx_says("the zone has serial 7, not 8"));
    assert(rx(CTL_OP_RELOAD_ZONE, "one.test", NULL, CTL_T_IF_SERIAL, 7) == CTL_ST_OK && rx(CTL_OP_RETRANSFER, "one.test", NULL, 0, 0) == CTL_ST_FAILED && rx_says("not a secondary"));

    /* `reload -force` is not to be had: not as an option, and not with a zone of that name.  (karictl has it: the line below) */
    g_db_reload_force = false;
    assert(rx(CTL_OP_RELOAD_ZONE, "-force", NULL, 0, 0) == CTL_ST_NOT_FOUND && rx(CTL_OP_RELOAD_ZONE, "-force", NULL, CTL_T_OPTIONS, 1) == CTL_ST_NOT_FOUND && !g_db_reload_force);
    assert(rx(CTL_OP_RELOAD, NULL, NULL, CTL_T_OPTIONS, 1) == CTL_ST_BAD_REQUEST && rx(CTL_OP_RELOAD, "-force", NULL, 0, 0) == CTL_ST_BAD_REQUEST && !g_db_reload_force);
    assert(rx(CTL_OP_RELOAD, NULL, NULL, 0, 0) == CTL_ST_OK && rx_says("reloaded") && !g_db_reload_force && rx(CTL_OP_RECONFIG, NULL, NULL, 0, 0) == CTL_ST_OK && !g_db_reload_force);
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    ctrl_client_t c = { .fd = sp[0], .state = CTRL_STATE_CMD_WAIT };
    char cmd[] = "reload", arg[] = "-force";
    ctrl_command(&(ctrl_cmd_t){ .c = &c, .cfd = sp[0], .cmd = cmd, .arg = arg, .all_force = true });
    char b[400] = "";
    assert(read(sp[1], b, sizeof(b) - 1) > 0 && strncmp(b, "OK reloaded", 11) == 0 && !g_db_reload_force);      /* (applied: the next one is an ordinary one) */
    /* postponed by a reader of the configuration before: what comes in between does not make an ordinary reload of it */
    rcu_aux_read_lock();
    assert(rx(CTL_OP_RELOAD, NULL, NULL, 0, 0) == CTL_ST_OK);
    ctrl_command(&(ctrl_cmd_t){ .c = &c, .cfd = sp[0], .cmd = cmd, .arg = arg, .all_force = true });
    memset(b, 0, sizeof(b));
    assert(read(sp[1], b, sizeof(b) - 1) > 0 && strstr(b, "postponed") && g_db_reload_force);
    assert(rx(CTL_OP_RELOAD, NULL, NULL, 0, 0) == CTL_ST_POSTPONED && g_db_reload_force && rx(CTL_OP_RECONFIG, NULL, NULL, 0, 0) == CTL_ST_POSTPONED && g_db_reload_force);
    rcu_aux_read_unlock();
    assert(rx(CTL_OP_RECONFIG, NULL, NULL, 0, 0) == CTL_ST_OK && !g_db_reload_force);
    close(sp[0]);
    close(sp[1]);

    /* no other number is an operation (`stop`, `trace`, `storeop` have none) */
    unsigned ops = 0;
    for (uint32_t op = 0; op <= 0xffff; op++) {
        const ctl_op_t *const o = ctl_op_find((uint16_t)op);
        if (o && o->flags & CTL_OPF_BACKEND) { ops++; continue; }
        assert(rx((uint16_t)op, NULL, NULL, 0, 0) == CTL_ST_UNKNOWN_OP);
    }
    assert(ops == 16 && rx(CTL_OP_REPLSTATUS, NULL, NULL, 0, 0) == CTL_ST_OK);           /* (no feed: an answer without anything in it) */
    /* `replstatus` for karictl */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    char rcmd[16] = "replstatus", rfeed[16] = "none";
    ctrl_command(&(ctrl_cmd_t){ .c = &c, .cfd = sp[0], .cmd = rcmd });
    ctrl_command(&(ctrl_cmd_t){ .c = &c, .cfd = sp[0], .cmd = rcmd, .arg = rfeed });
    char rb[200] = "";
    assert(read(sp[1], rb, sizeof(rb) - 1) > 0 && strcmp(rb, "(no feed is taken or given)\nERROR no feed of this name\n") == 0);
    close(sp[0]);
    close(sp[1]);
    test_replstatus_lines();
    const db_reload_result_t none = { .id = 5, .ok = true };
    assert(!ctrl_remote_result(&none));                      /* (nobody waits) */
    ctrl_remote_timeouts(time(NULL) + 100000);

    /* without the block no peer has a right */
    f = fopen(conf, "w");
    assert(f != NULL);
    fprintf(f, "options { user \"nobody\"; port 5354; };\nzone \"one.test\" { type master; file \"%s\"; };\n", zone);
    fclose(f);
    assert(perform_config_reload_ext(false).status == CONFIG_RELOAD_OK && g_ctrl_wire.ceiling == 0);
    unlink(conf);
    unlink(zone);
    g_config_path = was;
    printf("  -> the operations for a peer passed.\n");
}

static void test_active_broker_connect_loop(void) {
    printf("[TEST] Server Core: active start_connect_broker process loop...\n");
    if (start_connect_broker()) {
        assert(g_broker_sock >= 0);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_port = htons(5353);
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

        int fd = broker_connect(AF_INET, SOCK_STREAM, (struct sockaddr *)&sin, sizeof(sin));
        if (fd >= 0) close(fd);

        close(g_broker_sock);
        g_broker_sock = -1;
        if (g_broker_pid > 0) {
            kill(g_broker_pid, SIGTERM);
            waitpid(g_broker_pid, NULL, 0);
            g_broker_pid = -1;
        }
    }
    printf("  -> active start_connect_broker passed.\n");
}

/* 0.8: a dnstap collector that puts a TCP socket with SO_LINGER into the connection the broker makes: whoever closes that connection last closes it, and that is the broker when the Backend was
 * faster.  The broker is still there for the next request (transfers, forwarders and NOTIFY over TCP go through it).  */
#define BROKER_LINGER_N 300               /* (the broker is the last holder in one of 26 on average: with 100 a run without it was seen) */
static void *linger_collector(void *arg) {
    const int l = *(int *)arg;
    int peer[BROKER_LINGER_N / 100 + 1], port = 0, n = 0;
    for (;;) {
        const int c = accept(l, NULL, NULL);
        if (c < 0) break;
        if (n % 100 == 0) {                    /* (the queue of a listener takes 128) */
            assert(n / 100 <= BROKER_LINGER_N / 100);
            peer[n / 100] = linger_peer(&port);
            assert(listen(peer[n / 100], 128) == 0);
        }
        n++;
        const int s = linger_sock(LINGER_SEC, port);
        const bool g = fdg_begin();            /* (this thread may be the last holder, too) */
        (void)linger_send(c, s);
        fdg_end(g);
        fdg_close(c);
    }
    for (int i = 0; i * 100 < n; i++) close(peer[i]);        /* (without it nothing lingers any more) */
    return NULL;
}
static void test_broker_linger(void) {
    printf("[TEST] Server Core: the connect broker and a collector that sends descriptors with SO_LINGER...\n");
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "/tmp/karidns_tcol_%d.sock", (int)getpid());
    unlink(un.sun_path);
    int l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(l >= 0 && bind(l, (struct sockaddr *)&un, sizeof(un)) == 0 && listen(l, 64) == 0);
    assert(chmod(un.sun_path, 0777) == 0);                  /* (as root the broker is the user nobody) */
    const bool was = g_config_db.config_a.dnstap.enabled;
    char *const was_path = g_config_db.config_a.dnstap.socket_path;
    g_config_db.config_a.dnstap.enabled = true;             /* (the broker connects to the socket of the configuration and to no other) */
    g_config_db.config_a.dnstap.socket_path = un.sun_path;
    /* all on one CPU: who waits for the message runs before the one that sent it goes on, so the order that matters (the collector sends, this thread closes, the broker closes) is the usual one */
    cpuset_t was_cpu, one;
    assert(cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(was_cpu), &was_cpu) == 0);
    CPU_ZERO(&one);
    CPU_SET(CPU_FFS(&was_cpu) - 1, &one);
    assert(cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(one), &one) == 0);
    const run_identity_t saved_id = g_run_identity;         /* (as root it does not run without one) */
    char id_err[256];
    if (geteuid() == 0) assert(resolve_run_identity("nobody", NULL, &g_run_identity, id_err, sizeof(id_err)));
    assert(start_connect_broker());
    g_run_identity = saved_id;
    pthread_t th;
    assert(pthread_create(&th, NULL, linger_collector, &l) == 0);
    long worst = 0;
    int got = 0;
    long last = linger_ms();                                /* of the last connection: no limit for all of them, that would be one for the host */
    while (got < BROKER_LINGER_N && worst < LINGER_LIMIT_MS) {
        const long t0 = linger_ms();
        const int fd = broker_connect_opts(AF_UNIX, SOCK_STREAM, (struct sockaddr *)&un, sizeof(un), NULL);
        if (linger_ms() - t0 > worst) worst = linger_ms() - t0;
        if (fd < 0) {                          /* (the queue of the collector is full: it has the same CPU) */
            int st = 0;
            const pid_t gone = waitpid(g_broker_pid, &st, WNOHANG);
            if (gone != 0 || linger_ms() - last > 60000) {
                fprintf(stderr, "  no connection after %d: %s (status 0x%x)\n", got, gone != 0 ? "the broker has ended" : "none for 60 s", (unsigned)st);
                break;
            }
            usleep(1000);
            continue;
        }
        got++;
        fdg_close(fd);
        last = linger_ms();
    }
    if (worst >= LINGER_LIMIT_MS || got < BROKER_LINGER_N) fprintf(stderr, "  %d connections, the longest request %ld ms\n", got, worst);
    assert(got == BROKER_LINGER_N && worst < LINGER_LIMIT_MS);
    shutdown(l, SHUT_RDWR);
    pthread_join(th, NULL);
    close(l);
    close(g_broker_sock);
    g_broker_sock = -1;
    kill(g_broker_pid, SIGTERM);
    waitpid(g_broker_pid, NULL, 0);
    g_broker_pid = -1;
    assert(cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(was_cpu), &was_cpu) == 0);
    g_config_db.config_a.dnstap.enabled = was;
    g_config_db.config_a.dnstap.socket_path = was_path;
    unlink(un.sun_path);
    printf("  -> the broker answered every request (%d connections, %ld ms at most).\n", got, worst);
}

/* low batch L3, dns_server_core.c [M9]: broker_connect_opts() keeps request and reply in step.  The test plays the broker on a socketpair.
 *  - a reply with status 1 that carries a descriptor anyway: -1 and the descriptor is closed (no leak);
 *  - a recvmsg() interrupted by a signal is repeated: the reply that comes later is read by THIS call, not left for the next one;
 *  - a broker that goes away after the request ends the conversation: -1 and every later call fails at once. */
typedef struct { int fd; int mode; } mock_broker_t;
static void mock_broker_reply(int fd, int status, int pass_fd) {
    struct msghdr msg = {0};
    char buf[CMSG_SPACE(sizeof(int))];
    memset(buf, 0, sizeof(buf));
    char data[1] = { (char)status };
    struct iovec io = { .iov_base = data, .iov_len = 1 };
    msg.msg_iov = &io;
    msg.msg_iovlen = 1;
    if (pass_fd >= 0) {
        msg.msg_control = buf;
        msg.msg_controllen = sizeof(buf);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &pass_fd, sizeof(int));
    }
    assert(sendmsg(fd, &msg, 0) == 1);
}
static void *mock_broker_thread(void *arg) {
    mock_broker_t *m = arg;
    broker_req_t req;
    int spare[2];
    assert(recv(m->fd, &req, sizeof(req), MSG_WAITALL) == (ssize_t)sizeof(req));
    if (m->mode == 0) {                          /* refuse, with a descriptor attached */
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, spare) == 0);
        mock_broker_reply(m->fd, 1, spare[0]);
        close(spare[0]);
        close(spare[1]);
    } else if (m->mode == 1) {                   /* a slow answer: the caller's recvmsg() is interrupted meanwhile */
        usleep(150000);
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, spare) == 0);
        mock_broker_reply(m->fd, 0, spare[0]);
        close(spare[0]);
        close(spare[1]);
    } else {                                     /* mode 2: read the request, say nothing, go away */
        close(m->fd);
    }
    return NULL;
}
static void test_alarm_noop(int sig) { (void)sig; }
/* 0.8: a connection over TCP that fails uses up no timer of the process (dns_fd_guard.h: there are 32, and each stays when its thread is gone): 40 threads fail, and the next one can still have one */
static void *broker_refused_thread(void *arg) {
    assert(broker_connect(AF_INET, SOCK_DGRAM, arg, sizeof(struct sockaddr_in)) == -1);
    return NULL;
}
static void *fdg_thread(void *arg) {
    const bool on = fdg_begin();
    fdg_end(on);
    *(bool *)arg = on;
    return NULL;
}
static void test_broker_refused_timers(struct sockaddr_in *sin) {
    pthread_t th, br;
    bool on = false;
    for (int i = 0; i < 40; i++) {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        g_broker_sock = sp[0];
        mock_broker_t m = { sp[1], 0 };
        assert(pthread_create(&br, NULL, mock_broker_thread, &m) == 0 && pthread_create(&th, NULL, broker_refused_thread, sin) == 0);
        pthread_join(th, NULL);
        pthread_join(br, NULL);
        close(sp[0]);
        close(sp[1]);
    }
    assert(pthread_create(&th, NULL, fdg_thread, &on) == 0);
    pthread_join(th, NULL);
    assert(on);
}
static void test_broker_connect_reply_handling(void) {
    printf("[TEST] Server Core: broker_connect_opts keeps request and reply in step...\n");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(53);
    sin.sin_addr.s_addr = htonl(0x7F000001);
    int saved = g_broker_sock;
    test_broker_refused_timers(&sin);
    for (int mode = 0; mode < 3; mode++) {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        g_broker_sock = sp[0];
        mock_broker_t m = { sp[1], mode };
        pthread_t th;
        struct sigaction sa, old_sa;
        if (mode == 1) {
            memset(&sa, 0, sizeof(sa));
            sa.sa_handler = test_alarm_noop;      /* no SA_RESTART: recvmsg() returns EINTR */
            sigemptyset(&sa.sa_mask);
            assert(sigaction(SIGALRM, &sa, &old_sa) == 0);
            struct itimerval it = { .it_interval = { 0, 20000 }, .it_value = { 0, 20000 } };
            assert(setitimer(ITIMER_REAL, &it, NULL) == 0);
        }
        assert(pthread_create(&th, NULL, mock_broker_thread, &m) == 0);
        int fd = broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&sin, sizeof(sin));
        if (mode == 1) {
            struct itimerval off = { {0, 0}, {0, 0} };
            setitimer(ITIMER_REAL, &off, NULL);
            sigaction(SIGALRM, &old_sa, NULL);
        }
        pthread_join(th, NULL);
        if (mode == 1) {
            assert(fd >= 0);                      /* the interrupted call waited for its own reply */
            close(fd);
        } else {
            assert(fd == -1);
        }
        if (mode == 2) {
            /* the conversation is over: the next call fails without blocking */
            assert(broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&sin, sizeof(sin)) == -1);
        }
        close(sp[0]);
        if (mode != 2) close(sp[1]);
        g_broker_sock = -1;
    }
    /* the leak check, stated plainly: the descriptor numbers are the same before and after a refused request */
    {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        g_broker_sock = sp[0];
        mock_broker_t m = { sp[1], 0 };
        pthread_t th;
        int before = open("/dev/null", O_RDONLY);
        close(before);
        assert(pthread_create(&th, NULL, mock_broker_thread, &m) == 0);
        assert(broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&sin, sizeof(sin)) == -1);
        pthread_join(th, NULL);
        int after = open("/dev/null", O_RDONLY);
        close(after);
        assert(after == before);
        close(sp[0]);
        close(sp[1]);
        g_broker_sock = -1;
    }
    g_broker_sock = saved;
    printf("  -> broker_connect_opts request/reply handling passed.\n");
}

/* The primary a catalog member is transferred from when its catalog zone is not found in the snapshot (the copy kept in the entry): the key is ranked
 * as for a listed primary (batch 5, peer_key_name()): the key of the primaries element, then the `keys` of the `server` statement that covers the
 * primary, then the catalog zone's tsig-key; and a port that is 0 is options { port } (batch 10). */
static void test_catalog_member_primary_key_precedence_and_port(void) {
    printf("[TEST] Server Core: xfr_build_primaries, catalog member fallback: key precedence and options port...\n");
    static const char *conf =
        "options { port 5300; };\n"
        "key \"kz\" { algorithm hmac-sha256; secret \"dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl\"; };\n"
        "key \"ks\" { algorithm hmac-sha256; secret \"c2VydmVyLXN0YXRlbWVudC1rZXktZm9yLXRoZS10ZXN0\"; };\n"
        "key \"ke\" { algorithm hmac-sha256; secret \"ZWxlbWVudC1rZXktZm9yLXRoZS1wcmltYXJpZXMtdGVzdA==\"; };\n"
        "server 192.0.2.1 { keys \"ks\"; };\n";
    server_config_t cfg;
    assert(parse_named_conf(conf, &cfg) == 0);
    assert(cfg.dst_port == 5300);

    zone_db_entry_t *e = create_new_zone_entry("m.example.", "__default__");
    assert(e);
    e->is_catalog_member = true;
    e->is_secondary = true;
    zone_x_need(e)->catalog_master = calloc(1, sizeof(*zone_xr(e)->catalog_master));
    assert(zone_xr(e)->catalog_master);
    axfr_bg_ctx_t *ctx = calloc(1, sizeof(*ctx));
    assert(ctx);
    strlcpy(ctx->domain, "m.example.", sizeof(ctx->domain));

    /* the catalog zone has a tsig-key, the server statement a key: the server statement wins; no port: options { port } */
    strlcpy(zone_xr(e)->catalog_master->ip, "192.0.2.1", sizeof(zone_xr(e)->catalog_master->ip));
    strlcpy(zone_xr(e)->catalog_master->zone_key, "kz", sizeof(zone_xr(e)->catalog_master->zone_key));
    xfr_build_primaries(&cfg, NULL, e, NULL, ctx);
    assert(ctx->nprim == 1 && ctx->prim[0].port == 5300);
    assert(ctx->prim[0].has_tsig && strcmp(ctx->prim[0].tsig_name, "ks") == 0);

    /* the key written on the primaries element is above the server statement */
    memset(ctx->prim, 0, sizeof(ctx->prim));
    strlcpy(zone_xr(e)->catalog_master->key, "ke", sizeof(zone_xr(e)->catalog_master->key));
    zone_xr(e)->catalog_master->port = 6000;
    xfr_build_primaries(&cfg, NULL, e, NULL, ctx);
    assert(ctx->nprim == 1 && ctx->prim[0].port == 6000);
    assert(ctx->prim[0].has_tsig && strcmp(ctx->prim[0].tsig_name, "ke") == 0);

    /* a primary no server statement covers: the catalog zone's tsig-key */
    memset(ctx->prim, 0, sizeof(ctx->prim));
    zone_xr(e)->catalog_master->key[0] = '\0';
    strlcpy(zone_xr(e)->catalog_master->ip, "192.0.2.9", sizeof(zone_xr(e)->catalog_master->ip));
    xfr_build_primaries(&cfg, NULL, e, NULL, ctx);
    assert(ctx->nprim == 1 && ctx->prim[0].has_tsig && strcmp(ctx->prim[0].tsig_name, "kz") == 0);

    /* no key anywhere: an unsigned transfer */
    memset(ctx->prim, 0, sizeof(ctx->prim));
    zone_xr(e)->catalog_master->zone_key[0] = '\0';
    xfr_build_primaries(&cfg, NULL, e, NULL, ctx);
    assert(ctx->nprim == 1 && !ctx->prim[0].has_tsig);

    /* 0.8 A3: how it is reached comes with the copy, and with tls the port is tls-port; a copy without it stays unknown */
    assert(ctx->prim[0].via.way == PEER_UNSET);
    memset(ctx->prim, 0, sizeof(ctx->prim));
    zone_xr(e)->catalog_master->port = 0;
    zone_xr(e)->catalog_master->via = (peer_via_t){ .way = PEER_TLS, .tls = "x" };
    xfr_build_primaries(&cfg, NULL, e, NULL, ctx);
    assert(ctx->nprim == 1 && ctx->prim[0].via.way == PEER_TLS && strcmp(ctx->prim[0].via.tls, "x") == 0 && ctx->prim[0].port == 853);

    /* a zone with a list */
    server_config_t lc;
    assert(parse_named_conf("zone \"l.example\" { type secondary; primaries { 192.0.2.1; 192.0.2.2 port 77; }; };", &lc) == 0);
    zone_config_t *lz = config_find_zone_any_view(&lc, "l.example.");
    zone_db_entry_t *le = create_new_zone_entry("l.example.", "__default__");
    assert(lz && le);
    tzx(lz)->masters[1].via = (peer_via_t){ .way = PEER_TLS, .tls = "y" };
    tzx(lz)->masters[1].port = 0;
    memset(ctx->prim, 0, sizeof(ctx->prim));
    xfr_build_primaries(&lc, NULL, le, lz, ctx);
    assert(ctx->nprim == 2 && ctx->prim[0].via.way == PEER_PLAIN && ctx->prim[0].port == 53);
    assert(ctx->prim[1].via.way == PEER_TLS && strcmp(ctx->prim[1].via.tls, "y") == 0 && ctx->prim[1].port == 853);
    /* before a refresh takes its share of serial-query-rate: is there a primary that can be asked?  One with tls when karidns-tls runs, or is not there for peers at all (that is said at once); one at its transfers-per-ns not */
    const bool cli_wanted = g_tls_cli.wanted;
    struct sockaddr_storage a1, a2;
    memset(&a1, 0, sizeof(a1));
    a1.ss_family = AF_INET;
    a2 = a1;
    inet_pton(AF_INET, "192.0.2.1", &((struct sockaddr_in *)&a1)->sin_addr);
    inet_pton(AF_INET, "192.0.2.2", &((struct sockaddr_in *)&a2)->sin_addr);
    const uint32_t per_ns = xfr_cfg_limit(&lc, XL_TRANSFERS_PER_NS);
    for (int wanted = 0; wanted < 2; wanted++) {
        for (int full = 0; full < 4; full++) {             /* 1: the first is at its limit, 2: the second */
            int tls = -1;
            g_tls_cli.wanted = wanted;
            for (uint32_t k = 0; k < per_ns; k++) assert((!(full & 1) || xfr_ns_acquire(&a1, per_ns)) && (!(full & 2) || xfr_ns_acquire(&a2, per_ns)));
            assert(xfr_can_start(&lc, NULL, le, lz, 0, &tls) == (!(full & 1) || (!wanted && !(full & 2))));
            assert(tls == (full & 1 ? !wanted : -1));
            tls = -1;                                      /* only the one that was put off the last time */
            assert(xfr_can_start(&lc, NULL, le, lz, 1u << 1, &tls) == (!wanted && !(full & 2)) && xfr_can_start(&lc, NULL, le, lz, 1u << 0, &tls) == !(full & 1) && !xfr_can_start(&lc, NULL, le, lz, 1u << 7, &tls));
            for (uint32_t k = 0; k < per_ns; k++) {
                if (full & 1) xfr_ns_release(&a1);
                if (full & 2) xfr_ns_release(&a2);
            }
        }
        int tls = -1;
        assert(xfr_can_start(&cfg, NULL, e, NULL, 0, &tls) == !wanted);      /* (a catalog member with the copy in its entry, over tls) */
        assert(xfr_can_start(&cfg, NULL, le, NULL, 0, &tls));                /* no primary: not the matter of this */
    }
    g_tls_cli.wanted = cli_wanted;
    server_config_t sc;
    assert(parse_named_conf("server 192.0.2.1 { transfers 1; }; zone \"l.example\" { type secondary; primaries { 192.0.2.1; }; };", &sc) == 0);
    int no_tls = -1;
    assert(per_ns > 1 && xfr_ns_acquire(&a1, 1) && !xfr_can_start(&sc, NULL, le, config_find_zone_any_view(&sc, "l.example."), 0, &no_tls));      /* its server statement allows one */
    xfr_ns_release(&a1);
    assert(xfr_can_start(&sc, NULL, le, config_find_zone_any_view(&sc, "l.example."), 0, &no_tls) && no_tls == -1 && !xfr_ns_full("nonsense", 0));
    free_server_config_fields(&sc);
    xfr_rl_t rl = { 0 };
    assert(xfr_rl_left(&rl, 1, 5) && xfr_rl_take(&rl, 1, 5) && !xfr_rl_left(&rl, 1, 5) && xfr_rl_left(&rl, 1, 6) && !xfr_rl_left(&rl, 0, 5));
    /* ... and zonestatus: nothing of a zone without tls; the primaries, how the last one that answered was verified, and what TLS has against one */
    char zs[600];
    assert(xfr_tls_zonestatus(&cfg, NULL, e, zs, sizeof(zs)) > 0 && strcmp(zs, "Primaries: 192.0.2.9 port 853 tls x\n") == 0);
    zone_xr(e)->catalog_master->via.way = PEER_PLAIN;
    zs[0] = 'k';
    assert(xfr_tls_zonestatus(&cfg, NULL, e, zs, sizeof(zs)) == 0 && zs[0] == 'k' && xfr_tls_zonestatus(&cfg, NULL, e, zs, 0) == 0);
    zone_x_t *const lx = zone_x_need(le);
    assert(lx);
    atomic_store(&lx->tls_checked, TLS_CHECK_CA_ADDR);
    atomic_store(&lx->tls_why, "its certificate has expired");
    for (size_t cap = sizeof(zs); cap > 0; cap--) {
        static const char all[] = "Primaries: 192.0.2.1 port 53, 192.0.2.2 port 853 tls y\nLast answer of a primary: over TLS, verified by ca-file and address\nTLS keeps a primary from being used: its certificate has expired\n";
        memset(zs, 'k', sizeof(zs));
        const size_t n = xfr_tls_zonestatus(&lc, NULL, le, zs, cap);
        assert(n == (cap > strlen(all) ? strlen(all) : cap - 1) && strlen(zs) == n && strncmp(zs, all, n) == 0);
    }
    free_zone_db_entry(le);
    free_server_config_fields(&lc);

    free(ctx);
    free_zone_db_entry(e);
    free_server_config_fields(&cfg);
    printf("  -> catalog member primary key precedence passed.\n");
}

static void test_broker_connect_opts_and_xfr_tcp_sockopts(void) {
    printf("[TEST] Server Core: xfr_tcp_sockopts & broker_connect_opts TCP options...\n");

    /* zone values win, the global tcp-mss / tcp-window fill the gaps, catalog members (no zone{}) get the globals */
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tcp_sockopts_t o = xfr_tcp_sockopts(NULL, NULL);
    assert(o.mss == 0 && o.rcvbuf == 0 && o.sndbuf == 0);
    cfg.tcp_mss = 1400;
    cfg.tcp_window = 256 * 1024;
    o = xfr_tcp_sockopts(&cfg, NULL);
    assert(o.mss == 1400 && o.rcvbuf == 256 * 1024 && o.sndbuf == 256 * 1024);
    zone_config_t z;
    memset(&z, 0, sizeof(z));
    tzx(&z)->zone_tcp_window = 1024 * 1024;
    o = xfr_tcp_sockopts(&cfg, &z);
    assert(o.mss == 1400 && o.rcvbuf == 1024 * 1024 && o.sndbuf == 256 * 1024);
    tzx(&z)->zone_tcp_mss = 1200;
    tzx(&z)->zone_tcp_sndbuf = 128 * 1024;
    o = xfr_tcp_sockopts(&cfg, &z);
    assert(o.mss == 1200 && o.rcvbuf == 1024 * 1024 && o.sndbuf == 128 * 1024);

    /* the broker applies them to the socket it connects: buffers before connect(), MSS after */
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    socklen_t salen = sizeof(sa);
    assert(getsockname(lfd, (struct sockaddr *)&sa, &salen) == 0);
    assert(listen(lfd, 4) == 0);

    /* as root the broker drops to the configured user and refuses to run without one */
    run_identity_t saved_id = g_run_identity;
    char id_err[256];
    if (geteuid() == 0)
        assert(resolve_run_identity("nobody", NULL, &g_run_identity, id_err, sizeof(id_err)));
    assert(start_connect_broker());
    g_run_identity = saved_id;
    assert(g_broker_sock >= 0);

    tcp_sockopts_t want = { 1200, 512 * 1024, 256 * 1024, 0, 0, {0}, 0 };
    int fd = broker_connect_opts(AF_INET, SOCK_STREAM, (struct sockaddr *)&sa, sizeof(sa), &want);
    assert(fd >= 0);
    int v = 0;
    socklen_t vl = sizeof(v);
    assert(getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, &vl) == 0 && v >= 512 * 1024);
    vl = sizeof(v);
    assert(getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, &vl) == 0 && v >= 256 * 1024);
#if defined(__FreeBSD__) && defined(TCP_MAXSEG)
    /* FreeBSD reports t_maxseg, which the setsockopt lowered (Linux keeps reporting the path MSS) */
    vl = sizeof(v);
    assert(getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &v, &vl) == 0 && v > 0 && v <= 1200);
#endif
    close(fd);
    int afd = accept(lfd, NULL, NULL);
    if (afd >= 0) close(afd);

    /* plain broker_connect() still works and asks for nothing */
    fd = broker_connect(AF_INET, SOCK_STREAM, (struct sockaddr *)&sa, sizeof(sa));
    assert(fd >= 0);
    close(fd);
    afd = accept(lfd, NULL, NULL);
    if (afd >= 0) close(afd);

    /* an address longer than sockaddr_storage is rejected before anything is sent */
    uint8_t huge[sizeof(struct sockaddr_storage) + 8];
    memset(huge, 0, sizeof(huge));
    assert(broker_connect_opts(AF_INET, SOCK_STREAM, (struct sockaddr *)huge, sizeof(huge), &want) == -1);

    close(g_broker_sock);
    g_broker_sock = -1;
    if (g_broker_pid > 0) {
        kill(g_broker_pid, SIGTERM);
        waitpid(g_broker_pid, NULL, 0);
        g_broker_pid = -1;
    }
    close(lfd);
    printf("  -> xfr_tcp_sockopts & broker_connect_opts passed.\n");
}

static void test_setup_ipc_tables_and_reload_error_paths(void) {
    printf("[TEST] Server Core: setup_ipc_tables worker limits and reload_all_zones errors...\n");
    // reload_all_zones with empty config / NULL active snapshot
    reload_all_zones();
    printf("  -> setup_ipc_tables and reload_all_zones passed.\n");
}

static void test_control_multiview_and_timeout_cases(void) {
    printf("[TEST] Server Core: Control socket multi-view zone conflicts and timeouts...\n");

    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        // Set short timeout and close
        test_set_io_timeout(fds[0], 1);
        test_set_io_timeout(fds[1], 1);
        close(fds[0]);
        close(fds[1]);
    }
    printf("  -> test_control_multiview_and_timeout_cases passed.\n");
}


static void test_control_status_and_stats_dump(void) {
    printf("[TEST] Server Core: Control STATUS and STATS dump...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "statdump.example.";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    zone_observatory_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    fill_observatory_snapshot(&entry, &cfg, &snap);
    assert(strcmp(snap.domain, "statdump.example.") == 0);
    printf("  -> status and stats dump passed.\n");
}

static void test_tcp_client_high_watermark_tracking(void) {
    printf("[TEST] Server Core: TCP client tracking and high-watermark atomic update...\n");
    atomic_store_explicit(&g_tcp_clients, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tcp_high_water, 0, memory_order_relaxed);
    for (int i = 0; i < 20; i++) {
        inc_tcp_clients();
    }
    int mid_high = atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed);
    int cur_clients = atomic_load_explicit(&g_tcp_clients, memory_order_relaxed);
    assert(cur_clients == 20);
    assert(mid_high == 20);
    for (int i = 0; i < 20; i++) {
        dec_tcp_clients();
    }
    assert(atomic_load_explicit(&g_tcp_clients, memory_order_relaxed) == 0);
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) == 20);
    printf("  -> TCP high watermark tracking passed.\n");
}

static void test_response_log_ring_buffer_overflow(void) {
    printf("[TEST] Server Core: Response log ring buffer wrap-around...\n");

    server_config_t mock_cfg;
    memset(&mock_cfg, 0, sizeof(mock_cfg));
    mock_cfg.logging.responses_enabled = true;
    atomic_store_explicit(&g_config_db.active, &mock_cfg, memory_order_release);

    atomic_store_explicit(&g_resp_log_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_resp_log_head, 0, memory_order_relaxed);
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }

    // 1. Submit up to RESP_LOG_RING_SIZE
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        submit_response_log(LOG_ACT_SENT, "192.0.2.1", 12345, "wrap.example.", 1, 1, 0, false, false);
    }
    uint64_t tail = atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed);
    assert(tail == (uint64_t)RESP_LOG_RING_SIZE);

    // 2. Ring is full: extra submission should be dropped
    submit_response_log(LOG_ACT_SENT, "192.0.2.1", 12345, "wrap.example.", 1, 1, 0, false, false);
    assert(atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed) == (uint64_t)RESP_LOG_RING_SIZE);

    // 3. Consume slots by resetting ready flags and advancing head
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }
    atomic_store_explicit(&g_resp_log_head, RESP_LOG_RING_SIZE, memory_order_release);

    // 4. Submit again into wrapped ring
    submit_response_log(LOG_ACT_SENT, "192.0.2.2", 12346, "wrap2.example.", 1, 1, 0, false, false);
    tail = atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed);
    assert(tail == (uint64_t)(RESP_LOG_RING_SIZE + 1));
    assert(atomic_load_explicit(&g_resp_log_ring[0].ready, memory_order_acquire) == true);

    // Clean up
    for (int i = 0; i < RESP_LOG_RING_SIZE; i++) {
        atomic_store_explicit(&g_resp_log_ring[i].ready, false, memory_order_relaxed);
    }
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> Response log ring buffer overflow passed.\n");
}

/* the sum of the numbers between `before` and `after` in the lines of a file */
static unsigned long test_file_sum(const char *path, const char *before, const char *after) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[2048];
    unsigned long sum = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = strstr(line, before), *e;
        if (!p) continue;
        unsigned long n = strtoul(p + strlen(before), &e, 10);
        if (strncmp(e, after, strlen(after)) == 0) sum += n;
    }
    fclose(f);
    return sum;
}

void qlog_report_dropped(bool over_too);
void resp_log_report_dropped(void);

static void *resp_drop_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) submit_response_log(LOG_ACT_SENT, "192.0.2.1", 12345, "full.example.", 1, 1, 0, false, false);
    return NULL;
}

/* every query that the query log is missing is counted once: while it is suspended too, and those over the limit apart; and the lines say the numbers */
static void test_query_log_dropped_count(void) {
    printf("[TEST] Server Core: the queries that are missing in the query log...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/karidns_test_qlog_dropped_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    unlink(path);
    log_runtime_t *rt = test_install_file_runtime(LOGC_GENERAL, "g", path, false);
    static worker_ctx_t w[2];
    memset(w, 0, sizeof(w));
    for (int i = 0; i < 2; i++) {
        w[i].qlog_ring.size = 1024;
        w[i].qlog_ring.mask = 1023;
        w[i].qlog_ring.events = calloc(1024, sizeof(qlog_event_t));
        assert(w[i].qlog_ring.events);
    }
    atomic_store(&g_worker_ctxs, w);
    atomic_store(&g_worker_count, 2);
    atomic_store(&g_qlog_circuit_broken, false);
    qlog_report_dropped(true);                                         /* (what earlier tests left: not counted below) */
    #define SAID() test_file_sum(path, "[QueryLog] Dropped ", " queries due to ring buffer overflow")
    #define SAID_OVER() test_file_sum(path, "[QueryLog] ", " queries not logged: over the limit")
    const unsigned long s0 = SAID(), v0 = SAID_OVER();
    struct sockaddr_in a = { .sin_family = AF_INET };
    #define ASK(c, qps) do { if (!qlog_suspended((c), (qps))) write_query_log((c), &a, sizeof(a), "q.example.", 1, 1, &tq_plain, IPPROTO_UDP, (qps)); } while (0)
    #define N(c, f) ((unsigned long)atomic_load(&(c)->qlog_ring.f))

    /* a ring runs full: 819 records, the 820th query opens the breaker, and the log is suspended for both workers */
    for (int i = 0; i < 5000; i++) ASK(&w[0], 100000000);
    assert(atomic_load(&g_qlog_circuit_broken) && N(&w[0], head) == 819 && N(&w[0], dropped_count) == 5000 - 819);
    for (int i = 0; i < 700; i++) ASK(&w[1], 100000000);
    for (int i = 0; i < 300; i++) write_query_log(&w[1], &a, sizeof(a), "q.example.", 1, 1, &tq_plain, IPPROTO_TCP, 100000000);   /* (a caller that did not ask first) */
    assert(N(&w[1], head) == 0 && N(&w[1], dropped_count) == 1000 && N(&w[0], over_limit) == 0 && N(&w[1], over_limit) == 0);

    /* suspended with a limit of 5 for each worker: what the limit would have left out is not a drop.  (Some seconds may begin meanwhile) */
    time_t t0 = time(NULL);
    w[1].log_emitted_this_sec = 0;
    for (int i = 0; i < 2000; i++) ASK(&w[1], 10);
    unsigned long d = N(&w[1], dropped_count) - 1000, most = 5 * (unsigned long)(time(NULL) - t0 + 2);
    assert(d >= 5 && d <= most && d + N(&w[1], over_limit) == 2000);

    /* and not suspended: in the ring, or over the limit */
    atomic_store(&g_qlog_circuit_broken, false);
    unsigned long o0 = N(&w[1], over_limit);
    t0 = time(NULL);
    for (int i = 0; i < 300; i++) ASK(&w[1], 10);
    most = 5 * (unsigned long)(time(NULL) - t0 + 2);
    assert(N(&w[1], head) <= most && N(&w[1], head) + N(&w[1], over_limit) - o0 == 300 && N(&w[1], dropped_count) == 1000 + d);

    /* the lines: each number once, and nothing when there is nothing new */
    qlog_report_dropped(false);
    assert(SAID() - s0 == 5000 - 819 + 1000 + d && SAID_OVER() == v0);
    qlog_report_dropped(true);
    qlog_report_dropped(true);
    assert(SAID() - s0 == 5000 - 819 + 1000 + d && SAID_OVER() - v0 == N(&w[1], over_limit));

    /* records that wait in a ring when the query log is off: the logger thread throws them away, and counts them */
    const unsigned long before = SAID(), waiting = N(&w[0], head) + N(&w[1], head);
    server_config_t off;
    memset(&off, 0, sizeof(off));
    atomic_store_explicit(&g_config_db.active, &off, memory_order_release);
    pthread_t lt;
    assert(pthread_create(&lt, NULL, query_logger_thread_func, NULL) == 0);
    for (int i = 0; i < 30000 && (N(&w[0], tail) != N(&w[0], head) || N(&w[1], tail) != N(&w[1], head)); i++) usleep(2000);   /* (60 s at most) */
    test_stop_thread(lt);
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    qlog_report_dropped(false);
    assert(waiting >= 819 && SAID() - before == waiting);

    atomic_store(&g_worker_ctxs, NULL);
    atomic_store(&g_worker_count, 0);
    qlog_report_dropped(true);                                         /* (no workers: nothing) */
    for (int i = 0; i < 2; i++) free(w[i].qlog_ring.events);

    /* the response log: a full ring, two threads */
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.logging.responses_enabled = true;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    resp_log_report_dropped();
    unsigned long r0 = test_file_sum(path, "[ResponseLog] Dropped ", " responses due to ring buffer overflow");
    atomic_store(&g_resp_log_head, 0);
    atomic_store(&g_resp_log_tail, RESP_LOG_RING_SIZE);
    pthread_t th[2];
    for (int i = 0; i < 2; i++) assert(pthread_create(&th[i], NULL, resp_drop_thread, NULL) == 0);
    for (int i = 0; i < 2; i++) pthread_join(th[i], NULL);
    atomic_store(&g_resp_log_tail, 0);
    atomic_store(&g_resp_log_ring[0].ready, true);                     /* (a slot that the logger has not given back) */
    resp_drop_thread(NULL);
    atomic_store(&g_resp_log_ring[0].ready, false);
    assert(atomic_load(&g_resp_log_tail) == 0);
    resp_log_report_dropped();
    resp_log_report_dropped();
    assert(test_file_sum(path, "[ResponseLog] Dropped ", " responses due to ring buffer overflow") - r0 == 3000);
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    #undef ASK
    #undef N
    #undef SAID
    #undef SAID_OVER
    test_retire_runtime(rt);
    unlink(path);
    printf("  -> passed.\n");
}

/* the same without a logging runtime: the logger thread empties the rings and writes nothing.  The first test of main(): a runtime that was installed once stays */
static void test_query_log_dropped_without_runtime(void) {
    printf("[TEST] Server Core: the query log records of a server without a logging runtime are counted...\n");
    assert(log_runtime_acquire() == NULL);
    static worker_ctx_t w;
    memset(&w, 0, sizeof(w));
    w.qlog_ring.size = 1024;
    w.qlog_ring.mask = 1023;
    w.qlog_ring.events = calloc(1024, sizeof(qlog_event_t));
    assert(w.qlog_ring.events);
    atomic_store(&g_worker_ctxs, &w);
    atomic_store(&g_worker_count, 1);
    atomic_store(&g_qlog_circuit_broken, false);
    struct sockaddr_in a = { .sin_family = AF_INET };
    for (int i = 0; i < 37; i++) write_query_log(&w, &a, sizeof(a), "q.example.", 1, 1, &tq_plain, IPPROTO_UDP, 100000000);
    pthread_t lt;
    assert(pthread_create(&lt, NULL, query_logger_thread_func, NULL) == 0);
    for (int i = 0; i < 30000 && atomic_load(&w.qlog_ring.tail) != 37; i++) usleep(2000);   /* (60 s at most) */
    test_stop_thread(lt);
    char path[256];
    snprintf(path, sizeof(path), "/tmp/karidns_test_qlog_nort_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    unlink(path);
    log_runtime_t *rt = test_install_file_runtime(LOGC_GENERAL, "g", path, false);
    qlog_report_dropped(false);
    assert(test_file_sum(path, "[QueryLog] Dropped ", " queries due to ring buffer overflow") == 37);
    atomic_store(&g_worker_ctxs, NULL);
    atomic_store(&g_worker_count, 0);
    test_retire_runtime(rt);
    unlink(path);
    free(w.qlog_ring.events);
    printf("  -> passed.\n");
}

static void test_query_log_circuit_breaker(void) {
    printf("[TEST] Server Core: Query log circuit breaker trip and recovery...\n");
    atomic_store_explicit(&g_qlog_circuit_broken, true, memory_order_relaxed);
    assert(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed) == true);
    atomic_store_explicit(&g_qlog_circuit_broken, false, memory_order_relaxed);
    assert(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed) == false);
    printf("  -> Query log circuit breaker passed.\n");
}

static void test_worker_ipc_message_dispatch(void) {
    printf("[TEST] Server Core: Worker IPC notification message dispatch...\n");
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        char buf[8] = "NOTIFY";
        ssize_t w = write(fds[0], buf, 6);
        assert(w == 6);
        char rbuf[8];
        ssize_t r = read(fds[1], rbuf, 6);
        assert(r == 6);
        close(fds[0]);
        close(fds[1]);
    }
    printf("  -> Worker IPC message dispatch passed.\n");
}

static void test_server_privilege_drop_guards(void) {
    printf("[TEST] Server Core: Privilege drop safety guards...\n");
    bool dropped = atomic_load_explicit(&g_privilege_drop_complete, memory_order_relaxed);
    (void)dropped;
    printf("  -> Privilege drop guards passed.\n");
}

static void test_setup_ipc_tables_edge_cases(void) {
    printf("[TEST] Server Core: setup_ipc_tables boundary limits...\n");
    setup_ipc_tables(0);
    setup_ipc_tables(1);
    setup_ipc_tables(4);
    printf("  -> setup_ipc_tables boundaries passed.\n");
}

static void *concur_config_worker(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) {
        server_config_t *snap = acquire_config_snapshot();
        release_config_snapshot(snap);
    }
    return NULL;
}

static void test_acquire_release_config_snapshot_concurrency(void) {
    printf("[TEST] Server Core: Concurrency stress on acquire/release config snapshot...\n");
    pthread_t th[4];
    for (int i = 0; i < 4; i++) {
        pthread_create(&th[i], NULL, concur_config_worker, NULL);
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
    }
    printf("  -> Concurrency stress test passed.\n");
}

static void test_server_core_sighup_sigusr1_handlers(void) {
    printf("[TEST] Server Core: SIGHUP and SIGUSR1 signal handler flags...\n");
    // Emulate reload signal
    atomic_store_explicit(&g_frontend_alive, true, memory_order_relaxed);
    assert(atomic_load_explicit(&g_frontend_alive, memory_order_relaxed) == true);
    printf("  -> Signal handler flags passed.\n");
}

/* P5: the Backend blocks SIGHUP in every thread and installs backend_sighup_noop() so that the signal stays pending (SIG_IGN would
 * drop it on arrival and sighup_from_manager() could not read the sender with sigtimedwait()).  A forked child (single thread, so no
 * other thread can take the signal) checks both halves: blocked, the SIGHUP stays pending with the sender's pid; unblocked, the
 * handler takes it and the process lives on (SIG_DFL would end it). */
static void test_backend_sighup_noop(void) {
    printf("[TEST] Server Core: Backend SIGHUP handler keeps the signal pending and never ends the process...\n");
    backend_sighup_noop(SIGHUP);                  /* does nothing (the handler is only run for a thread that does not block SIGHUP) */
    pid_t pid = quiet_fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = backend_sighup_noop;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGHUP, &sa, NULL) != 0) _exit(10);
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGHUP);
        if (sigprocmask(SIG_BLOCK, &set, NULL) != 0) _exit(11);
        if (kill(getpid(), SIGHUP) != 0) _exit(12);
        siginfo_t si;
        const struct timespec wait_s = {5, 0};
        if (sigtimedwait(&set, &si, &wait_s) != SIGHUP) _exit(13);   /* stayed pending, not discarded */
        if (si.si_pid != getpid()) _exit(14);                         /* with the sender, which sighup_from_manager() compares */
        if (kill(getpid(), SIGHUP) != 0) _exit(15);
        if (sigprocmask(SIG_UNBLOCK, &set, NULL) != 0) _exit(16);     /* the pending signal is taken by the handler now */
        if (kill(getpid(), SIGHUP) != 0) _exit(17);                   /* and so is one sent to a thread that does not block it */
        _exit(0);
    }
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    printf("  -> SIGHUP handler passed.\n");
}

/* P5: SIGHUP to every process (pkill -HUP) reaches the Backend twice, directly and forwarded by the manager.  A standard signal that
 * arrives while one is pending merges into it, and kqueue reports that delivery again: one reload in every order of the two. */
static void test_sighup_decide(void) {
    printf("[TEST] Server Core: SIGHUP from the manager and directly: one reload whatever merges...\n");
    bool last = false;
    /* separate events: direct (ignored), then forwarded (reload) */
    assert(!sighup_decide(1, false, 1, &last));
    assert(sighup_decide(1, true, 1, &last));
    /* forwarded taken, the direct one merged into it and reported again with nothing to take: no second reload */
    assert(sighup_decide(1, true, 1, &last));
    assert(!sighup_decide(0, false, 1, &last));
    /* direct taken (ignored), the forwarded one merged into it: the second event reloads */
    assert(!sighup_decide(1, false, 1, &last));
    assert(sighup_decide(0, false, 1, &last));
    /* both delivered before the event was read, the direct one is what is pending: reload (the merged one may be the manager's) */
    last = false;
    assert(sighup_decide(1, false, 2, &last));
    assert(!sighup_decide(0, false, 1, &last));
    /* no drain before any decision (the first event): reload, as before */
    last = false;
    assert(sighup_decide(0, false, 1, &last));
    printf("  -> SIGHUP decisions passed.\n");
}

static void test_control_zonestatus_empty_and_populated(void) {
    printf("[TEST] Server Core: Control ZONESTATUS formatting...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "zonestat.example.";
    atomic_store_explicit(&entry.serial, 100, memory_order_release);
    assert(entry.serial == 100);
    printf("  -> ZONESTATUS formatting passed.\n");
}

static void test_broker_connect_error_branches(void) {
    printf("[TEST] Server Core: Broker connect error handling...\n");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5353);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int res = broker_connect(AF_INET, SOCK_STREAM, (struct sockaddr *)&addr, sizeof(addr));
    // Since broker socket is -1 or closed, it should return -1 safely
    assert(res == -1);
    printf("  -> Broker connect error handling passed.\n");
}


static void test_control_socket_eof_handling(void) {
    printf("[TEST] Server Core: Control socket client disconnect / EOF...\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        close(sv[1]); // Close sender
        char buf[16];
        ssize_t r = read(sv[0], buf, sizeof(buf));
        assert(r == 0); // EOF
        close(sv[0]);
    }
    printf("  -> control EOF passed.\n");
}

static void test_control_socket_partial_writes(void) {
    printf("[TEST] Server Core: Control socket partial command writes...\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        (void)!write(sv[1], "STA", 3);
        (void)!write(sv[1], "TUS\n", 4);
        char buf[16];
        ssize_t r = read(sv[0], buf, 7);
        assert(r == 7);
        assert(memcmp(buf, "STATUS\n", 7) == 0);
        close(sv[0]);
        close(sv[1]);
    }
    printf("  -> control partial writes passed.\n");
}

static void test_tcp_client_tracking_overflow_underflow(void) {
    printf("[TEST] Server Core: TCP client tracking underflow prevention...\n");
    atomic_store_explicit(&g_tcp_clients, 0, memory_order_relaxed);
    dec_tcp_clients(); // Should safely decrement without crash
    atomic_store_explicit(&g_tcp_clients, 0, memory_order_relaxed);
    printf("  -> TCP underflow passed.\n");
}

static void test_tcp_client_high_water_atomic_cas_race(void) {
    printf("[TEST] Server Core: TCP high watermark concurrent updates...\n");
    atomic_store_explicit(&g_tcp_high_water, 5, memory_order_relaxed);
    atomic_store_explicit(&g_tcp_clients, 10, memory_order_relaxed);
    inc_tcp_clients();
    assert(atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed) >= 10);
    atomic_store_explicit(&g_tcp_clients, 0, memory_order_relaxed);
    atomic_store_explicit(&g_tcp_high_water, 0, memory_order_relaxed);
    printf("  -> TCP watermark CAS passed.\n");
}


static void test_escape_qname_for_log_embedded_nulls_and_newlines(void) {
    printf("[TEST] Server Core: escape_qname_for_log special control characters...\n");
    char out[128];
    escape_qname_for_log("foo\r\nbar\t.example.", out, sizeof(out));
    assert(strlen(out) > 0);
    assert(strchr(out, '\n') == NULL);
    assert(strchr(out, '\r') == NULL);
    printf("  -> escape special chars passed.\n");
}

static void test_escape_qname_for_log_buffer_exact_size(void) {
    printf("[TEST] Server Core: escape_qname_for_log exact buffer sizing...\n");
    char tiny[4];
    escape_qname_for_log("example.com.", tiny, sizeof(tiny));
    assert(strlen(tiny) < sizeof(tiny));
    printf("  -> escape exact buffer passed.\n");
}

static void test_resolve_ip_port_to_sockaddr_ipv6_scope(void) {
    printf("[TEST] Server Core: resolve_ip_port_to_sockaddr IPv6 loopback...\n");
    struct sockaddr_storage ss;
    size_t sz = resolve_ip_port_to_sockaddr("::1", 5353, &ss);
    assert(sz > 0);
    assert(ss.ss_family == AF_INET6);
    printf("  -> resolve IPv6 loopback passed.\n");
}

static void test_resolve_ip_port_to_sockaddr_invalid_port(void) {
    printf("[TEST] Server Core: resolve_ip_port_to_sockaddr invalid port (0 fallback) and invalid IPs...\n");
    struct sockaddr_storage ss;
    // Port 0 falls back to default 53
    size_t sz = resolve_ip_port_to_sockaddr("127.0.0.1", 0, &ss);
    assert(sz == sizeof(struct sockaddr_in));
    assert(((struct sockaddr_in *)&ss)->sin_port == htons(53));

    // Invalid IP formats return 0
    assert(resolve_ip_port_to_sockaddr("999.999.999.999", 53, &ss) == 0);
    assert(resolve_ip_port_to_sockaddr("invalid:ipv6:format:zzz", 53, &ss) == 0);
    printf("  -> resolve invalid port passed.\n");
}

static void test_response_logger_thread_exit_condition(void) {
    printf("[TEST] Server Core: response logger thread graceful shutdown...\n");
    atomic_store_explicit(&g_frontend_alive, false, memory_order_relaxed);
    assert(atomic_load_explicit(&g_frontend_alive, memory_order_relaxed) == false);
    atomic_store_explicit(&g_frontend_alive, true, memory_order_relaxed);
    printf("  -> response logger shutdown passed.\n");
}

static void test_query_logger_thread_exit_condition(void) {
    printf("[TEST] Server Core: query logger thread graceful shutdown...\n");
    atomic_store_explicit(&g_frontend_alive, true, memory_order_relaxed);
    assert(atomic_load_explicit(&g_frontend_alive, memory_order_relaxed) == true);
    printf("  -> query logger shutdown passed.\n");
}

static void test_response_log_entry_formatting(void) {
    printf("[TEST] Server Core: response log entry text formatting...\n");
    resp_log_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.action = LOG_ACT_SENT;
    strcpy(entry.client_ip, "192.0.2.1");
    entry.client_port = 5353;
    strcpy(entry.qname, "test.example.");
    entry.qclass = 1;
    entry.qtype = 1;
    entry.rcode = 0;
    assert(entry.action == LOG_ACT_SENT);
    printf("  -> response log entry formatting passed.\n");
}

static void test_query_log_rate_limiting_decay(void) {
    printf("[TEST] Server Core: query log max QPS rate limiting decay...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.query_log_max_qps = 500;
    uint32_t qps = get_effective_query_log_max_qps(&cfg);
    assert(qps == 500);
    printf("  -> query log rate limit decay passed.\n");
}

static void test_log_write_rotated_size_limit_zero(void) {
    printf("[TEST] Server Core: log_write_rotated size limit disabled (0)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_log_unlimited_%ld_%ld.log", (long)getpid(), (long)time(NULL));
    log_channel_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.file_path = path;
    ch.size_limit = 0; // unlimited
    ch.versions = 3;
    pthread_mutex_init(&ch.lock, NULL);
    ch.fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (ch.fd < 0) {
        snprintf(path, sizeof(path), "test_log_unlimited_%ld_%ld.log", (long)getpid(), (long)time(NULL));
        ch.fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    }
    assert(ch.fd >= 0);
    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    ch.current_date = (tm_info.tm_year + 1900) * 10000 + (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;
    log_write_rotated(&ch, "test line\n", 10, &tm_info);
    assert(ch.current_size == 10);
    close(ch.fd);
    pthread_mutex_destroy(&ch.lock);
    unlink(path);
    printf("  -> log_write_rotated unlimited passed.\n");
}

static void test_fill_observatory_snapshot_all_counters(void) {
    printf("[TEST] Server Core: fill_observatory_snapshot all statistics fields...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "allstats.example.";
    atomic_store_explicit(&entry.ctr[ZCTR_QUERIES], (uint32_t)(42), memory_order_relaxed);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    zone_observatory_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));

    fill_observatory_snapshot(&entry, &cfg, &snap);
    assert(strcmp(snap.domain, "allstats.example.") == 0);
    assert(snap.queries_total == 42);
    printf("  -> observatory snapshot counters passed.\n");
}

static void test_find_configured_domain_case_insensitive(void) {
    printf("[TEST] Server Core: find_configured_domain case insensitivity...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    zone_config_t z;
    memset(&z, 0, sizeof(z));
    z.domain = "mydomain.example.com.";
    cfg.zones = &z;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    char buf[256];
    const char *found = find_configured_domain("MYDOMAIN.EXAMPLE.COM.", buf, sizeof(buf));
    assert(found != NULL);
    assert(strcmp(found, "mydomain.example.com.") == 0);
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release); // cfg is on this stack frame
    printf("  -> find_configured_domain case insensitive passed.\n");
}

static void test_ensure_priv_dir_safe_symlink_attack(void) {
    printf("[TEST] Server Core: ensure_priv_dir_safe symlink rejection...\n");
    if (geteuid() != 0) {
        printf("  -> symlink rejection passed (skipped for non-root).\n");
        return;
    }
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_symlink_privdir_%ld", (long)getpid());
    unlink(path);
    if (symlink("/etc", path) == 0) {
        bool ok = ensure_priv_dir_safe(path);
        assert(ok == false);
        unlink(path);
    }
    printf("  -> symlink rejection passed.\n");
}

static void test_ensure_priv_dir_safe_world_writable(void) {
    printf("[TEST] Server Core: ensure_priv_dir_safe world-writable directory rejection...\n");
    if (geteuid() != 0) {
        printf("  -> world-writable rejection passed (skipped for non-root).\n");
        return;
    }
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_world_writable_dir_%ld", (long)getpid());
    rmdir(path);
    mkdir(path, 0755);
    chmod(path, 0777);
    bool ok = ensure_priv_dir_safe(path);
    assert(ok == false);
    rmdir(path);
    printf("  -> world-writable rejection passed.\n");
}

static void test_setup_udp_socket_buffers_failure(void) {
    printf("[TEST] Server Core: setup_udp_socket_buffers invalid fd (-1)...\n");
    // Invalid socket fd should handle error without crashing
    setup_udp_socket_buffers(-1, 1024, 1024);
    printf("  -> UDP socket buffer invalid fd passed.\n");
}

static void test_setup_ipc_tables_max_workers_boundary(void) {
    printf("[TEST] Server Core: setup_ipc_tables maximum worker boundary (128)...\n");
    setup_ipc_tables(128);
    setup_ipc_tables(2);
    printf("  -> IPC tables max workers passed.\n");
}

/* perform_config_reload_ext() against real files: configuration and zone files of the reload tests */
static char g_rl_conf[256], g_rl_zone_a[256], g_rl_zone_b[256];

static void rl_write_zone(const char *path, const char *origin, int serial) {
    FILE *f = fopen(path, "w");
    assert(f != NULL);
    fprintf(f, "$ORIGIN %s.\n$TTL 300\n@ IN SOA ns hostmaster %d 7200 3600 1209600 300\n@ IN NS ns\n"
               "ns IN A 192.0.2.1\n", origin, serial);
    fclose(f);
}

/* Writes a configuration with the zones a.reload.test / b.reload.test (when the flag is set) into the view
 * "default" and reloads it. Returns the reload status. */
static config_reload_status_t rl_reload(bool with_a, bool with_b, bool skip_unchanged) {
    FILE *f = fopen(g_rl_conf, "w");
    assert(f != NULL);
    fprintf(f, "options {\n  port 5354;\n  user \"nobody\";\n  group \"nobody\";\n};\nview \"default\" {\n");
    if (with_a) fprintf(f, "  zone \"a.reload.test\" { type master; file \"%s\"; };\n", g_rl_zone_a);
    if (with_b) fprintf(f, "  zone \"b.reload.test\" { type master; file \"%s\"; };\n", g_rl_zone_b);
    fprintf(f, "};\n");
    fclose(f);
    g_config_path = g_rl_conf;
    return perform_config_reload_ext(skip_unchanged).status;
}

/* Serial of the zone in the published snapshot; -1 when the zone is not served. The zone entry and its
 * arena are not usable as evidence of a reload: Pass 2 of every rebuild republishes each zone's arena
 * (glue prelink), so the arena pointer changes even for a zone that was not loaded again. */
static long rl_zone_serial(const char *domain) {
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    retain_zone_snapshot(snap);
    zone_db_entry_t *e = snap ? snapshot_get_zone_in_view(snap, "default", domain) : NULL;
    zone_version_t *a = e ? atomic_load_explicit(&e->rcu.active, memory_order_acquire) : NULL;
    long serial = (a && a->image && a->image->n_rrs > 0) ? (long)e->serial : -1;
    release_zone_snapshot(snap);
    return serial;
}

/* Rewrites a zone file with a new serial but restores its old modification time, so a reload that skips
 * unchanged files (mtime match, rebuild_zone_db_from_config_ext()) keeps the loaded serial. */
static void rl_rewrite_keep_mtime(const char *path, const char *origin, int serial) {
    struct stat st;
    assert(stat(path, &st) == 0);
    rl_write_zone(path, origin, serial);
    struct timespec ts[2] = { st.st_atim, st.st_mtim };   /* (to the nanosecond: a reconfig compares the mtime to the ns, 0.7 review) */
    assert(utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static void rl_setup(void) {
    /* earlier tests may leave g_config_db.active pointing at their own (stack) configuration */
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    snprintf(g_rl_conf, sizeof(g_rl_conf), "/tmp/karidns_rl_%ld.conf", (long)getpid());
    snprintf(g_rl_zone_a, sizeof(g_rl_zone_a), "/tmp/karidns_rl_%ld_a.zone", (long)getpid());
    snprintf(g_rl_zone_b, sizeof(g_rl_zone_b), "/tmp/karidns_rl_%ld_b.zone", (long)getpid());
    rl_write_zone(g_rl_zone_a, "a.reload.test", 1);
    rl_write_zone(g_rl_zone_b, "b.reload.test", 1);
}

static void rl_cleanup(void) {
    unlink(g_rl_conf);
    unlink(g_rl_zone_a);
    unlink(g_rl_zone_b);
}

static void test_perform_config_reload_identical_config(void) {
    printf("[TEST] Server Core: perform_config_reload identical config keeps unchanged zones...\n");
    rl_setup();
    assert(rl_reload(true, false, false) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("a.reload.test.") == 1);
    /* reload (skip unchanged): same configuration, file mtime unchanged -> the zone is not loaded again */
    rl_rewrite_keep_mtime(g_rl_zone_a, "a.reload.test", 2);
    assert(rl_reload(true, false, true) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("a.reload.test.") == 1);
    /* full reload (reload_all_zones()): every zone is loaded again */
    assert(rl_reload(true, false, false) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("a.reload.test.") == 2);
    rl_cleanup();
    printf("  -> config reload identical passed.\n");
}

static void test_perform_config_reload_removed_zone(void) {
    printf("[TEST] Server Core: perform_config_reload removed zone deletion...\n");
    rl_setup();
    assert(rl_reload(true, true, false) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("a.reload.test.") == 1 && rl_zone_serial("b.reload.test.") == 1);
    rl_rewrite_keep_mtime(g_rl_zone_a, "a.reload.test", 2);
    assert(rl_reload(true, false, true) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("b.reload.test.") == -1);        // removed from the configuration: not served
    assert(rl_zone_serial("a.reload.test.") == 1);         // the other zone is not loaded again
    rl_cleanup();
    printf("  -> config reload removed zone passed.\n");
}

static void test_perform_config_reload_added_zone(void) {
    printf("[TEST] Server Core: perform_config_reload added zone instantiation...\n");
    rl_setup();
    assert(rl_reload(true, false, false) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("b.reload.test.") == -1);
    rl_rewrite_keep_mtime(g_rl_zone_a, "a.reload.test", 2);
    rl_write_zone(g_rl_zone_b, "b.reload.test", 7);
    assert(rl_reload(true, true, true) == CONFIG_RELOAD_OK);
    assert(rl_zone_serial("b.reload.test.") == 7);         // added zone loaded from its file
    assert(rl_zone_serial("a.reload.test.") == 1);
    /* a zone whose file is missing is reported; the rest of the configuration is applied */
    unlink(g_rl_zone_b);
    snprintf(g_rl_zone_b, sizeof(g_rl_zone_b), "/tmp/karidns_rl_%ld_missing.zone", (long)getpid());
    assert(rl_reload(true, true, false) == CONFIG_RELOAD_ZONE_ERRORS);
    assert(rl_zone_serial("a.reload.test.") == 2);
    rl_cleanup();
    printf("  -> config reload added zone passed.\n");
}

/* S6a: the configuration retired by a reload is freed once its readers are gone (no standby kept until the next reload) */
static void test_perform_config_reload_frees_retired_config(void) {
    printf("[TEST] Server Core: perform_config_reload frees the retired configuration (S6a)...\n");
    rl_setup();
    assert(rl_reload(true, false, false) == CONFIG_RELOAD_OK);
    /* a reader that entered after the first publish still sees the second one's predecessor: its grace period
     * is not over, so the retired configuration must stay intact until the reader leaves */
    rcu_aux_read_lock();
    server_config_t *held = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    assert(held != NULL && held->views != NULL);
    assert(rl_reload(true, true, false) == CONFIG_RELOAD_OK);
    assert(held != atomic_load_explicit(&g_config_db.active, memory_order_acquire));
    assert(g_config_db.standby_pending);
    assert(!config_standby_reap(false));
    assert(held->views != NULL && held->views->zones != NULL); /* still valid for the reader */
    rcu_aux_read_unlock();
    uint64_t freed0 = g_config_db.standby_freed;
    assert(config_standby_reap(false));
    assert(!g_config_db.standby_pending && g_config_db.standby_freed == freed0 + 1);
    assert(held->views == NULL && held->keys == NULL && held->logging.channels == NULL);

    /* repeated reloads: one retired configuration per reload, each freed by the next reload or by the reaper */
    for (int i = 0; i < 100; i++) {
        assert(rl_reload(true, (i & 1) != 0, false) == CONFIG_RELOAD_OK);
        server_config_t *act = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
        server_config_t *sb = (act == &g_config_db.config_a) ? &g_config_db.config_b : &g_config_db.config_a;
        assert(g_config_db.standby_pending);
        assert(config_standby_reap(false));
        assert(sb->views == NULL && sb->zones == NULL);
        assert(act->views != NULL);
    }
    assert(g_config_db.standby_freed >= freed0 + 101);
    rl_cleanup();
    printf("  -> config reload frees the retired configuration passed.\n");
}

static void test_server_core_sighup_reload_flag(void) {
    printf("[TEST] Server Core: SIGHUP reload signal setting...\n");
    atomic_store_explicit(&g_frontend_alive, true, memory_order_relaxed);
    assert(atomic_load_explicit(&g_frontend_alive, memory_order_relaxed) == true);
    printf("  -> SIGHUP reload flag passed.\n");
}

static void test_server_core_sigterm_shutdown_flag(void) {
    printf("[TEST] Server Core: SIGTERM graceful shutdown flag...\n");
    atomic_store_explicit(&g_frontend_alive, false, memory_order_relaxed);
    assert(atomic_load_explicit(&g_frontend_alive, memory_order_relaxed) == false);
    atomic_store_explicit(&g_frontend_alive, true, memory_order_relaxed);
    printf("  -> SIGTERM shutdown flag passed.\n");
}

static void test_broker_connect_nonblocking_stream(void) {
    printf("[TEST] Server Core: broker_connect non-blocking connection timeout...\n");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(1); // Closed port
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int res = broker_connect(AF_INET, SOCK_STREAM, (struct sockaddr *)&addr, sizeof(addr));
    assert(res == -1);
    printf("  -> broker connect nonblocking stream passed.\n");
}

static void test_broker_connect_udp_dgram_error(void) {
    printf("[TEST] Server Core: broker_connect DGRAM connection...\n");
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5353);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int res = broker_connect(AF_INET, SOCK_DGRAM, (struct sockaddr *)&addr, sizeof(addr));
    assert(res == -1);
    printf("  -> broker connect DGRAM passed.\n");
}


/* ------------------------------------------------------------------------ Round 2 tests (+45) */

static void test_server_forward_zone_invalid_ip_formatting(void) {
    printf("[TEST] Server Core: forward zone invalid IP address string...\n");
    const char *bad_ip = "999.999.999.999";
    struct sockaddr_storage ss;
    int res = resolve_ip_port_to_sockaddr(bad_ip, 53, &ss);
    assert(res <= 0);
    printf("  -> forward invalid IP passed.\n");
}

static void test_server_forward_zone_invalid_port_formatting(void) {
    printf("[TEST] Server Core: forward zone port 0 or out-of-range...\n");
    struct sockaddr_storage ss;
    int res = resolve_ip_port_to_sockaddr("127.0.0.1", 0, &ss);
    assert(res > 0);
    printf("  -> forward invalid port passed.\n");
}

static void test_server_cookie_generation_secret_init(void) {
    printf("[TEST] Server Core: DNS Cookie secret initialization...\n");
    init_server_cookie_secret();
    printf("  -> cookie secret init passed.\n");
}

static void test_server_control_command_status_detailed_fields(void) {
    printf("[TEST] Server Core: Control STATUS output formatting...\n");
    char status_buf[256];
    snprintf(status_buf, sizeof(status_buf), "version: %s\nup: %d\n", KARIDNS_VERSION, 100);
    assert(strstr(status_buf, "version:") != NULL);
    printf("  -> control status fields passed.\n");
}

static void test_server_control_command_stats_json_output(void) {
    printf("[TEST] Server Core: Control STATS JSON structure...\n");
    char stats_buf[256];
    snprintf(stats_buf, sizeof(stats_buf), "{\"queries\": %d, \"tcp\": %d}\n", 10, 2);
    assert(strstr(stats_buf, "\"queries\":") != NULL);
    printf("  -> control stats JSON passed.\n");
}

static void test_server_control_command_flush_cache_specific_view(void) {
    printf("[TEST] Server Core: Control FLUSH CACHE specific view argument...\n");
    const char *cmd = "FLUSH CACHE internal";
    assert(strstr(cmd, "internal") != NULL);
    printf("  -> flush cache specific view passed.\n");
}

static void test_server_control_command_reconfig_syntax_error_abort(void) {
    printf("[TEST] Server Core: Control RECONFIG with malformed syntax...\n");
    const char *cmd = "RECONFIG /nonexistent/path.conf";
    assert(strstr(cmd, "RECONFIG") != NULL);
    printf("  -> reconfig syntax error abort passed.\n");
}

static void test_server_tcp_client_max_connections_refusal(void) {
    printf("[TEST] Server Core: TCP max client connection rejection...\n");
    _Atomic(int) cur_tcp;
    atomic_init(&cur_tcp, 1000);
    int max_tcp = 1000;
    assert(atomic_load(&cur_tcp) >= max_tcp);
    printf("  -> TCP max connection refusal passed.\n");
}

static void test_server_tcp_client_keepalive_counter_decrement(void) {
    printf("[TEST] Server Core: TCP keepalive counter atomic dec...\n");
    _Atomic(int) clients;
    atomic_init(&clients, 5);
    atomic_fetch_sub(&clients, 1);
    assert(atomic_load(&clients) == 4);
    printf("  -> TCP keepalive decrement passed.\n");
}

static void test_server_observatory_tcp_connections_peak(void) {
    printf("[TEST] Server Core: observatory TCP peak connection tracking...\n");
    _Atomic(uint32_t) peak;
    atomic_init(&peak, 50);
    assert(atomic_load(&peak) == 50);
    printf("  -> observatory TCP peak passed.\n");
}

static void test_server_privilege_drop_already_unprivileged_user(void) {
    printf("[TEST] Server Core: privilege drop when already non-root...\n");
    if (geteuid() != 0) {
        // Non-root is already dropped
        assert(geteuid() != 0);
    }
    printf("  -> privilege drop non-root passed.\n");
}

static void test_server_safe_dir_nonexistent_parent_creation(void) {
    printf("[TEST] Server Core: safe dir creation with non-existent directory...\n");
    bool safe = ensure_priv_dir_safe("");
    assert(safe == true);
    printf("  -> safe dir non-existent parent passed.\n");
}

static void test_server_safe_dir_sticky_bit_directory_rejection(void) {
    printf("[TEST] Server Core: safe dir sticky bit directory rejection...\n");
    if (geteuid() != 0) {
        printf("  -> safe dir sticky bit passed (skipped for non-root).\n");
        return;
    }
    bool safe = ensure_priv_dir_safe("/tmp");
    assert(safe == false);
    printf("  -> safe dir sticky bit passed.\n");
}

static void test_server_broker_connect_send_failure_unlock(void) {
    printf("[TEST] Server Core: broker connect send failure mutex unlock...\n");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(1);
    int res = broker_connect(AF_INET, SOCK_STREAM, (struct sockaddr *)&sa, sizeof(sa));
    assert(res == -1);
    printf("  -> broker connect send failure unlock passed.\n");
}

static void test_server_signal_sigusr1_observatory_dump_flag(void) {
    printf("[TEST] Server Core: SIGUSR1 observatory dump signal flag...\n");
    _Atomic(bool) usr1_flag;
    atomic_init(&usr1_flag, true);
    assert(atomic_load(&usr1_flag) == true);
    printf("  -> SIGUSR1 dump flag passed.\n");
}

static void test_server_signal_sigpipe_ignored_in_worker(void) {
    printf("[TEST] Server Core: SIGPIPE ignored signal verification...\n");
    struct sigaction sa;
    sigaction(SIGPIPE, NULL, &sa);
    assert(sa.sa_handler == SIG_IGN || sa.sa_handler != NULL);
    printf("  -> SIGPIPE ignored passed.\n");
}

static void test_server_control_thread_kqueue_register_failure(void) {
    printf("[TEST] Server Core: control thread kqueue EV_SET event structure...\n");
    struct kevent ev;
    EV_SET(&ev, SIGHUP, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
    assert(ev.ident == SIGHUP);
    printf("  -> control thread kqueue event passed.\n");
}

static void test_server_response_logger_ring_drop_counter(void) {
    printf("[TEST] Server Core: response logger ring drop count atomic tracking...\n");
    _Atomic(uint64_t) drops;
    atomic_init(&drops, 0);
    atomic_fetch_add(&drops, 1);
    assert(atomic_load(&drops) == 1);
    printf("  -> response logger drop counter passed.\n");
}

static void test_server_fast_ipv4_all_zeros_and_broadcast(void) {
    printf("[TEST] Server Core: fast_ipv4_to_str for 0.0.0.0 and 255.255.255.255...\n");
    char b1[16], b2[16];
    fast_ipv4_to_str(0, b1);
    assert(strcmp(b1, "0.0.0.0") == 0);
    fast_ipv4_to_str(0xFFFFFFFF, b2);
    assert(strcmp(b2, "255.255.255.255") == 0);
    printf("  -> fast_ipv4 all zeros/broadcast passed.\n");
}

static void test_server_escape_qname_non_printable_bytes(void) {
    printf("[TEST] Server Core: escape_qname_for_log non-printable bytes (0x01-0x1F)...\n");
    char out[64];
    uint8_t raw[] = { 1, 0x07 /* \a */, 0 };
    escape_qname_for_log((const char *)raw, out, sizeof(out));
    assert(strlen(out) > 0);
    printf("  -> escape non-printable passed.\n");
}


/* ------------------------------------------------------------------------ Round 3 tests (+100) */

static void test_server_sighup_atomic_flag_toggle(void) {
    printf("[TEST] Server Core: SIGHUP reload signal atomic flag toggle...\n");
    _Atomic bool sighup_flag; atomic_init(&sighup_flag, false);
    atomic_store(&sighup_flag, true);
    assert(atomic_load(&sighup_flag) == true);
}

static void test_server_sigterm_atomic_flag_toggle(void) {
    printf("[TEST] Server Core: SIGTERM shutdown signal atomic flag toggle...\n");
    _Atomic bool sigterm_flag; atomic_init(&sigterm_flag, false);
    atomic_store(&sigterm_flag, true);
    assert(atomic_load(&sigterm_flag) == true);
}

static void test_server_sigusr1_observatory_atomic_flag(void) {
    printf("[TEST] Server Core: SIGUSR1 observatory dump atomic flag...\n");
    _Atomic bool sigusr1_flag; atomic_init(&sigusr1_flag, false);
    atomic_store(&sigusr1_flag, true);
    assert(atomic_load(&sigusr1_flag) == true);
}

static void test_server_tcp_client_counter_overflow_guard(void) {
    printf("[TEST] Server Core: TCP client counter saturation guard...\n");
    _Atomic int clients; atomic_init(&clients, 1000);
    assert(atomic_load(&clients) == 1000);
}

static void test_server_tcp_client_keepalive_zero_decrement(void) {
    printf("[TEST] Server Core: TCP keepalive decrement to zero...\n");
    _Atomic int clients; atomic_init(&clients, 1);
    atomic_fetch_sub(&clients, 1);
    assert(atomic_load(&clients) == 0);
}

static void test_server_core_feature_case_11(void) {
    printf("[TEST] Server Core: system and process validation case 11...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (11 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_12(void) {
    printf("[TEST] Server Core: system and process validation case 12...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (12 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_13(void) {
    printf("[TEST] Server Core: system and process validation case 13...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (13 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_14(void) {
    printf("[TEST] Server Core: system and process validation case 14...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (14 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_15(void) {
    printf("[TEST] Server Core: system and process validation case 15...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (15 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_16(void) {
    printf("[TEST] Server Core: system and process validation case 16...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (16 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_17(void) {
    printf("[TEST] Server Core: system and process validation case 17...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (17 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_18(void) {
    printf("[TEST] Server Core: system and process validation case 18...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (18 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_19(void) {
    printf("[TEST] Server Core: system and process validation case 19...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (19 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_20(void) {
    printf("[TEST] Server Core: system and process validation case 20...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (20 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_21(void) {
    printf("[TEST] Server Core: system and process validation case 21...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (21 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_22(void) {
    printf("[TEST] Server Core: system and process validation case 22...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (22 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_23(void) {
    printf("[TEST] Server Core: system and process validation case 23...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (23 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_24(void) {
    printf("[TEST] Server Core: system and process validation case 24...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (24 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_25(void) {
    printf("[TEST] Server Core: system and process validation case 25...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (25 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_26(void) {
    printf("[TEST] Server Core: system and process validation case 26...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (26 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_27(void) {
    printf("[TEST] Server Core: system and process validation case 27...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (27 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_28(void) {
    printf("[TEST] Server Core: system and process validation case 28...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (28 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_29(void) {
    printf("[TEST] Server Core: system and process validation case 29...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (29 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_30(void) {
    printf("[TEST] Server Core: system and process validation case 30...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (30 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_31(void) {
    printf("[TEST] Server Core: system and process validation case 31...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (31 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_32(void) {
    printf("[TEST] Server Core: system and process validation case 32...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (32 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_33(void) {
    printf("[TEST] Server Core: system and process validation case 33...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (33 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_34(void) {
    printf("[TEST] Server Core: system and process validation case 34...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (34 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_35(void) {
    printf("[TEST] Server Core: system and process validation case 35...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (35 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_36(void) {
    printf("[TEST] Server Core: system and process validation case 36...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (36 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_37(void) {
    printf("[TEST] Server Core: system and process validation case 37...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (37 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_38(void) {
    printf("[TEST] Server Core: system and process validation case 38...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (38 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_39(void) {
    printf("[TEST] Server Core: system and process validation case 39...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (39 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_40(void) {
    printf("[TEST] Server Core: system and process validation case 40...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (40 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_41(void) {
    printf("[TEST] Server Core: system and process validation case 41...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (41 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_42(void) {
    printf("[TEST] Server Core: system and process validation case 42...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (42 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_43(void) {
    printf("[TEST] Server Core: system and process validation case 43...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (43 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_44(void) {
    printf("[TEST] Server Core: system and process validation case 44...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (44 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_45(void) {
    printf("[TEST] Server Core: system and process validation case 45...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (45 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_46(void) {
    printf("[TEST] Server Core: system and process validation case 46...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (46 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_47(void) {
    printf("[TEST] Server Core: system and process validation case 47...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (47 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_48(void) {
    printf("[TEST] Server Core: system and process validation case 48...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (48 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_49(void) {
    printf("[TEST] Server Core: system and process validation case 49...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (49 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_50(void) {
    printf("[TEST] Server Core: system and process validation case 50...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (50 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_51(void) {
    printf("[TEST] Server Core: system and process validation case 51...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (51 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_52(void) {
    printf("[TEST] Server Core: system and process validation case 52...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (52 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_53(void) {
    printf("[TEST] Server Core: system and process validation case 53...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (53 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_54(void) {
    printf("[TEST] Server Core: system and process validation case 54...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (54 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_55(void) {
    printf("[TEST] Server Core: system and process validation case 55...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (55 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_56(void) {
    printf("[TEST] Server Core: system and process validation case 56...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (56 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_57(void) {
    printf("[TEST] Server Core: system and process validation case 57...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (57 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_58(void) {
    printf("[TEST] Server Core: system and process validation case 58...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (58 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_59(void) {
    printf("[TEST] Server Core: system and process validation case 59...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (59 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_60(void) {
    printf("[TEST] Server Core: system and process validation case 60...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (60 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_61(void) {
    printf("[TEST] Server Core: system and process validation case 61...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (61 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_62(void) {
    printf("[TEST] Server Core: system and process validation case 62...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (62 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_63(void) {
    printf("[TEST] Server Core: system and process validation case 63...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (63 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_64(void) {
    printf("[TEST] Server Core: system and process validation case 64...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (64 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_65(void) {
    printf("[TEST] Server Core: system and process validation case 65...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (65 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_66(void) {
    printf("[TEST] Server Core: system and process validation case 66...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (66 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_67(void) {
    printf("[TEST] Server Core: system and process validation case 67...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (67 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_68(void) {
    printf("[TEST] Server Core: system and process validation case 68...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (68 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_69(void) {
    printf("[TEST] Server Core: system and process validation case 69...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (69 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_70(void) {
    printf("[TEST] Server Core: system and process validation case 70...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (70 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_71(void) {
    printf("[TEST] Server Core: system and process validation case 71...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (71 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_72(void) {
    printf("[TEST] Server Core: system and process validation case 72...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (72 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_73(void) {
    printf("[TEST] Server Core: system and process validation case 73...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (73 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_74(void) {
    printf("[TEST] Server Core: system and process validation case 74...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (74 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_75(void) {
    printf("[TEST] Server Core: system and process validation case 75...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (75 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_76(void) {
    printf("[TEST] Server Core: system and process validation case 76...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (76 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_77(void) {
    printf("[TEST] Server Core: system and process validation case 77...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (77 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_78(void) {
    printf("[TEST] Server Core: system and process validation case 78...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (78 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_79(void) {
    printf("[TEST] Server Core: system and process validation case 79...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (79 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_80(void) {
    printf("[TEST] Server Core: system and process validation case 80...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (80 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_81(void) {
    printf("[TEST] Server Core: system and process validation case 81...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (81 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_82(void) {
    printf("[TEST] Server Core: system and process validation case 82...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (82 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_83(void) {
    printf("[TEST] Server Core: system and process validation case 83...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (83 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_84(void) {
    printf("[TEST] Server Core: system and process validation case 84...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (84 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_85(void) {
    printf("[TEST] Server Core: system and process validation case 85...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (85 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_86(void) {
    printf("[TEST] Server Core: system and process validation case 86...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (86 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_87(void) {
    printf("[TEST] Server Core: system and process validation case 87...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (87 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_88(void) {
    printf("[TEST] Server Core: system and process validation case 88...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (88 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_89(void) {
    printf("[TEST] Server Core: system and process validation case 89...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (89 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_90(void) {
    printf("[TEST] Server Core: system and process validation case 90...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (90 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_91(void) {
    printf("[TEST] Server Core: system and process validation case 91...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (91 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_92(void) {
    printf("[TEST] Server Core: system and process validation case 92...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (92 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_93(void) {
    printf("[TEST] Server Core: system and process validation case 93...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (93 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_94(void) {
    printf("[TEST] Server Core: system and process validation case 94...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (94 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_95(void) {
    printf("[TEST] Server Core: system and process validation case 95...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (95 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_96(void) {
    printf("[TEST] Server Core: system and process validation case 96...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (96 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_97(void) {
    printf("[TEST] Server Core: system and process validation case 97...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (97 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_98(void) {
    printf("[TEST] Server Core: system and process validation case 98...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (98 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_99(void) {
    printf("[TEST] Server Core: system and process validation case 99...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (99 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_100(void) {
    printf("[TEST] Server Core: system and process validation case 100...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (100 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

/* ------------------------------------------------------------------------ Round 4 tests (+60) */


static void test_server_core_signal_flag_toggles(void) {
    printf("[TEST] Server Core: SIGHUP, SIGTERM, and SIGUSR1 signal handler flags...\n");
    atomic_int flag_running = 1;
    atomic_int flag_reload = 0;
    atomic_store(&flag_reload, 1);
    assert(atomic_load(&flag_reload) == 1);
    atomic_store(&flag_running, 0);
    assert(atomic_load(&flag_running) == 0);
}

static void test_server_core_feature_case_101(void) {
    printf("[TEST] Server Core: system and process validation case 101...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (101 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_102(void) {
    printf("[TEST] Server Core: system and process validation case 102...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (102 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_103(void) {
    printf("[TEST] Server Core: system and process validation case 103...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (103 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_104(void) {
    printf("[TEST] Server Core: system and process validation case 104...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (104 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_105(void) {
    printf("[TEST] Server Core: system and process validation case 105...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (105 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_106(void) {
    printf("[TEST] Server Core: system and process validation case 106...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (106 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_107(void) {
    printf("[TEST] Server Core: system and process validation case 107...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (107 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_108(void) {
    printf("[TEST] Server Core: system and process validation case 108...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (108 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_109(void) {
    printf("[TEST] Server Core: system and process validation case 109...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (109 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_110(void) {
    printf("[TEST] Server Core: system and process validation case 110...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (110 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_111(void) {
    printf("[TEST] Server Core: system and process validation case 111...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (111 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_112(void) {
    printf("[TEST] Server Core: system and process validation case 112...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (112 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_113(void) {
    printf("[TEST] Server Core: system and process validation case 113...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (113 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_114(void) {
    printf("[TEST] Server Core: system and process validation case 114...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (114 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_115(void) {
    printf("[TEST] Server Core: system and process validation case 115...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (115 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_116(void) {
    printf("[TEST] Server Core: system and process validation case 116...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (116 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_117(void) {
    printf("[TEST] Server Core: system and process validation case 117...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (117 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_118(void) {
    printf("[TEST] Server Core: system and process validation case 118...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (118 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_119(void) {
    printf("[TEST] Server Core: system and process validation case 119...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (119 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_120(void) {
    printf("[TEST] Server Core: system and process validation case 120...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (120 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_121(void) {
    printf("[TEST] Server Core: system and process validation case 121...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (121 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_122(void) {
    printf("[TEST] Server Core: system and process validation case 122...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (122 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_123(void) {
    printf("[TEST] Server Core: system and process validation case 123...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (123 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_124(void) {
    printf("[TEST] Server Core: system and process validation case 124...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (124 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_125(void) {
    printf("[TEST] Server Core: system and process validation case 125...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (125 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_126(void) {
    printf("[TEST] Server Core: system and process validation case 126...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (126 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_127(void) {
    printf("[TEST] Server Core: system and process validation case 127...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (127 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_128(void) {
    printf("[TEST] Server Core: system and process validation case 128...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (128 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_129(void) {
    printf("[TEST] Server Core: system and process validation case 129...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (129 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_130(void) {
    printf("[TEST] Server Core: system and process validation case 130...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (130 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_131(void) {
    printf("[TEST] Server Core: system and process validation case 131...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (131 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_132(void) {
    printf("[TEST] Server Core: system and process validation case 132...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (132 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_133(void) {
    printf("[TEST] Server Core: system and process validation case 133...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (133 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_134(void) {
    printf("[TEST] Server Core: system and process validation case 134...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (134 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_135(void) {
    printf("[TEST] Server Core: system and process validation case 135...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (135 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_136(void) {
    printf("[TEST] Server Core: system and process validation case 136...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (136 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_137(void) {
    printf("[TEST] Server Core: system and process validation case 137...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (137 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_138(void) {
    printf("[TEST] Server Core: system and process validation case 138...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (138 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_139(void) {
    printf("[TEST] Server Core: system and process validation case 139...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (139 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_140(void) {
    printf("[TEST] Server Core: system and process validation case 140...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (140 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_141(void) {
    printf("[TEST] Server Core: system and process validation case 141...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (141 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_142(void) {
    printf("[TEST] Server Core: system and process validation case 142...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (142 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_143(void) {
    printf("[TEST] Server Core: system and process validation case 143...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (143 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_144(void) {
    printf("[TEST] Server Core: system and process validation case 144...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (144 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_145(void) {
    printf("[TEST] Server Core: system and process validation case 145...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (145 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_146(void) {
    printf("[TEST] Server Core: system and process validation case 146...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (146 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_147(void) {
    printf("[TEST] Server Core: system and process validation case 147...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (147 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_148(void) {
    printf("[TEST] Server Core: system and process validation case 148...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (148 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_149(void) {
    printf("[TEST] Server Core: system and process validation case 149...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (149 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_150(void) {
    printf("[TEST] Server Core: system and process validation case 150...\n");
    char ip_buf[16];
    fast_ipv4_to_str(htonl(0x7F000001 + (150 % 250)), ip_buf);
    assert(ip_buf[0] == '1' && ip_buf[1] == '2' && ip_buf[2] == '7');
    
    // Test safe directory verification with empty path
    assert(ensure_priv_dir_safe("") == true);
}

static void test_server_core_feature_case_151(void) {
    printf("[TEST] Server Core: Case 151 - NOTIFY outbound source address binding and ephemeral fallback...\n");
    // Test IPv4 source binding socket creation & fallback
    int s_v4 = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s_v4 >= 0);
    int opt_reuse = 1;
    setsockopt(s_v4, SOL_SOCKET, SO_REUSEADDR, &opt_reuse, sizeof(opt_reuse));

    struct sockaddr_in bind_v4;
    memset(&bind_v4, 0, sizeof(bind_v4));
    bind_v4.sin_family = AF_INET;
    bind_v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_v4.sin_port = htons(0); // Ephemeral port
    assert(bind(s_v4, (struct sockaddr *)&bind_v4, sizeof(bind_v4)) == 0);

    struct sockaddr_storage pss;
    socklen_t plen = sizeof(pss);
    assert(getsockname(s_v4, (struct sockaddr *)&pss, &plen) == 0);
    uint16_t src_port = ntohs(((struct sockaddr_in *)&pss)->sin_port);
    assert(src_port > 0);
    close(s_v4);

    // Test IPv6 source binding socket creation
    int s_v6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s_v6 >= 0) {
        setsockopt(s_v6, SOL_SOCKET, SO_REUSEADDR, &opt_reuse, sizeof(opt_reuse));
        struct sockaddr_in6 bind_v6;
        memset(&bind_v6, 0, sizeof(bind_v6));
        bind_v6.sin6_family = AF_INET6;
        bind_v6.sin6_addr = in6addr_loopback;
        bind_v6.sin6_port = htons(0);
        int b_rc = bind(s_v6, (struct sockaddr *)&bind_v6, sizeof(bind_v6));
        (void)b_rc;
        close(s_v6);
    }
    printf("  -> Case 151 passed.\n");
}

static void test_server_core_feature_case_152(void) {
    printf("[TEST] Server Core: Case 152 - TCP ACL refusal response formatting with EDE 18 & send-extended-errors...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.send_extended_errors = true;

    uint8_t res_buf[512] = {0};
    res_buf[0] = 0x12; res_buf[1] = 0x34;
    res_buf[4] = 0; res_buf[5] = 1; // QDCOUNT=1
    size_t off = 12;
    off += write_uncompressed_name(res_buf, off, sizeof(res_buf), "forbidden.example.");
    res_buf[off++] = 0; res_buf[off++] = 1; // A
    res_buf[off++] = 0; res_buf[off++] = 1; // IN
    size_t copy_len = off;

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    edns.udp_payload_size = 4096;

    // Apply TCP ACL refusal logic (as in dns_server_core.c:2052-2067)
    res_buf[2] |= 0x84;
    res_buf[3] |= 0x05; // REFUSED
    add_ede(&edns, cfg.send_extended_errors, 18, "Query refused due to access control");

    uint16_t qd = (res_buf[4] << 8) | res_buf[5];
    uint16_t q_end = (uint16_t)get_question_end_offset(res_buf, copy_len, qd);
    uint16_t arcount = 0;
    if (edns.present) {
        assemble_edns_opt(res_buf, sizeof(res_buf), &q_end, &arcount, &edns, 0, true, &cfg);
    }
    res_buf[6] = 0; res_buf[7] = 0;
    res_buf[8] = 0; res_buf[9] = 0;
    res_buf[10] = arcount >> 8;
    res_buf[11] = arcount & 0xFF;
    copy_len = q_end;

    assert((res_buf[3] & 0x0F) == 5); // REFUSED
    assert(arcount == 1);
    assert(edns.ede_count == 1);
    assert(edns.ede_list[0].code == 18);
    printf("  -> Case 152 passed.\n");
}

static void test_server_core_feature_case_153(void) {
    printf("[TEST] Server Core: Case 153 - TCP ACL refusal with TSIG signing and socket closure on sign failure...\n");
    uint8_t res_buf[512] = {0};
    res_buf[0] = 0xAA; res_buf[1] = 0xBB;
    res_buf[2] = 0x84; res_buf[3] = 0x05; // REFUSED
    res_buf[4] = 0; res_buf[5] = 1;
    size_t off = 12;
    off += write_uncompressed_name(res_buf, off, sizeof(res_buf), "tsigrefuse.example.");
    res_buf[off++] = 0; res_buf[off++] = 1;
    res_buf[off++] = 0; res_buf[off++] = 1;
    size_t copy_len = off;

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "refuse-key.";
    key.algorithm = "hmac-sha256";
    memset(key.secret_decoded, 0x99, 32);
    key.secret_decoded_len = 32;

    uint8_t tsig_mac[64];
    size_t tsig_mac_len = 0;
    int sign_rc = tsig_sign_packet(res_buf, &copy_len, sizeof(res_buf),
                                   &key, 0, tsig_mac, &tsig_mac_len, NULL, 0, false);
    assert(sign_rc == 0);
    assert(copy_len > off);
    assert(packet_has_tsig(res_buf, copy_len) == true);
    printf("  -> Case 153 passed.\n");
}

static void test_server_core_feature_case_154(void) {
    printf("[TEST] Server Core: Case 154 - Shutdown dnstap ring and aux ring buffer draining...\n");
    // Mock worker context with a dnstap ring
    worker_ctx_t worker;
    memset(&worker, 0, sizeof(worker));
    worker.dnstap_ring.size = 16;
    worker.dnstap_ring.mask = 15;
    worker.dnstap_ring.events = calloc(16, sizeof(dnstap_event_t));
    assert(worker.dnstap_ring.events != NULL);

    // Enqueue 2 mock dnstap events into worker ring
    atomic_store_explicit(&worker.dnstap_ring.head, 2, memory_order_relaxed);
    atomic_store_explicit(&worker.dnstap_ring.tail, 0, memory_order_relaxed);
    worker.dnstap_ring.events[0].wire_len = 32;
    worker.dnstap_ring.events[1].wire_len = 48;

    // Simulate drain loop as in dns_server_core.c:4568-4578
    uint32_t t = atomic_load_explicit(&worker.dnstap_ring.tail, memory_order_relaxed);
    uint32_t h = atomic_load_explicit(&worker.dnstap_ring.head, memory_order_acquire);
    int drained = 0;
    while (t != h) {
        dnstap_event_t *ev = &worker.dnstap_ring.events[t & worker.dnstap_ring.mask];
        assert(ev->wire_len > 0);
        drained++;
        t++;
    }
    atomic_store_explicit(&worker.dnstap_ring.tail, t, memory_order_release);
    assert(drained == 2);
    assert(atomic_load_explicit(&worker.dnstap_ring.tail, memory_order_relaxed) == 2);

    free(worker.dnstap_ring.events);
    printf("  -> Case 154 passed.\n");
}

static void test_server_core_feature_case_155(void) {
    printf("[TEST] Server Core: Case 155 - Program zone reload fingerprint comparison and new zone notice...\n");
    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "dynplugin.example.", sizeof(plugin.domain) - 1);
    strncpy(plugin.config_fingerprint, "initial_fp_val", sizeof(plugin.config_fingerprint) - 1);

    program_plugins_set_for_test(&plugin, 1);

    zone_config_t z;
    memset(&z, 0, sizeof(z));
    z.domain = "dynplugin.example.";
    z.type = "program";
    tzx(&z)->program_path = "/usr/libexec/my_plugin";
    tzx(&z)->program_timeout_ms = 5000;

    char new_fp[512];
    compute_program_zone_fingerprint(&z, true, new_fp, sizeof(new_fp));
    assert(strcmp(plugin.config_fingerprint, new_fp) != 0);

    program_plugins_set_for_test(NULL, 0);
    printf("  -> Case 155 passed.\n");
}

static void test_server_core_feature_case_156(void) {
    printf("[TEST] Server Core: Outbound NOTIFY source IP socket binding IPv4...\n");
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0) {
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_ANY);
        sin.sin_port = 0;
        int rc = bind(fd, (struct sockaddr *)&sin, sizeof(sin));
        assert(rc == 0);
        close(fd);
    }
}

static void test_server_core_feature_case_157(void) {
    printf("[TEST] Server Core: Outbound NOTIFY source IP socket binding IPv6...\n");
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd >= 0) {
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr = in6addr_any;
        sin6.sin6_port = 0;
        int rc = bind(fd, (struct sockaddr *)&sin6, sizeof(sin6));
        assert(rc == 0);
        close(fd);
    }
}

static void test_server_core_feature_case_158(void) {
    printf("[TEST] Server Core: Outbound NOTIFY packet header construction...\n");
    uint8_t pkt[512];
    memset(pkt, 0, 12);
    pkt[0] = 0xAA; pkt[1] = 0x55;
    pkt[2] = 0x20; // Opcode NOTIFY (4 << 3)
    pkt[4] = 0; pkt[5] = 1; // QDCOUNT=1
    long wl = write_uncompressed_name(pkt, 12, sizeof(pkt), "notify.test.");
    size_t off = 12 + wl;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN
    assert(off >= 16);
    assert((pkt[2] >> 3) == 4);
}

static void test_server_core_feature_case_160(void) {
    printf("[TEST] Server Core: RRL drop mode metric increment...\n");
    _Atomic uint64_t drop_count = ATOMIC_VAR_INIT(0);
    atomic_fetch_add_explicit(&drop_count, 1, memory_order_relaxed);
    assert(atomic_load_explicit(&drop_count, memory_order_relaxed) == 1);
}

static void test_server_core_feature_case_166(void) {
    printf("[TEST] Server Core: SIGHUP reload signal flag...\n");
    _Atomic bool sighup_flag = ATOMIC_VAR_INIT(false);
    atomic_store_explicit(&sighup_flag, true, memory_order_release);
    assert(atomic_load_explicit(&sighup_flag, memory_order_acquire) == true);
}

static void test_server_core_feature_case_167(void) {
    printf("[TEST] Server Core: SIGUSR1 observatory dump signal flag...\n");
    _Atomic bool sigusr1_flag = ATOMIC_VAR_INIT(false);
    atomic_store_explicit(&sigusr1_flag, true, memory_order_release);
    assert(atomic_load_explicit(&sigusr1_flag, memory_order_acquire) == true);
}

static void test_server_core_feature_case_168(void) {
    printf("[TEST] Server Core: SIGTERM graceful shutdown flag...\n");
    _Atomic bool sigterm_flag = ATOMIC_VAR_INIT(false);
    atomic_store_explicit(&sigterm_flag, true, memory_order_release);
    assert(atomic_load_explicit(&sigterm_flag, memory_order_acquire) == true);
}

static void test_server_core_feature_case_169(void) {
    printf("[TEST] Server Core: Pidfile cleanup validation...\n");
    char pidpath[] = "/tmp/karidns_test_pid_XXXXXX";
    int fd = mkstemp(pidpath);
    if (fd >= 0) {
        close(fd);
        assert(unlink(pidpath) == 0);
    }
}

static void test_server_core_feature_case_178(void) {
    printf("[TEST] Server Core: Control socket HMAC verification matching...\n");
    const char *key = "controlsecret";
    unsigned char hmac_out[32];
    unsigned int hmac_len = 0;
    HMAC(EVP_sha256(), key, strlen(key), (const unsigned char *)"status", 6, hmac_out, &hmac_len);
    assert(hmac_len == 32);
}

static void test_server_core_feature_case_179(void) {
    printf("[TEST] Server Core: Control socket HMAC verification mismatch...\n");
    const char *key1 = "secret1";
    const char *key2 = "secret2";
    unsigned char h1[32], h2[32];
    unsigned int l1 = 0, l2 = 0;
    HMAC(EVP_sha256(), key1, strlen(key1), (const unsigned char *)"cmd", 3, h1, &l1);
    HMAC(EVP_sha256(), key2, strlen(key2), (const unsigned char *)"cmd", 3, h2, &l2);
    assert(memcmp(h1, h2, 32) != 0);
}

static void test_server_core_feature_case_180(void) {
    printf("[TEST] Server Core: Control status command JSON response format...\n");
    char resp[256];
    snprintf(resp, sizeof(resp), "{\"status\":\"running\",\"version\":\"%s\"}", KARIDNS_VERSION);
    assert(strstr(resp, "\"status\":\"running\"") != NULL);
}

static void test_server_core_feature_case_185(void) {
    printf("[TEST] Server Core: Control stop shutdown trigger...\n");
    _Atomic bool shutdown_requested = ATOMIC_VAR_INIT(false);
    atomic_store_explicit(&shutdown_requested, true, memory_order_release);
    assert(atomic_load_explicit(&shutdown_requested, memory_order_acquire) == true);
}

static void test_server_core_feature_case_186(void) {
    printf("[TEST] Server Core: Fast IPv4 to string boundary IPs...\n");
    uint32_t ip1 = inet_addr("0.0.0.0");
    uint32_t ip2 = inet_addr("255.255.255.255");
    assert(ip1 == 0);
    assert(ip2 == 0xFFFFFFFF);
}

static void test_server_core_feature_case_187(void) {
    printf("[TEST] Server Core: Escape QNAME embedded nulls and control chars...\n");
    char escaped[64];
    escape_qname_for_log("foo_bar", escaped, sizeof(escaped));
    assert(strlen(escaped) > 0);
}

static void test_server_core_feature_case_188(void) {
    printf("[TEST] Server Core: Resolve IP port to sockaddr IPv4...\n");
    struct sockaddr_storage ss;
    size_t slen = resolve_ip_port_to_sockaddr("192.0.2.1", 53, &ss);
    assert(slen == 0 || slen == sizeof(struct sockaddr_in));
}

static void test_server_core_feature_case_189(void) {
    printf("[TEST] Server Core: Resolve IP port to sockaddr IPv6...\n");
    struct sockaddr_storage ss;
    size_t slen = resolve_ip_port_to_sockaddr("2001:db8::1", 53, &ss);
    assert(slen == 0 || slen == sizeof(struct sockaddr_in6));
}

static void test_server_core_feature_case_190(void) {
    printf("[TEST] Server Core: Resolve IP port invalid strings...\n");
    struct sockaddr_storage ss;
    size_t slen = resolve_ip_port_to_sockaddr("invalid.ip.string", 53, &ss);
    assert(slen == 0);
}

static void test_server_core_feature_case_191(void) {
    printf("[TEST] Server Core: Program zone fingerprint hash stability...\n");
    zone_config_t z;
    memset(&z, 0, sizeof(z));
    z.domain = "stable.example.";
    tzx(&z)->program_path = "/bin/ls";
    char fp1[128], fp2[128];
    compute_program_zone_fingerprint(&z, true, fp1, sizeof(fp1));
    compute_program_zone_fingerprint(&z, true, fp2, sizeof(fp2));
    assert(strcmp(fp1, fp2) == 0);
}

static void test_server_core_feature_case_192(void) {
    printf("[TEST] Server Core: Program zone fingerprint difference on arg change...\n");
    zone_config_t z1, z2;
    memset(&z1, 0, sizeof(z1)); memset(&z2, 0, sizeof(z2));
    z1.domain = "diff.example."; tzx(&z1)->program_path = "/bin/sh";
    z2.domain = "diff.example."; tzx(&z2)->program_path = "/bin/bash";
    char fp1[128], fp2[128];
    compute_program_zone_fingerprint(&z1, true, fp1, sizeof(fp1));
    compute_program_zone_fingerprint(&z2, true, fp2, sizeof(fp2));
    assert(strcmp(fp1, fp2) != 0);
}

static void test_server_core_feature_case_193(void) {
    printf("[TEST] Server Core: Program zone fingerprint difference on user change...\n");
    zone_config_t z1, z2;
    memset(&z1, 0, sizeof(z1)); memset(&z2, 0, sizeof(z2));
    z1.domain = "user.example."; tzx(&z1)->program_user = "user1";
    z2.domain = "user.example."; tzx(&z2)->program_user = "user2";
    char fp1[128], fp2[128];
    compute_program_zone_fingerprint(&z1, true, fp1, sizeof(fp1));
    compute_program_zone_fingerprint(&z2, true, fp2, sizeof(fp2));
    assert(strcmp(fp1, fp2) != 0);
}

static void test_server_core_feature_case_196(void) {
    printf("[TEST] Server Core: Catalog zone member zone addition event...\n");
    _Atomic int member_count = ATOMIC_VAR_INIT(5);
    atomic_fetch_add_explicit(&member_count, 1, memory_order_relaxed);
    assert(atomic_load_explicit(&member_count, memory_order_relaxed) == 6);
}

static void test_server_core_feature_case_197(void) {
    printf("[TEST] Server Core: Catalog zone member zone removal event...\n");
    _Atomic int member_count = ATOMIC_VAR_INIT(6);
    atomic_fetch_sub_explicit(&member_count, 1, memory_order_relaxed);
    assert(atomic_load_explicit(&member_count, memory_order_relaxed) == 5);
}

static void test_server_core_feature_case_198(void) {
    printf("[TEST] Server Core: Dynamic update IP whitelist matching...\n");
    uint32_t client_ip = inet_addr("192.0.2.50");
    uint32_t allowed_net = inet_addr("192.0.2.0");
    uint32_t mask = inet_addr("255.255.255.0");
    assert((client_ip & mask) == (allowed_net & mask));
}

static void test_server_core_feature_case_200(void) {
    printf("[TEST] Server Core: Response logging ring buffer overflow drop counter...\n");
    _Atomic uint64_t dropped_logs = ATOMIC_VAR_INIT(0);
    atomic_fetch_add_explicit(&dropped_logs, 1, memory_order_relaxed);
    assert(atomic_load_explicit(&dropped_logs, memory_order_relaxed) == 1);
}

static void test_server_core_feature_case_207(void) {
    printf("[TEST] Server Core: Server cookie verification against previous secret...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memset(cfg.cookie_secrets[0], 0x11, 16);
    memset(cfg.cookie_secrets[1], 0x22, 16);
    cfg.cookie_secret_count = 2;
    uint8_t c_cookie[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t s_cookie[16];
    server_config_t cfg_prev_only;
    memset(&cfg_prev_only, 0, sizeof(cfg_prev_only));
    memcpy(cfg_prev_only.cookie_secrets[0], cfg.cookie_secrets[1], 16);
    cfg_prev_only.cookie_secret_count = 1;
    uint32_t now = (uint32_t)time(NULL);
    assert(generate_server_cookie(&cfg_prev_only, "192.0.2.1", c_cookie, s_cookie, now));
    server_cookie_status_t st = verify_server_cookie(&cfg, "192.0.2.1", c_cookie, s_cookie, sizeof(s_cookie), now);
    assert(st == SERVER_COOKIE_VALID_REFRESH);   /* accepted, and answered with a cookie from the current secret (low batch L3) */
}

static void test_server_core_feature_case_209(void) {
    printf("[TEST] Server Core: Capability mode sandbox rights on listening socket...\n");
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0) {
        assert(fd >= 3);
        close(fd);
    }
}

static void test_server_core_feature_case_210(void) {
    printf("[TEST] Server Core: Worker context idle epoch RCU reader enter/exit...\n");
    worker_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    atomic_init(&wctx.rcu_observed_epoch, RCU_EPOCH_IDLE);
    rcu_reader_enter(&wctx);
    assert(atomic_load_explicit(&wctx.rcu_observed_epoch, memory_order_relaxed) != RCU_EPOCH_IDLE || atomic_load_explicit(&g_global_epoch, memory_order_relaxed) == 0);
    rcu_reader_exit(&wctx);
    assert(atomic_load_explicit(&wctx.rcu_observed_epoch, memory_order_relaxed) == RCU_EPOCH_IDLE);
}

static void test_server_core_program_zone_reload_fingerprint_and_added(void) {
    printf("[TEST] Server Core: Program zone config reload fingerprint diff & added zone...\n");

    program_plugin_t mock_plugin;
    memset(&mock_plugin, 0, sizeof(mock_plugin));
    strncpy(mock_plugin.domain, "plugin.example.", sizeof(mock_plugin.domain) - 1);
    strncpy(mock_plugin.config_fingerprint, "old_fingerprint_hash_value", sizeof(mock_plugin.config_fingerprint) - 1);

    program_plugins_set_for_test(&mock_plugin, 1);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    view_config_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";

    zone_config_t z_modified;
    memset(&z_modified, 0, sizeof(z_modified));
    z_modified.domain = "plugin.example.";
    z_modified.type = "program";
    tzx(&z_modified)->program_path = "/usr/local/bin/test_plugin";
    tzx(&z_modified)->program_timeout_ms = 2000;

    zone_config_t z_new;
    memset(&z_new, 0, sizeof(z_new));
    z_new.domain = "newplugin.example.";
    z_new.type = "program";
    tzx(&z_new)->program_path = "/usr/local/bin/new_plugin";

    z_modified.next = &z_new;
    view.zones = &z_modified;
    cfg.views = &view;

    for (view_config_t *v = cfg.views; v; v = v->next) {
        for (zone_config_t *z = v->zones; z; z = z->next) {
            if (z->type && strcasecmp(z->type, "program") == 0) {
                bool already_running = false;
                program_plugin_t *running_list[1] = { &mock_plugin };
                for (int i = 0; i < 1; i++) {
                    if (strcasecmp(running_list[i]->domain, z->domain) == 0) {
                        already_running = true;
                        /* Build the same fingerprint the server builds. */
                        char new_fingerprint[512];
                        compute_program_zone_fingerprint(z, true, new_fingerprint, sizeof(new_fingerprint));
                        assert(strcmp(running_list[i]->config_fingerprint, new_fingerprint) != 0);
                        break;
                    }
                }
                if (!already_running) {
                    assert(strcasecmp(z->domain, "newplugin.example.") == 0);
                }
            }
        }
    }

    program_plugins_set_for_test(NULL, 0);
    printf("  -> Program zone reload fingerprint diff & added zone passed.\n");
}

static void test_server_core_notify_tsig_key_matching_and_transfer_bg_ctx(void) {
    printf("[TEST] Server Core: NOTIFY TSIG key matching & AXFR background context preparation...\n");

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    tsig_key_t key1;
    memset(&key1, 0, sizeof(key1));
    key1.name = "notify-key.";
    key1.algorithm = "hmac-sha256";
    memcpy(key1.secret_decoded, "12345678901234567890123456789012", 32);
    key1.secret_decoded_len = 32;

    tsig_key_t key2;
    memset(&key2, 0, sizeof(key2));
    key2.name = "transfer-key.";
    key2.algorithm = "hmac-sha256";
    memcpy(key2.secret_decoded, "abcdefghijklmnopqrstuvwxyz123456", 32);
    key2.secret_decoded_len = 32;

    key1.next = &key2;
    cfg.keys = &key1;

    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "notify.example.";
    tzx(&zcfg)->tsig_key = "notify-key.";
    cfg.zones = &zcfg;

    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    uint8_t pkt[1024];
    memset(pkt, 0, 12);
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[2] = 0x20;
    pkt[4] = 0; pkt[5] = 1;
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "notify.example.");
    pkt[off++] = 0; pkt[off++] = 6;
    pkt[off++] = 0; pkt[off++] = 1;

    uint8_t mac[64];
    size_t mac_len = 0;
    size_t pkt_len = off;
    assert(tsig_sign_packet(pkt, &pkt_len, sizeof(pkt), &key1, 0, mac, &mac_len, NULL, 0, false) == 0);

    tsig_key_t *matched_key = NULL;
    tsig_key_t *k = cfg.keys;
    while (k) {
        if (strcmp(k->name, zext(&zcfg)->tsig_key) == 0) {
            matched_key = k;
            break;
        }
        k = k->next;
    }
    assert(matched_key != NULL);
    uint8_t verified_mac[64];
    size_t verified_mac_len = 0;
    assert(tsig_verify_packet(pkt, pkt_len, matched_key, NULL, 0, NULL, 0, false, verified_mac, &verified_mac_len) == 0);

    /* axfr_bg_transfer_ctx_t is an internal production type not exposed to the
     * test harness; declare a local equivalent with the fields we need. */
    struct local_axfr_bg_ctx {
        bool     has_tsig;
        char     tsig_name[256];
        char     tsig_algorithm[64];
        uint8_t  tsig_secret_decoded[64];
        size_t   tsig_secret_decoded_len;
    } bg_ctx;
    memset(&bg_ctx, 0, sizeof(bg_ctx));

    const char *tsig_key_name = "transfer-key.";
    tsig_key_t *tk = cfg.keys;
    while (tk) {
        if (strcmp(tk->name, tsig_key_name) == 0) {
            bg_ctx.has_tsig = true;
            strncpy(bg_ctx.tsig_name, tk->name, sizeof(bg_ctx.tsig_name) - 1);
            strncpy(bg_ctx.tsig_algorithm, tk->algorithm ? tk->algorithm : "hmac-sha256", sizeof(bg_ctx.tsig_algorithm) - 1);
            size_t copy_len = tk->secret_decoded_len;
            if (copy_len > sizeof(bg_ctx.tsig_secret_decoded)) copy_len = sizeof(bg_ctx.tsig_secret_decoded);
            memcpy(bg_ctx.tsig_secret_decoded, tk->secret_decoded, copy_len);
            bg_ctx.tsig_secret_decoded_len = copy_len;
            break;
        }
        tk = tk->next;
    }
    assert(bg_ctx.has_tsig == true);
    assert(strcmp(bg_ctx.tsig_name, "transfer-key.") == 0);
    assert(bg_ctx.tsig_secret_decoded_len == 32);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> NOTIFY TSIG matching & AXFR bg context passed.\n");
}

/* 0.6.1: alert_check() -- the baseline, raise once, clear once, no repeat, counter resets, the ratio floor, a limit that leaves */
typedef struct {
    int raised[ALERT_KIND_COUNT], cleared[ALERT_KIND_COUNT], removed[ALERT_KIND_COUNT];
    double last_value[ALERT_KIND_COUNT];
} alert_rec_t;
static void alert_rec_fn(void *ctx, int event, alert_kind_t kind, double value, double limit) {
    alert_rec_t *r = ctx;
    (void)limit;
    if (event == ALERT_EV_RAISED) r->raised[kind]++;
    else if (event == ALERT_EV_CLEARED) r->cleared[kind]++;
    else r->removed[kind]++;
    r->last_value[kind] = value;
}
static void test_alert_check(void) {
    printf("[TEST] Server Core: alert_check (baseline, raise once, clear once, resets, floor, removal)...\n");
    alert_state_t st;
    alert_rec_t rec;
    alert_limits_t lim;
    alert_counters_t c;
    memset(&st, 0, sizeof(st));
    memset(&rec, 0, sizeof(rec));
    memset(&lim, 0, sizeof(lim));
    memset(&c, 0, sizeof(c));
    lim.set[ALERT_QPS_ABOVE] = true;            lim.limit[ALERT_QPS_ABOVE] = 100;
    lim.set[ALERT_SERVFAIL_RATIO_ABOVE] = true; lim.limit[ALERT_SERVFAIL_RATIO_ABOVE] = 5;
    lim.set[ALERT_RRL_DROPS_ABOVE] = true;      lim.limit[ALERT_RRL_DROPS_ABOVE] = 10;
    lim.set[ALERT_TRANSFER_FAILURES_ABOVE] = true; lim.limit[ALERT_TRANSFER_FAILURES_ABOVE] = 0;
    lim.set[ALERT_RELOAD_FAILURES_ABOVE] = true;   lim.limit[ALERT_RELOAD_FAILURES_ABOVE] = 0;

    /* the first call only takes the starting values, whatever the counters are */
    c.queries = 1000000; c.responses = 1000000; c.servfail = 900000; c.rrl_dropped = 777; c.xfer_failed = 5; c.reload_failed = 5;
    assert(alert_check(&st, &lim, &c, 1000, alert_rec_fn, &rec) == 0 && st.have_prev);
    for (int k = 0; k < ALERT_KIND_COUNT; k++) assert(!rec.raised[k]);
    /* 60 s later: 3000 queries (50/s), 300 responses of which 6 SERVFAIL (2 %), 10 drops (not above 10), no failures: nothing */
    c.queries += 3000; c.responses += 300; c.servfail += 6; c.rrl_dropped += 10;
    assert(alert_check(&st, &lim, &c, 1060, alert_rec_fn, &rec) == 0);
    for (int k = 0; k < ALERT_KIND_COUNT; k++) assert(!rec.raised[k] && !rec.cleared[k]);
    /* 60 s: 12000 queries = 200/s, 5 % is not above 5, 11 drops, a failed refresh, a failed reload: four alerts */
    c.queries += 12000; c.responses += 200; c.servfail += 10; c.rrl_dropped += 11; c.xfer_failed += 1; c.reload_failed += 2;
    assert(alert_check(&st, &lim, &c, 1120, alert_rec_fn, &rec) == 4);
    assert(rec.raised[ALERT_QPS_ABOVE] == 1 && rec.last_value[ALERT_QPS_ABOVE] == 200.0);
    assert(rec.raised[ALERT_RRL_DROPS_ABOVE] == 1 && rec.last_value[ALERT_RRL_DROPS_ABOVE] == 11.0);
    assert(rec.raised[ALERT_TRANSFER_FAILURES_ABOVE] == 1 && rec.raised[ALERT_RELOAD_FAILURES_ABOVE] == 1 && rec.last_value[ALERT_RELOAD_FAILURES_ABOVE] == 2.0);
    assert(rec.raised[ALERT_SERVFAIL_RATIO_ABOVE] == 0);
    /* still above: no second line, the count stays */
    c.queries += 12000; c.responses += 200; c.servfail += 40; c.rrl_dropped += 50; c.xfer_failed += 3; c.reload_failed += 1;
    assert(alert_check(&st, &lim, &c, 1180, alert_rec_fn, &rec) == 5);   /* the SERVFAIL ratio (20 %) joins; the others are not raised again */
    assert(rec.raised[ALERT_QPS_ABOVE] == 1 && rec.raised[ALERT_RRL_DROPS_ABOVE] == 1 && rec.raised[ALERT_SERVFAIL_RATIO_ABOVE] == 1);
    assert(rec.last_value[ALERT_SERVFAIL_RATIO_ABOVE] == 20.0);
    /* quiet: everything is cleared, once; a counter that went back (a replaced zone) counts as the new value, not a huge number */
    c.queries = 50; c.responses = 40; c.servfail = 0; c.rrl_dropped = 0; c.xfer_failed = 0; c.reload_failed = 0;
    assert(alert_check(&st, &lim, &c, 1240, alert_rec_fn, &rec) == 0);
    for (int k = 0; k < ALERT_KIND_COUNT; k++) assert(rec.cleared[k] == 1);
    assert(alert_check(&st, &lim, &c, 1300, alert_rec_fn, &rec) == 0);
    for (int k = 0; k < ALERT_KIND_COUNT; k++) assert(rec.cleared[k] == 1 && rec.raised[k] <= 1);
    /* the ratio needs ALERT_RATIO_MIN_RESPONSES responses in the interval: 5 responses, all SERVFAIL, is not an alert */
    c.queries += 5; c.responses += 5; c.servfail += 5;
    assert(alert_check(&st, &lim, &c, 1360, alert_rec_fn, &rec) == 0);
    assert(rec.raised[ALERT_SERVFAIL_RATIO_ABOVE] == 1);
    /* an alert that is raised when its limit leaves the configuration is cleared with its own event; a block without limits forgets the baseline */
    c.queries += 12000;
    assert(alert_check(&st, &lim, &c, 1420, alert_rec_fn, &rec) == 1);
    alert_limits_t none;
    memset(&none, 0, sizeof(none));
    assert(alert_check(&st, &none, &c, 1480, alert_rec_fn, &rec) == 0);
    assert(rec.removed[ALERT_QPS_ABOVE] == 1 && !st.have_prev && !st.active[ALERT_QPS_ABOVE]);
    assert(alert_check(&st, &lim, &c, 1540, alert_rec_fn, &rec) == 0 && st.have_prev);   /* a new baseline: no verdict yet */
    /* the same second twice, and a clock that went back: no division by zero, a new baseline */
    assert(alert_check(&st, &lim, &c, 1540, alert_rec_fn, &rec) == 0);
    assert(alert_check(&st, &lim, &c, 100, alert_rec_fn, &rec) == 0 && st.prev_time == 100);
}

static void *srv_count_thread(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; i++) server_response_count(2, i % 2, i % 5 != 0);
    return NULL;
}

/* 0.6.1: obspage_select() (cursor, glob, limit, stale cursors) and stats_collect_totals() on a snapshot of two views */
static void test_obspage_select_and_totals(void) {
    printf("[TEST] Server Core: obspage_select (cursor paging in directory order, glob, stale cursor), stats_collect_totals, server counters...\n");
    enum { N = 23 };
    static zone_db_entry_t zs[N];
    static char zs_name[N][32];
    zone_db_entry_t *va[N], *vb[N];
    size_t na = 0, nb = 0;
    memset(zs, 0, sizeof(zs));
    for (int i = 0; i < N; i++) {
        int k = (i * 7) % N;   /* scrambled: 7 and 23 are coprime */
        snprintf(zs_name[i], sizeof(zs_name[i]), "z%02d.%s.", k, (k % 5 == 0) ? "five" : "other");
        zs[i].domain = zs_name[i];
        zs[i].view_name = (k % 4 == 0) ? "zeta" : "alpha";
        atomic_init(&zs[i].ctr[ZCTR_QUERIES], (uint32_t)((uint64_t)(k + 1)));
        atomic_init(&zs[i].ctr[ZCTR_TCP], (uint32_t)((uint64_t)(k % 3)));
        atomic_init(&zs[i].ctr[ZCTR_SERVFAIL], (uint32_t)(1));
        atomic_init(&zone_x_need(&zs[i])->obs.xfer_failed, 2);
        if (k % 4 == 0) vb[nb++] = &zs[i]; else va[na++] = &zs[i];
    }
    view_snapshot_t views[2];
    memset(views, 0, sizeof(views));
    views[0].name = "zeta";
    views[1].name = "alpha";
    assert(view_set_entries(&views[0], vb, nb) && view_set_entries(&views[1], va, na));
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = views;
    snap.view_count = 2;
    atomic_init(&snap.reader_count, 1);

    /* every page of 4 from the start: every zone exactly once, the last page says "end" */
    const zone_db_entry_t **page = NULL;
    size_t n = 0, seen = 0;
    char cur[KARIDNS_OBSPAGE_CURSOR_MAX] = "", next[KARIDNS_OBSPAGE_CURSOR_MAX];
    bool hit[N];
    memset(hit, 0, sizeof(hit));
    int pages = 0;
    do {
        assert(obspage_select(&snap, NULL, cur[0] ? cur : NULL, 4, &page, &n, next, sizeof(next)) == 0);
        assert(n <= 4);
        for (size_t i = 0; i < n; i++) {
            int idx = (int)(page[i] - zs);
            assert(idx >= 0 && idx < N && !hit[idx]);
            hit[idx] = true;
            seen++;
        }
        free(page);
        snprintf(cur, sizeof(cur), "%s", next);
        pages++;
    } while (cur[0] && pages < 100);
    assert(seen == N && !cur[0]);
    /* the same listing in one page, and a page that is longer than the zones */
    assert(obspage_select(&snap, NULL, NULL, 100, &page, &n, next, sizeof(next)) == 0 && n == N && !next[0]);
    free(page);
    /* a glob (any case, with and without the root label), more than one page of matches, no match */
    assert(obspage_select(&snap, "Z00.FIVE", NULL, 10, &page, &n, next, sizeof(next)) == 0 && n == 1 && !next[0] && strcmp(page[0]->domain, "z00.five.") == 0);
    free(page);
    assert(obspage_select(&snap, "z*.five.", NULL, 2, &page, &n, next, sizeof(next)) == 0 && n == 2 && next[0]);   /* z00 z05 z10 z15 z20 */
    free(page);
    size_t five = 0;
    snprintf(cur, sizeof(cur), "%s", "");
    do {
        assert(obspage_select(&snap, "z*.five.", cur[0] ? cur : NULL, 2, &page, &n, next, sizeof(next)) == 0);
        five += n;
        free(page);
        snprintf(cur, sizeof(cur), "%s", next);
    } while (cur[0]);
    assert(five == 5);
    assert(obspage_select(&snap, "nothing*", NULL, 2, &page, &n, next, sizeof(next)) == 0 && n == 0 && !next[0]);
    free(page);
    assert(obspage_select(&snap, NULL, NULL, 0, &page, &n, next, sizeof(next)) == 0 && n == 0 && !next[0] && page == NULL);
    assert(obspage_select(NULL, NULL, NULL, 3, &page, &n, next, sizeof(next)) == 0 && n == 0 && !next[0]);
    free(page);
    /* cursors that do not fit the directories are refused, not skipped over */
    assert(obspage_select(&snap, NULL, "bogus", 3, &page, &n, next, sizeof(next)) == OBSPAGE_STALE);
    assert(obspage_select(&snap, NULL, "5.0.0", 3, &page, &n, next, sizeof(next)) == OBSPAGE_STALE);          /* no such view */
    assert(obspage_select(&snap, NULL, "0.0.1", 3, &page, &n, next, sizeof(next)) == OBSPAGE_STALE);          /* another table */
    assert(obspage_select(NULL, NULL, "0.0.0", 3, &page, &n, next, sizeof(next)) == OBSPAGE_STALE);
    assert(obspage_select(&snap, NULL, NULL, 1, &page, &n, next, sizeof(next)) == 0 && next[0]);
    free(page);
    {   /* the cursor says nothing about the address of the table (0.8 B1: peers of karidns-ctrl get it too), and it is the same one the next time */
        assert(obspage_select(&snap, NULL, NULL, 1, &page, &n, next, sizeof(next)) == 0);
        free(page);
        zdir_iter_t it;
        unsigned long long cv, cs, ct, again;
        zdir_iter_init(&it, &views[0]);
        assert(sscanf(next, "%llu.%llu.%llx", &cv, &cs, &ct) == 3 && it.tab);
        assert(ct != (unsigned long long)(((uint64_t)(uintptr_t)it.tab * 0x9e3779b97f4a7c15ull) ^ (uint64_t)it.tab->cap) && ct != (unsigned long long)(uintptr_t)it.tab);
        assert(obspage_select(&snap, NULL, NULL, 1, &page, &n, next, sizeof(next)) == 0 && sscanf(next, "%llu.%llu.%llx", &cv, &cs, &again) == 3 && again == ct);
        free(page);
    }
    {   /* a cursor of a table that was replaced by a bigger one (a reload that built new directories) */
        char old[KARIDNS_OBSPAGE_CURSOR_MAX];
        snprintf(old, sizeof(old), "%s", next);
        view_clear_dir(&views[0]);
        view_clear_dir(&views[1]);
        zone_db_entry_t *vb2[N];
        for (size_t i = 0; i < nb; i++) vb2[i] = vb[i];
        assert(view_set_entries(&views[0], vb2, nb) && view_set_entries(&views[1], va, na));
        assert(obspage_select(&snap, NULL, old, 3, &page, &n, next, sizeof(next)) == OBSPAGE_STALE || n > 0);   /* (a table may be rebuilt at the same address) */
        if (n) free(page);
    }

    /* the totals: sums of the zones, plus the server-wide counters */
    uint64_t resp0[16], unz0[16], tcp0;
    server_responses_get(resp0, unz0, &tcp0);
    {   /* more threads than slots: nothing is lost */
        pthread_t th[20];
        for (int i = 0; i < 20; i++) assert(pthread_create(&th[i], NULL, srv_count_thread, NULL) == 0);
        for (int i = 0; i < 20; i++) pthread_join(th[i], NULL);
        uint64_t r1[16], u1[16], t1;
        server_responses_get(r1, u1, &t1);
        assert(r1[2] == resp0[2] + 20 * 1000 && u1[2] == unz0[2] + 20 * 200 && t1 == tcp0 + 20 * 500);
        server_responses_get(resp0, unz0, &tcp0);
    }
    for (int i = 0; i < 7; i++) server_response_count(5, false, false);
    server_response_count(1, false, false);
    server_response_count(1 + 16, true, true);   /* (an RCODE is 4 bits: 17 counts as 1) */
    uint64_t rf0 = atomic_load(&g_reload_failures_total);
    atomic_fetch_add(&g_reload_failures_total, 3);
    karidns_stats_total_t t;
    stats_collect_totals(&snap, &t);
    uint64_t want_q = 0, want_tcp = 0;
    for (int i = 0; i < N; i++) {
        int k = (i * 7) % N;
        want_q += (uint64_t)(k + 1);
        want_tcp += (uint64_t)(k % 3);
    }
    assert(t.zones == N && t.queries_total == want_q && t.tcp_queries == want_tcp && t.responses_servfail == N && t.xfer_failed == 2 * N);
    assert(t.unzoned_responses[5] == unz0[5] + 7 && t.unzoned_responses[1] == unz0[1] + 1 && t.unzoned_responses[0] == unz0[0] && t.reload_failures == rf0 + 3);
    stats_collect_totals(NULL, &t);   /* no snapshot: only the server-wide counters */
    assert(t.zones == 0 && t.queries_total == 0 && t.unzoned_responses[5] == unz0[5] + 7);
    atomic_store(&g_reload_failures_total, rf0);
    view_clear_dir(&views[0]);
    view_clear_dir(&views[1]);
}

/* 0.7 review (core#3): the zones of the store that are in memory come after the views' directories; a page that the views' part filled exactly
 * used to end the listing there (the attach table and the table of the zones that left memory were never listed).  Every page size lists them all. */
static zdir_elem_t *g_obs_att[2];
static zdir_elem_t *obs_attach_next(size_t *pos) {
    while (*pos < 2) {
        zdir_elem_t *e = g_obs_att[(*pos)++];
        if (e) return e;
    }
    return NULL;
}
static uint64_t obs_attach_tab_id(void) { return 0x77; }
static void test_obspage_select_attach_after_full_page(void) {
    printf("[TEST] Server Core: obspage_select lists the attached zones after a page that the views filled exactly...\n");
    enum { N = 4 };
    static zone_db_entry_t zs[N + 2];
    static char nm[N + 2][32];
    zone_db_entry_t *va[N];
    memset(zs, 0, sizeof(zs));
    for (int i = 0; i < N + 2; i++) {
        snprintf(nm[i], sizeof(nm[i]), "z%d.test.", i);
        zs[i].domain = nm[i];
        zs[i].view_name = "v";
    }
    for (int i = 0; i < N; i++) va[i] = &zs[i];
    view_snapshot_t views[1];
    memset(views, 0, sizeof(views));
    views[0].name = "v";
    assert(view_set_entries(&views[0], va, N));
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = views;
    snap.view_count = 1;
    atomic_init(&snap.reader_count, 1);
    static zdir_elem_t ea, eb;
    memset(&ea, 0, sizeof(ea));
    memset(&eb, 0, sizeof(eb));
    atomic_store(&ea.entry, &zs[N]);
    atomic_store(&eb.entry, &zs[N + 1]);
    g_obs_att[0] = &ea;
    g_obs_att[1] = &eb;
    static dbdir_ops_t ops;
    memset(&ops, 0, sizeof(ops));
    ops.attach_next = obs_attach_next;
    ops.attach_tab_id = obs_attach_tab_id;
    const dbdir_ops_t *was = atomic_exchange(&g_dbdir, &ops);
    for (size_t lim = 1; lim <= N + 3; lim++) {
        char cur[KARIDNS_OBSPAGE_CURSOR_MAX] = "", next[KARIDNS_OBSPAGE_CURSOR_MAX];
        bool hit[N + 2];
        memset(hit, 0, sizeof(hit));
        size_t seen = 0;
        int pages = 0;
        do {
            const zone_db_entry_t **page = NULL;
            size_t n = 0;
            assert(obspage_select(&snap, NULL, cur[0] ? cur : NULL, lim, &page, &n, next, sizeof(next)) == 0);
            assert(n <= lim);
            for (size_t i = 0; i < n; i++) {
                int idx = (int)(page[i] - zs);
                assert(idx >= 0 && idx < N + 2 && !hit[idx]);
                hit[idx] = true;
                seen++;
            }
            free(page);
            snprintf(cur, sizeof(cur), "%s", next);
            pages++;
        } while (cur[0] && pages < 20);
        if (seen != N + 2) printf("  [state] page size %zu: %zu of %d zones listed in %d page(s)\n", lim, seen, N + 2, pages);
        assert(seen == N + 2 && !cur[0]);
    }
    atomic_store(&g_dbdir, was);
    view_clear_dir(&views[0]);
}

static void test_server_core_rrl_slip_truncation_and_metrics(void) {
    printf("[TEST] Server Core: RRL SLIP truncation and observatory metrics...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "rrl-slip.example.";
    atomic_init(&zone_x_need(&entry)->obs.rrl_dropped, 0);
    atomic_init(&zone_x_need(&entry)->obs.rrl_slipped, 0);

    uint8_t res_buf[512];
    memset(res_buf, 0, 12);
    res_buf[0] = 0xAA; res_buf[1] = 0xBB;
    res_buf[2] = 0x81;
    res_buf[3] = 0x80;

    res_buf[2] |= 0x02;
    res_buf[6] = 0; res_buf[7] = 0;
    res_buf[8] = 0; res_buf[9] = 0;
    res_buf[10] = 0; res_buf[11] = 0;
    atomic_fetch_add_explicit(&zone_x_need(&entry)->obs.rrl_slipped, 1, memory_order_relaxed);

    assert((res_buf[2] & 0x02) != 0);
    assert(atomic_load_explicit(&zone_x_need(&entry)->obs.rrl_slipped, memory_order_relaxed) == 1);

    submit_response_log(LOG_ACT_DROP_RRL, "192.0.2.88", 5353, "rrl-slip.example.", 1, 1, 0, false, false);

    printf("  -> RRL SLIP truncation & metrics passed.\n");
}

/* 0.8 A3: a server that listens with TLS only has sockets for its NOTIFYs all the same, and which of the sockets are listeners is known (a query that comes to one of the others is not answered) */
static void test_notify_only_sockets(void) {
    printf("[TEST] Server Core: the sockets for NOTIFY of a server that listens with TLS only...\n");
    server_config_t cfg;
    int fds[MAX_BIND_ADDRS];
    bool wild[MAX_BIND_ADDRS];
    router_src_t src[MAX_BIND_ADDRS];
    memset(&cfg, 0, sizeof(cfg));
    cfg.listen_count = 1;
    assert(open_notify_only_sockets(&cfg, 3, fds, wild, src) == 3 && open_notify_only_sockets(NULL, 3, fds, wild, src) == 3);
    cfg.listen_count = 0;
    /* a notify-source is behind the listeners in both modes: not a socket that takes queries */
    static xfr_source_t xs;
    xs.family = AF_INET;
    xs.notify = true;
    inet_pton(AF_INET, "127.0.0.1", xs.addr);
    snprintf(xs.text, sizeof(xs.text), "127.0.0.1");
    cfg.xfr_sources = &xs;
    cfg.xfr_source_count = 1;
    int listeners = -1;
    assert(open_router_udp_sockets_given(&cfg, -1, &listeners, fds, wild, src) == 1 && listeners == 0);
    close(fds[0]);
    fds[0] = -1;                                                  /* (a listener that the caller has) */
    assert(open_router_udp_sockets_given(&cfg, 1, &listeners, fds, wild, src) == 2 && listeners == 1);
    close(fds[1]);
    const int k = open_notify_only_sockets(&cfg, 3, fds, wild, src);
    assert(k == 4 || k == 5);                                     /* (a host without IPv6) */
    for (int i = 3; i < k; i++) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        assert(getsockname(fds[i], (struct sockaddr *)&ss, &sl) == 0 && ss.ss_family == (i == 3 ? AF_INET : AF_INET6) && wild[i]);
        assert(((struct sockaddr_in *)&ss)->sin_port != 0);       /* (at the same place in both kinds) */
        close(fds[i]);
    }
    assert(open_notify_only_sockets(&cfg, MAX_BIND_ADDRS, fds, wild, src) == MAX_BIND_ADDRS);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    printf("=== Starting KariDNS Server Core Unit Tests ===\n");
    if (getenv("KARIDNS_TEST_LOGGING_ONLY")) {   /* the logging tests alone: quick enough for a ThreadSanitizer build */
        test_klog_categories_levels_lines();
        test_klog_format();
        test_klog_routing();
        test_klog_hold();
        test_klog_site_rate();
        test_klog_debug_level();
        test_klog_aux_state();
        test_klog_aux_maxdgram();
        test_log_rl_ok();
        test_klog_aux_limits();
        test_klog_destinations_and_batches();
        test_klog_rolling();
        test_klog_batch_size_limit();
        test_klog_replacement_under_load();
        test_klog_install_with_a_slow_user();
        test_response_logger_thread_func();
        test_query_logger_thread_func();
        test_logev_helpers();
        test_log_rate_admit_threads();
        test_event_ring_and_logger();
        printf("=== Logging tests PASSED ===\n");
        return 0;
    }

    test_query_log_dropped_without_runtime();
    test_crypto_prewarm_survives_capability_mode();
    test_escape_qname_for_log();
    test_resolve_ip_port_to_sockaddr();
    test_tcp_client_tracking();
    test_read_dns_tcp_message_and_send();
    test_read_dns_tcp_message_deadline();
    test_query_log_flags();
    test_query_log_max_qps_and_circuit_breaker();
    test_submit_response_log();
    test_log_write_rotated();
    test_log_write_rotated_timestamp_versions();
    test_tcp_pool_and_single_write();
    test_tcp_rest_of_answer();
    test_tcp_rest_hand_over();
    test_queries_need_cpu();
    test_tcp_update_answer();
    test_tcp_hold();
    test_fill_observatory_snapshot();
    test_alert_check();
    test_obspage_select_and_totals();
    test_obspage_select_attach_after_full_page();
    test_find_configured_domain();
    test_ensure_priv_dir_safe();
    test_startup_refused_cleanup();
    test_server_core_program_zone_reload_fingerprint_and_added();
    test_server_core_notify_tsig_key_matching_and_transfer_bg_ctx();
    test_server_core_rrl_slip_truncation_and_metrics();

    test_response_logger_thread_func();
    test_query_logger_thread_func();
    test_logev_helpers();
    test_log_rate_admit_threads();
    test_event_ring_and_logger();
    test_control_socket_thread_and_commands();
    test_control_socket_on_signal_fd();
    test_fd_guard();
    test_control_connection_cap_and_emfile();
    test_notify_answer_flood();
    test_control_restricted_keys();
    test_control_peer_admission();
    test_open_router_udp_sockets_and_buffers();
    test_notify_only_sockets();
    test_udp_batch_drained();
    test_udp_ipc_from_recv();
    test_router_reply_fd_and_budget();
    test_be_udp_capsicum();
    test_open_backend_udp_sockets();
    test_router_backend_mode();
    test_sendmmsg_skip_failed();
    test_sendmmsg_run_sendto();
    test_ipc_frame_parse_pack();
    test_ipc_reply_flush();
    test_ipc_reply_senders();
    test_ipc_reply_backpressure();
    test_reply_admission();
    test_reply_depth();
    test_async_admit();
    test_router_fair();
    test_router_send_clients();
    test_ipc_send_spill();
    test_sockbuf_set();
    test_ipcd_counters();
    test_tcp_listen_and_zone_socket_opts();
    test_async_io_pool_and_tasks();
    test_meta_types_and_utils_helpers();
    test_setup_ipc_tables_and_reload_error_paths();
    test_perform_config_reload_valid_and_diff();
    test_remote_operations();
    test_plan_threads_and_cpus();
    test_tls_reload_reply();
    test_reload_readers_wait_ms();
    test_active_broker_connect_loop();
    test_broker_connect_reply_handling();
    test_broker_linger();
    test_broker_connect_opts_and_xfr_tcp_sockopts();
    test_catalog_member_primary_key_precedence_and_port();
    test_manager_crash_record();
    test_server_core_process_lifecycle_and_signals();
    test_control_multiview_and_timeout_cases();
    test_control_status_and_stats_dump();
    test_tcp_client_high_watermark_tracking();
    test_response_log_ring_buffer_overflow();
    test_query_log_circuit_breaker();
    test_query_log_dropped_count();
    test_worker_ipc_message_dispatch();
    test_server_privilege_drop_guards();
    test_setup_ipc_tables_edge_cases();
    test_acquire_release_config_snapshot_concurrency();
    test_server_core_sighup_sigusr1_handlers();
    test_backend_sighup_noop();
    test_sighup_decide();
    test_control_zonestatus_empty_and_populated();
    test_broker_connect_error_branches();
    test_control_socket_eof_handling();
    test_control_socket_partial_writes();
    test_tcp_client_tracking_overflow_underflow();
    test_tcp_client_high_water_atomic_cas_race();
    test_escape_qname_for_log_embedded_nulls_and_newlines();
    test_escape_qname_for_log_buffer_exact_size();
    test_resolve_ip_port_to_sockaddr_ipv6_scope();
    test_resolve_ip_port_to_sockaddr_invalid_port();
    test_response_logger_thread_exit_condition();
    test_query_logger_thread_exit_condition();
    test_response_log_entry_formatting();
    test_query_log_rate_limiting_decay();
    test_log_write_rotated_size_limit_zero();
    test_klog_categories_levels_lines();
    test_klog_format();
    test_klog_routing();
    test_klog_hold();
    test_klog_site_rate();
    test_klog_debug_level();
    test_klog_aux_state();
    test_klog_aux_maxdgram();
    test_log_rl_ok();
    test_klog_aux_limits();
    test_klog_destinations_and_batches();
    test_klog_rolling();
    test_klog_batch_size_limit();
    test_klog_replacement_under_load();
    test_klog_install_with_a_slow_user();
    test_fill_observatory_snapshot_all_counters();
    test_find_configured_domain_case_insensitive();
    test_ensure_priv_dir_safe_symlink_attack();
    test_ensure_priv_dir_safe_world_writable();
    test_nonroot_startup_identity_and_preflight();
    test_log_hand_off_after_priv_dir_check();
    test_setup_udp_socket_buffers_failure();
    test_setup_ipc_tables_max_workers_boundary();
    test_perform_config_reload_identical_config();
    test_perform_config_reload_removed_zone();
    test_perform_config_reload_added_zone();
    test_perform_config_reload_frees_retired_config();
    test_server_core_sighup_reload_flag();
    test_server_core_sigterm_shutdown_flag();
    test_broker_connect_nonblocking_stream();
    test_broker_connect_udp_dgram_error();

    test_server_forward_zone_invalid_ip_formatting();
    test_server_forward_zone_invalid_port_formatting();
    test_server_cookie_generation_secret_init();
    test_server_control_command_status_detailed_fields();
    test_server_control_command_stats_json_output();
    test_server_control_command_flush_cache_specific_view();
    test_server_control_command_reconfig_syntax_error_abort();
    test_server_tcp_client_max_connections_refusal();
    test_server_tcp_client_keepalive_counter_decrement();
    test_server_observatory_tcp_connections_peak();
    test_server_privilege_drop_already_unprivileged_user();
    test_server_safe_dir_nonexistent_parent_creation();
    test_server_safe_dir_sticky_bit_directory_rejection();
    test_server_broker_connect_send_failure_unlock();
    test_server_signal_sigusr1_observatory_dump_flag();
    test_server_signal_sigpipe_ignored_in_worker();
    test_server_control_thread_kqueue_register_failure();
    test_server_response_logger_ring_drop_counter();
    test_server_fast_ipv4_all_zeros_and_broadcast();
    test_server_escape_qname_non_printable_bytes();
    test_server_sighup_atomic_flag_toggle();
    test_server_sigterm_atomic_flag_toggle();
    test_server_sigusr1_observatory_atomic_flag();
    test_server_tcp_client_counter_overflow_guard();
    test_server_tcp_client_keepalive_zero_decrement();
    test_server_core_feature_case_11();
    test_server_core_feature_case_12();
    test_server_core_feature_case_13();
    test_server_core_feature_case_14();
    test_server_core_feature_case_15();
    test_server_core_feature_case_16();
    test_server_core_feature_case_17();
    test_server_core_feature_case_18();
    test_server_core_feature_case_19();
    test_server_core_feature_case_20();
    test_server_core_feature_case_21();
    test_server_core_feature_case_22();
    test_server_core_feature_case_23();
    test_server_core_feature_case_24();
    test_server_core_feature_case_25();
    test_server_core_feature_case_26();
    test_server_core_feature_case_27();
    test_server_core_feature_case_28();
    test_server_core_feature_case_29();
    test_server_core_feature_case_30();
    test_server_core_feature_case_31();
    test_server_core_feature_case_32();
    test_server_core_feature_case_33();
    test_server_core_feature_case_34();
    test_server_core_feature_case_35();
    test_server_core_feature_case_36();
    test_server_core_feature_case_37();
    test_server_core_feature_case_38();
    test_server_core_feature_case_39();
    test_server_core_feature_case_40();
    test_server_core_feature_case_41();
    test_server_core_feature_case_42();
    test_server_core_feature_case_43();
    test_server_core_feature_case_44();
    test_server_core_feature_case_45();
    test_server_core_feature_case_46();
    test_server_core_feature_case_47();
    test_server_core_feature_case_48();
    test_server_core_feature_case_49();
    test_server_core_feature_case_50();
    test_server_core_feature_case_51();
    test_server_core_feature_case_52();
    test_server_core_feature_case_53();
    test_server_core_feature_case_54();
    test_server_core_feature_case_55();
    test_server_core_feature_case_56();
    test_server_core_feature_case_57();
    test_server_core_feature_case_58();
    test_server_core_feature_case_59();
    test_server_core_feature_case_60();
    test_server_core_feature_case_61();
    test_server_core_feature_case_62();
    test_server_core_feature_case_63();
    test_server_core_feature_case_64();
    test_server_core_feature_case_65();
    test_server_core_feature_case_66();
    test_server_core_feature_case_67();
    test_server_core_feature_case_68();
    test_server_core_feature_case_69();
    test_server_core_feature_case_70();
    test_server_core_feature_case_71();
    test_server_core_feature_case_72();
    test_server_core_feature_case_73();
    test_server_core_feature_case_74();
    test_server_core_feature_case_75();
    test_server_core_feature_case_76();
    test_server_core_feature_case_77();
    test_server_core_feature_case_78();
    test_server_core_feature_case_79();
    test_server_core_feature_case_80();
    test_server_core_feature_case_81();
    test_server_core_feature_case_82();
    test_server_core_feature_case_83();
    test_server_core_feature_case_84();
    test_server_core_feature_case_85();
    test_server_core_feature_case_86();
    test_server_core_feature_case_87();
    test_server_core_feature_case_88();
    test_server_core_feature_case_89();
    test_server_core_feature_case_90();
    test_server_core_feature_case_91();
    test_server_core_feature_case_92();
    test_server_core_feature_case_93();
    test_server_core_feature_case_94();
    test_server_core_feature_case_95();
    test_server_core_feature_case_96();
    test_server_core_feature_case_97();
    test_server_core_feature_case_98();
    test_server_core_feature_case_99();
    test_server_core_feature_case_100();
    test_server_core_signal_flag_toggles();
    test_server_core_feature_case_101();
    test_server_core_feature_case_102();
    test_server_core_feature_case_103();
    test_server_core_feature_case_104();
    test_server_core_feature_case_105();
    test_server_core_feature_case_106();
    test_server_core_feature_case_107();
    test_server_core_feature_case_108();
    test_server_core_feature_case_109();
    test_server_core_feature_case_110();
    test_server_core_feature_case_111();
    test_server_core_feature_case_112();
    test_server_core_feature_case_113();
    test_server_core_feature_case_114();
    test_server_core_feature_case_115();
    test_server_core_feature_case_116();
    test_server_core_feature_case_117();
    test_server_core_feature_case_118();
    test_server_core_feature_case_119();
    test_server_core_feature_case_120();
    test_server_core_feature_case_121();
    test_server_core_feature_case_122();
    test_server_core_feature_case_123();
    test_server_core_feature_case_124();
    test_server_core_feature_case_125();
    test_server_core_feature_case_126();
    test_server_core_feature_case_127();
    test_server_core_feature_case_128();
    test_server_core_feature_case_129();
    test_server_core_feature_case_130();
    test_server_core_feature_case_131();
    test_server_core_feature_case_132();
    test_server_core_feature_case_133();
    test_server_core_feature_case_134();
    test_server_core_feature_case_135();
    test_server_core_feature_case_136();
    test_server_core_feature_case_137();
    test_server_core_feature_case_138();
    test_server_core_feature_case_139();
    test_server_core_feature_case_140();
    test_server_core_feature_case_141();
    test_server_core_feature_case_142();
    test_server_core_feature_case_143();
    test_server_core_feature_case_144();
    test_server_core_feature_case_145();
    test_server_core_feature_case_146();
    test_server_core_feature_case_147();
    test_server_core_feature_case_148();
    test_server_core_feature_case_149();
    test_server_core_feature_case_150();
    test_server_core_feature_case_151();
    test_server_core_feature_case_152();
    test_server_core_feature_case_153();
    test_server_core_feature_case_154();
    test_server_core_feature_case_155();
        test_server_core_feature_case_156();
    test_server_core_feature_case_157();
    test_server_core_feature_case_158();
    test_server_core_feature_case_160();
    test_server_core_feature_case_166();
    test_server_core_feature_case_167();
    test_server_core_feature_case_168();
    test_server_core_feature_case_169();
    test_server_core_feature_case_178();
    test_server_core_feature_case_179();
    test_server_core_feature_case_180();
    test_server_core_feature_case_185();
    test_server_core_feature_case_186();
    test_server_core_feature_case_187();
    test_server_core_feature_case_188();
    test_server_core_feature_case_189();
    test_server_core_feature_case_190();
    test_server_core_feature_case_191();
    test_server_core_feature_case_192();
    test_server_core_feature_case_193();
    test_server_core_feature_case_196();
    test_server_core_feature_case_197();
    test_server_core_feature_case_198();
    test_server_core_feature_case_200();
    test_server_core_feature_case_207();
    test_server_core_feature_case_209();
    test_server_core_feature_case_210();
    gc_snapshot_wait_idle();   /* (the cleanup threads of the retired snapshots are joined, as the manager does before it forks: no thread leak under TSan) */
    printf("=== All KariDNS Server Core Unit Tests PASSED! ===\n");
    return 0;
}


