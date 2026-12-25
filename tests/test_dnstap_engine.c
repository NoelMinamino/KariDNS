#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <stdarg.h>
#include <time.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif
#include <arpa/inet.h>
#include <netinet/in.h>

#include "dns_wire.h"
#include "dns_dnstap.h"
#include "dns_server_internal.h"

// Mock globals
_Atomic int g_control_kq = -1;
int g_notify_ipc[2] = {-1, -1};
int g_broker_sock = -1;
config_rcu_t g_config_db;
_Atomic int g_xfers_running = 0;
_Atomic int g_worker_count = ATOMIC_VAR_INIT(0);
_Atomic(worker_ctx_t *) g_worker_ctxs = ATOMIC_VAR_INIT(NULL);
int g_cwd_fd = -1;
char g_startup_cwd[PATH_MAX] = "";

#include <fcntl.h>

/* The lines the code logs, kept for the checks of the loss messages (0.7); the sender thread writes them while the test reads */
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_log_lines[256][256];
static int g_log_count;

void syslog(int priority, const char *format, ...) {
    (void)priority;
    char line[256];
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    pthread_mutex_lock(&g_log_mu);
    if (g_log_count < 256) snprintf(g_log_lines[g_log_count++], sizeof(g_log_lines[0]), "%s", line);
    pthread_mutex_unlock(&g_log_mu);
}

/* the number of logged lines that contain `s`; with `out`, the last of them is copied there */
static int log_lines_with(const char *s, char *out, size_t out_cap) {
    int n = 0;
    pthread_mutex_lock(&g_log_mu);
    for (int i = 0; i < g_log_count; i++)
        if (strstr(g_log_lines[i], s)) {
            n++;
            if (out) snprintf(out, out_cap, "%s", g_log_lines[i]);
        }
    pthread_mutex_unlock(&g_log_mu);
    return n;
}

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

/* The real broker runs in another process; the test connects directly (used by the
 * dnstap reconnect path, O-03). */
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts) {
    (void)tcp_opts;
    int s = socket(family, type, 0);
    if (s < 0) return -1;
    if (connect(s, addr, (socklen_t)addr_len) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static void test_protobuf_encoders(void) {
    printf("[TEST] DNSTAP: Protobuf basic field encoding...\n");
    uint8_t buf[128];

    // 1. pb_encode_varint
    // Single byte (0..127)
    size_t len = pb_encode_varint(buf, sizeof(buf), 0);
    assert(len == 1 && buf[0] == 0x00);

    len = pb_encode_varint(buf, sizeof(buf), 1);
    assert(len == 1 && buf[0] == 0x01);

    len = pb_encode_varint(buf, sizeof(buf), 127);
    assert(len == 1 && buf[0] == 0x7F);

    // Multi-byte (128 -> 0x80 0x01)
    len = pb_encode_varint(buf, sizeof(buf), 128);
    assert(len == 2 && buf[0] == 0x80 && buf[1] == 0x01);

    len = pb_encode_varint(buf, sizeof(buf), 300);
    assert(len == 2 && buf[0] == 0xAC && buf[1] == 0x02);

    // Large 64-bit value
    len = pb_encode_varint(buf, sizeof(buf), 0xFFFFFFFFFFFFFFFFULL);
    assert(len == 10);

    // Buffer capacity boundary
    len = pb_encode_varint(buf, 1, 300);
    assert(len == 0); // overflow

    // 2. pb_encode_tag
    len = pb_encode_tag(buf, sizeof(buf), 1, PB_WT_VARINT);
    assert(len == 1 && buf[0] == ((1 << 3) | PB_WT_VARINT));

    len = pb_encode_tag(buf, sizeof(buf), 2, PB_WT_LEN);
    assert(len == 1 && buf[0] == ((2 << 3) | PB_WT_LEN));

    len = pb_encode_tag(buf, 0, 1, PB_WT_VARINT);
    assert(len == 0);

    // 3. pb_encode_varint_field
    len = pb_encode_varint_field(buf, sizeof(buf), 3, 42);
    assert(len == 2);
    assert(buf[0] == ((3 << 3) | PB_WT_VARINT));
    assert(buf[1] == 42);

    len = pb_encode_varint_field(buf, 1, 3, 42);
    assert(len == 0);

    // 4. pb_encode_fixed32_field
    len = pb_encode_fixed32_field(buf, sizeof(buf), 5, 0x12345678);
    assert(len == 5);
    assert(buf[0] == ((5 << 3) | PB_WT_FIXED32));
    assert(buf[1] == 0x78 && buf[2] == 0x56 && buf[3] == 0x34 && buf[4] == 0x12);

    len = pb_encode_fixed32_field(buf, 4, 5, 0x12345678);
    assert(len == 0);

    // 5. pb_encode_bytes_field
    const uint8_t test_data[] = "hello dnstap";
    len = pb_encode_bytes_field(buf, sizeof(buf), 4, test_data, sizeof(test_data) - 1);
    assert(len == 1 + 1 + (sizeof(test_data) - 1));
    assert(buf[0] == ((4 << 3) | PB_WT_LEN));
    assert(buf[1] == (sizeof(test_data) - 1));
    assert(memcmp(buf + 2, test_data, sizeof(test_data) - 1) == 0);

    len = pb_encode_bytes_field(buf, 5, 4, test_data, sizeof(test_data) - 1);
    assert(len == 0);

    printf("  -> pb_encode_* passed.\n");
}

static void test_dnstap_build_message(void) {
    printf("[TEST] DNSTAP: Message build and wire formatting...\n");
    uint8_t out_buf[4096];

    // Setup IPv4 AUTH_QUERY meta
    dnstap_event_meta_t meta_v4_q;
    memset(&meta_v4_q, 0, sizeof(meta_v4_q));
    meta_v4_q.ts.tv_sec = 1700000000;
    meta_v4_q.ts.tv_nsec = 500000;
    meta_v4_q.message_type = 1; // AUTH_QUERY
    meta_v4_q.protocol = IPPROTO_UDP;
    
    struct sockaddr_in *sin_cli = (struct sockaddr_in *)&meta_v4_q.client_addr;
    sin_cli->sin_family = AF_INET;
    sin_cli->sin_port = htons(53535);
    inet_pton(AF_INET, "192.0.2.1", &sin_cli->sin_addr);
    meta_v4_q.client_addr_len = sizeof(struct sockaddr_in);

    uint8_t dummy_wire[] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    size_t out_len = dnstap_build_message(&meta_v4_q, dummy_wire, sizeof(dummy_wire), out_buf, sizeof(out_buf));
    assert(out_len > 0);

    // Setup IPv6 AUTH_RESPONSE meta with server addr
    dnstap_event_meta_t meta_v6_r;
    memset(&meta_v6_r, 0, sizeof(meta_v6_r));
    meta_v6_r.ts.tv_sec = 1700000001;
    meta_v6_r.ts.tv_nsec = 999999;
    meta_v6_r.message_type = 2; // AUTH_RESPONSE
    meta_v6_r.protocol = IPPROTO_TCP;

    struct sockaddr_in6 *sin6_cli = (struct sockaddr_in6 *)&meta_v6_r.client_addr;
    sin6_cli->sin6_family = AF_INET6;
    sin6_cli->sin6_port = htons(65432);
    inet_pton(AF_INET6, "2001:db8::1", &sin6_cli->sin6_addr);
    meta_v6_r.client_addr_len = sizeof(struct sockaddr_in6);

    struct sockaddr_in6 *sin6_srv = (struct sockaddr_in6 *)&meta_v6_r.server_addr;
    sin6_srv->sin6_family = AF_INET6;
    sin6_srv->sin6_port = htons(53);
    inet_pton(AF_INET6, "2001:db8::53", &sin6_srv->sin6_addr);
    meta_v6_r.server_addr_len = sizeof(struct sockaddr_in6);
    meta_v6_r.has_server_addr = true;

    out_len = dnstap_build_message(&meta_v6_r, dummy_wire, sizeof(dummy_wire), out_buf, sizeof(out_buf));
    assert(out_len > 0);
    /* 0.8 A3: DNS over TLS is SocketProtocol DOT (3), the same frame otherwise */
    {
        dnstap_event_meta_t dot = meta_v6_r;
        uint8_t dot_buf[sizeof(out_buf)];
        dot.protocol = DNSTAP_PROTO_DOT;
        assert(dnstap_build_message(&dot, dummy_wire, sizeof(dummy_wire), dot_buf, sizeof(dot_buf)) == out_len);
        size_t diff = 0, at = 0;
        for (size_t i = 0; i < out_len; i++)
            if (dot_buf[i] != out_buf[i]) diff++, at = i;
        assert(diff == 1 && at > 0 && out_buf[at - 1] == 0x18 && out_buf[at] == 2 && dot_buf[at] == 3);
    }

    // Test IPv4 server addr with port 0 and non-zero
    dnstap_event_meta_t meta_v4_srv;
    memset(&meta_v4_srv, 0, sizeof(meta_v4_srv));
    meta_v4_srv.message_type = 2;
    meta_v4_srv.has_server_addr = true;
    struct sockaddr_in *sin_srv = (struct sockaddr_in *)&meta_v4_srv.server_addr;
    sin_srv->sin_family = AF_INET;
    sin_srv->sin_port = htons(53);
    inet_pton(AF_INET, "192.0.2.53", &sin_srv->sin_addr);
    meta_v4_srv.server_addr_len = sizeof(struct sockaddr_in);

    out_len = dnstap_build_message(&meta_v4_srv, dummy_wire, sizeof(dummy_wire), out_buf, sizeof(out_buf));
    assert(out_len > 0);

    /* low batch L3, dns_dnstap.c [1]: the largest message (a 64 KB wire of an AXFR message, IPv6 addresses both ways, a 255 octet
     * query_zone) fits the buffers of the sender thread; the wire is in the frame whole.  When a field does not fit, the frame is
     * not built at all (0), instead of going out with the field missing. */
    {
        uint8_t *big_wire = malloc(65535);
        uint8_t *big_out = malloc(DNSTAP_FRAME_BUF_SIZE);
        assert(big_wire && big_out);
        memset(big_wire, 0x5A, 65535);
        dnstap_event_meta_t m = meta_v6_r;
        m.query_zone_len = sizeof(m.query_zone);
        memset(m.query_zone, 0x01, sizeof(m.query_zone));
        size_t n = dnstap_build_message(&m, big_wire, 65535, big_out, DNSTAP_FRAME_BUF_SIZE);
        assert(n > 65535 && n < DNSTAP_FRAME_BUF_SIZE);
        /* the 65535 octets of the wire and the 255 of the zone name are in it */
        assert(memmem(big_out, n, big_wire, 65535) != NULL);
        assert(memmem(big_out, n, m.query_zone, sizeof(m.query_zone)) != NULL);
        assert(dnstap_build_message(&m, big_wire, 65535, big_out, 65535) == 0);        /* the wire alone does not fit: nothing is built */
        assert(dnstap_build_message(&m, big_wire, 65535, big_out, 20) == 0);
        assert(dnstap_build_message(&m, dummy_wire, sizeof(dummy_wire), big_out, 20) == 0);   /* ... a small one that does not fit either */
        free(big_wire);
        free(big_out);
    }

    printf("  -> dnstap_build_message passed.\n");
}

static void test_fill_dnstap_event(void) {
    printf("[TEST] DNSTAP: fill_dnstap_event & wire truncation count...\n");
    dnstap_event_meta_t meta;
    uint8_t wire_dst[16];
    size_t out_wire_len = 0;
    uint8_t wire_src[64];
    memset(wire_src, 0xAB, sizeof(wire_src));

    struct sockaddr_in cli;
    cli.sin_family = AF_INET;
    cli.sin_port = htons(1053);
    cli.sin_addr.s_addr = htonl(0x7F000001);

    struct sockaddr_in srv;
    srv.sin_family = AF_INET;
    srv.sin_port = htons(53);
    srv.sin_addr.s_addr = htonl(0x7F000001);

    uint64_t trunc_before = atomic_load(&g_dnstap_truncated_total);
    fill_dnstap_event(&meta, wire_dst, sizeof(wire_dst), &out_wire_len,
                      1, wire_src, sizeof(wire_src),
                      &cli, sizeof(cli), &srv, true, IPPROTO_UDP);
    
    assert(out_wire_len == sizeof(wire_dst));
    assert(atomic_load(&g_dnstap_truncated_total) == trunc_before + 1);
    assert(meta.message_type == 1);
    assert(meta.protocol == IPPROTO_UDP);
    assert(meta.has_server_addr == true);

    // Test with NULL addresses
    fill_dnstap_event(&meta, wire_dst, sizeof(wire_dst), &out_wire_len,
                      2, wire_src, 10,
                      NULL, 0, NULL, false, IPPROTO_TCP);
    assert(out_wire_len == 10);
    assert(meta.client_addr_len == 0);
    assert(meta.has_server_addr == false);

    /* Regression: the UDP path passes a compact ipc_sockaddr_t (<= 28 bytes),
     * not a sockaddr_storage. fill_dnstap_event() must copy only what the
     * address family guarantees; it used to memcpy sizeof(sockaddr_storage)
     * (128 bytes) and over-read the caller's object (ASan: stack-buffer-overflow).
     * The 0xCD canary makes the bug visible even without a sanitizer. */
    {
        struct { struct sockaddr_in sin; uint8_t canary[112]; } pack4;
        memset(&pack4, 0xCD, sizeof(pack4));
        memset(&pack4.sin, 0, sizeof(pack4.sin));
        pack4.sin.sin_family = AF_INET;
        pack4.sin.sin_port = htons(53);
        pack4.sin.sin_addr.s_addr = htonl(0xC0000201);
        memset(&meta, 0xEE, sizeof(meta));
        fill_dnstap_event(&meta, wire_dst, sizeof(wire_dst), &out_wire_len,
                          1, wire_src, 4, &cli, sizeof(cli), &pack4.sin, true, IPPROTO_UDP);
        assert(meta.has_server_addr == true);
        assert(meta.server_addr_len == sizeof(struct sockaddr_in));
        assert(memcmp(&meta.server_addr, &pack4.sin, sizeof(struct sockaddr_in)) == 0);
        const uint8_t *tail = (const uint8_t *)&meta.server_addr + sizeof(struct sockaddr_in);
        for (size_t i = 0; i < sizeof(meta.server_addr) - sizeof(struct sockaddr_in); i++)
            assert(tail[i] == 0);   /* no canary bytes leaked from beyond the sockaddr_in */

        struct { struct sockaddr_in6 sin6; uint8_t canary[100]; } pack6;
        memset(&pack6, 0xCD, sizeof(pack6));
        memset(&pack6.sin6, 0, sizeof(pack6.sin6));
        pack6.sin6.sin6_family = AF_INET6;
        pack6.sin6.sin6_port = htons(53);
        pack6.sin6.sin6_addr.s6_addr[0] = 0x20; pack6.sin6.sin6_addr.s6_addr[1] = 0x01;
        pack6.sin6.sin6_addr.s6_addr[2] = 0x0d; pack6.sin6.sin6_addr.s6_addr[3] = 0xb8;
        pack6.sin6.sin6_addr.s6_addr[15] = 0x35;
        memset(&meta, 0xEE, sizeof(meta));
        fill_dnstap_event(&meta, wire_dst, sizeof(wire_dst), &out_wire_len,
                          2, wire_src, 4, &cli, sizeof(cli), &pack6.sin6, true, IPPROTO_UDP);
        assert(meta.server_addr_len == sizeof(struct sockaddr_in6));
        assert(memcmp(&meta.server_addr, &pack6.sin6, sizeof(struct sockaddr_in6)) == 0);
        tail = (const uint8_t *)&meta.server_addr + sizeof(struct sockaddr_in6);
        for (size_t i = 0; i < sizeof(meta.server_addr) - sizeof(struct sockaddr_in6); i++)
            assert(tail[i] == 0);
    }

    printf("  -> fill_dnstap_event passed.\n");
}

static void test_dnstap_send_frame_socketpair(void) {
    printf("[TEST] DNSTAP: dnstap_send_frame with socketpair...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    g_dnstap_sock = sv[0];
    atomic_store(&g_dnstap_connected, true);

    dnstap_event_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    meta.message_type = 1;
    meta.protocol = IPPROTO_UDP;
    uint8_t wire[12] = { 0x01, 0x02 };
    uint8_t scratch[4096];

    bool ok = dnstap_send_frame(&meta, wire, sizeof(wire), scratch, sizeof(scratch));
    assert(ok == true);

    // Read frame from sv[1]
    uint32_t be_len = 0;
    ssize_t r = recv(sv[1], &be_len, 4, 0);
    assert(r == 4);
    uint32_t payload_len = ntohl(be_len);
    assert(payload_len > 0);

    uint8_t rcv_payload[4096];
    r = recv(sv[1], rcv_payload, payload_len, 0);
    assert(r == (ssize_t)payload_len);

    close(sv[0]);
    close(sv[1]);
    g_dnstap_sock = -1;
    atomic_store(&g_dnstap_connected, false);

    printf("  -> dnstap_send_frame passed.\n");
}

static void test_dnstap_rings_and_queuing(void) {
    printf("[TEST] DNSTAP: Worker SPSC ring and Aux MPSC ring queuing...\n");
    
    // Test 1: Worker ring
    static worker_ctx_t worker;   /* (2 MB: not on the stack) */
    memset(&worker, 0, sizeof(worker));
    worker.dnstap_ring.size = 4;
    worker.dnstap_ring.mask = 3;
    worker.dnstap_ring.events = calloc(4, sizeof(dnstap_event_t));
    atomic_init(&worker.dnstap_ring.head, 0);
    atomic_init(&worker.dnstap_ring.tail, 0);
    atomic_init(&worker.dnstap_ring.dropped, 0);

    atomic_store(&g_dnstap_connected, true);

    uint8_t dummy[10] = {0};
    for (int i = 0; i < 4; i++) {
        write_dnstap_event(&worker, 1, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    }
    assert(atomic_load(&worker.dnstap_ring.head) == 4);
    assert(atomic_load(&worker.dnstap_ring.dropped) == 0);

    // 5th write should drop
    write_dnstap_event(&worker, 1, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    assert(atomic_load(&worker.dnstap_ring.dropped) == 1);

    // Test 2: Aux ring (ctx == NULL)
    g_aux_dnstap_ring.size = 4;
    g_aux_dnstap_ring.mask = 3;
    g_aux_dnstap_ring.events = calloc(4, sizeof(dnstap_aux_event_t));
    atomic_init(&g_aux_dnstap_ring.head, 0);
    atomic_init(&g_aux_dnstap_ring.tail, 0);
    atomic_init(&g_aux_dnstap_ring.dropped, 0);

    for (int i = 0; i < 4; i++) {
        write_dnstap_event(NULL, 2, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_TCP);
    }
    assert(atomic_load(&g_aux_dnstap_ring.head) == 4);
    assert(atomic_load(&g_aux_dnstap_ring.dropped) == 0);

    // 5th write on aux ring should drop
    write_dnstap_event(NULL, 2, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_TCP);
    assert(atomic_load(&g_aux_dnstap_ring.dropped) == 1);

    // Test 3: message type filter (dnstap { log-queries; log-responses; })
    atomic_store(&worker.dnstap_ring.head, 0);
    atomic_store(&worker.dnstap_ring.tail, 0);
    atomic_store(&worker.dnstap_ring.dropped, 0);
    dnstap_set_message_types(false, true);   // responses only
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_QUERY, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    assert(atomic_load(&worker.dnstap_ring.head) == 0);
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_RESPONSE, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    assert(atomic_load(&worker.dnstap_ring.head) == 1);
    dnstap_set_message_types(true, false);   // queries only
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_RESPONSE, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    assert(atomic_load(&worker.dnstap_ring.head) == 1);
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_QUERY, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    assert(atomic_load(&worker.dnstap_ring.head) == 2);
    write_dnstap_event(&worker, 200, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);  // out-of-range type
    assert(atomic_load(&worker.dnstap_ring.head) == 2);
    dnstap_set_message_types(true, true);
    assert(atomic_load(&worker.dnstap_ring.dropped) == 0);

    free(worker.dnstap_ring.events);
    free(g_aux_dnstap_ring.events);
    g_aux_dnstap_ring.events = NULL;
    atomic_store(&g_dnstap_connected, false);

    printf("  -> dnstap rings passed.\n");
}

static void *mock_framestream_server(void *arg) {
    int srv_fd = *(int *)arg;
    struct sockaddr_un cli_addr;
    socklen_t cli_len = sizeof(cli_addr);
    int cli_fd = accept(srv_fd, (struct sockaddr *)&cli_addr, &cli_len);
    if (cli_fd < 0) return NULL;

    // 1. Receive READY frame from client
    uint32_t ready_hdr[5];
    ssize_t r = recv(cli_fd, ready_hdr, sizeof(ready_hdr), MSG_WAITALL);
    if (r == sizeof(ready_hdr)) {
        char ct[64] = {0};
        uint32_t ct_len = ntohl(ready_hdr[4]);
        if (ct_len < sizeof(ct)) {
            recv(cli_fd, ct, ct_len, MSG_WAITALL);
        }
    }

    // 2. Send ACCEPT frame: escape(4B, 0) + len(4B, 34) + type(4B, 1) + field(4B, 1) + ct_len(4B, 22) + "protobuf:dnstap.Dnstap" (22B)
    const char ct_str[] = "protobuf:dnstap.Dnstap";
    uint32_t ct_len = (uint32_t)(sizeof(ct_str) - 1);
    uint32_t payload_len = 4 + 4 + 4 + ct_len;
    uint32_t acc_hdr[5];
    acc_hdr[0] = htonl(FSTRM_ESCAPE_ZERO);
    acc_hdr[1] = htonl(payload_len);
    acc_hdr[2] = htonl(FSTRM_CONTROL_ACCEPT);
    acc_hdr[3] = htonl(FSTRM_CONTROL_FIELD_CONTENT_TYPE);
    acc_hdr[4] = htonl(ct_len);

    send(cli_fd, acc_hdr, sizeof(acc_hdr), 0);
    send(cli_fd, ct_str, ct_len, 0);

    // 3. Receive START frame from client
    uint32_t start_hdr[5];
    r = recv(cli_fd, start_hdr, sizeof(start_hdr), MSG_WAITALL);
    if (r == sizeof(start_hdr)) {
        char ct_start[64] = {0};
        uint32_t start_ct_len = ntohl(start_hdr[4]);
        if (start_ct_len < sizeof(ct_start)) {
            recv(cli_fd, ct_start, start_ct_len, MSG_WAITALL);
        }
    }

    close(cli_fd);
    return NULL;
}

static void test_dnstap_handshake(void) {
    printf("[TEST] DNSTAP: Mock Frame Streams handshake...\n");
    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/test_dnstap_%d.sock", (int)getpid());
    unlink(sock_path);

    int srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(srv_fd >= 0);

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);

    assert(bind(srv_fd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    assert(listen(srv_fd, 1) == 0);

    pthread_t th;
    pthread_create(&th, NULL, mock_framestream_server, &srv_fd);

    int sock = dnstap_connect_and_handshake(sock_path, "karidns-test-id", "1.0.0");
    assert(sock >= 0);
#ifdef __FreeBSD__
    /* C-2 (review 2026-11-22): the socket comes back with its rights cut already, before any sender thread can see it (the sandbox entry no
     * longer limits a descriptor the sender may have closed or replaced meanwhile): what dnstap needs, no CAP_CONNECT / CAP_BIND / CAP_ACCEPT */
    {
        cap_rights_t got;
        assert(cap_rights_get(sock, &got) == 0);
        assert(cap_rights_is_set(&got, CAP_WRITE, CAP_SEND, CAP_RECV, CAP_EVENT));
        assert(!cap_rights_is_set(&got, CAP_CONNECT));
        assert(!cap_rights_is_set(&got, CAP_BIND));
        assert(!cap_rights_is_set(&got, CAP_ACCEPT));
    }
#endif

    pthread_join(th, NULL);
    close(sock);
    close(srv_fd);
    unlink(sock_path);

    printf("  -> dnstap handshake passed.\n");
}

/* A collector whose ACCEPT lists the content type `ct` (NULL: no content type field at all) and which then reads START, if there is one */
typedef struct { int srv_fd; const char *ct; bool got_start; } accept_mock_t;

static void *mock_accept_with_type(void *arg) {
    accept_mock_t *m = (accept_mock_t *)arg;
    int cli_fd = accept(m->srv_fd, NULL, NULL);
    if (cli_fd < 0) return NULL;
    uint8_t buf[64];
    uint32_t ready_hdr[5];
    if (recv(cli_fd, ready_hdr, sizeof(ready_hdr), MSG_WAITALL) == (ssize_t)sizeof(ready_hdr)) {
        uint32_t n = ntohl(ready_hdr[4]);
        if (n < sizeof(buf)) recv(cli_fd, buf, n, MSG_WAITALL);
    }
    uint32_t ct_len = m->ct ? (uint32_t)strlen(m->ct) : 0;
    uint32_t hdr[5] = { htonl(FSTRM_ESCAPE_ZERO), htonl(m->ct ? 4 + 4 + 4 + ct_len : 4), htonl(FSTRM_CONTROL_ACCEPT),
                        htonl(FSTRM_CONTROL_FIELD_CONTENT_TYPE), htonl(ct_len) };
    send(cli_fd, hdr, m->ct ? sizeof(hdr) : 12, 0);
    if (m->ct) send(cli_fd, m->ct, ct_len, 0);
    uint32_t start_hdr[5];
    m->got_start = recv(cli_fd, start_hdr, sizeof(start_hdr), MSG_WAITALL) == (ssize_t)sizeof(start_hdr);
    close(cli_fd);
    return NULL;
}

static void test_dnstap_handshake_content_type(void) {
    printf("[TEST] DNSTAP: the collector's ACCEPT has to list our content type...\n");
    struct { const char *ct; bool ok; } cases[] = {
        { "protobuf:dnstap.Dnstap", true },       // ours
        { "protobuf:other.Type", false },         // another one
        { NULL, true },                           // none listed: no constraint
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char sock_path[128];
        snprintf(sock_path, sizeof(sock_path), "/tmp/test_dnstap_ct_%d_%zu.sock", (int)getpid(), i);
        unlink(sock_path);
        int srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        assert(srv_fd >= 0);
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);
        assert(bind(srv_fd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
        assert(listen(srv_fd, 1) == 0);
        accept_mock_t m = { srv_fd, cases[i].ct, false };
        pthread_t th;
        pthread_create(&th, NULL, mock_accept_with_type, &m);
        int sock = dnstap_connect_and_handshake(sock_path, "id", "v");
        pthread_join(th, NULL);
        assert((sock >= 0) == cases[i].ok);
        assert(m.got_start == cases[i].ok);          // START follows only when the type was accepted
        if (sock >= 0) close(sock);
        close(srv_fd);
        unlink(sock_path);
    }
    printf("  -> dnstap content type check passed.\n");
}

static void test_dnstap_sender_thread(void) {
    printf("[TEST] DNSTAP: dnstap_sender_thread_func event draining & write failure...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_dnstap_sock = sv[0];
    atomic_store_explicit(&g_dnstap_connected, true, memory_order_release);

    static worker_ctx_t worker;   /* (2 MB: not on the stack) */
    memset(&worker, 0, sizeof(worker));
    worker.dnstap_ring.size = 16;
    worker.dnstap_ring.mask = 15;
    worker.dnstap_ring.events = calloc(16, sizeof(dnstap_event_t));
    atomic_init(&worker.dnstap_ring.head, 0);
    atomic_init(&worker.dnstap_ring.tail, 0);
    atomic_init(&worker.dnstap_ring.dropped, 0);

    atomic_store_explicit(&g_worker_ctxs, &worker, memory_order_release);
    atomic_store_explicit(&g_worker_count, 1, memory_order_release);

    memset(&g_aux_dnstap_ring, 0, sizeof(g_aux_dnstap_ring));
    g_aux_dnstap_ring.size = 16;
    g_aux_dnstap_ring.mask = 15;
    g_aux_dnstap_ring.events = calloc(16, sizeof(dnstap_aux_event_t));
    atomic_init(&g_aux_dnstap_ring.head, 0);
    atomic_init(&g_aux_dnstap_ring.tail, 0);
    atomic_init(&g_aux_dnstap_ring.dropped, 0);

    // Push an event to worker ring
    uint8_t wire[12] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01};
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family = AF_INET;
    caddr.sin_port = htons(12345);
    inet_pton(AF_INET, "127.0.0.1", &caddr.sin_addr);

    write_dnstap_event(&worker, 1, wire, sizeof(wire),
                       (struct sockaddr_storage *)&caddr, sizeof(caddr),
                       NULL, false, IPPROTO_UDP);

    // Push an event to aux ring
    write_dnstap_event(NULL, 2, wire, sizeof(wire),
                       (struct sockaddr_storage *)&caddr, sizeof(caddr),
                       NULL, false, IPPROTO_TCP);

    pthread_t th;
    assert(pthread_create(&th, NULL, dnstap_sender_thread_func, NULL) == 0);

    // Read the frames written to sv[1]
    uint8_t frame_buf[4096];
    ssize_t n = recv(sv[1], frame_buf, sizeof(frame_buf), 0);
    assert(n > 4); // Frame streams control/data frame

    // Test write failure handling by closing receiver side
    close(sv[1]);
    usleep(30000); // allow sender thread loop to encounter write error and mark disconnected

    pthread_cancel(th);
    pthread_join(th, NULL);

    free(worker.dnstap_ring.events);
    free(g_aux_dnstap_ring.events);
    memset(&g_aux_dnstap_ring, 0, sizeof(g_aux_dnstap_ring));
    atomic_store_explicit(&g_worker_ctxs, NULL, memory_order_release);
    atomic_store_explicit(&g_worker_count, 0, memory_order_release);

    // Error path tests for handshake
    assert(dnstap_connect_and_handshake("/nonexistent/dnstap_invalid_path.sock", "id", "1.0") == -1);

    printf("  -> dnstap sender thread passed.\n");
}

/* 0.7: the messages that are recorded but not delivered.  A worker ring filled past its size (queue full), messages that find no collector
 * (not queued) and the ones the sender discards from the rings while disconnected, as dnstap_get_counters() sums them; the sender's line
 * about the queue-full losses and its limit of one line per DNSTAP_LOSS_LOG_INTERVAL_MS. */
static void test_dnstap_loss_counters(void) {
    printf("[TEST] DNSTAP: loss counters, link state and the queue-full log line (0.7)...\n");
    static worker_ctx_t worker;   /* (2 MB: not on the stack) */
    memset(&worker, 0, sizeof(worker));
    worker.dnstap_ring.size = 4;
    worker.dnstap_ring.mask = 3;
    worker.dnstap_ring.events = calloc(4, sizeof(dnstap_event_t));
    assert(worker.dnstap_ring.events);
    memset(&g_aux_dnstap_ring, 0, sizeof(g_aux_dnstap_ring));
    g_aux_dnstap_ring.size = 4;
    g_aux_dnstap_ring.mask = 3;
    g_aux_dnstap_ring.events = calloc(4, sizeof(dnstap_aux_event_t));
    assert(g_aux_dnstap_ring.events);
    atomic_store(&g_worker_ctxs, &worker);
    atomic_store(&g_worker_count, 1);
    atomic_store(&g_dnstap_connected, false);

    dnstap_counters_t c0, c;
    dnstap_get_counters(&c0);
    assert(c0.link == KARIDNS_DNSTAP_LINK_OFF);
    uint8_t dummy[10] = {0};
    write_dnstap_event(&worker, 1, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);   /* no dnstap block: not a loss */
    dnstap_get_counters(&c);
    assert(c.not_connected == c0.not_connected);

    /* dnstap set up (the path is never reached: the sender's retries fail), first connected: 6 into a ring of 4 (2 dropped), 5 into the aux
     * ring of 4 (1 dropped) */
    dnstap_enable_reconnect("/nonexistent/karidns_test_dnstap_loss.sock");
    atomic_store(&g_dnstap_connected, true);
    dnstap_get_counters(&c);
    assert(c.link == KARIDNS_DNSTAP_LINK_UP);
    for (int i = 0; i < 6; i++) write_dnstap_event(&worker, 1, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    for (int i = 0; i < 5; i++) write_dnstap_event(NULL, 2, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_TCP);
    dnstap_get_counters(&c);
    assert(c.queue_full == c0.queue_full + 3);
    assert(c.not_connected == c0.not_connected);

    /* the collector is gone: 3 more are not queued (one is a type that is not selected, not counted), and the sender discards the 8 queued */
    atomic_store(&g_dnstap_connected, false);
    dnstap_set_message_types(true, false);
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_QUERY, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    write_dnstap_event(&worker, DNSTAP_MSG_AUTH_RESPONSE, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_UDP);
    write_dnstap_event(NULL, DNSTAP_MSG_AUTH_QUERY, dummy, sizeof(dummy), NULL, 0, NULL, false, IPPROTO_TCP);
    dnstap_set_message_types(true, true);
    dnstap_get_counters(&c);
    assert(c.link == KARIDNS_DNSTAP_LINK_DOWN);
    assert(c.not_connected == c0.not_connected + 2);

    int lines0 = log_lines_with("messages dropped, the queue was full", NULL, 0);
    pthread_t th;
    assert(pthread_create(&th, NULL, dnstap_sender_thread_func, NULL) == 0);
    for (int i = 0; i < 300; i++) {   /* up to 3 s: the first check is at once */
        dnstap_get_counters(&c);
        if (c.not_connected == c0.not_connected + 2 + 8 && log_lines_with("messages dropped, the queue was full", NULL, 0) > lines0) break;
        usleep(10000);
    }
    assert(c.not_connected == c0.not_connected + 2 + 8);
    char line[256] = "";
    assert(log_lines_with("messages dropped, the queue was full", line, sizeof(line)) == lines0 + 1);
    assert(strstr(line, "[dnstap] ") == line && strstr(line, "queue-size is too small"));

    /* more losses at once: no second line within the interval (the counter has them) */
    atomic_fetch_add(&worker.dnstap_ring.dropped, 5);
    usleep(1500000);   /* longer than the 1 s check, shorter than the 10 s limit */
    assert(log_lines_with("messages dropped, the queue was full", NULL, 0) == lines0 + 1);
    dnstap_get_counters(&c);
    assert(c.queue_full == c0.queue_full + 3 + 5);

    assert(dnstap_shutdown(DNSTAP_SHUTDOWN_WAIT_MS));   /* not connected: the sender returns at once (no pthread_cancel: TSan) */
    pthread_join(th, NULL);
    dnstap_test_reset_stop();
    atomic_store(&g_worker_ctxs, NULL);
    atomic_store(&g_worker_count, 0);
    free(worker.dnstap_ring.events);
    free(g_aux_dnstap_ring.events);
    memset(&g_aux_dnstap_ring, 0, sizeof(g_aux_dnstap_ring));
    printf("  -> loss counters passed.\n");
}

/* ---------------------------------------------------------------------------
 * O-03: STOP/FINISH at shutdown, reconnect after a write failure, query_zone.
 * A Frame Streams collector that serves two connections in a row: the first one
 * is dropped after the first data frame (collector restart), the second one is
 * kept until the sender's STOP, which is answered with FINISH.
 * ------------------------------------------------------------------------- */
typedef struct {
    int srv_fd;
    _Atomic int connections;    /* handshakes completed */
    _Atomic int data_frames;    /* data frames received on the second connection */
    _Atomic bool got_stop;
    _Atomic bool zone_seen;     /* a data frame carried query_zone = example.test. */
} fstrm_collector_t;

static const uint8_t k_zone_wire[] = "\x07" "example" "\x04" "test";   /* + the final 0 of the literal */

static bool frame_has_query_zone(const uint8_t *p, size_t n) {
    /* Message.query_zone: tag (11 << 3 | 2) = 0x5a, length 14, the wire name */
    for (size_t i = 0; i + 2 + sizeof(k_zone_wire) <= n; i++)
        if (p[i] == 0x5a && p[i + 1] == sizeof(k_zone_wire) && memcmp(p + i + 2, k_zone_wire, sizeof(k_zone_wire)) == 0)
            return true;
    return false;
}

static bool collector_handshake(int fd) {
    uint32_t hdr[5];
    char ct[64];
    if (recv(fd, hdr, sizeof(hdr), MSG_WAITALL) != (ssize_t)sizeof(hdr)) return false;   /* READY */
    uint32_t ct_len = ntohl(hdr[4]);
    if (ct_len >= sizeof(ct) || recv(fd, ct, ct_len, MSG_WAITALL) != (ssize_t)ct_len) return false;
    const char ct_str[] = "protobuf:dnstap.Dnstap";
    uint32_t acc[5] = { htonl(FSTRM_ESCAPE_ZERO), htonl(4 + 4 + 4 + 22), htonl(FSTRM_CONTROL_ACCEPT),
                        htonl(FSTRM_CONTROL_FIELD_CONTENT_TYPE), htonl(22) };
    send(fd, acc, sizeof(acc), 0);
    send(fd, ct_str, 22, 0);
    if (recv(fd, hdr, sizeof(hdr), MSG_WAITALL) != (ssize_t)sizeof(hdr)) return false;   /* START */
    ct_len = ntohl(hdr[4]);
    return ct_len < sizeof(ct) && recv(fd, ct, ct_len, MSG_WAITALL) == (ssize_t)ct_len;
}

static void *fstrm_collector(void *arg) {
    fstrm_collector_t *c = arg;
    static uint8_t frame[70000];
    for (int conn = 1; conn <= 2; conn++) {
        int fd = accept(c->srv_fd, NULL, NULL);
        if (fd < 0) return NULL;
        if (!collector_handshake(fd)) { close(fd); return NULL; }
        atomic_fetch_add(&c->connections, 1);
        for (;;) {
            uint32_t len_be;
            if (recv(fd, &len_be, 4, MSG_WAITALL) != 4) break;
            uint32_t len = ntohl(len_be);
            if (len == 0) {                                 /* control frame */
                uint32_t clen_be, ctype_be;
                if (recv(fd, &clen_be, 4, MSG_WAITALL) != 4 || recv(fd, &ctype_be, 4, MSG_WAITALL) != 4) break;
                if (ntohl(ctype_be) == FSTRM_CONTROL_STOP) {
                    atomic_store(&c->got_stop, true);
                    uint32_t fin[3] = { htonl(FSTRM_ESCAPE_ZERO), htonl(4), htonl(FSTRM_CONTROL_FINISH) };
                    send(fd, fin, sizeof(fin), 0);
                }
                break;
            }
            if (len > sizeof(frame) || recv(fd, frame, len, MSG_WAITALL) != (ssize_t)len) break;
            if (frame_has_query_zone(frame, len)) atomic_store(&c->zone_seen, true);
            if (conn == 1) break;                           /* collector "restarts" */
            atomic_fetch_add(&c->data_frames, 1);
        }
        close(fd);
    }
    return NULL;
}

static void test_zone_filler(dnstap_event_meta_t *meta, const uint8_t *wire, size_t wire_len) {
    (void)wire;
    (void)wire_len;
    memcpy(meta->query_zone, k_zone_wire, sizeof(k_zone_wire));
    meta->query_zone_len = sizeof(k_zone_wire);
}

static void test_dnstap_stop_finish_reconnect(void) {
    printf("[TEST] DNSTAP: STOP/FINISH at shutdown, reconnect, query_zone (O-03)...\n");
    char sock_path[128];
    snprintf(sock_path, sizeof(sock_path), "/tmp/test_dnstap_rc_%d.sock", (int)getpid());
    unlink(sock_path);
    fstrm_collector_t col;
    memset(&col, 0, sizeof(col));
    col.srv_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(col.srv_fd >= 0);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strncpy(sun.sun_path, sock_path, sizeof(sun.sun_path) - 1);
    assert(bind(col.srv_fd, (struct sockaddr *)&sun, sizeof(sun)) == 0);
    assert(listen(col.srv_fd, 4) == 0);
    pthread_t cth;
    assert(pthread_create(&cth, NULL, fstrm_collector, &col) == 0);

    g_dnstap_sock = dnstap_connect_and_handshake(sock_path, "id", "ver");
    assert(g_dnstap_sock >= 0);
    atomic_store(&g_dnstap_connected, true);
    dnstap_enable_reconnect(sock_path);
    dnstap_set_zone_filler(test_zone_filler);

    static worker_ctx_t worker;   /* (2 MB: not on the stack) */
    memset(&worker, 0, sizeof(worker));
    worker.dnstap_ring.size = 64;
    worker.dnstap_ring.mask = 63;
    worker.dnstap_ring.events = calloc(64, sizeof(dnstap_event_t));
    assert(worker.dnstap_ring.events);
    atomic_store(&g_worker_ctxs, &worker);
    atomic_store(&g_worker_count, 1);

    pthread_t sth;
    assert(pthread_create(&sth, NULL, dnstap_sender_thread_func, NULL) == 0);

    uint8_t wire[12] = {0x12, 0x34, 0x01, 0x00, 0x00, 0x00};
    struct sockaddr_in caddr;
    memset(&caddr, 0, sizeof(caddr));
    caddr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &caddr.sin_addr);
    /* keep producing until the collector has seen frames on the reconnected stream
     * (the first write after the drop may still succeed; reconnect backoff is 1 s) */
    for (int i = 0; i < 100 && atomic_load(&col.data_frames) < 2; i++) {
        write_dnstap_event(&worker, 1, wire, sizeof(wire), &caddr, sizeof(caddr), NULL, false, IPPROTO_UDP);
        usleep(50000);
    }
    assert(atomic_load(&col.connections) == 2);   /* reconnected through the broker */
    assert(atomic_load(&col.data_frames) >= 2);
    assert(atomic_load(&col.zone_seen));          /* Message.query_zone (field 11) */
    {   /* 0.7: the reconnect is counted and its line says what the gap cost */
        dnstap_counters_t c;
        dnstap_get_counters(&c);
        assert(c.reconnects >= 1 && c.link == KARIDNS_DNSTAP_LINK_UP);
        assert(log_lines_with("messages were lost while not connected", NULL, 0) >= 1);
    }

    assert(dnstap_shutdown(DNSTAP_SHUTDOWN_WAIT_MS));
    pthread_join(sth, NULL);                      /* the sender thread returns after FINISH */
    assert(atomic_load(&col.got_stop));
    assert(!atomic_load(&g_dnstap_connected) && g_dnstap_sock < 0);
    pthread_join(cth, NULL);

    dnstap_set_zone_filler(NULL);
    atomic_store(&g_worker_ctxs, NULL);
    atomic_store(&g_worker_count, 0);
    free(worker.dnstap_ring.events);
    close(col.srv_fd);
    unlink(sock_path);
    printf("  -> STOP/FINISH, reconnect and query_zone passed.\n");
}

int main(void) {
    /* The server installs SIG_IGN for SIGPIPE at startup (dns_server_core.c). Do the same here:
     * the write-failure tests below write to a closed socketpair peer and would otherwise
     * kill the test binary with SIGPIPE (exit 141, no output) on Linux/macOS. */
    signal(SIGPIPE, SIG_IGN);
    printf("=== Starting DNSTAP Engine Unit Tests ===\n");
    test_protobuf_encoders();
    test_dnstap_build_message();
    test_fill_dnstap_event();
    test_dnstap_send_frame_socketpair();
    test_dnstap_rings_and_queuing();
    test_dnstap_handshake();
    test_dnstap_handshake_content_type();
    test_dnstap_sender_thread();
    test_dnstap_loss_counters();
    test_dnstap_stop_finish_reconnect();   /* last: dnstap_shutdown() ends the sender for good */
    printf("=== All DNSTAP Engine Unit Tests PASSED ===\n");
    return 0;
}
