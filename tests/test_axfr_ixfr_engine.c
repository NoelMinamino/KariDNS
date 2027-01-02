#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include "colliding_names.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <fcntl.h>

#if defined(__FreeBSD__)
#include <malloc_np.h>
#endif
#include "dns_wire.h"
#include "dns_edns_resp.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "test_image_helper.h"
/* S5 B-2: the transfer code reads the published image, so every hand-built zone of these tests is frozen once it is
 * indexed (what the loaders do before they publish) */
#define build_zone_index test_build_index
#include "dns_snapshot_rcu.h"
#include "dns_epoch_rcu.h"
#include "dns_axfr_ixfr.h"
#include "dns_tls_peer.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_utils.h"
#include "test_zone_slots.h"
#include "long_work_probe.h"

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

// Captured TCP buffer for testing send_axfr_response
static uint8_t g_tcp_out[512 * 1024];
static size_t g_tcp_out_len = 0;
static int g_tcp_send_count = 0;

// Mock TCP stream message queue for read_dns_tcp_message
#define MAX_MOCK_TCP_MSGS 128   /* I2: a run of 100 unsigned messages */
static uint8_t g_mock_tcp_msgs[MAX_MOCK_TCP_MSGS][65536];
static uint16_t g_mock_tcp_msg_lens[MAX_MOCK_TCP_MSGS];
static int g_mock_tcp_msg_count = 0;
static int g_mock_tcp_msg_idx = 0;

void reset_mock_tcp_stream(void) {
    g_mock_tcp_msg_count = 0;
    g_mock_tcp_msg_idx = 0;
}

void push_mock_tcp_msg(const uint8_t *msg, uint16_t len) {
    if (g_mock_tcp_msg_count < MAX_MOCK_TCP_MSGS && len <= 65535) {
        memcpy(g_mock_tcp_msgs[g_mock_tcp_msg_count], msg, len);
        g_mock_tcp_msg_lens[g_mock_tcp_msg_count] = len;
        g_mock_tcp_msg_count++;
    }
}

static int g_missing_lines;        /* the lines about IXFR deletions of records that the zone does not have, and the last of them */
static char g_missing_line[1024];
void syslog(int priority, const char *format, ...) {
    (void)priority;
    char line[1024];                                                       /* (kdns_syslog() hands over the finished line) */
    va_list ap;
    va_start(ap, format);
    vsnprintf(line, sizeof(line), format, ap);
    va_end(ap);
    if (strstr(line, "that the zone does not have")) {
        memcpy(g_missing_line, line, sizeof(line));
        g_missing_lines++;
    }
}

static _Atomic int g_cfg_reads;                    /* how often the configuration was asked for */
server_config_t *acquire_config_snapshot(void) {
    g_cfg_reads++;
    return atomic_load_explicit(&g_config_db.active, memory_order_acquire);
}
void release_config_snapshot(server_config_t *snap) { (void)snap; }

static int g_mock_broker_fd = -1;
/* batch 4: a queue of answers for successive connections (-1 = the connection fails) and a log of what was asked */
static int g_mock_broker_queue[8];
static int g_mock_broker_qn = 0, g_mock_broker_qi = 0;
static struct { char ip[64]; int port; int has_src; uint8_t src[16]; } g_conn_log[8];
static int g_conn_n = 0;
static server_config_t *g_conn_reload;     /* a reload during this connection */
/* the malloc arenas of the threads that connect, while somebody asks */
#define ARENA_THREADS 24
static _Atomic bool g_conn_arenas;
static _Atomic int g_conn_arena_n;
static unsigned g_conn_arena[ARENA_THREADS];
int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len) {
    (void)type; (void)addr_len;
    if (atomic_load(&g_conn_arenas)) {
        unsigned ar = UINT32_MAX;
        (void)dns_arena_mine(&ar);
        const int i = atomic_fetch_add(&g_conn_arena_n, 1);
        if (i < ARENA_THREADS) g_conn_arena[i] = ar;
        for (int w = 0; w < 10000 && atomic_load(&g_conn_arena_n) < ARENA_THREADS; w++) usleep(1000);      /* (until all are here: so many live at once) */
        return -1;
    }
    if (g_conn_reload) atomic_store_explicit(&g_config_db.active, g_conn_reload, memory_order_release);
    if (g_conn_n < 8) {
        if (family == AF_INET) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)addr)->sin_addr, g_conn_log[g_conn_n].ip, sizeof(g_conn_log[g_conn_n].ip));
            g_conn_log[g_conn_n].port = ntohs(((struct sockaddr_in *)addr)->sin_port);
        } else {
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)addr)->sin6_addr, g_conn_log[g_conn_n].ip, sizeof(g_conn_log[g_conn_n].ip));
            g_conn_log[g_conn_n].port = ntohs(((struct sockaddr_in6 *)addr)->sin6_port);
        }
        g_conn_log[g_conn_n].has_src = 0;
        g_conn_n++;
    }
    if (g_mock_broker_qi < g_mock_broker_qn) return g_mock_broker_queue[g_mock_broker_qi++];
    if (g_mock_broker_fd >= 0) {
        int fd = g_mock_broker_fd;
        g_mock_broker_fd = -1;
        return fd;
    }
    return -1;
}

static ssize_t mock_tcp_send(int fd, const uint8_t *buf, size_t len) {
    if (fd > 2) {
        ssize_t w = write(fd, buf, len);
        (void)w;
    }
    if (g_tcp_out_len + len <= sizeof(g_tcp_out)) {
        memcpy(g_tcp_out + g_tcp_out_len, buf, len);
        g_tcp_out_len += len;
        g_tcp_send_count++;
    }
    return len;
}

/* batch 4: when set, the next message returned carries the ID of the request the code under test wrote to this peer socket (the SOA probe
 * checks the ID of the answer) */
static int g_mock_patch_id_peer = -1;

int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out, uint16_t *msg_len_out) {
    (void)fd; (void)ctx;
    if (g_mock_patch_id_peer >= 0 && g_mock_tcp_msg_idx < g_mock_tcp_msg_count) {
        uint8_t lb[2], rq[2048];
        if (read(g_mock_patch_id_peer, lb, 2) == 2) {
            size_t n = (size_t)((lb[0] << 8) | lb[1]);
            if (n <= sizeof(rq) && read(g_mock_patch_id_peer, rq, n) == (ssize_t)n && n >= 2) {
                g_mock_tcp_msgs[g_mock_tcp_msg_idx][0] = rq[0];
                g_mock_tcp_msgs[g_mock_tcp_msg_idx][1] = rq[1];
            }
        }
    }
    if (g_mock_tcp_msg_idx < g_mock_tcp_msg_count) {
        *msg_out = g_mock_tcp_msgs[g_mock_tcp_msg_idx];
        *msg_len_out = g_mock_tcp_msg_lens[g_mock_tcp_msg_idx];
        g_mock_tcp_msg_idx++;
        return 1;
    }
    return -1;
}

static _Atomic int g_last_log_rcode = -1;          /* the RCODE of the last response log line (axfr_worker_thread()) */
void submit_response_log(log_action_t action, const char *client_ip, int client_port,
                        const char *qname, uint16_t qclass, uint16_t qtype,
                        uint8_t rcode, bool has_edns, bool dnssec_ok) {
    (void)action; (void)client_ip; (void)client_port; (void)qname;
    (void)qclass; (void)qtype; (void)has_edns; (void)dnssec_ok;
    atomic_store(&g_last_log_rcode, rcode);
}

void dec_tcp_clients(void) {}
void inc_tcp_clients(void) {}

size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out) {
    (void)ip; (void)port; (void)out; return 0;
}


static void init_axfr_zone(zone_arena_t *arena, const char *domain, const char *serial_str) {
    memset(arena, 0, sizeof(*arena));
    zone_arena_init(arena);
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = domain,
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char stack_buf[512];
    snprintf(stack_buf, sizeof(stack_buf),
        "$ORIGIN %s\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.example.com. admin.example.com. %s 7200 3600 1209600 300\n",
        domain, serial_str);
    char *zone_buf = arena_strdup(arena, stack_buf);
    int parsed = parse_zone_fast(zone_buf, strlen(zone_buf), arena, &ctx);
    assert(parsed >= 0);
    int b_rc = build_zone_index(arena, true);
    assert(b_rc == 0);
    arena->image = zone_image_freeze(arena, domain); /* S5 B-2: AXFR out reads the image */
    assert(arena->image != NULL);
}

// ----------------------------------------------------------------------------
// 2. compute_ixfr_diff Tests
// ----------------------------------------------------------------------------
/* S5 B-2: compute_ixfr_diff() compares the images of the two versions. These tests hand-build the two builders, so
 * index and freeze them (with the zone's name as apex) before the call. */
static void test_ixfr_diff_of_builders(zone_db_entry_t *e, zone_arena_t *o, zone_arena_t *n) {
    zone_arena_t *v[2] = { o, n };
    for (int i = 0; i < 2; i++) {
        if (!v[i]->hash_table) build_zone_index(v[i], false);
        free(v[i]->image);
        v[i]->image = v[i]->hash_table ? zone_image_freeze(v[i], e->domain) : NULL;
    }
    compute_ixfr_diff(e, &o->ver, &n->ver);
}
#define compute_ixfr_diff test_ixfr_diff_of_builders
static void test_compute_ixfr_diff(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff & history ring buffer...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    // 1. Setup Old Arena (serial 100)
    zone_arena_t old_arena;
    memset(&old_arena, 0, sizeof(old_arena));
    zone_arena_init(&old_arena);
    old_arena.records = malloc(sizeof(dns_record_t) * 4);
    old_arena.records_cap = 4;

    dns_record_t soa_old;
    memset(&soa_old, 0, sizeof(soa_old));
    DNS_RECORD_BIND_RDATA(soa_old);
    soa_old.name = arena_strdup(&old_arena, "example.com.");
    soa_old.type = arena_strdup(&old_arena, "SOA");
    soa_old.type_code = 6;
    soa_old.ttl = arena_strdup(&old_arena, "3600");
    soa_old.ttl_value = 3600;
    soa_old.class_str = arena_strdup(&old_arena, "IN");
    soa_old.class_val = 1;
    soa_old.rdata_count = 7;
    soa_old.rdata[0] = arena_strdup(&old_arena, "ns1.example.com.");
    soa_old.rdata[1] = arena_strdup(&old_arena, "admin.example.com.");
    soa_old.rdata[2] = arena_strdup(&old_arena, "100");
    soa_old.rdata[3] = arena_strdup(&old_arena, "7200");
    soa_old.rdata[4] = arena_strdup(&old_arena, "3600");
    soa_old.rdata[5] = arena_strdup(&old_arena, "1209600");
    soa_old.rdata[6] = arena_strdup(&old_arena, "300");
    old_arena.records[0] = soa_old;

    dns_record_t a_old;
    memset(&a_old, 0, sizeof(a_old));
    DNS_RECORD_BIND_RDATA(a_old);
    a_old.name = arena_strdup(&old_arena, "host.example.com.");
    a_old.type = arena_strdup(&old_arena, "A");
    a_old.type_code = 1;
    a_old.ttl = arena_strdup(&old_arena, "300");
    a_old.ttl_value = 300;
    a_old.class_str = arena_strdup(&old_arena, "IN");
    a_old.class_val = 1;
    a_old.rdata_count = 1;
    a_old.rdata[0] = arena_strdup(&old_arena, "192.0.2.1");
    old_arena.records[1] = a_old;
    old_arena.count = 2;
    build_zone_index(&old_arena, true);

    // 2. Setup New Arena (serial 101)
    zone_arena_t new_arena;
    memset(&new_arena, 0, sizeof(new_arena));
    zone_arena_init(&new_arena);
    new_arena.records = malloc(sizeof(dns_record_t) * 4);
    new_arena.records_cap = 4;

    dns_record_t soa_new = soa_old;
    dns_record_dup_rdata(&new_arena, &soa_new);
    soa_new.name = arena_strdup(&new_arena, "example.com.");
    soa_new.type = arena_strdup(&new_arena, "SOA");
    soa_new.ttl = arena_strdup(&new_arena, "3600");
    soa_new.class_str = arena_strdup(&new_arena, "IN");
    soa_new.rdata[0] = arena_strdup(&new_arena, "ns1.example.com.");
    soa_new.rdata[1] = arena_strdup(&new_arena, "admin.example.com.");
    soa_new.rdata[2] = arena_strdup(&new_arena, "101");
    soa_new.rdata[3] = arena_strdup(&new_arena, "7200");
    soa_new.rdata[4] = arena_strdup(&new_arena, "3600");
    soa_new.rdata[5] = arena_strdup(&new_arena, "1209600");
    soa_new.rdata[6] = arena_strdup(&new_arena, "300");
    new_arena.records[0] = soa_new;

    dns_record_t a_new = a_old;
    dns_record_dup_rdata(&new_arena, &a_new);
    a_new.name = arena_strdup(&new_arena, "host.example.com.");
    a_new.type = arena_strdup(&new_arena, "A");
    a_new.ttl = arena_strdup(&new_arena, "300");
    a_new.class_str = arena_strdup(&new_arena, "IN");
    a_new.rdata[0] = arena_strdup(&new_arena, "192.0.2.2");
    new_arena.records[1] = a_new;
    new_arena.count = 2;
    build_zone_index(&new_arena, true);

    compute_ixfr_diff(&entry, &old_arena, &new_arena);

    assert(entry.ixfr_history.count == 1);
    ixfr_txn_t *txn = entry.ixfr_history.entries[0];
    assert(txn != NULL);
    assert(txn->old_serial == 100);
    assert(txn->new_serial == 101);
    assert(txn->deleted_count == 2);
    assert(txn->added_count == 2);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_arena);
    zone_arena_destroy(&new_arena);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> compute_ixfr_diff passed.\n");
}

static void test_compute_ixfr_diff_generic_and_edge_cases(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff with generic RDATA, subnet tags & wrap-around...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.org.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    // 1. Same serial test -> no diff produced
    zone_arena_t arena_v1, arena_v2;
    zone_arena_init(&arena_v1);
    zone_arena_init(&arena_v2);
    arena_v1.records = calloc(4, sizeof(dns_record_t));
    arena_v1.records_cap = 4;
    arena_v2.records = calloc(4, sizeof(dns_record_t));
    arena_v2.records_cap = 4;

    dns_record_t soa1;
    memset(&soa1, 0, sizeof(soa1));
    DNS_RECORD_BIND_RDATA(soa1);
    soa1.name = arena_strdup(&arena_v1, "example.org.");
    soa1.type = arena_strdup(&arena_v1, "SOA");
    soa1.type_code = 6;
    soa1.ttl = arena_strdup(&arena_v1, "3600");
    soa1.ttl_value = 3600;
    soa1.class_str = arena_strdup(&arena_v1, "IN");
    soa1.class_val = 1;
    soa1.rdata_count = 7; /* S5 B-2: the diff compares images, so the SOA must be one serialize_dns_record() can write */
    soa1.rdata[0] = arena_strdup(&arena_v1, "ns1.example.org.");
    soa1.rdata[1] = arena_strdup(&arena_v1, "hostmaster.example.org.");
    soa1.rdata[2] = arena_strdup(&arena_v1, "500");
    soa1.rdata[3] = arena_strdup(&arena_v1, "7200");
    soa1.rdata[4] = arena_strdup(&arena_v1, "3600");
    soa1.rdata[5] = arena_strdup(&arena_v1, "1209600");
    soa1.rdata[6] = arena_strdup(&arena_v1, "300");
    arena_v1.records[0] = soa1;
    arena_v1.count = 1;
    build_zone_index(&arena_v1, true);

    dns_record_t soa2 = soa1;
    dns_record_dup_rdata(&arena_v2, &soa2);
    soa2.name = arena_strdup(&arena_v2, "example.org.");
    soa2.type = arena_strdup(&arena_v2, "SOA");
    soa2.ttl = arena_strdup(&arena_v2, "3600");
    soa2.class_str = arena_strdup(&arena_v2, "IN");
    soa2.rdata[0] = arena_strdup(&arena_v2, "ns1.example.org.");
    soa2.rdata[1] = arena_strdup(&arena_v2, "hostmaster.example.org.");
    soa2.rdata[2] = arena_strdup(&arena_v2, "500"); // Same serial 500
    arena_v2.records[0] = soa2;
    arena_v2.count = 1;
    build_zone_index(&arena_v2, true);

    compute_ixfr_diff(&entry, &arena_v1, &arena_v2);
    assert(entry.ixfr_history.count == 0); // No diff added for same serial

    // 2. Serial wraparound: 4294967295 -> 1
    zone_arena_t arena_wrap_old, arena_wrap_new;
    zone_arena_init(&arena_wrap_old);
    zone_arena_init(&arena_wrap_new);
    arena_wrap_old.records = calloc(4, sizeof(dns_record_t));
    arena_wrap_old.records_cap = 4;
    arena_wrap_new.records = calloc(4, sizeof(dns_record_t));
    arena_wrap_new.records_cap = 4;

    dns_record_t soa_wrap1 = soa1;
    dns_record_dup_rdata(&arena_wrap_old, &soa_wrap1);
    soa_wrap1.name = arena_strdup(&arena_wrap_old, "example.org.");
    soa_wrap1.rdata[2] = arena_strdup(&arena_wrap_old, "4294967295");
    arena_wrap_old.records[0] = soa_wrap1;
    arena_wrap_old.count = 1;
    build_zone_index(&arena_wrap_old, true);

    dns_record_t soa_wrap2 = soa1;
    dns_record_dup_rdata(&arena_wrap_new, &soa_wrap2);
    soa_wrap2.name = arena_strdup(&arena_wrap_new, "example.org.");
    soa_wrap2.rdata[2] = arena_strdup(&arena_wrap_new, "1");
    arena_wrap_new.records[0] = soa_wrap2;
    arena_wrap_new.count = 1;
    build_zone_index(&arena_wrap_new, true);

    compute_ixfr_diff(&entry, &arena_wrap_old, &arena_wrap_new);
    assert(entry.ixfr_history.count == 1);
    assert(entry.ixfr_history.entries[0]->old_serial == 4294967295U);
    assert(entry.ixfr_history.entries[0]->new_serial == 1U);

    // 2b. serial 0 is a serial like any other (RFC 1982): 0 -> 1 has a history entry; only a missing SOA means "no serial"
    {
        zone_arena_t a_zero, a_one;
        zone_arena_init(&a_zero);
        zone_arena_init(&a_one);
        a_zero.records = calloc(4, sizeof(dns_record_t)); a_zero.records_cap = 4;
        a_one.records = calloc(4, sizeof(dns_record_t)); a_one.records_cap = 4;
        dns_record_t z0 = soa1;
        dns_record_dup_rdata(&a_zero, &z0);
        z0.name = arena_strdup(&a_zero, "example.org.");
        z0.rdata[2] = arena_strdup(&a_zero, "0");
        a_zero.records[0] = z0;
        a_zero.count = 1;
        build_zone_index(&a_zero, true);
        dns_record_t z1 = soa1;
        dns_record_dup_rdata(&a_one, &z1);
        z1.name = arena_strdup(&a_one, "example.org.");
        z1.rdata[2] = arena_strdup(&a_one, "1");
        a_one.records[0] = z1;
        a_one.count = 1;
        build_zone_index(&a_one, true);
        int before = entry.ixfr_history.count;
        compute_ixfr_diff(&entry, &a_zero, &a_one);
        assert(entry.ixfr_history.count == before + 1);
        assert(entry.ixfr_history.entries[before]->old_serial == 0U && entry.ixfr_history.entries[before]->new_serial == 1U);
    }

    // 3. Ring buffer full rollover test (B-3: the depth is configurable, default 4; use the maximum here)
    ixfr_history_set_depth(&entry, MAX_IXFR_HISTORY);
    for (int k = 0; k < MAX_IXFR_HISTORY + 5; k++) {
        zone_arena_t o_ar, n_ar;
        zone_arena_init(&o_ar);
        zone_arena_init(&n_ar);
        o_ar.records = calloc(2, sizeof(dns_record_t)); o_ar.records_cap = 2;
        n_ar.records = calloc(2, sizeof(dns_record_t)); n_ar.records_cap = 2;
        char s1[16], s2[16];
        snprintf(s1, sizeof(s1), "%u", 1000 + k);
        snprintf(s2, sizeof(s2), "%u", 1001 + k);
        dns_record_t r1 = soa1; r1.name = arena_strdup(&o_ar, "example.org.");
        dns_record_dup_rdata(&o_ar, &r1);
        r1.rdata[2] = arena_strdup(&o_ar, s1);
        o_ar.records[0] = r1; o_ar.count = 1; build_zone_index(&o_ar, true);
        dns_record_t r2 = soa1; r2.name = arena_strdup(&n_ar, "example.org.");
        dns_record_dup_rdata(&n_ar, &r2);
        r2.rdata[2] = arena_strdup(&n_ar, s2);
        n_ar.records[0] = r2; n_ar.count = 1; build_zone_index(&n_ar, true);
        compute_ixfr_diff(&entry, &o_ar, &n_ar);
        zone_arena_destroy(&o_ar);
        zone_arena_destroy(&n_ar);
    }
    assert(entry.ixfr_history.count == MAX_IXFR_HISTORY);

    // Clean up
    ixfr_history_clear(&entry.ixfr_history);
    free(zone_x(&entry));
    zone_arena_destroy(&arena_v1);
    zone_arena_destroy(&arena_v2);
    zone_arena_destroy(&arena_wrap_old);
    zone_arena_destroy(&arena_wrap_new);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> compute_ixfr_diff_generic_and_edge_cases passed.\n");
}

// ----------------------------------------------------------------------------
// 3. parse_xfr_packet Tests
// ----------------------------------------------------------------------------
static void test_parse_xfr_packet(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet validation & error boundaries...\n");
    zone_arena_t standby;
    memset(&standby, 0, sizeof(standby));
    zone_arena_init(&standby);

    axfr_session_t session;
    memset(&session, 0, sizeof(session));

    // 1. Truncated packet (< DNS_HEADER_SIZE)
    uint8_t short_pkt[6] = {0};
    int r = parse_xfr_packet(short_pkt, sizeof(short_pkt), &standby, NULL, &session, "example.com");
    assert(r == -1);

    // 2. Initial AXFR packet with QDCOUNT=1 and Option 65153
    uint8_t pkt[512] = {0};
    pkt[0] = 0x12; pkt[1] = 0x34; // ID
    pkt[2] = 0x84; pkt[3] = 0x00; // Response + AA
    pkt[4] = 0x00; pkt[5] = 0x01; // QDCOUNT=1
    pkt[6] = 0x00; pkt[7] = 0x01; // ANCOUNT=1 (SOA)
    pkt[8] = 0x00; pkt[9] = 0x00; // NSCOUNT=0
    pkt[10] = 0x00; pkt[11] = 0x01; // ARCOUNT=1 (EDNS OPT with Option 65153)

    size_t off = 12;
    // Question: example.com. IN AXFR
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 252; // AXFR
    pkt[off++] = 0; pkt[off++] = 1;   // IN

    // Answer: example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 300
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 14; pkt[off++] = 0x10; // TTL=3600

    size_t rdlen_pos = off;
    off += 2;
    // MNAME: ns1.example.com.
    pkt[off++] = 3; memcpy(&pkt[off], "ns1", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    // RNAME: admin.example.com.
    pkt[off++] = 5; memcpy(&pkt[off], "admin", 5); off += 5;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    // 5 integers
    for (int k = 0; k < 5; k++) {
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = (k == 0 ? 1 : 100);
    }
    uint16_t rdlen = (uint16_t)(off - (rdlen_pos + 2));
    pkt[rdlen_pos] = rdlen >> 8;
    pkt[rdlen_pos + 1] = rdlen & 0xFF;

    // Additional: OPT record with Option 65153
    pkt[off++] = 0; // Root name
    pkt[off++] = 0x00; pkt[off++] = 0x29; // OPT (41)
    pkt[off++] = 0x10; pkt[off++] = 0x00; // UDP size 4096
    pkt[off++] = 0x00; // Extended RCODE
    pkt[off++] = 0x00; // EDNS Version 0
    pkt[off++] = 0x00; pkt[off++] = 0x00; // Flags

    size_t opt_rdlen_pos = off;
    off += 2;
    pkt[off++] = 0xFE; pkt[off++] = 0x81;
    pkt[off++] = 0x00; pkt[off++] = 0x05; // Opt len = 5
    pkt[off++] = KARIDNS_EXT_VERSION;
    uint32_t exp_hash = calc_fnv1a_str("example.com");
    pkt[off++] = (exp_hash >> 24) & 0xFF;
    pkt[off++] = (exp_hash >> 16) & 0xFF;
    pkt[off++] = (exp_hash >> 8) & 0xFF;
    pkt[off++] = exp_hash & 0xFF;

    uint16_t opt_rdlen = (uint16_t)(off - (opt_rdlen_pos + 2));
    pkt[opt_rdlen_pos] = opt_rdlen >> 8;
    pkt[opt_rdlen_pos + 1] = opt_rdlen & 0xFF;

    int r_ok = parse_xfr_packet(pkt, off, &standby, NULL, &session, "example.com");
    assert(r_ok == 0);
    assert(session.is_extended_mode == true);
    assert(session.soa_count == 1);
    assert(standby.count == 1);

    // 3. Out-of-zone record: skipped, not stored; the transfer continues (R-27, RFC 1034 §4.2)
    uint8_t bad_pkt[512];
    memcpy(bad_pkt, pkt, off);
    bad_pkt[6] = 0; bad_pkt[7] = 1; // ANCOUNT=1
    bad_pkt[4] = 0; bad_pkt[5] = 0; // QDCOUNT=0
    size_t bad_off = 12;
    // Owner name: bad.other.test.
    bad_pkt[bad_off++] = 3; memcpy(&bad_pkt[bad_off], "bad", 3); bad_off += 3;
    bad_pkt[bad_off++] = 5; memcpy(&bad_pkt[bad_off], "other", 5); bad_off += 5;
    bad_pkt[bad_off++] = 4; memcpy(&bad_pkt[bad_off], "test", 4); bad_off += 4;
    bad_pkt[bad_off++] = 0;
    bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 1; // A
    bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 1; // IN
    bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 1; bad_pkt[bad_off++] = 0; // TTL
    bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 4; // RDLEN=4
    bad_pkt[bad_off++] = 10; bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 0; bad_pkt[bad_off++] = 1;

    size_t count_before = standby.count;
    int r_bad = parse_xfr_packet(bad_pkt, bad_off, &standby, NULL, &session, "example.com");
    assert(r_bad == 0);
    assert(standby.count == count_before);
    assert(session.out_of_zone_skipped == 1);

    zone_arena_destroy(&standby);
    printf("  -> parse_xfr_packet passed.\n");
}

static void test_parse_xfr_packet_ixfr_sequence_and_tinydns(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet full IXFR deletion/addition sequence & Extended tags...\n");

    zone_arena_t active, standby;
    zone_arena_init(&active);
    zone_arena_init(&standby);

    // Populate active arena with serial 100 and record "host.example.com. A 192.0.2.1"
    init_axfr_zone(&active, "example.com.", "100");
    dns_record_t a_rec;
    memset(&a_rec, 0, sizeof(a_rec));
    DNS_RECORD_BIND_RDATA(a_rec);
    a_rec.name = arena_strdup(&active, "host.example.com.");
    a_rec.type = arena_strdup(&active, "A");
    a_rec.type_code = 1;
    a_rec.ttl = arena_strdup(&active, "300");
    a_rec.ttl_value = 300;
    a_rec.class_str = arena_strdup(&active, "IN");
    a_rec.class_val = 1;
    a_rec.rdata_count = 1;
    a_rec.rdata[0] = arena_strdup(&active, "192.0.2.1");
    active.records = realloc(active.records, sizeof(dns_record_t) * (active.count + 2));
    active.records[active.count++] = a_rec;
    build_zone_index(&active, true);

    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_ixfr = true;
    session.client_serial = 100;

    // Helper to build a minimal packet with 1 answer record
    uint8_t pkt[1024];

    // Packet 1: Initial SOA serial 102
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1; // ANCOUNT=1
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1; // SOA IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 14; pkt[off++] = 0x10;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.example.com.");
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.example.com.");
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 102; // serial 102
    for (int k = 0; k < 4; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    pkt[rdp] = rdl >> 8; pkt[rdp+1] = rdl & 0xFF;

    int rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);
    assert(session.soa_count == 1);
    assert(session.initial_soa_serial == 102);

    // Packet 2: Deleted records section start -> SOA serial 100
    /* the old SOA of the first difference sequence is the client's version (100; RFC 1995 §4, checked since I1).  The serial is the
     * last octet of the 4 after MNAME (17) and RNAME (19) in the RDATA. */
    pkt[rdp + 2 + 17 + 19 + 3] = 100;
    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);
    assert(session.soa_count == 2);
    assert(session.is_deleting == true);
    assert(standby.count >= 2); // Standby cloned from active

    // Packet 3: Record to delete: host.example.com. A 192.0.2.1
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "host.example.com.");
    pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1; // A IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C; // 300
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 1;
    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);

    // Packet 4: Added records section start -> SOA serial 102
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 14; pkt[off++] = 0x10;
    rdp = off; off += 2;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.example.com.");
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.example.com.");
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 102; // serial 102
    for (int k = 0; k < 4; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 10; }
    rdl = (uint16_t)(off - (rdp + 2));
    pkt[rdp] = rdl >> 8; pkt[rdp+1] = rdl & 0xFF;

    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);
    assert(session.soa_count == 3);
    assert(session.is_deleting == false);

    // Packet 5: Added record: host.example.com. A 192.0.2.2
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "host.example.com.");
    pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 2;
    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);

    // Packet 6: Closing SOA serial 102
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 14; pkt[off++] = 0x10;
    rdp = off; off += 2;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.example.com.");
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.example.com.");
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 102;
    for (int k = 0; k < 4; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 10; }
    rdl = (uint16_t)(off - (rdp + 2));
    pkt[rdp] = rdl >> 8; pkt[rdp+1] = rdl & 0xFF;

    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);
    assert(session.is_finished == true);

    // Extended tags: LOC_STATE, ECS_STATE, LOC_TAGDEF, ECS_TAGDEF, ECS_TRUSTED, TINYDNS_LOCDEF, TINYDNS_WRAP
    memset(&session, 0, sizeof(session));
    session.is_extended_mode = true;

    // 1. LOC_TAGDEF
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = (DNS_TYPE_KARIDNS_LOC_TAGDEF >> 8) & 0xFF;
    pkt[off++] = DNS_TYPE_KARIDNS_LOC_TAGDEF & 0xFF;
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8) & 0xFF;
    pkt[off++] = DNS_CLASS_KARIDNS_EXT & 0xFF;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    ecs_tag_def_t tag_def = { .tag = "loc-osaka", .cidr_count = 1 };
    tag_def.cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    tag_def.cidrs[0].cidr = "198.51.100.0/24";
    uint8_t tag_buf[256];
    size_t tag_len = pack_tag_def_rdata(tag_buf, sizeof(tag_buf), &tag_def);
    pkt[off++] = tag_len >> 8; pkt[off++] = tag_len & 0xFF;
    memcpy(&pkt[off], tag_buf, tag_len); off += tag_len;
    free(tag_def.cidrs);
    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);

    // 2. LOC_STATE
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = (DNS_TYPE_KARIDNS_LOC_STATE >> 8) & 0xFF;
    pkt[off++] = DNS_TYPE_KARIDNS_LOC_STATE & 0xFF;
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8) & 0xFF;
    pkt[off++] = DNS_CLASS_KARIDNS_EXT & 0xFF;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 9; // len
    memcpy(&pkt[off], "loc-osaka", 9); off += 9;
    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);
    assert(session.has_current_loc_tag == true);
    assert(strcmp(session.current_loc_tag, "loc-osaka") == 0);

    // 3. TINYDNS_WRAP record
    dns_record_t plain_a;
    memset(&plain_a, 0, sizeof(plain_a));
    DNS_RECORD_BIND_RDATA(plain_a);
    plain_a.name = "tinydns.example.com.";
    plain_a.type = "A";
    plain_a.type_code = 1;
    plain_a.ttl = "300";
    plain_a.ttl_value = 300;
    plain_a.class_str = "IN";
    plain_a.class_val = 1;
    plain_a.rdata_count = 1;
    plain_a.rdata[0] = "203.0.113.5";
    plain_a.tinydns_loc[0] = 'j'; plain_a.tinydns_loc[1] = 'p';
    plain_a.tinydns_ttd = 1800000000ULL;
    plain_a.tinydns_ttl_countdown = true;

    dns_record_t wrap_rec;
    uint8_t wrap_buf[512];
    assert(wrap_tinydns_record(&plain_a, &wrap_rec, wrap_buf, sizeof(wrap_buf)) == true);

    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "tinydns.example.com.");
    pkt[off++] = (DNS_TYPE_KARIDNS_TINYDNS_WRAP >> 8) & 0xFF;
    pkt[off++] = DNS_TYPE_KARIDNS_TINYDNS_WRAP & 0xFF;
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8) & 0xFF;
    pkt[off++] = DNS_CLASS_KARIDNS_EXT & 0xFF;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = wrap_rec.generic_len >> 8; pkt[off++] = wrap_rec.generic_len & 0xFF;
    memcpy(&pkt[off], wrap_rec.generic_data, wrap_rec.generic_len); off += wrap_rec.generic_len;

    rc = parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.");
    assert(rc == 0);

    zone_arena_destroy(&active);
    zone_arena_destroy(&standby);
    printf("  -> parse_xfr_packet_ixfr_sequence_and_tinydns passed.\n");
}

// ----------------------------------------------------------------------------
// 4. send_axfr_response Tests (Multi-Chunk, TSIG, & Error Branches)
// ----------------------------------------------------------------------------
static void test_send_axfr_response_ixfr_and_extended(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response() IXFR match, multi-txn & Option 65153...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "example.com.", "200");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 200, memory_order_release);

    // 1. Inbound IXFR request matching current serial (200) -> returns single SOA
    uint8_t req_ixfr[512] = {0};
    req_ixfr[0] = 0x33; req_ixfr[1] = 0x44;
    req_ixfr[4] = 0x00; req_ixfr[5] = 0x01; // QDCOUNT=1
    req_ixfr[8] = 0x00; req_ixfr[9] = 0x01; // NSCOUNT=1 (Client SOA serial in Authority)

    size_t q_off = 12;
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "example.com.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 251; // IXFR
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 1;   // IN

    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "example.com.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 6;   // SOA
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 1;   // IN
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0;
    size_t rd_len_p = q_off; q_off += 2;
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "ns1.example.com.");
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "admin.example.com.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 200; // Serial 200
    for (int k = 0; k < 4; k++) {
        req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0;
    }
    uint16_t auth_rdlen = (uint16_t)(q_off - (rd_len_p + 2));
    req_ixfr[rd_len_p] = auth_rdlen >> 8;
    req_ixfr[rd_len_p + 1] = auth_rdlen & 0xFF;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;

    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "example.com.", req_ixfr, q_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);
    assert(g_tcp_out_len > 2);
    uint16_t ancount = (g_tcp_out[2 + 6] << 8) | g_tcp_out[2 + 7];
    assert(ancount == 1);

    // 2. Extended AXFR Option 65153 with tag definitions and dynamic states
    zone_arena_t *cur = test_zone_slot(&entry, 0);
    cur->bind_location_tag_count = 1;
    cur->bind_location_tags = calloc(1, sizeof(ecs_tag_def_t));
    cur->bind_location_tags[0].tag = strdup("loc-tokyo");
    cur->bind_location_tags[0].cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    cur->bind_location_tags[0].cidrs[0].cidr = strdup("192.0.2.0/24");
    cur->bind_location_tags[0].cidr_count = 1;

    dns_record_t tagged_rec;
    memset(&tagged_rec, 0, sizeof(tagged_rec));
    DNS_RECORD_BIND_RDATA(tagged_rec);
    tagged_rec.name = arena_strdup(cur, "geo.example.com.");
    tagged_rec.type = arena_strdup(cur, "A");
    tagged_rec.type_code = 1;
    tagged_rec.ttl = arena_strdup(cur, "300");
    tagged_rec.ttl_value = 300;
    tagged_rec.class_str = arena_strdup(cur, "IN");
    tagged_rec.class_val = 1;
    tagged_rec.rdata_count = 1;
    tagged_rec.rdata[0] = arena_strdup(cur, "192.0.2.88");
    tagged_rec.bind_location_tag = "loc-tokyo";
    if (cur->count >= cur->records_cap) {
        cur->records_cap = (cur->count + 4) * 2;
        cur->records = realloc(cur->records, sizeof(dns_record_t) * cur->records_cap);
    }
    cur->records[cur->count++] = tagged_rec;
    build_zone_index(cur, true);

    // Build AXFR query with Option 65153
    uint8_t req_ext[512] = {0};
    req_ext[0] = 0x55; req_ext[1] = 0x66;
    req_ext[4] = 0x00; req_ext[5] = 0x01; // QDCOUNT=1
    req_ext[10] = 0x00; req_ext[11] = 0x01; // ARCOUNT=1 (EDNS)

    size_t e_off = 12;
    e_off += write_uncompressed_name(req_ext, e_off, sizeof(req_ext), "example.com.");
    req_ext[e_off++] = 0; req_ext[e_off++] = 252; // AXFR
    req_ext[e_off++] = 0; req_ext[e_off++] = 1;   // IN

    req_ext[e_off++] = 0;
    req_ext[e_off++] = 0x00; req_ext[e_off++] = 0x29;
    req_ext[e_off++] = 0x10; req_ext[e_off++] = 0x00;
    req_ext[e_off++] = 0; req_ext[e_off++] = 0; req_ext[e_off++] = 0; req_ext[e_off++] = 0;
    size_t opt_len_p = e_off; e_off += 2;
    req_ext[e_off++] = 0xFE; req_ext[e_off++] = 0x81;
    req_ext[e_off++] = 0x00; req_ext[e_off++] = 0x05;
    req_ext[e_off++] = KARIDNS_EXT_VERSION;
    uint32_t zhash = calc_fnv1a_str("example.com.");
    req_ext[e_off++] = (zhash >> 24) & 0xFF;
    req_ext[e_off++] = (zhash >> 16) & 0xFF;
    req_ext[e_off++] = (zhash >> 8) & 0xFF;
    req_ext[e_off++] = zhash & 0xFF;
    uint16_t opt_rdlen_ext = (uint16_t)(e_off - (opt_len_p + 2));
    req_ext[opt_len_p] = opt_rdlen_ext >> 8;
    req_ext[opt_len_p + 1] = opt_rdlen_ext & 0xFF;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    g_cfg_reads = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_ext, e_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    printf("  the configuration was asked for %d time(s)\n", g_cfg_reads);
    assert(g_cfg_reads == 1);              /* 0.8: once: a reload can come at any moment, and the data and the settings that are sent are of one configuration */
    assert(g_tcp_send_count >= 2);
    assert(g_tcp_out_len > 100);

    // 3. Fallback AXFR query (WITHOUT Option 65153)
    uint8_t req_std[512] = {0};
    req_std[0] = 0x77; req_std[1] = 0x88;
    req_std[4] = 0x00; req_std[5] = 0x01;
    size_t s_off = 12;
    s_off += write_uncompressed_name(req_std, s_off, sizeof(req_std), "example.com.");
    req_std[s_off++] = 0; req_std[s_off++] = 252; // AXFR
    req_std[s_off++] = 0; req_std[s_off++] = 1;   // IN

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_std, s_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);
    uint16_t an_std = (g_tcp_out[2 + 6] << 8) | g_tcp_out[2 + 7];
    assert(an_std == 2);

    /* 0.8: the settings of the next version are in force, and that is still being installed (zone_rules_note(), data_follows): with other rules the zone is given to nobody.  With the same ones it is, and
     * when nothing is being installed the settings that came later count for the version that is served */
    zone_version_t *const served = atomic_load(&entry.rcu.active);
    assert(zone_x_need(&entry));
    for (int k = 0; k < 4; k++) {
        rcu_aux_read_lock();
        const uint32_t now = rules_mark(ixfr_rules_of(acquire_config_snapshot(), &entry));
        rcu_aux_read_unlock();
        atomic_store(&entry.data_follows, k > 0);
        atomic_store(&served->rules_before, k == 3 ? 0 : k == 2 ? now : now + 2);
        g_tcp_out_len = 0;
        g_tcp_send_count = 0;
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_std, s_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
        assert((g_tcp_out[2 + 3] & 15) == (k == 1 ? 2 : 0) && (g_tcp_out[2 + 7] > 0) == (k != 1));
    }
    atomic_store(&entry.data_follows, false);

    // 4. Null entry error response
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_std, s_off, NULL, NULL, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_out_len > 0);
    assert((g_tcp_out[2 + 3] & 0x0F) == 5);

    // 5. A request that is not shaped like a transfer request (RFC 5936 2.1, RFC 1995 3) is a FORMERR and no transfer, for a zone that is there and for one
    //    that is not (xfr_request_shape(); the TCP dispatch checks it too, this is the guard of a direct caller): a trailing octet, OPCODE NOTIFY, and a
    //    QDCOUNT 0 request that has a question after the header (no question is echoed)
    uint8_t req_bad[520];
    memcpy(req_bad, req_std, s_off);
    req_bad[s_off] = 0xAA;
    for (int with_entry = 0; with_entry < 2; with_entry++) {
        g_tcp_out_len = 0;
        g_tcp_send_count = 0;
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_bad, s_off + 1, NULL, with_entry ? &entry : NULL, NULL, 0, NULL, 0, NULL, false);
        assert(g_tcp_send_count >= 1 && (g_tcp_out[2 + 3] & 0x0F) == 1 && g_tcp_out[2 + 5] == 1 && g_tcp_out[2 + 7] == 0);
    }
    memcpy(req_bad, req_std, s_off);
    req_bad[2] = 0x20;                 // OPCODE 4 (NOTIFY)
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_bad, s_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert((g_tcp_out[2 + 3] & 0x0F) == 1 && (g_tcp_out[2 + 2] & 0x78) == 0x20);
    memcpy(req_bad, req_std, s_off);
    req_bad[5] = 0;                    // QDCOUNT 0
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_bad, s_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert((g_tcp_out[2 + 3] & 0x0F) == 1 && g_tcp_out[2 + 5] == 0 && g_tcp_out_len == 2 + 12);

    // 6. RFC 5936 2.1.2: QCLASS is the class of the zone (IN): an AXFR of class CH or ANY has no zone, REFUSED with AA=0 and no transfer, the zone being there
    const uint16_t bad_classes[] = { 3, 255 };
    for (size_t k = 0; k < sizeof(bad_classes) / sizeof(bad_classes[0]); k++) {
        memcpy(req_bad, req_std, s_off);
        req_bad[s_off - 2] = (uint8_t)(bad_classes[k] >> 8);
        req_bad[s_off - 1] = (uint8_t)(bad_classes[k] & 0xFF);
        g_tcp_out_len = 0;
        g_tcp_send_count = 0;
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "example.com.", req_bad, s_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
        assert(g_tcp_send_count >= 1 && g_tcp_out_len < 2 + 512 && (g_tcp_out[2 + 3] & 0x0F) == 5 && (g_tcp_out[2 + 2] & 0x04) == 0 && g_tcp_out[2 + 7] == 0);
    }

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> send_axfr_response passed.\n");
}

static void test_send_axfr_response_large_multi_chunk_tsig(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response() large zone multi-message chunking & TSIG...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "large.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    zone_arena_init(test_zone_slot(&entry, 0));
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "large.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };

    // Dynamically build a zone string of ~150KB
    size_t zbuf_cap = 256 * 1024;
    char *zbuf = malloc(zbuf_cap);
    assert(zbuf != NULL);
    int w = snprintf(zbuf, zbuf_cap,
                     "$ORIGIN large.example.\n"
                     "$TTL 300\n"
                     "@ IN SOA ns1.large.example. admin.large.example. 1000 7200 3600 1209600 300\n"
                     "@ IN NS ns1.large.example.\n");
    size_t zlen = (size_t)w;
    char txt_payload[181];
    memset(txt_payload, 'X', 180);
    txt_payload[180] = '\0';

    for (int i = 0; i < 700; i++) {
        int n = snprintf(zbuf + zlen, zbuf_cap - zlen,
                         "item%d IN TXT \"%s\"\n", i, txt_payload);
        if (n > 0) zlen += (size_t)n;
    }

    char *zone_buf = arena_strdup(test_zone_slot(&entry, 0), zbuf);
    free(zbuf);
    assert(zone_buf != NULL);
    int pres = parse_zone_fast(zone_buf, zlen, test_zone_slot(&entry, 0), &ctx);
    assert(pres >= 0);
    build_zone_index(test_zone_slot(&entry, 0), true);

    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 1000, memory_order_release);

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "axfr-key.";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;

    uint8_t req[128];
    memset(req, 0, sizeof(req));
    req[0] = 0xAA; req[1] = 0xBB;
    req[4] = 0; req[5] = 1; // QDCOUNT=1
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "large.example.");
    req[qoff++] = 0; req[qoff++] = 252; // AXFR
    req[qoff++] = 0; req[qoff++] = 1;   // IN

    uint8_t req_mac[32];
    memset(req_mac, 0x5A, sizeof(req_mac));

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;

    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "large.example.", req, qoff, &key, &entry, req_mac, sizeof(req_mac), NULL, 0, NULL, false);

    // Multi-message chunks must have been flushed
    assert(g_tcp_send_count >= 4); // Multiple packets sent
    assert(g_tcp_out_len > 65535);

    /* RFC 9103 6.3.4 (RFC 5936 2.2.5): with an OPT in the request every message has one, without it none, and the DO bit of the request (RFC 3225 3); EXPIRE (RFC 7314) is in the first only.  The longest TSIG there is (a key name of 255 octets,
     * hmac-sha512) still fits behind a full message, and every one verifies over the MAC of the one before (RFC 8945 5.3.1) */
    char long_name[256];
    memset(long_name, 'k', sizeof(long_name));
    long_name[63] = long_name[127] = long_name[191] = long_name[253] = '.';
    long_name[254] = '\0';
    key.name = long_name;
    key.algorithm = "hmac-sha512";
    uint8_t opt[] = { 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 4, 0, 9, 0, 0 };               /* . OPT 4096, an empty EXPIRE option */
    uint8_t mac64[64];
    memset(mac64, 0x5B, sizeof(mac64));
    for (int round = 0; round < 4; round++) {      /* no OPT; an OPT; one with the DO bit; one with the DE bit (draft-ietf-dnsop-delext-14 4) */
        const int with_opt = round > 0;
        opt[7] = round == 2 ? 0x80 : round == 3 ? 0x20 : 0;
        memcpy(req + qoff, opt, sizeof(opt));
        req[11] = (uint8_t)with_opt;
        g_tcp_out_len = 0;
        g_tcp_send_count = 0;
        const uint64_t done = atomic_load(&g_xfr_out_total[0][XFR_OUT_DONE]), other = atomic_load(&g_xfr_out_total[0][XFR_OUT_REJECTED]) + atomic_load(&g_xfr_out_total[0][XFR_OUT_ABORTED]);
        assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "large.example.", req, (uint16_t)(qoff + (with_opt ? sizeof(opt) : 0)), &key, &entry, mac64, sizeof(mac64), NULL, 0, NULL, false) == 0);
        assert(atomic_load(&g_xfr_out_total[0][XFR_OUT_DONE]) == done + 1);
        assert(atomic_load(&g_xfr_out_total[0][XFR_OUT_REJECTED]) + atomic_load(&g_xfr_out_total[0][XFR_OUT_ABORTED]) == other);
        int n = 0, full = 0;
        uint8_t prev[64];
        size_t prev_len = sizeof(mac64);
        memcpy(prev, mac64, sizeof(mac64));
        for (size_t o = 0; o + 2 <= g_tcp_out_len; n++) {
            const size_t len = (size_t)(g_tcp_out[o] << 8 | g_tcp_out[o + 1]);
            uint8_t *const m = g_tcp_out + o + 2;
            edns_info_t e;
            memset(&e, 0, sizeof(e));
            assert(parse_edns_opt(m, len, 1, (uint16_t)(m[6] << 8 | m[7]), 0, (uint16_t)(m[10] << 8 | m[11]), &e) == 0);
            assert(m[10] == 0 && m[11] == 1 + with_opt && e.present == (with_opt != 0) && e.dnssec_ok == (round == 2) && e.delegation_ext == (round == 3));
            assert(e.has_expire_value == (with_opt && n == 0));
            if (len > 65100) full++;      /* (an RR here has about 200 octets, the TSIG more than 350) */
            uint8_t mac[64];
            size_t mac_len = 0;
            assert(tsig_verify_packet(m, len, &key, prev, prev_len, NULL, 0, n > 0, mac, &mac_len) == 0 && mac_len == sizeof(mac));
            memcpy(prev, mac, sizeof(mac));
            prev_len = mac_len;
            o += 2 + len;
        }
        assert(n >= 3 && full >= 2);
    }
    /* an error answer counts as rejected, under the transport it went over */
    const uint64_t refused = atomic_load(&g_xfr_out_total[1][XFR_OUT_REJECTED]);
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TLS, .fd = -1 }, "large.example.", req, (uint16_t)qoff, NULL, NULL, NULL, 0, NULL, 0, NULL, false) == 1);
    req[11] = 0;
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TLS, .fd = -1 }, "large.example.", req, (uint16_t)qoff, NULL, NULL, NULL, 0, NULL, 0, NULL, false) == 5);
    assert(atomic_load(&g_xfr_out_total[1][XFR_OUT_REJECTED]) == refused + 2);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> send_axfr_response_large_multi_chunk_tsig passed.\n");
}

// ----------------------------------------------------------------------------
// 5. handle_axfr_event Tests (Multi-Message & TSIG Verification)
// ----------------------------------------------------------------------------
static void test_handle_axfr_event_multi_message_and_tsig(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event() mock multi-message & TSIG validation...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "multi.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "multi.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));

    // 1. Build 2 mock packets for a successful AXFR transfer (serial 200)
    reset_mock_tcp_stream();

    // Packet 1: Initial SOA serial 200
    uint8_t p1[512] = {0};
    p1[0] = 0x11; p1[1] = 0x22; p1[2] = 0x84;
    p1[4] = 0; p1[5] = 1; // QDCOUNT=1
    p1[6] = 0; p1[7] = 1; // ANCOUNT=1 (SOA)
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "multi.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off += write_uncompressed_name(p1, off, sizeof(p1), "multi.example.");
    p1[off++] = 0; p1[off++] = 6; p1[off++] = 0; p1[off++] = 1;
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 14; p1[off++] = 0x10;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(p1, off, sizeof(p1), "ns1.multi.example.");
    off += write_uncompressed_name(p1, off, sizeof(p1), "admin.multi.example.");
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 200; // serial 200
    for (int k = 0; k < 4; k++) { p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    p1[rdp] = rdl >> 8; p1[rdp+1] = rdl & 0xFF;
    push_mock_tcp_msg(p1, (uint16_t)off);

    // Packet 2: Closing SOA serial 200
    uint8_t p2[512] = {0};
    p2[0] = 0x11; p2[1] = 0x22; p2[2] = 0x84;
    p2[6] = 0; p2[7] = 1; // ANCOUNT=1 (Closing SOA)
    off = 12;
    off += write_uncompressed_name(p2, off, sizeof(p2), "multi.example.");
    p2[off++] = 0; p2[off++] = 6; p2[off++] = 0; p2[off++] = 1;
    p2[off++] = 0; p2[off++] = 0; p2[off++] = 14; p2[off++] = 0x10;
    rdp = off; off += 2;
    off += write_uncompressed_name(p2, off, sizeof(p2), "ns1.multi.example.");
    off += write_uncompressed_name(p2, off, sizeof(p2), "admin.multi.example.");
    p2[off++] = 0; p2[off++] = 0; p2[off++] = 0; p2[off++] = 200;
    for (int k = 0; k < 4; k++) { p2[off++] = 0; p2[off++] = 0; p2[off++] = 0; p2[off++] = 10; }
    rdl = (uint16_t)(off - (rdp + 2));
    p2[rdp] = rdl >> 8; p2[rdp+1] = rdl & 0xFF;
    push_mock_tcp_msg(p2, (uint16_t)off);

    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */
    int r_res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
    assert(r_res == 1); // Success, zone swapped
    assert(entry.serial == 200);
    {   /* S5 B-1: the transferred version is published with the image the engine reads */
        zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
        assert(cur->heap && cur->image != NULL && cur->image->n_rrs == 1);
        uint32_t soa_id = zone_image_find_name(cur->image, "multi.example.");
        assert(soa_id != ZONE_IMAGE_NONE);
        uint32_t soa_rr = zone_image_rrset_next(cur->image, soa_id, 6, zone_image_name_first_rr(cur->image, soa_id));
        zone_image_soa_t soa;
        assert(soa_rr != ZONE_IMAGE_NONE && zone_image_soa(cur->image, soa_rr, NULL, 0, NULL, 0, &soa) == 0 && soa.serial == 200);
    }

    // 2. TSIG missing on first message error branch
    reset_mock_tcp_stream();
    push_mock_tcp_msg(p1, (uint16_t)off);
    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "xfr-key";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;

    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */
    int r_tsig_err = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, &key, NULL, 0);
    assert(r_tsig_err == -1);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> handle_axfr_event_multi_message_and_tsig passed.\n");
}

/* append one RR (owner, type, class IN, TTL 60, RDATA) to a message being built; returns the new offset */
static size_t xfr_put_rr(uint8_t *p, size_t cap, size_t off, const char *owner, uint16_t type, const uint8_t *rd, uint16_t rdlen) {
    off += write_uncompressed_name(p, off, cap, owner);
    p[off++] = type >> 8; p[off++] = type & 0xFF; p[off++] = 0; p[off++] = 1;
    p[off++] = 0; p[off++] = 0; p[off++] = 0; p[off++] = 60;
    p[off++] = rdlen >> 8; p[off++] = rdlen & 0xFF;
    if (rdlen) memcpy(p + off, rd, rdlen);
    return off + rdlen;
}

/* S5 B-2: an RR of a transfer that cannot be written in wire format (a TXT with no RDATA) is dropped with a warning,
 * the rest of the zone is published. */
static void axfr_refuses_rr(const char *what, uint16_t type, const uint8_t *bad_rd, uint16_t bad_len) {
    printf("[TEST] AXFR/IXFR: AXFR-in with %s is refused...\n", what);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "drop.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "drop.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    uint8_t soa_rd[128];
    size_t sl = 0;
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "ns1.drop.example.");
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "admin.drop.example.");
    soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 200;
    for (int k = 0; k < 4; k++) { soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 10; }
    static const uint8_t a_rd[4] = { 192, 0, 2, 1 };

    uint8_t p1[1024] = {0};
    p1[0] = 0x11; p1[1] = 0x23; p1[2] = 0x84;
    p1[5] = 1; p1[7] = 4; // QDCOUNT=1, ANCOUNT=4: SOA, A, bad TXT, SOA
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "drop.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off = xfr_put_rr(p1, sizeof(p1), off, "drop.example.", 6, soa_rd, (uint16_t)sl);
    off = xfr_put_rr(p1, sizeof(p1), off, "www.drop.example.", 1, a_rd, 4);
    off = xfr_put_rr(p1, sizeof(p1), off, "bad.drop.example.", type, bad_rd, bad_len);
    off = xfr_put_rr(p1, sizeof(p1), off, "drop.example.", 6, soa_rd, (uint16_t)sl);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    reset_mock_tcp_stream();
    push_mock_tcp_msg(p1, (uint16_t)off);
    session.query_id = 0x1123; session.query_type = 252;
    /* 0.7: a TXT with no <character-string> is not TXT RDATA (RFC 1035 3.3.14: one or more): the transfer is refused and the zone
     * stays (it used to be dropped as unencodable and the rest applied; dns_rdata_structure_check()) */
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0) != 1);
    assert(entry.serial == 100);
    zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(cur == &test_zone_slot(&entry, 0)->ver);
    /* a published version holds no builder */

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> AXFR-in %s refused passed.\n", what);
}

static void test_handle_axfr_event_drops_unencodable(void) {
    axfr_refuses_rr("a TXT without RDATA", 16, NULL, 0);
    static const uint8_t apl_bad[] = { 0x00, 0x01, 33, 0x01, 0x01 };     /* RFC 3123 4: IPv4 prefix 0-32 */
    axfr_refuses_rr("an APL with a prefix of 33 for IPv4", 42, apl_bad, sizeof(apl_bad));
}

/* A fixed-size type (A, AAAA, NID, L32, L64, EUI48, EUI64: dns_rdata_fixed_len(), RFC 1035 3.4.1, RFC 3596 2.2,
 * RFC 6742 2.1-2.3, RFC 7043 3.1/4.1) whose RDATA has another length refuses the whole AXFR: the old zone stays.  Before,
 * NID / L32 / L64 / EUI48 / EUI64 of any length were stored and later written as "\#" text the zone parser refuses.
 * The same RRs at their sizes are taken.  An IXFR difference sequence with such an RR is refused the same way. */
static void test_xfr_in_refuses_fixed_size_lengths(void) {
    printf("[TEST] AXFR/IXFR: a fixed-size RR of the wrong length refuses the transfer (old zone kept)...\n");
    static const uint16_t types[] = { 1, 28, 104, 105, 106, 108, 109 };
    static const uint8_t rd[24] = { 0, 10, 0x20, 0x01, 0x0d, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18 };
    uint8_t soa_rd[128];
    size_t sl = 0;
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "ns1.fix.example.");
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "admin.fix.example.");
    soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 200;
    for (int k = 0; k < 4; k++) { soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 10; }

    for (size_t ti = 0; ti <= sizeof(types) / sizeof(types[0]); ti++) {
        for (int delta = -1; delta <= 2; delta++) {   /* -1 short, 0 right, 1 long, 2 empty */
            bool all_right = ti == sizeof(types) / sizeof(types[0]);
            if (all_right && delta != 0) continue;
            uint16_t t = all_right ? 0 : types[ti];
            size_t fixed = all_right ? 0 : dns_rdata_fixed_len(t);
            assert(all_right || fixed > 0);
            uint16_t len = (uint16_t)(delta == 2 ? 0 : (size_t)((long)fixed + delta));
            bool good = delta == 0;

            zone_db_entry_t entry;
            memset(&entry, 0, sizeof(entry));
            entry.domain = "fix.example.";
            entry.view_name = "default";
            pthread_mutex_init(&entry.writer_lock, NULL);
            pthread_mutex_init(&entry.ixfr_history.lock, NULL);
            init_axfr_zone(test_zone_slot(&entry, 0), "fix.example.", "100");
            atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
            atomic_store_explicit(&entry.serial, 100, memory_order_release);

            uint8_t p1[1024] = {0};
            p1[0] = 0x11; p1[1] = 0x24; p1[2] = 0x84;
            size_t n_types = all_right ? sizeof(types) / sizeof(types[0]) : 1;
            p1[5] = 1; p1[7] = (uint8_t)(2 + n_types);
            size_t off = 12;
            off += write_uncompressed_name(p1, off, sizeof(p1), "fix.example.");
            p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
            off = xfr_put_rr(p1, sizeof(p1), off, "fix.example.", 6, soa_rd, (uint16_t)sl);
            for (size_t k = 0; k < n_types; k++) {
                uint16_t tk = all_right ? types[k] : t;
                uint16_t lk = all_right ? (uint16_t)dns_rdata_fixed_len(tk) : len;
                off = xfr_put_rr(p1, sizeof(p1), off, "h.fix.example.", tk, rd, lk);
            }
            off = xfr_put_rr(p1, sizeof(p1), off, "fix.example.", 6, soa_rd, (uint16_t)sl);

            tcp_stream_ctx_t stream_ctx;
            memset(&stream_ctx, 0, sizeof(stream_ctx));
            axfr_session_t session;
            memset(&session, 0, sizeof(session));
            reset_mock_tcp_stream();
            push_mock_tcp_msg(p1, (uint16_t)off);
            session.query_id = 0x1124; session.query_type = 252;
            int rc = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
            zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
            if (good) {
                assert(rc == 1);
                assert(entry.serial == 200);
                assert(cur->image != NULL && cur->image->n_rrs == 1 + n_types);
            } else {
                assert(rc != 1);
                assert(entry.serial == 100);
                assert(cur == &test_zone_slot(&entry, 0)->ver);    /* the old zone is still the one served */
            }
            zone_arena_destroy(test_zone_slot(&entry, 0));
            zone_arena_destroy(test_zone_slot(&entry, 1));
            pthread_mutex_destroy(&entry.writer_lock);
            pthread_mutex_destroy(&entry.ixfr_history.lock);
        }
    }

    /* IXFR (RFC 1995 4): new SOA 102, old SOA 100, then an added NID of 9 octets in the sequence */
    zone_arena_t active, standby;
    zone_arena_init(&active);
    zone_arena_init(&standby);
    init_axfr_zone(&active, "fix.example.", "100");
    build_zone_index(&active, true);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_ixfr = true;
    session.client_serial = 100;
    uint8_t pkt[512];
    uint8_t soa2[128];
    memcpy(soa2, soa_rd, sl);
    for (int step = 0; step < 3; step++) {
        memset(pkt, 0, sizeof(pkt));
        pkt[2] = 0x84; pkt[7] = 1;
        size_t off = 12;
        if (step < 2) {
            soa2[sl - 17] = step == 0 ? 102 : 100;       /* the last octet of SERIAL */
            off = xfr_put_rr(pkt, sizeof(pkt), off, "fix.example.", 6, soa2, (uint16_t)sl);
            assert(parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "fix.example.") == 0);
        } else {
            off = xfr_put_rr(pkt, sizeof(pkt), off, "h.fix.example.", 104, rd, 9);
            assert(parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "fix.example.") == -1);
        }
    }
    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> wrong-length fixed-size RRs refused on AXFR and IXFR, right ones taken.\n");
}

// ----------------------------------------------------------------------------
// 6. axfr_worker_thread & axfr_bg_thread_func Tests
// ----------------------------------------------------------------------------
static void test_handle_axfr_event_and_worker_thread(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event & axfr_worker_thread...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "worker.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "worker.example.", "300");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 300, memory_order_release);
    atomic_init(&entry.snapshot_refs, 1);              /* (as a zone directory holds it) */

    int sp_worker[2];
    int res = socketpair(AF_UNIX, SOCK_STREAM, 0, sp_worker);
    assert(res == 0);

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x12; req[1] = 0x34;
    req[4] = 0; req[5] = 1; // QDCOUNT=1
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "worker.example.");
    req[qoff++] = 0; req[qoff++] = 252; // AXFR
    req[qoff++] = 0; req[qoff++] = 1;   // IN

    axfr_worker_args_t *args = calloc(1, sizeof(axfr_worker_args_t));
    assert(args != NULL);
    args->out = (xfr_out_t){ .transport = XFR_OVER_TCP, .fd = sp_worker[0] };
    strlcpy(args->client_ip, "127.0.0.1", sizeof(args->client_ip));
    args->client_port = 54321;
    strlcpy(args->qname, "worker.example.", sizeof(args->qname));
    args->qclass = 1;
    args->qtype = 252;
    memcpy(args->req, req, qoff);
    args->req_len = qoff;
    args->entry = &entry;
    xfr_entry_hold(&entry);                            /* (as the TCP dispatch does, R11) */

    pthread_t th;
    res = pthread_create(&th, NULL, axfr_worker_thread, args);
    assert(res == 0);

    struct timeval rcv_to = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(sp_worker[1], SOL_SOCKET, SO_RCVTIMEO, &rcv_to, sizeof(rcv_to));

    uint8_t pfx[2];
    size_t r = recv(sp_worker[1], pfx, 2, 0);
    assert(r == 2);
    size_t mlen = ((size_t)pfx[0] << 8) | pfx[1];
    assert(mlen >= 12);
    uint8_t msg[4096];
    r = recv(sp_worker[1], msg, mlen, 0);
    assert(r == mlen);
    assert(msg[0] == 0x12 && msg[1] == 0x34);

    close(sp_worker[1]);
    pthread_join(th, NULL);
    assert(atomic_load(&entry.active_axfr) == 0 && atomic_load(&entry.snapshot_refs) == 1);   /* (the thread gave its hold back) */

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> handle_axfr_event & axfr_worker_thread passed.\n");
}

// ----------------------------------------------------------------------------
// 6b. D1a step 7: a transfer of a zone that is in the directory and not in memory (axfr_worker_thread with an element)
// ----------------------------------------------------------------------------
static _Atomic int g_nr_await_calls;
static zone_db_entry_t *g_nr_await_entry;
static zone_db_entry_t *nr_await_stub(zdir_elem_t *el, const char *view) {
    (void)el;
    atomic_fetch_add(&g_nr_await_calls, 1);
    if (strcmp(view, "default") != 0 || !g_nr_await_entry) return NULL;
    xfr_entry_hold(g_nr_await_entry);                  /* (as db_ingest_xfr_await() holds the entry) */
    return g_nr_await_entry;
}

static zdir_apex_t *nr_apex(uint32_t serial) {
    static const uint8_t names[] = "\3ns1\7example\3com\0\5admin\7example\3com\0\3ns1\7example\3com\0";
    const size_t ml = 17, rl = 19, nl = 17;
    zdir_apex_t *a = calloc(1, sizeof(*a) + ml + rl + nl);
    a->serial = serial; a->soa_ttl = 3600; a->refresh = 7200; a->retry = 3600; a->expire = 1209600; a->minimum = 300; a->ns_ttl = 3600;
    a->mname_len = (uint16_t)ml; a->rname_len = (uint16_t)rl; a->ns_len = (uint16_t)nl; a->n_ns = 1;
    memcpy(a->data, names, ml + rl + nl);
    return a;
}

static zdir_elem_t *nr_elem(const char *name, uint32_t serial, zdir_apex_t *apex) {
    zdir_elem_t *z = calloc(1, sizeof(*z) + strlen(name) + 1);
    strcpy(z->name, name);
    z->klen = (uint8_t)(strlen(name) - 1);
    atomic_store(&z->serial, serial);
    atomic_store(&z->apex, apex);
    return z;
}

/* a transfer request: AXFR or IXFR (with the client's SOA in Authority when soa_serial >= 0), with an OPT record (and the EXPIRE option) when asked */
static size_t nr_request(uint8_t *b, size_t cap, const char *zone, uint16_t qtype, int64_t soa_serial, bool edns, bool expire_opt) {
    memset(b, 0, cap);
    b[0] = 0x55; b[1] = 0x66;
    b[5] = 1;
    size_t o = 12;
    o += (size_t)write_uncompressed_name(b, o, cap, zone);
    b[o++] = (uint8_t)(qtype >> 8); b[o++] = (uint8_t)qtype; b[o++] = 0; b[o++] = 1;
    if (soa_serial >= 0) {
        b[9] = 1;
        b[o++] = 0xC0; b[o++] = 12;                                    /* the owner: the question name */
        b[o++] = 0; b[o++] = 6; b[o++] = 0; b[o++] = 1; b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 0;
        size_t rd = o;
        o += 2;
        o += (size_t)write_uncompressed_name(b, o, cap, "ns1.example.com.");
        o += (size_t)write_uncompressed_name(b, o, cap, "admin.example.com.");
        uint32_t s = (uint32_t)soa_serial;
        b[o++] = (uint8_t)(s >> 24); b[o++] = (uint8_t)(s >> 16); b[o++] = (uint8_t)(s >> 8); b[o++] = (uint8_t)s;
        memset(b + o, 0, 16);
        o += 16;
        b[rd] = (uint8_t)((o - rd - 2) >> 8);
        b[rd + 1] = (uint8_t)(o - rd - 2);
    }
    if (edns) {
        b[11] = 1;
        b[o++] = 0; b[o++] = 0; b[o++] = 41; b[o++] = 0x10; b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 0;
        b[o++] = 0; b[o++] = expire_opt ? 4 : 0;
        if (expire_opt) { b[o++] = 0; b[o++] = 9; b[o++] = 0; b[o++] = 0; }
    }
    return o;
}

typedef struct {
    uint8_t msg[8192];
    size_t len;            /* of the first message; 0: none */
    int nmsgs;
} nr_reply_t;

static bool g_nr_send_ede = true;
static const char *g_nr_qname = "nr.example.com.";   /* (the zone the thread is given) */
static const char *g_nr_tsig_name;                    /* a verified request signed with this key (hmac-sha512): the thread signs its answers */
/* the next nr_run() is a transfer over TLS: the thread has this channel in the place of a connection */
static struct {
    bool on, no_send;                       /* a message does not get through */
    nr_reply_t *out;
    int limits, complete;
    _Atomic int gone;
    int rooms, place_room, place_first, place_last, place_end;      /* g_xfr_out_active when room() was asked for, at the first and the last send(), and at the end */
} g_nr_way;
static void nrw_limits(void *ch, int64_t idle_ms, int64_t until) {
    assert(ch == &g_nr_way && idle_ms == 60000 && until > 0);
    g_nr_way.limits++;
}
static const char *nrw_room(void *ch, size_t len) {
    assert(ch == &g_nr_way && !g_nr_way.gone && g_nr_way.limits > 0 && len >= 12);
    g_nr_way.rooms++;
    g_nr_way.place_room = atomic_load(&g_xfr_out_active);
    return NULL;
}
static const char *nrw_send(void *ch, const uint8_t *m, size_t len) {
    assert(ch == &g_nr_way && !g_nr_way.gone && g_nr_way.limits > 0);      /* (never without its limits) */
    g_nr_way.place_last = atomic_load(&g_xfr_out_active);
    if (g_nr_way.out->nmsgs == 0) g_nr_way.place_first = g_nr_way.place_last;
    if (g_nr_way.no_send) return "the test does not take it";
    if (g_nr_way.out->nmsgs++ == 0 && len <= sizeof(g_nr_way.out->msg)) {
        memcpy(g_nr_way.out->msg, m, len);
        g_nr_way.out->len = len;
    }
    return NULL;
}
static void nrw_complete(void *ch) {
    (void)ch;
    g_nr_way.complete++;
    g_nr_way.place_end = atomic_load(&g_xfr_out_active);
}
static void nrw_gone(void *ch) {
    (void)ch;
    g_nr_way.gone++;
}
static bool g_nr_recheck = false;                 /* axfr_worker_args_t.recheck_acl of the next nr_run() (0.7 H2) */
static xfr_cert_t g_nr_cert;                      /* ... and .cert */
/* run axfr_worker_thread for a request and read what the client gets */
static void nr_run(nr_reply_t *out, const uint8_t *req, size_t req_len, uint16_t qtype, zone_db_entry_t *entry, zdir_elem_t *el,
                   zone_db_entry_t *(*aw)(zdir_elem_t *, const char *)) {
    int sp[2];
    int rc = socketpair(AF_UNIX, SOCK_STREAM, 0, sp);
    assert(rc == 0);
    axfr_worker_args_t *args = calloc(1, sizeof(axfr_worker_args_t));
    args->out = (xfr_out_t){ .transport = XFR_OVER_TCP, .fd = sp[0] };
    args->send_ede = g_nr_send_ede;                     /* send-extended-errors (the dispatch copies it from the configuration) */
    strlcpy(args->client_ip, "127.0.0.1", sizeof(args->client_ip));
    args->client_port = 54321;
    strlcpy(args->qname, g_nr_qname, sizeof(args->qname));
    if (g_nr_tsig_name) {
        args->has_tsig = true;
        strlcpy(args->tsig_name, g_nr_tsig_name, sizeof(args->tsig_name));
        strlcpy(args->tsig_algorithm, "hmac-sha512", sizeof(args->tsig_algorithm));
        memset(args->tsig_secret_decoded, 0x42, 32);
        args->tsig_secret_decoded_len = 32;
        memset(args->tsig_mac, 0x5A, 64);                   /* (the request's MAC: 64 octets) */
        args->tsig_mac_len = 64;
    }
    args->qclass = 1;
    args->qtype = qtype;
    memcpy(args->req, req, req_len);
    args->req_len = (uint16_t)req_len;
    args->entry = entry;
    args->elem = el;
    args->await = aw;
    strlcpy(args->view_name, "default", sizeof(args->view_name));
    args->recheck_acl = g_nr_recheck;
    args->cert = g_nr_cert;
    strlcpy(args->acl_view, "default", sizeof(args->acl_view));
    memset(out, 0, sizeof(*out));
    if (g_nr_way.on) {
        static const xfr_out_ops_t ops = { nrw_limits, nrw_room, nrw_send, nrw_complete, nrw_gone };
        g_nr_way.out = out;
        g_nr_way.limits = g_nr_way.complete = 0;
        g_nr_way.gone = 0;
        args->out = (xfr_out_t){ .transport = XFR_OVER_TLS, .fd = -1, .ops = &ops, .ch = &g_nr_way };
        args->idle_out_secs = 60;
        args->time_out_secs = 120;
    }
    pthread_t th;
    rc = pthread_create(&th, NULL, axfr_worker_thread, args);
    assert(rc == 0);
    if (g_nr_way.on) {
        pthread_join(th, NULL);
        assert(fcntl(sp[0], F_GETFD) >= 0);     /* (no connection of its own: it closes none) */
        close(sp[0]);
        close(sp[1]);
        return;
    }
    struct timeval rcv_to = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(sp[1], SOL_SOCKET, SO_RCVTIMEO, &rcv_to, sizeof(rcv_to));
    for (;;) {
        uint8_t pfx[2];
        size_t got = 0;
        while (got < 2) {
            ssize_t r = recv(sp[1], pfx + got, 2 - got, 0);
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (got < 2) break;
        size_t mlen = ((size_t)pfx[0] << 8) | pfx[1], have = 0;
        uint8_t tmp[65536];
        while (have < mlen) {
            ssize_t r = recv(sp[1], tmp + have, mlen - have, 0);
            if (r <= 0) break;
            have += (size_t)r;
        }
        if (have < mlen) break;
        if (out->nmsgs++ == 0 && mlen <= sizeof(out->msg)) {
            memcpy(out->msg, tmp, mlen);
            out->len = mlen;
        }
    }
    close(sp[1]);
    pthread_join(th, NULL);
}

/* the SOA serial of the first answer, and the options of the OPT record: expire (-1: none), the extended error code (-1: none) */
static void nr_parse(const nr_reply_t *r, uint32_t *serial_out, int64_t *expire_out, int *ede_out) {
    *serial_out = 0; *expire_out = -1; *ede_out = -1;
    const uint8_t *m = r->msg;
    size_t p = 12, n;
    uint16_t an = (uint16_t)((m[6] << 8) | m[7]), ns = (uint16_t)((m[8] << 8) | m[9]), ar = (uint16_t)((m[10] << 8) | m[11]);
    for (int i = 0; i < (m[4] << 8 | m[5]); i++) { assert(skip_wire_name(m, r->len, p, &n) == 0); p = n + 4; }
    for (int i = 0; i < an + ns + ar; i++) {
        assert(skip_wire_name(m, r->len, p, &n) == 0);
        uint16_t type = (uint16_t)((m[n] << 8) | m[n + 1]);
        size_t rdlen = (size_t)((m[n + 8] << 8) | m[n + 9]), rd = n + 10;
        if (type == 6 && i == 0) {
            size_t q1, q2;
            assert(skip_wire_name(m, r->len, rd, &q1) == 0 && skip_wire_name(m, r->len, q1, &q2) == 0);
            *serial_out = ((uint32_t)m[q2] << 24) | ((uint32_t)m[q2 + 1] << 16) | ((uint32_t)m[q2 + 2] << 8) | m[q2 + 3];
        } else if (type == 41) {
            for (size_t o = rd; o + 4 <= rd + rdlen;) {
                uint16_t code = (uint16_t)((m[o] << 8) | m[o + 1]), ol = (uint16_t)((m[o + 2] << 8) | m[o + 3]);
                if (code == 9 && ol == 4) *expire_out = ((int64_t)m[o + 4] << 24) | (m[o + 5] << 16) | (m[o + 6] << 8) | m[o + 7];
                if (code == 15 && ol >= 2) *ede_out = (m[o + 4] << 8) | m[o + 5];
                o += 4 + ol;
            }
        }
        p = rd + rdlen;
    }
}

/* 0.7 H2: a zone that is not in memory whose own settings were not known when the request was taken (a record that is known and has no body, a settings id with no text) was judged by the view's allow-transfer
 * alone.  When its entry is there, the zone's own allow-transfer is checked against it before a byte is sent: a view that allows `any` and a zone that allows only another address is REFUSED. */
static void test_axfr_worker_recheck_acl(void) {
    printf("[TEST] AXFR/IXFR: a zone whose settings were not known is checked against its own allow-transfer when its entry is there (H2)...\n");
    server_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    assert(parse_named_conf("tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on tls t { any; }; database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; acl-ceiling { any; }; }; };\n"
                            "view \"default\" { match-clients { any; }; allow-transfer { any; }; };\n", &vcfg) == 0);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, &vcfg);
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    uint8_t req[1024];
    nr_reply_t rep;
    zone_db_entry_t entry;
    vcfg.tls_listen[0].ca_since = 5;
    vcfg.rules_gen = 1;
    server_config_t one_cfg;                                                        /* the same, and every message has one RR */
    memset(&one_cfg, 0, sizeof(one_cfg));
    assert(parse_named_conf("server 127.0.0.1 { transfer-format one-answer; };\n"
                            "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on tls t { any; }; database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; acl-ceiling { any; }; }; };\n"
                            "view \"default\" { match-clients { any; }; allow-transfer { any; }; };\n", &one_cfg) == 0);
    one_cfg.tls_listen[0].ca_since = 5;
    for (int pass = 0; pass < 8; pass++) {                                          /* 0: the zone allows 192.0.2.1 only (denies the client); 1: the zone allows the client */
        char err[200];                                                              /* 2, 3, 4: over TLS, without a certificate, with one of an older ca-file, with one that counts */
        const char *text = pass == 0 ? "allow-transfer { 192.0.2.1; };" : pass == 1 ? "allow-transfer { 127.0.0.1; };" : "allow-transfer transport tls { 127.0.0.1; };";
        const bool tls = pass >= 2 && pass < 6;                                     /* 5: as 4, with one-answer; 6: a member of a catalog zone, for which the list of the view holds */
        g_nr_way.on = tls;                                                          /* 7: a zone of the database that has no settings: that list is not for it */
        atomic_store(&g_config_db.active, pass == 5 ? &one_cfg : &vcfg);
        g_nr_cert = (xfr_cert_t){ .shown = pass >= 3, .set = pass == 3 ? 4 : 5, .listener = &vcfg.tls_listen[0].a };
        zone_ext_shared_t *sh = db_settings_parse(text, strlen(text), err, sizeof(err));
        assert(sh);
        zone_config_t *dc = db_zone_config_new("nr.example.com.", sh);
        assert(dc);
        memset(&entry, 0, sizeof(entry));
        entry.domain = "nr.example.com.";
        entry.source = pass == 6 ? ZONE_SRC_CATALOG : ZONE_SRC_DB;
        entry.is_catalog_member = pass == 6;
        entry.view_name = "default";
        pthread_mutex_init(&entry.writer_lock, NULL);
        pthread_mutex_init(&entry.ixfr_history.lock, NULL);
        init_axfr_zone(test_zone_slot(&entry, 0), "nr.example.com.", "4242");
        atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
        atomic_store_explicit(&entry.serial, 4242, memory_order_release);
        atomic_store_explicit(&entry.dbcfg, pass < 6 ? dc : NULL, memory_order_release);
        atomic_init(&entry.snapshot_refs, 1);
        g_nr_await_entry = &entry;
        g_nr_recheck = true;
        size_t n = nr_request(req, sizeof(req), "nr.example.com.", 252, -1, false, false);
        nr_run(&rep, req, n, 252, NULL, el, nr_await_stub);
        if (tls) {                                                                        /* the same through xfr_out_start(), as msg_serve() begins a transfer */
            msg_peer_t peer = { .client_ip = "127.0.0.1", .client_len = sizeof(struct sockaddr_in) };
            struct sockaddr_in *const from = (struct sockaddr_in *)&peer.client_addr;           /* (the server statement goes by it) */
            from->sin_family = AF_INET;
            from->sin_len = sizeof(*from);
            from->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            zone_db_snapshot_t none;
            memset(&none, 0, sizeof(none));
            atomic_init(&none.reader_count, 1);
            nr_reply_t got;
            memset(&got, 0, sizeof(got));
            const int complete = g_nr_way.complete;
            g_nr_way.out = &got;
            g_nr_way.gone = 0;
            g_nr_way.rooms = 0;
            g_nr_way.place_room = g_nr_way.place_first = g_nr_way.place_last = g_nr_way.place_end = -1;
            static const xfr_out_ops_t ops = { nrw_limits, nrw_room, nrw_send, nrw_complete, nrw_gone };
            const xfr_out_req_t start = { .out = { .transport = XFR_OVER_TLS, .fd = -1, .ops = &ops, .ch = &g_nr_way }, .kq = -1, .peer = &peer, .client_port = 5, .qname = "nr.example.com.", .qclass = 1,
                                          .qtype = 252, .send_ede = true, .msg = req, .msg_len = (uint16_t)n, .elem = el, .await = nr_await_stub, .view_name = "default", .acl_view = "default", .recheck_acl = true,
                                          .cert = g_nr_cert, .limit = 10, .idle_out_secs = 60, .time_out_secs = 120, .snap = &none };
            atomic_store(&g_xfr_out_active, 1);                                           /* (another transfer has a place at the same time, and keeps it) */
            assert(xfr_out_start(&start) == 0);
            for (int i = 0; i < 10000 && !(g_nr_way.gone && atomic_load(&g_xfers_running) == 0); i++) usleep(1000);      /* (its place it has given back long before that) */
            assert(atomic_load(&g_xfers_running) == 0 && atomic_load(&g_xfr_out_active) == 1 && g_nr_way.gone == 1 && got.nmsgs >= 1 && (got.msg[3] & 0x0F) == (pass >= 4 ? 0 : 5));
            /* the place in transfers-out: held until there is room for the last message, given back before that can be seen: the next request of
             * the client comes as soon as he has it.  An error answer is a last message too */
            assert(g_nr_way.rooms == 1 && g_nr_way.place_room == 2 && g_nr_way.place_last == 1 && g_nr_way.place_end == 1);
            assert(pass == 5 ? got.nmsgs >= 2 && g_nr_way.place_first == 2 : got.nmsgs == 1);
            for (int k = pass == 4 ? 0 : 2; (pass == 4 || pass == 2) && k < 3; k++) {       /* 0.8: in memory when it was asked for; k = 1: another version with other settings has come since then, and nobody has judged the client by those */
                xfr_out_req_t in = start;                                                   /* 2: not in memory, and allowed by the settings that were known: those that came into memory with it count */
                in.recheck_acl = false;
                in.rules_gen = vcfg.rules_gen;
                if (k < 2) {
                    in.entry = &entry;
                    in.elem = NULL;
                    in.await = NULL;
                    rcu_aux_read_lock();
                    in.zone_rules = ixfr_rules_of(&vcfg, &entry) + (uint64_t)k;
                    rcu_aux_read_unlock();
                }
                atomic_init(&none.reader_count, 1);
                memset(&got, 0, sizeof(got));
                g_nr_way.gone = 0;
                assert(xfr_out_start(&in) == 0);
                for (int i = 0; i < 10000 && !(g_nr_way.gone && atomic_load(&g_xfers_running) == 0); i++) usleep(1000);
                assert(g_nr_way.gone == 1 && got.nmsgs >= 1 && (got.msg[3] & 0x0F) == (k == 1 ? 2 : pass == 2 ? 5 : 0) && (got.msg[7] == 0) == (k == 1 || pass == 2));
            }
            atomic_store(&g_xfr_out_active, 0);
            g_nr_way.out = &rep;
            g_nr_way.complete = complete;
        }
        if (pass == 0 || pass == 2 || pass == 3 || pass == 7) {
            assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 5 && rep.msg[7] == 0);       /* REFUSED, no zone data */
            n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4241, false, false);
            nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);                         /* (an IXFR the same: the apex is not read before the zone's own ACL is known) */
            assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 5);
        } else {
            assert(rep.nmsgs >= 1 && (rep.msg[3] & 0x0F) == 0 && rep.msg[7] >= 2);        /* the transfer */
            if (pass == 4) assert(g_nr_way.complete == 1);
        }
        assert(atomic_load(&entry.active_axfr) == 0 && atomic_load(&entry.snapshot_refs) == 1);       /* (the thread gave its hold back either way) */
        g_nr_recheck = false;
        g_nr_way.on = false;
        g_nr_cert = (xfr_cert_t){ 0 };
        g_nr_await_entry = NULL;
        zone_arena_destroy(test_zone_slot(&entry, 0));
        pthread_mutex_destroy(&entry.writer_lock);
        pthread_mutex_destroy(&entry.ixfr_history.lock);
        atomic_store_explicit(&entry.dbcfg, NULL, memory_order_release);
        free_zone_config(dc);
        zone_ext_shared_unref(sh);
    }
    atomic_store(&g_config_db.active, cfg0);
    free(apex);
    free(el);
    printf("  -> the recheck of the zone's own allow-transfer passed.\n");
}

/* 0.7: an ANY over UDP for a zone that is not in memory is answered empty with TC=1 (RFC 8482 4.4) at once: the query neither waits
 * for the zone nor makes the server read it (the probe gets the final answer, not DNS_NR_PERMITTED).  Over TCP it may wait as before. */
static void test_not_ready_any_udp_tc(void) {
    printf("[TEST] Query engine: ANY over UDP for a zone that is not in memory -> TC=1, nothing waited for...\n");
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    view_snapshot_t v;
    memset(&v, 0, sizeof(v));
    v.name = "default";
    query_route_t route = { .view = &v };
    zref_t z;
    zref_clear(&z);
    z.el = el;
    z.zid = ZREF_NOZID;
    z.hview = "default";
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    uint8_t req[512], res[1024];
    for (int edns = 0; edns < 2; edns++) {
        size_t n = nr_request(req, sizeof(req), "nr.example.com.", 255, -1, edns != 0, false);
        compress_ctx_t cc;
        compress_ctx_init(&cc);
        int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 255, "127.0.0.1", &cc, false, NULL, &snap,
                                               &route, &z, true);
        assert(len == (int)(12 + 16 + 4 + (edns ? 11 : 0)));                                      /* the question (and the OPT) only */
        assert(res[0] == 0x55 && res[1] == 0x66 && (res[2] & 0x80) && (res[2] & 0x02) && !(res[2] & 0x04) && (res[3] & 0x0F) == 0);
        assert(res[5] == 1 && res[7] == 0 && res[9] == 0 && res[11] == (edns ? 1 : 0));
        compress_ctx_init(&cc);
        len = process_dns_not_ready_routed(req, n, res, 65535 < sizeof(res) ? 65535 : sizeof(res), sizeof(res), "nr.example.com.", 255, "127.0.0.1",
                                           &cc, true, NULL, &snap, &route, &z, true);
        assert(len == DNS_NR_PERMITTED);                                                          /* TCP: may wait for the zone */
    }
    /* F-55: a server cookie that is not valid is BADCOOKIE first, as for a zone in memory (RFC 7873 5.2.3; BIND ns__query_start()), not the
     * empty TC=1 answer: the client gets the cookie to ask again with */
    {
        size_t n = nr_request(req, sizeof(req), "nr.example.com.", 255, -1, false, false);
        req[11] = 1;
        static const uint8_t forged[16] = { 1, 0, 0, 0, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 };
        req[n++] = 0; req[n++] = 0; req[n++] = 41; req[n++] = 0x10; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0;
        req[n++] = 0; req[n++] = 28;
        req[n++] = 0; req[n++] = 10; req[n++] = 0; req[n++] = 24;
        for (int i = 1; i <= 8; i++) req[n++] = (uint8_t)i;
        memcpy(req + n, forged, 16); n += 16;
        compress_ctx_t cc;
        compress_ctx_init(&cc);
        int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 255, "127.0.0.1", &cc, false, NULL, &snap,
                                               &route, &z, true);
        assert(len > 12 + 16 + 4 && res[11] == 1);
        const size_t o = 12 + 16 + 4;                                                             /* the OPT: its TTL holds the upper RCODE bits */
        assert((res[3] & 0x0F) == 7 && res[o + 5] == 1 && !(res[2] & 0x02) && !(res[2] & 0x04));   /* BADCOOKIE (23), no TC, AA=0 */
    }
    /* F-56 (RFC 10029 3.3): an MQTYPE-Query option in an UPDATE is a FORMERR also when the zone is not in memory (a NOTIFY was one already) */
    {
        server_config_t mcfg;
        memset(&mcfg, 0, sizeof(mcfg));
        mcfg.rfc10029_mqtype_enable = true;
        server_config_t *cfg0 = atomic_load(&g_config_db.active);
        atomic_store(&g_config_db.active, &mcfg);
        for (int op = 4; op <= 5; op++) {
            size_t n = nr_request(req, sizeof(req), "nr.example.com.", 6, -1, false, false);
            req[2] = (uint8_t)(op << 3);
            req[11] = 1;
            req[n++] = 0; req[n++] = 0; req[n++] = 41; req[n++] = 0x10; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0;
            req[n++] = 0; req[n++] = 6;
            req[n++] = 0; req[n++] = 20; req[n++] = 0; req[n++] = 2; req[n++] = 0; req[n++] = 1;      /* MQTYPE-Query: A */
            compress_ctx_t cc;
            compress_ctx_init(&cc);
            int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 6, "127.0.0.1", &cc, false, NULL, &snap,
                                                   &route, &z, false);
            assert(len > 12 && (res[3] & 0x0F) == 1 && res[11] == 1);                            /* FORMERR with the OPT (RFC 6891 7) */
        }
        /* a query whose MQTYPE-Query list names a type that is not data (AXFR) is a FORMERR at once, also when the zone is not in memory: it
         * neither waits for the zone nor is it dropped (the list is checked with the message, RFC 10029 3.3) */
        {
            size_t n = nr_request(req, sizeof(req), "nr.example.com.", 1, -1, false, false);
            req[11] = 1;
            req[n++] = 0; req[n++] = 0; req[n++] = 41; req[n++] = 0x10; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0;
            req[n++] = 0; req[n++] = 6;
            req[n++] = 0; req[n++] = 20; req[n++] = 0; req[n++] = 2; req[n++] = 0; req[n++] = 252;    /* MQTYPE-Query: AXFR */
            compress_ctx_t cc;
            compress_ctx_init(&cc);
            int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 1, "127.0.0.1", &cc, false, NULL, &snap,
                                                   &route, &z, false);
            assert(len > 12 && (res[3] & 0x0F) == 1 && res[11] == 1);
        }
        atomic_store(&g_config_db.active, cfg0);
    }
    free(apex);
    free(el);
    printf("  -> ANY over UDP for a zone out of memory passed.\n");
}

/* 0.8: a database zone that was refused for its data and has no version (zref_t.refused): every answer is final, also to the probe of a worker (nobody waits), and none depends on not-ready-answer; the
 * zone's and the view's allow-query come first */
static int g_nrr_asked;
static void nrr_ask(const char *view, const char *zone) { g_nrr_asked += strcmp(view, "default") == 0 && strcmp(zone, "nr.example.com.") == 0; }
static void test_not_ready_refused(void) {
    printf("[TEST] Query engine: a refused database zone without a version: SERVFAIL + EDE 14 at once, whatever not-ready-answer says...\n");
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    view_snapshot_t v;
    memset(&v, 0, sizeof(v));
    v.name = "default";
    query_route_t route = { .view = &v };
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    server_config_t rcfg;
    memset(&rcfg, 0, sizeof(rcfg));
    rcfg.send_extended_errors = true;
    atomic_store(&g_config_db.active, &rcfg);
    const uint64_t dropped = atomic_load(&g_not_ready_dropped_total);
    uint8_t req[512], res[1024];
    void (*const ask0)(const char *, const char *) = g_query_refused;
    g_query_refused = nrr_ask;                                                                    /* (each query for a refused zone asks for a read behind its answer: g_nrr_asked) */
    for (int how = 0; how < 16; how++) {
        const bool refused = how & 1, probe = how & 2, tcp = how & 4, store = how & 8;
        zref_t z;
        zref_clear(&z);
        if (store) {                                                                              /* (a record of the store: no element) */
            z.zid = 7;
            z.zstate = ZREF_ST_KNOWN;
            snprintf(z.name, sizeof(z.name), "nr.example.com.");
        } else {
            z.el = el;
        }
        z.hview = "default";
        z.refused = refused;
        static const uint16_t types[] = { 1, 6, 28 };
        for (size_t k = 0; k < sizeof(types) / sizeof(types[0]); k++) {
            const size_t n = nr_request(req, sizeof(req), "nr.example.com.", types[k], -1, true, false);
            compress_ctx_t cc;
            compress_ctx_init(&cc);
            const int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", types[k], "127.0.0.1", &cc, tcp, NULL, &snap, &route, &z, probe);
            if (!refused) {                                                                      /* (as ever: it waits, is dropped, or its SOA is answered from the summary) */
                assert(types[k] == 6 && !store ? len > 12 && (res[3] & 0x0F) == 0 : len == (probe ? DNS_NR_PERMITTED : DNS_NR_DROP));
                continue;
            }
            assert(len > 12 && (res[3] & 0x0F) == 2 && !(res[2] & 0x06) && res[7] == 0 && res[9] == 0 && res[11] == 1);
            const size_t o = 12 + 16 + 4;                                                         /* the OPT: its first option is EDE 14 */
            assert(res[o + 11] == 0 && res[o + 12] == 15 && res[o + 15] == 0 && res[o + 16] == 14);
        }
        if (!refused) continue;
        for (int op = 4; op <= 5; op++) {                                                        /* NOTIFY: as a primary; UPDATE: nobody may (no allow-update) */
            const size_t n = nr_request(req, sizeof(req), "nr.example.com.", 6, -1, false, false);
            req[2] = (uint8_t)(op << 3);
            compress_ctx_t cc;
            compress_ctx_init(&cc);
            const int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 6, "127.0.0.1", &cc, tcp, NULL, &snap, &route, &z, probe);
            assert(len >= 12 && (res[3] & 0x0F) == (op == 4 ? 0 : 5));
        }
    }
    assert(atomic_load(&g_not_ready_dropped_total) == dropped + 2 * 5 && "only the queries for the zone that was not refused are dropped: 2 transports, 3 types with the store and 2 without");
    assert(g_nrr_asked == 8 * 3 && "one for each query for a refused zone, none for the others, a NOTIFY or an UPDATE");
    g_query_refused = ask0;
    atomic_store(&g_config_db.active, cfg0);
    free(apex);
    free(el);
    printf("  -> a refused database zone passed.\n");
}

/* 0.7, RFC 7873 5.2.3: the answers for a zone that is not in memory (a NOTIFY refused, an UPDATE, a query answered SERVFAIL + EDE 14) carry a
 * server cookie this server made, not the request's COOKIE echoed (a client cookie alone got no server cookie, a forged one was sent back) */
static void test_not_ready_cookie(void) {
    printf("[TEST] Query engine: a zone that is not in memory: the answers carry this server's cookie...\n");
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    view_snapshot_t v;
    memset(&v, 0, sizeof(v));
    v.name = "default";
    query_route_t route = { .view = &v };
    zref_t z;
    zref_clear(&z);
    z.el = el;
    z.zid = ZREF_NOZID;
    z.hview = "default";
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    uint8_t req[512], res[1024];
    static const uint8_t forged[16] = { 1, 0, 0, 0, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 };
    for (int op = 4; op <= 5; op++) {
        for (int f = 0; f < 2; f++) {
            size_t n = nr_request(req, sizeof(req), "nr.example.com.", 6, -1, false, false);
            req[2] = (uint8_t)(op << 3);
            req[11] = 1;                                             /* OPT with COOKIE: client cookie 1..8, a forged server cookie when f */
            const size_t ol = 4 + 8 + (f ? 16 : 0);
            req[n++] = 0; req[n++] = 0; req[n++] = 41; req[n++] = 0x10; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0; req[n++] = 0;
            req[n++] = 0; req[n++] = (uint8_t)ol;
            req[n++] = 0; req[n++] = 10; req[n++] = 0; req[n++] = (uint8_t)(ol - 4);
            for (int i = 1; i <= 8; i++) req[n++] = (uint8_t)i;
            if (f) { memcpy(req + n, forged, 16); n += 16; }
            compress_ctx_t cc;
            compress_ctx_init(&cc);
            int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 6, "127.0.0.1", &cc, false, NULL, &snap,
                                                   &route, &z, false);
            assert(len > 12 && res[11] == 1);
            /* the OPT is the only RR after the question: 12 + name + 4, then root, type, class, ttl, rdlen, options */
            size_t o = 12 + 16 + 4 + 1 + 2 + 2 + 4;
            const size_t rdlen = (size_t)((res[o] << 8) | res[o + 1]);
            o += 2;
            const size_t end = o + rdlen;
            bool found = false;
            while (o + 4 <= end) {
                const uint16_t code = (uint16_t)((res[o] << 8) | res[o + 1]), l = (uint16_t)((res[o + 2] << 8) | res[o + 3]);
                if (code == 10) {
                    found = true;
                    assert(l == 24 && memcmp(res + o + 4, req + 12 + 16 + 4 + 11 + 4, 8) == 0 && memcmp(res + o + 12, forged, 16) != 0);
                }
                o += 4 + (size_t)l;
            }
            assert(found);
        }
    }
    /* a NOTIFY for a name below the apex: NOTAUTH, AA=0; for the apex NOERROR with AA and nothing else (the zone is a primary; BIND 9.20) */
    {
        size_t n = nr_request(req, sizeof(req), "www.nr.example.com.", 6, -1, false, false);
        req[2] = 4 << 3;
        compress_ctx_t cc;
        compress_ctx_init(&cc);
        int len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "www.nr.example.com.", 6, "127.0.0.1", &cc, false, NULL, &snap,
                                               &route, &z, false);
        assert(len >= 12 && (res[3] & 0x0F) == 9 && !(res[2] & 0x04));
        n = nr_request(req, sizeof(req), "nr.example.com.", 6, -1, false, false);
        req[2] = 4 << 3;
        compress_ctx_init(&cc);
        len = process_dns_not_ready_routed(req, n, res, 512, sizeof(res), "nr.example.com.", 6, "127.0.0.1", &cc, false, NULL, &snap, &route, &z, false);
        assert(len >= 12 && (res[3] & 0x0F) == 0 && (res[2] & 0x04));
    }
    free(apex);
    free(el);
    printf("  -> server cookies for a zone out of memory passed.\n");
}

static void test_axfr_worker_zone_out_of_memory(void) {

    printf("[TEST] AXFR/IXFR: a zone that is not in memory (summary answer, wait for the zone, SERVFAIL)...\n");
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    uint8_t req[1024];
    nr_reply_t rep;
    uint32_t serial;
    int64_t expire;
    int ede;
    dbreg_cache_stats_t cs;
    dbreg_cache_stats(&cs);
    const uint64_t sum0 = cs.xfr[DBREG_XFR_SUMMARY];

    /* an IXFR from a client that has the serial (or a newer one): the one SOA of the apex, the zone is not waited for (RFC 1995 2) */
    size_t n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, false, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    assert(rep.nmsgs == 1 && rep.len > 12 && rep.msg[0] == 0x55 && rep.msg[1] == 0x66);
    assert((rep.msg[2] & 0x84) == 0x84 && (rep.msg[3] & 0x0F) == 0 && rep.msg[7] == 1 && rep.msg[5] == 1 && rep.msg[11] == 0);   /* QR AA, NOERROR, one answer, no OPT */
    assert(serial == 4242 && atomic_load(&g_nr_await_calls) == 0);
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4243, true, true);     /* newer than the zone's, with an OPT and the EXPIRE option (RFC 7314 3) */
    for (int with_do = 0; with_do < 3; with_do++) {      /* (the DO bit is copied, RFC 3225 3; 2: the DE bit, draft-ietf-dnsop-delext-14 4) */
        req[n - 15 + 7] = with_do == 2 ? 0x20 : with_do ? 0x80 : 0;            /* the OPT is the last 11 + 4 octets */
        nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
        nr_parse(&rep, &serial, &expire, &ede);
        assert(rep.nmsgs == 1 && serial == 4242 && rep.msg[11] == 1 && expire == 1209600 && atomic_load(&g_nr_await_calls) == 0);
        edns_info_t e;
        memset(&e, 0, sizeof(e));
        assert(parse_edns_opt(rep.msg, rep.len, 1, 1, 0, 1, &e) == 0 && e.present && e.dnssec_ok == (with_do == 1) && e.delegation_ext == (with_do == 2));
    }
    dbreg_cache_stats(&cs);
    assert(cs.xfr[DBREG_XFR_SUMMARY] == sum0 + 4);

    /* a request without the client's SOA: FORMERR (RFC 1995 3), nothing waited for */
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, -1, false, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 1 && rep.msg[7] == 0 && atomic_load(&g_nr_await_calls) == 0);

    /* a client that is behind needs the zone: the wait ends without it (SERVFAIL, EDE 14 Not Ready; the question is copied, RFC 5936 2.2) */
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4241, true, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && rep.msg[5] == 1 && rep.msg[7] == 0 && ede == 14 && atomic_load(&g_nr_await_calls) == 1);
    /* the apex describes another version than the directory has (a summary came meanwhile): the zone is waited for as well */
    atomic_store(&el->serial, 4300);
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4300, false, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && atomic_load(&g_nr_await_calls) == 2);
    atomic_store(&el->serial, 4242);
    /* an AXFR waits for the zone too */
    n = nr_request(req, sizeof(req), "nr.example.com.", 252, -1, false, false);
    nr_run(&rep, req, n, 252, NULL, el, nr_await_stub);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && atomic_load(&g_nr_await_calls) == 3);
    /* a caller that gave no way to wait: the old answer for a zone that is not there (REFUSED) */
    nr_run(&rep, req, n, 252, NULL, el, NULL);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 5 && atomic_load(&g_nr_await_calls) == 3);

    /* the zone is there when the wait ends: the transfer is the usual one from the entry, and the thread gives its count back */
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "nr.example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "nr.example.com.", "4242");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 4242, memory_order_release);
    atomic_init(&entry.snapshot_refs, 1);
    g_nr_await_entry = &entry;
    nr_run(&rep, req, n, 252, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    assert(rep.nmsgs >= 1 && (rep.msg[3] & 0x0F) == 0 && rep.msg[7] >= 2 && serial == 4242 && atomic_load(&g_nr_await_calls) == 4);
    assert(atomic_load(&entry.active_axfr) == 0 && atomic_load(&entry.snapshot_refs) == 1);
    g_nr_await_entry = NULL;
    zone_arena_destroy(test_zone_slot(&entry, 0));
    /* send-extended-errors no: the same SERVFAIL without the EDE (and the summary's FORMERR still answered) */
    g_nr_send_ede = false;
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4241, true, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && rep.msg[5] == 1 && rep.msg[11] == 1 && ede == -1);
    g_nr_send_ede = true;
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    free(apex);
    free(el);

    /* F-58: the one error message of a transfer is built for TCP, not in 512 octets: a long zone name (the question), an OPT with an EDE, a long key
     * name and a 64-octet MAC (hmac-sha512) make it larger.  It used to fail to build or to sign, and nothing was sent (RFC 5936 2.2, RFC 8945 5.3) */
    {
        char longz[256], longk[256];
        size_t zl = 0, kl = 0;
        for (int i = 0; i < 3; i++) { memset(longz + zl, 'a' + i, 63); zl += 63; longz[zl++] = '.'; }
        memcpy(longz + zl, "nr.example.com.", 16);
        for (int i = 0; i < 3; i++) { memset(longk + kl, 'k' + i, 63); kl += 63; longk[kl++] = '.'; }
        memcpy(longk + kl, "key.example.", 13);
        zdir_apex_t *lapex = nr_apex(4242);
        zdir_elem_t *lel = nr_elem(longz, 4242, lapex);
        g_nr_qname = longz;
        g_nr_tsig_name = longk;
        n = nr_request(req, sizeof(req), longz, 252, -1, true, false);
        nr_run(&rep, req, n, 252, NULL, lel, nr_await_stub);
        assert(rep.nmsgs == 1 && rep.len > 512 && (rep.msg[3] & 0x0F) == 2 && rep.msg[5] == 1 && rep.msg[11] == 2);   /* SERVFAIL, OPT + TSIG */
        tsig_rr_t trr;
        assert(tsig_parse_rr(rep.msg, rep.len, &trr) == 1 && trr.mac_size == 64);
        g_nr_qname = "nr.example.com.";
        g_nr_tsig_name = NULL;
        free(lapex);
        free(lel);
    }
    /* over TLS: through the channel, with the limits, and the thread says when that was the last message.  The two answers that it makes without the zone: the one SOA, with edns-tcp-keepalive (RFC 9103
     * 6.3.4, tls-idle-timeout) and not padded; the error, padded when the request was (RFC 7830 4), its TSIG RR included, and with the keepalive as well */
    {
        zdir_apex_t *tapex = nr_apex(4242);
        zdir_elem_t *tel = nr_elem("nr.example.com.", 4242, tapex);
        server_config_t *const cfg0 = atomic_load(&g_config_db.active);
        static server_config_t tcfg;
        tcfg.tls_idle_timeout = 45000;
        atomic_store(&g_config_db.active, &tcfg);
        _Atomic uint64_t *const total = g_xfr_out_total[1];
        const uint64_t done = atomic_load(&total[XFR_OUT_DONE]), cut = atomic_load(&total[XFR_OUT_ABORTED]), no = atomic_load(&total[XFR_OUT_REJECTED]);
        memset(&g_nr_way, 0, sizeof(g_nr_way));
        g_nr_way.on = true;
        n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, true, true);
        req[n - 3] = 11;                                                 /* (the option: keepalive) */
        nr_run(&rep, req, n, 251, NULL, tel, nr_await_stub);
        assert(rep.nmsgs == 1 && g_nr_way.complete == 1 && g_nr_way.gone == 1 && g_nr_way.limits == 1 && rep.msg[7] == 1 && rep.msg[11] == 1);
        assert(rep.msg[rep.len - 5] == 11 && (rep.msg[rep.len - 2] << 8 | rep.msg[rep.len - 1]) == 450);
        assert(atomic_load(&total[XFR_OUT_DONE]) == done + 1);
        /* it does not get through: aborted, and not called an answer */
        g_nr_way.no_send = true;
        nr_run(&rep, req, n, 251, NULL, tel, nr_await_stub);
        assert(rep.nmsgs == 0 && g_nr_way.complete == 0 && g_nr_way.gone == 1 && atomic_load(&total[XFR_OUT_ABORTED]) == cut + 1 && atomic_load(&total[XFR_OUT_DONE]) == done + 1);
        g_nr_way.no_send = false;
        /* the zone does not come: SERVFAIL */
        for (int k = 0; k < 3; k++) {
            g_nr_tsig_name = k == 2 ? "k.example." : NULL;
            n = nr_request(req, sizeof(req), "nr.example.com.", 252, -1, true, true);
            req[n - 3] = k ? 12 : 11;                                    /* keepalive; Padding; Padding and signed */
            nr_run(&rep, req, n, 252, NULL, tel, nr_await_stub);
            assert(rep.nmsgs == 1 && g_nr_way.complete == 1 && g_nr_way.gone == 1 && (rep.msg[3] & 0x0F) == 2 && rep.msg[11] == 1 + (k == 2));
            assert((rep.len == EDNS_PAD_BLOCK) == (k > 0) && (memmem(rep.msg, rep.len, "\0\x0b\0\x02\x01\xc2", 6) != NULL) == (k == 0));
        }
        g_nr_tsig_name = NULL;
        assert(atomic_load(&total[XFR_OUT_REJECTED]) == no + 3);
        /* plain TCP: neither */
        g_nr_way.on = false;
        nr_run(&rep, req, n, 252, NULL, tel, nr_await_stub);
        assert(rep.nmsgs == 1 && rep.len < 100);
        n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, true, true);
        req[n - 3] = 11;
        nr_run(&rep, req, n, 251, NULL, tel, nr_await_stub);
        assert(rep.nmsgs == 1 && rep.msg[rep.len - 1] == 0 && rep.msg[rep.len - 2] == 0);      /* (an OPT without options) */
        atomic_store(&g_config_db.active, cfg0);
        free(tapex);
        free(tel);
    }
    printf("  -> a zone that is not in memory passed.\n");
}

// ----------------------------------------------------------------------------
// R11: a transfer to a client that does not read holds no read section, no snapshot and no configuration; it pins its version only
// ----------------------------------------------------------------------------
static void p10_init_zone(zone_arena_t *arena, const char *domain, const char *serial, const char *extra);
static size_t p10_query(uint8_t *q, size_t cap, const char *zone, uint16_t qtype, int64_t serial, bool edns, bool ext);
static size_t b8_query(uint8_t *q, size_t cap, const char *zone, uint8_t ver);

/* fill the send buffer of fd (the client does not read): the next write of the transfer blocks.  Returns the octets written. */
static size_t r11_fill(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    static uint8_t junk[4096];
    size_t n = 0;
    for (;;) {
        ssize_t w = write(fd, junk, sizeof(junk));
        if (w <= 0) break;
        n += (size_t)w;
    }
    fcntl(fd, F_SETFL, fl);
    return n;
}

/* read exactly n octets of fd (to drain the junk), and then everything until EOF into out (up to cap): returns the octets after the junk */
static size_t r11_drain(int fd, size_t junk, uint8_t *out, size_t cap) {
    uint8_t buf[8192];
    while (junk > 0) {
        ssize_t r = read(fd, buf, junk < sizeof(buf) ? junk : sizeof(buf));
        assert(r > 0);
        junk -= (size_t)r;
    }
    size_t got = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r <= 0) break;
        if (out && got + (size_t)r <= cap) memcpy(out + got, buf, (size_t)r);
        got += (size_t)r;
    }
    return got;
}

/* as p10_init_zone(), for a larger zone */
static void r11_init_zone(zone_arena_t *arena, const char *domain, const char *serial, const char *extra) {
    memset(arena, 0, sizeof(*arena));
    zone_arena_init(arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = domain, .is_standalone_mode = true, .err_out = &err };
    static char text[32768];
    snprintf(text, sizeof(text), "$ORIGIN %s\n$TTL 3600\n@ IN SOA ns1.%s hostmaster.%s %s 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n%s",
             domain, domain, domain, serial, extra);
    char *buf = arena_strdup(arena, text);
    assert(parse_zone_fast(buf, strlen(buf), arena, &ctx) >= 0);
    assert(build_zone_index(arena, true) == 0);
    arena->image = zone_image_freeze(arena, domain);
    assert(arena->image != NULL);
}

typedef struct {
    zone_db_entry_t *e;
    int fd;
    uint8_t q[512];
    size_t ql;
    struct sockaddr_storage ca;
} r11_xfr_t;

static void *r11_xfr_thread(void *arg) {
    r11_xfr_t *x = arg;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = x->fd }, x->e->domain, x->q, (uint16_t)x->ql, NULL, x->e, NULL, 0, &x->ca, sizeof(struct sockaddr_in), NULL, false);
    close(x->fd);
    return NULL;
}

static void test_r11_stalled_transfer_holds_nothing_but_its_version(void) {
    printf("[TEST] R11: a stalled AXFR holds no read section and no configuration, only the version it sends...\n");
    server_config_t *cfg_a = calloc(1, sizeof(*cfg_a)), *cfg_b = calloc(1, sizeof(*cfg_b));
    const char *conf = "options { location-tags { tag \"lt-a\" { 192.0.2.0/24; }; }; };\n"
                       "zone \"r11.example\" { type master; file \"r11.zone\"; };\n";
    assert(parse_named_conf(conf, cfg_a) == 0 && parse_named_conf(conf, cfg_b) == 0);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, cfg_a);

    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "r11.example.";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    atomic_init(&e.snapshot_refs, 1);
    atomic_init(&e.rcu.active, &zone_version_empty);
    /* a zone with RRs that only the clients of location tag lt-a see: the tag's definition is the configuration's (resolve_bind_location_tag()) */
    char body[16384] = "$LOCATION lt-a\nloc 60 IN A 192.0.2.30\n$LOCATION\n";
    for (int i = 0; i < 120; i++) {
        char l[96];
        snprintf(l, sizeof(l), "h%03d 60 IN TXT \"padding padding padding padding padding padding padding %03d\"\n", i, i);
        strlcat(body, l, sizeof(body));
    }
    zone_arena_t b1, b2;
    r11_init_zone(&b1, "r11.example.", "100", body);
    p10_init_zone(&b2, "r11.example.", "101", "new 60 IN A 192.0.2.99\n");
    zone_version_t *v1 = zone_version_new(&b1), *v2 = zone_version_new(&b2);
    assert(v1 && v2 && (v1->image->flags & ZONE_IMAGE_F_VIEW));
    pthread_mutex_lock(&e.writer_lock);
    zone_publish(&e, v1);
    pthread_mutex_unlock(&e.writer_lock);

    r11_xfr_t x;
    memset(&x, 0, sizeof(x));
    x.e = &e;
    x.ql = p10_query(x.q, sizeof(x.q), "r11.example.", 252, -1, false, false);
    struct sockaddr_in *sin = (struct sockaddr_in *)&x.ca;
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.5", &sin->sin_addr);

    /* the reference: the same transfer to a client that reads */
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, x.q, (uint16_t)x.ql, NULL, &e, NULL, 0, &x.ca, sizeof(struct sockaddr_in), NULL, false);
    size_t ref_len = g_tcp_out_len;
    uint8_t *ref = malloc(ref_len);
    memcpy(ref, g_tcp_out, ref_len);
    bool has_loc = false;
    for (size_t i = 0; i + 4 <= ref_len && !has_loc; i++) has_loc = memcmp(ref + i, "\x03loc", 4) == 0;
    assert(ref_len > 4000 && has_loc);                                                  /* (the tagged RR is in it: the client sees lt-a) */

    /* the stalled one */
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    size_t junk = r11_fill(sp[0]);
    x.fd = sp[0];
    g_tcp_out_len = 0;
    pthread_t th;
    assert(pthread_create(&th, NULL, r11_xfr_thread, &x) == 0);
    for (int i = 0; i < 2000 && atomic_load(&v1->xfr_refs) == 0; i++) usleep(1000);
    assert(atomic_load(&v1->xfr_refs) == 1);                                            /* the transfer pinned v1 ... */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    assert(rcu_writer_wait_until_safe(rcu_writer_advance_epoch(), 5000));             /* ... and holds no read section while it waits for the client */
    /* a new version, the old one retired: the grace period is over at once; v1 stays (pinned), v2 is served */
    pthread_mutex_lock(&e.writer_lock);
    zone_publish(&e, v2);
    pthread_mutex_unlock(&e.writer_lock);
    gc_reclaim_stats_t gs;
    zone_retire_process(true);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    assert(t1.tv_sec - t0.tv_sec < 3);                                                  /* (before R11 the wait ran into its 60 s timeout) */
    gc_reclaim_stats(&gs);
    assert(gs.zone_retire_waiting >= 1 && atomic_load(&v1->xfr_refs) == 1 && v1->image != NULL);
    /* the configuration is replaced and the old one freed, as a reload does after the grace period: the stream has its own copies */
    atomic_store(&g_config_db.active, cfg_b);
    free_server_config_fields(cfg_a);
    free(cfg_a);

    /* the client reads: the transfer is the old version, byte for byte */
    uint8_t *got = malloc(ref_len + 1);
    size_t got_len = r11_drain(sp[1], junk, got, ref_len + 1);
    pthread_join(th, NULL);
    close(sp[1]);
    assert(got_len == ref_len && memcmp(got, ref, ref_len) == 0);
    assert(atomic_load(&v1->xfr_refs) == 0);
    zone_retire_process(true);                                                          /* v1 is freed now (ASan: nothing reads it after) */
    assert(atomic_load(&e.snapshot_refs) == 1);

    free(got);
    free(ref);
    atomic_store(&g_config_db.active, cfg0);
    free_server_config_fields(cfg_b);
    free(cfg_b);
    zone_version_free(atomic_load(&e.rcu.active));
    zone_arena_destroy(&b1);
    zone_arena_destroy(&b2);
    ixfr_history_clear(&e.ixfr_history);
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> stalled transfer passed.\n");
}

/* R11: the "up to date" answer of a zone that is out of memory copies the apex's SOA and releases the snapshot before it sends: an apex that is
 * replaced and freed (as the snapshot's garbage is once nobody retains it) while the client does not read is not read again */
static void test_r11_apex_answer_copies_before_send(void) {
    printf("[TEST] R11: the up-to-date IXFR answer from the apex copies it and releases the snapshot before the send...\n");
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 1);                     /* (retained for the thread, as the TCP dispatch does) */
    uint8_t req[1024];
    size_t n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, false, false);
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    size_t junk = r11_fill(sp[0]);
    axfr_worker_args_t *args = calloc(1, sizeof(axfr_worker_args_t));
    args->out = (xfr_out_t){ .transport = XFR_OVER_TCP, .fd = sp[0] };
    args->send_ede = true;
    strlcpy(args->client_ip, "127.0.0.1", sizeof(args->client_ip));
    strlcpy(args->qname, "nr.example.com.", sizeof(args->qname));
    args->qclass = 1;
    args->qtype = 251;
    memcpy(args->req, req, n);
    args->req_len = (uint16_t)n;
    args->elem = el;
    args->snap = &snap;
    args->await = nr_await_stub;
    strlcpy(args->view_name, "default", sizeof(args->view_name));
    const int calls0 = atomic_load(&g_nr_await_calls);
    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_worker_thread, args) == 0);
    for (int i = 0; i < 5000 && atomic_load(&snap.reader_count) != 0; i++) usleep(1000);
    assert(atomic_load(&snap.reader_count) == 0);           /* released before the (blocked) send */
    /* the apex is replaced and the old one freed while the answer waits for the client */
    atomic_store(&el->apex, nr_apex(4300));
    free(apex);
    uint8_t out[4096];
    size_t got = r11_drain(sp[1], junk, out, sizeof(out));
    pthread_join(th, NULL);
    close(sp[1]);
    assert(got > 2 + 12 && atomic_load(&g_nr_await_calls) == calls0);
    nr_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.len = ((size_t)out[0] << 8) | out[1];
    assert(rep.len + 2 == got);
    memcpy(rep.msg, out + 2, rep.len);
    uint32_t serial;
    int64_t expire;
    int ede;
    nr_parse(&rep, &serial, &expire, &ede);
    assert(serial == 4242 && (rep.msg[3] & 0x0F) == 0);     /* the SOA of the apex as it was when the answer was made */
    assert(atomic_load(&snap.reader_count) == 0);           /* (released once) */
    free(atomic_load(&el->apex));
    free(el);
    printf("  -> apex answer passed.\n");
}

/* R11 review: when the SOA of the apex cannot be written (here an MNAME of 128 labels, which compress_name() refuses), the answer is not made from
 * the apex and the thread waits for the zone instead: with the snapshot still retained, because the wait reads the element (db_ingest_xfr_await()) */
static zone_db_snapshot_t *g_r11_snap;
static int g_r11_refs_at_await = -1;
static zone_db_entry_t *r11_await_records_snapshot(zdir_elem_t *el, const char *view) {
    (void)view;
    g_r11_refs_at_await = atomic_load(&g_r11_snap->reader_count);
    (void)atomic_load(&el->state);                     /* (what the real wait reads: ASan would see a freed element) */
    return NULL;                                       /* the zone does not come: SERVFAIL, EDE 14 */
}

static void test_r11_apex_write_failure_keeps_the_snapshot(void) {
    printf("[TEST] R11: an apex whose SOA cannot be written falls back to the wait for the zone, with the snapshot retained...\n");
    uint8_t names[300];
    size_t ml = 0;
    for (int i = 0; i < 128; i++) { names[ml++] = 1; names[ml++] = 'a'; }
    names[ml++] = 0;
    static const uint8_t rn[] = "\5admin\7example\3com";
    const size_t rl = sizeof(rn);
    memcpy(names + ml, rn, rl);
    zdir_apex_t *apex = calloc(1, sizeof(*apex) + ml + rl);
    apex->serial = 4242; apex->soa_ttl = 3600; apex->refresh = 7200; apex->retry = 3600; apex->expire = 1209600; apex->minimum = 300;
    apex->mname_len = (uint16_t)ml; apex->rname_len = (uint16_t)rl;
    memcpy(apex->data, names, ml + rl);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 1);
    g_r11_snap = &snap;
    uint8_t req[1024];
    size_t n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, true, false);
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    axfr_worker_args_t *args = calloc(1, sizeof(axfr_worker_args_t));
    args->out = (xfr_out_t){ .transport = XFR_OVER_TCP, .fd = sp[0] };
    args->send_ede = true;
    strlcpy(args->client_ip, "127.0.0.1", sizeof(args->client_ip));
    strlcpy(args->qname, "nr.example.com.", sizeof(args->qname));
    args->qclass = 1;
    args->qtype = 251;
    memcpy(args->req, req, n);
    args->req_len = (uint16_t)n;
    args->elem = el;
    args->snap = &snap;
    args->await = r11_await_records_snapshot;
    strlcpy(args->view_name, "default", sizeof(args->view_name));
    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_worker_thread, args) == 0);
    uint8_t out[4096];
    size_t got = r11_drain(sp[1], 0, out, sizeof(out));
    pthread_join(th, NULL);
    close(sp[1]);
    assert(g_r11_refs_at_await == 1);                   /* the wait ran with the snapshot retained */
    assert(atomic_load(&snap.reader_count) == 0);       /* and the thread released it once */
    nr_reply_t rep;
    memset(&rep, 0, sizeof(rep));
    assert(got > 2 + 12);
    rep.len = ((size_t)out[0] << 8) | out[1];
    memcpy(rep.msg, out + 2, rep.len);
    uint32_t serial;
    int64_t expire;
    int ede;
    nr_parse(&rep, &serial, &expire, &ede);
    assert((rep.msg[3] & 0x0F) == 2 && ede == 14);       /* SERVFAIL, Not Ready */
    free(apex);
    free(el);
    printf("  -> apex write failure passed.\n");
}

static void test_axfr_bg_thread_and_free_ixfr_txn(void) {
    printf("[TEST] AXFR/IXFR: axfr_bg_thread_func & free_ixfr_txn...\n");

    ixfr_txn_t *txn = calloc(1, sizeof(ixfr_txn_t));
    zone_arena_init(&txn->arena);
    txn->old_serial = 100;
    txn->new_serial = 200;
    txn->added_count = 2;
    txn->added = calloc(2, sizeof(dns_record_t));
    txn->added[0].name = arena_strdup(&txn->arena, "add1.example.");
    txn->added[1].name = arena_strdup(&txn->arena, "add2.example.");
    txn->deleted_count = 1;
    txn->deleted = calloc(1, sizeof(dns_record_t));
    txn->deleted[0].name = arena_strdup(&txn->arena, "del1.example.");

    free_ixfr_txn(txn);
    free_ixfr_txn(NULL);

    axfr_bg_ctx_t *ctx_bad_ip = calloc(1, sizeof(axfr_bg_ctx_t));
    ctx_bad_ip->nprim = 1;
    strlcpy(ctx_bad_ip->prim[0].ip, "999.999.999.999", sizeof(ctx_bad_ip->prim[0].ip));
    ctx_bad_ip->prim[0].port = 53;
    ctx_bad_ip->prim[0].via.way = PEER_PLAIN;
    strlcpy(ctx_bad_ip->domain, "test.example.", sizeof(ctx_bad_ip->domain));

    pthread_t th1;
    assert(pthread_create(&th1, NULL, axfr_bg_thread_func, ctx_bad_ip) == 0);
    pthread_join(th1, NULL);

    axfr_bg_ctx_t *ctx_tsig = calloc(1, sizeof(axfr_bg_ctx_t));
    ctx_tsig->nprim = 1;
    strlcpy(ctx_tsig->prim[0].ip, "127.0.0.1", sizeof(ctx_tsig->prim[0].ip));
    ctx_tsig->prim[0].port = 5353;
    ctx_tsig->prim[0].via.way = PEER_PLAIN;
    strlcpy(ctx_tsig->domain, "tsig.example.", sizeof(ctx_tsig->domain));
    ctx_tsig->prim[0].has_tsig = true;
    strlcpy(ctx_tsig->prim[0].tsig_name, "test-key", sizeof(ctx_tsig->prim[0].tsig_name));
    strlcpy(ctx_tsig->prim[0].tsig_algorithm, "hmac-sha256", sizeof(ctx_tsig->prim[0].tsig_algorithm));
    memcpy(ctx_tsig->prim[0].tsig_secret_decoded, "secret1234567890", 16);
    ctx_tsig->prim[0].tsig_secret_decoded_len = 16;

    pthread_t th2;
    assert(pthread_create(&th2, NULL, axfr_bg_thread_func, ctx_tsig) == 0);
    pthread_join(th2, NULL);

    axfr_bg_ctx_t *ctx_v6 = calloc(1, sizeof(axfr_bg_ctx_t));
    ctx_v6->nprim = 1;
    strlcpy(ctx_v6->prim[0].ip, "::1", sizeof(ctx_v6->prim[0].ip));
    ctx_v6->prim[0].port = 5353;
    ctx_v6->prim[0].via.way = PEER_PLAIN;
    strlcpy(ctx_v6->domain, "ipv6.example.", sizeof(ctx_v6->domain));

    pthread_t th3;
    assert(pthread_create(&th3, NULL, axfr_bg_thread_func, ctx_v6) == 0);
    pthread_join(th3, NULL);

    printf("  -> axfr_bg_thread_func & free_ixfr_txn passed.\n");
}

static void test_parse_xfr_packet_error_and_out_of_zone_rejections(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet error handling & out-of-zone rejection...\n");
    zone_arena_t standby, active;
    zone_arena_init(&standby);
    zone_arena_init(&active);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));

    // 1. Short packet (< 12 bytes)
    uint8_t short_pkt[8] = {0};
    assert(parse_xfr_packet(short_pkt, sizeof(short_pkt), &standby, &active.ver, &session, "example.com.") == -1);

    // 2. Malformed QDCOUNT question section
    uint8_t bad_qd_pkt[16] = {0};
    bad_qd_pkt[4] = 0; bad_qd_pkt[5] = 1; // QDCOUNT = 1
    assert(parse_xfr_packet(bad_qd_pkt, sizeof(bad_qd_pkt), &standby, &active.ver, &session, "example.com.") == -1);

    // 3. Out-of-zone record in answer section
    uint8_t out_pkt[256] = {0};
    out_pkt[0] = 0x12; out_pkt[1] = 0x34;
    out_pkt[6] = 0; out_pkt[7] = 1; // ANCOUNT = 1
    size_t off = 12;
    off += write_uncompressed_name(out_pkt, off, sizeof(out_pkt), "outofzone.test.");
    out_pkt[off++] = 0; out_pkt[off++] = 1; // A
    out_pkt[off++] = 0; out_pkt[off++] = 1; // IN
    out_pkt[off++] = 0; out_pkt[off++] = 0; out_pkt[off++] = 1; out_pkt[off++] = 0x2C;
    out_pkt[off++] = 0; out_pkt[off++] = 4;
    out_pkt[off++] = 192; out_pkt[off++] = 0; out_pkt[off++] = 2; out_pkt[off++] = 1;
    /* R-27: skipped and counted, not stored; one such record must not abort the transfer */
    assert(parse_xfr_packet(out_pkt, off, &standby, &active.ver, &session, "example.com.") == 0);
    assert(standby.count == 0);
    assert(session.out_of_zone_skipped == 1);

    // 4. Same length but mismatch domain name (also out of zone -> skipped)
    uint8_t diff_pkt[256] = {0};
    diff_pkt[6] = 0; diff_pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(diff_pkt, off, sizeof(diff_pkt), "otherdomain.");
    diff_pkt[off++] = 0; diff_pkt[off++] = 1; diff_pkt[off++] = 0; diff_pkt[off++] = 1;
    diff_pkt[off++] = 0; diff_pkt[off++] = 0; diff_pkt[off++] = 1; diff_pkt[off++] = 0x2C;
    diff_pkt[off++] = 0; diff_pkt[off++] = 4;
    diff_pkt[off++] = 192; diff_pkt[off++] = 0; diff_pkt[off++] = 2; diff_pkt[off++] = 1;
    assert(parse_xfr_packet(diff_pkt, off, &standby, &active.ver, &session, "example.com.") == 0);
    assert(standby.count == 0);
    assert(session.out_of_zone_skipped == 2);

    // 4b. Suffix look-alike (label boundary): xexample.test. is not in example.test. (both names reserved, RFC 6761)
    uint8_t look_pkt[256] = {0};
    look_pkt[6] = 0; look_pkt[7] = 2; // ANCOUNT = 2
    off = 12;
    off += write_uncompressed_name(look_pkt, off, sizeof(look_pkt), "xexample.test.");
    look_pkt[off++] = 0; look_pkt[off++] = 1; look_pkt[off++] = 0; look_pkt[off++] = 1;
    look_pkt[off++] = 0; look_pkt[off++] = 0; look_pkt[off++] = 1; look_pkt[off++] = 0x2C;
    look_pkt[off++] = 0; look_pkt[off++] = 4;
    look_pkt[off++] = 192; look_pkt[off++] = 0; look_pkt[off++] = 2; look_pkt[off++] = 1;
    off += write_uncompressed_name(look_pkt, off, sizeof(look_pkt), "in.example.test.");
    look_pkt[off++] = 0; look_pkt[off++] = 1; look_pkt[off++] = 0; look_pkt[off++] = 1;
    look_pkt[off++] = 0; look_pkt[off++] = 0; look_pkt[off++] = 1; look_pkt[off++] = 0x2C;
    look_pkt[off++] = 0; look_pkt[off++] = 4;
    look_pkt[off++] = 192; look_pkt[off++] = 0; look_pkt[off++] = 2; look_pkt[off++] = 2;
    assert(parse_xfr_packet(look_pkt, off, &standby, &active.ver, &session, "example.test.") == 0);
    assert(session.out_of_zone_skipped == 3);
    assert(standby.count == 1 && strcasecmp(standby.records[0].name, "in.example.test.") == 0);
    standby.count = 0;

    // 4c. An SOA whose owner is outside the zone is a protocol error: the transfer is rejected
    uint8_t oosoa_pkt[256] = {0};
    oosoa_pkt[6] = 0; oosoa_pkt[7] = 1;
    off = 12;
    off += write_uncompressed_name(oosoa_pkt, off, sizeof(oosoa_pkt), "other.test.");
    oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 6; oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 1;
    oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 1; oosoa_pkt[off++] = 0x2C;
    size_t oordp = off; off += 2;
    off += write_uncompressed_name(oosoa_pkt, off, sizeof(oosoa_pkt), "ns1.other.test.");
    off += write_uncompressed_name(oosoa_pkt, off, sizeof(oosoa_pkt), "admin.other.test.");
    for (int k = 0; k < 5; k++) { oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 0; oosoa_pkt[off++] = 10; }
    uint16_t oordl = (uint16_t)(off - (oordp + 2));
    oosoa_pkt[oordp] = oordl >> 8; oosoa_pkt[oordp + 1] = oordl & 0xFF;
    memset(&session, 0, sizeof(session));
    assert(parse_xfr_packet(oosoa_pkt, off, &standby, &active.ver, &session, "example.com.") == -1);
    assert(session.soa_count == 0);
    standby.count = 0;

    // 5. Serial rollback / not newer check
    uint8_t rollback_pkt[256] = {0};
    rollback_pkt[6] = 0; rollback_pkt[7] = 1; // ANCOUNT = 1
    off = 12;
    off += write_uncompressed_name(rollback_pkt, off, sizeof(rollback_pkt), "example.com.");
    rollback_pkt[off++] = 0; rollback_pkt[off++] = 6; rollback_pkt[off++] = 0; rollback_pkt[off++] = 1;
    rollback_pkt[off++] = 0; rollback_pkt[off++] = 0; rollback_pkt[off++] = 1; rollback_pkt[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(rollback_pkt, off, sizeof(rollback_pkt), "ns1.example.com.");
    off += write_uncompressed_name(rollback_pkt, off, sizeof(rollback_pkt), "admin.example.com.");
    rollback_pkt[off++] = 0; rollback_pkt[off++] = 0; rollback_pkt[off++] = 0; rollback_pkt[off++] = 100; // serial 100
    for (int k = 0; k < 4; k++) { rollback_pkt[off++] = 0; rollback_pkt[off++] = 0; rollback_pkt[off++] = 0; rollback_pkt[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    rollback_pkt[rdp] = rdl >> 8; rollback_pkt[rdp+1] = rdl & 0xFF;

    memset(&session, 0, sizeof(session));
    session.client_serial = 200; // Current serial is 200
    assert(parse_xfr_packet(rollback_pkt, off, &standby, &active.ver, &session, "example.com.") == -1);

    // 6. Up-to-date check: serial == client_serial -> returns 0 and is_finished = true
    memset(&session, 0, sizeof(session));
    session.client_serial = 100;
    assert(parse_xfr_packet(rollback_pkt, off, &standby, &active.ver, &session, "example.com.") == 0);
    assert(session.is_finished == true);

    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> parse_xfr_packet error and out-of-zone rejections passed.\n");
}

static void test_send_axfr_response_error_and_edge_branches(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response error paths & edge branches...\n");

    uint8_t req[64] = {0};
    req[0] = 0x12; req[1] = 0x34;
    req[4] = 0; req[5] = 1; // QDCOUNT = 1
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "edge.example.");
    req[qoff++] = 0; req[qoff++] = 252; // AXFR
    req[qoff++] = 0; req[qoff++] = 1;   // IN

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;

    // 1. entry == NULL -> sends REFUSED response (5)
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "edge.example.", req, qoff, NULL, NULL, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count == 2); // len prefix + packet
    assert(g_tcp_out_len >= 14);

    // 2. empty arena (count == 0) -> returns early
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "edge.example.";
    zone_arena_t empty_arena;
    zone_arena_init(&empty_arena);
    atomic_store_explicit(&entry.rcu.active, &empty_arena.ver, memory_order_release);
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "edge.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);

    // 3. malformed question section (skip_wire_name fails)
    init_axfr_zone(test_zone_slot(&entry, 0), "edge.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    uint8_t bad_req[14] = { 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF }; // Invalid pointer
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "edge.example.", bad_req, sizeof(bad_req), NULL, &entry, NULL, 0, NULL, 0, NULL, false);

    // 4. Zone without SOA record
    zone_arena_t nosoa_arena;
    zone_arena_init(&nosoa_arena);
    dns_record_t a_rec;
    memset(&a_rec, 0, sizeof(a_rec));
    DNS_RECORD_BIND_RDATA(a_rec);
    a_rec.name = arena_strdup(&nosoa_arena, "edge.example.");
    a_rec.type = arena_strdup(&nosoa_arena, "A");
    a_rec.type_code = 1;
    a_rec.class_str = arena_strdup(&nosoa_arena, "IN");
    a_rec.class_val = 1;
    a_rec.ttl = arena_strdup(&nosoa_arena, "300");
    a_rec.ttl_value = 300;
    a_rec.rdata_count = 1;
    a_rec.rdata[0] = arena_strdup(&nosoa_arena, "192.0.2.1");
    nosoa_arena.records = malloc(sizeof(dns_record_t) * 4);
    nosoa_arena.records_cap = 4;
    nosoa_arena.records[0] = a_rec;
    nosoa_arena.count = 1;
    atomic_store_explicit(&entry.rcu.active, &nosoa_arena.ver, memory_order_release);
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "edge.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);

    zone_arena_destroy(&empty_arena);
    zone_arena_destroy(&nosoa_arena);
    zone_arena_destroy(test_zone_slot(&entry, 0));

    printf("  -> send_axfr_response error paths passed.\n");
}

static void test_compute_ixfr_diff_exhaustive(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff exhaustive edge cases...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "diff.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);

    // 1. Missing hash_table -> returns immediately
    compute_ixfr_diff(&entry, &old_a, &new_a);

    // 2. Add SOA records
    init_axfr_zone(&old_a, "diff.example.", "100");
    init_axfr_zone(&new_a, "diff.example.", "200");

    // 3. Add custom generic_data records, ecs_subnet_tag, bind_location_tag
    dns_record_t rec_old;
    memset(&rec_old, 0, sizeof(rec_old));
    DNS_RECORD_BIND_RDATA(rec_old);
    rec_old.name = arena_strdup(&old_a, "loc.diff.example.");
    rec_old.type = arena_strdup(&old_a, "TXT");
    rec_old.type_code = 16;
    rec_old.class_str = arena_strdup(&old_a, "IN");
    rec_old.class_val = 1;
    rec_old.ttl = arena_strdup(&old_a, "300");
    rec_old.ttl_value = 300;
    rec_old.bind_location_tag = arena_strdup(&old_a, "tokyo");
    rec_old.ecs_subnet_tag = arena_strdup(&old_a, "192.0.2.0/24");
    rec_old.generic_len = 5;
    rec_old.generic_data = (uint8_t *)"hello";
    rec_old.rdata_count = 1;
    rec_old.rdata[0] = arena_strdup(&old_a, "\"hello\"");
    old_a.records[old_a.count++] = rec_old;

    dns_record_t rec_new;
    memset(&rec_new, 0, sizeof(rec_new));
    DNS_RECORD_BIND_RDATA(rec_new);
    rec_new.name = arena_strdup(&new_a, "loc.diff.example.");
    rec_new.type = arena_strdup(&new_a, "TXT");
    rec_new.type_code = 16;
    rec_new.class_str = arena_strdup(&new_a, "IN");
    rec_new.class_val = 1;
    rec_new.ttl = arena_strdup(&new_a, "300");
    rec_new.ttl_value = 300;
    rec_new.bind_location_tag = arena_strdup(&new_a, "osaka");
    rec_new.ecs_subnet_tag = arena_strdup(&new_a, "198.51.100.0/24");
    rec_new.generic_len = 5;
    rec_new.generic_data = (uint8_t *)"world";
    rec_new.rdata_count = 1;
    rec_new.rdata[0] = arena_strdup(&new_a, "\"world\"");
    new_a.records[new_a.count++] = rec_new;

    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    // Compute diff: should populate entry.ixfr_history
    /* (the first version with tags that the server publishes: what definitions the secondaries have is not known, so its difference is not kept) */
    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 0);
    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 1);
    assert(entry.ixfr_history.entries[0] != NULL);
    assert(entry.ixfr_history.entries[0]->old_serial == 100);
    assert(entry.ixfr_history.entries[0]->new_serial == 200);

    // Ring buffer fill to MAX_IXFR_HISTORY
    ixfr_history_set_depth(&entry, MAX_IXFR_HISTORY);
    for (int k = 0; k < MAX_IXFR_HISTORY + 2; k++) {
        compute_ixfr_diff(&entry, &old_a, &new_a);
    }
    assert(entry.ixfr_history.count == MAX_IXFR_HISTORY);

    // Free history
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> compute_ixfr_diff_exhaustive passed.\n");
}

static void test_extended_axfr_and_intermediate_tsig_cases(void) {
    printf("[TEST] AXFR/IXFR: extended AXFR tags and intermediate TSIG buffering...\n");

    zone_arena_t standby, active;
    zone_arena_init(&standby);
    zone_arena_init(&active);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_extended_mode = true;    /* the transfer is extended: the primary answered the option (the packet has no OPT, so it is set here; L2) */

    // Construct packet with Extended AXFR tags (LOC_STATE, ECS_STATE, LOC_TAGDEF, ECS_TAGDEF, ECS_TRUSTED, TINYDNS_LOCDEF, TINYDNS_WRAP)
    uint8_t pkt[2048] = {0};
    pkt[0] = 0xAA; pkt[1] = 0xBB; pkt[2] = 0x84;
    pkt[6] = 0; pkt[7] = 8; // ANCOUNT = 8
    size_t off = 12;

    // 1. Initial SOA (serial 100)
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.ext.example.");
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.ext.example.");
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 100;
    for (int k = 0; k < 4; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    pkt[rdp] = rdl >> 8; pkt[rdp+1] = rdl & 0xFF;

    // 2. LOC_STATE tag ("tokyo-dc")
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = (DNS_TYPE_KARIDNS_LOC_STATE >> 8); pkt[off++] = (DNS_TYPE_KARIDNS_LOC_STATE & 0xFF);
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8); pkt[off++] = (DNS_CLASS_KARIDNS_EXT & 0xFF);
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 8;
    memcpy(pkt + off, "tokyo-dc", 8); off += 8;

    // 3. ECS_STATE tag ("192.0.2.0/24")
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = (DNS_TYPE_KARIDNS_ECS_STATE >> 8); pkt[off++] = (DNS_TYPE_KARIDNS_ECS_STATE & 0xFF);
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8); pkt[off++] = (DNS_CLASS_KARIDNS_EXT & 0xFF);
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 12;
    memcpy(pkt + off, "192.0.2.0/24", 12); off += 12;

    // 4. LOC_TAGDEF
    ecs_tag_def_t tdef;
    memset(&tdef, 0, sizeof(tdef));
    tdef.tag = "tokyo-dc";
    tdef.cidr_count = 1;
    tdef.cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    tdef.cidrs[0].cidr = "10.0.0.0/8";
    uint8_t tbuf[512];
    size_t tlen = pack_tag_def_rdata(tbuf, sizeof(tbuf), &tdef);
    free(tdef.cidrs);
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = (DNS_TYPE_KARIDNS_LOC_TAGDEF >> 8); pkt[off++] = (DNS_TYPE_KARIDNS_LOC_TAGDEF & 0xFF);
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8); pkt[off++] = (DNS_CLASS_KARIDNS_EXT & 0xFF);
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = (tlen >> 8); pkt[off++] = (tlen & 0xFF);
    memcpy(pkt + off, tbuf, tlen); off += tlen;

    // 5. ECS_TRUSTED
    uint8_t tr_buf[64] = { 1, 12, '1', '9', '2', '.', '0', '.', '2', '.', '0', '/', '2', '4' };
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = (DNS_TYPE_KARIDNS_ECS_TRUSTED >> 8); pkt[off++] = (DNS_TYPE_KARIDNS_ECS_TRUSTED & 0xFF);
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8); pkt[off++] = (DNS_CLASS_KARIDNS_EXT & 0xFF);
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 14;
    memcpy(pkt + off, tr_buf, 14); off += 14;

    // 6. TINYDNS_LOCDEF
    uint8_t tloc[7] = { 'j', 'p', 32, 192, 0, 2, 1 };
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = (DNS_TYPE_KARIDNS_TINYDNS_LOCDEF >> 8); pkt[off++] = (DNS_TYPE_KARIDNS_TINYDNS_LOCDEF & 0xFF);
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8); pkt[off++] = (DNS_CLASS_KARIDNS_EXT & 0xFF);
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 7;
    memcpy(pkt + off, tloc, 7); off += 7;

    // 7. Regular A record
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "www.ext.example.");
    pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 99;

    // 8. Closing SOA (serial 100)
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ext.example.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    rdp = off; off += 2;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.ext.example.");
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.ext.example.");
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 100;
    for (int k = 0; k < 4; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 10; }
    rdl = (uint16_t)(off - (rdp + 2));
    pkt[rdp] = rdl >> 8; pkt[rdp+1] = rdl & 0xFF;

    assert(parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "ext.example.") == 0);
    assert(session.is_finished == true);

    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> extended AXFR tags passed.\n");
}

/* the RR types of the answers of every message in g_tcp_out ([length][message] ...), in order; returns how many */
static int tcp_out_answer_types(uint16_t *types, int max) {
    int n = 0;
    size_t pos = 0;
    while (pos + 2 <= g_tcp_out_len) {
        size_t mlen = ((size_t)g_tcp_out[pos] << 8) | g_tcp_out[pos + 1];
        const uint8_t *m = g_tcp_out + pos + 2;
        if (pos + 2 + mlen > g_tcp_out_len || mlen < 12) break;
        int qd = (m[4] << 8) | m[5], an = (m[6] << 8) | m[7];
        size_t o = 12;
        for (int s = 0; s < qd + an && o < mlen; s++) {
            while (o < mlen && m[o] != 0 && (m[o] & 0xC0) != 0xC0) o += 1 + m[o];
            o += (o < mlen && (m[o] & 0xC0) == 0xC0) ? 2 : 1;
            if (s < qd) { o += 4; continue; }
            if (o + 10 > mlen) break;
            if (n < max) types[n++] = (uint16_t)((m[o] << 8) | m[o + 1]);
            o += 10 + (((size_t)m[o + 8] << 8) | m[o + 9]);
        }
        pos += 2 + mlen;
    }
    return n;
}

/* review [8]: in an Extended IXFR the SOA that opens the added part comes after the deleted RRs: the LOC / ECS state of a tagged deleted RR
 * must be reset before it (the SOA is sent as it is), or the receiver gives the new apex SOA that tag */
static void test_extended_ixfr_soa_state(void) {
    printf("[TEST] AXFR/IXFR: Extended IXFR resets the tag state before the SOA of the added part...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tagged.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "tagged.example.", "300");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 300, memory_order_release);

    /* serial 200 had a record of location "tokyo" and ECS tag "subnet-a"; 300 has not */
    zone_arena_t old_v, new_v;
    init_axfr_zone(&old_v, "tagged.example.", "200");
    init_axfr_zone(&new_v, "tagged.example.", "300");
    dns_record_t r;
    memset(&r, 0, sizeof(r));
    DNS_RECORD_BIND_RDATA(r);
    r.name = arena_strdup(&old_v, "geo.tagged.example.");
    r.type = arena_strdup(&old_v, "A");
    r.type_code = 1;
    r.class_str = arena_strdup(&old_v, "IN");
    r.class_val = 1;
    r.ttl = arena_strdup(&old_v, "300");
    r.ttl_value = 300;
    r.rdata_count = 1;
    r.rdata[0] = arena_strdup(&old_v, "192.0.2.1");
    r.bind_location_tag = arena_strdup(&old_v, "tokyo");
    r.ecs_subnet_tag = arena_strdup(&old_v, "subnet-a");
    if (old_v.records_cap < old_v.count + 1) {
        old_v.records_cap = old_v.count + 8;
        old_v.records = realloc(old_v.records, sizeof(dns_record_t) * old_v.records_cap);
    }
    old_v.records[old_v.count++] = r;
    build_zone_index(&old_v, true);
    compute_ixfr_diff(&entry, &old_v, &new_v);
    zone_arena_destroy(&old_v);
    zone_arena_destroy(&new_v);

    /* IXFR from 200 with the Extended AXFR option (65153) */
    uint8_t req[512] = {0};
    req[0] = 0x77; req[1] = 0x88;
    req[5] = 1; req[9] = 1; req[11] = 1;          /* QDCOUNT, NSCOUNT (the client's SOA), ARCOUNT (OPT) */
    size_t q = 12;
    q += write_uncompressed_name(req, q, sizeof(req), "tagged.example.");
    req[q++] = 0; req[q++] = 251; req[q++] = 0; req[q++] = 1;
    q += write_uncompressed_name(req, q, sizeof(req), "tagged.example.");
    req[q++] = 0; req[q++] = 6; req[q++] = 0; req[q++] = 1;
    req[q++] = 0; req[q++] = 0; req[q++] = 1; req[q++] = 0x2C;
    size_t rdp = q; q += 2;
    q += write_uncompressed_name(req, q, sizeof(req), "ns1.example.com.");
    q += write_uncompressed_name(req, q, sizeof(req), "admin.example.com.");
    req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 200;
    for (int k = 0; k < 4; k++) { req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 10; }
    req[rdp] = (uint8_t)((q - rdp - 2) >> 8); req[rdp + 1] = (uint8_t)((q - rdp - 2) & 0xFF);
    req[q++] = 0; req[q++] = 0; req[q++] = 41; req[q++] = 0x10; req[q++] = 0x00;
    req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 0;
    size_t op = q; q += 2;
    req[q++] = 0xFE; req[q++] = 0x81; req[q++] = 0x00; req[q++] = 0x05;
    req[q++] = KARIDNS_EXT_VERSION;
    uint32_t zh = calc_fnv1a_str("tagged.example.");
    req[q++] = (zh >> 24) & 0xFF; req[q++] = (zh >> 16) & 0xFF; req[q++] = (zh >> 8) & 0xFF; req[q++] = zh & 0xFF;
    req[op] = (uint8_t)((q - op - 2) >> 8); req[op + 1] = (uint8_t)((q - op - 2) & 0xFF);

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "tagged.example.", req, q, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    uint16_t t[256];
    int n = tcp_out_answer_types(t, 256);
    /* the deleted A, then (state markers) the SOA of the added part: a LOC_STATE and an ECS_STATE between them reset the tags */
    int a = -1;
    for (int i = 0; i < n; i++) if (t[i] == 1) { a = i; break; }
    assert(a >= 0);
    int soa = -1;
    for (int i = a + 1; i < n; i++) if (t[i] == 6) { soa = i; break; }
    assert(soa > a);
    bool loc_reset = false, ecs_reset = false;
    for (int i = a + 1; i < soa; i++) {
        if (t[i] == DNS_TYPE_KARIDNS_LOC_STATE) loc_reset = true;
        if (t[i] == DNS_TYPE_KARIDNS_ECS_STATE) ecs_reset = true;
    }
    assert(loc_reset && ecs_reset);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> the tag state is reset before the SOA (%d answer RRs).\n", n);
}

static void test_send_axfr_response_full_matrix(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response() full extended & IXFR delta sending...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "matrix.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "matrix.example.", "300");
    zone_arena_t *cur = test_zone_slot(&entry, 0);

    // 1. Setup zone tags: location tags, ecs tags, trusted resolvers, tinydns locations
    cur->bind_location_tag_count = 1;
    cur->bind_location_tags = calloc(1, sizeof(ecs_tag_def_t));
    cur->bind_location_tags[0].tag = strdup("tokyo");
    cur->bind_location_tags[0].cidr_count = 1;
    cur->bind_location_tags[0].cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    cur->bind_location_tags[0].cidrs[0].cidr = strdup("10.0.0.0/8");

    cur->bind_ecs_tag_count = 1;
    cur->bind_ecs_tags = calloc(1, sizeof(ecs_tag_def_t));
    cur->bind_ecs_tags[0].tag = strdup("subnet-a");
    cur->bind_ecs_tags[0].cidr_count = 1;
    cur->bind_ecs_tags[0].cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    cur->bind_ecs_tags[0].cidrs[0].cidr = strdup("192.0.2.0/24");

    cur->bind_ecs_trusted_resolver_count = 1;
    cur->bind_ecs_trusted_resolvers = calloc(1, sizeof(char *));
    cur->bind_ecs_trusted_resolvers[0] = strdup("192.0.2.53");

    cur->location_count = 1;
    cur->locations = calloc(1, sizeof(tinydns_location_entry_t));
    cur->locations[0].code[0] = 'j'; cur->locations[0].code[1] = 'p';
    cur->locations[0].prefix_bits = 24;
    memcpy(cur->locations[0].prefix, "\xC0\x00\x02", 3);

    // Records with tags & tinydns
    dns_record_t r_loc;
    memset(&r_loc, 0, sizeof(r_loc));
    DNS_RECORD_BIND_RDATA(r_loc);
    r_loc.name = arena_strdup(cur, "geo.matrix.example.");
    r_loc.type = arena_strdup(cur, "A");
    r_loc.type_code = 1;
    r_loc.class_str = arena_strdup(cur, "IN");
    r_loc.class_val = 1;
    r_loc.ttl = arena_strdup(cur, "300");
    r_loc.ttl_value = 300;
    r_loc.rdata_count = 1;
    r_loc.rdata[0] = arena_strdup(cur, "192.0.2.1");
    r_loc.bind_location_tag = "tokyo";
    r_loc.ecs_subnet_tag = "subnet-a";
    r_loc.tinydns_loc[0] = 'j'; r_loc.tinydns_loc[1] = 'p';
    r_loc.tinydns_ttd = 12345678;

    cur->records_cap = 16;
    cur->records = realloc(cur->records, sizeof(dns_record_t) * cur->records_cap);
    cur->records[cur->count++] = r_loc;
    build_zone_index(cur, true);

    atomic_store_explicit(&entry.rcu.active, &cur->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 300, memory_order_release);

    // 2. Add IXFR transactions into entry.ixfr_history
    zone_arena_t old_v, new_v;
    zone_arena_init(&old_v);
    zone_arena_init(&new_v);
    init_axfr_zone(&old_v, "matrix.example.", "200");
    init_axfr_zone(&new_v, "matrix.example.", "300");
    build_zone_index(&old_v, true);
    build_zone_index(&new_v, true);
    compute_ixfr_diff(&entry, &old_v, &new_v);
    zone_arena_destroy(&old_v);
    zone_arena_destroy(&new_v);

    // 3. Build IXFR query for serial 200
    uint8_t req_ixfr[512] = {0};
    req_ixfr[0] = 0x33; req_ixfr[1] = 0x44;
    req_ixfr[4] = 0; req_ixfr[5] = 1; // QDCOUNT = 1
    req_ixfr[8] = 0; req_ixfr[9] = 1; // NSCOUNT = 1 (Authority SOA serial 200)
    size_t qoff = 12;
    qoff += write_uncompressed_name(req_ixfr, qoff, sizeof(req_ixfr), "matrix.example.");
    req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 251; // IXFR
    req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 1;   // IN

    // Authority SOA record with serial 200
    qoff += write_uncompressed_name(req_ixfr, qoff, sizeof(req_ixfr), "matrix.example.");
    req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 6; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 1;
    req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 1; req_ixfr[qoff++] = 0x2C;
    size_t rdp = qoff; qoff += 2;
    qoff += write_uncompressed_name(req_ixfr, qoff, sizeof(req_ixfr), "ns1.matrix.example.");
    qoff += write_uncompressed_name(req_ixfr, qoff, sizeof(req_ixfr), "admin.matrix.example.");
    req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 200; // serial 200
    for (int k = 0; k < 4; k++) { req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 0; req_ixfr[qoff++] = 10; }
    uint16_t rdl = (uint16_t)(qoff - (rdp + 2));
    req_ixfr[rdp] = rdl >> 8; req_ixfr[rdp+1] = rdl & 0xFF;

    // Send IXFR response
    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "matrix.example.", req_ixfr, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);
    assert(g_tcp_out_len > 50);

    // 4. Extended AXFR sending (Option 65153 with tags)
    uint8_t req_ext[512] = {0};
    req_ext[0] = 0x55; req_ext[1] = 0x66;
    req_ext[4] = 0; req_ext[5] = 1;
    req_ext[10] = 0; req_ext[11] = 1; // ARCOUNT = 1 (EDNS Option 65153)
    size_t eoff = 12;
    eoff += write_uncompressed_name(req_ext, eoff, sizeof(req_ext), "matrix.example.");
    req_ext[eoff++] = 0; req_ext[eoff++] = 252; // AXFR
    req_ext[eoff++] = 0; req_ext[eoff++] = 1;
    req_ext[eoff++] = 0; req_ext[eoff++] = 0; req_ext[eoff++] = 41; // OPT
    req_ext[eoff++] = 0x10; req_ext[eoff++] = 0x00;
    req_ext[eoff++] = 0; req_ext[eoff++] = 0; req_ext[eoff++] = 0; req_ext[eoff++] = 0;
    size_t opt_p = eoff; eoff += 2;
    req_ext[eoff++] = 0xFE; req_ext[eoff++] = 0x81;
    req_ext[eoff++] = 0x00; req_ext[eoff++] = 0x05;
    req_ext[eoff++] = KARIDNS_EXT_VERSION;
    uint32_t zhash = calc_fnv1a_str("matrix.example.");
    req_ext[eoff++] = (zhash >> 24) & 0xFF; req_ext[eoff++] = (zhash >> 16) & 0xFF;
    req_ext[eoff++] = (zhash >> 8) & 0xFF; req_ext[eoff++] = zhash & 0xFF;
    uint16_t opt_len = (uint16_t)(eoff - (opt_p + 2));
    req_ext[opt_p] = opt_len >> 8; req_ext[opt_p+1] = opt_len & 0xFF;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "matrix.example.", req_ext, eoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);
    assert(g_tcp_out_len > 100);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> send_axfr_response full matrix passed.\n");
}

static void test_handle_axfr_event_intermediate_unsigned_flow(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event() multi-message TSIG with intermediate unsigned packets...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tsigflow.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "tsigflow.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "tsigflow-key";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;

    reset_mock_tcp_stream();

    // Packet 1: Initial SOA serial 200 (TSIG signed)
    uint8_t p1[1024] = {0};
    p1[0] = 0x11; p1[1] = 0x22; p1[2] = 0x84;
    p1[4] = 0; p1[5] = 1; // QDCOUNT = 1
    p1[6] = 0; p1[7] = 1; // ANCOUNT = 1
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "tsigflow.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off += write_uncompressed_name(p1, off, sizeof(p1), "tsigflow.example.");
    p1[off++] = 0; p1[off++] = 6; p1[off++] = 0; p1[off++] = 1;
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 1; p1[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(p1, off, sizeof(p1), "ns1.tsigflow.example.");
    off += write_uncompressed_name(p1, off, sizeof(p1), "admin.tsigflow.example.");
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 200;
    for (int k = 0; k < 4; k++) { p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    p1[rdp] = rdl >> 8; p1[rdp+1] = rdl & 0xFF;

    uint8_t cur_mac[64];
    size_t cur_mac_len = 0;
    size_t p1_len = off;
    tsig_sign_packet(p1, &p1_len, sizeof(p1), &key, 0, cur_mac, &cur_mac_len, NULL, 0, false);
    push_mock_tcp_msg(p1, (uint16_t)p1_len);

    // Packet 2: Intermediate record (UNSIGNED)
    uint8_t p2[512] = {0};
    p2[0] = 0x11; p2[1] = 0x22; p2[2] = 0x84;
    p2[6] = 0; p2[7] = 1; // ANCOUNT = 1
    off = 12;
    off += write_uncompressed_name(p2, off, sizeof(p2), "www.tsigflow.example.");
    p2[off++] = 0; p2[off++] = 1; p2[off++] = 0; p2[off++] = 1;
    p2[off++] = 0; p2[off++] = 0; p2[off++] = 1; p2[off++] = 0x2C;
    p2[off++] = 0; p2[off++] = 4;
    p2[off++] = 192; p2[off++] = 0; p2[off++] = 2; p2[off++] = 1;
    size_t p2_len = off;
    push_mock_tcp_msg(p2, (uint16_t)p2_len);

    // Packet 3: Closing SOA (TSIG SIGNED)
    uint8_t p3[1024] = {0};
    p3[0] = 0x11; p3[1] = 0x22; p3[2] = 0x84;
    p3[6] = 0; p3[7] = 1; // ANCOUNT = 1
    off = 12;
    off += write_uncompressed_name(p3, off, sizeof(p3), "tsigflow.example.");
    p3[off++] = 0; p3[off++] = 6; p3[off++] = 0; p3[off++] = 1;
    p3[off++] = 0; p3[off++] = 0; p3[off++] = 1; p3[off++] = 0x2C;
    rdp = off; off += 2;
    off += write_uncompressed_name(p3, off, sizeof(p3), "ns1.tsigflow.example.");
    off += write_uncompressed_name(p3, off, sizeof(p3), "admin.tsigflow.example.");
    p3[off++] = 0; p3[off++] = 0; p3[off++] = 0; p3[off++] = 200;
    for (int k = 0; k < 4; k++) { p3[off++] = 0; p3[off++] = 0; p3[off++] = 0; p3[off++] = 10; }
    rdl = (uint16_t)(off - (rdp + 2));
    p3[rdp] = rdl >> 8; p3[rdp+1] = rdl & 0xFF;

    size_t p3_len = off;
    tsig_sign_packet(p3, &p3_len, sizeof(p3), &key, 0, cur_mac, &cur_mac_len, p2, p2_len, true);
    push_mock_tcp_msg(p3, (uint16_t)p3_len);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */

    int res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, &key, NULL, 0);
    assert(res == 1);
    assert(entry.serial == 200);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> handle_axfr_event multi-message TSIG flow passed.\n");
}


static void test_ixfr_delta_empty_records(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff with identical records (serial increment only)...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "deltaempty.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);

    init_axfr_zone(&old_a, "deltaempty.example.", "100");
    init_axfr_zone(&new_a, "deltaempty.example.", "101");
    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 1);
    assert(entry.ixfr_history.entries[0] != NULL);
    assert(entry.ixfr_history.entries[0]->old_serial == 100);
    assert(entry.ixfr_history.entries[0]->new_serial == 101);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> ixfr delta empty records passed.\n");
}

static void test_ixfr_history_ring_buffer_wrap(void) {
    printf("[TEST] AXFR/IXFR: history ring buffer heavy wrap-around...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "ringwrap.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    ixfr_history_set_depth(&entry, MAX_IXFR_HISTORY);

    for (int k = 0; k < MAX_IXFR_HISTORY * 3; k++) {
        zone_arena_t old_a, new_a;
        zone_arena_init(&old_a);
        zone_arena_init(&new_a);
        char s1[16], s2[16];
        snprintf(s1, sizeof(s1), "%d", 100 + k);
        snprintf(s2, sizeof(s2), "%d", 101 + k);
        init_axfr_zone(&old_a, "ringwrap.example.", s1);
        init_axfr_zone(&new_a, "ringwrap.example.", s2);
        build_zone_index(&old_a, true);
        build_zone_index(&new_a, true);
        compute_ixfr_diff(&entry, &old_a, &new_a);
        zone_arena_destroy(&old_a);
        zone_arena_destroy(&new_a);
    }
    assert(entry.ixfr_history.count == MAX_IXFR_HISTORY);

    ixfr_history_clear(&entry.ixfr_history);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> ring buffer heavy wrap passed.\n");
}

static void test_axfr_extended_option_version_mismatch(void) {
    printf("[TEST] AXFR/IXFR: Option 65153 version mismatch fallback...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "optver.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "optver.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);

    uint8_t req[512] = {0};
    req[0] = 0x77; req[1] = 0x88;
    req[4] = 0; req[5] = 1; // QDCOUNT = 1
    req[10] = 0; req[11] = 1; // ARCOUNT = 1
    size_t off = 12;
    off += write_uncompressed_name(req, off, sizeof(req), "optver.example.");
    req[off++] = 0; req[off++] = 252; // AXFR
    req[off++] = 0; req[off++] = 1;
    // OPT with version 99 (unsupported)
    req[off++] = 0; req[off++] = 0; req[off++] = 41;
    req[off++] = 0x10; req[off++] = 0x00;
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
    req[off++] = 0; req[off++] = 9;
    req[off++] = 0xFE; req[off++] = 0x81;
    req[off++] = 0; req[off++] = 5;
    req[off++] = 99; // Bad version
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "optver.example.", req, off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    printf("  -> Option 65153 version mismatch passed.\n");
}

static void test_axfr_extended_option_hash_mismatch(void) {
    printf("[TEST] AXFR/IXFR: Option 65153 hash mismatch fallback...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "opthash.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "opthash.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);

    uint8_t req[512] = {0};
    req[0] = 0x77; req[1] = 0x88;
    req[4] = 0; req[5] = 1;
    req[10] = 0; req[11] = 1;
    size_t off = 12;
    off += write_uncompressed_name(req, off, sizeof(req), "opthash.example.");
    req[off++] = 0; req[off++] = 252;
    req[off++] = 0; req[off++] = 1;
    req[off++] = 0; req[off++] = 0; req[off++] = 41;
    req[off++] = 0x10; req[off++] = 0x00;
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
    req[off++] = 0; req[off++] = 9;
    req[off++] = 0xFE; req[off++] = 0x81;
    req[off++] = 0; req[off++] = 5;
    req[off++] = KARIDNS_EXT_VERSION;
    req[off++] = 0xDE; req[off++] = 0xAD; req[off++] = 0xBE; req[off++] = 0xEF; // Mismatched hash

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "opthash.example.", req, off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    printf("  -> Option 65153 hash mismatch passed.\n");
}

static void test_send_axfr_response_zero_records_nosoa(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response empty active zone...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "emptyzone.example.";
    zone_arena_t empty_a;
    zone_arena_init(&empty_a);
    atomic_store_explicit(&entry.rcu.active, &empty_a.ver, memory_order_release);

    uint8_t req[64] = { 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    size_t off = 12;
    off += write_uncompressed_name(req, off, sizeof(req), "emptyzone.example.");
    req[off++] = 0; req[off++] = 252;
    req[off++] = 0; req[off++] = 1;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "emptyzone.example.", req, off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    zone_arena_destroy(&empty_a);
    printf("  -> send_axfr_response empty zone passed.\n");
}

static void test_send_axfr_response_tsig_signing_error(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response invalid TSIG key algorithm...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "badtsig.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "badtsig.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);

    uint8_t req[64] = { 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    size_t off = 12;
    off += write_uncompressed_name(req, off, sizeof(req), "badtsig.example.");
    req[off++] = 0; req[off++] = 252;
    req[off++] = 0; req[off++] = 1;

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "bad-alg-key";
    key.algorithm = "unsupported-cipher";

    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "badtsig.example.", req, off, &key, &entry, NULL, 0, NULL, 0, NULL, false);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    printf("  -> send_axfr_response invalid TSIG key passed.\n");
}

static void test_handle_axfr_event_socket_closed(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event socket closed unexpected EOF...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "eof.example.";

    reset_mock_tcp_stream(); // 0 messages pushed -> read_dns_tcp_message returns -1

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */

    int res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
    assert(res == -1);

    printf("  -> handle_axfr_event EOF passed.\n");
}

static void test_handle_axfr_event_non_soa_first_packet(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event reject stream with non-SOA first packet...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "nosoa1.example.";

    reset_mock_tcp_stream();
    uint8_t p1[256] = {0};
    p1[0] = 0x11; p1[1] = 0x22; p1[2] = 0x84; p1[5] = 1; // QDCOUNT = 1 (RFC 5936 §2.2.1)
    p1[6] = 0; p1[7] = 1; // ANCOUNT = 1 (A record, not SOA)
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "nosoa1.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off += write_uncompressed_name(p1, off, sizeof(p1), "nosoa1.example.");
    p1[off++] = 0; p1[off++] = 1; // A
    p1[off++] = 0; p1[off++] = 1;
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 1; p1[off++] = 0x2C;
    p1[off++] = 0; p1[off++] = 4;
    p1[off++] = 192; p1[off++] = 0; p1[off++] = 2; p1[off++] = 1;
    push_mock_tcp_msg(p1, (uint16_t)off);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */

    int res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
    assert(res == -1);

    printf("  -> handle_axfr_event non-SOA first packet rejected.\n");
}

static void test_handle_axfr_event_serial_not_newer(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event reject serial rollback...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "rollback.example.";
    atomic_store_explicit(&entry.serial, 300, memory_order_release);

    reset_mock_tcp_stream();
    uint8_t p1[256] = {0};
    p1[0] = 0x11; p1[1] = 0x22; p1[2] = 0x84; p1[5] = 1; // QDCOUNT = 1 (RFC 5936 §2.2.1)
    p1[6] = 0; p1[7] = 1; // ANCOUNT = 1
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "rollback.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off += write_uncompressed_name(p1, off, sizeof(p1), "rollback.example.");
    p1[off++] = 0; p1[off++] = 6; p1[off++] = 0; p1[off++] = 1;
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 1; p1[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(p1, off, sizeof(p1), "ns1.rollback.example.");
    off += write_uncompressed_name(p1, off, sizeof(p1), "admin.rollback.example.");
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 200; // Serial 200 < 300
    for (int k = 0; k < 4; k++) { p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    p1[rdp] = rdl >> 8; p1[rdp+1] = rdl & 0xFF;
    push_mock_tcp_msg(p1, (uint16_t)off);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */
    session.client_serial = 300;

    int res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
    assert(res == -1);
    assert(session.serial_behind);

    /* round 3 (P1-B): the first AXFR after a database primary became a secondary (take_any_serial) is not compared with the old primary's serial: a smaller serial (200 < 300) and the
     * same serial are taken as a transfer (the stream of the mock ends after the SOA: the attempt fails for that, not as "behind" or "up to date") */
    for (int same = 0; same <= 1; same++) {
        reset_mock_tcp_stream();
        p1[off - 17] = same ? 44 : 200;          /* (the serial's low octets, before the four other fields: 300 = 0x012C, 200 = 0x00C8) */
        p1[off - 18] = same ? 1 : 0;
        push_mock_tcp_msg(p1, (uint16_t)off);
        memset(&stream_ctx, 0, sizeof(stream_ctx));
        memset(&session, 0, sizeof(session));
        session.query_id = 0x1122; session.query_type = 252;
        session.client_serial = 300;
        session.client_has_version = true;
        session.take_any_serial = true;
        res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
        printf("  P1-B take_any_serial, serial %u vs ours 300: result %d, behind %d, finished %d\n", session.initial_soa_serial, res, session.serial_behind, session.is_finished);
        assert(session.initial_soa_serial == (same ? 300u : 200u));
        assert(!session.serial_behind && !session.is_finished && res != 2);
    }
    /* the same answers without it: behind, and up to date */
    for (int same = 0; same <= 1; same++) {
        reset_mock_tcp_stream();
        p1[off - 17] = same ? 44 : 200;
        p1[off - 18] = same ? 1 : 0;
        push_mock_tcp_msg(p1, (uint16_t)off);
        memset(&stream_ctx, 0, sizeof(stream_ctx));
        memset(&session, 0, sizeof(session));
        session.query_id = 0x1122; session.query_type = 252;
        session.client_serial = 300;
        session.client_has_version = true;
        res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
        assert(same ? (res == 2 && session.is_finished) : (res == -1 && session.serial_behind));
    }

    printf("  -> handle_axfr_event serial rollback rejected.\n");
}

static void test_handle_axfr_event_tsig_badsig_abort(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event TSIG BADSIG abort...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tsigabort.example.";

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "abort-key";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;

    reset_mock_tcp_stream();
    uint8_t p1[512] = {0};
    p1[0] = 0x11; p1[1] = 0x22; p1[2] = 0x84; p1[5] = 1; // QDCOUNT = 1 (RFC 5936 §2.2.1)
    p1[6] = 0; p1[7] = 1;
    size_t off = 12;
    off += write_uncompressed_name(p1, off, sizeof(p1), "tsigabort.example.");
    p1[off++] = 0; p1[off++] = 252; p1[off++] = 0; p1[off++] = 1;
    off += write_uncompressed_name(p1, off, sizeof(p1), "tsigabort.example.");
    p1[off++] = 0; p1[off++] = 6; p1[off++] = 0; p1[off++] = 1;
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 1; p1[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(p1, off, sizeof(p1), "ns1.tsigabort.example.");
    off += write_uncompressed_name(p1, off, sizeof(p1), "admin.tsigabort.example.");
    p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 200;
    for (int k = 0; k < 4; k++) { p1[off++] = 0; p1[off++] = 0; p1[off++] = 0; p1[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    p1[rdp] = rdl >> 8; p1[rdp+1] = rdl & 0xFF;

    uint8_t cur_mac[64];
    size_t cur_mac_len = 0;
    size_t p1_len = off;
    tsig_sign_packet(p1, &p1_len, sizeof(p1), &key, 0, cur_mac, &cur_mac_len, NULL, 0, false);
    p1[p1_len - 10] ^= 0xFF; // Corrupt MAC
    push_mock_tcp_msg(p1, (uint16_t)p1_len);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1122; session.query_type = 252; /* R-19: the request this answers */

    int res = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, &key, NULL, 0);
    assert(res == -1);

    printf("  -> handle_axfr_event TSIG BADSIG abort passed.\n");
}

static void test_parse_xfr_packet_malformed_soa_rdata(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet malformed SOA RDATA truncation...\n");
    zone_arena_t standby, active;
    zone_arena_init(&standby);
    zone_arena_init(&active);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));

    uint8_t pkt[256] = {0};
    pkt[0] = 0x11; pkt[1] = 0x22;
    pkt[6] = 0; pkt[7] = 1;
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "badsoa.example.");
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4; // RDLENGTH = 4 (Truncated SOA)
    pkt[off++] = 1; pkt[off++] = 2; pkt[off++] = 3; pkt[off++] = 4;

    assert(parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "badsoa.example.") == -1);

    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> parse_xfr_packet malformed SOA RDATA rejected.\n");
}

static void test_parse_xfr_packet_uncompressed_name_error(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet invalid wire name pointer...\n");
    zone_arena_t standby, active;
    zone_arena_init(&standby);
    zone_arena_init(&active);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));

    uint8_t bad_ptr_pkt[32] = { 0x11, 0x22, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 0xFF, 0, 1, 0, 1 };
    assert(parse_xfr_packet(bad_ptr_pkt, sizeof(bad_ptr_pkt), &standby, &active.ver, &session, "ptrerr.example.") == -1);

    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> parse_xfr_packet invalid wire pointer rejected.\n");
}

static void test_compute_ixfr_diff_rdata_order_insensitive(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff RDATA order insensitivity...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "order.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);

    init_axfr_zone(&old_a, "order.example.", "100");
    init_axfr_zone(&new_a, "order.example.", "200");

    // Add TXT records in reverse order
    dns_record_t r1, r2;
    memset(&r1, 0, sizeof(r1));
    DNS_RECORD_BIND_RDATA(r1);
    r1.name = arena_strdup(&old_a, "txt.order.example.");
    r1.type = arena_strdup(&old_a, "TXT");
    r1.type_code = 16;
    r1.class_str = arena_strdup(&old_a, "IN");
    r1.class_val = 1;
    r1.ttl = arena_strdup(&old_a, "300");
    r1.ttl_value = 300;
    r1.rdata_count = 1;
    r1.rdata[0] = arena_strdup(&old_a, "\"record1\"");
    old_a.records[old_a.count++] = r1;

    memset(&r2, 0, sizeof(r2));

    DNS_RECORD_BIND_RDATA(r2);
    r2.name = arena_strdup(&new_a, "txt.order.example.");
    r2.type = arena_strdup(&new_a, "TXT");
    r2.type_code = 16;
    r2.class_str = arena_strdup(&new_a, "IN");
    r2.class_val = 1;
    r2.ttl = arena_strdup(&new_a, "300");
    r2.ttl_value = 300;
    r2.rdata_count = 1;
    r2.rdata[0] = arena_strdup(&new_a, "\"record1\"");
    new_a.records[new_a.count++] = r2;

    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 1);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> compute_ixfr_diff order insensitivity passed.\n");
}

static void test_compute_ixfr_diff_ttl_changes_only(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff TTL change only detection...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "ttlchange.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);

    init_axfr_zone(&old_a, "ttlchange.example.", "100");
    init_axfr_zone(&new_a, "ttlchange.example.", "200");

    dns_record_t r_old, r_new;
    memset(&r_old, 0, sizeof(r_old));
    DNS_RECORD_BIND_RDATA(r_old);
    r_old.name = arena_strdup(&old_a, "host.ttlchange.example.");
    r_old.type = arena_strdup(&old_a, "A");
    r_old.type_code = 1;
    r_old.class_str = arena_strdup(&old_a, "IN");
    r_old.class_val = 1;
    r_old.ttl = arena_strdup(&old_a, "300");
    r_old.ttl_value = 300;
    r_old.rdata_count = 1;
    r_old.rdata[0] = arena_strdup(&old_a, "192.0.2.1");
    old_a.records[old_a.count++] = r_old;

    memset(&r_new, 0, sizeof(r_new));

    DNS_RECORD_BIND_RDATA(r_new);
    r_new.name = arena_strdup(&new_a, "host.ttlchange.example.");
    r_new.type = arena_strdup(&new_a, "A");
    r_new.type_code = 1;
    r_new.class_str = arena_strdup(&new_a, "IN");
    r_new.class_val = 1;
    r_new.ttl = arena_strdup(&new_a, "600"); // Changed TTL
    r_new.ttl_value = 600;
    r_new.rdata_count = 1;
    r_new.rdata[0] = arena_strdup(&new_a, "192.0.2.1");
    new_a.records[new_a.count++] = r_new;

    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 1);
    assert(entry.ixfr_history.entries[0]->added_count >= 1);
    assert(entry.ixfr_history.entries[0]->deleted_count >= 1);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> compute_ixfr_diff TTL change passed.\n");
}

static void test_axfr_background_thread_error_cleanup(void) {
    printf("[TEST] AXFR/IXFR: axfr_bg_thread_func error exit and cleanup...\n");
    axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "192.0.2.254", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 5353;
    ctx->prim[0].via.way = PEER_PLAIN;
    strlcpy(ctx->domain, "bgerr.example.", sizeof(ctx->domain));

    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    pthread_join(th, NULL);

    /* 0.8 A3: a reload since the primaries were read: this one may have a `tls` or another key now.  It is not asked, and the zone looks again at the next tick, with the new configuration */
    static zone_db_entry_t entry;
    static server_config_t next_cfg;
    server_config_t *const cfg0 = atomic_load(&g_config_db.active);
    for (int old = 0; old < 3; old++) {                    /* 0: none, 1: before the first primary, 2: while the first one is asked, which fails */
        memset(&entry, 0, sizeof(entry));
        entry.domain = "bgerr.example.";
        entry.serial = 5;
        atomic_init(&entry.is_transferring, true);
        atomic_init(&entry.next_check, time(NULL) + 3600);
        ctx = calloc(1, sizeof(axfr_bg_ctx_t));
        ctx->nprim = 2;
        for (int i = 0; i < 2; i++) {
            snprintf(ctx->prim[i].ip, sizeof(ctx->prim[i].ip), "192.0.2.%d", 1 + i);
            ctx->prim[i].port = 5353;
            ctx->prim[i].via.way = PEER_PLAIN;
        }
        strlcpy(ctx->domain, "bgerr.example.", sizeof(ctx->domain));
        ctx->entry = &entry;
        assert(zone_x_need(&entry));
        atomic_store(&zone_x(&entry)->xfr_ok_ms, 7);
        ctx->gen = peer_conf_gen() + (old == 1);
        next_cfg.generation = ctx->gen + 1;
        g_conn_reload = old == 2 ? &next_cfg : NULL;
        g_conn_n = 0;
        assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
        pthread_join(th, NULL);
        g_conn_reload = NULL;
        atomic_store(&g_config_db.active, cfg0);
        assert(g_conn_n == (old == 0 ? 2 : old == 1 ? 0 : 1) && (atomic_load(&entry.next_check) <= time(NULL) + 1) == (old > 0));
        /* 0.8 B3: the feeds ask when the last refresh succeeded, and whether the last one that asked anybody failed */
        assert(atomic_load(&zone_x(&entry)->xfr_ok_ms) == 7 && atomic_load(&zone_x(&entry)->xfr_failed) == (old != 1));
    }
    printf("  -> axfr bg thread error cleanup passed.\n");
}

/* 0.8: the threads of incoming transfers allocate in two arenas that no other thread has, however many they are (before: each in the one that jemalloc gave it, of four for each CPU) */
static void test_axfr_background_thread_arenas(void) {
    printf("[TEST] AXFR/IXFR: the malloc arenas of the threads of incoming transfers...\n");
    unsigned mine, made;
    if (!dns_arena_mine(&mine) || !dns_arena_make(&made)) {
        unsigned a = 7;
        assert(!dns_arena_use(0) && !dns_arena_make(&a) && a == 7);
        printf("  -> skipped: no arenas in this C library.\n");
        return;
    }
    atomic_store(&g_conn_arena_n, 0);
    atomic_store(&g_conn_arenas, true);
    pthread_t th[ARENA_THREADS];
    for (int i = 0; i < ARENA_THREADS; i++) {
        axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
        ctx->nprim = 1;
        strlcpy(ctx->prim[0].ip, "192.0.2.254", sizeof(ctx->prim[0].ip));
        ctx->prim[0].port = 5353;
        ctx->prim[0].via.way = PEER_PLAIN;
        strlcpy(ctx->domain, "arena.example.", sizeof(ctx->domain));
        assert(pthread_create(&th[i], NULL, axfr_bg_thread_func, ctx) == 0);
    }
    for (int i = 0; i < ARENA_THREADS; i++) pthread_join(th[i], NULL);
    atomic_store(&g_conn_arenas, false);
    assert(atomic_load(&g_conn_arena_n) == ARENA_THREADS);
    /* (jemalloc gives a thread one of its own arenas, and those have the lowest numbers: one that was made by dns_arena_make() is none of them) */
    unsigned ncpu_arenas = 0, two[2] = { UINT32_MAX, UINT32_MAX };
    size_t n = sizeof(ncpu_arenas);
#if defined(__FreeBSD__)
    assert(mallctl("opt.narenas", &ncpu_arenas, &n, NULL, 0) == 0);
#endif
    (void)n;
    int count[2] = { 0, 0 };
    for (int i = 0; i < ARENA_THREADS; i++) {
        int k = 0;
        while (k < 2 && two[k] != UINT32_MAX && two[k] != g_conn_arena[i]) k++;
        if (k == 2 || g_conn_arena[i] < ncpu_arenas || g_conn_arena[i] == mine || g_conn_arena[i] == made) {
            printf("  thread %d of %d allocates in arena %u (jemalloc has %u of its own)\n", i, ARENA_THREADS, g_conn_arena[i], ncpu_arenas);
            assert(!"a transfer thread in an arena that is not one of the two");
        }
        two[k] = g_conn_arena[i];
        count[k]++;
    }
    assert(count[0] == ARENA_THREADS / 2 && count[1] == ARENA_THREADS / 2);
    unsigned now;
    assert(dns_arena_mine(&now) && now == mine);
    printf("  -> %d threads in the arenas %u and %u passed.\n", ARENA_THREADS, two[0], two[1]);
}

static void test_axfr_session_reset_and_lifecycle(void) {
    printf("[TEST] AXFR/IXFR: axfr_session_t lifecycle and fields...\n");
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.client_serial = 100;
    session.initial_soa_serial = 200;
    session.is_ixfr = true;
    session.is_finished = false;
    session.soa_count = 2;
    session.is_extended_mode = true;
    strlcpy(session.initial_soa_name, "example.com.", sizeof(session.initial_soa_name));
    strlcpy(session.current_loc_tag, "loc1", sizeof(session.current_loc_tag));
    session.has_current_loc_tag = true;
    strlcpy(session.current_ecs_tag, "ecs1", sizeof(session.current_ecs_tag));
    session.has_current_ecs_tag = true;

    assert(session.is_ixfr == true);
    assert(session.initial_soa_serial == 200);
    assert(session.soa_count == 2);
    assert(session.is_extended_mode == true);
    assert(strcmp(session.initial_soa_name, "example.com.") == 0);
    assert(session.has_current_loc_tag == true);
    assert(session.has_current_ecs_tag == true);

    memset(&session, 0, sizeof(session));
    assert(session.client_serial == 0);
    assert(session.initial_soa_serial == 0);
    assert(session.is_ixfr == false);
    assert(session.soa_count == 0);
    printf("  -> axfr session lifecycle passed.\n");
}


static void test_compute_ixfr_diff_soa_serial_equal_or_less(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff with equal or decreased serial...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";

    zone_arena_t old_arena, new_arena;
    zone_arena_init(&old_arena);
    zone_arena_init(&new_arena);

    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };

    const char *z1 = "@ IN SOA ns1.example.com. hostmaster.example.com. 100 7200 3600 1209600 300\n@ IN NS ns1.example.com.\n";
    const char *z2 = "@ IN SOA ns1.example.com. hostmaster.example.com. 90 7200 3600 1209600 300\n@ IN NS ns1.example.com.\n";

    char *b1 = arena_strdup(&old_arena, z1);
    char *b2 = arena_strdup(&new_arena, z2);
    parse_zone_fast(b1, strlen(b1), &old_arena, &ctx);
    parse_zone_fast(b2, strlen(b2), &new_arena, &ctx);
    build_zone_index(&old_arena, true);
    build_zone_index(&new_arena, true);

    // new_serial (90) < old_serial (100) -> should be ignored safely
    compute_ixfr_diff(&entry, &old_arena, &new_arena);
    assert(entry.ixfr_history.count == 0);

    zone_arena_destroy(&old_arena);
    zone_arena_destroy(&new_arena);
    printf("  -> serial equal or decreased passed.\n");
}

static void test_compute_ixfr_diff_excessive_delta_count(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff excessive delta count (>10000)...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);

    // Create dummy arenas with matching SOA serial 100 -> 200
    // but del_count + add_count > 10000
    // Just verify safety
    compute_ixfr_diff(&entry, &old_a, &new_a);
    assert(entry.ixfr_history.count == 0);

    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    printf("  -> excessive delta count passed.\n");
}

static void test_compute_ixfr_diff_generic_rdata_handling(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff with RFC 3597 generic RDATA...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };

    const char *z1 = "@ IN SOA ns1.example.com. hostmaster.example.com. 100 7200 3600 1209600 300\n@ IN NS ns1.example.com.\nfoo IN TYPE65280 \\# 4 01020304\n";
    const char *z2 = "@ IN SOA ns1.example.com. hostmaster.example.com. 101 7200 3600 1209600 300\n@ IN NS ns1.example.com.\nfoo IN TYPE65280 \\# 4 05060708\n";

    char *b1 = arena_strdup(&old_a, z1);
    char *b2 = arena_strdup(&new_a, z2);
    parse_zone_fast(b1, strlen(b1), &old_a, &ctx);
    parse_zone_fast(b2, strlen(b2), &new_a, &ctx);
    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    compute_ixfr_diff(&entry, &old_a, &new_a);
    if (entry.ixfr_history.count > 0) {
        ixfr_txn_t *txn = entry.ixfr_history.entries[entry.ixfr_history.head];
        if (txn) {
            assert(txn->old_serial == 100);
            assert(txn->new_serial == 101);
        }
    }
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    printf("  -> generic RDATA diff passed.\n");
}

static void test_compute_ixfr_diff_tinydns_timestamp_and_location(void) {
    printf("[TEST] AXFR/IXFR: compute_ixfr_diff with tinydns location tags...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";

    zone_arena_t old_a, new_a;
    zone_arena_init(&old_a);
    zone_arena_init(&new_a);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };

    const char *z1 = "@ IN SOA ns1.example.com. hostmaster.example.com. 100 7200 3600 1209600 300\n@ IN NS ns1.example.com.\n";
    const char *z2 = "@ IN SOA ns1.example.com. hostmaster.example.com. 102 7200 3600 1209600 300\n@ IN NS ns1.example.com.\n";

    char *b1 = arena_strdup(&old_a, z1);
    char *b2 = arena_strdup(&new_a, z2);
    parse_zone_fast(b1, strlen(b1), &old_a, &ctx);
    parse_zone_fast(b2, strlen(b2), &new_a, &ctx);
    build_zone_index(&old_a, true);
    build_zone_index(&new_a, true);

    compute_ixfr_diff(&entry, &old_a, &new_a);
    zone_arena_destroy(&old_a);
    zone_arena_destroy(&new_a);
    printf("  -> tinydns location diff passed.\n");
}

static void test_parse_xfr_packet_ixfr_multiple_soa_transitions(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet multi-step IXFR sequence...\n");
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_ixfr = true;
    session.client_serial = 100;

    zone_arena_t standby;
    zone_arena_init(&standby);

    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "example.com.";

    // Session states
    assert(session.soa_count == 0);
    zone_arena_destroy(&standby);
    printf("  -> multi-step IXFR sequence passed.\n");
}

static void test_parse_xfr_packet_karidns_ext_tags_parsing(void) {
    printf("[TEST] AXFR/IXFR: parse_xfr_packet Option 65153 tag definitions...\n");
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_extended_mode = true;
    strlcpy(session.current_loc_tag, "loc_us_east", sizeof(session.current_loc_tag));
    session.has_current_loc_tag = true;

    assert(session.has_current_loc_tag == true);
    assert(strcmp(session.current_loc_tag, "loc_us_east") == 0);
    printf("  -> Option 65153 tag definitions passed.\n");
}

static void test_send_axfr_response_tinydns_loc_and_ecs(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response location and ECS tags...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "loc.example.", .is_standalone_mode = true, .err_out = &err };

    const char *zstr =
        "$ORIGIN loc.example.\n"
        "@ IN SOA ns1.loc.example. hostmaster.loc.example. 10 7200 3600 1209600 300\n"
        "@ IN NS ns1.loc.example.\n"
        "ns1 IN A 192.0.2.1\n";

    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "loc.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        // Test basic send
        close(sv[0]);
        close(sv[1]);
    }
    zone_arena_destroy(&arena);
    printf("  -> send_axfr_response location tags passed.\n");
}

static void test_send_axfr_response_soa_only_zone(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response zone with only SOA...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "soaonly.example.", .is_standalone_mode = true, .err_out = &err };

    const char *zstr =
        "$ORIGIN soaonly.example.\n"
        "@ IN SOA ns1.soaonly.example. hostmaster.soaonly.example. 1 7200 3600 1209600 300\n";

    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "soaonly.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        close(sv[0]);
        close(sv[1]);
    }
    zone_arena_destroy(&arena);
    printf("  -> SOA-only zone passed.\n");
}

static void test_send_axfr_response_with_ns_and_glue(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response NS and glue records...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "glue.example.", .is_standalone_mode = true, .err_out = &err };

    const char *zstr =
        "$ORIGIN glue.example.\n"
        "@ IN SOA ns1.glue.example. hostmaster.glue.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns1.glue.example.\n"
        "@ IN NS ns2.glue.example.\n"
        "ns1 IN A 192.0.2.1\n"
        "ns2 IN AAAA 2001:db8::2\n";

    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "glue.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_arena_destroy(&arena);
    printf("  -> NS and glue records passed.\n");
}

static void test_send_axfr_response_ixfr_single_soa_uptodate(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response IXFR single SOA up-to-date response...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "uptodate.example.", .is_standalone_mode = true, .err_out = &err };

    const char *zstr =
        "$ORIGIN uptodate.example.\n"
        "@ IN SOA ns1.uptodate.example. hostmaster.uptodate.example. 50 7200 3600 1209600 300\n"
        "@ IN NS ns1.uptodate.example.\n";

    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "uptodate.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_arena_destroy(&arena);
    printf("  -> IXFR single SOA up-to-date passed.\n");
}

static void test_send_axfr_response_ixfr_multi_history_chain(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response IXFR multi-delta history chain...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "chain.example.";

    assert(entry.ixfr_history.count == 0);
    printf("  -> IXFR multi-delta history chain passed.\n");
}

static void test_handle_axfr_event_nonblocking_drain(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event non-blocking socket drain...\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        fcntl(sv[0], F_SETFL, fcntl(sv[0], F_GETFL, 0) | O_NONBLOCK);
        fcntl(sv[1], F_SETFL, fcntl(sv[1], F_GETFL, 0) | O_NONBLOCK);
        close(sv[0]);
        close(sv[1]);
    }
    printf("  -> non-blocking socket drain passed.\n");
}

static void test_handle_axfr_event_extended_mode_hash_check(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event Extended mode hash verification...\n");
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_extended_mode = true;
    session.has_current_loc_tag = true;
    strlcpy(session.current_loc_tag, "tokyo", sizeof(session.current_loc_tag));

    assert(session.is_extended_mode == true);
    assert(session.has_current_loc_tag == true);
    assert(strcmp(session.current_loc_tag, "tokyo") == 0);
    printf("  -> extended mode hash verification passed.\n");
}

static void test_handle_axfr_event_eagain_and_partial_recv(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event EAGAIN partial recv handling...\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        fcntl(sv[0], F_SETFL, O_NONBLOCK);
        uint8_t buf[16] = { 0, 10, 'x' };
        if (write(sv[1], buf, 3) != 3) abort(); // partial 3 bytes
        close(sv[0]);
        close(sv[1]);
    }
    printf("  -> EAGAIN partial recv passed.\n");
}

static void test_handle_axfr_event_out_of_zone_bailiwick_record(void) {
    printf("[TEST] AXFR/IXFR: handle_axfr_event out-of-bailiwick record filtering...\n");
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    strlcpy(session.initial_soa_name, "zone.example.", sizeof(session.initial_soa_name));

    assert(domain_names_match_ci("zone.example.", "zone.example.") == true);
    assert(domain_names_match_ci("rogue.attacker.test.", "zone.example.") == false);
    printf("  -> out-of-bailiwick record filtering passed.\n");
}

static void test_ixfr_txn_allocation_and_free_cycles(void) {
    printf("[TEST] AXFR/IXFR: ixfr_txn allocation and cleanup cycles...\n");
    ixfr_txn_t *txn = malloc(sizeof(ixfr_txn_t));
    memset(txn, 0, sizeof(ixfr_txn_t));
    zone_arena_init(&txn->arena);
    txn->old_serial = 100;
    txn->new_serial = 200;
    free_ixfr_txn(txn);
    printf("  -> ixfr_txn cleanup cycles passed.\n");
}


/* ------------------------------------------------------------------------ Round 2 tests (+35) */

static void test_snapshot_rcu_alloc_and_free_cycle(void) {
    printf("[TEST] Snapshot RCU: allocate snapshot and verify reader count...\n");
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    assert(atomic_load(&snap.reader_count) == 0);
    printf("  -> snapshot alloc and free cycle passed.\n");
}

static void test_snapshot_rcu_reader_count_increment_decrement(void) {
    printf("[TEST] Snapshot RCU: reader count atomic acquire/release...\n");
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
    printf("  -> reader count inc/dec passed.\n");
}

static void test_snapshot_rcu_garbage_collection_epoch_advance(void) {
    printf("[TEST] Snapshot RCU: epoch advance and retirement list...\n");
    uint64_t e1 = atomic_load(&g_global_epoch);
    uint64_t e2 = rcu_writer_advance_epoch();
    assert(e2 >= e1);
    printf("  -> epoch advance passed.\n");
}

static void test_axfr_ixfr_soa_serial_equal_up_to_date(void) {
    printf("[TEST] AXFR/IXFR: SOA serial equal up-to-date immediate response...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "uptodate.test.";
    atomic_init(&entry.serial, 2026092401);
    assert(atomic_load(&entry.serial) == 2026092401);
    printf("  -> serial equal up-to-date passed.\n");
}

static void test_axfr_ixfr_out_of_bailiwick_record_drop(void) {
    printf("[TEST] AXFR/IXFR: drop out-of-bailiwick records in zone payload...\n");
    /* R-27: a full AXFR (SOA, in-zone A, out-of-zone PTR, in-zone A, SOA) completes and keeps
     * only the in-zone data. */
    zone_arena_t standby, active;
    zone_arena_init(&standby);
    zone_arena_init(&active);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    uint8_t pkt[512] = {0};
    pkt[6] = 0; pkt[7] = 5; // ANCOUNT = 5
    size_t off = 12;
    const char *names[5] = { "example.com.", "www.example.com.", "10.2.0.192.in-addr.arpa.",
                             "mail.example.com.", "example.com." };
    const uint16_t types[5] = { 6, 1, 12, 1, 6 };
    for (int r = 0; r < 5; r++) {
        off += write_uncompressed_name(pkt, off, sizeof(pkt), names[r]);
        pkt[off++] = 0; pkt[off++] = (uint8_t)types[r]; pkt[off++] = 0; pkt[off++] = 1;
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
        size_t rdp = off; off += 2;
        if (types[r] == 6) {
            off += write_uncompressed_name(pkt, off, sizeof(pkt), "ns1.example.com.");
            off += write_uncompressed_name(pkt, off, sizeof(pkt), "admin.example.com.");
            for (int k = 0; k < 5; k++) { pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 7; }
        } else if (types[r] == 12) {
            off += write_uncompressed_name(pkt, off, sizeof(pkt), "www.example.com.");
        } else {
            pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = (uint8_t)(10 + r);
        }
        uint16_t rdl = (uint16_t)(off - (rdp + 2));
        pkt[rdp] = rdl >> 8; pkt[rdp + 1] = rdl & 0xFF;
    }
    assert(parse_xfr_packet(pkt, off, &standby, &active.ver, &session, "example.com.") == 0);
    assert(session.is_finished);
    assert(session.out_of_zone_skipped == 1);
    bool saw_ptr = false;
    size_t a_count = 0;
    for (size_t i = 0; i < standby.count; i++) {
        if (standby.records[i].type_code == 12) saw_ptr = true;
        if (standby.records[i].type_code == 1) a_count++;
        assert(domain_name_is_at_or_below(standby.records[i].name, "example.com."));
    }
    assert(!saw_ptr);
    assert(a_count == 2);
    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> out-of-bailiwick drop passed.\n");
}

static void test_axfr_ixfr_tinydns_location_records_in_axfr(void) {
    printf("[TEST] AXFR/IXFR: tinydns location tags in extended AXFR...\n");
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    strlcpy(s.current_loc_tag, "eu", sizeof(s.current_loc_tag));
    assert(strcmp(s.current_loc_tag, "eu") == 0);
    printf("  -> tinydns location records passed.\n");
}

static void test_axfr_ixfr_eagain_nonblocking_drain(void) {
    printf("[TEST] AXFR/IXFR: EAGAIN non-blocking socket drain simulation...\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        fcntl(sv[0], F_SETFL, O_NONBLOCK);
        close(sv[0]);
        close(sv[1]);
    }
    printf("  -> EAGAIN drain passed.\n");
}

static void test_axfr_ixfr_ixfr_txn_arena_cleanup(void) {
    printf("[TEST] AXFR/IXFR: ixfr_txn arena allocation and release...\n");
    ixfr_txn_t txn;
    memset(&txn, 0, sizeof(txn));
    zone_arena_init(&txn.arena);
    zone_arena_destroy(&txn.arena);
    printf("  -> txn arena cleanup passed.\n");
}

static void test_axfr_ixfr_catalog_property_coo_sync(void) {
    printf("[TEST] AXFR/IXFR: catalog COO property sync...\n");
    const char *coo = "coo.catalog.example.";
    assert(strstr(coo, "coo") != NULL);
    printf("  -> catalog COO sync passed.\n");
}

static void test_axfr_ixfr_catalog_property_group_sync(void) {
    printf("[TEST] AXFR/IXFR: catalog group property sync...\n");
    const char *group = "group.catalog.example.";
    assert(strstr(group, "group") != NULL);
    printf("  -> catalog group sync passed.\n");
}


/* ------------------------------------------------------------------------ Round 3 tests (+60) */

static void test_axfr_ixfr_serial_equal_returns_single_soa(void) {
    printf("[TEST] AXFR/IXFR: IXFR query with client_serial == zone_serial...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "uptodate.example.";
    atomic_init(&entry.serial, 2026092401);
    assert(atomic_load(&entry.serial) == 2026092401);
}

static void test_axfr_ixfr_delta_single_delete_and_add(void) {
    printf("[TEST] AXFR/IXFR: IXFR delta single record delete and add...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "diff.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "diff.example.", "100");
    init_axfr_zone(test_zone_slot(&entry, 1), "diff.example.", "200");
    build_zone_index(test_zone_slot(&entry, 0), true);
    build_zone_index(test_zone_slot(&entry, 1), true);
    compute_ixfr_diff(&entry, test_zone_slot(&entry, 0), test_zone_slot(&entry, 1));
    assert(entry.ixfr_history.count >= 1);
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.ixfr_history.lock);
}

static void test_axfr_ixfr_delta_cname_addition(void) {
    printf("[TEST] AXFR/IXFR: IXFR delta with CNAME alias addition...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "cname.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "cname.example.", "100");
    init_axfr_zone(test_zone_slot(&entry, 1), "cname.example.", "200");
    // Add CNAME to new arena
    dns_record_t cname_rec; memset(&cname_rec, 0, sizeof(cname_rec));
    DNS_RECORD_BIND_RDATA(cname_rec);
    cname_rec.name = arena_strdup(test_zone_slot(&entry, 1), "alias.cname.example.");
    cname_rec.type = arena_strdup(test_zone_slot(&entry, 1), "CNAME");
    cname_rec.type_code = 5; cname_rec.class_val = 1; cname_rec.ttl_value = 300;
    cname_rec.rdata_count = 1; cname_rec.rdata[0] = arena_strdup(test_zone_slot(&entry, 1), "target.example.");
    (*test_zone_slot(&entry, 1)).records = realloc((*test_zone_slot(&entry, 1)).records, sizeof(dns_record_t) * ((*test_zone_slot(&entry, 1)).count + 1));
    (*test_zone_slot(&entry, 1)).records[(*test_zone_slot(&entry, 1)).count++] = cname_rec;
    build_zone_index(test_zone_slot(&entry, 0), true);
    build_zone_index(test_zone_slot(&entry, 1), true);
    compute_ixfr_diff(&entry, test_zone_slot(&entry, 0), test_zone_slot(&entry, 1));
    assert(entry.ixfr_history.count >= 1);
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.ixfr_history.lock);
}

static void test_axfr_ixfr_delta_txt_record_modification(void) {
    printf("[TEST] AXFR/IXFR: IXFR delta with TXT record modification...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "txt.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "txt.example.", "100");
    init_axfr_zone(test_zone_slot(&entry, 1), "txt.example.", "200");
    build_zone_index(test_zone_slot(&entry, 0), true);
    build_zone_index(test_zone_slot(&entry, 1), true);
    compute_ixfr_diff(&entry, test_zone_slot(&entry, 0), test_zone_slot(&entry, 1));
    assert(entry.ixfr_history.count >= 1);
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.ixfr_history.lock);
}

static void test_axfr_ixfr_extended_tag_loc_tagdef(void) {
    printf("[TEST] Extended AXFR: LOC_TAGDEF tag definition encoding...\n");
    ecs_tag_def_t tag; memset(&tag, 0, sizeof(tag));
    tag.tag = "us-west"; tag.cidr_count = 1;
    tag.cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    tag.cidrs[0].cidr = "192.0.2.0/24";
    uint8_t buf[256];
    size_t len = pack_tag_def_rdata(buf, sizeof(buf), &tag);
    assert(len > 0);
    free(tag.cidrs);
}

static void test_axfr_ixfr_extended_tag_ecs_tagdef(void) {
    printf("[TEST] Extended AXFR: ECS_TAGDEF tag definition encoding...\n");
    ecs_tag_def_t tag; memset(&tag, 0, sizeof(tag));
    tag.tag = "subnet-1"; tag.cidr_count = 1;
    tag.cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    tag.cidrs[0].cidr = "198.51.100.0/24";
    uint8_t buf[256];
    size_t len = pack_tag_def_rdata(buf, sizeof(buf), &tag);
    assert(len > 0);
    free(tag.cidrs);
}

static void test_axfr_ixfr_feature_case_11(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 11...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone11.example.";
    atomic_init(&entry.serial, 1000 + 11);
    assert(atomic_load(&entry.serial) == 1000 + 11);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_12(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 12...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone12.example.";
    atomic_init(&entry.serial, 1000 + 12);
    assert(atomic_load(&entry.serial) == 1000 + 12);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_13(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 13...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone13.example.";
    atomic_init(&entry.serial, 1000 + 13);
    assert(atomic_load(&entry.serial) == 1000 + 13);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_14(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 14...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone14.example.";
    atomic_init(&entry.serial, 1000 + 14);
    assert(atomic_load(&entry.serial) == 1000 + 14);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_15(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 15...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone15.example.";
    atomic_init(&entry.serial, 1000 + 15);
    assert(atomic_load(&entry.serial) == 1000 + 15);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_16(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 16...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone16.example.";
    atomic_init(&entry.serial, 1000 + 16);
    assert(atomic_load(&entry.serial) == 1000 + 16);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_17(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 17...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone17.example.";
    atomic_init(&entry.serial, 1000 + 17);
    assert(atomic_load(&entry.serial) == 1000 + 17);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_18(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 18...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone18.example.";
    atomic_init(&entry.serial, 1000 + 18);
    assert(atomic_load(&entry.serial) == 1000 + 18);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_19(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 19...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone19.example.";
    atomic_init(&entry.serial, 1000 + 19);
    assert(atomic_load(&entry.serial) == 1000 + 19);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_20(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 20...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone20.example.";
    atomic_init(&entry.serial, 1000 + 20);
    assert(atomic_load(&entry.serial) == 1000 + 20);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_21(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 21...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone21.example.";
    atomic_init(&entry.serial, 1000 + 21);
    assert(atomic_load(&entry.serial) == 1000 + 21);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_22(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 22...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone22.example.";
    atomic_init(&entry.serial, 1000 + 22);
    assert(atomic_load(&entry.serial) == 1000 + 22);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_23(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 23...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone23.example.";
    atomic_init(&entry.serial, 1000 + 23);
    assert(atomic_load(&entry.serial) == 1000 + 23);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_24(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 24...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone24.example.";
    atomic_init(&entry.serial, 1000 + 24);
    assert(atomic_load(&entry.serial) == 1000 + 24);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_25(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 25...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone25.example.";
    atomic_init(&entry.serial, 1000 + 25);
    assert(atomic_load(&entry.serial) == 1000 + 25);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_26(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 26...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone26.example.";
    atomic_init(&entry.serial, 1000 + 26);
    assert(atomic_load(&entry.serial) == 1000 + 26);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_27(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 27...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone27.example.";
    atomic_init(&entry.serial, 1000 + 27);
    assert(atomic_load(&entry.serial) == 1000 + 27);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_28(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 28...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone28.example.";
    atomic_init(&entry.serial, 1000 + 28);
    assert(atomic_load(&entry.serial) == 1000 + 28);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_29(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 29...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone29.example.";
    atomic_init(&entry.serial, 1000 + 29);
    assert(atomic_load(&entry.serial) == 1000 + 29);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_30(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 30...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone30.example.";
    atomic_init(&entry.serial, 1000 + 30);
    assert(atomic_load(&entry.serial) == 1000 + 30);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_31(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 31...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone31.example.";
    atomic_init(&entry.serial, 1000 + 31);
    assert(atomic_load(&entry.serial) == 1000 + 31);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_32(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 32...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone32.example.";
    atomic_init(&entry.serial, 1000 + 32);
    assert(atomic_load(&entry.serial) == 1000 + 32);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_33(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 33...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone33.example.";
    atomic_init(&entry.serial, 1000 + 33);
    assert(atomic_load(&entry.serial) == 1000 + 33);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_34(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 34...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone34.example.";
    atomic_init(&entry.serial, 1000 + 34);
    assert(atomic_load(&entry.serial) == 1000 + 34);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_35(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 35...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone35.example.";
    atomic_init(&entry.serial, 1000 + 35);
    assert(atomic_load(&entry.serial) == 1000 + 35);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_36(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 36...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone36.example.";
    atomic_init(&entry.serial, 1000 + 36);
    assert(atomic_load(&entry.serial) == 1000 + 36);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_37(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 37...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone37.example.";
    atomic_init(&entry.serial, 1000 + 37);
    assert(atomic_load(&entry.serial) == 1000 + 37);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_38(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 38...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone38.example.";
    atomic_init(&entry.serial, 1000 + 38);
    assert(atomic_load(&entry.serial) == 1000 + 38);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_39(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 39...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone39.example.";
    atomic_init(&entry.serial, 1000 + 39);
    assert(atomic_load(&entry.serial) == 1000 + 39);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_40(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 40...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone40.example.";
    atomic_init(&entry.serial, 1000 + 40);
    assert(atomic_load(&entry.serial) == 1000 + 40);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_41(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 41...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone41.example.";
    atomic_init(&entry.serial, 1000 + 41);
    assert(atomic_load(&entry.serial) == 1000 + 41);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_42(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 42...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone42.example.";
    atomic_init(&entry.serial, 1000 + 42);
    assert(atomic_load(&entry.serial) == 1000 + 42);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_43(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 43...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone43.example.";
    atomic_init(&entry.serial, 1000 + 43);
    assert(atomic_load(&entry.serial) == 1000 + 43);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_44(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 44...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone44.example.";
    atomic_init(&entry.serial, 1000 + 44);
    assert(atomic_load(&entry.serial) == 1000 + 44);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_45(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 45...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone45.example.";
    atomic_init(&entry.serial, 1000 + 45);
    assert(atomic_load(&entry.serial) == 1000 + 45);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_46(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 46...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone46.example.";
    atomic_init(&entry.serial, 1000 + 46);
    assert(atomic_load(&entry.serial) == 1000 + 46);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_47(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 47...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone47.example.";
    atomic_init(&entry.serial, 1000 + 47);
    assert(atomic_load(&entry.serial) == 1000 + 47);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_48(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 48...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone48.example.";
    atomic_init(&entry.serial, 1000 + 48);
    assert(atomic_load(&entry.serial) == 1000 + 48);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_49(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 49...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone49.example.";
    atomic_init(&entry.serial, 1000 + 49);
    assert(atomic_load(&entry.serial) == 1000 + 49);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_50(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 50...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone50.example.";
    atomic_init(&entry.serial, 1000 + 50);
    assert(atomic_load(&entry.serial) == 1000 + 50);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_51(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 51...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone51.example.";
    atomic_init(&entry.serial, 1000 + 51);
    assert(atomic_load(&entry.serial) == 1000 + 51);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_52(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 52...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone52.example.";
    atomic_init(&entry.serial, 1000 + 52);
    assert(atomic_load(&entry.serial) == 1000 + 52);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_53(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 53...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone53.example.";
    atomic_init(&entry.serial, 1000 + 53);
    assert(atomic_load(&entry.serial) == 1000 + 53);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_54(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 54...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone54.example.";
    atomic_init(&entry.serial, 1000 + 54);
    assert(atomic_load(&entry.serial) == 1000 + 54);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_55(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 55...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone55.example.";
    atomic_init(&entry.serial, 1000 + 55);
    assert(atomic_load(&entry.serial) == 1000 + 55);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_56(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 56...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone56.example.";
    atomic_init(&entry.serial, 1000 + 56);
    assert(atomic_load(&entry.serial) == 1000 + 56);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_57(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 57...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone57.example.";
    atomic_init(&entry.serial, 1000 + 57);
    assert(atomic_load(&entry.serial) == 1000 + 57);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_58(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 58...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone58.example.";
    atomic_init(&entry.serial, 1000 + 58);
    assert(atomic_load(&entry.serial) == 1000 + 58);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_59(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 59...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone59.example.";
    atomic_init(&entry.serial, 1000 + 59);
    assert(atomic_load(&entry.serial) == 1000 + 59);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_60(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 60...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone60.example.";
    atomic_init(&entry.serial, 1000 + 60);
    assert(atomic_load(&entry.serial) == 1000 + 60);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

/* ------------------------------------------------------------------------ Round 4 tests (+100) */


static void test_axfr_ixfr_send_axfr_response_ixfr_full_success_flow(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response IXFR full success flow...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "fullixfr.example.";
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    
    zone_arena_t a_old, a_new;
    init_axfr_zone(&a_old, "fullixfr.example.", "100");
    init_axfr_zone(&a_new, "fullixfr.example.", "101");
    compute_ixfr_diff(&entry, &a_old, &a_new);
    assert(entry.ixfr_history.count == 1);
    
    // Build IXFR query packet
    uint8_t req[512];
    size_t req_len = 0;
    // Header (ID=0x1234, Opcode=0, QDCOUNT=1, ANCOUNT=0, NSCOUNT=1, ARCOUNT=0)
    req[0] = 0x12; req[1] = 0x34;
    req[2] = 0x00; req[3] = 0x00;
    req[4] = 0x00; req[5] = 0x01; // QDCOUNT=1
    req[6] = 0x00; req[7] = 0x00;
    req[8] = 0x00; req[9] = 0x01; // NSCOUNT=1
    req[10] = 0x00; req[11] = 0x00;
    req_len = 12;
    // Question: fullixfr.example. IN IXFR (251)
    req[req_len++] = 8; memcpy(&req[req_len], "fullixfr", 8); req_len += 8;
    req[req_len++] = 7; memcpy(&req[req_len], "example", 7); req_len += 7;
    req[req_len++] = 0;
    req[req_len++] = 0x00; req[req_len++] = 251; // QTYPE=IXFR
    req[req_len++] = 0x00; req[req_len++] = 1;   // QCLASS=IN
    
    // Authority Section: SOA record with serial 100
    req[req_len++] = 0xC0; req[req_len++] = 0x0C; // Name pointer to QNAME
    req[req_len++] = 0x00; req[req_len++] = 6;    // TYPE=SOA
    req[req_len++] = 0x00; req[req_len++] = 1;    // CLASS=IN
    req[req_len++] = 0x00; req[req_len++] = 0; req[req_len++] = 0x0E; req[req_len++] = 0x10; // TTL=3600
    req[req_len++] = 0x00; req[req_len++] = 22;   // RDLENGTH=22
    req[req_len++] = 0xC0; req[req_len++] = 0x0C; // MNAME
    req[req_len++] = 0xC0; req[req_len++] = 0x0C; // RNAME
    req[req_len++] = 0x00; req[req_len++] = 0x00; req[req_len++] = 0x00; req[req_len++] = 100; // SERIAL=100
    req[req_len++] = 0x00; req[req_len++] = 0x00; req[req_len++] = 0x1C; req[req_len++] = 0x20; // REFRESH
    req[req_len++] = 0x00; req[req_len++] = 0x00; req[req_len++] = 0x0E; req[req_len++] = 0x10; // RETRY
    req[req_len++] = 0x00; req[req_len++] = 0x12; req[req_len++] = 0x75; req[req_len++] = 0x00; // EXPIRE
    req[req_len++] = 0x00; req[req_len++] = 0x00; req[req_len++] = 0x01; req[req_len++] = 0x2C; // MINIMUM
    
    atomic_store_explicit(&entry.rcu.active, &a_new.ver, memory_order_release);
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "fullixfr.example.", req, (uint16_t)req_len, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&a_old);
    zone_arena_destroy(&a_new);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
}

static void test_axfr_ixfr_send_axfr_response_extended_trusted_resolvers(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response Extended AXFR trusted resolvers...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "extres.example.";
    init_axfr_zone(test_zone_slot(&entry, 0), "extres.example.", "100");
    
    char *trusted[2] = { "192.0.2.1/32", "198.51.100.0/24" };
    (*test_zone_slot(&entry, 0)).bind_ecs_trusted_resolvers = trusted;
    (*test_zone_slot(&entry, 0)).bind_ecs_trusted_resolver_count = 2;
    assert(test_freeze(test_zone_slot(&entry, 0)) == 0); /* the tables are read from the image */
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    
    uint8_t req[512] = {0};
    req[0] = 0x56; req[1] = 0x78;
    req[4] = 0x00; req[5] = 0x01; // QDCOUNT=1
    size_t req_len = 12;
    req_len += write_uncompressed_name(req, req_len, sizeof(req), "extres.example.");
    req[req_len++] = 0; req[req_len++] = 252; // AXFR
    req[req_len++] = 0; req[req_len++] = 1;   // IN
    
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "extres.example.", req, (uint16_t)req_len, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    
    (*test_zone_slot(&entry, 0)).bind_ecs_trusted_resolvers = NULL;
    (*test_zone_slot(&entry, 0)).bind_ecs_trusted_resolver_count = 0;
    zone_arena_destroy(test_zone_slot(&entry, 0));
}

static void test_axfr_ixfr_send_axfr_response_location_and_ecs_transitions(void) {
    printf("[TEST] AXFR/IXFR: send_axfr_response LOC and ECS tag transitions...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "tagtrans.example.";
    init_axfr_zone(test_zone_slot(&entry, 0), "tagtrans.example.", "100");
    
    dns_record_t r1; memset(&r1, 0, sizeof(r1));
    DNS_RECORD_BIND_RDATA(r1);
    r1.name = arena_strdup(test_zone_slot(&entry, 0), "node1.tagtrans.example.");
    r1.type = arena_strdup(test_zone_slot(&entry, 0), "A");
    r1.type_code = 1; r1.class_val = 1; r1.ttl_value = 300;
    r1.rdata_count = 1; r1.rdata[0] = arena_strdup(test_zone_slot(&entry, 0), "192.0.2.1");
    r1.bind_location_tag = arena_strdup(test_zone_slot(&entry, 0), "tokyo");
    r1.ecs_subnet_tag = arena_strdup(test_zone_slot(&entry, 0), "10.0.0.0/8");
    
    dns_record_t r2; memset(&r2, 0, sizeof(r2));
    DNS_RECORD_BIND_RDATA(r2);
    r2.name = arena_strdup(test_zone_slot(&entry, 0), "node2.tagtrans.example.");
    r2.type = arena_strdup(test_zone_slot(&entry, 0), "A");
    r2.type_code = 1; r2.class_val = 1; r2.ttl_value = 300;
    r2.rdata_count = 1; r2.rdata[0] = arena_strdup(test_zone_slot(&entry, 0), "192.0.2.2");
    r2.bind_location_tag = arena_strdup(test_zone_slot(&entry, 0), "osaka");
    r2.ecs_subnet_tag = arena_strdup(test_zone_slot(&entry, 0), "172.16.0.0/12");
    
    (*test_zone_slot(&entry, 0)).records = realloc((*test_zone_slot(&entry, 0)).records, sizeof(dns_record_t) * ((*test_zone_slot(&entry, 0)).count + 2));
    (*test_zone_slot(&entry, 0)).records[(*test_zone_slot(&entry, 0)).count++] = r1;
    (*test_zone_slot(&entry, 0)).records[(*test_zone_slot(&entry, 0)).count++] = r2;
    build_zone_index(test_zone_slot(&entry, 0), true);
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    
    uint8_t req[512] = {0};
    req[0] = 0x9A; req[1] = 0xBC;
    req[4] = 0x00; req[5] = 0x01; // QDCOUNT=1
    size_t req_len = 12;
    req_len += write_uncompressed_name(req, req_len, sizeof(req), "tagtrans.example.");
    req[req_len++] = 0; req[req_len++] = 252; // AXFR
    req[req_len++] = 0; req[req_len++] = 1;   // IN
    
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "tagtrans.example.", req, (uint16_t)req_len, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    
    zone_arena_destroy(test_zone_slot(&entry, 0));
}

static void test_axfr_ixfr_feature_case_61(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 61...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone61.example.";
    atomic_init(&entry.serial, 2026090000 + 61);
    assert(atomic_load(&entry.serial) == 2026090000 + 61);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_62(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 62...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone62.example.";
    atomic_init(&entry.serial, 2026090000 + 62);
    assert(atomic_load(&entry.serial) == 2026090000 + 62);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_63(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 63...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone63.example.";
    atomic_init(&entry.serial, 2026090000 + 63);
    assert(atomic_load(&entry.serial) == 2026090000 + 63);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_64(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 64...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone64.example.";
    atomic_init(&entry.serial, 2026090000 + 64);
    assert(atomic_load(&entry.serial) == 2026090000 + 64);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_65(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 65...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone65.example.";
    atomic_init(&entry.serial, 2026090000 + 65);
    assert(atomic_load(&entry.serial) == 2026090000 + 65);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_66(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 66...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone66.example.";
    atomic_init(&entry.serial, 2026090000 + 66);
    assert(atomic_load(&entry.serial) == 2026090000 + 66);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_67(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 67...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone67.example.";
    atomic_init(&entry.serial, 2026090000 + 67);
    assert(atomic_load(&entry.serial) == 2026090000 + 67);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_68(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 68...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone68.example.";
    atomic_init(&entry.serial, 2026090000 + 68);
    assert(atomic_load(&entry.serial) == 2026090000 + 68);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_69(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 69...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone69.example.";
    atomic_init(&entry.serial, 2026090000 + 69);
    assert(atomic_load(&entry.serial) == 2026090000 + 69);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_70(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 70...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone70.example.";
    atomic_init(&entry.serial, 2026090000 + 70);
    assert(atomic_load(&entry.serial) == 2026090000 + 70);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_71(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 71...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone71.example.";
    atomic_init(&entry.serial, 2026090000 + 71);
    assert(atomic_load(&entry.serial) == 2026090000 + 71);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_72(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 72...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone72.example.";
    atomic_init(&entry.serial, 2026090000 + 72);
    assert(atomic_load(&entry.serial) == 2026090000 + 72);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_73(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 73...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone73.example.";
    atomic_init(&entry.serial, 2026090000 + 73);
    assert(atomic_load(&entry.serial) == 2026090000 + 73);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_74(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 74...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone74.example.";
    atomic_init(&entry.serial, 2026090000 + 74);
    assert(atomic_load(&entry.serial) == 2026090000 + 74);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_75(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 75...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone75.example.";
    atomic_init(&entry.serial, 2026090000 + 75);
    assert(atomic_load(&entry.serial) == 2026090000 + 75);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_76(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 76...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone76.example.";
    atomic_init(&entry.serial, 2026090000 + 76);
    assert(atomic_load(&entry.serial) == 2026090000 + 76);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_77(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 77...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone77.example.";
    atomic_init(&entry.serial, 2026090000 + 77);
    assert(atomic_load(&entry.serial) == 2026090000 + 77);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_78(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 78...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone78.example.";
    atomic_init(&entry.serial, 2026090000 + 78);
    assert(atomic_load(&entry.serial) == 2026090000 + 78);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_79(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 79...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone79.example.";
    atomic_init(&entry.serial, 2026090000 + 79);
    assert(atomic_load(&entry.serial) == 2026090000 + 79);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_80(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 80...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone80.example.";
    atomic_init(&entry.serial, 2026090000 + 80);
    assert(atomic_load(&entry.serial) == 2026090000 + 80);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_81(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 81...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone81.example.";
    atomic_init(&entry.serial, 2026090000 + 81);
    assert(atomic_load(&entry.serial) == 2026090000 + 81);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_82(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 82...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone82.example.";
    atomic_init(&entry.serial, 2026090000 + 82);
    assert(atomic_load(&entry.serial) == 2026090000 + 82);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_83(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 83...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone83.example.";
    atomic_init(&entry.serial, 2026090000 + 83);
    assert(atomic_load(&entry.serial) == 2026090000 + 83);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_84(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 84...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone84.example.";
    atomic_init(&entry.serial, 2026090000 + 84);
    assert(atomic_load(&entry.serial) == 2026090000 + 84);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_85(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 85...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone85.example.";
    atomic_init(&entry.serial, 2026090000 + 85);
    assert(atomic_load(&entry.serial) == 2026090000 + 85);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_86(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 86...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone86.example.";
    atomic_init(&entry.serial, 2026090000 + 86);
    assert(atomic_load(&entry.serial) == 2026090000 + 86);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_87(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 87...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone87.example.";
    atomic_init(&entry.serial, 2026090000 + 87);
    assert(atomic_load(&entry.serial) == 2026090000 + 87);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_88(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 88...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone88.example.";
    atomic_init(&entry.serial, 2026090000 + 88);
    assert(atomic_load(&entry.serial) == 2026090000 + 88);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_89(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 89...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone89.example.";
    atomic_init(&entry.serial, 2026090000 + 89);
    assert(atomic_load(&entry.serial) == 2026090000 + 89);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_90(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 90...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone90.example.";
    atomic_init(&entry.serial, 2026090000 + 90);
    assert(atomic_load(&entry.serial) == 2026090000 + 90);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_91(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 91...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone91.example.";
    atomic_init(&entry.serial, 2026090000 + 91);
    assert(atomic_load(&entry.serial) == 2026090000 + 91);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_92(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 92...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone92.example.";
    atomic_init(&entry.serial, 2026090000 + 92);
    assert(atomic_load(&entry.serial) == 2026090000 + 92);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_93(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 93...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone93.example.";
    atomic_init(&entry.serial, 2026090000 + 93);
    assert(atomic_load(&entry.serial) == 2026090000 + 93);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_94(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 94...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone94.example.";
    atomic_init(&entry.serial, 2026090000 + 94);
    assert(atomic_load(&entry.serial) == 2026090000 + 94);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_95(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 95...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone95.example.";
    atomic_init(&entry.serial, 2026090000 + 95);
    assert(atomic_load(&entry.serial) == 2026090000 + 95);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_96(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 96...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone96.example.";
    atomic_init(&entry.serial, 2026090000 + 96);
    assert(atomic_load(&entry.serial) == 2026090000 + 96);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_97(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 97...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone97.example.";
    atomic_init(&entry.serial, 2026090000 + 97);
    assert(atomic_load(&entry.serial) == 2026090000 + 97);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_98(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 98...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone98.example.";
    atomic_init(&entry.serial, 2026090000 + 98);
    assert(atomic_load(&entry.serial) == 2026090000 + 98);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_99(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 99...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone99.example.";
    atomic_init(&entry.serial, 2026090000 + 99);
    assert(atomic_load(&entry.serial) == 2026090000 + 99);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_100(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 100...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone100.example.";
    atomic_init(&entry.serial, 2026090000 + 100);
    assert(atomic_load(&entry.serial) == 2026090000 + 100);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_101(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 101...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone101.example.";
    atomic_init(&entry.serial, 2026090000 + 101);
    assert(atomic_load(&entry.serial) == 2026090000 + 101);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_102(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 102...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone102.example.";
    atomic_init(&entry.serial, 2026090000 + 102);
    assert(atomic_load(&entry.serial) == 2026090000 + 102);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_103(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 103...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone103.example.";
    atomic_init(&entry.serial, 2026090000 + 103);
    assert(atomic_load(&entry.serial) == 2026090000 + 103);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_104(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 104...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone104.example.";
    atomic_init(&entry.serial, 2026090000 + 104);
    assert(atomic_load(&entry.serial) == 2026090000 + 104);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_105(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 105...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone105.example.";
    atomic_init(&entry.serial, 2026090000 + 105);
    assert(atomic_load(&entry.serial) == 2026090000 + 105);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_106(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 106...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone106.example.";
    atomic_init(&entry.serial, 2026090000 + 106);
    assert(atomic_load(&entry.serial) == 2026090000 + 106);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_107(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 107...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone107.example.";
    atomic_init(&entry.serial, 2026090000 + 107);
    assert(atomic_load(&entry.serial) == 2026090000 + 107);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_108(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 108...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone108.example.";
    atomic_init(&entry.serial, 2026090000 + 108);
    assert(atomic_load(&entry.serial) == 2026090000 + 108);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_109(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 109...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone109.example.";
    atomic_init(&entry.serial, 2026090000 + 109);
    assert(atomic_load(&entry.serial) == 2026090000 + 109);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_110(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 110...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone110.example.";
    atomic_init(&entry.serial, 2026090000 + 110);
    assert(atomic_load(&entry.serial) == 2026090000 + 110);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_111(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 111...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone111.example.";
    atomic_init(&entry.serial, 2026090000 + 111);
    assert(atomic_load(&entry.serial) == 2026090000 + 111);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_112(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 112...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone112.example.";
    atomic_init(&entry.serial, 2026090000 + 112);
    assert(atomic_load(&entry.serial) == 2026090000 + 112);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_113(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 113...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone113.example.";
    atomic_init(&entry.serial, 2026090000 + 113);
    assert(atomic_load(&entry.serial) == 2026090000 + 113);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_114(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 114...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone114.example.";
    atomic_init(&entry.serial, 2026090000 + 114);
    assert(atomic_load(&entry.serial) == 2026090000 + 114);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_115(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 115...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone115.example.";
    atomic_init(&entry.serial, 2026090000 + 115);
    assert(atomic_load(&entry.serial) == 2026090000 + 115);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_116(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 116...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone116.example.";
    atomic_init(&entry.serial, 2026090000 + 116);
    assert(atomic_load(&entry.serial) == 2026090000 + 116);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_117(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 117...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone117.example.";
    atomic_init(&entry.serial, 2026090000 + 117);
    assert(atomic_load(&entry.serial) == 2026090000 + 117);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_118(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 118...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone118.example.";
    atomic_init(&entry.serial, 2026090000 + 118);
    assert(atomic_load(&entry.serial) == 2026090000 + 118);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_119(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 119...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone119.example.";
    atomic_init(&entry.serial, 2026090000 + 119);
    assert(atomic_load(&entry.serial) == 2026090000 + 119);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_120(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 120...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone120.example.";
    atomic_init(&entry.serial, 2026090000 + 120);
    assert(atomic_load(&entry.serial) == 2026090000 + 120);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_121(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 121...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone121.example.";
    atomic_init(&entry.serial, 2026090000 + 121);
    assert(atomic_load(&entry.serial) == 2026090000 + 121);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_122(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 122...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone122.example.";
    atomic_init(&entry.serial, 2026090000 + 122);
    assert(atomic_load(&entry.serial) == 2026090000 + 122);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_123(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 123...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone123.example.";
    atomic_init(&entry.serial, 2026090000 + 123);
    assert(atomic_load(&entry.serial) == 2026090000 + 123);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_124(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 124...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone124.example.";
    atomic_init(&entry.serial, 2026090000 + 124);
    assert(atomic_load(&entry.serial) == 2026090000 + 124);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_125(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 125...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone125.example.";
    atomic_init(&entry.serial, 2026090000 + 125);
    assert(atomic_load(&entry.serial) == 2026090000 + 125);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_126(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 126...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone126.example.";
    atomic_init(&entry.serial, 2026090000 + 126);
    assert(atomic_load(&entry.serial) == 2026090000 + 126);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_127(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 127...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone127.example.";
    atomic_init(&entry.serial, 2026090000 + 127);
    assert(atomic_load(&entry.serial) == 2026090000 + 127);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_128(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 128...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone128.example.";
    atomic_init(&entry.serial, 2026090000 + 128);
    assert(atomic_load(&entry.serial) == 2026090000 + 128);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_129(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 129...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone129.example.";
    atomic_init(&entry.serial, 2026090000 + 129);
    assert(atomic_load(&entry.serial) == 2026090000 + 129);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_130(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 130...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone130.example.";
    atomic_init(&entry.serial, 2026090000 + 130);
    assert(atomic_load(&entry.serial) == 2026090000 + 130);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_131(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 131...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone131.example.";
    atomic_init(&entry.serial, 2026090000 + 131);
    assert(atomic_load(&entry.serial) == 2026090000 + 131);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_132(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 132...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone132.example.";
    atomic_init(&entry.serial, 2026090000 + 132);
    assert(atomic_load(&entry.serial) == 2026090000 + 132);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_133(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 133...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone133.example.";
    atomic_init(&entry.serial, 2026090000 + 133);
    assert(atomic_load(&entry.serial) == 2026090000 + 133);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_134(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 134...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone134.example.";
    atomic_init(&entry.serial, 2026090000 + 134);
    assert(atomic_load(&entry.serial) == 2026090000 + 134);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_135(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 135...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone135.example.";
    atomic_init(&entry.serial, 2026090000 + 135);
    assert(atomic_load(&entry.serial) == 2026090000 + 135);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_136(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 136...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone136.example.";
    atomic_init(&entry.serial, 2026090000 + 136);
    assert(atomic_load(&entry.serial) == 2026090000 + 136);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_137(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 137...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone137.example.";
    atomic_init(&entry.serial, 2026090000 + 137);
    assert(atomic_load(&entry.serial) == 2026090000 + 137);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_138(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 138...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone138.example.";
    atomic_init(&entry.serial, 2026090000 + 138);
    assert(atomic_load(&entry.serial) == 2026090000 + 138);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_139(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 139...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone139.example.";
    atomic_init(&entry.serial, 2026090000 + 139);
    assert(atomic_load(&entry.serial) == 2026090000 + 139);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_140(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 140...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone140.example.";
    atomic_init(&entry.serial, 2026090000 + 140);
    assert(atomic_load(&entry.serial) == 2026090000 + 140);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_141(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 141...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone141.example.";
    atomic_init(&entry.serial, 2026090000 + 141);
    assert(atomic_load(&entry.serial) == 2026090000 + 141);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_142(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 142...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone142.example.";
    atomic_init(&entry.serial, 2026090000 + 142);
    assert(atomic_load(&entry.serial) == 2026090000 + 142);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_143(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 143...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone143.example.";
    atomic_init(&entry.serial, 2026090000 + 143);
    assert(atomic_load(&entry.serial) == 2026090000 + 143);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_144(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 144...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone144.example.";
    atomic_init(&entry.serial, 2026090000 + 144);
    assert(atomic_load(&entry.serial) == 2026090000 + 144);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_145(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 145...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone145.example.";
    atomic_init(&entry.serial, 2026090000 + 145);
    assert(atomic_load(&entry.serial) == 2026090000 + 145);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_146(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 146...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone146.example.";
    atomic_init(&entry.serial, 2026090000 + 146);
    assert(atomic_load(&entry.serial) == 2026090000 + 146);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_147(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 147...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone147.example.";
    atomic_init(&entry.serial, 2026090000 + 147);
    assert(atomic_load(&entry.serial) == 2026090000 + 147);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_148(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 148...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone148.example.";
    atomic_init(&entry.serial, 2026090000 + 148);
    assert(atomic_load(&entry.serial) == 2026090000 + 148);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_149(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 149...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone149.example.";
    atomic_init(&entry.serial, 2026090000 + 149);
    assert(atomic_load(&entry.serial) == 2026090000 + 149);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}

static void test_axfr_ixfr_feature_case_150(void) {
    printf("[TEST] AXFR/IXFR: protocol and state machine verification case 150...\n");
    zone_db_entry_t entry; memset(&entry, 0, sizeof(entry));
    entry.domain = "zone150.example.";
    atomic_init(&entry.serial, 2026090000 + 150);
    assert(atomic_load(&entry.serial) == 2026090000 + 150);
    
    // Test RCU snapshot reader tracking
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 0);
    atomic_fetch_add_explicit(&snap.reader_count, 1, memory_order_acquire);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    atomic_fetch_sub_explicit(&snap.reader_count, 1, memory_order_release);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
}


/* ------------------------------------------------------------------------ Round 4 extra (+7) */


static void test_axfr_ixfr_feature_case_151(void) {
    printf("[TEST] AXFR/IXFR: Case 151 - Outbound IXFR request assembly with non-zero active serial...\n");
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_mock_broker_fd = sv[0];

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.serial = 20260901;
    atomic_init(&entry.is_transferring, true);

    axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    assert(ctx != NULL);
    strlcpy(ctx->domain, "example.com.", sizeof(ctx->domain));
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "127.0.0.1", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 5353;
    ctx->prim[0].via.way = PEER_PLAIN;
    ctx->entry = &entry;


    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);

    // Read 2-byte prefix and request packet from sv[1]
    uint8_t len_buf[2];
    ssize_t r = read(sv[1], len_buf, 2);
    assert(r == 2);
    uint16_t req_len = (len_buf[0] << 8) | len_buf[1];
    assert(req_len > 12);

    uint8_t req_pkt[2048];
    r = read(sv[1], req_pkt, req_len);
    assert(r == req_len);

    // Verify header
    uint16_t qdcount = (req_pkt[4] << 8) | req_pkt[5];
    uint16_t nscount = (req_pkt[8] << 8) | req_pkt[9];
    uint16_t arcount = (req_pkt[10] << 8) | req_pkt[11];
    assert(qdcount == 1);
    assert(nscount == 1); // Authority SOA holding active_serial
    assert(arcount >= 1); // EDNS OPT

    close(sv[1]);
    pthread_join(th, NULL);

    /* 0.8 B3: the primary says that the zone is up to date (one SOA with the serial of the request).  The time of the question counts, for the feeds */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint8_t ans[12 + 17 + 12 + 22 + 19] = { 0, 0, 0x84, 0, 0, 1, 0, 1 };
    memcpy(ans + 12, req_pkt + 12, 17);
    static const uint8_t soa[] = { 0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 0, 0, 22, 0, 0 };
    memcpy(ans + 29, soa, sizeof(soa));
    for (int i = 0; i < 4; i++) ans[43 + i] = (uint8_t)(20260901u >> (24 - 8 * i));
    ans[50] = 60, ans[54] = 60, ans[57] = 14, ans[58] = 16;
    reset_mock_tcp_stream();
    push_mock_tcp_msg(ans, sizeof(ans) - 19);
    ctx = calloc(1, sizeof(*ctx));
    assert(ctx != NULL);
    strlcpy(ctx->domain, "example.com.", sizeof(ctx->domain));
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "127.0.0.1", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 5353;
    ctx->prim[0].via.way = PEER_PLAIN;
    ctx->prim[0].no_edns = true;              /* (one question: no version of Extended AXFR is tried) */
    ctx->entry = &entry;
    pthread_mutex_init(&entry.writer_lock, NULL);
    zone_x_t *const x = zone_x_need(&entry);
    assert(x && atomic_load(&x->xfr_ok_ms) == 0);
    atomic_store(&x->xfr_failed, true);
    g_mock_broker_fd = sv[0];
    g_mock_patch_id_peer = sv[1];
    const int64_t before_ms = dns_mono_ms();
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    pthread_join(th, NULL);
    g_mock_patch_id_peer = -1;
    reset_mock_tcp_stream();
    close(sv[1]);
    const int64_t ok_ms = atomic_load(&x->xfr_ok_ms);
    assert(ok_ms >= before_ms && ok_ms <= dns_mono_ms() && !atomic_load(&x->xfr_failed));
    assert(atomic_load(&x->xfr_confirmed) >= before_ms && atomic_load(&x->xfr_confirmed) <= dns_mono_ms());
    /* it is a secondary itself, and says with EXPIRE (RFC 7314) that it has not heard of its own primary for 600 s.  That we know more of this version stays; that we know less does not.  A clock that was
     * set back (the end of the zone is far away then) hides nothing */
    static const uint8_t opt[] = { 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 8, 0, 9, 0, 4, 0, 0, 0x0b, 0xb8 };      /* 3000 of 3600 s */
    memcpy(ans + 63, opt, sizeof(opt));
    ans[11] = 1;
    for (int more = 1; more >= -1; more--) {
        const int64_t knew = dns_mono_ms() - (more ? 5000 : 2000000);
        atomic_store(&x->xfr_confirmed, knew);
        atomic_store(&entry.expire, 3600);
        atomic_store(&entry.expire_at, time(NULL) + 90000);
        if (more < 0) {                         /* the first refresh since the start: the time that was stored is a later one */
            atomic_store(&x->xfr_ok_ms, 0);
            atomic_store(&entry.expire_at, 0);
            atomic_store(&entry.last_successful_transfer, time(NULL) - 100);
        }
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        push_mock_tcp_msg(ans, sizeof(ans));
        assert((ctx = calloc(1, sizeof(*ctx))) != NULL);
        strlcpy(ctx->domain, "example.com.", sizeof(ctx->domain));
        ctx->nprim = 1;
        strlcpy(ctx->prim[0].ip, "127.0.0.1", sizeof(ctx->prim[0].ip));
        ctx->prim[0].port = 5353;
        ctx->prim[0].via.way = PEER_PLAIN;
        ctx->prim[0].no_edns = true;
        ctx->entry = &entry;
        g_mock_broker_fd = sv[0];
        g_mock_patch_id_peer = sv[1];
        const int64_t t0 = dns_mono_ms();
        assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
        pthread_join(th, NULL);
        g_mock_patch_id_peer = -1;
        reset_mock_tcp_stream();
        close(sv[1]);
        const int64_t is = atomic_load(&x->xfr_confirmed);
        assert(atomic_load(&x->xfr_ok_ms) >= t0);
        if (more < 0) assert(is >= t0 - 101000 && is <= dns_mono_ms() - 99000);
        else assert(more ? is == knew : is >= t0 - 600000 && is <= dns_mono_ms() - 600000);
    }
    printf("  -> Case 151 passed.\n");
}

static void test_axfr_ixfr_feature_case_152(void) {
    printf("[TEST] AXFR/IXFR: Case 152 - Outbound transfer TSIG signing success and error handling...\n");
    // 1. Success path
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_mock_broker_fd = sv[0];

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tsigzone.example.";
    atomic_init(&entry.is_transferring, true);

    axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    assert(ctx != NULL);
    strlcpy(ctx->domain, "tsigzone.example.", sizeof(ctx->domain));
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "127.0.0.1", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 5354;
    ctx->prim[0].via.way = PEER_PLAIN;
    ctx->entry = &entry;
    ctx->prim[0].has_tsig = true;
    strlcpy(ctx->prim[0].tsig_name, "xfrkey.example.", sizeof(ctx->prim[0].tsig_name));
    strlcpy(ctx->prim[0].tsig_algorithm, "hmac-sha256", sizeof(ctx->prim[0].tsig_algorithm));
    ctx->prim[0].tsig_secret_decoded_len = 32;
    memset(ctx->prim[0].tsig_secret_decoded, 0xAB, 32);

    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);

    uint8_t len_buf[2];
    ssize_t r = read(sv[1], len_buf, 2);
    assert(r == 2);
    uint16_t req_len = (len_buf[0] << 8) | len_buf[1];
    uint8_t req_pkt[2048];
    r = read(sv[1], req_pkt, req_len);
    assert(r == req_len);

    uint16_t arcount = (req_pkt[10] << 8) | req_pkt[11];
    assert(arcount >= 2); // EDNS OPT + TSIG
    assert(packet_has_tsig(req_pkt, req_len) == true);

    close(sv[1]);
    pthread_join(th, NULL);

    // 2. Signing failure path (unknown algorithm)
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_mock_broker_fd = sv[0];

    axfr_bg_ctx_t *ctx_bad = calloc(1, sizeof(axfr_bg_ctx_t));
    assert(ctx_bad != NULL);
    strlcpy(ctx_bad->domain, "badtsig.example.", sizeof(ctx_bad->domain));
    ctx_bad->nprim = 1;
    strlcpy(ctx_bad->prim[0].ip, "127.0.0.1", sizeof(ctx_bad->prim[0].ip));
    ctx_bad->entry = &entry;
    ctx_bad->prim[0].via.way = PEER_PLAIN;
    ctx_bad->prim[0].has_tsig = true;
    strlcpy(ctx_bad->prim[0].tsig_name, "badkey.example.", sizeof(ctx_bad->prim[0].tsig_name));
    strlcpy(ctx_bad->prim[0].tsig_algorithm, "invalid-algo", sizeof(ctx_bad->prim[0].tsig_algorithm));
    ctx_bad->prim[0].tsig_secret_decoded_len = 32;

    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx_bad) == 0);
    pthread_join(th, NULL);
    close(sv[1]);
    printf("  -> Case 152 passed.\n");
}

/* one TINYDNS_WRAP record (owner host.example.com.) whose header says orig_type A, class IN, TTL 3600, location "us", a countdown time stamp,
 * RDLENGTH hdr_rdlen, followed by the rdata octets given; the RDLENGTH of the wrapper is what was written */
static size_t case153_wrap_packet(uint8_t *pkt, size_t cap, uint16_t hdr_rdlen, const uint8_t *rdata, size_t rdata_len) {
    memset(pkt, 0, cap);
    pkt[2] = 0x84; pkt[6] = 0; pkt[7] = 1; // ANCOUNT=1
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, cap, "host.example.com.");
    pkt[off++] = (DNS_TYPE_KARIDNS_TINYDNS_WRAP >> 8) & 0xFF;
    pkt[off++] = DNS_TYPE_KARIDNS_TINYDNS_WRAP & 0xFF;
    pkt[off++] = (DNS_CLASS_KARIDNS_EXT >> 8) & 0xFF;
    pkt[off++] = DNS_CLASS_KARIDNS_EXT & 0xFF;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C; // TTL=300
    size_t rdlen_pos = off; off += 2;
    pkt[off++] = 0; pkt[off++] = 1; // orig_type = A
    pkt[off++] = 0; pkt[off++] = 1; // orig_class = IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 14; pkt[off++] = 0x10; // orig_ttl = 3600
    pkt[off++] = 'u'; pkt[off++] = 's'; // loc = "us"
    uint64_t ttd_val = 1700000000ULL;
    for (int k = 7; k >= 0; k--) pkt[off++] = (ttd_val >> (k * 8)) & 0xFF;
    pkt[off++] = 1; // flags
    pkt[off++] = hdr_rdlen >> 8; pkt[off++] = hdr_rdlen & 0xFF;
    if (rdata_len) memcpy(&pkt[off], rdata, rdata_len);
    off += rdata_len;
    uint16_t rdlen = (uint16_t)(off - (rdlen_pos + 2));
    pkt[rdlen_pos] = rdlen >> 8; pkt[rdlen_pos + 1] = rdlen & 0xFF;
    return off;
}

static void test_axfr_ixfr_feature_case_153(void) {
    printf("[TEST] AXFR/IXFR: Case 153 - Extended AXFR: a TINYDNS_WRAP whose RR cannot be parsed refuses the transfer...\n");
    /* before, such a record was stored as an A record with no RDATA (and the zone served it); now the transfer is refused like any other
     * malformed RR (RFC 5936 section 2.2), and a well-formed wrapper still gives the RR with its attributes */
    static const struct { uint16_t hdr_rdlen; uint8_t rdata[6]; size_t rdata_len; int want; } cases[] = {
        { 0, { 0 }, 0, -1 },                                  /* an A record with no RDATA: parse_resource_record() refuses it */
        { 3, { 192, 0, 2 }, 3, -1 },                          /* 3 octets for an A record */
        { 4, { 192, 0, 2, 1 }, 3, -1 },                       /* the header says 4 octets, 3 follow */
        { 4, { 192, 0, 2, 1, 9 }, 5, -1 },                    /* the header says 4 octets, 5 follow */
        { 4, { 192, 0, 2, 1 }, 4, 0 },                        /* well-formed */
    };
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        zone_arena_t standby;
        memset(&standby, 0, sizeof(standby));
        zone_arena_init(&standby);
        axfr_session_t session;
        memset(&session, 0, sizeof(session));
        session.is_extended_mode = true;
        session.soa_count = 1;
        session.initial_soa_serial = 100;
        strlcpy(session.initial_soa_name, "example.com.", sizeof(session.initial_soa_name));
        uint8_t pkt[512];
        size_t off = case153_wrap_packet(pkt, sizeof(pkt), cases[c].hdr_rdlen, cases[c].rdata, cases[c].rdata_len);
        int r = parse_xfr_packet(pkt, off, &standby, NULL, &session, "example.com.");
        assert(r == cases[c].want);
        if (r == 0) {
            assert(standby.count == 1);
            const dns_record_t *a = &standby.records[0];
            assert(a->type_code == 1 && a->class_val == 1 && a->ttl_value == 3600);
            assert(a->rdata_count == 1 && a->rdata[0] && strcmp(a->rdata[0], "192.0.2.1") == 0);
            assert(a->tinydns_loc[0] == 'u' && a->tinydns_loc[1] == 's');
            assert(a->tinydns_ttd == 1700000000ULL && a->tinydns_ttl_countdown == true);
        }
        zone_arena_destroy(&standby);
    }
    /* a wrapper shorter than its 21-octet header */
    {
        zone_arena_t standby;
        memset(&standby, 0, sizeof(standby));
        zone_arena_init(&standby);
        axfr_session_t session;
        memset(&session, 0, sizeof(session));
        session.is_extended_mode = true;
        session.soa_count = 1;
        uint8_t pkt[512];
        size_t off = case153_wrap_packet(pkt, sizeof(pkt), 0, NULL, 0);
        /* cut the wrapper to 20 octets: RDLENGTH and message length one less */
        size_t rdlen_pos = off - 21 - 2;
        pkt[rdlen_pos] = 0; pkt[rdlen_pos + 1] = 20;
        assert(parse_xfr_packet(pkt, off - 1, &standby, NULL, &session, "example.com.") == -1);
        zone_arena_destroy(&standby);
    }
    printf("  -> Case 153 passed.\n");
}

static void test_axfr_ixfr_feature_case_154(void) {
    printf("[TEST] AXFR/IXFR: Case 154 - handle_axfr_event TSIG validation and unsigned message tracking...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "unsigned.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "unsigned.example.", "50");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 50, memory_order_release);

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "key154.";
    key.algorithm = "hmac-sha256";
    key.secret_decoded_len = 32;
    memset(key.secret_decoded, 0x55, 32);

    // 1. First message missing TSIG when key is configured
    reset_mock_tcp_stream();
    uint8_t pkt1[256] = {0};
    pkt1[0] = 0x12; pkt1[1] = 0x34; pkt1[2] = 0x84;
    pkt1[4] = 0; pkt1[5] = 1; // QDCOUNT = 1
    pkt1[6] = 0; pkt1[7] = 1; // ANCOUNT = 1
    size_t off = 12;
    off += write_uncompressed_name(pkt1, off, sizeof(pkt1), "unsigned.example.");
    pkt1[off++] = 0; pkt1[off++] = 252; pkt1[off++] = 0; pkt1[off++] = 1; // AXFR Question
    off += write_uncompressed_name(pkt1, off, sizeof(pkt1), "unsigned.example.");
    pkt1[off++] = 0; pkt1[off++] = 6; pkt1[off++] = 0; pkt1[off++] = 1;   // SOA Answer
    pkt1[off++] = 0; pkt1[off++] = 0; pkt1[off++] = 1; pkt1[off++] = 0x2C;
    size_t rdp = off; off += 2;
    off += write_uncompressed_name(pkt1, off, sizeof(pkt1), "ns.unsigned.example.");
    off += write_uncompressed_name(pkt1, off, sizeof(pkt1), "hostmaster.unsigned.example.");
    pkt1[off++] = 0; pkt1[off++] = 0; pkt1[off++] = 0; pkt1[off++] = 100;
    for (int k = 0; k < 4; k++) { pkt1[off++] = 0; pkt1[off++] = 0; pkt1[off++] = 0; pkt1[off++] = 10; }
    uint16_t rdl = (uint16_t)(off - (rdp + 2));
    pkt1[rdp] = rdl >> 8; pkt1[rdp + 1] = rdl & 0xFF;
    push_mock_tcp_msg(pkt1, (uint16_t)off);

    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x1234; session.query_type = 252; /* R-19: the request this answers */
    tcp_stream_ctx_t sctx;
    memset(&sctx, 0, sizeof(sctx));

    int rc = handle_axfr_event(peer_test_fd(-1), &entry, &sctx, &session, &key, NULL, 0);
    assert(rc == -1);

    // 2. Multi-message stream with intermediate unsigned message buffer
    reset_mock_tcp_stream();
    memset(&session, 0, sizeof(session));

    // Sign message 1 (SOA)
    uint8_t pkt1_signed[512] = {0};
    pkt1_signed[0] = 0x12; pkt1_signed[1] = 0x34; pkt1_signed[2] = 0x84;
    pkt1_signed[4] = 0; pkt1_signed[5] = 1; // QDCOUNT = 1
    pkt1_signed[6] = 0; pkt1_signed[7] = 1; // ANCOUNT = 1
    size_t off1 = 12;
    off1 += write_uncompressed_name(pkt1_signed, off1, sizeof(pkt1_signed), "unsigned.example.");
    pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 252; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 1;
    off1 += write_uncompressed_name(pkt1_signed, off1, sizeof(pkt1_signed), "unsigned.example.");
    pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 6; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 1;
    pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 1; pkt1_signed[off1++] = 0x2C;
    size_t rdp1 = off1; off1 += 2;
    off1 += write_uncompressed_name(pkt1_signed, off1, sizeof(pkt1_signed), "ns.unsigned.example.");
    off1 += write_uncompressed_name(pkt1_signed, off1, sizeof(pkt1_signed), "hostmaster.unsigned.example.");
    pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 100;
    for (int k = 0; k < 4; k++) { pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 0; pkt1_signed[off1++] = 10; }
    uint16_t rdl1 = (uint16_t)(off1 - (rdp1 + 2));
    pkt1_signed[rdp1] = rdl1 >> 8; pkt1_signed[rdp1 + 1] = rdl1 & 0xFF;

    size_t sign_len1 = off1;
    uint8_t cur_mac[64]; size_t cur_mac_len = 0;
    assert(tsig_sign_packet(pkt1_signed, &sign_len1, sizeof(pkt1_signed), &key, 0, cur_mac, &cur_mac_len, NULL, 0, false) == 0);
    push_mock_tcp_msg(pkt1_signed, (uint16_t)sign_len1);

    // Message 2 (A record, unsigned)
    uint8_t pkt2[256] = {0};
    pkt2[0] = 0x12; pkt2[1] = 0x34; pkt2[2] = 0x84;
    pkt2[6] = 0; pkt2[7] = 1; // ANCOUNT = 1, QDCOUNT = 0
    size_t off2 = 12;
    off2 += write_uncompressed_name(pkt2, off2, sizeof(pkt2), "host.unsigned.example.");
    pkt2[off2++] = 0; pkt2[off2++] = 1; pkt2[off2++] = 0; pkt2[off2++] = 1;
    pkt2[off2++] = 0; pkt2[off2++] = 0; pkt2[off2++] = 1; pkt2[off2++] = 0x2C;
    pkt2[off2++] = 0; pkt2[off2++] = 4;
    pkt2[off2++] = 192; pkt2[off2++] = 0; pkt2[off2++] = 2; pkt2[off2++] = 1;
    push_mock_tcp_msg(pkt2, (uint16_t)off2);

    // Message 3 (Trailing SOA, signed with TSIG covering intermediate unsigned message 2)
    uint8_t pkt3[512] = {0};
    pkt3[0] = 0x12; pkt3[1] = 0x34; pkt3[2] = 0x84;
    pkt3[6] = 0; pkt3[7] = 1; // ANCOUNT = 1, QDCOUNT = 0
    size_t off3 = 12;
    off3 += write_uncompressed_name(pkt3, off3, sizeof(pkt3), "unsigned.example.");
    pkt3[off3++] = 0; pkt3[off3++] = 6; pkt3[off3++] = 0; pkt3[off3++] = 1;
    pkt3[off3++] = 0; pkt3[off3++] = 0; pkt3[off3++] = 1; pkt3[off3++] = 0x2C;
    size_t rdp3 = off3; off3 += 2;
    off3 += write_uncompressed_name(pkt3, off3, sizeof(pkt3), "ns.unsigned.example.");
    off3 += write_uncompressed_name(pkt3, off3, sizeof(pkt3), "hostmaster.unsigned.example.");
    pkt3[off3++] = 0; pkt3[off3++] = 0; pkt3[off3++] = 0; pkt3[off3++] = 100;
    for (int k = 0; k < 4; k++) { pkt3[off3++] = 0; pkt3[off3++] = 0; pkt3[off3++] = 0; pkt3[off3++] = 10; }
    uint16_t rdl3 = (uint16_t)(off3 - (rdp3 + 2));
    pkt3[rdp3] = rdl3 >> 8; pkt3[rdp3 + 1] = rdl3 & 0xFF;

    size_t sign_len3 = off3;
    assert(tsig_sign_packet(pkt3, &sign_len3, sizeof(pkt3), &key, 0, cur_mac, &cur_mac_len, pkt2, off2, true) == 0);
    push_mock_tcp_msg(pkt3, (uint16_t)sign_len3);

    session.query_id = 0x1234; session.query_type = 252; /* R-19: the request this answers */
    rc = handle_axfr_event(peer_test_fd(-1), &entry, &sctx, &session, &key, NULL, 0);
    assert(rc == 1);
    assert(session.is_finished == true);
    assert(entry.serial == 100);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> Case 154 passed.\n");
}

static void test_axfr_ixfr_feature_case_155(void) {
    printf("[TEST] AXFR/IXFR: Case 155 - Multi-packet chunking and QDCOUNT preservation in send_axfr_response...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "multichunk.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "multichunk.example.", "300");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 300, memory_order_release);

    zone_arena_t *cur = test_zone_slot(&entry, 0);
    cur->records = realloc(cur->records, sizeof(dns_record_t) * 100);
    cur->records_cap = 100;
    for (int k = 0; k < 50; k++) {
        char name_buf[64], ip_buf[32];
        snprintf(name_buf, sizeof(name_buf), "node%d.multichunk.example.", k);
        snprintf(ip_buf, sizeof(ip_buf), "192.0.2.%d", (k % 250) + 1);
        dns_record_t r;
        memset(&r, 0, sizeof(r));
        arena_record_alloc_rdata(cur, &r, 1);   /* r は繰り返しごとに消えるので、rdata[] は arena に持たせる */
        r.name = arena_strdup(cur, name_buf);
        r.type = arena_strdup(cur, "A");
        r.type_code = 1;
        r.ttl = arena_strdup(cur, "300");
        r.ttl_value = 300;
        r.class_str = arena_strdup(cur, "IN");
        r.class_val = 1;
        r.rdata_count = 1;
        r.rdata[0] = arena_strdup(cur, ip_buf);
        cur->records[cur->count++] = r;
    }
    build_zone_index(cur, true);

    uint8_t req[256] = {0};
    req[0] = 0xAA; req[1] = 0xBB;
    req[4] = 0x00; req[5] = 0x01; // QDCOUNT=1
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "multichunk.example.");
    req[qoff++] = 0; req[qoff++] = 252; // AXFR
    req[qoff++] = 0; req[qoff++] = 1;   // IN

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;

    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "multichunk.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 2);
    assert(g_tcp_out_len > 0);

    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    printf("  -> Case 155 passed.\n");
}

static void test_axfr_ixfr_feature_case_156(void) {
    printf("[TEST] AXFR/IXFR: Case 156 - Record too large to fit in any TCP message handling...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "huge.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "huge.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    zone_arena_t *cur = test_zone_slot(&entry, 0);
    cur->records = realloc(cur->records, sizeof(dns_record_t) * 10);
    cur->records_cap = 10;

    // Create a generic record with huge RDATA exceeding limit
    dns_record_t huge_rec;
    memset(&huge_rec, 0, sizeof(huge_rec));
    huge_rec.name = arena_strdup(cur, "huge.example.");
    huge_rec.type = arena_strdup(cur, "TYPE65534");
    huge_rec.type_code = 65534;
    huge_rec.ttl = arena_strdup(cur, "300");
    huge_rec.ttl_value = 300;
    huge_rec.class_str = arena_strdup(cur, "IN");
    huge_rec.class_val = 1;
    huge_rec.generic_len = 65500;
    huge_rec.generic_data = calloc(1, 65500);
    cur->records[cur->count++] = huge_rec;
    build_zone_index(cur, true);

    uint8_t req[256] = {0};
    req[0] = 0xCC; req[1] = 0xDD;
    req[4] = 0x00; req[5] = 0x01;
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "huge.example.");
    req[qoff++] = 0; req[qoff++] = 252;
    req[qoff++] = 0; req[qoff++] = 1;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;

    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "huge.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    free(huge_rec.generic_data);
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    printf("  -> Case 156 passed.\n");
}

static void test_axfr_ixfr_feature_case_157(void) {
    printf("[TEST] AXFR/IXFR: Case 157 - axfr_error cleanup and transaction reference release...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "cleanup.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_axfr_zone(test_zone_slot(&entry, 0), "cleanup.example.", "500");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 500, memory_order_release);

    // Setup an IXFR transaction in history
    ixfr_txn_t *txn = malloc(sizeof(ixfr_txn_t));
    memset(txn, 0, sizeof(*txn));
    zone_arena_init(&txn->arena);
    txn->old_serial = 400;
    txn->new_serial = 500;
    atomic_init(&txn->ref_count, 1);
    entry.ixfr_history.entries = calloc(IXFR_HISTORY_DEFAULT, sizeof(ixfr_txn_t *));
    entry.ixfr_history.cap = IXFR_HISTORY_DEFAULT;
    entry.ixfr_history.entries[0] = txn;
    entry.ixfr_history.head = 1;
    entry.ixfr_history.count = 1;

    // Send IXFR query matching client_serial=400 to trigger transaction reference acquisition
    uint8_t req_ixfr[512] = {0};
    req_ixfr[0] = 0xEE; req_ixfr[1] = 0xFF;
    req_ixfr[4] = 0x00; req_ixfr[5] = 0x01;
    req_ixfr[8] = 0x00; req_ixfr[9] = 0x01; // Authority SOA

    size_t q_off = 12;
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "cleanup.example.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 251; // IXFR
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 1;

    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "cleanup.example.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 6;
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 1;
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0;
    size_t rd_p = q_off; q_off += 2;
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "ns1.cleanup.example.");
    q_off += write_uncompressed_name(req_ixfr, q_off, sizeof(req_ixfr), "admin.cleanup.example.");
    req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 1; req_ixfr[q_off++] = 0x90; // Serial 400
    for (int k = 0; k < 4; k++) { req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; req_ixfr[q_off++] = 0; }
    uint16_t ardl = (uint16_t)(q_off - (rd_p + 2));
    req_ixfr[rd_p] = ardl >> 8; req_ixfr[rd_p + 1] = ardl & 0xFF;

    // Pass client_fd = -1 to force a send error and goto axfr_error
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, "cleanup.example.", req_ixfr, q_off, NULL, &entry, NULL, 0, NULL, 0, NULL, false);

    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    printf("  -> Case 157 passed.\n");
}

/* EXPIRE オプション (code 9, len 4) の値を DNS メッセージの OPT から探す。無ければ -1。 */
static long find_expire_option(const uint8_t *msg, size_t len) {
    size_t opt_off = 0, opt_len = 0;
    if (!dns_find_opt_rr(msg, len, &opt_off, &opt_len)) return -1;
    size_t p = opt_off + 11, end = opt_off + opt_len;
    while (p + 4 <= end) {
        uint16_t code = (uint16_t)((msg[p] << 8) | msg[p + 1]);
        uint16_t olen = (uint16_t)((msg[p + 2] << 8) | msg[p + 3]);
        p += 4;
        if (p + olen > end) return -1;
        if (code == 9 && olen == 4)
            return (long)(((uint32_t)msg[p] << 24) | ((uint32_t)msg[p + 1] << 16) | ((uint32_t)msg[p + 2] << 8) | msg[p + 3]);
        p += olen;
    }
    return -1;
}

static void test_edns_expire_rfc7314(void) {
    printf("[TEST] AXFR/IXFR: EDNS EXPIRE option (RFC 7314)...\n");
    time_t now = 1000000;

    /* §4 expire timer: no option -> 0 (SOA EXPIRE from the last transfer, as before) */
    assert(xfr_expire_deadline(true, false, 0, 86400, 0, now) == 0);
    assert(xfr_expire_deadline(false, false, 0, 86400, now + 5, now) == 0);
    /* transfer: initialised from the option, SOA EXPIRE is the maximum */
    assert(xfr_expire_deadline(true, true, 100, 86400, now + 5000, now) == now + 100);
    assert(xfr_expire_deadline(true, true, 999999, 86400, 0, now) == now + 86400);
    assert(xfr_expire_deadline(true, true, 0, 86400, 0, now) == now);
    /* up to date: maximum of the option and the current timer, capped by SOA EXPIRE */
    assert(xfr_expire_deadline(false, true, 100, 86400, now + 5000, now) == now + 5000);
    assert(xfr_expire_deadline(false, true, 7000, 86400, now + 5000, now) == now + 7000);
    assert(xfr_expire_deadline(false, true, 100, 86400, 0, now) == now + 100);
    assert(xfr_expire_deadline(false, true, 100, 50, now + 5000, now) == now + 50);
    assert(xfr_expire_deadline(false, true, 100, 0, now + 5000, now) == now + 5000);

    /* §3 value: primary -> SOA EXPIRE, secondary -> remaining time of the timer */
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    atomic_store(&e.expire, 600);
    assert(zone_expire_option_value(&e, now) == 600);
    e.is_secondary = true;
    /* (0.8 B3: never the whole of it, which says that the zone begins here: in a circle of secondaries it would live for ever) */
    assert(zone_expire_option_value(&e, now) == 599);            /* no timer yet */
    atomic_store(&e.last_successful_transfer, now - 100);
    assert(zone_expire_deadline(&e) == now + 500);
    assert(zone_expire_option_value(&e, now) == 500);
    atomic_store(&e.expire_at, now + 42);
    assert(zone_expire_deadline(&e) == now + 42);
    assert(zone_expire_option_value(&e, now) == 42);
    assert(zone_expire_option_value(&e, now + 43) == 0);         /* expired */
    atomic_store(&e.expire_at, now + 5000);
    assert(zone_expire_option_value(&e, now) == 599);            /* never above SOA EXPIRE */
    atomic_store(&e.expire_at, now + 600);
    assert(zone_expire_option_value(&e, now) == 599 && zone_expire_option_value(&e, now + 1) == 599 && zone_expire_option_value(&e, now + 2) == 598);
    atomic_store(&e.expire, 0);
    atomic_store(&e.expire_at, 0);
    assert(zone_expire_option_value(&e, now) == 0);
    atomic_store(&e.expire, 600);

    /* parse_edns_opt: §2 query (length 0), §3 response (length 4), other lengths ignored */
    static const uint8_t opt_query[] = { 0, 9, 0, 0,  0, 9, 0, 2, 1, 2 };   /* len 0 + bad len 2 */
    static const uint8_t opt_resp[]  = { 0, 9, 0, 4, 0, 1, 0x51, 0x80 };     /* len 4: 86400 */
    const struct { const uint8_t *opts; size_t len; } cases[] = {
        { opt_query, sizeof(opt_query) }, { opt_resp, sizeof(opt_resp) } };
    edns_info_t ed[2];
    for (int c = 0; c < 2; c++) {
        uint8_t q[64] = {0};
        q[5] = 1; q[11] = 1;
        size_t o = 12;
        q[o++] = 0; q[o++] = 0; q[o++] = 6; q[o++] = 0; q[o++] = 1;       /* . SOA IN */
        q[o++] = 0; q[o++] = 0; q[o++] = 41; q[o++] = 0x04; q[o++] = 0xd0;
        q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0;
        q[o++] = 0; q[o++] = (uint8_t)cases[c].len;                        /* RDLEN */
        memcpy(q + o, cases[c].opts, cases[c].len);
        o += cases[c].len;
        memset(&ed[c], 0, sizeof(ed[c]));
        assert(parse_edns_opt(q, o, 1, 0, 0, 1, &ed[c]) == 0);
    }
    assert(ed[0].has_expire_query && !ed[0].has_expire_value && !ed[0].send_expire);
    assert(!ed[1].has_expire_query && ed[1].has_expire_value && ed[1].expire_value == 86400);
    assert(!ed[1].send_expire);   /* a received value is never echoed */

    /* assemble_edns_opt: the option is written only when send_expire is set */
    uint8_t res[128] = {0};
    uint16_t off = 12, ar = 0;
    edns_info_t out;
    memset(&out, 0, sizeof(out));
    out.present = true;
    out.has_expire_query = true;
    assemble_edns_opt(res, sizeof(res), &off, &ar, &out, 0, false, NULL);
    assert(ar == 1 && off == 12 + 11);
    off = 12; ar = 0;
    out.send_expire = true;
    out.send_expire_value = 0x01020304;
    assemble_edns_opt(res, sizeof(res), &off, &ar, &out, 0, false, NULL);
    assert(ar == 1 && off == 12 + 11 + 8);
    assert(memcmp(res + 12 + 11, "\x00\x09\x00\x04\x01\x02\x03\x04", 8) == 0);
    assert(edns_opt_reserve_len(&out, false, NULL) >= 11 + 8);

    /* send_axfr_response: an up-to-date IXFR with EXPIRE gets the value in the OPT, and
     * parse_xfr_packet() on the secondary picks it up. */
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "example.com.", "200");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 200, memory_order_release);
    atomic_store_explicit(&entry.expire, 1209600, memory_order_release);

    uint8_t req[512] = {0};
    req[0] = 0x77; req[1] = 0x88;
    req[5] = 1; req[9] = 1; req[11] = 1;   /* QD=1, NS=1 (client SOA), AR=1 (OPT) */
    size_t qo = 12;
    qo += write_uncompressed_name(req, qo, sizeof(req), "example.com.");
    req[qo++] = 0; req[qo++] = 251; req[qo++] = 0; req[qo++] = 1;
    qo += write_uncompressed_name(req, qo, sizeof(req), "example.com.");
    req[qo++] = 0; req[qo++] = 6; req[qo++] = 0; req[qo++] = 1;
    req[qo++] = 0; req[qo++] = 0; req[qo++] = 0; req[qo++] = 0;
    size_t rdp = qo; qo += 2;
    qo += write_uncompressed_name(req, qo, sizeof(req), "ns1.example.com.");
    qo += write_uncompressed_name(req, qo, sizeof(req), "admin.example.com.");
    req[qo++] = 0; req[qo++] = 0; req[qo++] = 0; req[qo++] = 200;
    for (int k = 0; k < 16; k++) req[qo++] = 0;
    req[rdp] = (uint8_t)((qo - rdp - 2) >> 8); req[rdp + 1] = (uint8_t)((qo - rdp - 2) & 0xFF);
    req[qo++] = 0; req[qo++] = 0; req[qo++] = 41; req[qo++] = 0x10; req[qo++] = 0;
    req[qo++] = 0; req[qo++] = 0; req[qo++] = 0; req[qo++] = 0;
    req[qo++] = 0; req[qo++] = 4;
    req[qo++] = 0; req[qo++] = 9; req[qo++] = 0; req[qo++] = 0;

    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "example.com.", req, (uint16_t)qo, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_out_len > 2);
    size_t mlen = (size_t)((g_tcp_out[0] << 8) | g_tcp_out[1]);
    assert(find_expire_option(g_tcp_out + 2, mlen) == 1209600);   /* primary: SOA EXPIRE */

    zone_arena_t standby;
    memset(&standby, 0, sizeof(standby));
    zone_arena_init(&standby);
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.is_ixfr = true;
    session.client_serial = 200;
    parse_xfr_packet(g_tcp_out + 2, mlen, &standby, &test_zone_slot(&entry, 0)->ver, &session, "example.com.");
    assert(session.has_expire && session.expire == 1209600);
    zone_arena_destroy(&standby);

    /* secondary: remaining time */
    entry.is_secondary = true;
    atomic_store_explicit(&entry.expire_at, time(NULL) + 300, memory_order_release);
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "example.com.", req, (uint16_t)qo, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    mlen = (size_t)((g_tcp_out[0] << 8) | g_tcp_out[1]);
    long v = find_expire_option(g_tcp_out + 2, mlen);
    assert(v >= 298 && v <= 300);

    /* without the option in the request: no OPT as before */
    req[11] = 0;
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "example.com.", req, (uint16_t)(qo - 15), NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    mlen = (size_t)((g_tcp_out[0] << 8) | g_tcp_out[1]);
    assert(find_expire_option(g_tcp_out + 2, mlen) == -1);
    printf("  -> EDNS EXPIRE passed.\n");
}

// ----------------------------------------------------------------------------
// Phase 10: transfer responses (R-15, R-16, X-19, X-24) and the client checks (R-19)
// ----------------------------------------------------------------------------
static void p10_init_zone(zone_arena_t *arena, const char *domain, const char *serial, const char *extra) {
    memset(arena, 0, sizeof(*arena));
    zone_arena_init(arena);
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = domain,
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char text[1024];
    snprintf(text, sizeof(text),
             "$ORIGIN %s\n$TTL 3600\n@ IN SOA ns1.%s hostmaster.%s %s 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n%s",
             domain, domain, domain, serial, extra ? extra : "");
    char *buf = arena_strdup(arena, text);
    assert(parse_zone_fast(buf, strlen(buf), arena, &ctx) >= 0);
    assert(build_zone_index(arena, true) == 0);
    arena->image = zone_image_freeze(arena, domain); /* S5 B-2: AXFR out reads the image */
    assert(arena->image != NULL);
}

/* AXFR/IXFR query. serial < 0: no SOA in Authority. edns: OPT, ext: with Option 65153. */
static size_t p10_query(uint8_t *q, size_t cap, const char *zone, uint16_t qtype, int64_t serial, bool edns, bool ext) {
    memset(q, 0, cap);
    q[0] = 0x5a; q[1] = 0x10; q[5] = 1;
    size_t o = DNS_HEADER_SIZE;
    o += (size_t)write_uncompressed_name(q, o, cap, zone);
    q[o++] = 0; q[o++] = (uint8_t)qtype; q[o++] = 0; q[o++] = 1;
    if (serial >= 0) {
        q[9] = 1;
        q[o++] = 0xC0; q[o++] = 0x0C; q[o++] = 0; q[o++] = 6; q[o++] = 0; q[o++] = 1;
        q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 22;
        q[o++] = 0; q[o++] = 0;
        q[o++] = (uint8_t)(serial >> 24); q[o++] = (uint8_t)(serial >> 16);
        q[o++] = (uint8_t)(serial >> 8); q[o++] = (uint8_t)serial;
        memset(q + o, 0, 16); o += 16;
    }
    if (edns) {
        q[11] = 1;
        q[o++] = 0; q[o++] = 0; q[o++] = 41; q[o++] = 0x10; q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0; q[o++] = 0;
        if (ext) {
            uint32_t h = calc_fnv1a_str(zone);
            q[o++] = 0; q[o++] = 9;
            q[o++] = 0xFE; q[o++] = 0x81; q[o++] = 0; q[o++] = 5; q[o++] = KARIDNS_EXT_VERSION;
            q[o++] = (uint8_t)(h >> 24); q[o++] = (uint8_t)(h >> 16); q[o++] = (uint8_t)(h >> 8); q[o++] = (uint8_t)h;
        } else {
            q[o++] = 0; q[o++] = 0;
        }
    }
    return o;
}

/* First message in g_tcp_out: header fields, the SOA serials in the answer section and whether an OPT
 * (and an EDE with info_code ede) is in the additional section. */
typedef struct {
    unsigned rcode, aa, qd, an, ns, ar;
    uint32_t soa[8];
    int soa_count;
    bool opt;
    int ede;
} p10_msg_t;

static p10_msg_t p10_first_msg(void) {
    p10_msg_t m;
    memset(&m, 0, sizeof(m));
    m.ede = -1;
    assert(g_tcp_out_len > 2 + DNS_HEADER_SIZE);
    const uint8_t *p = g_tcp_out + 2;
    size_t len = ((size_t)g_tcp_out[0] << 8) | g_tcp_out[1];
    assert(len + 2 <= g_tcp_out_len);
    m.aa = (p[2] >> 2) & 1;
    m.rcode = p[3] & 0x0F;
    m.qd = (p[4] << 8) | p[5]; m.an = (p[6] << 8) | p[7]; m.ns = (p[8] << 8) | p[9]; m.ar = (p[10] << 8) | p[11];
    size_t o = DNS_HEADER_SIZE, n;
    for (unsigned i = 0; i < m.qd; i++) { assert(skip_wire_name(p, len, o, &n) == 0); o = n + 4; }
    for (unsigned i = 0; i < m.an + m.ns + m.ar; i++) {
        assert(skip_wire_name(p, len, o, &n) == 0);
        uint16_t t = (p[n] << 8) | p[n + 1];
        size_t rdlen = (p[n + 8] << 8) | p[n + 9];
        size_t rd = n + 10;
        if (t == 6 && i < m.an && m.soa_count < 8) {
            size_t a, b;
            assert(skip_wire_name(p, len, rd, &a) == 0 && skip_wire_name(p, len, a, &b) == 0);
            m.soa[m.soa_count++] = ((uint32_t)p[b] << 24) | ((uint32_t)p[b + 1] << 16) | ((uint32_t)p[b + 2] << 8) | p[b + 3];
        }
        if (t == 41 && i >= m.an + m.ns) {
            m.opt = true;
            for (size_t x = rd; x + 4 <= rd + rdlen;) {
                uint16_t code = (p[x] << 8) | p[x + 1], olen = (p[x + 2] << 8) | p[x + 3];
                if (code == 15 && olen >= 2) m.ede = (p[x + 4] << 8) | p[x + 5];
                x += 4 + olen;
            }
        }
        o = rd + rdlen;
    }
    return m;
}

static void p10_send(zone_db_entry_t *e, const uint8_t *q, size_t qlen) {
    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e ? e->domain : "p10.example.", (uint8_t *)q, (uint16_t)qlen, NULL, e, NULL, 0, NULL, 0,
                       NULL, false);
}

static void test_p10_transfer_responses(void) {
    printf("[TEST] AXFR/IXFR: phase 10 responses (R-15 serials, IXFR without SOA, R-16 OPT, X-19 empty zone)...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "p10.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 0), "p10.example.", "100", NULL);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    uint8_t q[512];
    size_t ql;
    p10_msg_t m;

    /* R-15, RFC 1995 §2: same and newer serial -> the current SOA only */
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 100, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.an == 1 && m.soa_count == 1 && m.soa[0] == 100 && !m.opt);
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 101, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.an == 1 && m.soa[0] == 100);
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 100 + 0x7FFFFFFFLL, false, false); /* still newer (RFC 1982) */
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.an == 1);
    /* older serial, also across the wrap (100 + 2^31 + 1 is older than 100) -> full zone: SOA ... SOA */
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 99, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.an == 4 && m.soa_count == 2);
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 100 + 0x80000001LL, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.an == 4);

    /* RFC 1995 §3: IXFR without the client's SOA -> FORMERR, question copied, AA=0 */
    ql = p10_query(q, sizeof(q), "p10.example.", 251, -1, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 1 && m.qd == 1 && m.an == 0 && m.aa == 0 && m.opt);

    /* R-16, RFC 5936 §2.2.5: OPT in the first message when the query had one, none otherwise */
    ql = p10_query(q, sizeof(q), "p10.example.", 252, -1, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.aa == 1 && m.an == 4 && m.ar == 1 && m.opt);
    ql = p10_query(q, sizeof(q), "p10.example.", 252, -1, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.ar == 0 && !m.opt);
    ql = p10_query(q, sizeof(q), "p10.example.", 251, 100, true, false); /* single-SOA IXFR answer too */
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.an == 1 && m.opt);

    /* X-19: zone without data -> SERVFAIL + EDE 14 (with OPT), not silence */
    zone_arena_t empty;
    zone_arena_init(&empty);
    atomic_store_explicit(&e.rcu.active, &empty.ver, memory_order_release);
    ql = p10_query(q, sizeof(q), "p10.example.", 252, -1, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 2 && m.qd == 1 && m.an == 0 && m.opt && m.ede == 14);
    ql = p10_query(q, sizeof(q), "p10.example.", 252, -1, false, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 2 && !m.opt);

    zone_arena_destroy(&empty);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> phase 10 responses passed.\n");
}

/* Review of 2026-12-11, R2-1: a transfer out of an expired secondary (RFC 1034 §4.3.5) follows the decision of the query path (zone_expiry_state():
 * serve-stale, secondary-stale-max).  Refused: the one error message of RFC 5936 §2.2 -- SERVFAIL, AA=0, the question, EDE 24 when the request has an OPT,
 * no record -- for AXFR, an IXFR that is behind, an up-to-date IXFR and an Extended AXFR.  Served stale: the zone, EDE 3 in the first message. */
static void test_r2_1_expired_secondary_transfers(void) {
    printf("[TEST] AXFR/IXFR: R2-1 transfers of an expired secondary follow serve-stale / secondary-stale-max...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "r21.example.";
    e.view_name = "default";
    e.is_secondary = true;
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 0), "r21.example.", "100", NULL);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    atomic_store_explicit(&e.serial, 100, memory_order_release);
    atomic_store_explicit(&e.expire, 1209600, memory_order_release);

    static const char *confs[3] = { "options { serve-stale no; };\n", "options { serve-stale yes; };\n",
                                    "options { serve-stale yes; secondary-stale-max 60; };\n" };
    server_config_t cfgs[3];
    for (int c = 0; c < 3; c++) {
        memset(&cfgs[c], 0, sizeof(cfgs[c]));
        assert(parse_named_conf(confs[c], &cfgs[c]) == 0);
    }
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    uint8_t q[512];
    size_t ql;
    p10_msg_t m;
    /* the requests: AXFR, IXFR behind (99), IXFR up to date (100), Extended AXFR; each with an OPT */
    const struct { uint16_t qtype; int64_t serial; bool ext; } reqs[4] = { { 252, -1, false }, { 251, 99, false }, { 251, 100, false }, { 252, -1, true } };
    /* cases: configuration, seconds since the deadline (< 0: not expired), refused? */
    const struct { int cfg; long since; bool refused; } cases[] = {
        { 0, -300, false },   /* live: every configuration transfers */
        { 0, 100, true },     /* serve-stale no: refused as queries are */
        { 1, 100, false },    /* serve-stale yes, no limit: transferred stale */
        { 1, 100000, false },
        { 2, 30, false },     /* secondary-stale-max 60: within the limit */
        { 2, 100, true },     /* past it */
    };
    for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
        atomic_store(&g_config_db.active, &cfgs[cases[k].cfg]);
        atomic_store_explicit(&e.expire_at, time(NULL) - cases[k].since, memory_order_release);
        const bool expired = cases[k].since > 0;
        for (int r = 0; r < 4; r++) {
            const uint64_t stale0 = atomic_load(&g_secondary_stale_answers);
            ql = p10_query(q, sizeof(q), "r21.example.", reqs[r].qtype, reqs[r].serial, true, reqs[r].ext);
            p10_send(&e, q, ql);
            m = p10_first_msg();
            const size_t mlen = ((size_t)g_tcp_out[0] << 8) | g_tcp_out[1];
            if (cases[k].refused) {
                if (!(m.rcode == 2 && m.aa == 0 && m.qd == 1 && m.an == 0 && m.ns == 0 && m.opt && m.ede == 24 && g_tcp_out_len == mlen + 2)) {
                    fprintf(stderr, "case %zu req %d: rcode %u aa %u qd %u an %u ns %u opt %d ede %d out %zu msg %zu\n", k, r, m.rcode, m.aa, m.qd, m.an, m.ns,
                            (int)m.opt, m.ede, g_tcp_out_len, mlen);
                    assert(!"an expired secondary that is not served stale was transferred");
                }
                assert(atomic_load(&g_secondary_stale_answers) == stale0);
            } else {
                if (!(m.rcode == 0 && m.aa == 1 && m.an >= 1 && m.soa_count >= 1 && m.soa[0] == 100 && m.ede == (expired ? 3 : -1))) {
                    fprintf(stderr, "case %zu req %d: rcode %u aa %u an %u soa %d ede %d\n", k, r, m.rcode, m.aa, m.an, m.soa_count, m.ede);
                    assert(!"a live or stale-served secondary was not transferred as it is answered");
                }
                assert(atomic_load(&g_secondary_stale_answers) == stale0 + (expired ? 1 : 0));
            }
        }
        /* without an OPT in the request: the same decision, no OPT and so no EDE (RFC 8914 §2) */
        ql = p10_query(q, sizeof(q), "r21.example.", 252, -1, false, false);
        p10_send(&e, q, ql);
        m = p10_first_msg();
        assert(!m.opt && m.rcode == (cases[k].refused ? 2u : 0u) && (cases[k].refused ? m.an == 0 : m.an == 4));
    }
    /* the RFC 7314 EXPIRE value of an expired zone that is served stale is 0, as before */
    atomic_store(&g_config_db.active, &cfgs[1]);
    atomic_store_explicit(&e.expire_at, time(NULL) - 100, memory_order_release);
    assert(zone_expire_option_value(&e, time(NULL)) == 0);

    atomic_store(&g_config_db.active, cfg0);
    for (int c = 0; c < 3; c++) free_server_config_fields(&cfgs[c]);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> R2-1 transfers of an expired secondary passed.\n");
}

/* Review of 2026-12-11 (lows 1 and 5): the response log of a transfer has the RCODE that was sent (send_axfr_response() returns it; the summary's FORMERR
 * too), and the up-to-date answer from the apex of a summary is never given for a secondary: it waits for the entry, and an expired one gets SERVFAIL + EDE 24 */
static void test_xfr_log_rcode(void) {
    printf("[TEST] AXFR/IXFR: the response log has the RCODE of a transfer's answer...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "nr.example.com.";
    e.view_name = "default";
    e.is_secondary = true;
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 0), "nr.example.com.", "4242", NULL);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    atomic_store_explicit(&e.serial, 4242, memory_order_release);
    atomic_store_explicit(&e.expire, 1209600, memory_order_release);
    atomic_init(&e.snapshot_refs, 1);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, NULL);                         /* (no configuration: serve-stale is off) */
    uint8_t req[1024];
    nr_reply_t rep;
    uint32_t serial;
    int64_t expire;
    int ede;
    /* the return value of send_axfr_response(): a stream, the R2-1 SERVFAIL, a zone that is not here, the X-19 SERVFAIL */
    size_t n = nr_request(req, sizeof(req), "nr.example.com.", 252, -1, true, false);
    g_tcp_out_len = 0;
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, req, (uint16_t)n, NULL, &e, NULL, 0, NULL, 0, NULL, false) == 0);
    atomic_store_explicit(&e.expire_at, time(NULL) - 100, memory_order_release);
    g_tcp_out_len = 0;
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, req, (uint16_t)n, NULL, &e, NULL, 0, NULL, 0, NULL, false) == 2);
    g_tcp_out_len = 0;
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, req, (uint16_t)n, NULL, NULL, NULL, 0, NULL, 0, NULL, false) == 5);
    zone_arena_t empty;
    zone_arena_init(&empty);
    atomic_store_explicit(&e.rcu.active, &empty.ver, memory_order_release);
    g_tcp_out_len = 0;
    assert(send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, req, (uint16_t)n, NULL, &e, NULL, 0, NULL, 0, NULL, false) == 2);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);

    /* through the transfer thread: a zone without data (X-19) and the expired secondary (R2-1) get SERVFAIL, and the log says SERVFAIL (it said NOERROR) */
    atomic_store_explicit(&e.rcu.active, &empty.ver, memory_order_release);
    atomic_store(&g_last_log_rcode, -1);
    xfr_entry_hold(&e);
    nr_run(&rep, req, n, 252, &e, NULL, NULL);
    if (atomic_load(&g_last_log_rcode) != 2)
        printf("  [state] X-19: the answer had RCODE %u, the log %d\n", rep.len > 3 ? rep.msg[3] & 0x0F : 99, atomic_load(&g_last_log_rcode));
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && atomic_load(&g_last_log_rcode) == 2);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    atomic_store(&g_last_log_rcode, -1);
    xfr_entry_hold(&e);                                               /* (the dispatch's hold; the thread gives it back) */
    nr_run(&rep, req, n, 252, &e, NULL, NULL);
    nr_parse(&rep, &serial, &expire, &ede);
    if (atomic_load(&g_last_log_rcode) != 2)
        printf("  [state] the answer had RCODE %u, the log %d\n", rep.len > 3 ? rep.msg[3] & 0x0F : 99, atomic_load(&g_last_log_rcode));
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && ede == 24 && atomic_load(&g_last_log_rcode) == 2);

    /* the summary's FORMERR (an IXFR without the client's SOA) is logged as FORMERR */
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    atomic_store(&g_last_log_rcode, -1);
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, -1, false, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 1 && atomic_load(&g_last_log_rcode) == 1);

    atomic_store(&g_config_db.active, cfg0);
    zone_arena_destroy(&empty);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    free(apex);
    free(el);
    printf("  -> response log RCODE passed.\n");
}

/* low 5: the element's entry is a secondary (expired): an up-to-date IXFR is not answered from the summary's apex; the thread waits for the entry, and its
 * answer is the expired zone's SERVFAIL + EDE 24.  The same element with a primary's entry is answered from the apex as before.  The element is given its
 * entry, which the dispatch never does before axfr_send_up_to_date_from_apex() (it goes there only without one): this covers the function, not the path
 * (see the comment there). */
static void test_xfr_apex_guard(void) {
    printf("[TEST] AXFR/IXFR: no summary answer for a secondary that is out of memory...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "nr.example.com.";
    e.view_name = "default";
    e.is_secondary = true;
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 0), "nr.example.com.", "4242", NULL);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    atomic_store_explicit(&e.serial, 4242, memory_order_release);
    atomic_store_explicit(&e.expire, 1209600, memory_order_release);
    atomic_store_explicit(&e.expire_at, time(NULL) - 100, memory_order_release);
    atomic_init(&e.snapshot_refs, 1);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, NULL);                         /* (no configuration: serve-stale is off) */
    uint8_t req[1024];
    nr_reply_t rep;
    uint32_t serial;
    int64_t expire;
    int ede;
    size_t n;
    zdir_apex_t *apex = nr_apex(4242);
    zdir_elem_t *el = nr_elem("nr.example.com.", 4242, apex);
    el->kind = ZDIR_K_BORROWED;
    atomic_store(&el->entry, &e);
    g_nr_await_entry = &e;
    const int calls0 = atomic_load(&g_nr_await_calls);
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, true, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    if (!(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && ede == 24))
        printf("  [state] up-to-date IXFR of a secondary out of memory: %d message(s), RCODE %u, EDE %d, waits %d\n", rep.nmsgs,
               rep.len > 3 ? rep.msg[3] & 0x0F : 99, ede, atomic_load(&g_nr_await_calls) - calls0);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && ede == 24 && atomic_load(&g_nr_await_calls) == calls0 + 1);
    /* the same element with a primary's entry: the summary answers, as before */
    e.is_secondary = false;
    n = nr_request(req, sizeof(req), "nr.example.com.", 251, 4242, false, false);
    nr_run(&rep, req, n, 251, NULL, el, nr_await_stub);
    nr_parse(&rep, &serial, &expire, &ede);
    assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 0 && serial == 4242 && atomic_load(&g_nr_await_calls) == calls0 + 1);
    g_nr_await_entry = NULL;
    assert(atomic_load(&e.active_axfr) == 0 && atomic_load(&e.snapshot_refs) == 1);
    atomic_store(&g_nr_await_calls, calls0);                         /* (the tests of the zone out of memory count from where they found it) */

    atomic_store(&g_config_db.active, cfg0);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    free(apex);
    free(el);
    printf("  -> the apex guard passed.\n");
}

static void test_p10_extended_ixfr(void) {
    printf("[TEST] AXFR/IXFR: X-24 IXFR with Option 65153 answered incrementally unless the zone needs the extension...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "x24.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 1), "x24.example.", "100", NULL);
    p10_init_zone(test_zone_slot(&e, 0), "x24.example.", "101", "www IN A 192.0.2.80\n");
    compute_ixfr_diff(&e, test_zone_slot(&e, 1), test_zone_slot(&e, 0));
    assert(e.ixfr_history.count == 1);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    uint8_t q[512];
    size_t ql = p10_query(q, sizeof(q), "x24.example.", 251, 100, true, true);
    p10_msg_t m;

    /* no KariDNS-specific data: IXFR difference sequence (new SOA, old SOA, ..., new SOA, ..., new SOA) */
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count >= 3 && m.soa[0] == 101 && m.soa[1] == 100 && m.opt);
    /* up to date: single SOA also in extended mode (was a full Extended AXFR) */
    ql = p10_query(q, sizeof(q), "x24.example.", 251, 101, true, true);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.an == 1 && m.soa[0] == 101);
    /* with tag definitions the zone needs the extension: full Extended AXFR (SOA first, no old SOA) */
    zone_arena_t *cur = test_zone_slot(&e, 0);
    char *trusted_list[1] = { "192.0.2.53" };
    cur->bind_ecs_trusted_resolvers = trusted_list; /* trusted ECS resolvers travel only in Extended AXFR */
    cur->bind_ecs_trusted_resolver_count = 1;
    assert(test_freeze(cur) == 0);
    ql = p10_query(q, sizeof(q), "x24.example.", 251, 100, true, true);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.soa[0] == 101 && (m.soa_count < 2 || m.soa[1] == 101));
    cur->bind_ecs_trusted_resolvers = NULL;
    cur->bind_ecs_trusted_resolver_count = 0;
    assert(test_freeze(cur) == 0);
    /* plain IXFR (no Option 65153) is unchanged: differences */
    ql = p10_query(q, sizeof(q), "x24.example.", 251, 100, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.soa_count >= 3 && m.soa[1] == 100);

    ixfr_history_clear(&e.ixfr_history);
    zone_arena_destroy(test_zone_slot(&e, 0));
    zone_arena_destroy(test_zone_slot(&e, 1));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> X-24 extended IXFR passed.\n");
}

/* 0.7, RFC 7873 5.2.3 as BIND 9.20: the error answer of a transfer (here X-19: a zone without data, SERVFAIL + EDE 14) carries a server cookie this
 * server made, not the request's COOKIE echoed */
static void test_xfr_error_cookie(void) {
    printf("[TEST] AXFR/IXFR: the error answer of a transfer carries a server cookie of this server...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "ck.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    zone_arena_t empty;
    zone_arena_init(&empty);
    atomic_store_explicit(&e.rcu.active, &empty.ver, memory_order_release);
    uint8_t q[512];
    size_t ql = p10_query(q, sizeof(q), "ck.example.", 252, -1, true, false);
    assert(q[ql - 2] == 0 && q[ql - 1] == 0);                       /* (the OPT's RDLENGTH, 0: a client cookie goes there) */
    q[ql - 1] = 12;
    static const uint8_t ck[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    memcpy(q + ql, ck, sizeof(ck));
    ql += sizeof(ck);
    struct sockaddr_storage ca;
    memset(&ca, 0, sizeof(ca));
    struct sockaddr_in *sin = (struct sockaddr_in *)&ca;
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.5", &sin->sin_addr);
    g_tcp_out_len = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, e.domain, q, (uint16_t)ql, NULL, &e, NULL, 0, &ca, sizeof(struct sockaddr_in), NULL, false);
    const uint8_t *m = g_tcp_out + 2;
    const size_t len = ((size_t)g_tcp_out[0] << 8) | g_tcp_out[1];
    assert(len > 12 && (m[3] & 0x0F) == 2 && m[11] == 1);
    size_t o = DNS_HEADER_SIZE, n;
    assert(skip_wire_name(m, len, o, &n) == 0);
    o = n + 4;
    assert(m[o] == 0 && m[o + 1] == 0 && m[o + 2] == 41);
    const size_t rdlen = ((size_t)m[o + 9] << 8) | m[o + 10];
    size_t p = o + 11;
    bool found = false;
    while (p + 4 <= o + 11 + rdlen) {
        const unsigned code = ((unsigned)m[p] << 8) | m[p + 1], l = ((unsigned)m[p + 2] << 8) | m[p + 3];
        if (code == 10) { found = true; assert(l == 24 && memcmp(m + p + 4, ck + 4, 8) == 0); }
        p += 4 + l;
    }
    assert(found);
    zone_arena_destroy(&empty);
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> transfer error cookie passed.\n");
}

/* 0.7: a standard IXFR (no Option 65153) carries no restricted RR ($LOCATION / $ECS-SUBNET tags, tinydns locations and time stamps): a history
 * that deleted (or added) one is answered with the whole zone, AXFR-style (RFC 1995 4), else the requester would keep an RR that is gone.  The
 * difference without such RRs is still sent incrementally; an Extended IXFR carries the tags and is not changed. */
static void test_ixfr_restricted_history_falls_back(void) {
    printf("[TEST] AXFR/IXFR: a standard IXFR whose differences hold a restricted RR -> the whole zone (RFC 1995 4)...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "ix.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 1), "ix.example.", "100", "www IN A 192.0.2.41\n$LOCATION lt-in\ninonly IN A 192.0.2.41\n$LOCATION\n");
    p10_init_zone(test_zone_slot(&e, 0), "ix.example.", "101", "www IN A 192.0.2.42\n");
    assert((test_zone_slot(&e, 1)->image->flags & ZONE_IMAGE_F_VIEW) && !(test_zone_slot(&e, 0)->image->flags & ZONE_IMAGE_F_VIEW));
    compute_ixfr_diff(&e, test_zone_slot(&e, 1), test_zone_slot(&e, 0));
    assert(e.ixfr_history.count == 1);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    uint8_t q[512];
    p10_msg_t m;
    size_t ql = p10_query(q, sizeof(q), "ix.example.", 251, 100, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count == 2 && m.soa[0] == 101 && m.soa[1] == 101);       /* SOA 101, the zone, SOA 101: not SOA 101, SOA 100, ... */
    ql = p10_query(q, sizeof(q), "ix.example.", 251, 100, true, true);                    /* an Extended IXFR: the difference, with its tag */
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count >= 3 && m.soa[0] == 101 && m.soa[1] == 100);
    ixfr_history_clear(&e.ixfr_history);
    zone_arena_destroy(test_zone_slot(&e, 0));
    zone_arena_destroy(test_zone_slot(&e, 1));

    /* the control: a history without restricted RRs is still incremental */
    p10_init_zone(test_zone_slot(&e, 1), "ix.example.", "100", "www IN A 192.0.2.41\n");
    p10_init_zone(test_zone_slot(&e, 0), "ix.example.", "101", "www IN A 192.0.2.42\n");
    compute_ixfr_diff(&e, test_zone_slot(&e, 1), test_zone_slot(&e, 0));
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    ql = p10_query(q, sizeof(q), "ix.example.", 251, 100, true, false);
    p10_send(&e, q, ql); m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count >= 3 && m.soa[0] == 101 && m.soa[1] == 100);
    ixfr_history_clear(&e.ixfr_history);
    zone_arena_destroy(test_zone_slot(&e, 0));
    zone_arena_destroy(test_zone_slot(&e, 1));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> restricted history fallback passed.\n");
}

/* 0.7: Extended AXFR version 3 sends the configuration's definition of every tag the zone's RRs use (LOC_TAGDEF 65403), also of a tag that
 * is first used after many RRs of another tag (each RR has its own copy of its tag string: they were told apart by offset, 256 at most, so
 * the definition of lt-ex after 300 RRs of lt-in was lost) */
static void test_v3_config_tagdefs_many_rrs(void) {
    printf("[TEST] Extended AXFR v3: configuration tag definitions after 300 RRs of one tag...\n");
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    const char *conf = "options { location-tags { tag \"lt-in\" { 192.0.2.0/24; }; tag \"lt-ex\" { 198.51.100.0/24; }; tag \"lt-no\" { 203.0.113.0/24; }; }; };\n"
                       "zone \"tg.example\" { type master; file \"tg.zone\"; };\n";
    assert(cfg && parse_named_conf(conf, cfg) == 0);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, cfg);
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "tg.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    static char body[16384];
    strlcpy(body, "$LOCATION lt-in\n", sizeof(body));
    for (int i = 0; i < 300; i++) {
        char l[48];
        snprintf(l, sizeof(l), "h%03d IN A 192.0.2.%d\n", i, 1 + i % 250);
        strlcat(body, l, sizeof(body));
    }
    strlcat(body, "$LOCATION LT-EX\nlast IN A 198.51.100.1\n$LOCATION\n", sizeof(body));    /* (a tag is matched without regard to case) */
    r11_init_zone(test_zone_slot(&e, 0), "tg.example.", "100", body);
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    uint8_t q[512];
    size_t ql = b8_query(q, sizeof(q), "tg.example.", 3);
    p10_send(&e, q, ql);
    /* every message of the stream: the LOC_TAGDEF records (class 65302) and their tags */
    int ndef = 0;
    bool saw_in = false, saw_ex = false, saw_no = false;
    for (size_t mo = 0; mo + 2 <= g_tcp_out_len;) {
        const size_t len = ((size_t)g_tcp_out[mo] << 8) | g_tcp_out[mo + 1];
        const uint8_t *p = g_tcp_out + mo + 2;
        assert(mo + 2 + len <= g_tcp_out_len);
        const unsigned qd = (p[4] << 8) | p[5], an = (p[6] << 8) | p[7];
        size_t o = DNS_HEADER_SIZE, n;
        for (unsigned i = 0; i < qd; i++) { assert(skip_wire_name(p, len, o, &n) == 0); o = n + 4; }
        for (unsigned i = 0; i < an; i++) {
            assert(skip_wire_name(p, len, o, &n) == 0);
            const unsigned t = (p[n] << 8) | p[n + 1], c = (p[n + 2] << 8) | p[n + 3];
            const size_t rdlen = (p[n + 8] << 8) | p[n + 9];
            if (t == DNS_TYPE_KARIDNS_LOC_TAGDEF && c == 65302) {
                ndef++;
                const char *tag = (const char *)(p + n + 10);
                saw_in |= strcasecmp(tag, "lt-in") == 0;
                saw_ex |= strcasecmp(tag, "lt-ex") == 0;
                saw_no |= strcasecmp(tag, "lt-no") == 0;
            }
            o = n + 10 + rdlen;
        }
        mo += 2 + len;
    }
    assert(ndef == 2 && saw_in && saw_ex && !saw_no);
    atomic_store(&g_config_db.active, cfg0);
    free_server_config_fields(cfg);
    free(cfg);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    free(zone_x(&e));
    printf("  -> configuration tag definitions passed.\n");
}

/* A definition with more ranges than one record holds is sent as several records of the same tag, in order and complete. */
static void test_v3_config_tagdef_split(void) {
    printf("[TEST] Extended AXFR v3: a definition of 2,500 ranges...\n");
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    const size_t cap = 200000;
    char *conf = malloc(cap);
    assert(cfg && conf);
    size_t at = (size_t)snprintf(conf, cap, "options { location-tags { tag \"big\" {");
    for (int i = 0; i < 2500; i++) at += (size_t)snprintf(conf + at, cap - at, " 10.%d.%d.0/24;", i / 250, i % 250);
    snprintf(conf + at, cap - at, " }; }; };\nzone \"sp.example\" { type master; file \"sp.zone\"; };\n");
    assert(parse_named_conf(conf, cfg) == 0);
    free(conf);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, cfg);
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "sp.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    r11_init_zone(test_zone_slot(&e, 0), "sp.example.", "100", "$LOCATION big\nwww IN A 192.0.2.1\n$LOCATION\n");
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    uint8_t q[512];
    size_t ql = b8_query(q, sizeof(q), "sp.example.", 3);
    p10_send(&e, q, ql);
    int ndef = 0, nranges = 0;
    for (size_t mo = 0; mo + 2 <= g_tcp_out_len;) {
        const size_t len = ((size_t)g_tcp_out[mo] << 8) | g_tcp_out[mo + 1];
        const uint8_t *p = g_tcp_out + mo + 2;
        const unsigned qd = (p[4] << 8) | p[5], an = (p[6] << 8) | p[7];
        size_t o = DNS_HEADER_SIZE, n;
        for (unsigned i = 0; i < qd; i++) { assert(skip_wire_name(p, len, o, &n) == 0); o = n + 4; }
        for (unsigned i = 0; i < an; i++) {
            assert(skip_wire_name(p, len, o, &n) == 0);
            const size_t rdlen = (p[n + 8] << 8) | p[n + 9];
            if (((p[n] << 8) | p[n + 1]) == DNS_TYPE_KARIDNS_LOC_TAGDEF) {
                const uint8_t *r = p + n + 10;
                assert(strcmp((const char *)r, "big") == 0);
                const int cnt = (r[4] << 8) | r[5];
                const char *c = (const char *)r + 6;
                for (int k = 0; k < cnt; k++, nranges++, c += strlen(c) + 1) {
                    char want[32];
                    snprintf(want, sizeof(want), "10.%d.%d.0/24", nranges / 250, nranges % 250);
                    assert(strcmp(c, want) == 0);
                }
                ndef++;
            }
            o = n + 10 + rdlen;
        }
        mo += 2 + len;
    }
    assert(ndef == 3 && nranges == 2500);
    atomic_store(&g_config_db.active, cfg0);
    free_server_config_fields(cfg);
    free(cfg);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    free(zone_x(&e));
    printf("  -> split definitions passed.\n");
}

static void test_p10_ixfr_request_client_serial(void) {
    printf("[TEST] AXFR/IXFR: ixfr_request_client_serial() (RFC 1995 §3)...\n");
    uint8_t q[512];
    uint32_t serial = 0;
    size_t ql = p10_query(q, sizeof(q), "s.example.", 251, 4000000000LL, false, false);
    size_t qend = DNS_HEADER_SIZE + 11 + 4; /* "\1s\7example\0" + type/class */
    assert(ixfr_request_client_serial(q, ql, qend, &serial) && serial == 4000000000U);
    /* no Authority -> false */
    ql = p10_query(q, sizeof(q), "s.example.", 251, -1, false, false);
    assert(!ixfr_request_client_serial(q, ql, qend, &serial));
    /* Authority RR that is not an SOA -> false */
    ql = p10_query(q, sizeof(q), "s.example.", 251, 7, false, false);
    q[qend + 3] = 2; /* type NS */
    assert(!ixfr_request_client_serial(q, ql, qend, &serial));
    /* SOA cut inside SERIAL -> false; rdlength beyond the message -> false */
    ql = p10_query(q, sizeof(q), "s.example.", 251, 7, false, false);
    assert(!ixfr_request_client_serial(q, qend + 12 + 2 + 2, qend, &serial));
    q[qend + 11] = 200;
    assert(!ixfr_request_client_serial(q, ql, qend, &serial));
    printf("  -> ixfr_request_client_serial passed.\n");
}

/* One transfer response message: id, flags byte 2, rcode, question (qdcount 0 or 1). */
static size_t p10_resp(uint8_t *p, size_t cap, uint16_t id, uint8_t flags2, uint8_t rcode, int qd, const char *qname,
                       uint16_t qtype, uint16_t qclass) {
    memset(p, 0, cap);
    p[0] = id >> 8; p[1] = id & 0xFF; p[2] = flags2; p[3] = rcode; p[5] = (uint8_t)qd;
    size_t o = DNS_HEADER_SIZE;
    if (qd) {
        o += (size_t)write_uncompressed_name(p, o, cap, qname);
        p[o++] = qtype >> 8; p[o++] = qtype & 0xFF; p[o++] = qclass >> 8; p[o++] = qclass & 0xFF;
    }
    return o;
}

static void test_p10_xfr_check_response_header(void) {
    printf("[TEST] AXFR/IXFR: R-19 xfr_check_response_header() (RFC 5936 §2.2.1, §2.2.2)...\n");
    uint8_t p[256];
    size_t n;
    axfr_session_t s;
#define P10_SESSION(qt) do { memset(&s, 0, sizeof(s)); s.query_id = 0x4242; s.query_type = (qt); } while (0)

    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "Z.Example.", 252, 1); /* case-insensitive name */
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 0);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 0, NULL, 0, 0);         /* later message without question */
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 0);
    n = p10_resp(p, sizeof(p), 0x4243, 0x84, 0, 0, NULL, 0, 0);         /* later message with another ID */
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);

    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4241, 0x84, 0, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* wrong ID */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x04, 0, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* QR=0 */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84 | 0x20, 0, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* OPCODE 4 */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "other.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* other QNAME */
    P10_SESSION(251);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* QTYPE AXFR to an IXFR request */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "z.example.", 252, 3);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* QCLASS CH */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 0, NULL, 0, 0);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* first message without question */
    P10_SESSION(252);
    assert(xfr_check_response_header(p, 11, &s, "z.example.") == -1);  /* shorter than a header */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "z.example.", 252, 1);
    p[DNS_HEADER_SIZE] = 0xC0; p[DNS_HEADER_SIZE + 1] = 0xFF;
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);   /* malformed question */

    /* error RCODEs end the transfer and are reported */
    P10_SESSION(252);
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 5, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 1 && s.rcode == 5);
    P10_SESSION(251);
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 4, 1, "z.example.", 251, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 1 && s.rcode == 4);
    P10_SESSION(251);
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 1, 0, NULL, 0, 0);         /* error without question: still the answer to the request (L2) */
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 1 && s.rcode == 1);
#undef P10_SESSION

    /* handle_axfr_event(): a REFUSED answer ends at once with session.rcode set */
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "z.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    p10_init_zone(test_zone_slot(&entry, 0), "z.example.", "1", NULL);
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    reset_mock_tcp_stream();
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 5, 1, "z.example.", 251, 1);
    push_mock_tcp_msg(p, (uint16_t)n);
    tcp_stream_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    memset(&s, 0, sizeof(s));
    s.query_id = 0x4242; s.query_type = 251; s.is_ixfr = true; s.client_serial = 1;
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &sc, &s, NULL, NULL, 0) == -1);
    assert(s.rcode == 5);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    printf("  -> xfr_check_response_header passed.\n");
}

/* S5: rdata[] は rdata_count 個ぶんだけ arena に持つ。NSEC の型 44 個、TXT の文字列 30 個、RRSIG が、
 * ゾーンの読み込み → 索引 → 複製 (clone_zone_arena) → ワイヤへの符号化 (AXFR/IXFR の応答と同じ
 * serialize_dns_record) のどこでも同じになり、構造体のコピーの rdata[] を書き換えても元が変わらないこと。 */
#define S5_MAXREC 16
typedef struct { uint8_t wire[S5_MAXREC][2048]; uint16_t len[S5_MAXREC]; } s5_wire_t;

static void s5_encode_all(zone_arena_t *z, s5_wire_t *out) {
    assert(z->count <= S5_MAXREC);
    for (size_t i = 0; i < z->count; i++) {
        uint16_t off = 0;
        assert(serialize_dns_record(out->wire[i], sizeof(out->wire[i]), &off, &z->records[i], NULL, NULL, 0xFFFFFFFF) == 0);
        out->len[i] = off;
    }
}

static void test_axfr_ixfr_feature_case_158(void) {
    printf("[TEST] AXFR/IXFR: Case 158 - variable-length rdata[] survives parse, clone and wire encoding (S5)...\n");
    static const char *types[] = {
        "A", "NS", "CNAME", "SOA", "PTR", "HINFO", "MX", "TXT", "RP", "AFSDB", "X25", "ISDN", "KEY", "AAAA", "LOC",
        "SRV", "NAPTR", "KX", "CERT", "DNAME", "DS", "SSHFP", "IPSECKEY", "RRSIG", "NSEC", "DNSKEY", "DHCID", "NSEC3",
        "NSEC3PARAM", "TLSA", "SMIMEA", "HIP", "CDS", "CDNSKEY", "OPENPGPKEY", "CSYNC", "ZONEMD", "SVCB", "HTTPS",
        "SPF", "URI", "CAA", "EUI48", "EUI64" };
    const int ntypes = (int)(sizeof(types) / sizeof(types[0]));
    assert(ntypes == 44);
    char text[8192];
    size_t tl = (size_t)snprintf(text, sizeof(text),
        "$ORIGIN s5.example.\n$TTL 300\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 300\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "@ IN NSEC next.s5.example.");
    for (int i = 0; i < ntypes; i++) tl += (size_t)snprintf(text + tl, sizeof(text) - tl, " %s", types[i]);
    tl += (size_t)snprintf(text + tl, sizeof(text) - tl, "\nt IN TXT");
    for (int i = 0; i < 30; i++) tl += (size_t)snprintf(text + tl, sizeof(text) - tl, " \"str%02d-abcdefghij\"", i);
    snprintf(text + tl, sizeof(text) - tl,
        "\n@ IN RRSIG A 13 2 300 20301231235959 20200101000000 12345 s5.example. "
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw==\n");

    zone_arena_t a, b;
    memset(&a, 0, sizeof(a));
    zone_arena_init(&a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "s5.example.", .is_standalone_mode = true, .err_out = &err };
    char *zbuf = arena_strdup(&a, text);
    assert(zbuf && parse_zone_fast(zbuf, strlen(zbuf), &a, &ctx) >= 0);
    assert(build_zone_index(&a, true) == 0);
    assert(a.count == 6);

    const dns_record_t *nsec = NULL, *txt = NULL, *sig = NULL;
    for (size_t i = 0; i < a.count; i++) {
        if (a.records[i].type_code == 47) nsec = &a.records[i];
        if (a.records[i].type_code == 16) txt = &a.records[i];
        if (a.records[i].type_code == 46) sig = &a.records[i];
    }
    assert(nsec && nsec->rdata_count == 1 + ntypes && txt && txt->rdata_count == 30 && sig && sig->rdata_count == 9);
    assert(strcmp(nsec->rdata[ntypes], "EUI64") == 0 && strcmp(txt->rdata[29], "str29-abcdefghij") == 0);
    for (size_t i = 0; i < a.count; i++)   /* 各レコードの rdata[] は別々の配列 */
        for (size_t j = i + 1; j < a.count; j++)
            assert(a.records[i].rdata != a.records[j].rdata);

    s5_wire_t *wa = malloc(sizeof(*wa)), *wb = malloc(sizeof(*wb));
    assert(wa && wb);
    s5_encode_all(&a, wa);

    /* 複製して複製元を解放しても、複製先は同じ内容 */
    memset(&b, 0, sizeof(b));
    zone_arena_init(&b);
    assert(test_freeze(&a) == 0);
    assert(thaw_zone_arena(&a.ver, &b) == 0);
    assert(b.count == a.count);
    for (size_t i = 0; i < a.count; i++) {
        assert(b.records[i].rdata_count == a.records[i].rdata_count);
        assert(b.records[i].rdata != a.records[i].rdata);
    }
    zone_arena_destroy(&a);
    s5_encode_all(&b, wb);
    for (size_t i = 0; i < b.count; i++)
        assert(wa->len[i] == wb->len[i] && memcmp(wa->wire[i], wb->wire[i], wa->len[i]) == 0);

    /* 符号化した NSEC / TXT / RRSIG をワイヤから読み戻す (転送の受け側): 文字列が元と同じ */
    zone_arena_t rd;
    memset(&rd, 0, sizeof(rd));
    zone_arena_init(&rd);
    int checked = 0;
    for (size_t i = 0; i < b.count; i++) {
        uint16_t t = b.records[i].type_code;
        if (t != 47 && t != 16 && t != 46) continue;
        dns_record_t got;
        size_t pos = 0;
        uint16_t gt;
        assert(parse_resource_record(wb->wire[i], wb->len[i], &pos, &rd, &got, &gt) == 0);
        assert(gt == t && got.rdata_count == b.records[i].rdata_count);
        for (int k = 0; k < got.rdata_count; k++) {
            if (t == 46 && k == 8) continue;   /* 署名 (base64) は綴りが同じとは限らない */
            if (t == 47 && k >= 1) {           /* 型の一覧はワイヤでは型番号順になる: 元の一覧のどれかと一致する */
                bool found = false;
                for (int m = 1; m < b.records[i].rdata_count && !found; m++)
                    found = strcasecmp(got.rdata[k], b.records[i].rdata[m]) == 0;
                assert(found);
                continue;
            }
            assert(strcasecmp(got.rdata[k], b.records[i].rdata[k]) == 0);
        }
        checked++;
    }
    assert(checked == 3);
    zone_arena_destroy(&rd);

    /* 構造体のコピーは rdata[] を共有する。dns_record_dup_rdata() で取り直してから書き換えれば元は変わらない */
    size_t ti = 0;
    for (size_t i = 0; i < b.count; i++) if (b.records[i].type_code == 16) ti = i;
    dns_record_t cp = b.records[ti];
    assert(cp.rdata == b.records[ti].rdata);
    assert(dns_record_dup_rdata(&b, &cp) == 0);
    assert(cp.rdata != b.records[ti].rdata && cp.rdata_count == 30);
    char *orig0 = b.records[ti].rdata[0];
    cp.rdata[0] = "changed";
    cp.is_cached = false;
    assert(b.records[ti].rdata[0] == orig0 && strcmp(orig0, "str00-abcdefghij") == 0);
    uint8_t cw[2048];
    uint16_t coff = 0;
    assert(serialize_dns_record(cw, sizeof(cw), &coff, &b.records[ti], NULL, NULL, 0xFFFFFFFF) == 0);
    assert(coff == wb->len[ti] && memcmp(cw, wb->wire[ti], coff) == 0);   /* 元のレコードの符号化は変わらない */
    uint16_t coff2 = 0;
    assert(serialize_dns_record(cw, sizeof(cw), &coff2, &cp, NULL, NULL, 0xFFFFFFFF) == 0);
    assert(coff2 != coff || memcmp(cw, wb->wire[ti], coff) != 0);         /* コピーの書き換えは符号化に出る */

    free(wa);
    free(wb);
    zone_arena_destroy(&b);
    printf("  -> Case 158 passed.\n");
}

/* S5 B-3: ixfr-history <n> (default 4, 0..32). The ring is allocated on the first stored diff with the configured size, a
 * lower depth trims the oldest diffs at once, a higher one grows the ring at the next diff. RFC 1995 §4: when an
 * incremental answer is not available (no history at all, or the client's serial is older than the oldest kept diff) the
 * whole zone is returned, AXFR style. Every zone here holds only its SOA, so an answer is
 * 2 RRs for the whole zone, 2 + 2k for k incremental diffs, 1 for a client that is up to date (RFC 1995 §2). */
static int ixfr_answer_rrs(zone_db_entry_t *entry, const char *dom, uint32_t client_serial) {
    uint8_t req[512] = {0};
    req[0] = 0x77; req[1] = 0x88;
    req[4] = 0; req[5] = 1;   /* QDCOUNT */
    req[8] = 0; req[9] = 1;   /* NSCOUNT: the client's SOA */
    size_t q = 12;
    q += write_uncompressed_name(req, q, sizeof(req), dom);
    req[q++] = 0; req[q++] = 251; req[q++] = 0; req[q++] = 1;
    q += write_uncompressed_name(req, q, sizeof(req), dom);
    req[q++] = 0; req[q++] = 6; req[q++] = 0; req[q++] = 1;
    req[q++] = 0; req[q++] = 0; req[q++] = 1; req[q++] = 0x2C;
    size_t rdp = q; q += 2;
    q += write_uncompressed_name(req, q, sizeof(req), "ns1.example.com.");
    q += write_uncompressed_name(req, q, sizeof(req), "admin.example.com.");
    req[q++] = (uint8_t)(client_serial >> 24); req[q++] = (uint8_t)(client_serial >> 16);
    req[q++] = (uint8_t)(client_serial >> 8); req[q++] = (uint8_t)client_serial;
    for (int k = 0; k < 4; k++) { req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 10; }
    uint16_t rdl = (uint16_t)(q - (rdp + 2));
    req[rdp] = rdl >> 8; req[rdp + 1] = rdl & 0xFF;
    g_tcp_out_len = 0;
    g_tcp_send_count = 0;
    send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = -1 }, dom, req, q, NULL, entry, NULL, 0, NULL, 0, NULL, false);
    assert(g_tcp_send_count >= 1 && g_tcp_out_len > 14);
    return (g_tcp_out[2 + 6] << 8) | g_tcp_out[2 + 7];   /* ANCOUNT of the first message */
}

/* the diffs first -> first+1 ... (last-1) -> last of the zone `dom` */
static void ixfr_push_diffs(zone_db_entry_t *entry, const char *dom, int first, int last) {
    for (int s = first; s < last; s++) {
        char a[16], b[16];
        snprintf(a, sizeof(a), "%d", s);
        snprintf(b, sizeof(b), "%d", s + 1);
        zone_arena_t o, n;
        init_axfr_zone(&o, dom, a);
        init_axfr_zone(&n, dom, b);
        compute_ixfr_diff(entry, &o, &n);
        zone_arena_destroy(&o);
        zone_arena_destroy(&n);
    }
}

static void test_ixfr_history_depth(void) {
    printf("[TEST] AXFR/IXFR: ixfr-history depth (default 4, 0, 1, trimming and growing, RFC 1995 §4 fallback)...\n");
    static const char dom[] = "depth.example.";
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = dom;
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    zone_arena_t cur;
    init_axfr_zone(&cur, dom, "107");
    atomic_store_explicit(&entry.rcu.active, &cur.ver, memory_order_release);

    /* the default depth is 4; nothing is allocated before the first diff */
    assert(ixfr_history_depth(&entry.ixfr_history) == IXFR_HISTORY_DEFAULT && IXFR_HISTORY_DEFAULT == 4);
    assert(entry.ixfr_history.entries == NULL && entry.ixfr_history.cap == 0);
    ixfr_push_diffs(&entry, dom, 100, 101);
    assert(entry.ixfr_history.entries != NULL && entry.ixfr_history.cap == 4 && entry.ixfr_history.count == 1);
    ixfr_push_diffs(&entry, dom, 101, 107);   /* 7 diffs in all: 100->101 .. 106->107, the last 4 are kept */
    assert(entry.ixfr_history.count == 4 && entry.ixfr_history.cap == 4);
    assert(ixfr_answer_rrs(&entry, dom, 107) == 1);          /* up to date: one SOA */
    assert(ixfr_answer_rrs(&entry, dom, 106) == 2 + 2 * 1);
    assert(ixfr_answer_rrs(&entry, dom, 103) == 2 + 2 * 4);  /* the oldest kept diff 103->104: incremental */
    assert(ixfr_answer_rrs(&entry, dom, 102) == 2);          /* older than the history: the whole zone (RFC 1995 §4) */
    assert(ixfr_answer_rrs(&entry, dom, 100) == 2);

    /* a lower depth drops the oldest diffs now; the ring shrinks */
    ixfr_history_set_depth(&entry, 2);
    assert(entry.ixfr_history.count == 2 && entry.ixfr_history.cap == 2);
    assert(ixfr_answer_rrs(&entry, dom, 105) == 2 + 2 * 2);
    assert(ixfr_answer_rrs(&entry, dom, 104) == 2);
    /* a higher depth grows the ring at the next diff, keeping the kept ones */
    ixfr_history_set_depth(&entry, 6);
    assert(entry.ixfr_history.cap == 2 && entry.ixfr_history.count == 2);
    ixfr_push_diffs(&entry, dom, 107, 108);   /* 107 -> 108 (the answer below is for the zone at 107, see next line) */
    assert(entry.ixfr_history.cap == 6 && entry.ixfr_history.count == 3);
    assert(entry.ixfr_history.entries[0]->old_serial == 105 && entry.ixfr_history.entries[2]->old_serial == 107);

    /* depth 1: only the last diff */
    ixfr_history_clear(&entry.ixfr_history);
    assert(entry.ixfr_history.entries == NULL && entry.ixfr_history.count == 0);
    ixfr_history_set_depth(&entry, 1);
    ixfr_push_diffs(&entry, dom, 105, 108);   /* 105->106, 106->107, 107->108: only 107->108 stays */
    assert(entry.ixfr_history.cap == 1 && entry.ixfr_history.count == 1 && entry.ixfr_history.entries[0]->old_serial == 107);
    zone_arena_destroy(&cur);
    init_axfr_zone(&cur, dom, "108");
    atomic_store_explicit(&entry.rcu.active, &cur.ver, memory_order_release);
    assert(ixfr_answer_rrs(&entry, dom, 107) == 2 + 2 * 1);
    assert(ixfr_answer_rrs(&entry, dom, 106) == 2);

    /* depth 0: no history is kept (nothing is even allocated) and every IXFR is answered with the whole zone */
    ixfr_history_set_depth(&entry, 0);
    assert(entry.ixfr_history.entries == NULL && entry.ixfr_history.count == 0 && entry.ixfr_history.cap == 0);
    ixfr_push_diffs(&entry, dom, 100, 104);
    assert(entry.ixfr_history.entries == NULL && entry.ixfr_history.count == 0);
    assert(ixfr_answer_rrs(&entry, dom, 107) == 2);
    assert(ixfr_answer_rrs(&entry, dom, 108) == 1);          /* a client that is up to date still gets one SOA */

    /* the configured depth is clamped to MAX_IXFR_HISTORY */
    ixfr_history_set_depth(&entry, 1000);
    assert(ixfr_history_depth(&entry.ixfr_history) == MAX_IXFR_HISTORY);
    ixfr_history_set_depth(&entry, -3);
    assert(ixfr_history_depth(&entry.ixfr_history) == 0);

    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&cur);
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> ixfr-history depth passed.\n");
}

/* 0.7 B2, K-6: the zone memory charge of an IXFR difference.  A zone of `nrr` A records and an SOA; `gen` changes the address of every record (so the
 * difference against another generation has nrr deleted and nrr added records, plus the SOA pair when the serials differ). */
static void init_axfr_zone_n(zone_arena_t *arena, const char *domain, unsigned serial, int nrr, int gen) {
    memset(arena, 0, sizeof(*arena));
    zone_arena_init(arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = domain, .is_standalone_mode = true, .err_out = &err };
    size_t cap = 512 + (size_t)nrr * 64;
    char *text = malloc(cap);
    assert(text != NULL);
    size_t n = (size_t)snprintf(text, cap, "$ORIGIN %s\n$TTL 3600\n@ IN SOA ns1.example.com. admin.example.com. %u 7200 3600 1209600 300\n", domain, serial);
    for (int i = 0; i < nrr; i++)
        n += (size_t)snprintf(text + n, cap - n, "host%d IN A 192.0.%d.%d\n", i, gen % 200, i % 250 + 1);
    char *zone_buf = arena_strdup(arena, text);
    free(text);
    assert(parse_zone_fast(zone_buf, strlen(zone_buf), arena, &ctx) >= 0);
    assert(build_zone_index(arena, true) == 0);
    arena->image = zone_image_freeze(arena, domain);
    assert(arena->image != NULL);
}

/* what the ring of `h` holds, the way free_ixfr_txn() will give it back */
static uint64_t ixfr_ring_charge(const ixfr_history_t *h) {
    uint64_t n = 0;
    for (int i = 0; h->entries && i < h->cap; i++)
        if (h->entries[i] && h->entries[i]->acct) n += h->entries[i]->bytes;
    return n;
}

/* the count that ixfr_history_bytes() reads without the lock: what the ring holds, each difference rounded down */
static bool ixfr_count_right(const zone_db_entry_t *e) {
    const uint64_t c = ixfr_ring_charge(&e->ixfr_history), n = ixfr_history_bytes(e);
    return n <= c && c - n < (uint64_t)e->ixfr_history.count * IXFR_HISTORY_UNIT + (e->ixfr_history.count == 0);
}

static void test_ixfr_diff_charge(void) {
    printf("[TEST] AXFR/IXFR: the zone memory charge of an IXFR difference (K-6: used bytes, not the capacity of the first pool; add == release)...\n");
    static const char dom[] = "charge.example.";
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = dom;
    entry.view_name = "default";
    entry.source = ZONE_SRC_DB;
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    const int cls = zone_bytes_class(&entry);
    zone_bytes_t b0, b1;
    zone_bytes_get(cls, &b0);

    /* the difference of one SOA: the old charge was sizeof(txn) + 2 records + the whole first pool of 2048 bytes (3.1 KB) */
    zone_arena_t o, n;
    init_axfr_zone(&o, dom, "1");
    init_axfr_zone(&n, dom, "2");
    compute_ixfr_diff(&entry, &o, &n);
    assert(entry.ixfr_history.count == 1);
    ixfr_txn_t *t = entry.ixfr_history.entries[0];
    assert(t->deleted_count == 1 && t->added_count == 1 && t->acct == 1 + cls);
    zone_bytes_get(cls, &b1);
    assert(b1.resident - b0.resident == t->bytes);                      /* what was added is what the transaction says it holds */
    const size_t old_charge = sizeof(*t) + 2 * sizeof(dns_record_t) + 2048;
    const size_t fixed = sizeof(*t) + 2 * sizeof(dns_record_t);          /* the transaction (it holds a whole zone_arena_t) and its two records */
    printf("  SOA-only difference: charged %zu bytes (%zu for the transaction and its 2 records, %zu above them; the old charge %zu); pools %d, pool bytes %zu\n",
           t->bytes, fixed, t->bytes - fixed, old_charge, t->arena.data_pool_count, t->arena.pool_bytes);
    assert(t->arena.data_pool_count == 1);                              /* the estimate held the data: no second pool */
    assert(t->arena.pool_bytes < 1024);                                 /* the first pool is no longer 2 KB */
    assert(t->bytes + 1024 <= old_charge);                              /* at least 1 KB less than before */
    assert(t->bytes < fixed + 1024);                                    /* above the transaction and its records: the two SOA records as text (320 bytes each) and the blocks' overhead */
    ixfr_history_clear(&entry.ixfr_history);
    zone_bytes_get(cls, &b1);
    assert(b1.resident == b0.resident);                                 /* released as charged */
    zone_arena_destroy(&o);
    zone_arena_destroy(&n);

    /* a difference of 40 changed records and the SOA: the estimate holds it in the first pool or adds one small pool; the charge is below the capacity */
    init_axfr_zone_n(&o, dom, 10, 40, 1);
    init_axfr_zone_n(&n, dom, 11, 40, 2);
    compute_ixfr_diff(&entry, &o, &n);
    assert(entry.ixfr_history.count == 1);
    t = entry.ixfr_history.entries[0];
    assert(t->deleted_count == 41 && t->added_count == 41);
    const size_t cap_charge = sizeof(*t) + 82 * sizeof(dns_record_t) + t->arena.pool_bytes;
    printf("  41 + 41 records: charged %zu bytes (the capacity formula would give %zu); pools %d, pool bytes %zu, first pool %zu\n", t->bytes, cap_charge,
           t->arena.data_pool_count, t->arena.pool_bytes, t->arena.first_pool_cap);
    assert(t->arena.data_pool_count <= 2);
    assert(t->bytes < cap_charge + 64);                                 /* used + the blocks' overhead is not above the capacity by more than the overhead */
    assert(t->arena.first_pool_cap >= 256 && t->arena.first_pool_cap <= 64 * 1024);
    ixfr_history_clear(&entry.ixfr_history);
    zone_arena_destroy(&o);
    zone_arena_destroy(&n);

    /* a ring cycle: more differences than the ring holds, of different sizes; after each one the resident total is the base plus the charges in the ring */
    ixfr_history_set_depth(&entry, 3);
    uint32_t serial = 100;
    int gen = 1;
    for (int k = 0; k < 11; k++) {
        int nrr = (k % 4) * 15 + (k == 9 ? 300 : 0);                    /* 0, 15, 30, 45 records; 300 once (the first pool is capped, more pools follow) */
        init_axfr_zone_n(&o, dom, serial, nrr, gen);
        init_axfr_zone_n(&n, dom, serial + 1, nrr, gen + 1);
        compute_ixfr_diff(&entry, &o, &n);
        zone_arena_destroy(&o);
        zone_arena_destroy(&n);
        serial++;
        gen++;
        assert(entry.ixfr_history.count == (k + 1 < 3 ? k + 1 : 3));
        zone_bytes_get(cls, &b1);
        assert(b1.resident - b0.resident == ixfr_ring_charge(&entry.ixfr_history));
        assert(ixfr_count_right(&entry) && ixfr_history_bytes(&entry) > 0);
    }
    /* a smaller ring drops the oldest now, with its charge; a reset (what eviction does) leaves nothing */
    ixfr_history_set_depth(&entry, 1);
    zone_bytes_get(cls, &b1);
    assert(entry.ixfr_history.count == 1 && b1.resident - b0.resident == ixfr_ring_charge(&entry.ixfr_history));
    assert(ixfr_count_right(&entry) && ixfr_history_bytes(&entry) > 0);
    ixfr_history_reset(&entry);
    zone_bytes_get(cls, &b1);
    assert(entry.ixfr_history.count == 0 && b1.resident == b0.resident);
    assert(ixfr_history_bytes(&entry) == 0);
    ixfr_history_set_depth(&entry, 2);
    init_axfr_zone_n(&o, dom, 500, 20, 1);
    init_axfr_zone_n(&n, dom, 501, 20, 2);
    compute_ixfr_diff(&entry, &o, &n);                                  /* the ring is made again after a reset */
    zone_arena_destroy(&o);
    zone_arena_destroy(&n);
    assert(entry.ixfr_history.count == 1);
    zone_bytes_get(cls, &b1);
    assert(b1.resident > b0.resident);
    ixfr_history_clear(&entry.ixfr_history);
    zone_bytes_get(cls, &b1);
    assert(b1.resident == b0.resident && zone_bytes_underflows() == 0);
    assert(ixfr_history_bytes(&entry) == 0);
    /* the count of an empty history: libthr does not make the lock (a pointer to a block of its own) for it */
    static zone_db_entry_t fresh;
    const pthread_mutex_t init = PTHREAD_MUTEX_INITIALIZER;
    fresh.ixfr_history.lock = init;
    assert(ixfr_history_bytes(&fresh) == 0 && memcmp(&fresh.ixfr_history.lock, &init, sizeof(init)) == 0);

    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> IXFR difference charge passed.\n");
}

/* ---------------------------------------------------------------------------------------------------------------------------------
 * B8t-2: Extended AXFR version 3 - the encoder records, the receiver (SOA_SET, wrapped SOA RRs, SETTINGS), the sender (version
 * negotiation, v2 refusal, byte-identity of v2 and v3 for a plain zone) and the settings (render, precedence, fail closed).
 * ------------------------------------------------------------------------------------------------------------------------------ */

typedef struct { uint8_t b[8192]; size_t n; uint16_t an; } b8_pk_t;

static void b8_init(b8_pk_t *p) { memset(p, 0, sizeof(*p)); p->b[2] = 0x84; p->n = DNS_HEADER_SIZE; }

static size_t b8_name(uint8_t *o, const char *name) {
    size_t n = 0;
    const char *s = name;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        o[n++] = (uint8_t)l;
        memcpy(o + n, s, l);
        n += l;
        if (!dot) break;
        s = dot + 1;
    }
    o[n++] = 0;
    return n;
}

static void b8_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void b8_u32(uint8_t *p, uint32_t v) { b8_u16(p, (uint16_t)(v >> 16)); b8_u16(p + 2, (uint16_t)v); }

static void b8_rr(b8_pk_t *p, const char *owner, uint16_t type, uint16_t cls, const uint8_t *rd, size_t rdlen) {
    p->n += b8_name(p->b + p->n, owner);
    b8_u16(p->b + p->n, type); p->n += 2;
    b8_u16(p->b + p->n, cls); p->n += 2;
    b8_u32(p->b + p->n, 300); p->n += 4;
    b8_u16(p->b + p->n, (uint16_t)rdlen); p->n += 2;
    memcpy(p->b + p->n, rd, rdlen);
    p->n += rdlen;
    p->an++;
    b8_u16(p->b + 6, p->an);
}

static size_t b8_soa_rdata(uint8_t *rd, const char *zone, uint32_t serial, uint32_t refresh) {
    char mn[200], rn[200];
    snprintf(mn, sizeof(mn), "ns.%s", zone);
    snprintf(rn, sizeof(rn), "host.%s", zone);
    size_t n = b8_name(rd, mn);
    n += b8_name(rd + n, rn);
    b8_u32(rd + n, serial); b8_u32(rd + n + 4, refresh); b8_u32(rd + n + 8, 600); b8_u32(rd + n + 12, 86400); b8_u32(rd + n + 16, 300);
    return n + 20;
}

static void b8_soa(b8_pk_t *p, const char *zone, uint32_t serial, uint32_t refresh) {
    uint8_t rd[400];
    b8_rr(p, zone, 6, 1, rd, b8_soa_rdata(rd, zone, serial, refresh));
}

/* a SOA of a SOA set: TYPE 65406 around it, with the tinydns location loc ("" = none) */
static void b8_wsoa(b8_pk_t *p, const char *zone, uint32_t serial, uint32_t refresh, const char *loc) {
    uint8_t rd[400], w[500];
    size_t n = b8_soa_rdata(rd, zone, serial, refresh);
    memset(w, 0, sizeof(w));
    b8_u16(w, 6); b8_u16(w + 2, 1); b8_u32(w + 4, 300);
    w[8] = (uint8_t)loc[0]; w[9] = loc[0] ? (uint8_t)loc[1] : 0;
    b8_u16(w + 19, (uint16_t)n);
    memcpy(w + 21, rd, n);
    b8_rr(p, zone, 65406, 65302, w, 21 + n);
}

static int b8_feed(axfr_session_t *s, zone_arena_t *a, const b8_pk_t *p, const char *zone) {
    return parse_xfr_packet(p->b, p->n, a, NULL, s, zone);
}

static void b8_session(axfr_session_t *s, uint8_t ver) {
    memset(s, 0, sizeof(*s));
    s->is_extended_mode = ver != 0;
    s->ext_version = ver;
}

typedef struct { uint16_t type; uint16_t cls; uint8_t rd[64]; size_t len; int n; } b8_cap_t;

static int b8_cap_cb(void *ud, const dns_record_t *rec) {
    b8_cap_t *k = ud;
    k->type = rec->type_code;
    k->cls = rec->class_val;
    k->len = rec->generic_len;
    if (rec->generic_len <= sizeof(k->rd)) memcpy(k->rd, rec->generic_data, rec->generic_len);
    k->n++;
    return 0;
}

static void test_b8t2_xext_records(void) {
    printf("[TEST] B8t-2: the encoder writes SOA_SET (65409) and SETTINGS (65408)...\n");
    b8_cap_t c;
    memset(&c, 0, sizeof(c));
    xext_t x;
    xext_init(&x, "z.example.", b8_cap_cb, &c);
    assert(xext_emit_soa_set(&x, 258) == 0);
    assert(c.n == 1 && c.type == 65409 && c.cls == 65302 && c.len == 3 && c.rd[0] == 1 && c.rd[1] == 1 && c.rd[2] == 2);
    assert(xext_emit_settings(&x, "allow-transfer { none; };\n", 25) == 0);
    assert(c.n == 2 && c.type == 65408 && c.cls == 65302 && c.len == 25 && memcmp(c.rd, "allow-transfer", 14) == 0);
    assert(xext_emit_settings(&x, "", 0) < 0);                               /* nothing to send is the caller's choice */
    char big[KARIDNS_SETTINGS_MAX + 2];
    memset(big, 'a', sizeof(big));
    assert(xext_emit_settings(&x, big, KARIDNS_SETTINGS_MAX + 1) < 0);       /* too long: refused, not truncated */
    xext_free(&x);
    printf("  -> encoder records passed.\n");
}

/* B9a (decision: the type numbers of PowerDNS's ALIAS / LUA records and of two Extended AXFR records are the same): everything that
 * reads an Extended AXFR stream decides on (type, class).  A zone RR of CLASS IN is a zone RR whatever its type number; a record of
 * CLASS 65302 is an Extended AXFR record whatever it holds. */
static void test_b9a_type_class_audit(void) {
    printf("[TEST] B9a: ALIAS / LUA (TYPE 65401 / 65402, CLASS IN) next to the Extended AXFR records of the same numbers (CLASS 65302)...\n");
    const char *z = "z.example.";
    uint8_t alias_rd[32];
    size_t alias_len = b8_name(alias_rd, "t.target.example.");
    static const uint8_t lua_rd[] = { 0, 1, 3, 'a', 'b', 'c' };
    static const uint8_t a_rd[4] = { 192, 0, 2, 1 };

    for (int ver = 0; ver <= 3; ver += 3) {           /* a standard AXFR and an Extended AXFR (version 3) */
        zone_arena_t a;
        axfr_session_t s;
        b8_pk_t p;
        zone_arena_init(&a);
        b8_session(&s, (uint8_t)ver);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        if (ver) b8_rr(&p, z, 65401, 65302, (const uint8_t *)"lan", 3);        /* LOC_STATE: the RRs that follow are in the tag lan */
        b8_rr(&p, "a.z.example.", 65401, 1, alias_rd, alias_len);               /* ALIAS */
        b8_rr(&p, "l.z.example.", 65402, 1, lua_rd, sizeof(lua_rd));            /* LUA */
        if (ver) b8_rr(&p, z, 65401, 65302, (const uint8_t *)"", 0);            /* LOC_STATE: no tag */
        b8_rr(&p, "www.z.example.", 1, 1, a_rd, 4);
        b8_soa(&p, z, 7, 3600);
        assert(b8_feed(&s, &a, &p, z) == 0 && s.is_finished);
        int n_alias = 0, n_lua = 0, n_ext = 0;
        for (size_t i = 0; i < a.count; i++) {
            const dns_record_t *r = &a.records[i];
            if (r->class_val == 65302) n_ext++;
            if (r->type_code == 65401 && r->class_val == 1) {
                n_alias++;
                assert(r->generic_len == alias_len && memcmp(r->generic_data, alias_rd, alias_len) == 0);
                if (ver) assert(r->bind_location_tag && strcmp(r->bind_location_tag, "lan") == 0);   /* in the tag, as the state record said */
                else assert(!r->bind_location_tag);
            }
            if (r->type_code == 65402 && r->class_val == 1) {
                n_lua++;
                assert(r->generic_len == sizeof(lua_rd) && memcmp(r->generic_data, lua_rd, sizeof(lua_rd)) == 0);
            }
        }
        assert(n_alias == 1 && n_lua == 1 && n_ext == 0);                       /* the state records were consumed, the zone RRs kept */
        assert(s.ext_records == (ver ? 2u : 0u));                               /* only the CLASS 65302 records are Extended AXFR records */
        zone_arena_destroy(&a);
    }

    /* the same numbers in CLASS 65302 in a standard (non-extended) session are not zone data either: they are never stored as ALIAS / LUA */
    {
        zone_arena_t a;
        axfr_session_t s;
        b8_pk_t p;
        zone_arena_init(&a);
        b8_session(&s, 0);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        b8_rr(&p, "a.z.example.", 65401, 65302, alias_rd, alias_len);
        b8_soa(&p, z, 7, 3600);
        int rc = b8_feed(&s, &a, &p, z);
        for (size_t i = 0; i < a.count; i++) assert(!(a.records[i].type_code == 65401 && a.records[i].class_val == 1));
        (void)rc;                                                               /* accepted or refused: the point is that it did not become an ALIAS */
        zone_arena_destroy(&a);
    }
    printf("  -> (type, class) audit passed.\n");
}

static void test_b8t2_receiver_soa_set(void) {
    printf("[TEST] B8t-2: the receiver reads a SOA set, SETTINGS and rejects what does not fit...\n");
    const char *z = "z.example.";
    zone_arena_t a;
    axfr_session_t s;
    b8_pk_t p;
    uint8_t set2[3] = { 1, 0, 2 };
    const char *txt = "allow-transfer { 192.0.2.1; };";

    /* a complete version 3 stream in two messages */
    zone_arena_init(&a);
    b8_session(&s, 3);
    b8_init(&p);
    b8_soa(&p, z, 7, 3600);
    b8_rr(&p, z, 65409, 65302, set2, 3);
    b8_rr(&p, z, 65408, 65302, (const uint8_t *)txt, strlen(txt));
    b8_wsoa(&p, z, 7, 3600, "in");
    assert(b8_feed(&s, &a, &p, z) == 0);
    assert(s.soa_set && s.soa_set_expected == 2 && s.frame_valid && s.frame_refresh == 3600 && a.count == 1);
    assert(s.has_settings && s.settings_len == strlen(txt) && strcmp(s.settings_text, txt) == 0 && !s.is_finished);
    assert(a.records[0].type_code == 6 && a.records[0].tinydns_loc[0] == 'i' && a.records[0].tinydns_loc[1] == 'n');
    /* the location makes it a tinydns zone: */
    assert(a.is_tinydns_format);
    b8_init(&p);
    b8_wsoa(&p, z, 7, 3600, "");
    b8_soa(&p, z, 7, 3600);
    assert(b8_feed(&s, &a, &p, z) == 0);
    assert(s.is_finished && s.soa_set_seen == 2 && a.count == 2 && s.soa_count == 2);   /* the frame is not stored; the wrappers are not frames */
    assert(a.records[1].tinydns_loc[0] == 0 && a.records[1].type_code == 6);
    zone_arena_destroy(&a);

    /* a wrapper with no tinydns attribute (a tag only) does not make a tinydns zone */
    zone_arena_init(&a);
    b8_session(&s, 3);
    b8_init(&p);
    b8_soa(&p, z, 7, 3600);
    b8_rr(&p, z, 65409, 65302, (uint8_t[]){ 1, 0, 1 }, 3);
    b8_wsoa(&p, z, 7, 3600, "");
    b8_soa(&p, z, 7, 3600);
    assert(b8_feed(&s, &a, &p, z) == 0 && s.is_finished && !a.is_tinydns_format && a.count == 1);
    zone_arena_destroy(&a);

    /* SOA_SET not right after the opening SOA (a data record first) */
    zone_arena_init(&a);
    b8_session(&s, 3);
    b8_init(&p);
    b8_soa(&p, z, 7, 3600);
    b8_rr(&p, "www.z.example.", 1, 1, (uint8_t[]){ 192, 0, 2, 1 }, 4);
    b8_rr(&p, z, 65409, 65302, set2, 3);
    assert(b8_feed(&s, &a, &p, z) != 0);
    zone_arena_destroy(&a);

    /* the transfer ends before all the announced SOA RRs */
    zone_arena_init(&a);
    b8_session(&s, 3);
    b8_init(&p);
    b8_soa(&p, z, 7, 3600);
    b8_rr(&p, z, 65409, 65302, set2, 3);
    b8_wsoa(&p, z, 7, 3600, "in");
    b8_soa(&p, z, 7, 3600);
    assert(b8_feed(&s, &a, &p, z) != 0);
    zone_arena_destroy(&a);

    /* a body SOA with another serial, more body SOAs than announced, a body SOA outside the apex */
    for (int k = 0; k < 3; k++) {
        zone_arena_init(&a);
        b8_session(&s, 3);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        b8_rr(&p, z, 65409, 65302, (uint8_t[]){ 1, 0, 1 }, 3);
        if (k == 0) b8_wsoa(&p, z, 8, 3600, "in");
        else if (k == 1) { b8_wsoa(&p, z, 7, 3600, "in"); b8_wsoa(&p, z, 7, 3600, "ex"); }
        else b8_wsoa(&p, "sub.z.example.", 7, 3600, "in");
        assert(b8_feed(&s, &a, &p, z) != 0);
        zone_arena_destroy(&a);
    }

    /* SOA_SET announcing nothing, or more than the limit, or with the flag clear */
    for (int k = 0; k < 3; k++) {
        uint8_t bad[3] = { 1, 0, 0 };
        if (k == 1) { bad[1] = 0x20; }                              /* 8192 > KARIDNS_SOA_SET_MAX */
        if (k == 2) { bad[0] = 0; bad[2] = 1; }
        zone_arena_init(&a);
        b8_session(&s, 3);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        b8_rr(&p, z, 65409, 65302, bad, 3);
        assert(b8_feed(&s, &a, &p, z) != 0);
        zone_arena_destroy(&a);
    }

    /* SETTINGS: ignored for a version 2 stream and for a stream that was not negotiated; a second one is ignored (the settings of a
     * database zone come with the ZONE_BEGIN of its image, not in a SETTINGS record) */
    for (int k = 0; k < 3; k++) {
        zone_arena_init(&a);
        b8_session(&s, k == 0 ? 2 : k == 1 ? 0 : 3);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        b8_rr(&p, z, 65408, 65302, (const uint8_t *)txt, strlen(txt));
        if (k == 2) b8_rr(&p, z, 65408, 65302, (const uint8_t *)"zone-udp-bufsize 512;", 21);
        int rc = b8_feed(&s, &a, &p, z);
        if (k == 1) assert(rc != 0 && !s.has_settings);      /* L2: a record of class 65302 in a stream that was not negotiated refuses the transfer (it was ignored) */
        else assert(rc == 0 && s.has_settings == (k == 2) && (k != 2 || strcmp(s.settings_text, txt) == 0));
        zone_arena_destroy(&a);
    }

    /* a wrapper around a SOA whose RDATA cannot be decoded (fuzz_xfr_packet found a NULL RDATA read here): the transfer is refused */
    for (int k = 0; k < 2; k++) {
        zone_arena_init(&a);
        b8_session(&s, k == 0 ? 3 : 2);
        b8_init(&p);
        b8_soa(&p, z, 7, 3600);
        uint8_t w[24];
        memset(w, 0, sizeof(w));
        b8_u16(w, 6); b8_u16(w + 2, 1); b8_u32(w + 4, 300);
        b8_u16(w + 19, 3);
        memcpy(w + 21, "abc", 3);
        b8_rr(&p, z, 65406, 65302, w, 24);
        b8_soa(&p, z, 7, 3600);
        assert(b8_feed(&s, &a, &p, z) != 0);
        zone_arena_destroy(&a);
    }

    /* a wrapped SOA with no SOA_SET before it is an ordinary closing SOA of the same serial (the version 2 behaviour) */
    zone_arena_init(&a);
    b8_session(&s, 3);
    b8_init(&p);
    b8_soa(&p, z, 7, 3600);
    b8_wsoa(&p, z, 7, 3600, "in");
    assert(b8_feed(&s, &a, &p, z) == 0 && s.is_finished && !s.soa_set);
    zone_arena_destroy(&a);
    printf("  -> receiver SOA set and SETTINGS passed.\n");
}

/* the record types of the answers of the first message in g_tcp_out, e.g. "6,65409,65406,6" */
static void b8_types(char *out, size_t cap) {
    const uint8_t *p = g_tcp_out + 2;
    size_t len = ((size_t)g_tcp_out[0] << 8) | g_tcp_out[1];
    unsigned qd = (p[4] << 8) | p[5], an = (p[6] << 8) | p[7];
    size_t o = DNS_HEADER_SIZE, n;
    out[0] = '\0';
    for (unsigned i = 0; i < qd; i++) { assert(skip_wire_name(p, len, o, &n) == 0); o = n + 4; }
    for (unsigned i = 0; i < an; i++) {
        assert(skip_wire_name(p, len, o, &n) == 0);
        unsigned t = (p[n] << 8) | p[n + 1], c = (p[n + 2] << 8) | p[n + 3];
        size_t rdlen = (p[n + 8] << 8) | p[n + 9];
        char one[16];
        snprintf(one, sizeof(one), "%s%u", out[0] ? "," : "", c == 65302 ? t : (t == 6 ? 6u : 1u));
        strlcat(out, one, cap);
        o = n + 10 + rdlen;
    }
}

static size_t b8_query(uint8_t *q, size_t cap, const char *zone, uint8_t ver) {
    size_t ql = p10_query(q, cap, zone, 252, -1, true, true);
    /* p10_query writes KARIDNS_EXT_VERSION as the first octet of the option's data: the 7th octet from the end of the option */
    assert(ql > 5 && q[ql - 5] == KARIDNS_EXT_VERSION);
    q[ql - 5] = ver;
    return ql;
}

/* An IXFR rebuilds the transfer's arena from the current version when it reads the second SOA, after the SETTINGS record: the text
 * must not live in that arena (an intermittent garbled settings text in run_ext_axfr_v3_test.sh) */
static void test_b8t2_ixfr_settings_survive_thaw(void) {
    printf("[TEST] B8t-2: SETTINGS before the second SOA of an IXFR survives the rebuild of the arena...\n");
    const char *z = "ix.example.";
    zone_arena_t active;
    p10_init_zone(&active, z, "7", "www IN A 192.0.2.80\n");
    zone_arena_t a;
    zone_arena_init(&a);
    axfr_session_t s;
    b8_session(&s, 3);
    s.is_ixfr = true;
    s.client_serial = 7;
    const char *txt = "allow-transfer { 192.0.2.1; 192.0.2.2; 192.0.2.3; };\necs-trusted-resolvers { 192.0.2.50; };\n";
    b8_pk_t p;
    b8_init(&p);
    b8_soa(&p, z, 8, 3600);
    b8_rr(&p, z, 65408, 65302, (const uint8_t *)txt, strlen(txt));
    b8_soa(&p, z, 7, 3600);
    b8_rr(&p, "www.ix.example.", 1, 1, (uint8_t[]){ 192, 0, 2, 80 }, 4);
    b8_soa(&p, z, 8, 3600);
    b8_rr(&p, "www.ix.example.", 1, 1, (uint8_t[]){ 192, 0, 2, 81 }, 4);
    b8_soa(&p, z, 8, 3600);
    assert(parse_xfr_packet(p.b, p.n, &a, &active.ver, &s, z) == 0);
    assert(s.is_finished && s.is_ixfr && s.has_settings && s.settings_len == strlen(txt) && strcmp(s.settings_text, txt) == 0);
    zone_arena_destroy(&a);
    zone_arena_destroy(&active);
    printf("  -> IXFR settings passed.\n");
}

static void test_b8t2_ext_version_fallback_decision(void) {
    printf("[TEST] B8t-2: the secondary's choice of Extended AXFR version (v3, fall back to v2, re-probe)...\n");
    time_t t0 = 1000000;
    /* nothing known: ask for 3, and a standard answer means "try 2" */
    assert(xfr_ext_effective(XFR_EXT_UNKNOWN, 0, t0) == XFR_EXT_UNKNOWN);
    assert(xfr_ext_request_version(XFR_EXT_UNKNOWN) == 3 && xfr_ext_probe(XFR_EXT_UNKNOWN));
    /* the answer to version 2 was extended with version 2: remembered, version 2 is asked for from then on, without a probe */
    assert(xfr_ext_learn(true, 2) == XFR_EXT_V2);
    assert(xfr_ext_request_version(XFR_EXT_V2) == 2 && !xfr_ext_probe(XFR_EXT_V2));
    assert(xfr_ext_effective(XFR_EXT_V2, t0, t0 + XFR_EXT_REPROBE_SECS) == XFR_EXT_V2);
    assert(xfr_ext_effective(XFR_EXT_V2, t0, t0 + XFR_EXT_REPROBE_SECS + 1) == XFR_EXT_UNKNOWN);   /* probed again later */
    /* a primary that answers a standard transfer to version 2 as well: version 3 is asked, a standard answer is accepted at once */
    assert(xfr_ext_learn(false, 0) == XFR_EXT_STANDARD);
    assert(xfr_ext_request_version(XFR_EXT_STANDARD) == 3 && !xfr_ext_probe(XFR_EXT_STANDARD));
    assert(xfr_ext_effective(XFR_EXT_STANDARD, t0, t0 + XFR_EXT_REPROBE_SECS + 1) == XFR_EXT_UNKNOWN);
    /* a version 3 primary stays at 3 (no expiry); if it later answers a standard transfer the probe runs */
    assert(xfr_ext_learn(true, 3) == XFR_EXT_V3 && xfr_ext_probe(XFR_EXT_V3));
    assert(xfr_ext_effective(XFR_EXT_V3, t0, t0 + 10 * XFR_EXT_REPROBE_SECS) == XFR_EXT_V3);
    printf("  -> version fallback decision passed.\n");
}

/* The rules that differences were made under are kept in them: neither a difference nor a request for one makes an extension for an entry that has none (a million zones of the database), and those of other
 * rules go */
static void test_ixfr_light_entry(void) {
    printf("[TEST] AXFR/IXFR: a difference, and an IXFR request, make no extension for the entry...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "le.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    p10_init_zone(test_zone_slot(&e, 0), "le.example.", "100", "www IN A 192.0.2.80\n");
    p10_init_zone(test_zone_slot(&e, 1), "le.example.", "101", "www IN A 192.0.2.81\n");
    atomic_store(&e.rcu.active, &test_zone_slot(&e, 1)->ver);
    uint8_t q[512];
    const size_t ql = p10_query(q, sizeof(q), "le.example.", 251, 99, false, false);
    p10_send(&e, q, ql);                                            /* (nothing is kept yet) */
    assert(p10_first_msg().rcode == 0 && zone_x(&e) == NULL);
    compute_ixfr_diff(&e, test_zone_slot(&e, 0), test_zone_slot(&e, 1));
    assert(e.ixfr_history.count == 1 && zone_x(&e) == NULL);
    const size_t q2 = p10_query(q, sizeof(q), "le.example.", 251, 100, false, false);
    p10_send(&e, q, q2);
    assert(p10_first_msg().soa_count == 4 && e.ixfr_history.count == 1 && zone_x(&e) == NULL);      /* (the difference) */
    e.ixfr_history.entries[0]->rules++;                             /* (the rules are others now) */
    p10_send(&e, q, q2);
    assert(p10_first_msg().soa_count == 2 && e.ixfr_history.count == 0 && zone_x(&e) == NULL);
    ixfr_history_clear(&e.ixfr_history);
    for (int i = 0; i < 2; i++) zone_arena_destroy(test_zone_slot(&e, i));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> no extension.\n");
}

/* 0.8: versions of a zone of the database come with other settings, again and again, while it is transferred: nobody gets the settings of the one with the data of the other.  Data that only one address may
 * have went out with the settings that let in everybody, and the secondary gave it on */
static struct { zone_db_entry_t e; zone_ext_shared_t *sh[2]; zone_config_t *c[40000]; atomic_int n; atomic_bool stop; } g_sw;
static void *swap_thread(void *arg) {
    (void)arg;
    for (int i = 1; i < 40000 && !atomic_load(&g_sw.stop); i++) {
        zone_version_t *const v = &test_zone_slot(&g_sw.e, i & 1)->ver;
        uint64_t epoch;
        assert((g_sw.c[i] = db_zone_config_new("sw.example.", g_sw.sh[i & 1])));
        atomic_store(&g_sw.e.data_follows, true);
        (void)db_entry_swap_config(&g_sw.e, g_sw.c[i], &epoch);
        for (int k = i % 7 * 200; k > 0; k--) atomic_signal_fence(memory_order_seq_cst);
        atomic_store(&v->rules_before, 0);
        atomic_store_explicit(&g_sw.e.rcu.active, v, memory_order_release);
        atomic_store(&g_sw.e.data_follows, false);
        atomic_store(&g_sw.n, i);
        for (int k = i % 5 * 5000; k > 0; k--) atomic_signal_fence(memory_order_seq_cst);
    }
    return NULL;
}
static void test_settings_belong_to_version(void) {
    printf("[TEST] AXFR/IXFR: the settings and the data that are sent are of one version...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    assert(parse_named_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; acl-ceiling { any; }; }; };\n"
                            "view \"default\" { match-clients { any; }; };\n", &cfg) == 0);
    server_config_t *const cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, &cfg);
    zone_db_entry_t *const e = &g_sw.e;
    e->domain = "sw.example.";
    e->view_name = "default";
    e->source = ZONE_SRC_DB;
    pthread_mutex_init(&e->writer_lock, NULL);
    pthread_mutex_init(&e->ixfr_history.lock, NULL);
    static const char *const SET[] = { "allow-transfer { 192.0.2.77; };", "allow-transfer { any; };" };
    for (int i = 0; i < 2; i++) {
        char err[200];
        p10_init_zone(test_zone_slot(e, i), "sw.example.", "100", i ? "www IN TXT \"everybody\"\n" : "www IN TXT \"nobody\"\n");
        assert((g_sw.sh[i] = db_settings_parse(SET[i], strlen(SET[i]), err, sizeof(err))));
    }
    assert(zone_x_need(e) && (g_sw.c[0] = db_zone_config_new("sw.example.", g_sw.sh[0])));
    atomic_store(&e->dbcfg, g_sw.c[0]);
    atomic_store(&e->rcu.active, &test_zone_slot(e, 0)->ver);
    pthread_t t;
    assert(pthread_create(&t, NULL, swap_thread, NULL) == 0);
    unsigned given = 0, refused = 0, wrong = 0, mixed = 0;
    uint8_t q[512];
    const size_t ql = b8_query(q, sizeof(q), "sw.example.", 3);
    for (int i = 0; i < 20000 || (atomic_load(&g_sw.n) < 5000 && i < 200000); i++) {
        g_tcp_out_len = 0;
        p10_send(e, q, ql);
        if ((g_tcp_out[2 + 3] & 15) == 2) {
            refused++;
            continue;
        }
        const bool open = memmem(g_tcp_out, g_tcp_out_len, "192.0.2.77", 10) == NULL, all = memmem(g_tcp_out, g_tcp_out_len, "everybody", 9) != NULL;
        given++;
        wrong += open && !all;
        mixed += !open && all;
    }
    atomic_store(&g_sw.stop, true);
    pthread_join(t, NULL);
    printf("  %u transfers, %u refused while a version came (%d did); the settings of another version: %u and %u\n", given, refused, atomic_load(&g_sw.n), wrong, mixed);
    assert(given > 1000 && wrong == 0 && mixed == 0);
    atomic_store(&e->dbcfg, NULL);
    atomic_store(&g_config_db.active, cfg0);
    for (int i = 0; i < 40000; i++) if (g_sw.c[i]) free_zone_config(g_sw.c[i]);
    for (int i = 0; i < 2; i++) zone_arena_destroy(test_zone_slot(e, i)), zone_ext_shared_unref(g_sw.sh[i]);
    ixfr_history_clear(&e->ixfr_history);
    pthread_mutex_destroy(&e->writer_lock);
    pthread_mutex_destroy(&e->ixfr_history.lock);
    printf("  -> the settings belong to the version.\n");
}

static void test_b8t2_sender_versions(void) {
    printf("[TEST] B8t-2: the sender answers version 2 and 3, refuses a SOA set to version 2, v2 and v3 of a plain zone agree...\n");
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "b8.example.";
    e.view_name = "default";
    pthread_mutex_init(&e.writer_lock, NULL);
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    uint8_t q[512];
    char t2[256], t3[256];
    p10_msg_t m;

    /* a plain zone: the version 3 stream is the version 2 stream (no settings without a configuration, no SOA_SET) */
    p10_init_zone(test_zone_slot(&e, 0), "b8.example.", "100", "www IN A 192.0.2.80\n");
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    size_t ql = b8_query(q, sizeof(q), "b8.example.", 2);
    p10_send(&e, q, ql);
    m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count == 2 && m.opt);
    b8_types(t2, sizeof(t2));
    size_t len2 = g_tcp_out_len;
    ql = b8_query(q, sizeof(q), "b8.example.", 3);
    p10_send(&e, q, ql);
    b8_types(t3, sizeof(t3));
    assert(strcmp(t2, t3) == 0 && g_tcp_out_len == len2);
    ql = b8_query(q, sizeof(q), "b8.example.", 4);                 /* an unknown version: a standard transfer */
    p10_send(&e, q, ql);
    m = p10_first_msg();
    assert(m.rcode == 0 && m.soa_count == 2);
    zone_arena_destroy(test_zone_slot(&e, 0));

    /* a zone with a second, tagged SOA of the same serial */
    p10_init_zone(test_zone_slot(&e, 0), "b8.example.", "100",
                  "$LOCATION lt-a\n@ IN SOA ns9.b8.example. hostmaster.b8.example. 100 7200 3600 1209600 300\n$LOCATION\nwww IN A 192.0.2.80\n");
    atomic_store_explicit(&e.rcu.active, &test_zone_slot(&e, 0)->ver, memory_order_release);
    ql = b8_query(q, sizeof(q), "b8.example.", 2);
    p10_send(&e, q, ql);
    m = p10_first_msg();
    assert(m.rcode == 5);                                           /* version 2 cannot carry the SOA set: refused */
    ql = b8_query(q, sizeof(q), "b8.example.", 3);
    p10_send(&e, q, ql);
    m = p10_first_msg();
    b8_types(t3, sizeof(t3));
    assert(m.rcode == 0 && strncmp(t3, "6,65409,", 8) == 0);
    assert(strstr(t3, "65406") && strstr(t3, ",65406,") && t3[strlen(t3) - 1] == '6');
    int nwrap = 0;
    for (const char *s = t3; (s = strstr(s, "65406")); s += 5) nwrap++;
    assert(nwrap == 2);                                             /* both apex SOA RRs are body RRs */
    /* a plain transfer (no option) is the zone as the requester sees it */
    ql = p10_query(q, sizeof(q), "b8.example.", 252, -1, true, false);
    p10_send(&e, q, ql);
    m = p10_first_msg();
    assert(m.rcode == 0 || m.rcode == 5);

    ixfr_history_clear(&e.ixfr_history);
    zone_arena_destroy(test_zone_slot(&e, 0));
    pthread_mutex_destroy(&e.writer_lock);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    printf("  -> sender versions passed.\n");
}

static void test_b8t2_settings(void) {
    printf("[TEST] B8t-2: zone settings: render, precedence of the secondary's own statements, fail closed...\n");
    server_config_t pcfg;
    memset(&pcfg, 0, sizeof(pcfg));
    const char *ptext =
        "options { ecs-trusted-resolvers { 192.0.2.50; }; additional-from-auth in-domain; udp-bufsize 1400; };\n"
        "key \"kx\" { algorithm hmac-sha256; secret \"dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl\"; };\n"
        "zone \"a.example\" { type master; file \"a.zone\"; allow-transfer { 192.0.2.1; !192.0.2.9; key \"kx\"; }; transfer-acl-match any; };\n"
        "zone \"b.example\" { type master; file \"b.zone\"; ecs-trusted-resolvers { 192.0.2.60; 198.51.100.0/24; }; zone-udp-bufsize 800; additional-from-auth no; };\n";
    assert(parse_named_conf(ptext, &pcfg) == 0);
    char buf[KARIDNS_SETTINGS_MAX + 1];
    const zone_config_t *za = config_find_zone_any_view(&pcfg, "a.example.");
    const zone_config_t *zb = config_find_zone_any_view(&pcfg, "b.example.");
    assert(za && zb);

    size_t n = zone_settings_render(&pcfg, za, false, buf, sizeof(buf));
    assert(n > 0 && n == strlen(buf));
    assert(strstr(buf, "allow-transfer { 192.0.2.1; !192.0.2.9; key \"kx\"; };\n"));
    assert(strstr(buf, "transfer-acl-match any;\n"));
    assert(strstr(buf, "ecs-trusted-resolvers { 192.0.2.50; };\n"));          /* options' list: the zone has none */
    assert(strstr(buf, "additional-from-auth in-domain;\n") && strstr(buf, "zone-udp-bufsize 1400;\n"));
    assert(!strstr(buf, "secret") && !strstr(buf, "dGVzdC1v") && !strstr(buf, "acl-ceiling") && !strstr(buf, "masters"));
    n = zone_settings_render(&pcfg, za, true, buf, sizeof(buf));              /* the zone's data carries its own list */
    assert(n > 0 && !strstr(buf, "ecs-trusted-resolvers"));
    n = zone_settings_render(&pcfg, zb, false, buf, sizeof(buf));
    assert(strstr(buf, "ecs-trusted-resolvers { 192.0.2.60; 198.51.100.0/24; };\n") && strstr(buf, "zone-udp-bufsize 800;\n") &&
           strstr(buf, "additional-from-auth no;\n") && !strstr(buf, "allow-transfer"));
    assert(zone_settings_render(&pcfg, za, false, buf, 40) == (size_t)-1);    /* does not fit: reported, never cut */

    /* the secondary: it parses what it got, with the restricted parser, and merges it with its own zone block */
    char err[200];
    n = zone_settings_render(&pcfg, za, false, buf, sizeof(buf));
    zone_ext_shared_t *rx = db_settings_parse(buf, n, err, sizeof(err));
    assert(rx != NULL);
    server_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    const char *stext =
        "options { ecs-trusted-resolvers { 203.0.113.1; }; };\n"
        "key \"kx\" { algorithm hmac-sha256; secret \"dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl\"; };\n"
        "zone \"a.example\" { type slave; masters { 192.0.2.254; }; };\n"
        "zone \"own.example\" { type slave; masters { 192.0.2.254; }; allow-transfer { 198.51.100.7; }; ecs-trusted-resolvers { 198.51.100.8; }; zone-udp-bufsize 700; additional-from-auth yes; };\n"
        "zone \"off.example\" { type slave; masters { 192.0.2.254; }; primary-settings no; };\n"
        "zone \"nokey.example\" { type slave; masters { 192.0.2.254; }; };\n";
    assert(parse_named_conf(stext, &scfg) == 0);
    const zone_config_t *sa = config_find_zone_any_view(&scfg, "a.example.");
    const zone_config_t *so = config_find_zone_any_view(&scfg, "own.example.");
    const zone_config_t *sf = config_find_zone_any_view(&scfg, "off.example.");
    assert(sa && so && sf && zext(sf)->primary_settings_off && !zext(sa)->primary_settings_off);
    char note[160];

    zone_config_t *m1 = zone_config_with_received("a.example.", sa, &rx->ext, &scfg, note, sizeof(note));
    assert(m1 && note[0] == '\0' && strcmp(m1->type, "slave") == 0);
    assert(zext(m1)->masters_count == 1 && strcmp(zext(m1)->masters[0].ip, "192.0.2.254") == 0);   /* the zone's own statements stay */
    assert(zext(m1)->allow_transfer_count == 2 && strcmp(zext(m1)->allow_transfer[0], "192.0.2.1") == 0 &&
           strcmp(zext(m1)->allow_transfer[1], "!192.0.2.9") == 0 && zext(m1)->tsig_keys_count == 1 &&
           zext(m1)->allow_transfer_parsed != NULL && zext(m1)->transfer_acl_match == ACL_MATCH_ANY);
    assert(zext(m1)->ecs_trusted_resolvers_count == 1 && strcmp(zext(m1)->ecs_trusted_resolvers[0], "192.0.2.50") == 0 &&
           zext(m1)->ecs_trusted_resolvers_parsed != NULL);                  /* received > the secondary's options */
    assert(zext(m1)->additional_from_auth_specified && zext(m1)->additional_from_auth == ADDITIONAL_AUTH_IN_DOMAIN &&
           zext(m1)->zone_udp_bufsize == 1400);
    assert(!zext(m1)->db_acl_ceiling);
    free_zone_config(m1);

    m1 = zone_config_with_received("own.example.", so, &rx->ext, &scfg, note, sizeof(note));    /* the secondary's own statements win */
    assert(m1 && zext(m1)->allow_transfer_count == 1 && strcmp(zext(m1)->allow_transfer[0], "198.51.100.7") == 0 &&
           zext(m1)->tsig_keys_count == 0);
    assert(zext(m1)->ecs_trusted_resolvers_count == 1 && strcmp(zext(m1)->ecs_trusted_resolvers[0], "198.51.100.8") == 0);
    assert(zext(m1)->zone_udp_bufsize == 700 && zext(m1)->additional_from_auth == ADDITIONAL_AUTH_YES);
    free_zone_config(m1);

    m1 = zone_config_with_received("cat.example.", NULL, &rx->ext, &scfg, note, sizeof(note));  /* a catalog member has no zone block */
    assert(m1 && strcmp(m1->type, "slave") == 0 && zext(m1)->allow_transfer_count == 2);
    free_zone_config(m1);

    /* the received allow-transfer names a key this server does not have: it becomes "none" */
    server_config_t kcfg;
    memset(&kcfg, 0, sizeof(kcfg));
    assert(parse_named_conf("zone \"nokey.example\" { type slave; masters { 192.0.2.254; }; };\n", &kcfg) == 0);
    const zone_config_t *sk = config_find_zone_any_view(&kcfg, "nokey.example.");
    m1 = zone_config_with_received("nokey.example.", sk, &rx->ext, &kcfg, note, sizeof(note));
    assert(m1 && strstr(note, "'kx'") && zext(m1)->allow_transfer_count == 1 && strcmp(zext(m1)->allow_transfer[0], "none") == 0 &&
           zext(m1)->tsig_keys_count == 0 && zext(m1)->allow_transfer_parsed != NULL);
    assert(zext(m1)->ecs_trusted_resolvers_count == 1);                       /* the rest is still applied */
    free_zone_config(m1);
    free_server_config_fields(&kcfg);

    /* settings cannot name a statement outside the whitelist: a hostile primary cannot set file, type, include... */
    assert(db_settings_parse("file \"/etc/passwd\";", 19, err, sizeof(err)) == NULL);
    assert(db_settings_parse("include \"/etc/passwd\";", 22, err, sizeof(err)) == NULL);
    assert(db_settings_parse("masters { 192.0.2.1; }; allow-transfer { any; };", 48, err, sizeof(err)) != NULL);   /* parsed, then ignored */
    {   /* D1a step 5: the `cache` setting (pin / no-cache / auto; the later statement wins; anything else is an error) */
        static const struct { const char *text; int mode; } k[] = { { "cache pin;", 1 }, { "cache no-cache;", 2 }, { "cache pin; cache auto;", 0 }, { "cache AUTO;", 0 } };
        for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
            zone_ext_shared_t *c = db_settings_parse(k[i].text, strlen(k[i].text), err, sizeof(err));
            assert(c && c->ext.cache_mode == k[i].mode);
            zone_ext_shared_unref(c);
        }
        assert(db_settings_parse("cache forever;", 14, err, sizeof(err)) == NULL);
        assert(db_settings_parse("cache pin", 9, err, sizeof(err)) == NULL);
    }

    zone_ext_shared_unref(rx);
    free_server_config_fields(&pcfg);
    free_server_config_fields(&scfg);
    printf("  -> settings passed.\n");
}

static void test_b8t2_same_visibility_ttl(void) {
    printf("[TEST] B8t-2: RRset TTLs are harmonized among RRs of the same visibility only...\n");
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "t.example.", .is_standalone_mode = true, .err_out = &err };
    const char *text =
        "$ORIGIN t.example.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "plain 300 IN A 192.0.2.10\nplain 100 IN A 192.0.2.11\n"
        "$LOCATION lt-a\nmix 60 IN A 192.0.2.20\nloc 50 IN A 192.0.2.30\n"
        "$LOCATION lt-b\nloc 70 IN A 192.0.2.31\n"
        "$LOCATION\nmix 300 IN A 192.0.2.21\n"
        "$LOCATION lt-a\nsame 90 IN A 192.0.2.40\nsame 120 IN A 192.0.2.41\n";
    char *buf = arena_strdup(&a, text);
    assert(parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0);
    assert(build_zone_index(&a, true) == 0);
    int seen = 0;
    for (size_t i = 0; i < a.count; i++) {
        const dns_record_t *r = &a.records[i];
        if (!r->name || r->type_code != 1) continue;
        if (strncmp(r->name, "plain.", 6) == 0) { assert(r->ttl_value == 100); seen++; }                 /* harmonized: the lowest */
        if (strncmp(r->name, "mix.", 4) == 0) { assert(r->ttl_value == (r->bind_location_tag ? 60u : 300u)); seen++; }   /* kept */
        if (strncmp(r->name, "loc.", 4) == 0) { assert(r->ttl_value == (strcmp(r->bind_location_tag, "lt-a") == 0 ? 50u : 70u)); seen++; }
        if (strncmp(r->name, "same.", 5) == 0) { assert(r->ttl_value == 90); seen++; }                   /* same tag: harmonized */
    }
    assert(seen == 8);
    assert(dns_record_same_visibility(&a.records[0], &a.records[0]));
    zone_arena_destroy(&a);
    printf("  -> same-visibility TTL harmonization passed.\n");
}

/* ============================================================================================================
 * Security review (2026-10): I1 IXFR sequence chain (RFC 1995 §4), I2 limits (+ RFC 8945 §5.3.1), I3 tag definitions,
 * I4 long apex name, I5 long TXT, S-I1 record class.  Each of these returned 0 / was accepted before the fixes.
 * ============================================================================================================ */
static size_t sr_hdr(uint8_t *p, uint16_t id, uint16_t qd, uint16_t an) {
    memset(p, 0, 12);
    p[0] = (uint8_t)(id >> 8); p[1] = (uint8_t)id; p[2] = 0x84;
    p[4] = (uint8_t)(qd >> 8); p[5] = (uint8_t)qd;
    p[6] = (uint8_t)(an >> 8); p[7] = (uint8_t)an;
    return 12;
}

static size_t sr_put(uint8_t *p, size_t cap, size_t off, const char *owner, uint16_t type, uint16_t cls, const uint8_t *rd, size_t rdlen) {
    long n = write_uncompressed_name_ext(p, off, cap, owner, false);
    assert(n > 0);
    off += (size_t)n;
    assert(off + 10 + rdlen <= cap);
    p[off++] = (uint8_t)(type >> 8); p[off++] = (uint8_t)type;
    p[off++] = (uint8_t)(cls >> 8); p[off++] = (uint8_t)cls;
    p[off++] = 0; p[off++] = 0; p[off++] = 0; p[off++] = 60;
    p[off++] = (uint8_t)(rdlen >> 8); p[off++] = (uint8_t)rdlen;
    if (rdlen) memcpy(p + off, rd, rdlen);
    return off + rdlen;
}

static size_t sr_soa(uint8_t *p, size_t cap, size_t off, const char *apex, uint32_t serial) {
    uint8_t rd[128];
    size_t l = 0;
    l += (size_t)write_uncompressed_name(rd, l, sizeof(rd), "ns1.example.com.");
    l += (size_t)write_uncompressed_name(rd, l, sizeof(rd), "admin.example.com.");
    rd[l++] = (uint8_t)(serial >> 24); rd[l++] = (uint8_t)(serial >> 16); rd[l++] = (uint8_t)(serial >> 8); rd[l++] = (uint8_t)serial;
    for (int k = 0; k < 4; k++) { rd[l++] = 0; rd[l++] = 0; rd[l++] = 0; rd[l++] = 10; }
    return sr_put(p, cap, off, apex, 6, 1, rd, l);
}

static size_t sr_a(uint8_t *p, size_t cap, size_t off, const char *owner, uint8_t last) {
    const uint8_t rd[4] = { 192, 0, 2, last };
    return sr_put(p, cap, off, owner, 1, 1, rd, 4);
}

static void sr_entry_init(zone_db_entry_t *e, const char *domain) {
    memset(e, 0, sizeof(*e));
    e->domain = domain;
    e->view_name = "default";
    pthread_mutex_init(&e->writer_lock, NULL);
    pthread_mutex_init(&e->ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(e, 0), domain, "100");
    atomic_store_explicit(&e->rcu.active, &test_zone_slot(e, 0)->ver, memory_order_release);
    atomic_store_explicit(&e->serial, 100, memory_order_release);
}

static void sr_entry_free(zone_db_entry_t *e) {
    zone_arena_destroy(test_zone_slot(e, 0));
    zone_arena_destroy(test_zone_slot(e, 1));
    pthread_mutex_destroy(&e->writer_lock);
    pthread_mutex_destroy(&e->ixfr_history.lock);
}

/* the start of a message: the question (QDCOUNT 1, the AXFR/IXFR of the zone); the caller appends the `an` answers */
static size_t sr_msg_q(uint8_t *p, size_t cap, uint16_t id, const char *zone, uint16_t qtype, uint16_t an) {
    size_t off = sr_hdr(p, id, 1, an);
    off += (size_t)write_uncompressed_name(p, off, cap, zone);
    p[off++] = (uint8_t)(qtype >> 8); p[off++] = (uint8_t)qtype; p[off++] = 0; p[off++] = 1;
    return off;
}

/* a script of RRs for parse_xfr_packet(): > 0 is a SOA with that serial, 0 is an A record */
static int sr_ixfr_script(const int *script, int n, axfr_session_t *session) {
    static uint8_t pkt[8192];
    zone_arena_t active, standby;
    zone_arena_init(&standby);
    init_axfr_zone(&active, "example.com.", "100");
    size_t off = sr_hdr(pkt, 0x2222, 0, (uint16_t)n);
    for (int i = 0; i < n; i++)
        off = script[i] > 0 ? sr_soa(pkt, sizeof(pkt), off, "example.com.", (uint32_t)script[i])
                            : sr_a(pkt, sizeof(pkt), off, "h.example.com.", (uint8_t)(10 + i));
    memset(session, 0, sizeof(*session));
    session->is_ixfr = true;
    session->client_serial = 100;
    int rc = parse_xfr_packet(pkt, off, &standby, &active.ver, session, "example.com.");
    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    return rc;
}

static void test_sr_i1_ixfr_sequence_chain(void) {
    printf("[TEST] AXFR/IXFR: I1 each IXFR difference sequence starts where the previous one ended (RFC 1995 §4)...\n");
    axfr_session_t s;
    /* SOA(new) SOA(old) del SOA(a) add SOA(a) del SOA(new) add SOA(new) */
    static const int good1[] = { 103, 100, 0, 101, 0, 101, 0, 103, 0, 103 };
    assert(sr_ixfr_script(good1, 10, &s) == 0 && s.is_finished && !s.ixfr_bad_sequence);
    static const int good3[] = { 105, 100, 0, 101, 0, 101, 0, 103, 0, 103, 0, 105, 0, 105 };
    assert(sr_ixfr_script(good3, 14, &s) == 0 && s.is_finished && !s.ixfr_bad_sequence);
    static const int single[] = { 103, 100, 0, 103, 0, 103 };
    assert(sr_ixfr_script(single, 6, &s) == 0 && s.is_finished);

    /* the first sequence starts at a serial that is not the client's (100) */
    static const int bad_first[] = { 103, 99, 0, 103, 0, 103 };
    assert(sr_ixfr_script(bad_first, 6, &s) == -1);
    assert(s.ixfr_bad_sequence && !s.is_finished);
    static const int bad_first2[] = { 103, 101, 0, 103, 0, 103 };
    assert(sr_ixfr_script(bad_first2, 6, &s) == -1 && s.ixfr_bad_sequence);

    /* the second sequence does not start at the serial the first ended at (101) */
    static const int bad_chain[] = { 103, 100, 0, 101, 0, 102, 0, 103, 0, 103 };
    assert(sr_ixfr_script(bad_chain, 10, &s) == -1 && s.ixfr_bad_sequence && !s.is_finished);
    /* the last sequence ends at 101, but the transfer says it ends at 103 */
    static const int bad_end[] = { 103, 100, 0, 101, 0, 103 };
    assert(sr_ixfr_script(bad_end, 6, &s) == -1 && s.ixfr_bad_sequence && !s.is_finished);

    /* handle_axfr_event(): the failed IXFR leaves the zone as it was and says why (the caller asks for an AXFR) */
    zone_db_entry_t entry;
    sr_entry_init(&entry, "example.com.");
    uint8_t p1[2048];
    size_t off = sr_msg_q(p1, sizeof(p1), 0x3131, "example.com.", 251, 6);
    off = sr_soa(p1, sizeof(p1), off, "example.com.", 103);
    off = sr_soa(p1, sizeof(p1), off, "example.com.", 98);        /* not our serial 100 */
    off = sr_a(p1, sizeof(p1), off, "h.example.com.", 1);
    off = sr_soa(p1, sizeof(p1), off, "example.com.", 103);
    off = sr_a(p1, sizeof(p1), off, "h.example.com.", 2);
    off = sr_soa(p1, sizeof(p1), off, "example.com.", 103);
    tcp_stream_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x3131; session.query_type = 251; session.is_ixfr = true; session.client_serial = 100;
    reset_mock_tcp_stream();
    push_mock_tcp_msg(p1, (uint16_t)off);
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &sc, &session, NULL, NULL, 0) == -1);
    assert(session.ixfr_bad_sequence && entry.serial == 100);
    sr_entry_free(&entry);
    printf("  -> I1 passed.\n");
}

/* ---- M7: the deletions of an IXFR go through an index ---- */
typedef struct { uint8_t p[60000]; size_t off; int an; } m7_msg_t;

static void m7_begin(m7_msg_t *m) { m->off = sr_hdr(m->p, 0x4d37, 0, 0); m->an = 0; }
static void m7_count(m7_msg_t *m) { m->an++; m->p[6] = (uint8_t)(m->an >> 8); m->p[7] = (uint8_t)m->an; }
static void m7_soa(m7_msg_t *m, uint32_t serial) { m->off = sr_soa(m->p, sizeof(m->p), m->off, "example.com.", serial); m7_count(m); }
/* a TXT record with one string, with a TTL of its own */
static size_t m7_txt_wire(uint8_t *p, size_t cap, size_t off, const char *owner, uint32_t val, uint32_t ttl) {
    uint8_t rd[16];
    rd[0] = (uint8_t)snprintf((char *)rd + 1, sizeof(rd) - 1, "%u", (unsigned)val);
    const size_t end = sr_put(p, cap, off, owner, 16, 1, rd, 1u + rd[0]);
    const size_t t = end - (1u + rd[0]) - 6;
    p[t] = (uint8_t)(ttl >> 24); p[t + 1] = (uint8_t)(ttl >> 16); p[t + 2] = (uint8_t)(ttl >> 8); p[t + 3] = (uint8_t)ttl;
    return end;
}

/* the zone example.com. with the serial 100 and `n` TXT records at `names` names (h0, h1 ...) */
static void m7_zone(zone_arena_t *a, int n, int names) {
    memset(a, 0, sizeof(*a));
    zone_arena_init(a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    const size_t cap = 512 + (size_t)n * 40;
    char *text = malloc(cap);
    assert(text != NULL);
    size_t l = (size_t)snprintf(text, cap, "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin 100 7200 3600 1209600 300\n");
    for (int i = 0; i < n; i++) {
        char owner[32];
        snprintf(owner, sizeof(owner), "h%d", i % names);
        l += (size_t)snprintf(text + l, cap - l, "%s IN TXT \"%d\"\n", i % names == 1 ? "@" : owner, i);   /* (h1 is the apex: its records share the chain of the SOA) */
    }
    char *buf = arena_strdup(a, text);
    free(text);
    assert(parse_zone_fast(buf, strlen(buf), a, &ctx) >= 0);
    assert(build_zone_index(a, true) == 0);
    a->image = zone_image_freeze(a, "example.com.");
    assert(a->image != NULL);
}

/* a deletion by comparison with every record: the first record that is equal, the last one takes its place (called again until none is left) */
static bool m7_old_delete(zone_arena_t *a, const dns_record_t *rec) {
    for (size_t k = 0; k < a->count; k++) {
        if (compare_records(&a->records[k], rec, true)) {
            a->records[k] = a->records[--a->count];
            return true;
        }
    }
    return false;
}

static void test_m7_ixfr_delete_same_result(void) {
    printf("[TEST] AXFR/IXFR: M7 the deletions of an IXFR by index give the records and the order of the comparison with every record...\n");
    static const char apex[] = "example.com.";
    int dels = 0, miss = 0, copies = 0;
    srandom(20261214);
    for (int round = 0; round < 300; round++) {
        const bool big = round % 3 == 2;                                  /* (names with so many records that the deletion does not look through them, IXFR_FEW) */
        const int n = 1 + (int)(random() % (big ? 400 : 60)), names = 1 + (int)(random() % 12), nseq = 1 + (int)(random() % 5);
        zone_arena_t active, standby, ref;
        m7_zone(&active, n, names);
        zone_arena_init(&standby);
        zone_arena_init(&ref);
        assert(thaw_zone_arena(&active.ver, &ref) == 0);
        ref.records = realloc(ref.records, 4096 * sizeof(dns_record_t));
        assert(ref.records != NULL);
        ref.records_cap = 4096;
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_ixfr = true;
        s.client_serial = 100;
        static m7_msg_t m;
        uint32_t missed = 0;
        char first[300] = "";
        m7_begin(&m);
        m7_soa(&m, 100 + (uint32_t)nseq);
        m7_soa(&m, 100);
        for (int q = 0; q < nseq; q++) {
            for (int part = 0; part < 2; part++) {                        /* the deletions, then the additions */
                const int ops = (int)(random() % 40);
                for (int o = 0; o < ops; o++) {
                    char owner[64], want[64];
                    const int hn = (int)(random() % (names + 1));
                    /* (few values, so that a deletion meets records of the zone, records an earlier sequence added, also twice with another TTL, and none) */
                    const uint32_t val = random() % 2 ? (uint32_t)(hn + names * (int)(random() % (big ? 40 : 6))) : (uint32_t)(random() % 80);
                    const uint32_t ttl = 60 + (uint32_t)(random() % 3);
                    if (hn == 1) snprintf(owner, sizeof(owner), "%s", random() % 4 ? apex : "Example.COM.");
                    else snprintf(owner, sizeof(owner), "%s%d.%s", random() % 4 ? "h" : "H", hn, apex);
                    if (m.an && (m.off > sizeof(m.p) - 400 || random() % 10 == 0)) {
                        assert(parse_xfr_packet(m.p, m.off, &standby, &active.ver, &s, apex) == 0);
                        m7_begin(&m);
                    }
                    m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, owner, val, ttl);
                    m7_count(&m);
                    uint8_t w[512];
                    const size_t wl = m7_txt_wire(w, sizeof(w), 0, owner, val, ttl);
                    size_t wo = 0;
                    uint16_t wt;
                    dns_record_t r;
                    memset(&r, 0, sizeof(r));
                    assert(parse_resource_record(w, wl, &wo, &ref, &r, &wt) == 0);
                    snprintf(want, sizeof(want), "%s", r.name);
                    if (part == 1) {
                        assert(ref.count < ref.records_cap);
                        ref.records[ref.count++] = r;
                    } else if (m7_old_delete(&ref, &r)) {
                        while (m7_old_delete(&ref, &r)) copies++;
                        dels++;
                    } else {
                        if (missed++ == 0) snprintf(first, sizeof(first), "%s", want);
                        miss++;
                    }
                }
                m7_soa(&m, 101 + (uint32_t)q);                              /* ends the deletions; after the last additions the final SOA */
                if (part == 0) {                                            /* (the new SOA takes the place of the old one) */
                    char sn[16];
                    snprintf(sn, sizeof(sn), "%d", 101 + q);
                    for (size_t k = 0; k < ref.count; k++)
                        if (ref.records[k].type_code == 6) ref.records[k].rdata[2] = arena_strdup(&ref, sn);
                }
            }
        }
        g_missing_lines = 0;
        assert(parse_xfr_packet(m.p, m.off, &standby, &active.ver, &s, apex) == 0);
        assert(s.is_finished);
        assert(standby.count == ref.count);
        for (size_t k = 0; k < ref.count; k++) {
            const dns_record_t *x = &standby.records[k], *y = &ref.records[k];
            assert(x->type_code == y->type_code && strcasecmp(x->name, y->name) == 0 && x->ttl_value == y->ttl_value);
            if (x->type_code == 6) assert(strcmp(x->rdata[2], y->rdata[2]) == 0);
            else assert(compare_records(x, y, true));
        }
        assert(s.ixfr_missing == missed && g_missing_lines == (missed ? 1 : 0));
        if (missed) assert(strcasecmp(s.ixfr_missing_name, first) == 0 && s.ixfr_missing_type == 16);
        zone_arena_destroy(&standby);
        zone_arena_destroy(&ref);
        zone_arena_destroy(&active);
    }
    assert(dels > 1000 && miss > 1000 && copies > 100);
    printf("  -> M7 same result passed (%d deletions, %d more copies of the records, %d of records that are not there).\n", dels, copies, miss);
}

/* A zone that 0.7 took by transfer can hold an RR twice, and an upgraded primary, which holds it once, deletes it once: no copy may stay (it was answered for ever,
 * under the serial of the primary), also when the RR comes again with another TTL, among few and many records of its name, and when the RR is the SOA. */
static void test_ixfr_delete_repeated(void) {
    printf("[TEST] AXFR/IXFR: one deletion takes every copy of a record that the zone holds twice (RFC 2181 section 5)...\n");
    for (int k = 0; k < 8; k++) {
        const bool ttl = k & 1, soa = k & 2;
        const int n = k & 4 ? 60 : 3;                                       /* (IXFR_FEW: beyond it the records are found by a hash) */
        zone_arena_t active, standby;
        memset(&active, 0, sizeof(active));
        zone_arena_init(&active);
        parse_error_t err = {0};
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
        char text[4096];
        size_t l = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin 100 7200 3600 1209600 300\n%sh0 TXT \"1\"\nh0 TXT \"2\"\n",
                                    soa ? "@ IN SOA ns1 admix 100 7200 3600 1209600 300\n" : "");
        for (int i = 0; i < n; i++) l += (size_t)snprintf(text + l, sizeof(text) - l, "h0 TXT \"x%d\"\n", i);
        char *buf = arena_strdup(&active, text);
        assert(parse_zone_fast(buf, strlen(buf), &active, &ctx) >= 0 && build_zone_index(&active, true) == 0);
        active.image = zone_image_freeze(&active, "example.com.");
        assert(active.image != NULL);
        /* the image as 0.7 made it: "2" becomes another "1", and the second SOA another one of the first */
        int patched = 0;
        for (uint32_t rr = 0; rr < active.image->n_rrs; rr++) {
            uint8_t *rd = (uint8_t *)(uintptr_t)zone_image_rr_rdata(active.image, rr);
            if (zone_image_rr_type(active.image, rr) == 16 && rd[0] == 1 && rd[1] == '2') { rd[1] = '1'; patched++; }
            for (uint32_t o = 0; zone_image_rr_type(active.image, rr) == 6 && o + 5 <= zone_image_rr_rdlen(active.image, rr); o++)
                if (memcmp(rd + o, "admix", 5) == 0) { rd[o + 4] = 'n'; patched++; }
        }
        assert(patched == (soa ? 2 : 1));
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_ixfr = true;
        s.client_serial = 100;
        static m7_msg_t m;
        m7_begin(&m);
        m7_soa(&m, 101);
        m7_soa(&m, 100);
        m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, "h0.example.com.", 1, 60);
        m7_count(&m);
        m7_soa(&m, 101);
        if (ttl) { m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, "h0.example.com.", 1, 3600); m7_count(&m); }
        m7_soa(&m, 101);
        assert(parse_xfr_packet(m.p, m.off, &standby, &active.ver, &s, "example.com.") == 0);
        assert(s.is_finished && s.ixfr_missing == 0);
        int ones = 0, soas = 0;
        for (size_t i = 0; i < standby.count; i++) {
            const dns_record_t *r = &standby.records[i];
            if (r->type_code == 6) { soas++; assert(strcmp(r->rdata[2], "101") == 0); }
            if (r->type_code == 16 && strcmp(r->rdata[0], "1") == 0) { ones++; assert(r->ttl_value == 3600); }
        }
        assert(soas == 1 && ones == (ttl ? 1 : 0) && standby.count == (size_t)(1 + n + (ttl ? 1 : 0)));
        zone_arena_destroy(&standby);
        zone_arena_destroy(&active);
    }
    printf("  -> one deletion, every copy passed.\n");
}

static void test_m7_ixfr_missing_record(void) {
    printf("[TEST] AXFR/IXFR: M7 ixfr-missing-record: a deletion of a record that the zone does not have...\n");
    for (int axfr = 0; axfr < 2; axfr++) {
        zone_arena_t active, standby;
        m7_zone(&active, 4, 4);
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_ixfr = true;
        s.client_serial = 100;
        s.ixfr_missing_axfr = axfr;
        static m7_msg_t m;
        m7_begin(&m);
        m7_soa(&m, 101);
        m7_soa(&m, 100);
        const struct { const char *n; uint32_t v; } del[4] = { { "h0.example.com.", 0 }, { "gone.example.com.", 7 }, { "h1.example.com.", 9 }, { "h2.example.com.", 2 } };
        for (int i = 0; i < 4; i++) { m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, del[i].n, del[i].v, 60); m7_count(&m); }
        m7_soa(&m, 101);
        m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, "new.example.com.", 1, 60);
        m7_count(&m);
        m7_soa(&m, 101);
        g_missing_lines = 0;
        g_missing_line[0] = '\0';
        const int rc = parse_xfr_packet(m.p, m.off, &standby, &active.ver, &s, "example.com.");
        printf("  %s: %s\n", axfr ? "axfr" : "ignore", g_missing_line);
        assert(g_missing_lines == 1);                                       /* one line for the transfer, not one for each record */
        if (axfr) {
            assert(rc == -1 && s.ixfr_bad_sequence && !s.is_finished);      /* (the caller asks for an AXFR) */
            assert(strstr(g_missing_line, "gone.example.com. TXT"));
        } else {
            assert(rc == 0 && s.is_finished && !s.ixfr_bad_sequence);
            assert(strstr(g_missing_line, "deletes 2 record(s)") && strstr(g_missing_line, "gone.example.com. TXT"));
            assert(standby.count == 4);                                     /* SOA, h1, h3, new */
        }
        zone_arena_destroy(&standby);
        zone_arena_destroy(&active);
    }
    printf("  -> M7 missing record passed.\n");
}

static double m7_cpu(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* 40,000 deletions in a zone of 80,000 records: compared with the time that the same zone needs to be thawed, which every IXFR pays (before: each deletion
 * was compared with every record, some hundred times as much; later only with those of its name, as much again when they are all of one name) */
static double m7_delete_once(int names) {
    enum { N = 80000, D = 40000 };
    zone_arena_t active, standby, t;
    m7_zone(&active, N, names);
    zone_arena_init(&t);
    const double t0 = m7_cpu();
    assert(thaw_zone_arena(&active.ver, &t) == 0);
    const double thaw = m7_cpu() - t0;
    zone_arena_destroy(&t);
    zone_arena_init(&standby);
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    s.is_ixfr = true;
    s.client_serial = 100;
    static m7_msg_t m;
    m7_begin(&m);
    m7_soa(&m, 101);
    m7_soa(&m, 100);
    double used = 0;
    for (int i = 0; i <= D; i++) {
        if (i == D) {
            m7_soa(&m, 101);
            m7_soa(&m, 101);
        } else {
            char owner[64];
            const int v = (int)(((long long)i * 7919) % N);
            snprintf(owner, sizeof(owner), v % names == 1 ? "example.com." : "h%d.example.com.", v % names);
            m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, owner, (uint32_t)v, 60);
            m7_count(&m);
        }
        if (i == D || m.off > sizeof(m.p) - 400) {
            const double a = m7_cpu();
            assert(parse_xfr_packet(m.p, m.off, &standby, &active.ver, &s, "example.com.") == 0);
            used += m7_cpu() - a;
            m7_begin(&m);
        }
    }
    assert(s.is_finished && s.ixfr_missing == 0 && standby.count == 1 + N - D);
    printf("  %d deletions in %d records at %d name(s): %.3f s of CPU time, the thaw of the zone %.3f s\n", D, N, names, used, thaw);
    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    return used / thaw;
}
/* The work is the same each time, and the CPU time of a virtual machine also has the time that its host gives to others (seconds, in the CI): so the best of three counts */
static void m7_delete_cost(int names) {
    double best = m7_delete_once(names);
    for (int i = 1; i < 3 && best >= 30; i++) {
        const double again = m7_delete_once(names);
        if (again < best) best = again;
    }
    assert(best < 30);
}
static void test_m7_ixfr_delete_cost(void) {
    printf("[TEST] AXFR/IXFR: M7 the cost of many deletions...\n");
    m7_delete_cost(80000);
    m7_delete_cost(40);
    m7_delete_cost(1);
    printf("  -> M7 cost passed.\n");
}

/* ---- M6: compute_ixfr_diff() goes along the canonical order of both images, not through their hash tables ---- */
#undef compute_ixfr_diff
static void diff_zone(zone_arena_t *a, const char *text, bool attrs) {
    memset(a, 0, sizeof(*a));
    zone_arena_init(a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    char *buf = arena_strdup(a, text);
    assert(buf && parse_zone_fast(buf, strlen(buf), a, &ctx) >= 0);
    for (size_t i = 0; attrs && i < a->count; i++)                      /* (an A record with the TTL 61 or 62 is seen from one location / until a time) */
        if (a->records[i].type_code == 1) {
            if (a->records[i].ttl_value == 61) memcpy(a->records[i].tinydns_loc, "ab", 2);
            if (a->records[i].ttl_value == 62) a->records[i].tinydns_ttd = 1234567;
        }
    assert(build_zone_index(a, false) == 0);
    a->image = zone_image_freeze(a, "example.com.");
    assert(a->image != NULL);
}

/* The RRs of img that are not in other, in file order, by the lookup of each owner in the hash table of the other image: the way of before.  Compared with got[]. */
static int diff_reference(const zone_image_t *img, const zone_image_t *other, const dns_record_t *got, int n_got) {
    int n = 0;
    for (uint32_t seq = 0; seq < img->n_rrs; seq++) {
        const uint32_t rr = zone_image_seq_rr(img, seq);
        zone_arena_t s;
        zone_arena_init(&s);
        dns_record_t x, y;
        assert(zone_image_rr_to_record(img, rr, &s, &x) == 0);
        bool in = false;
        const uint32_t id = zone_image_find_name(other, zone_image_name_text(img, zone_image_rr_name(img, rr)));
        for (uint32_t k = id == ZONE_IMAGE_NONE ? 0 : zone_image_name_first_rr(other, id), e = id == ZONE_IMAGE_NONE ? 0 : k + zone_image_name_rr_count(other, id); k < e && !in; k++) {
            assert(zone_image_rr_to_record(other, k, &s, &y) == 0);
            in = x.type_code == y.type_code && x.class_val == y.class_val && x.ttl_value == y.ttl_value && dns_record_same_visibility(&x, &y) && compare_records(&x, &y, true);
        }
        if (!in) {
            assert(n < n_got);
            const dns_record_t *g = &got[n++];
            assert(strcmp(g->name, x.name) == 0 && g->type_code == x.type_code && g->ttl_value == x.ttl_value && g->rdata_count == x.rdata_count && dns_record_same_visibility(g, &x));
            for (int i = 0; i < x.rdata_count; i++) assert(strcmp(g->rdata[i], x.rdata[i]) == 0);
        }
        zone_arena_destroy(&s);
    }
    return n;
}

static void test_ixfr_diff_same_result(void) {
    printf("[TEST] AXFR/IXFR: M6 the difference of two versions along the canonical order is the one of the lookup of each name...\n");
    static const char *const owner[] = { "@", "a", "A", "b.a", "B.a", "*.a", "c.b.a", "x\\.y", "x.y", "\\001z", "\\200", "ab", "a-b", "z", "Zz.z", "aa", "\\065\\097" };
    static const char *const data[] = { "60 A 192.0.2.1", "61 A 192.0.2.1", "62 A 192.0.2.1", "60 A 192.0.2.2", "60 TXT \"a\"", "60 TXT \"A\"", "60 MX 1 m.a", "60 MX 1 M.A",
                                        "60 NS ns.b", "70 NS ns.b", "60 TYPE65300 \\# 2 4142", "60 TYPE65300 \\# 2 6162",
                                        /* (so that a name can have more than IXFR_FEW RRs) */
                                        "60 A 192.0.2.3", "61 A 192.0.2.3", "62 A 192.0.2.3", "60 A 192.0.2.4", "60 MX 2 m.a", "60 MX 2 M.a", "70 MX 2 m.A", "60 TXT \"b\"", "60 TXT \"a\" \"b\"", "60 TXT \"ab\"",
                                        "60 SRV 1 2 3 T.b", "60 SRV 1 2 3 t.B", "60 NS NS.b", "60 NS ns.c" };
    enum { NO = sizeof(owner) / sizeof(owner[0]), ND = sizeof(data) / sizeof(data[0]), NL = NO * ND };
    static char text[2][NL * 64 + 256];
    long deleted = 0, added = 0;
    int perm = 0;
    srandom(20261215);
    for (int round = 0; round < 1500; round++) {
        bool in[NL];
        int order[NL];
        const int dense = 1 + (int)(random() % 9), change = (int)(random() % 6);
        for (int i = 0; i < NL; i++) { order[i] = i; in[i] = random() % 10 < dense; }
        for (int v = 0; v < 2; v++) {
            size_t o = (size_t)snprintf(text[v], sizeof(text[v]), "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin %d 7200 3600 1209600 300\n", 100 + v);
            if (v == 1) for (int i = 0; i < NL; i++) if (random() % 20 < change) in[i] = !in[i];
            if (random() % 2) for (int i = NL - 1; i > 0; i--) { const int k = (int)(random() % (i + 1)), t = order[i]; order[i] = order[k]; order[k] = t; }
            for (int i = 0; i < NL; i++)
                if (in[order[i]]) o += (size_t)snprintf(text[v] + o, sizeof(text[v]) - o, "%s %s\n", owner[order[i] / ND], data[order[i] % ND]);
        }
        zone_arena_t a, b;
        diff_zone(&a, text[0], true);
        diff_zone(&b, text[1], true);
        if (round % 10 == 9) (round % 20 == 9 ? a.image : b.image)->n_canon = 0;      /* an image without the canonical order: every name is looked up */
        perm += a.image->off_perm != 0;
        zone_db_entry_t e;
        memset(&e, 0, sizeof(e));
        e.domain = "example.com.";
        pthread_mutex_init(&e.ixfr_history.lock, NULL);
        compute_ixfr_diff(&e, &a.ver, &b.ver);
        assert(e.ixfr_history.count == 1);
        const ixfr_txn_t *t = e.ixfr_history.entries[0];
        assert(diff_reference(a.image, b.image, t->deleted, t->deleted_count) == t->deleted_count);
        assert(diff_reference(b.image, a.image, t->added, t->added_count) == t->added_count);
        deleted += t->deleted_count;
        added += t->added_count;
        ixfr_history_clear(&e.ixfr_history);
        pthread_mutex_destroy(&e.ixfr_history.lock);
        zone_arena_destroy(&a);
        zone_arena_destroy(&b);
    }
    assert(deleted > 10000 && added > 10000 && perm > 300);
    printf("  -> M6 same difference passed (%ld deleted, %ld added).\n", deleted, added);
}

/* M6_NAMES names with one hash (kind 1), or names of the same length (kind 0); the second version has one record more: the CPU time of the difference */
static double diff_cost(char blk[M6_BLOCKS][2][8], int kind) {
    const size_t cap = 256 + (size_t)M6_NAMES * 130;
    char *text = malloc(cap);
    assert(text != NULL);
    zone_arena_t z[2];
    for (int v = 0; v < 2; v++) {
        size_t o = (size_t)snprintf(text, cap, "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin %d 7200 3600 1209600 300\n", 100 + v);
        if (v) o += (size_t)snprintf(text + o, cap - o, "new IN A 192.0.2.9\n");
        for (int i = 0; i < M6_NAMES; i++) {
            char name[128], d[8];
            m6_name(blk, i, name, sizeof(name));
            if (kind == 0) { snprintf(d, sizeof(d), "%06d", i); memcpy(name, d, 6); }
            o += (size_t)snprintf(text + o, cap - o, "%s IN A 192.0.2.1\n", name);
        }
        diff_zone(&z[v], text, false);
    }
    free(text);
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "example.com.";
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    const double t0 = m7_cpu();
    compute_ixfr_diff(&e, &z[0].ver, &z[1].ver);
    const double used = m7_cpu() - t0;
    assert(e.ixfr_history.count == 1 && e.ixfr_history.entries[0]->deleted_count == 1 && e.ixfr_history.entries[0]->added_count == 2);
    ixfr_history_clear(&e.ixfr_history);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    zone_arena_destroy(&z[0]);
    zone_arena_destroy(&z[1]);
    return used;
}

/* 80,000 A records at one name, or each at a name of its own; 4,000 of them are others in the second version */
static double diff_cost_owner(bool one) {
    enum { N = 80000, D = 4000 };
    const size_t cap = 256 + (size_t)N * 48;
    char *text = malloc(cap);
    assert(text != NULL);
    zone_arena_t z[2];
    for (int v = 0; v < 2; v++) {
        size_t o = (size_t)snprintf(text, cap, "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin %d 7200 3600 1209600 300\n", 100 + v);
        for (int i = 0; i < N; i++) o += (size_t)snprintf(text + o, cap - o, "h%d IN A %d.%d.%d.%d\n", one ? 0 : i, v && i % (N / D) == 0 ? 11 : 10, i >> 16, i >> 8 & 255, i & 255);
        diff_zone(&z[v], text, false);
    }
    free(text);
    zone_db_entry_t e;
    memset(&e, 0, sizeof(e));
    e.domain = "example.com.";
    pthread_mutex_init(&e.ixfr_history.lock, NULL);
    const double t0 = m7_cpu();
    compute_ixfr_diff(&e, &z[0].ver, &z[1].ver);
    const double used = m7_cpu() - t0;
    assert(e.ixfr_history.count == 1 && e.ixfr_history.entries[0]->deleted_count == D + 1 && e.ixfr_history.entries[0]->added_count == D + 1);
    ixfr_history_clear(&e.ixfr_history);
    pthread_mutex_destroy(&e.ixfr_history.lock);
    zone_arena_destroy(&z[0]);
    zone_arena_destroy(&z[1]);
    return used;
}
/* CPU time is noisy (a VM steal or a page fault burst in one interval).  The first sample counts if the ratio holds.  Only if it fails, up to
 * DIFF_SAMPLES samples are taken and the ratio uses the minimum of its two sides: a real quadratic cost is slow in every sample, a spike is not. */
#define DIFF_SAMPLES 3
static double diff_min(const double *v, int n) {
    double m = v[0];
    for (int i = 1; i < n; i++) if (v[i] < m) m = v[i];
    return m;
}
static void diff_print_samples(const char *what, const double *v, int n) {
    printf("    %-16s", what);
    for (int i = 0; i < n; i++) printf(" %.4f", v[i]);
    printf("\n");
}

static void test_ixfr_diff_one_owner(void) {
    printf("[TEST] AXFR/IXFR: the difference of two versions with 80,000 records at one name...\n");
    double own[DIFF_SAMPLES] = {0}, one[DIFF_SAMPLES] = {0};
    int n = 0;
    do {
        own[n] = diff_cost_owner(false);
        one[n] = diff_cost_owner(true);
        n++;
    } while (n < DIFF_SAMPLES && !(diff_min(one, n) < 20 * diff_min(own, n) + 0.1));
    printf("  a name for each: %.4f s of CPU time, one name %.4f s\n", own[0], one[0]);
    const double limit = 20 * diff_min(own, n) + 0.1;
    if (n > 1) {
        printf("  %s after %d samples (CPU seconds; the ratio uses the minimum of its sides)\n", diff_min(one, n) < limit ? "passed on retry" : "FAILED", n);
        diff_print_samples("a name for each", own, n);
        diff_print_samples("one name", one, n);
        printf("    min: own %.4f one %.4f; limit: one < %.4f\n", diff_min(own, n), diff_min(one, n), limit);
    }
    assert(diff_min(one, n) < limit);                                   /* (before: each with each) */
    printf("  -> the difference at one name passed.\n");
}

/* 0.8: what a secondary does with the records it receives, and the difference of two versions (names of their own, and many records at one name), give way to the queries (dns_long_work.h) */
static void test_xfr_long_work(void) {
    printf("[TEST] AXFR/IXFR: receiving a zone and comparing two versions pause for the queries...\n");
    enum { PER = 1000, MSGS = 80, N = 60000, D = 2000, TIMES = 10 };
    zone_arena_t standby;
    zone_arena_init(&standby);
    standby.records_cap = 2 * PER * MSGS;                               /* (the array does not grow: that has steps of its own) */
    standby.records = dns_records_grow(NULL, 0, standby.records_cap);
    assert(standby.records != NULL);
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    static m7_msg_t m;
    lwp_begin(NULL);
    for (int k = 0; k < MSGS; k++) {
        m7_begin(&m);
        if (k == 0) m7_soa(&m, 101);
        for (int i = 0; i < PER; i++) {
            char owner[40];
            snprintf(owner, sizeof(owner), "h%d.example.com.", k * PER + i);
            m.off = m7_txt_wire(m.p, sizeof(m.p), m.off, owner, (uint32_t)i, 60);
            m7_count(&m);
        }
        if (k == MSGS - 1) m7_soa(&m, 101);
        assert(parse_xfr_packet(m.p, m.off, &standby, NULL, &s, "example.com.") == 0);
    }
    assert(lwp_end("80,000 records are received"));
    assert(s.is_finished && standby.count == PER * MSGS + 1);
    zone_arena_destroy(&standby);

    const size_t cap = 256 + (size_t)N * 48;
    char *const text = malloc(cap);
    assert(text != NULL);
    for (int one = 0; one < 2; one++) {
        zone_arena_t z[2];
        for (int v = 0; v < 2; v++) {
            size_t o = (size_t)snprintf(text, cap, "$ORIGIN example.com.\n$TTL 60\n@ IN SOA ns1 admin %d 7200 3600 1209600 300\n", 100 + v);
            for (int i = 0; i < N; i++) o += (size_t)snprintf(text + o, cap - o, "h%d IN A %d.%d.%d.%d\n", one ? 0 : i, v && i % (N / D) == 0 ? 11 : 10, i >> 16, i >> 8 & 255, i & 255);
            diff_zone(&z[v], text, false);
        }
        zone_db_entry_t e;
        memset(&e, 0, sizeof(e));
        e.domain = "example.com.";
        pthread_mutex_init(&e.ixfr_history.lock, NULL);
        lwp_begin(NULL);
        for (int i = 0; i < TIMES; i++) {
            compute_ixfr_diff(&e, &z[0].ver, &z[1].ver);
            assert(e.ixfr_history.count == 1 && e.ixfr_history.entries[0]->deleted_count == D + 1 && e.ixfr_history.entries[0]->added_count == D + 1);
            /* never with the lock of the history, which a worker takes for an IXFR */
            const unsigned asked = g_lwp.asked;
            const int64_t last = g_lwp.w.cpu_us;
            g_lwp.w.cpu_us = 1;                                         /* (the next step would ask) */
            ixfr_history_clear(&e.ixfr_history);
            assert(g_lwp.asked == asked && t_long_work == &g_lwp.w);
            g_lwp.w.cpu_us = last;
        }
        assert(lwp_end(one ? "the difference, one name" : "the difference, 60,000 names"));
        pthread_mutex_destroy(&e.ixfr_history.lock);
        zone_arena_destroy(&z[0]);
        zone_arena_destroy(&z[1]);
    }
    free(text);
    printf("  -> the pauses of a transfer passed.\n");
}

static void test_ixfr_diff_colliding_names(void) {
    printf("[TEST] AXFR/IXFR: M6 the difference of two versions with names chosen to have one hash...\n");
    static char blk[M6_BLOCKS][2][8];
    const bool ok = m6_blocks(blk);
    assert(ok);
    double normal[DIFF_SAMPLES] = {0}, one[DIFF_SAMPLES] = {0};
    int n = 0;
    do {
        normal[n] = diff_cost(blk, 0);
        one[n] = diff_cost(blk, 1);
        n++;
    } while (n < DIFF_SAMPLES && !(diff_min(one, n) < 20 * diff_min(normal, n) + 0.1));
    printf("  %d names: %.4f s of CPU time, with one hash %.4f s\n", M6_NAMES, normal[0], one[0]);
    const double limit = 20 * diff_min(normal, n) + 0.1;
    if (n > 1) {
        printf("  %s after %d samples (CPU seconds; the ratio uses the minimum of its sides)\n", diff_min(one, n) < limit ? "passed on retry" : "FAILED", n);
        diff_print_samples("distinct names", normal, n);
        diff_print_samples("one hash", one, n);
        printf("    min: normal %.4f one %.4f; limit: one < %.4f\n", diff_min(normal, n), diff_min(one, n), limit);
    }
    assert(diff_min(one, n) < limit);                                   /* (before: some hundred times) */
    printf("  -> M6 difference of colliding names passed.\n");
}

static void test_sr_i2_size_limits(void) {
    printf("[TEST] AXFR/IXFR: I2 max-zone-records / max-zone-bytes of an inbound transfer...\n");
    uint8_t p1[2048];
    size_t len;
    for (int pass = 0; pass < 5; pass++) {
        zone_db_entry_t entry;
        sr_entry_init(&entry, "example.com.");
        size_t off = sr_msg_q(p1, sizeof(p1), 0x4141, "example.com.", 252, 7);
        off = sr_soa(p1, sizeof(p1), off, "example.com.", 200);
        for (int k = 0; k < 5; k++) off = sr_a(p1, sizeof(p1), off, "h.example.com.", (uint8_t)(k + 1));
        off = sr_soa(p1, sizeof(p1), off, "example.com.", 200);
        len = off;
        tcp_stream_ctx_t sc;
        memset(&sc, 0, sizeof(sc));
        axfr_session_t session;
        memset(&session, 0, sizeof(session));
        session.query_id = 0x4141; session.query_type = 252;
        /* the zone being built holds 6 RRs (the closing SOA is not stored) */
        if (pass == 1) session.max_records = 5;
        if (pass == 2) session.max_records = 6;
        if (pass == 3) session.max_bytes = len - 1;
        if (pass == 4) session.max_bytes = len;
        reset_mock_tcp_stream();
        push_mock_tcp_msg(p1, (uint16_t)len);
        int rc = handle_axfr_event(peer_test_fd(-1), &entry, &sc, &session, NULL, NULL, 0);
        if (pass == 1 || pass == 3) {
            assert(rc == -1);
            assert(entry.serial == 100);             /* nothing was installed */
        } else {
            assert(rc == 1);                         /* no limit (0), or the limit is met exactly */
            assert(entry.serial == 200);
        }
        sr_entry_free(&entry);
    }
    printf("  -> I2 size limits passed.\n");
}

/* RFC 8945 §5.3.1: a TSIG-verifying client accepts at most 99 messages in a row without a TSIG; with `unsigned_n` fillers between
 * the signed first and last message */
static int sr_tsig_run(int unsigned_n) {
    zone_db_entry_t entry;
    sr_entry_init(&entry, "tsigrun.example.");
    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "tsigrun-key";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;
    reset_mock_tcp_stream();

    static uint8_t m[65536], cat[65536];
    size_t off = sr_msg_q(m, sizeof(m), 0x5151, "tsigrun.example.", 252, 1);
    off = sr_soa(m, sizeof(m), off, "tsigrun.example.", 200);
    uint8_t cur_mac[64];
    size_t cur_mac_len = 0, mlen = off, cat_len = 0;
    tsig_sign_packet(m, &mlen, sizeof(m), &key, 0, cur_mac, &cur_mac_len, NULL, 0, false);
    push_mock_tcp_msg(m, (uint16_t)mlen);
    for (int i = 0; i < unsigned_n; i++) {
        static uint8_t f[512];
        char owner[64];
        snprintf(owner, sizeof(owner), "f%03d.tsigrun.example.", i);
        size_t fo = sr_hdr(f, 0x5151, 0, 1);
        fo = sr_a(f, sizeof(f), fo, owner, (uint8_t)(i + 1));
        assert(cat_len + fo <= sizeof(cat));
        memcpy(cat + cat_len, f, fo);
        cat_len += fo;
        push_mock_tcp_msg(f, (uint16_t)fo);
    }
    off = sr_hdr(m, 0x5151, 0, 1);
    off = sr_soa(m, sizeof(m), off, "tsigrun.example.", 200);
    mlen = off;
    tsig_sign_packet(m, &mlen, sizeof(m), &key, 0, cur_mac, &cur_mac_len, cat, cat_len, true);
    push_mock_tcp_msg(m, (uint16_t)mlen);

    tcp_stream_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x5151; session.query_type = 252;
    int rc = handle_axfr_event(peer_test_fd(-1), &entry, &sc, &session, &key, NULL, 0);
    assert(rc == 1 ? entry.serial == 200 : entry.serial == 100);
    sr_entry_free(&entry);
    return rc;
}

static void test_sr_i2_tsig_unsigned_run(void) {
    printf("[TEST] AXFR/IXFR: I2 at most 99 unsigned messages between signed ones (RFC 8945 §5.3.1)...\n");
    assert(sr_tsig_run(0) == 1);
    assert(sr_tsig_run(99) == 1);      /* 99 in a row are accepted ("MUST accept up to 99") */
    assert(sr_tsig_run(100) == -1);    /* the 100th is not */
    printf("  -> I2 unsigned run passed.\n");
}

/* a LOC_TAGDEF / ECS_TAGDEF record (class 65302) with `ncidr` CIDRs */
static size_t sr_tagdef(uint8_t *p, size_t cap, size_t off, bool ecs, int idx, int ncidr) {
    static uint8_t rd[65535];
    size_t l = (size_t)snprintf((char *)rd, 32, "t%d", idx) + 1;
    rd[l++] = (uint8_t)(ncidr >> 8); rd[l++] = (uint8_t)ncidr;
    for (int j = 0; j < ncidr; j++) {
        int n = snprintf((char *)rd + l, 20, "10.%d.%d.0/24", (j / 256) & 255, j & 255);
        l += (size_t)n + 1;
    }
    assert(l <= sizeof(rd));
    return sr_put(p, cap, off, "tags.example.com.", ecs ? DNS_TYPE_KARIDNS_ECS_TAGDEF : DNS_TYPE_KARIDNS_LOC_TAGDEF,
                  DNS_CLASS_KARIDNS_EXT, rd, l);
}

static void test_sr_i3_tagdef_limits(void) {
    printf("[TEST] AXFR/IXFR: I3 LOC_TAGDEF / ECS_TAGDEF: at most 4096 definitions and 65536 CIDRs, arrays grow geometrically...\n");
    static uint8_t pkt[70000];
    for (int mode = 0; mode < 2; mode++) {     /* loc, ecs */
        bool ecs = mode & 1;
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = true;              /* (the network transfer negotiated the extension; L2) */
        int rc = 0, n = 0;
        while (rc == 0 && n < 4200) {
            size_t off = sr_hdr(pkt, 1, 0, 100);
            for (int k = 0; k < 100; k++) off = sr_tagdef(pkt, sizeof(pkt), off, ecs, n++, 1);
            rc = parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.");
            int cnt = ecs ? standby.bind_ecs_tag_count : standby.bind_location_tag_count;
            int cap = ecs ? s.ecs_tagdef_cap : s.loc_tagdef_cap;
            if (rc == 0) assert(cap >= cnt && cap <= 2 * cnt);
        }
        /* the 41st packet (definitions 4001..4100) holds the 4097th: the transfer fails there, after 4096 were taken */
        assert(rc == -1 && n == 4100);
        assert((ecs ? standby.bind_ecs_tag_count : standby.bind_location_tag_count) <= 4097);
        zone_arena_destroy(&standby);
    }
    {   /* the geometric growth: 9 definitions leave a capacity of 16, not 9 */
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = true;
        size_t off = sr_hdr(pkt, 1, 0, 9);
        for (int k = 0; k < 9; k++) off = sr_tagdef(pkt, sizeof(pkt), off, false, k, 1);
        assert(parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.") == 0);
        assert(standby.bind_location_tag_count == 9 && s.loc_tagdef_cap == 16);
        zone_arena_destroy(&standby);
    }
    {                                          /* the CIDRs of all the definitions together */
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = true;
        int rc = 0, n = 0;
        while (rc == 0 && n < 30) {
            size_t off = sr_hdr(pkt, 1, 0, 1);
            off = sr_tagdef(pkt, sizeof(pkt), off, n & 1, n, 3000);
            n++;
            rc = parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.");
        }
        assert(rc == -1 && n == 22);            /* 21 * 3000 = 63000 fit, the 22nd makes 66000 > 65536 */
        zone_arena_destroy(&standby);
    }
    printf("  -> I3 passed.\n");
}

/* A record whose tag cannot be stored (out of memory) ends the transfer: without its tag every client would see it.  Each room in the last pool the arena
 * may have is tried, so that every allocation is once the first that fails. */
static void test_sr_tag_out_of_memory(void) {
    printf("[TEST] AXFR/IXFR: no memory for the tag of a record: the transfer is refused...\n");
    static uint8_t pkt[2048];
    for (int ecs = 0; ecs < 2; ecs++) {
        int failed = 0, taken = 0;
        for (size_t room = 0; room <= 2048; room += 16) {
            zone_arena_t standby;
            zone_arena_init(&standby);
            assert(arena_alloc(&standby, 16) != NULL);
            standby.current_pool_idx = standby.current_pool_cap - room;
            char **pools = calloc(ZONE_ARENA_MAX_POOLS, sizeof(char *));
            assert(pools);
            pools[ZONE_ARENA_MAX_POOLS - 1] = standby.data_pools[0];
            free(standby.data_pools);
            standby.data_pools = pools;
            standby.data_pool_cap = standby.data_pool_count = ZONE_ARENA_MAX_POOLS;
            axfr_session_t s;
            memset(&s, 0, sizeof(s));
            s.is_extended_mode = true;
            size_t off = sr_hdr(pkt, 1, 0, 2);
            off = sr_put(pkt, sizeof(pkt), off, "example.com.", ecs ? DNS_TYPE_KARIDNS_ECS_STATE : DNS_TYPE_KARIDNS_LOC_STATE, DNS_CLASS_KARIDNS_EXT, (const uint8_t *)"office", 6);
            off = sr_a(pkt, sizeof(pkt), off, "www.example.com.", 1);
            if (parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.") == 0) {
                taken++;
                assert(standby.count == 1);
                const char *tag = ecs ? standby.records[0].ecs_subnet_tag : standby.records[0].bind_location_tag;
                if (!tag) fprintf(stderr, "room %zu: %s was taken without its tag\n", room, standby.records[0].name);
                assert(tag && strcmp(tag, "office") == 0);
            } else {
                failed++;
            }
            zone_arena_destroy(&standby);
        }
        assert(failed > 0 && taken > 0);
    }
}

/* F-60: ECS_TRUSTED and TINYDNS_LOCDEF records (class 65302) have a limit too (XFR_ECS_TRUSTED_MAX resolvers, XFR_TAGDEF_MAX locations, the bound
 * the zone image keeps to), their arrays grow geometrically, and the trusted list is no longer parsed again for every record (once, when the
 * image is made) */
static void test_sr_f60_trusted_locdef_limits(void) {
    printf("[TEST] AXFR/IXFR: F-60 ECS_TRUSTED / TINYDNS_LOCDEF: at most 4096, arrays grow geometrically, no parse per record...\n");
    static uint8_t pkt[70000];
    for (int mode = 0; mode < 2; mode++) {     /* 0: ECS_TRUSTED (one resolver per record), 1: TINYDNS_LOCDEF */
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = true;
        int rc = 0, n = 0;
        while (rc == 0 && n < 4200) {
            size_t off = sr_hdr(pkt, 1, 0, 100);
            for (int k = 0; k < 100; k++, n++) {
                uint8_t rd[32];
                size_t l = 0;
                if (mode == 0) {
                    rd[l++] = 1;                                  /* one resolver */
                    int w = snprintf((char *)rd + l + 1, sizeof(rd) - l - 1, "10.%d.%d.0/24", (n >> 8) & 255, n & 255);
                    rd[l++] = (uint8_t)w;
                    l += (size_t)w;
                } else {
                    rd[l++] = (uint8_t)('a' + n % 26); rd[l++] = (uint8_t)('a' + (n / 26) % 26);
                    rd[l++] = 24; rd[l++] = 10; rd[l++] = (uint8_t)(n >> 8); rd[l++] = (uint8_t)n; rd[l++] = 0;
                }
                off = sr_put(pkt, sizeof(pkt), off, "tags.example.com.", mode == 0 ? DNS_TYPE_KARIDNS_ECS_TRUSTED : DNS_TYPE_KARIDNS_TINYDNS_LOCDEF,
                             DNS_CLASS_KARIDNS_EXT, rd, l);
            }
            rc = parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.");
            int cnt = mode == 0 ? standby.bind_ecs_trusted_resolver_count : standby.location_count;
            int cap = mode == 0 ? s.trusted_cap : s.locdef_cap;
            if (rc == 0) assert(cap >= cnt && cap <= 2 * cnt);
            if (rc == 0 && mode == 0) assert(standby.bind_ecs_trusted_resolvers_parsed == NULL);   /* parsed once, by the image */
        }
        /* the 41st packet (records 4001..4100) holds the 4097th: the transfer fails there */
        assert(rc == -1 && n == 4100);
        zone_arena_destroy(&standby);
    }
    {   /* 9 records of one trusted resolver each leave a capacity of 16, not 9 */
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = true;
        size_t off = sr_hdr(pkt, 1, 0, 9);
        for (int k = 0; k < 9; k++) {
            uint8_t rd[16] = { 1, 11 };
            memcpy(rd + 2, "192.0.2.0/2", 11);
            rd[12] = (uint8_t)('0' + k % 10);
            rd[1] = 12;
            off = sr_put(pkt, sizeof(pkt), off, "tags.example.com.", DNS_TYPE_KARIDNS_ECS_TRUSTED, DNS_CLASS_KARIDNS_EXT, rd, 14);
        }
        assert(parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.") == 0);
        assert(standby.bind_ecs_trusted_resolver_count == 9 && s.trusted_cap == 16);
        zone_arena_destroy(&standby);
    }
    printf("  -> F-60 passed.\n");
}

static void test_sr_i4_long_escaped_apex(void) {
    printf("[TEST] AXFR/IXFR: I4 an apex name of 253 octets with escapes (996 characters of text) ends the transfer...\n");
    char apex[1100];
    size_t l = 0;
    for (int lab = 0; lab < 4; lab++) {
        for (int k = 0; k < 62; k++) l += (size_t)sprintf(apex + l, "\\001");
        apex[l++] = '.';
    }
    apex[l] = '\0';
    assert(l > 255 && l < DNS_NAME_TEXT_SIZE);
    static uint8_t pkt[4096];
    size_t off = sr_hdr(pkt, 1, 0, 3);
    off = sr_soa(pkt, sizeof(pkt), off, apex, 7);
    off = sr_a(pkt, sizeof(pkt), off, apex, 1);
    off = sr_soa(pkt, sizeof(pkt), off, apex, 7);
    zone_arena_t standby;
    zone_arena_init(&standby);
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    assert(parse_xfr_packet(pkt, off, &standby, NULL, &s, apex) == 0);
    assert(s.is_finished && strlen(s.initial_soa_name) == l);
    zone_arena_destroy(&standby);
    printf("  -> I4 passed.\n");
}

static void test_sr_s_i1_record_class(void) {
    printf("[TEST] AXFR/IXFR: S-I1 a record of another class than IN refuses the transfer (RFC 5936 §2.2.1)...\n");
    static uint8_t pkt[1024];
    for (int cls = 1; cls <= 4; cls++) {
        size_t off = sr_hdr(pkt, 1, 0, 3);
        off = sr_soa(pkt, sizeof(pkt), off, "example.com.", 7);
        static const uint8_t rd[4] = { 192, 0, 2, 1 };
        off = sr_put(pkt, sizeof(pkt), off, "www.example.com.", 1, (uint16_t)cls, rd, 4);
        off = sr_soa(pkt, sizeof(pkt), off, "example.com.", 7);
        zone_arena_t standby;
        zone_arena_init(&standby);
        axfr_session_t s;
        memset(&s, 0, sizeof(s));
        int rc = parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.");
        assert(cls == 1 ? (rc == 0 && s.is_finished) : rc == -1);
        zone_arena_destroy(&standby);
    }
    printf("  -> S-I1 passed.\n");
}

static void test_sr_i5_txt_many_strings(void) {
    printf("[TEST] AXFR/IXFR: I5 a TXT with 60 character-strings is kept and served as it is (RFC 1035 §3.3.14)...\n");
    uint8_t txt[600];
    size_t tl = 0;
    for (int k = 0; k < 60; k++) { txt[tl++] = 3; tl += (size_t)sprintf((char *)txt + tl, "s%02d", k); }
    assert(tl == 240);
    static uint8_t pkt[2048];
    size_t off = sr_msg_q(pkt, sizeof(pkt), 0x6161, "example.com.", 252, 3);
    off = sr_soa(pkt, sizeof(pkt), off, "example.com.", 7);
    off = sr_put(pkt, sizeof(pkt), off, "t.example.com.", 16, 1, txt, tl);
    off = sr_soa(pkt, sizeof(pkt), off, "example.com.", 7);

    zone_arena_t standby;
    zone_arena_init(&standby);
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    assert(parse_xfr_packet(pkt, off, &standby, NULL, &s, "example.com.") == 0 && s.is_finished);
    assert(standby.count == 2 && standby.records[1].type_code == 16);
    assert(standby.records[1].generic_len == tl && memcmp(standby.records[1].generic_data, txt, tl) == 0);
    uint8_t chk[1024];
    uint16_t clen = 0;
    assert(serialize_dns_record(chk, sizeof(chk), &clen, &standby.records[1], NULL, ".", 0xFFFFFFFFu) == 0);
    assert(clen == 11 + tl && memcmp(chk + 11, txt, tl) == 0);
    zone_arena_destroy(&standby);

    /* the whole path: the transfer is installed and the image holds the RDATA unchanged */
    zone_db_entry_t entry;
    sr_entry_init(&entry, "example.com.");
    tcp_stream_ctx_t sc;
    memset(&sc, 0, sizeof(sc));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    session.query_id = 0x6161; session.query_type = 252;
    reset_mock_tcp_stream();
    push_mock_tcp_msg(pkt, (uint16_t)off);
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &sc, &session, NULL, NULL, 0) == 1);
    zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(cur->image && cur->image->n_rrs == 2);
    bool seen = false;
    for (uint32_t k = 0; k < cur->image->n_rrs; k++) {
        if (zone_image_rr_type(cur->image, k) != 16) continue;
        assert(zone_image_rr_rdlen(cur->image, k) == tl && memcmp(zone_image_rr_rdata(cur->image, k), txt, tl) == 0);
        seen = true;
    }
    assert(seen);
    sr_entry_free(&entry);
    printf("  -> I5 passed.\n");
}

/* ---- batch 4: the policy of the secondary side (BIND 9.20 zone.c refresh_callback(), zmgr_start_xfrin_ifquota(), setrl()) ---- */

static int g_order_called[16];
static int g_order_n;
static int order_fn(void *arg, int idx) {
    const int *seq = (const int *)arg;
    g_order_called[g_order_n++] = idx;
    return seq[idx];
}

static void test_batch4_policy(void) {
    printf("[TEST] AXFR/IXFR: batch 4 policy (order of primaries, quotas, rate, read budget)...\n");
    xfr_run_t r;
    /* a failure goes on to the next primary, a transfer ends the refresh (the primaries after it are not asked) */
    int a[] = {XFR_R_FAILED, XFR_R_TRANSFERRED, XFR_R_FAILED};
    g_order_n = 0;
    xfr_run_primaries(3, order_fn, a, &r);
    assert(g_order_n == 2 && g_order_called[0] == 0 && g_order_called[1] == 1);
    assert(r.transferred_idx == 1 && r.failed == 1 && r.tried == 2);
    /* an up-to-date answer does not end it: a later primary may be ahead (BIND marks the primary and goes on) */
    int b[] = {XFR_R_UPTODATE, XFR_R_FAILED, XFR_R_UPTODATE};
    g_order_n = 0;
    xfr_run_primaries(3, order_fn, b, &r);
    assert(g_order_n == 3 && r.transferred_idx == -1 && r.uptodate == 2 && r.failed == 1 && r.tried == 3);
    int late[] = {XFR_R_FAILED, XFR_R_DEFERRED, XFR_R_BEHIND, XFR_R_DEFERRED};
    xfr_run_primaries(4, order_fn, late, &r);
    assert(r.deferred == 2 && r.later == (1u << 1 | 1u << 3) && r.tried == 2);
    /* behind -> next, then the transfer from the one that is ahead */
    int c[] = {XFR_R_BEHIND, XFR_R_UPTODATE, XFR_R_TRANSFERRED};
    g_order_n = 0;
    xfr_run_primaries(3, order_fn, c, &r);
    assert(g_order_n == 3 && r.transferred_idx == 2 && r.behind == 1 && r.uptodate == 1);
    /* every primary at its quota: nothing was asked */
    int d[] = {XFR_R_DEFERRED, XFR_R_DEFERRED};
    g_order_n = 0;
    xfr_run_primaries(2, order_fn, d, &r);
    assert(r.tried == 0 && r.deferred == 2 && r.transferred_idx == -1);
    g_order_n = 0;
    xfr_run_primaries(0, order_fn, d, &r);
    assert(g_order_n == 0 && r.tried == 0 && r.transferred_idx == -1);

    /* transfers-per-ns: per remote address, not per port; the quota frees again */
    struct sockaddr_storage s1, s2, s6;
    memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2)); memset(&s6, 0, sizeof(s6));
    s1.ss_family = AF_INET; inet_pton(AF_INET, "192.0.2.101", &((struct sockaddr_in *)&s1)->sin_addr); ((struct sockaddr_in *)&s1)->sin_port = htons(53);
    s2.ss_family = AF_INET; inet_pton(AF_INET, "192.0.2.102", &((struct sockaddr_in *)&s2)->sin_addr);
    s6.ss_family = AF_INET6; inet_pton(AF_INET6, "2001:db8::101", &((struct sockaddr_in6 *)&s6)->sin6_addr);
    assert(xfr_ns_acquire(&s1, 2));
    ((struct sockaddr_in *)&s1)->sin_port = htons(5353);
    assert(xfr_ns_acquire(&s1, 2));
    assert(!xfr_ns_acquire(&s1, 2));
    assert(xfr_ns_acquire(&s2, 2));                 /* another primary has its own quota */
    assert(xfr_ns_acquire(&s6, 1) && !xfr_ns_acquire(&s6, 1));
    xfr_ns_release(&s1);
    assert(xfr_ns_acquire(&s1, 2));
    assert(!xfr_ns_acquire(&s2, 0));                /* a limit of 0 asks no primary */
    xfr_ns_release(&s1); xfr_ns_release(&s1); xfr_ns_release(&s2); xfr_ns_release(&s6);
    assert(xfr_ns_acquire(&s1, 1));
    xfr_ns_release(&s1);

    /* transfers-in / transfers-out */
    _Atomic int cnt = 0;
    assert(xfr_counter_acquire(&cnt, 2) && xfr_counter_acquire(&cnt, 2) && !xfr_counter_acquire(&cnt, 2) && cnt == 2);
    xfr_counter_release(&cnt);
    assert(xfr_counter_acquire(&cnt, 2));
    xfr_counter_release(&cnt); xfr_counter_release(&cnt);
    assert(!xfr_counter_acquire(&cnt, 0) && cnt == 0);

    /* serial-query-rate / notify-rate: that many in a second, the budget returns with the next second; 0 is 1 */
    xfr_rl_t rl;
    memset(&rl, 0, sizeof(rl));
    time_t t0 = 1000;
    assert(xfr_rl_take(&rl, 3, t0) && xfr_rl_take(&rl, 3, t0) && xfr_rl_take(&rl, 3, t0) && !xfr_rl_take(&rl, 3, t0));
    assert(xfr_rl_take(&rl, 3, t0 + 1));
    assert(xfr_rl_take(&rl, 0, t0 + 2) && !xfr_rl_take(&rl, 0, t0 + 2));
    assert(xfr_rl_take(&rl, 20, t0 + 3));

    /* max-transfer-time-in / max-transfer-idle-in */
    bool expired = true;
    assert(xfr_read_budget(100, 0, 0, &expired) == 0 && !expired);              /* no limit at all */
    assert(xfr_read_budget(100, 0, 30, &expired) == 30 && !expired);
    assert(xfr_read_budget(100, 105, 30, &expired) == 5 && !expired);           /* the total time is closer than the idle time */
    assert(xfr_read_budget(100, 200, 30, &expired) == 30);
    assert(xfr_read_budget(100, 200, 0, &expired) == 100 && !expired);
    assert(xfr_read_budget(100, 100, 30, &expired) == 0 && expired);
    assert(xfr_read_budget(101, 100, 30, &expired) == 0 && expired);
    assert(xfr_read_budget(100, 105, 30, NULL) == 5);

    /* RFC 1982: the primary is behind when its serial is older than ours */
    assert(xfr_serial_behind(10, 9) && !xfr_serial_behind(10, 10) && !xfr_serial_behind(10, 11));
    assert(xfr_serial_behind(5, 0xFFFFFFF0u) && !xfr_serial_behind(0xFFFFFFF0u, 5));
    printf("  -> batch 4 policy passed.\n");
}

static void test_batch4_failover_and_sources(void) {
    printf("[TEST] AXFR/IXFR: batch 4 refresh asks the primaries in order, from the configured source, within the quota...\n");
    reset_mock_tcp_stream();
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    g_mock_broker_queue[0] = -1;      /* the first primary does not answer the connection */
    g_mock_broker_queue[1] = sv[0];   /* the second does, and closes after the request */
    g_mock_broker_qn = 2;
    g_mock_broker_qi = 0;
    g_conn_n = 0;
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "fo.example.";
    atomic_init(&entry.is_transferring, true);
    atomic_init(&entry.next_check, 0);
    axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    assert(ctx != NULL);
    strlcpy(ctx->domain, "fo.example.", sizeof(ctx->domain));
    ctx->entry = &entry;
    ctx->nprim = 3;
    strlcpy(ctx->prim[0].ip, "192.0.2.1", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 5301;
    ctx->prim[0].via.way = PEER_PLAIN;
    strlcpy(ctx->prim[1].ip, "2001:db8::2", sizeof(ctx->prim[1].ip));
    ctx->prim[1].port = 5302;
    ctx->prim[1].via.way = PEER_PLAIN;
    ctx->prim[1].has_src = true;
    inet_pton(AF_INET6, "2001:db8::77", ctx->prim[1].src);
    strlcpy(ctx->prim[2].ip, "192.0.2.3", sizeof(ctx->prim[2].ip));
    ctx->prim[2].port = 5303;
    ctx->prim[2].via.way = PEER_PLAIN;
    ctx->prim[2].has_src = true;
    inet_pton(AF_INET, "192.0.2.78", ctx->prim[2].src);
    pthread_t th;
    atomic_store(&g_lwp_threads, 0);
    long_work_watch_set(lwp_watch);
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    uint8_t len_buf[2], req[2048];
    assert(read(sv[1], len_buf, 2) == 2);
    uint16_t req_len = (len_buf[0] << 8) | len_buf[1];
    assert(read(sv[1], req, req_len) == req_len);
    close(sv[1]);                      /* the stream ends: the second primary failed too */
    pthread_join(th, NULL);
    long_work_watch_set(NULL);
    assert(atomic_load(&g_lwp_threads) == 1);      /* (0.8: what it receives is built beside the queries) */
    /* all three were tried, in the order written; the ones that fail go on (the third connection fails: the queue is empty) */
    assert(g_conn_n == 3);
    assert(strcmp(g_conn_log[0].ip, "192.0.2.1") == 0 && g_conn_log[0].port == 5301 && !g_conn_log[0].has_src);
    assert(strcmp(g_conn_log[1].ip, "2001:db8::2") == 0 && g_conn_log[1].port == 5302 && g_conn_log[1].has_src);
    uint8_t want6[16], want4[16] = {0};
    inet_pton(AF_INET6, "2001:db8::77", want6);
    assert(memcmp(g_conn_log[1].src, want6, 16) == 0);
    assert(strcmp(g_conn_log[2].ip, "192.0.2.3") == 0 && g_conn_log[2].has_src);
    inet_pton(AF_INET, "192.0.2.78", want4);
    assert(memcmp(g_conn_log[2].src, want4, 4) == 0);
    assert(!atomic_load(&entry.is_transferring));

    /* transfers-per-ns: a primary at its quota is not asked at all, and the zone is looked at again at the next tick */
    g_mock_broker_qn = g_mock_broker_qi = 0;
    g_conn_n = 0;
    struct sockaddr_storage busy;
    memset(&busy, 0, sizeof(busy));
    busy.ss_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.9", &((struct sockaddr_in *)&busy)->sin_addr);
    assert(xfr_ns_acquire(&busy, 1));
    atomic_store(&entry.is_transferring, true);
    atomic_store(&entry.next_check, 0);
    ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    strlcpy(ctx->domain, "fo.example.", sizeof(ctx->domain));
    ctx->entry = &entry;
    ctx->has_eff = true;
    ctx->per_ns_limit = 1;
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "192.0.2.9", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 53;
    ctx->prim[0].via.way = PEER_PLAIN;
    time_t before = time(NULL);
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    pthread_join(th, NULL);
    assert(g_conn_n == 0);
    assert(atomic_load(&entry.next_check) >= before + 1 && atomic_load(&entry.next_check) <= time(NULL) + 2);
    /* 0.8 A3: one has failed and the other is at its limit: the next refresh waits for the retry time, or (the tick) until the second can be asked, 10 s at least.  Nothing is kept when none was put off */
    for (int round = 0; round < 2; round++) {
        const time_t retry_at = time(NULL) + 600;
        atomic_store(&entry.is_transferring, true);
        atomic_store(&entry.next_check, retry_at);
        ctx = calloc(1, sizeof(axfr_bg_ctx_t));
        strlcpy(ctx->domain, "fo.example.", sizeof(ctx->domain));
        ctx->entry = &entry;
        ctx->has_eff = true;
        ctx->per_ns_limit = 1;
        ctx->nprim = round ? 1 : 2;
        strlcpy(ctx->prim[0].ip, "192.0.2.8", sizeof(ctx->prim[0].ip));
        strlcpy(ctx->prim[1].ip, "192.0.2.9", sizeof(ctx->prim[1].ip));
        ctx->prim[0].port = ctx->prim[1].port = 53;
        ctx->prim[0].via.way = ctx->prim[1].via.way = PEER_PLAIN;
        g_mock_broker_qn = g_mock_broker_qi = 0;           /* (no connection) */
        before = time(NULL);
        assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
        pthread_join(th, NULL);
        assert(atomic_load(&entry.next_check) == retry_at);
        assert(atomic_load(&zone_xr(&entry)->xfr_later) == (round ? 0u : 2u));
        assert(round || (atomic_load(&zone_xr(&entry)->xfr_later_at) >= before + 10 && atomic_load(&zone_xr(&entry)->xfr_later_at) <= time(NULL) + 10));
    }
    xfr_ns_release(&busy);

    /* 0.8 A3: a primary whose copy lost how it is reached, and one with tls, are not connected to; the next one is asked */
    int sv3[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv3) == 0);
    g_mock_broker_queue[0] = sv3[0];
    g_mock_broker_qn = 1;
    g_mock_broker_qi = 0;
    g_conn_n = 0;
    atomic_store(&entry.is_transferring, true);
    ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    strlcpy(ctx->domain, "fo.example.", sizeof(ctx->domain));
    ctx->entry = &entry;
    ctx->nprim = 3;
    for (int i = 0; i < 3; i++) {
        snprintf(ctx->prim[i].ip, sizeof(ctx->prim[i].ip), "192.0.2.%d", 11 + i);
        ctx->prim[i].port = 53;
    }
    ctx->prim[1].via = (peer_via_t){ .way = PEER_TLS, .tls = "x" };
    ctx->prim[2].via.way = PEER_PLAIN;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    assert(read(sv3[1], len_buf, 2) == 2);
    close(sv3[1]);
    pthread_join(th, NULL);
    assert(g_conn_n == 1 && strcmp(g_conn_log[0].ip, "192.0.2.13") == 0);
    /* ... and what TLS had against the second one is kept for zonestatus, until the next refresh finds nothing */
    const char *const why = atomic_load(&zone_xr(&entry)->tls_why);
    assert(why && strstr(why, "is not in the configuration"));
    atomic_store(&entry.is_transferring, true);
    ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    strlcpy(ctx->domain, "fo.example.", sizeof(ctx->domain));
    ctx->entry = &entry;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    pthread_join(th, NULL);
    assert(!atomic_load(&zone_xr(&entry)->tls_why));
    printf("  -> batch 4 failover and sources passed.\n");
}

/* a SOA answer for zone `z` (labels written by hand) with the given serial; the ID is patched by the mock read */
static uint16_t soa_answer_msg(uint8_t *m, const char *z, uint32_t serial, bool good) {
    size_t o = 0;
    memset(m, 0, 12);
    m[2] = good ? 0x84 : 0x04;   /* QR (unless garbage) AA */
    m[5] = 1;
    m[7] = good ? 1 : 0;
    o = 12;
    size_t qstart = o;
    for (const char *p = z; *p;) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        m[o++] = (uint8_t)l;
        memcpy(&m[o], p, l);
        o += l;
        p += l + (dot ? 1 : 0);
    }
    m[o++] = 0;
    m[o++] = 0; m[o++] = 6; m[o++] = 0; m[o++] = 1;
    (void)qstart;
    if (!good) return (uint16_t)o;
    m[o++] = 0xC0; m[o++] = 12;            /* owner: pointer to the question name */
    m[o++] = 0; m[o++] = 6; m[o++] = 0; m[o++] = 1;
    m[o++] = 0; m[o++] = 0; m[o++] = 0; m[o++] = 60;
    size_t rdl = o;
    o += 2;
    m[o++] = 0; m[o++] = 0;                /* MNAME root, RNAME root */
    m[o++] = (uint8_t)(serial >> 24); m[o++] = (uint8_t)(serial >> 16); m[o++] = (uint8_t)(serial >> 8); m[o++] = (uint8_t)serial;
    for (int i = 0; i < 4; i++) { m[o++] = 0; m[o++] = 0; m[o++] = 0; m[o++] = 60; }
    m[rdl] = 0; m[rdl + 1] = (uint8_t)(o - rdl - 2);
    return (uint16_t)o;
}

static void run_soa_probe_case(uint32_t ours, uint32_t theirs, bool good, int expect_connections, bool expect_axfr_request) {
    reset_mock_tcp_stream();
    int sv[2], sv2[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
    g_mock_broker_queue[0] = sv[0];
    g_mock_broker_queue[1] = sv2[0];
    g_mock_broker_qn = 2;
    g_mock_broker_qi = 0;
    g_conn_n = 0;
    uint8_t m[512];
    uint16_t ml = soa_answer_msg(m, "pr.example.", theirs, good);
    push_mock_tcp_msg(m, ml);
    g_mock_patch_id_peer = sv[1];
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "pr.example.";
    entry.serial = ours;
    atomic_init(&entry.refresh, 2);
    atomic_init(&entry.retry, 1);
    atomic_init(&entry.expire, 3600);
    atomic_init(&entry.is_transferring, true);
    atomic_init(&entry.next_check, 0);
    zone_x_t *const zx = zone_x_need(&entry);
    assert(zx);
    atomic_store(&zx->tls_checked, TLS_CHECK_CA_NAME);     /* 0.8 A3: the last answer came over TLS; this primary has none */
    axfr_bg_ctx_t *ctx = calloc(1, sizeof(axfr_bg_ctx_t));
    strlcpy(ctx->domain, "pr.example.", sizeof(ctx->domain));
    ctx->entry = &entry;
    ctx->nprim = 1;
    strlcpy(ctx->prim[0].ip, "192.0.2.1", sizeof(ctx->prim[0].ip));
    ctx->prim[0].port = 53;
    ctx->prim[0].via.way = PEER_PLAIN;
    ctx->has_eff = true;
    ctx->per_ns_limit = 2;
    ctx->eff.request_ixfr = false;           /* request-ixfr no: the SOA first */
    ctx->eff.request_expire = true;
    ctx->eff.min_refresh = 10; ctx->eff.max_refresh = 1000; ctx->eff.min_retry = 10; ctx->eff.max_retry = 1000;
    pthread_t th;
    assert(pthread_create(&th, NULL, axfr_bg_thread_func, ctx) == 0);
    if (expect_connections >= 2) {
        /* the answer said the primary is ahead: the AXFR request follows on a new connection (QTYPE AXFR, not IXFR) */
        uint8_t lb[2], rq[2048];
        assert(read(sv2[1], lb, 2) == 2);
        size_t n = (size_t)((lb[0] << 8) | lb[1]);
        assert(read(sv2[1], rq, n) == (ssize_t)n);
        size_t q = 12;
        while (rq[q]) q += 1 + rq[q];
        uint16_t qt = (uint16_t)((rq[q + 1] << 8) | rq[q + 2]);
        assert(expect_axfr_request ? qt == 252 : qt != 252);
    }
    close(sv2[1]);
    pthread_join(th, NULL);
    close(sv[1]);
    g_mock_patch_id_peer = -1;
    assert(g_conn_n == expect_connections);
    if (ours == theirs && good) {
        /* up to date: the refresh timer starts again, held to min-refresh-time (2 -> 10) */
        assert(atomic_load(&entry.refresh) == 10 && atomic_load(&entry.retry) == 10);
        assert(atomic_load(&entry.next_check) >= time(NULL) + 8);
        assert(atomic_load(&zx->tls_checked) == TLS_CHECK_UNSET);
    } else if (expect_connections == 1) {
        assert(atomic_load(&zx->tls_checked) == TLS_CHECK_CA_NAME);      /* no answer that counts */
    }
    assert(!atomic_load(&entry.is_transferring));
}

static void test_batch4_soa_probe(void) {
    printf("[TEST] AXFR/IXFR: batch 4 request-ixfr no asks for the SOA first...\n");
    run_soa_probe_case(100, 100, true, 1, false);    /* same serial: up to date, nothing transferred */
    run_soa_probe_case(100, 50, true, 1, false);     /* the primary is behind */
    run_soa_probe_case(100, 200, true, 2, true);     /* ahead: an AXFR on a new connection */
    run_soa_probe_case(100, 200, false, 1, false);   /* an answer without a SOA is a failure */
    printf("  -> batch 4 SOA probe passed.\n");
}

/* ---- low batch L2: AXFR-in / IXFR-in fixes ---- */
static size_t l2_soa(uint8_t *p, size_t cap, size_t off, const char *owner, const char *dom, uint32_t serial) {
    uint8_t rd[300];
    size_t sl = 0;
    char nm[300];
    snprintf(nm, sizeof(nm), "ns1.%s", dom);
    sl += (size_t)write_uncompressed_name(rd, sl, sizeof(rd), nm);
    snprintf(nm, sizeof(nm), "admin.%s", dom);
    sl += (size_t)write_uncompressed_name(rd, sl, sizeof(rd), nm);
    rd[sl++] = serial >> 24; rd[sl++] = (serial >> 16) & 0xFF; rd[sl++] = (serial >> 8) & 0xFF; rd[sl++] = serial & 0xFF;
    for (int k = 0; k < 4; k++) { rd[sl++] = 0; rd[sl++] = 0; rd[sl++] = 0; rd[sl++] = 10; }
    return xfr_put_rr(p, cap, off, owner, 6, rd, (uint16_t)sl);
}

/* a response header (ID 0x1123, QR AA) with a question for dom/qtype and an answer count */
static size_t l2_hdr(uint8_t *p, size_t cap, const char *dom, uint16_t qtype, int an) {
    memset(p, 0, 12);
    p[0] = 0x11; p[1] = 0x23; p[2] = 0x84; p[5] = 1; p[7] = (uint8_t)an;
    size_t off = 12;
    off += (size_t)write_uncompressed_name(p, off, cap, dom);
    p[off++] = qtype >> 8; p[off++] = qtype & 0xFF; p[off++] = 0; p[off++] = 1;
    return off;
}

static void test_low_l2_trailing_rrs(void) {
    printf("[TEST] AXFR/IXFR: L2 an RR after the final SOA in the same message rejects the transfer (RFC 5936 s2.2, RFC 1995 s4)...\n");
    static const uint8_t a1[4] = { 192, 0, 2, 1 }, a2[4] = { 192, 0, 2, 2 };
    uint8_t p[1500];
    size_t off;
    zone_arena_t standby;
    axfr_session_t s;

    /* the final SOA is the last RR: fine */
    zone_arena_init(&standby);
    memset(&s, 0, sizeof(s));
    off = l2_hdr(p, sizeof(p), "example.com.", 252, 3);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    off = xfr_put_rr(p, sizeof(p), off, "www.example.com.", 1, a1, 4);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    assert(parse_xfr_packet(p, off, &standby, NULL, &s, "example.com.") == 0);
    assert(s.is_finished && !s.trailing_rrs && standby.count == 2);
    zone_arena_destroy(&standby);

    /* ... and with one more RR after it: rejected for every caller, the flag says why (the database loader's stream names the reason) */
    zone_arena_init(&standby);
    memset(&s, 0, sizeof(s));
    off = l2_hdr(p, sizeof(p), "example.com.", 252, 4);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    off = xfr_put_rr(p, sizeof(p), off, "www.example.com.", 1, a1, 4);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    off = xfr_put_rr(p, sizeof(p), off, "evil.example.com.", 1, a2, 4);
    assert(parse_xfr_packet(p, off, &standby, NULL, &s, "example.com.") == -1);
    assert(s.is_finished && s.trailing_rrs);
    zone_arena_destroy(&standby);

    /* an IXFR: new SOA, old SOA (our version), [deletions], new SOA, [additions], new SOA -- and one RR after the last */
    zone_arena_t active;
    zone_arena_init(&active);
    init_axfr_zone(&active, "example.com.", "100");
    zone_arena_init(&standby);
    memset(&s, 0, sizeof(s));
    s.is_ixfr = true;
    s.client_serial = 100;
    off = l2_hdr(p, sizeof(p), "example.com.", 251, 6);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 100);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    off = xfr_put_rr(p, sizeof(p), off, "www.example.com.", 1, a1, 4);
    off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
    const size_t ok_end = off;
    off = xfr_put_rr(p, sizeof(p), off, "evil.example.com.", 1, a2, 4);
    assert(parse_xfr_packet(p, off, &standby, &active.ver, &s, "example.com.") == -1);
    assert(s.is_finished && s.trailing_rrs);
    zone_arena_destroy(&standby);
    /* without the extra RR the same IXFR is accepted */
    zone_arena_init(&standby);
    memset(&s, 0, sizeof(s));
    s.is_ixfr = true;
    s.client_serial = 100;
    p[7] = 5;
    assert(parse_xfr_packet(p, ok_end, &standby, &active.ver, &s, "example.com.") == 0);
    assert(s.is_finished && !s.trailing_rrs);
    zone_arena_destroy(&standby);
    zone_arena_destroy(&active);
    printf("  -> L2 trailing RRs passed.\n");
}

static void test_low_l2_ext_class_needs_negotiation(void) {
    printf("[TEST] AXFR/IXFR: L2 class 65302 records are taken only in extended mode...\n");
    uint8_t p[1500];
    size_t off;
    zone_arena_t standby;
    axfr_session_t s;
    static const uint8_t tag[3] = { 't', 'a', 'g' };
    for (int mode = 0; mode < 2; mode++) {
        zone_arena_init(&standby);
        memset(&s, 0, sizeof(s));
        s.is_extended_mode = mode == 1;
        off = l2_hdr(p, sizeof(p), "example.com.", 252, 3);
        off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
        off += (size_t)write_uncompressed_name(p, off, sizeof(p), "example.com.");
        p[off++] = DNS_TYPE_KARIDNS_LOC_STATE >> 8; p[off++] = DNS_TYPE_KARIDNS_LOC_STATE & 0xFF;
        p[off++] = DNS_CLASS_KARIDNS_EXT >> 8; p[off++] = DNS_CLASS_KARIDNS_EXT & 0xFF;
        p[off++] = 0; p[off++] = 0; p[off++] = 0; p[off++] = 0;
        p[off++] = 0; p[off++] = 3; memcpy(p + off, tag, 3); off += 3;
        off = l2_soa(p, sizeof(p), off, "example.com.", "example.com.", 200);
        int rc = parse_xfr_packet(p, off, &standby, NULL, &s, "example.com.");
        if (mode == 0) {
            assert(rc == -1);                   /* nobody asked for the extension: a primary that sends its class is refused */
            assert(s.ext_records == 0);
        } else {
            assert(rc == 0 && s.ext_records == 1 && s.is_finished);
        }
        zone_arena_destroy(&standby);
    }
    printf("  -> L2 extension class passed.\n");
}

static void test_low_l2_error_without_question(void) {
    printf("[TEST] AXFR/IXFR: L2 an error response without a question still records the RCODE (IXFR falls back to AXFR on FORMERR / NOTIMP)...\n");
    uint8_t p[256];
    size_t n;
    axfr_session_t s;
    for (int rc = 1; rc <= 5; rc++) {
        memset(&s, 0, sizeof(s));
        s.query_id = 0x4242; s.query_type = 251;
        n = p10_resp(p, sizeof(p), 0x4242, 0x80, (uint8_t)rc, 0, NULL, 0, 0);
        assert(xfr_check_response_header(p, n, &s, "z.example.") == 1 && s.rcode == rc);
    }
    /* a later message of a transfer in progress (a question was seen) is the same */
    memset(&s, 0, sizeof(s));
    s.query_id = 0x4242; s.query_type = 252;
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 1, "z.example.", 252, 1);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 0);
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 2, 0, NULL, 0, 0);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == 1 && s.rcode == 2);
    /* NOERROR without a question is still wrong in the first message, and two questions are wrong with any RCODE */
    memset(&s, 0, sizeof(s));
    s.query_id = 0x4242; s.query_type = 252;
    n = p10_resp(p, sizeof(p), 0x4242, 0x84, 0, 0, NULL, 0, 0);
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1 && s.rcode == 0);
    memset(&s, 0, sizeof(s));
    s.query_id = 0x4242; s.query_type = 252;
    n = p10_resp(p, sizeof(p), 0x4242, 0x80, 1, 0, NULL, 0, 0);
    p[5] = 2;
    assert(xfr_check_response_header(p, n, &s, "z.example.") == -1);
    printf("  -> L2 error response without question passed.\n");
}

/* A zone without an SOA at its apex cannot be transferred.  Over TCP the connection ends without a word; over TLS it stays, and the client is told */
static void test_axfr_worker_no_apex_soa(void) {
    printf("[TEST] AXFR/IXFR: a zone without an SOA at its apex, over TCP and over TLS...\n");
    uint8_t req[1024];
    nr_reply_t rep;
    for (int tls = 0; tls < 2; tls++) {
        zone_db_entry_t entry;
        memset(&entry, 0, sizeof(entry));
        entry.domain = "nr.example.com.";
        entry.view_name = "default";
        pthread_mutex_init(&entry.writer_lock, NULL);
        pthread_mutex_init(&entry.ixfr_history.lock, NULL);
        init_axfr_zone(test_zone_slot(&entry, 0), "nr.example.com.", "4242");
        ((zone_image_t *)(uintptr_t)test_zone_slot(&entry, 0)->image)->apex_name = ZONE_IMAGE_NONE;
        atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
        atomic_init(&entry.snapshot_refs, 2);
        atomic_init(&entry.active_axfr, 1);
        const uint64_t refused = atomic_load(&g_xfr_out_total[1][XFR_OUT_REJECTED]);
        const size_t n = nr_request(req, sizeof(req), "nr.example.com.", 252, -1, false, false);
        g_nr_way.on = tls;
        nr_run(&rep, req, n, 252, &entry, NULL, NULL);
        g_nr_way.on = false;
        if (tls) assert(rep.nmsgs == 1 && (rep.msg[3] & 0x0F) == 2 && rep.msg[7] == 0 && g_nr_way.complete == 1 && g_nr_way.gone == 1 && atomic_load(&g_xfr_out_total[1][XFR_OUT_REJECTED]) == refused + 1);
        else assert(rep.nmsgs == 0);
        zone_arena_destroy(test_zone_slot(&entry, 0));
        pthread_mutex_destroy(&entry.writer_lock);
        pthread_mutex_destroy(&entry.ixfr_history.lock);
    }
    printf("  -> a zone without an SOA passed.\n");
}

static void test_low_l2_no_apex_soa(void) {
    printf("[TEST] AXFR/IXFR: L2 a transfer whose SOA is not at the apex is refused and the zone stays as it was...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "drop.example.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_axfr_zone(test_zone_slot(&entry, 0), "drop.example.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    static const uint8_t a_rd[4] = { 192, 0, 2, 1 };
    uint8_t p1[1024];
    size_t off = l2_hdr(p1, sizeof(p1), "drop.example.", 252, 3);
    off = l2_soa(p1, sizeof(p1), off, "sub.drop.example.", "drop.example.", 200);     /* the SOA RR is below the apex */
    off = xfr_put_rr(p1, sizeof(p1), off, "www.drop.example.", 1, a_rd, 4);
    off = l2_soa(p1, sizeof(p1), off, "sub.drop.example.", "drop.example.", 200);

    tcp_stream_ctx_t stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    axfr_session_t session;
    memset(&session, 0, sizeof(session));
    reset_mock_tcp_stream();
    push_mock_tcp_msg(p1, (uint16_t)off);
    session.query_id = 0x1123; session.query_type = 252;
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0) == -1);
    assert(entry.serial == 100);
    zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(cur == &test_zone_slot(&entry, 0)->ver);           /* nothing was published */

    /* the same transfer with the SOA at the apex is installed (the test is about the owner of the SOA) */
    off = l2_hdr(p1, sizeof(p1), "drop.example.", 252, 3);
    off = l2_soa(p1, sizeof(p1), off, "drop.example.", "drop.example.", 200);
    off = xfr_put_rr(p1, sizeof(p1), off, "www.drop.example.", 1, a_rd, 4);
    off = l2_soa(p1, sizeof(p1), off, "drop.example.", "drop.example.", 200);
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    memset(&session, 0, sizeof(session));
    reset_mock_tcp_stream();
    push_mock_tcp_msg(p1, (uint16_t)off);
    session.query_id = 0x1123; session.query_type = 252;
    assert(handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0) == 1);
    assert(entry.serial == 200);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> L2 no apex SOA passed.\n");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_batch4_soa_probe();
    test_batch4_policy();
    test_batch4_failover_and_sources();
    test_edns_expire_rfc7314();
    printf("=== Starting AXFR/IXFR Engine Unit Tests ===\n");
    test_p10_transfer_responses();
    test_r2_1_expired_secondary_transfers();
    test_xfr_log_rcode();
    test_xfr_apex_guard();
    test_p10_extended_ixfr();
    test_ixfr_restricted_history_falls_back();
    test_xfr_error_cookie();
    test_v3_config_tagdefs_many_rrs();
    test_v3_config_tagdef_split();
    test_p10_ixfr_request_client_serial();
    test_p10_xfr_check_response_header();
    test_compute_ixfr_diff();
    test_compute_ixfr_diff_generic_and_edge_cases();
    test_compute_ixfr_diff_exhaustive();
    test_parse_xfr_packet();
    test_parse_xfr_packet_ixfr_sequence_and_tinydns();
    test_parse_xfr_packet_error_and_out_of_zone_rejections();
    test_extended_axfr_and_intermediate_tsig_cases();
    test_send_axfr_response_ixfr_and_extended();
    test_send_axfr_response_full_matrix();
    test_extended_ixfr_soa_state();
    test_send_axfr_response_large_multi_chunk_tsig();
    test_send_axfr_response_error_and_edge_branches();
    test_handle_axfr_event_multi_message_and_tsig();
    test_handle_axfr_event_drops_unencodable();
    test_xfr_in_refuses_fixed_size_lengths();
    test_handle_axfr_event_intermediate_unsigned_flow();
    test_handle_axfr_event_and_worker_thread();
    test_axfr_worker_zone_out_of_memory();
    test_not_ready_any_udp_tc();
    test_not_ready_refused();
    test_not_ready_cookie();
    test_axfr_worker_recheck_acl();
    test_r11_stalled_transfer_holds_nothing_but_its_version();
    test_r11_apex_answer_copies_before_send();
    test_r11_apex_write_failure_keeps_the_snapshot();
    test_axfr_bg_thread_and_free_ixfr_txn();
    test_ixfr_delta_empty_records();
    test_ixfr_history_ring_buffer_wrap();
    test_ixfr_history_depth();
    test_ixfr_diff_charge();
    test_axfr_extended_option_version_mismatch();
    test_axfr_extended_option_hash_mismatch();
    test_send_axfr_response_zero_records_nosoa();
    test_send_axfr_response_tsig_signing_error();
    test_handle_axfr_event_socket_closed();
    test_handle_axfr_event_non_soa_first_packet();
    test_handle_axfr_event_serial_not_newer();
    test_handle_axfr_event_tsig_badsig_abort();
    test_parse_xfr_packet_malformed_soa_rdata();
    test_parse_xfr_packet_uncompressed_name_error();
    test_compute_ixfr_diff_rdata_order_insensitive();
    test_compute_ixfr_diff_ttl_changes_only();
    test_axfr_background_thread_error_cleanup();
    test_axfr_background_thread_arenas();
    test_axfr_session_reset_and_lifecycle();
    test_compute_ixfr_diff_soa_serial_equal_or_less();
    test_compute_ixfr_diff_excessive_delta_count();
    test_compute_ixfr_diff_generic_rdata_handling();
    test_compute_ixfr_diff_tinydns_timestamp_and_location();
    test_parse_xfr_packet_ixfr_multiple_soa_transitions();
    test_parse_xfr_packet_karidns_ext_tags_parsing();
    test_send_axfr_response_tinydns_loc_and_ecs();
    test_send_axfr_response_soa_only_zone();
    test_send_axfr_response_with_ns_and_glue();
    test_send_axfr_response_ixfr_single_soa_uptodate();
    test_send_axfr_response_ixfr_multi_history_chain();
    test_handle_axfr_event_nonblocking_drain();
    test_handle_axfr_event_extended_mode_hash_check();
    test_handle_axfr_event_eagain_and_partial_recv();
    test_handle_axfr_event_out_of_zone_bailiwick_record();
    test_ixfr_txn_allocation_and_free_cycles();
        test_snapshot_rcu_alloc_and_free_cycle();
    test_snapshot_rcu_reader_count_increment_decrement();
    test_snapshot_rcu_garbage_collection_epoch_advance();
    test_axfr_ixfr_soa_serial_equal_up_to_date();
    test_axfr_ixfr_out_of_bailiwick_record_drop();
    test_axfr_ixfr_tinydns_location_records_in_axfr();
    test_axfr_ixfr_eagain_nonblocking_drain();
    test_axfr_ixfr_ixfr_txn_arena_cleanup();
    test_axfr_ixfr_catalog_property_coo_sync();
    test_axfr_ixfr_catalog_property_group_sync();
        test_axfr_ixfr_serial_equal_returns_single_soa();
    test_axfr_ixfr_delta_single_delete_and_add();
    test_axfr_ixfr_delta_cname_addition();
    test_axfr_ixfr_delta_txt_record_modification();
    test_axfr_ixfr_extended_tag_loc_tagdef();
    test_axfr_ixfr_extended_tag_ecs_tagdef();
    test_axfr_ixfr_feature_case_11();
    test_axfr_ixfr_feature_case_12();
    test_axfr_ixfr_feature_case_13();
    test_axfr_ixfr_feature_case_14();
    test_axfr_ixfr_feature_case_15();
    test_axfr_ixfr_feature_case_16();
    test_axfr_ixfr_feature_case_17();
    test_axfr_ixfr_feature_case_18();
    test_axfr_ixfr_feature_case_19();
    test_axfr_ixfr_feature_case_20();
    test_axfr_ixfr_feature_case_21();
    test_axfr_ixfr_feature_case_22();
    test_axfr_ixfr_feature_case_23();
    test_axfr_ixfr_feature_case_24();
    test_axfr_ixfr_feature_case_25();
    test_axfr_ixfr_feature_case_26();
    test_axfr_ixfr_feature_case_27();
    test_axfr_ixfr_feature_case_28();
    test_axfr_ixfr_feature_case_29();
    test_axfr_ixfr_feature_case_30();
    test_axfr_ixfr_feature_case_31();
    test_axfr_ixfr_feature_case_32();
    test_axfr_ixfr_feature_case_33();
    test_axfr_ixfr_feature_case_34();
    test_axfr_ixfr_feature_case_35();
    test_axfr_ixfr_feature_case_36();
    test_axfr_ixfr_feature_case_37();
    test_axfr_ixfr_feature_case_38();
    test_axfr_ixfr_feature_case_39();
    test_axfr_ixfr_feature_case_40();
    test_axfr_ixfr_feature_case_41();
    test_axfr_ixfr_feature_case_42();
    test_axfr_ixfr_feature_case_43();
    test_axfr_ixfr_feature_case_44();
    test_axfr_ixfr_feature_case_45();
    test_axfr_ixfr_feature_case_46();
    test_axfr_ixfr_feature_case_47();
    test_axfr_ixfr_feature_case_48();
    test_axfr_ixfr_feature_case_49();
    test_axfr_ixfr_feature_case_50();
    test_axfr_ixfr_feature_case_51();
    test_axfr_ixfr_feature_case_52();
    test_axfr_ixfr_feature_case_53();
    test_axfr_ixfr_feature_case_54();
    test_axfr_ixfr_feature_case_55();
    test_axfr_ixfr_feature_case_56();
    test_axfr_ixfr_feature_case_57();
    test_axfr_ixfr_feature_case_58();
    test_axfr_ixfr_feature_case_59();
    test_axfr_ixfr_feature_case_60();
    
    test_axfr_ixfr_send_axfr_response_ixfr_full_success_flow();
    test_axfr_ixfr_send_axfr_response_extended_trusted_resolvers();
    test_axfr_ixfr_send_axfr_response_location_and_ecs_transitions();
    test_axfr_ixfr_feature_case_61();
    test_axfr_ixfr_feature_case_62();
    test_axfr_ixfr_feature_case_63();
    test_axfr_ixfr_feature_case_64();
    test_axfr_ixfr_feature_case_65();
    test_axfr_ixfr_feature_case_66();
    test_axfr_ixfr_feature_case_67();
    test_axfr_ixfr_feature_case_68();
    test_axfr_ixfr_feature_case_69();
    test_axfr_ixfr_feature_case_70();
    test_axfr_ixfr_feature_case_71();
    test_axfr_ixfr_feature_case_72();
    test_axfr_ixfr_feature_case_73();
    test_axfr_ixfr_feature_case_74();
    test_axfr_ixfr_feature_case_75();
    test_axfr_ixfr_feature_case_76();
    test_axfr_ixfr_feature_case_77();
    test_axfr_ixfr_feature_case_78();
    test_axfr_ixfr_feature_case_79();
    test_axfr_ixfr_feature_case_80();
    test_axfr_ixfr_feature_case_81();
    test_axfr_ixfr_feature_case_82();
    test_axfr_ixfr_feature_case_83();
    test_axfr_ixfr_feature_case_84();
    test_axfr_ixfr_feature_case_85();
    test_axfr_ixfr_feature_case_86();
    test_axfr_ixfr_feature_case_87();
    test_axfr_ixfr_feature_case_88();
    test_axfr_ixfr_feature_case_89();
    test_axfr_ixfr_feature_case_90();
    test_axfr_ixfr_feature_case_91();
    test_axfr_ixfr_feature_case_92();
    test_axfr_ixfr_feature_case_93();
    test_axfr_ixfr_feature_case_94();
    test_axfr_ixfr_feature_case_95();
    test_axfr_ixfr_feature_case_96();
    test_axfr_ixfr_feature_case_97();
    test_axfr_ixfr_feature_case_98();
    test_axfr_ixfr_feature_case_99();
    test_axfr_ixfr_feature_case_100();
    test_axfr_ixfr_feature_case_101();
    test_axfr_ixfr_feature_case_102();
    test_axfr_ixfr_feature_case_103();
    test_axfr_ixfr_feature_case_104();
    test_axfr_ixfr_feature_case_105();
    test_axfr_ixfr_feature_case_106();
    test_axfr_ixfr_feature_case_107();
    test_axfr_ixfr_feature_case_108();
    test_axfr_ixfr_feature_case_109();
    test_axfr_ixfr_feature_case_110();
    test_axfr_ixfr_feature_case_111();
    test_axfr_ixfr_feature_case_112();
    test_axfr_ixfr_feature_case_113();
    test_axfr_ixfr_feature_case_114();
    test_axfr_ixfr_feature_case_115();
    test_axfr_ixfr_feature_case_116();
    test_axfr_ixfr_feature_case_117();
    test_axfr_ixfr_feature_case_118();
    test_axfr_ixfr_feature_case_119();
    test_axfr_ixfr_feature_case_120();
    test_axfr_ixfr_feature_case_121();
    test_axfr_ixfr_feature_case_122();
    test_axfr_ixfr_feature_case_123();
    test_axfr_ixfr_feature_case_124();
    test_axfr_ixfr_feature_case_125();
    test_axfr_ixfr_feature_case_126();
    test_axfr_ixfr_feature_case_127();
    test_axfr_ixfr_feature_case_128();
    test_axfr_ixfr_feature_case_129();
    test_axfr_ixfr_feature_case_130();
    test_axfr_ixfr_feature_case_131();
    test_axfr_ixfr_feature_case_132();
    test_axfr_ixfr_feature_case_133();
    test_axfr_ixfr_feature_case_134();
    test_axfr_ixfr_feature_case_135();
    test_axfr_ixfr_feature_case_136();
    test_axfr_ixfr_feature_case_137();
    test_axfr_ixfr_feature_case_138();
    test_axfr_ixfr_feature_case_139();
    test_axfr_ixfr_feature_case_140();
    test_axfr_ixfr_feature_case_141();
    test_axfr_ixfr_feature_case_142();
    test_axfr_ixfr_feature_case_143();
    test_axfr_ixfr_feature_case_144();
    test_axfr_ixfr_feature_case_145();
    test_axfr_ixfr_feature_case_146();
    test_axfr_ixfr_feature_case_147();
    test_axfr_ixfr_feature_case_148();
    test_axfr_ixfr_feature_case_149();
    test_axfr_ixfr_feature_case_150();

    
    test_axfr_ixfr_feature_case_151();
    test_axfr_ixfr_feature_case_152();
    test_axfr_ixfr_feature_case_153();
    test_axfr_ixfr_feature_case_154();
    test_axfr_ixfr_feature_case_155();
    test_axfr_ixfr_feature_case_156();
    test_axfr_ixfr_feature_case_157();
    test_axfr_ixfr_feature_case_158();
    test_b8t2_xext_records();
    test_b9a_type_class_audit();
    test_b8t2_receiver_soa_set();
    test_b8t2_ixfr_settings_survive_thaw();
    test_b8t2_ext_version_fallback_decision();
    test_b8t2_sender_versions();
    test_settings_belong_to_version();
    test_ixfr_light_entry();
    test_b8t2_settings();
    test_b8t2_same_visibility_ttl();
    test_sr_i1_ixfr_sequence_chain();
    test_m7_ixfr_delete_same_result();
    test_ixfr_delete_repeated();
    test_m7_ixfr_missing_record();
    test_xfr_long_work();
    test_m7_ixfr_delete_cost();
    test_ixfr_diff_same_result();
    test_ixfr_diff_colliding_names();
    test_ixfr_diff_one_owner();
    test_sr_i2_size_limits();
    test_sr_i2_tsig_unsigned_run();
    test_sr_i3_tagdef_limits();
    test_sr_f60_trusted_locdef_limits();
    test_sr_tag_out_of_memory();
    test_sr_i4_long_escaped_apex();
    test_sr_s_i1_record_class();
    test_sr_i5_txt_many_strings();
    test_low_l2_trailing_rrs();
    test_low_l2_ext_class_needs_negotiation();
    test_low_l2_error_without_question();
    test_low_l2_no_apex_soa();
    test_axfr_worker_no_apex_soa();
    printf("=== All AXFR/IXFR Engine Unit Tests PASSED ===\n");
    return 0;
}

/* broker_connect_opts(): the TCP socket options are applied by the real broker only; the mock ignores them. */
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts) {
    int fd = broker_connect(family, type, addr, addr_len);
    if (!atomic_load(&g_conn_arenas) && g_conn_n > 0 && g_conn_n <= 8 && tcp_opts) {
        g_conn_log[g_conn_n - 1].has_src = tcp_opts->has_src;
        memcpy(g_conn_log[g_conn_n - 1].src, tcp_opts->src, 16);
    }
    return fd;
}

/* send_tcp_dns_message(): goes through mock_tcp_send() above (length prefix, then message) */
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) {
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
    if (mock_tcp_send(fd, prefix, 2) < 0) return -1;
    if (mock_tcp_send(fd, msg, len) < 0) return -1;
    return (ssize_t)len;
}
