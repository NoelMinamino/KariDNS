#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "test_image_helper.h"
#include "dns_snapshot_rcu.h"
#include "dns_dynamic_update.h"
#include "dns_notify.h"
#include "dns_peer.h"
#include "dns_update_apply.h"
#include "dns_query_engine.h"
#include "dns_axfr_ixfr.h"
#include "dns_utils.h"
#include "test_zone_slots.h"
#include "update_prescan_prop.h"

// Mock globals needed by server internal dependencies
_Atomic int g_control_kq = -1;
int g_notify_ipc[2] = {-1, -1};
int g_broker_sock = -1;
config_rcu_t g_config_db;
_Atomic int g_xfers_running = 0;
_Atomic int g_worker_count = ATOMIC_VAR_INIT(0);
_Atomic(worker_ctx_t *) g_worker_ctxs = ATOMIC_VAR_INIT(NULL);
int g_cwd_fd = -1;
char g_startup_cwd[PATH_MAX] = "";

static _Atomic int g_log_tls_failed;       /* lines that say that a NOTIFY over TLS failed before there was a connection */
static _Atomic int g_log_no_way;
static _Atomic int g_log_not_sent;         /* lines that say how many NOTIFYs a target did not get */
static _Atomic int g_log_tls;              /* lines (xfr.tls), and the last of them */
static char g_log_tls_line[1024];
static _Atomic int g_log_over_tls;         /* lines that say that a NOTIFY was acknowledged over TLS (tls 'x') */
void syslog(int priority, const char *format, ...) {
    (void)priority;
    char line[1024];
    va_list la;
    va_start(la, format);
    vsnprintf(line, sizeof(line), format, la);
    va_end(la);
    if (strstr(line, "TLS is not possible") || strstr(line, "its tls statement is not in the configuration") || strstr(line, "a defect of this server")) atomic_fetch_add(&g_log_no_way, 1);
    if (strstr(line, "were not sent (")) atomic_fetch_add(&g_log_not_sent, 1);
    if (strstr(line, "over TLS (tls 'x') failed: ")) atomic_fetch_add(&g_log_tls_failed, 1);
    if (strstr(line, "(xfr.tls)")) {
        atomic_fetch_add(&g_log_tls, 1);
        snprintf(g_log_tls_line, sizeof(g_log_tls_line), "%s", line);
    }
    if (strstr(line, "acknowledged by") && strstr(line, "over TLS (tls 'x', not verified)")) atomic_fetch_add(&g_log_over_tls, 1);
    if (getenv("NT_DEBUG")) { /* NT_DEBUG=1 ./test_dynamic_update_engine shows what the server would have logged */
        va_list ap;
        va_start(ap, format);
        vfprintf(stderr, format, ap);
        fputc('\n', stderr);
        va_end(ap);
    }
}

server_config_t *acquire_config_snapshot(void) {
    return atomic_load_explicit(&g_config_db.active, memory_order_acquire);
}
void release_config_snapshot(server_config_t *snap) { (void)snap; }

/* NOTIFY over TCP: the broker mock hands out one end of a socketpair (when g_broker_on) and keeps the other for the test, which plays the peer */
#define PEERS_MAX 2000
static _Atomic int g_peer_fd[PEERS_MAX];   /* -1 until the thread's connection exists */
static _Atomic int g_peer_n;               /* connections made so far */
static _Atomic int g_broker_on;
static tcp_sockopts_t g_peer_opts[PEERS_MAX];
static uint8_t g_peer_last[PEERS_MAX];     /* the last octet of the address (IPv4) */

static int mock_broker(int type, const struct sockaddr *addr, const tcp_sockopts_t *opts) {
    if (!atomic_load(&g_broker_on) || type != SOCK_STREAM) return -1;
    int idx = atomic_fetch_add(&g_peer_n, 1);
    int sv[2];
    if (idx >= PEERS_MAX || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return -1;
    if (opts) g_peer_opts[idx] = *opts;
    else memset(&g_peer_opts[idx], 0, sizeof(g_peer_opts[idx]));
    g_peer_last[idx] = addr->sa_family == AF_INET ? (uint8_t)(ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr) & 0xff) : 0;
    atomic_store(&g_peer_fd[idx], sv[1]);
    return sv[0];
}

int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len) {
    (void)family; (void)addr_len;
    return mock_broker(type, addr, NULL);
}

static ssize_t mock_tcp_send(int fd, const uint8_t *buf, size_t len) {
    (void)fd; (void)buf; return len;
}

int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out, uint16_t *msg_len_out) {
    (void)fd; (void)ctx; (void)msg_out; (void)msg_len_out; return -1;
}

void submit_response_log(log_action_t action, const char *client_ip, int client_port,
                        const char *qname, uint16_t qclass, uint16_t qtype,
                        uint8_t rcode, bool has_edns, bool dnssec_ok) {
    (void)action; (void)client_ip; (void)client_port; (void)qname;
    (void)qclass; (void)qtype; (void)rcode; (void)has_edns; (void)dnssec_ok;
}

void dec_tcp_clients(void) {}
void inc_tcp_clients(void) {}

size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out) {
    (void)ip; (void)port; (void)out; return 0;
}

static void test_bump_soa_serial(void) {
    printf("[TEST] Dynamic Update: bump_soa_serial_in_arena()...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    // NULL arena / NULL zone
    assert(bump_soa_serial_in_arena(NULL, "example.com.") == 0);
    assert(bump_soa_serial_in_arena(&arena, NULL) == 0);

    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    DNS_RECORD_BIND_RDATA(rec);
    rec.name = arena_strdup(&arena, "example.com.");
    rec.type = arena_strdup(&arena, "SOA");
    rec.type_code = 6;
    rec.class_str = arena_strdup(&arena, "IN");
    rec.class_val = 1;
    rec.ttl = arena_strdup(&arena, "3600");
    rec.ttl_value = 3600;
    rec.rdata_count = 7;
    rec.rdata[0] = arena_strdup(&arena, "ns1.example.com.");
    rec.rdata[1] = arena_strdup(&arena, "hostmaster.example.com.");
    rec.rdata[2] = arena_strdup(&arena, "2026010101");
    rec.rdata[3] = arena_strdup(&arena, "7200");
    rec.rdata[4] = arena_strdup(&arena, "3600");
    rec.rdata[5] = arena_strdup(&arena, "1209600");
    rec.rdata[6] = arena_strdup(&arena, "300");

    arena.records = malloc(sizeof(dns_record_t) * 4);
    arena.records_cap = 4;
    arena.records[0] = rec;
    arena.count = 1;

    // Normal bump
    uint32_t s1 = bump_soa_serial_in_arena(&arena, "EXAMPLE.COM.");
    assert(s1 == 2026010102);
    assert(strcmp(arena.records[0].rdata[2], "2026010102") == 0);

    // Bump again
    uint32_t s2 = bump_soa_serial_in_arena(&arena, "example.com.");
    assert(s2 == 2026010103);

    // Wrap-around bump (0xFFFFFFFF -> 1)
    arena.records[0].rdata[2] = arena_strdup(&arena, "4294967295");
    uint32_t s_wrap = bump_soa_serial_in_arena(&arena, "example.com.");
    assert(s_wrap == 1);
    assert(strcmp(arena.records[0].rdata[2], "1") == 0);

    // Non-existent zone name
    uint32_t s_none = bump_soa_serial_in_arena(&arena, "otherzone.example.");
    assert(s_none == 0);

    // X-17: the arena cannot allocate the new serial text -> 0 (failure), SOA unchanged
    size_t saved_pools = arena.data_pool_count, saved_idx = arena.current_pool_idx;
    arena.data_pool_count = 128;                    // arena_alloc() refuses a 129th pool
    arena.current_pool_idx = arena.current_pool_cap; // and the current pool is full
    assert(bump_soa_serial_in_arena(&arena, "example.com.") == 0);
    assert(strcmp(arena.records[0].rdata[2], "1") == 0);
    arena.data_pool_count = saved_pools;
    arena.current_pool_idx = saved_idx;

    zone_arena_destroy(&arena);
    printf("  -> bump_soa_serial_in_arena passed.\n");
}

static void test_process_update_sections_records(void) {
    printf("[TEST] Dynamic Update: RFC 2136 Update section Add/Delete records...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    arena.hash_size = 256;
    arena.hash_table = malloc(sizeof(int) * arena.hash_size);
    for (size_t i = 0; i < arena.hash_size; i++) arena.hash_table[i] = -1;

    // Initial SOA record
    dns_record_t soa_rec;
    memset(&soa_rec, 0, sizeof(soa_rec));
    DNS_RECORD_BIND_RDATA(soa_rec);
    soa_rec.name = arena_strdup(&arena, "example.com.");
    soa_rec.type = arena_strdup(&arena, "SOA");
    soa_rec.type_code = 6;
    soa_rec.class_str = arena_strdup(&arena, "IN");
    soa_rec.class_val = 1;
    soa_rec.ttl = arena_strdup(&arena, "3600");
    soa_rec.ttl_value = 3600;
    soa_rec.rdata_count = 7;
    soa_rec.rdata[0] = arena_strdup(&arena, "ns1.example.com.");
    soa_rec.rdata[1] = arena_strdup(&arena, "hostmaster.example.com.");
    soa_rec.rdata[2] = arena_strdup(&arena, "100");
    soa_rec.rdata[3] = arena_strdup(&arena, "7200");
    soa_rec.rdata[4] = arena_strdup(&arena, "3600");
    soa_rec.rdata[5] = arena_strdup(&arena, "1209600");
    soa_rec.rdata[6] = arena_strdup(&arena, "300");

    arena.records = malloc(sizeof(dns_record_t) * 16);
    arena.records_cap = 16;
    arena.records[0] = soa_rec;
    arena.count = 1;
    assert(test_build_index(&arena, true) == 0);

    // Build UPDATE packet: ZOCOUNT=1 (example.com), PRCOUNT=0, UPCOUNT=1 (Add test.example.com A 192.0.2.99)
    uint8_t pkt[512] = {0};
    pkt[0] = 0xAA; pkt[1] = 0x55;
    pkt[2] = 0x28; // Opcode=5 (UPDATE)
    pkt[4] = 0x00; pkt[5] = 0x01; // ZOCOUNT=1
    pkt[8] = 0x00; pkt[9] = 0x01; // UPCOUNT=1

    size_t off = 12;
    // Zone: example.com. IN SOA
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN

    // Update 1: Add test.example.com. 300 IN A 192.0.2.99
    pkt[off++] = 4; memcpy(&pkt[off], "test", 4); off += 4;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // TYPE=A
    pkt[off++] = 0; pkt[off++] = 1; // CLASS=IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C; // TTL=300
    pkt[off++] = 0; pkt[off++] = 4; // RDLEN=4
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 99;

    update_result_t ur;
    int rcode = process_update_sections(pkt, off, "example.com.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.upcount == 1);
    assert(ur.changed && !ur.soa_replaced);
    assert(arena.count == 2);

    zone_arena_destroy(&arena);
    printf("  -> process_update_sections passed.\n");
}

static void init_sample_zone_arena(zone_arena_t *arena, const char *domain, const char *serial_str) {
    memset(arena, 0, sizeof(*arena));
    zone_arena_init(arena);
    arena->hash_size = 256;
    arena->hash_table = malloc(sizeof(int) * arena->hash_size);
    for (size_t i = 0; i < arena->hash_size; i++) arena->hash_table[i] = -1;

    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    arena_record_alloc_rdata(arena, &rec, 7);   /* rec は関数を出ると消えるので、rdata[] は arena に持たせる */
    rec.name = arena_strdup(arena, domain);
    rec.type = arena_strdup(arena, "SOA");
    rec.type_code = 6;
    rec.class_str = arena_strdup(arena, "IN");
    rec.class_val = 1;
    rec.ttl = arena_strdup(arena, "3600");
    rec.ttl_value = 3600;
    rec.rdata_count = 7;
    rec.rdata[0] = arena_strdup(arena, "ns1.example.com.");
    rec.rdata[1] = arena_strdup(arena, "hostmaster.example.com.");
    rec.rdata[2] = arena_strdup(arena, serial_str);
    rec.rdata[3] = arena_strdup(arena, "7200");
    rec.rdata[4] = arena_strdup(arena, "3600");
    rec.rdata[5] = arena_strdup(arena, "1209600");
    rec.rdata[6] = arena_strdup(arena, "300");

    arena->records = malloc(sizeof(dns_record_t) * 16);
    arena->records_cap = 16;
    arena->records[0] = rec;
    arena->count = 1;
    assert(test_build_index(arena, true) == 0);
}

static void test_handle_dynamic_update_pipeline(void) {
    printf("[TEST] Dynamic Update: handle_dynamic_update() full pipeline...\n");

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_sample_zone_arena(test_zone_slot(&entry, 0), "example.com.", "1000");
    init_sample_zone_arena(test_zone_slot(&entry, 1), "example.com.", "1000");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 1000, memory_order_release);

    // 1. R11: an AXFR of the zone runs and holds the version it sends: the UPDATE is applied at once (no wait, no SERVFAIL), the transfer keeps its version
    zone_version_t *z_sent = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    atomic_store_explicit(&entry.active_axfr, 1, memory_order_release);
    atomic_fetch_add(&z_sent->xfr_refs, 1);

    uint8_t pkt[512] = {0};
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[2] = 0x28; // UPDATE
    pkt[4] = 0x00; pkt[5] = 0x01; // ZOCOUNT=1
    pkt[8] = 0x00; pkt[9] = 0x01; // UPCOUNT=1
    size_t off = 12;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN
    // Add www.example.com A 192.0.2.1
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 1; // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 1;

    struct timespec u0, u1;
    clock_gettime(CLOCK_MONOTONIC, &u0);
    /* 0.8: the settings of a version that is still being installed are in force: what an update makes of the one before is of before, too (zone_version_t.rules_before) */
    assert(zone_x_need(&entry));
    atomic_store(&entry.data_follows, true);
    atomic_store(&z_sent->rules_before, 77);
    int r_success = handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "key-admin");
    clock_gettime(CLOCK_MONOTONIC, &u1);
    assert(atomic_load(&atomic_load(&entry.rcu.active)->rules_before) == 77);
    atomic_store(&entry.data_follows, false);
    assert(r_success == 0); // NOERROR
    assert(u1.tv_sec - u0.tv_sec < 5);                                     /* (it waited 5 s for the transfer before R11) */
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire) != z_sent && z_sent->image != NULL && atomic_load(&z_sent->xfr_refs) == 1);
    atomic_fetch_sub(&z_sent->xfr_refs, 1);
    atomic_store_explicit(&entry.active_axfr, 0, memory_order_release);

    // 2. The checks of the successful update
    assert(atomic_load_explicit(&entry.serial, memory_order_acquire) == 1001);
    assert(atomic_load_explicit(&entry.notify_now, memory_order_acquire) == true);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->heap); /* a new heap version was published */

    // Verify record in active arena (arena_b)
    zone_version_t *z_cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(z_cur->image != NULL); /* S5 B-2: only the image is published (a zone_version_t has no builder) */
    /* S5 B-1: the published version carries the image the engine reads, with the added RR in it */
    assert(z_cur->image != NULL && z_cur->image->n_rrs == 2);
    uint32_t www_id = zone_image_find_name(z_cur->image, "www.example.com.");
    assert(www_id != ZONE_IMAGE_NONE && zone_image_rrset_next(z_cur->image, www_id, 1, zone_image_name_first_rr(z_cur->image, www_id)) != ZONE_IMAGE_NONE);

    // 3. Update with PREREQ failure (e.g. NXDOMAIN on non-existent domain under RFC 2136 §3.2.1)
    uint8_t bad_pkt[512] = {0};
    bad_pkt[0] = 0x56; bad_pkt[1] = 0x78;
    bad_pkt[2] = 0x28; // UPDATE
    bad_pkt[4] = 0x00; bad_pkt[5] = 0x01; // ZOCOUNT=1
    bad_pkt[6] = 0x00; bad_pkt[7] = 0x01; // PRCOUNT=1
    size_t b_off = 12;
    // Zone
    bad_pkt[b_off++] = 7; memcpy(&bad_pkt[b_off], "example", 7); b_off += 7;
    bad_pkt[b_off++] = 3; memcpy(&bad_pkt[b_off], "com", 3); b_off += 3;
    bad_pkt[b_off++] = 0;
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 6;
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 1;
    // Prereq: Name is in use (ANY / ANY) for nonexistent.example.com -> NXDOMAIN (3)
    bad_pkt[b_off++] = 11; memcpy(&bad_pkt[b_off], "nonexistent", 11); b_off += 11;
    bad_pkt[b_off++] = 7; memcpy(&bad_pkt[b_off], "example", 7); b_off += 7;
    bad_pkt[b_off++] = 3; memcpy(&bad_pkt[b_off], "com", 3); b_off += 3;
    bad_pkt[b_off++] = 0;
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 255; // ANY
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 255; // ANY
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 0;
    bad_pkt[b_off++] = 0; bad_pkt[b_off++] = 0;

    int r_prereq = handle_dynamic_update(bad_pkt, b_off, &entry, "127.0.0.1", "key-admin");
    assert(r_prereq == 3); // NXDOMAIN (RFC 2136 rcode 3)

    // Clean up
    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> handle_dynamic_update pipeline passed.\n");
}

/* S5 B-2: an RR of an UPDATE that cannot be written in wire format (a TXT with no RDATA, RFC 1035 §3.3.14 wants at
 * least one character-string) is dropped with a warning and the rest of the UPDATE is applied. */
static void update_refuses_rr(const char *what, uint16_t type, const uint8_t *bad_rd, uint16_t bad_len) {
    printf("[TEST] Dynamic Update: %s is FORMERR, nothing is applied...\n", what);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_sample_zone_arena(test_zone_slot(&entry, 0), "example.com.", "1000");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 1000, memory_order_release);

    uint8_t pkt[512] = {0};
    pkt[0] = 0x12; pkt[1] = 0x35;
    pkt[2] = 0x28; // UPDATE
    pkt[5] = 1;    // ZOCOUNT=1
    pkt[9] = 2;    // UPCOUNT=2
    size_t off = 12;
    static const uint8_t zname[] = { 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0 };
    memcpy(&pkt[off], zname, sizeof(zname)); off += sizeof(zname);
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1; // SOA IN
    // 1. add www.example.com. A 192.0.2.7
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    memcpy(&pkt[off], zname, sizeof(zname)); off += sizeof(zname);
    pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 7;
    // 2. add bad.example.com. with RDATA that is not RDATA of its type
    pkt[off++] = 3; memcpy(&pkt[off], "bad", 3); off += 3;
    memcpy(&pkt[off], zname, sizeof(zname)); off += sizeof(zname);
    pkt[off++] = (uint8_t)(type >> 8); pkt[off++] = (uint8_t)type; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = (uint8_t)(bad_len >> 8); pkt[off++] = (uint8_t)bad_len;
    if (bad_len) { memcpy(&pkt[off], bad_rd, bad_len); off += bad_len; }

    /* 0.7: a TXT without a <character-string> (RFC 1035 3.3.14: one or more) is not TXT RDATA: FORMERR, nothing applied
     * (it used to be dropped as unencodable and the rest applied) */
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "key") == 1);
    assert(atomic_load_explicit(&entry.serial, memory_order_acquire) == 1000);
    zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(cur == &test_zone_slot(&entry, 0)->ver);

    /* 3. an UPDATE whose only addition cannot be encoded changes nothing: no serial bump, nothing published
     * (RFC 2136 §3.6) */
    pkt[1] = 0x36;
    pkt[9] = 1; // UPCOUNT=1
    size_t off2 = 12 + sizeof(zname) + 4;
    pkt[off2++] = 3; memcpy(&pkt[off2], "bad", 3); off2 += 3;
    memcpy(&pkt[off2], zname, sizeof(zname)); off2 += sizeof(zname);
    pkt[off2++] = (uint8_t)(type >> 8); pkt[off2++] = (uint8_t)type; pkt[off2++] = 0; pkt[off2++] = 1;
    pkt[off2++] = 0; pkt[off2++] = 0; pkt[off2++] = 1; pkt[off2++] = 0x2C;
    pkt[off2++] = (uint8_t)(bad_len >> 8); pkt[off2++] = (uint8_t)bad_len;
    if (bad_len) { memcpy(&pkt[off2], bad_rd, bad_len); off2 += bad_len; }
    uint32_t serial_before = atomic_load_explicit(&entry.serial, memory_order_acquire);
    assert(handle_dynamic_update(pkt, off2, &entry, "127.0.0.1", "key") == 1);
    assert(atomic_load_explicit(&entry.serial, memory_order_acquire) == serial_before);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire) == cur);

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> %s refused passed.\n", what);
}

static void test_handle_dynamic_update_drops_unencodable(void) {
    update_refuses_rr("a TXT without RDATA", 16, NULL, 0);
    /* APL (RFC 3123 4): family 1 with a prefix of 33, and AFDLENGTH 1 with the AFDPART "01" (a zero octet last would be refused too) */
    static const uint8_t apl_bad[] = { 0x00, 0x01, 33, 0x01, 0x01 };
    update_refuses_rr("an APL with a prefix of 33 for IPv4", 42, apl_bad, sizeof(apl_bad));
}

static void test_send_notify_to_all_comprehensive(void) {
    printf("[TEST] Dynamic Update: send_notify_to_all() comprehensive (IPv6, glue, sibling)...\n");

    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) < 0) {
        perror("socketpair");
        return;
    }

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    view_config_t view_cfg;
    memset(&view_cfg, 0, sizeof(view_cfg));
    view_cfg.name = "default";

    zone_config_t zcfg1, zcfg2;
    memset(&zcfg1, 0, sizeof(zcfg1));
    zcfg1.domain = "example.com.";
    tzx(&zcfg1)->notify_source = "192.0.2.1";
    tzx(&zcfg1)->also_notify_count = 3;
    tzx(&zcfg1)->also_notify_set = true;   /* the zone's own list: without this the effective list is the view's and options' (both empty) */
    notify_target_t notifys[3];
    memset(notifys, 0, sizeof(notifys));
    notifys[0].ip = "192.0.2.10";
    notifys[0].port = 53;
    notifys[0].via.way = PEER_PLAIN;
    notifys[1].ip = "2001:db8::10";
    notifys[1].port = 5353;
    notifys[1].via.way = PEER_PLAIN;
    notifys[2].ip = "invalid.ip"; // Invalid IP to test parse failure
    notifys[2].port = 53;
    notifys[2].via.way = PEER_PLAIN;
    tzx(&zcfg1)->also_notify = notifys;
    zcfg1.next = &zcfg2;

    memset(&zcfg2, 0, sizeof(zcfg2));
    zcfg2.domain = "sib.example.";
    zcfg2.next = NULL;

    view_cfg.zones = &zcfg1;
    cfg.views = &view_cfg;

    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    zone_db_snapshot_t *snap = rebuild_zone_db_snapshot(&cfg, NULL, NULL, NULL, NULL, 0);
    assert(snap != NULL);

    zone_db_entry_t *z1 = snapshot_get_zone(snap, "example.com.");
    zone_db_entry_t *z2 = snapshot_get_zone(snap, "sib.example.");
    assert(z1 && z2);

    init_sample_zone_arena(test_zone_slot(z1, 0), "example.com.", "100");

    // Add NS records and glue in z1
    // NS 1: ns1.example.com (matches SOA MNAME -> excluded)
    // NS 2: ns2.example.com -> in-zone A and AAAA glue
    // NS 3: ns1.sib.example -> sibling zone glue
    zone_arena_t *a1 = test_zone_slot(z1, 0);
    dns_record_t *new_recs = realloc(a1->records, sizeof(dns_record_t) * 16);
    assert(new_recs);
    a1->records = new_recs;
    a1->records_cap = 16;

    // NS records
    dns_record_t r_ns1; memset(&r_ns1, 0, sizeof(r_ns1));
    DNS_RECORD_BIND_RDATA(r_ns1);
    r_ns1.name = arena_strdup(a1, "example.com.");
    r_ns1.type_code = 2; r_ns1.rdata_count = 1;
    r_ns1.rdata[0] = arena_strdup(a1, "ns1.example.com.");
    a1->records[a1->count++] = r_ns1;

    dns_record_t r_ns2; memset(&r_ns2, 0, sizeof(r_ns2));
    DNS_RECORD_BIND_RDATA(r_ns2);
    r_ns2.name = arena_strdup(a1, "example.com.");
    r_ns2.type_code = 2; r_ns2.rdata_count = 1;
    r_ns2.rdata[0] = arena_strdup(a1, "ns2.example.com.");
    a1->records[a1->count++] = r_ns2;

    dns_record_t r_ns3; memset(&r_ns3, 0, sizeof(r_ns3));
    DNS_RECORD_BIND_RDATA(r_ns3);
    r_ns3.name = arena_strdup(a1, "example.com.");
    r_ns3.type_code = 2; r_ns3.rdata_count = 1;
    r_ns3.rdata[0] = arena_strdup(a1, "ns1.sib.example.");
    a1->records[a1->count++] = r_ns3;

    // In-zone A & AAAA glue for ns2.example.com
    dns_record_t r_g4; memset(&r_g4, 0, sizeof(r_g4));
    DNS_RECORD_BIND_RDATA(r_g4);
    r_g4.name = arena_strdup(a1, "ns2.example.com.");
    r_g4.type_code = 1; r_g4.rdata_count = 1;
    r_g4.rdata[0] = arena_strdup(a1, "192.0.2.20");
    a1->records[a1->count++] = r_g4;

    dns_record_t r_g6; memset(&r_g6, 0, sizeof(r_g6));
    DNS_RECORD_BIND_RDATA(r_g6);
    r_g6.name = arena_strdup(a1, "ns2.example.com.");
    r_g6.type_code = 28; r_g6.rdata_count = 1;
    r_g6.rdata[0] = arena_strdup(a1, "2001:db8::20");
    a1->records[a1->count++] = r_g6;

    assert(test_build_index(a1, true) == 0);
    atomic_store_explicit(&z1->rcu.active, &a1->ver, memory_order_release);

    // Sibling zone z2: sib.example
    init_sample_zone_arena(test_zone_slot(z2, 0), "sib.example.", "100");
    zone_arena_t *a2 = test_zone_slot(z2, 0);
    dns_record_t *new_recs2 = realloc(a2->records, sizeof(dns_record_t) * 16);
    assert(new_recs2);
    a2->records = new_recs2;
    a2->records_cap = 16;

    dns_record_t r_sib4; memset(&r_sib4, 0, sizeof(r_sib4));
    DNS_RECORD_BIND_RDATA(r_sib4);
    r_sib4.name = arena_strdup(a2, "ns1.sib.example.");
    r_sib4.type_code = 1; r_sib4.rdata_count = 1;
    r_sib4.rdata[0] = arena_strdup(a2, "198.51.100.30");
    a2->records[a2->count++] = r_sib4;

    dns_record_t r_sib6; memset(&r_sib6, 0, sizeof(r_sib6));
    DNS_RECORD_BIND_RDATA(r_sib6);
    r_sib6.name = arena_strdup(a2, "ns1.sib.example.");
    r_sib6.type_code = 28; r_sib6.rdata_count = 1;
    r_sib6.rdata[0] = arena_strdup(a2, "2001:db8:ffff::30");
    a2->records[a2->count++] = r_sib6;

    assert(test_build_index(a2, true) == 0);
    atomic_store_explicit(&z2->rcu.active, &a2->ver, memory_order_release);

    send_notify_to_all(z1);

    // Count received NOTIFY packets from IPC
    int pkt_count = 0;
    bool got_v4_also = false, got_v6_also = false;
    while (1) {
        alignas(udp_ipc_t) uint8_t buf[2048];
        ssize_t n = recv(g_notify_ipc[0], buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) break;
        pkt_count++;
        udp_ipc_t *ipc = (udp_ipc_t *)buf;
        assert(ipc->sock_fd_idx == -1);
        if (ipc->client_addr.ss_family == AF_INET && ntohs(ipc->client_addr.sin.sin_port) == 53 &&
            ipc->client_addr.sin.sin_addr.s_addr == htonl(0xC000020AU)) got_v4_also = true;   /* 192.0.2.10 */
        if (ipc->client_addr.ss_family == AF_INET6 && ntohs(ipc->client_addr.sin6.sin6_port) == 5353) got_v6_also = true;   /* [2001:db8::10]:5353 */
        if (ipc->has_source_addr) {
            assert(ipc->source_addr.ss_family == AF_INET);
        }
    }

    /* the also-notify addresses (the invalid one is skipped: 2 of the 3) and the NS hosts' glue: in-zone A/AAAA of ns2, sibling A/AAAA of ns1.sib.example */
    assert(got_v4_also && got_v6_also);
    assert(pkt_count == 6);
    assert(atomic_load_explicit(&zone_x_need(z1)->obs.notify_sent, memory_order_acquire) > 0);

    close(g_notify_ipc[0]);
    close(g_notify_ipc[1]);
    g_notify_ipc[0] = -1;
    g_notify_ipc[1] = -1;
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);

    printf("  -> send_notify_to_all comprehensive passed.\n");
}

/* D1a step 7: the NOTIFY of a zone whose data is out of memory (notify_send_nonresident()): the NS hosts come from the apex of its summary -- the glue of the hosts
 * inside the zone, the addresses of a sibling zone that is in memory, then the addresses the loader found (hosts outside the zone) -- and the also-notify list
 * of the effective configuration is used as for a zone in memory */
static void test_notify_zone_out_of_memory(void) {
    printf("[TEST] Dynamic Update: NOTIFY of a zone that is not in memory (apex block, sibling in memory, loader's addresses)...\n");
    assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) == 0);
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    view_config_t view_cfg;
    memset(&view_cfg, 0, sizeof(view_cfg));
    view_cfg.name = "default";
    zone_config_t zsib;
    memset(&zsib, 0, sizeof(zsib));
    zsib.domain = "sib.example.";
    view_cfg.zones = &zsib;
    cfg.views = &view_cfg;
    notify_target_t also[1];
    memset(also, 0, sizeof(also));
    also[0].ip = "192.0.2.10";
    also[0].port = 53;
    also[0].via.way = PEER_PLAIN;
    cfg.also_notify = also;
    cfg.also_notify_count = 1;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    zone_db_snapshot_t *snap = rebuild_zone_db_snapshot(&cfg, NULL, NULL, NULL, NULL, 0);
    assert(snap != NULL);
    zone_db_entry_t *zs = snapshot_get_zone(snap, "sib.example.");
    assert(zs);
    init_sample_zone_arena(test_zone_slot(zs, 0), "sib.example.", "100");
    zone_arena_t *as = test_zone_slot(zs, 0);
    dns_record_t *nr = realloc(as->records, sizeof(dns_record_t) * 16);
    assert(nr);
    as->records = nr;
    as->records_cap = 16;
    dns_record_t r4; memset(&r4, 0, sizeof(r4));
    DNS_RECORD_BIND_RDATA(r4);
    r4.name = arena_strdup(as, "ns1.sib.example.");
    r4.type_code = 1; r4.rdata_count = 1;
    r4.rdata[0] = arena_strdup(as, "198.51.100.30");
    as->records[as->count++] = r4;
    assert(test_build_index(as, true) == 0);
    atomic_store_explicit(&zs->rcu.active, &as->ver, memory_order_release);

    /* the apex of nr.example.: MNAME ns0.nr.example. (not an NS host), NS: ns1.sib.example. (outside, a sibling in memory), ns2.nr.example. (inside, glue 192.0.2.22),
     * ns9.provider.example. (outside, the loader's addresses: A 198.51.100.9 and AAAA 2001:db8::9), ns0.nr.example. (the MNAME: left out unless notify-to-soa) */
    static const uint8_t names[] = "\3ns0\2nr\7example\0" "\5admin\2nr\7example\0"
                                   "\3ns1\3sib\7example\0" "\3ns2\2nr\7example\0" "\3ns9\10provider\7example\0" "\3ns0\2nr\7example\0";
    const size_t ml = 16, rl = 18, nsl = 17 + 16 + 22 + 16;
    static const uint8_t glue[] = { 1, 1, 0, 0, 1, 0x2c, 192, 0, 2, 22 };       /* ns index 1?  the NS list below is 0 ns1.sibling, 1 ns2.nr, 2 ns9.provider, 3 ns0.nr */
    static const uint8_t naddr[] = { 2, 1, 198, 51, 100, 9, 2, 28, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
    zdir_apex_t *ap = calloc(1, sizeof(*ap) + ml + rl + nsl + sizeof(glue) + sizeof(naddr));
    assert(ap);
    ap->serial = 77; ap->soa_ttl = 3600; ap->refresh = 7200; ap->retry = 600; ap->expire = 86400; ap->minimum = 300; ap->ns_ttl = 3600;
    ap->mname_len = (uint16_t)ml; ap->rname_len = (uint16_t)rl; ap->ns_len = (uint16_t)nsl; ap->glue_len = sizeof(glue); ap->naddr_len = sizeof(naddr); ap->n_ns = 4;
    memcpy(ap->data, names, ml + rl + nsl);
    memcpy(ap->data + ml + rl + nsl, glue, sizeof(glue));
    memcpy(ap->data + ml + rl + nsl + sizeof(glue), naddr, sizeof(naddr));
    zdir_elem_t *el = calloc(1, sizeof(*el) + 16);
    assert(el);
    strcpy(el->name, "nr.example.");
    el->klen = 10;
    atomic_store(&el->serial, 77);
    atomic_store(&el->apex, ap);

    int ports_ok = 0;
    for (int round = 0; round < 5; round++) {
        /* round 0: everything; 1: the apex describes another version (the NS hosts are not used, the also-notify address is); 2: notify explicit (the same);
         * 3: notify no (nothing); 4: no apex (the also-notify address) */
        if (round == 1) atomic_store(&el->serial, 78);
        if (round == 2) { atomic_store(&el->serial, 77); cfg.notify_mode = NOTIFY_MODE_EXPLICIT; }
        if (round == 3) cfg.notify_mode = NOTIFY_MODE_NO;
        if (round == 4) { cfg.notify_mode = NOTIFY_MODE_YES; atomic_store(&el->apex, NULL); }
        notify_send_nonresident(el, "default");
        int got = 0;
        bool also_seen = false, sib = false, glue_seen = false, v4 = false, v6 = false, mn = false;
        for (;;) {
            alignas(udp_ipc_t) uint8_t buf[2048];
            ssize_t n = recv(g_notify_ipc[0], buf, sizeof(buf), MSG_DONTWAIT);
            if (n <= 0) break;
            got++;
            udp_ipc_t *ipc = (udp_ipc_t *)buf;
            if (ipc->client_addr.ss_family == AF_INET) {
                uint32_t a = ntohl(ipc->client_addr.sin.sin_addr.s_addr);
                also_seen |= a == 0xC000020AU;   /* 192.0.2.10 */
                sib |= a == 0xC633641EU;         /* 198.51.100.30 */
                glue_seen |= a == 0xC0000216U;   /* 192.0.2.22 */
                v4 |= a == 0xC6336409U;          /* 198.51.100.9 */
            } else if (ipc->client_addr.ss_family == AF_INET6) {
                v6 = true;                       /* 2001:db8::9 */
            }
            (void)mn;
        }
        if (round == 0) assert(got == 5 && also_seen && sib && glue_seen && v4 && v6);       /* also-notify, sibling, glue, the loader's A and AAAA */
        if (round == 1) assert(got == 1 && also_seen);
        if (round == 2) assert(got == 1 && also_seen);
        if (round == 3) assert(got == 0);
        if (round == 4) assert(got == 1 && also_seen);
        /* 0.7: with no apex of its version the NS hosts are not known without the zone: it is asked for (no hook here) and the NOTIFY waits for it; the also-notify
         * address went now and is marked done in the round, so the look after the wait does not send to it again.  explicit / no do not wait. */
        int wtries = 0;
        const int wdone = notify_wait_done("default", "nr.example.", &wtries);
        if (round == 1 || round == 4) assert(wdone == 1);
        else assert(wdone == -1);
        notify_wait_drop("default", "nr.example.");
        ports_ok++;
    }
    assert(ports_ok == 5);
    /* an element whose read failed (ERROR) is not waited for: nothing would bring it */
    atomic_store(&el->state, ZDIR_ST_ERROR);
    notify_send_nonresident(el, "default");
    assert(notify_wait_done("default", "nr.example.", NULL) == -1);
    for (;;) {
        alignas(udp_ipc_t) uint8_t buf[2048];
        if (recv(g_notify_ipc[0], buf, sizeof(buf), MSG_DONTWAIT) <= 0) break;
    }
    close(g_notify_ipc[0]);
    close(g_notify_ipc[1]);
    g_notify_ipc[0] = -1;
    g_notify_ipc[1] = -1;
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    free(ap);
    free(el);
    printf("  -> NOTIFY of a zone that is not in memory passed.\n");
}

static void test_process_update_sections_apex_ns_protection(void) {
    printf("[TEST] Dynamic Update: RFC 2136 §3.4.2.4 apex NS deletion protection via Class NONE...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    arena.hash_size = 256;
    arena.hash_table = malloc(sizeof(int) * arena.hash_size);
    for (size_t i = 0; i < arena.hash_size; i++) arena.hash_table[i] = -1;

    arena.records = malloc(sizeof(dns_record_t) * 16);
    arena.records_cap = 16;

    // SOA record
    dns_record_t soa;
    memset(&soa, 0, sizeof(soa));
    DNS_RECORD_BIND_RDATA(soa);
    soa.name = arena_strdup(&arena, "example.com.");
    soa.type = arena_strdup(&arena, "SOA");
    soa.type_code = 6;
    soa.class_str = arena_strdup(&arena, "IN");
    soa.class_val = 1;
    soa.ttl = arena_strdup(&arena, "3600");
    soa.ttl_value = 3600;
    soa.rdata_count = 7;
    soa.rdata[0] = arena_strdup(&arena, "ns1.example.com.");
    soa.rdata[1] = arena_strdup(&arena, "hostmaster.example.com.");
    soa.rdata[2] = arena_strdup(&arena, "100");
    soa.rdata[3] = arena_strdup(&arena, "7200");
    soa.rdata[4] = arena_strdup(&arena, "3600");
    soa.rdata[5] = arena_strdup(&arena, "1209600");
    soa.rdata[6] = arena_strdup(&arena, "300");
    arena.records[arena.count++] = soa;

    // Only 1 apex NS record
    dns_record_t ns1;
    memset(&ns1, 0, sizeof(ns1));
    DNS_RECORD_BIND_RDATA(ns1);
    ns1.name = arena_strdup(&arena, "example.com.");
    ns1.type = arena_strdup(&arena, "NS");
    ns1.type_code = 2;
    ns1.class_str = arena_strdup(&arena, "IN");
    ns1.class_val = 1;
    ns1.ttl = arena_strdup(&arena, "3600");
    ns1.ttl_value = 3600;
    ns1.rdata_count = 1;
    ns1.rdata[0] = arena_strdup(&arena, "ns1.example.com.");
    arena.records[arena.count++] = ns1;

    assert(test_build_index(&arena, true) == 0);

    // Build UPDATE packet to delete ns1 via CLASS NONE (254)
    uint8_t pkt[512] = {0};
    pkt[0] = 0xAA; pkt[1] = 0x55;
    pkt[2] = 0x28; // Opcode=5 (UPDATE)
    pkt[4] = 0x00; pkt[5] = 0x01; // ZOCOUNT=1
    pkt[8] = 0x00; pkt[9] = 0x01; // UPCOUNT=1

    size_t off = 12;
    // Zone: example.com. IN SOA
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN

    // Delete exact RR: example.com. 0 NONE NS ns1.example.com.
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 2;   // TYPE=NS
    pkt[off++] = 0; pkt[off++] = 254; // CLASS=NONE
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; // TTL=0
    size_t rdlen_pos = off;
    off += 2;
    size_t rdata_start = off;
    pkt[off++] = 3; memcpy(&pkt[off], "ns1", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    uint16_t rdlen = (uint16_t)(off - rdata_start);
    pkt[rdlen_pos] = (uint8_t)(rdlen >> 8);
    pkt[rdlen_pos + 1] = (uint8_t)(rdlen & 0xFF);

    update_result_t ur;
    int rcode = process_update_sections(pkt, off, "example.com.", &arena, &ur);
    // RFC 2136 §3.4.2.4: deleting the last apex NS is ignored (NOERROR), not refused
    assert(rcode == 0);
    assert(!ur.changed);
    assert(arena.count == 2);
    assert(arena.records[1].name != NULL && arena.records[1].type_code == 2); // NS record was NOT tombstoned

    // Now add a second apex NS record: ns2.example.com.
    dns_record_t ns2;
    memset(&ns2, 0, sizeof(ns2));
    DNS_RECORD_BIND_RDATA(ns2);
    ns2.name = arena_strdup(&arena, "example.com.");
    ns2.type = arena_strdup(&arena, "NS");
    ns2.type_code = 2;
    ns2.class_str = arena_strdup(&arena, "IN");
    ns2.class_val = 1;
    ns2.ttl = arena_strdup(&arena, "3600");
    ns2.ttl_value = 3600;
    ns2.rdata_count = 1;
    ns2.rdata[0] = arena_strdup(&arena, "ns2.example.com.");
    arena.records[arena.count++] = ns2;
    assert(test_build_index(&arena, true) == 0);

    // Now repeating the delete of ns1 must succeed (2 apex NS existed -> 1 remains)
    rcode = process_update_sections(pkt, off, "example.com.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.changed);
    assert(arena.count == 2); // Compacted: SOA + ns2
    assert(arena.records[0].name != NULL && arena.records[0].type_code == 6); // SOA exists
    assert(arena.records[1].name != NULL && arena.records[1].type_code == 2); // ns2 remains
    assert(strcmp(arena.records[1].rdata[0], "ns2.example.com.") == 0);

    zone_arena_destroy(&arena);
    printf("  -> Apex NS deletion protection passed.\n");
}

static void test_update_multi_tsig_keys(void) {
    printf("[TEST] Dynamic Update: Multiple TSIG keys in allow-update authorization...\n");

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    tsig_key_t key1;
    memset(&key1, 0, sizeof(key1));
    key1.name = "key1.example.com.";
    key1.algorithm = "hmac-sha256";
    key1.secret_decoded_len = 32;
    memset(key1.secret_decoded, 0x11, 32);

    tsig_key_t key2;
    memset(&key2, 0, sizeof(key2));
    key2.name = "key2.example.com.";
    key2.algorithm = "hmac-sha256";
    key2.secret_decoded_len = 32;
    memset(key2.secret_decoded, 0x22, 32);

    key1.next = &key2;
    cfg.keys = &key1;

    char *allow_keys[2] = { "key1.example.com.", "key2.example.com." };
    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "example.com.";
    zcfg.type = "master";
    tzx(&zcfg)->allow_update = allow_keys;
    tzx(&zcfg)->allow_update_count = 2;
    cfg.zones = &zcfg;

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    init_sample_zone_arena(test_zone_slot(&entry, 0), "example.com.", "100");
    init_sample_zone_arena(test_zone_slot(&entry, 1), "example.com.", "100");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 100, memory_order_release);

    zone_db_entry_t *entries[1] = { &entry };
    char *any_acl[1] = { "any" };

    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);
    view.match_clients = any_acl;
    view.match_clients_count = 1;

    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    // Construct UPDATE packet: ZOCOUNT=1 (example.com), UPCOUNT=1 (Add host.example.com A 192.0.2.77)
    uint8_t pkt[1024] = {0};
    pkt[0] = 0x55; pkt[1] = 0xAA;
    pkt[2] = 0x28; // UPDATE
    pkt[4] = 0x00; pkt[5] = 0x01; // ZOCOUNT=1
    pkt[8] = 0x00; pkt[9] = 0x01; // UPCOUNT=1

    size_t off = 12;
    // Zone: example.com. IN SOA
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6; // SOA
    pkt[off++] = 0; pkt[off++] = 1; // IN

    // Update 1: Add host.example.com. 300 IN A 192.0.2.77
    pkt[off++] = 4; memcpy(&pkt[off], "host", 4); off += 4;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 1; // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C; // TTL=300
    pkt[off++] = 0; pkt[off++] = 4; // RDLEN=4
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 77;

    // Sign the update packet using key2 (the 2nd key in allow_update list!)
    uint8_t mac[64];
    size_t mac_len = 0;
    size_t signed_len = off;
    int sign_res = tsig_sign_packet(pkt, &signed_len, sizeof(pkt), &key2, 0, mac, &mac_len, NULL, 0, false);
    assert(sign_res == 0);

    // Now process via query engine
    uint8_t res[4096] = {0};
    compress_ctx_t comp_ctx = {0};
    zone_db_entry_t *matched_entry = NULL;
    int res_len = process_dns_query_impl(pkt, signed_len, res, sizeof(res), "example.com.", 6,
                                         "192.0.2.1", &comp_ctx, false, NULL, &snap, &cfg, &matched_entry);
    assert(res_len > 0);
    uint8_t rcode = res[3] & 0x0F;
    assert(rcode == 0); // MUST NOT be 9 (NOTAUTH)! Must succeed with NOERROR (0)

    zone_arena_destroy(test_zone_slot(&entry, 0));
    zone_arena_destroy(test_zone_slot(&entry, 1));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);

    printf("  -> Multiple TSIG keys in allow-update passed.\n");
}

static void test_dynamic_update_prerequisites_and_error_paths(void) {
    printf("[TEST] Dynamic Update: RFC 2136 Prerequisite and Error branches...\n");
    zone_arena_t arena;
    init_sample_zone_arena(&arena, "example.com.", "100");

    // Add an A record for www.example.com.
    dns_record_t a_rec;
    memset(&a_rec, 0, sizeof(a_rec));
    DNS_RECORD_BIND_RDATA(a_rec);
    a_rec.name = arena_strdup(&arena, "www.example.com.");
    a_rec.type = arena_strdup(&arena, "A");
    a_rec.type_code = 1;
    a_rec.class_str = arena_strdup(&arena, "IN");
    a_rec.class_val = 1;
    a_rec.ttl = arena_strdup(&arena, "300");
    a_rec.ttl_value = 300;
    a_rec.rdata_count = 1;
    a_rec.rdata[0] = arena_strdup(&arena, "192.0.2.1");
    arena.records[arena.count++] = a_rec;
    assert(test_build_index(&arena, true) == 0);

    // 1. Short packet (< 12 bytes)
    uint8_t short_pkt[8] = {0};
    update_result_t ur;
    assert(process_update_sections(short_pkt, sizeof(short_pkt), "example.com.", &arena, &ur) == 1);

    // 2. ZOCOUNT != 1
    uint8_t pkt_zocnt[64] = {0};
    pkt_zocnt[2] = 0x28; // UPDATE
    pkt_zocnt[5] = 0;    // ZOCOUNT = 0
    assert(process_update_sections(pkt_zocnt, 12, "example.com.", &arena, &ur) == 1);

    // 3. Excessive count (> 1000)
    pkt_zocnt[5] = 1; // ZOCOUNT = 1
    pkt_zocnt[6] = 0x03; pkt_zocnt[7] = 0xF0; // PRCOUNT = 1008
    assert(process_update_sections(pkt_zocnt, 12, "example.com.", &arena, &ur) == 5); // REFUSED

    // Helper to build base header + zone section for example.com.
    #define BUILD_HEADER(buf, len_var, pr_cnt, up_cnt) do { \
        memset(buf, 0, sizeof(buf)); \
        buf[2] = 0x28; \
        buf[4] = 0; buf[5] = 1; /* ZOCOUNT = 1 */ \
        buf[6] = (uint8_t)((pr_cnt) >> 8); buf[7] = (uint8_t)((pr_cnt) & 0xFF); \
        buf[8] = (uint8_t)((up_cnt) >> 8); buf[9] = (uint8_t)((up_cnt) & 0xFF); \
        len_var = 12; \
        buf[len_var++] = 7; memcpy(&buf[len_var], "example", 7); len_var += 7; \
        buf[len_var++] = 3; memcpy(&buf[len_var], "com", 3); len_var += 3; \
        buf[len_var++] = 0; \
        buf[len_var++] = 0; buf[len_var++] = 6; /* SOA */ \
        buf[len_var++] = 0; buf[len_var++] = 1; /* IN */ \
    } while (0)

    uint8_t pkt[1024];
    size_t off = 0;

    // 4. Zone name mismatch -> NOTAUTH (9)
    BUILD_HEADER(pkt, off, 0, 0);
    assert(process_update_sections(pkt, off, "other.example.", &arena, &ur) == 9);

    // 5. Prereq: name out of zone -> NOTZONE (10)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "out", 3); off += 3;
    pkt[off++] = 3; memcpy(&pkt[off], "org", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 255; // ANY
    pkt[off++] = 0; pkt[off++] = 255; // ANY
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; // TTL=0
    pkt[off++] = 0; pkt[off++] = 0; // RDLEN=0
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 10);

    // 6. Prereq: CLASS=ANY (255), RDLEN != 0 -> FORMERR (1)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 255; // ANY
    pkt[off++] = 0; pkt[off++] = 255; // ANY
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 4; // RDLEN=4 (invalid for ANY)
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 1;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 1);

    // 7. Prereq: CLASS=ANY, TYPE=ANY, name not in zone DB -> NXDOMAIN (3)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 4; memcpy(&pkt[off], "none", 4); off += 4;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 255; // TYPE=ANY
    pkt[off++] = 0; pkt[off++] = 255; // CLASS=ANY
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 3); // NXDOMAIN

    // 8. Prereq: CLASS=ANY, TYPE=TXT (not present on www.example.com.) -> NXRRSET (8)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 16;  // TYPE=TXT
    pkt[off++] = 0; pkt[off++] = 255; // CLASS=ANY
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 8); // NXRRSET

    // 9. Prereq: CLASS=NONE (254), TYPE=ANY, name exists (www) -> YXDOMAIN (6)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 255; // TYPE=ANY
    pkt[off++] = 0; pkt[off++] = 254; // CLASS=NONE
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 6); // YXDOMAIN

    // 10. Prereq: CLASS=NONE (254), TYPE=A, RRset exists (www A) -> YXRRSET (7)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1;   // TYPE=A
    pkt[off++] = 0; pkt[off++] = 254; // CLASS=NONE
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 7); // YXRRSET

    // 11. Prereq: CLASS=IN, value-dependent exact match mismatch -> NXRRSET (8)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // TYPE=A
    pkt[off++] = 0; pkt[off++] = 1; // CLASS=IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 99; // 192.0.2.99 != 192.0.2.1
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 8); // NXRRSET

    // 12. Prereq: CLASS=IN, value-dependent exact match success -> NOERROR (0)
    BUILD_HEADER(pkt, off, 1, 0);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // TYPE=A
    pkt[off++] = 0; pkt[off++] = 1; // CLASS=IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 1; // 192.0.2.1
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 0);

    // 13. Update: Delete SOA via CLASS=ANY -> ignored (RFC 2136 §3.4.2.3), NOERROR, SOA untouched
    BUILD_HEADER(pkt, off, 0, 1);
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 6;   // SOA
    pkt[off++] = 0; pkt[off++] = 255; // ANY
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 0);
    assert(!ur.changed);
    assert(arena.count == 2 && arena.records[0].type_code == 6 && arena.records[0].name != NULL);

    // 14. Update: Add meta type (OPT=41) via ADD -> FORMERR (1)
    BUILD_HEADER(pkt, off, 0, 1);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 41; // OPT
    pkt[off++] = 0; pkt[off++] = 1;  // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 1);

    // 15. Update: Add RR with wrong class (CH=3) -> FORMERR (1)
    BUILD_HEADER(pkt, off, 0, 1);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 3; // CH (wrong class)
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 5;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 1);

    // 16. Update: Add RR with owner out of zone -> NOTZONE (10, RFC 2136 §3.4.1.3)
    BUILD_HEADER(pkt, off, 0, 1);
    pkt[off++] = 3; memcpy(&pkt[off], "out", 3); off += 3;
    pkt[off++] = 3; memcpy(&pkt[off], "org", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 1; // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 4;
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 5;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 10);

    // 17. Update: Add CNAME where A already exists (www) -> CNAME ignored (RFC 2136 §3.4.2.2), NOERROR
    BUILD_HEADER(pkt, off, 0, 1);
    pkt[off++] = 3; memcpy(&pkt[off], "www", 3); off += 3;
    pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7;
    pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3;
    pkt[off++] = 0;
    pkt[off++] = 0; pkt[off++] = 5; // CNAME
    pkt[off++] = 0; pkt[off++] = 1; // IN
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C;
    pkt[off++] = 0; pkt[off++] = 8;
    pkt[off++] = 6; memcpy(&pkt[off], "target", 6); off += 6;
    pkt[off++] = 0;
    assert(process_update_sections(pkt, off, "example.com.", &arena, &ur) == 0);
    assert(!ur.changed);
    assert(arena.count == 2 && arena.records[1].type_code == 1); // www A kept, no CNAME

    zone_arena_destroy(&arena);
    #undef BUILD_HEADER
    printf("  -> Dynamic Update prerequisite & error branches passed.\n");
}

/* ---------------------------------------------------------------------------
 * RFC 2136 §3.1-§3.4 semantics (R-01, R-11): helpers build UPDATE messages
 * against the zone below; every case starts from a freshly loaded zone.
 * ------------------------------------------------------------------------- */
#define UZ "upd.example."
static const char UPD_ZONE_TEXT[] =
    "$ORIGIN upd.example.\n$TTL 300\n"
    "@ IN SOA ns1 hostmaster 100 3600 600 86400 60\n"
    "@ IN NS ns1\n@ IN NS ns2\n@ IN TXT \"apex\"\n"
    "ns1 IN A 192.0.2.1\nns2 IN A 192.0.2.2\n"
    "www IN A 192.0.2.10\nwww IN A 192.0.2.11\n"
    "alias IN CNAME www\n"
    "wks IN WKS 192.0.2.5 TCP 25\n"
    "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n";

static void upd_load_text(zone_arena_t *a, const char *text) {
    memset(a, 0, sizeof(*a));
    zone_arena_init(a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.base_dir = ".";
    ctx.default_origin = UZ;
    ctx.is_standalone_mode = true;
    ctx.err_out = &err;
    char *b = arena_strdup(a, text); // the arena keeps pointers into the text
    assert(parse_zone_fast(b, strlen(b), a, &ctx) >= 0);
    assert(test_build_index(a, true) == 0);
}
static void upd_load(zone_arena_t *a) { upd_load_text(a, UPD_ZONE_TEXT); }

static int upd_count(const zone_arena_t *a, const char *name, uint16_t type) {
    int n = 0;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (r->name && r->type_code == type && strcasecmp(r->name, name) == 0) n++;
    }
    return n;
}

static const dns_record_t *upd_get(const zone_arena_t *a, const char *name, uint16_t type) {
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (r->name && r->type_code == type && strcasecmp(r->name, name) == 0) return r;
    }
    return NULL;
}

/* S5 B-2: a published version has no builder, only its image */
static int upd_img_count(const zone_version_t *a, const char *name, uint16_t type) {
    uint32_t id = zone_image_find_name(a->image, name);
    int n = 0;
    if (id == ZONE_IMAGE_NONE) return 0;
    for (uint32_t k = zone_image_rrset_next(a->image, id, type, zone_image_name_first_rr(a->image, id)); k != ZONE_IMAGE_NONE;
         k = zone_image_rrset_next(a->image, id, type, k + 1))
        n++;
    return n;
}

static uint32_t upd_img_serial(const zone_version_t *a) {
    zone_image_soa_t nums;
    uint32_t rr = zone_image_apex_soa(a->image);
    assert(rr != ZONE_IMAGE_NONE && zone_image_soa(a->image, rr, NULL, 0, NULL, 0, &nums) == 0);
    return nums.serial;
}

typedef struct {
    uint8_t b[2048];
    size_t len;
    uint16_t pr, up;
} upd_msg_t;

static void upd_begin_zone(upd_msg_t *m, const char *zone, uint16_t ztype, uint16_t zclass) {
    memset(m, 0, sizeof(*m));
    m->b[0] = 0x4b; m->b[1] = 0x44;
    m->b[2] = 0x28; // UPDATE
    m->b[5] = 1;    // ZOCOUNT
    m->len = 12;
    long w = write_uncompressed_name(m->b, m->len, sizeof(m->b), zone);
    assert(w > 0);
    m->len += (size_t)w;
    m->b[m->len++] = (uint8_t)(ztype >> 8); m->b[m->len++] = (uint8_t)ztype;
    m->b[m->len++] = (uint8_t)(zclass >> 8); m->b[m->len++] = (uint8_t)zclass;
}

static void upd_begin(upd_msg_t *m) { upd_begin_zone(m, UZ, 6, 1); }

static void upd_rr(upd_msg_t *m, bool prereq, const char *name, uint16_t type, uint16_t cls,
                   uint32_t ttl, const uint8_t *rd, uint16_t rdlen) {
    long w = write_uncompressed_name(m->b, m->len, sizeof(m->b), name);
    assert(w > 0);
    m->len += (size_t)w;
    uint8_t *p = m->b + m->len;
    p[0] = (uint8_t)(type >> 8); p[1] = (uint8_t)type;
    p[2] = (uint8_t)(cls >> 8); p[3] = (uint8_t)cls;
    p[4] = (uint8_t)(ttl >> 24); p[5] = (uint8_t)(ttl >> 16); p[6] = (uint8_t)(ttl >> 8); p[7] = (uint8_t)ttl;
    p[8] = (uint8_t)(rdlen >> 8); p[9] = (uint8_t)rdlen;
    m->len += 10;
    if (rdlen) memcpy(m->b + m->len, rd, rdlen);
    m->len += rdlen;
    if (prereq) {
        assert(m->up == 0); // prerequisites precede the update section
        m->pr++;
    } else {
        m->up++;
    }
    m->b[6] = (uint8_t)(m->pr >> 8); m->b[7] = (uint8_t)m->pr;
    m->b[8] = (uint8_t)(m->up >> 8); m->b[9] = (uint8_t)m->up;
}

/* A record 192.0.2.<last> */
static void upd_a(upd_msg_t *m, bool prereq, const char *name, uint16_t cls, uint32_t ttl, uint8_t last) {
    uint8_t rd[4] = { 192, 0, 2, last };
    upd_rr(m, prereq, name, 1, cls, ttl, rd, 4);
}

/* RR whose RDATA is one domain name (NS, CNAME, DNAME) */
static void upd_named(upd_msg_t *m, const char *name, uint16_t type, uint16_t cls, const char *target) {
    uint8_t rd[256];
    long w = write_uncompressed_name(rd, 0, sizeof(rd), target);
    assert(w > 0);
    upd_rr(m, false, name, type, cls, cls == 1 ? 300 : 0, rd, (uint16_t)w);
}

static void upd_soa(upd_msg_t *m, const char *name, uint16_t cls, uint32_t serial) {
    uint8_t rd[256];
    long w = write_uncompressed_name(rd, 0, sizeof(rd), "ns1." UZ);
    assert(w > 0);
    size_t n = (size_t)w;
    w = write_uncompressed_name(rd, n, sizeof(rd), "hostmaster." UZ);
    assert(w > 0);
    n += (size_t)w;
    uint32_t v[5] = { serial, 3600, 600, 86400, 60 };
    for (int i = 0; i < 5; i++) {
        rd[n++] = (uint8_t)(v[i] >> 24); rd[n++] = (uint8_t)(v[i] >> 16);
        rd[n++] = (uint8_t)(v[i] >> 8); rd[n++] = (uint8_t)v[i];
    }
    upd_rr(m, false, name, 6, cls, cls == 1 ? 300 : 0, rd, (uint16_t)n);
}

static int upd_run(zone_arena_t *a, const upd_msg_t *m, update_result_t *ur) {
    return process_update_sections(m->b, m->len, UZ, a, ur);
}

static void test_update_soa_rules(void) {
    printf("[TEST] Dynamic Update: SOA add replaces only with a newer serial (R-01, RFC 2136 §3.4.2.2)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;

    upd_load(&z);
    upd_begin(&m);
    upd_soa(&m, UZ, 1, 105);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed && ur.soa_replaced);
    assert(upd_count(&z, UZ, 6) == 1); // replaced, not appended (R-01)
    assert(strcmp(upd_get(&z, UZ, 6)->rdata[2], "105") == 0);
    zone_arena_destroy(&z);

    /* equal, lower, and RFC 1982 undefined (difference 2^31) serials are ignored */
    const uint32_t ignored[] = { 100, 99, 100u + 2147483648u };
    for (size_t i = 0; i < sizeof(ignored) / sizeof(ignored[0]); i++) {
        upd_load(&z);
        upd_begin(&m);
        upd_soa(&m, UZ, 1, ignored[i]);
        assert(upd_run(&z, &m, &ur) == 0 && !ur.changed && !ur.soa_replaced);
        assert(upd_count(&z, UZ, 6) == 1);
        assert(strcmp(upd_get(&z, UZ, 6)->rdata[2], "100") == 0);
        zone_arena_destroy(&z);
    }

    /* serial arithmetic wraps (RFC 1982 §3.2): 100 + 2^31 - 1 is newer than 100 */
    upd_load(&z);
    upd_begin(&m);
    upd_soa(&m, UZ, 1, 100u + 2147483647u);
    assert(upd_run(&z, &m, &ur) == 0 && ur.soa_replaced);
    assert(strcmp(upd_get(&z, UZ, 6)->rdata[2], "2147483747") == 0);
    zone_arena_destroy(&z);

    /* SOA at a name that has no SOA (not the apex) is ignored */
    upd_load(&z);
    upd_begin(&m);
    upd_soa(&m, "www." UZ, 1, 105);
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, "www." UZ, 6) == 0);
    zone_arena_destroy(&z);

    /* class NONE SOA delete and class ANY SOA delete are ignored (§3.4.2.3, §3.4.2.4) */
    upd_load(&z);
    upd_begin(&m);
    upd_soa(&m, UZ, 254, 100);
    upd_rr(&m, false, UZ, 6, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, UZ, 6) == 1);
    zone_arena_destroy(&z);
    printf("  -> SOA rules passed.\n");
}

static void test_update_cname_dname_rules(void) {
    printf("[TEST] Dynamic Update: CNAME/DNAME conflicts are ignored, singletons replaced (R-11 b)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;

    /* CNAME next to other data: ignored; the rest of the update is applied */
    upd_load(&z);
    upd_begin(&m);
    upd_named(&m, "www." UZ, 5, 1, "ns1." UZ);
    upd_a(&m, false, "new." UZ, 1, 300, 20);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "www." UZ, 5) == 0 && upd_count(&z, "www." UZ, 1) == 2);
    assert(upd_count(&z, "new." UZ, 1) == 1);
    zone_arena_destroy(&z);

    /* other data next to a CNAME: ignored */
    upd_load(&z);
    upd_begin(&m);
    upd_a(&m, false, "alias." UZ, 1, 300, 30);
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, "alias." UZ, 1) == 0 && upd_count(&z, "alias." UZ, 5) == 1);
    zone_arena_destroy(&z);

    /* CNAME replaces the CNAME */
    upd_load(&z);
    upd_begin(&m);
    upd_named(&m, "alias." UZ, 5, 1, "ns1." UZ);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "alias." UZ, 5) == 1);
    assert(strcasecmp(upd_get(&z, "alias." UZ, 5)->rdata[0], "ns1." UZ) == 0);
    zone_arena_destroy(&z);

    /* KEY beside a CNAME: ignored, and a CNAME beside a KEY (BIND 9.20.32; KEY was let through before) */
    upd_load(&z);
    upd_begin(&m);
    const uint8_t key_rd[] = { 0x02, 0x00, 3, 8, 0xAA, 0xBB, 0xCC, 0xDD };
    upd_rr(&m, false, "alias." UZ, 25, 1, 300, key_rd, sizeof(key_rd));
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, "alias." UZ, 25) == 0 && upd_count(&z, "alias." UZ, 5) == 1);
    zone_arena_destroy(&z);

    upd_load(&z);
    upd_begin(&m);
    upd_rr(&m, false, "key." UZ, 25, 1, 300, key_rd, sizeof(key_rd));
    upd_named(&m, "key." UZ, 5, 1, "ns1." UZ);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "key." UZ, 25) == 1 && upd_count(&z, "key." UZ, 5) == 0);
    zone_arena_destroy(&z);

    /* DNAME coexists with other data, also at the apex (RFC 6672 §2.3); a second DNAME replaces it (§5.2) */
    upd_load(&z);
    upd_begin(&m);
    upd_named(&m, "www." UZ, 39, 1, "t1.example.");
    upd_named(&m, "www." UZ, 39, 1, "t2.example.");
    upd_named(&m, UZ, 39, 1, "t3.example.");
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "www." UZ, 39) == 1 && upd_count(&z, "www." UZ, 1) == 2);
    assert(strcasecmp(upd_get(&z, "www." UZ, 39)->rdata[0], "t2.example.") == 0);
    assert(upd_count(&z, UZ, 39) == 1 && upd_count(&z, UZ, 6) == 1);
    zone_arena_destroy(&z);

    /* DNAME next to a CNAME, and CNAME next to a DNAME: ignored (RFC 6672 §5.2) */
    upd_load(&z);
    upd_begin(&m);
    upd_named(&m, "alias." UZ, 39, 1, "t1.example.");
    upd_named(&m, "dn." UZ, 39, 1, "t1.example.");
    upd_named(&m, "dn." UZ, 5, 1, "www." UZ);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "alias." UZ, 39) == 0);
    assert(upd_count(&z, "dn." UZ, 39) == 1 && upd_count(&z, "dn." UZ, 5) == 0);
    zone_arena_destroy(&z);
    printf("  -> CNAME/DNAME rules passed.\n");
}

static void test_update_delete_rules(void) {
    printf("[TEST] Dynamic Update: apex SOA/NS deletes ignored, other deletes applied (R-11 c)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;

    /* ANY/ANY at the apex keeps SOA and NS, deletes the rest */
    upd_load(&z);
    upd_begin(&m);
    upd_rr(&m, false, UZ, 255, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, UZ, 6) == 1 && upd_count(&z, UZ, 2) == 2 && upd_count(&z, UZ, 16) == 0);
    zone_arena_destroy(&z);

    /* ANY/NS at the apex is ignored; ANY/NS at a delegation deletes it */
    upd_load(&z);
    upd_begin(&m);
    upd_rr(&m, false, UZ, 2, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, UZ, 2) == 2);
    upd_begin(&m);
    upd_rr(&m, false, "sub." UZ, 2, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "sub." UZ, 2) == 0);
    zone_arena_destroy(&z);

    /* NONE/NS: a non-last apex NS is deleted, the last one is kept */
    upd_load(&z);
    upd_begin(&m);
    upd_named(&m, UZ, 2, 254, "ns2." UZ);
    upd_named(&m, UZ, 2, 254, "ns1." UZ);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, UZ, 2) == 1);
    assert(strcasecmp(upd_get(&z, UZ, 2)->rdata[0], "ns1." UZ) == 0);
    zone_arena_destroy(&z);

    /* ANY/ANY at a non-apex name deletes every RRset there; NONE deletes one RR */
    upd_load(&z);
    upd_begin(&m);
    upd_rr(&m, false, "alias." UZ, 255, 255, 0, NULL, 0);
    upd_a(&m, false, "www." UZ, 254, 0, 10);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "alias." UZ, 5) == 0);
    assert(upd_count(&z, "www." UZ, 1) == 1);
    assert(strcmp(upd_get(&z, "www." UZ, 1)->rdata[0], "192.0.2.11") == 0);
    zone_arena_destroy(&z);
    printf("  -> Delete rules passed.\n");
}

static void test_update_add_replace_rules(void) {
    printf("[TEST] Dynamic Update: duplicates replace the zone RR (RFC 2136 §3.4.2.2)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;

    /* the same RR with the same TTL: no change */
    upd_load(&z);
    upd_begin(&m);
    upd_a(&m, false, "www." UZ, 1, 300, 10);
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    assert(upd_count(&z, "www." UZ, 1) == 2);
    zone_arena_destroy(&z);

    /* the same RDATA with another TTL replaces the RR (not appended) */
    upd_load(&z);
    upd_begin(&m);
    upd_a(&m, false, "ns1." UZ, 1, 900, 1);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "ns1." UZ, 1) == 1);
    assert(upd_get(&z, "ns1." UZ, 1)->ttl_value == 900);
    zone_arena_destroy(&z);

    /* WKS with the same address and protocol replaces the WKS RR */
    upd_load(&z);
    assert(upd_count(&z, "wks." UZ, 11) == 1);
    upd_begin(&m);
    uint8_t wks_rd[5 + 11] = { 192, 0, 2, 5, 6 };
    wks_rd[5 + 10] = 0x20; // port 82
    upd_rr(&m, false, "wks." UZ, 11, 1, 300, wks_rd, sizeof(wks_rd));
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "wks." UZ, 11) == 1);
    /* another protocol is a different RR */
    upd_begin(&m);
    wks_rd[4] = 17;
    upd_rr(&m, false, "wks." UZ, 11, 1, 300, wks_rd, sizeof(wks_rd));
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "wks." UZ, 11) == 2);
    zone_arena_destroy(&z);
    printf("  -> Add/replace rules passed.\n");
}

static void test_update_prescan_errors(void) {
    printf("[TEST] Dynamic Update: prescan NOTZONE/FORMERR before any change (R-11 a, e)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;
    upd_load(&z);
    size_t count = z.count;

    /* NOTZONE for add and delete; a valid RR before it is not applied */
    upd_begin(&m);
    upd_a(&m, false, "new." UZ, 1, 300, 20);
    upd_a(&m, false, "out.test.", 1, 300, 20);
    assert(upd_run(&z, &m, &ur) == 10);
    assert(upd_count(&z, "new." UZ, 1) == 0 && z.count == count);
    upd_begin(&m);
    upd_rr(&m, false, "out.test.", 255, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 10);
    upd_begin(&m);
    upd_a(&m, false, "out.test.", 254, 0, 20);
    assert(upd_run(&z, &m, &ur) == 10);

    /* class ANY: TTL, RDLENGTH, meta type other than ANY */
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 1, 255, 1, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_a(&m, false, "www." UZ, 255, 0, 10);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 252, 255, 0, NULL, 0); // AXFR
    assert(upd_run(&z, &m, &ur) == 1);
    /* class NONE: TTL, TYPE ANY */
    upd_begin(&m);
    upd_a(&m, false, "www." UZ, 254, 1, 10);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 255, 254, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 1);
    /* class ZCLASS: meta types; other classes */
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 255, 1, 300, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 251, 1, 300, NULL, 0); // IXFR
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_a(&m, false, "www." UZ, 3, 300, 10); // CH
    assert(upd_run(&z, &m, &ur) == 1);
    assert(z.count == count);

    /* a fixed-size type (dns_rdata_fixed_len(): A, AAAA, NID, L32, L64, EUI48, EUI64) with RDATA of another length:
     * FORMERR for an add (after a valid add, which is not applied), a delete (class NONE) and a value prerequisite */
    {
        static const uint16_t ft[] = { 1, 28, 104, 105, 106, 108, 109 };
        static const uint8_t frd[18] = { 0, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        for (size_t k = 0; k < sizeof(ft) / sizeof(ft[0]); k++) {
            uint16_t fl = (uint16_t)dns_rdata_fixed_len(ft[k]);
            const uint16_t bad[3] = { (uint16_t)(fl - 1), (uint16_t)(fl + 1), 0 };
            for (int b = 0; b < 3; b++) {
                upd_begin(&m);
                upd_a(&m, false, "new." UZ, 1, 300, 20);
                upd_rr(&m, false, "fix." UZ, ft[k], 1, 300, frd, bad[b]);
                assert(upd_run(&z, &m, &ur) == 1);
                assert(upd_count(&z, "new." UZ, 1) == 0 && z.count == count);
                upd_begin(&m);
                upd_rr(&m, false, "fix." UZ, ft[k], 254, 0, frd, bad[b]);
                assert(upd_run(&z, &m, &ur) == 1);
                upd_begin(&m);
                upd_rr(&m, true, "fix." UZ, ft[k], 1, 0, frd, bad[b]);
                assert(upd_run(&z, &m, &ur) == 1);
            }
            /* the right size is taken */
            upd_begin(&m);
            upd_rr(&m, false, "fix." UZ, ft[k], 1, 300, frd, fl);
            assert(upd_run(&z, &m, &ur) == 0);
            assert(upd_count(&z, "fix." UZ, ft[k]) == 1);
            count = z.count;
        }
    }

    /* KEY / DNSKEY as BIND 9.20 decodes them (key_25.c, check_private(): RFC 4034 appendix A.1.1): a key of algorithm 253 that does not start
     * with an uncompressed name, of 254 without its OID, a DNSKEY without a key, a KEY of no key with a key: FORMERR (the valid add before it
     * is not applied); the valid private keys are taken (a compressed name of algorithm 253: BIND's decoder says "disallowed", which named 9.20.31
     * answers REFUSED, dns_result_torcode()) */
    {
        static const struct { uint16_t type; uint8_t rd[12]; uint16_t len; int rc; } pk[] = {
            { 48, { 1, 0, 3, 253, 0x40 }, 5, 1 },                     { 48, { 1, 0, 3, 253, 0xc0, 0x0c }, 6, 5 },
            { 48, { 1, 0, 3, 254, 5, 6, 3, 0x2a, 0x86, 0x80 }, 10, 1 }, { 48, { 1, 0, 3, 13 }, 4, 1 },
            { 25, { 0xc1, 0, 3, 13, 1, 2 }, 6, 1 },                    { 60, { 1, 0, 3, 253, 0x40 }, 5, 1 },
            { 48, { 1, 0, 3, 253, 1, 'p', 0, 1, 2 }, 9, 0 },          { 48, { 1, 0, 3, 254, 5, 6, 3, 0x2a, 0x86, 0x48, 1 }, 11, 0 },
        };
        for (size_t k = 0; k < sizeof(pk) / sizeof(pk[0]); k++) {
            upd_begin(&m);
            upd_a(&m, false, "new." UZ, 1, 300, 20);
            upd_rr(&m, false, "pk." UZ, pk[k].type, 1, 300, pk[k].rd, pk[k].len);
            assert(upd_run(&z, &m, &ur) == pk[k].rc);
            if (pk[k].rc) assert(upd_count(&z, "new." UZ, 1) == 0 && z.count == count);
            count = z.count;
        }
        assert(upd_count(&z, "pk." UZ, 48) == 2);
    }

    /* zone section: ZTYPE != SOA -> FORMERR; ZCLASS != IN -> NOTAUTH (§3.1.1) */
    upd_begin_zone(&m, UZ, 1, 1);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin_zone(&m, UZ, 6, 3);
    assert(upd_run(&z, &m, &ur) == 9);
    upd_begin_zone(&m, UZ, 6, 255);
    assert(upd_run(&z, &m, &ur) == 9);
    zone_arena_destroy(&z);
    printf("  -> Prescan errors passed.\n");
}

static void test_update_prerequisite_rules(void) {
    printf("[TEST] Dynamic Update: prerequisite TTL and RRset set equality (R-11 d, e)...\n");
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;
    upd_load(&z);

    /* TTL must be 0 (§3.2.1-§3.2.3) */
    upd_begin(&m);
    upd_rr(&m, true, "www." UZ, 255, 255, 1, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_rr(&m, true, "nx." UZ, 255, 254, 1, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 1);
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 300, 10);
    assert(upd_run(&z, &m, &ur) == 1);

    /* value-dependent: the zone RRset must equal the prerequisite RRset (§3.2.3) */
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10); // subset
    assert(upd_run(&z, &m, &ur) == 8);
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 11);
    upd_a(&m, true, "www." UZ, 1, 0, 10); // equal, any order
    assert(upd_run(&z, &m, &ur) == 0 && !ur.changed);
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "www." UZ, 1, 0, 11);
    upd_a(&m, true, "www." UZ, 1, 0, 12); // superset
    assert(upd_run(&z, &m, &ur) == 8);
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "www." UZ, 1, 0, 11); // a set: duplicates do not matter
    assert(upd_run(&z, &m, &ur) == 0);
    /* two RRsets, interleaved */
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "ns1." UZ, 1, 0, 1);
    upd_a(&m, true, "www." UZ, 1, 0, 11);
    assert(upd_run(&z, &m, &ur) == 0);
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "ns1." UZ, 1, 0, 2);
    upd_a(&m, true, "www." UZ, 1, 0, 11);
    assert(upd_run(&z, &m, &ur) == 8);
    /* the prerequisites hold -> the update section is applied */
    upd_begin(&m);
    upd_a(&m, true, "www." UZ, 1, 0, 10);
    upd_a(&m, true, "www." UZ, 1, 0, 11);
    upd_a(&m, false, "www." UZ, 1, 300, 12);
    assert(upd_run(&z, &m, &ur) == 0 && ur.changed);
    assert(upd_count(&z, "www." UZ, 1) == 3);
    zone_arena_destroy(&z);
    printf("  -> Prerequisite rules passed.\n");
}

static void upd_entry_init_text(zone_db_entry_t *entry, const char *text) {
    memset(entry, 0, sizeof(*entry));
    entry->domain = UZ;
    entry->view_name = "default";
    pthread_mutex_init(&entry->writer_lock, NULL);
    pthread_mutex_init(&entry->ixfr_history.lock, NULL);
    upd_load_text(test_zone_slot(entry, 0), text);
    upd_load_text(test_zone_slot(entry, 1), text);
    atomic_store_explicit(&entry->rcu.active, &test_zone_slot(entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry->serial, 100, memory_order_release);
}

static void upd_entry_init(zone_db_entry_t *entry) { upd_entry_init_text(entry, UPD_ZONE_TEXT); }

static void upd_entry_destroy(zone_db_entry_t *entry) {
    zone_arena_destroy(test_zone_slot(entry, 0));
    zone_arena_destroy(test_zone_slot(entry, 1));
    pthread_mutex_destroy(&entry->writer_lock);
    pthread_mutex_destroy(&entry->ixfr_history.lock);
}

static void test_handle_dynamic_update_serial_rules(void) {
    printf("[TEST] Dynamic Update: serial after explicit SOA, no-change and failed updates (RFC 2136 §3.6)...\n");
    zone_db_entry_t entry;
    upd_entry_init(&entry);
    upd_msg_t m;

    /* prerequisites only: NOERROR, nothing published, serial unchanged, no NOTIFY */
    upd_begin(&m);
    upd_rr(&m, true, "www." UZ, 255, 255, 0, NULL, 0);
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 0);
    assert(atomic_load(&entry.rcu.active) == &test_zone_slot(&entry, 0)->ver);
    assert(atomic_load(&entry.serial) == 100);
    assert(!atomic_load(&entry.notify_now));

    /* only ignored RRs (CNAME next to data, older SOA): same */
    upd_begin(&m);
    upd_named(&m, "www." UZ, 5, 1, "ns1." UZ);
    upd_soa(&m, UZ, 1, 50);
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 0);
    assert(atomic_load(&entry.rcu.active) == &test_zone_slot(&entry, 0)->ver);
    assert(atomic_load(&entry.serial) == 100);

    /* explicit newer SOA together with other data: that serial, no automatic increment (R-01) */
    upd_begin(&m);
    upd_soa(&m, UZ, 1, 500);
    upd_a(&m, false, "new." UZ, 1, 300, 20);
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 0);
    zone_version_t *cur = atomic_load(&entry.rcu.active);
    assert(cur->heap);
    assert(atomic_load(&entry.serial) == 500);
    assert(upd_img_count(cur, UZ, 6) == 1 && upd_img_serial(cur) == 500);
    assert(upd_img_count(cur, "new." UZ, 1) == 1);
    assert(atomic_load(&entry.notify_now));

    /* a change without SOA: the server increments the serial */
    upd_begin(&m);
    upd_a(&m, false, "new2." UZ, 1, 300, 21);
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 0);
    cur = atomic_load(&entry.rcu.active);
    assert(atomic_load(&entry.serial) == 501);
    assert(upd_img_serial(cur) == 501);

    /* an error after a valid RR: nothing applied (§3.4.2.1 / atomic update) */
    upd_begin(&m);
    upd_a(&m, false, "new3." UZ, 1, 300, 22);
    upd_rr(&m, false, "www." UZ, 1, 255, 5, NULL, 0); // class ANY with TTL != 0 -> FORMERR
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 1);
    assert(atomic_load(&entry.rcu.active) == cur);
    assert(upd_img_count(cur, "new3." UZ, 1) == 0);
    assert(atomic_load(&entry.serial) == 501);

    /* X-17: the serial cannot be incremented (here no apex SOA in the copy: the spelling of the apex in the image
     * the copy is thawed from is changed; an arena allocation failure in bump_soa_serial_in_arena() takes the same
     * branch): SERVFAIL, nothing published, serial unchanged, no NOTIFY (RFC 2136 §3.6: a changed zone must get a
     * new serial). */
    char *apex_text = (char *)zone_image_name_text(cur->image, cur->image->apex_name); // the test changes the copy source
    char apex_first = apex_text[0];
    apex_text[0] = 'X';
    atomic_store(&entry.notify_now, false);
    upd_begin(&m);
    upd_a(&m, false, "new4." UZ, 1, 300, 23);
    assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 2);
    assert(atomic_load(&entry.rcu.active) == cur);
    assert(upd_img_count(cur, "new4." UZ, 1) == 0);
    assert(atomic_load(&entry.serial) == 501);
    assert(!atomic_load(&entry.notify_now));
    apex_text[0] = apex_first;

    upd_entry_destroy(&entry);
    printf("  -> Serial rules passed.\n");
}

/* R5-5: a zone with a SOA for each group of clients: the serial of a SOA sent by UPDATE is the one of all of them (RFC 2181 §6.1) */
static void test_update_soa_several(void) {
    printf("[TEST] Dynamic Update: the serial of a SOA in the UPDATE goes to every apex SOA (R5-5)...\n");
#define SEV_TAIL "$LOCATION none\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
    static const char *const order[] = {
        /* the SOA that everybody sees first, in the middle, last, not there */
        "$LOCATION none\n@ IN SOA ns1 h 100 3600 600 86400 60\n$LOCATION in\n@ IN SOA ns1.in h 100 3600 600 86400 61\n$LOCATION out\n@ IN SOA ns1.out h 100 3600 600 86400 62\n" SEV_TAIL,
        "$LOCATION in\n@ IN SOA ns1.in h 100 3600 600 86400 61\n$LOCATION none\n@ IN SOA ns1 h 100 3600 600 86400 60\n$LOCATION out\n@ IN SOA ns1.out h 100 3600 600 86400 62\n" SEV_TAIL,
        "$LOCATION in\n@ IN SOA ns1.in h 100 3600 600 86400 61\n$LOCATION out\n@ IN SOA ns1.out h 100 3600 600 86400 62\n$LOCATION none\n@ IN SOA ns1 h 100 3600 600 86400 60\n" SEV_TAIL,
        "$LOCATION in\n@ IN SOA ns1.in h 100 3600 600 86400 61\n$LOCATION out\n@ IN SOA ns1.out h 100 3600 600 86400 62\n" SEV_TAIL,
    };
    for (size_t o = 0; o < sizeof(order) / sizeof(order[0]); o++) {
        char text[1024];
        snprintf(text, sizeof(text), "$ORIGIN upd.example.\n$TTL 300\n$LOCATION-TAG in 192.0.2.0/24\n$LOCATION-TAG out 198.51.100.0/24\n%s", order[o]);
        zone_db_entry_t entry;
        upd_entry_init_text(&entry, text);
        const int nsoa = o == 3 ? 2 : 3;
        assert(upd_img_count(atomic_load(&entry.rcu.active), UZ, 6) == nsoa);
        upd_msg_t m;
        upd_begin(&m);
        upd_soa(&m, UZ, 1, 400);
        upd_soa(&m, UZ, 1, 500);
        upd_soa(&m, UZ, 1, 450); // older than the one before it: ignored
        assert(handle_dynamic_update(m.b, m.len, &entry, "192.0.2.1", "<none>") == 0);
        zone_version_t *cur = atomic_load(&entry.rcu.active);
        assert(atomic_load(&entry.serial) == 500 && upd_img_serial(cur) == 500);
        uint32_t id = zone_image_find_name(cur->image, UZ);
        int n = 0;
        for (uint32_t k = zone_image_rrset_next(cur->image, id, 6, zone_image_name_first_rr(cur->image, id)); k != ZONE_IMAGE_NONE;
             k = zone_image_rrset_next(cur->image, id, 6, k + 1)) {
            zone_image_soa_t nums;
            assert(zone_image_soa(cur->image, k, NULL, 0, NULL, 0, &nums) == 0);
            if (nums.serial != 500) printf("  [FAIL] order %zu: SOA %d has serial %u\n", o, n, nums.serial);
            assert(nums.serial == 500);
            n++;
        }
        assert(n == nsoa);
        upd_entry_destroy(&entry);
    }
    printf("  -> several SOA records passed.\n");
}

/* the record of the type at the name that has this $LOCATION tag (NULL: none); more than one is an error */
static const dns_record_t *upd_get_loc(const zone_arena_t *a, const char *name, uint16_t type, const char *loc) {
    const dns_record_t *f = NULL;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (!r->name || r->type_code != type || strcasecmp(r->name, name) != 0) continue;
        if (loc ? (!r->bind_location_tag || strcasecmp(r->bind_location_tag, loc) != 0) : r->bind_location_tag != NULL) continue;
        assert(!f);
        f = r;
    }
    return f;
}

/* R5-6: a CNAME, DNAME, SOA or WKS of the UPDATE replaces the record without a tag; the ones that only some clients see stay */
static void test_update_replace_tagged(void) {
    printf("[TEST] Dynamic Update: the record without a tag is the one that is replaced (R5-6)...\n");
#define TAG_HEAD "$ORIGIN upd.example.\n$TTL 300\n$LOCATION-TAG in 192.0.2.0/24\n$LOCATION-TAG out 198.51.100.0/24\n$LOCATION none\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
#define TAG_IN "$LOCATION in\n@ IN SOA ns1.in h 100 3600 600 86400 61\nalias IN CNAME in\nsub IN DNAME in.example.\nwks IN WKS 192.0.2.5 TCP 25\n"
#define TAG_OUT "$LOCATION out\n@ IN SOA ns1.out h 100 3600 600 86400 62\nalias IN CNAME out\nsub IN DNAME out.example.\nwks IN WKS 192.0.2.5 TCP 26\n"
#define TAG_NONE "$LOCATION none\n@ IN SOA ns1.all h 100 3600 600 86400 60\nalias IN CNAME all\nsub IN DNAME all.example.\nwks IN WKS 192.0.2.5 TCP 27\n"
    static const char *const order[] = { TAG_HEAD TAG_NONE TAG_IN TAG_OUT, TAG_HEAD TAG_IN TAG_NONE TAG_OUT, TAG_HEAD TAG_IN TAG_OUT TAG_NONE, TAG_HEAD TAG_IN TAG_OUT };
    for (size_t o = 0; o < sizeof(order) / sizeof(order[0]); o++) {
        zone_arena_t z;
        upd_msg_t m;
        update_result_t ur;
        const bool none = o != 3;                          // is there a record without a tag?
        upd_load_text(&z, order[o]);
        upd_begin(&m);
        upd_named(&m, "alias." UZ, 5, 1, "new." UZ);
        upd_named(&m, "sub." UZ, 39, 1, "new.example.");
        const uint8_t wks[8] = { 192, 0, 2, 5, 6, 0, 0, 0x80 };     // 192.0.2.5 TCP 16
        upd_rr(&m, false, "wks." UZ, 11, 1, 300, wks, sizeof(wks));
        upd_soa(&m, UZ, 1, 500);
        assert(upd_run(&z, &m, &ur) == 0 && ur.changed && ur.soa_replaced);
        printf("  order %zu: %d CNAME, %d DNAME, %d WKS, %d SOA\n", o, upd_count(&z, "alias." UZ, 5), upd_count(&z, "sub." UZ, 39), upd_count(&z, "wks." UZ, 11), upd_count(&z, UZ, 6));
        assert(upd_count(&z, "alias." UZ, 5) == 3 && upd_count(&z, "sub." UZ, 39) == 3 && upd_count(&z, "wks." UZ, 11) == 3);   // replaced, or added
        static const char *const loc[2] = { "in", "out" };
        for (int l = 0; l < 2; l++) {
            char t[64];
            const dns_record_t *r = upd_get_loc(&z, "alias." UZ, 5, loc[l]);
            snprintf(t, sizeof(t), "%s." UZ, loc[l]);
            assert(r && strcasecmp(r->rdata[0], t) == 0);
            r = upd_get_loc(&z, "sub." UZ, 39, loc[l]);
            snprintf(t, sizeof(t), "%s.example.", loc[l]);
            assert(r && strcasecmp(r->rdata[0], t) == 0);
            r = upd_get_loc(&z, "wks." UZ, 11, loc[l]);
            assert(r && !r->generic_data && strcmp(r->rdata[2], l ? "26" : "25") == 0);
            r = upd_get_loc(&z, UZ, 6, loc[l]);
            snprintf(t, sizeof(t), "ns1.%s." UZ, loc[l]);
            if (none) assert(r && strcasecmp(r->rdata[0], t) == 0);
        }
        const dns_record_t *r = upd_get_loc(&z, "alias." UZ, 5, NULL);
        assert(r && strcasecmp(r->rdata[0], "new." UZ) == 0);
        r = upd_get_loc(&z, "sub." UZ, 39, NULL);
        assert(r && strcasecmp(r->rdata[0], "new.example.") == 0);
        r = upd_get_loc(&z, "wks." UZ, 11, NULL);
        assert(r && r->generic_data);
        r = upd_get_loc(&z, UZ, 6, NULL);
        assert(r && strcasecmp(r->rdata[0], "ns1." UZ) == 0 && strcmp(r->rdata[2], "500") == 0);
        assert(upd_count(&z, UZ, 6) == (none ? 3 : 2));    // no SOA is added (§3.4.2.2): one is replaced, as before
        zone_arena_destroy(&z);
    }
    printf("  -> records with a tag passed.\n");
}

/* A record with a tag is not what a message means: the deletes leave it, the last NS and a prerequisite with values do not count it */
static void test_update_delete_tagged(void) {
    printf("[TEST] Dynamic Update: a delete leaves the records with a tag...\n");
    static const char zone[] = "$ORIGIN upd.example.\n$TTL 300\n$LOCATION-TAG in 192.0.2.0/24\n$ECS-SUBNET-TAG sub 198.51.100.0/24\n"
                               "$LOCATION in\n@ IN NS ns.in\nwww IN A 192.0.2.10\nall IN A 192.0.2.20\nall IN TXT \"in\"\n$LOCATION none\n"
                               "$ECS-SUBNET sub\nwww IN A 192.0.2.11\n$ECS-SUBNET none\n"
                               "@ IN SOA ns1 h 100 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.12\nwww IN A 192.0.2.13\nall IN A 192.0.2.21\nall IN TXT \"all\"\n";
    const uint8_t a12[4] = { 192, 0, 2, 12 }, a13[4] = { 192, 0, 2, 13 }, a11[4] = { 192, 0, 2, 11 };
    zone_arena_t z;
    upd_msg_t m;
    update_result_t ur;

    upd_load_text(&z, zone);                                       // the prerequisite "www has the A records .12 and .13", then the two deletes
    upd_begin(&m);
    upd_rr(&m, true, "www." UZ, 1, 1, 0, a12, 4);
    upd_rr(&m, true, "www." UZ, 1, 1, 0, a13, 4);
    upd_rr(&m, false, "www." UZ, 1, 255, 0, NULL, 0);
    upd_rr(&m, false, "all." UZ, 255, 255, 0, NULL, 0);
    int rc = upd_run(&z, &m, &ur);
    printf("  RCODE %d, %d A at www, %d A and %d TXT at all\n", rc, upd_count(&z, "www." UZ, 1), upd_count(&z, "all." UZ, 1), upd_count(&z, "all." UZ, 16));
    assert(rc == 0 && ur.changed);
    assert(upd_count(&z, "www." UZ, 1) == 2 && upd_get_loc(&z, "www." UZ, 1, "in"));
    assert(upd_count(&z, "all." UZ, 1) == 1 && upd_get_loc(&z, "all." UZ, 1, "in"));
    assert(upd_count(&z, "all." UZ, 16) == 1 && upd_get_loc(&z, "all." UZ, 16, "in"));
    zone_arena_destroy(&z);

    upd_load_text(&z, zone);                                       // only records with a tag are left: nothing to delete
    upd_begin(&m);
    upd_rr(&m, false, "www." UZ, 1, 255, 0, NULL, 0);
    upd_rr(&m, false, "www." UZ, 1, 255, 0, NULL, 0);
    assert(upd_run(&z, &m, &ur) == 0 && upd_count(&z, "www." UZ, 1) == 2);
    zone_arena_destroy(&z);

    upd_load_text(&z, zone);                                       // the record of a tag is no member of the RRset that the message names
    upd_begin(&m);
    upd_rr(&m, true, "www." UZ, 1, 1, 0, a11, 4);
    upd_rr(&m, true, "www." UZ, 1, 1, 0, a12, 4);
    upd_rr(&m, true, "www." UZ, 1, 1, 0, a13, 4);
    assert(upd_run(&z, &m, &ur) == 8);
    zone_arena_destroy(&z);

    upd_load_text(&z, "$ORIGIN upd.example.\n$TTL 300\n$LOCATION-TAG in 192.0.2.0/24\n@ IN SOA ns1 h 100 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nboth IN A 192.0.2.30\n"
                      "$LOCATION in\nonly IN A 192.0.2.31\nboth IN TXT \"in\"\n");
    static const struct { const char *name; uint16_t type, cls; int want; } P[] = {      // "in use" / "not in use" of a name and of an RRset: records of a tag alone are not there
        { "only." UZ, 255, 255, 3 }, { "only." UZ, 255, 254, 0 }, { "only." UZ, 1, 255, 8 }, { "only." UZ, 1, 254, 0 },
        { "both." UZ, 255, 255, 0 }, { "both." UZ, 255, 254, 6 }, { "both." UZ, 16, 255, 8 }, { "both." UZ, 16, 254, 0 }, { "both." UZ, 1, 254, 7 },
    };
    for (size_t i = 0; i < sizeof(P) / sizeof(P[0]); i++) {
        upd_begin(&m);
        upd_rr(&m, true, P[i].name, P[i].type, P[i].cls, 0, NULL, 0);
        rc = upd_run(&z, &m, &ur);
        if (rc != P[i].want) fprintf(stderr, "  %s type %u class %u: RCODE %d, want %d\n", P[i].name, P[i].type, P[i].cls, rc, P[i].want);
        assert(rc == P[i].want);
    }
    update_policy_t *pol = calloc(1, sizeof(*pol));                // update-policy for A alone: the TXT of the tag stays and needs no grant
    assert(pol);
    pol->count = 1;
    pol->rules[0].grant = true;
    pol->rules[0].mtype = UPD_SUBDOMAIN;
    snprintf(pol->rules[0].identity, sizeof(pol->rules[0].identity), "upd");
    snprintf(pol->rules[0].name, sizeof(pol->rules[0].name), "%s", UZ);
    pol->rules[0].ntypes = 1;
    pol->rules[0].types[0] = 1;
    upd_begin(&m);
    upd_rr(&m, false, "both." UZ, 255, 255, 0, NULL, 0);
    rc = process_update_sections_policy(m.b, m.len, UZ, &z, &ur, pol, "upd");
    assert(rc == 0 && ur.changed && upd_count(&z, "both." UZ, 1) == 0 && upd_count(&z, "both." UZ, 16) == 1);
    free(pol);
    zone_arena_destroy(&z);

    upd_load_text(&z, zone);                                       // the last NS that every client sees stays
    upd_begin(&m);
    upd_named(&m, UZ, 2, 254, "ns1." UZ);
    rc = upd_run(&z, &m, &ur);
    printf("  %d NS at the apex\n", upd_count(&z, UZ, 2));
    assert(rc == 0 && !ur.changed && upd_count(&z, UZ, 2) == 2 && upd_get_loc(&z, UZ, 2, NULL));
    zone_arena_destroy(&z);
}

/* process_dns_query_impl(): zone section before permission (RFC 2136 §3.1.2), secondary -> REFUSED */
static int upd_query(const upd_msg_t *m, const char *zname, uint16_t ztype, const char *client,
                     zone_db_snapshot_t *snap, server_config_t *cfg, uint8_t *res, size_t res_cap) {
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    zone_db_entry_t *matched = NULL;
    return process_dns_query_impl(m->b, m->len, res, res_cap, zname, ztype, client, &comp_ctx, false,
                                  NULL, snap, cfg, &matched);
}

static bool upd_res_has_ede(const uint8_t *res, int len, uint16_t code) {
    for (int i = 12; i + 6 <= len; i++) {
        if (res[i] == 0 && res[i + 1] == 15 && ((res[i + 4] << 8) | res[i + 5]) == code) return true;
    }
    return false;
}

static void test_update_dispatch_zone_section(void) {
    printf("[TEST] Dynamic Update: zone section dispatch (NOTAUTH, FORMERR) and secondary REFUSED...\n");
    char *allow[1] = { "192.0.2.1" };
    zone_config_t sec_cfg;
    memset(&sec_cfg, 0, sizeof(sec_cfg));
    sec_cfg.domain = "sec.example.";
    sec_cfg.type = "slave";
    tzx(&sec_cfg)->allow_update = allow;
    tzx(&sec_cfg)->allow_update_count = 1;
    zone_config_t prim_cfg;
    memset(&prim_cfg, 0, sizeof(prim_cfg));
    prim_cfg.domain = UZ;
    prim_cfg.type = "master";
    tzx(&prim_cfg)->allow_update = allow;
    tzx(&prim_cfg)->allow_update_count = 1;
    prim_cfg.next = &sec_cfg;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.zones = &prim_cfg;
    cfg.send_extended_errors = true;

    zone_db_entry_t prim;
    upd_entry_init(&prim);
    zone_db_entry_t sec;
    memset(&sec, 0, sizeof(sec));
    sec.domain = "sec.example.";
    sec.view_name = "default";
    zone_arena_init(test_zone_slot(&sec, 0));
    atomic_store_explicit(&sec.rcu.active, &test_zone_slot(&sec, 0)->ver, memory_order_release);

    zone_db_entry_t *entries[2] = { &prim, &sec };
    char *any_acl[1] = { "any" };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);
    view.match_clients = any_acl;
    view.match_clients_count = 1;
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    uint8_t res[4096];
    upd_msg_t m;

    /* secondary: REFUSED + EDE 18 for an allowed and for a not allowed client (maintainer decision) */
    upd_begin_zone(&m, "sec.example.", 6, 1);
    upd_a(&m, false, "x.sec.example.", 1, 300, 9);
    const uint8_t opt[11] = { 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0 }; // OPT, UDP 1232
    memcpy(m.b + m.len, opt, sizeof(opt));
    m.len += sizeof(opt);
    m.b[11] = 1; // ARCOUNT
    int len = upd_query(&m, "sec.example.", 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 5);
    assert(upd_res_has_ede(res, len, 18));
    len = upd_query(&m, "sec.example.", 6, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 5);

    /* a name below a served zone, and a zone that is not served: NOTAUTH, also for an allowed client */
    upd_begin_zone(&m, "x." UZ, 6, 1);
    len = upd_query(&m, "x." UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 9);
    upd_begin_zone(&m, "other.test.", 6, 1);
    len = upd_query(&m, "other.test.", 6, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 9);
    /* ZCLASS CH -> NOTIMP, HS -> REFUSED, as named 9.20 (no view of that class); ZTYPE A -> FORMERR; all before the permission check */
    upd_begin_zone(&m, UZ, 6, 3);
    len = upd_query(&m, UZ, 6, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 4 && res[5] == 1);
    upd_begin_zone(&m, UZ, 1, 4);                                   /* (the class is looked at before the type) */
    len = upd_query(&m, UZ, 1, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 5);
    upd_begin_zone(&m, UZ, 1, 1);
    len = upd_query(&m, UZ, 1, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 1);

    /* primary: not allowed -> REFUSED; allowed -> NOERROR and applied */
    upd_begin(&m);
    upd_a(&m, false, "new." UZ, 1, 300, 20);
    len = upd_query(&m, UZ, 6, "192.0.2.99", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 5);
    len = upd_query(&m, UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    assert(len >= 12 && (res[3] & 0x0F) == 0);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "new." UZ, 1) == 1);
    assert(atomic_load(&prim.serial) == 101);

    upd_entry_destroy(&prim);
    zone_arena_destroy(test_zone_slot(&sec, 0));
    printf("  -> Zone section dispatch passed.\n");
}

/* ---- R-30 / R-07 / R-08 / R-09 / R-20 / D-03 / X-18: TSIG outcome first, then authorization ---- */

static void tk_init(tsig_key_t *k, const char *name, uint8_t fill) {
    memset(k, 0, sizeof(*k));
    k->name = (char *)name;
    k->algorithm = "hmac-sha256";
    k->secret_decoded_len = 32;
    memset(k->secret_decoded, fill, 32);
}

/* sign m with key; returns the request MAC in mac/mac_len */
static void tk_sign(upd_msg_t *m, tsig_key_t *key, uint8_t *mac, size_t *mac_len) {
    size_t len = m->len;
    *mac_len = 0;
    assert(tsig_sign_packet(m->b, &len, sizeof(m->b), key, 0, mac, mac_len, NULL, 0, false) == 0);
    m->len = len;
}

/* the response's TSIG: owner, error, MAC size; and whether it verifies against the request MAC */
static void tk_expect(const uint8_t *res, int len, uint8_t rcode, const char *owner, uint16_t error,
                      uint16_t mac_size, tsig_key_t *verify_key, const uint8_t *req_mac, size_t req_mac_len) {
    assert(len >= 12);
    assert((res[3] & 0x0F) == rcode);
    tsig_rr_t rr;
    int pr = tsig_parse_rr(res, (size_t)len, &rr);
    if (!owner) {
        assert(pr == 0);    /* no TSIG RR at all */
        return;
    }
    assert(pr == 1);
    assert(strcasecmp(rr.key_name, owner) == 0);
    assert(strcasecmp(rr.alg_name, "hmac-sha256.") == 0);
    assert(rr.error == error);
    assert(rr.mac_size == mac_size);
    if (verify_key) {
        uint8_t m[64];
        size_t ml = 0;
        assert(tsig_verify_packet(res, (size_t)len, verify_key, req_mac, req_mac_len, NULL, 0, false, m, &ml) == 0);
    }
}

static void test_update_tsig_matrix(void) {
    printf("[TEST] Dynamic Update: TSIG errors and authorization (RFC 8945 §5.2-§5.3, RFC 2136 §3.3; R-30)...\n");
    tsig_key_t k1, k2, k3, k1_bad;
    tk_init(&k1, "k1", 0x11);
    tk_init(&k2, "K2", 0x22);            /* configured in upper case (D-03) */
    tk_init(&k3, "k3", 0x33);            /* not configured */
    tk_init(&k1_bad, "k1", 0x44);        /* right name, wrong secret */
    k1.next = &k2;

    char *allow_k1[1] = { "K1." };       /* D-03: key references compare as DNS names */
    char *allow_ip[1] = { "192.0.2.1" };
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = UZ;
    zc.type = "master";
    tzx(&zc)->allow_update = allow_k1;
    tzx(&zc)->allow_update_count = 1;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.zones = &zc;
    cfg.keys = &k1;
    cfg.send_extended_errors = true;

    zone_db_entry_t prim;
    upd_entry_init(&prim);
    zone_db_entry_t *entries[1] = { &prim };
    char *any_acl[1] = { "any" };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);
    view.match_clients = any_acl;
    view.match_clients_count = 1;
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    uint8_t res[4096];
    uint8_t mac[64];
    size_t mac_len;
    upd_msg_t m;
    int len;
    const char *C = "192.0.2.99";

    /* allowed key: NOERROR, signed with k1 */
    upd_begin(&m); upd_a(&m, false, "t1." UZ, 1, 300, 31); tk_sign(&m, &k1, mac, &mac_len);
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 0, "k1.", 0, 32, &k1, mac, mac_len);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t1." UZ, 1) == 1);

    /* valid key that allow-update does not list: REFUSED, signed with that key (not k1), error 0 */
    upd_begin(&m); upd_a(&m, false, "t2." UZ, 1, 300, 32); tk_sign(&m, &k2, mac, &mac_len);
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 5, "k2.", 0, 32, &k2, mac, mac_len);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t2." UZ, 1) == 0);

    /* unknown key: NOTAUTH, BADKEY, unsigned, the request's key name echoed */
    upd_begin(&m); upd_a(&m, false, "t3." UZ, 1, 300, 33); tk_sign(&m, &k3, mac, &mac_len);
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 9, "k3.", 17, 0, NULL, NULL, 0);

    /* wrong secret: NOTAUTH, BADSIG, unsigned */
    upd_begin(&m); upd_a(&m, false, "t4." UZ, 1, 300, 34); tk_sign(&m, &k1_bad, mac, &mac_len);
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 9, "k1.", 16, 0, NULL, NULL, 0);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t4." UZ, 1) == 0);

    /* BADTIME (R-08): signed with k1, Time Signed and Fudge are the client's, Other Data = server time */
    k1.fuzztime = 1000000000;
    upd_begin(&m); upd_a(&m, false, "t5." UZ, 1, 300, 35); tk_sign(&m, &k1, mac, &mac_len);
    k1.fuzztime = 0;
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    {
        tsig_rr_t rr;
        assert(tsig_parse_rr(res, (size_t)len, &rr) == 1);
        assert(rr.time_signed == 1000000000 && rr.fudge == 300 && rr.other_len == 6);
        uint64_t srv = ((uint64_t)rr.other[0] << 40) | ((uint64_t)rr.other[1] << 32) | ((uint64_t)rr.other[2] << 24) |
                       ((uint64_t)rr.other[3] << 16) | ((uint64_t)rr.other[4] << 8) | rr.other[5];
        assert(srv + 5 >= (uint64_t)time(NULL) && srv <= (uint64_t)time(NULL));
        k1.fuzztime = 1000000000;     /* a client with the same clock verifies the response incl. the request MAC */
        tk_expect(res, len, 9, "k1.", 18, 32, &k1, mac, mac_len);
        k1.fuzztime = 0;
    }
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t5." UZ, 1) == 0);

    /* BADTRUNC: a MAC truncated to 16 octets (allowed by §5.2.2.1) is below the local policy (full length) */
    upd_begin(&m); upd_a(&m, false, "t6." UZ, 1, 300, 36); tk_sign(&m, &k1, mac, &mac_len);
    {
        tsig_rr_t rr;
        assert(tsig_parse_rr(m.b, m.len, &rr) == 1 && rr.mac_size == 32);
        size_t mac_at = (size_t)(rr.mac - m.b);
        memmove(m.b + mac_at + 16, m.b + mac_at + 32, m.len - (mac_at + 32));
        m.len -= 16;
        m.b[mac_at - 2] = 0; m.b[mac_at - 1] = 16;                     /* MAC Size */
        size_t rdlen_at = rr.rr_offset + 4 /* "k1." */ + 8;
        uint16_t rdlen = (uint16_t)(((m.b[rdlen_at] << 8) | m.b[rdlen_at + 1]) - 16);
        m.b[rdlen_at] = (uint8_t)(rdlen >> 8); m.b[rdlen_at + 1] = (uint8_t)rdlen;
    }
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 9, "k1.", 22, 32, &k1, mac, 16);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t6." UZ, 1) == 0);

    /* R-09: a MAC shorter than max(10, hash/2) is FORMERR, no TSIG in the response */
    upd_begin(&m); upd_a(&m, false, "t7." UZ, 1, 300, 37); tk_sign(&m, &k1, mac, &mac_len);
    {
        tsig_rr_t rr;
        assert(tsig_parse_rr(m.b, m.len, &rr) == 1);
        size_t mac_at = (size_t)(rr.mac - m.b);
        memmove(m.b + mac_at + 8, m.b + mac_at + 32, m.len - (mac_at + 32));
        m.len -= 24;
        m.b[mac_at - 1] = 8;
        size_t rdlen_at = rr.rr_offset + 4 + 8;
        uint16_t rdlen = (uint16_t)(((m.b[rdlen_at] << 8) | m.b[rdlen_at + 1]) - 24);
        m.b[rdlen_at] = (uint8_t)(rdlen >> 8); m.b[rdlen_at + 1] = (uint8_t)rdlen;
    }
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 1, NULL, 0, 0, NULL, NULL, 0);

    /* R-09: two TSIG RRs are FORMERR (they used to make the request count as unsigned) */
    upd_begin(&m); upd_a(&m, false, "t8." UZ, 1, 300, 38); tk_sign(&m, &k1, mac, &mac_len);
    tk_sign(&m, &k1, mac, &mac_len);
    len = upd_query(&m, UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 1, NULL, 0, 0, NULL, NULL, 0);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t8." UZ, 1) == 0);

    /* R-20: an Original ID that differs from the message ID is accepted (the digest uses it) */
    upd_begin(&m); upd_a(&m, false, "t9." UZ, 1, 300, 39); tk_sign(&m, &k1, mac, &mac_len);
    m.b[0] ^= 0x5A;
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 0, "k1.", 0, 32, &k1, mac, mac_len);
    assert(res[0] == m.b[0] && res[1] == m.b[1]);

    /* X-18: a zone-section error for a validly signed request is signed */
    upd_begin_zone(&m, "x." UZ, 6, 1); tk_sign(&m, &k1, mac, &mac_len);
    len = upd_query(&m, "x." UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 9, "k1.", 0, 32, &k1, mac, mac_len);

    /* zone without allow-update: REFUSED, signed with the request's key */
    tzx(&zc)->allow_update = NULL;
    tzx(&zc)->allow_update_count = 0;
    upd_begin(&m); upd_a(&m, false, "t10." UZ, 1, 300, 40); tk_sign(&m, &k1, mac, &mac_len);
    len = upd_query(&m, UZ, 6, C, &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 5, "k1.", 0, 32, &k1, mac, mac_len);

    /* address ACL: an allowed address with a valid (unlisted) key is accepted and signed, like BIND;
     * an unsigned request from that address stays accepted and unsigned */
    tzx(&zc)->allow_update = allow_ip;
    tzx(&zc)->allow_update_count = 1;
    upd_begin(&m); upd_a(&m, false, "t11." UZ, 1, 300, 41); tk_sign(&m, &k2, mac, &mac_len);
    len = upd_query(&m, UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 0, "k2.", 0, 32, &k2, mac, mac_len);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t11." UZ, 1) == 1);
    upd_begin(&m); upd_a(&m, false, "t12." UZ, 1, 300, 42);
    len = upd_query(&m, UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 0, NULL, 0, 0, NULL, NULL, 0);
    /* ... but a TSIG error is never overridden by the address (RFC 8945 §5.2) */
    upd_begin(&m); upd_a(&m, false, "t13." UZ, 1, 300, 43); tk_sign(&m, &k1_bad, mac, &mac_len);
    len = upd_query(&m, UZ, 6, "192.0.2.1", &snap, &cfg, res, sizeof(res));
    tk_expect(res, len, 9, "k1.", 16, 0, NULL, NULL, 0);
    assert(upd_img_count(atomic_load(&prim.rcu.active), "t13." UZ, 1) == 0);

    upd_entry_destroy(&prim);
    printf("  -> TSIG matrix passed.\n");
}

/* ---- NOTIFY over TCP (dns_notify.c): the exchange on a socketpair, and the whole path from send_notify_to_all() through the
 * (mock) connect broker.  The mock broker hands out one end of a socketpair and keeps the other for the test, which plays the peer. ---- */
#include <poll.h>

enum { PB_OK, PB_OK_SIGNED, PB_UNSIGNED, PB_BADSIG, PB_BADID, PB_CLOSE, PB_GARBLE, PB_SHORT, PB_BIGLEN, PB_HOLD };

static void peers_reset(void) {
    for (int i = 0; i < PEERS_MAX; i++) atomic_store(&g_peer_fd[i], -1);
    atomic_store(&g_peer_n, 0);
}

/* the connection number idx (waits for the thread to make it), or -1 */
static int peer_wait(int idx) {
    for (int i = 0; i < 3000; i++) {
        int fd = atomic_load(&g_peer_fd[idx]);
        if (fd >= 0) return fd;
        usleep(1000);
    }
    return -1;
}

static bool peer_read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, 3000) <= 0) return false;
        ssize_t k = recv(fd, buf + got, n - got, 0);
        if (k <= 0) return false;
        got += (size_t)k;
    }
    return true;
}

/* the answer to the NOTIFY req: QR set, no additional records; signed with key (the request MAC goes into the digest) when beh asks */
static size_t make_answer(const uint8_t *req, size_t rlen, int beh, tsig_key_t *key, tsig_key_t *wrong, uint8_t *out, size_t cap) {
    size_t q = DNS_HEADER_SIZE;
    while (q < rlen && req[q] != 0) q += 1 + req[q];
    q += 5;
    assert(q <= rlen && q <= cap);
    memcpy(out, req, q);
    out[2] |= 0x80;
    out[10] = out[11] = 0;
    if (beh == PB_BADID) out[1] ^= 1;
    if (beh == PB_OK_SIGNED || beh == PB_BADSIG) {
        uint8_t rmac[64];
        size_t rmac_len = 0;
        assert(tsig_verify_packet(req, rlen, key, NULL, 0, NULL, 0, false, rmac, &rmac_len) == 0);
        size_t olen = q;
        assert(tsig_sign_packet(out, &olen, cap, beh == PB_BADSIG ? wrong : key, 0, rmac, &rmac_len, NULL, 0, false) == 0);
        return olen;
    }
    return q;
}

/* play the peer of connection idx: read the framed NOTIFY, check it, answer by beh.  Returns the NOTIFY (without the prefix) in req. */
static size_t peer_serve(int idx, int beh, tsig_key_t *key, tsig_key_t *wrong, uint8_t *req, size_t req_cap) {
    int fd = peer_wait(idx);
    assert(fd >= 0);
    uint8_t lp[2];
    assert(peer_read_exact(fd, lp, 2));
    size_t rlen = ((size_t)lp[0] << 8) | lp[1];
    assert(rlen >= DNS_HEADER_SIZE && rlen <= req_cap);
    assert(peer_read_exact(fd, req, rlen));
    assert(((req[2] >> 3) & 0x0F) == 4 && req[5] == 1); /* opcode NOTIFY, one question */
    uint8_t out[2 + 1024];
    size_t alen = 0;
    switch (beh) {
    case PB_OK: case PB_OK_SIGNED: case PB_UNSIGNED: case PB_BADSIG: case PB_BADID:
        alen = make_answer(req, rlen, beh == PB_UNSIGNED ? PB_OK : beh, key, wrong, out + 2, sizeof(out) - 2);
        break;
    case PB_GARBLE: alen = 20; for (size_t i = 0; i < alen; i++) out[2 + i] = (uint8_t)(0x5A ^ i); break;
    case PB_SHORT: alen = 5; memset(out + 2, 'x', alen); break;
    case PB_BIGLEN: out[0] = 0xFF; out[1] = 0xFF; assert(send(fd, out, 2, MSG_NOSIGNAL) == 2); close(fd); return rlen;
    case PB_HOLD: return rlen; /* keep the connection open and say nothing: the caller closes it */
    default: break; /* PB_CLOSE */
    }
    if (alen) {
        out[0] = (uint8_t)(alen >> 8);
        out[1] = (uint8_t)(alen & 0xFF);
        assert(send(fd, out, 2 + alen, MSG_NOSIGNAL) == (ssize_t)(2 + alen));
    }
    close(fd);
    return rlen;
}

static void wait_idle(void) {
    for (int i = 0; i < 6000 && notify_tcp_in_flight() != 0; i++) usleep(1000);
    assert(notify_tcp_in_flight() == 0);
}

/* close the connections that threads have made and left unanswered, until no thread runs any more */
static void peers_close_until_idle(int *next) {
    for (int i = 0; i < 6000 && (notify_tcp_in_flight() != 0 || *next < atomic_load(&g_peer_n)); i++) {
        while (*next < atomic_load(&g_peer_n)) {
            int fd = atomic_load(&g_peer_fd[*next]);
            if (fd < 0) break;
            close(fd);
            atomic_store(&g_peer_fd[*next], -2);
            (*next)++;
        }
        usleep(1000);
    }
    assert(notify_tcp_in_flight() == 0);
}

typedef struct { int fd; uint8_t part[16]; size_t n; } rt_peer_t;
/* read the 42 octets of the request, send the first n octets of part, close */
static void *rt_peer_drip(void *arg) {
    const int fd = *(const int *)arg;
    const uint8_t len[2] = {0, 30}, o = 0;
    if (send(fd, len, 2, MSG_NOSIGNAL) != 2) return NULL;
    for (int i = 0; i < 30 && send(fd, &o, 1, MSG_NOSIGNAL) == 1; i++) usleep(50000);
    return NULL;
}
static void *rt_peer_close(void *arg) {
    rt_peer_t *p = arg;
    uint8_t in[2 + 40];
    if (peer_read_exact(p->fd, in, sizeof(in)) && p->n) (void)!send(p->fd, p->part, p->n, MSG_NOSIGNAL);
    close(p->fd);
    return NULL;
}

static void test_notify_tcp_roundtrip(void) {
    printf("[TEST] NOTIFY over TCP: notify_tcp_roundtrip() on a socketpair (answer, short/huge length, close, stall)...\n");
    uint8_t msg[40];
    memset(msg, 0, sizeof(msg));
    for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)i;
    uint8_t resp[64];
    size_t rl = 0;
    int sv[2];

    /* an answer of 30 octets: the request leaves with its length prefix */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint8_t ans[2 + 30];
    ans[0] = 0; ans[1] = 30;
    for (int i = 0; i < 30; i++) ans[2 + i] = (uint8_t)(0x80 + i);
    assert(send(sv[1], ans, sizeof(ans), 0) == (ssize_t)sizeof(ans));
    assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 2000) == NOTIFY_TCP_OK);
    assert(rl == 30 && resp[0] == 0x80 && resp[29] == 0x80 + 29);
    uint8_t got[2 + 40];
    assert(peer_read_exact(sv[1], got, sizeof(got)));
    assert(got[0] == 0 && got[1] == 40 && memcmp(got + 2, msg, 40) == 0);
    close(sv[0]); close(sv[1]);

    /* a length below a DNS header, one above the room we give it (a peer's number is not trusted), and the exact fit */
    static const uint16_t lens[3] = {5, 65, 0xFFFF};
    for (int k = 0; k < 3; k++) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        uint8_t lp[2] = {(uint8_t)(lens[k] >> 8), (uint8_t)(lens[k] & 0xFF)};
        assert(send(sv[1], lp, 2, 0) == 2);
        assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 2000) == NOTIFY_TCP_BAD_LENGTH);
        close(sv[0]); close(sv[1]);
    }
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    uint8_t fit[2 + 64];
    memset(fit, 7, sizeof(fit));
    fit[0] = 0; fit[1] = 64;
    assert(send(sv[1], fit, sizeof(fit), 0) == (ssize_t)sizeof(fit));
    assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 2000) == NOTIFY_TCP_OK && rl == 64);
    close(sv[0]); close(sv[1]);

    /* the peer reads the request and closes: before the length, in the middle of the length, in the middle of the message */
    for (int k = 0; k < 3; k++) {
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        rt_peer_t rp = {.fd = sv[1], .n = k == 0 ? 0 : k == 1 ? 1 : 12};
        rp.part[0] = 0; rp.part[1] = 30;
        pthread_t th;
        assert(pthread_create(&th, NULL, rt_peer_close, &rp) == 0);
        assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 2000) == NOTIFY_TCP_CLOSED);
        pthread_join(th, NULL);
        close(sv[0]);
    }

    /* the peer is gone before we write: EPIPE is an error, not a signal */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    close(sv[1]);
    assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 2000) == NOTIFY_TCP_IO);
    close(sv[0]);

    /* silence, and a message that does not fit the frame, are bounded */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    time_t t0 = time(NULL);
    assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 150) == NOTIFY_TCP_TIMEOUT);
    assert(time(NULL) - t0 <= 5);
    uint8_t big[2000];
    memset(big, 0, sizeof(big));
    assert(notify_tcp_roundtrip(sv[0], big, sizeof(big), resp, sizeof(resp), &rl, 150) == NOTIFY_TCP_IO);
    /* a peer that sends the length and then one octet at a time is held to the whole timeout, not to each octet: all 30 would come within 200 ms of the one before */
    pthread_t drip;
    assert(pthread_create(&drip, NULL, rt_peer_drip, &sv[1]) == 0);
    assert(notify_tcp_roundtrip(sv[0], msg, sizeof(msg), resp, sizeof(resp), &rl, 200) == NOTIFY_TCP_TIMEOUT);
    close(sv[0]);
    pthread_join(drip, NULL);
    close(sv[1]);
    printf("  -> notify_tcp_roundtrip passed.\n");
}

/* One zone with also-notify addresses, a `server 192.0.2.0/24 { tcp-only yes; }` statement and a TSIG key, published as the active
 * configuration and snapshot.  The notify mode is explicit (only the also-notify list), the rate is high so that notify-rate does not
 * hold anything back. */
#define NT_TARGETS 8
static server_config_t nt_cfg;
static view_config_t nt_view;
static zone_config_t nt_zone;
static notify_target_t nt_an[NT_TARGETS];
static server_stmt_t nt_srv;
static tsig_key_t nt_key, nt_wrong;
static xfr_source_t nt_xs[1];

static int nt_tcp_timeout; /* notify-tcp-timeout of the configuration nt_setup() builds (0 = not configured: the built-in 15 s) */
/* The lists of the NOTIFYs that wait for TCP judge a target by time (late after 3 s, quiet after notify-tcp-timeout), and the tests move that time themselves: it stands
 * still otherwise, so that a slow host does not make a target late in the middle of a step */
extern int64_t g_notify_test_stands_ms;
static zone_db_entry_t *nt_setup(const char *const *targets, int n, bool tcp_only, bool signed_zone, int retries) {
    g_notify_test_stands_ms = 1000000;
    memset(&nt_cfg, 0, sizeof(nt_cfg));
    memset(&nt_view, 0, sizeof(nt_view));
    memset(&nt_zone, 0, sizeof(nt_zone));
    memset(nt_an, 0, sizeof(nt_an));
    memset(&nt_srv, 0, sizeof(nt_srv));
    memset(&nt_key, 0, sizeof(nt_key));
    memset(&nt_wrong, 0, sizeof(nt_wrong));
    nt_key.name = "tcpkey.example.";
    nt_key.algorithm = "hmac-sha256";
    nt_key.secret_decoded_len = 32;
    memset(nt_key.secret_decoded, 0x5C, 32);
    nt_wrong = nt_key;
    memset(nt_wrong.secret_decoded, 0x3D, 32);
    nt_cfg.keys = &nt_key;
    nt_cfg.notify_rate = 100000;
    nt_cfg.notify_rate_set = true;
    nt_cfg.notify_retry.retries = retries;
    nt_cfg.notify_retry.interval = 1;
    nt_cfg.notify_retry.backoff = NOTIFY_BACKOFF_FIXED;
    nt_cfg.notify_retry.tcp_timeout = nt_tcp_timeout;
    nt_view.name = "default";
    nt_zone.domain = "tcp.example.";
    tzx(&nt_zone)->notify_mode = NOTIFY_MODE_EXPLICIT;
    if (signed_zone) tzx(&nt_zone)->tsig_key = "tcpkey.example.";
    for (int i = 0; i < n; i++) {
        nt_an[i].ip = (char *)(uintptr_t)targets[i];
        nt_an[i].port = 53;
        nt_an[i].via.way = PEER_PLAIN;
    }
    /* the first target has the `source` of its list (a NOTIFY source the server had at start-up) */
    nt_an[0].src_set[0] = 1;
    inet_pton(AF_INET, "192.0.2.77", nt_an[0].src[0]);
    memset(nt_xs, 0, sizeof(nt_xs));
    nt_xs[0].family = AF_INET;
    inet_pton(AF_INET, "192.0.2.77", nt_xs[0].addr);
    nt_xs[0].notify = true;
    nt_cfg.xfr_sources = nt_xs;
    nt_cfg.xfr_source_count = 1;
    config_set_startup_xfr_sources(&nt_cfg);
    tzx(&nt_zone)->also_notify = nt_an;
    tzx(&nt_zone)->also_notify_count = n;
    tzx(&nt_zone)->also_notify_set = true;
    if (tcp_only) {
        nt_srv.family = AF_INET;
        nt_srv.plen = 24;
        inet_pton(AF_INET, "192.0.2.0", nt_srv.addr);
        nt_srv.set = SV_B_TCP_ONLY;
        nt_srv.bools = SV_B_TCP_ONLY;
        nt_cfg.servers = &nt_srv;
    }
    nt_view.zones = &nt_zone;
    nt_cfg.views = &nt_view;
    atomic_store_explicit(&g_config_db.active, &nt_cfg, memory_order_release);
    zone_db_snapshot_t *snap = rebuild_zone_db_snapshot(&nt_cfg, NULL, NULL, NULL, NULL, 0);
    assert(snap != NULL);
    zone_db_entry_t *z = snapshot_get_zone(snap, "tcp.example.");
    assert(z);
    atomic_store_explicit(&g_zone_db_active, snap, memory_order_release);      /* (an answer is counted at the zone that is served) */
    return z;
}

static void nt_teardown(void) {
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);
}
static bool nt_counts(const zone_db_entry_t *z, uint64_t sent, uint64_t ack) {
    zone_obs_view_t o;
    zone_obs_read(z, &o);
    if (o.notify_sent != sent || o.notify_ack != ack) printf("  sent %llu, acknowledged %llu\n", (unsigned long long)o.notify_sent, (unsigned long long)o.notify_ack);
    return o.notify_sent == sent && o.notify_ack == ack;
}

/* the datagrams that send_notify_to_all() put on the NOTIFY IPC (the UDP ones); each is stored in dg[] */
typedef struct { alignas(udp_ipc_t) uint8_t b[1200]; } nt_dgram_t;
static int nt_drain_ipc(nt_dgram_t *dg, size_t *lens, int max) {
    int n = 0;
    while (n < max) {
        ssize_t k = recv(g_notify_ipc[0], dg[n].b, sizeof(dg[n].b), MSG_DONTWAIT);
        if (k <= 0) break;
        lens[n++] = (size_t)k;
    }
    return n;
}

/* an earlier test may have left NOTIFYs in the pending table: send them all over TCP with a broker that cannot connect (the threads end at once).
 * The ticks go on from where the last call left them, never back to time(NULL): a NOTIFY that found the 64 TCP places taken waits for the tick
 * after the last one of a call (notify_retransmit_due() sets next_time = now + 1), and a call that started again at time(NULL) + 1000 would not
 * reach it until the wall clock moved a second (on a fast host 50 calls in the same second left 192 of 256 slots pending). */
static void nt_drain_pending(void) {
    static time_t tick;
    if (tick < time(NULL)) tick = time(NULL);
    atomic_store(&g_broker_on, 0);
    for (int k = 1; k <= 20; k++) notify_retransmit_due(tick + 1000 * k);
    tick += 1000 * 20 + 1;
    do {                                                   /* (a target that fails has one exchange at a time) */
        wait_idle();
        notify_retransmit_due(tick++);
    } while (notify_tcp_in_flight() != 0);
    atomic_store(&g_broker_on, 1);
    peers_reset();
}

static void nt_ipc_open(void) { assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, g_notify_ipc) == 0); }
static void nt_ipc_close(void) { close(g_notify_ipc[0]); close(g_notify_ipc[1]); g_notify_ipc[0] = g_notify_ipc[1] = -1; }

static void test_notify_tcp_flow(void) {
    printf("[TEST] NOTIFY over TCP: tcp-only server statement, source address, TSIG, UDP for the other targets...\n");
    nt_ipc_open();
    peers_reset();
    nt_drain_pending();

    /* 192.0.2.10 is covered by the tcp-only statement (TCP, signed by the zone's key, from the list's source 192.0.2.77); 198.51.100.7 is
     * not (one UDP datagram) */
    const char *t1[] = {"192.0.2.10", "198.51.100.7"};
    zone_db_entry_t *z = nt_setup(t1, 2, true, true, 0);
    send_notify_to_all(z);
    nt_dgram_t dg[4];
    size_t dl[4];
    assert(nt_drain_ipc(dg, dl, 4) == 1);                  /* only the uncovered target goes over UDP */
    uint8_t req[1024];
    size_t rl = peer_serve(0, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    assert(req[11] == 1);                                  /* ARCOUNT 1: the TSIG */
    assert(tsig_verify_packet(req, rl, &nt_key, NULL, 0, NULL, 0, false, (uint8_t[64]){0}, &(size_t){0}) == 0);
    wait_idle();
    assert(atomic_load(&g_peer_n) == 1);                   /* one connection, no second attempt after an answer that verifies */
    assert(g_peer_opts[0].has_src == 1 && memcmp(g_peer_opts[0].src, nt_an[0].src[0], 4) == 0);
    assert(g_peer_opts[0].connect_timeout_ms == 15000);    /* notify-tcp-timeout not configured: BIND's 15 s (notify_send_toaddr() timeout) */
    notify_retransmit_due(time(NULL) + 100000);            /* the UDP target has no retries left: over TCP; the TCP one is gone from the table */
    assert(nt_drain_ipc(dg, dl, 4) == 0);
    peer_serve(1, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    assert(atomic_load(&g_peer_n) == 2);
    assert(nt_counts(z, 2, 2));                            /* over TCP from the start, and over TCP after UDP */
    nt_teardown();

    /* tcp-only without a key: unsigned over TCP, an unsigned answer is fine; an answer with rcode REFUSED is logged and ends it */
    peers_reset();
    const char *t2[] = {"192.0.2.20"};
    z = nt_setup(t2, 1, true, false, 0);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 4) == 0);
    rl = peer_serve(0, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    assert(req[11] == 0 && rl > DNS_HEADER_SIZE);
    wait_idle();
    assert(nt_counts(z, 1, 1));
    nt_teardown();

    /* an NS host of the zone is reached the same way (the statement is looked up for every target); here: explicit mode keeps this test to
     * the list, so this checks that a second call to the same target replaces nothing and starts a new exchange */
    peers_reset();
    z = nt_setup(t2, 1, true, false, 0);
    send_notify_to_all(z);
    send_notify_to_all(z);
    peer_serve(0, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    peer_serve(1, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    assert(nt_counts(z, 2, 2));
    nt_teardown();
    nt_ipc_close();
    printf("  -> NOTIFY over TCP flow passed.\n");
}

static void test_notify_tcp_failures(void) {
    printf("[TEST] NOTIFY over TCP: a peer that closes, garbles, answers wrongly or stalls (two attempts, then the end)...\n");
    nt_ipc_open();
    nt_drain_pending();
    static const int beh[] = {PB_CLOSE, PB_GARBLE, PB_SHORT, PB_BIGLEN, PB_BADID, PB_UNSIGNED, PB_BADSIG};
    for (size_t b = 0; b < sizeof(beh) / sizeof(beh[0]); b++) {
        peers_reset();
        const char *t[] = {"192.0.2.30"};
        zone_db_entry_t *z = nt_setup(t, 1, true, beh[b] == PB_UNSIGNED || beh[b] == PB_BADSIG, 0);
        send_notify_to_all(z);
        uint8_t req[1024];
        /* tcp-only: a failed attempt is made a second time (BIND notify_done() finds DNS_NOTIFY_TCP clear) */
        peer_serve(0, beh[b], &nt_key, &nt_wrong, req, sizeof(req));
        peer_serve(1, beh[b], &nt_key, &nt_wrong, req, sizeof(req));
        wait_idle();
        assert(atomic_load(&g_peer_n) == 2 && nt_counts(z, 1, 0));
        nt_teardown();
    }
    /* a stalled peer holds its thread, not the control thread; closing the connection ends the attempt */
    peers_reset();
    const char *t[] = {"192.0.2.31"};
    zone_db_entry_t *z = nt_setup(t, 1, true, false, 0);
    send_notify_to_all(z);
    uint8_t req[1024];
    peer_serve(0, PB_HOLD, &nt_key, &nt_wrong, req, sizeof(req));
    assert(notify_tcp_in_flight() == 1);
    int next = 0;
    peers_close_until_idle(&next);
    nt_teardown();

    /* the broker cannot connect: both attempts fail without a connection */
    peers_reset();
    atomic_store(&g_broker_on, 0);
    z = nt_setup(t, 1, true, false, 0);
    send_notify_to_all(z);
    wait_idle();
    assert(atomic_load(&g_peer_n) == 0);
    atomic_store(&g_broker_on, 1);
    nt_teardown();
    nt_ipc_close();
    printf("  -> NOTIFY over TCP failures passed.\n");
}

/* the answer to a UDP datagram taken from the IPC (udp_ipc_t + NOTIFY), signed or not, from the address it was sent to */
static void nt_udp_answer(const uint8_t *dgram, size_t dlen, int beh) {
    const udp_ipc_t *ipc = (const udp_ipc_t *)dgram;
    const uint8_t *pkt = dgram + sizeof(udp_ipc_t);
    size_t plen = dlen - sizeof(udp_ipc_t);
    uint8_t out[1024];
    size_t alen = make_answer(pkt, plen, beh, &nt_key, &nt_wrong, out, sizeof(out));
    notify_handle_response(out, alen, (const struct sockaddr *)&ipc->client_addr);
}

static void test_notify_tcp_after_udp(void) {
    printf("[TEST] NOTIFY over TCP: after the UDP attempts, and after a UDP answer that fails TSIG verification...\n");
    nt_ipc_open();
    atomic_store(&g_broker_on, 1);
    nt_dgram_t dg[8];
    size_t dl[8];
    uint8_t req[1024];

    /* notify-retries 1: two datagrams, then one attempt over TCP (the UDP attempts are the operator's schedule) */
    nt_drain_pending();
    const char *t[] = {"198.51.100.40"};
    zone_db_entry_t *z = nt_setup(t, 1, false, false, 1);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 8) == 1);
    notify_retransmit_due(time(NULL) + 2);                 /* the retransmission */
    assert(nt_drain_ipc(dg, dl, 8) == 1);
    assert(atomic_load(&g_peer_n) == 0);
    notify_retransmit_due(time(NULL) + 4);                 /* no answer after 2 messages: TCP */
    assert(nt_drain_ipc(dg, dl, 8) == 0);
    peer_serve(0, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    notify_retransmit_due(time(NULL) + 100000);            /* nothing is left to send */
    assert(atomic_load(&g_peer_n) == 1 && notify_tcp_in_flight() == 0);
    nt_teardown();

    /* the TCP attempt after UDP is one attempt (not tcp-only's two) */
    peers_reset();
    z = nt_setup(t, 1, false, false, 0);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 8) == 1);
    notify_retransmit_due(time(NULL) + 2);
    peer_serve(0, PB_CLOSE, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    assert(atomic_load(&g_peer_n) == 1);
    nt_teardown();

    /* a UDP answer with a good TSIG ends it (nothing over TCP, nothing retransmitted); an answer with an error rcode too */
    peers_reset();
    z = nt_setup(t, 1, false, true, 3);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 8) == 1);
    nt_udp_answer(dg[0].b, dl[0], PB_OK_SIGNED);
    nt_udp_answer(dg[0].b, dl[0], PB_OK_SIGNED);           /* (the datagram twice: one NOTIFY, counted once) */
    notify_retransmit_due(time(NULL) + 100000);
    assert(nt_drain_ipc(dg, dl, 8) == 0 && atomic_load(&g_peer_n) == 0 && nt_counts(z, 1, 1));
    nt_teardown();
    z = nt_setup(t, 1, false, false, 3);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 8) == 1);
    {
        const udp_ipc_t *ipc = (const udp_ipc_t *)dg[0].b;
        uint8_t out[1024];
        size_t alen = make_answer(dg[0].b + sizeof(udp_ipc_t), dl[0] - sizeof(udp_ipc_t), PB_OK, NULL, NULL, out, sizeof(out));
        out[3] = 5; /* REFUSED */
        notify_handle_response(out, alen, (const struct sockaddr *)&ipc->client_addr);
        notify_handle_response(out, alen, (const struct sockaddr *)&ipc->client_addr); /* the entry is gone: ignored */
        notify_handle_response(out, 5, (const struct sockaddr *)&ipc->client_addr);     /* not a message */
    }
    notify_retransmit_due(time(NULL) + 100000);
    assert(nt_drain_ipc(dg, dl, 8) == 0 && atomic_load(&g_peer_n) == 0 && nt_counts(z, 1, 0));      /* (REFUSED acknowledges nothing) */
    nt_teardown();

    /* an unsigned or wrongly signed UDP answer to a signed NOTIFY: ignored, and the NOTIFY follows over TCP at once (BIND notify_done()) */
    static const int bad[] = {PB_UNSIGNED, PB_BADSIG};
    for (int b = 0; b < 2; b++) {
        peers_reset();
        z = nt_setup(t, 1, false, true, 5);
        send_notify_to_all(z);
        assert(nt_drain_ipc(dg, dl, 8) == 1);
        nt_udp_answer(dg[0].b, dl[0], bad[b]);
        notify_retransmit_due(time(NULL));                 /* the retry interval (60 s) is not waited for */
        assert(nt_drain_ipc(dg, dl, 8) == 0);              /* and no further datagram */
        peer_serve(0, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
        wait_idle();
        assert(atomic_load(&g_peer_n) == 1);
        /* a second bad answer to the same NOTIFY (late, over UDP) does not start another exchange */
        nt_udp_answer(dg[0].b, dl[0], bad[b]);
        notify_retransmit_due(time(NULL) + 100000);
        assert(atomic_load(&g_peer_n) == 1 && nt_counts(z, 1, 1));
        nt_teardown();
    }
    nt_ipc_close();
    printf("  -> NOTIFY over TCP after UDP passed.\n");
}

/* notify-tcp-timeout reaches the connect broker and bounds the exchange: a peer that reads the NOTIFY and says nothing ends it in that time */
static void test_notify_tcp_timeout_config(void) {
    printf("[TEST] NOTIFY over TCP: notify-tcp-timeout from the configuration bounds the attempt...\n");
    nt_ipc_open();
    atomic_store(&g_broker_on, 1);
    nt_drain_pending();
    nt_dgram_t dg[4];
    size_t dl[4];
    uint8_t req[1024];
    const char *t[] = {"198.51.100.41"};

    nt_tcp_timeout = 2;
    peers_reset();
    zone_db_entry_t *z = nt_setup(t, 1, false, false, 0);
    send_notify_to_all(z);
    assert(nt_drain_ipc(dg, dl, 4) == 1);
    notify_retransmit_due(time(NULL) + 2);                 /* the one UDP datagram got no answer: TCP, one attempt */
    peer_serve(0, PB_HOLD, &nt_key, &nt_wrong, req, sizeof(req));
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    wait_idle();                                           /* the peer holds the connection and says nothing: the attempt ends by itself */
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (long)(b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    assert(atomic_load(&g_peer_n) == 1);
    assert(g_peer_opts[0].connect_timeout_ms == 2000);
    assert(ms >= 1000 && ms <= 14000);                     /* about 2 s, not 15 */
    int next = 0;
    peers_close_until_idle(&next);
    nt_teardown();

    /* the largest value is handed to the broker as it is (the exchange is not waited for) */
    nt_tcp_timeout = 300;
    const char *t2[] = {"192.0.2.41"};   /* covered by the tcp-only server statement of nt_setup() */
    peers_reset();
    z = nt_setup(t2, 1, true, false, 0);
    send_notify_to_all(z);
    peer_serve(0, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    assert(g_peer_opts[0].connect_timeout_ms == 300000);
    nt_teardown();
    nt_tcp_timeout = 0;
    nt_ipc_close();
    printf("  -> NOTIFY over TCP timeout from the configuration passed.\n");
}

static void test_notify_tcp_busy(void) {
    printf("[TEST] NOTIFY over TCP: a full set of exchanges in flight holds the next one back...\n");
    nt_ipc_open();
    nt_drain_pending();
    /* 64 targets of tcp-only whose peers say nothing, then one more */
    static char names[64][24];
    const char *many[64];
    for (int i = 0; i < 64; i++) {
        snprintf(names[i], sizeof(names[i]), "192.0.2.%d", 100 + i);
        many[i] = names[i];
    }
    /* nt_an has NT_TARGETS entries: use a larger list of our own */
    static notify_target_t big[64];
    memset(big, 0, sizeof(big));
    zone_db_entry_t *z = nt_setup(many, 2, true, false, 0);
    for (int i = 0; i < 64; i++) { big[i].ip = names[i]; big[i].port = 53; big[i].via.way = PEER_PLAIN; }
    tzx(&nt_zone)->also_notify = big;
    tzx(&nt_zone)->also_notify_count = 64;
    send_notify_to_all(z);
    assert(notify_tcp_in_flight() == 48);                  /* (16 places are for targets that have answered) */
    tzx(&nt_zone)->also_notify = nt_an;
    tzx(&nt_zone)->also_notify_count = 1;
    nt_an[0].ip = (char *)(uintptr_t)"192.0.2.200";
    nt_an[0].port = 53;
    send_notify_to_all(z);                                 /* no room: it waits, behind 16 others */
    assert(notify_tcp_in_flight() == 48);
    int next = 0;
    for (int i = 0; i < 48; i++) assert(peer_wait(i) >= 0);
    notify_retransmit_due(time(NULL) + 1);                 /* still no room: held again */
    assert(notify_tcp_in_flight() == 48);
    peers_close_until_idle(&next);                         /* every exchange ends (two attempts each) */
    int before = atomic_load(&g_peer_n);
    notify_retransmit_due(time(NULL) + 2);                 /* the held one starts now */
    for (int i = 0; i < 3000 && atomic_load(&g_peer_n) == before; i++) usleep(1000);
    assert(atomic_load(&g_peer_n) > before);
    peers_close_until_idle(&next);
    nt_teardown();
    nt_ipc_close();
    printf("  -> NOTIFY over TCP busy passed.\n");
}

/* 0.8 A3: a target whose copy lost how it is reached, and one with tls: nothing goes out, neither over UDP nor over TCP, and a line says so */
static void test_notify_way(void) {
    printf("[TEST] NOTIFY: a target that is not known to be reached in clear text...\n");
    nt_ipc_open();
    nt_drain_pending();
    peers_reset();
    static const char *const t[] = {"198.51.100.40", "192.0.2.40", "198.51.100.41"};      /* (192.0.2.0/24 is tcp-only) */
    nt_dgram_t dg[4];
    size_t dl[4];
    for (int way = 0; way < 2; way++) {
        zone_db_entry_t *z = nt_setup(t, 3, true, false, 0);
        for (int i = 0; i < 2; i++) nt_an[i].via = way ? (peer_via_t){ .way = PEER_TLS, .tls = "x" } : (peer_via_t){ .way = PEER_UNSET };
        g_log_no_way = 0;
        send_notify_to_all(z);
        wait_idle();
        assert(nt_drain_ipc(dg, dl, 4) == 1);              /* (the third one gets its NOTIFY) */
        assert(atomic_load(&g_peer_n) == 0 && g_log_no_way == (way ? 2 : 3));      /* unknown: once over UDP, both tries over TCP; tls: one try for each */
        nt_teardown();
        nt_drain_pending();
        assert(nt_drain_ipc(dg, dl, 4) == 0);
    }
    peer_fail_t no;
    struct sockaddr_storage to = { .ss_family = AF_INET };
    const tcp_sockopts_t o = {0};
    assert(!peer_open(&(peer_via_t){ .way = 9 }, &to, &o, PEER_FOR_NOTIFY, &no) && no.why == PEER_NO_WAY && atomic_load(&g_peer_n) == 0);
    for (int i = PEER_OPENED; i <= PEER_NO_TLS; i++) assert(strlen(peer_why_text((peer_why_t)i)) > 5);
    assert(strcmp(peer_why_text((peer_why_t)99), "?") == 0);
    nt_ipc_close();
    printf("  -> NOTIFY and the way to its target passed.\n");
}


/* What waits for TCP waits in the list of its target.  A target has 4 exchanges until it has answered, then 12, or 48 when no other waits; one that is late holds nobody else back and is asked with 3 more, one that is quiet
 * (these 3 failed, or are open for notify-tcp-timeout) has one at a time; only when it is quiet and 1024 wait is something not sent to it, and only what has waited for a quiet one for 10 minutes is given up */
extern int64_t g_notify_test_ahead_ms;
static void nt_notify_zones(zone_db_entry_t *z, const char *target, int from, int n) {
    static char name[24];
    nt_an[0].ip = (char *)(uintptr_t)target;
    for (int i = from; i < from + n; i++) {
        snprintf(name, sizeof(name), "z%d.example.", i);
        z->domain = nt_zone.domain = name;
        send_notify_to_all(z);
    }
    z->domain = nt_zone.domain = "tcp.example.";
}
/* answers every exchange from peer k on until nothing is left; the number of the last peer and one */
static int nt_answer_all(int k) {
    uint8_t req[1024];
    for (int n; (n = notify_tcp_in_flight()) > 0; k += n) {
        for (int i = 0; i < n; i++) peer_serve(k + i, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
        wait_idle();
        notify_retransmit_due(time(NULL));
    }
    return k;
}
/* n exchanges that fail at once */
static void nt_fail(int n) {
    atomic_store(&g_broker_on, 0);
    while (n-- > 0) {
        notify_retransmit_due(time(NULL));
        wait_idle();
    }
    atomic_store(&g_broker_on, 1);
}
static zone_db_entry_t *g_again_z;
static int g_again_12;
static bool nt_again(const char *view, const char *zone) {
    const int n = atoi(zone + 1);
    assert(strcmp(view, "default") == 0);
    if (n == 12 && g_again_12-- > 0) return false;         /* it cannot be looked at now */
    if (n != 13) nt_notify_zones(g_again_z, "192.0.2.54", n, 1);      /* (13: no such zone any more) */
    return true;
}
static bool nt_again_later(const char *view, const char *zone) { (void)view; (void)zone; return false; }
static void test_notify_tcp_share(void) {
    printf("[TEST] NOTIFY over TCP: the list of each target...\n");
    static const char *const A = "192.0.2.50", *const B = "192.0.2.51", *const C = "192.0.2.52", *const D = "192.0.2.53";
    uint8_t req[1024];
    nt_ipc_open();
    nt_drain_pending();
    peers_reset();
    zone_db_entry_t *z = nt_setup(&A, 1, true, true, 0);
    tzx(&nt_zone)->tsig_key = "tcpkey.example.";
    g_log_not_sent = 0;
    nt_notify_zones(z, A, 0, 35);
    assert(notify_tcp_in_flight() == 4);
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, A, 35, 1);
    nt_notify_zones(z, A, 20, 1);                          /* (it waits already) */
    assert(!notify_room(time(NULL)));                      /* 32 wait: the next zones wait too, for a moment */
    nt_notify_zones(z, B, 100, 8);                         /* another target has its own places */
    assert(notify_tcp_in_flight() == 8);
    /* the threads connect in any order: which connection is one of A's (z0..z3, B has z100..z103) is read from its request */
    int of_a = -1;
    for (int i = 0; i < 8; i++) {
        const int fd = peer_wait(i);
        uint8_t h[2 + DNS_HEADER_SIZE + 8];
        assert(fd >= 0 && recv(fd, h, sizeof(h), MSG_PEEK | MSG_WAITALL) == (ssize_t)sizeof(h));
        if (atoi((const char *)h + 2 + DNS_HEADER_SIZE + 2) < 100) of_a = i;
    }
    assert(of_a >= 0);
    g_notify_test_ahead_ms = 3500;
    assert(notify_room(time(NULL)));                       /* they are late: nobody waits for them */
    /* A answers one: 12, for B waits too; the one that has waited longest is the next.  (B is late: three more are questions to it, and one waits) */
    peer_serve(of_a, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    for (int i = 0; i < 6000 && notify_tcp_in_flight() > 7; i++) usleep(1000);
    assert(notify_tcp_in_flight() == 7);
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 7 + 9 + 3);
    int zones = 0;
    for (int i = 8; i < 20; i++) {
        const size_t rl = peer_serve(i, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
        assert(tsig_verify_packet(req, rl, &nt_key, NULL, 0, NULL, 0, false, (uint8_t[64]){0}, &(size_t){0}) == 0);      /* (the key has come through the list) */
        const int zone = atoi((const char *)req + DNS_HEADER_SIZE + 2);
        assert((zone >= 4 && zone <= 12) || (zone >= 104 && zone <= 106));
        zones += zone;
    }
    assert(zones == 4 + 5 + 6 + 7 + 8 + 9 + 10 + 11 + 12 + 104 + 105 + 106);
    for (int i = 0; i < 8; i++) if (i != of_a) peer_serve(i, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    for (int i = 20; i < 44; i++) {                        /* the last of B, and all 23 of A: nobody else waits */
        if (i == 20) {
            wait_idle();
            notify_retransmit_due(time(NULL));
            assert(notify_tcp_in_flight() == 24);
        }
        peer_serve(i, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    }
    wait_idle();
    assert(atomic_load(&g_peer_n) == 36 + 8);              /* each zone once */
    nt_teardown();

    /* two failures and an answer between them do not make a target quiet, three in a row do */
    peers_reset();
    z = nt_setup(&C, 1, true, false, 0);
    atomic_store(&g_broker_on, 0);
    nt_notify_zones(z, C, 0, 1);
    wait_idle();
    nt_notify_zones(z, C, 1, 1);
    wait_idle();
    atomic_store(&g_broker_on, 1);
    nt_notify_zones(z, C, 2, 10);
    assert(notify_tcp_in_flight() == 4);
    int k = nt_answer_all(0);
    atomic_store(&g_broker_on, 0);
    for (int i = 0; i < 7; i++) {                          /* three failures: late; three questions, which fail too: quiet with the next look */
        nt_notify_zones(z, C, i, 1);
        wait_idle();
    }
    atomic_store(&g_broker_on, 1);
    nt_notify_zones(z, C, 10, 10);
    assert(notify_tcp_in_flight() == 1);
    k = nt_answer_all(k);

    /* a quiet one: three questions after it was late, silent for notify-tcp-timeout, 15 s */
    nt_notify_zones(z, D, 0, 8);
    g_notify_test_ahead_ms += 3500;
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 7);
    for (int i = 0; i < 7; i++) assert(peer_wait(k + i) >= 0);
    g_notify_test_ahead_ms += 14000;                       /* (17.5 s without an answer, but the questions are open for 14 s) */
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 7);
    nt_notify_zones(z, D, 8, 1024 - 1);                    /* its list is full, and it is not known yet that it does not answer: the zones wait, and nothing is left out */
    assert(!notify_room(time(NULL)));
    nt_notify_zones(z, D, 4000, 1);
    assert(!notify_room(time(NULL)) && g_log_not_sent == 0);
    g_notify_test_ahead_ms += 2000;
    assert(notify_room(time(NULL)) && g_log_not_sent == 0);
    nt_notify_zones(z, D, 5000, 3);
    assert(g_log_not_sent == 1);                           /* 3 are not sent to it, and a line says so, once a minute */
    assert(notify_room(time(NULL)));
    /* it answers: nothing more is left out, and the zones wait for it */
    peer_serve(k + 1, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    for (int i = 0; i < 6000 && notify_tcp_in_flight() > 6; i++) usleep(1000);
    assert(!notify_room(time(NULL)));
    assert(notify_tcp_in_flight() == 48);

    /* all 48 are with zones that it leaves without an answer, and its list is full: that is no reason yet, for it answers a question */
    for (int i = 0; i < 47; i++) assert(peer_wait(k + 2 + i) >= 0);
    g_log_not_sent = 0;
    g_notify_test_ahead_ms += 30000;
    nt_notify_zones(z, D, 6000, 60);
    assert(notify_tcp_in_flight() == 51);
    assert(!notify_room(time(NULL)));                      /* (30 s without an answer: it is asked first) */
    nt_notify_zones(z, D, 6100, 1);
    assert(g_log_not_sent == 0);
    peer_serve(k + 2 + 48, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    for (int i = 0; i < 6000 && notify_tcp_in_flight() > 50; i++) usleep(1000);
    g_notify_test_ahead_ms += 14000;
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 50);                  /* (an answer now, 48 and more in flight) */
    g_notify_test_ahead_ms += 3500;
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 53 && !notify_room(time(NULL)) && g_log_not_sent == 0);      /* late again, and asked again */
    for (int i = 52; i < 55; i++) assert(peer_wait(k + i) >= 0);
    atomic_store(&g_broker_on, 0);                         /* four fail, and one of the new questions is among them: the two of before the answer do not count, nor one that was none */
    static const int gone[] = {2, 49, 51, 52};
    for (int i = 0; i < 4; i++) {
        assert(peer_wait(k + gone[i]) >= 0);
        close(atomic_load(&g_peer_fd[k + gone[i]]));
        atomic_store(&g_peer_fd[k + gone[i]], -2);
    }
    for (int i = 0; i < 6000 && notify_tcp_in_flight() > 49; i++) usleep(1000);
    assert(!notify_room(time(NULL)) && notify_tcp_in_flight() == 49);
    g_log_not_sent = 1;

    /* its peers go away again: three failures, one at a time.  What has waited for 10 minutes is given up, with the number in a line */
    atomic_store(&g_broker_on, 0);
    for (int i = k; i < atomic_load(&g_peer_n); i++) if (i != k + 1 && i != k + 2 + 48 && atomic_load(&g_peer_fd[i]) != -2 && peer_wait(i) >= 0) close(atomic_load(&g_peer_fd[i]));
    wait_idle();
    nt_fail(3);
    atomic_store(&g_broker_on, 0);
    assert(notify_room(time(NULL)));                       /* (it starts the next one) */
    wait_idle();
    atomic_store(&g_broker_on, 1);
    const int seen = atomic_load(&g_peer_n);
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 1 && g_log_not_sent == 1);
    notify_again_by(nt_again_later);
    notify_tcp_reload();                     /* a reload does not make it one that nobody knows: the others would wait for it again */
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 1 && notify_room(time(NULL)));
    g_notify_test_ahead_ms += 10 * 60 * 1000 + 1000;
    assert(peer_wait(seen) >= 0);
    atomic_store(&g_broker_on, 0);
    close(atomic_load(&g_peer_fd[seen]));
    wait_idle();
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 0 && g_log_not_sent == 2);
    atomic_store(&g_broker_on, 1);
    nt_teardown();

    /* 4096 wait in all: a quiet target gives its places in the lists to the others; without one the zones wait */
    peers_reset();
    static const char *const many[4] = {"192.0.2.61", "192.0.2.62", "192.0.2.63", "192.0.2.64"};
    z = nt_setup(many, 1, true, false, 0);
    for (int i = 0; i < 4; i++) nt_notify_zones(z, many[i], 0, 1028);
    g_notify_test_ahead_ms += 4000;
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 28 && notify_room(time(NULL)));
    nt_notify_zones(z, B, 0, 15);                          /* 4 * 1021 + 11 */
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, B, 15, 1);
    assert(!notify_room(time(NULL)));
    g_notify_test_ahead_ms += 16000;                       /* the four are quiet now */
    g_log_not_sent = 0;
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, C, 0, 5);                           /* 4 in flight, and one that takes the place of another's */
    assert(notify_room(time(NULL)) && g_log_not_sent == 1);
    /* all of it goes: failures, and 10 minutes */
    atomic_store(&g_broker_on, 0);
    for (int i = 0; i < atomic_load(&g_peer_n); i++) if (atomic_load(&g_peer_fd[i]) >= 0) close(atomic_load(&g_peer_fd[i]));
    wait_idle();
    nt_fail(4);
    g_notify_test_ahead_ms += 10 * 60 * 1000 + 1000;
    nt_fail(4);
    atomic_store(&g_broker_on, 1);
    assert(notify_tcp_in_flight() == 0 && notify_room(time(NULL)));
    const int before = atomic_load(&g_peer_n);
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 0 && atomic_load(&g_peer_n) == before);
    g_notify_test_ahead_ms = 0;
    nt_teardown();

    /* a new NOTIFY takes the place of the one of its zone that waits; after a reload all are made again: here without the key.  Zone 13 is gone, 12 can only be looked at later */
    peers_reset();
    static const char *const E = "192.0.2.54";
    z = nt_setup(&E, 1, true, true, 0);
    nt_notify_zones(z, E, 0, 10);
    z = nt_setup(&E, 1, true, false, 0);
    nt_notify_zones(z, E, 6, 1);
    nt_notify_zones(z, E, 9, 1);                           /* (the last of the list) */
    nt_notify_zones(z, E, 10, 1);
    for (int i = 0; i < 4; i++) peer_serve(i, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 7);
    for (int i = 4; i < 11; i++) {
        const int fd = peer_wait(i);
        uint8_t h[2 + DNS_HEADER_SIZE + 5];
        assert(fd >= 0 && recv(fd, h, sizeof(h), MSG_PEEK | MSG_WAITALL) == (ssize_t)sizeof(h));
        const int zone = atoi((const char *)h + 2 + DNS_HEADER_SIZE + 2);
        const bool is_signed = h[2 + 11] == 1;
        assert(zone >= 4 && zone <= 10 && is_signed == (zone != 6 && zone != 9 && zone != 10));
        peer_serve(i, is_signed ? PB_OK_SIGNED : PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    }
    wait_idle();
    notify_retransmit_due(time(NULL));

    peers_reset();
    g_notify_test_ahead_ms = 120000;                       /* (it is forgotten: 4 again) */
    notify_retransmit_due(time(NULL));
    z = nt_setup(&E, 1, true, true, 0);
    nt_notify_zones(z, E, 0, 20);
    assert(notify_tcp_in_flight() == 4);
    for (int i = 0; i < 4; i++) assert(peer_wait(i) >= 0);
    static const char *const both[] = {"192.0.2.54", "198.51.100.9"};
    g_again_z = z = nt_setup(both, 2, true, false, 0);
    nt_cfg.generation = 1;
    g_again_12 = 2;
    notify_again_by(nt_again);
    notify_tcp_reload();
    assert(notify_tcp_in_flight() == 4);
    nt_dgram_t dg[1];
    size_t dl[1];
    assert(nt_drain_ipc(dg, dl, 1) == 0);                  /* (the other target of these zones is not told again) */
    for (int i = 0; i < 4; i++) peer_serve(i, PB_OK_SIGNED, &nt_key, &nt_wrong, req, sizeof(req));
    wait_idle();
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 14);                  /* (zone 12: a second later, and the others do not wait for it) */
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 15);
    for (int i = 4; i < 19; i++) {
        const int fd = peer_wait(i);
        uint8_t h[2 + DNS_HEADER_SIZE + 5];
        assert(fd >= 0 && recv(fd, h, sizeof(h), MSG_PEEK | MSG_WAITALL) == (ssize_t)sizeof(h));
        const int zone = atoi((const char *)h + 2 + DNS_HEADER_SIZE + 2);
        assert(zone >= 4 && zone < 20 && zone != 13 && h[2 + 11] == 0);
        peer_serve(i, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
    }
    wait_idle();
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 0);
    g_notify_test_ahead_ms = 0;
    nt_teardown();
    nt_ipc_close();
    printf("  -> NOTIFY over TCP lists passed.\n");
}

/* L2: the list of NOTIFY destinations holds 64 addresses; a longer one leaves the others out and says so (it used to drop them without a
 * word, and those secondaries got no NOTIFY) */
bool notify_dropped_last_round(void);
static void test_notify_destination_cap(void) {
    printf("[TEST] NOTIFY: more than 64 destinations are cut at 64 and the cut is reported...\n");
    nt_ipc_open();
    {   /* 64 datagrams wait in the queue before the test reads them */
        int bufsz = 1 << 20;
        (void)setsockopt(g_notify_ipc[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
        (void)setsockopt(g_notify_ipc[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    }
    nt_drain_pending();
    static char names[70][24];
    const char *many[70];
    static notify_target_t big[70];
    static nt_dgram_t dg[80];
    static size_t dl[80];
    for (int i = 0; i < 70; i++) {
        snprintf(names[i], sizeof(names[i]), "198.51.100.%d", 1 + i);
        many[i] = names[i];
    }
    static const int totals[] = { 63, 64, 65, 70 };
    for (size_t k = 0; k < sizeof(totals) / sizeof(totals[0]); k++) {
        const int total = totals[k];
        peers_reset();
        zone_db_entry_t *z = nt_setup(many, 2, false, false, 0);
        memset(big, 0, sizeof(big));
        for (int i = 0; i < total; i++) { big[i].ip = names[i]; big[i].port = 53; big[i].via.way = PEER_PLAIN; }
        tzx(&nt_zone)->also_notify = big;
        tzx(&nt_zone)->also_notify_count = total;
        send_notify_to_all(z);
        int got = nt_drain_ipc(dg, dl, 80);
        if (got != (total < 64 ? total : 64)) fprintf(stderr, "destinations %d: %d datagrams\n", total, got);
        assert(got == (total < 64 ? total : 64));
        assert(notify_dropped_last_round() == (total > 64));
        nt_teardown();
        nt_drain_pending();
    }
    nt_ipc_close();
    printf("  -> NOTIFY destination cap passed.\n");
}

/* (R2-9, review of 2026-12-11 M1) g_notify_pending_count counts the used slots of the NOTIFY table exactly, also when the table (256) is full:
 * an extra NOTIFY is then made in a stack copy that is not in the table, and that copy must not take a slot off the count (it read the
 * uninitialised copy's `used` and could take the count to 0 or below; udp_one() then dropped every NOTIFY answer). The stack is filled
 * with 1 bytes first, so a read of the copy before it is set sees `used` true. The count also never goes below 0. */
static __attribute__((noinline)) void nt_poison_stack(void) {
    volatile unsigned char b[1 << 16];
    for (size_t i = 0; i < sizeof(b); i++) b[i] = 0x01;
}
static int nt_drain_count(void) {
    for (int r = 0; r < 50 && atomic_load(&g_notify_pending_count) != 0; r++) nt_drain_pending();
    return atomic_load(&g_notify_pending_count);
}
static void test_notify_pending_count_full_table(void) {
    printf("[TEST] NOTIFY: the pending count stays exact when the table is full...\n");
    nt_ipc_open();
    {
        int bufsz = 1 << 20;
        (void)setsockopt(g_notify_ipc[0], SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
        (void)setsockopt(g_notify_ipc[1], SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    }
    int c0 = nt_drain_count();
    if (c0 != 0) fprintf(stderr, "pending count before the test: %d\n", c0);
    assert(c0 == 0);
    static char names[64][24];
    const char *many[64];
    static notify_target_t big[64];
    static nt_dgram_t dg[80];
    static size_t dl[80];
    for (int i = 0; i < 64; i++) many[i] = names[i];
    zone_db_entry_t *z = NULL;
    for (int round = 0; round < 6; round++) {           /* 4 rounds of 64 fill the 256 slots; rounds 5 and 6 find the table full */
        for (int i = 0; i < 64; i++) snprintf(names[i], sizeof(names[i]), "10.%d.%d.1", 10 + round, 1 + i);
        z = nt_setup(many, 2, false, false, 3);
        memset(big, 0, sizeof(big));
        for (int i = 0; i < 64; i++) { big[i].ip = names[i]; big[i].port = 53; big[i].via.way = PEER_PLAIN; }
        tzx(&nt_zone)->also_notify = big;
        tzx(&nt_zone)->also_notify_count = 64;
        nt_poison_stack();
        send_notify_to_all(z);
        while (nt_drain_ipc(dg, dl, 80) > 0) {
        }
        int want = (round + 1) * 64 < 256 ? (round + 1) * 64 : 256;
        int got = atomic_load(&g_notify_pending_count);
        if (got != want) fprintf(stderr, "round %d: pending count %d, want %d\n", round + 1, got, want);
        assert(got == want);
        nt_teardown();
    }
    /* a count that is short (here: 100 with 256 used slots) is not taken below 0 when the 256 slots are freed: it ends at 0, not -156
     * (and not 100: the slots were freed) */
    atomic_store(&g_notify_pending_count, 100);
    int c1 = nt_drain_count();
    if (c1 != 0) fprintf(stderr, "pending count after the slots were freed: %d\n", c1);
    assert(c1 == 0);
    nt_ipc_close();
    printf("  -> NOTIFY pending count passed.\n");
}

/* ---- BIND compatibility, batch 7: serial-update-method (BIND 9.20 lib/dns/update.c dns_update_soaserial()), and max-records,
 * max-records-per-type, max-zone-ttl for an UPDATE (lib/ns/update.c: "reducing TTL to the configured max-zone-ttl", DNS_R_TOOMANYRECORDS) ---- */
static void test_serial_update_methods(void) {
    printf("[TEST] Dynamic Update: serial-update-method and the zone size limits...\n");
    setenv("TZ", "UTC", 1);
    tzset();
    /* increment: +1, skipping 0 (RFC 1982) */
    assert(update_next_serial(5, SUM_INCREMENT, 0) == 6);
    assert(update_next_serial(0xFFFFFFFFu, SUM_INCREMENT, 0) == 1);
    /* unixtime: the clock when it is ahead of the serial, else serial + 1 */
    assert(update_next_serial(5, SUM_UNIXTIME, 1700000000) == 1700000000u);
    assert(update_next_serial(1700000000u, SUM_UNIXTIME, 1700000000) == 1700000001u);
    assert(update_next_serial(1700000500u, SUM_UNIXTIME, 1700000000) == 1700000501u);
    assert(update_next_serial(0xFFFFFFFFu, SUM_UNIXTIME, 1700000000) == 1700000000u);   /* RFC 1982: 1.7e9 is "after" 0xFFFFFFFF */
    /* date: YYYYMMDD00 of the local date when that is ahead, else serial + 1 (the 99 serials of a day) */
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = 2026 - 1900; tmv.tm_mon = 9; tmv.tm_mday = 29; tmv.tm_hour = 12;
    time_t now = timegm(&tmv);
    assert(update_next_serial(2026102800u, SUM_DATE, now) == 2026102900u);
    assert(update_next_serial(2026102900u, SUM_DATE, now) == 2026102901u);
    assert(update_next_serial(2026102950u, SUM_DATE, now) == 2026102951u);
    assert(update_next_serial(5, SUM_DATE, now) == 2026102900u);
    assert(update_next_serial(2026110100u, SUM_DATE, now) == 2026110101u);   /* a serial already in the future */

    /* the whole pipeline: a hand-built configuration whose options write the three limits and the method */
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_sample_zone_arena(test_zone_slot(&entry, 0), "example.com.", "1000");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 1000, memory_order_release);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    view_config_t view_cfg;
    memset(&view_cfg, 0, sizeof(view_cfg));
    view_cfg.name = "default";
    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "example.com.";
    zcfg.type = "master";
    view_cfg.zones = &zcfg;
    cfg.views = &view_cfg;
    cfg.zv.set = ZV_MAX_RECORDS | ZV_MAX_ZONE_TTL | ZV_SERIAL_METHOD;
    cfg.zv.max_records = 2;
    cfg.zv.max_zone_ttl = 100;
    cfg.zv.serial_method = SUM_UNIXTIME;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    /* add <label>.example.com A 192.0.2.<last> with TTL ttl */
    #define ADD_A_PKT(pkt, off, label, last, ttl) do { \
        memset(pkt, 0, sizeof(pkt)); \
        pkt[0] = 0x12; pkt[1] = 0x34; pkt[2] = 0x28; pkt[5] = 1; pkt[9] = 1; \
        off = 12; \
        pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7; pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3; pkt[off++] = 0; \
        pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1; \
        pkt[off++] = (uint8_t)strlen(label); memcpy(&pkt[off], label, strlen(label)); off += strlen(label); \
        pkt[off++] = 7; memcpy(&pkt[off], "example", 7); off += 7; pkt[off++] = 3; memcpy(&pkt[off], "com", 3); off += 3; pkt[off++] = 0; \
        pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1; \
        pkt[off++] = (uint8_t)((ttl) >> 24); pkt[off++] = (uint8_t)((ttl) >> 16); pkt[off++] = (uint8_t)((ttl) >> 8); pkt[off++] = (uint8_t)(ttl); \
        pkt[off++] = 0; pkt[off++] = 4; pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = (last); \
    } while (0)

    uint8_t pkt[512];
    size_t off;
    /* 1. www A with TTL 300: the zone becomes 2 records, the TTL is cut to max-zone-ttl, the serial follows the clock (unixtime) */
    ADD_A_PKT(pkt, off, "www", 1, 300u);
    time_t before = time(NULL);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "k") == 0);
    uint32_t s = atomic_load_explicit(&entry.serial, memory_order_acquire);
    assert(s >= (uint32_t)before && s <= (uint32_t)time(NULL));
    zone_version_t *cur = atomic_load_explicit(&entry.rcu.active, memory_order_acquire);
    assert(cur->image && cur->image->n_rrs == 2);
    uint32_t id = zone_image_find_name(cur->image, "www.example.com.");
    assert(id != ZONE_IMAGE_NONE);
    uint32_t rr = zone_image_rrset_next(cur->image, id, 1, zone_image_name_first_rr(cur->image, id));
    assert(rr != ZONE_IMAGE_NONE && zone_image_rr_ttl(cur->image, rr) == 100);

    /* 2. a third record would break max-records 2: SERVFAIL, nothing applied */
    ADD_A_PKT(pkt, off, "mail", 2, 60u);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "k") == 2);
    assert(atomic_load_explicit(&entry.serial, memory_order_acquire) == s);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 2);

    /* 3. max-records-per-type 1: a second A at www is refused; max-types-per-name 1: a name with two types is refused */
    cfg.zv.set = ZV_MAX_PER_TYPE;
    cfg.zv.max_per_type = 1;
    cfg.zv.max_records = 0;
    ADD_A_PKT(pkt, off, "www", 3, 60u);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "k") == 2);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 2);
    cfg.zv.set = ZV_MAX_TYPES_PER_NAME;
    cfg.zv.max_types_per_name = 1;
    ADD_A_PKT(pkt, off, "ns1", 4, 60u);    /* a new name with one type: fine (the apex has SOA only in this sample zone) */
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "k") == 0);
    #undef ADD_A_PKT

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> serial-update-method and the zone size limits passed.\n");
}

/* ---- update-policy through handle_dynamic_update() (BIND 9.20 lib/ns/update.c: a change that no rule grants makes the whole UPDATE REFUSED;
 * deleting every RRset of a name checks each type found there, ssu_checkall()) ---- */
static size_t upd_rr_pkt(uint8_t *pkt, const char *label, uint16_t cls, uint16_t type, uint32_t ttl, const uint8_t *rdata, size_t rdlen) {
    memset(pkt, 0, 512);
    pkt[0] = 0x12; pkt[1] = 0x77; pkt[2] = 0x28; pkt[5] = 1; pkt[9] = 1;
    size_t off = 12;
    static const uint8_t zname[] = { 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0 };
    memcpy(&pkt[off], zname, sizeof(zname)); off += sizeof(zname);
    pkt[off++] = 0; pkt[off++] = 6; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = (uint8_t)strlen(label); memcpy(&pkt[off], label, strlen(label)); off += strlen(label);
    memcpy(&pkt[off], zname, sizeof(zname)); off += sizeof(zname);
    pkt[off++] = (uint8_t)(type >> 8); pkt[off++] = (uint8_t)type;
    pkt[off++] = (uint8_t)(cls >> 8); pkt[off++] = (uint8_t)cls;
    pkt[off++] = (uint8_t)(ttl >> 24); pkt[off++] = (uint8_t)(ttl >> 16); pkt[off++] = (uint8_t)(ttl >> 8); pkt[off++] = (uint8_t)ttl;
    pkt[off++] = (uint8_t)(rdlen >> 8); pkt[off++] = (uint8_t)rdlen;
    if (rdlen) { memcpy(&pkt[off], rdata, rdlen); off += rdlen; }
    return off;
}

static void test_update_policy_pipeline(void) {
    printf("[TEST] Dynamic Update: update-policy decides each change...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);
    init_sample_zone_arena(test_zone_slot(&entry, 0), "example.com.", "1000");
    atomic_store_explicit(&entry.rcu.active, &test_zone_slot(&entry, 0)->ver, memory_order_release);
    atomic_store_explicit(&entry.serial, 1000, memory_order_release);

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    view_config_t view_cfg;
    memset(&view_cfg, 0, sizeof(view_cfg));
    view_cfg.name = "default";
    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "example.com.";
    zcfg.type = "master";
    update_policy_t *pol = calloc(1, sizeof(*pol));
    tzx(&zcfg)->upd_policy = pol;
    view_cfg.zones = &zcfg;
    cfg.views = &view_cfg;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    /* grant upd zonesub A TXT; */
    pol->count = 1;
    pol->rules[0].grant = true;
    pol->rules[0].mtype = UPD_SUBDOMAIN;
    snprintf(pol->rules[0].identity, sizeof(pol->rules[0].identity), "upd");
    snprintf(pol->rules[0].name, sizeof(pol->rules[0].name), "example.com.");
    pol->rules[0].ntypes = 2;
    pol->rules[0].types[0] = 1;
    pol->rules[0].types[1] = 16;

    uint8_t pkt[512];
    static const uint8_t a_rdata[4] = { 192, 0, 2, 1 };
    static const uint8_t txt_rdata[2] = { 1, 'x' };
    size_t off = upd_rr_pkt(pkt, "www", 1, 1, 300, a_rdata, 4);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "other") == 5);                 /* the key is not the identity of a rule */
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 1);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 0);
    off = upd_rr_pkt(pkt, "www", 1, 16, 300, txt_rdata, 2);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 0);                   /* TXT is in the list */
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 3);
    static const uint8_t mx_rdata[3] = { 0, 10, 0 };
    off = upd_rr_pkt(pkt, "www", 1, 15, 300, mx_rdata, 3);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 5);                   /* MX is not */
    /* delete every RRset of www: A and TXT are allowed -> done */
    pol->rules[0].ntypes = 1;                                                                    /* now only A */
    off = upd_rr_pkt(pkt, "www", 255, 255, 0, NULL, 0);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 5);                   /* TXT at www is not granted: nothing is deleted */
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 3);
    pol->rules[0].ntypes = 2;
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 0);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire)->image->n_rrs == 1);
    /* deleting a name that has nothing: nothing to check */
    off = upd_rr_pkt(pkt, "nothing", 255, 255, 0, NULL, 0);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 0);
    /* an empty policy refuses everything */
    pol->count = 0;
    off = upd_rr_pkt(pkt, "www", 1, 1, 300, a_rdata, 4);
    assert(handle_dynamic_update(pkt, off, &entry, "127.0.0.1", "upd") == 5);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    free(pol);
    zone_arena_destroy(test_zone_slot(&entry, 0));
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    printf("  -> update-policy passed.\n");
}

#include "notify_tls_cases.h"

/* 0.8: the prescan of an UPDATE under an update-policy, against what applies it: random messages, good and broken ones, and each cut at every octet */
static uint32_t prescan_rnd(uint32_t n) {
    static uint32_t seed = 20261226;
    seed = seed * 1103515245u + 12345u;
    return (seed >> 16) % n;
}
/* A worker makes the prescan: no memory for it, whatever the message (hard rule 1).  FreeBSD says how much this thread has asked for so far */
#if defined(__FreeBSD__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#if defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer) && !__has_feature(memory_sanitizer)
#define COUNTS_MEMORY 1
#endif
#endif
#endif
#ifdef COUNTS_MEMORY
#include <malloc_np.h>
static uint64_t memory_asked_for(void) {
    uint64_t v = 0;
    size_t l = sizeof(v);
    assert(mallctl("thread.allocated", &v, &l, NULL, 0) == 0);
    return v;
}
#else
static uint64_t memory_asked_for(void) { return 0; }
#endif
static void prescan_without_memory(zone_db_entry_t *entry, const update_policy_t *pol) {
    enum { RRS = 1000 };
    static uint8_t m[65535];
    static const uint8_t head[] = { 0, 1, 5 << 3, 0, 0, 1, 0, 0, RRS >> 8, RRS & 255, 0, 0, 3, 'u', 'p', 'd', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 6, 0, 1 };
    for (int last = 0; last < 3; last++) {      /* 1,000 HTTPS, whose names are written out for the check (dns_rdata_message_form()), with a compressed one.  All good; the last one an A of one octet; a name in the second one that points at itself */
        size_t o = sizeof(head);
        memcpy(m, head, o);
        for (int i = 0; i < RRS; i++) {
            const uint8_t rr[] = { 1, 'a', 0xc0, 12, 0, (uint8_t)(last == 1 && i == RRS - 1 ? 1 : 65), 0, 1, 0, 0, 1, 44, 0, (uint8_t)(last == 1 && i == RRS - 1 ? 1 : 4), 0, 10, 0xc0, (uint8_t)(last == 2 && i == 1 ? sizeof(head) + 18 + 16 : 12) };
            const size_t n = last == 1 && i == RRS - 1 ? sizeof(rr) - 3 : sizeof(rr);
            memcpy(m + o, rr, n);
            o += n;
        }
        update_result_t res;
        const uint64_t before = memory_asked_for();
        const int rc = update_prescan(m, o, entry, pol, "other", &res);
        const uint64_t asked = memory_asked_for() - before;
        if (asked) fprintf(stderr, "  %llu octets asked for\n", (unsigned long long)asked);
        assert(asked == 0 && rc == (last ? 1 : 5));
        assert(prescan_compare(entry, pol, "other", m, o) == rc);
    }
}
static void test_update_prescan(void) {
    printf("[TEST] Dynamic Update: the prescan of the policy says what the update would...\n");
    static const char zone[] = "$ORIGIN upd.example.\n$TTL 300\n$LOCATION-TAG in 192.0.2.0/24\n@ IN SOA ns1 h 100 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\na IN A 192.0.2.30\n"
                               "both IN A 192.0.2.31\nboth IN TXT \"x\"\n$LOCATION in\ntag IN TXT \"in\"\n$LOCATION\ntag IN A 192.0.2.32\n";
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = UZ;
    entry.view_name = "default";
    zone_arena_t *const z = test_zone_slot(&entry, 0);
    upd_load_text(z, zone);
    atomic_store_explicit(&entry.rcu.active, &z->ver, memory_order_release);
    update_policy_t *const pol = calloc(1, sizeof(*pol));
    assert(pol);
    pol->count = 1;                        /* grant upd zonesub A; */
    pol->rules[0].grant = true;
    pol->rules[0].mtype = UPD_SUBDOMAIN;
    snprintf(pol->rules[0].identity, sizeof(pol->rules[0].identity), "upd");
    snprintf(pol->rules[0].name, sizeof(pol->rules[0].name), "%s", UZ);
    pol->rules[0].ntypes = 2;
    pol->rules[0].types[0] = 1;
    pol->rules[0].types[1] = 61701;        /* (a Delegation Type that makes no zone cut) */

    static const struct { const char *name; uint16_t type, cls; uint32_t ttl; const char *rd; uint16_t rdlen; int upd, other; } P[] = {       /* what the key `upd` is told, and one without a grant */
        { "a." UZ, 1, 1, 300, "\xc0\0\2\1", 4, 0, 5 }, { "a." UZ, 16, 1, 300, "\1x", 2, 5, 5 }, { "a." UZ, 1, 255, 0, "", 0, 0, 5 }, { "a." UZ, 1, 254, 0, "\xc0\0\2\1", 4, 0, 5 },
        { "a." UZ, 255, 255, 0, "", 0, 0, 5 }, { "both." UZ, 255, 255, 0, "", 0, 5, 5 }, { "tag." UZ, 255, 255, 0, "", 0, 0, 5 }, { "none." UZ, 255, 255, 0, "", 0, 0, 0 },
        { "a.other.", 1, 1, 300, "\xc0\0\2\1", 4, 10, 10 }, { "a." UZ, 255, 1, 300, "", 0, 1, 1 }, { "a." UZ, 255, 254, 0, "", 0, 1, 1 }, { "a." UZ, 1, 255, 5, "", 0, 1, 1 },
        { "a." UZ, 1, 255, 0, "x", 1, 1, 1 }, { "a." UZ, 1, 254, 5, "\xc0\0\2\1", 4, 1, 1 }, { "a." UZ, 1, 3, 0, "\xc0\0\2\1", 4, 1, 1 }, { "a." UZ, 1, 1, 300, "\xc0\0\2", 3, 0, 1 },
        { UZ, 61701, 1, 300, "", 0, 5, 5 }, { "*." UZ, 61701, 1, 300, "", 0, 5, 5 }, { "a." UZ, 61701, 1, 300, "", 0, 0, 5 }, { UZ, 61701, 255, 0, "", 0, 0, 5 },      /* one at the apex or a wildcard is refused before the policy is asked */
    };
    upd_msg_t m;
    for (size_t i = 0; i < sizeof(P) / sizeof(P[0]); i++) {
        upd_begin(&m);
        upd_rr(&m, false, P[i].name, P[i].type, P[i].cls, P[i].ttl, (const uint8_t *)P[i].rd, P[i].rdlen);
        const int u = prescan_compare(&entry, pol, "upd", m.b, m.len), o = prescan_compare(&entry, pol, "other", m.b, m.len);
        if (u != P[i].upd || o != P[i].other) fprintf(stderr, "  %zu %s type %u class %u: %d, %d; want %d, %d\n", i, P[i].name, P[i].type, P[i].cls, u, o, P[i].upd, P[i].other);
        assert(u == P[i].upd && o == P[i].other);
    }
    upd_begin(&m);                         /* a prerequisite that fails tells a key without a grant nothing */
    upd_rr(&m, true, "none." UZ, 255, 255, 0, NULL, 0);
    upd_rr(&m, false, "a." UZ, 1, 255, 0, NULL, 0);
    assert(prescan_compare(&entry, pol, "other", m.b, m.len) == 5 && prescan_compare(&entry, pol, "upd", m.b, m.len) == 0);

    prescan_without_memory(&entry, pol);

    static const char *const N[] = { UZ, "a." UZ, "both." UZ, "tag." UZ, "none." UZ, "ns1." UZ, "x.other.", ".", "*." UZ };
    static const uint16_t T[] = { 1, 1, 1, 16, 2, 6, 255, 255, 252, 41, 50, 0, 61440, 61701 }, C[] = { 1, 1, 255, 255, 254, 3 };
    static const uint8_t rd[] = { 1, 'x', 0, 2, 0, 0, 0, 0 };

    unsigned seen[16] = {0};
    for (int i = 0; i < 60000; i++) {
        upd_begin(&m);
        const size_t head = m.len;
        const int npre = prescan_rnd(4) == 0, nupd = 1 + (int)prescan_rnd(3);
        for (int k = 0; k < npre + nupd; k++) {
            const uint16_t t = T[prescan_rnd(14)], c = C[prescan_rnd(6)];
            upd_rr(&m, k < npre, N[prescan_rnd(9)], t, c, prescan_rnd(8) ? (c == 1 && k >= npre ? 300 : 0) : 7, rd, (uint16_t)(prescan_rnd(10) == 0 ? prescan_rnd(8) : c == 255 ? 0 : t == 1 ? 4 : t == 16 ? 2 : prescan_rnd(8)));
        }
        if (prescan_rnd(3) == 0) m.b[head + prescan_rnd((uint32_t)(m.len - head))] = (uint8_t)prescan_rnd(256);
        if (prescan_rnd(3) == 0) m.len = head + prescan_rnd((uint32_t)(m.len - head) + 1);
        const int r = prescan_compare(&entry, pol, prescan_rnd(3) ? "upd" : "other", m.b, m.len);
        assert(r >= 0 && r < 16);
        seen[r]++;
    }
    printf("  random messages: %u nothing against it, %u FORMERR, %u SERVFAIL, %u REFUSED, %u NOTZONE\n", seen[0], seen[1], seen[2], seen[5], seen[10]);
    assert(seen[0] > 1000 && seen[1] > 1000 && seen[5] > 1000 && seen[10] > 1000 && seen[0] + seen[1] + seen[2] + seen[5] + seen[10] == 60000);
    free(pol);
    test_entry_release(&entry);
}

int main(void) {
    printf("=== Starting Dynamic Update Engine Unit Tests ===\n");
    test_update_prescan();
    test_serial_update_methods();
    test_update_policy_pipeline();
    test_bump_soa_serial();
    test_process_update_sections_records();
    test_process_update_sections_apex_ns_protection();
    test_dynamic_update_prerequisites_and_error_paths();
    test_handle_dynamic_update_pipeline();
    test_handle_dynamic_update_drops_unencodable();
    test_update_multi_tsig_keys();
    test_update_soa_rules();
    test_update_cname_dname_rules();
    test_update_delete_rules();
    test_update_add_replace_rules();
    test_update_prescan_errors();
    test_update_prerequisite_rules();
    test_handle_dynamic_update_serial_rules();
    test_update_soa_several();
    test_update_replace_tagged();
    test_update_delete_tagged();
    test_update_dispatch_zone_section();
    test_update_tsig_matrix();
    test_send_notify_to_all_comprehensive();
    test_notify_zone_out_of_memory();
    test_notify_tcp_roundtrip();
    test_notify_tcp_flow();
    test_notify_destination_cap();
    test_notify_pending_count_full_table();
    test_notify_tcp_failures();
    test_notify_tcp_after_udp();
    test_notify_tcp_timeout_config();
    test_notify_tcp_busy();
    test_notify_tcp_share();
    test_notify_way();
    test_notify_tls();
    printf("=== All Dynamic Update Engine Unit Tests PASSED ===\n");
    return 0;
}


/* broker_connect_opts(): the TCP socket options are applied by the real broker only; the mock ignores them. */
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts) {
    (void)family; (void)addr_len;
    return mock_broker(type, addr, tcp_opts);
}

/* send_tcp_dns_message(): goes through mock_tcp_send() above (length prefix, then message) */
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) {
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
    if (mock_tcp_send(fd, prefix, 2) < 0) return -1;
    if (mock_tcp_send(fd, msg, len) < 0) return -1;
    return (ssize_t)len;
}
