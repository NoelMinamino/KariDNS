#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <signal.h>
#include "fi/kari_fi.h"
#include "dns_wire.h"
#include "dns_zone_parser.h"
#include "dns_axfr_ixfr.h"
#include "dns_dynamic_update.h"

#include <limits.h>
#include <arpa/inet.h>
#include "dns_server_internal.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "test_zone_slots.h"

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

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

server_config_t *acquire_config_snapshot(void) {
    return atomic_load_explicit(&g_config_db.active, memory_order_acquire);
}
void release_config_snapshot(server_config_t *snap) { (void)snap; }

int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len) {
    (void)family; (void)type; (void)addr; (void)addr_len; return -1;
}

static ssize_t mock_tcp_send(int fd, const uint8_t *buf, size_t len) {
    (void)fd; (void)buf; return len;
}

static uint8_t g_fi_msg[1024];       /* test_fi_axfr_install_failure_keeps_state(): the one message of the stream */
static size_t g_fi_msg_len;
static bool g_fi_msg_served;

int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out, uint16_t *msg_len_out) {
    (void)fd; (void)ctx;
    if (g_fi_msg_len == 0 || g_fi_msg_served) return -1;
    g_fi_msg_served = true;
    *msg_out = g_fi_msg;
    *msg_len_out = (uint16_t)g_fi_msg_len;
    return 1;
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

/* What the client got: messages, and the RCODE of the first one */
static int g_sent_n;
static uint8_t g_sent_rcode;
/* One transfer request: it counts once, as rejected exactly when the one message sent is an error answer, whose RCODE is the value returned.  Returns that RCODE */
static uint8_t fi_transfer(uint8_t *req, size_t len, const char *zone, zone_db_entry_t *entry, const struct sockaddr_storage *ca) {
    const uint64_t rejected = atomic_load(&g_xfr_out_total[0][XFR_OUT_REJECTED]), other = atomic_load(&g_xfr_out_total[0][XFR_OUT_DONE]) + atomic_load(&g_xfr_out_total[0][XFR_OUT_ABORTED]);
    g_sent_n = 0;
    const uint8_t rc = send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, zone, req, (uint16_t)len, NULL, entry, NULL, 0, ca, ca ? sizeof(struct sockaddr_in) : 0, NULL, false);
    assert(atomic_load(&g_xfr_out_total[0][XFR_OUT_REJECTED]) - rejected == (rc != 0));
    assert(atomic_load(&g_xfr_out_total[0][XFR_OUT_DONE]) + atomic_load(&g_xfr_out_total[0][XFR_OUT_ABORTED]) - other == (rc == 0));
    if (rc != 0) assert(g_sent_n == 1 && g_sent_rcode == rc);
    return rc;
}

static void test_fi_xfr_parsing(void) {
    uint8_t pkt[512];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[4] = 0x00; pkt[5] = 0x01; // QDCOUNT=1
    memcpy(pkt + 12, "\x07example\x03com\x00\x00\xFC\x00\x01", 17); // AXFR

    FI_SWEEP({
        zone_arena_t standby;
        memset(&standby, 0, sizeof(standby));
        standby.records_cap = 64;
        standby.records = calloc(standby.records_cap, sizeof(dns_record_t));

        zone_arena_t active;
        memset(&active, 0, sizeof(active));

        axfr_session_t session;
        memset(&session, 0, sizeof(session));

        parse_xfr_packet(pkt, 29, &standby, &active.ver, &session, "example.com.");
        zone_arena_destroy(&standby);
        zone_arena_destroy(&active);
    });
}

static void test_fi_soa_serial_bump(void) {
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    char zone_text[] = "example.com. 3600 IN SOA ns1.example.com. admin.example.com. 100 3600 1800 604800 86400\n";
    parse_zone_fast(zone_text, sizeof(zone_text) - 1, &arena, &ctx);
    build_zone_index(&arena, true);

    FI_SWEEP({
        bump_soa_serial_in_arena(&arena, "example.com.");
    });

    zone_arena_destroy(&arena);
}

static void test_fi_axfr_send_and_recv(void) {
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "fixfr.example.", .is_standalone_mode = true, .err_out = &err };
    char zone_text[] = "fixfr.example. 3600 IN SOA ns1.fixfr.example. admin.fixfr.example. 100 3600 1800 604800 86400\n"
                       "fixfr.example. 3600 IN NS ns1.fixfr.example.\n"
                       "ns1.fixfr.example. 300 IN A 192.0.2.1\n";
    parse_zone_fast(zone_text, sizeof(zone_text) - 1, &arena, &ctx);
    build_zone_index(&arena, true);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "fixfr.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    uint8_t req[256] = {0};
    req[0] = 0x12; req[1] = 0x34;
    req[4] = 0; req[5] = 1;
    size_t qoff = 12;
    qoff += write_uncompressed_name(req, qoff, sizeof(req), "fixfr.example.");
    req[qoff++] = 0; req[qoff++] = 252; // AXFR
    req[qoff++] = 0; req[qoff++] = 1;

    FI_SWEEP_KIND(FI_SEND, {
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "fixfr.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    });

    FI_SWEEP_KIND(FI_WRITE, {
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "fixfr.example.", req, qoff, NULL, &entry, NULL, 0, NULL, 0, NULL, false);
    });

    /* every allocation of the transfer fails in turn: the first one (the message buffer) is answered SERVFAIL + EDE 0 without a text (as the TCP dispatch
     * answers its own want of memory), the others end the transfer; nothing leaks or crashes */
    int servfail = 0;
    FI_SWEEP({
        const uint8_t rc = fi_transfer(req, qoff, "fixfr.example.", &entry, NULL);
        assert(rc == 0 || rc == 2);
        servfail += rc == 2;
    });
    assert(servfail == 1);

    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    zone_arena_destroy(&arena);
}

/* append one RR (owner, type, class IN, TTL 60, RDATA) to a message being built; returns the new offset */
static size_t fi_put_rr(uint8_t *p, size_t cap, size_t off, const char *owner, uint16_t type, const uint8_t *rd, uint16_t rdlen) {
    off += write_uncompressed_name(p, off, cap, owner);
    p[off++] = type >> 8; p[off++] = type & 0xFF; p[off++] = 0; p[off++] = 1;
    p[off++] = 0; p[off++] = 0; p[off++] = 0; p[off++] = 60;
    p[off++] = rdlen >> 8; p[off++] = rdlen & 0xFF;
    if (rdlen) memcpy(p + off, rd, rdlen);
    return off + rdlen;
}

/* A transfer that cannot be installed (an allocation fails while the version is built or published) leaves the zone as it was: the serial, the
 * SOA timers, next_check, expire_at and last_successful_transfer are the old ones.  Sweep every allocation of an AXFR-in: whenever handle_axfr_event()
 * does not return 1 the state must be the initial one, and when it returns 1 it must be the new one. */
static void test_fi_axfr_install_failure_keeps_state(void) {
    uint8_t soa_rd[128];
    size_t sl = 0;
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "ns1.fiinst.example.");
    sl += write_uncompressed_name(soa_rd, sl, sizeof(soa_rd), "admin.fiinst.example.");
    soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 0; soa_rd[sl++] = 200;                  /* serial 200 */
    static const uint32_t soa_t[4] = { 7200, 3600, 1209600, 300 };
    for (int k = 0; k < 4; k++) {
        soa_rd[sl++] = (uint8_t)(soa_t[k] >> 24); soa_rd[sl++] = (uint8_t)(soa_t[k] >> 16);
        soa_rd[sl++] = (uint8_t)(soa_t[k] >> 8); soa_rd[sl++] = (uint8_t)soa_t[k];
    }
    static const uint8_t a_rd[4] = { 192, 0, 2, 1 };
    memset(g_fi_msg, 0, sizeof(g_fi_msg));
    g_fi_msg[0] = 0x11; g_fi_msg[1] = 0x23; g_fi_msg[2] = 0x84;
    g_fi_msg[5] = 1; g_fi_msg[7] = 3;                                                          /* QDCOUNT 1, ANCOUNT 3: SOA, A, SOA */
    size_t off = 12;
    off += write_uncompressed_name(g_fi_msg, off, sizeof(g_fi_msg), "fiinst.example.");
    g_fi_msg[off++] = 0; g_fi_msg[off++] = 252; g_fi_msg[off++] = 0; g_fi_msg[off++] = 1;
    off = fi_put_rr(g_fi_msg, sizeof(g_fi_msg), off, "fiinst.example.", 6, soa_rd, (uint16_t)sl);
    off = fi_put_rr(g_fi_msg, sizeof(g_fi_msg), off, "www.fiinst.example.", 1, a_rd, 4);
    off = fi_put_rr(g_fi_msg, sizeof(g_fi_msg), off, "fiinst.example.", 6, soa_rd, (uint16_t)sl);
    g_fi_msg_len = off;

    unsigned failed = 0, installed = 0;
    FI_SWEEP({
        zone_db_entry_t entry;
        memset(&entry, 0, sizeof(entry));
        entry.domain = "fiinst.example.";
        entry.view_name = "default";
        pthread_mutex_init(&entry.writer_lock, NULL);
        pthread_mutex_init(&entry.ixfr_history.lock, NULL);
        atomic_store_explicit(&entry.rcu.active, &zone_version_empty, memory_order_release);
        entry.serial = 100; entry.refresh = 111; entry.retry = 222; entry.expire = 333;
        atomic_store(&entry.next_check, 777);
        atomic_store(&entry.expire_at, 888);
        atomic_store(&entry.last_successful_transfer, 999);

        g_fi_msg_served = false;
        tcp_stream_ctx_t stream_ctx;
        memset(&stream_ctx, 0, sizeof(stream_ctx));
        axfr_session_t session;
        memset(&session, 0, sizeof(session));
        session.query_id = 0x1123; session.query_type = 252;
        int rc = handle_axfr_event(peer_test_fd(-1), &entry, &stream_ctx, &session, NULL, NULL, 0);
        if (rc == 1) {
            installed++;
            assert(entry.serial == 200 && entry.refresh == 7200 && entry.retry == 3600 && entry.expire == 1209600);
            assert(atomic_load(&entry.last_successful_transfer) != 999);
        } else {
            failed++;
            assert(entry.serial == 100 && entry.refresh == 111 && entry.retry == 222 && entry.expire == 333);
            assert(atomic_load(&entry.next_check) == 777 && atomic_load(&entry.expire_at) == 888);
            assert(atomic_load(&entry.last_successful_transfer) == 999);
            assert(atomic_load(&entry.rcu.active) == &zone_version_empty);
        }
        test_entry_release(&entry);
        pthread_mutex_destroy(&entry.writer_lock);
        pthread_mutex_destroy(&entry.ixfr_history.lock);
    });
    g_fi_msg_len = 0;
    assert(failed > 0 && installed > 0);
}

/* R11: every allocation of the start section of an Extended AXFR (version 3) fails in turn: the copies of the configuration (the settings text,
 * the tag definitions the zone's RRs use), the extended attributes, the message buffer.  The request is answered SERVFAIL or the transfer ended, nothing leaks, and the
 * version's pin is given back every time. */
static void test_fi_axfr_start_section_copies(void) {
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    assert(cfg && parse_named_conf("options { location-tags { tag \"lt-a\" { 192.0.2.0/24; }; }; ecs-trusted-resolvers { 192.0.2.50; }; };\n"
                                   "zone \"fiv3.example\" { type master; file \"fiv3.zone\"; additional-from-auth no; };\n", cfg) == 0);
    server_config_t *cfg0 = atomic_load(&g_config_db.active);
    atomic_store(&g_config_db.active, cfg);

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "fiv3.example.", .is_standalone_mode = true, .err_out = &err };
    char zone_text[] = "fiv3.example. 3600 IN SOA ns1.fiv3.example. admin.fiv3.example. 100 3600 1800 604800 86400\n"
                       "fiv3.example. 3600 IN NS ns1.fiv3.example.\n"
                       "ns1.fiv3.example. 300 IN A 192.0.2.1\n"
                       "$LOCATION lt-a\nloc.fiv3.example. 60 IN A 192.0.2.30\n$LOCATION\n";
    assert(parse_zone_fast(zone_text, sizeof(zone_text) - 1, &arena, &ctx) >= 0);
    assert(build_zone_index(&arena, true) == 0);
    arena.image = zone_image_freeze(&arena, "fiv3.example.");
    assert(arena.image != NULL);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "fiv3.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    pthread_mutex_init(&entry.writer_lock, NULL);
    pthread_mutex_init(&entry.ixfr_history.lock, NULL);

    /* AXFR with the KariDNS extension, version 3 (Option 65153: the version and the FNV-1a hash of the zone name) */
    uint8_t req[256] = {0};
    req[0] = 0x12; req[1] = 0x35;
    req[5] = 1;
    size_t q = 12;
    q += write_uncompressed_name(req, q, sizeof(req), "fiv3.example.");
    req[q++] = 0; req[q++] = 252; req[q++] = 0; req[q++] = 1;
    req[11] = 1;
    req[q++] = 0; req[q++] = 0; req[q++] = 41; req[q++] = 0x10; req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 0; req[q++] = 0;
    uint32_t h = calc_fnv1a_str("fiv3.example.");
    req[q++] = 0; req[q++] = 9;
    req[q++] = 0xFE; req[q++] = 0x81; req[q++] = 0; req[q++] = 5; req[q++] = 3;
    req[q++] = (uint8_t)(h >> 24); req[q++] = (uint8_t)(h >> 16); req[q++] = (uint8_t)(h >> 8); req[q++] = (uint8_t)h;
    struct sockaddr_storage ca;
    memset(&ca, 0, sizeof(ca));
    ((struct sockaddr_in *)&ca)->sin_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.5", &((struct sockaddr_in *)&ca)->sin_addr);

    int servfail = 0;                    /* the message buffer, and each copy of the start section: nothing was sent yet, so the client is told */
    FI_SWEEP({
        const uint8_t rc = fi_transfer(req, q, "fiv3.example.", &entry, &ca);
        assert(rc == 0 || rc == 2);
        servfail += rc == 2;
        assert(atomic_load(&arena.ver.xfr_refs) == 0);
    });
    assert(servfail >= 4);
    /* version 2: the configuration's trusted resolvers are copied instead (version 3 carries them in the settings) */
    req[q - 5] = 2;
    FI_SWEEP({
        send_axfr_response(&(xfr_out_t){ .transport = XFR_OVER_TCP, .fd = 1 }, "fiv3.example.", req, (uint16_t)q, NULL, &entry, NULL, 0, &ca, sizeof(struct sockaddr_in), NULL, false);
        assert(atomic_load(&arena.ver.xfr_refs) == 0);
    });

    atomic_store(&g_config_db.active, cfg0);
    free_server_config_fields(cfg);
    free(cfg);
    pthread_mutex_destroy(&entry.writer_lock);
    pthread_mutex_destroy(&entry.ixfr_history.lock);
    zone_arena_destroy(&arena);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    printf("[*] Running test_fi_xfr...\n");
    test_fi_xfr_parsing();
    test_fi_soa_serial_bump();
    test_fi_axfr_send_and_recv();
    test_fi_axfr_start_section_copies();
    test_fi_axfr_install_failure_keeps_state();
    printf("[+] test_fi_xfr passed successfully.\n");
    return 0;
}

/* broker_connect_opts(): the TCP socket options are applied by the real broker only; the mock ignores them. */
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts) {
    (void)tcp_opts;
    return broker_connect(family, type, addr, addr_len);
}

/* send_tcp_dns_message(): goes through mock_tcp_send() above (length prefix, then message) */
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) {
    if (g_sent_n++ == 0) g_sent_rcode = msg[3] & 0x0F;
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
    if (mock_tcp_send(fd, prefix, 2) < 0) return -1;
    if (mock_tcp_send(fd, msg, len) < 0) return -1;
    return (ssize_t)len;
}
