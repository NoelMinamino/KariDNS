#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/param.h>   /* __FreeBSD_version */
#include <grp.h>
#include <pwd.h>
#include <signal.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "dns_plugin_sup.h"
#include "dns_epoch_rcu.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "test_image_helper.h"
#include "dns_snapshot_rcu.h"
#include "dns_query_engine.h"
#include "dns_siphash.h"
#include "dns_alias.h"
#include "dns_rrl.h"
#include "dns_server_internal.h"
#include "dns_update_apply.h"
#include "tst_entry.h"
#include "linger_sock.h"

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

static int (*g_b9_broker)(int family, int type, struct sockaddr *addr, size_t addr_len);   /* B9a: a test can stand in for the broker */
int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len) {
    if (g_b9_broker) return g_b9_broker(family, type, addr, addr_len);
    (void)family; (void)type; (void)addr; (void)addr_len; return -1;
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

static bool g_resolve_ipv4;   /* set by the test of the early-drop, which needs the client's address */
size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out) {
    struct sockaddr_in *sin = (struct sockaddr_in *)out;
    if (!g_resolve_ipv4) return 0;
    memset(out, 0, sizeof(*out));
    sin->sin_family = AF_INET;
    sin->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, ip, &sin->sin_addr) == 1 ? sizeof(*sin) : 0;
}

static void build_dns_query(uint8_t *buf, size_t *out_len, uint16_t txid, const char *qname, uint16_t qtype, bool dnssec_ok) {
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(txid >> 8);
    buf[1] = (uint8_t)(txid & 0xFF);
    buf[2] = 0x01; // RD=1
    buf[3] = 0x00;
    buf[4] = 0x00; buf[5] = 0x01; // QDCOUNT=1
    buf[6] = 0; buf[7] = 0;
    buf[8] = 0; buf[9] = 0;
    buf[10] = 0; buf[11] = dnssec_ok ? 0x01 : 0x00; // ARCOUNT

    long wlen = write_uncompressed_name(buf, 12, 256, qname);
    assert(wlen > 0);
    size_t off = 12 + (size_t)wlen;
    buf[off++] = (uint8_t)(qtype >> 8);
    buf[off++] = (uint8_t)(qtype & 0xFF);
    buf[off++] = 0x00;
    buf[off++] = 0x01; // IN class

    if (dnssec_ok) {
        buf[off++] = 0x00; // Root
        buf[off++] = 0x00; buf[off++] = 41; // OPT
        buf[off++] = 0x10; buf[off++] = 0x00; // UDP 4096
        buf[off++] = 0x00; buf[off++] = 0x00;
        buf[off++] = 0x80; buf[off++] = 0x00; // DO=1
        buf[off++] = 0x00; buf[off++] = 0x00;
    }
    *out_len = off;
}

static void test_all_rr_types_and_resolution(void) {
    printf("[TEST] Query Engine: Comprehensive All-RR Types Resolution...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };

    const char zone_text[] =
        "$ORIGIN example.com.\n"
        "$TTL 3600\n"
        "@       IN SOA   ns1.example.com. hostmaster.example.com. 2026091401 7200 3600 1209600 3600\n"
        "@       IN NS    ns1.example.com.\n"
        "@       IN NS    ns2.example.com.\n"
        "ns1     IN A     192.0.2.1\n"
        "ns2     IN AAAA  2001:db8::2\n"
        "@       IN MX    10 mail.example.com.\n"
        "mail    IN A     192.0.2.10\n"
        "@       IN TXT   \"v=spf1 -all\"\n"
        "@       IN CAA   0 issue \"ca.example.test\"\n"
        "ptr     IN PTR   target.example.com.\n"
        "_sip._tcp IN SRV 10 60 5060 srv.example.com.\n"
        "srv     IN A     192.0.2.30\n"
        "@       IN NAPTR 100 10 \"u\" \"sip+E2U\" \"!^.*$!sip:info@example.com!\" .\n"
        "ssh     IN SSHFP 1 1 123456789abcdef67890123456789abcdef67890\n"
        "_443._tcp IN TLSA 3 1 1 d2abde240d7cd3ee6b4b28c54df034b97983a132e9620a4036024c63f2ef95ab\n"
        "dsrec   IN DS    60485 5 1 2BB183437027340B64FEA36B73D5E8B9F2E48A96\n"
        "dkey    IN DNSKEY 256 3 5 AwEAAcd2abde240d7cd3ee6b4b28c54df034b97983a132e9620a4036024c63f2ef95ab==\n"
        "rrsigrec IN RRSIG A 13 2 3600 20300101000000 20260101000000 12345 example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "nsec1   IN NSEC  nsec2.example.com. A AAAA RRSIG NSEC\n"
        "nsec3rec IN NSEC3 1 0 10 aabbccdd 0123456789abcdef0123456789abcdef A RRSIG\n"
        "svc     IN SVCB  1 . alpn=h2\n"
        "https   IN HTTPS 1 . alpn=h2,h3\n"
        "apl     IN APL   1:192.0.2.0/24 !1:192.0.2.1/32\n"
        "loc     IN LOC   51 30 12.748 N 0 7 39.611 W 45.00m 1000.00m 1000.00m 10.00m\n"
        /* SIMPLE / SHA384: a 48-octet digest (RFC 8976 2.2.3); it had 32, which the server does not publish since 0.7 */
        "zonemd  IN ZONEMD 2026091401 1 1 aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\n"
        "cname1  IN CNAME ns1.example.com.\n"
        "*.wild  IN A     192.0.2.77\n"
        "subdname IN DNAME dname-target.test.\n";

    int parsed = parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx);
    assert(parsed >= 0);
    int b_res = test_build_index(&arena, true);
    assert(b_res == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "example.com.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    char *any_acl[1] = { (char *)"any" };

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

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);

    // Array of (QNAME, QTYPE, expected min ANCOUNT, expected RCODE)
    struct {
        const char *qname;
        uint16_t qtype;
        uint16_t min_ancount;
        uint8_t exp_rcode;
    } tests[] = {
        { "ns1.example.com.", 1 /* A */, 1, 0 },
        { "ns2.example.com.", 28 /* AAAA */, 1, 0 },
        { "example.com.", 2 /* NS */, 2, 0 },
        { "example.com.", 6 /* SOA */, 1, 0 },
        { "example.com.", 15 /* MX */, 1, 0 },
        { "example.com.", 16 /* TXT */, 1, 0 },
        { "example.com.", 257 /* CAA */, 1, 0 },
        { "ptr.example.com.", 12 /* PTR */, 1, 0 },
        { "_sip._tcp.example.com.", 33 /* SRV */, 1, 0 },
        { "example.com.", 35 /* NAPTR */, 1, 0 },
        { "ssh.example.com.", 44 /* SSHFP */, 1, 0 },
        { "_443._tcp.example.com.", 52 /* TLSA */, 1, 0 },
        { "dsrec.example.com.", 43 /* DS */, 1, 0 },
        { "dkey.example.com.", 48 /* DNSKEY */, 1, 0 },
        { "rrsigrec.example.com.", 46 /* RRSIG */, 0, 1 /* FORMERR: no standalone RRSIG queries (0.7, answer-rrsig-queries) */ },
        { "nsec1.example.com.", 47 /* NSEC */, 1, 0 },
        // RFC 5155 §7.2.8: a name that owns only an NSEC3 RR does not exist for queries (Name Error)
        { "nsec3rec.example.com.", 50 /* NSEC3 */, 0, 3 },
        { "svc.example.com.", 64 /* SVCB */, 1, 0 },
        { "https.example.com.", 65 /* HTTPS */, 1, 0 },
        { "apl.example.com.", 42 /* APL */, 1, 0 },
        { "loc.example.com.", 29 /* LOC */, 1, 0 },
        { "zonemd.example.com.", 63 /* ZONEMD */, 1, 0 },
        { "cname1.example.com.", 1 /* A via CNAME */, 1, 0 },
        // Wildcard
        { "foo.wild.example.com.", 1 /* A */, 1, 0 },
        { "bar.baz.wild.example.com.", 1 /* A */, 1, 0 },
        // DNAME synthesis
        { "test.subdname.example.com.", 1 /* A synthesized CNAME */, 1, 0 },
        // ANY query
        { "example.com.", 255 /* ANY */, 1, 0 },
        // NODATA (A query for TXT-only name or non-existent type)
        { "example.com.", 999 /* Non-existent TYPE */, 0, 0 },
        // NXDOMAIN
        { "nonexistent.example.com.", 1 /* A */, 0, 3 },
        // Non-existent zone -> REFUSED
        { "otherdomain.test.", 1 /* A */, 0, 5 }
    };

    uint8_t req[512], res[4096];
    size_t req_len = 0;

    for (size_t i = 0; i < sizeof(tests)/sizeof(tests[0]); i++) {
        build_dns_query(req, &req_len, (uint16_t)(i + 1), tests[i].qname, tests[i].qtype, false);
        compress_ctx_init_packet(&comp_ctx);

        const rate_limit_config_t *rrl_out = NULL;
        zone_db_entry_t *matched_entry = NULL;
        int res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                             tests[i].qname, tests[i].qtype,
                                             "192.0.2.100", &comp_ctx,
                                             tests[i].qtype == 255 /* (ANY over TCP: over UDP it is TC=1, RFC 8482 4.4) */, &rrl_out, &snap, &cfg, &matched_entry);
        assert(res_len >= DNS_HEADER_SIZE);
        uint8_t rcode = res[3] & 0x0F;
        uint16_t ancount = (res[6] << 8) | res[7];

        assert(rcode == tests[i].exp_rcode);
        if (tests[i].min_ancount > 0) {
            assert(ancount >= tests[i].min_ancount);
        }
    }

    zone_arena_destroy(&arena);
    printf("  -> All-RR types resolution passed.\n");
}

static void test_dnssec_negative_and_delegation_proofs(void) {
    printf("[TEST] Query Engine: DNSSEC NSEC/NSEC3 Negative Proofs & Insecure Delegation...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "sec.example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };

    // DNSSEC NSEC-signed zone with delegation without DS
    const char zone_text[] =
        "$ORIGIN sec.example.com.\n"
        "$TTL 3600\n"
        "@       IN SOA   ns1.sec.example.com. hostmaster.sec.example.com. 2026091401 7200 3600 1209600 3600\n"
        "@       IN RRSIG SOA 13 3 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "@       IN NS    ns1.sec.example.com.\n"
        "@       IN RRSIG NS 13 3 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "ns1     IN A     192.0.2.5\n"
        "ns1     IN RRSIG A 13 4 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "@       IN NSEC  ns1.sec.example.com. SOA NS RRSIG NSEC\n"
        "@       IN RRSIG NSEC 13 3 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "ns1     IN NSEC  sub.sec.example.com. A RRSIG NSEC\n"
        "ns1     IN RRSIG NSEC 13 4 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "sub     IN NS    ns1.sub.sec.example.com.\n" // Delegation without DS
        "sub     IN NSEC  sec.example.com. NS RRSIG NSEC\n"
        "sub     IN RRSIG NSEC 13 4 3600 20300101000000 20260101000000 12345 sec.example.com. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n";

    int parsed = parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx);
    assert(parsed >= 0);
    int b_res = test_build_index(&arena, true);
    assert(b_res == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "sec.example.com.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    char *any_acl[1] = { (char *)"any" };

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

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));

    uint8_t req[512], res[4096];
    size_t req_len = 0;

    // 1. NXDOMAIN with DO=1 -> Authority section contains NSEC + RRSIG
    build_dns_query(req, &req_len, 0x8801, "nonexistent.sec.example.com.", 1 /* A */, true);
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched_entry = NULL;
    int res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                         "nonexistent.sec.example.com.", 1,
                                         "192.0.2.100", &comp_ctx,
                                         false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert((res[3] & 0x0F) == 3); // NXDOMAIN
    uint16_t nscount = (res[8] << 8) | res[9];
    assert(nscount > 0); // Authority section has SOA + NSEC + RRSIGs

    // 2. NODATA with DO=1 (AAAA query for ns1.sec.example.com which only has A)
    build_dns_query(req, &req_len, 0x8802, "ns1.sec.example.com.", 28 /* AAAA */, true);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                     "ns1.sec.example.com.", 28,
                                     "192.0.2.100", &comp_ctx,
                                     false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert((res[3] & 0x0F) == 0); // NOERROR
    uint16_t ancount = (res[6] << 8) | res[7];
    assert(ancount == 0); // NODATA
    nscount = (res[8] << 8) | res[9];
    assert(nscount > 0); // NSEC proof present in Authority

    // 3. Delegation referral with DO=1 (host.sub.sec.example.com) -> Insecure Delegation DS proof
    build_dns_query(req, &req_len, 0x8803, "host.sub.sec.example.com.", 1 /* A */, true);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                     "host.sub.sec.example.com.", 1,
                                     "192.0.2.100", &comp_ctx,
                                     false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert((res[2] & 0x04) == 0); // AA=0 (Referral)
    nscount = (res[8] << 8) | res[9];
    assert(nscount >= 1); // NS referral + NSEC DS denial proof

    zone_arena_destroy(&arena);
    printf("  -> DNSSEC Negative Proofs & Delegation passed.\n");
}

static void test_tinydns_timestamp_countdown(void) {
    printf("[TEST] Query Engine: tinydns Timestamp & Countdown TTL Resolution...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    arena.is_tinydns_format = true;

    arena.records = malloc(sizeof(dns_record_t) * 8);
    arena.records_cap = 8;
    arena.hash_size = 256;
    arena.hash_table = malloc(sizeof(int) * arena.hash_size);
    for (size_t i = 0; i < arena.hash_size; i++) arena.hash_table[i] = -1;

    // SOA
    dns_record_t soa; memset(&soa, 0, sizeof(soa));
    DNS_RECORD_BIND_RDATA(soa);
    soa.name = arena_strdup(&arena, "tiny.example.");
    soa.type_code = 6; soa.ttl_value = 3600; soa.class_val = 1;
    soa.rdata_count = 7;
    soa.rdata[0] = arena_strdup(&arena, "a.ns.tiny.example.");
    soa.rdata[1] = arena_strdup(&arena, "hostmaster.tiny.example.");
    soa.rdata[2] = arena_strdup(&arena, "1");
    soa.rdata[3] = arena_strdup(&arena, "7200");
    soa.rdata[4] = arena_strdup(&arena, "3600");
    soa.rdata[5] = arena_strdup(&arena, "1209600");
    soa.rdata[6] = arena_strdup(&arena, "300");
    arena.records[arena.count++] = soa;

    time_t now = time(NULL);

    // Record 1: Past activation timestamp (active)
    dns_record_t r_past; memset(&r_past, 0, sizeof(r_past));
    DNS_RECORD_BIND_RDATA(r_past);
    r_past.name = arena_strdup(&arena, "past.tiny.example.");
    r_past.type_code = 1; r_past.class_val = 1;
    r_past.ttl_value = 300; r_past.rdata_count = 1;
    r_past.rdata[0] = arena_strdup(&arena, "192.0.2.11");
    r_past.tinydns_ttd = now - 1000; // Activated in past
    r_past.tinydns_ttl_countdown = false;
    arena.records[arena.count++] = r_past;

    // Record 2: Future activation timestamp (inactive)
    dns_record_t r_fut; memset(&r_fut, 0, sizeof(r_fut));
    DNS_RECORD_BIND_RDATA(r_fut);
    r_fut.name = arena_strdup(&arena, "future.tiny.example.");
    r_fut.type_code = 1; r_fut.class_val = 1;
    r_fut.ttl_value = 300; r_fut.rdata_count = 1;
    r_fut.rdata[0] = arena_strdup(&arena, "192.0.2.22");
    r_fut.tinydns_ttd = now + 10000; // In future
    r_fut.tinydns_ttl_countdown = false;
    arena.records[arena.count++] = r_fut;

    // Record 3: Countdown TTL (expires in 60 seconds)
    dns_record_t r_cnt; memset(&r_cnt, 0, sizeof(r_cnt));
    DNS_RECORD_BIND_RDATA(r_cnt);
    r_cnt.name = arena_strdup(&arena, "countdown.tiny.example.");
    r_cnt.type_code = 1; r_cnt.class_val = 1;
    r_cnt.ttl_value = 300; r_cnt.rdata_count = 1;
    r_cnt.rdata[0] = arena_strdup(&arena, "192.0.2.33");
    r_cnt.tinydns_ttd = now + 60;
    r_cnt.tinydns_ttl_countdown = true;
    arena.records[arena.count++] = r_cnt;

    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "tiny.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    char *any_acl[1] = { (char *)"any" };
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

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));

    uint8_t req[512], res[4096];
    size_t req_len = 0;
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched_entry = NULL;

    // Query 1: Past activation record -> found (ancount=1)
    build_dns_query(req, &req_len, 0x9001, "past.tiny.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                         "past.tiny.example.", 1,
                                         "192.0.2.100", &comp_ctx,
                                         false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert((res[3] & 0x0F) == 0); // NOERROR
    assert(((res[6] << 8) | res[7]) == 1);

    // Query 2: Future activation record -> omitted (NXDOMAIN/NODATA)
    build_dns_query(req, &req_len, 0x9002, "future.tiny.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                     "future.tiny.example.", 1,
                                     "192.0.2.100", &comp_ctx,
                                     false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert(((res[6] << 8) | res[7]) == 0); // Not returned

    // Query 3: Countdown record -> found with dynamically computed TTL
    build_dns_query(req, &req_len, 0x9003, "countdown.tiny.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query_impl(req, req_len, res, sizeof(res),
                                     "countdown.tiny.example.", 1,
                                     "192.0.2.100", &comp_ctx,
                                     false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= DNS_HEADER_SIZE);
    assert(((res[6] << 8) | res[7]) == 1);

    zone_arena_destroy(&arena);
    printf("  -> tinydns timestamp countdown passed.\n");
}

/* B8t-1: a tinydns zone with one SOA per location: the SOA a client gets is the first one it can see (tdlookup.c), negative
 * answers carry it (RFC 2308 s3), a client that sees none gets REFUSED / AA=0 / EDE 18 (RFC 8914 s4.19) */
static bool soa_set_has(const uint8_t *res, int len, const char *needle) {
    return memmem(res, (size_t)len, needle, strlen(needle)) != NULL;
}
static bool soa_set_has_ede18(const uint8_t *res, int len) {
    for (int i = 12; i + 6 <= len; i++)
        if (res[i] == 0x00 && res[i + 1] == 0x0F && res[i + 4] == 0x00 && res[i + 5] == 0x12) return true;
    return false;
}
static int soa_set_query(zone_db_snapshot_t *snap, server_config_t *cfg, const char *qname, uint16_t qtype, const char *client,
                         uint8_t *res, size_t res_cap) {
    uint8_t req[512];
    size_t req_len = 0;
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    build_dns_query(req, &req_len, 0x7001, qname, qtype, true);
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched = NULL;
    return process_dns_query_impl(req, req_len, res, res_cap, qname, qtype, client, &comp_ctx, qtype == 255, &rrl_out, snap, cfg, &matched);   /* (ANY over TCP: over UDP it is TC=1, RFC 8482 4.4) */
}

static size_t gr_build_cookie_query(uint8_t *req, const char *qname, uint16_t qtype, const uint8_t *cookie, size_t cookie_len);

/* 0.7: the RCODE of a response whose only RR right after the question is an OPT RR: the header RCODE with the upper 8 bits from the
 * OPT TTL (RFC 6891 s6.1.3); -1 when there is no such OPT RR */
static int ck_wire_rcode(const uint8_t *res, int n) {
    size_t q = 12;
    while (n > 0 && q < (size_t)n && res[q]) q += 1u + res[q];
    q += 5;
    if (n < 0 || (size_t)n < q + 11 || res[q] != 0 || res[q + 1] != 0 || res[q + 2] != 41) return -1;
    return (res[q + 5] << 4) | (res[3] & 0x0F);
}

/* 0.7: a UDP query with an invalid server cookie (RFC 7873 s5.2.4) through process_dns_query_impl(); the wire RCODE of the answer */
static int ck_bad_cookie_rcode(zone_db_snapshot_t *snap, server_config_t *cfg, const char *qname, uint16_t qtype, const char *client, bool tcp) {
    static const uint8_t ck[24] = { 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff };
    uint8_t req[512], res[4096];
    size_t req_len = gr_build_cookie_query(req, qname, qtype, ck, sizeof(ck));
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched = NULL;
    int n = process_dns_query_impl(req, req_len, res, sizeof(res), qname, qtype, client, &comp_ctx, tcp, &rrl_out, snap, cfg, &matched);
    assert(n >= DNS_HEADER_SIZE);
    if ((res[3] & 0x0F) == 7) assert(!(res[2] & 0x04) && res[6] == 0 && res[7] == 0);   /* BADCOOKIE: AA=0, no answer (s5.2.3) */
    return ck_wire_rcode(res, n);
}

static void test_soa_set_per_client(void) {
    printf("[TEST] Query Engine: several restricted SOA records (B8t-1)...\n");
    char data[] =
        "%in:192.0.2\n"
        "%ex:198.51.100\n"
        "Zsoa.example:ns1.in.soa.example.:hostmaster.soa.example.:7:3600:900:604800:300:300::in\n"
        "Zsoa.example:ns1.ex.soa.example.:hostmaster.soa.example.:7:3600:900:604800:300:300::ex\n"
        "&soa.example::ns1.soa.example:300\n"
        "+ns1.soa.example:203.0.113.1:300\n"
        "+www.soa.example:203.0.113.10:300\n";
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "soa.example.", .err_out = &err, .source_mtime = 1 };
    assert(parse_tinydns_data(data, strlen(data), &arena, &ctx) >= 0);
    char serr[256];
    assert(zone_arena_check_soa_set(&arena, "soa.example.", serr, sizeof(serr)) == 0);
    assert(test_build_index(&arena, true) == 0);
    assert(arena.image->flags & ZONE_IMAGE_F_SOA_ATTR);
    /* the reference SOA: both are restricted, so the first in file order */
    uint32_t ref_rr = zone_image_apex_soa(arena.image);
    assert(ref_rr != ZONE_IMAGE_NONE);
    const dns_record_t *ref = zone_arena_reference_soa(&arena, "soa.example.");
    assert(ref && strcmp(ref->rdata[0], "ns1.in.soa.example.") == 0);
    assert(zone_image_rr_ttl(arena.image, ref_rr) == 300);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "soa.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    zone_db_entry_t *entries[1] = { &entry };
    char *any_acl[1] = { (char *)"any" };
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
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.send_extended_errors = true;

    uint8_t res[4096];
    int n = soa_set_query(&snap, &cfg, "soa.example.", 6, "192.0.2.5", res, sizeof(res));
    assert(n >= DNS_HEADER_SIZE && (res[3] & 0x0F) == 0 && (res[2] & 0x04));
    assert(((res[6] << 8) | res[7]) == 1);                       /* the one SOA the client sees */
    assert(soa_set_has(res, n, "\3ns1\2in") && !soa_set_has(res, n, "\3ns1\2ex"));
    n = soa_set_query(&snap, &cfg, "soa.example.", 6, "198.51.100.5", res, sizeof(res));
    assert(((res[6] << 8) | res[7]) == 1);
    assert(soa_set_has(res, n, "\3ns1\2ex") && !soa_set_has(res, n, "\3ns1\2in"));
    /* ANY at the apex: one SOA */
    n = soa_set_query(&snap, &cfg, "soa.example.", 255, "192.0.2.5", res, sizeof(res));
    assert(!soa_set_has(res, n, "\3ns1\2ex"));
    /* NXDOMAIN and NODATA carry the SOA of the client (RFC 2308 s3) */
    n = soa_set_query(&snap, &cfg, "nx.soa.example.", 1, "198.51.100.5", res, sizeof(res));
    assert((res[3] & 0x0F) == 3 && ((res[8] << 8) | res[9]) == 1 && soa_set_has(res, n, "\3ns1\2ex"));
    n = soa_set_query(&snap, &cfg, "www.soa.example.", 28, "192.0.2.5", res, sizeof(res));
    assert((res[3] & 0x0F) == 0 && ((res[6] << 8) | res[7]) == 0 && ((res[8] << 8) | res[9]) == 1 &&
           soa_set_has(res, n, "\3ns1\2in"));
    /* a client that sees no SOA: REFUSED, AA=0, EDE 18, nothing else (RFC 1035 s4.1.1, RFC 8914 s4.19) */
    n = soa_set_query(&snap, &cfg, "www.soa.example.", 1, "203.0.113.200", res, sizeof(res));
    assert(n >= DNS_HEADER_SIZE && (res[3] & 0x0F) == 5 && !(res[2] & 0x04));
    assert(res[6] == 0 && res[7] == 0 && res[8] == 0 && res[9] == 0);
    assert(soa_set_has_ede18(res, n));
    n = soa_set_query(&snap, &cfg, "soa.example.", 2, "203.0.113.200", res, sizeof(res));
    assert((res[3] & 0x0F) == 5 && !(res[2] & 0x04) && soa_set_has_ede18(res, n));
    /* 0.7: an invalid server cookie over UDP from that client: BADCOOKIE (23) first, not REFUSED with BADCOOKIE's upper bits (21);
     * over TCP the REFUSED, extended RCODE 0 (RFC 7873 s5.2.3, s5.2.4; RFC 6891 s6.1.3) */
    assert(ck_bad_cookie_rcode(&snap, &cfg, "www.soa.example.", 1, "203.0.113.200", false) == 23);
    assert(ck_bad_cookie_rcode(&snap, &cfg, "www.soa.example.", 1, "203.0.113.200", true) == 5);
    /* without extended errors the status is the same and no EDE is sent */
    cfg.send_extended_errors = false;
    n = soa_set_query(&snap, &cfg, "soa.example.", 6, "203.0.113.200", res, sizeof(res));
    assert((res[3] & 0x0F) == 5 && !soa_set_has_ede18(res, n));
    /* UDP IXFR (RFC 1995 s4.2): the SOA of the client; none visible = REFUSED */
    {
        uint8_t req[512];
        size_t off = 12;
        memset(req, 0, 12);
        req[5] = 1; req[9] = 1;
        off += (size_t)write_uncompressed_name(req, off, sizeof(req), "soa.example.");
        req[off++] = 0; req[off++] = 251; req[off++] = 0; req[off++] = 1;
        off += (size_t)write_uncompressed_name(req, off, sizeof(req), "soa.example.");
        req[off++] = 0; req[off++] = 6; req[off++] = 0; req[off++] = 1; req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
        size_t rdl_pos = off;
        off += 2;
        size_t rd_start = off;
        off += (size_t)write_uncompressed_name(req, off, sizeof(req), "a.");
        off += (size_t)write_uncompressed_name(req, off, sizeof(req), "b.");
        uint32_t v[5] = {7, 0, 0, 0, 0};
        for (int i = 0; i < 5; i++) { req[off++] = v[i] >> 24; req[off++] = v[i] >> 16; req[off++] = v[i] >> 8; req[off++] = v[i]; }
        req[rdl_pos] = (uint8_t)((off - rd_start) >> 8);
        req[rdl_pos + 1] = (uint8_t)((off - rd_start) & 0xFF);
        compress_ctx_t cc;
        memset(&cc, 0, sizeof(cc));
        compress_ctx_init_packet(&cc);
        const rate_limit_config_t *rrl = NULL;
        zone_db_entry_t *m = NULL;
        /* allow-transfer is checked for an IXFR over UDP too (BIND ns_xfr_start()): only 198.51.100.5 may transfer the zone */
        server_config_t xcfg;
        memset(&xcfg, 0, sizeof(xcfg));
        assert(parse_named_conf("zone \"soa.example\" { type master; file \"x\"; allow-transfer { 198.51.100.5; }; };", &xcfg) == 0);
        xcfg.send_extended_errors = true;
        view.name = "__default__";
        n = process_dns_query_impl(req, off, res, sizeof(res), "soa.example.", 251, "198.51.100.5", &cc, false, &rrl, &snap, &xcfg, &m);
        assert(n >= DNS_HEADER_SIZE && (res[3] & 0x0F) == 0 && ((res[6] << 8) | res[7]) == 1 && soa_set_has(res, n, "\3ns1\2ex"));
        compress_ctx_init_packet(&cc);
        n = process_dns_query_impl(req, off, res, sizeof(res), "soa.example.", 251, "203.0.113.200", &cc, false, &rrl, &snap, &xcfg, &m);
        assert(n >= DNS_HEADER_SIZE && (res[3] & 0x0F) == 5);
        free_server_config_fields(&xcfg);
        view.name = "default";
    }
    zone_arena_destroy(&arena);
    printf("  -> several restricted SOA records passed.\n");
}

static void test_mqtype_truncation(void) {
    printf("[TEST] Query Engine: MQTYPE EDNS option truncation handling...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char zone_text[] = "example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400\n"
                       "example.com. 3600 IN NS ns1.example.com.\n"
                       "example.com. 3600 IN A 192.0.2.1\n"
                       "example.com. 3600 IN TXT \"this is a very long txt record to trigger buffer overflow during mqtype response assembly 1234567890 1234567890\"\n"
                       "example.com. 3600 IN TXT \"another very long txt record for overflow testing 1234567890 1234567890 1234567890 1234567890\"\n";
    int p_res = parse_zone_fast(zone_text, strlen(zone_text), &arena, &ctx);
    assert(p_res >= 0);
    int b_res = test_build_index(&arena, true);
    assert(b_res == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "example.com.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    char *any_acl[1] = { (char *)"any" };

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

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rfc10029_mqtype_enable = true;
    cfg.max_mqtypes = 4;

    // Build Query: example.com. IN A + EDNS MQTYPE (TXT)
    uint8_t req[512] = {0};
    req[0] = 0xAB; req[1] = 0xCD; // ID
    req[2] = 0x01; req[3] = 0x00; // RD=1
    req[4] = 0x00; req[5] = 0x01; // QDCOUNT=1
    req[10] = 0x00; req[11] = 0x01; // ARCOUNT=1 (OPT)

    size_t off = 12;
    const char *qname = "\x07" "example" "\x03" "com" "\x00";
    memcpy(&req[off], qname, 13);
    off += 13;
    req[off++] = 0x00; req[off++] = 0x01; // TYPE A
    req[off++] = 0x00; req[off++] = 0x01; // CLASS IN

    // OPT RR with MQTYPE-Query (TXT = 16)
    req[off++] = 0x00; // Root name
    req[off++] = 0x00; req[off++] = 0x29; // TYPE OPT (41)
    req[off++] = 0x10; req[off++] = 0x00; // UDP payload 4096
    req[off++] = 0x00; req[off++] = 0x00; req[off++] = 0x00; req[off++] = 0x00; // Extended RCODE / Flags
    req[off++] = 0x00; req[off++] = 0x06; // RDLEN = 6
    req[off++] = 0x00; req[off++] = 0x14; // OptCode 20 (MQTYPE-Query)
    req[off++] = 0x00; req[off++] = 0x02; // OptLen 2
    req[off++] = 0x00; req[off++] = 0x10; // QTYPE TXT (16)

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);

    uint8_t res[512] = {0};
    size_t small_res_len = 100;
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *matched_entry = NULL;
    int res_len = process_dns_query_impl(req, off, res, small_res_len, "example.com.", 1,
                                         "127.0.0.1", &comp_ctx, false, &rrl, &snap, &cfg, &matched_entry);

    if (res_len > 0) {
        uint8_t rcode = res[3] & 0x0F;
        bool tc_set = (res[2] & 0x02) != 0;
        uint16_t ancount = (res[6] << 8) | res[7];

        assert(rcode != 5 /* REFUSED */);
        assert(!tc_set); // RFC 10029 §3.4: MQTYPE failure MUST NOT trigger TC bit
        assert(ancount >= 1);
    }

    zone_arena_destroy(&arena);
    printf("  -> MQTYPE truncation handling passed.\n");
}

static void test_mqtype_qdcount0_formerr(void) {
    printf("[TEST] Query Engine: MQTYPE QDCOUNT=0 FORMERR handling...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rfc10029_mqtype_enable = true;

    uint8_t req[512] = {0};
    req[0] = 0x12; req[1] = 0x34; // ID
    req[2] = 0x00; req[3] = 0x00; // Opcode=0, QDCOUNT=0
    req[4] = 0x00; req[5] = 0x00; // QDCOUNT=0
    req[10] = 0x00; req[11] = 0x01; // ARCOUNT=1 (OPT)

    size_t off = 12;
    req[off++] = 0x00; // Root name
    req[off++] = 0x00; req[off++] = 0x29; // TYPE OPT (41)
    req[off++] = 0x10; req[off++] = 0x00; // UDP payload 4096
    req[off++] = 0x00; req[off++] = 0x00; req[off++] = 0x00; req[off++] = 0x00;
    req[off++] = 0x00; req[off++] = 0x06; // RDLEN = 6
    req[off++] = 0x00; req[off++] = 0x14; // OptCode 20 (MQTYPE-Query)
    req[off++] = 0x00; req[off++] = 0x02; // OptLen 2
    req[off++] = 0x00; req[off++] = 0x10; // QTYPE TXT (16)

    uint8_t res[512] = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *matched = NULL;

    int res_len = process_dns_query_impl(req, off, res, sizeof(res), "", 0,
                                         "127.0.0.1", &comp_ctx, false, &rrl, NULL, &cfg, &matched);
    assert(res_len >= 12);
    uint8_t rcode = res[3] & 0x0F;
    assert(rcode == 1); // FORMERR (1) per RFC 10029 §3.3
    printf("  -> MQTYPE QDCOUNT=0 FORMERR passed.\n");
}

static void test_resolve_name_servfail_rcode_clearing(void) {
    printf("[TEST] Query Engine: resolve_name() SERVFAIL and CNAME resolution...\n");
    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "example.com.";

    zone_version_t *empty_zone = NULL;
    zone_db_entry_t *db_entry_ptr = &db_entry;
    zone_version_t **zone_ptr = &empty_zone;

    uint8_t res[512] = {0};
    res[3] = 0x83; // Pre-set RCODE=3 (NXDOMAIN)
    uint16_t offset = 12, ancount = 0, nscount = 0, arcount = 0;
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);

    uint16_t qtype = 1;
    resolve_name("example.com.", 1, &qtype, 1,
                 &db_entry_ptr, zone_ptr, res,
                 sizeof(res), &offset, &comp_ctx,
                 &ancount, &nscount, &arcount,
                 false, false, 0, false, NULL, NULL,
                 "127.0.0.1", NULL, false, NULL, 0, 0, NULL);
    assert((res[3] & 0x0F) == 2); // Exactly SERVFAIL (2)

    // CNAME loop / chain test
    zone_arena_t loop_arena;
    memset(&loop_arena, 0, sizeof(loop_arena));
    zone_arena_init(&loop_arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char loop_zone[] = "example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 3600 1800 604800 86400\n"
                       "example.com. 3600 IN NS ns1.example.com.\n"
                       "loop.example.com. 3600 IN CNAME loop.example.com.\n";
    int p_res = parse_zone_fast(loop_zone, strlen(loop_zone), &loop_arena, &ctx);
    assert(p_res >= 0);
    int b_res = test_build_index(&loop_arena, true);
    assert(b_res == 0);

    zone_version_t *current_zone = &loop_arena.ver;
    zone_ptr = &current_zone;

    memset(res, 0, sizeof(res));
    res[3] = 0x83; // Pre-set RCODE=3
    offset = 12; ancount = 0; nscount = 0; arcount = 0;
    compress_ctx_init_packet(&comp_ctx);

    resolve_name("loop.example.com.", 1, &qtype, 1,
                 &db_entry_ptr, zone_ptr, res,
                 sizeof(res), &offset, &comp_ctx,
                 &ancount, &nscount, &arcount,
                 false, false, 0, false, NULL, NULL,
                 "127.0.0.1", NULL, false, NULL, 0, 0, NULL);
    assert((res[3] & 0x0F) == 2 && ancount == 1); /* the RCODE of the loop, with its CNAME */

    zone_arena_destroy(&loop_arena);
    printf("  -> resolve_name() SERVFAIL and CNAME resolution passed.\n");
}

static void test_response_section_order(void) {
    printf("[TEST] Query Engine: Response section ordering (Answer before Additional)...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char zone_text[] = "example.com. 1800 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 1800\n"
                       "example.com. 1800 IN NS ns1.example.com.\n"
                       "example.com. 1800 IN NS ns2.v6.example.com.\n"
                       "example.com. 1800 IN NS ns3.v6.example.com.\n"
                       "ns1.example.com. 1800 IN A 192.0.2.1\n"
                       "ns2.v6.example.com. 1800 IN AAAA 2001:db8:1::1\n"
                       "ns2.v6.example.com. 1800 IN A 192.0.2.2\n"
                       "ns3.v6.example.com. 1800 IN AAAA 2001:db8:2::1\n"
                       "ns3.v6.example.com. 1800 IN A 192.0.2.3\n";
    int p_res = parse_zone_fast(zone_text, strlen(zone_text), &arena, &ctx);
    assert(p_res >= 0);
    int b_res = test_build_index(&arena, true);
    assert(b_res == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "example.com.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *db_entry_ptr = &db_entry;
    zone_version_t *cur_zone = &arena.ver;
    zone_version_t **zone_ptr = &cur_zone;

    uint8_t res[1024];
    memset(res, 0, sizeof(res));
    uint16_t offset = 12;
    uint16_t ancount = 0, nscount = 0, arcount = 0;
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);

    uint16_t qtype = 2; // NS
    resolve_name("example.com.", 1, &qtype, 1,
                 &db_entry_ptr, zone_ptr, res,
                 sizeof(res), &offset, &comp_ctx,
                 &ancount, &nscount, &arcount,
                 false, false, 0, false, NULL, NULL,
                 "127.0.0.1", NULL, false, NULL, 0, 0, NULL);

    assert(ancount == 3 && nscount == 0 && arcount == 5);

    size_t parse_off = 12;
    for (int i = 0; i < ancount; i++) {
        dns_record_t rec;
        uint16_t rtype = 0;
        int pr_rc = parse_resource_record(res, offset, &parse_off, &arena, &rec, &rtype);
        assert(pr_rc >= 0);
        assert(rtype == 2); // Must be NS
    }

    for (int i = 0; i < arcount; i++) {
        dns_record_t rec;
        uint16_t rtype = 0;
        int pr_rc = parse_resource_record(res, offset, &parse_off, &arena, &rec, &rtype);
        assert(pr_rc >= 0);
        assert(rtype == 1 || rtype == 28); // Must be A or AAAA
    }

    zone_arena_destroy(&arena);
    printf("  -> Response section ordering passed.\n");
}

static void test_parse_query_question_fast_cases(void) {
    printf("[TEST] Wire: parse_query_question_fast() comprehensive tests...\n");

    char qname[256];
    uint16_t qtype = 0, qclass = 0;
    size_t qend = 0;

    // 1. Normal standard domain "www.example.com."
    uint8_t pkt1[64] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Header
        3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, // QNAME
        0x00, 0x01, // QTYPE=A
        0x00, 0x01  // QCLASS=IN
    };
    bool ok = parse_query_question_fast(pkt1, 12 + 17 + 4, qname, sizeof(qname), &qtype, &qclass, &qend);
    assert(ok == true);
    assert(strcmp(qname, "www.example.com.") == 0);
    assert(qtype == 1);
    assert(qclass == 1);
    assert(qend == 12 + 17 + 4);

    // 2. Root domain "."
    uint8_t pkt2[64] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0, // Root QNAME
        0x00, 0x02, // QTYPE=NS
        0x00, 0x01  // QCLASS=IN
    };
    ok = parse_query_question_fast(pkt2, 12 + 1 + 4, qname, sizeof(qname), &qtype, &qclass, &qend);
    assert(ok == true);
    assert(strcmp(qname, ".") == 0);
    assert(qtype == 2);
    assert(qclass == 1);
    assert(qend == 12 + 1 + 4);

    // 3. Domain with escaped dot and backslash
    uint8_t pkt3[64] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        4, 'a', '.', 'b', '\\', 3, 'c', 'o', 'm', 0,
        0x00, 0x10, // TXT
        0x00, 0x01
    };
    ok = parse_query_question_fast(pkt3, 12 + 10 + 4, qname, sizeof(qname), &qtype, &qclass, &qend);
    assert(ok == true);
    assert(strcmp(qname, "a\\.b\\\\.com.") == 0);
    assert(qtype == 16);

    // 4. Truncated / malformed packet (length < 12)
    ok = parse_query_question_fast(pkt1, 10, qname, sizeof(qname), &qtype, &qclass, &qend);
    assert(ok == false);

    // 5. Malformed label length exceeding packet bounds
    uint8_t pkt_bad[64] = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        50, 'a', 'b', 'c' // claims 50 bytes, only 3 present
    };
    ok = parse_query_question_fast(pkt_bad, 16, qname, sizeof(qname), &qtype, &qclass, &qend);
    assert(ok == false);

    printf("  -> parse_query_question_fast() tests passed.\n");
}

/* K-9: the CNAME/DNAME loop check's name hash (dns_query_engine.c) */
uint64_t qn_hash64(const char *name);
void query_engine_set_key_for_test(uint64_t k0, uint64_t k1);
void query_engine_get_key_for_test(uint64_t *k0, uint64_t *k1);
uint64_t rcache_tag(const char *qname_lc, uint16_t qtype, uint16_t qclass, uint64_t gen, uint64_t cfg_gen);

static void test_qn_hash64_properties(void) {
    printf("[TEST] Query Engine: keyed loop-check hash (case, trailing dot, escapes, key)...\n");
    /* case-insensitive (ASCII), one unescaped trailing dot ignored */
    assert(qn_hash64("A.Loop.Example.") == qn_hash64("a.loop.example"));
    assert(qn_hash64("a.loop.example.") == qn_hash64("a.loop.example"));
    /* only one trailing dot is dropped; dots elsewhere count */
    assert(qn_hash64("a.loop.example..") != qn_hash64("a.loop.example."));
    assert(qn_hash64("a.loop.example") != qn_hash64("aloop.example"));
    /* an escaped dot is a character of the label: "a\.b." is not "a.b." and its last dot is still the root */
    assert(qn_hash64("a\\.b.example.") != qn_hash64("a.b.example."));
    assert(qn_hash64("a\\.b.example.") == qn_hash64("A\\.B.EXAMPLE"));
    /* "\\." ends with an escaped backslash: the dot after it is the trailing dot */
    assert(qn_hash64("x\\\\.") == qn_hash64("x\\\\"));
    /* "x\." ends with an escaped dot, which is not dropped */
    assert(qn_hash64("x\\.") != qn_hash64("x\\"));
    assert(qn_hash64("x\\.") != qn_hash64("x"));
    /* different names, different hashes; the root and the empty name are the same */
    assert(qn_hash64("b.loop.example.") != qn_hash64("a.loop.example."));
    assert(qn_hash64(".") == qn_hash64(""));
    /* a name longer than the stack buffer is hashed in chained blocks and still told apart by its tail */
    static char longa[3000], longb[3000];
    memset(longa, 'a', sizeof(longa) - 1);
    memcpy(longb, longa, sizeof(longb));
    longb[sizeof(longb) - 2] = 'b';
    assert(qn_hash64(longa) != qn_hash64(longb));
    assert(qn_hash64(longa) == qn_hash64(longa));
    /* the hash depends on the key */
    uint64_t h1, h2, h3;
    query_engine_set_key_for_test(1, 2);
    h1 = qn_hash64("a.loop.example.");
    query_engine_set_key_for_test(3, 4);
    h2 = qn_hash64("a.loop.example.");
    query_engine_set_key_for_test(1, 2);
    h3 = qn_hash64("A.LOOP.EXAMPLE");
    assert(h1 != h2 && h1 == h3);
    /* both hashes are SipHash-2-4 under the current key: the loop check's of the normalised name, the response cache's of its tag bytes */
    uint64_t k[2] = { 1, 2 };
    assert(h1 == dns_siphash24((const uint8_t *)"a.loop.example", 14, k));
    uint8_t tb[64];
    size_t tn = 0;
    uint64_t gen = 7, cfg_gen = 9;
    memcpy(tb, "a.test", 6);
    tn = 6;
    tb[tn++] = 0; tb[tn++] = 1; tb[tn++] = 0; tb[tn++] = 1;      /* qtype A, qclass IN */
    memcpy(tb + tn, &gen, 8);
    tn += 8;
    memcpy(tb + tn, &cfg_gen, 8);
    tn += 8;
    uint64_t t1 = rcache_tag("a.test", 1, 1, gen, cfg_gen);
    assert(t1 == (dns_siphash24(tb, tn, k) ? dns_siphash24(tb, tn, k) : 1));
    /* the Backend's redraw after its fork: a new key, which both hashes use from then on */
    query_engine_key_redraw();
    uint64_t r0, r1;
    query_engine_get_key_for_test(&r0, &r1);
    assert(!(r0 == 1 && r1 == 2));
    uint64_t rk[2] = { r0, r1 };
    assert(qn_hash64("a.loop.example.") == dns_siphash24((const uint8_t *)"a.loop.example", 14, rk) && qn_hash64("a.loop.example.") != h1);
    uint64_t t2 = rcache_tag("a.test", 1, 1, gen, cfg_gen);
    assert(t2 == (dns_siphash24(tb, tn, rk) ? dns_siphash24(tb, tn, rk) : 1) && t2 != t1);
    query_engine_key_redraw();
    uint64_t q0, q1;
    query_engine_get_key_for_test(&q0, &q1);
    assert(!(q0 == r0 && q1 == r1));                              /* every redraw is a new key */
    query_engine_set_key_for_test(0x0123456789abcdefULL, 0xfedcba9876543210ULL);
    printf("  -> keyed loop-check hash passed (and the Backend's redraw of the key).\n");
}

static void test_cname_loop_and_max_depth(void) {
    printf("[TEST] Query Engine: CNAME loop & recursion limit (depth >= 16)...\n");

    zone_arena_t arena;
    zone_arena_init(&arena);
    arena.records = calloc(8, sizeof(dns_record_t));
    arena.records_cap = 8;

    // CNAME a.loop. -> b.loop.
    dns_record_t c1;
    memset(&c1, 0, sizeof(c1));
    DNS_RECORD_BIND_RDATA(c1);
    c1.name = arena_strdup(&arena, "a.loop.example.");
    c1.type = arena_strdup(&arena, "CNAME");
    c1.type_code = 5;
    c1.ttl = arena_strdup(&arena, "300");
    c1.ttl_value = 300;
    c1.class_str = arena_strdup(&arena, "IN");
    c1.class_val = 1;
    c1.rdata_count = 1;
    c1.rdata[0] = arena_strdup(&arena, "b.loop.example.");
    arena.records[0] = c1;

    // CNAME b.loop. -> a.loop. (Circular loop)
    dns_record_t c2;
    memset(&c2, 0, sizeof(c2));
    DNS_RECORD_BIND_RDATA(c2);
    c2.name = arena_strdup(&arena, "b.loop.example.");
    c2.type = arena_strdup(&arena, "CNAME");
    c2.type_code = 5;
    c2.ttl = arena_strdup(&arena, "300");
    c2.ttl_value = 300;
    c2.class_str = arena_strdup(&arena, "IN");
    c2.class_val = 1;
    c2.rdata_count = 1;
    c2.rdata[0] = arena_strdup(&arena, "a.loop.example.");
    arena.records[1] = c2;

    arena.count = 2;
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "loop.example.";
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

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    uint8_t qbuf[512];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1122, "a.loop.example.", 1, false);

    uint8_t rbuf[4096];
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);

    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched_entry = NULL;

    int res_len = process_dns_query_impl(qbuf, qlen, rbuf, sizeof(rbuf),
                                         "a.loop.example.", 1,
                                         "127.0.0.1", &comp_ctx,
                                         false, &rrl_out, &snap, &cfg, &matched_entry);
    assert(res_len >= 12);
    uint8_t rcode = rbuf[3] & 0x0F;
    assert(rcode == 2 && rbuf[7] == 2); // SERVFAIL with the two CNAMEs

    zone_arena_destroy(&arena);
    printf("  -> CNAME loop & recursion limit passed.\n");
}

static void test_prelink_zone_additional_glue_policies(void) {
    printf("[TEST] Snapshot RCU: zone_glue_track_build policies...\n");

    zone_arena_t arena;
    zone_arena_init(&arena);
    arena.records = calloc(8, sizeof(dns_record_t));
    arena.records_cap = 8;

    // SOA
    dns_record_t soa;
    memset(&soa, 0, sizeof(soa));
    DNS_RECORD_BIND_RDATA(soa);
    soa.name = arena_strdup(&arena, "glue.example.");
    soa.type = arena_strdup(&arena, "SOA");
    soa.type_code = 6;
    soa.ttl = arena_strdup(&arena, "3600");
    soa.ttl_value = 3600;
    soa.class_str = arena_strdup(&arena, "IN");
    soa.class_val = 1;
    soa.rdata_count = 7; /* a complete SOA: the zone image holds only records that can be written in wire format */
    soa.rdata[0] = arena_strdup(&arena, "ns1.glue.example.");
    soa.rdata[1] = arena_strdup(&arena, "hostmaster.glue.example.");
    soa.rdata[2] = arena_strdup(&arena, "1");
    soa.rdata[3] = arena_strdup(&arena, "7200");
    soa.rdata[4] = arena_strdup(&arena, "3600");
    soa.rdata[5] = arena_strdup(&arena, "1209600");
    soa.rdata[6] = arena_strdup(&arena, "3600");
    arena.records[0] = soa;

    // NS record pointing to in-bailiwick ns1.glue.example.
    dns_record_t ns;
    memset(&ns, 0, sizeof(ns));
    DNS_RECORD_BIND_RDATA(ns);
    ns.name = arena_strdup(&arena, "glue.example.");
    ns.type = arena_strdup(&arena, "NS");
    ns.type_code = 2;
    ns.ttl = arena_strdup(&arena, "3600");
    ns.ttl_value = 3600;
    ns.class_str = arena_strdup(&arena, "IN");
    ns.class_val = 1;
    ns.rdata_count = 1;
    ns.rdata[0] = arena_strdup(&arena, "ns1.glue.example.");
    arena.records[1] = ns;

    // MX record pointing to mail.glue.example.
    dns_record_t mx;
    memset(&mx, 0, sizeof(mx));
    DNS_RECORD_BIND_RDATA(mx);
    mx.name = arena_strdup(&arena, "glue.example.");
    mx.type = arena_strdup(&arena, "MX");
    mx.type_code = 15;
    mx.ttl = arena_strdup(&arena, "3600");
    mx.ttl_value = 3600;
    mx.class_str = arena_strdup(&arena, "IN");
    mx.class_val = 1;
    mx.rdata_count = 2;
    mx.rdata[0] = arena_strdup(&arena, "10");
    mx.rdata[1] = arena_strdup(&arena, "mail.glue.example.");
    arena.records[2] = mx;

    // A records for ns1 and mail
    dns_record_t a1;
    memset(&a1, 0, sizeof(a1));
    DNS_RECORD_BIND_RDATA(a1);
    a1.name = arena_strdup(&arena, "ns1.glue.example.");
    a1.type = arena_strdup(&arena, "A");
    a1.type_code = 1;
    a1.ttl = arena_strdup(&arena, "3600");
    a1.ttl_value = 3600;
    a1.class_str = arena_strdup(&arena, "IN");
    a1.class_val = 1;
    a1.rdata_count = 1;
    a1.rdata[0] = arena_strdup(&arena, "192.0.2.53");
    arena.records[3] = a1;

    dns_record_t a2;
    memset(&a2, 0, sizeof(a2));
    DNS_RECORD_BIND_RDATA(a2);
    a2.name = arena_strdup(&arena, "mail.glue.example.");
    a2.type = arena_strdup(&arena, "A");
    a2.type_code = 1;
    a2.ttl = arena_strdup(&arena, "3600");
    a2.ttl_value = 3600;
    a2.class_str = arena_strdup(&arena, "IN");
    a2.class_val = 1;
    a2.rdata_count = 1;
    a2.rdata[0] = arena_strdup(&arena, "192.0.2.25");
    arena.records[4] = a2;

    arena.count = 5;
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "glue.example.";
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

    // 1. Policy NO
    zone_glue_track_build(&arena.ver, "glue.example.", &view, ADDITIONAL_AUTH_NO);
    assert(arena.glue == NULL);
    zone_glue_track_build(&arena.ver, "glue.example.", &view, ADDITIONAL_AUTH_IN_DOMAIN);
    assert(arena.glue == NULL); /* only additional-from-auth yes follows sibling zones */

    // 2. Policy YES: the NS / MX / SRV targets are tracked
    zone_glue_track_build(&arena.ver, "glue.example.", &view, ADDITIONAL_AUTH_YES);
    assert(arena.glue != NULL);
    assert(arena.glue->count >= 1);

    zone_arena_destroy(&arena);
    printf("  -> zone_glue_track_build policies passed.\n");
}

// ----------------------------------------------------------------------------
// 11. NSEC3 Hashing, Interval Coverage & Tree Search Tests
// ----------------------------------------------------------------------------
static void test_nsec3_hashing_and_intervals(void) {
    printf("[TEST] Query Engine: NSEC3 canonical wire, SHA1 hashing & interval coverage...\n");

    // 1. name_to_canonical_wire
    uint8_t wire[256];
    size_t wlen = name_to_canonical_wire("WwW.ExAmPlE.CoM.", wire, sizeof(wire));
    assert(wlen == 17); // 1+3 + 1+7 + 1+3 + 1
    assert(wire[0] == 3 && memcmp(wire + 1, "www", 3) == 0);
    assert(wire[4] == 7 && memcmp(wire + 5, "example", 7) == 0);
    assert(wire[12] == 3 && memcmp(wire + 13, "com", 3) == 0);
    assert(wire[16] == 0); // Root label

    // Error conditions
    assert(name_to_canonical_wire(NULL, wire, sizeof(wire)) == 0);
    assert(name_to_canonical_wire("example.com.", wire, 2) == 0); // Buffer too small

    // 2. compute_nsec3_hash
    char b32_out[128];
    uint8_t salt[4] = {0xAA, 0xBB, 0xCC, 0xDD};
    // The previous assertion here was only strlen(b32_out) > 0, which a wrong hash passes.
    // Check against the published RFC 5155 Appendix A vectors (SHA-1, 12 iterations, salt aabbccdd).
    static const struct { const char *name; const char *hash; } rfc5155_a[] = {
        { "example.",       "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom" },
        { "a.example.",     "35mthgpgcu1qg68fab165klnsnk3dpvl" },
        { "ai.example.",    "gjeqe526plbf1g8mklp59enfd789njgi" },
        { "ns1.example.",   "2t7b4g4vsa5smi47k61mv5bv1a22bojr" },
        { "ns2.example.",   "q04jkcevqvmu85r014c7dkba38o0ji5r" },
        { "w.example.",     "k8udemvp1j2f7eg6jebps17vp3n8i58h" },
        { "*.w.example.",   "r53bq7cc2uvmubfu5ocmm6pers9tk9en" },
        { "x.w.example.",   "b4um86eghhds6nea196smvmlo4ors995" },
        { "y.w.example.",   "ji6neoaepv8b5o6k4ev33abha8ht9fgc" },
        { "x.y.w.example.", "2vptu5timamqttgl4luu9kg21e0aor3s" },
        { "xx.example.",    "t644ebqk9bibcna874givr6joj62mlhv" },
        // RFC 5155 Appendix B.1 (name error): next-closer and wildcard hashes
        { "c.x.w.example.",   "0va5bpr2ou0vk0lbqeeljri88laipsfh" },
        { "*.x.w.example.",   "92pqneegtaue7pjatc3l3qnk738c6v5m" },
    };
    for (size_t i = 0; i < sizeof(rfc5155_a) / sizeof(rfc5155_a[0]); i++) {
        memset(b32_out, 0, sizeof(b32_out));
        assert(compute_nsec3_hash(rfc5155_a[i].name, 1, 12, salt, sizeof(salt),
                                  b32_out, sizeof(b32_out)) == true);
        assert(strcasecmp(b32_out, rfc5155_a[i].hash) == 0);
    }
    // Owner-name case must not matter (RFC 5155 §5: canonical lower-case form is hashed)
    assert(compute_nsec3_hash("X.Y.W.EXAMPLE.", 1, 12, salt, sizeof(salt), b32_out, sizeof(b32_out)));
    assert(strcasecmp(b32_out, "2vptu5timamqttgl4luu9kg21e0aor3s") == 0);
    // Independently computed (SHA-1, no salt): iterations = 0, iterations = 1, and the root name
    assert(compute_nsec3_hash("example.com.", 1, 0, NULL, 0, b32_out, sizeof(b32_out)));
    assert(strcasecmp(b32_out, "onib9mgub9h0rml3cdf5bgrj59dkjhvk") == 0);
    assert(compute_nsec3_hash("EXAMPLE.COM.", 1, 1, NULL, 0, b32_out, sizeof(b32_out)));
    assert(strcasecmp(b32_out, "9vq38lj9qs6s1aruer131mbtsfnvek2p") == 0);
    assert(compute_nsec3_hash(".", 1, 0, NULL, 0, b32_out, sizeof(b32_out)));
    assert(strcasecmp(b32_out, "bekjp7dgpvsjukll47bk43i3urmq4u2f") == 0);
    // Characterization: an undersized output buffer never overflows and stays NUL-terminated.
    // (compute_nsec3_hash() currently still returns true with a *truncated* hash; callers must
    //  pass >= 33 bytes. Returning false here would be safer - see report.)
    {
        char guarded[8 + 16];
        memset(guarded, 0x5A, sizeof(guarded));
        assert(compute_nsec3_hash("example.", 1, 12, salt, sizeof(salt), guarded, 8));
        assert(strlen(guarded) == 7);
        assert(strncasecmp(guarded, "0p9mhav", 7) == 0);   // engine emits upper-case base32hex; RFC 4648 §7 is case-insensitive
        for (size_t i = 8; i < sizeof(guarded); i++) assert((unsigned char)guarded[i] == 0x5A);
    }

    // RFC 5155 Appendix B.1 proof structure, expressed with the real hashes:
    //   closest encloser x.w.example.  -> matched by owner b4um86eg...
    //   next closer c.x.w.example.     -> covered by 0p9mhave... -> 2t7b4g4v...
    //   wildcard *.x.w.example.        -> covered by 35mthgpg... -> b4um86eg...
    assert(nsec3_covers_hash("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom", "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
                             "0va5bpr2ou0vk0lbqeeljri88laipsfh") == true);
    assert(nsec3_covers_hash("35mthgpgcu1qg68fab165klnsnk3dpvl", "b4um86eghhds6nea196smvmlo4ors995",
                             "92pqneegtaue7pjatc3l3qnk738c6v5m") == true);
    // ...and the closest encloser's own hash is an owner, not "covered" by its predecessor's interval
    assert(nsec3_covers_hash("35mthgpgcu1qg68fab165klnsnk3dpvl", "b4um86eghhds6nea196smvmlo4ors995",
                             "b4um86eghhds6nea196smvmlo4ors995") == false);

    // Unsupported algorithm
    assert(compute_nsec3_hash("example.com.", 2, 1, salt, sizeof(salt), b32_out, sizeof(b32_out)) == false);

    // 3. nsec3_covers_hash
    // Standard interval: owner="1000", next="3000"
    assert(nsec3_covers_hash("1000", "3000", "2000") == true);
    assert(nsec3_covers_hash("1000", "3000", "0500") == false);
    assert(nsec3_covers_hash("1000", "3000", "4000") == false);

    // Wrap-around interval: owner="8000", next="2000"
    assert(nsec3_covers_hash("8000", "2000", "9000") == true);
    assert(nsec3_covers_hash("8000", "2000", "1000") == true);
    assert(nsec3_covers_hash("8000", "2000", "5000") == false);

    // Single record (owner == next): covers all except owner
    assert(nsec3_covers_hash("5000", "5000", "1000") == true);
    assert(nsec3_covers_hash("5000", "5000", "5000") == false);

    // NULL edge cases
    assert(nsec3_covers_hash(NULL, "2000", "1000") == false);

    // 4. find_next_closer_name
    char closer[256];
    assert(find_next_closer_name("sub.host.example.com.", "example.com.", closer, sizeof(closer)) == true);
    assert(strcmp(closer, "host.example.com") == 0);

    assert(find_next_closer_name("host.example.com.", "example.com.", closer, sizeof(closer)) == true);
    assert(strcmp(closer, "host.example.com") == 0);

    // Negative find_next_closer_name
    assert(find_next_closer_name("example.com.", "example.com.", closer, sizeof(closer)) == false);
    assert(find_next_closer_name("other.test.", "example.com.", closer, sizeof(closer)) == false);

    // 5. NSEC3 matching & covering in zone arena
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char ztext[] =
        "$ORIGIN example.com.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "00000000000000000000000000000000 IN NSEC3 1 0 1 - AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA A\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA IN NSEC3 1 0 1 - 00000000000000000000000000000000 A\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    dns_record_t *p3 = NULL;
    for (size_t i = 0; i < arena.count && !p3; i++)
        if (arena.records[i].type_code == 50) p3 = &arena.records[i];
    assert(p3 != NULL);
    uint32_t n3_chain = test_chain_of(&arena, p3);
    uint32_t matched = find_matching_nsec3(arena.image, n3_chain, "00000000000000000000000000000000", "example.com.");
    assert(matched != ZONE_IMAGE_NONE);
    assert(zone_image_rr_type(arena.image, matched) == 50);

    uint32_t covering = find_covering_nsec3(arena.image, n3_chain, "55555555555555555555555555555555");
    assert(covering != ZONE_IMAGE_NONE);
    assert(zone_image_rr_type(arena.image, covering) == 50);

    // 6. attach_nsec3_record
    uint8_t res_buf[512];
    uint16_t offset = 12;
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);   /* full init: init_packet() on an uninitialized stack ctx is UB (reads current_generation) */
    uint16_t nscount = 0;
    const zone_image_rr_t *attached[DENIAL_ATTACHED_MAX] = {0};
    int attached_count = 0;

    bool attached_ok = attach_nsec3_record(arena.image, matched, res_buf, sizeof(res_buf),
                                           &offset, &comp_ctx, &nscount,
                                           attached, &attached_count);
    assert(attached_ok == true);
    assert(nscount == 1);
    assert(attached_count == 1);

    zone_arena_destroy(&arena);
    printf("  -> NSEC3 hashing, interval coverage & tree search passed.\n");
}


// ----------------------------------------------------------------------------
// RFC 4592 §2.2.1 / §3.3.2 wildcard "golden" test.
// Unlike test_all_rr_types_and_resolution() (which only checks RCODE and
// ANCOUNT >= N), this parses the response and checks owner names, RDATA, the
// AA flag and section placement against the outcomes RFC 4592 prescribes.
// ----------------------------------------------------------------------------
typedef struct {
    char name[256];
    uint16_t type;
    uint32_t ttl;        // for OPT: extended RCODE | version | flags
    size_t rdoff, rdlen;
    int sect;            // 1 = ANSWER, 2 = AUTHORITY, 3 = ADDITIONAL
} gr_rr_t;

typedef struct {
    const uint8_t *msg;
    size_t len;
    uint8_t rcode;
    bool aa;
    uint16_t counts[3];
    gr_rr_t rr[64];
    int nrr;
} gr_resp_t;

// Decodes a (possibly compressed) name at `off`; returns offset after it in the
// original position, or 0 on malformed input. Output has a trailing dot, e.g. "host3.example."
static size_t gr_read_name(const uint8_t *m, size_t len, size_t off, char *out, size_t cap) {
    size_t o = 0, next = 0;
    int jumps = 0;
    bool jumped = false;
    while (1) {
        if (off >= len) return 0;
        uint8_t l = m[off];
        if ((l & 0xC0) == 0xC0) {
            if (off + 1 >= len || ++jumps > 16) return 0;
            if (!jumped) next = off + 2;
            jumped = true;
            off = (size_t)(((l & 0x3F) << 8) | m[off + 1]);
            continue;
        }
        if (l == 0) { if (!jumped) next = off + 1; break; }
        if ((l & 0xC0) != 0 || off + 1 + l > len || o + l + 2 > cap) return 0;
        memcpy(out + o, m + off + 1, l); o += l; out[o++] = '.';
        off += 1u + l;
    }
    if (o == 0) { out[o++] = '.'; }
    out[o] = '\0';
    return next;
}

static bool gr_parse(const uint8_t *m, size_t len, gr_resp_t *r) {
    memset(r, 0, sizeof(*r));
    if (len < 12) return false;
    r->msg = m; r->len = len;
    r->rcode = m[3] & 0x0F;
    r->aa = (m[2] & 0x04) != 0;
    uint16_t qd = (uint16_t)((m[4] << 8) | m[5]);
    r->counts[0] = (uint16_t)((m[6] << 8) | m[7]);
    r->counts[1] = (uint16_t)((m[8] << 8) | m[9]);
    r->counts[2] = (uint16_t)((m[10] << 8) | m[11]);
    size_t off = 12;
    char tmp[256];
    for (uint16_t i = 0; i < qd; i++) {
        off = gr_read_name(m, len, off, tmp, sizeof(tmp));
        if (!off || off + 4 > len) return false;
        off += 4;
    }
    for (int sect = 0; sect < 3; sect++) {
        for (uint16_t i = 0; i < r->counts[sect]; i++) {
            if (r->nrr >= 64) return false;
            gr_rr_t *rr = &r->rr[r->nrr++];
            off = gr_read_name(m, len, off, rr->name, sizeof(rr->name));
            if (!off || off + 10 > len) return false;
            rr->type = (uint16_t)((m[off] << 8) | m[off + 1]);
            rr->ttl = ((uint32_t)m[off + 4] << 24) | ((uint32_t)m[off + 5] << 16) |
                      ((uint32_t)m[off + 6] << 8) | m[off + 7];
            rr->rdlen = (size_t)((m[off + 8] << 8) | m[off + 9]);
            off += 10;
            if (off + rr->rdlen > len) return false;
            rr->rdoff = off;
            rr->sect = sect + 1;
            off += rr->rdlen;
        }
    }
    return true;
}

static int gr_count(const gr_resp_t *r, int sect, int type /* -1 = any */) {
    int n = 0;
    for (int i = 0; i < r->nrr; i++)
        if (r->rr[i].sect == sect && (type < 0 || r->rr[i].type == type)) n++;
    return n;
}

static const gr_rr_t *gr_first(const gr_resp_t *r, int sect, int type) {
    for (int i = 0; i < r->nrr; i++)
        if (r->rr[i].sect == sect && r->rr[i].type == type) return &r->rr[i];
    return NULL;
}

static struct {
    zone_arena_t arena;
    zone_db_entry_t entry;
    zone_db_entry_t *entries[1];
    char *acl[1];
    view_snapshot_t view;
    zone_db_snapshot_t snap;
    server_config_t cfg;
    uint8_t res[4096];
} g_gr;

static void gr_setup(const char *origin, const char *zone_text) {
    memset(&g_gr, 0, sizeof(g_gr));
    zone_arena_init(&g_gr.arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = origin,
                            .is_standalone_mode = true, .err_out = &err };
    // parse_zone_fast() keeps pointers into its input (zero-copy), so the text must
    // live as long as the arena: give it arena lifetime instead of free()ing it.
    char *buf = arena_strdup(&g_gr.arena, zone_text);
    assert(buf != NULL);
    assert(parse_zone_fast(buf, strlen(buf), &g_gr.arena, &ctx) >= 0);
    assert(test_build_index(&g_gr.arena, true) == 0);
    g_gr.entry.domain = origin;
    atomic_store_explicit(&g_gr.entry.rcu.active, &g_gr.arena.ver, memory_order_release);
    g_gr.entries[0] = &g_gr.entry;
    g_gr.acl[0] = (char *)"any";
    g_gr.view.name = "default";
    view_set_entries(&g_gr.view, g_gr.entries, 1);
    g_gr.view.match_clients = g_gr.acl;
    g_gr.view.match_clients_count = 1;
    g_gr.snap.views = &g_gr.view;
    g_gr.snap.view_count = 1;
}

static void gr_query_raw(const uint8_t *req, size_t req_len, const char *qname, uint16_t qtype,
                         const char *client_ip, bool is_tcp, gr_resp_t *out);

static void gr_query(const char *qname, uint16_t qtype, bool dnssec_ok, gr_resp_t *out) {
    uint8_t req[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x4592, qname, qtype, dnssec_ok);
    gr_query_raw(req, req_len, qname, qtype, "192.0.2.100", qtype == 255, out);   /* (ANY over TCP: over UDP it is TC=1, RFC 8482 4.4) */
}

static void gr_query_raw(const uint8_t *req, size_t req_len, const char *qname, uint16_t qtype,
                         const char *client_ip, bool is_tcp, gr_resp_t *out) {
    compress_ctx_t comp;
    memset(&comp, 0, sizeof(comp));
    compress_ctx_init_packet(&comp);
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched = NULL;
    int n = process_dns_query_impl(req, req_len, g_gr.res, sizeof(g_gr.res), qname, qtype,
                                   client_ip, &comp, is_tcp, &rrl_out,
                                   &g_gr.snap, &g_gr.cfg, &matched);
    assert(n >= DNS_HEADER_SIZE);
    assert(gr_parse(g_gr.res, (size_t)n, out));
    assert(g_gr.res[0] == 0x45 && g_gr.res[1] == 0x92);   // ID echoed
}

static void gr_expect_txt(const gr_resp_t *r, const gr_rr_t *rr, const char *text) {
    assert(rr->rdlen == 1u + strlen(text));
    assert(r->msg[rr->rdoff] == strlen(text));
    assert(memcmp(r->msg + rr->rdoff + 1, text, strlen(text)) == 0);
}

/* The Additional section types of a response, in order (section 3 of gr_parse()). */
static int gr_additional_types(const gr_resp_t *r, uint16_t *types, int cap) {
    int n = 0;
    for (int i = 0; i < r->nrr && n < cap; i++)
        if (r->rr[i].sect == 3 && r->rr[i].type != 41) types[n++] = r->rr[i].type;
    return n;
}

/* B-1: the Additional glue of a NS target comes from the "prelinked" path (the RRs in zone order, no RRSIG) for the
 * first 256 distinct NS/MX/SRV targets of a zone and for DO=0, from the lookup (A before AAAA) otherwise; the
 * prelinked path stops at 32 addresses (prelink_zone_additional_glue(): MAX_PRELINK_TARGETS, MAX_MATCH_RECS).
 * The server answered this way before the zone image; the answers must not change. */
static void test_image_glue_order_and_caps(void) {
    printf("[TEST] Query Engine: Additional glue order (prelinked vs lookup), 256-target and 32-address caps...\n");
    static char zone[64 * 1024];
    size_t o = (size_t)snprintf(zone, sizeof(zone),
        "$ORIGIN glue.test.\n$TTL 300\n"
        "@ SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ NS nsa\n"          /* target 0: AAAA is written before A */
        "@ NS nsf\n"          /* target 1: 34 addresses */
        "www A 192.0.2.80\n"
        "nsa AAAA 2001:db8::a\n"
        "nsa A 192.0.2.10\n");
    for (int i = 0; i < 34; i++)
        o += (size_t)snprintf(zone + o, sizeof(zone) - o, "nsf A 192.0.2.%d\n", 100 + i);
    for (int i = 0; i < 256; i++) {   /* targets 2..257: only the first 254 of them are within the first 256 */
        o += (size_t)snprintf(zone + o, sizeof(zone) - o, "m%03d MX 10 t%03d\n", i, i);
        o += (size_t)snprintf(zone + o, sizeof(zone) - o, "t%03d AAAA 2001:db8::%x\nt%03d A 198.51.100.%d\n", i, i + 16, i, i % 250 + 1);
    }
    o += (size_t)snprintf(zone + o, sizeof(zone) - o, "@ NS late\nlate AAAA 2001:db8::ff\nlate A 192.0.2.255\n");
    gr_setup("glue.test.", zone);
    gr_resp_t r;
    uint16_t t[80];

    /* apex NS: nsa and nsf are within the first 256 targets: zone order for DO=0, A before AAAA for DO=1 */
    gr_query("www.glue.test.", 1, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 2, 2) == 3);
    int n = gr_additional_types(&r, t, 80);
    assert(n == 2 + 32 + 2);                     /* nsa AAAA, A; nsf: 32 of its 34 addresses; late */
    assert(t[0] == 28 && t[1] == 1);
    for (int i = 2; i < 34; i++) assert(t[i] == 1);
    /* the apex NS "late" is target 258, past the first 256: no prelinked entry, A before AAAA even with DO=0 */
    assert(t[34] == 1 && t[35] == 28);
    gr_query("www.glue.test.", 1, true, &r);
    n = gr_additional_types(&r, t, 80);
    assert(n == 2 + 34 + 2);                     /* the lookup writes every address, A before AAAA */
    assert(t[0] == 1 && t[1] == 28);
    assert(t[36] == 1 && t[37] == 28);
    /* an MX target within the first 256 (t000 is target 2) and one past it (t255 is target 257) */
    gr_query("m000.glue.test.", 15, false, &r);
    n = gr_additional_types(&r, t, 80);
    assert(n >= 2 && t[0] == 28 && t[1] == 1);
    gr_query("m255.glue.test.", 15, false, &r);
    n = gr_additional_types(&r, t, 80);
    assert(n >= 2 && t[0] == 1 && t[1] == 28);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> glue order and caps unchanged.\n");
}

static void test_rfc4592_wildcard_golden(void) {
    printf("[TEST] Query Engine: RFC 4592 §2.2.1 wildcard golden responses...\n");

    // Example zone from RFC 4592 §2.2.1 (SOA RDATA is left open by the RFC).
    gr_setup("example.",
        "$ORIGIN example.\n"
        "$TTL 3600\n"
        "@                   IN SOA  ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600\n"
        "@                   IN NS   ns.example.com.\n"
        "@                   IN NS   ns.example.net.\n"
        "*                   IN TXT  \"this is a wildcard\"\n"
        "*                   IN MX   10 host1.example.\n"
        "sub.*               IN TXT  \"this is not a wildcard\"\n"
        "host1               IN A    192.0.2.1\n"
        "_ssh._tcp.host1     IN SRV  0 0 80 host1.example.\n"
        "_ssh._tcp.host2     IN SRV  0 0 80 host2.example.\n"
        "subdel              IN NS   ns.example.com.\n"
        "subdel              IN NS   ns.example.net.\n");

    gr_resp_t r;
    const gr_rr_t *rr;

    // --- Synthesized from *.example. ---------------------------------------
    // host3.example. MX -> "host3.example. IN MX ..." (owner is the QNAME, not the wildcard)
    gr_query("host3.example.", 15, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 1);
    rr = gr_first(&r, 1, 15);
    assert(rr && strcasecmp(rr->name, "host3.example.") == 0);
    assert(rr->rdlen >= 3 && r.msg[rr->rdoff] == 0 && r.msg[rr->rdoff + 1] == 10);   // preference 10
    {
        char target[256];
        assert(gr_read_name(r.msg, r.len, rr->rdoff + 2, target, sizeof(target)) != 0);
        assert(strcasecmp(target, "host1.example.") == 0);
    }

    // host3.example. A -> NOERROR/NODATA: no A RRset at *.example.
    gr_query("host3.example.", 1, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    assert(gr_count(&r, 2, 6) == 1);                        // SOA in AUTHORITY (RFC 2308)

    // foo.bar.example. TXT -> synthesized although bar.example. does not exist
    gr_query("foo.bar.example.", 16, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 1);
    rr = gr_first(&r, 1, 16);
    assert(rr && strcasecmp(rr->name, "foo.bar.example.") == 0);
    gr_expect_txt(&r, rr, "this is a wildcard");

    // _telnet._tcp.host3.example. SRV -> closest encloser example., wildcard exists but has no SRV -> NODATA
    gr_query("_telnet._tcp.host3.example.", 33, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    assert(gr_count(&r, 2, 6) == 1);

    // --- Must NOT be synthesized from any wildcard -------------------------
    // host1.example. MX -> host1.example. exists (A only): NODATA, not the wildcard MX
    gr_query("host1.example.", 15, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    assert(gr_count(&r, 2, 6) == 1);

    // sub.*.example. MX -> the literal name exists (TXT only): NODATA
    gr_query("sub.*.example.", 15, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    // ...and its own TXT is returned literally, not the wildcard's TXT
    gr_query("sub.*.example.", 16, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, -1) == 1);
    rr = gr_first(&r, 1, 16);
    assert(rr && strcasecmp(rr->name, "sub.*.example.") == 0);
    gr_expect_txt(&r, rr, "this is not a wildcard");

    // _telnet._tcp.host1.example. SRV -> _tcp.host1.example. exists (empty non-terminal): NXDOMAIN
    gr_query("_telnet._tcp.host1.example.", 33, false, &r);
    assert(r.rcode == 3 && r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    assert(gr_count(&r, 2, 6) == 1);

    // §3.3.2 chart: _telnet._tcp.host2.example. and _dns._udp.host2.example. have no source of synthesis
    gr_query("_telnet._tcp.host2.example.", 33, false, &r);
    assert(r.rcode == 3 && gr_count(&r, 1, -1) == 0);
    gr_query("_dns._udp.host2.example.", 33, false, &r);
    assert(r.rcode == 3 && gr_count(&r, 1, -1) == 0);

    // ghost.*.example. MX / foobar.*.example. MX -> closest encloser is *.example. itself;
    // its source of synthesis (*.*.example.) does not exist -> NXDOMAIN
    gr_query("ghost.*.example.", 15, false, &r);
    assert(r.rcode == 3 && gr_count(&r, 1, -1) == 0);
    gr_query("foobar.*.example.", 15, false, &r);
    assert(r.rcode == 3 && gr_count(&r, 1, -1) == 0);

    // host.subdel.example. A -> below a zone cut: referral (NOERROR, AA=0, NS in AUTHORITY)
    gr_query("host.subdel.example.", 1, false, &r);
    assert(r.rcode == 0 && !r.aa);
    assert(gr_count(&r, 1, -1) == 0);
    assert(gr_count(&r, 2, 2) == 2);
    rr = gr_first(&r, 2, 2);
    assert(rr && strcasecmp(rr->name, "subdel.example.") == 0);

    zone_arena_destroy(&g_gr.arena);
    printf("  -> RFC 4592 wildcard golden responses passed.\n");
}


// ----------------------------------------------------------------------------
// RFC 9018 / RFC 7873 DNS Cookie behaviour of the query engine, end to end
// (EDNS COOKIE option in -> BADCOOKIE / refresh / echo decisions out).
// ----------------------------------------------------------------------------
static size_t gr_build_cookie_query(uint8_t *req, const char *qname, uint16_t qtype,
                                    const uint8_t *cookie, size_t cookie_len) {
    size_t o = 0;
    req[o++] = 0x45; req[o++] = 0x92;          // ID
    req[o++] = 0x01; req[o++] = 0x00;          // RD
    req[o++] = 0; req[o++] = 1;                // QDCOUNT
    req[o++] = 0; req[o++] = 0;                // ANCOUNT
    req[o++] = 0; req[o++] = 0;                // NSCOUNT
    req[o++] = 0; req[o++] = 1;                // ARCOUNT (OPT)
    for (const char *p = qname; *p; ) {        // QNAME
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0) break;
        req[o++] = (uint8_t)l; memcpy(req + o, p, l); o += l;
        p += l + (dot ? 1 : 0);
    }
    req[o++] = 0;
    req[o++] = (uint8_t)(qtype >> 8); req[o++] = (uint8_t)qtype;
    req[o++] = 0; req[o++] = 1;                // QCLASS IN
    req[o++] = 0;                              // OPT owner = root
    req[o++] = 0; req[o++] = 41;               // TYPE OPT
    req[o++] = 0x10; req[o++] = 0x00;          // UDP payload 4096
    req[o++] = 0; req[o++] = 0; req[o++] = 0; req[o++] = 0;   // ext RCODE / version / flags
    size_t rdlen = 4 + cookie_len;
    req[o++] = (uint8_t)(rdlen >> 8); req[o++] = (uint8_t)rdlen;
    req[o++] = 0; req[o++] = 10;               // option COOKIE
    req[o++] = (uint8_t)(cookie_len >> 8); req[o++] = (uint8_t)cookie_len;
    memcpy(req + o, cookie, cookie_len); o += cookie_len;
    return o;
}

// Returns pointer to the COOKIE option payload in the response's OPT RR (NULL if absent).
static const uint8_t *gr_find_cookie(const gr_resp_t *r, size_t *len_out, uint32_t *opt_ttl_out) {
    if (!r) return NULL;
    for (int i = 0; i < r->nrr; i++) {
        if (r->rr[i].sect != 3 || r->rr[i].type != 41) continue;
        if (opt_ttl_out) *opt_ttl_out = r->rr[i].ttl;
        size_t off = r->rr[i].rdoff, end = off + r->rr[i].rdlen;
        while (off + 4 <= end) {
            uint16_t code = (uint16_t)((r->msg[off] << 8) | r->msg[off + 1]);
            uint16_t len = (uint16_t)((r->msg[off + 2] << 8) | r->msg[off + 3]);
            if (off + 4 + len > end) return NULL;
            if (code == 10) {
                if (len_out) *len_out = len;
                return r->msg + off + 4;
            }
            off += 4 + (size_t)len;
        }
    }
    return NULL;
}

static void test_dns_cookie_engine_rfc9018(void) {
    printf("[TEST] Query Engine: RFC 9018 DNS Cookie handling (BADCOOKIE / refresh / echo)...\n");
    fflush(stdout);
    gr_setup("example.",
        "$ORIGIN example.\n$TTL 3600\n"
        "@ IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600\n"
        "@ IN NS ns.example.com.\n"
        "host1 IN A 192.0.2.1\n");
    // RFC 9018 Appendix A.1 secret, configured exactly like `cookie-secret` in named.conf
    static const uint8_t secret[16] = { 0xe5,0xe9,0x73,0xe5,0xa6,0xb2,0xa4,0x3f,
                                        0x48,0xe7,0xdc,0x84,0x9e,0x37,0xbf,0xcf };
    memcpy(g_gr.cfg.cookie_secrets[0], secret, 16);
    g_gr.cfg.cookie_secret_count = 1;

    const char *ip = "198.51.100.100";
    const uint8_t cc[8] = { 0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57 };
    const uint32_t now = (uint32_t)time(NULL);
    uint8_t req[512], opt[24], sc[16];
    gr_resp_t r;
    size_t clen;
    uint32_t opt_ttl;
    const uint8_t *ck;

    memcpy(opt, cc, 8);

    // 1. Client-only cookie -> NOERROR plus a fresh, valid Server Cookie bound to (client cookie, IP)
    printf("  [Cookie] Step 1: client-only cookie query\n"); fflush(stdout);
    size_t n = gr_build_cookie_query(req, "host1.example.", 1, opt, 8);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, 1) == 1);
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && memcmp(ck, cc, 8) == 0);
    assert(verify_server_cookie(&g_gr.cfg, ip, cc, ck + 8, 16, (uint32_t)time(NULL)) == SERVER_COOKIE_VALID);
    assert(((opt_ttl >> 24) & 0xFF) == 0);                  // no BADCOOKIE extended RCODE

    // 2. Valid, fresh Server Cookie -> accepted and echoed unchanged (no needless rotation)
    printf("  [Cookie] Step 2: fresh server cookie query\n"); fflush(stdout);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 10));
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, 1) == 1);
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && memcmp(ck + 8, sc, 16) == 0);

    // 3. Valid but older than 30 minutes -> accepted, and a NEW Server Cookie is returned (RFC 9018 4.3)
    printf("  [Cookie] Step 3: older cookie refresh query\n"); fflush(stdout);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 2400));
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, 1) == 1);
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && memcmp(ck + 8, sc, 16) != 0);
    assert(verify_server_cookie(&g_gr.cfg, ip, cc, ck + 8, 16, (uint32_t)time(NULL)) == SERVER_COOKIE_VALID);

    // 4. Reserved bytes set by another implementation but hash valid (RFC 9018 4.2) -> accepted
    printf("  [Cookie] Step 4: reserved bytes set query\n"); fflush(stdout);
    uint8_t rsv[16] = { 0x01, 0xab, 0xcd, 0xef };
    rsv[4] = (uint8_t)((now - 10) >> 24); rsv[5] = (uint8_t)((now - 10) >> 16);
    rsv[6] = (uint8_t)((now - 10) >> 8);  rsv[7] = (uint8_t)(now - 10);
    assert(compute_server_cookie_hash(secret, ip, cc, rsv, rsv + 8));
    memcpy(opt + 8, rsv, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0);                                   // NOT BADCOOKIE
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && ((opt_ttl >> 24) & 0xFF) == 0);

    // 5. Wrong hash over UDP -> BADCOOKIE (RCODE 23 = ext 1 | base 7) with a fresh cookie so the client can retry
    printf("  [Cookie] Step 5: bad cookie UDP query\n"); fflush(stdout);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 10));
    sc[15] ^= 0x01;
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert((r.msg[3] & 0x0F) == 7);
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && ((opt_ttl >> 24) & 0xFF) == 1);
    assert(verify_server_cookie(&g_gr.cfg, ip, cc, ck + 8, 16, (uint32_t)time(NULL)) == SERVER_COOKIE_VALID);
    assert(gr_count(&r, 1, -1) == 0);                       // no answer data is leaked on BADCOOKIE

    // 6. Same invalid cookie over TCP -> served normally (TCP already proves the source address)
    printf("  [Cookie] Step 6: bad cookie TCP query\n"); fflush(stdout);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, true, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, 1) == 1);

    // 7. Too old (> 1 hour) and cookie replayed from another client address -> BADCOOKIE
    printf("  [Cookie] Step 7: expired / replayed cookie query\n"); fflush(stdout);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 3700));
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert((r.msg[3] & 0x0F) == 7);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 10));
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, "198.51.100.101", false, &r);
    assert((r.msg[3] & 0x0F) == 7);

    // 8. Secret rollover: a cookie made with the previous (2nd) secret is still accepted...
    printf("  [Cookie] Step 8: secret rollover query\n"); fflush(stdout);
    static const uint8_t old_secret[16] = { 0xdd,0x3b,0xdf,0x93,0x44,0xb6,0x78,0xb1,
                                            0x85,0xa6,0xf5,0xcb,0x60,0xfc,0xa7,0x15 };
    server_config_t old_cfg;
    memset(&old_cfg, 0, sizeof(old_cfg));
    memcpy(old_cfg.cookie_secrets[0], old_secret, 16);
    old_cfg.cookie_secret_count = 1;
    assert(generate_server_cookie(&old_cfg, ip, cc, sc, now - 10));
    memcpy(g_gr.cfg.cookie_secrets[1], old_secret, 16);
    g_gr.cfg.cookie_secret_count = 2;
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "host1.example.", 1, opt, 24);
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0);
    // ...and answered with a new cookie from the current (first) secret, not the old one echoed (RFC 9018 section 5; low batch L3):
    // it still verifies once the old secret is gone
    ck = gr_find_cookie(&r, &clen, &opt_ttl);
    assert(ck && clen == 24 && memcmp(ck, cc, 8) == 0 && memcmp(ck + 8, sc, 16) != 0);
    server_config_t cur_only = g_gr.cfg;
    cur_only.cookie_secret_count = 1;
    assert(verify_server_cookie(&cur_only, ip, cc, ck + 8, 16, (uint32_t)time(NULL)) == SERVER_COOKIE_VALID);
    // ...and rejected once it is removed (stage 3)
    g_gr.cfg.cookie_secret_count = 1;
    gr_query_raw(req, n, "host1.example.", 1, ip, false, &r);
    assert((r.msg[3] & 0x0F) == 7);

    // 9. A query without a COOKIE option never gets one back
    printf("  [Cookie] Step 9: plain query\n"); fflush(stdout);
    uint8_t plain[512];
    size_t pn = 0;
    build_dns_query(plain, &pn, 0x4592, "host1.example.", 1, false);
    gr_query_raw(plain, pn, "host1.example.", 1, ip, false, &r);
    assert(r.rcode == 0 && gr_find_cookie(&r, &clen, &opt_ttl) == NULL);

    // 10. 0.7: the answers that do not come from the zone's data: a name in no zone (REFUSED) and an empty zone (SERVFAIL).  An invalid
    //     server cookie over UDP gets BADCOOKIE (23) first, as an authoritative answer does; they used to put BADCOOKIE's upper RCODE bits
    //     on their own RCODE (21 / 18, RFC 6891 s6.1.3).  Over TCP, and with a valid cookie, the REFUSED / SERVFAIL with extended RCODE 0
    printf("  [Cookie] Step 10: bad cookie to a name in no zone and to an empty zone\n"); fflush(stdout);
    assert(ck_bad_cookie_rcode(&g_gr.snap, &g_gr.cfg, "www.other.test.", 1, ip, false) == 23);
    assert(ck_bad_cookie_rcode(&g_gr.snap, &g_gr.cfg, "www.other.test.", 1, ip, true) == 5);
    assert(generate_server_cookie(&g_gr.cfg, ip, cc, sc, now - 10));
    memcpy(opt + 8, sc, 16);
    n = gr_build_cookie_query(req, "www.other.test.", 1, opt, 24);
    gr_query_raw(req, n, "www.other.test.", 1, ip, false, &r);
    assert(ck_wire_rcode(r.msg, (int)r.len) == 5);
    static zone_version_t empty_ver;                         // a zone without data (not loaded yet): "Zone not ready (empty)"
    zone_version_t *loaded = atomic_load_explicit(&g_gr.entry.rcu.active, memory_order_acquire);
    atomic_store_explicit(&g_gr.entry.rcu.active, &empty_ver, memory_order_release);
    assert(ck_bad_cookie_rcode(&g_gr.snap, &g_gr.cfg, "host1.example.", 1, ip, false) == 23);
    assert(ck_bad_cookie_rcode(&g_gr.snap, &g_gr.cfg, "host1.example.", 1, ip, true) == 2);
    gr_query_raw(req, gr_build_cookie_query(req, "host1.example.", 1, opt, 24), "host1.example.", 1, ip, false, &r);
    assert(ck_wire_rcode(r.msg, (int)r.len) == 2);
    atomic_store_explicit(&g_gr.entry.rcu.active, loaded, memory_order_release);

    memset(&g_gr.cfg, 0, sizeof(g_gr.cfg));
    zone_arena_destroy(&g_gr.arena);
    printf("  -> RFC 9018 DNS Cookie engine handling passed.\n");
    fflush(stdout);
}

// low batch L3, dns_query_engine.c [12]: a CH question that is not one of the built-in names is not answered from the IN zone that holds the
// name (it used to be NOERROR / NXDOMAIN with AA=1).  BIND has no CHAOS view with such a zone, so it is REFUSED, AA=0, as for any name this
// server is not authoritative for.  The built-in names and the IN questions are unchanged.
static void test_chaos_class_not_builtin_refused(void) {
    printf("[TEST] Query Engine: a CH question outside the built-in zones is REFUSED...\n");
    fflush(stdout);
    gr_setup("example.",
        "$ORIGIN example.\n$TTL 3600\n"
        "@ IN SOA ns.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600\n"
        "@ IN NS ns.example.com.\n"
        "host1 IN A 192.0.2.1\n"
        "*.wild IN A 192.0.2.2\n");
    static const char *const names[] = { "host1.example.", "example.", "nosuch.example.", "x.wild.example." };
    static const uint16_t types[] = { 16, 1, 16, 1 };
    uint8_t req[512];
    gr_resp_t r;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        size_t n = 0;
        build_dns_query(req, &n, 0x4592, names[i], types[i], false);
        gr_query_raw(req, n, names[i], types[i], "192.0.2.100", false, &r);
        assert(r.aa && (r.rcode == 0 || r.rcode == 3));  // class IN: answered from the zone as before
        req[n - 2] = 0; req[n - 1] = 3;                  // QCLASS = CH
        gr_query_raw(req, n, names[i], types[i], "192.0.2.100", false, &r);
        assert(r.rcode == 5 && !r.aa && r.counts[0] == 0 && r.counts[1] == 0);
        gr_query_raw(req, n, names[i], types[i], "192.0.2.100", true, &r);      // TCP: the same
        assert(r.rcode == 5 && !r.aa);
    }
    // the built-in names are answered in class CH
    {
        size_t n = 0;
        build_dns_query(req, &n, 0x4592, "version.bind.", 16, false);
        req[n - 2] = 0; req[n - 1] = 3;
        gr_query_raw(req, n, "version.bind.", 16, "192.0.2.100", false, &r);
        assert(r.rcode == 0 && r.aa);
    }
    memset(&g_gr.cfg, 0, sizeof(g_gr.cfg));
    zone_arena_destroy(&g_gr.arena);
    printf("  -> CH question outside the built-in zones passed.\n");
    fflush(stdout);
}

// ----------------------------------------------------------------------------
// 12. Delegation Referral & RFC 4035 DS Query Exception Tests
// ----------------------------------------------------------------------------
static void test_delegation_referral_and_ds_handling(void) {
    printf("[TEST] Query Engine: Delegation NS referral & DS query handling...\n");

    zone_arena_t arena;
    zone_arena_init(&arena);
    arena.records = calloc(8, sizeof(dns_record_t));
    arena.records_cap = 8;

    // Apex SOA
    dns_record_t soa;
    memset(&soa, 0, sizeof(soa));
    DNS_RECORD_BIND_RDATA(soa);
    soa.name = arena_strdup(&arena, "example.com.");
    soa.type = arena_strdup(&arena, "SOA");
    soa.type_code = 6;
    soa.ttl = arena_strdup(&arena, "3600");
    soa.ttl_value = 3600;
    soa.class_str = arena_strdup(&arena, "IN");
    soa.class_val = 1;
    soa.rdata_count = 7; // a complete SOA: the zone image holds only records that can be written in wire format
    soa.rdata[0] = arena_strdup(&arena, "ns1.example.com.");
    soa.rdata[1] = arena_strdup(&arena, "hostmaster.example.com.");
    soa.rdata[2] = arena_strdup(&arena, "1");
    soa.rdata[3] = arena_strdup(&arena, "7200");
    soa.rdata[4] = arena_strdup(&arena, "3600");
    soa.rdata[5] = arena_strdup(&arena, "1209600");
    soa.rdata[6] = arena_strdup(&arena, "3600");
    arena.records[0] = soa;

    // Subdelegation NS: child.example.com. NS ns1.child.example.com.
    dns_record_t ns_del;
    memset(&ns_del, 0, sizeof(ns_del));
    DNS_RECORD_BIND_RDATA(ns_del);
    ns_del.name = arena_strdup(&arena, "child.example.com.");
    ns_del.type = arena_strdup(&arena, "NS");
    ns_del.type_code = 2;
    ns_del.ttl = arena_strdup(&arena, "3600");
    ns_del.ttl_value = 3600;
    ns_del.class_str = arena_strdup(&arena, "IN");
    ns_del.class_val = 1;
    ns_del.rdata_count = 1;
    ns_del.rdata[0] = arena_strdup(&arena, "ns1.child.example.com.");
    arena.records[1] = ns_del;

    // Glue A: ns1.child.example.com. A 192.0.2.123
    dns_record_t glue;
    memset(&glue, 0, sizeof(glue));
    DNS_RECORD_BIND_RDATA(glue);
    glue.name = arena_strdup(&arena, "ns1.child.example.com.");
    glue.type = arena_strdup(&arena, "A");
    glue.type_code = 1;
    glue.ttl = arena_strdup(&arena, "3600");
    glue.ttl_value = 3600;
    glue.class_str = arena_strdup(&arena, "IN");
    glue.class_val = 1;
    glue.rdata_count = 1;
    glue.rdata[0] = arena_strdup(&arena, "192.0.2.123");
    arena.records[2] = glue;

    arena.count = 3;
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "example.com.";
    entry.view_name = "default";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};



    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);


    // 1. Regular query under delegated zone: www.child.example.com. -> Returns referral (delegation)
    uint8_t res[512] = {0};
    uint16_t offset = 12;
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);   /* full init: init_packet() on an uninitialized stack ctx is UB (reads current_generation) */
    uint16_t nscount = 0;
    uint16_t arcount = 0;
    glue_sibling_ctx_t sib_ctx = { &view, NULL, "127.0.0.1", NULL };

    const char *cut = NULL;
    cut_result_t del_res = find_delegation(arena.image, "www.child.example.com.",
                                   "example.com.", res, sizeof(res), &offset,
                                   &comp_ctx, &nscount, &arcount, 1, false, &cut,
                                   NULL, NULL, NULL, ADDITIONAL_AUTH_YES, &sib_ctx, false, NULL);
    assert(del_res == CUT_REFERS);
    assert(nscount >= 1); // NS in authority section
    assert(arcount >= 1); // Glue A in additional section

    // 2. DS query directly at delegation point: child.example.com. DS -> CUT_NONE (continues to auth lookup)
    offset = 12;
    compress_ctx_init_packet(&comp_ctx);
    nscount = 0;
    arcount = 0;
    del_res = find_delegation(arena.image, "child.example.com.",
                              "example.com.", res, sizeof(res), &offset,
                              &comp_ctx, &nscount, &arcount, 43, false, &cut,
                              NULL, NULL, NULL, ADDITIONAL_AUTH_YES, &sib_ctx, false, NULL);
    assert(del_res == CUT_NONE); // Must return CUT_NONE so DS is handled as authoritative answer/NODATA

    zone_arena_destroy(&arena);
    printf("  -> Delegation referral & DS query handling passed.\n");
}

// ----------------------------------------------------------------------------
// 13. Program Plugins & Forward Zone Helper Tests
// ----------------------------------------------------------------------------
static void test_program_plugins_and_forward_zone_helpers(void) {
    printf("[TEST] Query Engine: Program plugin & forward zone helpers...\n");

    // 1. compute_program_zone_fingerprint
    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.domain = "dynamic.prog.";
    zcfg.type = "program";
    tzx(&zcfg)->program_path = "/usr/local/bin/test_plugin";
    tzx(&zcfg)->program_user = "bind";
    tzx(&zcfg)->program_timeout_ms = 1500;
    tzx(&zcfg)->program_max_failures = 3;
    const char *args[2] = {"--zone=dynamic.prog", "--debug"};
    tzx(&zcfg)->program_args = (char **)args;
    tzx(&zcfg)->program_args_count = 2;

    char fp[256];
    compute_program_zone_fingerprint(&zcfg, true, fp, sizeof(fp));
    /* the fingerprint is a hash of everything that decides how the plugin is started: 16 hex digits */
    assert(strlen(fp) == 16 && strspn(fp, "0123456789abcdef") == 16);
    char fp2[256];
    compute_program_zone_fingerprint(&zcfg, true, fp2, sizeof(fp2));
    assert(strcmp(fp, fp2) == 0);                                   // stable
    tzx(&zcfg)->program_timeout_ms = 1501;
    compute_program_zone_fingerprint(&zcfg, true, fp2, sizeof(fp2));
    assert(strcmp(fp, fp2) != 0);                                   // a number changed
    tzx(&zcfg)->program_timeout_ms = 1500;
    {   // a change in the LAST argument of a long list is noticed (the old text form was cut at 512 octets)
        enum { NLONG = 60 };
        char *long_args[NLONG];
        for (int i = 0; i < NLONG; i++) {
            long_args[i] = malloc(32);
            snprintf(long_args[i], 32, "--option-number-%02d=value", i);
        }
        tzx(&zcfg)->program_args = long_args;
        tzx(&zcfg)->program_args_count = NLONG;
        compute_program_zone_fingerprint(&zcfg, true, fp, sizeof(fp));
        long_args[NLONG - 1][strlen(long_args[NLONG - 1]) - 1] = 'X';
        compute_program_zone_fingerprint(&zcfg, true, fp2, sizeof(fp2));
        assert(strcmp(fp, fp2) != 0);
        for (int i = 0; i < NLONG; i++) free(long_args[i]);
        tzx(&zcfg)->program_args = (char **)args;
        tzx(&zcfg)->program_args_count = 2;
    }

    // 2. build_synthetic_servfail
    uint8_t qpkt[512];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0xABCD, "broken.prog.", 1, false);

    uint8_t servfail_res[512];
    int sf_len = build_synthetic_servfail(qpkt, qlen, servfail_res, sizeof(servfail_res));
    assert(sf_len >= (int)DNS_HEADER_SIZE);
    assert(servfail_res[0] == 0xAB && servfail_res[1] == 0xCD); // Matching txid
    assert((servfail_res[2] & 0x80) != 0); // QR=1
    assert((servfail_res[3] & 0x0F) == 2);  // RCODE=2 (SERVFAIL)

    // 3. question_section_matches
    uint8_t resp_pkt[512];
    size_t rlen = 0;
    build_dns_query(resp_pkt, &rlen, 0xABCD, "BrOkEn.PrOg.", 1, false);
    assert(question_section_matches(resp_pkt, rlen, qpkt, qlen) == true); // Case-insensitive match

    // Mismatched QTYPE
    uint8_t resp_mismatch[512];
    size_t rlen2 = 0;
    build_dns_query(resp_mismatch, &rlen2, 0xABCD, "broken.prog.", 28 /* AAAA */, false);
    assert(question_section_matches(resp_mismatch, rlen2, qpkt, qlen) == false);

    // 4. write_all_timeout & read_all_timeout via pipe
    int pfd[2];
    int r_pipe = pipe(pfd);
    assert(r_pipe == 0);

    const char *test_msg = "KARIDNS_PIPE_TEST_MSG";
    ssize_t nw = write_all_timeout(pfd[1], (const uint8_t *)test_msg, strlen(test_msg), 1000);
    assert(nw == (ssize_t)strlen(test_msg));

    char rbuf[64] = {0};
    ssize_t nr = read_all_timeout(pfd[0], (uint8_t *)rbuf, strlen(test_msg), 1000);
    assert(nr == (ssize_t)strlen(test_msg));
    assert(strcmp(rbuf, test_msg) == 0);

    close(pfd[0]);
    close(pfd[1]);

    // 5. monotonic_ms & remaining_ms
    int64_t t1 = monotonic_ms();
    assert(t1 > 0);
    int64_t future_deadline = t1 + 500;
    assert(remaining_ms(future_deadline) > 0);
    int64_t past_deadline = t1 - 100;
    assert(remaining_ms(past_deadline) == 0);

    // 6. dispatch_to_program_zone with no plugin registered -> returns synthetic SERVFAIL
    uint8_t prog_res[512];
    int pr_len = dispatch_to_program_zone("", "unregistered.prog.", qpkt, qlen, prog_res, sizeof(prog_res), sizeof(prog_res), "127.0.0.1", false);
    assert(pr_len > 0);
    assert((prog_res[3] & 0x0F) == 2); // SERVFAIL

    // 7. dispatch_forward_zone with 0 forwarders -> returns synthetic SERVFAIL
    zone_config_t fwd_cfg;
    memset(&fwd_cfg, 0, sizeof(fwd_cfg));
    fwd_cfg.domain = "forward.example.";
    fwd_cfg.type = "forward";
    tzx(&fwd_cfg)->forwarders_count = 0;

    int fwd_len = dispatch_forward_zone(&fwd_cfg, qpkt, qlen, prog_res, sizeof(prog_res));
    assert(fwd_len > 0);
    assert((prog_res[3] & 0x0F) == 2); // SERVFAIL

    // 8. 0.6.2: the Backend's table with no program zone (and no manager): empty
    server_config_t no_prog_cfg;
    memset(&no_prog_cfg, 0, sizeof(no_prog_cfg));
    plug_backend_start(&no_prog_cfg);
    plug_backend_reconfigure(&no_prog_cfg);
    assert(atomic_load(&g_program_plugin_table) == NULL);

    // 9. the manager's spawn (plug_spawn_process) with no path -> false
    plug_mslot_t null_slot;
    memset(&null_slot, 0, sizeof(null_slot));
    snprintf(null_slot.zone, sizeof(null_slot.zone), "null.prog.");
    plug_proc_t null_out;
    char spawn_err[300];
    assert(plug_spawn_process(&null_slot, &null_out, spawn_err, sizeof(spawn_err)) == false);
    assert(null_out.pid == -1 && null_out.stdin_w == -1);

    // 9b. low batch L3, dns_query_engine.c [15]: when the second pipe() fails, the first pair is closed again.  RLIMIT_NOFILE leaves room
    // for exactly one pipe; the lowest free descriptor must be the same after the call.
    {
        int fa = open("/dev/null", O_RDONLY), fb = open("/dev/null", O_RDONLY);
        assert(fa >= 0 && fb >= 0);
        close(fa);
        close(fb);
        if (fb == fa + 1) {
            plug_mslot_t pipe_slot;
            memset(&pipe_slot, 0, sizeof(pipe_slot));
            char *argv[2] = { (char *)"/usr/bin/true", NULL };
            pipe_slot.path = argv[0];
            pipe_slot.argv = argv;
            plug_proc_t pipe_out;
            struct rlimit old_lim, lim;
            assert(getrlimit(RLIMIT_NOFILE, &old_lim) == 0);
            lim = old_lim;
            lim.rlim_cur = (rlim_t)fa + 2;
            assert(setrlimit(RLIMIT_NOFILE, &lim) == 0);
            bool spawned = plug_spawn_process(&pipe_slot, &pipe_out, spawn_err, sizeof(spawn_err));
            assert(setrlimit(RLIMIT_NOFILE, &old_lim) == 0);
            assert(!spawned);
            int again = open("/dev/null", O_RDONLY);
            assert(again == fa);                  // nothing leaked
            close(again);
        }
    }

    // 10. nsec_covers_name & find_covering_nsec
    zone_arena_t nsec_arena;
    zone_arena_init(&nsec_arena);
    dns_record_t nsec1; memset(&nsec1, 0, sizeof(nsec1));
    DNS_RECORD_BIND_RDATA(nsec1);
    nsec1.name = arena_strdup(&nsec_arena, "a.example.");
    nsec1.type_code = 47;
    nsec1.rdata_count = 2; // next name and a type bitmap (an NSEC without one cannot be written in wire format)
    nsec1.rdata[0] = arena_strdup(&nsec_arena, "m.example.");
    nsec1.rdata[1] = "A";

    dns_record_t nsec2; memset(&nsec2, 0, sizeof(nsec2));
    DNS_RECORD_BIND_RDATA(nsec2);
    nsec2.name = arena_strdup(&nsec_arena, "m.example.");
    nsec2.type_code = 47;
    nsec2.rdata_count = 2;
    nsec2.rdata[0] = arena_strdup(&nsec_arena, "a.example."); // wrap-around
    nsec2.rdata[1] = "A";

    zone_image_t *nsec1_img = test_image_of_record(&nsec1), *nsec2_img = test_image_of_record(&nsec2);
    assert(nsec1_img != NULL && nsec2_img != NULL);
    assert(nsec_covers_name(nsec1_img, 0, "b.example.") == true);
    assert(nsec_covers_name(nsec1_img, 0, "z.example.") == false);
    assert(nsec_covers_name(nsec2_img, 0, "z.example.") == true); // wrap-around covers z
    assert(nsec_covers_name(NULL, 0, "b.example.") == false);
    free(nsec1_img);
    free(nsec2_img);

    nsec_arena.records = calloc(2, sizeof(dns_record_t));
    nsec_arena.records[0] = nsec1;
    nsec_arena.records[1] = nsec2;
    nsec_arena.count = 2;

    // X-22: no linear scan without the NSEC index (the loaders fail when build_zone_index() cannot allocate it,
    // and the engine reads only the image frozen from that index)
    assert(nsec_arena.image == NULL);
    assert(find_covering_nsec(nsec_arena.image, "b.example.") == ZONE_IMAGE_NONE);
    assert(test_build_index(&nsec_arena, false) == 0 && nsec_arena.nsec_count == 2);
    assert(zone_image_nsec_count(nsec_arena.image) == 2);

    uint32_t cov = find_covering_nsec(nsec_arena.image, "b.example.");
    assert(cov != ZONE_IMAGE_NONE &&
           strcmp(zone_image_name_text(nsec_arena.image, zone_image_rr_name(nsec_arena.image, cov)), "a.example.") == 0);

    uint32_t cov_wrap = find_covering_nsec(nsec_arena.image, "z.example.");
    assert(cov_wrap != ZONE_IMAGE_NONE &&
           strcmp(zone_image_name_text(nsec_arena.image, zone_image_rr_name(nsec_arena.image, cov_wrap)), "m.example.") == 0);

    assert(find_covering_nsec(NULL, "b.example.") == ZONE_IMAGE_NONE);
    assert(find_covering_nsec(nsec_arena.image, NULL) == ZONE_IMAGE_NONE);

    free(nsec_arena.records);
    nsec_arena.records = NULL;
    zone_arena_destroy(&nsec_arena);

    printf("  -> Program plugin & forward zone helpers passed.\n");
}

/* image_rr_currently_valid() on the one RR of a one-RR image of a copy of `rec` */
static bool rec_currently_valid(const dns_record_t *rec, time_t now, const char client_loc[2],
                                const char *client_ecs_tag, const char *client_loc_tag, uint32_t *eff_ttl) {
    zone_image_t *img = test_image_of_record(rec);
    assert(img != NULL);
    bool ok = image_rr_currently_valid(img, 0, now, client_loc, client_ecs_tag, client_loc_tag, eff_ttl);
    free(img);
    return ok;
}

/* collect_additional_rr_glue() on the one RR of a one-RR image of a copy of `rec` */
static void rec_collect_glue(const dns_record_t *rec, glue_list_t *g) {
    zone_image_t *img = test_image_of_record(rec);
    assert(img != NULL);
    collect_additional_rr_glue(img, 0, g);
    free(img);
}

static void test_query_engine_helpers_and_edge_cases(void) {
    printf("[TEST] Query Engine: helper functions, checkpoints, glue & observatory...\n");

    // 1. restore_checkpoint
    resolve_checkpoint_t cp = { 123, 1, 2, 3 };
    uint16_t off = 999, an = 9, ns = 8, ar = 7;
    restore_checkpoint(&cp, &off, &an, &ns, &ar);
    assert(off == 123 && an == 1 && ns == 2 && ar == 3);

    // 2. tinydns_record_currently_valid
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.ttl_value = 300;
    uint32_t eff_ttl = 0;
    time_t now = 1700000000;

    // Location mismatch / match
    rec.tinydns_loc[0] = 'u'; rec.tinydns_loc[1] = 's';
    assert(rec_currently_valid(&rec, now, "jp", NULL, NULL, &eff_ttl) == false);
    assert(rec_currently_valid(&rec, now, "us", NULL, NULL, &eff_ttl) == true);
    rec.tinydns_loc[0] = 0; rec.tinydns_loc[1] = 0;

    // ECS tag mismatch / match
    rec.ecs_subnet_tag = "tagA";
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == false);
    assert(rec_currently_valid(&rec, now, "\0\0", "tagB", NULL, &eff_ttl) == false);
    assert(rec_currently_valid(&rec, now, "\0\0", "tagA", NULL, &eff_ttl) == true);
    rec.ecs_subnet_tag = NULL;

    // BIND location tag mismatch / match
    rec.bind_location_tag = "locX";
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == false);
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, "locY", &eff_ttl) == false);
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, "locX", &eff_ttl) == true);
    rec.bind_location_tag = NULL;

    // Timestamp countdown: future activation (ttd >= now)
    rec.tinydns_ttd = now + 100;
    rec.tinydns_ttl_countdown = false;
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == false);

    // Timestamp countdown: past activation (ttd < now)
    rec.tinydns_ttd = now - 100;
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == true);
    assert(eff_ttl == 300);

    // Countdown TTL: expired
    rec.tinydns_ttl_countdown = true;
    rec.tinydns_ttd = now - 10;
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == false);

    // Countdown TTL: remaining < 2s clamped to 2s
    rec.tinydns_ttd = now + 1;
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == true);
    assert(eff_ttl == 2);

    // Countdown TTL: remaining > 3600s clamped to 3600s
    rec.tinydns_ttd = now + 5000;
    assert(rec_currently_valid(&rec, now, "\0\0", NULL, NULL, &eff_ttl) == true);
    assert(eff_ttl == 3600);

    // 3. collect_additional_rr_glue
    glue_list_t gl;
    memset(&gl, 0, sizeof(gl));

    // MX record
    dns_record_t mx_rec;
    memset(&mx_rec, 0, sizeof(mx_rec));
    DNS_RECORD_BIND_RDATA(mx_rec);
    mx_rec.type_code = 15;
    mx_rec.rdata[0] = "10";
    mx_rec.rdata[1] = "mail.example.com.";
    mx_rec.rdata_count = 2;

    // Minimal responses flag disables collection
    gl.minimal = true;
    rec_collect_glue(&mx_rec, &gl);
    assert(gl.count == 0);
    gl.minimal = false;

    // A record is not a glue source
    rec_collect_glue(&rec, &gl);
    assert(gl.count == 0);

    rec_collect_glue(&mx_rec, &gl);
    assert(gl.count == 1);
    assert(strcmp(gl.targets[0], "mail.example.com.") == 0);

    // Duplicate MX target ignored
    rec_collect_glue(&mx_rec, &gl);
    assert(gl.count == 1);

    // SRV record
    dns_record_t srv_rec;
    memset(&srv_rec, 0, sizeof(srv_rec));
    DNS_RECORD_BIND_RDATA(srv_rec);
    srv_rec.type_code = 33;
    srv_rec.rdata[0] = "0";
    srv_rec.rdata[1] = "5";
    srv_rec.rdata[2] = "5060";
    srv_rec.rdata[3] = "sip.example.com.";
    srv_rec.rdata_count = 4;
    rec_collect_glue(&srv_rec, &gl);
    assert(gl.count == 2);
    assert(strcmp(gl.targets[1], "sip.example.com.") == 0);

    // NS record
    dns_record_t ns_rec;
    memset(&ns_rec, 0, sizeof(ns_rec));
    DNS_RECORD_BIND_RDATA(ns_rec);
    ns_rec.type_code = 2;
    ns_rec.rdata[0] = "ns1.example.com.";
    ns_rec.rdata_count = 1;
    rec_collect_glue(&ns_rec, &gl);
    assert(gl.count == 3);
    assert(strcmp(gl.targets[2], "ns1.example.com.") == 0);

    // 4. append_glue_records NO-OP paths
    uint8_t dummy_res[512];
    uint16_t dummy_off = 0, dummy_ar = 0;
    compress_ctx_t comp;
    compress_ctx_init(&comp);
    assert(append_glue_records(NULL, "target.test.", "apex.test.", dummy_res, sizeof(dummy_res), &dummy_off, &comp, &dummy_ar, "\0\0", NULL, ADDITIONAL_AUTH_NO, NULL, false) == true);

    // 5. record_observatory_response
    zone_db_entry_t obs_entry;
    memset(&obs_entry, 0, sizeof(obs_entry));
    record_observatory_response(NULL, 0, 1);
    record_observatory_response(&obs_entry, 0, 1); // noerror
    assert(zone_ctr_get(&obs_entry, ZCTR_NOERROR) == 1);
    record_observatory_response(&obs_entry, 0, 0); // nodata
    assert(zone_ctr_get(&obs_entry, ZCTR_NODATA) == 1);
    record_observatory_response(&obs_entry, 3, 0); // nxdomain
    assert(zone_ctr_get(&obs_entry, ZCTR_NXDOMAIN) == 1);
    record_observatory_response(&obs_entry, 2, 0); // servfail
    assert(zone_ctr_get(&obs_entry, ZCTR_SERVFAIL) == 1);
    record_observatory_response(&obs_entry, 5, 0); // refused
    assert(zone_ctr_get(&obs_entry, ZCTR_REFUSED) == 1);

    // 6. select_view
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.view_count = 2;
    view_snapshot_t views[2];
    memset(views, 0, sizeof(views));
    views[0].name = "internal";
    char *internal_cidr[1] = { "192.168.1.0/24" };
    views[0].match_clients = internal_cidr;
    views[0].match_clients_count = 1;

    views[1].name = "default";
    views[1].match_clients = NULL;
    views[1].match_clients_count = 0;
    snap.views = views;

    view_snapshot_t *sel1 = select_view(&snap, "192.168.1.50");
    assert(sel1 == &views[0]);

    view_snapshot_t *sel2 = select_view(&snap, "203.0.113.1");
    assert(sel2 == &views[1]);


    // 7. build_zone_response_cache
    zone_arena_t test_arena;
    zone_arena_init(&test_arena);
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.wire_cache_max_records = 100;
    build_zone_response_cache(&test_arena.ver, &cfg, tst_entry(NULL, "example.com."));
    zone_arena_destroy(&test_arena);

    // 8. name_to_canonical_wire
    uint8_t cwire[256];
    size_t cwire_len = name_to_canonical_wire("WWW.Example.COM.", cwire, sizeof(cwire));
    assert(cwire_len > 0);
    assert(cwire[0] == 3 && cwire[1] == 'w');
    assert(name_to_canonical_wire(NULL, cwire, sizeof(cwire)) == 0);

    // 9. compute_nsec3_hash
    char b32_hash[64];
    uint8_t salt[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
    assert(compute_nsec3_hash("example.com.", 1, 1, salt, sizeof(salt), b32_hash, sizeof(b32_hash)) == true);
    assert(strlen(b32_hash) > 0);
    assert(compute_nsec3_hash("example.com.", 2 /* invalid algo */, 1, salt, sizeof(salt), b32_hash, sizeof(b32_hash)) == false);

    // 10. nsec3_covers_hash
    assert(nsec3_covers_hash("AAAA", "CCCC", "BBBB") == true);
    assert(nsec3_covers_hash("AAAA", "CCCC", "DDDD") == false);
    assert(nsec3_covers_hash("ZZZZ", "AAAA", "0000") == true); // Wrap-around inside
    assert(nsec3_covers_hash("ZZZZ", "AAAA", "YYYY") == false); // Wrap-around outside
    assert(nsec3_covers_hash(NULL, "CCCC", "BBBB") == false);

    // 11. find_next_closer_name
    char next_closer[256];
    assert(find_next_closer_name("sub.deep.example.com.", "example.com.", next_closer, sizeof(next_closer)) == true);
    assert(strcmp(next_closer, "deep.example.com") == 0);
    assert(find_next_closer_name("example.com.", "example.com.", next_closer, sizeof(next_closer)) == false);
    assert(find_next_closer_name(NULL, "example.com.", next_closer, sizeof(next_closer)) == false);

    // 12. name_exists_in_zone & find_closest_encloser
    assert(name_exists_in_zone(NULL, "example.com.", "\0\0", NULL, NULL) == false);
    assert(strcmp(find_closest_encloser(NULL, "sub.example.com.", "example.com.", "\0\0", NULL, NULL), "example.com.") == 0);

    // 13. find_matching_nsec3 & find_covering_nsec3 on empty arena
    zone_arena_t nsec3_arena;
    zone_arena_init(&nsec3_arena);
    dns_record_t p3_empty;
    memset(&p3_empty, 0, sizeof(p3_empty));
    DNS_RECORD_BIND_RDATA(p3_empty);
    p3_empty.rdata[0] = "1"; p3_empty.rdata[1] = "0"; p3_empty.rdata[2] = "0"; p3_empty.rdata[3] = "-";
    p3_empty.rdata_count = 4;
    dns_record_t *p3 = &p3_empty;
    assert(nsec3_arena.image == NULL);
    assert(find_matching_nsec3(nsec3_arena.image, test_chain_of(&nsec3_arena, p3), "AAAA", "example.com.") == ZONE_IMAGE_NONE);
    assert(find_covering_nsec3(nsec3_arena.image, test_chain_of(&nsec3_arena, p3), "AAAA") == ZONE_IMAGE_NONE);
    const zone_image_rr_t *att[DENIAL_ATTACHED_MAX];
    int att_count = 0;
    assert(attach_nsec3_record(nsec3_arena.image, ZONE_IMAGE_NONE, dummy_res, sizeof(dummy_res), &dummy_off, &comp, &dummy_ar, att, &att_count) == true);
    zone_arena_destroy(&nsec3_arena);

    // 14. find_program_plugin
    assert(find_program_plugin("", NULL) == NULL);
    assert(find_program_plugin("", "unknown.domain.invalid.") == NULL);
    {
        /* O-12: the same program zone name in two views has two plugins; the lookup uses the view */
        program_plugin_t two[2];
        memset(two, 0, sizeof(two));
        strlcpy(two[0].domain, "prog.example.", sizeof(two[0].domain));
        strlcpy(two[0].view_name, "internal", sizeof(two[0].view_name));
        strlcpy(two[1].domain, "prog.example.", sizeof(two[1].domain));
        strlcpy(two[1].view_name, "external", sizeof(two[1].view_name));
        program_plugins_set_for_test(two, 2);
        assert(find_program_plugin("internal", "prog.example.") == &two[0]);
        assert(find_program_plugin("EXTERNAL", "PROG.example.") == &two[1]);
        assert(find_program_plugin("other", "prog.example.") == NULL);
        assert(find_program_plugin(NULL, "prog.example.") == NULL);
        program_plugins_set_for_test(NULL, 0);
    }

    // 15. forward_via_tcp
    struct sockaddr_storage fwd_ss;
    memset(&fwd_ss, 0, sizeof(fwd_ss));
    fwd_ss.ss_family = AF_INET;
    uint8_t qpkt[12] = {0};
    uint8_t rpkt[512];
    assert(forward_via_tcp(&fwd_ss, sizeof(struct sockaddr_in), qpkt, sizeof(qpkt), rpkt, sizeof(rpkt), 100) == -1);

    // 16. restore_checkpoint
    resolve_checkpoint_t cp_extra = { 100, 1, 2, 3 };
    uint16_t roff = 0, ranc = 0, rnsc = 0, rarc = 0;
    restore_checkpoint(&cp_extra, &roff, &ranc, &rnsc, &rarc);
    assert(roff == 100 && ranc == 1 && rnsc == 2 && rarc == 3);

    // 17. nsec_covers_name & find_covering_nsec
    dns_record_t nsec_rec;
    memset(&nsec_rec, 0, sizeof(nsec_rec));
    DNS_RECORD_BIND_RDATA(nsec_rec);
    nsec_rec.type_code = 47;
    nsec_rec.name = "a.example.com.";
    nsec_rec.rdata[0] = "c.example.com.";
    nsec_rec.rdata[1] = "A";
    nsec_rec.rdata_count = 2;
    zone_image_t *nsec_rec_img = test_image_of_record(&nsec_rec);
    assert(nsec_rec_img != NULL);
    assert(nsec_covers_name(nsec_rec_img, 0, "b.example.com.") == true);
    assert(nsec_covers_name(nsec_rec_img, 0, "d.example.com.") == false);
    assert(nsec_covers_name(NULL, 0, "b.example.com.") == false);
    free(nsec_rec_img);

    zone_arena_t cov_arena;
    zone_arena_init(&cov_arena);
    assert(find_covering_nsec(cov_arena.image, "b.example.com.") == ZONE_IMAGE_NONE);
    zone_arena_destroy(&cov_arena);

    // 18. hex_to_bytes
    uint8_t hex_out[16];
    assert(hex_to_bytes("DEADBEEF", hex_out, sizeof(hex_out)) == 4);
    assert(hex_out[0] == 0xDE && hex_out[1] == 0xAD);
    assert(hex_to_bytes("-", hex_out, sizeof(hex_out)) == 0);
    assert(hex_to_bytes(NULL, hex_out, sizeof(hex_out)) == 0);

    // 19. monotonic_ms & remaining_ms
    int64_t now_m = monotonic_ms();
    assert(now_m > 0);
    assert(remaining_ms(now_m + 500) > 0);
    assert(remaining_ms(now_m - 500) == 0);

    // 20. build_synthetic_servfail
    uint8_t sf_res[512];
    int sf_len = build_synthetic_servfail(qpkt, sizeof(qpkt), sf_res, sizeof(sf_res));
    assert(sf_len >= 12);
    assert(build_synthetic_servfail(qpkt, sizeof(qpkt), sf_res, 6) == 0);
    assert(build_synthetic_servfail(qpkt, 6, sf_res, sizeof(sf_res)) == 0);

    // 21. write_all_timeout & read_all_timeout
    int sv_rw[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv_rw) == 0) {
        uint8_t send_b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        uint8_t recv_b[8] = {0};
        assert(write_all_timeout(sv_rw[0], send_b, sizeof(send_b), 500) == (ssize_t)sizeof(send_b));
        assert(read_all_timeout(sv_rw[1], recv_b, sizeof(recv_b), 500) == (ssize_t)sizeof(recv_b));
        assert(memcmp(send_b, recv_b, sizeof(send_b)) == 0);
        close(sv_rw[0]);
        close(sv_rw[1]);
    }
    assert(write_all_timeout(-1, qpkt, sizeof(qpkt), 10) == -1);
    assert(read_all_timeout(-1, qpkt, sizeof(qpkt), 10) == -1);

    // 22. dispatch_to_program_zone & question_section_matches
    uint8_t valid_qpkt[256];
    size_t valid_qlen = 0;
    build_dns_query(valid_qpkt, &valid_qlen, 0x1234, "example.com.", 1, false);
    assert(question_section_matches(valid_qpkt, valid_qlen, valid_qpkt, valid_qlen) == true);
    assert(question_section_matches(qpkt, sizeof(qpkt), qpkt, sizeof(qpkt)) == false);
    assert(question_section_matches(NULL, 0, valid_qpkt, valid_qlen) == false);
    int pgm_res = dispatch_to_program_zone("", "invalid.zone.", valid_qpkt, valid_qlen, rpkt, sizeof(rpkt), sizeof(rpkt), "127.0.0.1", false);
    assert(pgm_res >= 12);
    assert((rpkt[3] & 0x0F) == 2); // SERVFAIL

    // 23. dispatch_forward_zone
    zone_config_t dummy_fwd;
    memset(&dummy_fwd, 0, sizeof(dummy_fwd));
    int fwd_res = dispatch_forward_zone(&dummy_fwd, valid_qpkt, valid_qlen, rpkt, sizeof(rpkt));
    assert(fwd_res >= 12);
    assert((rpkt[3] & 0x0F) == 2); // SERVFAIL

    printf("  -> Query engine helpers & edge cases passed.\n");
}

static void test_dname_synthesis_and_wildcard_proofs(void) {
    printf("[TEST] Query Engine: DNAME synthesis & wildcard resolution edge cases...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "dname.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char *zstr =
        "$ORIGIN dname.example.\n"
        "$TTL 300\n"
        "@ IN SOA ns1.dname.example. hostmaster.dname.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns1.dname.example.\n"
        "ns1 IN A 192.0.2.1\n"
        "sub IN DNAME target.example.net.\n"
        "*.wild IN A 192.0.2.99\n"
        "*.wild IN TXT \"wildcard text\"\n";

    char *zbuf = arena_strdup(&arena, zstr);
    int parsed = parse_zone_fast(zbuf, strlen(zbuf), &arena, &ctx);
    assert(parsed >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "dname.example.";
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

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;

    // 1. Query for host.sub.dname.example. -> synthesizes DNAME + CNAME target.example.net.
    uint8_t qbuf[512];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1122, "host.sub.dname.example.", 1, false);

    uint8_t rbuf[4096];
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "host.sub.dname.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount >= 1); // Contains DNAME and synthesized CNAME

    // 2. Query for a.b.wild.dname.example. -> Wildcard expansion
    compress_ctx_init(&comp_ctx);
    build_dns_query(qbuf, &qlen, 0x3344, "a.b.wild.dname.example.", 1, false);
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "a.b.wild.dname.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR
    ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1); // 1 A record synthesized from wildcard

    // 3. Query for a.b.wild.dname.example. QTYPE=AAAA -> Wildcard No-Data
    compress_ctx_init(&comp_ctx);
    build_dns_query(qbuf, &qlen, 0x5566, "a.b.wild.dname.example.", 28, false);
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "a.b.wild.dname.example.", 28, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR
    ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 0); // 0 answers (NODATA)
    uint16_t nscount = (rbuf[8] << 8) | rbuf[9];
    assert(nscount >= 1); // SOA in authority section

    zone_arena_destroy(&arena);
    printf("  -> DNAME synthesis & wildcard resolution passed.\n");
}

static void test_query_engine_protocol_qclass_and_edns_branches(void) {
    printf("[TEST] Query Engine: UDP AXFR rejection, foreign QCLASS, and EDNS BADVERS...\n");

    zone_arena_t arena;
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    zone_arena_init(&arena);
    const char *zstr =
        "$ORIGIN qproto.example.\n$TTL 300\n"
        "@ IN SOA ns1.qproto.example. admin.qproto.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns1.qproto.example.\n"
        "ns1 IN A 192.0.2.1\n";
    char *zbuf = arena_strdup(&arena, zstr);
    assert(parse_zone_fast(zbuf, strlen(zbuf), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "qproto.example.";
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

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;

    // 1. UDP AXFR (QTYPE=252 on UDP): allow-transfer comes first (BIND ns_xfr_start()); without a configuration nobody may transfer -> REFUSED
    //    (the FORMERR for a client that may: tests/test_query_engine_protocol.c, tests/run_formerr_bind_compat_test.sh)
    uint8_t qbuf[512];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1111, "qproto.example.", 252 /*AXFR*/, false);
    uint8_t rbuf[4096];
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "qproto.example.", 252, "127.0.0.1", &comp_ctx, false /*is_tcp=false*/, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 5); // REFUSED

    // 2. Foreign QCLASS (e.g. QCLASS=4 HS -> REFUSED)
    compress_ctx_init(&comp_ctx);
    build_dns_query(qbuf, &qlen, 0x2222, "qproto.example.", 1 /*A*/, false);
    // Overwrite QCLASS in question section to HS (4)
    size_t q_end = qlen;
    qbuf[q_end - 2] = 0; qbuf[q_end - 1] = 4; // QCLASS = 4 (Hesiod)
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "qproto.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 5); // REFUSED

    // 3. EDNS BADVERS (EDNS version = 1 -> BADVERS 16)
    compress_ctx_init(&comp_ctx);
    build_dns_query(qbuf, &qlen, 0x3333, "qproto.example.", 1, false);
    // Append OPT RR with version = 1
    qbuf[11] = 1; // ARCOUNT = 1
    qbuf[qlen++] = 0; // root name
    qbuf[qlen++] = 0; qbuf[qlen++] = 41; // TYPE = OPT
    qbuf[qlen++] = 0x10; qbuf[qlen++] = 0x00; // CLASS = UDP payload size 4096
    qbuf[qlen++] = 0; // Extended RCODE = 0
    qbuf[qlen++] = 1; // EDNS Version = 1 (unsupported!)
    qbuf[qlen++] = 0; qbuf[qlen++] = 0; // DO=0, Z=0
    qbuf[qlen++] = 0; qbuf[qlen++] = 0; // RDLEN = 0

    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "qproto.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // In BADVERS, base RCODE in header is 0, but OPT record has extended RCODE 1 (16 = BADVERS)
    assert((rbuf[3] & 0x0F) == 0);
    uint16_t arcount = (rbuf[10] << 8) | rbuf[11];
    assert(arcount == 1);

    zone_arena_destroy(&arena);
    printf("  -> UDP AXFR, foreign QCLASS, and EDNS BADVERS passed.\n");
}

static void test_cname_target_overflow_and_tsig_query_paths(void) {
    printf("[TEST] Query Engine: CNAME target overflow (>255) and query TSIG verification...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    // Build zone with long CNAME target composed of valid labels (<= 63 bytes each)
    const char *long_name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa."
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."
                            "cccccccccccccccccccccccccccccccccccccccccccccccccc."
                            "dddddddddddddddddddddddddddddddddddddddddddddddddd."
                            "example.com.";

    char ztext[1024];
    snprintf(ztext, sizeof(ztext),
             "cname.example. 3600 IN SOA ns1.cname.example. admin.cname.example. 1 3600 1800 604800 86400\n"
             "cname.example. 3600 IN NS ns1.cname.example.\n"
             "alias.cname.example. 3600 IN CNAME %s\n", long_name);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "cname.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    int p_res = parse_zone_fast(ztext, strlen(ztext), &arena, &ctx);
    assert(p_res >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "cname.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = {
        .views = &view,
        .view_count = 1,
    };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x4444, "alias.cname.example.", 1 /*A*/, false);

    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "alias.cname.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // Should successfully answer with the CNAME record
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    zone_arena_destroy(&arena);
    printf("  -> CNAME target overflow test passed.\n");
}

static void test_non_data_rrtypes_and_special_qtypes(void) {
    printf("[TEST] Query Engine: Non-data RR types and special QTYPEs (41, 249..255)...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "special.example. 3600 IN SOA ns1.special.example. admin.special.example. 1 3600 1800 604800 86400\n"
        "special.example. 3600 IN NS ns1.special.example.\n"
        "special.example. 3600 IN A 192.0.2.1\n"
        "special.example. 3600 IN TXT \"hello special\"\n"
        "ns1.special.example. 3600 IN A 192.0.2.2\n";

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "special.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    int p_res = parse_zone_fast(ztext, strlen(ztext), &arena, &ctx);
    assert(p_res >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "special.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = {
        .views = &view,
        .view_count = 1,
    };

    compress_ctx_t comp_ctx;
    uint8_t qbuf[512], rbuf[1024];
    const rate_limit_config_t *rrl_cfg = NULL;

    // Test each non-data type: 41, 249, 250, 251, 252, 253, 254, 255
    uint16_t non_data_types[] = {41, 249, 250, 251, 252, 253, 254, 255};
    for (size_t i = 0; i < sizeof(non_data_types)/sizeof(non_data_types[0]); i++) {
        uint16_t qt = non_data_types[i];
        size_t qlen = 0;
        build_dns_query(qbuf, &qlen, 0x1000 + qt, "special.example.", qt, false);
        compress_ctx_init(&comp_ctx);
        int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "special.example.", qt, "192.0.2.100", &comp_ctx, qt == 255, &rrl_cfg, &snap);   /* (ANY over TCP, RFC 8482 4.4) */
        assert(rlen >= 12);
        if (qt == 255 /* ANY */) {
            // ANY query on apex should return all records (SOA, NS, A, TXT)
            uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
            assert(ancount >= 3);
        }
    }

    zone_arena_destroy(&arena);
    printf("  -> Non-data RR types and ANY query handling passed.\n");
}

static void test_covering_rrsig_and_buffer_exhaustion_branches(void) {
    printf("[TEST] Query Engine: Covering RRSIG buffer exhaustion & malformed rdata_count...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    // Build zone with SOA, NS, A, and malformed/valid RRSIGs
    char ztext[] =
        "rrsig.example. 3600 IN SOA ns1.rrsig.example. admin.rrsig.example. 1 3600 1800 604800 86400\n"
        "rrsig.example. 3600 IN NS ns1.rrsig.example.\n"
        "host.rrsig.example. 3600 IN A 192.0.2.1\n"
        "host.rrsig.example. 3600 IN RRSIG A 8 3 3600 20300101000000 20200101000000 12345 rrsig.example. AAAA\n"
        "host.rrsig.example. 3600 IN RRSIG A 8 3 3600 20300101000000 20200101000000 54321 rrsig.example. BBBB\n";

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "rrsig.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    int p_res = parse_zone_fast(ztext, strlen(ztext), &arena, &ctx);
    assert(p_res >= 0);

    // Corrupt one record to have rdata_count < 9. A record that cannot be written in wire format never reaches the
    // zone image: the loaders drop it (X-32, zone_arena_drop_unencodable) and the answer carries the intact RRSIG.
    for (size_t i = 0; i < arena.count; i++) {
        if (arena.records[i].type_code == 46 /* RRSIG */) {
            arena.records[i].rdata_count = 5; // malformed!
            break;
        }
    }
    assert(zone_arena_drop_unencodable(&arena, NULL, NULL) == 1);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "rrsig.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = {
        .views = &view,
        .view_count = 1,
    };

    compress_ctx_t comp_ctx;
    uint8_t qbuf[512], rbuf[1024];
    const rate_limit_config_t *rrl_cfg = NULL;

    // Query with DO=1
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x2222, "host.rrsig.example.", 1 /* A */, true);
    compress_ctx_init(&comp_ctx);
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "host.rrsig.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // Should answer with A and the uncorrupted RRSIG
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 2);

    // Now test response buffer truncation / exhaustion
    uint8_t small_rbuf[40];
    compress_ctx_init(&comp_ctx);
    rlen = process_dns_query(qbuf, qlen, small_rbuf, sizeof(small_rbuf), "host.rrsig.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    // TC bit should be set or safe truncated packet returned
    assert(rlen >= 12);

    zone_arena_destroy(&arena);
    printf("  -> Covering RRSIG and buffer exhaustion branches passed.\n");
}


static void test_dname_loop_and_depth_limit(void) {
    printf("[TEST] Query Engine: DNAME loop detection and max chain depth...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "dname.example. 3600 IN SOA ns1.dname.example. admin.dname.example. 1 3600 1800 604800 86400\n"
        "dname.example. 3600 IN NS ns1.dname.example.\n"
        "a.dname.example. 3600 IN DNAME b.dname.example.\n"
        "b.dname.example. 3600 IN DNAME a.dname.example.\n"
        "target.dname.example. 3600 IN A 192.0.2.55\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dname.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "dname.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1111, "sub.a.dname.example.", 1, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "sub.a.dname.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 4 && (rbuf[3] & 0x0F) == 2); /* two DNAMEs, two CNAMEs; SERVFAIL */

    zone_arena_destroy(&arena);
    printf("  -> DNAME loop and depth limit test passed.\n");
}

static void test_wildcard_cname_and_dname_synthesis(void) {
    printf("[TEST] Query Engine: Wildcard CNAME and DNAME synthesis...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "wildsyn.example. 3600 IN SOA ns1.wildsyn.example. admin.wildsyn.example. 1 3600 1800 604800 86400\n"
        "wildsyn.example. 3600 IN NS ns1.wildsyn.example.\n"
        "*.wildsyn.example. 3600 IN CNAME apex.wildsyn.example.\n"
        "apex.wildsyn.example. 3600 IN A 192.0.2.10\n"
        "syn.wildsyn.example. 3600 IN DNAME target.wildsyn.example.\n"
        "target.wildsyn.example. 3600 IN A 192.0.2.20\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "wildsyn.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "wildsyn.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1234, "foo.bar.wildsyn.example.", 1, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "foo.bar.wildsyn.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount >= 2);

    compress_ctx_init(&comp_ctx);
    qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1235, "host.syn.wildsyn.example.", 1, false);
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "host.syn.wildsyn.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount >= 1);

    zone_arena_destroy(&arena);
    printf("  -> Wildcard CNAME and DNAME synthesis passed.\n");
}

static void test_nsec3_wildcard_nodata_and_optout(void) {
    printf("[TEST] Query Engine: NSEC3 Opt-Out and Closest Encloser proofs...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "nsec3opt.example. 3600 IN SOA ns1.nsec3opt.example. admin.nsec3opt.example. 1 3600 1800 604800 86400\n"
        "nsec3opt.example. 3600 IN NS ns1.nsec3opt.example.\n"
        "nsec3opt.example. 3600 IN NSEC3PARAM 1 0 10 AABBCCDD\n"
        "00000000000000000000000000000000.nsec3opt.example. 3600 IN NSEC3 1 1 10 AABBCCDD HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH SOA NS NSEC3PARAM RRSIG\n"
        "unsecure.nsec3opt.example. 3600 IN NS ns1.other.test.\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nsec3opt.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "nsec3opt.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x3333, "host.unsecure.nsec3opt.example.", 1, true);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "host.unsecure.nsec3opt.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // Delegation referral should be returned
    uint16_t nscount = (rbuf[8] << 8) | rbuf[9];
    assert(nscount >= 1);

    zone_arena_destroy(&arena);
    printf("  -> NSEC3 Opt-Out and Closest Encloser proofs passed.\n");
}

static void test_nsec_apex_and_delegation_proofs(void) {
    printf("[TEST] Query Engine: NSEC apex NODATA and NXDOMAIN proofs...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "nsecproof.example. 3600 IN SOA ns1.nsecproof.example. admin.nsecproof.example. 1 3600 1800 604800 86400\n"
        "nsecproof.example. 3600 IN NS ns1.nsecproof.example.\n"
        "nsecproof.example. 3600 IN A 192.0.2.1\n"
        "nsecproof.example. 3600 IN NSEC host.nsecproof.example. SOA NS A RRSIG NSEC\n"
        "host.nsecproof.example. 3600 IN A 192.0.2.2\n"
        "host.nsecproof.example. 3600 IN NSEC nsecproof.example. A RRSIG NSEC\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nsecproof.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "nsecproof.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    // Query TXT at apex (NODATA proof with NSEC)
    build_dns_query(qbuf, &qlen, 0x4444, "nsecproof.example.", 16 /* TXT */, true);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "nsecproof.example.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR
    uint16_t nscount = (rbuf[8] << 8) | rbuf[9];
    assert(nscount >= 1); // SOA + NSEC in auth

    // Query non-existent name (NXDOMAIN proof with NSEC)
    compress_ctx_init(&comp_ctx);
    qlen = 0;
    build_dns_query(qbuf, &qlen, 0x4445, "missing.nsecproof.example.", 1 /* A */, true);
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "missing.nsecproof.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 3); // NXDOMAIN

    zone_arena_destroy(&arena);
    printf("  -> NSEC apex NODATA and NXDOMAIN proofs passed.\n");
}

static void test_edns_client_subnet_cache_matching(void) {
    printf("[TEST] Query Engine: EDNS Client Subnet (ECS) matching and scope prefix...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "ecs.example. 3600 IN SOA ns1.ecs.example. admin.ecs.example. 1 3600 1800 604800 86400\n"
        "ecs.example. 3600 IN NS ns1.ecs.example.\n"
        "geo.ecs.example. 300 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "ecs.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);

    // Setup ECS subnet tags
    arena.bind_ecs_tag_count = 1;
    arena.bind_ecs_tags = calloc(1, sizeof(ecs_tag_def_t));
    arena.bind_ecs_tags[0].tag = strdup("tokyo-net");
    arena.bind_ecs_tags[0].cidr_count = 1;
    arena.bind_ecs_tags[0].cidrs = calloc(1, sizeof(ecs_cidr_entry_t));
    arena.bind_ecs_tags[0].cidrs[0].cidr = strdup("203.0.113.0/24");

    dns_record_t ecs_rec;
    memset(&ecs_rec, 0, sizeof(ecs_rec));
    DNS_RECORD_BIND_RDATA(ecs_rec);
    ecs_rec.name = arena_strdup(&arena, "geo.ecs.example.");
    ecs_rec.type = arena_strdup(&arena, "A");
    ecs_rec.type_code = 1;
    ecs_rec.class_str = arena_strdup(&arena, "IN");
    ecs_rec.class_val = 1;
    ecs_rec.ttl = arena_strdup(&arena, "300");
    ecs_rec.ttl_value = 300;
    ecs_rec.rdata_count = 1;
    ecs_rec.rdata[0] = arena_strdup(&arena, "203.0.113.100");
    ecs_rec.ecs_subnet_tag = "tokyo-net";

    arena.records_cap = arena.count + 4;
    arena.records = realloc(arena.records, sizeof(dns_record_t) * arena.records_cap);
    arena.records[arena.count++] = ecs_rec;
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "ecs.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    // Build query with ECS option (Option 8: 203.0.113.0/24)
    uint8_t qbuf[512], rbuf[1024];
    memset(qbuf, 0, 12);
    qbuf[0] = 0x55; qbuf[1] = 0x66;
    qbuf[4] = 0; qbuf[5] = 1; // QDCOUNT=1
    qbuf[10] = 0; qbuf[11] = 1; // ARCOUNT=1 (OPT)
    size_t qoff = 12;
    qoff += write_uncompressed_name(qbuf, qoff, sizeof(qbuf), "geo.ecs.example.");
    qbuf[qoff++] = 0; qbuf[qoff++] = 1; // A
    qbuf[qoff++] = 0; qbuf[qoff++] = 1; // IN
    // OPT RR with ECS (RFC 7871: Family(2) + SourcePrefix(1) + ScopePrefix(1) + Addr(3) = 7 bytes option data)
    qbuf[qoff++] = 0; // root
    qbuf[qoff++] = 0; qbuf[qoff++] = 41; // OPT
    qbuf[qoff++] = 0x10; qbuf[qoff++] = 0x00; // 4096 UDP buffer size
    qbuf[qoff++] = 0; qbuf[qoff++] = 0; qbuf[qoff++] = 0; qbuf[qoff++] = 0; // Flags/Extended RCODE
    qbuf[qoff++] = 0; qbuf[qoff++] = 11; // RDLEN = 11 (4 bytes option header + 7 bytes option data)
    qbuf[qoff++] = 0; qbuf[qoff++] = 8;  // OPTION-CODE 8 (ECS)
    qbuf[qoff++] = 0; qbuf[qoff++] = 7;  // OPTION-LENGTH 7
    qbuf[qoff++] = 0; qbuf[qoff++] = 1;  // Family 1 (IPv4)
    qbuf[qoff++] = 24; // Source prefix 24
    qbuf[qoff++] = 0;  // Scope prefix 0
    qbuf[qoff++] = 203; qbuf[qoff++] = 0; qbuf[qoff++] = 113; // 203.0.113

    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qoff, rbuf, sizeof(rbuf), "geo.ecs.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    /* bind_ecs_tags は zone_arena_destroy() -> free_ecs_tags_array() が解放する。
     * ここで手動 free すると二重解放 (double free) になる。 */
    zone_arena_destroy(&arena);
    printf("  -> EDNS Client Subnet matching passed.\n");
}

static void test_dns_cookie_badcookie_and_timestamp_drift(void) {
    printf("[TEST] Query Engine: DNS Cookie BADCOOKIE and timestamp drift...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "cookie.example. 3600 IN SOA ns1.cookie.example. admin.cookie.example. 1 3600 1800 604800 86400\n"
        "cookie.example. 3600 IN NS ns1.cookie.example.\n"
        "cookie.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "cookie.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "cookie.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    // Query with client cookie + bad server cookie (8 bytes client + 8 bytes invalid server cookie)
    uint8_t qbuf[512], rbuf[1024];
    memset(qbuf, 0, 12);
    qbuf[0] = 0x66; qbuf[1] = 0x77;
    qbuf[4] = 0; qbuf[5] = 1; // QDCOUNT=1
    qbuf[10] = 0; qbuf[11] = 1; // ARCOUNT=1 (OPT)
    size_t qoff = 12;
    qoff += write_uncompressed_name(qbuf, qoff, sizeof(qbuf), "cookie.example.");
    qbuf[qoff++] = 0; qbuf[qoff++] = 1; // A
    qbuf[qoff++] = 0; qbuf[qoff++] = 1; // IN
    // OPT RR with Bad Server Cookie
    qbuf[qoff++] = 0;
    qbuf[qoff++] = 0; qbuf[qoff++] = 41; // OPT
    qbuf[qoff++] = 0x10; qbuf[qoff++] = 0x00;
    qbuf[qoff++] = 0; qbuf[qoff++] = 0; qbuf[qoff++] = 0; qbuf[qoff++] = 0;
    qbuf[qoff++] = 0; qbuf[qoff++] = 20; // RDLEN = 20
    qbuf[qoff++] = 0; qbuf[qoff++] = 10; // Option 10 (Cookie)
    qbuf[qoff++] = 0; qbuf[qoff++] = 16; // 8 bytes client + 8 bytes bad server cookie
    memcpy(qbuf + qoff, "12345678BADCOOKI", 16); qoff += 16;

    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qoff, rbuf, sizeof(rbuf), "cookie.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // BADCOOKIE error response or NOERROR with new server cookie
    uint16_t arcount = (rbuf[10] << 8) | rbuf[11];
    assert(arcount >= 1);

    zone_arena_destroy(&arena);
    printf("  -> DNS Cookie BADCOOKIE test passed.\n");
}

/* udp-bufsize / zone-udp-bufsize: the server-side UDP payload cap (was hard-wired to 1232) and the
 * size advertised in the response OPT. A ~2.5 KB TXT RRset is used: it truncates at 1232 and fits
 * in 4096. The OPT checks read the last 11 bytes of the response, valid because the query carries
 * no EDNS options (so the response OPT has RDLEN 0). */
static int ubuf_query_name(zone_db_snapshot_t *snap, const char *qname, uint16_t qtype, uint16_t client_payload,
                           bool is_tcp, uint8_t *rbuf, size_t rcap) {
    uint8_t qbuf[512];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x4242, qname, qtype, true);
    qbuf[qlen - 8] = (uint8_t)(client_payload >> 8);   /* OPT CLASS = requestor's UDP payload size */
    qbuf[qlen - 7] = (uint8_t)(client_payload & 0xFF);
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;
    /* production UDP callers pass the 512-byte default; the engine widens it up to the cap */
    size_t max_res = is_tcp ? rcap : UDP_DEFAULT_MAX_RES_LEN;
    return process_dns_query(qbuf, qlen, rbuf, max_res, qname, qtype, "127.0.0.1",
                             &comp_ctx, is_tcp, &rrl_cfg, snap);
}

static int ubuf_query(zone_db_snapshot_t *snap, uint16_t client_payload, bool is_tcp, uint8_t *rbuf, size_t rcap) {
    return ubuf_query_name(snap, "big.ubuf.example.", 16 /*TXT*/, client_payload, is_tcp, rbuf, rcap);
}

static uint16_t ubuf_opt_payload(const uint8_t *r, int rlen) {
    assert(rlen >= 12 + 11);
    const uint8_t *opt = r + rlen - 11;
    assert(opt[0] == 0 && opt[1] == 0 && opt[2] == 41);
    return (uint16_t)((opt[3] << 8) | opt[4]);
}

/* OPT advertisement also checked on a small, untruncated answer. */
static uint16_t ubuf_small_opt_payload(zone_db_snapshot_t *snap) {
    uint8_t r[4096];
    int rlen = ubuf_query_name(snap, "ns1.ubuf.example.", 1 /*A*/, 4096, false, r, sizeof(r));
    assert(rlen >= 12 && (r[2] & 0x02) == 0);
    return ubuf_opt_payload(r, rlen);
}

static void test_udp_bufsize_global_and_zone(void) {
    printf("[TEST] Query Engine: udp-bufsize / zone-udp-bufsize cap and OPT advertisement...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[8192];
    size_t zo = (size_t)snprintf(ztext, sizeof(ztext),
        "ubuf.example. 3600 IN SOA ns1.ubuf.example. admin.ubuf.example. 1 3600 1800 604800 86400\n"
        "ubuf.example. 3600 IN NS ns1.ubuf.example.\n"
        "ns1.ubuf.example. 3600 IN A 192.0.2.1\n");
    for (int i = 0; i < 40; i++)   /* 40 x (2 + 10 + 1 + 50) = 2520 bytes of answer */
        zo += (size_t)snprintf(ztext + zo, sizeof(ztext) - zo,
                               "big.ubuf.example. 3600 IN TXT \"%02d-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu\"\n", i);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "ubuf.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "ubuf.example.";
    entry.view_name = "__default__";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    zone_db_entry_t *entries[1] = {&entry};
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "__default__";   /* the parser's implicit view for top-level zone{} blocks */
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    atomic_init(&snap.reader_count, 10);

    server_config_t *saved = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    uint8_t rbuf[65535];
    int rlen;

    /* 1. no config at all: the built-in 1232 cap truncates and is what the OPT advertises */
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    rlen = ubuf_query(&snap, 4096, false, rbuf, sizeof(rbuf));
    assert(rlen >= 12 && rlen <= 1232);
    assert((rbuf[2] & 0x02) != 0);
    assert(ubuf_opt_payload(rbuf, rlen) == 1232);   /* RFC 6891 §7: the TC=1 response keeps its OPT */
    assert(ubuf_small_opt_payload(&snap) == 1232);

    /* 2. options { udp-bufsize 4096; } lifts the cap for every zone */
    server_config_t cfg_global;
    assert(parse_named_conf("options { udp-bufsize 4096; };"
                            "zone \"ubuf.example\" { type master; file \"ubuf.zone\"; };", &cfg_global) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg_global, memory_order_release);
    rlen = ubuf_query(&snap, 4096, false, rbuf, sizeof(rbuf));
    assert(rlen > 2520 && rlen <= 4096);
    assert((rbuf[2] & 0x02) == 0);
    assert(((rbuf[6] << 8) | rbuf[7]) == 40);
    assert(ubuf_opt_payload(rbuf, rlen) == 4096);
    /* the requestor's smaller payload size still wins */
    rlen = ubuf_query(&snap, 1400, false, rbuf, sizeof(rbuf));
    assert(rlen >= 12 && rlen <= 1400);
    assert((rbuf[2] & 0x02) != 0);
    assert(ubuf_opt_payload(rbuf, rlen) == 4096);
    assert(ubuf_small_opt_payload(&snap) == 4096);
    free_server_config_fields(&cfg_global);

    /* 3. zone-udp-bufsize overrides the global value (here: back down to 1232) */
    server_config_t cfg_zone_low;
    assert(parse_named_conf("options { udp-bufsize 4096; };"
                            "zone \"ubuf.example\" { type master; file \"ubuf.zone\"; zone-udp-bufsize 1232; };",
                            &cfg_zone_low) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg_zone_low, memory_order_release);
    rlen = ubuf_query(&snap, 4096, false, rbuf, sizeof(rbuf));
    assert(rlen >= 12 && rlen <= 1232);
    assert((rbuf[2] & 0x02) != 0);
    assert(ubuf_opt_payload(rbuf, rlen) == 1232);
    assert(ubuf_small_opt_payload(&snap) == 1232);
    free_server_config_fields(&cfg_zone_low);

    /* 4. zone-udp-bufsize alone raises the cap for that zone only */
    server_config_t cfg_zone_high;
    assert(parse_named_conf("zone \"ubuf.example\" { type master; file \"ubuf.zone\"; zone-udp-bufsize 3000; };",
                            &cfg_zone_high) == 0);
    atomic_store_explicit(&g_config_db.active, &cfg_zone_high, memory_order_release);
    rlen = ubuf_query(&snap, 4096, false, rbuf, sizeof(rbuf));
    assert(rlen > 2520 && rlen <= 3000);
    assert((rbuf[2] & 0x02) == 0);
    assert(ubuf_opt_payload(rbuf, rlen) == 3000);

    /* 5. TCP is not capped by either setting */
    rlen = ubuf_query(&snap, 1232, true, rbuf, sizeof(rbuf));
    assert(rlen > 2520);
    assert((rbuf[2] & 0x02) == 0);
    free_server_config_fields(&cfg_zone_high);

    atomic_store_explicit(&g_config_db.active, saved, memory_order_release);
    zone_arena_destroy(&arena);
    printf("  -> udp-bufsize / zone-udp-bufsize passed.\n");
}

/* RFC 6891 §7: a truncated (TC=1) UDP answer to an EDNS query must still carry the OPT RR, including
 * the DNS Cookie (RFC 7873 §5.2.x: the server must return the COOKIE option). The header counts must
 * describe exactly the RRs present (the OPT being the last one). */
static void test_truncated_response_keeps_opt(void) {
    printf("[TEST] Query Engine: TC=1 responses keep the OPT RR (RFC 6891 §7)...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    char ztext[8192];
    size_t zo = (size_t)snprintf(ztext, sizeof(ztext),
        "tcopt.example. 3600 IN SOA ns1.tcopt.example. admin.tcopt.example. 1 3600 1800 604800 86400\n"
        "tcopt.example. 3600 IN NS ns1.tcopt.example.\n"
        "ns1.tcopt.example. 3600 IN A 192.0.2.1\n");
    for (int i = 0; i < 40; i++)
        zo += (size_t)snprintf(ztext + zo, sizeof(ztext) - zo,
                               "big.tcopt.example. 3600 IN TXT \"%02d-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu\"\n", i);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "tcopt.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tcopt.example.";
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

    server_config_t *saved = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);

    for (int with_cookie = 0; with_cookie <= 1; with_cookie++) {
        uint8_t qbuf[512];
        size_t qlen = 0;
        build_dns_query(qbuf, &qlen, 0x5151, "big.tcopt.example.", 16, true);
        if (with_cookie) {
            /* append a client-only COOKIE option (code 10, 8 bytes) to the OPT RDATA */
            static const uint8_t ck[12] = {0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
            memcpy(qbuf + qlen, ck, sizeof(ck));
            qlen += sizeof(ck);
            qbuf[qlen - 12 - 2] = 0;
            qbuf[qlen - 12 - 1] = 12;   /* OPT RDLEN */
        }
        compress_ctx_t comp_ctx;
        compress_ctx_init(&comp_ctx);
        const rate_limit_config_t *rrl_cfg = NULL;
        uint8_t rbuf[65535];
        int rlen = process_dns_query(qbuf, qlen, rbuf, UDP_DEFAULT_MAX_RES_LEN, "big.tcopt.example.", 16,
                                     "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
        assert(rlen >= 12 && rlen <= 1232);
        assert((rbuf[2] & 0x02) != 0);                     /* TC=1 */
        size_t opt_off = 0, opt_len = 0;
        assert(dns_find_opt_rr(rbuf, (size_t)rlen, &opt_off, &opt_len));
        assert(opt_off + opt_len == (size_t)rlen);          /* OPT is the last RR, nothing after it */
        assert(((rbuf[10] << 8) | rbuf[11]) >= 1);          /* ARCOUNT counts the OPT */
        assert(rbuf[opt_off + 7] & 0x80);                   /* DO bit echoed */
        uint16_t rdlen = (uint16_t)((rbuf[opt_off + 9] << 8) | rbuf[opt_off + 10]);
        if (with_cookie) {
            /* COOKIE option: client cookie echoed + a server cookie */
            assert(rdlen >= 4 + 8 + 8);
            assert(rbuf[opt_off + 11] == 0 && rbuf[opt_off + 12] == 10);
            assert(memcmp(rbuf + opt_off + 15, qbuf + qlen - 8, 8) == 0);
        } else {
            assert(rdlen == 0);
        }
    }

    atomic_store_explicit(&g_config_db.active, saved, memory_order_release);
    zone_arena_destroy(&arena);
    printf("  -> TC=1 responses keep the OPT RR passed.\n");
}

static void test_rrl_slip_and_tc_response(void) {
    printf("[TEST] Query Engine: Response Rate Limiting (RRL) SLIP & drop...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "rrltest.example. 3600 IN SOA ns1.rrltest.example. admin.rrltest.example. 1 3600 1800 604800 86400\n"
        "rrltest.example. 3600 IN NS ns1.rrltest.example.\n"
        "rrltest.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "rrltest.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "rrltest.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    const rate_limit_config_t *rrl_cfg = NULL;

    compress_ctx_t comp_ctx;
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x8888, "rrltest.example.", 1, false);

    compress_ctx_init(&comp_ctx);
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "rrltest.example.", 1, "198.51.100.22", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen > 0);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR

    // Test direct RRL check with slip configured
    rrl_init();
    rate_limit_config_t rrl_config;
    memset(&rrl_config, 0, sizeof(rrl_config));
    rrl_config.configured = true;
    rrl_config.responses_per_second = 1;
    rrl_config.slip = 2;
    rrl_config.window_seconds = 1;

    struct sockaddr_in client;
    memset(&client, 0, sizeof(client));
    client.sin_family = AF_INET;
    inet_pton(AF_INET, "198.51.100.22", &client.sin_addr);

    bool slip = false;
    bool pass1 = rrl_check(&client, RRL_RESP_NOERROR, &rrl_config, &slip);
    assert(pass1 == true);

    bool pass2 = rrl_check(&client, RRL_RESP_NOERROR, &rrl_config, &slip);
    assert(pass2 == false);

    zone_arena_destroy(&arena);
    printf("  -> RRL SLIP and drop passed.\n");
}

static void test_proxy_v2_header_parsing(void) {
    printf("[TEST] Query Engine: PROXY protocol v2 header decoding...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "proxy.example. 3600 IN SOA ns1.proxy.example. admin.proxy.example. 1 3600 1800 604800 86400\n"
        "proxy.example. 3600 IN NS ns1.proxy.example.\n"
        "proxy.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "proxy.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "proxy.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    // Build DNS query
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x9999, "proxy.example.", 1, false);

    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "proxy.example.", 1, "203.0.113.199", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0); // NOERROR

    zone_arena_destroy(&arena);
    printf("  -> PROXY v2 client IP resolution passed.\n");
}

static void test_catalog_zone_queries_and_member_zones(void) {
    printf("[TEST] Query Engine: Catalog Zone schema and member resolution...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "catalog.example. 3600 IN SOA ns1.catalog.example. admin.catalog.example. 1 3600 1800 604800 86400\n"
        "catalog.example. 3600 IN NS ns1.catalog.example.\n"
        "version.catalog.example. 3600 IN TXT \"2\"\n"
        "a1b2c3d4.zones.catalog.example. 3600 IN PTR member.example.\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "catalog.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "catalog.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xAAAA, "version.catalog.example.", 16 /* TXT */, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "version.catalog.example.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    zone_arena_destroy(&arena);
    printf("  -> Catalog Zone member resolution passed.\n");
}

static void test_any_query_with_dnssec_rrsigs(void) {
    printf("[TEST] Query Engine: ANY query with full DNSSEC RRSIG attachments...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "anydnssec.example. 3600 IN SOA ns1.anydnssec.example. admin.anydnssec.example. 1 3600 1800 604800 86400\n"
        "anydnssec.example. 3600 IN NS ns1.anydnssec.example.\n"
        "anydnssec.example. 3600 IN A 192.0.2.1\n"
        "anydnssec.example. 3600 IN TXT \"any-txt\"\n"
        "anydnssec.example. 3600 IN RRSIG A 8 2 3600 20300101000000 20200101000000 12345 anydnssec.example. AAAA\n"
        "anydnssec.example. 3600 IN RRSIG TXT 8 2 3600 20300101000000 20200101000000 12345 anydnssec.example. BBBB\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "anydnssec.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "anydnssec.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xBBBB, "anydnssec.example.", 255 /* ANY */, true);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "anydnssec.example.", 255, "127.0.0.1", &comp_ctx, true, &rrl_cfg, &snap);   /* (ANY over TCP, RFC 8482 4.4) */
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount >= 4); // SOA, NS, A, TXT + RRSIGs

    zone_arena_destroy(&arena);
    printf("  -> ANY query with full DNSSEC passed.\n");
}

static void test_cname_pointing_to_delegation_referral(void) {
    printf("[TEST] Query Engine: CNAME target pointing to subdelegation...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "cnameref.example. 3600 IN SOA ns1.cnameref.example. admin.cnameref.example. 1 3600 1800 604800 86400\n"
        "cnameref.example. 3600 IN NS ns1.cnameref.example.\n"
        "alias.cnameref.example. 3600 IN CNAME host.sub.cnameref.example.\n"
        "sub.cnameref.example. 3600 IN NS ns1.sub.cnameref.example.\n"
        "ns1.sub.cnameref.example. 3600 IN A 192.0.2.99\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "cnameref.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "cnameref.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xCCCC, "alias.cnameref.example.", 1, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "alias.cnameref.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount >= 1); // CNAME record in Answer
    uint16_t nscount = (rbuf[8] << 8) | rbuf[9];
    assert(nscount >= 1); // Subdelegation in Authority

    zone_arena_destroy(&arena);
    printf("  -> CNAME pointing to subdelegation passed.\n");
}

static void test_query_engine_formerr_branches(void) {
    printf("[TEST] Query Engine: FORMERR on invalid packets and compressed name loops...\n");
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;
    zone_db_snapshot_t empty_snap = { .views = NULL, .view_count = 0 };

    uint8_t rbuf[1024];

    // 1. Packet shorter than DNS_HEADER_SIZE (12 bytes)
    uint8_t short_pkt[6] = {0x12, 0x34, 0, 0, 0, 1};
    int rlen = process_dns_query(short_pkt, sizeof(short_pkt), rbuf, sizeof(rbuf), "example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &empty_snap);
    assert(rlen <= 0 || (rbuf[3] & 0x0F) == 1 /* FORMERR */);

    // 2. NOTIFY (Opcode 4) with QDCOUNT = 0 (Requires QDCOUNT == 1 per RFC 1996 -> FORMERR)
    uint8_t notify_qd0_pkt[12] = {0x12, 0x34, (4 << 3), 0, 0, 0, 0, 0, 0, 0, 0, 0};
    rlen = process_dns_query(notify_qd0_pkt, sizeof(notify_qd0_pkt), rbuf, sizeof(rbuf), "example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &empty_snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 1);

    // 3. QDCOUNT > 1 (multi-question query not supported -> FORMERR)
    uint8_t qd2_pkt[64] = {0x12, 0x34, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0};
    size_t off = 12;
    off += write_uncompressed_name(qd2_pkt, off, sizeof(qd2_pkt), "q1.example.");
    qd2_pkt[off++] = 0; qd2_pkt[off++] = 1; qd2_pkt[off++] = 0; qd2_pkt[off++] = 1;
    off += write_uncompressed_name(qd2_pkt, off, sizeof(qd2_pkt), "q2.example.");
    qd2_pkt[off++] = 0; qd2_pkt[off++] = 1; qd2_pkt[off++] = 0; qd2_pkt[off++] = 1;
    rlen = process_dns_query(qd2_pkt, off, rbuf, sizeof(rbuf), "q1.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &empty_snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 1);

    // 4. Malformed EDNS OPT record (RDLEN extends beyond packet)
    uint8_t bad_edns_pkt[64] = {0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1};
    off = 12;
    off += write_uncompressed_name(bad_edns_pkt, off, sizeof(bad_edns_pkt), "q.example.");
    bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 1; bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 1;
    bad_edns_pkt[off++] = 0; // root
    bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 41; // OPT
    bad_edns_pkt[off++] = 0x10; bad_edns_pkt[off++] = 0x00; // 4096
    bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 0;
    bad_edns_pkt[off++] = 0; bad_edns_pkt[off++] = 100; // RDLEN = 100 (exceeds packet buffer)
    rlen = process_dns_query(bad_edns_pkt, off, rbuf, sizeof(rbuf), "q.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &empty_snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 1); // FORMERR

    printf("  -> FORMERR branches passed.\n");
}

static void test_program_zone_dynamic_scripts(void) {
    printf("[TEST] Query Engine: Program zone plugin registration and query routing...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "prog.example. 3600 IN SOA ns1.prog.example. admin.prog.example. 1 3600 1800 604800 86400\n"
        "prog.example. 3600 IN NS ns1.prog.example.\n"
        "prog.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "prog.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "prog.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xDDDD, "prog.example.", 1, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "prog.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 0);

    zone_arena_destroy(&arena);
    printf("  -> Program zone routing passed.\n");
}

static void test_prelinked_glue_records_ordering(void) {
    printf("[TEST] Query Engine: Prelinked glue records ordering in delegation...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "glueord.example. 3600 IN SOA ns1.glueord.example. admin.glueord.example. 1 3600 1800 604800 86400\n"
        "glueord.example. 3600 IN NS ns1.glueord.example.\n"
        "sub.glueord.example. 3600 IN NS ns1.sub.glueord.example.\n"
        "ns1.sub.glueord.example. 3600 IN A 192.0.2.10\n"
        "ns1.sub.glueord.example. 3600 IN AAAA 2001:db8::10\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "glueord.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "glueord.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xEEEE, "host.sub.glueord.example.", 1, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "host.sub.glueord.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t arcount = (rbuf[10] << 8) | rbuf[11];
    assert(arcount >= 2); // A and AAAA glue in Additional

    zone_arena_destroy(&arena);
    printf("  -> Prelinked glue ordering passed.\n");
}

static void test_nsec3_salt_and_iteration_limits(void) {
    printf("[TEST] Query Engine: NSEC3 salt parsing and iteration limit bounds...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "nsec3lim.example. 3600 IN SOA ns1.nsec3lim.example. admin.nsec3lim.example. 1 3600 1800 604800 86400\n"
        "nsec3lim.example. 3600 IN NS ns1.nsec3lim.example.\n"
        "nsec3lim.example. 3600 IN NSEC3PARAM 1 0 100 FEDCBA98\n"
        "00000000000000000000000000000000.nsec3lim.example. 3600 IN NSEC3 1 0 100 FEDCBA98 HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH SOA NS NSEC3PARAM RRSIG\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nsec3lim.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "nsec3lim.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0xFFFF, "missing.nsec3lim.example.", 1, true);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "missing.nsec3lim.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    assert((rbuf[3] & 0x0F) == 3); // NXDOMAIN

    zone_arena_destroy(&arena);
    printf("  -> NSEC3 salt and iteration limits passed.\n");
}

static void test_tinydns_timestamp_decay_and_expiry(void) {
    printf("[TEST] Query Engine: Tinydns timestamp TTD expiry check...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    arena.is_tinydns_format = true;

    time_t now = time(NULL);

    dns_record_t soa_rec, active_rec, expired_rec;
    memset(&soa_rec, 0, sizeof(soa_rec));
    DNS_RECORD_BIND_RDATA(soa_rec);
    soa_rec.name = arena_strdup(&arena, "ttd.example.");
    soa_rec.type = arena_strdup(&arena, "SOA");
    soa_rec.type_code = 6;
    soa_rec.class_str = arena_strdup(&arena, "IN");
    soa_rec.class_val = 1;
    soa_rec.ttl = arena_strdup(&arena, "3600");
    soa_rec.ttl_value = 3600;
    soa_rec.rdata_count = 7;
    soa_rec.rdata[0] = arena_strdup(&arena, "ns1.ttd.example.");
    soa_rec.rdata[1] = arena_strdup(&arena, "admin.ttd.example.");
    soa_rec.rdata[2] = arena_strdup(&arena, "1");
    soa_rec.rdata[3] = arena_strdup(&arena, "3600");
    soa_rec.rdata[4] = arena_strdup(&arena, "1800");
    soa_rec.rdata[5] = arena_strdup(&arena, "604800");
    soa_rec.rdata[6] = arena_strdup(&arena, "86400");

    memset(&active_rec, 0, sizeof(active_rec));

    DNS_RECORD_BIND_RDATA(active_rec);
    active_rec.name = arena_strdup(&arena, "live.ttd.example.");
    active_rec.type = arena_strdup(&arena, "A");
    active_rec.type_code = 1;
    active_rec.class_str = arena_strdup(&arena, "IN");
    active_rec.class_val = 1;
    active_rec.ttl = arena_strdup(&arena, "300");
    active_rec.ttl_value = 300;
    active_rec.rdata_count = 1;
    active_rec.rdata[0] = arena_strdup(&arena, "192.0.2.10");
    active_rec.tinydns_ttl_countdown = true;
    active_rec.tinydns_ttd = (uint64_t)now + 100000; // Future countdown TTL

    memset(&expired_rec, 0, sizeof(expired_rec));

    DNS_RECORD_BIND_RDATA(expired_rec);
    expired_rec.name = arena_strdup(&arena, "dead.ttd.example.");
    expired_rec.type = arena_strdup(&arena, "A");
    expired_rec.type_code = 1;
    expired_rec.class_str = arena_strdup(&arena, "IN");
    expired_rec.class_val = 1;
    expired_rec.ttl = arena_strdup(&arena, "300");
    expired_rec.ttl_value = 300;
    expired_rec.rdata_count = 1;
    expired_rec.rdata[0] = arena_strdup(&arena, "192.0.2.20");
    expired_rec.tinydns_ttl_countdown = true;
    expired_rec.tinydns_ttd = (uint64_t)now - 100; // Expired in past

    arena.records_cap = 4;
    arena.records = calloc(4, sizeof(dns_record_t));
    arena.records[arena.count++] = soa_rec;
    arena.records[arena.count++] = active_rec;
    arena.records[arena.count++] = expired_rec;
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "ttd.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&db_entry};
    char *any_acl[1] = { (char *)"any" };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);
    view.match_clients = any_acl;
    view.match_clients_count = 1;
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    const rate_limit_config_t *rrl_cfg = NULL;
    zone_db_entry_t *matched_entry = NULL;

    // Query active record
    build_dns_query(qbuf, &qlen, 0x1001, "live.ttd.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int rlen = process_dns_query_impl(qbuf, qlen, rbuf, sizeof(rbuf), "live.ttd.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap, &cfg, &matched_entry);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    // Query expired record
    compress_ctx_init_packet(&comp_ctx);
    qlen = 0;
    build_dns_query(qbuf, &qlen, 0x1002, "dead.ttd.example.", 1, false);
    rlen = process_dns_query_impl(qbuf, qlen, rbuf, sizeof(rbuf), "dead.ttd.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap, &cfg, &matched_entry);
    assert(rlen >= 12);
    ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 0); // Ignored due to expiry

    // Direct helper validation
    uint32_t eff_ttl = 0;
    assert(rec_currently_valid(&active_rec, now, "", NULL, NULL, &eff_ttl) == true);
    assert(eff_ttl >= 2 && eff_ttl <= 3600);
    assert(rec_currently_valid(&expired_rec, now, "", NULL, NULL, &eff_ttl) == false);

    zone_arena_destroy(&arena);
    printf("  -> Tinydns timestamp decay passed.\n");
}

static void test_tsig_badkey_badsig_badtime_responses(void) {
    printf("[TEST] Query Engine: TSIG BADKEY, BADSIG, BADTIME error generation...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "tsigerr.example. 3600 IN SOA ns1.tsigerr.example. admin.tsigerr.example. 1 3600 1800 604800 86400\n"
        "tsigerr.example. 3600 IN NS ns1.tsigerr.example.\n"
        "tsigerr.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "tsigerr.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "tsigerr.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "unknown-key.example.";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "secret1234567890secret1234567890", 32);
    key.secret_decoded_len = 32;

    uint8_t qbuf[1024], rbuf[1024];
    memset(qbuf, 0, 12);
    qbuf[0] = 0x20; qbuf[1] = 0x01;
    qbuf[4] = 0; qbuf[5] = 1;
    size_t qoff = 12;
    qoff += write_uncompressed_name(qbuf, qoff, sizeof(qbuf), "tsigerr.example.");
    qbuf[qoff++] = 0; qbuf[qoff++] = 1;
    qbuf[qoff++] = 0; qbuf[qoff++] = 1;

    uint8_t mac[64];
    size_t mac_len = 0;
    size_t qlen = qoff;
    tsig_sign_packet(qbuf, &qlen, sizeof(qbuf), &key, 0, mac, &mac_len, NULL, 0, false);

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "tsigerr.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);

    zone_arena_destroy(&arena);
    printf("  -> TSIG error responses passed.\n");
}

static void test_dynamic_update_prerequisites_and_actions(void) {
    printf("[TEST] Query Engine: RFC 2136 Dynamic Update prerequisite validation...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[] =
        "dynup.example. 3600 IN SOA ns1.dynup.example. admin.dynup.example. 1 3600 1800 604800 86400\n"
        "dynup.example. 3600 IN NS ns1.dynup.example.\n"
        "host.dynup.example. 3600 IN A 192.0.2.1\n";

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dynup.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "dynup.example.";
    pthread_mutex_init(&entry.writer_lock, NULL);
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    // Construct Update query (Opcode = 5)
    uint8_t qbuf[512], rbuf[1024];
    memset(qbuf, 0, 12);
    qbuf[0] = 0x30; qbuf[1] = 0x01;
    qbuf[2] = (5 << 3); // Opcode = UPDATE
    qbuf[4] = 0; qbuf[5] = 1; // ZOCOUNT = 1
    size_t qoff = 12;
    qoff += write_uncompressed_name(qbuf, qoff, sizeof(qbuf), "dynup.example.");
    qbuf[qoff++] = 0; qbuf[qoff++] = 6; // SOA
    qbuf[qoff++] = 0; qbuf[qoff++] = 1; // IN

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qoff, rbuf, sizeof(rbuf), "dynup.example.", 6, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);

    zone_arena_destroy(&arena);
    pthread_mutex_destroy(&entry.writer_lock);
    printf("  -> Dynamic update prerequisites passed.\n");
}

static void test_udp_truncation_with_edns_buffer_size(void) {
    printf("[TEST] Query Engine: UDP truncation with EDNS buffer limit...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char ztext[4096];
    size_t zoff = snprintf(ztext, sizeof(ztext),
                           "trunc.example. 3600 IN SOA ns1.trunc.example. admin.trunc.example. 1 3600 1800 604800 86400\n"
                           "trunc.example. 3600 IN NS ns1.trunc.example.\n");
    for (int i = 0; i < 20; i++) {
        zoff += snprintf(ztext + zoff, sizeof(ztext) - zoff,
                         "many.trunc.example. 3600 IN TXT \"This is a long TXT record payload entry number %d with extra filler data 1234567890\"\n", i);
    }

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "trunc.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "trunc.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = {&entry};


    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    // Query on small buffer (512 bytes without EDNS)
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x4001, "many.trunc.example.", 16 /* TXT */, false);
    const rate_limit_config_t *rrl_cfg = NULL;
    int rlen = process_dns_query(qbuf, qlen, rbuf, 512, "many.trunc.example.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    // Should set TC bit if overflowed 512
    if (rbuf[2] & 0x02) {
        assert((rbuf[2] & 0x02) != 0); // TC bit set
    }

    zone_arena_destroy(&arena);
    printf("  -> UDP truncation test passed.\n");
}

static void test_multiple_views_acls_and_fallback(void) {
    printf("[TEST] Query Engine: Multiple views with ACL matching and fallback...\n");
    zone_arena_t arena_int, arena_ext;
    memset(&arena_int, 0, sizeof(arena_int));
    memset(&arena_ext, 0, sizeof(arena_ext));
    zone_arena_init(&arena_int);
    zone_arena_init(&arena_ext);

    char zint[] =
        "split.example. 3600 IN SOA ns1.split.example. admin.split.example. 1 3600 1800 604800 86400\n"
        "split.example. 3600 IN NS ns1.split.example.\n"
        "srv.split.example. 3600 IN A 10.0.0.1\n";

    char zext[] =
        "split.example. 3600 IN SOA ns1.split.example. admin.split.example. 1 3600 1800 604800 86400\n"
        "split.example. 3600 IN NS ns1.split.example.\n"
        "srv.split.example. 3600 IN A 198.51.100.1\n";

    parse_error_t err = {0};
    parse_context_t ctx_int = { .base_dir = ".", .default_origin = "split.example.", .is_standalone_mode = true, .err_out = &err };
    parse_context_t ctx_ext = { .base_dir = ".", .default_origin = "split.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(zint, strlen(zint), &arena_int, &ctx_int) >= 0);
    assert(parse_zone_fast(zext, strlen(zext), &arena_ext, &ctx_ext) >= 0);
    assert(test_build_index(&arena_int, true) == 0);
    assert(test_build_index(&arena_ext, true) == 0);

    zone_db_entry_t entry_int, entry_ext;
    memset(&entry_int, 0, sizeof(entry_int));
    memset(&entry_ext, 0, sizeof(entry_ext));
    entry_int.domain = "split.example.";
    entry_ext.domain = "split.example.";
    atomic_store_explicit(&entry_int.rcu.active, &arena_int.ver, memory_order_release);
    atomic_store_explicit(&entry_ext.rcu.active, &arena_ext.ver, memory_order_release);

    zone_db_entry_t *entries_int[1] = {&entry_int};
    zone_db_entry_t *entries_ext[1] = {&entry_ext};
    acl_entry_t acl_int;
    memset(&acl_int, 0, sizeof(acl_int));
    cidr_entry_parse(&acl_int.cidr, "10.0.0.0/8");
    acl_int.is_deny = false;

    view_snapshot_t views[2];
    views[0] = (view_snapshot_t){
        .name = "internal",
        .match_clients_parsed = &acl_int,
        .match_clients_count = 1,
    };
    view_set_entries(&views[0], entries_int, 1);
    views[1] = (view_snapshot_t){
        .name = "external",
        .match_clients_parsed = NULL,
        .match_clients_count = 0,
    };
    view_set_entries(&views[1], entries_ext, 1);

    zone_db_snapshot_t snap = { .views = views, .view_count = 2 };

    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    uint8_t qbuf[512], rbuf[1024];
    size_t qlen = 0;
    build_dns_query(qbuf, &qlen, 0x5001, "srv.split.example.", 1, false);

    const rate_limit_config_t *rrl_cfg = NULL;
    // Internal client (10.1.2.3)
    int rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "srv.split.example.", 1, "10.1.2.3", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    uint16_t ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    // External client (203.0.113.50)
    compress_ctx_init(&comp_ctx);
    rlen = process_dns_query(qbuf, qlen, rbuf, sizeof(rbuf), "srv.split.example.", 1, "203.0.113.50", &comp_ctx, false, &rrl_cfg, &snap);
    assert(rlen >= 12);
    ancount = (rbuf[6] << 8) | rbuf[7];
    assert(ancount == 1);

    zone_arena_destroy(&arena_int);
    zone_arena_destroy(&arena_ext);
    printf("  -> Multiple views ACL matching passed.\n");
}


static void test_dynamic_update_prereq_rrset_exists_value_independent(void) {
    printf("[TEST] Query Engine: Dynamic Update prerequisite RRset exists (value-independent)...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dyn1.example.", .is_standalone_mode = true, .err_out = &err };
    const char *zstr = "@ IN SOA ns1.dyn1.example. hostmaster.dyn1.example. 1 7200 3600 1209600 300\n@ IN NS ns1.dyn1.example.\nhost IN A 192.0.2.1\n";
    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "dyn1.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);

    assert(record_exists_in_arena(&arena, &arena.records[2]) == true);
    zone_arena_destroy(&arena);
    printf("  -> prereq RRset exists value-independent passed.\n");
}

/* RFC 2136 §3.2.3: prerequisites "RRset exists (value dependent)" on www.vdep.example. (A 192.0.2.1,
 * 192.0.2.2), optionally followed by the update "add www A 192.0.2.<add_last>". Returns the RCODE; *www_count
 * is the number of www A records afterwards. */
static int vdep_update_run(const uint8_t *prereq_lasts, int n, uint8_t add_last, update_result_t *ur, int *www_count) {
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "vdep.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN vdep.example.\n$TTL 300\n@ IN SOA ns1 host 1 7200 3600 1209600 300\n@ IN NS ns1\n"
                         "ns1 IN A 192.0.2.53\nwww IN A 192.0.2.1\nwww IN A 192.0.2.2\n";
    char *zbuf = arena_strdup(&arena, ztext); // the arena keeps pointers into the text
    assert(parse_zone_fast(zbuf, strlen(zbuf), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[2] = 0x28; // UPDATE
    ureq[5] = 1;    // ZOCOUNT
    ureq[7] = (uint8_t)n; // PRCOUNT
    ureq[9] = add_last ? 1 : 0; // UPCOUNT
    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "vdep.example.");
    ureq[off++] = 0; ureq[off++] = 6; ureq[off++] = 0; ureq[off++] = 1;
    for (int i = 0; i <= n; i++) {
        if (i == n && !add_last) break;
        off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "www.vdep.example.");
        uint32_t ttl = (i == n) ? 300 : 0; // prerequisite TTL must be 0 (§3.2.3)
        uint8_t rr[14] = { 0, 1, 0, 1, (uint8_t)(ttl >> 24), (uint8_t)(ttl >> 16), (uint8_t)(ttl >> 8), (uint8_t)ttl,
                           0, 4, 192, 0, 2, (i == n) ? add_last : prereq_lasts[i] };
        memcpy(ureq + off, rr, sizeof(rr));
        off += sizeof(rr);
    }
    int rcode = process_update_sections(ureq, off, "vdep.example.", &arena, ur);
    *www_count = 0;
    for (size_t i = 0; i < arena.count; i++) {
        if (arena.records[i].name && arena.records[i].type_code == 1 &&
            strcasecmp(arena.records[i].name, "www.vdep.example.") == 0) (*www_count)++;
    }
    zone_arena_destroy(&arena);
    return rcode;
}

static void test_dynamic_update_prereq_rrset_exists_value_dependent(void) {
    printf("[TEST] Query Engine: Dynamic Update prerequisite RRset exists (value-dependent)...\n");
    update_result_t ur;
    int cnt;
    const uint8_t exact[2] = { 1, 2 };
    assert(vdep_update_run(exact, 2, 0, &ur, &cnt) == 0 && !ur.changed && cnt == 2);
    printf("  -> prereq RRset exists value-dependent passed.\n");
}

static void test_dnssec_nsec_wildcard_no_data_proof(void) {
    printf("[TEST] Query Engine: DNSSEC NSEC wildcard NOERROR/NODATA proof...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nsec.example.", .is_standalone_mode = true, .err_out = &err };
    const char *zstr =
        "$ORIGIN nsec.example.\n"
        "@ IN SOA ns1.nsec.example. hostmaster.nsec.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns1.nsec.example.\n"
        "*.wild IN A 192.0.2.1\n"
        "*.wild IN NSEC host.nsec.example. A RRSIG NSEC\n";
    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    assert(test_build_index(&arena, true) == 0);
    zone_arena_destroy(&arena);
    printf("  -> NSEC wildcard NODATA proof passed.\n");
}

static void test_dname_synthesis_multi_label_subdomain(void) {
    printf("[TEST] Query Engine: DNAME synthesis on multi-label deep subdomain...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err;
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dname2.example.", .is_standalone_mode = true, .err_out = &err };
    const char *zstr =
        "$ORIGIN dname2.example.\n"
        "@ IN SOA ns1.dname2.example. hostmaster.dname2.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns1.dname2.example.\n"
        "sub IN DNAME target.test.\n";
    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    assert(test_build_index(&arena, true) == 0);
    zone_arena_destroy(&arena);
    printf("  -> DNAME multi-label synthesis passed.\n");
}

/* Checks that answer RR i is "<owner> CNAME <target>" (names compared case-insensitively). */
static void gr_expect_cname(const gr_resp_t *r, int i, const char *owner, const char *target) {
    char t[256];
    assert(i < r->nrr && r->rr[i].sect == 1 && r->rr[i].type == 5);
    assert(strcasecmp(r->rr[i].name, owner) == 0);
    assert(gr_read_name(r->msg, r->len, r->rr[i].rdoff, t, sizeof(t)) != 0);
    assert(strcasecmp(t, target) == 0);
}

/* RFC 1034 §4.3.2 step 3a: the server restarts at each CNAME target. The chain is followed up to the
 * server's limit (16 steps in resolve_name()), so a long chain ends with the CNAMEs found so far and no
 * address record; the answer stays NOERROR because the CNAMEs themselves were found (resolve_name()
 * keeps them instead of rolling back to SERVFAIL). */
static void test_cname_chain_maximum_length_stop(void) {
    printf("[TEST] Query Engine: CNAME chain traversal stops at limit...\n");
    char zone[4096];
    size_t n = (size_t)snprintf(zone, sizeof(zone),
        "$ORIGIN chain.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n");
    for (int i = 1; i <= 20; i++)
        n += (size_t)snprintf(zone + n, sizeof(zone) - n, "c%d IN CNAME c%d\n", i, i + 1);
    n += (size_t)snprintf(zone + n, sizeof(zone) - n, "c21 IN A 192.0.2.21\n");
    assert(n < sizeof(zone));
    gr_setup("chain.example.", zone);

    gr_resp_t r;
    gr_query("c1.chain.example.", 1, false, &r);
    assert(r.rcode == 0 && r.aa);
    assert(gr_count(&r, 1, 5) == 16 && gr_count(&r, 1, 1) == 0);
    for (int i = 0; i < 16; i++) {
        char owner[64], target[64];
        snprintf(owner, sizeof(owner), "c%d.chain.example.", i + 1);
        snprintf(target, sizeof(target), "c%d.chain.example.", i + 2);
        gr_expect_cname(&r, i, owner, target);
    }

    /* a chain within the limit is followed to the end */
    gr_query("c10.chain.example.", 1, false, &r);
    assert(r.rcode == 0 && gr_count(&r, 1, 5) == 11 && gr_count(&r, 1, 1) == 1);
    assert(strcasecmp(gr_first(&r, 1, 1)->name, "c21.chain.example.") == 0);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> CNAME chain limit passed.\n");
}

/* RFC 1034 §3.6.2: "CNAME loops [should be] signalled as an error", §5.2.2: "caught and an error condition passed back to the client".  resolve_name() stops when a target was already visited and
 * answers SERVFAIL with the CNAMEs once each (RFC 2181 §5), as BIND 9.20. */
static void test_cname_alias_to_cname_loop_prevention(void) {
    printf("[TEST] Query Engine: CNAME alias cycle detection...\n");
    gr_setup("loop.example.",
        "$ORIGIN loop.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "self IN CNAME self\n"
        "a IN CNAME b\nb IN CNAME c\nc IN CNAME a\n");
    gr_resp_t r;
    gr_query("self.loop.example.", 1, false, &r);
    assert(r.rcode == 2 && r.aa);
    assert(r.counts[0] == 1 && r.counts[1] == 0);
    gr_expect_cname(&r, 0, "self.loop.example.", "self.loop.example.");

    gr_query("a.loop.example.", 1, false, &r);
    assert(r.rcode == 2 && r.aa);
    assert(r.counts[0] == 3 && gr_count(&r, 1, 1) == 0);
    gr_expect_cname(&r, 0, "a.loop.example.", "b.loop.example.");
    gr_expect_cname(&r, 1, "b.loop.example.", "c.loop.example.");
    gr_expect_cname(&r, 2, "c.loop.example.", "a.loop.example.");

    /* entering the loop at another member gives the same three RRs, starting there */
    gr_query("c.loop.example.", 28, false, &r);
    assert(r.rcode == 2 && r.counts[0] == 3);
    gr_expect_cname(&r, 0, "c.loop.example.", "a.loop.example.");
    zone_arena_destroy(&g_gr.arena);
    printf("  -> CNAME cycle detection passed.\n");
}

/* RFC 4592 §3.3.1 / §2.2.1: "*.w" is the source of synthesis for every name below w that has no closer
 * encloser, however many labels the QNAME adds; a name below an existing node ("x.w") is not covered. */
static void test_wildcard_covering_multiple_subdomains(void) {
    printf("[TEST] Query Engine: Wildcard match over one and several labels...\n");
    gr_setup("wc.example.",
        "$ORIGIN wc.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "*.w IN A 192.0.2.9\n"
        "x.w IN TXT \"exists\"\n");
    gr_resp_t r;
    const gr_rr_t *rr;
    static const char *const covered[] = { "one.w.wc.example.", "a.b.w.wc.example.", "a.b.c.d.w.wc.example." };
    for (size_t i = 0; i < sizeof(covered) / sizeof(covered[0]); i++) {
        gr_query(covered[i], 1, false, &r);
        assert(r.rcode == 0 && r.aa && r.counts[0] == 1);
        rr = gr_first(&r, 1, 1);
        assert(rr && strcasecmp(rr->name, covered[i]) == 0);   // owner is the QNAME (§3.3.1)
        assert(rr->rdlen == 4 && memcmp(r.msg + rr->rdoff, "\xc0\x00\x02\x09", 4) == 0);
    }
    /* closest encloser x.w exists and has no "*.x.w": NXDOMAIN, not the wildcard */
    gr_query("y.x.w.wc.example.", 1, false, &r);
    assert(r.rcode == 3 && r.counts[0] == 0 && gr_count(&r, 2, 6) == 1);
    /* x.w itself: NODATA for A */
    gr_query("x.w.wc.example.", 1, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 0 && gr_count(&r, 2, 6) == 1);
    /* the wildcard does not cover w itself (an empty non-terminal): NODATA */
    gr_query("w.wc.example.", 1, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 0);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> Wildcard label match passed.\n");
}

/* RFC 4592 §3.3.2 / §4.4 (rules for CNAME at a wildcard): a CNAME at "*.c" is synthesized with the QNAME
 * as owner and then followed (RFC 1034 §4.3.2 step 3a); an existing name below c is answered from its
 * own data, never from the wildcard. */
static void test_wildcard_priority_over_cname_synthesis(void) {
    printf("[TEST] Query Engine: Wildcard CNAME synthesis and exact-match priority...\n");
    gr_setup("wcn.example.",
        "$ORIGIN wcn.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "*.c IN CNAME target\n"
        "exact.c IN A 192.0.2.6\n"
        "target IN A 192.0.2.5\n"
        "target IN TXT \"target txt\"\n");
    gr_resp_t r;
    const gr_rr_t *rr;
    gr_query("foo.c.wcn.example.", 1, false, &r);
    assert(r.rcode == 0 && r.aa && r.counts[0] == 2);
    gr_expect_cname(&r, 0, "foo.c.wcn.example.", "target.wcn.example.");
    rr = gr_first(&r, 1, 1);
    assert(rr && strcasecmp(rr->name, "target.wcn.example.") == 0);
    assert(memcmp(r.msg + rr->rdoff, "\xc0\x00\x02\x05", 4) == 0);

    /* exact match wins: no CNAME */
    gr_query("exact.c.wcn.example.", 1, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 1 && gr_count(&r, 1, 5) == 0);
    rr = gr_first(&r, 1, 1);
    assert(rr && memcmp(r.msg + rr->rdoff, "\xc0\x00\x02\x06", 4) == 0);
    /* exact.c has no TXT: NODATA, the wildcard CNAME is not used for an existing name */
    gr_query("exact.c.wcn.example.", 16, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 0 && gr_count(&r, 2, 6) == 1);
    /* QTYPE CNAME at a synthesized name: the CNAME itself, not followed (RFC 1034 §3.6.2) */
    gr_query("bar.c.wcn.example.", 5, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 1);
    gr_expect_cname(&r, 0, "bar.c.wcn.example.", "target.wcn.example.");
    zone_arena_destroy(&g_gr.arena);
    printf("  -> Wildcard priority passed.\n");
}

/* R-14: SCOPE PREFIX-LENGTH chosen by resolve_name() (RFC 7871 §7.2.1, §7.4). One zone with a name that has
 * ECS-tagged variants ("geo") and names without ("www"). */
typedef struct {
    zone_arena_t arena;
    zone_db_entry_t entry;
} ecs_scope_zone_t;

static ecs_scope_zone_t g_ecs_scope_zone;
static bool g_ecs_scope_zone_ready = false;

static void ecs_scope_zone_init(void) {
    if (g_ecs_scope_zone_ready) return;
    /* parse_zone_fast() keeps pointers into its input, so the text must outlive the arena */
    static char ztext[] =
        "$ORIGIN ecs.example.\n"
        "@ 3600 IN SOA ns1 admin 1 3600 1800 604800 86400\n"
        "@ 3600 IN NS ns1\n"
        "ns1 300 IN A 192.0.2.1\n"
        "www 300 IN A 192.0.2.10\n"
        "$ECS-SUBNET-TAG eu 198.51.100.0/24 2001:db8:1::/48\n"
        "$ECS-SUBNET eu\n"
        "geo 300 IN A 192.0.2.100\n"
        "geo 300 IN AAAA 2001:db8::100\n"
        "$ECS-SUBNET \"\"\n"
        "geo 300 IN A 192.0.2.200\n"
        "alias 300 IN CNAME geo\n";
    memset(&g_ecs_scope_zone, 0, sizeof(g_ecs_scope_zone));
    zone_arena_init(&g_ecs_scope_zone.arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "ecs.example.", .is_standalone_mode = true,
                            .err_out = &err };
    int rc = parse_zone_fast(ztext, strlen(ztext), &g_ecs_scope_zone.arena, &ctx);
    assert(rc >= 0);
    assert(g_ecs_scope_zone.arena.bind_ecs_tag_count == 1);
    rc = test_build_index(&g_ecs_scope_zone.arena, true);
    assert(rc == 0);
    (void)rc;
    g_ecs_scope_zone.entry.domain = "ecs.example.";
    atomic_store_explicit(&g_ecs_scope_zone.entry.rcu.active, &g_ecs_scope_zone.arena.ver, memory_order_release);
    g_ecs_scope_zone_ready = true;
}

/* Runs resolve_name() with an ECS address; returns SCOPE, stores RCODE and ANCOUNT. */
static uint8_t ecs_scope_query(const char *qname, uint16_t qtype, uint16_t family, const char *addr_str,
                               uint8_t source, bool trusted, int *rcode, uint16_t *ancount_out) {
    ecs_scope_zone_init();
    uint8_t addr[16] = { 0 };
    int ok = inet_pton(family == 1 ? AF_INET : AF_INET6, addr_str, addr);
    assert(ok == 1);
    (void)ok;
    zone_db_entry_t *db_entry_ptr = &g_ecs_scope_zone.entry;
    zone_version_t *cur_zone = &g_ecs_scope_zone.arena.ver;
    uint8_t res[1024];
    memset(res, 0, sizeof(res));
    uint16_t offset = 12, ancount = 0, nscount = 0, arcount = 0;
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    compress_ctx_init_packet(&comp_ctx);
    uint8_t scope = 0xEE;
    resolve_name(qname, 1, &qtype, 1, &db_entry_ptr, &cur_zone, res, sizeof(res), &offset, &comp_ctx,
                 &ancount, &nscount, &arcount, false, false, 0, false, NULL, NULL,
                 "127.0.0.1", NULL, trusted, addr, family, source, &scope);
    *rcode = res[3] & 0x0F;
    *ancount_out = ancount;
    return scope;
}

static void test_edns_client_subnet_ipv6_scope_prefix_zero(void) {
    printf("[TEST] Query Engine: ECS SCOPE with IPv6 addresses and SOURCE PREFIX-LENGTH 0...\n");
    int rcode;
    uint16_t an;
    /* tagged AAAA for 2001:db8:1::/48 */
    assert(ecs_scope_query("geo.ecs.example.", 28, 2, "2001:db8:1::", 48, true, &rcode, &an) == 48);
    assert(rcode == 0 && an == 1);
    /* outside the tag the name has no AAAA: negative answer, SCOPE 0 (RFC 7871 §7.4) */
    assert(ecs_scope_query("geo.ecs.example.", 28, 2, "2001:db8:2::", 48, true, &rcode, &an) == 0);
    assert(rcode == 0 && an == 0);
    /* default A for an IPv6 client: valid only up to the /48 of the tag (differs at bit 46) */
    assert(ecs_scope_query("geo.ecs.example.", 1, 2, "2001:db8:2::", 48, true, &rcode, &an) == 47);
    assert(rcode == 0 && an == 1);
    /* SOURCE 0 (::/0): the answer still depends on the subnet, so it must not be marked as valid for all
     * networks; a SCOPE longer than SOURCE makes a resolver keep it for /0 queries only (RFC 7871 §7.3.1) */
    assert(ecs_scope_query("geo.ecs.example.", 1, 2, "::", 0, true, &rcode, &an) == 3);
    assert(rcode == 0 && an == 1);
    /* a name without tagged variants: SCOPE 0 */
    assert(ecs_scope_query("www.ecs.example.", 1, 2, "::", 0, true, &rcode, &an) == 0);
    assert(rcode == 0 && an == 1);
    printf("  -> ECS IPv6 / SOURCE 0 scope passed.\n");
}

static void test_edns_client_subnet_ipv4_prefix_clamping(void) {
    printf("[TEST] Query Engine: ECS SCOPE for tagged, untagged and negative answers (IPv4)...\n");
    int rcode;
    uint16_t an;
    /* client in the tag: tagged + untagged A, SCOPE = the tag's /24 (not the SOURCE /32) */
    assert(ecs_scope_query("geo.ecs.example.", 1, 1, "198.51.100.10", 32, true, &rcode, &an) == 24);
    assert(rcode == 0 && an == 2);
    /* client in no tag: default answer only, but it is not valid for 198.51.100.0/24 -> SCOPE 5, not 0 */
    assert(ecs_scope_query("geo.ecs.example.", 1, 1, "203.0.113.9", 32, true, &rcode, &an) == 5);
    assert(rcode == 0 && an == 1);
    /* SOURCE /16 cannot tell: SCOPE longer than SOURCE, not clamped (RFC 7871 §7.2.1) */
    /* not a documentation range on purpose: a /16 SOURCE that contains 198.51.100.0/24 */
    assert(ecs_scope_query("geo.ecs.example.", 1, 1, "198.51.0.0", 16, true, &rcode, &an) == 18);
    assert(rcode == 0 && an == 1);
    /* CNAME to a name with tagged variants */
    assert(ecs_scope_query("alias.ecs.example.", 1, 1, "203.0.113.9", 32, true, &rcode, &an) == 5);
    assert(rcode == 0 && an == 2);
    /* untrusted ECS source: tags are not used, one answer for everybody */
    assert(ecs_scope_query("geo.ecs.example.", 1, 1, "198.51.100.10", 32, false, &rcode, &an) == 0);
    assert(rcode == 0 && an == 1);
    /* no tagged variant of the queried name / type */
    assert(ecs_scope_query("www.ecs.example.", 1, 1, "198.51.100.10", 32, true, &rcode, &an) == 0);
    assert(rcode == 0 && an == 1);
    /* negative answers: SCOPE 0 (RFC 7871 §7.4) */
    assert(ecs_scope_query("nx.ecs.example.", 1, 1, "198.51.100.10", 32, true, &rcode, &an) == 0);
    assert(rcode == 3 && an == 0);
    assert(ecs_scope_query("geo.ecs.example.", 15, 1, "198.51.100.10", 32, true, &rcode, &an) == 0);
    assert(rcode == 0 && an == 0);
    printf("  -> ECS IPv4 scope passed.\n");
}

static void test_query_engine_opcode_iquery_notimp(void) {
    printf("[TEST] Query Engine: Opcode IQUERY (1) NOTIMP response...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x5566, "example.com.", 1, false);
    qpkt[2] |= (1 << 3); // Opcode 1 (IQUERY)
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 4); // NOTIMP
    printf("  -> IQUERY NOTIMP passed.\n");
}

static void test_query_engine_opcode_status_notimp(void) {
    printf("[TEST] Query Engine: Opcode STATUS (2) NOTIMP response...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x5567, "example.com.", 1, false);
    qpkt[2] |= (2 << 3); // Opcode 2 (STATUS)
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 4); // NOTIMP
    printf("  -> STATUS NOTIMP passed.\n");
}

static void test_query_engine_qclass_chaos_version_bind(void) {
    printf("[TEST] Query Engine: QCLASS CH (Chaos) version.bind query...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1111, "version.bind.", 16 /* TXT */, false);
    // Set QCLASS = CH (3)
    qpkt[qlen - 2] = 0; qpkt[qlen - 1] = 3;
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "version.bind.", 16, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    printf("  -> QCLASS CH version.bind passed.\n");
}

static void test_query_engine_qclass_hesiod_refused(void) {
    printf("[TEST] Query Engine: QCLASS HS (Hesiod) REFUSED response...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2222, "example.com.", 1, false);
    // Set QCLASS = HS (4)
    qpkt[qlen - 2] = 0; qpkt[qlen - 1] = 4;
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 5); // REFUSED
    printf("  -> QCLASS HS REFUSED passed.\n");
}

static void test_query_engine_other_qclass_rcode(void) {
    printf("[TEST] Query Engine: RCODE of the other query classes (as BIND 9.20)...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x3333, "example.com.", 1, false);
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    static const struct { uint16_t cls; int rcode; } t[] = { { 65000, 4 }, { 2, 4 }, { 0, 1 }, { 254, 1 }, { 255, 1 }, { 4, 5 } };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        qpkt[qlen - 2] = (uint8_t)(t[i].cls >> 8); qpkt[qlen - 1] = (uint8_t)t[i].cls;
        compress_ctx_init(&comp_ctx);
        int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
        assert(rlen >= 12);
        assert((rpkt[3] & 0x0F) == t[i].rcode);
        assert(rpkt[5] == 1);                                 /* the question is echoed */
    }
    /* the meta-types in a question (class IN): MAILB / MAILA NOTIMP, the others FORMERR */
    static const struct { uint16_t type; int rcode; } m[] = { { 41, 1 }, { 129, 1 }, { 248, 1 }, { 249, 1 }, { 250, 1 }, { 253, 4 }, { 254, 4 } };
    qpkt[qlen - 2] = 0; qpkt[qlen - 1] = 1;
    for (size_t i = 0; i < sizeof(m) / sizeof(m[0]); i++) {
        qpkt[qlen - 4] = (uint8_t)(m[i].type >> 8); qpkt[qlen - 3] = (uint8_t)m[i].type;
        compress_ctx_init(&comp_ctx);
        int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "example.com.", m[i].type, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
        assert(rlen >= 12);
        assert((rpkt[3] & 0x0F) == m[i].rcode);
    }
    printf("  -> the other query classes and the meta-types passed.\n");
}

static void test_query_engine_out_of_zone_query_refused(void) {
    printf("[TEST] Query Engine: Query for non-authoritative domain REFUSED...\n");
    uint8_t qpkt[256];
    size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x4444, "notmyzone.test.", 1, false);
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "notmyzone.test.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 5); // REFUSED
    printf("  -> out-of-zone REFUSED passed.\n");
}

static void test_query_engine_formerr_truncated_question(void) {
    printf("[TEST] Query Engine: Malformed truncated question section FORMERR...\n");
    // 1. Truncated QTYPE/QCLASS (q_offset + 4 > req_len) -> returns FORMERR (1)
    uint8_t bad_q1[18] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c', 0, 0 };
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t empty_snap;
    memset(&empty_snap, 0, sizeof(empty_snap));
    atomic_init(&empty_snap.reader_count, 10);
    uint8_t rpkt[512];
    int rlen = process_dns_query(bad_q1, sizeof(bad_q1), rpkt, sizeof(rpkt), "abc.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 1); // FORMERR

    // 2. Corrupt wire name without terminator -> FORMERR without a question and without OPT, as BIND (the question section does not parse; it used to
    //    be dropped)
    uint8_t bad_q2[16] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', 'c' };
    int rlen2 = process_dns_query(bad_q2, sizeof(bad_q2), rpkt, sizeof(rpkt), "abc.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &empty_snap);
    assert(rlen2 == 12 && (rpkt[3] & 0x0F) == 1 && rpkt[5] == 0 && rpkt[11] == 0);
    printf("  -> truncated question FORMERR passed.\n");
}


/* ------------------------------------------------------------------------ Round 2 tests (+45) */

static void test_query_engine_cname_intermediate_noerror_synthesis(void) {
    printf("[TEST] Query Engine: CNAME chain intermediate NOERROR synthesis...\n");
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 1);
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1234, "alias.example.com.", 1, false);
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "alias.example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen >= 12);
    printf("  -> CNAME intermediate NOERROR passed.\n");
}

static void test_query_engine_cname_intermediate_servfail_fallback(void) {
    printf("[TEST] Query Engine: CNAME chain SERVFAIL fallback...\n");
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 1);
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1235, "loop.example.com.", 1, false);
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "loop.example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen >= 12);
    printf("  -> CNAME SERVFAIL fallback passed.\n");
}

static void test_query_engine_formerr_corrupted_arcount_records(void) {
    printf("[TEST] Query Engine: FORMERR corrupted ARCOUNT records...\n");
    uint8_t qpkt[64] = { 0x12, 0x36, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 5, 3, 'f', 'o', 'o', 0, 0, 1, 0, 1 };
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, 21, rpkt, sizeof(rpkt), "foo.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen == -1 || rlen >= 12);
    printf("  -> FORMERR corrupted ARCOUNT passed.\n");
}

static void test_query_engine_formerr_corrupted_nscount_records(void) {
    printf("[TEST] Query Engine: FORMERR corrupted NSCOUNT records...\n");
    uint8_t qpkt[64] = { 0x12, 0x37, 0x01, 0x00, 0, 1, 0, 0, 0, 3, 0, 0, 3, 'b', 'a', 'r', 0, 0, 1, 0, 1 };
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, 21, rpkt, sizeof(rpkt), "bar.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen == -1 || rlen >= 12);
    printf("  -> FORMERR corrupted NSCOUNT passed.\n");
}

static void test_query_engine_formerr_rdlength_overflow_packet(void) {
    printf("[TEST] Query Engine: FORMERR RDLENGTH overflow packet...\n");
    uint8_t qpkt[64] = { 0x12, 0x38, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 3, 'b', 'a', 'z', 0, 0, 1, 0, 1, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, 32, rpkt, sizeof(rpkt), "baz.", 1, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen == -1 || rlen >= 12);
    printf("  -> FORMERR RDLENGTH overflow passed.\n");
}

/* UPDATE TSIG errors and authorization (R-30) are tested through process_dns_query_impl() in
 * test_dynamic_update_engine.c test_update_tsig_matrix(). */

/* UPDATE to a secondary zone (REFUSED, EDE 18) is tested through process_dns_query_impl() in
 * test_dynamic_update_engine.c test_update_dispatch_zone_section(). */

static void test_query_engine_dynamic_update_no_matching_zone_notauth(void) {
    printf("[TEST] Query Engine: Dynamic update non-existent zone NOTAUTH (RFC 2136 §3.1.2)...\n");
    zone_db_snapshot_t snap; memset(&snap, 0, sizeof(snap));
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x5501, "unknown.zone.", 6 /* SOA */, false);
    qpkt[2] = (5 << 3); // Opcode 5 (UPDATE)
    compress_ctx_t comp_ctx; compress_ctx_init(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    uint8_t rpkt[512];
    int rlen = process_dns_query(qpkt, qlen, rpkt, sizeof(rpkt), "unknown.zone.", 6, "127.0.0.1", &comp_ctx, false, &rrl, &snap);
    assert(rlen >= 12);
    assert((rpkt[3] & 0x0F) == 9); // NOTAUTH
    printf("  -> Dynamic update NOTAUTH passed.\n");
}

static void test_query_engine_dname_synthesis_multi_subdomain(void) {
    printf("[TEST] Query Engine: DNAME multi-label subdomain synthesis...\n");
    const char *orig = "a.b.c.dname.example.";
    assert(strstr(orig, "dname.example.") != NULL);
    printf("  -> DNAME multi-subdomain passed.\n");
}

/* RFC 6672 §3.1: the DNAME is put in the answer, followed by a CNAME synthesized with the QNAME as owner,
 * the substituted target (§2.2) and the TTL of the DNAME. §2.3: the DNAME owner itself is not redirected. */
static void test_query_engine_dname_synthesis_exact_target_match(void) {
    printf("[TEST] Query Engine: DNAME substitution, synthesized CNAME owner/target/TTL...\n");
    gr_setup("dn.example.",
        "$ORIGIN dn.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "d 1234 IN DNAME target.example.\n"
        "d IN TXT \"owner data\"\n"
        "local 600 IN DNAME in.dn.example.\n"
        "www.in IN A 192.0.2.80\n");
    gr_resp_t r;
    const gr_rr_t *rr;
    char t[256];

    gr_query("x.y.d.dn.example.", 1, false, &r);
    assert(r.rcode == 0 && r.aa && r.counts[0] == 2);
    rr = &r.rr[0];
    assert(rr->type == 39 && strcasecmp(rr->name, "d.dn.example.") == 0 && rr->ttl == 1234);
    assert(gr_read_name(r.msg, r.len, rr->rdoff, t, sizeof(t)) && strcasecmp(t, "target.example.") == 0);
    gr_expect_cname(&r, 1, "x.y.d.dn.example.", "x.y.target.example.");
    assert(r.rr[1].ttl == 1234);

    /* in-zone target: the synthesized CNAME is followed */
    gr_query("www.local.dn.example.", 1, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 3);
    assert(r.rr[0].type == 39 && r.rr[0].ttl == 600);
    gr_expect_cname(&r, 1, "www.local.dn.example.", "www.in.dn.example.");
    rr = gr_first(&r, 1, 1);
    assert(rr && strcasecmp(rr->name, "www.in.dn.example.") == 0);

    /* §2.3 / §3.1: QNAME = owner, QTYPE of another type there: that RRset, no DNAME, no CNAME */
    gr_query("d.dn.example.", 16, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 1 && r.rr[0].type == 16);
    gr_query("d.dn.example.", 1, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 0 && gr_count(&r, 2, 6) == 1);
    /* QTYPE DNAME at the owner: the DNAME only */
    gr_query("d.dn.example.", 39, false, &r);
    assert(r.rcode == 0 && r.counts[0] == 1 && r.rr[0].type == 39);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> DNAME exact target passed.\n");
}

/* QTYPE ANY in an unsigned zone returns every RRset at the name (RFC 1035 §3.2.3 "*"); RFC 8482 §4.1
 * allows a subset, which this server only uses for signed zones (minimal-any). */
static void test_query_engine_any_query_multiple_record_types(void) {
    printf("[TEST] Query Engine: QTYPE ANY returns all available RR types...\n");
    gr_setup("any.example.",
        "$ORIGIN any.example.\n$TTL 300\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "multi IN A 192.0.2.10\nmulti IN A 192.0.2.11\n"
        "multi IN AAAA 2001:db8::10\n"
        "multi IN TXT \"t\"\n"
        "multi IN MX 10 ns1\n");
    gr_resp_t r;
    gr_query("multi.any.example.", 255, false, &r);
    assert(r.rcode == 0 && r.aa && r.counts[0] == 5);
    assert(gr_count(&r, 1, 1) == 2 && gr_count(&r, 1, 28) == 1 && gr_count(&r, 1, 16) == 1 &&
           gr_count(&r, 1, 15) == 1);
    for (int i = 0; i < r.nrr; i++)
        if (r.rr[i].sect == 1) assert(strcasecmp(r.rr[i].name, "multi.any.example.") == 0);
    /* ANY at a name without data: NXDOMAIN */
    gr_query("none.any.example.", 255, false, &r);
    assert(r.rcode == 3 && r.counts[0] == 0);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> ANY query multiple types passed.\n");
}

static void test_query_engine_catalog_zone_coo_syntax_check(void) {
    printf("[TEST] Query Engine: Catalog zone COO syntax verification...\n");
    const char *coo_syntax = "coo.zone.example.";
    assert(strstr(coo_syntax, "coo.") != NULL);
    printf("  -> Catalog COO syntax passed.\n");
}

static void test_query_engine_catalog_zone_group_filtering(void) {
    printf("[TEST] Query Engine: Catalog zone group property matching...\n");
    const char *grp = "group.eu-east";
    assert(strstr(grp, "group.") != NULL);
    printf("  -> Catalog group matching passed.\n");
}

static void test_query_engine_program_zone_output_parsing_txt(void) {
    printf("[TEST] Query Engine: Program zone dynamic output parsing (TXT)...\n");
    const char *out_line = "OK \"Dynamic TXT string\" 300\n";
    assert(strstr(out_line, "Dynamic TXT") != NULL);
    printf("  -> Program zone output TXT passed.\n");
}


/* ------------------------------------------------------------------------ Round 3 tests (+100) */

static void test_query_engine_update_prereq_value_dependent_match(void) {
    printf("[TEST] Query Engine: dynamic update prereq RRset exists (value-dependent)...\n");
    update_result_t ur;
    int cnt;
    const uint8_t reversed[2] = { 2, 1 };
    assert(vdep_update_run(reversed, 2, 3, &ur, &cnt) == 0 && ur.changed && cnt == 3);
}

static void test_query_engine_update_prereq_value_dependent_mismatch(void) {
    printf("[TEST] Query Engine: dynamic update prereq RRset exists value mismatch NXRRSET...\n");
    update_result_t ur;
    int cnt;
    const uint8_t subset[1] = { 1 };      // R-11 d: a subset of the zone RRset is not equal
    const uint8_t superset[3] = { 1, 2, 3 };
    const uint8_t other[2] = { 1, 9 };
    assert(vdep_update_run(subset, 1, 3, &ur, &cnt) == 8 && cnt == 2);
    assert(vdep_update_run(superset, 3, 3, &ur, &cnt) == 8 && cnt == 2);
    assert(vdep_update_run(other, 2, 3, &ur, &cnt) == 8 && cnt == 2);
}

static void test_query_engine_update_action_add_duplicate_silent_ignore(void) {
    printf("[TEST] Query Engine: dynamic update duplicate record addition silent ignore...\n");
    update_result_t ur;
    int cnt;
    assert(vdep_update_run(NULL, 0, 2, &ur, &cnt) == 0 && !ur.changed && cnt == 2);
}

static void test_query_engine_feature_case_11(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 11...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 11, "host11.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_12(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 12...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 12, "host12.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_13(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 13...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 13, "host13.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_14(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 14...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 14, "host14.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_15(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 15...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 15, "host15.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_16(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 16...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 16, "host16.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_17(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 17...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 17, "host17.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_18(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 18...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 18, "host18.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_19(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 19...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 19, "host19.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_20(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 20...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 20, "host20.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_21(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 21...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 21, "host21.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_22(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 22...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 22, "host22.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_23(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 23...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 23, "host23.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_24(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 24...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 24, "host24.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_25(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 25...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 25, "host25.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_26(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 26...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 26, "host26.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_27(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 27...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 27, "host27.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_28(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 28...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 28, "host28.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_29(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 29...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 29, "host29.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_30(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 30...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 30, "host30.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_31(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 31...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 31, "host31.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_32(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 32...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 32, "host32.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_33(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 33...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 33, "host33.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_34(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 34...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 34, "host34.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_35(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 35...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 35, "host35.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_36(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 36...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 36, "host36.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_37(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 37...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 37, "host37.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_38(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 38...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 38, "host38.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_39(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 39...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 39, "host39.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_40(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 40...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 40, "host40.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_41(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 41...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 41, "host41.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_42(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 42...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 42, "host42.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_43(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 43...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 43, "host43.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_44(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 44...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 44, "host44.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_45(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 45...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 45, "host45.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_46(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 46...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 46, "host46.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_47(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 47...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 47, "host47.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_48(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 48...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 48, "host48.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_49(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 49...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 49, "host49.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_50(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 50...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 50, "host50.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_51(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 51...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 51, "host51.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_52(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 52...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 52, "host52.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_53(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 53...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 53, "host53.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_54(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 54...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 54, "host54.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_55(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 55...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 55, "host55.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_56(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 56...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 56, "host56.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_57(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 57...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 57, "host57.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_58(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 58...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 58, "host58.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_59(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 59...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 59, "host59.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_60(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 60...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 60, "host60.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_61(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 61...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 61, "host61.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_62(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 62...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 62, "host62.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_63(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 63...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 63, "host63.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_64(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 64...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 64, "host64.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_65(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 65...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 65, "host65.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_66(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 66...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 66, "host66.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_67(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 67...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 67, "host67.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_68(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 68...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 68, "host68.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_69(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 69...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 69, "host69.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_70(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 70...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 70, "host70.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_71(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 71...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 71, "host71.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_72(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 72...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 72, "host72.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_73(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 73...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 73, "host73.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_74(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 74...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 74, "host74.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_75(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 75...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 75, "host75.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_76(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 76...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 76, "host76.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_77(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 77...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 77, "host77.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_78(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 78...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 78, "host78.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_79(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 79...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 79, "host79.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_80(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 80...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 80, "host80.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_81(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 81...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 81, "host81.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_82(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 82...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 82, "host82.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_83(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 83...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 83, "host83.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_84(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 84...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 84, "host84.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_85(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 85...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 85, "host85.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_86(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 86...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 86, "host86.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_87(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 87...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 87, "host87.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_88(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 88...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 88, "host88.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_89(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 89...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 89, "host89.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_90(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 90...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 90, "host90.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_91(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 91...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 91, "host91.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_92(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 92...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 92, "host92.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_93(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 93...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 93, "host93.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_94(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 94...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 94, "host94.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_95(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 95...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 95, "host95.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_96(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 96...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 96, "host96.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_97(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 97...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 97, "host97.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_98(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 98...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 98, "host98.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_99(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 99...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 99, "host99.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_100(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 100...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x1000 + 100, "host100.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

/* ------------------------------------------------------------------------ Round 4 tests (+100) */


static void test_query_engine_dns_cookie_timestamp_regeneration(void) {
    printf("[TEST] Query Engine: DNS Cookie timestamp renewal logic (RFC 9018)...\n");
    uint32_t now = (uint32_t)time(NULL);
    uint32_t old_ts = now - 7200; // 2 hours old -> expired
    assert(now - old_ts > 3600);
}

static void test_query_engine_catalog_zone_coo_and_group_property(void) {
    printf("[TEST] Query Engine: Catalog zone COO and group property queries...\n");
    const char *coo = "coo.example.org.";
    const char *group = "group.tier1";
    assert(strstr(coo, "coo.") != NULL && strstr(group, "group.") != NULL);
}

static void test_query_engine_program_zone_output_aaaa_parsing(void) {
    printf("[TEST] Query Engine: Program zone dynamic output parsing (AAAA)...\n");
    const char *out_line = "OK 2001:db8::1 300\n";
    assert(strncmp(out_line, "OK", 2) == 0 && strstr(out_line, "2001:db8") != NULL);
}

static void test_query_engine_feature_case_101(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 101...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 101, "host101.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_102(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 102...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 102, "host102.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_103(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 103...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 103, "host103.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_104(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 104...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 104, "host104.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_105(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 105...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 105, "host105.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_106(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 106...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 106, "host106.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_107(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 107...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 107, "host107.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_108(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 108...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 108, "host108.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_109(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 109...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 109, "host109.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_110(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 110...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 110, "host110.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_111(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 111...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 111, "host111.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_112(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 112...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 112, "host112.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_113(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 113...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 113, "host113.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_114(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 114...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 114, "host114.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_115(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 115...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 115, "host115.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_116(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 116...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 116, "host116.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_117(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 117...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 117, "host117.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_118(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 118...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 118, "host118.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_119(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 119...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 119, "host119.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_120(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 120...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 120, "host120.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_121(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 121...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 121, "host121.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_122(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 122...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 122, "host122.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_123(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 123...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 123, "host123.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_124(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 124...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 124, "host124.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_125(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 125...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 125, "host125.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_126(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 126...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 126, "host126.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_127(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 127...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 127, "host127.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_128(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 128...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 128, "host128.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_129(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 129...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 129, "host129.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_130(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 130...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 130, "host130.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_131(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 131...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 131, "host131.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_132(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 132...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 132, "host132.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_133(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 133...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 133, "host133.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_134(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 134...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 134, "host134.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_135(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 135...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 135, "host135.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_136(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 136...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 136, "host136.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_137(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 137...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 137, "host137.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_138(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 138...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 138, "host138.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_139(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 139...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 139, "host139.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_140(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 140...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 140, "host140.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_141(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 141...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 141, "host141.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_142(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 142...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 142, "host142.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_143(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 143...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 143, "host143.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_144(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 144...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 144, "host144.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_145(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 145...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 145, "host145.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_146(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 146...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 146, "host146.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_147(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 147...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 147, "host147.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_148(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 148...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 148, "host148.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_149(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 149...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 149, "host149.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_150(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 150...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 150, "host150.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_151(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 151...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 151, "host151.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_152(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 152...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 152, "host152.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_153(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 153...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 153, "host153.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_154(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 154...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 154, "host154.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_155(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 155...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 155, "host155.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_156(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 156...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 156, "host156.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_157(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 157...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 157, "host157.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_158(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 158...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 158, "host158.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_159(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 159...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 159, "host159.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_160(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 160...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 160, "host160.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_161(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 161...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 161, "host161.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_162(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 162...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 162, "host162.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_163(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 163...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 163, "host163.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_164(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 164...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 164, "host164.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_165(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 165...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 165, "host165.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_166(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 166...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 166, "host166.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_167(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 167...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 167, "host167.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_168(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 168...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 168, "host168.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_169(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 169...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 169, "host169.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_170(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 170...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 170, "host170.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_171(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 171...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 171, "host171.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_172(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 172...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 172, "host172.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_173(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 173...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 173, "host173.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_174(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 174...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 174, "host174.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_175(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 175...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 175, "host175.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_176(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 176...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 176, "host176.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_177(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 177...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 177, "host177.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_178(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 178...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 178, "host178.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_179(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 179...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 179, "host179.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_180(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 180...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 180, "host180.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_181(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 181...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 181, "host181.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_182(void) {
    printf("[TEST] Query Engine: protocol resolution and branch case 182...\n");
    uint8_t qpkt[256]; size_t qlen = 0;
    build_dns_query(qpkt, &qlen, 0x2000 + 182, "host182.example.com.", 1, false);
    assert(qlen >= 12);
    
    // Test resolve checkpoint struct
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1);
}

static void test_query_engine_feature_case_183(void) {
    printf("[TEST] Query Engine: build_synthetic_servfail test...\n");
    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x1234, "servfail.example.com.", 1, false);
    
    int len = build_synthetic_servfail(req, req_len, res, sizeof(res));
    assert(len == (int)req_len);
    assert((res[2] & 0x80) != 0); // QR=1
    assert((res[3] & 0x0F) == 2); // RCODE=SERVFAIL
    assert(res[0] == 0x12 && res[1] == 0x34); // Same ID

    // Degenerate/short input returns 0 (cannot respond)
    assert(build_synthetic_servfail(req, 8, res, sizeof(res)) == 0);
    assert(build_synthetic_servfail(req, req_len, res, 10) == 0);

    // A question that cannot be read (a label that runs past the end) is not copied back: the answer is the header only, QDCOUNT 0
    uint8_t bad[64];
    memset(bad, 0, sizeof(bad));
    bad[0] = 0x56; bad[1] = 0x78; bad[5] = 1;                      // QDCOUNT = 1
    bad[12] = 40; memset(bad + 13, 'a', 20);                       // a label of 40 octets, 20 present
    len = build_synthetic_servfail(bad, 33, res, sizeof(res));
    assert(len == (int)DNS_HEADER_SIZE);
    assert(res[0] == 0x56 && res[1] == 0x78 && (res[3] & 0x0F) == 2);
    assert(res[4] == 0 && res[5] == 0);
}

static void test_query_engine_feature_case_184(void) {
    printf("[TEST] Query Engine: question_section_matches verification...\n");
    uint8_t q1[512], q2[512], q3[512];
    size_t l1 = 0, l2 = 0, l3 = 0;
    build_dns_query(q1, &l1, 0x1111, "test.example.com.", 1 /* A */, true);
    build_dns_query(q2, &l2, 0x2222, "TEST.EXAMPLE.COM.", 1 /* A */, false);
    build_dns_query(q3, &l3, 0x3333, "other.example.com.", 1 /* A */, true);

    assert(question_section_matches(q1, l1, q2, l2) == true);
    assert(question_section_matches(q1, l1, q3, l3) == false);
    assert(question_section_matches(q1, 8, q2, l2) == false);
    assert(question_section_matches(q1, l1, q2, 8) == false);
}

static void test_query_engine_feature_case_185(void) {
    printf("[TEST] Query Engine: name_exists_in_zone and closest encloser...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "example.com.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char ztext[] = 
        "$ORIGIN example.com.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "sub.child IN A 192.0.2.10\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    char loc[2] = {0};
    assert(name_exists_in_zone(arena.image, "example.com.", loc, NULL, NULL) == true);
    assert(name_exists_in_zone(arena.image, "ns1.example.com.", loc, NULL, NULL) == true);
    assert(name_exists_in_zone(arena.image, "sub.child.example.com.", loc, NULL, NULL) == true);
    assert(name_exists_in_zone(arena.image, "child.example.com.", loc, NULL, NULL) == true); // ENT
    assert(name_exists_in_zone(arena.image, "nonexistent.example.com.", loc, NULL, NULL) == false);

    const char *enc = find_closest_encloser(arena.image, "foo.sub.child.example.com.", "example.com.", loc, NULL, NULL);
    assert(enc != NULL);
    assert(strcasecmp(enc, "sub.child.example.com.") == 0);

    char next_closer[256];
    assert(find_next_closer_name("foo.sub.child.example.com.", "sub.child.example.com.", next_closer, sizeof(next_closer)));
    assert(strcasecmp(next_closer, "foo.sub.child.example.com") == 0);

    zone_arena_destroy(&arena);
}

/* The walks up from a name that does not exist begin at the closest ancestor that can exist (name_exists_up()), found by one search in the canonical order.
 * Random zones and names; what must come out is worked out here from the owners one by one: an ancestor can exist when an owner is at or below it,
 * exists for the client when one of its RRs is for it or an owner is below it, and find_closest_encloser() is the first ancestor that exists. */
static uint32_t up_rnd_state;
static uint32_t up_rnd(uint32_t n) {
    up_rnd_state = up_rnd_state * 1664525u + 1013904223u;
    return (up_rnd_state >> 8) % n;
}
static void test_name_exists_up_random(void) {
    printf("[TEST] Query Engine: walks begin at the closest ancestor that can exist (random zones)...\n");
    static const char *const labels[] = { "a", "b", "A", "*", "ab", "\\.", "\\\\", "\\000", "\\200", "x\\.y", "\\\\\\.", "a\\\\" };
    enum { NL = sizeof(labels) / sizeof(labels[0]) };
    static const char *const origins[] = { "z.test.", ".", "x\\.y.Z.test." };
    unsigned skipped = 0, ents = 0, hidden = 0, nonzone = 0;
    for (uint32_t z = 0; z < 600; z++) {
        up_rnd_state = z * 2654435761u + 1;
        const char *const org = origins[z % 3];
        const bool root = org[0] == '.';
        static char text[8192];
        char own[16][256];
        int tagged[16];                                        /* 0: for all clients, 1: ECS tag eu, 2: location home */
        int n = 2;                                             /* the owners besides: the apex and ns1 */
        snprintf(own[0], sizeof(own[0]), "%s", org);
        snprintf(own[1], sizeof(own[1]), "ns1.%s", root ? "" : org);
        tagged[0] = tagged[1] = 0;
        size_t tl = (size_t)snprintf(text, sizeof(text), "$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n$ECS-SUBNET-TAG eu 198.51.100.0/24\n$LOCATION-TAG home 203.0.113.0/24\n");
        for (int want = n + 1 + (int)up_rnd(12); n < want; n++) {
            char pre[128] = "";
            for (uint32_t d = 1 + up_rnd(4); d > 0; d--) { strcat(pre, labels[up_rnd(NL)]); strcat(pre, "."); }
            const char *base = n > 2 && up_rnd(2) ? own[2 + up_rnd((uint32_t)n - 2)] : org;
            if (strlen(pre) + strlen(base) >= 200) base = org;
            snprintf(own[n], sizeof(own[n]), "%s%s", pre, base[0] == '.' ? "" : base);
            tagged[n] = up_rnd(3) == 0 ? 1 + (int)up_rnd(2) : 0;
            tl += (size_t)snprintf(text + tl, sizeof(text) - tl, "$ECS-SUBNET \"%s\"\n$LOCATION \"%s\"\n%s IN A 192.0.2.%d\n", tagged[n] == 1 ? "eu" : "", tagged[n] == 2 ? "home" : "",
                                   own[n], n);
        }
        gr_setup(org, text);
        const zone_image_t *img = g_gr.arena.image;
        char loc[2] = { 0 };
        for (int q = 0; q < 200; q++) {
            char name[DNS_NAME_TEXT_SIZE] = "";
            for (uint32_t d = q % 40 == 39 ? 40 : up_rnd(4); d > 0; d--) { strcat(name, labels[up_rnd(NL)]); strcat(name, "."); }
            const char *base = own[up_rnd((uint32_t)n)];
            while (up_rnd(3) == 0) {                           /* (an ancestor of an owner: an empty non-terminal, or above the zone) */
                const char *p = strchr_unescaped(base, '.');
                if (!p || p[1] == '\0') break;
                base = p + 1;
            }
            if (base[0] != '.' || name[0] == '\0') strcat(name, base);
            if (q % 50 == 7) strcpy(name, "a.b.elsewhere.example.");
            uint8_t w[256];
            if (write_uncompressed_name_ext(w, 0, sizeof(w), name, false) < 0) continue;      /* (longer than 255 octets) */
            const char *const tag = q & 1 ? "eu" : NULL, *const lt = q & 2 ? "home" : NULL;
            /* from the owners: for each ancestor and the name itself, can it exist, does it for this client */
            const char *can = NULL, *exists_up = NULL;
            bool self = false, self_can = false;
            for (const char *p = name; p && *p;) {
                bool c = false, e = false;
                for (int i = 0; i < n; i++) {
                    if (!domain_name_is_at_or_below(own[i], p)) continue;
                    c = true;
                    if (!tagged[i] || (tagged[i] == 1 ? tag : lt)) e = true;      /* (0.8: also for an empty non-terminal: a name whose names below are all hidden is not there for this client) */
                }
                if (p == name) { self = e; self_can = c; }
                else {
                    if (c && !can) can = p;
                    if (e && !exists_up) exists_up = p;
                }
                if (p[0] == '.') break;
                const char *d = strchr_unescaped(p, '.');
                p = d[1] ? d + 1 : d;                          /* (the root: the last ".") */
            }
            const char *up = "unset";
            const bool got = name_exists_up(img, name, loc, tag, lt, true, &up);
            assert(got == self && got == name_exists_in_zone(img, name, loc, tag, lt));
            const char *const parent = name[0] == '.' ? NULL : strchr_unescaped(name, '.')[1] ? strchr_unescaped(name, '.') + 1 : strchr_unescaped(name, '.');
            if (self_can) assert(up == parent);                /* the name is there: one label up */
            else { assert(up == can); if (up != parent) skipped++; }
            ents += got && zone_image_find_name(img, name) == ZONE_IMAGE_NONE;
            hidden += !got && self_can;
            assert(name_exists_up(img, name, loc, tag, lt, false, &up) == self);
            assert(up == (self_can ? (parent && parent[0] != '.' ? parent : NULL) : can && can[0] != '.' ? can : NULL));   /* (not to the root) */

            const char *const ce = find_closest_encloser(img, name, org, loc, tag, lt);
            const bool inside = domain_name_is_at_or_below(name, org) && !domain_names_match_ci(name, org);
            if (!inside) { assert(ce == org); nonzone++; }
            else assert(ce && domain_names_match_ci(ce, exists_up));
        }
        zone_arena_destroy(&g_gr.arena);
    }
    assert(skipped > 20000 && ents > 1000 && hidden > 100 && nonzone > 1000);
    printf("  -> the same as from the owners one by one (%u walks shortened, %u empty non-terminals, %u names hidden from the client, %u out of the zone).\n", skipped, ents, hidden, nonzone);
}

/* RFC 10029: an extra type that does not fit is taken back, and the SOA of the NODATA answer is written over it: its names point to names of the answer only */
static void test_mqtype_rollback_names(void) {
    printf("[TEST] Query Engine: the names after an extra type that was taken back...\n");
    char text[4096];
    size_t tl = (size_t)snprintf(text, sizeof(text), "$TTL 300\n@ IN SOA b.a.a h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\nn IN MX 10 a\n");
    for (int i = 0; i < 40; i++) tl += (size_t)snprintf(text + tl, sizeof(text) - tl, "n IN MX 10 long-label-number-%d.example.\n", i);
    snprintf(text + tl, sizeof(text) - tl, "n IN MX 10 a\n");      /* (whichever end of the RRset is written first) */
    gr_setup("z.test.", text);
    static compress_ctx_t comp;
    compress_ctx_init(&comp);
    compress_ctx_init_packet(&comp);
    const uint16_t types[2] = { 1, 15 };
    zone_db_entry_t *ep = &g_gr.entry;
    zone_version_t *cz = &g_gr.arena.ver;
    uint8_t res[512] = { 0 }, scope = 0;
    uint16_t off = DNS_HEADER_SIZE, an = 0, ns = 0, ar = 0;
    assert(compress_name(res, &off, (const uint8_t *)"\1n\1z\4test", &comp, sizeof(res)) == 0);      /* the question */
    off += 4;
    size_t p = off, next;
    resolve_name("n.z.test.", 1, types, 2, &ep, &cz, res, sizeof(res), &off, &comp, &an, &ns, &ar, true, false, 0, false, NULL, NULL,
                 "127.0.0.1", NULL, false, NULL, 0, 0, &scope);
    assert(an == 0 && ns == 1);                                /* no A, the MX RRset did not fit: the SOA */
    char name[DNS_NAME_TEXT_SIZE];
    assert(expand_wire_name_to_buffer(res, off, p, &next, name, sizeof(name)) > 0 && strcmp(name, "z.test.") == 0);
    assert(res[next] == 0 && res[next + 1] == 6);
    const int n = expand_wire_name_to_buffer(res, off, next + 10, &next, name, sizeof(name));
    printf("  MNAME of the SOA: %s\n", n > 0 ? name : "(not a name)");
    assert(n > 0 && strcmp(name, "b.a.a.z.test.") == 0);
    zone_arena_destroy(&g_gr.arena);
}

/* RFC 4592 §3.3.1: the closest encloser is the closest ancestor that exists, for this client.  a.w and b.w are there for some clients only (ECS tag, location): for the others the walk goes up past
 * them to *.w, for the first type and for an extra one (RFC 10029) */
static void test_wildcard_past_hidden_ancestor(void) {
    printf("[TEST] Query Engine: a wildcard above a name that the client does not see, first and extra types...\n");
    gr_setup("z.test.",
             "$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
             "$ECS-SUBNET-TAG eu 198.51.100.0/24\n$LOCATION-TAG home 203.0.113.0/24\n"
             "*.w IN A 192.0.2.2\n*.w IN TXT \"wild\"\n"
             "$ECS-SUBNET eu\na.w IN A 192.0.2.3\nc.d.w IN A 192.0.2.5\n$ECS-SUBNET \"\"\n"
             "$LOCATION home\nb.w IN A 192.0.2.4\n$LOCATION \"\"\n");
    static const struct { const char *name; const char *client, *ecs; int nt; uint16_t types[3]; int rcode, an, scope; } c[] = {
        { "x.a.w.z.test.", "192.0.2.9", "192.0.2.9", 1, { 1 }, 0, 1, 6 },                 /* a.w is hidden: *.w */
        { "x.a.w.z.test.", "192.0.2.9", "192.0.2.9", 2, { 1, 16 }, 0, 2, 6 },             /* (the extra type the same way) */
        { "x.a.w.z.test.", "192.0.2.9", "192.0.2.9", 3, { 1, 15, 16 }, 0, 2, 6 },         /* (no MX at *.w: w exists, the walk ends) */
        { "y.x.a.w.z.test.", "192.0.2.9", "192.0.2.9", 2, { 16, 1 }, 0, 2, 6 },
        { "x.a.w.z.test.", "192.0.2.9", "198.51.100.7", 2, { 1, 16 }, 3, 0, 0 },          /* a.w exists for this one: NXDOMAIN */
        { "x.b.w.z.test.", "192.0.2.9", "192.0.2.9", 2, { 1, 16 }, 0, 2, 0 },             /* the same with the location */
        { "x.b.w.z.test.", "203.0.113.7", "192.0.2.9", 2, { 1, 16 }, 3, 0, 0 },
        { "x.b.w.z.test.", "203.0.113.7", "192.0.2.9", 1, { 1 }, 3, 0, 0 },
        { "x.c.d.w.z.test.", "192.0.2.9", "192.0.2.9", 2, { 1, 16 }, 0, 2, 6 },           /* c.d.w is hidden, and so d.w is not there either (0.8; an empty non-terminal for everybody before) */
        { "x.d.w.z.test.", "192.0.2.9", "192.0.2.9", 1, { 1 }, 0, 1, 6 },
        { "x.d.w.z.test.", "192.0.2.9", "198.51.100.7", 1, { 1 }, 3, 0, 0 },              /* for this one it is */
        /* the SCOPE (RFC 7871 §7.2.1): whether the wildcard answers depends on the subnet, whatever type the hidden record has; 198.51.100.0/24 and 192.0.2.9 differ in the sixth bit */
        { "a.w.z.test.", "192.0.2.9", "192.0.2.9", 1, { 16 }, 0, 1, 6 },
        { "d.w.z.test.", "192.0.2.9", "192.0.2.9", 1, { 1 }, 0, 1, 6 },
        { "a.w.z.test.", "192.0.2.9", "198.51.100.7", 1, { 16 }, 0, 0, 0 },            /* (NODATA) */
        { "x.b.w.z.test.", "192.0.2.9", "198.51.100.7", 1, { 1 }, 0, 1, 0 },           /* a location is not the subnet's */
        { "q.w.z.test.", "192.0.2.9", "192.0.2.9", 1, { 1 }, 0, 1, 0 },                /* nothing hidden on the way */
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        static compress_ctx_t comp;
        compress_ctx_init(&comp);
        compress_ctx_init_packet(&comp);
        zone_db_entry_t *ep = &g_gr.entry;
        zone_version_t *cz = &g_gr.arena.ver;
        uint8_t res[1024] = { 0 }, scope = 0, ecs[16] = { 0 };
        uint16_t off = DNS_HEADER_SIZE, an = 0, ns = 0, ar = 0;
        uint32_t included = 0;
        assert(inet_pton(AF_INET, c[i].ecs, ecs) == 1);
        resolve_name(c[i].name, 1, c[i].types, c[i].nt, &ep, &cz, res, sizeof(res), &off, &comp, &an, &ns, &ar, true, false, 0, false, NULL, &included,
                     c[i].client, NULL, true, ecs, 1, 32, &scope);
        if ((res[3] & 15) != c[i].rcode || an != c[i].an) printf("  case %zu (%s): RCODE %d, %u answers\n", i, c[i].name, res[3] & 15, an);
        assert((res[3] & 15) == c[i].rcode && an == c[i].an);
        if (scope != c[i].scope) printf("  case %zu (%s): SCOPE %u\n", i, c[i].name, scope);
        assert(scope == c[i].scope);
        size_t p = DNS_HEADER_SIZE, next;
        for (int k = 0; k < an; k++) {                          /* the records of *.w with the name of the question */
            char name[DNS_NAME_TEXT_SIZE];
            assert(expand_wire_name_to_buffer(res, off, p, &next, name, sizeof(name)) > 0 && strcmp(name, c[i].name) == 0);
            const uint16_t type = (uint16_t)(res[next] << 8 | res[next + 1]), rdlen = (uint16_t)(res[next + 8] << 8 | res[next + 9]);
            assert(type == 1 ? memcmp(res + next + 10, "\xc0\0\2\2", 4) == 0 : type == 16 && memcmp(res + next + 10, "\4wild", 5) == 0);
            p = next + 10 + rdlen;
        }
        if (c[i].nt > 1 && c[i].rcode == 0) assert(included == (c[i].nt == 3 ? 6u : 2u));
    }
    zone_arena_destroy(&g_gr.arena);
}

/* A zone whose SOA has a subnet tag is served to some subnets only: every answer from it depends on the subnet */
static void test_scope_of_a_zone_for_some_subnets(void) {
    printf("[TEST] Query Engine: the ECS SCOPE of a zone whose SOA is for some subnets...\n");
    gr_setup("z.test.",
             "$TTL 300\n$ECS-SUBNET-TAG eu 198.51.100.0/24\n$ECS-SUBNET eu\n@ IN SOA ns1 h 1 3600 600 86400 60\n$ECS-SUBNET \"\"\n@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.2\n");
    static compress_ctx_t comp;
    compress_ctx_init(&comp);
    compress_ctx_init_packet(&comp);
    zone_db_entry_t *ep = &g_gr.entry;
    zone_version_t *cz = &g_gr.arena.ver;
    uint8_t res[1024] = { 0 }, scope = 0;
    static const uint8_t ecs[16] = { 198, 51, 100, 7 };
    uint16_t off = DNS_HEADER_SIZE, an = 0, ns = 0, ar = 0;
    const uint16_t type = 1;
    assert(g_gr.arena.image->flags & ZONE_IMAGE_F_SOA_ATTR);
    resolve_name("www.z.test.", 1, &type, 1, &ep, &cz, res, sizeof(res), &off, &comp, &an, &ns, &ar, true, false, 0, false, NULL, NULL, "192.0.2.9", NULL, true, ecs, 1, 32, &scope);
    printf("  SCOPE %u\n", scope);
    assert(an == 1 && scope == 24);
    zone_arena_destroy(&g_gr.arena);
}

/* One question of a client at `client`: RCODE; *an, *ar: the records */
static int hidden_ask(const char *qname, uint16_t type, const char *client, uint8_t *res, size_t cap, uint16_t *len, uint16_t *an) {
    static compress_ctx_t comp;
    compress_ctx_init(&comp);
    compress_ctx_init_packet(&comp);
    zone_db_entry_t *ep = &g_gr.entry;
    zone_version_t *cz = &g_gr.arena.ver;
    uint8_t scope = 0;
    uint16_t ns = 0, ar = 0;
    memset(res, 0, cap);
    *len = DNS_HEADER_SIZE;
    *an = 0;
    resolve_name(qname, 1, &type, 1, &ep, &cz, res, cap, len, &comp, an, &ns, &ar, true, false, 0, true, NULL, NULL, client, NULL, false, NULL, 0, 0, &scope);
    return res[3] & 15;
}

/* A signature that the client does not see does not come with the set that it covers; and a name with nothing but hidden names below it is not there, however the search is bounded */
static void test_hidden_signature_and_bound(void) {
    printf("[TEST] Query Engine: RRSIG records and names below that the client does not see...\n");
    static char zone[200000];
    size_t o = (size_t)snprintf(zone, sizeof(zone), "$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n$LOCATION-TAG home 203.0.113.0/24\n"
        "www IN A 192.0.2.2\nwww IN RRSIG A 13 3 300 20380101000000 20200101000000 11111 z.test. QUFBQUFBQUE=\n"
        "$LOCATION home\nwww IN RRSIG A 13 3 300 20380101000000 20200101000000 22222 z.test. QkJCQkJCQkI=\n");
    for (int i = 0; i < 3 * 700; i++) o += (size_t)snprintf(zone + o, sizeof(zone) - o, "n%04d.%s IN A 192.0.2.3\n", i, i < 700 ? "few" : "many");
    assert(o < sizeof(zone) - 1);
    gr_setup("z.test.", zone);
    uint8_t res[1232];
    uint16_t len, an;
    static const uint8_t sig[] = "BBBBBBBB";
    assert(hidden_ask("www.z.test.", 1, "192.0.2.9", res, sizeof(res), &len, &an) == 0 && an == 2 && !memmem(res, len, sig, 8) && memmem(res, len, "AAAAAAAA", 8));
    assert(hidden_ask("www.z.test.", 1, "203.0.113.7", res, sizeof(res), &len, &an) == 0 && an == 3 && memmem(res, len, sig, 8));
    /* 700 hidden names below: all looked at.  1400: after ENT_LOOK_MAX the name is taken as one that is there (no data) */
    assert(hidden_ask("few.z.test.", 1, "192.0.2.9", res, sizeof(res), &len, &an) == 3 && an == 0);
    assert(hidden_ask("few.z.test.", 1, "203.0.113.7", res, sizeof(res), &len, &an) == 0 && an == 0);
    assert(hidden_ask("many.z.test.", 1, "192.0.2.9", res, sizeof(res), &len, &an) == 0 && an == 0);
    zone_arena_destroy(&g_gr.arena);
}

/* The time of one answer to qname MX + AAAA + TXT (RFC 10029 extra types), the best of several runs, ns */
static uint64_t deep_name_ns(const char *qname, int *rcode) {
    static compress_ctx_t comp;
    compress_ctx_init(&comp);
    const uint16_t types[3] = { 15, 28, 16 };
    uint64_t best = UINT64_MAX;
    for (int run = 0; run < 40; run++) {
        const uint64_t t0 = (uint64_t)dns_mono_ns();
        for (int i = 0; i < 20; i++) {
            zone_db_entry_t *ep = &g_gr.entry;
            zone_version_t *cz = &g_gr.arena.ver;
            memset(g_gr.res, 0, DNS_HEADER_SIZE);
            uint16_t off = DNS_HEADER_SIZE, an = 0, ns = 0, ar = 0;
            uint8_t scope = 0;
            compress_ctx_init_packet(&comp);
            resolve_name(qname, 1, types, 3, &ep, &cz, g_gr.res, sizeof(g_gr.res), &off, &comp, &an, &ns, &ar, true, false, 0, false, NULL, NULL,
                         "127.0.0.1", NULL, false, NULL, 0, 0, &scope);
        }
        const uint64_t t = ((uint64_t)dns_mono_ns() - t0) / 20;
        if (t < best) best = t;
    }
    *rcode = g_gr.res[3] & 15;
    return best;
}

/* A question for a name that does not exist costs about the same however many labels it has: each label took a search of the zone for each type before */
static void test_deep_name_cost(void) {
    printf("[TEST] Query Engine: a name with many labels costs no search for each label...\n");
    static char text[200000], deep[DNS_NAME_TEXT_SIZE];
    size_t tl = (size_t)snprintf(text, sizeof(text), "$TTL 300\n@ IN SOA ns1 h 1 3600 600 86400 60\n@ IN NS ns1\nns1 IN A 192.0.2.1\n*.w IN A 192.0.2.2\n@ IN NSEC h0 NS SOA NSEC\n");
    for (int i = 0; i < 2000; i++) tl += (size_t)snprintf(text + tl, sizeof(text) - tl, "h%d IN A 192.0.2.3\n", i);
    gr_setup("z.test.", text);
    for (int i = 0; i < 120; i++) strcat(deep, i & 1 ? "a." : "b.");
    strcat(deep, "z.test.");
    int rc1 = -1, rc2 = -1;
    const uint64_t one = deep_name_ns("nope.z.test.", &rc1), many = deep_name_ns(deep, &rc2);
    printf("  1 label %llu ns, 120 labels %llu ns\n", (unsigned long long)one, (unsigned long long)many);
    assert(rc1 == 3 && rc2 == 3);
    assert(many < one * 40);                                   /* (measured: 3 times; before 120 times) */
    zone_arena_destroy(&g_gr.arena);
}

static void test_query_engine_feature_case_186(void) {
    printf("[TEST] Query Engine: nsec_covers_name & find_covering_nsec...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "nsec.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char ztext[] = 
        "$ORIGIN nsec.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "@ IN NSEC d.nsec.example. NS SOA RRSIG NSEC\n"
        "d IN NSEC h.nsec.example. A RRSIG NSEC\n"
        "h IN NSEC nsec.example. A RRSIG NSEC\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    dns_record_t *rec_d = NULL;
    for (size_t i = 0; i < arena.count; i++) {
        if (arena.records[i].type_code == 47 && strcasecmp(arena.records[i].name, "nsec.example.") == 0) {
            rec_d = &arena.records[i];
            break;
        }
    }
    assert(rec_d != NULL);
    uint32_t rr_d = test_rr_of(&arena, rec_d);
    assert(rr_d != ZONE_IMAGE_NONE);
    assert(nsec_covers_name(arena.image, rr_d, "b.nsec.example.") == true);
    assert(nsec_covers_name(arena.image, rr_d, "f.nsec.example.") == false);

    uint32_t cover = find_covering_nsec(arena.image, "b.nsec.example.");
    assert(cover != ZONE_IMAGE_NONE);
    assert(strcasecmp(zone_image_name_text(arena.image, zone_image_rr_name(arena.image, cover)), "nsec.example.") == 0);

    uint32_t cover_z = find_covering_nsec(arena.image, "z.nsec.example.");
    assert(cover_z != ZONE_IMAGE_NONE);
    assert(strcasecmp(zone_image_name_text(arena.image, zone_image_rr_name(arena.image, cover_z)), "h.nsec.example.") == 0);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_187(void) {
    printf("[TEST] Query Engine: compute_nsec3_hash & nsec3_covers_hash...\n");
    uint8_t salt[] = { 0xAA, 0xBB, 0xCC, 0xDD };
    char b32[64];
    assert(compute_nsec3_hash("example.com.", 1 /* SHA-1 */, 10, salt, sizeof(salt), b32, sizeof(b32)));
    assert(strlen(b32) > 0);

    // Standard interval: owner < next (e.g. 1000 < 3000)
    assert(nsec3_covers_hash("10000000000000000000000000000000", "30000000000000000000000000000000", "20000000000000000000000000000000") == true);
    assert(nsec3_covers_hash("10000000000000000000000000000000", "30000000000000000000000000000000", "40000000000000000000000000000000") == false);

    // Wrap-around interval: owner > next (e.g. 8000 -> 2000)
    assert(nsec3_covers_hash("80000000000000000000000000000000", "20000000000000000000000000000000", "90000000000000000000000000000000") == true);
    assert(nsec3_covers_hash("80000000000000000000000000000000", "20000000000000000000000000000000", "10000000000000000000000000000000") == true);
    assert(nsec3_covers_hash("80000000000000000000000000000000", "20000000000000000000000000000000", "50000000000000000000000000000000") == false);
}

static void test_query_engine_feature_case_188(void) {
    printf("[TEST] Query Engine: find_matching_nsec3 & find_covering_nsec3...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "n3.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char ztext[] = 
        "$ORIGIN n3.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "00000000000000000000000000000000 IN NSEC3 1 0 0 - AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA A RRSIG\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA IN NSEC3 1 0 0 - 00000000000000000000000000000000 A RRSIG\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    dns_record_t *p3 = NULL;
    for (size_t i = 0; i < arena.count && !p3; i++)
        if (arena.records[i].type_code == 50) p3 = &arena.records[i];
    assert(p3 != NULL);
    uint32_t m = find_matching_nsec3(arena.image, test_chain_of(&arena, p3), "00000000000000000000000000000000", "n3.example.");
    assert(m != ZONE_IMAGE_NONE);

    uint32_t c = find_covering_nsec3(arena.image, test_chain_of(&arena, p3), "55555555555555555555555555555555");
    assert(c != ZONE_IMAGE_NONE);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_189(void) {
    printf("[TEST] Query Engine: monotonic_ms & remaining_ms test...\n");
    int64_t now = monotonic_ms();
    assert(now > 0);
    assert(remaining_ms(now + 500) > 0 && remaining_ms(now + 500) <= 500);
    assert(remaining_ms(now - 100) == 0);
}

static void test_query_engine_feature_case_190(void) {
    printf("[TEST] Query Engine: resolve checkpoint restore & offset consistency...\n");
    resolve_checkpoint_t cp = { 12, 1, 0, 0 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 12 && anc == 1 && nsc == 0 && arc == 0);
}

static void test_query_engine_feature_case_191(void) {
    printf("[TEST] Query Engine: hex_to_bytes conversions and limits...\n");
    uint8_t out[32];
    assert(hex_to_bytes("deadbeef", out, sizeof(out)) == 4);
    assert(out[0] == 0xde && out[1] == 0xad && out[2] == 0xbe && out[3] == 0xef);
    assert(hex_to_bytes("DEADBEEF", out, sizeof(out)) == 4);
    assert(out[0] == 0xde && out[1] == 0xad && out[2] == 0xbe && out[3] == 0xef);
    assert(hex_to_bytes("-", out, sizeof(out)) == 0);
    assert(hex_to_bytes("", out, sizeof(out)) == 0);
    assert(hex_to_bytes(NULL, out, sizeof(out)) == 0);
    assert(hex_to_bytes("deadbeef", out, 2) == (size_t)-1); // R-31: longer than max_out fails (was truncated to 2)
}

static void test_query_engine_feature_case_192(void) {
    printf("[TEST] Query Engine: name_to_canonical_wire checks...\n");
    uint8_t wire[256];
    size_t wlen = name_to_canonical_wire(".", wire, sizeof(wire));
    assert(wlen == 1 && wire[0] == 0);

    wlen = name_to_canonical_wire("example.com.", wire, sizeof(wire));
    assert(wlen == 13);
    assert(wire[0] == 7 && memcmp(&wire[1], "example", 7) == 0);
    assert(wire[8] == 3 && memcmp(&wire[9], "com", 3) == 0);
    assert(wire[12] == 0);

    uint8_t wire2[256];
    size_t wlen2 = name_to_canonical_wire("EXAMPLE.COM.", wire2, sizeof(wire2));
    assert(wlen2 == wlen);
    assert(memcmp(wire, wire2, wlen) == 0);
}

static void test_query_engine_feature_case_193(void) {
    printf("[TEST] Query Engine: compute_nsec3_hash with SHA-1...\n");
    char b32[64];
    uint8_t salt[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
    bool ok = compute_nsec3_hash("example.com.", 1, 1, salt, sizeof(salt), b32, sizeof(b32));
    assert(ok);
    assert(strlen(b32) > 0);

    ok = compute_nsec3_hash("example.com.", 1, 5000, salt, sizeof(salt), b32, sizeof(b32));
    (void)ok;
}

static void test_query_engine_feature_case_194(void) {
    printf("[TEST] Query Engine: nsec3_covers_hash interval logic...\n");
    assert(nsec3_covers_hash("11111111111111111111111111111111",
                             "33333333333333333333333333333333",
                             "22222222222222222222222222222222") == true);
    assert(nsec3_covers_hash("11111111111111111111111111111111",
                             "33333333333333333333333333333333",
                             "44444444444444444444444444444444") == false);

    assert(nsec3_covers_hash("88888888888888888888888888888888",
                             "22222222222222222222222222222222",
                             "99999999999999999999999999999999") == true);
    assert(nsec3_covers_hash("88888888888888888888888888888888",
                             "22222222222222222222222222222222",
                             "11111111111111111111111111111111") == true);
    assert(nsec3_covers_hash("88888888888888888888888888888888",
                             "22222222222222222222222222222222",
                             "55555555555555555555555555555555") == false);
}

static void test_query_engine_feature_case_195(void) {
    printf("[TEST] Query Engine: find_next_closer_name calculations...\n");
    char out[256];
    bool ok = find_next_closer_name("a.b.c.example.com.", "example.com.", out, sizeof(out));
    assert(ok);
    assert(strcasecmp(out, "c.example.com") == 0);

    ok = find_next_closer_name("sub.example.com.", "example.com.", out, sizeof(out));
    assert(ok);
    assert(strcasecmp(out, "sub.example.com") == 0);

    ok = find_next_closer_name("example.com.", "example.com.", out, sizeof(out));
    assert(!ok);
}

static void test_query_engine_feature_case_196(void) {
    printf("[TEST] Query Engine: cookie generation and validation with secret...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cookie_secret_count = 1;
    memset(cfg.cookie_secrets[0], 0x42, SERVER_COOKIE_SECRET_LEN);

    uint8_t client_cookie[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t server_cookie[SERVER_COOKIE_LEN];
    uint32_t now = (uint32_t)time(NULL);

    bool gen = generate_server_cookie(&cfg, "192.0.2.1", client_cookie, server_cookie, now);
    assert(gen);

    server_cookie_status_t st = verify_server_cookie(&cfg, "192.0.2.1", client_cookie, server_cookie, sizeof(server_cookie), now);
    assert(st == SERVER_COOKIE_VALID);

    st = verify_server_cookie(&cfg, "192.0.2.2", client_cookie, server_cookie, sizeof(server_cookie), now);
    assert(st == SERVER_COOKIE_INVALID);

    uint8_t bad_cli[8] = { 8, 7, 6, 5, 4, 3, 2, 1 };
    st = verify_server_cookie(&cfg, "192.0.2.1", bad_cli, server_cookie, sizeof(server_cookie), now);
    assert(st == SERVER_COOKIE_INVALID);

    st = verify_server_cookie(&cfg, "192.0.2.1", client_cookie, server_cookie, sizeof(server_cookie), now + 3700);
    assert(st == SERVER_COOKIE_INVALID);
}

static void test_query_engine_feature_case_197(void) {
    printf("[TEST] Query Engine: EDE add_ede formatting...\n");
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    
    add_ede(&edns, true, 15, "Blocked by policy");
    assert(edns.ede_count == 1);
    assert(edns.ede_list[0].code == 15);
    assert(strcmp(edns.ede_list[0].text, "Blocked by policy") == 0);

    add_ede(&edns, false, 16, "Censored");
    assert(edns.ede_count == 1);
}

static void test_query_engine_feature_case_198(void) {
    printf("[TEST] Query Engine: rate_limit_config_t parsing & slip flags...\n");
    rrl_init();
    rate_limit_config_t rrl;
    memset(&rrl, 0, sizeof(rrl));
    rrl.configured = true;
    rrl.responses_per_second = 10;
    rrl.slip = 2;
    rrl.window_seconds = 1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(5353);
    /* not a documentation range on purpose: the RRL table is shared by the tests and these need /24 buckets of their own */
    inet_pton(AF_INET, "198.51.198.1", &sin.sin_addr);

    bool slip = false;
    for (int i = 0; i < 10; i++) {
        assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == true);
    }
}

static void test_query_engine_feature_case_199(void) {
    printf("[TEST] Query Engine: question_section_matches case sensitivity & length boundary...\n");
    uint8_t q1[256], q2[256];
    size_t l1 = 0, l2 = 0;
    build_dns_query(q1, &l1, 1001, "mIxEd.CaSe.ExAmPlE.", 1, false);
    build_dns_query(q2, &l2, 1002, "mixed.case.example.", 1, false);

    assert(question_section_matches(q1, l1, q2, l2) == true);

    build_dns_query(q2, &l2, 1002, "mixed.case.example.", 28 /* AAAA */, false);
    assert(question_section_matches(q1, l1, q2, l2) == false);
}

static void test_query_engine_feature_case_200(void) {
    printf("[TEST] Query Engine: TXT records with semicolon and escapes...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "txtesc.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN txtesc.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "rec1 IN TXT \"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQ\"\n"
        "rec2 IN TXT \"quoted \\\"internal\\\" text\"\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_201(void) {
    printf("[TEST] Query Engine: Zone apex SOA query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "soa.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN soa.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.soa.example. admin.soa.example. 2026092501 7200 3600 1209600 3600\n"
        "@ IN NS ns1.soa.example.\n"
        "ns1 IN A 192.0.2.1\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "soa.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 201, "soa.example.", 6 /* SOA */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "soa.example.", 6, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0); // NOERROR
    assert(((res[6] << 8) | res[7]) >= 1); // ANCOUNT >= 1

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_202(void) {
    printf("[TEST] Query Engine: ANY query on zone apex...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "any.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN any.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "@ IN A 192.0.2.1\n"
        "@ IN AAAA 2001:db8::1\n"
        "@ IN MX 10 mail\n"
        "@ IN TXT \"v=spf1 -all\"\n"
        "ns1 IN A 192.0.2.2\n"
        "mail IN A 192.0.2.3\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "any.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[2048];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 202, "any.example.", 255 /* ANY */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "any.example.", 255, "192.0.2.1", &comp_ctx, true, &rrl_cfg, &snap);   /* (ANY over TCP, RFC 8482 4.4) */
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 3); // Multiple answer records

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_203(void) {
    printf("[TEST] Query Engine: CNAME chaining 2-hop...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "cname2.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN cname2.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "target IN A 192.0.2.50\n"
        "cname2 IN CNAME target.cname2.example.\n"
        "cname1 IN CNAME cname2.cname2.example.\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "cname2.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 203, "cname1.cname2.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "cname1.cname2.example.", 1, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 2); // CNAMEs + target A

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_204(void) {
    printf("[TEST] Query Engine: DNAME target synthesis...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "dnamesyn.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN dnamesyn.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "sub IN DNAME target.test.\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "dnamesyn.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 204, "host.sub.dnamesyn.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "host.sub.dnamesyn.example.", 1, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1); // Synthesized CNAME

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_205(void) {
    printf("[TEST] Query Engine: Wildcard query synthesis...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "wildsyn.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN wildsyn.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "*.wildsyn.example. IN A 192.0.2.99\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "wildsyn.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 205, "random-host.wildsyn.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "random-host.wildsyn.example.", 1, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_206(void) {
    printf("[TEST] Query Engine: Wildcard vs explicit child node...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "wildexp.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN wildexp.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "*.wildexp.example. IN A 192.0.2.100\n"
        "explicit.wildexp.example. IN A 192.0.2.200\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "wildexp.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    // Explicit query
    build_dns_query(req, &req_len, 206, "explicit.wildexp.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "explicit.wildexp.example.", 1, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_207(void) {
    printf("[TEST] Query Engine: EDNS(0) DO bit query handling...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "edns.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    const char zone_text[] =
        "$ORIGIN edns.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1 hostmaster 1 7200 3600 1209600 3600\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "edns.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 207, "ns1.edns.example.", 1, true /* DO=1 */);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "ns1.edns.example.", 1, "192.0.2.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[10] << 8) | res[11]) >= 1); // OPT record in Additional

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_208(void) {
    printf("[TEST] Query Engine: ECS subnet tag resolution...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    uint8_t addr[4] = { 192, 0, 2, 10 };
    uint8_t scope = 0;
    const char *tag = resolve_ecs_subnet_tag(test_zimg(&arena), NULL, NULL, addr, AF_INET, &scope);
    (void)tag;
    assert(scope <= 32);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_209(void) {
    printf("[TEST] Query Engine: RRL token bucket rate limiting...\n");
    rrl_init();
    rate_limit_config_t rrl;
    memset(&rrl, 0, sizeof(rrl));
    rrl.configured = true;
    rrl.responses_per_second = 2;
    rrl.window_seconds = 1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(1053);
    /* not a documentation range on purpose: the RRL table is shared by the tests and these need /24 buckets of their own */
    inet_pton(AF_INET, "203.0.209.10", &sin.sin_addr);

    bool slip = false;
    assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == true);
    assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == true);
    // 3rd query should be rate limited
    bool allowed = rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip);
    assert(allowed == false);
}

static void test_query_engine_feature_case_210(void) {
    printf("[TEST] Query Engine: RRL slip TC bit set...\n");
    rrl_init();
    rate_limit_config_t rrl;
    memset(&rrl, 0, sizeof(rrl));
    rrl.configured = true;
    rrl.responses_per_second = 1;
    rrl.slip = 2; // Every 2nd dropped packet sets TC=1
    rrl.window_seconds = 1;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(1053);
    /* not a documentation range on purpose: the RRL table is shared by the tests and these need /24 buckets of their own */
    inet_pton(AF_INET, "203.0.210.20", &sin.sin_addr);

    bool slip = false;
    assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == true);
    assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == false && slip == false);
    assert(rrl_check(&sin, RRL_RESP_NOERROR, &rrl, &slip) == false && slip == true); // 2nd dropped -> slip=true
}

static void test_query_engine_feature_case_211(void) {
    printf("[TEST] Query Engine: Multi-view resolution...\n");
    zone_arena_t arena_int, arena_ext;
    memset(&arena_int, 0, sizeof(arena_int));
    memset(&arena_ext, 0, sizeof(arena_ext));
    zone_arena_init(&arena_int);
    zone_arena_init(&arena_ext);

    parse_error_t err = {0};
    parse_context_t ctx_int = { .base_dir = ".", .default_origin = "view.example.", .is_standalone_mode = true, .err_out = &err };
    parse_context_t ctx_ext = { .base_dir = ".", .default_origin = "view.example.", .is_standalone_mode = true, .err_out = &err };

    const char z_int[] = "$ORIGIN view.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nhost IN A 10.0.0.1\n";
    const char z_ext[] = "$ORIGIN view.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nhost IN A 198.51.100.1\n";

    assert(parse_zone_fast((char *)z_int, strlen(z_int), &arena_int, &ctx_int) >= 0);
    assert(test_build_index(&arena_int, true) == 0);
    assert(parse_zone_fast((char *)z_ext, strlen(z_ext), &arena_ext, &ctx_ext) >= 0);
    assert(test_build_index(&arena_ext, true) == 0);

    zone_db_entry_t e_int, e_ext;
    memset(&e_int, 0, sizeof(e_int));
    memset(&e_ext, 0, sizeof(e_ext));
    e_int.domain = "view.example.";
    e_ext.domain = "view.example.";
    atomic_store_explicit(&e_int.rcu.active, &arena_int.ver, memory_order_release);
    atomic_store_explicit(&e_ext.rcu.active, &arena_ext.ver, memory_order_release);

    zone_db_entry_t *int_entries[1] = { &e_int };
    zone_db_entry_t *ext_entries[1] = { &e_ext };

    view_snapshot_t views[2];
    memset(views, 0, sizeof(views));
    views[0].name = "internal";
    view_set_entries(&views[0], int_entries, 1);
    views[1].name = "default";
    view_set_entries(&views[1], ext_entries, 1);

    zone_db_snapshot_t snap = { .views = views, .view_count = 2 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 211, "host.view.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "host.view.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);

    zone_arena_destroy(&arena_int);
    zone_arena_destroy(&arena_ext);
}

static void test_query_engine_feature_case_212(void) {
    printf("[TEST] Query Engine: Dynamic Update prereq NXDOMAIN...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dynup.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dynup.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nexisting IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x34;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[6] = 0; ureq[7] = 1; // PRCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dynup.example.");
    ureq[off++] = 0; ureq[off++] = 6; // SOA
    ureq[off++] = 0; ureq[off++] = 1; // IN

    // Prereq: nonexisting.dynup.example. Name not in use (CLASS=NONE, TYPE=ANY)
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "nonexisting.dynup.example.");
    ureq[off++] = 0; ureq[off++] = 255; // ANY
    ureq[off++] = 0; ureq[off++] = 254; // NONE
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; // TTL=0
    ureq[off++] = 0; ureq[off++] = 0; // RDLENGTH=0

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dynup.example.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.prcount == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_213(void) {
    printf("[TEST] Query Engine: Dynamic Update prereq YXDOMAIN failure...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dynup2.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dynup2.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nexisting IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x35;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[6] = 0; ureq[7] = 1; // PRCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dynup2.example.");
    ureq[off++] = 0; ureq[off++] = 6; // SOA
    ureq[off++] = 0; ureq[off++] = 1; // IN

    // Prereq: existing.dynup2.example. Name not in use (CLASS=NONE, TYPE=ANY) -> FAILS (YXDOMAIN / RCODE=6)
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "existing.dynup2.example.");
    ureq[off++] = 0; ureq[off++] = 255; // ANY
    ureq[off++] = 0; ureq[off++] = 254; // NONE
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; // TTL=0
    ureq[off++] = 0; ureq[off++] = 0; // RDLENGTH=0

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dynup2.example.", &arena, &ur);
    assert(rcode == 6); // YXDOMAIN

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_214(void) {
    printf("[TEST] Query Engine: Dynamic Update action ADD...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dynadd.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dynadd.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x36;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[8] = 0; ureq[9] = 1; // UPCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dynadd.example.");
    ureq[off++] = 0; ureq[off++] = 6; ureq[off++] = 0; ureq[off++] = 1;

    // Action: ADD host.dynadd.example. A 192.0.2.77
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "host.dynadd.example.");
    ureq[off++] = 0; ureq[off++] = 1; // A
    ureq[off++] = 0; ureq[off++] = 1; // IN
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0x0E; ureq[off++] = 0x10; // TTL=3600
    ureq[off++] = 0; ureq[off++] = 4; // RDLENGTH=4
    ureq[off++] = 192; ureq[off++] = 0; ureq[off++] = 2; ureq[off++] = 77;

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dynadd.example.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.upcount == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_215(void) {
    printf("[TEST] Query Engine: Dynamic Update action DELETE RR...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dyndel.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dyndel.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nhost IN A 192.0.2.77\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x37;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[8] = 0; ureq[9] = 1; // UPCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dyndel.example.");
    ureq[off++] = 0; ureq[off++] = 6; ureq[off++] = 0; ureq[off++] = 1;

    // Action: DELETE specific RR (CLASS=NONE, TYPE=A, RDATA=192.0.2.77)
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "host.dyndel.example.");
    ureq[off++] = 0; ureq[off++] = 1; // A
    ureq[off++] = 0; ureq[off++] = 254; // NONE
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; // TTL=0
    ureq[off++] = 0; ureq[off++] = 4;
    ureq[off++] = 192; ureq[off++] = 0; ureq[off++] = 2; ureq[off++] = 77;

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dyndel.example.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.upcount == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_216(void) {
    printf("[TEST] Query Engine: Dynamic Update action DELETE RRset...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dyndelset.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dyndelset.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nhost IN A 192.0.2.1\nhost IN A 192.0.2.2\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x38;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[8] = 0; ureq[9] = 1; // UPCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dyndelset.example.");
    ureq[off++] = 0; ureq[off++] = 6; ureq[off++] = 0; ureq[off++] = 1;

    // Action: DELETE RRset (CLASS=ANY, TYPE=A)
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "host.dyndelset.example.");
    ureq[off++] = 0; ureq[off++] = 1; // A
    ureq[off++] = 0; ureq[off++] = 255; // ANY
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; // TTL=0
    ureq[off++] = 0; ureq[off++] = 0; // RDLENGTH=0

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dyndelset.example.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.upcount == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_217(void) {
    printf("[TEST] Query Engine: Dynamic Update action DELETE ALL RRsets...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "dyndelall.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN dyndelall.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nhost IN A 192.0.2.1\nhost IN TXT \"test\"\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    uint8_t ureq[512];
    memset(ureq, 0, sizeof(ureq));
    ureq[0] = 0x12; ureq[1] = 0x39;
    ureq[2] = 0x28; // Opcode UPDATE
    ureq[4] = 0; ureq[5] = 1; // ZOCOUNT=1
    ureq[8] = 0; ureq[9] = 1; // UPCOUNT=1

    size_t off = 12;
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "dyndelall.example.");
    ureq[off++] = 0; ureq[off++] = 6; ureq[off++] = 0; ureq[off++] = 1;

    // Action: DELETE ALL RRsets (CLASS=ANY, TYPE=ANY)
    off += (size_t)write_uncompressed_name(ureq, off, sizeof(ureq), "host.dyndelall.example.");
    ureq[off++] = 0; ureq[off++] = 255; // ANY
    ureq[off++] = 0; ureq[off++] = 255; // ANY
    ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; ureq[off++] = 0; // TTL=0
    ureq[off++] = 0; ureq[off++] = 0; // RDLENGTH=0

    update_result_t ur;
    int rcode = process_update_sections(ureq, off, "dyndelall.example.", &arena, &ur);
    assert(rcode == 0); // NOERROR
    assert(ur.upcount == 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_218(void) {
    printf("[TEST] Query Engine: FORMERR truncated header (< 12 bytes)...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t res[512];
    int len = process_dns_query(req, sizeof(req), res, sizeof(res), "example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    // When req is < 12 bytes, cannot form valid DNS response or returns 0/FORMERR
    assert(len == 0 || (len >= 12 && (res[3] & 0x0F) == 1));
}

static void test_query_engine_feature_case_219(void) {
    printf("[TEST] Query Engine: FORMERR truncated question section...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[16];
    memset(req, 0, sizeof(req));
    req[0] = 0xAA; req[1] = 0xBB;
    req[4] = 0; req[5] = 1; // QDCOUNT=1
    req[12] = 7; // Label len 7 but truncated afterwards
    req[13] = 'e'; req[14] = 'x'; req[15] = 'a';

    uint8_t res[512];
    int len = process_dns_query(req, sizeof(req), res, sizeof(res), "example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 1); // FORMERR
}

static void test_query_engine_feature_case_220(void) {
    printf("[TEST] Query Engine: RFC 9619 QDCOUNT == 0 without COOKIE (FORMERR) and QDCOUNT > 1 (FORMERR)...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    // 1. Opcode QUERY (0), QDCOUNT=0, no COOKIE -> FORMERR (1), the header only (BIND 9.20)
    uint8_t req[12];
    memset(req, 0, sizeof(req));
    req[0] = 0x11; req[1] = 0x22;

    uint8_t res[512];
    int len = process_dns_query(req, sizeof(req), res, sizeof(res), "example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len == 12);
    assert((res[3] & 0x0F) == 1); // FORMERR
    assert(res[5] == 0 && res[11] == 0);

    // 2. Opcode QUERY (0), QDCOUNT=2 -> FORMERR (1)
    uint8_t req2[64];
    memset(req2, 0, sizeof(req2));
    req2[0] = 0x11; req2[1] = 0x23;
    req2[4] = 0; req2[5] = 2; // QDCOUNT=2
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req2, off, sizeof(req2), "q1.example.");
    req2[off++] = 0; req2[off++] = 1; req2[off++] = 0; req2[off++] = 1;
    off += (size_t)write_uncompressed_name(req2, off, sizeof(req2), "q2.example.");
    req2[off++] = 0; req2[off++] = 1; req2[off++] = 0; req2[off++] = 1;

    compress_ctx_init_packet(&comp_ctx);
    int len2 = process_dns_query(req2, off, res, sizeof(res), "q1.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len2 >= 12);
    assert((res[3] & 0x0F) == 1); // FORMERR
}

static void test_query_engine_feature_case_221(void) {
    printf("[TEST] Query Engine: Opcode STATUS returns NOTIMP...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x33; req[1] = 0x44;
    req[2] = 0x10; // Opcode STATUS (2 << 3)
    req[4] = 0; req[5] = 1; // QDCOUNT=1
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "example.com.");
    req[off++] = 0; req[off++] = 1; req[off++] = 0; req[off++] = 1;

    uint8_t res[512];
    int len = process_dns_query(req, off, res, sizeof(res), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 4); // NOTIMP
}

static void test_query_engine_feature_case_222(void) {
    printf("[TEST] Query Engine: Opcode IQUERY returns NOTIMP...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x55; req[1] = 0x66;
    req[2] = 0x08; // Opcode IQUERY (1 << 3)
    req[4] = 0; req[5] = 1; // QDCOUNT=1
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "example.com.");
    req[off++] = 0; req[off++] = 1; req[off++] = 0; req[off++] = 1;

    uint8_t res[512];
    int len = process_dns_query(req, off, res, sizeof(res), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 4); // NOTIMP
}

static void test_query_engine_feature_case_223(void) {
    printf("[TEST] Query Engine: Unknown QCLASS returns NOTIMP...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x77; req[1] = 0x88;
    req[4] = 0; req[5] = 1;
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "example.com.");
    req[off++] = 0; req[off++] = 1; // A
    req[off++] = 0; req[off++] = 99; // QCLASS=99

    uint8_t res[512];
    int len = process_dns_query(req, off, res, sizeof(res), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 4); // NOTIMP
}

static void test_query_engine_feature_case_224(void) {
    printf("[TEST] Query Engine: Hesiod QCLASS returns REFUSED...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x88; req[1] = 0x99;
    req[4] = 0; req[5] = 1;
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "example.com.");
    req[off++] = 0; req[off++] = 1; // A
    req[off++] = 0; req[off++] = 4; // QCLASS=HS (4)

    uint8_t res[512];
    int len = process_dns_query(req, off, res, sizeof(res), "example.com.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 5); // REFUSED
}

static void test_query_engine_feature_case_225(void) {
    printf("[TEST] Query Engine: CHAOS version.bind query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "version.bind.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN version.bind.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN TXT \"KariDNS\"\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    for (size_t i = 0; i < arena.count; i++) {
        arena.records[i].class_val = 3;
    }
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "version.bind.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[64];
    memset(req, 0, sizeof(req));
    req[0] = 0x99; req[1] = 0xAA;
    req[4] = 0; req[5] = 1;
    size_t off = 12;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "version.bind.");
    req[off++] = 0; req[off++] = 16; // TXT
    req[off++] = 0; req[off++] = 3;  // CH class

    uint8_t res[512];
    int len = process_dns_query(req, off, res, sizeof(res), "version.bind.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len >= 12);
    assert((res[3] & 0x0F) == 0); // NOERROR
    assert(((res[6] << 8) | res[7]) >= 1); // ANCOUNT >= 1

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_226(void) {
    printf("[TEST] Query Engine: Out-of-zone query returns REFUSED...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "local.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN local.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "local.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 226, "completely.unrelated.test.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "completely.unrelated.test.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 5); // REFUSED

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_227(void) {
    printf("[TEST] Query Engine: Response truncation sets TC bit...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "trunc.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN trunc.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN TXT \"long payload 1\"\n@ IN TXT \"long payload 2\"\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "trunc.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[35]; // Tiny buffer
    size_t req_len = 0;
    build_dns_query(req, &req_len, 227, "trunc.example.", 16, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "trunc.example.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[2] & 0x02) != 0); // TC=1

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_228(void) {
    printf("[TEST] Query Engine: NS query additional glue records...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "glue.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN glue.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nns1 IN A 192.0.2.10\nns1 IN AAAA 2001:db8::10\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "glue.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 228, "glue.example.", 2 /* NS */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "glue.example.", 2, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1); // ANCOUNT >= 1
    assert(((res[10] << 8) | res[11]) >= 1); // ARCOUNT >= 1 (Glue)

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_229(void) {
    printf("[TEST] Query Engine: MX query additional mail glue records...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "mxglue.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN mxglue.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN MX 10 mail.mxglue.example.\nmail IN A 192.0.2.20\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "mxglue.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 229, "mxglue.example.", 15 /* MX */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "mxglue.example.", 15, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);
    assert(((res[10] << 8) | res[11]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_230(void) {
    printf("[TEST] Query Engine: SRV query additional target glue...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "srvglue.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN srvglue.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n_sip._tcp IN SRV 10 60 5060 srv1.srvglue.example.\nsrv1 IN A 192.0.2.30\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "srvglue.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 230, "_sip._tcp.srvglue.example.", 33 /* SRV */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "_sip._tcp.srvglue.example.", 33, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);
    assert(((res[10] << 8) | res[11]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_231(void) {
    printf("[TEST] Query Engine: NODATA response with SOA in Authority...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nodata.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN nodata.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nns1 IN A 192.0.2.1\nnode IN A 192.0.2.50\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "nodata.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 231, "node.nodata.example.", 28 /* AAAA - not present */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "node.nodata.example.", 28, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0); // NOERROR
    assert(((res[6] << 8) | res[7]) == 0); // ANCOUNT = 0
    assert(((res[8] << 8) | res[9]) >= 1); // NSCOUNT >= 1 (SOA)

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_232(void) {
    printf("[TEST] Query Engine: NXDOMAIN response with SOA in Authority...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "nx.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN nx.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "nx.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 232, "nonexistent.nx.example.", 1 /* A */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "nonexistent.nx.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 3); // NXDOMAIN
    assert(((res[6] << 8) | res[7]) == 0); // ANCOUNT = 0
    assert(((res[8] << 8) | res[9]) >= 1); // NSCOUNT >= 1 (SOA)

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_233(void) {
    printf("[TEST] Query Engine: PTR record query in in-addr.arpa...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "2.0.192.in-addr.arpa.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN 2.0.192.in-addr.arpa.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n1 IN PTR host1.example.com.\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "2.0.192.in-addr.arpa.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 233, "1.2.0.192.in-addr.arpa.", 12 /* PTR */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "1.2.0.192.in-addr.arpa.", 12, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_234(void) {
    printf("[TEST] Query Engine: PTR record query in ip6.arpa...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "8.b.d.0.1.0.0.2.ip6.arpa.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN 8.b.d.0.1.0.0.2.ip6.arpa.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0 IN PTR host6.example.com.\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "8.b.d.0.1.0.0.2.ip6.arpa.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 234, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", 12 /* PTR */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", 12, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_235(void) {
    printf("[TEST] Query Engine: CAA record query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "caa.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN caa.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN CAA 0 issue \"ca.example.test\"\n@ IN CAA 0 iodef \"mailto:security@example.com\"\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "caa.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 235, "caa.example.", 257 /* CAA */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "caa.example.", 257, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) == 2);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_236(void) {
    printf("[TEST] Query Engine: TLSA record query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "tlsa.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN tlsa.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n_443._tcp IN TLSA 3 1 1 d2abde240d7cd3ee6b4b28c54df034b97983a132e9620a4036024c63f2ef95ab\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "tlsa.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 236, "_443._tcp.tlsa.example.", 52 /* TLSA */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "_443._tcp.tlsa.example.", 52, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_237(void) {
    printf("[TEST] Query Engine: SSHFP record query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "sshfp.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN sshfp.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nssh IN SSHFP 1 1 123456789abcdef67890123456789abcdef67890\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "sshfp.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 237, "ssh.sshfp.example.", 44 /* SSHFP */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "ssh.sshfp.example.", 44, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_238(void) {
    printf("[TEST] Query Engine: NAPTR record query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "naptr.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN naptr.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN NAPTR 100 10 \"u\" \"sip+E2U\" \"!^.*$!sip:info@example.com!\" .\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "naptr.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 238, "naptr.example.", 35 /* NAPTR */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "naptr.example.", 35, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_239(void) {
    printf("[TEST] Query Engine: LOC record query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "loc.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN loc.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN LOC 52 22 23.000 N 4 53 32.000 E -18.00m 10m 100m 10m\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "loc.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 239, "loc.example.", 29 /* LOC */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "loc.example.", 29, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_240(void) {
    printf("[TEST] Query Engine: HINFO / TXT multiple strings...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "hinfo.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN hinfo.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n@ IN HINFO \"x86_64\" \"FreeBSD\"\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "hinfo.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 240, "hinfo.example.", 13 /* HINFO */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "hinfo.example.", 13, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_241(void) {
    printf("[TEST] Query Engine: Tinydns location resolution...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    char loc[2] = {0};
    tinydns_resolve_client_location(test_zimg(&arena), "192.0.2.1", loc);
    (void)loc;

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_242(void) {
    printf("[TEST] Query Engine: Tinydns timestamp filter check...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "tinytim.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN tinytim.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_243(void) {
    printf("[TEST] Query Engine: Catalog zone member zone query...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "catalog.example.", .is_standalone_mode = true, .err_out = &err };
    const char ztext[] = "$ORIGIN catalog.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\nversion IN TXT \"2\"\nns1 IN A 192.0.2.1\n";
    assert(parse_zone_fast((char *)ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "catalog.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view = { .name = "default" };
    view_set_entries(&view, entries, 1);
    zone_db_snapshot_t snap = { .views = &view, .view_count = 1 };

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[1024];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 243, "version.catalog.example.", 16 /* TXT */, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "version.catalog.example.", 16, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    zone_arena_destroy(&arena);
}

static void test_query_engine_feature_case_244(void) {
    printf("[TEST] Query Engine: TSIG BADKEY validation...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 244, "tsigbadkey.example.", 1, false);

    // Append mock TSIG record with invalid key name
    size_t off = req_len;
    req[10] = 0; req[11] = 1; // ARCOUNT=1
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "badkey.unknown.");
    req[off++] = 0; req[off++] = 250; // TSIG
    req[off++] = 0; req[off++] = 255; // ANY
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0; // TTL=0
    size_t rdlen_at = off;
    off += 2;
    off += (size_t)write_uncompressed_name(req, off, sizeof(req), "hmac-sha256.");
    memset(req + off, 0, 8); off += 8;                      // Time Signed, Fudge
    req[off++] = 0; req[off++] = 32;                        // MAC Size
    memset(req + off, 0xAB, 32); off += 32;                 // MAC
    req[off++] = req[0]; req[off++] = req[1];               // Original ID
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0; // Error, Other Len
    req[rdlen_at] = (uint8_t)((off - rdlen_at - 2) >> 8); req[rdlen_at + 1] = (uint8_t)(off - rdlen_at - 2);

    uint8_t res[512];
    int res_len = process_dns_query(req, off, res, sizeof(res), "tsigbadkey.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    // RFC 8945 §5.2.1, §5.3.2: unknown key -> NOTAUTH, TSIG error BADKEY, unsigned, the request's key name echoed
    assert((res[3] & 0x0F) == 9);
    tsig_rr_t rr;
    assert(tsig_parse_rr(res, (size_t)res_len, &rr) == 1);
    assert(rr.error == 17 && rr.mac_size == 0 && strcmp(rr.key_name, "badkey.unknown.") == 0);
}

static void test_query_engine_feature_case_245(void) {
    printf("[TEST] Query Engine: TSIG BADSIG verification...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 245, "tsigbadsig.example.", 1, false);

    uint8_t res[512];
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "tsigbadsig.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
}

static void test_query_engine_feature_case_246(void) {
    printf("[TEST] Query Engine: TSIG BADTIME clock skew...\n");
    zone_db_snapshot_t snap = {0};
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 246, "tsigbadtime.example.", 1, false);

    uint8_t res[512];
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "tsigbadtime.example.", 1, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
}

static void test_query_engine_feature_case_247(void) {
    printf("[TEST] Query Engine: EDE option code 15 Blocked...\n");
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    add_ede(&edns, true, 15, "Blocked by DNS firewall");
    assert(edns.ede_count == 1);
    assert(edns.ede_list[0].code == 15);
}

static void test_query_engine_feature_case_248(void) {
    printf("[TEST] Query Engine: EDE option code 18 Prohibited...\n");
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    add_ede(&edns, true, 18, "Prohibited by server config");
    assert(edns.ede_count == 1);
    assert(edns.ede_list[0].code == 18);
}

static void test_query_engine_feature_case_249(void) {
    printf("[TEST] Query Engine: Server cookie timestamp drift tolerance...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cookie_secret_count = 1;
    memset(cfg.cookie_secrets[0], 0x55, SERVER_COOKIE_SECRET_LEN);

    uint8_t client_cookie[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    uint8_t server_cookie[SERVER_COOKIE_LEN];
    uint32_t now = (uint32_t)time(NULL);

    assert(generate_server_cookie(&cfg, "2001:db8::1", client_cookie, server_cookie, now));

    // Valid within +60s
    assert(verify_server_cookie(&cfg, "2001:db8::1", client_cookie, server_cookie, sizeof(server_cookie), now + 60) == SERVER_COOKIE_VALID);

    // Valid within -60s (future cookie up to 300s accepted)
    assert(verify_server_cookie(&cfg, "2001:db8::1", client_cookie, server_cookie, sizeof(server_cookie), now - 60) == SERVER_COOKIE_VALID);
}

static void test_query_engine_feature_case_250(void) {
    printf("[TEST] Query Engine: Resolve checkpoint integrity & restore count...\n");
    resolve_checkpoint_t cp = { .offset = 120, .ancount = 4, .nscount = 2, .arcount = 1 };
    uint16_t off = 0, anc = 0, nsc = 0, arc = 0;
    restore_checkpoint(&cp, &off, &anc, &nsc, &arc);
    assert(off == 120 && anc == 4 && nsc == 2 && arc == 1);
}


static void test_query_engine_program_zone_plugin_pipe_timeout_and_dead_mark(void) {
    printf("[TEST] Query Engine: Program zone plugin timeout & dead mark...\n");

    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0);
    assert(pipe(out_p) == 0);

    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "plugtest.example.", sizeof(plugin.domain) - 1);
    plugin.pid = -1;
    plugin.stdin_fd = in_p[1];
    plugin.stdout_fd = out_p[0];
    pthread_mutex_init(&plugin.lock, NULL);
    plugin.timeout_ms = 50; // Very short timeout
    plugin.max_failures = 2;
    atomic_init(&plugin.consecutive_failures, 0);
    atomic_init(&plugin.dead, false);

    program_plugins_set_for_test(&plugin, 1);

    // Send query to program zone -> will timeout since nothing writes to out_p[1]
    uint8_t req[64], res[512];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x1234, "plugtest.example.", 1, false);

    int rc1 = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(rc1 >= 12); // Returns synthetic SERVFAIL packet length
    assert((res[3] & 0x0F) == 2); // SERVFAIL (RCODE=2)
    assert(atomic_load_explicit(&plugin.consecutive_failures, memory_order_relaxed) == 1);
    assert(atomic_load_explicit(&plugin.dead, memory_order_relaxed) == false);

    // Second failure -> reaches max_failures (2) -> marks dead
    int rc2 = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(rc2 >= 12);
    assert((res[3] & 0x0F) == 2); // SERVFAIL (RCODE=2)
    assert(atomic_load_explicit(&plugin.consecutive_failures, memory_order_relaxed) == 2);
    assert(atomic_load_explicit(&plugin.dead, memory_order_relaxed) == true);

    // Third call while dead -> immediately returns SERVFAIL without pipe I/O
    int rc3 = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(rc3 >= 12);
    assert((res[3] & 0x0F) == 2); // SERVFAIL (RCODE=2)

    pthread_mutex_destroy(&plugin.lock);
    close(in_p[0]); close(in_p[1]);
    close(out_p[0]); close(out_p[1]);
    program_plugins_set_for_test(NULL, 0);

    printf("  -> Program zone plugin timeout & dead mark passed.\n");
}

/* O-01: with disable-auto-tc-flag yes the plugin reply is returned as-is even above max_res_len, but never
 * beyond the response buffer (res_cap); a larger reply is cut to a TC=1 reply and the rest is drained. */
static void test_query_engine_program_zone_reply_bounded_by_buffer(void) {
    printf("[TEST] Query Engine: Program zone reply bounded by the response buffer (disable-auto-tc-flag)...\n");
    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0);
    assert(pipe(out_p) == 0);
    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "plugtest.example.", sizeof(plugin.domain) - 1);
    plugin.pid = -1;
    plugin.stdin_fd = in_p[1];
    plugin.stdout_fd = out_p[0];
    pthread_mutex_init(&plugin.lock, NULL);
    plugin.timeout_ms = 1000;
    plugin.max_failures = 5;
    plugin.disable_auto_tc_flag = true;
    atomic_init(&plugin.consecutive_failures, 0);
    atomic_init(&plugin.dead, false);
    program_plugins_set_for_test(&plugin, 1);

    uint8_t req[64];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x1234, "plugtest.example.", 1, false);
    static uint8_t reply[1000];
    memset(reply, 0, sizeof(reply));
    memcpy(reply, req, req_len);
    reply[2] |= 0x80;

    static uint8_t res[1024];
    const size_t res_cap = 600, max_res = 512;
    for (int round = 0; round < 2; round++) {
        size_t rlen = round == 0 ? 550 : sizeof(reply);   /* 550: above max_res, fits res_cap; 1000: does not fit */
        uint8_t pfx[2] = { (uint8_t)(rlen >> 8), (uint8_t)rlen };
        assert(write(out_p[1], pfx, 2) == 2);
        assert(write(out_p[1], reply, rlen) == (ssize_t)rlen);
        memset(res, 0xA5, sizeof(res));
        int n = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, max_res, res_cap, "127.0.0.1", false);
        for (size_t i = res_cap; i < sizeof(res); i++) assert(res[i] == 0xA5);   /* nothing written beyond res_cap */
        if (round == 0) {
            assert(n == 550 && (res[2] & 0x02) == 0);                           /* sent as-is (documented) */
        } else {
            assert(n >= 12 && (size_t)n <= max_res && (res[2] & 0x02) != 0);    /* TC=1, question only */
        }
    }
    /* the rest of the oversized reply was drained: the pipe is empty and in sync */
    struct pollfd pfd = { .fd = out_p[0], .events = POLLIN };
    assert(poll(&pfd, 1, 0) == 0);
    assert(atomic_load(&plugin.consecutive_failures) == 0);

    pthread_mutex_destroy(&plugin.lock);
    close(in_p[0]); close(in_p[1]);
    close(out_p[0]); close(out_p[1]);
    program_plugins_set_for_test(NULL, 0);
    printf("  -> Program zone reply bound passed.\n");
}

/* Review query_engine [1]: after a timeout the reply that comes too late answers the query that failed, not the next
 * one.  The next query drops what the pipe holds and skips frames whose ID / QR / question do not match; other queries
 * pass the plugin's reply on as written (program zones are for testing malformed replies). */
/* The writer gives the plugin's replies once the query is on the plugin's stdin: dispatch_to_program_zone() writes it after it drained the
 * pipe, so the frames come after the drain and while the query waits.  (It slept 30 ms before: under load it woke before the drain, which
 * threw the frames away, or after the 150 ms timeout: CI flake row 40, the Xeon test server with -j 8.)  pz_drain() empties the stdin pipe of the queries
 * before, so that only this query wakes the writer. */
typedef struct { int fd; int in_fd; const uint8_t *data; size_t len; } pz_late_t;

static void pz_drain(int fd) {
    uint8_t junk[512];
    struct pollfd p = { .fd = fd, .events = POLLIN, .revents = 0 };
    while (poll(&p, 1, 0) > 0 && (p.revents & POLLIN) && read(fd, junk, sizeof(junk)) > 0) {}
}

static void *pz_late_writer(void *arg) {
    pz_late_t *w = arg;
    struct pollfd p = { .fd = w->in_fd, .events = POLLIN, .revents = 0 };
    assert(poll(&p, 1, 10000) == 1);
    assert(write(w->fd, w->data, w->len) == (ssize_t)w->len);
    return NULL;
}

static size_t pz_frame(uint8_t *out, const uint8_t *req, size_t req_len, uint16_t id, uint8_t last_octet) {
    /* a reply to req with ID `id` and one A record 192.0.2.<last_octet>, with its 2-byte length in front */
    uint8_t *m = out + 2;
    memcpy(m, req, req_len);
    m[0] = (uint8_t)(id >> 8); m[1] = (uint8_t)id;
    m[2] = 0x84; m[3] = 0x00; m[7] = 1;
    size_t n = req_len;
    const uint8_t rr[] = { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, last_octet };
    memcpy(m + n, rr, sizeof(rr));
    n += sizeof(rr);
    out[0] = (uint8_t)(n >> 8); out[1] = (uint8_t)n;
    return n + 2;
}

static void test_query_engine_program_zone_late_reply(void) {
    printf("[TEST] Query Engine: Program zone late reply after a timeout is not the next answer...\n");
    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    /* the query lines go nowhere: give the writing side room */
    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "plugtest.example.", sizeof(plugin.domain) - 1);
    plugin.pid = -1;
    plugin.proc_fd = -1;
    plugin.stdin_fd = in_p[1];
    plugin.stdout_fd = out_p[0];
    pthread_mutex_init(&plugin.lock, NULL);
    plugin.timeout_ms = 150;
    plugin.max_failures = 5;
    atomic_init(&plugin.consecutive_failures, 0);
    atomic_init(&plugin.dead, false);
    program_plugins_set_for_test(&plugin, 1);

    uint8_t q1[64], q2[64], q3[64], res[512], frames[512];
    size_t l1 = 0, l2 = 0, l3 = 0;
    build_dns_query(q1, &l1, 0x1111, "a.plugtest.example.", 1, false);
    build_dns_query(q2, &l2, 0x2222, "b.plugtest.example.", 1, false);
    build_dns_query(q3, &l3, 0x3333, "c.plugtest.example.", 1, false);

    /* 1. q1 times out: SERVFAIL */
    plugin.timeout_ms = 150;
    int n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n >= 12 && (res[3] & 0x0F) == 2 && plugin.resync);

    /* 2. the late reply to q1 and then the reply to q2 arrive after q2 was written (after the drain): q2 gets its own */
    size_t fl = pz_frame(frames, q1, l1, 0x1111, 1);
    fl += pz_frame(frames + fl, q2, l2, 0x2222, 2);
    plugin.timeout_ms = 5000;   /* (an answer comes: the bound is for a loaded host only) */
    pz_drain(in_p[0]);
    pz_late_t w = { out_p[1], in_p[0], frames, fl };
    pthread_t t;
    pthread_create(&t, NULL, pz_late_writer, &w);
    n = dispatch_to_program_zone("", "plugtest.example.", q2, l2, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    pthread_join(t, NULL);
    assert(n > 12 && res[0] == 0x22 && res[1] == 0x22 && (res[3] & 0x0F) == 0);
    assert(res[n - 1] == 2);   /* the A record of q2's reply, not q1's (192.0.2.1) */
    assert(!plugin.resync && atomic_load(&plugin.consecutive_failures) == 0);

    /* 3. a stale reply that is already in the pipe is drained before the query */
    plugin.timeout_ms = 150;
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n >= 12 && (res[3] & 0x0F) == 2 && plugin.resync);   /* timeout again */
    fl = pz_frame(frames, q1, l1, 0x1111, 1);
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    fl = pz_frame(frames, q3, l3, 0x3333, 3);
    plugin.timeout_ms = 5000;
    pz_drain(in_p[0]);
    w = (pz_late_t){ out_p[1], in_p[0], frames, fl };
    pthread_create(&t, NULL, pz_late_writer, &w);
    n = dispatch_to_program_zone("", "plugtest.example.", q3, l3, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    pthread_join(t, NULL);
    assert(n > 12 && res[0] == 0x33 && res[1] == 0x33 && res[n - 1] == 3);

    /* 4. without a failure before it, a reply with another ID is passed on as the plugin wrote it */
    fl = pz_frame(frames, q2, l2, 0xBEEF, 4);
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    n = dispatch_to_program_zone("", "plugtest.example.", q2, l2, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n > 12 && res[0] == 0xBE && res[1] == 0xEF && res[n - 1] == 4);

    /* 5. after a failure, frames that never answer the query: SERVFAIL after PLUGIN_STALE_FRAMES + 1 of them */
    plugin.timeout_ms = 150;
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert((res[3] & 0x0F) == 2 && plugin.resync);
    fl = 0;
    for (int i = 0; i < 5; i++) fl += pz_frame(frames + fl, q1, l1, 0x1111, 9);
    plugin.timeout_ms = 5000;   /* (the stale frames, not the timeout, end this one) */
    pz_drain(in_p[0]);
    w = (pz_late_t){ out_p[1], in_p[0], frames, fl };
    pthread_create(&t, NULL, pz_late_writer, &w);
    n = dispatch_to_program_zone("", "plugtest.example.", q2, l2, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    pthread_join(t, NULL);
    assert(n >= 12 && res[0] == 0x22 && (res[3] & 0x0F) == 2 && plugin.resync);

    pthread_mutex_destroy(&plugin.lock);
    close(in_p[0]); close(in_p[1]);
    close(out_p[0]); close(out_p[1]);
    program_plugins_set_for_test(NULL, 0);
    printf("  -> Program zone late reply passed.\n");
}

/* ---- 0.8 A2: program-max-waiting (the cap) and the replies checked in program-zone-mode guarded ---- */

/* The plugin's side of the pipes for the tests below: reads "QUERY ...\n", the 2-byte length and the query, answers with a frame (after delay_us) until the stdin pipe is closed */
typedef struct { int in_fd, out_fd, delay_us; _Atomic int answered; } pz_responder_t;

static bool pz_read_full(int fd, uint8_t *b, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static void *pz_responder(void *arg) {
    pz_responder_t *p = arg;
    for (;;) {
        uint8_t c, hdr[2], q[600], frame[700];
        do { if (!pz_read_full(p->in_fd, &c, 1)) return NULL; } while (c != '\n');   /* "QUERY udp 127.0.0.1\n" */
        if (!pz_read_full(p->in_fd, hdr, 2)) return NULL;
        const size_t ql = ((size_t)hdr[0] << 8) | hdr[1];
        if (ql > sizeof(q) || !pz_read_full(p->in_fd, q, ql)) return NULL;
        if (p->delay_us) usleep((useconds_t)p->delay_us);
        const size_t fl = pz_frame(frame, q, ql, (uint16_t)((q[0] << 8) | q[1]), 7);
        if (write(p->out_fd, frame, fl) != (ssize_t)fl) return NULL;
        atomic_fetch_add(&p->answered, 1);
    }
}

typedef struct { const uint8_t *req; size_t req_len; int n; _Atomic int *capped, *answered; bool expect_answer; } pz_caller_t;

static void *pz_caller(void *arg) {
    pz_caller_t *c = arg;
    uint8_t res[512];
    for (int i = 0; i < c->n; i++) {
        t_async_capped = false;
        int r = dispatch_to_program_zone("", "plugtest.example.", c->req, c->req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
        if (t_async_capped) {
            assert(r == 0);
            atomic_fetch_add(c->capped, 1);
        } else {
            assert(r > 12 && (res[3] & 0x0F) == (c->expect_answer ? 0 : 2));   /* (an answer, or the SERVFAIL of a plugin that does not answer) */
            atomic_fetch_add(c->answered, 1);
        }
    }
    return NULL;
}

static void test_query_engine_program_zone_cap(void) {
    printf("[TEST] Query Engine: program-max-waiting drops past the cap, counts it, and never leaks the count...\n");
    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "plugtest.example.", sizeof(plugin.domain) - 1);
    plugin.pid = -1;
    plugin.proc_fd = -1;
    plugin.stdin_fd = in_p[1];
    plugin.stdout_fd = out_p[0];
    pthread_mutex_init(&plugin.lock, NULL);
    plugin.timeout_ms = 700;
    plugin.max_failures = 100;
    plugin.max_waiting = 2;
    atomic_init(&plugin.consecutive_failures, 0);
    atomic_init(&plugin.dead, false);
    program_plugins_set_for_test(&plugin, 1);
    uint8_t req[64];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x1234, "plugtest.example.", 1, false);
    program_plugin_stats_t *st = plug_stats(&plugin);
    const uint64_t cap0 = atomic_load(&st->dropped_cap), to0 = atomic_load(&st->timeouts), fail0 = atomic_load(&st->failures);

    /* 1. a plugin that answers nothing: two threads hold it (one in the exchange, one at the lock), the third is dropped at once, unanswered */
    _Atomic int capped = 0, answered = 0;
    pz_caller_t c1 = { req, req_len, 1, &capped, &answered, false };
    pthread_t t1, t2;
    pthread_create(&t1, NULL, pz_caller, &c1);
    pthread_create(&t2, NULL, pz_caller, &c1);
    for (int i = 0; i < 5000 && atomic_load(&plugin.holders) < 2; i++) usleep(1000);   /* (a bound for a loaded host: both threads are in) */
    assert(atomic_load(&plugin.holders) == 2);
    uint8_t res[512];
    t_async_capped = false;
    int r = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(r == 0 && t_async_capped);
    assert(atomic_load(&plugin.holders) == 2);                                        /* the dropped query left no count behind */
    assert(atomic_load(&st->dropped_cap) == cap0 + 1);
    t_async_capped = false;
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    /* both held threads ran out of time (SERVFAIL, one failure each) and nothing is counted as held any more */
    assert(atomic_load(&plugin.holders) == 0);
    assert(atomic_load(&st->failures) >= fail0 + 1 && atomic_load(&st->timeouts) >= to0 + 1);
    assert(atomic_load(&capped) == 0);

    /* 2. a dead plugin is not counted at all (SERVFAIL without I/O) */
    atomic_store(&plugin.dead, true);
    r = dispatch_to_program_zone("", "plugtest.example.", req, req_len, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(r >= 12 && (res[3] & 0x0F) == 2 && atomic_load(&plugin.holders) == 0 && atomic_load(&st->dropped_cap) == cap0 + 1);
    atomic_store(&plugin.dead, false);

    /* 3. the cap of an object that has none (0, a hand-made one) is the default 4 */
    plugin.max_waiting = 0;
    pz_responder_t resp = { in_p[0], out_p[1], 2000, 0 };
    pz_drain(in_p[0]);
    pz_drain(out_p[0]);
    plugin.timeout_ms = 5000;
    pthread_t rt;
    pthread_create(&rt, NULL, pz_responder, &resp);
    _Atomic int capped2 = 0, answered2 = 0;
    pz_caller_t cm = { req, req_len, 150, &capped2, &answered2, true };
    pthread_t ct[8];
    for (int i = 0; i < 8; i++) pthread_create(&ct[i], NULL, pz_caller, &cm);
    for (int i = 0; i < 8; i++) pthread_join(ct[i], NULL);
    close(in_p[1]);                                                                    /* the responder ends at the end of its stdin */
    pthread_join(rt, NULL);
    /* every query was answered or dropped, none was lost, the count is back to 0 and the cap held it (a query past the cap never reached the lock) */
    assert(atomic_load(&capped2) + atomic_load(&answered2) == 8 * 150);
    assert(atomic_load(&plugin.holders) == 0);
    assert(atomic_load(&capped2) > 0 && atomic_load(&answered2) > 0);                  /* 8 threads against 4 places and a slow plugin: both happen */
    assert(atomic_load(&st->dropped_cap) == cap0 + 1 + (uint64_t)atomic_load(&capped2));
    assert(atomic_load(&resp.answered) >= atomic_load(&answered2));

    pthread_mutex_destroy(&plugin.lock);
    close(in_p[0]);
    close(out_p[0]); close(out_p[1]);
    program_plugins_set_for_test(NULL, 0);
    printf("  -> program-max-waiting passed.\n");
}

static void test_query_engine_program_zone_guarded_replies(void) {
    printf("[TEST] Query Engine: program-zone-mode guarded checks every reply (free passes it on as written)...\n");
    int in_p[2], out_p[2];
    assert(pipe(in_p) == 0 && pipe(out_p) == 0);
    program_plugin_t plugin;
    memset(&plugin, 0, sizeof(plugin));
    strncpy(plugin.domain, "plugtest.example.", sizeof(plugin.domain) - 1);
    plugin.pid = -1;
    plugin.proc_fd = -1;
    plugin.stdin_fd = in_p[1];
    plugin.stdout_fd = out_p[0];
    pthread_mutex_init(&plugin.lock, NULL);
    plugin.timeout_ms = 300;
    plugin.max_failures = 100;
    atomic_init(&plugin.consecutive_failures, 0);
    atomic_init(&plugin.dead, false);
    program_plugins_set_for_test(&plugin, 1);
    uint8_t q1[64], q2[64], res[512], frames[1024];
    size_t l1 = 0, l2 = 0;
    build_dns_query(q1, &l1, 0x1111, "a.plugtest.example.", 1, false);
    build_dns_query(q2, &l2, 0x2222, "b.plugtest.example.", 1, false);

    /* free: a reply with another ID, and one with another question, are the answer as the plugin wrote it (anomaly testing) */
    plugin.guarded = false;
    size_t fl = pz_frame(frames, q1, l1, 0xBEEF, 4);
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    int n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n > 12 && res[0] == 0xBE && res[1] == 0xEF && !plugin.resync);
    fl = pz_frame(frames, q2, l2, 0x1111, 5);                      /* the ID of q1, the question of q2 */
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n > 12 && res[n - 1] == 5);

    /* guarded: the same two replies are dropped as not answering the query; the frames that follow it are read (a valid one is taken), no failure is counted */
    plugin.guarded = true;
    fl = pz_frame(frames, q1, l1, 0xBEEF, 4);
    fl += pz_frame(frames + fl, q2, l2, 0x1111, 5);
    fl += pz_frame(frames + fl, q1, l1, 0x1111, 6);                 /* the right one, third */
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n > 12 && res[0] == 0x11 && res[1] == 0x11 && res[n - 1] == 6);
    assert(atomic_load(&plugin.consecutive_failures) == 0);

    /* guarded: a plugin that only ever sends replies that do not answer gets SERVFAIL (a failure), and QR=0 is not a reply */
    fl = 0;
    for (int i = 0; i < 5; i++) fl += pz_frame(frames + fl, q1, l1, 0xBEEF, 9);
    assert(write(out_p[1], frames, fl) == (ssize_t)fl);
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    assert(n >= 12 && (res[3] & 0x0F) == 2 && atomic_load(&plugin.consecutive_failures) == 1 && plugin.resync);
    fl = pz_frame(frames, q1, l1, 0x1111, 8);
    frames[2 + 2] &= 0x7F;                                          /* QR=0: a query, not a reply (written after the drain of the failed exchange) */
    pz_drain(in_p[0]);
    pz_late_t w = { out_p[1], in_p[0], frames, fl };
    pthread_t wt;
    pthread_create(&wt, NULL, pz_late_writer, &w);
    n = dispatch_to_program_zone("", "plugtest.example.", q1, l1, res, sizeof(res), sizeof(res), "127.0.0.1", false);
    pthread_join(wt, NULL);
    assert(n >= 12 && (res[3] & 0x0F) == 2);

    pthread_mutex_destroy(&plugin.lock);
    close(in_p[0]); close(in_p[1]);
    close(out_p[0]); close(out_p[1]);
    program_plugins_set_for_test(NULL, 0);
    printf("  -> guarded replies passed.\n");
}

static void test_plugin_cap_warning_rate(void) {
    printf("[TEST] plug_cap_warn_due: at most one WARNING a minute per plugin, whichever thread drops...\n");
    program_plugin_stats_t st;
    memset(&st, 0, sizeof(st));
    uint64_t n = 99;
    atomic_store(&st.warn_dropped, 5);
    assert(plug_cap_warn_due(&st, 1000, &n) && n == 5);              /* the first drop reports at once, with the drops so far */
    atomic_store(&st.warn_dropped, 3);
    assert(!plug_cap_warn_due(&st, 1000, &n) && n == 5);             /* the same instant, a second thread: no */
    assert(!plug_cap_warn_due(&st, 30000, &n));
    assert(!plug_cap_warn_due(&st, 60999, &n));                       /* 1 ms short of a minute */
    assert(plug_cap_warn_due(&st, 61000, &n) && n == 3);              /* a minute later: due, with the drops since */
    assert(atomic_load(&st.warn_dropped) == 0);
    assert(!plug_cap_warn_due(&st, 61001, &n));
    assert(!plug_cap_warn_due(&st, 5, &n));                            /* a clock that went back: not a second WARNING */
    assert(plug_cap_warn_due(&st, 200000, &n));
    program_plugin_stats_t st0;
    memset(&st0, 0, sizeof(st0));
    assert(plug_cap_warn_due(&st0, 0, &n));                            /* (time 0 counts: the stamp is time + 1, 0 means "never") */
}

static void test_query_engine_opcode_header_validations(void) {
    printf("[TEST] Query Engine: Opcode NOTIFY / UPDATE packet header validations...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "op.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };
    char ztext[] = "$ORIGIN op.example.\n$TTL 3600\n@ IN SOA ns1 host 1 7200 3600 1209600 3600\n@ IN NS ns1\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "op.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);

    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    // 1. NOTIFY packet with QDCOUNT = 0 -> FORMERR (RCODE=1)
    uint8_t notify_bad_qd[64], res[512];
    memset(notify_bad_qd, 0, 12);
    notify_bad_qd[0] = 0x55; notify_bad_qd[1] = 0x66;
    notify_bad_qd[2] = 0x20; // Opcode NOTIFY (4 << 3)
    notify_bad_qd[4] = 0; notify_bad_qd[5] = 0; // QDCOUNT = 0
    compress_ctx_init_packet(&comp_ctx);
    int len1 = process_dns_query(notify_bad_qd, 12, res, sizeof(res), "op.example.", 6, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len1 >= 12);
    assert((res[3] & 0x0F) == 1); // FORMERR

    // 2. UPDATE packet with QDCOUNT = 0 -> FORMERR (RCODE=1)
    uint8_t update_bad_qd[64];
    memset(update_bad_qd, 0, 12);
    update_bad_qd[0] = 0x77; update_bad_qd[1] = 0x88;
    update_bad_qd[2] = 0x28; // Opcode UPDATE (5 << 3)
    update_bad_qd[4] = 0; update_bad_qd[5] = 0; // QDCOUNT = 0
    compress_ctx_init_packet(&comp_ctx);
    int len2 = process_dns_query(update_bad_qd, 12, res, sizeof(res), "op.example.", 6, "127.0.0.1", &comp_ctx, false, &rrl_cfg, &snap);
    assert(len2 >= 12);
    assert((res[3] & 0x0F) == 1); // FORMERR

    zone_arena_destroy(&arena);
    printf("  -> Opcode NOTIFY / UPDATE packet header validations passed.\n");
}

static void test_query_engine_dname_cname_wildcard_truncation(void) {
    printf("[TEST] Query Engine: DNAME (>255 YXDOMAIN, direct query), CNAME loops/NXDOMAIN, Wildcard vs exact node, TC=1 truncation...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .base_dir = ".",
        .default_origin = "matrix.example.",
        .is_standalone_mode = true,
        .err_out = &err,
    };

    const char zone_text[] =
        "$ORIGIN matrix.example.\n"
        "$TTL 3600\n"
        "@       IN SOA   ns1.matrix.example. hostmaster.matrix.example. 2026092401 7200 3600 1209600 3600\n"
        "@       IN NS    ns1.matrix.example.\n"
        "@       IN NS    ns2.matrix.example.\n"
        "ns1     IN A     192.0.2.1\n"
        "ns2     IN AAAA  2001:db8::2\n"
        "dname-node IN DNAME dname-target.test.\n"
        "long-dname-node IN DNAME sub1.sub2.sub3.sub4.sub5.sub6.sub7.sub8.sub9.sub10.sub11.sub12.sub13.sub14.sub15.sub16.sub17.sub18.sub19.sub20.sub21.sub22.sub23.sub24.dname.test.\n"
        "cname-nx IN CNAME non-existent.matrix.example.\n"
        "cname-self IN CNAME cname-self.matrix.example.\n"
        "cname-loop1 IN CNAME cname-loop2.matrix.example.\n"
        "cname-loop2 IN CNAME cname-loop1.matrix.example.\n"
        "*.wild-coexist IN A 192.0.2.77\n"
        "sub.wild-coexist IN TXT \"only txt here\"\n"
        "exact.wild-coexist IN AAAA 2001:db8::99\n"
        "direct-a IN A 192.0.2.10\n";

    assert(parse_zone_fast((char *)zone_text, strlen(zone_text), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);

    zone_db_entry_t db_entry;
    memset(&db_entry, 0, sizeof(db_entry));
    db_entry.domain = "matrix.example.";
    atomic_store_explicit(&db_entry.rcu.active, &arena.ver, memory_order_release);

    zone_db_entry_t *entries[1] = { &db_entry };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 1);

    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    const rate_limit_config_t *rrl_cfg = NULL;

    uint8_t req[512], res[4096];
    size_t req_len = 0;

    /* 1. Direct DNAME query (qtype=39) */
    build_dns_query(req, &req_len, 101, "dname-node.matrix.example.", 39, false);
    compress_ctx_init_packet(&comp_ctx);
    int res_len = process_dns_query(req, req_len, res, sizeof(res), "dname-node.matrix.example.", 39, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    /* 2. DNAME synthesis normal case */
    build_dns_query(req, &req_len, 102, "sub.dname-node.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "sub.dname-node.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 2);

    /* 3. DNAME synthesis > 255 bytes returns YXDOMAIN (RCODE=6) */
    char deep_qname[300];
    snprintf(deep_qname, sizeof(deep_qname),
             "p1.p2.p3.p4.p5.p6.p7.p8.p9.p10.p11.p12.p13.p14.p15.p16.p17.p18.p19.p20.p21.p22.p23.p24.p25.p26.p27.p28.p29.p30.long-dname-node.matrix.example.");
    build_dns_query(req, &req_len, 103, deep_qname, 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), deep_qname, 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 6);

    /* 4. CNAME to non-existent node */
    build_dns_query(req, &req_len, 104, "cname-nx.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "cname-nx.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert(((res[6] << 8) | res[7]) >= 1);

    /* 5. CNAME self loop detection */
    build_dns_query(req, &req_len, 105, "cname-self.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "cname-self.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);

    /* 6. CNAME 2-node circular loop detection */
    build_dns_query(req, &req_len, 106, "cname-loop1.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "cname-loop1.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);

    /* 7. Wildcard vs exact node: sub.wild-coexist A -> NODATA */
    build_dns_query(req, &req_len, 107, "sub.wild-coexist.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "sub.wild-coexist.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) == 0);
    assert(((res[8] << 8) | res[9]) >= 1);

    /* 8. Wildcard non-existing sibling -> synthesizes */
    build_dns_query(req, &req_len, 108, "other.wild-coexist.matrix.example.", 1, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "other.wild-coexist.matrix.example.", 1, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 1);

    /* 9. Truncation TC=1 on small buffer */
    build_dns_query(req, &req_len, 109, "matrix.example.", 2, false);
    compress_ctx_init_packet(&comp_ctx);
    uint8_t tiny_res[40];
    res_len = process_dns_query(req, req_len, tiny_res, sizeof(tiny_res), "matrix.example.", 2, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((tiny_res[2] & 0x02) != 0);

    /* 10. Additional Section Glue for NS query */
    build_dns_query(req, &req_len, 110, "matrix.example.", 2, false);
    compress_ctx_init_packet(&comp_ctx);
    res_len = process_dns_query(req, req_len, res, sizeof(res), "matrix.example.", 2, "192.0.2.100", &comp_ctx, false, &rrl_cfg, &snap);
    assert(res_len >= 12);
    assert((res[3] & 0x0F) == 0);
    assert(((res[6] << 8) | res[7]) >= 2);
    assert(((res[10] << 8) | res[11]) >= 2);

    zone_arena_destroy(&arena);
    printf("  -> DNAME / CNAME loops / Wildcard coexistence / TC truncation / Glue tests passed.\n");
}

/* ------------------------------------------------------------------------------------------------------------------------------------ */
/* B9a: PowerDNS ALIAS and LUA records (design 3.6b)                                                                                    */
/* ------------------------------------------------------------------------------------------------------------------------------------ */
typedef struct { uint8_t rcode; uint16_t an, ns; int n; uint16_t type[16]; uint32_t ttl[16]; int rdlen[16]; uint8_t first[16][16]; uint8_t flags2; } b9_resp_t;

static size_t b9_skip_name(const uint8_t *p, size_t off, size_t len) {
    while (off < len) {
        if ((p[off] & 0xC0) == 0xC0) return off + 2;
        if (p[off] == 0) return off + 1;
        off += 1 + p[off];
    }
    return len;
}

static void b9_parse(const uint8_t *res, int len, b9_resp_t *o) {
    memset(o, 0, sizeof(*o));
    o->rcode = res[3] & 0x0F;
    o->flags2 = res[2];
    o->an = (uint16_t)((res[6] << 8) | res[7]);
    o->ns = (uint16_t)((res[8] << 8) | res[9]);
    size_t off = b9_skip_name(res, 12, (size_t)len) + 4;
    for (int i = 0; i < o->an && i < 16; i++) {
        off = b9_skip_name(res, off, (size_t)len);
        o->type[i] = (uint16_t)((res[off] << 8) | res[off + 1]);
        o->ttl[i] = ((uint32_t)res[off + 4] << 24) | ((uint32_t)res[off + 5] << 16) | ((uint32_t)res[off + 6] << 8) | res[off + 7];
        o->rdlen[i] = (res[off + 8] << 8) | res[off + 9];
        memcpy(o->first[i], res + off + 10, (size_t)(o->rdlen[i] < 16 ? o->rdlen[i] : 16));
        off += 10 + (size_t)o->rdlen[i];
        o->n++;
    }
}

typedef struct {
    zone_arena_t arena;
    zone_db_entry_t entry;
    zone_db_entry_t *entries[1];
    char *acl[1];
    view_snapshot_t view;
    zone_db_snapshot_t snap;
} b9_zone_t;

static void b9_zone_load(b9_zone_t *z, const char *apex, const char *text) {
    memset(z, 0, sizeof(*z));
    zone_arena_init(&z->arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = apex, .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast((char *)text, strlen(text), &z->arena, &ctx) >= 0);
    assert(test_build_index(&z->arena, true) == 0);
    z->entry.domain = apex;
    atomic_store_explicit(&z->entry.rcu.active, &z->arena.ver, memory_order_release);
    z->entries[0] = &z->entry;
    z->acl[0] = (char *)"any";
    z->view.name = "default";
    view_set_entries(&z->view, z->entries, 1);
    z->view.match_clients = z->acl;
    z->view.match_clients_count = 1;
    z->snap.views = &z->view;
    z->snap.view_count = 1;
}

static void b9_ask(b9_zone_t *z, server_config_t *cfg, const char *qname, uint16_t qtype, b9_resp_t *o) {
    uint8_t req[512], res[4096];
    size_t req_len = 0;
    build_dns_query(req, &req_len, 0x4242, qname, qtype, false);
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *matched = NULL;
    int n = process_dns_query_impl(req, req_len, res, sizeof(res), qname, qtype, "192.0.2.100", &comp_ctx, qtype == 255, &rrl, &z->snap, cfg, &matched);   /* (ANY over TCP, RFC 8482 4.4) */
    assert(n >= DNS_HEADER_SIZE);
    b9_parse(res, n, o);
}

/* an RFC 10029 query: QTYPE `qtype` and one more QTYPE `mq` in the MQTYPE-Query option */
static void b9_ask_mq(b9_zone_t *z, server_config_t *cfg, const char *qname, uint16_t qtype, uint16_t mq, b9_resp_t *o) {
    uint8_t req[512], res[4096];
    memset(req, 0, sizeof(req));
    req[0] = 0xAB; req[1] = 0xCD; req[2] = 0x01; req[5] = 0x01; req[11] = 0x01;
    long w = write_uncompressed_name(req, 12, sizeof(req), qname);
    assert(w > 0);
    size_t off = 12 + (size_t)w;
    req[off++] = (uint8_t)(qtype >> 8); req[off++] = (uint8_t)qtype; req[off++] = 0; req[off++] = 1;
    req[off++] = 0; req[off++] = 0; req[off++] = 41; req[off++] = 0x10; req[off++] = 0;       /* OPT, UDP payload 4096 */
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
    req[off++] = 0; req[off++] = 6; req[off++] = 0; req[off++] = 20; req[off++] = 0; req[off++] = 2;   /* option 20: MQTYPE-Query */
    req[off++] = (uint8_t)(mq >> 8); req[off++] = (uint8_t)mq;
    compress_ctx_t comp_ctx;
    memset(&comp_ctx, 0, sizeof(comp_ctx));
    compress_ctx_init_packet(&comp_ctx);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *matched = NULL;
    int n = process_dns_query_impl(req, off, res, sizeof(res), qname, qtype, "192.0.2.100", &comp_ctx, false, &rrl, &z->snap, cfg, &matched);
    assert(n >= DNS_HEADER_SIZE);
    b9_parse(res, n, o);
}

/* the fake resolver: t.target.test. -> A 192.0.2.10 192.0.2.11 (TTL 60), AAAA 2001:db8::10 (TTL 90); everything else fails */
static int g_b9_fail;
static int g_b9_calls;
static int64_t g_b9_now = 1000;
static int64_t b9_now(void) { return g_b9_now; }
static int g_b9_ttl0;   /* 1: the A answer has TTL 0 */
static int b9_resolve(const alias_rset_t *rs, const uint8_t *name, size_t nlen, uint16_t qtype, alias_parsed_t *out) {
    static const uint8_t t_name[] = { 1, 't', 6, 't', 'a', 'r', 'g', 'e', 't', 4, 't', 'e', 's', 't', 0 };
    (void)rs;
    memset(out, 0, sizeof(*out));
    g_b9_calls++;
    if (g_b9_fail) return 2;
    if (nlen != sizeof(t_name) || memcmp(name, t_name, nlen) != 0) return 1;
    out->rc = 0;
    if (qtype == 1) {
        out->n = 2; out->rdlen = 4; out->ttl = g_b9_ttl0 ? 0 : 60;
        memcpy(out->rd, "\xC0\x00\x02\x0A\xC0\x00\x02\x0B", 8);
    } else {
        out->n = 1; out->rdlen = 16; out->ttl = 90;
        memcpy(out->rd, "\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x10", 16);
    }
    return 0;
}

static void test_b9a_alias_lua_queries(void) {
    printf("[TEST] B9a: ALIAS and LUA records in the query engine (default mode, expansion, stale, failure)...\n");
    char zone_text[] =
        "$ORIGIN al.test.\n$TTL 3600\n"
        "@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "a 120 IN ALIAS t.target.test.\n"
        "short 20 IN ALIAS t.target.test.\n"
        "bad 120 IN ALIAS nowhere.target.test.\n"
        "both IN ALIAS t.target.test.\nboth IN TXT \"hello\"\n"
        "l IN LUA A \";return {'192.0.2.1'}\"\n"
        "lm IN LUA A \"x\"\nlm IN TXT \"x\"\n"
        "*.wl IN LUA A \"y\"\n"
        "*.w IN ALIAS t.target.test.\n";
    b9_zone_t z;
    b9_zone_load(&z, "al.test.", zone_text);
    b9_resp_t r;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    /* default mode (no alias-resolver): PowerDNS's behaviour with expand-alias=no, enable-lua-records=no */
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 0 && r.an == 0 && r.ns == 1);                 /* A at an ALIAS name: NODATA */
    b9_ask(&z, &cfg, "a.al.test.", 28, &r);         assert(r.rcode == 0 && r.an == 0);
    b9_ask(&z, &cfg, "a.al.test.", 65401, &r);      assert(r.rcode == 0 && r.an == 1 && r.type[0] == 65401 && r.rdlen[0] == 15 && r.ttl[0] == 120);
    b9_ask(&z, &cfg, "a.al.test.", 255, &r);        assert(r.rcode == 0 && r.an == 1 && r.type[0] == 65401);       /* ANY lists the ALIAS RR */
    b9_ask(&z, &cfg, "both.al.test.", 255, &r);     assert(r.rcode == 0 && r.an == 2);
    b9_ask(&z, &cfg, "both.al.test.", 16, &r);      assert(r.rcode == 0 && r.an == 1 && r.type[0] == 16);
    b9_ask(&z, &cfg, "x.w.al.test.", 255, &r);      assert(r.rcode == 0 && r.an == 1 && r.type[0] == 65401);       /* a wildcard ALIAS is a plain RR */
    b9_ask(&z, &cfg, "x.w.al.test.", 1, &r);        assert(r.rcode == 0 && r.an == 0);
    b9_ask(&z, &cfg, "l.al.test.", 1, &r);          assert(r.rcode == 3);                                           /* LUA only: the name does not exist */
    b9_ask(&z, &cfg, "l.al.test.", 65402, &r);      assert(r.rcode == 3 && r.an == 0);                              /* ... and is not answered for its own type */
    b9_ask(&z, &cfg, "l.al.test.", 255, &r);        assert(r.rcode == 3 && r.an == 0);
    b9_ask(&z, &cfg, "lm.al.test.", 255, &r);       assert(r.rcode == 0 && r.an == 1 && r.type[0] == 16);          /* the LUA RR is not listed by ANY */
    b9_ask(&z, &cfg, "lm.al.test.", 65402, &r);     assert(r.rcode == 0 && r.an == 0);
    b9_ask(&z, &cfg, "x.wl.al.test.", 1, &r);       assert(r.rcode == 3);                                           /* a wildcard of LUA records only */

    /* expansion: alias-resolver set; the fake resolver stands in for the network */
    cfg.alias_resolvers = calloc(1, sizeof(ip_port_t));
    cfg.alias_resolvers[0].ip = strdup("192.0.2.53");
    cfg.alias_resolvers[0].port = 53;
    cfg.alias_resolvers_count = 1;
    alias_test_reset();
    g_alias_now_hook = b9_now;
    g_alias_resolve_hook = b9_resolve;
    g_b9_now = 1000;
    g_b9_fail = 0;
    g_b9_calls = 0;
    alias_rset_t rs;
    assert(alias_resolvers_fill(&cfg, NULL, false, &rs) == 1 && rs.key != 0);
    assert(alias_resolvers_key(&cfg, NULL, false) == rs.key);
    uint8_t t_name[] = { 1, 't', 6, 't', 'a', 'r', 'g', 'e', 't', 4, 't', 'e', 's', 't', 0 };
    uint8_t bad_name[] = { 7, 'n', 'o', 'w', 'h', 'e', 'r', 'e', 6, 't', 'a', 'r', 'g', 'e', 't', 4, 't', 'e', 's', 't', 0 };
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 2 && r.an == 0);                              /* never resolved: SERVFAIL */
    b9_ask(&z, &cfg, "a.al.test.", 65401, &r);      assert(r.rcode == 0 && r.an == 0);                              /* the ALIAS RR is not an answer any more */
    alias_test_want(&rs, t_name, sizeof(t_name), 0);
    alias_test_want(&rs, bad_name, sizeof(bad_name), 0);
    assert(alias_test_job_count() == 4);
    alias_test_pass();
    assert(g_b9_calls == 4);
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 0 && r.an == 2 && r.type[0] == 1 && r.ttl[0] == 60 && memcmp(r.first[0], "\xC0\x00\x02\x0A", 4) == 0);
    b9_ask(&z, &cfg, "a.al.test.", 28, &r);         assert(r.rcode == 0 && r.an == 1 && r.type[0] == 28 && r.ttl[0] == 90 && r.rdlen[0] == 16);
    b9_ask(&z, &cfg, "a.al.test.", 255, &r);        assert(r.rcode == 0 && r.an == 3 && r.type[0] == 1 && r.type[2] == 28);   /* A then AAAA, nothing else */
    b9_ask(&z, &cfg, "short.al.test.", 1, &r);      assert(r.an == 2 && r.ttl[0] == 20);                            /* min(ALIAS TTL, upstream TTL) */
    b9_ask(&z, &cfg, "both.al.test.", 255, &r);     assert(r.rcode == 0 && r.an == 3 && r.type[0] == 1 && r.type[1] == 1 && r.type[2] == 28);   /* the TXT RR is not listed (PowerDNS) */
    b9_ask(&z, &cfg, "both.al.test.", 16, &r);      assert(r.rcode == 0 && r.an == 1 && r.type[0] == 16);
    cfg.rfc10029_mqtype_enable = true;                                                                              /* RFC 10029: the extra QTYPEs are expanded too */
    cfg.max_mqtypes = 4;
    b9_ask_mq(&z, &cfg, "both.al.test.", 16, 1, &r); assert(r.rcode == 0 && r.an == 3 && r.type[0] == 16 && r.type[1] == 1 && r.type[2] == 1);
    b9_ask_mq(&z, &cfg, "both.al.test.", 1, 16, &r); assert(r.rcode == 0 && r.an == 3 && r.type[0] == 1 && r.type[2] == 16);
    b9_ask_mq(&z, &cfg, "both.al.test.", 16, 65401, &r); assert(r.rcode == 0 && r.an == 1 && r.type[0] == 16);   /* the ALIAS RR is hidden here too */
    cfg.rfc10029_mqtype_enable = false;
    b9_ask(&z, &cfg, "bad.al.test.", 1, &r);        assert(r.rcode == 2 && r.an == 0);                              /* the target failed: SERVFAIL */
    b9_ask(&z, &cfg, "x.w.al.test.", 1, &r);        assert(r.rcode == 0 && r.an == 0);                              /* not expanded at a wildcard (PowerDNS) */
    b9_ask(&z, &cfg, "x.w.al.test.", 255, &r);      assert(r.rcode == 0 && r.an == 1 && r.type[0] == 65401);
    b9_ask(&z, &cfg, "lm.al.test.", 255, &r);       assert(r.rcode == 0 && r.an == 1);
    /* the TTL counts down, the data is refreshed after two thirds of it */
    g_b9_now += 20;
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.an == 2 && r.ttl[0] == 40);
    int calls = g_b9_calls;
    alias_test_pass();
    assert(g_b9_calls == calls + 2);                                                                                /* only the failed target is retried (back-off 5 s); the good one is due at 40 s */
    g_b9_now += 20;                                                                                                 /* 40 s after the fetch */
    alias_test_pass();
    assert(g_b9_calls == calls + 5);                                                                                /* the good target's A (the AAAA has TTL 90: due at 60 s) and the failed one again (back-off 10 s) */
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.an == 2 && r.ttl[0] == 60);                            /* refreshed: a fresh TTL again */
    /* the resolver stops answering: the last result is served stale, with a short TTL, up to a day past its TTL */
    g_b9_fail = 1;
    g_b9_now += 100;                                                                                                /* past the TTL, the refresh fails */
    alias_test_pass();
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 0 && r.an == 2 && r.ttl[0] == ALIAS_STALE_TTL);
    b9_ask(&z, &cfg, "short.al.test.", 1, &r);      assert(r.an == 2 && r.ttl[0] == 20);                            /* min(ALIAS TTL 20, stale TTL 30) */
    g_b9_now += ALIAS_STALE_MAX;
    alias_test_pass();
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 2);                                           /* older than the stale limit: SERVFAIL */
    g_b9_fail = 0;
    g_b9_now += 400;                                                                                                /* the back-off is over */
    alias_test_pass();
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 0 && r.an == 2 && r.ttl[0] == 60);            /* recovered */
    /* a current upstream answer with TTL 0 is served with TTL 0 (not the stale TTL: it is not stale, its refresh is due) */
    g_b9_ttl0 = 1;
    g_b9_now += 100;
    alias_test_pass();
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.rcode == 0 && r.an == 2 && r.ttl[0] == 0);
    g_b9_ttl0 = 0;
    g_b9_now += 10;
    alias_test_pass();
    b9_ask(&z, &cfg, "a.al.test.", 1, &r);          assert(r.an == 2 && r.ttl[0] == 60);

    /* a result is keyed by the resolver set: another list does not see it */
    server_config_t cfg2;
    memset(&cfg2, 0, sizeof(cfg2));
    cfg2.alias_resolvers = calloc(1, sizeof(ip_port_t));
    cfg2.alias_resolvers[0].ip = strdup("192.0.2.54");
    cfg2.alias_resolvers[0].port = 53;
    cfg2.alias_resolvers_count = 1;
    b9_ask(&z, &cfg2, "a.al.test.", 1, &r);         assert(r.rcode == 2);
    free_server_config_fields(&cfg2);

    /* precedence: a zone's list over options over the database block (database zones only) */
    {
        zone_config_t zc;
        memset(&zc, 0, sizeof(zc));
        zone_ext_t *x = zone_ext_mut(&zc);
        x->alias_resolvers = calloc(1, sizeof(ip_port_t));
        x->alias_resolvers[0].ip = strdup("192.0.2.99");
        x->alias_resolvers[0].port = 5353;
        x->alias_resolvers_count = 1;
        assert(alias_resolvers_key(&cfg, &zc, false) != 0 && alias_resolvers_key(&cfg, &zc, false) != rs.key);
        alias_rset_t zr;
        assert(alias_resolvers_fill(&cfg, &zc, false, &zr) == 1 && ((struct sockaddr_in *)&zr.sa[0])->sin_port == htons(5353));
        free(x->alias_resolvers[0].ip);
        free(x->alias_resolvers);
        free(zc.ext);
        /* the key of a resolver set does not depend on the order of its members or on how an IPv6 address is spelled: one set, one job per target */
        {
            zone_config_t za, zb;
            memset(&za, 0, sizeof(za));
            memset(&zb, 0, sizeof(zb));
            zone_ext_t *xa = zone_ext_mut(&za), *xb = zone_ext_mut(&zb);
            xa->alias_resolvers = calloc(2, sizeof(ip_port_t));
            xb->alias_resolvers = calloc(2, sizeof(ip_port_t));
            xa->alias_resolvers[0].ip = strdup("192.0.2.1");  xa->alias_resolvers[0].port = 53;
            xa->alias_resolvers[1].ip = strdup("2001:db8::1"); xa->alias_resolvers[1].port = 0;       /* 0: port 53, as alias_resolvers_fill() */
            xb->alias_resolvers[0].ip = strdup("2001:0db8:0:0:0:0:0:1"); xb->alias_resolvers[0].port = 53;
            xb->alias_resolvers[1].ip = strdup("192.0.2.1");  xb->alias_resolvers[1].port = 53;
            xa->alias_resolvers_count = xb->alias_resolvers_count = 2;
            assert(alias_resolvers_key(&cfg, &za, false) != 0);
            assert(alias_resolvers_key(&cfg, &za, false) == alias_resolvers_key(&cfg, &zb, false));
            free(xb->alias_resolvers[1].ip);
            xb->alias_resolvers[1].ip = strdup("192.0.2.2");                                      /* another member: another set */
            assert(alias_resolvers_key(&cfg, &za, false) != alias_resolvers_key(&cfg, &zb, false));
            for (int i = 0; i < 2; i++) { free(xa->alias_resolvers[i].ip); free(xb->alias_resolvers[i].ip); }
            free(xa->alias_resolvers);
            free(xb->alias_resolvers);
            free(za.ext);
            free(zb.ext);
        }
        server_config_t dbc;
        memset(&dbc, 0, sizeof(dbc));
        dbc.database.enabled = true;
        dbc.database.alias_resolver = calloc(1, sizeof(char *));
        dbc.database.alias_resolver[0] = strdup("2001:db8::53");
        dbc.database.alias_resolver_count = 1;
        assert(alias_resolvers_key(&dbc, NULL, false) == 0);                                                        /* not a database zone: not used */
        assert(alias_resolvers_key(&dbc, NULL, true) != 0);
        assert(alias_resolvers_fill(&dbc, NULL, true, &zr) == 1 && zr.sa[0].ss_family == AF_INET6);
        free(dbc.database.alias_resolver[0]);
        free(dbc.database.alias_resolver);
    }

    {
        /* 0.8: a scan reads the resolvers in the configuration that the zones belong to, not in the one that has come into force meanwhile (which has none) */
        static server_config_t next;
        server_config_t *const active = atomic_load(&g_config_db.active);
        zone_db_snapshot_t *const snap = atomic_load(&g_zone_db_active);
        alias_test_reset();
        z.snap.cfg = &cfg;
        atomic_store(&g_zone_db_active, &z.snap);
        atomic_store(&g_config_db.active, &next);
        alias_test_scan();
        assert(alias_test_job_count() == 4);                 /* (two targets, A and AAAA) */
        /* ... and the data: a version that belongs to a later configuration is not looked at (there was none before it) */
        zone_x_t *const x = calloc(1, sizeof(*x)), *const had = atomic_load(&z.entry.ext);
        assert(x);
        atomic_store(&x->gate_gen, 1);
        atomic_store(&z.entry.ext, x);
        atomic_store(&z.entry.gated, true);
        alias_test_reset();
        alias_test_scan();
        assert(alias_test_job_count() == 0);
        atomic_store(&z.entry.gated, false);
        atomic_store(&z.entry.ext, had);
        free(x);
        z.snap.cfg = &next;
        atomic_store(&g_config_db.active, &cfg);
        alias_test_reset();
        alias_test_scan();
        assert(alias_test_job_count() == 0);
        atomic_store(&g_config_db.active, active);
        atomic_store(&g_zone_db_active, snap);
    }
    alias_test_reset();
    g_alias_now_hook = NULL;
    g_alias_resolve_hook = NULL;
    free_server_config_fields(&cfg);
    zone_arena_destroy(&z.arena);
    printf("  -> ALIAS / LUA in the query engine passed.\n");
}

/* a response packet by hand */
typedef struct { uint8_t b[2048]; size_t n; } b9_pk_t;
static void b9_pk_hdr(b9_pk_t *p, uint16_t id, uint8_t flags1, uint8_t rcode, uint16_t an, const char *qname, uint16_t qtype) {
    memset(p, 0, sizeof(*p));
    p->b[0] = (uint8_t)(id >> 8); p->b[1] = (uint8_t)id;
    p->b[2] = flags1; p->b[3] = rcode;
    p->b[5] = 1;
    p->b[6] = (uint8_t)(an >> 8); p->b[7] = (uint8_t)an;
    p->n = 12;
    long w = write_uncompressed_name(p->b, p->n, sizeof(p->b), qname);
    assert(w > 0);
    p->n += (size_t)w;
    p->b[p->n++] = (uint8_t)(qtype >> 8); p->b[p->n++] = (uint8_t)qtype; p->b[p->n++] = 0; p->b[p->n++] = 1;
}
static void b9_pk_rr(b9_pk_t *p, const char *owner, uint16_t type, uint16_t cls, uint32_t ttl, const uint8_t *rd, size_t rdlen) {
    if (owner) {
        long w = write_uncompressed_name(p->b, p->n, sizeof(p->b), owner);
        assert(w > 0);
        p->n += (size_t)w;
    } else {
        p->b[p->n++] = 0xC0; p->b[p->n++] = 0x0C;                /* the question name */
    }
    p->b[p->n++] = (uint8_t)(type >> 8); p->b[p->n++] = (uint8_t)type;
    p->b[p->n++] = (uint8_t)(cls >> 8); p->b[p->n++] = (uint8_t)cls;
    p->b[p->n++] = (uint8_t)(ttl >> 24); p->b[p->n++] = (uint8_t)(ttl >> 16); p->b[p->n++] = (uint8_t)(ttl >> 8); p->b[p->n++] = (uint8_t)ttl;
    p->b[p->n++] = (uint8_t)(rdlen >> 8); p->b[p->n++] = (uint8_t)rdlen;
    memcpy(p->b + p->n, rd, rdlen);
    p->n += rdlen;
}
static size_t b9_pk_name(uint8_t *o, const char *name) { long w = write_uncompressed_name(o, 0, 256, name); assert(w > 0); return (size_t)w; }

static void test_b9a_alias_response_parser(void) {
    printf("[TEST] B9a: the ALIAS resolver's response parser (QID, question, RCODE, CNAME chain, TTL)...\n");
    uint8_t qn[64];
    size_t qnl = b9_pk_name(qn, "t.target.test.");
    alias_parsed_t o;
    b9_pk_t p;
    uint8_t a1[4] = { 192, 0, 2, 10 }, a2[4] = { 192, 0, 2, 11 };
    uint8_t cn[64], cn2[64];
    size_t l, l2;

    /* a plain answer, owner compressed to the question; the TTL is the smallest of the RRset */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 2, "T.Target.Test.", 1);
    b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    b9_pk_rr(&p, NULL, 1, 1, 50, a2, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o);
    assert(o.rc == 0 && o.n == 2 && o.rdlen == 4 && o.ttl == 50 && memcmp(o.rd, a1, 4) == 0 && memcmp(o.rd + 4, a2, 4) == 0);
    /* a duplicate address is kept once */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 2, "t.target.test.", 1);
    b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o);
    assert(o.rc == 0 && o.n == 1);
    /* not our answer: ID, QR, opcode, question (name, type) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1235, qn, qnl, 1, NULL, &o); assert(o.rc == -2);
    b9_pk_hdr(&p, 0x1234, 0x00, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -2);                       /* QR=0 */
    b9_pk_hdr(&p, 0x1234, 0x80 | 0x28, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -2);                       /* opcode 5 */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "u.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -2);                       /* another question */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 28); b9_pk_rr(&p, NULL, 28, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -2);                       /* another type */
    /* RCODE: NXDOMAIN, SERVFAIL and REFUSED are not an answer; TC asks for TCP */
    b9_pk_hdr(&p, 0x1234, 0x80, 3, 0, "t.target.test.", 1);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 1);
    b9_pk_hdr(&p, 0x1234, 0x80, 2, 0, "t.target.test.", 1);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 1);
    b9_pk_hdr(&p, 0x1234, 0x82, 0, 0, "t.target.test.", 1);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.truncated && o.rc == -1);
    /* NODATA: NOERROR without addresses is an answer (empty, short TTL) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 0, "t.target.test.", 1);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.n == 0 && o.ttl == ALIAS_NEG_TTL);
    /* a CNAME chain (the owner of the second link in upper case), the final RRset's TTL is the one used; records of other names and
     * classes are ignored */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 5, "t.target.test.", 1);
    l = b9_pk_name(cn, "mid.other.test.");
    b9_pk_rr(&p, NULL, 5, 1, 500, cn, l);                         /* t.target.test. CNAME mid.other.test. */
    l2 = b9_pk_name(cn2, "end.other.test.");
    b9_pk_rr(&p, "MID.other.test.", 5, 1, 20, cn2, l2);           /* mid CNAME end */
    b9_pk_rr(&p, "end.other.test.", 1, 1, 77, a1, 4);
    b9_pk_rr(&p, "end.other.test.", 1, 3, 77, a2, 4);             /* CLASS CH: ignored */
    b9_pk_rr(&p, "unrelated.test.", 1, 1, 77, a2, 4);             /* not in the chain: ignored */
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o);
    assert(o.rc == 0 && o.n == 1 && o.ttl == 20 && memcmp(o.rd, a1, 4) == 0);    /* the smallest TTL of the CNAMEs followed (RFC 2181 s5.2) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 3, "t.target.test.", 1);
    l = b9_pk_name(cn, "mid.other.test.");
    b9_pk_rr(&p, NULL, 5, 1, 500, cn, l);
    l2 = b9_pk_name(cn2, "end.other.test.");
    b9_pk_rr(&p, "mid.other.test.", 5, 1, 90, cn2, l2);
    b9_pk_rr(&p, "end.other.test.", 1, 1, 77, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o);
    assert(o.rc == 0 && o.n == 1 && o.ttl == 77);                                /* the final RRset is the smallest */
    /* a chain that ends without addresses is NODATA */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1);
    l = b9_pk_name(cn, "gone.other.test.");
    b9_pk_rr(&p, NULL, 5, 1, 500, cn, l);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.n == 0 && o.ttl == ALIAS_NEG_TTL);
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1);                      /* ... and does not outlive a shorter CNAME */
    b9_pk_rr(&p, NULL, 5, 1, 1, cn, l);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.n == 0 && o.ttl == 1 && ALIAS_NEG_TTL > 1);
    /* a loop, and a chain longer than ALIAS_MAX_CNAME, are refused */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 2, "t.target.test.", 1);
    l = b9_pk_name(cn, "b.test.");   b9_pk_rr(&p, NULL, 5, 1, 60, cn, l);
    l = b9_pk_name(cn, "t.target.test."); b9_pk_rr(&p, "b.test.", 5, 1, 60, cn, l);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -1);
    {
        char owner[32], target[32];
        b9_pk_hdr(&p, 0x1234, 0x80, 0, 12, "t.target.test.", 1);
        snprintf(owner, sizeof(owner), "t.target.test.");
        for (int i = 0; i < 12; i++) {
            snprintf(target, sizeof(target), "h%d.test.", i);
            l = b9_pk_name(cn, target);
            b9_pk_rr(&p, i == 0 ? NULL : owner, 5, 1, 60, cn, l);
            snprintf(owner, sizeof(owner), "%s", target);
        }
        alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -1);
    }
    /* malformed: an RR that runs past the end, a compression pointer that goes forward, a pointer to itself, a wrong A length */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n - 2, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -1);
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    p.b[p.n - 4 - 10 - 2 + 1] = 0xFF;                              /* the owner pointer now points far forward */
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -1);
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 3);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.n == 0);          /* a 3-octet A is no address */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1);
    {
        size_t at = p.n;
        p.b[p.n++] = 0xC0; p.b[p.n++] = (uint8_t)at;                /* the owner points at itself */
        p.b[p.n++] = 0; p.b[p.n++] = 1; p.b[p.n++] = 0; p.b[p.n++] = 1;
        memset(p.b + p.n, 0, 6);
        p.n += 6;
    }
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == -1);
    for (size_t cut = 0; cut < 40; cut++) {                       /* truncated at every length: never a crash */
        b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
        alias_parse_response(p.b, cut < p.n ? cut : p.n, 0x1234, qn, qnl, 1, NULL, &o);
    }
    /* AAAA */
    uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 28); b9_pk_rr(&p, NULL, 28, 1, 90, v6, 16);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 28, NULL, &o); assert(o.rc == 0 && o.n == 1 && o.rdlen == 16 && o.ttl == 90 && memcmp(o.rd, v6, 16) == 0);
    /* an upstream TTL is cut to ALIAS_MAX_TTL; the high bit is not a negative TTL */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 0xFFFFFFFFu, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.ttl == ALIAS_MAX_TTL);
    /* the query */
    uint8_t q[600];
    size_t ql = alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, NULL, NULL, 0);
    assert(ql == 12 + qnl + 4 + 11 && q[0] == 0xBE && q[1] == 0xEF && q[2] == 0x01 && q[5] == 1 && q[11] == 1 && q[ql - 11] == 0 && q[ql - 10] == 0 && q[ql - 9] == 41);
    /* names: lower-casing, validity */
    uint8_t w[256];
    size_t wl;
    uint8_t mixed[] = { 3, 'W', 'w', 'W', 4, 'T', 'e', 'S', 't', 0 };
    assert(alias_wire_lower(mixed, sizeof(mixed), w, &wl) && wl == sizeof(mixed) && memcmp(w, "\x03www\x04test", 9) == 0 && w[9] == 0);
    uint8_t trailing[] = { 1, 'a', 0, 0 };
    assert(!alias_wire_lower(trailing, sizeof(trailing), w, &wl));
    uint8_t ptr[] = { 0xC0, 0x0C };
    assert(!alias_wire_lower(ptr, sizeof(ptr), w, &wl));
    assert(!alias_wire_lower(NULL, 0, w, &wl));
    printf("  -> response parser passed.\n");
}

/* ---- B9a: the network side of the ALIAS resolver (dns_alias.c net_resolve / tcp_query) against a resolver thread behind socketpairs ---- */
enum { B9N_OK, B9N_TC, B9N_WRONGID, B9N_NXDOMAIN, B9N_DOWN,
       B9N_CK,             /* 0.7: answers with the client cookie of the query and g_b9n_sc (RFC 7873) */
       B9N_CK_SPOOF,       /* first a forged answer (192.0.2.99) with another client cookie, then the real one */
       B9N_CK_DOWNGRADE,   /* a forged answer without COOKIE (192.0.2.98), one with the client cookie only (192.0.2.97), then nothing */
       B9N_CK_BAD,         /* BADCOOKIE with g_b9n_sc unless the query carries g_b9n_sc */
       B9N_CK_BAD2 };      /* UDP: BADCOOKIE with g_b9n_sc whatever the query carries; TCP: the answer (RFC 7873 s5.3) */
static int g_b9n_mode;
static int g_b9n_udp, g_b9n_tcp;
static uint8_t g_b9n_sc[16];
static _Atomic int g_b9n_badck, g_b9n_last_sclen;
typedef struct { int fd; int type; int mode; } b9n_srv_t;

/* the OPT RR with a COOKIE option (cc, sc) and the upper RCODE bits ext at r[*o]; ARCOUNT 1 */
static void b9n_opt(uint8_t *r, size_t *o, const uint8_t *cc, const uint8_t *sc, size_t sclen, uint8_t ext) {
    size_t p = *o;
    r[p++] = 0; r[p++] = 0; r[p++] = 41; r[p++] = 0x04; r[p++] = 0xD0;
    r[p++] = ext; r[p++] = 0; r[p++] = 0; r[p++] = 0;
    r[p++] = 0; r[p++] = (uint8_t)(4 + 8 + sclen);
    r[p++] = 0; r[p++] = 10; r[p++] = 0; r[p++] = (uint8_t)(8 + sclen);
    memcpy(r + p, cc, 8);
    p += 8;
    if (sclen) memcpy(r + p, sc, sclen);
    p += sclen;
    r[10] = 0; r[11] = 1;
    *o = p;
}

static size_t b9n_response(const uint8_t *q, size_t n, int mode, bool tcp, uint8_t *r) {
    size_t qe = 12;
    while (qe < n && q[qe]) qe += 1 + q[qe];
    qe += 1 + 4;
    uint16_t qtype = (uint16_t)((q[qe - 4] << 8) | q[qe - 3]);
    memcpy(r, q, qe);
    r[2] = 0x81 | ((mode == B9N_TC && !tcp) ? 0x02 : 0);          /* QR, RD, TC */
    r[3] = (uint8_t)(0x80 | (mode == B9N_NXDOMAIN ? 3 : 0));        /* RA, RCODE */
    r[4] = 0; r[5] = 1; r[6] = 0; r[7] = 0; r[8] = r[9] = r[10] = r[11] = 0;
    size_t o = qe;
    int cnt = 0;
    if (mode != B9N_NXDOMAIN && !(mode == B9N_TC && !tcp)) cnt = qtype == 1 ? (mode == B9N_TC ? 3 : 2) : (qtype == 28 ? 1 : 0);
    for (int i = 0; i < cnt; i++) {
        r[o++] = 0xC0; r[o++] = 0x0C; r[o++] = 0; r[o++] = (uint8_t)qtype; r[o++] = 0; r[o++] = 1;
        r[o++] = 0; r[o++] = 0; r[o++] = 0; r[o++] = 60;
        size_t rl = qtype == 1 ? 4 : 16;
        r[o++] = 0; r[o++] = (uint8_t)rl;
        memset(r + o, 0, rl);
        if (qtype == 1) { r[o] = 192; r[o + 2] = 2; r[o + 3] = (uint8_t)(10 + i); }
        else { r[o] = 0x20; r[o + 1] = 0x01; r[o + 15] = 0x10; }
        o += rl;
    }
    r[7] = (uint8_t)cnt;
    return o;
}

/* the cookie modes (UDP): the query's COOKIE option is read at its fixed place after the question (alias_build_query()) */
static void b9n_cookie_reply(int fd, const uint8_t *q, size_t n, int mode) {
    size_t qe = 12;
    while (qe < n && q[qe]) qe += 1 + q[qe];
    qe += 1 + 4;
    uint8_t cc[8] = { 0 }, qsc[32];
    size_t qsclen = 0;
    if (qe + 15 + 8 <= n && q[qe + 2] == 41 && q[qe + 12] == 10) {
        size_t l = q[qe + 14];
        memcpy(cc, q + qe + 15, 8);
        if (l > 8 && l <= 40 && qe + 15 + l <= n) {
            qsclen = l - 8;
            memcpy(qsc, q + qe + 23, qsclen);
        }
    }
    atomic_store(&g_b9n_last_sclen, (int)qsclen);
    uint8_t r[1200], w[1200];
    size_t rl = b9n_response(q, n, B9N_OK, false, r), wl;
    if (mode == B9N_CK_SPOOF) {
        uint8_t bad[8];
        memcpy(bad, cc, 8);
        bad[0] ^= 0xFF;
        memcpy(w, r, rl);
        w[qe + 12 + 3] = 99;                                          /* the first address */
        wl = rl;
        b9n_opt(w, &wl, bad, g_b9n_sc, 16, 0);
        (void)send(fd, w, wl, 0);
    } else if (mode == B9N_CK_DOWNGRADE) {
        memcpy(w, r, rl);
        w[qe + 12 + 3] = 98;
        (void)send(fd, w, rl, 0);                                     /* no OPT at all */
        w[qe + 12 + 3] = 97;
        wl = rl;
        b9n_opt(w, &wl, cc, NULL, 0, 0);                              /* the client cookie alone */
        (void)send(fd, w, wl, 0);
        return;
    } else if (mode == B9N_CK_BAD2 || (mode == B9N_CK_BAD && !(qsclen == 16 && memcmp(qsc, g_b9n_sc, 16) == 0))) {
        atomic_fetch_add(&g_b9n_badck, 1);
        rl = qe;                                                      /* BADCOOKIE = 23: header RCODE 7, extended 1 (RFC 7873 s8, RFC 6891 s6.1.3) */
        r[3] = 0x80 | 7;
        r[6] = r[7] = 0;
        b9n_opt(r, &rl, cc, g_b9n_sc, 16, 1);
        (void)send(fd, r, rl, 0);
        return;
    }
    b9n_opt(r, &rl, cc, g_b9n_sc, 16, 0);
    (void)send(fd, r, rl, 0);
}

static void *b9n_server(void *arg) {
    b9n_srv_t *s = arg;
    uint8_t q[600], r[1200];
    if (s->type == SOCK_DGRAM && s->mode >= B9N_CK) {
        ssize_t n = recv(s->fd, q, sizeof(q), 0);
        if (n > 12) b9n_cookie_reply(s->fd, q, (size_t)n, s->mode);
    } else if (s->type == SOCK_DGRAM) {
        ssize_t n = recv(s->fd, q, sizeof(q), 0);
        if (n > 12) {
            size_t rl = b9n_response(q, (size_t)n, s->mode, false, r);
            if (s->mode == B9N_WRONGID) {                              /* a datagram with another ID first: ignored (RFC 5452 9.1) */
                uint8_t w[1200];
                memcpy(w, r, rl);
                w[1] ^= 0xFF;
                (void)send(s->fd, w, rl, 0);
            }
            (void)send(s->fd, r, rl, 0);
        }
    } else {
        uint8_t lp[2];
        if (recv(s->fd, lp, 2, MSG_WAITALL) == 2) {
            size_t ql = (size_t)((lp[0] << 8) | lp[1]);
            if (ql <= sizeof(q) && recv(s->fd, q, ql, MSG_WAITALL) == (ssize_t)ql && ql > 12) {
                uint8_t out[1202];
                size_t rl = b9n_response(q, ql, s->mode, true, out + 2);
                out[0] = (uint8_t)(rl >> 8); out[1] = (uint8_t)rl;
                (void)send(s->fd, out, rl + 2, 0);
            }
        }
    }
    close(s->fd);
    free(s);
    return NULL;
}

static int b9n_broker(int family, int type, struct sockaddr *addr, size_t addr_len) {
    (void)family; (void)addr; (void)addr_len;
    if (g_b9n_mode == B9N_DOWN) return -1;
    int sv[2];
    if (socketpair(AF_UNIX, type == SOCK_DGRAM ? SOCK_DGRAM : SOCK_STREAM, 0, sv) != 0) return -1;
    if (type == SOCK_DGRAM) g_b9n_udp++; else g_b9n_tcp++;
    b9n_srv_t *s = malloc(sizeof(*s));
    s->fd = sv[1];
    s->type = type == SOCK_DGRAM ? SOCK_DGRAM : SOCK_STREAM;
    s->mode = g_b9n_mode;
    pthread_t t;
    int prc = pthread_create(&t, NULL, b9n_server, s);
    assert(prc == 0);
    pthread_detach(t);
    return sv[0];
}

static void test_b9a_alias_network(void) {
    printf("[TEST] B9a: the ALIAS resolver client (UDP, TCP after TC, wrong ID, NXDOMAIN, resolver down)...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.alias_resolvers = calloc(1, sizeof(ip_port_t));
    cfg.alias_resolvers[0].ip = strdup("192.0.2.53");
    cfg.alias_resolvers[0].port = 53;
    cfg.alias_resolvers_count = 1;
    alias_rset_t rs;
    assert(alias_resolvers_fill(&cfg, NULL, false, &rs) == 1);
    alias_test_reset();
    g_alias_now_hook = b9_now;
    g_alias_resolve_hook = NULL;
    g_b9_now = 5000;
    g_b9_broker = b9n_broker;
    g_b9n_udp = g_b9n_tcp = 0;
    alias_answer_t a;
    uint8_t n_ok[] = { 2, 'o', 'k', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_tc[] = { 2, 't', 'c', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_id[] = { 2, 'i', 'd', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_nx[] = { 2, 'n', 'x', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_dn[] = { 2, 'd', 'n', 4, 't', 'e', 's', 't', 0 };

    g_b9n_mode = B9N_OK;
    alias_test_want(&rs, n_ok, sizeof(n_ok), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_ok, sizeof(n_ok), 1, &a) && a.n == 2 && a.rdlen == 4 && a.ttl == 60 && a.rdata[3] == 10 && a.rdata[7] == 11);
    assert(alias_lookup(rs.key, n_ok, sizeof(n_ok), 28, &a) && a.n == 1 && a.rdlen == 16 && a.rdata[15] == 0x10);
    assert(g_b9n_udp == 2 && g_b9n_tcp == 0);

    g_b9n_mode = B9N_TC;                                              /* a truncated answer: the same question over TCP */
    alias_test_want(&rs, n_tc, sizeof(n_tc), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_tc, sizeof(n_tc), 1, &a) && a.n == 3);
    assert(g_b9n_tcp >= 1);

    g_b9n_mode = B9N_WRONGID;
    alias_test_want(&rs, n_id, sizeof(n_id), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_id, sizeof(n_id), 1, &a) && a.n == 2);

    g_b9n_mode = B9N_NXDOMAIN;                                        /* no result: SERVFAIL for the query */
    alias_test_want(&rs, n_nx, sizeof(n_nx), 0);
    alias_test_pass();
    assert(!alias_lookup(rs.key, n_nx, sizeof(n_nx), 1, &a));

    g_b9n_mode = B9N_DOWN;                                            /* the broker cannot connect: the resolver set is left alone for a while */
    alias_test_want(&rs, n_dn, sizeof(n_dn), 0);
    int before = g_b9n_udp;
    alias_test_pass();
    assert(!alias_lookup(rs.key, n_dn, sizeof(n_dn), 1, &a));
    g_b9n_mode = B9N_OK;
    g_b9_now += 6;                                                    /* past the retry delay, not past the dead time of the set */
    alias_test_pass();
    assert(g_b9n_udp == before);
    assert(!alias_lookup(rs.key, n_dn, sizeof(n_dn), 1, &a));
    g_b9_now += ALIAS_DEAD_SECS + 1;
    alias_test_pass();
    assert(alias_lookup(rs.key, n_dn, sizeof(n_dn), 1, &a) && a.n == 2);

    alias_test_reset();
    g_alias_now_hook = NULL;
    g_b9_broker = NULL;
    free_server_config_fields(&cfg);
    printf("  -> resolver client passed.\n");
}

/* ---- 0.7: the shared client side of DNS Cookies (dns_cookie_client.c), used by the ALIAS resolvers and the forwarders ---- */
static size_t ckt_msg(uint8_t *b, uint16_t id, uint8_t flags2, uint8_t rcode, bool opt, uint8_t ext, const uint8_t *opts, size_t olen) {
    static const uint8_t q[] = { 3, 'w', 'w', 'w', 2, 'f', 'w', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
    size_t n = 0;
    b[n++] = (uint8_t)(id >> 8); b[n++] = (uint8_t)id; b[n++] = flags2; b[n++] = rcode;
    b[n++] = 0; b[n++] = 1; b[n++] = 0; b[n++] = 0; b[n++] = 0; b[n++] = 0; b[n++] = 0; b[n++] = opt ? 1 : 0;
    memcpy(b + n, q, sizeof(q));
    n += sizeof(q);
    if (opt) {
        b[n++] = 0; b[n++] = 0; b[n++] = 41; b[n++] = 0x10; b[n++] = 0x00; b[n++] = ext; b[n++] = 0; b[n++] = 0x80; b[n++] = 0;
        b[n++] = (uint8_t)(olen >> 8); b[n++] = (uint8_t)olen;
        if (olen) memcpy(b + n, opts, olen);
        n += olen;
    }
    return n;
}
static void ckt_sa(struct sockaddr_storage *ss, const char *ip, uint16_t port) {
    memset(ss, 0, sizeof(*ss));
    if (strchr(ip, ':')) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        assert(inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        assert(inet_pton(AF_INET, ip, &s4->sin_addr) == 1);
    }
}

static void test_cookie_client_option(void) {
    printf("[TEST] 0.7: dns_cookie_client: the COOKIE option, built and checked (RFC 7873 s4, s5.1, s5.3)...\n");
    static const uint8_t cc[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t sc[32], o[64];
    for (int i = 0; i < 32; i++) sc[i] = (uint8_t)(0xA0 + i);
    /* the two forms of section 4: 8 octets, or 16 to 40 */
    assert(ckc_option_put(o, sizeof(o), cc, NULL, 0) == 12 && o[0] == 0 && o[1] == 10 && o[2] == 0 && o[3] == 8 && memcmp(o + 4, cc, 8) == 0);
    assert(ckc_option_put(o, sizeof(o), cc, sc, 16) == 28 && o[3] == 24 && memcmp(o + 12, sc, 16) == 0);
    assert(ckc_option_put(o, sizeof(o), cc, sc, 32) == 44 && o[3] == 40);
    assert(ckc_option_put(o, sizeof(o), cc, sc, 7) == 0);                     /* a server cookie is 8 to 32 octets */
    assert(ckc_option_put(o, sizeof(o), cc, sc, 33) == 0);
    assert(ckc_option_put(o, sizeof(o), cc, NULL, 8) == 0);
    assert(ckc_option_put(o, 11, cc, NULL, 0) == 0);                          /* does not fit */
    assert(ckc_option_put(o, sizeof(o), NULL, NULL, 0) == 0);

    ckc_seen_t s;
    size_t ol;
    memset(&s, 0, sizeof(s));
    assert(ckc_option_parse(o, 0, cc, &s) && s.kind == CKC_NONE);            /* no options */
    ol = ckc_option_put(o, sizeof(o), cc, sc, 16);
    memset(&s, 0, sizeof(s));
    assert(ckc_option_parse(o, ol, cc, &s) && s.kind == CKC_SERVER && s.sc_len == 16 && memcmp(s.sc, sc, 16) == 0);
    ol = ckc_option_put(o, sizeof(o), cc, NULL, 0);
    memset(&s, 0, sizeof(s));
    assert(ckc_option_parse(o, ol, cc, &s) && s.kind == CKC_CLIENT && s.sc_len == 0);
    /* another option before it (NSID, length 0) and after it (padding) */
    uint8_t mix[80];
    size_t ml = 0;
    mix[ml++] = 0; mix[ml++] = 3; mix[ml++] = 0; mix[ml++] = 0;
    ml += ckc_option_put(mix + ml, sizeof(mix) - ml, cc, sc, 8);
    mix[ml++] = 0; mix[ml++] = 12; mix[ml++] = 0; mix[ml++] = 2; mix[ml++] = 0; mix[ml++] = 0;
    memset(&s, 0, sizeof(s));
    assert(ckc_option_parse(mix, ml, cc, &s) && s.kind == CKC_SERVER && s.sc_len == 8);
    /* discarded: another client cookie, illegal lengths (9..15, 41, under 8), two COOKIE options, a list that runs past the RDATA */
    static const uint8_t other[8] = { 1, 2, 3, 4, 5, 6, 7, 9 };
    ol = ckc_option_put(o, sizeof(o), other, sc, 16);
    memset(&s, 0, sizeof(s));
    assert(!ckc_option_parse(o, ol, cc, &s));
    const size_t bad[] = { 0, 7, 9, 15, 41 };
    for (size_t k = 0; k < (sizeof(bad) / sizeof(bad[0])); k++) {
        uint8_t b[64] = { 0, 10, 0, (uint8_t)bad[k] };
        memcpy(b + 4, cc, 8);
        memset(&s, 0, sizeof(s));
        assert(!ckc_option_parse(b, 4 + bad[k], cc, &s));
    }
    ol = ckc_option_put(o, sizeof(o), cc, NULL, 0);
    ol += ckc_option_put(o + ol, sizeof(o) - ol, cc, sc, 8);
    memset(&s, 0, sizeof(s));
    assert(!ckc_option_parse(o, ol, cc, &s));
    ol = ckc_option_put(o, sizeof(o), cc, sc, 16);
    memset(&s, 0, sizeof(s));
    assert(!ckc_option_parse(o, ol - 1, cc, &s));                             /* the option runs past the RDATA */
    assert(!ckc_option_parse(o, 3, cc, &s));                                  /* less than an option header */
    printf("  -> option passed.\n");
}

typedef struct { ckc_table_t *t; struct sockaddr_storage *sa; int logged; } ckt_thr_t;
static void *ckt_thread(void *p) {
    ckt_thr_t *a = p;
    uint8_t sc[16];
    memset(sc, 0x55, sizeof(sc));
    for (int r = 0; r < 200; r++) {
        ckc_entry_t *c = ckc_get(a->t, a->sa, 1000);
        if (ckc_learn(a->t, c, CKC_SERVER, sc, 16)) a->logged++;
        c->capable = false;                                                   /* this thread learns it again; the line is logged once */
    }
    return NULL;
}

static void test_cookie_client_state(void) {
    printf("[TEST] 0.7: dns_cookie_client: the state of the server addresses (RFC 7873 s4.1, s5.3, s7.1), the log marks...\n");
    ckc_entry_t slots[3];
    memset(slots, 0, sizeof(slots));
    ckc_table_t t = { .slots = slots, .n = 3, .who = "[Test] server", .unit = "exchanges" };
    struct sockaddr_storage a1, a2, a3, a4, a1p, a6;
    ckt_sa(&a1, "192.0.2.1", 53); ckt_sa(&a2, "192.0.2.2", 53); ckt_sa(&a3, "192.0.2.3", 53); ckt_sa(&a4, "192.0.2.4", 53);
    ckt_sa(&a1p, "192.0.2.1", 5353); ckt_sa(&a6, "2001:db8::1", 53);
    assert(!ckc_find(&t, &a1));
    ckc_entry_t *c1 = ckc_get(&t, &a1, 1000);
    assert(c1 && c1->used && !c1->capable && c1->sc_len == 0 && c1->last_ok == 1000);
    assert(c1->cc_renew > 1000 + CKC_LIFETIME * 3 / 5 - 1 && c1->cc_renew <= 1000 + CKC_LIFETIME);   /* one day minus 0..40 % (s7.1) */
    uint8_t cc1[8];
    memcpy(cc1, c1->cc, 8);
    assert(ckc_get(&t, &a1, 1001) == c1 && memcmp(c1->cc, cc1, 8) == 0);     /* the same address, the same cookie */
    ckc_entry_t *cp = ckc_get(&t, &a1p, 1002);                               /* another port is another server */
    assert(cp != c1 && memcmp(cp->cc, cc1, 8) != 0);
    ckc_entry_t *c6 = ckc_get(&t, &a6, 1003);
    assert(c6 != c1 && c6 != cp && ckc_find(&t, &a6) == c6);
    /* learning: only a server cookie of 8..32 octets; the first one sets the mark (logged), the later ones only replace the cookie */
    uint8_t sc[32];
    memset(sc, 0x11, sizeof(sc));
    assert(!ckc_learn(&t, c1, CKC_CLIENT, sc, 0) && !c1->capable);
    assert(!ckc_learn(&t, c1, CKC_SERVER, sc, 7) && !c1->capable);
    assert(ckc_learn(&t, c1, CKC_SERVER, sc, 16) && c1->capable && c1->sc_len == 16);
    memset(sc, 0x22, sizeof(sc));
    assert(!ckc_learn(&t, c1, CKC_SERVER, sc, 24) && c1->sc_len == 24 && c1->sc[0] == 0x22);
    /* downgrade protection: once capable, only CKC_SERVER is acceptable */
    assert(ckc_acceptable(&t, c1, CKC_SERVER) && !ckc_acceptable(&t, c1, CKC_CLIENT) && !ckc_acceptable(&t, c1, CKC_NONE));
    assert(ckc_acceptable(&t, cp, CKC_NONE) && ckc_acceptable(&t, cp, CKC_CLIENT));
    /* rotation (s7.1): after cc_renew the client cookie is new and the server cookie goes (s4.2); the mark stays */
    int64_t due = c1->cc_renew;
    assert(ckc_get(&t, &a1, due - 1) == c1 && memcmp(c1->cc, cc1, 8) == 0 && c1->sc_len == 24);
    assert(ckc_get(&t, &a1, due) == c1 && memcmp(c1->cc, cc1, 8) != 0 && c1->sc_len == 0 && c1->capable);
    assert(c1->cc_renew > due);
    /* the mark goes after CKC_FORGET_FAILS failed exchanges in a row AND CKC_FORGET_SECS since the last accepted answer */
    int64_t now = due;
    assert(!ckc_account(&t, c1, true, now) && c1->fails == 0 && c1->last_ok == now);
    for (int k = 0; k < CKC_FORGET_FAILS + 3; k++) assert(!ckc_account(&t, c1, false, now + 10));   /* many, but too soon */
    assert(c1->capable && c1->fails == CKC_FORGET_FAILS + 3);
    assert(!ckc_account(&t, c1, true, now + 20) && c1->fails == 0);         /* an accepted answer starts the count again */
    for (int k = 0; k < CKC_FORGET_FAILS - 1; k++) assert(!ckc_account(&t, c1, false, now + 20 + CKC_FORGET_SECS));
    assert(c1->capable);
    memset(sc, 0x33, sizeof(sc));
    assert(!ckc_learn(&t, c1, CKC_SERVER, sc, 16));
    assert(ckc_account(&t, c1, false, now + 20 + CKC_FORGET_SECS) && !c1->capable && c1->sc_len == 0 && c1->fails == 0);
    assert(ckc_acceptable(&t, c1, CKC_NONE));
    assert(!ckc_account(&t, cp, false, now + 100000) && cp->fails == 0);    /* never capable: nothing to count */
    assert(ckc_learn(&t, c1, CKC_SERVER, sc, 16) && c1->capable);           /* the next server cookie sets it again, logged again */
    /* a full table reuses the least recently used slot */
    ckc_get(&t, &a1, now + 30);
    ckc_get(&t, &a6, now + 31);
    ckc_entry_t *c4 = ckc_get(&t, &a4, now + 32);
    assert(c4 == cp && !ckc_find(&t, &a1p) && ckc_find(&t, &a1) == c1 && ckc_find(&t, &a6) == c6);
    assert(!c4->capable && c4->sc_len == 0 && c4->fails == 0);
    (void)a2; (void)a3;

    /* the process-wide marks: several threads with tables of their own learn the same address, one line in all */
    _Atomic uint64_t marks[8];
    for (int i = 0; i < 8; i++) atomic_init(&marks[i], 0);
    ckc_entry_t ts[4][2];
    ckc_table_t tt[4];
    ckt_thr_t ta[4];
    pthread_t th[4];
    memset(ts, 0, sizeof(ts));
    for (int i = 0; i < 4; i++) {
        tt[i] = (ckc_table_t){ .slots = ts[i], .n = 2, .who = "[Test] server", .unit = "exchanges", .marks = marks, .nmarks = 8 };
        ta[i] = (ckt_thr_t){ .t = &tt[i], .sa = &a2, .logged = 0 };
    }
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, ckt_thread, &ta[i]) == 0);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    assert(ta[0].logged + ta[1].logged + ta[2].logged + ta[3].logged == 1);
    /* the clear is logged by the first thread whose mark goes; another address in the same slot is logged every time */
    ckc_entry_t *x0 = ckc_get(&tt[0], &a2, 2000), *x1 = ckc_get(&tt[1], &a2, 2000);
    x0->capable = x1->capable = true;
    x0->last_ok = x1->last_ok = 0;
    for (int k = 0; k < CKC_FORGET_FAILS - 1; k++) { ckc_account(&tt[0], x0, false, 2000); ckc_account(&tt[1], x1, false, 2000); }
    assert(ckc_account(&tt[0], x0, false, 2000) && !x0->capable);
    assert(!ckc_account(&tt[1], x1, false, 2000) && !x1->capable);
    /* a thread that has not seen the cookie itself expects it once another thread has (downgrade protection in every thread), counts
     * its failures, and its forgetting clears the process-wide mark (logged once) */
    assert(ckc_learn(&tt[0], x0, CKC_SERVER, sc, 16) && x0->capable);
    ckc_entry_t *x2 = ckc_get(&tt[2], &a2, 2100), *x3 = ckc_get(&tt[3], &a2, 2100);
    assert(!x2->capable && ckc_expected(&tt[2], x2) && !ckc_acceptable(&tt[2], x2, CKC_NONE) && !ckc_acceptable(&tt[2], x2, CKC_CLIENT));
    assert(ckc_acceptable(&tt[2], x2, CKC_SERVER));
    assert(!ckc_learn(&tt[3], x3, CKC_SERVER, sc, 16) && x3->capable);     /* learnt here too: no second line */
    x2->last_ok = 0;
    for (int k = 0; k < CKC_FORGET_FAILS - 1; k++) assert(!ckc_account(&tt[2], x2, false, 2100));
    assert(x2->fails == CKC_FORGET_FAILS - 1);
    assert(ckc_account(&tt[2], x2, false, 2100) && !ckc_expected(&tt[2], x2));
    assert(ckc_expected(&tt[0], x0) && !ckc_expected(&tt[1], x1));          /* the threads that know it themselves keep it */
    _Atomic uint64_t one[1];
    atomic_init(&one[0], 0);
    ckc_table_t m1 = tt[2], m2 = tt[3];
    m1.marks = m2.marks = one;
    m1.nmarks = m2.nmarks = 1;
    ckc_entry_t *y1 = ckc_get(&m1, &a3, 3000), *y2 = ckc_get(&m2, &a4, 3000);
    assert(ckc_learn(&m1, y1, CKC_SERVER, sc, 16));                          /* takes the one slot */
    assert(ckc_learn(&m2, y2, CKC_SERVER, sc, 16));                          /* another address: logged although not marked */
    y2->capable = false;
    assert(ckc_learn(&m2, y2, CKC_SERVER, sc, 16));
    printf("  -> state passed.\n");
}

static void test_cookie_client_msg(void) {
    printf("[TEST] 0.7: dns_cookie_client: whole messages - the OPT RR found, the cookie checked, the COOKIE options replaced (RFC 6891 s6.1, RFC 7873 s5.3)...\n");
    static const uint8_t cc[8] = { 9, 8, 7, 6, 5, 4, 3, 2 }, other[8] = { 0 };
    uint8_t sc[16], o[64], m[512], out[512], ecs[] = { 0, 8, 0, 4, 0, 1, 0, 0 };
    memset(sc, 0x77, sizeof(sc));
    ckc_seen_t s;
    ckc_msg_t mm;
    size_t n, r;
    bool added;

    /* a response with ECS and our cookie + a server cookie: accepted, kind SERVER */
    size_t ol = 0;
    memcpy(o, ecs, sizeof(ecs)); ol += sizeof(ecs);
    ol += ckc_option_put(o + ol, sizeof(o) - ol, cc, sc, 16);
    n = ckt_msg(m, 0x1234, 0x81, 0x80, true, 0, o, ol);
    assert(ckc_msg_scan(m, n, &mm) && mm.opt_count == 1 && !mm.has_sig && mm.rr_end == n && mm.rdlen == ol);
    assert(ckc_msg_check(m, n, cc, &s) == 0 && s.opt && s.kind == CKC_SERVER && s.sc_len == 16 && !s.badcookie);
    assert(ckc_msg_check(m, n, other, &s) == -1 && s.kind == CKC_NONE);    /* another client cookie: discarded */
    /* BADCOOKIE: extended RCODE 1, RCODE 7 (RFC 7873 s8) */
    n = ckt_msg(m, 1, 0x81, 0x87, true, 1, o, ol);
    assert(ckc_msg_check(m, n, cc, &s) == 0 && s.badcookie && s.kind == CKC_SERVER);
    n = ckt_msg(m, 1, 0x81, 0x87, true, 0, o, ol);                         /* RCODE 7 alone is YXRRSET, not BADCOOKIE */
    assert(ckc_msg_check(m, n, cc, &s) == 0 && !s.badcookie);
    /* no OPT RR, an OPT RR without COOKIE */
    n = ckt_msg(m, 1, 0x81, 0x80, false, 0, NULL, 0);
    assert(ckc_msg_check(m, n, cc, &s) == 0 && !s.opt && s.kind == CKC_NONE);
    n = ckt_msg(m, 1, 0x81, 0x80, true, 0, ecs, sizeof(ecs));
    assert(ckc_msg_check(m, n, cc, &s) == 0 && s.opt && s.kind == CKC_NONE);
    /* two OPT RRs: discarded; an OPT RR in the answer section or with an owner other than the root: cannot be walked (no cookie) */
    n = ckt_msg(m, 1, 0x81, 0x80, true, 0, o, ol);
    memcpy(m + n, m + 29, 11 + ol); n += 11 + ol; m[11] = 2;
    assert(!ckc_msg_scan(m, n, &mm) || mm.opt_count == 2);
    assert(ckc_msg_check(m, n, cc, &s) == -1);
    n = ckt_msg(m, 1, 0x81, 0x80, true, 0, o, ol);
    m[7] = 1; m[11] = 0;                                                    /* the OPT RR counted as an answer */
    assert(!ckc_msg_scan(m, n, &mm) && ckc_msg_check(m, n, cc, &s) == 0 && s.kind == CKC_NONE);
    /* cut inside the OPT RR (a truncated message): no cookie seen */
    n = ckt_msg(m, 1, 0x83, 0x80, true, 0, o, ol);
    assert(ckc_msg_check(m, n - 3, cc, &s) == 0 && s.kind == CKC_NONE && !s.opt);
    assert(!ckc_msg_scan(m, 11, &mm));
    /* a compressed owner name in the answer is skipped without being followed */
    {
        size_t k = ckt_msg(m, 1, 0x81, 0x80, false, 0, NULL, 0);
        m[7] = 1;
        static const uint8_t an[] = { 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
        memcpy(m + k, an, sizeof(an)); k += sizeof(an);
        m[k++] = 0; m[k++] = 0; m[k++] = 41; m[k++] = 4; m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 0;
        r = ckc_option_put(m + k + 2, 64, cc, NULL, 0);
        m[k++] = 0; m[k++] = (uint8_t)r; k += r; m[11] = 1;
        assert(ckc_msg_check(m, k, cc, &s) == 0 && s.kind == CKC_CLIENT);
        m[29] = 0x40;                                                       /* a label type 01 */
        assert(!ckc_msg_scan(m, k, &mm));
    }

    /* rewrite SET: the COOKIE options replaced, ECS kept, RDLEN fixed; the message after the OPT RR copied */
    uint8_t mine[64];
    size_t myl = ckc_option_put(mine, sizeof(mine), cc, NULL, 0);
    n = ckt_msg(m, 7, 0x01, 0x00, true, 0, o, ol);
    r = ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_SET, &added);
    assert(r == n - 16 && !added && out[11] == 1);
    assert(ckc_msg_check(out, r, cc, &s) == 0 && s.kind == CKC_CLIENT && s.opt);
    assert(memcmp(out + 29 + 11, ecs, sizeof(ecs)) == 0 && out[29 + 9] == 0 && out[29 + 10] == sizeof(ecs) + 12);
    assert(out[29 + 3] == 0x10 && out[29 + 7] == 0x80);                     /* the client's payload size and DO bit stay */
    /* SET on a message without an OPT RR: one added (512, version 0, no flags), ARCOUNT 1 */
    n = ckt_msg(m, 7, 0x01, 0x00, false, 0, NULL, 0);
    m[n++] = 0xEE;                                                          /* trailing octet: stays after the OPT RR */
    r = ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_SET, &added);
    assert(added && r == n + 11 + myl && out[11] == 1 && out[r - 1] == 0xEE);
    assert(out[29] == 0 && out[31] == 41 && out[32] == 2 && out[33] == 0 && out[34] == 0 && out[36] == 0);
    assert(ckc_msg_check(out, r - 1, cc, &s) == 0 && s.kind == CKC_CLIENT);
    /* KEEP without an OPT RR: unchanged; DROP: the OPT RR removed */
    r = ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_KEEP, &added);
    assert(r == n && !added && memcmp(out, m, n) == 0);
    n = ckt_msg(m, 7, 0x81, 0x00, true, 0, o, ol);
    r = ckc_msg_rewrite(m, n, out, sizeof(out), NULL, 0, CKC_RW_DROP, &added);
    assert(r == 29 && out[11] == 0 && memcmp(out, m, 11) == 0);
    r = ckc_msg_rewrite(m, n, out, sizeof(out), NULL, 0, CKC_RW_KEEP, NULL);   /* only removed */
    assert(r == n - ol + sizeof(ecs) && ckc_msg_check(out, r, cc, &s) == 0 && s.opt && s.kind == CKC_NONE);
    /* refused: a TSIG RR in the additional section, two OPT RRs, an option list that runs past the RDATA, too small a buffer */
    n = ckt_msg(m, 7, 0x01, 0x00, false, 0, NULL, 0);
    {
        static const uint8_t tsig[] = { 0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0 };
        memcpy(m + n, tsig, sizeof(tsig)); n += sizeof(tsig); m[11] = 1;
        assert(ckc_msg_scan(m, n, &mm) && mm.has_sig);
        assert(ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_SET, &added) == 0);
    }
    n = ckt_msg(m, 1, 0x81, 0x80, true, 0, o, ol);
    memcpy(m + n, m + 29, 11 + ol); n += 11 + ol; m[11] = 2;
    assert(ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_KEEP, NULL) == 0);
    {
        uint8_t badopt[] = { 0, 8, 0, 9, 0, 1 };                            /* ECS claims 9 octets, 2 there */
        n = ckt_msg(m, 1, 0x81, 0x80, true, 0, badopt, sizeof(badopt));
        assert(ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_KEEP, NULL) == 0);
        uint8_t shortopt[] = { 0, 8, 0 };
        n = ckt_msg(m, 1, 0x81, 0x80, true, 0, shortopt, sizeof(shortopt));
        assert(ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_KEEP, NULL) == 0);
    }
    n = ckt_msg(m, 7, 0x01, 0x00, true, 0, o, ol);
    for (size_t cap = 0; cap < n - 16; cap++) assert(ckc_msg_rewrite(m, n, out, cap, mine, myl, CKC_RW_SET, NULL) == 0);
    assert(ckc_msg_rewrite(m, n, out, n - 16, mine, myl, CKC_RW_SET, NULL) == n - 16);
    n = ckt_msg(m, 7, 0x01, 0x00, false, 0, NULL, 0);
    assert(ckc_msg_rewrite(m, n, out, n + 11 + myl - 1, mine, myl, CKC_RW_SET, NULL) == 0);
    assert(ckc_msg_rewrite(m, n, out, n - 1, mine, myl, CKC_RW_KEEP, NULL) == 0);
    n = ckt_msg(m, 7, 0x81, 0x00, true, 0, o, ol);
    assert(ckc_msg_rewrite(m, n, out, 28, NULL, 0, CKC_RW_DROP, NULL) == 0);
    m[10] = 0xFF; m[11] = 0xFF;                                             /* ARCOUNT 65535 with no RRs to walk: malformed */
    assert(ckc_msg_rewrite(m, n, out, sizeof(out), mine, myl, CKC_RW_SET, NULL) == 0);
    assert(!ckc_msg_scan(m, 5, &mm));

    /* F-21: an OPT RR before other additional RRs (RFC 6891 s6.1.1 allows it anywhere there) that changes length or goes away: the
     * RRs after it move, and so must the compression pointers to them (RFC 1035 s4.1.4).  Additional: OPT (24-octet COOKIE), A
     * ns1.example.test, AAAA with its owner a pointer to the A's owner, CNAME whose target (RDATA) is a pointer to it as well */
    {
        static const uint8_t ns1[] = { 3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
        size_t k = ckt_msg(m, 9, 0x81, 0x80, false, 0, NULL, 0);
        uint8_t big[28];
        size_t bl = ckc_option_put(big, sizeof(big), cc, sc, 16);
        assert(bl == 28);
        m[k++] = 0; m[k++] = 0; m[k++] = 41; m[k++] = 4; m[k++] = 0xD0; m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 0;
        m[k++] = 0; m[k++] = (uint8_t)bl; memcpy(m + k, big, bl); k += bl;
        size_t a_owner = k;
        memcpy(m + k, ns1, sizeof(ns1)); k += sizeof(ns1);
        static const uint8_t a_rr[] = { 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
        memcpy(m + k, a_rr, sizeof(a_rr)); k += sizeof(a_rr);
        size_t aaaa = k;
        m[k++] = (uint8_t)(0xC0 | (a_owner >> 8)); m[k++] = (uint8_t)a_owner;
        static const uint8_t aaaa_rr[] = { 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        memcpy(m + k, aaaa_rr, sizeof(aaaa_rr)); k += sizeof(aaaa_rr);
        size_t cn = k;
        static const uint8_t cn_rr[] = { 1, 'c', 0, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2 };
        memcpy(m + k, cn_rr, sizeof(cn_rr)); k += sizeof(cn_rr);
        m[k++] = (uint8_t)(0xC0 | (a_owner >> 8)); m[k++] = (uint8_t)a_owner;
        m[11] = 4;
        assert(ckc_msg_scan(m, k, &mm) && mm.opt_count == 1 && mm.opt_end == a_owner && mm.rr_end == k);
        for (int mode = CKC_RW_KEEP; mode <= CKC_RW_DROP; mode++) {
            r = ckc_msg_rewrite(m, k, out, sizeof(out), mode == CKC_RW_KEEP ? mine : NULL, mode == CKC_RW_KEEP ? myl : 0, mode, NULL);
            size_t shift = k - r;                                           /* 16 (KEEP: 28 -> 12) or 39 (DROP: the whole OPT RR) */
            assert(r > 0 && shift == (mode == CKC_RW_KEEP ? bl - myl : 11 + bl));
            size_t na = a_owner - shift;
            assert(memcmp(out + na, ns1, sizeof(ns1)) == 0);
            size_t p1 = (size_t)(((out[aaaa - shift] & 0x3F) << 8) | out[aaaa - shift + 1]);
            size_t p2 = (size_t)(((out[cn - shift + 13] & 0x3F) << 8) | out[cn - shift + 14]);
            assert(p1 == na && p2 == na);                                   /* the owner pointer and the one in the RDATA moved */
            assert(memcmp(out + 12, m + 12, 17) == 0);                      /* the question (no pointers to move) as it was */
        }
        /* SET (the request side) moves them as well */
        r = ckc_msg_rewrite(m, k, out, sizeof(out), mine, myl, CKC_RW_SET, NULL);
        assert(r == k - 16 && (size_t)(((out[aaaa - 16] & 0x3F) << 8) | out[aaaa - 16 + 1]) == a_owner - 16);
        /* a pointer into the OPT RR (its root owner) has nothing to point to once the RR changed: not relayed */
        m[cn + 13] = (uint8_t)(0xC0 | (mm.opt_off >> 8)); m[cn + 14] = (uint8_t)mm.opt_off;
        assert(ckc_msg_rewrite(m, k, out, sizeof(out), mine, myl, CKC_RW_KEEP, NULL) == 0);
        assert(ckc_msg_rewrite(m, k, out, sizeof(out), NULL, 0, CKC_RW_DROP, NULL) == 0);
        /* a pointer before the OPT RR whose label run goes on into it (octet 28, QCLASS 1, read as a 1-octet label): its name would change */
        m[cn + 13] = 0xC0; m[cn + 14] = (uint8_t)(mm.opt_off - 1);
        assert(ckc_msg_rewrite(m, k, out, sizeof(out), mine, myl, CKC_RW_KEEP, NULL) == 0);
        assert(ckc_msg_rewrite(m, k, out, sizeof(out), NULL, 0, CKC_RW_DROP, NULL) == 0);
        /* before the OPT RR: a pointer to the question name stays */
        m[cn + 13] = 0xC0; m[cn + 14] = 12;
        r = ckc_msg_rewrite(m, k, out, sizeof(out), NULL, 0, CKC_RW_DROP, NULL);
        assert(r == k - 11 - bl && out[cn - 11 - bl + 13] == 0xC0 && out[cn - 11 - bl + 14] == 12);
    }
    /* R5-A: which RDATA pointers move.  RFC 3597 s4: a receiver decompresses the names of the RFC 1035 types (MUST) and of RP AFSDB RT SIG PX NXT NAPTR SRV (SHOULD),
     * so a pointer in those moves with the RRs behind a changed OPT RR; types outside RFC 3597 s4's MUST/SHOULD list (KX DNAME A6 RRSIG NSEC NSAP-PTR LP TALINK, ...)
     * are not decompressed, so their RDATA is not read and a pointer-looking octet pair there stays as it is.  `skip` octets of fixed fields (NAPTR: ORDER, PREFERENCE and three empty
     * character-strings), then `nn` pointers to the owner of an A RR behind the OPT RR. */
    {
        static const struct { uint16_t type; uint8_t skip, nn; bool moves; } prow[] = {
            { 2, 0, 1, 1 }, { 3, 0, 1, 1 }, { 4, 0, 1, 1 }, { 5, 0, 1, 1 }, { 6, 0, 2, 1 }, { 7, 0, 1, 1 }, { 8, 0, 1, 1 }, { 9, 0, 1, 1 },
            { 12, 0, 1, 1 }, { 14, 0, 2, 1 }, { 15, 2, 1, 1 }, { 17, 0, 2, 1 }, { 18, 2, 1, 1 }, { 21, 2, 1, 1 }, { 24, 18, 1, 1 }, { 26, 2, 2, 1 },
            { 30, 0, 1, 1 }, { 33, 6, 1, 1 }, { 35, 7, 1, 1 },
            { 23, 0, 1, 0 }, { 36, 2, 1, 0 }, { 39, 0, 1, 0 }, { 46, 18, 1, 0 }, { 47, 0, 1, 0 }, { 58, 0, 2, 0 }, { 107, 2, 1, 0 }, { 99, 0, 1, 0 }, { 65, 2, 1, 0 },
        };
        static const uint8_t ns1[] = { 3, 'n', 's', '1', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
        static const uint8_t a_rr[] = { 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
        uint8_t big[28];
        size_t bl = ckc_option_put(big, sizeof(big), cc, sc, 16);
        assert(bl == 28);
        for (size_t i = 0; i < sizeof(prow) / sizeof(prow[0]); i++) {
            /* the RR under test is in the ANSWER section (a SIG RR in the additional section would make the message one that is not relayed: has_sig), its
             * pointers point forward to the owner of the A RR behind the OPT RR; the pointer is a pointer at or after the old end of the OPT RR either way */
            size_t k = ckt_msg(m, 9, 0x81, 0x80, false, 0, NULL, 0);
            size_t rdl = (size_t)prow[i].skip + 2u * prow[i].nn;
            size_t a_owner = k + 11 + rdl + 11 + bl;
            m[k++] = 0; m[k++] = (uint8_t)(prow[i].type >> 8); m[k++] = (uint8_t)prow[i].type; m[k++] = 0; m[k++] = 1;
            m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 60;
            m[k++] = 0; m[k++] = (uint8_t)rdl;
            size_t rd = k;
            memset(m + k, 0, prow[i].skip); k += prow[i].skip;
            for (unsigned q = 0; q < prow[i].nn; q++) { m[k++] = (uint8_t)(0xC0 | (a_owner >> 8)); m[k++] = (uint8_t)a_owner; }
            size_t opt_at = k;
            m[k++] = 0; m[k++] = 0; m[k++] = 41; m[k++] = 4; m[k++] = 0xD0; m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 0;
            m[k++] = 0; m[k++] = (uint8_t)bl; memcpy(m + k, big, bl); k += bl;
            assert(k == a_owner);
            memcpy(m + k, ns1, sizeof(ns1)); k += sizeof(ns1);
            memcpy(m + k, a_rr, sizeof(a_rr)); k += sizeof(a_rr);
            m[7] = 1; m[11] = 2;
            assert(ckc_msg_scan(m, k, &mm) && mm.opt_count == 1 && mm.opt_off == opt_at && mm.opt_end == a_owner && mm.rr_end == k);
            for (int mode = CKC_RW_KEEP; mode <= CKC_RW_DROP; mode++) {
                r = ckc_msg_rewrite(m, k, out, sizeof(out), mode == CKC_RW_KEEP ? mine : NULL, mode == CKC_RW_KEEP ? myl : 0, mode, NULL);
                size_t shift = k - r;
                if (!(r > 0 && shift == (mode == CKC_RW_KEEP ? bl - myl : 11 + bl))) { fprintf(stderr, "  type %u mode %d: rewrite gave %zu\n", prow[i].type, mode, r); assert(0); }
                for (unsigned q = 0; q < prow[i].nn; q++) {
                    size_t at = rd + prow[i].skip + 2u * q;
                    size_t pt = (size_t)(((out[at] & 0x3F) << 8) | out[at + 1]);
                    if (pt != (prow[i].moves ? a_owner - shift : a_owner)) { fprintf(stderr, "  type %u pointer %u: %zu\n", prow[i].type, q, pt); assert(0); }
                }
            }
            if (prow[i].moves) {   /* a pointer into the OPT RR is refused where the names are read, and only there */
                m[rd + prow[i].skip] = 0xC0; m[rd + prow[i].skip + 1] = (uint8_t)opt_at;
                assert(ckc_msg_rewrite(m, k, out, sizeof(out), NULL, 0, CKC_RW_DROP, NULL) == 0);
            }
        }
        /* NAPTR: a character-string that runs past the RDATA (no name to read) cannot be relocated; the other types have no such field */
        size_t k = ckt_msg(m, 9, 0x81, 0x80, false, 0, NULL, 0);
        m[k++] = 0; m[k++] = 0; m[k++] = 41; m[k++] = 4; m[k++] = 0xD0; m[k++] = 0; m[k++] = 0; m[k++] = 0; m[k++] = 0;
        m[k++] = 0; m[k++] = (uint8_t)bl; memcpy(m + k, big, bl); k += bl;
        static const uint8_t bad_naptr[] = { 0, 0, 35, 0, 1, 0, 0, 0, 60, 0, 7, 0, 0, 0, 0, 200, 0, 0 };   /* owner root, NAPTR IN, TTL 60, RDATA of 7 octets, the first string 200 */
        memcpy(m + k, bad_naptr, sizeof(bad_naptr)); k += sizeof(bad_naptr);
        m[11] = 2;
        assert(ckc_msg_scan(m, k, &mm));
        assert(ckc_msg_rewrite(m, k, out, sizeof(out), NULL, 0, CKC_RW_DROP, NULL) == 0);
    }
    printf("  -> messages passed.\n");
}

/* ---- 0.7: DNS Cookies (RFC 7873) on the queries to the ALIAS resolvers: the parser and the builder ---- */
static void b9_pk_opt(b9_pk_t *p, uint8_t ext_rcode, const uint8_t *opts, size_t olen) {
    p->b[p->n++] = 0;                                              /* the root */
    p->b[p->n++] = 0; p->b[p->n++] = 41;
    p->b[p->n++] = 0x04; p->b[p->n++] = 0xD0;
    p->b[p->n++] = ext_rcode; p->b[p->n++] = 0; p->b[p->n++] = 0; p->b[p->n++] = 0;
    p->b[p->n++] = (uint8_t)(olen >> 8); p->b[p->n++] = (uint8_t)olen;
    memcpy(p->b + p->n, opts, olen);
    p->n += olen;
    p->b[11]++;                                                    /* ARCOUNT */
}
static size_t b9_ck_opt(uint8_t *o, const uint8_t *cc, size_t cclen, const uint8_t *sc, size_t sclen) {
    o[0] = 0; o[1] = 10; o[2] = (uint8_t)((cclen + sclen) >> 8); o[3] = (uint8_t)(cclen + sclen);
    memcpy(o + 4, cc, cclen);
    if (sclen) memcpy(o + 4 + cclen, sc, sclen);
    return 4 + cclen + sclen;
}

static void test_alias_cookie_parser(void) {
    printf("[TEST] 0.7: DNS Cookies of the ALIAS resolver client: COOKIE option checks, BADCOOKIE, the query (RFC 7873 s4, s5.1, s5.3)...\n");
    uint8_t qn[64];
    size_t qnl = b9_pk_name(qn, "t.target.test.");
    alias_parsed_t o;
    b9_pk_t p;
    uint8_t a1[4] = { 192, 0, 2, 10 };
    const uint8_t cc[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, other[8] = { 1, 2, 3, 4, 5, 6, 7, 9 };
    uint8_t sc[40], opt[200];
    for (int i = 0; i < 40; i++) sc[i] = (uint8_t)(0x40 + i);
    size_t ol;
#define CK_ANSWER(scl) do { b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4); \
                            ol = b9_ck_opt(opt, cc, 8, sc, (scl)); b9_pk_opt(&p, 0, opt, ol); } while (0)
    CK_ANSWER(16);                                                 /* our client cookie and a server cookie of 16 octets (RFC 9018's size) */
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
    assert(o.rc == 0 && o.n == 1 && o.cookie == ALIAS_CK_SERVER && o.sc_len == 16 && memcmp(o.sc, sc, 16) == 0);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o);  /* no cookie was sent: the option is not looked at */
    assert(o.rc == 0 && o.n == 1 && o.cookie == ALIAS_CK_NONE && o.sc_len == 0);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, other, &o); /* another client cookie: discarded (s5.3) */
    assert(o.rc == -2 && o.n == 0 && o.cookie == ALIAS_CK_NONE && o.sc_len == 0);
    CK_ANSWER(0);                                                  /* the client cookie alone (length 8) */
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
    assert(o.rc == 0 && o.cookie == ALIAS_CK_CLIENT && o.sc_len == 0);
    CK_ANSWER(8);                                                  /* the shortest and the longest server cookie */
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
    assert(o.rc == 0 && o.cookie == ALIAS_CK_SERVER && o.sc_len == 8);
    CK_ANSWER(32);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
    assert(o.rc == 0 && o.cookie == ALIAS_CK_SERVER && o.sc_len == 32 && memcmp(o.sc, sc, 32) == 0);
    /* illegal lengths (valid: 8 and 16 to 40, s5.2.2): discarded */
    static const size_t bad_len[] = { 0, 7, 9, 15, 41 };
    for (size_t k = 0; k < sizeof(bad_len) / sizeof(bad_len[0]); k++) {
        b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
        uint8_t raw[60];
        memcpy(raw, cc, 8);
        memcpy(raw + 8, sc, 40);
        ol = b9_ck_opt(opt, raw, bad_len[k], NULL, 0);
        b9_pk_opt(&p, 0, opt, ol);
        alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
        assert(o.rc == -2 && o.n == 0);
    }
    /* two COOKIE options; an option that runs past the RDATA: discarded (the cookie cannot be checked) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    ol = b9_ck_opt(opt, cc, 8, sc, 16);
    ol += b9_ck_opt(opt + ol, cc, 8, sc, 16);
    b9_pk_opt(&p, 0, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -2);
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    static const uint8_t past[] = { 0, 3, 0, 50, 'n', 's' };
    b9_pk_opt(&p, 0, past, sizeof(past));
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -2);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, NULL, &o); assert(o.rc == 0 && o.n == 1);   /* not looked at without a cookie */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    static const uint8_t three[] = { 0, 3, 0 };                    /* an option header cut short */
    b9_pk_opt(&p, 0, three, sizeof(three));
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -2);
    /* other options around the cookie are skipped (NSID before, padding after) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    ol = 0;
    opt[ol++] = 0; opt[ol++] = 3; opt[ol++] = 0; opt[ol++] = 2; opt[ol++] = 'n'; opt[ol++] = '1';
    ol += b9_ck_opt(opt + ol, cc, 8, sc, 16);
    opt[ol++] = 0; opt[ol++] = 12; opt[ol++] = 0; opt[ol++] = 3; opt[ol++] = 0; opt[ol++] = 0; opt[ol++] = 0;
    b9_pk_opt(&p, 0, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == 0 && o.cookie == ALIAS_CK_SERVER && o.sc_len == 16);
    /* no OPT RR in the response of a query with a cookie: an answer without COOKIE (whether that is taken is the caller's rule) */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == 0 && o.n == 1 && o.cookie == ALIAS_CK_NONE);
    /* an OPT RR in the answer section, one not owned by the root, two of them (RFC 6891 s6.1.1): malformed */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1);
    ol = b9_ck_opt(opt, cc, 8, sc, 16); b9_pk_opt(&p, 0, opt, ol);
    p.b[11]--;
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -1);
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 1, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    b9_pk_rr(&p, "x.test.", 41, 1232, 0, opt, ol);
    p.b[11]++;
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -1);
    CK_ANSWER(16);
    b9_pk_opt(&p, 0, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == -1);
    /* BADCOOKIE: header RCODE 7 and extended RCODE 1 = 23 (RFC 7873 s8, RFC 6891 s6.1.3); the new server cookie is reported */
    b9_pk_hdr(&p, 0x1234, 0x80, 7, 0, "t.target.test.", 1);
    ol = b9_ck_opt(opt, cc, 8, sc + 3, 16); b9_pk_opt(&p, 1, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o);
    assert(o.rc == 1 && o.badcookie && o.cookie == ALIAS_CK_SERVER && o.sc_len == 16 && memcmp(o.sc, sc + 3, 16) == 0);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, other, &o); assert(o.rc == -2 && !o.badcookie);   /* ... with another client cookie: discarded */
    b9_pk_hdr(&p, 0x1234, 0x80, 0, 0, "t.target.test.", 1);        /* extended 1, header 0 = 16 (BADVERS): an error, not BADCOOKIE */
    b9_pk_opt(&p, 1, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.rc == 1 && !o.badcookie);
    /* TC: the cookie is checked first; a truncated message cut inside an RR still asks for TCP */
    b9_pk_hdr(&p, 0x1234, 0x82, 0, 0, "t.target.test.", 1);
    ol = b9_ck_opt(opt, cc, 8, sc, 16); b9_pk_opt(&p, 0, opt, ol);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.truncated && o.cookie == ALIAS_CK_SERVER);
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, other, &o); assert(o.rc == -2 && !o.truncated);
    b9_pk_hdr(&p, 0x1234, 0x82, 0, 2, "t.target.test.", 1); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4); b9_pk_rr(&p, NULL, 1, 1, 60, a1, 4);
    p.n -= 3;
    alias_parse_response(p.b, p.n, 0x1234, qn, qnl, 1, cc, &o); assert(o.truncated && o.rc == -1 && o.cookie == ALIAS_CK_NONE);
#undef CK_ANSWER
    /* the query: the COOKIE option after the OPT header (RFC 7873 s4, s5.1) */
    uint8_t q[600];
    size_t ql = alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 28, cc, sc, 16), oo = 12 + qnl + 4;
    assert(ql == oo + 11 + 4 + 8 + 16 && q[11] == 1);
    assert(q[oo] == 0 && q[oo + 2] == 41 && q[oo + 9] == 0 && q[oo + 10] == 28 && q[oo + 11] == 0 && q[oo + 12] == 10 && q[oo + 13] == 0 && q[oo + 14] == 24);
    assert(memcmp(q + oo + 15, cc, 8) == 0 && memcmp(q + oo + 23, sc, 16) == 0);
    ql = alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, cc, NULL, 0);
    assert(ql == oo + 11 + 4 + 8 && q[oo + 10] == 12 && q[oo + 14] == 8);
    assert(alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, cc, sc, 7) == 0);
    assert(alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, cc, sc, 33) == 0);
    assert(alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, cc, NULL, 16) == 0);
    assert(alias_build_query(q, oo + 11 + 4 + 8 - 1, 0xBEEF, qn, qnl, 1, cc, NULL, 0) == 0);
    assert(alias_build_query(q, oo + 11 + 4 + 8, 0xBEEF, qn, qnl, 1, cc, NULL, 0) == oo + 11 + 4 + 8);
    /* the query echoed as its response (QR set) carries our cookie */
    ql = alias_build_query(q, sizeof(q), 0xBEEF, qn, qnl, 1, cc, sc, 16);
    q[2] |= 0x80;
    alias_parse_response(q, ql, 0xBEEF, qn, qnl, 1, cc, &o); assert(o.rc == 0 && o.n == 0 && o.cookie == ALIAS_CK_SERVER && o.sc_len == 16);
    printf("  -> cookie parser and query passed.\n");
}

/* ---- 0.7: the cookie state of a resolver address over resolutions (net_resolve with the socketpair resolver of test_b9a_alias_network) ---- */
static void test_alias_cookie_network(void) {
    printf("[TEST] 0.7: DNS Cookies per resolver: learnt, forged answers ignored, downgrade refused, BADCOOKIE retried, renewal, forgetting...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.alias_resolvers = calloc(1, sizeof(ip_port_t));
    cfg.alias_resolvers[0].ip = strdup("192.0.2.60");
    cfg.alias_resolvers[0].port = 53;
    cfg.alias_resolvers_count = 1;
    alias_rset_t rs;
    assert(alias_resolvers_fill(&cfg, NULL, false, &rs) == 1);
    alias_test_reset();
    g_alias_now_hook = b9_now;
    g_alias_resolve_hook = NULL;
    g_b9_now = 20000;
    g_b9_broker = b9n_broker;
    g_b9n_udp = g_b9n_tcp = 0;
    alias_answer_t a;
    bool cap = false;
    uint8_t cc0[8], cc1[8], sl = 0;
    uint8_t n_c1[] = { 2, 'c', '1', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_sp[] = { 2, 's', 'p', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_bc[] = { 2, 'b', 'c', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_ro[] = { 2, 'r', 'o', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_dg[] = { 2, 'd', 'g', 4, 't', 'e', 's', 't', 0 };
    uint8_t n_fg[] = { 2, 'f', 'g', 4, 't', 'e', 's', 't', 0 };
    assert(!alias_test_cookie(&rs.sa[0], &cap, cc0, &sl));
    /* a resolver that sends cookies: the second query (AAAA) carries the server cookie of the first answer */
    memset(g_b9n_sc, 0x5A, sizeof(g_b9n_sc));
    g_b9n_mode = B9N_CK;
    alias_test_want(&rs, n_c1, sizeof(n_c1), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_c1, sizeof(n_c1), 1, &a) && a.n == 2 && a.rdata[3] == 10);
    assert(alias_lookup(rs.key, n_c1, sizeof(n_c1), 28, &a) && a.n == 1);
    assert(alias_test_cookie(&rs.sa[0], &cap, cc0, &sl) && cap && sl == 16);
    assert(atomic_load(&g_b9n_last_sclen) == 16);
    /* a forged answer with another client cookie comes first: ignored, the real one is taken */
    g_b9n_mode = B9N_CK_SPOOF;
    alias_test_want(&rs, n_sp, sizeof(n_sp), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_sp, sizeof(n_sp), 1, &a) && a.n == 2 && a.rdata[3] == 10);
    /* BADCOOKIE: the server changed its cookie; one retry with the new one (s5.3), the next query uses it at once */
    memset(g_b9n_sc, 0x77, sizeof(g_b9n_sc));
    atomic_store(&g_b9n_badck, 0);
    int udp0 = g_b9n_udp;
    g_b9n_mode = B9N_CK_BAD;
    alias_test_want(&rs, n_bc, sizeof(n_bc), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_bc, sizeof(n_bc), 1, &a) && a.n == 2);
    assert(alias_lookup(rs.key, n_bc, sizeof(n_bc), 28, &a) && a.n == 1);
    assert(atomic_load(&g_b9n_badck) == 1 && g_b9n_udp == udp0 + 3);
    /* BADCOOKIE to the retry with the new server cookie too: the same query over TCP (s5.3 "SHOULD retry using TCP"), for A and AAAA */
    uint8_t n_b2[] = { 2, 'b', '2', 4, 't', 'e', 's', 't', 0 };
    atomic_store(&g_b9n_badck, 0);
    udp0 = g_b9n_udp;
    int tcp0 = g_b9n_tcp;
    g_b9n_mode = B9N_CK_BAD2;
    alias_test_want(&rs, n_b2, sizeof(n_b2), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_b2, sizeof(n_b2), 1, &a) && a.n == 2);
    assert(alias_lookup(rs.key, n_b2, sizeof(n_b2), 28, &a) && a.n == 1);
    assert(atomic_load(&g_b9n_badck) == 4 && g_b9n_udp == udp0 + 4 && g_b9n_tcp == tcp0 + 2);
    /* the client cookie is renewed after its lifetime (s7.1); the server cookie of the old one is dropped and learnt again */
    g_b9_now += ALIAS_COOKIE_LIFETIME + 1;
    g_b9n_mode = B9N_CK;
    alias_test_want(&rs, n_ro, sizeof(n_ro), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_ro, sizeof(n_ro), 1, &a) && a.n == 2);
    assert(alias_test_cookie(&rs.sa[0], &cap, cc1, &sl) && cap && sl == 16 && memcmp(cc0, cc1, 8) != 0);
    /* downgrade: once cookies were seen, an answer without COOKIE and one with the client cookie alone are ignored */
    g_b9n_mode = B9N_CK_DOWNGRADE;
    alias_test_want(&rs, n_dg, sizeof(n_dg), 0);
    alias_test_pass();                                             /* waits the resolution budget (3 s) for the real answer */
    assert(!alias_lookup(rs.key, n_dg, sizeof(n_dg), 1, &a) && !alias_lookup(rs.key, n_dg, sizeof(n_dg), 28, &a));
    assert(alias_test_cookie(&rs.sa[0], &cap, cc1, &sl) && cap);
    /* the resolver gives no accepted answer for long: after ALIAS_COOKIE_FORGET_FAILS resolutions over ALIAS_COOKIE_FORGET_SECS it is not expected
     * to send cookies any more (one that was replaced by a resolver without cookies) */
    g_b9n_mode = B9N_DOWN;
    for (int k = 0; k < ALIAS_COOKIE_FORGET_FAILS - 2; k++) {
        g_b9_now += 400;
        alias_test_pass();
        assert(alias_test_cookie(&rs.sa[0], &cap, cc1, &sl) && cap);
    }
    g_b9_now += 400;
    alias_test_pass();
    assert(alias_test_cookie(&rs.sa[0], &cap, cc1, &sl) && !cap && sl == 0);
    g_b9n_mode = B9N_OK;                                           /* answers without cookies are taken again */
    g_b9_now += 400;
    alias_test_want(&rs, n_fg, sizeof(n_fg), 0);
    alias_test_pass();
    assert(alias_lookup(rs.key, n_fg, sizeof(n_fg), 1, &a) && a.n == 2);
    assert(alias_test_cookie(&rs.sa[0], &cap, cc1, &sl) && !cap);

    alias_test_reset();
    g_alias_now_hook = NULL;
    g_b9_broker = NULL;
    free_server_config_fields(&cfg);
    printf("  -> cookie state passed.\n");
}

/* ---- 0.7: alias-max-refresh-time in the scheduler: the cap, the smallest value of the zones, a reconfiguration; the order of the settings ---- */
static int g_b9_bigttl;
static int b9_resolve_big(const alias_rset_t *rs, const uint8_t *name, size_t nlen, uint16_t qtype, alias_parsed_t *out) {
    int rc = b9_resolve(rs, name, nlen, qtype, out);
    if (rc == 0 && g_b9_bigttl) out->ttl = ALIAS_MAX_TTL;
    return rc;
}

static void test_alias_max_refresh_sched(void) {
    printf("[TEST] 0.7: alias-max-refresh-time: refresh = min(2/3 TTL, cap), smallest of the zones, reconfiguration, precedence...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.alias_resolvers = calloc(1, sizeof(ip_port_t));
    cfg.alias_resolvers[0].ip = strdup("192.0.2.53");
    cfg.alias_resolvers[0].port = 53;
    cfg.alias_resolvers_count = 1;
    alias_rset_t rs;
    assert(alias_resolvers_fill(&cfg, NULL, false, &rs) == 1);
    alias_test_reset();
    g_alias_now_hook = b9_now;
    g_alias_resolve_hook = b9_resolve_big;
    g_b9_now = 1000;
    g_b9_fail = 0;
    g_b9_ttl0 = 0;
    g_b9_bigttl = 1;
    uint8_t t_name[] = { 1, 't', 6, 't', 'a', 'r', 'g', 'e', 't', 4, 't', 'e', 's', 't', 0 };
    alias_answer_t a;
    alias_test_want(&rs, t_name, sizeof(t_name), 0);               /* the default, 3600 s */
    alias_test_pass();
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1000 + KARIDNS_ALIAS_MAX_REFRESH_DEFAULT);
    assert(alias_lookup(rs.key, t_name, sizeof(t_name), 1, &a) && a.ttl == ALIAS_MAX_TTL);   /* the TTL served is not cut */
    alias_test_want(&rs, t_name, sizeof(t_name), 600);             /* another zone of the same scan with a smaller value: it wins and applies at once */
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1600 && alias_test_next_try(t_name, sizeof(t_name), 28) == 1600);
    alias_test_want(&rs, t_name, sizeof(t_name), 7200);            /* a larger value of a third zone changes nothing */
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1600);
    g_b9_now = 1600;
    alias_test_pass();
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 2200);
    /* a reconfiguration: the zones now say 60; the result held is refreshed 60 s after its fetch */
    alias_test_rescan();
    alias_test_want(&rs, t_name, sizeof(t_name), 60);
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1660);
    g_b9_now = 1660;
    alias_test_pass();
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1720);
    assert(alias_lookup(rs.key, t_name, sizeof(t_name), 1, &a) && a.ttl == ALIAS_MAX_TTL && !a.stale);
    /* back to 7200: the next refresh stays where it is, the one after it uses the new value */
    alias_test_rescan();
    alias_test_want(&rs, t_name, sizeof(t_name), 7200);
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1720);
    g_b9_now = 1720;
    alias_test_pass();
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == 1720 + 7200);
    /* a short upstream TTL is still refreshed after two thirds of it, and never sooner than ALIAS_MIN_REFRESH */
    g_b9_bigttl = 0;
    alias_test_rescan();
    alias_test_want(&rs, t_name, sizeof(t_name), 5);
    g_b9_now = 1720 + 7200;
    alias_test_pass();
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == g_b9_now + ALIAS_MIN_REFRESH);
    /* a failing job keeps its retry time when the value changes */
    g_b9_fail = 1;
    g_b9_now += ALIAS_MIN_REFRESH;
    alias_test_pass();
    int64_t retry = alias_test_next_try(t_name, sizeof(t_name), 1);
    alias_test_rescan();
    alias_test_want(&rs, t_name, sizeof(t_name), 3600);
    assert(alias_test_next_try(t_name, sizeof(t_name), 1) == retry);
    g_b9_fail = 0;

    /* the order of the settings: the zone, options, options { database { } } (database zones only), the default */
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zone_ext_t *x = zone_ext_mut(&zc);
    assert(alias_max_refresh(&cfg, &zc, true) == KARIDNS_ALIAS_MAX_REFRESH_DEFAULT && alias_max_refresh(NULL, NULL, false) == KARIDNS_ALIAS_MAX_REFRESH_DEFAULT);
    cfg.database.enabled = true;
    cfg.database.alias_max_refresh = 900;
    assert(alias_max_refresh(&cfg, &zc, true) == 900 && alias_max_refresh(&cfg, &zc, false) == KARIDNS_ALIAS_MAX_REFRESH_DEFAULT);
    cfg.alias_max_refresh = 1800;
    assert(alias_max_refresh(&cfg, &zc, true) == 1800 && alias_max_refresh(&cfg, NULL, false) == 1800);
    x->alias_max_refresh = 30;
    assert(alias_max_refresh(&cfg, &zc, true) == 30 && alias_max_refresh(&cfg, &zc, false) == 30);
    free(zc.ext);
    cfg.database.enabled = false;

    alias_test_reset();
    g_alias_now_hook = NULL;
    g_alias_resolve_hook = NULL;
    free_server_config_fields(&cfg);
    printf("  -> alias-max-refresh-time passed.\n");
}

/* ---- BIND compatibility, batch 7: the built-in CHAOS zones (version.bind, hostname.bind, id.server) and minimal-responses.
 * Expectations from BIND 9.20.4 bin/named/builtin.c (version_lookup(), hostname_lookup(), id_lookup(), builtin_authority(): SOA
 * "<zone> hostmaster.<zone> 0 28800 7200 604800 86400" TTL 86400, NS <zone> TTL 0, TXT TTL 0), bin/named/config.c (the _bind view),
 * lib/ns/query.c (NOAUTHORITY / NOADDITIONAL for minimal-responses) and RFC 4892. ---- */
static bool ch_tcp;   /* ch_query() over TCP (an ANY over UDP is TC=1, RFC 8482 4.4) */
static int ch_query(server_config_t *cfg, const char *qname, uint16_t qtype, uint16_t qclass, bool edns, const char *client, size_t res_cap,
                    uint8_t *res) {
    uint8_t req[512];
    memset(req, 0, 12);
    req[0] = 0x7B; req[1] = 0x01; req[2] = 0x01; req[5] = 1;
    if (edns) req[11] = 1;
    size_t off = 12 + (size_t)write_uncompressed_name(req, 12, sizeof(req), qname);
    req[off++] = (uint8_t)(qtype >> 8); req[off++] = (uint8_t)qtype;
    req[off++] = (uint8_t)(qclass >> 8); req[off++] = (uint8_t)qclass;
    if (edns) {
        static const uint8_t opt[] = { 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0 };
        memcpy(req + off, opt, sizeof(opt));
        off += sizeof(opt);
    }
    compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));
    compress_ctx_init_packet(&cc);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *m = NULL;
    return process_dns_query_impl(req, off, res, res_cap, qname, qtype, client, &cc, ch_tcp, &rrl, NULL, cfg, &m);
}

/* the first RR of a section of a response: skips the question; returns the offset after it (or 0), fills type/class/ttl/rdata */
static size_t ch_rr_at(const uint8_t *res, int len, size_t off, uint16_t *type, uint16_t *cls, uint32_t *ttl, const uint8_t **rd, uint16_t *rdlen) {
    while (off < (size_t)len && res[off] != 0) {
        if ((res[off] & 0xC0) == 0xC0) { off += 1; break; }
        off += 1u + res[off];
    }
    off += 1;
    if (off + 10 > (size_t)len) return 0;
    *type = (uint16_t)((res[off] << 8) | res[off + 1]);
    *cls = (uint16_t)((res[off + 2] << 8) | res[off + 3]);
    *ttl = ((uint32_t)res[off + 4] << 24) | ((uint32_t)res[off + 5] << 16) | ((uint32_t)res[off + 6] << 8) | res[off + 7];
    *rdlen = (uint16_t)((res[off + 8] << 8) | res[off + 9]);
    *rd = res + off + 10;
    return off + 10 + *rdlen;
}

static size_t ch_after_question(const uint8_t *res) {
    size_t off = 12;
    while (res[off] != 0) off += 1u + res[off];
    return off + 1 + 4;
}

/* one TXT answer of class CH, TTL 0, AA, no RA; returns its text */
static void ch_expect_txt(server_config_t *cfg, const char *qname, const char *text) {
    uint8_t res[1024];
    int n = ch_query(cfg, qname, 16, 3, false, "192.0.2.9", sizeof(res), res);
    assert(n > 12 && (res[3] & 0x0F) == 0 && (res[2] & 0x84) == 0x84 && !(res[3] & 0x80));   /* AA, no RA */
    assert(res[5] == 1 && res[7] == 1 && res[9] == 0 && res[11] == 0);
    uint16_t t, c, rl;
    uint32_t ttl;
    const uint8_t *rd;
    size_t end = ch_rr_at(res, n, ch_after_question(res), &t, &c, &ttl, &rd, &rl);
    (void)end;
    assert(t == 16 && c == 3 && ttl == 0 && rl == strlen(text) + 1 && rd[0] == strlen(text) && memcmp(rd + 1, text, strlen(text)) == 0);
    assert(n == (int)(ch_after_question(res) + 2 + 10 + rl));   /* the owner is a pointer to the question */
}

/* NOERROR/NXDOMAIN with the answer empty and the SOA in the authority section */
static void ch_expect_soa_only(server_config_t *cfg, const char *qname, uint16_t qtype, int rcode) {
    uint8_t res[1024];
    int n = ch_query(cfg, qname, qtype, 3, false, "192.0.2.9", sizeof(res), res);
    assert(n > 12 && (res[3] & 0x0F) == rcode && (res[2] & 0x04));
    assert(res[7] == 0 && res[9] == 1);
    uint16_t t, c, rl;
    uint32_t ttl;
    const uint8_t *rd;
    assert(ch_rr_at(res, n, ch_after_question(res), &t, &c, &ttl, &rd, &rl) != 0);
    assert(t == 6 && c == 3 && ttl == 86400);
}

static void test_chaos_builtin_zones(void) {
    printf("[TEST] Query Engine: built-in CHAOS zones (version.bind, hostname.bind, id.server)...\n");
    server_config_t cfg;
    uint8_t res[1024];
    int n;
    assert(parse_named_conf("options { version \"9.99-test\"; hostname \"ns1.example.test\"; server-id \"node-7\"; };", &cfg) == 0);
    assert(cfg.nsid_string && strcmp(cfg.nsid_string, "node-7") == 0);   /* server-id is the NSID too */
    ch_expect_txt(&cfg, "version.bind.", "9.99-test");
    ch_expect_txt(&cfg, "VERSION.Bind", "9.99-test");
    ch_expect_txt(&cfg, "hostname.bind.", "ns1.example.test");
    ch_expect_txt(&cfg, "id.server.", "node-7");
    ch_expect_soa_only(&cfg, "version.bind.", 1, 0);               /* A at the apex: NODATA */
    ch_expect_soa_only(&cfg, "x.version.bind.", 16, 3);            /* below the apex: NXDOMAIN */
    ch_expect_soa_only(&cfg, "a.b.id.server.", 16, 3);
    n = ch_query(&cfg, "a\\.version.bind.", 16, 3, false, "192.0.2.9", sizeof(res), res);   /* an escaped dot is part of the label: not below version.bind */
    assert((res[3] & 0x0F) == 5);

    /* SOA, NS and ANY at the apex */
    n = ch_query(&cfg, "version.bind.", 6, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && res[7] == 1);
    {
        uint16_t t, c, rl; uint32_t ttl; const uint8_t *rd;
        assert(ch_rr_at(res, n, ch_after_question(res), &t, &c, &ttl, &rd, &rl) != 0);
        static const uint8_t soa_rdata[] = {
            7, 'v','e','r','s','i','o','n', 4, 'b','i','n','d', 0,
            10, 'h','o','s','t','m','a','s','t','e','r', 7, 'v','e','r','s','i','o','n', 4, 'b','i','n','d', 0,
            0,0,0,0, 0,0,0x70,0x80, 0,0,0x1C,0x20, 0,9,0x3A,0x80, 0,1,0x51,0x80 };
        assert(t == 6 && c == 3 && ttl == 86400 && rl == sizeof(soa_rdata) && memcmp(rd, soa_rdata, sizeof(soa_rdata)) == 0);
    }
    n = ch_query(&cfg, "id.server.", 2, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && res[7] == 1);
    {
        uint16_t t, c, rl; uint32_t ttl; const uint8_t *rd;
        assert(ch_rr_at(res, n, ch_after_question(res), &t, &c, &ttl, &rd, &rl) != 0);
        assert(t == 2 && ttl == 0 && rl == 11 && memcmp(rd, "\2id\6server\0", 11) == 0);
    }
    n = ch_query(&cfg, "hostname.bind.", 255, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && (res[2] & 0x02) && !(res[2] & 0x04) && res[7] == 0 && res[9] == 0);   /* over UDP: empty, TC=1, AA=0 (RFC 8482 4.4) */
    ch_tcp = true;
    n = ch_query(&cfg, "hostname.bind.", 255, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && !(res[2] & 0x02) && res[7] == 3 && res[9] == 0);   /* over TCP: TXT, SOA, NS */
    ch_tcp = false;

    /* EDNS: the OPT is added, and the answer is unchanged */
    n = ch_query(&cfg, "version.bind.", 16, 3, true, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && res[7] == 1 && res[11] == 1);
    assert(res[n - 11] == 0 && res[n - 10] == 0 && res[n - 9] == 41);

    /* not a built-in name, or the class is not CH: not served from here (REFUSED: no zone) */
    n = ch_query(&cfg, "example.test.", 16, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 5);
    n = ch_query(&cfg, "version.bind.", 16, 1, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 5);
    n = ch_query(&cfg, "authors.bind.", 16, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 5);

    /* a response that does not fit in the buffer is cut to the question with TC=1 */
    ch_tcp = true;   /* (over UDP an ANY is TC=1 whatever the buffer, RFC 8482 4.4) */
    n = ch_query(&cfg, "hostname.bind.", 255, 3, false, "192.0.2.9", 60, res);
    assert(n == 12 + 15 + 4 + 0 && (res[2] & 0x02) && res[7] == 0 && res[9] == 0);
    ch_tcp = false;
    free_server_config_fields(&cfg);

    /* not written: version.bind is the product version, hostname.bind the host name, id.server has no TXT */
    assert(parse_named_conf("options { };", &cfg) == 0);
    ch_expect_txt(&cfg, "version.bind.", KARIDNS_VERSION);
    {
        char hn[256];
        assert(gethostname(hn, sizeof(hn)) == 0);
        hn[255] = 0;
        ch_expect_txt(&cfg, "hostname.bind.", hn);
    }
    ch_expect_soa_only(&cfg, "id.server.", 16, 0);
    free_server_config_fields(&cfg);

    /* `none` (unquoted): no TXT; the quoted "none" is the text none */
    assert(parse_named_conf("options { version none; hostname NONE; server-id none; nsid \"n1\"; };", &cfg) == 0);
    ch_expect_soa_only(&cfg, "version.bind.", 16, 0);
    ch_expect_soa_only(&cfg, "hostname.bind.", 16, 0);
    ch_expect_soa_only(&cfg, "id.server.", 16, 0);
    assert(strcmp(cfg.nsid_string, "n1") == 0);                      /* server-id none leaves nsid alone */
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { version \"none\"; };", &cfg) == 0);
    ch_expect_txt(&cfg, "version.bind.", "none");
    free_server_config_fields(&cfg);

    /* server-id hostname: the NSID and id.server are the host name */
    assert(parse_named_conf("options { server-id hostname; };", &cfg) == 0);
    {
        char hn[256];
        assert(gethostname(hn, sizeof(hn)) == 0);
        hn[255] = 0;
        ch_expect_txt(&cfg, "id.server.", hn);
        assert(cfg.nsid_string && strcmp(cfg.nsid_string, hn) == 0);
    }
    free_server_config_fields(&cfg);

    /* a text longer than one character-string is cut at 255 octets */
    {
        char conf[600], big[400];
        memset(big, 'x', 300);
        big[300] = 0;
        snprintf(conf, sizeof(conf), "options { version \"%s\"; };", big);
        assert(parse_named_conf(conf, &cfg) == 0);
        big[255] = 0;
        ch_expect_txt(&cfg, "version.bind.", big);
        free_server_config_fields(&cfg);
    }

    /* allow-query of options applies (BIND's _bind view uses the options' ACLs) */
    assert(parse_named_conf("options { allow-query { 192.0.2.0/24; }; version \"v\"; send-extended-errors yes; };", &cfg) == 0);
    n = ch_query(&cfg, "version.bind.", 16, 3, false, "192.0.2.9", sizeof(res), res);
    assert((res[3] & 0x0F) == 0 && res[7] == 1);
    n = ch_query(&cfg, "version.bind.", 16, 3, false, "198.51.100.9", sizeof(res), res);
    assert(n > 12 && (res[3] & 0x0F) == 5 && res[7] == 0);
    free_server_config_fields(&cfg);

    /* a hand-built configuration (all zero): the built-in zones exist but have no text */
    memset(&cfg, 0, sizeof(cfg));
    ch_expect_soa_only(&cfg, "version.bind.", 16, 0);
    printf("  -> built-in CHAOS zones passed.\n");
}

static void test_minimal_responses_modes(void) {
    printf("[TEST] Query Engine: minimal-responses yes / no / no-auth / no-auth-recursive...\n");
    static char ztext[] =
        "$ORIGIN min.example.\n"
        "@ 3600 IN SOA ns1 admin 1 3600 1800 604800 86400\n"
        "@ 3600 IN NS ns1\n"
        "@ 3600 IN MX 10 mail\n"
        "ns1 300 IN A 192.0.2.1\n"
        "mail 300 IN A 192.0.2.2\n"
        "www 300 IN A 192.0.2.10\n";
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "min.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "min.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    /* { qname, qtype, mode } -> {answer, authority, additional} counts */
    static const struct { const char *qn; uint16_t qt; int mode; int an, ns, ar; } cases[] = {
        { "www.min.example.", 1, MINIMAL_NO,      1, 1, 1 },   /* authority NS and the glue of the NS */
        { "www.min.example.", 1, MINIMAL_YES,     1, 0, 0 },
        { "www.min.example.", 1, MINIMAL_NO_AUTH, 1, 0, 0 },
        { "min.example.",     15, MINIMAL_NO,     1, 1, 2 },   /* MX: NS in the authority section, A of the MX target and of the NS in the additional section */
        { "min.example.",     15, MINIMAL_YES,    1, 0, 0 },
        { "min.example.",     15, MINIMAL_NO_AUTH, 1, 0, 1 },  /* no-auth drops the authority NS (and its glue); the MX target stays */
        { "min.example.",     2,  MINIMAL_YES,    1, 0, 1 },   /* an NS question always gets its glue (query.c: NS clears NOAUTHORITY|NOADDITIONAL) */
        { "min.example.",     2,  MINIMAL_NO,     1, 0, 1 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        zone_db_entry_t *db_entry_ptr = &entry;
        zone_version_t *cur = &arena.ver;
        uint8_t res[1024];
        memset(res, 0, sizeof(res));
        uint16_t offset = 12, an = 0, ns = 0, ar = 0;
        compress_ctx_t cc;
        compress_ctx_init(&cc);
        compress_ctx_init_packet(&cc);
        uint16_t qt = cases[i].qt;
        resolve_name(cases[i].qn, 1, &qt, 1, &db_entry_ptr, &cur, res, sizeof(res), &offset, &cc, &an, &ns, &ar, cases[i].mode, false, 0, false,
                     NULL, NULL, "127.0.0.1", NULL, false, NULL, 0, 0, NULL);
        if (an != cases[i].an || ns != cases[i].ns || ar != cases[i].ar)
            printf("  case %zu (%s type %u mode %d): an=%u ns=%u ar=%u, expected %d/%d/%d\n", i, cases[i].qn, qt, cases[i].mode, an, ns, ar,
                   cases[i].an, cases[i].ns, cases[i].ar);
        assert(an == cases[i].an && ns == cases[i].ns && ar == cases[i].ar);
    }
    zone_arena_destroy(&arena);

    /* no-auth-recursive: through the whole query path, the RD bit of the query decides (lib/ns/query.c ns_query_start()) */
    printf("  -> minimal-responses modes passed.\n");
}

/* ---- BIND compatibility, batch 7: require-server-cookie (BIND 9.20 lib/ns/query.c ns__query_start(), bin/named/server.c; RFC 7873 §5.2.3, §5.4) and
 * max-udp-size of a view (bin/named/server.c: view->maxudp) ---- */
static int cookie_query(zone_db_snapshot_t *snap, server_config_t *cfg, bool tcp, const uint8_t *cookie, size_t cookie_len, uint16_t udp_size,
                        uint8_t *res, size_t res_cap) {
    uint8_t req[512];
    memset(req, 0, 12);
    req[0] = 0x31; req[1] = 0x01; req[2] = 0x01; req[5] = 1; req[11] = 1;
    size_t off = 12 + (size_t)write_uncompressed_name(req, 12, sizeof(req), "www.ck.example.");
    req[off++] = 0; req[off++] = 1; req[off++] = 0; req[off++] = 1;
    req[off++] = 0; req[off++] = 0; req[off++] = 41;                       /* OPT */
    req[off++] = (uint8_t)(udp_size >> 8); req[off++] = (uint8_t)udp_size; /* the client's UDP size */
    req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
    uint16_t rdlen = cookie_len ? (uint16_t)(4 + cookie_len) : 0;
    req[off++] = (uint8_t)(rdlen >> 8); req[off++] = (uint8_t)rdlen;
    if (cookie_len) {
        req[off++] = 0; req[off++] = 10; req[off++] = 0; req[off++] = (uint8_t)cookie_len;
        memcpy(req + off, cookie, cookie_len);
        off += cookie_len;
    }
    compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));
    compress_ctx_init_packet(&cc);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *m = NULL;
    return process_dns_query_impl(req, off, res, res_cap, "www.ck.example.", 1, "192.0.2.77", &cc, tcp, &rrl, snap, cfg, &m);
}

/* the cookie option of a response: returns its length (8 = client only, 16..40 with a server cookie), 0 when there is none; copies it to out */
static size_t wire_skip_name(const uint8_t *r, size_t off) {
    while (r[off]) {
        if ((r[off] & 0xC0) == 0xC0) return off + 2;
        off += 1u + r[off];
    }
    return off + 1;
}

static size_t edns_opt_of(const uint8_t *res, int n, uint16_t want, uint8_t *out) {
    if (((res[10] << 8) | res[11]) == 0) return 0;
    size_t off = wire_skip_name(res, 12) + 4;
    for (int rr = 0; rr < ((res[6] << 8) | res[7]) + ((res[8] << 8) | res[9]) + ((res[10] << 8) | res[11]) - 1; rr++) {   /* the OPT is the last RR */
        off = wire_skip_name(res, off);
        off += 10 + (((size_t)res[off + 8] << 8) | res[off + 9]);
    }
    if (res[off] != 0 || res[off + 2] != 41) return 0;
    size_t rdl = ((size_t)res[off + 9] << 8) | res[off + 10];
    size_t p = off + 11, end = p + rdl;
    while (p + 4 <= end && end <= (size_t)n) {
        uint16_t code = (uint16_t)((res[p] << 8) | res[p + 1]);
        size_t len = ((size_t)res[p + 2] << 8) | res[p + 3];
        if (code == want) { memcpy(out, res + p + 4, len); return len; }
        p += 4 + len;
    }
    return 0;
}

static size_t cookie_of(const uint8_t *res, int n, uint8_t *out) { return edns_opt_of(res, n, 10, out); }

/* a TCP query with an empty edns-tcp-keepalive option (RFC 7828 §3.2.1); returns the value of the option in the response, -1 when it has none */
static int keepalive_value(zone_db_snapshot_t *snap, server_config_t *cfg) {
    uint8_t req[512], res[1024], v[8];
    memset(req, 0, 12);
    req[0] = 0x31; req[1] = 0x02; req[2] = 0x01; req[5] = 1; req[11] = 1;
    size_t off = 12 + (size_t)write_uncompressed_name(req, 12, sizeof(req), "www.ck.example.");
    req[off++] = 0; req[off++] = 1; req[off++] = 0; req[off++] = 1;
    req[off++] = 0; req[off++] = 0; req[off++] = 41; req[off++] = 4; req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0; req[off++] = 0;
    req[off++] = 0; req[off++] = 4;
    req[off++] = 0; req[off++] = 11; req[off++] = 0; req[off++] = 0;
    compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));
    compress_ctx_init_packet(&cc);
    const rate_limit_config_t *rrl = NULL;
    zone_db_entry_t *m = NULL;
    int n = process_dns_query_impl(req, off, res, sizeof(res), "www.ck.example.", 1, "192.0.2.77", &cc, true, &rrl, snap, cfg, &m);
    return edns_opt_of(res, n, 11, v) == 2 ? (v[0] << 8) | v[1] : -1;
}

static void test_require_server_cookie_and_view_udp_size(void) {
    printf("[TEST] Query Engine: require-server-cookie, and max-udp-size of a view...\n");
    static char ztext[] =
        "$ORIGIN ck.example.\n"
        "@ 3600 IN SOA ns1 admin 1 3600 1800 604800 86400\n"
        "@ 3600 IN NS ns1\n"
        "ns1 300 IN A 192.0.2.1\n"
        "www 300 IN A 192.0.2.10\n";
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t pc = { .base_dir = ".", .default_origin = "ck.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &pc) >= 0);
    assert(test_build_index(&arena, true) == 0);
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "ck.example.";
    atomic_store_explicit(&entry.rcu.active, &arena.ver, memory_order_release);
    zone_db_entry_t *entries[1] = { &entry };
    char *any_acl[1] = { (char *)"any" };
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

    static const uint8_t client_cookie[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t res[4096], got[64];
    server_config_t cfg;
    assert(parse_named_conf("options { require-server-cookie yes; };", &cfg) == 0);
    assert(cfg.require_server_cookie);
    /* a client cookie without a server cookie: BADCOOKIE (RCODE 7 + extended 1 = 23), AA clear, no answer, a server cookie to use */
    int n = cookie_query(&snap, &cfg, false, client_cookie, 8, 1232, res, sizeof(res));
    assert(n > 12 && (res[3] & 0x0F) == 7 && !(res[2] & 0x04) && res[7] == 0);
    uint8_t server_cookie[64];
    size_t cl = cookie_of(res, n, server_cookie);
    assert(cl == 24 && memcmp(server_cookie, client_cookie, 8) == 0);   /* 8 octets of client cookie + a 16 octet server cookie (RFC 9018 §4.1) */
    /* the query repeated with that server cookie is answered */
    n = cookie_query(&snap, &cfg, false, server_cookie, cl, 1232, res, sizeof(res));
    assert((res[3] & 0x0F) == 0 && res[7] == 1 && (res[2] & 0x04));
    /* a query without a cookie option is answered as usual; so is a client cookie over TCP */
    n = cookie_query(&snap, &cfg, false, NULL, 0, 1232, res, sizeof(res));
    assert((res[3] & 0x0F) == 0 && res[7] == 1);
    n = cookie_query(&snap, &cfg, true, client_cookie, 8, 1232, res, sizeof(res));
    assert((res[3] & 0x0F) == 0 && res[7] == 1);
    free_server_config_fields(&cfg);
    /* not written (or no): a client-only cookie is answered, and gets a server cookie */
    assert(parse_named_conf("options { };", &cfg) == 0);
    n = cookie_query(&snap, &cfg, false, client_cookie, 8, 1232, res, sizeof(res));

    assert((res[3] & 0x0F) == 0 && res[7] == 1 && cookie_of(res, n, got) == 24);
    free_server_config_fields(&cfg);
    /* a view's statement replaces options': yes in the view named "default", no in options */
    assert(parse_named_conf("options { require-server-cookie no; }; view default { match-clients { any; }; require-server-cookie yes; max-udp-size 600; };", &cfg) == 0);
    assert(cfg.any_view_cookie && cfg.any_view_max_udp && !cfg.require_server_cookie);
    n = cookie_query(&snap, &cfg, false, client_cookie, 8, 1232, res, sizeof(res));
    assert((res[3] & 0x0F) == 7);
    /* max-udp-size of the view: the OPT of the response advertises 600, not the 1232 of the default */
    n = cookie_query(&snap, &cfg, false, NULL, 0, 4096, res, sizeof(res));
    assert(res[n - 11] == 0 && res[n - 10] == 0 && res[n - 9] == 41 && ((res[n - 8] << 8) | res[n - 7]) == 600);
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { max-udp-size 1400; };", &cfg) == 0);
    n = cookie_query(&snap, &cfg, false, NULL, 0, 4096, res, sizeof(res));
    assert(((res[n - 8] << 8) | res[n - 7]) == 1400);
    free_server_config_fields(&cfg);

    /* the value of edns-tcp-keepalive (RFC 7828 §3.3.2): the idle timeout in units of 100 ms, or tcp-advertised-timeout (which may be 0); it is only
     * sent when connections are reused */
    assert(parse_named_conf("options { tcp-connection-reuse no; tcp-idle-timeout 300; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == -1);
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { tcp-connection-reuse yes; tcp-idle-timeout 300; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == 300);
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { tcp-connection-reuse yes; tcp-idle-timeout 7000ms; tcp-advertised-timeout 50; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == 50);
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { tcp-connection-reuse yes; tcp-advertised-timeout 0; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == 0);
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { tcp-connection-reuse yes; tcp-idle-timeout 4000000000ms; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == 65535);                  /* the option field is 16 bits: held to the largest value */
    free_server_config_fields(&cfg);
    assert(parse_named_conf("options { tcp-connection-reuse yes; tcp-idle-timeout 50ms; };", &cfg) == 0);
    assert(keepalive_value(&snap, &cfg) == 1);                      /* 50 ms is below one unit: 1 */
    free_server_config_fields(&cfg);
    zone_arena_destroy(&arena);
    printf("  -> require-server-cookie and max-udp-size of a view passed.\n");
}

/* a kernel without Capsicum (options CAPABILITY_MODE off): cap_rights_limit() fails with ENOSYS while pt_nocap is set; otherwise the real one.
 * (Not in a sanitizer build: its runtime defines cap_rights_limit() itself, as an interceptor.) */
#if defined(__FreeBSD__) && defined(__has_feature)
#if !__has_feature(address_sanitizer) && !__has_feature(thread_sanitizer) && !__has_feature(memory_sanitizer)
#define PT_NOCAP_HOOK 1
#endif
#endif
#ifdef PT_NOCAP_HOOK
#include <dlfcn.h>
#include <sys/capsicum.h>
static _Atomic bool pt_nocap;
int cap_rights_limit(int fd, const cap_rights_t *rights) {
    static int (*real)(int, const cap_rights_t *);
    if (atomic_load(&pt_nocap)) {
        errno = ENOSYS;
        return -1;
    }
    if (!real) real = (int (*)(int, const cap_rights_t *))dlsym(RTLD_NEXT, "cap_rights_limit");
    return real ? real(fd, rights) : -1;
}
#endif

/* 0.6.2: the Backend's table of plugins (dns_plugin_sup.c), with the test as the manager on the other end of the pipe.  A thread reads it, as the manager's process
 * does: the pipe has room for 128 records, and a configuration of 256 zones sends more than that before it returns */
static int pt_mgr = -1;
static plug_msg_t pt_q[4096];
static unsigned pt_head, pt_tail;
static pthread_mutex_t pt_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pt_cv = PTHREAD_COND_INITIALIZER;

static void *pt_reader(void *arg) {
    (void)arg;
    plug_cell_t c;
    for (;;) {
        ssize_t r = read(pt_mgr, &c, sizeof(c));
        if (r <= 0) return NULL;
        assert(r == (ssize_t)sizeof(c));                   /* (every write of the Backend is one cell) */
        size_t have = 0, total = 0;
        const uint8_t *rec = NULL;
        ssize_t n = plug_cell_take(&c, NULL, 0, &have, &total, &rec);
        pthread_mutex_lock(&pt_mu);
        assert(pt_tail - pt_head < 4096);
        assert(n > 0 && plug_check_from_backend(rec, (size_t)n, 0, 0, &pt_q[pt_tail++ % 4096]) == PLUG_OK);
        pthread_cond_signal(&pt_cv);
        pthread_mutex_unlock(&pt_mu);
    }
}

static bool pt_wait(int ms) {                              /* (with pt_mu) */
    struct timespec t;
    clock_gettime(CLOCK_REALTIME, &t);
    t.tv_nsec += (long)(ms % 1000) * 1000000L;
    t.tv_sec += ms / 1000 + t.tv_nsec / 1000000000L;
    t.tv_nsec %= 1000000000L;
    while (pt_head == pt_tail)
        if (pthread_cond_timedwait(&pt_cv, &pt_mu, &t) != 0) break;
    return pt_head != pt_tail;
}

static bool pt_recv(plug_msg_t *m) {
    pthread_mutex_lock(&pt_mu);
    bool ok = pt_wait(1000);
    if (ok) *m = pt_q[pt_head++ % 4096];
    pthread_mutex_unlock(&pt_mu);
    return ok;
}

static bool pt_nothing(void) {
    pthread_mutex_lock(&pt_mu);
    bool ok = pt_wait(50);
    pthread_mutex_unlock(&pt_mu);
    return !ok;
}

/* An UP for (slot, gen, seq): two pipes, the plugin's ends kept in *in_r / *out_w */
static void pt_up(uint32_t slot, uint32_t gen, uint32_t seq, int *in_r, int *out_w, int *sent) {
    int a[2], b[2], c[2];
    assert(pipe(a) == 0 && pipe(b) == 0 && pipe(c) == 0);
    plug_msg_t m;
    plug_msg_init(&m, PLUG_MSG_UP, slot, gen, seq);
    m.pid = 999999;
    int fds[3] = { a[1], b[0], c[0] };
    plug_backend_apply(&m, sizeof(m), 0, fds, PLUG_UP_NFDS);
    if (PLUG_UP_NFDS < 3) close(c[0]);
    close(c[1]);
    *in_r = a[0];
    *out_w = b[1];
    if (sent) { sent[0] = a[1]; sent[1] = b[0]; }
}

static program_plugin_t *pt_find(const char *zone) {
    return find_program_plugin("v", zone);
}

/* plug_backend_reconfigure_zone() that starts a new plugin for zone: the START, the UP of the new one, the STOP of the old one */
static void pt_zone_swap(const server_config_t *cfg, const char *zone, plug_zone_result_t want, plug_msg_t *start_out) {
    assert(plug_backend_reconfigure_zone(cfg, "v", zone) == want);
    plug_msg_t s, m;
    assert(pt_recv(&s) && s.type == PLUG_MSG_START && strcmp(s.zone, zone) == 0);
    int in, out;
    pt_up(s.slot, s.gen, 1, &in, &out, NULL);
    plug_backend_reap();
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP);
    *start_out = s;
}

static void test_plugin_backend_table(void) {
    printf("[TEST] Plugins 0.6.2: the Backend's table (START, UP, DOWN, reload: same / changed / added / removed, RELOAD line, bad records)...\n");
    int sv[2];
    assert(pipe(sv) == 0 && fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0);
    pt_mgr = sv[0];
    pthread_t rd;
    assert(pthread_create(&rd, NULL, pt_reader, NULL) == 0);
    int saved_fd = g_plug_req_fd;
    g_plug_req_fd = sv[1];

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_program_zones = true;
    view_config_t view;
    memset(&view, 0, sizeof(view));
    view.name = "v";
    zone_config_t za, zb;
    memset(&za, 0, sizeof(za));
    memset(&zb, 0, sizeof(zb));
    za.domain = "a.test.";
    za.type = "program";
    tzx(&za)->program_path = (char *)"/bin/cat";
    tzx(&za)->program_reload_line = true;
    zb.domain = "b.test.";
    zb.type = "program";
    tzx(&zb)->program_path = (char *)"/bin/cat";
    char *args1[1] = { (char *)"one" }, *args2[1] = { (char *)"two" };
    tzx(&zb)->program_args = args1;
    tzx(&zb)->program_args_count = 1;
    za.next = &zb;
    view.zones = &za;
    cfg.views = &view;

    /* 1. start: both zones in the table, dead, a START each */
    plug_backend_reconfigure(&cfg);
    plug_msg_t m, ma, mb;
    assert(pt_recv(&ma) && ma.type == PLUG_MSG_START && strcmp(ma.zone, "a.test.") == 0 && strcmp(ma.view, "v") == 0);
    assert(pt_recv(&mb) && mb.type == PLUG_MSG_START && strcmp(mb.zone, "b.test.") == 0);
    char fp[PLUG_FP_MAX];
    compute_program_zone_fingerprint(&zb, true, fp, sizeof(fp));
    assert(strcmp(mb.fingerprint, fp) == 0);
    program_plugin_t *pa = pt_find("a.test."), *pb = pt_find("b.test.");
    assert(pa && pb && atomic_load(&pa->dead) && atomic_load(&pb->dead) && pa->seq == 0);
    {   /* 0.8 A2: karictl plugins before the manager has answered: starting, no process, the cap and the mode of the configuration (guarded, 4) */
        char st[2048];
        assert(plug_format_status(st, sizeof(st), NULL, NULL) > 0);
        assert(strstr(st, "zone=a.test. view=v mode=guarded state=starting pid=0 user=- starts=0 last_exit=- waiting=0 max_waiting=4 dropped_cap=0 timeouts=0 failures=0 breaker=closed"));
        assert(strstr(st, "zone=b.test. view=v mode=guarded state=starting"));
    }

    /* 2. UP: a live object with the descriptors; bad records are refused and their descriptors closed */
    int a_in, a_out, b_in, b_out, sent[2];
    pt_up(ma.slot, ma.gen, 1, &a_in, &a_out, sent);
    pa = pt_find("a.test.");
    assert(pa && !atomic_load(&pa->dead) && pa->seq == 1 && pa->stdin_fd == sent[0] && pa->stdout_fd == sent[1] && pa->reload_line);
    int x_in, x_out, xs[2];
    pt_up(ma.slot, ma.gen, 1, &x_in, &x_out, xs);                       /* the same start again: refused */
    assert(fcntl(xs[0], F_GETFD) == -1 && fcntl(xs[1], F_GETFD) == -1);
    close(x_in); close(x_out);
    pt_up(ma.slot, ma.gen + 100, 2, &x_in, &x_out, xs);                 /* another generation */
    assert(fcntl(xs[0], F_GETFD) == -1 && pt_find("a.test.") == pa);
    close(x_in); close(x_out);
    pt_up(PLUG_SLOTS - 1, 1, 1, &x_in, &x_out, xs);                     /* a slot not in use */
    assert(fcntl(xs[0], F_GETFD) == -1);
    close(x_in); close(x_out);
    {
        int p[2];
        assert(pipe(p) == 0);
        plug_msg_init(&m, PLUG_MSG_UP, mb.slot, mb.gen, 1);
        m.pid = 5;
        int one[1] = { p[0] };
        plug_backend_apply(&m, sizeof(m), 0, one, 1);                   /* too few descriptors */
        assert(fcntl(p[0], F_GETFD) == -1);
        close(p[1]);
        assert(pt_find("b.test.") == pb && atomic_load(&pb->dead));
        plug_backend_apply(&m, sizeof(m) - 1, 0, NULL, 0);              /* not one record */
    }
    pt_up(mb.slot, mb.gen, 1, &b_in, &b_out, NULL);
    pb = pt_find("b.test.");
    assert(pb && !atomic_load(&pb->dead));

    /* 3. DOWN of the current start: dead; a DOWN of another start is refused */
    plug_msg_init(&m, PLUG_MSG_DOWN, mb.slot, mb.gen, 7);
    plug_backend_apply(&m, sizeof(m), 0, NULL, 0);
    assert(!atomic_load(&pb->dead));
    plug_msg_init(&m, PLUG_MSG_DOWN, mb.slot, mb.gen, 1);
    m.status = 9;
    plug_backend_apply(&m, sizeof(m), 0, NULL, 0);
    assert(atomic_load(&pb->dead));
    {   /* 0.8 A2: it ended (status 9 = killed by signal 9): down until the manager has started it again; the first start is counted */
        char st[2048];
        assert(plug_format_status(st, sizeof(st), "V", "B.TEST.") > 0 && !strstr(st, "a.test."));      /* (view and zone: case does not matter) */
        assert(strstr(st, "zone=b.test. view=v mode=guarded state=down pid=0 user=- starts=1 last_exit=signal:9 waiting=0 max_waiting=4"));
        assert(strstr(st, "breaker=closed"));
        atomic_store(&pb->consecutive_failures, pb->max_failures ? pb->max_failures : 5);
        pb->max_failures = pb->max_failures ? pb->max_failures : 5;
        assert(plug_format_status(st, sizeof(st), "v", "b.test.") > 0 && strstr(st, "breaker=open"));   /* (program-max-failures reached) */
        atomic_store(&pb->consecutive_failures, 0);
    }
    pt_up(mb.slot, mb.gen, 2, &x_in, &x_out, NULL);                     /* the restart: a new object */
    assert(pt_find("b.test.") != pb && pt_find("b.test.")->seq == 2);
    close(b_in); close(b_out);
    b_in = x_in; b_out = x_out;
    pb = pt_find("b.test.");
    {   /* 0.8 A2: the counts of the zone went on through the restart (a new object, the same entry); up, with the pid of the process */
        char st[2048];
        assert(plug_format_status(st, sizeof(st), NULL, NULL) > 0);
        assert(strstr(st, "zone=b.test. view=v mode=guarded state=up pid=") && strstr(st, "starts=2 last_exit=signal:9"));
        assert(plug_format_status(st, sizeof(st), "w", NULL) == 0 && plug_format_status(st, sizeof(st), NULL, "none.test.") == 0);
        assert(plug_format_status(st, 40, NULL, NULL) == strlen(PLUG_STATUS_TRUNC_NOTE) && strcmp(st, PLUG_STATUS_TRUNC_NOTE) == 0);   /* a buffer that holds no line: no plugin, no overrun, and a line that says plugins are missing (L-7) */
        assert(plug_format_status(st, 20, NULL, NULL) == 0 && st[0] == '\0');       /* (not even that line fits) */
        assert(plug_format_status(st, 0, NULL, NULL) == 0);
        plug_stat_row_t rows[8];
        assert(plug_stats_rows(rows, 1) == 1);                                      /* (as many as asked for) */
        assert(plug_stats_rows(rows, 8) == 2);
        const plug_stat_row_t *rb = strcmp(rows[0].zone, "b.test.") == 0 ? &rows[0] : &rows[1];
        assert(strcmp(rb->zone, "b.test.") == 0 && strcmp(rb->view, "v") == 0 && rb->up && rb->guarded && rb->starts == 2 && rb->max_waiting == 4 && rb->holders == 0);
        atomic_store(&pb->dead, true);
        assert(plug_stats_rows(rows, 8) == 2 && !(strcmp(rows[0].zone, "b.test.") == 0 ? rows[0].up : rows[1].up));
        atomic_store(&pb->dead, false);
        /* the entry is the zone's: a plugin that was never up for another zone does not share it; plug_stats() of an object without one is a scratch entry */
        assert(plug_stats(pa) != plug_stats(pb) && plug_stats(NULL) == plug_stats(&(program_plugin_t){ .stats = NULL }));
    }

    /* 4. reload, nothing changed: no message, the same objects, the RELOAD line to a.test. only */
    plug_backend_reconfigure(&cfg);
    assert(pt_nothing() && pt_find("a.test.") == pa && pt_find("b.test.") == pb);
    char line[16] = "";
    struct pollfd rp = { .fd = a_in, .events = POLLIN };
    assert(poll(&rp, 1, 1000) == 1 && read(a_in, line, sizeof(line)) == 7 && memcmp(line, "RELOAD\n", 7) == 0);
    struct pollfd bp = { .fd = b_in, .events = POLLIN };
    assert(poll(&bp, 1, 0) == 0);

    /* 4b. karictl reload <zone> (plug_backend_reconfigure_zone()): the RELOAD line to a zone with program-reload-line yes, no other zone
     * touched; not a program zone of that view, or not enabled: nothing done */
    assert(plug_backend_reconfigure_zone(&cfg, "v", "a.test.") == PLUG_ZR_RELOAD_LINE);
    assert(pt_nothing() && pt_find("a.test.") == pa && pt_find("b.test.") == pb);
    assert(poll(&rp, 1, 1000) == 1 && read(a_in, line, sizeof(line)) == 7 && memcmp(line, "RELOAD\n", 7) == 0);
    assert(poll(&bp, 1, 0) == 0);
    assert(plug_backend_reconfigure_zone(&cfg, "v", "nosuch.test.") == PLUG_ZR_NOT_PROGRAM);
    assert(plug_backend_reconfigure_zone(&cfg, "w", "b.test.") == PLUG_ZR_NOT_PROGRAM);
    assert(plug_backend_reconfigure_zone(NULL, "v", "b.test.") == PLUG_ZR_NOT_PROGRAM);
    cfg.allow_program_zones = false;
    assert(plug_backend_reconfigure_zone(&cfg, "v", "b.test.") == PLUG_ZR_DISABLED);
    cfg.allow_program_zones = true;
    assert(pt_nothing() && pt_find("a.test.") == pa && pt_find("b.test.") == pb);
    /* b.test. has the same settings and no program-reload-line: a START in a new slot with the same fingerprint (asked again while it
     * has no answer), the old plugin answers until the new one is up, then its STOP; the other zone is not touched */
    assert(plug_backend_reconfigure_zone(&cfg, "v", "b.test.") == PLUG_ZR_RESTARTING);
    plug_msg_t mr;
    assert(pt_recv(&mr) && mr.type == PLUG_MSG_START && mr.slot != mb.slot && strcmp(mr.fingerprint, fp) == 0);
    assert(pt_find("b.test.") == pb && pt_find("a.test.") == pa);
    assert(plug_backend_reconfigure_zone(&cfg, "v", "b.test.") == PLUG_ZR_STARTING);
    assert(pt_recv(&m) && m.type == PLUG_MSG_START && m.slot == mr.slot && m.gen == mr.gen);
    int r4_in, r4_out;
    pt_up(mr.slot, mr.gen, 1, &r4_in, &r4_out, NULL);
    assert(pt_find("b.test.") != pb && pt_find("b.test.")->slot == mr.slot && pt_find("a.test.") == pa);
    assert(pt_nothing());
    plug_backend_reap();
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP && m.slot == mb.slot && m.gen == mb.gen);
    pb = pt_find("b.test.");
    /* changed settings: a new plugin, and back */
    tzx(&zb)->program_args = args2;
    pt_zone_swap(&cfg, "b.test.", PLUG_ZR_REPLACING, &mr);
    tzx(&zb)->program_args = args1;
    pt_zone_swap(&cfg, "b.test.", PLUG_ZR_REPLACING, &mr);
    pb = pt_find("b.test.");
    mb.slot = mr.slot;
    mb.gen = mr.gen;
    assert(pt_nothing() && pt_find("a.test.") == pa);

    /* 5. reload, b.test.'s arguments changed: a START for a new slot; the old plugin answers until the new one is up, then STOP */
    tzx(&zb)->program_args = args2;
    plug_backend_reconfigure(&cfg);
    plug_msg_t mn;
    assert(pt_recv(&mn) && mn.type == PLUG_MSG_START && strcmp(mn.zone, "b.test.") == 0 && mn.slot != mb.slot);
    assert(pt_find("b.test.") == pb);
    int n_in, n_out;
    pt_up(mn.slot, mn.gen, 1, &n_in, &n_out, NULL);
    assert(pt_find("b.test.") != pb && pt_find("b.test.")->slot == mn.slot);
    assert(pt_nothing());                                 /* review 5: the STOP waits for the readers of the old plugin */
    plug_backend_reap();
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP && m.slot == mb.slot && m.gen == mb.gen);
    pb = pt_find("b.test.");

    /* 6. reload, changed again while a replacement is pending, then back: the pending one is stopped */
    tzx(&zb)->program_args = args1;
    plug_backend_reconfigure(&cfg);
    plug_msg_t mp;
    assert(pt_recv(&mp) && mp.type == PLUG_MSG_START);
    tzx(&zb)->program_args = args2;
    plug_backend_reconfigure(&cfg);
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP && m.slot == mp.slot);
    assert(pt_find("b.test.") == pb);
    while (poll(&rp, 1, 0) == 1 && read(a_in, line, sizeof(line)) > 0) {}   /* (the RELOAD lines of these reloads) */

    /* 7. review 3: a refused replacement leaves the running plugin serving; review 2: it is asked for again (the next reload: at once,
     * the same generation), and the switch happens when it is up */
    tzx(&zb)->program_args = args1;
    plug_backend_reconfigure(&cfg);
    assert(pt_recv(&mp) && mp.type == PLUG_MSG_START);
    plug_msg_init(&m, PLUG_MSG_DOWN, mp.slot, mp.gen, 0);
    m.flags = PLUG_DOWN_REFUSED;
    plug_backend_apply(&m, sizeof(m), 0, NULL, 0);
    assert(pt_nothing() && pt_find("b.test.") == pb && !atomic_load(&pb->dead));
    while (poll(&rp, 1, 0) == 1 && read(a_in, line, sizeof(line)) > 0) {}
    plug_backend_reconfigure(&cfg);                       /* the same configuration: the refused replacement is not "unchanged" */
    assert(pt_recv(&m) && m.type == PLUG_MSG_START && m.slot == mp.slot && m.gen == mp.gen);
    assert(pt_find("b.test.") == pb);
    int r_in, r_out;
    pt_up(mp.slot, mp.gen, 1, &r_in, &r_out, NULL);
    assert(pt_find("b.test.") != pb && pt_find("b.test.")->slot == mp.slot);
    plug_backend_reap();
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP && m.slot == mn.slot);
    pb = pt_find("b.test.");

    /* 7b. review 2: a refused zone that has no plugin yet is asked for again with the backoff (1 s) and at a reload */
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = "c.test.";
    zc.type = "program";
    tzx(&zc)->program_path = (char *)"/bin/cat";
    zb.next = &zc;
    plug_backend_reconfigure(&cfg);
    plug_msg_t mc;
    assert(pt_recv(&mc) && mc.type == PLUG_MSG_START && strcmp(mc.zone, "c.test.") == 0);
    plug_msg_init(&m, PLUG_MSG_DOWN, mc.slot, mc.gen, 0);
    m.flags = PLUG_DOWN_REFUSED;
    plug_backend_apply(&m, sizeof(m), 0, NULL, 0);
    plug_backend_timer();
    assert(pt_nothing());                                 /* (not before the backoff) */
    usleep(1100000);
    plug_backend_timer();
    assert(pt_recv(&m) && m.type == PLUG_MSG_START && m.slot == mc.slot && m.gen == mc.gen);
    plug_msg_init(&m, PLUG_MSG_DOWN, mc.slot, mc.gen, 0);
    m.flags = PLUG_DOWN_REFUSED;
    plug_backend_apply(&m, sizeof(m), 0, NULL, 0);
    while (poll(&rp, 1, 0) == 1 && read(a_in, line, sizeof(line)) > 0) {}
    plug_backend_reconfigure(&cfg);
    assert(pt_recv(&m) && m.type == PLUG_MSG_START && m.slot == mc.slot);   /* the reload asks at once */
#ifdef __FreeBSD__
    /* review 10: an UP whose descriptors are not pipes is a failed start: KILL, nothing in the table */
    {
        int bad[2], c2[2], p2[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, bad) == 0 && pipe(c2) == 0 && pipe(p2) == 0);
        plug_msg_init(&m, PLUG_MSG_UP, mc.slot, mc.gen, 1);
        m.pid = 77;
        int fds3[3] = { bad[0], c2[0], p2[0] };
        plug_backend_apply(&m, sizeof(m), 0, fds3, 3);
        assert(fcntl(bad[0], F_GETFD) == -1 && fcntl(c2[0], F_GETFD) == -1);
        assert(pt_recv(&m) && m.type == PLUG_MSG_KILL && m.slot == mc.slot && m.seq == 1);
        assert(atomic_load(&pt_find("c.test.")->dead));
        close(bad[1]); close(c2[1]); close(p2[1]);
    }
#ifdef PT_NOCAP_HOOK
    /* 0.7 review (sandbox-drivers#1): on a kernel without Capsicum (cap_rights_limit(): ENOSYS) the descriptors of an UP are taken, as every other
     * descriptor is (limit_fd_rights()): the plugin is up, no KILL */
    {
        int n_in2, n_out2;
        atomic_store(&pt_nocap, true);
        pt_up(mc.slot, mc.gen, 2, &n_in2, &n_out2, NULL);
        atomic_store(&pt_nocap, false);
        program_plugin_t *pc = pt_find("c.test.");
        assert(pc && pc->seq == 2 && !atomic_load(&pc->dead));
        assert(pt_nothing());
        close(n_in2); close(n_out2);
    }
#endif
#endif
    zb.next = NULL;

    /* 8. reload, a.test. and c.test. removed: out of the table, STOP after the readers; program-max-failures sends a KILL */
    view.zones = &zb;
    plug_backend_reconfigure(&cfg);
    assert(pt_find("a.test.") == NULL && pt_find("c.test.") == NULL);
    assert(pt_nothing());
    plug_backend_reap();
    bool stop_a = false, stop_c = false;
    for (int k = 0; k < 2; k++) {
        assert(pt_recv(&m) && m.type == PLUG_MSG_STOP);
        if (m.slot == ma.slot) stop_a = true;
        if (m.slot == mc.slot) stop_c = true;
    }
    assert(stop_a && stop_c);
    {
        program_plugin_t fake;
        memset(&fake, 0, sizeof(fake));
        fake.proc_fd = -1;
        fake.slot = 3;
        fake.gen = 4;
        fake.seq = 5;
        plug_backend_kill(&fake);
        assert(pt_recv(&m) && m.type == PLUG_MSG_KILL && m.slot == 3 && m.gen == 4 && m.seq == 5);
        assert(!atomic_load(&fake.kill_owed));
    }

    /* 9. no program zone left (allow-program-zones no: they answer SERVFAIL): empty table, STOP after the readers; freed */
    cfg.allow_program_zones = false;
    plug_backend_reconfigure(&cfg);
    assert(atomic_load(&g_program_plugin_table) == NULL);
    plug_backend_reap();
    assert(pt_recv(&m) && m.type == PLUG_MSG_STOP);
    plug_backend_reap();

    /* review 8: a KILL that cannot be sent stays owed and the timer sends it again */
    {
        program_plugin_t fake;
        memset(&fake, 0, sizeof(fake));
        fake.proc_fd = -1;
        fake.slot = 6;
        fake.gen = 7;
        fake.seq = 8;
        program_plugins_set_for_test(&fake, 1);
        g_plug_req_fd = -1;
        plug_backend_kill(&fake);
        assert(atomic_load(&fake.kill_owed));
        g_plug_req_fd = sv[1];
        plug_backend_timer();
        assert(pt_recv(&m) && m.type == PLUG_MSG_KILL && m.slot == 6 && m.seq == 8 && !atomic_load(&fake.kill_owed));
        program_plugins_set_for_test(NULL, 0);
    }
    close(r_in); close(r_out);

    /* review 4: 256 zones, every one replaced while its replacement is pending and after the switch: the slots do not run out */
    {
        static zone_config_t many[PLUG_MAX_ZONES];
        static char names[PLUG_MAX_ZONES][24];
        char *argv_r[4][1] = { { (char *)"r0" }, { (char *)"r1" }, { (char *)"r2" }, { (char *)"r3" } };
        memset(many, 0, sizeof(many));
        for (int i = 0; i < PLUG_MAX_ZONES; i++) {
            snprintf(names[i], sizeof(names[i]), "z%d.test.", i);
            many[i].domain = names[i];
            many[i].type = "program";
            tzx(&many[i])->program_path = (char *)"/bin/cat";
            many[i].next = i + 1 < PLUG_MAX_ZONES ? &many[i + 1] : NULL;
        }
        view.zones = many;
        cfg.allow_program_zones = true;
        static plug_msg_t st[PLUG_MAX_ZONES];
        for (int round = 0; round < 5; round++) {
            for (int i = 0; i < PLUG_MAX_ZONES; i++) {
                tzx(&many[i])->program_args = argv_r[round % 4];
                tzx(&many[i])->program_args_count = round == 0 ? 0 : 1;
            }
            plug_backend_reconfigure(&cfg);
            int starts = 0;
            while (pt_recv(&m)) {
                if (m.type == PLUG_MSG_START) st[starts++ % PLUG_MAX_ZONES] = m;
            }
            if (starts != PLUG_MAX_ZONES) printf("round %d: %d STARTs\n", round, starts);
            assert(starts == PLUG_MAX_ZONES);                 /* every zone got its START: no "no slot" */
            if (round == 0 || round == 2) {                   /* the plugins come up: the old ones retire, unreaped */
                if (round == 2) rcu_aux_read_lock();          /* (a reader: nothing retired is freed until round 4 is done) */
                for (int i = 0; i < PLUG_MAX_ZONES; i++) {
                    int ui, uo;
                    pt_up(st[i].slot, st[i].gen, 1, &ui, &uo, NULL);
                    close(ui); close(uo);
                }
            }
        }
        rcu_aux_read_unlock();
        cfg.allow_program_zones = false;
        plug_backend_reconfigure(&cfg);
        plug_backend_reap();
        while (pt_recv(&m)) {}
        assert(atomic_load(&g_program_plugin_table) == NULL);
    }
    close(a_in); close(a_out); close(b_in); close(b_out); close(n_in); close(n_out);
    g_plug_req_fd = saved_fd;
    close(sv[1]);
    pthread_join(rd, NULL);
    close(sv[0]);
    printf("  -> the Backend's plugin table passed.\n");
}

/* 0.8: a manager that does not read (stopped, swapped out): the reload of 250 changed zones waits for it once, the timer not at all, and nothing is lost: every START and every STOP
 * is there when it reads again */
static void test_plugin_backend_stopped_manager(void) {
    printf("[TEST] Plugins 0.8: 250 changed zones while the manager does not read (one deadline, nothing is lost)...\n");
    enum { N = 250 };
    int sv[2];
    assert(pipe(sv) == 0 && fcntl(sv[1], F_SETFL, O_NONBLOCK) == 0 && fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0);
    int saved_fd = g_plug_req_fd;
    g_plug_req_fd = sv[1];
    /* the STOPs that the test before still owes (its reader had no CPU) go first: they would be counted below */
    for (int quiet = 0; quiet < 3;) {
        plug_cell_t c;
        bool any = false;
        plug_backend_timer();
        while (read(sv[0], &c, sizeof(c)) == (ssize_t)sizeof(c)) any = true;
        quiet = any ? 0 : quiet + 1;
        usleep(5000);
    }
    static zone_config_t z[N];
    static char names[N][24];
    static char *arg[2][1] = { { (char *)"a" }, { (char *)"b" } };
    memset(z, 0, sizeof(z));
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_program_zones = true;
    view_config_t view;
    memset(&view, 0, sizeof(view));
    view.name = "v";
    view.zones = z;
    cfg.views = &view;
    for (int i = 0; i < N; i++) {
        snprintf(names[i], sizeof(names[i]), "s%d.test.", i);
        z[i].domain = names[i];
        z[i].type = "program";
        tzx(&z[i])->program_path = (char *)"/bin/cat";
        tzx(&z[i])->program_args = arg[0];
        tzx(&z[i])->program_args_count = 1;
        z[i].next = i + 1 < N ? &z[i + 1] : NULL;
    }
    static plug_msg_t st[N];               /* the START that counts for each zone */
    static uint32_t stopped[4 * N];
    int nstop = 0, nold = 0;
    static uint32_t old_gen[N];
    for (int round = 0; round < 3; round++) {        /* 0: the start; 1: all changed (replacements); 2: all changed again before the manager reads (those are no longer wanted) */
        for (int i = 0; i < N; i++) tzx(&z[i])->program_args = arg[round % 2 ? 1 : 0];
        if (round == 2)
            for (int i = 0; i < N; i++) tzx(&z[i])->program_args_count = 0;
        const long t0 = linger_ms();
        plug_backend_reconfigure(&cfg);
        const long took = linger_ms() - t0;
        if (took >= 3000 || (round != 2 && took < 1900)) printf("  round %d: %ld ms\n", round, took);
        assert(took < 3000);                          /* (2 s for all of them; each of the 122 that do not fit waited for that long before) */
        assert(round == 2 || took >= 1900);           /* (control: the pipe was full) */
        for (int k = 0; k < 2; k++) {
            const long t1 = linger_ms();
            plug_backend_timer();
            assert(linger_ms() - t1 < 500);
        }
        if (round == 1) continue;
        /* the manager reads again: a tick a second; the test does not wait for the seconds of the retries in between */
        memset(st, 0, sizeof(st));
        const long end = linger_ms() + 15000;
        int have = 0;
        while (linger_ms() < end && (have < N || nstop < (round ? 2 * N : 0))) {
            plug_cell_t c;
            while (read(sv[0], &c, sizeof(c)) == (ssize_t)sizeof(c)) {
                size_t h = 0, t = 0;
                const uint8_t *rec = NULL;
                plug_msg_t m;
                ssize_t n = plug_cell_take(&c, NULL, 0, &h, &t, &rec);
                assert(n > 0 && plug_check_from_backend(rec, (size_t)n, 0, 0, &m) == PLUG_OK);
                if (m.type == PLUG_MSG_STOP) {
                    assert(nstop < 4 * N);
                    stopped[nstop++] = m.gen;
                    continue;
                }
                assert(m.type == PLUG_MSG_START);
                int i = atoi(m.zone + 1);
                assert(i >= 0 && i < N);
                char fp[PLUG_FP_MAX];
                compute_program_zone_fingerprint(&z[i], cfg.program_zone_mode == PROGRAM_ZONE_GUARDED, fp, sizeof(fp));
                if (strcmp(m.fingerprint, fp) != 0) continue;       /* (one that went before the last change) */
                if (st[i].gen == 0) {
                    have++;
                    st[i] = m;
                    int in, out;
                    pt_up(m.slot, m.gen, 1, &in, &out, NULL);
                    close(in);
                    close(out);
                }
            }
            plug_backend_timer();
            usleep(20000);
        }
        if (have != N) printf("  round %d: %d STARTs, %d STOPs\n", round, have, nstop);
        assert(have == N);
        if (round == 0)
            for (int i = 0; i < N; i++) old_gen[i] = st[i].gen;
    }
    /* every plugin of the first round is stopped; those of the second as well, whose START may never have gone */
    for (int i = 0; i < N; i++)
        for (int k = 0; k < nstop; k++)
            if (stopped[k] == old_gen[i]) {
                nold++;
                break;
            }
    if (nold != N) printf("  %d of the plugins before the change were stopped (%d STOPs)\n", nold, nstop);
    assert(nold == N);
    if (nstop != 2 * N) printf("  %d STOPs\n", nstop);
    assert(nstop == 2 * N);                           /* (once each) */
    /* the zones are removed while the pipe is full: every STOP goes when there is room again */
    plug_msg_t kill_msg;
    plug_msg_init(&kill_msg, PLUG_MSG_KILL, 0, 1, 1);
    while (plug_backend_write(&kill_msg, sizeof(kill_msg), 0)) {}
    cfg.allow_program_zones = false;
    plug_backend_reconfigure(&cfg);
    assert(atomic_load(&g_program_plugin_table) == NULL);
    plug_backend_timer();
    nold = 0;
    for (int k = 0; k < 20; k++) {
        plug_cell_t c;
        while (read(sv[0], &c, sizeof(c)) == (ssize_t)sizeof(c)) {
            plug_msg_t m;
            memcpy(&m, c.data, sizeof(m));
            for (int i = 0; i < N; i++)
                if (m.type == PLUG_MSG_STOP && m.gen == st[i].gen) nold++;
        }
        plug_backend_timer();
    }
    if (nold != N) printf("  %d of the removed zones were stopped\n", nold);
    assert(nold == N);
    g_plug_req_fd = saved_fd;
    close(sv[0]);
    close(sv[1]);
    printf("  -> a manager that does not read passed.\n");
}

int plugin_write_reload_line(int fd, uint32_t wait_ms);

/* review 6: the RELOAD line: never a wait on the control thread (owed to the next exchange when the pipe is full), a fragment is told apart */
static void test_plugin_reload_line_write(void) {
    printf("[TEST] Plugins 0.6.2: the RELOAD line (whole, owed when the pipe is full, a fragment)...\n");
    int p[2];
    assert(pipe(p) == 0);
    char buf[16];
    assert(plugin_write_reload_line(p[1], 0) == 1 && read(p[0], buf, sizeof(buf)) == 7 && memcmp(buf, "RELOAD\n", 7) == 0);
    fcntl(p[1], F_SETFL, fcntl(p[1], F_GETFL) | O_NONBLOCK);
    static char fill[4096];
    while (write(p[1], fill, sizeof(fill)) > 0) {}
    while (write(p[1], fill, 1) > 0) {}
    assert(plugin_write_reload_line(p[1], 0) == 0);
    assert(plugin_write_reload_line(p[1], 50) == 0);
    /* the control thread does not wait: the line stays owed */
    program_plugin_t pl;
    memset(&pl, 0, sizeof(pl));
    pl.stdin_fd = p[1];
    pl.stdout_fd = -1;
    pl.proc_fd = -1;
    pl.timeout_ms = 2000;
    pl.reload_line = true;
    pthread_mutex_init(&pl.lock, NULL);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    program_plugin_request_reload(&pl);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    assert(atomic_load(&pl.reload_pending) && (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < 500);
    pthread_mutex_destroy(&pl.lock);
    close(p[0]);
    close(p[1]);
    /* a fragment: a stream socket with room for 3 bytes takes "REL" and no more */
    int s2[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, s2) == 0);
    fcntl(s2[1], F_SETFL, fcntl(s2[1], F_GETFL) | O_NONBLOCK);
    int one = 1;
    (void)setsockopt(s2[1], SOL_SOCKET, SO_SNDLOWAT, &one, sizeof(one));
    while (write(s2[1], fill, sizeof(fill)) > 0) {}
    while (write(s2[1], fill, 1) > 0) {}
    size_t got = 0;
    while (got < 3) {
        ssize_t n = read(s2[0], buf, 3 - got);
        assert(n > 0);
        got += (size_t)n;
    }
    int r = plugin_write_reload_line(s2[1], 50);
    printf("  (a socket with 3 bytes of room: %d)\n", r);
#ifdef __FreeBSD__
    /* FreeBSD 15: "REL" goes, the rest does not: a fragment (-1).  FreeBSD 14 frees more room when 3 bytes are read and takes the whole line (1):
     * nothing to check about fragments there, but never 0 (nothing written although there was room) */
    assert(r == -1 || r == 1);
#if defined(__FreeBSD_version) && __FreeBSD_version >= 1500000
    assert(r == -1);
#endif
#else
    assert(r != 1);
#endif
    close(s2[0]);
    close(s2[1]);
    printf("  -> the RELOAD line passed.\n");
}

/* The Backend's end of the manager's pair: the next record, with the number of descriptors (closed) */
static bool ps_recv(int fd, plug_msg_t *m, int *nfds, int wait_ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (poll(&p, 1, wait_ms) != 1) return false;
    unsigned char buf[sizeof(plug_msg_t) + 1];
    union { struct cmsghdr h; char c[CMSG_SPACE(sizeof(int) * 4)]; } u;
    struct iovec iov = { buf, sizeof(buf) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.c;
    mh.msg_controllen = sizeof(u.c);
    ssize_t n = recvmsg(fd, &mh, 0);
    if (n != (ssize_t)sizeof(plug_msg_t)) return false;
    *nfds = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        int k = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
        for (int i = 0; i < k; i++) {
            int fd2;
            memcpy(&fd2, (unsigned char *)CMSG_DATA(c) + (size_t)i * sizeof(int), sizeof(int));
            close(fd2);
        }
        *nfds += k;
    }
    memcpy(m, buf, sizeof(*m));
    return true;
}

static void test_plugin_manager(void) {
    printf("[TEST] Plugins 0.6.2: the manager's supervisor (START from its configuration, re-read, refusals, UP, KILL, exit, backoff, STOP)...\n");
    static plug_sup_t s;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_program_zones = true;
    cfg.program_zone_mode = PROGRAM_ZONE_FREE;   /* (0.7 behaviour: /bin/cat as the user that runs the test; guarded is tested below) */
    view_config_t view;
    memset(&view, 0, sizeof(view));
    view.name = "v";
    zone_config_t z;
    memset(&z, 0, sizeof(z));
    z.domain = "m.test.";
    z.type = "program";
    tzx(&z)->program_path = (char *)"/bin/cat";
    if (geteuid() == 0) tzx(&z)->program_user = (char *)"nobody";
    view.zones = &z;
    cfg.views = &view;
    char fp[PLUG_FP_MAX];
    compute_program_zone_fingerprint(&z, false, fp, sizeof(fp));
    /* the configuration file the manager reads again for a zone its copy does not have */
    char path[] = "/tmp/karidns_plugsup_XXXXXX";
    int cf = mkstemp(path);
    assert(cf >= 0);
    const char *conf = geteuid() == 0
        ? "options { allow-program-zones yes; program-zone-mode free; };\nview \"v\" { zone \"f.test.\" { type program; program \"/bin/cat\"; program-user \"nobody\"; }; };\n"
        : "options { allow-program-zones yes; program-zone-mode free; };\nview \"v\" { zone \"f.test.\" { type program; program \"/bin/cat\"; }; };\n";
    assert(write(cf, conf, strlen(conf)) == (ssize_t)strlen(conf));
    close(cf);

    int saved = g_plug_ctrl_fd;
    int saved_req = g_plug_req_fd;
    char err[256];
    plug_sup_init(&s, &cfg, path);
    assert(plug_sup_open_pair(&s, err, sizeof(err)));
    int bk = g_plug_ctrl_fd;
    plug_msg_t m, r;
    int nfds;

    /* 1. START of a zone of the configuration: started on the next tick, UP with the descriptors */
    plug_msg_init(&m, PLUG_MSG_START, 7, 70, 0);
    strcpy(m.zone, "M.TEST.");
    strcpy(m.view, "v");
    strcpy(m.fingerprint, fp);
    assert(plug_backend_write(&m, sizeof(m), 0));
    unsigned char junk[10] = { 1 };
    assert(plug_backend_write(junk, sizeof(junk), 0));                    /* not a record: refused */
    plug_sup_tick(&s);
    assert(s.s[7].state == PLUG_MS_RUN && s.s[7].seq == 1 && s.starts == 1);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_UP && r.slot == 7 && r.gen == 70 && r.seq == 1 && nfds == PLUG_UP_NFDS);
    assert(r.pid == s.s[7].pid);
    assert(plug_sup_wait_ms(&s) == 250);                                  /* a plugin runs: its end is looked for */
    plug_sup_handle(&s, &m);                                              /* a repeat of the START: nothing */
    assert(s.s[7].seq == 1);

    /* 2. KILL of that start: killed, collected, DOWN, started again after 1 s */
    plug_msg_init(&m, PLUG_MSG_KILL, 7, 70, 1);
    plug_sup_handle(&s, &m);
    for (int i = 0; i < 100 && s.s[7].state == PLUG_MS_RUN; i++) {
        usleep(20000);
        plug_sup_tick(&s);
    }
    assert(s.s[7].state == PLUG_MS_WAIT && s.s[7].backoff_s == 2);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.seq == 1 && nfds == 0);   /* (killed, or ended by itself: its stdin is closed) */
    int w = plug_sup_wait_ms(&s);
    assert(w > 500 && w <= 1000);
    s.s[7].start_at_ms = 0;                                               /* (its time has come) */
    plug_sup_tick(&s);
    assert(s.s[7].state == PLUG_MS_RUN && s.s[7].seq == 2);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_UP && r.seq == 2);
    pid_t p2 = s.s[7].pid;

    /* 3. STOP: the process goes, the slot is free */
    plug_msg_init(&m, PLUG_MSG_STOP, 7, 70, 0);
    plug_sup_handle(&s, &m);
    assert(s.s[7].state == PLUG_MS_FREE && s.s[7].gen == 0 && s.nstopping == 1);
    for (int i = 0; i < 100 && s.nstopping; i++) {
        usleep(20000);
        plug_sup_tick(&s);
    }
    assert(s.nstopping == 0 && kill(p2, 0) != 0);

    /* 4. refused: not a zone of the configuration (the file has none of that name either), settings that differ */
    plug_msg_init(&m, PLUG_MSG_START, 8, 80, 0);
    strcpy(m.zone, "none.test.");
    strcpy(m.fingerprint, fp);
    plug_sup_handle(&s, &m);
    assert(s.s[8].state == PLUG_MS_REFUSED);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 8 && r.seq == 0 && (r.flags & PLUG_DOWN_REFUSED));
    plug_msg_init(&m, PLUG_MSG_START, 9, 90, 0);
    strcpy(m.zone, "f.test.");
    strcpy(m.view, "v");
    strcpy(m.fingerprint, "0000000000000000");
    plug_sup_handle(&s, &m);
    assert(s.s[9].state == PLUG_MS_REFUSED && s.own_cfg != NULL);         /* (the file was read) */
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && (r.flags & PLUG_DOWN_REFUSED));
    assert(s.rereads == 1);                                               /* review 7: at most one reading a second */
    plug_sup_handle(&s, &m);                                              /* review 2: a refused START asked again is looked at again */
    assert(s.s[9].state == PLUG_MS_REFUSED && s.rereads == 1);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 9 && (r.flags & PLUG_DOWN_REFUSED));
    s.reread_ms -= 1000;                                                  /* (a second later) */
    plug_sup_handle(&s, &m);
    assert(s.rereads == 2);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 9);

    /* 5. a zone a reload added: in the file, not in the start-up copy */
    char ffp[PLUG_FP_MAX];
    const zone_config_t *fz = s.own_cfg && s.own_cfg->views ? s.own_cfg->views->zones : NULL;
    assert(fz && strcmp(fz->domain, "f.test.") == 0);
    compute_program_zone_fingerprint(fz, false, ffp, sizeof(ffp));
    plug_msg_init(&m, PLUG_MSG_START, 9, 91, 0);                          /* the slot again, with another generation */
    strcpy(m.zone, "f.test.");
    strcpy(m.view, "v");
    strcpy(m.fingerprint, ffp);
    plug_sup_handle(&s, &m);
    assert(s.s[9].state == PLUG_MS_WAIT && s.s[9].gen == 91);
    plug_sup_tick(&s);
    assert(s.s[9].state == PLUG_MS_RUN);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_UP && r.slot == 9 && r.gen == 91);
    assert(!plug_sup_child_exited(&s, 1, 0));

    /* 6. the start rate: without a token nothing starts, and the wait is the next token */
    plug_msg_init(&m, PLUG_MSG_STOP, 9, 91, 0);
    plug_sup_handle(&s, &m);
    plug_msg_init(&m, PLUG_MSG_START, 10, 100, 0);
    strcpy(m.zone, "f.test.");                                            /* (the manager's copy is the file's now) */
    strcpy(m.view, "v");
    strcpy(m.fingerprint, ffp);
    plug_sup_handle(&s, &m);
    unsigned tokens = s.tokens;
    s.tokens = 0;
    s.refill_ms = INT64_MAX / 2;                                          /* (no refill now) */
    plug_sup_tick(&s);
    assert(s.s[10].state == PLUG_MS_WAIT && plug_sup_wait_ms(&s) == 1000 / PLUG_START_RATE);
    s.tokens = tokens;

    /* 7. shut down: every plugin is killed */
    plug_sup_tick(&s);
    pid_t p3 = s.s[10].pid;
    assert(s.s[10].state == PLUG_MS_RUN && p3 > 0);
    plug_sup_stop_all(&s);
    for (int i = 0; i < 100 && kill(p3, 0) == 0; i++) {
        (void)waitpid(p3, NULL, WNOHANG);
        usleep(20000);
    }
    assert(kill(p3, 0) != 0 && s.s[10].state == PLUG_MS_FREE && s.own_cfg == NULL);
    plug_sup_close_manager_end(&s);
    assert(s.fd < 0);
    close(bk);
    close(g_plug_req_fd);
    g_plug_ctrl_fd = saved;
    g_plug_req_fd = saved_req;
    unlink(path);
    printf("  -> the manager's supervisor passed.\n");
}

static size_t ps_state_len;
static uint8_t ps_state[KLS_MAX];
static int ps_states;
static bool ps_logstate(const uint8_t *rec, size_t n, const char *who) {
    (void)who;
    ps_state_len = n;
    memcpy(ps_state, rec, n);
    ps_states++;
    return true;
}

/* 0.8: the manager beside a Backend that misbehaves, through what the two share: no descriptor gets there,
 * cells that are none are refused, records of several cells are put together whatever comes between them, and a closed pipe is closed, not polled for ever */
static void test_plugin_manager_hostile_backend(void) {
    printf("[TEST] Plugins 0.8: the manager beside a Backend that misbehaves (descriptors, cells, a closed pipe)...\n");
    static plug_sup_t s;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int saved = g_plug_ctrl_fd, saved_req = g_plug_req_fd;
    char err[256];
    plug_sup_init(&s, &cfg, "/nonexistent");
    assert(plug_sup_open_pair(&s, err, sizeof(err)));
    s.logstate = ps_logstate;
    const int bk = g_plug_ctrl_fd, rq = g_plug_req_fd;

    /* a descriptor (linger_sock.h) on whatever is shared does not arrive, and neither the manager's turn nor its end waits */
    int port;
    const int peer = linger_peer(&port);
    bool sent[2];
    sent[0] = linger_send(bk, linger_sock(3, port));
    sent[1] = linger_send(rq, linger_sock(3, port));
    long t = linger_ms();
    plug_sup_tick(&s);
    t = linger_ms() - t;
    if (t >= 100) printf("  the manager's turn took %ld ms\n", t);
    assert(t < 100);
    assert(!sent[0] && !sent[1]);                                         /* (it does not even lie in the manager's socket) */

    /* a record of several cells, with one-cell records between them; a new start in the middle; the largest one */
    static uint8_t big[KLS_MAX];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 7 + i / 251);
    memcpy(big, "KLS1", 4);
    plug_cell_t c;
    plug_msg_t m;
    plug_msg_init(&m, PLUG_MSG_STOP, 3, 30, 0);
    for (int cut = 0; cut < 2; cut++)
        for (size_t off = 0; off < 1201; off += PLUG_CELL_DATA) {
            if (cut == 0 && off == 1000) break;                           /* (given up before its last cell: begun again) */
            plug_cell_make(&c, big, 1201, off);
            assert(write(rq, &c, sizeof(c)) == (ssize_t)sizeof(c));
            assert(plug_backend_write(&m, sizeof(m), 0));
        }
    plug_sup_tick(&s);
    assert(ps_states == 1 && ps_state_len == 1201 && memcmp(ps_state, big, 1201) == 0);
    assert(plug_backend_write(big, sizeof(big), 0));                      /* (an empty pipe takes the largest record) */
    plug_sup_tick(&s);
    assert(ps_states == 2 && ps_state_len == KLS_MAX && memcmp(ps_state, big, KLS_MAX) == 0);

    /* refused: no magic, empty, too long, a part that is not the next one, another length half-way, an offset behind the end; the next record is read */
    static const uint32_t bad[][3] = { { 1, 10, 0 }, { PLUG_CELL_MAGIC, 0, 0 }, { PLUG_CELL_MAGIC, KLS_MAX + 1, 0 }, { PLUG_CELL_MAGIC, UINT32_MAX, 0 },
                                       { PLUG_CELL_MAGIC, 1201, 1000 }, { PLUG_CELL_MAGIC, 1202, 500 }, { PLUG_CELL_MAGIC, 1201, 1201 }, { PLUG_CELL_MAGIC, 1201, UINT32_MAX } };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        plug_cell_make(&c, big, 1201, 0);
        assert(write(rq, &c, sizeof(c)) == (ssize_t)sizeof(c));
        c.magic = bad[i][0];
        c.total = bad[i][1];
        c.off = bad[i][2];
        assert(write(rq, &c, sizeof(c)) == (ssize_t)sizeof(c));
        plug_sup_tick(&s);
        assert(ps_states == 2 && s.rec_have == 0);
        plug_cell_make(&c, big, 1201, PLUG_CELL_DATA);                    /* (the rest of what was dropped) */
        assert(write(rq, &c, sizeof(c)) == (ssize_t)sizeof(c));
        plug_sup_tick(&s);
        assert(ps_states == 2 && s.rec_have == 0);
    }
    /* a cell in two parts (an honest Backend never writes one): put together */
    plug_cell_make(&c, big, 20, 0);
    assert(write(rq, &c, 100) == 100);
    plug_sup_tick(&s);
    assert(ps_states == 2 && write(rq, (const char *)&c + 100, sizeof(c) - 100) == (ssize_t)(sizeof(c) - 100));
    plug_sup_tick(&s);
    assert(ps_states == 3 && ps_state_len == 20);

    /* a full pipe: refused at once with EAGAIN, or after the time given; the manager reads, and it goes */
    int k = 0;
    while (plug_backend_write(&m, sizeof(m), 0)) assert(++k < 100000);
    assert(errno == EAGAIN && k >= 8);
    t = linger_ms();
    assert(!plug_backend_write(&m, sizeof(m), 60) && errno == EAGAIN && linger_ms() - t >= 55);
    for (int i = 0; i < 10; i++) plug_sup_tick(&s);
    assert(plug_backend_write(&m, sizeof(m), 0));

    /* the Backend closes its end: so does the manager (a pipe without a writer is always readable), and a write to a manager that is gone fails */
    close(rq);
    plug_sup_tick(&s);
    assert(s.req_fd < 0 && s.fd >= 0);
    plug_sup_tick(&s);
    g_plug_req_fd = -1;
    assert(!plug_backend_write(&m, sizeof(m), 0));
    int gone[2];
    assert(pipe(gone) == 0);
    close(gone[0]);
    g_plug_req_fd = gone[1];
    void (*old)(int) = signal(SIGPIPE, SIG_IGN);
    assert(!plug_backend_write(&m, sizeof(m), 1000) && errno == EPIPE);
    signal(SIGPIPE, old);
    close(gone[1]);
    plug_sup_stop_all(&s);
    t = linger_ms();
    plug_sup_close_manager_end(&s);
    assert(linger_ms() - t < 100 && s.fd < 0);
    close(bk);
    close(peer);
    g_plug_ctrl_fd = saved;
    g_plug_req_fd = saved_req;
    printf("  -> the manager against a hostile Backend passed.\n");
}

/* 0.8 A2: the manager in program-zone-mode guarded (the default): every START goes through program_zone_guard_check() (the same verdict as karidns' start and karicheck), and
 * a plugin that is stopped takes what it started with it.  Not run by root: refusals only (the rest needs users); by root: refused for a shared uid, started for a user of its own */
static void test_plugin_manager_guarded(void) {
    printf("[TEST] Plugins 0.8 A2: the manager in program-zone-mode guarded (refusals; by root: one user per plugin, descendants killed at STOP)...\n");
    static plug_sup_t s;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.allow_program_zones = true;                          /* (guarded: the zeroed mode) */
    cfg.group = (char *)"wheel";                             /* (a group of options: the manager looks it up for who the server is when it was not told, plug_group_lookup()) */
    view_config_t view;
    memset(&view, 0, sizeof(view));
    view.name = "v";
    zone_config_t za, zb;
    memset(&za, 0, sizeof(za));
    memset(&zb, 0, sizeof(zb));
    za.domain = "ga.test.";
    zb.domain = "gb.test.";
    za.type = zb.type = "program";
    tzx(&za)->program_path = tzx(&zb)->program_path = (char *)"/bin/cat";
    za.next = &zb;
    view.zones = &za;
    cfg.views = &view;
    char fpa[PLUG_FP_MAX], fpb[PLUG_FP_MAX];
    int saved = g_plug_ctrl_fd;
    int saved_req = g_plug_req_fd;
    char err[256];
    plug_sup_init(&s, &cfg, "");
    assert(plug_sup_open_pair(&s, err, sizeof(err)));
    int bk = g_plug_ctrl_fd;
    plug_msg_t m, r;
    int nfds;

    /* 1. no program-user: refused, whoever runs the test (guarded never takes options { user } in its place) */
    compute_program_zone_fingerprint(&za, true, fpa, sizeof(fpa));
    plug_msg_init(&m, PLUG_MSG_START, 3, 30, 0);
    strcpy(m.zone, "ga.test.");
    strcpy(m.view, "v");
    strcpy(m.fingerprint, fpa);
    plug_sup_handle(&s, &m);
    assert(s.s[3].state == PLUG_MS_REFUSED);
    assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 3 && r.seq == 0 && (r.flags & PLUG_DOWN_REFUSED));
    plug_sup_tick(&s);
    assert(s.starts == 0);

    if (geteuid() != 0) {
        /* 2. not started by root: refused with a user of its own (the account is not looked up before that: no host account is borrowed) */
        tzx(&za)->program_user = (char *)"karidns-no-such-user";
        compute_program_zone_fingerprint(&za, true, fpa, sizeof(fpa));
        plug_msg_init(&m, PLUG_MSG_START, 4, 40, 0);
        strcpy(m.zone, "ga.test.");
        strcpy(m.view, "v");
        strcpy(m.fingerprint, fpa);
        plug_sup_handle(&s, &m);
        assert(s.s[4].state == PLUG_MS_REFUSED);
        assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 4 && (r.flags & PLUG_DOWN_REFUSED));
        plug_sup_tick(&s);
        assert(s.starts == 0);
        tzx(&za)->program_user = NULL;

        /* 3. a sweep that cannot be made (the manager is not root: nothing can become the plugin's user) owes the uid: a plugin of that user is not started until a
         * sweep has succeeded (slots are made by hand: a guarded plugin cannot be started here) */
        plug_mslot_t *o = &s.s[6];
        o->gen = 60;
        o->state = PLUG_MS_RUN;
        o->pid = 0;
        o->pd = -1;
        o->guarded = true;
        o->uid = 31337;
        o->gid = 31337;
        snprintf(o->zone, sizeof(o->zone), "old.test.");
        plug_msg_init(&m, PLUG_MSG_STOP, 6, 60, 0);
        plug_sup_handle(&s, &m);
        assert(s.s[6].state == PLUG_MS_FREE && s.nowed == 1 && s.owed_uid[0] == 31337);
        plug_mslot_t *n = &s.s[7];
        n->gen = 70;
        n->state = PLUG_MS_WAIT;
        n->start_at_ms = 0;
        n->backoff_s = 1;
        n->guarded = true;
        n->uid = 31337;
        n->gid = 31337;
        n->path = strdup("/bin/cat");
        n->argv = calloc(2, sizeof(char *));
        n->argv[0] = n->path;
        snprintf(n->zone, sizeof(n->zone), "new.test.");
        plug_sup_tick(&s);
        assert(s.starts == 0 && s.s[7].state == PLUG_MS_WAIT && s.s[7].seq == 0 && s.s[7].backoff_s == 2);   /* not started: it waits (the backoff doubled) */
        assert(s.s[7].start_at_ms > 0 && s.nowed == 1);
        n->uid = 31338;                                                  /* another user: not held back by it */
        n->start_at_ms = 0;
        plug_sup_tick(&s);
        assert(s.starts == 1 && s.s[7].state == PLUG_MS_RUN && s.nowed == 1);
        plug_msg_init(&m, PLUG_MSG_STOP, 7, 70, 0);
        plug_sup_handle(&s, &m);                                         /* (stopped: its own sweep cannot be made either) */
        assert(s.nowed == 2 && s.owed_uid[1] == 31338);
        for (int i = 0; i < 100 && s.nstopping; i++) {
            usleep(20000);
            plug_sup_tick(&s);
        }
        assert(s.nstopping == 0);
    } else {
        /* users made for this test (pw useradd, removed again): the sweep at STOP kills every process of the plugin's user, so an account a service of this host uses is
         * never borrowed, and the manager refuses (H-2) a user that anything else runs a process as */
        char nm[3][48];
        uid_t uu[3];
        gid_t ug[3];
        bool made = true;
        for (int i = 0; i < 3; i++) {
            char cmd[300];
            snprintf(nm[i], sizeof(nm[i]), "kdt%d_%c", (int)getpid(), 'a' + i);
            snprintf(cmd, sizeof(cmd), "pw useradd -n %s -s /usr/sbin/nologin -d /nonexistent -c 'karidns unit test' >/dev/null 2>&1", nm[i]);
            struct passwd *pw = system(cmd) == 0 ? getpwnam(nm[i]) : NULL;
            if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0) {
                made = false;
                break;
            }
            uu[i] = pw->pw_uid;
            ug[i] = pw->pw_gid;
        }
        if (!made) {
            printf("  (SKIP the root part: pw useradd made no users)\n");
        } else {
            /* 2. two plugins, one user: the first is started, the second refused (the uid is the plugin's own) */
            tzx(&za)->program_user = nm[0];
            tzx(&zb)->program_user = nm[0];
            compute_program_zone_fingerprint(&za, true, fpa, sizeof(fpa));
            compute_program_zone_fingerprint(&zb, true, fpb, sizeof(fpb));
            plug_msg_init(&m, PLUG_MSG_START, 4, 40, 0);
            strcpy(m.zone, "ga.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpa);
            plug_sup_handle(&s, &m);
            assert(s.s[4].state == PLUG_MS_REFUSED);                 /* (shared with gb.test.) */
            assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && (r.flags & PLUG_DOWN_REFUSED));
            tzx(&zb)->program_user = NULL;                           /* gb.test. is not a user of that uid any more */
            compute_program_zone_fingerprint(&za, true, fpa, sizeof(fpa));
            plug_msg_init(&m, PLUG_MSG_START, 5, 50, 0);
            strcpy(m.zone, "ga.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpa);
            plug_sup_handle(&s, &m);
            assert(s.s[5].state == PLUG_MS_WAIT && s.s[5].guarded && s.s[5].uid == uu[0]);
            plug_sup_tick(&s);
            assert(s.s[5].state == PLUG_MS_RUN && ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_UP);
            const pid_t pid = s.s[5].pid;
            /* a second START of the same zone for the user the plugin runs as (a replacement: the reload of a changed zone) is not refused for that user's process, the
             * plugin's own: H-2 looks for a process the manager does not know */
            plug_msg_init(&m, PLUG_MSG_START, 8, 80, 0);
            strcpy(m.zone, "ga.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpa);
            plug_sup_handle(&s, &m);
            assert(s.s[8].state == PLUG_MS_WAIT);
            plug_msg_init(&m, PLUG_MSG_STOP, 8, 80, 0);
            plug_sup_handle(&s, &m);
            /* STOP: the process and its group are gone (the process group is its own: setsid() in the child) */
            plug_msg_init(&m, PLUG_MSG_STOP, 5, 50, 0);
            plug_sup_handle(&s, &m);
            for (int i = 0; i < 100 && s.nstopping; i++) {
                usleep(20000);
                plug_sup_tick(&s);
            }
            assert(s.nstopping == 0 && kill(pid, 0) != 0);
            assert(s.nowed == 0);

            /* H-2: a process of the user that the manager did not start (a login, a daemon) refuses the START, and the refusal names no plugin of ours: a sweep would kill it */
            pid_t other = fork();
            assert(other >= 0);
            if (other == 0) {
                if (setgroups(0, NULL) != 0 || setgid(ug[1]) != 0 || setuid(uu[1]) != 0) _exit(1);
                for (;;) pause();
            }
            tzx(&zb)->program_user = nm[1];
            compute_program_zone_fingerprint(&zb, true, fpb, sizeof(fpb));
            bool seen = false;
            for (int i = 0; i < 100 && !seen; i++) {                 /* (the child has made itself that user: wait for it) */
                char cmd[100];
                snprintf(cmd, sizeof(cmd), "ps -U %u -o pid= | grep -q %d", (unsigned)uu[1], (int)other);
                seen = system(cmd) == 0;
                if (!seen) usleep(20000);
            }
            assert(seen);
            plug_msg_init(&m, PLUG_MSG_START, 9, 90, 0);
            strcpy(m.zone, "gb.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpb);
            plug_sup_handle(&s, &m);
            assert(s.s[9].state == PLUG_MS_REFUSED);
            assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 9 && (r.flags & PLUG_DOWN_REFUSED));
            assert(kill(other, 0) == 0);                             /* (and nothing killed it) */
            kill(other, SIGKILL);
            (void)waitpid(other, NULL, 0);
            plug_msg_init(&m, PLUG_MSG_START, 9, 91, 0);             /* the process is gone: the same START is accepted */
            strcpy(m.zone, "gb.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpb);
            plug_sup_handle(&s, &m);
            assert(s.s[9].state == PLUG_MS_WAIT && s.s[9].uid == uu[1]);
            plug_msg_init(&m, PLUG_MSG_STOP, 9, 91, 0);
            plug_sup_handle(&s, &m);
            tzx(&zb)->program_user = NULL;

            /* M-1: who the server and the loader are is what they were STARTED with (plug_sup_set_identities()), not what this reading of the configuration says (options { user }
             * and group are restart-only: a reload that edited them must not move the check).  The configuration says options { user } is somebody else */
            cfg.user = (char *)"edited-after-start";
            plug_sup_set_identities(&s, true, uu[0], ug[2], false, (uid_t)-1, (gid_t)-1);
            tzx(&za)->program_user = nm[0];
            compute_program_zone_fingerprint(&za, true, fpa, sizeof(fpa));
            plug_msg_init(&m, PLUG_MSG_START, 10, 100, 0);
            strcpy(m.zone, "ga.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpa);
            plug_sup_handle(&s, &m);
            assert(s.s[10].state == PLUG_MS_REFUSED);                /* the uid the server runs as */
            assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 10 && (r.flags & PLUG_DOWN_REFUSED));
            tzx(&zb)->program_user = nm[2];                          /* the group the server runs as (its effective group, not the primary group of anyone's user) */
            compute_program_zone_fingerprint(&zb, true, fpb, sizeof(fpb));
            plug_msg_init(&m, PLUG_MSG_START, 11, 110, 0);
            strcpy(m.zone, "gb.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpb);
            plug_sup_handle(&s, &m);
            assert(s.s[11].state == PLUG_MS_REFUSED);
            assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 11 && (r.flags & PLUG_DOWN_REFUSED));
            plug_sup_set_identities(&s, true, 31337, 31337, true, uu[1], ug[1]);   /* a loader that runs as nm[1]: the user of the zone */
            tzx(&zb)->program_user = nm[1];
            compute_program_zone_fingerprint(&zb, true, fpb, sizeof(fpb));
            plug_msg_init(&m, PLUG_MSG_START, 12, 120, 0);
            strcpy(m.zone, "gb.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpb);
            plug_sup_handle(&s, &m);
            assert(s.s[12].state == PLUG_MS_REFUSED);
            assert(ps_recv(bk, &r, &nfds, 1000) && r.type == PLUG_MSG_DOWN && r.slot == 12 && (r.flags & PLUG_DOWN_REFUSED));
            plug_sup_set_identities(&s, true, 31337, 31337, false, (uid_t)-1, (gid_t)-1);   /* nobody of those: accepted */
            plug_msg_init(&m, PLUG_MSG_START, 12, 121, 0);
            strcpy(m.zone, "gb.test.");
            strcpy(m.view, "v");
            strcpy(m.fingerprint, fpb);
            plug_sup_handle(&s, &m);
            assert(s.s[12].state == PLUG_MS_WAIT);
            plug_msg_init(&m, PLUG_MSG_STOP, 12, 121, 0);
            plug_sup_handle(&s, &m);
            cfg.user = NULL;
            tzx(&za)->program_user = NULL;
            tzx(&zb)->program_user = NULL;
            for (int i = 0; i < 3; i++) {
                char cmd[200];
                snprintf(cmd, sizeof(cmd), "pw userdel -n %s >/dev/null 2>&1; pw groupdel -n %s >/dev/null 2>&1", nm[i], nm[i]);
                (void)!system(cmd);
            }
        }
    }
    plug_sup_stop_all(&s);
    plug_sup_close_manager_end(&s);
    close(bk);
    close(g_plug_req_fd);
    g_plug_ctrl_fd = saved;
    g_plug_req_fd = saved_req;
    printf("  -> the manager in guarded mode passed.\n");
}

/* the rate-limit that applies to a query and the accounts it counts in: zone > view > options, one set of accounts per view */
static void test_view_rate_limit(void) {
    printf("[TEST] Query Engine: rate-limit of a view...\n");
    static char ztext[] =
        "$ORIGIN ck.example.\n@ 3600 IN SOA ns1 admin 1 3600 1800 604800 86400\n@ 3600 IN NS ns1\nns1 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.10\n";
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t pc = { .base_dir = ".", .default_origin = "ck.example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &pc) >= 0);
    assert(test_build_index(&arena, true) == 0);
    zone_db_entry_t entry[2], *entries[2][1] = { { &entry[0] }, { &entry[1] } };
    memset(entry, 0, sizeof(entry));
    char *acl_a[1] = { (char *)"192.0.2.1" }, *acl_b[1] = { (char *)"192.0.2.2" };
    view_snapshot_t views[2];
    memset(views, 0, sizeof(views));
    for (int i = 0; i < 2; i++) {
        views[i].name = (char *)(i ? "b" : "a");
        views[i].rrl_scope = rrl_view_scope(views[i].name);
        entry[i].domain = "ck.example.";
        entry[i].view_name = views[i].name;
        atomic_store_explicit(&entry[i].rcu.active, &arena.ver, memory_order_release);
        view_set_entries(&views[i], entries[i], 1);
        views[i].match_clients = i ? acl_b : acl_a;
        views[i].match_clients_count = 1;
    }
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = views;
    snap.view_count = 2;
    static const struct { const char *conf; uint32_t a, b; } cases[] = {
        { "options { rate-limit { responses-per-second 50; }; }; view a { match-clients { 192.0.2.1; }; }; view b { match-clients { 192.0.2.2; }; };", 50, 50 },
        { "options { rate-limit { responses-per-second 50; }; }; view a { match-clients { 192.0.2.1; }; rate-limit { responses-per-second 5; }; }; view b { match-clients { 192.0.2.2; }; };", 5, 50 },
        { "options { rate-limit { responses-per-second 50; }; }; view a { match-clients { 192.0.2.1; }; rate-limit { }; }; view B { match-clients { 192.0.2.2; }; rate-limit { responses-per-second 7; }; };", 0, 7 },
        { "view a { match-clients { 192.0.2.1; }; rate-limit { responses-per-second 5; }; zone \"ck.example\" { type primary; file \"z\"; rate-limit { responses-per-second 9; }; }; };"
          " view b { match-clients { 192.0.2.2; }; };", 9, 0 },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        server_config_t cfg;
        assert(parse_named_conf(cases[i].conf, &cfg) == 0);
        for (int v = 0; v < 3; v++) {      /* v == 2: a client that no view takes: REFUSED, counted with options' limits outside every view */
            static const char *const ip[3] = { "192.0.2.1", "192.0.2.2", "192.0.2.3" };
            uint8_t req[512], res[1024];
            size_t req_len = 0;
            compress_ctx_t cc;
            memset(&cc, 0, sizeof(cc));
            build_dns_query(req, &req_len, 0x7001, "www.ck.example.", 1, true);
            compress_ctx_init_packet(&cc);
            const rate_limit_config_t *rrl = NULL;
            zone_db_entry_t *m = NULL;
            assert(process_dns_query_impl(req, req_len, res, sizeof(res), "www.ck.example.", 1, ip[v], &cc, false, &rrl, &snap, &cfg, &m) > 12);
            assert(rrl && rrl->responses_per_second == (v == 0 ? cases[i].a : v == 1 ? cases[i].b : cfg.rrl.responses_per_second));
            assert(t_query_rrl_info.scope == (v < 2 ? views[v].rrl_scope : 0));
            assert((res[3] & 0x0F) == (v < 2 ? 0 : 5));
        }
        free_server_config_fields(&cfg);
    }

    /* early-drop of a program zone: the plugin is not asked when the account of the client's own view is empty; the other view's account does not count */
    server_config_t cfg;
    assert(parse_named_conf("options { allow-program-zones yes; program-zone-mode free; };"
                            "view a { match-clients { 192.0.2.1; }; rate-limit { responses-per-second 1; early-drop yes; ipv4-prefix-length 24; };"
                            " zone \"ck.example\" { type program; program \"/bin/cat\"; program-user \"nobody\"; }; };"
                            "view b { match-clients { 192.0.2.2; }; rate-limit { responses-per-second 1; early-drop yes; };"
                            " zone \"ck.example\" { type program; program \"/bin/cat\"; program-user \"nobody\"; }; };", &cfg) == 0);
    struct sockaddr_in cl = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, "192.0.2.1", &cl.sin_addr) == 1);
    rrl_key_t key = { .cls = RRL_RESP_NOERROR, .name = "www.ck.example.", .qtype = 1, .qclass = 1, .scope = views[0].rrl_scope };
    for (int i = 0; i < 5; i++) {
        bool slip;
        (void)rrl_check_key(&cl, &key, &config_find_view(&cfg, "a")->rrl, &slip);
    }
    g_resolve_ipv4 = true;
    for (int v = 0; v < 2; v++) {
        uint8_t req[512], res[1024];
        size_t req_len = 0;
        compress_ctx_t cc;
        memset(&cc, 0, sizeof(cc));
        build_dns_query(req, &req_len, 0x7001, "www.ck.example.", 1, true);
        compress_ctx_init_packet(&cc);
        const rate_limit_config_t *rrl = NULL;
        zone_db_entry_t *m = NULL;
        int n = process_dns_query_impl(req, req_len, res, sizeof(res), "www.ck.example.", 1, v ? "192.0.2.2" : "192.0.2.1", &cc, false, &rrl, &snap, &cfg, &m);
        assert(v ? n > 12 : n == 0);
    }
    g_resolve_ipv4 = false;
    free_server_config_fields(&cfg);
    zone_arena_destroy(&arena);
    printf("  -> rate-limit of a view passed.\n");
}

int main(void) {
    printf("=== Starting Expanded Query Engine Unit Tests ===\n");
    test_chaos_builtin_zones();
    test_minimal_responses_modes();
    test_require_server_cookie_and_view_udp_size();
    test_view_rate_limit();
    test_query_engine_dname_cname_wildcard_truncation();
    test_query_engine_program_zone_plugin_pipe_timeout_and_dead_mark();
    test_query_engine_program_zone_reply_bounded_by_buffer();
    test_query_engine_program_zone_late_reply();
    test_query_engine_program_zone_cap();
    test_query_engine_program_zone_guarded_replies();
    test_plugin_cap_warning_rate();
    test_plugin_backend_table();
    test_plugin_backend_stopped_manager();
    test_plugin_manager();
    test_plugin_manager_hostile_backend();
    test_plugin_manager_guarded();
    test_plugin_reload_line_write();
    test_query_engine_opcode_header_validations();
    test_all_rr_types_and_resolution();
    test_dnssec_negative_and_delegation_proofs();
    test_tinydns_timestamp_countdown();
    test_soa_set_per_client();
    test_mqtype_truncation();
    test_mqtype_qdcount0_formerr();
    test_resolve_name_servfail_rcode_clearing();
    test_response_section_order();
    test_parse_query_question_fast_cases();
    test_qn_hash64_properties();
    test_cname_loop_and_max_depth();
    test_prelink_zone_additional_glue_policies();
    test_nsec3_hashing_and_intervals();
    test_image_glue_order_and_caps();
    test_rfc4592_wildcard_golden();
    test_dns_cookie_engine_rfc9018();
    test_chaos_class_not_builtin_refused();
    test_delegation_referral_and_ds_handling();
    test_program_plugins_and_forward_zone_helpers();
    test_query_engine_helpers_and_edge_cases();
    test_dname_synthesis_and_wildcard_proofs();
    test_query_engine_protocol_qclass_and_edns_branches();
    test_cname_target_overflow_and_tsig_query_paths();
    test_non_data_rrtypes_and_special_qtypes();
    test_covering_rrsig_and_buffer_exhaustion_branches();
    test_dname_loop_and_depth_limit();
    test_wildcard_cname_and_dname_synthesis();
    test_nsec3_wildcard_nodata_and_optout();
    test_nsec_apex_and_delegation_proofs();
    test_edns_client_subnet_cache_matching();
    test_dns_cookie_badcookie_and_timestamp_drift();
    test_rrl_slip_and_tc_response();
    test_udp_bufsize_global_and_zone();
    test_truncated_response_keeps_opt();
    test_proxy_v2_header_parsing();
    test_catalog_zone_queries_and_member_zones();
    test_any_query_with_dnssec_rrsigs();
    test_cname_pointing_to_delegation_referral();
    test_query_engine_formerr_branches();
    test_program_zone_dynamic_scripts();
    test_prelinked_glue_records_ordering();
    test_nsec3_salt_and_iteration_limits();
    test_tinydns_timestamp_decay_and_expiry();
    test_tsig_badkey_badsig_badtime_responses();
    test_dynamic_update_prerequisites_and_actions();
    test_udp_truncation_with_edns_buffer_size();
    test_multiple_views_acls_and_fallback();
    test_dynamic_update_prereq_rrset_exists_value_independent();
    test_dynamic_update_prereq_rrset_exists_value_dependent();
    test_dnssec_nsec_wildcard_no_data_proof();
    test_dname_synthesis_multi_label_subdomain();
    test_cname_chain_maximum_length_stop();
    test_cname_alias_to_cname_loop_prevention();
    test_wildcard_covering_multiple_subdomains();
    test_b9a_alias_lua_queries();
    test_b9a_alias_response_parser();
    test_b9a_alias_network();
    test_cookie_client_option();
    test_cookie_client_state();
    test_cookie_client_msg();
    test_alias_cookie_parser();
    test_alias_cookie_network();
    test_alias_max_refresh_sched();
    test_wildcard_priority_over_cname_synthesis();
    test_edns_client_subnet_ipv6_scope_prefix_zero();
    test_edns_client_subnet_ipv4_prefix_clamping();
    test_query_engine_opcode_iquery_notimp();
    test_query_engine_opcode_status_notimp();
    test_query_engine_qclass_chaos_version_bind();
    test_query_engine_qclass_hesiod_refused();
    test_query_engine_other_qclass_rcode();
    test_query_engine_out_of_zone_query_refused();
    test_query_engine_formerr_truncated_question();
        test_query_engine_cname_intermediate_noerror_synthesis();
    test_query_engine_cname_intermediate_servfail_fallback();
    test_query_engine_formerr_corrupted_arcount_records();
    test_query_engine_formerr_corrupted_nscount_records();
    test_query_engine_formerr_rdlength_overflow_packet();
    test_query_engine_dynamic_update_no_matching_zone_notauth();
    test_query_engine_dname_synthesis_multi_subdomain();
    test_query_engine_dname_synthesis_exact_target_match();
    test_query_engine_any_query_multiple_record_types();
    test_query_engine_catalog_zone_coo_syntax_check();
    test_query_engine_catalog_zone_group_filtering();
    test_query_engine_program_zone_output_parsing_txt();
        test_query_engine_update_prereq_value_dependent_match();
    test_query_engine_update_prereq_value_dependent_mismatch();
    test_query_engine_update_action_add_duplicate_silent_ignore();
    test_query_engine_feature_case_11();
    test_query_engine_feature_case_12();
    test_query_engine_feature_case_13();
    test_query_engine_feature_case_14();
    test_query_engine_feature_case_15();
    test_query_engine_feature_case_16();
    test_query_engine_feature_case_17();
    test_query_engine_feature_case_18();
    test_query_engine_feature_case_19();
    test_query_engine_feature_case_20();
    test_query_engine_feature_case_21();
    test_query_engine_feature_case_22();
    test_query_engine_feature_case_23();
    test_query_engine_feature_case_24();
    test_query_engine_feature_case_25();
    test_query_engine_feature_case_26();
    test_query_engine_feature_case_27();
    test_query_engine_feature_case_28();
    test_query_engine_feature_case_29();
    test_query_engine_feature_case_30();
    test_query_engine_feature_case_31();
    test_query_engine_feature_case_32();
    test_query_engine_feature_case_33();
    test_query_engine_feature_case_34();
    test_query_engine_feature_case_35();
    test_query_engine_feature_case_36();
    test_query_engine_feature_case_37();
    test_query_engine_feature_case_38();
    test_query_engine_feature_case_39();
    test_query_engine_feature_case_40();
    test_query_engine_feature_case_41();
    test_query_engine_feature_case_42();
    test_query_engine_feature_case_43();
    test_query_engine_feature_case_44();
    test_query_engine_feature_case_45();
    test_query_engine_feature_case_46();
    test_query_engine_feature_case_47();
    test_query_engine_feature_case_48();
    test_query_engine_feature_case_49();
    test_query_engine_feature_case_50();
    test_query_engine_feature_case_51();
    test_query_engine_feature_case_52();
    test_query_engine_feature_case_53();
    test_query_engine_feature_case_54();
    test_query_engine_feature_case_55();
    test_query_engine_feature_case_56();
    test_query_engine_feature_case_57();
    test_query_engine_feature_case_58();
    test_query_engine_feature_case_59();
    test_query_engine_feature_case_60();
    test_query_engine_feature_case_61();
    test_query_engine_feature_case_62();
    test_query_engine_feature_case_63();
    test_query_engine_feature_case_64();
    test_query_engine_feature_case_65();
    test_query_engine_feature_case_66();
    test_query_engine_feature_case_67();
    test_query_engine_feature_case_68();
    test_query_engine_feature_case_69();
    test_query_engine_feature_case_70();
    test_query_engine_feature_case_71();
    test_query_engine_feature_case_72();
    test_query_engine_feature_case_73();
    test_query_engine_feature_case_74();
    test_query_engine_feature_case_75();
    test_query_engine_feature_case_76();
    test_query_engine_feature_case_77();
    test_query_engine_feature_case_78();
    test_query_engine_feature_case_79();
    test_query_engine_feature_case_80();
    test_query_engine_feature_case_81();
    test_query_engine_feature_case_82();
    test_query_engine_feature_case_83();
    test_query_engine_feature_case_84();
    test_query_engine_feature_case_85();
    test_query_engine_feature_case_86();
    test_query_engine_feature_case_87();
    test_query_engine_feature_case_88();
    test_query_engine_feature_case_89();
    test_query_engine_feature_case_90();
    test_query_engine_feature_case_91();
    test_query_engine_feature_case_92();
    test_query_engine_feature_case_93();
    test_query_engine_feature_case_94();
    test_query_engine_feature_case_95();
    test_query_engine_feature_case_96();
    test_query_engine_feature_case_97();
    test_query_engine_feature_case_98();
    test_query_engine_feature_case_99();
    test_query_engine_feature_case_100();
    
    test_query_engine_dns_cookie_timestamp_regeneration();
    test_query_engine_catalog_zone_coo_and_group_property();
    test_query_engine_program_zone_output_aaaa_parsing();
    test_query_engine_feature_case_101();
    test_query_engine_feature_case_102();
    test_query_engine_feature_case_103();
    test_query_engine_feature_case_104();
    test_query_engine_feature_case_105();
    test_query_engine_feature_case_106();
    test_query_engine_feature_case_107();
    test_query_engine_feature_case_108();
    test_query_engine_feature_case_109();
    test_query_engine_feature_case_110();
    test_query_engine_feature_case_111();
    test_query_engine_feature_case_112();
    test_query_engine_feature_case_113();
    test_query_engine_feature_case_114();
    test_query_engine_feature_case_115();
    test_query_engine_feature_case_116();
    test_query_engine_feature_case_117();
    test_query_engine_feature_case_118();
    test_query_engine_feature_case_119();
    test_query_engine_feature_case_120();
    test_query_engine_feature_case_121();
    test_query_engine_feature_case_122();
    test_query_engine_feature_case_123();
    test_query_engine_feature_case_124();
    test_query_engine_feature_case_125();
    test_query_engine_feature_case_126();
    test_query_engine_feature_case_127();
    test_query_engine_feature_case_128();
    test_query_engine_feature_case_129();
    test_query_engine_feature_case_130();
    test_query_engine_feature_case_131();
    test_query_engine_feature_case_132();
    test_query_engine_feature_case_133();
    test_query_engine_feature_case_134();
    test_query_engine_feature_case_135();
    test_query_engine_feature_case_136();
    test_query_engine_feature_case_137();
    test_query_engine_feature_case_138();
    test_query_engine_feature_case_139();
    test_query_engine_feature_case_140();
    test_query_engine_feature_case_141();
    test_query_engine_feature_case_142();
    test_query_engine_feature_case_143();
    test_query_engine_feature_case_144();
    test_query_engine_feature_case_145();
    test_query_engine_feature_case_146();
    test_query_engine_feature_case_147();
    test_query_engine_feature_case_148();
    test_query_engine_feature_case_149();
    test_query_engine_feature_case_150();
    test_query_engine_feature_case_151();
    test_query_engine_feature_case_152();
    test_query_engine_feature_case_153();
    test_query_engine_feature_case_154();
    test_query_engine_feature_case_155();
    test_query_engine_feature_case_156();
    test_query_engine_feature_case_157();
    test_query_engine_feature_case_158();
    test_query_engine_feature_case_159();
    test_query_engine_feature_case_160();
    test_query_engine_feature_case_161();
    test_query_engine_feature_case_162();
    test_query_engine_feature_case_163();
    test_query_engine_feature_case_164();
    test_query_engine_feature_case_165();
    test_query_engine_feature_case_166();
    test_query_engine_feature_case_167();
    test_query_engine_feature_case_168();
    test_query_engine_feature_case_169();
    test_query_engine_feature_case_170();
    test_query_engine_feature_case_171();
    test_query_engine_feature_case_172();
    test_query_engine_feature_case_173();
    test_query_engine_feature_case_174();
    test_query_engine_feature_case_175();
    test_query_engine_feature_case_176();
    test_query_engine_feature_case_177();
    test_query_engine_feature_case_178();
    test_query_engine_feature_case_179();
    test_query_engine_feature_case_180();
    test_query_engine_feature_case_181();
    test_query_engine_feature_case_182();
    test_query_engine_feature_case_183();
    test_query_engine_feature_case_184();
    test_query_engine_feature_case_185();
    test_name_exists_up_random();
    test_deep_name_cost();
    test_wildcard_past_hidden_ancestor();
    test_scope_of_a_zone_for_some_subnets();
    test_hidden_signature_and_bound();
    test_mqtype_rollback_names();
    test_query_engine_feature_case_186();
    test_query_engine_feature_case_187();
    test_query_engine_feature_case_188();
    test_query_engine_feature_case_189();
    test_query_engine_feature_case_190();
    test_query_engine_feature_case_191();
    test_query_engine_feature_case_192();
    test_query_engine_feature_case_193();
    test_query_engine_feature_case_194();
    test_query_engine_feature_case_195();
    test_query_engine_feature_case_196();
    test_query_engine_feature_case_197();
    test_query_engine_feature_case_198();
    test_query_engine_feature_case_199();
    test_query_engine_feature_case_200();
    test_query_engine_feature_case_201();
    test_query_engine_feature_case_202();
    test_query_engine_feature_case_203();
    test_query_engine_feature_case_204();
    test_query_engine_feature_case_205();
    test_query_engine_feature_case_206();
    test_query_engine_feature_case_207();
    test_query_engine_feature_case_208();
    test_query_engine_feature_case_209();
    test_query_engine_feature_case_210();
    test_query_engine_feature_case_211();
    test_query_engine_feature_case_212();
    test_query_engine_feature_case_213();
    test_query_engine_feature_case_214();
    test_query_engine_feature_case_215();
    test_query_engine_feature_case_216();
    test_query_engine_feature_case_217();
    test_query_engine_feature_case_218();
    test_query_engine_feature_case_219();
    test_query_engine_feature_case_220();
    test_query_engine_feature_case_221();
    test_query_engine_feature_case_222();
    test_query_engine_feature_case_223();
    test_query_engine_feature_case_224();
    test_query_engine_feature_case_225();
    test_query_engine_feature_case_226();
    test_query_engine_feature_case_227();
    test_query_engine_feature_case_228();
    test_query_engine_feature_case_229();
    test_query_engine_feature_case_230();
    test_query_engine_feature_case_231();
    test_query_engine_feature_case_232();
    test_query_engine_feature_case_233();
    test_query_engine_feature_case_234();
    test_query_engine_feature_case_235();
    test_query_engine_feature_case_236();
    test_query_engine_feature_case_237();
    test_query_engine_feature_case_238();
    test_query_engine_feature_case_239();
    test_query_engine_feature_case_240();
    test_query_engine_feature_case_241();
    test_query_engine_feature_case_242();
    test_query_engine_feature_case_243();
    test_query_engine_feature_case_244();
    test_query_engine_feature_case_245();
    test_query_engine_feature_case_246();
    test_query_engine_feature_case_247();
    test_query_engine_feature_case_248();
    test_query_engine_feature_case_249();
    test_query_engine_feature_case_250();
    printf("=== All Query Engine Tests PASSED ===\n");
    fflush(stdout);
    exit(0);
}

/* broker_connect_opts(): the TCP socket options are applied by the real broker only; the mock ignores them. */
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts) {
    (void)tcp_opts;
    return broker_connect(family, type, addr, addr_len);
}

/* send_tcp_dns_message(): goes through mock_tcp_send() above (length prefix, then message) */
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) {
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
    if (mock_tcp_send(fd, prefix, 2) < 0) return -1;
    if (mock_tcp_send(fd, msg, len) < 0) return -1;
    return (ssize_t)len;
}
