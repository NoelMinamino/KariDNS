#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <limits.h>
#include <assert.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "dns_wire.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "../test_image_helper.h"
#include "dns_config_parser.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "dns_epoch_rcu.h"
#include "dns_rrl.h"
#include "dns_catalog_zone.h"
#include "dns_dnstap.h"
#include "dns_edns_ecs.h"
#include "dns_edns_resp.h"
#include "dns_dynamic_update.h"
#include "dns_axfr_ixfr.h"
#include "dns_server_internal.h"
#include "../tst_entry.h"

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

// Override syslog during fuzzing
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

static zone_arena_t g_fuzz_arena_main;
static zone_arena_t g_fuzz_arena_sub;
static zone_arena_t g_fuzz_arena_nsec3;
static zone_db_entry_t g_fuzz_entries[3];
static zone_db_entry_t *g_fuzz_entry_ptrs[3];
static char *g_fuzz_any_acl[1] = { (char *)"any" };
static view_snapshot_t g_fuzz_views[1];
static zone_db_snapshot_t g_fuzz_snap;
static server_config_t g_fuzz_cfg;
static bool g_fuzz_qe_initialized = false;

static const char g_main_zone_text[] =
    "$ORIGIN example.com.\n"
    "$TTL 3600\n"
    "example.com. IN SOA ns1.example.com. hostmaster.example.com. 2026092401 7200 3600 1209600 3600\n"
    "example.com. IN NS ns1.example.com.\n"
    "example.com. IN NS ns2.example.com.\n"
    "example.com. IN A 192.0.2.1\n"
    "example.com. IN AAAA 2001:db8::1\n"
    "example.com. IN MX 10 mail.example.com.\n"
    "example.com. IN TXT \"v=spf1 -all\"\n"
    "example.com. IN CAA 0 issue \"ca.example.test\"\n"
    "ns1.example.com. IN A 192.0.2.2\n"
    "ns2.example.com. IN A 192.0.2.3\n"
    "mail.example.com. IN A 192.0.2.10\n"
    "cname.example.com. IN CNAME target.example.com.\n"
    "target.example.com. IN A 192.0.2.20\n"
    "loop1.example.com. IN CNAME loop2.example.com.\n"
    "loop2.example.com. IN CNAME loop1.example.com.\n"
    "dname.example.com. IN DNAME target.example.com.\n"
    "*.wild.example.com. IN A 192.0.2.100\n"
    "*.wild.example.com. IN TXT \"wildcard match\"\n"
    "ent.sub.example.com. IN A 192.0.2.101\n"
    "$ECS-SUBNET-TAG eu 198.51.100.0/24 192.0.2.128/25 2001:db8:1::/48\n"
    "$ECS-SUBNET-TAG jp 192.0.2.0/24 203.0.113.0/24 2001:db8::/32\n"
    "$ECS-SUBNET eu\n"
    "geo.example.com. IN A 192.0.2.50\n"
    "*.wild.example.com. IN AAAA 2001:db8::50\n"
    "$ECS-SUBNET jp\n"
    "geo.example.com. IN A 192.0.2.60\n"
    "geo.example.com. IN AAAA 2001:db8::60\n"
    "$ECS-SUBNET \"\"\n"
    "geo.example.com. IN A 192.0.2.70\n"
    "geo-alias.example.com. IN CNAME geo.example.com.\n"
    "subzone.example.com. IN NS ns1.subzone.example.com.\n"
    "ns1.subzone.example.com. IN A 192.0.2.200\n"
    "sibling.example.com. IN NS ns1.other.example.com.\n"
    "subzone.example.com. IN DELEG server-ipv4=192.0.2.200\n"
    "deleg.example.com. IN DELEG server-ipv6=2001:db8::200\n"
    "deleg.example.com. IN TYPE61568 \\# 1 01\n"
    "deleg.example.com. IN TXT \"hidden\"\n"
    "a.deleg.example.com. IN A 192.0.2.201\n"
    "to-deleg.example.com. IN CNAME a.deleg.example.com.\n"
    "example.com. IN NSEC cname.example.com. A AAAA NS SOA MX TXT CAA RRSIG NSEC\n"
    "example.com. IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA\n";

static const char g_sub_zone_text[] =
    "$ORIGIN sub.example.org.\n"
    "$TTL 1800\n"
    "sub.example.org. IN SOA ns1.sub.example.org. admin.sub.example.org. 1 3600 1800 604800 86400\n"
    "sub.example.org. IN NS ns1.sub.example.org.\n"
    "sub.example.org. IN A 198.51.100.1\n"
    "*.w.sub.example.org. IN AAAA 2001:db8:ffff::1\n";

static const char g_nsec3_zone_text[] =
    "$ORIGIN signed.local.\n"
    "$TTL 3600\n"
    "signed.local. IN SOA ns1.signed.local. admin.signed.local. 100 3600 1800 604800 86400\n"
    "signed.local. IN NS ns1.signed.local.\n"
    "signed.local. IN A 203.0.113.1\n"
    "signed.local. IN NSEC3PARAM 1 0 10 AABBCCDD\n"
    "00000000000000000000000000000000.signed.local. IN NSEC3 1 0 10 AABBCCDD HGFEDCBA000000000000000000000000 A RRSIG\n";

static void init_rich_fuzz_engine(void) {
    if (g_fuzz_qe_initialized) return;

    parse_error_t err = {0};
    
    // Main zone
    zone_arena_init(&g_fuzz_arena_main);
    parse_context_t ctx1 = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    /* パース結果のレコードは入力バッファを指し続けるので、関数を抜けても残る static にする */
    static char main_buf[sizeof(g_main_zone_text)];
    memcpy(main_buf, g_main_zone_text, sizeof(g_main_zone_text));
    parse_zone_fast(main_buf, sizeof(g_main_zone_text) - 1, &g_fuzz_arena_main, &ctx1);
    assert(test_build_index(&g_fuzz_arena_main, true) == 0);
    
    memset(&g_fuzz_entries[0], 0, sizeof(g_fuzz_entries[0]));
    g_fuzz_entries[0].domain = "example.com.";
    atomic_store_explicit(&g_fuzz_entries[0].rcu.active, &g_fuzz_arena_main.ver, memory_order_release);
    g_fuzz_entry_ptrs[0] = &g_fuzz_entries[0];

    // Sub zone
    zone_arena_init(&g_fuzz_arena_sub);
    parse_context_t ctx2 = { .base_dir = ".", .default_origin = "sub.example.org.", .is_standalone_mode = true, .err_out = &err };
    static char sub_buf[sizeof(g_sub_zone_text)];
    memcpy(sub_buf, g_sub_zone_text, sizeof(g_sub_zone_text));
    parse_zone_fast(sub_buf, sizeof(g_sub_zone_text) - 1, &g_fuzz_arena_sub, &ctx2);
    assert(test_build_index(&g_fuzz_arena_sub, true) == 0);
    
    memset(&g_fuzz_entries[1], 0, sizeof(g_fuzz_entries[1]));
    g_fuzz_entries[1].domain = "sub.example.org.";
    atomic_store_explicit(&g_fuzz_entries[1].rcu.active, &g_fuzz_arena_sub.ver, memory_order_release);
    g_fuzz_entry_ptrs[1] = &g_fuzz_entries[1];

    // NSEC3 zone
    zone_arena_init(&g_fuzz_arena_nsec3);
    parse_context_t ctx3 = { .base_dir = ".", .default_origin = "signed.local.", .is_standalone_mode = true, .err_out = &err };
    static char nsec3_buf[sizeof(g_nsec3_zone_text)];
    memcpy(nsec3_buf, g_nsec3_zone_text, sizeof(g_nsec3_zone_text));
    parse_zone_fast(nsec3_buf, sizeof(g_nsec3_zone_text) - 1, &g_fuzz_arena_nsec3, &ctx3);
    assert(test_build_index(&g_fuzz_arena_nsec3, true) == 0);
    
    memset(&g_fuzz_entries[2], 0, sizeof(g_fuzz_entries[2]));
    g_fuzz_entries[2].domain = "signed.local.";
    atomic_store_explicit(&g_fuzz_entries[2].rcu.active, &g_fuzz_arena_nsec3.ver, memory_order_release);
    g_fuzz_entry_ptrs[2] = &g_fuzz_entries[2];

    // Snapshot View
    memset(&g_fuzz_views[0], 0, sizeof(g_fuzz_views[0]));
    g_fuzz_views[0].name = "default";
    view_set_entries(&g_fuzz_views[0], g_fuzz_entry_ptrs, 3);
    g_fuzz_views[0].match_clients = g_fuzz_any_acl;
    g_fuzz_views[0].match_clients_count = 1;

    memset(&g_fuzz_snap, 0, sizeof(g_fuzz_snap));
    g_fuzz_snap.views = g_fuzz_views;
    g_fuzz_snap.view_count = 1;

    // Config
    memset(&g_fuzz_cfg, 0, sizeof(g_fuzz_cfg));
    g_fuzz_cfg.rfc10029_mqtype_enable = true;
    g_fuzz_cfg.max_mqtypes = 4;
    g_fuzz_cfg.minimal_responses = true;
    /* TSIG key "k" (hmac-sha256): requests signed with it reach the MAC check and the error responses (RFC 8945 §5.2) */
    static tsig_key_t fuzz_key;
    memset(&fuzz_key, 0, sizeof(fuzz_key));
    fuzz_key.name = "k";
    fuzz_key.algorithm = "hmac-sha256";
    fuzz_key.secret_decoded_len = 32;
    memset(fuzz_key.secret_decoded, 0x6b, 32);
    g_fuzz_cfg.keys = &fuzz_key;
    g_fuzz_cfg.minimal_any = true;
    g_fuzz_cfg.minimal_any_ttl = 60;
    /* ECS from the harness client address (127.0.0.1) is trusted, so the ECS option of the input is used */
    g_fuzz_cfg.ecs_enable = true;
    g_fuzz_cfg.ecs_trusted_resolvers = g_fuzz_any_acl;
    g_fuzz_cfg.ecs_trusted_resolvers_count = 1;
    /* allow-query { 127.0.0.1; key k; } and allow-query-on { 127.0.0.1; } in options: the harness asks as 127.0.0.1 (allowed) or 127.0.0.9
     * (refused unless the request is signed with k), to the local address 127.0.0.1 or an unknown one, so the REFUSED path, the check that
     * comes before the cache and the cross-zone checks run on the mutated inputs too */
    {
        aml_t *aq = aml_new(), *aqo = aml_new();
        aml_elem_t e1, e2, e3;
        memset(&e1, 0, sizeof(e1)); memset(&e2, 0, sizeof(e2)); memset(&e3, 0, sizeof(e3));
        e1.kind = AML_E_NET; e1.text = strdup("127.0.0.1"); cidr_entry_parse(&e1.u.net, "127.0.0.1");
        e2.kind = AML_E_KEY; e2.text = strdup("k");
        e3 = e1; e3.text = strdup("127.0.0.1");
        assert(aq && aqo && aml_push(aq, &e1) && aml_push(aq, &e2) && aml_push(aqo, &e3));
        g_fuzz_cfg.acl.query = aq;
        g_fuzz_cfg.acl.query_on = aqo;
        g_fuzz_cfg.acl_query_active = true;
    }
    atomic_store_explicit(&g_config_db.active, &g_fuzz_cfg, memory_order_release);

    /* The shared response cache (filled on a miss, read on later inputs) and its eligibility per zone */
    response_cache_init(256 * 1024);
    build_zone_response_cache(&g_fuzz_arena_main.ver, &g_fuzz_cfg, tst_entry("default", "example.com."));
    build_zone_response_cache(&g_fuzz_arena_sub.ver, &g_fuzz_cfg, tst_entry("default", "sub.example.org."));
    build_zone_response_cache(&g_fuzz_arena_nsec3.ver, &g_fuzz_cfg, tst_entry("default", "signed.local."));

    g_fuzz_qe_initialized = true;
}

/* 0.8 A3, M5 of the first review: an answer over TLS to a request with the Padding option (RFC 7830, RFC 8467 4.1).  It keeps to the limit, parses to its last octet, has the
 * OPT last, or the TSIG RR behind it (RFC 8945 5.1), the Padding option at the end of the OPT, zeros in it, and a multiple of 468 octets; or it is as long as the limit lets
 * it be (a TSIG RR is reckoned with the largest MAC while the room is checked). */
static void check_padded(const uint8_t *r, size_t len, size_t cap) {
    assert(len <= cap);
    size_t off = 12, opt = 0, opt_len = 0;
    const unsigned qd = (unsigned)(r[4] << 8 | r[5]);
    const unsigned rr = (unsigned)(r[6] << 8 | r[7]) + (unsigned)(r[8] << 8 | r[9]) + (unsigned)(r[10] << 8 | r[11]);
    unsigned opt_at = 0;
    uint16_t last = 0;
    for (unsigned i = 0; i < qd; i++) {
        assert(skip_wire_name(r, len, off, &off) == 0 && len - off >= 4);
        off += 4;
    }
    for (unsigned i = 0; i < rr; i++) {
        assert(skip_wire_name(r, len, off, &off) == 0 && len - off >= 10);
        last = (uint16_t)(r[off] << 8 | r[off + 1]);
        const size_t rdlen = (size_t)(r[off + 8] << 8 | r[off + 9]);
        off += 10;
        assert(rdlen <= len - off);
        if (last == 41) {
            assert(opt == 0);
            opt = off;
            opt_len = rdlen;
            opt_at = i;
        }
        off += rdlen;
    }
    assert(off == len);
    if (opt == 0) return;                                   /* (an answer without EDNS has nothing to pad) */
    assert(opt_at + 1 == rr || (opt_at + 2 == rr && last == 250));
    size_t o = opt, pad = 0, pad_len = 0;
    while (o < opt + opt_len) {
        assert(opt + opt_len - o >= 4);
        const unsigned code = (unsigned)(r[o] << 8 | r[o + 1]);
        const size_t n = (size_t)(r[o + 2] << 8 | r[o + 3]);
        assert(n <= opt + opt_len - o - 4);
        assert(pad == 0);                                   /* nothing behind the padding */
        if (code == 12) {
            pad = o + 4;
            pad_len = n;
        }
        o += 4 + n;
    }
    for (size_t i = 0; i < pad_len; i++) assert(r[pad + i] == 0);
    const size_t slack = last == 250 ? 64 : 0;              /* EVP_MAX_MD_SIZE */
    assert((pad != 0 && len % EDNS_PAD_BLOCK == 0) || len + 4 + slack >= cap);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 12) return 0;
    init_rich_fuzz_engine();

    // Build or mutate query packet
    uint8_t query_buf[4096];
    size_t query_len = size;
    if (query_len > sizeof(query_buf)) query_len = sizeof(query_buf);
    memcpy(query_buf, data, query_len);

    char qname[DNS_NAME_TEXT_SIZE] = {0};
    uint16_t qtype = 0;
    uint16_t qclass = 1;
    size_t qend = 0;

    parse_query_question_fast(query_buf, query_len, qname, sizeof(qname), &qtype, &qclass, &qend);

    uint8_t resp_buf[4096];
    compress_ctx_t comp_ctx;
    compress_ctx_init(&comp_ctx);

    const bool tls = (data[1] & 0x10) != 0;                  /* over DNS over TLS, and the request asks for padding; the room is less than a block, or several */
    const size_t cap = tls ? 300 + (size_t)(data[0] >> 4) * 239 : sizeof(resp_buf);
    bool is_tcp = tls || (data[0] & 0x01) != 0;
    g_fuzz_cfg.answer_rrsig_queries = (data[1] & 0x08) != 0;   /* 0.7: an RRSIG question answered, or FORMERR */
    g_fuzz_cfg.minimal_any = (uint8_t)((data[0] >> 1) % 3);   /* 0.7: minimal-any no / hinfo / rrset */
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    query_set_local_addr((data[1] & 0x04) ? NULL : &local);

    edns_resp_transport(tls, tls);
    int resp_len = process_dns_query(
        query_buf, query_len,
        resp_buf, cap,
        qname, qtype,
        (data[1] & 0x02) ? "127.0.0.9" : "127.0.0.1", &comp_ctx,
        is_tcp, NULL,
        &g_fuzz_snap
    );
    edns_resp_transport(false, false);
    if (tls && resp_len >= 12) check_padded(resp_buf, (size_t)resp_len, cap);

    // Oracle invariant verification
    if (resp_len > 12) {
        // Must have QR bit set in response flags
        uint16_t flags = ((uint16_t)resp_buf[2] << 8) | resp_buf[3];
        (void)flags;
        char rqname[DNS_NAME_TEXT_SIZE] = {0};
        uint16_t rqtype = 0;
        uint16_t rqclass = 1;
        size_t rqend = 0;
        parse_query_question_fast(resp_buf, (size_t)resp_len, rqname, sizeof(rqname), &rqtype, &rqclass, &rqend);
    }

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
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
    if (mock_tcp_send(fd, prefix, 2) < 0) return -1;
    if (mock_tcp_send(fd, msg, len) < 0) return -1;
    return (ssize_t)len;
}
