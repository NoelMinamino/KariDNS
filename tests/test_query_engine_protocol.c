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

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "test_image_helper.h"
#include "dns_snapshot_rcu.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_dynamic_update.h"

// Prototypes for internal query engine functions under test
void restore_checkpoint(const resolve_checkpoint_t *cp, uint16_t *offset,
                        uint16_t *ancount, uint16_t *nscount, uint16_t *arcount);
bool nsec_covers_name(const zone_image_t *img, uint32_t rr, const char *name);
uint32_t find_covering_nsec(const zone_image_t *img, const char *name);
size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_out);
int64_t monotonic_ms(void);
uint32_t remaining_ms(int64_t deadline);
int build_synthetic_servfail(const uint8_t *req, size_t req_len,
                             uint8_t *res, size_t max_res_len);
ssize_t write_all_timeout(int fd, const uint8_t *buf, size_t len, uint32_t timeout_ms);
ssize_t read_all_timeout(int fd, uint8_t *buf, size_t len, uint32_t timeout_ms);
int dispatch_to_program_zone(const char *view_name, const char *domain, const uint8_t *req, size_t req_len,
                             uint8_t *res, size_t max_res_len, size_t res_cap,
                             const char *client_ip, bool is_tcp);
bool question_section_matches(const uint8_t *resp, size_t resp_len,
                              const uint8_t *req, size_t req_len);
int dispatch_forward_zone(const zone_config_t *zcfg, const uint8_t *req, size_t req_len,
                          uint8_t *res, size_t max_res_len);
size_t name_to_canonical_wire(const char *name, uint8_t *wire, size_t max_wire);
bool compute_nsec3_hash(const char *name, uint8_t algo, uint16_t iterations,
                        const uint8_t *salt, size_t salt_len,
                        char *out_b32, size_t out_b32_sz);
bool nsec3_covers_hash(const char *owner_hash, const char *next_hash, const char *target_hash);
uint32_t find_matching_nsec3(const zone_image_t *img, uint32_t chain, const char *hash_b32, const char *apex);
uint32_t find_covering_nsec3(const zone_image_t *img, uint32_t chain, const char *target_hash);
bool find_next_closer_name(const char *qname, const char *encloser, char *out, size_t out_sz);
bool attach_nsec3_record(const zone_image_t *img, uint32_t rr,
                         uint8_t *res, size_t max_res_len, uint16_t *offset,
                         compress_ctx_t *comp_ctx, uint16_t *nscount,
                         const zone_image_rr_t **attached, int *attached_count);
bool name_exists_in_zone(const zone_image_t *img, const char *name, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag);
const char *find_closest_encloser(const zone_image_t *img, const char *qname, const char *zone_apex, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag);
program_plugin_t *find_program_plugin(const char *view_name, const char *domain);
ssize_t forward_via_tcp(const struct sockaddr_storage *ss, size_t ss_len,
                        const uint8_t *query, size_t query_len,
                        uint8_t *resp_out, size_t resp_out_cap,
                        uint32_t timeout_ms);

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
/* 0.7 M3: the debug lines of the engine (logev_*); included after the stub above, whose name the header's macro must not change */
#include "dns_log.h"
#undef syslog
static char g_dbg_lines[16][300];
static int g_dbg_n;
static void dbg_hook(int cat, int level, const char *msg) {
    if (g_dbg_n < 16) snprintf(g_dbg_lines[g_dbg_n], sizeof(g_dbg_lines[0]), "%d %d %s", cat, level, msg);
    g_dbg_n++;
}
static bool dbg_has(const char *needle) {
    for (int i = 0; i < g_dbg_n && i < 16; i++)
        if (strstr(g_dbg_lines[i], needle)) return true;
    fprintf(stderr, "no debug line with [%s]; the lines:\n", needle);
    for (int i = 0; i < g_dbg_n && i < 16; i++) fprintf(stderr, "  %s\n", g_dbg_lines[i]);
    return false;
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
    zone_db_entry_t *entries[2];
    zone_db_entry_t cat_entry;      /* a second zone of the view (test_notify_catalog_member()) */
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


static void dump_resp(const gr_resp_t *r) {
    fprintf(stderr, "  response: rcode=%d aa=%d tc=%d counts an=%d ns=%d ar=%d\n", r->rcode, r->aa, (r->msg[2] & 0x02) != 0, r->counts[0], r->counts[1], r->counts[2]);
    for (int i = 0; i < r->nrr; i++) fprintf(stderr, "    sect%d %-40s type %u ttl %u\n", r->rr[i].sect, r->rr[i].name, r->rr[i].type, r->rr[i].ttl);
}
#define CHECK(r, cond) do { if (!(cond)) { fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #cond); dump_resp(r); assert(0); } } while (0)

/* Raw request builder ------------------------------------------------------------------------------- */
typedef struct { uint8_t b[4096]; size_t n; } req_t;
static void put16(req_t *q, uint16_t v) { q->b[q->n++] = (uint8_t)(v >> 8); q->b[q->n++] = (uint8_t)v; }
static void put32(req_t *q, uint32_t v) { put16(q, (uint16_t)(v >> 16)); put16(q, (uint16_t)v); }
static void put_name(req_t *q, const char *name) {
    for (const char *p = name; *p; ) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (l == 0) break;
        q->b[q->n++] = (uint8_t)l; memcpy(q->b + q->n, p, l); q->n += l;
        p += l + (dot ? 1 : 0);
    }
    q->b[q->n++] = 0;
}
static void put_hdr(req_t *q, uint16_t id, uint16_t flags, uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar) {
    q->n = 0; put16(q, id); put16(q, flags); put16(q, qd); put16(q, an); put16(q, ns); put16(q, ar);
}
static void put_question(req_t *q, const char *name, uint16_t type, uint16_t cls) { put_name(q, name); put16(q, type); put16(q, cls); }
static void put_opt(req_t *q, uint8_t ext_rcode, uint8_t version, uint16_t flags, const uint8_t *opts, size_t olen) {
    q->b[q->n++] = 0; put16(q, 41); put16(q, 4096); q->b[q->n++] = ext_rcode; q->b[q->n++] = version; put16(q, flags);
    put16(q, (uint16_t)olen); if (olen) { memcpy(q->b + q->n, opts, olen); q->n += olen; }
}
static void ask(const req_t *q, const char *qname, uint16_t qtype, const char *ip, bool tcp, gr_resp_t *r) {
    gr_query_raw(q->b, q->n, qname, qtype, ip, tcp, r);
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


/* -------------------------------------------------------------------------------------------------- */
static void put_soa_rr(req_t *q, const char *owner, uint32_t serial) {
    put_name(q, owner); put16(q, 6); put16(q, 1); put32(q, 60);
    size_t rl = q->n; put16(q, 0); size_t rs = q->n;
    put_name(q, "ns.example."); put_name(q, "h.example."); put32(q, serial); put32(q, 2); put32(q, 3); put32(q, 4); put32(q, 5);
    q->b[rl] = (uint8_t)((q->n - rs) >> 8); q->b[rl + 1] = (uint8_t)(q->n - rs);
}

static server_config_t *notify_cfg(const char *zone_stmt);

static const char *ZONE_TXT =
    "$ORIGIN example.\n$TTL 60\n@ SOA ns h 5 2 3 4 5\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.10\n";

static void test_protocol_anomalies(void) {
    printf("[TEST] Query engine: RFC 6891 BADVERS, RFC 9619 FORMERR, NOTIMP opcodes, foreign classes...\n");
    gr_setup("example.", ZONE_TXT);
    gr_resp_t r;
    req_t q;

    /* RFC 6891 6.1.3: unsupported EDNS version -> BADVERS (extended RCODE 16), OPT advertises version 0 */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 1, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && r.counts[0] == 0 && r.counts[2] == 1);
    const gr_rr_t *opt = gr_first(&r, 3, 41);
    CHECK(&r, opt && (opt->ttl >> 24) == 1 && ((opt->ttl >> 16) & 0xFF) == 0);      /* ext-RCODE 1 (=> 16), version 0 */

    /* RFC 9619: a QUERY with QDCOUNT > 1 is FORMERR; NOTIFY/UPDATE need exactly one question */
    put_hdr(&q, 0x4592, 0x0100, 2, 0, 0, 0); put_question(&q, "www.example.", 1, 1); put_question(&q, "ns.example.", 1, 1);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 1 && r.counts[0] == 0);
    put_hdr(&q, 0x4592, 0x2910, 0, 0, 0, 0);                                      /* UPDATE, QDCOUNT 0, RD CD */
    ask(&q, "example.", 6, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 1 && r.len >= DNS_HEADER_SIZE && r.msg[2] == 0xA8 && (r.msg[3] & 0xF0) == 0);   /* RD=0, CD=0 */
    put_hdr(&q, 0x4592, 0x2110, 0, 0, 0, 0);                                      /* NOTIFY, QDCOUNT 0, RD CD */
    ask(&q, "example.", 6, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 1 && r.len >= DNS_HEADER_SIZE && r.msg[2] == 0xA0 && (r.msg[3] & 0xF0) == 0);
    /* a question that is cut off in the middle of a label */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); q.b[q.n++] = 3; q.b[q.n++] = 'w';
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 1);
    /* RFC 5936 §4.2: AXFR has no UDP transport; the FORMERR comes after allow-transfer (BIND ns_xfr_start()), which allows nobody here: REFUSED
     * (the FORMERR for a client that may transfer: the IXFR block below) */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "example.", 252, 1);
    ask(&q, "example.", 252, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 5 && r.counts[0] == 0);

    /* RFC 1035 opcodes other than QUERY/NOTIFY/UPDATE: IQUERY(1), STATUS(2), unassigned(3,6..15) -> NOTIMP,
     * RD and CD not echoed (BIND 9.20) */
    for (int op = 1; op <= 15; op++) {
        if (op == 4 || op == 5) continue;
        put_hdr(&q, 0x4592, (uint16_t)((op << 11) | 0x0110), 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
        ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 4 && r.counts[0] == 0 && r.msg[2] == (uint8_t)(0x80 | (op << 3)) && (r.msg[3] & 0xF0) == 0);
    }

    /* Foreign classes are not served: CH / HS -> REFUSED, except the built-in CHAOS zones (version.bind, hostname.bind, id.server: batch 7, BIND's _bind
     * view; this configuration has no text for them, so version.bind is NODATA with the SOA); QCLASS=ANY (*) is a FORMERR, as BIND */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "version.bind.", 16, 3);
    ask(&q, "version.bind.", 16, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && r.counts[0] == 0 && r.counts[1] == 1);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "nozone.test.", 16, 3);
    ask(&q, "nozone.test.", 16, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 5 && r.counts[0] == 0);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 4);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 5);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 255);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 1 && r.counts[0] == 0);

    /* RFC 1995 2: IXFR over UDP. Client already current -> the single SOA; older client -> SOA + TC so it retries via TCP.
     * allow-transfer is checked first (BIND ns_xfr_start()): a client that may not transfer is REFUSED + EDE 18 */
    {
        server_config_t *icfg = notify_cfg("zone \"example.\" { type master; file \"x\"; allow-transfer { 192.0.2.100; }; };");
        g_gr.cfg = *icfg;
        g_gr.cfg.send_extended_errors = true;
        g_gr.view.name = "__default__";
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 1, 0); put_question(&q, "example.", 251, 1); put_soa_rr(&q, "example.", 5);
        ask(&q, "example.", 251, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 0 && r.aa && r.counts[0] == 1 && gr_count(&r, 1, 6) == 1 && (r.msg[2] & 0x02) == 0);
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 1, 0); put_question(&q, "example.", 251, 1); put_soa_rr(&q, "example.", 1);
        ask(&q, "example.", 251, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 6) == 1 && (r.msg[2] & 0x02) != 0);
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "example.", 251, 1);      /* IXFR without a client SOA */
        ask(&q, "example.", 251, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 0 || r.rcode == 1);
        ask(&q, "example.", 251, "203.0.113.9", false, &r);                            /* not allowed to transfer */
        CHECK(&r, r.rcode == 5 && r.counts[0] == 0 && gr_count(&r, 1, 6) == 0);
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "example.", 252, 1);      /* AXFR over UDP from a client that may transfer: FORMERR */
        ask(&q, "example.", 252, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 1 && r.counts[0] == 0 && !r.aa);
        ask(&q, "example.", 252, "203.0.113.9", false, &r);                            /* ... one that may not: REFUSED */
        CHECK(&r, r.rcode == 5);
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "www.example.", 252, 1);  /* a name inside the zone is no zone: REFUSED */
        ask(&q, "www.example.", 252, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 5);
        g_gr.cfg = (server_config_t){0};
        free_server_config_fields(icfg); free(icfg);
    }

    /* RFC 7873: a COOKIE that cannot be bound to a (parsable) client address is not answered with a server cookie */
    uint8_t opt_ck[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, opt_ck, sizeof(opt_ck));
    ask(&q, "www.example.", 1, "not-an-ip", false, &r);
    size_t clen; uint32_t ottl;
    CHECK(&r, r.rcode == 0 && gr_find_cookie(&r, &clen, &ottl) == NULL);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);                                /* same request, valid address */
    const uint8_t *ck = gr_find_cookie(&r, &clen, &ottl);
    CHECK(&r, r.rcode == 0 && ck && clen == 24);

    /* 0.7, RFC 7873 5.2.3 as BIND 9.20 (process_opt() reads the COOKIE before the request is looked at): the error answers carry a server cookie
     * this server made (the request's was echoed): FORMERR for QDCOUNT 2, NOTIMP for an opcode, a NOTIFY that is not of the SOA, NXNAME; BADVERS
     * too (BIND process_opt() reads the NSID and COOKIE options also for a version it does not know, and ns_client_addopt() adds the server cookie) */
    {
        uint8_t ck_forged[28] = { 0, 10, 0, 24, 1, 2, 3, 4, 5, 6, 7, 8 };
        for (int i = 12; i < 28; i++) ck_forged[i] = 0xA5;
        struct { const char *what; uint16_t flags; uint16_t qd; uint16_t qt; uint8_t ver; int rcode; } ec[] = {
            { "QDCOUNT 2", 0x0100, 2, 1, 0, 1 }, { "opcode 2", 0x1000, 1, 1, 0, 4 }, { "NOTIFY of A", 0x2000, 1, 1, 0, 1 },
            { "NXNAME", 0x0100, 1, 128, 0, 1 }, { "BADVERS", 0x0100, 1, 1, 1, -1 } };
        for (size_t i = 0; i < sizeof(ec) / sizeof(ec[0]); i++) {
            put_hdr(&q, 0x4592, ec[i].flags, ec[i].qd, 0, 0, 1);
            for (uint16_t k = 0; k < ec[i].qd; k++) put_question(&q, "www.example.", (uint16_t)(ec[i].qt + k), 1);
            put_opt(&q, 0, ec[i].ver, 0, ck_forged, sizeof(ck_forged));
            ask(&q, "www.example.", ec[i].qt, "192.0.2.100", true, &r);
            size_t cl = 0;
            const uint8_t *c = gr_find_cookie(&r, &cl, NULL);
            if (ec[i].rcode < 0) {
                CHECK(&r, (r.rcode & 0x0F) == 0 && r.counts[2] == 1 && c && cl == 24 && memcmp(c, ck_forged + 4, 8) == 0 && memcmp(c + 8, ck_forged + 12, 16) != 0);
            } else {
                CHECK(&r, r.rcode == ec[i].rcode && c && cl == 24 && memcmp(c, ck_forged + 4, 8) == 0 && memcmp(c + 8, ck_forged + 12, 16) != 0);
            }
        }
        /* a TSIG that cannot be parsed (its RDATA cut short): FORMERR without OPT (no COOKIE, no EDE), the question echoed, as BIND 9.20 (its parse of
         * the message fails there); it had the OPT */
        put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 2); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, ck_forged, sizeof(ck_forged));
        put_name(&q, "k1."); put16(&q, 250); put16(&q, 255); put32(&q, 0); put16(&q, 3); q.b[q.n++] = 'a'; q.b[q.n++] = 'b'; q.b[q.n++] = 'c';
        ask(&q, "www.example.", 1, "192.0.2.100", true, &r);
        CHECK(&r, r.rcode == 1 && r.counts[2] == 0 && r.msg[5] == 1 && gr_find_cookie(&r, NULL, NULL) == NULL);
    }
    zone_arena_destroy(&g_gr.arena);
    printf("  -> protocol anomaly handling passed.\n");
}

static void test_expired_secondary_zone(void) {
    printf("[TEST] Query engine: SOA EXPIRE exceeded -> SERVFAIL (or serve-stale)...\n");
    gr_setup("example.", ZONE_TXT);
    gr_resp_t r;
    req_t q;
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);

    atomic_store(&g_gr.entry.expire, 100);
    atomic_store(&g_gr.entry.last_successful_transfer, time(NULL) - 50);                  /* within EXPIRE */
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1);

    atomic_store(&g_gr.entry.last_successful_transfer, time(NULL) - 1000);                /* long past EXPIRE */
    g_gr.cfg.serve_stale = false;
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 2 && r.counts[0] == 0);                                          /* RFC 1035 3.3.13 */
    /* as BIND 9.20: the cookie answers come before the zone is looked at, so before the SERVFAIL of an expired zone */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 255, 1);
    ask(&q, "www.example.", 255, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && (r.msg[2] & 0x02) && r.counts[0] == 0);                       /* ANY over UDP: TC=1 */
    ask(&q, "www.example.", 255, "192.0.2.100", true, &r);
    CHECK(&r, r.rcode == 2);
    uint8_t opt_cc[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, opt_cc, sizeof(opt_cc));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    size_t clen = 0; uint32_t ottl = 0;
    const uint8_t *ck = gr_find_cookie(&r, &clen, &ottl);
    CHECK(&r, r.rcode == 2 && ck && clen == 24);
    if (ck && clen == 24) {
        uint8_t opt_full[28] = { 0, 10, 0, 24 };
        memcpy(opt_full + 4, ck, 24);
        put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, opt_full, sizeof(opt_full));
        ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 2);                                                           /* a valid cookie: SERVFAIL */
        ask(&q, "www.example.", 1, "192.0.2.101", false, &r);
        CHECK(&r, r.rcode == 7 && r.counts[0] == 0);                                       /* another's cookie: BADCOOKIE (23) */
    }
    /* a class this server has nothing of is REFUSED, expired zone or not (BIND refuses it before any zone too) */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 4);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 5);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    g_gr.cfg.serve_stale = true;                                                          /* RFC 8767 serve-stale */
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1);
    atomic_store(&g_gr.entry.last_successful_transfer, 0);                                /* never transferred: not "expired" */
    g_gr.cfg.serve_stale = false;
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> expired-zone handling passed.\n");
}

/* ---------------------------------------------------------------- NOTIFY + TSIG */
static server_config_t *notify_cfg(const char *zone_stmt) {
    char text[2048];
    snprintf(text, sizeof(text),
        "options { allow-program-zones yes; };\n"
        "key \"k1\" { algorithm hmac-sha256; secret \"c2VjcmV0LWtleS1vbmUtMTIzNDU2Nzg5MDEyMzQ1Ng==\"; };\n"
        "key \"k2\" { algorithm hmac-sha256; secret \"c2VjcmV0LWtleS10d28tMTIzNDU2Nzg5MDEyMzQ1Ng==\"; };\n%s\n", zone_stmt);
    server_config_t *c = calloc(1, sizeof(*c));
    assert(c && parse_named_conf(text, c) == 0);
    return c;
}

static tsig_key_t *cfg_key(server_config_t *c, const char *name) {
    for (tsig_key_t *k = c->keys; k; k = k->next) if (strcmp(k->name, name) == 0) return k;
    return NULL;
}

static void build_notify(req_t *q, const char *zone, tsig_key_t *sign_with) {
    put_hdr(q, 0x4592, 0x2400, 1, 0, 0, 0);                    /* NOTIFY, AA */
    put_question(q, zone, 6, 1);
    if (sign_with) {
        size_t len = q->n;
        assert(tsig_sign_packet(q->b, &len, sizeof(q->b), sign_with, 0, NULL, NULL, NULL, 0, false) == 0);
        q->n = len;
    }
}

/* ---------------------------------------------------------------- C1-c / C1-d: what a transport hands the engine */
/* The engine as udp_one() / the TCP loop call it: the question section and the folded name checked once (query_pre_fill(), route.pre), and the request shown to
 * carry no TSIG RR (query_no_tsig(), route.no_tsig) before the view is chosen.  shortcut false = the same call without both (the route of a transport that
 * parsed nothing): the two answers must be the same octets.  *no_tsig_out: what query_no_tsig() said. */
static size_t gr_query_transport(const uint8_t *req, size_t req_len, const char *qname, uint16_t qtype, const char *ip, bool shortcut, bool *no_tsig_out, uint8_t *res, size_t res_cap) {
    query_pre_t pre;
    query_pre_fill(&pre, req, req_len, qname);
    const bool nt = query_no_tsig(req, req_len, &pre.qs);
    if (no_tsig_out) *no_tsig_out = nt;
    tsig_request_t t;
    bool done = false;
    query_route_t route;
    route.view = select_view_req(&g_gr.snap, &g_gr.cfg, ip, NULL, req, req_len, shortcut && nt, &t, &done);
    route.tsig = done ? &t : NULL;
    route.entry = route.view ? find_zone_for_query(route.view, qname, qtype) : NULL;
    route.pre = shortcut ? &pre : NULL;
    route.no_tsig = shortcut && nt;
    compress_ctx_t comp;
    memset(&comp, 0, sizeof(comp));
    compress_ctx_init_packet(&comp);
    zone_db_entry_t *matched = NULL;
    const rate_limit_config_t *rrl_out = NULL;
    int n = process_dns_query_impl_cap_routed(req, req_len, res, res_cap, res_cap, qname, qtype, ip, &comp, false, &rrl_out, &g_gr.snap, &g_gr.cfg, &matched, &route, NULL);
    return n < 0 ? 0 : (size_t)n;
}

/* both calls, the same octets (the message ID aside: it is the request's), the response parsed; returns what query_no_tsig() said */
static bool gr_transport_same(const req_t *q, const char *qname, uint16_t qtype, gr_resp_t *r) {
    static uint8_t a[4096], b[4096];
    bool nt = false, nt2 = false;
    size_t la = gr_query_transport(q->b, q->n, qname, qtype, "192.0.2.100", true, &nt, a, sizeof(a));
    size_t lb = gr_query_transport(q->b, q->n, qname, qtype, "192.0.2.100", false, &nt2, b, sizeof(b));
    assert(nt == nt2);
    assert(la == lb && la >= DNS_HEADER_SIZE);
    assert(memcmp(a, b, la) == 0);
    memcpy(g_gr.res, a, la);
    assert(gr_parse(g_gr.res, la, r));
    return nt;
}

static void put_rr_hdr(req_t *q, const char *owner, uint16_t type, uint16_t cls, uint32_t ttl, uint16_t rdlen) { put_name(q, owner); put16(q, type); put16(q, cls); put32(q, ttl); put16(q, rdlen); }

static void test_transport_question_and_no_tsig(void) {
    printf("[TEST] Query engine: the question parsed once by the transport (C1-c) and the sole-OPT / no-RR TSIG shortcut (C1-d, RFC 8945 5.1)...\n");
    server_config_t *cfg = notify_cfg("zone \"example.\" { type master; file \"x\"; };");
    tsig_key_t *k1 = cfg_key(cfg, "k1");
    assert(k1);
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    gr_resp_t r;
    req_t q, s;
    size_t qend;

    /* no RR after the question, and the sole OPT: the shortcut applies, the answer is the one of the full path */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    assert(gr_transport_same(&q, "www.example.", 1, &r));
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(gr_transport_same(&q, "www.example.", 1, &r));
    CHECK(&r, r.rcode == 0 && gr_count(&r, 3, 41) == 1 && gr_count(&r, 1, 1) == 1);
    /* the case of the request is kept in the answer (RFC 4343 2.1), the name folded for the lookups only */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "WwW.ExAmPlE.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(gr_transport_same(&q, "WwW.ExAmPlE.", 1, &r));
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1 && memcmp(g_gr.res + 12, q.b + 12, 13) == 0);
    /* an OPT whose RDLENGTH runs past the message is no TSIG either: the full path and the shortcut both answer FORMERR */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_rr_hdr(&q, "", 41, 4096, 0, 40);
    assert(gr_transport_same(&q, "www.example.", 1, &r));
    CHECK(&r, r.rcode == 1);

    /* a TSIG RR (the key k1) is signed on: ARCOUNT 2 (OPT, TSIG), and ARCOUNT 1 (the TSIG alone).  No shortcut: the answer is signed. */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    size_t len = q.n;
    assert(tsig_sign_packet(q.b, &len, sizeof(q.b), k1, 0, NULL, NULL, NULL, 0, false) == 0);
    q.n = len;
    assert(((q.b[10] << 8) | q.b[11]) == 2);
    {
        static uint8_t a[4096];
        bool nt = true;
        size_t la = gr_query_transport(q.b, q.n, "www.example.", 1, "192.0.2.100", true, &nt, a, sizeof(a));
        assert(!nt && la > DNS_HEADER_SIZE && gr_parse(a, la, &r));
        CHECK(&r, r.rcode == 0 && gr_first(&r, 3, 250) && strcasecmp(gr_first(&r, 3, 250)->name, "k1.") == 0 && gr_count(&r, 3, 41) == 1);
    }
    put_hdr(&s, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&s, "www.example.", 1, 1);
    qend = s.n;
    len = s.n;
    assert(tsig_sign_packet(s.b, &len, sizeof(s.b), k1, 0, NULL, NULL, NULL, 0, false) == 0);
    s.n = len;
    assert(((s.b[10] << 8) | s.b[11]) == 1);
    {
        static uint8_t a[4096];
        bool nt = true;
        size_t la = gr_query_transport(s.b, s.n, "www.example.", 1, "192.0.2.100", true, &nt, a, sizeof(a));
        assert(!nt && la > DNS_HEADER_SIZE && gr_parse(a, la, &r));
        CHECK(&r, r.rcode == 0 && gr_first(&r, 3, 250) && strcasecmp(gr_first(&r, 3, 250)->name, "k1.") == 0);
    }
    /* a TSIG that does not verify (one octet of the MAC changed) is not shortcut either: NOTAUTH, unsigned */
    {
        req_t bad = s;
        bad.b[bad.n - 30] ^= 0x01;
        bool nt = true;
        static uint8_t a[4096];
        size_t la = gr_query_transport(bad.b, bad.n, "www.example.", 1, "192.0.2.100", true, &nt, a, sizeof(a));
        assert(!nt && la > DNS_HEADER_SIZE && gr_parse(a, la, &r));
        CHECK(&r, r.rcode == 9);
    }

    /* a TSIG RR where it may not be (the answer or the authority section) with an OPT in the additional section: FORMERR (RFC 8945 5.2: the TSIG is the last RR
     * of the additional section).  The counts are what rule it out for the shortcut: the OPT is the only RR of the additional section here. */
    for (int sect = 0; sect < 2; sect++) {
        put_hdr(&q, 0x4592, 0x0100, 1, sect == 0, sect == 1, 1); put_question(&q, "www.example.", 1, 1);
        memcpy(q.b + q.n, s.b + qend, s.n - qend); q.n += s.n - qend;          /* the TSIG RR of s, in the answer / authority section */
        put_opt(&q, 0, 0, 0, NULL, 0);
        bool nt = true;
        static uint8_t a[4096];
        size_t la = gr_query_transport(q.b, q.n, "www.example.", 1, "192.0.2.100", true, &nt, a, sizeof(a));
        assert(!nt && la > DNS_HEADER_SIZE && gr_parse(a, la, &r));
        CHECK(&r, r.rcode == 1 && gr_count(&r, 3, 250) == 0);
    }
    /* ... and the other way round: an OPT in the answer / authority section where the first RR of the additional section would be looked for, and the TSIG in
     * the additional section: the request is signed, so it is checked and never answered as unsigned (a NOERROR answer would be the shortcut's) */
    for (int sect = 0; sect < 2; sect++) {
        put_hdr(&q, 0x4592, 0x0100, 1, sect == 0, sect == 1, 1); put_question(&q, "www.example.", 1, 1);
        put_opt(&q, 0, 0, 0, NULL, 0);
        memcpy(q.b + q.n, s.b + qend, s.n - qend); q.n += s.n - qend;
        assert(!gr_transport_same(&q, "www.example.", 1, &r));
        CHECK(&r, r.rcode != 0 && gr_first(&r, 3, 250));      /* (checked as a signed request: the answer carries the TSIG of k1, as the full path's does) */
    }
    /* the additional section holds one RR that is not an OPT (an A record, an OPT with an owner name, a type other than 41): the full path */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_rr_hdr(&q, "x.example.", 1, 1, 0, 4); q.b[q.n++] = 1; q.b[q.n++] = 2; q.b[q.n++] = 3; q.b[q.n++] = 4;
    assert(!gr_transport_same(&q, "www.example.", 1, &r));
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_rr_hdr(&q, "x.example.", 41, 4096, 0, 0);
    assert(!gr_transport_same(&q, "www.example.", 1, &r));
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_rr_hdr(&q, "", 250, 255, 0, 0);
    assert(!gr_transport_same(&q, "www.example.", 1, &r));
    /* OPT and a second RR: ARCOUNT 2 */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 2); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0); put_rr_hdr(&q, "y.example.", 1, 1, 0, 0);
    assert(!gr_transport_same(&q, "www.example.", 1, &r));
    /* the question did not parse (a pointer in the name, QDCOUNT 2, a header only): no shortcut, FORMERR from the one check */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); q.b[q.n++] = 0xC0; q.b[q.n++] = 0x0C; put16(&q, 1); put16(&q, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(!gr_transport_same(&q, ".", 1, &r));
    CHECK(&r, r.rcode == 1);
    put_hdr(&q, 0x4592, 0x0100, 2, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_question(&q, "www.example.", 28, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(!gr_transport_same(&q, "www.example.", 1, &r));
    CHECK(&r, r.rcode == 1);
    {
        uint8_t h[12] = { 0x45, 0x92, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1 };
        query_pre_t pre;
        query_pre_fill(&pre, h, sizeof(h), "");
        assert(!pre.qs.ok && !query_no_tsig(h, sizeof(h), &pre.qs));
        assert(!query_no_tsig(h, 11, &pre.qs));
    }
    /* NOTIFY / UPDATE of class NONE or ANY is not a question the section check takes (getquestions()): FORMERR, whatever follows it */
    put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 1); put_question(&q, "example.", 6, 254); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(!gr_transport_same(&q, "example.", 6, &r));
    CHECK(&r, r.rcode == 1);
    put_hdr(&q, 0x4592, 0x2800, 1, 0, 0, 1); put_question(&q, "example.", 6, 255); put_opt(&q, 0, 0, 0, NULL, 0);
    assert(!gr_transport_same(&q, "example.", 6, &r));
    CHECK(&r, r.rcode == 1);
    zone_arena_destroy(&g_gr.arena);
    free_server_config_fields(cfg);
    free(cfg);
    printf("  -> transport question and TSIG shortcut passed.\n");
}

static void test_notify_authorization(void) {
    printf("[TEST] Query engine: RFC 1996 NOTIFY authorization with RFC 8945 TSIG...\n");
    static const char *MASTER = "192.0.2.100";
    static const char *STRANGER = "203.0.113.9";
    gr_resp_t r;
    req_t q;

    /* --- secondary zone that requires TSIG key k1 from master 192.0.2.100 --- */
    server_config_t *cfg = notify_cfg("zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; tsig-key \"k1\"; };");
    tsig_key_t *k1 = cfg_key(cfg, "k1"), *k2 = cfg_key(cfg, "k2");
    assert(k1 && k2);
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";     /* implicit view the config parser creates for view-less configs */

    /* valid TSIG from the master: accepted, AA set, refresh scheduled, response signed with the same key */
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "example.", k1);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && (r.msg[2] & 0x80));
    const gr_rr_t *tsig = gr_first(&r, 3, 250);
    CHECK(&r, tsig && strcasecmp(tsig->name, "k1.") == 0);
    CHECK(&r, atomic_load(&g_gr.entry.refresh_now) == true);
    /* the response's TSIG verifies against the request MAC (RFC 8945 5.3.1) */
    {
        uint8_t req_mac[64], resp_mac[64];
        size_t req_mac_len = 0, resp_mac_len = 0;
        req_t q2 = q;
        assert(tsig_verify_packet(q2.b, q2.n, k1, NULL, 0, NULL, 0, false, req_mac, &req_mac_len) == 0);
        assert(tsig_verify_packet(g_gr.res, r.len, k1, req_mac, req_mac_len, NULL, 0, false, resp_mac, &resp_mac_len) == 0);
    }
    /* 0.7 M3: with the debug levels wanted, the NOTIFY decision (notify, 1), the route of the message (client, 3) and the TSIG check (security, 3)
     * are said; nothing at all while no channel wants them; never a secret or a MAC */
    {
        g_dbg_n = 0;
        klog_set_level_hook(dbg_hook);
        build_notify(&q, "example.", k1);
        ask(&q, "example.", 6, MASTER, false, &r);
        assert(g_dbg_n == 0);
        logev_rate_reset();
        logev_set_mask(LOGC_NOTIFY, LOGEV_BIT(1));
        logev_set_mask(LOGC_CLIENT, LOGEV_BIT(3));
        logev_set_mask(LOGC_SECURITY, LOGEV_BIT(3));
        build_notify(&q, "example.", k1);
        ask(&q, "example.", 6, MASTER, false, &r);
        build_notify(&q, "example.", k1);
        ask(&q, "example.", 6, STRANGER, false, &r);
        assert(dbg_has("3 1 client 192.0.2.100: received NOTIFY for zone 'example' (view '__default__'), signed with key k1"));
        assert(dbg_has(": accepted, refresh scheduled (from a primary of the zone)"));
        assert(dbg_has("3 1 client 203.0.113.9: received NOTIFY") && dbg_has(": refused (not from a primary of the zone, nor allowed by allow-notify)"));
        assert(dbg_has("21 3 client 192.0.2.100: notify example/SOA (signed): view '__default__', zone 'example"));
        assert(dbg_has("5 3 client 192.0.2.100: [TSIG] key 'k1") && dbg_has("algorithm hmac-sha256") && dbg_has(": verified (time signed "));
        for (int i = 0; i < g_dbg_n && i < 16; i++) assert(!strstr(g_dbg_lines[i], "secret"));
        logev_set_mask(LOGC_NOTIFY, 0);
        logev_set_mask(LOGC_CLIENT, 0);
        logev_set_mask(LOGC_SECURITY, 0);
        klog_set_level_hook(NULL);
    }

    /* R-30: the TSIG is checked first (RFC 8945 5.2); a policy denial after a valid or absent TSIG is REFUSED,
     * signed with the request's key when the TSIG was valid (5.3); NOTAUTH only for TSIG errors. */
    tsig_rr_t trr;
    /* the same TSIG-signed NOTIFY from an address that is not a master: REFUSED, signed with k1, no refresh */
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "example.", k1);
    ask(&q, "example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 5 && !r.aa && !atomic_load(&g_gr.entry.refresh_now));
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 1 && strcasecmp(trr.key_name, "k1.") == 0 &&
              trr.error == 0 && trr.mac_size == 32);

    /* right address but no TSIG although the zone requires one: REFUSED, unsigned */
    build_notify(&q, "example.", NULL);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 0);

    /* signed with a key that is known but not the zone's key: REFUSED, signed with k2 (never with k1) */
    build_notify(&q, "example.", k2);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 1 && strcasecmp(trr.key_name, "k2.") == 0 &&
              trr.error == 0 && trr.mac_size == 32);

    /* corrupted MAC: NOTAUTH, BADSIG, unsigned, key name echoed */
    build_notify(&q, "example.", k1);
    q.b[q.n - 30] ^= 0x01;                                    /* inside the TSIG RDATA (MAC) */
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 9 && !atomic_load(&g_gr.entry.refresh_now));
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 1 && strcasecmp(trr.key_name, "k1.") == 0 &&
              trr.error == 16 && trr.mac_size == 0);

    /* 0.7: a TSIG that parses but whose MAC size is outside RFC 8945 5.2.2.1 (here 4 octets, below max(10, 32/2)) is a FORMERR found while the MAC
     * is verified: BIND 9.20 answers it after process_opt() (dns_tsig_verify(): "signature length below minimum" -> DNS_R_FORMERR), so with the OPT and
     * a server cookie of this server, unlike a TSIG RR that does not parse (no OPT) */
    {
        uint8_t ckq[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
        put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 2); put_question(&q, "example.", 6, 1); put_opt(&q, 0, 0, 0, ckq, sizeof(ckq));
        put_name(&q, "k1."); put16(&q, 250); put16(&q, 255); put32(&q, 0);
        size_t rdl_at = q.n;
        put16(&q, 0);
        put_name(&q, "hmac-sha256.");
        const uint64_t now = (uint64_t)time(NULL);
        put16(&q, (uint16_t)(now >> 32)); put32(&q, (uint32_t)now); put16(&q, 300);
        put16(&q, 4); put32(&q, 0x01020304);                         /* MAC size 4 */
        put16(&q, 0x4592); put16(&q, 0); put16(&q, 0);              /* original ID, error, other length */
        const size_t rdl = q.n - rdl_at - 2;
        q.b[rdl_at] = (uint8_t)(rdl >> 8); q.b[rdl_at + 1] = (uint8_t)rdl;
        ask(&q, "example.", 6, MASTER, false, &r);
        size_t cl = 0;
        const uint8_t *c = gr_find_cookie(&r, &cl, NULL);
        CHECK(&r, r.rcode == 1 && gr_count(&r, 3, 41) == 1 && c && cl == 24 && memcmp(c, ckq + 4, 8) == 0 && !atomic_load(&g_gr.entry.refresh_now));
    }

    /* MQTYPE-Query is meaningless in a NOTIFY */
    {
        uint8_t mq[4] = { 0xFD, 0x4E, 0, 0 };     /* placeholder option code; only shape matters for robustness */
        put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 1); put_question(&q, "example.", 6, 1); put_opt(&q, 0, 0, 0, mq, sizeof(mq));
        ask(&q, "example.", 6, MASTER, false, &r);
        CHECK(&r, r.rcode == 9 || r.rcode == 1 || r.rcode == 5);
    }
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* --- secondary zone without TSIG: master address alone authorizes; strangers are REFUSED --- */
    cfg = notify_cfg("zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; };");
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";     /* implicit view the config parser creates for view-less configs */
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "example.", NULL);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    atomic_store(&g_gr.entry.refresh_now, false);
    ask(&q, "example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    /* 0.7: a NOTIFY whose QNAME is a name below the apex is not a NOTIFY of a zone of this server (RFC 1996 4.5: qname is the zone name): NOTAUTH,
     * AA=0, no refresh of the enclosing zone, as BIND 9.20 (ns_notify_start(): exact zone lookup, else DNS_R_NOTAUTH) */
    build_notify(&q, "www.example.", NULL);
    ask(&q, "www.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 9 && !r.aa && r.msg[5] == 1 && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "sub.www.example.", NULL);
    ask(&q, "sub.www.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 9 && !r.aa && !atomic_load(&g_gr.entry.refresh_now));
    /* RFC 7873 5.2.3: the answer to a NOTIFY or an UPDATE carries a server cookie this server made (0.7: the request's COOKIE was echoed as it
     * came: no server cookie for a client cookie alone, a forged server cookie sent back) */
    {
        static const uint8_t ck_only[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
        uint8_t ck_forged[28] = { 0, 10, 0, 24, 1, 2, 3, 4, 5, 6, 7, 8 };
        for (int i = 12; i < 28; i++) ck_forged[i] = 0xA5;
        for (int op = 4; op <= 5; op++) {
            for (int f = 0; f < 2; f++) {
                put_hdr(&q, 0x4592, (uint16_t)(op << 11), 1, 0, 0, 1); put_question(&q, "example.", 6, 1);
                put_opt(&q, 0, 0, 0, f ? ck_forged : ck_only, f ? sizeof(ck_forged) : sizeof(ck_only));
                atomic_store(&g_gr.entry.refresh_now, false);
                ask(&q, "example.", 6, MASTER, true, &r);
                size_t cl = 0;
                const uint8_t *c = gr_find_cookie(&r, &cl, NULL);
                CHECK(&r, (op == 4 ? r.rcode == 0 : r.rcode == 5) && c && cl == 24 && memcmp(c, ck_only + 4, 8) == 0 &&
                          memcmp(c + 8, ck_forged + 12, 16) != 0);
            }
        }
    }
    /* from the master, but not a NOTIFY of the SOA (RFC 1996 4.5, 4.7) or not of class IN: FORMERR / NOTIMP with the question, no AA, no refresh (named
     * 9.20 answers the same; KariDNS used to take them as a NOTIFY of the zone) */
    put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 1); put_question(&q, "example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "example.", 1, MASTER, false, &r);
    CHECK(&r, r.rcode == 1 && !r.aa && r.msg[5] == 1 && gr_count(&r, 3, 41) == 1 && !atomic_load(&g_gr.entry.refresh_now));
    put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 0); put_question(&q, "example.", 6, 3);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 4 && !r.aa && r.msg[5] == 1 && !atomic_load(&g_gr.entry.refresh_now));
    /* RFC 8945 5.4: a TSIG that fails verification is fatal even when the source address is an authorized master */
    tsig_key_t *bad = calloc(1, sizeof(*bad));
    bad->name = strdup("nokey."); bad->algorithm = strdup("hmac-sha256");
    memcpy(bad->secret_decoded, "0123456789abcdef0123456789abcdef", 32); bad->secret_decoded_len = 32;
    build_notify(&q, "example.", bad);
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 9 && !atomic_load(&g_gr.entry.refresh_now));
    /* unknown key: TSIG error BADKEY, unsigned, the request's key name (RFC 8945 5.2.1, 5.3.2) */
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 1 && strcasecmp(trr.key_name, "nokey.") == 0 &&
              trr.error == 17 && trr.mac_size == 0);
    /* 0.7: the NOTAUTH of a TSIG error carries a server cookie of this server, as BIND 9.20 (the COOKIE is read before the TSIG is checked) */
    {
        uint8_t ckq[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
        put_hdr(&q, 0x4592, 0x2400, 1, 0, 0, 1); put_question(&q, "example.", 6, 1); put_opt(&q, 0, 0, 0, ckq, sizeof(ckq));
        size_t len = q.n;
        assert(tsig_sign_packet(q.b, &len, sizeof(q.b), bad, 0, NULL, NULL, NULL, 0, false) == 0);
        q.n = len;
        ask(&q, "example.", 6, MASTER, false, &r);
        size_t cl = 0;
        const uint8_t *c = gr_find_cookie(&r, &cl, NULL);
        CHECK(&r, r.rcode == 9 && c && cl == 24 && memcmp(c, ckq + 4, 8) == 0);
    }
    free(bad->name); free(bad->algorithm); free(bad);
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* --- zones that cannot be notified: forward and program zones answer NOTAUTH, AA=0, at the apex and below it (0.7, BIND 9.20: a zone type
     *     other than primary / secondary / mirror / stub; it was NOTIMP + EDE 21) --- */
    static const char *const zs[] = {
        "zone \"example.\" { type forward; forwarders { 192.0.2.53; }; };",
        "zone \"example.\" { type program; program \"/bin/true\"; };",
    };
    for (size_t i = 0; i < 2; i++) {
        cfg = notify_cfg(zs[i]);
        gr_setup("example.", ZONE_TXT);
        g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";     /* implicit view the config parser creates for view-less configs */
        build_notify(&q, "example.", NULL);
        ask(&q, "example.", 6, MASTER, false, &r);
        CHECK(&r, r.rcode == 9 && !r.aa && r.msg[5] == 1);
        build_notify(&q, "www.example.", NULL);
        ask(&q, "www.example.", 6, MASTER, false, &r);
        CHECK(&r, r.rcode == 9 && !r.aa);
        free_server_config_fields(cfg); free(cfg);
        zone_arena_destroy(&g_gr.arena);
    }

    /* --- a primary zone: NOERROR with AA and nothing else, from any address (BIND 9.20 dns_zone_notifyreceive(): "If we are a primary zone just
     *     succeed"; it was REFUSED); a name in no zone of the view: NOTAUTH, AA=0 (it was REFUSED); no view for the client: REFUSED --- */
    cfg = notify_cfg("zone \"example.\" { type master; file \"x\"; };");
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "example.", NULL);
    ask(&q, "example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && r.msg[5] == 1 && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "example.", cfg_key(cfg, "k1"));                          /* (signed, a known key: the same) */
    ask(&q, "example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "nozone.test.", NULL);
    ask(&q, "nozone.test.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 9 && !r.aa);
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> NOTIFY authorization matrix passed.\n");
}

/* Incoming NOTIFY for a catalog member.  The member has no zone { }, so zone_entry_config() is NULL for it: it is a secondary of the primaries
 * of its catalog zone (BIND lib/dns/zone.c dns_zone_notifyreceive(): the sender must be a primary of the zone or match allow-notify), with the TSIG
 * rule of a configured secondary (the primaries element's key, else the catalog zone's tsig-key).  The copy of the primary kept in the member is the
 * fallback when the catalog zone is not in the view. */
static void test_notify_catalog_member(void) {
    printf("[TEST] Query engine: NOTIFY for a catalog member is accepted from the primaries of its catalog zone...\n");
    static const char *MASTER = "192.0.2.100";
    static const char *STRANGER = "203.0.113.9";
    gr_resp_t r;
    req_t q;

    /* --- the catalog zone lists the primary; no key --- */
    server_config_t *cfg = notify_cfg("zone \"catalog.example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; catalog-zone yes; };");
    tsig_key_t *k1 = cfg_key(cfg, "k1"), *k2 = cfg_key(cfg, "k2");
    assert(k1 && k2);
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.cat_entry.domain = "catalog.example.";
    g_gr.cat_entry.is_secondary = true;
    g_gr.entries[1] = &g_gr.cat_entry;
    view_set_entries(&g_gr.view, g_gr.entries, 2);
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";

    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", NULL);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    atomic_store(&g_gr.entry.refresh_now, false);
    ask(&q, "member.example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 5 && !r.aa && !atomic_load(&g_gr.entry.refresh_now));
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* --- the catalog zone has a tsig-key: the NOTIFY must be signed with it --- */
    cfg = notify_cfg("zone \"catalog.example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; tsig-key \"k1\"; catalog-zone yes; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.cat_entry.domain = "catalog.example.";
    g_gr.entries[1] = &g_gr.cat_entry;
    view_set_entries(&g_gr.view, g_gr.entries, 2);
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", k1);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", NULL);                    /* the right address, no TSIG */
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "member.example.", k2);                      /* a known key that is not the catalog zone's */
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "member.example.", k1);                      /* the key from an address that is no primary */
    ask(&q, "member.example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* --- the key of the primaries element is above the catalog zone's tsig-key --- */
    cfg = notify_cfg("zone \"catalog.example.\" { type slave; file \"x\"; masters { 192.0.2.100 key \"k2\"; }; tsig-key \"k1\"; catalog-zone yes; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.cat_entry.domain = "catalog.example.";
    g_gr.entries[1] = &g_gr.cat_entry;
    view_set_entries(&g_gr.view, g_gr.entries, 2);
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", k2);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", k1);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* --- the catalog zone is not in the view (any more): the copy of the primary in the member --- */
    cfg = notify_cfg("options { allow-notify { 198.51.100.7; }; };");
    k1 = cfg_key(cfg, "k1");
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";
    zone_x_need(&g_gr.entry)->catalog_master = calloc(1, sizeof(*zone_xr(&g_gr.entry)->catalog_master));
    assert(zone_xr(&g_gr.entry)->catalog_master);
    strncpy(zone_xr(&g_gr.entry)->catalog_master->ip, MASTER, sizeof(zone_xr(&g_gr.entry)->catalog_master->ip) - 1);
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", NULL);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    atomic_store(&g_gr.entry.refresh_now, false);
    ask(&q, "member.example.", 6, STRANGER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    /* allow-notify lets another address in, as for any secondary */
    ask(&q, "member.example.", 6, "198.51.100.7", false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    /* but not to a zone of another server's feed (0.8 B3): there is nothing to refresh */
    g_gr.entry.is_catalog_member = false;
    g_gr.entry.source = ZONE_SRC_REPLICA;
    atomic_store(&g_gr.entry.refresh_now, false);
    ask(&q, "member.example.", 6, "198.51.100.7", false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    /* the copy carries the catalog zone's tsig-key (zone_key): signed with it, or refused; the element's key (key) is above it */
    strncpy(zone_xr(&g_gr.entry)->catalog_master->zone_key, "k1", sizeof(zone_xr(&g_gr.entry)->catalog_master->zone_key) - 1);
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", NULL);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    build_notify(&q, "member.example.", k1);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && atomic_load(&g_gr.entry.refresh_now));
    strncpy(zone_xr(&g_gr.entry)->catalog_master->key, "k2", sizeof(zone_xr(&g_gr.entry)->catalog_master->key) - 1);
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(&q, "member.example.", k1);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    /* a member whose owner is unknown and that has no copy of a primary: only allow-notify */
    free(zone_xr(&g_gr.entry)->catalog_master);
    zone_x_need(&g_gr.entry)->catalog_master = NULL;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = NULL;
    build_notify(&q, "member.example.", NULL);
    ask(&q, "member.example.", 6, MASTER, false, &r);
    CHECK(&r, r.rcode == 5 && !atomic_load(&g_gr.entry.refresh_now));
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> NOTIFY for catalog members passed.\n");
}

/* Batch 13: the key a NOTIFY must carry follows the precedence of the transfers (peer_key_name()): the primaries element's key, the `keys` of the
 * `server` statement that covers the sender, the zone's tsig-key.  Configured secondaries and catalog members (the catalog zone's primaries and the
 * copy kept in the member). */
static void notify_expect(req_t *q, const char *zone, tsig_key_t *key, const char *from, int rcode, const char *what) {
    gr_resp_t r;
    atomic_store(&g_gr.entry.refresh_now, false);
    build_notify(q, zone, key);
    ask(q, zone, 6, from, false, &r);
    if (!(r.rcode == rcode && atomic_load(&g_gr.entry.refresh_now) == (rcode == 0))) {
        fprintf(stderr, "NOTIFY server-statement key: %s: rcode %d (expected %d)\n", what, r.rcode, rcode);
        abort();
    }
}

static void test_notify_server_stmt_key(void) {
    printf("[TEST] Query engine: NOTIFY key precedence: element, server statement, zone tsig-key...\n");
    static const char *MASTER = "192.0.2.100";
    static const char *STRANGER = "203.0.113.9";
    req_t q;

    /* configured secondary: the server statement's key is above the zone's tsig-key */
    server_config_t *cfg = notify_cfg("server 192.0.2.100 { keys \"k2\"; };\n"
                                      "zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; tsig-key \"k1\"; };");
    tsig_key_t *k1 = cfg_key(cfg, "k1"), *k2 = cfg_key(cfg, "k2");
    assert(k1 && k2);
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    notify_expect(&q, "example.", k2, MASTER, 0, "server key accepted");
    notify_expect(&q, "example.", k1, MASTER, 5, "zone tsig-key refused when a server key covers the primary");
    notify_expect(&q, "example.", NULL, MASTER, 5, "unsigned refused");
    notify_expect(&q, "example.", k2, STRANGER, 5, "server key from a stranger refused");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* no tsig-key anywhere else: the server statement alone requires the key (an unsigned NOTIFY used to be accepted) */
    cfg = notify_cfg("server 192.0.2.0/24 { keys \"k2\"; };\n"
                     "zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    notify_expect(&q, "example.", NULL, MASTER, 5, "server statement only: unsigned refused");
    notify_expect(&q, "example.", k1, MASTER, 5, "server statement only: another key refused");
    notify_expect(&q, "example.", k2, MASTER, 0, "server statement only: its key accepted");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* the primaries element's key is above the server statement's */
    cfg = notify_cfg("server 192.0.2.100 { keys \"k2\"; };\n"
                     "zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100 key \"k1\"; }; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    notify_expect(&q, "example.", k1, MASTER, 0, "element key above the server key");
    notify_expect(&q, "example.", k2, MASTER, 5, "server key refused when the element has one");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* a server statement that sets no keys does not change the zone's rule; one for another address does not apply */
    cfg = notify_cfg("server 192.0.2.100 { bogus no; };\nserver 198.51.100.0/24 { keys \"k2\"; };\n"
                     "zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; tsig-key \"k1\"; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    notify_expect(&q, "example.", k1, MASTER, 0, "no keys in the covering server statement: the zone's tsig-key");
    notify_expect(&q, "example.", k2, MASTER, 5, "a server statement for another prefix does not apply");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* catalog member, primaries of the catalog zone: server key above the catalog zone's tsig-key */
    cfg = notify_cfg("server 192.0.2.100 { keys \"k2\"; };\n"
                     "zone \"catalog.example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; tsig-key \"k1\"; catalog-zone yes; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.cat_entry.domain = "catalog.example.";
    g_gr.cat_entry.is_secondary = true;
    g_gr.entries[1] = &g_gr.cat_entry;
    view_set_entries(&g_gr.view, g_gr.entries, 2);
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";
    notify_expect(&q, "member.example.", k2, MASTER, 0, "member: server key accepted");
    notify_expect(&q, "member.example.", k1, MASTER, 5, "member: catalog zone tsig-key refused when a server key covers the primary");
    notify_expect(&q, "member.example.", NULL, MASTER, 5, "member: unsigned refused");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);

    /* catalog member, the copy of the primary kept in the entry (the catalog zone is not in the view) */
    cfg = notify_cfg("server 192.0.2.100 { keys \"k2\"; };\noptions { allow-notify { 198.51.100.7; }; };");
    k1 = cfg_key(cfg, "k1"); k2 = cfg_key(cfg, "k2");
    gr_setup("member.example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    g_gr.entry.is_catalog_member = true;
    g_gr.entry.is_secondary = true;
    g_gr.entry.source = ZONE_SRC_CATALOG;
    zone_x_need(&g_gr.entry)->owning_catalog_domain = (char *)"catalog.example.";
    zone_x_need(&g_gr.entry)->catalog_master = calloc(1, sizeof(*zone_xr(&g_gr.entry)->catalog_master));
    assert(zone_xr(&g_gr.entry)->catalog_master);
    strncpy(zone_xr(&g_gr.entry)->catalog_master->ip, MASTER, sizeof(zone_xr(&g_gr.entry)->catalog_master->ip) - 1);
    strncpy(zone_xr(&g_gr.entry)->catalog_master->zone_key, "k1", sizeof(zone_xr(&g_gr.entry)->catalog_master->zone_key) - 1);
    notify_expect(&q, "member.example.", k2, MASTER, 0, "member copy: server key accepted");
    notify_expect(&q, "member.example.", k1, MASTER, 5, "member copy: zone key refused when a server key covers the primary");
    notify_expect(&q, "member.example.", NULL, MASTER, 5, "member copy: unsigned refused");
    strncpy(zone_xr(&g_gr.entry)->catalog_master->key, "k1", sizeof(zone_xr(&g_gr.entry)->catalog_master->key) - 1);
    notify_expect(&q, "member.example.", k1, MASTER, 0, "member copy: element key above the server key");
    notify_expect(&q, "member.example.", k2, MASTER, 5, "member copy: server key refused when the element has one");
    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> NOTIFY key precedence passed.\n");
}

/* RFC 8945 5.2, 5.3: every response to a signed request carries a TSIG, also for a plain QUERY */
static void test_signed_query(void) {
    printf("[TEST] Query engine: responses to TSIG-signed queries (RFC 8945 5.2, 5.3)...\n");
    server_config_t *cfg = notify_cfg("zone \"example.\" { type master; file \"x\"; };");
    tsig_key_t *k1 = cfg_key(cfg, "k1");
    assert(k1);
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg = *cfg;
    g_gr.view.name = "__default__";
    gr_resp_t r;
    req_t q;
    tsig_rr_t trr;
    uint8_t mac[64], rmac[64];
    size_t mac_len = 0, rmac_len = 0, len;

    /* valid key, with EDNS: answer + OPT, TSIG last, signed with k1 over the request MAC */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    len = q.n;
    assert(tsig_sign_packet(q.b, &len, sizeof(q.b), k1, 0, mac, &mac_len, NULL, 0, false) == 0);
    q.n = len;
    ask(&q, "www.example.", 1, "192.0.2.7", false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && gr_count(&r, 1, 1) == 1 && gr_count(&r, 3, 41) == 1);
    CHECK(&r, r.nrr > 0 && r.rr[r.nrr - 1].type == 250 && gr_count(&r, 3, 250) == 1);
    CHECK(&r, tsig_verify_packet(g_gr.res, r.len, k1, mac, mac_len, NULL, 0, false, rmac, &rmac_len) == 0);

    /* unsigned query: unchanged, no TSIG */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    ask(&q, "www.example.", 1, "192.0.2.7", false, &r);
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1 && gr_count(&r, 3, 250) == 0);

    /* wrong secret: NOTAUTH, no answer, BADSIG unsigned */
    tsig_key_t bad = *k1;
    bad.next = NULL;
    memset(bad.secret_decoded, 0x5A, bad.secret_decoded_len);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    len = q.n;
    assert(tsig_sign_packet(q.b, &len, sizeof(q.b), &bad, 0, mac, &mac_len, NULL, 0, false) == 0);
    q.n = len;
    ask(&q, "www.example.", 1, "192.0.2.7", false, &r);
    CHECK(&r, r.rcode == 9 && r.counts[0] == 0 && !r.aa);
    CHECK(&r, tsig_parse_rr(g_gr.res, r.len, &trr) == 1 && trr.error == 16 && trr.mac_size == 0);

    /* two TSIG RRs: FORMERR without TSIG (RFC 8945 5.2) */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    len = q.n;
    assert(tsig_sign_packet(q.b, &len, sizeof(q.b), k1, 0, mac, &mac_len, NULL, 0, false) == 0);
    assert(tsig_sign_packet(q.b, &len, sizeof(q.b), k1, 0, mac, &mac_len, NULL, 0, false) == 0);
    q.n = len;
    ask(&q, "www.example.", 1, "192.0.2.7", false, &r);
    CHECK(&r, r.rcode == 1 && gr_count(&r, 3, 250) == 0);

    free_server_config_fields(cfg); free(cfg);
    zone_arena_destroy(&g_gr.arena);
    printf("  -> signed QUERY passed.\n");
}

static void test_rfc8482_minimal_any_synthesis(void) {
    printf("[TEST] Query Engine: RFC 8482 minimal-any ANY->HINFO synthesis...\n");
    static const char *zone_any =
        "$ORIGIN any.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.any.example. admin.any.example. 100 7200 3600 1209600 300\n"
        "@ IN NS ns1.any.example.\n"
        "ns1 IN A 192.0.2.1\n"
        "host IN A 192.0.2.53\n"
        "host IN TXT \"hello world\"\n"
        "alias IN CNAME host.any.example.\n";

    gr_setup("any.example.", zone_any);
    g_gr.cfg.minimal_any = true;
    g_gr.cfg.minimal_any_ttl = 300;

    req_t q;
    gr_resp_t r;

    // 1. DO=0 ANY query on "host.any.example." -> synthesizes HINFO "RFC8482"
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0);
    put_question(&q, "host.any.example.", 255, 1); // ANY
    ask(&q, "host.any.example.", 255, "192.0.2.10", true, &r);   /* (TCP: over UDP an ANY is TC=1, RFC 8482 4.4) */
    CHECK(&r, r.rcode == 0 && r.aa && r.counts[0] == 1);
    const gr_rr_t *hinfo = gr_first(&r, 1, 13); // HINFO in ANSWER
    assert(hinfo != NULL);
    assert(hinfo->ttl == 300);

    // 2. ANY query on CNAME record "alias.any.example." -> CNAME followed, no HINFO synthesis
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0);
    put_question(&q, "alias.any.example.", 255, 1);
    ask(&q, "alias.any.example.", 255, "192.0.2.10", true, &r);   /* (TCP: over UDP an ANY is TC=1, RFC 8482 4.4) */
    CHECK(&r, r.rcode == 0 && r.aa);
    const gr_rr_t *cname = gr_first(&r, 1, 5); // CNAME in ANSWER
    assert(cname != NULL);

    // 3. ANY query on apex "any.example."
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0);
    put_question(&q, "any.example.", 255, 1);
    ask(&q, "any.example.", 255, "192.0.2.10", true, &r);
    CHECK(&r, r.rcode == 0 && r.aa);

    zone_arena_destroy(&g_gr.arena);
    printf("  -> RFC 8482 minimal-any synthesis passed.\n");
}

/* The EDE INFO-CODE of the response's OPT RR (RFC 8914 2), -1 when there is none */
static int gr_ede_code(const gr_resp_t *r) {
    for (int i = 0; i < r->nrr; i++) {
        if (r->rr[i].sect != 3 || r->rr[i].type != 41) continue;
        size_t off = r->rr[i].rdoff, end = off + r->rr[i].rdlen;
        while (off + 4 <= end) {
            uint16_t code = (uint16_t)((r->msg[off] << 8) | r->msg[off + 1]);
            uint16_t len = (uint16_t)((r->msg[off + 2] << 8) | r->msg[off + 3]);
            if (off + 4 + len > end) return -1;
            if (code == 15 && len >= 2) return (r->msg[off + 4] << 8) | r->msg[off + 5];
            off += 4 + (size_t)len;
        }
    }
    return -1;
}

/* 0.7: ANY over UDP (RFC 8482 4.4: empty, TC=1, unless a valid server cookie) and RRSIG questions (FORMERR + EDE 30 unless
 * answer-rrsig-queries yes), as BIND main / 9.20.31 lib/ns/query.c */
static void test_any_udp_tc_and_rrsig_formerr(void) {
    printf("[TEST] Query Engine: ANY over UDP -> TC=1 (cookie exception), RRSIG question -> FORMERR...\n");
    static const char *zone_s =
        "$ORIGIN s.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.s.example. admin.s.example. 100 7200 3600 1209600 300\n"
        "@ IN NS ns1.s.example.\n"
        "ns1 IN A 192.0.2.1\n"
        "host IN A 192.0.2.53\n"
        "host IN TXT \"hello\"\n"
        "host IN RRSIG A 13 3 3600 20300101000000 20260101000000 12345 s.example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "host IN RRSIG TXT 13 3 3600 20300101000000 20260101000000 12345 s.example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "alias IN CNAME host.s.example.\n"
        "alias IN RRSIG CNAME 13 3 3600 20300101000000 20260101000000 12345 s.example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n";
    gr_setup("s.example.", zone_s);
    g_gr.cfg.send_extended_errors = true;
    req_t q;
    gr_resp_t r;
    const char *ip = "192.0.2.10";
#define TC(r) (((r).msg[2] & 0x02) != 0)

    /* ANY over UDP without EDNS: empty, TC=1, AA=0, NOERROR, the question kept, no OPT */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "host.s.example.", 255, 1);
    ask(&q, "host.s.example.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && TC(r) && !r.aa && r.counts[0] == 0 && r.counts[1] == 0 && r.counts[2] == 0);
    CHECK(&r, r.msg[5] == 1 && (r.msg[2] & 0x01));                                    /* QDCOUNT 1, RD copied */
    /* the same over TCP: answered, every RRset (minimal-any no), RRSIGs as records of their own with DO=0 */
    ask(&q, "host.s.example.", 255, ip, true, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && r.aa && gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1);
    /* a name in no zone: TC=1 too (before the REFUSED), as BIND's check comes before its zone lookup.  Class ANY: the FORMERR of the class, never TC=1 */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "nosuch.invalid.", 255, 1);
    ask(&q, "nosuch.invalid.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && TC(r) && r.counts[0] == 0);
    ask(&q, "nosuch.invalid.", 255, ip, true, &r);
    CHECK(&r, r.rcode == 5 && !TC(r));
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "host.s.example.", 255, 255);
    ask(&q, "host.s.example.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 1 && !TC(r) && r.counts[0] == 0);
    /* a built-in CHAOS zone (version.bind) */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "version.bind.", 255, 3);
    ask(&q, "version.bind.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && TC(r) && r.counts[0] == 0);

    /* EDNS with DO=1 and a client cookie alone: TC=1, AD=0, and the OPT carries the client cookie with a new server cookie */
    uint8_t opt_cc[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    put_hdr(&q, 0x4592, 0x0120, 1, 0, 0, 1); put_question(&q, "host.s.example.", 255, 1); put_opt(&q, 0, 0, 0x8000, opt_cc, sizeof(opt_cc));
    ask(&q, "host.s.example.", 255, ip, false, &r);
    size_t clen = 0; uint32_t ottl = 0;
    const uint8_t *ck = gr_find_cookie(&r, &clen, &ottl);
    CHECK(&r, r.rcode == 0 && TC(r) && !r.aa && !(r.msg[3] & 0x20) && r.counts[0] == 0 && r.counts[2] == 1 && ck && clen == 24);
    CHECK(&r, (ottl & 0xFF000000u) == 0 && (ottl & 0x8000u));                          /* extended RCODE 0, DO echoed */
    /* the query again with that server cookie: answered over UDP, DO=1, each RRset with its RRSIG */
    uint8_t opt_full[28] = { 0, 10, 0, 24 };
    memcpy(opt_full + 4, ck, 24);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "host.s.example.", 255, 1); put_opt(&q, 0, 0, 0x8000, opt_full, sizeof(opt_full));
    ask(&q, "host.s.example.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && r.aa && gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1 && gr_count(&r, 1, 46) == 2);
    /* the cookie from another address is not valid: BADCOOKIE (RFC 7873 5.2.3), not TC */
    ask(&q, "host.s.example.", 255, "192.0.2.11", false, &r);
    CHECK(&r, r.rcode == 7 && !TC(r) && r.counts[0] == 0);

    /* minimal-any yes: UDP without a cookie is still TC; TCP and the valid cookie get the RFC 8482 answers */
    g_gr.cfg.minimal_any = true;
    g_gr.cfg.minimal_any_ttl = 300;
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "host.s.example.", 255, 1);
    ask(&q, "host.s.example.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && TC(r) && r.counts[0] == 0);
    ask(&q, "host.s.example.", 255, ip, true, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && r.counts[0] == 1 && gr_first(&r, 1, 13) != NULL);   /* HINFO "RFC8482" */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 255, 1); put_opt(&q, 0, 0, 0x8000, opt_full, sizeof(opt_full));
    ask(&q, "host.s.example.", 255, ip, false, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && r.aa && gr_count(&r, 1, 46) == 1 && gr_count(&r, 1, 13) == 0);   /* DO=1, signed: one RRset + its RRSIG */
    g_gr.cfg.minimal_any = false;

    /* RRSIG questions: FORMERR + EDE 30, the question echoed, AA=0, over UDP and TCP, DO=0 and DO=1, class IN and CH, any name (class ANY: below) */
    struct { const char *name; uint16_t cls; bool tcp; bool edns_do; } rq[] = {
        { "host.s.example.", 1, false, false }, { "host.s.example.", 1, true, true }, { "alias.s.example.", 1, false, true },
        { "nosuch.invalid.", 1, false, false }, { "version.bind.", 3, false, false },
    };
    for (size_t i = 0; i < sizeof(rq) / sizeof(rq[0]); i++) {
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, rq[i].name, 46, rq[i].cls); put_opt(&q, 0, 0, rq[i].edns_do ? 0x8000 : 0, NULL, 0);
        ask(&q, rq[i].name, 46, ip, rq[i].tcp, &r);
        CHECK(&r, r.rcode == 1 && !r.aa && !TC(r) && r.counts[0] == 0 && r.msg[5] == 1 && gr_ede_code(&r) == 30);
    }
    /* class ANY: the FORMERR of the class, before the type is looked at (no EDE 30) */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 46, 255); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "host.s.example.", 46, ip, true, &r);
    CHECK(&r, r.rcode == 1 && !r.aa && r.counts[0] == 0 && r.msg[5] == 1 && gr_ede_code(&r) != 30);
    /* an MQTYPE-Query option that asks for RRSIG (RFC 10029) */
    g_gr.cfg.rfc10029_mqtype_enable = true;
    static const uint8_t mq_rrsig[] = { 0, 20, 0, 2, 0, 46 };   /* MQTYPE-Query (option 20) asking for RRSIG besides A */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 1, 1); put_opt(&q, 0, 0, 0, mq_rrsig, sizeof(mq_rrsig));
    ask(&q, "host.s.example.", 1, ip, true, &r);
    CHECK(&r, r.rcode == 1 && r.counts[0] == 0 && gr_ede_code(&r) == 30);
    static const uint8_t mq_txt[] = { 0, 20, 0, 2, 0, 16 };     /* (another type is still answered) */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 1, 1); put_opt(&q, 0, 0, 0, mq_txt, sizeof(mq_txt));
    ask(&q, "host.s.example.", 1, ip, true, &r);
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1);
    g_gr.cfg.rfc10029_mqtype_enable = false;

    /* answer-rrsig-queries yes: the 0.6 answer, the RRSIG RRset; at a CNAME owner its own RRSIG (RFC 4035 2.5), the CNAME not followed */
    g_gr.cfg.answer_rrsig_queries = true;
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "host.s.example.", 46, 1);
    ask(&q, "host.s.example.", 46, ip, false, &r);
    CHECK(&r, r.rcode == 0 && r.aa && gr_count(&r, 1, 46) == 2 && gr_count(&r, 1, 1) == 0);
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0); put_question(&q, "alias.s.example.", 46, 1);
    ask(&q, "alias.s.example.", 46, ip, true, &r);
    CHECK(&r, r.rcode == 0 && r.aa && gr_count(&r, 1, 46) == 1 && gr_count(&r, 1, 5) == 0 && gr_count(&r, 1, 1) == 0);
    g_gr.cfg.answer_rrsig_queries = false;

    /* nocookie-udp-size (BIND 9.20 client_allocsendbuf()): host A with DO=1 (A + RRSIG A, about 170 octets) over UDP is TC=1 under a limit
     * of 128 without a valid server cookie, answered whole with one, and over TCP */
    g_gr.cfg.nocookie_udp_size = 128;
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 1, 1); put_opt(&q, 0, 0, 0x8000, opt_cc, sizeof(opt_cc));
    ask(&q, "host.s.example.", 1, ip, false, &r);
    CHECK(&r, r.rcode == 0 && TC(r) && r.len <= 128 && gr_count(&r, 1, 46) == 0);
    ask(&q, "host.s.example.", 1, ip, true, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 46) == 1);
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 1, 1); put_opt(&q, 0, 0, 0x8000, opt_full, sizeof(opt_full));
    ask(&q, "host.s.example.", 1, ip, false, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && r.len > 128 && gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 46) == 1);
    g_gr.cfg.nocookie_udp_size = 0;                   /* (0 = not written: 4096, the answer fits) */
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "host.s.example.", 1, 1); put_opt(&q, 0, 0, 0x8000, opt_cc, sizeof(opt_cc));
    ask(&q, "host.s.example.", 1, ip, false, &r);
    CHECK(&r, r.rcode == 0 && !TC(r) && gr_count(&r, 1, 46) == 1);
#undef TC
    zone_arena_destroy(&g_gr.arena);
    printf("  -> ANY over UDP and RRSIG questions passed.\n");
}

/* 0.7: minimal-any no | hinfo (yes) | rrset over TCP and over UDP with a valid server cookie: DO=0/1, a signed and an unsigned name, a CNAME
 * owner, a wildcard (RFC 8482 4.1 / 4.2, RFC 4592 3.3.1) */
static void test_minimal_any_styles(void) {
    printf("[TEST] Query Engine: minimal-any no / hinfo / rrset (TCP, UDP with a server cookie, DO, CNAME, wildcard)...\n");
    static const char *zone_m =
        "$ORIGIN m.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.m.example. admin.m.example. 100 7200 3600 1209600 300\n"
        "@ IN NS ns1.m.example.\n"
        "ns1 IN A 192.0.2.1\n"
        "ns1 IN TXT \"plain\"\n"
        "sig IN A 192.0.2.53\n"
        "sig IN TXT \"hello\"\n"
        "sig IN RRSIG A 13 3 3600 20300101000000 20260101000000 12345 m.example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "sig IN RRSIG TXT 13 3 3600 20300101000000 20260101000000 12345 m.example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
        "alias IN CNAME ns1.m.example.\n"
        "*.w IN A 192.0.2.77\n"
        "*.w IN TXT \"w\"\n";
    gr_setup("m.example.", zone_m);
    g_gr.cfg.minimal_any_ttl = 300;
    req_t q;
    gr_resp_t r;
    const char *ip = "192.0.2.10";
    /* ask NAME DO STYLE over TCP */
#define M_ASK(name, dobit, style) do { \
        g_gr.cfg.minimal_any = (style); \
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, (name), 255, 1); put_opt(&q, 0, 0, (dobit) ? 0x8000 : 0, NULL, 0); \
        ask(&q, (name), 255, ip, true, &r); \
        CHECK(&r, r.rcode == 0 && r.aa && !(r.msg[2] & 0x02)); \
    } while (0)
    /* no: every RRset */
    M_ASK("sig.m.example.", false, MINIMAL_ANY_NO);
    CHECK(&r, gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1 && gr_count(&r, 1, 46) == 2 && gr_count(&r, 1, 13) == 0);
    M_ASK("sig.m.example.", true, MINIMAL_ANY_NO);
    CHECK(&r, gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1 && gr_count(&r, 1, 46) == 2);
    /* hinfo: the HINFO (TTL minimal-any-ttl); with DO=1 at a signed name one RRset and its RRSIG; unsigned with DO=1: the HINFO */
    M_ASK("sig.m.example.", false, MINIMAL_ANY_HINFO);
    CHECK(&r, r.counts[0] == 1 && gr_first(&r, 1, 13) && gr_first(&r, 1, 13)->ttl == 300);
    M_ASK("sig.m.example.", true, MINIMAL_ANY_HINFO);
    CHECK(&r, r.counts[0] == 2 && gr_count(&r, 1, 46) == 1 && gr_count(&r, 1, 13) == 0);
    M_ASK("ns1.m.example.", true, MINIMAL_ANY_HINFO);
    CHECK(&r, r.counts[0] == 1 && gr_first(&r, 1, 13));
    /* rrset: one RRset whatever DO and signing; its RRSIG only with DO=1 */
    M_ASK("sig.m.example.", false, MINIMAL_ANY_RRSET);
    CHECK(&r, r.counts[0] == 1 && gr_count(&r, 1, 13) == 0 && gr_count(&r, 1, 46) == 0 && (gr_count(&r, 1, 1) + gr_count(&r, 1, 16)) == 1);
    M_ASK("sig.m.example.", true, MINIMAL_ANY_RRSET);
    CHECK(&r, r.counts[0] == 2 && gr_count(&r, 1, 46) == 1 && (gr_count(&r, 1, 1) + gr_count(&r, 1, 16)) == 1);
    M_ASK("ns1.m.example.", true, MINIMAL_ANY_RRSET);
    CHECK(&r, r.counts[0] == 1 && gr_count(&r, 1, 13) == 0 && (gr_count(&r, 1, 1) + gr_count(&r, 1, 16)) == 1);
    /* a CNAME owner: hinfo keeps the CNAME (no HINFO, the CNAME is not followed for ANY); rrset gives the CNAME alone */
    M_ASK("alias.m.example.", false, MINIMAL_ANY_HINFO);
    CHECK(&r, gr_count(&r, 1, 5) == 1 && gr_count(&r, 1, 13) == 0 && r.counts[0] == 1);
    M_ASK("alias.m.example.", false, MINIMAL_ANY_RRSET);
    CHECK(&r, gr_count(&r, 1, 5) == 1 && r.counts[0] == 1);
    /* a wildcard: the same rules, the QNAME as owner (before 0.7 a wildcard ANY was never minimized) */
    M_ASK("x.w.m.example.", false, MINIMAL_ANY_NO);
    CHECK(&r, gr_count(&r, 1, 1) == 1 && gr_count(&r, 1, 16) == 1);
    M_ASK("x.w.m.example.", false, MINIMAL_ANY_HINFO);
    CHECK(&r, r.counts[0] == 1 && gr_first(&r, 1, 13) && strcasecmp(gr_first(&r, 1, 13)->name, "x.w.m.example.") == 0);
    M_ASK("x.w.m.example.", true, MINIMAL_ANY_RRSET);
    CHECK(&r, r.counts[0] == 1 && gr_count(&r, 1, 13) == 0 && strcasecmp(r.rr[0].name, "x.w.m.example.") == 0);
#undef M_ASK
    /* over UDP: TC=1 without a cookie whatever the style; with a valid server cookie the style's answer */
    uint8_t opt_cc[12] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    g_gr.cfg.minimal_any = MINIMAL_ANY_RRSET;
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "sig.m.example.", 255, 1); put_opt(&q, 0, 0, 0, opt_cc, sizeof(opt_cc));
    ask(&q, "sig.m.example.", 255, ip, false, &r);
    size_t clen = 0;
    const uint8_t *ck = gr_find_cookie(&r, &clen, NULL);
    CHECK(&r, (r.msg[2] & 0x02) && r.counts[0] == 0 && ck && clen == 24);
    uint8_t opt_full[28] = { 0, 10, 0, 24 };
    memcpy(opt_full + 4, ck, 24);
    for (int st = MINIMAL_ANY_NO; st <= MINIMAL_ANY_RRSET; st++) {
        g_gr.cfg.minimal_any = (uint8_t)st;
        put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "sig.m.example.", 255, 1); put_opt(&q, 0, 0, 0, opt_full, sizeof(opt_full));
        ask(&q, "sig.m.example.", 255, ip, false, &r);
        CHECK(&r, r.rcode == 0 && !(r.msg[2] & 0x02) && r.counts[0] == (st == MINIMAL_ANY_NO ? 4 : 1) && (gr_count(&r, 1, 13) == 1) == (st == MINIMAL_ANY_HINFO));
    }
    g_gr.cfg.minimal_any = MINIMAL_ANY_NO;
    zone_arena_destroy(&g_gr.arena);
    printf("  -> minimal-any styles passed.\n");
}

static void test_sibling_zone_additional_glue_and_limits(void) {
    printf("[TEST] Query Engine: Sibling zone additional search & alternate hash...\n");
    zone_arena_t arena_prim, arena_sib;
    zone_arena_init(&arena_prim);
    zone_arena_init(&arena_sib);

    parse_error_t err = {0};
    parse_context_t ctx1 = { .base_dir = ".", .default_origin = "prim.example.", .is_standalone_mode = true, .err_out = &err };
    const char *prim_text =
        "$ORIGIN prim.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.sib.example. admin.prim.example. 100 7200 3600 1209600 300\n"
        "@ IN NS ns1.sib.example.\n"
        "sub IN NS ns1.sib.example.\n";
    char *p_buf = arena_strdup(&arena_prim, prim_text);
    parse_zone_fast(p_buf, strlen(p_buf), &arena_prim, &ctx1);
    assert(test_build_index(&arena_prim, true) == 0);

    parse_context_t ctx2 = { .base_dir = ".", .default_origin = "sib.example.", .is_standalone_mode = true, .err_out = &err };
    const char *sib_text =
        "$ORIGIN sib.example.\n"
        "$TTL 3600\n"
        "@ IN SOA ns1.sib.example. admin.sib.example. 100 7200 3600 1209600 300\n"
        "@ IN NS ns1.sib.example.\n"
        "ns1 IN A 198.51.100.1\n"
        "ns1 IN AAAA 2001:db8::1\n";
    char *s_buf = arena_strdup(&arena_sib, sib_text);
    parse_zone_fast(s_buf, strlen(s_buf), &arena_sib, &ctx2);
    assert(test_build_index(&arena_sib, true) == 0);

    zone_db_entry_t entry_prim, entry_sib;
    memset(&entry_prim, 0, sizeof(entry_prim));
    memset(&entry_sib, 0, sizeof(entry_sib));
    entry_prim.domain = "prim.example.";
    entry_sib.domain = "sib.example.";
    atomic_store_explicit(&entry_prim.rcu.active, &arena_prim.ver, memory_order_release);
    atomic_store_explicit(&entry_sib.rcu.active, &arena_sib.ver, memory_order_release);

    zone_db_entry_t *entries[2] = { &entry_prim, &entry_sib };
    char *acl_any[1] = { (char *)"any" };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);
    view.match_clients = acl_any;
    view.match_clients_count = 1;

    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.additional_from_auth = ADDITIONAL_AUTH_YES;

    uint8_t res[4096];
    compress_ctx_t comp;
    memset(&comp, 0, sizeof(comp));
    compress_ctx_init_packet(&comp);
    const rate_limit_config_t *rrl_out = NULL;
    zone_db_entry_t *matched = NULL;

    req_t q;
    put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 0);
    put_question(&q, "sub.prim.example.", 1, 1);

    int n = process_dns_query_impl(q.b, q.n, res, sizeof(res), "sub.prim.example.", 1,
                                   "192.0.2.10", &comp, false, &rrl_out,
                                   &snap, &cfg, &matched);
    assert(n >= DNS_HEADER_SIZE);
    gr_resp_t r;
    assert(gr_parse(res, (size_t)n, &r));
    CHECK(&r, r.counts[2] >= 1);

    zone_arena_destroy(&arena_prim);
    zone_arena_destroy(&arena_sib);
    printf("  -> Sibling zone additional glue passed.\n");
}

/* image_rr_currently_valid() on the one RR of a one-RR image of a copy of `rec` (no location, no tags) */
static bool rec_currently_valid(const dns_record_t *rec, time_t now, uint32_t *eff_ttl) {
    zone_image_t *img = test_image_of_record(rec);
    assert(img != NULL);
    bool ok = image_rr_currently_valid(img, 0, now, NULL, NULL, NULL, eff_ttl);
    free(img);
    return ok;
}

static void test_eff_ttl_resolution_and_clamp(void) {
    printf("[TEST] Query Engine: Effective TTL resolution & tinydns clamp...\n");
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.ttl_value = 86400;
    rec.tinydns_ttd = 0;

    uint32_t eff_ttl = 0;
    bool valid = rec_currently_valid(&rec, 0, &eff_ttl);
    assert(valid == true);
    assert(eff_ttl == 86400);

    // Countdown TTL
    rec.tinydns_ttd = 1000000;
    rec.tinydns_ttl_countdown = true;
    valid = rec_currently_valid(&rec, 999900, &eff_ttl);
    assert(valid == true);
    assert(eff_ttl == 100);

    // Expired TTL
    valid = rec_currently_valid(&rec, 1000001, &eff_ttl);
    assert(valid == false);

    printf("  -> Effective TTL resolution & tinydns clamp passed.\n");
}

/* ---------------------------------------------------------------- response header / error builder (phase 5) */
/* Request flags used below: byte 2 = TC|RD, byte 3 = RA|Z|AD|CD. None of RA/Z/AD/TC may be echoed (R-05). */
#define HDR_FLAGS_ALL 0x03F0

static void put_opt_sz(req_t *q, uint16_t udp_size, const uint8_t *opts, size_t olen) {
    q->b[q->n++] = 0; put16(q, 41); put16(q, udp_size); q->b[q->n++] = 0; q->b[q->n++] = 0; put16(q, 0);
    put16(q, (uint16_t)olen); if (olen) { memcpy(q->b + q->n, opts, olen); q->n += olen; }
}

/* End of the last parsed record (or of the question section): must equal the message length, i.e. no bytes
 * of the request (prerequisite/update/answer records) are left behind (error responses truncate before appending OPT, R-12). */
static size_t gr_end(const gr_resp_t *r) {
    uint16_t qd = (uint16_t)((r->msg[4] << 8) | r->msg[5]);
    size_t end = get_question_end_offset(r->msg, r->len, qd);
    for (int i = 0; i < r->nrr; i++)
        if (r->rr[i].rdoff + r->rr[i].rdlen > end) end = r->rr[i].rdoff + r->rr[i].rdlen;
    return end;
}

/* First EDE (option 15) INFO-CODE in the OPT RR, -1 if none. */
static int gr_ede(const gr_resp_t *r) {
    for (int i = 0; i < r->nrr; i++) {
        if (r->rr[i].sect != 3 || r->rr[i].type != 41) continue;
        size_t off = r->rr[i].rdoff, end = off + r->rr[i].rdlen;
        while (off + 4 <= end) {
            uint16_t code = (uint16_t)((r->msg[off] << 8) | r->msg[off + 1]);
            uint16_t len = (uint16_t)((r->msg[off + 2] << 8) | r->msg[off + 3]);
            if (off + 4 + len > end) return -1;
            if (code == 15 && len >= 2) return (r->msg[off + 4] << 8) | r->msg[off + 5];
            off += 4 + (size_t)len;
        }
    }
    return -1;
}

/* the number of Extended DNS Error options (RFC 8914) in the OPT of a response */
static int gr_ede_n(const gr_resp_t *r) {
    int n = 0;
    for (int i = 0; i < r->nrr; i++) {
        if (r->rr[i].sect != 3 || r->rr[i].type != 41) continue;
        size_t off = r->rr[i].rdoff, end = off + r->rr[i].rdlen;
        while (off + 4 <= end) {
            uint16_t code = (uint16_t)((r->msg[off] << 8) | r->msg[off + 1]);
            uint16_t len = (uint16_t)((r->msg[off + 2] << 8) | r->msg[off + 3]);
            if (off + 4 + len > end) break;
            if (code == 15) n++;
            off += 4 + (size_t)len;
        }
    }
    return n;
}

static bool gr_has_option(const gr_resp_t *r, uint16_t want) {
    for (int i = 0; i < r->nrr; i++) {
        if (r->rr[i].sect != 3 || r->rr[i].type != 41) continue;
        size_t off = r->rr[i].rdoff, end = off + r->rr[i].rdlen;
        while (off + 4 <= end) {
            uint16_t code = (uint16_t)((r->msg[off] << 8) | r->msg[off + 1]);
            uint16_t len = (uint16_t)((r->msg[off + 2] << 8) | r->msg[off + 3]);
            if (code == want) return true;
            off += 4 + (size_t)len;
        }
    }
    return false;
}

/* QR=1, same ID/OPCODE, AA as expected, TC/RA/Z/AD=0, CD echoed, RD as expected, RCODE, no trailing bytes.  An answer to an opcode other than
 * QUERY has RD=0 and CD=0 (BIND 9.20 dns_message_reply()). */
static void check_hdr(const gr_resp_t *r, const req_t *q, uint8_t rcode, bool aa, bool rd) {
    const uint8_t *m = r->msg;
    CHECK(r, m[0] == q->b[0] && m[1] == q->b[1]);
    CHECK(r, (m[2] & 0x80) != 0 && (m[2] & 0x78) == (q->b[2] & 0x78));
    CHECK(r, ((m[2] & 0x04) != 0) == aa);
    CHECK(r, (m[2] & 0x02) == 0);
    CHECK(r, ((m[2] & 0x01) != 0) == rd);
    CHECK(r, (m[3] & 0xE0) == 0);
    const bool query = (q->b[2] & 0x78) == 0;
    CHECK(r, query || !rd);
    CHECK(r, (m[3] & 0x10) == (query ? (q->b[3] & 0x10) : 0));
    CHECK(r, (m[3] & 0x0F) == rcode);
    CHECK(r, gr_end(r) == r->len);
}

/* R3 query-wire#1: what an answer reads from ANOTHER zone of the view -- the target of a CNAME / DNAME / wildcard CNAME (resolve_name_answer() phase 5) and the glue of a
 * delegation, of an MX or an NS target (append_glue_records() step 3) -- is read from a secondary whose SOA EXPIRE has passed only as the routed zone's own data is
 * (RFC 1034 §4.3.5, RFC 1035 §3.3.13): not at all (a chain into it ends there: SERVFAIL with EDE 24, RFC 8914 §4.25, to a query with RD=1, the chain up to there to one
 * with RD=0; no glue from it), unless serve-stale lets it answer (RFC 8767 §4, until secondary-stale-max has passed, §5), and then the answer carries EDE 3
 * (RFC 8914 §4.4).  The RD split is what BIND 9.20.31 does, measured on a primary's CNAME / CNAME chain / DNAME / CNAME to a missing name into a secondary whose EXPIRE had
 * passed (serve-stale not set; recursion yes and no alike): RD=0 NOERROR with the chain and no EDE, RD=1 SERVFAIL (no EDE).  The zone `pa.test.` is live, `sb.test.` is the secondary. */
static const char *ZONE_XZ_A =
    "$ORIGIN pa.test.\n$TTL 300\n"
    "@ SOA ns1.sb.test. h 1 3600 600 86400 60\n"
    "@ NS ns1.sb.test.\n"
    "@ MX 10 mail.sb.test.\n"
    "www CNAME t.sb.test.\n"
    "*.w CNAME t.sb.test.\n"
    "sub NS ns1.sb.test.\n";
static const char *ZONE_XZ_B =
    "$ORIGIN sb.test.\n$TTL 300\n"
    "@ SOA ns1.sb.test. h 1 3600 600 86400 60\n"
    "@ NS ns1.sb.test.\n"
    "ns1 A 198.51.100.1\n"
    "mail A 198.51.100.8\n"
    "mail AAAA 2001:db8::8\n"
    "t A 198.51.100.7\n";

static zone_arena_t xz_parse(const char *origin, const char *text) {
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = origin, .is_standalone_mode = true, .err_out = &err };
    char *buf = arena_strdup(&a, text);
    assert(buf != NULL && parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0 && test_build_index(&a, true) == 0);
    return a;
}

static void test_cross_zone_expired_secondary(void) {
    printf("[TEST] Query engine: a CNAME chain / glue into an expired secondary of the view: SERVFAIL + EDE 24, no glue, or EDE 3 when it serves stale...\n");
    zone_arena_t arena_a = xz_parse("pa.test.", ZONE_XZ_A), arena_b = xz_parse("sb.test.", ZONE_XZ_B);
    zone_db_entry_t ea, eb;
    memset(&ea, 0, sizeof(ea));
    memset(&eb, 0, sizeof(eb));
    ea.domain = "pa.test.";
    eb.domain = "sb.test.";
    atomic_store_explicit(&ea.rcu.active, &arena_a.ver, memory_order_release);
    atomic_store_explicit(&eb.rcu.active, &arena_b.ver, memory_order_release);
    zone_db_entry_t *entries[2] = { &ea, &eb };
    char *acl_any[1] = { (char *)"any" };
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);
    view.match_clients = acl_any;
    view.match_clients_count = 1;
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.additional_from_auth = ADDITIONAL_AUTH_YES;
    cfg.send_extended_errors = true;
    atomic_store(&eb.expire, 100);

    static const struct { const char *qname; uint16_t qtype; } qs[] = {
        { "www.pa.test.", 1 }, { "x.w.pa.test.", 1 }, { "pa.test.", 15 }, { "a.sub.pa.test.", 1 },
    };
    enum { Q_CNAME, Q_WILDCARD, Q_MX_GLUE, Q_DELEG_GLUE };
    /* the state of sb.test.: 0 live, 1 expired and serve-stale no, 2 expired and serve-stale yes, 3 expired, serve-stale yes, secondary-stale-max passed */
    for (int st = 0; st < 4; st++) {
      atomic_store(&eb.last_successful_transfer, time(NULL) - (st == 0 ? 50 : 1000));
      cfg.serve_stale = st == 2 || st == 3;
      cfg.zv.set = st == 3 ? ZV_STALE_MAX : 0;
      cfg.zv.stale_max = st == 3 ? 10 : 0;
      for (int rd = 0; rd < 2; rd++) {
        for (int qi = 0; qi < 4; qi++) {
            req_t q;
            put_hdr(&q, 0x4592, rd ? 0x0100 : 0x0000, 1, 0, 0, 1); put_question(&q, qs[qi].qname, qs[qi].qtype, 1); put_opt(&q, 0, 0, 0, NULL, 0);
            compress_ctx_t comp;
            memset(&comp, 0, sizeof(comp));
            compress_ctx_init_packet(&comp);
            const rate_limit_config_t *rrl_out = NULL;
            zone_db_entry_t *matched = NULL;
            uint8_t res[4096];
            int n = process_dns_query_impl(q.b, q.n, res, sizeof(res), qs[qi].qname, qs[qi].qtype, "192.0.2.10", &comp, false, &rrl_out, &snap, &cfg, &matched);
            assert(n >= DNS_HEADER_SIZE);
            gr_resp_t r;
            assert(gr_parse(res, (size_t)n, &r));
            const bool served = st == 0 || st == 2;               /* the data of sb.test. may be read */
            const int ede = gr_ede(&r);
            if (qi == Q_CNAME || qi == Q_WILDCARD) {
                if (served) CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 5) == 1 && gr_count(&r, 1, 1) == 1);
                else if (rd) CHECK(&r, r.rcode == 2 && r.counts[0] == 0 && gr_count(&r, 1, -1) == 0 && !r.aa);
                else CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 5) == 1 && gr_count(&r, 1, 1) == 0 && r.counts[0] == 1 && r.aa);   /* the chain up to the expired zone: nothing of it */
                CHECK(&r, ede == (st == 0 ? -1 : st == 2 ? 3 : rd ? 24 : -1));
                CHECK(&r, gr_ede_n(&r) == (ede == -1 ? 0 : 1));
            } else if (qi == Q_MX_GLUE) {                         /* the MX is pa.test.'s own data: NOERROR; the address of mail.sb.test. is sb.test.'s */
                CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 15) == 1);
                CHECK(&r, gr_count(&r, 3, 1) == (served ? 2 : 0));                  /* (mail.sb.test. for the MX and ns1.sb.test. for the NS RRset of the Authority section) */
                CHECK(&r, ede == (st == 0 ? -1 : st == 2 ? 3 : -1));
            } else {                                              /* the referral is pa.test.'s own data; the address of ns1.sb.test. is sb.test.'s */
                CHECK(&r, r.rcode == 0 && gr_count(&r, 2, 2) == 1);
                CHECK(&r, gr_count(&r, 3, 1) == (served ? 1 : 0));
                CHECK(&r, ede == (st == 0 ? -1 : st == 2 ? 3 : -1));
            }
        }
      }
    }
    /* sb.test. has no data at all: a zone file that could not be loaded (a version without an image, or none), or a secondary before its first transfer.  The chain into it ends as BIND 9.20.32 ends it (measured with a
     * zone file that named refuses): RD=0 the chain up to there, RD=1 SERVFAIL, empty, AA=0 (here with EDE 14, as the zone asked directly).  No glue from it, and nothing of it is in the response cache */
    {
        zone_arena_t none;
        zone_arena_init(&none);
        atomic_store(&eb.last_successful_transfer, 0);
        atomic_store(&eb.expire, 0);
        for (int st = 0; st < 12; st++) {
            const bool rd = (st & 1) != 0, tcp = (st & 2) != 0;
            atomic_store_explicit(&eb.rcu.active, st >= 8 ? NULL : &none.ver, memory_order_release);
            eb.is_secondary = st >= 4 && st < 8;
            for (int qi = 0; qi < 4; qi++) {
                req_t q;
                put_hdr(&q, 0x4592, rd ? 0x0100 : 0x0000, 1, 0, 0, 1); put_question(&q, qs[qi].qname, qs[qi].qtype, 1); put_opt(&q, 0, 0, 0, NULL, 0);
                compress_ctx_t comp;
                memset(&comp, 0, sizeof(comp));
                compress_ctx_init_packet(&comp);
                const rate_limit_config_t *rrl_out = NULL;
                zone_db_entry_t *matched = NULL;
                uint8_t res[4096];
                int n = process_dns_query_impl(q.b, q.n, res, sizeof(res), qs[qi].qname, qs[qi].qtype, "192.0.2.10", &comp, tcp, &rrl_out, &snap, &cfg, &matched);
                assert(n >= DNS_HEADER_SIZE);
                gr_resp_t r;
                assert(gr_parse(res, (size_t)n, &r));
                if (qi == Q_CNAME || qi == Q_WILDCARD) {
                    if (rd) CHECK(&r, r.rcode == 2 && !r.aa && r.counts[0] == 0 && r.counts[1] == 0 && gr_ede(&r) == 14 && gr_ede_n(&r) == 1);
                    else CHECK(&r, r.rcode == 0 && r.aa && r.counts[0] == 1 && gr_count(&r, 1, 5) == 1 && gr_ede(&r) == -1);
                } else {
                    CHECK(&r, r.rcode == 0 && gr_count(&r, 3, 1) == 0 && gr_ede(&r) == -1);
                }
            }
        }
        eb.is_secondary = false;
        atomic_store(&eb.expire, 100);
        atomic_store_explicit(&eb.rcu.active, &arena_b.ver, memory_order_release);
    }
    /* additional-from-auth no / in-domain: the chain ends in front of sb.test. whatever its state and the RD bit: the CNAME, NOERROR, no EDE */
    for (int st = 0; st < 16; st++) {
        cfg.additional_from_auth = (st & 1) ? ADDITIONAL_AUTH_NO : ADDITIONAL_AUTH_IN_DOMAIN;
        atomic_store(&eb.last_successful_transfer, time(NULL) - ((st & 2) ? 1000 : 50));
        cfg.serve_stale = (st & 8) != 0;
        cfg.zv.set = 0;
        for (int qi = Q_CNAME; qi <= Q_WILDCARD; qi++) {
            req_t q;
            put_hdr(&q, 0x4592, (st & 4) ? 0x0100 : 0x0000, 1, 0, 0, 1); put_question(&q, qs[qi].qname, 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
            compress_ctx_t comp;
            memset(&comp, 0, sizeof(comp));
            compress_ctx_init_packet(&comp);
            const rate_limit_config_t *rrl_out = NULL;
            zone_db_entry_t *matched = NULL;
            uint8_t res[4096];
            int n = process_dns_query_impl(q.b, q.n, res, sizeof(res), qs[qi].qname, 1, "192.0.2.10", &comp, false, &rrl_out, &snap, &cfg, &matched);
            assert(n >= DNS_HEADER_SIZE);
            gr_resp_t r;
            assert(gr_parse(res, (size_t)n, &r));
            CHECK(&r, r.rcode == 0 && r.aa && r.counts[0] == 1 && gr_count(&r, 1, 5) == 1 && gr_ede(&r) == -1);
        }
    }
    cfg.additional_from_auth = ADDITIONAL_AUTH_YES;
    /* R3 review L-1 / Nit: the routed zone pa.test. is expired and serves stale (5 s past its deadline, secondary-stale-max 10 s) and the chain leads into sb.test., whose
     * stale period has passed.  RD=1: SERVFAIL with the one EDE 24 -- not EDE 3 of the stale routed zone as well, and no count of a stale answer (nothing stale is sent).
     * RD=0: the chain up to sb.test. is pa.test.'s own stale data, so EDE 3 (once) and the count stay */
    {
        cfg.serve_stale = true;
        cfg.zv.set = ZV_STALE_MAX;
        cfg.zv.stale_max = 10;
        atomic_store(&ea.expire, 100);
        atomic_store(&ea.last_successful_transfer, time(NULL) - 105);
        atomic_store(&eb.last_successful_transfer, time(NULL) - 1000);
        for (int rd = 0; rd < 2; rd++) {
            req_t q;
            put_hdr(&q, 0x4592, rd ? 0x0100 : 0x0000, 1, 0, 0, 1); put_question(&q, "www.pa.test.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
            compress_ctx_t comp;
            memset(&comp, 0, sizeof(comp));
            compress_ctx_init_packet(&comp);
            const rate_limit_config_t *rrl_out = NULL;
            zone_db_entry_t *matched = NULL;
            uint8_t res[4096];
            const uint64_t stale0 = atomic_load(&g_secondary_stale_answers);
            int n = process_dns_query_impl(q.b, q.n, res, sizeof(res), "www.pa.test.", 1, "192.0.2.10", &comp, false, &rrl_out, &snap, &cfg, &matched);
            assert(n >= DNS_HEADER_SIZE);
            gr_resp_t r;
            assert(gr_parse(res, (size_t)n, &r));
            if (rd) CHECK(&r, r.rcode == 2 && r.counts[0] == 0 && gr_ede(&r) == 24 && gr_ede_n(&r) == 1);
            else CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 5) == 1 && gr_count(&r, 1, 1) == 0 && gr_ede(&r) == 3 && gr_ede_n(&r) == 1);
            CHECK(&r, atomic_load(&g_secondary_stale_answers) == stale0 + (rd ? 0 : 1));
        }
    }
    /* R3 review Nit: the glue of a stale sibling zone that is cut half way (the A of mail.sb.test. is in the Additional section, the AAAA does not fit) is stale data in the
     * answer, so EDE 3: the flag was set only when the whole glue was written.  A buffer length is found where exactly that happens (it has to exist) */
    {
        cfg.serve_stale = true;
        cfg.zv.set = 0;
        atomic_store(&ea.expire, 0);
        atomic_store(&ea.last_successful_transfer, 0);
        atomic_store(&eb.last_successful_transfer, time(NULL) - 1000);
        int cut_half = 0;
        for (size_t max_len = 120; max_len <= 400; max_len++) {
            req_t q;
            put_hdr(&q, 0x4592, 0x0000, 1, 0, 0, 1); put_question(&q, "pa.test.", 15, 1); put_opt(&q, 0, 0, 0, NULL, 0);
            compress_ctx_t comp;
            memset(&comp, 0, sizeof(comp));
            compress_ctx_init_packet(&comp);
            const rate_limit_config_t *rrl_out = NULL;
            zone_db_entry_t *matched = NULL;
            uint8_t res[4096];
            const uint64_t stale0 = atomic_load(&g_secondary_stale_answers);
            int n = process_dns_query_impl(q.b, q.n, res, max_len, "pa.test.", 15, "192.0.2.10", &comp, false, &rrl_out, &snap, &cfg, &matched);
            if (n < DNS_HEADER_SIZE) continue;
            gr_resp_t r;
            assert(gr_parse(res, (size_t)n, &r));
            const int glue = gr_count(&r, 3, 1) + gr_count(&r, 3, 28);
            if (r.rcode != 0) continue;
            /* stale data in the answer, whole or cut, is a stale answer (the count), whether the EDE 3 still has room in the OPT of so short a buffer or not; none: not */
            CHECK(&r, atomic_load(&g_secondary_stale_answers) == stale0 + (glue > 0 ? 1 : 0));
            if (glue > 0 && glue < 3) cut_half++;                   /* (mail A, mail AAAA and ns1 A are all of it) */
        }
        assert(cut_half > 0);
    }
    zone_arena_destroy(&arena_a);
    zone_arena_destroy(&arena_b);
    printf("  -> cross-zone expiry passed.\n");
}

/* R3 query-wire#2: the slip response of the RRL (dns_rrl_slip_response()) is the header, the question and the OPT with TC=1, whatever the answer was.  A relayed answer
 * (a forward or program zone) whose question section is malformed has no question to keep and no OPT that can be found: the old code gave get_question_end_offset()'s
 * "the whole message" to dns_truncate_keep_opt(), which cut nothing, so the whole relayed payload went out (no slip, stale bytes after the counts).  Now: the 12-octet header. */
static void test_rrl_slip_malformed_question(void) {
    printf("[TEST] RRL slip response: a malformed relayed question leaves the header only (no stale payload)...\n");
    uint8_t buf[512];
    req_t q;
    /* a label of 63 octets with 10 following, in a message that ends there: the question runs past the message; AN=1, AR=1 claim more */
    put_hdr(&q, 0x4592, 0x8180, 1, 1, 0, 1);
    q.b[q.n++] = 63; memset(q.b + q.n, 'a', 10); q.n += 10;
    memset(q.b + q.n, 0x55, 30); q.n += 30;                                   /* (what follows is not a record) */
    memcpy(buf, q.b, q.n);
    size_t n = dns_rrl_slip_response(buf, q.n, sizeof(buf));
    assert(n == DNS_HEADER_SIZE && (buf[2] & 0x02) && buf[0] == 0x45 && buf[1] == 0x92 && (buf[2] & 0x80));
    for (int i = 4; i < 12; i++) assert(buf[i] == 0);                         /* QD = AN = NS = AR = 0 */
    /* a question whose name ends in a compression pointer past the message */
    put_hdr(&q, 0x4592, 0x8180, 1, 1, 0, 0);
    q.b[q.n++] = 0xC0; q.b[q.n++] = 0xFF;                                      /* (the pointer is 2 octets, but QTYPE / QCLASS are missing) */
    memcpy(buf, q.b, q.n);
    n = dns_rrl_slip_response(buf, q.n, sizeof(buf));
    assert(n == DNS_HEADER_SIZE && (buf[2] & 0x02) && buf[4] == 0 && buf[5] == 0 && buf[6] == 0 && buf[7] == 0);
    /* a well-formed answer: the question and the OPT stay, the answer goes (as before) */
    put_hdr(&q, 0x4592, 0x8580, 1, 1, 0, 1);
    put_question(&q, "www.example.", 1, 1);
    const size_t qend = q.n;
    q.b[q.n++] = 0xC0; q.b[q.n++] = 0x0C; put16(&q, 1); put16(&q, 1); put32(&q, 60); put16(&q, 4);
    q.b[q.n++] = 192; q.b[q.n++] = 0; q.b[q.n++] = 2; q.b[q.n++] = 1;
    const size_t opt_off = q.n;
    put_opt(&q, 0, 0, 0, NULL, 0);
    const size_t opt_len = q.n - opt_off;
    memcpy(buf, q.b, q.n);
    n = dns_rrl_slip_response(buf, q.n, sizeof(buf));
    assert(n == qend + opt_len && (buf[2] & 0x02));
    assert(buf[4] == 0 && buf[5] == 1 && buf[6] == 0 && buf[7] == 0 && buf[10] == 0 && buf[11] == 1);   /* QD 1, AN 0, AR 1 */
    assert(memcmp(buf + qend, q.b + opt_off, opt_len) == 0);
    /* a client that sent a client cookie alone: BADCOOKIE (AA, AD and TC off) when the OPT has a server cookie, else TC=1; TC=1 also when all-per-second is the limit */
    for (int c = 0; c < 3; c++) {
        uint8_t o[4 + 24] = { 0, 10, 0, (uint8_t)(c == 1 ? 8 : 24) };
        put_hdr(&q, 0x4592, 0x85A0, 1, 0, 0, 1);
        put_question(&q, "www.example.", 1, 1);
        put_opt(&q, 0, 0, 0, o, 4 + o[3]);
        memcpy(buf, q.b, q.n);
        t_query_rrl_info.cookie = QE_RRL_COOKIE_CLIENT;
        t_query_rrl_info.slip_tc = c == 2;
        n = dns_rrl_slip_response(buf, q.n, sizeof(buf));
        assert(n == q.n);
        if (c == 0) assert((buf[2] & 0x06) == 0 && (buf[3] & 0x2F) == 7 && buf[qend + 5] == 1);
        else assert((buf[2] & 0x02) && (buf[3] & 0x0F) == 0 && buf[qend + 5] == 0);
    }
    t_query_rrl_info.cookie = QE_RRL_COOKIE_NONE;
    t_query_rrl_info.slip_tc = false;
    /* a response shorter than a header is returned as it is */
    assert(dns_rrl_slip_response(buf, 5, sizeof(buf)) == 5);
    printf("  -> RRL slip malformed question passed.\n");
}

static void test_response_header_and_error_builder(void) {
    printf("[TEST] Query engine: response header bits and error responses (R-05, R-06, R-12, R-13, R-18, R-27)...\n");
    gr_resp_t r;
    req_t q;
    gr_setup("example.", ZONE_TXT);
    g_gr.cfg.send_extended_errors = true;

    /* R-05: authoritative answer. RA/Z/AD/TC from the query are not copied, CD and RD are echoed, AA=1 */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 0, true, true);
    CHECK(&r, gr_count(&r, 1, 1) == 1);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);       /* CD=0 stays 0 */
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 0, true, true);

    /* R-06: REFUSED for a name outside every zone: AA=0, EDE 20, OPT kept */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "nosuch.invalid.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "nosuch.invalid.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 5, false, true);
    CHECK(&r, gr_ede(&r) == 20 && gr_count(&r, 3, 41) == 1);

    /* BADVERS (RFC 6891 §6.1.3): question kept, OPT with version 0, AA=0 */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 1, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 0, false, true);
    CHECK(&r, r.counts[2] == 1 && (gr_first(&r, 3, 41)->ttl >> 24) == 1);

    /* R-13: malformed ECS (SCOPE != 0) -> FORMERR *with* OPT, question kept, no ECS echoed */
    static const uint8_t bad_ecs[] = { 0, 8, 0, 7, 0, 1, 24, 16, 192, 0, 2 };
    g_gr.cfg.ecs_enable = true;
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, bad_ecs, sizeof(bad_ecs));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, r.counts[2] == 1 && gr_count(&r, 3, 41) == 1 && !gr_has_option(&r, 8));
    /* R-13 decision: with ecs-enable no the option is ignored and the query is answered */
    g_gr.cfg.ecs_enable = false;
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 0, true, true);
    CHECK(&r, gr_count(&r, 1, 1) == 1 && !gr_has_option(&r, 8));
    /* BADVERS is decided before the malformed option */
    g_gr.cfg.ecs_enable = true;
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 1, 0, bad_ecs, sizeof(bad_ecs));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && (gr_first(&r, 3, 41)->ttl >> 24) == 1);
    g_gr.cfg.ecs_enable = false;

    /* COOKIE with an invalid length (RFC 7873 §5.2.2) -> FORMERR with OPT (RFC 6891 §7) */
    static const uint8_t bad_cookie[] = { 0, 10, 0, 5, 1, 2, 3, 4, 5 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, bad_cookie, sizeof(bad_cookie));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1 && !gr_has_option(&r, 10));

    /* review low L4 dns_wire.c [2] (D15): an option that overruns the OPT RDATA (here: length 8, 2 octets left), or octets after the last one,
     * make the OPT unusable as in BIND (the OPT fromwire fails): FORMERR without OPT, the question echoed */
    static const uint8_t opt_overrun[] = { 0, 10, 0, 8, 1, 2 };
    static const uint8_t opt_stray[] = { 0, 3, 0, 0, 9, 9 };
    static const uint8_t *const bad_opt_rdata[2] = { opt_overrun, opt_stray };
    static const size_t bad_opt_len[2] = { sizeof(opt_overrun), sizeof(opt_stray) };
    for (int k = 0; k < 2; k++) {
        put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, bad_opt_rdata[k], bad_opt_len[k]);
        ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 1, false, true);
        CHECK(&r, r.counts[2] == 0 && r.len == DNS_HEADER_SIZE + 17);
    }
    /* review low L4 dns_wire.c [3] (D16, RFC 7828 3.2.1): edns-tcp-keepalive with an OPTION-LENGTH in a query is FORMERR with OPT (RFC 6891 7);
     * with length 0 the query is answered */
    static const uint8_t bad_keepalive[] = { 0, 11, 0, 2, 0, 50 };
    static const uint8_t good_keepalive[] = { 0, 11, 0, 0 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, bad_keepalive, sizeof(bad_keepalive));
    ask(&q, "www.example.", 1, "192.0.2.100", true, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1);
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, good_keepalive, sizeof(good_keepalive));
    ask(&q, "www.example.", 1, "192.0.2.100", true, &r);
    check_hdr(&r, &q, 0, true, true);

    /* OPT itself unusable (owner is not the root): FORMERR without OPT (RFC 6891 §6.1.1), the question echoed (§7: header and question, as BIND
     * answers a message whose question it could parse); "www.example." IN A is 17 octets */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1);
    put_name(&q, "x."); put16(&q, 41); put16(&q, 4096); put32(&q, 0); put16(&q, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, r.counts[2] == 0 && r.len == DNS_HEADER_SIZE + 17);
    /* two OPT records (RFC 6891 §6.1.1: FORMERR), on UDP and TCP: the same */
    for (int tcp = 0; tcp < 2; tcp++) {
        put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 2); put_question(&q, "www.example.", 1, 1);
        put_opt(&q, 0, 0, 0, NULL, 0); put_opt(&q, 0, 0, 0, NULL, 0);
        ask(&q, "www.example.", 1, "192.0.2.100", tcp != 0, &r);
        check_hdr(&r, &q, 1, false, true);
        CHECK(&r, r.counts[2] == 0 && r.len == DNS_HEADER_SIZE + 17);
    }

    /* Unknown opcode with an answer record in the request: NOTIMP, EDE 21, only question + OPT returned */
    put_hdr(&q, 0x4592, (uint16_t)((2 << 11) | HDR_FLAGS_ALL), 1, 1, 0, 1); put_question(&q, "www.example.", 1, 1);
    put_name(&q, "www.example."); put16(&q, 1); put16(&q, 1); put32(&q, 60); put16(&q, 4); put32(&q, 0xC0000201);
    put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 4, false, false);
    CHECK(&r, r.counts[0] == 0 && r.counts[2] == 1 && gr_ede(&r) == 21);

    /* QDCOUNT > 1 -> FORMERR: two types of one name (a good question section) keep the OPT; two names (a section that does not parse, BIND
     * answers before the OPT) have none */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 2, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_question(&q, "www.example.", 28, 1);
    put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1);
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 2, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_question(&q, "ns.example.", 1, 1);
    put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 0 && r.counts[2] == 0);

    /* RFC 9619 §4, RFC 7873 §5.4: a cookie-only QUERY (QDCOUNT=0) -> NOERROR without a question, with its client cookie
     * back and a server cookie (8 + 16 octets). */
    static const uint8_t cookie_only[] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 0, 0, 0, 1); put_opt(&q, 0, 0, 0, cookie_only, sizeof(cookie_only));
    ask(&q, "", 0, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 0, false, true);
    size_t q0_clen = 0;
    const uint8_t *q0_ck = gr_find_cookie(&r, &q0_clen, NULL);
    CHECK(&r, r.msg[4] == 0 && r.msg[5] == 0 && r.counts[0] == 0 && r.counts[1] == 0 && gr_count(&r, 3, 41) == 1);
    CHECK(&r, q0_ck != NULL && q0_clen == 24 && memcmp(q0_ck, cookie_only + 4, 8) == 0);
    /* QDCOUNT=0 without a COOKIE option -> FORMERR without a question (BIND 9.20): without OPT the 12-octet header only,
     * with OPT the OPT (RFC 6891 §7) and EDE 0; an option that is not COOKIE does not make it a cookie-only query */
    put_hdr(&q, 0x4592, 0x0100, 0, 0, 0, 0);
    ask(&q, "", 0, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, r.len == DNS_HEADER_SIZE);
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 0, 0, 0, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "", 0, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, r.counts[0] == 0 && r.counts[1] == 0 && gr_count(&r, 3, 41) == 1 && gr_ede(&r) == 0);
    static const uint8_t not_cookie[] = { 0xfd, 0xe9, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 0, 0, 0, 1); put_opt(&q, 0, 0, 0, not_cookie, sizeof(not_cookie));
    ask(&q, "", 0, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, r.counts[0] == 0 && gr_count(&r, 3, 41) == 1 && gr_ede(&r) == 0 && !gr_has_option(&r, 0xfde9));

    /* RFC 10029 §3.3: MQTYPE-Query with QDCOUNT=0 -> FORMERR, now with OPT (RFC 6891 §7) */
    g_gr.cfg.rfc10029_mqtype_enable = true;
    static const uint8_t mq[] = { 0, 20, 0, 2, 0, 28 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 0, 0, 0, 1); put_opt(&q, 0, 0, 0, mq, sizeof(mq));
    ask(&q, "", 0, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1 && !gr_has_option(&r, 20) && !gr_has_option(&r, 21));
    /* MQTYPE-Query that names a meta type: FORMERR with OPT, AA=0, question kept */
    static const uint8_t mq_meta[] = { 0, 20, 0, 2, 0, 252 };
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, mq_meta, sizeof(mq_meta));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1);
    /* F-56: BADVERS comes before the MQTYPE errors (RFC 6891 6.1.3: an option means what its EDNS version says; as the ECS and COOKIE checks) */
    static const uint8_t mq_resp[] = { 0, 21, 0, 2, 0, 28 };          /* an MQTYPE-Response option in a query */
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 1, 0, mq_resp, sizeof(mq_resp));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && (gr_first(&r, 3, 41)->ttl >> 24) == 1);
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, mq_resp, sizeof(mq_resp));
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 1, false, true);                                /* (version 0: the FORMERR of RFC 10029 3.3) */
    /* F-56: every QTx is checked, also past the limit (max-mqtypes, 4 by default) and past the 16 the parser keeps: an invalid one or a repeat is a
     * FORMERR (RFC 10029 3.3; the limit of section 4 only bounds what is answered) */
    {
        uint8_t mql[4 + 2 * 40];
        static const uint16_t data_types[] = { 28, 16, 15, 2, 6, 33, 99, 13, 17, 18, 21, 24, 25, 29, 35, 36, 37, 38, 39, 42 };
        static const uint16_t not_data[] = { 0, 200, 65535 };          /* RFC 6895 3.1: reserved, a Q/Meta number, reserved */
        for (int kase = 0; kase < 8; kase++) {
            size_t nq = (kase < 3 || kase > 4) ? 6 : 20;                /* 6: past the limit of 4; 20: past the 16 kept */
            mql[0] = 0; mql[1] = 20; mql[2] = 0; mql[3] = (uint8_t)(2 * nq);
            for (size_t i = 0; i < nq; i++) { mql[4 + 2 * i] = (uint8_t)(data_types[i] >> 8); mql[5 + 2 * i] = (uint8_t)data_types[i]; }
            uint8_t rc = 1;
            if (kase == 0 || kase == 3) rc = 0;                         /* all valid and distinct: answered (the first 4 QTx) */
            else if (kase == 1) mql[5 + 2 * 5] = 252;                   /* the 6th is AXFR */
            else if (kase == 2) mql[5 + 2 * 5] = 16;                    /* the 6th repeats the 2nd */
            else if (kase == 4) mql[5 + 2 * 19] = 1;                    /* the 20th repeats the QTYPE */
            else { mql[4 + 2 * 5] = (uint8_t)(not_data[kase - 5] >> 8); mql[5 + 2 * 5] = (uint8_t)not_data[kase - 5]; }   /* the 6th not data */
            put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, mql, 4 + 2 * nq);
            ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
            CHECK(&r, r.rcode == rc && gr_count(&r, 3, 41) == 1);
        }
        /* the MQTYPE checks come with the other checks of the message, before the cookie policy: an ANY over UDP without a valid server
         * cookie (RFC 8482 4.4: empty with TC=1) is a FORMERR when it carries an MQTYPE-Query option (ANY is not a data type, RFC 10029 3.3) */
        static const uint8_t mq_a[] = { 0, 20, 0, 2, 0, 1 };
        put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 255, 1); put_opt(&q, 0, 0, 0, mq_a, sizeof(mq_a));
        ask(&q, "www.example.", 255, "192.0.2.100", false, &r);
        CHECK(&r, r.rcode == 1 && !(r.msg[2] & 0x02) && gr_count(&r, 3, 41) == 1);
    }
    g_gr.cfg.rfc10029_mqtype_enable = false;

    /* RFC 5936 §4.2: AXFR over UDP from a client allow-transfer refuses (none here) -> REFUSED, AA=0, OPT kept, EDE 18 (the FORMERR comes after the ACL,
     * as in BIND's ns_xfr_start(): test_protocol_anomalies()) */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "example.", 252, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "example.", 252, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 5, false, true);
    CHECK(&r, gr_count(&r, 3, 41) == 1 && gr_ede(&r) == 18);

    /* Foreign class -> REFUSED, AA=0 */
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 4);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 5, false, true);

    /* R-18: expired secondary -> SERVFAIL + EDE 24 (RFC 8914 §4.25), AA=0; serve-stale answers with EDE 3 */
    atomic_store(&g_gr.entry.expire, 100);
    atomic_store(&g_gr.entry.last_successful_transfer, time(NULL) - 1000);
    g_gr.cfg.serve_stale = false;
    put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    check_hdr(&r, &q, 2, false, true);
    CHECK(&r, gr_ede(&r) == 24);
    g_gr.cfg.serve_stale = true;
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 0 && gr_count(&r, 1, 1) == 1 && gr_ede(&r) == 3);
    g_gr.cfg.serve_stale = false;
    atomic_store(&g_gr.entry.last_successful_transfer, 0);

    /* R-27 addendum: zone not loaded yet (empty arena) -> SERVFAIL + EDE 14 with AA=0 */
    {
        zone_arena_t empty;
        memset(&empty, 0, sizeof(empty));
        zone_arena_init(&empty);
        atomic_store_explicit(&g_gr.entry.rcu.active, &empty.ver, memory_order_release);
        ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 2, false, true);
        CHECK(&r, gr_ede(&r) == 14);
        atomic_store_explicit(&g_gr.entry.rcu.active, &g_gr.arena.ver, memory_order_release);
        zone_arena_destroy(&empty);
    }
    zone_arena_destroy(&g_gr.arena);

    /* NOTIFY (RFC 1996 §4.7): accepted -> QR AA, RD=0; refused -> AA=0 (R-06) */
    {
        server_config_t *cfg = notify_cfg("zone \"example.\" { type slave; file \"x\"; masters { 192.0.2.100; }; };");
        gr_setup("example.", ZONE_TXT);
        g_gr.cfg = *cfg;
        g_gr.cfg.send_extended_errors = true;
        g_gr.view.name = "__default__";
        put_hdr(&q, 0x4592, (uint16_t)(0x2000 | HDR_FLAGS_ALL), 1, 0, 0, 1); put_question(&q, "example.", 6, 1);
        put_opt(&q, 0, 0, 0, NULL, 0);
        ask(&q, "example.", 6, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 0, true, false);
        CHECK(&r, gr_count(&r, 3, 41) == 1);
        ask(&q, "example.", 6, "203.0.113.9", false, &r);
        check_hdr(&r, &q, 5, false, false);
        CHECK(&r, gr_ede(&r) == 18);
        free_server_config_fields(cfg); free(cfg);
        zone_arena_destroy(&g_gr.arena);
    }

    /* R-12: UPDATE to a forward zone -> NOTIMP; the update section is not returned; OPT + EDE 21 (a NOTIFY: NOTAUTH, below) */
    {
        server_config_t *cfg = notify_cfg("zone \"example.\" { type forward; forwarders { 192.0.2.53; }; };");
        gr_setup("example.", ZONE_TXT);
        g_gr.cfg = *cfg;
        g_gr.cfg.send_extended_errors = true;
        g_gr.view.name = "__default__";
        put_hdr(&q, 0x4592, (uint16_t)(0x2800 | HDR_FLAGS_ALL), 1, 0, 1, 1); put_question(&q, "example.", 6, 1);
        put_name(&q, "a.example."); put16(&q, 1); put16(&q, 1); put32(&q, 300); put16(&q, 4); put32(&q, 0xC0000205);
        put_opt(&q, 0, 0, 0, NULL, 0);
        ask(&q, "example.", 6, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 4, false, false);
        CHECK(&r, r.counts[1] == 0 && r.counts[2] == 1 && gr_ede(&r) == 21);
        /* 0.7: a NOTIFY to a forward zone is NOTAUTH without EDE, AA=0 (BIND 9.20: not a zone type that takes a NOTIFY) */
        put_hdr(&q, 0x4592, (uint16_t)(0x2000 | HDR_FLAGS_ALL), 1, 0, 0, 1); put_question(&q, "example.", 6, 1);
        put_opt(&q, 0, 0, 0, NULL, 0);
        ask(&q, "example.", 6, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 9, false, false);
        CHECK(&r, gr_count(&r, 3, 41) == 1 && gr_ede(&r) == -1);

        /* forward zone without a usable forwarder: synthetic SERVFAIL, AA=0, OPT added (RFC 6891 §6.1.1) */
        zone_config_t *zc = find_zone_config_in_view(&g_gr.cfg, "__default__", "example.");
        assert(zc);
        int saved = zext(zc)->forwarders_count;
        tzx(zc)->forwarders_count = 0;
        put_hdr(&q, 0x4592, HDR_FLAGS_ALL, 1, 0, 0, 1); put_question(&q, "www.example.", 1, 1); put_opt(&q, 0, 0, 0, NULL, 0);
        ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
        check_hdr(&r, &q, 2, false, true);
        CHECK(&r, gr_count(&r, 3, 41) == 1);
        tzx(zc)->forwarders_count = saved;
        free_server_config_fields(cfg); free(cfg);
        zone_arena_destroy(&g_gr.arena);
    }
    printf("  -> response header and error responses passed.\n");
}

/* UDP response limit = the client's EDNS size, also when it is exactly 512 and the caller's buffer is larger
 * (the async path passed 4096 and got up to 4096 bytes back). */
static void test_udp_limit_follows_edns_size(void) {
    printf("[TEST] Query engine: UDP response limit follows the EDNS UDP size (512 exactly)...\n");
    char zone[8192];
    size_t zl = (size_t)snprintf(zone, sizeof(zone), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 5 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n");
    for (int i = 0; i < 40; i++)
        zl += (size_t)snprintf(zone + zl, sizeof(zone) - zl, "big TXT \"record-%02d-padding-padding-padding\"\n", i);
    gr_setup("example.", zone);
    static uint8_t res[4096];
    for (int round = 0; round < 3; round++) {
        uint16_t udp = round == 0 ? 512 : (round == 1 ? 1232 : 400);   /* < 512 is treated as 512 */
        req_t q;
        put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 1); put_question(&q, "big.example.", 16, 1); put_opt_sz(&q, udp, NULL, 0);
        compress_ctx_t comp; memset(&comp, 0, sizeof(comp)); compress_ctx_init_packet(&comp);
        const rate_limit_config_t *rrl_out = NULL; zone_db_entry_t *matched = NULL;
        int n = process_dns_query_impl_cap(q.b, q.n, res, sizeof(res), sizeof(res), "big.example.", 16, "192.0.2.100",
                                           &comp, false, &rrl_out, &g_gr.snap, &g_gr.cfg, &matched);
        size_t limit = udp < 512 ? 512 : udp;
        if (n <= 0 || (size_t)n > limit || !(res[2] & 0x02)) {
            fprintf(stderr, "udp=%u: n=%d tc=%d\n", udp, n, (res[2] & 0x02) != 0);
            assert(0);
        }
    }
    zone_arena_destroy(&g_gr.arena);
    printf("  -> UDP limit passed.\n");
}

/* D1a phase 2 (design 9): zone "x" { in-view "v1"; } where x is a zone of the database of v1.  The directory of the sharing view has no element for it: the view lists the
 * name (its ivdb) and the lookup goes on in the directory of v1 of the same snapshot.  The lookup is the longest-suffix one over both, the case does not matter, a name that
 * is not in v1 (the zone left the database) falls through to the zone above, and the view that holds the zone is v1's. */
static void test_in_view_db_names(void) {
    printf("[TEST] Zone directory: names shared by in-view from the directory of another view (D1a phase 2)...\n");
    gr_setup("example.", ZONE_TXT);
    view_snapshot_t views[3];
    memset(views, 0, sizeof(views));
    views[0].name = "v2";
    views[0].match_clients = g_gr.acl;
    views[0].match_clients_count = 1;
    views[1] = g_gr.view;                                     /* v1: holds example. */
    views[1].name = "v1";
    views[2].name = "v3";
    views[2].match_clients = g_gr.acl;
    views[2].match_clients_count = 1;
    assert(view_ivdb_alloc(&views[0], 3));
    assert(view_ivdb_add(&views[0], "example.", &views[1]));
    assert(view_ivdb_add(&views[0], "ghost.example.", &views[1]));            /* (not a zone of v1 now) */
    assert(view_ivdb_add(&views[0], "EXAMPLE.", &views[1]));                   /* (written twice: the first stays) */
    assert(views[0].ivdb_n == 2);
    zdir_elem_t *e1 = zdir_find_suffix(&views[1], "www.example.");
    assert(e1 && zdir_entry(e1) == &g_gr.entry);
    assert(zdir_find_suffix(&views[0], "www.example.") == e1 && zdir_find_exact(&views[0], "Example.") == e1);
    assert(find_zone_in_view(&views[0], "a.b.example.") == &g_gr.entry && find_zone_for_query(&views[0], "www.example.", 1) == &g_gr.entry);
    assert(find_zone_in_view(&views[0], "x.ghost.example.") == &g_gr.entry);          /* ghost.example. is no zone of v1: the zone above answers */
    assert(zdir_find_exact(&views[0], "ghost.example.") == NULL);
    assert(find_zone_in_view(&views[0], "www.other.test.") == NULL && find_zone_in_view(&views[2], "www.example.") == NULL);
    assert(strcmp(zdir_holder_view(&views[0], e1), "v1") == 0 && strcmp(zdir_holder_view(&views[1], e1), "v1") == 0 && strcmp(zdir_holder_view(&views[2], e1), "v3") == 0);
    /* a name of the view's own directory wins and is the view's own */
    zone_db_entry_t *other[1] = { &g_gr.cat_entry };
    memset(&g_gr.cat_entry, 0, sizeof(g_gr.cat_entry));
    g_gr.cat_entry.domain = "sub.example.";
    atomic_store_explicit(&g_gr.cat_entry.rcu.active, &g_gr.arena.ver, memory_order_release);
    assert(view_set_entries(&views[0], other, 1));
    zdir_elem_t *own = zdir_find_suffix(&views[0], "www.sub.example.");
    assert(own && zdir_entry(own) == &g_gr.cat_entry && strcmp(zdir_holder_view(&views[0], own), "v2") == 0);
    assert(find_zone_in_view(&views[0], "www.example.") == &g_gr.entry);
    /* many names: the table grows to its size */
    view_snapshot_t big;
    memset(&big, 0, sizeof(big));
    assert(view_ivdb_alloc(&big, 301));
    char nm[64];
    for (int i = 0; i < 300; i++) {
        snprintf(nm, sizeof(nm), "n%03d.example.", i);
        assert(view_ivdb_add(&big, nm, &views[1]));
    }
    assert(view_ivdb_add(&big, "example.", &views[1]));
    assert(big.ivdb_n == 301);
    assert(find_zone_in_view(&big, "www.n123.example.") == &g_gr.entry);          /* (n123.example. is not in v1: the zone above answers) */
    assert(zdir_find_exact(&big, "n123.example.") == NULL && zdir_find_exact(&big, "example.") == e1);
    view_ivdb_free(&big);
    /* a query through the sharing view is answered from v1's zone; one through a view that does not name it is REFUSED */
    g_gr.snap.views = views;
    g_gr.snap.view_count = 3;
    req_t q;
    gr_resp_t r;
    put_hdr(&q, 0x4592, 0x0100, 1, 0, 0, 0); put_question(&q, "www.example.", 1, 1);
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);                         /* (the first view whose match-clients matches is v2) */
    CHECK(&r, r.rcode == 0 && r.aa && gr_count(&r, 1, 1) == 1);
    views[0].name = "v2";
    view_ivdb_free(&views[0]);                                                      /* v2 shares nothing now: its own directory has sub.example. only */
    ask(&q, "www.example.", 1, "192.0.2.100", false, &r);
    CHECK(&r, r.rcode == 5);
    view_clear_dir(&views[0]);
    g_gr.snap.views = &g_gr.view;
    g_gr.snap.view_count = 1;
    zone_arena_destroy(&g_gr.arena);
    printf("  -> shared names passed.\n");
}

int main(void) {
    printf("=== Starting Query Engine Protocol Tests ===\n");
    test_protocol_anomalies();
    test_in_view_db_names();
    test_expired_secondary_zone();
    test_notify_authorization();
    test_transport_question_and_no_tsig();
    test_notify_catalog_member();
    test_notify_server_stmt_key();
    test_signed_query();
    test_rfc8482_minimal_any_synthesis();
    test_any_udp_tc_and_rrsig_formerr();
    test_minimal_any_styles();
    test_sibling_zone_additional_glue_and_limits();
    test_cross_zone_expired_secondary();
    test_rrl_slip_malformed_question();
    test_eff_ttl_resolution_and_clamp();
    test_response_header_and_error_builder();
    test_udp_limit_follows_edns_size();
    printf("=== All Query Engine Protocol Tests PASSED ===\n");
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
