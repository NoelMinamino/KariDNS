#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
#include <time.h>
#include <limits.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "dns_zone_parser.h"
#include "dns_snapshot_rcu.h"
#include "dns_server_internal.h"
#include "dns_utils.h"

// Mock globals for test harness linkage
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

// Helper to build a test snapshot: the entries of the given zones (a NULL name is a zone that could not be allocated: no entry), listed
// in the zone directory of the one view the way the production code lists them
static zone_db_snapshot_t *build_test_snapshot(const char **domains, size_t count, bool simulate_malloc_fail) {
    (void)simulate_malloc_fail;
    zone_db_snapshot_t *snap = calloc(1, sizeof(zone_db_snapshot_t));
    if (!snap) return NULL;
    snap->view_count = 1;
    snap->views = calloc(1, sizeof(view_snapshot_t));
    if (!snap->views) {
        free(snap);
        return NULL;
    }

    view_snapshot_t *vs = &snap->views[0];
    vs->name = strdup("default");
    zone_db_entry_t **entries = calloc(count > 0 ? count : 1, sizeof(zone_db_entry_t *));
    for (size_t i = 0; i < count; i++) {
        // a NULL domain is a hole in the list (a failed allocation in regular zone loading)
        entries[i] = domains[i] != NULL ? create_new_zone_entry(domains[i], "default") : NULL;
    }
    assert(view_set_entries(vs, entries, count));   // (the elements borrow the entries; free_test_snapshot() frees them)
    free(entries);
    return snap;
}

static void free_test_snapshot(zone_db_snapshot_t *snap) {
    if (!snap) return;
    for (size_t v = 0; v < snap->view_count; v++) {
        zdir_iter_t it;
        zdir_iter_init(&it, &snap->views[v]);
        for (zdir_elem_t *el; (el = zdir_iter_next(&it));) free_zone_db_entry(zdir_entry(el));
        view_clear_dir(&snap->views[v]);
        free(snap->views[v].name);
    }
    free(snap->views);
    free(snap);
}

/* FNV-1a (32 bit) with ASCII case folding, as the zone hash tables use it; the "other root form" is the hash of the same name with the
 * final dot added or removed (a lookup by the name with or without it finds the same bucket); an escaped final dot is part of the label */
static void test_fnv1a_root_forms(void) {
    printf("--- FNV-1a hash helpers: case folding, continuing a hash, the other root form ---\n");
    /* published FNV-1a 32-bit test vectors (Fowler, Noll, Vo): "a" and "foobar" */
    assert(calc_fnv1a_str("a") == 0xe40c292cu);
    assert(calc_fnv1a_str("foobar") == 0xbf9cf968u);
    assert(calc_fnv1a_str("FooBar") == calc_fnv1a_str("foobar"));                    /* ASCII case is folded */
    assert(calc_fnv1a_strn("foobar-and-more", 6) == calc_fnv1a_str("foobar"));
    assert(calc_fnv1a_continue(calc_fnv1a_str("foo"), "bar") == calc_fnv1a_str("foobar"));
    assert(calc_fnv1a_continue(calc_fnv1a_str("FOO"), "BAR") == calc_fnv1a_str("foobar"));
    assert(calc_fnv1a_continue(calc_fnv1a_str("foo"), "") == calc_fnv1a_str("foo"));

    assert(calc_fnv1a_other_root_form("example.com.") == calc_fnv1a_str("example.com"));       /* with the dot: the form without it */
    assert(calc_fnv1a_other_root_form("example.com") == calc_fnv1a_str("example.com."));       /* without: the form with it */
    assert(calc_fnv1a_other_root_form("Example.COM.") == calc_fnv1a_str("example.com"));
    assert(calc_fnv1a_other_root_form("a\\.") == calc_fnv1a_str("a\\.."));                      /* "a\." : the dot belongs to the label */
    assert(calc_fnv1a_other_root_form("example.com") != calc_fnv1a_other_root_form("example.org"));
    {   /* zone_arena_slot(): one chain for the spellings of a name, with and without the root dot */
        int tab[1024];
        const zone_arena_t a = { .hash_table = tab, .hash_size = 1024 };
        assert(zone_arena_slot(&a, "Example.COM.") == zone_arena_slot(&a, "example.com") && zone_arena_slot(&a, "a\\..") == zone_arena_slot(&a, "A\\."));
        for (int i = 0; i < 100; i++) {
            char n[32];
            snprintf(n, sizeof(n), "n%d.example.", i);
            assert(zone_arena_slot(&a, n) >= tab && zone_arena_slot(&a, n) < tab + 1024);
        }
    }
    printf("  -> FNV-1a helpers passed.\n");
}

int main(void) {
    printf("--- Running Hash Table & Suffix Lookup Tests (Production Snapshot Linkage) ---\n");
    test_fnv1a_root_forms();
    
    const char *domains[] = {
        "example.com.",
        "sub.example.com.",
        "deep.sub.example.com.",
        "test.example.",
        "zone0.example.",
        "zone145.example.", 
        ".", // root zone
        "MiXedCase.ExAmple.",
        "another.test.",
        "dots.example.com...", // multiple trailing dots
        "nodots.example"       // no trailing dot
    };
    size_t count = sizeof(domains) / sizeof(domains[0]);
    
    // 1. Normal functioning and exact match lookup
    zone_db_snapshot_t *snap = build_test_snapshot(domains, count, false);
    assert(snap != NULL);
    
    zone_db_entry_t *entry1 = snapshot_get_zone(snap, "example.com.");
    assert(entry1 != NULL && strcmp(entry1->domain, "example.com.") == 0);
    
    // 2. Mixed case lookup (case insensitivity)
    zone_db_entry_t *entry2 = snapshot_get_zone(snap, "mIxEdCaSe.eXaMpLe.");
    assert(entry2 != NULL && strcmp(entry2->domain, "MiXedCase.ExAmple.") == 0);
    
    // 3. Root zone lookup
    zone_db_entry_t *entry3 = snapshot_get_zone(snap, ".");
    assert(entry3 != NULL && strcmp(entry3->domain, ".") == 0);
    
    // 4. Missing zone lookup
    zone_db_entry_t *entry4 = snapshot_get_zone(snap, "doesnotexist.example.");
    assert(entry4 == NULL);
    
    // 5. find_zone_in_view tests:
    view_snapshot_t *vs = &snap->views[0];

    // 5.1 Exact match (with and without dot)
    zone_db_entry_t *fz1 = find_zone_in_view(vs, "example.com.");
    assert(fz1 != NULL && strcmp(fz1->domain, "example.com.") == 0);
    zone_db_entry_t *fz1_nodot = find_zone_in_view(vs, "example.com");
    assert(fz1_nodot != NULL && strcmp(fz1_nodot->domain, "example.com.") == 0);

    // 5.2 Longest match (Parent vs Child zones)
    // www.example.com. -> should match example.com.
    zone_db_entry_t *fz_parent = find_zone_in_view(vs, "www.example.com.");
    assert(fz_parent != NULL && strcmp(fz_parent->domain, "example.com.") == 0);
    // www.sub.example.com. -> should match sub.example.com., NOT example.com.
    zone_db_entry_t *fz_child = find_zone_in_view(vs, "www.sub.example.com.");
    assert(fz_child != NULL && strcmp(fz_child->domain, "sub.example.com.") == 0);
    // a.b.deep.sub.example.com. -> should match deep.sub.example.com.
    zone_db_entry_t *fz_deep = find_zone_in_view(vs, "a.b.deep.sub.example.com.");
    assert(fz_deep != NULL && strcmp(fz_deep->domain, "deep.sub.example.com.") == 0);

    // 5.3 Mixed case query
    zone_db_entry_t *fz_case = find_zone_in_view(vs, "WwW.SuB.eXaMpLe.CoM.");
    assert(fz_case != NULL && strcmp(fz_case->domain, "sub.example.com.") == 0);

    // 5.4 Multiple trailing dots on query
    zone_db_entry_t *fz_multidot_q = find_zone_in_view(vs, "www.example.com...");
    assert(fz_multidot_q != NULL && strcmp(fz_multidot_q->domain, "example.com.") == 0);

    // 5.5 Multiple trailing dots on zone domain
    zone_db_entry_t *fz_multidot_z = find_zone_in_view(vs, "host.dots.example.com.");
    assert(fz_multidot_z != NULL && strcmp(fz_multidot_z->domain, "dots.example.com...") == 0);

    // 5.6 Zone domain with no trailing dot in config (canonicalized with trailing dot)
    zone_db_entry_t *fz_nodot_z = find_zone_in_view(vs, "host.nodots.example.");
    assert(fz_nodot_z != NULL && strcmp(fz_nodot_z->domain, "nodots.example.") == 0);

    // 5.7 Root zone fallback for unmatched domain
    zone_db_entry_t *fz_root = find_zone_in_view(vs, "unrelated.domain.invalid.");
    assert(fz_root != NULL && strcmp(fz_root->domain, ".") == 0);

    // 5.8 Root zone query itself
    zone_db_entry_t *fz_root_self = find_zone_in_view(vs, ".");
    assert(fz_root_self != NULL && strcmp(fz_root_self->domain, ".") == 0);
    zone_db_entry_t *fz_root_empty = find_zone_in_view(vs, "");
    assert(fz_root_empty != NULL && strcmp(fz_root_empty->domain, ".") == 0);

    // 5.9 O-08: an escaped dot is part of a label, not a label boundary. "a\.example.com." is the
    //     label "a.example" under "com." (no such zone here -> root), and "x.a\.test.example." is not
    //     below "test.example.".
    for (int pass = 0; pass < 1; pass++) {
        zone_db_entry_t *e1 = find_zone_in_view(vs, "a\\.example.com.");
        assert(e1 != NULL && strcmp(e1->domain, ".") == 0);
        zone_db_entry_t *e2 = find_zone_in_view(vs, "x.a\\.test.example.");
        assert(e2 != NULL && strcmp(e2->domain, ".") == 0);
        zone_db_entry_t *e3 = find_zone_in_view(vs, "a\\.b.example.com.");   // label "a.b" under example.com.
        assert(e3 != NULL && strcmp(e3->domain, "example.com.") == 0);
        zone_db_entry_t *e4 = find_zone_in_view(vs, "sp\\032ace.www.sub.example.com.");
        assert(e4 != NULL && strcmp(e4->domain, "sub.example.com.") == 0);
    }

    free_test_snapshot(snap);
    
    // 6. View WITHOUT root zone -> fallback returns NULL
    const char *no_root_domains[] = {
        "example.com.",
        "test.example."
    };
    zone_db_snapshot_t *snap_no_root = build_test_snapshot(no_root_domains, 2, false);
    assert(snap_no_root != NULL);
    assert(find_zone_in_view(&snap_no_root->views[0], "unrelated.invalid.") == NULL);
    assert(find_zone_in_view(&snap_no_root->views[0], ".") == NULL);
    free_test_snapshot(snap_no_root);

    // 7. Zero zones view
    zone_db_snapshot_t *snap_zero = build_test_snapshot(NULL, 0, false);
    assert(snap_zero != NULL);
    assert(snapshot_get_zone(snap_zero, "anything.") == NULL);
    assert(find_zone_in_view(&snap_zero->views[0], "anything.") == NULL);
    free_test_snapshot(snap_zero);
    
    // 8. Teeth-missing (歯抜け) snapshot with NULL entries
    const char *teeth_missing_domains[] = {
        "example.com.",
        NULL, // Simulated failed allocation in regular zone loading
        "sub.example.com.",
        NULL,
        "test.example."
    };
    zone_db_snapshot_t *snap_teeth = build_test_snapshot(teeth_missing_domains, 5, false);
    assert(snap_teeth != NULL);
    // Exact lookups
    assert(snapshot_get_zone(snap_teeth, "example.com.") != NULL);
    assert(snapshot_get_zone(snap_teeth, "test.example.") != NULL);
    // Suffix lookups
    zone_db_entry_t *fzt1 = find_zone_in_view(&snap_teeth->views[0], "www.example.com.");
    assert(fzt1 != NULL && strcmp(fzt1->domain, "example.com.") == 0);
    zone_db_entry_t *fzt2 = find_zone_in_view(&snap_teeth->views[0], "www.sub.example.com.");
    assert(fzt2 != NULL && strcmp(fzt2->domain, "sub.example.com.") == 0);
    assert(find_zone_in_view(&snap_teeth->views[0], "notfound.invalid.") == NULL);
    free_test_snapshot(snap_teeth);

    printf("PASS: All Hash Table & Suffix Lookup Tests Completed Successfully!\n");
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
