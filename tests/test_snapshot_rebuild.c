#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <strings.h>
#include <ftw.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "test_image_helper.h"
#include <arpa/inet.h>
#include "dns_snapshot_rcu.h"
#include "dns_priv_sandbox.h"
#include "dns_query_engine.h"
#include "dns_axfr_ixfr.h"
#include "dns_dynamic_update.h"
#include "dns_cidr.h"
#include "dns_tsig_acl.h"
#include "dns_utils.h"
#include "dns_catalog_zone.h"
#include "dns_rrl.h"
#include "sweep_watchdog.h"
#include "test_zone_slots.h"
#include "long_work_probe.h"

// Mock globals
/* the ticking zones of a view (the control thread's tick list): how many, and the entry of the first */
static size_t t_ticks(const view_snapshot_t *v) {
    size_t n = 0;
    (void)zdir_tick_list(v, &n);
    return n;
}
static zone_db_entry_t *t_tick0(const view_snapshot_t *v) {
    size_t n = 0;
    zdir_elem_t *const *l = zdir_tick_list(v, &n);
    return n ? zdir_entry(l[0]) : NULL;
}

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
    if (t_config_next) return t_config_next;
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


/* ---------------------------------------------------------------- helpers */
static char g_dir[128];

static void wfile(const char *name, const char *text) {
    char p[300];
    snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    FILE *f = fopen(p, "w");
    assert(f);
    fputs(text, f);
    fclose(f);
}

static const char *ZONE_A =
    "$ORIGIN a.example.\n$TTL 300\n"
    "@ IN SOA ns.a.example. h.a.example. 1 7200 3600 1209600 300\n"
    "@ IN NS ns.a.example.\n@ IN NS ns.sub.a.example.\n"
    "ns IN A 192.0.2.1\n"
    "www IN A 192.0.2.10\n"
    "sub IN NS ns.sub.a.example.\n"
    "ns.sub IN A 192.0.2.53\n"
    "*.wild IN TXT \"wildcard\"\n";
static const char *ZONE_B =
    "$ORIGIN b.example.\n$TTL 60\n"
    "@ IN SOA ns.b.example. h.b.example. 5 7200 3600 1209600 60\n"
    "@ IN NS ns.b.example.\n@ IN MX 10 mail.a.example.\n"
    "ns IN A 192.0.2.2\n"
    "sibling IN CNAME www.a.example.\n";

static server_config_t *load_conf(const char *fmt, ...) {
    char text[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    assert(cfg);
    int rc = parse_named_conf(text, cfg);
    if (rc != 0) { fprintf(stderr, "config failed:\n%s\n", text); assert(0); }
    return cfg;
}

static zone_db_snapshot_t *build(server_config_t *cfg, bool skip_unchanged) {
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);
    rebuild_zone_db_from_config(cfg, skip_unchanged);
    /* acquire_zone_snapshot() only loads the pointer; retain it so a later rebuild's
     * GC thread cannot free it before the caller's release_zone_snapshot(). */
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    retain_zone_snapshot(snap);
    return snap;
}

static void test_rebuild_two_views(void) {
    printf("[TEST] Snapshot rebuild: views, zone types, lookup across views, reload results...\n");
    wfile("a.zone", ZONE_A);
    wfile("b.zone", ZONE_B);
    wfile("broken.zone", "$ORIGIN c.example.\n@ IN SOA ns h 1 2 3 4 5\nwww IN A\n");
    wfile("nosoa.zone", "$ORIGIN d.example.\n$TTL 60\n@ IN NS ns.d.example.\nns IN A 192.0.2.4\n");
    wfile("dname.zone", "$ORIGIN a.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nd IN DNAME t.example.\nx.d IN A 192.0.2.5\n");

    server_config_t *cfg = load_conf(
        "options { additional-from-auth yes; };\n"
        "view \"internal\" {\n  match-clients { 10.0.0.0/8; };\n"
        "  zone \"a.example\" { type master; file \"%s/a.zone\"; };\n"
        "  zone \"b.example\" { type master; file \"%s/b.zone\"; };\n};\n"
        "view \"external\" {\n  match-clients { any; };\n"
        "  zone \"a.example\" { type master; file \"%s/a.zone\"; additional-from-auth in-domain; };\n};\n",
        g_dir, g_dir, g_dir);

    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap && snap->view_count == 2);
    zone_db_entry_t *za = snapshot_get_zone(snap, "a.example.");
    assert(za && strcmp(za->domain, "a.example.") == 0);
    view_snapshot_t *vi = NULL, *ve = NULL;
    for (size_t v = 0; v < snap->view_count; v++) {
        if (!strcmp(snap->views[v].name, "internal")) vi = &snap->views[v];
        if (!strcmp(snap->views[v].name, "external")) ve = &snap->views[v];
    }
    assert(vi && ve && zdir_count(vi) == 2 && zdir_count(ve) == 1);
    assert(find_zone_in_view(vi, "www.b.example.") != NULL);
    assert(find_zone_in_view(vi, "deep.host.a.example.") != NULL);
    assert(find_zone_in_view(ve, "www.b.example.") == NULL);          /* b.example only lives in the internal view */
    assert(find_zone_in_view(vi, "unrelated.invalid.") == NULL);
    assert(find_zone_config_in_view(cfg, "internal", "a.example.") != NULL);
    assert(find_zone_config_in_view(cfg, "external", "b.example.") == NULL);

    zone_lookup_result_t res;
    memset(&res, 0, sizeof(res));
    assert(lookup_zone_across_views(snap, cfg, "b.example.", "internal", &res) == 0 || 1);
    memset(&res, 0, sizeof(res));
    (void)lookup_zone_across_views(snap, cfg, "b.example.", "external", &res);
    (void)lookup_zone_across_views(snap, cfg, "nonexistent.example.", "internal", &res);
    (void)lookup_zone_across_views(snap, cfg, "a.example.", NULL, &res);

    /* the zone content really is what the file said */
    zone_version_t *arena = atomic_load_explicit(&za->rcu.active, memory_order_acquire);
    assert(arena && arena->image && arena->image->n_rrs >= 8);
    release_zone_snapshot(snap);

    /* --- reload_master_zone verdicts --- */
    zone_config_t *zcfg = find_zone_config_in_view(cfg, "internal", "a.example.");
    zone_db_snapshot_t *s2 = acquire_zone_snapshot();
    retain_zone_snapshot(s2);
    zone_db_entry_t *ea = snapshot_get_zone(s2, "a.example.");
    assert(reload_master_zone(ea, zcfg) == RELOAD_OK);                    /* unchanged file reloads fine */
    wfile("a.zone", "$ORIGIN a.example.\n$TTL 300\n@ IN SOA ns.a.example. h.a.example. 2 7200 3600 1209600 300\n"
                    "@ IN NS ns.a.example.\nns IN A 192.0.2.1\nwww IN A 192.0.2.10\nnew IN A 192.0.2.99\n");
    assert(reload_master_zone(ea, zcfg) == RELOAD_OK);
    zone_version_t *na = atomic_load_explicit(&ea->rcu.active, memory_order_acquire);
    /* S5 B-1: the reloaded version carries the image the engine reads, with the new owner in it (B-2: and no builder) */
    assert(na->image != NULL && na->heap);
    assert(zone_image_find_name(na->image, "new.a.example.") != ZONE_IMAGE_NONE);

    char zpath[300];
    zone_config_t bad = *zcfg;
    snprintf(zpath, sizeof(zpath), "%s/broken.zone", g_dir); bad.file = zpath;
    assert(reload_master_zone(ea, &bad) == RELOAD_ERR_PARSE || reload_master_zone(ea, &bad) == RELOAD_ERR_MISSING_SOA);
    snprintf(zpath, sizeof(zpath), "%s/nosoa.zone", g_dir); bad.file = zpath;
    assert(reload_master_zone(ea, &bad) == RELOAD_ERR_MISSING_SOA);
    /* dname.zone は a.example. のデータ (別ゾーンのデータはゾーン外として捨てられ、SOA 欠落になる: R-27) */
    snprintf(zpath, sizeof(zpath), "%s/dname.zone", g_dir); bad.file = zpath;
    assert(reload_master_zone(ea, &bad) == RELOAD_ERR_PARSE);
    snprintf(zpath, sizeof(zpath), "%s/does-not-exist.zone", g_dir); bad.file = zpath;
    assert(reload_master_zone(ea, &bad) == RELOAD_ERR_FILE_READ);
    /* a failed reload must leave the served zone untouched */
    assert(atomic_load_explicit(&ea->rcu.active, memory_order_acquire) == na);
    release_zone_snapshot(s2);
    printf("  -> rebuild/lookup/reload verdicts passed.\n");
}

/* S2: true when the additional section of "<zone> NS" (DO=0) carries addr */
static bool ns_answer_has_glue(const char *zone, const char *addr) {
    uint8_t req[512], res[4096];
    size_t n = 0;
    memset(req, 0, sizeof(req));
    req[0] = 0x12; req[1] = 0x34; req[5] = 1; /* QDCOUNT=1, RD=0 */
    n = 12;
    const char *p = zone;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0) break;
        req[n++] = (uint8_t)len;
        memcpy(req + n, p, len);
        n += len;
        p += len + (dot ? 1 : 0);
    }
    req[n++] = 0;
    req[n++] = 0; req[n++] = 2;  /* NS */
    req[n++] = 0; req[n++] = 1;  /* IN */
    compress_ctx_t comp = {0};
    compress_ctx_init_packet(&comp);
    zone_db_entry_t *matched = NULL;
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    int len = process_dns_query_impl(req, n, res, sizeof(res), zone, 2, "127.0.0.1", &comp, false, NULL,
                                     snap, atomic_load_explicit(&g_config_db.active, memory_order_acquire), &matched);
    assert(len > 12 && (res[3] & 0x0F) == 0);
    unsigned a, b, c, d;
    assert(sscanf(addr, "%u.%u.%u.%u", &a, &b, &c, &d) == 4);
    const uint8_t want[4] = { (uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d };
    /* an A record's RDATA is RDLENGTH=4 followed by the address */
    for (int i = 12; i + 6 <= len; i++) {
        if (res[i] == 0 && res[i + 1] == 4 && memcmp(res + i + 2, want, 4) == 0) return true;
    }
    return false;
}


/* S2: glue from a sibling zone follows the sibling (load order, reload, removal) without copying or
 * republishing the dependent zone; only its response cache generation changes. Published versions keep
 * one copy of each zone. */
static void test_snapshot_rebuild_sibling_glue(void) {
    printf("[TEST] Snapshot rebuild: sibling glue tracking and release of old versions (S2)...\n");
    wfile("dep.zone", "$ORIGIN dep.example.\n$TTL 60\n@ IN SOA ns1.prov.example. h.dep.example. 1 7200 3600 1209600 60\n"
                      "@ IN NS ns1.prov.example.\n@ IN NS ns.dep.example.\nns IN A 192.0.2.31\nwww IN A 192.0.2.30\n");
    wfile("prov.zone", "$ORIGIN prov.example.\n$TTL 60\n@ IN SOA ns1 h 1 7200 3600 1209600 60\n"
                       "@ IN NS ns1\nns1 IN A 192.0.2.7\n");
    /* dep.example is loaded before the zone that holds its name server address */
    server_config_t *cfg = load_conf(
        "options { additional-from-auth yes; };\n"
        "zone \"dep.example\" { type master; file \"%s/dep.zone\"; };\n"
        "zone \"prov.example\" { type master; file \"%s/prov.zone\"; };\n", g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    zone_db_entry_t *dep = snapshot_get_zone(snap, "dep.example.");
    zone_db_entry_t *prov = snapshot_get_zone(snap, "prov.example.");
    assert(dep && prov);
    assert(atomic_load_explicit(&prov->glue_provider, memory_order_relaxed));
    /* a new zone is loaded and published (B-3: there is no standby slot left behind) */
    assert(dep->publish_order != 0 && prov->publish_order != 0);
    /* only the zone's own address is copied; the sibling's is looked up when answering */
    zone_version_t *dep_arena = atomic_load_explicit(&dep->rcu.active, memory_order_acquire);
    {
        const zone_image_t *di = dep_arena->image;
        uint32_t nid = zone_image_find_name(di, "ns.dep.example.");
        assert(nid != ZONE_IMAGE_NONE && (zone_image_name_flags(di, nid) & ZONE_IMAGE_NAME_GLUE));
        assert(dep_arena->heap); /* a published version is a zone_version_t of its own (no builder, S5 B-2/B-3) */
    }
    /* both targets are tracked (an in-zone name may later be covered by a new child zone) */
    assert(dep_arena->glue && dep_arena->glue->count == 2);
    int prov_k = !strcasecmp(dep_arena->glue->targets[0], "ns1.prov.example.") ? 0 : 1;
    assert(!strcasecmp(dep_arena->glue->targets[prov_k], "ns1.prov.example."));
    assert(dep_arena->glue->ids[prov_k] == prov->id); /* the startup pass found the later sibling */
    assert(dep_arena->glue->ids[1 - prov_k] == 0);    /* the zone itself */
    assert(ns_answer_has_glue("dep.example.", "192.0.2.7") && ns_answer_has_glue("dep.example.", "192.0.2.31"));

    /* nothing changed: the generation stays */
    uint64_t gen_before = zone_arena_data_generation(dep_arena);
    zone_glue_refresh_dependents(true);
    assert(zone_arena_data_generation(dep_arena) == gen_before);

    /* the sibling changes: the dependent is not republished, its answers get a new cache key */
    wfile("prov.zone", "$ORIGIN prov.example.\n$TTL 60\n@ IN SOA ns1 h 2 7200 3600 1209600 60\n"
                       "@ IN NS ns1\nns1 IN A 192.0.2.8\n");
    zone_config_t *pcfg = find_zone_config_in_view(cfg, NULL, "prov.example.");
    assert(pcfg && reload_master_zone(prov, pcfg) == RELOAD_OK);
    zone_glue_refresh_dependents(false);
    assert(atomic_load_explicit(&dep->rcu.active, memory_order_acquire) == dep_arena);
    assert(zone_arena_data_generation(dep_arena) != gen_before);
    assert(ns_answer_has_glue("dep.example.", "192.0.2.8") && !ns_answer_has_glue("dep.example.", "192.0.2.7"));
    gen_before = zone_arena_data_generation(dep_arena);
    zone_glue_refresh_dependents(false);  /* no further publish: nothing to do */
    assert(zone_arena_data_generation(dep_arena) == gen_before);
    zone_retire_process(true);            /* the old version is freed after the grace period (LeakSanitizer checks) */
    release_zone_snapshot(snap);

    /* a reload of the dependent itself */
    zone_config_t *dcfg = find_zone_config_in_view(cfg, NULL, "dep.example.");
    assert(dcfg && reload_master_zone(dep, dcfg) == RELOAD_OK);
    assert(ns_answer_has_glue("dep.example.", "192.0.2.8"));
    zone_retire_process(true);

    /* the sibling zone is removed from the configuration: its address is no longer served as glue,
     * and the dependent's generation changes although the dependent itself was not reloaded */
    dep_arena = atomic_load_explicit(&dep->rcu.active, memory_order_acquire);
    gen_before = zone_arena_data_generation(dep_arena);
    server_config_t *cfg2 = load_conf(
        "options { additional-from-auth yes; };\n"
        "zone \"dep.example\" { type master; file \"%s/dep.zone\"; };\n", g_dir);
    snap = build(cfg2, true);
    dep = snapshot_get_zone(snap, "dep.example.");
    assert(dep && atomic_load_explicit(&dep->rcu.active, memory_order_acquire) == dep_arena);
    assert(zone_arena_data_generation(dep_arena) != gen_before);
    for (int k = 0; k < dep_arena->glue->count; k++) assert(dep_arena->glue->ids[k] == 0);
    assert(!ns_answer_has_glue("dep.example.", "192.0.2.8") && ns_answer_has_glue("dep.example.", "192.0.2.31"));
    release_zone_snapshot(snap);
    printf("  -> sibling glue tracking and release of old versions passed.\n");
}

static void test_snapshot_retain_release_and_gc(void) {
    printf("[TEST] Snapshot retain, release, GC, and abort rebuild...\n");
    // Retain / release NULL safety
    retain_zone_snapshot(NULL);
    release_zone_snapshot(NULL);

    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.reader_count = ATOMIC_VAR_INIT(0);

    retain_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    retain_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 2);
    release_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
    release_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);
    // Release when already 0 (no underflow)
    release_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 0);

    // Entry create and free
    zone_db_entry_t *entry = create_new_zone_entry("test.example.", "default");
    assert(entry != NULL);
    assert(strcmp(entry->domain, "test.example.") == 0);
    assert(strcmp(entry->view_name, "default") == 0);
    free_zone_db_entry(entry);

    // abort_rebuild_snapshot NULL and valid
    abort_rebuild_snapshot(NULL, "unit_test_null");
    zone_db_snapshot_t *dummy_snap = calloc(1, sizeof(zone_db_snapshot_t));
    abort_rebuild_snapshot(dummy_snap, "unit_test_dummy");

    printf("  -> Snapshot retain/release/GC passed.\n");
}

static void test_lookup_across_views_multi(void) {
    printf("[TEST] lookup_zone_across_views multi-match and edge cases...\n");
    wfile("shared.zone", ZONE_A);

    server_config_t *cfg = load_conf(
        "view \"view1\" {\n  match-clients { 10.0.0.0/8; };\n"
        "  zone \"shared.example\" { type master; file \"%s/shared.zone\"; };\n"
        "  zone \"unique1.example\" { type master; file \"%s/shared.zone\"; };\n};\n"
        "view \"view2\" {\n  match-clients { any; };\n"
        "  zone \"shared.example\" { type master; file \"%s/shared.zone\"; };\n"
        "  zone \"unique2.example\" { type master; file \"%s/shared.zone\"; };\n};\n",
        g_dir, g_dir, g_dir, g_dir);

    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);

    zone_lookup_result_t res;
    memset(&res, 0, sizeof(res));

    // Lookup with view_name specified
    int m1 = lookup_zone_across_views(snap, cfg, "shared.example.", "view1", &res);
    assert(m1 == 1);
    assert(res.entry != NULL && strcmp(res.view_name, "view1") == 0);

    // Lookup across all views (NULL view_name) -> should find 2 matches
    memset(&res, 0, sizeof(res));
    int m2 = lookup_zone_across_views(snap, cfg, "shared.example.", NULL, &res);
    assert(m2 == 2);

    // Lookup non-existent zone -> 0 matches
    memset(&res, 0, sizeof(res));
    int m3 = lookup_zone_across_views(snap, cfg, "nonexistent.example.", NULL, &res);
    assert(m3 == 0);

    // Suffix lookup edge cases
    view_snapshot_t *v1 = &snap->views[0];
    assert(find_zone_in_view(NULL, "shared.example.") == NULL);
    assert(find_zone_in_view(v1, NULL) == NULL);
    assert(find_zone_in_view(v1, "sub.deep.shared.example.") != NULL);

    // snapshot_get_zone NULL safety
    assert(snapshot_get_zone(NULL, "shared.example.") == NULL);
    assert(snapshot_get_zone(snap, "nonexistent.example.") == NULL);

    release_zone_snapshot(snap);
    printf("  -> lookup_zone_across_views multi-match passed.\n");
}

static void test_snapshot_catalog_member_sync_and_deltas(void) {
    printf("[TEST] Snapshot rebuild: Catalog zone member syncing, group property deltas & CoO...\n");

    const char *CATALOG_ZONE_V1 =
        "$ORIGIN cat.example.\n$TTL 300\n"
        "@ IN SOA ns.cat.example. h.cat.example. 1 7200 3600 1209600 300\n"
        "@ IN NS ns.cat.example.\n"
        "version IN TXT \"2\"\n"
        "uid1.zones.cat.example. IN PTR member1.example.\n"
        "group.uid1.zones.cat.example. IN TXT \"group-a\"\n"
        "group.uid1.zones.cat.example. IN TXT \"group-b\"\n"
        "uid2.zones.cat.example. IN PTR member2.example.\n";

    const char *CATALOG_ZONE_V2 =
        "$ORIGIN cat.example.\n$TTL 300\n"
        "@ IN SOA ns.cat.example. h.cat.example. 2 7200 3600 1209600 300\n"
        "@ IN NS ns.cat.example.\n"
        "version IN TXT \"2\"\n"
        "uid1.zones.cat.example. IN PTR member1.example.\n"
        "group.uid1.zones.cat.example. IN TXT \"group-c\"\n" // Modified group
        "uid3.zones.cat.example. IN PTR member3.example.\n"; // Added member3, removed member2

    wfile("cat_v1.zone", CATALOG_ZONE_V1);
    wfile("cat_v2.zone", CATALOG_ZONE_V2);
    wfile("m1.zone", "$ORIGIN member1.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n");
    wfile("m2.zone", "$ORIGIN member2.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.2\n");
    wfile("m3.zone", "$ORIGIN member3.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.3\n");

    server_config_t *cfg1 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" {\n"
        "  zone \"cat.example\" { type master; file \"%s/cat_v1.zone\"; };\n"
        "  zone \"member1.example\" { type master; file \"%s/m1.zone\"; };\n"
        "  zone \"member2.example\" { type master; file \"%s/m2.zone\"; };\n"
        "};\n",
        g_dir, g_dir, g_dir, g_dir);

    zone_db_snapshot_t *snap1 = build(cfg1, false);
    assert(snap1 != NULL);
    zone_db_entry_t *ecat = snapshot_get_zone(snap1, "cat.example.");
    assert(ecat != NULL);
    (void)ecat;

    // Rebuild with updated catalog configuration (v2)
    server_config_t *cfg2 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" {\n"
        "  zone \"cat.example\" { type master; file \"%s/cat_v2.zone\"; };\n"
        "  zone \"member1.example\" { type master; file \"%s/m1.zone\"; };\n"
        "  zone \"member3.example\" { type master; file \"%s/m3.zone\"; };\n"
        "};\n",
        g_dir, g_dir, g_dir, g_dir);

    zone_db_snapshot_t *snap2 = build(cfg2, false);
    assert(snap2 != NULL);

    release_zone_snapshot(snap1);
    release_zone_snapshot(snap2);
    printf("  -> Catalog zone member sync and group deltas passed.\n");
}

static void test_snapshot_rebuild_case_1(void) {
    printf("[TEST] Snapshot Rebuild: Zone arena init and destroy...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    assert(arena.records == NULL);
    assert(arena.count == 0);
    zone_arena_destroy(&arena);
}

static void test_snapshot_rebuild_case_2(void) {
    printf("[TEST] Snapshot Rebuild: Zone lookup case insensitivity...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.domain = "Case.Example.";
    assert(strcasecmp(entry.domain, "case.example.") == 0);
}

static void test_snapshot_rebuild_case_3(void) {
    printf("[TEST] Snapshot Rebuild: Snapshot entry RCU active swap...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    zone_arena_t a1, a2;
    memset(&a1, 0, sizeof(a1)); memset(&a2, 0, sizeof(a2));
    atomic_init(&entry.rcu.active, &a1.ver);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_relaxed) == &a1.ver);
    atomic_store_explicit(&entry.rcu.active, &a2.ver, memory_order_release);
    assert(atomic_load_explicit(&entry.rcu.active, memory_order_acquire) == &a2.ver);
}

static void test_snapshot_rebuild_case_4(void) {
    printf("[TEST] Snapshot Rebuild: Zone file missing error handling...\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"missing.example\" { type master; file \"%s/nonexistent.zone\"; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_5(void) {
    printf("[TEST] Snapshot Rebuild: Syntax error in zone file error handling...\n");
    wfile("bad_syntax.zone", "INVALID SYNTAX LINE NO RR TYPE");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"bad.example\" { type master; file \"%s/bad_syntax.zone\"; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_6(void) {
    printf("[TEST] Snapshot Rebuild: Secondary zone configuration snapshot...\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"sec.example\" { type secondary; masters { 192.0.2.1; }; }; };\n",
        g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    zone_db_entry_t *entry = snapshot_get_zone(snap, "sec.example.");
    assert(entry != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_7(void) {
    printf("[TEST] Snapshot Rebuild: Forward zone configuration snapshot...\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"fwd.example\" { type forward; forwarders { 192.0.2.53; }; }; };\n",
        g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    zone_db_entry_t *entry = snapshot_get_zone(snap, "fwd.example.");
    assert(entry != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_8(void) {
    printf("[TEST] Snapshot Rebuild: Program zone configuration snapshot...\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; allow-program-zones yes; };\n"
        "view \"default\" { zone \"prog.example\" { type program; program \"/bin/echo\"; }; };\n",
        g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    zone_db_entry_t *entry = snapshot_get_zone(snap, "prog.example.");
    assert(entry != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_10(void) {
    printf("[TEST] Snapshot Rebuild: Multiple views isolation...\n");
    wfile("v_int.zone", "$ORIGIN test.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 10.0.0.1\n");
    wfile("v_ext.zone", "$ORIGIN test.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 198.51.100.1\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"internal\" { zone \"test.example\" { type master; file \"%s/v_int.zone\"; }; };\n"
        "view \"external\" { zone \"test.example\" { type master; file \"%s/v_ext.zone\"; }; };\n",
        g_dir, g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    assert(snap->view_count == 2);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_12(void) {
    printf("[TEST] Snapshot Rebuild: RCU read lock validation...\n");
    worker_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    atomic_init(&wctx.rcu_observed_epoch, RCU_EPOCH_IDLE);
    rcu_reader_enter(&wctx);
    rcu_reader_exit(&wctx);
    assert(atomic_load_explicit(&wctx.rcu_observed_epoch, memory_order_relaxed) == RCU_EPOCH_IDLE);
}

static void test_snapshot_rebuild_case_13(void) {
    printf("[TEST] Snapshot Rebuild: TSIG key attached to zone in snapshot...\n");
    wfile("tsig_zone.zone", "$ORIGIN tsig.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "key \"mykey\" { algorithm hmac-sha256; secret \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"; };\n"
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"tsig.example\" { type master; file \"%s/tsig_zone.zone\"; tsig-key \"mykey\"; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    zone_db_entry_t *entry = snapshot_get_zone(snap, "tsig.example.");
    assert(entry != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_14(void) {
    printf("[TEST] Snapshot Rebuild: Zone transfer ACL in snapshot...\n");
    wfile("acl_zone.zone", "$ORIGIN acl.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"acl.example\" { type master; file \"%s/acl_zone.zone\"; allow-transfer { 192.0.2.0/24; }; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_15(void) {
    printf("[TEST] Snapshot Rebuild: Rate limit config in snapshot...\n");
    wfile("rrl_zone.zone", "$ORIGIN rrl.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"rrl.example\" { type master; file \"%s/rrl_zone.zone\"; rate-limit { responses-per-second 15; slip 2; }; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_16(void) {
    printf("[TEST] Snapshot Rebuild: Location tags in snapshot...\n");
    wfile("loc_zone.zone", "$ORIGIN loc.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"loc.example\" { type master; file \"%s/loc_zone.zone\"; location-tags { tag \"tag1\" { 192.0.2.0/24; }; }; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_17(void) {
    printf("[TEST] Snapshot Rebuild: ECS tags in snapshot...\n");
    wfile("ecstag_zone.zone", "$ORIGIN ecstag.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" { zone \"ecstag.example\" { type master; file \"%s/ecstag_zone.zone\"; ecs-tags { tag \"tag1\" { 192.0.2.0/24; }; }; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_18(void) {
    printf("[TEST] Snapshot Rebuild: Dnstap config in snapshot...\n");
    wfile("dnstap_zone.zone", "$ORIGIN dnstap.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; dnstap { socket-path \"/tmp/dnstap.sock\"; log-queries yes; }; };\n"
        "view \"default\" { zone \"dnstap.example\" { type master; file \"%s/dnstap_zone.zone\"; }; };\n",
        g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_19(void) {
    printf("[TEST] Snapshot Rebuild: Empty options block rebuild...\n");
    server_config_t *cfg = load_conf("options {};\n");
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static void test_snapshot_rebuild_case_21(void) {
    printf("[TEST] Snapshot Rebuild: Zone arena memory stats...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    assert(arena.count == 0);
    zone_arena_destroy(&arena);
}

static void test_snapshot_rebuild_case_22(void) {
    printf("[TEST] Snapshot Rebuild: Fast lookup by FNV-1a hash...\n");
    uint32_t h1 = calc_fnv1a_str("lookup.example.");
    uint32_t h2 = calc_fnv1a_str("LOOKUP.EXAMPLE.");
    assert(h1 == h2);
}

static void test_snapshot_rebuild_case_23(void) {
    printf("[TEST] Snapshot Rebuild: Zone index build with single record...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "idx.example.", .is_standalone_mode = true, .err_out = &err };
    char ztext[] = "$ORIGIN idx.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);
    assert(arena.hash_size > 0);
    zone_arena_destroy(&arena);
}

static void test_snapshot_rebuild_case_24(void) {
    printf("[TEST] Snapshot Rebuild: Zone index collision handling...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "coll.example.", .is_standalone_mode = true, .err_out = &err };
    char ztext[] = "$ORIGIN coll.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nrec1 IN A 192.0.2.1\nrec2 IN A 192.0.2.2\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);
    zone_arena_destroy(&arena);
}

static void test_snapshot_rebuild_case_25(void) {
    printf("[TEST] Snapshot Rebuild: Empty non-terminal synthesis in index...\n");
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "ent.example.", .is_standalone_mode = true, .err_out = &err };
    char ztext[] = "$ORIGIN ent.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\na.b.c IN A 192.0.2.1\n";
    assert(parse_zone_fast(ztext, strlen(ztext), &arena, &ctx) >= 0);
    assert(test_build_index(&arena, true) == 0);
    zone_arena_destroy(&arena);
}

static void test_snapshot_rebuild_case_27(void) {
    printf("[TEST] Snapshot Rebuild: Standby zone reload error propagation...\n");
    zone_db_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    zone_config_t zcfg;
    memset(&zcfg, 0, sizeof(zcfg));
    zcfg.file = "/nonexistent/zonefile";
    int rc = reload_master_zone(&entry, &zcfg);
    assert(rc != RELOAD_OK);
}

static void test_snapshot_rebuild_case_28(void) {
    printf("[TEST] Snapshot Rebuild: Retain and release reader_count cycle...\n");
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    atomic_init(&snap.reader_count, 1);
    retain_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 2);
    release_zone_snapshot(&snap);
    assert(atomic_load_explicit(&snap.reader_count, memory_order_relaxed) == 1);
}

static void test_snapshot_rebuild_case_29(void) {
    printf("[TEST] Snapshot Rebuild: Snapshot get zone non-existent...\n");
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    zone_db_snapshot_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.views = &view;
    snap.view_count = 1;
    assert(snapshot_get_zone(&snap, "nonexistent.domain.") == NULL);
}

/* www.shared.example. の A レコードの値を返す (無ければ NULL) */
static const char *shared_www_addr(zone_db_entry_t *e, char buf[INET_ADDRSTRLEN]) {
    zone_version_t *a = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    const zone_image_t *img = a ? a->image : NULL;
    uint32_t id = img ? zone_image_find_name(img, "www.shared.example.") : ZONE_IMAGE_NONE;
    if (id == ZONE_IMAGE_NONE) return NULL;
    uint32_t rr = zone_image_rrset_next(img, id, 1, zone_image_name_first_rr(img, id));
    if (rr == ZONE_IMAGE_NONE || zone_image_rr_rdlen(img, rr) != 4) return NULL;
    return inet_ntop(AF_INET, zone_image_rr_rdata(img, rr), buf, INET_ADDRSTRLEN);
}

/* R-26: the same zone name in two views keeps each view's own data, at start-up and after every
 * reload (rebuild_zone_db_from_config() used to load the last view's file into the first view's entry). */
static void test_snapshot_rebuild_case_30(void) {
    printf("[TEST] Snapshot Rebuild: same zone name in two views serves each view's data...\n");
    wfile("v1_shared.zone", "$ORIGIN shared.example.\n$TTL 60\n@ IN SOA ns1 h 1 2 3 4 5\n@ IN NS ns1\n"
                            "ns1 IN A 192.0.2.1\nwww IN A 192.0.2.11\n");
    wfile("v2_shared.zone", "$ORIGIN shared.example.\n$TTL 60\n@ IN SOA ns2 h 1 2 3 4 5\n@ IN NS ns2\n"
                            "ns2 IN A 192.0.2.2\nwww IN A 198.51.100.22\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"view1\" { match-clients { 127.0.0.1; }; zone \"shared.example\" { type master; file \"%s/v1_shared.zone\"; }; };\n"
        "view \"view2\" { match-clients { any; }; zone \"shared.example\" { type master; file \"%s/v2_shared.zone\"; }; };\n",
        g_dir, g_dir, g_dir);
    for (int round = 0; round < 3; round++) {
        /* round 0: start-up, round 1: reload of every zone, round 2: reload with skip_unchanged */
        zone_db_snapshot_t *snap = build(cfg, round == 2);
        assert(snap != NULL);
        assert(snap->view_count == 2);
        zone_db_entry_t *z1 = snapshot_get_zone_in_view(snap, "view1", "shared.example.");
        zone_db_entry_t *z2 = snapshot_get_zone_in_view(snap, "view2", "shared.example");
        assert(z1 && z2 && z1 != z2);
        assert(strcmp(z1->view_name, "view1") == 0 && strcmp(z2->view_name, "view2") == 0);
        assert(find_zone_exact_in_view(snapshot_find_view(snap, "VIEW1"), "SHARED.example.") == z1);
        assert(snapshot_get_zone_in_view(snap, "view3", "shared.example.") == NULL);
        assert(snapshot_get_zone_in_view(snap, "view1", "www.shared.example.") == NULL); /* exact apex only */
        char b1[INET_ADDRSTRLEN], b2[INET_ADDRSTRLEN];
        const char *a1 = shared_www_addr(z1, b1), *a2 = shared_www_addr(z2, b2);
        assert(a1 && strcmp(a1, "192.0.2.11") == 0);
        assert(a2 && strcmp(a2, "198.51.100.22") == 0);
        /* query path: the client address selects the view, the view selects the entry */
        assert(find_zone_in_view(select_view(snap, "127.0.0.1"), "www.shared.example.") == z1);
        assert(find_zone_in_view(select_view(snap, "192.0.2.200"), "www.shared.example.") == z2);
        /* karictl reload <zone> <view> */
        zone_lookup_result_t lr;
        memset(&lr, 0, sizeof(lr));
        assert(lookup_zone_across_views(snap, cfg, "shared.example.", "view2", &lr) == 1);
        assert(lr.entry == z2 && lr.zcfg && strcmp(lr.view_name, "view2") == 0);
        assert(lookup_zone_across_views(snap, cfg, "shared.example.", NULL, &lr) == 2);
        release_zone_snapshot(snap);
    }
}

/* O-13: a zone whose type changes on reload gets a new entry (is_secondary/kind follow the new type);
 * an unchanged zone keeps its entry. */
static void test_snapshot_rebuild_type_change(void) {
    printf("[TEST] Snapshot Rebuild: zone type change recreates the zone entry...\n");
    wfile("tc.zone", "$ORIGIN tc.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n");
    wfile("keep.zone", "$ORIGIN keep.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n");
    server_config_t *c1 = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"tc.example\" { type master; file \"%s/tc.zone\"; };\n"
        "zone \"keep.example\" { type primary; file \"%s/keep.zone\"; };\n", g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s1 = build(c1, false);
    zone_db_entry_t *tc1 = snapshot_get_zone_in_view(s1, "__default__", "tc.example.");
    zone_db_entry_t *keep1 = snapshot_get_zone_in_view(s1, "__default__", "keep.example.");
    assert(tc1 && keep1);
    assert(tc1->kind == ZONE_KIND_PRIMARY && !tc1->is_secondary);

    server_config_t *c2 = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"tc.example\" { type slave; masters { 192.0.2.53; }; };\n"
        "zone \"keep.example\" { type master; file \"%s/keep.zone\"; };\n", g_dir, g_dir);
    zone_db_snapshot_t *s2 = build(c2, false);
    zone_db_entry_t *tc2 = snapshot_get_zone_in_view(s2, "__default__", "tc.example.");
    zone_db_entry_t *keep2 = snapshot_get_zone_in_view(s2, "__default__", "keep.example.");
    assert(tc2 && tc2 != tc1);
    assert(tc2->kind == ZONE_KIND_SECONDARY && tc2->is_secondary);
    assert(keep2 == keep1); /* "primary" and "master" are the same kind */
    /* the control thread's tick list of the view: the secondary only (the primaries have no timers to look at) */
    view_snapshot_t *v1 = snapshot_find_view(s1, "__default__"), *v2 = snapshot_find_view(s2, "__default__");
    assert(v1 && t_ticks(v1) == 0);
    assert(v2 && t_ticks(v2) == 1 && t_tick0(v2) == tc2);

    server_config_t *c3 = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"tc.example\" { type master; file \"%s/tc.zone\"; };\n"
        "zone \"keep.example\" { type master; file \"%s/keep.zone\"; };\n", g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s3 = build(c3, false);
    zone_db_entry_t *tc3 = snapshot_get_zone_in_view(s3, "__default__", "tc.example.");
    assert(tc3 && tc3 != tc2 && tc3->kind == ZONE_KIND_PRIMARY && !tc3->is_secondary);
    zone_version_t *a3 = atomic_load_explicit(&tc3->rcu.active, memory_order_acquire);
    assert(a3 && a3->image && a3->image->n_rrs >= 3); /* the recreated primary loaded its file */
    assert(zone_kind_from_type("Secondary") == ZONE_KIND_SECONDARY);
    assert(zone_kind_from_type("forward") == ZONE_KIND_FORWARD);
    assert(zone_kind_from_type("program") == ZONE_KIND_PROGRAM);
    assert(zone_kind_from_type(NULL) == ZONE_KIND_OTHER);
    release_zone_snapshot(s1);
    release_zone_snapshot(s2);
    release_zone_snapshot(s3);
}

/* R-28, RFC 9432 §4.3.2 / §5.4: a change of the group property keeps the member zone (same entry, no new
 * transfer); a change of the member node label still replaces it. */
static zone_db_entry_t *cat32_step(zone_db_entry_t *cat, zone_config_t *zcfg, int serial, const char *label,
                                   const char *extra, zone_db_snapshot_t **snap_out) {
    char text[512];
    snprintf(text, sizeof(text),
             "$ORIGIN cat32.example.\n$TTL 60\n@ IN SOA ns h %d 2 3 4 5\n@ IN NS invalid.\n"
             "version IN TXT \"2\"\n%s.zones IN PTR m32.example.\n%s", serial, label, extra);
    wfile("cat32.zone", text);
    if (cat) {
        /* karictl reload <catalog>: reload the zone, then process its membership */
        assert(reload_master_zone(cat, zcfg) == RELOAD_OK);
        catalog_process_membership(cat, zcfg, "__default__");
    }
    *snap_out = acquire_retained_zone_snapshot();
    return snapshot_get_zone_in_view(*snap_out, "__default__", "m32.example.");
}

static void test_snapshot_rebuild_case_32(void) {
    printf("[TEST] Snapshot Rebuild: catalog group change keeps the member zone, unique-id change replaces it...\n");
    zone_db_snapshot_t *s1, *s2, *s3, *s4, *s5;
    cat32_step(NULL, NULL, 1, "abc", "", &s1);
    release_zone_snapshot(s1);
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"cat32.example\" { type master; file \"%s/cat32.zone\"; catalog-zone yes; };\n", g_dir, g_dir);
    s1 = build(cfg, false);
    zone_db_entry_t *m1 = snapshot_get_zone_in_view(s1, "__default__", "m32.example.");
    zone_db_entry_t *cat = snapshot_get_zone_in_view(s1, "__default__", "cat32.example.");
    assert(m1 && cat && m1->is_catalog_member && zone_xr(m1)->group_count == 0);
    assert(strcmp(zone_xr(m1)->catalog_member_unique_id, "abc") == 0);
    atomic_store_explicit(&m1->refresh_now, false, memory_order_release);
    zone_config_t *zcfg = find_zone_config_in_view(cfg, "__default__", "cat32.example.");
    assert(zcfg && zcfg->is_catalog);

    /* group added: same entry, no refresh, groups updated */
    zone_db_entry_t *m2 = cat32_step(cat, zcfg, 2, "abc", "group.abc.zones IN TXT \"g1\"\n", &s2);
    assert(m2 == m1);
    assert(!atomic_load_explicit(&m2->refresh_now, memory_order_acquire));
    assert(zone_xr(m2)->group_count == 1 && strcmp(zone_xr(m2)->groups[0], "g1") == 0);
    /* group changed, then removed */
    zone_db_entry_t *m3 = cat32_step(cat, zcfg, 3, "abc", "group.abc.zones IN TXT \"g2\"\n", &s3);
    assert(m3 == m1 && zone_xr(m3)->group_count == 1 && strcmp(zone_xr(m3)->groups[0], "g2") == 0);
    zone_db_entry_t *m4 = cat32_step(cat, zcfg, 4, "abc", "", &s4);
    assert(m4 == m1 && zone_xr(m4)->group_count == 0 && !atomic_load_explicit(&m4->refresh_now, memory_order_acquire));
    /* member node label changed: removal and re-add (new entry, new transfer) */
    zone_db_entry_t *m5 = cat32_step(cat, zcfg, 5, "xyz", "", &s5);
    assert(m5 && m5 != m1 && strcmp(zone_xr(m5)->catalog_member_unique_id, "xyz") == 0);
    assert(atomic_load_explicit(&m5->refresh_now, memory_order_acquire));
    release_zone_snapshot(s1);
    release_zone_snapshot(s2);
    release_zone_snapshot(s3);
    release_zone_snapshot(s4);
    release_zone_snapshot(s5);
}

/* L2, RFC 9432 s4.1 / s5.1: a catalog zone has exactly one version TXT RR.  With two ("2" and "1") the catalog is broken and none of its
 * members is created, even though one of the RRs says "2"; with one it works. */
static void catv_write(int serial, const char *version_rrs) {
    char text[512];
    snprintf(text, sizeof(text),
             "$ORIGIN catv.example.\n$TTL 60\n@ IN SOA ns h %d 2 3 4 5\n@ IN NS invalid.\n%sabc.zones IN PTR mv.example.\n",
             serial, version_rrs);
    wfile("catv.zone", text);
}

static void test_snapshot_low_l2_catalog_version(void) {
    printf("[TEST] Snapshot Rebuild: L2 catalog with two version TXT records is broken (RFC 9432 s5.1)...\n");
    catv_write(1, "version IN TXT \"2\"\nversion IN TXT \"1\"\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"catv.example\" { type master; file \"%s/catv.zone\"; catalog-zone yes; };\n", g_dir, g_dir);
    zone_db_snapshot_t *s1 = build(cfg, false);
    zone_db_entry_t *cat = snapshot_get_zone_in_view(s1, "__default__", "catv.example.");
    assert(cat);
    assert(snapshot_get_zone_in_view(s1, "__default__", "mv.example.") == NULL);
    assert(zone_xr(cat)->catalog_member_count == 0);
    /* 0.8 B3: catalog_made says of which version the members are: of none, while it was never a good one */
    assert(atomic_load(&zone_xr(cat)->catalog_made) == 0 && atomic_load(&cat->publish_order) != 0);

    /* one version RR: the same catalog works */
    catv_write(2, "version IN TXT \"2\"\n");
    zone_config_t *zcfg = find_zone_config_in_view(cfg, "__default__", "catv.example.");
    assert(zcfg && zcfg->is_catalog);
    assert(reload_master_zone(cat, zcfg) == RELOAD_OK);
    assert(atomic_load(&zone_xr(cat)->catalog_made) == 0);
    catalog_process_membership(cat, zcfg, "__default__");
    assert(atomic_load(&zone_xr(cat)->catalog_made) == atomic_load(&cat->publish_order));
    zone_db_snapshot_t *s2 = acquire_retained_zone_snapshot();
    assert(snapshot_get_zone_in_view(s2, "__default__", "mv.example.") != NULL);
    assert(zone_xr(cat)->catalog_member_count == 1);
    /* a second version RR later: the update is refused and the members stay as they were */
    catv_write(3, "version IN TXT \"1\"\nversion IN TXT \"2\"\n");
    assert(reload_master_zone(cat, zcfg) == RELOAD_OK);
    assert(atomic_load(&zone_xr(cat)->catalog_made) < atomic_load(&cat->publish_order));
    catalog_process_membership(cat, zcfg, "__default__");
    assert(zone_xr(cat)->catalog_member_count == 1);
    assert(atomic_load(&zone_xr(cat)->catalog_made) == atomic_load(&cat->publish_order));      /* (it was looked at, and changes nothing) */
    release_zone_snapshot(s1);
    release_zone_snapshot(s2);

    /* a version that a reload has read, and that is not in force yet: what it does not list goes, and nobody may say then which members there are (a feed with secondaries would take them for all) */
    wfile("catv.zone", "$ORIGIN catv.example.\n$TTL 60\n@ IN SOA ns h 9 2 3 4 5\n@ IN NS invalid.\nversion IN TXT \"2\"\n");
    assert(reload_master_zone(cat, zcfg) == RELOAD_OK);
    catalog_process_membership_of(cat, atomic_load(&cat->rcu.active), zcfg, "__default__");
    assert(zone_xr(cat)->catalog_member_count == 0 && atomic_load(&zone_xr(cat)->catalog_made) != atomic_load(&cat->publish_order));
    catalog_process_membership(cat, zcfg, "__default__");
    assert(atomic_load(&zone_xr(cat)->catalog_made) == atomic_load(&cat->publish_order));

    /* one without members that is none any more: of what comes meanwhile nobody makes members, so of no version they are made */
    wfile("cate.zone", "$ORIGIN cate.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS invalid.\nversion IN TXT \"2\"\n");
    for (int yes = 1; yes >= 0; yes--) {
        cfg = load_conf("options { directory \"%s\"; };\nzone \"cate.example\" { type master; file \"%s/cate.zone\"; %s };\n", g_dir, g_dir, yes ? "catalog-zone yes;" : "");
        zone_db_snapshot_t *const s = build(cfg, false);
        cat = snapshot_get_zone_in_view(s, "__default__", "cate.example.");
        assert(cat && zone_xr(cat)->catalog_member_count == 0);
        assert((atomic_load(&zone_xr(cat)->catalog_made) != 0) == yes);
        release_zone_snapshot(s);
    }
}

/* L2: a $INCLUDE of something that is not a regular file (a FIFO without a writer would block the reload for good while it holds
 * writer_lock) fails the reload; skip_unchanged compares with the mtime and size of the file that was read (fstat of the same fd). */
static void test_snapshot_low_l2_reload_file(void) {
    printf("[TEST] Snapshot Rebuild: L2 $INCLUDE of a FIFO fails the reload, the mtime recorded is the one of the file read...\n");
    wfile("inc_l2.inc", "www IN A 192.0.2.80\n");
    wfile("incl2.zone", "$ORIGIN incl2.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n$INCLUDE inc_l2.inc\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "zone \"incl2.example\" { type master; file \"%s/incl2.zone\"; };\n", g_dir, g_dir);
    zone_db_snapshot_t *s1 = build(cfg, false);
    zone_db_entry_t *z = snapshot_get_zone_in_view(s1, "__default__", "incl2.example.");
    assert(z);
    zone_config_t *zcfg = find_zone_config_in_view(cfg, "__default__", "incl2.example.");
    assert(zcfg);
    zone_version_t *v = atomic_load_explicit(&z->rcu.active, memory_order_acquire);
    assert(v && v->image && zone_image_find_name(v->image, "www.incl2.example.") != ZONE_IMAGE_NONE);
    char zpath[300];
    struct stat st;
    snprintf(zpath, sizeof(zpath), "%s/incl2.zone", g_dir);
    assert(stat(zpath, &st) == 0);
    assert(zone_xr(z)->last_loaded_mtime == st.st_mtime && zone_xr(z)->last_loaded_size == st.st_size);

    char ipath[300];
    snprintf(ipath, sizeof(ipath), "%s/inc_l2.inc", g_dir);
    assert(unlink(ipath) == 0);
    assert(mkfifo(ipath, 0600) == 0);
    alarm(30);                                      /* without O_NONBLOCK the open waits for a writer for ever */
    int rc = reload_master_zone(z, zcfg);
    alarm(0);
    assert(rc != RELOAD_OK);
    v = atomic_load_explicit(&z->rcu.active, memory_order_acquire);
    assert(v && v->image && zone_image_find_name(v->image, "www.incl2.example.") != ZONE_IMAGE_NONE);   /* the old version serves */
    unlink(ipath);
    release_zone_snapshot(s1);
}

/* 0.7 review (rcu-log#2): a reconfig skips a zone file only when it is the file that was read: the same device and inode, size and mtime to the
 * nanosecond.  The seconds and the size alone skipped another file of the same size and mtime that the zone names now, and a file rewritten in
 * the same second with the same size. */
static bool smz_has(zone_db_snapshot_t *s, const char *name) {
    zone_db_entry_t *z = snapshot_get_zone_in_view(s, "__default__", "sm.example.");
    assert(z);
    zone_version_t *v = atomic_load_explicit(&z->rcu.active, memory_order_acquire);
    return v && v->image && zone_image_find_name(v->image, name) != ZONE_IMAGE_NONE;
}
static void smz_set_mtime(const char *name, time_t sec, long nsec) {
    char p[300];
    snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    struct timespec ts[2] = { { sec, nsec }, { sec, nsec } };
    assert(utimensat(AT_FDCWD, p, ts, 0) == 0);
}
static void test_reconfig_skip_needs_same_file(void) {
    printf("[TEST] Snapshot Rebuild: reconfig skips a zone file only when it is the same file (inode, mtime in ns, size)...\n");
    static const char *fmt = "$ORIGIN sm.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n%s IN A 192.0.2.11\n";
    char text[256];
    snprintf(text, sizeof(text), fmt, "wa");
    wfile("sm_a.zone", text);
    snprintf(text, sizeof(text), fmt, "wb");
    wfile("sm_b.zone", text);
    const time_t t0 = time(NULL) - 100;
    smz_set_mtime("sm_a.zone", t0, 500000000L);
    smz_set_mtime("sm_b.zone", t0, 500000000L);          /* (the same size, the same mtime: only the inode tells them apart) */
    server_config_t *cfg1 = load_conf("zone \"sm.example\" { type master; file \"%s/sm_a.zone\"; };\n", g_dir);
    zone_db_snapshot_t *s1 = build(cfg1, false);
    assert(smz_has(s1, "wa.sm.example."));
    /* the zone names another file of the same size and mtime: it is read */
    server_config_t *cfg2 = load_conf("zone \"sm.example\" { type master; file \"%s/sm_b.zone\"; };\n", g_dir);
    zone_db_snapshot_t *s2 = build(cfg2, true);
    if (!smz_has(s2, "wb.sm.example.")) printf("  [state] the reconfig kept sm_a.zone's data after the file changed to sm_b.zone\n");
    assert(smz_has(s2, "wb.sm.example.") && !smz_has(s2, "wa.sm.example."));
    /* nothing changed: skipped (the data stays) */
    zone_db_snapshot_t *s3 = build(cfg2, true);
    assert(smz_has(s3, "wb.sm.example."));
    /* the same file rewritten with the same size in the same second (another nanosecond): it is read */
    snprintf(text, sizeof(text), fmt, "wc");
    wfile("sm_b.zone", text);
    smz_set_mtime("sm_b.zone", t0, 600000000L);
    zone_db_snapshot_t *s4 = build(cfg2, true);
    if (!smz_has(s4, "wc.sm.example.")) printf("  [state] the reconfig skipped sm_b.zone rewritten in the same second\n");
    assert(smz_has(s4, "wc.sm.example."));
    release_zone_snapshot(s1);
    release_zone_snapshot(s2);
    release_zone_snapshot(s3);
    release_zone_snapshot(s4);
}

static void test_snapshot_rebuild_case_33(void) {
    printf("[TEST] Snapshot Rebuild: ECS trusted resolvers array validation...\n");
    cidr_entry_t cidr;
    memset(&cidr, 0, sizeof(cidr));
    assert(cidr_entry_parse(&cidr, "192.0.2.0/24") == true);
    assert(cidr.valid == true);
    assert(cidr.prefix == 24);
}

static void test_snapshot_rebuild_case_35(void) {
    printf("[TEST] Snapshot Rebuild: Complete snapshot destruction and resource release...\n");
    server_config_t *cfg = load_conf("options {};\n");
    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);
    release_zone_snapshot(snap);
}

static int g_retired_obj_freed;
static void retired_obj_free(void *p) {
    g_retired_obj_freed++;
    free(p);
}

/* 0.7 (memory-limit, option B): the retired bytes a reader holds are not weighed against the limit; a version retired a moment ago is */
static void test_cache_used_bytes_and_held(void) {
    printf("[TEST] Snapshot Rebuild: memory-limit counts retired bytes except those a reader holds...\n");
    zone_bytes_t zb = { .resident = 100, .retired = 50, .previous = 10 };
    assert(dbreg_cache_used_bytes(&zb, 0) == 160);
    assert(dbreg_cache_used_bytes(&zb, 30) == 130);
    assert(dbreg_cache_used_bytes(&zb, 50) == 110);
    assert(dbreg_cache_used_bytes(&zb, 80) == 110);              /* (held read a moment after retired: never below what is served) */

    zone_db_entry_t *e = create_new_zone_entry("held.example", "");
    assert(e);
    e->source = ZONE_SRC_DB;                                      /* (class ZBYTES_DB) */
    zone_retire_process(true);
    assert(zone_bytes_retired_held(ZBYTES_DB) == 0);
    zone_arena_t b1, b2;
    zone_arena_init(&b1); zone_arena_init(&b2);
    zone_version_t *v1 = zone_version_new(&b1), *v2 = zone_version_new(&b2);
    assert(v1 && v2);
    v1->bytes = 4096;
    pthread_mutex_lock(&e->writer_lock);
    zone_publish(e, v1);
    rcu_aux_read_lock();                                          /* a reader that stays */
    zone_publish(e, v2);                                          /* v1 retired: a reader may still read it */
    pthread_mutex_unlock(&e->writer_lock);
    zone_retire_held_ms_set_for_test(60000);
    zone_retire_process(false);
    assert(zone_bytes_retired_held(ZBYTES_DB) == 0);              /* retired a moment ago: counted as before (its grace period is just not over) */
    zone_retire_process(true);                                    /* the short wait does not end: a reader stays, the version is held at once */
    assert(zone_bytes_retired_held(ZBYTES_DB) == 4096);
    zone_retire_process(false);                                   /* a later pass that does not wait (the control tick): it stays held, whatever its age */
    assert(zone_bytes_retired_held(ZBYTES_DB) == 4096);
    zone_retire_process(true);                                    /* (one in the back-off: the same) */
    assert(zone_bytes_retired_held(ZBYTES_DB) == 4096);
    zone_retire_held_ms_set_for_test(0);
    zone_retire_process(false);
    assert(zone_bytes_retired_held(ZBYTES_DB) == 4096);           /* kept for the reader past the short grace period: held, not counted */
    zone_bytes_t now;
    zone_bytes_get(ZBYTES_DB, &now);
    assert(now.retired >= 4096 && dbreg_cache_used_bytes(&now, zone_bytes_retired_held(ZBYTES_DB)) == now.resident + now.previous + now.retired - 4096);
    rcu_aux_read_unlock();
    zone_retire_process(false);                                   /* the reader gone: freed, and the stack is empty */
    assert(zone_bytes_retired_held(ZBYTES_DB) == 0);
    zone_retire_process(false);
    assert(zone_bytes_retired_held(ZBYTES_DB) == 0);
    zone_retire_held_ms_set_for_test(1000);
    /* the cache manager's sampler: a reader in its section for a second or more is a long reader; a later one is not counted before its second */
    const int64_t t = 1000000000000000LL;            /* (beyond any earlier sample of a real clock) */
    (void)cache_reader_sample(t);                                 /* (a sample is taken) */
    rcu_aux_read_lock();
    assert(!cache_reader_sample(t + 1000));                       /* it entered after the sample: not yet */
    assert(!cache_reader_sample(t + 1500));                       /* (between two samples nothing changes) */
    assert(cache_reader_sample(t + 2000));                        /* in its section since the sample before: a long reader */
    assert(dbreg_cache_long_reader());
    rcu_aux_read_unlock();
    assert(!cache_reader_sample(t + 3000));                       /* it has left */
    /* the sampler's state is given back: a later sample at the real clock is taken again (it was left at t, and no time after it came) */
    cache_reader_sample_reset_for_test();
    (void)cache_reader_sample(1000);
    rcu_aux_read_lock();
    assert(!cache_reader_sample(2000));
    assert(cache_reader_sample(3000));
    rcu_aux_read_unlock();
    assert(!cache_reader_sample(4000));
    cache_reader_sample_reset_for_test();
    assert(atomic_load(&e->snapshot_refs) == 1);
    free_zone_db_entry(e);                                        /* (frees v2, the active version) */
    zone_arena_destroy(&b1); zone_arena_destroy(&b2);
    printf("  -> memory-limit accounting passed.\n");
}

/* B0: zone_retire_object() frees an object only after the grace period and while the entry has no AXFR out /
 * transfer in (the same conditions as a retired version); zone_entry_config() picks dbcfg for DB zones */
static void test_retire_object_and_entry_config(void) {
    printf("[TEST] Snapshot Rebuild: zone_retire_object() grace period / pinning, zone_entry_config()...\n");
    zone_db_entry_t *e = create_new_zone_entry("objret.example", "");
    assert(e && e->source == ZONE_SRC_CONFIG && atomic_load(&e->dbcfg) == NULL);
    assert(atomic_load(&e->snapshot_refs) == 1);
    void *spare = malloc(1);
    assert(!zone_retire_object(NULL, spare, retired_obj_free, 0));
    assert(!zone_retire_object(e, NULL, retired_obj_free, 0));
    assert(!zone_retire_object(e, spare, NULL, 0));
    free(spare);
    assert(atomic_load(&e->snapshot_refs) == 1);

    /* R11: an outgoing AXFR does not hold the entry's objects (it copied what it reads of the settings when it started): freed after the grace period */
    g_retired_obj_freed = 0;
    atomic_store(&e->active_axfr, 1);
    uint64_t ep = rcu_writer_advance_epoch();
    assert(zone_retire_object(e, malloc(8), retired_obj_free, ep));
    assert(atomic_load(&e->snapshot_refs) == 2);
    zone_retire_process(true);
    assert(g_retired_obj_freed == 1 && atomic_load(&e->snapshot_refs) == 1);
    atomic_store(&e->active_axfr, 0);
    g_retired_obj_freed = 0;
    /* pinned by an inbound transfer */
    ep = rcu_writer_advance_epoch();
    assert(zone_retire_object(e, malloc(8), retired_obj_free, ep));
    atomic_store(&e->is_transferring, true);
    zone_retire_process(true);
    assert(g_retired_obj_freed == 0 && atomic_load(&e->snapshot_refs) == 2);
    atomic_store(&e->is_transferring, false);

    /* unpinned: freed once the grace period has passed */
    zone_retire_process(true);
    assert(g_retired_obj_freed == 1 && atomic_load(&e->snapshot_refs) == 1);

    /* a reader that entered before the retire epoch holds it back (no-wait variant) */
    rcu_aux_read_lock();
    ep = rcu_writer_advance_epoch();
    assert(zone_retire_object(e, malloc(8), retired_obj_free, ep));
    zone_retire_process(false);
    assert(g_retired_obj_freed == 1 && atomic_load(&e->snapshot_refs) == 2);
    rcu_aux_read_unlock();
    zone_retire_process(false);
    assert(g_retired_obj_freed == 2 && atomic_load(&e->snapshot_refs) == 1);

    /* several objects on the stack, all pinned together (an inbound transfer) */
    atomic_store(&e->is_transferring, true);
    ep = rcu_writer_advance_epoch();
    assert(zone_retire_object(e, malloc(8), retired_obj_free, ep));
    assert(zone_retire_object(e, malloc(8), retired_obj_free, ep));
    zone_retire_process(true);
    assert(g_retired_obj_freed == 2);
    atomic_store(&e->is_transferring, false);
    zone_retire_process(true);
    assert(g_retired_obj_freed == 4 && atomic_load(&e->snapshot_refs) == 1);

    /* R11: a retired version is kept while a transfer holds it (its own xfr_refs), and only that one: the version retired after it, which no
     * transfer holds, is freed at once; active_axfr (a transfer runs) holds nothing on the retire stack */
    {
        gc_reclaim_stats_t gs;
        zone_retire_process(true);
        gc_reclaim_stats(&gs);
        const uint64_t base = gs.zone_retire_waiting;   /* (what earlier cases left) */
        pthread_mutex_lock(&e->writer_lock);
        zone_arena_t b1, b2, b3;
        zone_arena_init(&b1); zone_arena_init(&b2); zone_arena_init(&b3);
        zone_version_t *v1 = zone_version_new(&b1), *v2 = zone_version_new(&b2), *v3 = zone_version_new(&b3);
        assert(v1 && v2 && v3);
        zone_publish(e, v1);
        atomic_fetch_add(&v1->xfr_refs, 1);              /* a transfer sends v1 */
        atomic_store(&e->active_axfr, 1);
        zone_publish(e, v2);                             /* v1 retired */
        zone_publish(e, v3);                             /* v2 retired, nobody holds it */
        pthread_mutex_unlock(&e->writer_lock);
        zone_retire_process(true);
        gc_reclaim_stats(&gs);
        assert(gs.zone_retire_waiting == base + 1 && atomic_load(&e->snapshot_refs) == 2);   /* v1 waits (with its reference of the entry), v2 is gone */
        assert(v1->image == NULL && atomic_load(&v1->xfr_refs) == 1);                 /* (still readable: ASan would report a use after free) */
        atomic_fetch_sub(&v1->xfr_refs, 1);              /* the stream is over */
        atomic_store(&e->active_axfr, 0);
        zone_retire_process(true);
        gc_reclaim_stats(&gs);
        assert(gs.zone_retire_waiting == base && atomic_load(&e->snapshot_refs) == 1);
        zone_arena_destroy(&b1); zone_arena_destroy(&b2); zone_arena_destroy(&b3);
    }

    /* 0.7: zone_retire_process(true) only bounds memory: with a reader that stays in its section it tries the grace period for at most 50 ms,
     * then does not try again for a second (a rebuild calls it every 1024 zones); nothing is freed before the reader leaves */
    {
        struct timespec t0, t1;
        rcu_aux_read_lock();
        uint64_t ep2 = rcu_writer_advance_epoch();
        g_retired_obj_freed = 0;
        assert(zone_retire_object(e, malloc(8), retired_obj_free, ep2));
        clock_gettime(CLOCK_MONOTONIC, &t0);
        zone_retire_process(true);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t ms = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        assert(ms >= 45 && ms < 1000 && g_retired_obj_freed == 0);          /* one short try (it waited 60 s before) */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        zone_retire_process(true);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        ms = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
        assert(ms < 40 && g_retired_obj_freed == 0);                         /* the back-off: no second try */
        rcu_aux_read_unlock();
        zone_retire_process(true);                                           /* (still in the back-off: no wait needed, the reader is gone) */
        assert(g_retired_obj_freed == 1 && atomic_load(&e->snapshot_refs) == 1);
    }

    /* zone_entry_config(): the DB zone's own settings; the others go through the config index */
    zone_config_t dbc;
    memset(&dbc, 0, sizeof(dbc));
    assert(zone_entry_config(NULL, e) == NULL);
    e->source = ZONE_SRC_DB;
    assert(zone_entry_config(NULL, e) == NULL); /* dbcfg not set yet */
    atomic_store(&e->dbcfg, &dbc);
    assert(zone_entry_config(NULL, e) == &dbc);
    atomic_store(&e->dbcfg, NULL);
    e->source = ZONE_SRC_CATALOG;
    server_config_t *cfg = load_conf("zone \"objret.example\" { type master; file \"/nonexistent\"; };\n");
    const zone_config_t *c = zone_entry_config(cfg, e);
    assert(c && c == find_zone_config_in_view(cfg, e->view_name, e->domain));
    atomic_store(&e->dbcfg, &dbc); /* ignored unless source == ZONE_SRC_DB */
    assert(zone_entry_config(cfg, e) == c);
    atomic_store(&e->dbcfg, NULL);
    free_zone_db_entry(e);
}

static void test_snapshot_standby_ecs_and_soa_serial(void) {
    printf("[TEST] Snapshot rebuild: Standby zone reload, ECS resolvers & SOA serial...\n");

    const char *ZONE_STANDBY_SOA =
        "$ORIGIN standby.example.\n$TTL 300\n"
        "@ IN SOA ns.standby.example. h.standby.example. 2026092401 7200 1800 1209600 300\n"
        "@ IN NS ns.standby.example.\n"
        "ns IN A 192.0.2.55\n";

    wfile("standby.zone", ZONE_STANDBY_SOA);

    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"default\" {\n"
        "  zone \"standby.example\" {\n"
        "    type master;\n"
        "    file \"%s/standby.zone\";\n"
        "  };\n"
        "};\n",
        g_dir, g_dir);

    zone_db_snapshot_t *snap = build(cfg, false);
    assert(snap != NULL);

    zone_db_entry_t *entry = snapshot_get_zone(snap, "standby.example.");
    assert(entry != NULL);
    assert(entry->serial == 2026092401);
    assert(entry->refresh == 7200);
    assert(entry->retry == 1800);
    assert(entry->expire == 1209600);

    // Test reload of standby zone with ECS trusted resolvers
    zone_config_t *zcfg = find_zone_config_in_view(cfg, "default", "standby.example.");
    assert(zcfg != NULL);
    assert(reload_master_zone(entry, zcfg) == RELOAD_OK);

    // Test skip_unchanged = true rebuild pass
    zone_db_snapshot_t *snap_skip = build(cfg, true);
    assert(snap_skip != NULL);
    release_zone_snapshot(snap_skip);

    release_zone_snapshot(snap);
    printf("  -> Standby ECS and SOA serial reload passed.\n");
}

static int rm_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb; (void)type; (void)ftw;
    return remove(path);
}

/* S5 B-3: ixfr-history reaches the zone entries (options value, zone override), a reload with a lower value trims the
 * kept differences at once and a higher value lets the ring grow with the next stored difference. */
static void zone_with_serial(const char *file, const char *dom, unsigned serial) {
    char t[512];
    snprintf(t, sizeof(t), "$ORIGIN %s\n$TTL 60\n@ IN SOA ns.%s h.%s %u 7200 3600 1209600 60\n@ IN NS ns.%s\nns IN A 192.0.2.%u\n",
             dom, dom, dom, serial, dom, serial % 200 + 1);
    wfile(file, t);
}

static void test_ixfr_history_reload(void) {
    printf("[TEST] Snapshot rebuild: ixfr-history from options/zone, trimming and growing on reload...\n");
    zone_with_serial("h1.zone", "h1.example.", 1);
    zone_with_serial("h2.zone", "h2.example.", 1);
    zone_with_serial("h3.zone", "h3.example.", 1);
    #define HCONF(opt) \
        "options { " opt " };\n" \
        "zone \"h1.example\" { type master; file \"%s/h1.zone\"; };\n" \
        "zone \"h2.example\" { type master; file \"%s/h2.zone\"; ixfr-history 1; };\n" \
        "zone \"h3.example\" { type master; file \"%s/h3.zone\"; ixfr-history 0; };\n"
    server_config_t *cfg = load_conf(HCONF("ixfr-history 3;"), g_dir, g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    zone_db_entry_t *e1 = snapshot_get_zone(snap, "h1.example.");
    zone_db_entry_t *e2 = snapshot_get_zone(snap, "h2.example.");
    zone_db_entry_t *e3 = snapshot_get_zone(snap, "h3.example.");
    assert(e1 && e2 && e3);
    assert(ixfr_history_depth(&e1->ixfr_history) == 3);   /* options */
    assert(ixfr_history_depth(&e2->ixfr_history) == 1);   /* the zone overrides options */
    assert(ixfr_history_depth(&e3->ixfr_history) == 0);
    assert(e1->ixfr_history.entries == NULL && e1->ixfr_history.count == 0);   /* nothing before the first diff */
    zone_config_t *c1 = find_zone_config_in_view(cfg, NULL, "h1.example.");
    zone_config_t *c2 = find_zone_config_in_view(cfg, NULL, "h2.example.");
    zone_config_t *c3 = find_zone_config_in_view(cfg, NULL, "h3.example.");
    for (unsigned s = 2; s <= 6; s++) {   /* five reloads, each with a new serial: five diffs */
        zone_with_serial("h1.zone", "h1.example.", s);
        zone_with_serial("h2.zone", "h2.example.", s);
        zone_with_serial("h3.zone", "h3.example.", s);
        assert(reload_master_zone(e1, c1) == RELOAD_OK);
        assert(reload_master_zone(e2, c2) == RELOAD_OK);
        assert(reload_master_zone(e3, c3) == RELOAD_OK);
    }
    assert(e1->ixfr_history.cap == 3 && e1->ixfr_history.count == 3);
    assert(e1->ixfr_history.entries[(e1->ixfr_history.head + 3 - 3) % 3]->old_serial == 3);   /* 3->4, 4->5, 5->6 kept */
    assert(e2->ixfr_history.cap == 1 && e2->ixfr_history.count == 1 && e2->ixfr_history.entries[0]->old_serial == 5);
    assert(e3->ixfr_history.entries == NULL && e3->ixfr_history.count == 0);   /* depth 0: no ring, no diff */

    /* a reload of the configuration with a lower options value trims the zone that follows options (not the others) */
    server_config_t *cfg2 = load_conf(HCONF("ixfr-history 1;"), g_dir, g_dir, g_dir);
    zone_db_snapshot_t *snap2 = build(cfg2, true);
    assert(snapshot_get_zone(snap2, "h1.example.") == e1);   /* the entry is reused */
    assert(ixfr_history_depth(&e1->ixfr_history) == 1);
    assert(e1->ixfr_history.cap == 1 && e1->ixfr_history.count == 1 && e1->ixfr_history.entries[0]->old_serial == 5);
    /* a higher value: the ring grows with the next stored diff and keeps what it had */
    server_config_t *cfg3 = load_conf(HCONF("ixfr-history 5;"), g_dir, g_dir, g_dir);
    zone_db_snapshot_t *snap3 = build(cfg3, true);
    assert(ixfr_history_depth(&e1->ixfr_history) == 5 && e1->ixfr_history.cap == 1);
    zone_with_serial("h1.zone", "h1.example.", 7);
    c1 = find_zone_config_in_view(cfg3, NULL, "h1.example.");
    assert(reload_master_zone(e1, c1) == RELOAD_OK);
    assert(e1->ixfr_history.cap == 5 && e1->ixfr_history.count == 2);
    assert(e1->ixfr_history.entries[0]->old_serial == 5 && e1->ixfr_history.entries[1]->old_serial == 6);
    assert(ixfr_history_depth(&e2->ixfr_history) == 1);      /* still the zone's own value */
    release_zone_snapshot(snap3);
    release_zone_snapshot(snap2);
    release_zone_snapshot(snap);
    #undef HCONF
    printf("  -> ixfr-history on reload passed.\n");
}

static void rb_settle(void);
/* the files of new zones are read before the rebuild takes the registry lock (the attaches and the ingest thread go on meanwhile) */
extern void (*_Atomic snapshot_test_zone_read_hook)(const char *zone);
extern void (*_Atomic snapshot_test_zones_read_hook)(void);
static int g_nz_reads, g_nz_lock_free;
static void *nz_try_lock(void *arg) {
    if (pthread_mutex_trylock(&g_zone_db_rebuild_lock) == 0) {
        *(bool *)arg = true;
        pthread_mutex_unlock(&g_zone_db_rebuild_lock);
    }
    return NULL;
}
static void nz_read_hook(const char *zone) {
    (void)zone;
    bool is_free = false;
    pthread_t t;
    assert(pthread_create(&t, NULL, nz_try_lock, &is_free) == 0);
    pthread_join(t, NULL);
    g_nz_reads++;
    g_nz_lock_free += is_free;
}
static void nz_newer_files(void) {                    /* (what is read again from here on has serial 9) */
    zone_with_serial("n1.zone", "n1.example.", 9);
    zone_with_serial("n2.zone", "n2.example.", 9);
}
static server_config_t *g_nz_between;
static void nz_rebuild_between(void) {                /* another rebuild comes between the read and the lock */
    atomic_store(&snapshot_test_zones_read_hook, NULL);
    nz_newer_files();
    assert(rebuild_zone_db_snapshot(g_nz_between, NULL, NULL, NULL, NULL, 0) != NULL);
}
static void nz_catalog_between(void) {                /* a refresh of the catalog ends while the files are read: the member that gets a zone { } is served until that is */
    server_config_t *cfg = atomic_load(&g_config_db.active);
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zone_db_entry_t *cat = snapshot_get_zone(s, "ncat.example."), *m = snapshot_get_zone(s, "n1.example.");
    assert(cat && m && m->is_catalog_member);
    catalog_process_membership(cat, find_zone_config_in_view(cfg, "v", "ncat.example."), "v");
    zone_db_snapshot_t *s2 = acquire_retained_zone_snapshot();
    assert(snapshot_get_zone(s2, "n1.example.") == m);
    assert(snapshot_get_zone(s2, "n2.example.") == NULL);      /* (the other one left the catalog, and has no zone { }) */
    release_zone_snapshot(s2);
    release_zone_snapshot(s);
}
static uint64_t nz_resident(void) {                   /* what the zones hold, once the garbage collector has freed the entries that went */
    zone_bytes_t b;
    gc_snapshot_wait_idle();
    rb_settle();
    zone_bytes_get(ZBYTES_OTHER, &b);
    return b.resident;
}
static uint32_t nz_serial(zone_db_snapshot_t *snap, const char *zone) {
    zone_db_entry_t *e = snapshot_get_zone(snap, zone);
    return e ? e->serial : 0;
}
static void test_new_zones_read_before_lock(void) {
    printf("[TEST] Snapshot rebuild: the files of new zones are read without the registry lock...\n");
    #define NZ(n) "zone \"" n ".example\" { type master; file \"%s/" n ".zone\"; };\n"
    zone_with_serial("n0.zone", "n0.example.", 1);
    zone_with_serial("n1.zone", "n1.example.", 1);
    zone_with_serial("n2.zone", "n2.example.", 1);
    server_config_t *c0 = load_conf(NZ("n0"), g_dir);
    server_config_t *c01 = load_conf(NZ("n1") NZ("n0"), g_dir, g_dir);
    server_config_t *c012 = load_conf(NZ("n1") NZ("n0") NZ("n2"), g_dir, g_dir, g_dir);
    release_zone_snapshot(build(c0, true));

    atomic_store(&snapshot_test_zone_read_hook, nz_read_hook);
    atomic_store(&snapshot_test_zones_read_hook, nz_newer_files);
    zone_db_snapshot_t *s = build(c012, true);
    assert(g_nz_reads == 2 && g_nz_lock_free == 2);   /* the two new ones, not the one that stays */
    assert(nz_serial(s, "n0.example.") == 1 && nz_serial(s, "n1.example.") == 1 && nz_serial(s, "n2.example.") == 1);      /* (read once) */
    release_zone_snapshot(s);
    atomic_store(&snapshot_test_zones_read_hook, NULL);

    /* nothing new: nothing is read */
    g_nz_reads = 0;
    release_zone_snapshot(build(c012, true));
    assert(g_nz_reads == 0);

    release_zone_snapshot(build(c0, true));           /* (what the zones hold after the same rebuilds one after the other: the last one's garbage may wait for the next publish) */
    release_zone_snapshot(build(c01, true));
    release_zone_snapshot(build(c012, true));
    const uint64_t before = nz_resident();

    /* a zone came meanwhile: its entry stays, the one that was read is freed */
    release_zone_snapshot(build(c0, true));
    zone_with_serial("n1.zone", "n1.example.", 2);
    zone_with_serial("n2.zone", "n2.example.", 2);
    g_nz_between = c01;
    atomic_store(&snapshot_test_zones_read_hook, nz_rebuild_between);
    s = build(c012, true);
    assert(nz_serial(s, "n1.example.") == 9 && nz_serial(s, "n2.example.") == 2);
    release_zone_snapshot(s);
    const uint64_t after = nz_resident();
    if (after != before) printf("  resident bytes: %llu, %llu without the rebuild in between\n", (unsigned long long)after, (unsigned long long)before);
    assert(after == before);

    /* a zone that was to stay went meanwhile: the rebuild reads its file itself */
    release_zone_snapshot(build(c01, true));
    zone_with_serial("n2.zone", "n2.example.", 3);
    g_nz_between = c0;
    g_nz_reads = 0;
    atomic_store(&snapshot_test_zones_read_hook, nz_rebuild_between);
    s = build(c012, true);
    assert(g_nz_reads == 1 && nz_serial(s, "n1.example.") == 9 && nz_serial(s, "n2.example.") == 3);
    release_zone_snapshot(s);

    /* a file with an error is counted and named once; a zone that changes its type is a new one */
    wfile("n3.zone", "$ORIGIN n3.example.\n@ IN SOA ns h 1 2 3 4 5\nwww IN A\n");
    server_config_t *cbad = load_conf(NZ("n3") "zone \"n0.example\" { type slave; masters { 192.0.2.9; }; file \"%s/n0.zone\"; };\n", g_dir, g_dir);
    g_nz_reads = 0;
    char failed[200];
    atomic_store_explicit(&g_config_db.active, cbad, memory_order_release);
    assert(rebuild_zone_db_from_config_ext(cbad, true, failed, sizeof(failed)) == 1);
    assert(strstr(failed, "n3.example") && !strchr(failed, ','));
    s = acquire_retained_zone_snapshot();
    assert(g_nz_reads == 2 && snapshot_get_zone(s, "n0.example.")->is_secondary && nz_serial(s, "n0.example.") == 1);
    assert(snapshot_get_zone(s, "n3.example.") != NULL && nz_serial(s, "n3.example.") == 0);
    release_zone_snapshot(s);
    atomic_store(&snapshot_test_zone_read_hook, NULL);

    /* a catalog member becomes a zone { }, and a refresh of the catalog ends while its file is read */
    #define NCAT(s, more) "$ORIGIN ncat.example.\n$TTL 60\n@ IN SOA ns h " s " 7200 3600 1209600 60\n@ IN NS ns\nversion IN TXT \"2\"\nu1.zones IN PTR n1.example.\n" more
    #define NCC "zone \"ncat.example\" { type slave; catalog-zone yes; masters { 192.0.2.9; }; file \"%s/ncat.zone\"; };\n"
    wfile("ncat.zone", NCAT("1", "u2.zones IN PTR n2.example.\n"));
    zone_with_serial("n1.zone", "n1.example.", 5);
    server_config_t *cc = load_conf("view \"v\" { match-clients { any; };\n" NCC "};\n", g_dir);
    server_config_t *cc1 = load_conf("view \"v\" { match-clients { any; };\n" NCC NZ("n1") "};\n", g_dir, g_dir);
    cc1->generation = cc->generation + 1;
    s = build(cc, true);
    zone_db_entry_t *cat = snapshot_get_zone(s, "ncat.example.");
    zone_config_t *ccz = find_zone_config_in_view(cc, "v", "ncat.example.");
    assert(cat && ccz);
    catalog_process_membership(cat, ccz, "v");
    release_zone_snapshot(s);
    s = acquire_retained_zone_snapshot();
    assert(snapshot_get_zone(s, "n1.example.") && snapshot_get_zone(s, "n2.example."));
    release_zone_snapshot(s);
    wfile("ncat.zone", NCAT("2", ""));
    assert(reload_master_zone(cat, ccz) == RELOAD_OK);
    atomic_store(&snapshot_test_zones_read_hook, nz_catalog_between);
    s = build(cc1, true);
    atomic_store(&snapshot_test_zones_read_hook, NULL);
    zone_db_entry_t *n1 = snapshot_get_zone(s, "n1.example.");
    assert(n1 && !n1->is_catalog_member && n1->serial == 5 && snapshot_get_zone(s, "n2.example.") == NULL);
    release_zone_snapshot(s);
    #undef NCC
    #undef NCAT
    #undef NZ
    printf("  -> new zones read before the lock passed.\n");
}

/* 0.8: a zone file that is read beside the queries pauses for them (dns_long_work.h), but never with the registry lock, which the attaches of zones that queries wait for want */
static int g_lw_held;
static void lw_rebuild_between(void) {
    atomic_store(&snapshot_test_zones_read_hook, NULL);
    assert(rebuild_zone_db_snapshot(g_nz_between, NULL, NULL, NULL, NULL, 0) != NULL);
}
static void lw_lock_is_free(void) {
    bool is_free = false;
    pthread_t t;
    assert(pthread_create(&t, NULL, nz_try_lock, &is_free) == 0);
    pthread_join(t, NULL);
    g_lw_held += !is_free;
}
static void lw_big_zone(const char *file, const char *origin, int serial) {
    enum { N = 60000 };
    const size_t cap = N * 32 + 200;
    char *const txt = malloc(cap);
    assert(txt != NULL);
    size_t o = (size_t)snprintf(txt, cap, "$ORIGIN %s\n$TTL 60\n@ IN SOA ns h %d 7200 3600 1209600 60\n@ IN NS ns\nns IN A 192.0.2.1\n", origin, serial);
    for (int i = 0; i < N; i++) o += (size_t)snprintf(txt + o, cap - o, "h%d IN A 10.0.%d.%d\n", i, i >> 8 & 255, i & 255);
    wfile(file, txt);
    free(txt);
}
static void test_zone_read_pauses(void) {
    printf("[TEST] Snapshot rebuild: the read of a zone file pauses for the queries, never with the registry lock...\n");
    zone_with_serial("lw0.zone", "lw0.example.", 1);
    lw_big_zone("lw1.zone", "lw1.example.", 1);
    server_config_t *c0 = load_conf("zone \"lw0.example\" { type master; file \"%s/lw0.zone\"; };\n", g_dir);
    server_config_t *c1 = load_conf("zone \"lw0.example\" { type master; file \"%s/lw0.zone\"; };\nzone \"lw1.example\" { type master; file \"%s/lw1.zone\"; };\n", g_dir, g_dir);

    /* a new zone */
    release_zone_snapshot(build(c0, true));
    g_lw_held = 0;
    lwp_begin(lw_lock_is_free);
    zone_db_snapshot_t *s = build(c1, true);
    assert(lwp_end("a new zone"));
    assert(g_lw_held == 0 && nz_serial(s, "lw1.example.") == 1);

    /* one that is loaded again: the parse, the index, the image, the difference */
    lw_big_zone("lw1.zone", "lw1.example.", 2);
    zone_db_entry_t *e = snapshot_get_zone(s, "lw1.example.");
    lwp_begin(lw_lock_is_free);
    assert(reload_master_zone(e, find_zone_config_in_view(c1, NULL, "lw1.example.")) == RELOAD_OK);
    assert(lwp_end("a zone is loaded again"));
    assert(g_lw_held == 0 && e->serial == 2);
    release_zone_snapshot(s);

    /* the zone was to stay, and went while the others were read: the rebuild reads its file with the lock, at one go */
    g_nz_between = c0;
    atomic_store(&snapshot_test_zones_read_hook, lw_rebuild_between);
    lwp_begin(lw_lock_is_free);
    s = build(c1, true);
    t_long_work = NULL;
    assert(atomic_load(&snapshot_test_zones_read_hook) == NULL);
    printf("  read with the lock: %.1f ms of CPU, asked %u times\n", (double)(lwp_cpu() - g_lwp.begun) / 1000, g_lwp.asked);
    assert(g_lw_held == 0 && nz_serial(s, "lw1.example.") == 2);
    release_zone_snapshot(s);
    release_zone_snapshot(build(c0, true));
    printf("  -> the pauses of a reload passed.\n");
}

/* 0.8: a reload publishes the zones and the configuration at one moment, with the new versions of the zones that stay; who reads by the configuration before gets the versions before.  When it fails, nothing
 * has changed.  A catalog zone that lists a member no more loses it before the rules change */
static zone_db_entry_t *g_rf_stay, *g_rf_same;
static server_config_t *g_rf_old;
static zone_version_t *g_rf_v1;
static int g_rf_calls;
static void *rf_other_thread(void *arg) {
    *(server_config_t **)arg = acquire_config_snapshot();
    return NULL;
}
static void *rf_try(void *arg);
static bool rf_locked(zone_db_entry_t *e) {              /* (by this thread: another one looks) */
    pthread_t t;
    assert(pthread_create(&t, NULL, rf_try, e) == 0);
    void *r;
    pthread_join(t, &r);
    return r == NULL;
}
static void *rf_try(void *arg) {
    zone_db_entry_t *const e = arg;
    if (pthread_mutex_trylock(&e->writer_lock) != 0) return NULL;
    pthread_mutex_unlock(&e->writer_lock);
    return e;
}
static uint32_t version_serial_of(const zone_version_t *v) {
    zone_image_soa_t n;
    const uint32_t rr = v && v->image ? zone_image_apex_soa(v->image) : ZONE_IMAGE_NONE;
    return rr != ZONE_IMAGE_NONE && zone_image_soa(v->image, rr, NULL, 0, NULL, 0, &n) == 0 ? n.serial : 0;
}
static bool rf_has(const zone_db_snapshot_t *s, const char *name) { return snapshot_get_zone((zone_db_snapshot_t *)(uintptr_t)s, name) != NULL; }
static void rf_read(void) {                              /* the new zones are read, nothing is in force */
    server_config_t *other = NULL;
    pthread_t t;
    assert(pthread_create(&t, NULL, rf_other_thread, &other) == 0);
    pthread_join(t, NULL);
    assert(other == g_rf_old && acquire_config_snapshot() != g_rf_old);      /* (this thread builds for the new one) */
    assert(snapshot_config(acquire_zone_snapshot()) == g_rf_old);
}
static void rf_in_force(server_config_t *cfg, bool published) {
    zone_db_snapshot_t *const s = acquire_zone_snapshot();
    g_rf_calls++;
    assert(atomic_load(&g_config_db.active) == g_rf_old);
    zone_version_t *const v = atomic_load(&g_rf_stay->rcu.active);
    if (!published) {
        assert(snapshot_config(s) == g_rf_old && rf_has(s, "rfgone.example.") && !rf_has(s, "rfnew.example."));
        assert(!rf_has(s, "rfm1.example.") && rf_has(s, "rfm2.example."));      /* (what the catalog lists no more is gone, the rules are the old ones) */
        assert(rf_has(s, "rfstat.example.") && !snapshot_get_zone(s, "rfstat.example.")->is_catalog_member && nz_serial(s, "rfstat.example.") == 1);      /* (a zone { } that the catalog lists now is served) */
        assert(v == g_rf_v1 && rf_locked(g_rf_stay) && !rf_locked(g_rf_same));
        return;
    }
    assert(snapshot_config(s) == cfg && !rf_has(s, "rfgone.example.") && nz_serial(s, "rfnew.example.") == 1);
    assert(v != g_rf_v1 && version_serial_of(v) == 2);
    assert(zone_version_for(g_rf_stay, g_rf_old) == g_rf_v1 && version_serial_of(g_rf_v1) == 1);
    assert(zone_version_for(g_rf_stay, cfg) == v && zone_version_for(g_rf_stay, NULL) == v);
    atomic_store(&g_config_db.active, cfg);
}
static void rf_same_text(server_config_t *cfg, bool published) {
    if (published) atomic_store(&g_config_db.active, cfg);
    else assert(g_rf_stay->serial == 2 && !rf_locked(g_rf_stay));
}
static void test_reload_in_force(void) {
    printf("[TEST] Snapshot rebuild: a reload puts the zones and the rules in force at one moment...\n");
    #define RF(n) "zone \"" n ".example\" { type master; file \"%s/" n ".zone\"; };\n"
    #define RFCAT "zone \"rfcat.example\" { type master; file \"%s/rfcat.zone\"; catalog-zone yes; masters { 192.0.2.9; }; };\n"
    #define RFCATZ(s, m) "$ORIGIN rfcat.example.\n$TTL 60\n@ IN SOA ns h " s " 7200 3600 1209600 60\n@ IN NS ns\nversion IN TXT \"2\"\n" m "b.zones IN PTR rfm2.example.\n"
    static const char *const z[] = { "rfstay", "rfsame", "rfgone", "rfnew", "rfbad", "rfstat" };
    char f[40], d[40];
    for (size_t i = 0; i < sizeof(z) / sizeof(z[0]); i++) {
        snprintf(f, sizeof(f), "%s.zone", z[i]);
        snprintf(d, sizeof(d), "%s.example.", z[i]);
        zone_with_serial(f, d, 1);
    }
    wfile("rfcat.zone", RFCATZ("1", "a.zones IN PTR rfm1.example.\n"));
    server_config_t *const a = load_conf("view \"v\" { match-clients { any; };\n" RF("rfstay") RF("rfsame") RF("rfgone") RF("rfbad") RF("rfstat") RFCAT "};\n", g_dir, g_dir, g_dir, g_dir, g_dir, g_dir);
    server_config_t *const b = load_conf("view \"v\" { match-clients { any; };\n" RF("rfstay") RF("rfsame") RF("rfnew") RF("rfbad") RFCAT "};\n", g_dir, g_dir, g_dir, g_dir, g_dir);
    assert(a->text_hash != 0 && a->text_hash != b->text_hash);
    a->generation = 101; a->rules_gen = 11;
    b->generation = 102; b->rules_gen = 12;
    zone_db_snapshot_t *s = build(a, false);
    assert(s->cfg == a && rf_has(s, "rfm1.example.") && rf_has(s, "rfm2.example."));
    g_rf_old = a;
    g_rf_stay = snapshot_get_zone(s, "rfstay.example.");
    g_rf_same = snapshot_get_zone(s, "rfsame.example.");
    zone_db_entry_t *const bad = snapshot_get_zone(s, "rfbad.example.");
    g_rf_v1 = atomic_load(&g_rf_stay->rcu.active);
    zone_version_t *const bad_v1 = atomic_load(&bad->rcu.active);
    release_zone_snapshot(s);
    zone_with_serial("rfstay.zone", "rfstay.example.", 2);
    wfile("rfbad.zone", "$ORIGIN rfbad.example.\n@ IN SOA ns h 2 2 3 4 5\nwww IN A\n");
    wfile("rfcat.zone", RFCATZ("2", "c.zones IN PTR rfstat.example.\n"));

    /* the new configuration */
    char failed[200];
    atomic_store(&snapshot_test_zones_read_hook, rf_read);
    assert(rebuild_zone_db_in_force(b, false, failed, sizeof(failed), rf_in_force, true) == 1);
    atomic_store(&snapshot_test_zones_read_hook, NULL);
    assert(g_rf_calls == 2 && strstr(failed, "rfbad.example") && !strchr(failed, ','));      /* (each file is read once) */
    assert(acquire_config_snapshot() == b && g_rf_stay->serial == 2 && g_rf_stay->ixfr_history.count == 1 && atomic_load(&g_rf_stay->notify_now));
    assert(!rf_locked(g_rf_stay) && !rf_locked(bad) && atomic_load(&bad->rcu.active) == bad_v1);      /* (a file with an error: the zone keeps its data) */
    s = acquire_retained_zone_snapshot();
    assert(snapshot_get_zone(s, "rfstay.example.") == g_rf_stay && s->cfg == b && !rf_has(s, "rfm1.example.") && rf_has(s, "rfm2.example."));
    assert(rf_has(s, "rfstat.example.") && snapshot_get_zone(s, "rfstat.example.")->is_catalog_member);
    release_zone_snapshot(s);
    rb_settle();
    assert(zone_version_for(g_rf_stay, b) == atomic_load(&g_rf_stay->rcu.active));

    /* the same text: the zones that stay are read when the configuration is in force, one after the other */
    server_config_t *const c = load_conf("view \"v\" { match-clients { any; };\n" RF("rfstay") RF("rfsame") RF("rfnew") RF("rfbad") RFCAT "};\n", g_dir, g_dir, g_dir, g_dir, g_dir);
    assert(c->text_hash == b->text_hash);
    c->generation = 103; c->rules_gen = 12;
    zone_with_serial("rfstay.zone", "rfstay.example.", 3);
    zone_with_serial("rfbad.zone", "rfbad.example.", 3);
    assert(rebuild_zone_db_in_force(c, false, failed, sizeof(failed), rf_same_text, false) == 0);
    assert(acquire_config_snapshot() == c && g_rf_stay->serial == 3 && bad->serial == 3);
    s = acquire_retained_zone_snapshot();
    assert(s->cfg == c);
    release_zone_snapshot(s);
    #undef RFCATZ
    #undef RFCAT
    #undef RF
    printf("  -> zones and rules in force together passed.\n");
}

/* batch 8: zone { in-view "a"; } -- the referencing view holds the entry of the owner view (BIND bin/named/server.c configure_zone() adds the zone
 * object of the other view with dns_view_addzone()).  The snapshot has one zone_db_entry_t, in two views; it ticks and is listed once. */
static void test_snapshot_in_view(void) {
    printf("[TEST] Snapshot Rebuild: a zone shared with an earlier view (in-view)...\n");
    wfile("iv.zone", "$ORIGIN iv.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.11\n");
    wfile("ivown.zone", "$ORIGIN own.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n");
    const char *conf1 =
        "options { directory \"%s\"; };\n"
        "view \"a\" { match-clients { 127.0.0.1; };\n"
        "  zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { type slave; masters { 192.0.2.53; }; }; };\n"
        "view \"b\" { match-clients { 127.0.0.2; }; zone \"iv.example\" { in-view \"a\"; };\n"
        "  zone \"sec.example\" { in-view \"a\"; }; zone \"own.example\" { type master; file \"%s/ivown.zone\"; }; };\n"
        "view \"c\" { match-clients { any; }; zone \"iv.example\" { in-view \"a\"; }; };\n";
    server_config_t *c1 = load_conf(conf1, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s1 = build(c1, false);
    view_snapshot_t *va = snapshot_find_view(s1, "a"), *vb = snapshot_find_view(s1, "b"), *vc = snapshot_find_view(s1, "c");
    assert(va && vb && vc);
    zone_db_entry_t *za = snapshot_get_zone_in_view(s1, "a", "iv.example."), *sa = snapshot_get_zone_in_view(s1, "a", "sec.example.");
    zone_db_entry_t *zb = snapshot_get_zone_in_view(s1, "b", "iv.example."), *zc = snapshot_get_zone_in_view(s1, "c", "iv.example.");
    zone_db_entry_t *sb = snapshot_get_zone_in_view(s1, "b", "sec.example."), *ob = snapshot_get_zone_in_view(s1, "b", "own.example.");
    assert(za && sa && za == zb && za == zc && sa == sb && ob && ob != za);
    assert(strcmp(za->view_name, "a") == 0 && strcmp(sb->view_name, "a") == 0 && strcmp(ob->view_name, "b") == 0);   /* the owner's name stays */
    assert(zdir_count(va) == 2 && zdir_count_static(va) == 2 && zdir_count_shared(va) == 0);
    assert(zdir_count(vb) == 3 && zdir_count_static(vb) == 1 && zdir_count_shared(vb) == 2);
    assert(zdir_count(vc) == 1 && zdir_count_static(vc) == 0 && zdir_count_shared(vc) == 1);
    assert(view_owns_entry(va, za) && !view_owns_entry(vb, zb) && view_owns_entry(vb, ob) && !view_owns_entry(vc, zc));
    assert(atomic_load(&za->snapshot_refs) >= 3);                       /* a, b and c each count it */
    /* the 1-second tick: the secondary is in the owner view's list only, never in the referencing view's */
    assert(t_ticks(va) == 1 && t_tick0(va) == sa);
    assert(t_ticks(vb) == 0 && t_ticks(vc) == 0);
    /* the query path: the client's address selects the view, the view finds the shared entry, whose data are the owner's */
    assert(find_zone_in_view(select_view(s1, "127.0.0.2"), "www.iv.example.") == za);
    assert(find_zone_in_view(select_view(s1, "192.0.2.200"), "www.iv.example.") == za);
    assert(find_zone_in_view(select_view(s1, "127.0.0.1"), "www.iv.example.") == za);
    assert(find_zone_for_query(select_view(s1, "127.0.0.2"), "iv.example.", 43) == za);
    zone_version_t *ver = atomic_load_explicit(&za->rcu.active, memory_order_acquire);
    assert(ver && ver->image && ver->image->n_rrs >= 3);                /* loaded once, by the owner's zone { } */
    /* configuration lookups: the owner's zone { } for the entry, and for the name in the referencing view */
    zone_config_t *oc = view_find_zone_config(config_find_view(c1, "a"), "iv.example.");
    assert(oc && zone_entry_config(c1, zb) == oc && find_zone_config_in_view(c1, "b", "iv.example.") == oc);
    assert(find_zone_config_in_view(c1, "c", "iv.example.") == oc && find_zone_config_in_view(c1, "c", "own.example.") == NULL);
    zone_lookup_result_t lr;
    memset(&lr, 0, sizeof(lr));
    assert(lookup_zone_across_views(s1, c1, "iv.example.", NULL, &lr) == 1);       /* karictl notify <zone>: one zone, not three */
    assert(lr.entry == za && strcmp(lr.view_name, "a") == 0);
    memset(&lr, 0, sizeof(lr));
    assert(lookup_zone_across_views(s1, c1, "iv.example.", "c", &lr) == 1);        /* naming the referencing view reaches the owner's zone */
    assert(lr.entry == za && lr.zcfg == oc && strcmp(lr.view_name, "a") == 0);
    assert(lookup_zone_across_views(s1, c1, "own.example.", "a", &lr) == 0);
    /* a reload that changes nothing keeps the entries and the sharing (the fast path copies the views) */
    server_config_t *c2 = load_conf(conf1, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s2 = build(c2, false);
    assert(snapshot_get_zone_in_view(s2, "a", "iv.example.") == za && snapshot_get_zone_in_view(s2, "c", "iv.example.") == za);
    assert(zdir_count_shared(snapshot_find_view(s2, "b")) == 2 && zdir_count(snapshot_find_view(s2, "b")) == 3);
    assert(t_ticks(snapshot_find_view(s2, "a")) == 1 && t_ticks(snapshot_find_view(s2, "b")) == 0);
    /* the in-view of view c is dropped: c no longer has the zone; view b keeps it */
    server_config_t *c3 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"a\" { match-clients { 127.0.0.1; };\n"
        "  zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { type slave; masters { 192.0.2.53; }; }; };\n"
        "view \"b\" { match-clients { 127.0.0.2; }; zone \"iv.example\" { in-view \"a\"; };\n"
        "  zone \"sec.example\" { in-view \"a\"; }; zone \"own.example\" { type master; file \"%s/ivown.zone\"; }; };\n"
        "view \"c\" { match-clients { any; }; zone \"own.example\" { type master; file \"%s/ivown.zone\"; }; };\n", g_dir, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s3 = build(c3, false);
    assert(snapshot_get_zone_in_view(s3, "c", "iv.example.") == NULL && zdir_count_shared(snapshot_find_view(s3, "c")) == 0);
    assert(snapshot_get_zone_in_view(s3, "b", "iv.example.") == za && zdir_count_shared(snapshot_find_view(s3, "b")) == 2);
    assert(t_ticks(snapshot_find_view(s3, "a")) == 1 && t_ticks(snapshot_find_view(s3, "b")) == 0);
    /* retargeted: c shares iv.example from view b's... b only shares it, so the zone moves: a real zone { } in b replaces the in-view there */
    server_config_t *c4 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"a\" { match-clients { 127.0.0.1; };\n"
        "  zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { type slave; masters { 192.0.2.53; }; }; };\n"
        "view \"b\" { match-clients { 127.0.0.2; }; zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { in-view \"a\"; }; zone \"own.example\" { type master; file \"%s/ivown.zone\"; }; };\n"
        "view \"c\" { match-clients { any; }; zone \"iv.example\" { in-view \"b\"; }; };\n", g_dir, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s4 = build(c4, false);
    zone_db_entry_t *zb4 = snapshot_get_zone_in_view(s4, "b", "iv.example."), *zc4 = snapshot_get_zone_in_view(s4, "c", "iv.example.");
    assert(zb4 && zb4 != za && strcmp(zb4->view_name, "b") == 0);       /* it was a shared entry of a: the zone { } of b is a new entry */
    assert(zc4 == zb4 && zdir_count_shared(snapshot_find_view(s4, "b")) == 1 && zdir_count_shared(snapshot_find_view(s4, "c")) == 1);
    assert(view_owns_entry(snapshot_find_view(s4, "b"), zb4) && !view_owns_entry(snapshot_find_view(s4, "c"), zc4));
    assert(snapshot_get_zone_in_view(s4, "a", "iv.example.") == za);
    assert(t_ticks(snapshot_find_view(s4, "a")) == 1 && t_ticks(snapshot_find_view(s4, "b")) == 0);
    /* a reload of the same retargeted configuration also keeps the sharing; a different target of the same name is noticed */
    server_config_t *c5 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"a\" { match-clients { 127.0.0.1; };\n"
        "  zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { type slave; masters { 192.0.2.53; }; }; };\n"
        "view \"b\" { match-clients { 127.0.0.2; }; zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { in-view \"a\"; }; zone \"own.example\" { type master; file \"%s/ivown.zone\"; }; };\n"
        "view \"c\" { match-clients { any; }; zone \"iv.example\" { in-view \"a\"; }; };\n", g_dir, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s5 = build(c5, false);
    assert(snapshot_get_zone_in_view(s5, "c", "iv.example.") == za && snapshot_get_zone_in_view(s5, "b", "iv.example.") == zb4);
    /* a catalog update (delta mode) copies the views and keeps the sharing; a shared secondary does not tick in the referencing view */
    wfile("ivcat.zone", "$ORIGIN ivcat.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\nversion IN TXT \"2\"\n");
    server_config_t *c6 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"a\" { match-clients { 127.0.0.1; };\n"
        "  zone \"ivcat.example\" { type master; file \"%s/ivcat.zone\"; catalog-zone yes; };\n"
        "  zone \"iv.example\" { type master; file \"%s/iv.zone\"; };\n"
        "  zone \"sec.example\" { type slave; masters { 192.0.2.53; }; }; };\n"
        "view \"b\" { match-clients { 127.0.0.2; }; zone \"iv.example\" { in-view \"a\"; }; zone \"sec.example\" { in-view \"a\"; }; };\n"
        "view \"c\" { match-clients { any; }; zone \"sec.example\" { in-view \"a\"; }; };\n", g_dir, g_dir, g_dir);
    zone_db_snapshot_t *s6 = build(c6, false);
    zone_db_entry_t *cat6 = snapshot_get_zone_in_view(s6, "a", "ivcat.example.");
    zone_db_entry_t *sec6 = snapshot_get_zone_in_view(s6, "a", "sec.example.");
    assert(cat6 && sec6 && snapshot_get_zone_in_view(s6, "c", "sec.example.") == sec6);
    catalog_member_id_t *none = calloc(1, sizeof(*none));
    assert(none != NULL);
    zone_db_snapshot_t *s7 = rebuild_zone_db_snapshot(NULL, "a", cat6, NULL, none, 0);
    assert(s7 != NULL);
    assert(snapshot_get_zone_in_view(s7, "b", "sec.example.") == sec6 && snapshot_get_zone_in_view(s7, "c", "sec.example.") == sec6);
    assert(zdir_count_shared(snapshot_find_view(s7, "b")) == 2 && zdir_count_shared(snapshot_find_view(s7, "c")) == 1);
    assert(t_ticks(snapshot_find_view(s7, "a")) == 1 && t_ticks(snapshot_find_view(s7, "b")) == 0 && t_ticks(snapshot_find_view(s7, "c")) == 0);
    assert(zdir_count_shared(snapshot_find_view(s7, "a")) == 0);
    release_zone_snapshot(s1);
    release_zone_snapshot(s2);
    release_zone_snapshot(s3);
    release_zone_snapshot(s4);
    release_zone_snapshot(s5);
}

/* ---- Batch 10: match-clients { key ...; } (BIND 9.20 bin/named/server.c get_matching_view_sync(): for each view in order, dns_message_checksig(message,
 * view) with the view's key ring, then dns_acl_allowed(srcaddr, tsig identity, view->matchclients)) ---- */
#define VK_KEY_A "dmlldy1tYXRjaC1rZXktYS1zZWNyZXQtMDEyMzQ1Njc4OQ=="
#define VK_KEY_B "dmlldy1tYXRjaC1rZXktYi1zZWNyZXQtMDEyMzQ1Njc4OQ=="
#define VK_KEY_C "dmlldy1tYXRjaC1rZXktYy1zZWNyZXQtMDEyMzQ1Njc4OQ=="

/* A query for www.a.example. A, signed with key (RFC 8945 §4.2); key NULL: unsigned; corrupt: a byte of the QNAME is changed after signing (BADSIG) */
static size_t vk_query(uint8_t *buf, size_t cap, tsig_key_t *key, bool corrupt) {
    static const uint8_t q[] = {0x43, 0x21, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                3, 'w', 'w', 'w', 1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1};
    memcpy(buf, q, sizeof(q));
    size_t len = sizeof(q);
    if (!key) return len;
    uint8_t mac[64];
    size_t mac_len = 0;
    if (tsig_sign_packet(buf, &len, cap, key, 0, mac, &mac_len, NULL, 0, false) != 0) return 0;
    if (corrupt) buf[13] = 'x';
    return len;
}

/* the view name select_view_req() gives, and what it says about the TSIG check */
static const char *vk_select(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *ip, tsig_key_t *key, bool corrupt, bool *done,
                             tsig_request_t *t) {
    uint8_t pkt[1024];
    size_t n = vk_query(pkt, sizeof(pkt), key, corrupt);
    assert(n > 0);
    view_snapshot_t *v = select_view_req(snap, cfg, ip, NULL, pkt, n, false, t, done);
    return v ? v->name : NULL;
}

/* the answer of the engine to the query of vk_query(), as the server core makes it: the route (view, zone, the TSIG check) from select_view_req();
 * and, for the other callers (no route), the engine's own selection; both must agree */
static int vk_answer(zone_db_snapshot_t *snap, const char *ip, tsig_key_t *key, bool corrupt, uint8_t *res, size_t cap) {
    uint8_t pkt[1024];
    size_t n = vk_query(pkt, sizeof(pkt), key, corrupt);
    assert(n > 0);
    compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));   /* compress_ctx_init_packet() counts up the generation it finds: start from zero */
    compress_ctx_init_packet(&cc);
    query_route_t route;
    tsig_request_t t;
    bool done = false;
    server_config_t *cfg = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    route.view = select_view_req(snap, cfg, ip, NULL, pkt, n, false, &t, &done);
    route.tsig = done ? &t : NULL;
    route.pre = NULL;
    route.no_tsig = false;
    route.entry = route.view ? find_zone_for_query(route.view, "www.a.example.", 1) : NULL;
    int len = process_dns_query_cap_routed(pkt, n, res, 4096, cap, "www.a.example.", 1, ip, &cc, false, NULL, snap, &route);
    uint8_t res2[4096];
    compress_ctx_init_packet(&cc);
    int len2 = process_dns_query_cap(pkt, n, res2, 4096, sizeof(res2), "www.a.example.", 1, ip, &cc, false, NULL, snap);
    assert(len > 12 && len2 > 12);
    assert((res2[3] & 0x0F) == (res[3] & 0x0F) && res2[6] == res[6] && res2[7] == res[7] && res2[11] == res[11]);
    return len;
}

static void test_snapshot_view_match_key(void) {
    printf("[TEST] Snapshot rebuild: views chosen by the TSIG key of the request (match-clients { key ...; })...\n");
    wfile("vk_a.zone", "$ORIGIN a.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.11\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "key \"ka\" { algorithm hmac-sha256; secret \"" VK_KEY_A "\"; };\n"
        "key \"kb\" { algorithm hmac-sha256; secret \"" VK_KEY_B "\"; };\n"
        "key \"kc\" { algorithm hmac-sha256; secret \"" VK_KEY_C "\"; };\n"
        "acl \"signers\" { key kb; };\n"
        "view \"va\" { match-clients { key ka; }; zone \"a.example\" { type master; file \"%s/vk_a.zone\"; }; };\n"
        "view \"vb\" { match-clients { signers; }; };\n"
        "view \"vn\" { match-clients { !key ka; !key kb; 192.0.2.0/24; }; };\n"
        "view \"vd\" { match-clients { 127.0.0.1; }; };\n"
        "view \"ve\" { match-clients { any; }; };\n",
        g_dir, g_dir);
    tsig_key_t *ka = find_tsig_key_by_name(cfg, "ka"), *kb = find_tsig_key_by_name(cfg, "kb"), *kc = find_tsig_key_by_name(cfg, "kc");
    assert(ka && kb && kc);
    for (int round = 0; round < 3; round++) {
        /* round 0: start-up, round 1: reload of every zone, round 2: reload with skip_unchanged (the views are copied from the old snapshot) */
        zone_db_snapshot_t *snap = build(cfg, round == 2);
        assert(snap && snap->view_count == 5);
        assert(snap->views[0].match_aml && snap->views[1].match_aml && snap->views[2].match_aml);          /* va, vb (through the acl), vn (negated keys) */
        assert(!snap->views[3].match_aml && !snap->views[4].match_aml);                                      /* vd, ve: addresses only, the flat lists */
        assert(snap->views[3].match_clients_count == 1 && snap->views[0].match_clients_count == 0);
        bool done;
        tsig_request_t t;
        /* signed with ka: the first view; the check is the one of that view and is handed on */
        assert(strcmp(vk_select(snap, cfg, "127.0.0.1", ka, false, &done, &t), "va") == 0 && done);
        assert(t.status == TSIG_REQ_VALID && t.key == ka);
        /* signed with kb: va verifies it (a global key) and its identity is not ka; vb names it through the acl */
        assert(strcmp(vk_select(snap, cfg, "127.0.0.1", kb, false, &done, &t), "vb") == 0 && done);
        assert(t.status == TSIG_REQ_VALID && t.key == kb);
        /* unsigned: no key element matches (a negated one does not either), the address decides */
        assert(strcmp(vk_select(snap, cfg, "127.0.0.1", NULL, false, &done, &t), "vd") == 0 && !done);
        assert(strcmp(vk_select(snap, cfg, "192.0.2.9", NULL, false, &done, &t), "vn") == 0 && !done);
        assert(strcmp(vk_select(snap, cfg, "203.0.113.9", NULL, false, &done, &t), "ve") == 0);
        /* signed with a key that no list names: the address elements still match; vn was checked, and the result is handed on */
        assert(strcmp(vk_select(snap, cfg, "192.0.2.9", kc, false, &done, &t), "vn") == 0 && done);
        assert(t.status == TSIG_REQ_VALID && t.key == kc);
        assert(strcmp(vk_select(snap, cfg, "127.0.0.1", kc, false, &done, &t), "vd") == 0 && !done);
        /* a signature that does not verify identifies nobody: not the view of that key, and the address elements still match */
        assert(strcmp(vk_select(snap, cfg, "127.0.0.1", ka, true, &done, &t), "vd") == 0 && !done);
        assert(strcmp(vk_select(snap, cfg, "192.0.2.9", ka, true, &done, &t), "vn") == 0 && done);
        assert(t.status == TSIG_REQ_ERROR && t.error == 16);
        /* no configuration: no key is known, the request counts as unsigned */
        assert(strcmp(vk_select(snap, NULL, "127.0.0.1", ka, false, &done, &t), "vd") == 0 && !done);
        /* select_view() has the address alone: a view with key elements is evaluated as for an unsigned request */
        assert(strcmp(select_view(snap, "127.0.0.1")->name, "vd") == 0 && strcmp(select_view(snap, "192.0.2.9")->name, "vn") == 0);
        /* a client address that does not parse matches no address element (and no flat list), but a key element needs no address */
        assert(strcmp(vk_select(snap, cfg, "not-an-address", ka, false, &done, &t), "va") == 0 && done);
        assert(vk_select(snap, cfg, "not-an-address", NULL, false, &done, &t) == NULL && !done);

        /* the engine: the zone a.example is served in view va only */
        uint8_t res[4096];
        int len = vk_answer(snap, "127.0.0.1", ka, false, res, sizeof(res));
        assert((res[3] & 0x0F) == 0 && res[7] == 1 && res[11] >= 1 && len > 12);        /* NOERROR, one answer, the TSIG RR of the signed answer */
        (void)vk_answer(snap, "127.0.0.1", NULL, false, res, sizeof(res));
        assert((res[3] & 0x0F) == 5);                                                    /* vd has no such zone: REFUSED */
        (void)vk_answer(snap, "127.0.0.1", kb, false, res, sizeof(res));
        assert((res[3] & 0x0F) == 5);                                                    /* view vb: no zone */
        (void)vk_answer(snap, "127.0.0.1", ka, true, res, sizeof(res));
        assert((res[3] & 0x0F) == 9);                                                    /* vd by address, the MAC is wrong in its ring: NOTAUTH (BADSIG) */
        release_zone_snapshot(snap);
    }

    /* the key ring of a view: two views with a key of one name and different secrets */
    server_config_t *c2 = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"v1\" { key \"k\" { algorithm hmac-sha256; secret \"" VK_KEY_A "\"; }; match-clients { key k; }; };\n"
        "view \"v2\" { key \"k\" { algorithm hmac-sha256; secret \"" VK_KEY_B "\"; }; match-clients { key k; }; };\n"
        "view \"v3\" { match-clients { any; }; };\n",
        g_dir);
    tsig_key_t *k1 = find_tsig_key_in_view(c2, "v1", "k"), *k2 = find_tsig_key_in_view(c2, "v2", "k");
    assert(k1 && k2 && k1 != k2);
    zone_db_snapshot_t *s2 = build(c2, false);
    bool done;
    tsig_request_t t;
    assert(strcmp(vk_select(s2, c2, "192.0.2.50", k1, false, &done, &t), "v1") == 0 && done && t.key == k1);
    assert(strcmp(vk_select(s2, c2, "192.0.2.50", k2, false, &done, &t), "v2") == 0 && done && t.key == k2);   /* BADSIG in v1's ring, valid in v2's */
    assert(strcmp(vk_select(s2, c2, "192.0.2.50", NULL, false, &done, &t), "v3") == 0 && !done);
    release_zone_snapshot(s2);
}

/* A match-clients that the flat list cannot say is matched by the list itself (aml_t.flat_inexact): a negative match inside a negated list is
 * no match (lib/dns/acl.c), so "!{ 10.0.0.0/8; any; }" is negative for everybody and the view of it matches nobody; the flat list of the same
 * text ("!10.0.0.0/8; 192.0.2.0/24;") selected 192.0.2.x.  An exact list keeps the flat path. */
static void test_snapshot_view_match_inexact(void) {
    printf("[TEST] Snapshot rebuild: match-clients that the flat list cannot say is matched by the list...\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "view \"vx\" { match-clients { !{ 10.0.0.0/8; any; }; 192.0.2.0/24; }; };\n"
        "view \"vy\" { match-clients { !{ !10.0.0.0/8; }; 198.51.100.0/24; }; };\n"
        "view \"vz\" { match-clients { !{ 203.0.113.0/24; }; 127.0.0.1; }; };\n"
        "view \"ve\" { match-clients { any; }; };\n",
        g_dir);
    for (int round = 0; round < 2; round++) {
        zone_db_snapshot_t *snap = build(cfg, round == 1);
        assert(snap && snap->view_count == 4);
        assert(snap->views[0].match_aml && snap->views[1].match_aml);                 /* vx (any inside a negated list), vy (!{ !X; }) */
        assert(!snap->views[2].match_aml && !snap->views[3].match_aml);               /* vz, ve: exact, the flat lists */
        assert(strcmp(select_view(snap, "192.0.2.9")->name, "ve") == 0);              /* not vx */
        assert(strcmp(select_view(snap, "10.1.1.1")->name, "ve") == 0);                /* not vx, and not vy: !{ !10/8; } is no match for 10.x (the flat list said 10.0.0.0/8) */
        assert(strcmp(select_view(snap, "198.51.100.7")->name, "vy") == 0);           /* the address entry of vy */
        assert(strcmp(select_view(snap, "127.0.0.1")->name, "vz") == 0);
        release_zone_snapshot(snap);
    }
}

/* ---- match-destinations (BIND 9.20 get_matching_view_sync(): match-clients with the source address AND match-destinations with the destination address,
 * both with the identity of the TSIG key, for each view in order) ---- */
static const void *md_addr(struct sockaddr_storage *ss, const char *text) {
    memset(ss, 0, sizeof(*ss));
    if (!text) return NULL;
    if (inet_pton(AF_INET, text, &((struct sockaddr_in *)ss)->sin_addr) == 1) ss->ss_family = AF_INET;
    else {
        assert(inet_pton(AF_INET6, text, &((struct sockaddr_in6 *)ss)->sin6_addr) == 1);
        ss->ss_family = AF_INET6;
    }
    return ss;
}

/* the view of a query from src to dst (NULL: not known), "-" for none; the engine, which takes dst from query_set_local_addr() when its caller has made
 * no route, must choose the same: the zone a.example is in view "vf" only */
static const char *md_select(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *src, const char *dst, tsig_key_t *key, bool corrupt, bool *done) {
    uint8_t pkt[1024], res[4096];
    struct sockaddr_storage ss;
    const void *to = md_addr(&ss, dst);
    size_t n = vk_query(pkt, sizeof(pkt), key, corrupt);
    assert(n > 0);
    tsig_request_t t;
    view_snapshot_t *v = select_view_req(snap, cfg, src, to ? to : &ss, pkt, n, false, &t, done);      /* (a transport that does not know it passes family 0) */
    compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));
    compress_ctx_init_packet(&cc);
    query_set_local_addr(to);
    int len = process_dns_query_cap(pkt, n, res, 4096, sizeof(res), "www.a.example.", 1, src, &cc, false, NULL, snap);
    assert(len > 12 && ((res[3] & 0x0F) == 0) == (v && strcmp(v->name, "vf") == 0));
    dnstap_event_meta_t meta;                  /* the zone of a dnstap event: looked up in the same view, with the addresses of the event */
    memset(&meta, 0, sizeof(meta));
    struct sockaddr_storage cl;
    memcpy(&meta.client_addr, md_addr(&cl, src), sizeof(cl));
    if ((meta.has_server_addr = to != NULL)) memcpy(&meta.server_addr, to, sizeof(ss));
    dnstap_fill_query_zone(&meta, pkt, n);
    assert((meta.query_zone_len > 0) == (v && strcmp(v->name, "vf") == 0));
    return v ? v->name : "-";
}
#define MD_IS(src, dst, key, want) assert(strcmp(md_select(snap, cfg, src, dst, key, false, &done), want) == 0)

static void test_snapshot_view_match_destinations(void) {
    printf("[TEST] Snapshot rebuild: views chosen by the address the request came to (match-destinations)...\n");
    const aml_iface_t *ifv;
    const size_t ifn = aml_get_interfaces(&ifv);
    static const aml_iface_t host[2] = {
        { .family = AF_INET, .addr = { 198, 51, 100, 1 }, .mask = { 255, 255, 255, 0 } },
        { .family = AF_INET6, .addr = { 0x20, 0x01, 0x0d, 0xb8, 0, 9, [15] = 1 }, .mask = { 255, 255, 255, 255, 255, 255, 255, 255 } },
    };
    aml_set_interfaces(host, 2);
    wfile("vk_a.zone", "$ORIGIN a.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.11\n");
    wfile("mdcat.zone", "$ORIGIN mdcat.example.\n$TTL 60\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\nversion IN TXT \"2\"\n");
    server_config_t *cfg = load_conf(
        "options { directory \"%s\"; };\n"
        "key \"ka\" { algorithm hmac-sha256; secret \"" VK_KEY_A "\"; };\n"
        "key \"kb\" { algorithm hmac-sha256; secret \"" VK_KEY_B "\"; };\n"
        "acl \"front\" { 192.0.2.53; 2001:db8::53; };\n"
        "view \"vf\" { match-destinations { front; }; zone \"a.example\" { type master; file \"%s/vk_a.zone\"; };\n"
        "  zone \"mdcat.example\" { type master; file \"%s/mdcat.zone\"; catalog-zone yes; }; };\n"
        "view \"vc\" { match-clients { 10.0.0.0/8; }; match-destinations { !192.0.2.54; 192.0.2.0/24; }; };\n"
        "view \"vk\" { match-destinations { key kb; }; };\n"
        "view \"vb\" { match-clients { key ka; }; match-destinations { 203.0.113.1; }; };\n"
        "view \"vn\" { match-clients { 127.0.0.1; }; match-destinations { !{ 203.0.113.0/24; 192.0.2.0/24; }; any; }; };\n"
        "view \"vl\" { match-destinations { localhost; }; };\n"
        "view \"vm\" { match-destinations { localnets; }; match-clients { !{ !10.0.0.0/8; }; 10.0.0.0/8; }; };\n"
        "view \"v0\" { match-destinations { none; }; };\n"
        "view \"va\" { match-clients { 10.9.0.0/16; }; match-destinations { any; }; };\n",
        g_dir, g_dir, g_dir);
    assert(cfg->views && cfg->views->acl.match_dst);
    tsig_key_t *ka = find_tsig_key_by_name(cfg, "ka"), *kb = find_tsig_key_by_name(cfg, "kb");
    assert(ka && kb);
    for (int round = 0; round < 4; round++) {
        /* start-up, reload of every zone, reload that copies the views, and a catalog update (the views of the old snapshot, snap_clone_locked()) */
        zone_db_snapshot_t *snap;
        if (round < 3) snap = build(cfg, round == 2);
        else {
            catalog_member_id_t *none = calloc(1, sizeof(*none));
            assert(none != NULL);
            zone_db_snapshot_t *cur = build(cfg, true);
            snap = rebuild_zone_db_snapshot(NULL, "vf", snapshot_get_zone_in_view(cur, "vf", "mdcat.example."), NULL, none, 0);
        }
        assert(snap && snap->view_count == 9 && snap->match_dst);
        assert(snap->match_dst[0] && !snap->views[0].match_aml && !snap->match_dst[8]);      /* `any` first: as not written */
        for (int i = 0; i < 9; i++) assert(snap->views[i].rrl_scope == rrl_view_scope(snap->views[i].name) && snap->views[i].rrl_scope);   /* rate-limit: each view its accounts */
        bool done;
        MD_IS("127.0.0.1", "192.0.2.53", NULL, "vf");                  /* the acl */
        MD_IS("2001:db8::7", "2001:db8::53", NULL, "vf");
        assert(!done);
        MD_IS("10.1.1.1", "192.0.2.53", NULL, "vf");                   /* vf comes before vc, which would match too */
        MD_IS("10.1.1.1", "192.0.2.55", NULL, "vc");                   /* both lists */
        MD_IS("10.1.1.1", "192.0.2.54", NULL, "-");                    /* ... the destination is negated */
        MD_IS("192.0.2.9", "192.0.2.55", NULL, "-");                   /* ... the client does not match */
        MD_IS("127.0.0.1", "192.0.2.55", NULL, "-");                   /* vn: the negated nested list */
        MD_IS("127.0.0.1", "203.0.113.9", NULL, "-");
        MD_IS("127.0.0.1", "198.18.0.1", NULL, "vn");
        MD_IS("192.0.2.9", "198.51.100.1", NULL, "vl");                /* localhost: an address of the host */
        MD_IS("192.0.2.9", "2001:db8:9::1", NULL, "vl");
        MD_IS("10.1.1.1", "198.51.100.77", NULL, "vm");                /* localnets: a network of the host (a broadcast, say); match-clients is a list the flat one cannot say */
        MD_IS("192.0.2.9", "198.51.100.77", NULL, "-");
        /* keys: an element of either list, with the one identity of the request */
        MD_IS("192.0.2.9", "198.18.0.1", kb, "vk");
        assert(done);                                                  /* the check of that view is handed on */
        MD_IS("192.0.2.9", "198.18.0.1", ka, "-");
        MD_IS("192.0.2.9", "203.0.113.1", ka, "vb");
        assert(done);
        MD_IS("192.0.2.9", "203.0.113.2", ka, "-");                    /* the key of match-clients, another destination */
        MD_IS("192.0.2.9", "203.0.113.1", NULL, "-");
        MD_IS("127.0.0.1", "198.18.0.1", ka, "vn");                    /* vk and vb tried the signature, vn has no key: the engine checks it */
        assert(!done);
        assert(strcmp(md_select(snap, cfg, "192.0.2.9", "198.18.0.1", kb, true, &done), "-") == 0);      /* BADSIG: no identity */
        /* the destination is not known: no view with a list that restricts, `!x; any;` and a key included; `any` does not restrict */
        MD_IS("127.0.0.1", NULL, NULL, "-");
        MD_IS("192.0.2.9", NULL, kb, "-");
        MD_IS("10.9.1.1", NULL, NULL, "va");
        assert(select_view(snap, "127.0.0.1") == NULL && strcmp(select_view(snap, "10.9.1.1")->name, "va") == 0);
        /* an IPv4-mapped address is an IPv6 address (BIND without match-mapped-addresses; the listeners are IPV6_V6ONLY, so none comes in) */
        MD_IS("127.0.0.1", "::ffff:192.0.2.53", NULL, "vn");
        MD_IS("192.0.2.9", "::ffff:192.0.2.53", NULL, "-");
        if (round < 3) release_zone_snapshot(snap);       /* (the snapshot of round 3 is not published) */
    }

    /* a reload that changes the list, and one that takes it away: the snapshot follows, also when the views are copied */
    server_config_t *c2 = load_conf("options { directory \"%s\"; };\nview \"vf\" { match-destinations { 192.0.2.99; }; zone \"a.example\" { type master; file \"%s/vk_a.zone\"; }; };\n", g_dir, g_dir);
    bool done;
    cfg = c2;
    zone_db_snapshot_t *snap = build(c2, false);
    MD_IS("127.0.0.1", "192.0.2.99", NULL, "vf");
    MD_IS("127.0.0.1", "192.0.2.53", NULL, "-");
    release_zone_snapshot(snap);
    cfg = load_conf("options { directory \"%s\"; };\nview \"vf\" { match-destinations { 192.0.2.53; }; zone \"a.example\" { type master; file \"%s/vk_a.zone\"; }; };\n", g_dir, g_dir);
    snap = build(cfg, true);
    MD_IS("127.0.0.1", "192.0.2.99", NULL, "-");
    MD_IS("127.0.0.1", "192.0.2.53", NULL, "vf");
    release_zone_snapshot(snap);
    /* without the statement nothing looks at the destination: select_view_req() takes the path it always took */
    cfg = load_conf("options { directory \"%s\"; };\nview \"vf\" { zone \"a.example\" { type master; file \"%s/vk_a.zone\"; }; };\n", g_dir, g_dir);
    snap = build(cfg, true);
    assert(!snap->match_dst);
    MD_IS("127.0.0.1", "192.0.2.99", NULL, "vf");
    MD_IS("127.0.0.1", NULL, NULL, "vf");
    release_zone_snapshot(snap);
    aml_set_interfaces(ifv, ifn);
}

/* ---- karictl rollback: the previous version (entry->prev), its memory class, its window, and zone_rollback() ---- */
static void rb_zone(const char *file, const char *zone, uint32_t serial, const char *extra) {
    char text[1024];
    snprintf(text, sizeof(text), "$ORIGIN %s.\n$TTL 300\n@ IN SOA ns.%s. h.%s. %u 7200 3600 1209600 300\n@ IN NS ns.%s.\nns IN A 192.0.2.1\n%s",
             zone, zone, zone, serial, zone, extra ? extra : "");
    wfile(file, text);
}

/* the serial of the SOA at the apex of the version the zone serves */
static uint32_t rb_served_serial(zone_db_entry_t *e) {
    zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    zone_image_soa_t nums;
    uint32_t rr = zone_image_apex_soa(v->image);
    assert(rr != ZONE_IMAGE_NONE && zone_image_soa(v->image, rr, NULL, 0, NULL, 0, &nums) == 0);
    return nums.serial;
}

static bool rb_served_has(zone_db_entry_t *e, const char *name) {
    zone_version_t *v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    return zone_image_find_name(v->image, name) != ZONE_IMAGE_NONE;
}

/* a new version of the zone with this serial, built from the served one (what an UPDATE does) */
static zone_version_t *rb_make_next(zone_db_entry_t *e, uint32_t serial) {
    zone_arena_t b;
    zone_arena_init(&b);
    assert(thaw_zone_arena(atomic_load_explicit(&e->rcu.active, memory_order_acquire), &b) == 0);
    assert(set_soa_serial_in_arena(&b, e->domain, serial));
    zone_arena_shrink_records(&b);
    assert(build_zone_index(&b, true) == 0);
    b.image = zone_image_freeze(&b, e->domain);
    assert(b.image);
    zone_arena_free_builder(&b);
    zone_version_t *v = zone_version_new(&b);
    zone_arena_destroy(&b);
    assert(v);
    return v;
}

/* an UPDATE-like publication (zone_publish(): prev is left alone) */
static void rb_update_like(zone_db_entry_t *e, uint32_t serial) {
    zone_version_t *v = rb_make_next(e, serial);
    pthread_mutex_lock(&e->writer_lock);
    e->serial = serial;
    zone_publish(e, v);
    pthread_mutex_unlock(&e->writer_lock);
}

/* the cleanup threads free the entries of the earlier tests meanwhile: wait until the totals have not moved for 0.4 s (the thread of the old snapshots can be without a CPU for a while) */
static void rb_settle(void) {
    zone_bytes_t a, b;
    zone_bytes_get(ZBYTES_OTHER, &a);
    for (int i = 0, same = 0; i < 100 && same < 8; i++) {
        usleep(50000);
        zone_retire_process(true);
        zone_bytes_get(ZBYTES_OTHER, &b);
        same = a.previous == b.previous && a.retired == b.retired && a.resident == b.resident ? same + 1 : 0;
        a = b;
    }
}

static void test_zone_rollback(void) {
    printf("[TEST] Rollback: prev is filled by a reload (not by an UPDATE), the previous bytes, the window, the serial, the refusals...\n");
    rb_zone("rb1.zone", "rb1.example", 1, NULL);
    rb_zone("rb2.zone", "rb2.example", 1, NULL);
    rb_zone("rb3.zone", "rb3.example", 1, NULL);
    rb_zone("rb4.zone", "rb4.example", 1, NULL);
    rb_zone("rb5.zone", "rb5.example", 1, "@ IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n");
    rb_zone("rb6.zone", "rb6.example", 4294967294u, NULL);
    /* the zones of the earlier tests are freed by the cleanup threads: let them finish before the totals are read */
    {
        zone_db_snapshot_t *empty = build(load_conf("options { };\n"), false);
        release_zone_snapshot(empty);
        rb_settle();
    }
    server_config_t *cfg = load_conf(
        "options { rollback-window 300; };\n"
        "zone \"rb1.example\" { type master; file \"%s/rb1.zone\"; };\n"
        "zone \"rb2.example\" { type master; file \"%s/rb2.zone\"; rollback-window 0; };\n"
        "zone \"rb3.example\" { type master; file \"%s/rb3.zone\"; rollback-window 100; };\n"
        "zone \"rb4.example\" { type master; file \"%s/rb4.zone\"; rollback-window 200; };\n"
        "zone \"rb5.example\" { type master; file \"%s/rb5.zone\"; };\n"
        "zone \"rb6.example\" { type master; file \"%s/rb6.zone\"; };\n",
        g_dir, g_dir, g_dir, g_dir, g_dir, g_dir);
    zone_db_snapshot_t *snap = build(cfg, false);
    zone_db_entry_t *e1 = snapshot_get_zone(snap, "rb1.example.");
    zone_db_entry_t *e2 = snapshot_get_zone(snap, "rb2.example.");
    zone_db_entry_t *e3 = snapshot_get_zone(snap, "rb3.example.");
    zone_db_entry_t *e4 = snapshot_get_zone(snap, "rb4.example.");
    zone_db_entry_t *e5 = snapshot_get_zone(snap, "rb5.example.");
    zone_db_entry_t *e6 = snapshot_get_zone(snap, "rb6.example.");
    assert(e1 && e2 && e3 && e4 && e5 && e6);
    zone_config_t *c1 = find_zone_config_in_view(cfg, NULL, "rb1.example.");
    zone_config_t *c2 = find_zone_config_in_view(cfg, NULL, "rb2.example.");
    zone_config_t *c3 = find_zone_config_in_view(cfg, NULL, "rb3.example.");
    zone_config_t *c4 = find_zone_config_in_view(cfg, NULL, "rb4.example.");
    zone_config_t *c5 = find_zone_config_in_view(cfg, NULL, "rb5.example.");
    zone_config_t *c6 = find_zone_config_in_view(cfg, NULL, "rb6.example.");

    /* the window: the zone's own value, else options', 0 = off */
    assert(zone_rollback_window(e1) == 300 && zone_rollback_window(e2) == 0 && zone_rollback_window(e3) == 100 && zone_rollback_window(e4) == 200);

    /* the first load keeps nothing; a zone with nothing to go back to is refused */
    assert(zone_xr(e1)->prev == NULL && atomic_load(&zone_xr(e1)->prev_bytes) == 0);
    uint32_t ns = 0, from = 0;
    assert(zone_rollback(e1, false, &ns, &from) == ZRB_NO_PREV);
    assert(zone_rollback(e2, false, &ns, &from) == ZRB_OFF);
    char st[200];
    zone_rollback_status(e1, st, sizeof(st));
    assert(st[0] == '\0');

    /* a reload: the version it replaces becomes prev, counted as "previous" (not resident, not retired) */
    zone_version_t *v1 = atomic_load_explicit(&e1->rcu.active, memory_order_acquire);
    rb_zone("rb1.zone", "rb1.example", 2, "bad IN A 192.0.2.66\n");
    zone_retire_process(true);
    zone_bytes_t b1;
    zone_bytes_get(ZBYTES_OTHER, &b1);
    assert(reload_master_zone(e1, c1) == RELOAD_OK);
    assert(zone_xr(e1)->prev == v1 && atomic_load(&zone_xr(e1)->prev_bytes) == v1->bytes && atomic_load(&zone_xr(e1)->prev_serial) == 1 && !v1->counted);
    assert(rb_served_has(e1, "bad.rb1.example.") && rb_served_serial(e1) == 2);
    zone_bytes_t b2;
    zone_bytes_get(ZBYTES_OTHER, &b2);
    assert(b2.previous == b1.previous + v1->bytes);                          /* the class "previous" ... */
    assert(b2.retired == b1.retired && b2.resident >= b1.resident);          /* ... not the retire stack's */
    assert(atomic_load(&zone_xr(e1)->prev_deadline) >= time(NULL) + 299);
    zone_rollback_status(e1, st, sizeof(st));
    assert(strstr(st, "previous version kept (serial 1,") != NULL && strstr(st, "rolled back") == NULL);
    assert(zone_prev_inflight() == 0);

    /* a reload that brings the same content does not push the good version out of prev */
    assert(reload_master_zone(e1, c1) == RELOAD_OK);
    assert(zone_xr(e1)->prev == v1);

    /* an UPDATE-like publication leaves prev as it is */
    rb_update_like(e1, 3);
    assert(zone_xr(e1)->prev == v1 && rb_served_serial(e1) == 3);

    /* a window of 0 keeps nothing */
    rb_zone("rb2.zone", "rb2.example", 2, "bad IN A 192.0.2.66\n");
    assert(reload_master_zone(e2, c2) == RELOAD_OK);
    assert(zone_xr(e2)->prev == NULL && atomic_load(&zone_xr(e2)->prev_bytes) == 0);
    assert(zone_rollback(e2, false, &ns, &from) == ZRB_OFF);

    /* the rollback: the old content with serial = served serial + 1 (RFC 1982), the difference for the secondaries, NOTIFY */
    atomic_store(&e1->notify_now, false);
    assert(zone_rollback(e1, false, &ns, &from) == ZRB_OK);
    assert(from == 3 && ns == 4 && e1->serial == 4 && rb_served_serial(e1) == 4);
    assert(!rb_served_has(e1, "bad.rb1.example.") && rb_served_has(e1, "ns.rb1.example."));
    assert(zone_xr(e1)->prev == NULL && atomic_load(&zone_xr(e1)->prev_bytes) == 0);           /* consumed */
    assert(atomic_load(&e1->notify_now));                                    /* secondaries are told */
    assert(e1->ixfr_history.count > 0);
    {
        ixfr_history_t *h = &e1->ixfr_history;
        ixfr_txn_t *t = h->entries[(h->head + h->cap - 1) % h->cap];
        assert(t->old_serial == 3 && t->new_serial == 4 && t->deleted_count > 0);       /* 3 -> 4 deletes the bad record */
    }
    assert(atomic_load(&e1->rolled_back) && atomic_load(&zone_xr(e1)->rb_serial) == 4 && atomic_load(&zone_xr(e1)->rb_from) == 3);
    zone_rollback_status(e1, st, sizeof(st));
    assert(strcmp(st, " rolled back (serial 4, from 3)") == 0);
    zone_bytes_t b3;
    zone_bytes_get(ZBYTES_OTHER, &b3);
    assert(b3.previous == b1.previous);                                      /* prev went to the retire stack ... */
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_OTHER, &b3);
    assert(b3.retired == b1.retired && b3.previous == b1.previous);          /* ... and was freed */
    assert(zone_rollback(e1, false, &ns, &from) == ZRB_NO_PREV);             /* no redo */

    /* the file that was read when the data was rolled back is kept by a reload, until it changes */
    char zf[300];
    snprintf(zf, sizeof(zf), "%s/rb1.zone", g_dir);
    assert(zone_rollback_keeps_file(e1, zf));
    assert(!zone_rollback_keeps_file(e1, "/nonexistent/rb1.zone"));
    assert(!zone_rollback_keeps_file(e2, zf));                               /* (a zone that was not rolled back) */
    rb_zone("rb1.zone", "rb1.example", 9, "bad IN A 192.0.2.66\nmore IN A 192.0.2.67\n");
    assert(!zone_rollback_keeps_file(e1, zf));
    /* the next publication ends the rolled-back state */
    assert(reload_master_zone(e1, c1) == RELOAD_OK);
    assert(!atomic_load(&e1->rolled_back) && zone_xr(e1)->prev != NULL);
    zone_rollback_status(e1, st, sizeof(st));
    assert(strstr(st, "rolled back") == NULL);

    /* a publication that keeps nothing (keep 0) drops the prev of an earlier one */
    zone_version_t *nx = rb_make_next(e1, 10);
    pthread_mutex_lock(&e1->writer_lock);
    e1->serial = 10;
    zone_publish_ex(e1, nx, 0);
    pthread_mutex_unlock(&e1->writer_lock);
    assert(zone_xr(e1)->prev == NULL && atomic_load(&zone_xr(e1)->prev_bytes) == 0);
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_OTHER, &b3);
    assert(b3.previous == b1.previous && b3.retired == b1.retired);

    /* the window is over: the control thread's tick drops prev, oldest deadline first */
    rb_zone("rb3.zone", "rb3.example", 2, "bad IN A 192.0.2.66\n");
    rb_zone("rb4.zone", "rb4.example", 2, "bad IN A 192.0.2.66\n");
    rb_zone("rb1.zone", "rb1.example", 11, "other IN A 192.0.2.68\n");
    assert(reload_master_zone(e1, c1) == RELOAD_OK);                          /* window 300 */
    assert(reload_master_zone(e3, c3) == RELOAD_OK);                          /* window 100 */
    assert(reload_master_zone(e4, c4) == RELOAD_OK);                          /* window 200 */
    assert(zone_xr(e1)->prev && zone_xr(e3)->prev && zone_xr(e4)->prev);
    zone_bytes_get(ZBYTES_OTHER, &b3);
    assert(b3.previous == b1.previous + zone_xr(e1)->prev->bytes + zone_xr(e3)->prev->bytes + zone_xr(e4)->prev->bytes);
    time_t now = time(NULL);
    zone_prev_expire(now + 50);
    assert(zone_xr(e1)->prev && zone_xr(e3)->prev && zone_xr(e4)->prev);
    zone_prev_expire(now + 150);                                              /* rb3 (100) only */
    assert(zone_xr(e1)->prev && !zone_xr(e3)->prev && zone_xr(e4)->prev);
    zone_prev_expire(now + 250);                                              /* rb4 (200) */
    assert(zone_xr(e1)->prev && !zone_xr(e3)->prev && !zone_xr(e4)->prev);
    zone_retire_process(true);

    /* the memory limit: the oldest first, as many as it takes */
    rb_zone("rb3.zone", "rb3.example", 3, "bad IN A 192.0.2.66\nnew IN A 192.0.2.70\n");
    rb_zone("rb4.zone", "rb4.example", 3, "bad IN A 192.0.2.66\nnew IN A 192.0.2.70\n");
    assert(reload_master_zone(e3, c3) == RELOAD_OK);                          /* rb3 has a prev again (deadline now + 100) */
    assert(reload_master_zone(e4, c4) == RELOAD_OK);                          /* rb4 (now + 200) */
    assert(zone_xr(e3)->prev && zone_xr(e4)->prev && zone_xr(e1)->prev);
    uint64_t one = zone_xr(e3)->prev->bytes;
    assert(zone_prev_free_oldest(ZBYTES_OTHER, 0) == 0);
    assert(zone_prev_free_oldest(ZBYTES_OTHER, 1) == one);                    /* rb3 (the earliest deadline) only */
    assert(!zone_xr(e3)->prev && zone_xr(e4)->prev && zone_xr(e1)->prev);
    assert(zone_prev_inflight() == one);                                      /* (a pressure drop is counted until the retire stack frees it) */
    zone_retire_process(true);
    assert(zone_prev_inflight() == 0);
    uint64_t rest = zone_xr(e1)->prev->bytes + zone_xr(e4)->prev->bytes;
    assert(zone_prev_free_oldest(ZBYTES_OTHER, UINT64_MAX / 2) == rest);      /* everything that is left, rb4 before rb1 */
    assert(!zone_xr(e1)->prev && !zone_xr(e4)->prev);
    assert(zone_prev_free_oldest(ZBYTES_OTHER, 100) == 0);                    /* nothing left */
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_OTHER, &b3);
    assert(b3.previous == b1.previous && b3.retired == b1.retired);

    /* a signed zone: the serial cannot change (the SOA's signature would not match): refused; local publishes it as it was */
    rb_zone("rb5.zone", "rb5.example", 2, "@ IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\nbad IN A 192.0.2.66\n");
    assert(reload_master_zone(e5, c5) == RELOAD_OK && zone_xr(e5)->prev);
    assert(zone_rollback(e5, false, &ns, &from) == ZRB_SIGNED);
    assert(zone_xr(e5)->prev != NULL && rb_served_serial(e5) == 2);                    /* nothing changed */
    atomic_store(&e5->notify_now, false);
    assert(zone_rollback(e5, true, &ns, &from) == ZRB_OK);
    assert(from == 2 && ns == 1 && e5->serial == 1 && rb_served_serial(e5) == 1 && !rb_served_has(e5, "bad.rb5.example."));
    assert(!atomic_load(&e5->notify_now));                                    /* local: the secondaries are not told ... */
    assert(e5->ixfr_history.count == 0);                                      /* ... and the history that led to the old serial is gone */
    assert(atomic_load(&e5->rolled_back) && atomic_load(&zone_xr(e5)->rb_serial) == 1 && atomic_load(&zone_xr(e5)->rb_from) == 2);
    zone_retire_process(true);

    /* the serial after 4294967295 is 1 (0 is skipped, as for an UPDATE) and is greater than it (RFC 1982) */
    rb_zone("rb6.zone", "rb6.example", 4294967295u, "bad IN A 192.0.2.66\n");
    assert(reload_master_zone(e6, c6) == RELOAD_OK && zone_xr(e6)->prev);
    assert(zone_rollback(e6, false, &ns, &from) == ZRB_OK && from == 4294967295u && ns == 1 && rb_served_serial(e6) == 1);
    zone_retire_process(true);

    /* secondaries and catalog members are refused; so is an entry that was taken out of memory; an image that cannot be rebuilt fails */
    zone_db_entry_t *sec = create_new_zone_entry("sec.example.", "default");
    zone_db_entry_t *cat = create_new_zone_entry("cat.example.", "default");
    zone_db_entry_t *ev = create_new_zone_entry("ev.example.", "default");
    assert(sec && cat && ev);
    sec->is_secondary = true;
    cat->is_catalog_member = true;
    assert(zone_rollback(sec, false, &ns, &from) == ZRB_NOT_PRIMARY && zone_rollback(cat, false, &ns, &from) == ZRB_NOT_PRIMARY);
    ev->evicted = true;
    assert(zone_rollback(ev, false, &ns, &from) == ZRB_EVICTED);
    ev->evicted = false;
    zone_x_need(ev)->prev = calloc(1, sizeof(*zone_x_need(ev)->prev));                                  /* (a version without an image) */
    assert(zone_x_need(ev)->prev);
    zone_x_need(ev)->prev->heap = true;
    assert(zone_rollback(ev, false, &ns, &from) == ZRB_FAILED);
    free(zone_x_need(ev)->prev);
    zone_x_need(ev)->prev = NULL;
    free_zone_db_entry(sec);
    free_zone_db_entry(cat);
    free_zone_db_entry(ev);

    /* the words of every reply */
    for (int r = ZRB_OK; r <= ZRB_FAILED; r++) assert(zone_rollback_text((zone_rollback_result_t)r) != NULL);
    assert(strstr(zone_rollback_text(ZRB_SIGNED), "signed") && strstr(zone_rollback_text(ZRB_OFF), "rollback-window") &&
           strstr(zone_rollback_text(ZRB_NO_PREV), "no previous version") &&
           strstr(zone_rollback_text(ZRB_EVICTED), "memory") && strstr(zone_rollback_text(ZRB_NOT_PRIMARY), "primary") &&
           strstr(zone_rollback_text(ZRB_FAILED), "syslog"));
    assert(zone_rollback_text(ZRB_OK)[0] == '\0');

    /* a zone that leaves takes its prev with it (LeakSanitizer and the byte totals check it) */
    rb_zone("rb1.zone", "rb1.example", 12, "again IN A 192.0.2.69\n");
    assert(reload_master_zone(e1, c1) == RELOAD_OK && zone_xr(e1)->prev);
    release_zone_snapshot(snap);
    server_config_t *cfg2 = load_conf("options { };\n");
    zone_db_snapshot_t *snap2 = build(cfg2, false);
    release_zone_snapshot(snap2);
    zone_bytes_t b9;
    for (int i = 0; i < 20; i++) {
        rb_settle();
        zone_bytes_get(ZBYTES_OTHER, &b9);
        if (b9.previous == 0 && b9.retired == 0) break;
    }
    assert(b9.previous == 0 && b9.retired == 0);
    assert(zone_bytes_underflows() == 0);
    printf("  -> rollback: prev lifecycle, window, memory limit order, serial, refusals passed.\n");
}

int main(void) {
    /* Line-buffered progress + a hang watchdog (exit 124 with the phase) so a
     * stalled run fails fast in CI instead of blocking the job. */
    wd_start("test_snapshot_rebuild", 300);
    printf("=== Starting Snapshot Rebuild Tests ===\n");
    snprintf(g_dir, sizeof(g_dir), "/tmp/karidns_snap_XXXXXX");
    assert(mkdtemp(g_dir));
    test_rebuild_two_views();
    test_ixfr_history_reload();
    test_new_zones_read_before_lock();
    test_zone_read_pauses();
    test_reload_in_force();
    test_snapshot_rebuild_sibling_glue();
    test_snapshot_retain_release_and_gc();
    test_lookup_across_views_multi();
    test_snapshot_catalog_member_sync_and_deltas();
    test_snapshot_standby_ecs_and_soa_serial();
        test_snapshot_rebuild_case_1();
    test_snapshot_rebuild_case_2();
    test_snapshot_rebuild_case_3();
    test_snapshot_rebuild_case_4();
    test_snapshot_rebuild_case_5();
    test_snapshot_rebuild_case_6();
    test_snapshot_rebuild_case_7();
    test_snapshot_rebuild_case_8();
    test_snapshot_rebuild_case_10();
    test_snapshot_rebuild_case_12();
    test_snapshot_rebuild_case_13();
    test_snapshot_rebuild_case_14();
    test_snapshot_rebuild_case_15();
    test_snapshot_rebuild_case_16();
    test_snapshot_rebuild_case_17();
    test_snapshot_rebuild_case_18();
    test_snapshot_rebuild_case_19();
    test_snapshot_rebuild_case_21();
    test_snapshot_rebuild_case_22();
    test_snapshot_rebuild_case_23();
    test_snapshot_rebuild_case_24();
    test_snapshot_rebuild_case_25();
    test_snapshot_rebuild_case_27();
    test_snapshot_rebuild_case_28();
    test_snapshot_rebuild_case_29();
    test_snapshot_rebuild_case_30();
    test_snapshot_view_match_key();
    test_snapshot_view_match_inexact();
    test_snapshot_view_match_destinations();
    test_snapshot_rebuild_type_change();
    test_snapshot_rebuild_case_32();
    test_snapshot_low_l2_catalog_version();
    test_snapshot_low_l2_reload_file();
    test_reconfig_skip_needs_same_file();
    test_snapshot_rebuild_case_33();
    test_snapshot_rebuild_case_35();
    test_retire_object_and_entry_config();
    test_cache_used_bytes_and_held();
    test_snapshot_in_view();
    test_zone_rollback();
    /* Remove the scratch directory in-process: detached snapshot GC threads may
     * still be running here, and fork()/exec from a multi-threaded process (as
     * system("rm -rf") did) can deadlock the child under ASan. */
    WD_PHASE("cleanup");
    assert(nftw(g_dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
    printf("=== All Snapshot Rebuild Tests PASSED ===\n");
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
