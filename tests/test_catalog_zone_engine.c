#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_zone_parser.h"
#include "dns_snapshot_rcu.h"
#include "dns_catalog_zone.h"
#include "dns_query_engine.h"
#include "dns_axfr_ixfr.h"
#include "dns_utils.h"
#include "dns_db_stream.h"
#include "dns_zone_image.h"
#include "db/zimg_msgs.h"

// Internal catalog zone prototypes for testing
void free_catalog_desired_list(catalog_member_id_t *list, int count);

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

static void test_catalog_hashing_and_bookkeeping(void) {
    printf("[TEST] Catalog Zone: calc_catalog_member_hash & remove_member_from_catalog_bookkeeping...\n");

    uint32_t h1 = calc_catalog_member_hash("member.example.com", "uid1");
    uint32_t h2 = calc_catalog_member_hash("member.example.com", "uid2");
    uint32_t h3 = calc_catalog_member_hash("member.example.com", NULL);
    assert(h1 != h2);
    assert(h1 != h3);

    // Bookkeeping removal
    zone_db_entry_t cat_entry;
    memset(&cat_entry, 0, sizeof(cat_entry));
    zone_x_need(&cat_entry)->catalog_member_count = 3;
    zone_x_need(&cat_entry)->catalog_members = calloc(3, sizeof(catalog_member_id_t));

    strcpy(zone_xr(&cat_entry)->catalog_members[0].domain, "m1.example.com.");
    strcpy(zone_xr(&cat_entry)->catalog_members[0].unique_id, "u1");
    zone_xr(&cat_entry)->catalog_members[0].group_count = 1;
    zone_xr(&cat_entry)->catalog_members[0].groups = malloc(sizeof(char *));
    zone_xr(&cat_entry)->catalog_members[0].groups[0] = strdup("group1");

    strcpy(zone_xr(&cat_entry)->catalog_members[1].domain, "m2.example.com.");
    strcpy(zone_xr(&cat_entry)->catalog_members[1].unique_id, "u2");

    strcpy(zone_xr(&cat_entry)->catalog_members[2].domain, "m3.example.com.");
    strcpy(zone_xr(&cat_entry)->catalog_members[2].unique_id, "u3");

    // Remove middle element (m2)
    remove_member_from_catalog_bookkeeping(&cat_entry, "u2", "m2.example.com.");
    assert(zone_xr(&cat_entry)->catalog_member_count == 2);
    assert(strcmp(zone_xr(&cat_entry)->catalog_members[0].unique_id, "u1") == 0);
    assert(strcmp(zone_xr(&cat_entry)->catalog_members[1].unique_id, "u3") == 0);

    // Remove first element (with groups)
    remove_member_from_catalog_bookkeeping(&cat_entry, "u1", "m1.example.com.");
    assert(zone_xr(&cat_entry)->catalog_member_count == 1);
    assert(strcmp(zone_xr(&cat_entry)->catalog_members[0].unique_id, "u3") == 0);

    // Test free_catalog_desired_list
    free_catalog_desired_list(NULL, 0);
    catalog_member_id_t *des_list = calloc(2, sizeof(catalog_member_id_t));
    des_list[0].group_count = 1;
    des_list[0].groups = malloc(sizeof(char *));
    des_list[0].groups[0] = strdup("grpA");
    free_catalog_desired_list(des_list, 2);

    free(zone_xr(&cat_entry)->catalog_members);
    printf("  -> Bookkeeping removal passed.\n");
}

static void test_catalog_process_membership_rfc9432(void) {
    printf("[TEST] Catalog Zone: catalog_process_membership RFC 9432 validations...\n");

    zone_db_entry_t cat_entry;
    memset(&cat_entry, 0, sizeof(cat_entry));
    cat_entry.domain = "catalog.example";

    zone_config_t cat_cfg;
    memset(&cat_cfg, 0, sizeof(cat_cfg));
    cat_cfg.domain = "catalog.example";
    cat_cfg.is_catalog = true;

    // 1. Missing version.<catalog> TXT "2" -> Aborts
    zone_arena_t a_no_ver;
    memset(&a_no_ver, 0, sizeof(a_no_ver));
    zone_arena_init(&a_no_ver);
    atomic_store_explicit(&cat_entry.rcu.active, &a_no_ver.ver, memory_order_release);

    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0);

    // 2. Broken catalog (RFC 9432 §5.1): Multiple PTRs on same unique-N node
    zone_arena_t a_dup_ptr;
    memset(&a_dup_ptr, 0, sizeof(a_dup_ptr));
    zone_arena_init(&a_dup_ptr);
    a_dup_ptr.records = malloc(sizeof(dns_record_t) * 8);
    a_dup_ptr.records_cap = 8;

    // version.catalog.example. TXT "2"
    dns_record_t r_ver; memset(&r_ver, 0, sizeof(r_ver));
    DNS_RECORD_BIND_RDATA(r_ver);
    r_ver.name = arena_strdup(&a_dup_ptr, "version.catalog.example.");
    r_ver.type_code = 16; r_ver.rdata_count = 1;
    r_ver.rdata[0] = arena_strdup(&a_dup_ptr, "2");
    a_dup_ptr.records[a_dup_ptr.count++] = r_ver;

    // node1.zones.catalog.example. PTR m1.example.
    dns_record_t r_p1; memset(&r_p1, 0, sizeof(r_p1));
    DNS_RECORD_BIND_RDATA(r_p1);
    r_p1.name = arena_strdup(&a_dup_ptr, "node1.zones.catalog.example.");
    r_p1.type_code = 12; r_p1.rdata_count = 1;
    r_p1.rdata[0] = arena_strdup(&a_dup_ptr, "m1.example.");
    a_dup_ptr.records[a_dup_ptr.count++] = r_p1;

    // node1.zones.catalog.example. PTR m2.example. (Duplicate PTR on same node!)
    dns_record_t r_p2; memset(&r_p2, 0, sizeof(r_p2));
    DNS_RECORD_BIND_RDATA(r_p2);
    r_p2.name = arena_strdup(&a_dup_ptr, "node1.zones.catalog.example.");
    r_p2.type_code = 12; r_p2.rdata_count = 1;
    r_p2.rdata[0] = arena_strdup(&a_dup_ptr, "m2.example.");
    a_dup_ptr.records[a_dup_ptr.count++] = r_p2;

    atomic_store_explicit(&cat_entry.rcu.active, &a_dup_ptr.ver, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0); // Broken catalog rejected!

    // 3. Broken catalog (RFC 9432 §5.1): Multiple unique-N pointing to same target domain
    zone_arena_t a_dup_target;
    memset(&a_dup_target, 0, sizeof(a_dup_target));
    zone_arena_init(&a_dup_target);
    a_dup_target.records = malloc(sizeof(dns_record_t) * 8);
    a_dup_target.records_cap = 8;
    a_dup_target.records[a_dup_target.count++] = r_ver;

    dns_record_t r_u1; memset(&r_u1, 0, sizeof(r_u1));
    DNS_RECORD_BIND_RDATA(r_u1);
    r_u1.name = arena_strdup(&a_dup_target, "node1.zones.catalog.example.");
    r_u1.type_code = 12; r_u1.rdata_count = 1;
    r_u1.rdata[0] = arena_strdup(&a_dup_target, "same.example.");
    a_dup_target.records[a_dup_target.count++] = r_u1;

    dns_record_t r_u2; memset(&r_u2, 0, sizeof(r_u2));
    DNS_RECORD_BIND_RDATA(r_u2);
    r_u2.name = arena_strdup(&a_dup_target, "node2.zones.catalog.example.");
    r_u2.type_code = 12; r_u2.rdata_count = 1;
    r_u2.rdata[0] = arena_strdup(&a_dup_target, "same.example.");
    a_dup_target.records[a_dup_target.count++] = r_u2;

    atomic_store_explicit(&cat_entry.rcu.active, &a_dup_target.ver, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0); // Duplicate target domain rejected!

    // 3b. review catalog_zone [12] (sorted check): the duplicate is found when the two are not neighbours in the
    // catalog and differ in case
    zone_arena_t a_dup_far;
    memset(&a_dup_far, 0, sizeof(a_dup_far));
    zone_arena_init(&a_dup_far);
    a_dup_far.records = malloc(sizeof(dns_record_t) * 8);
    a_dup_far.records_cap = 8;
    a_dup_far.records[a_dup_far.count++] = r_ver;
    static const char *const far_targets[4] = { "Zeta.example.", "alpha.example.", "mid.example.", "zeta.EXAMPLE." };
    for (int k = 0; k < 4; k++) {
        char node[64];
        snprintf(node, sizeof(node), "n%d.zones.catalog.example.", k);
        dns_record_t r; memset(&r, 0, sizeof(r));
        DNS_RECORD_BIND_RDATA(r);
        r.name = arena_strdup(&a_dup_far, node);
        r.type_code = 12; r.rdata_count = 1;
        r.rdata[0] = arena_strdup(&a_dup_far, far_targets[k]);
        a_dup_far.records[a_dup_far.count++] = r;
    }
    atomic_store_explicit(&cat_entry.rcu.active, &a_dup_far.ver, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0); // zeta twice (first and last, other case): rejected

    // 4. Static config collision skipping
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    zone_config_t static_z;
    memset(&static_z, 0, sizeof(static_z));
    static_z.domain = "static.example.";
    cfg.zones = &static_z;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);

    zone_arena_t a_static_col;
    memset(&a_static_col, 0, sizeof(a_static_col));
    zone_arena_init(&a_static_col);
    a_static_col.records = malloc(sizeof(dns_record_t) * 8);
    a_static_col.records_cap = 8;
    a_static_col.records[a_static_col.count++] = r_ver;

    dns_record_t r_col; memset(&r_col, 0, sizeof(r_col));
    DNS_RECORD_BIND_RDATA(r_col);
    r_col.name = arena_strdup(&a_static_col, "node1.zones.catalog.example.");
    r_col.type_code = 12; r_col.rdata_count = 1;
    r_col.rdata[0] = arena_strdup(&a_static_col, "static.example.");
    a_static_col.records[a_static_col.count++] = r_col;

    atomic_store_explicit(&cat_entry.rcu.active, &a_static_col.ver, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0); // Colliding member skipped!

    // 5. Broken catalog: multiple COO PTR records for single member
    zone_arena_t a_mult_coo;
    memset(&a_mult_coo, 0, sizeof(a_mult_coo));
    zone_arena_init(&a_mult_coo);
    a_mult_coo.records = malloc(sizeof(dns_record_t) * 8);
    a_mult_coo.records_cap = 8;
    a_mult_coo.records[a_mult_coo.count++] = r_ver;

    dns_record_t r_m1; memset(&r_m1, 0, sizeof(r_m1));
    DNS_RECORD_BIND_RDATA(r_m1);
    r_m1.name = arena_strdup(&a_mult_coo, "node1.zones.catalog.example.");
    r_m1.type_code = 12; r_m1.rdata_count = 1;
    r_m1.rdata[0] = arena_strdup(&a_mult_coo, "member1.example.");
    a_mult_coo.records[a_mult_coo.count++] = r_m1;

    dns_record_t r_coo1; memset(&r_coo1, 0, sizeof(r_coo1));
    DNS_RECORD_BIND_RDATA(r_coo1);
    r_coo1.name = arena_strdup(&a_mult_coo, "coo.node1.zones.catalog.example.");
    r_coo1.type_code = 12; r_coo1.rdata_count = 1;
    r_coo1.rdata[0] = arena_strdup(&a_mult_coo, "target1.catalog.");
    a_mult_coo.records[a_mult_coo.count++] = r_coo1;

    dns_record_t r_coo2; memset(&r_coo2, 0, sizeof(r_coo2));
    DNS_RECORD_BIND_RDATA(r_coo2);
    r_coo2.name = arena_strdup(&a_mult_coo, "coo.node1.zones.catalog.example.");
    r_coo2.type_code = 12; r_coo2.rdata_count = 1;
    r_coo2.rdata[0] = arena_strdup(&a_mult_coo, "target2.catalog.");
    a_mult_coo.records[a_mult_coo.count++] = r_coo2;

    atomic_store_explicit(&cat_entry.rcu.active, &a_mult_coo.ver, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");
    assert(zone_xr(&cat_entry)->catalog_member_count == 0); // Multiple coo records rejected!

    // 6. NULL catalog parameters
    catalog_process_membership(NULL, &cat_cfg, "default");
    catalog_process_membership(&cat_entry, NULL, "default");
    atomic_store_explicit(&cat_entry.rcu.active, NULL, memory_order_release);
    catalog_process_membership(&cat_entry, &cat_cfg, "default");

    // 7. Direct free_catalog_desired_list testing
    free_catalog_desired_list(NULL, 0);
    catalog_member_id_t *test_des = calloc(2, sizeof(catalog_member_id_t));
    test_des[0].group_count = 2;
    test_des[0].groups = calloc(2, sizeof(char *));
    test_des[0].groups[0] = strdup("grpA");
    test_des[0].groups[1] = strdup("grpB");
    free_catalog_desired_list(test_des, 2);

    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    zone_arena_destroy(&a_no_ver);
    zone_arena_destroy(&a_dup_ptr);
    zone_arena_destroy(&a_dup_target);
    zone_arena_destroy(&a_static_col);
    zone_arena_destroy(&a_mult_coo);

    printf("  -> catalog_process_membership validations passed.\n");
}

static void test_find_catalog_parent_and_valid_properties(void) {
    printf("[TEST] Catalog Zone: find_catalog_parent_in_snapshot & valid member properties...\n");

    zone_db_entry_t cat_parent;
    memset(&cat_parent, 0, sizeof(cat_parent));
    cat_parent.domain = "catalog.example.";

    zone_db_entry_t other_z;
    memset(&other_z, 0, sizeof(other_z));
    other_z.domain = "other.example.";

    zone_db_entry_t *entries[2] = {&cat_parent, &other_z};
    view_snapshot_t view;
    memset(&view, 0, sizeof(view));
    view.name = "default";
    view_set_entries(&view, entries, 2);

    // 1. The lookup by name in the directory
    zone_db_entry_t *found = find_catalog_parent_in_snapshot(&view, "CATALOG.EXAMPLE.");
    assert(found == &cat_parent);
    found = find_catalog_parent_in_snapshot(&view, "nonexistent.catalog.");
    assert(found == NULL);
    assert(find_catalog_parent_in_snapshot(NULL, "catalog.example.") == NULL);
    assert(find_catalog_parent_in_snapshot(&view, NULL) == NULL);

    // 2. Again, with the same directory
    found = find_catalog_parent_in_snapshot(&view, "catalog.example.");
    assert(found == &cat_parent);

    // 3. Valid member processing with group property
    zone_config_t cat_cfg;
    memset(&cat_cfg, 0, sizeof(cat_cfg));
    cat_cfg.domain = "catalog.example.";
    cat_cfg.is_catalog = true;

    zone_arena_t a_valid;
    zone_arena_init(&a_valid);
    a_valid.records = calloc(8, sizeof(dns_record_t));
    a_valid.records_cap = 8;

    dns_record_t r_ver;
    memset(&r_ver, 0, sizeof(r_ver));
    DNS_RECORD_BIND_RDATA(r_ver);
    r_ver.name = arena_strdup(&a_valid, "version.catalog.example.");
    r_ver.type_code = 16;
    r_ver.rdata_count = 1;
    r_ver.rdata[0] = arena_strdup(&a_valid, "2");
    a_valid.records[a_valid.count++] = r_ver;

    dns_record_t r_ptr;
    memset(&r_ptr, 0, sizeof(r_ptr));
    DNS_RECORD_BIND_RDATA(r_ptr);
    r_ptr.name = arena_strdup(&a_valid, "unique1.zones.catalog.example.");
    r_ptr.type_code = 12;
    r_ptr.rdata_count = 1;
    r_ptr.rdata[0] = arena_strdup(&a_valid, "member1.example.");
    a_valid.records[a_valid.count++] = r_ptr;

    dns_record_t r_grp;
    memset(&r_grp, 0, sizeof(r_grp));
    DNS_RECORD_BIND_RDATA(r_grp);
    r_grp.name = arena_strdup(&a_valid, "group.unique1.zones.catalog.example.");
    r_grp.type_code = 16;
    r_grp.rdata_count = 1;
    r_grp.rdata[0] = arena_strdup(&a_valid, "edge-nodes");
    a_valid.records[a_valid.count++] = r_grp;

    dns_record_t r_coo;
    memset(&r_coo, 0, sizeof(r_coo));
    DNS_RECORD_BIND_RDATA(r_coo);
    r_coo.name = arena_strdup(&a_valid, "coo.unique1.zones.catalog.example.");
    r_coo.type_code = 12;
    r_coo.rdata_count = 1;
    r_coo.rdata[0] = arena_strdup(&a_valid, "newcatalog.example.");
    a_valid.records[a_valid.count++] = r_coo;

    atomic_store_explicit(&cat_parent.rcu.active, &a_valid.ver, memory_order_release);
    catalog_process_membership(&cat_parent, &cat_cfg, "default");

    // Clean up
    zone_arena_destroy(&a_valid);
    if (zone_xr(&cat_parent)->catalog_members) {
        free_catalog_member_ids(zone_xr(&cat_parent)->catalog_members, zone_xr(&cat_parent)->catalog_member_count);
        zone_x_need(&cat_parent)->catalog_members = NULL;
        zone_x_need(&cat_parent)->catalog_member_count = 0;
    }

    // 4. Test free_catalog_desired_list
    catalog_member_id_t *dlist = calloc(2, sizeof(catalog_member_id_t));
    dlist[0].group_count = 1;
    dlist[0].groups = malloc(sizeof(char *));
    dlist[0].groups[0] = strdup("grp1");
    free_catalog_desired_list(dlist, 2);
    free_catalog_desired_list(NULL, 0);

    printf("  -> find_catalog_parent_and_valid_properties passed.\n");
}

/* 0.8 A10: catalog_image_check(), the rules the Backend applies to a catalog zone that the loader made from the database (the consumer's rules of RFC 9432 4, 5.1 on a zone image) */
static int cic(const char *body, const char *ns, uint32_t *members, char *why, size_t wl) {
    char text[4096];
    snprintf(text, sizeof(text), "@ SOA ns host 5 3600 600 86400 300\n%s%s", ns, body);
    char z[4200];
    snprintf(z, sizeof(z), "$ORIGIN cat.test.\n$TTL 300\n%s", text);
    zone_image_t *img = zi_from_text("cat.test.", z);
    assert(img != NULL);
    int rc = catalog_image_check(img, "cat.test.", why, wl, members);
    zone_image_free(img);
    return rc;
}

static void test_catalog_image_check(void) {
    printf("[TEST] catalog_image_check: the catalog zone the loader makes from the database\n");
    char why[200];
    uint32_t n = 99;
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\nu2.zones PTR m2.test.\ncoo.u1.zones PTR other.test.\ngroup.u1.zones TXT \"g\"\n", "@ NS invalid.\n", &n, why, sizeof(why)) == 0 && n == 2);
    assert(cic("version TXT \"2\"\n", "@ NS invalid.\n", &n, why, sizeof(why)) == 0 && n == 0);                       /* no member: a catalog all the same */
    assert(cic("version TXT \"2\"\na.b.zones PTR x.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) == 0 && n == 0);     /* two labels below zones: no member node */
    assert(cic("u1.zones PTR m1.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "0 version") && n == 0);
    assert(cic("version TXT \"2\"\nversion TXT \"3\"\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "2 version"));
    /* the same RR twice is one RR (RFC 2181 section 5) */
    assert(cic("version TXT \"2\"\nversion TXT \"2\"\nu1.zones PTR m1.test.\nu1.zones PTR M1.test.\ncoo.u1.zones PTR a.test.\ncoo.u1.zones PTR a.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) == 0 && n == 1);
    assert(cic("version TXT \"3\"\nu1.zones PTR m1.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "not \"2\""));
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\n", "", &n, why, sizeof(why)) != 0 && strstr(why, "no NS"));
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\nu1.zones PTR m2.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "more than one PTR"));
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\nu2.zones PTR M1.TEST.\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "more than one node"));
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\ncoo.u1.zones PTR a.test.\ncoo.u1.zones PTR b.test.\n", "@ NS invalid.\n", &n, why, sizeof(why)) != 0 && strstr(why, "coo"));
    assert(cic("version TXT \"2\"\nu1.zones PTR m1.test.\n", "@ NS invalid.\n", NULL, why, sizeof(why)) == 0);          /* no count asked for */
    assert(cic("u1.zones PTR m1.test.\n", "@ NS invalid.\n", NULL, why, 0) != 0);                                        /* no room for the reason */
    /* the consumer's own fixtures (tests/zones): the catalog it takes and the two it calls broken are the same for the validator */
    static const struct { const char *file; int want; } fx[] = { { "tests/zones/catalog_valid.zone", 0 }, { "tests/zones/catalog_duplicate_ptr.zone", -1 }, { "tests/zones/catalog_duplicate_target.zone", -1 } };
    for (size_t i = 0; i < sizeof(fx) / sizeof(fx[0]); i++) {
        FILE *f = fopen(fx[i].file, "rb");
        if (!f) f = fopen(fx[i].file + 6, "rb");                          /* (run from tests/) */
        assert(f != NULL);
        char buf[2048];
        size_t r = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        buf[r] = '\0';
        zone_image_t *img = zi_from_text("catalog1.example.com.", buf);
        assert(img != NULL);
        const int rc = catalog_image_check(img, "catalog1.example.com.", why, sizeof(why), &n);
        assert(fx[i].want == 0 ? rc == 0 && n == 2 : rc != 0);
        zone_image_free(img);
    }
    printf("  -> catalog_image_check passed.\n");
}

int main(void) {
    printf("=== Starting Catalog Zone Engine Unit Tests ===\n");
    test_catalog_image_check();
    test_catalog_hashing_and_bookkeeping();
    test_catalog_process_membership_rfc9432();
    test_find_catalog_parent_and_valid_properties();
    printf("=== All Catalog Zone Engine Unit Tests PASSED ===\n");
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
