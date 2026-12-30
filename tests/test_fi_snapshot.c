#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdarg.h>
#include <stdatomic.h>
#include "fi/kari_fi.h"
#include "dns_config_parser.h"
#include "test_zext.h"
#include "test_tmpdir.h"
#include "dns_zone_parser.h"
#include "dns_snapshot_rcu.h"
#include "dns_epoch_rcu.h"
#include "dns_priv_sandbox.h"

#include <limits.h>
#include "dns_server_internal.h"
#include "dns_query_engine.h"
#include "dns_axfr_ixfr.h"
#include "dns_catalog_zone.h"
#include <unistd.h>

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

/* the last "[GC]" message (R1: the warning about a snapshot held too long); written by the reclaim thread before it counts the warning */
static char g_gc_log[1024];
void syslog(int priority, const char *format, ...) {
    (void)priority;
    char m[1024];
    va_list ap;
    va_start(ap, format);
    vsnprintf(m, sizeof(m), format, ap);    /* (kdns_syslog() hands the formatted text as "%s") */
    va_end(ap);
    if (strncmp(m, "[GC]", 4) == 0) snprintf(g_gc_log, sizeof(g_gc_log), "%s", m);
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

static void test_fi_snapshot_rebuild(void) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)"example.com.";
    zc.type = (char *)"master";
    zc.file = (char *)"example.com.zone";
    zc.next = NULL;

    view_config_t view_cfg;
    memset(&view_cfg, 0, sizeof(view_cfg));
    view_cfg.name = (char *)"default";
    view_cfg.zones = &zc;
    view_cfg.next = NULL;

    server_config_t config;
    memset(&config, 0, sizeof(config));
    config.views = &view_cfg;

    FI_SWEEP({
        zone_db_snapshot_t *new_snap = rebuild_zone_db_snapshot(&config, NULL, NULL, NULL, NULL, 0);
        if (new_snap) {
            release_zone_snapshot(new_snap);
        }
    });

    zone_db_snapshot_t *active = atomic_load_explicit(&g_zone_db_active, memory_order_acquire);
    if (active) {
        atomic_store_explicit(&g_zone_db_active, NULL, memory_order_release);
        free_zone_db_snapshot(active);
    }
}

/* ---------------------------------------------------------------------------
 * Catalog membership under allocation failure.
 *
 * For every transition between two catalog zone versions (members added and
 * removed, groups changed, change-of-ownership between catalogs, catalogs
 * emptied) the catalog is first brought to the "before" state with fault
 * injection paused, then catalog_process_membership() is re-run with its Nth
 * allocation failing, for every N. This drives the fallback paths (member
 * hash tables that could not be allocated, skipped members, aborted
 * rebuilds) that a healthy run never takes; each run must leave a usable
 * snapshot behind.
 * ------------------------------------------------------------------------- */
static char g_cdir[256];
static unsigned g_serial = 1;

static void cwrite(const char *name, const char *text) {
    char p[512]; snprintf(p, sizeof(p), "%s/%s", g_cdir, name);
    FILE *f = fopen(p, "w"); assert(f); fputs(text, f); fclose(f);
}

#define CATHDR(z) "$ORIGIN " z "\n$TTL 300\n@ IN SOA ns." z " h." z " %u 7200 3600 1209600 300\n@ IN NS ns." z "\nns IN A 192.0.2.1\n"
static const char *FI_CAT1[] = {
    CATHDR("cat1.example.") "version IN TXT \"2\"\n"
    "u1.zones IN PTR m1.example.\ngroup.u1.zones IN TXT \"b\"\ngroup.u1.zones IN TXT \"a\"\n"
    "u2.zones IN PTR m2.example.\nu5.zones IN PTR m5.example.\nu6.zones IN PTR m6.example.\n",
    CATHDR("cat1.example.") "version IN TXT \"2\"\n"
    "u1.zones IN PTR m1.example.\ngroup.u1.zones IN TXT \"c\"\n"
    "u3.zones IN PTR m3.example.\ngroup.u3.zones IN TXT \"x\"\nu6.zones IN PTR m6.example.\n",
    CATHDR("cat1.example.") "version IN TXT \"2\"\n"
    "u1.zones IN PTR m1.example.\ncoo.u1.zones IN PTR cat2.example.\nu3.zones IN PTR m3.example.\n",
    CATHDR("cat1.example.") "version IN TXT \"2\"\n",
};
static const char *FI_CAT2[] = {
    CATHDR("cat2.example.") "version IN TXT \"2\"\nuA.zones IN PTR n1.example.\n",
    CATHDR("cat2.example.") "version IN TXT \"2\"\nuA.zones IN PTR n1.example.\nuB.zones IN PTR m2.example.\n",
    CATHDR("cat2.example.") "version IN TXT \"2\"\nuA.zones IN PTR n1.example.\nu9.zones IN PTR m1.example.\n",
    CATHDR("cat2.example.") "version IN TXT \"2\"\nu9.zones IN PTR m1.example.\ngroup.u9.zones IN TXT \"moved\"\n",
};
#define NCAT (sizeof(FI_CAT1) / sizeof(FI_CAT1[0]))

static void cat_write_version(size_t k) {
    char b[2048];
    snprintf(b, sizeof(b), FI_CAT1[k], g_serial++); cwrite("cat1.zone", b);
    snprintf(b, sizeof(b), FI_CAT2[k], g_serial++); cwrite("cat2.zone", b);
}

/* A digest of everything a failed change must leave as it was: the zones of the index (name, entry, owner and unique id of a catalog member,
 * groups, the members a catalog zone lists), the CoO intentions, the number of queued changes and (with_registry) the hidden state of the
 * registry's zones d1..d6.  The elements are added up, so the order of the slots does not matter (a table that grew has another order).
 * (Call it with the fault injection paused.) */
extern pending_coo_t *g_pending_coo;
extern int g_pending_coo_count;

static uint64_t fi_fnv(const char *s) {
    uint64_t h = 1469598103934665603ull;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 1099511628211ull;
    return h;
}

static uint64_t fi_digest(bool with_registry) {
    uint64_t sum = 0, ordered = 7;
    char t[2048];
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    for (size_t v = 0; snap && v < snap->view_count; v++) {
        zdir_iter_t it;
        zdir_iter_init(&it, &snap->views[v]);
        for (zdir_elem_t *e; (e = zdir_iter_next(&it));) {
            zone_db_entry_t *en = zdir_entry(e);
            size_t o = (size_t)snprintf(t, sizeof(t), "%s|%s|%p|%s|%s|%d", snap->views[v].name, e->name, (void *)en,
                                        en ? zone_entry_catalog_owner(en) : "", en ? zone_entry_catalog_uid(en) : "", en ? zone_xr(en)->group_count : 0);
            for (int g = 0; en && g < zone_xr(en)->group_count && o < sizeof(t); g++) o += (size_t)snprintf(t + o, sizeof(t) - o, "|g:%s", zone_xr(en)->groups[g]);
            for (int m = 0; en && m < zone_xr(en)->catalog_member_count && o < sizeof(t); m++)
                o += (size_t)snprintf(t + o, sizeof(t) - o, "|m:%s/%s", zone_xr(en)->catalog_members[m].domain, zone_xr(en)->catalog_members[m].unique_id);
            sum += fi_fnv(t);
        }
    }
    release_zone_snapshot(snap);
    for (int p = 0; p < g_pending_coo_count; p++) {
        snprintf(t, sizeof(t), "%s|%s|%s", g_pending_coo[p].domain, g_pending_coo[p].old_catalog, g_pending_coo[p].new_catalog);
        ordered = ordered * 31 + fi_fnv(t);
    }
    sum += ordered * 17 + (uint64_t)dbreg_pending_count();
    for (int i = 0; with_registry && i < 6; i++) {
        char nm[32];
        dbreg_info_t inf;
        snprintf(nm, sizeof(nm), "d%d.test.", i + 1);
        int n = dbreg_find_info("default", nm, &inf, 1);
        snprintf(t, sizeof(t), "%s|%d|%d|%d|%d|%d", nm, n, n ? inf.shadowed : 0, n ? inf.shadow_by : 0, n ? inf.has_entry : 0, n ? (int)inf.source_id : 0);
        sum += fi_fnv(t);
    }
    return sum;
}

/* with this set, every membership change of cat_run() that did not publish a snapshot (it failed, or had nothing to change) must have left
 * the zones, their owners and groups, the member lists and the CoO intentions as they were */
static bool g_cat_check;
static unsigned g_cat_unchanged;      /* how many such changes were compared */
static unsigned g_cat_again;          /* after how many a member was missing, and the next tick was asked to look again */

/* reload both catalogs in every view; with 'process' also apply membership */
static void cat_run(server_config_t *cfg, bool reload, bool process) {
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    if (!snap) return;
    retain_zone_snapshot(snap);
    const char *cats[] = { "cat1.example.", "cat2.example." };
    size_t vc = snap->view_count < 2 ? snap->view_count : 2;
    char vnames[2][64]; zone_db_entry_t *ents[2][2];
    for (size_t v = 0; v < vc; v++) {
        snprintf(vnames[v], sizeof(vnames[v]), "%s", snap->views[v].name ? snap->views[v].name : "");
        for (int c = 0; c < 2; c++) ents[v][c] = find_zone_in_view(&snap->views[v], cats[c]);
    }
    release_zone_snapshot(snap);
    for (size_t v = 0; v < vc; v++) {
        for (int c = 0; c < 2; c++) {
            zone_config_t *zc = find_zone_config_in_view(cfg, vnames[v], cats[c]);
            if (!ents[v][c] || !zc) continue;
            if (reload) (void)reload_master_zone(ents[v][c], zc);
            if (process) {
                zone_db_snapshot_t *before_snap = NULL;
                uint64_t before = 0;
                if (g_cat_check) {
                    fi_pause();
                    before_snap = acquire_retained_zone_snapshot();      /* (kept: its address cannot be reused by the next snapshot) */
                    before = fi_digest(false);
                    fi_resume();
                }
                catalog_process_membership(ents[v][c], zc, vnames[v]);
                fi_pause();
                /* 0.8 B3: either every member of this version is there, or the control thread looks again */
                const zone_x_t *const x = zone_xr(ents[v][c]);
                if (atomic_load(&x->catalog_made) != atomic_load(&ents[v][c]->publish_order)) {
                    assert(atomic_load(&g_catalog_recheck));
                    g_cat_again++;
                } else {
                    zone_db_snapshot_t *const now = acquire_retained_zone_snapshot();
                    for (int k = 0; k < x->catalog_member_count; k++) assert(snapshot_get_zone_in_view(now, vnames[v], x->catalog_members[k].domain));
                    release_zone_snapshot(now);
                }
                atomic_store(&g_catalog_recheck, false);
                fi_resume();
                if (g_cat_check) {
                    fi_pause();
                    if (acquire_zone_snapshot() == before_snap) {
                        assert(fi_digest(false) == before);
                        g_cat_unchanged++;
                    }
                    release_zone_snapshot(before_snap);
                    fi_resume();
                }
            }
        }
    }
}

static void test_fi_catalog_membership(void) {
    snprintf(g_cdir, sizeof(g_cdir), "/tmp/karidns_fi_cat_XXXXXX");
    assert(mkdtemp(g_cdir));
    static char conf[4096];
    snprintf(conf, sizeof(conf),
        "options { directory \"%s\"; };\n"
        "view \"internal\" { match-clients { 10.0.0.0/8; }; match-destinations { 10.0.0.53; };\n"
        "  zone \"cat1.example\" { type master; file \"%s/cat1.zone\"; catalog-zone yes; masters { 127.0.0.1; }; };\n"
        "  zone \"cat2.example\" { type master; file \"%s/cat2.zone\"; catalog-zone yes; };\n"
        "};\n"
        "view \"external\" { match-clients { any; };\n"
        "  zone \"cat1.example\" { type master; file \"%s/cat1.zone\"; catalog-zone yes; };\n"
        "};\n", g_cdir, g_cdir, g_cdir, g_cdir);
    fi_reset();
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    assert(cfg);
    int prc = parse_named_conf(conf, cfg);
    if (prc != 0) { fprintf(stderr, "config rejected (%d):\n%s", prc, conf); abort(); }
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);

    unsigned runs = 0;
    for (size_t from = 0; from < NCAT; from++) {
        for (size_t to = 0; to < NCAT; to++) {
            if (to == from) continue;
            FI_SWEEP({
                fi_pause();
                cat_write_version(from);
                rebuild_zone_db_from_config(cfg, false);
                cat_run(cfg, true, true);
                cat_write_version(to);
                cat_run(cfg, true, false);
                fi_resume();
                g_cat_check = true;
                cat_run(cfg, false, true);
                g_cat_check = false;
                fi_pause();
                /* whatever failed, the published snapshot must stay usable */
                zone_db_snapshot_t *snap = acquire_zone_snapshot();
                assert(snap);
                assert(snap->match_dst && snap->match_dst[0] && !snap->match_dst[1]);   /* never a view without its restriction */
                retain_zone_snapshot(snap);
                for (size_t v = 0; v < snap->view_count; v++) {
                    (void)find_zone_in_view(&snap->views[v], "m1.example.");
                    (void)find_zone_in_view(&snap->views[v], "n1.example.");
                }
                release_zone_snapshot(snap);
                fi_resume();
                runs++;
            });
        }
    }
    printf("  -> catalog membership transitions under OOM: %u runs, %u changes without a new snapshot compared with the state before\n", runs, g_cat_unchanged);
    assert(g_cat_unchanged > 0 && g_cat_again > 0);
}

/* ---------------------------------------------------------------------------
 * The zone directory under allocation failure (D1a): the DB zone registry commits zones (elements, queues, the replaced entry's
 * node), the delta changes the directory in place (plans, a bigger table, a new tick list, the clone of the snapshot), zones are
 * deleted, and the full rebuild hides a DB zone behind a zone { } block.  Whatever fails, the directory must stay usable:
 * a lookup finds the zones that were applied, the walk and the counter agree, and nothing is freed twice.
 * ------------------------------------------------------------------------- */
static void fi_dir_check(void) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    if (!snap) return;
    for (size_t v = 0; v < snap->view_count; v++) {
        size_t n = 0;
        zdir_iter_t it;
        zdir_iter_init(&it, &snap->views[v]);
        for (zdir_elem_t *e; (e = zdir_iter_next(&it));) {
            n++;
            zone_db_entry_t *en = zdir_entry(e);
            assert(en && zdir_find_exact(&snap->views[v], e->name) == e);
            assert(find_zone_in_view(&snap->views[v], e->name) == en);
        }
        assert(n == zdir_count(&snap->views[v]));
    }
    release_zone_snapshot(snap);
}

/* the delta of the DB zones; when it fails (out of memory) the planning has changed nothing: the zones of the index, the hidden state of the
 * registry's zones, the CoO intentions and the queued changes are as they were (the changes are kept for the next try) */
static unsigned g_delta_failed;       /* how many failed deltas were compared */

static int fi_delta_checked(void) {
    fi_pause();
    uint64_t before = fi_digest(true);
    /* 0.8: a delta keeps the configuration of the snapshot (snapshot_config(); only compared here) */
    static server_config_t of_snapshot;
    zone_db_snapshot_t *const s = acquire_zone_snapshot();
    server_config_t *const cfg = s ? s->cfg : NULL;
    if (s) s->cfg = &of_snapshot;
    fi_resume();
    int rc = snapshot_apply_db_delta();
    fi_pause();
    if (s) {
        assert(acquire_zone_snapshot()->cfg == &of_snapshot);
        acquire_zone_snapshot()->cfg = cfg;
    }
    fi_resume();
    if (rc < 0) {
        fi_pause();
        assert(fi_digest(true) == before);
        g_delta_failed++;
        fi_resume();
    }
    return rc;
}

static void test_fi_directory_delta(void) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)"static.test.";
    zc.type = (char *)"master";
    view_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.name = (char *)"default";
    vcfg.zones = &zc;
    server_config_t config;
    memset(&config, 0, sizeof(config));
    config.views = &vcfg;
    atomic_store_explicit(&g_config_db.active, &config, memory_order_release);
    zone_config_t zc2 = zc;
    zc2.domain = (char *)"d1.test.";                    /* a zone { } with the name of a DB zone: it hides it in the second configuration */
    server_config_t config2 = config;
    view_config_t vcfg2 = vcfg;
    vcfg2.zones = &zc2;
    config2.views = &vcfg2;

    unsigned runs = 0;
    uint8_t dg[32] = { 1 };
    FI_SWEEP({
        fi_pause();
        dbreg_reset();
        zone_db_snapshot_t *s0 = rebuild_zone_db_snapshot(&config, NULL, NULL, NULL, NULL, 0);
        assert(s0);
        zone_db_entry_t *ents[6] = { 0 };
        const char *names[6] = { "d1.test.", "d2.test.", "d3.test.", "d4.test.", "d5.test.", "d6.test." };
        for (int i = 0; i < 6; i++) {
            ents[i] = create_new_zone_entry(names[i], "default");
            assert(ents[i]);
            ents[i]->source = ZONE_SRC_DB;
            if (i == 5) {                                    /* a secondary: it ticks, so the tick list is rebuilt */
                ents[i]->is_secondary = true;
                ents[i]->kind = ZONE_KIND_SECONDARY;
            }
        }
        fi_resume();
        for (int i = 0; i < 6; i++) {
            if (dbreg_commit("default", names[i], ents[i], true, 100 + i, 1, dg, NULL) != 0) {
                fi_pause();
                free_zone_db_entry(ents[i]);                 /* (the caller keeps a new entry the registry could not take) */
                ents[i] = NULL;
                fi_resume();
            }
        }
        (void)fi_delta_checked();
        (void)fi_delta_checked();                            /* a failed delta is tried again */
        fi_pause();
        fi_dir_check();
        fi_resume();
        /* a new entry for a zone that is in the index (the old one is given back), then deletions */
        zone_db_entry_t *again = NULL;
        fi_pause();
        again = create_new_zone_entry("d2.test.", "default");
        assert(again);
        again->source = ZONE_SRC_DB;
        fi_resume();
        if (dbreg_commit("default", "d2.test.", again, true, 101, 2, dg, NULL) != 0) {
            fi_pause();
            free_zone_db_entry(again);
            fi_resume();
        }
        (void)dbreg_delete("default", "d3.test.", 102);
        (void)dbreg_delete("default", "d4.test.", 103);
        (void)fi_delta_checked();
        (void)fi_delta_checked();
        fi_pause();
        fi_dir_check();
        /* (the zones of the index, not the registry's hidden flags: the full rebuild of a configuration, unlike the delta, sets those while it
         * collects the DB zones and sets them again at the retry; that is how it was before the directory) */
        uint64_t before_rebuild = fi_digest(false);
        fi_resume();
        /* the full rebuild with a zone { } that hides d1.test.: when it fails it has hidden nothing */
        zone_db_snapshot_t *s1 = rebuild_zone_db_snapshot(&config2, NULL, NULL, NULL, NULL, 0);
        fi_pause();
        if (!s1) assert(fi_digest(false) == before_rebuild);
        fi_dir_check();
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        fi_resume();
        runs++;
    });
    fi_reset();
    dbreg_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> zone directory (commit, delta, delete, hide) under OOM: %u runs, %u failed deltas compared with the state before\n", runs, g_delta_failed);
    assert(g_delta_failed > 0);
}

/* ---------------------------------------------------------------------------
 * A DB zone and a catalog that lists its name (D17-1: the DB zone wins).  Order 0: the zone was committed and waits for the delta when the catalog comes: no member is made.  Order 1: the member is
 * there when the zone is committed: the delta gives the name to the zone.  Under out-of-memory the plan changes nothing until it is carried out, and the zone is served in the end.
 * ------------------------------------------------------------------------- */
static zone_db_entry_t *gc_mk(const char *name);

static void test_fi_delta_hide(void) {
    static const char *const cat[2] = { CATHDR("cat1.example.") "version IN TXT \"2\"\n", CATHDR("cat1.example.") "version IN TXT \"2\"\nu1.zones IN PTR d1.test.\n" };
    static server_config_t *cfg;                             /* (kept: snapshots that wait for their release have zones of it) */
    char conf[1024], b[2048];
    snprintf(g_cdir, sizeof(g_cdir), "/tmp/karidns_fi_hide_XXXXXX");
    assert(mkdtemp(g_cdir));
    snprintf(conf, sizeof(conf),
        "view \"default\" { match-clients { any; };\n"
        "  zone \"cat1.example\" { type master; file \"%s/cat1.zone\"; catalog-zone yes; masters { 127.0.0.1; }; };\n"
        "};\n", g_cdir);
    fi_reset();
    cfg = calloc(1, sizeof(*cfg));
    assert(cfg);
    if (parse_named_conf(conf, cfg) != 0) { fprintf(stderr, "config rejected:\n%s", conf); abort(); }
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);

    unsigned runs = 0, shown = 0;
    uint8_t dg[32] = { 1 };
    for (int order = 0; order < 2; order++)
    FI_SWEEP({
        fi_pause();
        dbreg_reset();
        snprintf(b, sizeof(b), cat[0], g_serial++);
        cwrite("cat1.zone", b);
        rebuild_zone_db_from_config(cfg, false);
        cat_run(cfg, true, true);
        (void)snapshot_apply_db_delta();
        zone_db_entry_t *e = gc_mk("d1.test.");
        snprintf(b, sizeof(b), cat[1], g_serial++);
        cwrite("cat1.zone", b);
        if (order == 1) cat_run(cfg, true, true);
        fi_resume();
        bool committed = dbreg_commit("default", "d1.test.", e, true, 300, 1, dg, NULL) == 0;
        fi_pause();
        if (!committed) free_zone_db_entry(e);
        if (order == 0) cat_run(cfg, true, true);            /* (the DB zone still waits for the delta) */
        dbreg_info_t inf;
        if (committed) assert(dbreg_pending_count() > 0 && dbreg_find_info("default", "d1.test.", &inf, 1) == 1 && inf.shadowed == (order == 1));
        fi_resume();
        (void)fi_delta_checked();
        (void)fi_delta_checked();
        fi_pause();
        fi_dir_check();
        if (committed && dbreg_pending_count() == 0) {
            assert(dbreg_find_info("default", "d1.test.", &inf, 1) == 1);
            assert(!inf.shadowed);
            zone_db_snapshot_t *cur = acquire_retained_zone_snapshot();
            assert(cur && find_zone_in_view(&cur->views[0], "d1.test.") == e);     /* the DB zone is served, not the member */
            release_zone_snapshot(cur);
            shown++;
        }
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        fi_resume();
        runs++;
    });
    fi_reset();
    dbreg_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    tmpdir_remove(g_cdir);
    printf("  -> DB zone and a catalog that lists its name, under OOM: %u runs, the zone served in %u\n", runs, shown);
    assert(shown > 1);
}

/* ---------------------------------------------------------------------------
 * A catalog member is to become a zone { }, it leaves the catalog while the file is read (it is kept until the zone is there), and the rebuild fails for lack of memory.  The next configuration
 * has no such zone: the member, which is in no catalog any more, goes.
 * ------------------------------------------------------------------------- */
extern void (*_Atomic snapshot_test_zones_read_hook)(void);
static server_config_t *g_kept_cfg;
static void kept_between(void) {
    fi_pause();
    cat_run(g_kept_cfg, true, true);
    fi_resume();
}
static void test_fi_member_kept_rebuild_fails(void) {
    static server_config_t *cfg[2];                          /* (kept: snapshots that wait for their release have zones of them) */
    char conf[1024], b[2048];
    snprintf(g_cdir, sizeof(g_cdir), "/tmp/karidns_fi_kept_XXXXXX");
    assert(mkdtemp(g_cdir));
    cwrite("d1.zone", "$ORIGIN d1.test.\n$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
    fi_reset();
    for (int i = 0; i < 2; i++) {
        snprintf(conf, sizeof(conf), "view \"default\" { match-clients { any; };\n  zone \"cat1.example\" { type master; file \"%s/cat1.zone\"; catalog-zone yes; masters { 127.0.0.1; }; };\n", g_cdir);
        if (i) snprintf(conf + strlen(conf), sizeof(conf) - strlen(conf), "  zone \"d1.test\" { type master; file \"%s/d1.zone\"; };\n", g_cdir);
        snprintf(conf + strlen(conf), sizeof(conf) - strlen(conf), "};\n");
        cfg[i] = calloc(1, sizeof(*cfg[i]));
        assert(cfg[i]);
        if (parse_named_conf(conf, cfg[i]) != 0) { fprintf(stderr, "config rejected:\n%s", conf); abort(); }
    }
    g_kept_cfg = cfg[1];
    unsigned runs = 0, failed = 0;
    uint64_t gen = 1;
    FI_SWEEP({
        fi_pause();
        snprintf(b, sizeof(b), CATHDR("cat1.example.") "version IN TXT \"2\"\nu1.zones IN PTR d1.test.\n", g_serial++);
        cwrite("cat1.zone", b);
        cfg[0]->generation = gen++;
        atomic_store_explicit(&g_config_db.active, cfg[0], memory_order_release);
        rebuild_zone_db_from_config(cfg[0], false);
        snprintf(b, sizeof(b), CATHDR("cat1.example.") "version IN TXT \"2\"\n", g_serial++);
        cwrite("cat1.zone", b);
        cfg[1]->generation = gen++;
        atomic_store_explicit(&g_config_db.active, cfg[1], memory_order_release);
        atomic_store(&snapshot_test_zones_read_hook, kept_between);
        fi_resume();
        const int r = rebuild_zone_db_from_config(cfg[1], false);
        fi_pause();
        atomic_store(&snapshot_test_zones_read_hook, NULL);
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *d = find_zone_in_view(&s->views[0], "d1.test.");
        if (r < 0) {
            failed++;
            assert(d && d->is_catalog_member);
        }
        release_zone_snapshot(s);
        cfg[0]->generation = gen++;
        atomic_store_explicit(&g_config_db.active, cfg[0], memory_order_release);
        rebuild_zone_db_from_config(cfg[0], false);
        s = acquire_retained_zone_snapshot();
        assert(find_zone_in_view(&s->views[0], "d1.test.") == NULL);
        release_zone_snapshot(s);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        fi_resume();
        runs++;
    });
    fi_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    tmpdir_remove(g_cdir);
    printf("  -> a member kept for a zone { } whose rebuild fails: %u runs, the rebuild failed in %u\n", runs, failed);
    assert(failed > 1);
}

/* ---------------------------------------------------------------------------
 * 0.8: a reload with another configuration, under OOM: when the zones cannot be built nothing has come into force (the snapshot, the configuration and the data of every zone are those of before, and no
 * zone is left locked); else all of it has, but for a zone whose file could not be read, which keeps its data.
 * ------------------------------------------------------------------------- */
static int g_apply_calls;
static void apply_in_force(server_config_t *cfg, bool published) {
    g_apply_calls++;
    if (published) atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);
}
static void test_fi_reload_in_force(void) {
    server_config_t *cfg[2];
    char conf[1024], cat[1024];
    snprintf(g_cdir, sizeof(g_cdir), "/tmp/karidns_fi_apply_XXXXXX");
    assert(mkdtemp(g_cdir));
    fi_reset();
    for (int i = 0; i < 2; i++) {
        snprintf(conf, sizeof(conf), "view \"default\" { match-clients { any; };\n  zone \"stay.test\" { type master; file \"%s/stay.zone\"; allow-query { %s; }; };\n  zone \"%s.test\" { type master; file \"%s/z.zone\"; };\n  zone \"cat9.test\" { type master; file \"%s/cat9.zone\"; catalog-zone yes; masters { 192.0.2.9; }; };\n};\n", g_cdir,
                 i ? "any" : "none", i ? "new" : "gone", g_cdir, g_cdir);
        cfg[i] = calloc(1, sizeof(*cfg[i]));
        assert(cfg[i]);
        if (parse_named_conf(conf, cfg[i]) != 0) { fprintf(stderr, "config rejected:\n%s", conf); abort(); }
    }
    cwrite("z.zone", "$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
    unsigned runs = 0, failed = 0, kept = 0, members_back = 0, members_lost = 0;
    uint64_t gen = 1;
    FI_SWEEP({
        fi_pause();
        cwrite("stay.zone", "$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
        snprintf(cat, sizeof(cat), CATHDR("cat9.test.") "version IN TXT \"2\"\na.zones IN PTR m1.test.\nb.zones IN PTR m2.test.\n", 1);
        cwrite("cat9.zone", cat);
        cfg[0]->generation = gen; cfg[0]->rules_gen = gen++;
        atomic_store_explicit(&g_config_db.active, cfg[0], memory_order_release);
        rebuild_zone_db_from_config(cfg[0], false);
        zone_db_snapshot_t *const s0 = acquire_retained_zone_snapshot();
        zone_db_entry_t *const e = find_zone_in_view(&s0->views[0], "stay.test.");
        assert(e && e->serial == 1 && s0->cfg == cfg[0]);
        zone_version_t *const v = atomic_load(&e->rcu.active);
        cwrite("stay.zone", "$TTL 300\n@ IN SOA ns h 2 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.2\n");
        snprintf(cat, sizeof(cat), CATHDR("cat9.test.") "version IN TXT \"2\"\nb.zones IN PTR m2.test.\n", 2);
        cwrite("cat9.zone", cat);
        cfg[1]->generation = gen; cfg[1]->rules_gen = gen++;
        g_apply_calls = 0;
        fi_resume();
        const int r = rebuild_zone_db_in_force(cfg[1], false, NULL, 0, apply_in_force, true);
        fi_pause();
        zone_db_snapshot_t *const s1 = acquire_retained_zone_snapshot();
        if (r < 0) {
            failed++;
            /* (a member that the catalog would have lost is back: another snapshot, of the same configuration) */
            if (find_zone_in_view(&s1->views[0], "m1.test.")) members_back++;
            else members_lost++;
            assert(s1->cfg == cfg[0] && g_apply_calls == 0 && atomic_load(&g_config_db.active) == cfg[0] && atomic_load(&e->rcu.active) == v && e->serial == 1);
        } else {
            assert(find_zone_in_view(&s1->views[0], "m2.test.") != NULL);
            assert(s1 != s0 && s1->cfg == cfg[1] && g_apply_calls == 2 && atomic_load(&g_config_db.active) == cfg[1]);
            assert(find_zone_in_view(&s1->views[0], "gone.test.") == NULL);
            assert(e->serial == 2 ? atomic_load(&e->rcu.active) != v : r > 0 && atomic_load(&e->rcu.active) == v);
            kept += e->serial == 1;
        }
        assert(t_config_next == NULL && pthread_mutex_trylock(&e->writer_lock) == 0);
        pthread_mutex_unlock(&e->writer_lock);
        release_zone_snapshot(s1);
        release_zone_snapshot(s0);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        fi_resume();
        runs++;
    });
    fi_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    tmpdir_remove(g_cdir);
    printf("  -> a reload with other rules: %u runs, not in force in %u (the member of the catalog is there in %u, no memory for it in %u), a zone kept its data in %u\n", runs, failed, members_back, members_lost, kept);
    assert(failed > 1 && kept > 1 && members_back > 1);
}

/* ---------------------------------------------------------------------------
 * 0.8 B3: a zone { } goes from a view that takes feeds, and is held over with its settings.  Whatever finds no memory: the reload is made whole or not at all, and no zone is missing in between.
 * ------------------------------------------------------------------------- */
static void test_fi_held_over(void) {
    static server_config_t *cfg[2];
    char conf[2048];
    snprintf(g_cdir, sizeof(g_cdir), "/tmp/karidns_fi_held_XXXXXX");
    assert(mkdtemp(g_cdir));
    cwrite("h.zone", "$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\n");
    fi_reset();
    for (int i = 0; i < 2; i++) {
        snprintf(conf, sizeof(conf), "options { remote-control { listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; }; };\nview \"default\" { match-clients { any; };\n"
                 "  replicate \"one\" { upstreams { \"ns1\" 192.0.2.7; }; };\n  zone \"stays.test\" { type master; file \"%s/h.zone\"; };\n", g_cdir);
        if (!i) snprintf(conf + strlen(conf), sizeof(conf) - strlen(conf), "  zone \"goes.test\" { type master; file \"%s/h.zone\"; allow-query { 192.0.2.0/24; }; };\n", g_cdir);
        snprintf(conf + strlen(conf), sizeof(conf) - strlen(conf), "};\n");
        cfg[i] = calloc(1, sizeof(*cfg[i]));
        assert(cfg[i] && parse_named_conf(conf, cfg[i]) == 0);
    }
    unsigned runs = 0, failed = 0, late = 0;
    uint64_t gen = 1000;
    FI_SWEEP({
        fi_pause();
        cfg[0]->generation = gen; cfg[0]->rules_gen = gen++;
        atomic_store_explicit(&g_config_db.active, cfg[0], memory_order_release);
        assert(rebuild_zone_db_from_config(cfg[0], false) >= 0);
        zone_db_entry_t *re = replica_entry_new(cfg[0], "default", "feed.test.", "one");
        assert(re);
        for (int i = 0; i < 2; i++) {                    /* (two zones with settings that came with them: a reload makes them anew, and holds both locks meanwhile) */
            static const char *const NAME[] = { "feed.test.", "food.test." };
            zone_db_entry_t *n = i ? replica_entry_new(cfg[0], "default", NAME[i], "one") : re;
            uint8_t h = 0;
            const replica_change_t c = { .view = "default", .add = &n, .nadd = 1, .held = &h };
            zone_ext_shared_t *const sh = zone_rx_settings_parse("feed.test.", "allow-transfer { none; };\n", 26);
            assert(n && sh);
            pthread_mutex_lock(&n->writer_lock);
            (void)zone_rx_settings_apply_locked(n, sh);
            pthread_mutex_unlock(&n->writer_lock);
            assert(zone_rx_on(n) && snapshot_apply_replicas(&c) == 0);
            if (h != REPLICA_NAME_FREE) free_zone_db_entry(n);
        }
        atomic_store(&cfg[1]->acl_query_active, false);
        cfg[1]->generation = gen; cfg[1]->rules_gen = gen++;
        fi_resume();
        const int r = rebuild_zone_db_in_force(cfg[1], false, NULL, 0, apply_in_force, true);
        fi_pause();
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *goes = find_zone_exact_in_view(&s->views[0], "goes.test.");
        zone_db_entry_t *stays = find_zone_exact_in_view(&s->views[0], "stays.test.");
        zone_db_entry_t *feed = find_zone_exact_in_view(&s->views[0], "feed.test.");
        zone_db_entry_t *food = find_zone_exact_in_view(&s->views[0], "food.test.");
        assert(goes && stays && feed && food && feed->source == ZONE_SRC_REPLICA && stays->source == ZONE_SRC_CONFIG);
        zone_db_entry_t *const two[] = { feed, food };
        for (int i = 0; i < 2; i++) {
            assert(pthread_mutex_trylock(&two[i]->writer_lock) == 0 && zone_rx_on(two[i]) && zone_x(two[i])->rx_sh);      /* (never without them) */
            if (r >= 0) late += zone_x(two[i])->rx_gen != cfg[1]->generation;
            pthread_mutex_unlock(&two[i]->writer_lock);
        }
        const zone_version_t *v = atomic_load(&goes->rcu.active);
        assert(v && v->image && v->image->n_rrs == 3 && goes->source == (r < 0 ? ZONE_SRC_CONFIG : ZONE_SRC_REPLICA));
        if (r < 0) failed++;
        else assert(cfg_acl_query_active(cfg[1]) && zext(zone_entry_config(cfg[1], goes))->acl.query && strcmp(zone_entry_config(cfg[1], goes)->type, "slave") == 0);
        release_zone_snapshot(s);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        fi_resume();
        runs++;
    });
    fi_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    tmpdir_remove(g_cdir);
    printf("  -> a zone { } that is held over: %u runs, the rebuild failed in %u; settings that wait for the next tick: %u\n", runs, failed, late);
    assert(failed > 1 && failed < runs && late > 1);
}

/* ---------------------------------------------------------------------------
 * The cleanup thread of a retired snapshot cannot be started (pthread_create fails once).  The snapshot stays queued with its garbage
 * (the garbage of every later snapshot waits behind it, the release is in order), and the next try frees all of it: the next publish
 * (case 1) or the control thread's tick (case 2, gc_start_pending()) starts the threads.
 * ------------------------------------------------------------------------- */
static zone_db_entry_t *gc_mk(const char *name) {
    zone_db_entry_t *e = create_new_zone_entry(name, "default");
    assert(e);
    e->source = ZONE_SRC_DB;
    return e;
}

static void gc_commit(const char *name, int64_t id, int64_t ver) {
    uint8_t dg[32] = { 1 };
    zone_db_entry_t *e = gc_mk(name);
    assert(dbreg_commit("default", name, e, true, id, ver, dg, NULL) == 0);
}

static void test_fi_gc_thread_start(void) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)"static.test.";
    zc.type = (char *)"master";
    view_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.name = (char *)"default";
    vcfg.zones = &zc;
    server_config_t config;
    memset(&config, 0, sizeof(config));
    config.views = &vcfg;
    atomic_store_explicit(&g_config_db.active, &config, memory_order_release);

    for (int how = 0; how < 2; how++) {
        fi_reset();
        dbreg_reset();
        assert(rebuild_zone_db_snapshot(&config, NULL, NULL, NULL, NULL, 0));
        gc_snapshot_wait_idle();
        assert(zdir_gc_queued() == 0 && !gc_has_unstarted());
        gc_commit("g1.test.", 200, 1);
        gc_commit("g2.test.", 201, 1);
        assert(snapshot_apply_db_delta() > 0);                 /* the first snapshot retires, its thread starts */
        gc_snapshot_wait_idle();
        assert(zdir_gc_queued() == 0);

        /* a replacement (the old entry is garbage) and a deletion, with the cleanup thread of the retired snapshot failing */
        gc_commit("g2.test.", 201, 2);
        assert(dbreg_delete("default", "g1.test.", 200) == 1);
        fi_reset();
        fi_arm_nth(FI_PTHREAD_CREATE, 1);
        assert(snapshot_apply_db_delta() > 0);
        assert(fi_fired_kind(FI_PTHREAD_CREATE));
        assert(gc_has_unstarted() && zdir_gc_queued() == 1);   /* kept, with its garbage */
        gc_snapshot_wait_idle();
        assert(zdir_gc_queued() == 1);                         /* (nothing frees it) */
        fi_reset();

        if (how == 0) {
            /* the next publish: its snapshot queues behind the first, and both threads are started */
            gc_commit("g3.test.", 202, 1);
            assert(snapshot_apply_db_delta() > 0);
        } else {
            gc_start_pending();                                /* the control thread's tick */
        }
        gc_snapshot_wait_idle();
        assert(!gc_has_unstarted());
        assert(zdir_gc_queued() == 0);                         /* every queued snapshot was drained and freed with its garbage */
        fi_dir_check();
        zone_retire_process(true);
    }
    fi_reset();
    dbreg_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> cleanup thread that cannot be started: kept, then freed by the next publish and by the tick\n");
}

/* ---------------------------------------------------------------------------
 * R1 (0.7): one reclaim thread, in order, with counters.  A reader holds the current snapshot (a retained reference, as a zone transfer
 * does); three publications later three snapshots wait, the held one first, and none of the later ones is freed before it (the order
 * rule); the counters say so and grow with the wait; one warning names the retained reference and is not repeated within the minute.
 * When the reader lets go, everything is freed and the counters are 0.
 * ------------------------------------------------------------------------- */
void gc_set_warn_ms_for_test(int64_t ms);

static void test_gc_reclaim_queue(void) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)"static.test.";
    zc.type = (char *)"master";
    view_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.name = (char *)"default";
    vcfg.zones = &zc;
    server_config_t config;
    memset(&config, 0, sizeof(config));
    config.views = &vcfg;
    atomic_store_explicit(&g_config_db.active, &config, memory_order_release);
    fi_reset();
    dbreg_reset();
    assert(rebuild_zone_db_snapshot(&config, NULL, NULL, NULL, NULL, 0));
    gc_snapshot_wait_idle();
    gc_reclaim_stats_t gs;
    gc_reclaim_stats(&gs);
    assert(gs.snapshots_waiting == 0 && gs.oldest_age_ms == 0);
    uint64_t w0 = gs.warnings;

    gc_set_warn_ms_for_test(150);
    zone_db_snapshot_t *held = acquire_retained_zone_snapshot();
    assert(held);
    gc_commit("q1.test.", 400, 1);
    assert(snapshot_apply_db_delta() > 0);                   /* held retires */
    gc_commit("q2.test.", 401, 1);
    assert(snapshot_apply_db_delta() > 0);
    gc_commit("q3.test.", 402, 1);
    assert(snapshot_apply_db_delta() > 0);
    for (int i = 0; i < 500; i++) {                           /* up to 5 s */
        gc_reclaim_stats(&gs);
        if (gs.warnings > w0) break;
        usleep(10000);
    }
    assert(gs.warnings == w0 + 1);
    assert(gs.snapshots_waiting == 3 && zdir_gc_queued() == 3);   /* the later two are drained but wait behind the held one */
    assert(gs.oldest_age_ms >= 150);
    assert(strstr(g_gc_log, "1 retained reference(s)") && strstr(g_gc_log, "(3 snapshot(s)"));
    uint64_t age1 = gs.oldest_age_ms;
    usleep(300000);
    gc_reclaim_stats(&gs);
    assert(gs.warnings == w0 + 1);                            /* not repeated within the minute */
    assert(gs.oldest_age_ms >= age1 + 250 && gs.snapshots_waiting == 3);
    assert(gc_has_unstarted() == false);                      /* one thread, running, waits */

    release_zone_snapshot(held);
    gc_snapshot_wait_idle();
    gc_reclaim_stats(&gs);
    assert(gs.snapshots_waiting == 0 && gs.oldest_age_ms == 0 && zdir_gc_queued() == 0);
    zone_retire_process(true);
    gc_reclaim_stats(&gs);
    assert(gs.zone_retire_waiting == 0);
    gc_set_warn_ms_for_test(60000);
    fi_dir_check();
    dbreg_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> one reclaim thread: a held snapshot keeps the later ones (3 waiting), one warning, all freed after the release\n");
}

/* ---------------------------------------------------------------------------
 * Review low (0.7): a fork while the manager's reclaim thread runs ("forking anyway", gc_snapshot_wait_idle() gave up) hands the Backend
 * the queue as the thread left it.  gc_snapshot_detach_only() rebuilds the tail and the counts from the chain: a torn dequeue (head NULL,
 * a stale tail) must not swallow the later snapshots, a torn append gets its tail, the snapshot being released is given up, the
 * zone-version retire count is that of the stack.  Then real publications in the detached mode are all freed.  Runs last: the process is
 * in the Backend's mode afterwards.
 * ------------------------------------------------------------------------- */
void gc_queue_set_for_test(zone_db_snapshot_t *head, zone_db_snapshot_t *tail, size_t count, zone_db_snapshot_t *releasing, size_t zone_retire_count);
void gc_queue_get_for_test(zone_db_snapshot_t **head, zone_db_snapshot_t **tail, size_t *count, zone_db_snapshot_t **releasing, bool *joinable);

static void test_gc_detach_torn_queue(void) {
    zone_config_t zc;
    memset(&zc, 0, sizeof(zc));
    zc.domain = (char *)"static.test.";
    zc.type = (char *)"master";
    view_config_t vcfg;
    memset(&vcfg, 0, sizeof(vcfg));
    vcfg.name = (char *)"default";
    vcfg.zones = &zc;
    server_config_t config;
    memset(&config, 0, sizeof(config));
    config.views = &vcfg;
    atomic_store_explicit(&g_config_db.active, &config, memory_order_release);
    fi_reset();
    dbreg_reset();
    assert(rebuild_zone_db_snapshot(&config, NULL, NULL, NULL, NULL, 0));
    gc_snapshot_wait_idle();                                  /* (no thread runs, the queue is empty) */
    assert(zdir_gc_queued() == 0);
    zone_retire_process(true);

    zone_db_snapshot_t *h, *t, *rel;
    size_t n;
    bool joinable;
    /* a torn dequeue of the only one: head moved on to NULL, the tail still names it, the count not decremented */
    zone_db_snapshot_t *lost = calloc(1, sizeof(*lost));
    assert(lost);
    gc_queue_set_for_test(NULL, lost, 1, NULL, 3);           /* and a retire count that is not that of the (empty) stack */
    gc_snapshot_detach_only();
    gc_queue_get_for_test(&h, &t, &n, &rel, &joinable);
    assert(h == NULL && t == NULL && n == 0 && zdir_gc_queued() == 0 && !joinable);
    gc_reclaim_stats_t gs;
    gc_reclaim_stats(&gs);
    assert(gs.zone_retire_waiting == 0);
    free(lost);                                               /* (the thread that had it is gone: the child never frees it) */

    /* a torn append: s0 -> s1 linked, the tail still s0, the count 1; s0 was being released (its views given up) */
    zone_db_snapshot_t *s0 = calloc(1, sizeof(*s0)), *s1 = calloc(1, sizeof(*s1));
    assert(s0 && s1);
    void *views = malloc(16);
    assert(views);
    s0->views = views;
    s0->view_count = 1;
    s0->gc_queued = s1->gc_queued = true;
    s0->gc_next = s1;
    s1->gc_drained = true;
    gc_queue_set_for_test(s0, s0, 1, s0, 0);
    gc_snapshot_detach_only();
    gc_queue_get_for_test(&h, &t, &n, &rel, &joinable);
    assert(h == s0 && t == s1 && n == 2 && rel == NULL);
    assert(s0->views == NULL && s0->view_count == 0 && s0->gc_drained);
    free(views);
    gc_reclaim_stats(&gs);
    assert(gs.snapshots_waiting == 2);

    /* publications in the Backend's mode: they queue behind s1, the detached thread is started and frees all of them */
    gc_commit("t1.test.", 500, 1);
    assert(snapshot_apply_db_delta() > 0);
    gc_commit("t2.test.", 501, 1);
    assert(snapshot_apply_db_delta() > 0);
    for (int i = 0; i < 500 && zdir_gc_queued() != 0; i++) usleep(10000);   /* up to 5 s */
    gc_queue_get_for_test(&h, &t, &n, &rel, &joinable);
    assert(zdir_gc_queued() == 0 && h == NULL && t == NULL);
    gc_reclaim_stats(&gs);
    assert(gs.snapshots_waiting == 0);
    fi_reset();
    atomic_store_explicit(&g_config_db.active, NULL, memory_order_release);
    printf("  -> fork-torn reclaim queue: tail and counts rebuilt from the chain, later snapshots freed by the detached thread\n");
}


/* review low L4 dns_zone_image.c [3]: thaw_zone_arena() of an image with the zone's own ECS trusted-resolver list, with the Nth allocation failing, for
 * every N.  The thaw either fails or gives the zone its list: it must not succeed with the parsed list missing (the zone would fall back to the
 * server's trusted-resolver list).  0.8: and what comes of it after a change, the index with the order of the names that it knows, is the image of a full sort, or none. */
static bool fi_rename_last(zone_arena_t *b) {
    dns_record_t *const r = &b->records[b->count - 1];
    r->name = arena_strdup(b, "a.fi.test.");
    r->name_wire = NULL;
    r->name_wire_len = 0;
    return r->name != NULL;
}
static void test_fi_thaw_trusted_resolvers(void) {
    static char text[] = "$ORIGIN fi.test.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n";
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err = {0};
    char *root_ttl = NULL, *root_ecs = NULL, *root_loc = NULL;
    char *visited_paths[4] = { 0 };
    dev_t visited_devs[4] = { 0 };
    ino_t visited_inos[4] = { 0 };
    parse_context_t ctx = { .base_dir = ".", .default_origin = "fi.test.", .is_standalone_mode = true, .err_out = &err,
                            .visited_paths = visited_paths, .visited_devs = visited_devs, .visited_inos = visited_inos,
                            .visited_count = 0, .visited_cap = 4,
                            .shared_ttl_io = &root_ttl, .shared_ecs_tag_io = &root_ecs, .shared_loc_tag_io = &root_loc };
    fi_reset();
    assert(parse_zone_fast(text, strlen(text), &a, &ctx) >= 0);
    a.bind_ecs_trusted_resolver_count = 2;
    a.bind_ecs_trusted_resolvers = calloc(2, sizeof(char *));
    assert(a.bind_ecs_trusted_resolvers);
    a.bind_ecs_trusted_resolvers[0] = strdup("192.0.2.53");
    a.bind_ecs_trusted_resolvers[1] = strdup("2001:db8::/32");
    assert(build_zone_index(&a, true) == 0);
    a.image = zone_image_freeze(&a, "fi.test.");
    assert(a.image);
    zone_version_t v;
    memset(&v, 0, sizeof(v));
    v.image = a.image;

    zone_arena_t w;
    zone_arena_init(&w);
    assert(thaw_zone_arena(&v, &w) == 0 && fi_rename_last(&w));
    zone_arena_free_sorted_indexes(&w);
    assert(build_zone_index(&w, true) == 0);
    zone_image_t *const want = zone_image_freeze(&w, "fi.test.");
    assert(want);
    zone_arena_destroy(&w);

    unsigned thawed = 0, refused = 0, made = 0, not_made = 0;
    FI_SWEEP({
        zone_arena_t b;
        zone_arena_init(&b);
        if (thaw_zone_arena(&v, &b) == 0) {
            assert(b.bind_ecs_trusted_resolver_count == 2 && b.bind_ecs_trusted_resolvers_parsed != NULL);
            thawed++;
            zone_image_t *const next = fi_rename_last(&b) && build_zone_index(&b, true) == 0 ? zone_image_freeze(&b, "fi.test.") : NULL;
            assert(!next || (next->total_size == want->total_size && memcmp(next, want, want->total_size) == 0));
            if (next) made++;
            else not_made++;
            zone_image_free(next);
        } else {
            refused++;
        }
        zone_arena_destroy(&b);
    });
    fi_reset();
    assert(thawed >= 1 && refused >= 1 && made > 1 && not_made >= 1);
    zone_image_free(want);
    zone_arena_destroy(&a);
    printf("  -> thaw with a failing allocation: %u thawed with the list, %u refused\n", thawed, refused);
}

/* 0.8: the check of an image for a CNAME beside other data, where every record is restricted by tags (img_cname_conflict()), with the Nth allocation failing, for every N: out of memory is said as such (-2),
 * never that the zone is good or that its data are refused. */
static void test_fi_image_cname(void) {
    for (int meet = 0; meet < 2; meet++) {
        char text[4096];
        size_t tl = (size_t)snprintf(text, sizeof(text), "$ORIGIN fi.test.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n");
        for (int i = 0; i < 18; i++) tl += (size_t)snprintf(text + tl, sizeof(text) - tl, "$LOCATION t%02d\nc %s\n", i, i < 9 ? "CNAME ns" : "A 192.0.2.5");
        assert(tl < sizeof(text));
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t err = {0};
        char *root_ttl = NULL, *root_ecs = NULL, *root_loc = NULL;
        parse_context_t ctx = { .base_dir = ".", .default_origin = "fi.test.", .is_standalone_mode = true, .err_out = &err,
                                .shared_ttl_io = &root_ttl, .shared_ecs_tag_io = &root_ecs, .shared_loc_tag_io = &root_loc };
        fi_reset();
        assert(parse_zone_fast(text, tl, &a, &ctx) >= 0 && build_zone_index(&a, true) == 0);
        zone_image_t *const img = zone_image_freeze(&a, "fi.test.");
        assert(img && img->n_ext == 18);
        if (meet) {                                                                   /* (changed in the image: the parser would refuse the zone) */
            const zone_image_rr_t *const r = zone_image_rrs(img);
            zone_image_ext_t *const x = (zone_image_ext_t *)(void *)((uint8_t *)img + img->off_ext);
            uint32_t tag = 0;
            for (uint32_t k = 0; k < img->n_rrs; k++) if (r[k].type == 5) tag = x[r[k].ext_idx - 1].loc_tag_off;
            for (uint32_t k = 0; k < img->n_rrs; k++) if (r[k].type == 1 && r[k].ext_idx) x[r[k].ext_idx - 1].loc_tag_off = tag;
            assert(tag != 0);
        }
        zone_image_policy_t p;
        memset(&p, 0, sizeof(p));
        p.apex = "fi.test.";
        p.serial = 1;
        p.rr_count = img->n_rrs;
        p.extended = true;
        unsigned judged = 0, no_memory = 0, in_cname = 0;
        FI_SWEEP({
            char why[300] = "";
            const int rc = zone_image_validate_ex(img, img->total_size, &p, why, sizeof(why));
            if (rc == -2) {
                assert(strncmp(why, "out of memory", 13) == 0);
                no_memory++;
                if (strstr(why, "CNAME")) in_cname++;
            } else {
                assert(rc == (meet ? -1 : 0) && (!meet || strstr(why, "CNAME and other data: 'c.fi.test.'")));
                judged++;
            }
        });
        fi_reset();
        assert(judged == 1 && no_memory >= 4 && in_cname == 3);                       /* (the two lists and the table) */
        zone_image_free(img);
        zone_arena_destroy(&a);
    }
    printf("  -> an image with restricted CNAME records, a failing allocation: out of memory, no verdict\n");
}

int main(void) {
    printf("[*] Running test_fi_snapshot...\n");
    test_fi_thaw_trusted_resolvers();
    test_fi_image_cname();
    test_fi_snapshot_rebuild();
    test_fi_directory_delta();
    test_fi_gc_thread_start();
    test_gc_reclaim_queue();
    test_fi_delta_hide();
    test_fi_member_kept_rebuild_fails();
    test_fi_reload_in_force();
    test_fi_held_over();
    test_fi_catalog_membership();
    test_gc_detach_torn_queue();                 /* last: it leaves the process in the Backend's mode */
    tmpdir_remove(g_cdir);
    printf("[+] test_fi_snapshot passed successfully.\n");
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
