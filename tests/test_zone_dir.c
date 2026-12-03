/*
 * test_zone_dir.c - the zone directory (D1a) under concurrent readers.
 *
 * Readers do what the query path, the control thread's tick and the ALIAS scan do (zdir_find_exact(), zdir_find_suffix(), a walk of the
 * index, a walk of the tick list, every one inside a read section, without a lock), while one writer commits, replaces and deletes zones
 * and publishes deltas that cross growths of the index table and reuse tombstones.  What a reader checks:
 *   - a name that is found maps to an element and an entry of its own (the name of the element and of the entry is the name looked up);
 *   - a walk of the index never sees the same element twice and never sees an element without an entry;
 *   - every element of the tick list has an entry that ticks (a secondary).
 * The pointers a reader gets stay valid while it is in its read section (the garbage of the directory is released after the grace period
 * and after the older snapshots are drained), so any use after free shows up under AddressSanitizer, and any unsynchronized access to what
 * a writer changes under ThreadSanitizer (make test_zone_dir-asan, make test_zone_dir-tsan).  At the end the directory lists exactly the
 * zones the writer left registered.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <unistd.h>
#include <syslog.h>

#include "../dns_config_parser.h"
#include "../dns_utils.h"
#include "db/xfr_mocks.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

#define NZ 700              /* names z0.test. .. z699.test. */
#define READERS 3
#define ROUNDS 60
#define WALK_MAX 4096

static _Atomic bool g_stop;
static _Atomic long g_reads, g_bad;
/* 0.7: the deep zone the writer adds once during the run and never deletes (set after its snapshot is published) */
#define STABLE_ZONE "s5.s4.s3.stable.test."
static _Atomic bool g_stable_in;
static pthread_barrier_t g_start;

static void zname(int i, char *buf, size_t n) { snprintf(buf, n, "z%d.test.", i); }

static int cmp_vp(const void *a, const void *b) {
    const void *x = *(const void *const *)a, *y = *(const void *const *)b;
    return x < y ? -1 : x > y;
}

static void *reader(void *arg) {
    unsigned seed = (unsigned)(uintptr_t)arg * 2654435761u + 1;
    static __thread void *seen[WALK_MAX];
    pthread_barrier_wait(&g_start);
    for (unsigned loop = 0; !atomic_load(&g_stop); loop++) {
        const bool stable_in = atomic_load_explicit(&g_stable_in, memory_order_acquire);   /* (before the snapshot: one taken after it has the zone) */
        rcu_aux_read_lock();
        zone_db_snapshot_t *snap = acquire_zone_snapshot();
        view_snapshot_t *view = snapshot_find_view(snap, "default");
        for (int k = 0; view && k < 24; k++) {
            seed = seed * 1103515245u + 12345u;
            int i = (int)((seed >> 8) % NZ);
            char nm[64], q[96];
            zname(i, nm, sizeof(nm));
            snprintf(q, sizeof(q), "www.sub.%s", nm);
            zdir_elem_t *el = zdir_find_exact(view, nm);
            if (el) {
                zone_db_entry_t *en = zdir_entry(el);
                if (!en || !domain_names_match_ci(en->domain, nm) || !domain_names_match_ci(el->name, nm)) atomic_fetch_add(&g_bad, 1);
            }
            zdir_elem_t *sl = zdir_find_suffix(view, q);
            if (sl) {
                zone_db_entry_t *en = zdir_entry(sl);
                /* the zone that holds www.sub.zN.test. is zN.test. itself (there is no other zone above it) */
                if (!en || !domain_names_match_ci(en->domain, nm)) atomic_fetch_add(&g_bad, 1);
            }
            /* 0.7: the query path's lookup (zref_find_suffix(), with the depth skip of the heap table) under the 3- and 5-label zones the
             * writer adds and deletes (c.zN.test., a.b.c.zN.test.): what it finds is a zone of the name, and the deep zone that stays is always found */
            char dq[160];
            snprintf(dq, sizeof(dq), "www.a.b.c.%s", nm);
            zref_t zr;
            if (zref_find_suffix(view, dq, &zr)) {
                char c3[96], c5[112];
                snprintf(c3, sizeof(c3), "c.%s", nm);
                snprintf(c5, sizeof(c5), "a.b.c.%s", nm);
                const char *zn = zr.el ? zr.el->name : NULL;
                if (!zn || !zr.entry || !(domain_names_match_ci(zn, nm) || domain_names_match_ci(zn, c3) || domain_names_match_ci(zn, c5)) ||
                    !domain_names_match_ci(zr.entry->domain, zn))
                    atomic_fetch_add(&g_bad, 1);
            }
            if (stable_in && (!zref_find_suffix(view, "www.q." STABLE_ZONE, &zr) || !zr.el || !domain_names_match_ci(zr.el->name, STABLE_ZONE)))
                atomic_fetch_add(&g_bad, 1);
            atomic_fetch_add(&g_reads, 1);
        }
        if (view && loop % 4 == 0) {
            size_t n = 0;
            zdir_iter_t it;
            zdir_iter_init(&it, view);
            for (zdir_elem_t *e; (e = zdir_iter_next(&it)) && n < WALK_MAX;) {
                if (!zdir_entry(e)) atomic_fetch_add(&g_bad, 1);
                seen[n++] = e;
            }
            qsort(seen, n, sizeof(seen[0]), cmp_vp);
            for (size_t j = 1; j < n; j++)
                if (seen[j] == seen[j - 1]) atomic_fetch_add(&g_bad, 1);     /* the same element twice in one walk */
            if (n == 0) atomic_fetch_add(&g_bad, 1);                         /* (the zone { } block is always there) */
            size_t tn = 0;
            zdir_elem_t *const *tl = zdir_tick_list(view, &tn);
            for (size_t j = 0; j < tn; j++) {
                zone_db_entry_t *en = zdir_entry(tl[j]);
                if (!en || !en->is_secondary) atomic_fetch_add(&g_bad, 1);
            }
        }
        rcu_aux_read_unlock();
    }
    return NULL;
}

static zone_db_entry_t *mk_entry(int j) {
    char nm[64];
    zname(j, nm, sizeof(nm));
    zone_db_entry_t *e = create_new_zone_entry(nm, "default");
    if (!e) return NULL;
    e->source = ZONE_SRC_DB;
    e->kind = (j % 5 == 0) ? ZONE_KIND_SECONDARY : ZONE_KIND_PRIMARY;
    e->is_secondary = (j % 5 == 0);
    return e;
}

/* ---- 0.7 form A: the depth skip of the heap table (zdir_tab.dmax) ----
 * zref_find_suffix() does not probe a suffix with more labels than the deepest name of the table.  Its answer must stay the one of the
 * full walk: compared with zdir_find_suffix() (the heap directory without the skip) and with the longest registered suffix, over query
 * names of 1 to 8 labels (upper case, an escaped dot), while zones of other depths are added, deleted, re-added and the index grows. */
static const char *const k_depth_zones[] = { "dtest.", "a.dtest.", "b.a.dtest.", "x.y.z.w.dtest.", "deep.x.y.z.w.dtest.", "e\\.f.dtest.", "Q.R.S.dtest." };
#define N_DEPTH_ZONES (sizeof(k_depth_zones) / sizeof(k_depth_zones[0]))
static bool g_depth_live[N_DEPTH_ZONES];
static const char *g_depth_static;           /* a zone { } block of the configuration in force (a reload), NULL: none */

static zone_db_entry_t *mk_named(const char *nm) {
    zone_db_entry_t *e = create_new_zone_entry(nm, "default");
    if (!e) return NULL;
    e->source = ZONE_SRC_DB;
    e->kind = ZONE_KIND_PRIMARY;
    return e;
}

/* the longest live zone of k_depth_zones that is qname or a suffix of it at an unescaped label boundary (NULL: none) */
static const char *depth_oracle(const char *qname) {
    const char *cur = qname;
    for (;;) {
        for (size_t i = 0; i < N_DEPTH_ZONES; i++)
            if (g_depth_live[i] && domain_names_match_ci(k_depth_zones[i], cur)) return k_depth_zones[i];
        if (g_depth_static && domain_names_match_ci(g_depth_static, cur)) return g_depth_static;
        const char *dot = strchr_unescaped(cur, '.');
        if (!dot || !dot[1]) return NULL;
        cur = dot + 1;
    }
}

static void depth_check_all(const char *when) {
    static const char *const q[] = { "dtest.", "DTEST.", "a.dtest.", "www.a.dtest.", "c.b.a.dtest.", "1.2.3.4.5.c.b.a.dtest.", "w.dtest.", "z.w.dtest.",
                                     "y.z.w.dtest.", "x.y.z.w.dtest.", "X.Y.Z.W.DTEST.", "deep.x.y.z.w.dtest.", "a.deep.x.y.z.w.dtest.", "e\\.f.dtest.",
                                     "g.e\\.f.dtest.", "f.dtest.", "e.f.dtest.", "q.r.s.dtest.", "p.q.r.s.dtest.", "r.s.dtest.", "other.test.", "a.b.c.d.e.f.g.h.",
                                     "k.l.m.dtest.", "n.k.l.m.dtest.", "o.n.k.l.m.dtest.", "l.m.dtest." };
    rcu_aux_read_lock();
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    view_snapshot_t *view = snapshot_find_view(snap, "default");
    for (size_t i = 0; view && i < sizeof(q) / sizeof(q[0]); i++) {
        zref_t z;
        const bool found = zref_find_suffix(view, q[i], &z);
        zdir_elem_t *ref = zdir_find_suffix(view, q[i]);
        const char *want = depth_oracle(q[i]);
        /* (static.test. and the zN.test. zones of the rest of the test are not suffixes of these names) */
        const bool ok = found ? (z.el == ref && want && ref && domain_names_match_ci(ref->name, want)) : (!ref && !want);
        CHECK(ok);
        if (!ok) printf("  (%s) %s: zref %s, zdir %s, oracle %s\n", when, q[i], found && z.el ? z.el->name : "-", ref ? ref->name : "-", want ? want : "-");
    }
    rcu_aux_read_unlock();
}

static void depth_set(size_t i, bool live) {
    uint8_t dg[32] = { 7 };
    if (live) {
        zone_db_entry_t *e = mk_named(k_depth_zones[i]);
        CHECK(e != NULL);
        if (e && dbreg_commit("default", k_depth_zones[i], e, true, 5000 + (int64_t)i, 1, dg, NULL) != 0) {
            free_zone_db_entry(e);
            CHECK(!"commit");
            return;
        }
    } else {
        CHECK(dbreg_delete("default", k_depth_zones[i], 5000 + (int64_t)i) == 1);
    }
    g_depth_live[i] = live;
    (void)snapshot_apply_db_delta();
}

static void test_depth_skip(void) {
    printf("[TEST] the depth skip of the heap table: the zone of a name is the one of the full walk\n");
    depth_check_all("empty");
    depth_set(0, true);                                     /* dtest. (1 label) */
    depth_check_all("1 label");
    depth_set(1, true);                                     /* a.dtest. */
    depth_set(5, true);                                     /* e\.f.dtest. (2 labels, an escaped dot) */
    depth_check_all("2 labels");
    depth_set(3, true);                                     /* x.y.z.w.dtest. (5) */
    depth_set(4, true);                                     /* deep.x.y.z.w.dtest. (6) */
    depth_check_all("6 labels");
    depth_set(4, false);                                    /* the deepest goes: the table's depth stays (an upper bound) */
    depth_set(3, false);
    depth_check_all("deep zones deleted");
    depth_set(2, true);                                     /* b.a.dtest. (3) */
    depth_set(6, true);                                     /* Q.R.S.dtest. (4, upper case) */
    depth_check_all("3 and 4 labels");
    depth_set(4, true);                                     /* back */
    depth_check_all("6 labels again");
    /* a reload with a zone { } block of 4 labels, then back: the directory is built again from the configuration (and the database zones) */
    server_config_t *c2 = calloc(1, sizeof(*c2));
    CHECK(c2 && parse_named_conf("view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; zone \"k.l.m.dtest\" { type master; }; };\n", c2) == 0);
    server_config_t *c1 = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    atomic_store_explicit(&g_config_db.active, c2, memory_order_release);
    rebuild_zone_db_from_config(c2, false);
    g_depth_static = "k.l.m.dtest.";
    depth_check_all("reload with k.l.m.dtest");
    atomic_store_explicit(&g_config_db.active, c1, memory_order_release);
    rebuild_zone_db_from_config(c1, false);
    g_depth_static = NULL;
    depth_check_all("reload back");
    gc_snapshot_wait_idle();
    free_server_config_fields(c2);
    free(c2);
    /* the index grows past its first table (a rebuild of the table recomputes the depth from the elements it moves) */
    static bool live[NZ];
    uint8_t dg[32] = { 3 };
    for (int j = 0; j < NZ; j++) {
        char nm[64];
        zname(j, nm, sizeof(nm));
        zone_db_entry_t *e = mk_entry(j);
        if (e && dbreg_commit("default", nm, e, true, 1000 + j, 1, dg, NULL) == 0) live[j] = true;
        else if (e) free_zone_db_entry(e);
    }
    (void)snapshot_apply_db_delta();
    depth_check_all("index grown");
    for (int j = 0; j < NZ; j++) {
        char nm[64];
        zname(j, nm, sizeof(nm));
        if (live[j]) CHECK(dbreg_delete("default", nm, 1000 + j) == 1);
    }
    for (size_t i = 0; i < N_DEPTH_ZONES; i++)
        if (g_depth_live[i]) depth_set(i, false);
    (void)snapshot_apply_db_delta();
    depth_check_all("all deleted");

    /* zdir_elem.klen is one octet: every source refuses a zone name of more than 255 characters of text (the configuration, a catalog member, the
     * loader stream and the registry), so the longest name the directory gets is 255 characters with its dot (klen 254).  It is found; one more
     * character is refused by the registry (and never put in the directory with a cut klen). */
    for (int extra = 0; extra <= 1; extra++) {
        char ln[300], q[320];
        size_t k = 0;
        for (int lab = 0; lab < 2; lab++) {
            for (int i = 0; i < 60; i++) {
                ln[k++] = '\\';
                ln[k++] = '.';
            }
            ln[k++] = '.';
        }
        const char *tail = extra ? "longtestnamex." : "longtestname.";
        memcpy(ln + k, tail, strlen(tail) + 1);
        CHECK(strlen(ln) == (size_t)(255 + extra));
        snprintf(q, sizeof(q), "www.%s", ln);
        zone_db_entry_t *e = mk_named(ln);
        CHECK(e != NULL);
        if (!e) continue;
        uint8_t dg[32] = { 9 };
        const int rc = dbreg_commit("default", ln, e, true, 7000 + extra, 1, dg, NULL);
        if (extra) {
            CHECK(rc != 0);                                        /* (refused: no element with a cut klen) */
            if (rc != 0) free_zone_db_entry(e);
            continue;
        }
        CHECK(rc == 0);
        if (rc != 0) {
            free_zone_db_entry(e);
            continue;
        }
        (void)snapshot_apply_db_delta();
        rcu_aux_read_lock();
        view_snapshot_t *view = snapshot_find_view(acquire_zone_snapshot(), "default");
        zref_t z;
        CHECK(view && zref_find_suffix(view, q, &z) && z.el && domain_names_match_ci(z.el->name, ln) && z.el->klen == 254);
        CHECK(view && zref_find_suffix(view, ln, &z) && z.el && domain_names_match_ci(z.el->name, ln));
        rcu_aux_read_unlock();
        CHECK(dbreg_delete("default", ln, 7000) == 1);
        (void)snapshot_apply_db_delta();
    }
}

int main(void) {
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    CHECK(cfg && parse_named_conf("view \"default\" { match-clients { any; }; zone \"static.test\" { type master; }; };\n", cfg) == 0);
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);
    rebuild_zone_db_from_config(cfg, false);
    test_depth_skip();

    pthread_barrier_init(&g_start, NULL, READERS + 1);
    pthread_t th[READERS];
    for (long i = 0; i < READERS; i++) pthread_create(&th[i], NULL, reader, (void *)(i + 1));
    pthread_barrier_wait(&g_start);

    static bool live[NZ], deep3[NZ], deep5[NZ];
    uint8_t dg[32] = { 1 };
    unsigned seed = 12345;
    long ops = 0, deltas = 0;
    for (int round = 0; round < ROUNDS; round++) {
        /* a burst of additions that grows the index, a stretch of replacements and deletions that leaves tombstones, and the same zones back */
        int phase = round % 3;
        int lo = phase == 0 ? 0 : 100, hi = phase == 0 ? NZ : 400;
        for (int j = lo; j < hi; j++) {
            seed = seed * 1103515245u + 12345u;
            char nm[64];
            zname(j, nm, sizeof(nm));
            bool want_live = (phase == 1) ? ((seed >> 9) % 3 != 0) : (phase == 0 ? true : ((seed >> 9) % 2 == 0));
            if (want_live) {
                zone_db_entry_t *e = mk_entry(j);          /* new, or a replacement of the entry that is registered */
                if (!e) continue;
                bool created = true;
                if (dbreg_commit("default", nm, e, created, 1000 + j, 1, dg, NULL) != 0) {
                    free_zone_db_entry(e);
                    continue;
                }
                live[j] = true;
            } else if (live[j]) {
                CHECK(dbreg_delete("default", nm, 1000 + j) == 1);
                live[j] = false;
            }
            /* 0.7: deep zones under some of them come and go (the table's depth rises during the readers' lookups, and stays an upper bound) */
            if (j % 7 == 0) {
                char d3[96], d5[112];
                snprintf(d3, sizeof(d3), "c.%s", nm);
                snprintf(d5, sizeof(d5), "a.b.c.%s", nm);
                const bool w3 = ((seed >> 13) & 1) != 0, w5 = ((seed >> 14) & 1) != 0;
                if (w3 != deep3[j]) {
                    if (w3) {
                        zone_db_entry_t *e = mk_named(d3);
                        if (e && dbreg_commit("default", d3, e, true, 3000 + j, 1, dg, NULL) == 0) deep3[j] = true;
                        else if (e) free_zone_db_entry(e);
                    } else {
                        CHECK(dbreg_delete("default", d3, 3000 + j) == 1);
                        deep3[j] = false;
                    }
                }
                if (w5 != deep5[j]) {
                    if (w5) {
                        zone_db_entry_t *e = mk_named(d5);
                        if (e && dbreg_commit("default", d5, e, true, 4000 + j, 1, dg, NULL) == 0) deep5[j] = true;
                        else if (e) free_zone_db_entry(e);
                    } else {
                        CHECK(dbreg_delete("default", d5, 4000 + j) == 1);
                        deep5[j] = false;
                    }
                }
            }
            ops++;
            if (ops % 37 == 0) {
                (void)snapshot_apply_db_delta();
                deltas++;
            }
        }
        (void)snapshot_apply_db_delta();
        deltas++;
        if (round == 5) {                                  /* the deep zone that stays: committed and published, then the readers expect it */
            zone_db_entry_t *e = mk_named(STABLE_ZONE);
            CHECK(e && dbreg_commit("default", STABLE_ZONE, e, true, 9000, 1, dg, NULL) == 0);
            (void)snapshot_apply_db_delta();
            atomic_store_explicit(&g_stable_in, true, memory_order_release);
        }
        if (round % 10 == 9) {
            gc_snapshot_wait_idle();                       /* the older snapshots are drained: their garbage is freed while readers run */
            zone_retire_process(false);
        }
    }
    atomic_store(&g_stop, true);
    for (int i = 0; i < READERS; i++) pthread_join(th[i], NULL);
    /* the deep zones leave (the count at the end is of zN.test. and static.test.) */
    for (int j = 0; j < NZ; j++) {
        char nm[64], d3[96], d5[112];
        zname(j, nm, sizeof(nm));
        snprintf(d3, sizeof(d3), "c.%s", nm);
        snprintf(d5, sizeof(d5), "a.b.c.%s", nm);
        if (deep3[j]) CHECK(dbreg_delete("default", d3, 3000 + j) == 1);
        if (deep5[j]) CHECK(dbreg_delete("default", d5, 4000 + j) == 1);
    }
    CHECK(dbreg_delete("default", STABLE_ZONE, 9000) == 1);
    printf("  %ld operations, %ld deltas, %ld lookups by %d readers, %ld inconsistencies\n", ops, deltas, atomic_load(&g_reads), READERS,
           atomic_load(&g_bad));
    CHECK(atomic_load(&g_bad) == 0);
    CHECK(atomic_load(&g_reads) > 0);

    /* at the end the directory lists exactly the zones that are registered */
    (void)snapshot_apply_db_delta();
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, "default");
    CHECK(v != NULL);
    size_t want = 1;                                         /* static.test. */
    for (int j = 0; j < NZ; j++) {
        char nm[64];
        zname(j, nm, sizeof(nm));
        zone_db_entry_t *reg = dbreg_lookup_entry("default", nm);
        zone_db_entry_t *got = find_zone_exact_in_view(v, nm);
        CHECK(live[j] ? (reg != NULL && got == reg) : (reg == NULL && got == NULL));
        if (live[j]) want++;
    }
    CHECK(v && zdir_count(v) == want);
    release_zone_snapshot(s);
    gc_snapshot_wait_idle();
    CHECK(zdir_gc_queued() == 0);                            /* every retired snapshot was drained and freed with its garbage */
    dbreg_reset();
    zone_retire_process(true);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) return 1;
    printf("=== test_zone_dir: all checks passed ===\n");
    return 0;
}
