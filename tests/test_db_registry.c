/*
 * test_db_registry.c - the DB zone registry, the view delta and the zone install of the database loader link
 * (beta design 4.1-4.5, milestone B4b): dns_snapshot_rcu.c (dbreg_*, snapshot_apply_db_delta, the shadowing rules of
 * the full-configuration rebuild, dbcfg) and dns_db_install.c (db_zone_install_image()).
 *
 *  1. install: a zone built from AXFR-format messages is published into an entry (serial, SOA timers, image, NOTIFY
 *     only when a loaded zone changes its serial); every rejection rule leaves the entry as it was.
 *  2. registry and delta: commit / apply / delete, idempotence, source id check, rejected-only records, walk.
 *  2b. the view delta changes the zone directory's index in place (and moves it to a bigger table when it would get too full).
 *  3. D-PRIO: a configured zone hides a DB zone, the DB zone comes back when the configured zone is removed.
 *  4. dbcfg: zone_entry_config() returns it for DB zones, a replaced block is retired and freed.
 *  5. concurrent readers while zones are added and removed: a reader never sees a DB zone without its image.
 *  6. D17-1: a DB zone wins over a catalog member of its name, whichever came first (the delta and the full rebuild give it the name); when it
 *     leaves the tick makes the member; a DB zone without a version, two views; dbreg_find_info(), dbreg_counts2(), dbreg_snapshot_entry().
 *  7. the reload fast path: an unchanged zone set takes the old view over (the same zone directory, the pending queue
 *     survives, match-clients and options { ixfr-history } still apply); a zone { } added, removed or retyped, or a view
 *     added, rebuilds from the registry; the queue of a view that left is dropped.
 *  8. a DB zone that leaves marks the glue dirty: the zones whose glue came from it are looked at again by the tick.
 *  9. (D1a) the zone directory: elements (state, flags, SOA values, counters, walk, longest suffix), a delta in place (no copy of the
 *     index unless it grows, tombstones reused), what a reader holds stays valid until the older snapshots are drained (ordered
 *     release of the garbage), hidden elements and zones shared with another view, a replaced entry and the tick list, the bytes per
 *     zone, and the zone memory accounting (design 8.1: resident, retired, IXFR differences, entries that go).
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
#include <sched.h>
#include <stdarg.h>
#include <unistd.h>
#include <syslog.h>
#include <sys/stat.h>
#include <ftw.h>
#include <time.h>

#include "dns_config_parser.h"
#include "dns_db_install.h"
#include "dns_zone_image.h"
#include "dns_db_stream.h"
#include "dns_alias.h"
#include "dns_catalog_zone.h"
#include "dns_dynamic_update.h"
#include "dns_utils.h"
#include "db/xfr_mocks.h"
#include "long_work_probe.h"

int hot_cand_cmp(const void *a, const void *b);         /* (dns_snapshot_rcu.c, STATIC_TEST: the order of the hot list) */

/* the cleanup threads log the zone entries they free: the directory tests look at when that happens ("[GC] Freeing deleted zone 'x'") */
static pthread_mutex_t g_gc_log_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_gc_log[4096][64];
static int g_gc_logn;

static int g_hot_log;
static int g_hide_log;   /* "[DB] zone X from the DB is hidden by a zone in karidns.conf of the same name": said by the delta only (dplan_hide_push()) */

void syslog(int priority, const char *format, ...) {
    (void)priority;
    /* (the code logs through kdns_syslog(), which formats the message and passes it here as "%s") */
    if (strcmp(format, "%s") == 0) {
        va_list ap;
        va_start(ap, format);
        const char *msg = va_arg(ap, const char *);
        va_end(ap);
        if (strncmp(msg, "[DB] hot list: ", 15) == 0) g_hot_log++;       /* (dbreg_hot_emit(): zones left out for their long names, said once) */
        if (strncmp(msg, "[DB] zone ", 10) == 0 && strstr(msg, " from the DB is hidden by a zone in karidns.conf")) g_hide_log++;
        const char *key = "[GC] Freeing deleted zone '";
        if (strncmp(msg, key, strlen(key)) == 0) {
            pthread_mutex_lock(&g_gc_log_lock);
            if (g_gc_logn < 4096) {
                snprintf(g_gc_log[g_gc_logn], sizeof(g_gc_log[0]), "%s", msg + strlen(key));
                char *q = strrchr(g_gc_log[g_gc_logn], '\'');
                if (q) *q = '\0';
                g_gc_logn++;
            }
            pthread_mutex_unlock(&g_gc_log_lock);
        }
    }
}

static int gc_freed(const char *domain) {
    int n = 0;
    pthread_mutex_lock(&g_gc_log_lock);
    for (int i = 0; i < g_gc_logn; i++)
        if (strcmp(g_gc_log[i], domain) == 0) n++;
    pthread_mutex_unlock(&g_gc_log_lock);
    return n;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

/* ---------------------------------------------------------------- wire helpers */
typedef struct {
    uint8_t b[8192];
    size_t n;
    uint16_t an;
} msg_t;

static size_t put_name(uint8_t *p, const char *name) {
    size_t n = 0;
    const char *s = name;
    while (*s && !(s[0] == '.' && s[1] == '\0')) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        p[n++] = (uint8_t)l;
        memcpy(p + n, s, l);
        n += l;
        if (!dot) break;
        s = dot + 1;
    }
    p[n++] = 0;
    return n;
}

static void msg_init(msg_t *m) {
    memset(m, 0, sizeof(*m));
    m->b[2] = 0x84;                       /* QR, AA */
    m->n = 12;
}

static void msg_rr(msg_t *m, const char *owner, uint16_t type, uint16_t cls, const uint8_t *rd, size_t rdlen) {
    m->n += put_name(m->b + m->n, owner);
    m->b[m->n++] = (uint8_t)(type >> 8); m->b[m->n++] = (uint8_t)type;
    m->b[m->n++] = (uint8_t)(cls >> 8); m->b[m->n++] = (uint8_t)cls;
    m->b[m->n++] = 0; m->b[m->n++] = 0; m->b[m->n++] = 0x0e; m->b[m->n++] = 0x10;       /* TTL 3600 */
    m->b[m->n++] = (uint8_t)(rdlen >> 8); m->b[m->n++] = (uint8_t)rdlen;
    memcpy(m->b + m->n, rd, rdlen);
    m->n += rdlen;
    m->an++;
    m->b[6] = (uint8_t)(m->an >> 8); m->b[7] = (uint8_t)m->an;
}

static size_t soa_rd(uint8_t *p, const char *zone, uint32_t serial) {
    char mn[300], rn[300];
    snprintf(mn, sizeof(mn), "ns.%s", zone);
    snprintf(rn, sizeof(rn), "host.%s", zone);
    size_t n = put_name(p, mn);
    n += put_name(p + n, rn);
    uint32_t v[5] = { serial, 7200, 3600, 1209600, 300 };
    for (int i = 0; i < 5; i++) {
        p[n++] = (uint8_t)(v[i] >> 24); p[n++] = (uint8_t)(v[i] >> 16); p[n++] = (uint8_t)(v[i] >> 8); p[n++] = (uint8_t)v[i];
    }
    return n;
}

static void msg_soa(msg_t *m, const char *zone, uint32_t serial) {
    uint8_t rd[600];
    msg_rr(m, zone, 6, 1, rd, soa_rd(rd, zone, serial));
}

static void msg_a(msg_t *m, const char *owner, uint8_t last) {
    uint8_t rd[4] = { 192, 0, 2, last };
    msg_rr(m, owner, 1, 1, rd, 4);
}

static void msg_ns(msg_t *m, const char *owner, const char *target) {
    uint8_t rd[300];
    msg_rr(m, owner, 2, 1, rd, put_name(rd, target));
}

/* SOA, NS, nrr A records, SOA: one message */
static void zone_msg(msg_t *m, const char *zone, uint32_t serial, int nrr) {
    msg_init(m);
    msg_soa(m, zone, serial);
    char ns[300];
    snprintf(ns, sizeof(ns), "ns.%s", zone);
    msg_ns(m, zone, ns);
    for (int i = 0; i < nrr; i++) {
        char o[320];
        snprintf(o, sizeof(o), "h%d.%s", i, zone);
        msg_a(m, o, (uint8_t)(i + 1));
    }
    msg_soa(m, zone, serial);
}

static void zone_msg_alias(msg_t *m, const char *zone, uint32_t serial, bool with_alias) {
    msg_init(m);
    msg_soa(m, zone, serial);
    char ns[300], o[320];
    snprintf(ns, sizeof(ns), "ns.%s", zone);
    msg_ns(m, zone, ns);
    msg_a(m, ns, 1);
    if (with_alias) {
        uint8_t rd[300];
        snprintf(o, sizeof(o), "www.%s", zone);
        msg_rr(m, o, 65401, 1, rd, put_name(rd, "target.example.net."));
    }
    msg_soa(m, zone, serial);
}

/* ---------------------------------------------------------------- fixtures */
static char g_dir[128];

static int rm_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb; (void)type; (void)ftw;
    return remove(path);
}

static server_config_t *load_conf(const char *fmt, ...) {
    char text[8192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    server_config_t *cfg = calloc(1, sizeof(*cfg));
    CHECK(cfg != NULL);
    int rc = parse_named_conf(text, cfg);
    if (rc != 0) { fprintf(stderr, "config failed:\n%s\n", text); exit(1); }
    return cfg;
}

static void rebuild(server_config_t *cfg) {
    atomic_store_explicit(&g_config_db.active, cfg, memory_order_release);
    rebuild_zone_db_from_config(cfg, false);
}

/* the names of the entries the tests made: in_snapshot() must not read e->domain, because an entry that has left the
 * snapshot may already be freed by a cleanup thread.  Newest first, so a reused address finds its current name. */
static struct { const zone_db_entry_t *e; char name[256]; } *g_names;
static size_t g_nnames, g_cap_names;

static void remember_name(const zone_db_entry_t *e, const char *zone) {
    if (g_nnames == g_cap_names) {
        size_t cap = g_cap_names ? g_cap_names * 2 : 256;
        void *p = realloc(g_names, cap * sizeof(*g_names));
        if (!p) { perror("realloc"); exit(1); }
        g_names = p;
        g_cap_names = cap;
    }
    g_names[g_nnames].e = e;
    snprintf(g_names[g_nnames].name, sizeof(g_names[0].name), "%s", zone);
    g_nnames++;
}

static const char *entry_name(const zone_db_entry_t *e) {
    for (size_t i = g_nnames; i-- > 0;)
        if (g_names[i].e == e) return g_names[i].name;
    printf("  in_snapshot(): an entry the test did not record (remember_name())\n");
    CHECK(false);
    return "";
}

static zone_db_entry_t *new_entry(const char *view, const char *zone) {
    zone_db_entry_t *e = create_new_zone_entry(zone, view);
    CHECK(e != NULL);
    remember_name(e, zone);
    zone_config_t *dc = db_zone_config_new(zone, NULL);
    CHECK(dc != NULL);
    e->source = ZONE_SRC_DB;
    e->kind = ZONE_KIND_PRIMARY;
    atomic_store_explicit(&e->dbcfg, dc, memory_order_release);
    return e;
}

/* 0.7 M3: a zone of the database arrives as a zone image.  The messages of these tests are those of an AXFR (the builders above); the arena that parse_xfr_packet() makes of them (as the
 * Backend did before the image) is frozen into the image that the loader would have sent, then checked as the stream thread checks it (zone_image_validate_ex(), with the count `declared` as
 * ZONE_BEGIN of an AXFR counted it: both SOAs and the extension records) and installed (db_zone_install_image()).  A rule that the old stream had at the framing of the messages (a record after the
 * closing SOA, an owner outside the zone that the parser skips) is checked here only as far as the helper needs it; the rules of the image are in test_zone_image. */
static int install_msgs_x(zone_db_entry_t *e, const char *zone, uint64_t declared, uint32_t flags, bool has_serial, uint32_t decl_serial, const msg_t *ms, int nm, char *why, size_t whylen,
                          bool *notified) {
    zone_arena_t a;
    zone_arena_init(&a);
    axfr_session_t s;
    memset(&s, 0, sizeof(s));
    s.is_extended_mode = (flags & KDB_ZF_EXTENDED) != 0;       /* (this scaffold stands for a negotiated Extended AXFR: the records of the extension are taken) */
    if (flags & KDB_ZF_TINYDNS) a.is_tinydns_format = true;
    int rc = 0;
    for (int i = 0; i < nm && rc == 0; i++)
        if (parse_xfr_packet(ms[i].b, ms[i].n, &a, NULL, &s, zone) != 0) { snprintf(why, whylen, "malformed zone data"); rc = -1; }
    if (rc == 0 && s.out_of_zone_skipped > 0) { snprintf(why, whylen, "record with an owner outside the zone"); rc = -1; }
    if (rc == 0 && !s.is_finished) { snprintf(why, whylen, "zone data ends before the final SOA"); rc = -1; }
    zone_image_t *img = NULL;
    if (rc == 0) {
        zone_arena_drop_unencodable(&a, NULL, NULL);
        zone_arena_shrink_records(&a);
        if (build_zone_index(&a, true) != 0 || !(img = zone_image_freeze(&a, zone))) { snprintf(why, whylen, "cannot build the zone image"); rc = -1; }
    }
    uint32_t serial = decl_serial;
    if (rc == 0 && !has_serial) {
        const uint32_t soa = zone_image_apex_soa(img);
        zone_image_soa_t n;
        serial = soa != ZONE_IMAGE_NONE && zone_image_soa(img, soa, NULL, 0, NULL, 0, &n) == 0 ? n.serial : 0;
    }
    if (rc == 0) {
        const uint64_t want = declared - 1 - s.ext_records;
        const zone_image_policy_t pol = { zone, serial, want, img->total_size, 0, 0, (flags & KDB_ZF_EXTENDED) != 0, (flags & KDB_ZF_TINYDNS) != 0, false };
        if (zone_image_validate_ex(img, img->total_size, &pol, why, whylen) != 0) rc = -1;
    }
    if (rc == 0 && db_zone_install_image(e, img, notified, why, whylen) != 0) rc = -1;
    else if (rc == 0) img = NULL;                        /* (the entry's version owns it) */
    zone_image_free(img);
    zone_arena_destroy(&a);
    return rc;
}

static int install_msgs_f(zone_db_entry_t *e, const char *zone, uint64_t declared, uint32_t flags, const msg_t *ms, int nm, char *why, size_t whylen) {
    return install_msgs_x(e, zone, declared, flags, false, 0, ms, nm, why, whylen, NULL);
}

static int install_msgs(zone_db_entry_t *e, const char *zone, uint64_t declared, const msg_t *ms, int nm, char *why, size_t whylen, bool *notified) {
    return install_msgs_x(e, zone, declared, 0, false, 0, ms, nm, why, whylen, notified);
}

/* a complete zone through the same steps as the ingest thread: build, install, register */
static zone_db_entry_t *add_zone(const char *view, const char *zone, uint32_t serial, int nrr, int64_t id) {
    msg_t m;
    zone_msg(&m, zone, serial, nrr);
    zone_db_entry_t *e = dbreg_lookup_entry(view, zone);
    bool created = false;
    if (!e) { e = new_entry(view, zone); created = true; }
    char why[128];
    int rc = install_msgs(e, zone, (uint64_t)nrr + 3, &m, 1, why, sizeof(why), NULL);
    if (rc != 0) { printf("  install of %s failed: %s\n", zone, why); CHECK(rc == 0); return NULL; }
    uint8_t dg[32] = { 1 };
    bool sh = false;
    CHECK(dbreg_commit(view, zone, e, created, id, serial, dg, &sh) == 0);
    return e;
}

static bool in_snapshot(const char *view, zone_db_entry_t *e) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    bool r = v && find_zone_exact_in_view(v, entry_name(e)) == e;
    release_zone_snapshot(s);
    return r;
}

static bool name_in_snapshot(const char *view, const char *name) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    bool r = v && find_zone_exact_in_view(v, name) != NULL;
    release_zone_snapshot(s);
    return r;
}

/* the name is in the directory of the view, with its data in memory or not */
static bool name_in_index(const char *view, const char *name) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    const view_snapshot_t *v = snapshot_find_view(s, view);
    const bool r = v && zdir_find_exact(v, name) != NULL;
    release_zone_snapshot(s);
    return r;
}

/* ---------------------------------------------------------------- 1. install */
/* the NOTIFYs of the zone that wait among the zones that are not in memory (notify-delay) and whose time has come at `now`; all that are due are taken */
static int later_due(time_t now, const char *view, const char *zone) {
    char v[KARIDNS_VIEW_NAME_MAX], z[256];
    int n = 0;
    zdir_apex_t *ap;
    zone_ext_shared_t *sh;
    while (dbreg_notify_due(now, v, sizeof(v), z, sizeof(z), &ap, &sh)) {
        n += strcmp(v, view) == 0 && strcmp(z, zone) == 0;
        free(ap);
        zone_ext_shared_unref(sh);
    }
    return n;
}
static void test_install(void) {
    printf("[TEST] DB install: a zone image made of AXFR-format messages, the rejections that are the install's...\n");
    zone_db_entry_t *e = new_entry("default", "a.test.");
    msg_t m;
    char why[128] = "";
    bool notified = true;

    zone_msg(&m, "a.test.", 10, 3);
    CHECK(install_msgs(e, "a.test.", 3 + 3, &m, 1, why, sizeof(why), &notified) == 0);
    CHECK(!notified);                                           /* the first load sends no NOTIFY (R-21) */
    CHECK(e->serial == 10 && e->refresh == 7200 && e->retry == 3600 && e->expire == 1209600);
    zone_version_t *v = atomic_load(&e->rcu.active);
    CHECK(v->image && v->image->n_rrs == 5);                    /* SOA, NS, 3 A (the closing SOA is not a record) */
    CHECK(!atomic_load(&e->notify_now));

    /* a new serial of a loaded zone: published, NOTIFY requested */
    zone_msg(&m, "a.test.", 11, 4);
    CHECK(install_msgs(e, "a.test.", 4 + 3, &m, 1, why, sizeof(why), &notified) == 0);
    CHECK(notified && !atomic_load(&e->notify_now) && later_due(time(NULL), zone_vname(e), "a.test.") == 1);      /* (it waits in the table of the control thread) */
    CHECK(e->serial == 11);
    v = atomic_load(&e->rcu.active);
    CHECK(v->image && v->image->n_rrs == 6);
    atomic_store(&e->notify_now, false);
    /* the same serial again: published again, no NOTIFY; a lower serial is accepted (an operator restoring old data) */
    zone_msg(&m, "a.test.", 11, 4);
    CHECK(install_msgs(e, "a.test.", 7, &m, 1, why, sizeof(why), &notified) == 0 && !notified);
    zone_msg(&m, "a.test.", 5, 2);
    CHECK(install_msgs(e, "a.test.", 5, &m, 1, why, sizeof(why), &notified) == 0);
    CHECK(e->serial == 5);

    uint32_t keep_serial = e->serial;
    size_t keep_rrs = atomic_load(&e->rcu.active)->image->n_rrs;

    /* the zone in several messages */
    {
        msg_t a, b, c;
        msg_init(&a); msg_soa(&a, "a.test.", 20); msg_ns(&a, "a.test.", "ns.a.test.");
        msg_init(&b); msg_a(&b, "x.a.test.", 1); msg_a(&b, "y.a.test.", 2);
        msg_init(&c); msg_soa(&c, "a.test.", 20);
        msg_t ms[3] = { a, b, c };
        CHECK(install_msgs(e, "a.test.", 5, ms, 3, why, sizeof(why), &notified) == 0);
        CHECK(e->serial == 20 && atomic_load(&e->rcu.active)->image->n_rrs == 4);
        keep_serial = 20;
        keep_rrs = 4;
    }

    /* rejections: the entry keeps its last good version */
    zone_msg(&m, "a.test.", 30, 2);
    CHECK(install_msgs(e, "a.test.", 6, &m, 1, why, sizeof(why), NULL) != 0 && strstr(why, "declared"));            /* ZONE_BEGIN counted another number of RRs than the image has */
    CHECK(install_msgs(e, "a.test.", 4, &m, 1, why, sizeof(why), NULL) != 0 && strstr(why, "declared"));
    {   /* a subdomain's SOA first: it is inside the zone but not the apex */
        msg_init(&m); msg_soa(&m, "sub.a.test.", 31); msg_a(&m, "a.test.", 1); msg_soa(&m, "sub.a.test.", 31);
        CHECK(install_msgs(e, "a.test.", 3, &m, 1, why, sizeof(why), NULL) != 0 && strstr(why, "SOA outside the apex"));
    }
    {   /* ZONE_BEGIN declared another serial than the SOA of the data (B8t-2): refused, the entry stays */
        zone_msg(&m, "a.test.", 41, 1);
        CHECK(install_msgs_x(e, "a.test.", 4, 0, true, 40, &m, 1, why, sizeof(why), NULL) != 0 && strstr(why, "not the one ZONE_BEGIN declared"));
        CHECK(e->serial == keep_serial);
        CHECK(install_msgs_x(e, "a.test.", 4, 0, true, 41, &m, 1, why, sizeof(why), NULL) == 0);      /* the declared serial is the one in the data: published */
        CHECK(e->serial == 41);
        keep_serial = 41;
        keep_rrs = atomic_load(&e->rcu.active)->image->n_rrs;
    }
    {   /* two SOAs (a different serial in the middle) */
        msg_init(&m); msg_soa(&m, "a.test.", 31); msg_soa(&m, "a.test.", 32); msg_soa(&m, "a.test.", 31);
        int rc2 = install_msgs(e, "a.test.", 3, &m, 1, why, sizeof(why), NULL);
        CHECK(rc2 != 0 && strstr(why, "SOA"));
    }
    {   /* a class other than IN */
        uint8_t rd[4] = { 1, 2, 3, 4 };
        msg_init(&m); msg_soa(&m, "a.test.", 31); msg_rr(&m, "x.a.test.", 1, 3, rd, 4); msg_soa(&m, "a.test.", 31);
        CHECK(install_msgs(e, "a.test.", 3, &m, 1, why, sizeof(why), NULL) != 0 && (strstr(why, "class") || strstr(why, "malformed")));
    }
    {   /* garbage inside a valid frame */
        zone_msg(&m, "a.test.", 32, 2);
        m.n -= 7;                                         /* garbage inside a valid frame: a truncated RR */
        CHECK(install_msgs(e, "a.test.", 6, &m, 1, why, sizeof(why), NULL) != 0 && strstr(why, "malformed"));
    }
    CHECK(e->serial == keep_serial && atomic_load(&e->rcu.active)->image->n_rrs == keep_rrs);
    {   /* B8: an announced zone is installed: the tag reaches the image, the tinydns flag too */
        uint8_t lan[3] = { 'l', 'a', 'n' };
        msg_t m;
        char why[128];
        msg_init(&m); msg_soa(&m, "a.test.", 40); msg_rr(&m, "a.test.", 65401, 65302, lan, 3); msg_a(&m, "x.a.test.", 1);
        msg_rr(&m, "a.test.", 65401, 65302, (const uint8_t *)"", 0); msg_soa(&m, "a.test.", 40);
        CHECK(install_msgs_f(e, "a.test.", 5, KDB_ZF_EXTENDED | KDB_ZF_TINYDNS, &m, 1, why, sizeof(why)) == 0);
        const zone_image_t *img = atomic_load(&e->rcu.active)->image;
        CHECK(img && img->n_rrs == 2 && (img->flags & ZONE_IMAGE_F_TINYDNS));
        bool tagged = false;
        for (uint32_t k = 0; img && k < img->n_rrs; k++) {
            const zone_image_ext_t *x = zone_image_rr_ext(img, k);
            if (x && x->loc_tag_off && strcmp(zone_image_str(img, x->loc_tag_off), "lan") == 0) tagged = true;
        }
        CHECK(tagged);
        msg_init(&m); msg_soa(&m, "a.test.", 41); msg_a(&m, "x.a.test.", 1); msg_soa(&m, "a.test.", 41);   /* the flag alone: no extension records */
        CHECK(install_msgs_f(e, "a.test.", 3, KDB_ZF_TINYDNS, &m, 1, why, sizeof(why)) == 0);
        img = atomic_load(&e->rcu.active)->image;
        CHECK(img && (img->flags & ZONE_IMAGE_F_TINYDNS));
        CHECK(install_msgs_f(e, "a.test.", 3, 0, &m, 1, why, sizeof(why)) == 0);
        img = atomic_load(&e->rcu.active)->image;
        CHECK(img && !(img->flags & ZONE_IMAGE_F_TINYDNS));
    }
    zone_retire_process(true);          /* the retired versions hold a reference of the entry */
    free_zone_db_entry(e);
}

/* ---------------------------------------------------------------- 2. registry and delta */
typedef struct { int n, limit; } walk_ctx_t;
static bool cb_count(void *ud, const char *view, const dbreg_zone_t *z) {
    (void)view; (void)z;
    walk_ctx_t *p = ud;
    if (p->n >= p->limit) return false;
    p->n++;
    return true;
}

static void test_registry_delta(void) {
    printf("[TEST] DB registry: commit, view delta, delete, rejected-only records...\n");
    char path[300];
    snprintf(path, sizeof(path), "%s/file.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$ORIGIN file.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n", f);
    fclose(f);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n"
                                     "  zone \"file.test\" { type master; file \"%s\"; }; };\n"
                                     "view \"other\" { match-clients { 10.0.0.0/8; };\n"
                                     "  zone \"file.test\" { type master; file \"%s\"; }; };\n", path, path);
    rebuild(cfg);
    CHECK(name_in_snapshot("default", "file.test.") && name_in_snapshot("other", "file.test."));

    zone_db_entry_t *a = add_zone("default", "a.test.", 1, 2, 11);
    zone_db_entry_t *b = add_zone("default", "b.test.", 1, 2, 12);
    zone_db_entry_t *c = add_zone("other", "c.test.", 1, 2, 13);
    CHECK(dbreg_pending_count() == 3);
    CHECK(!in_snapshot("default", a));                         /* installed but not visible until the delta */
    CHECK(snapshot_apply_db_delta() == 3);
    CHECK(in_snapshot("default", a) && in_snapshot("default", b) && in_snapshot("other", c));
    CHECK(!in_snapshot("default", c));                         /* views are separate */
    CHECK(name_in_snapshot("default", "file.test."));
    CHECK(dbreg_pending_count() == 0 && snapshot_apply_db_delta() == 0);

    /* the same name in the other view is another entry */
    zone_db_entry_t *a2 = add_zone("other", "a.test.", 7, 1, 21);
    CHECK(a2 && a2 != a);
    CHECK(snapshot_apply_db_delta() == 1);
    CHECK(in_snapshot("other", a2) && in_snapshot("default", a));

    /* a new version of a registered zone: same entry, no delta */
    zone_db_entry_t *a_again = add_zone("default", "a.test.", 2, 3, 11);
    CHECK(a_again == a && dbreg_pending_count() == 0);
    CHECK(a->serial == 2);

    /* delete: wrong id does nothing, right id queues the removal */
    CHECK(dbreg_delete("default", "a.test.", 999) == 0);
    CHECK(dbreg_delete("default", "nothere.test.", 1) == 0);
    CHECK(dbreg_delete("default", "A.TEST.", 11) == 1);        /* names compare case-insensitively */
    CHECK(dbreg_lookup_entry("default", "a.test.") == NULL);
    CHECK(dbreg_pending_count() == 1);
    CHECK(in_snapshot("default", a));                          /* still served until the delta */
    CHECK(snapshot_apply_db_delta() == 1);
    CHECK(!name_in_snapshot("default", "a.test.") && in_snapshot("default", b));
    CHECK(in_snapshot("other", a2));

    /* a rejection keeps the last good version; a record without a version is only an error */
    CHECK(dbreg_reject("default", "b.test.", 12, "bad row 7"));
    CHECK(dbreg_lookup_entry("default", "b.test.") == b);
    CHECK(dbreg_reject("default", "never.test.", 99, "no SOA"));
    CHECK(dbreg_lookup_entry("default", "never.test.") == NULL);
    size_t total, rej, shd;
    dbreg_counts(&total, &rej, &shd);
    CHECK(total == 3 && rej == 2 && shd == 0);                 /* b, c, a2 hold a version; b and never are rejected */
    CHECK(dbreg_delete("default", "never.test.", 99) == 1);    /* an error-only record can be deleted too */
    CHECK(dbreg_pending_count() == 0);

    /* walk: in two chunks the whole registry is seen once */
    {
        walk_ctx_t w = { 0, 2 };
        dbreg_cursor_t cur;
        memset(&cur, 0, sizeof(cur));
        int seen = 0;
        bool done = false;
        for (int round = 0; round < 10 && !done; round++) {
            w.n = 0;
            done = dbreg_walk(&cur, cb_count, &w);
            seen += w.n;
        }
        CHECK(done && seen == 3);
    }

    /* a new entry for a name that is registered replaces it: the old one leaves */
    zone_db_entry_t *b_new = new_entry("default", "b.test.");
    {
        msg_t m;
        zone_msg(&m, "b.test.", 50, 1);
        char why[128];
        CHECK(install_msgs(b_new, "b.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        uint8_t dg[32] = { 0 };
        bool sh;
        CHECK(dbreg_commit("default", "b.test.", b_new, true, 12, 50, dg, &sh) == 0 && !sh);
        CHECK(dbreg_pending_count() == 2);
        CHECK(snapshot_apply_db_delta() == 2);
        CHECK(in_snapshot("default", b_new) && !in_snapshot("default", b));
    }

    dbreg_reset();
    CHECK(dbreg_pending_count() == 0);
}

/* ---------------------------------------------------------------- 2b. the delta patches the hash tables */
/* snapshot_apply_db_delta() copies and patches the hash tables of the old snapshot (append for an addition, move-the-last-entry
 * for a removal) and rebuilds them only when the load factor would pass one half.  After every step every live zone must be found
 * by its exact name and by a name below it, every removed one by neither, whichever of the two ways was taken. */
#define INC_N 520
static void inc_verify(const char *view, zone_db_entry_t **ent, const bool *alive, int n) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    CHECK(v != NULL);
    int live = 0;
    for (int i = 0; v && i < n; i++) {
        char name[64], sub[96];
        snprintf(name, sizeof(name), "t%d.test.", i);
        snprintf(sub, sizeof(sub), "www.t%d.test.", i);
        zone_db_entry_t *x = find_zone_exact_in_view(v, name), *y = find_zone_in_view(v, sub);
        if (alive[i]) {
            live++;
            if (x != ent[i] || y != ent[i]) printf("  zone %s: exact %p suffix %p expected %p\n", name, (void *)x, (void *)y, (void *)ent[i]);
            CHECK(x == ent[i] && y == ent[i]);
        } else {
            CHECK(x == NULL && y == NULL);
        }
    }
    CHECK(v && find_zone_exact_in_view(v, "file.test.") != NULL);        /* the configured zone is untouched */
    size_t counted = 0;
    zdir_iter_t cit;
    zdir_iter_init(&cit, v);
    while (v && zdir_iter_next(&cit)) counted++;
    CHECK(counted == (size_t)live + 1);                                  /* no entry twice, none lost, no stale pointer */
    CHECK(zdir_count(v) == counted);                                     /* the counter agrees with the slots */
    release_zone_snapshot(s);
}

static void inc_add(const char *view, zone_db_entry_t **ent, bool *alive, int i) {
    char name[64];
    snprintf(name, sizeof(name), "t%d.test.", i);
    ent[i] = add_zone(view, name, 1, 1, 5000 + i);
    alive[i] = ent[i] != NULL;
}

static void inc_del(const char *view, bool *alive, int i) {
    char name[64];
    snprintf(name, sizeof(name), "t%d.test.", i);
    CHECK(dbreg_delete(view, name, 5000 + i) == 1);
    alive[i] = false;
}

static void test_incremental_delta(void) {
    printf("[TEST] view delta: patched hash tables (add, remove, swap of the last entry, growth)...\n");
    char path[300];
    snprintf(path, sizeof(path), "%s/inc.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$ORIGIN file.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n", f);
    fclose(f);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n"
                                     "  zone \"file.test\" { type master; file \"%s\"; }; };\n", path);
    rebuild(cfg);
    static zone_db_entry_t *ent[INC_N];
    static bool alive[INC_N];
    memset(ent, 0, sizeof(ent));
    memset(alive, 0, sizeof(alive));
    int next = 0;

    for (int k = 0; k < 100; k++) inc_add("default", ent, alive, next++);       /* 1 + 100 zones: fits 256 slots at half load */
    CHECK(snapshot_apply_db_delta() == 100);
    inc_verify("default", ent, alive, next);

    /* the first, a middle and the last entry out, two in: the last slot is moved into the hole of a removed one */
    inc_del("default", alive, 0);
    inc_del("default", alive, 57);
    inc_del("default", alive, 99);
    inc_add("default", ent, alive, next++);
    inc_add("default", ent, alive, next++);
    CHECK(snapshot_apply_db_delta() == 5);
    inc_verify("default", ent, alive, next);

    /* one removal per delta, from the front (every one moves the last entry), until a few are left */
    for (int i = 1; i < 90; i++) {
        if (!alive[i]) continue;
        inc_del("default", alive, i);
        CHECK(snapshot_apply_db_delta() == 1);
        if (i % 7 == 0) inc_verify("default", ent, alive, next);
    }
    inc_verify("default", ent, alive, next);

    /* more than half of 256 slots: the tables are rebuilt (bigger), then patched again */
    for (int k = 0; k < 260; k++) inc_add("default", ent, alive, next++);
    CHECK(snapshot_apply_db_delta() == 260);
    inc_verify("default", ent, alive, next);
    inc_add("default", ent, alive, next++);
    CHECK(snapshot_apply_db_delta() == 1);
    inc_del("default", alive, 150);
    inc_del("default", alive, next - 1);
    CHECK(snapshot_apply_db_delta() == 2);
    inc_verify("default", ent, alive, next);
    CHECK(next < INC_N);

    dbreg_reset();
    CHECK(dbreg_pending_count() == 0);
}

/* ---------------------------------------------------------------- 3. D-PRIO */
static void test_shadowing(void) {
    printf("[TEST] DB registry: a configured zone hides a DB zone, and the DB zone comes back...\n");
    char path[300];
    snprintf(path, sizeof(path), "%s/file.zone", g_dir);
    char path2[300];
    snprintf(path2, sizeof(path2), "%s/dup.zone", g_dir);
    FILE *f = fopen(path2, "w");
    fputs("$ORIGIN dup.test.\n$TTL 300\n@ IN SOA ns h 9 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.9\n", f);
    fclose(f);
    server_config_t *cfg1 = load_conf("view \"default\" { match-clients { any; };\n"
                                      "  zone \"file.test\" { type master; file \"%s\"; }; };\n", path);
    rebuild(cfg1);
    zone_db_entry_t *d = add_zone("default", "dup.test.", 3, 2, 31);
    zone_db_entry_t *keep = add_zone("default", "keep.test.", 3, 2, 32);
    CHECK(snapshot_apply_db_delta() == 2);
    CHECK(in_snapshot("default", d) && in_snapshot("default", keep));

    /* full reload with a file zone of the same name: that one answers */
    server_config_t *cfg2 = load_conf("view \"default\" { match-clients { any; };\n"
                                      "  zone \"file.test\" { type master; file \"%s\"; };\n"
                                      "  zone \"dup.test\" { type master; file \"%s\"; }; };\n", path, path2);
    rebuild(cfg2);
    CHECK(name_in_snapshot("default", "dup.test.") && !in_snapshot("default", d));   /* the file zone's entry */
    CHECK(in_snapshot("default", keep));
    zone_db_entry_t *served = NULL;
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        served = find_zone_exact_in_view(snapshot_find_view(s, "default"), "dup.test.");
        CHECK(served && served->source == ZONE_SRC_CONFIG);
        release_zone_snapshot(s);
    }
    CHECK(dbreg_lookup_entry("default", "dup.test.") == d);          /* still in the registry */
    size_t total, rej, shd;
    dbreg_counts(&total, &rej, &shd);
    CHECK(total == 2 && shd == 1);

    /* a DB zone arriving while the configured zone exists: loaded, hidden, never queued */
    {
        msg_t m;
        zone_msg(&m, "dup.test.", 4, 1);
        char why[128];
        CHECK(install_msgs(d, "dup.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        uint8_t dg[32] = { 0 };
        bool sh = false;
        CHECK(dbreg_commit("default", "dup.test.", d, false, 31, 4, dg, &sh) == 0 && sh);
        zone_db_entry_t *late = new_entry("default", "file.test.");
        CHECK(install_msgs(late, "file.test.", 4, &m, 1, why, sizeof(why), NULL) != 0);   /* wrong zone name in the data */
        zone_msg(&m, "file.test.", 4, 1);
        CHECK(install_msgs(late, "file.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        CHECK(dbreg_commit("default", "file.test.", late, true, 33, 4, dg, &sh) == 0 && sh);
        CHECK(dbreg_pending_count() == 0);
    }

    /* the configured zone goes away: the DB version is served again at the next rebuild */
    rebuild(cfg1);
    CHECK(in_snapshot("default", d));
    CHECK(in_snapshot("default", keep));
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *f1 = find_zone_exact_in_view(snapshot_find_view(s, "default"), "file.test.");
        CHECK(f1 && f1->source == ZONE_SRC_CONFIG);                  /* file.test is still the configured zone's */
        release_zone_snapshot(s);
    }
    dbreg_reset();
}

/* ---------------------------------------------------------------- 6. D17-1 */
static int tick_list(const char *view, const zone_db_entry_t *e, bool *in_list);
/* what serves the name in the view: the entry (NULL: nothing) */
static zone_db_entry_t *served(const char *view, const char *name) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zone_db_entry_t *e = find_zone_exact_in_view(snapshot_find_view(s, view), name);
    release_zone_snapshot(s);
    return e;
}
static bool member_served(const char *view, const char *name) {
    const zone_db_entry_t *e = served(view, name);
    return e && e->is_catalog_member && e->source == ZONE_SRC_CATALOG;
}

/* 0.8 B3: the feeds hear of a zone when it is another one than before, and not when it only comes into memory again: queries can bring tens of thousands of them a second */
static unsigned g_heard;
static void hear(const char *view, const char *zone) { g_heard += strcmp(view, "default") == 0 && strcmp(zone, "heard.test.") == 0; }
static void commit_heard(uint8_t version, uint32_t serial) {
    msg_t m;
    char why[128];
    uint8_t dg[32] = { version };
    bool sh = false;
    zone_db_entry_t *const e = new_entry("default", "heard.test.");
    zone_msg(&m, "heard.test.", serial, 1);
    CHECK(install_msgs(e, "heard.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
    CHECK(dbreg_commit("default", "heard.test.", e, true, 77, serial, dg, &sh) == 0);
    (void)snapshot_apply_db_delta();
}
static void test_feeds_hear(void) {
    printf("[TEST] DB registry: the feeds hear of a new version, and not of a zone that comes into memory again...\n");
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    zone_published_hook(hear);
    commit_heard(1, 1);
    CHECK(g_heard == 1);
    for (int i = 0; i < 3; i++) {
        for (int w = 0; w < 500 && !dbreg_test_evict("default", "heard.test."); w++) {
            zone_retire_process(true);
            usleep(1000);
        }
        CHECK(dbreg_lookup_entry("default", "heard.test.") == NULL);
        commit_heard(1, 1);
        CHECK(dbreg_lookup_entry("default", "heard.test.") != NULL && g_heard == 1);
    }
    commit_heard(2, 1);                                             /* (the serial does not matter) */
    CHECK(g_heard == 2);
    CHECK(dbreg_delete("default", "heard.test.", 77) == 1);
    (void)snapshot_apply_db_delta();
    const unsigned before = g_heard;
    for (int i = 0; i < 3; i++) CHECK(dbreg_reject("default", "heard.test.", 78, "test"));
    CHECK(g_heard == before + 1);
    zone_published_hook(NULL);
    dbreg_reset();
}

static void test_own_zone_wins(void) {
    printf("[TEST] DB registry: a DB zone takes the name from a catalog member and gives it back when it leaves...\n");
    char path[300];
    snprintf(path, sizeof(path), "%s/cat.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$ORIGIN cat.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.9\nversion IN TXT \"2\"\n"
          "uid1.zones IN PTR m1.test.\nuid2.zones IN PTR m2.test.\n", f);
    fclose(f);
    server_config_t *cfg = load_conf("view \"v1\" { match-clients { 192.0.2.1; };\n"
                                     "  zone \"cat.test\" { type master; file \"%s\"; catalog-zone yes; }; };\n"
                                     "view \"default\" { match-clients { any; };\n"
                                     "  zone \"cat.test\" { type master; file \"%s\"; catalog-zone yes; }; };\n", path, path);
    rebuild(cfg);                                                   /* the catalog zone lists m1.test and m2.test as members, in both views */
    zone_db_entry_t *cat = served("default", "cat.test."), *member = served("default", "m1.test.");
    CHECK(cat != NULL);
    CHECK(member_served("default", "m1.test.") && member_served("default", "m2.test.") && member_served("v1", "m1.test."));
    catalog_recheck_tick();
    CHECK(served("default", "m1.test.") == member);

    /* -- the member first, then a DB zone of its name: the next delta gives it the name, in one snapshot.  Another DB zone comes with it, and the other view keeps its member */
    dbreg_info_t info[2];
    zone_db_entry_t *d = new_entry("default", "m1.test.");
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "m1.test.", 3, 2);
        CHECK(install_msgs(d, "m1.test.", 5, &m, 1, why, sizeof(why), NULL) == 0);
        uint8_t dg[32] = { 1 };
        bool sh = true;
        CHECK(dbreg_commit("default", "m1.test.", d, true, 41, 3, dg, &sh) == 0 && !sh);      /* (not said to be hidden: it is until the delta only) */
        CHECK(dbreg_pending_count() == 1);
        CHECK(served("default", "m1.test.") == member);             /* (the member answers until then) */
        CHECK(dbreg_find_info("default", "m1.test.", info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_CATALOG);
    }
    zone_db_entry_t *other = add_zone("default", "other.test.", 3, 2, 42);
    CHECK(snapshot_apply_db_delta() == 3);                          /* the member goes, two zones come */
    CHECK(served("default", "m1.test.") == d && in_snapshot("default", other));
    CHECK(member_served("default", "m2.test.") && member_served("v1", "m1.test."));
    CHECK(dbreg_pending_count() == 0);
    CHECK(dbreg_find_info(NULL, "M1.test", info, 2) == 1);          /* any case, no trailing dot, every view */
    CHECK(strcmp(info[0].view, "default") == 0 && info[0].source_id == 41 && info[0].serial == 3 && info[0].has_entry);
    CHECK(!info[0].shadowed && info[0].shadow_by == DBREG_SH_NONE && info[0].last_result == DBREG_APPLIED);
    CHECK(dbreg_find_info("nosuchview", "m1.test.", info, 2) == 0 && dbreg_find_info(NULL, "nothere.test.", info, 2) == 0);
    size_t total, rej, shc, shk;
    dbreg_counts2(&total, &rej, &shc, &shk);
    CHECK(total == 2 && rej == 0 && shc == 0 && shk == 0);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        CHECK(dbreg_snapshot_entry(s, "default", "m1.test.") == d);
        CHECK(dbreg_snapshot_entry(s, "default", "other.test.") == other);
        release_zone_snapshot(s);
    }
    {
        bool in_tick = true;
        (void)tick_list("default", d, &in_tick);
        CHECK(!in_tick);
    }

    /* -- the DB zone first, then the member: an update of the catalog that lists the name, also one that was told before the zone came (delta mode, by hand) */
    const zone_config_t *zcfg = find_zone_config_in_view(cfg, "default", "cat.test.");
    for (int round = 0; round < 2; round++) {
        if (round == 0) {
            catalog_process_membership(cat, zcfg, "default");
        } else {
            catalog_member_id_t *one = calloc(1, sizeof(*one));
            CHECK(one != NULL);
            snprintf(one[0].unique_id, sizeof(one[0].unique_id), "uid9");
            snprintf(one[0].domain, sizeof(one[0].domain), "m1.test.");
            CHECK(rebuild_zone_db_snapshot(NULL, "default", cat, zcfg, one, 1) != NULL);
            CHECK(zone_xr(cat)->catalog_member_count == 0);
            catalog_process_membership(cat, zcfg, "default");       /* (m2.test is back) */
        }
        CHECK(served("default", "m1.test.") == d && dbreg_lookup_entry("default", "m1.test.") == d);
        CHECK(member_served("default", "m2.test."));
        CHECK(dbreg_find_info("default", "m1.test.", info, 1) == 1 && !info[0].shadowed);
    }
    /* a new version of the zone, and the full rebuild (the catalog file still lists the member) */
    (void)add_zone("default", "m1.test.", 4, 1, 41);
    (void)snapshot_apply_db_delta();
    rebuild(cfg);
    CHECK(served("default", "m1.test.") == d && in_snapshot("default", other) && member_served("default", "m2.test."));

    /* -- nothing left: a tick does nothing (no catalog is processed, no snapshot is published) */
    uint64_t gen0 = atomic_load(&g_zone_db_rebuild_gen);
    CHECK(!atomic_load(&g_catalog_recheck));
    catalog_recheck_tick();
    CHECK(atomic_load(&g_zone_db_rebuild_gen) == gen0);

    /* -- the DB zone leaves: the tick makes the member, before the delta of the delete and after it (the element of the zone is freed once); round 2: before the delta, and the zone was out of
     *    memory (its element in the index has no entry: that is not the member, which is still in the list of the catalog) */
    for (int round = 0; round < 3; round++) {
        if (round == 2) {
            for (int w = 0; w < 500 && !dbreg_test_evict("default", "m1.test."); w++) {
                zone_retire_process(true);
                usleep(1000);
            }
            CHECK(dbreg_lookup_entry("default", "m1.test.") == NULL && zone_xr(cat)->catalog_member_count == 2);
        }
        CHECK(dbreg_delete("default", "m1.test.", 41) == 1);
        CHECK(atomic_load(&g_catalog_recheck));
        if (round == 1) CHECK(snapshot_apply_db_delta() == 1 && !name_in_snapshot("default", "m1.test."));
        catalog_recheck_tick();
        CHECK(member_served("default", "m1.test.") && in_snapshot("default", other));
        CHECK(atomic_load(&g_zone_db_rebuild_gen) > gen0);
        gc_snapshot_wait_idle();                                    /* (what the snapshot before left is freed: the element of the zone is not among it, the queue of the delta has it) */
        (void)snapshot_apply_db_delta();
        CHECK(member_served("default", "m1.test."));
        zone_retire_process(true);
        gen0 = atomic_load(&g_zone_db_rebuild_gen);
        catalog_recheck_tick();
        CHECK(atomic_load(&g_zone_db_rebuild_gen) == gen0);
        /* no member is passed over now: the delete of another zone asks for nothing */
        CHECK(atomic_load(&g_catalog_skipped) == 0);
        (void)add_zone("default", "third.test.", 1, 1, 44);
        (void)snapshot_apply_db_delta();
        CHECK(dbreg_delete("default", "third.test.", 44) == 1 && !atomic_load(&g_catalog_recheck));
        (void)snapshot_apply_db_delta();
        /* a full rebuild between the commit and the delta: the rebuild gives the name to the zone */
        d = add_zone("default", "m1.test.", 5, 1, 41);
        if (round == 0) {
            rebuild(cfg);
            CHECK(served("default", "m1.test.") == d);              /* (by the rebuild itself, not by the delta after it) */
        }
        (void)snapshot_apply_db_delta();
        CHECK(served("default", "m1.test.") == d && member_served("default", "m2.test."));
    }

    /* -- a DB zone without a version (every one was refused): no member is made over it; a member that has data stays until the zone has a version, one that has none goes */
    CHECK(dbreg_delete("default", "m1.test.", 41) == 1);
    (void)snapshot_apply_db_delta();
    CHECK(dbreg_reject("default", "m1.test.", 45, "test"));
    catalog_recheck_tick();
    CHECK(!name_in_snapshot("default", "m1.test."));
    zone_db_entry_t *m2 = served("default", "m2.test.");
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "m2.test.", 1, 1);
        CHECK(m2 && install_msgs(m2, "m2.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
    }
    CHECK(dbreg_reject("default", "m2.test.", 46, "test"));
    catalog_process_membership(cat, zcfg, "default");
    CHECK(served("default", "m2.test.") == m2);
    d = add_zone("default", "m2.test.", 2, 1, 46);
    (void)snapshot_apply_db_delta();
    CHECK(served("default", "m2.test.") == d);
    CHECK(dbreg_delete("default", "m2.test.", 46) == 1);
    catalog_recheck_tick();
    CHECK(member_served("default", "m2.test."));
    CHECK(dbreg_reject("default", "m2.test.", 46, "test"));
    catalog_process_membership(cat, zcfg, "default");               /* (the member made just now has no data) */
    CHECK(!name_in_snapshot("default", "m2.test."));
    CHECK(member_served("v1", "m1.test.") && member_served("v1", "m2.test."));
    (void)snapshot_apply_db_delta();
    zone_retire_process(true);
    dbreg_reset();
}

/* "database none;" by a reconfiguration: the zones of the database that the view has are not found any more, nor one that is committed after it, and they are back when the line goes */
static zone_db_entry_t *new_secondary_entry(const char *view, const char *zone, zone_ext_shared_t *sh, int kind);
/* what a query for qname finds: '-' no zone, 'E' a zone with data, 'R' a refused zone, 'N' one that is not ready; zone: its name (cap 64) */
static char rf_look(const char *view, const char *qname, char *zone) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    zref_t z;
    const zone_db_entry_t *e = v ? find_zone_for_query_zref(v, NULL, qname, 1, &z) : NULL;
    const char r = !v || (!e && !zref_present(&z)) ? '-' : e ? 'E' : z.refused ? 'R' : 'N';
    if (zone) snprintf(zone, 64, "%s", r == '-' ? "" : e ? e->domain : zref_name(&z));
    zref_t x;
    /* (the directory does not list it: who walks, counts or notifies the zones does not meet it; a transfer asks for it by its own call) */
    if (r == 'R') CHECK(zdir_find_exact(v, zref_name(&z)) || (!zref_find_exact(v, zref_name(&z), &x) && zref_find_refused(v, zref_name(&z), &x) && x.refused && x.el == z.el));
    release_zone_snapshot(s);
    return r;
}
#define RF_IS(view, q, c, name) do { char zn_[64]; const char c_ = rf_look(view, q, zn_); g_checks++; \
    if (c_ != (c) || strcmp(zn_, name) != 0) { g_failed++; printf("  [FAIL] %s:%d: %s in %s: '%c' %s, want '%c' %s\n", __FILE__, __LINE__, q, view, c_, zn_, c, name); } } while (0)

/* 0.8, without the store: a zone that was refused for its data and has no version is found, as refused, in front of the zones above it, until it has a version or leaves the database */
static void test_refused_zones(void) {
    printf("[TEST] DB registry: a refused zone without a version is found as refused...\n");
    dbreg_reset();
    char path[300];
    snprintf(path, sizeof(path), "%s/rf.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n", f);
    fclose(f);
#define RF_CONF "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store none; }; };\n" \
                "view \"v1\" { match-clients { 192.0.2.1; }; };\nview \"default\" { match-clients { any; }; zone \"test\" { type master; file \"%s\"; }; %s };\n"
    server_config_t *c1 = load_conf(RF_CONF, path, ""), *c2 = load_conf(RF_CONF, path, "zone \"rf.test\" { type master; file \"rf.zone\"; };"), *c3 = load_conf(RF_CONF, path, "database none;"),
                    *c4 = load_conf(RF_CONF, path, "");
    rebuild(c1);
    CHECK(dbreg_refused_count() == 0);
    RF_IS("default", "www.rf.test.", 'E', "test.");

    /* refused: at once, no delta is needed; the zone above it does not answer for its names; the other view does not know it */
    CHECK(dbreg_reject("default", "rf.test.", 401, "CNAME and other data"));
    CHECK(dbreg_refused_count() == 1 && dbreg_pending_count() == 0);
    RF_IS("default", "www.RF.test.", 'R', "rf.test.");
    RF_IS("default", "rf.test.", 'R', "rf.test.");
    RF_IS("default", "www.other.test.", 'E', "test.");
    RF_IS("v1", "www.rf.test.", '-', "");
    CHECK(dbreg_reject("default", "rf.test.", 401, "again") && dbreg_refused_count() == 1);
    CHECK(!name_in_index("default", "rf.test."));
    CHECK(dbreg_own_zone("default", "rf.test.", false) == DBREG_OWN_KNOWN);               /* (a member or a zone of a feed may have the name) */
    size_t total, rej, shd;
    dbreg_counts(&total, &rej, &shd);
    CHECK(total == 0 && rej == 1);
    /* a DS question for its apex is the parent's to answer */
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zref_t z;
        const zone_db_entry_t *e = find_zone_for_query_zref(snapshot_find_view(s, "default"), NULL, "rf.test.", 43, &z);
        CHECK(e && strcmp(e->domain, "test.") == 0);
        release_zone_snapshot(s);
    }
    /* no verdict on a version (no memory, a database that could not be read) or settings that were refused (a secondary): no zone, as before; what was refused stays so */
    CHECK(dbreg_reject_zone("default", "nv.test.", 402, "out of memory", false, DBREG_REJ_NONE) && dbreg_reject_zone("default", "sec.test.", 403, "no masters", true, DBREG_REJ_KIND));
    CHECK(dbreg_reject_zone("default", "rf.test.", 401, "out of memory", false, DBREG_REJ_NONE));
    CHECK(dbreg_refused_count() == 1);
    RF_IS("default", "www.nv.test.", 'E', "test.");
    RF_IS("default", "www.sec.test.", 'E', "test.");
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");

    /* over a rebuild, a delta, a zone of karidns.conf with the name, and a view that takes no zones of the database */
    rebuild(c2);
    RF_IS("default", "www.rf.test.", 'E', "rf.test.");
    rebuild(c3);
    RF_IS("default", "www.rf.test.", 'E', "test.");
    rebuild(c4);
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    (void)add_zone("default", "good.test.", 1, 1, 404);
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    RF_IS("default", "www.good.test.", 'E', "good.test.");

    /* repaired: refused until the delta has it in the index, then served */
    zone_db_entry_t *e = add_zone("default", "rf.test.", 2, 1, 401);
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.rf.test.", 'E', "rf.test.");
    CHECK(dbreg_refused_count() == 0);
    /* refused again: the version before is served.  When that has left memory there is none: refused, and also when it is the fetch that says so */
    CHECK(dbreg_reject("default", "rf.test.", 401, "CNAME and other data") && dbreg_refused_count() == 0);
    RF_IS("default", "www.rf.test.", 'E', "rf.test.");
    dbreg_fetch_refused("default", "rf.test.", true, 401, 2, "bad");                       /* (it has a version) */
    CHECK(dbreg_refused_count() == 0);
    (void)e;
    gc_snapshot_wait_idle();
    CHECK(dbreg_test_evict("default", "rf.test."));
    RF_IS("default", "www.rf.test.", 'N', "rf.test.");                                     /* (it is read again: nobody has said that this will be refused) */
    CHECK(dbreg_fetch_begin("default", "rf.test.") == DBREG_FETCH_STARTED);
    dbreg_fetch_end("default", "rf.test.");
    dbreg_fetch_refused("default", "rf.test.", false, 0, 0, "bad");                        /* (nothing is known of what was read; another version than the one of now) */
    dbreg_fetch_refused("default", "rf.test.", true, 401, 1, "bad");
    dbreg_fetch_refused("default", "rf.test.", true, 400, 2, "bad");
    CHECK(dbreg_refused_count() == 0);
    dbreg_fetch_refused("default", "rf.test.", true, 401, 2, "bad");
    CHECK(dbreg_refused_count() == 1);
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    dbreg_fetch_refused("default", "good.test.", true, 404, 1, "bad");
    dbreg_fetch_refused("default", "nosuch.test.", true, 1, 1, "bad");
    dbreg_fetch_refused("nosuchview", "rf.test.", true, 401, 2, "bad");
    CHECK(dbreg_refused_count() == 1);
    /* it is read again (a query asked for it): refused while that goes on, in the index and out of it, and after it, whatever comes of it but a version */
    CHECK(name_in_index("default", "rf.test.") && dbreg_fetch_begin("default", "rf.test.") == DBREG_FETCH_STARTED);
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    dbreg_fetch_end("default", "rf.test.");
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    rebuild(load_conf(RF_CONF, path, "zone \"x.test\" { type master; file \"rf.zone\"; };"));    /* (it leaves the index, and is refused still) */
    CHECK(!name_in_index("default", "rf.test."));
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    CHECK(dbreg_fetch_begin("default", "rf.test.") == DBREG_FETCH_STARTED);
    rebuild(load_conf(RF_CONF, path, "zone \"z.test\" { type master; file \"rf.zone\"; };"));    /* (... and a rebuild meanwhile) */
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    CHECK(dbreg_reject_zone("default", "rf.test.", 401, "the database is away", true, DBREG_REJ_NONE));
    dbreg_fetch_end("default", "rf.test.");
    rebuild(load_conf(RF_CONF, path, "zone \"zz.test\" { type master; file \"rf.zone\"; };"));
    RF_IS("default", "www.rf.test.", 'R', "rf.test.");
    /* a version that is not kept in memory is one: the query waits for it */
    uint8_t dg[32] = { 3 };
    CHECK(dbreg_commit_cold("default", "rf.test.", 401, 5, dg, NULL) == 0);
    (void)snapshot_apply_db_delta();
    CHECK(dbreg_refused_count() == 0);
    RF_IS("default", "www.rf.test.", 'N', "rf.test.");
    CHECK(dbreg_delete("default", "rf.test.", 401) == 1);
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.rf.test.", 'E', "test.");

    /* a zone that leaves before the index has it, and whose name is refused then */
    (void)add_zone("default", "rq.test.", 1, 1, 410);
    CHECK(dbreg_delete("default", "rq.test.", 410) == 1 && dbreg_reject("default", "rq.test.", 411, "bad"));
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.rq.test.", 'R', "rq.test.");
    CHECK(dbreg_delete("default", "rq.test.", 411) == 1 && dbreg_refused_count() == 0);

    /* a version that comes with a rebuild and not with a delta */
    CHECK(dbreg_reject("default", "rb.test.", 405, "bad"));
    (void)add_zone("default", "rb.test.", 1, 1, 405);
    CHECK(dbreg_refused_count() == 1);
    rebuild(load_conf(RF_CONF, path, "zone \"y.test\" { type master; file \"rf.zone\"; };"));
    RF_IS("default", "www.rb.test.", 'E', "rb.test.");
    CHECK(dbreg_refused_count() == 0);

    /* a zone that came as a summary (memory-limit), and whose body is refused when a query has it read: that is the first word that there is something wrong */
    CHECK(dbreg_commit_cold("default", "cold.test.", 420, 7, dg, NULL) == 0);
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.cold.test.", 'N', "cold.test.");
    CHECK(dbreg_fetch_begin("default", "cold.test.") == DBREG_FETCH_STARTED);
    dbreg_fetch_end("default", "cold.test.");
    dbreg_fetch_refused("default", "cold.test.", true, 420, 7, "CNAME and other data");
    RF_IS("default", "www.cold.test.", 'R', "cold.test.");
    {
        dbreg_info_t in[1];
        CHECK(dbreg_find_info("default", "cold.test.", in, 1) == 1 && in[0].last_result == DBREG_REJECTED && strstr(in[0].error, "CNAME and other data"));
    }
    CHECK(dbreg_commit_cold("default", "cold.test.", 420, 8, dg, NULL) == 0);                 /* (another version) */
    RF_IS("default", "www.cold.test.", 'N', "cold.test.");
    /* it is refused, in the index, and becomes a secondary whose settings are refused: it leaves the index with the next delta */
    dbreg_fetch_refused("default", "cold.test.", true, 420, 8, "CNAME and other data");
    CHECK(name_in_index("default", "cold.test.") && dbreg_is_refused("default", "cold.test.") && !dbreg_is_refused("default", "good.test.") && !dbreg_is_refused("v1", "cold.test."));
    RF_IS("default", "www.cold.test.", 'R', "cold.test.");
    CHECK(dbreg_reject_zone("default", "cold.test.", 420, "no masters", true, DBREG_REJ_KIND) && dbreg_refused_count() == 0);
    (void)snapshot_apply_db_delta();
    RF_IS("default", "www.cold.test.", 'E', "test.");
    dbreg_fetch_refused("default", "cold.test.", true, 420, 8, "a read that was on its way");
    RF_IS("default", "www.cold.test.", 'E', "test.");
    {
        dbreg_info_t in[1];
        CHECK(dbreg_find_info("default", "cold.test.", in, 1) == 1 && in[0].last_result == DBREG_REJECTED && strstr(in[0].error, "no masters"));
    }
    CHECK(dbreg_delete("default", "cold.test.", 420) == 1);
    (void)snapshot_apply_db_delta();

    /* a refused primary that becomes a secondary, whose settings are refused too: no zone here */
    CHECK(dbreg_reject("default", "kd.test.", 421, "bad") && dbreg_refused_count() == 1);
    CHECK(dbreg_reject_zone("default", "kd.test.", 421, "no masters", true, DBREG_REJ_KIND) && dbreg_refused_count() == 0);
    RF_IS("default", "www.kd.test.", 'E', "test.");

    /* DS at the apex of a good zone below a refused one, and below a zone file that could not be loaded: the child answers (BIND 9.20.32); a name of the parent does not */
    (void)add_zone("default", "ch.pa.test.", 1, 1, 422);
    (void)snapshot_apply_db_delta();
    CHECK(dbreg_reject("default", "pa.test.", 423, "bad"));
    for (int k = 0; k < 2; k++) {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zref_t z;
        const zone_db_entry_t *e = find_zone_for_query_zref(snapshot_find_view(s, "default"), NULL, "ch.pa.test.", 43, &z);
        CHECK(e && strcmp(e->domain, "ch.pa.test.") == 0 && z.entry == e);
        release_zone_snapshot(s);
        if (k == 0) {
            CHECK(dbreg_delete("default", "pa.test.", 423) == 1);
            rebuild(load_conf(RF_CONF, path, "zone \"pa.test\" { type master; file \"/nonexistent/pa.zone\"; };"));
        }
    }
    CHECK(dbreg_delete("default", "ch.pa.test.", 422) == 1);
    (void)snapshot_apply_db_delta();
    rebuild(load_conf(RF_CONF, path, "zone \"q.test\" { type master; file \"rf.zone\"; };"));

    /* deleted; and those that a loader that starts again does not offer any more */
    CHECK(dbreg_reject("default", "d1.test.", 406, "bad") && dbreg_reject("default", "d2.test.", 407, "bad") && dbreg_reject("v1", "d2.test.", 408, "bad"));
    CHECK(dbreg_refused_count() == 3);
    CHECK(dbreg_delete("default", "d1.test.", 999) == 0 && dbreg_refused_count() == 3 && dbreg_delete("default", "d1.test.", 406) == 1 && dbreg_refused_count() == 2);
    RF_IS("default", "www.d1.test.", 'E', "test.");
    dbreg_refused_gone("default");                                                         /* (both were refused since the last offer) */
    CHECK(dbreg_refused_count() == 2);
    dbreg_refused_offer();
    for (int i = 0; i < 200; i++) {                                                        /* (the table grows and has holes meanwhile) */
        char nm[32];
        snprintf(nm, sizeof(nm), "m%03d.test.", i);
        CHECK(dbreg_reject("default", nm, 500 + i, "bad"));
    }
    CHECK(dbreg_reject("default", "unread.test.", 700, "bad"));
    dbreg_refused_offer();
    for (int i = 0; i < 200; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "m%03d.test.", i);
        CHECK(dbreg_reject("default", nm, 500 + i, "bad"));
    }
    CHECK(dbreg_reject_zone("default", "unread.test.", 700, "the database could not be read", true, DBREG_REJ_NONE));      /* (it is there: the new loader has named it) */
    dbreg_refused_gone("nosuchview");
    CHECK(dbreg_refused_count() == 203);
    dbreg_refused_gone("default");
    CHECK(dbreg_refused_count() == 202);
    RF_IS("default", "www.unread.test.", 'R', "unread.test.");
    RF_IS("default", "www.d2.test.", 'E', "test.");
    RF_IS("default", "www.m123.test.", 'R', "m123.test.");
    RF_IS("v1", "www.d2.test.", 'R', "d2.test.");
    dbreg_refused_offer();
    dbreg_refused_gone("default");
    CHECK(dbreg_refused_count() == 1);
    RF_IS("default", "www.m123.test.", 'E', "test.");
    /* the root zone; and nothing is left after a reset */
    CHECK(dbreg_reject("v1", ".", 409, "bad"));
    RF_IS("v1", "www.example.", 'R', ".");
    dbreg_reset();
    CHECK(dbreg_refused_count() == 0);
    RF_IS("v1", "www.example.", '-', "");
#undef RF_CONF
}

/* readers beside zones that are refused, repaired and deleted: a name is refused, has its data, or is not there */
static _Atomic bool g_rf_stop;
static _Atomic int g_rf_bad;
static void *rf_reader(void *arg) {
    (void)arg;
    while (!atomic_load(&g_rf_stop)) {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        for (int i = 0; v && i < 16; i++) {
            char nm[32];
            snprintf(nm, sizeof(nm), "www.c%02d.rc.", i);
            zref_t z;
            const zone_db_entry_t *e = find_zone_for_query_zref(v, NULL, nm, 1, &z);
            if (e && !atomic_load_explicit(&e->rcu.active, memory_order_acquire)) atomic_fetch_add(&g_rf_bad, 1);
            if (!e && z.refused && strlen(zref_name(&z)) != 7) atomic_fetch_add(&g_rf_bad, 1);
        }
        release_zone_snapshot(s);
    }
    return NULL;
}
static void test_refused_concurrent(void) {
    printf("[TEST] DB registry: readers beside zones that are refused, repaired and deleted...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    pthread_t t[3];
    atomic_store(&g_rf_stop, false);
    for (int i = 0; i < 3; i++) CHECK(pthread_create(&t[i], NULL, rf_reader, NULL) == 0);
    for (int r = 0; r < 60; r++) {
        char nm[32];
        for (int i = 0; i < 16; i++) {
            snprintf(nm, sizeof(nm), "c%02d.rc.", i);
            CHECK(dbreg_reject("default", nm, 600 + i, "bad"));
        }
        for (int i = 0; i < 16; i += 1 + r % 2) {
            snprintf(nm, sizeof(nm), "c%02d.rc.", i);
            (void)add_zone("default", nm, 1 + (uint32_t)r, 1, 600 + i);
        }
        (void)snapshot_apply_db_delta();
        for (int i = 0; i < 16; i++) {
            snprintf(nm, sizeof(nm), "c%02d.rc.", i);
            CHECK(dbreg_delete("default", nm, 600 + i) == 1);
        }
        (void)snapshot_apply_db_delta();
        CHECK(dbreg_refused_count() == 0);
    }
    atomic_store(&g_rf_stop, true);
    for (int i = 0; i < 3; i++) pthread_join(t[i], NULL);
    CHECK(atomic_load(&g_rf_bad) == 0);
}

static void test_view_database_none(void) {
    printf("[TEST] DB registry: a view that gets \"database none;\" serves none of its DB zones, and all of them when it loses it...\n");
    dbreg_reset();
#define DN_CONF "options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; store none; }; };\n" \
                "view \"v1\" { match-clients { 192.0.2.1; }; };\nview \"default\" { match-clients { any; }; %s };\n"
    server_config_t *on = load_conf(DN_CONF, ""), *none = load_conf(DN_CONF, "database none;"), *none2 = load_conf(DN_CONF, "database none;"), *on2 = load_conf(DN_CONF, "");
    const char *nm[3] = { "dn1.test.", "dn2.test.", "dnsec.test." };
    zone_db_entry_t *e[3];
    rebuild(on);
    e[0] = add_zone("default", nm[0], 3, 2, 71);
    e[1] = add_zone("default", nm[1], 3, 2, 72);
    e[2] = new_secondary_entry("default", nm[2], NULL, 1);
    uint8_t dg[32] = { 1 };
    bool sh = true, in_tick = false;
    CHECK(dbreg_commit("default", nm[2], e[2], true, 73, 0, dg, &sh) == 0 && !sh);
    zone_db_entry_t *other = add_zone("v1", nm[0], 3, 2, 71);
    (void)snapshot_apply_db_delta();
    for (int i = 0; i < 3; i++) CHECK(served("default", nm[i]) == e[i] && dbreg_own_zone("default", nm[i], false) == DBREG_OWN_READY);
    (void)tick_list("default", e[2], &in_tick);
    CHECK(in_tick);
    dbreg_info_t info[1];
    for (int round = 0; round < 2; round++) {                       /* the second one finds nothing changed (the views are copied) */
        rebuild(round == 0 ? none : none2);
        for (int i = 0; i < 3; i++) {
            CHECK(!name_in_snapshot("default", nm[i]) && dbreg_own_zone("default", nm[i], false) == DBREG_OWN_NONE);
            CHECK(dbreg_find_info("default", nm[i], info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_VIEW);
        }
        (void)tick_list("default", e[2], &in_tick);
        CHECK(!in_tick);
        CHECK(served("v1", nm[0]) == other);
    }
    /* what the loader sent before it knew: hidden, also in the snapshot that a delta of another view makes */
    zone_db_entry_t *late = new_entry("default", "dnlate.test.");
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "dnlate.test.", 1, 1);
        CHECK(install_msgs(late, "dnlate.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        sh = false;
        CHECK(dbreg_commit("default", "dnlate.test.", late, true, 74, 1, dg, &sh) == 0 && sh);
    }
    (void)add_zone("v1", nm[1], 3, 2, 72);
    (void)snapshot_apply_db_delta();
    CHECK(!name_in_snapshot("default", "dnlate.test.") && !name_in_snapshot("default", nm[0]) && name_in_snapshot("v1", nm[1]));
    CHECK(dbreg_find_info("default", "dnlate.test.", info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_VIEW);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        CHECK(snapshot_find_view(s, "default")->db_none && !snapshot_find_view(s, "v1")->db_none);
        release_zone_snapshot(s);
    }
    /* memory-limit may take a zone that the view hides out of memory, also one whose NOTIFY waits for the end of notify-delay (the control thread's walk does not come to a hidden zone: it stayed for ever), and
     * nothing of the NOTIFY is left */
    zone_x_t *const hx = zone_x_need(e[1]);
    CHECK(hx != NULL);
    if (hx) atomic_store(&hx->notify_next, time(NULL) + 1000);
    zone_notify_request(e[1]);
    for (int w = 0; w < 500 && dbreg_lookup_entry("default", nm[1]); w++) {
        (void)dbreg_test_evict("default", nm[1]);
        zone_retire_process(true);
        usleep(1000);
    }
    CHECK(dbreg_lookup_entry("default", nm[1]) == NULL);
    CHECK(!dbreg_notify_hold("default", nm[1], 0) && later_due(time(NULL) + 2000, "default", nm[1]) == 0);
    (void)snapshot_apply_db_delta();
    CHECK(!name_in_snapshot("default", nm[1]));
    e[1] = NULL;                                                    /* (shown again without its data: it is read at the next query) */
    rebuild(on2);
    CHECK(name_in_index("default", nm[1]));
    for (int i = 0; i < 3; i++) {
        CHECK(served("default", nm[i]) == e[i] && dbreg_own_zone("default", nm[i], false) == DBREG_OWN_READY);
        CHECK(dbreg_find_info("default", nm[i], info, 1) == 1 && !info[0].shadowed && info[0].shadow_by == DBREG_SH_NONE);
    }
    CHECK(served("default", "dnlate.test.") == late);
    (void)tick_list("default", e[2], &in_tick);
    CHECK(in_tick);

    /* a catalog consumer of the database: its members go with it, and no transfer that ends late makes them again; the name of one that a DB zone had takes its place back, and the member's entry is let go */
    zone_db_entry_t *cat = new_secondary_entry("default", "dncat.test.", NULL, 2);
    const zone_config_t *cc = zone_entry_config(NULL, cat);
    CHECK(dbreg_commit("default", "dncat.test.", cat, true, 75, 0, dg, &sh) == 0 && !sh);
    (void)snapshot_apply_db_delta();
    for (int round = 0; round < 2; round++) {
        catalog_member_id_t *one = calloc(1, sizeof(*one));
        CHECK(one != NULL);
        snprintf(one[0].unique_id, sizeof(one[0].unique_id), "u1");
        snprintf(one[0].domain, sizeof(one[0].domain), "dnm.test.");
        const bool made = rebuild_zone_db_snapshot(NULL, "default", cat, cc, one, 1) != NULL;
        CHECK(made == (round == 0) && member_served("default", "dnm.test.") == (round == 0));
        if (round == 0) {
            atomic_store(&zone_x(cat)->xfr_refreshed, true);
            rebuild(none);
            CHECK(!name_in_snapshot("default", "dncat.test.") && !name_in_snapshot("default", "dnm.test.") && zone_xr(cat)->catalog_member_count == 0);
        }
    }
    rebuild(on);
    CHECK(served("default", "dncat.test.") == cat && !atomic_load(&zone_x(cat)->xfr_refreshed));      /* (the stored copies of its members are kept until it has refreshed) */
    char path[300];
    snprintf(path, sizeof(path), "%s/dncat.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$ORIGIN fcat.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.9\nversion IN TXT \"2\"\nuid1.zones IN PTR dn1.test.\n", f);
    fclose(f);
    char zs[400];
    snprintf(zs, sizeof(zs), "database none; zone \"fcat.test\" { type master; file \"%s\"; catalog-zone yes; };", path);
    server_config_t *cn = load_conf(DN_CONF, zs), *cd = load_conf(DN_CONF, zs + strlen("database none;"));
    rebuild(cn);
    CHECK(member_served("default", nm[0]));
    zone_db_entry_t *m = served("default", nm[0]);
    xfr_entry_hold(m);                                              /* (the test's own reference) */
    rebuild(cd);
    CHECK(served("default", nm[0]) == e[0]);
    gc_snapshot_wait_idle();
    const int refs = (int)atomic_load(&m->snapshot_refs);
    if (refs != 1) printf("  the entry of the member that went is still referred to %d time(s)\n", refs - 1);
    CHECK(refs == 1);
    xfr_entry_release(m);
    dbreg_reset();
#undef DN_CONF
}

/* ---------------------------------------------------------------- 4. dbcfg */
static void test_dbcfg(void) {
    printf("[TEST] DB settings: zone_entry_config() and the retirement of a replaced block...\n");
    zone_db_entry_t *e = new_entry("default", "cfg.test.");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    const zone_config_t *c1 = zone_entry_config(&cfg, e);
    CHECK(c1 && strcmp(c1->type, "master") == 0 && strcmp(c1->domain, "cfg.test.") == 0 && c1->ext == NULL);
    CHECK(zone_entry_config(NULL, e) == c1);                         /* no configuration needed for a DB zone */
    zone_config_t *c2 = db_zone_config_new("cfg.test.", NULL);
    CHECK(c2 != NULL);
    db_entry_set_config(e, c2);
    CHECK(zone_entry_config(&cfg, e) == c2);
    zone_retire_process(true);                                        /* the old block is freed after the grace period */
    CHECK(zone_entry_config(&cfg, e) == c2);
    atomic_store(&e->is_transferring, false);
    free_zone_db_entry(e);                                            /* frees the current block */
    /* build_zone_response_cache() reads the entry's settings, not the configuration's */
    zone_db_entry_t *e2 = new_entry("default", "cfg2.test.");
    msg_t m;
    char why[128];
    zone_msg(&m, "cfg2.test.", 1, 2);
    CHECK(install_msgs(e2, "cfg2.test.", 5, &m, 1, why, sizeof(why), NULL) == 0);
    CHECK(atomic_load(&e2->rcu.active)->rcache_ok);
    free_zone_db_entry(e2);
}

/* ---------------------------------------------------------------- 5. readers while zones come and go */
static _Atomic bool g_stop;
static _Atomic long g_reads, g_empty;

static void *reader_thread(void *arg) {
    int id = (int)(intptr_t)arg;
    while (!atomic_load(&g_stop)) {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        for (int i = 0; v && i < 40; i++) {
            char q[64];
            snprintf(q, sizeof(q), "www.z%d.test.", (i + id) % 40);
            zone_db_entry_t *e = find_zone_in_view(v, q);
            if (e && e->source == ZONE_SRC_DB) {
                rcu_aux_read_lock();
                zone_version_t *ver = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
                atomic_fetch_add(&g_reads, 1);
                if (!ver->image || ver->image->n_rrs == 0) atomic_fetch_add(&g_empty, 1);   /* must never happen */
                rcu_aux_read_unlock();
            }
        }
        release_zone_snapshot(s);
    }
    return NULL;
}

static void test_concurrent(void) {
    printf("[TEST] DB view delta under concurrent readers...\n");
    char path[300];
    snprintf(path, sizeof(path), "%s/file.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n"
                                     "  zone \"file.test\" { type master; file \"%s\"; }; };\n", path);
    rebuild(cfg);
    pthread_t th[3];
    for (intptr_t i = 0; i < 3; i++) pthread_create(&th[i], NULL, reader_thread, (void *)i);
    for (int round = 0; round < 150; round++) {
        char z[64];
        int k = round % 40;
        snprintf(z, sizeof(z), "z%d.test.", k);
        zone_db_entry_t *old = dbreg_lookup_entry("default", z);
        if (old && round % 3 == 0) {
            CHECK(dbreg_delete("default", z, 1000 + k) == 1);
        } else {
            zone_db_entry_t *e = add_zone("default", z, (uint32_t)round + 1, 1, 1000 + k);
            CHECK(e != NULL);
        }
        if (round % 5 == 4) CHECK(snapshot_apply_db_delta() >= 0);
        if (round % 20 == 19) zone_retire_process(true);
    }
    CHECK(snapshot_apply_db_delta() >= 0);
    atomic_store(&g_stop, true);
    for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);
    CHECK(atomic_load(&g_empty) == 0);
    printf("  readers saw %ld DB zone lookups\n", atomic_load(&g_reads));
    /* every registered zone is in the snapshot exactly once */
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, "default");
    size_t total, rej, shd;
    dbreg_counts(&total, &rej, &shd);
    size_t db_in_view = 0;
    zdir_iter_t dit;
    zdir_iter_init(&dit, v);
    for (zdir_elem_t *el; (el = zdir_iter_next(&dit));) {
        zone_db_entry_t *de = zdir_entry(el);
        if (de && de->source == ZONE_SRC_DB) {
            db_in_view++;
            CHECK(dbreg_lookup_entry("default", de->domain) == de);
        }
    }
    CHECK(db_in_view == total);
    release_zone_snapshot(s);
    zone_retire_process(true);
    dbreg_reset();
}

/* ---------------------------------------------------------------- 4a. the zone { } an entry remembers (0.7, NSD gap 5) */
#define ZC_CONF(extra) "view \"a\" { match-clients { 127.0.0.1; }; zone \"z1.test\" { type master; file \"z1\"; }; " extra " };\n" \
                       "view \"b\" { match-clients { any; }; zone \"z1.test\" { in-view \"a\"; }; zone \"z3.test\" { type master; file \"z3\"; }; };\n"
static void test_zcfg_cache(void) {
    printf("[TEST] zone_entry_config(): the zone { } of a parsed configuration is remembered in the entry, keyed by its token...\n");
    server_config_t *c1 = load_conf(ZC_CONF("zone \"z2.test\" { type master; file \"z2\"; };"));
    server_config_t *c2 = load_conf(ZC_CONF(""));
    CHECK(c1->zcfg_token != 0 && c2->zcfg_token > c1->zcfg_token);              /* every parse has a new token */
    zone_db_entry_t *e1 = create_new_zone_entry("z1.test.", "a"), *e2 = create_new_zone_entry("z2.test.", "a");
    zone_db_entry_t *eb = create_new_zone_entry("z1.test.", "b"), *en = create_new_zone_entry("none.test.", "a");
    CHECK(e1 && e2 && eb && en && atomic_load(&e1->zcfg_token) == 0);
    const zone_config_t *w1 = find_zone_config_in_view(c1, "a", "z1.test.");
    CHECK(w1 && zone_entry_config(c1, e1) == w1);
    CHECK(atomic_load(&e1->zcfg_token) == c1->zcfg_token && atomic_load(&e1->zcfg) == w1);
    /* the second query reads the entry, not the index: a pointer put there with the same token is what comes back */
    zone_config_t probe;
    memset(&probe, 0, sizeof(probe));
    atomic_store(&e1->zcfg, &probe);
    CHECK(zone_entry_config(c1, e1) == &probe);
    atomic_store(&e1->zcfg, w1);
    /* the in-view zone of view b: the owner's block; a name the configuration does not have: NULL, remembered too */
    CHECK(zone_entry_config(c1, eb) == w1 && atomic_load(&eb->zcfg_token) == c1->zcfg_token);
    CHECK(zone_entry_config(c1, en) == NULL && atomic_load(&en->zcfg_token) == c1->zcfg_token && zone_entry_config(c1, en) == NULL);
    /* a reload: the new configuration's block (z2 is gone from it: NULL), and the pair is the new one's */
    const zone_config_t *w2 = find_zone_config_in_view(c2, "a", "z1.test.");
    CHECK(zone_entry_config(c1, e2) != NULL && zone_entry_config(c2, e2) == NULL && atomic_load(&e2->zcfg_token) == c2->zcfg_token);
    CHECK(w2 && w2 != w1 && zone_entry_config(c2, e1) == w2 && atomic_load(&e1->zcfg_token) == c2->zcfg_token);
    /* a reader of the configuration before (during the reload) gets that one's block and does not put it back over the newer pair */
    CHECK(zone_entry_config(c1, e1) == w1 && atomic_load(&e1->zcfg_token) == c2->zcfg_token && atomic_load(&e1->zcfg) == w2);
    /* the double buffer: the struct of c1 is freed and parsed again; its new token never matches the pair of the old blocks */
    uint64_t t1 = c1->zcfg_token;
    free_server_config_fields(c1);
    CHECK(c1->zcfg_token == 0);
    CHECK(parse_named_conf(ZC_CONF(""), c1) == 0 && c1->zcfg_token > c2->zcfg_token && c1->zcfg_token != t1);
    const zone_config_t *w3 = find_zone_config_in_view(c1, "a", "z1.test.");
    CHECK(zone_entry_config(c1, e1) == w3 && atomic_load(&e1->zcfg) == w3);
    CHECK(zone_entry_config(c1, e2) == NULL && zone_entry_config(c1, eb) == w3);
    /* a parse that fails leaves token 0; a configuration that was not parsed (token 0) is looked up every time and nothing is remembered */
    server_config_t bad;
    memset(&bad, 0, sizeof(bad));
    CHECK(parse_named_conf("view \"a\" { zone ", &bad) != 0 && bad.zcfg_token == 0);
    zone_config_t hz;
    memset(&hz, 0, sizeof(hz));
    hz.domain = (char *)"z1.test.";
    server_config_t hand;
    memset(&hand, 0, sizeof(hand));
    hand.zones = &hz;
    CHECK(zone_entry_config(&hand, e1) == &hz && atomic_load(&e1->zcfg) == w3);
    CHECK(zone_entry_config(NULL, e1) == NULL);
    /* a writer that finds BUSY (another thread is writing the pair) leaves it, and a reader does not take it */
    atomic_store(&e2->zcfg_token, ZONE_ZCFG_BUSY);
    CHECK(zone_entry_config(c1, e2) == NULL && atomic_load(&e2->zcfg_token) == ZONE_ZCFG_BUSY);
    const zone_config_t *got = &probe;
    CHECK(!zone_zcfg_cached(e2, c1->zcfg_token, &got) && got == &probe);
    /* received settings are read only when the entry has some (rx_present); a database zone has its own block and remembers nothing */
    zone_x_t *x = zone_x(e1);
    CHECK(x != NULL);
    rx_config_t *const rxs = rx_config_new(db_zone_config_new("z1.test.", NULL));
    CHECK(rxs != NULL && rxs->gen == 0 && !rxs->before && !rxs->none && rx_config_new(NULL) == NULL);
    const zone_config_t *const rx = &rxs->c;
    rx_slot_set(&x->rxcfg, rxs);
    CHECK(zone_entry_config(c1, e1) == w3);                                     /* (rx_present false: the zone's own) */
    atomic_store(&e1->rx_present, true);
    CHECK(zone_entry_config(c1, e1) == rx && zone_rx_on(e1));
    /* 0.8: those of a reload are for its configuration; who reads by the one before has those of before, or none */
    server_config_t *const old = calloc(1, sizeof(*old)), *const new = calloc(1, sizeof(*new));
    old->generation = 7;
    new->generation = 8;
    rxs->gen = 8;
    CHECK(zone_entry_config(new, e1) == rx && zone_entry_config(NULL, e1) == rx && zone_entry_config(old, e1) == NULL);
    static rx_config_t before;
    rxs->before = &before;
    CHECK(zone_entry_config(new, e1) == rx && zone_entry_config(old, e1) == &before.c);
    before.none = true;
    CHECK(zone_entry_config(old, e1) == NULL);
    before.none = false;
    rxs->none = true;
    CHECK(zone_entry_config(new, e1) == NULL && zone_entry_config(old, e1) == &before.c && !zone_rx_on(e1));
    rxs->none = false;
    rxs->before = NULL;
    rxs->gen = 0;
    free(old);
    free(new);
    zone_db_entry_t *d = new_entry("a", "z1.test.");
    CHECK(zone_entry_config(c1, d) == atomic_load(&d->dbcfg) && atomic_load(&d->zcfg_token) == 0);
    free_zone_db_entry(d);
    free_zone_db_entry(e1);                                                     /* (frees rx) */
    free_zone_db_entry(e2);
    free_zone_db_entry(eb);
    free_zone_db_entry(en);
    free_server_config_fields(c1);
    free_server_config_fields(c2);
    free(c1);
    free(c2);
    zone_retire_process(true);
}

/* the same under a reload loop (run under ThreadSanitizer by tests/run_rcu_tsan_units_test.sh): readers in read sections ask zone_entry_config() for a few entries of a
 * double-buffered configuration that the writer reparses as the server's reload does (wait for the readers of the standby, free it, parse into it, publish); every answer
 * is the one the index gives for the configuration the reader holds, and its block is alive (the name is read) */
static _Atomic(server_config_t *) g_zc_active;
static _Atomic bool g_zc_stop;
static _Atomic long g_zc_reads, g_zc_wrong;
static zone_db_entry_t *g_zc_e[4];
static void *zc_reader(void *arg) {
    (void)arg;
    while (!atomic_load(&g_zc_stop)) {
        rcu_aux_read_lock();
        server_config_t *cfg = atomic_load_explicit(&g_zc_active, memory_order_acquire);
        for (int i = 0; i < 4; i++) {
            const zone_config_t *z = zone_entry_config(cfg, g_zc_e[i]);
            const zone_config_t *want = find_zone_config_in_view(cfg, zone_vname(g_zc_e[i]), g_zc_e[i]->domain);
            if (z != want || (z && strcasecmp(z->domain, g_zc_e[i]->domain) != 0 && !(i == 2 && strcasecmp(z->domain, "z1.test.") == 0)))
                atomic_fetch_add(&g_zc_wrong, 1);
            atomic_fetch_add_explicit(&g_zc_reads, 1, memory_order_relaxed);
        }
        rcu_aux_read_unlock();
    }
    return NULL;
}

static void test_zcfg_cache_reload(void) {
    printf("[TEST] zone_entry_config() under reloads of a double-buffered configuration...\n");
    static server_config_t buf[2];
    CHECK(parse_named_conf(ZC_CONF("zone \"z2.test\" { type master; file \"z2\"; };"), &buf[0]) == 0);
    atomic_store(&g_zc_active, &buf[0]);
    g_zc_e[0] = create_new_zone_entry("z1.test.", "a");
    g_zc_e[1] = create_new_zone_entry("z2.test.", "a");
    g_zc_e[2] = create_new_zone_entry("z1.test.", "b");
    g_zc_e[3] = create_new_zone_entry("z3.test.", "b");
    pthread_t th[4];
    for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i], NULL, zc_reader, NULL) == 0);
    uint64_t retire = 0;
    int rounds = 0;
    for (; rounds < 200; rounds++) {
        server_config_t *active = atomic_load(&g_zc_active), *standby = active == &buf[0] ? &buf[1] : &buf[0];
        if (rounds > 0 && !rcu_writer_wait_until_safe(retire, 10000)) { CHECK(!"readers of the standby did not leave"); break; }
        free_server_config_fields(standby);
        /* z2 is in every other configuration: the remembered NULL and the remembered block change places */
        CHECK(parse_named_conf(rounds % 2 ? ZC_CONF("") : ZC_CONF("zone \"z2.test\" { type master; file \"z2\"; };"), standby) == 0);
        retire = rcu_writer_publish(&g_zc_active, standby);
        for (long y = 0; y < 50000000L && atomic_load_explicit(&g_zc_reads, memory_order_relaxed) < (long)(rounds + 1) * 40; y++) sched_yield();   /* (the readers read every configuration; bounded) */
    }
    atomic_store(&g_zc_stop, true);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    printf("  %d reloads, %ld answers, %ld wrong\n", rounds, atomic_load(&g_zc_reads), atomic_load(&g_zc_wrong));
    CHECK(rounds == 200 && atomic_load(&g_zc_wrong) == 0);
    for (int i = 0; i < 4; i++) free_zone_db_entry(g_zc_e[i]);
    free_server_config_fields(&buf[0]);
    free_server_config_fields(&buf[1]);
    zone_retire_process(true);
}

/* ---------------------------------------------------------------- 4b. interned settings (B7a) */
static zone_ext_shared_t *mk_shared(const char *profile, const char *text) {
    char err[200];
    zone_ext_shared_t *s = db_settings_parse(text, strlen(text), err, sizeof(err));
    CHECK(s != NULL);
    if (!s) return NULL;
    size_t pl = strlen(profile), tl = strlen(text);
    char *key = malloc(pl + 1 + tl + 1);
    memcpy(key, profile, pl);
    key[pl] = '\0';
    memcpy(key + pl + 1, text, tl + 1);
    s->key = key;
    s->key_len = pl + 1 + tl;
    s->hash = db_settings_hash(key, s->key_len);
    snprintf(s->profile, sizeof(s->profile), "%s", profile);
    return db_settings_intern(s);                 /* a new reference for the caller */
}

/* 0.8: the settings of a zone come into force before the data that they came with is installed.  A difference has the records of before: with other rules for the transfers none is kept */
static void settings_are(zone_db_entry_t *e, const char *text) {
    zone_ext_shared_t *const s = mk_shared("", text);
    db_entry_set_config(e, db_zone_config_new(e->domain, s));
    zone_ext_shared_unref(s);
}
static void test_transfer_rules_with_data(void) {
    printf("[TEST] DB settings: other rules for the transfers of a zone together with its data: no difference for IXFR...\n");
    db_settings_reset();
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    zone_db_entry_t *const e = add_zone("default", "rules.test.", 1, 1, 501);
    CHECK(snapshot_apply_db_delta() == 1);
    /* the first change ever of a zone that nobody has transferred: the version from the start on is compared */
    settings_are(e, "allow-transfer { 192.0.2.1; };");
    CHECK(add_zone("default", "rules.test.", 2, 2, 501) == e && e->ixfr_history.count == 0);
    CHECK(atomic_load(&atomic_load(&e->rcu.active)->rules_before) == 0);
    /* no other settings; another one, which has nothing to do with transfers */
    CHECK(add_zone("default", "rules.test.", 3, 1, 501) == e && e->ixfr_history.count == 1);
    settings_are(e, "allow-transfer { 192.0.2.1; }; zone-udp-bufsize 1400;");
    CHECK(add_zone("default", "rules.test.", 4, 2, 501) == e && e->ixfr_history.count == 2);
    /* the data was refused, and the settings of before are back */
    uint64_t ep, ep2;
    zone_ext_shared_t *const s = mk_shared("", "allow-transfer { any; };");
    zone_config_t *const other = db_zone_config_new("rules.test.", s);
    const zone_config_t *const was = db_entry_swap_config(e, other, &ep);
    CHECK(db_entry_swap_config(e, was, &ep2) == other);
    db_entry_retire_config(e, other, ep2);
    zone_ext_shared_unref(s);
    CHECK(add_zone("default", "rules.test.", 5, 1, 501) == e && e->ixfr_history.count == 3);
    /* two changes of the settings for one version: nobody was served under the first one */
    settings_are(e, "allow-transfer { any; };");
    settings_are(e, "allow-transfer { any; }; zone-udp-bufsize 1400;");
    CHECK(add_zone("default", "rules.test.", 6, 2, 501) == e && e->ixfr_history.count == 0);
    CHECK(add_zone("default", "rules.test.", 7, 1, 501) == e && e->ixfr_history.count == 1);
    zone_retire_process(true);
    dbreg_reset();
    db_settings_reset();
}

static void test_settings_interning(void) {
    printf("[TEST] DB settings: interning, reference counts, replacement and take-back of an entry's block...\n");
    db_settings_reset();
    const char *t1 = "allow-transfer { 192.0.2.1; };";
    zone_ext_shared_t *a = mk_shared("p", t1), *b = mk_shared("p", t1), *c = mk_shared("q", t1);
    CHECK(a->ext.num != 0 && c->ext.num != 0 && a->ext.num != c->ext.num);      /* 0.8 A3: other settings, another number */
    CHECK(a && b && c && a == b && c != a);                          /* same profile name, profile text and zone text: one object */
    CHECK(atomic_load(&a->refs) == 3 && atomic_load(&c->refs) == 2);  /* the table + the two callers / the table + one */
    CHECK(db_settings_count() == 2);
    char key[64];
    memcpy(key, "p", 2);
    memcpy(key + 2, t1, strlen(t1) + 1);
    zone_ext_shared_t *f = db_settings_find(key, 2 + strlen(t1));
    CHECK(f == a && atomic_load(&a->refs) == 4);
    zone_ext_shared_unref(f);
    CHECK(db_settings_find("nope", 4) == NULL);
    CHECK(strcmp(a->profile, "p") == 0 && a->ext.db_acl_ceiling && a->ext.allow_transfer_count == 1);

    /* an entry holds a reference through its zone_config_t; the old block of a replaced entry is freed after the grace period
     * and gives its reference back */
    zone_db_entry_t *e = new_entry("default", "set.test.");
    zone_config_t *dc = db_zone_config_new("set.test.", a);
    CHECK(dc && dc->ext_shared && dc->ext == &a->ext && atomic_load(&a->refs) == 4);
    const zone_config_t *plain = zone_entry_config(NULL, e);
    uint64_t ep;
    const zone_config_t *prev = db_entry_swap_config(e, dc, &ep);      /* publish ... */
    CHECK(prev == plain && zone_entry_config(NULL, e) == dc);
    uint64_t ep2;
    CHECK(db_entry_swap_config(e, prev, &ep2) == dc);                   /* ... and take it back (the data was refused) */
    db_entry_retire_config(e, dc, ep2);                                 /* the refused block goes to the retire stack */
    zone_retire_process(true);
    CHECK(zone_entry_config(NULL, e) == plain && atomic_load(&a->refs) == 3);   /* its reference is back */
    zone_config_t *dc2 = db_zone_config_new("set.test.", b);
    db_entry_set_config(e, dc2);                                        /* replacement retires the plain block */
    zone_retire_process(true);
    CHECK(zone_entry_config(NULL, e) == dc2 && atomic_load(&a->refs) == 4);
    atomic_store(&e->is_transferring, false);
    free_zone_db_entry(e);                                              /* frees dc2 and drops its reference */
    CHECK(atomic_load(&a->refs) == 3);
    zone_ext_shared_unref(a);
    zone_ext_shared_unref(b);
    zone_ext_shared_unref(c);

    /* nobody uses a, c: a later intern, once the table has grown, drops them (and keeps the objects in use) */
    zone_ext_shared_t *keep = mk_shared("keep", t1);
    for (int i = 0; i < 400; i++) {
        char txt[80];
        snprintf(txt, sizeof(txt), "ixfr-history %d;", i % 33);
        zone_ext_shared_t *s = mk_shared("many", txt);
        zone_ext_shared_unref(s);
    }
    for (int i = 0; i < 400; i++) {                                     /* distinct keys: different profile names */
        char pn[16], txt[40] = "ixfr-history 1;";
        snprintf(pn, sizeof(pn), "n%d", i);
        zone_ext_shared_t *s = mk_shared(pn, txt);
        zone_ext_shared_unref(s);
    }
    CHECK(db_settings_count() < 300);                                   /* swept; 433 distinct keys were interned */
    CHECK(atomic_load(&keep->refs) == 2 && keep->ext.allow_transfer_count == 1);
    zone_ext_shared_unref(keep);
    db_settings_reset();                                                /* the table's references go too */
    CHECK(db_settings_count() == 0);
}

/* ---------------------------------------------------------------- 6. B7b: secondary and catalog consumer entries */
/* is the entry of this name in the view exactly e?  (compares pointers only: e may be freed after its grace period) */
static bool name_in_snapshot_is(const char *view, const char *name, const zone_db_entry_t *e) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    bool r = v && find_zone_exact_in_view(v, name) == e;
    release_zone_snapshot(s);
    return r;
}

/* the tick list of the view (the entries the control thread looks at every second): its length, and whether e is in it;
 * -1 when the view is missing */
static int tick_list(const char *view, const zone_db_entry_t *e, bool *in_list) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    size_t tn = 0;
    zdir_elem_t *const *tl = zdir_tick_list(v, &tn);
    int n = v ? (int)tn : -1;
    *in_list = false;
    for (size_t i = 0; v && i < tn; i++)
        if (zdir_entry(tl[i]) == e) *in_list = true;
    release_zone_snapshot(s);
    return n;
}

static zone_db_entry_t *new_secondary_entry(const char *view, const char *zone, zone_ext_shared_t *sh, int kind) {
    zone_db_entry_t *e = create_new_zone_entry(zone, view);
    CHECK(e != NULL);
    remember_name(e, zone);
    zone_config_t *dc = db_zone_config_new_kind(zone, sh, kind);
    CHECK(dc != NULL);
    e->source = ZONE_SRC_DB;
    e->kind = ZONE_KIND_SECONDARY;
    e->is_secondary = true;
    atomic_store_explicit(&e->dbcfg, dc, memory_order_release);
    return e;
}

static void test_secondary_entries(void) {
    printf("[TEST] DB secondary zones: settings with masters, type of the block, replacement, a deleted consumer takes its members...\n");
    db_settings_reset();
    dbreg_reset();
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    char err[200];
    const char *txt = "masters { 192.0.2.1 port 5300; 2001:db8::1; }; tsig-key \"k1\";";
    zone_ext_shared_t *sh = db_settings_parse(txt, strlen(txt), err, sizeof(err));
    CHECK(sh != NULL && sh->ext.masters_count == 2 && sh->ext.masters[0].port == 5300 && sh->ext.masters[1].port == 0);   /* no port: 0 here, options { port } when it is used (config_target_port()) */
    CHECK(sh && strcmp(sh->ext.masters[0].ip, "192.0.2.1") == 0 && sh->ext.tsig_key && strcmp(sh->ext.tsig_key, "k1") == 0);
    CHECK(sh && sh->ext.masters_parsed != NULL);

    /* a SLAVE entry: type slave, the masters and the key where the control thread reads them (zone_entry_config) */
    zone_db_entry_t *s1 = new_secondary_entry("default", "slave.test.", sh, 1);
    const zone_config_t *c1 = zone_entry_config(NULL, s1);
    CHECK(c1 && c1->type && strcmp(c1->type, "slave") == 0 && !c1->is_catalog && zext(c1)->masters_count == 2);
    uint8_t dg[32] = { 7 };
    bool shd = false;
    CHECK(dbreg_commit("default", "slave.test.", s1, true, 11, 0, dg, &shd) == 0 && !shd);
    CHECK(snapshot_apply_db_delta() == 1 && in_snapshot("default", s1));
    dbreg_info_t info[2];
    CHECK(dbreg_find_info("default", "slave.test.", info, 2) == 1 && info[0].serial == 0 && info[0].has_entry);
    CHECK(s1->kind == ZONE_KIND_SECONDARY && s1->is_secondary);
    /* the control thread's tick list has the secondary (added by the incremental delta) and nothing else */
    bool in_tick = false;
    CHECK(tick_list("default", s1, &in_tick) == 1 && in_tick);
    /* a full reconfiguration keeps the very same entry (a secondary's transferred data is not thrown away) */
    rebuild(cfg);
    CHECK(in_snapshot("default", s1) && dbreg_lookup_entry("default", "slave.test.") == s1);
    CHECK(tick_list("default", s1, &in_tick) == 1 && in_tick);                    /* rebuilt from the entries */
    /* primaries never enter the tick list, whatever their number */
    zone_db_entry_t *pr = add_zone("default", "primary.test.", 1, 1, 99);
    CHECK(snapshot_apply_db_delta() == 1 && in_snapshot("default", pr));
    CHECK(tick_list("default", pr, &in_tick) == 1 && !in_tick);

    /* same name, other kind of zone: a new primary entry replaces the secondary one in the next delta */
    zone_db_entry_t *p1 = new_entry("default", "slave.test.");
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "slave.test.", 5, 1);
        CHECK(install_msgs(p1, "slave.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        CHECK(dbreg_commit("default", "slave.test.", p1, true, 11, 5, dg, &shd) == 0);
    }
    CHECK(snapshot_apply_db_delta() == 2 && in_snapshot("default", p1) && !name_in_snapshot_is("default", "slave.test.", s1));
    CHECK(dbreg_lookup_entry("default", "slave.test.") == p1);
    CHECK(tick_list("default", p1, &in_tick) == 0 && !in_tick);                   /* the removed secondary left the list */

    /* 0.8 B3: a new secondary zone, and a primary one that becomes one.  The thread of the feeds sees them in the registry; a snapshot has the first one only after the next delta, and nothing counts
     * either of the changes (g_zone_db_rebuild_gen) */
    zone_db_entry_t *const t1 = add_zone("default", "turns.test.", 1, 1, 21), *const t2 = new_secondary_entry("default", "turns.test.", sh, 1);
    uint64_t key;
    zone_ext_shared_t *fsh = NULL;
    const uint64_t rebuilt = atomic_load(&g_zone_db_rebuild_gen);
    CHECK(snapshot_apply_db_delta() == 1 && dbreg_feed_one("default", "turns.test.", &key, &fsh) == 1 && key != 0);
    if (fsh) zone_ext_shared_unref(fsh);
    CHECK(dbreg_commit("default", "turns.test.", t2, true, 21, 0, dg, &shd) == 0);
    CHECK(!in_snapshot("default", t1) && in_snapshot("default", t2));
    zone_db_entry_t *const t3 = new_secondary_entry("default", "comes.test.", sh, 1);
    CHECK(dbreg_commit("default", "comes.test.", t3, true, 22, 0, dg, &shd) == 0 && !name_in_snapshot("default", "comes.test."));
    CHECK(dbreg_feed_one("default", "comes.test.", &key, &fsh) == DBREG_FEED_SECONDARY);
    CHECK(dbreg_feed_one("default", "turns.test.", &key, &fsh) == DBREG_FEED_SECONDARY && key == 0 && !fsh);
    zone_db_entry_t *const held = dbreg_pin_entry("default", "turns.test.");
    CHECK(held == t2);
    if (held) xfr_entry_release(held);
    CHECK(snapshot_apply_db_delta() > 0 && in_snapshot("default", t2) && in_snapshot("default", t3) && atomic_load(&g_zone_db_rebuild_gen) == rebuilt);
    CHECK(dbreg_delete("default", "turns.test.", 21) == 1 && dbreg_delete("default", "comes.test.", 22) == 1 && snapshot_apply_db_delta() > 0);

    /* a catalog consumer: type slave with catalog-zone, its members come and go with it */
    zone_db_entry_t *cat = new_secondary_entry("default", "cat.test.", sh, 2);
    const zone_config_t *cc = zone_entry_config(NULL, cat);
    CHECK(cc && cc->is_catalog && cc->type && strcmp(cc->type, "slave") == 0);
    CHECK(dbreg_commit("default", "cat.test.", cat, true, 12, 0, dg, &shd) == 0);
    CHECK(dbreg_feed_one("default", "cat.test.", &key, &fsh) == DBREG_FEED_CATALOG);
    /* a primary DB zone whose name the catalog lists too: no member is made of it (D17-1) */
    zone_db_entry_t *hid = add_zone("default", "m1.test.", 3, 1, 13);
    CHECK(snapshot_apply_db_delta() >= 2 && in_snapshot("default", cat) && in_snapshot("default", hid));
    catalog_member_id_t *desired = calloc(2, sizeof(*desired));
    CHECK(desired != NULL);
    snprintf(desired[0].unique_id, sizeof(desired[0].unique_id), "uid1");
    snprintf(desired[0].domain, sizeof(desired[0].domain), "m1.test.");
    snprintf(desired[1].unique_id, sizeof(desired[1].unique_id), "uid2");
    snprintf(desired[1].domain, sizeof(desired[1].domain), "m2.test.");
    CHECK(rebuild_zone_db_snapshot(NULL, "default", cat, cc, desired, 2) != NULL);       /* the catalog was transferred */
    zone_db_entry_t *mem1 = NULL, *mem2 = NULL;
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        mem1 = find_zone_exact_in_view(v, "m1.test.");
        mem2 = find_zone_exact_in_view(v, "m2.test.");
        release_zone_snapshot(s);
    }
    CHECK(mem2 && mem2->is_catalog_member && mem2->is_secondary && zone_xr(mem2)->catalog_master != NULL);
    CHECK(tick_list("default", mem2, &in_tick) == 2 && in_tick);                  /* the consumer and its member */
    CHECK(mem2 && strcmp(zone_xr(mem2)->catalog_master->ip, "192.0.2.1") == 0 && zone_xr(mem2)->catalog_master->port == 5300 && zone_xr(mem2)->catalog_master->via.way == PEER_PLAIN &&
          strcmp(zone_xr(mem2)->catalog_master->zone_key, "k1") == 0 && zone_xr(mem2)->catalog_master->key[0] == '\0');   /* the masters and the tsig-key of the consumer (a database zone's primaries have no key of their own) */
    CHECK(mem1 == hid && in_snapshot("default", hid) && dbreg_find_info("default", "m1.test.", info, 1) == 1 && !info[0].shadowed);     /* D17-1: the DB zone wins */

    /* 0.7 B2: a member with ALIAS records goes with its consumer: the delta that takes it out of the index asks the alias thread to scan */
    {
        msg_t am;
        char why2[128];
        zone_msg_alias(&am, "m2.test.", 9, true);
        CHECK(mem2 && install_msgs(mem2, "m2.test.", 5, &am, 1, why2, sizeof(why2), NULL) == 0);
    }
    uint64_t an0 = alias_test_notices();
    /* the consumer's row is deleted: it leaves with its members, and the DB zone is served as before */
    CHECK(dbreg_delete("default", "cat.test.", 12) == 1);
    CHECK(alias_test_notices() == an0);
    CHECK(snapshot_apply_db_delta() >= 1);
    CHECK(alias_test_notices() > an0);
    CHECK(!name_in_snapshot("default", "cat.test.") && !name_in_snapshot("default", "m2.test."));
    CHECK(in_snapshot("default", hid));
    CHECK(dbreg_find_info("default", "m1.test.", info, 1) == 1 && !info[0].shadowed);
    CHECK(in_snapshot("default", p1));
    CHECK(tick_list("default", p1, &in_tick) == 0);                               /* the consumer and its members left the list */

    zone_ext_shared_unref(sh);
    zone_retire_process(true);
    dbreg_reset();
    db_settings_reset();
}

/* ---------------------------------------------------------------- 7. the reload fast path */
/* A reload whose zone { } blocks did not change takes the old view over (D1a: the new snapshot lists the same zone directory),
 * keeps the registry's pending queue, and applies what changed in the view's own settings (match-clients,
 * options { ixfr-history }).  A zone { } added, removed or of another type, or a view added, rebuilds from the registry
 * (observable: the pending queue is dropped, since the registry already has what it queued, and the view has a new directory). */
typedef struct {
    zdir_t *dir;
    zdir_elem_t **els;
    zone_db_entry_t **tick;
    size_t n, tn, sc;
} view_copy_t;

static void copy_view(const char *view, view_copy_t *c) {
    memset(c, 0, sizeof(*c));
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    CHECK(v != NULL);
    if (v) {
        c->dir = v->dir;
        c->n = zdir_count(v);
        c->sc = zdir_count_static(v);
        c->els = malloc((c->n + 1) * sizeof(*c->els));
        size_t k = 0;
        zdir_iter_t it;
        zdir_iter_init(&it, v);
        for (zdir_elem_t *el; (el = zdir_iter_next(&it)) && k < c->n;) c->els[k++] = el;
        CHECK(k == c->n);
        size_t tn = 0;
        zdir_elem_t *const *tl = zdir_tick_list(v, &tn);
        c->tn = tn;
        c->tick = malloc((tn + 1) * sizeof(*c->tick));
        for (size_t i = 0; i < tn; i++) c->tick[i] = zdir_entry(tl[i]);
    }
    release_zone_snapshot(s);
}

static bool same_view(const view_copy_t *a, const view_copy_t *b) {
    return a->dir == b->dir && a->n == b->n && a->tn == b->tn && a->sc == b->sc &&
           memcmp(a->els, b->els, a->n * sizeof(*a->els)) == 0 && memcmp(a->tick, b->tick, a->tn * sizeof(*a->tick)) == 0;
}

static void free_copy(view_copy_t *c) {
    free(c->els); free(c->tick);
}

static zone_db_snapshot_t *current_snapshot(void) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    release_zone_snapshot(s);
    return s;
}

static void test_reuse_fast_path(void) {
    printf("[TEST] reload fast path: an unchanged zone set takes the view over, a changed one rebuilds it...\n");
    char path[300], path2[300];
    snprintf(path, sizeof(path), "%s/fp.zone", g_dir);
    snprintf(path2, sizeof(path2), "%s/ra.zone", g_dir);
    FILE *f = fopen(path, "w");
    fputs("$ORIGIN fp.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n", f);
    fclose(f);
    f = fopen(path2, "w");
    fputs("$ORIGIN ra.test.\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.2\n", f);
    fclose(f);
    const char *one = "view \"default\" { match-clients { any; };\n  zone \"fp.test\" { type master; file \"%s\"; }; };\n";
    server_config_t *cfg = load_conf(one, path);
    rebuild(cfg);
    zone_db_entry_t *a = add_zone("default", "ra.test.", 1, 2, 71);
    zone_db_entry_t *b = add_zone("default", "rb.test.", 1, 2, 72);
    zone_db_entry_t *c = add_zone("default", "rc.test.", 1, 2, 73);
    CHECK(a && b && c && snapshot_apply_db_delta() == 3);
    view_copy_t before, after;
    copy_view("default", &before);
    CHECK(before.n == 4 && before.sc == 1);

    /* the same configuration again: a new snapshot with the same arrays and tables; a queued addition survives it */
    zone_db_entry_t *d = add_zone("default", "rd.test.", 1, 2, 74);
    CHECK(d && dbreg_pending_count() == 1);
    zone_db_snapshot_t *s0 = current_snapshot();
    rebuild(cfg);
    CHECK(current_snapshot() != s0);
    copy_view("default", &after);
    CHECK(same_view(&before, &after));
    CHECK(dbreg_pending_count() == 1 && !in_snapshot("default", d));
    CHECK(snapshot_apply_db_delta() == 1 && in_snapshot("default", d));
    free_copy(&before);
    free_copy(&after);

    /* match-clients changed: applied, the view is still taken over */
    server_config_t *cfg_acl = load_conf("view \"default\" { match-clients { 192.0.2.0/24; };\n"
                                         "  zone \"fp.test\" { type master; file \"%s\"; }; };\n", path);
    copy_view("default", &before);
    CHECK(before.n == 5);
    rebuild(cfg_acl);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        CHECK(v && v->match_clients_count == 1 && v->match_clients[0] && strcmp(v->match_clients[0], "192.0.2.0/24") == 0);
        release_zone_snapshot(s);
    }
    copy_view("default", &after);
    CHECK(same_view(&before, &after));
    free_copy(&after);

    /* options { ixfr-history } changed: the depth of every entry follows, the view is still taken over */
    server_config_t *cfg_ix = load_conf("options { ixfr-history 7; };\nview \"default\" { match-clients { any; };\n"
                                        "  zone \"fp.test\" { type master; file \"%s\"; }; };\n", path);
    CHECK(ixfr_history_depth(&a->ixfr_history) != 7);
    rebuild(cfg_ix);
    CHECK(ixfr_history_depth(&a->ixfr_history) == 7 && ixfr_history_depth(&b->ixfr_history) == 7 &&
          ixfr_history_depth(&c->ixfr_history) == 7 && ixfr_history_depth(&d->ixfr_history) == 7);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *fp = find_zone_exact_in_view(snapshot_find_view(s, "default"), "fp.test.");
        CHECK(fp && ixfr_history_depth(&fp->ixfr_history) == 7);
        release_zone_snapshot(s);
    }
    copy_view("default", &after);
    CHECK(same_view(&before, &after));
    free_copy(&before);
    free_copy(&after);

    /* a zone { } added: the full rebuild (the queued zone is dropped from the queue and comes from the registry) */
    zone_db_entry_t *e5 = add_zone("default", "re.test.", 1, 2, 75);
    CHECK(e5 && dbreg_pending_count() == 1);
    server_config_t *cfg_add = load_conf("view \"default\" { match-clients { any; };\n"
                                         "  zone \"fp.test\" { type master; file \"%s\"; };\n"
                                         "  zone \"ra.test\" { type master; file \"%s\"; }; };\n", path, path2);
    rebuild(cfg_add);
    CHECK(dbreg_pending_count() == 0 && in_snapshot("default", e5) && !in_snapshot("default", a));
    /* a zone { } removed: the full rebuild, the DB zone of that name is served again */
    zone_db_entry_t *e6 = add_zone("default", "rf.test.", 1, 2, 76);
    CHECK(e6 && dbreg_pending_count() == 1);
    rebuild(cfg);
    CHECK(dbreg_pending_count() == 0 && in_snapshot("default", e6) && in_snapshot("default", a));
    /* a view added: the full rebuild */
    zone_db_entry_t *e7 = add_zone("default", "rg.test.", 1, 2, 77);
    CHECK(e7 && dbreg_pending_count() == 1);
    server_config_t *cfg_v2 = load_conf("view \"default\" { match-clients { any; };\n"
                                        "  zone \"fp.test\" { type master; file \"%s\"; }; };\n"
                                        "view \"other\" { match-clients { 10.0.0.0/8; }; };\n", path);
    rebuild(cfg_v2);
    CHECK(dbreg_pending_count() == 0 && in_snapshot("default", e7));
    /* a view removed: the queue of its registry view is dropped, the kept view is taken over */
    zone_db_entry_t *o = add_zone("other", "o.test.", 1, 2, 78);
    zone_db_entry_t *e8 = add_zone("default", "rh.test.", 1, 2, 79);
    CHECK(o && e8 && dbreg_pending_count() == 2);
    copy_view("default", &before);
    rebuild(cfg);
    CHECK(dbreg_pending_count() == 1 && !in_snapshot("default", e8));
    copy_view("default", &after);
    CHECK(same_view(&before, &after));
    free_copy(&before);
    free_copy(&after);
    CHECK(snapshot_apply_db_delta() == 1 && in_snapshot("default", e8));
    /* the zone's type changed: the full rebuild (a new entry of the other kind) */
    zone_db_entry_t *e9 = add_zone("default", "ri.test.", 1, 2, 80);
    CHECK(e9 && dbreg_pending_count() == 1);
    server_config_t *cfg_sec = load_conf("view \"default\" { match-clients { any; };\n"
                                         "  zone \"fp.test\" { type slave; masters { 192.0.2.9; }; file \"%s\"; }; };\n", path);
    rebuild(cfg_sec);
    CHECK(dbreg_pending_count() == 0 && in_snapshot("default", e9));
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        zone_db_entry_t *fp = find_zone_exact_in_view(snapshot_find_view(s, "default"), "fp.test.");
        CHECK(fp && fp->is_secondary);
        release_zone_snapshot(s);
    }
    dbreg_reset();
}

/* ---------------------------------------------------------------- 8. a DB zone that leaves and the glue of its dependents */
static void test_glue_dirty_on_delete(void) {
    printf("[TEST] a DB zone that leaves: the zones that used its addresses as glue are looked at again by the tick...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    msg_t m;
    char why[128];
    uint8_t dg[32] = { 0 };
    bool sh = false;
    zone_db_entry_t *y = new_entry("default", "y.test.");
    msg_init(&m); msg_soa(&m, "y.test.", 1); msg_ns(&m, "y.test.", "ns.y.test."); msg_a(&m, "ns.y.test.", 9); msg_soa(&m, "y.test.", 1);
    CHECK(install_msgs(y, "y.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
    CHECK(dbreg_commit("default", "y.test.", y, true, 81, 1, dg, &sh) == 0);
    CHECK(snapshot_apply_db_delta() == 1);
    uint64_t yid = y->id;
    /* x.test names ns.y.test as its NS: its glue comes from y.test, which is in the view when x.test is built */
    zone_db_entry_t *x = new_entry("default", "x.test.");
    msg_init(&m); msg_soa(&m, "x.test.", 1); msg_ns(&m, "x.test.", "ns.y.test."); msg_soa(&m, "x.test.", 1);
    CHECK(install_msgs(x, "x.test.", 3, &m, 1, why, sizeof(why), NULL) == 0);
    CHECK(dbreg_commit("default", "x.test.", x, true, 82, 1, dg, &sh) == 0);
    CHECK(snapshot_apply_db_delta() == 1);
    zone_version_t *xv = atomic_load(&x->rcu.active);
    CHECK(xv && xv->glue && xv->glue->count == 1 && xv->glue->ids[0] == yid);
    zone_glue_refresh_dependents(false);         /* the two publications marked the glue dirty: consume that */
    xv = atomic_load(&x->rcu.active);
    CHECK(xv && xv->glue && xv->glue->ids[0] == yid);
    /* y.test leaves the database: nothing is published, the delta itself must mark the glue dirty */
    CHECK(dbreg_delete("default", "y.test.", 81) == 1);
    CHECK(snapshot_apply_db_delta() == 1);
    CHECK(!name_in_snapshot("default", "y.test.") && in_snapshot("default", x));
    zone_glue_refresh_dependents(false);
    xv = atomic_load(&x->rcu.active);
    CHECK(xv && xv->glue && xv->glue->ids[0] == 0);
    dbreg_reset();
}

/* ---------------------------------------------------------------- 8b. 0.7 B2: a zone that arrives is looked at by name, not by a walk of the directory */
/* a zone with an NS (and its address) named by the caller; the same steps as the ingest thread: build, install, register, publish the delta */
static zone_db_entry_t *put_ns_zone_in(const char *view, const char *zone, const char *ns_target, bool with_addr, int64_t id) {
    msg_t m;
    char why[128];
    uint8_t dg[32] = { 0 };
    bool sh = false;
    zone_db_entry_t *e = new_entry(view, zone);
    msg_init(&m);
    msg_soa(&m, zone, 1);
    msg_ns(&m, zone, ns_target);
    if (with_addr) msg_a(&m, ns_target, 17);
    msg_soa(&m, zone, 1);
    CHECK(install_msgs(e, zone, with_addr ? 4 : 3, &m, 1, why, sizeof(why), NULL) == 0);
    CHECK(dbreg_commit(view, zone, e, true, id, 1, dg, &sh) == 0);
    CHECK(snapshot_apply_db_delta() == 1);
    return e;
}

static zone_db_entry_t *put_ns_zone(const char *zone, const char *ns_target, bool with_addr, int64_t id) {
    return put_ns_zone_in("default", zone, ns_target, with_addr, id);
}

static void test_glue_arrivals(void) {
    printf("[TEST] the glue of dependents: a zone that arrives is looked at by name (the zones that contain it, the filter of outside targets), the walk stays for the rest...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_glue_refresh_dependents(true);
    uint64_t w0, t0, z0, w1, t1, z1;

    /* 1. a target outside the zone: the zone that holds it arrives later (the walk finds the dependent: provider names are in the filter) */
    zone_db_entry_t *x = put_ns_zone("cust.test.", "ns.hosting.test.", false, 91);
    zone_glue_refresh_dependents(false);
    zone_version_t *xv = atomic_load(&x->rcu.active);
    CHECK(xv && xv->glue && xv->glue->count == 1 && xv->glue->ids[0] == 0);
    uint64_t gen0 = atomic_load(&xv->generation);
    zone_db_entry_t *hosting = put_ns_zone("hosting.test.", "ns.hosting.test.", true, 92);
    zone_glue_stats(&w0, &t0, &z0);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    xv = atomic_load(&x->rcu.active);
    CHECK(xv->glue->ids[0] == hosting->id && atomic_load(&xv->generation) != gen0);   /* the glue of cust.test follows the zone that arrived */
    CHECK(w1 == w0 + 1);                                                              /* (the name hosting.test is a parent of a target of cust.test: the filter says so) */

    /* 2. a zone that nobody can depend on: no walk, no zone looked at again */
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w0, &t0, &z0);
    gen0 = atomic_load(&xv->generation);
    (void)put_ns_zone("unrelated.test.", "ns.unrelated.test.", true, 93);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    CHECK(w1 == w0 && t1 == t0 + 1 && z1 == z0);
    CHECK(atomic_load(&atomic_load(&x->rcu.active)->generation) == gen0);

    /* 3. a target inside the zone, and a zone below it arrives: the zone that contains it is looked at, still without a walk */
    zone_db_entry_t *d = put_ns_zone("d.test.", "ns.sub.d.test.", false, 94);
    zone_glue_refresh_dependents(false);
    zone_version_t *dv = atomic_load(&d->rcu.active);
    CHECK(dv && dv->glue && dv->glue->count == 1 && dv->glue->ids[0] == 0);          /* (it is in d.test itself) */
    zone_glue_stats(&w0, &t0, &z0);
    zone_db_entry_t *child = put_ns_zone("sub.d.test.", "ns.sub.d.test.", true, 95);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    dv = atomic_load(&d->rcu.active);
    CHECK(dv->glue->ids[0] == child->id);                                            /* the new child zone answers for the name server now */
    CHECK(w1 == w0 && t1 == t0 + 1 && z1 == z0 + 1);

    /* 4. nothing to do: nothing is looked at */
    zone_glue_stats(&w0, &t0, &z0);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    CHECK(w1 == w0 && t1 == t0 && z1 == z0);

    /* 5. more arrivals than the list holds: the tick walks the directory (as it did for every arrival), and the answer is the same */
    gen0 = atomic_load(&atomic_load(&x->rcu.active)->generation);
    for (int i = 0; i < 270000; i++) zone_glue_note_arrival("default", "flood.test.");              /* (the list holds 262144 names: an attach burst does not get near it, a reload of a million zones does) */
    zone_glue_stats(&w0, &t0, &z0);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    CHECK(w1 == w0 + 1);
    CHECK(atomic_load(&atomic_load(&x->rcu.active)->generation) == gen0);            /* (nothing had changed: only the cost) */
    /* the root's name and a name that is in no view are handled without a fault */
    zone_glue_note_arrival("default", ".");
    zone_glue_note_arrival("no-such-view", "a.b.test.");
    zone_glue_refresh_dependents(false);

    /* 6. a zone that leaves is still found by the walk (the delta marks it) */
    CHECK(dbreg_delete("default", "hosting.test.", 92) == 1);
    CHECK(snapshot_apply_db_delta() == 1);
    zone_glue_refresh_dependents(false);
    CHECK(atomic_load(&x->rcu.active)->glue->ids[0] == 0);
    dbreg_reset();
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

/* B2 L2: a database zone that view "a" holds and view "b" shares by in-view arrives: the zone of view b that contains its name (a target under its own apex) is looked at,
 * though the arrival is noted in view a only; and a zone of view b that is not above the new name, and a view that has a zone of the same name of its own, are not */
static void test_glue_arrivals_in_view(void) {
    printf("[TEST] the glue of dependents: a database zone that arrives is looked at in the views that share it by in-view...\n");
    dbreg_reset();
    rebuild(load_conf("options { database { driver sqlite3; database-file \"/nonexistent/z.db\"; loader-user \"nobody\"; loader-path \"/bin/true\"; }; };\n"
                      "view \"a\" { match-clients { 127.0.0.1; }; };\n"
                      "view \"b\" { match-clients { any; }; zone \"sub.outer.test\" { in-view \"a\"; }; };\n"
                      "view \"c\" { match-clients { 127.0.0.2; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_glue_refresh_dependents(true);
    uint64_t w0, t0, z0, w1, t1, z1;
    /* outer.test of view b names a name server inside itself, under the name of a zone that is not there yet; the same in view c, which does not share the zone */
    zone_db_entry_t *outer_b = put_ns_zone_in("b", "outer.test.", "ns.sub.outer.test.", false, 9601);
    zone_db_entry_t *outer_c = put_ns_zone_in("c", "outer.test.", "ns.sub.outer.test.", false, 9602);
    zone_glue_refresh_dependents(false);
    zone_version_t *bv = atomic_load(&outer_b->rcu.active), *cv = atomic_load(&outer_c->rcu.active);
    CHECK(bv && bv->glue && bv->glue->count == 1 && bv->glue->ids[0] == 0);
    CHECK(cv && cv->glue && cv->glue->count == 1 && cv->glue->ids[0] == 0);
    uint64_t gen_b = atomic_load(&bv->generation), gen_c = atomic_load(&cv->generation);
    zone_glue_stats(&w0, &t0, &z0);
    zone_db_entry_t *sub = put_ns_zone_in("a", "sub.outer.test.", "ns.sub.outer.test.", true, 9603);
    zone_glue_refresh_dependents(false);
    zone_glue_stats(&w1, &t1, &z1);
    bv = atomic_load(&outer_b->rcu.active);
    cv = atomic_load(&outer_c->rcu.active);
    CHECK(bv->glue->ids[0] == sub->id && atomic_load(&bv->generation) != gen_b);       /* view b answers for the name through the shared zone now: its answers are made again */
    CHECK(cv->glue->ids[0] == 0 && atomic_load(&cv->generation) == gen_c);             /* (view c does not have the zone: nothing to look at) */
    CHECK(w1 == w0 && t1 == t0 + 1 && z1 == z0 + 1);                                    /* (a targeted look at one zone, no walk) */
    dbreg_reset();
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

/* ---------------------------------------------------------------- 9. D1a: the zone directory */
static zdir_t *current_dir(const char *view) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, view);
    zdir_t *d = v ? v->dir : NULL;
    release_zone_snapshot(s);
    return d;
}

static size_t iter_count(const view_snapshot_t *v, const char *name_filter) {
    size_t n = 0;
    zdir_iter_t it;
    zdir_iter_init(&it, v);
    for (zdir_elem_t *e; (e = zdir_iter_next(&it));)
        if (!name_filter || domain_names_match_ci(e->name, name_filter)) n++;
    return n;
}

static void write_zone_file(const char *file, const char *origin, const char *ns_addr) {
    char path[300];
    snprintf(path, sizeof(path), "%s/%s", g_dir, file);
    FILE *f = fopen(path, "w");
    fprintf(f, "$ORIGIN %s\n$TTL 300\n@ IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns IN A %s\n", origin, ns_addr);
    fclose(f);
}

/* The elements of the directory: what a lookup finds, what an element records of its zone, the counters, the walk, the longest match. */
static void test_dir_elements(void) {
    printf("[TEST] zone directory: elements (exact, suffix, state, flags, SOA values), counters, walk, tick list...\n");
    write_zone_file("de.zone", "de.test.", "192.0.2.1");
    char conf[1024];
    snprintf(conf, sizeof(conf), "%s/de.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n  zone \"de.test\" { type master; file \"%s\"; }; };\n", conf);
    rebuild(cfg);
    zone_db_entry_t *a = add_zone("default", "a.test.", 7, 2, 301);
    zone_db_entry_t *sub = add_zone("default", "sub.a.test.", 8, 1, 302);
    CHECK(a && sub && snapshot_apply_db_delta() == 2);

    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, "default");
    CHECK(v && v->dir);
    zdir_elem_t *ea = zdir_find_exact(v, "a.test."), *es = zdir_find_exact(v, "SUB.a.test"), *ef = zdir_find_exact(v, "de.test.");
    CHECK(ea && es && ef && ea != es);
    CHECK(zdir_entry(ea) == a && zdir_entry(es) == sub);
    CHECK(ea->state == ZDIR_ST_RESIDENT && ea->source_id == 301 && ea->serial == 7 && ea->klen == 6);
    CHECK(ea->refresh == 7200 && ea->retry == 3600 && ea->expire == 1209600);       /* the SOA values of the version served */
    CHECK(!(ea->kind & (ZDIR_K_OWNED | ZDIR_K_STATIC | ZDIR_K_SHARED)) && !ea->shadowed);
    CHECK(ea->qseen == 0 && ea->freq == 0 && !(ea->flags & (ZDIR_F_PIN | ZDIR_F_NOCACHE | ZDIR_F_NOTIFY_DEFER | ZDIR_F_NOTIFY_DUE)));
    CHECK((ef->kind & (ZDIR_K_OWNED | ZDIR_K_STATIC)) == (ZDIR_K_OWNED | ZDIR_K_STATIC) && zdir_entry(ef)->source == ZONE_SRC_CONFIG);
    CHECK(ef->source_id == 0);                                                       /* the position in the listing */
    CHECK(zdir_find_exact(v, "nope.test.") == NULL && zdir_find_exact(v, NULL) == NULL && zdir_find_exact(NULL, "a.test.") == NULL);
    /* the longest suffix wins; the root zone is last; the label boundary is an unescaped dot */
    CHECK(zdir_find_suffix(v, "x.y.sub.a.test.") == es && zdir_find_suffix(v, "x.a.test.") == ea && zdir_find_suffix(v, "a.test") == ea);
    CHECK(zdir_find_suffix(v, "a\\.test.") == NULL && zdir_find_suffix(v, "other.invalid.") == NULL && zdir_find_suffix(v, NULL) == NULL);
    CHECK(find_zone_in_view(v, "www.de.test.") == zdir_entry(ef) && find_zone_exact_in_view(v, "a.test.") == a);
    /* the counters, the walk (each element once), the listing order (zone { } blocks first) */
    CHECK(zdir_count(v) == 3 && zdir_count_static(v) == 1 && zdir_count_shared(v) == 0 && zdir_count_owned(v) == 3);
    CHECK(iter_count(v, NULL) == 3 && iter_count(v, "a.test.") == 1);
    zdir_elem_t *els[3] = { ea, es, ef };
    qsort(els, 3, sizeof(els[0]), zdir_listing_cmp);
    CHECK(els[0] == ef && ((els[1] == ea && els[2] == es) || (els[1] == es && els[2] == ea)));
    zdir_iter_t it;
    zdir_iter_init(&it, v);
    size_t slots = zdir_iter_slots(&it), seen = 0;
    CHECK(slots >= 64 && zdir_iter_at(&it, slots) == NULL);
    for (size_t i = 0; i < slots; i++)
        if (zdir_iter_at(&it, i)) seen++;
    CHECK(seen == 3);
    /* nobody ticks: primaries only */
    size_t tn = 99;
    CHECK(zdir_tick_list(v, &tn) == NULL || tn == 0);
    CHECK(zdir_tick_list(NULL, &tn) == NULL && tn == 0);
    /* a view without a directory */
    view_snapshot_t empty;
    memset(&empty, 0, sizeof(empty));
    zdir_iter_init(&it, &empty);
    CHECK(zdir_iter_next(&it) == NULL && zdir_iter_slots(&it) == 0 && zdir_count(&empty) == 0 && zdir_find_suffix(&empty, "a.test.") == NULL);
    release_zone_snapshot(s);

    /* the elements of view_set_entries() borrow their entries (unit tests, fuzzers) */
    zone_db_entry_t *t1 = create_new_zone_entry("one.test.", "x"), *t2 = create_new_zone_entry("two.test.", "x");
    t2->is_secondary = true;
    zone_db_entry_t *ents[3] = { t1, NULL, t2 };
    view_snapshot_t bv;
    memset(&bv, 0, sizeof(bv));
    CHECK(view_set_entries(&bv, ents, 3) && zdir_count(&bv) == 2);
    CHECK(find_zone_in_view(&bv, "a.two.test.") == t2 && find_zone_exact_in_view(&bv, "one.test") == t1);
    size_t btn = 0;
    zdir_elem_t *const *btl = zdir_tick_list(&bv, &btn);
    CHECK(btn == 1 && zdir_entry(btl[0]) == t2);                                     /* the secondary ticks */
    {   /* the tick list is in the order of the listing, not of the hashes: refreshes start in that order (transfers-per-ns) */
        zone_db_entry_t *sec[12];
        for (int i = 0; i < 12; i++) {
            char nm[32];
            snprintf(nm, sizeof(nm), "sec%d.test.", (i * 7) % 12);
            sec[i] = create_new_zone_entry(nm, "x");
            sec[i]->is_secondary = true;
        }
        CHECK(view_set_entries(&bv, sec, 12));
        size_t sn = 0;
        zdir_elem_t *const *sl = zdir_tick_list(&bv, &sn);
        CHECK(sn == 12);
        for (size_t i = 0; i < sn && i < 12; i++) CHECK(zdir_entry(sl[i]) == sec[i]);
        for (int i = 0; i < 12; i++) free_zone_db_entry(sec[i]);
    }
    CHECK(view_set_entries(&bv, ents, 1) && zdir_count(&bv) == 1);                   /* replaces the directory */
    view_clear_dir(&bv);
    CHECK(bv.dir == NULL && zdir_count(&bv) == 0);
    free_zone_db_entry(t1);
    free_zone_db_entry(t2);
    dbreg_reset();
}

/* D1a milestone 2: the digest block, the fetch state of an element that has no data, the summary, the lookup that tells a worker to park. */
struct hot_got { char view[8][64], zone[8][64]; int n; };
struct hot_all { char zone[64][16]; int n; };
static void hot_collect_all(void *ud, const char *view, const char *zone) {
    struct hot_all *g = ud;
    (void)view;
    if (g->n < 64) snprintf(g->zone[g->n++], 16, "%s", zone);
}
static void hot_collect(void *ud, const char *view, const char *zone) {
    struct hot_got *g = ud;
    if (g->n < 8) {
        snprintf(g->view[g->n], 64, "%s", view);
        snprintf(g->zone[g->n], 64, "%s", zone);
        g->n++;
    }
}

static void test_dir_fetch_state(void) {
    printf("[TEST] zone directory: digest block, fetch state, summary, the lookup for a query (find_zone_for_query_ex)...\n");
    write_zone_file("fs.zone", "fs.test.", "192.0.2.1");
    char conf[1024];
    snprintf(conf, sizeof(conf), "%s/fs.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n  zone \"fs.test\" { type master; file \"%s\"; }; };\n", conf);
    rebuild(cfg);
    zone_db_entry_t *a = add_zone("default", "a.test.", 7, 2, 301);
    CHECK(a && snapshot_apply_db_delta() == 1);
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, "default");
    zdir_elem_t *ea = zdir_find_exact(v, "a.test."), *ef = zdir_find_exact(v, "fs.test.");
    CHECK(ea && ef);
    /* the digest is a block of its own that only a zone with data from the database has */
    CHECK(ea->digest != NULL && ef->digest == NULL);
    CHECK(sizeof(zdir_elem_t) <= 104);                             /* (104 before the digest left the element; 96 with the settings pointer and the cache manager's counters; 0.7 S3: 104 again with the zone id and the view id of a zone of the store: only a zone in memory has an element) */

    /* the fetch state: a zone in memory is not fetched, one that is not in the registry is not a zone, one that has no data is begun once */
    CHECK(dbreg_fetch_begin("default", "nope.test.") == DBREG_FETCH_NONE && dbreg_fetch_begin("nosuchview", "a.test.") == DBREG_FETCH_NONE);
    CHECK(dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_RESIDENT && atomic_load(&ea->state) == ZDIR_ST_RESIDENT);
    atomic_store(&ea->entry, NULL);                                /* the state of an evicted zone */
    atomic_store(&ea->state, ZDIR_ST_ABSENT);
    CHECK(dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_STARTED && atomic_load(&ea->state) == ZDIR_ST_LOADING);
    CHECK(dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_BUSY);
    dbreg_fetch_end("default", "a.test.");                         /* the fetch failed: the zone can be asked for again */
    CHECK(atomic_load(&ea->state) == ZDIR_ST_ABSENT && dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_STARTED);
    dbreg_fetch_end("default", "a.test.");
    dbreg_fetch_end("default", "nope.test.");                      /* (nothing to end) */

    /* a summary goes into an element without data, for the same source id only; a zone in memory keeps its own values */
    CHECK(dbreg_apply_summary("default", "a.test.", 301, 99, true, 11, 22, 33));
    CHECK(ea->serial == 99 && ea->refresh == 11 && ea->retry == 22 && ea->expire == 33);
    CHECK(dbreg_apply_summary("default", "a.test.", 301, 100, false, 0, 0, 0) && ea->serial == 100 && ea->refresh == 11);
    CHECK(!dbreg_apply_summary("default", "a.test.", 999, 5, true, 1, 2, 3) && ea->serial == 100);
    CHECK(!dbreg_apply_summary("default", "nope.test.", 301, 5, true, 1, 2, 3) && !dbreg_apply_summary("nosuchview", "a.test.", 301, 5, true, 1, 2, 3));
    dbreg_info_t inf;
    CHECK(dbreg_find_info("default", "a.test.", &inf, 1) == 1 && !inf.has_entry && inf.serial == 100 && inf.refresh == 11);
    CHECK(!dbreg_apply_summary("default", "fs.test.", 0, 5, true, 1, 2, 3));        /* a zone { } is not a registry zone */

    /* a cold commit (the summary of a batch, or a body that is not kept) while a fetch of the zone is on its way takes the serial and the settings,
     * and leaves the state alone: the state is the fetch's, and a second fetch must not be asked for */
    {
        uint8_t dgc[32] = { 2 };
        CHECK(dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_STARTED);
        CHECK(dbreg_commit_cold("default", "a.test.", 301, 150, dgc, NULL) == 0);
        CHECK(ea->serial == 150 && ea->digest && ea->digest[0] == 2 && atomic_load(&ea->state) == ZDIR_ST_LOADING);
        CHECK(dbreg_fetch_begin("default", "a.test.") == DBREG_FETCH_BUSY);
        /* (the fetch brings a version of its own: the summary of the version the directory has is applied as it is, another one is told to come whole) */
        CHECK(dbreg_summary_check("default", "a.test.", 301, 150) == DBREG_SUM_NONE);
        CHECK(dbreg_summary_check("default", "a.test.", 301, 151) == DBREG_SUM_DIFFERS && dbreg_summary_check("default", "a.test.", 999, 150) == DBREG_SUM_DIFFERS);
        dbreg_fetch_end("default", "a.test.");
        CHECK(atomic_load(&ea->state) == ZDIR_ST_ABSENT && dbreg_summary_check("default", "a.test.", 301, 150) == DBREG_SUM_NONE);
        CHECK(dbreg_commit_cold("default", "a.test.", 301, 151, dgc, NULL) == 0 && ea->serial == 151 && atomic_load(&ea->state) == ZDIR_ST_ABSENT);
        /* what a batch summary means for a zone that has its data: the same version, another one, or no data to compare */
        CHECK(add_zone("default", "b.test.", 5, 1, 303) != NULL);
        CHECK(dbreg_summary_check("default", "b.test.", 303, 5) == DBREG_SUM_SAME);
        CHECK(dbreg_summary_check("default", "b.test.", 303, 6) == DBREG_SUM_DIFFERS && dbreg_summary_check("default", "b.test.", 999, 5) == DBREG_SUM_DIFFERS);
        CHECK(dbreg_summary_check("default", "nope.test.", 303, 5) == DBREG_SUM_NONE && dbreg_summary_check("nosuchview", "b.test.", 303, 5) == DBREG_SUM_NONE);
        /* the list of zones to read before a query asks: a zone is in it once; taking it out says whether it is still worth a read */
        CHECK(!dbreg_warm_mark("default", "nope.test.") && !dbreg_warm_mark("nosuchview", "a.test."));
        CHECK(dbreg_warm_mark("default", "a.test.") && (ea->flags & ZDIR_F_WARM) && !dbreg_warm_mark("default", "a.test."));
        bool whole = true;
        CHECK(dbreg_warm_take("default", "a.test.", &whole) && !whole && !(ea->flags & ZDIR_F_WARM));       /* (not pinned, no apex: its summary is asked for) */
        ea->flags |= ZDIR_F_PIN;
        CHECK(dbreg_warm_mark("default", "a.test.") && dbreg_warm_take("default", "a.test.", &whole) && whole);  /* pinned, no data: read whole */
        CHECK(!dbreg_warm_take("default", "b.test.", NULL) && !dbreg_warm_take("default", "nope.test.", NULL));     /* (b.test has its data; nope is not a zone) */
        CHECK(dbreg_warm_mark("default", "a.test."));
        ea->flags |= ZDIR_F_DELETED;
        CHECK(!dbreg_warm_take("default", "a.test.", NULL) && !dbreg_warm_mark("default", "a.test."));
        ea->flags &= (uint16_t)~(ZDIR_F_DELETED | ZDIR_F_PIN);
        /* D1a step 7: a zone of the hot list is read whole when it has no data and a version; the list is left in any case */
        CHECK(!dbreg_warm_take_hot("default", "nope.test.") && !dbreg_warm_take_hot("nosuchview", "a.test."));
        CHECK(dbreg_warm_mark("default", "a.test.") && dbreg_warm_take_hot("default", "a.test.") && !(ea->flags & ZDIR_F_WARM));
        CHECK(!dbreg_warm_take_hot("default", "b.test."));                    /* (it has its data) */
        ea->shadowed = true;
        CHECK(!dbreg_warm_take_hot("default", "a.test."));                    /* hidden by a zone of karidns.conf */
        ea->shadowed = false;
        atomic_store(&ea->state, ZDIR_ST_ERROR);
        CHECK(!dbreg_warm_take_hot("default", "a.test."));                    /* no usable version */
        atomic_store(&ea->state, ZDIR_ST_LOADING);
        CHECK(!dbreg_warm_take_hot("default", "a.test."));                    /* on its way already */
        atomic_store(&ea->state, ZDIR_ST_ABSENT);
        ea->flags |= ZDIR_F_DELETED;
        CHECK(!dbreg_warm_take_hot("default", "a.test."));
        ea->flags &= (uint16_t)~ZDIR_F_DELETED;
        CHECK(dbreg_warm_take_hot("default", "a.test."));
        /* the scan for the hot list: the highest frequency first, the queries of a zone in memory folded in, a slice at a time */
        {
            struct hot_got got;
            memset(&got, 0, sizeof(got));
            zone_db_entry_t *eb = dbreg_lookup_entry("default", "b.test.");
            CHECK(eb != NULL);
            atomic_store(&ea->freq, 50);
            if (eb) atomic_store(&eb->ctr[ZCTR_QUERIES], (uint32_t)(5));
            dbreg_hot_t *h = dbreg_hot_begin(8);
            CHECK(h != NULL && dbreg_hot_step(h));                             /* (a registry of a few zones: one slice) */
            CHECK(dbreg_hot_emit(h, hot_collect, &got) == 2 && got.n == 2);
            CHECK(strcmp(got.zone[0], "a.test.") == 0 && strcmp(got.zone[1], "b.test.") == 0 && strcmp(got.view[0], "default") == 0);
            CHECK(atomic_load(&ea->freq) == 50);                               /* (a zone out of memory keeps its count) */
            h = dbreg_hot_begin(1);                                            /* only the hottest */
            memset(&got, 0, sizeof(got));
            CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect, &got) == 1 && strcmp(got.zone[0], "a.test.") == 0);
            CHECK(dbreg_hot_begin(0) == NULL);
            h = dbreg_hot_begin(4);                                            /* a pass that is given up */
            CHECK(h != NULL);
            dbreg_hot_free(h);
            dbreg_hot_free(NULL);
            ea->flags |= ZDIR_F_DELETED;                                       /* a deleted or hidden zone is not on the list */
            h = dbreg_hot_begin(4);
            memset(&got, 0, sizeof(got));
            CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect, &got) == 1 && strcmp(got.zone[0], "b.test.") == 0);
            ea->flags &= (uint16_t)~ZDIR_F_DELETED;
            atomic_store(&ea->freq, 0);
            h = dbreg_hot_begin(4);                                            /* a zone nobody asked for is not on the list */
            memset(&got, 0, sizeof(got));
            CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect, &got) == 1 && strcmp(got.zone[0], "b.test.") == 0);
            {   /* 0.7 review (rcu-log#3): equal counts are ordered by the view, then by the zone (the name is "view\0zone\0"; the zone was not compared) */
                static char na[] = "default\0a.test.\0", nb[] = "default\0b.test.\0", nv[] = "alpha\0z.test.\0";
                struct { uint32_t freq; char *name; } ca = { 5, na }, cb = { 5, nb }, cv = { 5, nv }, ch = { 6, nb };
                CHECK(hot_cand_cmp(&ca, &cb) < 0 && hot_cand_cmp(&cb, &ca) > 0 && hot_cand_cmp(&ca, &ca) == 0);
                CHECK(hot_cand_cmp(&cv, &ca) < 0 && hot_cand_cmp(&ch, &ca) < 0);       /* (the view first; a higher count before both) */
            }
            dbreg_residency_t rs;
            dbreg_residency(&rs);
            CHECK(rs.total >= 2 && rs.resident >= 1 && rs.absent >= 1 && rs.total == rs.resident + rs.absent);
            /* a zone of the hot list that the warm-up read starts with the frequency of its rank: never lowered, and a zone without data keeps its count */
            atomic_store(&ea->freq, 50);
            dbreg_warm_freq("default", "a.test.", 900);                        /* (a.test has no data here: nothing) */
            CHECK(atomic_load(&ea->freq) == 50);
            dbreg_warm_freq("nosuchview", "b.test.", 9);
            dbreg_warm_freq("default", "nope.test.", 9);
            dbreg_warm_freq("default", "b.test.", 60);                         /* (b.test has its data: it is hotter than a.test now) */
            for (int pass = 0; pass < 2; pass++) {
                h = dbreg_hot_begin(1);
                memset(&got, 0, sizeof(got));
                CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect, &got) == 1 && strcmp(got.zone[0], "b.test.") == 0);
                dbreg_warm_freq("default", "b.test.", 3);                      /* (never lowered: b.test is still the hottest) */
            }
            atomic_store(&ea->freq, 0);
        }
        /* the apex a summary brings (D1a step 6): into an element without data and with the same source id, the old block goes with the garbage; a zone
         * that has its data takes none, and the data clears it */
        zdir_apex_t *ap1 = calloc(1, sizeof(*ap1)), *ap2 = calloc(1, sizeof(*ap2)), *ap3 = calloc(1, sizeof(*ap3));
        CHECK(ap1 && ap2 && ap3);
        CHECK(!dbreg_set_apex("default", "a.test.", 999, 151, ap1) && atomic_load(&ea->apex) == NULL);       /* (another source id) */
        CHECK(!dbreg_set_apex("default", "nope.test.", 301, 151, ap1) && !dbreg_set_apex("nosuchview", "a.test.", 301, 151, ap1));
        CHECK(dbreg_set_apex("default", "a.test.", 301, 151, ap1) && atomic_load(&ea->apex) == ap1 && ap1->serial == 151);
        CHECK(dbreg_set_apex("default", "a.test.", 301, 152, ap2) && atomic_load(&ea->apex) == ap2 && ap2->serial == 152);        /* (ap1 is in the garbage now) */
        CHECK(!dbreg_set_apex("default", "a.test.", 301, 153, NULL) && atomic_load(&ea->apex) == NULL);         /* none: the old one goes */
        CHECK(!dbreg_set_apex("default", "b.test.", 303, 5, ap3));                                              /* b.test has its data */
        CHECK(dbreg_set_apex("default", "a.test.", 301, 154, ap3) && atomic_load(&ea->apex) == ap3);        /* (freed with the element: dbreg_reset() below) */
        CHECK(dbreg_warm_mark("default", "a.test.") && !dbreg_warm_take("default", "a.test.", NULL));      /* (it has an apex and is not pinned: nothing to ask for) */
        /* a body that was left out of memory for a zone that has its data (a fetch brought it meanwhile) is not recorded: the caller has the loader send it again */
        CHECK(dbreg_commit_cold("default", "b.test.", 303, 9, dgc, NULL) == DBREG_COLD_RESIDENT && dbreg_find_info("default", "b.test.", &inf, 1) == 1 && inf.serial == 5);
        /* the garbage a loader that sends nothing but summaries makes is bounded: past GARB_ENTS_MAX entries a publication is due, and it drains them */
        CHECK(snapshot_apply_db_delta() >= 0 && dbreg_pending_count() == 0);
        for (int i = 0; i < 1100 && dbreg_pending_count() == 0; i++) {
            zdir_apex_t *ax = calloc(1, sizeof(*ax));
            CHECK(ax && dbreg_set_apex("default", "a.test.", 301, 155 + (uint32_t)i, ax));
        }
        CHECK(dbreg_pending_count() == 1 && dbreg_garbage_due());                   /* nothing queued, only the garbage asks for a publication, and it is due now */
        zone_db_snapshot_t *gs0 = acquire_retained_zone_snapshot();
        CHECK(snapshot_apply_db_delta() == 0 && dbreg_pending_count() == 0 && !dbreg_garbage_due());
        zone_db_snapshot_t *gs1 = acquire_retained_zone_snapshot();
        CHECK(gs1 != gs0);
        release_zone_snapshot(gs0);
        release_zone_snapshot(gs1);
    }

    /* the lookup for a query: NULL and the element for a zone that has no data (the worker parks), the entry when it has */
    zdir_elem_t *pel = (zdir_elem_t *)0x1;
    CHECK(find_zone_for_query_ex(v, "www.a.test.", 1, &pel) == NULL && pel == ea);
    CHECK(find_zone_for_query(v, "www.a.test.", 1) == NULL);
    CHECK(find_zone_for_query_ex(v, "www.fs.test.", 1, &pel) == zdir_entry(ef) && pel == ef);
    CHECK(find_zone_for_query_ex(v, "other.invalid.", 1, &pel) == NULL && pel == NULL);
    CHECK(find_zone_for_query_ex(v, "www.a.test.", 1, NULL) == NULL);
    /* DS (RFC 4035 3.1.4.1): the query for the DS of a child apex is answered from the parent; when the parent has no data the parent is the zone to wait for */
    zone_db_entry_t *child = add_zone("default", "c.a.test.", 3, 1, 302);
    CHECK(child && snapshot_apply_db_delta() >= 1);
    release_zone_snapshot(s);
    s = acquire_retained_zone_snapshot();
    v = snapshot_find_view(s, "default");
    CHECK(find_zone_for_query_ex(v, "c.a.test.", 43, &pel) == NULL && pel == ea);
    CHECK(find_zone_for_query_ex(v, "c.a.test.", 1, &pel) == child && pel == zdir_find_exact(v, "c.a.test."));
    atomic_store(&ea->entry, a);                                   /* the data is back */
    CHECK(find_zone_for_query_ex(v, "c.a.test.", 43, &pel) == a && pel == ea);
    CHECK(find_zone_for_query_ex(v, "www.a.test.", 1, &pel) == a && pel == ea);
    release_zone_snapshot(s);
    dbreg_reset();
}

/* D1a step 7: the scan for the hot list over more zones than the list holds, whatever the order of the registry: the n_max with the highest counts, hottest first
 * (the min-heap replaces its lowest), a zone without a count is left out, and a pass that is given up frees what it holds */
static void test_hot_scan_order(void) {
    printf("[TEST] zone directory: the hot list keeps the zones asked for most, hottest first...\n");
    write_zone_file("hs.zone", "hs.test.", "192.0.2.1");
    char conf[1024];
    snprintf(conf, sizeof(conf), "%s/hs.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n  zone \"hs.test\" { type master; file \"%s\"; }; };\n", conf);
    rebuild(cfg);
    for (int i = 0; i < 40; i++) {
        char zname[32];
        snprintf(zname, sizeof(zname), "h%02d.test.", i);
        zone_db_entry_t *ez = add_zone("default", zname, 5, 1, 500 + i);
        CHECK(ez != NULL);
        if (ez && i != 7) atomic_store(&ez->ctr[ZCTR_QUERIES], (uint32_t)((uint64_t)(i + 1)));          /* (h07 is asked for by nobody) */
    }
    struct hot_got got;
    for (uint32_t n_max = 1; n_max <= 8; n_max += 7) {
        memset(&got, 0, sizeof(got));
        dbreg_hot_t *h = dbreg_hot_begin(n_max);
        CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect, &got) == n_max && (uint32_t)got.n == n_max);
        for (uint32_t i = 0; i < n_max; i++) {
            char want[32];
            snprintf(want, sizeof(want), "h%02u.test.", 39 - i);
            CHECK(strcmp(got.zone[i], want) == 0 && strcmp(got.view[i], "default") == 0);
        }
    }
    memset(&got, 0, sizeof(got));
    dbreg_hot_t *h = dbreg_hot_begin(100);                                 /* more room than zones: every zone with a count, 39 of 40 */
    CHECK(h && dbreg_hot_step(h));
    struct hot_all all;
    memset(&all, 0, sizeof(all));
    CHECK(dbreg_hot_emit(h, hot_collect_all, &all) == 39 && all.n == 39);
    for (int i = 0; i < all.n; i++) CHECK(strcmp(all.zone[i], "h07.test.") != 0);
    h = dbreg_hot_begin(8);                                               /* a pass given up half way holds candidates: freed */
    CHECK(h != NULL);
    dbreg_hot_free(h);
    dbreg_reset();
}

/* D1a step 7 review: a zone whose view and zone names together are longer than 158 bytes (a pool slot of HOT_NAME_SLOT = 160 holds both and the two NULs) is not on
 * the hot list, and the log says so once.  The boundary: "default" + a zone name of 151 bytes is 158 and stays, 152 does not. */
struct hot_lens { int n, len[8]; };
static void hot_collect_len(void *ud, const char *view, const char *zone) {
    struct hot_lens *g = ud;
    (void)view;
    if (g->n < 8) g->len[g->n++] = (int)strlen(zone);
}
static void long_name(char *buf, size_t total) {      /* a canonical name of TOTAL bytes (the final dot counts): labels of 40 bytes */
    size_t pos = 0;
    while (pos < total) {
        size_t l = total - pos - 1 > 40 ? 40 : total - pos - 1;
        memset(buf + pos, 'x', l);
        buf[pos + l] = '.';
        pos += l + 1;
    }
    buf[total] = '\0';
}
static void test_hot_scan_long_names(void) {
    printf("[TEST] zone directory: the hot list leaves out a zone whose view and zone names together do not fit a slot (158 bytes), and says so once...\n");
    write_zone_file("hl.zone", "hl.test.", "192.0.2.1");
    char conf[1024];
    snprintf(conf, sizeof(conf), "%s/hl.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; };\n  zone \"hl.test\" { type master; file \"%s\"; }; };\n", conf);
    rebuild(cfg);
    char n151[256], n152[256], n240[256];
    long_name(n151, 151);
    long_name(n152, 152);
    long_name(n240, 240);
    const char *names[] = { "short.test.", n151, n152, n240 };
    for (int i = 0; i < 4; i++) {
        zone_db_entry_t *ez = add_zone("default", names[i], 5, 1, 700 + i);
        CHECK(ez != NULL);
        if (ez) atomic_store(&ez->ctr[ZCTR_QUERIES], (uint32_t)((uint64_t)(10 + i)));
    }
    int logged0 = g_hot_log;
    struct hot_lens got;
    memset(&got, 0, sizeof(got));
    dbreg_hot_t *h = dbreg_hot_begin(8);
    CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect_len, &got) == 2 && got.n == 2);
    CHECK(got.n == 2 && got.len[0] == 151 && got.len[1] == 11);            /* (the hottest first: n151 was asked for 11 times, short.test. 10) */
    CHECK(g_hot_log == logged0 + 1);                                       /* said once for the two zones left out */
    memset(&got, 0, sizeof(got));
    h = dbreg_hot_begin(8);
    CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect_len, &got) == 2 && got.n == 2);
    CHECK(g_hot_log == logged0 + 1);                                       /* ... and not again at the next pass */
    memset(&got, 0, sizeof(got));
    h = dbreg_hot_begin(1);                                                /* one slot: the hot zones with a long name are left out before the heap sees them, the hottest of the rest stays */
    CHECK(h && dbreg_hot_step(h) && dbreg_hot_emit(h, hot_collect_len, &got) == 1 && got.n == 1 && got.len[0] == 151);
    dbreg_reset();
}

/* D1a review 6C: a walk over the registry in steps (dbreg_walk()) does not skip a zone that is there all along, when a zone leaves its chain or the tables are
 * rehashed between two steps (the position is an ordinal in a chain; the cursor remembers the generations of the registry and goes back). */
typedef struct { size_t n, taken, stop_after; char name[512][24]; uint32_t hash[512]; } walk_t;
static bool walk_cb(void *ud, const char *view, const dbreg_zone_t *z) {
    walk_t *w = ud;
    (void)view;
    if (w->taken >= w->stop_after) return false;               /* refuse this zone: the next step starts at it */
    w->taken++;
    if (w->n < 512) {
        snprintf(w->name[w->n], sizeof(w->name[0]), "%s", z->name);
        w->hash[w->n++] = z->hash;
    }
    return true;
}
static bool walk_seen(const walk_t *w, const char *name) {
    for (size_t i = 0; i < w->n; i++)
        if (strcmp(w->name[i], name) == 0) return true;
    return false;
}
/* D1a review 6D: the first settings a cold zone gets leave nothing to give back, so they make no garbage entry (a start of a million zones would otherwise force a
 * publication a thousand times); replacing settings does */
static void test_cold_no_garbage(void) {
    printf("[TEST] registry: a cold commit with settings for a new zone makes no garbage entry...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    zone_ext_shared_t *s1 = mk_shared("p", "allow-transfer { 192.0.2.1; };"), *s2 = mk_shared("q", "allow-transfer { 192.0.2.2; };");
    CHECK(s1 && s2);
    uint8_t dg[32] = { 1 };
    const uint64_t f0 = dbreg_garbage_forced();
    char nm[24];
    for (int i = 0; i < 1200; i++) {
        snprintf(nm, sizeof(nm), "cg%04d.test.", i);
        CHECK(dbreg_commit_cold("default", nm, 9000 + i, 1, dg, s1) == 0);
    }
    CHECK(dbreg_garbage_forced() == f0 && !dbreg_garbage_due());
    for (int i = 0; i < 1200; i++) {                           /* other settings: the old ones are given back through the garbage, and that is counted */
        snprintf(nm, sizeof(nm), "cg%04d.test.", i);
        CHECK(dbreg_commit_cold("default", nm, 9000 + i, 1, dg, s2) == 0);
    }
    CHECK(dbreg_garbage_forced() == f0 + 1 && dbreg_garbage_due());
    CHECK(snapshot_apply_db_delta() >= 0 && !dbreg_garbage_due());
    zone_ext_shared_unref(s1);
    zone_ext_shared_unref(s2);
    dbreg_reset();
}

/* the fuzzers' reset: dbreg_reset() moves every element to the garbage, which only a snapshot publication frees; dbreg_reset_drain() frees it without one
 * (fuzz_db_stream resets per input and never publishes: without the drain it kept 1 KB a run, out of memory in 45 minutes) */
static void test_reset_drain(void) {
    printf("[TEST] registry: dbreg_reset_drain() frees the garbage a reset leaves when no snapshot is published...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_ext_shared_t *s1 = mk_shared("p", "allow-transfer { 192.0.2.1; };"), *s2 = mk_shared("q", "allow-transfer { 192.0.2.2; };");
    CHECK(s1 && s2);
    uint8_t dg[32] = { 1 };
    char nm[24];
    for (int i = 0; i < 1200; i++) {
        snprintf(nm, sizeof(nm), "rd%04d.test.", i);
        CHECK(dbreg_commit_cold("default", nm, 12000 + i, 1, dg, s1) == 0);
        CHECK(dbreg_commit_cold("default", nm, 12000 + i, 1, dg, s2) == 0);   /* (the old settings go to the garbage) */
    }
    CHECK(dbreg_garbage_due());
    zone_ext_shared_unref(s1);
    zone_ext_shared_unref(s2);
    dbreg_reset();
    dbreg_reset_drain();
    CHECK(!dbreg_garbage_due());                                              /* nothing is left that would ask for a publication */
    dbreg_reset_drain();                                                      /* (a second drain of an empty list is harmless) */
    CHECK(!dbreg_garbage_due());
}

static void test_walk_robust(void) {
    printf("[TEST] registry walk in steps: a zone that leaves a chain or a rehash between two steps skips no zone...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    char nm[24];
    for (int i = 0; i < 100; i++) {
        snprintf(nm, sizeof(nm), "w%03d.test.", i);
        CHECK(add_zone("default", nm, 1, 1, 7000 + i) != NULL);
    }
    walk_t *all = calloc(1, sizeof(*all));
    dbreg_cursor_t cur;
    memset(&cur, 0, sizeof(cur));
    all->stop_after = 100000;
    CHECK(dbreg_walk(&cur, walk_cb, all) && all->n == 100);
    /* two zones in a row of one chain (100 zones in 128 chains: there are some), in the order of the chain */
    size_t b0 = (size_t)-1;
    for (size_t i = 0; i + 1 < all->n && b0 == (size_t)-1; i++)
        if ((all->hash[i] & 127) == (all->hash[i + 1] & 127)) b0 = i;
    CHECK(b0 != (size_t)-1);
    if (b0 != (size_t)-1) {
        char c0[24], c1[24];
        snprintf(c0, sizeof(c0), "%s", all->name[b0]);
        snprintf(c1, sizeof(c1), "%s", all->name[b0 + 1]);
        const size_t bucket = all->hash[b0] & 127;
        /* a zone leaves the chain after the step that visited it: the next step starts at the zone that follows, not at the one after it */
        walk_t *w = calloc(1, sizeof(*w));
        memset(&cur, 0, sizeof(cur));
        cur.bucket = bucket;                                    /* (a walk that is at the start of this chain) */
        w->stop_after = 1;
        CHECK(!dbreg_walk(&cur, walk_cb, w) && w->n == 1 && strcmp(w->name[0], c0) == 0);
        CHECK(dbreg_delete("default", c0, 7000 + atoi(c0 + 1)) == 1);
        w->taken = 0;
        CHECK(!dbreg_walk(&cur, walk_cb, w) && w->n == 2 && strcmp(w->name[1], c1) == 0);      /* (not the zone of the next chain: the position was an ordinal) */
        /* the tables are rehashed after a step: everything is seen by the end */
        memset(&cur, 0, sizeof(cur));
        memset(w, 0, sizeof(*w));
        cur.bucket = bucket;
        w->stop_after = 1;
        CHECK(!dbreg_walk(&cur, walk_cb, w) && w->n == 1);
        for (int i = 100; i < 230; i++) {                        /* 99 + 130 zones: the tables double (128 -> 256) */
            snprintf(nm, sizeof(nm), "w%03d.test.", i);
            CHECK(add_zone("default", nm, 1, 1, 7000 + i) != NULL);
        }
        w->stop_after = 100000;
        w->taken = 0;
        CHECK(dbreg_walk(&cur, walk_cb, w));
        bool every = true;
        for (int i = 0; i < 230; i++) {
            snprintf(nm, sizeof(nm), "w%03d.test.", i);
            if (i < 100 && strcmp(nm, c0) == 0) continue;        /* (the one that was deleted) */
            if (!walk_seen(w, nm)) every = false;
        }
        CHECK(every);
        free(w);
    }
    free(all);
    dbreg_reset();
}

/* A delta changes the directory in place: the new snapshot lists the same directory, and the index is copied only when it has to grow. */
static void test_dir_delta_in_place(void) {

    printf("[TEST] zone directory: a delta changes the directory in place (no copy of the index unless it grows), tombstones are reused...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    zdir_t *d0 = current_dir("default");
    CHECK(d0 != NULL);
    zone_db_entry_t *ent[400];
    int64_t base_pending = (int64_t)dbreg_pending_count();
    CHECK(base_pending == 0);
    for (int i = 0; i < 8; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "p%d.test.", i);
        ent[i] = add_zone("default", nm, 1, 1, 900 + i);
        CHECK(ent[i] != NULL);
    }
    CHECK(dbreg_pending_count() == 8 && snapshot_apply_db_delta() == 8);
    zone_db_snapshot_t *s1 = acquire_retained_zone_snapshot();
    CHECK(snapshot_find_view(s1, "default")->dir == d0);                             /* the same directory */
    zdir_tab_t *t1 = atomic_load(&d0->tab);
    CHECK(t1 != NULL && zdir_count(snapshot_find_view(s1, "default")) == 8);
    /* one more zone: the snapshot is new, the directory and its table are the ones before */
    ent[8] = add_zone("default", "p8.test.", 1, 1, 908);
    CHECK(ent[8] && snapshot_apply_db_delta() == 1);
    zone_db_snapshot_t *s2 = acquire_retained_zone_snapshot();
    CHECK(s2 != s1 && snapshot_find_view(s2, "default")->dir == d0 && atomic_load(&d0->tab) == t1);
    /* the reader that holds the older snapshot sees the zone too: it is one directory */
    CHECK(find_zone_exact_in_view(snapshot_find_view(s1, "default"), "p8.test.") == ent[8]);
    release_zone_snapshot(s2);
    release_zone_snapshot(s1);
    /* many zones: the index outgrows its table; the elements move to a bigger one (the old table is garbage) */
    for (int i = 9; i < 400; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "p%d.test.", i);
        ent[i] = add_zone("default", nm, 1, 1, 900 + i);
        CHECK(ent[i] != NULL);
    }
    CHECK(snapshot_apply_db_delta() == 391);
    zdir_tab_t *t2 = atomic_load(&d0->tab);
    CHECK(t2 != t1 && t2->cap >= 800 && atomic_load(&d0->live) == 400);
    for (int i = 0; i < 400; i += 37) {
        char nm[64];
        snprintf(nm, sizeof(nm), "www.p%d.test.", i);
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        CHECK(find_zone_in_view(snapshot_find_view(s, "default"), nm) == ent[i]);
        release_zone_snapshot(s);
    }
    /* removals leave tombstones; zones that come back use them, and the table is not rebuilt for it */
    size_t used_full = d0->used;
    for (int i = 0; i < 200; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "p%d.test.", i);
        CHECK(dbreg_delete("default", nm, 900 + i) == 1);
    }
    CHECK(snapshot_apply_db_delta() == 200 && atomic_load(&d0->live) == 200 && d0->used == used_full && atomic_load(&d0->tab) == t2);
    for (int i = 0; i < 100; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "p%d.test.", i);
        ent[i] = add_zone("default", nm, 2, 1, 900 + i);
        CHECK(ent[i] != NULL);
    }
    CHECK(snapshot_apply_db_delta() == 100 && atomic_load(&d0->live) == 300);
    CHECK(d0->used <= used_full + 100 && atomic_load(&d0->tab) == t2);
    /* names that are not (any more) zones are not found, the others are, and the walk sees each once */
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snapshot_find_view(s, "default");
    CHECK(find_zone_exact_in_view(v, "p150.test.") == NULL && find_zone_exact_in_view(v, "p50.test.") == ent[50]);
    CHECK(find_zone_exact_in_view(v, "p250.test.") == ent[250] && iter_count(v, NULL) == 300 && zdir_count(v) == 300);
    release_zone_snapshot(s);
    /* a queue that is applied in one delta: an element deleted while it waits to be added never enters the index */
    zone_db_entry_t *q = add_zone("default", "queued.test.", 1, 1, 7001);
    CHECK(q && dbreg_pending_count() == 1);
    CHECK(dbreg_delete("default", "queued.test.", 7001) == 1 && snapshot_apply_db_delta() >= 0);
    CHECK(!name_in_snapshot("default", "queued.test.") && dbreg_pending_count() == 0);
    gc_snapshot_wait_idle();
    dbreg_reset();
    zone_retire_process(true);
}

/* What a reader got from a lookup stays valid until the snapshot it holds is released, and what was taken out of the directory is freed
 * only when that snapshot, and every older one, is drained (the garbage of a snapshot waits for the older ones). */
static void test_dir_garbage_order(void) {
    printf("[TEST] zone directory: removed zones are freed after the older snapshots are gone...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    zone_db_entry_t *y = add_zone("default", "gcy.test.", 1, 2, 8001);
    CHECK(y && snapshot_apply_db_delta() == 1);
    zone_db_snapshot_t *held = acquire_retained_zone_snapshot();             /* an old snapshot a transfer or a command holds */
    zone_db_entry_t *seen = find_zone_exact_in_view(snapshot_find_view(held, "default"), "gcy.test.");
    CHECK(seen == y);
    zone_db_entry_t *z = add_zone("default", "gcz.test.", 1, 2, 8002);
    CHECK(z && snapshot_apply_db_delta() == 1);                              /* `held` is retired: its cleanup thread waits for the reader */
    CHECK(dbreg_delete("default", "gcy.test.", 8001) == 1);
    CHECK(snapshot_apply_db_delta() == 1);                                   /* the snapshot before this one has the garbage; it is drained at once ... */
    usleep(200000);
    CHECK(gc_freed("gcy.test.") == 0);                                       /* ... but an older one (held) is not: nothing is freed */
    CHECK(find_zone_exact_in_view(snapshot_find_view(held, "default"), "gcy.test.") == NULL);   /* the index no longer lists it */
    CHECK(strcmp(seen->domain, "gcy.test.") == 0 && atomic_load(&seen->serial) == 1);          /* the entry the reader has is intact */
    release_zone_snapshot(held);
    gc_snapshot_wait_idle();
    CHECK(gc_freed("gcy.test.") == 1);                                       /* now it is freed, once */
    CHECK(gc_freed("gcz.test.") == 0);
    /* a zone that is replaced by a new entry: the old entry waits for the readers of the older snapshots as well */
    zone_db_snapshot_t *held2 = acquire_retained_zone_snapshot();
    zone_db_entry_t *z2 = new_entry("default", "gcz.test.");
    msg_t m;
    zone_msg(&m, "gcz.test.", 2, 1);
    char why[128];
    CHECK(install_msgs(z2, "gcz.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
    uint8_t dg[32] = { 2 };
    CHECK(dbreg_commit("default", "gcz.test.", z2, true, 8002, 2, dg, NULL) == 0);
    CHECK(find_zone_exact_in_view(snapshot_find_view(held2, "default"), "gcz.test.") == z2);   /* served at once: the element points to the new entry */
    CHECK(dbreg_pending_count() == 2 && snapshot_apply_db_delta() == 2);                         /* (a removal and an addition, as ever; the delta gives the old entry back) */
    usleep(200000);
    CHECK(gc_freed("gcz.test.") == 0 && strcmp(z->domain, "gcz.test.") == 0);
    release_zone_snapshot(held2);
    gc_snapshot_wait_idle();
    CHECK(gc_freed("gcz.test.") == 1);
    dbreg_reset();
    zone_retire_process(true);
}

/* A hidden DB zone is an element that is not in the index: the zone of karidns.conf is; and a zone shared with another view (in-view) has an element of
 * its own that holds the owner's entry. */
static void test_dir_hidden_and_shared(void) {
    printf("[TEST] zone directory: hidden elements, zones shared with another view...\n");
    write_zone_file("dh.zone", "dh.test.", "192.0.2.3");
    char zf[300];
    snprintf(zf, sizeof(zf), "%s/dh.zone", g_dir);
    zone_db_entry_t *dbz = NULL;
    server_config_t *cfg0 = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg0);
    dbz = add_zone("default", "dh.test.", 5, 1, 9001);
    CHECK(dbz && snapshot_apply_db_delta() == 1);
    server_config_t *cfg1 = load_conf("view \"default\" { match-clients { any; }; zone \"dh.test\" { type master; file \"%s\"; }; };\n", zf);
    rebuild(cfg1);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        zdir_elem_t *e = zdir_find_exact(v, "dh.test.");
        CHECK(e && (e->kind & ZDIR_K_STATIC) && zdir_entry(e) != dbz && zdir_entry(e)->source == ZONE_SRC_CONFIG);   /* the winner is the zone of karidns.conf */
        CHECK(iter_count(v, "dh.test.") == 1 && zdir_count(v) == 1);                                                 /* one element for the name */
        dbreg_info_t info[1];
        CHECK(dbreg_find_info("default", "dh.test.", info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_CONFIG);
        CHECK(dbreg_snapshot_entry(s, "default", "dh.test.") == NULL);
        release_zone_snapshot(s);
    }
    rebuild(cfg0);                                                                       /* the zone { } goes: the hidden element comes back */
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        zdir_elem_t *e = zdir_find_exact(v, "dh.test.");
        CHECK(e && !(e->kind & ZDIR_K_OWNED) && zdir_entry(e) == dbz && !e->shadowed && zdir_count_static(v) == 0);
        CHECK(dbreg_snapshot_entry(s, "default", "dh.test.") == dbz);
        release_zone_snapshot(s);
    }
    /* a zone shared with an earlier view */
    write_zone_file("sh.zone", "sh.test.", "192.0.2.4");
    char sf[300];
    snprintf(sf, sizeof(sf), "%s/sh.zone", g_dir);
    server_config_t *cfg2 = load_conf("view \"a\" { match-clients { 127.0.0.1; }; zone \"sh.test\" { type master; file \"%s\"; }; };\n"
                                      "view \"b\" { match-clients { any; }; zone \"sh.test\" { in-view \"a\"; }; };\n", sf);
    rebuild(cfg2);
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *va = snapshot_find_view(s, "a"), *vb = snapshot_find_view(s, "b");
        zdir_elem_t *ea = zdir_find_exact(va, "sh.test."), *eb = zdir_find_exact(vb, "sh.test.");
        CHECK(ea && eb && ea != eb && zdir_entry(ea) == zdir_entry(eb));                     /* one entry, an element in each view */
        CHECK((ea->kind & ZDIR_K_STATIC) && !(ea->kind & ZDIR_K_SHARED) && (eb->kind & ZDIR_K_SHARED) && !(eb->kind & ZDIR_K_STATIC));
        CHECK(zdir_count(va) == 1 && zdir_count_static(va) == 1 && zdir_count_shared(va) == 0 && zdir_count_owned(va) == 1);
        CHECK(zdir_count(vb) == 1 && zdir_count_static(vb) == 0 && zdir_count_shared(vb) == 1 && zdir_count_owned(vb) == 0);
        CHECK(view_owns_elem(ea) && !view_owns_elem(eb) && view_owns_entry(va, zdir_entry(ea)) && !view_owns_entry(vb, zdir_entry(eb)));
        /* a DB zone in the owner view does not change the shared one */
        release_zone_snapshot(s);
    }
    dbreg_reset();
    zone_retire_process(true);
}

/* A DB zone that the next delta adds while the index already has a zone of the same name is hidden by the delta (dplan_hide_push(); D-PRIO).
 * No way to it is known (a rebuild marks the registry's zones and drops the queue; no catalog member is made over a DB zone, D17-1): the state is
 * made by hand, as a bug would make it: the hidden element is shown again and queued after the rebuild that put the zone of karidns.conf in. */
static bool cb_unhide(void *ud, const char *view, const dbreg_zone_t *z) {
    (void)view;
    if (strcmp(z->name, (const char *)ud) == 0) {
        dbreg_zone_t *w = (dbreg_zone_t *)(uintptr_t)z;
        w->shadowed = false;
        w->shadow_by = DBREG_SH_NONE;
    }
    return true;
}

static void test_dir_hide_on_delta(void) {
    printf("[TEST] zone directory: the delta hides a DB zone behind the zone of karidns.conf that is in the index...\n");
    write_zone_file("hq.zone", "hq.test.", "192.0.2.5");
    char zf[300];
    snprintf(zf, sizeof(zf), "%s/hq.zone", g_dir);
    server_config_t *cfg0 = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg0);
    zone_db_entry_t *dbz = add_zone("default", "hq.test.", 5, 1, 9101);
    CHECK(dbz && snapshot_apply_db_delta() == 1);
    server_config_t *cfg1 = load_conf("view \"default\" { match-clients { any; }; zone \"hq.test\" { type master; file \"%s\"; }; };\n", zf);
    rebuild(cfg1);
    dbreg_info_t info[1];
    CHECK(dbreg_find_info("default", "hq.test.", info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_CONFIG);
    {
        dbreg_cursor_t cur;
        memset(&cur, 0, sizeof(cur));
        bool done = false;
        for (int round = 0; round < 10 && !done; round++) done = dbreg_walk(&cur, cb_unhide, (void *)"hq.test.");
        CHECK(done);
    }
    CHECK(dbreg_find_info("default", "hq.test.", info, 1) == 1 && !info[0].shadowed);
    CHECK(dbreg_test_queue_elem("default", "hq.test.") && dbreg_pending_count() == 1);
    int hid0 = g_hide_log;
    snapshot_apply_db_delta();
    CHECK(dbreg_pending_count() == 0 && g_hide_log == hid0 + 1);                    /* the delta hid it (its warning) */
    CHECK(dbreg_find_info("default", "hq.test.", info, 1) == 1 && info[0].shadowed && info[0].shadow_by == DBREG_SH_CONFIG);   /* hidden again, by the zone of karidns.conf */
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        view_snapshot_t *v = snapshot_find_view(s, "default");
        zdir_elem_t *e = zdir_find_exact(v, "hq.test.");
        CHECK(e && (e->kind & ZDIR_K_STATIC) && zdir_entry(e) != dbz && zdir_entry(e)->source == ZONE_SRC_CONFIG);   /* the zone of karidns.conf still answers */
        CHECK(iter_count(v, "hq.test.") == 1 && zdir_count(v) == 1);
        CHECK(dbreg_snapshot_entry(s, "default", "hq.test.") == NULL);
        release_zone_snapshot(s);
    }
    rebuild(cfg0);                                                                       /* the zone { } goes: the DB zone comes back */
    {
        zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
        CHECK(dbreg_snapshot_entry(s, "default", "hq.test.") == dbz);
        release_zone_snapshot(s);
    }
    dbreg_reset();
    zone_retire_process(true);
}
/* The replaced entry of an element in the index (a DB zone that becomes another kind of zone): the tick list follows it. */
static void test_dir_replaced_entry_ticks(void) {
    printf("[TEST] zone directory: an element whose entry is replaced (the tick list is rebuilt)...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    zone_db_entry_t *p = add_zone("default", "rk.test.", 1, 1, 9101);
    CHECK(p && snapshot_apply_db_delta() == 1);
    bool in_tick = true;
    CHECK(tick_list("default", p, &in_tick) == 0 && !in_tick);
    /* the zone becomes a secondary: a new entry replaces the primary's under the same element */
    zone_ext_shared_t *sh = NULL;
    zone_db_entry_t *sec = new_secondary_entry("default", "rk.test.", sh, 1);
    uint8_t dg[32] = { 3 };
    CHECK(dbreg_commit("default", "rk.test.", sec, true, 9101, 0, dg, NULL) == 0);
    CHECK(snapshot_apply_db_delta() == 2);
    CHECK(tick_list("default", sec, &in_tick) == 1 && in_tick);
    CHECK(name_in_snapshot_is("default", "rk.test.", sec));
    CHECK(dbreg_delete("default", "rk.test.", 9101) == 1 && snapshot_apply_db_delta() == 1);
    CHECK(tick_list("default", sec, &in_tick) == 0 && !in_tick);
    gc_snapshot_wait_idle();
    dbreg_reset();
    zone_retire_process(true);
}

/* Design 3.1: what the directory costs per zone (the entries and images are not in it).  The target is 130-160 bytes; the elements carry the
 * 32-byte digest today (it will go to the resident zones only), the index is a table of 8-byte slots at a load of at most one half. */
/* dns_snapshot_rcu.c, KARIDNS_UNIT_TEST: the hook between two slices of the count walk, and a stand-in for a rehash */
extern void (*g_count_walk_between)(void);
void dbreg_test_bump_grow_gen(void);
static int g_between_calls;
static void bump_between(void) {
    g_between_calls++;
    dbreg_test_bump_grow_gen();
}

static void test_dir_bytes_per_zone(void) {
    printf("[TEST] zone directory: bytes per zone (registry element + hash table + index table)...\n");
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    enum { N = 20000 };
    uint8_t dg[32] = { 7 };
    for (int i = 0; i < N; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "z%d.test.", 100000 + i);
        zone_db_entry_t *e = new_entry("default", nm);
        CHECK(e && dbreg_commit("default", nm, e, true, 20000 + i, 1, dg, NULL) == 0);
    }
    CHECK(snapshot_apply_db_delta() == N);
    size_t nel, rb, ib;
    dbreg_dir_bytes(&nel, &rb, &ib);
    CHECK(nel == N && rb > 0 && ib > 0);
    double per = (double)(rb + ib) / (double)nel;
    printf("  -> %zu zones: sizeof(element) = %zu, %.1f bytes per zone requested (registry %.1f + index %.1f)\n", nel, sizeof(zdir_elem_t), per,
           (double)rb / (double)nel, (double)ib / (double)nel);
    CHECK(per >= 100.0 && per <= 190.0);
    /* 0.6.2: the counts of karictl dbstatus are walked in slices of 4096 (the lock is let go in between): 20000 zones are several slices */
    size_t tot = 0, rej = 0, shc = 0, shk = 0;
    dbreg_counts2(&tot, &rej, &shc, &shk);
    CHECK(tot == N && rej == 0 && shc == 0 && shk == 0);
    dbreg_residency_t rs;
    dbreg_residency(&rs);
    CHECK(rs.total == N && rs.resident == N && rs.absent == 0);
    CHECK(dbreg_count_updated() == 0);
    /* a rehash between two slices starts the counts again; after three of those the rest is counted in one hold, and the counts are still whole */
    g_between_calls = 0;
    g_count_walk_between = bump_between;
    dbreg_counts2(&tot, &rej, &shc, &shk);
    CHECK(tot == N);
    CHECK(g_between_calls == 4);
    dbreg_residency(&rs);
    CHECK(rs.total == N && rs.resident == N);
    /* the other walkers start again too (their reset functions): the same results as without the restarts */
    size_t nel2, rb2, ib2;
    dbreg_dir_bytes(&nel2, &rb2, &ib2);
    CHECK(nel2 == nel && rb2 == rb);
    CHECK(dbreg_count_updated() == 0);
    g_count_walk_between = NULL;
    gc_snapshot_wait_idle();
    dbreg_reset();
    zone_retire_process(true);
}

/* Design 8.1: the bytes a published version holds are recorded when it is frozen and counted while it is resident; a replaced one is
 * "retired" until the retire stack frees it; an IXFR difference counts while the history has it; an entry that goes takes its bytes. */
static void test_zone_bytes(void) {
    printf("[TEST] zone memory accounting: resident, retired, IXFR differences, entries that go...\n");
    zone_bytes_t db0, ot0, db, ot;
    gc_snapshot_wait_idle();                                   /* what the earlier tests left is gone */
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &db0);
    zone_bytes_get(ZBYTES_OTHER, &ot0);
    write_zone_file("zb.zone", "zb.test.", "192.0.2.7");
    char zf[300];
    snprintf(zf, sizeof(zf), "%s/zb.zone", g_dir);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; zone \"zb.test\" { type master; file \"%s\"; }; };\n", zf);
    rebuild(cfg);
    zone_bytes_get(ZBYTES_OTHER, &ot);
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zone_db_entry_t *fz = find_zone_exact_in_view(snapshot_find_view(s, "default"), "zb.test.");
    release_zone_snapshot(s);
    zone_version_t *fv = fz ? atomic_load(&fz->rcu.active) : NULL;
    CHECK(fv && fv->heap && fv->counted && fv->bytes >= sizeof(zone_version_t) + fv->image->total_size);
    CHECK(fv && ot.resident >= ot0.resident + fv->bytes);                               /* a zone { } block counts as "other" */
    zone_bytes_get(ZBYTES_DB, &db);
    CHECK(db.resident == db0.resident && db.retired == db0.retired);

    /* a DB zone: its first version */
    zone_db_entry_t *z = add_zone("default", "zb2.test.", 1, 3, 9201);
    CHECK(z != NULL && snapshot_apply_db_delta() == 1);
    zone_version_t *v1 = atomic_load(&z->rcu.active);
    size_t b1 = v1->bytes;
    CHECK(v1->counted && b1 > sizeof(zone_version_t) + v1->image->total_size - 1);
    const uint64_t fx = atomic_load(&z->fixed_charged);                                 /* 0.7 B1: what the entry itself costs, counted with the first version */
    CHECK(fx >= sizeof(zone_db_entry_t) && fx == zone_entry_fixed_now(z));
    zone_bytes_get(ZBYTES_DB, &db);
    CHECK(db.resident == db0.resident + b1 + fx && db.retired == db0.retired);          /* (no IXFR difference for the first load) */
    /* a new version: the old one is retired until it is freed */
    zone_db_entry_t *z_again = add_zone("default", "zb2.test.", 2, 6, 9201);
    CHECK(z_again == z);
    zone_version_t *v2 = atomic_load(&z->rcu.active);
    CHECK(v2 != v1 && v2->bytes > b1);
    ixfr_txn_t *txn = z->ixfr_history.count > 0 ? z->ixfr_history.entries[(z->ixfr_history.head + z->ixfr_history.cap - 1) % z->ixfr_history.cap] : NULL;
    CHECK(txn && txn->acct == 1 + ZBYTES_DB && txn->bytes >= sizeof(*txn) && txn->old_serial == 1 && txn->new_serial == 2);
    zone_bytes_get(ZBYTES_DB, &db);
    CHECK(txn && db.resident == db0.resident + v2->bytes + txn->bytes + fx);            /* (the entry is counted once, not with every version) */
    CHECK(db.retired == db0.retired);                                                   /* (v1 is the zone's prev now, not on the retire stack) */
    CHECK(db.previous == db0.previous + b1 && zone_xr(z)->prev == v1);
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &db);
    CHECK(db.retired == db0.retired && db.resident == db0.resident + v2->bytes + txn->bytes + fx);
    /* the zone leaves: its versions and its history go with the entry */
    CHECK(dbreg_delete("default", "zb2.test.", 9201) == 1 && snapshot_apply_db_delta() == 1);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &db);
    CHECK(db.resident == db0.resident && db.retired == db0.retired && db.previous == db0.previous);   /* (the entry's prev went with it) */
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_OTHER, &ot);
    CHECK(ot.resident <= ot0.resident + 1 && ot.retired == ot0.retired);                 /* the file zone left with its snapshot */
}

/* ---- D1a step 8: a zone that only a background fetch brought (BGLOAD) stays while there is room and is the first to go under pressure ---- */
static void test_bgload_cache(void) {
    printf("[TEST] cache manager: a zone that only a background fetch brought stays while there is room and goes first under memory pressure...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    const char *names[3] = { "bg0.test.", "bg1.test.", "bg2.test." };
    zone_db_entry_t *z[3];
    for (int i = 0; i < 3; i++) {
        z[i] = add_zone("default", names[i], 1, 100, 9400 + i);
        CHECK(z[i] != NULL && snapshot_apply_db_delta() == 1);
    }
    dbreg_bg_loaded("default", "bg1.test.");                                     /* (bg0 and bg2: as any zone a query loaded) */
    usleep(200 * 1000);                                                           /* (a zone is not taken out within 100 ms of its load) */
    zone_bytes_t d;
    zone_bytes_get(ZBYTES_DB, &d);
    uint64_t used = d.resident + d.retired + d.previous;
    dbreg_cache_set_limit(used * 2);                                              /* room: nothing to do, the marked zone stays */
    CHECK(dbreg_cache_round() == 0 && dbreg_lookup_entry("default", "bg1.test.") == z[1]);
    dbreg_cache_set_limit(used * 100 / 96);                                       /* above the high-water mark, less than one zone to free */
    CHECK(dbreg_cache_round() == 1);
    CHECK(dbreg_lookup_entry("default", "bg1.test.") == NULL && dbreg_lookup_entry("default", "bg0.test.") == z[0] &&
          dbreg_lookup_entry("default", "bg2.test.") == z[2]);                   /* the marked one went first, only it */
    dbreg_cache_set_limit(0);
    zone_retire_process(true);
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

/* The control thread's tick list follows the kind of a zone (a secondary, a catalog member), not a flag of its element.  BGLOAD had the bit of the old TICK flag
 * (0x4000): the cache manager's scan drops BGLOAD of a zone that queries ask for, so a DB secondary that was asked for lost its TICK and left the list at the next full
 * rebuild (no refresh, retry, EXPIRE or NOTIFY handling any more); a primary marked BGLOAD read as TICK and entered the list. */
static void test_tick_kind_not_flag(void) {
    printf("[TEST] tick list: a queried DB secondary stays in it after the cache manager's scan and a full rebuild; a BGLOAD primary does not enter it...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_db_entry_t *sec = new_secondary_entry("default", "tk-sec.test.", NULL, 1);
    uint8_t dg[32] = { 5 };
    bool shd = false;
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "tk-sec.test.", 1, 1);                                    /* (data: the secondary's bytes keep the manager over its limit) */
        CHECK(install_msgs(sec, "tk-sec.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
    }
    CHECK(dbreg_commit("default", "tk-sec.test.", sec, true, 9601, 1, dg, &shd) == 0 && !shd);
    CHECK(snapshot_apply_db_delta() == 1 && in_snapshot("default", sec));
    bool in_tick = false;
    CHECK(tick_list("default", sec, &in_tick) == 1 && in_tick);
    /* queries ask for the secondary, and the cache manager scans the registry (a limit below anything: only the secondary is there, which is never taken out) */
    atomic_fetch_add_explicit(&sec->ctr[ZCTR_QUERIES], 5, memory_order_relaxed);
    dbreg_cache_set_limit(1);
    for (int r = 0; r < 3; r++) (void)dbreg_cache_round();                   /* (a round goes on from where the last one stopped, to the end of a cycle) */
    dbreg_cache_set_limit(0);
    CHECK(dbreg_lookup_entry("default", "tk-sec.test.") == sec);
    /* a primary that only a background fetch brought, and a primary whose served entry is replaced (the delta rebuilds the tick list from the index) */
    zone_db_entry_t *bg = add_zone("default", "tk-bg.test.", 1, 1, 9602);
    zone_db_entry_t *p1 = add_zone("default", "tk-pri.test.", 1, 1, 9603);
    CHECK(bg && p1 && snapshot_apply_db_delta() == 2 && in_snapshot("default", bg) && in_snapshot("default", p1));
    dbreg_bg_loaded("default", "tk-bg.test.");
    CHECK((dbreg_test_flags("default", "tk-bg.test.") & ZDIR_F_BGLOAD) != 0);
    zone_db_entry_t *p2 = new_entry("default", "tk-pri.test.");
    {
        msg_t m;
        char why[128];
        zone_msg(&m, "tk-pri.test.", 2, 1);
        CHECK(install_msgs(p2, "tk-pri.test.", 4, &m, 1, why, sizeof(why), NULL) == 0);
        CHECK(dbreg_commit("default", "tk-pri.test.", p2, true, 9603, 2, dg, &shd) == 0);
    }
    CHECK(snapshot_apply_db_delta() >= 1 && in_snapshot("default", p2));
    int n = tick_list("default", sec, &in_tick);
    if (!(n == 1 && in_tick)) printf("  after the full rebuild the tick list has %d element(s), the queried secondary %s\n", n, in_tick ? "among them" : "missing");
    CHECK(n == 1 && in_tick);
    n = tick_list("default", bg, &in_tick);
    if (in_tick) printf("  the BGLOAD primary is in the tick list (%d element(s))\n", n);
    CHECK(!in_tick);
    /* a SIGHUP rebuild of the view (zdir_tick_init()) makes the same list */
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    CHECK(tick_list("default", sec, &in_tick) == 1 && in_tick);
    CHECK(tick_list("default", bg, &in_tick) == 1 && !in_tick);
    /* a primary taken out of memory becomes a secondary in the database meanwhile: its element stays in the index and gets the secondary's entry (no replacement, no
     * addition), and the next delta still puts it in the tick list */
    zone_db_entry_t *ev = add_zone("default", "tk-ev.test.", 1, 1, 9604);
    CHECK(ev && snapshot_apply_db_delta() == 1 && in_snapshot("default", ev));
    zone_prev_expire(time(NULL) + 1000000);
    zone_retire_process(true);
    CHECK(dbreg_test_evict("default", "tk-ev.test."));
    CHECK(snapshot_apply_db_delta() >= 0);
    zone_db_entry_t *es = new_secondary_entry("default", "tk-ev.test.", NULL, 1);
    CHECK(dbreg_commit("default", "tk-ev.test.", es, true, 9604, 0, dg, &shd) == 0 && !shd);
    CHECK(snapshot_apply_db_delta() >= 0 && name_in_snapshot_is("default", "tk-ev.test.", es));
    n = tick_list("default", es, &in_tick);
    if (!in_tick) printf("  the zone that came back as a secondary is not in the tick list (%d element(s))\n", n);
    CHECK(n == 2 && in_tick);
    CHECK(dbreg_pending_count() == 0);                                            /* (the mark of the delta is given back) */
    gc_snapshot_wait_idle();
    dbreg_reset();
    zone_retire_process(true);
}

/* ---- 0.7 signer-wait without the store (ZONE_HOLD): a zone held for the signer stays in memory under memory-limit (c), its hold lives across a loader's restart until the
 * loader's first batch says it again (d); a zone that is out of memory is marked, and the fetch that reads it says so ---- */
static void test_signer_marks(void) {
    printf("[TEST] signer-wait: ZONE_HOLD keeps the version in memory under memory-limit; the holds of a loader before the last one go unless said again...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    const char *names[3] = { "sg0.test.", "pl1.test.", "pl2.test." };
    zone_db_entry_t *z[3];
    for (int i = 0; i < 3; i++) {
        z[i] = add_zone("default", names[i], 1, 100, 9700 + i);
        CHECK(z[i] != NULL && snapshot_apply_db_delta() == 1);
    }
    usleep(200 * 1000);                                                           /* (a zone is not taken out within 100 ms of its load) */
    /* the claim of the loader is checked: another id, a zone that does not exist */
    CHECK(dbreg_signer_mark("default", "sg0.test.", 1234, true) == 0);
    CHECK(dbreg_signer_mark("default", "none.test.", 9700, true) == 0);
    CHECK(dbreg_signer_mark("nosuchview", "sg0.test.", 9700, true) == 0);
    CHECK(dbreg_signer_mark("default", "sg0.test.", 9700, true) == ZDIR_SIG_MEM);
    uint64_t pz = 9, pb = 9;
    /* memory-limit far below what is in memory: every zone but the held one goes; the held one is counted and does not hold back a fetch (dbreg_cache_over_limit()) */
    dbreg_cache_set_limit(4096);
    for (int r = 0; r < 4; r++) (void)dbreg_cache_round();
    CHECK(dbreg_lookup_entry("default", "sg0.test.") == z[0]);
    CHECK(dbreg_lookup_entry("default", "pl1.test.") == NULL && dbreg_lookup_entry("default", "pl2.test.") == NULL);
    dbreg_signer_pinned(&pz, &pb);
    CHECK(pz == 1 && pb > 4096);
    CHECK(!dbreg_cache_over_limit());
    /* a loader connects: the hold is carried; the end of its first batch keeps it when it was said again, lets it go otherwise */
    CHECK(dbreg_signer_carry(false) == 0);
    const int again = dbreg_signer_mark("default", "sg0.test.", 9700, true);
    CHECK(again == (ZDIR_SIG_MEM | ZDIR_SIG_OLD));
    CHECK(dbreg_signer_carry(true) == 0);
    (void)dbreg_cache_round();
    CHECK(dbreg_lookup_entry("default", "sg0.test.") == z[0]);
    CHECK(dbreg_signer_carry(false) == 0);
    CHECK(dbreg_signer_carry(true) == 1);                                         /* (not said again: let go) */
    for (int r = 0; r < 4; r++) (void)dbreg_cache_round();
    CHECK(dbreg_lookup_entry("default", "sg0.test.") == NULL);                    /* (no longer held: memory-limit takes it out) */
    dbreg_signer_pinned(&pz, &pb);
    CHECK(pz == 0 && pb == 0);
    /* out of memory: a hold marks it, and the fetch that installs its body takes the mark once */
    CHECK(dbreg_signer_mark("default", "pl1.test.", 9701, true) == ZDIR_SIG_UNSIGNED);
    CHECK(dbreg_signer_unsigned_take("default", "pl1.test.") && !dbreg_signer_unsigned_take("default", "pl1.test."));
    CHECK(!dbreg_signer_unsigned_take("default", "none.test."));
    CHECK(dbreg_signer_mark("default", "pl2.test.", 9702, true) == ZDIR_SIG_UNSIGNED);
    CHECK(dbreg_signer_mark("default", "pl2.test.", 9702, false) == 0);           /* (a release clears the mark) */
    CHECK(!dbreg_signer_unsigned_take("default", "pl2.test."));
    dbreg_cache_set_limit(0);
    zone_retire_process(true);
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

/* ---- 0.7 B2 W8: room on demand: dbreg_cache_make_room() ---- */
static uint32_t room_mono32(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}
static zdir_elem_t *room_elem(const char *zone) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zdir_elem_t *el = zdir_find_exact(snapshot_find_view(s, "default"), zone);
    release_zone_snapshot(s);
    return el;
}
/* the zone has been in memory `ms` milliseconds (what the minimum residency and the floor of the room on demand look at) */
static void room_age(const char *zone, uint32_t ms) {
    zdir_elem_t *el = room_elem(zone);
    CHECK(el != NULL);
    if (el) el->t_load = room_mono32() - ms;
}
static bool room_resident(const char *zone) { return dbreg_lookup_entry("default", zone) != NULL; }
static uint64_t room_resident_bytes(void) {
    zone_bytes_t zb;
    zone_bytes_get(ZBYTES_DB, &zb);
    return zb.resident;
}
/* n zones of equal size, all old (500 ms); the registry starts empty */
static void room_setup(int n, const char *names[], int nrr) {
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    for (int i = 0; i < n; i++) {
        CHECK(add_zone("default", names[i], 1, nrr, 9600 + i) != NULL && snapshot_apply_db_delta() == 1);
        room_age(names[i], 500);
    }
}
static void room_teardown(void) {
    dbreg_cache_set_limit(0);
    zone_retire_process(true);
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

static void test_room_on_demand(void) {
    printf("[TEST] room on demand: the coldest first, only as much as is needed, the minimum residency relaxed only for zones that served their queries...\n");
    dbreg_cache_stats_t s0, s1;
    uint32_t rel = 0;

    /* no limit: nothing to take */
    CHECK(dbreg_cache_make_room(1, &rel) == 0 && rel == 0);

    /* S1: eight zones.  r0, r1 are hot (frequency), r2 is pinned, r3 was changed by an UPDATE, r4 came in just now and has served nobody, r5 came in 50 ms ago and has served
     * queries, r6 and r7 are old and cold.  The limit puts the zones 12% over the limit: over the hard line (10%) by a little. */
    {
        const char *nm[8] = { "r0.test.", "r1.test.", "r2.test.", "r3.test.", "r4.test.", "r5.test.", "r6.test.", "r7.test." };
        room_setup(8, nm, 20);
        dbreg_warm_freq("default", "r0.test.", 100000);
        dbreg_warm_freq("default", "r1.test.", 100000);
        room_elem("r2.test.")->flags |= ZDIR_F_PIN;
        atomic_store(&dbreg_lookup_entry("default", "r3.test.")->updated, true);
        room_age("r4.test.", 0);                                                  /* (unserved: protected for its minimum residency) */
        room_age("r5.test.", 50);
        atomic_store(&dbreg_lookup_entry("default", "r5.test.")->ctr[ZCTR_QUERIES], 3);
        const uint64_t R = room_resident_bytes();
        dbreg_cache_set_limit(R * 100 / 112);
        CHECK(dbreg_cache_over_limit());
        dbreg_cache_stats(&s0);
        uint32_t n = dbreg_cache_make_room(1, &rel);
        dbreg_cache_stats(&s1);
        CHECK(n >= 1 && n <= 2 && rel == 0);                                       /* (a zone or two, none of them young) */
        CHECK(!dbreg_cache_over_limit());                                          /* (there is room for the zone that waits) */
        CHECK(s1.room_evictions == s0.room_evictions + n && s1.room_relaxed == s0.room_relaxed && s1.evictions == s0.evictions + n);
        CHECK(!room_resident("r6.test.") && (n == 2) == !room_resident("r7.test."));      /* (the old cold ones go, in the order of their priority) */
        CHECK(room_resident("r0.test.") && room_resident("r1.test.") && room_resident("r2.test.") && room_resident("r3.test.") && room_resident("r4.test.") &&
              room_resident("r5.test."));                                          /* (hot, pinned, changed by an UPDATE, young: stay) */

        /* S2: far more is wanted than the old zones that can go: the hot old ones go first (pass one), then the young zone that has served its queries (pass two); the young zone that
         * has served nobody, the pinned zone and the changed zone stay whatever is wanted */
        dbreg_cache_set_limit(room_resident_bytes() / 4);
        CHECK(dbreg_cache_over_limit());
        dbreg_cache_stats(&s0);
        n = dbreg_cache_make_room(1, &rel);
        dbreg_cache_stats(&s1);
        CHECK(n >= 2 && rel == 1 && s1.room_relaxed == s0.room_relaxed + 1 && s1.room_evictions == s0.room_evictions + n);
        CHECK(!room_resident("r0.test.") && !room_resident("r1.test.") && !room_resident("r5.test."));
        CHECK(room_resident("r4.test.") && room_resident("r2.test.") && room_resident("r3.test."));
        /* the unserved young zone is taken after its minimum residency, not before: served but younger than the floor (10 ms) stays, older than it goes (and counts as relaxed) */
        atomic_store(&dbreg_lookup_entry("default", "r4.test.")->ctr[ZCTR_QUERIES], 1);
        room_age("r4.test.", 0);
        CHECK(dbreg_cache_make_room(1, &rel) == 0 && room_resident("r4.test."));
        room_age("r4.test.", 30);
        dbreg_cache_stats(&s0);
        CHECK(dbreg_cache_make_room(1, &rel) == 1 && rel == 1 && !room_resident("r4.test.") && room_resident("r2.test.") && room_resident("r3.test."));
        dbreg_cache_stats(&s1);
        CHECK(s1.room_relaxed == s0.room_relaxed + 1);
        /* a pinned zone and a zone changed by an UPDATE: nothing more can go, however much is wanted (the caller's request waits, then times out) */
        CHECK(dbreg_cache_make_room(8, &rel) == 0 && room_resident("r2.test.") && room_resident("r3.test."));
        /* a zone that was taken out and is being fetched again (LOADING) is not a candidate: it has no data to take out */
        CHECK(!room_resident("r6.test.") && dbreg_fetch_begin("default", "r6.test.") == DBREG_FETCH_STARTED);
        CHECK(dbreg_cache_make_room(8, &rel) == 0 && !room_resident("r6.test."));
        dbreg_fetch_end("default", "r6.test.");
        room_teardown();
    }

    /* S3: as much as is needed and not more.  Thirty zones of one size, all old, the zones are 112% of the limit (over the hard line by 1.8% of the zones' bytes): room for one zone
     * that waits takes two zones; room for three takes four; and with the limit far below the zones the manager's low mark (90% of the limit) is the floor, so a burst of waiting
     * requests cannot empty the cache */
    {
        enum { NZ = 30 };
        static char nmb[NZ][16];
        const char *nm[NZ];
        for (int i = 0; i < NZ; i++) {
            snprintf(nmb[i], sizeof(nmb[i]), "q%d.test.", i);
            nm[i] = nmb[i];
        }
        uint32_t got[2] = { 0, 0 };
        for (int round = 0; round < 2; round++) {
            room_setup(NZ, nm, 5);
            const uint64_t R = room_resident_bytes();
            dbreg_cache_set_limit(R * 100 / 112);
            CHECK(dbreg_cache_over_limit());
            got[round] = dbreg_cache_make_room(round == 0 ? 1 : 3, &rel);
            CHECK(rel == 0 && !dbreg_cache_over_limit());
            room_teardown();
        }
        CHECK(got[0] == 2 && got[1] == 4);
        room_setup(NZ, nm, 5);
        const uint64_t R = room_resident_bytes();
        dbreg_cache_set_limit(R / 2);
        uint32_t n = dbreg_cache_make_room(200, &rel);
        const uint64_t after = room_resident_bytes(), low = (R / 2) / 100 * 90, one = R / NZ;
        CHECK(n >= 16 && n <= 17 && after > 0 && after + one >= low);              /* (the low mark of the manager, less a zone at the most: the room made is capped by it) */
        room_teardown();
    }
    CHECK(zone_bytes_underflows() == 0);
}

/* ---- memory-limit without the store: the zones that cannot leave memory hold more than the limit, and the zone a query waits for is read all the same (dbreg_cache_over_limit() holds its
 * request back, dns_db_ingest.c wq_head_ready()) ---- */
static int install_rr(zone_db_entry_t *e, const char *zone, uint32_t serial, int nrr) {
    static msg_t m;
    char why[128] = "";
    zone_msg(&m, zone, serial, nrr);
    const int rc = install_msgs(e, zone, (uint64_t)nrr + 3, &m, 1, why, sizeof(why), NULL);
    if (rc != 0) printf("  install of %s failed: %s\n", zone, why);
    return rc;
}
/* what the ingest thread and the manager do while a request waits; is the request still held back? */
static bool stay_held_back(const char *what) {
    dbreg_cache_stats_t cs;
    uint32_t rel;
    for (int i = 0; i < 6; i++) {
        (void)dbreg_cache_make_room(1, &rel);
        (void)dbreg_cache_round();
        zone_retire_process(true);
    }
    const bool over = dbreg_cache_over_limit();
    dbreg_cache_stats(&cs);
    printf("  %s: limit %llu, resident %llu, pinned %llu (%llu of secondaries): a request for a zone out of memory is %s\n", what, (unsigned long long)cs.limit, (unsigned long long)cs.resident,
           (unsigned long long)cs.pinned_bytes, (unsigned long long)cs.sec_bytes, over ? "held back" : "made");
    return over;
}
static void test_stay_in_memory(void) {
    printf("[TEST] memory-limit without the store: secondaries, hidden zones, zones of a view that is gone and changed zones with their IXFR differences hold more than the limit...\n");
    const char *pn[3] = { "sp0.test.", "sp1.test.", "sp2.test." };
    dbreg_cache_stats_t cs;
    char zn[32];
    uint8_t dg[32] = { 1 };
    {   /* secondaries: registered, then grown by transfers (no registration follows them) */
        enum { NS = 20 };
        zone_db_entry_t *e[NS];
        room_setup(3, pn, 5);
        const uint64_t R = room_resident_bytes();
        for (int i = 0; i < NS; i++) {
            bool sh = false;
            snprintf(zn, sizeof(zn), "ss%d.test.", i);
            e[i] = new_secondary_entry("default", zn, NULL, 1);
            CHECK(install_rr(e[i], zn, 1, 5) == 0);
            CHECK(dbreg_commit("default", zn, e[i], true, 9800 + i, 1, dg, &sh) == 0);
        }
        CHECK(snapshot_apply_db_delta() == NS);
        dbreg_cache_set_limit(R + R / 3 * 2);
        CHECK(!stay_held_back("20 secondaries, room for 2"));
        dbreg_cache_stats(&cs);
        CHECK(cs.sec_bytes == cs.resident && !room_resident("sp0.test.") && !room_resident("sp1.test.") && !room_resident("sp2.test."));      /* (every primary left, only the secondaries are there) */
        dbreg_cache_set_limit(room_resident_bytes() + R / 3 * 4);                  /* (room for all of them now) */
        CHECK(!stay_held_back("the limit has room for them"));
        for (int i = 0; i < NS; i++) {
            snprintf(zn, sizeof(zn), "ss%d.test.", i);
            CHECK(install_rr(e[i], zn, 2, 100) == 0);
        }
        dbreg_cache_stats(&cs);
        CHECK(cs.sec_bytes == cs.resident && cs.resident > 2 * cs.limit && !dbreg_cache_over_limit());      /* (at once: no walk of the manager) */
        CHECK(!stay_held_back("each grew by a transfer"));
        for (int i = 0; i < NS; i++) {
            snprintf(zn, sizeof(zn), "ss%d.test.", i);
            CHECK(room_resident(zn) && e[i]->ixfr_history.count == 1 && install_rr(e[i], zn, 3, 5) == 0);      /* (small again: the differences hold more than the zone) */
        }
        dbreg_cache_stats(&cs);
        CHECK(cs.sec_bytes == cs.resident);
        CHECK(!stay_held_back("small again, two differences each"));
        for (int i = 0; i < NS; i++) {
            snprintf(zn, sizeof(zn), "ss%d.test.", i);
            CHECK(dbreg_delete("default", zn, 9800 + i) == 1);
        }
        CHECK(snapshot_apply_db_delta() == NS);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        dbreg_cache_stats(&cs);
        CHECK(cs.sec_bytes == 0 && cs.resident == 0);
        room_teardown();
    }
    {   /* primaries that zones of karidns.conf hide, then show again */
        static char nmb[12][16], conf[1200];
        const char *nm[12];
        int n = snprintf(conf, sizeof(conf), "view \"default\" { match-clients { any; };");
        for (int i = 0; i < 12; i++) {
            snprintf(nmb[i], sizeof(nmb[i]), "hh%d.test.", i);
            nm[i] = nmb[i];
            n += snprintf(conf + n, sizeof(conf) - (size_t)n, " zone \"hh%d.test\" { type master; };", i);
        }
        snprintf(conf + n, sizeof(conf) - (size_t)n, " };\n");
        room_setup(12, nm, 5);
        rebuild(load_conf(conf));
        dbreg_cache_set_limit(room_resident_bytes() / 4);
        CHECK(!stay_held_back("12 hidden zones, room for 3"));
        dbreg_cache_stats(&cs);
        CHECK(cs.pinned_bytes == cs.resident && cs.sec_bytes == 0 && room_resident("hh0.test.") && room_resident("hh11.test."));
        rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
        gc_snapshot_wait_idle();
        CHECK(!stay_held_back("shown again"));
        CHECK(room_resident_bytes() < cs.resident / 2);                            /* (they leave memory as any zone) */
        room_teardown();
    }
    {   /* zones of a view that the configuration has no more */
        room_setup(1, pn, 5);
        rebuild(load_conf("view \"default\" { match-clients { 192.0.2.0/24; }; }; view \"v2\" { match-clients { any; }; };\n"));
        for (int i = 0; i < 12; i++) {
            snprintf(zn, sizeof(zn), "gv%d.test.", i);
            CHECK(add_zone("v2", zn, 1, 5, 9840 + i) != NULL);
        }
        CHECK(snapshot_apply_db_delta() == 12);
        rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
        gc_snapshot_wait_idle();
        usleep(200 * 1000);
        dbreg_cache_set_limit(room_resident_bytes() / 4);
        CHECK(!stay_held_back("12 zones of a view that is gone, room for 3"));
        room_teardown();
    }
    {   /* zones that an UPDATE changed: their differences stay with them */
        enum { NU = 8 };
        room_setup(1, pn, 5);
        for (int i = 0; i < NU; i++) {
            snprintf(zn, sizeof(zn), "uu%d.test.", i);
            zone_db_entry_t *e = add_zone("default", zn, 1, 5, 9860 + i);
            CHECK(e != NULL);
            for (uint32_t s = 2; e && s < 8; s++) CHECK(install_rr(e, zn, s, s & 1 ? 5 : 100) == 0);
            if (e) atomic_store(&e->updated, true);
        }
        CHECK(snapshot_apply_db_delta() == NU);
        dbreg_cache_set_limit(room_resident_bytes() / 10);
        CHECK(!stay_held_back("8 changed zones with six differences each, the limit a tenth of what they hold"));
        room_teardown();
    }
    CHECK(zone_bytes_underflows() == 0);
}

/* what is kept of the zones whose record could not be written (the serial that was announced): against a plain table, with the bound, the marks above it, and without memory */
static void test_rec_told(void) {
    printf("[TEST] the announced serials of zones whose record could not be written...\n");
    enum { NI = 3000, CAP = 1500 };
    static struct { bool on, lost; uint32_t rec, serial; } m[NI];
    static uint32_t zid[NI];
    uint32_t rows = 0, lost = 0, s, x = 12345, wr = 0, wl = 0;
    dbreg_reset();
    for (int i = 0; i < NI; i++) zid[i] = i < NI / 2 ? (uint32_t)i : 10000000u + (uint32_t)i * 4096;      /* (runs of neighbours, and ids that are far apart) */
    atomic_store(&dbreg_test_rec_told_max, CAP);
    int bad = 0;
    for (int k = 0; k < 60000; k++) {
        x = x * 1103515245u + 12345u;
        const int i = (int)(x >> 8) % NI, op = (int)(x >> 24) % 5;
        s = (uint32_t)k;
        if (op < 3) {
            (void)dbreg_test_told(1, zid[i], (uint32_t)i, (uint32_t)(k & 3), &s);
            if (m[i].on || wr < CAP) {
                wr += !m[i].on;
                wl -= m[i].lost;
                m[i].on = true;
                m[i].lost = false;
                m[i].rec = (uint32_t)(k & 3);
                m[i].serial = s;
            } else {
                wl += !m[i].lost;
                m[i].lost = true;
            }
        } else {
            (void)dbreg_test_told(2, zid[i], 0, 0, &s);
            wr -= m[i].on;
            wl -= m[i].lost;
            m[i].on = m[i].lost = false;
        }
        if (k % 1000 == 999)
            for (int j = 0; j < NI; j++) {
                const int r = dbreg_test_told(0, zid[j], (uint32_t)j, m[j].on ? m[j].rec : 0, &s);
                bad += r != (m[j].on ? 1 : m[j].lost ? 2 : 0) || (r == 1 && s != m[j].serial);
            }
    }
    dbreg_test_rec_told(&rows, &lost);
    printf("  60000 changes of %d zones, room for %d: %u rows, %u zones without one, %d wrong answers\n", NI, CAP, (unsigned)rows, (unsigned)lost, bad);
    CHECK(bad == 0 && rows == wr && lost == wl && rows <= CAP && lost > 0);
    for (int j = 0; j < NI; j++)
        if (m[j].on) {                                                             /* (a row of another zone with the id, or for another serial of the record, says nothing) */
            CHECK(dbreg_test_told(0, zid[j], (uint32_t)j + 1, m[j].rec, &s) == 0 && dbreg_test_told(0, zid[j], (uint32_t)j, m[j].rec + 1, &s) == 0);
            break;
        }
    dbreg_reset();
    dbreg_test_rec_told(&rows, &lost);
    CHECK(rows == 0 && lost == 0);
    atomic_store(&dbreg_test_rec_told_max, 0);
    /* no memory for the table: a mark; nor for the mark: every zone counts as announced */
    s = 7;
    atomic_store(&dbreg_test_rec_told_nomem, 1);
    (void)dbreg_test_told(1, 70000, 1, 0, &s);
    CHECK(dbreg_test_told(0, 70000, 1, 0, &s) == 2 && dbreg_test_told(0, 70001, 1, 0, &s) == 0);
    (void)dbreg_test_told(1, 70000, 1, 0, &s);                                     /* (there is memory again: the row takes the place of the mark) */
    CHECK(dbreg_test_told(0, 70000, 1, 0, &s) == 1 && s == 7);
    dbreg_test_rec_told(&rows, &lost);
    CHECK(rows == 1 && lost == 0);
    /* marks of ids far apart: the map grows around those it has, and an id behind its end has none */
    atomic_store(&dbreg_test_rec_told_max, 1);
    (void)dbreg_test_told(1, 3, 1, 0, &s);
    (void)dbreg_test_told(1, 9000000, 1, 0, &s);
    (void)dbreg_test_told(2, 50000000, 0, 0, &s);
    (void)dbreg_test_told(2, 8999999, 0, 0, &s);
    CHECK(dbreg_test_told(0, 3, 1, 0, &s) == 2 && dbreg_test_told(0, 9000000, 1, 0, &s) == 2 && dbreg_test_told(0, 4, 1, 0, &s) == 0 && dbreg_test_told(0, 50000000, 1, 0, &s) == 0);
    dbreg_test_rec_told(&rows, &lost);
    CHECK(rows == 1 && lost == 2);
    atomic_store(&dbreg_test_rec_told_max, 0);
    dbreg_reset();
    atomic_store(&dbreg_test_rec_told_nomem, 2);
    (void)dbreg_test_told(1, 5, 1, 0, &s);
    CHECK(dbreg_test_told(0, 5, 1, 0, &s) == 2 && dbreg_test_told(0, 6, 1, 0, &s) == 2 && atomic_load(&dbreg_test_rec_told_nomem) <= 0);
    dbreg_reset();
    CHECK(dbreg_test_told(0, 5, 1, 0, &s) == 0);
    atomic_store(&dbreg_test_rec_told_nomem, 0);
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
}

/* a registry that held many zones and has one left: a walk does not go through all of its empty buckets in one hold of the lock */
static void test_walk_empty(void) {
    printf("[TEST] a walk of a registry that has lost nearly all of its zones...\n");
    enum { NZ = 270000 };                                                          /* (a table of 2^19 buckets) */
    const char *pn[8] = { "wq0.test.", "wq1.test.", "wq2.test.", "wq3.test.", "wq4.test.", "wq5.test.", "wq6.test.", "wq7.test." };
    char zn[32];
    uint8_t dg[32] = { 1 };
    room_setup(8, pn, 5);
    int bad = 0;
    for (int i = 0; i < NZ; i++) {
        snprintf(zn, sizeof(zn), "we%d.test.", i);
        bad += dbreg_commit_cold("default", zn, 1000000 + i, 1, dg, NULL) != 0;
    }
    CHECK(bad == 0);
    snapshot_apply_db_delta();
    /* the room on demand looks at 80000 zones in a call, and goes on there in the next */
    for (int i = 0; i < 8; i++) room_age(pn[i], 5000);
    dbreg_cache_set_limit(1000);
    int calls = 0, in = 8;
    while (in > 0 && calls < 50) {
        (void)dbreg_cache_make_room(8, NULL);
        calls++;
        in = 0;
        for (int i = 0; i < 8; i++) in += room_resident(pn[i]);
    }
    dbreg_cache_set_limit(0);
    printf("  8 zones in memory among 270000: out of it after %d calls\n", calls);
    CHECK(in == 0 && calls >= 3 && calls <= 5);
    for (int i = 0; i < NZ; i++) {
        snprintf(zn, sizeof(zn), "we%d.test.", i);
        bad += dbreg_delete("default", zn, 1000000 + i) != 1;
    }
    CHECK(bad == 0);
    snapshot_apply_db_delta();
    gc_snapshot_wait_idle();
    for (int i = 0; i < 8; i++) CHECK(dbreg_delete("default", pn[i], 9600 + i) == 1);
    zone_db_entry_t *const e = add_zone("default", "we.test.", 1, 5, 9700);
    CHECK(e != NULL && snapshot_apply_db_delta() > 0);
    int refs = -1, retired = -1;                                                   /* (what was replaced holds the entry until the retire stack is worked off) */
    if (e) CHECK(zone_retire_object(e, malloc(8), free, rcu_writer_advance_epoch()));
    dbreg_test_holds("default", "we.test.", &refs, &retired);
    CHECK(refs == 2 && retired == 1);
    zone_retire_process(true);
    dbreg_test_holds("default", "we.test.", &refs, &retired);
    CHECK(refs == 1 && retired == 0);
    dbreg_test_holds("default", "we-none.test.", &refs, &retired);
    CHECK(refs == 0 && retired == 0);
    dbreg_hot_t *h = dbreg_hot_begin(8);
    CHECK(h != NULL);
    int steps = 1;
    while (h && steps < 100 && !dbreg_hot_step(h)) steps++;
    printf("  one zone in 524288 buckets: %d slices\n", steps);
    CHECK(steps >= 4 && steps < 100);                                             /* (eight buckets count as a zone, a slice has 20000) */
    dbreg_hot_free(h);
    dbreg_cache_set_limit(room_resident_bytes() / 2);                              /* (the room on demand finds the one zone, wherever it is) */
    uint32_t got = 0;
    room_age("we.test.", 5000);
    for (int i = 0; i < 2 && got == 0; i++) got = dbreg_cache_make_room(1, NULL);
    CHECK(got == 1 && !room_resident("we.test."));
    room_teardown();
}

/* ---- the number of a version (zone_version_t.generation) is in the key of the response cache, which is not emptied when a zone changes: whatever makes a version, no two have one number ---- */
static uint64_t vn_last;
static void vn_next(const char *how, zone_db_entry_t *e, uint32_t serial) {
    const zone_version_t *v = atomic_load(&e->rcu.active);
    const uint64_t g = atomic_load(&v->generation);
    if (g <= vn_last || v->image == NULL || e->serial != serial) printf("  %s: number %llu after %llu, serial %u (want %u)\n", how, (unsigned long long)g, (unsigned long long)vn_last, (unsigned)e->serial, serial);
    CHECK(g > vn_last && v->image != NULL && e->serial == serial);
    vn_last = g;
}
static void vn_file(const char *path, uint32_t serial) {
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f) return;
    fprintf(f, "$TTL 300\n@ IN SOA ns.vf.test. h.vf.test. %u 7200 3600 1209600 300\n@ IN NS ns.vf.test.\nns IN A 192.0.2.1\n", serial);
    CHECK(fclose(f) == 0);
}
static void test_version_numbers(void) {
    printf("[TEST] the number of a version: greater than every one before, by whatever way the version came...\n");
    char path[600];
    snprintf(path, sizeof(path), "%s/vf.zone", g_dir);
    vn_last = 0;
    dbreg_reset();
    vn_file(path, 1);
    server_config_t *cfg = load_conf("view \"default\" { match-clients { any; }; zone \"vf.test\" { type master; file \"%s\"; }; };\n", path);
    rebuild(cfg);
    /* a zone file: the first load, a reload, a reload of the same content, a reload of the configuration */
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zone_db_entry_t *vf = snapshot_get_zone_in_view(s, "default", "vf.test.");
    CHECK(vf != NULL);
    if (!vf) return;
    zone_config_t *zc = find_zone_config_in_view(cfg, "default", "vf.test.");
    vn_next("a zone file", vf, 1);
    vn_file(path, 2);
    CHECK(reload_master_zone(vf, zc) == RELOAD_OK);
    vn_next("a reload", vf, 2);
    CHECK(reload_master_zone(vf, zc) == RELOAD_OK);
    vn_next("a reload of the same content", vf, 2);
    release_zone_snapshot(s);
    rebuild_zone_db_from_config(cfg, false);
    vn_next("a reload of the configuration", vf, 2);
    /* a zone of the database: the first version, read again, read again with the same serial */
    zone_db_entry_t *vd = add_zone("default", "vd.test.", 1, 3, 9801);
    CHECK(vd != NULL && snapshot_apply_db_delta() == 1);
    if (!vd) return;
    vn_next("a database zone", vd, 1);
    CHECK(add_zone("default", "vd.test.", 2, 3, 9801) == vd);
    vn_next("a database zone read again", vd, 2);
    CHECK(add_zone("default", "vd.test.", 2, 3, 9801) == vd);
    vn_next("a database zone read again, the same serial", vd, 2);
    /* what a transfer does with the zone it has received */
    for (int i = 0; i < 2; i++) {
        zone_arena_t b;
        zone_arena_init(&b);
        pthread_mutex_lock(&vd->writer_lock);
        CHECK(thaw_zone_arena(atomic_load(&vd->rcu.active), &b) == 0 && zone_install_builder(vd, &b, "XFR", false) == 0);
        pthread_mutex_unlock(&vd->writer_lock);
        zone_arena_destroy(&b);
        vn_next("a transfer", vd, 2);
    }
    /* a dynamic UPDATE: u.vf.test A 192.0.2.N */
    for (uint8_t i = 1; i <= 2; i++) {
        uint8_t q[64] = { 0, 1, 0x28, 0, 0, 1, 0, 0, 0, 1, 0, 0, 2, 'v', 'f', 4, 't', 'e', 's', 't', 0, 0, 6, 0, 1, 1, 'u', 0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, i };
        rcu_aux_read_lock();
        CHECK(handle_dynamic_update(q, 43, vf, "127.0.0.1", "<none>") == 0);
        rcu_aux_read_unlock();
        vn_next("an UPDATE", vf, 2u + i);
    }
    /* a rollback, to a version that had its number before */
    uint32_t ns = 0, from = 0;
    CHECK(zone_rollback(vd, false, &ns, &from) == ZRB_OK);
    vn_next("a rollback", vd, 3);
    /* the glue of a zone is looked up again: the same version gets a new number */
    zone_db_entry_t *cu = put_ns_zone("vc.test.", "ns.vh.test.", false, 9802);
    zone_glue_refresh_dependents(false);
    vn_next("a zone with a target outside", cu, 1);
    const zone_version_t *cv = atomic_load(&cu->rcu.active);
    zone_db_entry_t *vh = put_ns_zone("vh.test.", "ns.vh.test.", true, 9803);
    vn_next("the zone of the target", vh, 1);
    zone_glue_refresh_dependents(false);
    CHECK(atomic_load(&cu->rcu.active) == cv);
    vn_next("the glue of a sibling", cu, 1);
    unlink(path);
}

/* ---- karictl rollback for DB zones: prev from a database install, the memory limit drops it first, a rollback pins the zone ---- */
static void test_prev_db(void) {
    printf("[TEST] rollback of DB zones: prev from an install, the cache manager drops it before it evicts a zone, a rollback pins the zone...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_t d0, d1;
    zone_bytes_get(ZBYTES_DB, &d0);
    CHECK(d0.previous == 0);
    const char *names[3] = { "pv0.test.", "pv1.test.", "pv2.test." };
    zone_db_entry_t *z[3];
    for (int i = 0; i < 3; i++) {
        z[i] = add_zone("default", names[i], 1, 100, 9300 + i);
        CHECK(z[i] != NULL && snapshot_apply_db_delta() == 1);
        CHECK(z[i] && zone_xr(z[i])->prev == NULL);                                       /* the first install keeps nothing */
    }
    for (int i = 0; i < 3; i++) {
        CHECK(add_zone("default", names[i], 2, 101, 9300 + i) == z[i]);
        CHECK(zone_xr(z[i])->prev != NULL && atomic_load(&zone_xr(z[i])->prev_serial) == 1 && zone_xr(z[i])->prev->bytes == atomic_load(&zone_xr(z[i])->prev_bytes));
    }
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.previous == zone_xr(z[0])->prev->bytes + zone_xr(z[1])->prev->bytes + zone_xr(z[2])->prev->bytes);
    CHECK(d1.retired == d0.retired);

    /* a rollback of a DB zone: serial + 1, pinned like an UPDATE, prev consumed; the next install from the database replaces it */
    uint32_t ns = 0, from = 0;
    const uint64_t g1 = atomic_load(&zone_xr(z[0])->prev->generation), g2 = atomic_load(&atomic_load(&z[0]->rcu.active)->generation);
    CHECK(zone_rollback(z[0], false, &ns, &from) == ZRB_OK && from == 2 && ns == 3);
    const uint64_t g3 = atomic_load(&atomic_load(&z[0]->rcu.active)->generation);
    CHECK(g1 < g2 && g2 < g3);        /* the version that was rolled back to has a number of its own, not that of its first time: the response cache still has the answers of both */
    CHECK(zone_xr(z[0])->prev == NULL && atomic_load(&z[0]->rolled_back) && atomic_load(&z[0]->updated));
    CHECK(zone_rollback(z[0], false, &ns, &from) == ZRB_NO_PREV);
    CHECK(add_zone("default", names[0], 4, 102, 9300) == z[0]);
    CHECK(!atomic_load(&z[0]->rolled_back) && !atomic_load(&z[0]->updated) && zone_xr(z[0])->prev != NULL && z[0]->serial == 4);
    zone_retire_process(true);

    /* memory-limit: three previous versions; the limit is reached by a little: the oldest one goes, no zone is evicted */
    zone_bytes_get(ZBYTES_DB, &d1);
    uint64_t used = d1.resident + d1.retired + d1.previous;
    uint64_t pb = zone_xr(z[1])->prev->bytes;                                              /* (z[1] has the oldest one) */
    CHECK(d1.previous > 0 && pb * 100 > used * 6);
    uint64_t limit = (used - pb + 100) / 9 * 10;                               /* need = used - 0.9 * limit = pb - 100 */
    dbreg_cache_set_limit(limit);
    dbreg_cache_stats_t cs0, cs1;
    dbreg_cache_stats(&cs0);
    CHECK(cs0.previous == d1.previous);
    CHECK(dbreg_cache_over_high(0));                                              /* previous versions count */
    CHECK(dbreg_cache_round() == 0);
    dbreg_cache_stats(&cs1);
    CHECK(cs1.evictions == cs0.evictions);
    CHECK(zone_xr(z[1])->prev == NULL && zone_xr(z[2])->prev != NULL && zone_xr(z[0])->prev != NULL);        /* the earliest deadline went, only that */
    CHECK(zone_prev_inflight() == pb);
    zone_retire_process(true);
    CHECK(zone_prev_inflight() == 0);
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.previous == zone_xr(z[0])->prev->bytes + zone_xr(z[2])->prev->bytes);

    /* the limit is far below what the zones need: every previous version goes first, then zones are taken out */
    usleep(200 * 1000);                                                           /* (a zone is not taken out within 100 ms of its load) */
    dbreg_cache_set_limit(d1.resident / 2);
    (void)dbreg_cache_round();
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.previous == 0);
    dbreg_cache_stats(&cs1);
    CHECK(cs1.evictions > cs0.evictions);
    dbreg_cache_set_limit(0);
    zone_retire_process(true);
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.previous == 0 && d1.retired == 0 && zone_bytes_underflows() == 0);
}

/* prev against the retire stack, the tick and the cache manager at the same time (run under ThreadSanitizer too) */
static _Atomic bool g_pc_stop;
static void *pc_sweeper(void *arg) {
    (void)arg;
    while (!atomic_load(&g_pc_stop)) {
        zone_prev_expire(time(NULL) + 7200);
        (void)zone_prev_free_oldest(ZBYTES_DB, 1 << 20);
        usleep(100);
    }
    return NULL;
}

static void test_prev_concurrent(void) {
    printf("[TEST] rollback: prev, the retire stack, the tick and the cache manager at the same time...\n");
    zone_retire_process(true);
    pthread_t th;
    atomic_store(&g_pc_stop, false);
    CHECK(pthread_create(&th, NULL, pc_sweeper, NULL) == 0);
    const char *names[4] = { "pc0.test.", "pc1.test.", "pc2.test.", "pc3.test." };
    zone_db_entry_t *z[4];
    for (int i = 0; i < 4; i++) {
        z[i] = add_zone("default", names[i], 1, 3, 9400 + i);
        CHECK(z[i] != NULL && snapshot_apply_db_delta() == 1);
    }
    for (int n = 2; n < 200; n++) {
        int i = n % 4;
        CHECK(add_zone("default", names[i], (uint32_t)n, 3 + n % 7, 9400 + i) == z[i]);
        uint32_t ns, from;
        if (n % 9 == 0) (void)zone_rollback(z[i], n % 2 == 0, &ns, &from);       /* (refused when the sweeper took prev meanwhile) */
        if (n % 16 == 0) zone_retire_process(false);
        if (n % 50 == 0) usleep(2000);
    }
    atomic_store(&g_pc_stop, true);
    pthread_join(th, NULL);
    for (int i = 0; i < 4; i++) CHECK(dbreg_delete("default", names[i], 9400 + i) == 1);
    CHECK(snapshot_apply_db_delta() >= 1);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_t d;
    zone_bytes_get(ZBYTES_DB, &d);
    CHECK(d.previous == 0 && d.retired == 0 && zone_bytes_underflows() == 0);
}

/* ---- 0.8: what left memory is freed when a quarter of memory-limit waits (dbreg_cache_retire_early()) ---- */
#define CHECK_MSG(c, ...) do { const bool ok_ = (c); if (!ok_) { printf("  "); printf(__VA_ARGS__); printf("\n"); } CHECK(ok_); } while (0)
static _Atomic int g_re_state;                                                 /* 0: the reader comes, 1: it is in its section, 2: it may leave, 3: it has left */
static _Atomic int g_re_bad;
static zone_db_entry_t *g_re_zone;
static uint64_t re_sum(const zone_version_t *v) {
    const uint8_t *const p = (const uint8_t *)v->image;
    uint64_t s = 1469598103934665603ull;
    for (size_t i = 0; i < v->image->total_size; i++) s = (s ^ p[i]) * 1099511628211ull;
    return s;
}
static void *re_reader(void *arg) {
    (void)arg;
    rcu_aux_read_lock();
    const zone_version_t *const v = atomic_load(&g_re_zone->rcu.active);
    const uint64_t s = re_sum(v);
    atomic_store(&g_re_state, 1);
    while (atomic_load(&g_re_state) != 2) usleep(500);
    if (re_sum(v) != s) atomic_store(&g_re_bad, 1);
    rcu_aux_read_unlock();
    atomic_store(&g_re_state, 3);
    return NULL;
}
static _Atomic bool g_re_stop;
static void *re_readers(void *arg) {
    (void)arg;
    uint64_t n = 0;
    while (!atomic_load(&g_re_stop)) {
        rcu_aux_read_lock();
        const zone_version_t *const v = atomic_load(&g_re_zone->rcu.active);
        const uint64_t s = re_sum(v);
        if (++n % 16 == 0) usleep(300);
        if (re_sum(v) != s) atomic_store(&g_re_bad, 1);
        rcu_aux_read_unlock();
    }
    return NULL;
}
static void *re_freer(void *arg) {
    (void)arg;
    while (!atomic_load(&g_re_stop)) {
        dbreg_cache_retire_early();
        usleep(200);
    }
    return NULL;
}
static uint64_t re_retired(void) {
    zone_bytes_t d;
    zone_bytes_get(ZBYTES_DB, &d);
    return d.retired;
}
static void test_retire_early(void) {
    printf("[TEST] what left memory is freed when a quarter of memory-limit waits, not under a reader...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    CHECK(re_retired() == 0);
    dbreg_cache_test_pause(true);
    zone_db_entry_t *const z = g_re_zone = add_zone("default", "re.test.", 1, 60, 9600);
    CHECK(z != NULL && snapshot_apply_db_delta() == 1);
    const uint64_t one = atomic_load(&z->rcu.active)->bytes;
    uint32_t sr = 1;
    /* no limit: nothing is done, the tick frees */
    dbreg_cache_set_limit(0);
    uint64_t p0 = atomic_load(&dbreg_test_retire_passes);
    for (int i = 0; i < 20; i++) {
        CHECK(add_zone("default", "re.test.", ++sr, 60, 9600) == z);
        dbreg_cache_retire_early();
    }
    CHECK(atomic_load(&dbreg_test_retire_passes) == p0 && re_retired() >= one * 10);
    zone_retire_process(true);
    zone_prev_expire(time(NULL) + 1000000);
    zone_retire_process(true);
    CHECK(re_retired() == 0);
    /* with one: the versions that wait never hold more than a quarter of it and one version, however many come */
    dbreg_cache_set_limit(one * 40);
    uint64_t peak = 0;
    for (int i = 0; i < 400; i++) {
        CHECK(add_zone("default", "re.test.", ++sr, 60, 9600) == z);
        if (re_retired() > peak) peak = re_retired();
        dbreg_cache_retire_early();
        if (i == 0) CHECK_MSG(re_retired() <= one * 2, "%llu bytes wait", (unsigned long long)re_retired());
    }
    p0 = atomic_load(&dbreg_test_retire_passes) - p0;
    CHECK_MSG(peak <= one * 12 && peak >= one * 5 && p0 >= 10 && p0 <= 100, "400 versions of %llu bytes, a quarter of the limit is ten of them: at most %llu bytes waited, %llu passes", (unsigned long long)one,
              (unsigned long long)peak, (unsigned long long)p0);
    /* a reader in its section: what it may see stays, and the list is not made anew at every look */
    zone_retire_process(true);
    pthread_t th;
    atomic_store(&g_re_state, 0);
    atomic_store(&g_re_bad, 0);
    CHECK(pthread_create(&th, NULL, re_reader, NULL) == 0);
    while (atomic_load(&g_re_state) != 1) usleep(500);
    p0 = atomic_load(&dbreg_test_retire_passes);
    const int64_t m0 = dns_mono_ms();
    for (int i = 0; i < 60; i++) {
        CHECK(add_zone("default", "re.test.", ++sr, 60, 9600) == z);
        dbreg_cache_retire_early();
    }
    const int64_t secs = (dns_mono_ms() - m0) / 1000;
    p0 = atomic_load(&dbreg_test_retire_passes) - p0;
    CHECK_MSG(p0 >= 1 && p0 <= (uint64_t)(2 + secs), "a reader stays in its section: %llu passes in 60 looks of %lld s (want one a second)", (unsigned long long)p0, (long long)secs);
    CHECK(re_retired() >= one * 40);
    if (secs == 0) CHECK(zone_bytes_retired_held(ZBYTES_DB) == 0);             /* (no pass waited for the reader: one that does marks what stays as held) */
    atomic_store(&g_re_state, 2);
    pthread_join(th, NULL);
    CHECK_MSG(!atomic_load(&g_re_bad), "a version was freed or changed under a reader");
    /* it has left: all of it goes, at the latest a second later */
    for (int i = 0; i < 3000 && re_retired() > one * 10; i++) {
        usleep(1000);
        dbreg_cache_retire_early();
    }
    CHECK_MSG(re_retired() <= one * 10, "the reader has left and %llu bytes wait still", (unsigned long long)re_retired());
    /* a transfer that reads a version outside of any section */
    zone_retire_process(true);
    zone_version_t *const v = atomic_load(&z->rcu.active);
    atomic_fetch_add(&v->xfr_refs, 1);
    const uint64_t s = re_sum(v);
    for (int i = 0; i < 60; i++) {
        CHECK(add_zone("default", "re.test.", ++sr, 60, 9600) == z);
        zone_prev_expire(time(NULL) + 1000000);
        dbreg_cache_retire_early();
    }
    CHECK_MSG(re_sum(v) == s && re_retired() >= v->bytes && re_retired() <= one * 13, "a transfer reads a version: %llu bytes wait", (unsigned long long)re_retired());
    atomic_fetch_sub(&v->xfr_refs, 1);
    /* readers, new versions and two threads that free, at the same time */
    pthread_t rt[5];
    atomic_store(&g_re_stop, false);
    for (int i = 0; i < 5; i++) CHECK(pthread_create(&rt[i], NULL, i < 3 ? re_readers : re_freer, NULL) == 0);
    for (int i = 0; i < 1500; i++) CHECK(add_zone("default", "re.test.", ++sr, 60, 9600) == z);
    atomic_store(&g_re_stop, true);
    for (int i = 0; i < 5; i++) pthread_join(rt[i], NULL);
    CHECK_MSG(!atomic_load(&g_re_bad), "a version was freed or changed under a reader");
    dbreg_cache_set_limit(0);
    dbreg_cache_test_pause(false);
    CHECK(dbreg_delete("default", "re.test.", 9600) == 1);
    (void)snapshot_apply_db_delta();
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    CHECK(re_retired() == 0 && zone_bytes_underflows() == 0);
}

/* ---- 0.7 B2: the IXFR history of a zone that is taken out of memory is released with it ---- */
static uint64_t history_charge(const zone_db_entry_t *e) {
    uint64_t n = 0;
    for (int i = 0; e->ixfr_history.entries && i < e->ixfr_history.cap; i++)
        if (e->ixfr_history.entries[i] && e->ixfr_history.entries[i]->acct) n += e->ixfr_history.entries[i]->bytes;
    return n;
}

static void test_evict_drops_ixfr_history(void) {
    printf("[TEST] eviction releases the IXFR history's resident charge; evict / fetch-back cycles keep the resident total bounded...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_t d0, d1;
    zone_bytes_get(ZBYTES_DB, &d0);
    const char *nm = "ih.test.";
    uint32_t serial = 1;
    zone_db_entry_t *e = add_zone("default", nm, serial, 60, 9500);
    CHECK(e != NULL && snapshot_apply_db_delta() == 1);
    uint64_t resident_one = 0;
    for (int cycle = 0; cycle < 8; cycle++) {
        for (int k = 0; k < 4; k++) {                                          /* four more versions: the history holds four differences (the default depth) */
            serial++;
            CHECK(add_zone("default", nm, serial, 60 + (int)(serial % 3) * 5, 9500) == e);
        }
        CHECK(e->ixfr_history.count == 4);
        uint64_t hist = history_charge(e);
        CHECK(hist > 0);
        zone_bytes_get(ZBYTES_DB, &d1);
        CHECK(d1.resident > d0.resident + hist);                               /* the version and the history are resident */
        if (cycle == 0) resident_one = d1.resident - d0.resident;
        CHECK(d1.resident - d0.resident <= resident_one + 2048);               /* the same zone, the same figure: no drift from cycle to cycle */
        zone_prev_expire(time(NULL) + 1000000);                                /* (the version kept for rollback and the replaced ones hold the entry: it is evicted only when nothing else does) */
        zone_retire_process(true);
        CHECK(dbreg_test_evict("default", nm));     /* (a NOTIFY that waits for the control thread does not keep it ...) */
        CHECK(later_due(time(NULL), "default", nm) == 1);                    /* (... and does not go with it) */
        CHECK(e->ixfr_history.count == 0 && history_charge(e) == 0);           /* the differences went with the data, not with the entry */
        zone_bytes_get(ZBYTES_DB, &d1);
        CHECK(d1.resident == d0.resident);                                     /* nothing of the zone is resident (its version is in the retired total) */
        CHECK(snapshot_apply_db_delta() >= 0);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        zone_bytes_get(ZBYTES_DB, &d1);
        CHECK(d1.resident == d0.resident && d1.retired == d0.retired);
        e = add_zone("default", nm, serial, 60, 9500);                         /* fetched back (the serial the directory has: no NOTIFY is queued): a new entry, no history */
        CHECK(e != NULL && e->ixfr_history.count == 0);
    }
    CHECK(dbreg_delete("default", nm, 9500) == 1);
    CHECK(snapshot_apply_db_delta() >= 1);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.resident == d0.resident && d1.retired == d0.retired && zone_bytes_underflows() == 0);
}

/* ---- 0.7 B1 / B2: what a resident zone costs besides its versions (the entry, its lock, the settings block) is counted with its first version and given
 * back with the entry: through updates, evictions and fetches back, a delete, and for a zone of a file.  The entry is small (B2). ---- */
static void test_zone_fixed_charge(void) {
    printf("[TEST] memory-limit counts what the entry costs: charge == release over updates, evictions, fetches back and deletes; the entry is small...\n");
    CHECK(sizeof(zone_db_entry_t) <= 224);                                           /* B2: it was 1032, S5: the core alone, and the cold fields are zone_x_t */
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_t d0, d1;
    zone_bytes_get(ZBYTES_DB, &d0);
    const char *nm = "fx.test.";
    uint32_t serial = 1;
    zone_db_entry_t *e = add_zone("default", nm, serial, 3, 9700);
    CHECK(e != NULL && snapshot_apply_db_delta() == 1);
    CHECK(zone_xr(e)->rx_note == NULL && atomic_load(&e->rx_present) == false);               /* (B2: no note block until there is a note) */
    CHECK(strcmp(e->domain, nm) == 0 && (const char *)e->domain == (const char *)(e + 1));   /* (B2: the name is in the entry's block) */
    uint64_t fx = atomic_load(&e->fixed_charged);
    CHECK(fx >= e->block_bytes && e->block_bytes >= sizeof(zone_db_entry_t) + strlen(nm) + 1);
    {   /* the history's lock is not made until the history is used (the first install compares nothing): it is still the zeroed (static) mutex (FreeBSD libthr, B2) */
        static const unsigned char zero[sizeof(pthread_mutex_t)];
        CHECK(memcmp(&e->ixfr_history.lock, zero, sizeof(zero)) == 0);
        zone_db_entry_t *lk = create_new_zone_entry("lk.test.", "default");
        CHECK(lk != NULL);
        if (lk) {
            /* (B2 L3) what the entry costs is worked out from what the entry code allocated: settings that are not from the allocator (a unit test's, static or on the stack)
             * cost nothing and are never shown to it; settings made by db_zone_config_new() cost what the allocator holds for them */
            lk->source = ZONE_SRC_DB;
            uint32_t base = zone_entry_fixed_now(lk);
            CHECK(base >= lk->block_bytes);
            char sdomain[] = "lk.test.", stype[] = "master";
            zone_config_t sc;
            memset(&sc, 0, sizeof(sc));
            sc.domain = sdomain;
            sc.type = stype;
            atomic_store(&lk->dbcfg, &sc);
            CHECK(zone_entry_fixed_now(lk) == base);
            atomic_store(&lk->dbcfg, NULL);
            zone_config_t *hc = db_zone_config_new("lk.test.", NULL);
            CHECK(hc != NULL && hc->alloc_bytes >= sizeof(*hc) + strlen("lk.test.") + 1 + strlen("master") + 1);
            if (hc) {
                atomic_store(&lk->dbcfg, hc);
                CHECK(zone_entry_fixed_now(lk) == base + hc->alloc_bytes);
            }
            free_zone_db_entry(lk);                                                 /* (frees hc with it) */
        }
    }
    for (int cycle = 0; cycle < 6; cycle++) {
        for (int k = 0; k < 3; k++) {                                                 /* updates replace the version: the entry is counted once */
            serial++;
            CHECK(add_zone("default", nm, serial, 3 + k, 9700) == e);
        }
        zone_retire_process(true);
        zone_bytes_get(ZBYTES_DB, &d1);
        zone_version_t *v = atomic_load(&e->rcu.active);
        CHECK(atomic_load(&e->fixed_charged) == fx);
        uint64_t hist = history_charge(e);
        CHECK(d1.resident == d0.resident + v->bytes + fx + hist);
        zone_prev_expire(time(NULL) + 1000000);
        zone_retire_process(true);
        /* the zone leaves memory: its version and the entry's share go to the retired total together (the entry is freed with a snapshot's garbage) */
        CHECK(dbreg_test_evict("default", nm));
        zone_bytes_get(ZBYTES_DB, &d1);
        CHECK(d1.resident == d0.resident);
        CHECK(d1.retired >= d0.retired + v->bytes + fx);                               /* (not freed yet: the retired total holds them) */
        CHECK(snapshot_apply_db_delta() >= 0);
        gc_snapshot_wait_idle();
        zone_retire_process(true);
        zone_bytes_get(ZBYTES_DB, &d1);
        CHECK(d1.resident == d0.resident && d1.retired == d0.retired);                 /* given back: what was counted is what is released */
        e = add_zone("default", nm, serial, 3, 9700);                                  /* fetched back: a new entry, counted again from nothing */
        CHECK(e != NULL && atomic_load(&e->fixed_charged) == fx);
        CHECK(snapshot_apply_db_delta() >= 0);
    }
    CHECK(dbreg_delete("default", nm, 9700) == 1);
    CHECK(snapshot_apply_db_delta() >= 1);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_DB, &d1);
    CHECK(d1.resident == d0.resident && d1.retired == d0.retired && d1.previous == d0.previous && zone_bytes_underflows() == 0);

    /* a zone of a file counts as well (the other class), with the entry's block and lock and no settings block; the entry leaves with its snapshot */
    zone_bytes_t o0, o1;
    zone_bytes_get(ZBYTES_OTHER, &o0);
    write_zone_file("fxf.zone", "fxf.test.", "192.0.2.9");
    char zf[300];
    snprintf(zf, sizeof(zf), "%s/fxf.zone", g_dir);
    rebuild(load_conf("view \"default\" { match-clients { any; }; zone \"fxf.test\" { type master; file \"%s\"; }; };\n", zf));
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zone_db_entry_t *fz = find_zone_exact_in_view(snapshot_find_view(s, "default"), "fxf.test.");
    release_zone_snapshot(s);
    CHECK(fz != NULL && atomic_load(&fz->fixed_charged) >= fz->block_bytes);
    zone_bytes_get(ZBYTES_OTHER, &o1);
    CHECK(fz && o1.resident == o0.resident + atomic_load(&fz->rcu.active)->bytes + atomic_load(&fz->fixed_charged));
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    zone_bytes_get(ZBYTES_OTHER, &o1);
    CHECK(o1.resident == o0.resident && o1.retired == o0.retired && zone_bytes_underflows() == 0);
}

/* ---- 0.7 B2: when the alias thread is asked to scan.  alias_test_notices() counts alias_notify() calls; a scan follows each (the thread runs a scan at
 * most once per tick for any number of calls).  A zone without ALIAS records asks for nothing; one with them asks after it is reachable ---- */
/* the install and the commit of the ingest thread, with the number of notices between the two steps: a notice of the install (the version is published into
 * an entry nobody can reach yet) is not what makes the zone scanned */
static zone_db_entry_t *put_zone_alias(const char *view, const char *zone, uint32_t serial, bool with_alias, int64_t id, bool new_entry_wanted, uint64_t *commit_notices) {
    msg_t m;
    zone_msg_alias(&m, zone, serial, with_alias);
    zone_db_entry_t *e = new_entry_wanted ? NULL : dbreg_lookup_entry(view, zone);
    bool created = false;
    if (!e) { e = new_entry(view, zone); created = true; }
    char why[128];
    int irc = install_msgs(e, zone, with_alias ? 5 : 4, &m, 1, why, sizeof(why), NULL);       /* (SOA, NS, A, ALIAS, SOA) */
    if (irc != 0) printf("  install of %s failed: %s\n", zone, why);
    CHECK(irc == 0);
    uint8_t dg[32] = { 7 };
    bool sh = false;
    uint64_t n0 = alias_test_notices();
    CHECK(dbreg_commit(view, zone, e, created, id, serial, dg, &sh) == 0);
    if (commit_notices) *commit_notices = alias_test_notices() - n0;
    return e;
}

static void test_alias_notices(void) {
    printf("[TEST] the alias thread is asked to scan after an ALIAS zone arrives, changes, is replaced, deleted, evicted or fetched back, and not for other zones...\n");
    dbreg_reset();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    gc_snapshot_wait_idle();
    zone_retire_process(true);
    uint64_t n0 = alias_test_notices(), cn = 0;

    /* a warm-up of zones without ALIAS: arriving, changing, being evicted and fetched back, deleted - no notice */
    for (int i = 0; i < 6; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "plain%d.test.", i);
        CHECK(add_zone("default", nm, 1, 3, 9600 + i) != NULL);
    }
    CHECK(snapshot_apply_db_delta() == 6);
    CHECK(add_zone("default", "plain0.test.", 2, 4, 9600) != NULL);
    CHECK(dbreg_test_evict("default", "plain1.test.") && snapshot_apply_db_delta() >= 0);
    CHECK(add_zone("default", "plain1.test.", 2, 3, 9601) != NULL);
    CHECK(dbreg_delete("default", "plain2.test.", 9602) == 1 && snapshot_apply_db_delta() >= 1);
    CHECK(alias_test_notices() == n0);

    /* an ALIAS zone arrives: it is not in the directory until the delta, which asks (the notice of the install came before and is not enough) */
    zone_db_entry_t *a = put_zone_alias("default", "al.test.", 1, true, 9700, false, &cn);
    CHECK(a && cn == 0);                                                        /* not in the index: no notice from the commit */
    uint64_t n1 = alias_test_notices();
    CHECK(snapshot_apply_db_delta() == 1);
    CHECK(alias_test_notices() > n1);


    /* it changes (a new version published into its entry), also into one without ALIAS and back: the publication asks */
    n1 = alias_test_notices();
    (void)put_zone_alias("default", "al.test.", 2, true, 9700, false, &cn);
    CHECK(alias_test_notices() > n1);
    n1 = alias_test_notices();
    (void)put_zone_alias("default", "al.test.", 3, false, 9700, false, &cn);
    CHECK(alias_test_notices() > n1);                                           /* the ALIAS records went */
    n1 = alias_test_notices();
    (void)put_zone_alias("default", "al.test.", 4, true, 9700, false, &cn);
    CHECK(alias_test_notices() > n1);

    /* a new entry replaces the one that is served (the element stays in the index; the old entry's ALIAS targets are not wanted, the new one's are) */
    zone_db_entry_t *r = put_zone_alias("default", "al.test.", 5, false, 9700, true, &cn);
    CHECK(r && r != a && cn >= 1);
    CHECK(snapshot_apply_db_delta() >= 0);
    r = put_zone_alias("default", "al.test.", 6, true, 9700, true, &cn);
    CHECK(r && cn >= 1);
    CHECK(snapshot_apply_db_delta() >= 0);
    gc_snapshot_wait_idle();
    zone_retire_process(true);

    /* it is taken out of memory (the element stays in the index with no entry: the scan must drop its targets) ... */
    n1 = alias_test_notices();
    CHECK(dbreg_test_evict("default", "al.test."));
    CHECK(alias_test_notices() > n1);
    CHECK(snapshot_apply_db_delta() >= 0);
    gc_snapshot_wait_idle();
    zone_retire_process(true);

    /* ... and fetched back: the entry is reachable at the commit and no snapshot is published for it, so the commit asks */
    CHECK(dbreg_lookup_entry("default", "al.test.") == NULL);
    r = put_zone_alias("default", "al.test.", 7, true, 9700, false, &cn);
    CHECK(r && cn >= 1);

    /* deleted: the element leaves the index with the next delta, which asks */
    n1 = alias_test_notices();
    CHECK(dbreg_delete("default", "al.test.", 9700) == 1);
    CHECK(alias_test_notices() == n1);
    CHECK(snapshot_apply_db_delta() >= 1);
    CHECK(alias_test_notices() > n1);

    /* a rebuild of the zone directory (a reconfiguration, a catalog change) asks after it published the snapshot */
    n1 = alias_test_notices();
    rebuild(load_conf("view \"default\" { match-clients { any; }; };\n"));
    CHECK(alias_test_notices() > n1);
    gc_snapshot_wait_idle();
    zone_retire_process(true);
}

/* ---- 0.7 store S5: the entry is a core and an extension (design 4.2, 6.1) ---- */
static void *xneed_thread(void *arg) {
    zone_db_entry_t *e = arg;
    zone_x_t *first = NULL;
    for (int i = 0; i < 2000; i++) {
        zone_x_t *x = zone_x_need(e);
        if (!first) first = x;
        atomic_fetch_add_explicit(&x->obs.edns_queries, 1, memory_order_relaxed);
    }
    return first;
}

static void test_entry_core_ext(void) {
    printf("[TEST] the entry is a core and a lazily made extension: its size, the pool slots, the 32-bit counters and their carry, one extension under concurrent need...\n");
    /* the size: the core and a name of 31 characters fit a slot of 256 octets (it was 584 octets of entry in a block of the 640 class) */
    CHECK(sizeof(zone_db_entry_t) <= 224);
    CHECK(sizeof(zone_db_entry_t) + 32 <= 256);
    CHECK_MSG(sizeof(zone_version_t) <= 64 && sizeof(zone_x_t) <= 512, "a version has %zu octets, an extension %zu: there is one version for each zone in memory", sizeof(zone_version_t), sizeof(zone_x_t));
    CHECK(sizeof(zone_x_t) > sizeof(zone_db_entry_t) / 2);                    /* (what moved out is a good part of the old entry) */

    zone_entry_pool_stats_t p0, p1, p2;
    zone_entry_pool_stats(&p0);
    enum { NL = 20000 };
    zone_db_entry_t **le = calloc(NL, sizeof(*le));
    CHECK(le != NULL);
    bool all_light = true, all_aligned = true, all_named = true;
    for (int i = 0; le && i < NL; i++) {
        char nm[64];
        snprintf(nm, sizeof(nm), "l%05d.test.", i);
        le[i] = create_light_zone_entry(nm, "default");
        if (!le[i]) { all_light = false; continue; }
        if (!le[i]->pooled || !le[i]->light || zone_x(le[i]) != NULL || le[i]->block_bytes != 256) all_light = false;
        if (((uintptr_t)le[i] & 255u) != 0) all_aligned = false;
        if (strcmp(le[i]->domain, nm) != 0 || strcmp(le[i]->view_name, "default") != 0 || le[i]->id == 0) all_named = false;
    }
    CHECK(all_light && all_aligned && all_named);                            /* (a light entry: a pool slot, no extension, the name behind the struct) */
    zone_entry_pool_stats(&p1);
    CHECK(p1.used == p0.used + NL && p1.slabs >= p0.slabs + 2 && p1.slot_bytes == 256);
    {
        static const unsigned char zero[sizeof(pthread_mutex_t)];
        CHECK(memcmp(&le[0]->writer_lock, zero, sizeof(zero)) == 0);          /* (the lock is made by its first use: libthr, B2) */
        CHECK(zone_entry_fixed_now(le[0]) == 256);                            /* (the slot, and no lock: it is not made until it is used) */
    }
    /* an entry that is not light has its extension from the start, a lock, and the same interned view name */
    zone_db_entry_t *fe = create_new_zone_entry("full.test.", "default");
    CHECK(fe && !fe->pooled && !fe->light && zone_x(fe) != NULL && fe->view_name == le[0]->view_name);
    /* a name that does not fit the slot is a malloc block (light, not pooled) */
    {
        char longn[200];
        memset(longn, 'x', sizeof(longn) - 8);
        snprintf(longn + sizeof(longn) - 8, 8, ".test.");
        zone_db_entry_t *ln = create_light_zone_entry(longn, "default");
        CHECK(ln && ln->light && !ln->pooled && ln->block_bytes >= sizeof(zone_db_entry_t) + 190 && strcmp(ln->domain, longn) == 0);
        free_zone_db_entry(ln);
    }
    /* the entries go back to the pool, and the pool gives slabs back (one spare is kept) */
    for (int i = 0; le && i < NL; i++) free_zone_db_entry(le[i]);
    zone_entry_pool_stats(&p2);
    CHECK(p2.used == p0.used && p2.slabs <= p0.slabs + 1 && p2.slab_gone > p1.slab_gone && p2.frees == p1.frees + NL);
    free(le);

    /* the eight counters of the core: 32 bits and a carry at every multiple of 2^31 (an entry with an extension) */
    zone_db_entry_t *ce = create_new_zone_entry("ctr.test.", "default");
    CHECK(ce != NULL);
    if (ce) {
        atomic_store(&ce->ctr[ZCTR_QUERIES], 0x7FFFFFFEu);
        for (int i = 0; i < 4; i++) zone_ctr_inc(ce, ZCTR_QUERIES);          /* 0x7FFFFFFF, 0x80000000 (the first crossing), ... */
        CHECK(zone_ctr_get(ce, ZCTR_QUERIES) == 0x80000002ull);
        atomic_store(&ce->ctr[ZCTR_QUERIES], 0xFFFFFFFEu);
        atomic_store(&zone_x(ce)->ctr_carry[ZCTR_QUERIES], 1);
        for (int i = 0; i < 3; i++) zone_ctr_inc(ce, ZCTR_QUERIES);          /* ... 0xFFFFFFFF, 0 (the second crossing), 1 */
        CHECK(atomic_load(&zone_x(ce)->ctr_carry[ZCTR_QUERIES]) == 2 && zone_ctr_get(ce, ZCTR_QUERIES) == 0x100000001ull);
        atomic_store(&ce->ctr[ZCTR_TCP], 0x80000005u);                        /* a crossing whose carry is not added yet is seen by the reader (bit 31 against the parity of the carry) */
        CHECK(zone_ctr_get(ce, ZCTR_TCP) == 0x80000005ull);
        zone_obs_view_t ov;
        atomic_store(&ce->ctr[ZCTR_NOERROR], 7);
        atomic_store(&ce->ctr[ZCTR_DO], 3);
        atomic_store(&zone_x(ce)->obs.wirecache_hits, 11);
        zone_obs_read(ce, &ov);
        CHECK(ov.queries_total == 0x100000001ull && ov.responses_noerror == 7 && ov.dnssec_do_queries == 3 && ov.wirecache_hits == 11 && ov.tcp_queries == 0x80000005ull && ov.responses_nodata == 0);
        free_zone_db_entry(ce);
    }
    /* a light entry has no carry: its counter is what it was since the attach, and wraps */
    zone_db_entry_t *lx = create_light_zone_entry("light.test.", "default");
    CHECK(lx != NULL);
    if (lx) {
        atomic_store(&lx->ctr[ZCTR_QUERIES], 0xFFFFFFFFu);
        zone_ctr_inc(lx, ZCTR_QUERIES);
        CHECK(zone_ctr_get(lx, ZCTR_QUERIES) == 0 && zone_x(lx) == NULL);
        ZONE_OBS_ADD(lx, edns_queries, 5);                                    /* (the statistics of the extension are not counted for an entry that has none, and make none) */
        CHECK(zone_x(lx) == NULL);
        /* many threads need the extension at once: one block wins, every thread sees that one, no count is lost */
        pthread_t th[4];
        for (int i = 0; i < 4; i++) CHECK(pthread_create(&th[i], NULL, xneed_thread, lx) == 0);
        void *ptr[4];
        for (int i = 0; i < 4; i++) pthread_join(th[i], &ptr[i]);
        CHECK(zone_x(lx) != NULL && ptr[0] == zone_x(lx) && ptr[1] == ptr[0] && ptr[2] == ptr[0] && ptr[3] == ptr[0]);
        CHECK(atomic_load(&zone_x(lx)->obs.edns_queries) == 8000);
        free_zone_db_entry(lx);
    }
    /* a zeroed entry on the stack (a test's) reads as "no extension": the zeroed block */
    {
        zone_db_entry_t st;
        memset(&st, 0, sizeof(st));
        CHECK(zone_x(&st) == NULL && zone_xr(&st)->catalog_member_count == 0 && zone_xr(&st)->prev == NULL && zone_ctr_get(&st, ZCTR_REFUSED) == 0 && strcmp(zone_vname(&st), "") == 0);
        CHECK(zone_entry_catalog_uid(&st)[0] == '\0' && zone_entry_catalog_owner(&st)[0] == '\0');
    }
    free_zone_db_entry(fe);
}

/* ---- 0.7 store S5 (design 6.7): the texts of rejected zones are in a bounded ring, not in the zone's element ---- */
static int g_sink_put, g_sink_get, g_sink_clear;
static uint32_t g_sink_zid;
static uint32_t g_sink_tag;
static uint64_t g_sink_stamp, g_sink_get_stamp;
static void sink_put(uint32_t zid, uint32_t tag, uint64_t stamp, const char *text) { g_sink_put++; g_sink_zid = zid; g_sink_tag = tag; g_sink_stamp = stamp; (void)text; }
static bool sink_get(uint32_t zid, uint32_t tag, uint64_t stamp, char *out, size_t cap) {
    g_sink_get++;
    g_sink_get_stamp = stamp;
    (void)tag;
    if (zid != 4242) return false;
    snprintf(out, cap, "%s", "from the err.ring file");
    return true;
}
static void sink_clear(uint32_t zid) { g_sink_clear++; g_sink_zid = zid; }

static void test_error_ring(void) {
    printf("[TEST] the errors of rejected zones: a ring of 512 texts, one per zone, replaced, forgotten, pushed out by newer ones, and a sink behind it...\n");
    char out[300];
    dbreg_err_reset_for_test();
    CHECK(!dbreg_err_get("default", "a.test.", 0xFFFFFFFFu, out, sizeof(out)) && out[0] == '\0');
    dbreg_err_note("default", "a.test.", 0xFFFFFFFFu, "bad row 7");
    CHECK(dbreg_err_get("default", "a.test.", 0xFFFFFFFFu, out, sizeof(out)) && strcmp(out, "bad row 7") == 0);
    CHECK(!dbreg_err_get("other", "a.test.", 0xFFFFFFFFu, out, sizeof(out)));          /* (a zone of another view) */
    CHECK(!dbreg_err_get("default", "b.test.", 0xFFFFFFFFu, out, sizeof(out)));
    dbreg_err_note("default", "a.test.", 0xFFFFFFFFu, "second");                       /* (one text per zone: the next rejection replaces it) */
    size_t n;
    uint64_t noted, dropped;
    dbreg_err_stats(&n, &noted, &dropped);
    CHECK(n == 1 && noted == 2 && dropped == 0);
    CHECK(dbreg_err_get("default", "a.test.", 0xFFFFFFFFu, out, sizeof(out)) && strcmp(out, "second") == 0);
    dbreg_err_note("default", "a.test.", 0xFFFFFFFFu, NULL);                           /* (a version of the zone was registered: the text goes) */
    dbreg_err_stats(&n, &noted, &dropped);
    CHECK(n == 0 && !dbreg_err_get("default", "a.test.", 0xFFFFFFFFu, out, sizeof(out)));
    dbreg_err_note("default", "never.test.", 0xFFFFFFFFu, NULL);                       /* (nothing to forget) */
    /* a text longer than a slot is cut, and the ring does not grow beyond its slots: the oldest are pushed out */
    char longt[400];
    memset(longt, 'e', sizeof(longt) - 1);
    longt[sizeof(longt) - 1] = '\0';
    dbreg_err_note("default", "long.test.", 0xFFFFFFFFu, longt);
    CHECK(dbreg_err_get("default", "long.test.", 0xFFFFFFFFu, out, sizeof(out)) && strlen(out) == 191);
    dbreg_err_note("default", "long.test.", 0xFFFFFFFFu, NULL);
    for (int i = 0; i < 600; i++) {
        char zn[32], tx[32];
        snprintf(zn, sizeof(zn), "z%04d.test.", i);
        snprintf(tx, sizeof(tx), "error %d", i);
        dbreg_err_note("default", zn, 0xFFFFFFFFu, tx);
    }
    dbreg_err_stats(&n, &noted, &dropped);
    CHECK(n == 512 && dropped == 600 - 512);
    CHECK(!dbreg_err_get("default", "z0000.test.", 0xFFFFFFFFu, out, sizeof(out)) && !dbreg_err_get("default", "z0087.test.", 0xFFFFFFFFu, out, sizeof(out)));      /* (the oldest 88) */
    CHECK(dbreg_err_get("default", "z0088.test.", 0xFFFFFFFFu, out, sizeof(out)) && strcmp(out, "error 88") == 0);
    CHECK(dbreg_err_get("default", "z0599.test.", 0xFFFFFFFFu, out, sizeof(out)) && strcmp(out, "error 599") == 0);
    /* forgetting frees the slots for newer texts and the index stays right (tombstones) */
    for (int i = 100; i < 200; i++) {
        char zn[32];
        snprintf(zn, sizeof(zn), "z%04d.test.", i);
        dbreg_err_note("default", zn, 0xFFFFFFFFu, NULL);
    }
    dbreg_err_stats(&n, &noted, &dropped);
    CHECK(n == 412);
    bool ok = true;
    for (int i = 88; i < 600; i++) {
        char zn[32];
        snprintf(zn, sizeof(zn), "z%04d.test.", i);
        const bool want = i < 100 || i >= 200;
        ok = ok && dbreg_err_get("default", zn, 0xFFFFFFFFu, out, sizeof(out)) == want;
    }
    CHECK(ok);
    /* a store that keeps the texts in a file: the ring answers first, the sink behind it */
    static const dbreg_err_sink_t sink = { sink_put, sink_get, sink_clear };
    dbreg_err_reset_for_test();
    dbreg_err_set_sink(&sink);
    dbreg_err_note("default", "s.test.", 77, "kept in the ring and in the file");
    CHECK(g_sink_put == 1 && g_sink_zid == 77);
    CHECK(dbreg_err_get("default", "s.test.", 77, out, sizeof(out)) && strcmp(out, "kept in the ring and in the file") == 0 && g_sink_get == 0);
    CHECK(dbreg_err_get("default", "gone.test.", 4242, out, sizeof(out)) && strcmp(out, "from the err.ring file") == 0 && g_sink_get == 1);      /* (pushed out of the ring, or from before a restart) */
    CHECK(!dbreg_err_get("default", "gone.test.", 4243, out, sizeof(out)));
    CHECK(!dbreg_err_get("default", "gone.test.", 0xFFFFFFFFu, out, sizeof(out)));                                                           /* (no id: no sink) */
    dbreg_err_note("default", "s.test.", 77, NULL);
    CHECK(g_sink_clear == 1 && g_sink_zid == 77);
    /* the sink gets the name's tag and the stamp of the record with the text, and is asked with the stamp the reader has */
    dbreg_err_note_st("default", "t.test.", 78, 0x1234, "stamped");
    CHECK(g_sink_put == 2 && g_sink_zid == 78 && g_sink_stamp == 0x1234 && g_sink_tag != 0 && g_sink_tag <= 0xFFFFFFu);
    const uint32_t tag_t = g_sink_tag;
    dbreg_err_note_st("other", "t.test.", 78, 0x1234, "another view");
    CHECK(g_sink_tag != tag_t);                                                                    /* (the tag is the name of the view and the zone) */
    CHECK(dbreg_err_get_st("default", "nope.test.", 4242, 0x77, out, sizeof(out)) && g_sink_get_stamp == 0x77);
    dbreg_err_reset_for_test();
}

/* 0.7 store: the arrivals are taken by a thread of its own (the control thread is for karictl), once every few milliseconds, with no call from the test */
static void test_glue_thread(void) {
    printf("[the glue thread]\n");
    uint64_t w0, t0, z0, w1, t1, z1;
    zone_glue_stats(&w0, &t0, &z0);
    long_work_watch_set(lwp_watch);
    CHECK(zone_glue_thread_start() && zone_glue_thread_start());                      /* (a second start is the same thread) */
    zone_glue_note_arrival("default", "glue-thread.test.");
    t1 = t0;
    w1 = w0;
    for (int i = 0; i < 500 && t1 == t0 && w1 == w0; i++) {
        usleep(10000);
        zone_glue_stats(&w1, &t1, &z1);
    }
    CHECK(t1 > t0 || w1 > w0);
    long_work_watch_set(NULL);
    CHECK(atomic_load(&g_lwp_threads) == 1);                                          /* (0.8: it walks beside the queries) */
}

/* an install over a limit of the configuration (max-records of options, batch 7) is refused with its reason, and the zone keeps what it had */
static void test_install_over_limit(void) {
    printf("[TEST] DB install: a zone over max-records is refused with the reason...\n");
    server_config_t *cfg = load_conf("options { max-records 4; };\n"
                                     "view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg);
    zone_db_entry_t *e = new_entry("default", "lim.test.");
    msg_t m;
    char why[128] = "";
    zone_msg(&m, "lim.test.", 1, 3);                            /* SOA, NS, 3 A: 5 records */
    CHECK(install_msgs(e, "lim.test.", 3 + 3, &m, 1, why, sizeof(why), NULL) != 0);
    if (!strstr(why, "over a limit of the configuration")) printf("  why: '%s'\n", why);
    CHECK(strstr(why, "over a limit of the configuration") != NULL);
    zone_version_t *v = atomic_load(&e->rcu.active);
    CHECK(!v->image || v->image->n_rrs == 0);                   /* nothing was installed */
    zone_msg(&m, "lim.test.", 2, 1);                            /* SOA, NS, 1 A: 3 records */
    CHECK(install_msgs(e, "lim.test.", 1 + 3, &m, 1, why, sizeof(why), NULL) == 0);
    /* (0.7 review) no memory for the check of the limits (zone_image_check_limits() -2, through the real gate, zone_limits_gate_image()): no verdict on the zone, said so,
     * and db_zone_install_image() answers -2 (the ingest thread does not mark the version refused); with memory the same zone is refused for the limit */
    server_config_t *cfg2 = load_conf("options { max-types-per-name 1; };\n"
                                      "view \"default\" { match-clients { any; }; };\n");
    rebuild(cfg2);
    zone_db_entry_t *e2 = new_entry("default", "lim2.test.");
    zone_msg(&m, "lim2.test.", 1, 1);                           /* the apex has SOA and NS: two types */
    zone_image_test_limits_oom = true;
    CHECK(install_msgs(e2, "lim2.test.", 1 + 3, &m, 1, why, sizeof(why), NULL) != 0);
    zone_image_test_limits_oom = false;
    if (!strstr(why, "out of memory")) printf("  why: '%s'\n", why);
    CHECK(strstr(why, "out of memory checking the limits") != NULL);
    {   /* the gate itself: -2 for no memory, -1 for the limit (lim.test. holds SOA and NS at its apex, installed above) */
        const zone_image_t *img = atomic_load(&e->rcu.active)->image;
        CHECK(img != NULL);
        if (img) {
            zone_image_test_limits_oom = true;
            CHECK(zone_limits_gate_image(e, img, "the test") == -2);
            zone_image_test_limits_oom = false;
            CHECK(zone_limits_gate_image(e, img, "the test") == -1);
        }
    }
    zone_msg(&m, "lim2.test.", 1, 1);
    CHECK(install_msgs(e2, "lim2.test.", 1 + 3, &m, 1, why, sizeof(why), NULL) != 0);
    CHECK(strstr(why, "over a limit of the configuration") != NULL);
}

int main(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/karidns_dbreg.XXXXXX");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
    test_install();
    test_registry_delta();
    test_incremental_delta();
    test_shadowing();
    test_own_zone_wins();
    test_feeds_hear();
    test_view_database_none();
    test_refused_zones();
    test_refused_concurrent();
    test_dbcfg();
    test_zcfg_cache();
    test_zcfg_cache_reload();
    test_settings_interning();
    test_transfer_rules_with_data();
    test_secondary_entries();
    test_reuse_fast_path();
    test_glue_dirty_on_delete();
    test_glue_arrivals();
    test_version_numbers();
    test_glue_arrivals_in_view();
    test_dir_elements();
    test_dir_fetch_state();
    test_hot_scan_order();
    test_hot_scan_long_names();
    test_cold_no_garbage();
    test_reset_drain();
    test_walk_robust();
    test_dir_delta_in_place();
    test_dir_garbage_order();
    test_dir_hidden_and_shared();
    test_dir_hide_on_delta();
    test_dir_replaced_entry_ticks();
    test_dir_bytes_per_zone();
    test_zone_bytes();
    test_prev_db();
    test_bgload_cache();
    test_tick_kind_not_flag();
    test_signer_marks();
    test_room_on_demand();
    test_rec_told();
    test_walk_empty();                                                             /* (before the next one, which leaves a pinned total that only a round over the limit would correct) */
    test_stay_in_memory();
    test_prev_concurrent();
    test_retire_early();
    test_evict_drops_ixfr_history();
    test_zone_fixed_charge();
    test_entry_core_ext();
    test_error_ring();
    test_alias_notices();
    test_concurrent();
    test_glue_thread();
    test_install_over_limit();
    gc_snapshot_wait_idle();      /* join the cleanup threads: none is left running (or leaked, for ThreadSanitizer) at exit */
    free(g_names);
    /* Remove the scratch directory in-process: the detached snapshot GC threads of test_concurrent may still be starting
     * or exiting here, and fork() from a multi-threaded process (as system("rm -rf") did) deadlocks under ASan on FreeBSD:
     * the ASan fork handler holds the allocator lock while waiting for the rtld lock, which a starting thread holds while
     * waiting for the allocator lock. */
    if (nftw(g_dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS) != 0) { /* leave the directory */ }
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) return 1;
    printf("=== test_db_registry: all checks passed ===\n");
    return 0;
}
