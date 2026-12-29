/*
 * test_db_sqlite3.c - the SQLite3 driver (dns_db_sqlite3.c, dns_db_driver.h) and the dump of karidns-dbloader
 * (karidns_dbloader.c, included below with its main() renamed).
 *
 * The databases are made with the sqlite3 library in a private temporary directory, with the PowerDNS 5.1 column list
 * of tests/db/pdns_schema.sqlite3.sql (our own DDL).  Cases: WAL required, "file:" refused, '%65' taken literally,
 * UTF-8 path, missing column / table, extra column ignored, NULL ttl / prio / ordername / type, disabled rows, an
 * embedded NUL (with the row id in the message), bulk scan == per-zone scans, snapshot isolation against a concurrent
 * writer, busy handling, changes_since, and the dump: a zone with cryptokeys but without PRESIGNED fails, SLAVE zones
 * and bad names are reported, the whole stream passes the Backend state machine.
 *
 * Usage: test_db_sqlite3 [tests/db]   (the directory of pdns_schema.sqlite3.sql)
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
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <syslog.h>

#ifdef KARIDNS_DB_SQLITE3

#include <sqlite3.h>

/* the reallocs of the loader can be made to fail (ut_realloc_fail: the next one that many calls from now; 0 = never), for the out-of-memory paths of the signer-wait reads */
static unsigned ut_realloc_fail;
static void *ut_realloc(void *p, size_t n) {
    if (ut_realloc_fail && --ut_realloc_fail == 0) return NULL;
    return realloc(p, n);
}
#define CAT_BIG 3                                /* (0.8 A10: a catalog of 3 members is "big" here, and 300 ms is its bound: test_catalog_loader()) */
#define CAT_REGEN_MS 300
/* the loader's monotonic clock, which a test can hold still (test_catalog_loader()): the bound of CAT_REGEN_MS is then passed by moving the clock, not by the speed of the host */
#include "dns_utils.h"
static int64_t ut_clock_held, ut_clock_ahead;      /* held: the time the clock stands at (0: it runs, `ahead` ms in front of the real one) */
static int64_t ut_mono_ms(void) { return ut_clock_held ? ut_clock_held : dns_mono_ms() + ut_clock_ahead; }
#define dns_mono_ms ut_mono_ms
#define main dbloader_main
#define realloc ut_realloc
#include "../src/db/karidns_dbloader.c"
/* changes_since() takes a position: a fresh one at a cursor */
#define CSPOS(n) (&(db_change_pos_t){ .cursor = (n) })
#undef realloc
#undef main

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_HAS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || !strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" lacks \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)

static char g_dir[400];             /* private temporary directory */
static char g_schema[600];          /* path of the schema fixture */
static char *g_schema_sql;

/* ------------------------------------------------------------------ helpers */
/* the CPU time of this thread in ms: for a check that work is cheap (an index, a linear pass).  A loaded host stretches the wall clock, this hardly (a VM can count stolen time in it) */
static double thread_cpu_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return (double)t.tv_sec * 1000.0 + (double)t.tv_nsec / 1e6;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) {
        free(b);
        b = NULL;
    }
    if (b) b[n] = '\0';
    fclose(f);
    return b;
}

static void rm_tree(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char p[1024];
        snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
        unlink(p);
    }
    closedir(d);
    rmdir(dir);
}

static sqlite3 *raw_open(const char *path, int flags) {
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, flags, NULL);
    if (rc != SQLITE_OK) {
        printf("  [FAIL] cannot open %s: %s\n", path, db ? sqlite3_errmsg(db) : "?");
        g_failed++;
    }
    return db;
}

static bool raw_exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        printf("  [FAIL] sql error: %s\n    %.200s\n", err ? err : "?", sql);
        g_failed++;
        sqlite3_free(err);
        return false;
    }
    return true;
}

/* sqlite3_vmprintf() format (%Q): not a printf format */
static void sqlf(sqlite3 *db, const char *fmt, ...) {
    char *q;
    va_list ap;
    va_start(ap, fmt);
    q = sqlite3_vmprintf(fmt, ap);
    va_end(ap);
    raw_exec(db, q);
    sqlite3_free(q);
}

/* a new database file in WAL mode with the schema; returns an open read-write handle */
static sqlite3 *make_db(const char *name, char *path_out, size_t cap) {
    snprintf(path_out, cap, "%s/%s", g_dir, name);
    sqlite3 *db = raw_open(path_out, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    if (db) raw_exec(db, g_schema_sql);
    return db;
}

static void add_zone(sqlite3 *db, int64_t id, const char *name, const char *type) {
    sqlf(db, "INSERT INTO domains (id, name, type) VALUES (%lld, %Q, %Q)", (long long)id, name, type);
}

/* ttl / prio < 0: NULL */
static void add_rec(sqlite3 *db, int64_t id, int64_t dom, const char *name, const char *type, const char *content,
                    int64_t ttl, int64_t prio, int disabled, const char *ordername) {
    char t[32], p[32];
    if (ttl < 0) strcpy(t, "NULL"); else snprintf(t, sizeof(t), "%lld", (long long)ttl);
    if (prio < 0) strcpy(p, "NULL"); else snprintf(p, sizeof(p), "%lld", (long long)prio);
    sqlf(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername) "
             "VALUES (%lld, %lld, %Q, %Q, %Q, %s, %s, %d, %Q)",
         (long long)id, (long long)dom, name, type, content, t, p, disabled, ordername);
}

static const char *SOA_K = "ns1.k.test hostmaster.k.test 7 7200 3600 1209600 300";

/* a small valid zone: SOA, NS, A */
static void add_simple_zone(sqlite3 *db, int64_t zid, int64_t first_rec, const char *name) {
    char n[300], c[400];
    add_zone(db, zid, name, "NATIVE");
    snprintf(c, sizeof(c), "ns1.%s hostmaster.%s 7 7200 3600 1209600 300", name, name);
    add_rec(db, first_rec, zid, name, "SOA", c, 3600, -1, 0, NULL);
    snprintf(c, sizeof(c), "ns1.%s", name);
    add_rec(db, first_rec + 1, zid, name, "NS", c, 3600, -1, 0, NULL);
    snprintf(n, sizeof(n), "ns1.%s", name);
    add_rec(db, first_rec + 2, zid, n, "A", "192.0.2.1", 300, -1, 0, NULL);
}

static db_conn_t *open_driver(const char *path, unsigned busy_ms, char *err, size_t errlen, int *rc_out) {
    db_conn_t *c = NULL;
    db_source_t src = { "sqlite3", path, NULL, NULL, busy_ms, false };
    int rc = db_driver_sqlite3.open(&c, &src, err, errlen);
    if (rc_out) *rc_out = rc;
    return c;
}

/* ---- collectors */
typedef struct { int64_t did, id, ttl, prio; bool ttl_null, prio_null, disabled; char *name, *type, *content, *ordername; } rec_t;
typedef struct { rec_t *v; size_t n, cap; } recs_t;

static char *dupn(const char *s) { return s ? strdup(s) : NULL; }

static int rec_collect(void *ud, int64_t did, const db_record_row_t *r) {
    recs_t *a = ud;
    if (a->n >= a->cap) {
        a->cap = a->cap ? a->cap * 2 : 16;
        a->v = realloc(a->v, a->cap * sizeof(rec_t));
    }
    rec_t *x = &a->v[a->n++];
    x->did = did; x->id = r->id; x->ttl = r->ttl; x->prio = r->prio;
    x->ttl_null = r->ttl_null; x->prio_null = r->prio_null; x->disabled = r->disabled;
    x->name = dupn(r->name); x->type = dupn(r->type); x->content = dupn(r->content); x->ordername = dupn(r->ordername);
    return 0;
}

static void recs_free(recs_t *a) {
    for (size_t i = 0; i < a->n; i++) {
        free(a->v[i].name); free(a->v[i].type); free(a->v[i].content); free(a->v[i].ordername);
    }
    free(a->v);
    memset(a, 0, sizeof(*a));
}

static bool str_eq(const char *a, const char *b) { return (a == NULL && b == NULL) || (a && b && strcmp(a, b) == 0); }

typedef struct { int64_t id[64]; char *name[64]; char *type[64]; char *soa[64]; size_t n; } zl_t;

static int zl_collect(void *ud, const db_zone_row_t *z) {
    zl_t *l = ud;
    if (l->n >= 64) return 1;
    l->id[l->n] = z->id;
    l->name[l->n] = dupn(z->name);
    l->type[l->n] = dupn(z->type);
    l->soa[l->n] = dupn(z->soa_content);
    l->n++;
    return 0;
}

static int stop_zone(void *ud, const db_zone_row_t *z) { (void)ud; (void)z; return 1; }

static void zl_free(zl_t *l) {
    for (size_t i = 0; i < l->n; i++) { free(l->name[i]); free(l->type[i]); free(l->soa[i]); }
    l->n = 0;
}

typedef struct { size_t n; int64_t first_dom; } cnt_t;
static int count_meta(void *ud, const db_meta_row_t *m) { cnt_t *c = ud; if (!c->n) c->first_dom = m->domain_id; c->n++; return 0; }
static int stop_rec(void *ud, int64_t did, const db_record_row_t *r) { (void)did; (void)r; (*(size_t *)ud)++; return 1; }
typedef struct { int64_t v[16]; size_t n; } keys_t;
static int collect_key(void *ud, int64_t id) { keys_t *k = ud; if (k->n < 16) k->v[k->n++] = id; return 0; }
typedef struct { uint64_t seq[16]; int64_t dom[16]; size_t n; } chg_t;
static int collect_chg(void *ud, const db_change_row_t *r) { chg_t *c = ud; if (c->n < 16) { c->seq[c->n] = r->seq; c->dom[c->n] = r->domain_id; c->n++; } return 0; }

/* ------------------------------------------------------------------ 1. opening */
static void test_open(void) {
    printf("open\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("plain.db", path, sizeof(path));
    int rc;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK_MSG(rc == 0 && c, "open: %s", err);
    if (c) {
        db_schema_info_t si;
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0);
        CHECK(!si.has_changes);
        CHECK(db_driver_sqlite3.wait_fd(c) == -1);
        bool changed = true;
        CHECK(db_driver_sqlite3.drain_notifications(c, &changed) == 0 && !changed);
        db_status_t st = { 1, true, NULL, "ns1", NULL };
        CHECK(db_driver_sqlite3.report_status(c, &st) == 0);
        db_driver_sqlite3.close(c);
    }
    /* the journal mode must already be WAL */
    raw_exec(db, "PRAGMA journal_mode=DELETE");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    CHECK_HAS(err, "WAL");
    CHECK_HAS(err, "journal_mode=delete");

    /* paths that are refused */
    c = open_driver("file:/tmp/x.db", 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    CHECK_HAS(err, "file:");
    c = open_driver("file:x.db?mode=ro", 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    c = open_driver("", 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    c = open_driver(":memory:", 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    c = open_driver(NULL, 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    /* a file that is not there is not created */
    snprintf(path, sizeof(path), "%s/absent.db", g_dir);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
    CHECK(access(path, F_OK) != 0);
    /* a file that is not a database */
    snprintf(path, sizeof(path), "%s/garbage.db", g_dir);
    FILE *f = fopen(path, "wb");
    if (f) { fputs("this is not a database file, only text that is long enough to have a header....................\n", f); fclose(f); }
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(rc == -1 && !c);
}

/* the file name is used byte for byte: '%65' is not 'e', a UTF-8 name works, "./file:" is an ordinary name */
static void test_paths(void) {
    printf("paths\n");
    char path[600], decoy[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("a%65b.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "literal.test");
    sqlite3_close(db);
    db = make_db("aeb.db", decoy, sizeof(decoy));
    add_simple_zone(db, 1, 1, "decoy.test");
    sqlite3_close(db);
    int rc;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK_MSG(rc == 0 && c, "%s", err);
    if (c) {
        zl_t l = {0};
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
        CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0);
        CHECK(l.n == 1 && l.name[0] && strcmp(l.name[0], "literal.test") == 0);
        zl_free(&l);
        db_driver_sqlite3.close(c);
    }
    db = make_db("zone-\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "utf8.test");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK_MSG(rc == 0 && c, "%s", err);
    if (c) {
        zl_t l = {0};
        CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0 && l.n == 1 && strcmp(l.name[0], "utf8.test") == 0);
        zl_free(&l);
        db_driver_sqlite3.close(c);
    }
    /* a name that merely contains "file:" later is a plain path */
    db = make_db("file:plain.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "colon.test");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK_MSG(rc == 0 && c, "%s", err);
    if (c) db_driver_sqlite3.close(c);
}

/* ------------------------------------------------------------------ 2. schema */
static void test_schema(void) {
    printf("schema\n");
    char path[600], err[DB_ERRLEN];
    int rc;
    /* a missing column */
    sqlite3 *db = raw_open((snprintf(path, sizeof(path), "%s/nocol.db", g_dir), path), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    raw_exec(db, "PRAGMA journal_mode=WAL;"
                 "CREATE TABLE domains (id INTEGER PRIMARY KEY, name TEXT, type TEXT, master TEXT, catalog TEXT);"
                 "CREATE TABLE records (id INTEGER PRIMARY KEY, domain_id INT, name TEXT, type TEXT, content TEXT, ttl INT,"
                 " disabled INT, ordername TEXT);"           /* no prio */
                 "CREATE TABLE domainmetadata (id INTEGER PRIMARY KEY, domain_id INT, kind TEXT, content TEXT);"
                 "CREATE TABLE cryptokeys (id INTEGER PRIMARY KEY, domain_id INT);");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(rc == 0 && c);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == -1);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "records");
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "prio");
        db_driver_sqlite3.close(c);
    }
    /* a missing table */
    db = raw_open((snprintf(path, sizeof(path), "%s/notable.db", g_dir), path), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    raw_exec(db, "PRAGMA journal_mode=WAL; CREATE TABLE domains (id INTEGER PRIMARY KEY, name TEXT, type TEXT, master TEXT, catalog TEXT);");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == -1);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "records");
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "missing");
        db_driver_sqlite3.close(c);
    }
    /* PowerDNS' own column names are matched case-insensitively and extra columns are ignored */
    db = make_db("extra.db", path, sizeof(path));
    raw_exec(db, "ALTER TABLE records ADD COLUMN extra_col TEXT DEFAULT 'x'");
    raw_exec(db, "ALTER TABLE domains ADD COLUMN another INT");
    raw_exec(db, "CREATE TABLE unrelated (a INT)");
    add_simple_zone(db, 1, 1, "extra.test");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
        recs_t a = {0};
        CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
        CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0 && a.n == 3);
        CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
        recs_free(&a);
        db_driver_sqlite3.close(c);
    }
}

/* ------------------------------------------------------------------ 3. rows */
static void test_rows(void) {
    printf("rows\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("rows.db", path, sizeof(path));
    add_zone(db, 1, "r.test", "NATIVE");
    add_rec(db, 1, 1, "r.test", "SOA", SOA_K, 3600, -1, 0, NULL);
    add_rec(db, 2, 1, "mx.r.test", "MX", "mail.r.test", -1, 10, 0, "ABCD");        /* NULL ttl, prio 10 */
    add_rec(db, 3, 1, "off.r.test", "A", "192.0.2.9", 60, -1, 1, NULL);            /* disabled */
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername)"
                 " VALUES (4, 1, 'ent.r.test', NULL, NULL, NULL, NULL, 0, 'HASH')");                /* ENT row */
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername)"
                 " VALUES (5, 1, 'nd.r.test', 'A', '192.0.2.5', 30, 0, NULL, NULL)");               /* disabled NULL */
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername)"
                 " VALUES (6, 1, 'str.r.test', 'TXT', '', 5, 0, 0, '')");                           /* empty strings stay empty */
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    recs_t a = {0};
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0);
    CHECK_MSG(a.n == 6, "%zu rows", a.n);
    if (a.n == 6) {
        CHECK(a.v[0].did == 1 && a.v[0].id == 1 && str_eq(a.v[0].type, "SOA") && !a.v[0].ttl_null && a.v[0].ttl == 3600);
        CHECK(a.v[0].prio_null && a.v[0].ordername == NULL && !a.v[0].disabled);
        CHECK(a.v[1].ttl_null && !a.v[1].prio_null && a.v[1].prio == 10 && str_eq(a.v[1].ordername, "ABCD"));
        CHECK(a.v[2].disabled);
        CHECK(a.v[3].type == NULL && a.v[3].content == NULL && a.v[3].ttl_null && a.v[3].prio_null && str_eq(a.v[3].ordername, "HASH"));
        CHECK(a.v[4].disabled);        /* NULL disabled: PowerDNS reads "disabled=0" only */
        CHECK(str_eq(a.v[5].content, "") && str_eq(a.v[5].ordername, "") && a.v[5].prio == 0 && !a.v[5].prio_null);
    }
    recs_free(&a);
    /* a callback that stops the scan */
    size_t seen = 0;
    CHECK(db_driver_sqlite3.scan_records(c, NULL, stop_rec, &seen) == DB_STOPPED && seen == 1);
    /* the statement is reusable after a stop */
    CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0 && a.n == 6);
    recs_free(&a);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
}

/* an embedded NUL is an error that names the table and the row id */
static void test_nul(void) {
    printf("embedded NUL\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("nul.db", path, sizeof(path));
    add_zone(db, 1, "n.test", "NATIVE");
    add_rec(db, 1, 1, "n.test", "SOA", SOA_K, 3600, -1, 0, NULL);
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled)"
                 " VALUES (42, 1, 'n.test', 'TXT', 'a' || char(0) || 'b', 5, 0, 0)");
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled)"
                 " VALUES (43, 1, 'n' || char(0) || 'x.test', 'A', '192.0.2.1', 5, 0, 0)");
    raw_exec(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (77, 1, 'ALSO-NOTIFY', '192.0.2.1' || char(0))");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    recs_t a = {0};
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    int rc = db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a);
    CHECK_MSG(rc == DB_ERR_DATA, "a NUL in a cell is what the database has, not a database that cannot be read: %d", rc);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "records");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "id 42");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "content");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "NUL");
    CHECK_MSG(a.n == 1, "the rows before the bad one were delivered, the bad one was not (%zu)", a.n);
    recs_free(&a);
    /* per-zone scan: the same */
    int64_t one = 1;
    CHECK(db_driver_sqlite3.scan_records(c, &one, rec_collect, &a) == DB_ERR_DATA);
    recs_free(&a);
    cnt_t cn = {0};
    CHECK(db_driver_sqlite3.scan_metadata(c, NULL, count_meta, &cn) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "domainmetadata");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "id 77");
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);

    /* a NUL in a name of the zone list */
    db = raw_open(path, SQLITE_OPEN_READWRITE);
    raw_exec(db, "DELETE FROM records; DELETE FROM domainmetadata;");
    raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (9, 'z' || char(0) || '.test', 'NATIVE')");
    sqlite3_close(db);
    c = open_driver(path, 0, err, sizeof(err), NULL);
    if (c) {
        zl_t l = {0};
        CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == DB_ERR_DATA);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "domains");
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "id 9");
        zl_free(&l);
        db_driver_sqlite3.close(c);
    }
}

static int l2_apex_count(void *ud, const db_apex_row_t *r) { (void)r; ((cnt_t *)ud)->n++; return 0; }

/* L2: SQLite is dynamically typed.  A TEXT or REAL cell where the schema has an integer must fail the zone, not read as 0 or as a cut
 * number (TEXT 'false' in disabled used to mean "enabled" for the loader while the SQL joins' `disabled = 0` saw a disabled row); NULL
 * stays what it was (ttl / prio unset, disabled).  The error names the table, the row and the column. */
static void test_column_types(void) {
    printf("column types: a cell that is not an integer fails the zone\n");
    static const struct { const char *set; const char *col; } bad[] = {
        { "disabled = 'false'",   "disabled" },
        { "disabled = 0.5",       "disabled" },
        { "ttl = 'abc'",          "ttl" },
        { "ttl = 3.5",            "ttl" },
        { "prio = 'x'",           "prio" },
        { "domain_id = 'two'",    "domain_id" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char path[600], err[DB_ERRLEN], sql[200];
        { char fp[700]; snprintf(fp, sizeof(fp), "%s/coltype.db", g_dir); unlink(fp); strlcat(fp, "-wal", sizeof(fp)); unlink(fp); fp[strlen(fp) - 4] = 0; strlcat(fp, "-shm", sizeof(fp)); unlink(fp); }   /* a new file for every case */
        sqlite3 *db = make_db("coltype.db", path, sizeof(path));
        CHECK(db != NULL);
        if (!db) return;
        add_zone(db, 1, "t.test", "NATIVE");
        add_rec(db, 1, 1, "t.test", "SOA", SOA_K, 3600, -1, 0, NULL);
        add_rec(db, 77, 1, "www.t.test", "A", "192.0.2.1", 300, -1, 0, NULL);
        snprintf(sql, sizeof(sql), "UPDATE records SET %s WHERE id = 77", bad[i].set);
        raw_exec(db, sql);
        sqlite3_close(db);
        db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
        CHECK(c != NULL);
        if (!c) continue;
        recs_t a = {0};
        int rc = db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a);
        CHECK_MSG(rc == DB_ERR_DATA, "%s: scan_records: %d (want DB_ERR_DATA)", bad[i].set, rc);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "records");
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "id 77");
        CHECK_HAS(db_driver_sqlite3.errmsg(c), bad[i].col);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "not an integer");
        recs_free(&a);
        if (strcmp(bad[i].col, "domain_id") != 0) {                 /* the per-zone scan finds a row by its domain_id: this one is not found */
            int64_t one = 1;
            CHECK(db_driver_sqlite3.scan_records(c, &one, rec_collect, &a) == DB_ERR_DATA);
            recs_free(&a);
        }
        db_driver_sqlite3.close(c);
    }
    /* NULLs keep their meaning: ttl and prio unset, disabled rows are not an error */
    {
        char path[600], err[DB_ERRLEN];
        sqlite3 *db = make_db("coltype_null.db", path, sizeof(path));
        CHECK(db != NULL);
        if (!db) return;
        add_zone(db, 1, "t.test", "NATIVE");
        add_rec(db, 1, 1, "t.test", "SOA", SOA_K, 3600, -1, 0, NULL);
        add_rec(db, 2, 1, "n.t.test", "A", "192.0.2.2", -1, -1, 0, NULL);
        raw_exec(db, "UPDATE records SET disabled = NULL WHERE id = 2");
        sqlite3_close(db);
        db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
        CHECK(c != NULL);
        if (c) {
            recs_t a = {0};
            CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0 && a.n == 2);
            CHECK(a.n == 2 && a.v[1].ttl_null && a.v[1].prio_null && a.v[1].disabled);
            recs_free(&a);
            db_driver_sqlite3.close(c);
        }
    }
    /* scan_apex: a TEXT domain_id or ttl of an apex row */
    {
        char path[600], err[DB_ERRLEN];
        sqlite3 *db = make_db("coltype_apex.db", path, sizeof(path));
        CHECK(db != NULL);
        if (!db) return;
        add_zone(db, 1, "t.test", "NATIVE");
        add_rec(db, 1, 1, "t.test", "SOA", SOA_K, 3600, -1, 0, NULL);
        add_rec(db, 2, 1, "t.test", "NS", "ns1.t.test", 3600, -1, 0, NULL);
        raw_exec(db, "UPDATE records SET ttl = 'soon' WHERE id = 2");
        sqlite3_close(db);
        db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
        CHECK(c != NULL);
        if (c) {
            CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
            cnt_t cn = {0};
            CHECK(db_driver_sqlite3.scan_apex(c, NULL, l2_apex_count, &cn) == DB_ERR_DATA);
            CHECK_HAS(db_driver_sqlite3.errmsg(c), "id 2");
            CHECK_HAS(db_driver_sqlite3.errmsg(c), "ttl");
            CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
            db_driver_sqlite3.close(c);
        }
    }
}

/* L2: a bad SOA cell in the zone list is reported with the id of the SOA row (the table the message names), not the id of the domain */
static void test_zone_soa_cell_error(void) {
    printf("zone list: the error of a bad SOA cell names the SOA row\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("soacell.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    add_zone(db, 9, "z.test", "NATIVE");
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled)"
                 " VALUES (55, 9, 'z.test', 'SOA', 'a' || char(0) || 'b', 5, 0, 0)");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    zl_t l = {0};
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "records id 55");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "content");
    zl_free(&l);
    CHECK(db_driver_sqlite3.find_zone(c, "z.test", zl_collect, &l) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "records id 55");
    zl_free(&l);
    db_driver_sqlite3.close(c);
}

/* L2: the loader's connection does not trust the schema of a file other users can write: a view that calls a function not marked
 * SQLITE_INNOCUOUS is refused, where a connection with the default setting reads it.  The function is registered for every new connection
 * (sqlite3_auto_extension), the driver's included; SQLite has no built-in function that is neither innocuous nor direct-only. */
#ifdef SQLITE_DBCONFIG_TRUSTED_SCHEMA
static void l2_unsafe_fn(sqlite3_context *ctx, int n, sqlite3_value **v) { (void)n; (void)v; sqlite3_result_text(ctx, "x", -1, SQLITE_STATIC); }
static int l2_ext_init(sqlite3 *db, char **err, const sqlite3_api_routines *api) {
    (void)err; (void)api;
    return sqlite3_create_function(db, "l2_unsafe", 0, SQLITE_UTF8, NULL, l2_unsafe_fn, NULL, NULL);
}
#endif
static void test_trusted_schema(void) {
    printf("open: trusted_schema is off for the loader's connection\n");
#ifdef SQLITE_DBCONFIG_TRUSTED_SCHEMA
    char path[600], err[DB_ERRLEN];
    CHECK(sqlite3_auto_extension((void (*)(void))l2_ext_init) == SQLITE_OK);
    sqlite3 *db = make_db("trusted.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) { sqlite3_cancel_auto_extension((void (*)(void))l2_ext_init); return; }
    add_simple_zone(db, 1, 10, "s1.test");
    raw_exec(db, "CREATE VIEW karidns_profiles AS SELECT 'p1' AS name, l2_unsafe() AS settings");
    int on = -1;
    CHECK(sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, -1, &on) == SQLITE_OK && on == 1);   /* the default is on */
    CHECK(sqlite3_exec(db, "SELECT name, settings FROM karidns_profiles", NULL, NULL, NULL) == SQLITE_OK);   /* so the view is read by a default connection */
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (c) {
        /* the schema check looks at the table (PRAGMA table_info expands the view): refused, not read */
        int rc = db_driver_sqlite3.check_schema(c, NULL);
        CHECK_MSG(rc != 0, "the view that calls an unsafe function is refused (rc %d)", rc);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "unsafe use of");
        db_driver_sqlite3.close(c);
    }
    sqlite3_cancel_auto_extension((void (*)(void))l2_ext_init);
#endif
}

/* ------------------------------------------------------------------ 3b. find_zone is an index search */
/* "WHERE d.name COLLATE NOCASE = ?1 OR d.name COLLATE NOCASE = ?2" made SQLite scan all of domains (SCAN d: 8,400 pages and 60 ms at
 * 1,000,000 zones); the IN list is a SEARCH on name_index.  With 200,000 zones a scan costs 10 ms or more, a search microseconds: 300
 * lookups of a missing and of an existing name must stay far below the time of even a handful of scans. */
/* list_zones / find_zone: the SOA of a zone with several enabled SOA rows is the one with the smallest records.id, whatever order the
 * rows were written in (the PostgreSQL driver's test_zone_soa() checks the same rule); disabled rows, other owners and other zones'
 * rows are not used */
static void test_zone_soa_rows(void) {
    printf("zone list: the apex SOA\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("zonesoa.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    for (int i = 1; i <= 6; i++) {
        char n[32];
        snprintf(n, sizeof(n), "e%d.test", i);
        add_zone(db, i, n, i == 2 ? "SLAVE" : "NATIVE");
    }
    /* e1: the rows were written in the order of ids 9, 3, 5 (3 is the smallest enabled one; 2 is disabled) */
    add_rec(db, 9, 1, "e1.test", "SOA", "soa-e1-9", 60, -1, 0, NULL);
    add_rec(db, 3, 1, "e1.test", "SOA", "soa-e1-3", 60, -1, 0, NULL);
    add_rec(db, 5, 1, "e1.test", "SOA", "soa-e1-5", 60, -1, 0, NULL);
    add_rec(db, 2, 1, "e1.test", "SOA", "soa-e1-off", 60, -1, 1, NULL);
    add_rec(db, 4, 1, "sub.e1.test", "SOA", "soa-e1-sub", 60, -1, 0, NULL);          /* not the apex */
    /* e3: only a disabled SOA; e5: a row of zone 3 carries e5's name (not used); records.name is compared exactly (BINARY: the owner in capitals is not the apex), the PostgreSQL driver falls back to the case-insensitive comparison when no exact SOA exists - a data error either way */
    add_rec(db, 12, 3, "e3.test", "SOA", "soa-e3-off", 60, -1, 1, NULL);
    add_rec(db, 13, 3, "e5.test", "SOA", "soa-e5-other-zone", 60, -1, 0, NULL);
    add_rec(db, 16, 5, "E5.TEST", "SOA", "soa-e5-ci", 60, -1, 0, NULL);
    add_rec(db, 17, 5, "e5.test", "SOA", "soa-e5-exact", 60, -1, 0, NULL);
    add_rec(db, 18, 6, "e6.test", "SOA", "soa-e6", 60, -1, 0, NULL);
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    static const char *const want[6] = { "soa-e1-3", NULL, NULL, NULL, "soa-e5-exact", "soa-e6" };
    zl_t l = {0};
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0 && l.n == 6);
    for (size_t i = 0; i < l.n && i < 6; i++) {
        CHECK_MSG(l.id[i] == (int64_t)i + 1, "position %zu is zone %lld", i, (long long)l.id[i]);
        CHECK_MSG(str_eq(l.soa[i], want[i]), "zone %zu: SOA '%s', expected '%s'", i + 1, l.soa[i] ? l.soa[i] : "(none)", want[i] ? want[i] : "(none)");
    }
    CHECK(l.n > 1 && strcmp(l.type[1], "SLAVE") == 0);
    zl_free(&l);
    static const char *const ask[] = { "e1.test", "E1.TEST.", "e3.test", "e5.test", "e6.test." };
    static const int askid[] = { 1, 1, 3, 5, 6 };
    for (size_t k = 0; k < sizeof(ask) / sizeof(ask[0]); k++) {
        CHECK(db_driver_sqlite3.find_zone(c, ask[k], zl_collect, &l) == 0 && l.n == 1 && l.id[0] == askid[k]);
        CHECK_MSG(l.n == 1 && str_eq(l.soa[0], want[askid[k] - 1]), "find_zone %s: SOA '%s'", ask[k], l.n && l.soa[0] ? l.soa[0] : "(none)");
        zl_free(&l);
    }
    {   /* a name longer than any domain name: no zone, no error (the two spellings are made in a buffer of 1100 bytes) */
        char longname[2100];
        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        CHECK(db_driver_sqlite3.find_zone(c, longname, zl_collect, &l) == 0 && l.n == 0);
        zl_free(&l);
        longname[1090] = '\0';                                                      /* the longest that fits: asked, nothing found */
        CHECK(db_driver_sqlite3.find_zone(c, longname, zl_collect, &l) == 0 && l.n == 0);
        zl_free(&l);
    }
    db_driver_sqlite3.close(c);
}

static void test_find_zone_index(void) {
    printf("find_zone uses the index on domains.name (200,000 zones)\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("findidx.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    raw_exec(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000) "
                 "INSERT INTO domains (id, name, type) SELECT i, 'z' || i || '.test', 'NATIVE' FROM n");
    raw_exec(db, "ANALYZE");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    const double t0 = thread_cpu_ms();
    int found = 0, wrong = 0;
    for (int i = 0; i < 300; i++) {
        char nm[64];
        zl_t l = {0};
        snprintf(nm, sizeof(nm), "nosuch%d.test.", i);
        if (db_driver_sqlite3.find_zone(c, nm, zl_collect, &l) != 0 || l.n != 0) wrong++;
        zl_free(&l);
        snprintf(nm, sizeof(nm), "Z%d.TEST", 150000 + i);
        if (db_driver_sqlite3.find_zone(c, nm, zl_collect, &l) != 0 || l.n != 1 || l.id[0] != 150000 + i) wrong++;
        else found++;
        zl_free(&l);
    }
    const double ms = thread_cpu_ms() - t0;
    CHECK(wrong == 0 && found == 300);
    CHECK_MSG(ms < 1000.0, "600 find_zone calls took %.0f ms of CPU (an index search takes a few ms; a scan of domains about 6 s)", ms);
    db_driver_sqlite3.close(c);
}

/* ------------------------------------------------------------------ 4. zone list, bulk == per zone, keys */
static void test_scans(void) {
    printf("zone list, bulk and per-zone scans, metadata, keys\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("scans.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "one.test");
    add_simple_zone(db, 2, 4, "two.test");
    add_zone(db, 3, "three.test", "SLAVE");                      /* no records at all */
    add_simple_zone(db, 4, 7, "four.test");
    raw_exec(db, "UPDATE records SET disabled = 1 WHERE id = 7");   /* four.test: the SOA is disabled */
    add_rec(db, 10, 2, "two.test", "SOA", "ns9.two.test hm.two.test 8 1 1 1 1", 1, -1, 0, NULL);   /* second enabled SOA */
    add_rec(db, 11, 99, "orphan.test", "A", "192.0.2.77", 5, -1, 0, NULL);                          /* no such domain */
    /* rows of the zones interleaved by id: a later INSERT for the first zone has the highest id */
    add_rec(db, 12, 1, "late.one.test", "A", "192.0.2.12", 5, -1, 0, NULL);
    raw_exec(db, "UPDATE domains SET master = '192.0.2.53', catalog = 'cat.test' WHERE id = 3");
    sqlf(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (1, 2, 'PRESIGNED', '1')");
    sqlf(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (2, 1, 'ALSO-NOTIFY', '192.0.2.1')");
    sqlf(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (3, 1, 'ALSO-NOTIFY', '192.0.2.2')");
    sqlf(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (1, 4, 257, 1, 'x')");
    sqlf(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (2, 2, 256, 1, 'x')");
    sqlf(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (3, 4, 256, 1, 'x')");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);

    zl_t l = {0};
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0);
    CHECK_MSG(l.n == 4, "%zu zones (one row per domain)", l.n);
    if (l.n == 4) {
        CHECK(l.id[0] == 1 && l.id[1] == 2 && l.id[2] == 3 && l.id[3] == 4);
        CHECK(strcmp(l.name[0], "one.test") == 0 && strcmp(l.type[0], "NATIVE") == 0);
        CHECK(l.soa[0] && strncmp(l.soa[0], "ns1.one.test hostmaster.one.test 7", 34) == 0);
        CHECK(l.soa[2] == NULL);                       /* no records */
        CHECK(l.soa[3] == NULL);                       /* the SOA is disabled */
        CHECK(l.soa[1] != NULL);
    }
    zl_free(&l);

    /* B13 find_zone: the same row as the list gives, found by name (ASCII case-insensitive, one optional trailing dot) */
    CHECK(db_driver_sqlite3.find_zone(c, "TWO.Test.", zl_collect, &l) == 0 && l.n == 1);
    CHECK(l.n == 1 && l.id[0] == 2 && strcmp(l.name[0], "two.test") == 0 && l.soa[0] != NULL);   /* two enabled SOAs: one row */
    zl_free(&l);
    CHECK(db_driver_sqlite3.find_zone(c, "four.test", zl_collect, &l) == 0 && l.n == 1 && l.id[0] == 4 && l.soa[0] == NULL);
    zl_free(&l);
    CHECK(db_driver_sqlite3.find_zone(c, "three.test.", zl_collect, &l) == 0 && l.n == 1 && l.id[0] == 3 && strcmp(l.type[0], "SLAVE") == 0);
    zl_free(&l);
    CHECK(db_driver_sqlite3.find_zone(c, "nope.test", zl_collect, &l) == 0 && l.n == 0);       /* absent: no row, no error */
    CHECK(db_driver_sqlite3.find_zone(c, "one.test..", zl_collect, &l) == 0 && l.n == 0);      /* only one trailing dot is ignored */
    CHECK(db_driver_sqlite3.find_zone(c, "ne.test", zl_collect, &l) == 0 && l.n == 0);         /* no partial match */
    CHECK(db_driver_sqlite3.find_zone(c, "one.test", stop_zone, &l) == DB_STOPPED);
    CHECK(db_driver_sqlite3.find_zone(c, "one.test", zl_collect, &l) == 0 && l.n == 1 && l.id[0] == 1);   /* the statement is usable again */
    zl_free(&l);

    /* bulk == the per-zone scans one after the other (orphans only in the bulk scan) */
    recs_t bulk = {0}, per = {0};
    CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &bulk) == 0);
    for (int64_t id = 1; id <= 4; id++) CHECK(db_driver_sqlite3.scan_records(c, &id, rec_collect, &per) == 0);
    size_t nb = 0;
    for (size_t i = 0; i < bulk.n; i++) if (bulk.v[i].did != 99) nb++;
    CHECK_MSG(nb == per.n, "bulk %zu (without the orphan), per zone %zu", nb, per.n);
    size_t j = 0;
    bool same = true;
    for (size_t i = 0; i < bulk.n && same; i++) {
        if (bulk.v[i].did == 99) continue;
        if (j >= per.n) { same = false; break; }
        rec_t *p = &per.v[j++], *b = &bulk.v[i];
        same = b->did == p->did && b->id == p->id && str_eq(b->name, p->name) && str_eq(b->type, p->type) &&
               str_eq(b->content, p->content) && b->ttl == p->ttl && b->prio == p->prio && b->ttl_null == p->ttl_null &&
               b->prio_null == p->prio_null && b->disabled == p->disabled && str_eq(b->ordername, p->ordername);
    }
    CHECK(same);
    /* ORDER BY domain_id, id */
    bool sorted = true;
    for (size_t i = 1; i < bulk.n; i++)
        if (bulk.v[i].did < bulk.v[i - 1].did || (bulk.v[i].did == bulk.v[i - 1].did && bulk.v[i].id <= bulk.v[i - 1].id)) sorted = false;
    CHECK(sorted);
    recs_free(&bulk);
    recs_free(&per);
    /* the prepared statement is reused many times */
    for (int i = 0; i < 50; i++) {
        int64_t id = 1 + i % 4;
        recs_t t = {0};
        CHECK(db_driver_sqlite3.scan_records(c, &id, rec_collect, &t) == 0);
        recs_free(&t);
    }

    cnt_t cn = {0};
    CHECK(db_driver_sqlite3.scan_metadata(c, NULL, count_meta, &cn) == 0 && cn.n == 3 && cn.first_dom == 1);
    memset(&cn, 0, sizeof(cn));
    int64_t two = 2;
    CHECK(db_driver_sqlite3.scan_metadata(c, &two, count_meta, &cn) == 0 && cn.n == 1 && cn.first_dom == 2);
    keys_t k = {0};
    CHECK(db_driver_sqlite3.zones_with_keys(c, collect_key, &k) == 0);
    CHECK_MSG(k.n == 2 && k.v[0] == 2 && k.v[1] == 4, "distinct, ordered: %zu", k.n);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
}

/* ------------------------------------------------------------------ 5. snapshot and a concurrent writer */
static void test_snapshot(void) {
    printf("snapshot isolation and concurrent writer\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *w = make_db("snap.db", path, sizeof(path));
    add_simple_zone(w, 1, 1, "s1.test");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(w); return; }
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == -1);           /* already open */
    zl_t l = {0};
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0 && l.n == 1);
    zl_free(&l);
    /* the writer is not blocked by the open snapshot (WAL) and commits a new zone and a new record */
    add_simple_zone(w, 2, 4, "s2.test");
    add_rec(w, 20, 1, "x.s1.test", "A", "192.0.2.20", 5, -1, 0, NULL);
    raw_exec(w, "UPDATE records SET content = '192.0.2.99' WHERE id = 3");
    recs_t a = {0};
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0);
    CHECK_MSG(l.n == 1, "the snapshot does not see the new zone (%zu zones)", l.n);
    zl_free(&l);
    CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0);
    CHECK_MSG(a.n == 3, "the snapshot does not see the new rows (%zu)", a.n);
    bool old_content = false;
    for (size_t i = 0; i < a.n; i++) if (a.v[i].id == 3) old_content = str_eq(a.v[i].content, "192.0.2.1");
    CHECK(old_content);
    recs_free(&a);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);              /* no snapshot: nothing to do */
    /* the next snapshot sees the writer's state */
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0 && l.n == 2);
    zl_free(&l);
    CHECK(db_driver_sqlite3.scan_records(c, NULL, rec_collect, &a) == 0 && a.n == 7);
    recs_free(&a);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
    sqlite3_close(w);
}

/* ------------------------------------------------------------------ 6. busy */
static void test_busy(void) {
    printf("busy handling\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *w = make_db("busy.db", path, sizeof(path));
    add_simple_zone(w, 1, 1, "b.test");
    sqlite3_close(w);
    /* a connection in exclusive locking mode keeps the database to itself after its first write: other connections
     * get SQLITE_BUSY (here from the first read, journal_mode) once their busy timeout (150 ms) has run out */
    w = raw_open(path, SQLITE_OPEN_READWRITE);
    CHECK(raw_exec(w, "PRAGMA locking_mode=EXCLUSIVE"));
    raw_exec(w, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (1, 1, 'X', 'y')");
    int rc = 0;
    db_conn_t *c = open_driver(path, 150, err, sizeof(err), &rc);
    CHECK_MSG(rc == DB_ERR_RETRY && !c, "open while the database is locked: %d (%s)", rc, err);
    CHECK_HAS(err, "retry later");
    /* the lock goes away: the same call works */
    sqlite3_close(w);
    c = open_driver(path, 150, err, sizeof(err), &rc);
    CHECK_MSG(rc == 0 && c, "after the writer is gone: %d (%s)", rc, err);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
        CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
        zl_t l = {0};
        CHECK(db_driver_sqlite3.list_zones(c, zl_collect, &l) == 0 && l.n == 1);
        zl_free(&l);
        CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
        db_driver_sqlite3.close(c);
    }
}

/* ------------------------------------------------------------------ 7. changes_since */
static void test_changes(void) {
    printf("changes_since\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("chg.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "c.test");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && !si.has_changes);
    chg_t ch = {0};
    uint64_t last = 99;
    bool gap = true;
    CHECK(db_driver_sqlite3.changes_since(c, CSPOS(0), collect_chg, &ch, &last, &gap) == DB_ERR_UNAVAILABLE);
    CHECK(ch.n == 0);
    db_driver_sqlite3.close(c);

    /* the change log of B6 (provisional shape: seq, domain_id, changed_at) */
    raw_exec(db, "CREATE TABLE karidns_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, domain_id INTEGER NOT NULL,"
                 " changed_at INTEGER NOT NULL)");
    for (int i = 1; i <= 5; i++)
        sqlf(db, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES (%d, 1)", i % 2 + 1);
    c = open_driver(path, 0, err, sizeof(err), NULL);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_changes);
        CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
        memset(&ch, 0, sizeof(ch));
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(0), collect_chg, &ch, &last, &gap) == 0);
        CHECK(ch.n == 5 && ch.seq[0] == 1 && ch.seq[4] == 5 && last == 5 && !gap);
        memset(&ch, 0, sizeof(ch));
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(3), collect_chg, &ch, &last, &gap) == 0);
        CHECK(ch.n == 2 && ch.seq[0] == 4 && last == 5 && !gap);
        memset(&ch, 0, sizeof(ch));
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(5), collect_chg, &ch, &last, &gap) == 0 && ch.n == 0 && last == 5 && !gap);
        CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
        db_driver_sqlite3.close(c);
    }
    /* pruned rows: the log starts after `after` + 1 */
    raw_exec(db, "DELETE FROM karidns_changes WHERE seq <= 3");
    c = open_driver(path, 0, err, sizeof(err), NULL);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0);
        memset(&ch, 0, sizeof(ch));
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(1), collect_chg, &ch, &last, &gap) == 0);
        CHECK(gap && ch.n == 2 && ch.seq[0] == 4);
        db_driver_sqlite3.close(c);
    }
    /* review of 2026-12-11 R5-2 (as changes_page): no row after the cursor, and the log is below it (a cursor above the highest seq, or the log emptied) is a gap; a log at the cursor
     * is not; an empty log with no cursor is not */
    c = open_driver(path, 0, err, sizeof(err), NULL);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0);
        memset(&ch, 0, sizeof(ch));
        gap = false;
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(5), collect_chg, &ch, &last, &gap) == 0 && ch.n == 0 && !gap);       /* the log ends at the cursor */
        memset(&ch, 0, sizeof(ch));
        gap = false;
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(9), collect_chg, &ch, &last, &gap) == 0 && ch.n == 0 && gap);        /* the cursor is above the log */
        db_driver_sqlite3.close(c);
    }
    raw_exec(db, "DELETE FROM karidns_changes");
    c = open_driver(path, 0, err, sizeof(err), NULL);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0);
        memset(&ch, 0, sizeof(ch));
        gap = false;
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(5), collect_chg, &ch, &last, &gap) == 0 && ch.n == 0 && gap);        /* the log was emptied */
        memset(&ch, 0, sizeof(ch));
        gap = true;
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(0), collect_chg, &ch, &last, &gap) == 0 && ch.n == 0 && !gap);       /* nothing was ever followed */
        db_driver_sqlite3.close(c);
    }
    sqlite3_close(db);
}

/* ------------------------------------------------------------------ 7b. poll_version (B9) */
static void test_poll_version(void) {
    printf("poll_version\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("pv.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "p.test");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    uint64_t v0 = 0, v1 = 0, v2 = 0;
    bool repl = true;
    CHECK(db_driver_sqlite3.poll_version(c, &v0, &repl) == 0 && !repl);
    CHECK(db_driver_sqlite3.poll_version(c, &v1, &repl) == 0 && !repl && v1 == v0);       /* nothing committed in between */
    add_simple_zone(db, 2, 4, "q.test");                                                    /* another connection commits */
    CHECK(db_driver_sqlite3.poll_version(c, &v2, &repl) == 0 && !repl && v2 != v1);
    CHECK(db_driver_sqlite3.poll_version(c, &v1, &repl) == 0 && v1 == v2);
    /* the connection reads its own database only through the open file: renamed away, replaced by another file, deleted */
    char moved[620];
    snprintf(moved, sizeof(moved), "%s.moved", path);
    CHECK(rename(path, moved) == 0);
    CHECK(db_driver_sqlite3.poll_version(c, &v1, &repl) == 0 && repl);                      /* the name is gone */
    FILE *f = fopen(path, "w");
    if (f) fclose(f);
    CHECK(db_driver_sqlite3.poll_version(c, &v1, &repl) == 0 && repl);                      /* the name is another file */
    unlink(path);
    rename(moved, path);
    CHECK(db_driver_sqlite3.poll_version(c, &v1, &repl) == 0 && !repl);                     /* the same file again */
    db_driver_sqlite3.close(c);
    sqlite3_close(db);
}

/* ------------------------------------------------------------------ 8. the dump */
typedef struct {
    int status;
    bool stream_ok;              /* every frame passed the Backend state machine */
    char sm_reason[KDB_REASON_LEN];
    size_t n_begin, n_end, n_failed, n_data;
    char begin_name[16][80];
    char failed_name[16][80];
    char failed_reason[16][300];
    uint32_t be_zones, be_failed, be_deleted;
    bool saw_hello, saw_batch_begin, saw_batch_end;
    uint8_t *bytes;
    size_t len;
    size_t first_begin_off, first_end_off;      /* ZONE_BEGIN of the first zone .. end of its ZONE_END */
    bool have_first;
} dump_t;

static void dump_free(dump_t *d) { free(d->bytes); memset(d, 0, sizeof(*d)); }

/* byte range of the first zone's ZONE_BEGIN .. ZONE_END in the stream */
static bool first_zone_range(const dump_t *d, size_t *off, size_t *len) {
    if (!d->have_first || d->first_end_off <= d->first_begin_off) return false;
    *off = d->first_begin_off;
    *len = d->first_end_off - d->first_begin_off;
    return true;
}

/* message boundaries (12-byte header, big-endian type and body length) */
static void find_first_zone(dump_t *d) {
    size_t p = 0;
    while (p + KDB_HEADER_LEN <= d->len) {
        uint16_t type = (uint16_t)((d->bytes[p + 4] << 8) | d->bytes[p + 5]);
        uint32_t bl = ((uint32_t)d->bytes[p + 8] << 24) | ((uint32_t)d->bytes[p + 9] << 16) | ((uint32_t)d->bytes[p + 10] << 8) | d->bytes[p + 11];
        if (p + KDB_HEADER_LEN + bl > d->len) return;
        if (type == KDB_T_ZONE_BEGIN && !d->have_first) { d->first_begin_off = p; d->have_first = true; }
        p += KDB_HEADER_LEN + bl;
        if (type == KDB_T_ZONE_END && d->have_first && !d->first_end_off) { d->first_end_off = p; return; }
    }
}

static void analyze_stream(dump_t *d) {
    static uint8_t body[KDB_MAX_BODY];
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_LOADER, body, sizeof(body));
    kdb_sm_t sm;
    kdb_sm_init(&sm, NULL);
    d->stream_ok = true;
    if (kdb_framer_feed(&f, d->bytes, d->len) != KDB_OK) { d->stream_ok = false; return; }
    for (;;) {
        kdb_frame_t fr;
        kdb_rc_t rc = kdb_framer_next(&f, &fr);
        if (rc == KDB_MORE) break;
        if (rc != KDB_OK) { d->stream_ok = false; snprintf(d->sm_reason, sizeof(d->sm_reason), "%s", f.reason); return; }
        kdb_msg_t m;
        rc = kdb_sm_accept(&sm, &fr, &m);
        if (kdb_rc_is_error(rc)) { d->stream_ok = false; snprintf(d->sm_reason, sizeof(d->sm_reason), "%s", sm.reason); return; }
        switch (m.type) {
        case KDB_T_HELLO: d->saw_hello = true; break;
        case KDB_T_BATCH_BEGIN: d->saw_batch_begin = true; break;
        case KDB_T_ZONE_BEGIN:
            if (d->n_begin < 16) snprintf(d->begin_name[d->n_begin], 80, "%s", m.u.zone_begin.name);
            d->n_begin++;
            break;
        case KDB_T_ZONE_IMAGE: d->n_data++; break;
        case KDB_T_ZONE_END: d->n_end++; break;
        case KDB_T_ZONE_FAILED:
            if (d->n_failed < 16) {
                snprintf(d->failed_name[d->n_failed], 80, "%s", m.u.zone_failed.name);
                snprintf(d->failed_reason[d->n_failed], 300, "%.*s", (int)m.u.zone_failed.reason.len, m.u.zone_failed.reason.p);
            }
            d->n_failed++;
            break;
        case KDB_T_BATCH_END:
            d->saw_batch_end = true;
            d->be_zones = m.u.batch_end.n_zones;
            d->be_failed = m.u.batch_end.n_failed;
            d->be_deleted = m.u.batch_end.n_deleted;
            break;
        default: break;
        }
    }
}

static uint32_t g_threads = 1;      /* loader-threads of run_dump_mem() */

/* run the dump of `path` into memory (only_zone may be NULL) */
static void run_dump_mem(const char *path, const char *only_zone, dump_t *d) {
    memset(d, 0, sizeof(*d));
    char outp[700];
    snprintf(outp, sizeof(outp), "%s/dump.out", g_dir);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = &db_driver_sqlite3;
    x.nthreads = g_threads;
    kdb_enc_init(&x.enc);
    x.out = fopen(outp, "wb");
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    d->status = run_dump(&x, &src, only_zone);
    fclose(x.out);
    d->bytes = (uint8_t *)slurp(outp);
    FILE *f = fopen(outp, "rb");
    if (f) { fseek(f, 0, SEEK_END); d->len = (size_t)ftell(f); fclose(f); }
    analyze_stream(d);
    if (d->bytes) find_first_zone(d);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    unlink(outp);
}

static char *check_run(const char *path, bool auto_reload, int *status);
/* (test_bad_cells_many()) five zones of nine have a bad cell, one a SLAVE with a bad row that is not used */
static void dump_bad_cells(const char *path) {
    for (g_threads = 1; g_threads <= 3; g_threads += 2) {
        dump_t d;
        run_dump_mem(path, NULL, &d);
        CHECK_MSG(d.status == EXIT_ZONES_FAILED && d.stream_ok && d.n_begin == 4 && d.n_failed == 5 && d.saw_batch_end, "a dump with %u thread(s): status %d, %zu zones, %zu refused (want 4 and 5)", g_threads, d.status, d.n_begin,
                  d.n_failed);
        for (size_t i = 0; i < d.n_failed && i < 16; i++)
            CHECK_MSG(strstr(d.failed_reason[i], "NUL byte") || strstr(d.failed_reason[i], "not an integer"), "%s: '%s' (want the table, the row and the column)", d.failed_name[i], d.failed_reason[i]);
        dump_free(&d);
    }
    g_threads = 1;
    int st = -1;
    char *s = check_run(path, false, &st);
    CHECK_MSG(st == EXIT_ZONES_FAILED && strstr(s, "g3.test") && strstr(s, "column content contains a NUL byte") && strstr(s, "column ttl is not an integer") && strstr(s, "R\t9\t5\t"), "--check: status %d:\n%s", st, s);
    free(s);
}

typedef struct { int64_t did[32]; char vn[32][24]; size_t n; } dv_t;
static int collect_dv(void *ud, int64_t did, const char *vn) {
    dv_t *d = ud;
    if (d->n < 32) { d->did[d->n] = did; snprintf(d->vn[d->n], sizeof(d->vn[0]), "%s", vn); d->n++; }
    return 0;
}
typedef struct { int64_t lo, hi; size_t n; bool ordered; int64_t prev_d, prev_id; } rng_t;
static int collect_rng(void *ud, int64_t did, const db_record_row_t *r) {
    rng_t *g = ud;
    if (did < g->lo || did > g->hi) g->ordered = false;
    if (did < g->prev_d || (did == g->prev_d && r->id <= g->prev_id)) g->ordered = false;
    g->prev_d = did;
    g->prev_id = r->id;
    g->n++;
    return 0;
}

/* B6b: scan_records_range (the rows of a domain_id range, in order) and scan_domain_views (karidns_domain_views) */
static void test_range_views(void) {
    printf("scan_records_range, scan_domain_views\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("rng.db", path, sizeof(path));
    for (int i = 1; i <= 6; i++) {
        char nm[40];
        snprintf(nm, sizeof(nm), "r%d.test", i);
        add_simple_zone(db, i, i * 10, nm);                      /* 3 records each */
    }
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && !si.has_domain_views);
    dv_t dv = {0};
    CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, collect_dv, &dv) == DB_ERR_UNAVAILABLE && dv.n == 0);
    {
        int64_t one_id = 1;
        CHECK(db_driver_sqlite3.scan_domain_views_in(c, &one_id, 1, collect_dv, &dv) == DB_ERR_UNAVAILABLE && dv.n == 0);
    }
    db_driver_sqlite3.close(c);

    raw_exec(db, "CREATE TABLE karidns_domain_views (domain_id INTEGER NOT NULL, view_name VARCHAR(64) NOT NULL,"
                 " PRIMARY KEY (domain_id, view_name))");
    raw_exec(db, "INSERT INTO karidns_domain_views VALUES (4, 'b'), (2, 'a'), (2, 'B'), (5, 'a')");
    c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_domain_views);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, collect_dv, &dv) == 0);
    CHECK(dv.n == 4 && dv.did[0] == 2 && dv.did[1] == 2 && dv.did[2] == 4 && dv.did[3] == 5);
    CHECK(strcmp(dv.vn[2], "b") == 0 && strcmp(dv.vn[3], "a") == 0);        /* names are returned as stored */
    dv_t one = {0};
    int64_t id2 = 2, id3 = 3;
    CHECK(db_driver_sqlite3.scan_domain_views(c, &id2, collect_dv, &one) == 0 && one.n == 2);
    dv_t none = {0};
    CHECK(db_driver_sqlite3.scan_domain_views(c, &id3, collect_dv, &none) == 0 && none.n == 0);
    /* 0.7 scan_domain_views_in: the rows of the ids asked for, as scan_domain_views() gives them one by one, ascending domain_id; the limits of the array */
    dv_t in = {0};
    const int64_t set[4] = { 2, 3, 5, 9 };
    CHECK(db_driver_sqlite3.scan_domain_views_in(c, set, 4, collect_dv, &in) == 0);
    CHECK(in.n == 3 && in.did[0] == 2 && in.did[1] == 2 && in.did[2] == 5 && strcmp(in.vn[2], "a") == 0);
    CHECK((strcmp(in.vn[0], "B") == 0 && strcmp(in.vn[1], "a") == 0) || (strcmp(in.vn[0], "a") == 0 && strcmp(in.vn[1], "B") == 0));
    dv_t in1 = {0};
    CHECK(db_driver_sqlite3.scan_domain_views_in(c, &id2, 1, collect_dv, &in1) == 0 && in1.n == 2);
    CHECK(db_driver_sqlite3.scan_domain_views_in(c, &id2, 0, collect_dv, &in1) == -1);
    int64_t many_ids[DB_IN_MAX + 1];
    for (size_t i = 0; i < DB_IN_MAX + 1; i++) many_ids[i] = (int64_t)i + 1;
    CHECK(db_driver_sqlite3.scan_domain_views_in(c, many_ids, DB_IN_MAX + 1, collect_dv, &in1) == -1);
    dv_t inall = {0};
    CHECK(db_driver_sqlite3.scan_domain_views_in(c, many_ids, DB_IN_MAX, collect_dv, &inall) == 0 && inall.n == 4 && inall.did[3] == 5);

    rng_t g = { 2, 4, 0, true, 0, 0 };
    CHECK(db_driver_sqlite3.scan_records_range(c, 2, 4, collect_rng, &g) == 0);
    CHECK(g.n == 9 && g.ordered);
    rng_t g2 = { 5, 5, 0, true, 0, 0 };
    CHECK(db_driver_sqlite3.scan_records_range(c, 5, 5, collect_rng, &g2) == 0 && g2.n == 3 && g2.ordered);
    rng_t g3 = { 7, 9, 0, true, 0, 0 };
    CHECK(db_driver_sqlite3.scan_records_range(c, 7, 9, collect_rng, &g3) == 0 && g3.n == 0);
    rng_t g4 = { 1, 6, 0, true, 0, 0 };
    size_t stopped = 0;
    CHECK(db_driver_sqlite3.scan_records_range(c, 1, 6, stop_rec, &stopped) == DB_STOPPED && stopped == 1);
    CHECK(db_driver_sqlite3.scan_records_range(c, 1, 6, collect_rng, &g4) == 0 && g4.n == 18);     /* the statement is usable again */
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
    sqlite3_close(db);
}

/* B8: scan_ext reads the three extension tables, one domain or all */
typedef struct { int tags, td, defs; int64_t last_tag_did, last_rec; char kinds[200]; bool ordered; int64_t prev_did; } ext_collect_t;
static int ext_tags(void *ud, int64_t did, const db_tag_row_t *r) {
    ext_collect_t *x = ud;
    x->tags++;
    x->last_tag_did = did;
    x->last_rec = r->record_id;
    if (did < x->prev_did) x->ordered = false;
    x->prev_did = did;
    return 0;
}
static int ext_td(void *ud, int64_t did, const db_tinydns_row_t *r) {
    ext_collect_t *x = ud;
    (void)did;
    x->td++;
    if (r->ttd_null && !r->loc) x->ordered = false;
    return 0;
}
static int ext_def(void *ud, int64_t did, const db_tagdef_row_t *r) {
    ext_collect_t *x = ud;
    (void)did;
    x->defs++;
    strncat(x->kinds, r->cidr, sizeof(x->kinds) - strlen(x->kinds) - 2);
    strcat(x->kinds, ",");
    return 0;
}
static int ext_stop(void *ud, int64_t did, const db_tag_row_t *r) { (void)ud; (void)did; (void)r; return 1; }

static void test_ext_tables(void) {
    printf("scan_ext\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("ext.db", path, sizeof(path));
    add_simple_zone(db, 1, 10, "e1.test");
    add_simple_zone(db, 2, 20, "e2.test");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && !si.has_ext);
    db_ext_sink_t none_sink = { ext_tags, ext_td, ext_def, NULL };
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &none_sink) == DB_ERR_UNAVAILABLE);
    db_driver_sqlite3.close(c);

    raw_exec(db, "CREATE TABLE karidns_record_tags (record_id INTEGER PRIMARY KEY, location_tag VARCHAR(63), ecs_tag VARCHAR(63))");
    raw_exec(db, "CREATE TABLE karidns_record_tinydns (record_id INTEGER PRIMARY KEY, ttd BIGINT, loc CHAR(2), countdown BOOLEAN NOT NULL DEFAULT 0)");
    raw_exec(db, "CREATE TABLE karidns_zone_tagdefs (domain_id INTEGER NOT NULL, kind VARCHAR(8) NOT NULL, tag VARCHAR(63) NOT NULL, cidr VARCHAR(64) NOT NULL)");
    raw_exec(db, "INSERT INTO karidns_record_tags VALUES (21, 'lan', NULL), (12, NULL, 'east'), (22, 'wan', 'west')");
    raw_exec(db, "INSERT INTO karidns_record_tinydns VALUES (11, 2147483647, 'l2', 1), (12, NULL, 'lw', 0)");
    raw_exec(db, "INSERT INTO karidns_zone_tagdefs VALUES (2, 'tinydns', 'l2', '127.0.0.2/32'), (1, 'location', 'a', '192.0.2.0/24'), (1, 'location', 'a', '198.51.100.0/24')");
    c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_ext);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    ext_collect_t x;
    memset(&x, 0, sizeof(x));
    x.ordered = true;
    db_ext_sink_t sink = { ext_tags, ext_td, ext_def, &x };
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &sink) == 0);
    CHECK_MSG(x.tags == 3 && x.td == 2 && x.defs == 3, "%d %d %d", x.tags, x.td, x.defs);
    CHECK(x.ordered);
    CHECK_MSG(strcmp(x.kinds, "192.0.2.0/24,198.51.100.0/24,127.0.0.2/32,") == 0, "definitions in domain, insertion order: %s", x.kinds);
    memset(&x, 0, sizeof(x));
    x.ordered = true;
    int64_t d1 = 1;
    CHECK(db_driver_sqlite3.scan_ext(c, &d1, &sink) == 0);
    CHECK_MSG(x.tags == 1 && x.td == 2, "rows of domain 1: %d tags, %d tinydns", x.tags, x.td);
    CHECK(x.defs == 2);
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &(db_ext_sink_t){ ext_stop, ext_td, ext_def, NULL }) == DB_STOPPED);
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &sink) == 0);       /* usable again after a stopped scan */
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
    sqlite3_close(db);
}

static void test_dump(void) {
    printf("dump\n");
    char path[600];
    sqlite3 *db = make_db("dump.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "ok.test");
    add_simple_zone(db, 2, 4, "keys.test");                    /* cryptokeys, no PRESIGNED: fails */
    add_simple_zone(db, 3, 7, "signed.test");                  /* cryptokeys + PRESIGNED=1: loaded */
    add_zone(db, 4, "slave.test", "SLAVE");                    /* B7 */
    add_zone(db, 5, "bad name.test", "NATIVE");                /* not a name: only on stderr */
    add_simple_zone(db, 6, 10, "ttl.test");
    add_zone(db, 7, "nosoa.test", "NATIVE");
    add_rec(db, 20, 7, "nosoa.test", "NS", "ns1.nosoa.test", 3600, -1, 0, NULL);
    add_zone(db, 8, "weird.test", "WEIRD");
    add_simple_zone(db, 9, 30, "outside.test");
    add_rec(db, 40, 9, "elsewhere.example", "A", "192.0.2.1", 60, -1, 0, NULL);   /* outside the zone */
    sqlf(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (1, 2, 257, 1, 'x')");
    sqlf(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (2, 3, 257, 1, 'x')");
    sqlf(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (1, 3, 'PRESIGNED', '1')");
    raw_exec(db, "UPDATE records SET ttl = NULL WHERE domain_id = 6 AND type = 'A'");
    sqlite3_close(db);

    dump_t d;
    run_dump_mem(path, NULL, &d);
    CHECK_MSG(d.status == 1, "exit status %d: some zones failed", d.status);
    CHECK_MSG(d.stream_ok, "the whole stream passes the Backend state machine: %s", d.sm_reason);
    CHECK(d.saw_hello && d.saw_batch_begin && d.saw_batch_end);
    {   /* B6b: the stream does not depend on loader-threads (valid and failed zones, in domains.id order) */
        dump_t d4;
        g_threads = 4;
        run_dump_mem(path, NULL, &d4);
        g_threads = 1;
        CHECK_MSG(d4.status == d.status && d4.len == d.len && d.len > 0 && memcmp(d4.bytes, d.bytes, d.len) == 0,
                  "4 threads: exit %d, %zu bytes (1 thread: exit %d, %zu bytes)", d4.status, d4.len, d.status, d.len);
        dump_free(&d4);
    }
    CHECK_MSG(d.n_begin == 3 && d.n_end == 3, "zones written: %zu begin, %zu end", d.n_begin, d.n_end);
    if (d.n_begin == 3) {
        CHECK(strcmp(d.begin_name[0], "ok.test.") == 0);
        CHECK(strcmp(d.begin_name[1], "signed.test.") == 0);
        CHECK(strcmp(d.begin_name[2], "ttl.test.") == 0);
    }
    /* keys.test, slave.test, nosoa.test, weird.test, outside.test (the outside record is dropped, the zone stays) */
    CHECK_MSG(d.n_failed >= 4, "ZONE_FAILED messages: %zu", d.n_failed);
    bool f_keys = false, f_slave = false, f_nosoa = false, f_weird = false;
    for (size_t i = 0; i < d.n_failed && i < 16; i++) {
        if (!strcmp(d.failed_name[i], "keys.test.")) f_keys = strstr(d.failed_reason[i], "cryptokeys") && strstr(d.failed_reason[i], "PRESIGNED");
        if (!strcmp(d.failed_name[i], "slave.test.")) f_slave = strstr(d.failed_reason[i], "domains.master") != NULL;      /* B7b: a SLAVE needs a master (it has none here) */
        if (!strcmp(d.failed_name[i], "nosoa.test.")) f_nosoa = strstr(d.failed_reason[i], "SOA") != NULL;
        if (!strcmp(d.failed_name[i], "weird.test.")) f_weird = strstr(d.failed_reason[i], "domains.type") != NULL;
    }
    CHECK(f_keys);
    CHECK(f_slave);
    CHECK(f_nosoa);
    CHECK(f_weird);
    CHECK_MSG(d.be_zones == 3 && d.be_failed == d.n_failed && d.be_deleted == 0, "BATCH_END %u %u %u", d.be_zones, d.be_failed, d.be_deleted);
    /* the invalid name is not in the stream */
    for (size_t i = 0; i < d.n_failed && i < 16; i++) CHECK(strstr(d.failed_name[i], "bad") == NULL);
    dump_free(&d);

    /* the same dump twice: identical bytes */
    dump_t d1, d2;
    run_dump_mem(path, NULL, &d1);
    run_dump_mem(path, NULL, &d2);
    CHECK(d1.len > 100 && d1.len == d2.len && d1.bytes && d2.bytes && memcmp(d1.bytes, d2.bytes, d1.len) == 0);
    /* one zone: the per-zone path gives the same ZONE_BEGIN..ZONE_END bytes as the bulk path has for it */
    dump_t one;
    run_dump_mem(path, "OK.test.", &one);
    CHECK_MSG(one.status == 0 && one.stream_ok && one.n_begin == 1 && one.n_end == 1 && one.n_failed == 0, "status %d", one.status);
    CHECK(one.be_zones == 1);
    {
        size_t o1, l1, o2, l2;
        bool g1 = first_zone_range(&one, &o1, &l1), g2 = first_zone_range(&d1, &o2, &l2);
        CHECK(g1 && g2 && l1 == l2 && l1 > 100 && memcmp(one.bytes + o1, d1.bytes + o2, l1) == 0);
    }
    dump_free(&one);
    run_dump_mem(path, "nothere.test", &one);
    CHECK_MSG(one.status == 3, "unknown zone: %d", one.status);
    dump_free(&one);
    dump_free(&d1);
    dump_free(&d2);

    /* a database that is not in WAL mode: error, no stream */
    sqlite3 *w = raw_open(path, SQLITE_OPEN_READWRITE);
    raw_exec(w, "PRAGMA journal_mode=DELETE");
    sqlite3_close(w);
    run_dump_mem(path, NULL, &d);
    CHECK_MSG(d.status == 3, "not WAL: exit %d", d.status);
    dump_free(&d);
}

/* ------------------------------------------------------------------ B11: failed zones, requests, the server id, the status entry */
static void test_failed_zones(void) {
    printf("failed_zones (B11)\n");
    char out[FZ_LINE];

    /* escaping: printable ASCII as it is; control characters, DEL and bytes >= 0x80 as \DDD (no line end survives) */
    size_t n = fz_escape("a\nb\r\tc\x7f" "d\xc3\xa9", 10, out, sizeof(out));
    CHECK_MSG(!strcmp(out, "a\\010b\\013\\009c\\127d\\195\\169"), "escaped: %s", out);
    CHECK(n == strlen(out));
    n = fz_escape("a\r", 2, out, sizeof(out));
    CHECK_MSG(!strcmp(out, "a\\013"), "CR: %s", out);
    n = fz_escape("back\\slash \"q\"", 14, out, sizeof(out));
    CHECK_MSG(!strcmp(out, "back\\slash \"q\""), "printable as it is: %s", out);
    CHECK(strchr(out, '\n') == NULL);
    char small[8];
    n = fz_escape("abc\ndef", 7, small, sizeof(small));                  /* "abc" + "\010" = 7 bytes + NUL fits */
    CHECK_MSG(!strcmp(small, "abc\\010") && n == 7, "fits: %s", small);
    n = fz_escape("abcd\ndef", 8, small, sizeof(small));                 /* the escape does not fit: it is not cut in the middle */
    CHECK_MSG(!strcmp(small, "abcd") && n == 4, "not cut: %s", small);
    n = fz_escape("ab\0cd", 5, small, sizeof(small));                    /* stops at a NUL */
    CHECK(n == 2);

    /* collecting: only while on; the view is kept; "name: reason" */
    fz_t *f = calloc(1, sizeof(*f));
    uint16_t v0[] = { 0 }, v1[] = { 1 }, v01[] = { 0, 1 };
    char text[FZ_REPORT_BYTES + 1];
    bool ok = false;
    fz_add(f, 0, "off.test.", "ignored", 7);
    CHECK(f->n == 0);
    fz_report(f, v01, 2, text, &ok);
    CHECK(ok && text[0] == '\0');
    fz_reset(f, true);
    fz_add(f, 0, "z1.test.", "bad rdata", 9);
    fz_add(f, 1, "z2.test.", "serial went back", 16);
    fz_add(f, 0, "we\nird\x01" "name", "multi\0line", 5);                 /* the length bounds the reason: "multi" */
    fz_add(f, 0, NULL, NULL, 0);
    fz_report(f, v0, 1, text, &ok);
    CHECK(!ok);
    CHECK_MSG(!strcmp(text, "z1.test.: bad rdata\nwe\\010ird\\001name: multi\n(NULL): rejected"), "view 0: %s", text);
    fz_report(f, v1, 1, text, &ok);
    CHECK(!ok && !strcmp(text, "z2.test.: serial went back"));
    uint16_t v2[] = { 2 };
    fz_report(f, v2, 1, text, &ok);
    CHECK_MSG(ok && !text[0], "a view without failures is ok");
    fz_report(f, v01, 2, text, &ok);
    CHECK(!ok && strchr(text, '\n') != NULL);
    /* nothing in the text can break a line: every newline is a separator between "name: reason" lines */
    int lines = 1;
    for (const char *p = text; *p; p++) if (*p == '\n') lines++;
    CHECK(lines == 4);

    /* at most 64 lines */
    fz_reset(f, true);
    for (int i = 0; i < 70; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "z%d.test.", i);
        fz_add(f, 0, nm, "r", 1);
    }
    fz_report(f, v0, 1, text, &ok);
    lines = 1;
    for (const char *p = text; *p; p++) if (*p == '\n') lines++;
    CHECK_MSG(!ok && lines == 65 && strstr(text, "\n... and 6 more") != NULL && strlen(text) <= FZ_REPORT_BYTES, "70 failures: %d lines", lines);
    CHECK(!strncmp(text, "z0.test.: r\nz1.test.: r\n", 24));
    /* at most 4 KiB: long names and reasons */
    fz_reset(f, true);
    char longname[300], longreason[300];
    memset(longname, 'n', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    memset(longreason, 'r', sizeof(longreason) - 1);
    longreason[sizeof(longreason) - 1] = '\0';
    for (int i = 0; i < 40; i++) fz_add(f, 0, longname, longreason, strlen(longreason));
    fz_report(f, v0, 1, text, &ok);
    CHECK_MSG(!ok && strlen(text) <= FZ_REPORT_BYTES && strstr(text, " more") != NULL, "bytes: %zu", strlen(text));
    CHECK_MSG(strstr(text, "nnnnnnnnnnnnnnnn: rrrr") != NULL, "name and reason are both there");
    /* more failures than are kept: not ok for anybody, and the text says the list is incomplete */
    fz_reset(f, true);
    for (int i = 0; i < FZ_MAX_ENT + 5; i++) fz_add(f, 0, "x.test.", "r", 1);
    CHECK(f->n == FZ_MAX_ENT && f->overflow);
    fz_report(f, v1, 1, text, &ok);
    CHECK_MSG(!ok && strstr(text, "more zones failed") != NULL, "overflow: %s", text);
    free(f);

    /* the ZONE_RESULT of the Backend reaches the collector (rejected only), the loader's own failures too (send_failed) */
    struct lio *io = calloc(1, sizeof(*io));
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 3);
    kdb_enc_name(&e, 2, "z9.test.");
    kdb_enc_u8(&e, 3, KDB_ST_REJECTED);
    kdb_enc_str(&e, 4, "CNAME and other data");
    kdb_enc_end(&e);
    kdb_frame_t fr = { KDB_T_ZONE_RESULT, e.buf + KDB_HEADER_LEN, (uint32_t)(e.len - KDB_HEADER_LEN) };
    io_dispatch(io, &fr);                                                /* not collecting */
    CHECK(io->fz.n == 0 && io->n_rejected == 1 && !io->failed);
    fz_reset(&io->fz, true);
    io_dispatch(io, &fr);
    CHECK(io->fz.n == 1 && io->fz.ent[0].view == 3 && !strcmp(io->fz.ent[0].text, "z9.test.: CNAME and other data"));
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 3);
    kdb_enc_name(&e, 2, "z8.test.");
    kdb_enc_u8(&e, 3, KDB_ST_APPLIED);
    kdb_enc_end(&e);
    fr.body = e.buf + KDB_HEADER_LEN;
    fr.len = (uint32_t)(e.len - KDB_HEADER_LEN);
    io_dispatch(io, &fr);
    CHECK_MSG(io->fz.n == 1, "an applied zone is not a failure");
    kdb_enc_free(&e);
    {
        ctx_t x;
        memset(&x, 0, sizeof(x));
        x.io = io;
        x.view = 5;
        kdb_enc_init(&x.enc);
        zinfo_t zi;
        memset(&zi, 0, sizeof(zi));
        zi.id = 77;
        zi.name = "bad\nname..test";                                    /* cannot be a zone name: not written to the stream, still reported */
        CHECK(send_failed(&x, &zi, "domains row is odd") == 0 && x.n_unwritten == 1);
        CHECK_MSG(io->fz.n == 2 && io->fz.ent[1].view == 5 && !strcmp(io->fz.ent[1].text, "bad\\010name..test: domains row is odd"),
                  "loader failure: %s", io->fz.n > 1 ? io->fz.ent[1].text : "(none)");
        kdb_enc_free(&x.enc);
    }
    free(io);
}

static void test_requests_batch(void) {
    printf("reload request batch (B11)\n");
    rq_batch_t *b = calloc(1, sizeof(*b));
    b->zone = calloc(RW_ZONES, DNS_NAME_TEXT_SIZE);
    db_reload_row_t r1 = { 1, "Example.TEST", false }, r2 = { 2, "example.test.", true }, r3 = { 3, "b.test", false };
    rq_row(b, &r1);
    rq_row(b, &r2);
    rq_row(b, &r3);
    CHECK_MSG(b->rows == 3 && !b->all && b->force && b->nz == 2 && !b->nbad, "rows=%llu nz=%zu", (unsigned long long)b->rows, b->nz);
    CHECK_MSG(!strcasecmp(b->zone[0], "example.test.") && !strcmp(b->zone[1], "b.test."), "canonical: %s %s", b->zone[0], b->zone[1]);
    /* untrusted names: never handed on; the first few are kept (printable) for the status row */
    db_reload_row_t bad1 = { 4, "", false }, bad2 = { 5, "a..b", false }, bad3 = { 6, "x\ny.test", false };
    rq_row(b, &bad1);
    rq_row(b, &bad2);
    rq_row(b, &bad3);
    CHECK_MSG(b->nbad == 3 && b->nz == 2 && !b->all, "bad names: %u", b->nbad);
    CHECK(strchr(b->bad[2], '\n') == NULL);
    db_reload_row_t all = { 7, NULL, false };
    rq_row(b, &all);
    CHECK(b->all && b->rows == 7);
    free(b->zone);
    free(b);
    /* more than RW_ZONES different zones: the whole source */
    b = calloc(1, sizeof(*b));
    b->zone = calloc(RW_ZONES, DNS_NAME_TEXT_SIZE);
    for (int i = 0; i < RW_ZONES + 1; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "z%d.test", i);
        db_reload_row_t rr = { (uint64_t)i + 1, nm, false };
        rq_row(b, &rr);
    }
    CHECK_MSG(b->all && b->nz == RW_ZONES, "65 zones: all=%d nz=%zu", b->all, b->nz);
    free(b->zone);
    free(b);
}

static void test_server_id(void) {
    printf("server-id (B11)\n");
    struct lio *io = calloc(1, sizeof(*io));
    snprintf(io->cfg.server_id, sizeof(io->cfg.server_id), "ns1");
    sid_resolve(io);
    CHECK(io->sid_ok && !strcmp(io->sid, "ns1"));
    /* none set: the host name (D-B11-6) */
    io->cfg.server_id[0] = '\0';
    char h[256];
    h[0] = '\0';
    CHECK(gethostname(h, sizeof(h)) == 0);
    h[sizeof(h) - 1] = '\0';
    sid_resolve(io);
    if (h[0] && strlen(h) <= 64) CHECK_MSG(io->sid_ok && !strcmp(io->sid, h), "host name: '%s' vs '%s'", io->sid, h);
    else CHECK_MSG(!io->sid_ok && io->sid_why[0], "host name unusable (%zu bytes): reporting is off", strlen(h));
    /* longer than 64 bytes: no id, a reason, and the warning is given once */
    memset(io->cfg.server_id, 'a', 65);
    io->cfg.server_id[65] = '\0';
    io->sid_warned = false;
    sid_resolve(io);
    CHECK(!io->sid_ok && !io->sid[0] && strstr(io->sid_why, "longer than 64") != NULL && io->sid_warned);
    io->cfg.server_id[64] = '\0';
    sid_resolve(io);
    CHECK(io->sid_ok && strlen(io->sid) == 64 && !io->sid_warned);
    free(io);
}

/* the AUTO_STATUS entry of a view whose source has reload requests: the flags, the server id, the generation, ok, the error, the time */
/* store none, a zone that was read for a query and changed meanwhile: when the inventory does not know what the Backend has, the entry is dirty and a diff follows (io->again) */
static void fo_answer(struct lio *io, const char *zone, uint8_t status) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 0);
    kdb_enc_name(&e, 2, zone);
    kdb_enc_u8(&e, 3, status);
    kdb_enc_end(&e);
    kdb_frame_t fr = { KDB_T_ZONE_RESULT, e.buf + KDB_HEADER_LEN, (uint32_t)(e.len - KDB_HEADER_LEN) };
    io_dispatch(io, &fr);
    kdb_enc_free(&e);
}
/* the zone as the Backend has it (serial 1, its data D), and what a load has sent since (has_pend): the summary of a change or the zone whole */
static inv_ent_t *fo_entry(struct lio *io, const char *zone, bool pend, bool changed, bool whole, uint32_t serial, uint8_t digest) {
    inv_ent_t *e = inv_get(&io->inv, 0, zone);
    e->known = true;
    e->resident = whole;
    e->dirty = e->fetched = false;
    e->source_id = e->p_source_id = 7;
    e->serial = 1;
    memset(e->digest, 0xD, sizeof(e->digest));
    e->has_pend = pend;
    e->p_resident = whole;
    e->p_changed = changed;
    e->p_serial = serial;
    memset(e->p_digest, digest, sizeof(e->p_digest));
    e->changed_at = changed ? atomic_fetch_add(&g_change_seq, 1) + 1 : 0;
    io->again = false;
    return e;
}
static void test_fetch_order(void) {
    printf("the inventory and the zones read for a query (store none)\n");
    struct lio *io = calloc(1, sizeof(*io));
    io->idx_slot = malloc(IDX_SLOTS * sizeof(*io->idx_slot));
    for (int i = 0; i < IDX_SLOTS; i++) io->idx_slot[i] = -1;
    io->idx_slot[0] = vslot_get(io, "default");
    CHECK(io->idx_slot[0] == 0);
    const char *z = "a.test.";
    uint8_t d[KDB_DIGEST_LEN];
    memset(d, 0xD, sizeof(d));
    const uint64_t now = atomic_load(&g_change_seq) + 1000;      /* (a read that began after every change) */

    /* no answer is awaited: the same version changes nothing; another one, or one read before the change, does */
    inv_ent_t *e = fo_entry(io, z, false, false, true, 1, 0xD);
    fev_push("default", z, 7, 1, d, now);
    fev_drain(io, -1);
    CHECK(!e->dirty && !io->again && e->fetched);
    fev_push("default", z, 7, 2, d, now);
    fev_drain(io, -1);
    CHECK(e->dirty && io->again && e->serial == 2);
    e = fo_entry(io, z, false, true, true, 1, 0xD);
    fev_push("default", z, 7, 1, d, e->changed_at - 1);
    fev_drain(io, 5);                                            /* (a diff of another view compares now) */
    CHECK(e->dirty && io->again);
    e = fo_entry(io, z, false, true, true, 1, 0xD);
    fev_push("default", z, 7, 1, d, e->changed_at - 1);
    fev_drain(io, 0);                                            /* (the diff of this view: it compares the zone itself) */
    CHECK(e->dirty && !io->again);

    /* a summary was sent for a change and the zone was read meanwhile, with the serial of the summary: nobody can tell whether the change is in it */
    e = fo_entry(io, z, true, true, false, 1, 0);
    fev_push("default", z, 7, 1, d, now);
    fo_answer(io, z, KDB_ST_APPLIED);
    CHECK(!e->has_pend && e->dirty && io->again);
    e = fo_entry(io, z, true, false, false, 1, 0);              /* (not for a change: the same version) */
    fev_push("default", z, 7, 1, d, now);
    fo_answer(io, z, KDB_ST_APPLIED);
    CHECK(!e->has_pend && !e->dirty && !io->again);
    /* the zone was sent whole: its digest tells */
    e = fo_entry(io, z, true, true, true, 1, 0xD);
    fev_push("default", z, 7, 1, d, now);
    fo_answer(io, z, KDB_ST_APPLIED);
    CHECK(!e->dirty && !io->again);
    e = fo_entry(io, z, true, true, true, 1, 0xE);
    fev_push("default", z, 7, 1, d, now);
    fo_answer(io, z, KDB_ST_APPLIED);
    CHECK(e->dirty && io->again);

    /* the Backend has the data of the serial of the summary ("unchanged"): after a change that is no proof that it is the new data */
    e = fo_entry(io, z, true, true, false, 1, 0);
    fo_answer(io, z, KDB_ST_UNCHANGED);
    CHECK(e->dirty && e->resident && io->again);
    e = fo_entry(io, z, true, false, false, 1, 0);
    fo_answer(io, z, KDB_ST_UNCHANGED);
    CHECK(!e->dirty && e->resident && !io->again);

    /* the queue is full: the zones that changed since the read of a dropped event began are sent whole, the others are not */
    e = fo_entry(io, z, false, true, true, 1, 0xD);
    inv_ent_t *b = fo_entry(io, "b.test.", false, false, true, 1, 0xD);
    atomic_store(&g_fev_n, FEV_MAX);
    fev_push("default", z, 7, 1, d, e->changed_at - 1);
    atomic_store(&g_fev_n, 0);
    fev_drain(io, -1);
    CHECK(e->dirty && io->again && !b->dirty);
    e = fo_entry(io, z, false, true, true, 1, 0xD);
    fev_drain(io, -1);                                           /* (once) */
    CHECK(!e->dirty && !io->again);

    inv_free(&io->inv);
    free(io->vnames[0]);
    free(io->vnames);
    free(io->vst);
    free(io->idx_slot);
    free(io);
}

static void test_status_entry(void) {
    printf("AUTO_STATUS entry (B11)\n");
    struct lio *io = calloc(1, sizeof(*io));
    io->cfg.views = calloc(2, sizeof(lview_t));
    io->cfg.nviews = 2;
    io->cfg.views[0].index = 0;
    io->cfg.views[0].name = strdup("default");
    io->cfg.views[1].index = 1;
    io->cfg.views[1].name = strdup("other");
    io->cfg.views[1].auto_reload = 1;
    snprintf(io->sid, sizeof(io->sid), "ns7");
    io->sid_ok = true;
    rw_t *r = &io->rw[0];
    io->nrw = 1;
    r->seeded = true;
    r->views = malloc(sizeof(uint16_t));
    r->views[0] = 0;
    r->nv = r->cv = 1;
    r->last = 42;
    r->applied_ok = false;
    r->rep_time = 1700000000;
    snprintf(r->rerr, sizeof(r->rerr), "cannot write karidns_server_status: permission denied");
    char path[600];
    snprintf(path, sizeof(path), "%s/status.bin", g_dir);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    kdb_enc_init(&x.enc);
    x.out = fopen(path, "wb");
    CHECK(auto_send_status(&x, io) == 0);
    fclose(x.out);
    kdb_enc_free(&x.enc);
    char *bin = slurp(path);
    FILE *fp = fopen(path, "rb");
    fseek(fp, 0, SEEK_END);
    long len = ftell(fp);
    fclose(fp);
    CHECK(bin && len > KDB_HEADER_LEN);
    uint8_t *body = malloc(KDB_MAX_BODY);
    kdb_framer_t fr;
    kdb_framer_init(&fr, KDB_FROM_LOADER, body, KDB_MAX_BODY);
    CHECK(kdb_framer_feed(&fr, (const uint8_t *)bin, (size_t)len) == KDB_OK);
    kdb_frame_t frame;
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    CHECK(kdb_framer_next(&fr, &frame) == KDB_OK && frame.type == KDB_T_AUTO_STATUS);
    CHECK_MSG(kdb_decode(&frame, 2, &m, why, sizeof(why)) == KDB_OK, "decode: %s", why);
    kdb_iter_t it;
    kdb_auto_status_entry_t en;
    kdb_auto_status_entries(&m, &it);
    CHECK(kdb_auto_status_entries_next(&it, &en));
    CHECK_MSG(en.view == 0 && en.flags == KDB_AS_REQ && en.server_id.len == 3 && !memcmp(en.server_id.p, "ns7", 3) && en.req_generation == 42 &&
                  !en.req_ok && en.req_time == 1700000000 && en.req_error.len > 10 && !memcmp(en.req_error.p, "cannot write", 12),
              "request entry: flags %u gen %llu", en.flags, (unsigned long long)en.req_generation);
    CHECK(kdb_auto_status_entries_next(&it, &en));
    CHECK_MSG(en.view == 1 && en.flags == KDB_AS_AUTO && en.server_id.p == NULL && en.req_generation == 0, "auto entry of the other view: flags %u", en.flags);
    CHECK(!kdb_auto_status_entries_next(&it, &en));
    /* neither auto reload nor a watcher: no entry, no message */
    io->cfg.views[1].auto_reload = 0;
    r->absent = true;
    ctx_t x2;
    memset(&x2, 0, sizeof(x2));
    kdb_enc_init(&x2.enc);
    x2.out = fopen(path, "wb");
    CHECK(auto_send_status(&x2, io) == 0);
    fclose(x2.out);
    kdb_enc_free(&x2.enc);
    fp = fopen(path, "rb");
    fseek(fp, 0, SEEK_END);
    CHECK(ftell(fp) == 0);
    fclose(fp);
    free(bin);
    free(body);
    free(r->views);
    cfg_free(&io->cfg);
    io_free_views(io);
    free(io);
}

/* ---------------------------------------------------------------- --check (B12, `karicheck db`) */

/* run_check() on path; the protocol lines it writes, and its status */
static char *check_run(const char *path, bool auto_reload, int *status) {
    char outp[700];
    snprintf(outp, sizeof(outp), "%s/check.out", g_dir);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = &db_driver_sqlite3;
    x.nthreads = 1;
    x.check = true;
    x.chk_opts.auto_reload = auto_reload;
    kdb_enc_init(&x.enc);
    g_chk_out = fopen(outp, "wb");
    g_chk_errors = g_chk_warnings = 0;
    g_chk_zone[0] = '\0';
    g_chk_id = 0;
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    *status = run_check(&x, &src);
    fprintf(g_chk_out, "R\t%u\t%u\t%u\n", x.chk_zones, g_chk_errors, g_chk_warnings);
    fclose(g_chk_out);
    g_chk_out = NULL;
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    char *s = slurp(outp);
    unlink(outp);
    return s ? s : strdup("");
}

/* every line of s is a line of the protocol: a known tag, the field count of the tag, no byte outside 0x20..0x7e but the TABs */
static bool check_lines_ok(const char *s) {
    char *copy = strdup(s), *save = NULL;
    bool ok = true;
    for (char *ln = strtok_r(copy, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
        char *f[CHK_MAX_FIELDS];
        int n = chk_split(ln, f, CHK_MAX_FIELDS);
        char t = n > 0 ? f[0][0] : 0;
        if (n < 1 || f[0][1] != '\0' || !t) { ok = false; continue; }
        if (strchr("EWIOD", t) && n == 4) continue;
        if (t == 'Z' && n >= 5) continue;
        if (t == 'S' && n == 6) continue;
        if (t == 'R' && n == 4) continue;
        ok = false;
    }
    free(copy);
    return ok;
}

/* D1a step 7 review: hot_part() takes the Backend's HOT_LIST, which is not trusted.  The parts have to come in order (0, 1, 2, ...), of one list, up to part 1024;
 * a part that does not follow loses the list and not the stream; an entry of a view that is not in the CONFIG is dropped and counted; the list's limit is part
 * 0's and no later part changes it. */
static void hp_send(struct lio *io, uint64_t id, uint32_t part, bool last, uint32_t limit, int n, const char *const *views, const char *const *zones) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_enc_begin(&e, KDB_T_HOT_LIST);
    kdb_enc_u64(&e, 1, id);
    kdb_enc_u32(&e, 2, part);
    kdb_enc_u8(&e, 3, last ? 1 : 0);
    if (limit) kdb_enc_u32(&e, 5, limit);
    for (int i = 0; i < n; i++) {
        kdb_enc_nest_begin(&e, 4);
        kdb_enc_str(&e, 1, views[i]);
        kdb_enc_name(&e, 2, zones[i]);
        kdb_enc_nest_end(&e);
    }
    kdb_enc_end(&e);
    kdb_frame_t fr = { KDB_T_HOT_LIST, e.buf + KDB_HEADER_LEN, (uint32_t)(e.len - KDB_HEADER_LEN) };
    io_dispatch(io, &fr);
    kdb_enc_free(&e);
}
/* one entry of the default view (or of the view V) in a part */
static void hp_one(struct lio *io, uint64_t id, uint32_t part, bool last, uint32_t limit, const char *view, const char *zone) {
    hp_send(io, id, part, last, limit, 1, &view, &zone);
}
static bool hp_fresh_is(struct lio *io, int n, const char *const *views, const char *const *zones) {   /* the complete list is exactly these entries, in this order */
    if (!io->hot_ready || io->hot_fresh.n != (size_t)n) return false;
    size_t pos = 0;
    const char *v, *z;
    for (int i = 0; i < n; i++) {
        if (!kdb_hotl_next(&io->hot_fresh, &pos, &v, &z) || strcmp(v, views[i]) != 0 || strcmp(z, zones[i]) != 0) return false;
    }
    return !kdb_hotl_next(&io->hot_fresh, &pos, &v, &z);
}
static void hp_reset_ready(struct lio *io) {
    io->hot_ready = false;
    kdb_hotl_clear(&io->hot_fresh);
}
static void test_hot_part(void) {
    printf("hot_part(): part order, the 1024 part limit, unknown views, the limit of part 0 (D1a step 7)\n");
    struct lio *io = calloc(1, sizeof(*io));
    io->cfg.views = calloc(2, sizeof(lview_t));
    io->cfg.nviews = 2;
    io->cfg.views[0].index = 0;
    io->cfg.views[0].name = strdup("default");
    io->cfg.views[1].index = 1;
    io->cfg.views[1].name = strdup("v2");
    kdb_hotl_init(&io->hot_asm);
    kdb_hotl_init(&io->hot_fresh);
    kdb_hotl_init(&io->hot_cur);

    /* in order: the list is the parts one after the other */
    {
        const char *v[] = { "default", "v2", "default" }, *z[] = { "a.test.", "b.test.", "c.test." };
        hp_one(io, 10, 0, false, 0, v[0], z[0]);
        CHECK(io->hot_open && !io->hot_ready && io->hot_next == 1);
        hp_one(io, 10, 1, false, 0, v[1], z[1]);
        hp_one(io, 10, 2, true, 0, v[2], z[2]);
        CHECK(hp_fresh_is(io, 3, v, z) && !io->hot_open && io->hot_fresh_id == 10 && !io->failed);
        CHECK(io->hot_asm.n == 0);                                          /* (what was collected moved to the complete list) */
    }
    hp_reset_ready(io);

    /* a part that skips one, repeats one, comes first, or belongs to another list: the list is lost, the stream is not */
    {
        hp_one(io, 11, 0, false, 0, "default", "a.test.");
        hp_one(io, 11, 2, true, 0, "default", "c.test.");                   /* part 1 is missing */
        CHECK(!io->hot_open && !io->hot_ready && io->hot_asm.n == 0 && !io->failed);
        hp_one(io, 11, 3, true, 0, "default", "d.test.");                   /* ... and what follows does not start it again */
        CHECK(!io->hot_open && !io->hot_ready && io->hot_asm.n == 0);

        hp_one(io, 12, 0, false, 0, "default", "a.test.");
        hp_one(io, 12, 1, false, 0, "default", "b.test.");
        hp_one(io, 12, 1, true, 0, "default", "b.test.");                   /* part 1 twice */
        CHECK(!io->hot_open && !io->hot_ready && io->hot_asm.n == 0);

        hp_one(io, 13, 1, true, 0, "default", "b.test.");                   /* no part 0 */
        CHECK(!io->hot_open && !io->hot_ready && io->hot_asm.n == 0);

        hp_one(io, 14, 0, false, 0, "default", "a.test.");
        hp_one(io, 15, 1, true, 0, "default", "b.test.");                   /* part 1 of another list */
        CHECK(!io->hot_open && !io->hot_ready && io->hot_asm.n == 0 && !io->failed);

        const char *v[] = { "default" }, *z[] = { "ok.test." };
        hp_one(io, 16, 0, true, 0, v[0], z[0]);                              /* a new list starts clean after all that */
        CHECK(hp_fresh_is(io, 1, v, z));
    }
    hp_reset_ready(io);

    /* a part 0 in the middle of a list starts a new one: only the new entries are kept */
    {
        hp_one(io, 20, 0, false, 0, "default", "old1.test.");
        hp_one(io, 20, 1, false, 0, "default", "old2.test.");
        hp_one(io, 21, 0, false, 0, "default", "new.test.");
        CHECK(io->hot_open && io->hot_asm.n == 1 && io->hot_next == 1);
        hp_one(io, 21, 1, true, 0, "default", "new2.test.");
        CHECK(io->hot_ready && io->hot_fresh.n == 2);
    }
    hp_reset_ready(io);

    /* part 1024 is the last that is taken (a list of 1025 parts); part 1025 is not, whatever the list_id and the order */
    {
        bool ok = true;
        for (uint32_t p = 0; p <= 1024; p++) {
            hp_one(io, 30, p, p == 1024, 0, "default", "p.test.");
            if (p < 1024 && (!io->hot_open || io->hot_next != p + 1)) ok = false;
        }
        CHECK(ok);
        CHECK(io->hot_ready && io->hot_fresh.n == 1025 && !io->hot_open);
        hp_reset_ready(io);
        for (uint32_t p = 0; p <= 1025; p++) hp_one(io, 31, p, p == 1025, 0, "default", "p.test.");
        CHECK(!io->hot_ready && !io->hot_open && io->hot_asm.n == 0 && !io->failed);       /* part 1025: the list is dropped */
        hp_one(io, 32, 0, true, 0, "default", "after.test.");               /* the next list is taken */
        CHECK(io->hot_ready && io->hot_fresh.n == 1);
    }
    hp_reset_ready(io);

    /* views the CONFIG does not have: the entry is dropped and counted, the others are kept, also next to each other (the check remembers the last view) */
    {
        const char *v[] = { "default", "default", "nosuch", "default", "v2", "nosuch", "defaul", "default2", "V2", "v2" };
        const char *z[] = { "1.test.", "2.test.", "3.test.", "4.test.", "5.test.", "6.test.", "7.test.", "8.test.", "9.test.", "10.test." };
        hp_send(io, 40, 0, true, 0, 10, v, z);
        const char *kv[] = { "default", "default", "default", "v2", "v2" }, *kz[] = { "1.test.", "2.test.", "4.test.", "5.test.", "10.test." };
        CHECK(hp_fresh_is(io, 5, kv, kz));
        CHECK_MSG(io->hot_dropped == 5, "dropped %u", (unsigned)io->hot_dropped);
        hp_reset_ready(io);
        const char *a[] = { "nosuch", "other" }, *b[] = { "x.test.", "y.test." };
        hp_send(io, 41, 0, true, 0, 2, a, b);                                /* a list of nothing but unknown views is an empty complete list */
        CHECK(io->hot_ready && io->hot_fresh.n == 0 && io->hot_dropped == 2);
        hp_reset_ready(io);
        io->hot_dropped = 0;
        hp_one(io, 42, 0, false, 0, "nosuch", "x.test.");                    /* the count restarts with part 0 and goes on over the parts */
        hp_one(io, 42, 1, true, 0, "nosuch2", "y.test.");
        CHECK(io->hot_ready && io->hot_dropped == 2 && io->hot_fresh.n == 0);
        hp_reset_ready(io);
        size_t nv = io->cfg.nviews;
        io->cfg.nviews = 0;                                                  /* no CONFIG yet: nothing is known */
        hp_one(io, 43, 0, true, 0, "default", "x.test.");
        CHECK(io->hot_ready && io->hot_fresh.n == 0 && io->hot_dropped == 1);
        io->cfg.nviews = nv;
        hp_reset_ready(io);
    }

    /* the limit is part 0's: a later part that says another one changes nothing, and one that says it when part 0 did not changes nothing either */
    {
        hp_one(io, 50, 0, false, 500, "default", "a.test.");
        hp_one(io, 50, 1, false, 7, "default", "b.test.");
        hp_one(io, 50, 2, true, 9999, "default", "c.test.");
        CHECK(io->hot_ready && io->hot_fresh_limit == 500 && io->hot_limit == 500);
        hp_reset_ready(io);
        hp_one(io, 51, 0, false, 0, "default", "a.test.");
        hp_one(io, 51, 1, true, 9, "default", "b.test.");
        CHECK(io->hot_ready && io->hot_fresh_limit == 0);
        hp_reset_ready(io);
        hp_one(io, 52, 0, true, 123, "default", "a.test.");                 /* a list of one part with a limit */
        CHECK(io->hot_ready && io->hot_fresh_limit == 123);
        hp_one(io, 53, 0, true, 0, "default", "a.test.");                   /* the next list has none: the old limit is not kept */
        CHECK(io->hot_ready && io->hot_fresh_limit == 0);
    }

    kdb_hotl_free(&io->hot_asm);
    kdb_hotl_free(&io->hot_fresh);
    kdb_hotl_free(&io->hot_cur);
    free(io->cfg.views[0].name);
    free(io->cfg.views[1].name);
    free(io->cfg.views);
    free(io);
}

static void test_check_mode(void) {
    printf("check mode (B12)\n");
    char path[500];
    int st;
    sqlite3 *db = make_db("chk.db", path, sizeof(path));
    CHECK(db != NULL);
    add_simple_zone(db, 1, 1, "good.test");
    char *out = check_run(path, false, &st);
    CHECK(st == EXIT_OK);
    CHECK_HAS(out, "Z\tgood.test.\t1\tprimary\t*\n");
    CHECK_HAS(out, "W\t\t0\tnone of the karidns_* extension tables exists");
    CHECK_HAS(out, "R\t1\t0\t1\n");
    CHECK(check_lines_ok(out));
    free(out);

    /* a zone the production load refuses is an error with its records.id; the good zone is still read */
    add_zone(db, 2, "bad.test", "NATIVE");
    add_rec(db, 10, 2, "bad.test", "SOA", "ns1.bad.test hostmaster.bad.test 7 7200 3600 1209600 300", 3600, -1, 0, NULL);
    add_rec(db, 11, 2, "bad.test", "NS", "ns1.bad.test", 3600, -1, 0, NULL);
    add_rec(db, 12, 2, "x.bad.test", "A", "not an address", 3600, -1, 0, NULL);
    out = check_run(path, false, &st);
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "E\tbad.test.\t2\trecords.id 12: ");
    CHECK_HAS(out, "Z\tgood.test.\t1\tprimary\t*\n");
    CHECK_HAS(out, "R\t2\t1\t1\n");
    CHECK(check_lines_ok(out));
    free(out);

    /* text from the database never carries a control character or a backslash into a line: it is escaped */
    add_zone(db, 3, "esc.test", "NATIVE");
    add_rec(db, 20, 3, "esc.test", "SOA", "ns1.esc.test hostmaster.esc.test 7 7200 3600 1209600 300", 3600, -1, 0, NULL);
    add_rec(db, 21, 3, "esc.test", "NS", "ns1.esc.test", 3600, -1, 0, NULL);
    add_rec(db, 22, 3, "esc.test", "TXT", "\"a\tb\\c\"", 3600, -1, 0, NULL);
    add_rec(db, 23, 3, "esc.test", "FOO", "x\ty", 3600, -1, 0, NULL);
    out = check_run(path, false, &st);
    CHECK(check_lines_ok(out));
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "E\tesc.test.\t3\trecords.id ");
    free(out);

    /* the views that karidns_domain_views names, and a zone type that is not loaded */
    raw_exec(db, "CREATE TABLE karidns_domain_views (domain_id INTEGER NOT NULL, view_name VARCHAR(64) NOT NULL, PRIMARY KEY (domain_id, view_name))");
    sqlf(db, "INSERT INTO karidns_domain_views VALUES (1, 'va'), (1, 'Vb')");
    add_zone(db, 4, "prod.test", "WEIRD");                       /* (a type that is not loaded; PRODUCER is, since 0.8 A10) */
    sqlf(db, "UPDATE domains SET catalog = 'nothere.test' WHERE id = 1");
    out = check_run(path, false, &st);
    CHECK(check_lines_ok(out));
    CHECK(strstr(out, "Z\tgood.test.\t1\tprimary\tva\tVb\n") || strstr(out, "Z\tgood.test.\t1\tprimary\tVb\tva\n"));       /* the rows of one zone come in table order */
    CHECK_HAS(out, "Z\tprod.test.\t4\tother\t*\n");
    CHECK_HAS(out, "E\tprod.test.\t4\tunsupported domains.type\n");
    CHECK_HAS(out, "W\tgood.test.\t1\tdomains.catalog names 'nothere.test'");
    free(out);

    /* schema: all missing columns are named; the zones are not read */
    sqlite3 *db2 = make_db("chk2.db", path, sizeof(path));
    raw_exec(db2, "ALTER TABLE records DROP COLUMN ttl; ALTER TABLE records DROP COLUMN prio");
    out = check_run(path, false, &st);
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "E\t\t0\ttable records has no column ttl, prio (PowerDNS 5.1 schema expected)\n");
    CHECK(strstr(out, "\nZ\t") == NULL && out[0] != 'Z');
    free(out);
    sqlite3_close(db2);

    /* auto-reload needs the change log and its triggers */
    sqlite3 *db3 = make_db("chk3.db", path, sizeof(path));
    out = check_run(path, true, &st);
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "E\t\t0\tauto-reload yes needs the change log: table karidns_changes is missing");
    free(out);
    raw_exec(db3, "CREATE TABLE karidns_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, domain_id INTEGER NOT NULL, changed_at INTEGER NOT NULL)");
    out = check_run(path, true, &st);
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "auto-reload yes needs the change log triggers, but 13 are missing: karidns_changes_prune, karidns_trg_domains_ins, ");
    free(out);
    out = check_run(path, false, &st);
    CHECK(st == EXIT_OK);
    CHECK(strstr(out, "triggers") == NULL);
    free(out);
    sqlite3_close(db3);

    /* a database file that is not there or is not a database */
    snprintf(path, sizeof(path), "%s/nothere.db", g_dir);
    out = check_run(path, false, &st);
    CHECK(st == EXIT_ERROR);
    CHECK_HAS(out, "E\t\t0\tdatabase file '");
    CHECK_HAS(out, "No such file or directory");
    free(out);
    sqlite3_close(db);
}

/* ------------------------------------------------------------------ coverage: failures of a scan after the schema check, callbacks that stop a scan */

static int cov_ok_zone(void *ud, const db_zone_row_t *z) { (void)ud; (void)z; return 0; }
static int cov_ok_rec(void *ud, int64_t did, const db_record_row_t *r) { (void)ud; (void)did; (void)r; return 0; }
static int cov_ok_meta(void *ud, const db_meta_row_t *m) { (void)ud; (void)m; return 0; }
static int cov_ok_key(void *ud, int64_t id) { (void)ud; (void)id; return 0; }
static int cov_ok_dv(void *ud, int64_t did, const char *v) { (void)ud; (void)did; (void)v; return 0; }
static int cov_ok_prof(void *ud, const db_profile_row_t *p) { (void)ud; (void)p; return 0; }
static int cov_ok_chg(void *ud, const db_change_row_t *r) { (void)ud; (void)r; return 0; }
static int cov_ok_tags(void *ud, int64_t did, const db_tag_row_t *r) { (void)ud; (void)did; (void)r; return 0; }
static int cov_ok_td(void *ud, int64_t did, const db_tinydns_row_t *r) { (void)ud; (void)did; (void)r; return 0; }
static int cov_ok_def(void *ud, int64_t did, const db_tagdef_row_t *r) { (void)ud; (void)did; (void)r; return 0; }
static int cov_stop_dv(void *ud, int64_t did, const char *v) { (void)ud; (void)did; (void)v; return 1; }
static int cov_stop_prof(void *ud, const db_profile_row_t *p) { (void)ud; (void)p; return 1; }
static int cov_stop_meta(void *ud, const db_meta_row_t *m) { (void)ud; (void)m; return 1; }
static int cov_stop_key(void *ud, int64_t id) { (void)ud; (void)id; return 1; }
static int cov_stop_chg(void *ud, const db_change_row_t *r) { (void)ud; (void)r; return 1; }
static int cov_stop_td(void *ud, int64_t did, const db_tinydns_row_t *r) { (void)ud; (void)did; (void)r; return 1; }
static int cov_stop_def(void *ud, int64_t did, const db_tagdef_row_t *r) { (void)ud; (void)did; (void)r; return 1; }

static int cov_run_zones(db_conn_t *c) { return db_driver_sqlite3.list_zones(c, cov_ok_zone, NULL); }
static int cov_run_rec_all(db_conn_t *c) { return db_driver_sqlite3.scan_records(c, NULL, cov_ok_rec, NULL); }
static int cov_run_rec_one(db_conn_t *c) { int64_t d = 1; return db_driver_sqlite3.scan_records(c, &d, cov_ok_rec, NULL); }
static int cov_run_rec_rng(db_conn_t *c) { return db_driver_sqlite3.scan_records_range(c, 1, 9, cov_ok_rec, NULL); }
static int cov_run_meta(db_conn_t *c) { return db_driver_sqlite3.scan_metadata(c, NULL, cov_ok_meta, NULL); }
static int cov_run_keys(db_conn_t *c) { return db_driver_sqlite3.zones_with_keys(c, cov_ok_key, NULL); }
static int cov_run_dv(db_conn_t *c) { return db_driver_sqlite3.scan_domain_views(c, NULL, cov_ok_dv, NULL); }
static int cov_run_prof(db_conn_t *c) { return db_driver_sqlite3.scan_profiles(c, cov_ok_prof, NULL); }
static int cov_run_chg(db_conn_t *c) { uint64_t last; bool gap; return db_driver_sqlite3.changes_since(c, CSPOS(0), cov_ok_chg, NULL, &last, &gap); }
static int cov_run_ext(db_conn_t *c) {
    db_ext_sink_t s = { cov_ok_tags, cov_ok_td, cov_ok_def, NULL };
    return db_driver_sqlite3.scan_ext(c, NULL, &s);
}

/* a database with every table the driver can read, and a row in each */
static sqlite3 *cov_make_db(const char *name, char *path, size_t cap) {
    sqlite3 *db = make_db(name, path, cap);
    if (!db) return NULL;
    add_simple_zone(db, 1, 10, "s1.test");
    add_simple_zone(db, 2, 20, "s2.test");
    raw_exec(db, "CREATE TABLE karidns_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, domain_id INTEGER NOT NULL, changed_at INTEGER NOT NULL)");
    raw_exec(db, "CREATE TABLE karidns_domain_views (domain_id INTEGER NOT NULL, view_name VARCHAR(64) NOT NULL, PRIMARY KEY (domain_id, view_name))");
    raw_exec(db, "CREATE TABLE karidns_profiles (name VARCHAR(64) PRIMARY KEY, settings TEXT NOT NULL)");
    raw_exec(db, "CREATE TABLE karidns_record_tags (record_id INTEGER PRIMARY KEY, location_tag VARCHAR(63), ecs_tag VARCHAR(63))");
    raw_exec(db, "CREATE TABLE karidns_record_tinydns (record_id INTEGER PRIMARY KEY, ttd BIGINT, loc CHAR(2), countdown BOOLEAN NOT NULL DEFAULT 0)");
    raw_exec(db, "CREATE TABLE karidns_zone_tagdefs (domain_id INTEGER NOT NULL, kind VARCHAR(8) NOT NULL, tag VARCHAR(63) NOT NULL, cidr VARCHAR(64) NOT NULL)");
    raw_exec(db, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 1), (2, 2)");
    raw_exec(db, "INSERT INTO karidns_domain_views VALUES (1, 'va'), (2, 'vb')");
    raw_exec(db, "INSERT INTO karidns_profiles VALUES ('p1', 'x'), ('p2', 'y')");
    raw_exec(db, "INSERT INTO karidns_record_tags VALUES (11, 'lan', 'east')");
    raw_exec(db, "INSERT INTO karidns_record_tinydns VALUES (12, 100, 'l2', 0)");
    raw_exec(db, "INSERT INTO karidns_zone_tagdefs VALUES (1, 'location', 'a', '192.0.2.0/24')");
    raw_exec(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (1, 1, 'ALSO-NOTIFY', '192.0.2.1')");
    raw_exec(db, "INSERT INTO cryptokeys (id, domain_id, flags, active, content) VALUES (1, 2, 257, 1, 'x')");
    raw_exec(db, "INSERT INTO domainmetadata (id, domain_id, kind, content) VALUES (2, 2, 'PRESIGNED', '1')");
    return db;
}

static void test_scan_failures(void) {
    printf("scans: a table that disappears after the schema check, callbacks that stop a scan, NUL bytes in the extension tables\n");
    static const struct { const char *table; int (*run)(db_conn_t *); const char *what; } cases[] = {
        { "domains",               cov_run_zones,   "list_zones" },
        { "records",               cov_run_rec_all, "scan_records" },
        { "records",               cov_run_rec_one, "scan_records" },
        { "records",               cov_run_rec_rng, "scan_records" },
        { "domainmetadata",        cov_run_meta,    "scan_metadata" },
        { "cryptokeys",            cov_run_keys,    "zones_with_keys" },
        { "karidns_domain_views",  cov_run_dv,      "scan_domain_views" },
        { "karidns_profiles",      cov_run_prof,    "scan_profiles" },
        { "karidns_changes",       cov_run_chg,     "changes_since" },
        { "karidns_record_tags",   cov_run_ext,     "karidns_record_tags" },
        { "karidns_record_tinydns", cov_run_ext,    "karidns_record_tinydns" },
        { "karidns_zone_tagdefs",  cov_run_ext,     "karidns_zone_tagdefs" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char path[600], err[DB_ERRLEN], sql[200];
        sqlite3 *db = cov_make_db("scanfail.db", path, sizeof(path));
        db_conn_t *c = db ? open_driver(path, 0, err, sizeof(err), NULL) : NULL;
        CHECK(c != NULL);
        if (!c) { if (db) sqlite3_close(db); continue; }
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
        CHECK_MSG(cases[i].run(c) == 0, "%s: the scan works before the table goes", cases[i].what);       /* the statement is prepared and cached */
        snprintf(sql, sizeof(sql), "ALTER TABLE %s RENAME TO %s_gone", cases[i].table, cases[i].table);
        raw_exec(db, sql);
        int rc = cases[i].run(c);
        CHECK_MSG(rc == -1, "%s: a step that fails is an error, not DB_STOPPED / retry: %d", cases[i].what, rc);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), cases[i].what);
        db_driver_sqlite3.close(c);
        sqlite3_close(db);
        unlink(path);
    }

    /* the callback of every scan can stop it (a non-zero return): DB_STOPPED, and the scan works again afterwards */
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = cov_make_db("scanstop.db", path, sizeof(path));
    db_conn_t *c = db ? open_driver(path, 0, err, sizeof(err), NULL) : NULL;
    CHECK(c != NULL);
    if (!c) { if (db) sqlite3_close(db); return; }
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, cov_stop_dv, NULL) == DB_STOPPED);
    CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, cov_ok_dv, NULL) == 0);
    CHECK(db_driver_sqlite3.scan_profiles(c, cov_stop_prof, NULL) == DB_STOPPED);
    CHECK(db_driver_sqlite3.scan_profiles(c, cov_ok_prof, NULL) == 0);
    CHECK(db_driver_sqlite3.scan_metadata(c, NULL, cov_stop_meta, NULL) == DB_STOPPED);
    CHECK(db_driver_sqlite3.scan_metadata(c, NULL, cov_ok_meta, NULL) == 0);
    CHECK(db_driver_sqlite3.zones_with_keys(c, cov_stop_key, NULL) == DB_STOPPED);
    CHECK(db_driver_sqlite3.zones_with_keys(c, cov_ok_key, NULL) == 0);
    {
        uint64_t last = 99;
        bool gap = true;
        CHECK(db_driver_sqlite3.changes_since(c, CSPOS(0), cov_stop_chg, NULL, &last, &gap) == DB_STOPPED);
        CHECK_MSG(last == 1 && !gap, "the cursor stops at the row the callback refused: %llu", (unsigned long long)last);
    }
    {
        db_ext_sink_t s1 = { cov_ok_tags, cov_stop_td, cov_ok_def, NULL };
        db_ext_sink_t s2 = { cov_ok_tags, cov_ok_td, cov_stop_def, NULL };
        CHECK(db_driver_sqlite3.scan_ext(c, NULL, &s1) == DB_STOPPED);
        CHECK(db_driver_sqlite3.scan_ext(c, NULL, &s2) == DB_STOPPED);
    }
    /* B8: a value with an embedded NUL byte cannot be handed on as a C string: the scan fails and names the table, row and column */
    raw_exec(db, "UPDATE karidns_domain_views SET view_name = 'v' || char(0) || 'x' WHERE domain_id = 1");
    CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, cov_ok_dv, NULL) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_domain_views");
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "NUL");
    raw_exec(db, "UPDATE karidns_profiles SET name = 'p' || char(0) || 'x' WHERE name = 'p1'");
    /* (a row of karidns_profiles is of no zone: it must not keep the zones that do not name it from being read) */
    CHECK_MSG(db_driver_sqlite3.scan_profiles(c, cov_ok_prof, NULL) == 0, "a profile whose name has a NUL is a profile that no zone can name: the others are read: %s", db_driver_sqlite3.errmsg(c));
    raw_exec(db, "UPDATE karidns_record_tags SET location_tag = 'l' || char(0) || 'x'");
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &(db_ext_sink_t){ cov_ok_tags, cov_ok_td, cov_ok_def, NULL }) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_record_tags");
    raw_exec(db, "UPDATE karidns_record_tags SET location_tag = 'lan'");
    raw_exec(db, "UPDATE karidns_record_tinydns SET loc = 'l' || char(0)");
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &(db_ext_sink_t){ cov_ok_tags, cov_ok_td, cov_ok_def, NULL }) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_record_tinydns");
    raw_exec(db, "UPDATE karidns_record_tinydns SET loc = 'l2'");
    raw_exec(db, "UPDATE karidns_zone_tagdefs SET tag = 't' || char(0) || 'x'");
    CHECK(db_driver_sqlite3.scan_ext(c, NULL, &(db_ext_sink_t){ cov_ok_tags, cov_ok_td, cov_ok_def, NULL }) == DB_ERR_DATA);
    CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_zone_tagdefs");
    db_driver_sqlite3.close(c);

    /* a database without the optional tables: the scans of the extension tables answer "unavailable", with the reason */
    sqlite3 *plain = make_db("scanplain.db", path, sizeof(path));
    add_simple_zone(plain, 1, 1, "plain.test");
    c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (c) {
        CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
        CHECK(db_driver_sqlite3.scan_profiles(c, cov_ok_prof, NULL) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_profiles does not exist");
        uint64_t seq = 0;
        CHECK(db_driver_sqlite3.changes_max(c, &seq) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(db_driver_sqlite3.errmsg(c), "karidns_changes does not exist");
        CHECK(db_driver_sqlite3.scan_domain_views(c, NULL, cov_ok_dv, NULL) == DB_ERR_UNAVAILABLE);
        db_driver_sqlite3.close(c);
    }
    sqlite3_close(plain);
    sqlite3_close(db);
}

/* ------------------------------------------------------------------ coverage: the loader's handling of a driver that fails, and its command line */

/* standard output and error of the code under test go to a file until cap_end() (the CHECKs of the test print after it) */
static int g_cap_fd1 = -1, g_cap_fd2 = -1;
static char g_cap_path[700];

static void cap_begin(void) {
    snprintf(g_cap_path, sizeof(g_cap_path), "%s/cap.out", g_dir);
    fflush(stdout);
    fflush(stderr);
    g_cap_fd1 = dup(1);
    g_cap_fd2 = dup(2);
    int fd = open(g_cap_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    dup2(fd, 1);
    dup2(fd, 2);
    close(fd);
}

static char *cap_end(void) {
    fflush(stdout);
    fflush(stderr);
    dup2(g_cap_fd1, 1);
    dup2(g_cap_fd2, 2);
    close(g_cap_fd1);
    close(g_cap_fd2);
    char *s = slurp(g_cap_path);
    unlink(g_cap_path);
    return s ? s : strdup("");
}

/* db_driver_sqlite3 with one call that fails: the (after+1)th and every later call of g_ff_fn returns g_ff_rc, and errmsg() then says
 * "injected failure of <call>".  The counters are atomic: the workers of loader-threads > 1 call it from several threads. */
static const char *volatile g_ff_fn;
static atomic_int g_ff_left;
static int g_ff_rc;
static atomic_bool g_ff_hit;
static db_driver_t g_fdrv, g_pgdrv;          /* g_pgdrv: the same, under the name of the PostgreSQL driver (for the conninfo-file checks) */

static bool ff_hit(const char *fn) {
    const char *f = g_ff_fn;
    if (!f || strcmp(f, fn) != 0) return false;
    if (atomic_fetch_sub(&g_ff_left, 1) > 0) return false;
    atomic_store(&g_ff_hit, true);
    return true;
}

static int ff_open(db_conn_t **c, const db_source_t *s, char *err, size_t n) {
    if (ff_hit("open")) {
        *c = NULL;
        snprintf(err, n, "injected failure of open");
        return g_ff_rc;
    }
    return db_driver_sqlite3.open(c, s, err, n);
}
static char g_ff_msg[80];
static const char *ff_errmsg(db_conn_t *c) { return atomic_load(&g_ff_hit) ? g_ff_msg : db_driver_sqlite3.errmsg(c); }
static int ff_check_schema(db_conn_t *c, db_schema_info_t *o) { return ff_hit("check_schema") ? g_ff_rc : db_driver_sqlite3.check_schema(c, o); }
static int ff_begin(db_conn_t *c) { return ff_hit("begin_snapshot") ? g_ff_rc : db_driver_sqlite3.begin_snapshot(c); }
static int ff_list_zones(db_conn_t *c, db_zone_cb cb, void *ud) { return ff_hit("list_zones") ? g_ff_rc : db_driver_sqlite3.list_zones(c, cb, ud); }
static int ff_find_zone(db_conn_t *c, const char *n, db_zone_cb cb, void *ud) { return ff_hit("find_zone") ? g_ff_rc : db_driver_sqlite3.find_zone(c, n, cb, ud); }
static int ff_scan_records(db_conn_t *c, const int64_t *d, db_record_cb cb, void *ud) { return ff_hit("scan_records") ? g_ff_rc : db_driver_sqlite3.scan_records(c, d, cb, ud); }
static int ff_scan_range(db_conn_t *c, int64_t lo, int64_t hi, db_record_cb cb, void *ud) { return ff_hit("scan_records_range") ? g_ff_rc : db_driver_sqlite3.scan_records_range(c, lo, hi, cb, ud); }
static int ff_scan_metadata(db_conn_t *c, const int64_t *d, db_meta_cb cb, void *ud) { return ff_hit("scan_metadata") ? g_ff_rc : db_driver_sqlite3.scan_metadata(c, d, cb, ud); }
static int ff_keys(db_conn_t *c, db_key_cb cb, void *ud) { return ff_hit("zones_with_keys") ? g_ff_rc : db_driver_sqlite3.zones_with_keys(c, cb, ud); }
static int ff_keys_in(db_conn_t *c, const int64_t *ids, size_t n, db_key_cb cb, void *ud) { return ff_hit("zones_with_keys") ? g_ff_rc : db_driver_sqlite3.zones_with_keys_in(c, ids, n, cb, ud); }
static int ff_views(db_conn_t *c, const int64_t *d, db_domain_view_cb cb, void *ud) { return ff_hit("scan_domain_views") ? g_ff_rc : db_driver_sqlite3.scan_domain_views(c, d, cb, ud); }
static int ff_views_in(db_conn_t *c, const int64_t *ids, size_t n, db_domain_view_cb cb, void *ud) { return ff_hit("scan_domain_views") ? g_ff_rc : db_driver_sqlite3.scan_domain_views_in(c, ids, n, cb, ud); }
static int ff_profiles(db_conn_t *c, db_profile_cb cb, void *ud) { return ff_hit("scan_profiles") ? g_ff_rc : db_driver_sqlite3.scan_profiles(c, cb, ud); }
static int ff_ext(db_conn_t *c, const int64_t *d, const db_ext_sink_t *s) { return ff_hit("scan_ext") ? g_ff_rc : db_driver_sqlite3.scan_ext(c, d, s); }
static int ff_findings(db_conn_t *c, const db_check_opts_t *o, db_finding_cb cb, void *ud) { return ff_hit("schema_findings") ? g_ff_rc : db_driver_sqlite3.schema_findings(c, o, cb, ud); }

static void ff_init(void) {
    g_fdrv = db_driver_sqlite3;
    g_fdrv.open = ff_open;
    g_fdrv.errmsg = ff_errmsg;
    g_fdrv.check_schema = ff_check_schema;
    g_fdrv.begin_snapshot = ff_begin;
    g_fdrv.list_zones = ff_list_zones;
    g_fdrv.find_zone = ff_find_zone;
    g_fdrv.scan_records = ff_scan_records;
    g_fdrv.scan_records_range = ff_scan_range;
    g_fdrv.scan_metadata = ff_scan_metadata;
    g_fdrv.zones_with_keys = ff_keys;
    g_fdrv.zones_with_keys_in = ff_keys_in;
    g_fdrv.scan_domain_views = ff_views;
    g_fdrv.scan_domain_views_in = ff_views_in;
    g_fdrv.scan_profiles = ff_profiles;
    g_fdrv.scan_ext = ff_ext;
    g_fdrv.schema_findings = ff_findings;
    g_pgdrv = g_fdrv;
    g_pgdrv.name = "postgresql";
}

static void ff_arm(const char *fn, int rc, int after) {
    snprintf(g_ff_msg, sizeof(g_ff_msg), "injected failure of %s", fn ? fn : "-");
    g_ff_fn = fn;
    g_ff_rc = rc;
    atomic_store(&g_ff_left, after);
    atomic_store(&g_ff_hit, false);
}

/* run_dump() with the failing driver; *log is what the loader wrote to standard error */
static int ff_dump(const char *path, const char *only, uint32_t threads, const char *map_view, char **log) {
    char outp[700];
    snprintf(outp, sizeof(outp), "%s/ffdump.out", g_dir);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = &g_fdrv;
    x.nthreads = threads;
    x.map_view = map_view;
    kdb_enc_init(&x.enc);
    x.out = fopen(outp, "wb");
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    cap_begin();
    int st = run_dump(&x, &src, only);
    *log = cap_end();
    fclose(x.out);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    unlink(outp);
    return st;
}

/* run_check() with the failing driver (drv: g_fdrv or g_pgdrv, src: its source); *out is the protocol text */
static int ff_check(const db_driver_t *drv, const db_source_t *src, char **out) {
    char outp[700];
    snprintf(outp, sizeof(outp), "%s/ffcheck.out", g_dir);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = drv;
    x.nthreads = 1;
    x.check = true;
    kdb_enc_init(&x.enc);
    g_chk_out = fopen(outp, "wb");
    g_chk_errors = g_chk_warnings = 0;
    g_chk_zone[0] = '\0';
    g_chk_id = 0;
    int st = run_check(&x, src);
    fclose(g_chk_out);
    g_chk_out = NULL;
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    *out = slurp(outp);
    unlink(outp);
    if (!*out) *out = strdup("");
    return st;
}

/* L2 (D20): with loader-threads > 1 the workers' snapshots are later than the main thread's (zone list, metadata, keys).  A commit in between
 * (seen as a different position of the change log in a worker's snapshot) would give a zone that mixes two commits; the source is read
 * again from the start, before anything of it is committed, and the result is the state after the commit. */
static char g_l2_path[600];
static void l2_commit(void) {
    sqlite3 *db = raw_open(g_l2_path, SQLITE_OPEN_READWRITE);
    if (!db) return;
    raw_exec(db, "UPDATE records SET content = '192.0.2.99' WHERE id = 40");
    raw_exec(db, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 3)");
    sqlite3_close(db);
}

static void test_pool_snapshot_moved(void) {
    printf("loader-threads: a commit between the main thread's snapshot and the workers' reads the source again\n");
    char path[600];
    sqlite3 *db = cov_make_db("l2pool.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    add_rec(db, 40, 1, "www.s1.test", "A", "192.0.2.1", 300, -1, 0, NULL);
    sqlite3_close(db);
    snprintf(g_l2_path, sizeof(g_l2_path), "%s", path);

    g_threads = 2;
    dump_t d0, d1, d2;
    unsigned again0 = g_pool_again;
    run_dump_mem(path, NULL, &d0);                                     /* a quiet source: read once */
    CHECK_MSG(d0.status == 0 && d0.stream_ok, "quiet source: exit %d (%s)", d0.status, d0.sm_reason);
    CHECK_MSG(g_pool_again == again0, "a quiet source is not read again (%u)", g_pool_again - again0);
    g_pool_hook = l2_commit;
    run_dump_mem(path, NULL, &d1);
    CHECK_MSG(g_pool_again == again0 + 1, "the commit between the snapshots made one more reading (%u)", g_pool_again - again0);
    CHECK_MSG(d1.status == 0 && d1.stream_ok, "after the commit: exit %d (%s)", d1.status, d1.sm_reason);
    run_dump_mem(path, NULL, &d2);                                     /* the database as it is now */
    CHECK_MSG(g_pool_again == again0 + 1, "no further reading (%u)", g_pool_again - again0);
    CHECK_MSG(d1.len == d2.len && d1.len > 0 && memcmp(d1.bytes, d2.bytes, d1.len) == 0,
              "the dump read after the commit is the state after the commit (%zu bytes, now %zu)", d1.len, d2.len);
    CHECK_MSG(d0.len > 0 && (d0.len != d1.len || memcmp(d0.bytes, d1.bytes, d0.len) != 0), "the commit is in the dump");
    g_threads = 1;
    dump_free(&d0);
    dump_free(&d1);
    dump_free(&d2);
}

static void test_driver_faults(void) {
    printf("loader: a driver call that fails (dump, loader-threads, check)\n");
    ff_init();
    char path[600], ppath[600], *log;
    sqlite3 *db = cov_make_db("ff.db", path, sizeof(path));
    sqlite3_close(db);
    sqlite3 *pdb = make_db("ffpool.db", ppath, sizeof(ppath));
    for (int i = 1; i <= 8; i++) {
        char n[40];
        snprintf(n, sizeof(n), "p%d.test", i);
        add_simple_zone(pdb, i, i * 10, n);
    }
    sqlite3_close(pdb);

    ff_arm(NULL, 0, 0);
    { int hs = ff_dump(path, NULL, 1, NULL, &log); CHECK_MSG(hs == EXIT_OK, "healthy: %d %s", hs, log); }        /* the wrapper alone changes nothing */
    free(log);

    /* a dump: the failing call, the words the loader logs for it, and the exit status for a failure and for "busy, try again" */
    static const struct { const char *fn; const char *map_view; const char *only; const char *what; } dump_cases[] = {
        { "open",              NULL, NULL,      "injected failure of open" },
        { "check_schema",      NULL, NULL,      "schema: " },
        { "begin_snapshot",    NULL, NULL,      "snapshot: " },
        { "list_zones",        NULL, NULL,      "reading the zone list: " },
        { "find_zone",         NULL, "s1.test", "reading the zone list: " },
        { "scan_domain_views", "va", NULL,      "reading karidns_domain_views: " },
        { "zones_with_keys",   NULL, NULL,      "reading metadata: " },
        { "scan_profiles",     NULL, NULL,      "reading karidns_profiles: " },
        { "scan_metadata",     NULL, NULL,      "reading metadata: " },
        { "scan_ext",          NULL, NULL,      "reading the tags and tinydns attributes: " },
        { "scan_records",      NULL, NULL,      "reading records: " },
        { "scan_records",      NULL, "s1.test", "reading the zone: " },
        { "scan_metadata",     NULL, "s1.test", "reading the zone: " },
    };
    for (size_t i = 0; i < sizeof(dump_cases) / sizeof(dump_cases[0]); i++) {
        for (int retry = 0; retry < 2; retry++) {
            ff_arm(dump_cases[i].fn, retry ? DB_ERR_RETRY : -1, 0);
            int st = ff_dump(path, dump_cases[i].only, 1, dump_cases[i].map_view, &log);
            CHECK_MSG(st == (retry ? EXIT_RETRY : EXIT_ERROR), "dump, %s fails (%s): exit status %d", dump_cases[i].fn, retry ? "busy" : "error", st);
            CHECK_MSG(strstr(log, dump_cases[i].what) != NULL && strstr(log, "injected failure") != NULL, "dump, %s fails: log \"%s\"", dump_cases[i].fn, log);
            free(log);
        }
    }

    /* loader-threads 4: a worker has its own connection; its failure ends the load with that status */
    static const struct { const char *fn; int after; const char *what; } pool_cases[] = {
        { "open",               1, "injected failure of open" },       /* the first open is the main thread's */
        { "check_schema",       1, "schema: " },
        { "begin_snapshot",     1, "snapshot: " },
        { "scan_records_range", 0, "reading records: " },
    };
    for (size_t i = 0; i < sizeof(pool_cases) / sizeof(pool_cases[0]); i++) {
        for (int retry = 0; retry < 2; retry++) {
            ff_arm(pool_cases[i].fn, retry ? DB_ERR_RETRY : -1, pool_cases[i].after);
            int st = ff_dump(ppath, NULL, 4, NULL, &log);
            CHECK_MSG(st == (retry ? EXIT_RETRY : EXIT_ERROR), "4 threads, %s fails (%s): exit status %d", pool_cases[i].fn, retry ? "busy" : "error", st);
            CHECK_MSG(strstr(log, pool_cases[i].what) != NULL, "4 threads, %s fails: log \"%s\"", pool_cases[i].fn, log);
            free(log);
        }
    }
    ff_arm(NULL, 0, 0);
    CHECK(ff_dump(ppath, NULL, 4, NULL, &log) == EXIT_OK);
    free(log);

    /* --check: a failing call is an E line and the exit status of a source that could not be read */
    static const struct { const char *fn; const char *what; } chk_cases[] = {
        { "open",              "injected failure of open" },
        { "schema_findings",   "schema: " },
        { "check_schema",      "schema: " },
        { "begin_snapshot",    "snapshot: " },
        { "list_zones",        "reading the zone list: " },
        { "scan_domain_views", "reading karidns_domain_views: " },
        { "zones_with_keys",   "reading metadata: " },
        { "scan_profiles",     "reading karidns_profiles: " },
        { "scan_metadata",     "reading metadata: " },
        { "scan_ext",          "reading the tags and tinydns attributes: " },
        { "scan_records",      "reading records: " },
    };
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    for (size_t i = 0; i < sizeof(chk_cases) / sizeof(chk_cases[0]); i++) {
        for (int retry = 0; retry < 2; retry++) {
            ff_arm(chk_cases[i].fn, retry ? DB_ERR_RETRY : -1, 0);
            char *out;
            int st = ff_check(&g_fdrv, &src, &out);
            CHECK_MSG(st == (retry ? EXIT_RETRY : EXIT_ERROR), "check, %s fails (%s): exit status %d", chk_cases[i].fn, retry ? "busy" : "error", st);
            CHECK_MSG(strstr(out, chk_cases[i].what) != NULL && strstr(out, "injected failure") != NULL && check_lines_ok(out),
                      "check, %s fails: \"%s\"", chk_cases[i].fn, out);
            free(out);
        }
    }
    /* the production schema check refuses, but the findings had nothing to say (check_schema is the only one that fails) */
    ff_arm("check_schema", -1, 0);
    {
        char *out;
        CHECK(ff_check(&g_fdrv, &src, &out) == EXIT_ERROR);
        CHECK_HAS(out, "E\t\t0\tschema: ");
        free(out);
    }
    ff_arm(NULL, 0, 0);

    /* the file a source is read from is checked before the driver opens it: the words for what is wrong with it */
    char out_path[700], *out;
    snprintf(out_path, sizeof(out_path), "%s/ffdir", g_dir);
    mkdir(out_path, 0700);
    db_source_t dsrc = { "sqlite3", out_path, NULL, NULL, 0, false };
    CHECK(ff_check(&g_fdrv, &dsrc, &out) == EXIT_ERROR);
    CHECK_HAS(out, "database file '");
    CHECK_HAS(out, "is not a regular file");
    free(out);
    db_source_t psrc = { "postgresql", NULL, out_path, NULL, 0, false };
    CHECK(ff_check(&g_pgdrv, &psrc, &out) == EXIT_ERROR);
    CHECK_HAS(out, "conninfo-file '");
    CHECK_HAS(out, "is not a regular file");
    free(out);
    snprintf(out_path, sizeof(out_path), "%s/ffconninfo", g_dir);
    FILE *cf = fopen(out_path, "w");
    if (cf) { fputs("host=db.example.test\n", cf); fclose(cf); }
    chmod(out_path, 0644);
    psrc.conninfo_file = out_path;
    psrc.database_file = path;
    CHECK(ff_check(&g_pgdrv, &psrc, &out) == EXIT_ERROR);
    CHECK_HAS(out, "has mode 0644; the loader requires 0600 or 0400");
    free(out);
    chmod(out_path, 0600);
    CHECK(ff_check(&g_pgdrv, &psrc, &out) != EXIT_ERROR);      /* mode 0600, owned by this user: the check goes on to read the source */
    CHECK(strstr(out, "conninfo-file") == NULL);
    free(out);
    unlink(out_path);
    snprintf(out_path, sizeof(out_path), "%s/ffdir", g_dir);
    rmdir(out_path);
    unlink(path);
    unlink(ppath);
}

/* main() of the loader with an argument vector; its standard output and error, and the exit status */
static int cli_argv(int n, const char **argv, char **out) {
    cap_begin();
    optind = 1;
#if defined(__FreeBSD__) || defined(__APPLE__)
    optreset = 1;
#else
    optind = 0;
#endif
    int st = dbloader_main(n, (char **)argv);
    *out = cap_end();
    return st;
}

static void test_cli(void) {
    printf("loader: command line\n");
    char path[600];
    sqlite3 *db = make_db("cli.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "cli.test");
    sqlite3_close(db);
    static const struct { const char *args[16]; int status; const char *needle; } cases[] = {
        { { "--view-index", "70000", NULL }, EXIT_USAGE, "--view-index must be 0..65535" },
        { { "--view-index", "-1", NULL }, EXIT_USAGE, "--view-index must be 0..65535" },
        { { "--default-ttl", "0", NULL }, EXIT_USAGE, "--default-ttl must be 1.." },
        { { "--loader-threads", "17", NULL }, EXIT_USAGE, "--loader-threads must be 1..16" },
        { { "--max-zone-records", "1", NULL }, EXIT_USAGE, "--max-zone-records must be 2..4294967295" },
        { { "--max-zone-bytes", "100", NULL }, EXIT_USAGE, "--max-zone-bytes must be 65535..68719476736" },
        { { "--no-such-option", NULL }, EXIT_USAGE, "usage:" },
        { { "stray", NULL }, EXIT_USAGE, "unexpected argument 'stray'" },
        { { "-s", "abc", NULL }, EXIT_USAGE, "-s needs a file descriptor number" },
        { { "-s", "5", "--dump", "-", NULL }, EXIT_USAGE, "-s cannot be combined with the dump options" },
        { { "--check", "--dump", "-", NULL }, EXIT_USAGE, "--check cannot be combined with --dump, --zone or --map-view" },
        { { "--check", "--zone", "a.test", NULL }, EXIT_USAGE, "--check cannot be combined" },
        { { "--check", "--map-view", "v", NULL }, EXIT_USAGE, "--check cannot be combined" },
        { { "--auto-reload", NULL }, EXIT_USAGE, "are for --check" },
        { { "--server-id", "ns1", NULL }, EXIT_USAGE, "are for --check" },
        { { "--ecs-tag", "a", NULL }, EXIT_USAGE, "are for --check" },
        { { "--location-tag", "a", NULL }, EXIT_USAGE, "are for --check" },
        { { "--max-zone-records", "9", NULL }, EXIT_USAGE, "are for --check" },
        { { "--max-zone-bytes", "70000", NULL }, EXIT_USAGE, "are for --check" },
        { { NULL }, EXIT_USAGE, "--dump (or --check) and --driver are required" },
        { { "--dump", "-", NULL }, EXIT_USAGE, "--dump (or --check) and --driver are required" },
        { { "--driver", "sqlite3", NULL }, EXIT_USAGE, "--dump (or --check) and --driver are required" },
        { { "--dump", "-", "--driver", "nosuch", NULL }, EXIT_USAGE, "unknown driver 'nosuch' (compiled in: " },
#ifndef KARIDNS_DB_POSTGRESQL
        { { "--dump", "-", "--driver", "postgresql", "--conninfo-file", "c", NULL }, EXIT_USAGE, "driver postgresql is not available in this build" },
#endif
        { { "--dump", "-", "--driver", "sqlite3", NULL }, EXIT_USAGE, "driver sqlite3 needs --database-file" },
        { { "--dump", "-", "--driver", "sqlite3", "--database-file", "@DB@", "--schema", "s", NULL }, EXIT_USAGE, "are for the postgresql driver" },
        { { "--dump", "-", "--driver", "sqlite3", "--database-file", "@DB@", "--conninfo-file", "c", NULL }, EXIT_USAGE, "are for the postgresql driver" },
        { { "--dump", "/nonexistent.example/dir/out", "--driver", "sqlite3", "--database-file", "@DB@", NULL }, EXIT_ERROR, "cannot create /nonexistent.example/dir/out" },
        { { "--version", NULL }, EXIT_OK, "karidns-dbloader " },
        { { "--drivers", NULL }, EXIT_OK, "sqlite3\n" },
        { { "-h", NULL }, EXIT_OK, "exit status:" },
        { { "--dump", "-", "--driver", "sqlite3", "--database-file", "@DB@", "--zone", "cli.test", "--view-index", "3", "--default-ttl", "60", NULL }, EXIT_OK, NULL },
        { { "--dump", "-", "--driver", "sqlite3", "--database-file", "@DB@", "--loader-threads", "2", NULL }, EXIT_OK, NULL },
        { { "--check", "--driver", "sqlite3", "--database-file", "@DB@", "--auto-reload", "--server-id", "ns1", "--ecs-tag", "e1", "--location-tag", "l1", NULL },
          EXIT_ZONES_FAILED, "R\t" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const char *argv[32];
        int n = 0;
        argv[n++] = "karidns-dbloader";
        for (int k = 0; cases[i].args[k]; k++) argv[n++] = strcmp(cases[i].args[k], "@DB@") == 0 ? path : cases[i].args[k];
        argv[n] = NULL;
        char *out;
        int st = cli_argv(n, argv, &out);
        CHECK_MSG(st == cases[i].status, "case %zu (%s): exit status %d, wanted %d: %.200s", i, n > 1 ? argv[1] : "no argument", st, cases[i].status, out);
        if (cases[i].needle) CHECK_MSG(strstr(out, cases[i].needle) != NULL, "case %zu (%s): output lacks \"%s\": %.200s", i, n > 1 ? argv[1] : "no argument", cases[i].needle, out);
        free(out);
    }
    {   /* 256 --ecs-tag / --location-tag is the limit */
        static char tags[300][8];
        const char *argv[700];
        int n = 0;
        argv[n++] = "karidns-dbloader";
        argv[n++] = "--check";
        for (int i = 0; i < 257; i++) {
            snprintf(tags[i], sizeof(tags[i]), "t%d", i);
            argv[n++] = "--ecs-tag";
            argv[n++] = tags[i];
        }
        char *out;
        CHECK(cli_argv(n, argv, &out) == EXIT_USAGE);
        CHECK_HAS(out, "at most 256 --ecs-tag and 256 --location-tag");
        free(out);
    }
    unlink(path);
}

/* profiles a zone names that cannot be used, a zone mapped to more views than --check lists: the findings of --check and the ZONE_FAILED reasons of the dump */
/* review 0.7: with loader-threads > 1 a commit that fails without a write error or out of memory (an encoder error: here a sticky one, so that the PROFILE in front of
 * the first zone cannot be made) ends the load as with one thread (TK_FATAL; finish_pos()); run_pool() returned 0 and the load went on to its next message */
static void test_pool_commit_fail(void) {
    printf("loader-threads: a commit that fails ends the load as with one thread\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("pcf.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    raw_exec(db, "CREATE TABLE karidns_profiles (name VARCHAR(64) PRIMARY KEY, settings TEXT NOT NULL)");
    raw_exec(db, "INSERT INTO karidns_profiles VALUES ('p', 'notify no;')");
    for (int i = 1; i <= 4; i++) {
        char n[40];
        snprintf(n, sizeof(n), "pc%d.test", i);
        add_simple_zone(db, i, i * 10, n);
        sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (%d, 'X-KARIDNS-PROFILE', 'p')", i);
    }
    sqlite3_close(db);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    kdb_enc_init(&x.enc);
    x.drv = &db_driver_sqlite3;
    x.nthreads = 2;
    x.out = tmpfile();
    x.conn = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(x.out != NULL && x.conn != NULL);
    if (!x.out || !x.conn) return;
    db_schema_info_t si;
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    CHECK(x.drv->check_schema(x.conn, &si) == 0 && x.drv->begin_snapshot(x.conn) == 0);
    CHECK(x.drv->list_zones(x.conn, zone_cb, &x) == 0 && x.nz == 4);
    CHECK(x.drv->scan_profiles(x.conn, prof_cb, &x) == 0 && x.nprofs == 1);
    x.wl = malloc(4 * sizeof(*x.wl));
    CHECK(x.wl != NULL);
    if (x.wl)
        for (size_t i = 0; i < x.nz; i++) x.wl[x.nwl++] = i;
    x.batch_open = true;                                               /* (send_simple_header() has nothing to send) */
    x.enc.err = true;
    const int st = x.wl ? run_pool(&x, &src, false, x.nz, 2) : -1;
    CHECK_MSG(st == TK_FATAL && !x.io_error && !x.oom, "run_pool: %d (io_error %d, oom %d)", st, x.io_error, x.oom);
    x.drv->end_snapshot(x.conn);
    x.drv->close(x.conn);
    x.conn = NULL;
    fclose(x.out);
    for (size_t i = 0; i < x.cpsent; i++) free(x.psent[i].text);
    free(x.psent);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
}

static void test_profiles_and_views(void) {
    printf("check and dump: unusable profiles, more than 40 views of a zone\n");
    char path[600];
    sqlite3 *db = make_db("prof.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    raw_exec(db, "CREATE TABLE karidns_profiles (name VARCHAR(64) PRIMARY KEY, settings TEXT NOT NULL)");
    raw_exec(db, "CREATE TABLE karidns_domain_views (domain_id INTEGER NOT NULL, view_name VARCHAR(64) NOT NULL, PRIMARY KEY (domain_id, view_name))");
    raw_exec(db, "INSERT INTO karidns_profiles VALUES ('okp', 'rate-limit { responses-per-second 5; };')");
    raw_exec(db, "INSERT INTO karidns_profiles VALUES ('ctl', 'rate-limit { responses-per-second 5; };' || char(1))");
    raw_exec(db, "INSERT INTO karidns_profiles VALUES ('big', replace(hex(zeroblob(35000)), '0', 'a'))");
    static const char *const names[] = { "ok.test", "ctl.test", "big.test", "gone.test", "views.test" };
    static const char *const prof[] = { "okp", "ctl", "big", "nosuchprofile", NULL };
    for (int i = 0; i < 5; i++) {
        add_simple_zone(db, i + 1, (i + 1) * 10, names[i]);
        if (prof[i]) sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (%d, 'X-KARIDNS-PROFILE', %Q)", i + 1, prof[i]);
    }
    for (int v = 0; v < 45; v++) sqlf(db, "INSERT INTO karidns_domain_views VALUES (5, 'view%02d')", v);
    sqlite3_close(db);

    int st;
    char *out = check_run(path, false, &st);
    CHECK(check_lines_ok(out));
    CHECK(st == EXIT_ZONES_FAILED);
    CHECK_HAS(out, "E\tctl.test.\t2\tthe profile 'ctl' cannot be used: its settings text has a character other than printable ASCII, TAB and LF");
    CHECK_HAS(out, "E\tbig.test.\t3\tthe profile 'big' cannot be used: its settings text is longer than 65535 bytes");
    CHECK_HAS(out, "E\tgone.test.\t4\tthe profile 'nosuchprofile' (X-KARIDNS-PROFILE) is not defined in karidns_profiles");
    CHECK_HAS(out, "W\tviews.test.\t5\tkaridns_domain_views has more than 40 rows for this zone; the rest are not checked");
    CHECK(strstr(out, "E\tok.test.") == NULL);
    free(out);

    dump_t d;
    run_dump_mem(path, NULL, &d);
    CHECK_MSG(d.status == EXIT_ZONES_FAILED, "dump exit status %d", d.status);
    CHECK_MSG(d.n_failed == 3, "%zu zones failed", d.n_failed);
    bool f_ctl = false, f_big = false, f_gone = false;
    for (size_t i = 0; i < d.n_failed && i < 16; i++) {
        if (!strcmp(d.failed_name[i], "ctl.test.")) f_ctl = strstr(d.failed_reason[i], "character other than printable ASCII") != NULL;
        if (!strcmp(d.failed_name[i], "big.test.")) f_big = strstr(d.failed_reason[i], "longer than 65535 bytes") != NULL;
        if (!strcmp(d.failed_name[i], "gone.test.")) f_gone = strstr(d.failed_reason[i], "not defined in karidns_profiles") != NULL;
    }
    CHECK(f_ctl && f_big && f_gone);
    dump_free(&d);
    unlink(path);
}

/* D1a step 6: scan_apex - the enabled SOA and NS rows whose name is the domain's, ORDER BY domain_id, id; one zone or all */
typedef struct { int64_t dom[16]; bool soa[16]; uint16_t at[16]; char name[16][40]; char content[16][40]; bool ttl_null[16]; int64_t ttl[16]; size_t n, stop_at; } ap_t;
static int ap_collect(void *ud, const db_apex_row_t *r) {
    ap_t *a = ud;
    if (a->n < 16) {
        a->dom[a->n] = r->domain_id;
        a->soa[a->n] = r->is_soa;
        a->at[a->n] = r->addr_type;
        snprintf(a->name[a->n], sizeof(a->name[0]), "%s", r->name ? r->name : "(null)");
        snprintf(a->content[a->n], sizeof(a->content[0]), "%s", r->content ? r->content : "(null)");
        a->ttl_null[a->n] = r->ttl_null;
        a->ttl[a->n] = r->ttl;
        a->n++;
    }
    return a->stop_at && a->n >= a->stop_at;
}
static void test_scan_apex(void) {
    printf("scan_apex: the apex SOA and NS rows\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("apex.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    add_zone(db, 1, "p1.test", "NATIVE");
    add_zone(db, 2, "p2.test", "NATIVE");
    add_zone(db, 3, "p3.test", "NATIVE");
    add_rec(db, 20, 1, "p1.test", "NS", "ns2.example", 600, -1, 0, NULL);       /* (written first, a higher id than the SOA: the order is by id) */
    add_rec(db, 10, 1, "p1.test", "SOA", "soa-p1", 900, -1, 0, NULL);
    add_rec(db, 11, 1, "P1.TEST", "NS", "ns1.example", -1, -1, 0, NULL);        /* the owner in capitals is the apex (NOCASE); no TTL */
    add_rec(db, 12, 1, "p1.test", "NS", "ns-off.example", 600, -1, 1, NULL);     /* disabled */
    add_rec(db, 13, 1, "sub.p1.test", "NS", "ns-sub.example", 600, -1, 0, NULL); /* a delegation, not the apex */
    add_rec(db, 14, 1, "p1.test", "A", "192.0.2.1", 600, -1, 0, NULL);           /* not SOA or NS */
    add_rec(db, 30, 2, "p2.test", "SOA", "soa-p2", 300, -1, 0, NULL);
    add_rec(db, 31, 2, "p3.test", "NS", "ns-other-zone.example", 600, -1, 0, NULL);      /* (zone 2's row with zone 3's name) */
    add_rec(db, 40, 3, "p3.test", "NS", "ns3.example", 60, -1, 0, NULL);
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    ap_t a;
    memset(&a, 0, sizeof(a));
    CHECK(db_driver_sqlite3.scan_apex != NULL && db_driver_sqlite3.scan_apex(c, NULL, ap_collect, &a) == 0 && a.n == 5);      // (zone 2's row that carries zone 3's name is nobody's apex)
    if (a.n == 5) {
        CHECK(a.dom[0] == 1 && a.soa[0] && strcmp(a.content[0], "soa-p1") == 0 && !a.ttl_null[0] && a.ttl[0] == 900);
        CHECK(a.dom[1] == 1 && !a.soa[1] && strcmp(a.content[1], "ns1.example") == 0 && a.ttl_null[1]);
        CHECK(a.dom[2] == 1 && !a.soa[2] && strcmp(a.content[2], "ns2.example") == 0 && a.ttl[2] == 600);
        CHECK(a.dom[3] == 2 && a.soa[3] && strcmp(a.content[3], "soa-p2") == 0 && a.ttl[3] == 300);
        CHECK(a.dom[4] == 3 && !a.soa[4] && strcmp(a.content[4], "ns3.example") == 0 && a.ttl[4] == 60);
    }
    memset(&a, 0, sizeof(a));
    int64_t one = 1;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0 && a.n == 3 && a.dom[0] == 1 && a.dom[2] == 1);
    memset(&a, 0, sizeof(a));
    one = 3;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0 && a.n == 1 && a.dom[0] == 3);
    memset(&a, 0, sizeof(a));
    one = 99;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0 && a.n == 0);
    memset(&a, 0, sizeof(a));
    a.stop_at = 2;
    CHECK(db_driver_sqlite3.scan_apex(c, NULL, ap_collect, &a) == DB_STOPPED && a.n == 2);
    db_driver_sqlite3.close(c);
    unlink(path);
}

/* D1a step 6 (in-zone glue): the A and AAAA rows of the zone whose owner is the target of an apex NS row inside the zone (the compare ignores case and a trailing dot of
 * the NS content), in id order with the SOA and NS rows; not a disabled row, not another name, not an out-of-zone target, not another zone's row */
static void test_scan_apex_glue(void) {
    printf("scan_apex: the addresses of the NS targets inside the zone\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("apexglue.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    add_zone(db, 1, "g1.test", "NATIVE");
    add_zone(db, 2, "g2.test", "NATIVE");
    add_rec(db, 10, 1, "g1.test", "SOA", "soa-g1", 900, -1, 0, NULL);
    add_rec(db, 11, 1, "g1.test", "NS", "ns1.g1.test.", 3600, -1, 0, NULL);          /* (a trailing dot) */
    add_rec(db, 12, 1, "g1.test", "NS", "NS2.G1.TEST", 3600, -1, 0, NULL);           /* (capitals) */
    add_rec(db, 13, 1, "g1.test", "NS", "ns3.other.example", 3600, -1, 0, NULL);     /* (outside the zone) */
    add_rec(db, 14, 1, "g1.test", "NS", "ns-off.g1.test", 3600, -1, 1, NULL);        /* (disabled NS: its target is nobody's) */
    add_rec(db, 20, 1, "ns1.g1.test", "AAAA", "2001:db8::1", 600, -1, 0, NULL);      /* (before the A: the order is by id) */
    add_rec(db, 21, 1, "ns1.g1.test", "A", "192.0.2.1", 300, -1, 0, NULL);
    add_rec(db, 22, 1, "ns2.g1.test", "A", "192.0.2.2", -1, -1, 0, NULL);            /* (a name in lower case for an NS written in capitals; no TTL) */
    add_rec(db, 23, 1, "ns1.g1.test", "A", "192.0.2.99", 300, -1, 1, NULL);          /* (disabled) */
    add_rec(db, 24, 1, "www.g1.test", "A", "192.0.2.80", 300, -1, 0, NULL);          /* (not an NS target) */
    add_rec(db, 25, 1, "ns3.other.example", "A", "192.0.2.3", 300, -1, 0, NULL);     /* (an out-of-zone target) */
    add_rec(db, 26, 1, "ns-off.g1.test", "A", "192.0.2.4", 300, -1, 0, NULL);        /* (the NS row is disabled) */
    add_rec(db, 27, 1, "ns1.g1.test", "TXT", "not an address", 300, -1, 0, NULL);
    add_rec(db, 30, 2, "g2.test", "SOA", "soa-g2", 900, -1, 0, NULL);
    add_rec(db, 31, 2, "g2.test", "NS", "ns1.g1.test", 3600, -1, 0, NULL);           /* (the target is in zone 1, not in zone 2) */
    add_rec(db, 32, 2, "ns1.g1.test", "A", "192.0.2.77", 300, -1, 0, NULL);          /* (not inside zone 2) */
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    ap_t a;
    memset(&a, 0, sizeof(a));
    CHECK(db_driver_sqlite3.scan_apex(c, NULL, ap_collect, &a) == 0 && a.n == 13);
    if (a.n == 13) {
        CHECK(a.dom[0] == 1 && a.soa[0] && a.at[0] == 0 && strcmp(a.name[0], "g1.test") == 0);
        CHECK(a.dom[1] == 1 && !a.soa[1] && a.at[1] == 0 && strcmp(a.content[1], "ns1.g1.test.") == 0);
        CHECK(a.dom[2] == 1 && a.at[2] == 0 && strcmp(a.content[2], "NS2.G1.TEST") == 0 && a.at[3] == 0 && strcmp(a.content[3], "ns3.other.example") == 0);
        CHECK(a.at[4] == 28 && strcmp(a.name[4], "ns1.g1.test") == 0 && strcmp(a.content[4], "2001:db8::1") == 0 && a.ttl[4] == 600);
        CHECK(a.at[5] == 1 && strcmp(a.name[5], "ns1.g1.test") == 0 && strcmp(a.content[5], "192.0.2.1") == 0 && a.ttl[5] == 300);
        CHECK(a.at[6] == 1 && strcmp(a.name[6], "ns2.g1.test") == 0 && strcmp(a.content[6], "192.0.2.2") == 0 && a.ttl_null[6]);
        /* (D1a step 7: the address of an NS target outside the zone, wherever it is, comes with the zone that has the NS row, in id order) */
        CHECK(a.dom[7] == 1 && a.at[7] == 1 && strcmp(a.name[7], "ns3.other.example") == 0 && strcmp(a.content[7], "192.0.2.3") == 0);
        CHECK(a.dom[8] == 2 && a.at[8] == 28 && strcmp(a.name[8], "ns1.g1.test") == 0 && a.dom[9] == 2 && a.at[9] == 1 && strcmp(a.content[9], "192.0.2.1") == 0);
        CHECK(a.dom[10] == 2 && a.soa[10] && a.dom[11] == 2 && !a.soa[11] && a.at[11] == 0);       /* (zone 2: its SOA and its apex NS row) */
        CHECK(a.dom[12] == 2 && a.at[12] == 1 && strcmp(a.content[12], "192.0.2.77") == 0);          /* (the target is not inside zone 2: all three addresses of the name, also the one in zone 2) */
    }
    memset(&a, 0, sizeof(a));
    int64_t one = 1;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0 && a.n == 8 && a.dom[6] == 1 && a.at[6] == 1 && a.at[7] == 1);
    memset(&a, 0, sizeof(a));
    one = 2;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0 && a.n == 5 && a.dom[0] == 2 && a.dom[4] == 2);
    db_driver_sqlite3.close(c);
    unlink(path);
}

/* D1a step 7: the addresses of the NS targets that are outside the zone, from any zone of the source (the NOTIFY the Backend sends while the zone is out of memory):
 * the A and AAAA rows whose name is the target (lower case, a trailing dot of the NS content and its capitals ignored), enabled, with the domain_id of the zone that has
 * the NS row; a target with no address gives no row; an in-zone target is not repeated (it is the glue's) */
static void test_scan_apex_cross(void) {
    printf("scan_apex: the addresses of the NS targets outside the zone\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("apexcross.db", path, sizeof(path));
    CHECK(db != NULL);
    if (!db) return;
    add_zone(db, 1, "c1.test", "NATIVE");
    add_zone(db, 2, "prov.test", "NATIVE");
    add_zone(db, 3, "c3.test", "NATIVE");
    add_rec(db, 10, 1, "c1.test", "NS", "ns1.prov.test.", 3600, -1, 0, NULL);        /* (outside, a trailing dot) */
    add_rec(db, 11, 1, "c1.test", "NS", "NS2.Prov.Test", 3600, -1, 0, NULL);         /* (capitals in the NS content) */
    add_rec(db, 12, 1, "c1.test", "NS", "ns.c1.test", 3600, -1, 0, NULL);            /* (inside: the glue's, no cross row) */
    add_rec(db, 13, 1, "c1.test", "NS", "ns-none.prov.test", 3600, -1, 0, NULL);     /* (outside, no address anywhere) */
    add_rec(db, 14, 1, "c1.test", "NS", "ns-off.prov.test", 3600, -1, 1, NULL);      /* (a disabled NS row) */
    add_rec(db, 20, 2, "ns1.prov.test", "A", "192.0.2.51", 300, -1, 0, NULL);
    add_rec(db, 21, 2, "ns1.prov.test", "AAAA", "2001:db8::51", 600, -1, 0, NULL);
    add_rec(db, 22, 2, "ns2.prov.test", "A", "192.0.2.52", -1, -1, 0, NULL);
    add_rec(db, 23, 2, "ns1.prov.test", "A", "192.0.2.99", 300, -1, 1, NULL);        /* (disabled address) */
    add_rec(db, 24, 2, "ns1.prov.test", "TXT", "not an address", 300, -1, 0, NULL);
    add_rec(db, 25, 2, "ns-off.prov.test", "A", "192.0.2.4", 300, -1, 0, NULL);      /* (the NS row is disabled) */
    add_rec(db, 26, 2, "www.prov.test", "A", "192.0.2.80", 300, -1, 0, NULL);        /* (not an NS target) */
    add_rec(db, 27, 3, "ns1.prov.test", "A", "192.0.2.53", 300, -1, 0, NULL);        /* (a second zone with the same name: any zone of the source counts) */
    add_rec(db, 28, 1, "ns.c1.test", "A", "192.0.2.5", 300, -1, 0, NULL);            /* (the glue) */
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    ap_t a;
    memset(&a, 0, sizeof(a));
    int64_t one = 1;
    CHECK(db_driver_sqlite3.scan_apex(c, &one, ap_collect, &a) == 0);
    int cross = 0, glue = 0, ns = 0;
    bool a51 = false, a6 = false, a52 = false, a53 = false;
    for (size_t i = 0; i < a.n; i++) {
        if (a.at[i] == 0) { ns += !a.soa[i]; continue; }
        if (strcmp(a.name[i], "ns.c1.test") == 0) { glue++; continue; }
        cross++;
        CHECK(a.dom[i] == 1);                                                           /* (the zone that has the NS row) */
        a51 |= strcmp(a.content[i], "192.0.2.51") == 0 && a.at[i] == 1 && a.ttl[i] == 300;
        a6 |= strcmp(a.content[i], "2001:db8::51") == 0 && a.at[i] == 28;
        a52 |= strcmp(a.content[i], "192.0.2.52") == 0 && a.ttl_null[i];
        a53 |= strcmp(a.content[i], "192.0.2.53") == 0;
    }
    CHECK(ns == 4 && glue == 1 && cross == 4 && a51 && a6 && a52 && a53);           /* (not the disabled address, the TXT, the name of the disabled NS or the unrelated name) */
    memset(&a, 0, sizeof(a));
    CHECK(db_driver_sqlite3.scan_apex(c, NULL, ap_collect, &a) == 0);
    size_t n_c = 0;
    for (size_t i = 0; i < a.n; i++) n_c += a.dom[i] == 1 && a.at[i] != 0 && strcmp(a.name[i], "ns.c1.test") != 0;
    CHECK(n_c == 4);
    db_driver_sqlite3.close(c);
    unlink(path);
}

/* M2 (the 0.6.0 ZoneImporter): the write functions of an open_write() connection.  The loader's connections (open) are read only and refuse them. */
static char g_ext_path[600];                /* db/karidns_ext.sqlite3.sql */
static char g_audit_path[600];              /* db/karidns_audit.sqlite3.sql */

static long sq_count(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    long n = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) n = (long)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

static int wr_count_cb(void *ud, int64_t did, const db_record_row_t *r) {
    (void)did;
    (void)r;
    (*(int *)ud)++;
    return 0;
}

static void test_writes(void) {
    printf("write functions (open_write, w_*)\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("write.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (ext) raw_exec(db, ext);
    free(ext);
    const db_driver_t *D = &db_driver_sqlite3;
    db_conn_t *ro = open_driver(path, 0, err, sizeof(err), NULL), *c = NULL, *c2 = NULL;
    db_source_t src = { "sqlite3", path, NULL, NULL, 200, false };
    CHECK(ro != NULL && D->open_write(&c, &src, err, sizeof(err)) == 0 && D->open_write(&c2, &src, err, sizeof(err)) == 0);
    if (!ro || !c || !c2) {
        sqlite3_close(db);
        return;
    }
    db_schema_info_t si;
    CHECK(D->check_schema(ro, &si) == 0 && D->check_schema(c, &si) == 0 && D->check_schema(c2, &si) == 0 && si.has_ext && si.has_domain_views);
    CHECK(D->w_analyze == NULL);                    /* 0.7: no statistics are refreshed after an import (the importer skips the call) */
    /* a read only connection refuses everything; a writable one outside a transaction too */
    int64_t id = 0, did = 0, rid = 0, rid2 = 0;
    bool has = false;
    db_record_row_t row = { 0, 300, 10, false, false, false, "a.w.test", "MX", "mx.w.test", NULL, NULL };
    db_record_row_t ent = { 0, 0, 0, true, true, false, "e.w.test", NULL, NULL, "ord1", NULL };
    CHECK(D->w_begin(ro, "w.test") == -1);
    CHECK_HAS(D->errmsg(ro), "read only");
    CHECK(D->w_commit(ro) == -1 && D->w_rollback(ro) == 0 && D->w_create_zone(ro, "w.test", NULL, &id) == -1);
    CHECK(D->w_create_zone(c, "w.test", NULL, &id) == -1);
    CHECK_HAS(D->errmsg(c), "no write transaction");
    CHECK(D->w_delete_records(c, 1, NULL, 0) == -1 && D->w_insert_record(c, 1, &row, true, &id) == -1 && D->w_insert_tags(c, 1, "a", NULL) == -1);
    CHECK(D->w_insert_tinydns(c, 1, 1, NULL, false) == -1 && D->w_delete_tagdefs(c, 1, NULL, NULL) == -1 && D->w_insert_tagdef(c, 1, "ecs", "t", "10.0.0.0/8") == -1);
    CHECK(D->w_delete_meta(c, 1, "K") == -1 && D->w_insert_meta(c, 1, "K", "v") == -1 && D->w_set_view(c, 1, "v") == -1 && D->w_zone_has_keys(c, 1, &has) == -1);
    CHECK(D->w_commit(c) == -1 && D->w_rollback(c) == 0);
    CHECK(D->w_request_reload(c, NULL, false) == DB_ERR_UNAVAILABLE);          /* SQLite3 has no reload requests */
    /* a transaction: zone, records (an empty non-terminal too), tags, tinydns attributes, definitions, metadata, view */
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_begin(c, "w.test") == -1);
    CHECK_HAS(D->errmsg(c), "already open");
    CHECK(D->w_create_zone(c, "w.test", "MASTER", &did) == 0 && did > 0);
    CHECK(D->w_insert_record(c, did, &row, false, &rid) == 0 && D->w_insert_record(c, did, &ent, true, &rid2) == 0 && rid > 0 && rid2 != rid);
    CHECK(D->w_insert_tags(c, rid, "lan", "east") == 0 && D->w_insert_tags(c, rid2, NULL, "west") == 0 && D->w_insert_tinydns(c, rid, 1000, "l2", true) == 0);
    CHECK(D->w_insert_tagdef(c, did, "location", "lan", "10.0.0.0/8") == 0 && D->w_insert_tagdef(c, did, "ecs", "east", "198.51.100.0/24") == 0);
    CHECK(D->w_insert_meta(c, did, "PRESIGNED", "1") == 0 && D->w_insert_meta(c, did, "Other", "x") == 0);
    CHECK(D->w_set_view(c, did, "v1") == 0 && D->w_set_view(c, did, "v1") == 0 && D->w_zone_has_keys(c, did, &has) == 0 && !has);
    CHECK(D->w_request_reload(c, "w.test", true) == DB_ERR_UNAVAILABLE);
    int n = 0;
    CHECK(D->scan_records(c, &did, wr_count_cb, &n) == 0 && n == 2);              /* the zone's own reads inside the transaction see the writes */
    CHECK(sq_count(db, "SELECT count(*) FROM records") == 0);                      /* ... another connection does not */
    /* a second writer gives up cleanly after the busy timeout, and the holder is not harmed */
    CHECK(D->w_begin(c2, "other.test") == DB_ERR_RETRY);
    CHECK_HAS(D->errmsg(c2), "retry later");
    CHECK(D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM records") == 2 && sq_count(db, "SELECT prio FROM records WHERE type = 'MX'") == 10);
    CHECK(sq_count(db, "SELECT count(*) FROM records WHERE type IS NULL AND ordername = 'ord1' AND ttl IS NULL AND prio IS NULL AND auth = 1") == 1);
    CHECK(sq_count(db, "SELECT count(*) FROM records WHERE type = 'MX' AND auth = 0 AND disabled = 0") == 1);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_record_tags") == 2 && sq_count(db, "SELECT count(*) FROM karidns_record_tinydns WHERE countdown = 1 AND loc = 'l2'") == 1);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_domain_views") == 1 && sq_count(db, "SELECT count(*) FROM karidns_changes") > 0);
    /* deletes: by id (the extension rows first; an id of another zone deletes nothing), a whole zone, definitions by kind and tag, metadata by kind */
    CHECK(D->w_begin(c, "y.test") == 0 && D->w_create_zone(c, "y.test", NULL, &id) == 0);
    int64_t yid = 0;
    CHECK(D->w_insert_record(c, id, &row, true, &yid) == 0 && D->w_commit(c) == 0);
    int64_t both[2] = { rid, yid };
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_records(c, did, both, 2) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM records") == 2);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_record_tags") == 1 && sq_count(db, "SELECT count(*) FROM karidns_record_tinydns") == 0);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM records") == 1 && sq_count(db, "SELECT count(*) FROM karidns_record_tags") == 0);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_tagdefs(c, did, "location", "LAN") == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_zone_tagdefs") == 1);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_tagdefs(c, did, NULL, NULL) == 0 && D->w_delete_meta(c, did, "presigned") == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_zone_tagdefs") == 0 && sq_count(db, "SELECT count(*) FROM domainmetadata") == 1);
    /* statements that fail leave the transaction to be rolled back; it undoes everything, and the connection is usable again */
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_insert_meta(c, did, "K", "v") == 0);
    CHECK(D->w_create_zone(c, "w.test", NULL, &id) == -1);                              /* the name exists */
    CHECK(D->errmsg(c)[0] != '\0');
    CHECK(D->w_insert_tags(c, 1, "a", NULL) == 0 && D->w_insert_tags(c, 1, "a", NULL) == -1);       /* the record id is the key */
    CHECK(D->w_rollback(c) == 0 && D->w_rollback(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM domainmetadata") == 1 && sq_count(db, "SELECT count(*) FROM domains") == 2);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_commit(c) == 0);
    /* a connection that is closed in a transaction writes nothing */
    CHECK(D->w_begin(c, "gone.test") == 0 && D->w_create_zone(c, "gone.test", NULL, &id) == 0);
    D->close(c);
    CHECK(sq_count(db, "SELECT count(*) FROM domains WHERE name = 'gone.test'") == 0);
    CHECK(D->w_begin(c2, "other.test") == 0 && D->w_commit(c2) == 0);
    D->close(c2);
    D->close(ro);
    /* a database without the extension tables */
    sqlite3_close(db);
    db = make_db("write_noext.db", path, sizeof(path));
    src.database_file = path;
    c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->check_schema(c, &si) == 0 && !si.has_ext && !si.has_domain_views);
    CHECK(D->w_begin(c, "x.test") == 0 && D->w_create_zone(c, "x.test", NULL, &did) == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0);
    CHECK(D->w_insert_tags(c, rid, "a", NULL) == DB_ERR_UNAVAILABLE && D->w_insert_tinydns(c, rid, 1, NULL, false) == DB_ERR_UNAVAILABLE);
    CHECK(D->w_delete_tagdefs(c, did, NULL, NULL) == DB_ERR_UNAVAILABLE && D->w_insert_tagdef(c, did, "ecs", "t", "10.0.0.0/8") == DB_ERR_UNAVAILABLE);
    CHECK(D->w_set_view(c, did, "v") == DB_ERR_UNAVAILABLE && D->w_request_reload(c, "x.test", false) == DB_ERR_UNAVAILABLE);
    CHECK(D->w_delete_records(c, did, &rid, 1) == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM records") == 0);
    D->close(c);
    sqlite3_close(db);
}



/* ------------------------------------------------------------------ 0.7 store, WP3: the paged calls */
typedef struct {
    int64_t *id;
    size_t n, cap;
    char **name;
    unsigned char *has_state, *nviews;
    uint64_t *gen;
    char views[2][24];                      /* the views of the last row that had two */
    int stop_after;
    bool ordered;
    int64_t prev;
} mp_t;

static int mp_cb(void *ud, const db_manifest_row_t *r) {
    mp_t *a = ud;
    if (a->n >= a->cap) {
        a->cap = a->cap ? a->cap * 2 : 1024;
        a->id = realloc(a->id, a->cap * sizeof(*a->id));
        a->name = realloc(a->name, a->cap * sizeof(*a->name));
        a->has_state = realloc(a->has_state, a->cap);
        a->nviews = realloc(a->nviews, a->cap);
        a->gen = realloc(a->gen, a->cap * sizeof(*a->gen));
    }
    if (a->n > 0 && r->id <= a->prev) a->ordered = false;
    a->prev = r->id;
    a->id[a->n] = r->id;
    a->name[a->n] = strdup(r->name);
    a->has_state[a->n] = r->has_state;
    a->nviews[a->n] = (unsigned char)r->nviews;
    a->gen[a->n] = r->stamp_gen;
    if (r->nviews == 2) {
        snprintf(a->views[0], sizeof(a->views[0]), "%s", r->views[0]);
        snprintf(a->views[1], sizeof(a->views[1]), "%s", r->views[1]);
    }
    a->n++;
    return a->stop_after && (int)a->n >= a->stop_after;
}

static int mp_count_cb(void *ud, const db_manifest_row_t *r) {
    (void)r;
    (*(size_t *)ud)++;
    return 0;
}

static void mp_free(mp_t *a) {
    for (size_t i = 0; i < a->n; i++) free(a->name[i]);
    free(a->id);
    free(a->name);
    free(a->has_state);
    free(a->nviews);
    free(a->gen);
    memset(a, 0, sizeof(*a));
    a->ordered = true;
}

/* the whole pass: pages of `limit` until a short page; the rows of all pages are appended to *a */
static int mp_pass(const db_driver_t *D, db_conn_t *c, unsigned limit, mp_t *a, unsigned *npages) {
    int64_t after = 0;
    *npages = 0;
    for (;;) {
        int64_t last;
        unsigned n;
        int rc = D->manifest_page(c, after, limit, mp_cb, a, &last, &n);
        if (rc != 0) return rc;
        (*npages)++;
        if (n < limit) return 0;
        after = last;
    }
}

typedef struct { size_t n; uint64_t seq[64]; int64_t dom[64]; db_change_op_t op[64]; } cp_t;
static int cp_cb(void *ud, const db_change_entry_t *e) {
    cp_t *a = ud;
    if (a->n < 64) {
        a->seq[a->n] = e->seq;
        a->dom[a->n] = e->domain_id;
        a->op[a->n] = e->op;
    }
    a->n++;
    return 0;
}
static int cp_stop_cb(void *ud, const db_change_entry_t *e) {
    (void)ud;
    (void)e;
    return 1;
}
static int cp_find(const cp_t *a, int64_t dom) {
    for (size_t i = 0; i < a->n && i < 64; i++)
        if (a->dom[i] == dom) return (int)i;
    return -1;
}

static void test_paged(void) {
    printf("paged calls: count_domains, manifest_page, current_cursor, changes_page (WP3)\n");
    char path[600], err[DB_ERRLEN];
    const db_driver_t *D = &db_driver_sqlite3;
    db_schema_info_t si;

    /* a plain PowerDNS schema: DB_ERR_NEED_SCHEMA3 with the table named; count_domains still works */
    sqlite3 *pdb = make_db("paged_plain.db", path, sizeof(path));
    add_simple_zone(pdb, 5, 1, "plain.test");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (c) {
        int64_t last = 7;
        unsigned n = 9;
        uint64_t cur = 5, cnt = 0;
        db_change_pos_t pos;
        bool more = true, gap = true;
        cp_t cp = {0};
        mp_t mp = { .ordered = true };
        CHECK(D->check_schema(c, &si) == 0 && !si.has_zone_state && !si.has_changes);
        CHECK(D->manifest_page(c, 0, 10, mp_cb, &mp, &last, &n) == DB_ERR_NEED_SCHEMA3 && n == 0 && last == 0 && mp.n == 0);
        CHECK_HAS(D->errmsg(c), "karidns_zone_state");
        CHECK(D->current_cursor(c, &cur) == DB_ERR_NEED_SCHEMA3 && cur == 0);
        CHECK_HAS(D->errmsg(c), "karidns_changes");
        db_change_pos_init(&pos, 0);
        CHECK(D->changes_page(c, &pos, 10, cp_cb, &cp, &more, &gap) == DB_ERR_NEED_SCHEMA3 && !more && !gap && cp.n == 0);
        CHECK(D->count_domains(c, NULL, &cnt) == 0 && cnt == 1);
        CHECK(D->count_domains(c, "any", &cnt) == 0 && cnt == 1);      /* (no karidns_domain_views: every domain is in every view) */
        D->close(c);
    }
    sqlite3_close(pdb);

    /* 10,000 domains with ids 2, 4, ... (gaps), a version stamp from the triggers, and a view mapping on 30 % of them */
    sqlite3 *db = make_db("paged.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (ext) raw_exec(db, ext);
    free(ext);
    raw_exec(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) "
                 "INSERT INTO domains (id, name, type) SELECT i * 2, printf('z%05d.pg.test', i), CASE WHEN i % 7 = 0 THEN 'MASTER' ELSE 'NATIVE' END FROM n");
    raw_exec(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) "
                 "INSERT INTO karidns_domain_views (domain_id, view_name) SELECT i * 2, 'Beta' FROM n WHERE i % 10 IN (2, 3)");
    raw_exec(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10000) "
                 "INSERT INTO karidns_domain_views (domain_id, view_name) SELECT i * 2, 'alpha' FROM n WHERE i % 10 IN (1, 2)");
    raw_exec(db, "DELETE FROM karidns_zone_state WHERE domain_id = 8");           /* a zone without a state row: stamp 0, 0 */
    c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) {
        sqlite3_close(db);
        return;
    }
    CHECK(D->check_schema(c, &si) == 0 && si.has_zone_state && si.has_changes && si.has_domain_views);
    CHECK(D->manifest_page != NULL && D->changes_page != NULL && D->current_cursor != NULL && D->count_domains != NULL);

    uint64_t cnt = 0;
    CHECK(D->count_domains(c, NULL, &cnt) == 0 && cnt == 10000);
    CHECK(D->count_domains(c, "alpha", &cnt) == 0 && cnt == 9000);           /* 70 % without a row + 20 % with one for alpha */
    CHECK(D->count_domains(c, "BETA", &cnt) == 0 && cnt == 9000);            /* ASCII case-insensitive */
    CHECK(D->count_domains(c, "gamma", &cnt) == 0 && cnt == 7000);

    /* the cursor is taken before the pass */
    uint64_t cur0 = 0;
    CHECK(D->current_cursor(c, &cur0) == 0 && cur0 > 10000);

    /* pages cover every id exactly once, in order, whatever the page size (1000; 777 with a short last page; 10000 = one full page and an empty one; one page) */
    static const unsigned sizes[] = { 1000, 777, 10000, 100000 };
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        mp_t a = { .ordered = true };
        unsigned pages = 0;
        CHECK(mp_pass(D, c, sizes[k], &a, &pages) == 0);
        CHECK_MSG(a.n == 10000 && a.ordered, "limit %u: %zu rows", sizes[k], a.n);
        bool exact = a.n == 10000;
        for (size_t i = 0; exact && i < a.n; i++) exact = a.id[i] == (int64_t)(i + 1) * 2;
        CHECK_MSG(exact, "limit %u: ids are 2, 4, ... 20000", sizes[k]);
        CHECK_MSG(pages == (10000 + sizes[k] - 1) / sizes[k] + (10000 % sizes[k] == 0 ? 1 : 0), "limit %u: %u pages", sizes[k], pages);
        mp_free(&a);
    }
    {   /* stamps and mappings of known rows: i = 1 (alpha), 2 (alpha + Beta), 3 (Beta), 4 (id 8: no state row), 10 (nothing) */
        mp_t a = { .ordered = true };
        unsigned pages;
        CHECK(mp_pass(D, c, 1000, &a, &pages) == 0 && a.n == 10000);
        CHECK(a.nviews[0] == 1 && a.has_state[0] && a.gen[0] == 2);              /* the trigger: the domain insert + one view row */
        CHECK(a.nviews[1] == 2 && a.gen[1] == 3);
        CHECK(a.nviews[2] == 1 && a.gen[2] == 2);
        CHECK(a.id[3] == 8 && !a.has_state[3] && a.gen[3] == 0 && a.nviews[3] == 0);
        CHECK(a.nviews[9] == 0 && a.gen[9] == 1 && !strcmp(a.name[9], "z00010.pg.test"));
        CHECK(!strcmp(a.views[0], "Beta") && !strcmp(a.views[1], "alpha"));      /* sorted in the C locale: "Beta" < "alpha" */
        mp_free(&a);
    }
    {   /* a callback that stops the page; limit 0 and above the maximum are errors; a page past the end is empty */
        mp_t a = { .ordered = true };
        int64_t last = -1;
        unsigned n = 99;
        a.stop_after = 3;
        CHECK(D->manifest_page(c, 0, 100, mp_cb, &a, &last, &n) == DB_STOPPED && n == 3 && last == 6 && a.n == 3);
        mp_free(&a);
        CHECK(D->manifest_page(c, 0, 0, mp_cb, &a, &last, &n) == -1 && D->manifest_page(c, 0, DB_PAGE_MAX + 1, mp_cb, &a, &last, &n) == -1);
        CHECK(D->manifest_page(c, 20000, 10, mp_cb, &a, &last, &n) == 0 && n == 0 && last == 20000);
        CHECK(D->manifest_page(c, 19998, 10, mp_cb, &a, &last, &n) == 0 && n == 1 && last == 20000);
        mp_free(&a);
    }

    /* changes during a pass: the first half of the pass, then edits, then the rest of it; the drain from the cursor taken before reports every edit */
    {
        mp_t a = { .ordered = true };
        int64_t last;
        unsigned n;
        CHECK(D->manifest_page(c, 0, 5000, mp_cb, &a, &last, &n) == 0 && n == 5000 && last == 10000);
        raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (100001, 'new.pg.test', 'NATIVE')");          /* after the pass position: the pass sees it too */
        raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (3, 'low.pg.test', 'NATIVE')");               /* below the pass position: only the drain sees it */
        raw_exec(db, "INSERT INTO records (domain_id, name, type, content) VALUES (20, 'a.z00010.pg.test', 'A', '192.0.2.1')");
        raw_exec(db, "INSERT INTO records (domain_id, name, type, content) VALUES (20, 'b.z00010.pg.test', 'A', '192.0.2.2')");     /* twice: one entry */
        raw_exec(db, "DELETE FROM domains WHERE id = 40");                                                      /* already delivered, now gone */
        raw_exec(db, "DELETE FROM domains WHERE id = 19990");                                                   /* not yet delivered, gone before the pass gets there */
        raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (100002, 'gone.pg.test', 'NATIVE')");        /* upsert, then delete: a delete */
        raw_exec(db, "DELETE FROM domains WHERE id = 100002");
        CHECK(D->manifest_page(c, last, 100000, mp_cb, &a, &last, &n) == 0 && n == 5000);                       /* 5000 left - id 19990 + id 100001 */
        size_t seen40 = 0, seen19990 = 0, seen3 = 0, seen100001 = 0;
        for (size_t i = 0; i < a.n; i++) {
            seen40 += a.id[i] == 40;
            seen19990 += a.id[i] == 19990;
            seen3 += a.id[i] == 3;
            seen100001 += a.id[i] == 100001;
        }
        CHECK(seen40 == 1 && seen19990 == 0 && seen3 == 0 && seen100001 == 1);     /* the pass is stale for id 40 and misses id 3: the drain covers both */
        mp_free(&a);
        cp_t cp = {0};
        db_change_pos_t pos;
        bool more = true, gap = true;
        db_change_pos_init(&pos, cur0);
        CHECK(D->changes_page(c, &pos, 1000, cp_cb, &cp, &more, &gap) == 0 && !more && !gap);
        CHECK_MSG(cp.n == 6, "%zu entries", cp.n);
        int i;
        CHECK((i = cp_find(&cp, 100001)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);
        CHECK((i = cp_find(&cp, 3)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);
        CHECK((i = cp_find(&cp, 20)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);        /* two log rows, one entry */
        CHECK((i = cp_find(&cp, 40)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);
        CHECK((i = cp_find(&cp, 19990)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);
        CHECK((i = cp_find(&cp, 100002)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);    /* created and deleted: the state counts */
        bool asc = true;
        for (size_t k = 1; k < cp.n && k < 64; k++) asc = asc && cp.seq[k] > cp.seq[k - 1];
        CHECK(asc);
        uint64_t now = 0;
        CHECK(D->current_cursor(c, &now) == 0 && pos.cursor == now && pos.seq == 0 && pos.settle == 0);
        /* the next drain from the stored cursor: nothing, the cursor stays */
        memset(&cp, 0, sizeof(cp));
        CHECK(D->changes_page(c, &pos, 1000, cp_cb, &cp, &more, &gap) == 0 && cp.n == 0 && !more && !gap && pos.cursor == now);
    }

    /* pages of the log: 10 edits of 10 distinct domains with 4 log rows per page -> 3 pages; exactly 8 rows -> two full pages and an empty one */
    {
        uint64_t start = 0, now = 0;
        CHECK(D->current_cursor(c, &start) == 0);
        for (int k = 0; k < 10; k++) sqlf(db, "INSERT INTO records (domain_id, name, type, content) VALUES (%d, 'p.pg.test', 'A', '192.0.2.9')", 200 + 2 * k);
        db_change_pos_t pos;
        db_change_pos_init(&pos, start);
        int pages = 0;
        size_t total = 0;
        bool more = true, gap = false;
        int64_t seen[32];
        while (more && pages < 10) {
            cp_t cp = {0};
            CHECK(D->changes_page(c, &pos, 4, cp_cb, &cp, &more, &gap) == 0 && !gap);
            for (size_t k = 0; k < cp.n && total < 32; k++) seen[total++] = cp.dom[k];
            pages++;
        }
        CHECK_MSG(pages == 3 && total == 10 && !more, "pages %d, entries %zu", pages, total);
        int distinct = 0;
        for (int k = 0; k < 10; k++) {
            int found = 0;
            for (size_t j = 0; j < total; j++) found += seen[j] == 200 + 2 * k;
            distinct += found == 1;
        }
        CHECK(distinct == 10);
        CHECK(D->current_cursor(c, &now) == 0 && pos.cursor == now);

        CHECK(D->current_cursor(c, &start) == 0);
        for (int k = 0; k < 8; k++) sqlf(db, "INSERT INTO records (domain_id, name, type, content) VALUES (%d, 'q.pg.test', 'A', '192.0.2.9')", 300 + 2 * k);
        db_change_pos_init(&pos, start);
        cp_t c1 = {0}, c2 = {0}, c3 = {0};
        CHECK(D->changes_page(c, &pos, 4, cp_cb, &c1, &more, &gap) == 0 && more && c1.n == 4);
        CHECK(D->changes_page(c, &pos, 4, cp_cb, &c2, &more, &gap) == 0 && more && c2.n == 4);
        CHECK(D->changes_page(c, &pos, 4, cp_cb, &c3, &more, &gap) == 0 && !more && c3.n == 0 && !gap);
        CHECK(D->current_cursor(c, &now) == 0 && pos.cursor == now);
        /* a callback that stops: DB_STOPPED and the position does not move */
        CHECK(D->current_cursor(c, &start) == 0);
        sqlf(db, "INSERT INTO records (domain_id, name, type, content) VALUES (400, 'r.pg.test', 'A', '192.0.2.9')");
        db_change_pos_init(&pos, start);
        CHECK(D->changes_page(c, &pos, 4, cp_stop_cb, NULL, &more, &gap) == DB_STOPPED && pos.cursor == start);
        CHECK(D->changes_page(c, &pos, 0, cp_cb, &c1, &more, &gap) == -1);
    }

    /* gaps: pruned rows, a cursor above the end of the log, an emptied log */
    {
        uint64_t top = 0;
        CHECK(D->current_cursor(c, &top) == 0 && top > 100);
        raw_exec(db, "DELETE FROM karidns_changes WHERE seq <= 50");
        db_change_pos_t pos;
        cp_t cp = {0};
        bool more = false, gap = false;
        db_change_pos_init(&pos, 10);
        CHECK(D->changes_page(c, &pos, 100000, cp_cb, &cp, &more, &gap) == 0 && gap && cp.n > 0);
        memset(&cp, 0, sizeof(cp));
        db_change_pos_init(&pos, 60);
        CHECK(D->changes_page(c, &pos, 100000, cp_cb, &cp, &more, &gap) == 0 && !gap && cp.n > 0);
        memset(&cp, 0, sizeof(cp));
        db_change_pos_init(&pos, top + 1000);
        CHECK(D->changes_page(c, &pos, 100, cp_cb, &cp, &more, &gap) == 0 && gap && cp.n == 0);
        db_change_pos_init(&pos, top);
        CHECK(D->changes_page(c, &pos, 100, cp_cb, &cp, &more, &gap) == 0 && !gap && cp.n == 0);
        raw_exec(db, "DELETE FROM karidns_changes");
        db_change_pos_init(&pos, top);
        CHECK(D->changes_page(c, &pos, 100, cp_cb, &cp, &more, &gap) == 0 && gap);
    }

    /* inside a snapshot the pages share it: a domain created between two pages is invisible until the snapshot ends */
    {
        mp_t a = { .ordered = true };
        int64_t last;
        unsigned n;
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 0);
        raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (100003, 'snap.pg.test', 'NATIVE')");
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 0);
        CHECK(D->end_snapshot(c) == 0);
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 1 && last == 100003);
        mp_free(&a);
    }
    D->close(c);
    sqlite3_close(db);
}

/* review D-5, D-6, D-7 (2026-11-22): a negative generation is stamp 0 (as PostgreSQL now); a parameter that cannot be bound fails the call instead of running the statement with the
 * parameter NULL or as the last call bound it; an integer column of a secondary path that holds a TEXT is an error, as on the main paths, not the number its first digits make */
extern sqlite3 *sq_test_handle(db_conn_t *c);
static int rv_dv_cb(void *ud, int64_t d, const char *v) { (void)v; *(int64_t *)ud = d; return 0; }
static int rv_meta_cb(void *ud, const db_meta_row_t *m) { *(int64_t *)ud = m->domain_id; return 0; }
static int rv_chg_cb(void *ud, const db_change_entry_t *e) { *(int64_t *)ud = e->domain_id; return 0; }
static void test_review_d567(void) {
    printf("review D-5 / D-6 / D-7: negative generation, failed binds, column types of the secondary paths\n");
    char path[600], err[DB_ERRLEN];
    const db_driver_t *D = &db_driver_sqlite3;
    sqlite3 *db = make_db("review_d567.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (ext) raw_exec(db, ext);
    free(ext);
    raw_exec(db, "INSERT INTO domains (id, name, type) VALUES (1, 'a.rv.test', 'NATIVE'), (2, 'b.rv.test', 'NATIVE')");
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (1, 'alpha')");
    raw_exec(db, "PRAGMA ignore_check_constraints = 1");
    raw_exec(db, "UPDATE karidns_zone_state SET generation = -5, changed_at = -7 WHERE domain_id = 1");
    raw_exec(db, "PRAGMA ignore_check_constraints = 0");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) {
        sqlite3_close(db);
        return;
    }
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && si.has_zone_state && si.has_changes && si.has_domain_views);
    {   /* D-5: the negative generation is stamp 0 */
        mp_t a = { .ordered = true };
        int64_t last;
        unsigned n;
        CHECK(D->manifest_page(c, 0, 10, mp_cb, &a, &last, &n) == 0 && n == 2);
        CHECK_MSG(a.n == 2 && a.has_state[0] && a.gen[0] == 0, "generation -5: stamp %llu", a.n ? (unsigned long long)a.gen[0] : 0ull);
        mp_free(&a);
    }
    {   /* D-6: a view name over the length limit of the connection (30 octets) cannot be bound: the count fails (before: the statement ran with the parameter NULL and counted
         * the domains of no view) */
        uint64_t cnt = 0;
        CHECK(D->count_domains(c, "alpha", &cnt) == 0 && cnt == 2);
        sqlite3 *h = sq_test_handle(c);
        const int old = sqlite3_limit(h, SQLITE_LIMIT_LENGTH, 30);           /* (SQLite raises a lower limit to 30) */
        cnt = 99;
        const int r = D->count_domains(c, "a-view-name-longer-than-the-30-octets-of-the-limit-of-the-connection", &cnt);
        CHECK_MSG(r != 0, "a parameter that cannot be bound: count_domains %d, count %llu", r, (unsigned long long)cnt);
        CHECK_HAS(D->errmsg(c), "cannot be bound");
        sqlite3_limit(h, SQLITE_LIMIT_LENGTH, old);
        CHECK(D->count_domains(c, "alpha", &cnt) == 0 && cnt == 2);                     /* (the next call is not affected) */
    }
    /* D-7: TEXT in the integer columns of the secondary paths (FOREIGN KEYS are off on the test's own connection) */
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES ('2abc', 'beta')");
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES ('2abc', 'X-TEST', '1')");
    int64_t got = -1;
    CHECK(D->scan_domain_views(c, NULL, rv_dv_cb, &got) == DB_ERR_DATA);
    CHECK_HAS(D->errmsg(c), "domain_id is not an integer");
    const int64_t two = 2;
    got = -1;
    CHECK(D->scan_metadata(c, NULL, rv_meta_cb, &got) == DB_ERR_DATA && got == -1);
    CHECK_HAS(D->errmsg(c), "domain_id is not an integer");
    {
        uint64_t top = 0;
        CHECK(D->current_cursor(c, &top) == 0);
        raw_exec(db, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES ('2abc', 0)");
        db_change_pos_t pos;
        bool more, gap;
        db_change_pos_init(&pos, top);
        got = -1;
        CHECK(D->changes_page(c, &pos, 10, rv_chg_cb, &got, &more, &gap) == DB_ERR_DATA && got == -1);
        CHECK_HAS(D->errmsg(c), "domain_id is not an integer");
    }
    raw_exec(db, "DELETE FROM karidns_domain_views WHERE view_name = 'beta'");
    got = -1;
    CHECK(D->scan_domain_views(c, &two, rv_dv_cb, &got) == 0 && got == -1);            /* (the good rows read as before) */
    D->close(c);
    sqlite3_close(db);
}

/* The rate of manifest_page at 1,000,000 generated rows (KARIDNS_TEST_MANIFEST_ROWS=1000000; off by default: the point is to confirm the
 * page is not pathological, not to compare).  No triggers: the domains, the state rows and the mapping are bulk inserted. */
static void test_manifest_rate(void) {
    const char *e = getenv("KARIDNS_TEST_MANIFEST_ROWS");
    if (!e || atol(e) <= 0) return;
    long rows = atol(e);
    printf("manifest_page rate at %ld rows\n", rows);
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("paged_rate.db", path, sizeof(path));
    raw_exec(db, "CREATE TABLE karidns_zone_state (domain_id INTEGER PRIMARY KEY REFERENCES domains(id) ON UPDATE CASCADE ON DELETE CASCADE,"
                 " generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0), changed_at INTEGER NOT NULL DEFAULT 0)");
    raw_exec(db, "CREATE TABLE karidns_domain_views (domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE, view_name VARCHAR(64) NOT NULL,"
                 " PRIMARY KEY (domain_id, view_name))");
    sqlf(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < %ld) INSERT INTO domains (id, name, type) "
             "SELECT i, printf('zone%%07d.rate.test', i), 'NATIVE' FROM n", rows);
    raw_exec(db, "INSERT INTO karidns_zone_state (domain_id, generation, changed_at) SELECT id, 1 + id % 5, 1700000000 + id FROM domains");
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) SELECT id, 'v' || (id % 3) FROM domains WHERE id % 4 = 0");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (c) {
        db_schema_info_t si;
        CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_zone_state);
        struct timespec t0, t1;
        int64_t after = 0, last;
        unsigned n, pages = 0;
        size_t total = 0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (;;) {
            int rc = db_driver_sqlite3.manifest_page(c, after, 16384, mp_count_cb, &total, &last, &n);
            if (rc != 0) {
                CHECK(rc == 0);
                break;
            }
            pages++;
            if (n < 16384) break;
            after = last;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double s = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        CHECK(total == (size_t)rows);
        printf("  manifest_page: %zu rows in %u pages of 16384, %.2f s, %.0f rows/s\n", total, pages, s, s > 0 ? (double)total / s : 0.0);
        db_driver_sqlite3.close(c);
    }
    sqlite3_close(db);
}

/* schema version 3 (0.6.0 item B): versions 1 to 3 are read, 4 is refused (check_schema and schema_findings) */
static void sv_finding(void *ud, char level, const char *text) {
    char *buf = ud;
    size_t l = strlen(buf);
    snprintf(buf + l, 600 - l, "%c:%s\n", level, text);
}

static void test_schema_versions(void) {
    printf("schema versions 1 to 3 (item B)\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("versions.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (ext) raw_exec(db, ext);
    free(ext);
    const db_driver_t *D = &db_driver_sqlite3;
    CHECK(sq_count(db, "SELECT version FROM karidns_schema_version") == 3);
    CHECK(sq_count(db, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('karidns_audit_log', 'karidns_audit_actor')") == 2);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) {
        sqlite3_close(db);
        return;
    }
    db_schema_info_t si;
    db_check_opts_t o = { false, NULL };
    char buf[600];
    for (int v = 1; v <= 3; v++) {
        sqlf(db, "UPDATE karidns_schema_version SET version = %d", v);
        CHECK(D->check_schema(c, &si) == 0);
        buf[0] = '\0';
        CHECK(D->schema_findings(c, &o, sv_finding, buf) == 0);
        char want[40];
        snprintf(want, sizeof(want), "I:karidns_* schema version %d", v);
        CHECK_HAS(buf, want);
    }
    sqlf(db, "UPDATE karidns_schema_version SET version = 4");
    CHECK(D->check_schema(c, &si) == -1);
    CHECK_HAS(D->errmsg(c), "versions 1 to 3");
    buf[0] = '\0';
    CHECK(D->schema_findings(c, &o, sv_finding, buf) == 0);
    CHECK_HAS(buf, "E:karidns_schema_version is 4; this loader reads versions 1 to 3");
    D->close(c);
    sqlite3_close(db);
}

/* the SQLite3 audit actor (w_set_audit): the row is written first in the write transaction, the audit triggers of
 * db/karidns_audit.sqlite3.sql name it, and w_commit deletes it */
static long sq_text_eq(sqlite3 *db, const char *sql, const char *want) {
    sqlite3_stmt *st = NULL;
    long ok = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        const char *t = (const char *)sqlite3_column_text(st, 0);
        ok = want ? (t && strcmp(t, want) == 0) : sqlite3_column_type(st, 0) == SQLITE_NULL;
    }
    sqlite3_finalize(st);
    return ok;
}

static void test_audit_actor(void) {
    printf("audit actor (w_set_audit)\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("actor.db", path, sizeof(path));
    char *ext = slurp(g_ext_path), *aud = slurp(g_audit_path);
    CHECK(ext != NULL && aud != NULL);
    if (ext) raw_exec(db, ext);
    if (aud) raw_exec(db, aud);
    free(ext);
    free(aud);
    const db_driver_t *D = &db_driver_sqlite3;
    db_conn_t *ro = open_driver(path, 0, err, sizeof(err), NULL), *c = NULL;
    db_source_t src = { "sqlite3", path, NULL, NULL, 200, false };
    CHECK(ro != NULL && D->open_write(&c, &src, err, sizeof(err)) == 0);
    if (!ro || !c) {
        sqlite3_close(db);
        return;
    }
    int64_t did = 0, rid = 0;
    db_record_row_t row = { 0, 300, 10, false, false, false, "a.act.test", "MX", "mx.act.test", NULL, NULL };
    CHECK(D->w_set_audit(ro, false, "karidns-zone:x") == -1);
    CHECK_HAS(D->errmsg(ro), "writable connection");
    /* no actor given: the rows are logged with NULLs */
    CHECK(D->w_begin(c, "act.test") == 0 && D->w_create_zone(c, "act.test", NULL, &did) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_audit_log WHERE table_name = 'domains' AND op = 'I' AND zone_name = 'act.test' AND db_role IS NULL") == 1);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_audit_actor") == 0);
    /* an actor: one row inside the transaction, none after the commit, and the audit rows carry it */
    CHECK(D->w_set_audit(c, true, "karidns-zone:tester") == 0);
    CHECK(D->w_begin(c, "act.test") == 0);
    CHECK(D->w_set_audit(c, false, "other") == -1);                      /* not inside a transaction */
    CHECK(D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_audit_actor") == 0);
    CHECK(sq_text_eq(db, "SELECT db_role FROM karidns_audit_log WHERE table_name = 'records' AND op = 'I'", "karidns-zone:tester"));
    CHECK(sq_text_eq(db, "SELECT zone_name FROM karidns_audit_log WHERE table_name = 'records' AND op = 'I'", "act.test"));
    CHECK(sq_text_eq(db, "SELECT json_extract(after, '$.content') FROM karidns_audit_log WHERE table_name = 'records' AND op = 'I'", "mx.act.test"));
    CHECK(sq_text_eq(db, "SELECT principal_id FROM karidns_audit_log WHERE table_name = 'records' AND op = 'I'", NULL));
    /* a rolled back transaction leaves neither the actor row nor an audit row */
    long before = sq_count(db, "SELECT count(*) FROM karidns_audit_log");
    CHECK(D->w_begin(c, "act.test") == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_rollback(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_audit_actor") == 0 && sq_count(db, "SELECT count(*) FROM karidns_audit_log") == before);
    /* the next transaction after the rollback works as before (the actor is written again) */
    CHECK(D->w_begin(c, "act.test") == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    CHECK(sq_text_eq(db, "SELECT db_role FROM karidns_audit_log WHERE table_name = 'records' AND op = 'D'", "karidns-zone:tester"));
    /* a stale row of a crashed writer is replaced, not an error */
    raw_exec(db, "INSERT INTO karidns_audit_actor (id, db_role) VALUES (1, 'stale')");
    CHECK(D->w_begin(c, "act.test") == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM karidns_audit_actor") == 0);
    D->close(c);
    D->close(ro);
    sqlite3_close(db);
    /* a database without the table (schema version 2): the actor is ignored */
    db = make_db("actor_noext.db", path, sizeof(path));
    src.database_file = path;
    c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->w_set_audit(c, false, "karidns-zone:tester") == 0);
    CHECK(D->w_begin(c, "x.test") == 0 && D->w_create_zone(c, "x.test", NULL, &did) == 0 && D->w_commit(c) == 0);
    CHECK(sq_count(db, "SELECT count(*) FROM domains") == 1);
    D->close(c);
    sqlite3_close(db);
    /* a table of that name that cannot take the row: w_begin fails and leaves no transaction open */
    db = make_db("actor_bad.db", path, sizeof(path));
    raw_exec(db, "CREATE TABLE karidns_audit_actor (x INTEGER)");
    src.database_file = path;
    c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->w_set_audit(c, false, "karidns-zone:tester") == 0);
    CHECK(D->w_begin(c, "x.test") == -1);
    CHECK_HAS(D->errmsg(c), "karidns_audit_actor");
    CHECK(D->w_set_audit(c, false, NULL) == 0 && D->w_begin(c, "x.test") == 0 && D->w_commit(c) == 0);       /* without an actor it works */
    D->close(c);
    sqlite3_close(db);
    /* the row cannot be deleted: the commit fails and nothing is committed */
    db = make_db("actor_del.db", path, sizeof(path));
    raw_exec(db, "CREATE TABLE karidns_audit_actor (id INTEGER PRIMARY KEY, principal_id INTEGER, principal_name TEXT, change_set TEXT, db_role TEXT);"
                 "CREATE TRIGGER karidns_test_nodel BEFORE DELETE ON karidns_audit_actor BEGIN SELECT RAISE(ABORT, 'no delete'); END");
    src.database_file = path;
    c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->w_set_audit(c, false, "karidns-zone:tester") == 0);
    CHECK(D->w_begin(c, "x.test") == 0 && D->w_create_zone(c, "x.test", NULL, &did) == 0);
    CHECK(D->w_commit(c) == -1);
    CHECK_HAS(D->errmsg(c), "no delete");
    CHECK(sq_count(db, "SELECT count(*) FROM domains") == 0 && sq_count(db, "SELECT count(*) FROM karidns_audit_actor") == 0);
    CHECK(D->w_rollback(c) == 0);
    D->close(c);
    sqlite3_close(db);
}

/* ---------------------------------------------------------------- signer-wait (0.6.0 item C) */

/* a driver that has scan_metadata_in (PostgreSQL has it; SQLite3 does not): the batch branch of zones_are_signers() */
static int sw_meta_in(db_conn_t *c, const int64_t *ids, size_t n, db_meta_cb cb, void *ud) {
    for (size_t i = 0; i < n; i++) {
        int rc = db_driver_sqlite3.scan_metadata(c, &ids[i], cb, ud);
        if (rc != 0) return rc;
    }
    return 0;
}
static int sw_meta_fail(db_conn_t *c, const int64_t *id, db_meta_cb cb, void *ud) {
    (void)c;
    (void)id;
    (void)cb;
    (void)ud;
    return -1;
}
static int sw_meta_in_fail(db_conn_t *c, const int64_t *ids, size_t n, db_meta_cb cb, void *ud) {
    (void)c;
    (void)ids;
    (void)n;
    (void)cb;
    (void)ud;
    return -1;
}

static bool sw_has_names(const vstate_t *vs, const char *expect) {      /* the set is exactly these names (comma separated), in id order */
    char got[200] = "";
    size_t k = 0;
    for (size_t i = 0; i < vs->nsigw; i++)
        if (vs->sigw[i].name) snprintf(got + strlen(got), sizeof(got) - strlen(got), "%s%s", k++ ? "," : "", vs->sigw[i].name);       /* (an entry that was let go has no name) */
    if (strcmp(got, expect) != 0) printf("    set is '%s', wanted '%s'\n", got, expect);
    return strcmp(got, expect) == 0;
}

static void test_signer_wait(void) {
    printf("signer-wait (item C): which zones are the signer's, and the set of the zones that wait\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("sigw.db", path, sizeof(path));
    if (!db) return;
    add_simple_zone(db, 1, 10, "a.test");
    add_simple_zone(db, 2, 20, "b.test");
    add_simple_zone(db, 3, 30, "c.test");
    add_simple_zone(db, 4, 40, "d.test");
    add_simple_zone(db, 5, 50, "e.test");
    sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'X-KARIDNS-SIGNER', '1'), (2, 'x-karidns-signer', '1'), (3, 'X-KARIDNS-SIGNER', '0'), (3, 'X-KARIDNS-SIGNER', ' 1 '), "
             "(4, 'X-KARIDNS-SIGNER', '1'), (4, 'X-KARIDNS-SIGNER', '1'), (5, 'X-KARIDNS-SIGNER', '11'), (2, 'PRESIGNED', '1')");
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    zinfo_t zs[5];
    memset(zs, 0, sizeof(zs));
    static const char *const nm[5] = { "a.test.", "b.test.", "c.test.", "d.test.", "e.test." };
    for (int i = 0; i < 5; i++) {
        zs[i].id = i + 1;
        zs[i].name = (char *)nm[i];
    }
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = &db_driver_sqlite3;
    x.conn = c;
    x.zones = zs;
    x.nz = 5;
    int64_t all[5] = { 0, 1, 2, 3, 4 }, one[1] = { 2 };
    bool yes[5];
    int dberr = 0;
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(zones_are_signers(&x, all, 5, yes, &dberr) == 0);              /* the driver's scan_metadata_in */
    CHECK_MSG(yes[0] && yes[1] && !yes[2] && yes[3] && !yes[4], "%d %d %d %d %d", yes[0], yes[1], yes[2], yes[3], yes[4]);       /* kind without regard to case; the value exactly 1 (review of 2026-12-11 R1-10: " 1 " is not the signer's, as for the signer and the WebAdmin) */
    CHECK(zones_are_signers(&x, one, 1, yes, &dberr) == 0);
    CHECK(!yes[0]);
    db_driver_t d2 = db_driver_sqlite3;
    d2.scan_metadata_in = sw_meta_in;                                    /* the batch branch */
    x.drv = &d2;
    CHECK(zones_are_signers(&x, all, 5, yes, &dberr) == 0);
    CHECK(yes[0] && yes[1] && !yes[2] && yes[3] && !yes[4]);
    /* a failed read: no zone is taken for the signer's, and it is an error (review 0.7, the sibling of loader#6: it was "none of them is the signer's", and plan_diff() read
     * and sent the zones of the signer without the hold, so a version the signer had not signed could be served) */
    d2.scan_metadata_in = sw_meta_in_fail;
    dberr = 0;
    CHECK(zones_are_signers(&x, all, 5, yes, &dberr) == -2 && dberr != 0);
    CHECK(!yes[0] && !yes[1] && !yes[2] && !yes[3] && !yes[4]);
    d2.scan_metadata_in = NULL;
    d2.scan_metadata = sw_meta_fail;
    dberr = 0;
    CHECK(zones_are_signers(&x, all, 5, yes, &dberr) == -2 && dberr != 0);
    CHECK(!yes[0] && !yes[1] && !yes[3]);
    x.drv = &db_driver_sqlite3;
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);

    /* the set of the zones that wait: a plan of the whole list, a plan of one zone */
    struct lio *io = calloc(1, sizeof(*io));
    vstate_t vs;
    memset(&vs, 0, sizeof(vs));
    int64_t skip[3];
    CHECK(sigw_update(io, &vs, &x, false, NULL, 0) == 0 && sigw_count(&vs) == 0 && !io->status_dirty);                       /* nothing to do */
    skip[0] = 0;
    skip[1] = 1;
    CHECK(sigw_update(io, &vs, &x, false, skip, 2) == 0 && io->status_dirty && sw_has_names(&vs, "a.test.,b.test."));  /* the zones skipped in this plan */
    CHECK(sigw_has(&vs, 1) && sigw_has(&vs, 2) && !sigw_has(&vs, 3) && !sigw_has(&vs, 0));
    io->status_dirty = false;
    CHECK(sigw_update(io, &vs, &x, false, skip, 2) == 0 && !io->status_dirty && sw_has_names(&vs, "a.test.,b.test."));    /* the same again: nothing changed */
    zs[0].want = false;                                                  /* a plan of the whole list that reads b.test and does not read a.test: a.test still waits, b.test is read now */
    zs[1].want = true;
    CHECK(sigw_update(io, &vs, &x, false, NULL, 0) == 0 && io->status_dirty && sw_has_names(&vs, "a.test."));
    io->status_dirty = false;
    skip[0] = 3;
    CHECK(sigw_update(io, &vs, &x, false, skip, 1) == 0 && io->status_dirty && sw_has_names(&vs, "a.test.,d.test."));     /* a new one in the middle of the order */
    skip[0] = 2;
    io->status_dirty = false;
    CHECK(sigw_update(io, &vs, &x, true, skip, 1) == 0 && io->status_dirty && sw_has_names(&vs, "a.test.,c.test.,d.test."));   /* a plan of one zone keeps the others */
    zs[0].want = true;                                                   /* ... but a one-zone plan that reads a zone drops it */
    io->status_dirty = false;
    CHECK(sigw_update(io, &vs, &x, true, NULL, 0) == 0 && io->status_dirty && sw_has_names(&vs, "c.test.,d.test."));
    x.nz = 3;                                                            /* d.test is no longer listed: a whole-list plan forgets it, a one-zone plan does not */
    io->status_dirty = false;
    CHECK(sigw_update(io, &vs, &x, true, NULL, 0) == 0 && !io->status_dirty && sw_has_names(&vs, "c.test.,d.test."));
    CHECK(sigw_update(io, &vs, &x, false, NULL, 0) == 0 && io->status_dirty && sw_has_names(&vs, "c.test."));
    x.nz = 5;
    zs[3].name = NULL;                                                   /* a zone without a name still gets an entry */
    skip[0] = 3;
    CHECK(sigw_update(io, &vs, &x, false, skip, 1) == 0 && sw_has_names(&vs, "c.test.,?"));
    sigw_free(&vs);
    CHECK(sigw_count(&vs) == 0 && vs.sigw == NULL);
    free(io);
}

/* ---------------------------------------------------------------- 0.7 signer-wait (d): the zones that wait for the signer at a start, from its state */
static int sws_fail(db_conn_t *c, db_key_cb cb, void *ud) {
    (void)c; (void)cb; (void)ud;
    return -1;
}

/* (round 3, db-store#2) a zone whose domains.id is not above 0 is not sent in a MANIFEST or CHANGES (the Backend refuses the whole message): the entry is skipped and said in the log */
static void test_st_bad_id(void) {
    printf("[the loader does not send a zone with a source id that is not above 0]\n");
    ctx_t x;
    memset(&x, 0, sizeof(x));
    const unsigned b0 = g_st_bad_ids;
    CHECK(st_man_add(&x, 0, "z0.test.", KDB_ZK_PRIMARY, false, 0, 0, false, 0, 0) == 0);
    CHECK_MSG(x.st.skipped == 1 && x.st.nskip_names == 1, "the zone is counted as skipped (MANIFEST_END, the line of the pass): %llu, %u names", (unsigned long long)x.st.skipped, (unsigned)x.st.nskip_names);   /* (review N2) */
    CHECK(st_ch_add(&x, -1, KDB_CH_UPSERT, "z1.test.", KDB_ZK_PRIMARY, false, 0, 0, 0, false, 0) == 0);
    CHECK(st_ch_add(&x, 0, KDB_CH_DELETE, NULL, 0, false, 0, 0, 0, false, 0) == 0);
    CHECK_MSG(g_st_bad_ids == b0 + 3 && x.st.entries == 0 && x.n_zones == 0 && x.enc.len == 0,
              "the bad ids: counted %u (want 3), entries %llu, zones %llu, bytes encoded %zu", g_st_bad_ids - b0, (unsigned long long)x.st.entries, (unsigned long long)x.n_zones, x.enc.len);
    CHECK(!st_bad_id(1, "ok.test."));
    /* (review L5) the other messages: a zone with such an id is not read into the list of the zones of a stream, and a ZONE_HOLD for it is not sent (the Backend refuses both) */
    struct lio *dio = calloc(1, sizeof(*dio));
    CHECK(dio != NULL);
    if (dio) {
        db_zone_row_t zr;
        memset(&zr, 0, sizeof(zr));
        zr.id = 0;
        zr.name = "z2.test.";
        x.io = dio;
        const unsigned b1 = g_st_bad_ids;
        CHECK(zone_cb(&x, &zr) == 0 && x.nz == 0 && x.zones == NULL);
        CHECK(send_zone_hold(&x, -4, "z3.test.", KDB_HOLD_KEEP) == 0 && x.enc.len == 0);
        CHECK_MSG(g_st_bad_ids == b1 + 2, "the zone of the list and the hold are counted: %u (want 2)", g_st_bad_ids - b1);
        x.io = NULL;
        free(dio);
    }
}

static void test_signer_waiting_set(void) {
    printf("signer-wait (0.7 (d)): the zones that wait for the signer at a start (karidns_signer_state), ZONE_HOLD, the warning of a signer that keeps zones waiting\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600], ppath[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("sws.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) {
        free(ext);
        return;
    }
    raw_exec(db, ext);
    free(ext);
    for (int i = 1; i <= 7; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "w%d.test", i);
        add_simple_zone(db, i, i * 10, nm);                              /* (serial 7; the triggers stamp karidns_zone_state.changed_at now) */
    }
    sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'X-KARIDNS-SIGNER', '1'), (2, 'x-karidns-signer', '1'), (3, 'X-KARIDNS-SIGNER', '1'), "
             "(4, 'X-KARIDNS-SIGNER', '1'), (5, 'X-KARIDNS-SIGNER', '0'), (7, 'X-KARIDNS-SIGNER', '1')");
    /* 1 signed and not changed since; 2 another serial; 3 failed before it ever signed; 4 changed after the signature; 5 not the signer's (0); 6 no metadata; 7 no state row */
    sqlf(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial) VALUES (1, 9999999999, 7), (2, 9999999999, 6), (3, NULL, NULL), (4, 0, 7), (5, 0, 6), (6, 0, 6)");
    /* (0.7 review R2 sandbox-drivers#2) disabled SOA, non-apex SOA, and non-numeric 3rd word on signed zone 1 must not make it wait */
    sqlf(db, "INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES "
             "(1, 'w1.test', 'SOA', 'ns1.w1.test hostmaster.w1.test 999 7200 3600 1209600 300', 300, 1),"
             "(1, 'sub.w1.test', 'SOA', 'ns1.w1.test hostmaster.w1.test 888 7200 3600 1209600 300', 300, 0),"
             "(1, 'w1.test', 'SOA', 'ns1.w1.test hostmaster.w1.test notanum 7200 3600 1209600 300', 300, 0)");
    /* (0.7: 1, 2, 5 and 6 signed at the generation they have; 4 has none, a row of before 0.7: it waits, as "changed after the signature" did) */
    sqlf(db, "UPDATE karidns_signer_state SET signed_generation = (SELECT generation FROM karidns_zone_state z WHERE z.domain_id = karidns_signer_state.domain_id) WHERE domain_id IN (1, 2, 5, 6)");
    sqlite3_close(db);
    sqlite3 *pdb = make_db("sws_plain.db", ppath, sizeof(ppath));                 /* (a plain PowerDNS schema: no state table) */
    if (pdb) sqlite3_close(pdb);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL && db_driver_sqlite3.check_schema(c, NULL) == 0);
    if (!c) return;
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    if (!io) return;
    io->fd = sv[0];
    io->cfg.signer_wait = true;
    int slot = vslot_get(io, "default");
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.drv = &db_driver_sqlite3;
    x.conn = c;
    x.vslot = (uint16_t)slot;
    x.batch_id = 1;
    kdb_enc_init(&x.enc);
    x.batch_kind = KDB_BATCH_STARTUP;
    idset_t w;
    CHECK(signer_wait_set(&x, true, &w, true) == 0);
    CHECK_MSG(w.n == 3 && w.v[0] == 2 && w.v[1] == 3 && w.v[2] == 4, "%zu: %lld %lld %lld", w.n, w.n > 0 ? (long long)w.v[0] : -1LL, w.n > 1 ? (long long)w.v[1] : -1LL,
              w.n > 2 ? (long long)w.v[2] : -1LL);
    CHECK(idset_has(&w, 3) && !idset_has(&w, 1) && !idset_has(&w, 7) && !idset_has(NULL, 3));
    free(w.v);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);                  /* (inside the caller's snapshot, as plan_diff() asks) */
    CHECK(signer_wait_set(&x, false, &w, true) == 0 && w.n == 3);
    free(w.v);
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    {   /* review 0.7: the signer's state of some zones (signer_state_of(), signer_state_in()), and the entries put off until it is read again (st_pend_flush()) */
        const int64_t q[8] = { 7, 1, 4, 6, 5, 3, 2, 99 };             /* (any order) */
        bool sg[8], row[8], wt[8];
        CHECK(signer_state_of(&x, q, 8, true, sg, row, wt) == 0);
        /* 7: the signer's, no row; 1: signed, not waiting; 4: changed after the signature; 6: a row, no metadata; 5: metadata 0; 3: never signed; 2: another serial; 99: none */
        CHECK(sg[0] && !row[0] && !wt[0] && sg[1] && row[1] && !wt[1] && sg[2] && row[2] && wt[2] && !sg[3] && !wt[3] && !sg[4] && sg[5] && wt[5] && sg[6] && wt[6] && !sg[7] && !row[7] && !wt[7]);
        {   /* signer_zones(): the zones with the metadata, the value as ids_are_signers() reads it (5 says 0); st_put_off() takes only them and the listed ones */
            idset_t zs = { 0 };
            CHECK(db_driver_sqlite3.begin_snapshot(c) == 0 && db_driver_sqlite3.signer_zones(c, signer_ids_cb, &zs) == 0 && db_driver_sqlite3.end_snapshot(c) == 0);
            CHECK_MSG(zs.n == 5 && zs.v[0] == 1 && zs.v[1] == 2 && zs.v[2] == 3 && zs.v[3] == 4 && zs.v[4] == 7, "%zu", zs.n);
            x.st.sig = &zs;
            x.st.sig_known = true;
            CHECK(st_put_off(&x, 4, true, false) && !st_put_off(&x, 6, true, false) && st_put_off(&x, 6, true, true));
            x.st.sig_known = false;
            CHECK(st_put_off(&x, 6, true, false) && !st_put_off(&x, 6, false, false));
            x.st.sig = NULL;
            free(zs.v);
        }
        vstate_t *pv = &io->vst[slot];
        x.st.w_read = true;
        x.batch_kind = KDB_BATCH_DIFF;                                 /* (a diff that keeps the holds: a listed zone stays held only without a state row) */
        CHECK(st_pend_add(&x, 1, "w1.test", "w1.test.", 0, true, 1, 1, false, false) == 0);       /* signed and not changed since: goes out unheld */
        CHECK(st_pend_add(&x, 4, "w4.test", "w4.test.", 0, true, 1, 1, false, false) == 0);       /* written after the signature: waits, held and listed */
        CHECK(st_pend_add(&x, 7, "w7.test", "w7.test.", 0, true, 1, 1, true, false) == 0);        /* listed, the signer's, no state row: held */
        CHECK(sigw_add(io, pv, 1, "w1.test", 1, 1) == 0);
        CHECK(st_pend_add(&x, 1, "w1.test", "w1.test.", 0, true, 1, 1, true, false) == 0);        /* listed, signed, a row: released (taken off the list) */
        CHECK(x.st.npend == 4);
        CHECK(st_pend_flush(&x) == 0 && x.st.npend == 0);
        CHECK(sigw_has(pv, 4) && sigw_has(pv, 7) && !sigw_has(pv, 1));
        x.batch_kind = KDB_BATCH_AUTO;                                 /* (an auto batch: a listed zone of the signer stays held, row or not) */
        CHECK(sigw_add(io, pv, 1, "w1.test", 1, 1) == 0);
        CHECK(st_pend_add(&x, 1, "w1.test", "w1.test.", 0, true, 1, 1, true, false) == 0);
        CHECK(st_pend_flush(&x) == 0 && sigw_has(pv, 1));
        {   /* 0.8 (db.signer.stuck): how long the server has had an old version is kept while a zone is let go and waits again; not when its generation went back, nor when the zone was deleted (SQLite3 gives
             * its id out again) */
            const bool sp0 = io->cfg.store_proto, sv0 = io->cfg.served;
            io->cfg.store_proto = io->cfg.served = true;
            const int64_t id = 900;
            const struct { uint64_t gen; bool del, kept; const char *what; } c900[] = { { 2000, false, true, "changed again" }, { 3, false, false, "a lower generation" }, { 2000, true, false, "deleted" } };
            for (size_t k = 0; k < sizeof(c900) / sizeof(c900[0]); k++) {
                CHECK(sigw_add(io, pv, id, "gone.test", 1000, 1) == 0);
                for (size_t i = 0; i < pv->nsigw; i++)
                    if (pv->sigw[i].id == id) pv->sigw[i].old_since = 12345;
                sigw_del(io, pv, id);
                const struct sigwas *w = was_find(pv, id, NULL);
                CHECK(w && w->left && w->since == 12345 && w->gen == 1000);
                if (c900[k].del) {
                    CHECK(st_ch_add(&x, id, KDB_CH_DELETE, NULL, 0, false, 0, 0, 0, false, 0) == 0);
                    w = was_find(pv, id, NULL);
                    CHECK_MSG(!w || !w->left, "a deleted zone is remembered");
                }
                CHECK(sigw_add(io, pv, id, "heir.test", c900[k].gen, 1) == 0);
                for (size_t i = 0; i < pv->nsigw; i++)
                    if (pv->sigw[i].id == id)
                        CHECK_MSG((pv->sigw[i].old_since == 12345) == c900[k].kept && pv->sigw[i].old_gen == (c900[k].kept ? 1000 : c900[k].gen), "%s: since %lld, generation %llu", c900[k].what,
                                  (long long)pv->sigw[i].old_since, (unsigned long long)pv->sigw[i].old_gen);
                sigw_del(io, pv, id);
                was_gone(pv, id);
                sigw_clean(pv);
            }
            io->cfg.store_proto = sp0;
            io->cfg.served = sv0;
        }
        CHECK(st_pend_add(&x, 4, "w4.test", "w4.test.", 0, true, 1, 1, false, false) == 0);
        ut_realloc_fail = 1;                                           /* (out of memory in the read of the state: an error, the entry is dropped with the load) */
        CHECK(st_pend_flush(&x) == -1 && x.st.npend == 0);
        ut_realloc_fail = 0;
        {   /* (round 3, loader#1) signer-wait no: the store protocol holds nothing.  st_wait_set() reads no set (before: the zones of the signer were put off, w_read), and an entry that was put
             * off goes out unheld (before: w4, written after the signature, was held and listed, so `signer-wait no` still kept the signer's zones back) */
            io->cfg.signer_wait = false;
            sigw_free(pv);
            x.batch_kind = KDB_BATCH_DIFF;
            CHECK(st_pend_add(&x, 4, "w4.test", "w4.test.", 0, true, 1, 1, false, false) == 0);
            CHECK(st_pend_flush(&x) == 0 && x.st.npend == 0);
            CHECK_MSG(!sigw_has(pv, 4), "signer-wait no: w4.test is held");
            idset_t w9 = { 0 }, s9 = { 0 };
            x.st.w_read = false;
            CHECK(st_wait_set(&x, &w9, &s9, false) == EXIT_OK);
            CHECK_MSG(!x.st.w_read && !x.st.sig_known && x.st.w == NULL && x.st.sig == NULL, "signer-wait no: w_read %d, sig_known %d", x.st.w_read, x.st.sig_known);
            free(w9.v);
            free(s9.v);
            x.st.w = NULL;
            x.st.sig = NULL;
            x.st.sig_known = false;
            x.st.w_read = true;
            io->cfg.signer_wait = true;
            x.batch_kind = KDB_BATCH_AUTO;
        }
        db_driver_t d3 = db_driver_sqlite3;
        d3.signer_state_in = NULL;                                     /* (a driver without the call: nothing waits, the metadata decides alone) */
        x.drv = &d3;
        CHECK(signer_state_of(&x, q, 8, true, sg, row, wt) == 0 && sg[0] && !wt[2] && !row[1] && !sg[3]);
        x.drv = &db_driver_sqlite3;
        sigw_free(pv);
        free(x.st.pend);
        x.st.pend = NULL;
        x.st.cpend = 0;
        kdb_enc_reset(&x.enc);
        x.st.msg_open = false;
        x.st.w_read = false;
        x.batch_kind = KDB_BATCH_STARTUP;
    }
    {   /* review 0.7: out of memory while the metadata X-KARIDNS-SIGNER is read is an error, not "none of them is the signer's" (the scan stopped with DB_STOPPED, which was taken
         * for an answer: the zones went out without KDB_EF_HOLD, and the Backend could take a version the signer had not signed) */
        int64_t ids[2] = { 2, 3 };
        bool yes[2];
        ut_realloc_fail = 1;                                           /* (the first realloc of the call: the list of signer zones, signer_ids_cb()) */
        CHECK(ids_are_signers(&x, ids, 2, yes, true) == SIGW_OOM && !yes[0] && !yes[1]);
        CHECK(ids_are_signers(&x, ids, 2, yes, true) == 0 && yes[0] && yes[1]);
        {   /* (0.7 review R2 loader#2) unsorted ids still match */
            int64_t rids[2] = { 3, 2 };
            CHECK(ids_are_signers(&x, rids, 2, yes, true) == 0 && yes[0] && yes[1]);
        }
        /* (signer_wait_set(): the realloc of the state rows first, idset_add_cb(), then the one of the metadata, signer_ids_cb(); each grows by 64 ids, so with the 3
         * waiting zones here each list has exactly one realloc: 2 is the metadata's.  More zones, or another growth step, change the count.) */
        ut_realloc_fail = 2;
        CHECK(signer_wait_set(&x, true, &w, true) == SIGW_OOM && w.n == 0 && w.v == NULL);
        ut_realloc_fail = 0;
        zinfo_t zs[2];
        memset(zs, 0, sizeof(zs));
        zs[0].id = 2;
        zs[1].id = 3;
        int64_t idx[2] = { 0, 1 };
        x.zones = zs;
        int dberr = 0;
        ut_realloc_fail = 1;                                           /* the sibling of the diff loader (plan_diff()) */
        CHECK(zones_are_signers(&x, idx, 2, yes, &dberr) == -1 && !yes[0] && !yes[1]);
        CHECK(zones_are_signers(&x, idx, 2, yes, &dberr) == 0 && yes[0] && yes[1]);
        ut_realloc_fail = 0;
        x.zones = NULL;
    }
    io->cfg.signer_wait = false;                                       /* signer-wait no: nothing waits */
    CHECK(signer_wait_set(&x, true, &w, true) == 0 && w.n == 0 && w.v == NULL);
    io->cfg.signer_wait = true;
    db_driver_t d2 = db_driver_sqlite3;
    d2.signer_waiting = sws_fail;                                      /* a read that fails: the error */
    x.drv = &d2;
    CHECK(signer_wait_set(&x, true, &w, true) == -1 && w.n == 0 && w.v == NULL);
    d2.signer_waiting = NULL;                                          /* a driver without it: nothing waits */
    CHECK(signer_wait_set(&x, true, &w, true) == 0 && w.n == 0);
    x.drv = &db_driver_sqlite3;
    db_driver_sqlite3.close(c);
    c = open_driver(ppath, 0, err, sizeof(err), NULL);                 /* no karidns_signer_state: nothing waits */
    CHECK(c != NULL && db_driver_sqlite3.check_schema(c, NULL) == 0);
    x.conn = c;
    CHECK(c && signer_wait_set(&x, true, &w, true) == 0 && w.n == 0);
    if (c) db_driver_sqlite3.close(c);
    x.conn = NULL;

    /* ZONE_HOLD on the stream (the batch is opened first); a name that cannot be made canonical is nobody's */
    CHECK(send_zone_hold(&x, 2, "w2.test", KDB_HOLD_KEEP) == 0 && x.batch_open);
    CHECK(send_zone_hold(&x, 2, NULL, KDB_HOLD_RELEASE) == 0);
    uint8_t buf[4096];
    ssize_t got = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(got > 0);
    if (got > 0) {
        kdb_framer_t fr;
        static uint8_t body[KDB_MAX_BODY];
        kdb_framer_init(&fr, KDB_FROM_LOADER, body, sizeof(body));
        kdb_framer_feed(&fr, buf, (size_t)got);
        kdb_frame_t f;
        kdb_msg_t m;
        char why[KDB_REASON_LEN];
        bool seen = false;
        while (kdb_framer_next(&fr, &f) == KDB_OK)
            if (f.type == KDB_T_ZONE_HOLD && kdb_decode(&f, KDB_VIEWS_ANY, &m, why, sizeof(why)) == KDB_OK)
                seen = m.u.zone_hold.source_id == 2 && m.u.zone_hold.state == KDB_HOLD_KEEP && strcmp(m.u.zone_hold.name, "w2.test.") == 0;
        CHECK(seen);
    }
    /* sigw_update() tells the Backend: new entries KEEP, dropped ones RELEASE (only without the store protocol) */
    zinfo_t zs[2];
    memset(zs, 0, sizeof(zs));
    zs[0].id = 2; zs[0].name = (char *)"w2.test";
    zs[1].id = 3; zs[1].name = (char *)"w3.test";
    x.zones = zs;
    x.nz = 2;
    vstate_t *vs = &io->vst[slot];
    int64_t skip[2] = { 0, 1 };
    CHECK(sigw_update(io, vs, &x, false, skip, 2) == 0 && sigw_count(vs) == 2);
    zs[0].want = true;
    CHECK(sigw_update(io, vs, &x, false, NULL, 0) == 0 && sigw_count(vs) == 1);
    got = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
    CHECK(got > 0);
    /* a zone that waits longer than the time of the warning: said once a period per view */
    vs->sigw[0].since = dns_mono_ms() - 2 * g_sigw_stuck_ms;
    vs->sigw_warned = 0;
    sigw_stuck_check(io);
    const int64_t w1 = vs->sigw_warned;
    CHECK(w1 != 0);
    sigw_stuck_check(io);
    CHECK(vs->sigw_warned == w1);
    sigw_free(vs);
    vs->sigw_warned = 0;
    sigw_stuck_check(io);                                              /* (nothing waits) */
    CHECK(vs->sigw_warned == 0);
    kdb_enc_free(&x.enc);
    close(sv[0]);
    close(sv[1]);
    for (size_t i = 0; i < io->nvn; i++) free(io->vnames[i]);
    free(io->vnames);
    free(io->vst);
    free(io);
}

/* ---------------------------------------------------------------- signer-wait: the rows a one-zone reload has read (vstate_t.cov) */

static bool cv_is(const vstate_t *vs, const char *expect) {            /* "id:m,id:m" in id order */
    char got[200] = "";
    for (size_t i = 0; i < vs->ncov; i++) snprintf(got + strlen(got), sizeof(got) - strlen(got), "%s%lld:%llu", i ? "," : "", (long long)vs->cov[i].id, (unsigned long long)vs->cov[i].m);
    if (strcmp(got, expect) != 0) printf("    marks are '%s', wanted '%s'\n", got, expect);
    return strcmp(got, expect) == 0;
}

static void test_signer_cover(void) {
    printf("signer-wait (item C): a one-zone reload covers the change rows it has read\n");
    vstate_t vs;
    memset(&vs, 0, sizeof(vs));
    CHECK(!cov_covers(&vs, false, 1, 0) && vs.ncov == 0);                                  /* no marks: nothing is covered */
    CHECK(cov_set(&vs, 5, 50, NULL, 0) == 0 && cov_set(&vs, 2, 20, NULL, 0) == 0 && cov_set(&vs, 9, 90, NULL, 0) == 0 && cv_is(&vs, "2:20,5:50,9:90"));    /* sorted by domain id */
    CHECK(cov_set(&vs, 5, 40, NULL, 0) == 0 && cv_is(&vs, "2:20,5:50,9:90"));                         /* a mark never goes back */
    CHECK(cov_set(&vs, 5, 60, NULL, 0) == 0 && cv_is(&vs, "2:20,5:60,9:90"));                         /* it moves forward */
    CHECK(cov_covers(&vs, false, 5, 60) && cov_covers(&vs, false, 5, 1) && !cov_covers(&vs, false, 5, 61));        /* SQLite3: the cursor is the highest seq, pos <= m */
    CHECK(!cov_covers(&vs, true, 5, 60) && cov_covers(&vs, true, 5, 59) && !cov_covers(&vs, true, 5, 61));         /* PostgreSQL: the xmin, every xid below it is in the snapshot */
    CHECK(!cov_covers(&vs, false, 3, 1) && !cov_covers(&vs, false, 10, 1) && !cov_covers(&vs, false, 0, 1));       /* a zone without a mark */
    /* 0.7 (CI flake row 19): PostgreSQL, the transactions above the xmin that the reload's snapshot saw (changes_cover()) are covered too, no other one */
    {
        const uint64_t seen[2] = { 75, 70 };
        CHECK(cov_set(&vs, 5, 60, seen, 2) == 0 && vs.cov[1].nx == 2);
        CHECK(cov_covers(&vs, true, 5, 59) && cov_covers(&vs, true, 5, 70) && cov_covers(&vs, true, 5, 75));
        CHECK(!cov_covers(&vs, true, 5, 60) && !cov_covers(&vs, true, 5, 71) && !cov_covers(&vs, true, 5, 76));
        CHECK(!cov_covers(&vs, true, 2, 70) && !cov_covers(&vs, true, 9, 95) && !cov_covers(&vs, true, 2, 75));                                    /* (the transactions of zone 5's mark only) */
        /* the store protocol: an entry stands for the zone's rows of a page, positions lo .. hi */
        CHECK(cov_range(&vs, true, 5, 10, 59) && cov_range(&vs, true, 5, 70, 70) && cov_range(&vs, true, 5, 75, 75));
        CHECK(!cov_range(&vs, true, 5, 70, 75) && !cov_range(&vs, true, 5, 59, 70) && !cov_range(&vs, true, 5, 71, 71) && !cov_range(&vs, true, 7, 1, 1));
        CHECK(cov_range(&vs, false, 5, 60, 60) && !cov_range(&vs, false, 5, 61, 61));                             /* SQLite3: the highest seq of the page */
        const uint64_t many[COV_XIDS + 3] = { 99, 98, 97, 96, 95, 94, 93, 92, 91, 90, 89 };
        CHECK(cov_set(&vs, 5, 60, many, COV_XIDS + 3) == 0 && vs.cov[1].nx == COV_XIDS);                         /* (more than fit: the highest are kept) */
        CHECK(cov_covers(&vs, true, 5, 99) && cov_covers(&vs, true, 5, 92) && !cov_covers(&vs, true, 5, 91) && !cov_covers(&vs, true, 5, 70));
        CHECK(cov_set(&vs, 5, 50, seen, 2) == 0 && vs.cov[1].m == 60 && !cov_covers(&vs, true, 5, 70));          /* (an older snapshot changes nothing) */
        CHECK(cov_set(&vs, 5, 60, NULL, 0) == 0 && vs.cov[1].nx == 0 && cv_is(&vs, "2:20,5:60,9:90"));
    }
    cov_del(&vs, 3);                                                                       /* not there: nothing */
    cov_del(&vs, 5);
    CHECK(cv_is(&vs, "2:20,9:90") && !cov_covers(&vs, false, 5, 1));
    cov_del(&vs, 9);
    cov_del(&vs, 2);
    CHECK(vs.ncov == 0);

    /* the zones that are gone from the database lose their marks when the whole list is planned */
    CHECK(cov_set(&vs, 1, 10, NULL, 0) == 0 && cov_set(&vs, 2, 20, NULL, 0) == 0 && cov_set(&vs, 3, 30, NULL, 0) == 0 && cov_set(&vs, 4, 40, NULL, 0) == 0);
    zinfo_t zs[3];
    memset(zs, 0, sizeof(zs));
    zs[0].id = 2;
    zs[1].id = 3;
    zs[2].id = 7;
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.zones = zs;
    x.nz = 3;
    cov_prune(&vs, &x);
    CHECK(cv_is(&vs, "2:20,3:30"));
    x.nz = 0;
    cov_prune(&vs, &x);
    CHECK(vs.ncov == 0);
    CHECK(cov_set(&vs, 1, 10, NULL, 0) == 0);
    cov_clear(&vs);                                                                        /* the change log was reset */
    CHECK(vs.ncov == 0 && vs.cov == NULL);

    /* chg_cb on the rows of a real change log: the rows of zone 1 up to the mark are not changes of it */
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("cover.db", path, sizeof(path));
    if (!db) return;
    raw_exec(db, "CREATE TABLE karidns_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT, domain_id INTEGER NOT NULL, changed_at INTEGER NOT NULL)");
    raw_exec(db, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 1), (2, 1), (1, 1), (3, 1)");           /* seq 1 - 4 */
    sqlite3_close(db);
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    io->vst = calloc(1, sizeof(*io->vst));
    memset(&x, 0, sizeof(x));
    x.drv = &db_driver_sqlite3;
    x.conn = c;
    x.io = io;
    x.vslot = 0;
    uint64_t last = 0, mx = 0;
    bool gap = false;
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0 && db_driver_sqlite3.changes_max(c, &mx) == 0 && mx == 4);
    CHECK(db_driver_sqlite3.changes_max(c, &mx) == 0 && mx == 4);                          /* the statement is kept between calls */
    CHECK(cov_set(&io->vst[0], 1, mx, NULL, 0) == 0);                                               /* a reload of zone 1 read the log up to seq 4 */
    CHECK(db_driver_sqlite3.changes_since(c, CSPOS(0), chg_cb, &x, &last, &gap) == 0);
    CHECK_MSG(x.nchg == 2 && x.chg[0] == 2 && x.chg[1] == 3, "%zu rows", x.nchg);        /* zone 2 and zone 3 changed; the rows of zone 1 are in what was read */
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
    sqlite3 *db2 = raw_open(path, SQLITE_OPEN_READWRITE);
    raw_exec(db2, "INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 2)");                                  /* seq 5: a change after the reload */
    sqlite3_close(db2);
    c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) return;
    CHECK(db_driver_sqlite3.check_schema(c, NULL) == 0);
    x.conn = c;
    free(x.chg);
    x.chg = NULL;
    x.nchg = x.cchg = 0;
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0 && db_driver_sqlite3.changes_since(c, CSPOS(0), chg_cb, &x, &last, &gap) == 0);
    CHECK_MSG(x.nchg == 3 && x.chg[2] == 1, "%zu rows", x.nchg);                           /* ... and that one is a change of zone 1 */
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    db_driver_sqlite3.close(c);
    x.io = NULL;                                                                           /* a dump has no io: nothing is covered, nothing breaks */
    x.nchg = 0;
    x.conn = NULL;
    chg_cb(&x, &(db_change_row_t){ 9, 1, 9 });
    CHECK(x.nchg == 1);
    free(x.chg);
    sigw_free(&io->vst[0]);
    free(io->vst);
    free(io);
    cov_clear(&vs);
}

/* ------------------------------------------------------------------ 0.6.2: the kept connection of a fetch worker */
/* the SQLite3 driver with its opens counted, and a check_schema that fails when told to (a kept connection that went bad) */
static db_driver_t g_kd;
static int g_kd_opens, g_kd_fail_schema, g_kd_fail_snap, g_kd_checks;
extern unsigned long g_sq_prepares;
static int kd_open(db_conn_t **c, const db_source_t *s, char *err, size_t errlen) {
    g_kd_opens++;
    return db_driver_sqlite3.open(c, s, err, errlen);
}
static int kd_check_schema(db_conn_t *c, db_schema_info_t *si) {
    g_kd_checks++;
    if (g_kd_fail_schema > 0) {
        g_kd_fail_schema--;
        return -1;
    }
    return db_driver_sqlite3.check_schema(c, si);
}

static int kd_begin_snapshot(db_conn_t *c) {
    if (g_kd_fail_snap > 0) {
        g_kd_fail_snap--;
        return -1;
    }
    return db_driver_sqlite3.begin_snapshot(c);
}

/* run_view_once() as a fetch worker runs it (fetch_one()), the zone going to a socket that is read here */
static int keep_fetch(ctx_t *x, const db_source_t *src, const char *zone, int rd) {
    x->n_zones = x->n_failed = 0;
    int st = run_view_once(x, src, zone, false);
    ctx_view_reset(x);
    char sink[65536];
    while (recv(rd, sink, sizeof(sink), MSG_DONTWAIT) > 0) {}
    return st;
}

static void test_fetch_keep(void) {
    printf("the kept connection of a fetch worker (0.6.2)\n");
    char path[600], other[620], err[DB_ERRLEN];
    sqlite3 *db = make_db("keep.db", path, sizeof(path));
    add_simple_zone(db, 1, 1, "k.test");
    add_simple_zone(db, 2, 4, "l.test");
    sqlite3_close(db);
    g_kd = db_driver_sqlite3;
    g_kd.open = kd_open;
    g_kd.check_schema = kd_check_schema;
    g_kd.begin_snapshot = kd_begin_snapshot;
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };

    /* the helpers: the identity of a source, the file it names, a failed open */
    char key[sizeof(((ctx_t *)0)->keep_key)], longp[1200];
    CHECK(keep_key_of(&src, key, sizeof(key)) && strstr(key, path) != NULL);
    memset(longp, 'a', sizeof(longp) - 1);
    longp[sizeof(longp) - 1] = '\0';
    db_source_t lsrc = { "sqlite3", longp, NULL, NULL, 0, false };
    CHECK(!keep_key_of(&lsrc, key, sizeof(key)));                   /* does not fit: not kept */
    dev_t d;
    ino_t i;
    db_source_t nosrc = { "sqlite3", "/nonexistent/dir/x.db", NULL, NULL, 0, false };
    CHECK(!keep_file_id(&nosrc, &d, &i) && d == 0 && i == 0);
    db_source_t pgsrc = { "postgresql", NULL, "/ci", "s", 0, false };
    CHECK(keep_file_id(&pgsrc, &d, &i));                            /* no file to look at */
    ctx_t f;
    memset(&f, 0, sizeof(f));
    f.drv = &g_kd;
    f.fetch = true;
    bool reused = true;
    CHECK(conn_for(&f, &nosrc, &reused, &d, &i) == EXIT_ERROR && f.conn == NULL && !reused && f.errtext[0]);

    /* the whole reading, as fetch_one() does it, over a socket pair */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    CHECK(io != NULL);
    if (!io) return;
    io->fd = sv[0];
    io->is_fetch = true;
    pthread_mutex_init(&io->wlock, NULL);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    x.drv = &g_kd;
    x.nthreads = 1;
    x.force = true;
    kdb_enc_init(&x.enc);
    g_kd_opens = g_kd_checks = 0;
    CHECK(keep_fetch(&x, &src, "k.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_opens == 1 && x.keep != NULL);                       /* opened once, kept */
    db_conn_t *kept = x.keep;
    CHECK(keep_fetch(&x, &src, "l.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_opens == 1 && x.keep == kept);                       /* the next request uses it */
    /* B2 (0.7): the schema is checked once for the connection, not for every request; and nothing is parsed again by the driver (every statement,
     * BEGIN and COMMIT included, is prepared on the connection) */
    CHECK(g_kd_checks == 1);
    unsigned long prep0 = g_sq_prepares;
    for (int n = 0; n < 20; n++) CHECK(keep_fetch(&x, &src, n & 1 ? "k.test" : "l.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_checks == 1 && g_kd_opens == 1 && x.keep == kept);
    CHECK(g_sq_prepares == prep0);
    /* a kept connection whose first statement (the snapshot) fails: opened again, checked again, once */
    g_kd_fail_snap = 1;
    CHECK(keep_fetch(&x, &src, "k.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_opens == 2 && g_kd_checks == 2 && x.keep != NULL);
    /* the answer of the check is not older than FETCH_SCHEMA_RECHECK_MS: after that the next request checks again on the same connection */
    kept = x.keep;
    x.keep_si_at -= FETCH_SCHEMA_RECHECK_MS + 1;
    CHECK(keep_fetch(&x, &src, "k.test", sv[1]) == EXIT_OK && g_kd_checks == 3 && g_kd_opens == 2 && x.keep == kept);
    CHECK(keep_fetch(&x, &src, "k.test", sv[1]) == EXIT_OK && g_kd_checks == 3);
    /* ... and when that check fails, the connection is replaced */
    x.keep_si_at -= FETCH_SCHEMA_RECHECK_MS + 1;
    g_kd_fail_schema = 1;
    CHECK(keep_fetch(&x, &src, "k.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_opens == 3 && x.keep != NULL);                       /* its first statement failed: opened again, once */
    /* the file is replaced: the next request opens the new one and reads its zones */
    snprintf(other, sizeof(other), "%s.new", path);
    db = make_db("keep.db.new", other, sizeof(other));
    add_simple_zone(db, 1, 1, "m.test");
    sqlite3_close(db);
    CHECK(rename(other, path) == 0);
    CHECK(keep_fetch(&x, &src, "m.test", sv[1]) == EXIT_OK && x.n_zones == 1);
    CHECK(g_kd_opens == 4);
    /* another source (another busy timeout of the same file): another connection */
    db_source_t src2 = { "sqlite3", path, NULL, NULL, 7000, false };
    CHECK(keep_fetch(&x, &src2, "m.test", sv[1]) == EXIT_OK && g_kd_opens == 5);
    /* back to the first source: a new connection (not a kept one) whose first statement fails is not opened a third time */
    g_kd_fail_schema = 1;
    CHECK(keep_fetch(&x, &src, "m.test", sv[1]) != EXIT_OK);        /* a new connection that fails is not retried */
    CHECK(g_kd_opens == 6 && x.keep != NULL);
    keep_drop(&x);
    CHECK(x.keep == NULL && x.keep_drv == NULL);
    keep_drop(&x);                                                   /* (nothing kept: nothing to do) */
    kdb_enc_free(&x.enc);
    pthread_mutex_destroy(&io->wlock);
    free(io);
    close(sv[0]);
    close(sv[1]);
    (void)err;
}

/* ---------------------------------------------------------------- the store protocol of the loader (0.7 WP7a) */
typedef struct {
    int bb, mb, mp, me, ch, zd, zf;
    int secs;                          /* entries of a pass and upserts whose kind is a secondary zone */
    uint64_t entries, ups, dels, skipped, holds;
    uint64_t max_page, ch_cursors;     /* the most entries of one MANIFEST; the cursors of the CHANGES with last = 0, or'ed */
    bool complete, last, bad;
    uint64_t me_cursor, mb_cursor, ch_cursor;
    uint32_t mb_flags;
    char first_name[64];
    char log[1200];                    /* what was said of the zones, in order: " +name" (an upsert), " =name" (an entry of a pass), " -id" (a delete), " !name" (refused) */
} sc_t;
static void sc_log(sc_t *c, char what, const char *name, long long id) {
    const size_t l = strlen(c->log);
    if (name) snprintf(c->log + l, sizeof(c->log) - l, " %c%s", what, name);
    else snprintf(c->log + l, sizeof(c->log) - l, " %c%lld", what, id);
}

/* what the Backend would see: the loader's messages through the state machine of the Backend */
static void sc_feed(const uint8_t *buf, size_t n, kdb_framer_t *f, kdb_sm_t *sm, sc_t *c);
static void sc_read(int fd, kdb_framer_t *f, kdb_sm_t *sm, sc_t *c) {
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) break;
        sc_feed(buf, (size_t)n, f, sm, c);
        if (c->bad) return;
    }
}
/* the same for what the loader wrote to a regular file (more than a socket pair holds while nobody reads it): from the start of the file */
static void sc_read_file(int fd, kdb_framer_t *f, kdb_sm_t *sm, sc_t *c) {
    uint8_t buf[65536];
    if (lseek(fd, 0, SEEK_SET) != 0) {
        c->bad = true;
        return;
    }
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        sc_feed(buf, (size_t)n, f, sm, c);
        if (c->bad) return;
    }
}
static void sc_feed(const uint8_t *buf, size_t n, kdb_framer_t *f, kdb_sm_t *sm, sc_t *c) {
    {
        if (kdb_framer_feed(f, buf, n) != KDB_OK) {
            c->bad = true;
            return;
        }
        kdb_frame_t fr;
        while (kdb_framer_next(f, &fr) == KDB_OK) {
            kdb_msg_t m;
            if (kdb_sm_accept(sm, &fr, &m) != KDB_OK) {
                printf("    the state machine says: %s\n", sm->reason);
                c->bad = true;
                return;
            }
            switch (m.type) {
            case KDB_T_BATCH_BEGIN: c->bb++; break;
            case KDB_T_MANIFEST_BEGIN: c->mb++; c->mb_cursor = m.u.manifest_begin.cursor; c->mb_flags = m.u.manifest_begin.flags; break;
            case KDB_T_MANIFEST: {
                kdb_iter_t it;
                kdb_manifest_entry_t e;
                c->mp++;
                c->entries += m.u.manifest.n_entries;
                if (m.u.manifest.n_entries > c->max_page) c->max_page = m.u.manifest.n_entries;
                kdb_manifest_entries(&m, &it);
                while (kdb_manifest_entries_next(&it, &e)) {
                    if (!c->first_name[0]) snprintf(c->first_name, sizeof(c->first_name), "%s", e.name);
                    sc_log(c, '=', e.name, 0);
                    if (e.kind == KDB_ZK_SECONDARY) c->secs++;
                }
                break;
            }
            case KDB_T_MANIFEST_END:
                c->me++;
                c->complete = m.u.manifest_end.complete;
                c->me_cursor = m.u.manifest_end.cursor;
                c->skipped = m.u.manifest_end.n_skipped;
                break;
            case KDB_T_CHANGES: {
                kdb_iter_t it;
                kdb_changes_entry_t e;
                c->ch++;
                c->last = m.u.changes.last;
                c->ch_cursor = m.u.changes.cursor;
                if (!m.u.changes.last) c->ch_cursors |= m.u.changes.cursor;
                kdb_changes_entries(&m, &it);
                while (kdb_changes_entries_next(&it, &e)) {
                    sc_log(c, e.op == KDB_CH_UPSERT ? '+' : '-', e.op == KDB_CH_UPSERT ? e.name : NULL, (long long)e.source_id);
                    if (e.op == KDB_CH_UPSERT && e.kind == KDB_ZK_SECONDARY) c->secs++;
                    if (e.op == KDB_CH_UPSERT) c->ups++;
                    else c->dels++;
                    if (e.hold) c->holds++;
                }
                break;
            }
            case KDB_T_ZONE_DELETE: c->zd++; break;
            case KDB_T_ZONE_FAILED: c->zf++; sc_log(c, '!', m.u.zone_failed.name, 0); break;
            default: break;
            }
        }
    }
}

/* ---------------------------------------------------------------- one zone has a cell that is no value, and the others are read as ever (the reads of many zones at once) */
typedef struct {
    struct lio *io;
    ctx_t x;
    uint8_t *fbuf;
    kdb_framer_t fr;
    kdb_sm_t sm;
    int sv[2];
    sc_t c;
    db_source_t src;
} bc_t;
static bool bc_open(bc_t *b, const char *path) {
    memset(b, 0, sizeof(*b));
    b->io = calloc(1, sizeof(*b->io));
    b->fbuf = malloc(KDB_MAX_BODY);
    CHECK(b->io && b->fbuf && socketpair(AF_UNIX, SOCK_STREAM, 0, b->sv) == 0);
    if (!b->io || !b->fbuf) return false;
    b->io->fd = b->sv[0];
    b->io->cfg.signer_wait = true;
    b->io->cfg.store_proto = true;
    b->io->cfg.nviews = 2;
    b->io->cfg.views = calloc(2, sizeof(lview_t));
    for (uint16_t i = 0; i < 2; i++) {
        b->io->cfg.views[i].index = i;
        b->io->cfg.views[i].name = strdup(i ? "gamma" : "beta");
        b->io->cfg.views[i].shared = true;
    }
    b->x.vslot = (uint16_t)vslot_get(b->io, "beta");
    b->x.io = b->io;
    b->x.drv = &db_driver_sqlite3;
    b->x.nthreads = 1;
    b->x.batch_id = 1;
    b->x.map_view = "beta";
    b->x.store_proto = true;
    kdb_enc_init(&b->x.enc);
    kdb_framer_init(&b->fr, KDB_FROM_LOADER, b->fbuf, KDB_MAX_BODY);
    kdb_sm_init(&b->sm, NULL);
    b->sm.state = KDB_S_READY;
    b->src = (db_source_t){ "sqlite3", path, NULL, NULL, 0, false };
    return true;
}
static void bc_close(bc_t *b) {
    close(b->sv[0]);
    close(b->sv[1]);
    ctx_view_reset(&b->x);
    kdb_enc_free(&b->x.enc);
    io_free_views(b->io);
    cfg_free(&b->io->cfg);
    free(b->io);
    free(b->fbuf);
}
/* one load of the view "beta"; the status; b->c: what was sent */
static int bc_load(bc_t *b, uint8_t kind, bool plain) {
    ctx_t *const x = &b->x;
    x->batch_id++;
    x->batch_kind = kind;
    x->batch_open = false;
    x->n_zones = x->n_failed = x->n_unwritten = x->n_deleted = x->n_read = 0;
    memset(&b->c, 0, sizeof(b->c));
    const int st = plain ? run_view(x, &b->src, NULL, false) : store_view(x, &b->src, &b->io->cfg.views[0]);
    sc_read(b->sv[1], &b->fr, &b->sm, &b->c);
    if (x->batch_open) {
        x->batch_open = false;
        CHECK(send_batch_end(x) == 0);
        sc_read(b->sv[1], &b->fr, &b->sm, &b->c);
    }
    CHECK(!b->c.bad);
    return st;
}
/* every name of want (separated by blanks) was said, and nothing else */
static bool bc_said(const bc_t *b, const char *want) {
    char w[600], *save = NULL;
    snprintf(w, sizeof(w), "%s", want);
    size_t n = 0, have = 0;
    for (char *t = strtok_r(w, " ", &save); t; t = strtok_r(NULL, " ", &save)) {
        char pat[130];
        snprintf(pat, sizeof(pat), "%s ", t);
        char all[1300];
        snprintf(all, sizeof(all), "%s ", b->c.log);
        if (!strstr(all, pat)) return false;
        n++;
    }
    for (const char *p = b->c.log; *p; p++) have += *p == ' ';
    return n == have;
}
/* the driver with db_source_t.bad_rows: the scans go on, the bad rows say why, the rows of no zone are left out */
typedef struct { unsigned rows, bad; char log[1200]; } br_t;
static void br_add(br_t *b, const char *what, int64_t id, const char *bad) {
    b->rows++;
    if (bad) b->bad++;
    const size_t l = strlen(b->log);
    snprintf(b->log + l, sizeof(b->log) - l, " %s%lld%s%s", what, (long long)id, bad ? "!" : "", bad ? bad : "");
}
static int br_zone(void *ud, const db_zone_row_t *r) { br_add(ud, "z", r->id, r->bad); return 0; }
static int br_rec(void *ud, int64_t did, const db_record_row_t *r) { (void)did; br_add(ud, "r", r->id, r->bad); return 0; }
static int br_meta(void *ud, const db_meta_row_t *r) { br_add(ud, "m", r->domain_id, r->bad); return 0; }
static int br_dv(void *ud, int64_t did, const char *vn) { br_add(ud, "v", did, vn ? NULL : "?"); return 0; }
static int br_chg(void *ud, const db_change_entry_t *e) { br_add(ud, "c", e->domain_id, NULL); return 0; }
static int br_chg1(void *ud, const db_change_row_t *e) { br_add(ud, "c", e->domain_id, NULL); return 0; }
static int br_man(void *ud, const db_manifest_row_t *r) {
    char what[60];
    snprintf(what, sizeof(what), "[%u,%s,%s,%d,%u]", r->badw, r->name, r->type ? r->type : "-", r->has_state, r->nviews);
    br_add(ud, what, r->id, r->bad);
    return 0;
}
static void test_bad_rows(void) {
    printf("bad rows: the driver goes on behind a cell that is no value when the reader asks for it\n");
    const db_driver_t *D = &db_driver_sqlite3;
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("badrows.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    for (int i = 1; i <= 5; i++) {
        char n[20];
        snprintf(n, sizeof(n), "z%d.test", i);
        add_simple_zone(db, i, i * 10, n);
    }
    raw_exec(db, "UPDATE domains SET name = 'x' || char(0) WHERE id = 1; UPDATE domains SET type = 'SLAVE' || char(0) || 'q' WHERE id = 2;"
                 "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (4, 'a'), (4, 'b' || char(0)), (5, 'c'), ('y', 'c');"
                 "UPDATE records SET ttl = 'abc' WHERE id = 31; INSERT INTO records (id, domain_id, name, type, content) VALUES (99, 'y', 'w.test', 'A', '192.0.2.1');"
                 "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (3, 'K', 'v'), (4, 'K', 'v' || char(0)), ('y', 'K', 'v')");
    raw_exec(db, "UPDATE karidns_zone_state SET changed_at = 'abc' WHERE domain_id = 3");
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, true };
    db_conn_t *c = NULL;
    CHECK(D->open(&c, &src, err, sizeof(err)) == 0);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && D->begin_snapshot(c) == 0);
    br_t b = { 0 };
    CHECK_MSG(D->list_zones(c, br_zone, &b) == 0 && b.rows == 5 && b.bad == 2 && strstr(b.log, "z1!table domains id 1: column name") && strstr(b.log, "z2!table domains id 2: column type"), "list_zones:%s", b.log);
    b = (br_t){ 0 };
    CHECK_MSG(D->scan_records(c, NULL, br_rec, &b) == 0 && b.rows == 15 && b.bad == 1 && strstr(b.log, "r31!table records id 31: column ttl") && !strstr(b.log, "r99"), "scan_records:%s", b.log);
    b = (br_t){ 0 };
    CHECK_MSG(D->scan_metadata(c, NULL, br_meta, &b) == 0 && b.rows == 2 && b.bad == 1 && strstr(b.log, "m4!table domainmetadata"), "scan_metadata:%s", b.log);
    b = (br_t){ 0 };
    CHECK_MSG(D->scan_domain_views(c, NULL, br_dv, &b) == 0 && b.rows == 3 && b.bad == 1 && strstr(b.log, "v4!?"), "scan_domain_views:%s", b.log);
    b = (br_t){ 0 };
    int64_t last = 0;
    unsigned n = 0;
    CHECK_MSG(D->manifest_page(c, 0, 10, br_man, &b, &last, &n) == 0 && n == 5 && last == 5 && b.bad == 4, "manifest_page: %u rows:%s", n, b.log);
    CHECK_MSG(strstr(b.log, "[1,,NATIVE,1,0]1!table domains id 1: column name") && strstr(b.log, "[2,z2.test,SLAVE,1,0]2!table domains id 2: column type") &&
              strstr(b.log, "[4,z3.test,NATIVE,0,0]3!table karidns_zone_state id 3: column changed_at") && strstr(b.log, "[8,z4.test,NATIVE,1,1]4!table karidns_domain_views") && strstr(b.log, "[0,z5.test,NATIVE,1,1]5"),
              "manifest_page:%s", b.log);
    CHECK(D->end_snapshot(c) == 0);
    uint64_t top = 0;
    CHECK(D->current_cursor(c, &top) == 0);
    raw_exec(db, "UPDATE records SET ttl = 5 WHERE id = 50");
    raw_exec(db, "UPDATE karidns_changes SET domain_id = 'y' WHERE seq = (SELECT max(seq) FROM karidns_changes)");
    raw_exec(db, "UPDATE records SET ttl = 6 WHERE id = 40");
    db_change_pos_t pos;
    bool more = true, gap = false;
    db_change_pos_init(&pos, top);
    b = (br_t){ 0 };
    CHECK_MSG(D->changes_page(c, &pos, 10, br_chg, &b, &more, &gap) == 0 && gap && !more && b.rows == 1 && strstr(b.log, "c4") && pos.cursor == top + 2 && strstr(pos.bad, "table karidns_changes") && strstr(pos.bad, "domain_id"),
              "changes_page: gap %d, cursor %llu from %llu, '%s',%s", gap, (unsigned long long)pos.cursor, (unsigned long long)top, pos.bad, b.log);
    gap = true;
    CHECK_MSG(D->changes_page(c, &pos, 10, br_chg, &b, &more, &gap) == 0 && !gap && !pos.bad[0] && b.rows == 1, "changes_page behind the bad row: gap %d, '%s'", gap, pos.bad);
    db_change_pos_init(&pos, top);
    b = (br_t){ 0 };
    CHECK_MSG(D->changes_since(c, &pos, br_chg1, &b, &top, &gap) == 0 && gap && b.rows == 1 && strstr(pos.bad, "domain_id"), "changes_since: gap %d, '%s',%s", gap, pos.bad, b.log);
    D->close(c);
    sqlite3_close(db);
}

/* what the loader writes to stderr meanwhile (to FILE) */
static int g_cap_fd = -1;
static void ecap_begin(const char *file) {
    fflush(stderr);
    g_cap_fd = dup(STDERR_FILENO);
    const int f = open(file, O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(g_cap_fd >= 0 && f >= 0 && dup2(f, STDERR_FILENO) >= 0);
    if (f >= 0) close(f);
}
static char *ecap_end(const char *file) {
    fflush(stderr);
    if (g_cap_fd >= 0) {
        CHECK(dup2(g_cap_fd, STDERR_FILENO) >= 0);
        close(g_cap_fd);
    }
    g_cap_fd = -1;
    return slurp(file);
}
static int cap_count(const char *s, const char *what) {
    int n = 0;
    for (const char *p = s; p && (p = strstr(p, what)) != NULL; p += strlen(what)) n++;
    return n;
}

/* `karictl reload <zone>` as the loader sees it: one zone by its name */
static int bc_one(bc_t *b, const char *zone) {
    ctx_t *const x = &b->x;
    x->batch_id++;
    x->batch_kind = KDB_BATCH_ZONE;
    x->batch_open = false;
    x->n_zones = x->n_failed = x->n_unwritten = x->n_deleted = x->n_read = 0;
    x->errtext[0] = '\0';
    x->verdict = false;
    x->one_zone = true;
    memset(&b->c, 0, sizeof(b->c));
    const int st = run_view(x, &b->src, zone, false);
    x->one_zone = false;
    sc_read(b->sv[1], &b->fr, &b->sm, &b->c);
    if (x->batch_open) {
        x->batch_open = false;
        CHECK(send_batch_end(x) == 0);
        sc_read(b->sv[1], &b->fr, &b->sm, &b->c);
    }
    CHECK(!b->c.bad);
    return st;
}
static sqlite3 *un_db(const char *name, char *path, size_t cap, bool with_ext) {
    sqlite3 *db = make_db(name, path, cap);
    char *ext = with_ext ? slurp(g_ext_path) : NULL;
    CHECK(db != NULL && (!with_ext || ext != NULL));
    if (db && ext) raw_exec(db, ext);
    free(ext);
    return db;
}

/* the driver, with the scans for a name that is no value counted */
static int g_uname_scans;
static int count_uname(db_conn_t *c, int64_t id, int64_t *found) {
    g_uname_scans += id == 0;
    return db_driver_sqlite3.unreadable_name(c, id, found);
}

/* the lines that name the refused zones: bounded, the others counted, and a zone that was good in between is named again */
static void ref_reset(void) {
    memset(g_ref_said, 0, sizeof(g_ref_said));
    atomic_store(&g_ref_used, 0);
    atomic_store(&g_ref_rest, 0);
    g_ref_at = g_ref_n = 0;
}
static void test_refused_lines(void) {
    printf("the lines of refused zones: at most %d in %d s, a line with the number of the others, and a zone that was repaired is named again\n", REF_LINES, REF_MS / 1000);
    char cap[620], z[32];
    snprintf(cap, sizeof(cap), "%s/ref.err", g_dir);
    ref_reset();
    ecap_begin(cap);
    for (int i = 0; i < REF_LINES + 7; i++) {
        snprintf(z, sizeof(z), "rf%d.test.", i);
        lg_refused("v", z, "a cell");
    }
    lg_refused("v", "rf0.test.", "a cell");                                   /* (said before: not one of the others) */
    lg_refused_rest();                                                   /* (not yet) */
    char *s = ecap_end(cap);
    CHECK_MSG(s && cap_count(s, "is refused: a cell") == REF_LINES && cap_count(s, "more refusals") == 0, "%d zones refused: %d line(s) (want %d), %d of the others (want 0)", REF_LINES + 7, s ? cap_count(s, "is refused: a cell") : -1,
              REF_LINES, s ? cap_count(s, "more refusals") : -1);
    free(s);
    g_ref_ms -= REF_MS;                                                  /* (the time is over) */
    ecap_begin(cap);
    lg_refused_rest();
    lg_refused_rest();
    lg_refused("v", "rf1.test.", "a cell");
    lg_refused_forget("v", "rf1.test.");                                      /* (read well) */
    lg_refused("v", "rf1.test.", "a cell");
    s = ecap_end(cap);
    CHECK_MSG(s && cap_count(s, "7 more refusals") == 1 && strstr(s, "`karicheck db`") && cap_count(s, "more refusals") == 1, "the others: '%s' (want one line, 7 more)", s ? s : "");
    CHECK_MSG(s && cap_count(s, "'rf1.test.' is refused") == 1, "a zone that was repaired and is refused again: %d line(s) (want 1)", s ? cap_count(s, "'rf1.test.' is refused") : -1);
    free(s);
    ref_reset();
}

/* a zone whose name cannot be read is not taken for deleted by a reload of one zone, whatever the loader has met before */
static void test_unread_names(void) {
    printf("a name that is no value: a reload of one zone that is not found, more such names than the loader notes, a name that is a blob or NULL; more view rows than a manifest row carries\n");
    char path[600];
    bc_t b;
    /* nothing has been read since the name changed (auto-reload no, or the time between two polls) */
    sqlite3 *db = un_db("un1.db", path, sizeof(path), true);
    if (!db) return;
    static const char *const zn[] = { "g.test", "n.test", "o.test", "h.test" };
    for (int i = 0; i < 4; i++) add_simple_zone(db, i + 1, (i + 1) * 10, zn[i]);
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (3, 'gamma')");
    if (!bc_open(&b, path)) return;
    int st = bc_load(&b, KDB_BATCH_STARTUP, false);
    CHECK_MSG(st == EXIT_OK && b.c.complete && bc_said(&b, "=g.test. =n.test. =h.test."), "the first pass: %d,%s", st, b.c.log);
    static const struct { const char *what, *sql; } how[] = { { "a NUL in it", "UPDATE domains SET name = 'n.test' || char(0) WHERE id = 2" },
                                                              { "1200 characters", "UPDATE domains SET name = hex(zeroblob(600)) WHERE id = 2" },
                                                              { "a blob", "UPDATE domains SET name = CAST('n.test' AS BLOB) WHERE id = 2" } };
    for (int k = 0; k < 3; k++) {
        raw_exec(db, how[k].sql);
        st = bc_one(&b, "n.test.");
        CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0 && strstr(b.x.errtext, "domains.id 2"), "a reload of n.test, whose name has %s: status %d, %d delete(s) (want 0), '%s'", how[k].what, st, b.c.zd, b.x.errtext);
        st = bc_one(&b, "gone.test.");
        CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0, "a reload of a name that is not found, while a name has %s: status %d, %d delete(s) (want 0: it may be that zone)", how[k].what, st, b.c.zd);
        st = bc_one(&b, "o.test.");
        CHECK_MSG(st == EXIT_OK && b.c.zd == 1, "a reload of o.test, which is there and another view's: status %d, %d delete(s) (want 1)", st, b.c.zd);
        st = bc_one(&b, "g.test.");
        CHECK_MSG(st == EXIT_OK && b.c.zd == 0 && bc_said(&b, "+g.test."), "a reload of g.test: status %d,%s", st, b.c.log);
        b.io->vst[b.x.vslot].need_full = true;
        st = bc_load(&b, KDB_BATCH_AUTO, false);
        CHECK_MSG(st == EXIT_OK && b.c.mb == 1 && !b.c.complete && bc_said(&b, "=g.test. =h.test."), "a pass while a name has %s: status %d, complete %d (want 0),%s", how[k].what, st, b.c.complete, b.c.log);
        raw_exec(db, "UPDATE domains SET name = 'n.test' WHERE id = 2");
        st = bc_load(&b, KDB_BATCH_AUTO, false);
        CHECK_MSG(st == EXIT_OK && b.c.complete, "the name is repaired: status %d, complete %d", st, b.c.complete);
    }
    st = bc_one(&b, "gone.test.");
    CHECK_MSG(st == EXIT_OK && b.c.zd == 1, "a reload of a name that is not found, every name can be read: status %d, %d delete(s) (want 1)", st, b.c.zd);
    {
        /* reloads of many zones that are gone: one scan of the names, until something is written */
        db_driver_t counted = db_driver_sqlite3;
        counted.unreadable_name = count_uname;
        b.x.drv = &counted;
        raw_exec(db, "UPDATE records SET ttl = 299 WHERE domain_id = 1");      /* (what was known is out of date) */
        g_uname_scans = 0;
        int del = 0;
        char gn[32];
        for (int i = 0; i < 5; i++) {
            snprintf(gn, sizeof(gn), "gone%d.test.", i);
            (void)bc_one(&b, gn);
            del += b.c.zd;
        }
        CHECK_MSG(del == 5 && g_uname_scans == 1, "5 reloads of zones that are gone: %d delete(s) (want 5), %d scan(s) of the names (want 1)", del, g_uname_scans);
        raw_exec(db, "UPDATE domains SET name = 'n.test' || char(0) WHERE id = 2");
        st = bc_one(&b, "n.test.");
        CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0 && g_uname_scans == 2, "a name is no value since: status %d, %d delete(s) (want 0), %d scan(s) (want 2)", st, b.c.zd, g_uname_scans);
        raw_exec(db, "UPDATE domains SET name = 'n.test' WHERE id = 2");
        b.x.drv = &db_driver_sqlite3;
    }
    /* the next domain's row says nothing of one that is not there */
    raw_exec(db, "DELETE FROM records WHERE domain_id = 3; DELETE FROM domains WHERE id = 3; UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 4");
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.open(&c, &b.src, err, sizeof(err)) == 0 && c && db_driver_sqlite3.check_schema(c, &si) == 0);
    if (c) {
        st_look_t l;
        b.x.conn = c;
        const int r3 = st_lookup(&b.x, 3, &l);
        const bool f3 = l.found;
        const int r4 = st_lookup(&b.x, 4, &l);
        CHECK_MSG(r3 == 0 && !f3 && r4 == DB_ERR_DATA, "domain 3 is gone and domain 4 has a bad row: looked up %d (want 0), found %d; domain 4: %d (want %d)", r3, f3, r4, DB_ERR_DATA);
        b.x.conn = NULL;
        db_driver_sqlite3.close(c);
    }
    bc_close(&b);
    sqlite3_close(db);

    /* the change log does not tell of a name that changes, as the triggers on `domains` are not there (all, or the one of an update), and in WAL mode nor does the file: nothing that was found before holds */
    static const char *const un4[] = { "unlog.db", "unlogu.db", "unlogr.db" }, *const un4w[] = { "no trigger", "no trigger of an update", "the trigger was away for the moment" };
    for (int k = 0; k < 3; k++) {
        db = un_db(un4[k], path, sizeof(path), true);
        if (!db) return;
        add_simple_zone(db, 1, 10, "g.test");
        add_simple_zone(db, 2, 20, "n.test");
        raw_exec(db, "PRAGMA journal_mode = WAL");
        if (k < 2) raw_exec(db, k ? "DROP TRIGGER karidns_trg_domains_upd" : "DROP TRIGGER karidns_trg_domains_ins; DROP TRIGGER karidns_trg_domains_upd; DROP TRIGGER karidns_trg_domains_del");
        if (!bc_open(&b, path)) return;
        st = bc_load(&b, KDB_BATCH_STARTUP, false);
        CHECK_MSG(st == EXIT_OK && b.c.complete, "the first pass: %d", st);
        st = bc_one(&b, "gone.test.");
        CHECK_MSG(st == EXIT_OK && b.c.zd == 1, "a reload of a name that is not found, every name can be read: status %d, %d delete(s) (want 1)", st, b.c.zd);
        if (k == 2) raw_exec(db, "DROP TRIGGER karidns_trg_domains_upd");
        raw_exec(db, "UPDATE domains SET name = CAST(name AS BLOB) WHERE id = 2");
        if (k == 2) raw_exec(db, "CREATE TRIGGER karidns_trg_domains_upd AFTER UPDATE ON domains BEGIN INSERT INTO karidns_changes (domain_id, changed_at) VALUES (OLD.id, strftime('%s', 'now')); END");
        st = bc_one(&b, "n.test.");
        CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0, "a reload of n.test, whose name is a blob since, %s on domains: status %d, %d delete(s) (want 0)", un4w[k], st, b.c.zd);
        bc_close(&b);
        sqlite3_close(db);
    }

    /* `store none`, with and without the extension: the Backend's own id of the zone tells which one it is */
    for (int k = 0; k < 2; k++) {
        db = un_db(k ? "un2e.db" : "un2.db", path, sizeof(path), k == 1);
        if (!db) return;
        add_simple_zone(db, 1, 10, "g.test");
        add_simple_zone(db, 2, 20, "n.test");
        raw_exec(db, "UPDATE domains SET name = name || char(0) WHERE id = 2");
        if (!bc_open(&b, path)) return;
        b.x.store_proto = b.io->cfg.store_proto = b.io->cfg.signer_wait = false;
        static const struct { const char *name; int64_t id; } had[] = { { "n.test.", 2 }, { "gone.test.", 99 } };
        for (int i = 0; i < 2; i++) {
            inv_ent_t *ie = inv_get(&b.io->inv, b.x.vslot, had[i].name);
            CHECK(ie != NULL);
            if (!ie) return;
            ie->known = ie->resident = true;
            ie->source_id = had[i].id;
        }
        st = bc_one(&b, "n.test.");
        CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0 && strstr(b.x.errtext, "domains.id 2"), "store none, extension %d, a reload of n.test: status %d, %d delete(s) (want 0), '%s'", k, st, b.c.zd, b.x.errtext);
        st = bc_one(&b, "gone.test.");
        CHECK_MSG(st == EXIT_OK && b.c.zd == 1, "store none, extension %d, a reload of gone.test, which is deleted: status %d, %d delete(s) (want 1: domain 99 is not there)", k, st, b.c.zd);
        bc_close(&b);
        sqlite3_close(db);
    }

    /* more such names than the loader notes, met in the change log: those that it noted are repaired, the others are not */
    db = un_db("un3.db", path, sizeof(path), true);
    if (!db) return;
    char n[32];
    for (int i = 1; i <= VS_NONAME_MAX + 4; i++) {
        snprintf(n, sizeof(n), "k%d.test", i);
        add_simple_zone(db, i, i * 10, n);
    }
    if (!bc_open(&b, path)) return;
    st = bc_load(&b, KDB_BATCH_STARTUP, false);
    CHECK_MSG(st == EXIT_OK && b.c.complete, "the first pass: %d", st);
    sqlf(db, "UPDATE domains SET name = name || char(0) WHERE id <= %d", VS_NONAME_MAX + 2);
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && b.c.dels == 0 && !b.c.last, "%d names are no values: status %d, %d pass(es), %llu delete(s), last %d", VS_NONAME_MAX + 2, st, b.c.mb, (unsigned long long)b.c.dels, b.c.last);
    sqlf(db, "UPDATE domains SET name = 'k' || id || '.test' WHERE id <= %d", VS_NONAME_MAX);
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.dels == 0 && !b.c.last, "the first %d are repaired: status %d, %llu delete(s), last %d (want 0: two are left, a loader that starts again must meet them)", VS_NONAME_MAX, st, (unsigned long long)b.c.dels, b.c.last);
    snprintf(n, sizeof(n), "k%d.test.", VS_NONAME_MAX + 1);
    st = bc_one(&b, n);
    CHECK_MSG(st == EXIT_ERROR && b.c.zd == 0, "a reload of %s: status %d, %d delete(s) (want 0)", n, st, b.c.zd);
    raw_exec(db, "UPDATE domains SET name = 'k' || id || '.test'");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.last && !b.x.st.noname, "all are repaired: status %d, last %d (want 1)", st, b.c.last);
    bc_close(&b);
    sqlite3_close(db);

    /* many views: rows that a manifest row does not carry are no fault of the zone; the mapping is asked for */
    db = un_db("un4.db", path, sizeof(path), true);
    if (!db) return;
    static const char *const mn[] = { "m1.test", "m2.test", "m3.test", "g.test" };
    for (int i = 0; i < 4; i++) add_simple_zone(db, i + 1, (i + 1) * 10, mn[i]);
    raw_exec(db, "WITH RECURSIVE s (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 40) INSERT INTO karidns_domain_views (domain_id, view_name) SELECT d, 'a' || i FROM s, (SELECT 1 AS d UNION SELECT 2);"
                 "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'beta'), (3, 'c' || hex(zeroblob(100)))");
    if (!bc_open(&b, path)) return;
    st = bc_load(&b, KDB_BATCH_STARTUP, false);
    CHECK_MSG(st == EXIT_OK && b.c.complete && bc_said(&b, "=m2.test. =g.test."), "a pass, 40 views: status %d,%s (want m2.test, which has this view, and g.test)", st, b.c.log);
    raw_exec(db, "UPDATE records SET ttl = 301");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && bc_said(&b, "-1 +m2.test. -3 +g.test."), "a drain, 40 views: status %d,%s", st, b.c.log);
    bc_close(&b);
    sqlite3_close(db);

    /* a name that is NULL, in a schema that allows it */
    db = un_db("un5.db", path, sizeof(path), false);
    if (!db) return;
    add_simple_zone(db, 1, 10, "g.test");
    add_simple_zone(db, 2, 20, "n.test");
    raw_exec(db, "CREATE TABLE d2 (id INTEGER PRIMARY KEY, name VARCHAR(255) COLLATE NOCASE, master, last_check, type, notified_serial, account, options, catalog);"
                 "INSERT INTO d2 (id, name, type) SELECT id, name, type FROM domains; DROP TABLE domains; ALTER TABLE d2 RENAME TO domains; UPDATE domains SET name = NULL WHERE id = 2");
    if (!bc_open(&b, path)) return;
    b.x.map_view = NULL;
    st = bc_load(&b, KDB_BATCH_STARTUP, true);
    CHECK_MSG(st == EXIT_OK && !b.c.complete && bc_said(&b, "=g.test."), "a name that is NULL, a plain schema: status %d, complete %d (want 0: nothing is deleted),%s", st, b.c.complete, b.c.log);
    bc_close(&b);
    sqlite3_close(db);
}

/* what the database has is an answer to a request, not a load that failed: the requests of karidns_reload_requests that come after it are applied */
static void test_verdict_load(void) {
    printf("a reload of one zone that the loader refuses is an answer, a database that cannot be read is not\n");
    char path[600];
    sqlite3 *db = un_db("vl.db", path, sizeof(path), true);
    if (!db) return;
    add_simple_zone(db, 1, 10, "t.test");
    raw_exec(db, "UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 1");
    sqlite3_close(db);
    for (int away = 0; away < 2; away++) {
        bc_t b;
        if (!bc_open(&b, path)) return;
        uint8_t *body = malloc(KDB_MAX_BODY);
        CHECK(body != NULL);
        if (!body) return;
        kdb_framer_init(&b.io->fr, KDB_FROM_BACKEND, body, KDB_MAX_BODY);
        CHECK(fcntl(b.sv[0], F_SETFL, O_NONBLOCK) == 0);
        snprintf(b.io->cfg.driver, sizeof(b.io->cfg.driver), "sqlite3");
        b.io->cfg.views[0].source = strdup(away ? "/nonexistent/dir/x.db" : path);
        kdb_enc_t e;                                                     /* (the answer of the Backend waits in the socket) */
        kdb_enc_init(&e);
        kdb_enc_begin(&e, KDB_T_BATCH_RESULT);
        kdb_enc_u64(&e, 1, b.io->batch_seq + 1);
        kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u32(&e, 5, 1); kdb_enc_u32(&e, 6, 0);
        kdb_enc_end(&e);
        CHECK(!e.err && write(b.sv[1], e.buf, e.len) == (ssize_t)e.len);
        kdb_enc_free(&e);
        const int r = do_load(&b.x, b.io, KDB_BATCH_ZONE, 0, "t.test.", 0, false, false);
        sc_read(b.sv[1], &b.fr, &b.sm, &b.c);
        CHECK_MSG(r == away && b.c.zf == 1, "%s: do_load %d (want %d), %d refusal(s) sent, '%s'", away ? "the database is away" : "a type that is no value", r, away, b.c.zf, b.x.errtext);
        bc_close(&b);
        free(body);
    }
}

static void test_bad_cells_many(void) {
    printf("a cell that is no value costs its own zone: a pass, the change log, the metadata of the signer, the list of a plain schema, a dump, --check\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600];
    sqlite3 *db = make_db("bcm.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    static const char *const zn[] = { "m.test", "v.test", "t.test", "n.test", "s.test", "g.test", "o.test", "y.test" };
    for (int i = 0; i < 8; i++) add_simple_zone(db, i + 1, (i + 1) * 10, zn[i]);
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (7, 'gamma')");
    raw_exec(db, "UPDATE domains SET type = 'SLAVE' WHERE id = 8");
    bc_t b;
    if (!bc_open(&b, path)) return;
    vstate_t *const vs = &b.io->vst[b.x.vslot];
    int st = bc_load(&b, KDB_BATCH_STARTUP, false);
    CHECK_MSG(st == EXIT_OK && b.c.complete && bc_said(&b, "=m.test. =v.test. =t.test. =n.test. =s.test. =g.test. =y.test."), "the first pass: %d, %s", st, b.c.log);
    /* a bad cell of each kind, and the good zone changes: the drain */
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'ALSO-NOTIFY', '192.0.2.1' || char(0));"
                 "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'gamma'), (2, 'be' || char(0) || 'ta');"
                 "UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 3;"
                 "UPDATE domains SET type = 'SLAVE' || char(0) WHERE id = 8;"
                 "UPDATE domains SET name = 'n.test' || char(0) WHERE id = 4;"
                 "UPDATE records SET ttl = 301 WHERE id IN (50, 60)");
    raw_exec(db, "UPDATE karidns_zone_state SET generation = 'abc' WHERE domain_id = 5");
    const uint64_t s0 = vs->seq;
    char cap[620];
    snprintf(cap, sizeof(cap), "%s/bcm.err", g_dir);
    ecap_begin(cap);
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    char *said = ecap_end(cap);
    CHECK_MSG(said && cap_count(said, "(domains.id 3)") == 1 && cap_count(said, "(domains.id 4)") == 1, "the drain says in the log: '%s' (want one line each of the zones 3 and 4)", said ? said : "");
    free(said);
    printf("    the drain: status %d,%s\n", st, b.c.log);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && !b.c.last && vs->seq > s0, "the drain: status %d, %d pass(es), last (want 0: n.test is met again by a loader that starts again), the cursor %llu, was %llu: the changes of a view stop for one cell", st, b.c.mb, (unsigned long long)vs->seq, (unsigned long long)s0);
    CHECK_MSG(bc_said(&b, "+m.test. +v.test. +t.test. +s.test. +g.test. +y.test."), "the drain says%s (want every zone but n.test, whose name is no value: nothing is said of it, and nothing is deleted)", b.c.log);
    CHECK_MSG(b.c.secs == 1, "%d secondary zones in the drain (want 1: y.test, a SLAVE whose type has a NUL after it)", b.c.secs);
    /* a reload of the name that nobody has now: the zone may be the one that cannot be read, it is not deleted */
    b.x.batch_id++;
    b.x.batch_kind = KDB_BATCH_ZONE;
    memset(&b.c, 0, sizeof(b.c));
    st = run_view(&b.x, &b.src, "n.test", false);
    sc_read(b.sv[1], &b.fr, &b.sm, &b.c);
    CHECK_MSG(st == EXIT_ERROR && !b.c.bad && b.c.zd == 0 && !b.x.verdict && strstr(b.x.errtext, "domains.id 4"), "a reload of n.test: status %d, %d delete(s), '%s'", st, b.c.zd, b.x.errtext);
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.bb == 0, "nothing changed: status %d, %d batch(es): %s", st, b.c.bb, b.c.log);
    /* a pass: it is made, deletes nothing (not complete), and is not made again for that */
    vs->need_full = true;
    ecap_begin(cap);
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    said = ecap_end(cap);
    CHECK_MSG(said && cap_count(said, "(domains.id ") == 0, "the pass says again what the log has: '%s' (want no line of a zone)", said ? said : "");
    free(said);
    printf("    a pass: status %d, complete %d,%s\n", st, b.c.complete, b.c.log);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 1 && b.c.me == 1 && !b.c.complete, "a pass: status %d, %d, complete %d (want 0: a zone whose name is no value is there, and the pass cannot say so)", st, b.c.mb, b.c.complete);
    CHECK_MSG(strstr(b.c.log, "=m.test.") && strstr(b.c.log, "=v.test.") && strstr(b.c.log, "=t.test.") && strstr(b.c.log, "=s.test.") && strstr(b.c.log, "=g.test.") && strstr(b.c.log, "=y.test.") && b.c.secs == 1 && !strstr(b.c.log, " -") && !strstr(b.c.log, "o.test"),
              "a pass says%s", b.c.log);
    CHECK_MSG(vs->seq_valid && !vs->need_full, "the cursor after the pass is not kept: the next load is a pass again, and so on");
    for (int i = 0; i < 3; i++) {
        st = bc_load(&b, KDB_BATCH_AUTO, false);
        CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && b.c.bb == 0, "load %d after the pass, nothing changed: status %d, %d pass(es)", i + 1, st, b.c.mb);
    }
    raw_exec(db, "UPDATE records SET ttl = 302 WHERE id = 60");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && bc_said(&b, "+g.test.") && !b.c.last, "a change after it: status %d, %d pass(es),%s, last %d (want 0: a loader that starts again makes the pass that deletes)", st, b.c.mb, b.c.log, b.c.last);
    /* the name is one again: a complete pass */
    raw_exec(db, "UPDATE domains SET name = 'n.test' WHERE id = 4");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 1 && b.c.complete && strstr(b.c.log, "=n.test."), "the name was repaired: status %d, %d pass(es), complete %d,%s", st, b.c.mb, b.c.complete, b.c.log);
    raw_exec(db, "UPDATE records SET ttl = 303 WHERE id = 60");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && bc_said(&b, "+g.test.") && b.c.last, "a change after the repair: status %d,%s, last %d", st, b.c.log, b.c.last);
    /* a row of the change log that names no domain: one pass, then the log is followed again */
    raw_exec(db, "UPDATE records SET ttl = 304 WHERE id = 60");
    raw_exec(db, "UPDATE karidns_changes SET domain_id = 'x' WHERE seq = (SELECT max(seq) FROM karidns_changes)");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 1 && b.c.complete && strstr(b.c.log, "=g.test."), "a bad row of karidns_changes: status %d, %d pass(es), complete %d", st, b.c.mb, b.c.complete);
    raw_exec(db, "UPDATE records SET ttl = 305 WHERE id = 60");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && b.c.mb == 0 && strstr(b.c.log, "+g.test."), "after it: status %d, %d pass(es),%s (want the change, and no pass)", st, b.c.mb, b.c.log);
    /* the mapping is a value again, and gives the zone to the other view: it goes */
    raw_exec(db, "DELETE FROM karidns_domain_views WHERE domain_id = 2 AND view_name <> 'gamma'");
    st = bc_load(&b, KDB_BATCH_AUTO, false);
    CHECK_MSG(st == EXIT_OK && bc_said(&b, "-2"), "the mapping was repaired: status %d,%s", st, b.c.log);
    bc_close(&b);
    sqlite3_close(db);

    /* a plain schema (no stamps): the zone list */
    db = make_db("bcp.db", path, sizeof(path));
    static const char *const pn[] = { "g.test", "t.test", "n.test", "c.test" };
    for (int i = 0; i < 4; i++) add_simple_zone(db, i + 1, (i + 1) * 10, pn[i]);
    raw_exec(db, "UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 2; UPDATE records SET content = content || char(0) WHERE id = 40");
    if (!bc_open(&b, path)) return;
    b.x.map_view = NULL;
    st = bc_load(&b, KDB_BATCH_STARTUP, true);
    CHECK_MSG(st == EXIT_OK && b.c.complete && bc_said(&b, "=g.test. =t.test. =n.test. =c.test."), "a plain schema: status %d, complete %d,%s", st, b.c.complete, b.c.log);
    raw_exec(db, "UPDATE domains SET name = name || char(0) WHERE id = 3");
    st = bc_load(&b, KDB_BATCH_AUTO, true);
    CHECK_MSG(st == EXIT_OK && !b.c.complete && bc_said(&b, "=g.test. =t.test. =c.test."), "a plain schema, a name that is no value: status %d, complete %d (want 0),%s", st, b.c.complete, b.c.log);
    bc_close(&b);
    sqlite3_close(db);

    /* `store none` (the list against what the Backend has): a listed zone whose name is no value is not deleted, the one that is gone is */
    db = make_db("bcl.db", path, sizeof(path));
    ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    add_simple_zone(db, 1, 10, "g.test");
    add_simple_zone(db, 2, 20, "n.test");
    add_simple_zone(db, 3, 30, "v.test");
    raw_exec(db, "UPDATE domains SET name = name || char(0) WHERE id = 2; INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (3, 'x' || char(0))");
    if (!bc_open(&b, path)) return;
    b.x.store_proto = b.io->cfg.store_proto = b.io->cfg.signer_wait = false;
    b.x.reconcile = true;
    static const struct { const char *name; int64_t id; } had[] = { { "n.test.", 2 }, { "v.test.", 3 }, { "gone.test.", 99 } };
    for (int i = 0; i < 3; i++) {
        inv_ent_t *ie = inv_get(&b.io->inv, b.x.vslot, had[i].name);
        CHECK(ie != NULL);
        if (!ie) return;
        ie->known = ie->resident = true;
        ie->source_id = had[i].id;
    }
    st = bc_load(&b, KDB_BATCH_STARTUP, true);
    CHECK_MSG(st == EXIT_ZONES_FAILED && b.c.zd == 1 && b.x.n_unwritten == 1 && b.x.n_zones == 1 && bc_said(&b, "!v.test."), "store none: status %d, %d delete(s) (want 1: gone.test), %u zone(s) sent, %u without a name,%s", st,
              b.c.zd, b.x.n_zones, b.x.n_unwritten, b.c.log);
    b.x.batch_id++;
    b.x.batch_kind = KDB_BATCH_ZONE;
    memset(&b.c, 0, sizeof(b.c));
    st = run_view(&b.x, &b.src, "n.test", false);
    sc_read(b.sv[1], &b.fr, &b.sm, &b.c);
    CHECK_MSG(b.c.zd == 0 && !b.c.bad, "store none, a reload of n.test: status %d, %d delete(s) (want 0)", st, b.c.zd);
    bc_close(&b);
    sqlite3_close(db);

    /* the bulk load (a dump, --check) */
    db = make_db("bcd.db", path, sizeof(path));
    ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    static const char *const dn[] = { "g1.test", "m.test", "t.test", "r.test", "x.test", "g2.test", "c.test", "sl.test", "g3.test" };
    for (int i = 0; i < 9; i++) add_simple_zone(db, i + 1, (i + 1) * 10, dn[i]);
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (2, 'ALSO-NOTIFY', '192.0.2.1' || char(0));"
                 "UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 3; UPDATE records SET ttl = 'abc' WHERE id = 42;"
                 "INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (5, 'ecs', 't', '10.0.0.0/8' || char(0));"
                 "UPDATE records SET content = content || char(0) WHERE id = 70;"
                 "UPDATE domains SET type = 'SLAVE', master = '192.0.2.5' WHERE id = 8; UPDATE records SET ttl = 'abc' WHERE id = 82");      /* (no row of `records` is used for a SLAVE) */
    sqlite3_close(db);
    dump_bad_cells(path);
}

static int g_sf_manifest, g_sf_gap, g_sf_chg, g_sf_cursor, g_sf_count, g_sf_schema;
/* signer-wait on the store path: the metadata is read in a snapshot of its own (PostgreSQL refuses a scan outside one: the wrapped driver does the same), and a read that fails fails the drain */
static int g_sf_snap, g_sf_meta_nosnap, g_sf_meta;
static int sf_begin_snapshot(db_conn_t *c) {
    const int r = db_driver_sqlite3.begin_snapshot(c);
    if (r == 0) g_sf_snap++;
    return r;
}
static int sf_end_snapshot(db_conn_t *c) {
    if (g_sf_snap > 0) g_sf_snap--;
    return db_driver_sqlite3.end_snapshot(c);
}
static int sf_scan_metadata_in(db_conn_t *c, const int64_t *ids, size_t n, db_meta_cb cb, void *ud) {
    if (g_sf_snap == 0) {
        g_sf_meta_nosnap++;
        return -1;
    }
    if (g_sf_meta > 0 && --g_sf_meta == 0) return -1;
    return db_driver_sqlite3.scan_metadata_in(c, ids, n, cb, ud);
}
static int sf_manifest_page(db_conn_t *c, int64_t after, unsigned limit, db_manifest_cb cb, void *ud, int64_t *last, unsigned *n) {
    if (g_sf_manifest > 0 && --g_sf_manifest == 0) {
        *last = after;
        *n = 0;
        return -1;
    }
    return db_driver_sqlite3.manifest_page(c, after, limit, cb, ud, last, n);
}
static int sf_changes_page(db_conn_t *c, db_change_pos_t *pos, unsigned limit, db_change_entry_cb cb, void *ud, bool *more, bool *gap) {
    if (g_sf_chg > 0 && --g_sf_chg == 0) return -1;
    if (g_sf_gap > 0 && --g_sf_gap == 0) {
        *more = false;
        *gap = true;
        return 0;
    }
    return db_driver_sqlite3.changes_page(c, pos, limit, cb, ud, more, gap);
}
static int sf_current_cursor(db_conn_t *c, uint64_t *cur) {
    if (g_sf_cursor > 0 && --g_sf_cursor == 0) return -1;
    return db_driver_sqlite3.current_cursor(c, cur);
}
static int sf_count(db_conn_t *c, const char *view, uint64_t *n) {
    if (g_sf_count > 0 && --g_sf_count == 0) return -1;
    return db_driver_sqlite3.count_domains(c, view, n);
}
static int sf_check_schema(db_conn_t *c, db_schema_info_t *si) {
    if (g_sf_schema > 0 && --g_sf_schema == 0) return -1;
    return db_driver_sqlite3.check_schema(c, si);
}

/* the CPU time of this thread in ms to let go of n held zones in the order of their ids (the list is made at once, not timed) */
static double sigw_release_cpu_ms(int n) {
    struct lio *io = calloc(1, sizeof(*io));
    vstate_t vs;
    memset(&vs, 0, sizeof(vs));
    vs.sigw = malloc((size_t)n * sizeof(*vs.sigw));                   /* (a sigw_add() each reallocs, which copies the array under ASan) */
    CHECK(io != NULL && vs.sigw != NULL);
    if (!io || !vs.sigw) exit(1);
    for (int64_t i = 1; i <= n; i++) {
        vs.sigw[i - 1] = (struct sigw){ .id = i, .name = strdup("w.test.") };
        vs.nsigw++;
    }
    CHECK(sigw_count(&vs) == (size_t)n && sigw_has(&vs, 1) && sigw_has(&vs, n));
    const double t0 = thread_cpu_ms();
    for (int64_t i = 1; i <= n; i++) sigw_del(io, &vs, i);
    const double ms = thread_cpu_ms() - t0;
    CHECK(sigw_count(&vs) == 0 && !sigw_has(&vs, 1) && !sigw_has(&vs, n));
    sigw_free(&vs);
    free(io);
    return ms;
}

static void test_store_loader(void) {
    printf("the store protocol of the loader (0.7 WP7a): a pass, a drain, the gap, the identity, signer-wait, the plain schema\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600];
    sqlite3 *db = make_db("sl.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    add_simple_zone(db, 1, 10, "a.test");
    add_simple_zone(db, 2, 20, "b.test");
    add_simple_zone(db, 3, 30, "c.test");
    add_zone(db, 4, "p.test", "WEIRD");
    add_zone(db, 5, "s.test", "SLAVE");
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'other'), (3, 'beta'), (3, 'gamma')");

    db_driver_t sd = db_driver_sqlite3;
    sd.manifest_page = sf_manifest_page;
    sd.changes_page = sf_changes_page;
    sd.current_cursor = sf_current_cursor;
    sd.count_domains = sf_count;
    sd.check_schema = sf_check_schema;
    sd.begin_snapshot = sf_begin_snapshot;
    sd.end_snapshot = sf_end_snapshot;
    sd.scan_metadata_in = sf_scan_metadata_in;
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    CHECK(io != NULL);
    if (!io) return;
    io->fd = sv[0];
    io->cfg.signer_wait = true;
    io->cfg.store_proto = true;
    io->cfg.nviews = 2;
    io->cfg.views = calloc(2, sizeof(lview_t));
    io->cfg.views[0].index = 0;
    io->cfg.views[0].name = strdup("beta");
    io->cfg.views[0].shared = true;
    io->cfg.views[1].index = 1;
    io->cfg.views[1].name = strdup("gamma");
    io->cfg.views[1].shared = true;
    int slot = vslot_get(io, "beta");
    CHECK(slot == 0);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.drv = &sd;
    x.nthreads = 1;
    x.batch_id = 1;
    x.batch_kind = KDB_BATCH_STARTUP;
    x.vslot = (uint16_t)slot;
    x.map_view = "beta";
    x.store_proto = true;
    kdb_enc_init(&x.enc);
    lview_t *v = &io->cfg.views[0];
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    vstate_t *vs = &io->vst[0];
    uint8_t *fbuf = malloc(KDB_MAX_BODY);
    kdb_framer_t fr;
    kdb_sm_t sm;
    kdb_framer_init(&fr, KDB_FROM_LOADER, fbuf, KDB_MAX_BODY);
    kdb_sm_init(&sm, NULL);
    sm.state = KDB_S_READY;
    sc_t c;
#define SL_BEGIN(kind) do { x.batch_id++; x.batch_kind = (kind); x.batch_open = false; x.n_zones = x.n_failed = x.n_deleted = x.n_read = 0; memset(&c, 0, sizeof(c)); } while (0)
#define SL_END() do { sc_read(sv[1], &fr, &sm, &c); if (x.batch_open) { x.batch_open = false; CHECK(send_batch_end(&x) == 0); sc_read(sv[1], &fr, &sm, &c); } } while (0)

    /* the first fill: a pass over the zones of the view; the zone of a type that is not loaded is not offered, the zone mapped to another view is not this view's */
    SL_BEGIN(KDB_BATCH_STARTUP);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.bb == 1 && c.mb == 1 && c.mp == 1 && c.me == 1 && c.complete && c.entries == 3 && c.skipped == 1 && c.ch == 0);
    CHECK(vs->seq_valid && vs->seq == c.me_cursor && vs->seq == c.mb_cursor && vs->ident_len > 0 && strcmp(c.first_name, "a.test.") == 0);
    CHECK(sm.state == KDB_S_READY && sm.n_zones == 3);
    /* nothing changed: nothing is sent, not even a batch */
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.bb == 0 && c.mb == 0 && c.ch == 0 && !x.batch_open);
    /* changes: a serial (ids 1 and 2 are close together: one statement reads both; 2 is mapped to another view: a delete), a new zone, a deleted zone, a zone that
     * became of a type that is not loaded */
    raw_exec(db, "UPDATE records SET content = 'ns1.a.test hostmaster.a.test 8 7200 3600 1209600 300' WHERE id = 10;"
                 "UPDATE records SET ttl = 3601 WHERE id = 20;"
                 "DELETE FROM records WHERE domain_id = 3; DELETE FROM domains WHERE id = 3;"
                 "UPDATE domains SET type = 'WEIRD' WHERE id = 5");
    add_simple_zone(db, 6, 60, "n.test");
    SL_BEGIN(KDB_BATCH_AUTO);
    uint64_t before = vs->seq;
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.bb == 1 && c.mb == 0 && c.ch >= 1 && c.last && c.ups == 2 && c.dels == 3 && vs->seq > before && vs->seq == c.ch_cursor);
    CHECK(sm.n_zones == 2 && sm.n_deleted == 3);
    /* signer-wait: a zone of the signer that changed is sent with KDB_EF_HOLD in an auto batch (the Backend keeps the version it has; a zone it does not have is read as it is), the
     * zone is on the list by the name the database has, and a reload of everything sends it without the flag.  The metadata is read in a snapshot of its own (0.7: outside one PostgreSQL
     * refused the scan and every changed zone of the signer was sent without the flag) */
    g_sf_meta_nosnap = 0;
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'X-KARIDNS-SIGNER', '1')");
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);                       /* the metadata row is a change of zone 1: held */
    SL_END();
    sigw_clean(vs);
    CHECK(!c.bad && c.ups == 1 && c.holds == 1 && sigw_count(vs) == 1 && vs->sigw[0].id == 1 && strcmp(vs->sigw[0].name, "a.test") == 0 && g_sf_meta_nosnap == 0 && g_sf_snap == 0);
    SL_BEGIN(KDB_BATCH_AUTO);
    raw_exec(db, "UPDATE records SET ttl = 3602 WHERE id = 10");
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.ups == 1 && c.holds == 1 && sigw_count(vs) == 1);    /* still held */
    /* the metadata cannot be read: the drain fails, nothing goes out, the cursor stays (the zone is not sent without the flag) */
    {
        const uint64_t s0 = vs->seq;
        raw_exec(db, "UPDATE records SET ttl = 3612 WHERE id = 10");
        g_sf_meta = 1;
        SL_BEGIN(KDB_BATCH_AUTO);
        CHECK(store_view(&x, &src, v) == EXIT_ERROR);
        SL_END();
        CHECK(!c.bad && c.ups == 0 && vs->seq == s0 && sigw_count(vs) == 1 && g_sf_snap == 0);
        g_sf_meta = 0;
        SL_BEGIN(KDB_BATCH_AUTO);
        CHECK(store_view(&x, &src, v) == EXIT_OK);                   /* (read again: held) */
        SL_END();
        CHECK(!c.bad && c.ups == 1 && c.holds == 1 && vs->seq > s0 && sigw_count(vs) == 1);
    }
    SL_BEGIN(KDB_BATCH_DIFF);
    CHECK(store_view(&x, &src, v) == EXIT_OK);                       /* a reload: the held zone goes out */
    SL_END();
    CHECK(!c.bad && c.ups == 1 && c.holds == 0 && sigw_count(vs) == 0 && c.ch == 1 && c.last);
    /* a zone that was held and is deleted leaves the set; a one-zone reload covers the change rows it has read */
    raw_exec(db, "UPDATE records SET ttl = 3603 WHERE id = 10");
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(sigw_count(vs) == 1);
    /* the Backend's answer to a held upsert it did not hold (ZONE_RESULT with the source id: it had no image of the zone): the zone leaves the list; another view's answer does not touch it */
    {
        int32_t *slots = malloc(IDX_SLOTS * sizeof(int32_t));
        CHECK(slots != NULL);
        if (slots) {
            for (size_t i = 0; i < IDX_SLOTS; i++) slots[i] = -1;
            slots[0] = 0;
            io->idx_slot = slots;
            kdb_enc_t re;
            kdb_enc_init(&re);
            for (int k = 0; k < 2; k++) {
                kdb_enc_reset(&re);
                kdb_enc_begin(&re, KDB_T_ZONE_RESULT);
                kdb_enc_u16(&re, 1, k == 0 ? 1 : 0);
                kdb_enc_name(&re, 2, "a.test.");
                kdb_enc_u8(&re, 3, KDB_ST_APPLIED);
                kdb_enc_i64(&re, 5, 1);
                kdb_enc_end(&re);
                kdb_frame_t zf = { KDB_T_ZONE_RESULT, re.buf + KDB_HEADER_LEN, (uint32_t)(re.len - KDB_HEADER_LEN) };
                const uint64_t nr = io->n_results;
                io_dispatch(io, &zf);
                CHECK(io->n_results == nr && !io->failed);           /* (not a result of the batch) */
                CHECK(sigw_count(vs) == (k == 0 ? 1u : 0u));
            }
            kdb_enc_free(&re);
        }
    }
    raw_exec(db, "UPDATE records SET ttl = 3606 WHERE id = 10");
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(sigw_count(vs) == 1);
    raw_exec(db, "DELETE FROM records WHERE domain_id = 1; DELETE FROM domains WHERE id = 1");
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.dels == 1 && sigw_count(vs) == 0);
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (2, 'X-KARIDNS-SIGNER', '1')");
    SL_BEGIN(KDB_BATCH_DIFF);
    CHECK(store_view(&x, &src, v) == EXIT_OK);                       /* (zone 2 is mapped to another view: a delete, never held) */
    SL_END();
    CHECK(!c.bad && sigw_count(vs) == 0);

    /* a gap in the change log: a pass; a pass with a cursor from the Backend that is another database's: a pass */
    raw_exec(db, "UPDATE records SET ttl = 3604 WHERE id = 20");
    g_sf_gap = 1;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1 && c.complete && c.entries == 1 && vs->seq_valid);
    vs->ident[0] ^= 1;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1);
    x.store_full = true;                                              /* reload -force */
    SL_BEGIN(KDB_BATCH_DIFF);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1);
    x.store_full = false;
    vs->need_full = true;                                             /* the database file was replaced */
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1 && !vs->need_full);
    /* the cursor of the CONFIG of a fresh loader: used when the identity is the same, a pass when it is not */
    uint64_t cur = vs->seq;
    uint8_t ident[KDB_IDENT_MAX];
    uint8_t ilen = vs->ident_len;
    memcpy(ident, vs->ident, ilen);
    memset(vs, 0, sizeof(*vs));
    v->has_cursor = true;
    v->cursor = cur;
    v->ident_len = ilen;
    memcpy(v->ident, ident, ilen);
    SL_BEGIN(KDB_BATCH_STARTUP);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 0 && vs->seq_valid && vs->seq == cur);
    memset(vs, 0, sizeof(*vs));
    v->ident[0] ^= 1;
    SL_BEGIN(KDB_BATCH_STARTUP);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1);
    memset(vs, 0, sizeof(*vs));
    v->has_cursor = false;
    SL_BEGIN(KDB_BATCH_STARTUP);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1 && c.entries == 1);

    /* database errors: a pass that fails is ended with complete = 0 and made again; a drain that fails is read again */
    raw_exec(db, "UPDATE records SET ttl = 3605 WHERE id = 20");
    g_sf_manifest = 1;
    vs->seq_valid = false;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_ERROR);
    SL_END();
    CHECK(!c.bad && c.mb == 1 && c.me == 1 && !c.complete && !vs->seq_valid);
    g_sf_cursor = 1;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_ERROR);
    SL_END();
    CHECK(!c.bad && c.mb == 0);
    g_sf_count = 1;                                                   /* only an estimate */
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.mb == 1 && c.complete);
    g_sf_schema = 1;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_ERROR);
    SL_END();
    raw_exec(db, "UPDATE records SET ttl = 3606 WHERE id = 60");
    g_sf_chg = 1;
    before = vs->seq;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_ERROR);
    SL_END();
    CHECK(!c.bad && c.ups == 0 && vs->seq == before);
    g_sf_manifest = 1;                                                /* a failing lookup of the changed zone in the drain */
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_ERROR);
    SL_END();
    CHECK(!c.bad && vs->seq == before);
    g_sf_manifest = 0;
    SL_BEGIN(KDB_BATCH_AUTO);
    CHECK(store_view(&x, &src, v) == EXIT_OK);
    SL_END();
    CHECK(!c.bad && c.ups == 1 && vs->seq > before);

    /* a one-zone change covered by a one-zone reload is not a change when the drain reaches it */
    raw_exec(db, "UPDATE records SET ttl = 3607 WHERE id = 60");
    {
        uint64_t m = 0;
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "SELECT max(seq) FROM karidns_changes", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
        m = (uint64_t)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        CHECK(cov_set(vs, 6, m, NULL, 0) == 0);
        SL_BEGIN(KDB_BATCH_AUTO);
        CHECK(store_view(&x, &src, v) == EXIT_OK);
        SL_END();
        CHECK(!c.bad && c.ups == 0 && c.dels == 0 && c.ch == 0);
        cov_clear(vs);
    }

    /* the stream is gone: the write fails, and the load says so */
    raw_exec(db, "UPDATE records SET ttl = 3608 WHERE id = 60");
    close(sv[1]);
    SL_BEGIN(KDB_BATCH_AUTO);
    x.oom = false;
    int rc = store_view(&x, &src, v);
    CHECK(rc == EXIT_ERROR && x.io_error);
    kdb_enc_reset(&x.enc);
    x.io_error = false;
    x.st.msg_open = false;
    close(sv[0]);

    /* the helpers */
    uint8_t id1[KDB_IDENT_MAX], id2[KDB_IDENT_MAX];
    uint8_t l1 = 0, l2 = 0;
    db_source_t pg = { "postgresql", NULL, "/ci", "myschema", 0, false };
    st_ident(&pg, "0123456789abcdef", id1, &l1);
    CHECK(l1 == strlen("postgresql:myschema:0123456789abcdef") && memcmp(id1, "postgresql:myschema:0123456789abcdef", l1) == 0);
    st_ident(&pg, "fedcba9876543210", id2, &l2);                   /* (another life of the server: another identity, a pass; review of #424) */
    CHECK(!st_ident_eq(id1, l1, id2, l2));
    db_source_t pg2 = { "postgresql", NULL, "/ci", NULL, 0, false };
    st_ident(&pg2, NULL, id2, &l2);
    CHECK(l2 == strlen("postgresql::") && !st_ident_eq(id1, l1, id2, l2));
    db_source_t gone = { "sqlite3", "/nonexistent/x.db", NULL, NULL, 0, false };
    st_ident(&gone, NULL, id2, &l2);
    CHECK(l2 == 0 && st_ident_eq(id2, l2, id2, 0) && !st_ident_eq(id1, l1, id2, l2));
    st_ident(&src, "", id1, &l1);
    CHECK(l1 > 8 && memcmp(id1, "sqlite3:", 8) == 0 && st_ident_eq(id1, l1, id1, l1));
    {
        db_manifest_row_t r;
        memset(&r, 0, sizeof(r));
        ctx_t y;
        memset(&y, 0, sizeof(y));
        CHECK(st_mapped(&y, &r));                                     /* a source that is not shared: everything */
        y.map_view = "Beta";
        CHECK(st_mapped(&y, &r));                                     /* no row: every view */
        r.nviews = 2;
        r.views[0] = "alpha";
        r.views[1] = "BETA";
        CHECK(st_mapped(&y, &r));
        y.map_view = "gamma";
        CHECK(!st_mapped(&y, &r));
    }
    {   /* signer-wait set: add, keep sorted, delete */
        struct lio *io2 = calloc(1, sizeof(*io2));
        vstate_t v2;
        memset(&v2, 0, sizeof(v2));
        CHECK(sigw_add(io2, &v2, 5, "e.test.", 0, 0) == 0 && sigw_add(io2, &v2, 2, "b.test.", 0, 0) == 0 && sigw_add(io2, &v2, 5, "e.test.", 0, 0) == 0 && sigw_add(io2, &v2, 9, NULL, 0, 0) == 0);
        CHECK(sigw_count(&v2) == 3 && v2.sigw[0].id == 2 && v2.sigw[1].id == 5 && v2.sigw[2].id == 9 && strcmp(v2.sigw[2].name, "?") == 0);
        sigw_del(io2, &v2, 7);
        sigw_del(io2, &v2, 5);
        sigw_clean(&v2);
        CHECK(sigw_count(&v2) == 2 && v2.sigw[1].id == 9);
        sigw_free(&v2);
        sigw_del(io2, &v2, 1);                                        /* (an empty set) */
        free(io2);
    }
    {   /* review of 2026-12-11 R1-2: a mass release is linear.  sigw_del() moved the tail of the array for every zone: 100,000 zones let go in the order of their ids moved about 160 GB (tens of seconds
         * on the thread of the loader).  No bound of wall-clock time (a loaded CI VM took 1477 ms for the linear version): the thread's CPU time for 4 times the zones, against that for N, the best of
         * a few runs of each.  Linear is about 4 times (a little more: the binary search, the caches), quadratic about 16; the limit is between them */
        enum { NW = 10000, RUNS = 5 };
        double t1 = 0, t4 = 0;
        for (int run = 0; run < RUNS && (run == 0 || t4 >= 10 * t1); run++) {
            const double a1 = sigw_release_cpu_ms(NW), a4 = sigw_release_cpu_ms(4 * NW);
            if (run == 0 || a1 < t1) t1 = a1;
            if (run == 0 || a4 < t4) t4 = a4;
        }
        CHECK_MSG(t4 < 10 * t1, "letting go of held zones took %.3f ms of CPU for %d and %.3f ms for %d (linear: about 4 times)", t1, NW, t4, 4 * NW);
        /* the same against a model, in an order of the ids that is not ascending: add, let go, hold again (an entry that was let go and is held again), the count, the order and the names */
        struct lio *io4 = calloc(1, sizeof(*io4));
        vstate_t v4;
        memset(&v4, 0, sizeof(v4));
        io4->cfg.store_proto = io4->cfg.served = true;                /* (with the list of those that were let go, vstate_t.was) */
        enum { NM = 600 };
        bool model[NM + 1];
        memset(model, 0, sizeof(model));
        uint32_t r = 12345;
        bool same = true;
        for (int step = 0; step < 20000 && same; step++) {
            r = r * 1103515245u + 12345u;
            const int64_t id = 1 + (int64_t)((r >> 8) % NM);
            switch ((r >> 4) % 4) {
            case 0:
            case 1:
                same = sigw_add(io4, &v4, id, "m.test.", (uint64_t)step + 1, 1) == 0;
                model[id] = true;
                break;
            case 2:
                sigw_del(io4, &v4, id);
                model[id] = false;
                break;
            default:
                same = sigw_hold(io4, &v4, id, "m.test.", (uint64_t)step + 1, 1) == 0;
                model[id] = true;
                break;
            }
            same = same && sigw_has(&v4, id) == model[id];
            if (step % 97 == 0) {
                size_t live = 0, k = 0;
                for (int64_t i = 1; i <= NM; i++) live += model[i];
                same = same && sigw_count(&v4) == live;
                sigw_clean(&v4);
                int64_t last = 0;
                for (size_t i = 0; i < v4.nsigw && same; i++) {
                    same = v4.sigw[i].name && v4.sigw[i].id > last && model[v4.sigw[i].id];
                    last = v4.sigw[i].id;
                    k++;
                }
                same = same && k == live && v4.nsigw == live && v4.sigw_dead == 0;
            }
        }
        CHECK_MSG(same, "the set of the zones that wait kept the order and the count of its model");
        sigw_free(&v4);
        free(io4);
    }

    /* a plain PowerDNS schema: no karidns_zone_state.  The caller lists the source from the zone list (a pass with serials, no cursor), a one-zone reload is a
     * CHANGES entry that forces the body, a zone that is not there a ZONE_DELETE by name, a zone that cannot be loaded a ZONE_FAILED */
    sqlite3_close(db);
    char ppath[600];
    sqlite3 *pdb = make_db("plain_sl.db", ppath, sizeof(ppath));
    add_simple_zone(pdb, 1, 10, "a.test");
    add_simple_zone(pdb, 2, 20, "b.test");
    add_zone(pdb, 3, "p.test", "WEIRD");
    add_zone(pdb, 4, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test", "NATIVE");
    sqlite3_close(pdb);
    int sv2[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0);
    io->fd = sv2[0];
    kdb_framer_init(&fr, KDB_FROM_LOADER, fbuf, KDB_MAX_BODY);
    kdb_sm_init(&sm, NULL);
    sm.state = KDB_S_READY;
    db_source_t psrc = { "sqlite3", ppath, NULL, NULL, 0, false };
    x.map_view = NULL;
    x.io_error = false;
    SL_BEGIN(KDB_BATCH_STARTUP);
    CHECK(store_view(&x, &psrc, v) == ST_PLAIN && x.conn == NULL);
    CHECK(run_view(&x, &psrc, NULL, false) == EXIT_OK);
    sc_read(sv2[1], &fr, &sm, &c);
    if (x.batch_open) {
        x.batch_open = false;
        CHECK(send_batch_end(&x) == 0);
    }
    sc_read(sv2[1], &fr, &sm, &c);
    CHECK(!c.bad && c.mb == 1 && c.mb_flags == KDB_MF_PLAIN && c.entries == 2 && c.skipped == 2 && c.me == 1 && c.complete);
    SL_BEGIN(KDB_BATCH_ZONE);
    CHECK(run_view(&x, &psrc, "a.test", false) == EXIT_OK);
    sc_read(sv2[1], &fr, &sm, &c);
    CHECK(!c.bad && c.ch == 1 && c.ups == 1 && !c.last);
    CHECK(run_view(&x, &psrc, "nothere.test", false) == EXIT_OK);
    sc_read(sv2[1], &fr, &sm, &c);
    CHECK(!c.bad && c.zd == 1);
    CHECK(run_view(&x, &psrc, "p.test", false) == EXIT_OK);
    sc_read(sv2[1], &fr, &sm, &c);
    CHECK(!c.bad && c.zf == 1);
    CHECK(run_view(&x, &psrc, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test", false) == EXIT_OK);
    sc_read(sv2[1], &fr, &sm, &c);
    CHECK(!c.bad && c.zf == 1 && x.n_unwritten == 1);
    close(sv2[1]);
    close(sv2[0]);
    kdb_enc_free(&x.enc);
    io_free_views(io);
    cfg_free(&io->cfg);
    free(io);
    free(fbuf);
}

/* ------------------------------------------------------------------ 0.7: the lookup of a name (find_zones_in(), and what the loader makes of it) */
typedef struct { bool got; kdb_lookup_result_t r; bool failed; } lkr_t;

/* the one message the lookup wrote to the fetch stream (the Backend's state machine of that stream checks it) */
static lkr_t lk_get(int fd) {
    lkr_t out;
    memset(&out, 0, sizeof(out));
    static uint8_t body[KDB_MAX_BODY];
    kdb_framer_t f;
    kdb_sm_t sm;
    kdb_framer_init(&f, KDB_FROM_LOADER, body, sizeof(body));
    kdb_sm_init_fetch(&sm, NULL);
    uint8_t buf[4096];
    ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0 || kdb_framer_feed(&f, buf, (size_t)n) != KDB_OK) return out;
    kdb_frame_t fr;
    if (kdb_framer_next(&f, &fr) != KDB_OK) return out;
    kdb_msg_t m;
    if (kdb_sm_accept(&sm, &fr, &m) != KDB_OK) {
        printf("    the state machine says: %s\n", sm.reason);
        out.failed = true;
        return out;
    }
    if (m.type == KDB_T_LOOKUP_RESULT) {
        out.got = true;
        out.r = m.u.lookup_result;
    }
    return out;
}

/* Review 0.7 (batch review): a MANIFEST or CHANGES message is bounded by its entries and its size, wherever its entries come from.  The entries of the zones that
 * wait for the signer at a start (st_drain()) went into ONE CHANGES message (about 14,000 such zones passed KDB_MAX_BODY: kdb_enc_end() refused it, the loader ended and
 * was started again, the same way, every time), and a manifest page of 2048 long names (about 730 octets each) was one message over KDB_MAX_BODY (the pass ended without
 * a word, every time).  The output goes to a file: more than a socket pair holds while nobody reads it. */
static int bm_zones(sqlite3 *db, int n, const char *label, bool signer) {
    if (!raw_exec(db, "BEGIN")) return -1;
    sqlf(db, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < %d) "
             "INSERT INTO domains (id, name, type) SELECT i, %Q || 'n' || i || '.test', 'NATIVE' FROM n", n, label);
    raw_exec(db, "INSERT INTO records (domain_id, name, type, content, ttl) SELECT id, name, 'SOA', 'ns1.example.test. h.example.test. 2 3600 600 86400 300', 300 FROM domains");
    if (signer) {        /* every zone the signer's, and never signed by it (signed_serial NULL): every one waits */
        raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) SELECT id, 'X-KARIDNS-SIGNER', '1' FROM domains");
        raw_exec(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial) SELECT id, NULL, NULL FROM domains");
    }
    return raw_exec(db, "COMMIT") ? 0 : -1;
}

static void bm_run(const char *dbname, int n, const char *label, bool signer, sc_t *c, int *status) {
    char path[600], out[700];
    memset(c, 0, sizeof(*c));
    *status = -1;
    sqlite3 *db = make_db(dbname, path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) {
        free(ext);
        if (db) sqlite3_close(db);
        return;
    }
    raw_exec(db, ext);
    free(ext);
    CHECK(bm_zones(db, n, label, signer) == 0);
    sqlite3_close(db);
    snprintf(out, sizeof(out), "%s.out", path);
    int fd = open(out, O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    struct lio *io = calloc(1, sizeof(*io));
    uint8_t *fbuf = malloc(KDB_MAX_BODY);
    CHECK(io != NULL && fbuf != NULL);
    if (fd < 0 || !io || !fbuf) {
        free(io);
        free(fbuf);
        if (fd >= 0) close(fd);
        return;
    }
    io->fd = fd;
    io->cfg.signer_wait = true;
    io->cfg.store_proto = true;
    io->cfg.nviews = 1;
    io->cfg.views = calloc(1, sizeof(lview_t));
    io->cfg.views[0].index = 0;
    io->cfg.views[0].name = strdup("default");
    const int slot = vslot_get(io, "default");
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.drv = &db_driver_sqlite3;
    x.nthreads = 1;
    x.batch_id = 1;
    x.batch_kind = KDB_BATCH_STARTUP;
    x.vslot = (uint16_t)slot;
    x.store_proto = true;
    x.reconcile = true;                           /* (the first load of a loader: the zones that wait for the signer are said again, held) */
    kdb_enc_init(&x.enc);
    db_source_t src = { "sqlite3", path, NULL, NULL, 0, false };
    *status = store_view(&x, &src, &io->cfg.views[0]);
    if (*status == EXIT_OK && x.batch_open) {
        x.batch_open = false;
        CHECK(send_batch_end(&x) == 0);
    }
    CHECK_MSG(!x.io_error && !x.oom, "io_error %d oom %d", x.io_error, x.oom);
    kdb_framer_t fr;
    kdb_sm_t sm;
    kdb_framer_init(&fr, KDB_FROM_LOADER, fbuf, KDB_MAX_BODY);
    kdb_sm_init(&sm, NULL);
    sm.state = KDB_S_READY;
    sc_read_file(fd, &fr, &sm, c);
    close(fd);
    unlink(out);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    io_free_views(io);
    cfg_free(&io->cfg);
    free(io);
    free(fbuf);
}

static void test_store_big_messages(void) {
    printf("the store protocol of the loader: every MANIFEST / CHANGES message is bounded (ST_PAGE entries, ST_MSG_BYTES), the signer-wait entries of a start and a page of long names\n");
    signal(SIGPIPE, SIG_IGN);
    sc_t c;
    int st;
    /* 1) 16,000 zones that wait for the signer, short names: the pass is pages of ST_PAGE; the CHANGES of the held zones (16,000 entries, about 1.3 MB) is several messages,
     *    the last one with last = 1 and the cursor, the others with the cursor the drain started from */
    bm_run("bm_sigw.db", 16000, "w", true, &c, &st);
    CHECK_MSG(st == EXIT_OK, "signer-wait at a start: status %d", st);
    CHECK_MSG(!c.bad && c.mb == 1 && c.me == 1 && c.complete && c.entries == 16000, "the pass: bad %d mb %d me %d entries %llu", c.bad, c.mb, c.me,
              (unsigned long long)c.entries);
    CHECK_MSG(c.ch >= 8 && c.ups == 16000 && c.holds == 16000 && c.last, "the held zones: %d CHANGES, %llu upserts, %llu held, last %d", c.ch, (unsigned long long)c.ups,
              (unsigned long long)c.holds, c.last);
    CHECK_MSG(c.ch_cursors == c.mb_cursor && c.ch_cursor == c.mb_cursor, "the cursors: early %llu, last %llu, the pass's %llu", (unsigned long long)c.ch_cursors,
              (unsigned long long)c.ch_cursor, (unsigned long long)c.mb_cursor);
    /* 2) 2100 zones with names of about 730 octets (three labels of 60 octets written as \DDD escapes): a manifest page of 2048 of them is about 1.5 MB, and so are the
     *    held entries: both are split by their size */
    char label[1024];
    size_t k = 0;
    for (int l = 0; l < 3; l++) {
        for (int o = 1; o <= 60; o++) k += (size_t)snprintf(label + k, sizeof(label) - k, "\\%03d", o);
        label[k++] = '.';
    }
    label[k] = '\0';
    bm_run("bm_long.db", 2100, label, true, &c, &st);
    CHECK_MSG(st == EXIT_OK, "long names: status %d", st);
    CHECK_MSG(!c.bad && c.me == 1 && c.complete && c.entries == 2100 && c.mp >= 3 && c.max_page < 2048, "the pass: bad %d complete %d entries %llu in %d pages (at most %llu)",
              c.bad, c.complete, (unsigned long long)c.entries, c.mp, (unsigned long long)c.max_page);
    CHECK_MSG(c.ups == 2100 && c.holds == 2100 && c.ch >= 2 && c.last, "the held zones: %d CHANGES, %llu upserts, %llu held", c.ch, (unsigned long long)c.ups,
              (unsigned long long)c.holds);

    /* 3) a message the encoder refuses (a body over KDB_MAX_BODY, which the bounds above no longer let happen) is said (st_enc_refused()) and ends the load as a
     *    failed write: io_error, nothing written */
    {
        ctx_t x;
        memset(&x, 0, sizeof(x));
        kdb_enc_init(&x.enc);
        x.batch_open = true;                                       /* (send_simple_header() has nothing to send; no stream: x.io is NULL) */
        static uint8_t filler[65535];
        CHECK(st_man_open(&x) == 0);
        for (int i = 0; i < 17; i++) CHECK(kdb_enc_bytes(&x.enc, 4, filler, sizeof(filler)) == 0);       /* 17 * 65539 octets > 1 MiB */
        CHECK(st_man_flush(&x) == -1 && x.io_error && !x.st.msg_open);
        kdb_enc_reset(&x.enc);
        x.io_error = false;
        CHECK(st_ch_open(&x) == 0);
        for (int i = 0; i < 17; i++) CHECK(kdb_enc_bytes(&x.enc, 6, filler, sizeof(filler)) == 0);
        CHECK(st_ch_flush(&x, 7, false) == -1 && x.io_error && !x.st.msg_open && !x.st.sent_changes);
        kdb_enc_free(&x.enc);
    }
}

static void test_lookup(void) {
    printf("the lookup of a name (0.7): find_zones_in() of the driver, and the loader's answer (the longest zone the view serves)\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600];
    sqlite3 *db = make_db("lk.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    add_simple_zone(db, 1, 10, "example.test");
    add_simple_zone(db, 2, 20, "sub.example.test");
    add_simple_zone(db, 3, 30, "a.sub.example.test");
    add_simple_zone(db, 4, 40, "other.test");
    add_simple_zone(db, 5, 50, "UPPER.TEST");
    add_zone(db, 6, "sec.example.test", "SLAVE");
    add_zone(db, 7, "x.sec.example.test", "WEIRD");
    add_simple_zone(db, 8, 80, "y.sec.example.test");
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (3, 'other'), (2, 'beta'), (2, 'other')");

    /* the driver: one statement, the longest name first, each zone once; both spellings of a name; case does not matter (SQLite3); nothing for a name longer than a domain name */
    char err[400];
    int rc = 0;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL && rc == 0);
    if (!c) return;
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_zone_state && si.has_domain_views);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    {
        const char *names[] = { "www.a.sub.example.test.", "a.sub.example.test.", "sub.example.test.", "example.test.", "test." };
        zl_t l;
        memset(&l, 0, sizeof(l));
        CHECK(db_driver_sqlite3.find_zones_in(c, names, 5, zl_collect, &l) == 0);
        CHECK(l.n == 3 && l.id[0] == 3 && l.id[1] == 2 && l.id[2] == 1);
        CHECK(l.n > 0 && l.soa[0] && strstr(l.soa[0], "ns1.a.sub.example.test") != NULL);         /* (the rows are those of find_zone(): the SOA is there) */
        zl_free(&l);
        memset(&l, 0, sizeof(l));
        const char *undotted[] = { "UPPER.test", "nothing.test." };
        CHECK(db_driver_sqlite3.find_zones_in(c, undotted, 2, zl_collect, &l) == 0 && l.n == 1 && l.id[0] == 5);
        zl_free(&l);
        memset(&l, 0, sizeof(l));
        char longname[1300];
        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        const char *odd[] = { longname, "." , "", "none.test." };
        CHECK(db_driver_sqlite3.find_zones_in(c, odd, 4, zl_collect, &l) == 0 && l.n == 0);        /* (a name that is too long, the root and the empty name match no zone) */
        zl_free(&l);
        memset(&l, 0, sizeof(l));
        CHECK(db_driver_sqlite3.find_zones_in(c, names, 5, stop_zone, &l) == DB_STOPPED);          /* (the callback stops it) */
        CHECK(db_driver_sqlite3.find_zones_in(c, names, 0, zl_collect, &l) == -1);
        CHECK(db_driver_sqlite3.find_zones_in(c, names, DB_LOOKUP_MAX + 1, zl_collect, &l) == -1);
    }
    db_driver_sqlite3.end_snapshot(c);
    db_driver_sqlite3.close(c);

    /* the loader: the fetch worker's context, the answers on a socket pair */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    CHECK(io != NULL);
    if (!io) return;
    io->fd = sv[0];
    pthread_mutex_init(&io->wlock, NULL);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    x.fetch_lookup = true;
    x.drv = &db_driver_sqlite3;
    x.view = 1;
    x.map_view = "beta";
    kdb_enc_init(&x.enc);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL && rc == 0);
    if (!c) return;
    x.conn = c;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);

#define LK(name) (ctx_view_reset(&x), x.fetch_req++, x.n_zones = 0, lookup_run(&x, &si, (name)))      /* (fetch_one() resets the zone list after every request) */
    x.fetch_req = 100;
    /* a.sub.example.test is mapped to another view only: the answer is sub.example.test, whose rows name this view */
    CHECK(LK("www.a.sub.example.test.") == 0);
    lkr_t r = lk_get(sv[1]);
    CHECK(r.got && !r.failed && r.r.found && r.r.request_id == 101 && r.r.view == 1 && r.r.source_id == 2 && strcmp(r.r.name, "sub.example.test.") == 0 && r.r.kind == KDB_ZK_PRIMARY);
    {
        st_look_t l;
        CHECK(st_lookup(&x, 2, &l) == 0 && l.found);
        CHECK(r.r.stamped == l.has_state && r.r.stamp_gen == l.gen && r.r.stamp_time == l.at);   /* (the stamp of the manifest row) */
        CHECK(!r.r.has_serial || !r.r.stamped);
    }
    /* the zone itself, and a name below the closest zone's own subdomains of another zone */
    CHECK(LK("sub.example.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && r.r.found && r.r.source_id == 2);
    CHECK(LK("mail.example.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && r.r.found && r.r.source_id == 1 && strcmp(r.r.name, "example.test.") == 0);        /* (no mapping row: this view's) */
    /* a zone stored with capitals is found (SQLite3 compares without regard to case) */
    CHECK(LK("www.upper.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && r.r.found && r.r.source_id == 5 && strcasecmp(r.r.name, "upper.test.") == 0);              /* (the canonical name keeps the case: names are compared without regard to it) */
    /* the closest zone is a secondary: no answer (the Backend serves those from its heap, after the pass); a zone above is not offered in its place */
    CHECK(LK("www.sec.example.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && !r.r.found);
    /* a zone of a type the pass does not offer is skipped: the zone above it answers */
    CHECK(LK("www.x.sec.example.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && !r.r.found);                                                                      /* (y.sec... is not above it; sec.example.test is a secondary: nothing) */
    CHECK(LK("www.y.sec.example.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && r.r.found && r.r.source_id == 8);
    /* no zone has the name, the root is not looked for */
    CHECK(LK("www.nothing.invalid.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && !r.r.found);
    CHECK(LK(".") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && !r.r.found);
    /* a zone that is not mapped to the view and has no zone above it (a new snapshot: the mapping row is new) */
    db_driver_sqlite3.end_snapshot(c);
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (4, 'other')");
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    CHECK(LK("www.other.test.") == 0);
    r = lk_get(sv[1]);
    CHECK(r.got && !r.r.found);
    /* a source without the zone state (a plain schema: no stamp, the serial instead) */
    {
        db_schema_info_t plain = si;
        plain.has_zone_state = false;
        x.fetch_req = 200;
        ctx_view_reset(&x);
        x.n_zones = 0;
        CHECK(lookup_run(&x, &plain, "www.mail.example.test.") == 0);
        r = lk_get(sv[1]);
        CHECK(r.got && r.r.found && r.r.source_id == 1 && !r.r.stamped && r.r.has_serial && r.r.serial == 7);
    }
    db_driver_sqlite3.end_snapshot(c);
    ctx_view_reset(&x);
    db_driver_sqlite3.close(c);
    x.conn = NULL;
    close(sv[0]);
    close(sv[1]);
    kdb_enc_free(&x.enc);
    pthread_mutex_destroy(&io->wlock);
    free(io);
    sqlite3_close(db);
#undef LK
}

/* ------------------------------------------------------------------ 0.7 (loader reads): scan_*_in of SQLite3, the kept statements, and the fetch batches */
extern unsigned long sq_reprepares(db_conn_t *c);

typedef struct { char *s; size_t n, cap; } sigbuf_t;

static void sig_add(sigbuf_t *g, const char *fmt, ...) {
    char t[2048];
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(t, sizeof(t), fmt, ap);
    va_end(ap);
    if (k < 0) return;
    if (g->n + (size_t)k + 1 > g->cap) {
        g->cap = (g->n + (size_t)k + 1) * 2;
        g->s = realloc(g->s, g->cap);
    }
    memcpy(g->s + g->n, t, (size_t)k + 1);
    g->n += (size_t)k;
}

static int mp_count(void *ud, const db_manifest_row_t *r) { (void)ud; (void)r; return 0; }
static int dv_null(void *ud, int64_t did, const char *vn) { (void)ud; (void)did; (void)vn; return 0; }
static const char *nz(const char *s) { return s ? s : "-"; }
static int sg_rec(void *ud, int64_t did, const db_record_row_t *r) {
    sig_add(ud, "R%lld/%lld/%s/%s/%s/%lld/%lld/%d;", (long long)did, (long long)r->id, nz(r->name), nz(r->type), nz(r->content), (long long)r->ttl, (long long)r->prio, r->disabled);
    return 0;
}
static int sg_meta(void *ud, const db_meta_row_t *m) {
    sig_add(ud, "M%lld/%s/%s;", (long long)m->domain_id, nz(m->kind), nz(m->content));
    return 0;
}
typedef struct { sigbuf_t tags, td, defs; } sgx_t;
static int sg_tag(void *ud, int64_t did, const db_tag_row_t *r) {
    sig_add(&((sgx_t *)ud)->tags, "T%lld/%lld/%s/%s;", (long long)did, (long long)r->record_id, nz(r->location_tag), nz(r->ecs_tag));
    return 0;
}
static int sg_td(void *ud, int64_t did, const db_tinydns_row_t *r) {
    sig_add(&((sgx_t *)ud)->td, "D%lld/%lld/%lld/%s/%d;", (long long)did, (long long)r->record_id, (long long)r->ttd, nz(r->loc), r->countdown);
    return 0;
}
static int sg_def(void *ud, int64_t did, const db_tagdef_row_t *r) {
    sig_add(&((sgx_t *)ud)->defs, "G%lld/%s/%s/%s;", (long long)did, nz(r->kind), nz(r->tag), nz(r->cidr));
    return 0;
}

/* the rows of the zones ids[0..n) in one call and zone by zone (ascending ids): the same text */
static bool in_same(db_conn_t *c, const int64_t *ids, size_t n) {
    const db_driver_t *D = &db_driver_sqlite3;
    sigbuf_t ra = { 0 }, rb = { 0 }, ma = { 0 }, mb = { 0 };
    sgx_t xa, xb;
    memset(&xa, 0, sizeof(xa));
    memset(&xb, 0, sizeof(xb));
    db_ext_sink_t sa = { sg_tag, sg_td, sg_def, &xa }, sb = { sg_tag, sg_td, sg_def, &xb };
    int rc = D->scan_records_in(c, ids, n, sg_rec, &ra);
    rc |= D->scan_metadata_in(c, ids, n, sg_meta, &ma);
    rc |= D->scan_ext_in(c, ids, n, &sa);
    for (size_t i = 0; i < n; i++) {
        rc |= D->scan_records(c, &ids[i], sg_rec, &rb);
        rc |= D->scan_metadata(c, &ids[i], sg_meta, &mb);
        rc |= D->scan_ext(c, &ids[i], &sb);
    }
    bool ok = rc == 0 && ra.n == rb.n && ma.n == mb.n && xa.tags.n == xb.tags.n && xa.td.n == xb.td.n && xa.defs.n == xb.defs.n;
    ok = ok && (ra.n == 0 || strcmp(ra.s, rb.s) == 0) && (ma.n == 0 || strcmp(ma.s, mb.s) == 0) && (xa.tags.n == 0 || strcmp(xa.tags.s, xb.tags.s) == 0) &&
         (xa.td.n == 0 || strcmp(xa.td.s, xb.td.s) == 0) && (xa.defs.n == 0 || strcmp(xa.defs.s, xb.defs.s) == 0);
    if (!ok) printf("    n=%zu rc=%d: records %zu/%zu, metadata %zu/%zu, tags %zu/%zu, tinydns %zu/%zu, defs %zu/%zu bytes\n", n, rc, ra.n, rb.n, ma.n, mb.n, xa.tags.n, xb.tags.n,
                    xa.td.n, xb.td.n, xa.defs.n, xb.defs.n);
    free(ra.s); free(rb.s); free(ma.s); free(mb.s);
    free(xa.tags.s); free(xb.tags.s); free(xa.td.s); free(xb.td.s); free(xa.defs.s); free(xb.defs.s);
    return ok;
}

/* zones_with_keys_in (0.7): the keys of ids[0..n) are the keys of the whole table, those ids only, in ascending order, whatever the order or the
 * repeats of ids; an id without keys, or not in the database, gives nothing */
typedef struct { int64_t v[DB_IN_MAX + 8]; size_t n; } keyset_t;
static int keyset_add(void *ud, int64_t id) { keyset_t *k = ud; if (k->n < sizeof(k->v) / sizeof(k->v[0])) k->v[k->n++] = id; return 0; }
static int stop_key(void *ud, int64_t id) { (void)id; ++*(size_t *)ud; return 1; }
static bool keys_in_same(db_conn_t *c, const int64_t *ids, size_t n) {
    const db_driver_t *D = &db_driver_sqlite3;
    keyset_t all = { .n = 0 }, in = { .n = 0 }, want = { .n = 0 };
    int rc = D->zones_with_keys(c, keyset_add, &all);
    rc |= D->zones_with_keys_in(c, ids, n, keyset_add, &in);
    for (size_t i = 0; i < all.n; i++)
        for (size_t j = 0; j < n; j++)
            if (all.v[i] == ids[j]) {
                want.v[want.n++] = all.v[i];
                break;
            }
    bool ok = rc == 0 && in.n == want.n && memcmp(in.v, want.v, want.n * sizeof(int64_t)) == 0;
    if (!ok) printf("    n=%zu rc=%d: %zu keys at once, %zu expected\n", n, rc, in.n, want.n);
    return ok;
}

/* 0.7 signer-wait: the generation rule of signer_waiting() and signer_state_in() (karidns_signer_state.signed_generation).  The signature is made as karidns-zone import
 * --signer makes it (dns_zone_import.c zi_apply_signer(): BEGIN IMMEDIATE, the writes, the generation read in the transaction, COMMIT) and the signer records it
 * (signer/lib/db_sqlite.js recordSuccess(): signed_at its clock plus one second, the generation).  Zones: 1 signed at the generation it has, with signed_at 0 (the time
 * rule takes every change for newer): does not wait.  2 a writer's transaction begins before the signature and writes and commits after it, the SOA serial unchanged:
 * its changed_at (the time of its statement) is not after signed_at, so the time rule missed it; by the generation it waits.  3 no signed_generation (a row written
 * before 0.7): it waits (signed once again).  Then the same database without the column (db/karidns_ext_signed_generation.sqlite3.sql not applied): an error. */
typedef struct { int64_t id[8]; unsigned f[8]; size_t n; } sgst_t;
static int sgst_add(void *ud, int64_t id, bool has_state, bool waiting) {
    sgst_t *s = ud;
    if (s->n < 8) { s->id[s->n] = id; s->f[s->n++] = (has_state ? 1u : 0u) | (waiting ? 2u : 0u); }
    return 0;
}
static int64_t sq_i64(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    int64_t v = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}
static void test_signer_generation(void) {
    printf("signer-wait (0.7): the generation the signature left (karidns_signer_state.signed_generation), a writer that begins before the signature and commits after it\n");
    const db_driver_t *D = &db_driver_sqlite3;
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("sgen.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) {
        free(ext);
        if (db) sqlite3_close(db);
        return;
    }
    raw_exec(db, ext);
    free(ext);
    for (int i = 1; i <= 3; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "g%d.test", i);
        add_simple_zone(db, i, i * 10, nm);
        sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (%d, 'X-KARIDNS-SIGNER', '1')", i);
    }
    sqlf(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT 1, 0, 7, generation FROM karidns_zone_state WHERE domain_id = 1");
    sqlf(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial) VALUES (3, CAST(strftime('%%s', 'now') AS INTEGER) + 1, 7)");
    /* R3 sandbox-drivers#1: zone 4 is signed at the generation it has, with its SOA serial (7), and has a second SOA row of another serial (99) whose `disabled` is NULL.  A NULL
     * `disabled` is a disabled row (the loader and the joins read it so: `disabled = 0` does not match it), so the row is not the zone's SOA and the zone does not wait; the rule
     * had `NOT coalesce(r.disabled, 0)`, which took the row for an enabled SOA of another serial, and the zone waited for the signer for good (a signature leaves the row alone) */
    add_simple_zone(db, 4, 40, "g4.test");
    sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (4, 'X-KARIDNS-SIGNER', '1')");
    raw_exec(db, "INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername)"
                 " VALUES (49, 4, 'g4.test', 'SOA', 'ns1.g4.test hostmaster.g4.test 99 7200 3600 1209600 300', 3600, 0, NULL, NULL)");
    sqlf(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT 4, 0, 7, generation FROM karidns_zone_state WHERE domain_id = 4");   /* (after the extra row: a write grows the generation) */
    sqlite3 *w = raw_open(path, SQLITE_OPEN_READWRITE);
    CHECK(w != NULL);
    if (w) {
        sqlite3_busy_timeout(w, 5000);
        CHECK(raw_exec(w, "BEGIN"));                                     /* the writer's transaction begins (no statement yet: no lock) */
        CHECK(raw_exec(db, "BEGIN IMMEDIATE"));                          /* the signature */
        CHECK(raw_exec(db, "UPDATE records SET content = 'ns1.g2.test hostmaster.g2.test 8 7200 3600 1209600 300' WHERE domain_id = 2 AND type = 'SOA'"));
        const int64_t g = sq_i64(db, "SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = 2), 0)");      /* (the statement of sq_w_zone_generation()) */
        CHECK(raw_exec(db, "COMMIT"));
        sqlf(db, "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) VALUES (2, CAST(strftime('%%s', 'now') AS INTEGER) + 1, 8, %lld)", (long long)g);
        CHECK(raw_exec(w, "UPDATE records SET content = '192.0.2.99' WHERE domain_id = 2 AND type = 'A'"));
        CHECK(raw_exec(w, "COMMIT"));
        sqlite3_close(w);
        CHECK_MSG(sq_i64(db, "SELECT (SELECT max(c.changed_at) FROM karidns_changes c WHERE c.domain_id = s.domain_id) <= s.signed_at FROM karidns_signer_state s WHERE s.domain_id = 2") == 1,
                  "the edit is not after signed_at by the times: the case of the defect");
        CHECK(sq_i64(db, "SELECT generation FROM karidns_zone_state WHERE domain_id = 2") > g);
    }
    sqlite3_close(db);
    for (int pass = 0; pass < 2; pass++) {                               /* 0: with the column; 1: without it (an error that names the file) */
        if (pass == 1) {
            sqlite3 *a = raw_open(path, SQLITE_OPEN_READWRITE);
            CHECK(a != NULL && raw_exec(a, "ALTER TABLE karidns_signer_state DROP COLUMN signed_generation"));
            if (a) sqlite3_close(a);
        }
        db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
        CHECK(c != NULL && D->check_schema(c, NULL) == 0);
        if (!c) return;
        keyset_t ks = { .n = 0 };
        const int64_t q[4] = { 1, 2, 3, 4 };
        sgst_t ss = { .n = 0 };
        CHECK(D->begin_snapshot(c) == 0);
        if (pass == 0) {
            CHECK(D->signer_waiting(c, keyset_add, &ks) == 0);
            CHECK(D->signer_state_in(c, q, 4, sgst_add, &ss) == 0 && ss.n == 4);
            CHECK_MSG(ks.n == 2 && ks.v[0] == 2 && ks.v[1] == 3, "with the generation: %zu zones wait (2 and 3 must, 1 and 4 not)", ks.n);
            CHECK(ss.f[0] == 1 && ss.f[1] == 3 && ss.f[2] == 3 && ss.f[3] == 1);
        } else {
            CHECK(D->signer_waiting(c, keyset_add, &ks) == -1 && ks.n == 0);
            CHECK_MSG(strstr(D->errmsg(c), "signer_waiting: karidns_signer_state has no column signed_generation") &&
                      strstr(D->errmsg(c), "apply db/karidns_ext_signed_generation.sqlite3.sql once"), "%s", D->errmsg(c));
            CHECK(D->signer_state_in(c, q, 4, sgst_add, &ss) == -1 && ss.n == 0);
        }
        D->end_snapshot(c);
        D->close(c);
    }
}

static void test_scan_in(void) {
    printf("scan_records_in / scan_metadata_in / scan_ext_in (0.7): the rows of several zones are the rows of the zone-by-zone calls; the kept statements are not parsed again\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("scanin.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    for (int i = 1; i <= 140; i++) {
        char nm[40];
        snprintf(nm, sizeof(nm), "z%d.test", i);
        add_simple_zone(db, i, 1000 + 10 * i, nm);                          /* records 1000+10i .. +2 */
        if (i % 7 == 0) sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (%d, 'X-A', '1'), (%d, 'X-B', 'two')", i, i);
        if (i % 5 == 0) sqlf(db, "INSERT INTO karidns_record_tags (record_id, location_tag, ecs_tag) VALUES (%d, 'lan', NULL)", 1000 + 10 * i + 2);
        if (i % 11 == 0) sqlf(db, "INSERT INTO karidns_record_tinydns (record_id, ttd, loc, countdown) VALUES (%d, 99, 'l1', 1)", 1000 + 10 * i + 2);
        if (i % 13 == 0)
            sqlf(db, "INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (%d, 'location', 'a', '192.0.2.0/24'), (%d, 'location', 'a', '198.51.100.0/24')", i, i);
    }
    add_zone(db, 141, "empty.test", "NATIVE");                              /* a zone without a row anywhere */
    for (int i = 3; i <= 140; i += 3) sqlf(db, "INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (%d, 257, 1, 'x'), (%d, 256, 1, 'y')", i, i);   /* every third zone is signed */
    raw_exec(db, "ANALYZE");                                                /* (the planner has statistics, as in a database that has been used) */
    sqlite3_close(db);
    int rc = 0;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL && rc == 0);
    if (!c) return;
    const db_driver_t *D = &db_driver_sqlite3;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && si.has_ext);
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->scan_records_in != NULL && D->scan_metadata_in != NULL && D->scan_ext_in != NULL);
    static const size_t sizes[] = { 1, 2, 3, 4, 5, 8, 9, 16, 17, 33, 64, 65, 127, 128 };       /* the size classes of the kept statements and their edges */
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        int64_t ids[DB_IN_MAX];
        for (size_t i = 0; i < sizes[k]; i++) ids[i] = (int64_t)i + 1;
        CHECK_MSG(in_same(c, ids, sizes[k]), "the first %zu zones", sizes[k]);
    }
    {   /* a zone with no rows (141), a zone that is not there (142, 200), and scattered ids; the order of the ids does not matter for the rows, which are ordered by id */
        int64_t a[] = { 7, 141, 142 }, b[] = { 141 }, c3[] = { 5, 10, 11, 13, 143, 200 }, d[] = { 142 };
        CHECK(in_same(c, a, 3));
        CHECK(in_same(c, b, 1));
        CHECK(in_same(c, c3, 6));
        CHECK(in_same(c, d, 1));
        sigbuf_t s = { 0 };
        CHECK(D->scan_records_in(c, d, 1, sg_rec, &s) == 0 && s.n == 0);
        CHECK(D->scan_records_in(c, b, 1, sg_rec, &s) == 0 && s.n == 0);
        free(s.s);
    }
    {   /* a stopped scan leaves the statement usable; more or fewer zones than allowed is an error that says so */
        int64_t ids[DB_IN_MAX + 1];
        for (size_t i = 0; i < DB_IN_MAX + 1; i++) ids[i] = (int64_t)i + 1;
        size_t cnt = 0;
        CHECK(D->scan_records_in(c, ids, 3, stop_rec, &cnt) == DB_STOPPED && cnt == 1);
        CHECK(in_same(c, ids, 3));
        CHECK(D->scan_records_in(c, ids, 0, rec_collect, NULL) == -1 && strstr(D->errmsg(c), "scan_*_in") != NULL);
        CHECK(D->scan_records_in(c, ids, DB_IN_MAX + 1, rec_collect, NULL) == -1);
        CHECK(D->scan_metadata_in(c, ids, 0, sg_meta, NULL) == -1 && D->scan_metadata_in(c, ids, DB_IN_MAX + 1, sg_meta, NULL) == -1);
        sgx_t xs;
        memset(&xs, 0, sizeof(xs));
        db_ext_sink_t sk = { sg_tag, sg_td, sg_def, &xs };
        CHECK(D->scan_ext_in(c, ids, 0, &sk) == -1 && D->scan_ext_in(c, ids, DB_IN_MAX + 1, &sk) == -1);
    }
    /* no statement is parsed again for what has been used: the second round of every size is free */
    {
        int64_t ids[DB_IN_MAX];
        for (size_t i = 0; i < DB_IN_MAX; i++) ids[i] = (int64_t)i + 1;
        unsigned long p0 = g_sq_prepares;
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) CHECK(in_same(c, ids, sizes[k]));
        CHECK(g_sq_prepares == p0);
    }
    {   /* zones_with_keys_in: the same keys as the full scan for these zones, every size class, scattered ids, ids without keys, ids that are not there */
        CHECK(D->zones_with_keys_in != NULL);
        int64_t ids[DB_IN_MAX];
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            for (size_t i = 0; i < sizes[k]; i++) ids[i] = (int64_t)i + 1;
            CHECK_MSG(keys_in_same(c, ids, sizes[k]), "keys of the first %zu zones", sizes[k]);
        }
        int64_t a[] = { 3 }, b[] = { 1, 2 }, d[] = { 142 }, e[] = { 141, 142, 9999, 6 }, f[] = { 140, 3, 99, 3, 4 }, g[] = { 9223372036854775807LL, -5, 0, 12 };
        CHECK(keys_in_same(c, a, 1) && keys_in_same(c, b, 2) && keys_in_same(c, d, 1) && keys_in_same(c, e, 4) && keys_in_same(c, f, 5) && keys_in_same(c, g, 4));
        keyset_t ks = { .n = 0 };
        CHECK(D->zones_with_keys_in(c, d, 1, keyset_add, &ks) == 0 && ks.n == 0);          /* not in the database: no key */
        CHECK(D->zones_with_keys_in(c, b, 2, keyset_add, &ks) == 0 && ks.n == 0);          /* in the database, no key */
        CHECK(D->zones_with_keys_in(c, e, 4, keyset_add, &ks) == 0 && ks.n == 1 && ks.v[0] == 6);
        CHECK(D->zones_with_keys_in(c, f, 5, keyset_add, &ks) == 0 && ks.n == 3 && ks.v[1] == 3 && ks.v[2] == 99);          /* (the repeated 3 is one key; 4 has none) */
        for (size_t i = 0; i < DB_IN_MAX; i++) ids[i] = (int64_t)i + 1;
        size_t cnt = 0;
        CHECK(D->zones_with_keys_in(c, ids, 10, stop_key, &cnt) == DB_STOPPED && cnt == 1);          /* a stopped read leaves the statement usable */
        CHECK(keys_in_same(c, ids, 10));
        CHECK(D->zones_with_keys_in(c, ids, 0, keyset_add, &ks) == -1 && strstr(D->errmsg(c), "scan_*_in") != NULL);
        CHECK(D->zones_with_keys_in(c, ids, DB_IN_MAX + 1, keyset_add, &ks) == -1);
        unsigned long p0 = g_sq_prepares;          /* the kept statements: nothing is parsed again */
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) CHECK(keys_in_same(c, ids, sizes[k]));
        CHECK(g_sq_prepares == p0);
    }
    CHECK(D->end_snapshot(c) == 0);
    /* a fetch-like round on a kept connection, many times, on a database with statistics: no statement expires, so none is parsed again (clear_bindings after a reset did that) */
    {
        const char *names[] = { "www.z5.test.", "z5.test.", "test." };
        int64_t one = 5;
        unsigned long p0 = 0;
        unsigned long r0 = 0;          /* (SQLite parses a statement of `domain_id = ?1` again when it is bound to 1 or 2 after another value, whatever the planner sees in it: the calls above did that, so the rounds use other ids and count from here) */
        for (int round = 0; round < 40; round++) {
            CHECK(D->begin_snapshot(c) == 0);
            zl_t l;
            memset(&l, 0, sizeof(l));
            char nm[32];
            snprintf(nm, sizeof(nm), "z%d.test.", round % 20 + 20);
            CHECK(D->find_zone(c, nm, zl_collect, &l) == 0 && l.n == 1);
            zl_free(&l);
            CHECK(D->find_zones_in(c, names, 3, zl_collect, &l) == 0 && l.n == 1);
            zl_free(&l);
            one = round % 20 + 20;
            CHECK(D->scan_domain_views(c, &one, dv_null, NULL) == 0);
            sigbuf_t s = { 0 };
            sgx_t xs;
            memset(&xs, 0, sizeof(xs));
            db_ext_sink_t sk = { sg_tag, sg_td, sg_def, &xs };
            CHECK(D->scan_metadata(c, &one, sg_meta, &s) == 0 && D->scan_records(c, &one, sg_rec, &s) == 0 && D->scan_ext(c, &one, &sk) == 0);
            CHECK(D->scan_records_in(c, (int64_t[]){ 3, 5, 7 }, 3, sg_rec, &s) == 0);
            CHECK(D->zones_with_keys(c, collect_key, &(keys_t){ 0 }) == 0);
            uint64_t cnt = 0;
            CHECK(D->count_domains(c, NULL, &cnt) == 0 && cnt == 141);
            int64_t last = 0;
            unsigned nr = 0;
            CHECK(D->manifest_page(c, 0, 10, mp_count, NULL, &last, &nr) == 0 && nr == 10);
            free(s.s);
            free(xs.tags.s);
            free(xs.td.s);
            free(xs.defs.s);
            CHECK(D->end_snapshot(c) == 0);
            if (round == 0) p0 = g_sq_prepares;
            if (round == 2) r0 = sq_reprepares(c);                  /* (the first rounds may parse a statement again once, as a new statement settles) */
        }
        CHECK_MSG(g_sq_prepares == p0, "statements parsed in the later rounds: %lu", g_sq_prepares - p0);
        CHECK_MSG(sq_reprepares(c) == r0, "statements that expired and were parsed again: %lu", sq_reprepares(c) - r0);
    }
    D->close(c);

    /* a database without the extension tables: scan_ext_in says so, the other two work */
    sqlite3 *pdb = make_db("scanin_plain.db", path, sizeof(path));
    add_simple_zone(pdb, 1, 10, "a.test");
    sqlite3_close(pdb);
    c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL);
    if (!c) return;
    CHECK(D->check_schema(c, &si) == 0 && !si.has_ext);
    {
        int64_t one = 1;
        sgx_t xs;
        memset(&xs, 0, sizeof(xs));
        db_ext_sink_t sk = { sg_tag, sg_td, sg_def, &xs };
        sigbuf_t s = { 0 };
        CHECK(D->scan_ext_in(c, &one, 1, &sk) == DB_ERR_UNAVAILABLE);
        CHECK(D->scan_records_in(c, &one, 1, sg_rec, &s) == 0 && s.n > 0);
        free(s.s);
    }
    D->close(c);
}

static void test_find_zones_classes(void) {
    printf("find_zones_in() with kept statements (0.7): every number of names, parsed once for its size class\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("zlk.db", path, sizeof(path));
    if (!db) return;
    add_simple_zone(db, 5, 50, "z5.test");
    add_simple_zone(db, 6, 60, "sub.z5.test");
    sqlite3_close(db);
    int rc = 0;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL);
    if (!c) return;
    const db_driver_t *D = &db_driver_sqlite3;
    CHECK(D->begin_snapshot(c) == 0);
    static const size_t counts[] = { 1, 2, 3, 4, 5, 8, 9, 16, 17, 32, 33, 64, 65, 127, 128 };
    char store[DB_LOOKUP_MAX][40];
    const char *names[DB_LOOKUP_MAX];
    for (int round = 0; round < 2; round++) {
        unsigned long p0 = g_sq_prepares;
        for (size_t k = 0; k < sizeof(counts) / sizeof(counts[0]); k++) {
            size_t n = counts[k];
            for (size_t i = 0; i < n; i++) {
                snprintf(store[i], sizeof(store[i]), "none%zu.invalid.", i);
                names[i] = store[i];
            }
            snprintf(store[n - 1], sizeof(store[n - 1]), "z5.test.");           /* the last name is the zone; with n > 1 another is below it */
            if (n > 1) snprintf(store[0], sizeof(store[0]), "sub.z5.test");
            zl_t l;
            memset(&l, 0, sizeof(l));
            CHECK_MSG(D->find_zones_in(c, names, n, zl_collect, &l) == 0, "n=%zu", n);
            CHECK_MSG(n > 1 ? l.n == 2 && l.id[0] == 6 && l.id[1] == 5 : l.n == 1 && l.id[0] == 5, "n=%zu gave %zu zones", n, l.n);
            zl_free(&l);
        }
        if (round == 1) CHECK_MSG(g_sq_prepares == p0, "round 2 parsed %lu statements", g_sq_prepares - p0);
    }
    D->end_snapshot(c);
    D->close(c);
}

/* ---- the fetch batch (fetch_batch(), fetch_take()) */
typedef struct { char ev[2048]; int begin[1000], failed[1000], looked[1000], found[1000], noprof[1000], presigned[1000], unread[1000]; char why[1000][120]; } fbev_t;

static void fb_events(int fd, fbev_t *e) {
    static uint8_t body[KDB_MAX_BODY];
    kdb_framer_t f;
    kdb_sm_t sm;
    memset(e, 0, sizeof(*e));
    kdb_framer_init(&f, KDB_FROM_LOADER, body, sizeof(body));
    kdb_sm_init_fetch(&sm, NULL);
    uint8_t buf[65536];
    char prof[256] = "";                  /* the PROFILE that came since the last answer ended: a zone that names a profile has it right in front (review 0.7, the fetch stream) */
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) break;
        if (kdb_framer_feed(&f, buf, (size_t)n) != KDB_OK) {
            strcat(e->ev, "!feed ");
            return;
        }
        kdb_frame_t fr;
        while (kdb_framer_next(&f, &fr) == KDB_OK) {
            kdb_msg_t m;
            if (kdb_sm_accept(&sm, &fr, &m) != KDB_OK) {
                printf("    the state machine says: %s\n", sm.reason);
                strcat(e->ev, "!sm ");
                return;
            }
            char t[48];
            switch (m.type) {
            case KDB_T_PROFILE:
                snprintf(prof, sizeof(prof), "%.*s", (int)m.u.profile.name.len, (const char *)m.u.profile.name.p);
                break;
            case KDB_T_ZONE_BEGIN:
                if (m.u.zone_begin.request_id < 1000) {
                    e->begin[m.u.zone_begin.request_id]++;
                    if (m.u.zone_begin.profile.len && (strlen(prof) != m.u.zone_begin.profile.len || memcmp(prof, m.u.zone_begin.profile.p, m.u.zone_begin.profile.len) != 0))
                        e->noprof[m.u.zone_begin.request_id]++;
                    if (m.u.zone_begin.flags & KDB_ZF_PRESIGNED) e->presigned[m.u.zone_begin.request_id]++;
                }
                prof[0] = '\0';
                snprintf(t, sizeof(t), "B%llu ", (unsigned long long)m.u.zone_begin.request_id);
                strcat(e->ev, t);
                break;
            case KDB_T_ZONE_FAILED:
                if (m.u.zone_failed.request_id < 1000) {
                    e->failed[m.u.zone_failed.request_id]++;
                    if (m.u.zone_failed.not_read) e->unread[m.u.zone_failed.request_id]++;      /* (no verdict on the zone) */
                    snprintf(e->why[m.u.zone_failed.request_id], sizeof(e->why[0]), "%.*s", (int)m.u.zone_failed.reason.len, (const char *)m.u.zone_failed.reason.p);
                }
                snprintf(t, sizeof(t), "F%llu ", (unsigned long long)m.u.zone_failed.request_id);
                strcat(e->ev, t);
                prof[0] = '\0';
                break;
            case KDB_T_LOOKUP_RESULT:
                if (m.u.lookup_result.request_id < 1000) {
                    e->looked[m.u.lookup_result.request_id]++;
                    e->found[m.u.lookup_result.request_id] += m.u.lookup_result.found ? 1 : 0;
                }
                snprintf(t, sizeof(t), "L%llu%s ", (unsigned long long)m.u.lookup_result.request_id, m.u.lookup_result.found ? "+" : "-");
                strcat(e->ev, t);
                break;
            default: break;
            }
        }
    }
}

static void fb_req(struct fbatch *fb, uint64_t id, uint8_t mode, const char *zone, int64_t source_id) {
    freq_t *q = &fb->rq[fb->n++];
    memset(q, 0, sizeof(*q));
    q->id = id;
    q->view = 1;
    q->prio = KDB_FETCH_PRIO_BACKGROUND;
    q->mode = mode;
    q->source_id = source_id;
    snprintf(q->zone, sizeof(q->zone), "%s", zone);
}

/* each request has exactly one answer of the kind, and no other */
#define FB_ONE_OF(e, id) ((e).begin[id] + (e).failed[id] + (e).looked[id] >= 1)

static void test_fetch_batch(void) {
    printf("fetch batches (0.7): several requests read in one snapshot, every request answered once with its own id\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600];
    sqlite3 *db = make_db("fbatch.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    add_simple_zone(db, 1, 10, "a.test");
    add_simple_zone(db, 2, 20, "b.test");
    add_simple_zone(db, 3, 30, "c.test");
    add_zone(db, 4, "nosoa.test", "NATIVE");                               /* its NS only: the zone cannot be converted, ZONE_FAILED */
    add_rec(db, 40, 4, "nosoa.test", "NS", "ns1.nosoa.test", 3600, -1, 0, NULL);
    add_zone(db, 5, "empty.test", "NATIVE");                               /* no rows at all */
    add_simple_zone(db, 6, 60, "UPPER.test");                              /* a name with capitals */
    add_simple_zone(db, 7, 70, "sub.a.test");
    /* review 0.7: every zone of a batch has its profile right in front of it on the fetch stream (the Backend keeps the latest text of a name, and other workers write
     * between the zones of a batch); before, only the first zone of a batch that used the profile had it */
    raw_exec(db, "INSERT INTO karidns_profiles (name, settings) VALUES ('p', 'allow-transfer { 192.0.2.1; };');"
                 "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'X-KARIDNS-PROFILE', 'p'), (3, 'X-KARIDNS-PROFILE', 'p'), (6, 'X-KARIDNS-PROFILE', 'p'), "
                 "(7, 'X-KARIDNS-PROFILE', 'p')");
    /* review 0.7: PRESIGNED, the summary as the body: the first row counts ('0' then '1': not presigned), blanks around the value do not ('1 ': presigned) */
    add_simple_zone(db, 8, 80, "ps1.test");
    add_simple_zone(db, 9, 90, "ps2.test");
    raw_exec(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (8, 'PRESIGNED', '0'), (8, 'PRESIGNED', '1'), (9, 'presigned', '1 ')");
    /* (round 3, loader#2) the summary refuses what the body refuses: cryptokeys without PRESIGNED, a metadata the conversion refuses (ENABLE-LUA-RECORDS=1), a profile that is not defined;
     * cryptokeys with PRESIGNED=1 are a zone */
    add_simple_zone(db, 10, 100, "rk.test");
    add_simple_zone(db, 11, 110, "rl.test");
    add_simple_zone(db, 12, 120, "rp.test");
    add_simple_zone(db, 13, 130, "rs.test");
    raw_exec(db, "INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (10, 257, 1, 'x'), (13, 257, 1, 'x');"
                 "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (11, 'ENABLE-LUA-RECORDS', '1'), (12, 'X-KARIDNS-PROFILE', 'nosuch'), (13, 'PRESIGNED', '1')");
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    struct fbatch *fb = calloc(1, sizeof(*fb));
    CHECK(io != NULL && fb != NULL);
    if (!io || !fb) return;
    io->fd = sv[0];
    io->is_fetch = true;
    pthread_mutex_init(&io->wlock, NULL);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    kdb_enc_init(&x.enc);
    lcfg_t lc;
    memset(&lc, 0, sizeof(lc));
    snprintf(lc.driver, sizeof(lc.driver), "sqlite3");
    lc.store_proto = true;
    lview_t v;
    memset(&v, 0, sizeof(v));
    v.index = 1;
    v.name = "__default__";
    v.source = path;
    lc.views = &v;
    lc.nviews = 1;
    fbev_t *e = calloc(1, sizeof(*e));
    CHECK(e != NULL);
    if (!e) return;

    /* bodies: the zones that are there, a name that is not, a zone that cannot be converted, an empty zone, another domain id than the Backend has, a name with capitals */
    fb->n = 0;
    fb->lookup = false;
    fb_req(fb, 101, KDB_FETCH_FULL, "a.test.", 1);
    fb_req(fb, 102, KDB_FETCH_FULL, "b.test.", 99);                         /* (the Backend's b.test is domain 99: the zone was made again) */
    fb_req(fb, 103, KDB_FETCH_FULL, "c.test.", 0);                          /* (any id) */
    fb_req(fb, 104, KDB_FETCH_FULL, "gone.test.", 0);
    fb_req(fb, 105, KDB_FETCH_FULL, "nosoa.test.", 4);
    fb_req(fb, 106, KDB_FETCH_FULL, "empty.test.", 5);
    fb_req(fb, 107, KDB_FETCH_FULL, "upper.test.", 6);
    fb_req(fb, 108, KDB_FETCH_FULL, "sub.a.test.", 7);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(strstr(e->ev, "!") == NULL, "events: %s", e->ev);
    CHECK_MSG(e->begin[101] == 1 && e->begin[103] == 1 && e->begin[107] == 1 && e->begin[108] == 1, "zones sent: %s", e->ev);
    CHECK_MSG(e->failed[102] == 1 && e->failed[104] == 1 && e->failed[105] == 1 && e->failed[106] == 1, "failures: %s", e->ev);
    for (int id = 101; id <= 108; id++) CHECK_MSG(e->begin[id] + e->failed[id] == 1, "request %d answered %d times: %s", id, e->begin[id] + e->failed[id], e->ev);
    for (int id = 101; id <= 108; id++) CHECK_MSG(e->noprof[id] == 0, "request %d: the zone came without its profile in front: %s", id, e->ev);
    CHECK(x.fb == NULL && x.nz == 0);

    /* PRESIGNED: the summary (mode 1) says what the body says */
    static const struct { uint64_t id; uint8_t mode; const char *zone; int64_t sid; int presigned; } ps[] = {
        { 151, KDB_FETCH_SUMMARY, "ps1.test.", 8, 0 }, { 152, KDB_FETCH_FULL, "ps1.test.", 8, 0 },
        { 153, KDB_FETCH_SUMMARY, "ps2.test.", 9, 1 }, { 154, KDB_FETCH_FULL, "ps2.test.", 9, 1 },
    };
    for (size_t i = 0; i < sizeof(ps) / sizeof(ps[0]); i++) {
        fb->n = 0;
        fb_req(fb, ps[i].id, ps[i].mode, ps[i].zone, ps[i].sid);
        CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
        fb_events(sv[1], e);
        CHECK_MSG(e->begin[ps[i].id] == 1 && e->presigned[ps[i].id] == ps[i].presigned, "request %llu (%s, mode %u): presigned %d, want %d: %s",
                  (unsigned long long)ps[i].id, ps[i].zone, (unsigned)ps[i].mode, e->presigned[ps[i].id], ps[i].presigned, e->ev);
    }
    keep_drop(&x);
    /* (round 3, loader#2) the summary (mode 1) and the body (mode 0) of a zone the body refuses: both refused (before: the summary went out with the apex of a zone whose body always fails) */
    static const struct { uint64_t id; uint8_t mode; const char *zone; int64_t sid; int ok; } rf[] = {
        { 161, KDB_FETCH_SUMMARY, "rk.test.", 10, 0 }, { 162, KDB_FETCH_FULL, "rk.test.", 10, 0 },
        { 163, KDB_FETCH_SUMMARY, "rl.test.", 11, 0 }, { 164, KDB_FETCH_FULL, "rl.test.", 11, 0 },
        { 165, KDB_FETCH_SUMMARY, "rp.test.", 12, 0 }, { 166, KDB_FETCH_FULL, "rp.test.", 12, 0 },
        { 167, KDB_FETCH_SUMMARY, "rs.test.", 13, 1 }, { 168, KDB_FETCH_FULL, "rs.test.", 13, 1 },
    };
    for (size_t i = 0; i < sizeof(rf) / sizeof(rf[0]); i++) {
        fb->n = 0;
        fb_req(fb, rf[i].id, rf[i].mode, rf[i].zone, rf[i].sid);
        CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
        fb_events(sv[1], e);
        CHECK_MSG(e->begin[rf[i].id] == rf[i].ok && e->failed[rf[i].id] == !rf[i].ok, "request %llu (%s, mode %u): sent %d, failed %d, want sent %d: %s",
                  (unsigned long long)rf[i].id, rf[i].zone, (unsigned)rf[i].mode, e->begin[rf[i].id], e->failed[rf[i].id], rf[i].ok, e->ev);
    }
    keep_drop(&x);

    /* N = 1: the same function with one request */
    fb->n = 0;
    fb_req(fb, 201, KDB_FETCH_FULL, "a.test.", 1);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->begin[201] == 1 && e->failed[201] == 0, "%s", e->ev);

    /* a zone deleted between two batches: the next batch does not find it, and the others of the batch are read */
    raw_exec(db, "DELETE FROM records WHERE domain_id = 3; DELETE FROM domains WHERE id = 3");
    fb->n = 0;
    fb_req(fb, 301, KDB_FETCH_FULL, "a.test.", 0);
    fb_req(fb, 302, KDB_FETCH_FULL, "c.test.", 3);
    fb_req(fb, 303, KDB_FETCH_FULL, "b.test.", 2);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->begin[301] == 1 && e->begin[303] == 1 && e->failed[302] == 1 && e->begin[302] == 0, "%s", e->ev);
    keep_drop(&x);

    /* lookups: several names in one statement; the answers are those of one lookup at a time; KDB_FETCH_LOOKUP_FULL is followed by the body, with the same request id */
    fb->n = 0;
    fb->lookup = true;
    fb_req(fb, 401, KDB_FETCH_LOOKUP_FULL, "www.a.test.", 0);
    fb_req(fb, 402, KDB_FETCH_LOOKUP, "x.y.sub.a.test.", 0);                /* (the closest zone is sub.a.test) */
    fb_req(fb, 403, KDB_FETCH_LOOKUP, "www.nothing.invalid.", 0);
    fb_req(fb, 404, KDB_FETCH_LOOKUP_FULL, "mail.b.test.", 0);
    fb_req(fb, 405, KDB_FETCH_LOOKUP_FULL, "q.c.test.", 0);                 /* (deleted above) */
    fb_req(fb, 406, KDB_FETCH_LOOKUP, ".", 0);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(strstr(e->ev, "!") == NULL, "events: %s", e->ev);
    CHECK_MSG(e->looked[401] == 1 && e->found[401] == 1 && e->looked[402] == 1 && e->found[402] == 1 && e->looked[403] == 1 && e->found[403] == 0 &&
                  e->looked[404] == 1 && e->found[404] == 1 && e->looked[405] == 1 && e->found[405] == 0 && e->looked[406] == 1 && e->found[406] == 0,
              "lookups: %s", e->ev);
    CHECK_MSG(e->begin[401] == 1 && e->begin[404] == 1 && e->begin[402] == 0 && e->begin[405] == 0, "bodies of the FULL lookups: %s", e->ev);
    keep_drop(&x);

    /* review 0.7: two lookups (KDB_FETCH_LOOKUP_FULL) that find the same zone: each gets the body with its own id (the second one failed: a batch of bodies had the zone once) */
    fb->n = 0;
    fb->lookup = true;
    fb_req(fb, 421, KDB_FETCH_LOOKUP_FULL, "www.a.test.", 0);
    fb_req(fb, 422, KDB_FETCH_LOOKUP_FULL, "mail.a.test.", 0);
    fb_req(fb, 423, KDB_FETCH_LOOKUP_FULL, "www.b.test.", 0);
    fb_req(fb, 424, KDB_FETCH_LOOKUP_FULL, "ftp.a.test.", 0);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(strstr(e->ev, "!") == NULL, "events: %s", e->ev);
    for (int id = 421; id <= 424; id++)
        CHECK_MSG(e->looked[id] == 1 && e->found[id] == 1 && e->begin[id] == 1 && e->failed[id] == 0 && e->noprof[id] == 0, "request %d: %s", id, e->ev);
    keep_drop(&x);

    /* a database error in the middle: every request that has no answer is failed, none is left waiting */
    fb->n = 0;
    fb->lookup = false;
    fb_req(fb, 501, KDB_FETCH_FULL, "a.test.", 0);
    fb_req(fb, 502, KDB_FETCH_FULL, "b.test.", 0);
    v.source = (char *)"/nonexistent/dir/fb.db";
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->failed[501] == 1 && e->failed[502] == 1 && e->begin[501] == 0, "%s", e->ev);
    v.source = path;
    /* a configuration without the view or the driver: every request is failed */
    fb->n = 0;
    fb_req(fb, 601, KDB_FETCH_FULL, "a.test.", 0);
    fb_req(fb, 602, KDB_FETCH_FULL, "b.test.", 0);
    fb->rq[1].view = 9;
    fb->rq[0].view = 9;
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->failed[601] == 1 && e->failed[602] == 1, "%s", e->ev);
    fb->n = 0;
    fb->lookup = true;
    fb_req(fb, 611, KDB_FETCH_LOOKUP, "www.a.test.", 0);
    lc.store_proto = false;                                                 /* (a lookup needs the store protocol) */
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->failed[611] == 1, "%s", e->ev);
    lc.store_proto = true;
    snprintf(lc.driver, sizeof(lc.driver), "nosuch");
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->failed[611] == 1, "%s", e->ev);
    keep_drop(&x);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    pthread_mutex_destroy(&io->wlock);
    free(io);
    free(fb);
    free(e);
    close(sv[0]);
    close(sv[1]);
    sqlite3_close(db);
}

/* a cell that is no value (a text where a number is, a NUL byte) is what the database has: the zone that has it is refused, and no other: not the rest of its batch, not the zones behind three such ones, not a zone
 * of another profile.  A database that cannot be read is no verdict on any zone */
static void test_fetch_bad_cells(void) {
    printf("fetch: a zone with a cell that is no value is refused, and only that zone; a database that cannot be read refuses none\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600];
    sqlite3 *db = make_db("fbad.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    static const struct { const char *what, *sql; } bad[] = {
        { "records.ttl a text", "UPDATE records SET ttl = 'abc' WHERE id = 12" },
        { "records.ttl a fraction", "UPDATE records SET ttl = 3.5 WHERE id = 22" },
        { "records.disabled a text", "UPDATE records SET disabled = 'false' WHERE id = 32" },
        { "records.content with a NUL", "UPDATE records SET content = '192.0.2.1' || char(0) WHERE id = 42" },
        { "domains.type with a NUL", "UPDATE domains SET type = 'NATIVE' || char(0) WHERE id = 5" },
        { "domainmetadata.content with a NUL", "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (6, 'ALSO-NOTIFY', '192.0.2.1' || char(0))" },
        { "karidns_zone_tagdefs.cidr with a NUL", "INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (7, 'ecs', 't', '10.0.0.0/8' || char(0))" },
        { "the profile that the zone names has a NUL", "INSERT INTO karidns_profiles (name, settings) VALUES ('badp', 'allow-transfer' || char(0)), ('goodp', 'allow-transfer { 192.0.2.1; };');"
                                                       "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (8, 'X-KARIDNS-PROFILE', 'badp'), (11, 'X-KARIDNS-PROFILE', 'goodp')" },
        { "the content of the SOA with a NUL", "UPDATE records SET content = content || char(0) WHERE id = 90" },
    };
    enum { NB = sizeof(bad) / sizeof(bad[0]), NG = 4 };                    /* the zones 1..NB are bad, NB + 1 .. NB + NG are not */
    char zn[NB + NG + 1][32];
    for (int i = 1; i <= NB + NG; i++) {
        snprintf(zn[i], sizeof(zn[i]), "%c%d.test", i <= NB ? 'b' : 'g', i);
        add_simple_zone(db, i, i * 10, zn[i]);
    }
    for (int i = 0; i < NB; i++) raw_exec(db, bad[i].sql);
    add_rec(db, 133, NB + NG, zn[NB + NG], "NS", "ns1.b1.test", 3600, -1, 0, NULL);      /* (the address of a name server is a row of b1, one with a bad cell: it is no fault of this zone, whose summary reads it) */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    struct fbatch *fb = calloc(1, sizeof(*fb));
    fbev_t *e = calloc(1, sizeof(*e));
    CHECK(io != NULL && fb != NULL && e != NULL);
    if (!io || !fb || !e) return;
    io->fd = sv[0];
    io->is_fetch = true;
    pthread_mutex_init(&io->wlock, NULL);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    kdb_enc_init(&x.enc);
    lcfg_t lc;
    memset(&lc, 0, sizeof(lc));
    snprintf(lc.driver, sizeof(lc.driver), "sqlite3");
    lc.store_proto = lc.not_read = true;
    lview_t v;
    memset(&v, 0, sizeof(v));
    v.index = 1;
    v.name = "__default__";
    v.source = path;
    lc.views = &v;
    lc.nviews = 1;
    char q[64];
    for (int round = 0; round < 3; round++) {                              /* 0: one batch, 1: one request at a time, 2: summaries, one at a time */
        static const char *const how[] = { "in a batch", "alone", "a summary" };
        fb->n = 0;
        fb->lookup = false;
        for (int i = 1; i <= NB + NG; i++) {
            snprintf(q, sizeof(q), "%s.", zn[i]);
            if (round > 0) fb->n = 0;
            fb_req(fb, 100 + i, round == 2 ? KDB_FETCH_SUMMARY : KDB_FETCH_FULL, q, i);
            if (round == 0) continue;
            CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
            fb_events(sv[1], e);
            const int id = 100 + i;
            /* (a summary reads the apex and the addresses of its name servers: an address whose `disabled` is no number is not among them) */
            const bool want_bad = i <= NB && !(round == 2 && i == 3);
            CHECK_MSG(e->begin[id] == !want_bad && e->failed[id] == want_bad && e->unread[id] == 0, "%s, %s (%s): sent %d, refused %d, no verdict %d: '%s' (want %s)", zn[i], how[round],
                      i <= NB ? bad[i - 1].what : "good", e->begin[id], e->failed[id], e->unread[id], e->why[id], want_bad ? "refused" : "sent");
        }
        if (round > 0) continue;
        /* (the log names the row of each, once, also when the zones are read again) */
        char cap[620];
        snprintf(cap, sizeof(cap), "%s.err", path);
        ref_reset();                                                      /* (zones of the same names were refused in other tests) */
        ecap_begin(cap);
        t_fetch_worker = true;
        CHECK(fetch_batch(&x, &lc, fb) == 0);
        t_fetch_worker = false;
        char *said = ecap_end(cap);
        static const char *const rows[] = { "records id 12:", "records id 22:", "records id 32:", "records id 42:", "domains id 5:", "records id 90:" };
        for (size_t k = 0; k < sizeof(rows) / sizeof(rows[0]); k++)
            CHECK_MSG(said && cap_count(said, rows[k]) == 1, "the log of the fetch workers: %d line(s) with '%s' (want 1):\n%s", said ? cap_count(said, rows[k]) : -1, rows[k], said ? said : "");
        free(said);
        fb_events(sv[1], e);
        CHECK_MSG(strstr(e->ev, "!") == NULL, "events: %s", e->ev);
        for (int i = 1; i <= NB + NG; i++) {
            const int id = 100 + i;
            CHECK_MSG(e->begin[id] == (i > NB) && e->failed[id] == (i <= NB) && e->unread[id] == 0, "%s, %s (%s): sent %d, refused %d, no verdict %d: '%s' (want %s)", zn[i], how[round],
                      i <= NB ? bad[i - 1].what : "good", e->begin[id], e->failed[id], e->unread[id], e->why[id], i <= NB ? "refused" : "sent");
        }
    }
    /* names that are looked up: the zone that has the name has a bad cell in domains, or the row of its SOA; the other names are answered.  An answer "the database could not be read" would count against it */
    for (int full = 0; full < 2; full++) {
        fb->n = 0;
        fb->lookup = true;
        const uint8_t mode = full ? KDB_FETCH_LOOKUP_FULL : KDB_FETCH_LOOKUP;
        fb_req(fb, 201, mode, "www.b5.test.", 0);
        fb_req(fb, 202, mode, "www.g10.test.", 0);
        fb_req(fb, 203, mode, "x.b5.test.", 0);
        fb_req(fb, 204, mode, "www.g11.test.", 0);
        fb_req(fb, 205, mode, "www.b1.test.", 0);                          /* (found; its body has the bad cell) */
        fb_req(fb, 206, mode, "a.g10.test.", 0);                           /* (the zone of 202: a second round of bodies) */
        CHECK(fetch_batch(&x, &lc, fb) == 0);
        fb_events(sv[1], e);
        CHECK_MSG(strstr(e->ev, "!") == NULL, "events: %s", e->ev);
        CHECK_MSG(e->failed[201] == 1 && e->failed[203] == 1 && e->unread[201] == 0 && e->unread[203] == 0, "the names of a zone with a bad cell: %s; no verdict %d, %d", e->ev, e->unread[201], e->unread[203]);
        for (int id = 202; id <= 206; id += 2) CHECK_MSG(e->found[id] == 1 && e->failed[id] == 0 && e->begin[id] == full, "request %d (mode %u): %s", id, (unsigned)mode, e->ev);
        CHECK_MSG(e->found[205] == 1 && e->failed[205] == full && e->unread[205] == 0, "the lookup of a zone whose body has a bad cell (mode %u): %s", (unsigned)mode, e->ev);
    }
    /* a bad row of a zone further up says nothing of a closer zone; a version stamp that is no value is none; 41 rows of karidns_domain_views are a mapping as any */
    add_simple_zone(db, 21, 210, "sub.b5.test");
    add_simple_zone(db, 22, 220, "st.test");
    add_simple_zone(db, 23, 230, "mv.test");
    raw_exec(db, "UPDATE karidns_zone_state SET generation = 'abc' WHERE domain_id = 22;"
                 "WITH RECURSIVE s (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 40) INSERT INTO karidns_domain_views (domain_id, view_name) SELECT 23, 'A' || i FROM s;"
                 "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (23, '__default__')");
    v.shared = true;
    static const struct { const char *q, *what; } up[] = { { "x.sub.b5.test.", "below a zone with a bad type" }, { "www.st.test.", "its stamp is no value" }, { "www.mv.test.", "41 views" } };
    for (int round = 0; round < 2; round++) {
        fb->n = 0;
        fb->lookup = true;
        for (int i = 0; i < 3; i++) {
            if (round == 0) fb->n = 0;
            fb_req(fb, 231 + i, KDB_FETCH_LOOKUP_FULL, up[i].q, 0);
            if (round == 0) CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
        }
        if (round == 1) CHECK(fetch_batch(&x, &lc, fb) == 0);
        fb_events(sv[1], e);
        for (int i = 0; i < 3 && round == 1; i++)
            CHECK_MSG(e->found[231 + i] == 1 && e->begin[231 + i] == 1 && e->failed[231 + i] == 0, "a lookup of %s (%s), in a batch: found %d, sent %d, refused %d: %s", up[i].q, up[i].what, e->found[231 + i], e->begin[231 + i],
                      e->failed[231 + i], e->ev);
        for (int i = 0; i < 3 && round == 0; i++)
            CHECK_MSG(e->found[231 + i] == 1 && e->begin[231 + i] == 1 && e->failed[231 + i] == 0, "a lookup of %s (%s), alone: found %d, sent %d, refused %d: %s", up[i].q, up[i].what, e->found[231 + i], e->begin[231 + i],
                      e->failed[231 + i], e->ev);
    }
    v.shared = false;
    /* every name is answered, two of them with the same zone: the bodies are read in rounds, and the first round has a zone with a bad cell */
    fb->n = 0;
    fb->lookup = true;
    fb_req(fb, 211, KDB_FETCH_LOOKUP_FULL, "www.g10.test.", 0);
    fb_req(fb, 212, KDB_FETCH_LOOKUP_FULL, "www.b1.test.", 0);
    fb_req(fb, 213, KDB_FETCH_LOOKUP_FULL, "www.g11.test.", 0);
    fb_req(fb, 214, KDB_FETCH_LOOKUP_FULL, "a.g10.test.", 0);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    for (int id = 211; id <= 214; id++)
        CHECK_MSG(e->found[id] == 1 && e->begin[id] == (id != 212) && e->failed[id] == (id == 212) && e->unread[id] == 0, "rounds of bodies, request %d: sent %d, refused %d, no verdict %d (want %s): %s", id, e->begin[id],
                  e->failed[id], e->unread[id], id == 212 ? "refused" : "sent", e->ev);
    {   /* the log: a row of karidns_profiles refuses each zone that names it, and the lines are bounded as those of the cells, however often the zones are read */
        enum { NP = REF_LINES + 10 };
        char cap[620];
        snprintf(cap, sizeof(cap), "%s.err2", path);
        for (int i = 0; i < NP; i++) {
            snprintf(q, sizeof(q), "pf%d.test", i);
            add_simple_zone(db, 101 + i, 1000 + 10 * i, q);
            sqlf(db, "INSERT INTO domainmetadata (domain_id, kind, content) VALUES (%d, 'X-KARIDNS-PROFILE', 'badp')", 101 + i);
        }
        ref_reset();
        ecap_begin(cap);
        t_fetch_worker = true;
        int refused = 0;
        for (int k = 0; k < 2; k++) {
            fb->n = 0;
            fb->lookup = false;
            for (int i = 0; i < NP; i++) {
                snprintf(q, sizeof(q), "pf%d.test.", i);
                fb_req(fb, 401 + i, KDB_FETCH_FULL, q, 101 + i);
            }
            CHECK(fetch_batch(&x, &lc, fb) == 0);
            fb_events(sv[1], e);
            for (int i = 0; i < NP; i++) refused += e->failed[401 + i] == 1 && e->unread[401 + i] == 0;
        }
        t_fetch_worker = false;
        char *said = ecap_end(cap);
        int lines = said ? cap_count(said, "the profile 'badp' cannot be used") : -1;
        CHECK_MSG(refused == 2 * NP && lines == REF_LINES, "%d zones name a profile that cannot be used, read twice: %d refused (want %d), %d line(s) in the log (want %d)", NP, refused, 2 * NP, lines, REF_LINES);
        free(said);
        /* b1.test is refused, again, repaired and read, refused, and refused in another view: named at the first, the fourth and the fifth read */
        static const char *const step[] = { NULL, NULL, "UPDATE records SET ttl = 3600 WHERE id = 12", "UPDATE records SET ttl = 'abc' WHERE id = 12", NULL };
        static const int want[] = { 1, 1, 1, 2, 3 };
        ref_reset();
        for (int k = 0; k < 5; k++) {
            if (step[k]) raw_exec(db, step[k]);
            if (k == 4) v.name = "beta";
            if (k == 0) lines = 0;
            ecap_begin(cap);
            t_fetch_worker = true;
            fb->n = 0;
            fb_req(fb, 501, KDB_FETCH_FULL, "b1.test.", 1);
            CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
            t_fetch_worker = false;
            said = ecap_end(cap);
            lines += said ? cap_count(said, "records id 12:") : 100;
            fb_events(sv[1], e);
            CHECK_MSG(e->begin[501] == (k == 2) && lines == want[k], "read %d of b1.test: sent %d (want %d), %d line(s) so far (want %d): %s", k + 1, e->begin[501], k == 2, lines, want[k], said ? said : "");
            if (k >= 3) CHECK_MSG(said && strstr(said, k == 4 ? "view 'beta'" : "view '__default__'"), "read %d: the line does not name the view: %s", k + 1, said ? said : "");
            free(said);
        }
        v.name = "__default__";
        ref_reset();
    }
    keep_drop(&x);
    /* the database cannot be read: no verdict */
    v.source = (char *)"/nonexistent/dir/fb.db";
    fb->n = 0;
    fb->lookup = false;
    fb_req(fb, 301, KDB_FETCH_FULL, "b1.test.", 1);
    fb_req(fb, 302, KDB_FETCH_FULL, "g10.test.", 10);
    CHECK(fetch_batch(&x, &lc, fb) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->failed[301] == 1 && e->failed[302] == 1 && e->unread[301] == 1 && e->unread[302] == 1, "a database that cannot be read: %s, no verdict %d, %d (want 1, 1)", e->ev, e->unread[301], e->unread[302]);
    v.source = path;
    /* a row that is of no zone (the version of the schema): no verdict on the zone that was asked for */
    raw_exec(db, "UPDATE karidns_schema_version SET version = 'x'");
    fb->n = 0;
    fb_req(fb, 303, KDB_FETCH_FULL, "g10.test.", 10);
    CHECK(fetch_one(&x, &lc, &fb->rq[0]) == 0);
    fb_events(sv[1], e);
    CHECK_MSG(e->begin[303] == 1 || (e->failed[303] == 1 && e->unread[303] == 1), "the version of the schema is no number: sent %d, failed %d, no verdict %d: '%s' (want sent, or no verdict)", e->begin[303], e->failed[303],
              e->unread[303], e->why[303]);
    keep_drop(&x);
    ctx_view_reset(&x);
    kdb_enc_free(&x.enc);
    pthread_mutex_destroy(&io->wlock);
    free(io);
    free(fb);
    free(e);
    close(sv[0]);
    close(sv[1]);
    sqlite3_close(db);
}

/* ---- 0.7: the view mapping of a fetch batch (batch_mapped(): one scan_domain_views_in for the zones, the rule of lookup_mapped()) */
static int bm_stray_in(db_conn_t *c, const int64_t *ids, size_t n, db_domain_view_cb cb, void *ud) {
    (void)c;
    (void)n;
    if (cb(ud, ids[0], "a") != 0) return DB_STOPPED;
    return cb(ud, 424242, "a") != 0 ? DB_STOPPED : 0;            /* a row of an id that was not asked for */
}

static void test_batch_mapped(void) {
    printf("fetch batches (0.7): the view mapping of all the zones in one statement equals the mapping zone by zone\n");
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("bmap.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    for (int i = 1; i <= 8; i++) {
        char nm[40];
        snprintf(nm, sizeof(nm), "m%d.test", i);
        add_simple_zone(db, i, i * 10, nm);
    }
    /* 1 no row; 2 another view only; 3 the view in capitals; 4 the view and another; 5 a view that is not defined; 6 that and the view; 7 both spellings; 8 no row */
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'b'), (3, 'A'), (4, 'a'), (4, 'B'), (5, 'nosuch'), (6, 'nosuch'), (6, 'a'), (7, 'A'), (7, 'a')");
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) { sqlite3_close(db); return; }
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_domain_views);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = &db_driver_sqlite3;
    x.conn = c;
    x.map_view = "a";
    zinfo_t z[8];
    memset(z, 0, sizeof(z));
    zinfo_t *zs[10];
    for (int i = 0; i < 8; i++) {
        z[i].id = i + 1;
        zs[i] = &z[i];
    }
    zs[8] = NULL;                                                           /* (a request whose zone is not there) */
    zs[9] = &z[3];                                                          /* (the same zone twice: one id in the statement) */
    static const bool want[10] = { true, false, true, true, false, true, true, true, true, true };
    bool one[10], many[10];
    CHECK(batch_mapped(&x, &si, zs, 10, many) == 0);
    for (int i = 0; i < 10; i++) {
        one[i] = true;
        if (zs[i]) CHECK(lookup_mapped(&x, &si, zs[i]->id, &one[i]) == 0);
        CHECK_MSG(many[i] == one[i] && many[i] == want[i], "zone %d: at once %d, one by one %d, want %d", i + 1, many[i], one[i], want[i]);
    }
    /* the view in another case in the configuration: the same zones */
    x.map_view = "A";
    CHECK(batch_mapped(&x, &si, zs, 10, many) == 0);
    for (int i = 0; i < 10; i++) CHECK_MSG(many[i] == want[i], "view 'A', zone %d: %d", i + 1, many[i]);
    /* no view mapping (a view with a source of its own): every zone */
    x.map_view = NULL;
    CHECK(batch_mapped(&x, &si, zs, 10, many) == 0);
    for (int i = 0; i < 10; i++) CHECK(many[i]);
    /* a driver without scan_domain_views_in, and a view name a cut name could equal: zone by zone, the same answers */
    db_driver_t fd = db_driver_sqlite3;
    fd.scan_domain_views_in = NULL;
    x.drv = &fd;
    x.map_view = "a";
    CHECK(batch_mapped(&x, &si, zs, 10, many) == 0);
    for (int i = 0; i < 10; i++) CHECK_MSG(many[i] == want[i], "zone by zone, zone %d: %d", i + 1, many[i]);
    char longv[DB_VIEWS_IN_NAME_MAX + 2];
    memset(longv, 'v', sizeof(longv) - 1);
    longv[sizeof(longv) - 1] = '\0';
    x.drv = &db_driver_sqlite3;
    x.map_view = longv;
    CHECK(batch_mapped(&x, &si, zs, 10, many) == 0);
    for (int i = 0; i < 10; i++) CHECK_MSG(many[i] == (!zs[i] || zs[i]->id == 1 || zs[i]->id == 8), "a long view name, zone %d: %d", i + 1, many[i]);
    /* a result with a row of an id that was not asked for is an error, not a mapping */
    fd = db_driver_sqlite3;
    fd.scan_domain_views_in = bm_stray_in;
    x.drv = &fd;
    x.map_view = "a";
    CHECK(batch_mapped(&x, &si, zs, 10, many) == EXIT_ERROR);
    CHECK_MSG(strstr(x.errtext, "domain id 424242, which was not asked for") != NULL, "%s", x.errtext);
    /* a statement that fails */
    x.drv = &db_driver_sqlite3;
    CHECK(db_driver_sqlite3.end_snapshot(c) == 0);
    raw_exec(db, "ALTER TABLE karidns_domain_views RENAME TO karidns_domain_views_gone");
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    x.errtext[0] = '\0';
    CHECK(batch_mapped(&x, &si, zs, 10, many) == EXIT_ERROR);
    CHECK_MSG(strstr(x.errtext, "reading karidns_domain_views") != NULL, "%s", x.errtext);
    db_driver_sqlite3.end_snapshot(c);
    db_driver_sqlite3.close(c);
    sqlite3_close(db);
}

static void fq_put(struct lio *io, uint64_t id, uint8_t mode, uint8_t prio, uint16_t view, const char *zone) {
    freq_t *q = &io->fq[io->nfq++];
    memset(q, 0, sizeof(*q));
    q->id = id;
    q->view = view;
    q->prio = prio;
    q->mode = mode;
    snprintf(q->zone, sizeof(q->zone), "%s", zone);
}

static void test_fetch_take(void) {
    printf("fetch batches (0.7): which queued requests join the one a worker took\n");
    struct lio *io = calloc(1, sizeof(*io));
    struct fbatch *fb = calloc(1, sizeof(*fb));
    CHECK(io != NULL && fb != NULL);
    if (!io || !fb) return;
    freq_t r;
    memset(&r, 0, sizeof(r));
    r.id = 1;
    r.view = 1;
    r.prio = KDB_FETCH_PRIO_BACKGROUND;
    r.mode = KDB_FETCH_FULL;
    snprintf(r.zone, sizeof(r.zone), "z0.test.");
    char nm[40];
    /* 40 queued bodies of the same kind: one worker takes up to FETCH_BATCH_MAX; with four workers it takes its quarter; the others stay */
    for (int i = 1; i <= 40; i++) {
        snprintf(nm, sizeof(nm), "z%d.test.", i);
        fq_put(io, 100 + (uint64_t)i, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, nm);
    }
    io->fq_allowed = 1;
    fetch_take(io, fb, &r, 41, FETCH_BATCH_MAX);
    CHECK_MSG(fb->n == (FETCH_BATCH_MAX < 41 ? FETCH_BATCH_MAX : 41) && !fb->lookup && fb->rq[0].id == 1 && io->nfq == 41 - fb->n, "one worker: %zu taken, %zu left", fb->n, io->nfq);
    size_t left = io->nfq;
    io->fq_allowed = 4;
    fetch_take(io, fb, &r, left + 1, FETCH_BATCH_MAX);
    CHECK_MSG(fb->n == (left + 1 + 3) / 4 || fb->n == FETCH_BATCH_MAX, "four workers: %zu taken of %zu", fb->n, left + 1);
    /* nothing queued, or too few for a share of two: the request is read alone */
    io->nfq = 0;
    fetch_take(io, fb, &r, 1, FETCH_BATCH_MAX);
    CHECK(fb->n == 0);
    io->fq_allowed = 4;
    fq_put(io, 7, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "q.test.");
    fetch_take(io, fb, &r, 2, FETCH_BATCH_MAX);
    CHECK(fb->n == 0 && io->nfq == 1);
    io->fq_allowed = 1;
    fetch_take(io, fb, &r, 2, FETCH_BATCH_MAX);
    CHECK(fb->n == 2 && io->nfq == 0);
    /* what does not join: another view, another priority, a range, another kind, a summary, a name that is in the batch already (any capitalisation, with or without the dot) */
    io->nfq = 0;
    fq_put(io, 10, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 2, "v2.test.");
    fq_put(io, 11, KDB_FETCH_FULL, KDB_FETCH_PRIO_QUERY, 1, "prio.test.");
    fq_put(io, 12, KDB_FETCH_LOOKUP, KDB_FETCH_PRIO_BACKGROUND, 1, "look.test.");
    fq_put(io, 13, KDB_FETCH_SUMMARY, KDB_FETCH_PRIO_BACKGROUND, 1, "sum.test.");
    fq_put(io, 14, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "Z0.TEST");
    fq_put(io, 15, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "rng.test.");
    io->fq[io->nfq - 1].range = true;
    fq_put(io, 16, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "ok.test.");
    io->fq_allowed = 1;
    fetch_take(io, fb, &r, 8, FETCH_BATCH_MAX);
    CHECK_MSG(fb->n == 2 && fb->rq[1].id == 16 && io->nfq == 6, "joined %zu, left %zu", fb->n, io->nfq);
    /* a request that is no batch kind (a summary, a range) takes nothing */
    r.mode = KDB_FETCH_SUMMARY;
    fetch_take(io, fb, &r, 8, FETCH_BATCH_MAX);
    CHECK(fb->n == 0);
    r.mode = KDB_FETCH_FULL;
    r.range = true;
    fetch_take(io, fb, &r, 8, FETCH_BATCH_MAX);
    CHECK(fb->n == 0);
    r.range = false;
    /* lookups: only lookups, and their candidate names (one for each label) fit one statement of DB_LOOKUP_MAX names */
    io->nfq = 0;
    r.mode = KDB_FETCH_LOOKUP_FULL;
    snprintf(r.zone, sizeof(r.zone), "www.example.test.");
    fq_put(io, 20, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "body.test.");
    fq_put(io, 21, KDB_FETCH_LOOKUP, KDB_FETCH_PRIO_BACKGROUND, 1, "mail.example.test.");
    char longname[900] = "";
    for (int i = 0; i < 61; i++) snprintf(longname + strlen(longname), sizeof(longname) - strlen(longname), "l%d.", i);
    strcat(longname, "test.");                                              /* 62 labels: 62 candidates */
    fq_put(io, 22, KDB_FETCH_LOOKUP, KDB_FETCH_PRIO_BACKGROUND, 1, longname);
    fq_put(io, 23, KDB_FETCH_LOOKUP, KDB_FETCH_PRIO_BACKGROUND, 1, longname);   /* (the third batch member would be 3 + 3 + 62 + 62 > 128: it stays) */
    fq_put(io, 24, KDB_FETCH_LOOKUP_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, "x.example.test.");
    io->fq_allowed = 1;
    fetch_take(io, fb, &r, 6, FETCH_BATCH_MAX);
    CHECK_MSG(fb->lookup && fb->n == 4 && fb->rq[1].id == 21 && fb->rq[2].id == 22 && fb->rq[3].id == 24 && io->nfq == 2, "lookups: %zu joined, %zu left", fb->n, io->nfq);
    /* 0.7 first-fill latency: a batch of the fill takes up to FETCH_BG_BATCH_MAX (one IN statement) when fq_bg_cap() allows it */
    io->nfq = 0;
    r.mode = KDB_FETCH_FULL;
    r.prio = KDB_FETCH_PRIO_BACKGROUND;
    snprintf(r.zone, sizeof(r.zone), "z0.test.");
    for (int i = 1; i <= 300; i++) {
        snprintf(nm, sizeof(nm), "z%d.test.", i);
        fq_put(io, 1000 + (uint64_t)i, KDB_FETCH_FULL, KDB_FETCH_PRIO_BACKGROUND, 1, nm);
    }
    io->fq_allowed = 1;
    fetch_take(io, fb, &r, 301, fq_bg_cap(1, 0, 0));
    CHECK_MSG(fb->n == FETCH_BG_BATCH_MAX && io->nfq == 301 - FETCH_BG_BATCH_MAX, "the fill, one worker, no query: %zu taken", fb->n);
    fetch_take(io, fb, &r, io->nfq + 1, fq_bg_cap(1, 64, 10));
    CHECK_MSG(fb->n == FETCH_BATCH_MAX, "the fill, one worker, 64 requests of queries wait at the Backend: %zu taken", fb->n);
    free(io);
    free(fb);
}

/* 0.7 first-fill latency: which request a worker takes (fq_pick()), and how large a batch of the fill may be (fq_bg_cap()) */
static void test_fetch_pick(void) {
    printf("fetch order and batch size of the fill (0.7 first-fill latency)\n");
    freq_t q[4];
    memset(q, 0, sizeof(q));
    q[0].prio = KDB_FETCH_PRIO_BACKGROUND; q[0].at = 1000;
    q[1].prio = KDB_FETCH_PRIO_WARM;       q[1].at = 1001;
    q[2].prio = KDB_FETCH_PRIO_QUERY;      q[2].at = 1002;
    q[3].prio = KDB_FETCH_PRIO_QUERY;      q[3].at = 1003;
    CHECK_MSG(fq_pick(q, 4, 1100, 200) == 2, "a query before the fill and the warm-up: %zu", fq_pick(q, 4, 1100, 200));
    CHECK_MSG(fq_pick(q, 4, 1200, 200) == 2 && fq_pick(q, 4, 99999, 200) == 1, "the fill never goes first, aged or not; an aged warm-up request goes before a query: %zu %zu", fq_pick(q, 4, 1200, 200), fq_pick(q, 4, 99999, 200));
    CHECK(fq_pick(q, 2, 1100, 200) == 1);
    CHECK(fq_pick(q, 1, 1100, 200) == 0);
    /* one worker: the batch of the fill falls with the Backend's foreground pressure (FETCH_REQ tag 9, plan A), max(FETCH_BATCH_MAX, DB_IN_MAX * FGP_HALF / (FGP_HALF + P)); a value
     * older than KDB_FGP_STALE_MS or none is 0; more workers: the last one never reads a large batch of the fill, whatever P is */
    {
        static const uint32_t P[] = { 0, 1, 2, 4, 8, 16, 28, 100, KDB_FGP_MAX, 0xFFFFFFFFu };
        static const size_t C[] = { 128, 102, 85, 64, 42, 25, 16, 16, 16, 16 };
        for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
            CHECK_MSG(fq_bg_cap(1, P[i], 0) == C[i] && fq_bg_cap(0, P[i], 999) == C[i], "one worker, P=%u: %zu (want %zu)", P[i], fq_bg_cap(1, P[i], 0), C[i]);
            CHECK(fq_bg_cap(2, P[i], 0) == FETCH_BG_BATCH_MAX && fq_bg_cap(8, P[i], 0) == FETCH_BG_BATCH_MAX);
        }
        CHECK(fq_bg_cap(1, 64, KDB_FGP_STALE_MS - 1) == FETCH_BATCH_MAX && fq_bg_cap(1, 64, KDB_FGP_STALE_MS) == FETCH_BG_BATCH_MAX && fq_bg_cap(1, 64, -1) == FETCH_BG_BATCH_MAX);   /* (stale or none: 0) */
        size_t prev = FETCH_BG_BATCH_MAX;
        for (uint32_t p = 1; p <= KDB_FGP_MAX; p++) { const size_t c = fq_bg_cap(1, p, 0); CHECK(c <= prev && c >= FETCH_BATCH_MAX); prev = c; }      /* (it never rises) */
    }
    CHECK(fq_bg_limit(0) == 1 && fq_bg_limit(1) == 1 && fq_bg_limit(2) == 1 && fq_bg_limit(8) == 7);
    CHECK(fq_fg_cap_n(0) == FETCH_BATCH_MAX && fq_fg_cap_n(FETCH_BATCH_MAX) == FETCH_BATCH_MAX && fq_fg_cap_n(FETCH_BATCH_MAX + 1) == FETCH_QUEUED_BATCH_MAX);   /* (queries queue: larger batches) */
    /* the worker that may not read the fill takes the most urgent of the others (the oldest when it is aged), and none when only the fill is queued */
    /* 0.8: the share of the fill: its oldest request, when it has waited 200 ms, the last read of the fill has been over for 200 ms and for three times as long as it took, and a query was read since */
    {
        const int64_t t0 = q[0].at;
        CHECK_MSG(fq_pick_share(q, 4, t0 + 199, 0, 0, true, false) == 4 && fq_pick_share(q, 4, t0 + 200, 0, 0, true, false) == 0, "the share of the fill: %zu %zu", fq_pick_share(q, 4, t0 + 199, 0, 0, true, false),
                  fq_pick_share(q, 4, t0 + 200, 0, 0, true, false));
        CHECK(fq_pick_share(q, 4, t0 + 500, t0 + 301, 10, true, false) == 4 && fq_pick_share(q, 4, t0 + 501, t0 + 301, 10, true, false) == 0);
        CHECK_MSG(fq_pick_share(q, 4, t0 + 1299, t0 + 1000, 100, true, false) == 4 && fq_pick_share(q, 4, t0 + 1300, t0 + 1000, 100, true, false) == 0, "a read of 100 ms: the next one 300 ms after its end");
        CHECK_MSG(fq_pick_share(q, 4, t0 + 1749, t0 + 1000, 250, true, false) == 4 && fq_pick_share(q, 4, t0 + 1750, t0 + 1000, 250, true, false) == 0, "a read of 250 ms: 750 ms after");
        CHECK_MSG(fq_pick_share(q, 4, t0 + 30999, t0 + 1000, 300, true, false) == 4 && fq_pick_share(q, 4, t0 + 31000, t0 + 1000, 300, true, false) == 0, "a read of 300 ms: 30 s after");
        CHECK_MSG(fq_pick_share(q, 4, t0 + 60999, t0 + 1000, 5000, true, false) == 4 && fq_pick_share(q, 4, t0 + 61000, t0 + 1000, 5000, true, false) == 0, "a read of 5 s: a minute after");
        CHECK_MSG(fq_pick_share(q, 4, t0 + 99999, t0, 1, false, false) == 4, "no query was read since the last read of the fill: it goes first");
        /* more queries wait than one read of each worker takes (the database has no time to spare): 100 times the read, however short it was */
        CHECK_MSG(fq_pick_share(q, 4, t0 + 10999, t0 + 1000, 100, true, true) == 4 && fq_pick_share(q, 4, t0 + 11000, t0 + 1000, 100, true, true) == 0, "a read of 100 ms and a crowd of queries: 10 s after");
        CHECK_MSG(fq_pick_share(q, 4, t0 + 1199, t0 + 1000, 1, true, true) == 4 && fq_pick_share(q, 4, t0 + 1200, t0 + 1000, 1, true, true) == 0, "a read of 1 ms and a crowd of queries: 200 ms after");
        CHECK(!fq_crowded(1, 16, 0) && fq_crowded(1, 17, 0) && fq_crowded(0, 17, KDB_FGP_STALE_MS - 1) && !fq_crowded(1, 17, KDB_FGP_STALE_MS) && !fq_crowded(1, 17, -1) && !fq_crowded(2, 32, 0) && fq_crowded(2, 33, 0));
        {                                                                /* the longest read of the queries since the last one of the fill */
            struct lio *io3 = calloc(1, sizeof(*io3));
            CHECK(io3 != NULL);
            if (io3) {
                fq_fg_over(io3, dns_mono_ms() - 400);
                fq_fg_over(io3, dns_mono_ms() - 20);
                CHECK(io3->fq_fg_took >= 400 && io3->fq_fg_took < 10000);
                io3->fq_bg_active = 1;
                fq_bg_over(io3, dns_mono_ms() - 30);
                CHECK(io3->fq_fg_took == 0 && io3->fq_bg_took >= 30 && io3->fq_bg_active == 0);
            }
            free(io3);
        }
        CHECK(fq_pick_share(q + 1, 1, 99999999, 0, 0, true, false) == 1 && fq_pick_share(q, 0, 99999999, 0, 0, true, false) == 0);
    }
    CHECK(fq_pick_fg(q, 4, 1100, 200) == 2 && fq_pick_fg(q, 1, 1100, 200) == 1 && fq_pick_fg(q, 2, 1300, 200) == 1);
    {
        struct lio *io2 = calloc(1, sizeof(*io2));
        CHECK(io2 != NULL);
        if (io2) {
            io2->fq_allowed = 2;
            io2->nfq = 1;
            io2->fq[0] = q[0];                                     /* (the fill only) */
            CHECK(fq_takeable(io2));
            io2->fq_bg_active = 1;
            CHECK(!fq_takeable(io2));                              /* (the one worker of the fill is busy: the other waits for a query) */
            io2->fq[1] = q[2];
            io2->nfq = 2;
            CHECK(fq_takeable(io2));
            io2->nfq = 0;
            CHECK(!fq_takeable(io2));
            /* (review #279, 2) the requests of the fill that waited FQ_BG_STALE_MS are dropped (the Backend gave them up); the queries' and the younger ones of the fill stay, in order */
            for (int i = 0; i < 6; i++) {
                io2->fq[i] = q[0];
                io2->fq[i].id = 100 + (uint64_t)i;
                io2->fq[i].prio = (i == 1 || i == 4) ? KDB_FETCH_PRIO_QUERY : KDB_FETCH_PRIO_BACKGROUND;
                io2->fq[i].at = i < 3 ? 1000 : 20000;                /* (0, 2 of the fill: old; 3, 5 of the fill: young) */
            }
            io2->nfq = 6;
            const uint64_t st0 = atomic_load(&g_fq_stale);
            CHECK(fq_drop_stale(io2, 1000 + FQ_BG_STALE_MS - 1) == 0 && io2->nfq == 6);      /* (not yet) */
            CHECK(fq_drop_stale(io2, 1000 + FQ_BG_STALE_MS) == 2 && io2->nfq == 4);
            CHECK(io2->fq[0].id == 101 && io2->fq[1].id == 103 && io2->fq[2].id == 104 && io2->fq[3].id == 105 && atomic_load(&g_fq_stale) == st0 + 2);
            CHECK(fq_drop_stale(io2, 1000 + FQ_BG_STALE_MS) == 0);                           /* (the oldest of the fill is young now: nothing to look at) */
            io2->nfq = 1;
            io2->fq[0].prio = KDB_FETCH_PRIO_QUERY;
            io2->fq[0].at = 0;
            CHECK(fq_drop_stale(io2, 999999) == 0 && io2->nfq == 1);                         /* (a query is never dropped for its age) */
            free(io2);
        }
    }
    /* the line of the reads: nothing until reads stopped for FR_IDLE_MS (or FR_REPORT_MS went by), then once */
    fr_state_t s;
    memset(&s, 0, sizeof(s));
    s.since = 0;
    for (int i = 0; i < 2; i++) {
        atomic_store(&g_fr_calls[i], 0);
        atomic_store(&g_fr_zones[i], 0);
    }
    fr_report(&s, 10);
    CHECK(s.stale == atomic_load(&g_fq_stale) && s.stale >= 2);  /* (the requests of the fill dropped above for their age: said once) */
    fr_note(true, 128);
    fr_note(false, 1);
    fr_report(&s, 100);
    CHECK(s.calls[1] == 0);                                       /* (still reading) */
    fr_report(&s, 100 + FR_IDLE_MS);
    CHECK(s.calls[1] == 1 && s.zones[1] == 128 && s.calls[0] == 1 && s.zones[0] == 1);
    fr_note(true, 64);
    for (int64_t t = 200 + FR_IDLE_MS; t < 200 + FR_IDLE_MS + FR_REPORT_MS + 1000; t += 500) {
        fr_note(true, 64);
        fr_report(&s, t);
    }
    CHECK_MSG(s.calls[1] > 1, "a line every FR_REPORT_MS while the reads go on: %llu", (unsigned long long)s.calls[1]);
}

/* ---- 0.7 (the follow-ups of #324): the lookups of a batch, the names a fetch batch misses and the apex of the summaries, one statement per DB_IN_MAX zones instead of one per zone ---- */
static unsigned g_b7_nocase, g_b7_find, g_b7_apex_in, g_b7_apex_one, g_b7_man_in;
static int b7_none_in(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud) {
    (void)c; (void)names; (void)n; (void)cb; (void)ud;
    return 0;                                                               /* (every name of the batch is missed) */
}
static int b7_nocase(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud) {
    g_b7_nocase++;
    return db_driver_sqlite3.find_zones_nocase_in(c, names, n, cb, ud);
}
static int b7_find(db_conn_t *c, const char *name, db_zone_cb cb, void *ud) {
    g_b7_find++;
    return db_driver_sqlite3.find_zone(c, name, cb, ud);
}
static int b7_apex_in(db_conn_t *c, const int64_t *ids, size_t n, db_apex_cb cb, void *ud) {
    g_b7_apex_in++;
    return db_driver_sqlite3.scan_apex_in(c, ids, n, cb, ud);
}
static int b7_apex_one(db_conn_t *c, const int64_t *id, db_apex_cb cb, void *ud) {
    g_b7_apex_one++;
    return db_driver_sqlite3.scan_apex(c, id, cb, ud);
}
static int b7_man_in(db_conn_t *c, const int64_t *ids, size_t n, db_manifest_cb cb, void *ud) {
    g_b7_man_in++;
    return db_driver_sqlite3.manifest_in(c, ids, n, cb, ud);
}
static int b7_stray_man(db_conn_t *c, const int64_t *ids, size_t n, db_manifest_cb cb, void *ud) {
    (void)c; (void)ids; (void)n;
    db_manifest_row_t r;
    memset(&r, 0, sizeof(r));
    r.id = 424242;                                                          /* a row of an id that was not asked for */
    r.name = "x.test";
    return cb(ud, &r) != 0 ? DB_STOPPED : 0;
}
static int b7_stray_apex(db_conn_t *c, const int64_t *ids, size_t n, db_apex_cb cb, void *ud) {
    (void)c; (void)ids; (void)n;
    db_apex_row_t a;
    memset(&a, 0, sizeof(a));
    a.domain_id = 424242;
    a.is_soa = true;
    a.content = "ns.x.test hostmaster.x.test 1 2 3 4 5";
    return cb(ud, &a) != 0 ? DB_STOPPED : 0;
}
static int b7_man_collect(void *ud, const db_manifest_row_t *r) {
    sig_add(ud, "%lld %s %s %d %llu %llu %u", (long long)r->id, r->name, r->type ? r->type : "-", r->has_state, (unsigned long long)r->stamp_gen,
            (unsigned long long)r->stamp_time, r->nviews);
    for (unsigned i = 0; i < r->nviews; i++) sig_add(ud, " %s", r->views[i]);
    sig_add(ud, ";");
    return 0;
}
static int b7_ap_text(void *ud, const db_apex_row_t *r) {
    sig_add(ud, "%lld/%d/%d/%s/%s/%d/%lld;", (long long)r->domain_id, r->is_soa, r->addr_type, r->name ? r->name : "-", r->content ? r->content : "-", r->ttl_null, (long long)r->ttl);
    return 0;
}

/* the apex a zone keeps for its summary, as text ("-": none) */
static void b7_apex_text(const zinfo_t *z, sigbuf_t *g) {
    if (!z->apex) {
        sig_add(g, "%lld -;", (long long)z->id);
        return;
    }
    const lapex_t *a = z->apex;
    sig_add(g, "%lld %u/%u/%u %s %s [%s] %u+%u:", (long long)z->id, a->minimum, a->soa_ttl, a->ns_ttl, a->data, lapex_rname(a), lapex_ns(a), a->glue_len, a->naddr_len);
    const uint8_t *b = lapex_glue(a);
    for (size_t i = 0; i < (size_t)a->glue_len + a->naddr_len; i++) sig_add(g, "%02x", b[i]);
    sig_add(g, ";");
}

/* the answers of the names qs[0..nq): one at a time (one find_zones_in and one lookup_pick each) or all together, as "id stamped gen at" per name */
static bool b7_lookups(ctx_t *x, const db_schema_info_t *si, const char *const *qs, size_t nq, bool together, sigbuf_t *out) {
    lk_pick_t pk[16];
    const char *names[DB_LOOKUP_MAX];
    for (size_t q = 0; q < nq; q++) {
        if (!together || q == 0) {
            ctx_view_reset(x);
            size_t n = 0;
            for (size_t k = together ? 0 : q; k < (together ? nq : q + 1); k++) n += lookup_names(qs[k], names + n, DB_LOOKUP_MAX - n);
            if (n > 0 && x->drv->find_zones_in(x->conn, names, n, zone_cb, x) != 0) return false;
            if (lookup_pick(x, si, together ? qs : &qs[q], together ? nq : 1, together ? pk : &pk[q]) != 0) return false;
        }
        const lk_pick_t *p = &pk[q];
        sig_add(out, "%s=%lld/%d/%llu/%llu;", qs[q], p->z ? (long long)p->z->id : 0LL, p->stamped, (unsigned long long)p->gen, (unsigned long long)p->at);
    }
    return true;
}

/* the requests of a fetch batch after fetch_resolve(): the domain id each one reads, or F (answered with ZONE_FAILED) */
static void b7_resolved(ctx_t *x, sigbuf_t *out) {
    for (size_t i = 0; i < x->fb->n; i++) {
        int64_t id = 0;
        for (size_t j = 0; j < x->nz; j++)
            if (x->zones[j].bidx == i + 1) id = x->zones[j].id;
        sig_add(out, "%zu=%s%lld;", i, x->fb->done[i] ? "F" : "", (long long)id);
    }
}

static void test_batches_07(void) {
    printf("lookups, fetch misses, apex of summaries (0.7): one statement per DB_IN_MAX zones, the answers of one zone at a time\n");
    signal(SIGPIPE, SIG_IGN);
    char path[600], err[DB_ERRLEN];
    sqlite3 *db = make_db("b07.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(db != NULL && ext != NULL);
    if (!db || !ext) {
        free(ext);
        return;
    }
    raw_exec(db, ext);
    free(ext);
    add_simple_zone(db, 1, 10, "example.test");
    add_simple_zone(db, 2, 20, "sub.example.test");
    add_simple_zone(db, 3, 30, "a.sub.example.test");
    add_simple_zone(db, 4, 40, "other.test");
    add_zone(db, 6, "sec.example.test", "SLAVE");
    add_simple_zone(db, 8, 80, "y.sec.example.test");
    add_simple_zone(db, 9, 90, "UPPER.test");
    add_zone(db, 10, "c1.test", "NATIVE");                                 /* an NS target in another zone (the addresses for NOTIFY) and one inside (glue) */
    add_rec(db, 100, 10, "c1.test", "SOA", "ns.c1.test hostmaster.c1.test 5 7200 3600 1209600 300", 3600, -1, 0, NULL);
    add_rec(db, 101, 10, "c1.test", "NS", "ns1.other.test.", 3600, -1, 0, NULL);
    add_rec(db, 102, 10, "c1.test", "NS", "ns.c1.test", 1800, -1, 0, NULL);
    add_rec(db, 103, 10, "ns.c1.test", "A", "192.0.2.5", 300, -1, 0, NULL);
    add_rec(db, 104, 10, "ns.c1.test", "AAAA", "2001:db8::5", 300, -1, 0, NULL);
    raw_exec(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (3, 'other'), (2, 'BETA'), (2, 'other'), (4, 'other'), (8, 'beta')");
    raw_exec(db, "UPDATE karidns_zone_state SET generation = domain_id * 3, changed_at = 1700000000 + domain_id WHERE domain_id IN (2, 8)");
    raw_exec(db, "DELETE FROM karidns_zone_state WHERE domain_id = 9");      /* (a zone without a stamp: the serial instead) */
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), NULL);
    CHECK(c != NULL);
    if (!c) {
        sqlite3_close(db);
        return;
    }
    db_schema_info_t si;
    CHECK(db_driver_sqlite3.check_schema(c, &si) == 0 && si.has_zone_state && si.has_domain_views && si.has_ext);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    struct lio *io = calloc(1, sizeof(*io));
    struct fbatch *fb = calloc(1, sizeof(*fb));
    CHECK(io != NULL && fb != NULL);
    if (!io || !fb) return;
    io->fd = sv[0];
    pthread_mutex_init(&io->wlock, NULL);
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.io = io;
    x.fetch = true;
    x.conn = c;
    x.drv = &db_driver_sqlite3;
    x.map_view = "beta";
    kdb_enc_init(&x.enc);
    db_driver_t fd;

    /* the driver: manifest_in gives the rows of manifest_page(id - 1, 1) of every id (none for an id that is not there); scan_apex_in the rows of scan_apex(id) one zone after the other */
    {
        const int64_t ids[] = { 1, 2, 5, 8, 9, 10 };
        sigbuf_t a = { 0 }, b = { 0 }, ap = { 0 }, bp = { 0 };
        CHECK(db_driver_sqlite3.manifest_in(c, ids, 6, b7_man_collect, &a) == 0);
        for (size_t i = 0; i < 6; i++) {
            int64_t last = 0;
            unsigned nr = 0;
            CHECK(db_driver_sqlite3.manifest_page(c, ids[i] - 1, 1, mp_count, NULL, &last, &nr) == 0);
            if (nr == 1 && last == ids[i]) CHECK(db_driver_sqlite3.manifest_page(c, ids[i] - 1, 1, b7_man_collect, &b, &last, &nr) == 0);
        }
        CHECK_MSG(a.s && b.s && strcmp(a.s, b.s) == 0, "manifest_in:\n%s\nmanifest_page one at a time:\n%s", a.s ? a.s : "", b.s ? b.s : "");
        CHECK(a.s && strstr(a.s, "8 y.sec.example.test NATIVE 1 24 1700000008 1 beta;") && strstr(a.s, "9 UPPER.test NATIVE 0 0 0 0;") && !strstr(a.s, ";5 "));
        CHECK(db_driver_sqlite3.scan_apex_in(c, ids, 6, b7_ap_text, &ap) == 0);
        for (size_t i = 0; i < 6; i++) CHECK(db_driver_sqlite3.scan_apex(c, &ids[i], b7_ap_text, &bp) == 0);
        CHECK_MSG(ap.s && bp.s && strcmp(ap.s, bp.s) == 0, "scan_apex_in:\n%s\none at a time:\n%s", ap.s ? ap.s : "", bp.s ? bp.s : "");
        CHECK(ap.s && strstr(ap.s, "10/0/28/ns.c1.test/2001:db8::5/") && strstr(ap.s, "10/0/1/ns1.other.test/192.0.2.1/"));      /* (glue, and the address outside the zone) */
        int64_t many[DB_IN_MAX + 1];
        for (size_t i = 0; i < DB_IN_MAX + 1; i++) many[i] = (int64_t)i + 1;
        sigbuf_t m = { 0 };
        CHECK(db_driver_sqlite3.manifest_in(c, many, DB_IN_MAX, b7_man_collect, &m) == 0 && m.s && strcmp(m.s, a.s ? a.s : "") != 0);
        CHECK(db_driver_sqlite3.manifest_in(c, many, 0, b7_man_collect, &m) == -1 && db_driver_sqlite3.manifest_in(c, many, DB_IN_MAX + 1, b7_man_collect, &m) == -1);
        CHECK(db_driver_sqlite3.scan_apex_in(c, many, 0, b7_ap_text, &m) == -1 && db_driver_sqlite3.scan_apex_in(c, many, DB_IN_MAX + 1, b7_ap_text, &m) == -1);
        CHECK(db_driver_sqlite3.scan_apex_in(c, many, DB_IN_MAX, b7_ap_text, &m) == 0);
        free(a.s); free(b.s); free(ap.s); free(bp.s); free(m.s);
    }

    /* lookups: the answers of a batch are those of one name at a time, with manifest_in and without it (manifest_page per zone) */
    static const char *const qs[] = { "www.a.sub.example.test.", "sub.example.test.", "mail.example.test.", "www.sec.example.test.", "www.y.sec.example.test.",
                                      "www.other.test.", "nothing.invalid.", "www.upper.test.", "c1.test.", "sub.example.test." };
    const size_t nq = sizeof(qs) / sizeof(qs[0]);
    sigbuf_t one = { 0 }, all = { 0 }, nomi = { 0 };
    CHECK(b7_lookups(&x, &si, qs, nq, false, &one));
    fd = db_driver_sqlite3;
    fd.manifest_in = b7_man_in;
    x.drv = &fd;
    g_b7_man_in = 0;
    CHECK(b7_lookups(&x, &si, qs, nq, true, &all));
    CHECK_MSG(g_b7_man_in == 1, "manifest_in calls for the batch: %u", g_b7_man_in);
    fd.manifest_in = NULL;
    CHECK(b7_lookups(&x, &si, qs, nq, true, &nomi));
    CHECK_MSG(one.s && all.s && nomi.s && strcmp(one.s, all.s) == 0 && strcmp(one.s, nomi.s) == 0, "one at a time: %s\ntogether: %s\nwithout manifest_in: %s", one.s, all.s, nomi.s);
    CHECK_MSG(one.s && strstr(one.s, "www.a.sub.example.test.=2/1/6/1700000002;") && strstr(one.s, "mail.example.test.=1/") && strstr(one.s, "www.sec.example.test.=0/") &&
              strstr(one.s, "www.y.sec.example.test.=8/1/24/1700000008;") && strstr(one.s, "www.other.test.=0/") && strstr(one.s, "nothing.invalid.=0/") &&
              strstr(one.s, "www.upper.test.=9/0/0/0;") && strstr(one.s, "c1.test.=10/"), "%s", one.s ? one.s : "");
    /* more than DB_IN_MAX candidates: batch_mapped() asks for them DB_IN_MAX at a time; the answers stay those of lookup_mapped() */
    {
        zinfo_t *zz = calloc(300, sizeof(*zz));
        zinfo_t **zp = calloc(300, sizeof(*zp));
        bool *mm = calloc(300, sizeof(*mm));
        CHECK(zz && zp && mm);
        if (zz && zp && mm) {
            for (int i = 0; i < 300; i++) {
                zz[i].id = 300 - i;                                         /* (descending: the order does not matter) */
                zp[i] = i % 7 == 3 ? NULL : &zz[i];
            }
            zp[299] = &zz[297];                                             /* (an id twice) */
            x.drv = &db_driver_sqlite3;
            CHECK(batch_mapped(&x, &si, zp, 300, mm) == 0);
            for (int i = 0; i < 300; i++) {
                bool want = true;
                if (zp[i]) CHECK(lookup_mapped(&x, &si, zp[i]->id, &want) == 0);
                CHECK_MSG(mm[i] == want, "zone %d (id %lld): %d, one by one %d", i, zp[i] ? (long long)zp[i]->id : 0LL, mm[i], want);
            }
            CHECK(!mm[299] && !mm[296] && mm[292]);                         /* (ids 3 and 4: other views only; 8: this view) */
        }
        free(zz);
        free(zp);
        free(mm);
    }
    /* a result row of an id that was not asked for is an error, no answer is picked */
    fd = db_driver_sqlite3;
    fd.manifest_in = b7_stray_man;
    x.drv = &fd;
    x.errtext[0] = '\0';
    {
        sigbuf_t s = { 0 };
        CHECK(!b7_lookups(&x, &si, qs, nq, true, &s));
        CHECK_MSG(strstr(x.errtext, "reading the version of a zone: the result has a row of domain id 424242, which was not asked for") != NULL, "%s", x.errtext);
        free(s.s);
    }
    /* a plain schema (no zone state): no stamp, no manifest_in */
    {
        db_schema_info_t plain = si;
        plain.has_zone_state = false;
        g_b7_man_in = 0;
        fd = db_driver_sqlite3;
        fd.manifest_in = b7_man_in;
        sigbuf_t s = { 0 };
        CHECK(b7_lookups(&x, &plain, qs, nq, true, &s) && g_b7_man_in == 0);
        CHECK(s.s && strstr(s.s, "www.y.sec.example.test.=8/0/0/0;"));
        free(s.s);
    }

    /* the names a fetch batch misses: one find_zones_nocase_in() for all of them, the same zones as one find_zone() each */
    x.map_view = NULL;
    x.fb = fb;
    fb->n = 0;
    fb_req(fb, 1, KDB_FETCH_FULL, "a.sub.example.test.", 0);
    fb_req(fb, 2, KDB_FETCH_FULL, "Upper.TEST.", 9);
    fb_req(fb, 3, KDB_FETCH_FULL, "gone.test.", 0);
    fb_req(fb, 4, KDB_FETCH_FULL, "c1.test", 0);
    fb_req(fb, 5, KDB_FETCH_FULL, "a.sub.example.test.", 0);                /* (the same zone twice: the second one fails, as before) */
    fb_req(fb, 6, KDB_FETCH_FULL, "example.test.", 77);                     /* (another domain id than the Backend's) */
    sigbuf_t r0 = { 0 }, r1 = { 0 }, r2 = { 0 };
    for (int variant = 0; variant < 3; variant++) {
        fd = db_driver_sqlite3;
        if (variant > 0) fd.find_zones_in = b7_none_in;                     /* (every name misses the first statement) */
        fd.find_zones_nocase_in = variant == 2 ? NULL : b7_nocase;
        fd.find_zone = b7_find;
        x.drv = &fd;
        g_b7_nocase = g_b7_find = 0;
        ctx_view_reset(&x);
        memset(fb->done, 0, sizeof(fb->done));
        CHECK(fetch_resolve(&x, &si) == 0);
        b7_resolved(&x, variant == 0 ? &r0 : variant == 1 ? &r1 : &r2);
        CHECK_MSG(variant == 0 ? g_b7_nocase == 1 && g_b7_find == 0 : variant == 1 ? g_b7_nocase == 1 && g_b7_find == 0 : g_b7_nocase == 0 && g_b7_find == 5,
                  "variant %d: %u find_zones_nocase_in, %u find_zone", variant, g_b7_nocase, g_b7_find);
    }
    CHECK_MSG(r0.s && r1.s && r2.s && strcmp(r0.s, r1.s) == 0 && strcmp(r0.s, r2.s) == 0, "together: %s\nmissed, at once: %s\nmissed, one by one: %s", r0.s, r1.s, r2.s);
    CHECK_MSG(r0.s && strcmp(r0.s, "0=3;1=9;2=F0;3=10;4=F0;5=F0;") == 0, "%s", r0.s ? r0.s : "");
    free(r0.s); free(r1.s); free(r2.s);

    /* the apex of the summaries of a fetch: scan_apex_in for DB_IN_MAX zones, the same apex as zone by zone and as the scan of the table; a zone with tags gets none */
    raw_exec(db, "INSERT INTO karidns_record_tags (record_id, location_tag, ecs_tag) VALUES (41, 'loc', NULL)");      /* (other.test) */
    db_driver_sqlite3.end_snapshot(c);
    CHECK(db_driver_sqlite3.begin_snapshot(c) == 0);
    sigbuf_t a0 = { 0 }, a1 = { 0 }, a2 = { 0 };
    x.fb = NULL;
    for (int variant = 0; variant < 3; variant++) {
        fd = db_driver_sqlite3;
        fd.scan_apex_in = variant == 1 ? NULL : b7_apex_in;
        fd.scan_apex = b7_apex_one;
        x.drv = &fd;
        x.fetch = variant != 2;                                             /* (2: a pass, the whole list: one scan of the table) */
        g_b7_apex_in = g_b7_apex_one = 0;
        ctx_view_reset(&x);
        CHECK(fd.list_zones(c, zone_cb, &x) == 0);
        x.has_ext = si.has_ext;
        for (size_t i = 0; i < x.nz; i++) {
            const int64_t id = x.zones[i].id;
            x.zones[i].want = x.zones[i].summary = variant == 2 ? id != 6 : id == 1 || id == 4 || id == 9 || id == 10;
        }
        CHECK(apex_gather(&x) == 0);
        sigbuf_t *g = variant == 0 ? &a0 : variant == 1 ? &a1 : &a2;
        for (size_t i = 0; i < x.nz; i++) {
            const int64_t id = x.zones[i].id;
            if (id == 1 || id == 4 || id == 9 || id == 10) b7_apex_text(&x.zones[i], g);
        }
        CHECK_MSG(variant == 0 ? g_b7_apex_in == 1 && g_b7_apex_one == 0 : variant == 1 ? g_b7_apex_one == 4 : g_b7_apex_one == 1 && g_b7_apex_in == 0,
                  "variant %d: %u scan_apex_in, %u scan_apex", variant, g_b7_apex_in, g_b7_apex_one);
    }
    CHECK_MSG(a0.s && a1.s && a2.s && strcmp(a0.s, a1.s) == 0 && strcmp(a0.s, a2.s) == 0, "at once: %s\nzone by zone: %s\nthe table: %s", a0.s, a1.s, a2.s);
    CHECK_MSG(a0.s && strstr(a0.s, "4 -;") && strstr(a0.s, "1 300/3600/3600 ns1.example.test.") && strstr(a0.s, "10 300/3600/1800 ns.c1.test."), "%s", a0.s ? a0.s : "");
    free(a0.s); free(a1.s); free(a2.s);
    /* a row of a zone that was not asked for is an error */
    fd = db_driver_sqlite3;
    fd.scan_apex_in = b7_stray_apex;
    x.drv = &fd;
    x.fetch = true;
    ctx_view_reset(&x);
    CHECK(fd.list_zones(c, zone_cb, &x) == 0);
    for (size_t i = 0; i < x.nz; i++) x.zones[i].want = x.zones[i].summary = x.zones[i].id == 1;
    x.errtext[0] = '\0';
    CHECK(apex_gather(&x) == EXIT_ERROR);
    CHECK_MSG(strstr(x.errtext, "domain id 424242, which was not asked for") != NULL, "%s", x.errtext);

    /* the summary of a fetch (mode 1) sends the apex with the NOTIFY addresses (tag 22): c1.test names ns1.other.test, whose A record is in other.test.  Before
     * 0.7 fetch_summary() sent tags 15..21 only, so a zone whose apex came from a fetch had no address for that name server. */
    x.drv = &db_driver_sqlite3;
    x.fetch = true;
    x.fetch_req = 4711;
    ctx_view_reset(&x);
    {
        int frc = db_driver_sqlite3.find_zone(c, "c1.test", zone_cb, &x);
        CHECK((frc == 0 || frc == DB_STOPPED) && x.nz == 1 && x.zones[0].id == 10);
    }
    x.has_ext = si.has_ext;
    if (x.nz == 1) {
        x.zones[0].want = true;
        {
            uint8_t drain[4096];                                            /* (what the parts above wrote to the stream) */
            while (recv(sv[1], drain, sizeof(drain), MSG_DONTWAIT) > 0) {}
        }
        CHECK(fetch_summary(&x, &si) == 0);
        const lapex_t *ap = x.zones[0].apex;
        CHECK(ap != NULL && ap->naddr_len == 6);
        static uint8_t sbody[KDB_MAX_BODY];
        uint8_t sbuf[4096];
        ssize_t got = recv(sv[1], sbuf, sizeof(sbuf), MSG_DONTWAIT);
        CHECK(got > 0);
        kdb_framer_t sfr;
        kdb_framer_init(&sfr, KDB_FROM_LOADER, sbody, sizeof(sbody));
        CHECK(got > 0 && kdb_framer_feed(&sfr, sbuf, (size_t)got) == KDB_OK);
        kdb_frame_t f;
        kdb_msg_t m;
        char why[KDB_REASON_LEN] = "";
        CHECK(kdb_framer_next(&sfr, &f) == KDB_OK && f.type == KDB_T_ZONE_BEGIN);
        CHECK_MSG(kdb_decode(&f, KDB_VIEWS_ANY, &m, why, sizeof(why)) == KDB_OK, "decode: %s", why);
        const kdb_zone_begin_t *zb = &m.u.zone_begin;
        CHECK(zb->request_id == 4711 && (zb->flags & KDB_ZF_SUMMARY) && zb->has_apex && zb->ns_count == 2 && zb->glue_len == 2 * 6 + 4 + 16);
        CHECK_MSG(zb->naddrs_len == 6 && zb->naddrs && ap && memcmp(zb->naddrs, lapex_naddr(ap), 6) == 0, "tag 22: %u octets", zb->naddrs_len);
        if (zb->naddrs_len == 6 && zb->naddrs) {
            /* index of ns1.other.test in tag 20 | type A | 192.0.2.1 */
            const char *nl = memchr(zb->ns_names, '\n', zb->ns_names_len);
            const unsigned want_idx = (nl && (size_t)(nl - zb->ns_names) == strlen("ns1.other.test.") && memcmp(zb->ns_names, "ns1.other.test.", 15) == 0) ? 0 : 1;
            static const uint8_t v4[4] = { 192, 0, 2, 1 };
            CHECK_MSG(zb->naddrs[0] == want_idx && zb->naddrs[1] == 1 && memcmp(zb->naddrs + 2, v4, 4) == 0, "tag 22: %02x %02x", zb->naddrs[0], zb->naddrs[1]);
        }
        CHECK(kdb_framer_next(&sfr, &f) == KDB_OK && f.type == KDB_T_ZONE_END);
    }

    db_driver_sqlite3.end_snapshot(c);
    ctx_view_reset(&x);
    db_driver_sqlite3.close(c);
    kdb_enc_free(&x.enc);
    pthread_mutex_destroy(&io->wlock);
    free(io);
    free(fb);
    close(sv[0]);
    close(sv[1]);
    sqlite3_close(db);
}

/* ------------------------------------------------------------------ 0.8 A10: the catalog zone producer (driver reads, the loader's catalog code) */
typedef struct { int64_t id[16]; char name[16][40]; char type[16][16]; char opt[16][80]; bool has_soa[16]; size_t n; bool stop_at_first; } catm_t;
static int catm_cb(void *ud, const db_member_row_t *r) {
    catm_t *m = ud;
    if (m->n < 16) {
        m->id[m->n] = r->zone.id;
        snprintf(m->name[m->n], sizeof(m->name[0]), "%s", r->zone.name ? r->zone.name : "(null)");
        snprintf(m->type[m->n], sizeof(m->type[0]), "%s", r->zone.type ? r->zone.type : "(null)");
        snprintf(m->opt[m->n], sizeof(m->opt[0]), "%s", r->options ? r->options : "(null)");
        m->has_soa[m->n] = r->zone.soa_content != NULL;
        m->n++;
    }
    return m->stop_at_first;
}
typedef struct { int64_t id[16]; char cat[16][40]; size_t n; bool stop; } catc_t;
static int catc_cb(void *ud, int64_t id, const char *cat) {
    catc_t *c = ud;
    if (c->n < 16) {
        c->id[c->n] = id;
        snprintf(c->cat[c->n], sizeof(c->cat[0]), "%s", cat ? cat : "(null)");
        c->n++;
    }
    return c->stop;
}
typedef struct { int64_t id[16]; size_t n; bool stop; } catp_t;
static int catp_cb(void *ud, const db_zone_row_t *r) {
    catp_t *c = ud;
    if (c->n < 16) c->id[c->n++] = r->id;
    return c->stop;
}

static void test_catalog_loader(void) {
    printf("catalog zone producer (0.8 A10): the driver reads, producer_read(), the stamp, the serial, the changes a catalog is made again for\n");
    char path[600];
    sqlite3 *db = make_db("cat.db", path, sizeof(path));
    char *ext = slurp(g_ext_path);
    CHECK(ext != NULL);
    if (!db || !ext) return;
    raw_exec(db, ext);
    free(ext);
    add_zone(db, 1, "cat.test", "PRODUCER");
    add_rec(db, 10, 1, "cat.test", "SOA", "ns1.cat.test host.cat.test 100 7200 3600 1209600 300", 300, -1, 0, NULL);
    add_rec(db, 11, 1, "cat.test", "NS", "invalid.", 300, -1, 0, NULL);
    add_rec(db, 12, 1, "version.cat.test", "TXT", "\"9\"", 300, -1, 0, NULL);          /* ignored */
    add_zone(db, 2, "m1.test", "MASTER");
    add_rec(db, 20, 2, "m1.test", "SOA", "ns1.m1.test h.m1.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    add_zone(db, 3, "m2.test", "MASTER");
    add_rec(db, 30, 3, "m2.test", "SOA", "ns1.m2.test h.m2.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    add_zone(db, 4, "n1.test", "NATIVE");
    add_rec(db, 40, 4, "n1.test", "SOA", "ns1.n1.test h.n1.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    add_zone(db, 5, "p2.test", "producer");                                            /* (the type in any case) */
    add_rec(db, 50, 5, "p2.test", "SOA", "ns1.p2.test h.p2.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    add_zone(db, 9, "up.test", "MASTER");
    add_rec(db, 90, 9, "up.test", "SOA", "ns1.up.test h.up.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    sqlf(db, "UPDATE domains SET catalog = 'cat.test.' WHERE id IN (2, 4, 5); UPDATE domains SET catalog = 'cat.test', options = '{\"producer\":{\"unique\":\"x\"}}' WHERE id = 3; UPDATE domains SET catalog = 'CAT.test' WHERE id = 9");
    char err[400];
    int rc = 0;
    db_conn_t *c = open_driver(path, 0, err, sizeof(err), &rc);
    CHECK(c != NULL && rc == 0);
    if (!c) return;
    const db_driver_t *D = &db_driver_sqlite3;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    /* the driver: the candidates of a catalog (the lower-case value of `catalog`, with the dot or without it: the comparison is exact so that the index of `catalog` is used, Q1; the name asked for may be in
     * any case), with the SOA and the options; the callback may stop; a name too long for a domain name has none.  up.test (id 9) has `CAT.test`: it is not found. */
    catm_t m;
    memset(&m, 0, sizeof(m));
    CHECK(D->scan_catalog_members(c, "cat.test", catm_cb, &m) == 0 && m.n == 4);
    CHECK(m.id[0] == 2 && m.id[1] == 3 && m.id[2] == 4 && m.id[3] == 5 && strcmp(m.opt[0], "(null)") == 0 && strstr(m.opt[1], "unique") && m.has_soa[0]);
    CHECK(strcmp(m.type[3], "producer") == 0);
    memset(&m, 0, sizeof(m));
    CHECK(D->scan_catalog_members(c, "CAT.TEST.", catm_cb, &m) == 0 && m.n == 4);
    memset(&m, 0, sizeof(m));
    m.stop_at_first = true;
    CHECK(D->scan_catalog_members(c, "cat.test.", catm_cb, &m) == DB_STOPPED && m.n == 1);
    char longname[1300];
    memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    memset(&m, 0, sizeof(m));
    CHECK(D->scan_catalog_members(c, longname, catm_cb, &m) == 0 && m.n == 0);
    catc_t catc;
    memset(&catc, 0, sizeof(catc));
    const int64_t ids[3] = { 2, 3, 99 };
    CHECK(D->scan_catalogs_in(c, ids, 3, catc_cb, &catc) == 0 && catc.n == 2 && catc.id[0] == 2 && strcmp(catc.cat[0], "cat.test.") == 0 && strcmp(catc.cat[1], "cat.test") == 0);
    memset(&catc, 0, sizeof(catc));
    catc.stop = true;
    CHECK(D->scan_catalogs_in(c, ids, 3, catc_cb, &catc) == DB_STOPPED && catc.n == 1);
    CHECK(D->scan_catalogs_in(c, ids, 0, catc_cb, &catc) == -1);
    catp_t catp;
    memset(&catp, 0, sizeof(catp));
    CHECK(D->scan_producers(c, catp_cb, &catp) == 0 && catp.n == 2 && catp.id[0] == 1 && catp.id[1] == 5);
    memset(&catp, 0, sizeof(catp));
    catp.stop = true;
    CHECK(D->scan_producers(c, catp_cb, &catp) == DB_STOPPED && catp.n == 1);

    /* the loader: producer_read() (no snapshot open: it opens one), the catalog, the stamp, the serial */
    ctx_t x;
    memset(&x, 0, sizeof(x));
    x.drv = D;
    x.conn = c;
    x.nthreads = 1;
    x.fetch = true;                                                                  /* (a read that keeps the members of the catalog for producers_affected(); the view's name is "") */
    zinfo_t z;
    memset(&z, 0, sizeof(z));
    z.id = 1;
    z.name = (char *)"cat.test";
    z.type = (char *)"PRODUCER";
    z.canon = (char *)"cat.test.";
    z.has_serial = true;
    lprod_t lp;
    CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat != NULL && lp.err == NULL && !x.snap_open);
    CHECK(pdns_catalog_n_members(lp.cat) == 3 && pdns_catalog_n_excluded(lp.cat) == 1 && pdns_catalog_n_ignored(lp.cat) == 1);        /* m1, m2 (unique x), p2; n1 is NATIVE; the version row */
    uint32_t dbs = 0;
    CHECK(pdns_catalog_db_serial(lp.cat, &dbs) && dbs == 100);
    /* the serial: the first catalog of the process, the same content again, a changed one, the Backend's version, the serial of the database ahead */
    uint32_t s1 = 0, s2 = 0, s3 = 0;
    bool ch = false;
    producer_serial(&x, &z, lp.cat, &s1, &ch);
    CHECK(ch && pdns_serial_gt(s1, 100));                                           /* the clock is above 100 */
    producer_serial(&x, &z, lp.cat, &s2, &ch);
    CHECK(!ch && s2 == s1);
    x.check = true;
    producer_serial(&x, &z, lp.cat, &s3, &ch);
    CHECK(ch && s3 == 100);                                                          /* --check: the serial of the database, nothing remembered */
    x.check = false;
    const uint64_t ms1 = pdns_catalog_member_stamp(lp.cat);
    pdns_catalog_free(lp.cat);
    free(lp.err);
    /* a member comes: the stamp and the serial move */
    add_zone(db, 6, "m3.test", "MASTER");
    add_rec(db, 60, 6, "m3.test", "SOA", "ns1.m3.test h.m3.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    sqlf(db, "UPDATE domains SET catalog = 'cat.test' WHERE id = 6");
    uint64_t ms2 = 0;
    CHECK(producer_stamp(&x, 1, "cat.test", &ms2) == 0 && ms2 != 0 && ms2 != ms1);
    CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat && pdns_catalog_n_members(lp.cat) == 4);
    z.g_ok = true;                                                                   /* the Backend has a version with a serial above this one: the catalog goes on from it */
    z.g_serial = s1 + 1000;
    producer_serial(&x, &z, lp.cat, &s3, &ch);
    CHECK(ch && pdns_serial_gt(s3, s1 + 1000));
    z.g_ok = false;
    pdns_catalog_free(lp.cat);
    free(lp.err);
    /* a catalog that cannot be made: no SOA (the zone is refused with the reason), a name that is no name */
    add_zone(db, 7, "nosoa.test", "PRODUCER");
    zinfo_t z7 = z;
    z7.id = 7;
    z7.name = (char *)"nosoa.test";
    CHECK(producer_read(&x, &z7, false, &lp) == 0 && lp.cat == NULL && lp.err && strstr(lp.err, "no enabled apex SOA"));
    free(lp.err);
    zinfo_t zb = z;
    zb.name = (char *)"";
    CHECK(producer_read(&x, &zb, false, &lp) == 0 && lp.cat == NULL && lp.err && strstr(lp.err, "not a valid domain name"));
    free(lp.err);
    zb.name = NULL;
    CHECK(producer_read(&x, &zb, false, &lp) == 0 && lp.cat == NULL && lp.err && strstr(lp.err, "NULL"));
    free(lp.err);
    /* the changes a catalog is made again for: a member that left, a domain that names the catalog now, an unrelated one; the catalog is known to this process by now */
    int64_t *aff = NULL;
    size_t naff = 0;
    int64_t chg1[1] = { 2 };
    ut_clock_held = dns_mono_ms() + 400;                                             /* (the bound for a big catalog is over; the clock stands still from here) */
    CHECK(producers_prime(&x) == 0);                                                 /* the producers of the source: cat.test, nosoa.test, p2.test; keeps their members */
    CHECK(producers_affected(&x, chg1, 1, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);
    free(aff);
    int64_t chg2[1] = { 4 };                                                         /* n1.test names the catalog (NATIVE): its row changed, so the catalog is looked at again */
    CHECK(producers_affected(&x, chg2, 1, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);
    free(aff);
    sqlf(db, "UPDATE domains SET catalog = NULL WHERE id = 4");
    CHECK(producers_affected(&x, chg2, 1, &aff, &naff) == 0 && naff == 0);
    int64_t chg3[1] = { 99 };
    CHECK(producers_affected(&x, chg3, 1, &aff, &naff) == 0 && naff == 0);
    /* a catalog of CAT_BIG members is made again at most once in CAT_REGEN_MS (an auto batch: H2) */
    x.batch_kind = KDB_BATCH_AUTO;
    add_zone(db, 8, "m4.test", "MASTER");
    add_rec(db, 80, 8, "m4.test", "SOA", "ns1.m4.test h.m4.test 1 7200 3600 1209600 300", 300, -1, 0, NULL);
    sqlf(db, "UPDATE domains SET catalog = 'cat.test' WHERE id = 8");
    CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat);                         /* (it is read, and the process now holds its members) */
    producer_serial(&x, &z, lp.cat, &s1, &ch);                                       /* ... and its version, made now */
    CHECK(ch);
    pdns_catalog_free(lp.cat);
    free(lp.err);
    CHECK(producers_affected(&x, chg1, 1, &aff, &naff) == 0 && naff == 0);          /* too soon: put off */
    CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 0);          /* ... and not yet due */
    ut_clock_held += 400;
    CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);          /* due: made without a change in the log */
    free(aff);
    CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 0);          /* (and once) */
    {   /* H2: the version is made now; a change comes at once.  An auto batch puts it off; a batch that was asked for does not (and one that waits is released by it) */
        CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat);
        producer_serial(&x, &z, lp.cat, &s1, &ch);
        pdns_catalog_free(lp.cat);
        free(lp.err);
        sqlf(db, "UPDATE domains SET options = '{}' WHERE id = 2");
        x.batch_kind = KDB_BATCH_AUTO;
        CHECK(producers_affected(&x, chg1, 1, &aff, &naff) == 0 && naff == 0);                  /* put off */
        x.batch_kind = KDB_BATCH_DIFF;
        CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);    /* karictl reload: made now, without waiting for the bound */
        free(aff);
        CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 0);
        CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat);
        producer_serial(&x, &z, lp.cat, &s1, &ch);
        pdns_catalog_free(lp.cat);
        free(lp.err);
        x.batch_kind = KDB_BATCH_DIFF;
        CHECK(producers_affected(&x, chg1, 1, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);   /* a change within the bound, in a load that was asked for: not put off */
        free(aff);
        /* H3: a read of the members that left the content as it was counts as the last one (record-only churn): an auto batch puts the next one off, and it comes when the bound is over */
        ut_clock_held += 400;
        uint64_t msx = 0;
        CHECK(producer_stamp(&x, 1, "cat.test", &msx) == 0);
        x.batch_kind = KDB_BATCH_AUTO;
        CHECK(producers_affected(&x, chg1, 1, &aff, &naff) == 0 && naff == 0);
        ut_clock_held += 400;
        CHECK(producers_affected(&x, NULL, 0, &aff, &naff) == 0 && naff == 1 && aff[0] == 1);
        free(aff);
        /* H1: the first drain sends an entry for each catalog of the view: st_late_prime() marks them all */
        CHECK(producers_prime(&x) == 0 && pc_any());
        x.st.nlate = 0;
        CHECK(st_late_prime(&x) == 0 && x.st.nlate == 3);
        bool allprime = true;
        for (size_t k = 0; k < x.st.nlate; k++) allprime &= x.st.late[k].prime && !x.st.late[k].force;
        CHECK(allprime);
        CHECK(st_late_prime(&x) == 0 && x.st.nlate == 3);                                      /* (once for each: no duplicate) */
        /* H1 race: a real change of a catalog after st_late_prime() in the same drain clears prime (the entry rescans the members), the other catalogs keep it */
        CHECK(st_late_add(&x, 1, false) == 0 && x.st.nlate == 3);
        bool p1 = true, others = true;
        for (size_t k = 0; k < x.st.nlate; k++) {
            if (x.st.late[k].id == 1) p1 = x.st.late[k].prime;
            else others &= x.st.late[k].prime;
        }
        CHECK(!p1 && others);
        free(x.st.late);
        x.st.late = NULL;
        x.st.nlate = x.st.clate = 0;
        x.batch_kind = KDB_BATCH_STARTUP;
    }
    {   /* the clock runs again, from where it stood */
        const int64_t held = ut_clock_held;
        ut_clock_held = 0;
        ut_clock_ahead = held - ut_mono_ms();
    }
    /* Q3: a catalog producer that is to be signed is refused (PRESIGNED metadata, or cryptokeys), not served unsigned; another zone with PRESIGNED is not refused for it */
    {
        pdns_opts_t po;
        memset(&po, 0, sizeof(po));
        char pb[200];
        const struct lprof *pf = NULL;
        pdns_zone_t *pz = pdns_zone_new("cat.test", &po);
        CHECK(pz != NULL);
        const db_meta_row_t mr = { 1, "PRESIGNED", "1", NULL };
        CHECK(pdns_zone_add_meta(pz, &mr) == 0);
        const char *why = zone_refusal(&x, &z, pz, KDB_ZK_PRIMARY, &pf, pb, sizeof(pb));
        CHECK(why && strstr(why, "a catalog producer cannot be signed") && strstr(why, "PRESIGNED"));
        zinfo_t zm = z;
        zm.type = (char *)"MASTER";
        why = zone_refusal(&x, &zm, pz, KDB_ZK_PRIMARY, &pf, pb, sizeof(pb));
        CHECK(!why || !strstr(why, "cannot be signed"));
        pdns_zone_free(pz);
        pz = pdns_zone_new("cat.test", &po);
        CHECK(pz != NULL);
        int64_t one = 1;
        x.keys = malloc(sizeof(one));
        CHECK(x.keys != NULL);
        x.keys[0] = one;
        x.nk = 1;
        why = zone_refusal(&x, &z, pz, KDB_ZK_PRIMARY, &pf, pb, sizeof(pb));
        CHECK(why && strstr(why, "a catalog producer cannot be signed") && strstr(why, "cryptokeys"));
        free(x.keys);
        x.keys = NULL;
        x.nk = 0;
        pdns_zone_free(pz);
        pz = pdns_zone_new("cat.test", &po);
        why = zone_refusal(&x, &z, pz, KDB_ZK_PRIMARY, &pf, pb, sizeof(pb));
        CHECK(!why || !strstr(why, "cannot be signed"));                                        /* (no keys, no PRESIGNED) */
        pdns_zone_free(pz);
    }
    /* the mapping of domains to views: the members of the view "va" are the domains without a row (p2) and those with a row for it (m1, m4) */
    sqlf(db, "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'vb'), (2, 'VA'), (3, 'vb'), (6, 'vb'), (8, 'va')");
    x.map_view = "va";
    CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat && pdns_catalog_n_members(lp.cat) == 3);
    pdns_catalog_free(lp.cat);
    free(lp.err);
    x.map_view = NULL;
    /* the serial an entry without a stamp carries (a plain source in the store protocol) */
    uint32_t es = 0;
    CHECK(producer_entry_serial(&x, &z, &es) == 0 && es != 0);
    /* M4: the serial of an entry of a plain pass is the serial the body gets (the same producer_serial() state): the first pass makes max(database, clock), and a body made from the same members
     * after it has no second move; a Backend that is ahead (the serial goes on from it) is the fetch with FETCH_REQ tag 10, so the entry and the body of one read agree */
    {
        uint32_t es2 = 0, bs = 0;
        bool bch = true;
        CHECK(producer_entry_serial(&x, &z, &es2) == 0 && es2 == es);                          /* (the same content: the same serial) */
        CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat);
        producer_serial(&x, &z, lp.cat, &bs, &bch);
        CHECK(!bch && bs == es);                                                                  /* (the body takes the serial the entry carried) */
        pdns_catalog_free(lp.cat);
        free(lp.err);
        sqlf(db, "UPDATE domains SET catalog = NULL WHERE id = 8");                              /* a member leaves: the entry and the body move together, once */
        CHECK(producer_entry_serial(&x, &z, &es2) == 0 && pdns_serial_gt(es2, es));
        CHECK(producer_read(&x, &z, false, &lp) == 0 && lp.cat);
        producer_serial(&x, &z, lp.cat, &bs, &bch);
        CHECK(!bch && bs == es2);
        pdns_catalog_free(lp.cat);
        free(lp.err);
    }
    /* L3: the producers that are gone are forgotten, so that pc_any() is false when the last is (the drain stops asking) */
    CHECK(pc_any());
    pc_forget("", 99);                                                                           /* (not known: nothing) */
    CHECK(pc_any());
    pc_forget("", 1);
    pc_forget("", 5);
    pc_forget("", 7);
    CHECK(!pc_any());
    producers_free(&x);
    D->close(c);
    sqlite3_close(db);
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "tests/db";
    snprintf(g_schema, sizeof(g_schema), "%s/pdns_schema.sqlite3.sql", dir);
    g_schema_sql = slurp(g_schema);
    if (!g_schema_sql) {
        printf("  [FAIL] cannot read %s\n", g_schema);
        return 1;
    }
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof(g_dir), "%s/karidns_dbsq_XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        printf("  [FAIL] cannot create a temporary directory\n");
        return 1;
    }
    printf("sqlite3 %s, driver tests in %s\n", sqlite3_libversion(), g_dir);
    test_open();
    test_paths();
    test_schema();
    test_rows();
    test_nul();
    test_column_types();
    test_zone_soa_cell_error();
    test_trusted_schema();
    test_scans();
    test_find_zone_index();
    test_scan_apex();
    test_scan_apex_glue();
    test_scan_apex_cross();
    test_zone_soa_rows();
    test_snapshot();
    test_busy();
    test_changes();
    test_poll_version();
    test_range_views();
    test_ext_tables();
    test_dump();
    test_failed_zones();
    test_requests_batch();
    test_server_id();
    test_status_entry();
    test_signer_wait();
    test_signer_cover();
    test_hot_part();
    test_check_mode();
    test_scan_failures();
    test_profiles_and_views();
    test_pool_snapshot_moved();
    test_pool_commit_fail();
    test_driver_faults();
    test_fetch_keep();
    snprintf(g_ext_path, sizeof(g_ext_path), "%s/../../db/karidns_ext.sqlite3.sql", dir);
    snprintf(g_audit_path, sizeof(g_audit_path), "%s/../../db/karidns_audit.sqlite3.sql", dir);
    test_writes();
    test_paged();
    test_review_d567();
    test_store_loader();
    test_signer_waiting_set();
    test_st_bad_id();
    test_signer_generation();
    test_store_big_messages();
    test_lookup();
    test_catalog_loader();
    test_scan_in();
    test_find_zones_classes();
    test_fetch_order();
    test_fetch_batch();
    test_fetch_bad_cells();
    test_bad_rows();
    test_bad_cells_many();
    test_refused_lines();
    test_unread_names();
    test_verdict_load();
    test_batch_mapped();
    test_batches_07();
    test_fetch_take();
    test_fetch_pick();
    test_manifest_rate();
    test_schema_versions();
    test_audit_actor();
    test_cli();
    free(g_schema_sql);
    rm_tree(g_dir);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

#else /* !KARIDNS_DB_SQLITE3 */

int main(void) {
    printf("SKIP: built without the SQLite3 driver (DB_DRIVERS lacks sqlite3)\n");
    return 0;
}

#endif
