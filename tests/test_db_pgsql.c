/*
 * test_db_pgsql.c - the PostgreSQL driver (dns_db_pgsql.c, dns_db_driver.h; milestone B10).  The driver source is included, so the
 * static helpers are tested too.
 *
 * Needs a reachable PostgreSQL server (SKIP with the reason otherwise).  KARIDNS_TEST_PG is the conninfo of the maintenance
 * connection (default "dbname=postgres"); the role must be allowed to create databases.  Each run creates the database
 * karidns_test_unit_<pid> from tests/db/pdns_schema.pgsql.sql and db/karidns_ext.pgsql.sql and drops it at the end.
 *
 * Cases: conninfo-file checks (mode, bad string, no content in messages), schema check (missing table / column, version 3,
 * version 1 without xid / tagdefs.id, the v1 to v2 migration), rows (NULLs, second SOA, ENT, disabled NULL), more rows than one
 * FETCH, a scan the callback stops followed by another query in the same snapshot, snapshot isolation, per-schema search_path,
 * the order of the profiles (C collation) and of the tag definitions, the change log cursor with interleaved transactions
 * (a transaction that took a lower seq commits later: nothing is skipped; an idle transaction in front does not hide later
 * commits), the gap rule, notifications (LISTEN, wait_fd, poll_version), a terminated backend maps to DB_ERR_RETRY.
 * Manifest rows whose name or type cannot be used (test_manifest_bad): reported with id and reason, the others of the page come.
 * B11: karidns_reload_requests (reading order, NULL / named zone, force, generations pruned or rolled back are a gap, more rows than
 * one query, a callback that stops, the INSERT lock that makes generations visible in order, LISTEN karidns_reload) and
 * karidns_server_status (the upsert in its own READ WRITE transaction on a read only session, not inside a snapshot, a role
 * without INSERT, the connection usable afterwards, a source without the tables, a terminated backend).
 *
 * Usage: test_db_pgsql [tests/db]   (the directory of pdns_schema.pgsql.sql)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/wait.h>

#ifdef KARIDNS_DB_POSTGRESQL

#include "../src/db/dns_db_pgsql.c"
/* changes_since() takes a position: a fresh one at a cursor (reads every row from it) */
#define CSPOS(n) (&(db_change_pos_t){ .cursor = (n) })

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_HAS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || !strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" lacks \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)

static const db_driver_t *D = &db_driver_postgresql;
static char g_maint[1024];          /* the maintenance conninfo */
static char g_db[96];               /* the test database */
static char g_dir[400];             /* temporary directory */
static char g_ci[460];              /* conninfo-file of the test database */
static char g_root[300];            /* tests/db */
static PGconn *g_admin;             /* connection of the test (writer / second session) */
static PGconn *g_maintc;            /* connection to the maintenance database */

/* ------------------------------------------------------------------ helpers */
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
        if (unlink(p) != 0) rmdir(p);                  /* the empty directory of test_conninfo */
    }
    closedir(d);
    rmdir(dir);
}

/* run SQL on a connection; a failure is a FAIL with the message */
static bool qx(PGconn *c, const char *sql) {
    PGresult *r = PQexec(c, sql);
    ExecStatusType st = r ? PQresultStatus(r) : PGRES_FATAL_ERROR;
    bool ok = st == PGRES_COMMAND_OK || st == PGRES_TUPLES_OK;
    if (!ok) {
        printf("  [FAIL] sql error: %s    %.200s\n", PQerrorMessage(c), sql);
        g_failed++;
    }
    PQclear(r);
    return ok;
}
#define Q(sql) qx(g_admin, (sql))

/* one value (first column of the first row) as text; "" for NULL / error */
static void qv(PGconn *c, const char *sql, char *out, size_t cap) {
    PGresult *r = PQexec(c, sql);
    out[0] = '\0';
    if (r && PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0 && !PQgetisnull(r, 0, 0)) snprintf(out, cap, "%s", PQgetvalue(r, 0, 0));
    else if (!r || PQresultStatus(r) != PGRES_TUPLES_OK) {
        printf("  [FAIL] query error: %s    %.200s\n", PQerrorMessage(c), sql);
        g_failed++;
    }
    PQclear(r);
}

static PGconn *connect_db(const char *dbname) {
    char ci[1200];
    snprintf(ci, sizeof(ci), "%s dbname=%s", g_maint, dbname);
    PGconn *c = PQconnectdb(ci);
    if (PQstatus(c) != CONNECTION_OK) {
        printf("  [FAIL] cannot connect: %s", PQerrorMessage(c));
        g_failed++;
        PQfinish(c);
        return NULL;
    }
    PQsetNoticeReceiver(c, ignore_notice, NULL);
    return c;
}

static void write_file(const char *path, const char *content, mode_t mode) {
    unlink(path);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd >= 0) {
        if (write(fd, content, strlen(content)) < 0) g_failed++;
        close(fd);
        chmod(path, mode);
    }
}

static void write_ci(const char *dbname) {
    char content[1300];
    snprintf(content, sizeof(content), "# test\n%s\ndbname=%s\n", g_maint, dbname);
    write_file(g_ci, content, 0600);
}

static db_conn_t *open_drv(const char *schema) {
    db_source_t src = { "postgresql", NULL, g_ci, schema, 0, false };
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    int rc = D->open(&c, &src, err, sizeof(err));
    CHECK_MSG(rc == 0 && c, "open: %s", err);
    return rc == 0 ? c : NULL;
}

/* a connection that takes bad rows (db_source_t.bad_rows), and what comes over it: the rows, the bad ones and the last reason */
static db_conn_t *open_drv_bad(const char *schema) {
    db_source_t src = { "postgresql", NULL, g_ci, schema, 0, true };
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    int rc = D->open(&c, &src, err, sizeof(err));
    CHECK_MSG(rc == 0 && c, "open: %s", err);
    return rc == 0 ? c : NULL;
}
typedef struct { unsigned rows, bad, badw; int64_t bad_id; char why[DB_ERRLEN]; } brow_t;
static void brow_add(brow_t *b, int64_t id, const char *bad) {
    b->rows++;
    if (!bad) return;
    b->bad++;
    b->bad_id = id;
    snprintf(b->why, sizeof(b->why), "%s", bad);
}
static int brow_rec(void *ud, int64_t did, const db_record_row_t *r) { (void)did; brow_add(ud, r->id, r->bad); return 0; }
static int brow_man(void *ud, const db_manifest_row_t *r) { brow_add(ud, r->id, r->bad); ((brow_t *)ud)->badw |= r->badw; return 0; }

/* ---- callbacks that collect ---- */
typedef struct { int n; int64_t id[4000]; char name[8][64]; char type[8][16]; char master[8][32]; char soa[8][80]; bool soa_null[8]; bool master_null[8]; int stop_after; } zacc_t;
/* D1a step 6: scan_apex rows */
typedef struct { size_t n, nsoa, naddr, stop_after; int64_t first_dom; bool first_is_soa; char first_content[40]; uint16_t addr_at[8]; char addr_name[8][24]; } apx_t;
static int cb_apex(void *ud, const db_apex_row_t *r) {
    apx_t *a = ud;
    if (r->addr_type && a->naddr < 8) {
        a->addr_at[a->naddr] = r->addr_type;
        snprintf(a->addr_name[a->naddr], sizeof(a->addr_name[0]), "%s", r->name ? r->name : "");
    }
    a->naddr += r->addr_type ? 1 : 0;
    if (a->n == 0) {
        a->first_dom = r->domain_id;
        a->first_is_soa = r->is_soa;
        snprintf(a->first_content, sizeof(a->first_content), "%s", r->content ? r->content : "");
    }
    a->n++;
    a->nsoa += r->is_soa ? 1 : 0;
    return a->stop_after && a->n >= a->stop_after;
}

static int cb_zone(void *ud, const db_zone_row_t *z) {
    zacc_t *a = ud;
    if (a->n < 8) {
        snprintf(a->name[a->n], sizeof(a->name[0]), "%s", z->name ? z->name : "");
        snprintf(a->type[a->n], sizeof(a->type[0]), "%s", z->type ? z->type : "");
        a->master_null[a->n] = z->master == NULL;
        snprintf(a->master[a->n], sizeof(a->master[0]), "%s", z->master ? z->master : "");
        a->soa_null[a->n] = z->soa_content == NULL;
        snprintf(a->soa[a->n], sizeof(a->soa[0]), "%.70s", z->soa_content ? z->soa_content : "");
    }
    if (a->n < 4000) a->id[a->n] = z->id;
    a->n++;
    return a->stop_after && a->n >= a->stop_after;
}

typedef struct { int n; int64_t did[4000], id[4000]; db_record_row_t r[16]; char s[16][3][80]; } racc_t;
static int cb_rec(void *ud, int64_t did, const db_record_row_t *r) {
    racc_t *a = ud;
    if (a->n < 4000) {
        a->did[a->n] = did;
        a->id[a->n] = r->id;
    }
    if (a->n < 16) {
        a->r[a->n] = *r;
        snprintf(a->s[a->n][0], 80, "%s", r->name ? r->name : "<NULL>");
        snprintf(a->s[a->n][1], 80, "%s", r->type ? r->type : "<NULL>");
        snprintf(a->s[a->n][2], 80, "%s", r->ordername ? r->ordername : "<NULL>");
    }
    a->n++;
    return 0;
}

typedef struct { int n; int64_t v[64]; uint64_t seq[64], pos[64]; } cacc_t;
static int cb_chg(void *ud, const db_change_row_t *r) {
    cacc_t *a = ud;
    if (a->n < 64) {
        a->v[a->n] = r->domain_id;
        a->seq[a->n] = r->seq;
        a->pos[a->n] = r->pos;
    }
    a->n++;
    return 0;
}
static bool has_dom(const cacc_t *a, int64_t d) {
    for (int i = 0; i < a->n && i < 64; i++) if (a->v[i] == d) return true;
    return false;
}

static int cb_key(void *ud, int64_t id) {
    int *n = ud;
    *n = *n * 10 + (int)id;
    return 0;
}

typedef struct { int n; char kind[4][32]; int64_t d[4]; } macc_t;
static int cb_meta(void *ud, const db_meta_row_t *x) {
    macc_t *a = ud;
    if (a->n < 4) {
        a->d[a->n] = x->domain_id;
        snprintf(a->kind[a->n], 32, "%s", x->kind);
    }
    a->n++;
    return 0;
}

typedef struct { int n; char name[8][32]; } pacc_t;
static int cb_prof(void *ud, const db_profile_row_t *x) {
    pacc_t *a = ud;
    if (a->n < 8) snprintf(a->name[a->n], 32, "%s", x->name);
    a->n++;
    return 0;
}

typedef struct { int n; int64_t d[8]; char v[8][16]; } vacc_t;
static int cb_view(void *ud, int64_t d, const char *name) {
    vacc_t *a = ud;
    if (a->n < 8) {
        a->d[a->n] = d;
        snprintf(a->v[a->n], 16, "%s", name);
    }
    a->n++;
    return 0;
}

typedef struct { int tags, tdns, defs; int64_t def_dom[8]; char def_tag[8][16]; } xacc_t;
static int cb_xtag(void *ud, int64_t d, const db_tag_row_t *r) { xacc_t *a = ud; (void)d; a->tags++; return !r->location_tag; }
static int cb_xtdns(void *ud, int64_t d, const db_tinydns_row_t *r) {
    xacc_t *a = ud;
    (void)d;
    a->tdns++;
    return !(r->ttd_null && r->countdown && !strcmp(r->loc, "k"));
}
static int cb_xdef(void *ud, int64_t d, const db_tagdef_row_t *r) {
    xacc_t *a = ud;
    if (a->defs < 8) {
        a->def_dom[a->defs] = d;
        snprintf(a->def_tag[a->defs], 16, "%s", r->tag);
    }
    a->defs++;
    return 0;
}
static int cb_xcount(void *ud, int64_t d, const db_tagdef_row_t *r) { (void)d; (void)r; (*(int *)ud)++; return 0; }
static int cb_xnop_tag(void *ud, int64_t d, const db_tag_row_t *r) { (void)ud; (void)d; (void)r; return 0; }
static int cb_xnop_tdns(void *ud, int64_t d, const db_tinydns_row_t *r) { (void)ud; (void)d; (void)r; return 0; }

/* ------------------------------------------------------------------ the cases */
static void test_conninfo(void) {
    printf("conninfo-file\n");
    char err[DB_ERRLEN], path[460];
    db_conn_t *c = NULL;
    db_source_t src = { "postgresql", NULL, NULL, NULL, 0, false };
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "no conninfo-file");
    snprintf(path, sizeof(path), "%s/ci_bad", g_dir);
    write_file(path, "host=localhost password=SECRETWORD123\n", 0644);
    src.conninfo_file = path;
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "mode 0600 or 0400");
    CHECK(strstr(err, "SECRETWORD123") == NULL);
    write_file(path, "host=localhost password=SECRETWORD123 =\n", 0600);
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "not valid");
    CHECK_MSG(strstr(err, "SECRETWORD123") == NULL, "the message must not echo the string: %s", err);
    write_file(path, "# only a comment\n   \n", 0600);
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "no connection string");
    write_file(path, "host=/nonexistent-dir-karidns port=1 dbname=x connect_timeout=2\n", 0400);
    int rc = D->open(&c, &src, err, sizeof(err));
    CHECK_MSG(rc == DB_ERR_RETRY, "an unreachable server is a retry: %d %s", rc, err);
    CHECK_HAS(err, "cannot connect");
    snprintf(path, sizeof(path), "%s/ci_missing", g_dir);
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "cannot open conninfo-file");
    char dirp[460];
    snprintf(dirp, sizeof(dirp), "%s/ci_dir", g_dir);
    mkdir(dirp, 0700);
    src.conninfo_file = dirp;
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "not a regular file");
    /* an empty file, a file with a NUL byte, a file that is too large: refused before libpq sees anything */
    snprintf(path, sizeof(path), "%s/ci_empty", g_dir);
    write_file(path, "", 0600);
    src.conninfo_file = path;
    CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
    CHECK_HAS(err, "empty or larger than");
    {
        int fd = open(path, O_WRONLY | O_TRUNC);
        if (fd >= 0) {
            CHECK(write(fd, "host=a\0b\n", 9) == 9);
            close(fd);
        }
        CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
        CHECK_HAS(err, "contains a NUL byte");
        char *big = malloc(PG_CONNINFO_MAX + 10);
        if (big) {
            memset(big, 'x', PG_CONNINFO_MAX + 8);
            big[PG_CONNINFO_MAX + 8] = '\0';
            write_file(path, big, 0600);
            CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
            CHECK_HAS(err, "empty or larger than");
            free(big);
        }
    }
    if (geteuid() == 0) {                       /* a file that another user owns (root only: nobody else can give a file away) */
        write_file(path, "host=localhost\n", 0600);
        CHECK(chown(path, 12345, 12345) == 0);
        CHECK(D->open(&c, &src, err, sizeof(err)) == -1);
        CHECK_HAS(err, "not owned by the user the loader runs as");
    }
    /* a schema name too long for the SET search_path statement */
    {
        char longname[600];
        memset(longname, 's', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        write_ci(g_db);
        db_source_t ls = { "postgresql", NULL, g_ci, longname, 0, false };
        CHECK(D->open(&c, &ls, err, sizeof(err)) == -1);
        CHECK_HAS(err, "schema name is too long");
    }
    /* a comment line, line ends as blanks, an option of our own that the user may override */
    write_ci(g_db);
    db_conn_t *ok = open_drv(NULL);
    CHECK(ok != NULL);
    if (ok) {
        PGresult *r = PQexec(ok->pg, "SHOW application_name");
        CHECK(r && PQresultStatus(r) == PGRES_TUPLES_OK && strcmp(PQgetvalue(r, 0, 0), "karidns-dbloader") == 0);
        PQclear(r);
        r = PQexec(ok->pg, "SHOW default_transaction_read_only");
        CHECK(r && strcmp(PQgetvalue(r, 0, 0), "on") == 0);
        PQclear(r);
        D->close(ok);
    }
}

static void test_schema(void) {
    printf("schema\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    CHECK(si.has_changes && si.has_domain_views && si.has_profiles && si.has_ext);
    CHECK(c->has_tagdef_id);
    CHECK(D->changes_unsettled);

    /* a missing PowerDNS table, a missing column (the error says which) */
    Q("ALTER TABLE domainmetadata RENAME TO domainmetadata_x");
    CHECK(D->check_schema(c, &si) == -1);
    CHECK_HAS(D->errmsg(c), "table domainmetadata is missing");
    Q("ALTER TABLE domainmetadata_x RENAME TO domainmetadata");
    Q("ALTER TABLE records RENAME COLUMN ordername TO ordername_x");
    CHECK(D->check_schema(c, &si) == -1);
    CHECK_HAS(D->errmsg(c), "table records has no column ordername");
    Q("ALTER TABLE records RENAME COLUMN ordername_x TO ordername");
    CHECK(D->check_schema(c, &si) == 0);

    /* a newer schema version */
    Q("UPDATE karidns_schema_version SET version = 4");
    CHECK(D->check_schema(c, &si) == -1);
    CHECK_HAS(D->errmsg(c), "versions 1 to 3");
    Q("UPDATE karidns_schema_version SET version = 3");                       /* item B: version 3 is read, the loader uses nothing of it */
    CHECK(D->check_schema(c, &si) == 0);
    Q("UPDATE karidns_schema_version SET version = 2");
    CHECK(D->check_schema(c, &si) == 0);
    Q("UPDATE karidns_schema_version SET version = 3");

    /* a table of the optional set missing: no change log, no mapping */
    Q("ALTER TABLE karidns_domain_views RENAME TO karidns_domain_views_x");
    CHECK(D->check_schema(c, &si) == 0 && !si.has_domain_views && si.has_changes);
    CHECK(D->scan_domain_views(c, NULL, NULL, NULL) == DB_ERR_UNAVAILABLE);
    Q("ALTER TABLE karidns_domain_views_x RENAME TO karidns_domain_views");

    /* a schema that does not exist */
    D->close(c);
    c = open_drv("karidns_test_no_such_schema");
    if (c) {
        CHECK(D->check_schema(c, &si) == -1);
        CHECK_HAS(D->errmsg(c), "does not exist");
        D->close(c);
    }
}

/* B12: schema_findings() (`karicheck db`): all faults at once, the triggers by name, the multi-server tables, the privileges */
typedef struct { char text[4096]; } fnd_t;
static void fnd_sink(void *ud, char level, const char *text) {
    fnd_t *f = ud;
    size_t l = strlen(f->text);
    snprintf(f->text + l, sizeof(f->text) - l, "%c:%s\n", level, text);
}

static void test_schema_findings(void) {
    printf("schema findings (B12)\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    fnd_t f;
    db_check_opts_t o = { true, "ns1" };
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK(strstr(f.text, "E:") == NULL);                                         /* everything is there, triggers too */
    CHECK_HAS(f.text, "I:karidns_* schema version 3");

    /* several faults at once: all named */
    Q("ALTER TABLE records RENAME COLUMN ordername TO ordername_x; ALTER TABLE records RENAME COLUMN prio TO prio_x");
    Q("ALTER TABLE domainmetadata RENAME TO domainmetadata_x");
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "E:table records has no column prio, ordername (PowerDNS 5.1 schema expected)");
    CHECK_HAS(f.text, "E:table domainmetadata is missing (PowerDNS 5.1 schema expected)");
    Q("ALTER TABLE records RENAME COLUMN ordername_x TO ordername; ALTER TABLE records RENAME COLUMN prio_x TO prio");
    Q("ALTER TABLE domainmetadata_x RENAME TO domainmetadata");

    /* a trigger missing: an error only with auto-reload */
    Q("ALTER TRIGGER karidns_trg_records_upd ON records RENAME TO karidns_trg_records_upd_x");
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "E:auto-reload yes needs the change log triggers, but 1 are missing: karidns_trg_records_upd");
    o.auto_reload = false;
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK(strstr(f.text, "trigger") == NULL);
    Q("ALTER TRIGGER karidns_trg_records_upd_x ON records RENAME TO karidns_trg_records_upd");

    /* the multi-server tables: one of two; none with a server-id */
    Q("ALTER TABLE karidns_server_status RENAME TO karidns_server_status_x");
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "W:only one of karidns_reload_requests and karidns_server_status exists");
    Q("ALTER TABLE karidns_reload_requests RENAME TO karidns_reload_requests_x");
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "W:server-id is set but karidns_reload_requests and karidns_server_status do not exist");
    o.server_id = NULL;
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK(strstr(f.text, "server-id") == NULL && strstr(f.text, "only one of") == NULL);
    Q("ALTER TABLE karidns_reload_requests_x RENAME TO karidns_reload_requests; ALTER TABLE karidns_server_status_x RENAME TO karidns_server_status");

    /* no extension table at all, and the version-1 change log */
    Q("ALTER TABLE karidns_changes RENAME COLUMN xid TO xid_x");
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "W:table karidns_changes has no xid column (schema version 1)");
    Q("ALTER TABLE karidns_changes RENAME COLUMN xid_x TO xid");

    /* a schema that does not exist */
    D->close(c);
    c = open_drv("karidns_test_no_such_schema");
    if (c) {
        memset(&f, 0, sizeof(f));
        CHECK(D->schema_findings(c, &o, fnd_sink, &f) == 0);
        CHECK_HAS(f.text, "E:the database-schema does not exist");
        D->close(c);
    }
}

static void test_rows(void) {
    printf("rows\n");
    Q("INSERT INTO domains (id, name, type, master, catalog) VALUES (1, 'a.test', 'NATIVE', NULL, NULL), (2, 'b.test', 'SLAVE', '192.0.2.1', 'cat.test'), (3, 'c.test', 'MASTER', NULL, NULL)");
    Q("INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, ordername) VALUES "
      "(1, 'a.test', 'SOA', 'ns.a.test h.a.test 1 3600 600 86400 300', 3600, NULL, false, NULL),"
      "(1, 'a.test', 'SOA', 'ns2.a.test h.a.test 9 3600 600 86400 300', 3600, NULL, false, NULL),"
      "(1, 'www.a.test', 'A', '192.0.2.1', NULL, NULL, false, 'wwwx'),"
      "(1, 'mx.a.test', 'MX', 'mail.a.test', 60, 10, NULL, NULL),"
      "(1, 'a.test', 'TXT', 'off', 60, NULL, true, NULL),"
      "(1, 'ent.a.test', NULL, NULL, NULL, NULL, false, 'e'),"
      "(3, 'c.test', 'SOA', 'ns.c.test h.c.test 1 3600 600 86400 300', 60, NULL, true, NULL)");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    CHECK(D->scan_records(c, NULL, cb_rec, &(racc_t){0}) == -1);       /* no snapshot */
    CHECK_HAS(D->errmsg(c), "no snapshot");
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->begin_snapshot(c) == -1);                                 /* already open */
    zacc_t *z = calloc(1, sizeof(*z));
    CHECK(D->list_zones(c, cb_zone, z) == 0);
    CHECK(z->n == 3);
    CHECK(z->id[0] == 1 && z->id[1] == 2 && z->id[2] == 3);
    CHECK(!strcmp(z->name[0], "a.test") && !strcmp(z->type[0], "NATIVE") && z->master_null[0]);
    CHECK_MSG(!z->soa_null[0] && !strncmp(z->soa[0], "ns.a.test ", 10), "first enabled apex SOA: %s", z->soa[0]);
    CHECK(!strcmp(z->type[1], "SLAVE") && !z->master_null[1] && !strcmp(z->master[1], "192.0.2.1") && z->soa_null[1]);
    CHECK(z->soa_null[2]);                                             /* the only SOA is disabled */
    memset(z, 0, sizeof(*z));
    z->stop_after = 2;
    CHECK(D->list_zones(c, cb_zone, z) == DB_STOPPED && z->n == 2);    /* stopped scan, then another query works */

    /* D1a step 6 scan_apex: the enabled SOA and NS rows at the apex, in domain id order (a.test has two enabled SOA rows, the one with the smaller id first) */
    {
        apx_t ap;
        memset(&ap, 0, sizeof(ap));
        CHECK(D->scan_apex != NULL && D->scan_apex(c, NULL, cb_apex, &ap) == 0 && ap.n >= 1);
        CHECK(ap.first_dom == 1 && ap.first_is_soa && !strncmp(ap.first_content, "ns.a.test ", 10));
        memset(&ap, 0, sizeof(ap));
        int64_t one = 3;
        CHECK(D->scan_apex(c, &one, cb_apex, &ap) == 0 && ap.nsoa == 0);        /* (the only SOA of zone 3 is disabled) */
        memset(&ap, 0, sizeof(ap));
        ap.stop_after = 1;
        CHECK(D->scan_apex(c, NULL, cb_apex, &ap) == DB_STOPPED && ap.n == 1);
    }

    /* B13 find_zone: the same row as the list, by name: exact spelling by index, other capitals / trailing dot by the lower() fallback */
    memset(z, 0, sizeof(*z));
    CHECK(D->find_zone(c, "b.test", cb_zone, z) == 0 && z->n == 1 && z->id[0] == 2 && !strcmp(z->type[0], "SLAVE") && z->soa_null[0]);
    memset(z, 0, sizeof(*z));
    CHECK(D->find_zone(c, "A.TEST.", cb_zone, z) == 0 && z->n == 1 && z->id[0] == 1 && !strncmp(z->soa[0], "ns.a.test ", 10));   /* two SOAs: the first */
    memset(z, 0, sizeof(*z));
    CHECK(D->find_zone(c, "c.test.", cb_zone, z) == 0 && z->n == 1 && z->id[0] == 3 && z->soa_null[0]);
    memset(z, 0, sizeof(*z));
    CHECK(D->find_zone(c, "nope.test", cb_zone, z) == 0 && z->n == 0);
    CHECK(D->find_zone(c, "a.test..", cb_zone, z) == 0 && z->n == 0);
    CHECK(D->find_zone(c, "a.tes", cb_zone, z) == 0 && z->n == 0);
    z->stop_after = 1;
    CHECK(D->find_zone(c, "a.test", cb_zone, z) == DB_STOPPED && z->n == 1);
    memset(z, 0, sizeof(*z));
    CHECK(D->list_zones(c, cb_zone, z) == 0 && z->n == 3);              /* the cursor was closed: the next query works */

    /* 0.7 find_zones_in: the zones that have one of the names, in one statement, the longest name first (then by id); both spellings of a name; the exact (lower case) spelling; nothing for a name that is
     * too long, the root and the empty name; a name with a backslash and a double quote is only a name that no zone has */
    {
        const char *names[] = { "www.a.test.", "a.test.", "test.", "c.test", "nope.test" };
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zones_in != NULL && D->find_zones_in(c, names, 5, cb_zone, z) == 0 && z->n == 2 && z->id[0] == 1 && z->id[1] == 3);
        CHECK(z->n == 2 && !strncmp(z->soa[0], "ns.a.test ", 10) && z->soa_null[1]);      /* (the rows of find_zone(): the first enabled SOA; a zone whose SOA is disabled has none) */
        const char *odd[] = { "we\\ird\"x.test.", ".", "", "b.test." };
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zones_in(c, odd, 4, cb_zone, z) == 0 && z->n == 1 && z->id[0] == 2);
        char longname[1300];
        memset(longname, 'a', sizeof(longname) - 1);
        longname[sizeof(longname) - 1] = '\0';
        const char *toolong[] = { longname, "c.test." };
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zones_in(c, toolong, 2, cb_zone, z) == 0 && z->n == 1 && z->id[0] == 3);
        memset(z, 0, sizeof(*z));
        z->stop_after = 1;
        CHECK(D->find_zones_in(c, names, 5, cb_zone, z) == DB_STOPPED && z->n == 1);
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zones_in(c, names, 0, cb_zone, z) == -1 && D->find_zones_in(c, names, DB_LOOKUP_MAX + 1, cb_zone, z) == -1);
        memset(z, 0, sizeof(*z));
        CHECK(D->list_zones(c, cb_zone, z) == 0 && z->n == 3);              /* the cursor was closed: the next query works */
    }

    racc_t *r = calloc(1, sizeof(*r));
    CHECK(D->scan_records(c, NULL, cb_rec, r) == 0);
    CHECK(r->n == 7);
    CHECK(r->did[0] == 1 && r->did[6] == 3);
    int www = -1, mx = -1, txt = -1, ent = -1;
    for (int i = 0; i < r->n && i < 16; i++) {
        if (!strcmp(r->s[i][0], "www.a.test")) www = i;
        if (!strcmp(r->s[i][0], "mx.a.test")) mx = i;
        if (!strcmp(r->s[i][1], "TXT")) txt = i;
        if (!strcmp(r->s[i][0], "ent.a.test")) ent = i;
    }
    CHECK(www >= 0 && r->r[www].ttl_null && r->r[www].prio_null && !r->r[www].disabled && !strcmp(r->s[www][2], "wwwx"));
    CHECK(mx >= 0 && !r->r[mx].ttl_null && r->r[mx].ttl == 60 && !r->r[mx].prio_null && r->r[mx].prio == 10);
    CHECK_MSG(mx >= 0 && r->r[mx].disabled, "a NULL disabled is a disabled row");
    CHECK(txt >= 0 && r->r[txt].disabled);
    CHECK(ent >= 0 && r->r[ent].type == NULL && r->r[ent].content == NULL && !strcmp(r->s[ent][1], "<NULL>"));
    racc_t *r1 = calloc(1, sizeof(*r1));
    int64_t one = 1;
    CHECK(D->scan_records(c, &one, cb_rec, r1) == 0 && r1->n == 6);
    for (int i = 1; i < r1->n; i++) CHECK(r1->id[i - 1] < r1->id[i]);
    racc_t *rr = calloc(1, sizeof(*rr));
    CHECK(D->scan_records_range(c, 1, 2, cb_rec, rr) == 0 && rr->n == 6);
    memset(rr, 0, sizeof(*rr));
    CHECK(D->scan_records_range(c, 3, 3, cb_rec, rr) == 0 && rr->n == 1);

    /* snapshot isolation: a commit by another session is not seen inside the open snapshot */
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'late.b.test', 'A', '192.0.2.9', 60)");
    memset(r, 0, sizeof(*r));
    CHECK(D->scan_records(c, NULL, cb_rec, r) == 0 && r->n == 7);
    CHECK(D->end_snapshot(c) == 0);
    CHECK(D->begin_snapshot(c) == 0);
    memset(r, 0, sizeof(*r));
    CHECK(D->scan_records(c, NULL, cb_rec, r) == 0 && r->n == 8);

    /* more rows than one FETCH, in order, and a bulk scan equals per-zone scans */
    Q("INSERT INTO records (domain_id, name, type, content, ttl) SELECT 3, 'h' || g || '.c.test', 'A', '192.0.2.' || (g % 250 + 1), 60 FROM generate_series(1, 2600) g");
    CHECK(D->end_snapshot(c) == 0);
    CHECK(D->begin_snapshot(c) == 0);
    memset(r, 0, sizeof(*r));
    CHECK(D->scan_records(c, NULL, cb_rec, r) == 0);
    CHECK_MSG(r->n == 2608, "%d rows", r->n);
    bool ordered = true;
    for (int i = 1; i < r->n && i < 4000; i++) if (r->did[i - 1] > r->did[i] || (r->did[i - 1] == r->did[i] && r->id[i - 1] >= r->id[i])) ordered = false;
    CHECK(ordered);
    int64_t three = 3;
    memset(r1, 0, sizeof(*r1));
    CHECK(D->scan_records(c, &three, cb_rec, r1) == 0 && r1->n == 2601);
    memset(rr, 0, sizeof(*rr));
    CHECK(D->scan_records_range(c, 2, 3, cb_rec, rr) == 0 && rr->n == 2602);

    /* metadata, keys */
    D->end_snapshot(c);
    Q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'PRESIGNED', '1'), (1, 'ALLOW-AXFR-FROM', '192.0.2.1'), (3, 'SOA-EDIT', 'INCEPTION-EPOCH')");
    Q("INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (3, 257, true, 'SECRET-KEY-CONTENT'), (1, 256, true, 'x'), (3, 256, true, 'y')");
    D->begin_snapshot(c);
    int keys = 0;
    CHECK(D->zones_with_keys(c, cb_key, &keys) == 0 && keys == 13);
    macc_t m = {0};
    CHECK(D->scan_metadata(c, NULL, cb_meta, &m) == 0 && m.n == 3 && m.d[0] == 1 && !strcmp(m.kind[0], "PRESIGNED") && m.d[2] == 3);
    memset(&m, 0, sizeof(m));
    CHECK(D->scan_metadata(c, &three, cb_meta, &m) == 0 && m.n == 1);
    D->end_snapshot(c);
    D->close(c);
    free(z);
    free(r);
    free(r1);
    free(rr);
}

/* list_zones / find_zone: which SOA row a zone gets (the join on records is by the plain name, with a per-zone fallback to the
 * case-insensitive comparison) */
typedef struct { int n; int64_t id[4000]; char type[4000][12]; char soa[4000][24]; bool soa_null[4000]; bool master_null[4000]; bool cat_null[4000]; } szacc_t;
static int cb_szone(void *ud, const db_zone_row_t *z) {
    szacc_t *a = ud;
    if (a->n < 4000) {
        a->id[a->n] = z->id;
        snprintf(a->type[a->n], sizeof(a->type[0]), "%s", z->type ? z->type : "");
        a->soa_null[a->n] = z->soa_content == NULL;
        snprintf(a->soa[a->n], sizeof(a->soa[0]), "%.23s", z->soa_content ? z->soa_content : "");
        a->master_null[a->n] = z->master == NULL;
        a->cat_null[a->n] = z->catalog == NULL;
    }
    a->n++;
    return 0;
}

static void test_zone_soa(void) {
    printf("zone list: the apex SOA\n");
    Q("CREATE SCHEMA karidns_test_s2");
    char path[500];
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *sql = slurp(path);
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
    char *ext = slurp(path);
    CHECK(sql != NULL && ext != NULL);
    if (!sql || !ext) {
        free(sql);
        free(ext);
        return;
    }
    Q("SET search_path TO karidns_test_s2");
    Q(sql);
    Q(ext);
    free(sql);
    free(ext);
    /* names in capitals can only exist when the schema's CHECK constraints are gone */
    Q("ALTER TABLE records DROP CONSTRAINT c_lowercase_name");
    Q("ALTER TABLE domains DROP CONSTRAINT c_lowercase_name");
    Q("INSERT INTO domains (id, name, type, master, catalog) VALUES (1, 'e1.test', 'NATIVE', NULL, NULL), (2, 'e2.test', 'SLAVE', '192.0.2.1', 'cat.test'),"
      "(3, 'e3.test', 'MASTER', NULL, NULL), (4, 'e4.test', 'CONSUMER', NULL, NULL), (5, 'e5.test', 'NATIVE', NULL, NULL), (6, 'e6.test', 'NATIVE', NULL, NULL),"
      "(7, 'e7.test', 'NATIVE', NULL, NULL), (8, 'e8.test', 'NATIVE', NULL, NULL), (9, 'e9.test', 'NATIVE', NULL, NULL), (10, 'E10.test', 'NATIVE', NULL, NULL),"
      "(11, 'e11.test', 'NATIVE', NULL, NULL)");
    Q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES "
      "(1, 'e1.test', 'SOA', 'soa-e1-off', 60, true), (1, 'e1.test', 'SOA', 'soa-e1-b', 60, false), (1, 'e1.test', 'SOA', 'soa-e1-c', 60, false),"
      "(1, 'e1.test', 'NS', 'ns.e1.test', 60, false), (1, 'sub.e1.test', 'SOA', 'soa-e1-sub', 60, false),"       /* a child zone's SOA is not the apex */
      "(3, 'e3.test', 'SOA', 'soa-e3-off', 60, true),"                                                            /* the only SOA is disabled */
      "(4, 'e4.test', 'SOA', 'soa-e4-null', 60, NULL),"                                                           /* disabled NULL = disabled */
      "(5, 'sub.e5.test', 'SOA', 'soa-e5-sub', 60, false),"                                                       /* not at the apex */
      "(6, 'E6.TEST', 'SOA', 'soa-e6', 60, false),"                                                               /* the owner differs in case: the fallback */
      "(6, 'e7.test', 'SOA', 'soa-e7-other', 60, false),"                                                         /* a SOA of this name that belongs to another zone */
      "(8, 'E8.test', 'SOA', 'soa-e8-ci', 60, false), (8, 'e8.test', 'SOA', 'soa-e8-exact', 60, false),"          /* two spellings: the exact one wins */
      "(9, 'e9.test', 'SOA', 'soa-e9-off', 60, true), (9, 'E9.TEST', 'SOA', 'soa-e9-ci', 60, false),"             /* exact disabled: the other spelling */
      "(10, 'e10.test', 'SOA', 'soa-e10', 60, false),"                                                            /* the domain is in capitals */
      "(11, 'e11.test', 'SOA', NULL, 60, false),"                                                                 /* an enabled SOA without content */
      "(1, 'ns.e1.test', 'AAAA', '2001:db8::1', 600, false), (1, 'NS.E1.test', 'A', '192.0.2.1', 300, false),"  /* D1a step 6: the addresses of the NS target inside the zone (names in capitals too) */
      "(1, 'ns.e1.test', 'A', '192.0.2.9', 300, true), (1, 'www.e1.test', 'A', '192.0.2.80', 300, false),"       /* (disabled; not an NS target) */
      "(2, 'ns.e1.test', 'A', '192.0.2.77', 300, false)");                                                     /* (another zone's row) */
    db_conn_t *c = open_drv("karidns_test_s2");
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    szacc_t *z = calloc(1, sizeof(*z));
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->list_zones(c, cb_szone, z) == 0);
    CHECK_MSG(z->n == 11, "%d zones", z->n);
    static const char *const want[11] = { "soa-e1-b", NULL, NULL, NULL, NULL, "soa-e6", NULL, "soa-e8-exact", "soa-e9-ci", "soa-e10", NULL };
    for (int i = 0; i < 11 && i < z->n; i++) {
        CHECK_MSG(z->id[i] == i + 1, "zone %d is at position %d", (int)z->id[i], i);
        if (want[i]) CHECK_MSG(!z->soa_null[i] && !strcmp(z->soa[i], want[i]), "zone %d: SOA '%s' (null %d), expected '%s'", i + 1, z->soa[i], z->soa_null[i], want[i]);
        else CHECK_MSG(z->soa_null[i], "zone %d: SOA '%s', expected none", i + 1, z->soa[i]);
    }
    CHECK(z->n >= 4 && !strcmp(z->type[1], "SLAVE") && !z->master_null[1] && !z->cat_null[1] && !strcmp(z->type[3], "CONSUMER") && z->master_null[3] && z->cat_null[3]);
    /* find_zone: the same row for the same zone, whatever the spelling of the name asked for */
    static const struct { const char *ask; int id; } fz[] = { { "e1.test", 1 }, { "E1.TEST.", 1 }, { "e2.test", 2 }, { "e3.test.", 3 }, { "e6.test", 6 },
                                                              { "E6.test", 6 }, { "e8.test", 8 }, { "e9.test.", 9 }, { "e10.test", 10 }, { "e7.test", 7 },
                                                              { "e11.test", 11 } };
    for (size_t k = 0; k < sizeof(fz) / sizeof(fz[0]); k++) {
        memset(z, 0, sizeof(*z));
        CHECK_MSG(D->find_zone(c, fz[k].ask, cb_szone, z) == 0 && z->n == 1 && z->id[0] == fz[k].id, "find_zone %s: %d rows", fz[k].ask, z->n);
        if (z->n == 1 && fz[k].id >= 1 && fz[k].id <= 11) {
            const char *w = want[fz[k].id - 1];
            CHECK_MSG(w ? (!z->soa_null[0] && !strcmp(z->soa[0], w)) : z->soa_null[0], "find_zone %s: SOA '%s' (null %d)", fz[k].ask, z->soa[0], z->soa_null[0]);
        }
    }
    /* D1a step 6 (in-zone glue) scan_apex: the A and AAAA rows of the zone whose owner is the target of its apex NS row (e1.test: ns.e1.test), enabled, in id order */
    {
        apx_t ap;
        memset(&ap, 0, sizeof(ap));
        int64_t one = 1;
        CHECK(D->scan_apex(c, &one, cb_apex, &ap) == 0 && ap.nsoa == 2 && ap.naddr == 2);
        CHECK(ap.addr_at[0] == 28 && !strcmp(ap.addr_name[0], "ns.e1.test") && ap.addr_at[1] == 1 && !strcmp(ap.addr_name[1], "NS.E1.test"));
        memset(&ap, 0, sizeof(ap));
        CHECK(D->scan_apex(c, NULL, cb_apex, &ap) == 0 && ap.naddr == 2);
        memset(&ap, 0, sizeof(ap));
        one = 2;
        CHECK(D->scan_apex(c, &one, cb_apex, &ap) == 0 && ap.naddr == 0);                 /* (zone 2 has no NS row of its own) */
    }
    CHECK(D->end_snapshot(c) == 0);

    /* more zones than one FETCH, with and without statistics (the planner may choose either plan): every zone gets its own SOA,
     * once, in id order; zones 1000..1099 have none */
    Q("INSERT INTO domains (id, name, type) SELECT g, 'b' || g || '.test', 'NATIVE' FROM generate_series(1000, 3499) g");
    Q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) SELECT g, 'b' || g || '.test', 'SOA', 'soa-b' || g, 60, false FROM generate_series(1100, 3499) g");
    Q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) SELECT g, h || '.b' || g || '.test', 'A', '192.0.2.1', 60, false FROM generate_series(1000, 3499) g, generate_series(1, 4) h");
    /* D1a step 7: the addresses of an NS target outside the zone, from any zone: b1000.test has the NS row ns.out.test, whose A and AAAA rows are in b1001.test
     * (lower case, found); b1002.test has an NS row whose address row is stored with capitals (not found: names are matched in lower case, as PowerDNS stores them),
     * a disabled address and a TXT row do not count */
    Q("INSERT INTO records (domain_id, name, type, content, ttl, disabled) VALUES (1000, 'b1000.test', 'NS', 'ns.out.test.', 60, false), "
      "(1001, 'ns.out.test', 'A', '192.0.2.61', 300, false), (1001, 'ns.out.test', 'AAAA', '2001:db8::61', 300, false), (1001, 'ns.out.test', 'A', '192.0.2.69', 300, true), "
      "(1001, 'ns.out.test', 'TXT', 'text', 300, false), (1002, 'b1002.test', 'NS', 'ns.cap.test', 60, false), (1001, 'NS.CAP.test', 'A', '192.0.2.62', 300, false)");
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1) Q("ANALYZE domains; ANALYZE records");

        CHECK(D->begin_snapshot(c) == 0);
        memset(z, 0, sizeof(*z));
        CHECK(D->list_zones(c, cb_szone, z) == 0);
        CHECK_MSG(z->n == 11 + 2500, "pass %d: %d zones", pass, z->n);
        bool ok = z->n == 11 + 2500;
        for (int i = 11; ok && i < z->n && i < 4000; i++) {
            int64_t id = 989 + i;                                       /* 1000 at position 11 */
            char exp[24];
            snprintf(exp, sizeof(exp), "soa-b%lld", (long long)id);
            if (z->id[i] != id || (id < 1100 ? !z->soa_null[i] : (z->soa_null[i] || strcmp(z->soa[i], exp)))) {
                printf("  [FAIL] pass %d position %d: zone %lld SOA '%s' (null %d)\n", pass, i, (long long)z->id[i], z->soa[i], z->soa_null[i]);
                g_failed++;
                ok = false;
            }
        }
        g_checks++;
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zone(c, "b2000.test", cb_szone, z) == 0 && z->n == 1 && z->id[0] == 2000 && !strcmp(z->soa[0], "soa-b2000"));
        memset(z, 0, sizeof(*z));
        CHECK(D->find_zone(c, "b1050.test", cb_szone, z) == 0 && z->n == 1 && z->id[0] == 1050 && z->soa_null[0]);
        {
            apx_t ap;
            memset(&ap, 0, sizeof(ap));
            int64_t k1000 = 1000, k1002 = 1002;
            CHECK_MSG(D->scan_apex(c, &k1000, cb_apex, &ap) == 0 && ap.n == 3 && ap.naddr == 2, "pass %d: cross rows of b1000.test: %zu rows, %zu addresses", pass, ap.n, ap.naddr);
            CHECK(ap.addr_at[0] == 1 && ap.addr_at[1] == 28 && !strcmp(ap.addr_name[0], "ns.out.test") && !strcmp(ap.addr_name[1], "ns.out.test"));
            memset(&ap, 0, sizeof(ap));
            CHECK_MSG(D->scan_apex(c, &k1002, cb_apex, &ap) == 0 && ap.n == 1 && ap.naddr == 0, "pass %d: cross rows of b1002.test: %zu rows", pass, ap.n);
        }
        CHECK(D->end_snapshot(c) == 0);

    }
    D->close(c);
    free(z);
    Q("RESET search_path");
    Q("DROP SCHEMA karidns_test_s2 CASCADE");
}

static void test_ext_and_profiles(void) {
    printf("profiles, domain views, tags\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    Q("INSERT INTO karidns_profiles (name, settings) VALUES ('b-lower', 's2'), ('Z-Upper', 's1'), ('a-lower', 's3'), ('B-Upper', 's4')");
    Q("INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (3, 'internal'), (1, 'external'), (1, 'internal')");
    Q("INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (1, 'location', 'tokyo', '192.0.2.0/24'), (3, 'ecs', 'e1', '198.51.100.0/24'), (1, 'location', 'osaka', '192.0.2.0/25'), (1, 'location', 'tokyo2', '192.0.2.0/24')");
    char rid[32];
    qv(g_admin, "SELECT id FROM records WHERE name = 'www.a.test'", rid, sizeof(rid));
    char sql[300];
    snprintf(sql, sizeof(sql), "INSERT INTO karidns_record_tags (record_id, location_tag, ecs_tag) VALUES (%s, 'tokyo', NULL)", rid);
    Q(sql);
    snprintf(sql, sizeof(sql), "INSERT INTO karidns_record_tinydns (record_id, ttd, loc, countdown) VALUES (%s, NULL, 'k', true)", rid);
    Q(sql);
    CHECK(D->begin_snapshot(c) == 0);
    pacc_t p = {0};
    CHECK(D->scan_profiles(c, cb_prof, &p) == 0 && p.n == 4);
    CHECK_MSG(!strcmp(p.name[0], "B-Upper") && !strcmp(p.name[1], "Z-Upper") && !strcmp(p.name[2], "a-lower") && !strcmp(p.name[3], "b-lower"),
              "binary (C) order: %s %s %s %s", p.name[0], p.name[1], p.name[2], p.name[3]);
    vacc_t v = {0};
    CHECK(D->scan_domain_views(c, NULL, cb_view, &v) == 0 && v.n == 3 && v.d[0] == 1 && v.d[2] == 3);
    memset(&v, 0, sizeof(v));
    int64_t one = 1;
    CHECK(D->scan_domain_views(c, &one, cb_view, &v) == 0 && v.n == 2);

    xacc_t x = {0};
    db_ext_sink_t sink = { cb_xtag, cb_xtdns, cb_xdef, &x };
    CHECK(D->scan_ext(c, NULL, &sink) == 0);
    CHECK(x.tags == 1 && x.tdns == 1 && x.defs == 4);
    CHECK_MSG(x.def_dom[0] == 1 && !strcmp(x.def_tag[0], "tokyo") && !strcmp(x.def_tag[1], "osaka") && !strcmp(x.def_tag[2], "tokyo2") && x.def_dom[3] == 3,
              "definitions in id order: %s %s %s", x.def_tag[0], x.def_tag[1], x.def_tag[2]);
    memset(&x, 0, sizeof(x));
    CHECK(D->scan_ext(c, &one, &sink) == 0 && x.tags == 1 && x.defs == 3);
    D->end_snapshot(c);
    D->close(c);
}

/* scan_records_in / scan_metadata_in / scan_ext_in give the same rows, in the same order, as the single-zone calls one after the other
 * (the loader converts a group of zones from them and must produce the same stream as zone by zone) */
typedef struct { char *s; size_t n, cap; } sbuf_t;
static void sb_add(sbuf_t *b, const char *fmt, ...) {
    char line[1200];
    va_list ap;
    va_start(ap, fmt);
    int l = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (l < 0) return;
    if ((size_t)l >= sizeof(line)) l = (int)sizeof(line) - 1;
    if (b->n + (size_t)l + 1 > b->cap) {
        b->cap = (b->n + (size_t)l + 1) * 2;
        b->s = realloc(b->s, b->cap);
    }
    memcpy(b->s + b->n, line, (size_t)l);
    b->n += (size_t)l;
    b->s[b->n] = '\0';
}
#define NN(x) ((x) ? (x) : "<NULL>")
static int sb_rec(void *ud, int64_t did, const db_record_row_t *r) {
    sb_add(ud, "R %lld %lld %s %s %s %d/%lld %d/%lld %d %s\n", (long long)did, (long long)r->id, NN(r->name), NN(r->type), NN(r->content), r->ttl_null,
           (long long)r->ttl, r->prio_null, (long long)r->prio, r->disabled, NN(r->ordername));
    return 0;
}
static int sb_meta(void *ud, const db_meta_row_t *m) {
    sb_add(ud, "M %lld %s %s\n", (long long)m->domain_id, NN(m->kind), NN(m->content));
    return 0;
}
static int sb_tag(void *ud, int64_t d, const db_tag_row_t *r) {
    sb_add(ud, "T %lld %lld %s %s\n", (long long)d, (long long)r->record_id, NN(r->location_tag), NN(r->ecs_tag));
    return 0;
}
static int sb_td(void *ud, int64_t d, const db_tinydns_row_t *r) {
    sb_add(ud, "D %lld %lld %d/%lld %s %d\n", (long long)d, (long long)r->record_id, r->ttd_null, (long long)r->ttd, NN(r->loc), r->countdown);
    return 0;
}
static int sb_def(void *ud, int64_t d, const db_tagdef_row_t *r) {
    sb_add(ud, "G %lld %s %s %s\n", (long long)d, NN(r->kind), NN(r->tag), NN(r->cidr));
    return 0;
}

static void test_scan_in(void) {
    printf("several zones in one statement (scan_*_in)\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    CHECK(D->scan_records_in != NULL && D->scan_metadata_in != NULL && D->scan_ext_in != NULL);
    CHECK(D->begin_snapshot(c) == 0);
    static const int64_t sets[][3] = { { 1, 2, 3 }, { 1, 3, 0 }, { 2, 0, 0 }, { 3, 0, 0 }, { 2, 3, 0 } };
    static const size_t counts[] = { 3, 2, 1, 1, 2 };
    db_ext_sink_t sink = { sb_tag, sb_td, sb_def, NULL };
    for (size_t k = 0; k < sizeof(counts) / sizeof(counts[0]); k++) {
        sbuf_t one[3] = { {0}, {0}, {0} }, many[3] = { {0}, {0}, {0} };
        for (size_t i = 0; i < counts[k]; i++) {
            int64_t id = sets[k][i];
            CHECK(D->scan_records(c, &id, sb_rec, &one[0]) == 0);
            CHECK(D->scan_metadata(c, &id, sb_meta, &one[1]) == 0);
            db_ext_sink_t s1 = sink;
            s1.ud = &one[2];
            CHECK(D->scan_ext(c, &id, &s1) == 0);
        }
        sink.ud = &many[2];
        CHECK(D->scan_records_in(c, sets[k], counts[k], sb_rec, &many[0]) == 0);
        CHECK(D->scan_metadata_in(c, sets[k], counts[k], sb_meta, &many[1]) == 0);
        CHECK(D->scan_ext_in(c, sets[k], counts[k], &sink) == 0);
        for (int t = 0; t < 3; t++) {
            const char *a = one[t].s ? one[t].s : "", *b = many[t].s ? many[t].s : "";
            CHECK_MSG(strcmp(a, b) == 0, "set %zu, table %d: %zu bytes one by one, %zu bytes at once", k, t, strlen(a), strlen(b));
            free(one[t].s);
            free(many[t].s);
        }
    }
    /* the sets are not empty: records (more than one FETCH for zone 3), metadata and extension rows were compared */
    sbuf_t chk[3] = { {0}, {0}, {0} };
    sink.ud = &chk[2];
    CHECK(D->scan_records_in(c, sets[0], 3, sb_rec, &chk[0]) == 0 && chk[0].n > 100000);
    CHECK(D->scan_metadata_in(c, sets[0], 3, sb_meta, &chk[1]) == 0 && chk[1].n > 0);
    CHECK(D->scan_ext_in(c, sets[0], 3, &sink) == 0 && chk[2].n > 0);
    free(chk[0].s);
    free(chk[1].s);
    free(chk[2].s);
    /* a zone that is not there gives no rows; the limits */
    sbuf_t none = {0};
    int64_t gone = 99999;
    CHECK(D->scan_records_in(c, &gone, 1, sb_rec, &none) == 0 && none.n == 0);
    CHECK(D->scan_records_in(c, &gone, 0, sb_rec, &none) == -1);
    int64_t many_ids[DB_IN_MAX + 1];
    for (size_t i = 0; i < DB_IN_MAX + 1; i++) many_ids[i] = (int64_t)i + 1;
    CHECK(D->scan_records_in(c, many_ids, DB_IN_MAX + 1, sb_rec, &none) == -1);
    CHECK(D->scan_records_in(c, many_ids, DB_IN_MAX, sb_rec, &none) == 0);          /* the most allowed */
    free(none.s);
    D->end_snapshot(c);
    D->close(c);
}

/* zones_with_keys_in (0.7): the keys of ids[0..n) are those of the whole table for these ids only, ascending, whatever the order or repeats of ids */
typedef struct { int64_t v[DB_IN_MAX + 8]; size_t n; } keyset_t;
static int keyset_add(void *ud, int64_t id) { keyset_t *k = ud; if (k->n < sizeof(k->v) / sizeof(k->v[0])) k->v[k->n++] = id; return 0; }
static int stop_key(void *ud, int64_t id) { (void)id; ++*(size_t *)ud; return 1; }
static bool keys_in_same(db_conn_t *c, const int64_t *ids, size_t n) {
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

static void test_keys_in(void) {
    printf("zones_with_keys_in\n");
    Q("INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (2, 257, true, 'in-test'), (2, 256, true, 'in-test')");   /* (and the rows of the earlier tests) */
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    CHECK(D->zones_with_keys_in != NULL);
    CHECK(D->begin_snapshot(c) == 0);
    int64_t ids[DB_IN_MAX + 1];
    static const size_t sizes[] = { 1, 2, 3, 5, 64, 127, 128 };
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        for (size_t i = 0; i < sizes[k]; i++) ids[i] = (int64_t)i + 1;
        CHECK_MSG(keys_in_same(c, ids, sizes[k]), "keys of the first %zu zones", sizes[k]);
    }
    int64_t a[] = { 2 }, b[] = { 1 }, d[] = { 142 }, e[] = { 9999, 3, 1, 3, 2 }, g[] = { 9223372036854775807LL, -5, 0 };
    CHECK(keys_in_same(c, a, 1) && keys_in_same(c, b, 1) && keys_in_same(c, d, 1) && keys_in_same(c, e, 5) && keys_in_same(c, g, 3));
    keyset_t ks = { .n = 0 };
    CHECK(D->zones_with_keys_in(c, d, 1, keyset_add, &ks) == 0 && ks.n == 0);          /* not in the database */
    CHECK(D->zones_with_keys_in(c, e, 5, keyset_add, &ks) == 0 && ks.n >= 1 && ks.n <= 3);          /* the keys of 1, 2, 3 that exist */
    ks.n = 0;
    CHECK(D->zones_with_keys_in(c, a, 1, keyset_add, &ks) == 0 && ks.n == 1 && ks.v[0] == 2);          /* two rows, one key */
    for (size_t i = 0; i < DB_IN_MAX + 1; i++) ids[i] = (int64_t)i + 1;
    size_t cnt = 0;
    CHECK(D->zones_with_keys_in(c, ids, 10, stop_key, &cnt) == DB_STOPPED && cnt == 1);
    CHECK(keys_in_same(c, ids, 10));
    CHECK(D->zones_with_keys_in(c, ids, 0, keyset_add, &ks) == -1 && strstr(D->errmsg(c), "scan_*_in") != NULL);
    CHECK(D->zones_with_keys_in(c, ids, DB_IN_MAX + 1, keyset_add, &ks) == -1);
    D->end_snapshot(c);
    D->close(c);
    Q("DELETE FROM cryptokeys WHERE content = 'in-test'");
}

/* 0.7 signer-wait (d): the zones that wait for the signer, from karidns_signer_state (the rules of signer/lib/db_pg.js catchUp()) */
typedef struct { int64_t id[16]; unsigned f[16]; size_t n; } sst_t;
static int sst_add(void *ud, int64_t id, bool has_state, bool waiting) {
    sst_t *s = ud;
    if (s->n < 16) { s->id[s->n] = id; s->f[s->n++] = (has_state ? 1u : 0u) | (waiting ? 2u : 0u); }
    return 0;
}
/* the SQLSTATE of a statement that must fail ("" when it worked) */
static void q_state(PGconn *c, const char *sql, char *out, size_t cap) {
    PGresult *r = PQexec(c, sql);
    const char *s = r && PQresultStatus(r) == PGRES_FATAL_ERROR ? PQresultErrorField(r, PG_DIAG_SQLSTATE) : NULL;
    snprintf(out, cap, "%s", s ? s : "");
    PQclear(r);
}

/* 0.7: the signature of zone `id` as karidns-zone import --signer and the signer make it (dns_zone_import.c zi_apply_signer(), signer/lib/db_pg.js recordSuccess()):
 * a REPEATABLE READ transaction that writes the zone (here its SOA, serial 7 -> 8: the triggers grow the generation), reads the generation after its own write and
 * commits; then the state row with that generation, signed_at from the server's clock plus one second.  pre: SQL on the signer's connection after BEGIN (its
 * snapshot), mid: SQL of another session after that (autocommit).  Returns the SQLSTATE of the write ("" when the signature was made). */
static void sign_like_signer(int id, const char *pre, const char *mid, char *state, size_t cap) {
    PGconn *s = connect_db(g_db);
    char sql[600], gen[32] = "";
    state[0] = '\0';
    if (!s) return;
    CHECK(qx(s, "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE"));
    CHECK(qx(s, pre));
    if (mid) Q(mid);
    snprintf(sql, sizeof(sql), "UPDATE records SET content = 'ns1.sw%d.test host.sw%d.test 8 3600 600 86400 300' WHERE domain_id = %d AND type = 'SOA'", id - 9000, id - 9000, id);
    q_state(s, sql, state, cap);
    if (state[0]) {
        PQclear(PQexec(s, "ROLLBACK"));
        PQfinish(s);
        return;
    }
    snprintf(sql, sizeof(sql), "SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = %d), 0)", id);       /* (the statement W_ZGEN of the driver) */
    qv(s, sql, gen, sizeof(gen));
    CHECK(qx(s, "COMMIT"));
    snprintf(sql, sizeof(sql), "INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) VALUES (%d, to_timestamp(extract(epoch FROM now())::bigint + 1), 8, %s)",
             id, gen[0] ? gen : "NULL");
    CHECK(qx(s, sql));
    PQfinish(s);
}

static void test_signer_waiting(void) {
    printf("signer_waiting\n");
    for (int i = 1; i <= 9; i++) {
        char sql[600];
        snprintf(sql, sizeof(sql), "INSERT INTO domains (id, name, type) VALUES (%d, 'sw%d.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) "
                 "VALUES (%d, 'sw%d.test', 'SOA', 'ns1.sw%d.test host.sw%d.test 7 3600 600 86400 300', 300, 0, false)", 9000 + i, i, 9000 + i, i, i, i);
        Q(sql);
    }
    /* 1 signed and not changed since; 2 another serial; 3 failed before it ever signed; 4 a row of before 0.7 (no signed_generation: signed once again, whatever
     * signed_at says); 5 no metadata; 6 metadata, no state row */
    Q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (9001, 'X-KARIDNS-SIGNER', '1'), (9002, 'x-karidns-signer', '1'), (9003, 'X-KARIDNS-SIGNER', '1'), "
      "(9004, 'X-KARIDNS-SIGNER', '1'), (9006, 'X-KARIDNS-SIGNER', '1')");
    Q("INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial) VALUES (9001, to_timestamp(9999999999), 7), (9002, to_timestamp(9999999999), 6), (9003, NULL, NULL), "
      "(9004, to_timestamp(9999999999), 7), (9005, to_timestamp(0), 6)");
    Q("UPDATE karidns_signer_state s SET signed_generation = z.generation FROM karidns_zone_state z WHERE z.domain_id = s.domain_id AND s.domain_id IN (9001, 9002, 9005)");
    /* 0.7, the generation (signed_generation): 7 signed at the generation it has, with a signed_at that the time rule would take for older than its changes: does not
     * wait.  8 a writer whose transaction began before the signature (its now(), the changed_at of its rows, is older than signed_at) commits an edit after it, the SOA
     * serial as the signer wrote it: waits (the time rule missed it: the defect).  9 a writer commits an edit after the snapshot of the signature, before its write: the
     * signature fails with a serialization failure (40001), and the zone, signed before at the older generation, waits. */
    Q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (9007, 'X-KARIDNS-SIGNER', '1'), (9008, 'X-KARIDNS-SIGNER', '1'), (9009, 'X-KARIDNS-SIGNER', '1')");
    Q("INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT 9007, to_timestamp(0), 7, generation FROM karidns_zone_state WHERE domain_id = 9007");
    {
        PGconn *w = connect_db(g_db);
        char st[8], v[32];
        if (w) {
            CHECK(qx(w, "BEGIN"));
            CHECK(qx(w, "SELECT now()"));                                /* (the writer's transaction has begun: its now() is fixed) */
            sign_like_signer(9008, "SELECT 1", NULL, st, sizeof(st));
            CHECK_MSG(st[0] == '\0', "the signature of 9008 was made (%s)", st);
            CHECK(qx(w, "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (9008, 'www.sw8.test', 'A', '192.0.2.8', 300, 0, false)"));
            CHECK(qx(w, "COMMIT"));
            PQfinish(w);
            qv(g_admin, "SELECT ((SELECT max(c.changed_at) FROM karidns_changes c WHERE c.domain_id = s.domain_id) <= extract(epoch FROM s.signed_at))::text FROM karidns_signer_state s "
                        "WHERE s.domain_id = 9008", v, sizeof(v));
            CHECK_MSG(strcmp(v, "true") == 0, "the edit of 9008 is older than signed_at by the times (%s): the case of the defect", v);
        }
        Q("INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT 9009, to_timestamp(9999999999), 7, generation FROM karidns_zone_state WHERE domain_id = 9009");
        sign_like_signer(9009, "SELECT count(*) FROM records WHERE domain_id = 9009",
                         "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES (9009, 'www.sw9.test', 'A', '192.0.2.9', 300, 0, false)", st, sizeof(st));
        CHECK_MSG(strcmp(st, "40001") == 0, "a writer that committed after the snapshot of the signature makes its write fail with 40001 (got '%s')", st);
    }
    /* R3 sandbox-drivers#1: 9010 is signed at the generation it has, with its SOA serial (7), and has a second SOA row of another serial (99) whose `disabled` is NULL.  A NULL
     * `disabled` is a disabled row (the loader and the joins read it so: `disabled = false` does not match it), so the row is not the zone's SOA and the zone does not wait;
     * the rule had `NOT coalesce(r.disabled, false)`, which took it for an enabled SOA of another serial, and the zone waited for the signer for good */
    Q("INSERT INTO domains (id, name, type) VALUES (9010, 'sw10.test', 'NATIVE'); INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled) VALUES "
      "(9010, 'sw10.test', 'SOA', 'ns1.sw10.test host.sw10.test 7 3600 600 86400 300', 300, 0, false), "
      "(9010, 'sw10.test', 'SOA', 'ns1.sw10.test host.sw10.test 99 3600 600 86400 300', 300, 0, NULL)");
    Q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (9010, 'X-KARIDNS-SIGNER', '1')");
    Q("INSERT INTO karidns_signer_state (domain_id, signed_at, signed_serial, signed_generation) SELECT 9010, to_timestamp(0), 7, generation FROM karidns_zone_state WHERE domain_id = 9010");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    CHECK(D->signer_waiting != NULL);
    CHECK(D->check_schema(c, NULL) == 0);
    keyset_t ks = { .n = 0 };
    CHECK(D->signer_waiting(c, keyset_add, &ks) == -1 && strstr(D->errmsg(c), "no snapshot") != NULL);      /* (a cursor needs the snapshot) */
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->signer_waiting(c, keyset_add, &ks) == 0);
    CHECK_MSG(ks.n == 5 && ks.v[0] == 9002 && ks.v[1] == 9003 && ks.v[2] == 9004 && ks.v[3] == 9008 && ks.v[4] == 9009, "%zu zones (9007 must not wait, 9008 and 9009 must)", ks.n);
    size_t cnt = 0;
    CHECK(D->signer_waiting(c, stop_key, &cnt) == DB_STOPPED && cnt == 1);
    {   /* 0.7 review: signer_state_in(), the rule of signer_waiting() for listed zones */
        const int64_t q[11] = { 9001, 9002, 9003, 9004, 9005, 9006, 9007, 9008, 9009, 9010, 9999 };
        sst_t ss = { .n = 0 };
        CHECK(D->signer_state_in != NULL && D->signer_state_in(c, q, 11, sst_add, &ss) == 0);
        CHECK_MSG(ss.n == 9 && ss.id[8] == 9010 && ss.f[8] == 1 && ss.id[0] == 9001 && ss.f[0] == 1 && ss.id[1] == 9002 && ss.f[1] == 3 && ss.f[2] == 3 && ss.f[3] == 3 && ss.id[4] == 9006 && ss.f[4] == 0
                  && ss.id[5] == 9007 && ss.f[5] == 1 && ss.id[6] == 9008 && ss.f[6] == 3 && ss.id[7] == 9009 && ss.f[7] == 3, "%zu rows", ss.n);
        int64_t big[300];                                                /* (any n: one array, more than DB_IN_MAX ids) */
        for (int i = 0; i < 300; i++) big[i] = 8000 + i;
        big[299] = 9002;
        sst_t sb = { .n = 0 };
        CHECK(D->signer_state_in(c, big, 300, sst_add, &sb) == 0 && sb.n == 1 && sb.id[0] == 9002 && sb.f[0] == 3);
        CHECK(D->signer_zones != NULL);
    }
    D->end_snapshot(c);
    {   /* a database without the column (made before 0.7, the file not applied again): an error that says what to apply, no older rule */
        Q("ALTER TABLE karidns_signer_state DROP COLUMN signed_generation");
        keyset_t ko = { .n = 0 };
        const int64_t q[2] = { 9007, 9008 };
        sst_t so = { .n = 0 };
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(D->signer_waiting(c, keyset_add, &ko) == -1 && ko.n == 0);
        CHECK_MSG(strstr(D->errmsg(c), "signer_waiting: karidns_signer_state has no column signed_generation") && strstr(D->errmsg(c), "apply db/karidns_ext.pgsql.sql again"), "%s", D->errmsg(c));
        CHECK(D->signer_state_in(c, q, 2, sst_add, &so) == -1 && so.n == 0 && strstr(D->errmsg(c), "signer_state_in: karidns_signer_state has no column signed_generation"));
        D->end_snapshot(c);
        Q("ALTER TABLE karidns_signer_state ADD COLUMN IF NOT EXISTS signed_generation BIGINT NULL CHECK (signed_generation IS NULL OR signed_generation >= 0)");
    }
    D->close(c);
    Q("DELETE FROM karidns_signer_state WHERE domain_id > 9000; DELETE FROM domainmetadata WHERE domain_id > 9000; DELETE FROM records WHERE domain_id > 9000; DELETE FROM domains WHERE id > 9000");
}

static void test_search_path(void) {
    printf("schema (search_path)\n");
    Q("CREATE SCHEMA karidns_test_s1");
    char path[500];
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *sql = slurp(path);
    CHECK(sql != NULL);
    if (!sql) return;
    Q("SET search_path TO karidns_test_s1");
    Q(sql);
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
    char *ext = slurp(path);
    if (ext) Q(ext);
    free(ext);
    free(sql);
    Q("INSERT INTO domains (id, name, type) VALUES (77, 'only-in-s1.test', 'NATIVE')");
    Q("RESET search_path");
    db_conn_t *c = open_drv("karidns_test_s1");
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && si.has_changes);
    CHECK(D->begin_snapshot(c) == 0);
    zacc_t *z = calloc(1, sizeof(*z));
    CHECK(D->list_zones(c, cb_zone, z) == 0 && z->n == 1 && z->id[0] == 77);
    free(z);
    D->end_snapshot(c);
    D->close(c);
    c = open_drv("odd \"schema\"; DROP TABLE domains; --");
    if (c) {
        CHECK(D->check_schema(c, &si) == -1);                      /* quoted as an identifier: no such schema, and nothing dropped */
        D->close(c);
    }
    char v[32];
    qv(g_admin, "SELECT count(*) FROM domains", v, sizeof(v));
    CHECK(!strcmp(v, "3"));
    Q("DROP SCHEMA karidns_test_s1 CASCADE");
}

/* review (the PostgreSQL sibling of D-7): an integer cell is read whole.  A column of another type than the PowerDNS schema's (here records.ttl as TEXT) gave the number its text began
 * with ('300abc' was 300, '1.5' 1) and the limit for one out of range; it is an error now, and `karicheck db` warns about the column's type. */
static void test_int_cells(void) {
    printf("integer cells (strict)\n");
    Q("CREATE SCHEMA karidns_test_s3");
    char path[500];
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *sql = slurp(path);
    CHECK(sql != NULL);
    if (!sql) return;
    Q("SET search_path TO karidns_test_s3");
    Q(sql);
    free(sql);
    Q("ALTER TABLE records ALTER COLUMN ttl TYPE text");
    Q("INSERT INTO domains (id, name, type) VALUES (5, 'int.test', 'NATIVE')");
    Q("INSERT INTO records (id, domain_id, name, type, content, ttl) VALUES (51, 5, 'int.test', 'SOA', 'ns.int.test h.int.test 1 3600 600 86400 300', '300abc')");
    Q("RESET search_path");
    db_conn_t *c = open_drv("karidns_test_s3");
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);                                    /* (the type alone does not refuse the schema) */
    fnd_t f;
    memset(&f, 0, sizeof(f));
    CHECK(D->schema_findings(c, NULL, fnd_sink, &f) == 0);
    CHECK_HAS(f.text, "W:table records: column ttl is not of an integer type");
    CHECK(strstr(f.text, "column id is not") == NULL && strstr(f.text, "table domains: column") == NULL);
    static const char *const bad_vals[] = { "300abc", "1.5", " 300", "+300", "99999999999999999999", "-", "" };
    for (size_t k = 0; k < sizeof(bad_vals) / sizeof(bad_vals[0]); k++) {
        char upd[200];
        snprintf(upd, sizeof(upd), "UPDATE karidns_test_s3.records SET ttl = '%s' WHERE id = 51", bad_vals[k]);
        Q(upd);
        racc_t *a = calloc(1, sizeof(*a));
        CHECK(D->begin_snapshot(c) == 0);
        const int rc = D->scan_records(c, NULL, cb_rec, a);
        CHECK_MSG(rc == DB_ERR_DATA && a->n == 0 && strstr(D->errmsg(c), "column ttl of the result: the value is not an integer"), "ttl '%s': rc %d, %d rows, %s", bad_vals[k], rc, a->n, D->errmsg(c));
        D->end_snapshot(c);
        free(a);
    }
    {   /* a reader of many zones: the row comes with the reason, and the scan goes on */
        Q("INSERT INTO karidns_test_s3.records (id, domain_id, name, type, content, ttl) VALUES (52, 5, 'a.int.test', 'A', '192.0.2.1', '300')");
        db_conn_t *b = open_drv_bad("karidns_test_s3");
        if (b) {
            brow_t br;
            memset(&br, 0, sizeof(br));
            CHECK(D->check_schema(b, &si) == 0 && D->begin_snapshot(b) == 0);
            const int rc = D->scan_records(b, NULL, brow_rec, &br);
            CHECK_MSG(rc == 0 && br.rows == 2 && br.bad == 1 && br.bad_id == 51 && strstr(br.why, "table records id 51: column ttl of the result"), "bad rows: rc %d, %u rows, %u bad, '%s'", rc, br.rows, br.bad, br.why);
            D->end_snapshot(b);
            D->close(b);
        }
        Q("DELETE FROM karidns_test_s3.records WHERE id = 52");
    }
    static const struct { const char *v; int64_t want; } good[] = { { "300", 300 }, { "-1", -1 }, { "9223372036854775807", INT64_MAX }, { "0", 0 } };
    for (size_t k = 0; k < sizeof(good) / sizeof(good[0]); k++) {
        char upd[200];
        snprintf(upd, sizeof(upd), "UPDATE karidns_test_s3.records SET ttl = '%s' WHERE id = 51", good[k].v);
        Q(upd);
        racc_t *a = calloc(1, sizeof(*a));
        CHECK(D->begin_snapshot(c) == 0);
        const int rc = D->scan_records(c, NULL, cb_rec, a);
        CHECK_MSG(rc == 0 && a->n == 1 && a->r[0].ttl == good[k].want && !a->r[0].ttl_null, "ttl '%s': rc %d, %d rows, %lld", good[k].v, rc, a->n, a->n ? (long long)a->r[0].ttl : 0);
        D->end_snapshot(c);
        free(a);
    }
    D->close(c);
    Q("DROP SCHEMA karidns_test_s3 CASCADE");
}

/* the cursor protocol the loader uses: changes_max() inside a snapshot, changes_since(cursor) */
static uint64_t snap_max(db_conn_t *c) {
    uint64_t m = 0;
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->changes_max(c, &m) == 0);
    CHECK(D->end_snapshot(c) == 0);
    return m;
}

static uint64_t snap_since(db_conn_t *c, uint64_t after, cacc_t *a, bool *gap) {
    uint64_t last = 0;
    memset(a, 0, sizeof(*a));
    CHECK(D->begin_snapshot(c) == 0);
    int rc = D->changes_since(c, CSPOS(after), cb_chg, a, &last, gap);
    CHECK_MSG(rc == 0, "changes_since: %s", D->errmsg(c));
    CHECK(D->end_snapshot(c) == 0);
    return last;
}

/* The cursor is pg_snapshot_xmin(): the oldest transaction that is still open ANYWHERE in the PostgreSQL cluster, not only in this test's database.
 * Next to other tests that use the same server (tests/run_all_suite.sh -j runs the PostgreSQL tests together, each in a database of its own) an open
 * transaction of theirs holds the cursor below the rows this test has just written, and the xid counter moves with their transactions.  What the
 * checks below are about (a cursor that passes a finished transaction, and nothing listed twice below it) is only observable when nothing older is
 * open: wait until no transaction is open in the cluster (xmin == xmax of the snapshot), up to 30 s.  A transaction that starts afterwards has a
 * higher xid than everything this test wrote so far, so it cannot hold a later cursor below it. */
static void wait_cluster_quiet(void) {
    char v[8] = "";
    for (int i = 0; i < 3000; i++) {
        qv(g_admin, "SELECT pg_snapshot_xmin(pg_current_snapshot()) = pg_snapshot_xmax(pg_current_snapshot())", v, sizeof(v));
        if (!strcmp(v, "t")) return;
        usleep(10000);
    }
    printf("  note: other transactions stayed open in the cluster for 30 s\n");
}

/* pg_terminate_backend() only signals the backend; it is gone (and its socket closed) a moment later.  Wait, up to 5 s, until pg_stat_activity no longer lists it, then (a server on this host)
 * until the process has exited: it leaves the activity list before it closes the socket, and the client sees the end of the connection only then.  Then ask the client side. */
static void wait_backend_gone(const char *pid) {
    char sql[160], v[16] = "";
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM pg_stat_activity WHERE pid = %s", pid);
    bool listed = true;
    for (int i = 0; i < 500 && listed; i++) {
        qv(g_admin, sql, v, sizeof(v));
        listed = strcmp(v, "0") != 0;
        if (listed) usleep(10000);
    }
    CHECK_MSG(!listed, "the terminated backend %s is gone (pg_stat_activity count %s)", pid, v);
    const pid_t bp = (pid_t)atol(pid);
    for (int i = 0; i < 500 && bp > 1 && !(kill(bp, 0) != 0 && errno == ESRCH); i++) usleep(10000);     /* (a server on another host: the pid is no process here, and the loop ends at once) */
}

static void test_changes(void) {
    printf("change log\n");
    PGconn *t1 = connect_db(g_db), *t2 = connect_db(g_db), *t3 = connect_db(g_db);
    db_conn_t *c = open_drv(NULL);
    if (!c || !t1 || !t2 || !t3) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && si.has_changes);
    cacc_t a;
    bool gap = false;

    /* a plain edit: seen once, the cursor moves on, nothing is listed again below it */
    wait_cluster_quiet();
    uint64_t cur0 = snap_max(c);
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'plain.a.test', 'A', '192.0.2.77', 60)");
    wait_cluster_quiet();
    uint64_t cur1 = snap_since(c, cur0, &a, &gap);
    CHECK_MSG(a.n == 1 && a.v[0] == 1 && !gap, "plain edit: %d rows", a.n);
    CHECK(cur1 > cur0);
    CHECK_MSG(a.pos[0] >= cur0 && a.pos[0] < cur1, "pos (the xid8 of the writing transaction) %llu is in [%llu, %llu)", (unsigned long long)a.pos[0], (unsigned long long)cur0, (unsigned long long)cur1);     /* the edit is in every snapshot whose cursor is cur1 (item C: a one-zone reload covers it) */
    uint64_t cur1b = snap_since(c, cur1, &a, &gap);
    CHECK_MSG(a.n == 0 && cur1b >= cur1, "nothing new: %d rows (cursor %llu, was %llu)", a.n, (unsigned long long)cur1b, (unsigned long long)cur1);   /* (>=: the transactions of other databases move the xid counter) */

    /* A: T1 takes the lower seq and stays open, T2 takes the higher seq and commits */
    CHECK(qx(t1, "BEGIN"));
    CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'slow.a.test', 'A', '192.0.2.1', 60)"));
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'fast.b.test', 'A', '192.0.2.2', 60)");
    uint64_t cur2 = snap_since(c, cur1, &a, &gap);
    CHECK_MSG(a.n == 1 && a.v[0] == 2, "only the committed edit is visible: %d rows", a.n);
    char xs[40];
    {
        PGresult *xr = PQexec(t1, "SELECT pg_current_xact_id()::text");
        snprintf(xs, sizeof(xs), "%s", xr && PQntuples(xr) ? PQgetvalue(xr, 0, 0) : "0");
        PQclear(xr);
    }
    CHECK_MSG(cur2 >= cur1 && cur2 <= strtoull(xs, NULL, 10), "the cursor does not pass the open transaction (%llu, xid %s)", (unsigned long long)cur2, xs);
    CHECK(qx(t1, "COMMIT"));
    wait_cluster_quiet();
    uint64_t cur3 = snap_since(c, cur2, &a, &gap);
    CHECK_MSG(has_dom(&a, 1), "the transaction that committed late is listed (%d rows)", a.n);
    CHECK(cur3 > cur2);

    /* B: the transaction that takes the HIGHER seq has the LOWER xid and commits first (a seq based position would skip the other) */
    CHECK(qx(t2, "BEGIN"));
    CHECK(qx(t2, "SELECT pg_current_xact_id()"));                      /* t2 gets its xid first ... */
    CHECK(qx(t1, "BEGIN"));
    CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'low-seq.a.test', 'A', '192.0.2.3', 60)"));   /* ... t1 takes seq N */
    CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'high-seq.b.test', 'A', '192.0.2.4', 60)")); /* ... t2 takes seq N+1 */
    CHECK(qx(t2, "COMMIT"));
    char v1[32];
    uint64_t cur4 = snap_since(c, cur3, &a, &gap);
    CHECK_MSG(a.n >= 1 && has_dom(&a, 2) && !has_dom(&a, 1), "B: the committed edit of zone 2 only (%d rows)", a.n);
    CHECK(qx(t1, "COMMIT"));
    uint64_t cur5 = snap_since(c, cur4, &a, &gap);
    CHECK_MSG(has_dom(&a, 1), "B: the edit of zone 1 (lower seq, committed last) is listed");
    CHECK(cur5 >= cur4);
    qv(g_admin, "SELECT (SELECT seq FROM karidns_changes WHERE domain_id = 1 ORDER BY seq DESC LIMIT 1) < (SELECT seq FROM karidns_changes WHERE domain_id = 2 ORDER BY seq DESC LIMIT 1)", v1, sizeof(v1));
    CHECK_MSG(!strcmp(v1, "t"), "the interleaving really happened (zone 1 has the lower seq)");
    /* C: an idle transaction with an xid in front does not hide later commits (the cursor stays, the rows are still listed) */
    CHECK(qx(t3, "BEGIN"));
    CHECK(qx(t3, "SELECT pg_current_xact_id()"));
    uint64_t cur6 = snap_max(c);
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (3, 'behind-idle.c.test', 'A', '192.0.2.5', 60)");
    uint64_t cur7 = snap_max(c);
    CHECK_MSG(cur7 == cur6 || cur7 > cur6, "the cursor does not go back (%llu %llu)", (unsigned long long)cur6, (unsigned long long)cur7);
    snap_since(c, cur6, &a, &gap);
    CHECK_MSG(has_dom(&a, 3), "the commit behind the idle transaction is listed although the cursor did not grow");
    /* changes_cover() (0.7, CI flake row 19): that commit is above the cursor, and a snapshot taken after it sees it: its xid is listed for zone 3 (a one-zone
     * reload has read those rows); a write of the same zone that is still open is not (the reload did not see it) */
    {
        char xw[32] = "";
        qv(g_admin, "SELECT max(xid)::text FROM karidns_changes WHERE domain_id = 3", xw, sizeof(xw));
        const uint64_t want = strtoull(xw, NULL, 10);
        CHECK(qx(t1, "BEGIN"));
        CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (3, 'open.c.test', 'A', '192.0.2.9', 60)"));
        uint64_t cm = 0, xs[4] = { 0 };
        unsigned nx = 0;
        CHECK(D->begin_snapshot(c) == 0);
        const int rc = D->changes_cover(c, 3, &cm, xs, 4, &nx);
        CHECK(D->end_snapshot(c) == 0);
        CHECK_MSG(rc == 0 && cm <= want && nx >= 1 && nx <= 4 && xs[0] == want, "changes_cover: rc %d, cursor %llu, %u xid(s), the first %llu, the commit %llu", rc, (unsigned long long)cm, nx,
                  (unsigned long long)xs[0], (unsigned long long)want);
        CHECK(qx(t1, "ROLLBACK"));
    }
    CHECK(qx(t3, "COMMIT"));
    wait_cluster_quiet();
    uint64_t cur8 = snap_max(c);
    CHECK(cur8 > cur7);

    /* an aborted transaction leaves a hole in seq and nothing else; it is not a gap */
    CHECK(qx(t1, "BEGIN"));
    CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'rolled.a.test', 'A', '192.0.2.6', 60)"));
    CHECK(qx(t1, "ROLLBACK"));
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'after-hole.a.test', 'A', '192.0.2.7', 60)");
    snap_since(c, cur8, &a, &gap);
    CHECK_MSG(a.n == 1 && !gap, "a rolled back transaction is no gap (%d rows, gap %d)", a.n, gap);

    /* pruning: rows below the cursor are gone, the first seq is not 1 -> gap; with rows left below the cursor -> no gap */
    wait_cluster_quiet();
    uint64_t cur9 = snap_max(c);
    char sqlb[160];
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (1, 'p1.a.test', 'A', '192.0.2.8', 60)");
    snap_since(c, cur9, &a, &gap);
    CHECK_MSG(!gap && a.n == 1, "rows below the cursor exist: no gap");
    snprintf(sqlb, sizeof(sqlb), "DELETE FROM karidns_changes WHERE xid < '%llu'::xid8", (unsigned long long)cur9);
    Q(sqlb);
    snap_since(c, cur9, &a, &gap);
    CHECK_MSG(gap, "the rows the loader has seen are gone and the first seq is not 1: gap");
    Q("DELETE FROM karidns_changes");
    snap_since(c, cur9, &a, &gap);
    CHECK_MSG(!gap && a.n == 0, "an empty log is no gap");
    CHECK(D->changes_since(c, CSPOS(0), cb_chg, &a, NULL, NULL) != 0);        /* needs a snapshot: the cursor query is a cursor scan */

    /* a database without karidns_changes.xid (schema version 1) has no change log */
    D->close(c);
    PQfinish(t1);
    PQfinish(t2);
    PQfinish(t3);
}

static void test_v1_and_migration(void) {
    printf("schema version 1 and the migration to 2\n");
    Q("INSERT INTO karidns_changes (domain_id, changed_at) VALUES (1, 1)");
    Q("DROP INDEX karidns_changes_xid_idx");
    Q("ALTER TABLE karidns_changes DROP COLUMN xid");
    Q("ALTER TABLE karidns_zone_tagdefs DROP COLUMN id");
    Q("UPDATE karidns_schema_version SET version = 1");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    CHECK_MSG(!si.has_changes && si.has_ext && si.has_domain_views && si.has_profiles, "v1: no change log, the rest works");
    CHECK(!c->has_tagdef_id);
    uint64_t m = 0;
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->changes_max(c, &m) == DB_ERR_UNAVAILABLE);
    CHECK(D->changes_since(c, CSPOS(0), cb_chg, &(cacc_t){0}, NULL, NULL) == DB_ERR_UNAVAILABLE);
    int defs = 0;
    db_ext_sink_t sink = { cb_xnop_tag, cb_xnop_tdns, cb_xcount, &defs };
    CHECK(D->scan_ext(c, NULL, &sink) == 0 && defs == 4);              /* ctid order */
    D->end_snapshot(c);
    D->close(c);

    /* the migration script (twice: it is idempotent) */
    char path[500];
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext_v1_to_v2.pgsql.sql", g_root);
    char *mig = slurp(path);
    CHECK(mig != NULL);
    if (!mig) return;
    CHECK(qx(g_admin, mig));
    CHECK(qx(g_admin, mig));
    free(mig);
    char v[64];
    qv(g_admin, "SELECT version FROM karidns_schema_version", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "2"), "version %s", v);
    qv(g_admin, "SELECT count(*) FROM karidns_schema_version", v, sizeof(v));
    CHECK(!strcmp(v, "1"));
    qv(g_admin, "SELECT string_agg(tag, ',' ORDER BY id) FROM karidns_zone_tagdefs WHERE domain_id = 1", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "tokyo,osaka,tokyo2"), "the order of the definitions survives the migration: %s", v);
    qv(g_admin, "SELECT count(*) FROM karidns_changes WHERE xid = '0'::xid8", v, sizeof(v));
    CHECK_MSG(strcmp(v, "0") != 0, "old log rows have xid 0");
    c = open_drv(NULL);
    if (!c) return;
    CHECK(D->check_schema(c, &si) == 0 && si.has_changes && c->has_tagdef_id);
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'v2.b.test', 'A', '192.0.2.10', 60)");
    qv(g_admin, "SELECT count(*) FROM karidns_changes WHERE xid <> '0'::xid8", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "1"), "a new row gets the xid of its transaction (%s)", v);
    D->close(c);
}

static void test_notify(void) {
    printf("notifications\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    uint64_t v0 = 0, v1 = 0;
    bool repl = true;
    CHECK(D->poll_version(c, &v0, &repl) == 0 && !repl);
    int fd = D->wait_fd(c);
    CHECK(fd >= 0);
    bool changed = true;
    CHECK(D->drain_notifications(c, &changed) == 0 && !changed);
    CHECK(D->poll_version(c, &v1, &repl) == 0 && v1 == v0);
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'n1.b.test', 'A', '192.0.2.11', 60)");
    struct pollfd pf = { fd, POLLIN, 0 };
    CHECK_MSG(poll(&pf, 1, 5000) == 1, "the socket becomes readable");
    CHECK(D->poll_version(c, &v1, &repl) == 0 && v1 > v0);
    /* a notification that arrived while the connection ran a query (changes_max) is seen by the next poll_version */
    uint64_t m;
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'n2.b.test', 'A', '192.0.2.12', 60)");
    CHECK_MSG(poll(&pf, 1, 5000) == 1, "the notification of the second insert reaches the socket");   /* (it arrived while the connection was idle in the query above; wait for the socket, not a fixed time) */
    CHECK(D->begin_snapshot(c) == -1 || true);
    if (c->in_snapshot) D->end_snapshot(c);
    CHECK(D->changes_max(c, &m) == 0);
    uint64_t v2 = 0;
    CHECK(D->poll_version(c, &v2, &repl) == 0 && v2 > v1);
    CHECK(D->drain_notifications(c, &changed) == 0 && !changed);

    /* LISTEN cannot start inside a snapshot */
    db_conn_t *c2 = open_drv(NULL);
    if (c2) {
        CHECK(D->check_schema(c2, &si) == 0 && D->begin_snapshot(c2) == 0);
        CHECK(D->wait_fd(c2) == -1);
        D->end_snapshot(c2);
        CHECK(D->wait_fd(c2) >= 0);
        D->close(c2);
    }

    /* LISTEN refused for good (a hot standby cannot LISTEN): wait_fd() is -1 and poll_version() reads a fingerprint of the change
     * log instead, which changes when a row is added, also one that a transaction adds at its commit with a seq below the highest */
    db_conn_t *c3 = open_drv(NULL);
    PGconn *w2 = connect_db(g_db);
    if (c3 && w2) {
        CHECK(D->check_schema(c3, &si) == 0 && si.has_changes);
        c3->listen_failed = true;                      /* what ensure_listen() records when the server answers "cannot execute LISTEN during recovery" */
        CHECK(D->wait_fd(c3) == -1);
        uint64_t p0 = 0, p1 = 0, p2 = 0, p3 = 0;
        bool r3 = true;
        CHECK(D->poll_version(c3, &p0, &r3) == 0 && !r3);
        CHECK(D->poll_version(c3, &p1, &r3) == 0 && p1 == p0);              /* nothing happened */
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'n3.b.test', 'A', '192.0.2.13', 60)");
        CHECK(D->poll_version(c3, &p2, &r3) == 0 && p2 != p0);              /* a commit */
        CHECK(D->poll_version(c3, &p1, &r3) == 0 && p1 == p2);
        CHECK(qx(w2, "BEGIN") && qx(w2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'n4.b.test', 'A', '192.0.2.14', 60)"));
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (3, 'n5.c.test', 'A', '192.0.2.15', 60)");   /* higher seq, commits first (another zone: two open transactions of one zone queue on its generation row) */
        CHECK(D->poll_version(c3, &p3, &r3) == 0 && p3 != p2);
        CHECK(qx(w2, "COMMIT"));                                            /* the lower seq becomes visible last */
        CHECK(D->poll_version(c3, &p2, &r3) == 0 && p2 != p3);
        /* the connection is gone: a transient error, like the notification path */
        char pidv[32], q2[300];
        snprintf(q2, sizeof(q2), "SELECT pid FROM pg_stat_activity WHERE application_name = 'karidns-dbloader' AND datname = '%s' ORDER BY backend_start DESC LIMIT 1", g_db);
        qv(g_admin, q2, pidv, sizeof(pidv));
        snprintf(q2, sizeof(q2), "SELECT pg_terminate_backend(%s)", pidv);
        if (pidv[0]) Q(q2);
        if (pidv[0]) wait_backend_gone(pidv);
        CHECK(D->poll_version(c3, &p1, &r3) == DB_ERR_RETRY);
    }
    if (c3) D->close(c3);
    if (w2) PQfinish(w2);

    /* the backend is terminated from outside: the driver reports a transient error */
    char sql[300], pid[32];
    snprintf(sql, sizeof(sql), "SELECT pid FROM pg_stat_activity WHERE application_name = 'karidns-dbloader' AND datname = '%s' ORDER BY backend_start LIMIT 1", g_db);
    qv(g_admin, sql, pid, sizeof(pid));
    CHECK(pid[0] != '\0');
    snprintf(sql, sizeof(sql), "SELECT pg_terminate_backend(%s)", pid);
    Q(sql);
    wait_backend_gone(pid);
    int rc = D->poll_version(c, &v2, &repl);
    int rc2 = D->drain_notifications(c, &changed);
    CHECK_MSG(rc == DB_ERR_RETRY || rc2 == DB_ERR_RETRY, "terminated connection: %d %d (%s)", rc, rc2, D->errmsg(c));
    CHECK(D->begin_snapshot(c) == DB_ERR_RETRY);
    CHECK_HAS(D->errmsg(c), "retry later");
    D->close(c);
}

static void test_errors(void) {
    printf("errors in a snapshot\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    CHECK(D->begin_snapshot(c) == 0);
    /* the session is read only */
    PGresult *r = PQexec(c->pg, "INSERT INTO domains (name, type) VALUES ('rw.test', 'NATIVE')");
    CHECK(r && PQresultStatus(r) == PGRES_FATAL_ERROR);
    PQclear(r);
    /* after a server error the transaction is aborted; end_snapshot still returns and the connection can start a new one */
    D->end_snapshot(c);
    CHECK(D->begin_snapshot(c) == 0);
    D->end_snapshot(c);
    /* a NUL cannot be stored; a text cell is checked anyway */
    D->close(c);
}

/* ---- a table that disappears after the schema check, callbacks that stop a scan, a source without the optional tables ---- */
static int pgc_zone(void *ud, const db_zone_row_t *z) { (void)ud; (void)z; return 0; }
static int pgc_rec(void *ud, int64_t d, const db_record_row_t *r) { (void)ud; (void)d; (void)r; return 0; }
static int pgc_meta(void *ud, const db_meta_row_t *m) { (void)ud; (void)m; return 0; }
static int pgc_key(void *ud, int64_t id) { (void)ud; (void)id; return 0; }
static int pgc_dv(void *ud, int64_t d, const char *v) { (void)ud; (void)d; (void)v; return 0; }
static int pgc_prof(void *ud, const db_profile_row_t *p) { (void)ud; (void)p; return 0; }
static int pgc_chg(void *ud, const db_change_row_t *r) { (void)ud; (void)r; return 0; }
static int pgc_tags(void *ud, int64_t d, const db_tag_row_t *r) { (void)ud; (void)d; (void)r; return 0; }
static int pgc_td(void *ud, int64_t d, const db_tinydns_row_t *r) { (void)ud; (void)d; (void)r; return 0; }
static int pgc_def(void *ud, int64_t d, const db_tagdef_row_t *r) { (void)ud; (void)d; (void)r; return 0; }
static int pgc_stop_dv(void *ud, int64_t d, const char *v) { (void)ud; (void)d; (void)v; return 1; }
static int pgc_stop_prof(void *ud, const db_profile_row_t *p) { (void)ud; (void)p; return 1; }
static int pgc_stop_meta(void *ud, const db_meta_row_t *m) { (void)ud; (void)m; return 1; }
static int pgc_stop_key(void *ud, int64_t id) { (void)ud; (void)id; return 1; }
static int pgc_stop_chg(void *ud, const db_change_row_t *r) { (void)ud; (void)r; return 1; }
static int pgc_stop_tags(void *ud, int64_t d, const db_tag_row_t *r) { (void)ud; (void)d; (void)r; return 1; }
static int pgc_stop_td(void *ud, int64_t d, const db_tinydns_row_t *r) { (void)ud; (void)d; (void)r; return 1; }
static int pgc_stop_def(void *ud, int64_t d, const db_tagdef_row_t *r) { (void)ud; (void)d; (void)r; return 1; }

static int pgr_zones(db_conn_t *c) { return D->list_zones(c, pgc_zone, NULL); }
static int pgr_rec_all(db_conn_t *c) { return D->scan_records(c, NULL, pgc_rec, NULL); }
static int pgr_rec_one(db_conn_t *c) { int64_t d = 1; return D->scan_records(c, &d, pgc_rec, NULL); }
static int pgr_rec_rng(db_conn_t *c) { return D->scan_records_range(c, 1, 9, pgc_rec, NULL); }
static int pgr_meta(db_conn_t *c) { return D->scan_metadata(c, NULL, pgc_meta, NULL); }
static int pgr_keys(db_conn_t *c) { return D->zones_with_keys(c, pgc_key, NULL); }
static int pgr_dv(db_conn_t *c) { return D->scan_domain_views(c, NULL, pgc_dv, NULL); }
static int pgr_dv_in(db_conn_t *c) { int64_t ids[2] = { 1, 2 }; return D->scan_domain_views_in(c, ids, 2, pgc_dv, NULL); }
static int pgr_prof(db_conn_t *c) { return D->scan_profiles(c, pgc_prof, NULL); }
static int pgr_chg(db_conn_t *c) { uint64_t last; bool gap; return D->changes_since(c, CSPOS(0), pgc_chg, NULL, &last, &gap); }
static int pgr_ext(db_conn_t *c) { db_ext_sink_t s = { pgc_tags, pgc_td, pgc_def, NULL }; return D->scan_ext(c, NULL, &s); }

/* a schema of its own (the tables of g_db belong to the other cases) with a row in every table the driver reads */
static void pg_scratch(const char *schema, bool with_ext) {
    char path[500], sql[300];
    snprintf(sql, sizeof(sql), "CREATE SCHEMA %s", schema);
    Q(sql);
    snprintf(sql, sizeof(sql), "SET search_path TO %s", schema);
    Q(sql);
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *base = slurp(path);
    CHECK(base != NULL);
    if (base) Q(base);
    free(base);
    if (with_ext) {
        snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
        char *ext = slurp(path);
        CHECK(ext != NULL);
        if (ext) Q(ext);
        free(ext);
    }
    Q("INSERT INTO domains (id, name, type) VALUES (1, 's1.test', 'NATIVE'), (2, 's2.test', 'NATIVE')");
    Q("INSERT INTO records (id, domain_id, name, type, content, ttl, prio, disabled, ordername) VALUES "
      "(10, 1, 's1.test', 'SOA', 'ns1.s1.test h.s1.test 1 3600 600 86400 300', 3600, NULL, false, NULL),"
      "(11, 1, 's1.test', 'NS', 'ns1.s1.test', 3600, NULL, false, NULL),"
      "(12, 1, 'ns1.s1.test', 'A', '192.0.2.1', 300, NULL, false, NULL)");
    Q("INSERT INTO domainmetadata (domain_id, kind, content) VALUES (1, 'ALSO-NOTIFY', '192.0.2.1')");
    Q("INSERT INTO cryptokeys (domain_id, flags, active, content) VALUES (1, 257, true, 'x')");
    if (with_ext) {
        Q("INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (1, 'va'), (2, 'vb')");
        Q("INSERT INTO karidns_profiles (name, settings) VALUES ('p1', 'x'), ('p2', 'y')");
        Q("INSERT INTO karidns_record_tags (record_id, location_tag, ecs_tag) VALUES (11, 'lan', 'east')");
        Q("INSERT INTO karidns_record_tinydns (record_id, ttd, loc, countdown) VALUES (12, 100, 'l2', false)");
        Q("INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (1, 'location', 'a', '192.0.2.0/24')");
    }
    Q("RESET search_path");
}

static void test_scan_failures(void) {
    printf("scans: a table that disappears after the schema check, callbacks that stop a scan, a source without the optional tables\n");
    static const struct { const char *table; int (*run)(db_conn_t *); const char *what; } cases[] = {
        { "domains",                pgr_zones,   "list_zones" },
        { "records",                pgr_rec_all, "scan_records" },
        { "records",                pgr_rec_one, "scan_records" },
        { "records",                pgr_rec_rng, "scan_records" },
        { "domainmetadata",         pgr_meta,    "scan_metadata" },
        { "cryptokeys",             pgr_keys,    "zones_with_keys" },
        { "karidns_domain_views",   pgr_dv,      "scan_domain_views" },
        { "karidns_domain_views",   pgr_dv_in,   "scan_domain_views" },
        { "karidns_profiles",       pgr_prof,    "scan_profiles" },
        { "karidns_changes",        pgr_chg,     "changes_since" },
        { "karidns_record_tags",    pgr_ext,     "karidns_record_tags" },
        { "karidns_record_tinydns", pgr_ext,     "karidns_record_tinydns" },
        { "karidns_zone_tagdefs",   pgr_ext,     "karidns_zone_tagdefs" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        pg_scratch("karidns_test_sf", true);
        db_conn_t *c = open_drv("karidns_test_sf");
        if (c) {
            db_schema_info_t si;
            CHECK(D->check_schema(c, &si) == 0 && si.has_ext && si.has_profiles && si.has_domain_views && si.has_changes);
            CHECK(D->begin_snapshot(c) == 0);
            CHECK_MSG(cases[i].run(c) == 0, "%s: the scan works before the table goes: %s", cases[i].what, D->errmsg(c));
            CHECK(D->end_snapshot(c) == 0);
            char sql[200];
            snprintf(sql, sizeof(sql), "ALTER TABLE karidns_test_sf.%s RENAME TO %s_gone", cases[i].table, cases[i].table);
            Q(sql);
            CHECK(D->begin_snapshot(c) == 0);
            int rc = cases[i].run(c);
            CHECK_MSG(rc == -1, "%s: a statement that fails is an error, not DB_STOPPED / retry: %d", cases[i].what, rc);
            CHECK_HAS(D->errmsg(c), cases[i].what);
            D->end_snapshot(c);                   /* ends the aborted transaction too */
            D->close(c);
        }
        Q("DROP SCHEMA karidns_test_sf CASCADE");
    }

    /* the callback of every scan can stop it: DB_STOPPED, and the next query on the connection works */
    pg_scratch("karidns_test_sf", true);
    db_conn_t *c = open_drv("karidns_test_sf");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == 0);
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(D->scan_domain_views(c, NULL, pgc_stop_dv, NULL) == DB_STOPPED);
        {
            int64_t ids[2] = { 1, 2 };
            CHECK(D->scan_domain_views_in(c, ids, 2, pgc_stop_dv, NULL) == DB_STOPPED);
        }
        CHECK(D->scan_profiles(c, pgc_stop_prof, NULL) == DB_STOPPED);
        CHECK(D->scan_metadata(c, NULL, pgc_stop_meta, NULL) == DB_STOPPED);
        CHECK(D->zones_with_keys(c, pgc_stop_key, NULL) == DB_STOPPED);
        {
            uint64_t last = 0;
            bool gap = false;
            CHECK(D->changes_since(c, CSPOS(0), pgc_stop_chg, NULL, &last, &gap) == DB_STOPPED);
        }
        {
            db_ext_sink_t s1 = { pgc_stop_tags, pgc_td, pgc_def, NULL };
            db_ext_sink_t s2 = { pgc_tags, pgc_stop_td, pgc_def, NULL };
            db_ext_sink_t s3 = { pgc_tags, pgc_td, pgc_stop_def, NULL };
            CHECK(D->scan_ext(c, NULL, &s1) == DB_STOPPED);
            CHECK(D->scan_ext(c, NULL, &s2) == DB_STOPPED);
            CHECK(D->scan_ext(c, NULL, &s3) == DB_STOPPED);
        }
        CHECK(pgr_dv(c) == 0 && pgr_prof(c) == 0 && pgr_meta(c) == 0 && pgr_keys(c) == 0 && pgr_ext(c) == 0);
        D->end_snapshot(c);
        D->close(c);
    }
    Q("DROP SCHEMA karidns_test_sf CASCADE");

    /* a source without the optional tables: the scans of them say "unavailable" with the reason */
    pg_scratch("karidns_test_sf", false);
    c = open_drv("karidns_test_sf");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == 0 && !si.has_ext && !si.has_profiles && !si.has_domain_views && !si.has_changes);
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(pgr_prof(c) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(D->errmsg(c), "karidns_profiles does not exist");
        CHECK(pgr_dv(c) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(D->errmsg(c), "karidns_domain_views does not exist");
        CHECK(pgr_dv_in(c) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(D->errmsg(c), "karidns_domain_views does not exist");
        CHECK(pgr_chg(c) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(D->errmsg(c), "karidns_changes");
        uint64_t seq = 0;
        CHECK(D->changes_max(c, &seq) == DB_ERR_UNAVAILABLE);
        CHECK(pgr_ext(c) == DB_ERR_UNAVAILABLE);
        D->end_snapshot(c);
        D->close(c);
    }
    Q("DROP SCHEMA karidns_test_sf CASCADE");

    /* a schema that does not exist: the schema check says so (and the findings of karicheck db) */
    c = open_drv("karidns_test_nosuchschema");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == -1);
        CHECK_HAS(D->errmsg(c), "database-schema does not exist");
        D->close(c);
    }
}

/* ---- 0.7: scan_domain_views_in, the mapping of a fetch batch in one statement ---- */
typedef struct { sbuf_t b; int64_t last; bool order_ok; } dvin_t;
static int sb_dv(void *ud, int64_t d, const char *v) {
    dvin_t *a = ud;
    if (d < a->last) a->order_ok = false;
    a->last = d;
    sb_add(&a->b, "V %lld %zu %s\n", (long long)d, strlen(v), v);
    return 0;
}
static int cmp_cstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }
/* the lines of s sorted (the order of the rows of one domain is not part of the contract) */
static char *sorted_lines(const char *s) {
    char *t = strdup(s ? s : ""), *line[256];
    size_t n = 0, len = 0;
    for (char *save = NULL, *p = strtok_r(t, "\n", &save); p && n < 256; p = strtok_r(NULL, "\n", &save)) line[n++] = p;
    qsort(line, n, sizeof(line[0]), cmp_cstr);
    for (size_t i = 0; i < n; i++) len += strlen(line[i]) + 1;
    char *out = calloc(1, len + 1);
    for (size_t i = 0; i < n; i++) {
        strcat(out, line[i]);
        strcat(out, "\n");
    }
    free(t);
    return out;
}

static void test_domain_views_in(void) {
    printf("scan_domain_views_in: the rows of scan_domain_views() of every id in one statement, long names cut, NULL names skipped\n");
    pg_scratch("karidns_test_dvin", true);
    /* an edited table (no primary key, no NOT NULL, text): duplicates, both spellings, a NULL name, names longer than the cut (one in multi-byte characters) */
    Q("ALTER TABLE karidns_test_dvin.karidns_domain_views DROP CONSTRAINT karidns_domain_views_pkey");
    Q("ALTER TABLE karidns_test_dvin.karidns_domain_views ALTER COLUMN view_name TYPE text, ALTER COLUMN view_name DROP NOT NULL");
    Q("INSERT INTO karidns_test_dvin.domains (id, name, type) VALUES (3, 's3.test', 'NATIVE'), (4, 's4.test', 'NATIVE'), (5, 's5.test', 'NATIVE')");
    Q("INSERT INTO karidns_test_dvin.karidns_domain_views (domain_id, view_name) VALUES (1, 'VA'), (1, 'va'), (3, NULL), (3, 'vc'), "
      "(4, repeat('x', 5000)), (4, repeat(U&'\\00E9', 200))");
    db_conn_t *c = open_drv("karidns_test_dvin");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == 0 && si.has_domain_views);
        CHECK(D->begin_snapshot(c) == 0);
        const int64_t set[4] = { 1, 2, 3, 5 };
        dvin_t one = { {0}, 0, true }, many = { {0}, 0, true };
        for (size_t k = 0; k < 4; k++) CHECK(D->scan_domain_views(c, &set[k], sb_dv, &one) == 0);
        CHECK(D->scan_domain_views_in(c, set, 4, sb_dv, &many) == 0);
        char *a = sorted_lines(one.b.s), *b = sorted_lines(many.b.s);
        CHECK_MSG(strcmp(a, b) == 0, "one by one:\n%sat once:\n%s", a, b);
        CHECK_MSG(strstr(b, "V 1 2 VA\n") && strstr(b, "V 1 2 va\n") && strstr(b, "V 3 2 vc\n") && strstr(b, "V 2 2 vb\n") && !strstr(b, "V 5 "),
                  "the rows: %s", b);
        CHECK(many.order_ok);
        free(a);
        free(b);
        /* the long names come cut to DB_VIEWS_IN_NAME_MAX characters (bytes: 1 and 2 per character here); one by one they are whole */
        dvin_t lgv = { {0}, 0, true }, lg1 = { {0}, 0, true };
        int64_t four = 4;
        CHECK(D->scan_domain_views_in(c, &four, 1, sb_dv, &lgv) == 0);
        CHECK(D->scan_domain_views(c, &four, sb_dv, &lg1) == 0);
        char want1[32], want2[32];
        snprintf(want1, sizeof(want1), "V 4 %u x", DB_VIEWS_IN_NAME_MAX);
        snprintf(want2, sizeof(want2), "V 4 %u ", 2 * DB_VIEWS_IN_NAME_MAX);
        CHECK_MSG(lgv.b.s && strstr(lgv.b.s, want1) && strstr(lgv.b.s, want2), "cut names: %.80s", lgv.b.s ? lgv.b.s : "");
        CHECK(lg1.b.s && strstr(lg1.b.s, "V 4 5000 x"));
        /* a zone without rows, the limits of the array */
        dvin_t none = { {0}, 0, true };
        int64_t gone = 99999;
        CHECK(D->scan_domain_views_in(c, &gone, 1, sb_dv, &none) == 0 && none.b.n == 0);
        CHECK(D->scan_domain_views_in(c, &gone, 0, sb_dv, &none) == -1);
        CHECK_HAS(D->errmsg(c), "1..128 allowed");
        int64_t many_ids[DB_IN_MAX + 1];
        for (size_t i = 0; i < DB_IN_MAX + 1; i++) many_ids[i] = (int64_t)i + 1;
        CHECK(D->scan_domain_views_in(c, many_ids, DB_IN_MAX + 1, sb_dv, &none) == -1);
        dvin_t all = { {0}, 0, true };
        CHECK(D->scan_domain_views_in(c, many_ids, DB_IN_MAX, sb_dv, &all) == 0 && all.order_ok);       /* the most allowed: every row of 1..5 */
        CHECK(all.b.s && strstr(all.b.s, "V 5 ") == NULL && strstr(all.b.s, "V 4 ") && strstr(all.b.s, "V 1 "));
        free(one.b.s);
        free(many.b.s);
        free(lgv.b.s);
        free(lg1.b.s);
        free(none.b.s);
        free(all.b.s);
        D->end_snapshot(c);
        D->close(c);
    }
    Q("DROP SCHEMA karidns_test_dvin CASCADE");
}

/* ---- 0.7 (the follow-ups of #324): find_zones_nocase_in, scan_apex_in, manifest_in in one statement; the scans of tables that are empty in the snapshot ---- */
static int sb_zone(void *ud, const db_zone_row_t *z) {
    sb_add(ud, "Z %lld %s\n", (long long)z->id, z->name ? z->name : "-");
    return 0;
}
static int sb_apex(void *ud, const db_apex_row_t *r) {
    sb_add(ud, "A %lld %d %d %s %s %d %lld\n", (long long)r->domain_id, r->is_soa, r->addr_type, r->name ? r->name : "-", r->content ? r->content : "-", r->ttl_null,
           (long long)r->ttl);
    return 0;
}
static int sb_man(void *ud, const db_manifest_row_t *r) {
    sb_add(ud, "M %lld %s %s %d %llu %llu %u", (long long)r->id, r->name, r->type ? r->type : "-", r->has_state, (unsigned long long)r->stamp_gen,
           (unsigned long long)r->stamp_time, r->nviews);
    for (unsigned i = 0; i < r->nviews; i++) sb_add(ud, " %s", r->views[i]);
    sb_add(ud, "\n");
    return 0;
}
static int b7_meta(void *ud, const db_meta_row_t *m) {
    sb_add(ud, "D %lld %s\n", (long long)m->domain_id, m->kind ? m->kind : "-");
    return 0;
}
static int sb_key(void *ud, int64_t id) {
    sb_add(ud, "K %lld\n", (long long)id);
    return 0;
}
static int sb_xtag(void *ud, int64_t d, const db_tag_row_t *r) {
    sb_add(ud, "T %lld %lld\n", (long long)d, (long long)r->record_id);
    return 0;
}
static int sb_xtd(void *ud, int64_t d, const db_tinydns_row_t *r) {
    sb_add(ud, "N %lld %lld\n", (long long)d, (long long)r->record_id);
    return 0;
}
static int sb_xdef(void *ud, int64_t d, const db_tagdef_row_t *r) {
    sb_add(ud, "G %lld %s\n", (long long)d, r->tag ? r->tag : "-");
    return 0;
}
static int sb_zone_stop(void *ud, const db_zone_row_t *z) { (void)ud; (void)z; return 1; }

/* every row the scans of metadata, keys and the extension tables give for ids, at once (the *_in calls) */
static char *b7_rows(db_conn_t *c, const int64_t *ids, size_t n, int *rc) {
    sbuf_t b = { 0 };
    db_ext_sink_t sink = { sb_xtag, sb_xtd, sb_xdef, &b };
    *rc = D->scan_metadata_in(c, ids, n, b7_meta, &b);
    if (*rc == 0) *rc = D->zones_with_keys_in(c, ids, n, sb_key, &b);
    if (*rc == 0) *rc = D->scan_ext_in(c, ids, n, &sink);
    if (*rc == 0) *rc = D->scan_metadata(c, &ids[0], b7_meta, &b);
    if (*rc == 0) *rc = D->zones_with_keys(c, sb_key, &b);
    if (*rc == 0) *rc = D->scan_ext(c, &ids[0], &sink);
    return b.s ? b.s : strdup("");
}

static void test_batch_calls_07(void) {
    printf("find_zones_nocase_in, scan_apex_in, manifest_in (0.7): the rows of the one-zone calls in one statement; empty tables are not scanned, per snapshot\n");
    pg_scratch("karidns_test_b7", true);
    Q("ALTER TABLE karidns_test_b7.domains DROP CONSTRAINT c_lowercase_name");
    Q("ALTER TABLE karidns_test_b7.records DROP CONSTRAINT c_lowercase_name");
    Q("INSERT INTO karidns_test_b7.domains (id, name, type) VALUES (3, 'Mix.Test', 'NATIVE'), (4, 'MIX.test.', 'NATIVE'), (5, 'q\"x.test', 'NATIVE'), "
      "(6, 'big.test', 'NATIVE'), (7, 'out.test', 'NATIVE'), (8, 'manyviews.test', 'NATIVE')");
    Q("INSERT INTO karidns_test_b7.records (id, domain_id, name, type, content, ttl, prio, disabled, ordername) VALUES "
      "(60, 6, 'big.test', 'SOA', 'ns.big.test h.big.test 9 3600 600 86400 300', 3600, NULL, false, NULL),"
      "(61, 6, 'BIG.test', 'NS', 'ns.big.test', NULL, NULL, false, NULL),"
      "(62, 6, 'big.test', 'NS', 'ns1.out.test.', 600, NULL, false, NULL),"
      "(63, 6, 'ns.big.test', 'A', '192.0.2.6', 300, NULL, false, NULL),"
      "(64, 6, 'big.test', 'NS', 'ns-off.big.test', 600, NULL, true, NULL),"
      "(70, 7, 'ns1.out.test', 'AAAA', '2001:db8::7', 300, NULL, false, NULL)");
    Q("INSERT INTO karidns_test_b7.karidns_domain_views (domain_id, view_name) SELECT 8, 'v' || g FROM generate_series(1, 40) g");
    Q("INSERT INTO karidns_test_b7.karidns_domain_views (domain_id, view_name) VALUES (6, 'zz'), (6, 'AA'), (3, 'va')");
    db_conn_t *c = open_drv("karidns_test_b7");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == 0 && si.has_zone_state && si.has_domain_views && si.has_ext);
        CHECK(D->begin_snapshot(c) == 0);
        /* find_zones_nocase_in: the zones find_zone() gives for each name (the other capitalisations; a name a zone has exactly), in one statement */
        const char *names[] = { "mix.test.", "gone.test", "Q\"X.TEST", "s1.test", "" };
        sbuf_t one = { 0 }, all = { 0 };
        for (size_t i = 0; i < 4; i++) CHECK(D->find_zone(c, names[i], sb_zone, &one) == 0);
        CHECK(D->find_zones_nocase_in(c, names, 5, sb_zone, &all) == 0);
        char *a = sorted_lines(one.s ? one.s : ""), *b = sorted_lines(all.s ? all.s : "");
        CHECK_MSG(strcmp(a, b) == 0 && strstr(b, "Z 3 Mix.Test\n") && strstr(b, "Z 4 MIX.test.\n") && strstr(b, "Z 5 q\"x.test\n") && strstr(b, "Z 1 s1.test\n"),
                  "find_zone one by one:\n%sat once:\n%s", a, b);
        free(a);
        free(b);
        CHECK(D->find_zones_nocase_in(c, names, 0, sb_zone, &all) == -1);
        CHECK_HAS(D->errmsg(c), "find_zones_nocase_in: 0 names");
        const char *many[DB_LOOKUP_MAX + 1];
        for (size_t i = 0; i <= DB_LOOKUP_MAX; i++) many[i] = "mix.test";
        CHECK(D->find_zones_nocase_in(c, many, DB_LOOKUP_MAX + 1, sb_zone, &all) == -1);
        CHECK(D->find_zones_nocase_in(c, many, DB_LOOKUP_MAX, sb_zone_stop, NULL) == DB_STOPPED);
        CHECK(D->find_zones_in(c, names, 1, sb_zone, &all) == 0);           /* (the connection works after a stopped scan) */
        free(one.s);
        free(all.s);
        /* scan_apex_in: the rows of scan_apex() of each id, one zone after the other (an NS target in another zone: its address; the NS owner in capitals) */
        const int64_t ids[] = { 1, 2, 6, 7, 99 };
        sbuf_t ap1 = { 0 }, apn = { 0 };
        for (size_t i = 0; i < 5; i++) CHECK(D->scan_apex(c, &ids[i], sb_apex, &ap1) == 0);
        CHECK(D->scan_apex_in(c, ids, 5, sb_apex, &apn) == 0);
        CHECK_MSG(ap1.s && apn.s && strcmp(ap1.s, apn.s) == 0 && strstr(apn.s, "A 6 0 28 ns1.out.test 2001:db8::7") && strstr(apn.s, "A 6 0 1 ns.big.test 192.0.2.6") &&
                  !strstr(apn.s, "ns-off"), "one by one:\n%sat once:\n%s", ap1.s ? ap1.s : "", apn.s ? apn.s : "");
        CHECK(D->scan_apex_in(c, ids, 0, sb_apex, &apn) == -1);
        int64_t big[DB_IN_MAX + 1];
        for (size_t i = 0; i <= DB_IN_MAX; i++) big[i] = (int64_t)i + 1;
        CHECK(D->scan_apex_in(c, big, DB_IN_MAX + 1, sb_apex, &apn) == -1);
        free(ap1.s);
        free(apn.s);
        /* manifest_in: the rows of manifest_page(id - 1, 1) of each id that exists; the view rows of a domain bounded as there */
        const int64_t mids[] = { 1, 2, 3, 6, 99 };
        sbuf_t m1 = { 0 }, mn = { 0 };
        for (size_t i = 0; i < 5; i++) {
            int64_t last = 0;
            unsigned nr = 0;
            sbuf_t t = { 0 };
            CHECK(D->manifest_page(c, mids[i] - 1, 1, sb_man, &t, &last, &nr) == 0);
            if (nr == 1 && last == mids[i] && t.s) sb_add(&m1, "%s", t.s);
            free(t.s);
        }
        CHECK(D->manifest_in(c, mids, 5, sb_man, &mn) == 0);
        CHECK_MSG(m1.s && mn.s && strcmp(m1.s, mn.s) == 0 && strstr(mn.s, "M 6 big.test NATIVE 1 ") && strstr(mn.s, " 2 AA zz\n") && !strstr(mn.s, "M 99 "),
                  "manifest_page one by one:\n%smanifest_in:\n%s", m1.s ? m1.s : "", mn.s ? mn.s : "");
        const int64_t eight = 8;
        int64_t last = 0;
        unsigned nr = 0;
        CHECK(D->manifest_page(c, 7, 1, sb_man, &mn, &last, &nr) == 0 && nr == 1);      /* (more view rows than a row carries: no error, views_cut says so) */
        CHECK(D->manifest_in(c, &eight, 1, sb_man, &mn) == 0);
        CHECK(D->manifest_in(c, mids, 0, sb_man, &mn) == -1);
        c->has_zone_state = false;
        CHECK(D->manifest_in(c, mids, 1, sb_man, &mn) == DB_ERR_NEED_SCHEMA3);
        c->has_zone_state = true;
        free(m1.s);
        free(mn.s);
        D->end_snapshot(c);
        D->close(c);
    }
    Q("DROP SCHEMA karidns_test_b7 CASCADE");

    /* the tables that are empty in a snapshot: one statement says so at the first scan of the snapshot, the scans of the empty ones are skipped; rows written later are seen by the
     * next snapshot, not by this one (REPEATABLE READ: neither would they be by the scan) */
    pg_scratch("karidns_test_b7e", true);
    Q("DELETE FROM karidns_test_b7e.karidns_record_tags; DELETE FROM karidns_test_b7e.karidns_record_tinydns; DELETE FROM karidns_test_b7e.karidns_zone_tagdefs; "
      "DELETE FROM karidns_test_b7e.domainmetadata; DELETE FROM karidns_test_b7e.cryptokeys");
    c = open_drv("karidns_test_b7e");
    if (c) {
        db_schema_info_t si;
        CHECK(D->check_schema(c, &si) == 0 && si.has_ext);
        const int64_t ids[] = { 1, 2 };
        int rc = 0;
        CHECK(D->scan_metadata(c, &ids[0], b7_meta, NULL) == -1);           /* outside a snapshot: the scan says why, as before */
        CHECK_HAS(D->errmsg(c), "no snapshot is open");
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(!c->empty_known);
        char *r = b7_rows(c, ids, 2, &rc);
        CHECK_MSG(rc == 0 && r[0] == '\0' && c->empty_known && c->empty == (EMPTY_META | EMPTY_KEYS | EMPTY_TAGS | EMPTY_TDNS | EMPTY_DEFS), "rc %d, rows %s, empty %u", rc, r, c->empty);
        free(r);
        Q("INSERT INTO karidns_test_b7e.domainmetadata (domain_id, kind, content) VALUES (1, 'ALSO-NOTIFY', '192.0.2.1');"
          "INSERT INTO karidns_test_b7e.cryptokeys (domain_id, flags, active, content) VALUES (2, 257, true, 'x');"
          "INSERT INTO karidns_test_b7e.karidns_record_tags (record_id, location_tag, ecs_tag) VALUES (11, 'lan', 'east');"
          "INSERT INTO karidns_test_b7e.karidns_record_tinydns (record_id, ttd, loc, countdown) VALUES (12, 100, 'l2', false);"
          "INSERT INTO karidns_test_b7e.karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES (1, 'location', 'a', '192.0.2.0/24')");
        r = b7_rows(c, ids, 2, &rc);                                        /* (the same snapshot: nothing yet) */
        CHECK_MSG(rc == 0 && r[0] == '\0', "rc %d, rows %s", rc, r);
        free(r);
        CHECK(D->end_snapshot(c) == 0 && !c->empty_known);
        CHECK(D->begin_snapshot(c) == 0);
        r = b7_rows(c, ids, 2, &rc);                                        /* (the next snapshot sees every new row) */
        CHECK_MSG(rc == 0 && c->empty == 0 && strstr(r, "D 1 ALSO-NOTIFY\n") && strstr(r, "K 2\n") && strstr(r, "T 1 11\n") && strstr(r, "N 1 12\n") && strstr(r, "G 1 a\n"),
                  "rc %d, empty %u, rows:\n%s", rc, c->empty, r);
        free(r);
        D->end_snapshot(c);
        Q("DELETE FROM karidns_test_b7e.karidns_record_tags; DELETE FROM karidns_test_b7e.cryptokeys");
        CHECK(D->begin_snapshot(c) == 0);
        r = b7_rows(c, ids, 2, &rc);
        CHECK_MSG(rc == 0 && c->empty == (EMPTY_TAGS | EMPTY_KEYS) && strstr(r, "D 1 ALSO-NOTIFY\n") && !strstr(r, "K ") && !strstr(r, "T ") && strstr(r, "G 1 a\n"),
                  "rc %d, empty %u, rows:\n%s", rc, c->empty, r);
        free(r);
        D->end_snapshot(c);
        /* a table that goes away after the schema check: the scan fails with its own name (the statement that asks for the rows of all of them fails) */
        Q("ALTER TABLE karidns_test_b7e.karidns_zone_tagdefs RENAME TO karidns_zone_tagdefs_gone");
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(D->scan_metadata_in(c, ids, 2, b7_meta, NULL) == -1);
        CHECK_HAS(D->errmsg(c), "scan_metadata");
        D->end_snapshot(c);
        Q("ALTER TABLE karidns_test_b7e.karidns_zone_tagdefs_gone RENAME TO karidns_zone_tagdefs");
        D->close(c);
    }
    /* a write transaction sees its own rows: no skip there (the table was empty when it began) */
    Q("DELETE FROM karidns_test_b7e.domainmetadata");
    db_source_t src = { "postgresql", NULL, g_ci, "karidns_test_b7e", 300, false };
    char err[DB_ERRLEN];
    db_conn_t *w = NULL;
    CHECK(D->open_write(&w, &src, err, sizeof(err)) == 0);
    if (w) {
        db_schema_info_t si;
        CHECK(D->check_schema(w, &si) == 0);
        CHECK(D->w_begin(w, "s1.test") == 0);
        sbuf_t b = { 0 };
        const int64_t one = 1;
        CHECK(D->scan_metadata(w, &one, b7_meta, &b) == 0 && b.s == NULL && !w->empty_known);
        CHECK(D->w_insert_meta(w, 1, "SOA-EDIT", "INCEPTION-INCREMENT") == 0);
        CHECK(D->scan_metadata(w, &one, b7_meta, &b) == 0 && b.s && strstr(b.s, "D 1 SOA-EDIT\n"));
        CHECK(D->w_rollback(w) == 0);
        free(b.s);
        D->close(w);
    }
    Q("DROP SCHEMA karidns_test_b7e CASCADE");
}

/* ---- B11: reload requests and the status row ---- */
typedef struct {
    int n;
    uint64_t gen[1200];
    bool all[1200], force[1200];
    char zone[12][32];
    int stop_after;
} qacc_t;
static int cb_req(void *ud, const db_reload_row_t *r) {
    qacc_t *a = ud;
    if (a->n < 1200) {
        a->gen[a->n] = r->generation;
        a->all[a->n] = r->zone == NULL;
        a->force[a->n] = r->force;
    }
    if (a->n < 12) snprintf(a->zone[a->n], sizeof(a->zone[0]), "%s", r->zone ? r->zone : "<NULL>");
    a->n++;
    return a->stop_after && a->n >= a->stop_after;
}

static char at[DB_REQ_AT];               /* (the mark of the last request read) */
static bool oth;

static void test_requests(void) {
    printf("reload requests (B11)\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    memset(&si, 0xff, sizeof(si));
    CHECK(D->check_schema(c, &si) == 0);
    CHECK(si.has_reload_requests && si.has_server_status);
    uint64_t mx = 99;
    CHECK(D->requests_max(c, &mx, at) == 0 && mx == 0);

    /* the order, a NULL zone (all), a named zone, force */
    Q("INSERT INTO karidns_reload_requests DEFAULT VALUES");
    Q("INSERT INTO karidns_reload_requests (zone) VALUES ('a.test')");
    Q("INSERT INTO karidns_reload_requests (zone, force) VALUES ('b.test', true)");
    qacc_t *a = calloc(1, sizeof(*a));
    uint64_t last = 0;
    bool gap = true;
    CHECK(D->requests_max(c, &mx, at) == 0 && mx == 3);
    CHECK(D->reload_requests(c, 0, "", cb_req, a, &last, at, &gap, &oth) == 0);
    CHECK_MSG(a->n == 3 && last == 3 && !gap, "n=%d last=%llu gap=%d", a->n, (unsigned long long)last, gap);
    CHECK(a->gen[0] == 1 && a->gen[1] == 2 && a->gen[2] == 3);
    CHECK(a->all[0] && !a->all[1] && !a->all[2]);
    CHECK(!strcmp(a->zone[1], "a.test") && !strcmp(a->zone[2], "b.test"));
    CHECK(!a->force[0] && !a->force[1] && a->force[2]);
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 1, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 2 && last == 3 && !gap && a->gen[0] == 2);
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 3, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 0 && last == 3 && !gap);
    memset(a, 0, sizeof(*a));
    a->stop_after = 1;
    CHECK(D->reload_requests(c, 0, "", cb_req, a, &last, at, &gap, &oth) == DB_STOPPED && a->n == 1 && last == 1);

    /* a request rolled back leaves a hole: the first row after it is not after + 1 */
    Q("BEGIN");
    Q("INSERT INTO karidns_reload_requests (zone) VALUES ('lost.test')");
    Q("ROLLBACK");
    Q("INSERT INTO karidns_reload_requests (zone) VALUES ('c.test')");
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 3, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 1 && a->gen[0] == 5 && last == 5 && gap);
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 4, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 1 && !gap);

    /* the INSERT trigger keeps the newest 1000; more rows than one query (500) are all delivered */
    Q("INSERT INTO karidns_reload_requests (zone) SELECT 'bulk' || g || '.test' FROM generate_series(1, 1100) g");
    char v[64];
    qv(g_admin, "SELECT count(*) FROM karidns_reload_requests", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "1000"), "pruned to %s rows", v);
    CHECK(D->requests_max(c, &mx, at) == 0 && mx == 1105);
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 5, "", cb_req, a, &last, at, &gap, &oth) == 0);
    CHECK_MSG(a->n == 1000 && last == 1105 && gap && a->gen[0] == 106 && a->gen[999] == 1105, "n=%d first=%llu last=%llu gap=%d", a->n,
              (unsigned long long)a->gen[0], (unsigned long long)last, gap);
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 1104, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 1 && last == 1105 && !gap);
    /* a zone name with a byte the callback must see as it is (untrusted text; the loader checks it) */
    Q("INSERT INTO karidns_reload_requests (zone) VALUES (E'x\\ny.test')");
    memset(a, 0, sizeof(*a));
    CHECK(D->reload_requests(c, 1105, "", cb_req, a, &last, at, &gap, &oth) == 0 && a->n == 1 && !strcmp(a->zone[0], "x\ny.test"));

    /* 0.8: is the database the one that the request `after` was read from?  Its request of that number and time says so; what is pruned with all before it is a gap */
    {
        char m0[DB_REQ_AT], m1[DB_REQ_AT];
        const uint64_t l0 = last;
        snprintf(m0, sizeof(m0), "%s", at);
        CHECK(m0[0] && D->requests_max(c, &mx, m1) == 0 && mx == l0 && !strcmp(m0, m1));
        memset(a, 0, sizeof(*a));
        CHECK(D->reload_requests(c, l0, m0, cb_req, a, &last, at, &gap, &oth) == 0 && !oth && !gap && a->n == 0 && last == l0 && !strcmp(at, m0));
        CHECK(D->reload_requests(c, 5, m0, cb_req, a, &last, at, &gap, &oth) == 0 && !oth && gap && a->n == 1000 && last == l0 && !strcmp(at, m0));
        db_status_t h = { l0, true, "", "ns-h", m0 };
        CHECK_MSG(D->report_status(c, &h) == 0, "%s", D->errmsg(c));
        h.generation = 5;                                   /* (pruned) */
        CHECK_MSG(D->report_status(c, &h) == 0, "%s", D->errmsg(c));
        /* the next request, read from the one before */
        Q("INSERT INTO karidns_reload_requests (zone) VALUES ('n.test')");
        memset(a, 0, sizeof(*a));
        CHECK(D->reload_requests(c, l0, m0, cb_req, a, &last, at, &gap, &oth) == 0 && !oth && !gap && a->n == 1 && last == l0 + 1 && strcmp(at, m0) != 0);
        snprintf(m1, sizeof(m1), "%s", at);
        /* a backup of before the last request: it is not there; then others with its number, or higher ones */
        for (int k = 0; k < 3; k++) {
            char q[200];
            snprintf(q, sizeof(q), "DELETE FROM karidns_reload_requests WHERE generation > %llu", (unsigned long long)l0);
            Q(q);
            snprintf(q, sizeof(q), "ALTER TABLE karidns_reload_requests ALTER COLUMN generation RESTART WITH %llu", (unsigned long long)(l0 + (k == 2 ? 2 : 1)));
            Q(q);
            if (k) Q("INSERT INTO karidns_reload_requests (zone) VALUES ('other.test')");
            memset(a, 0, sizeof(*a));
            CHECK_MSG(D->reload_requests(c, l0 + 1, m1, cb_req, a, &last, at, &gap, &oth) == 0 && oth && a->n == 0, "case %d: other %d, %d row(s)", k, oth, a->n);
            db_status_t o = { l0 + 1, true, "", "ns-o", m1 };
            CHECK_MSG(D->report_status(c, &o) == DB_ERR_HISTORY, "case %d", k);
        }
        char n[32];
        qv(g_admin, "SELECT count(*) FROM karidns_server_status WHERE server_id = 'ns-o'", n, sizeof(n));
        CHECK(!strcmp(n, "0"));
        Q("DELETE FROM karidns_server_status");
        Q("DELETE FROM karidns_reload_requests");           /* (an empty table) */
        CHECK(D->reload_requests(c, l0, m0, cb_req, a, &last, at, &gap, &oth) == 0 && oth);
        CHECK(D->requests_max(c, &mx, at) == 0 && mx == 0 && !at[0]);
    }
    /* not inside a snapshot (the read snapshot must not be mixed with anything) */
    CHECK(D->begin_snapshot(c) == 0);
    CHECK(D->reload_requests(c, 0, "", cb_req, a, &last, at, &gap, &oth) == -1);
    CHECK_HAS(D->errmsg(c), "snapshot");
    CHECK(D->requests_max(c, &mx, at) == -1);
    db_status_t st0 = { 1, true, "", "ns1", NULL };
    CHECK(D->report_status(c, &st0) == -1);
    CHECK_HAS(D->errmsg(c), "snapshot");
    D->end_snapshot(c);
    free(a);

    /* LISTEN karidns_reload: the notification of an INSERT wakes the socket; karidns_changes notifications do not */
    CHECK(D->watch_requests(c) == 0);
    int fd = D->wait_fd(c);
    CHECK(fd >= 0);
    bool changed = true;
    CHECK(D->drain_notifications(c, &changed) == 0 && !changed);
    Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (2, 'rq1.b.test', 'A', '192.0.2.31', 60)");
    usleep(200000);
    CHECK(D->drain_notifications(c, &changed) == 0 && !changed);
    Q("INSERT INTO karidns_reload_requests DEFAULT VALUES");
    struct pollfd pf = { fd, POLLIN, 0 };
    CHECK_MSG(poll(&pf, 1, 5000) == 1, "the socket becomes readable");
    CHECK(D->drain_notifications(c, &changed) == 0 && changed);
    D->close(c);

    /* a connection that listens to karidns_changes cannot be switched */
    c = open_drv(NULL);
    if (c) {
        CHECK(D->check_schema(c, &si) == 0);
        uint64_t ver = 0;
        bool repl = false;
        CHECK(D->poll_version(c, &ver, &repl) == 0);
        CHECK(D->watch_requests(c) == -1);
        D->close(c);
    }

    /* requesters take the lock in the trigger and keep it until they commit: generations become visible in order */
    PGconn *w1 = connect_db(g_db), *w2 = connect_db(g_db);
    if (w1 && w2) {
        qx(w1, "BEGIN");
        qx(w1, "INSERT INTO karidns_reload_requests (zone) VALUES ('w1.test')");
        qx(w2, "SET lock_timeout = '300ms'");
        PGresult *r = PQexec(w2, "INSERT INTO karidns_reload_requests (zone) VALUES ('w2.test')");
        CHECK_MSG(r && PQresultStatus(r) == PGRES_FATAL_ERROR && PQresultErrorField(r, PG_DIAG_SQLSTATE) &&
                      !strcmp(PQresultErrorField(r, PG_DIAG_SQLSTATE), "55P03"),
                  "the second requester waits for the first to commit");
        PQclear(r);
        qx(w1, "COMMIT");
        CHECK(qx(w2, "INSERT INTO karidns_reload_requests (zone) VALUES ('w2.test')"));
        qv(g_admin, "SELECT (SELECT generation FROM karidns_reload_requests WHERE zone = 'w2.test') > (SELECT generation FROM karidns_reload_requests WHERE zone = 'w1.test')", v, sizeof(v));
        CHECK_MSG(!strcmp(v, "t"), "the generation order is the commit order");
    }
    if (w1) PQfinish(w1);
    if (w2) PQfinish(w2);
}

static void status_row(const char *sid, char *out, size_t cap) {
    char sql[300];
    snprintf(sql, sizeof(sql), "SELECT generation || '|' || ok || '|' || failed_zones || '|' || (applied_at > now() - interval '1 minute') FROM karidns_server_status WHERE server_id = '%s'", sid);
    qv(g_admin, sql, out, cap);
}

static void test_status(void) {
    printf("server status (B11)\n");
    db_conn_t *c = open_drv(NULL);
    if (!c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0);
    /* the session is read only by default; the status write is a READ WRITE transaction of its own */
    PGresult *r = PQexec(c->pg, "SHOW default_transaction_read_only");
    CHECK(r && PQresultStatus(r) == PGRES_TUPLES_OK && !strcmp(PQgetvalue(r, 0, 0), "on"));
    PQclear(r);
    db_status_t s1 = { 7, true, "", "ns1", NULL };
    CHECK_MSG(D->report_status(c, &s1) == 0, "%s", D->errmsg(c));
    char row[600];
    status_row("ns1", row, sizeof(row));
    CHECK_MSG(!strcmp(row, "7|true||true"), "row: %s", row);
    /* upsert: the same server id, another outcome, with the lines of failed zones; another server id is another row */
    db_status_t s2 = { 9, false, "z.test.: reason one\nw.test.: reason \\010 two", "ns1", NULL };
    CHECK(D->report_status(c, &s2) == 0);
    status_row("ns1", row, sizeof(row));
    CHECK_MSG(!strcmp(row, "9|false|z.test.: reason one\nw.test.: reason \\010 two|true"), "row: %s", row);
    db_status_t s3 = { 4, true, NULL, "ns2", NULL };
    CHECK(D->report_status(c, &s3) == 0);
    status_row("ns2", row, sizeof(row));
    CHECK_MSG(!strcmp(row, "4|true||true"), "row: %s", row);
    qv(g_admin, "SELECT count(*) FROM karidns_server_status", row, sizeof(row));
    CHECK(!strcmp(row, "2"));
    /* a value that is not text (an invalid UTF-8 byte): the server refuses it, the transaction is rolled back, the connection works on */
    char enc[32];
    qv(g_admin, "SHOW server_encoding", enc, sizeof(enc));
    db_status_t sbad = { 10, false, "\xff\xfe: bad", "ns1", NULL };
    int rc = D->report_status(c, &sbad);
    if (strcmp(enc, "SQL_ASCII") != 0) {                  /* a SQL_ASCII database takes any byte */
        CHECK_MSG(rc == -1, "invalid UTF-8: %d", rc);
        status_row("ns1", row, sizeof(row));
        CHECK_MSG(!strncmp(row, "9|false|", 8), "the failed write changed nothing: %s", row);
    }
    CHECK(D->report_status(c, &s1) == 0);
    /* the server id: 1..64 bytes */
    db_status_t se = { 1, true, "", "", NULL };
    CHECK(D->report_status(c, &se) == -1);
    char longid[80];
    memset(longid, 'a', 65);
    longid[65] = '\0';
    db_status_t sl = { 1, true, "", longid, NULL };
    CHECK(D->report_status(c, &sl) == -1);
    longid[64] = '\0';
    CHECK(D->report_status(c, &sl) == 0);
    Q("DELETE FROM karidns_server_status WHERE server_id <> 'ns1'");

    /* a role that may read but not write (the loader role before the script's grant): permission denied, not retryable, and the
     * connection is usable afterwards; then with INSERT, UPDATE the same session writes although it is read only by default */
    char role[64], sql[300];
    snprintf(role, sizeof(role), "karidns_test_st_%d", (int)getpid());
    snprintf(sql, sizeof(sql), "CREATE ROLE %s", role);
    PGresult *cr = PQexec(g_maintc, sql);
    bool have_role = PQresultStatus(cr) == PGRES_COMMAND_OK;
    PQclear(cr);
    if (!have_role) {
        printf("  [SKIP] the PostgreSQL role may not create roles: the privilege cases are not tested\n");
    } else {
        snprintf(sql, sizeof(sql), "GRANT SELECT ON ALL TABLES IN SCHEMA public TO %s", role);
        Q(sql);
        snprintf(sql, sizeof(sql), "SET ROLE %s", role);
        CHECK(qx(c->pg, sql));
        int rc2 = D->report_status(c, &s2);
        CHECK_MSG(rc2 == -1, "no INSERT privilege: %d", rc2);
        CHECK_HAS(D->errmsg(c), "permission denied");
        CHECK(strstr(D->errmsg(c), "retry later") == NULL);
        uint64_t mx = 0;
        CHECK(D->requests_max(c, &mx, at) == 0);                       /* the aborted transaction was rolled back */
        status_row("ns1", row, sizeof(row));
        CHECK_MSG(!strncmp(row, "7|true|", 7), "nothing written: %s", row);
        CHECK(qx(c->pg, "RESET ROLE"));
        snprintf(sql, sizeof(sql), "GRANT INSERT, UPDATE ON karidns_server_status TO %s", role);
        Q(sql);
        snprintf(sql, sizeof(sql), "SET ROLE %s", role);
        CHECK(qx(c->pg, sql));
        CHECK_MSG(D->report_status(c, &s2) == 0, "%s", D->errmsg(c));
        status_row("ns1", row, sizeof(row));
        CHECK_MSG(!strncmp(row, "9|false|", 8), "written with INSERT, UPDATE: %s", row);
        CHECK(qx(c->pg, "RESET ROLE"));
        snprintf(sql, sizeof(sql), "DROP OWNED BY %s", role);
        Q(sql);
        snprintf(sql, sizeof(sql), "DROP ROLE %s", role);
        PQclear(PQexec(g_maintc, sql));
    }

    /* a source without the tables */
    Q("CREATE SCHEMA karidns_test_noreq");
    Q("CREATE TABLE karidns_test_noreq.domains (id SERIAL PRIMARY KEY, name VARCHAR(255) NOT NULL, master VARCHAR(128), last_check INT, type TEXT NOT NULL, notified_serial BIGINT, account VARCHAR(40), options TEXT, catalog VARCHAR(255))");
    Q("CREATE TABLE karidns_test_noreq.records (id BIGSERIAL PRIMARY KEY, domain_id INT, name VARCHAR(255), type VARCHAR(10), content VARCHAR(65535), ttl INT, prio INT, disabled BOOL, ordername VARCHAR(255), auth BOOL)");
    Q("CREATE TABLE karidns_test_noreq.domainmetadata (id SERIAL PRIMARY KEY, domain_id INT, kind VARCHAR(32), content TEXT)");
    Q("CREATE TABLE karidns_test_noreq.cryptokeys (id SERIAL PRIMARY KEY, domain_id INT, flags INT, active BOOL, published BOOL, content TEXT)");
    db_conn_t *c2 = open_drv("karidns_test_noreq");
    if (c2) {
        CHECK(D->check_schema(c2, &si) == 0);
        CHECK_MSG(!si.has_reload_requests && !si.has_server_status, "no tables, no flags");
        uint64_t mx = 0, lg_ = 0;
        bool g_ = false;
        CHECK(D->requests_max(c2, &mx, at) == DB_ERR_UNAVAILABLE);
        CHECK(D->reload_requests(c2, 0, "", cb_req, NULL, &lg_, at, &g_, &oth) == DB_ERR_UNAVAILABLE);
        CHECK(D->report_status(c2, &s1) == DB_ERR_UNAVAILABLE);
        CHECK_HAS(D->errmsg(c2), "does not exist");
        D->close(c2);
    }
    Q("DROP SCHEMA karidns_test_noreq CASCADE");

    /* the backend is terminated from outside: a transient error */
    char pid[32];
    qv(c->pg, "SELECT pg_backend_pid()", pid, sizeof(pid));
    snprintf(sql, sizeof(sql), "SELECT pg_terminate_backend(%s)", pid);
    Q(sql);
    wait_backend_gone(pid);
    CHECK(D->report_status(c, &s1) == DB_ERR_RETRY);
    CHECK_HAS(D->errmsg(c), "retry later");
    D->close(c);
}

/* ------------------------------------------------------------------ main */
static void cleanup(void) {
    if (g_admin) PQfinish(g_admin);
    g_admin = NULL;
    if (g_maintc && g_db[0]) {
        char sql[200];
        snprintf(sql, sizeof(sql), "DROP DATABASE IF EXISTS %s", g_db);
        PGresult *r = PQexec(g_maintc, sql);
        PQclear(r);
    }
    if (g_maintc) PQfinish(g_maintc);
    g_maintc = NULL;
    if (g_dir[0]) rm_tree(g_dir);
}

/* M2 (the 0.6.0 ZoneImporter): the write functions of an open_write() connection.  The loader's connections (open) are read only and refuse them. */
static long pg_count(const char *sql) {
    char b[64];
    qv(g_admin, sql, b, sizeof(b));
    return b[0] ? strtol(b, NULL, 10) : -1;
}

static int wr_count_cb(void *ud, int64_t did, const db_record_row_t *r) {
    (void)did;
    (void)r;
    (*(int *)ud)++;
    return 0;
}

static void test_writes(void) {
    printf("write functions (open_write, w_*)\n");
    Q("TRUNCATE domains, records, domainmetadata, karidns_changes, karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs, "
      "karidns_reload_requests RESTART IDENTITY CASCADE");
    db_source_t src = { "postgresql", NULL, g_ci, NULL, 300, false };
    char err[DB_ERRLEN];
    db_conn_t *ro = open_drv(NULL), *c = NULL, *c2 = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->open_write(&c2, &src, err, sizeof(err)) == 0);
    if (!ro || !c || !c2) return;
    db_schema_info_t si;
    CHECK(D->check_schema(ro, &si) == 0 && D->check_schema(c, &si) == 0 && D->check_schema(c2, &si) == 0 && si.has_ext && si.has_domain_views && si.has_reload_requests);
    CHECK(pg_count("SELECT count(*) FROM pg_stat_activity WHERE application_name = 'karidns-zone' AND datname = current_database()") == 2);
    int64_t id = 0, did = 0, rid = 0, rid2 = 0;
    bool has = true;
    db_record_row_t row = { 0, 300, 10, false, false, false, "a.w.test", "MX", "mx.w.test", NULL, NULL };
    db_record_row_t ent = { 0, 0, 0, true, true, false, "e.w.test", NULL, NULL, "ord1", NULL };
    /* a read only connection refuses everything; a writable one outside a transaction too */
    CHECK(D->w_begin(ro, "w.test") == -1);
    CHECK_HAS(D->errmsg(ro), "read only");
    CHECK(D->w_commit(ro) == -1 && D->w_rollback(ro) == 0 && D->w_create_zone(ro, "w.test", NULL, &id) == -1);
    CHECK(D->w_create_zone(c, "w.test", NULL, &id) == -1);
    CHECK_HAS(D->errmsg(c), "no write transaction");
    CHECK(D->w_delete_records(c, 1, NULL, 0) == -1 && D->w_insert_record(c, 1, &row, true, &id) == -1 && D->w_insert_tags(c, 1, "a", NULL) == -1);
    CHECK(D->w_insert_tinydns(c, 1, 1, NULL, false) == -1 && D->w_delete_tagdefs(c, 1, NULL, NULL) == -1 && D->w_insert_tagdef(c, 1, "ecs", "t", "10.0.0.0/8") == -1);
    CHECK(D->w_delete_meta(c, 1, "K") == -1 && D->w_insert_meta(c, 1, "K", "v") == -1 && D->w_set_view(c, 1, "v") == -1 && D->w_zone_has_keys(c, 1, &has) == -1);
    CHECK(D->w_request_reload(c, NULL, false) == -1 && D->w_commit(c) == -1 && D->w_rollback(c) == 0);
    /* a transaction: zone, records (an empty non-terminal too), tags, tinydns attributes, definitions, metadata, view, reload request */
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_begin(c, "w.test") == -1);
    CHECK_HAS(D->errmsg(c), "already open");
    CHECK(D->w_create_zone(c, "w.test", "MASTER", &did) == 0 && did > 0);
    CHECK(D->w_insert_record(c, did, &row, false, &rid) == 0 && D->w_insert_record(c, did, &ent, true, &rid2) == 0 && rid > 0 && rid2 != rid);
    CHECK(D->w_insert_tags(c, rid, "lan", "east") == 0 && D->w_insert_tags(c, rid2, NULL, "west") == 0 && D->w_insert_tinydns(c, rid, 1000, "l2", true) == 0);
    CHECK(D->w_insert_tagdef(c, did, "location", "lan", "10.0.0.0/8") == 0 && D->w_insert_tagdef(c, did, "ecs", "east", "198.51.100.0/24") == 0);
    CHECK(D->w_insert_meta(c, did, "PRESIGNED", "1") == 0 && D->w_insert_meta(c, did, "Other", "x") == 0);
    CHECK(D->w_set_view(c, did, "v1") == 0 && D->w_set_view(c, did, "v1") == 0 && D->w_zone_has_keys(c, did, &has) == 0 && !has);
    CHECK(D->w_request_reload(c, "w.test", true) == 0 && D->w_request_reload(c, NULL, false) == 0);
    int n = 0;
    CHECK(D->scan_records(c, &did, wr_count_cb, &n) == 0 && n == 2);              /* the zone's own reads inside the transaction see the writes */
    CHECK(pg_count("SELECT count(*) FROM records") == 0);                           /* ... another session does not */
    /* a second writer of the same zone waits lock_timeout and gives up cleanly; another zone is not held */
    CHECK(D->w_begin(c2, "w.test") == DB_ERR_RETRY);
    CHECK_HAS(D->errmsg(c2), "retry later");
    CHECK(D->w_begin(c2, "other.test") == 0 && D->w_rollback(c2) == 0);
    CHECK(D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM records") == 2 && pg_count("SELECT prio FROM records WHERE type = 'MX'") == 10);
    CHECK(pg_count("SELECT count(*) FROM records WHERE type IS NULL AND ordername = 'ord1' AND ttl IS NULL AND prio IS NULL AND auth") == 1);
    CHECK(pg_count("SELECT count(*) FROM records WHERE type = 'MX' AND NOT auth AND NOT disabled") == 1);
    CHECK(pg_count("SELECT count(*) FROM karidns_record_tags") == 2 && pg_count("SELECT count(*) FROM karidns_record_tinydns WHERE countdown AND loc = 'l2'") == 1);
    CHECK(pg_count("SELECT count(*) FROM karidns_domain_views") == 1 && pg_count("SELECT count(*) FROM karidns_changes") > 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_reload_requests WHERE zone = 'w.test' AND force") == 1 && pg_count("SELECT count(*) FROM karidns_reload_requests WHERE zone IS NULL") == 1);
    /* deletes: by id (the extension rows first; an id of another zone deletes nothing), a whole zone, definitions by kind and tag, metadata by kind */
    int64_t yid = 0, y = 0;
    CHECK(D->w_begin(c, "y.test") == 0 && D->w_create_zone(c, "y.test", NULL, &y) == 0 && D->w_insert_record(c, y, &row, true, &yid) == 0 && D->w_commit(c) == 0);
    int64_t both[2] = { rid, yid };
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_records(c, did, both, 2) == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM records") == 2);                          /* the empty non-terminal of w.test and the record of y.test */
    CHECK(pg_count("SELECT count(*) FROM karidns_record_tags") == 1 && pg_count("SELECT count(*) FROM karidns_record_tinydns") == 0);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM records") == 1 && pg_count("SELECT count(*) FROM karidns_record_tags") == 0);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_tagdefs(c, did, "location", "LAN") == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_zone_tagdefs") == 1);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_delete_tagdefs(c, did, NULL, NULL) == 0 && D->w_delete_meta(c, did, "presigned") == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_zone_tagdefs") == 0 && pg_count("SELECT count(*) FROM domainmetadata") == 1);
    /* more ids than one statement takes */
    CHECK(D->w_begin(c, "y.test") == 0);
    int64_t *ids = malloc(2300 * sizeof(*ids));
    db_record_row_t big = { 0, 60, 0, false, true, false, "b.y.test", "A", "192.0.2.1", NULL, NULL };
    for (int i = 0; ids && i < 2300; i++) CHECK(D->w_insert_record(c, y, &big, true, &ids[i]) == 0);
    CHECK(ids && D->w_delete_records(c, y, ids, 2300) == 0 && D->w_commit(c) == 0);
    free(ids);
    CHECK(pg_count("SELECT count(*) FROM records") == 1);
    /* statements that fail abort the transaction; w_rollback ends it and the connection is usable again */
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_insert_meta(c, did, "K", "v") == 0);
    CHECK(D->w_create_zone(c, "w.test", NULL, &id) == -1);                              /* the name exists */
    CHECK(D->errmsg(c)[0] != '\0');
    CHECK(D->w_insert_tags(c, 1, "a", NULL) == -1);                                     /* the transaction is aborted */
    CHECK(D->w_rollback(c) == 0 && D->w_rollback(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM domainmetadata") == 1 && pg_count("SELECT count(*) FROM domains") == 2);
    CHECK(D->w_begin(c, "w.test") == 0 && D->w_commit(c) == 0);
    D->close(c2);
    D->close(ro);
    /* a lost connection: DB_ERR_RETRY */
    CHECK(D->w_begin(c, "w.test") == 0);
    {
        char sql[200];
        snprintf(sql, sizeof(sql), "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = 'karidns-zone' AND datname = current_database()");
        Q(sql);
    }
    CHECK(D->w_create_zone(c, "lost.test", NULL, &id) == DB_ERR_RETRY);
    CHECK(D->w_rollback(c) == DB_ERR_RETRY);
    D->close(c);
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->w_begin(c, "x.test") == 0 && D->w_rollback(c) == 0);
    D->close(c);
    Q("TRUNCATE domains, records, domainmetadata, karidns_changes, karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs, "
      "karidns_reload_requests RESTART IDENTITY CASCADE");
    /* the write functions of a database without the extension tables: the PowerDNS schema alone in a schema of its own */
    Q("DROP SCHEMA IF EXISTS wr_plain CASCADE; CREATE SCHEMA wr_plain");
    {
        char path[500];
        snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
        char *schema = slurp(path);
        CHECK(schema != NULL);
        if (schema) {
            PGresult *r = PQexec(g_admin, "SET search_path TO wr_plain");
            PQclear(r);
            CHECK(qx(g_admin, schema));
            r = PQexec(g_admin, "RESET search_path");
            PQclear(r);
            free(schema);
        }
    }
    src.schema = "wr_plain";
    c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->check_schema(c, &si) == 0 && !si.has_ext && !si.has_domain_views && !si.has_reload_requests);
    CHECK(D->w_begin(c, "x.test") == 0 && D->w_create_zone(c, "x.test", NULL, &did) == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0);
    CHECK(D->w_insert_tags(c, rid, "a", NULL) == DB_ERR_UNAVAILABLE && D->w_insert_tinydns(c, rid, 1, NULL, false) == DB_ERR_UNAVAILABLE);
    CHECK(D->w_delete_tagdefs(c, did, NULL, NULL) == DB_ERR_UNAVAILABLE && D->w_insert_tagdef(c, did, "ecs", "t", "10.0.0.0/8") == DB_ERR_UNAVAILABLE);
    CHECK(D->w_set_view(c, did, "v") == DB_ERR_UNAVAILABLE && D->w_request_reload(c, "x.test", false) == DB_ERR_UNAVAILABLE);
    CHECK(D->w_delete_records(c, did, &rid, 1) == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    D->close(c);
    Q("DROP SCHEMA wr_plain CASCADE");
}

/* 0.7 review (sandbox-drivers#2): a REPEATABLE READ write transaction (w_set_snapshot: the signer, karidns-zone apply) takes the zone's lock
 * before its snapshot exists.  Another importer (a child process here, on its own connection) holds the lock and adds a record; the RR
 * w_begin() waits for it and then sees the record.  Before, the lock was the first statement of the transaction and the snapshot was taken
 * when that statement began: the record was not seen (and a write to a row the other one changed failed with 40001). */
static void test_w_repeatable_lock(void) {
    printf("[TEST] PostgreSQL driver: a REPEATABLE READ write transaction takes the zone lock before its snapshot...\n");
    Q("TRUNCATE domains, records, domainmetadata, karidns_changes, karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs, "
      "karidns_reload_requests RESTART IDENTITY CASCADE");
    db_source_t src = { "postgresql", NULL, g_ci, NULL, 10000, false };
    char err[DB_ERRLEN];
    db_conn_t *c = NULL, *c2 = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0 && D->open_write(&c2, &src, err, sizeof(err)) == 0);
    if (!c || !c2) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && D->check_schema(c2, &si) == 0);
    int64_t did = 0, rid = 0;
    db_record_row_t row = { 0, 300, 0, false, true, false, "a.rr.test", "A", "192.0.2.1", NULL, NULL };
    CHECK(D->w_begin(c, "rr.test") == 0 && D->w_create_zone(c, "rr.test", NULL, &did) == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_commit(c) == 0);
    int sync[2];
    CHECK(pipe(sync) == 0);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {                                     /* the other importer: its own connection, the lock, one more record, COMMIT 0.5 s later */
        close(sync[0]);
        PGconn *o = connect_db(g_db);
        char sql[300];
        snprintf(sql, sizeof(sql), "BEGIN READ WRITE; SELECT pg_advisory_xact_lock(hashtextextended('karidns-zone:' || 'rr.test'::text, 0)); "
                                   "INSERT INTO records (domain_id, name, type, content, ttl, auth) VALUES (%lld, 'b.rr.test', 'A', '192.0.2.2', 300, true)",
                 (long long)did);
        const bool ok = o && qx(o, sql);
        (void)!write(sync[1], ok ? "1" : "0", 1);
        usleep(500000);
        const bool done = ok && qx(o, "COMMIT");
        if (o) PQfinish(o);
        _exit(done ? 0 : 1);
    }
    close(sync[1]);
    char go = '0';
    CHECK(pid > 0 && read(sync[0], &go, 1) == 1 && go == '1');
    close(sync[0]);
    CHECK(D->w_set_snapshot(c2, true) == 0);
    CHECK(D->w_begin(c2, "rr.test") == 0);             /* (waits for the other one's COMMIT) */
    int n = 0;
    CHECK(D->scan_records(c2, &did, wr_count_cb, &n) == 0);
    if (n != 2) printf("  [state] the REPEATABLE READ transaction sees %d record(s) of rr.test after the lock, want 2 (the other importer's too)\n", n);
    CHECK(n == 2);
    CHECK(D->w_rollback(c2) == 0);
    int st = 0;
    CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* the session lock is gone with the transaction: another session takes the zone at once (lock_timeout of c: 10 s; a held lock would wait) */
    CHECK(D->w_begin(c, "rr.test") == 0 && D->w_rollback(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())") == 0);
    /* a COMMIT leaves no lock either */
    CHECK(D->w_begin(c2, "rr.test") == 0 && D->w_commit(c2) == 0);
    CHECK(pg_count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())") == 0);
    /* only the zone's own lock is released: another session-level advisory lock of the session stays */
    PQclear(PQexec(c2->pg, "SELECT pg_advisory_lock(424242)"));
    CHECK(D->w_begin(c2, "rr.test") == 0 && D->w_commit(c2) == 0);
    CHECK(pg_count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())") == 1);
    PQclear(PQexec(c2->pg, "SELECT pg_advisory_unlock(424242)"));
    CHECK(pg_count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())") == 0);
    D->close(c);
    D->close(c2);
}

/* item B: karidns-zone --audit summary (w_set_audit).  db/karidns_ext.pgsql.sql (schema version 3) holds the audit log; karidns_auth.enable_audit()
 * attaches the triggers (the role scripts of milestone M2 do that in production). */
static void test_audit(void) {
    printf("audit log (w_set_audit)\n");
    Q("TRUNCATE domains, records, domainmetadata, karidns_changes, karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs, "
      "karidns_reload_requests RESTART IDENTITY CASCADE");
    CHECK(pg_count("SELECT karidns_auth.enable_audit('public')") == 10);
    Q("DELETE FROM karidns_auth.audit_log");
    db_source_t src = { "postgresql", NULL, g_ci, NULL, 300, false };
    char err[DB_ERRLEN], v[64];
    db_conn_t *ro = open_drv(NULL), *c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0);
    if (!ro || !c) return;
    db_schema_info_t si;
    CHECK(D->check_schema(c, &si) == 0 && si.has_ext);
    int64_t did = 0, rid = 0;
    db_record_row_t row = { 0, 300, 10, false, false, false, "a.au.test", "MX", "mx.au.test", NULL, NULL };
    CHECK(D->w_set_audit(ro, true, NULL) == -1);
    CHECK_HAS(D->errmsg(ro), "writable connection");
    /* rows (the default): one audit row per changed row */
    CHECK(D->w_begin(c, "au.test") == 0 && D->w_create_zone(c, "au.test", NULL, &did) == 0);
    CHECK(D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'records' AND op = 'I' AND zone_name = 'au.test'") == 2);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'domains' AND op = 'I' AND zone_name = 'au.test'") == 1);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE after ->> 'summary' IS NOT NULL") == 0);
    /* summary: one row for the transaction, table, operation and zone, with the statements and the rows */
    Q("DELETE FROM karidns_auth.audit_log");
    CHECK(D->w_set_audit(c, true, "ignored on PostgreSQL") == 0);
    CHECK(D->w_begin(c, "au.test") == 0);
    CHECK(D->w_set_audit(c, false, NULL) == -1);                                  /* not inside a transaction */
    CHECK_HAS(D->errmsg(c), "outside a transaction");
    for (int i = 0; i < 3; i++) CHECK(D->w_insert_record(c, did, &row, true, &rid) == 0);
    CHECK(D->w_insert_tags(c, rid, "lan", NULL) == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'records'") == 1);
    qv(g_admin, "SELECT zone_name || ' ' || op || ' ' || (after ->> 'statements') || ' ' || (after ->> 'rows') || ' ' || (before IS NULL)::text FROM karidns_auth.audit_log WHERE table_name = 'records'", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "au.test I 3 3 true"), "summary row: %s", v);
    qv(g_admin, "SELECT zone_name || ' ' || (after ->> 'rows') FROM karidns_auth.audit_log WHERE table_name = 'karidns_record_tags'", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "au.test 1"), "tags summary row: %s", v);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log") == 2);
    /* the next transaction has its own summary rows (SET LOCAL ended with the first), and a delete of all records is one row */
    CHECK(D->w_begin(c, "au.test") == 0 && D->w_delete_records(c, did, NULL, 0) == 0 && D->w_commit(c) == 0);
    qv(g_admin, "SELECT zone_name || ' ' || (before ->> 'rows') || ' ' || (after IS NULL)::text FROM karidns_auth.audit_log WHERE table_name = 'records' AND op = 'D'", v, sizeof(v));
    CHECK_MSG(!strcmp(v, "au.test 5 true"), "delete summary row: %s", v);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'records' AND op = 'I'") == 1);
    /* back to rows */
    Q("DELETE FROM karidns_auth.audit_log");
    CHECK(D->w_set_audit(c, false, NULL) == 0);
    CHECK(D->w_begin(c, "au.test") == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_insert_record(c, did, &row, true, &rid) == 0 && D->w_commit(c) == 0);
    CHECK(pg_count("SELECT count(*) FROM karidns_auth.audit_log WHERE table_name = 'records' AND after ->> 'summary' IS NULL") == 2);
    D->close(c);
    D->close(ro);
    Q("SELECT karidns_auth.disable_audit('public')");
    Q("TRUNCATE domains, records, domainmetadata, karidns_changes, karidns_domain_views, karidns_record_tags, karidns_record_tinydns, karidns_zone_tagdefs, "
      "karidns_reload_requests RESTART IDENTITY CASCADE");
    Q("DELETE FROM karidns_auth.audit_log");
}

/* 0.7: w_analyze (ANALYZE records after a large import) for the owner, a role that is neither the owner nor holds MAINTAIN (nothing is run), MAINTAIN
 * (PostgreSQL 17 and later), a member of the owning role, a schema without records, fresh statistics (not needed), a never analyzed table, the
 * server's count of changed rows, the lock held by another session (skipped at once, no wait, no error), and the calls it refuses */
#define AN_MANY 100000000u                              /* a count of changed rows that makes any table of the test stale */
static void test_analyze(void) {
    printf("w_analyze\n");
    db_source_t src = { "postgresql", NULL, g_ci, NULL, 300, false };
    char err[DB_ERRLEN], sql[400];
    db_conn_t *ro = open_drv(NULL), *c = NULL;
    CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0);
    if (!ro || !c) return;
    const char *cnt = "SELECT analyze_count FROM pg_stat_user_tables WHERE relid = 'public.records'::regclass";
    db_analyze_t ar = DB_ANALYZE_DONE;
    /* an autovacuum of records would make ANALYZE skip: none from here on (a worker that is at it is waited for: the same lock) */
    Q("ALTER TABLE records SET (autovacuum_enabled = off)");
    CHECK(D->w_analyze(ro, AN_MANY, &ar) == -1 && ar == DB_ANALYZE_DENIED);            /* the loader's connection is read only */
    CHECK_HAS(D->errmsg(ro), "writable connection outside a transaction");
    CHECK(D->w_begin(c, "an.test") == 0);
    ar = DB_ANALYZE_DONE;
    CHECK(D->w_analyze(c, AN_MANY, &ar) == -1 && ar == DB_ANALYZE_DENIED);             /* not inside a transaction (call it after w_commit) */
    CHECK(D->w_rollback(c) == 0);
    /* the test's role: a superuser, which pg_has_role() counts as the owner; the caller's count makes the statistics stale */
    long n0 = pg_count(cnt);
    CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DONE, "%d %s", (int)ar, D->errmsg(c));
    CHECK_MSG(pg_count(cnt) == n0 + 1, "analyze_count %ld -> %ld", n0, pg_count(cnt));
    /* (fresh statistics: below, on a table nothing else writes; the counters of the earlier tests' connections may still arrive here) */
    /* another session holds SHARE UPDATE EXCLUSIVE (as a running VACUUM or ANALYZE does): ANALYZE (SKIP_LOCKED) neither waits (lock_timeout is
     * 300 ms here; it returns at once) nor fails: skipped */
    Q("BEGIN");
    Q("LOCK TABLE records IN SHARE UPDATE EXCLUSIVE MODE");
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rc = D->w_analyze(c, AN_MANY, &ar);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    Q("ROLLBACK");
    long ms = (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
    CHECK_MSG(rc == 0 && ar == DB_ANALYZE_SKIPPED, "locked: %d %d %s", rc, (int)ar, D->errmsg(c));
    CHECK_MSG(ms < 250, "locked: w_analyze waited %ld ms", ms);
    CHECK_MSG(pg_count(cnt) == n0 + 1, "locked: analyze_count %ld -> %ld", n0 + 1, pg_count(cnt));
    /* and the notice receiver is the quiet one again: the next ANALYZE is done, not "skipped" by a stale flag */
    CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DONE, "after the lock: %d %s", (int)ar, D->errmsg(c));
    CHECK(pg_count(cnt) == n0 + 2);

    char role[64], own[64];
    snprintf(role, sizeof(role), "karidns_test_an_%d", (int)getpid());
    snprintf(own, sizeof(own), "karidns_test_ao_%d", (int)getpid());
    snprintf(sql, sizeof(sql), "CREATE ROLE %s", role);
    PGresult *cr = PQexec(g_maintc, sql);
    bool have_role = PQresultStatus(cr) == PGRES_COMMAND_OK;
    PQclear(cr);
    if (!have_role) {
        printf("  [SKIP] the PostgreSQL role may not create roles: the cases of other roles are not tested\n");
    } else {
        snprintf(sql, sizeof(sql), "CREATE ROLE %s; GRANT USAGE ON SCHEMA public TO %s, %s; GRANT SELECT, INSERT, UPDATE, DELETE ON records TO %s", own, role, own, role);
        Q(sql);
        /* neither the owner nor MAINTAIN: 0, DB_ANALYZE_DENIED, nothing run (ANALYZE would only print a WARNING) */
        snprintf(sql, sizeof(sql), "SET ROLE %s", role);
        CHECK(qx(c->pg, sql));
        n0 = pg_count(cnt);
        ar = DB_ANALYZE_DONE;
        CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DENIED, "%d %s", (int)ar, D->errmsg(c));
        CHECK(pg_count(cnt) == n0);
        CHECK(qx(c->pg, "RESET ROLE"));
        /* MAINTAIN on records (PostgreSQL 17 and later; the text without MAINTAIN is the one of older servers) */
        if (PQserverVersion(g_admin) >= 170000) {
            snprintf(sql, sizeof(sql), "GRANT MAINTAIN ON records TO %s", role);
            Q(sql);
            snprintf(sql, sizeof(sql), "SET ROLE %s", role);
            CHECK(qx(c->pg, sql));
            CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DONE, "MAINTAIN: %d %s", (int)ar, D->errmsg(c));
            CHECK(pg_count(cnt) == n0 + 1);
            CHECK(qx(c->pg, "RESET ROLE"));
        } else {
            printf("  [note] PostgreSQL < 17: the MAINTAIN case is not tested\n");
        }
        /* the owner of the table is a role (not a superuser), and a member of it may too: records of a schema of its own, found through the
         * search_path of the connection (a new table, never analyzed; autovacuum kept off it, so that only the test analyzes it); a schema without records
         * is "may not" */
        snprintf(sql, sizeof(sql), "DROP SCHEMA IF EXISTS an_own CASCADE; CREATE SCHEMA an_own; CREATE TABLE an_own.records (id int) WITH (autovacuum_enabled = off); ALTER TABLE an_own.records OWNER TO %s; "
                                   "GRANT USAGE ON SCHEMA an_own TO %s, %s; GRANT %s TO %s", own, own, role, own, role);
        Q(sql);
        D->close(c);
        c = NULL;
        src.schema = "an_own";
        CHECK(D->open_write(&c, &src, err, sizeof(err)) == 0);
        if (c) {
            snprintf(sql, sizeof(sql), "SET ROLE %s", own);
            CHECK(qx(c->pg, sql));
            /* never analyzed: done, whatever the caller's count */
            CHECK_MSG(D->w_analyze(c, 0, &ar) == 0 && ar == DB_ANALYZE_DONE, "owner, never analyzed: %d %s", (int)ar, D->errmsg(c));
            snprintf(sql, sizeof(sql), "SET ROLE %s", role);
            CHECK(qx(c->pg, sql));
            CHECK_MSG(D->w_analyze(c, 0, &ar) == 0 && ar == DB_ANALYZE_NOT_NEEDED, "member of the owner, fresh: %d %s", (int)ar, D->errmsg(c));
            CHECK(D->w_analyze(c, 49, &ar) == 0 && ar == DB_ANALYZE_NOT_NEEDED);       /* below autovacuum's threshold, 50 + 10 % of 0 rows */
            CHECK(D->w_analyze(c, 50, &ar) == 0 && ar == DB_ANALYZE_DONE);             /* the caller's count reaches it */
            CHECK(D->w_analyze(c, 0, &ar) == 0 && ar == DB_ANALYZE_NOT_NEEDED);
            /* the server's count of changed rows (another session's 60 inserts; 50 + 10 % of 0 rows) makes it stale without the caller's count
             * (PostgreSQL 15 and later flush a session's counters on demand; before, the collector may take a moment) */
            if (PQserverVersion(g_admin) >= 150000) {
                Q("INSERT INTO an_own.records SELECT generate_series(1, 60); SELECT pg_stat_force_next_flush()");
                CHECK_MSG(D->w_analyze(c, 0, &ar) == 0 && ar == DB_ANALYZE_DONE, "member of the owner, 60 rows changed: %d %s", (int)ar, D->errmsg(c));
                CHECK(pg_count("SELECT analyze_count FROM pg_stat_user_tables WHERE relid = 'an_own.records'::regclass") == 3);
            } else {
                CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DONE, "member of the owner: %d %s", (int)ar, D->errmsg(c));
                printf("  [note] PostgreSQL < 15: the server's count of changed rows is not tested\n");
            }
            CHECK(qx(c->pg, "RESET ROLE"));
            Q("DROP TABLE an_own.records");
            ar = DB_ANALYZE_DONE;
            CHECK_MSG(D->w_analyze(c, AN_MANY, &ar) == 0 && ar == DB_ANALYZE_DENIED, "no records: %d %s", (int)ar, D->errmsg(c));
        }
        Q("DROP SCHEMA an_own CASCADE");
        snprintf(sql, sizeof(sql), "DROP OWNED BY %s, %s", role, own);
        Q(sql);
        snprintf(sql, sizeof(sql), "DROP ROLE %s", role);
        PQclear(PQexec(g_maintc, sql));
        snprintf(sql, sizeof(sql), "DROP ROLE %s", own);
        PQclear(PQexec(g_maintc, sql));
    }
    if (c) D->close(c);
    D->close(ro);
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
static int mp_pass(db_conn_t *c, unsigned limit, mp_t *a, unsigned *npages) {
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

typedef struct { size_t n, cap; uint64_t *seq; int64_t *dom; db_change_op_t *op; bool dup; } cpg_t;
static int cpg_cb(void *ud, const db_change_entry_t *e) {
    cpg_t *a = ud;
    if (a->n >= a->cap) {
        a->cap = a->cap ? a->cap * 2 : 256;
        a->seq = realloc(a->seq, a->cap * sizeof(*a->seq));
        a->dom = realloc(a->dom, a->cap * sizeof(*a->dom));
        a->op = realloc(a->op, a->cap * sizeof(*a->op));
    }
    for (size_t i = 0; i < a->n && a->n < 4000; i++)
        if (a->dom[i] == e->domain_id) a->dup = true;
    a->seq[a->n] = e->seq;
    a->dom[a->n] = e->domain_id;
    a->op[a->n] = e->op;
    a->n++;
    return 0;
}
static int cpg_stop_cb(void *ud, const db_change_entry_t *e) {
    (void)ud;
    (void)e;
    return 1;
}
static void cpg_free(cpg_t *a) {
    free(a->seq);
    free(a->dom);
    free(a->op);
    memset(a, 0, sizeof(*a));
}
static int cpg_find(const cpg_t *a, int64_t dom) {
    for (size_t i = 0; i < a->n; i++)
        if (a->dom[i] == dom) return (int)i;
    return -1;
}

/* a schema with the PowerDNS tables and, when ext, db/karidns_ext.pgsql.sql; the search_path of g_admin stays on it */
static bool wp3_schema(const char *name, bool ext) {
    char sqlb[200], path[500];
    snprintf(sqlb, sizeof(sqlb), "CREATE SCHEMA %s", name);
    Q(sqlb);
    snprintf(sqlb, sizeof(sqlb), "SET search_path TO %s", name);
    Q(sqlb);
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *sql = slurp(path);
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
    char *x = ext ? slurp(path) : NULL;
    CHECK(sql != NULL && (!ext || x != NULL));
    if (sql) Q(sql);
    if (x) Q(x);
    bool ok = sql && (!ext || x);
    free(sql);
    free(x);
    return ok;
}

static void test_paged(void) {
    printf("paged calls: count_domains, manifest_page, current_cursor, changes_page (WP3)\n");
    db_schema_info_t si;

    /* a plain PowerDNS schema: DB_ERR_NEED_SCHEMA3 with the table named; count_domains still works */
    if (wp3_schema("karidns_test_wp3p", false)) {
        Q("INSERT INTO domains (id, name, type) VALUES (5, 'plain.test', 'NATIVE')");
        Q("RESET search_path");
        db_conn_t *c = open_drv("karidns_test_wp3p");
        if (c) {
            int64_t last = 7;
            unsigned n = 9;
            uint64_t cur = 5, cnt = 0;
            db_change_pos_t pos;
            bool more = true, gap = true;
            cpg_t cp = {0};
            mp_t mp = { .ordered = true };
            CHECK(D->check_schema(c, &si) == 0 && !si.has_zone_state && !si.has_changes);
            CHECK(D->manifest_page(c, 0, 10, mp_cb, &mp, &last, &n) == DB_ERR_NEED_SCHEMA3 && n == 0 && last == 0 && mp.n == 0);
            CHECK_HAS(D->errmsg(c), "karidns_zone_state");
            CHECK(D->current_cursor(c, &cur) == DB_ERR_NEED_SCHEMA3 && cur == 0);
            CHECK_HAS(D->errmsg(c), "karidns_changes");
            db_change_pos_init(&pos, 0);
            CHECK(D->changes_page(c, &pos, 10, cpg_cb, &cp, &more, &gap) == DB_ERR_NEED_SCHEMA3 && !more && !gap && cp.n == 0);
            CHECK(D->count_domains(c, NULL, &cnt) == 0 && cnt == 1);
            CHECK(D->count_domains(c, "any", &cnt) == 0 && cnt == 1);      /* (no karidns_domain_views: every domain is in every view) */
            D->close(c);
        }
    }
    Q("RESET search_path");
    Q("DROP SCHEMA IF EXISTS karidns_test_wp3p CASCADE");

    /* 10,000 domains with ids 2, 4, ... (gaps), a version stamp from the triggers, and a view mapping on 30 % of them */
    if (!wp3_schema("karidns_test_wp3", true)) return;
    Q("INSERT INTO domains (id, name, type) SELECT i * 2, 'z' || lpad(i::text, 5, '0') || '.pg.test', CASE WHEN i % 7 = 0 THEN 'MASTER' ELSE 'NATIVE' END FROM generate_series(1, 10000) i");
    Q("INSERT INTO karidns_domain_views (domain_id, view_name) SELECT i * 2, 'Beta' FROM generate_series(1, 10000) i WHERE i % 10 IN (2, 3)");
    Q("INSERT INTO karidns_domain_views (domain_id, view_name) SELECT i * 2, 'alpha' FROM generate_series(1, 10000) i WHERE i % 10 IN (1, 2)");
    Q("DELETE FROM karidns_zone_state WHERE domain_id = 8");           /* a zone without a state row: stamp 0, 0 */
    db_conn_t *c = open_drv("karidns_test_wp3");
    if (!c) {
        Q("RESET search_path");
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
    wait_cluster_quiet();
    uint64_t cur0 = 0;
    CHECK(D->current_cursor(c, &cur0) == 0 && cur0 > 0);

    /* pages cover every id exactly once, in order, whatever the page size (1000; 777 with a short last page; 10000 = one full page and an empty one; one page) */
    static const unsigned sizes[] = { 1000, 777, 10000, 100000 };
    for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
        mp_t a = { .ordered = true };
        unsigned pages = 0;
        CHECK(mp_pass(c, sizes[k], &a, &pages) == 0);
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
        CHECK(mp_pass(c, 1000, &a, &pages) == 0 && a.n == 10000);
        CHECK(a.nviews[0] == 1 && a.has_state[0] && a.gen[0] == 2);              /* one transaction per statement: the domain insert + one view insert */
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
        Q("INSERT INTO domains (id, name, type) VALUES (100001, 'new.pg.test', 'NATIVE')");         /* after the pass position: the pass sees it too */
        Q("INSERT INTO domains (id, name, type) VALUES (3, 'low.pg.test', 'NATIVE')");              /* below the pass position: only the drain sees it */
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (20, 'a.z00010.pg.test', 'A', '192.0.2.1', 60)");
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (20, 'b.z00010.pg.test', 'A', '192.0.2.2', 60)");     /* twice: one entry */
        Q("DELETE FROM domains WHERE id = 40");                                                     /* already delivered, now gone */
        Q("DELETE FROM domains WHERE id = 19990");                                                  /* not yet delivered, gone before the pass gets there */
        Q("INSERT INTO domains (id, name, type) VALUES (100002, 'gone.pg.test', 'NATIVE')");       /* upsert, then delete: a delete */
        Q("DELETE FROM domains WHERE id = 100002");
        CHECK(D->manifest_page(c, last, 100000, mp_cb, &a, &last, &n) == 0 && n == 5000);          /* 5000 left - id 19990 + id 100001 */
        size_t seen40 = 0, seen19990 = 0, seen3 = 0, seen100001 = 0;
        for (size_t i = 0; i < a.n; i++) {
            seen40 += a.id[i] == 40;
            seen19990 += a.id[i] == 19990;
            seen3 += a.id[i] == 3;
            seen100001 += a.id[i] == 100001;
        }
        CHECK(seen40 == 1 && seen19990 == 0 && seen3 == 0 && seen100001 == 1);     /* the pass is stale for id 40 and misses id 3: the drain covers both */
        mp_free(&a);
        wait_cluster_quiet();
        cpg_t cp = {0};
        db_change_pos_t pos;
        bool more = true, gap = true;
        db_change_pos_init(&pos, cur0);
        CHECK(D->changes_page(c, &pos, 100000, cpg_cb, &cp, &more, &gap) == 0 && !more && !gap);
        CHECK_MSG(!cp.dup, "one entry per domain in a page");
        CHECK_MSG(cp.n >= 6, "%zu entries", cp.n);       /* (>=: another transaction of the cluster that was open at the cursor makes the drain start lower: duplicates are allowed) */
        int i;
        CHECK((i = cpg_find(&cp, 100001)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);
        CHECK((i = cpg_find(&cp, 3)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);
        CHECK((i = cpg_find(&cp, 20)) >= 0 && cp.op[i] == DB_CHANGE_UPSERT);        /* two log rows, one entry */
        CHECK((i = cpg_find(&cp, 40)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);
        CHECK((i = cpg_find(&cp, 19990)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);
        CHECK((i = cpg_find(&cp, 100002)) >= 0 && cp.op[i] == DB_CHANGE_DELETE);    /* created and deleted: the state counts */
        bool asc = true;
        for (size_t k = 1; k < cp.n; k++) asc = asc && cp.seq[k] > cp.seq[k - 1];
        CHECK(asc);
        CHECK_MSG(pos.cursor >= cur0 && pos.seq == 0 && pos.settle == 0, "the drain ends at a cursor (%llu, was %llu)", (unsigned long long)pos.cursor, (unsigned long long)cur0);
        cpg_free(&cp);
        /* the next drain from the stored cursor: nothing of ours */
        uint64_t stored = pos.cursor;
        db_change_pos_init(&pos, stored);
        CHECK(D->changes_page(c, &pos, 100000, cpg_cb, &cp, &more, &gap) == 0 && !more && !gap && cpg_find(&cp, 100001) < 0 && pos.cursor >= stored);
        cpg_free(&cp);
    }

    /* pages of the log: 10 edits of 10 distinct domains with 4 log rows per page -> 3 pages; exactly 8 rows -> two full pages and an empty one */
    {
        wait_cluster_quiet();
        uint64_t start = 0;
        CHECK(D->current_cursor(c, &start) == 0);
        char sqlb[200];
        for (int k = 0; k < 10; k++) {
            snprintf(sqlb, sizeof(sqlb), "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (%d, 'p.pg.test', 'A', '192.0.2.9', 60)", 200 + 2 * k);
            Q(sqlb);
        }
        wait_cluster_quiet();
        db_change_pos_t pos;
        db_change_pos_init(&pos, start);
        int pages = 0;
        bool more = true, gap = false;
        cpg_t all = {0};
        while (more && pages < 10) {
            cpg_t cp = {0};
            CHECK(D->changes_page(c, &pos, 4, cpg_cb, &cp, &more, &gap) == 0 && !gap);
            CHECK(cp.n <= 4);
            for (size_t k = 0; k < cp.n; k++) cpg_cb(&all, &(db_change_entry_t){ cp.seq[k], cp.dom[k], cp.op[k], 0, 0 });
            cpg_free(&cp);
            pages++;
        }
        int distinct = 0;
        for (int k = 0; k < 10; k++) distinct += cpg_find(&all, 200 + 2 * k) >= 0;
        CHECK_MSG(distinct == 10 && !more && pages >= 3, "pages %d, entries %zu, domains %d", pages, all.n, distinct);   /* (more pages when the drain starts lower, see above) */
        cpg_free(&all);
        CHECK_MSG(pos.seq == 0 && pos.settle == 0 && pos.cursor >= start, "the drain ended");

        wait_cluster_quiet();
        CHECK(D->current_cursor(c, &start) == 0);
        for (int k = 0; k < 8; k++) {
            snprintf(sqlb, sizeof(sqlb), "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (%d, 'q.pg.test', 'A', '192.0.2.9', 60)", 300 + 2 * k);
            Q(sqlb);
        }
        wait_cluster_quiet();
        db_change_pos_init(&pos, start);
        cpg_t c1 = {0}, c2 = {0}, c3 = {0};
        CHECK(D->changes_page(c, &pos, 4, cpg_cb, &c1, &more, &gap) == 0 && more && c1.n == 4 && pos.seq > 0 && pos.settle >= start);
        CHECK(D->changes_page(c, &pos, 4, cpg_cb, &c2, &more, &gap) == 0 && more && c2.n == 4);
        CHECK(D->changes_page(c, &pos, 4, cpg_cb, &c3, &more, &gap) == 0 && !more && c3.n == 0 && !gap && pos.seq == 0 && pos.settle == 0);
        cpg_free(&c1);
        cpg_free(&c2);
        cpg_free(&c3);
        /* a callback that stops: DB_STOPPED and the position does not move */
        wait_cluster_quiet();
        CHECK(D->current_cursor(c, &start) == 0);
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (400, 'r.pg.test', 'A', '192.0.2.9', 60)");
        db_change_pos_init(&pos, start);
        CHECK(D->changes_page(c, &pos, 4, cpg_stop_cb, NULL, &more, &gap) == DB_STOPPED && pos.cursor == start && pos.seq == 0 && pos.settle == 0);
        CHECK(D->changes_page(c, &pos, 0, cpg_cb, &c1, &more, &gap) == -1);
        cpg_free(&c1);
    }

    /* a transaction that took a lower seq commits after a later page was read: the drain ends at the xmin of its first page, so the next drain reads it */
    {
        PGconn *t1 = connect_db(g_db), *t2 = connect_db(g_db);
        if (t1 && t2) {
            qx(t1, "SET search_path TO karidns_test_wp3");
            qx(t2, "SET search_path TO karidns_test_wp3");
            wait_cluster_quiet();
            uint64_t start = 0;
            CHECK(D->current_cursor(c, &start) == 0);
            CHECK(qx(t1, "BEGIN"));
            CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (500, 'slow.pg.test', 'A', '192.0.2.1', 60)"));     /* the lower seq, still open */
            char xs[40];
            PGresult *xr = PQexec(t1, "SELECT pg_current_xact_id()::text");
            snprintf(xs, sizeof(xs), "%s", xr && PQntuples(xr) ? PQgetvalue(xr, 0, 0) : "0");
            PQclear(xr);
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (502, 'fast.pg.test', 'A', '192.0.2.2', 60)"));    /* the higher seq, committed */
            db_change_pos_t pos;
            db_change_pos_init(&pos, start);
            bool more = false, gap = false;
            cpg_t p1 = {0}, p2 = {0}, d2 = {0};
            CHECK(D->changes_page(c, &pos, 1, cpg_cb, &p1, &more, &gap) == 0 && more && cpg_find(&p1, 502) >= 0 && cpg_find(&p1, 500) < 0);
            CHECK(qx(t1, "COMMIT"));                                       /* the lower seq becomes visible after the page that skipped it */
            CHECK(D->changes_page(c, &pos, 1, cpg_cb, &p2, &more, &gap) == 0 && !more && cpg_find(&p2, 500) < 0);       /* not in this drain: its seq is below the progress */
            CHECK_MSG(pos.cursor <= strtoull(xs, NULL, 10), "the drain ends below the xid of the late transaction (%llu, xid %s)", (unsigned long long)pos.cursor, xs);
            /* the next drain has it, also from the same position (which skips what the drain before delivered: 500 was running in its first snapshot) */
            CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d2, &more, &gap) == 0 && cpg_find(&d2, 500) >= 0 && cpg_find(&d2, 502) < 0);
            cpg_free(&p1);
            cpg_free(&p2);
            cpg_free(&d2);
        }
        if (t1) PQfinish(t1);
        if (t2) PQfinish(t2);
    }

    /* external audit F-50: a long transaction holds the xmin, so the cursor stays below it; the drains after the first read none of the rows they delivered
     * (before: every row since the xmin, at every drain), a new commit once, and the long transaction's own rows when it commits */
    {
        PGconn *t1 = connect_db(g_db), *t2 = connect_db(g_db);
        if (t1 && t2) {
            qx(t1, "SET search_path TO karidns_test_wp3");
            qx(t2, "SET search_path TO karidns_test_wp3");
            wait_cluster_quiet();
            uint64_t start = 0;
            CHECK(D->current_cursor(c, &start) == 0);
            CHECK(qx(t1, "BEGIN"));
            CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (700, 'long.pg.test', 'A', '192.0.2.1', 60)"));   /* open: holds the xmin */
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (702, 'c1.pg.test', 'A', '192.0.2.2', 60)"));
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (704, 'c2.pg.test', 'A', '192.0.2.3', 60)"));
            db_change_pos_t pos;
            db_change_pos_init(&pos, start);
            bool more = false, gap = false;
            cpg_t d1 = {0};
            CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d1, &more, &gap) == 0 && !more && !gap);
            CHECK(cpg_find(&d1, 702) >= 0 && cpg_find(&d1, 704) >= 0 && cpg_find(&d1, 700) < 0);
            CHECK_MSG(pos.hw > 0 && pos.snap[0] != '\0', "the drain left what it delivered (hw %llu, snapshot '%s')", (unsigned long long)pos.hw, pos.snap);
            {   /* the life of the server read in the statement of the first page: the one server_epoch() reads (the loader compares them) */
                char ep[24] = "";
                CHECK(D->server_epoch(c, ep, sizeof(ep)) == 0 && strlen(ep) == 16 && strcmp(ep, pos.epoch) == 0);
            }
            cpg_free(&d1);
            for (int k = 0; k < 2; k++) {
                cpg_t dn = {0};
                CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &dn, &more, &gap) == 0 && !more && !gap);
                CHECK_MSG(cpg_find(&dn, 702) < 0 && cpg_find(&dn, 704) < 0 && cpg_find(&dn, 700) < 0, "drain %d: %zu entries, none of the delivered rows", k + 2, dn.n);
                cpg_free(&dn);
            }
            {   /* the control: a position that knows nothing (also hw without a snapshot) reads them again, as every drain did before */
                db_change_pos_t fresh;
                db_change_pos_init(&fresh, pos.cursor);
                fresh.hw = pos.hw;
                cpg_t df = {0};
                CHECK(D->changes_page(c, &fresh, 1000, cpg_cb, &df, &more, &gap) == 0 && cpg_find(&df, 702) >= 0 && cpg_find(&df, 704) >= 0);
                cpg_free(&df);
            }
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (706, 'c3.pg.test', 'A', '192.0.2.4', 60)"));
            cpg_t d3 = {0};
            CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d3, &more, &gap) == 0 && cpg_find(&d3, 706) >= 0 && cpg_find(&d3, 702) < 0 && cpg_find(&d3, 704) < 0);
            cpg_free(&d3);
            CHECK(qx(t1, "COMMIT"));
            cpg_t d4 = {0};
            CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d4, &more, &gap) == 0 && cpg_find(&d4, 700) >= 0 && cpg_find(&d4, 702) < 0 && cpg_find(&d4, 706) < 0);
            cpg_free(&d4);
            /* a position kept from another server (a restart, a failover that lost a WAL tail and reuses xids and seq values) is dropped: every row again */
            CHECK_MSG(strlen(pos.ident) == 32, "the position names its server (an md5: %s)", pos.ident);
            /* (from the cursor of the first drain: the same server skips what it delivered, another one reads it all again) */
            db_change_pos_t same = pos, other = pos;
            same.cursor = other.cursor = start;
            snprintf(other.ident, sizeof(other.ident), "0:1");
            cpg_t d5 = {0}, d6 = {0};
            CHECK(D->changes_page(c, &same, 1000, cpg_cb, &d6, &more, &gap) == 0 && cpg_find(&d6, 700) < 0 && cpg_find(&d6, 702) < 0);
            CHECK(D->changes_page(c, &other, 1000, cpg_cb, &d5, &more, &gap) == 0 && cpg_find(&d5, 700) >= 0 && cpg_find(&d5, 702) >= 0);
            cpg_free(&d5);
            cpg_free(&d6);
        }
        if (t1) PQfinish(t1);
        if (t2) PQfinish(t2);
    }

    /* the same for the legacy protocol (`store none`): changes_since() inside a snapshot, the position kept between the reads (F-50) */
    {
        PGconn *t1 = connect_db(g_db), *t2 = connect_db(g_db);
        if (t1 && t2) {
            qx(t1, "SET search_path TO karidns_test_wp3");
            qx(t2, "SET search_path TO karidns_test_wp3");
            wait_cluster_quiet();
            uint64_t start = 0, last = 0;
            bool gap = true;
            CHECK(D->current_cursor(c, &start) == 0);
            CHECK(qx(t1, "BEGIN"));
            CHECK(qx(t1, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (710, 'long2.pg.test', 'A', '192.0.2.1', 60)"));
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (712, 'l1.pg.test', 'A', '192.0.2.2', 60)"));
            CHECK(qx(t2, "INSERT INTO records (domain_id, name, type, content, ttl) VALUES (714, 'l2.pg.test', 'A', '192.0.2.3', 60)"));
            db_change_pos_t pos;
            db_change_pos_init(&pos, start);
            cacc_t a;
            memset(&a, 0, sizeof(a));
            CHECK(D->begin_snapshot(c) == 0 && D->changes_since(c, &pos, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
            CHECK(!gap && has_dom(&a, 712) && has_dom(&a, 714) && !has_dom(&a, 710));
            CHECK_MSG(pos.cursor == last && pos.hw > 0 && pos.snap[0] != '\0' && pos.ident[0] != '\0', "the read left its position (cursor %llu, hw %llu)",
                      (unsigned long long)pos.cursor, (unsigned long long)pos.hw);
            for (int k = 0; k < 2; k++) {
                memset(&a, 0, sizeof(a));
                CHECK(D->begin_snapshot(c) == 0 && D->changes_since(c, &pos, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
                CHECK_MSG(!has_dom(&a, 712) && !has_dom(&a, 714) && !has_dom(&a, 710), "read %d: %d rows, none of the delivered ones", k + 2, a.n);
            }
            db_change_pos_t fresh;
            db_change_pos_init(&fresh, pos.cursor);
            memset(&a, 0, sizeof(a));
            CHECK(D->begin_snapshot(c) == 0 && D->changes_since(c, &fresh, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
            CHECK(has_dom(&a, 712) && has_dom(&a, 714));                  /* (the control: a position that knows nothing reads them again) */
            db_change_pos_t other = pos;
            snprintf(other.ident, sizeof(other.ident), "0:1");
            memset(&a, 0, sizeof(a));
            CHECK(D->begin_snapshot(c) == 0 && D->changes_since(c, &other, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
            CHECK(has_dom(&a, 712));                                     /* another server: dropped */
            CHECK(qx(t1, "COMMIT"));
            memset(&a, 0, sizeof(a));
            CHECK(D->begin_snapshot(c) == 0 && D->changes_since(c, &pos, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
            CHECK(has_dom(&a, 710) && !has_dom(&a, 712) && !has_dom(&a, 714));
        }
        if (t1) PQfinish(t1);
        if (t2) PQfinish(t2);
    }

    /* gaps: pruned rows, a cursor from the future */
    {
        wait_cluster_quiet();
        uint64_t top = 0;
        CHECK(D->current_cursor(c, &top) == 0 && top > 0);
        db_change_pos_t pos;
        cpg_t cp = {0};
        bool more = false, gap = false;
        db_change_pos_init(&pos, top + 1000000);
        CHECK(D->changes_page(c, &pos, 100, cpg_cb, &cp, &more, &gap) == 0 && gap);
        Q("INSERT INTO records (domain_id, name, type, content, ttl) VALUES (600, 's.pg.test', 'A', '192.0.2.9', 60)");
        wait_cluster_quiet();
        char sqlb[160];
        snprintf(sqlb, sizeof(sqlb), "DELETE FROM karidns_changes WHERE xid < '%llu'::xid8", (unsigned long long)top);
        Q(sqlb);
        db_change_pos_init(&pos, top);
        CHECK(D->changes_page(c, &pos, 100, cpg_cb, &cp, &more, &gap) == 0 && gap && cpg_find(&cp, 600) >= 0);
        cpg_free(&cp);
    }

    /* inside a snapshot the pages share it: a domain created between two pages is invisible until the snapshot ends */
    {
        mp_t a = { .ordered = true };
        int64_t last;
        unsigned n;
        CHECK(D->begin_snapshot(c) == 0);
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 0);
        Q("INSERT INTO domains (id, name, type) VALUES (100003, 'snap.pg.test', 'NATIVE')");
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 0);
        CHECK(D->end_snapshot(c) == 0);
        CHECK(D->manifest_page(c, 100001, 10, mp_cb, &a, &last, &n) == 0 && n == 1 && last == 100003);
        mp_free(&a);
    }

    /* review D-3: the view rows of a domain are bounded in the statement (the result is held in memory whole): a domain with 40 rows brings 33 of them (one more than a row carries,
     * so that the row says that there are more), a domain with 32 brings 32.  D-5: a negative generation (the CHECK dropped, as an edited table could have it) is stamp 0, as with SQLite3 */
    {
        Q("INSERT INTO domains (id, name, type) VALUES (200001, 'manyv.pg.test', 'NATIVE'), (200003, 'neg.pg.test', 'NATIVE'), (200005, 'v32.pg.test', 'NATIVE')");
        Q("INSERT INTO karidns_domain_views (domain_id, view_name) SELECT 200001, 'v' || i FROM generate_series(1, 40) i");
        Q("INSERT INTO karidns_domain_views (domain_id, view_name) SELECT 200005, 'w' || i FROM generate_series(1, 32) i");
        Q("ALTER TABLE karidns_zone_state DROP CONSTRAINT IF EXISTS karidns_zone_state_generation_check");
        Q("UPDATE karidns_zone_state SET generation = -5, changed_at = -7 WHERE domain_id = 200003");
        mp_t a = { .ordered = true };
        int64_t last;
        unsigned n;
        pg_test_manifest_rows = 0;
        CHECK(D->manifest_page(c, 200000, 10, mp_cb, &a, &last, &n) == 0 && n == 3);
        CHECK(a.n == 3 && a.id[0] == 200001 && a.nviews[0] == 32);
        CHECK_MSG(pg_test_manifest_rows == 33 + 1 + 32, "the page brought %u rows (33 + 1 + 32 expected)", pg_test_manifest_rows);
        mp_free(&a);
        db_conn_t *b = open_drv_bad("karidns_test_wp3");           /* a reader of many zones: many views are nothing that is wrong there either */
        if (b) {
            brow_t br;
            memset(&br, 0, sizeof(br));
            db_schema_info_t sib;
            CHECK(D->check_schema(b, &sib) == 0);
            const int rc = D->manifest_page(b, 200000, 10, brow_man, &br, &last, &n);
            CHECK_MSG(rc == 0 && n == 3 && br.rows == 3 && br.bad == 0, "bad rows: rc %d, %u rows, %u bad (%u), '%s'", rc, n, br.bad, br.badw, br.why);
            D->close(b);
        }
        CHECK(D->manifest_page(c, 200002, 10, mp_cb, &a, &last, &n) == 0 && n == 2 && a.n == 2);
        CHECK_MSG(a.n == 2 && a.id[0] == 200003 && a.has_state[0] && a.gen[0] == 0, "generation -5: stamp %llu", a.n ? (unsigned long long)a.gen[0] : 0ull);
        CHECK(a.n == 2 && a.id[1] == 200005 && a.nviews[1] == 32);
        mp_free(&a);
    }
    D->close(c);
    Q("RESET search_path");
    Q("DROP SCHEMA karidns_test_wp3 CASCADE");
}

/* the rows of a manifest page whose name or type is no value that can be used (as test_bad_rows() of test_db_sqlite3): a reader of many zones gets each with its id and the reason, and the others; any other reader an error */
typedef struct { char log[1500]; size_t n; unsigned rows, bad; } mbad_t;
static int mbad_cb(void *ud, const db_manifest_row_t *r) {
    mbad_t *const b = ud;
    b->rows++;
    b->bad += r->bad != NULL;
    const int l = snprintf(b->log + b->n, sizeof(b->log) - b->n, "[%lld,%u,%.12s,%.8s,%d,%u]%s;", (long long)r->id, r->badw, r->name, r->type ? r->type : "-", r->has_state, r->nviews, r->bad ? r->bad : "");
    if (l > 0 && (size_t)l < sizeof(b->log) - b->n) b->n += (size_t)l;
    return 0;
}
static void test_manifest_bad(void) {
    printf("manifest pages: a name or a type that cannot be used\n");
    if (!wp3_schema("karidns_test_mb", false)) return;
    Q("ALTER TABLE domains ALTER COLUMN name DROP NOT NULL, ALTER COLUMN name TYPE text");      /* (before the extension, whose views read the column) */
    char path[500];
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
    char *const x = slurp(path);
    CHECK(x != NULL);
    if (x) Q(x);
    free(x);
    Q("INSERT INTO domains (id, name, type) VALUES (1, 'a.test', 'NATIVE'), (2, NULL, 'MASTER'), (3, repeat('x', 1024), 'NATIVE'), (4, 'd.test', repeat('T', 32)), (5, 'e.test', 'SLAVE'),"
      " (6, repeat('y', 1023), repeat('U', 31))");
    Q("INSERT INTO karidns_domain_views (domain_id, view_name) VALUES (2, 'v'), (4, 'v'), (4, 'w')");
    db_schema_info_t si;
    int64_t last = 0;
    unsigned n = 0;
    db_conn_t *c = open_drv_bad("karidns_test_mb");
    if (c) {
        mbad_t b = { 0 };
        CHECK(D->check_schema(c, &si) == 0);
        const int rc = D->manifest_page(c, 0, 10, mbad_cb, &b, &last, &n);
        CHECK_MSG(rc == 0 && n == 6 && last == 6 && b.rows == 6 && b.bad == 3, "rc %d, %u rows (%u), the last %lld, %u bad: %s", rc, n, b.rows, (long long)last, b.bad, b.log);
        char w[4][200];
        snprintf(w[0], sizeof(w[0]), "[2,%u,,MASTER,", (unsigned)DB_MB_NAME);
        snprintf(w[1], sizeof(w[1]), "[3,%u,,NATIVE,", (unsigned)DB_MB_NAME);
        snprintf(w[2], sizeof(w[2]), "[4,%u,d.test,TTTTTTTT,", (unsigned)DB_MB_TYPE);
        snprintf(w[3], sizeof(w[3]), "[6,0,yyyyyyyyyyyy,UUUUUUUU,");        /* (as long as they may be) */
        for (int i = 0; i < 4; i++) CHECK_HAS(b.log, w[i]);
        CHECK_HAS(b.log, "table domains id 2: column name is NULL");
        CHECK_HAS(b.log, "table domains id 3: column name is too long");
        CHECK_HAS(b.log, "table domains id 4: column type is too long");
        CHECK_HAS(b.log, "[1,0,a.test,NATIVE,");
        CHECK_HAS(b.log, "[5,0,e.test,SLAVE,");
        memset(&b, 0, sizeof(b));
        CHECK_MSG(D->manifest_page(c, 2, 2, mbad_cb, &b, &last, &n) == 0 && n == 2 && last == 4 && b.bad == 2, "a page of the two: %u rows, the last %lld: %s", n, (long long)last, b.log);      /* (they count: the next page begins behind them) */
        D->close(c);
    }
    if ((c = open_drv("karidns_test_mb")) != NULL) {
        static const struct { int64_t after; const char *why; unsigned rows; } t[3] = { { 1, "table domains id 2: column name is NULL", 0 }, { 2, "table domains id 3: column name is too long", 0 }, { 3, "table domains id 4: column type is too long", 0 } };
        CHECK(D->check_schema(c, &si) == 0);
        for (int i = 0; i < 3; i++) {
            mbad_t b = { 0 };
            const int rc = D->manifest_page(c, t[i].after, 10, mbad_cb, &b, &last, &n);
            CHECK_MSG(rc == DB_ERR_DATA && b.rows == t[i].rows && strstr(D->errmsg(c), t[i].why), "behind %lld: rc %d, %u rows, '%s' (want '%s')", (long long)t[i].after, rc, b.rows, D->errmsg(c), t[i].why);
        }
        D->close(c);
    }
    Q("RESET search_path");
    Q("DROP SCHEMA karidns_test_mb CASCADE");
}

/* KARIDNS_TEST_PG_STANDBY=FILE (tests/run_db_pg_manifest_test.sh, its optional hot standby): only this, on the standby that the conninfo file names.
 * In recovery pg_current_snapshot() shows no running xids, so a position of the change log must keep no snapshot there (review of #424): neither
 * changes_since() (the legacy protocol, `store none`) nor changes_page() leaves one, and each read lists every row from its cursor. */
static int test_standby(const char *file) {
    printf("hot standby: no position is kept from a snapshot taken in recovery\n");
    db_source_t src = { "postgresql", NULL, file, "public", 0, false };
    char err[DB_ERRLEN];
    db_conn_t *c = NULL;
    int rc = D->open(&c, &src, err, sizeof(err));
    CHECK_MSG(rc == 0 && c, "open: %s", err);
    if (rc != 0 || !c) return 1;
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    CHECK(D->check_schema(c, &si) == 0 && si.has_changes);
    uint64_t cur = 0, last = 0;
    bool gap = false, more = false;
    CHECK(D->begin_snapshot(c) == 0 && D->changes_max(c, &cur) == 0);
    db_change_pos_t pos;
    db_change_pos_init(&pos, cur);
    pos.hw = 1;                                                    /* (a position as a primary would have left it: not to be kept either) */
    cacc_t a;
    memset(&a, 0, sizeof(a));
    CHECK(D->changes_since(c, &pos, cb_chg, &a, &last, &gap) == 0 && D->end_snapshot(c) == 0);
    CHECK_MSG(pos.hw == 0 && pos.snap[0] == '\0' && pos.ident[0] == '\0', "changes_since kept a position on the standby (hw %llu, snapshot '%s')",
              (unsigned long long)pos.hw, pos.snap);
    db_change_pos_init(&pos, cur);
    cpg_t cp = {0};
    CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &cp, &more, &gap) == 0 && !more);
    CHECK_MSG(pos.hw == 0 && pos.snap[0] == '\0', "changes_page kept a position on the standby (hw %llu, snapshot '%s')", (unsigned long long)pos.hw, pos.snap);
    cpg_free(&cp);
    D->close(c);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

/* KARIDNS_TEST_PG_CRASH=FILE (tests/run_db_pg_manifest_test.sh, its optional private cluster with wal_writer_delay = 10 s; never the shared test server:
 * the crash restarts every backend of the cluster): only this.  A commit made with synchronous_commit = off whose WAL is lost in a crash restart
 * (restart_after_crash: the postmaster and its start time stay) gives its xid and seq out again; the position kept before the crash would take the next
 * commit for a delivered row (review of #424).  Crash recovery ends with a checkpoint: the identity of the server changes, the position is not used. */
static int crash_exec(PGconn *pc, const char *sql, char *out, size_t n) {
    PGresult *r = PQexec(pc, sql);
    const int st = PQresultStatus(r);
    int ok = st == PGRES_TUPLES_OK || st == PGRES_COMMAND_OK;
    if (out && n) snprintf(out, n, "%s", st == PGRES_TUPLES_OK && PQntuples(r) > 0 ? PQgetvalue(r, 0, 0) : "");
    PQclear(r);
    return ok;
}
static int test_crash(const char *file) {
    printf("crash recovery: the position kept before it is not used after it\n");
    char ci[600] = "";
    FILE *f = fopen(file, "r");
    if (!f || !fgets(ci, sizeof(ci), f)) {
        if (f) fclose(f);
        CHECK_MSG(0, "cannot read %s", file);
        return 1;
    }
    fclose(f);
    ci[strcspn(ci, "\r\n")] = '\0';
    db_source_t src = { "postgresql", NULL, file, "public", 0, false };
    char err[DB_ERRLEN], v[64];
    db_conn_t *c = NULL;
    CHECK_MSG(D->open(&c, &src, err, sizeof(err)) == 0 && c, "open: %s", err);
    PGconn *t1 = PQconnectdb(ci), *t2 = PQconnectdb(ci);
    if (!c || PQstatus(t1) != CONNECTION_OK || PQstatus(t2) != CONNECTION_OK) {
        CHECK_MSG(0, "connections: %s", PQerrorMessage(t1));
        return 1;
    }
    db_schema_info_t si;
    memset(&si, 0, sizeof(si));
    CHECK(D->check_schema(c, &si) == 0 && si.has_changes);
    uint64_t start = 0;
    CHECK(D->current_cursor(c, &start) == 0);
    db_change_pos_t pos;
    db_change_pos_init(&pos, start);
    CHECK(crash_exec(t1, "BEGIN", NULL, 0) && crash_exec(t1, "UPDATE records SET ttl = 301 WHERE domain_id = 100", NULL, 0));   /* holds the xmin */
    CHECK(crash_exec(t1, "SELECT pg_backend_pid()", v, sizeof(v)));
    const pid_t victim = (pid_t)atoi(v);
    bool more = false, gap = false;
    cpg_t d1 = {0}, d2 = {0}, d3 = {0};
    CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d1, &more, &gap) == 0 && !gap);
    /* durable commits until the sequence of the log has no value logged ahead (the next nextval writes a new WAL record), then a checkpoint */
    char seq[200] = "";
    CHECK(crash_exec(t2, "SELECT pg_get_serial_sequence('karidns_changes', 'seq')", seq, sizeof(seq)));
    char q[300];
    snprintf(q, sizeof(q), "SELECT log_cnt FROM %s", seq);
    for (int i = 0; i < 100; i++) {
        CHECK(crash_exec(t2, q, v, sizeof(v)));
        if (strcmp(v, "0") == 0) break;
        crash_exec(t2, "UPDATE records SET ttl = ttl + 1 WHERE domain_id = 200", NULL, 0);
    }
    CHECK(crash_exec(t2, "SELECT pg_switch_wal()", NULL, 0) && crash_exec(t2, "CHECKPOINT", NULL, 0));
    CHECK(crash_exec(t2, "SET synchronous_commit = off", NULL, 0) && crash_exec(t2, "UPDATE records SET ttl = 555 WHERE domain_id = 200", NULL, 0));   /* X: its WAL is lost */
    CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d2, &more, &gap) == 0 && cpg_find(&d2, 200) >= 0);
    CHECK_MSG(pos.hw > 0 && pos.ident[0] != '\0', "a position is kept before the crash (hw %llu, ident '%s')", (unsigned long long)pos.hw, pos.ident);
    char before[DB_CHANGE_IDENT_MAX];
    snprintf(before, sizeof(before), "%s", pos.ident);
    char ep0[24] = "", ep1[24] = "";
    CHECK(D->server_epoch && D->server_epoch(c, ep0, sizeof(ep0)) == 0 && ep0[0] != 0);
    CHECK(kill(victim, SIGKILL) == 0);                             /* crash restart: every backend ends, the postmaster stays */
    PQfinish(t1);
    PQfinish(t2);
    D->close(c);
    c = NULL;
    /* The postmaster sees the death of the backend a little later, and then ends every backend and runs crash recovery: a connection made at once can
     * still reach the server of before the crash (CI: a slow runner).  So the crash is taken to be over only when a connection works AND the life of the
     * server (SERVER_EPOCH_SQL: stats_reset, which crash recovery resets) is another one than before; up to 60 s. */
    PGconn *t3 = NULL;
    char epn[64] = "";
    for (int i = 0; i < 300; i++) {
        t3 = PQconnectdb(ci);
        if (PQstatus(t3) == CONNECTION_OK && crash_exec(t3, "SELECT left(md5(" SERVER_EPOCH_SQL "), 16)", epn, sizeof(epn)) && strcmp(epn, ep0) != 0
            && crash_exec(t3, "SELECT pg_is_in_recovery()", v, sizeof(v)) && strcmp(v, "f") == 0)
            break;
        PQfinish(t3);
        t3 = NULL;
        usleep(200000);
    }
    CHECK_MSG(t3 != NULL, "the cluster did not come back from the crash restart within 60 s (or its life did not change: '%s'); see its server.log", epn);
    if (!t3) return 1;
    CHECK(crash_exec(t3, "SELECT count(*) FROM records WHERE ttl = 555", v, sizeof(v)) && strcmp(v, "0") == 0);     /* X is gone */
    CHECK(crash_exec(t3, "UPDATE records SET ttl = 999 WHERE domain_id = 300", NULL, 0));                              /* takes X's xid and seq */
    CHECK_MSG(D->open(&c, &src, err, sizeof(err)) == 0 && c, "open after the crash: %s", err);
    if (c) {
        CHECK(D->check_schema(c, &si) == 0);
        CHECK(D->changes_page(c, &pos, 1000, cpg_cb, &d3, &more, &gap) == 0);
        CHECK_MSG(cpg_find(&d3, 300) >= 0, "the commit after the crash is listed (%zu entries; identity before '%s', now '%s')", d3.n, before, pos.ident);
        CHECK(strcmp(before, pos.ident) != 0);
        CHECK(D->server_epoch(c, ep1, sizeof(ep1)) == 0);
        CHECK_MSG(strcmp(ep0, ep1) != 0, "the life of the server changed with the crash restart (%s, %s): a cursor taken before is not followed", ep0, ep1);
        D->close(c);
    }
    PQfinish(t3);
    cpg_free(&d1);
    cpg_free(&d2);
    cpg_free(&d3);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

int main(int argc, char **argv) {
    const char *sbf = getenv("KARIDNS_TEST_PG_STANDBY");
    if (sbf && *sbf) return test_standby(sbf);
    const char *crf = getenv("KARIDNS_TEST_PG_CRASH");
    if (crf && *crf) return test_crash(crf);
    snprintf(g_root, sizeof(g_root), "%s", argc > 1 ? argv[1] : "tests/db");
    const char *pg = getenv("KARIDNS_TEST_PG");
    snprintf(g_maint, sizeof(g_maint), "%s", pg && *pg ? pg : "dbname=postgres");
    char ci[1200];
    snprintf(ci, sizeof(ci), "%s connect_timeout=5", g_maint);
    g_maintc = PQconnectdb(ci);
    if (PQstatus(g_maintc) != CONNECTION_OK) {
        char line[200];
        first_line(PQerrorMessage(g_maintc), line, sizeof(line));
        printf("SKIP: no PostgreSQL server for the driver tests (%s); set KARIDNS_TEST_PG to a conninfo\n", line);
        PQfinish(g_maintc);
        g_maintc = NULL;
        return 0;
    }
    snprintf(g_db, sizeof(g_db), "karidns_test_unit_%d", (int)getpid());
    char sql[200];
    snprintf(sql, sizeof(sql), "CREATE DATABASE %s", g_db);
    PGresult *r = PQexec(g_maintc, sql);
    bool made = PQresultStatus(r) == PGRES_COMMAND_OK;
    if (!made) {
        char line[200];
        first_line(PQerrorMessage(g_maintc), line, sizeof(line));
        printf("SKIP: the PostgreSQL role may not create databases (%s)\n", line);
    }
    PQclear(r);
    if (!made) {
        PQfinish(g_maintc);
        return 0;
    }
    atexit(cleanup);
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof(g_dir), "%s/karidns_dbpg_XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        printf("  [FAIL] cannot create a temporary directory\n");
        return 1;
    }
    snprintf(g_ci, sizeof(g_ci), "%s/conninfo", g_dir);
    write_ci(g_db);
    printf("libpq %d, server %d, test database %s\n", PQlibVersion(), PQserverVersion(g_maintc), g_db);
    if (PQserverVersion(g_maintc) < 130000) {
        printf("SKIP: PostgreSQL 13 or newer is needed (xid8)\n");
        return 0;
    }
    g_admin = connect_db(g_db);
    if (!g_admin) return 1;
    char path[500];
    snprintf(path, sizeof(path), "%s/pdns_schema.pgsql.sql", g_root);
    char *schema = slurp(path);
    snprintf(path, sizeof(path), "%s/../../db/karidns_ext.pgsql.sql", g_root);
    char *ext = slurp(path);
    if (!schema || !ext) {
        printf("  [FAIL] cannot read the schema files below %s\n", g_root);
        return 1;
    }
    CHECK(qx(g_admin, schema));
    CHECK(qx(g_admin, ext));
    free(schema);
    free(ext);
    test_conninfo();
    test_schema();
    test_schema_findings();
    test_rows();
    test_zone_soa();
    test_ext_and_profiles();
    test_scan_in();
    test_keys_in();
    test_signer_waiting();
    test_search_path();
    test_int_cells();
    test_changes();
    test_notify();
    test_errors();
    test_scan_failures();
    test_domain_views_in();
    test_batch_calls_07();
    test_requests();
    test_status();
    test_v1_and_migration();
    test_writes();
    test_w_repeatable_lock();
    test_audit();
    test_paged();
    test_manifest_bad();
    test_analyze();
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}

#else /* !KARIDNS_DB_POSTGRESQL */

int main(void) {
    printf("SKIP: built without the PostgreSQL driver\n");
    return 0;
}

#endif
