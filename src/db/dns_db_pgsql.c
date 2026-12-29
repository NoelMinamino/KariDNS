/*
 * dns_db_pgsql.c - PostgreSQL driver of karidns-dbloader (beta design 2.2, 3.1, 6; milestone B10).  Compiled only when
 * "postgresql" is listed in DB_DRIVERS (-DKARIDNS_DB_POSTGRESQL); karidns itself never links libpq.  The interface and its
 * contract are dns_db_driver.h; the queries are the ones of dns_db_sqlite3.c (the reader above the driver is shared, so
 * two drivers give the same stream for the same rows).
 *
 * Opening (design 2.2, 7.2):
 *   - the libpq connection string is the content of `conninfo-file`.  The file must be a regular file owned by the user
 *     the loader runs as, mode 0600 or 0400; anything else is refused before it is read (the string may hold a password).
 *     Its content is never logged or put in an error message.  Parse errors are reported without libpq's text, which
 *     can echo a fragment of the string.
 *   - session settings are set right after the connection: read only (default_transaction_read_only), the client
 *     encoding SQL_ASCII (bytes are passed through unchanged, exactly like the SQLite3 driver), application_name
 *     karidns-dbloader, statement / lock / idle-in-transaction timeouts, cursor_tuple_fraction 1 (a bulk scan is read to
 *     the end), and search_path = the schema of the view (database-schema) when there is one.
 *
 * Reading:
 *   - a snapshot is BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; every scan is a cursor (DECLARE ... FETCH FORWARD n),
 *     so a result set is never buffered whole (n rows at a time) and a scan that the callback stops is closed cleanly
 *     without reading the rest.  Every PQresultStatus is checked.
 *   - names are never compared with SQL collations by the callers (the only SQL comparison is the apex SOA join; the
 *     reader checks the owner in C again).  ORDER BY on a text column uses COLLATE "C" so the order is the one of SQLite3.
 *   - strings are zero copy from PQgetvalue(); a NULL pointer is SQL NULL.  PostgreSQL cannot store a NUL in text; the
 *     length is still compared with strlen().
 *
 * Errors: a lost connection and the transient SQLSTATEs (class 08 connection exception, 40 transaction rollback, 53
 * insufficient resources, 55P03 lock not available, 57 operator intervention incl. statement timeout and administrator
 * shutdown) are DB_ERR_RETRY; the loader backs off and tries again with a new connection.
 *
 * Change log (the one place where PostgreSQL differs from SQLite3; design 3.7, 6, advance decision of B10):
 *   karidns_changes.seq is taken when the statement ends, but rows become visible when their transaction commits, in
 *   another order: a transaction that took seq 5 may commit after one that took seq 6.  A reader that remembered "seq 6"
 *   would never see seq 5.  So every row carries the xid8 of its transaction (karidns_changes.xid, schema version 2),
 *   and the cursor this driver hands to the loader is NOT a seq but the xmin of the reading snapshot
 *   (pg_snapshot_xmin(pg_current_snapshot())): every transaction below it has finished and its rows are visible in the
 *   snapshot, so they are final.  changes_max() returns that cursor; changes_since(after) lists the rows with xid >= after
 *   (those of finished transactions that were not read before, and those of transactions that were still running when the
 *   cursor was taken, which are read again: the diff that follows is idempotent) and returns the new cursor in *last_seq.
 *   Rows of a transaction that is still open are never skipped, whatever the order of the seq values.  A cursor is only
 *   compared by the loader (<, >, ==), never added to; the dbstatus "seq" of a PostgreSQL view is this cursor.
 *   A database whose karidns_changes has no xid column (schema version 1) is served without a change log (has_changes
 *   false: the zones are compared by serial; apply db/karidns_ext_v1_to_v2.pgsql.sql).
 *   Pruning (design 3.7): the log keeps the newest 1,000,000 rows.  A gap is reported when the log has rows but none below
 *   the cursor (the rows the loader has already seen are gone) and the first seq is not 1.
 *
 * Auto reload (design 6): `LISTEN karidns_changes` on the persistent connection; wait_fd() is its socket, poll_version()
 * drains the notifications and returns a counter that changes when one arrived (it also pings the server now and then,
 * so a dead connection is noticed).
 *
 * Multi-server operation (B11, release plan 4.8; db/karidns_ext.pgsql.sql): a connection that called watch_requests() LISTENs
 * `karidns_reload` instead, requests_max() / reload_requests() read karidns_reload_requests (generation > the last applied,
 * each call its own statement, never inside a snapshot), and report_status() upserts the row of this server in
 * karidns_server_status in its own BEGIN READ WRITE ... COMMIT.  The session stays default_transaction_read_only = on; only that
 * explicit transaction writes, and the role needs INSERT and UPDATE on that one table (db/karidns_loader_role.pgsql.sql).
 * Generations are made visible in order by the advisory lock of the INSERT trigger, so a position kept as a generation number
 * never skips a request (unlike karidns_changes.seq, which needs the xmin cursor above).
 *
 * Writing (M2, the 0.6.0 ZoneImporter; the loader never does this): open_write() is the same open with a session that may write
 * (default_transaction_read_only = off, application_name karidns-zone, lock_timeout = busy_timeout_ms).  w_begin() is BEGIN READ WRITE
 * followed by a transaction-level advisory lock on the zone name, so two importers of one zone (also of one that does not exist yet) run
 * one after the other and the second gives up with DB_ERR_RETRY after lock_timeout; the reads of the zone (find_zone, scan_*) work inside
 * the transaction and see its own writes.  Every write statement is prepared once per session and takes its values as parameters.
 */

#ifdef KARIDNS_DB_POSTGRESQL

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <libpq-fe.h>

#include "dns_db_driver.h"

#define PG_FETCH_ROWS 1000          /* rows per FETCH: the most a scan holds at a time */
#define PG_CONNINFO_MAX 8192
#define PG_PING_SECONDS 15

struct db_conn {
    PGconn *pg;
    char err[DB_ERRLEN];
    bool in_snapshot;
    bool bad_rows;                  /* db_source_t.bad_rows */
    bool listening;
    uint64_t nver;                  /* poll_version(): number of notifications seen */
    time_t last_ping;
    bool has_changes, has_domain_views, has_profiles, has_ext, has_tagdef_id;
    bool has_reload_requests, has_server_status;    /* B11 */
    bool chan_reload;               /* B11: LISTEN karidns_reload (watch_requests) instead of karidns_changes */
    bool listen_failed;             /* LISTEN was refused (a standby): wait_fd() stays -1, the caller polls by timer */
    int soa_cover_idx;              /* records (domain_id) INCLUDE (name, content) WHERE type = 'SOA' ...: 0 unknown, 1 yes, -1 no */
    bool writable;                  /* M2: opened with open_write() (the session is not default_transaction_read_only) */
    bool in_wtxn;                   /* M2: w_begin() is open (in_snapshot is set too, so the reads of the zone work inside it) */
    uint32_t w_prepared;            /* M2: bit i = the statement W_STMT[i] is prepared on this session */
    bool audit_summary;             /* open_write(): every write transaction starts with SET LOCAL karidns.audit = 'summary' (w_set_audit) */
    bool repeatable;                /* open_write(): every write transaction is REPEATABLE READ (w_set_snapshot: the signer) */
    bool w_session_lock;            /* a REPEATABLE READ w_begin() holds the zone's lock at session level: released after COMMIT / ROLLBACK */
    char w_lock_zone[1024];         /* the zone name of that lock (pg_w_end_lock() releases this one lock, not the session's others) */
    bool has_zone_state, has_versions;      /* items D and E (open_write() connections only): karidns_zone_state; karidns_zone_versions and karidns_zone_version_rrsets */
    uint32_t r_prepared;            /* 0.7 WP3: bit i = the read statement RS_* is prepared on this session */
    db_mgroup_t mg;                 /* manifest_page: the row being assembled */
    bool have_actor;                /* w_set_actor(): every write transaction starts with SET LOCAL karidns.principal / karidns.change_set */
    char actor_pid[24], actor_cs[80];
    bool empty_known;               /* 0.7: `empty` was read in the open read snapshot (pg_empty()); cleared when a snapshot begins or ends */
    unsigned empty;                 /* bit EMPTY_* = that table has no row in the snapshot */
};
enum { EMPTY_META = 1u, EMPTY_KEYS = 2u, EMPTY_TAGS = 4u, EMPTY_TDNS = 8u, EMPTY_DEFS = 16u };
static bool pg_has_soa_cover_index(db_conn_t *c);

/* ------------------------------------------------------------------------------------------------------------- */
/* errors                                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

static void set_err(db_conn_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void set_err(db_conn_t *c, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c->err, sizeof(c->err), fmt, ap);
    va_end(ap);
}

/* the first line of a libpq message, without the trailing newline */
static void first_line(const char *m, char *out, size_t cap) {
    if (!m) m = "";
    size_t n = strcspn(m, "\r\n");
    if (n >= cap) n = cap - 1;
    memcpy(out, m, n);
    out[n] = '\0';
}

static bool sqlstate_transient(const char *s) {
    if (!s) return false;
    return strncmp(s, "08", 2) == 0 || strncmp(s, "40", 2) == 0 || strncmp(s, "53", 2) == 0 || strcmp(s, "55P03") == 0 ||
           strncmp(s, "57", 2) == 0;
}

/* error of a failed libpq call: DB_ERR_RETRY for a lost connection and the transient SQLSTATEs, else -1 */
static int pq_fail(db_conn_t *c, PGresult *r, const char *what) {
    char line[260];
    first_line(r ? PQresultErrorMessage(r) : PQerrorMessage(c->pg), line, sizeof(line));
    if (!line[0]) first_line(PQerrorMessage(c->pg), line, sizeof(line));
    const char *state = r ? PQresultErrorField(r, PG_DIAG_SQLSTATE) : NULL;
    if (state && strcmp(state, "40001") == 0 && PQstatus(c->pg) == CONNECTION_OK) {         /* a concurrent change under a REPEATABLE READ snapshot */
        set_err(c, "postgresql %s: %s (changed concurrently)", what, line);
        return DB_ERR_CONFLICT;
    }
    bool retry = PQstatus(c->pg) != CONNECTION_OK || sqlstate_transient(state);
    set_err(c, "postgresql %s: %s%s", what, line, retry ? " (retry later)" : "");
    return retry ? DB_ERR_RETRY : -1;
}

/* run one statement that returns no rows */
static int exec_cmd(db_conn_t *c, const char *sql, const char *what) {
    PGresult *r = PQexec(c->pg, sql);
    if (!r || PQresultStatus(r) != PGRES_COMMAND_OK) {
        int ret = pq_fail(c, r, what);
        PQclear(r);
        return ret;
    }
    PQclear(r);
    return 0;
}

/* run one statement that returns rows; *out is the result (caller clears) */
static int exec_rows(db_conn_t *c, const char *sql, int np, const char *const *pv, PGresult **out, const char *what) {
    PGresult *r = np ? PQexecParams(c->pg, sql, np, NULL, pv, NULL, NULL, 0) : PQexec(c->pg, sql);
    if (!r || PQresultStatus(r) != PGRES_TUPLES_OK) {
        int ret = pq_fail(c, r, what);
        PQclear(r);
        return ret;
    }
    *out = r;
    return 0;
}

static void ignore_notice(void *arg, const PGresult *res) {
    (void)arg;
    (void)res;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* cells                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

/* A text cell as a C string (NULL for SQL NULL).  *bad is set when it has an embedded NUL; c->err then names the
 * table, the row id and the column. */
static const char *cell_text(db_conn_t *c, PGresult *r, int row, int col, const char *table, int64_t id, const char *name,
                             bool *bad) {
    if (PQgetisnull(r, row, col)) return NULL;
    const char *t = PQgetvalue(r, row, col);
    if ((size_t)PQgetlength(r, row, col) != strlen(t)) {
        set_err(c, "table %s id %lld: column %s contains a NUL byte", table, (long long)id, name);
        *bad = true;
        return NULL;
    }
    return t;
}

/* An integer cell (0 for SQL NULL).  Review (the PostgreSQL sibling of D-7): the cell was read as far as it looked like a number (strtoll() without an end check), so a
 * column of another type than the PowerDNS schema's (a TEXT '2abc', a NUMERIC '1.5') gave 2 or 1, and a value out of range the limit.  The whole cell must be a decimal
 * integer now (PostgreSQL writes an integer column so: an optional '-', digits), in range; else *bad is set and c->err names the column of the result.  The text itself is
 * not quoted: it is data of the database.  cell_u64(): the same for a value that cannot be negative (an xid8, a counter, a seq). */
static void cell_int_text(db_conn_t *c, PGresult *r, int row, int col, bool sign, bool *bad, int64_t *s, uint64_t *u) {
    *s = 0;
    *u = 0;
    if (PQgetisnull(r, row, col)) return;
    const char *t = PQgetvalue(r, row, col);
    const char *d = sign && t[0] == '-' ? t + 1 : t;
    char *end = NULL;
    errno = 0;
    if (*d >= '0' && *d <= '9') {
        if (sign) *s = strtoll(t, &end, 10);
        else *u = strtoull(t, &end, 10);
    }
    if (!end || *end != '\0' || errno == ERANGE || (size_t)PQgetlength(r, row, col) != (size_t)(end - t)) {
        const char *n = PQfname(r, col);
        set_err(c, "column %s of the result: the value is not %s integer in range", n ? n : "?", sign ? "an" : "a non-negative");
        *bad = true;
        *s = 0;
        *u = 0;
    }
}
static int64_t cell_i64(db_conn_t *c, PGresult *r, int row, int col, bool *bad) {
    int64_t s;
    uint64_t u;
    cell_int_text(c, r, row, col, true, bad, &s, &u);
    return s;
}
static uint64_t cell_u64(db_conn_t *c, PGresult *r, int row, int col, bool *bad) {
    int64_t s;
    uint64_t u;
    cell_int_text(c, r, row, col, false, bad, &s, &u);
    return u;
}
/* The cells of the row `id` of `table` were read: true when a bad one ends the scan; false when there is none or the reader takes bad rows (db_source_t.bad_rows).  *why: NULL, or the reason, with the table
 * and the row (cell_int_text() knows only the column of the result) */
static bool row_ends(db_conn_t *c, bool bad, const char *table, int64_t id, const char **why) {
    *why = NULL;
    if (!bad) return false;
    if (strncmp(c->err, "column ", 7) == 0) {
        char e[DB_ERRLEN];
        snprintf(e, sizeof(e), "%s", c->err);
        set_err(c, "table %s id %lld: %.300s", table, (long long)id, e);
    }
    *why = c->err;
    return !c->bad_rows;
}
static bool cell_true(PGresult *r, int row, int col) { return !PQgetisnull(r, row, col) && PQgetvalue(r, row, col)[0] == 't'; }

/* ------------------------------------------------------------------------------------------------------------- */
/* open / close                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

/* the content of conninfo-file into buf (NUL terminated, comment lines and line ends turned into blanks); 0 or -1 with err */
static int read_conninfo(const char *path, char *buf, size_t cap, char *err, size_t errlen) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "postgresql: cannot open conninfo-file: %s", strerror(errno));
        return -1;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        snprintf(err, errlen, "postgresql: conninfo-file is not a regular file");
        close(fd);
        return -1;
    }
    if (sb.st_uid != geteuid()) {
        snprintf(err, errlen, "postgresql: conninfo-file is not owned by the user the loader runs as (uid %lu)", (unsigned long)geteuid());
        close(fd);
        return -1;
    }
    if ((sb.st_mode & 07777) != 0600 && (sb.st_mode & 07777) != 0400) {
        snprintf(err, errlen, "postgresql: conninfo-file must have mode 0600 or 0400 (it may hold a password); it has %04o",
                 (unsigned)(sb.st_mode & 07777));
        close(fd);
        return -1;
    }
    if (sb.st_size <= 0 || sb.st_size >= (off_t)cap) {
        snprintf(err, errlen, "postgresql: conninfo-file is empty or larger than %zu bytes", cap - 1);
        close(fd);
        return -1;
    }
    size_t n = 0;
    while (n < (size_t)sb.st_size) {
        ssize_t k = read(fd, buf + n, (size_t)sb.st_size - n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        n += (size_t)k;
    }
    close(fd);
    if (n < (size_t)sb.st_size) {            /* a read error or a file that got shorter: half a connection string is not used */
        snprintf(err, errlen, "postgresql: cannot read conninfo-file completely");
        return -1;
    }
    buf[n] = '\0';
    if (strlen(buf) != n) {
        snprintf(err, errlen, "postgresql: conninfo-file contains a NUL byte");
        return -1;
    }
    /* '#' starts a comment line; line ends separate keyword=value pairs like blanks */
    size_t o = 0;
    bool bol = true, skip = false;
    for (size_t i = 0; i < n; i++) {
        char ch = buf[i];
        if (ch == '\n' || ch == '\r') {
            bol = true;
            skip = false;
            buf[o++] = ' ';
            continue;
        }
        if (bol && ch == '#') skip = true;
        if (ch != ' ' && ch != '\t') bol = false;
        if (!skip) buf[o++] = ch;
    }
    while (o > 0 && (buf[o - 1] == ' ' || buf[o - 1] == '\t')) o--;
    buf[o] = '\0';
    if (o == 0) {
        snprintf(err, errlen, "postgresql: conninfo-file holds no connection string");
        return -1;
    }
    return 0;
}

static void wipe(void *p, size_t n) {
    volatile char *v = p;
    while (n--) *v++ = 0;
}

/* write: the ZoneImporter's connection (open_write()): the session may write, and waits lock_timeout = busy_timeout_ms (0: 10 s) for the zone
 * lock.  The loader's open() is write == false: read only, exactly the session settings it always had. */
static int pg_open_mode(db_conn_t **out, const db_source_t *src, char *err, size_t errlen, bool write) {
    *out = NULL;
    if (!src || !src->conninfo_file || !*src->conninfo_file) {
        snprintf(err, errlen, "postgresql: no conninfo-file given");
        return -1;
    }
    char conninfo[PG_CONNINFO_MAX];
    if (read_conninfo(src->conninfo_file, conninfo, sizeof(conninfo), err, errlen) != 0) {
        wipe(conninfo, sizeof(conninfo));       /* (a NUL byte or a file of comments only: the buffer may hold the rest of a password) */
        return -1;
    }
    char *perr = NULL;
    PQconninfoOption *opts = PQconninfoParse(conninfo, &perr);
    if (!opts) {
        /* libpq's text can echo a part of the string; the string may hold a password */
        snprintf(err, errlen, "postgresql: the connection string in conninfo-file is not valid");
        if (perr) PQfreemem(perr);
        wipe(conninfo, sizeof(conninfo));
        return -1;
    }
    PQconninfoFree(opts);
    db_conn_t *c = calloc(1, sizeof(*c));
    if (c) c->bad_rows = src->bad_rows;
    if (!c) {
        snprintf(err, errlen, "postgresql: out of memory");
        wipe(conninfo, sizeof(conninfo));
        return -1;
    }
    /* our defaults first: a keyword in the user's string (the dbname value is expanded as a connection string and its
     * keywords win) replaces them */
    const char *kw[] = { "application_name", "connect_timeout", "keepalives_idle", "keepalives_interval", "keepalives_count", "dbname", NULL };
    const char *vl[] = { write ? "karidns-zone" : "karidns-dbloader", "10", "60", "10", "3", conninfo, NULL };
    c->pg = PQconnectdbParams(kw, vl, 1);
    wipe(conninfo, sizeof(conninfo));
    if (!c->pg) {
        snprintf(err, errlen, "postgresql: out of memory");
        free(c);
        return -1;
    }
    if (PQstatus(c->pg) != CONNECTION_OK) {
        char line[260];
        first_line(PQerrorMessage(c->pg), line, sizeof(line));
        snprintf(err, errlen, "postgresql: cannot connect: %s (retry later)", line);
        PQfinish(c->pg);
        free(c);
        return DB_ERR_RETRY;
    }
    PQsetNoticeReceiver(c->pg, ignore_notice, NULL);
    PGresult *pr = PQexec(c->pg, "SET client_encoding TO 'SQL_ASCII'");     /* bytes unchanged, like SQLite3 */
    bool ok = pr && PQresultStatus(pr) == PGRES_COMMAND_OK;
    PQclear(pr);
    if (ok) {
        char setup[400];
        snprintf(setup, sizeof(setup),
                 "SET default_transaction_read_only = %s; SET application_name = '%s'; SET statement_timeout = '900s'; SET lock_timeout = '%ums'; "
                 "SET idle_in_transaction_session_timeout = '1h'; SET cursor_tuple_fraction = 1; SET standard_conforming_strings = on",
                 write ? "off" : "on", write ? "karidns-zone" : "karidns-dbloader",
                 write && src->busy_timeout_ms ? src->busy_timeout_ms : 10000u);
        pr = PQexec(c->pg, setup);
        ok = pr && PQresultStatus(pr) == PGRES_COMMAND_OK;
        PQclear(pr);
    }
    c->writable = write;
    int ret = ok ? 0 : pq_fail(c, NULL, "session setup");
    if (ret == 0 && src->schema && *src->schema) {
        char *q = PQescapeIdentifier(c->pg, src->schema, strlen(src->schema));
        if (!q) {
            set_err(c, "postgresql: cannot quote the schema name");
            ret = -1;
        } else {
            char sql[400];
            int n = snprintf(sql, sizeof(sql), "SET search_path TO %s", q);
            PQfreemem(q);
            if (n < 0 || (size_t)n >= sizeof(sql)) {
                set_err(c, "postgresql: the schema name is too long");
                ret = -1;
            } else {
                ret = exec_cmd(c, sql, "SET search_path");
            }
        }
    }
    if (ret != 0) {
        snprintf(err, errlen, "%s", c->err);
        PQfinish(c->pg);
        free(c);
        return ret;
    }
    c->last_ping = time(NULL);
    *out = c;
    return 0;
}

static int pg_open(db_conn_t **out, const db_source_t *src, char *err, size_t errlen) {
    return pg_open_mode(out, src, err, errlen, false);
}

static int pg_open_write(db_conn_t **out, const db_source_t *src, char *err, size_t errlen) {
    return pg_open_mode(out, src, err, errlen, true);
}

static void pg_close(db_conn_t *c) {
    if (!c) return;
    PQfinish(c->pg);
    free(c);
}

static const char *pg_errmsg(db_conn_t *c) { return c->err; }

/* ------------------------------------------------------------------------------------------------------------- */
/* schema                                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

#define SCHEMA_MAX_COLS 12
static const struct { const char *table; const char *cols[SCHEMA_MAX_COLS]; int required; } k_tables[] = {
    /* PowerDNS 5.1 columns the loader reads (design 3.1) */
    { "domains", { "id", "name", "type", "master", "catalog", NULL }, 5 },
    { "records", { "domain_id", "id", "name", "type", "content", "ttl", "prio", "disabled", "ordername", NULL }, 9 },
    { "domainmetadata", { "domain_id", "id", "kind", "content", NULL }, 4 },
    { "cryptokeys", { "domain_id", NULL }, 1 },
    /* karidns_* (design 3.7); the last column of the zone tagdefs (id, schema version 2) is optional */
    { "karidns_changes", { "seq", "domain_id", "xid", NULL }, 3 },
    { "karidns_domain_views", { "domain_id", "view_name", NULL }, 2 },
    { "karidns_profiles", { "name", "settings", NULL }, 2 },
    { "karidns_record_tags", { "record_id", "location_tag", "ecs_tag", NULL }, 3 },
    { "karidns_record_tinydns", { "record_id", "ttd", "loc", "countdown", NULL }, 4 },
    { "karidns_zone_tagdefs", { "domain_id", "kind", "tag", "cidr", "id", NULL }, 4 },
    { "karidns_schema_version", { "version", NULL }, 1 },
    /* B11, optional (the multi-server tables) */
    { "karidns_reload_requests", { "generation", "zone", "force", NULL }, 3 },
    { "karidns_server_status", { "server_id", "generation", "applied_at", "ok", "failed_zones", NULL }, 5 },
};
#define N_TABLES (sizeof(k_tables) / sizeof(k_tables[0]))
enum { T_DOMAINS, T_RECORDS, T_META, T_KEYS, T_CHANGES, T_DV, T_PROF, T_TAGS, T_TDNS, T_TAGDEFS, T_VERSION, T_REQ, T_STATUS };
/* the columns of the PowerDNS tables (the schema the user brings) that the loader reads as integers (cell_i64()), bit k = cols[k]: domains.id; records.domain_id, id, ttl, prio;
 * domainmetadata.domain_id, id; cryptokeys.domain_id.  The karidns_* tables are made by db/karidns_ext.pgsql.sql. */
static const unsigned k_int_cols[T_KEYS + 1] = { 0x1u, 0x63u, 0x3u, 0x1u };

/* Which of k_tables exist in the search_path (exists[]) and which of their columns (found[], bit k = cols[k]); *schema_ok = the search_path
 * names at least one existing schema (a SET search_path to a missing schema is not an error in PostgreSQL).  One catalog query (to_regclass
 * follows search_path; no privilege on the tables is needed).  notint (NULL: not asked): the columns of k_int_cols whose type is not smallint, integer or bigint. */
static int schema_scan(db_conn_t *c, bool exists[N_TABLES], unsigned found[N_TABLES], bool *schema_ok, unsigned *notint) {
    PGresult *r = NULL;
    memset(found, 0, sizeof(unsigned) * N_TABLES);
    memset(exists, 0, sizeof(bool) * N_TABLES);
    if (notint) memset(notint, 0, sizeof(unsigned) * N_TABLES);
    int ret = exec_rows(c, "SELECT current_schemas(false)::text", 0, NULL, &r, "schema lookup");
    if (ret != 0) return ret;
    const char *path = PQgetvalue(r, 0, 0);
    *schema_ok = path && strcmp(path, "{}") != 0;
    PQclear(r);
    if (!*schema_ok) return 0;
    char sql[1400];
    size_t o = (size_t)snprintf(sql, sizeof(sql), "SELECT c.relname, a.attname, a.atttypid IN ('int2'::regtype, 'int4'::regtype, 'int8'::regtype) "
                                                  "FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid "
                                                  "AND a.attnum > 0 AND NOT a.attisdropped WHERE c.oid = ANY (ARRAY[");
    for (size_t t = 0; t < N_TABLES && o < sizeof(sql); t++)
        o += (size_t)snprintf(sql + o, sizeof(sql) - o, "%sto_regclass('%s')::oid", t ? "," : "", k_tables[t].table);
    if (o < sizeof(sql)) o += (size_t)snprintf(sql + o, sizeof(sql) - o, "])");
    if (o >= sizeof(sql)) {                  /* (the table list is static and fits; this is the guard for the day it grows) */
        set_err(c, "postgresql: the schema query is too long");
        return -1;
    }
    ret = exec_rows(c, sql, 0, NULL, &r, "schema");
    if (ret != 0) return ret;
    for (int i = 0; i < PQntuples(r); i++) {
        const char *rel = PQgetvalue(r, i, 0), *att = PQgetvalue(r, i, 1);
        for (size_t t = 0; t < N_TABLES; t++) {
            if (strcmp(rel, k_tables[t].table) != 0) continue;
            exists[t] = true;
            for (int k = 0; k_tables[t].cols[k]; k++)
                if (strcmp(att, k_tables[t].cols[k]) == 0) {
                    found[t] |= 1u << k;
                    if (notint && t <= T_KEYS && (k_int_cols[t] & (1u << k)) && !cell_true(r, i, 2)) notint[t] |= 1u << k;
                }
        }
    }
    PQclear(r);
    return 0;
}

static int pg_check_schema(db_conn_t *c, db_schema_info_t *out) {
    PGresult *r = NULL;
    unsigned found[N_TABLES];
    bool exists[N_TABLES];
    bool schema_ok = false;
    int ret = schema_scan(c, exists, found, &schema_ok, NULL);
    if (ret != 0) return ret;
    if (!schema_ok) {
        set_err(c, "schema: the database-schema does not exist (or the role has no USAGE on it)");
        return -1;
    }
    for (size_t t = T_DOMAINS; t <= T_KEYS; t++) {
        if (!exists[t]) {
            set_err(c, "schema: table %s is missing (PowerDNS 5.1 schema expected)", k_tables[t].table);
            return -1;
        }
        for (int k = 0; k_tables[t].cols[k]; k++)
            if (!(found[t] & (1u << k))) {
                set_err(c, "schema: table %s has no column %s (PowerDNS 5.1 schema expected)", k_tables[t].table, k_tables[t].cols[k]);
                return -1;
            }
    }
#define HAVE(t) (exists[t] && (found[t] & ((1u << k_tables[t].required) - 1u)) == ((1u << k_tables[t].required) - 1u))
    /* a log without the xid column is the one of schema version 1: no change log (see the top of this file) */
    c->has_changes = HAVE(T_CHANGES);
    c->has_domain_views = HAVE(T_DV);
    c->has_profiles = HAVE(T_PROF);
    c->has_ext = HAVE(T_TAGS) && HAVE(T_TDNS) && HAVE(T_TAGDEFS);
    c->has_tagdef_id = exists[T_TAGDEFS] && (found[T_TAGDEFS] & (1u << 4)) != 0;
    c->has_reload_requests = HAVE(T_REQ);
    c->has_server_status = HAVE(T_STATUS);
    c->soa_cover_idx = pg_has_soa_cover_index(c) ? 1 : -1;
    bool has_version = HAVE(T_VERSION);
#undef HAVE
    if (has_version) {
        /* versions 1 to 3 are read (version 3 adds the schema karidns_auth and the audit log, which the loader never uses); a newer one was
         * written for a later loader */
        ret = exec_rows(c, "SELECT max(version) FROM karidns_schema_version", 0, NULL, &r, "karidns_schema_version");
        if (ret != 0) return ret;
        bool bad = false;
        long long v = cell_i64(c, r, 0, 0, &bad);
        PQclear(r);
        if (bad) return -1;                                /* (it is of no zone) */
        if (v > 3) {
            set_err(c, "schema: karidns_schema_version is %lld; this loader reads versions 1 to 3", v);
            return -1;
        }
    }
    /* items D and E: the zone generation and the zone versions.  A connection that writes (karidns-zone) cares, and (0.7 WP3) manifest_page needs karidns_zone_state on a read connection too; they are no tables the loader reads, so they
     * are no entries of k_tables (the loader's privilege check of `karicheck db` would ask for them) */
    c->has_zone_state = c->has_versions = false;
    {
        ret = exec_rows(c, "SELECT to_regclass('karidns_zone_state') IS NOT NULL, to_regclass('karidns_zone_versions') IS NOT NULL AND to_regclass('karidns_zone_version_rrsets') IS NOT NULL",
                        0, NULL, &r, "schema");
        if (ret != 0) return ret;
        c->has_zone_state = cell_true(r, 0, 0);
        c->has_versions = cell_true(r, 0, 1);
        PQclear(r);
    }
    if (out) {
        out->has_changes = c->has_changes;
        out->has_domain_views = c->has_domain_views;
        out->has_profiles = c->has_profiles;
        out->has_ext = c->has_ext;
        out->has_reload_requests = c->has_reload_requests;
        out->has_server_status = c->has_server_status;
        out->has_zone_state = c->has_zone_state;
        out->has_versions = c->has_versions;
    }
    return 0;
}

/* B12: the schema check of `karicheck db` (design 7.2): catalog reads only, nothing is written. */
static void fnd(db_finding_cb cb, void *ud, char level, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void fnd(db_finding_cb cb, void *ud, char level, const char *fmt, ...) {
    char t[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t, sizeof(t), fmt, ap);
    va_end(ap);
    cb(ud, level, t);
}

/* a query that returns one boolean: *out = 1 / 0, or -1 for NULL (the object is not there) */
static int one_bool(db_conn_t *c, const char *sql, int np, const char *const *pv, int *out) {
    PGresult *r = NULL;
    int ret = exec_rows(c, sql, np, pv, &r, "privileges");
    if (ret != 0) return ret;
    *out = PQgetisnull(r, 0, 0) ? -1 : PQgetvalue(r, 0, 0)[0] == 't';
    PQclear(r);
    return 0;
}

static int priv_table(db_conn_t *c, const char *table, const char *priv, int *out) {
    const char *pv[2] = { table, priv };
    return one_bool(c, "SELECT has_table_privilege(to_regclass($1::text)::oid, $2::text)", 2, pv, out);
}

static int priv_column(db_conn_t *c, const char *table, const char *col, int *out) {
    const char *pv[2] = { table, col };
    return one_bool(c, "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = to_regclass($1::text)::oid AND a.attname::text = $2::text "
                       "AND NOT a.attisdropped) THEN has_column_privilege(to_regclass($1::text)::oid, $2::text, 'SELECT') END", 2, pv, out);
}

static int pg_schema_findings(db_conn_t *c, const db_check_opts_t *o, db_finding_cb cb, void *ud) {
    PGresult *r = NULL;
    unsigned found[N_TABLES], notint[N_TABLES];
    bool exists[N_TABLES], schema_ok = false;
    int ret = schema_scan(c, exists, found, &schema_ok, notint);
    if (ret != 0) return ret;
    if (!schema_ok) {
        fnd(cb, ud, 'E', "the database-schema does not exist (or the role has no USAGE on it)");
        return 0;
    }
    char role[130] = "?";
    if ((ret = exec_rows(c, "SELECT current_user::text", 0, NULL, &r, "current_user")) != 0) return ret;
    snprintf(role, sizeof(role), "%s", PQgetvalue(r, 0, 0));
    PQclear(r);
#define FULL(t) (exists[t] && (found[t] & ((1u << k_tables[t].required) - 1u)) == ((1u << k_tables[t].required) - 1u))
    for (size_t t = T_DOMAINS; t <= T_KEYS; t++) {
        if (!exists[t]) {
            fnd(cb, ud, 'E', "table %s is missing (PowerDNS 5.1 schema expected)", k_tables[t].table);
            continue;
        }
        char miss[200] = "";
        unsigned nm = 0;
        for (int k = 0; k_tables[t].cols[k]; k++)
            if (!(found[t] & (1u << k))) db_list_add(miss, sizeof(miss), &nm, k_tables[t].cols[k]);
        if (nm) fnd(cb, ud, 'E', "table %s has no column %s%s (PowerDNS 5.1 schema expected)", k_tables[t].table, miss, nm > 6 ? ", ..." : "");
        /* (a warning: such a column is read while every value is an integer; a value that is not fails the read, cell_i64(), as a TEXT value does in the SQLite3 driver) */
        miss[0] = '\0';
        nm = 0;
        for (int k = 0; k_tables[t].cols[k]; k++)
            if (notint[t] & (1u << k)) db_list_add(miss, sizeof(miss), &nm, k_tables[t].cols[k]);
        if (nm) fnd(cb, ud, 'W', "table %s: column %s is not of an integer type (PowerDNS 5.1 schema expected); a value that is not an integer is an error", k_tables[t].table, miss);
    }
    /* the karidns_* tables (design 3.7); what a missing one costs */
    static const struct { int t; const char *effect; } k_eff[] = {
        { T_VERSION, "the version of the extension tables is not known" },
        { T_CHANGES, "there is no change log, so an edit that keeps the SOA serial is not noticed by a reload" },
        { T_DV, "the zone to view mapping is not available: every zone goes to every view that uses this schema" },
        { T_PROF, "a zone that names a profile (X-KARIDNS-PROFILE) fails to load" },
        { T_TAGS, "location and ECS tags are ignored (the three tag tables are used together)" },
        { T_TDNS, "tinydns time stamps and locations are ignored (the three tag tables are used together)" },
        { T_TAGDEFS, "tag definitions are ignored (the three tag tables are used together)" },
    };
    unsigned present = 0;
    for (size_t i = 0; i < sizeof(k_eff) / sizeof(k_eff[0]); i++)
        if (exists[k_eff[i].t]) present++;
    if (present == 0) {
        fnd(cb, ud, 'W', "none of the karidns_* extension tables exists (db/karidns_ext.pgsql.sql was not applied): no change log, no zone to view "
                         "mapping, no profiles, no tags; a reload compares the SOA serials");
    } else {
        for (size_t i = 0; i < sizeof(k_eff) / sizeof(k_eff[0]); i++) {
            int t = k_eff[i].t;
            if (FULL(t)) continue;
            if (t == T_CHANGES && exists[t] && (found[t] & 3u) == 3u)
                fnd(cb, ud, 'W', "table karidns_changes has no xid column (schema version 1): there is no change log; apply db/karidns_ext_v1_to_v2.pgsql.sql");
            else
                fnd(cb, ud, 'W', "table %s is missing or incomplete: %s", k_tables[t].table, k_eff[i].effect);
        }
    }
    /* privileges of the role the loader connects as (db/karidns_loader_role.pgsql.sql): SELECT on what it reads, nothing on the keys */
    bool can_sel[N_TABLES];
    memset(can_sel, 0, sizeof(can_sel));
    for (size_t t = 0; t < N_TABLES; t++) {
        if (t == T_KEYS || !FULL(t)) continue;
        int ok = 0;
        if ((ret = priv_table(c, k_tables[t].table, "SELECT", &ok)) != 0) return ret;
        can_sel[t] = ok > 0;
        if (ok == 0)
            fnd(cb, ud, 'E', "the role %s cannot SELECT from table %s (db/karidns_loader_role.pgsql.sql grants what the loader reads)", role, k_tables[t].table);
    }
    if (FULL(T_KEYS)) {
        int ok = 0, content = 0;
        if ((ret = priv_column(c, "cryptokeys", "domain_id", &ok)) != 0) return ret;
        if (ok == 0)
            fnd(cb, ud, 'E', "the role %s cannot SELECT cryptokeys.domain_id: the loader asks which zones have keys (db/karidns_loader_role.pgsql.sql)", role);
        /* cryptokeys.content is not among the columns the loader needs */
        if ((ret = priv_column(c, "cryptokeys", "content", &content)) != 0) return ret;
        if (content > 0)
            fnd(cb, ud, 'W', "the role %s can read cryptokeys.content (the private keys); the loader needs only domain_id (db/karidns_loader_role.pgsql.sql "
                                 "grants just that)", role);
    }
    if (can_sel[T_VERSION]) {
        if ((ret = exec_rows(c, "SELECT max(version) FROM karidns_schema_version", 0, NULL, &r, "karidns_schema_version")) != 0) return ret;
        bool none = PQgetisnull(r, 0, 0), bad = false;
        long long v = cell_i64(c, r, 0, 0, &bad);
        PQclear(r);
        if (bad) fnd(cb, ud, 'E', "karidns_schema_version: %s", c->err);
        else if (none) fnd(cb, ud, 'W', "karidns_schema_version has no row");
        else if (v > 3) fnd(cb, ud, 'E', "karidns_schema_version is %lld; this loader reads versions 1 to 3", v);
        else fnd(cb, ud, 'I', "karidns_* schema version %lld", v);
    }
    /* B11: the multi-server tables (db/karidns_ext.pgsql.sql, release plan 4.8) */
    bool have_req = FULL(T_REQ), have_st = FULL(T_STATUS);
    if (have_req != have_st)
        fnd(cb, ud, 'W', "only one of karidns_reload_requests and karidns_server_status exists: reload requests and the status of the servers need both "
                         "(db/karidns_ext.pgsql.sql)");
    else if (!have_req && o && o->server_id)
        fnd(cb, ud, 'W', "server-id is set but karidns_reload_requests and karidns_server_status do not exist: this server cannot receive reload requests "
                         "or report its status (db/karidns_ext.pgsql.sql)");
    if (have_st) {
        int ins = 0, upd = 0;
        if ((ret = priv_table(c, "karidns_server_status", "INSERT", &ins)) != 0 || (ret = priv_table(c, "karidns_server_status", "UPDATE", &upd)) != 0) return ret;
        if (ins <= 0 || upd <= 0)
            fnd(cb, ud, 'W', "the role %s cannot %s karidns_server_status: the outcome of the reloads is not reported there "
                             "(db/karidns_loader_role.pgsql.sql grants INSERT and UPDATE)", role, ins <= 0 && upd <= 0 ? "INSERT or UPDATE" : (ins <= 0 ? "INSERT into" : "UPDATE"));
    }
    if (o && o->auto_reload) {
        if (!FULL(T_CHANGES)) {
            fnd(cb, ud, 'E', "auto-reload yes needs the change log: table karidns_changes is missing or incomplete (apply db/karidns_ext.pgsql.sql)");
        } else {
            static const struct { const char *infix, *table; } k_trg[] = {
#define X(i, t) { #i, t },
                DB_CHANGE_TRIGGERS(X)
#undef X
            };
            /* the triggers of the tables that are here, by name */
            char sql[1400];
            size_t n = (size_t)snprintf(sql, sizeof(sql), "SELECT t.tgname FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid = ANY (ARRAY[");
            for (size_t i = 0; i < sizeof(k_trg) / sizeof(k_trg[0]) + 1; i++) {
                const char *tbl = i == 0 ? "karidns_changes" : k_trg[i - 1].table;
                n += (size_t)snprintf(sql + n, sizeof(sql) - n, "%sto_regclass('%s')::oid", i ? "," : "", tbl);
            }
            snprintf(sql + n, sizeof(sql) - n, "])");
            if ((ret = exec_rows(c, sql, 0, NULL, &r, "pg_trigger")) != 0) return ret;
            char miss[300] = "";
            unsigned nm = 0;
            for (size_t i = 0; i < sizeof(k_trg) / sizeof(k_trg[0]) * 3 + 1; i++) {
                char name[96];
                if (i == 0) {
                    snprintf(name, sizeof(name), "karidns_changes_prune");
                } else {
                    size_t k = (i - 1) / 3;
                    static const char *const sfx[3] = { "ins", "upd", "del" };
                    bool table_here = true;
                    if (strncmp(k_trg[k].table, "karidns_", 8) == 0)
                        for (size_t t = 0; t < N_TABLES; t++)
                            if (strcmp(k_tables[t].table, k_trg[k].table) == 0) table_here = FULL(t);
                    if (!table_here) continue;                 /* its table is reported above */
                    snprintf(name, sizeof(name), "karidns_trg_%s_%s", k_trg[k].infix, sfx[(i - 1) % 3]);
                }
                bool seen = false;
                for (int j = 0; j < PQntuples(r) && !seen; j++)
                    if (strcmp(PQgetvalue(r, j, 0), name) == 0) seen = true;
                if (!seen) db_list_add(miss, sizeof(miss), &nm, name);
            }
            PQclear(r);
            if (nm)
                fnd(cb, ud, 'E', "auto-reload yes needs the change log triggers, but %u are missing: %s%s (apply db/karidns_ext.pgsql.sql)", nm, miss,
                    nm > 6 ? ", ..." : "");
        }
    }
#undef FULL
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* snapshot                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

static int pg_begin_snapshot(db_conn_t *c) {
    if (c->in_snapshot) {
        set_err(c, "begin_snapshot: a snapshot is already open");
        return -1;
    }
    int rc = exec_cmd(c, "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY", "begin snapshot");
    if (rc != 0) return rc;
    c->in_snapshot = true;
    c->empty_known = false;
    /* the snapshot of a REPEATABLE READ transaction is taken by its first statement, which must not wait */
    PGresult *r = NULL;
    rc = exec_rows(c, "SELECT 1", 0, NULL, &r, "begin snapshot");
    if (rc != 0) {
        PQclear(PQexec(c->pg, "ROLLBACK"));
        c->in_snapshot = false;
        return rc;
    }
    PQclear(r);
    return 0;
}

static int pg_end_snapshot(db_conn_t *c) {
    if (!c->in_snapshot) return 0;
    c->in_snapshot = false;
    c->empty_known = false;
    return exec_cmd(c, "COMMIT", "end snapshot");     /* also ends an aborted transaction (the server answers ROLLBACK, which is OK) */
}

/* ------------------------------------------------------------------------------------------------------------- */
/* cursor scans                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

/* called for each row of a FETCH result: 0 = go on, non-zero = stop (DB_STOPPED) or an error (DB_ERR_DATA, c->err set) */
typedef int (*row_fn)(db_conn_t *c, PGresult *r, int row, void *ud);

/* One cursor over `query`, rows to fn in batches.  Callbacks must not use this connection.  0, DB_STOPPED, -1, DB_ERR_RETRY, DB_ERR_DATA
 * (a row has a cell that is no value, or the server says so of a value it read: SQLSTATE class 22, data exception). */
static int pg_scan(db_conn_t *c, const char *what, const char *query, int np, const char *const *pv, row_fn fn, void *ud) {
    if (!c->in_snapshot) {
        set_err(c, "%s: no snapshot is open", what);
        return -1;
    }
    char sql[2000];
    int n = snprintf(sql, sizeof(sql), "DECLARE karidns_cur NO SCROLL CURSOR FOR %s", query);
    if (n < 0 || (size_t)n >= sizeof(sql)) {
        set_err(c, "%s: query too long", what);
        return -1;
    }
    PGresult *r = PQexecParams(c->pg, sql, np, NULL, pv, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_COMMAND_OK) {
        int ret = pq_fail(c, r, what);
        PQclear(r);
        return ret;
    }
    PQclear(r);
    int ret = 0;
    char fetch[64];
    snprintf(fetch, sizeof(fetch), "FETCH FORWARD %d FROM karidns_cur", PG_FETCH_ROWS);
    for (;;) {
        r = PQexec(c->pg, fetch);
        if (!r || PQresultStatus(r) != PGRES_TUPLES_OK) {
            const char *state = r ? PQresultErrorField(r, PG_DIAG_SQLSTATE) : NULL;
            const bool data = state && strncmp(state, "22", 2) == 0;
            ret = pq_fail(c, r, what);
            if (ret == -1 && data) ret = DB_ERR_DATA;
            PQclear(r);
            break;
        }
        int rows = PQntuples(r);
        for (int i = 0; i < rows && ret == 0; i++) {
            int rc = fn(c, r, i, ud);
            if (rc == DB_STOPPED || rc > 0) ret = DB_STOPPED;
            else if (rc != 0) ret = rc;
        }
        PQclear(r);
        if (ret != 0 || rows < PG_FETCH_ROWS) break;
    }
    if (PQstatus(c->pg) == CONNECTION_OK) {
        /* normally the cursor is exhausted or the callback stopped it; after a server error the transaction is aborted
         * and the CLOSE fails, which is harmless (the caller ends the snapshot) */
        r = PQexec(c->pg, "CLOSE karidns_cur");
        PQclear(r);
    }
    return ret;
}

/* 0.7: is the table of bit `which` (EMPTY_*) empty in the open read snapshot?  The batches of a fetch read metadata, cryptokeys and the three extension tables for every group of
 * zones (a cursor each: DECLARE, FETCH, CLOSE), most of them empty in most databases (a FreeBSD VM, 100,000 zones: about a tenth of the server's CPU, more for the small batches of
 * the lookups).  One statement, at the first such scan of a snapshot, says which tables have a row at all; a scan of an empty one is then skipped.  Exact, not a cache: a
 * REPEATABLE READ snapshot sees the same rows in every statement, so a table that has no row for the EXISTS has none for the scan either; the answer goes with the snapshot
 * (begin_snapshot() and end_snapshot() forget it), so a row written later is seen by the next snapshot, i.e. the next pass, poll or fetch.  Only in a read snapshot: a write
 * transaction (w_begin) sees its own writes, *empty is false there, as it is outside a snapshot (the scan then says why it cannot run).  The EXISTS names a column the
 * loader role may read (cryptokeys: column privileges only).  0 (*empty set), -1, DB_ERR_RETRY. */
static int pg_empty(db_conn_t *c, unsigned which, const char *what, bool *empty) {
    *empty = false;
    if (!c->in_snapshot || c->in_wtxn) return 0;
    if (!c->empty_known) {
        char q[400];
        snprintf(q, sizeof(q), "SELECT EXISTS (SELECT domain_id FROM domainmetadata), EXISTS (SELECT domain_id FROM cryptokeys)%s",
                 c->has_ext ? ", EXISTS (SELECT record_id FROM karidns_record_tags), EXISTS (SELECT record_id FROM karidns_record_tinydns), "
                              "EXISTS (SELECT domain_id FROM karidns_zone_tagdefs)" : "");
        PGresult *r = NULL;
        int rc = exec_rows(c, q, 0, NULL, &r, what);
        if (rc != 0) return rc;
        const int nf = c->has_ext ? 5 : 2;
        if (PQntuples(r) != 1 || PQnfields(r) != nf) {
            PQclear(r);
            set_err(c, "%s: the result of the row check is not one row of %d columns", what, nf);
            return -1;
        }
        c->empty = 0;
        for (int k = 0; k < nf; k++)                      /* (only an explicit false skips a scan: anything else reads the table as before) */
            if (!PQgetisnull(r, 0, k) && strcmp(PQgetvalue(r, 0, k), "f") == 0) c->empty |= 1u << k;
        PQclear(r);
        c->empty_known = true;
    }
    *empty = (c->empty & which) != 0;
    return 0;
}

/* pg_scan() of a query that reads only rows of the table `which` (EMPTY_*): nothing to do when the table is empty in the snapshot */
static int pg_scan_t(db_conn_t *c, unsigned which, const char *what, const char *query, int np, const char *const *pv, row_fn fn, void *ud) {
    bool empty;
    int rc = pg_empty(c, which, what, &empty);
    if (rc != 0 || empty) return rc;
    return pg_scan(c, what, query, np, pv, fn, ud);
}

/* ---- zones ---- */
typedef struct { db_zone_cb cb; void *ud; bool have_prev; int64_t prev; bool any; } zl_t;

static int zl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    zl_t *z = ud;
    bool bad = false;
    int64_t id = cell_i64(c, r, i, 0, &bad);
    if (bad) return DB_ERR_DATA;
    if (z->have_prev && id == z->prev) return 0;      /* more than one enabled apex SOA: the first is enough here */
    z->have_prev = true;
    z->prev = id;
    z->any = true;
    db_zone_row_t row;
    row.id = id;
    row.name = cell_text(c, r, i, 1, "domains", id, "name", &bad);
    if (!row.name && !bad) {                          /* (the schema of PowerDNS has NOT NULL) */
        set_err(c, "table domains id %lld: column name is NULL", (long long)id);
        bad = true;
    }
    row.type = cell_text(c, r, i, 2, "domains", id, "type", &bad);
    row.master = cell_text(c, r, i, 3, "domains", id, "master", &bad);
    row.catalog = cell_text(c, r, i, 4, "domains", id, "catalog", &bad);
    row.soa_content = cell_text(c, r, i, 5, "records", id, "content", &bad);
    if (row_ends(c, bad, "domains", id, &row.bad)) return DB_ERR_DATA;
    return z->cb(z->ud, &row) != 0 ? DB_STOPPED : 0;
}

/* The zone list: every domain with the content of its apex SOA.  The join is on the plain name (r.name = d.name), which the standard
 * PowerDNS indexes serve (records(name, type) / records(name), records(domain_id)): a plan that probes them costs about 0.2 s for
 * 10,000 zones of 1,000 records, where the former join on lower(r.name) = lower(d.name) could only be answered by reading every
 * record (0.8 s there; 2.0 s for 1,000,000 zones x 11, now 1.8 s, measured in the loader).  A zone with no enabled SOA of exactly its own spelling falls back, per zone,
 * to the case-insensitive comparison of before (the subquery runs only for such zones, through the domain_id index), so a zone whose
 * SOA owner differs from domains.name in case (the schema's c_lowercase_name CHECK forbids both) still gets its SOA (the SQLite3
 * driver compares records.name exactly and gives such a zone none: a data error either way).  The row chosen is the lowest enabled records.id of the exact spelling, else of the other spellings;
 * before it was the lowest of all spellings, which differs only for a zone that has SOA rows of two spellings.  The SQLite3 driver's
 * list_zones (r.name = d.name, ORDER BY d.id, r.id) selects the same row for every ordinary zone. */
#define PG_ZONE_SELECT                                                                                                           \
    "SELECT d.id, d.name, d.type, d.master, d.catalog, "                                                                         \
    "CASE WHEN r.id IS NULL THEN (SELECT s.content FROM records s WHERE s.domain_id = d.id AND s.type = 'SOA' "                  \
    "AND s.disabled = false AND lower(s.name) = lower(d.name) ORDER BY s.id LIMIT 1) ELSE r.content END "                        \
    "FROM domains d LEFT JOIN records r ON r.domain_id = d.id AND r.type = 'SOA' AND r.name = d.name AND r.disabled = false "

/* The optional covering index on the SOA rows of records (docs/karidns-dbloader.md "Optional indexes"): a btree on (domain_id)
 * that INCLUDEs name and content and is partial on type = 'SOA' and disabled = false.  Looked up in pg_indexes of the schema in
 * use, outside a snapshot (an error inside one would abort it).  false when the catalog cannot be read. */
static bool pg_has_soa_cover_index(db_conn_t *c) {
    PGresult *pr = PQexec(c->pg, "SELECT 1 FROM pg_catalog.pg_indexes WHERE schemaname = current_schema() AND tablename = 'records' "
                                 "AND indexdef ~* 'USING btree \\(domain_id\\) INCLUDE \\(name, content\\) WHERE' "
                                 "AND indexdef ~* 'type[^,]*= *''SOA''' AND indexdef ~* 'disabled' LIMIT 1");
    bool yes = pr && PQresultStatus(pr) == PGRES_TUPLES_OK && PQntuples(pr) == 1;
    PQclear(pr);
    return yes;
}

static int pg_list_zones(db_conn_t *c, db_zone_cb cb, void *ud) {
    zl_t z = { cb, ud, false, 0, false };
    if (!c->in_snapshot) {
        set_err(c, "list_zones: no snapshot is open");
        return -1;
    }
    /* A cursor is planned for its first 10% of rows (cursor_tuple_fraction 0.1), which here means a merge join that walks the whole
     * records table through its domain_id index (2.9 s in psql at 1,000,000 zones).  The whole list is read, so plan for all of it; the
     * planner then chooses between probing the name index per zone and one pass over the SOA rows by its cost (1.7 s in psql at 1,000,000
     * zones x 11 records, 0.2 s at 10,000 x 1,000).  The setting ends with the snapshot and is reset after the scan.
     * With the optional covering index on the SOA rows (docs/karidns-dbloader.md: records (domain_id) INCLUDE (name, content) WHERE
     * type = 'SOA' AND disabled = false) the planner's default (0.1, the first rows first) is used instead: the index gives it an
     * index-only merge join, and the session default of 1 (set for the bulk scans) is what made it read every SOA row.  Whether the
     * index exists was looked up once, when the connection checked the schema (pg_has_soa_cover_index()). */
    int ret = exec_cmd(c, c->soa_cover_idx > 0 ? "SET LOCAL cursor_tuple_fraction = 0.1" : "SET LOCAL cursor_tuple_fraction = 1",
                       "list_zones");
    if (ret != 0) return ret;
    ret = pg_scan(c, "list_zones", PG_ZONE_SELECT "ORDER BY d.id, r.id", 0, NULL, zl_row, &z);
    if (ret == 0 || ret == DB_STOPPED) {
        /* back to the session's value (1, set at connect) for the rest of the snapshot: RESET would give the server's
         * default (0.1) to the bulk scans that follow in this transaction (review db_pgsql [1.1]) */
        int rc = exec_cmd(c, "SET LOCAL cursor_tuple_fraction = 1", "list_zones");
        if (ret == 0) ret = rc;
    }
    return ret;
}

/* B13: one zone by name for a one-zone reload.  Names are compared like names_equal() of the loader: ASCII case-insensitive, with or
 * without one trailing dot.  The PowerDNS schema has only an index on domains.name (case-sensitive), so the first query asks for the
 * two spellings exactly (index scan, the usual case: names are stored in lower case); only when it finds nothing is lower() used,
 * which scans the table once (a zone stored with capitals, or a zone that is not there, i.e. a deletion).  Unlike the list, which
 * stops at the lowest id, an exact spelling wins over another capitalisation of the same name (two such rows are a data error). */
static int pg_find_zone(db_conn_t *c, const char *name, db_zone_cb cb, void *ud) {
    size_t n = strlen(name);
    if (n > 1) n = dns_name_len_no_root(name, n);
    char a[1100], b[1100];        /* the two spellings (PQexecParams takes C strings) */
    if (n > sizeof(a) - 2) return 0;       /* longer than any domain name (255 bytes, escapes included): no zone of that name */
    memcpy(a, name, n);
    a[n] = '\0';
    memcpy(b, a, n);
    b[n] = '.';
    b[n + 1] = '\0';
    const char *pv[2] = { a, b };
    static const char *const sel = PG_ZONE_SELECT;
    char q[1100];
    zl_t z = { cb, ud, false, 0, false };
    snprintf(q, sizeof(q), "%sWHERE d.name IN ($1, $2) ORDER BY d.id, r.id", sel);
    int ret = pg_scan(c, "find_zone", q, 2, pv, zl_row, &z);
    if (ret == 0 && !z.any) {
        snprintf(q, sizeof(q), "%sWHERE lower(d.name) IN (lower($1), lower($2)) ORDER BY d.id, r.id", sel);
        ret = pg_scan(c, "find_zone", q, 2, pv, zl_row, &z);
    }
    return ret;
}

/* The names as one text array parameter of PostgreSQL, each element quoted (a backslash and a double quote are escaped, as the array literal wants), in both spellings (with and without one
 * trailing dot); a name longer than any domain name is left out (it matches nothing).  NULL (c->err set) when n is out of range or memory runs out; the caller frees it. */
static char *names_array(db_conn_t *c, const char *what, const char *const *names, size_t n) {
    if (n == 0 || n > DB_LOOKUP_MAX) {
        set_err(c, "%s: %zu names (1 to %d)", what, n, DB_LOOKUP_MAX);
        return NULL;
    }
    char *arr = malloc(2 * n * (2 * 1100 + 4) + 8);       /* (every character may be escaped; two spellings of at most 1100 bytes) */
    if (!arr) {
        set_err(c, "%s: out of memory", what);
        return NULL;
    }
    size_t o = 0;
    arr[o++] = '{';
    bool first = true;
    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(names[i]);
        if (l > 1) l = dns_name_len_no_root(names[i], l);
        if (l == 0 || l > 1100 - 2) continue;                  /* longer than any domain name: it matches nothing */
        for (int dot = 0; dot < 2; dot++) {
            if (!first) arr[o++] = ',';
            first = false;
            arr[o++] = '"';
            for (size_t k = 0; k < l; k++) {
                if (names[i][k] == '"' || names[i][k] == '\\') arr[o++] = '\\';
                arr[o++] = names[i][k];
            }
            if (dot) arr[o++] = '.';
            arr[o++] = '"';
        }
    }
    arr[o++] = '}';
    arr[o] = '\0';
    return arr;
}

/* 0.7: the zones that have one of the names, closest (longest name) first (dns_db_driver.h find_zones_in()); `d.name = ANY(...)` is a search of the index on domains.name for every element. */
static int pg_find_zones_in(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud) {
    char *arr = names_array(c, "find_zones_in", names, n);
    if (!arr) return -1;
    const char *pv[1] = { arr };
    char q[1100];
    zl_t z = { cb, ud, false, 0, false };
    snprintf(q, sizeof(q), "%sWHERE d.name = ANY($1::text[]) ORDER BY length(d.name) DESC, d.id, r.id", PG_ZONE_SELECT);
    int ret = pg_scan(c, "find_zones_in", q, 1, pv, zl_row, &z);
    free(arr);
    return ret;
}

/* 0.7: the zones of several names compared as find_zone() compares in its second query (lower() of both sides, which reads the whole of domains): the names of a fetch batch that
 * find_zones_in() did not give back pay that read once, not once each (dns_db_driver.h find_zones_nocase_in()).  The exact spellings find_zone() asks first are those find_zones_in()
 * asked already in the same snapshot, so they are not asked again. */
static int pg_find_zones_nocase_in(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud) {
    char *arr = names_array(c, "find_zones_nocase_in", names, n);
    if (!arr) return -1;
    const char *pv[1] = { arr };
    char q[1100];
    zl_t z = { cb, ud, false, 0, false };
    snprintf(q, sizeof(q), "%sWHERE lower(d.name) = ANY (ARRAY(SELECT lower(x) FROM unnest($1::text[]) x)) ORDER BY d.id, r.id", PG_ZONE_SELECT);
    int ret = pg_scan(c, "find_zones_nocase_in", q, 1, pv, zl_row, &z);
    free(arr);
    return ret;
}

/* ---- records ---- */
typedef struct { db_record_cb cb; void *ud; } rl_t;

static int rl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    rl_t *l = ud;
    bool bad = false;
    int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;                    /* (a row of no zone) */
    db_record_row_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.id = cell_i64(c, r, i, 1, &bad);
    rec.name = cell_text(c, r, i, 2, "records", rec.id, "name", &bad);
    rec.type = cell_text(c, r, i, 3, "records", rec.id, "type", &bad);
    rec.content = cell_text(c, r, i, 4, "records", rec.id, "content", &bad);
    rec.ttl_null = PQgetisnull(r, i, 5);
    rec.ttl = cell_i64(c, r, i, 5, &bad);
    rec.prio_null = PQgetisnull(r, i, 6);
    rec.prio = cell_i64(c, r, i, 6, &bad);
    rec.disabled = PQgetisnull(r, i, 7) || cell_true(r, i, 7) ? true : false;      /* NULL = disabled, like SQLite3 */
    rec.ordername = cell_text(c, r, i, 8, "records", rec.id, "ordername", &bad);
    if (row_ends(c, bad, "records", rec.id, &rec.bad)) return DB_ERR_DATA;
    return l->cb(l->ud, did, &rec) != 0 ? DB_STOPPED : 0;
}

#define REC_COLS "SELECT domain_id, id, name, type, content, ttl, prio, disabled, ordername FROM records "

static int pg_scan_records(db_conn_t *c, const int64_t *domain_id, db_record_cb cb, void *ud) {
    rl_t l = { cb, ud };
    if (domain_id) {
        char p[32];
        snprintf(p, sizeof(p), "%lld", (long long)*domain_id);
        const char *pv[1] = { p };
        return pg_scan(c, "scan_records", REC_COLS "WHERE domain_id = $1::bigint ORDER BY id", 1, pv, rl_row, &l);
    }
    return pg_scan(c, "scan_records", REC_COLS "ORDER BY domain_id, id", 0, NULL, rl_row, &l);
}

/* D1a step 6: the enabled SOA and NS records at the apex (the record's name is the domain's name), one zone or all */
typedef struct { db_apex_cb cb; void *ud; } al_t;

static int al_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    al_t *l = ud;
    bool bad = false;
    int64_t rid = cell_i64(c, r, i, 4, &bad);
    db_apex_row_t a;
    a.domain_id = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    const char *type = cell_text(c, r, i, 1, "records", rid, "type", &bad);
    a.is_soa = type && strcasecmp(type, "SOA") == 0;
    a.addr_type = type && strcasecmp(type, "A") == 0 ? 1 : type && strcasecmp(type, "AAAA") == 0 ? 28 : 0;
    a.name = cell_text(c, r, i, 5, "records", rid, "name", &bad);
    a.content = cell_text(c, r, i, 2, "records", rid, "content", &bad);
    a.ttl_null = PQgetisnull(r, i, 3);
    a.ttl = cell_i64(c, r, i, 3, &bad);
    if (bad && cell_true(r, i, 6)) return 0;
    if (row_ends(c, bad, "records", rid, &a.bad)) return DB_ERR_DATA;
    return l->cb(l->ud, &a) != 0 ? DB_STOPPED : 0;
}

/* the SOA and NS rows of the apex, and the address rows of the zone whose owner is an NS target inside the zone (g: the NS row n gives the target) */
#define APEX_COLS "SELECT r.domain_id, r.type, r.content, r.ttl, r.id, r.name, false FROM records r JOIN domains d ON d.id = r.domain_id AND lower(r.name) = lower(d.name) " \
                  "WHERE r.type IN ('SOA', 'NS') AND r.disabled = false "
#define APEX_GLUE "SELECT g.domain_id, g.type, g.content, g.ttl, g.id, g.name, false FROM records n JOIN domains d ON d.id = n.domain_id AND lower(n.name) = lower(d.name) " \
                  "JOIN records g ON g.domain_id = n.domain_id AND g.type IN ('A', 'AAAA') AND g.disabled = false AND lower(g.name) = lower(rtrim(n.content, '.')) " \
                  "WHERE n.type = 'NS' AND n.disabled = false "
#define APEX_IN_ZONE "AND (lower(rtrim(n.content, '.')) = lower(d.name) OR right(lower(rtrim(n.content, '.')), length(d.name) + 1) = '.' || lower(d.name)) "
/* D1a step 7: the address rows of the NS targets that are NOT inside the zone, from any zone of the source, for the NOTIFY the Backend sends while the zone is out of memory:
 * the row is the zone's (n.domain_id), the name the target's.  g.name = lower(...) uses the index on records(name) (PowerDNS stores names in lower case).
 * They are rows of other zones (the last column): one with a cell that is no value is no address, al_row(); it says nothing of this zone. */
#define APEX_XADDR "SELECT n.domain_id, g.type, g.content, g.ttl, g.id, g.name, true FROM records n JOIN domains d ON d.id = n.domain_id AND lower(n.name) = lower(d.name) " \
                   "JOIN records g ON g.name = lower(rtrim(n.content, '.')) AND g.type IN ('A', 'AAAA') AND g.disabled = false " \
                   "WHERE n.type = 'NS' AND n.disabled = false AND NOT (lower(rtrim(n.content, '.')) = lower(d.name) OR right(lower(rtrim(n.content, '.')), length(d.name) + 1) = '.' || lower(d.name)) "

static int pg_scan_apex(db_conn_t *c, const int64_t *domain_id, db_apex_cb cb, void *ud) {
    al_t l = { cb, ud };
    if (domain_id) {
        char p[32];
        snprintf(p, sizeof(p), "%lld", (long long)*domain_id);
        const char *pv[1] = { p };
        return pg_scan(c, "scan_apex", APEX_COLS "AND r.domain_id = $1::bigint UNION ALL " APEX_GLUE "AND n.domain_id = $1::bigint " APEX_IN_ZONE "UNION ALL " APEX_XADDR "AND n.domain_id = $1::bigint " "ORDER BY 1, 5", 1, pv, al_row, &l);
    }
    return pg_scan(c, "scan_apex", APEX_COLS "UNION ALL " APEX_GLUE APEX_IN_ZONE "UNION ALL " APEX_XADDR "ORDER BY 1, 5", 0, NULL, al_row, &l);
}

static int ids_literal(db_conn_t *c, const int64_t *ids, size_t n, char *out, size_t cap);
#define IDS_BUF (DB_IN_MAX * 21 + 3)

/* 0.7: scan_apex of several zones, one statement (the summaries of a fetch that are not most of the zones read, apex_gather() of the loader) */
static int pg_scan_apex_in(db_conn_t *c, const int64_t *ids, size_t n, db_apex_cb cb, void *ud) {
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    al_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan(c, "scan_apex", APEX_COLS "AND r.domain_id = ANY ($1::bigint[]) UNION ALL " APEX_GLUE "AND n.domain_id = ANY ($1::bigint[]) " APEX_IN_ZONE "UNION ALL " APEX_XADDR
                   "AND n.domain_id = ANY ($1::bigint[]) ORDER BY 1, 5", 1, pv, al_row, &l);
}

static int pg_scan_records_range(db_conn_t *c, int64_t lo, int64_t hi, db_record_cb cb, void *ud) {
    rl_t l = { cb, ud };
    char p1[32], p2[32];
    snprintf(p1, sizeof(p1), "%lld", (long long)lo);
    snprintf(p2, sizeof(p2), "%lld", (long long)hi);
    const char *pv[2] = { p1, p2 };
    return pg_scan(c, "scan_records", REC_COLS "WHERE domain_id >= $1::bigint AND domain_id <= $2::bigint ORDER BY domain_id, id", 2, pv,
                   rl_row, &l);
}

/* ---- metadata ---- */
typedef struct { db_meta_cb cb; void *ud; } ml_t;

static int ml_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    ml_t *l = ud;
    bool bad = false;
    int64_t id = cell_i64(c, r, i, 3, &bad);
    db_meta_row_t m;
    m.domain_id = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    m.kind = cell_text(c, r, i, 1, "domainmetadata", id, "kind", &bad);
    m.content = cell_text(c, r, i, 2, "domainmetadata", id, "content", &bad);
    if (row_ends(c, bad, "domainmetadata", id, &m.bad)) return DB_ERR_DATA;
    return l->cb(l->ud, &m) != 0 ? DB_STOPPED : 0;
}

static int pg_scan_metadata(db_conn_t *c, const int64_t *domain_id, db_meta_cb cb, void *ud) {
    ml_t l = { cb, ud };
    if (domain_id) {
        char p[32];
        snprintf(p, sizeof(p), "%lld", (long long)*domain_id);
        const char *pv[1] = { p };
        return pg_scan_t(c, EMPTY_META, "scan_metadata", "SELECT domain_id, kind, content, id FROM domainmetadata WHERE domain_id = $1::bigint ORDER BY id", 1, pv,
                       ml_row, &l);
    }
    return pg_scan_t(c, EMPTY_META, "scan_metadata", "SELECT domain_id, kind, content, id FROM domainmetadata ORDER BY domain_id, id", 0, NULL, ml_row, &l);
}

/* ---- cryptokeys (existence only: the loader role has the column privilege SELECT (domain_id, active, published), D11) ---- */
typedef struct { db_key_cb cb; void *ud; } kl_t;

static int kl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    kl_t *l = ud;
    if (PQgetisnull(r, i, 0)) return 0;
    bool bad = false;
    const int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad) return c->bad_rows ? 0 : DB_ERR_DATA;       /* (a row of no zone) */
    return l->cb(l->ud, did) != 0 ? DB_STOPPED : 0;
}

/* 0.7 signer-wait: the rule "the zone of the state row s waits for the signer" (signer/lib/db_pg.js catchUp() has the same), a condition on s: the signer never
 * signed it (signed_serial NULL); its generation is not the one the signature left (signed_generation, db/karidns_ext.pgsql.sql: a writer that changes the zone
 * after the signature grows the generation under the lock of the row, however early its transaction began), or the row has none (written before 0.7: the
 * zone is signed once again); or the SOA serial is not the one the signer wrote.  (No comparison of times: changed_at is the writer's now(), the start of
 * its transaction, so a writer that began before a signature and committed after it looked older than the signature.) */
#define PG_SW_RULE "(s.signed_serial IS NULL OR s.signed_generation IS NULL " \
                   "OR coalesce((SELECT z.generation FROM karidns_zone_state z WHERE z.domain_id = s.domain_id), 0) <> s.signed_generation " \
                   "OR EXISTS (SELECT 1 FROM records r JOIN domains d ON d.id = r.domain_id " \
                   "WHERE r.domain_id = s.domain_id AND r.type = 'SOA' AND r.disabled = false AND lower(r.name) = lower(d.name) " \
                   "AND CASE WHEN split_part(r.content, ' ', 3) ~ '^[0-9]{1,10}$' THEN split_part(r.content, ' ', 3)::bigint END <> s.signed_serial))"

/* the tables of the rule: DB_ERR_UNAVAILABLE without karidns_signer_state or karidns_zone_state (no signer); -1 without the column signed_generation */
static int pg_signer_rule(db_conn_t *c, const char *fn) {
    PGresult *r = NULL;
    int ret = exec_rows(c, "SELECT to_regclass('karidns_signer_state') IS NOT NULL, EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('karidns_signer_state') "
                        "AND attname = 'signed_generation' AND attnum > 0 AND NOT attisdropped)", 0, NULL, &r, fn);
    if (ret != 0) return ret;
    const bool have = cell_true(r, 0, 0), gen = cell_true(r, 0, 1);
    PQclear(r);
    if (!have || !c->has_zone_state) {
        set_err(c, "karidns_signer_state or karidns_zone_state does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    if (!gen) {
        set_err(c, "%s: karidns_signer_state has no column signed_generation (a database made before 0.7): apply db/karidns_ext.pgsql.sql again", fn);
        return -1;
    }
    return 0;
}

/* 0.7 signer-wait (dns_db_driver.h signer_waiting): the rule above; at a start of the loader, in a pass of every zone and in a diff that keeps the holds */
#define PG_SW_ALL(rule) "SELECT s.domain_id FROM karidns_signer_state s " \
                        "WHERE EXISTS (SELECT 1 FROM domainmetadata m WHERE m.domain_id = s.domain_id AND upper(m.kind) = 'X-KARIDNS-SIGNER') AND " rule " ORDER BY s.domain_id"
static int pg_signer_waiting(db_conn_t *c, db_key_cb cb, void *ud) {
    int ret = pg_signer_rule(c, "signer_waiting");
    if (ret != 0) return ret;
    kl_t l = { cb, ud };
    return pg_scan(c, "signer_waiting", PG_SW_ALL(PG_SW_RULE), 0, NULL, kl_row, &l);
}

/* 0.7 signer-wait (dns_db_driver.h signer_state_in): the rule of pg_signer_waiting() for the listed zones */
typedef struct { db_signer_state_cb cb; void *ud; } ssl_t;
static int ssl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    ssl_t *l = ud;
    bool bad = false;
    const int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad) return c->bad_rows ? 0 : DB_ERR_DATA;       /* (a row of no zone) */
    return l->cb(l->ud, did, cell_true(r, i, 1), cell_true(r, i, 2)) != 0 ? DB_STOPPED : 0;
}
#define PG_SS_IN(rule) "SELECT m.domain_id, s.domain_id IS NOT NULL, s.domain_id IS NOT NULL AND " rule " IS TRUE " \
                       "FROM (SELECT DISTINCT domain_id FROM domainmetadata WHERE upper(kind) = 'X-KARIDNS-SIGNER' AND domain_id = ANY ($1::bigint[])) m " \
                       "LEFT JOIN karidns_signer_state s ON s.domain_id = m.domain_id ORDER BY m.domain_id"
static int pg_signer_state_in(db_conn_t *c, const int64_t *ids, size_t n, db_signer_state_cb cb, void *ud) {
    int ret = pg_signer_rule(c, "signer_state_in");
    if (ret != 0) return ret;
    if (n == 0) return 0;
    char *arr = malloc(n * 21 + 3);                          /* (any n: the page of a pass in one array) */
    if (!arr) {
        set_err(c, "signer_state_in: out of memory");
        return -1;
    }
    size_t o = 0;
    arr[o++] = '{';
    for (size_t i = 0; i < n; i++) o += (size_t)snprintf(arr + o, n * 21 + 3 - o, "%s%lld", i ? "," : "", (long long)ids[i]);
    arr[o++] = '}';
    arr[o] = '\0';
    ssl_t l = { cb, ud };
    const char *pv[1] = { arr };
    ret = pg_scan(c, "signer_state_in", PG_SS_IN(PG_SW_RULE), 1, pv, ssl_row, &l);
    free(arr);
    return ret;
}

/* 0.7 signer-wait (dns_db_driver.h signer_zones) */
static int pg_signer_zones(db_conn_t *c, db_meta_cb cb, void *ud) {
    ml_t l = { cb, ud };
    return pg_scan(c, "signer_zones", "SELECT domain_id, kind, content, id FROM domainmetadata WHERE upper(kind) = 'X-KARIDNS-SIGNER' ORDER BY domain_id, id", 0, NULL, ml_row, &l);
}

static int pg_zones_with_keys(db_conn_t *c, db_key_cb cb, void *ud) {
    kl_t l = { cb, ud };
    return pg_scan_t(c, EMPTY_KEYS, "zones_with_keys", "SELECT DISTINCT domain_id FROM cryptokeys ORDER BY domain_id", 0, NULL, kl_row, &l);
}

/* ---- karidns_domain_views ---- */
typedef struct { db_domain_view_cb cb; void *ud; } dl_t;

static int dl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    dl_t *l = ud;
    bool bad = false;
    int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    const char *why, *vn = cell_text(c, r, i, 1, "karidns_domain_views", did, "view_name", &bad);
    if (row_ends(c, bad, "karidns_domain_views", did, &why)) return DB_ERR_DATA;
    if (!vn && !why) return 0;                                  /* the column is NOT NULL; a NULL name maps to no view */
    return l->cb(l->ud, did, vn) != 0 ? DB_STOPPED : 0;
}

static int pg_scan_domain_views(db_conn_t *c, const int64_t *domain_id, db_domain_view_cb cb, void *ud) {
    if (!c->has_domain_views) {
        set_err(c, "karidns_domain_views does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    dl_t l = { cb, ud };
    if (domain_id) {
        char p[32];
        snprintf(p, sizeof(p), "%lld", (long long)*domain_id);
        const char *pv[1] = { p };
        return pg_scan(c, "scan_domain_views", "SELECT domain_id, view_name FROM karidns_domain_views WHERE domain_id = $1::bigint ORDER BY view_name", 1, pv, dl_row, &l);
    }
    return pg_scan(c, "scan_domain_views", "SELECT domain_id, view_name FROM karidns_domain_views ORDER BY domain_id", 0, NULL, dl_row, &l);
}

/* ---- karidns_profiles ---- */
typedef struct { db_profile_cb cb; void *ud; } pl_t;

static int pl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    pl_t *l = ud;
    bool bad = false;
    db_profile_row_t p;
    p.name = cell_text(c, r, i, 0, "karidns_profiles", 0, "name", &bad);
    if (bad || !p.name) return 0;                           /* (no zone can name it) */
    p.settings = cell_text(c, r, i, 1, "karidns_profiles", 0, "settings", &bad);
    p.bad = bad ? "its settings text contains a NUL byte" : NULL;      /* (the zones that name it are refused, not the others) */
    return l->cb(l->ud, &p) != 0 ? DB_STOPPED : 0;
}

static int pg_scan_profiles(db_conn_t *c, db_profile_cb cb, void *ud) {
    if (!c->has_profiles) {
        set_err(c, "karidns_profiles does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    pl_t l = { cb, ud };
    const int rc = pg_scan(c, "scan_profiles", "SELECT name, settings FROM karidns_profiles ORDER BY name COLLATE \"C\"", 0, NULL, pl_row, &l);
    return rc == DB_ERR_DATA ? -1 : rc;                     /* (a row of it is of no zone) */
}

/* ---- the extension tables (B8) ---- */
static int xt_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    const db_ext_sink_t *s = ud;
    bool bad = false;
    int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    db_tag_row_t row;
    row.record_id = cell_i64(c, r, i, 1, &bad);
    row.location_tag = cell_text(c, r, i, 2, "karidns_record_tags", row.record_id, "location_tag", &bad);
    row.ecs_tag = cell_text(c, r, i, 3, "karidns_record_tags", row.record_id, "ecs_tag", &bad);
    if (row_ends(c, bad, "karidns_record_tags", row.record_id, &row.bad)) return DB_ERR_DATA;
    return s->record_tags(s->ud, did, &row) != 0 ? DB_STOPPED : 0;
}

static int xd_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    const db_ext_sink_t *s = ud;
    bool bad = false;
    int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    db_tinydns_row_t row;
    row.record_id = cell_i64(c, r, i, 1, &bad);
    row.ttd_null = PQgetisnull(r, i, 2);
    row.ttd = cell_i64(c, r, i, 2, &bad);
    row.loc = cell_text(c, r, i, 3, "karidns_record_tinydns", row.record_id, "loc", &bad);
    row.countdown = cell_true(r, i, 4);
    if (row_ends(c, bad, "karidns_record_tinydns", row.record_id, &row.bad)) return DB_ERR_DATA;
    return s->record_tinydns(s->ud, did, &row) != 0 ? DB_STOPPED : 0;
}

static int xg_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    const db_ext_sink_t *s = ud;
    bool bad = false;
    int64_t did = cell_i64(c, r, i, 0, &bad);
    if (bad && c->bad_rows) return 0;
    db_tagdef_row_t row;
    row.kind = cell_text(c, r, i, 1, "karidns_zone_tagdefs", did, "kind", &bad);
    row.tag = cell_text(c, r, i, 2, "karidns_zone_tagdefs", did, "tag", &bad);
    row.cidr = cell_text(c, r, i, 3, "karidns_zone_tagdefs", did, "cidr", &bad);
    if (row_ends(c, bad, "karidns_zone_tagdefs", did, &row.bad)) return DB_ERR_DATA;
    return s->tagdef(s->ud, did, &row) != 0 ? DB_STOPPED : 0;
}

/* Each table in its own pass, rows ordered by (domain_id, record_id); the tag definitions by (domain_id, id) with the id
 * of schema version 2, or (domain_id, ctid) of version 1: the order the rows were inserted in is the order of the
 * definitions in a zone file, and the first definition that matches a client wins. */
static int pg_scan_ext(db_conn_t *c, const int64_t *domain_id, const db_ext_sink_t *sink) {
    if (!c->has_ext) {
        set_err(c, "the karidns_record_tags / karidns_record_tinydns / karidns_zone_tagdefs tables do not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    char p[32];
    const char *pv[1] = { p };
    int np = 0;
    if (domain_id) {
        snprintf(p, sizeof(p), "%lld", (long long)*domain_id);
        np = 1;
    }
    int ret = pg_scan_t(c, EMPTY_TAGS, "scan_ext (karidns_record_tags)",
                      domain_id ? "SELECT r.domain_id, t.record_id, t.location_tag, t.ecs_tag FROM karidns_record_tags t JOIN records r ON r.id = t.record_id "
                                  "WHERE r.domain_id = $1::bigint ORDER BY t.record_id"
                                : "SELECT r.domain_id, t.record_id, t.location_tag, t.ecs_tag FROM karidns_record_tags t JOIN records r ON r.id = t.record_id "
                                  "ORDER BY r.domain_id, t.record_id",
                      np, pv, xt_row, (void *)sink);
    if (ret != 0) return ret;
    ret = pg_scan_t(c, EMPTY_TDNS, "scan_ext (karidns_record_tinydns)",
                  domain_id ? "SELECT r.domain_id, t.record_id, t.ttd, t.loc::text, t.countdown FROM karidns_record_tinydns t JOIN records r ON r.id = t.record_id "
                              "WHERE r.domain_id = $1::bigint ORDER BY t.record_id"
                            : "SELECT r.domain_id, t.record_id, t.ttd, t.loc::text, t.countdown FROM karidns_record_tinydns t JOIN records r ON r.id = t.record_id "
                              "ORDER BY r.domain_id, t.record_id",
                  np, pv, xd_row, (void *)sink);
    if (ret != 0) return ret;
    const char *ord = c->has_tagdef_id ? "id" : "ctid";
    char q[300];
    if (domain_id)
        snprintf(q, sizeof(q), "SELECT domain_id, kind, tag, cidr FROM karidns_zone_tagdefs WHERE domain_id = $1::bigint ORDER BY %s", ord);
    else
        snprintf(q, sizeof(q), "SELECT domain_id, kind, tag, cidr FROM karidns_zone_tagdefs ORDER BY domain_id, %s", ord);
    return pg_scan_t(c, EMPTY_DEFS, "scan_ext (karidns_zone_tagdefs)", q, np, pv, xg_row, (void *)sink);
}

/* ---- several zones in one statement per table (scan_records_in, scan_metadata_in, scan_ext_in) ----
 * A zone read on its own costs a statement per table and three round trips per statement (DECLARE, FETCH, CLOSE), about fifteen with the
 * extension tables: 0.6 ms for each of the 100,000 zones of a 10% reload at 1,000,000 zones, where the conversion of the zone is a tenth of
 * that.  The loader asks for up to DB_IN_MAX zones at a time; the cursor still hands the rows over in batches of PG_FETCH_ROWS, so the
 * memory held is the same as for one zone. */
static int ids_literal(db_conn_t *c, const int64_t *ids, size_t n, char *out, size_t cap) {
    if (n == 0 || n > DB_IN_MAX || cap < n * 21 + 3) {
        set_err(c, "scan_*_in: %zu zones (1..%u allowed)", n, DB_IN_MAX);
        return -1;
    }
    size_t o = 0;
    out[o++] = '{';
    for (size_t i = 0; i < n; i++) o += (size_t)snprintf(out + o, cap - o, "%s%lld", i ? "," : "", (long long)ids[i]);
    out[o++] = '}';
    out[o] = '\0';
    return 0;
}

static int pg_scan_records_in(db_conn_t *c, const int64_t *ids, size_t n, db_record_cb cb, void *ud) {
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    rl_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan(c, "scan_records", REC_COLS "WHERE domain_id = ANY ($1::bigint[]) ORDER BY domain_id, id", 1, pv, rl_row, &l);
}

/* 0.7: the mapping of a fetch batch in one statement (dns_db_driver.h).  left() bounds every cell the cursor hands over (DB_VIEWS_IN_NAME_MAX characters, at
 * most 4 bytes each in a server encoding; review D-3); a longer cell than that is not what the statement asked for and is an error. */
static int dl_in_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    if (!PQgetisnull(r, i, 1) && (size_t)PQgetlength(r, i, 1) > 4 * DB_VIEWS_IN_NAME_MAX) {
        set_err(c, "scan_domain_views: column view_name of the result is longer than %u characters", DB_VIEWS_IN_NAME_MAX);
        return -1;
    }
    return dl_row(c, r, i, ud);
}

/* 0.8 A10: domains.catalog of the listed domains, and the candidate members of a catalog (dns_db_driver.h) */
typedef struct { db_catalog_cb cb; void *ud; } cat_l_t;
static int cat_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    cat_l_t *l = ud;
    bool bad = false;
    int64_t id = cell_i64(c, r, i, 0, &bad);
    if (bad) return DB_ERR_DATA;
    const char *cat = cell_text(c, r, i, 1, "domains", id, "catalog", &bad), *why;
    if (row_ends(c, bad, "domains", id, &why)) return DB_ERR_DATA;
    if (bad) return 0;                                      /* (a cell that is no value: this domain names no catalog) */
    return l->cb(l->ud, id, cat) != 0 ? DB_STOPPED : 0;
}

static int pg_scan_catalogs_in(db_conn_t *c, const int64_t *ids, size_t n, db_catalog_cb cb, void *ud) {
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    cat_l_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan(c, "scan_catalogs_in", "SELECT id, catalog FROM domains WHERE id = ANY ($1::bigint[]) ORDER BY id", 1, pv, cat_row, &l);
}

typedef struct { db_zone_cb cb; void *ud; } cat_p_t;
static int catp_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    cat_p_t *p = ud;
    bool bad = false;
    int64_t id = cell_i64(c, r, i, 0, &bad);
    if (bad) return DB_ERR_DATA;
    db_zone_row_t z;
    memset(&z, 0, sizeof(z));
    z.id = id;
    z.name = cell_text(c, r, i, 1, "domains", id, "name", &bad);
    z.type = cell_text(c, r, i, 2, "domains", id, "type", &bad);
    const char *why;
    if (row_ends(c, bad, "domains", id, &why)) return DB_ERR_DATA;
    if (bad || !z.name) return 0;
    return p->cb(p->ud, &z) != 0 ? DB_STOPPED : 0;
}

/* 0.8 A10: the catalog producer zones (dns_db_driver.h scan_producers) */
static int pg_scan_producers(db_conn_t *c, db_zone_cb cb, void *ud) {
    cat_p_t p = { cb, ud };
    return pg_scan(c, "scan_producers", "SELECT id, name, type FROM domains WHERE upper(type) = 'PRODUCER' ORDER BY id", 0, NULL, catp_row, &p);
}

typedef struct { db_member_cb cb; void *ud; bool have_prev; int64_t prev; } cat_m_t;
static int catm_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    cat_m_t *z = ud;
    bool bad = false;
    int64_t id = cell_i64(c, r, i, 0, &bad);
    if (bad) return DB_ERR_DATA;
    if (z->have_prev && id == z->prev) return 0;      /* more than one enabled apex SOA: the first is enough here */
    z->have_prev = true;
    z->prev = id;
    db_member_row_t m;
    memset(&m, 0, sizeof(m));
    m.zone.id = id;
    m.zone.name = cell_text(c, r, i, 1, "domains", id, "name", &bad);
    if (!m.zone.name && !bad) {
        set_err(c, "table domains id %lld: column name is NULL", (long long)id);
        bad = true;
    }
    m.zone.type = cell_text(c, r, i, 2, "domains", id, "type", &bad);
    m.zone.master = cell_text(c, r, i, 3, "domains", id, "master", &bad);
    m.zone.catalog = cell_text(c, r, i, 4, "domains", id, "catalog", &bad);
    m.zone.soa_content = cell_text(c, r, i, 5, "records", id, "content", &bad);
    m.options = cell_text(c, r, i, 6, "domains", id, "options", &bad);
    if (row_ends(c, bad, "domains", id, &m.zone.bad)) return DB_ERR_DATA;
    return z->cb(z->ud, &m) != 0 ? DB_STOPPED : 0;
}

/* (the select of PG_ZONE_SELECT with domains.options after the SOA content.  `d.catalog IN (lower, lower + dot)`: the exact spellings, so that the index of `catalog` is used; an upper-case value is not found, karicheck db says so) */
static int pg_scan_catalog_members(db_conn_t *c, const char *producer, db_member_cb cb, void *ud) {
    size_t n = strlen(producer);
    if (n > 1) n = dns_name_len_no_root(producer, n);
    char a[1100], b[1100];        /* the name in lower case without the dot, and with it */
    if (n > sizeof(a) - 2) return 0;
    for (size_t i = 0; i < n; i++) a[i] = (char)((unsigned char)producer[i] >= 'A' && (unsigned char)producer[i] <= 'Z' ? producer[i] + 32 : producer[i]);
    a[n] = '\0';
    memcpy(b, a, n);
    b[n] = '.';
    b[n + 1] = '\0';
    const char *pv[2] = { a, b };
    static const char *const q =
        "SELECT d.id, d.name, d.type, d.master, d.catalog, "
        "CASE WHEN r.id IS NULL THEN (SELECT s.content FROM records s WHERE s.domain_id = d.id AND s.type = 'SOA' "
        "AND s.disabled = false AND lower(s.name) = lower(d.name) ORDER BY s.id LIMIT 1) ELSE r.content END, d.options "
        "FROM domains d LEFT JOIN records r ON r.domain_id = d.id AND r.type = 'SOA' AND r.name = d.name AND r.disabled = false "
        "WHERE d.catalog IN ($1, $2) ORDER BY d.id, r.id";
    cat_m_t m = { cb, ud, false, 0 };
    return pg_scan(c, "scan_catalog_members", q, 2, pv, catm_row, &m);
}

static int pg_scan_domain_views_in(db_conn_t *c, const int64_t *ids, size_t n, db_domain_view_cb cb, void *ud) {
    if (!c->has_domain_views) {
        set_err(c, "karidns_domain_views does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    char q[200];
    snprintf(q, sizeof(q), "SELECT domain_id, left(view_name::text, %u) FROM karidns_domain_views WHERE domain_id = ANY ($1::bigint[]) ORDER BY domain_id",
             DB_VIEWS_IN_NAME_MAX);
    dl_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan(c, "scan_domain_views", q, 1, pv, dl_in_row, &l);
}

static int pg_scan_metadata_in(db_conn_t *c, const int64_t *ids, size_t n, db_meta_cb cb, void *ud) {
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    ml_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan_t(c, EMPTY_META, "scan_metadata", "SELECT domain_id, kind, content, id FROM domainmetadata WHERE domain_id = ANY ($1::bigint[]) ORDER BY domain_id, id", 1,
                   pv, ml_row, &l);
}

static int pg_zones_with_keys_in(db_conn_t *c, const int64_t *ids, size_t n, db_key_cb cb, void *ud) {
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    kl_t l = { cb, ud };
    const char *pv[1] = { arr };
    return pg_scan_t(c, EMPTY_KEYS, "zones_with_keys", "SELECT DISTINCT domain_id FROM cryptokeys WHERE domain_id = ANY ($1::bigint[]) ORDER BY domain_id", 1, pv, kl_row, &l);
}

static int pg_scan_ext_in(db_conn_t *c, const int64_t *ids, size_t n, const db_ext_sink_t *sink) {
    if (!c->has_ext) {
        set_err(c, "the karidns_record_tags / karidns_record_tinydns / karidns_zone_tagdefs tables do not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    const char *pv[1] = { arr };
    int ret = pg_scan_t(c, EMPTY_TAGS, "scan_ext (karidns_record_tags)",
                      "SELECT r.domain_id, t.record_id, t.location_tag, t.ecs_tag FROM karidns_record_tags t JOIN records r ON r.id = t.record_id "
                      "WHERE r.domain_id = ANY ($1::bigint[]) ORDER BY r.domain_id, t.record_id",
                      1, pv, xt_row, (void *)sink);
    if (ret != 0) return ret;
    ret = pg_scan_t(c, EMPTY_TDNS, "scan_ext (karidns_record_tinydns)",
                  "SELECT r.domain_id, t.record_id, t.ttd, t.loc::text, t.countdown FROM karidns_record_tinydns t JOIN records r ON r.id = t.record_id "
                  "WHERE r.domain_id = ANY ($1::bigint[]) ORDER BY r.domain_id, t.record_id",
                  1, pv, xd_row, (void *)sink);
    if (ret != 0) return ret;
    char q[300];
    snprintf(q, sizeof(q), "SELECT domain_id, kind, tag, cidr FROM karidns_zone_tagdefs WHERE domain_id = ANY ($1::bigint[]) ORDER BY domain_id, %s",
             c->has_tagdef_id ? "id" : "ctid");
    return pg_scan_t(c, EMPTY_DEFS, "scan_ext (karidns_zone_tagdefs)", q, 1, pv, xg_row, (void *)sink);
}


/* ------------------------------------------------------------------------------------------------------------- */
/* change log                                                                                                     */
/* ------------------------------------------------------------------------------------------------------------- */

/* The life of the server: the cursor of the change log (an xid, the xmin of a snapshot) and a kept position (db_change_pos_t hw, snap, ident) hold only
 * while xids and seq values are never given out twice.  A commit whose WAL is lost makes them be given out again:
 *   - crash recovery (a backend killed, restart_after_crash; also a crash of the host): a commit made with synchronous_commit = off whose WAL was not
 *     flushed is lost.  The postmaster and its start time stay; the cumulative statistics are reset after a crash, so stats_reset of
 *     pg_stat_bgwriter changes (and crash recovery ends with a checkpoint);
 *   - a failover / promotion of a standby that had not received the last WAL: another server, another postmaster start time (nothing is kept on a
 *     standby: no snapshot in recovery, see pg_changes_page);
 *   - a restore from a backup, point-in-time recovery, pg_rewind: each needs the server started again, so its start time changes;
 *   - a restart: the start time;
 *   - (0.8) a restore of a dump (pg_restore) while the server runs: the database, or its table of the changes, is another one: their oids.
 * SERVER_EPOCH_SQL is that life: the system identifier (when the role may call pg_control_system()), the start time and stats_reset of pg_stat_bgwriter,
 * every one readable by any role.  When it changes, a cursor taken before is not trusted: the new transaction may have the xid of a lost one, below the
 * cursor, and the gap check sees nothing.  The loader keeps it with the cursor (server_epoch(): part of the identity of the database in the store
 * protocol, and vstate_t.pepoch with `store none`) and makes a full pass; the signer makes its catch-up scan.  So one full pass follows every restart,
 * crash recovery or failover of the server (and a pg_stat_reset_shared('bgwriter') by an operator).  Not the timeline: it is not raised right after a
 * fast promotion.
 * SERVER_IDENT_SQL, the identity a kept position is tied to, is the epoch and the last checkpoint (checkpoint_lsn of pg_control_checkpoint(); every
 * checkpoint changes it: one full read per checkpoint interval), as an md5.  It is read in the statement of the snapshot on every read (a pooler or a
 * reconnect may reach another server).  When the role may not call pg_control_checkpoint() it is NULL and no position is kept: every read lists
 * every row from its cursor, as before F-50. */
#define SERVER_EPOCH_SQL \
    "((CASE WHEN has_function_privilege('pg_control_system()', 'EXECUTE') THEN (SELECT system_identifier::text FROM pg_control_system()) ELSE '' END) " \
    "|| ':' || extract(epoch FROM pg_postmaster_start_time())::text || ':' || coalesce((SELECT extract(epoch FROM stats_reset)::text FROM pg_stat_bgwriter), '') " \
    "|| ':' || coalesce((SELECT oid::text FROM pg_database WHERE datname = current_database()), '') || ':' || coalesce(to_regclass('karidns_changes')::oid::text, ''))"
#define SERVER_IDENT_SQL \
    "CASE WHEN has_function_privilege('pg_control_checkpoint()', 'EXECUTE') THEN " \
    "md5(" SERVER_EPOCH_SQL " || ':' || (SELECT checkpoint_lsn::text FROM pg_control_checkpoint())) END"

/* the life of the server (SERVER_EPOCH_SQL), as 16 hex digits of its md5; the loader keeps it with its cursor (dns_db_driver.h server_epoch) */
static int pg_server_epoch(db_conn_t *c, char *out, size_t n) {
    if (n < 17) return -1;
    out[0] = '\0';
    PGresult *r = NULL;
    int ret = exec_rows(c, "SELECT left(md5(" SERVER_EPOCH_SQL "), 16)", 0, NULL, &r, "server epoch");
    if (ret != 0) return ret;
    snprintf(out, n, "%s", PQgetisnull(r, 0, 0) ? "" : PQgetvalue(r, 0, 0));
    PQclear(r);
    return 0;
}

/* copies an identity cell (NULL, or too long to keep: "", which keeps nothing) */
static void ident_cell(PGresult *r, int row, int col, char *out, size_t n) {
    const char *v = PQgetisnull(r, row, col) ? "" : PQgetvalue(r, row, col);
    if (strlen(v) < n) memcpy(out, v, strlen(v) + 1);
    else out[0] = '\0';
}

/* the xmin of the current snapshot (the cursor), as an unsigned number */
static int snapshot_xmin(db_conn_t *c, uint64_t *xmin) {
    PGresult *r = NULL;
    int ret = exec_rows(c, "SELECT pg_snapshot_xmin(pg_current_snapshot())::text", 0, NULL, &r, "changes cursor");
    if (ret != 0) return ret;
    bool bad = false;
    *xmin = cell_u64(c, r, 0, 0, &bad);
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int pg_changes_max(db_conn_t *c, uint64_t *seq) {
    if (!c->has_changes) {
        set_err(c, "karidns_changes (schema version 2: with the xid column) does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    return snapshot_xmin(c, seq);
}

/* What the open snapshot sees of one zone's change log (dns_db_driver.h changes_cover): the xmin, and the transactions at or above it whose rows of the
 * zone are visible.  A transaction that committed before the snapshot is above its xmin when an older one was still running (the second worker of the
 * signer, any long transaction): the xmin alone left such a zone on the list of the zones that wait for the signer until its next reload (CI flake row 19).
 * The rows the snapshot does not see (a transaction still open) are not listed: their zone is a change.  karidns_changes_xid_idx keeps it to the rows
 * since the xmin. */
static int pg_changes_cover(db_conn_t *c, int64_t domain_id, uint64_t *cursor, uint64_t *xids, unsigned max, unsigned *n) {
    *n = 0;
    int ret = pg_changes_max(c, cursor);
    if (ret != 0) return ret;
    char p1[32], p2[32], p3[16];
    snprintf(p1, sizeof(p1), "%lld", (long long)domain_id);
    snprintf(p2, sizeof(p2), "%llu", (unsigned long long)*cursor);
    snprintf(p3, sizeof(p3), "%u", max + 1);
    const char *pv[3] = { p1, p2, p3 };
    PGresult *r = NULL;
    ret = exec_rows(c, "SELECT DISTINCT xid::text::bigint AS x FROM karidns_changes WHERE xid >= $2::xid8 AND domain_id = $1::bigint ORDER BY x DESC LIMIT $3::bigint",
                    3, pv, &r, "changes_cover");
    if (ret != 0) return ret;
    const int nt = PQntuples(r);
    bool bad = false;
    for (int i = 0; i < nt && !bad; i++) {
        if ((unsigned)i < max) xids[i] = cell_u64(c, r, i, 0, &bad);
        (*n)++;
    }
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

typedef struct { db_change_cb cb; void *ud; uint64_t top; char *bad; } cl_t;     /* top: the highest seq listed; bad: pos->bad */

static int cl_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    cl_t *l = ud;
    bool bad = false;
    db_change_row_t row;
    row.seq = (uint64_t)cell_i64(c, r, i, 0, &bad);
    row.pos = cell_u64(c, r, i, 2, &bad);
    if (bad) return DB_ERR_DATA;
    row.domain_id = cell_i64(c, r, i, 1, &bad);
    const char *why;
    if (row_ends(c, bad, "karidns_changes", (int64_t)row.seq, &why)) return DB_ERR_DATA;
    if (row.seq > l->top) l->top = row.seq;
    if (why) {                                                     /* (it names no zone: left out, the caller says that there is a gap) */
        if (!l->bad[0]) snprintf(l->bad, DB_CHANGE_BAD_MAX, "%s", why);
        return 0;
    }
    return l->cb(l->ud, &row) != 0 ? DB_STOPPED : 0;
}

/* (the legacy protocol, `store none`: one read per load, inside its snapshot.)  Of the rows the read before delivered (pos->hw, pos->snap) only those of the
 * transactions its snapshot did not see committed are listed again, as in pg_changes_page (external audit F-50: while a long transaction held the
 * xmin, every load read every row since then once more).  The snapshot of this read is kept for the next one, not one taken in recovery (there
 * pg_current_snapshot() shows no running xids: pg_changes_page explains). */
static int pg_changes_since(db_conn_t *c, db_change_pos_t *pos, db_change_cb cb, void *ud, uint64_t *last_seq, bool *gap) {
    if (!c->has_changes) {
        set_err(c, "karidns_changes (schema version 2: with the xid column) does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    const uint64_t after = pos->cursor;
    uint64_t xmin = 0;
    char snap[DB_CHANGE_SNAP_MAX], ident[DB_CHANGE_IDENT_MAX];
    {   /* (one statement; the reads below are in the same transaction, so on the same server) */
        PGresult *r = NULL;
        int rc = exec_rows(c, "SELECT pg_snapshot_xmin(pg_current_snapshot())::text, CASE WHEN pg_is_in_recovery() THEN NULL ELSE pg_current_snapshot()::text END, "
                              SERVER_IDENT_SQL, 0, NULL, &r, "changes cursor");
        if (rc != 0) return rc;
        bool bad = false;
        xmin = cell_u64(c, r, 0, 0, &bad);
        ident_cell(r, 0, 1, snap, sizeof(snap));                    /* (too long to keep: the next read lists every row) */
        ident_cell(r, 0, 2, ident, sizeof(ident));
        PQclear(r);
        if (bad) return DB_ERR_DATA;
    }
    /* the position of the read before counts only on the server it was read from (SERVER_IDENT_SQL) */
    const bool known = pos->hw > 0 && pos->snap[0] != '\0' && pos->ident[0] != '\0' && strcmp(pos->ident, ident) == 0;
    int ret = 0;
    char p[32], p2[32];
    snprintf(p, sizeof(p), "%llu", (unsigned long long)after);
    snprintf(p2, sizeof(p2), "%llu", known ? (unsigned long long)pos->hw : 0ull);
    const char *pv[3] = { p, p2, known ? pos->snap : NULL };
    bool g = false;
    if (after > 0) {
        /* pruned rows: the log has rows, the first seq is not 1, and nothing is left below the cursor (the rows the
         * loader has seen are gone, so some of the ones after them may be too).  This is a heuristic: it can say "gap" when there is
         * none (a needless full reload), and it can miss a gap behind a very long transaction (rows of a transaction that commits late
         * are older than the cursor and the check looks at min(seq) only); a full reload (karictl reload) repairs that. */
        PGresult *r = NULL;
        ret = exec_rows(c, "SELECT (SELECT min(seq) FROM karidns_changes), EXISTS (SELECT 1 FROM karidns_changes WHERE xid < $1::xid8)", 1, pv, &r,
                        "changes_since");
        if (ret != 0) return ret;
        bool bad = false;
        if (cell_i64(c, r, 0, 0, &bad) > 1 && !cell_true(r, 0, 1)) g = true;      /* (NULL: 0) */
        PQclear(r);
        if (bad) return DB_ERR_DATA;
    }
    char lbad[DB_CHANGE_BAD_MAX] = "";
    pos->bad[0] = '\0';
    cl_t l = { cb, ud, 0, lbad };
    ret = pg_scan(c, "changes_since", "SELECT seq, domain_id, xid::text FROM karidns_changes WHERE xid >= $1::xid8 "
                  "AND (seq > $2::bigint OR xid = ANY (ARRAY(SELECT pg_snapshot_xip($3::pg_snapshot))) OR xid >= pg_snapshot_xmax($3::pg_snapshot)) ORDER BY seq",
                  3, pv, cl_row, &l);
    if (last_seq) *last_seq = xmin;
    if (gap) *gap = g || lbad[0] != '\0';
    if (ret == 0) {                                                /* the position of this read: what it delivered, for the next one */
        const uint64_t hw = known && pos->hw > l.top ? pos->hw : l.top;
        db_change_pos_init(pos, xmin);
        memcpy(pos->bad, lbad, sizeof(pos->bad));
        if (snap[0] != '\0' && ident[0] != '\0' && hw > 0) {
            pos->hw = hw;
            memcpy(pos->snap, snap, sizeof(pos->snap));
            memcpy(pos->ident, ident, sizeof(pos->ident));
        }
    }
    return ret;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* notifications                                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 store, WP3: the paged calls (dns_db_driver.h).  Each is one statement (one snapshot), prepared once per    */
/* session; no BEGIN / COMMIT round trips, nothing is held between pages.                                        */
/* ------------------------------------------------------------------------------------------------------------- */

enum { RS_COUNT, RS_COUNT_VIEW, RS_MANIFEST, RS_CHANGES, RS_GAP, RS_MANIFEST_IN };

static int rs_exec(db_conn_t *c, int idx, const char *sql, int np, const char *const *pv, PGresult **out, const char *what) {
    char name[16];
    snprintf(name, sizeof(name), "kzr%d", idx);
    if (!(c->r_prepared & (1u << idx))) {
        PGresult *p = PQprepare(c->pg, name, sql, np, NULL);
        if (!p || PQresultStatus(p) != PGRES_COMMAND_OK) {
            int ret = pq_fail(c, p, what);
            PQclear(p);
            return ret;
        }
        PQclear(p);
        c->r_prepared |= 1u << idx;
    }
    PGresult *r = PQexecPrepared(c->pg, name, np, pv, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_TUPLES_OK) {
        int ret = pq_fail(c, r, what);
        PQclear(r);
        return ret;
    }
    *out = r;
    return 0;
}

static int need_schema3(db_conn_t *c, const char *what, const char *table) {
    set_err(c, "%s: %s does not exist in this database (a plain PowerDNS schema: the 0.7 store needs karidns_zone_state and karidns_changes, "
               "schema version 3, db/karidns_ext.pgsql.sql)", what, table);
    return DB_ERR_NEED_SCHEMA3;
}

static int pg_count_domains(db_conn_t *c, const char *view, uint64_t *n) {
    *n = 0;
    bool by_view = view && c->has_domain_views;
    PGresult *r = NULL;
    const char *pv[1] = { view };
    int ret = by_view ? rs_exec(c, RS_COUNT_VIEW,
                                "SELECT (SELECT count(*) FROM domains) - (SELECT count(DISTINCT domain_id) FROM karidns_domain_views)"
                                " + (SELECT count(DISTINCT domain_id) FROM karidns_domain_views WHERE lower(view_name) = lower($1::text))",
                                1, pv, &r, "count_domains")
                      : rs_exec(c, RS_COUNT, "SELECT count(*) FROM domains", 0, NULL, &r, "count_domains");
    if (ret != 0) return ret;
    bool bad = false;
    long long v = cell_i64(c, r, 0, 0, &bad);
    *n = v < 0 ? 0 : (uint64_t)v;
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int mg_rows(db_conn_t *c, PGresult *r, db_manifest_cb cb, void *ud, int64_t *last_id, unsigned *nrows);
#ifdef KARIDNS_UNIT_TEST
static unsigned pg_test_manifest_rows;                 /* the rows of the last manifest_page result (tests: the view rows are bounded) */
#endif
static int pg_manifest_page(db_conn_t *c, int64_t after_id, unsigned limit, db_manifest_cb cb, void *ud, int64_t *last_id, unsigned *nrows) {
    *last_id = after_id;
    *nrows = 0;
    if (limit == 0 || limit > DB_PAGE_MAX) {
        set_err(c, "manifest_page: the limit must be 1 to %u", DB_PAGE_MAX);
        return -1;
    }
    if (!c->has_zone_state) return need_schema3(c, "manifest_page", "karidns_zone_state");
    /* the page of domains is cut first (an index scan on the primary key, LIMIT), then joined; the rows of one domain stay together.  Every joined
     * table carries the page's lower bound as well (S0, 10M rows): with the equality alone PostgreSQL merge-joins karidns_zone_state from its first row on
     * every page (1.9 s for a page at id 5M); with the bound a page is ~10 ms.
     * The views of a domain are bounded in the statement as well (review D-3): PQexecPrepared() holds every row of the result in the loader's memory before the first is looked at, and a
     * page of 100,000 domains with hundreds of karidns_domain_views rows each was unbounded.  The view rows are those of the page's id range (the lower bound as above, the upper bound the
     * page's last id), numbered per domain, and only the first DB_MANIFEST_MAX_VIEWS + 1 of each are joined: one more than a row carries, so that db_mgroup_view() sees that there are more. */
    char sql[1200];
    if (c->has_domain_views)
        snprintf(sql, sizeof(sql),
                 "WITH d AS (SELECT id, name, type FROM domains WHERE id > $1::bigint ORDER BY id LIMIT $2::bigint) "
                 "SELECT d.id, d.name, d.type, s.generation, s.changed_at, v.view_name FROM d "
                 "LEFT JOIN karidns_zone_state s ON s.domain_id = d.id AND s.domain_id > $1::bigint "
                 "LEFT JOIN (SELECT domain_id, view_name, row_number() OVER (PARTITION BY domain_id ORDER BY view_name COLLATE \"C\") AS rn FROM karidns_domain_views "
                 "WHERE domain_id > $1::bigint AND domain_id <= (SELECT max(id) FROM d)) v ON v.domain_id = d.id AND v.rn <= %d "
                 "ORDER BY d.id, v.view_name COLLATE \"C\"",
                 DB_MANIFEST_MAX_VIEWS + 1);
    else
        snprintf(sql, sizeof(sql),
                 "SELECT d.id, d.name, d.type, s.generation, s.changed_at, NULL::text FROM (SELECT id, name, type FROM domains WHERE id > $1::bigint ORDER BY id LIMIT $2::bigint) d "
                 "LEFT JOIN karidns_zone_state s ON s.domain_id = d.id AND s.domain_id > $1::bigint ORDER BY d.id");
    char p1[32], p2[32];
    snprintf(p1, sizeof(p1), "%lld", (long long)after_id);
    snprintf(p2, sizeof(p2), "%u", limit);
    const char *pv[2] = { p1, p2 };
    PGresult *r = NULL;
    int ret = rs_exec(c, RS_MANIFEST, sql, 2, pv, &r, "manifest_page");
    if (ret != 0) return ret;
#ifdef KARIDNS_UNIT_TEST
    pg_test_manifest_rows = (unsigned)PQntuples(r);
#endif
    ret = mg_rows(c, r, cb, ud, last_id, nrows);
    PQclear(r);
    return ret;
}

/* 0.7: the manifest rows of the domains in ids (dns_db_driver.h manifest_in()): the statement of manifest_page() with the ids instead of the page; the view rows are bounded per domain
 * the same way (review D-3), and only those of the ids are numbered. */
static int pg_manifest_in(db_conn_t *c, const int64_t *ids, size_t n, db_manifest_cb cb, void *ud) {
    if (!c->has_zone_state) return need_schema3(c, "manifest_in", "karidns_zone_state");
    char arr[IDS_BUF];
    if (ids_literal(c, ids, n, arr, sizeof(arr)) != 0) return -1;
    char sql[1000];
    if (c->has_domain_views)
        snprintf(sql, sizeof(sql),
                 "SELECT d.id, d.name, d.type, s.generation, s.changed_at, v.view_name FROM domains d "
                 "LEFT JOIN karidns_zone_state s ON s.domain_id = d.id "
                 "LEFT JOIN (SELECT domain_id, view_name, row_number() OVER (PARTITION BY domain_id ORDER BY view_name COLLATE \"C\") AS rn FROM karidns_domain_views "
                 "WHERE domain_id = ANY ($1::bigint[])) v ON v.domain_id = d.id AND v.rn <= %d "
                 "WHERE d.id = ANY ($1::bigint[]) ORDER BY d.id, v.view_name COLLATE \"C\"",
                 DB_MANIFEST_MAX_VIEWS + 1);
    else
        snprintf(sql, sizeof(sql),
                 "SELECT d.id, d.name, d.type, s.generation, s.changed_at, NULL::text FROM domains d LEFT JOIN karidns_zone_state s ON s.domain_id = d.id "
                 "WHERE d.id = ANY ($1::bigint[]) ORDER BY d.id");
    const char *pv[1] = { arr };
    PGresult *r = NULL;
    int ret = rs_exec(c, RS_MANIFEST_IN, sql, 1, pv, &r, "manifest_in");
    if (ret != 0) return ret;
    int64_t last = 0;
    unsigned nrows = 0;
    ret = mg_rows(c, r, cb, ud, &last, &nrows);
    PQclear(r);
    return ret;
}

/* a cell (`what`, DB_MB_*) of the manifest row being read was no value when *bad: false when that ends the scan, else it is noted in the row and *bad is cleared */
static bool mg_note(db_conn_t *c, db_mgroup_t *g, unsigned what, const char *table, int64_t id, bool *bad) {
    const char *why;
    if (row_ends(c, *bad, table, id, &why)) return false;
    if (why) db_mgroup_bad(g, what, why);
    *bad = false;
    return true;
}
static void mg_why(db_conn_t *c, const char *table, const char *key, int64_t id, const char *why, bool *bad) {
    set_err(c, "table %s %s %lld: %s", table, key, (long long)id, why);
    *bad = true;
}

/* the rows of a manifest result (one per domain and view, ordered by domain) to cb, one db_manifest_row_t per domain.  *last_id and *nrows count the rows delivered. */
static int mg_rows(db_conn_t *c, PGresult *r, db_manifest_cb cb, void *ud, int64_t *last_id, unsigned *nrows) {
    int ret = 0;
    db_mgroup_t *g = &c->mg;
    g->open = false;
    for (int i = 0; i < PQntuples(r) && ret == 0; i++) {
        bool bad = false;
        int64_t id = cell_i64(c, r, i, 0, &bad);
        if (bad) {
            ret = -1;
            break;
        }
        if (g->open && id != g->row.id) {
            g->open = false;
            (*nrows)++;
            *last_id = g->row.id;
            if (cb(ud, &g->row) != 0) {
                ret = DB_STOPPED;
                break;
            }
        }
        if (!g->open) {
            db_mgroup_clean(g);
            const char *why, *name = cell_text(c, r, i, 1, "domains", id, "name", &bad);
            if (!bad && (why = db_mgroup_name_why(name)) != NULL) mg_why(c, "domains", "id", id, why, &bad);
            if (bad) name = "";
            bool go_on = mg_note(c, g, DB_MB_NAME, "domains", id, &bad);
            char cut[DB_MANIFEST_TYPE_MAX + 1];
            const char *type = go_on ? cell_text(c, r, i, 2, "domains", id, "type", &bad) : NULL;
            if (!bad && (why = db_mgroup_type_why(type)) != NULL) mg_why(c, "domains", "id", id, why, &bad);
            if (bad) {                                             /* what there is of it: the kind is still to be seen */
                snprintf(cut, sizeof(cut), "%s", PQgetvalue(r, i, 2));
                type = cut;
            }
            go_on = go_on && mg_note(c, g, DB_MB_TYPE, "domains", id, &bad);
            const bool has_state = !PQgetisnull(r, i, 3);
            const int64_t gen = go_on ? cell_i64(c, r, i, 3, &bad) : 0, stime = go_on ? cell_i64(c, r, i, 4, &bad) : 0;
            go_on = go_on && mg_note(c, g, DB_MB_STATE, "karidns_zone_state", id, &bad);
            if (!go_on) {
                ret = DB_ERR_DATA;
                break;
            }
            (void)db_mgroup_start(g, id, name, type, has_state && !(g->row.badw & DB_MB_STATE), gen, stime);      /* (the name and the type were looked at above) */
        }
        const char *vn = cell_text(c, r, i, 5, "karidns_domain_views", id, "view_name", &bad);
        if (!bad && vn) db_mgroup_view(g, vn);
        if (!mg_note(c, g, DB_MB_VIEWS, "karidns_domain_views", id, &bad)) ret = DB_ERR_DATA;
    }
    if (ret == 0 && g->open) {
        g->open = false;
        (*nrows)++;
        *last_id = g->row.id;
        if (cb(ud, &g->row) != 0) ret = DB_STOPPED;
    }
    g->open = false;
    return ret;
}

static void pg_set_bad_rows(db_conn_t *c, bool on) { c->bad_rows = on; }

static int pg_current_cursor(db_conn_t *c, uint64_t *cursor) {
    *cursor = 0;
    if (!c->has_changes) return need_schema3(c, "current_cursor", "karidns_changes");
    return snapshot_xmin(c, cursor);
}

static int pg_changes_page(db_conn_t *c, db_change_pos_t *pos, unsigned limit, db_change_entry_cb cb, void *ud, bool *more, bool *gap) {
    *more = false;
    *gap = false;
    if (limit == 0 || limit > DB_PAGE_MAX) {
        set_err(c, "changes_page: the limit must be 1 to %u", DB_PAGE_MAX);
        return -1;
    }
    if (!c->has_changes) return need_schema3(c, "changes_page", "karidns_changes");
    /* The window: `limit` log rows of the transactions at or above the drain's floor (xid >= cursor) with seq above the drain's progress, one entry per
     * domain (its highest seq), the domain's existence and the snapshot's xmin from the same statement (x is always one row, so the xmin comes even
     * when the window is empty); mn, mx and cnt describe the whole window; xl and xh are the lowest and highest xid of the domain's rows in the window (the loader's cover marks, cov_range()).
     * Of the rows the drains before delivered (db_change_pos_t hw, snap) only those of the transactions their snapshot did not see committed are read
     * again (external audit F-50: while a long transaction held the xmin, every drain read every row since then once more): seq above hw, or an xid
     * that snapshot saw running (pg_snapshot_xip) or not yet begun (>= pg_snapshot_xmax).  hw 0 and snap NULL: every row (seq > 0).
     * A snapshot taken in recovery (a hot standby, a documented source of the loader) is never kept: during recovery PostgreSQL keeps the running
     * xids of the primary in the snapshot's subxip, and pg_current_snapshot() shows only xip, which is then empty (primary 739:741:739, standby
     * 739:741:), so a transaction still open on the primary would look committed and its rows below hw were skipped for good once it committed.
     * sn is NULL there, and every drain on a standby reads every row from the cursor, as before. */
    /* (x: the snapshot and the identity of the server, SERVER_IDENT_SQL, in the statement of the page; the rows the drain before delivered are left out
     * only when $6, the identity it was read on, is this server's: ok) */
    static const char sql[] =
        "WITH x AS (SELECT pg_snapshot_xmin(pg_current_snapshot())::text AS xm, CASE WHEN pg_is_in_recovery() THEN NULL ELSE pg_current_snapshot()::text END AS sn, "
        SERVER_IDENT_SQL " AS id, left(md5(" SERVER_EPOCH_SQL "), 16) AS ep), "
        "k AS (SELECT coalesce($6::text = x.id, false) AS ok FROM x), "
        "w AS (SELECT seq, domain_id, xid::text::bigint AS xi FROM karidns_changes WHERE xid >= $1::xid8 AND seq > $2::bigint "
        "AND (NOT (SELECT ok FROM k) OR seq > $4::bigint OR xid = ANY (ARRAY(SELECT pg_snapshot_xip($5::pg_snapshot))) OR xid >= pg_snapshot_xmax($5::pg_snapshot)) "
        "ORDER BY seq LIMIT $3::bigint), "
        "a AS (SELECT domain_id, seq, min(seq) OVER () AS mn, max(seq) OVER () AS mx, count(*) OVER () AS cnt, "
        "max(seq) OVER (PARTITION BY domain_id) AS dm, min(xi) OVER (PARTITION BY domain_id) AS xl, max(xi) OVER (PARTITION BY domain_id) AS xh FROM w) "
        "SELECT a.domain_id, a.seq, EXISTS (SELECT 1 FROM domains d WHERE d.id = a.domain_id), a.mn, a.mx, a.cnt, x.xm, a.xl, a.xh, x.sn, x.id, (SELECT ok FROM k), x.ep "
        "FROM x LEFT JOIN a ON a.seq = a.dm ORDER BY a.seq";
    const bool kept = pos->hw > 0 && pos->snap[0] != '\0' && pos->ident[0] != '\0';
    char p1[32], p2[32], p3[32], p4[32];
    snprintf(p1, sizeof(p1), "%llu", (unsigned long long)pos->cursor);
    snprintf(p2, sizeof(p2), "%llu", (unsigned long long)pos->seq);
    snprintf(p3, sizeof(p3), "%u", limit);
    snprintf(p4, sizeof(p4), "%llu", kept ? (unsigned long long)pos->hw : 0ull);
    const char *pv[6] = { p1, p2, p3, p4, kept ? pos->snap : NULL, kept ? pos->ident : NULL };
    PGresult *r = NULL;
    int ret = rs_exec(c, RS_CHANGES, sql, 6, pv, &r, "changes_page");
    if (ret != 0) return ret;
    bool first = pos->seq == 0, bad = false;
    pos->bad[0] = '\0';
    uint64_t xmin = cell_u64(c, r, 0, 6, &bad);
    uint64_t settle = first ? xmin : pos->settle;
    const bool ok = cell_true(r, 0, 11);                           /* the kept position was used on this page */
    char id[DB_CHANGE_IDENT_MAX];
    ident_cell(r, 0, 10, id, sizeof(id));
    if (first) {                                                   /* this drain's snapshot and server, for the next drain ("": it reads every row) */
        ident_cell(r, 0, 9, pos->snap_next, sizeof(pos->snap_next));
        memcpy(pos->ident_next, id, sizeof(pos->ident_next));
        ident_cell(r, 0, 12, pos->epoch, sizeof(pos->epoch));     /* (the caller compares it with the life its cursor belongs to: one statement, one server) */
        pos->used = ok;
    } else if (ok != pos->used || strcmp(id, pos->ident_next) != 0) {
        pos->snap_next[0] = '\0';                                  /* another server within the drain: nothing of it is kept */
    }
    uint64_t mx = pos->seq;
    int64_t cnt = 0;
    for (int i = 0; i < PQntuples(r) && !bad; i++) {
        if (PQgetisnull(r, i, 0)) continue;                        /* the empty window: x alone */
        mx = cell_u64(c, r, i, 4, &bad);
        cnt = cell_i64(c, r, i, 5, &bad);
        db_change_entry_t e;
        e.seq = cell_u64(c, r, i, 1, &bad);
        e.op = cell_true(r, i, 2) ? DB_CHANGE_UPSERT : DB_CHANGE_DELETE;
        e.pos_lo = cell_u64(c, r, i, 7, &bad);
        e.pos_hi = cell_u64(c, r, i, 8, &bad);
        if (bad) break;
        e.domain_id = cell_i64(c, r, i, 0, &bad);
        const char *why;
        if (row_ends(c, bad, "karidns_changes", (int64_t)e.seq, &why)) break;
        if (why) {                                                 /* (it names no zone: left out, and only a pass tells what changed) */
            if (!pos->bad[0]) snprintf(pos->bad, sizeof(pos->bad), "%s", why);
            *gap = true;
            bad = false;
            continue;
        }
        if (cb(ud, &e) != 0) {
            ret = DB_STOPPED;
            break;
        }
    }
    PQclear(r);
    if (ret != 0) return ret;
    if (bad) return DB_ERR_DATA;
    if (first && pos->cursor > 0) {
        if (pos->cursor > xmin) {
            *gap = true;                                           /* a cursor from the future: not this cluster's counter */
        } else {
            /* pruned rows (the heuristic of changes_since): the log has rows, its first seq is not 1 and nothing is left below the cursor */
            const char *gv[1] = { p1 };
            ret = rs_exec(c, RS_GAP, "SELECT (SELECT min(seq) FROM karidns_changes), EXISTS (SELECT 1 FROM karidns_changes WHERE xid < $1::xid8)",
                          1, gv, &r, "changes_page");
            if (ret != 0) return ret;
            if (cell_i64(c, r, 0, 0, &bad) > 1 && !cell_true(r, 0, 1)) *gap = true;      /* (NULL: 0) */
            PQclear(r);
            if (bad) return DB_ERR_DATA;
        }
    }
    *more = cnt >= (int64_t)limit;
    if (*more) {
        pos->seq = mx;
        pos->settle = settle;
    } else {
        pos->cursor = settle > pos->cursor ? settle : pos->cursor;
        /* what the drains so far delivered, for the next one: every row up to the highest seq read whose transaction this drain's first snapshot saw
         * committed (the rows up to the old hw that the old snapshot did not see were in this drain's window).  Without the snapshot nothing is known. */
        if (pos->snap_next[0] != '\0' && pos->ident_next[0] != '\0') {
            if (!pos->used) pos->hw = 0;                           /* (the kept position was not used: what this drain read is all it knows) */
            if (mx > pos->hw) pos->hw = mx;
            memcpy(pos->snap, pos->snap_next, sizeof(pos->snap));
            memcpy(pos->ident, pos->ident_next, sizeof(pos->ident));
        } else {
            pos->hw = 0;
            pos->snap[0] = pos->ident[0] = '\0';
        }
        pos->snap_next[0] = pos->ident_next[0] = '\0';
        pos->seq = pos->settle = 0;
    }
    return 0;
}

static int ensure_listen(db_conn_t *c) {
    if (c->listening) return 0;
    if (c->listen_failed) return -1;                    /* refused for good (a standby cannot LISTEN): do not ask at every loop */
    if (c->in_snapshot) {
        set_err(c, "LISTEN: a snapshot is open");
        return -1;
    }
    int rc = exec_cmd(c, c->chan_reload ? "LISTEN karidns_reload" : "LISTEN karidns_changes", "LISTEN");
    if (rc == 0) c->listening = true;
    else if (rc == -1) c->listen_failed = true;         /* not a transient condition */
    return rc;
}

static int pg_wait_fd(db_conn_t *c) {
    if (ensure_listen(c) != 0) return -1;
    return PQsocket(c->pg);
}

static int pg_drain_notifications(db_conn_t *c, bool *changed) {
    if (changed) *changed = false;
    if (!PQconsumeInput(c->pg) || PQstatus(c->pg) != CONNECTION_OK) {
        char line[260];
        first_line(PQerrorMessage(c->pg), line, sizeof(line));
        set_err(c, "postgresql: the connection was lost: %s (retry later)", line);
        return DB_ERR_RETRY;
    }
    PGnotify *n;
    while ((n = PQnotifies(c->pg)) != NULL) {
        if (changed) *changed = true;
        c->nver++;
        PQfreemem(n);
    }
    return 0;
}

/* LISTEN is refused (a hot standby: "cannot execute LISTEN during recovery"), so nothing announces a commit.  The standby does
 * replay the change log, so poll_version() looks at it instead: the counter is a fingerprint of karidns_changes, the number of rows
 * and the highest seq (one index-only count per poll interval, over at most the 1,000,000 rows the log keeps).  A row that a
 * transaction adds when it commits late changes the number of rows even when its seq is below the highest one; pruning changes the
 * highest seq.  The query also notices a connection that died.  A database without the change log has nothing to look at: the
 * counter stays 0, as a primary without the triggers never notifies either. */
static int pg_poll_log(db_conn_t *c, uint64_t *version) {
    if (!c->has_changes) {
        c->nver = 0;
        *version = 0;
        return 0;
    }
    PGresult *r = NULL;
    int ret = exec_rows(c, "SELECT count(*)::text, coalesce(max(seq), 0)::text FROM karidns_changes", 0, NULL, &r, "poll the change log");
    if (ret != 0) return ret;
    bool bad = false;
    uint64_t n = cell_u64(c, r, 0, 0, &bad), mx = cell_u64(c, r, 0, 1, &bad);
    PQclear(r);
    if (bad) return DB_ERR_DATA;
    c->nver = mx * 2654435761u + n;
    *version = c->nver;
    return 0;
}

/* The change detector of the auto reload loop (dns_db_driver.h poll_version): LISTEN is started by the first call, so
 * the baseline is taken after it; the counter changes when a notification arrived.  A ping now and then notices a
 * connection that died silently (the server went away, a firewall dropped it).  When LISTEN is refused for good (a standby),
 * the counter is the fingerprint of the change log instead (pg_poll_log). */
static int pg_poll_version(db_conn_t *c, uint64_t *version, bool *replaced) {
    *replaced = false;
    int ret = ensure_listen(c);
    if (ret != 0) return c->listen_failed ? pg_poll_log(c, version) : ret;
    ret = pg_drain_notifications(c, NULL);
    if (ret != 0) return ret;
    time_t now = time(NULL);
    if (now - c->last_ping >= PG_PING_SECONDS || now < c->last_ping) {
        c->last_ping = now;
        PGresult *r = NULL;
        ret = exec_rows(c, "SELECT 1", 0, NULL, &r, "ping");
        if (ret != 0) return ret;
        PQclear(r);
        ret = pg_drain_notifications(c, NULL);
        if (ret != 0) return ret;
    }
    *version = c->nver;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* reload requests and the status row (B11)                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

#define REQ_CHUNK 500                       /* requests per query (the table keeps 1000, but nothing here depends on a trigger) */
#define REQ_STR2(x) #x
#define REQ_STR(x) REQ_STR2(x)

static int pg_watch_requests(db_conn_t *c) {
    if (c->listening && !c->chan_reload) {
        set_err(c, "watch_requests: the connection already listens to karidns_changes");
        return -1;
    }
    c->chan_reload = true;
    return ensure_listen(c);
}

/* when a request was made, in microseconds: with its generation the mark of the request (a restored database gives the generations after the backup out again) */
#define REQ_AT_SQL "(extract(epoch FROM requested_at) * 1000000)::bigint::text"

static int pg_requests_max(db_conn_t *c, uint64_t *generation, char at[DB_REQ_AT]) {
    if (!c->has_reload_requests) {
        set_err(c, "karidns_reload_requests does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    if (c->in_snapshot) {
        set_err(c, "requests_max: a snapshot is open");
        return -1;
    }
    PGresult *r = NULL;
    int ret = exec_rows(c, "SELECT generation, " REQ_AT_SQL " FROM karidns_reload_requests ORDER BY generation DESC LIMIT 1", 0, NULL, &r, "requests_max");
    if (ret != 0) return ret;
    at[0] = '\0';
    *generation = 0;
    if (PQntuples(r) == 0) {
        PQclear(r);
        return 0;
    }
    bool bad = false;
    const int64_t g = cell_i64(c, r, 0, 0, &bad);
    *generation = g < 0 ? 0 : (uint64_t)g;              /* (a negative one: 0, as the zone generation, review D-5; strtoull() made it a huge one) */
    snprintf(at, DB_REQ_AT, "%s", PQgetisnull(r, 0, 1) ? "" : PQgetvalue(r, 0, 1));
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int pg_reload_requests(db_conn_t *c, uint64_t after, const char *after_at, db_reload_cb cb, void *ud, uint64_t *max_gen, char max_at[DB_REQ_AT], bool *gap, bool *other) {
    if (!c->has_reload_requests) {
        set_err(c, "karidns_reload_requests does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    if (c->in_snapshot) {
        set_err(c, "reload_requests: a snapshot is open");
        return -1;
    }
    const bool look = after > 0 && after_at && *after_at;      /* (the request `after` is read as well: is it the one that was applied?) */
    uint64_t cur = after;
    char at[DB_REQ_AT];
    snprintf(at, sizeof(at), "%s", after_at ? after_at : "");
    bool first = true, g = false, seen = !look;
    *other = false;
    int ret = 0;
    while (ret == 0) {
        char p[32];
        snprintf(p, sizeof(p), "%llu", (unsigned long long)(seen ? cur : after - 1));
        const char *pv[1] = { p };
        PGresult *r = NULL;
        ret = exec_rows(c, "SELECT generation, zone, force, " REQ_AT_SQL " FROM karidns_reload_requests WHERE generation > $1::bigint ORDER BY generation LIMIT " REQ_STR(REQ_CHUNK),
                        1, pv, &r, "reload_requests");
        if (ret != 0) break;
        int n = PQntuples(r);
        if (!seen && n == 0) *other = true;               /* (no request as late as the one that was applied) */
        for (int i = 0; i < n && ret == 0; i++) {
            bool bad = false;
            db_reload_row_t row;
            row.generation = (uint64_t)cell_i64(c, r, i, 0, &bad);
            const char *const rat = PQgetisnull(r, i, 3) ? "" : PQgetvalue(r, i, 3);
            if (!seen) {
                seen = true;
                if (!bad && row.generation == after) {
                    if (strcmp(rat, at) == 0) continue;
                    *other = true;
                    break;
                }
                /* it is not there: pruned, with all before it, or never made here */
                PGresult *o = NULL;
                const char *av[1] = { p };
                ret = exec_rows(c, "SELECT EXISTS (SELECT 1 FROM karidns_reload_requests WHERE generation <= $1::bigint)", 1, av, &o, "reload_requests");
                if (ret != 0) break;
                *other = cell_true(o, 0, 0);
                PQclear(o);
                if (*other) break;
            }
            row.zone = cell_text(c, r, i, 1, "karidns_reload_requests", (int64_t)row.generation, "zone", &bad);
            row.force = cell_true(r, i, 2);
            if (bad) {
                ret = -1;
                break;
            }
            if (first) {
                g = row.generation != after + 1;      /* pruned or rolled back requests lie between */
                first = false;
            }
            if (row.generation <= cur) continue;      /* cannot happen (ORDER BY, > cur); never go backwards */
            cur = row.generation;
            snprintf(at, sizeof(at), "%s", rat);
            if (cb(ud, &row) != 0) ret = DB_STOPPED;
        }
        PQclear(r);
        if (*other || n < REQ_CHUNK) break;
    }
    if (max_gen) *max_gen = cur;
    if (max_at) snprintf(max_at, DB_REQ_AT, "%s", at);
    if (gap) *gap = g;
    return ret;
}

static int pg_report_status(db_conn_t *c, const db_status_t *st) {
    if (!c->has_server_status) {
        set_err(c, "karidns_server_status does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    if (c->in_snapshot) {
        set_err(c, "report_status: a snapshot is open");     /* the write must not share the read snapshot */
        return -1;
    }
    if (!st || !st->server_id || !*st->server_id || strlen(st->server_id) > 64) {
        set_err(c, "report_status: the server id must be 1 to 64 bytes");
        return -1;
    }
    char gen[32];
    snprintf(gen, sizeof(gen), "%llu", (unsigned long long)st->generation);
    const char *pv[5] = { st->server_id, gen, st->ok ? "t" : "f", st->failed_zones ? st->failed_zones : "", st->requested_at };
    int rc = exec_cmd(c, "BEGIN READ WRITE", "report status");     /* the session is read only by default: this one writes */
    if (rc != 0) return rc;
    PGresult *r = PQexecParams(c->pg,
                               "INSERT INTO karidns_server_status (server_id, generation, applied_at, ok, failed_zones) "
                               "SELECT $1, $2::bigint, now(), $3::boolean, $4 WHERE $5::text IS NULL "
                               "OR EXISTS (SELECT 1 FROM karidns_reload_requests WHERE generation = $2::bigint AND " REQ_AT_SQL " = $5::text) "
                               "OR (SELECT min(generation) FROM karidns_reload_requests) > $2::bigint "      /* (pruned) */
                               "ON CONFLICT (server_id) DO UPDATE SET generation = EXCLUDED.generation, applied_at = EXCLUDED.applied_at, "
                               "ok = EXCLUDED.ok, failed_zones = EXCLUDED.failed_zones",
                               5, NULL, pv, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != PGRES_COMMAND_OK) {
        rc = pq_fail(c, r, "report status");
        PQclear(r);
        PQclear(PQexec(c->pg, "ROLLBACK"));                     /* ends the aborted transaction (harmless when the connection is gone) */
        return rc;
    }
    const bool none = strcmp(PQcmdTuples(r), "0") == 0;
    PQclear(r);
    if (none) {
        PQclear(PQexec(c->pg, "ROLLBACK"));
        set_err(c, "report status: the database does not have the reload request %s (restored from a backup?)", gen);
        return DB_ERR_HISTORY;
    }
    return exec_cmd(c, "COMMIT", "report status");
}

/* ------------------------------------------------------------------------------------------------------------- */
/* M2: write access for the ZoneImporter (dns_db_driver.h).  Only open_write() connections get here.                 */
/* ------------------------------------------------------------------------------------------------------------- */

/* The statements of the write functions.  Every one is prepared once per session (PQprepare) and run with PQexecPrepared: the values are
 * parameters, never part of the SQL text.  A prepared statement outlives a rolled back transaction. */
enum {
    W_LOCK, W_CREATE, W_DEL_ALL_TAGS, W_DEL_ALL_TD, W_DEL_ALL_REC, W_DEL_IDS_TAGS, W_DEL_IDS_TD, W_DEL_IDS_REC, W_INS_REC, W_INS_TAGS,
    W_INS_TD, W_DEL_TAGDEFS, W_INS_TAGDEF, W_DEL_META, W_INS_META, W_SET_VIEW, W_REQ, W_HAS_KEYS, W_UPD_REC, W_UPD_ORD, W_INS_DNSSEC,
    W_ACTOR, W_ZGEN, W_BUMP_API, W_SET_SOA, W_INS_VER, W_INS_VERR, W_SLOCK, W_SUNLOCK, W_N
};
static const struct { const char *sql; int np; } W_STMT[W_N] = {
    [W_LOCK] = { "SELECT pg_advisory_xact_lock(hashtextextended('karidns-zone:' || $1::text, 0))", 1 },
    [W_CREATE] = { "INSERT INTO domains (name, type) VALUES ($1, $2) RETURNING id", 2 },
    [W_DEL_ALL_TAGS] = { "DELETE FROM karidns_record_tags WHERE record_id IN (SELECT id FROM records WHERE domain_id = $1::bigint)", 1 },
    [W_DEL_ALL_TD] = { "DELETE FROM karidns_record_tinydns WHERE record_id IN (SELECT id FROM records WHERE domain_id = $1::bigint)", 1 },
    [W_DEL_ALL_REC] = { "DELETE FROM records WHERE domain_id = $1::bigint", 1 },
    [W_DEL_IDS_TAGS] = { "DELETE FROM karidns_record_tags WHERE record_id = ANY ($1::bigint[]) AND record_id IN (SELECT id FROM records WHERE domain_id = $2::bigint)", 2 },
    [W_DEL_IDS_TD] = { "DELETE FROM karidns_record_tinydns WHERE record_id = ANY ($1::bigint[]) AND record_id IN (SELECT id FROM records WHERE domain_id = $2::bigint)", 2 },
    [W_DEL_IDS_REC] = { "DELETE FROM records WHERE id = ANY ($1::bigint[]) AND domain_id = $2::bigint", 2 },
    [W_INS_REC] = { "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth, ordername) "
                    "VALUES ($1::bigint, $2, $3, $4, $5::bigint, $6::bigint, $7::boolean, $8::boolean, $9) RETURNING id", 9 },
    [W_INS_TAGS] = { "INSERT INTO karidns_record_tags (record_id, location_tag, ecs_tag) VALUES ($1::bigint, $2, $3)", 3 },
    [W_INS_TD] = { "INSERT INTO karidns_record_tinydns (record_id, ttd, loc, countdown) VALUES ($1::bigint, $2::bigint, $3, $4::boolean)", 4 },
    [W_DEL_TAGDEFS] = { "DELETE FROM karidns_zone_tagdefs WHERE domain_id = $1::bigint AND ($2::text IS NULL OR kind = $2::text) "
                        "AND ($3::text IS NULL OR lower(tag) = lower($3::text))", 3 },
    [W_INS_TAGDEF] = { "INSERT INTO karidns_zone_tagdefs (domain_id, kind, tag, cidr) VALUES ($1::bigint, $2, $3, $4)", 4 },
    [W_DEL_META] = { "DELETE FROM domainmetadata WHERE domain_id = $1::bigint AND upper(kind) = upper($2::text)", 2 },
    [W_INS_META] = { "INSERT INTO domainmetadata (domain_id, kind, content) VALUES ($1::bigint, $2, $3)", 3 },
    [W_SET_VIEW] = { "INSERT INTO karidns_domain_views (domain_id, view_name) VALUES ($1::bigint, $2) ON CONFLICT DO NOTHING", 2 },
    [W_REQ] = { "INSERT INTO karidns_reload_requests (zone, force) VALUES ($1, $2::boolean)", 2 },
    [W_HAS_KEYS] = { "SELECT EXISTS (SELECT 1 FROM cryptokeys WHERE domain_id = $1::bigint)", 1 },
    [W_UPD_REC] = { "UPDATE records SET content = coalesce($3::text, content), ordername = $4::text, auth = $5::boolean WHERE id = $1::bigint AND domain_id = $2::bigint", 5 },
    [W_UPD_ORD] = { "UPDATE records r SET ordername = u.o, auth = u.a FROM unnest($1::bigint[], $2::text[], $3::boolean[]) AS u(id, o, a) "
                    "WHERE r.id = u.id AND r.domain_id = $4::bigint", 4 },
    [W_INS_DNSSEC] = { "INSERT INTO records (domain_id, name, type, content, ttl, prio, disabled, auth, ordername) "
                       "SELECT $1::bigint, u.n, u.t, u.c, u.ttl, u.prio, false, u.a, u.o "
                       "FROM unnest($2::text[], $3::text[], $4::text[], $5::bigint[], $6::bigint[], $7::boolean[], $8::text[]) AS u(n, t, c, ttl, prio, a, o)", 8 },
    /* items D and E */
    [W_ACTOR] = { "SELECT set_config('karidns.principal', $1, true), set_config('karidns.change_set', $2, true)", 2 },
    [W_ZGEN] = { "SELECT coalesce((SELECT generation FROM karidns_zone_state WHERE domain_id = $1::bigint), 0)", 1 },
    [W_BUMP_API] = { "SELECT karidns_auth.bump_serial(current_schema()::text, $1::integer)", 1 },
    [W_SET_SOA] = { "UPDATE records SET content = $3::text WHERE id = $1::bigint AND domain_id = $2::bigint", 3 },
    [W_INS_VER] = { "INSERT INTO karidns_zone_versions (domain_id, version, kind, change_set, principal_id, principal_name, db_role, comment, serial_before, serial_after, "
                    "generation_before, generation_after, rollback_of, delta_complete) "
                    "SELECT $1::integer, coalesce(max(version), 0) + 1, $2, $3, $4::bigint, $5, coalesce($6::text, session_user::text), $7, $8::bigint, $9::bigint, $10::bigint, $11::bigint, "
                    "$12::integer, $13::boolean FROM karidns_zone_versions WHERE domain_id = $1::integer RETURNING id, version", 13 },
    [W_INS_VERR] = { "INSERT INTO karidns_zone_version_rrsets (version_id, owner, type, before, after) VALUES ($1::bigint, $2, $3, $4, $5)", 5 },
    /* the same lock at session level, taken before a REPEATABLE READ transaction begins (pg_w_begin()) */
    [W_SLOCK] = { "SELECT pg_advisory_lock(hashtextextended('karidns-zone:' || $1::text, 0))", 1 },
    [W_SUNLOCK] = { "SELECT pg_advisory_unlock(hashtextextended('karidns-zone:' || $1::text, 0))", 1 },
};

/* run statement `idx` with the parameters pv (text, NULL = SQL NULL); the result (when out is set) is for the caller to clear */
static int wq(db_conn_t *c, int idx, const char *const *pv, PGresult **out, ExecStatusType want, const char *what) {
    char name[16];
    snprintf(name, sizeof(name), "kzw%d", idx);
    if (!(c->w_prepared & (1u << idx))) {
        PGresult *p = PQprepare(c->pg, name, W_STMT[idx].sql, W_STMT[idx].np, NULL);
        if (!p || PQresultStatus(p) != PGRES_COMMAND_OK) {
            int ret = pq_fail(c, p, what);
            PQclear(p);
            return ret;
        }
        PQclear(p);
        c->w_prepared |= 1u << idx;
    }
    PGresult *r = PQexecPrepared(c->pg, name, W_STMT[idx].np, pv, NULL, NULL, 0);
    if (!r || PQresultStatus(r) != want) {
        int ret = pq_fail(c, r, what);
        PQclear(r);
        return ret;
    }
    if (out) *out = r;
    else PQclear(r);
    return 0;
}

static int wcheck(db_conn_t *c, const char *fn) {
    if (!c->writable) {
        set_err(c, "%s: the connection is read only (open_write() makes a writable one)", fn);
        return -1;
    }
    if (!c->in_wtxn) {
        set_err(c, "%s: no write transaction is open (w_begin)", fn);
        return -1;
    }
    return 0;
}

static void i64_text(char *buf, size_t cap, int64_t v) { snprintf(buf, cap, "%lld", (long long)v); }

/* the session-level zone lock of a REPEATABLE READ write transaction goes when the transaction has ended (committed, rolled back or failed):
 * that one lock (the zone's name is kept in w_lock_zone), so that a session lock the caller may hold for itself stays.  The unlock runs
 * outside a transaction; a session that is gone has released it */
static void pg_w_end_lock(db_conn_t *c) {
    if (!c->w_session_lock) return;
    c->w_session_lock = false;
    const char *pv[1] = { c->w_lock_zone };
    /* (not through wq(): a failure here must not replace the message of the COMMIT / ROLLBACK / BEGIN that came before) */
    PQclear(PQexecParams(c->pg, W_STMT[W_SUNLOCK].sql, 1, NULL, pv, NULL, NULL, 0));
}

static int pg_w_begin(db_conn_t *c, const char *zone) {
    if (!c->writable) {
        set_err(c, "w_begin: the connection is read only (open_write() makes a writable one)");
        return -1;
    }
    if (c->in_snapshot || c->in_wtxn) {
        set_err(c, "w_begin: a transaction is already open");
        return -1;
    }
    /* the lock against a concurrent importer of the same zone (also one that creates it): an advisory lock on the name, which waits
     * lock_timeout (open_write).  READ COMMITTED: a transaction-level one, the first statement of the transaction; each later statement sees
     * what the importer before it committed.  REPEATABLE READ (the signer, karidns-zone apply): the snapshot is taken by the first statement
     * of the transaction, so a lock taken inside it would be waited for with a snapshot from before the other importer's COMMIT (0.7 review:
     * a second signer then failed with 40001 on the SOA, an apply could work on rows it did not see).  The lock is taken at session level
     * before BEGIN and released after COMMIT / ROLLBACK (pg_w_end_lock()) */
    const char *pv[1] = { zone };
    int rc;
    if (c->repeatable) {
        if (strlen(zone) >= sizeof(c->w_lock_zone)) {
            set_err(c, "w_begin: the zone name is too long");
            return -1;
        }
        if ((rc = wq(c, W_SLOCK, pv, NULL, PGRES_TUPLES_OK, "w_begin (zone lock)")) != 0) return rc;
        snprintf(c->w_lock_zone, sizeof(c->w_lock_zone), "%s", zone);
        c->w_session_lock = true;
        rc = exec_cmd(c, "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE", "w_begin");
    } else {
        if ((rc = exec_cmd(c, "BEGIN READ WRITE", "w_begin")) != 0) return rc;
        rc = wq(c, W_LOCK, pv, NULL, PGRES_TUPLES_OK, "w_begin (zone lock)");
    }
    /* karidns-zone --audit summary: the audit triggers (db/karidns_ext.pgsql.sql, karidns_auth.enable_audit) log one row per statement and
     * table for this transaction; SET LOCAL ends with it */
    if (rc == 0 && c->audit_summary) rc = exec_cmd(c, "SET LOCAL karidns.audit = 'summary'", "w_begin (audit)");
    /* items D and E: for whom the transaction is: the audit triggers log it, the row level security of the API role reads it */
    if (rc == 0 && c->have_actor) {
        const char *pa[2] = { c->actor_pid, c->actor_cs };
        rc = wq(c, W_ACTOR, pa, NULL, PGRES_TUPLES_OK, "w_begin (actor)");
    }
    if (rc != 0) {
        PQclear(PQexec(c->pg, "ROLLBACK"));            /* a failed w_begin leaves no transaction open (nor the session lock) */
        pg_w_end_lock(c);
        return rc;
    }
    c->in_wtxn = c->in_snapshot = true;
    return 0;
}

/* karidns-zone --audit (dns_db_driver.h): a flag the next w_begin() acts on */
static int pg_w_set_audit(db_conn_t *c, bool summary, const char *actor) {
    (void)actor;                                    /* the database role is the PostgreSQL session's own */
    if (!c->writable || c->in_wtxn) {
        set_err(c, "w_set_audit: needs a writable connection outside a transaction");
        return -1;
    }
    c->audit_summary = summary;
    return 0;
}

static int pg_w_commit(db_conn_t *c) {
    int ret = wcheck(c, "w_commit");
    if (ret != 0) return ret;
    c->in_wtxn = c->in_snapshot = false;
    ret = exec_cmd(c, "COMMIT", "w_commit");
    pg_w_end_lock(c);
    return ret;
}

static int pg_w_rollback(db_conn_t *c) {
    if (!c->in_wtxn) return 0;
    c->in_wtxn = c->in_snapshot = false;
    const int ret = exec_cmd(c, "ROLLBACK", "w_rollback");
    pg_w_end_lock(c);
    return ret;
}

static int pg_w_create_zone(db_conn_t *c, const char *name, const char *type, int64_t *id) {
    int ret = wcheck(c, "w_create_zone");
    if (ret != 0) return ret;
    const char *pv[2] = { name, type ? type : "NATIVE" };
    PGresult *r = NULL;
    if ((ret = wq(c, W_CREATE, pv, &r, PGRES_TUPLES_OK, "w_create_zone")) != 0) return ret;
    bool bad = false;
    *id = cell_i64(c, r, 0, 0, &bad);
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

#define W_DEL_CHUNK 1000
#define W_DEL_DNSSEC_CHUNK 200000        /* ids of a DNSSEC delete: 4 MB of text, a statement for a hundred thousand signatures */

static int pg_w_delete_records(db_conn_t *c, int64_t domain_id, const int64_t *ids, size_t n) {
    int ret = wcheck(c, "w_delete_records");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    if (!ids) {
        const char *pv[1] = { did };
        /* the extension rows first: their delete triggers find the zone through the record */
        if (c->has_ext && (ret = wq(c, W_DEL_ALL_TAGS, pv, NULL, PGRES_COMMAND_OK, "w_delete_records")) != 0) return ret;
        if (c->has_ext && (ret = wq(c, W_DEL_ALL_TD, pv, NULL, PGRES_COMMAND_OK, "w_delete_records")) != 0) return ret;
        return wq(c, W_DEL_ALL_REC, pv, NULL, PGRES_COMMAND_OK, "w_delete_records");
    }
    char *arr = malloc(W_DEL_CHUNK * 21 + 4);
    if (!arr) {
        set_err(c, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < n && ret == 0; i += W_DEL_CHUNK) {
        size_t k = n - i < W_DEL_CHUNK ? n - i : W_DEL_CHUNK, o = 0;
        arr[o++] = '{';
        for (size_t j = 0; j < k; j++) o += (size_t)snprintf(arr + o, 24, "%s%lld", j ? "," : "", (long long)ids[i + j]);
        arr[o++] = '}';
        arr[o] = '\0';
        const char *pv[2] = { arr, did };
        if (c->has_ext && (ret = wq(c, W_DEL_IDS_TAGS, pv, NULL, PGRES_COMMAND_OK, "w_delete_records")) == 0)
            ret = wq(c, W_DEL_IDS_TD, pv, NULL, PGRES_COMMAND_OK, "w_delete_records");
        if (ret == 0) ret = wq(c, W_DEL_IDS_REC, pv, NULL, PGRES_COMMAND_OK, "w_delete_records");
    }
    free(arr);
    return ret;
}

static int pg_w_insert_record(db_conn_t *c, int64_t domain_id, const db_record_row_t *row, bool auth, int64_t *id) {
    int ret = wcheck(c, "w_insert_record");
    if (ret != 0) return ret;
    char did[32], ttl[32], prio[32];
    i64_text(did, sizeof(did), domain_id);
    i64_text(ttl, sizeof(ttl), row->ttl);
    i64_text(prio, sizeof(prio), row->prio);
    const char *pv[9] = { did, row->name, row->type, row->content, row->ttl_null ? NULL : ttl, row->prio_null ? NULL : prio,
                          row->disabled ? "t" : "f", auth ? "t" : "f", row->ordername };
    PGresult *r = NULL;
    if ((ret = wq(c, W_INS_REC, pv, &r, PGRES_TUPLES_OK, "w_insert_record")) != 0) return ret;
    bool bad = false;
    *id = cell_i64(c, r, 0, 0, &bad);
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int ext_missing(db_conn_t *c) {
    set_err(c, "the karidns_record_tags / karidns_record_tinydns / karidns_zone_tagdefs tables do not exist in this database");
    return DB_ERR_UNAVAILABLE;
}

static int pg_w_insert_tags(db_conn_t *c, int64_t record_id, const char *loc, const char *ecs) {
    int ret = wcheck(c, "w_insert_tags");
    if (ret != 0) return ret;
    if (!c->has_ext) return ext_missing(c);
    char rid[32];
    i64_text(rid, sizeof(rid), record_id);
    const char *pv[3] = { rid, loc, ecs };
    return wq(c, W_INS_TAGS, pv, NULL, PGRES_COMMAND_OK, "w_insert_tags");
}

static int pg_w_insert_tinydns(db_conn_t *c, int64_t record_id, int64_t ttd, const char *loc, bool countdown) {
    int ret = wcheck(c, "w_insert_tinydns");
    if (ret != 0) return ret;
    if (!c->has_ext) return ext_missing(c);
    char rid[32], td[32];
    i64_text(rid, sizeof(rid), record_id);
    i64_text(td, sizeof(td), ttd);
    const char *pv[4] = { rid, td, loc, countdown ? "t" : "f" };
    return wq(c, W_INS_TD, pv, NULL, PGRES_COMMAND_OK, "w_insert_tinydns");
}

static int pg_w_delete_tagdefs(db_conn_t *c, int64_t domain_id, const char *kind, const char *tag) {
    int ret = wcheck(c, "w_delete_tagdefs");
    if (ret != 0) return ret;
    if (!c->has_ext) return ext_missing(c);
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[3] = { did, kind, tag };
    return wq(c, W_DEL_TAGDEFS, pv, NULL, PGRES_COMMAND_OK, "w_delete_tagdefs");
}

static int pg_w_insert_tagdef(db_conn_t *c, int64_t domain_id, const char *kind, const char *tag, const char *cidr) {
    int ret = wcheck(c, "w_insert_tagdef");
    if (ret != 0) return ret;
    if (!c->has_ext) return ext_missing(c);
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[4] = { did, kind, tag, cidr };
    return wq(c, W_INS_TAGDEF, pv, NULL, PGRES_COMMAND_OK, "w_insert_tagdef");
}

static int pg_w_delete_meta(db_conn_t *c, int64_t domain_id, const char *kind) {
    int ret = wcheck(c, "w_delete_meta");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[2] = { did, kind };
    return wq(c, W_DEL_META, pv, NULL, PGRES_COMMAND_OK, "w_delete_meta");
}

static int pg_w_insert_meta(db_conn_t *c, int64_t domain_id, const char *kind, const char *content) {
    int ret = wcheck(c, "w_insert_meta");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[3] = { did, kind, content };
    return wq(c, W_INS_META, pv, NULL, PGRES_COMMAND_OK, "w_insert_meta");
}

static int pg_w_set_view(db_conn_t *c, int64_t domain_id, const char *view_name) {
    int ret = wcheck(c, "w_set_view");
    if (ret != 0) return ret;
    if (!c->has_domain_views) {
        set_err(c, "karidns_domain_views does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[2] = { did, view_name };
    return wq(c, W_SET_VIEW, pv, NULL, PGRES_COMMAND_OK, "w_set_view");
}

static int pg_w_request_reload(db_conn_t *c, const char *zone, bool force) {
    int ret = wcheck(c, "w_request_reload");
    if (ret != 0) return ret;
    if (!c->has_reload_requests) {
        set_err(c, "karidns_reload_requests does not exist in this database");
        return DB_ERR_UNAVAILABLE;
    }
    const char *pv[2] = { zone, force ? "t" : "f" };
    return wq(c, W_REQ, pv, NULL, PGRES_COMMAND_OK, "w_request_reload");
}

static int pg_w_zone_has_keys(db_conn_t *c, int64_t domain_id, bool *has) {
    int ret = wcheck(c, "w_zone_has_keys");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[1] = { did };
    PGresult *r = NULL;
    if ((ret = wq(c, W_HAS_KEYS, pv, &r, PGRES_TUPLES_OK, "w_zone_has_keys")) != 0) return ret;
    *has = cell_true(r, 0, 0);
    PQclear(r);
    return 0;
}

/* ---- item C, the signer (dns_db_driver.h): the authoritative flags, one record's ordername / auth / content, the id of the write ---- */
typedef struct { db_auth_cb cb; void *ud; } au_t;

static int au_row(db_conn_t *c, PGresult *r, int i, void *ud) {
    au_t *a = ud;
    bool bad = false;
    const int64_t id = cell_i64(c, r, i, 0, &bad);
    if (bad) return DB_ERR_DATA;
    return a->cb(a->ud, id, PQgetisnull(r, i, 1) || cell_true(r, i, 1)) != 0 ? DB_STOPPED : 0;
}

static int pg_w_scan_auth(db_conn_t *c, int64_t domain_id, db_auth_cb cb, void *ud) {
    int ret = wcheck(c, "w_scan_auth");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[1] = { did };
    au_t a = { cb, ud };
    return pg_scan(c, "w_scan_auth", "SELECT id, auth FROM records WHERE domain_id = $1::bigint ORDER BY id", 1, pv, au_row, &a);
}

static int pg_w_update_record(db_conn_t *c, int64_t domain_id, int64_t id, const char *content, const char *ordername, bool auth) {
    int ret = wcheck(c, "w_update_record");
    if (ret != 0) return ret;
    char rid[32], did[32];
    i64_text(rid, sizeof(rid), id);
    i64_text(did, sizeof(did), domain_id);
    const char *pv[5] = { rid, did, content, ordername, auth ? "t" : "f" };
    PGresult *r = NULL;
    if ((ret = wq(c, W_UPD_REC, pv, &r, PGRES_COMMAND_OK, "w_update_record")) != 0) return ret;
    bool one = strcmp(PQcmdTuples(r), "1") == 0;
    PQclear(r);
    if (!one) {
        set_err(c, "w_update_record: record %lld is not in zone %lld, was deleted meanwhile, or the role may not change it", (long long)id, (long long)domain_id);
        return DB_ERR_CONFLICT;
    }
    return 0;
}

/* ---- text in a PostgreSQL array literal: {"a","b",NULL} ---- */
typedef struct { char *p; size_t n, cap; bool oom; } abuf_t;

static void ab_put(abuf_t *b, const char *s, size_t len) {
    if (b->oom) return;
    if (b->n + len + 1 > b->cap) {
        size_t nc = (b->cap ? b->cap : 4096) * 2;
        while (nc < b->n + len + 1) nc *= 2;
        char *np = realloc(b->p, nc);
        if (!np) {
            b->oom = true;
            return;
        }
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->n, s, len);
    b->n += len;
    b->p[b->n] = '\0';
}

/* one element (NULL = NULL); a comma first when it is not the first */
static void ab_elem(abuf_t *b, bool first, const char *s) {
    if (!first) ab_put(b, ",", 1);
    if (!s) {
        ab_put(b, "NULL", 4);
        return;
    }
    ab_put(b, "\"", 1);
    for (const char *q = s; *q;) {
        size_t run = strcspn(q, "\"\\");
        ab_put(b, q, run);
        q += run;
        if (*q) {
            ab_put(b, "\\", 1);
            ab_put(b, q, 1);
            q++;
        }
    }
    ab_put(b, "\"", 1);
}

static void ab_begin(abuf_t *b) {
    b->n = 0;
    ab_put(b, "{", 1);
}
static void ab_end(abuf_t *b) { ab_put(b, "}", 1); }

#define W_ROWS_CHUNK 20000              /* rows of text per statement (the statement is as big as the text) */

static int pg_w_update_orders(db_conn_t *c, int64_t domain_id, const db_order_t *v, size_t n) {
    int ret = wcheck(c, "w_update_orders");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    abuf_t ids = {0}, ons = {0}, aus = {0};
    for (size_t i = 0; i < n && ret == 0; i += W_ROWS_CHUNK) {
        size_t k = n - i < W_ROWS_CHUNK ? n - i : W_ROWS_CHUNK;
        ab_begin(&ids);
        ab_begin(&ons);
        ab_begin(&aus);
        for (size_t j = 0; j < k; j++) {
            char idt[32];
            i64_text(idt, sizeof(idt), v[i + j].id);
            ab_elem(&ids, j == 0, idt);
            ab_elem(&ons, j == 0, v[i + j].ordername);
            ab_elem(&aus, j == 0, v[i + j].auth ? "t" : "f");
        }
        ab_end(&ids);
        ab_end(&ons);
        ab_end(&aus);
        if (ids.oom || ons.oom || aus.oom) {
            set_err(c, "out of memory");
            ret = -1;
            break;
        }
        const char *pv[4] = { ids.p, ons.p, aus.p, did };
        PGresult *r = NULL;
        if ((ret = wq(c, W_UPD_ORD, pv, &r, PGRES_COMMAND_OK, "w_update_orders")) != 0) break;
        bool all = strtoull(PQcmdTuples(r), NULL, 10) == k;
        PQclear(r);
        if (!all) {
            set_err(c, "w_update_orders: a record of zone %lld is gone, or the role may not change it", (long long)domain_id);
            ret = DB_ERR_CONFLICT;
        }
    }
    free(ids.p);
    free(ons.p);
    free(aus.p);
    return ret;
}

static int pg_w_insert_dnssec(db_conn_t *c, int64_t domain_id, const db_ins_t *v, size_t n) {
    int ret = wcheck(c, "w_insert_dnssec");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    abuf_t nm = {0}, ty = {0}, ct = {0}, tt = {0}, pr = {0}, au = {0}, on = {0};
    for (size_t i = 0; i < n && ret == 0; i += W_ROWS_CHUNK) {
        size_t k = n - i < W_ROWS_CHUNK ? n - i : W_ROWS_CHUNK;
        ab_begin(&nm);
        ab_begin(&ty);
        ab_begin(&ct);
        ab_begin(&tt);
        ab_begin(&pr);
        ab_begin(&au);
        ab_begin(&on);
        for (size_t j = 0; j < k; j++) {
            const db_record_row_t *r = v[i + j].row;
            char t[32], p[32];
            i64_text(t, sizeof(t), r->ttl);
            i64_text(p, sizeof(p), r->prio);
            ab_elem(&nm, j == 0, r->name);
            ab_elem(&ty, j == 0, r->type);
            ab_elem(&ct, j == 0, r->content);
            ab_elem(&tt, j == 0, r->ttl_null ? NULL : t);
            ab_elem(&pr, j == 0, r->prio_null ? NULL : p);
            ab_elem(&au, j == 0, v[i + j].auth ? "t" : "f");
            ab_elem(&on, j == 0, r->ordername);
        }
        ab_end(&nm);
        ab_end(&ty);
        ab_end(&ct);
        ab_end(&tt);
        ab_end(&pr);
        ab_end(&au);
        ab_end(&on);
        if (nm.oom || ty.oom || ct.oom || tt.oom || pr.oom || au.oom || on.oom) {
            set_err(c, "out of memory");
            ret = -1;
            break;
        }
        const char *pv[8] = { did, nm.p, ty.p, ct.p, tt.p, pr.p, au.p, on.p };
        PGresult *r = NULL;
        if ((ret = wq(c, W_INS_DNSSEC, pv, &r, PGRES_COMMAND_OK, "w_insert_dnssec")) != 0) break;
        bool all = strtoull(PQcmdTuples(r), NULL, 10) == k;
        PQclear(r);
        if (!all) {
            set_err(c, "w_insert_dnssec: fewer rows were inserted than given");
            ret = -1;
        }
    }
    free(nm.p);
    free(ty.p);
    free(ct.p);
    free(tt.p);
    free(pr.p);
    free(au.p);
    free(on.p);
    return ret;
}

static int pg_w_set_snapshot(db_conn_t *c, bool on) {
    if (!c->writable || c->in_wtxn) {
        set_err(c, "w_set_snapshot: needs a writable connection outside a transaction");
        return -1;
    }
    c->repeatable = on;
    return 0;
}

static int pg_w_delete_dnssec(db_conn_t *c, int64_t domain_id, const int64_t *ids, size_t n) {
    int ret = wcheck(c, "w_delete_dnssec");
    if (ret != 0) return ret;
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    char *arr = malloc((size_t)W_DEL_DNSSEC_CHUNK * 21 + 4);
    if (!arr) {
        set_err(c, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < n && ret == 0; i += W_DEL_DNSSEC_CHUNK) {
        size_t k = n - i < W_DEL_DNSSEC_CHUNK ? n - i : W_DEL_DNSSEC_CHUNK, o = 0;
        arr[o++] = '{';
        for (size_t j = 0; j < k; j++) o += (size_t)snprintf(arr + o, 24, "%s%lld", j ? "," : "", (long long)ids[i + j]);
        arr[o++] = '}';
        arr[o] = '\0';
        const char *pv[2] = { arr, did };
        ret = wq(c, W_DEL_IDS_REC, pv, NULL, PGRES_COMMAND_OK, "w_delete_dnssec");
    }
    free(arr);
    return ret;
}

static int pg_w_mark(db_conn_t *c, uint64_t *mark) {
    *mark = 0;                                      /* the transaction id is the mark */
    return wcheck(c, "w_mark");
}

static int pg_w_write_id(db_conn_t *c, uint64_t mark, db_write_id_t *id) {
    (void)mark;
    memset(id, 0, sizeof(*id));
    int ret = wcheck(c, "w_write_id");
    if (ret != 0) return ret;
    PGresult *r = NULL;
    if ((ret = exec_rows(c, "SELECT pg_current_xact_id()::text", 0, NULL, &r, "w_write_id")) != 0) return ret;
    snprintf(id->xid, sizeof(id->xid), "%s", PQgetvalue(r, 0, 0));
    PQclear(r);
    return 0;
}

/* ---- items D and E: karidns-zone apply (dns_db_driver.h) ---- */
static int pg_w_set_actor(db_conn_t *c, const db_actor_t *a) {
    if (!c->writable || c->in_wtxn) {
        set_err(c, "w_set_actor: needs a writable connection outside a transaction");
        return -1;
    }
    c->have_actor = false;
    c->actor_pid[0] = c->actor_cs[0] = '\0';
    if (!a) return 0;
    if (a->has_principal) snprintf(c->actor_pid, sizeof(c->actor_pid), "%lld", (long long)a->principal_id);
    if (a->change_set) snprintf(c->actor_cs, sizeof(c->actor_cs), "%s", a->change_set);
    c->have_actor = a->has_principal || a->change_set;          /* the name is looked up by the audit trigger: karidns_auth.principals */
    return 0;
}

static int pg_w_zone_generation(db_conn_t *c, int64_t domain_id, uint64_t *generation) {
    int ret = wcheck(c, "w_zone_generation");
    if (ret != 0) return ret;
    *generation = 0;
    if (!c->has_zone_state) {
        set_err(c, "karidns_zone_state does not exist in this database (apply db/karidns_ext.pgsql.sql)");
        return DB_ERR_UNAVAILABLE;
    }
    char did[32];
    i64_text(did, sizeof(did), domain_id);
    const char *pv[1] = { did };
    PGresult *r = NULL;
    if ((ret = wq(c, W_ZGEN, pv, &r, PGRES_TUPLES_OK, "w_zone_generation")) != 0) return ret;
    bool bad = false;
    const int64_t g = cell_i64(c, r, 0, 0, &bad);
    *generation = g < 0 ? 0 : (uint64_t)g;                  /* (a negative one, which the schema's CHECK forbids, is 0: as SQLite3 and the manifest, review D-5) */
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int pg_w_bump_serial(db_conn_t *c, int64_t domain_id, int64_t soa_id, const char *new_content, bool via_api, uint32_t *serial) {
    int ret = wcheck(c, "w_bump_serial");
    if (ret != 0) return ret;
    char did[32], sid[32];
    i64_text(did, sizeof(did), domain_id);
    i64_text(sid, sizeof(sid), soa_id);
    if (via_api) {
        const char *pv[1] = { did };
        PGresult *r = NULL;
        if ((ret = wq(c, W_BUMP_API, pv, &r, PGRES_TUPLES_OK, "w_bump_serial")) != 0) return ret;
        bool bad = false;
        *serial = (uint32_t)cell_i64(c, r, 0, 0, &bad);
        PQclear(r);
        return bad ? DB_ERR_DATA : 0;
    }
    const char *pv[3] = { sid, did, new_content };
    PGresult *r = NULL;
    if ((ret = wq(c, W_SET_SOA, pv, &r, PGRES_COMMAND_OK, "w_bump_serial")) != 0) return ret;
    bool one = strcmp(PQcmdTuples(r), "1") == 0;
    PQclear(r);
    if (!one) {
        set_err(c, "w_bump_serial: the SOA record %lld is not in zone %lld, or the role may not change it", (long long)soa_id, (long long)domain_id);
        return DB_ERR_CONFLICT;
    }
    return 0;
}

static int pg_w_insert_version(db_conn_t *c, int64_t domain_id, const db_version_t *v, uint32_t *number, int64_t *id) {
    int ret = wcheck(c, "w_insert_version");
    if (ret != 0) return ret;
    if (!c->has_versions) {
        set_err(c, "karidns_zone_versions does not exist in this database (apply db/karidns_ext.pgsql.sql)");
        return DB_ERR_UNAVAILABLE;
    }
    char did[32], pid[32], sb[32], sa[32], gb[32], ga[32], rb[16];
    i64_text(did, sizeof(did), domain_id);
    i64_text(pid, sizeof(pid), v->principal_id);
    i64_text(sb, sizeof(sb), v->serial_before);
    i64_text(sa, sizeof(sa), v->serial_after);
    i64_text(gb, sizeof(gb), (int64_t)v->generation_before);
    i64_text(ga, sizeof(ga), (int64_t)v->generation_after);
    snprintf(rb, sizeof(rb), "%u", (unsigned)v->rollback_of);
    const char *pv[13] = { did, v->kind, v->change_set, v->has_principal ? pid : NULL, v->principal_name, v->db_role, v->comment, v->has_serial_before ? sb : NULL,
                           v->has_serial_after ? sa : NULL, gb, ga, v->rollback_of ? rb : NULL, v->delta_complete ? "t" : "f" };
    PGresult *r = NULL;
    if ((ret = wq(c, W_INS_VER, pv, &r, PGRES_TUPLES_OK, "w_insert_version")) != 0) return ret;
    bool bad = false;
    *id = cell_i64(c, r, 0, 0, &bad);
    *number = (uint32_t)cell_i64(c, r, 0, 1, &bad);
    PQclear(r);
    return bad ? DB_ERR_DATA : 0;
}

static int pg_w_insert_version_rrset(db_conn_t *c, int64_t version_id, const char *owner, const char *type, const char *before, const char *after) {
    int ret = wcheck(c, "w_insert_version_rrset");
    if (ret != 0) return ret;
    char vid[32];
    i64_text(vid, sizeof(vid), version_id);
    const char *pv[5] = { vid, owner, type, before, after };
    return wq(c, W_INS_VERR, pv, NULL, PGRES_COMMAND_OK, "w_insert_version_rrset");
}

/* notice receiver of ANALYZE (SKIP_LOCKED): the WARNING "skipping analyze of ... --- lock not available" has SQLSTATE 55P03 (the text is
 * translated, the code is not) */
static void analyze_notice(void *arg, const PGresult *res) {
    const char *s = PQresultErrorField(res, PG_DIAG_SQLSTATE);
    if (s && strcmp(s, "55P03") == 0) *(bool *)arg = true;
}

/* 0.7: ANALYZE records after a bulk import (dns_db_driver.h).  One query first:
 *  - may the role?  A role that may not analyze the table only gets a WARNING from ANALYZE, so ask: the owner (or a member of the owning
 *    role) may, and on PostgreSQL 17 and later a role with MAINTAIN on the table (has_table_privilege() knows no MAINTAIN before 17 and raises
 *    an error, so the text is chosen here).  `records` is resolved through the search_path (the dataset's schema), as ANALYZE resolves it; a
 *    missing table is "may not".
 *  - is it needed?  Never analyzed (by anyone: last_analyze and last_autoanalyze NULL), or at least autovacuum's default trigger of rows
 *    changed since (autovacuum_analyze_threshold 50 + autovacuum_analyze_scale_factor 0.1 * reltuples): autovacuum would analyze soon anyway,
 *    this closes the window.  A huge table is not analyzed again after every re-sign of one zone.  A backend flushes its counters at most
 *    once a second, so n_mod_since_analyze may not have the caller's last commits yet: on PostgreSQL 15 and later they are flushed first
 *    (pg_stat_force_next_flush() takes effect when that statement ends; without it, counts flushed after the ANALYZE would also be counted
 *    against the new statistics), and the caller's own count is taken when larger (older servers; a failure of the flush is ignored).
 * Then ANALYZE (SKIP_LOCKED) (PostgreSQL 12 and later; the schema needs 13): it does not wait for SHARE UPDATE EXCLUSIVE, so it never queues
 * behind, nor (after deadlock_timeout) cancels, a running autovacuum; a skip is DB_ANALYZE_SKIPPED, seen by its notice. */
static int pg_w_analyze(db_conn_t *c, uint64_t changed, db_analyze_t *res) {
    *res = DB_ANALYZE_DENIED;
    if (!c->writable || c->in_wtxn) {
        set_err(c, "w_analyze: needs a writable connection outside a transaction");
        return -1;
    }
    char nb[24];
    snprintf(nb, sizeof(nb), "%llu", (unsigned long long)changed);
    const char *pv[1] = { nb };
    const char *sql = PQserverVersion(c->pg) >= 170000
        ? "SELECT pg_has_role(k.relowner, 'USAGE') OR has_table_privilege(k.oid, 'MAINTAIN'), "
          "(s.last_analyze IS NULL AND s.last_autoanalyze IS NULL) OR GREATEST(COALESCE(s.n_mod_since_analyze, 0), $1::bigint) >= 50 + 0.1 * GREATEST(k.reltuples, 0) "
          "FROM pg_class k LEFT JOIN pg_stat_all_tables s ON s.relid = k.oid WHERE k.oid = to_regclass('records')"
        : "SELECT pg_has_role(k.relowner, 'USAGE'), "
          "(s.last_analyze IS NULL AND s.last_autoanalyze IS NULL) OR GREATEST(COALESCE(s.n_mod_since_analyze, 0), $1::bigint) >= 50 + 0.1 * GREATEST(k.reltuples, 0) "
          "FROM pg_class k LEFT JOIN pg_stat_all_tables s ON s.relid = k.oid WHERE k.oid = to_regclass('records')";
    PGresult *r = NULL;
    if (PQserverVersion(c->pg) >= 150000) PQclear(PQexec(c->pg, "SELECT pg_stat_force_next_flush()"));
    int ret = exec_rows(c, sql, 1, pv, &r, "w_analyze (statistics)");
    if (ret != 0) return ret;
    bool may = PQntuples(r) == 1 && !PQgetisnull(r, 0, 0) && PQgetvalue(r, 0, 0)[0] == 't';
    bool stale = may && !PQgetisnull(r, 0, 1) && PQgetvalue(r, 0, 1)[0] == 't';
    PQclear(r);
    if (!may) return 0;
    if (!stale) {
        *res = DB_ANALYZE_NOT_NEEDED;
        return 0;
    }
    bool skipped = false;
    PQsetNoticeReceiver(c->pg, analyze_notice, &skipped);
    ret = exec_cmd(c, "ANALYZE (SKIP_LOCKED) records", "w_analyze");
    PQsetNoticeReceiver(c->pg, ignore_notice, NULL);
    if (ret != 0) return ret;
    *res = skipped ? DB_ANALYZE_SKIPPED : DB_ANALYZE_DONE;
    return 0;
}

const db_driver_t db_driver_postgresql = {
    .name = "postgresql",
    .open = pg_open, .close = pg_close, .errmsg = pg_errmsg, .check_schema = pg_check_schema,
    .begin_snapshot = pg_begin_snapshot, .end_snapshot = pg_end_snapshot, .list_zones = pg_list_zones,
    .scan_records = pg_scan_records, .scan_metadata = pg_scan_metadata, .zones_with_keys = pg_zones_with_keys,
    .changes_since = pg_changes_since, .wait_fd = pg_wait_fd, .drain_notifications = pg_drain_notifications,
    .report_status = pg_report_status, .changes_max = pg_changes_max, .changes_cover = pg_changes_cover, .scan_records_range = pg_scan_records_range,
    .scan_domain_views = pg_scan_domain_views, .scan_domain_views_in = pg_scan_domain_views_in, .scan_profiles = pg_scan_profiles, .scan_ext = pg_scan_ext,
    .poll_version = pg_poll_version,
    .changes_unsettled = true,
    .watch_requests = pg_watch_requests, .requests_max = pg_requests_max, .reload_requests = pg_reload_requests,
    .schema_findings = pg_schema_findings,      /* B12 */
    .find_zone = pg_find_zone,                  /* B13 */
    .find_zones_in = pg_find_zones_in,          /* 0.7: the lookup of a name */
    .find_zones_nocase_in = pg_find_zones_nocase_in, .scan_apex_in = pg_scan_apex_in, .manifest_in = pg_manifest_in, .set_bad_rows = pg_set_bad_rows,      /* 0.7: fetch and lookup batches */
    .scan_records_in = pg_scan_records_in, .scan_metadata_in = pg_scan_metadata_in, .scan_ext_in = pg_scan_ext_in, .zones_with_keys_in = pg_zones_with_keys_in,      /* B13b */
    .scan_apex = pg_scan_apex,                  /* D1a step 6 */
    .signer_waiting = pg_signer_waiting,        /* 0.7 signer-wait: the zones that wait for the signer (a start, a pass) */
    .signer_state_in = pg_signer_state_in,
    .signer_zones = pg_signer_zones,
    .scan_catalog_members = pg_scan_catalog_members, .scan_catalogs_in = pg_scan_catalogs_in, .scan_producers = pg_scan_producers,      /* 0.8 A10 */
    .count_domains = pg_count_domains, .manifest_page = pg_manifest_page, .current_cursor = pg_current_cursor, .changes_page = pg_changes_page, .server_epoch = pg_server_epoch,      /* 0.7 store, WP3 */
    /* M2, the ZoneImporter: write access (open_write connections only) */
    .open_write = pg_open_write, .w_begin = pg_w_begin, .w_commit = pg_w_commit, .w_rollback = pg_w_rollback,
    .w_create_zone = pg_w_create_zone, .w_delete_records = pg_w_delete_records, .w_insert_record = pg_w_insert_record,
    .w_insert_tags = pg_w_insert_tags, .w_insert_tinydns = pg_w_insert_tinydns, .w_delete_tagdefs = pg_w_delete_tagdefs,
    .w_insert_tagdef = pg_w_insert_tagdef, .w_delete_meta = pg_w_delete_meta, .w_insert_meta = pg_w_insert_meta,
    .w_set_view = pg_w_set_view, .w_request_reload = pg_w_request_reload, .w_zone_has_keys = pg_w_zone_has_keys,
    .w_set_audit = pg_w_set_audit,              /* schema version 3 */
    /* item C, the signer */
    .w_scan_auth = pg_w_scan_auth, .w_update_record = pg_w_update_record, .w_mark = pg_w_mark, .w_write_id = pg_w_write_id,
    .w_delete_dnssec = pg_w_delete_dnssec, .w_update_orders = pg_w_update_orders, .w_insert_dnssec = pg_w_insert_dnssec,
    .w_set_snapshot = pg_w_set_snapshot,
    /* items D and E */
    .w_set_actor = pg_w_set_actor, .w_zone_generation = pg_w_zone_generation, .w_bump_serial = pg_w_bump_serial,
    .w_insert_version = pg_w_insert_version, .w_insert_version_rrset = pg_w_insert_version_rrset,
    .w_analyze = pg_w_analyze,                  /* 0.7: statistics after a bulk import */
};

#endif /* KARIDNS_DB_POSTGRESQL */
