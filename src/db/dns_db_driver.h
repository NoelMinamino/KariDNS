#ifndef DNS_DB_DRIVER_H
#define DNS_DB_DRIVER_H

/*
 * dns_db_driver.h - the database driver interface of karidns-dbloader (beta design 2.1, 2.2, 3.1; milestone B3).
 *
 * A driver reads the PowerDNS 5.1 tables and hands the rows to callbacks, nothing else.  Everything after the rows are
 * read (content parser, metadata mapping, NSEC3 rebuild, stream encoding) is shared and driver independent
 * (dns_pdns_reader.h), so two drivers give identical output by construction.  Ordinary process code (malloc allowed,
 * the server's no-allocation and sandbox rules do not apply); every byte of every row is untrusted database content.
 *
 * Row structs (db_zone_row_t, db_record_row_t, db_meta_row_t, db_change_row_t) are defined in dns_pdns_reader.h.
 *
 * Contract
 *   - Every string of a row is a NUL-terminated C string that is valid until the callback returns (zero copy from
 *     sqlite3_column_text() / PQgetvalue()); a callback that keeps a string copies it.  A SQL NULL is a NULL pointer.
 *   - A driver rejects a value that is none (a text with an embedded NUL: sqlite3_column_bytes() != strlen(); a cell that is
 *     no integer in an integer column) with DB_ERR_DATA and a text that names the table and the row id; the callback is not
 *     called for that row.  (The reader works on C strings.)  A row of karidns_profiles is of no zone and ends no scan: one whose
 *     settings are no value comes with `bad` set, one whose name is none names no profile and is left out.
 *   - Names are never compared with SQL collations by the callers: only the C side decides what belongs to a zone.
 *   - Callbacks return 0 to go on, non-zero to stop the scan.  Callbacks must not call the same connection
 *     (a scan in progress owns it; a PostgreSQL single-row-mode result cannot be interleaved).
 *   - Return values of every function that can fail: 0 = done; DB_STOPPED = the callback stopped the scan; -1 = error
 *     (db_errmsg() says why, one line, no row data beyond table and id); DB_ERR_RETRY = a transient condition (SQLite
 *     SQLITE_BUSY after the busy timeout, PostgreSQL connection loss): the loader backs off and retries the batch;
 *     DB_ERR_UNAVAILABLE = the source does not offer the feature (changes_since without karidns_changes).
 *   - A connection is used by one thread at a time.  The connection is read only (the loader never writes); the write functions at the
 *     end of db_driver_t belong to open_write() connections (the ZoneImporter), which the loader never opens.
 *
 * Call order: open, check_schema, begin_snapshot, (list_zones | scan_* | zones_with_keys | changes_since)*,
 * end_snapshot, close.  Everything read between begin_snapshot() and end_snapshot() is one consistent state (a WAL read
 * transaction on SQLite3, REPEATABLE READ on PostgreSQL), so a zone is never half written.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "dns_pdns_reader.h"

#define DB_STOPPED 1
#define DB_LOOKUP_MAX 128           /* the names of find_zones_in(): a name of 127 labels and its parents */
#define DB_ERR_RETRY (-2)
#define DB_ERR_UNAVAILABLE (-3)
#define DB_ERR_CONFLICT (-4)        /* a write that met a concurrent change: PostgreSQL serialization failure (40001) in a REPEATABLE READ transaction, or a row to update that is gone */
#define DB_ERR_NEED_SCHEMA3 (-5)    /* 0.7 store (design 5, decision D3): the paged calls (manifest_page, current_cursor, changes_page) need karidns_zone_state and karidns_changes (schema version 3,
                                       db/karidns_ext.*.sql); a plain PowerDNS schema has neither.  db_errmsg() names the missing table.  Not transient: the loader reports it (and that the
                                       change log is required above 100,000 zones) instead of retrying. */
#define DB_ERR_HISTORY (-7)         /* report_status: the database does not have the request the row is about: it was restored from a backup, or is another one; nothing was written */
#define DB_ERR_DATA (-6)            /* a row that was read has a value that is none (a cell of the wrong type, a NUL byte in a text): what the database has, and it stays so until somebody changes it.  Not a
                                       database that cannot be read, which says nothing of its rows (-1, DB_ERR_RETRY) */
#define DB_ERRLEN 400

/* Where the data is.  Paths are UTF-8, used byte for byte: '%XX' is not decoded and a SQLite3 path is never read as a
 * URI (a path that starts with "file:" is refused). */
typedef struct {
    const char *driver;             /* "sqlite3", "postgresql" */
    const char *database_file;      /* sqlite3: the database file */
    const char *conninfo_file;      /* postgresql: file holding the libpq conninfo (B10) */
    const char *schema;             /* postgresql: schema name (B10) */
    unsigned busy_timeout_ms;       /* 0 = 5000 */
    bool bad_rows;                  /* a reader of many zones at once: a cell that is no value (DB_ERR_DATA) costs its own zone and does not end the scan.  See "bad rows" below */
} db_source_t;

/* Bad rows.  Without db_source_t.bad_rows a cell that is no value ends the scan with DB_ERR_DATA: right for a read of one zone (the verdict on it), and wrong for a read of all zones, where one cell of one
 * zone then stopped the changes of the whole view until it was repaired.  With it the scan goes on and 0 is returned:
 *   - list_zones, find_zones_in, scan_records*, scan_metadata*, scan_apex*, scan_ext*: the row comes with `bad` set (dns_pdns_reader.h), the reader refuses the zone of it.  A row whose domain_id is no
 *     integer is of no zone and is left out (also in zones_with_keys*, signer_waiting, signer_state_in); find_zone*() and list_zones: domains.name that is no value is NULL.  (SQLite3: a blob is no value
 *     there: no zone is found by such a name, in PowerDNS neither.  In any other column the text of a blob is taken, as PowerDNS takes it.)
 *   - scan_domain_views*: the callback gets view_name NULL (errmsg() says why): the zone has a mapping that nobody can read
 *   - manifest_page, manifest_in: the row comes with `badw` and `bad` (db_manifest_row_t)
 *   - changes_page, changes_since: a row whose domain_id is no integer names no zone: it is left out, *gap is set (only a pass over all zones tells what changed) and pos->bad says which row it was; the
 *     position goes on behind it, so the next read does not meet it again
 * Out of memory, and every error of the database itself, ends the scan as ever. */


/* What check_schema() found.  Missing PowerDNS tables or columns are an error, not a flag. */
typedef struct {
    bool has_changes;               /* karidns_changes exists (created by the B6 DDL) */
    bool has_domain_views;          /* karidns_domain_views exists (B6b, design 3.7, 7.1) */
    bool has_profiles;              /* karidns_profiles exists (B7a, design 3.7) */
    bool has_ext;                   /* karidns_record_tags, karidns_record_tinydns and karidns_zone_tagdefs exist (B8, design 3.7) */
    bool has_reload_requests;       /* PostgreSQL: karidns_reload_requests exists (B11, release plan 4.8) */
    bool has_server_status;         /* PostgreSQL: karidns_server_status exists (B11) */
    bool has_zone_state;            /* karidns_zone_state exists (items D and E: the zone generation) */
    bool has_versions;              /* karidns_zone_versions and karidns_zone_version_rrsets exist (item E) */
} db_schema_info_t;

/* PostgreSQL only: written to karidns_server_status (B11).  SQLite3 ignores it.  server_id: 1..64 bytes; failed_zones: the
 * "zone: reason" lines ("" = none, at most 4 KiB, printable ASCII and newlines). */
typedef struct {
    uint64_t generation;
    bool ok;
    const char *failed_zones;
    const char *server_id;
    const char *requested_at;       /* 0.8: the mark of the request `generation` (reload_requests): the row is written only while that request is one of the database (DB_ERR_HISTORY); NULL: whatever it has */
} db_status_t;
#define DB_REQ_AT 40                /* the mark of a reload request: when it was made */

/* B11: one row of karidns_reload_requests.  zone NULL = every zone of the source. */
typedef struct {
    uint64_t generation;
    const char *zone;
    bool force;
} db_reload_row_t;

typedef struct db_conn db_conn_t;   /* opaque, one per source (view file / schema) */

/* Items D and E: who a write transaction is for.  PostgreSQL: every w_begin() then sets karidns.principal and karidns.change_set (SET LOCAL), which the audit
 * triggers log and the row level security of the API role reads.  SQLite3: the same two values (and the name) go into the row of karidns_audit_actor the
 * transaction writes (together with the db_role of w_set_audit()). */
typedef struct {
    bool has_principal;
    int64_t principal_id;               /* karidns_auth.principals.id; 1 to 18 digits */
    const char *principal_name;         /* NULL = none (SQLite3 only: PostgreSQL looks the name up) */
    const char *change_set;             /* NULL = none; 1 to 64 characters */
} db_actor_t;

/* Item E: one row of karidns_zone_versions (version numbers are made by w_insert_version: the zone's highest + 1) */
typedef struct {
    const char *kind;                   /* create edit template import rollback */
    const char *change_set, *principal_name, *db_role, *comment;    /* NULL = none (db_role NULL: the session user on PostgreSQL) */
    bool has_principal;
    int64_t principal_id;
    bool has_serial_before, has_serial_after;
    uint32_t serial_before, serial_after;
    uint64_t generation_before, generation_after;
    uint32_t rollback_of;               /* 0 = none */
    bool delta_complete;
} db_version_t;

/* 0.7: what w_analyze did */
typedef enum { DB_ANALYZE_DONE, DB_ANALYZE_NOT_NEEDED, DB_ANALYZE_SKIPPED, DB_ANALYZE_DENIED } db_analyze_t;

/* B12 (karidns-dbloader --check, `karicheck db`, beta design 7.2): what schema_findings() needs to know about the configuration. */
typedef struct {
    bool auto_reload;               /* options { database { auto-reload yes; } }: the change log and its triggers are needed */
    const char *server_id;          /* PostgreSQL: the server-id of the configuration, NULL if none */
} db_check_opts_t;
/* level: 'E' error, 'W' warning, 'I' information; text is one line of printable ASCII or UTF-8 (it may carry a database name) */
typedef void (*db_finding_cb)(void *ud, char level, const char *text);

/* The change log triggers db/karidns_ext.*.sql creates: karidns_trg_<infix>_{ins,upd,del} on <table>, and karidns_changes_prune on
 * karidns_changes.  schema_findings() looks for them by name when auto-reload is on. */
#define DB_CHANGE_TRIGGERS(X)                                                                                        \
    X(domains, "domains") X(records, "records") X(domainmetadata, "domainmetadata") X(cryptokeys, "cryptokeys")         \
    X(domain_views, "karidns_domain_views") X(zone_tagdefs, "karidns_zone_tagdefs") X(record_tags, "karidns_record_tags") \
    X(record_tinydns, "karidns_record_tinydns") X(profiles, "karidns_profiles")

/* "a, b, c, and N more" in list[cap]: add one name (at most 6 are written, the rest is counted in *more) */
static inline void db_list_add(char *list, size_t cap, unsigned *n, const char *name) {
    if (*n < 6) {
        size_t l = strlen(list);
        snprintf(list + l, cap - l, "%s%s", *n ? ", " : "", name);
    }
    (*n)++;
}

typedef int (*db_zone_cb)(void *ud, const db_zone_row_t *row);
/* 0.8 A10 (catalog zone producer): a row of `domains` whose catalog may be the producer being made (dns_pdns_reader.h db_member_row_t), and the catalog of a domain */
typedef int (*db_member_cb)(void *ud, const db_member_row_t *row);
typedef int (*db_catalog_cb)(void *ud, int64_t domain_id, const char *catalog);      /* catalog NULL: the column is NULL */
/* D1a step 6: the enabled SOA and NS records at the apex of a zone (the name of the record is the name of the domain), for the summary of a zone; and
 * the enabled A and AAAA records of the zone whose name is the target of one of its apex NS records, when that target is at or below the apex (the
 * glue, RFC 2181 9; the comparison of the names ignores case and a trailing dot of the NS target), and (D1a step 7) the enabled A and AAAA records, in any zone of the
 * source, whose name is the target of one of its apex NS records when that target is NOT inside the zone (the row's domain_id is the zone with the NS record, name
 * is the target's; the Backend sends NOTIFY to these addresses while the zone is out of memory; names are matched in lower case).  ORDER BY domain_id, id. */
typedef struct {
    int64_t domain_id;
    bool is_soa;                                /* SOA (else NS, or an address: addr_type != 0) */
    uint16_t addr_type;                         /* 0: an SOA or NS record; 1: an A record; 28: an AAAA record (content is the address as text) */
    const char *name;                           /* the owner of the record (the zone's name for SOA and NS) */
    const char *content;
    bool ttl_null;
    int64_t ttl;
    const char *bad;                            /* (bad rows: dns_pdns_reader.h) */
} db_apex_row_t;
typedef int (*db_apex_cb)(void *ud, const db_apex_row_t *row);
typedef int (*db_record_cb)(void *ud, int64_t domain_id, const db_record_row_t *row);
typedef int (*db_meta_cb)(void *ud, const db_meta_row_t *row);
typedef int (*db_key_cb)(void *ud, int64_t domain_id);
typedef int (*db_signer_state_cb)(void *ud, int64_t domain_id, bool has_state, bool waiting);      /* signer_state_in() */
typedef int (*db_change_cb)(void *ud, const db_change_row_t *row);
typedef int (*db_auth_cb)(void *ud, int64_t id, bool auth);                  /* item C: records.id, records.auth */
typedef struct { int64_t id; const char *ordername; bool auth; } db_order_t;  /* item C: the new ordername (NULL = NULL) and auth of record id */
typedef struct { const db_record_row_t *row; bool auth; } db_ins_t;          /* item C: a record to insert, with its auth */
/* item C: what w_write_id() returns.  xid: PostgreSQL pg_current_xact_id() as decimal text ("" on SQLite3); seq_first, seq_last: SQLite3 the range of
 * karidns_changes.seq the transaction wrote (0, 0 = none; PostgreSQL always 0). */
typedef struct { char xid[24]; uint64_t seq_first, seq_last; } db_write_id_t;
typedef int (*db_reload_cb)(void *ud, const db_reload_row_t *row);
typedef int (*db_domain_view_cb)(void *ud, int64_t domain_id, const char *view_name);      /* view_name NULL: it is no value (only with db_source_t.bad_rows) */
typedef struct { const char *name, *settings, *bad; } db_profile_row_t; /* one row of karidns_profiles; bad: why the settings are no value (settings is NULL then), NULL: they are one */
typedef int (*db_profile_cb)(void *ud, const db_profile_row_t *row);
/* B8: the three extension tables, one callback each.  domain_id is the zone of the row (records.domain_id for the record tables). */
typedef struct {
    int (*record_tags)(void *ud, int64_t domain_id, const db_tag_row_t *row);
    int (*record_tinydns)(void *ud, int64_t domain_id, const db_tinydns_row_t *row);
    int (*tagdef)(void *ud, int64_t domain_id, const db_tagdef_row_t *row);
    void *ud;
} db_ext_sink_t;

/* ------------------------------------------------------------------------------------------------------------------------------
 * 0.7 store, WP3 (store 10M design, section 5): the paged calls of the loader.  A source with ten million zones is never read as a
 * whole list: the loader pages over `domains` by id (manifest_page), follows the change log in pages (changes_page) and sizes its
 * index with count_domains.  Every call below is ONE statement (one snapshot of its own on both drivers: a PostgreSQL statement in
 * READ COMMITTED sees one snapshot, a SQLite3 SELECT is one read transaction), so nothing is held between two pages and the WAL can be
 * checkpointed during a pass.  Called inside begin_snapshot() they read that snapshot instead (the pages then share it; the cursor
 * must then be taken inside it too).  Read only, prepared once per connection.
 * ---------------------------------------------------------------------------------------------------------------------------- */
#define DB_PAGE_MAX 100000u                 /* the most rows (manifest) or log rows (changes) of one page */
#define DB_MANIFEST_MAX_VIEWS 32            /* the most karidns_domain_views rows of one domain a manifest row carries (more: views_cut) */
#define DB_MANIFEST_NAME_MAX 1023           /* a longer name is an error naming the table and the id (one of a view: views_cut) */
#define DB_MANIFEST_TYPE_MAX 31
#define DB_MANIFEST_VIEW_MAX 127

/* One domain of a manifest page.  The strings are valid until the callback returns (they are copies: a row of the page is assembled from
 * the join of `domains`, karidns_zone_state and karidns_domain_views). */
typedef struct {
    int64_t id;                             /* domains.id */
    const char *name;                       /* domains.name as stored (never NULL, no NUL) */
    const char *type;                       /* domains.type ("kind"); NULL when the column is NULL */
    bool has_state;                         /* the zone has a karidns_zone_state row; false: stamp 0, 0 (the loader then compares by SOA serial, design 5.2) */
    uint64_t stamp_gen, stamp_time;         /* the version stamp: karidns_zone_state.generation, changed_at */
    unsigned nviews;                        /* karidns_domain_views rows of the domain (0 = no row: the loader's rule for "no mapping" applies); sorted by name in the C locale */
    const char *views[DB_MANIFEST_MAX_VIEWS];
    bool views_cut;                         /* views[] is not the whole mapping: there are more rows, or a name of one is longer than DB_MANIFEST_VIEW_MAX (scan_domain_views() has them all) */
    unsigned badw;                          /* DB_MB_*: what of the row is no value (0 without db_source_t.bad_rows) */
    const char *bad;                        /* the first reason (the table, the row and the column), NULL: none */
} db_manifest_row_t;
typedef int (*db_manifest_cb)(void *ud, const db_manifest_row_t *row);
#define DB_MB_NAME 1u                       /* domains.name: name is "" */
#define DB_MB_TYPE 2u                       /* domains.type: type is what can be read of it (cut), or NULL */
#define DB_MB_STATE 4u                      /* karidns_zone_state: has_state is false */
#define DB_MB_VIEWS 8u                      /* karidns_domain_views: a name that is no value: views[] is not the whole mapping */

typedef enum {
    DB_CHANGE_UPSERT = 1,                   /* the domain exists in the page's snapshot: read it and send it for every view it maps to */
    DB_CHANGE_DELETE = 2                    /* the domain row is gone: ZONE_DELETE {source_id} for every view of the source */
} db_change_op_t;
/* One entry of a changes page: a distinct domain.  seq = the highest log position the domain has in this page.  op is the state of the
 * `domains` table in the page's snapshot, not the logged operation (the log does not record one): upsert then delete is a delete,
 * delete then re-create is an upsert, so entries are idempotent and their order within a page does not matter for correctness
 * (they come in ascending seq). */
typedef struct { uint64_t seq; int64_t domain_id; db_change_op_t op;
                 uint64_t pos_lo, pos_hi; } db_change_entry_t;   /* 0.7: the lowest and highest position (cursor units: SQLite3 seq, PostgreSQL xid8) of the domain's rows in the page */
typedef int (*db_change_entry_cb)(void *ud, const db_change_entry_t *e);

/* The position of a change-log drain (a run of changes_page calls until `more` is false).  Initialise it with db_change_pos_init(cursor)
 * where cursor is the value of current_cursor() taken before a manifest pass, or the cursor the previous drain ended at, and pass the
 * same struct to every call.  After a call with *more == true it is the continuation; after a call with *more == false, pos->cursor is
 * the cursor to continue from (store it as the applied cursor; seq and settle are 0 then).  The next drain may start from the same struct
 * (seq == 0 and the cursor it ended at): PostgreSQL then skips the rows the drains before it already delivered (hw, snap); a struct made
 * again with db_change_pos_init() reads every row from the cursor on, which is never wrong, only more.  Members are for the driver; the
 * loader never interprets them. */
#define DB_CHANGE_SNAP_MAX 1024             /* the text of a pg_snapshot (xmin:xmax:xip,...) kept in db_change_pos_t; a longer one is not kept */
#define DB_CHANGE_BAD_MAX 200
#define DB_CHANGE_IDENT_MAX 96              /* the identity of the server a kept position was read from (PostgreSQL: system identifier, start time, last checkpoint) */
typedef struct {
    uint64_t cursor;                        /* SQLite3: the highest seq consumed.  PostgreSQL: the xmin floor: transactions below it are consumed */
    uint64_t seq;                           /* PostgreSQL: seq consumed inside this drain (0 = at the start); SQLite3: unused */
    uint64_t settle;                        /* PostgreSQL: the cursor the drain ends at (the snapshot xmin of its first page); SQLite3: unused */
    /* PostgreSQL (external audit F-50): what the drains before delivered.  Every row with xid >= cursor and seq <= hw whose transaction had
     * committed when `snap` was taken (the snapshot of the first page of the drain before) was delivered; only the rows above hw and those of
     * the transactions that snapshot did not see are read again.  hw == 0 (snap "") = nothing is known.  SQLite3: unused. */
    uint64_t hw;
    char snap[DB_CHANGE_SNAP_MAX];
    char snap_next[DB_CHANGE_SNAP_MAX];     /* PostgreSQL: the snapshot of this drain's first page ("": too long to keep) */
    char ident[DB_CHANGE_IDENT_MAX];        /* PostgreSQL: the server hw and snap were read from (dns_db_pgsql.c SERVER_IDENT_SQL); another one (a restart, crash
                                             * recovery, a failover that lost a WAL tail: xids and seq values given out again) drops them: one full read */
    char ident_next[DB_CHANGE_IDENT_MAX];   /* PostgreSQL: the server of this drain's first page */
    bool used;                              /* PostgreSQL: this drain left out what the drain before delivered (its ident was the server's) */
    char bad[DB_CHANGE_BAD_MAX];            /* out (db_source_t.bad_rows): the first row that the last call left out, "" = none */
    char epoch[24];                         /* PostgreSQL, out: the life of the server (server_epoch()) read in the statement of this drain's first page */
} db_change_pos_t;
static inline void db_change_pos_init(db_change_pos_t *p, uint64_t cursor) {
    p->cursor = cursor;
    p->seq = 0;
    p->settle = 0;
    p->hw = 0;
    p->snap[0] = p->snap_next[0] = p->ident[0] = p->ident_next[0] = '\0';
    p->used = false;
    p->epoch[0] = p->bad[0] = '\0';
}

/* Assembles a manifest row from the rows of the join (one per domain and view).  Shared by both drivers; the row's strings are copies. */
typedef struct {
    db_manifest_row_t row;
    bool open;
    char name[DB_MANIFEST_NAME_MAX + 1], type[DB_MANIFEST_TYPE_MAX + 1];
    char vbuf[DB_MANIFEST_MAX_VIEWS][DB_MANIFEST_VIEW_MAX + 1];
    char bad[DB_ERRLEN];
} db_mgroup_t;
/* before the cells of a new domain are read: nothing is bad yet */
static inline void db_mgroup_clean(db_mgroup_t *g) {
    g->row.badw = 0;
    g->row.bad = NULL;
}
static inline void db_mgroup_bad(db_mgroup_t *g, unsigned what, const char *why) {
    if (!g->row.badw) {
        snprintf(g->bad, sizeof(g->bad), "%s", why);
        g->row.bad = g->bad;
    }
    g->row.badw |= what;
}
/* NULL, or why the column is none that a manifest row can carry */
static inline const char *db_mgroup_name_why(const char *name) { return !name ? "column name is NULL" : strlen(name) > DB_MANIFEST_NAME_MAX ? "column name is too long" : NULL; }
static inline const char *db_mgroup_type_why(const char *type) { return type && strlen(type) > DB_MANIFEST_TYPE_MAX ? "column type is too long" : NULL; }
/* NULL = ok, else the reason (the driver adds table and id): name NULL is "name is NULL".  gen and at are the columns as the database has them: a negative value (the schema's CHECK
 * forbids one for the generation; an older or edited table can have one) is 0 for both drivers (review D-5: PostgreSQL made it a huge stamp, SQLite3 0) */
static inline const char *db_mgroup_start(db_mgroup_t *g, int64_t id, const char *name, const char *type, bool has_state, int64_t gen_col, int64_t at_col) {
    const uint64_t gen = gen_col < 0 ? 0 : (uint64_t)gen_col, at = at_col < 0 ? 0 : (uint64_t)at_col;
    const char *why = db_mgroup_name_why(name);
    if (!why) why = db_mgroup_type_why(type);
    if (why) return why;
    memcpy(g->name, name, strlen(name) + 1);
    if (type) memcpy(g->type, type, strlen(type) + 1);
    g->row.id = id;
    g->row.name = g->name;
    g->row.type = type ? g->type : NULL;
    g->row.has_state = has_state;
    g->row.stamp_gen = has_state ? gen : 0;
    g->row.stamp_time = has_state ? at : 0;
    g->row.nviews = 0;
    g->row.views_cut = false;
    g->open = true;
    return NULL;
}
static inline void db_mgroup_view(db_mgroup_t *g, const char *view) {
    const size_t n = strlen(view);
    if (g->row.nviews >= DB_MANIFEST_MAX_VIEWS || n > DB_MANIFEST_VIEW_MAX) {
        g->row.views_cut = true;
        return;
    }
    memcpy(g->vbuf[g->row.nviews], view, n + 1);
    g->row.views[g->row.nviews] = g->vbuf[g->row.nviews];
    g->row.nviews++;
}

typedef struct db_driver {
    const char *name;               /* "sqlite3", "postgresql" */
    int (*open)(db_conn_t **c, const db_source_t *src, char *err, size_t errlen);
    void (*close)(db_conn_t *c);
    const char *(*errmsg)(db_conn_t *c);                         /* the last error of c */
    /* required PowerDNS columns by name (extra columns are ignored); then the karidns_* tables */
    int (*check_schema)(db_conn_t *c, db_schema_info_t *out);
    int (*begin_snapshot)(db_conn_t *c);
    int (*end_snapshot)(db_conn_t *c);
    /* one row per domain, ORDER BY id; soa_content is the content of the enabled apex SOA (NULL if none) */
    int (*list_zones)(db_conn_t *c, db_zone_cb cb, void *ud);
    /* all records of the source, ORDER BY domain_id, id (bulk load); or of one zone, ORDER BY id */
    int (*scan_records)(db_conn_t *c, const int64_t *domain_id /* NULL = all */, db_record_cb cb, void *ud);
    /* domainmetadata, ORDER BY domain_id, id; domain_id NULL = all */
    int (*scan_metadata)(db_conn_t *c, const int64_t *domain_id, db_meta_cb cb, void *ud);
    /* DISTINCT cryptokeys.domain_id (existence only: the loader never reads key material) */
    int (*zones_with_keys)(db_conn_t *c, db_key_cb cb, void *ud);
    /* rows of karidns_changes after the position pos->cursor (`after`), ORDER BY seq.  *last_seq = highest seq seen (or after); *gap = rows
     * after `after` were pruned (the first row is not after + 1; SQLite3 also: no row after a positive `after` and the highest seq of the log is below it, the log was emptied or
     * is not the one the cursor came from; PostgreSQL has only the pruning heuristic).  DB_ERR_UNAVAILABLE when the table does not exist.
     * PostgreSQL: `after` and *last_seq are the cursor of changes_unsettled (below); the rows listed are those of
     * transactions at or after the cursor, in seq order, less those the read before delivered (pos->hw, pos->snap: the rule of
     * changes_page, external audit F-50); on success pos becomes the position of this read (cursor = *last_seq, hw, snap; a snapshot
     * taken in recovery is not kept).  The caller keeps it for the next read only when it consumed this one (the load it was made
     * for completed); otherwise it makes the position again with db_change_pos_init(), which reads every row.  SQLite3: only
     * pos->cursor is used (set to *last_seq on success). */
    int (*changes_since)(db_conn_t *c, db_change_pos_t *pos, db_change_cb cb, void *ud, uint64_t *last_seq, bool *gap);
    int (*wait_fd)(db_conn_t *c);                                /* fd to poll for change notifications; -1 = poll by timer */
    int (*drain_notifications)(db_conn_t *c, bool *changed);
    /* B11, PostgreSQL only (SQLite3: no-op): upserts the row of st->server_id in karidns_server_status in a READ WRITE transaction of its
     * own (BEGIN READ WRITE ... COMMIT; never inside a snapshot, so it is not mixed with the read snapshot).  Needs INSERT and UPDATE on
     * the table.  0, -1 (privilege, missing table, bad value: db_errmsg() says why), DB_ERR_RETRY (connection loss), DB_ERR_UNAVAILABLE
     * (the table does not exist). */
    int (*report_status)(db_conn_t *c, const db_status_t *st);
    /* B6a: the highest seq in karidns_changes inside the open snapshot (0 = the table is empty); DB_ERR_UNAVAILABLE when
     * the table does not exist.  Used for the first reading of the change log (no need to list a million rows). */
    int (*changes_max)(db_conn_t *c, uint64_t *seq);
    /* 0.7 (CI flake row 19): what a one-zone reload of a signer zone has read of the zone's change log, inside its snapshot.  *cursor = changes_max();
     * xids[0 .. *n) = the positions at or above the cursor (PostgreSQL: the xid8 of the transactions) of the zone's rows that the snapshot sees, the
     * highest first, at most max of them (*n may be max + 1: more than that).  The cursor alone does not say it on PostgreSQL: a transaction that
     * committed before the snapshot but after an older one that was still running is above the xmin.  NULL (SQLite3): the cursor says it all
     * (one writer: a row is in the snapshot when its seq is <= the highest seq). */
    int (*changes_cover)(db_conn_t *c, int64_t domain_id, uint64_t *cursor, uint64_t *xids, unsigned max, unsigned *n);
    /* B6b: records of domain_id lo..hi (both included), ORDER BY domain_id, id: the bulk scan of one range, so that
     * loader workers with their own connections read disjoint sets of zones. */
    int (*scan_records_range)(db_conn_t *c, int64_t lo, int64_t hi, db_record_cb cb, void *ud);
    /* B6b: rows of karidns_domain_views (domain_id, view_name), ORDER BY domain_id; of one domain when domain_id is not NULL.
     * DB_ERR_UNAVAILABLE when the table does not exist.  The view names are compared by the caller, in C. */
    int (*scan_domain_views)(db_conn_t *c, const int64_t *domain_id, db_domain_view_cb cb, void *ud);
    /* Optional (0.7): the rows of karidns_domain_views of the n domains in ids (1..DB_IN_MAX), ORDER BY domain_id, in ONE statement: the mapping of the
     * zones of a fetch batch (fetch_resolve() of the loader) instead of one scan_domain_views() per zone (PostgreSQL, 100,000 zones: 3 of the 3.2 statements
     * a zone).  The rows are those scan_domain_views() gives for each id (a NULL view_name is skipped as there); PostgreSQL cuts a view_name to
     * DB_VIEWS_IN_NAME_MAX characters in the statement, so that a FETCH of an edited table holds a bounded result (review D-3); no view of a configuration
     * has a name that long (KARIDNS_VIEW_NAME_MAX), so a cut name still matches no view.  DB_ERR_UNAVAILABLE when the table does not exist.  NULL: the
     * loader asks zone by zone. */
    int (*scan_domain_views_in)(db_conn_t *c, const int64_t *ids, size_t n, db_domain_view_cb cb, void *ud);
    /* B7a: rows of karidns_profiles (name, settings), ORDER BY name.  DB_ERR_UNAVAILABLE when the table does not exist (the
     * database has no profiles).  A NULL name or settings, or one with an embedded NUL, is an error naming the table. */
    int (*scan_profiles)(db_conn_t *c, db_profile_cb cb, void *ud);
    /* B8: rows of karidns_record_tags, karidns_record_tinydns (ordered by domain_id, record_id) and karidns_zone_tagdefs (ordered by
     * domain_id, then in the order the rows were inserted: the order of the definitions of a zone file) for domain_id, or for every
     * domain when it is NULL; the three tables one after the other.  A callback returning non-zero stops the scan (DB_STOPPED).
     * DB_ERR_UNAVAILABLE when the tables do not exist (a plain PowerDNS database: no tags). */
    int (*scan_ext)(db_conn_t *c, const int64_t *domain_id, const db_ext_sink_t *sink);
    /* B9 (auto reload, SQLite3): the change detector on a persistent connection, called outside a snapshot.  *version is
     * an opaque value that differs from the one the previous call on this connection returned when another connection
     * committed in between (PRAGMA data_version; the first call only sets the baseline).  *replaced is set when the database
     * file is no longer the one that was opened (replaced by another file, deleted, renamed away); the connection still reads
     * the old file then, so the caller reopens.  NULL for a driver that notifies (wait_fd). */
    int (*poll_version)(db_conn_t *c, uint64_t *version, bool *replaced);
    /* B10: the "seq" of changes_max() / changes_since() is a cursor, not the highest seq.  false (SQLite3): it is the highest
     * seq in the log, and nothing newer than the cursor is visible, so the caller skips changes_since() while the cursor has
     * not grown.  true (PostgreSQL): it is the xmin of the reading snapshot (every transaction below it is finished); rows of
     * transactions that were still running are visible beyond it and are read again by changes_since(cursor), so the caller
     * must call changes_since() even when the cursor has not grown.  The caller only compares cursors (<, ==, >). */
    bool changes_unsettled;
    /* B11 (reload requests, PostgreSQL only; NULL for SQLite3).  The requests of karidns_reload_requests are read on a persistent connection
     * outside a snapshot (every call is its own statement).
     * watch_requests: from now on wait_fd() is the socket of LISTEN karidns_reload (instead of karidns_changes) and drain_notifications()
     *   reports those notifications.  Best effort: when LISTEN is not possible (a standby) wait_fd() stays -1 and the caller polls
     *   requests by timer.  Call it before the first wait_fd() of the connection.
     * requests_max: the highest generation in the table (0 = empty); DB_ERR_UNAVAILABLE when there is no karidns_reload_requests.
     * reload_requests: the rows with generation > after, in generation order, to cb (a non-zero return stops the scan: DB_STOPPED).
     *   *max_gen = the highest generation seen (or after).  *gap = the first row is not after + 1 (requests were pruned or rolled
     *   back; the caller reloads everything).  Generations are made visible in order by the INSERT trigger of db/karidns_ext.pgsql.sql
     *   (an advisory lock), so a reader that remembers a generation never skips a later-committed lower one.
     *   0.8: after_at / max_at: the mark of the request `after` / of *max_gen ("": none).  *other: the database does not have the request `after` as it was: it was restored from a backup, or is another one, and
     *   its generations are of another count, whatever they say.  Nothing is delivered then: begin at 0.  (Requests are pruned from the first on: a request that went with all before it is a gap.) */
    int (*watch_requests)(db_conn_t *c);
    int (*requests_max)(db_conn_t *c, uint64_t *generation, char at[DB_REQ_AT]);
    int (*reload_requests)(db_conn_t *c, uint64_t after, const char *after_at, db_reload_cb cb, void *ud, uint64_t *max_gen, char max_at[DB_REQ_AT], bool *gap, bool *other);
    /* B12 (`karicheck db`): everything the schema check of design 7.2 can say, read only, inside or outside a snapshot: the required PowerDNS
     * tables and columns (all that are missing, not only the first), the karidns_* tables and their version, the change log triggers when
     * o->auto_reload, and (PostgreSQL) the privileges of the role the connection uses, as far as the catalog functions
     * has_table_privilege() / has_column_privilege() show them.  Call it after open(), before check_schema() (which stops at the first
     * missing column).  0, or -1 / DB_ERR_RETRY with db_errmsg(). */
    int (*schema_findings)(db_conn_t *c, const db_check_opts_t *o, db_finding_cb cb, void *ud);
    /* B13: the one zone called name (the cb gets its row, like list_zones; not called when there is none), found through the index on
     * domains.name instead of the list of all zones.  name matches the way the loader's names_equal() does: ASCII case-insensitive, one
     * optional trailing dot.  Inside a snapshot, 0 or an error as list_zones; DB_STOPPED when the callback stopped it. */
    int (*find_zone)(db_conn_t *c, const char *name, db_zone_cb cb, void *ud);
    /* 0.7 (the lookup of a name on the first start, FETCH_REQ mode 2): the zones whose name is one of names[0..n) (1 <= n <= DB_LOOKUP_MAX; the candidates are a name and its parent names), in ONE statement through
     * the index on domains.name, each row as find_zone() gives it, the longest name first (a zone whose name is longer is the closer one), then by id.  A name is taken with or without one trailing dot; one that is
     * longer than any domain name matches nothing.  Case: SQLite3 compares ASCII case-insensitively like find_zone(); PostgreSQL compares the exact spelling (the names the PowerDNS schema stores are lower case, and
     * a lower() comparison would scan the table for every name that no zone has, which is what most lookups are): a zone stored with capitals is found by the pass, not by a lookup.  Inside a snapshot, 0 or an error
     * as list_zones; DB_STOPPED when the callback stopped it.  NULL = the driver cannot (the loader then does not say it does lookups). */
    int (*find_zones_in)(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud);
    /* Optional (0.7): the zones whose name is one of names[0..n) (1..DB_LOOKUP_MAX) compared as find_zone() compares a name (ASCII case-insensitive, one optional trailing dot), in ONE statement, ordered by
     * id (rows as find_zone() gives them; a name may match several zones).  For the names of a fetch batch that find_zones_in() did not give back (PostgreSQL: another capitalisation, or a zone that is gone):
     * one statement for all of them instead of one find_zone() each (PostgreSQL: a scan of domains with lower() for each).  SQLite3: find_zones_in() compares that way already.  Inside a snapshot, 0 or an error
     * as list_zones; DB_STOPPED when the callback stopped it.  NULL: the loader calls find_zone() for each name. */
    int (*find_zones_nocase_in)(db_conn_t *c, const char *const *names, size_t n, db_zone_cb cb, void *ud);
    /* Optional (NULL = the loader reads zone by zone with scan_records / scan_metadata / scan_ext): the rows of the n zones in ids (at most
     * DB_IN_MAX, ascending domain ids) in one statement per table, with the order of the bulk scan: records and metadata ORDER BY
     * domain_id, id; scan_ext as scan_ext(NULL) but only for these domains.  For a driver where a statement costs a network round trip
     * (PostgreSQL: a cursor is DECLARE, FETCH and CLOSE, and a zone needs about fifteen statements), so that a reload of a few thousand
     * zones does not pay fifteen round trips for each; and, since 0.7, for SQLite3, where a statement costs no round trip but the CPU of a
     * reset, a bind and a step (about a dozen for every zone a fetch worker read on its own): a batch of fetch requests reads its zones with them.
     * Same return values and callbacks as the single-zone calls. */
    int (*scan_records_in)(db_conn_t *c, const int64_t *ids, size_t n, db_record_cb cb, void *ud);
    int (*scan_metadata_in)(db_conn_t *c, const int64_t *ids, size_t n, db_meta_cb cb, void *ud);
    int (*scan_ext_in)(db_conn_t *c, const int64_t *ids, size_t n, const db_ext_sink_t *sink);
    /* Optional: zones_with_keys for the n zones in ids (1..DB_IN_MAX, any order) only, ORDER BY domain_id: a fetch or a lookup reads a known set of zones
     * and must not scan the whole of cryptokeys (20 million rows at 10 million signed zones).  Same callback and return values as zones_with_keys.  NULL = use zones_with_keys. */
    int (*zones_with_keys_in)(db_conn_t *c, const int64_t *ids, size_t n, db_key_cb cb, void *ud);
    /* D1a step 6: the apex SOA and NS rows (db_apex_row_t) of one zone (domain_id) or of all, ORDER BY domain_id, id; as scan_records in a snapshot.
     * NULL = the driver cannot tell: no apex goes with the summaries. */
    int (*scan_apex)(db_conn_t *c, const int64_t *domain_id, db_apex_cb cb, void *ud);
    /* Optional (0.7): scan_apex of the n zones in ids (1..DB_IN_MAX, ascending) in ONE statement, ORDER BY domain_id, id: the rows scan_apex(&id) gives for each id, one zone after the
     * other.  NULL: the loader asks zone by zone. */
    int (*scan_apex_in)(db_conn_t *c, const int64_t *ids, size_t n, db_apex_cb cb, void *ud);
    /* 0.7 signer-wait: the zones that wait for karidns-signer, as the signer's state says it (db/karidns_ext.*.sql, karidns_signer_state; the rules of its catch-up
     * scan, signer/lib/db_*.js catchUp()): a zone with the metadata kind X-KARIDNS-SIGNER (any case; the loader checks the value, ids_are_signers()) and a row
     * in karidns_signer_state whose signed_serial is NULL (it failed before it ever signed), is not the serial of the zone's SOA now, or whose signed_generation
     * is NULL or not karidns_zone_state.generation (somebody wrote the zone after the signer, or the row was written before 0.7).  A table without the
     * column signed_generation is an error (-1: apply the SQL of 0.7).  A zone without a state row is not one: the signer never signed it (or
     * does not run), and its data is what was imported.  Ascending domain ids, one callback each, in a snapshot (PostgreSQL: a cursor).  NULL, or
     * DB_ERR_UNAVAILABLE without karidns_signer_state or karidns_zone_state: nothing waits.  0, DB_STOPPED, -1, DB_ERR_RETRY, DB_ERR_UNAVAILABLE. */
    int (*signer_waiting)(db_conn_t *c, db_key_cb cb, void *ud);
    /* 0.7 signer-wait: of the n domains in ids (ascending, any n: SQLite3 asks in DB_IN_MAX chunks, PostgreSQL with one array), those with a metadata row of the kind X-KARIDNS-SIGNER (any
     * case and value; the loader checks the value, ids_are_signers()), ascending, one callback each: has_state (a row in karidns_signer_state) and waiting (the rule of signer_waiting(), for
     * that one zone, the rule of the signer's catch-up: signed_generation NULL or not the zone's generation, or another SOA serial).  In the caller's
     * snapshot (PostgreSQL: a cursor).  The loader asks it for the zones a page has just read, in a snapshot newer than that read, so that the version it read (or a newer one) is the
     * one it decides about (karidns_dbloader.c st_pend_flush()); a fetch asks it in the snapshot it reads the body in.  NULL, or DB_ERR_UNAVAILABLE without karidns_signer_state or
     * karidns_zone_state: no zone has a state row and none waits.  0, DB_STOPPED, -1, DB_ERR_RETRY, DB_ERR_UNAVAILABLE. */
    int (*signer_state_in)(db_conn_t *c, const int64_t *ids, size_t n, db_signer_state_cb cb, void *ud);
    /* 0.7 signer-wait: every metadata row of the kind X-KARIDNS-SIGNER (any case; the loader checks the value), ascending by domain, in the caller's snapshot (PostgreSQL: a cursor).  The loader
     * reads it with the wait set: only the entries of these zones (and of the zones on its list) are put off for the second look at the signer's state (karidns_dbloader.c st_pend_flush()).
     * NULL: every zone with a state row is put off.  0, DB_STOPPED, -1, DB_ERR_RETRY. */
    int (*signer_zones)(db_conn_t *c, db_meta_cb cb, void *ud);

    /* ---- 0.7 store, WP3: the paged calls (see the block above db_driver_t).  NULL = the driver has none. ---- */
    /* The number of domains, to size the index at a first fill.  view NULL: every row of `domains`.  view set: the zones the view mapping gives
     * to that view (karidns_dbloader.c apply_mapping rules): a domain without a karidns_domain_views row, plus the domains with a row naming the
     * view.  The name is compared ASCII case-insensitively in SQL (SQLite3 NOCASE, PostgreSQL lower()), so the count is a sizing estimate for a
     * view name with non-ASCII letters; without karidns_domain_views it is the number of domains.  One statement; inside or outside a snapshot.
     * Needs check_schema() first.  0, -1, DB_ERR_RETRY. */
    int (*count_domains)(db_conn_t *c, const char *view, uint64_t *n);

    /* One page of the manifest: the domains with id > after_id in ascending id order (keyset paging: an index seek, no OFFSET, nothing held
     * between pages), at most `limit` (1..DB_PAGE_MAX), each with name, type, version stamp and its view mapping rows as one db_manifest_row_t.
     * *last_id = the id of the last row delivered (after_id when none), *nrows = how many were delivered; the pass is complete when
     * *nrows < limit (a page of exactly `limit` rows is followed by one more call that may deliver none).  A callback returning non-zero stops
     * the page (DB_STOPPED; *last_id and *nrows count what was delivered, the stopping row included).
     * Semantics: ONE page is one statement, hence one consistent snapshot: a domain, its stamp and its mapping rows of the same page are from
     * the same instant.  Different pages are different instants.  Within a pass every domain that exists for the whole pass is delivered exactly
     * once in ascending id order; a domain created below the pass position after the pass passed it, or deleted, renamed, restamped or re-mapped
     * between two pages, may be missing or stale in the pass.  That is by design: the loader takes the change-log cursor (current_cursor()) BEFORE
     * the first page, and every change that committed after that moment is in changes_page() from that cursor on, so the pass plus the drain
     * from the cursor is complete (a change the pass already saw is delivered twice; both are idempotent).  A domain id that appears in two
     * pages never happens (ids are strictly increasing).
     * Needs karidns_zone_state (D3): DB_ERR_NEED_SCHEMA3 on a plain PowerDNS schema, before anything is read.  karidns_domain_views is optional
     * (nviews is 0 without it).  Needs check_schema() first.  0, DB_STOPPED, -1, DB_ERR_RETRY, DB_ERR_NEED_SCHEMA3. */
    int (*manifest_page)(db_conn_t *c, int64_t after_id, unsigned limit, db_manifest_cb cb, void *ud, int64_t *last_id, unsigned *nrows);
    /* Optional (0.7): the manifest rows of the domains in ids (1..DB_IN_MAX, ascending, no repeats) in ONE statement, ascending id, each as manifest_page() gives it; an id that is
     * not in `domains` gives no row.  The stamps of the zones that the lookups of a batch found (the loader's lookup_batch()), instead of one manifest_page(id - 1, 1) each.
     * Inside a snapshot it reads that snapshot.  DB_ERR_NEED_SCHEMA3 without karidns_zone_state.  0, DB_STOPPED, -1, DB_ERR_RETRY.  NULL: one manifest_page() per id. */
    int (*manifest_in)(db_conn_t *c, const int64_t *ids, size_t n, db_manifest_cb cb, void *ud);
    /* Optional: a domain whose name is no value (bad rows, above): the domain `id`, or with id 0 any one (a scan of `domains`).  *found: its id, 0 when there is none.  0 or an error.  NULL: the database cannot
     * hold such a name (PostgreSQL) */
    int (*unreadable_name)(db_conn_t *c, int64_t id, int64_t *found);
    /* Optional, beside it: does the change log tell of every domain that is added and every name that changes (the triggers on `domains` are there; the table alone says nothing)?  false also when that cannot be read.  *schema: the version of
     * the database's schema: another one when a trigger was away in between */
    bool (*names_logged)(db_conn_t *c, int64_t *schema);
    /* Optional: db_source_t.bad_rows of a connection that is used again for a reader of the other kind */
    void (*set_bad_rows)(db_conn_t *c, bool on);

    /* The change-log position to start following from, as a cursor (the one changes_max() returns: SQLite3 the highest seq, PostgreSQL the xmin of
     * the snapshot).  Take it BEFORE the first manifest page of a pass, and as the starting cursor of a source with no stored one.  Its value
     * is the moment of the call: outside a snapshot every call is fresh, inside one it is the snapshot's.  DB_ERR_NEED_SCHEMA3 without
     * karidns_changes.  0, -1, DB_ERR_RETRY, DB_ERR_NEED_SCHEMA3. */
    int (*current_cursor)(db_conn_t *c, uint64_t *cursor);

    /* One page of the change log after pos (see db_change_pos_t): the log rows after the position, at most `limit` (1..DB_PAGE_MAX) of them,
     * deduplicated per domain within the page (one db_change_entry_t per distinct domain id, in ascending seq of its last row), each with the
     * domain's state (upsert / delete) in the page's snapshot.  One statement, one snapshot.  *more = the page took `limit` log rows, so call
     * again with the same pos; *more == false ends the drain and pos->cursor is the new cursor.  *gap = the log no longer reaches back to the
     * cursor (rows were pruned; SQLite3 also: the log was emptied or the cursor is above its highest seq; PostgreSQL also: a
     * cursor above the server's xmin.  PostgreSQL uses the pruning heuristic of changes_since, so an emptied log is not seen): the caller reconciles with a manifest pass instead (the entries delivered are still valid).  A drain of several
     * pages may deliver a domain in more than one page.
     * PostgreSQL: a transaction that took a lower seq may commit after a later page was read.  Every page reads the transactions at or above
     * the drain's starting cursor (xmin floor), and the cursor the drain ends at is the xmin of its FIRST page's snapshot, so everything that
     * committed after that snapshot is read again by the next drain (duplicates, never losses).  SQLite3: one writer, seq order is commit order.
     * DB_ERR_NEED_SCHEMA3 without karidns_changes.  Needs check_schema() first.  0, DB_STOPPED, -1, DB_ERR_RETRY, DB_ERR_NEED_SCHEMA3. */
    int (*changes_page)(db_conn_t *c, db_change_pos_t *pos, unsigned limit, db_change_entry_cb cb, void *ud, bool *more, bool *gap);
    /* The life of the server (review of #424): a short text that changes when the server may have given out again the xids and seq values of lost
     * commits (a restart, crash recovery, a failover; dns_db_pgsql.c SERVER_EPOCH_SQL).  A cursor taken under another one is not trusted: the caller
     * makes a full pass (the store protocol: it is part of the identity of the database; `store none`: vstate_t.pepoch).  out: at least 17 bytes.
     * NULL (SQLite3: one writer, nothing is lost that was read). */
    int (*server_epoch)(db_conn_t *c, char *out, size_t n);

    /* ----------------------------------------------------------------------------------------------------------------------------
     * 0.6.0 ZoneImporter (M2): write access.  The loader never uses any of this: its connections come from open(), which is read only
     * (PRAGMA query_only / default_transaction_read_only), and a write function on such a connection fails.  A write-capable
     * connection is a separate, explicit mode: open_write().  NULL = the driver cannot write.
     *
     * Call order: open_write, check_schema, (w_begin, <reads and writes>, w_commit | w_rollback)*, close.  Between w_begin() and the
     * end of the transaction the read functions of the zone (find_zone, scan_records, scan_metadata, scan_ext, scan_domain_views,
     * scan_apex) work like inside a snapshot and see the connection's own writes.  Everything is one transaction: a failed call leaves
     * the transaction open (PostgreSQL: aborted) and the caller calls w_rollback().  Every value is bound as a parameter of a
     * prepared / parameterised statement; no value is ever part of the SQL text.  The rows of karidns_changes are written by the
     * triggers of db/karidns_ext.*.sql (a running server picks the change up); nothing here writes that table.  Return values as above
     * (0, -1, DB_ERR_RETRY, DB_ERR_UNAVAILABLE for a table the database does not have).
     * ---------------------------------------------------------------------------------------------------------------------------- */
    /* A write-capable connection (same db_source_t as open()).  PostgreSQL: the session is not default_transaction_read_only and
     * lock_timeout is busy_timeout_ms (0 = 10 s); SQLite3: no query_only, busy_timeout_ms as for open(). */
    int (*open_write)(db_conn_t **c, const db_source_t *src, char *err, size_t errlen);
    /* BEGIN a read-write transaction that holds the zone `zone` (the name as stored in domains.name: lowercase, no final dot) against a
     * concurrent importer: PostgreSQL takes a transaction-level advisory lock on the name (so two importers of a zone that does not
     * exist yet do not both create it) and waits at most lock_timeout, then DB_ERR_RETRY; SQLite3 BEGIN IMMEDIATE (the whole database
     * is the lock) and waits busy_timeout_ms, then DB_ERR_RETRY.  A failed w_begin() leaves no transaction open. */
    int (*w_begin)(db_conn_t *c, const char *zone);
    int (*w_commit)(db_conn_t *c);
    int (*w_rollback)(db_conn_t *c);                 /* also ends an aborted transaction; harmless outside one */
    /* A new `domains` row.  type NULL = NATIVE (what pdnsutil load-zone creates; the type of an existing zone is never changed).
     * *id = domains.id. */
    int (*w_create_zone)(db_conn_t *c, const char *name, const char *type, int64_t *id);
    /* Delete records of the zone, with their karidns_record_tags / karidns_record_tinydns rows (ext rows first: their delete triggers
     * find the zone through the record).  ids NULL: every record of the zone (n ignored); else the n records.id values, which must
     * belong to the zone. */
    int (*w_delete_records)(db_conn_t *c, int64_t domain_id, const int64_t *ids, size_t n);
    /* One row of records (row->id is ignored, ttl / prio / ordername / type may be NULL as in a PowerDNS table; disabled is written as
     * row->disabled); *id = records.id, for the extension rows below. */
    int (*w_insert_record)(db_conn_t *c, int64_t domain_id, const db_record_row_t *row, bool auth, int64_t *id);
    /* karidns_record_tags / karidns_record_tinydns of a record (loc / ecs NULL = none; tinydns loc NULL = none).  DB_ERR_UNAVAILABLE
     * when the database has no extension tables (check_schema() has_ext false). */
    int (*w_insert_tags)(db_conn_t *c, int64_t record_id, const char *loc, const char *ecs);
    int (*w_insert_tinydns)(db_conn_t *c, int64_t record_id, int64_t ttd, const char *loc, bool countdown);
    /* karidns_zone_tagdefs of the zone: delete the rows of `kind` ('location' 'ecs' 'tinydns'; NULL = every kind) named `tag` (ASCII
     * case-insensitive; NULL = every tag), insert one row at the end (definitions are read in insertion order). */
    int (*w_delete_tagdefs)(db_conn_t *c, int64_t domain_id, const char *kind, const char *tag);
    int (*w_insert_tagdef)(db_conn_t *c, int64_t domain_id, const char *kind, const char *tag, const char *cidr);
    /* domainmetadata of the zone: delete every row of this kind (ASCII case-insensitive) / insert one.  No other kind is touched. */
    int (*w_delete_meta)(db_conn_t *c, int64_t domain_id, const char *kind);
    int (*w_insert_meta)(db_conn_t *c, int64_t domain_id, const char *kind, const char *content);
    /* karidns_domain_views: the zone is in this view (a row that exists stays).  DB_ERR_UNAVAILABLE without the table. */
    int (*w_set_view)(db_conn_t *c, int64_t domain_id, const char *view_name);
    /* A row of karidns_reload_requests (PostgreSQL; zone NULL = every zone), written in the transaction, so the request and the data
     * become visible together.  DB_ERR_UNAVAILABLE without the table (and always on SQLite3). */
    int (*w_request_reload)(db_conn_t *c, const char *zone, bool force);
    /* Does the zone have a row in cryptokeys?  (Existence only: the importer never reads key material.) */
    int (*w_zone_has_keys)(db_conn_t *c, int64_t domain_id, bool *has);
    /* The audit log (schema version 3, db/karidns_ext.*.sql; karidns-zone --audit).  Call it on an open_write() connection outside a
     * transaction; it applies to every later w_begin() ... w_commit().  PostgreSQL: summary makes each write transaction begin with
     * SET LOCAL karidns.audit = 'summary' (the audit triggers then log one row per transaction, table and operation instead of one per row; actor is
     * ignored).  SQLite3: when actor is not NULL and the database has the table karidns_audit_actor, each write transaction puts the row
     * (id 1, db_role = actor, no principal) there first and w_commit() deletes it, so that the audit triggers
     * (db/karidns_audit.sqlite3.sql) name the writer; actor is not copied and must stay valid until close(); summary is ignored.
     * -1 on a connection that is read only or inside a transaction. */
    int (*w_set_audit)(db_conn_t *c, bool summary, const char *actor);

    /* ----------------------------------------------------------------------------------------------------------------------------
     * 0.6.0 item C, the signer (karidns-zone import --signer): inside a w_begin() transaction, on an open_write() connection.
     * ---------------------------------------------------------------------------------------------------------------------------- */
    /* records.id and records.auth (NULL counts as true) of every record of the zone, ORDER BY id (scan_records does not carry auth, and the
     * loader's hot path must not pay for a column it never uses).  0, DB_STOPPED (the callback stopped it), -1. */
    int (*w_scan_auth)(db_conn_t *c, int64_t domain_id, db_auth_cb cb, void *ud);
    /* UPDATE one record of the zone: ordername (NULL = SQL NULL) and auth always, content when it is not NULL (the SOA serial: the signer role may
     * change nothing else of a record).  A record that is not in the zone, that the role may not see, or that a concurrent transaction deleted, is
     * DB_ERR_CONFLICT (no row was changed). */
    int (*w_update_record)(db_conn_t *c, int64_t domain_id, int64_t id, const char *content, const char *ordername, bool auth);
    /* The id of what the transaction wrote, for the signer to recognise its own change-log rows: call w_mark() right after w_begin() and w_write_id()
     * before w_commit().  PostgreSQL: the xid8 of the transaction (the xid column of the rows the triggers wrote to karidns_changes), as text; the mark
     * is not used.  SQLite3: the rows of karidns_changes with a seq above the mark (the highest seq when w_mark() was called; a transaction holds the
     * one write lock, so they are all this transaction's): seq_first .. seq_last, both 0 when it wrote none (or there is no karidns_changes).
     * 0, -1. */
    int (*w_mark)(db_conn_t *c, uint64_t *mark);
    int (*w_write_id)(db_conn_t *c, uint64_t mark, db_write_id_t *id);
    /* Delete the n records with these ids of the zone, and nothing else (w_delete_records also deletes the rows of the extension tables first, which the
     * signer role may not write): for DNSSEC records, which have no such rows.  The ids must belong to the zone (a statement says so, as there). */
    int (*w_delete_dnssec)(db_conn_t *c, int64_t domain_id, const int64_t *ids, size_t n);
    /* The signer writes a whole zone in a few statements, not one per row: a statement-level trigger (the change log, the audit summary) fires once
     * per statement.  PostgreSQL: unnest() of arrays, a statement per chunk of rows (at most a few hundred thousand ids, or twenty thousand rows
     * with their text); SQLite3: its row triggers fire per row whatever the statements, so it runs the single-row statements.
     *   w_update_orders  ordername and auth of n records of the zone (DB_ERR_CONFLICT if one is not there)
     *   w_insert_dnssec  n records (DNSSEC records: no id is returned, no extension rows); the rows' ordername, ttl, prio as w_insert_record
     * The next w_begin() of the connection is a REPEATABLE READ transaction when w_set_snapshot(c, true) (PostgreSQL; SQLite3: always one writer): the
     * signer compares the zone and writes in one snapshot, and a concurrent change of a row it writes is DB_ERR_CONFLICT (40001).  Outside a transaction. */
    int (*w_update_orders)(db_conn_t *c, int64_t domain_id, const db_order_t *v, size_t n);
    int (*w_insert_dnssec)(db_conn_t *c, int64_t domain_id, const db_ins_t *v, size_t n);
    int (*w_set_snapshot)(db_conn_t *c, bool on);

    /* ----------------------------------------------------------------------------------------------------------------------------
     * 0.6.0 items D and E: karidns-zone apply.  Inside a w_begin() transaction on an open_write() connection (w_set_actor outside one).
     * ---------------------------------------------------------------------------------------------------------------------------- */
    /* The actor of the next transactions (see db_actor_t); NULL clears it.  The strings are copied.  -1 on a connection that is read only or inside a transaction. */
    int (*w_set_actor)(db_conn_t *c, const db_actor_t *a);
    /* The generation of the zone (karidns_zone_state; 0 when the zone has no row).  DB_ERR_UNAVAILABLE without the table. */
    int (*w_zone_generation)(db_conn_t *c, int64_t domain_id, uint64_t *generation);
    /* Raise the serial of the zone's SOA record.  new_content is the content of the SOA row soa_id with the serial raised (the caller made it by RFC 1982 section 3.1);
     * the row is updated with it.  via_api (PostgreSQL only; SQLite3 ignores it): do it with karidns_auth.bump_serial(), the only way the API role may change an SOA
     * (the function raises the serial itself and new_content is not used); the principal must be set (w_set_actor).  *serial: on entry the serial new_content carries, on
     * return the serial the row has (via_api: the one the function made, which must be the same for the caller to go on). */
    int (*w_bump_serial)(db_conn_t *c, int64_t domain_id, int64_t soa_id, const char *new_content, bool via_api, uint32_t *serial);
    /* Add a row to karidns_zone_versions for the zone; *number is its version (the zone's highest + 1), *id the key for w_insert_version_rrset().  DB_ERR_UNAVAILABLE
     * without the tables.  The RRset rows are lines "<ttl> <TYPE> <rdata>" joined by LF; before / after NULL = the RRset was not there / is not there any more. */
    int (*w_insert_version)(db_conn_t *c, int64_t domain_id, const db_version_t *v, uint32_t *number, int64_t *id);
    int (*w_insert_version_rrset)(db_conn_t *c, int64_t version_id, const char *owner, const char *type, const char *before, const char *after);

    /* ----------------------------------------------------------------------------------------------------------------------------
     * 0.7: statistics after a bulk import.  Optional (NULL = the driver has none to refresh; SQLite3).
     * ---------------------------------------------------------------------------------------------------------------------------- */
    /* Refresh the planner statistics of the records table (until autovacuum's first analyze a freshly filled table has none, and the
     * WebAdmin's RRset queries plan badly).  On an open_write() connection outside a transaction: call it after w_commit().  `changed` is
     * the number of records the caller wrote or removed since its last call (the server's own count may not have them yet).  PostgreSQL:
     * DB_ANALYZE_DENIED when the role may not (it must own the table, or hold MAINTAIN on it on a server >= 17); DB_ANALYZE_NOT_NEEDED when
     * the statistics are fresh (analyzed before, and fewer rows changed since than autovacuum's default trigger, 50 + 10 % of the table);
     * else ANALYZE (SKIP_LOCKED) records: DB_ANALYZE_DONE, or DB_ANALYZE_SKIPPED when another session held a conflicting lock (a running
     * VACUUM or ANALYZE; ANALYZE does not wait for it, and so never cancels an autovacuum).  0 (*res set), -1, DB_ERR_RETRY. */
    int (*w_analyze)(db_conn_t *c, uint64_t changed, db_analyze_t *res);

    /* ---- 0.8 A10: catalog zone producer.  NULL = the driver has none.  Both are reads inside a snapshot, in domain id order. ---- */
    /* The domains whose `catalog` may name the producer (the value of `catalog` is the lower-case name with or without the trailing dot, compared exactly so that the index of the column is used: a value with upper-case letters is not found; the caller decides what belongs to the catalog),
     * each with its apex SOA content (NULL: none enabled) and `options` (NULL if NULL).  The caller keeps only the rows it can use (dns_pdns_reader.c pdns_catalog_add_member()). */
    int (*scan_catalog_members)(db_conn_t *c, const char *producer, db_member_cb cb, void *ud);
    /* domains.catalog of the listed domains (1..DB_IN_MAX ids; a domain that is not there gives no row): who is a member now (the loader's change detection for a catalog) */
    int (*scan_catalogs_in)(db_conn_t *c, const int64_t *ids, size_t n, db_catalog_cb cb, void *ud);
    /* The catalog producer zones (domains.type PRODUCER, any case): id and name (the other members of the row are NULL), in id order.  The loader asks once for each view after it started, to learn
     * which catalogs to watch (a start that resumes at the change log's cursor lists no zone). */
    int (*scan_producers)(db_conn_t *c, db_zone_cb cb, void *ud);
} db_driver_t;

#define DB_IN_MAX 128u        /* the most zones of one scan_*_in call */
#define DB_VIEWS_IN_NAME_MAX (DB_MANIFEST_VIEW_MAX + 1)   /* scan_domain_views_in(), PostgreSQL: the characters of a view_name it hands over */

/* compiled in when the driver is listed in DB_DRIVERS (Makefile) */
#ifdef KARIDNS_DB_SQLITE3
extern const db_driver_t db_driver_sqlite3;
#endif
#ifdef KARIDNS_DB_POSTGRESQL
extern const db_driver_t db_driver_postgresql;
#endif

#endif
