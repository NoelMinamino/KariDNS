#ifndef DNS_ZONE_IMPORT_H
#define DNS_ZONE_IMPORT_H

/*
 * dns_zone_import.h - the ZoneImporter of 0.6.0: a zone file (or a tinydns data file) into a PowerDNS 5.1 database, in one transaction.
 * The command line tool `karidns-zone import` (M3) is a thin shell over this.  Ordinary process code (malloc allowed); the server does not
 * link it.  See planing_0.6.x_zone_import_export.md, sections 5 and 6, for the decisions this implements.
 *
 * What one import does
 *   1. reads the text (a file, "-" = standard input, or text the caller holds) and parses it with the server's parser through
 *      dns_zone_rows.c (the rows: lowercase owners without the dot, MX / SRV priority in prio, signed zones in the PowerDNS PRESIGNED layout,
 *      tags and tinydns attributes for the karidns_* tables);
 *   2. runs the zone checks of `karicheck zone` (dns_zone_lint.c) on it: an error fails the import and nothing is written; a warning is
 *      printed and the import goes on, unless strict (then a warning fails it);
 *   3. in ONE transaction (dns_db_driver.h, open_write): locks the zone against a concurrent importer, finds it or creates it (a new zone is
 *      NATIVE unless a type is given; the type of an existing zone is never changed), applies the serial rule, deletes and inserts rows,
 *      puts the zone in a view, adds a reload request, READS THE ZONE BACK in the same transaction through the loader's path (dns_zone_export.c
 *      zx_read_zone_ex(): dns_pdns_reader.c, the checks of `karicheck db`, and the size limits of the server) and commits only when the loader
 *      would load what was written (a merge that put a CNAME beside other data, an ALIAS beside an A record, a zone over max-records: refused,
 *      rolled back).  A dry run does the same.  Any error rolls back: nothing is written.
 *
 * Modes
 *   ZI_REPLACE (default)  the records of the zone are replaced by the file's; the metadata the importer owns (PRESIGNED, NSEC3PARAM,
 *                         X-KARIDNS-FORMAT) and the zone's tag definitions are replaced too; every other domainmetadata row is kept.
 *   ZI_MERGE              RRset merge: every (owner, type) of the file replaces that RRset of the database; the other RRsets are kept.  The
 *                         owned metadata the file declares replaces the database's (what the file does not declare is kept); the tag
 *                         definitions the file makes replace those of the same kind and tag.
 *   types                 limits either mode to records of these types (both the rows deleted and the rows inserted); metadata and tag
 *                         definitions are then not touched.  (The signer has its own mode, below.)
 *   dry_run               everything but the commit (the transaction is rolled back) and the same report.
 * The report (zi_report_fn) names every RRset the import adds ('+'), replaces with other data ('~') or deletes ('-'), in owner, type order.
 *
 * Signer mode (0.6.0 item C, o.signer; docs/karidns-zone.md "import --signer"): the file is the zone as dnssec-signzone signed it, made from an export
 * of the zone; the import writes what the signer owns and nothing else, in one transaction, with the rights of the signer role alone:
 *   - the RRSIG, NSEC, NSEC3, NSEC3PARAM and DNSKEY records of the database are replaced by the file's (CDS and CDNSKEY are not touched), as the PowerDNS
 *     presigned layout stores them (dns_zone_rows.c: no NSEC / NSEC3 / NSEC3PARAM rows, the chain is rebuilt by the reader);
 *   - the SOA must be the database's but for the serial, which must be greater (RFC 1982); it is written with UPDATE;
 *   - every other record of the file must equal the database's (owner, type, TTL, priority, content): else nothing is written and the status is
 *     ZI_CHANGED ("the zone changed since the file was made": the signer signs again);
 *   - the ordername and auth of the other records (and of the empty non-terminals the database holds) are set as a presigned zone has them, with UPDATE
 *     where they differ;
 *   - the metadata PRESIGNED=1, NSEC3PARAM (none for NSEC) and X-KARIDNS-SIGNER=1.
 * The result has the new serial, the counts, the earliest RRSIG expiration of the zone after the write and the id of the write (dns_db_driver.h,
 * w_write_id).  Not with mode merge, types, a serial rule other than grow, a view, a zone type or a tinydns file (zi_open refuses them).
 *
 * Serial (RFC 1982): for an existing zone whose SOA is written, the new SOA serial must be greater than the one in the database (the serial
 * the zone list shows: the enabled SOA at the apex), else the import fails (ZI_SERIAL_GROW); ZI_SERIAL_INCREMENT writes database serial + 1;
 * ZI_SERIAL_KEEP writes the file's serial as it is (a restore).  A new zone takes the file's serial.
 *
 * Messages go through dns_diag (zmsg_t NULL) with the codes of dns_diag_codes.h (db.import.*, and zone.* / io.* from the checks and the
 * input), or to the zmsg_t of the options.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "dns_db_driver.h"
#include "dns_zone_changes.h"
#include "dns_zone_lint.h"
#include "dns_zone_msg.h"

typedef enum { ZI_REPLACE = 0, ZI_MERGE } zi_mode_t;
typedef enum { ZI_SERIAL_GROW = 0, ZI_SERIAL_INCREMENT, ZI_SERIAL_KEEP } zi_serial_t;

/* what: '+' the RRset is new, '-' it is deleted, '~' it is replaced with other data.  type "ENT" is an empty non-terminal row. */
typedef void (*zi_report_fn)(void *ud, char what, const char *owner, const char *type);

typedef struct {
    const db_driver_t *drv;             /* needs open_write (the SQLite3 and PostgreSQL drivers have it) */
    db_source_t src;                    /* the same fields as for the loader; busy_timeout_ms is how long a second importer waits for the zone */
    zi_mode_t mode;
    zi_serial_t serial;
    const char *const *types;           /* record types that limit the import (ASCII case-insensitive), ntypes of them; NULL / 0: no limit */
    size_t ntypes;
    bool dry_run;
    bool signer;                        /* import --signer (see "Signer mode" above) */
    time_t now;                         /* signer mode: the time the 32 bit RRSIG expiration is put near (RFC 4034 3.1.5); 0 = the time of the call (tests set it) */
    bool strict;                        /* a warning of the zone checks fails the import */
    bool reload;                        /* also add a row to karidns_reload_requests (PostgreSQL); a warning when the table is missing */
    const char *view;                   /* NULL, or the view (karidns_domain_views) the zone is put in */
    const char *zone_type;              /* domains.type of a NEW zone: NATIVE (NULL), MASTER, SLAVE, PRODUCER or CONSUMER */
    const char *const *file_zones;      /* names of the zones the server configuration serves from files (D-PRIO); only for the warning */
    size_t nfile_zones;
    /* What the server applies to a database zone of the view (the options of karidns.conf: zone_vopts_effective() / zone_limits_effective() of
     * the view, the tag definitions of options { }); all zero = the server's defaults (no limit, every check keeps its default severity).  The
     * checks run on the file and, with the limits, on the zone read back from the database before the commit. */
    const uint8_t *chk;                 /* the check-* severities, ZC_N values of CHK_* (zone_veff_t.chk); NULL: every check keeps its default */
    uint8_t chk_names;                  /* check-names of a primary zone (zone_veff_t.chk[ZC_NAMES_PRIMARY]) */
    const ecs_tag_def_t *ecs_tags;      /* options { ecs-tags } / { location-tags }: used when the zone defines none of its own */
    int n_ecs_tags;
    const ecs_tag_def_t *loc_tags;
    int n_loc_tags;
    zone_limits_t limits;               /* max-records, max-records-per-type, max-types-per-name, max-zone-ttl; 0 = no limit */
    size_t max_input_records;           /* apply --max-records: the records the change file or zone text may hold (0 = no limit); the parser stops at its
                                         * backstop, the exact count is taken after the records out of the zone are dropped */
    pdns_opts_t reader;                 /* default-ttl, max-zone-records and max-zone-bytes of options { database { } } for the read-back; zero = the loader's defaults */
    bool snapshot;                      /* every write transaction is REPEATABLE READ (PostgreSQL): a row that another session changed after the tool read the zone is a conflict (apply, signer) */
    bool audit_summary;                 /* the audit log (schema version 3): PostgreSQL logs one row per statement and table instead of one per row */
    const char *audit_actor;            /* SQLite3: the db_role of the row of karidns_audit_actor each write transaction carries (NULL: no row); must outlive the import */
    zi_report_fn report;                /* NULL: no report */
    void *report_ud;
    zmsg_t msg;                         /* where the messages go; zero: dns_diag */
} zi_opts_t;

/* The text to import: text (len bytes; copied, may not contain NUL) when set, else the file path ("-" = standard input, at most 64 MiB).
 * path also names the text in messages.  Standard input and memory text have no directory: $INCLUDE is refused. */
typedef struct {
    const char *path;
    const char *text;
    size_t len;
    time_t mtime;                       /* tinydns: the SOA serial of a . line (0: now); a file's own mtime is used */
} zi_input_t;

/* One RRset that an import or an apply changes (zi_result_t.items): what '+' (new) '~' (replaced with other data) '-' (deleted); owner lower case without the final dot;
 * type upper case; before / after: the RRset as canonical lines "<ttl> <TYPE> <rdata>" joined by LF (dns_zone_text_rrset_lines()), NULL = it was not there / is not there
 * any more.  Only an apply makes them; an import makes them for the zone versions when the database has the tables and the change is not too big. */
typedef struct {
    char what;
    char *owner, *type, *before, *after;
} zi_change_t;

typedef struct {
    char zone[DNS_NAME_TEXT_SIZE];      /* domains.name: lowercase, no final dot */
    int64_t domain_id;
    bool created;                       /* the zone did not exist */
    bool committed;
    bool dry_run;
    size_t rrsets_added, rrsets_replaced, rrsets_deleted;
    size_t records_inserted, records_deleted;
    bool has_old_serial;                /* the database had an SOA */
    uint32_t old_serial, new_serial;    /* new_serial: the SOA written (0 when none) */
    bool wrote_soa;
    size_t warnings;                    /* of the zone checks */
    /* signer mode: records_inserted / records_deleted count the DNSSEC records, rrsets_* the DNSSEC RRsets; old_serial / new_serial / wrote_soa as above */
    size_t rows_updated;                /* records whose ordername / auth (the SOA: also the serial) were updated */
    bool has_expire;
    time_t min_expire;                  /* the earliest RRSIG expiration of the zone after the write (RFC 4034 3.1.5: 32 bit serial number arithmetic, put near now) */
    bool has_write_id;
    db_write_id_t write_id;             /* dns_db_driver.h w_write_id() */
    /* karidns-zone apply, and the versions an import writes (items D and E) */
    bool has_generation;
    uint64_t generation;                /* the zone's generation when the transaction began (0: a new zone) */
    uint64_t generation_after;          /* ... and before the commit (what the version row has) */
    bool serial_bumped;                 /* the SOA serial was raised by 1 because the change set changed the zone and wrote no SOA */
    bool has_version;
    uint32_t version;                   /* the version row written (also by a dry run, which rolls it back) */
    bool delta_complete;                /* the RRset rows of the version were written (false: more than 10000 RRsets, or no version tables) */
    zi_change_t *items;                 /* the RRsets changed, in owner, type order; free with zi_result_free() */
    size_t n_items;
    uint64_t records_before, records_after;     /* enabled records of the zone the session could see, before and after (empty non-terminals not counted) */
} zi_result_t;

void zi_result_free(zi_result_t *res);        /* the items of an apply; harmless on any other result */


typedef enum { ZI_OK = 0, ZI_FAIL = 1, ZI_BUSY = 2, ZI_CHANGED = 3 } zi_status_t;      /* ZI_BUSY: another importer holds the zone; try again.  ZI_CHANGED: signer mode, the zone's data differs from the file's: nothing was written */

typedef struct zi_s zi_t;

/* Validate the options, open the database for writing and check its schema.  NULL (a message was given) on failure.  Pointers in o (view,
 * zone_type, file_zones, src) must stay valid until zi_close(). */
zi_t *zi_open(const zi_opts_t *o);
void zi_close(zi_t *z);

/* ---------------------------------------------------------------------------------------------------------------------------------------------------
 * karidns-zone apply (0.6.0 items D and E; docs/karidns-zone.md "apply"): a change file (dns_zone_changes.h) instead of a zone file.
 *
 * The RRsets that have rr lines REPLACE those of the zone, the RRsets of the delete lines are deleted (the RRset merge of --mode merge, with deletes); nothing else
 * of the zone is touched.  The rr lines go through the zone checks of `karicheck zone` exactly as `import --mode merge` does (a part of a zone is not judged by the
 * SOA, NS and glue it lacks), the transaction writes the change, raises the SOA serial by one when the change set changed the zone and wrote no SOA of its own
 * (serial ZI_SERIAL_INCREMENT; the API's role does it through karidns_auth.bump_serial()), reads the zone back through the loader's reader, writes the version row
 * and its RRset rows (item E), and commits - or rolls back for a dry run.  The result has the generation of the zone (karidns_zone_state) and the RRsets changed
 * with their records before and after.  ZI_CHANGED: the zone is not at expect_generation, or a concurrent writer changed a row the transaction wrote (PostgreSQL:
 * REPEATABLE READ, SQLSTATE 40001).  ZI_BUSY: another importer holds the zone.
 * --------------------------------------------------------------------------------------------------------------------------------------------------- */
typedef struct {
    const char *zone;                   /* the zone as the change file names it: lower case with the final dot (pdns_canonical_zone_name()) */
    const zc_changes_t *changes;        /* the change file; or NULL with zone_text */
    const char *zone_text;              /* instead of a change file: the zone as BIND zone-file text (len bytes; standard-input rules: no $INCLUDE).  Its RRsets are merged like
                                         * rr lines; plain records only (no DNSSEC data, no location / ECS tags, no tinydns attributes: refused); the apex SOA of an existing
                                         * zone is left alone when the text's differs from it in the serial only */
    size_t zone_text_len;
    bool delete_others;                 /* zone_text, existing zone: also delete the RRsets the text does not have (not the apex SOA, not the DNSSEC records of a signer zone) */
    bool create;                      /* the zone must not exist and is made (domains.type from the options): the rr lines are the whole zone (checked as a whole zone) */
    bool have_expect;
    uint64_t expect_generation;         /* the transaction fails with ZI_CHANGED unless the zone has this generation */
    bool readback_changed;              /* read back only the rows of the changed RRsets, not the whole zone (the commit run of the API: the check run, at the same generation,
                                         * has checked the whole zone; row level security shows the API's session only a part of it) */
    bool api_serial;                    /* raise the serial with karidns_auth.bump_serial() (PostgreSQL, the role of the API; needs the principal) */
    db_actor_t actor;                   /* the principal and the change set (the audit log and the version row name them) */
    const char *kind;                   /* the kind of the version row: edit (NULL), template, import, rollback (create is chosen by the create flag) */
    const char *comment;                /* NULL, or at most 1024 octets */
    uint32_t rollback_of;               /* 0, or the version a rollback restores */
    const char *shown;                  /* the name of the change file in messages */
} zi_apply_in_t;

/* Apply the change set.  res (not NULL) has the generation, the version and the items; free it with zi_result_free().  ZI_OK, ZI_FAIL, ZI_BUSY, ZI_CHANGED. */
int zi_apply_changes(zi_t *z, const zi_apply_in_t *in, zi_result_t *res);

/* One zone from a BIND zone file.  zone: its name (NULL: the owner of the first SOA).  res may be NULL.  ZI_OK, ZI_FAIL, ZI_BUSY, ZI_CHANGED. */
int zi_import_zone(zi_t *z, const zi_input_t *in, const char *zone, zi_result_t *res);

/* The zones of a tinydns data file, each in a transaction of its own: zone, or every zone with an SOA (. or Z line) when zone is NULL (the
 * "--all" case).  A zone that fails does not stop the others.  fn (may be NULL) is called once per zone with its result and status.  The
 * return value is ZI_OK when every zone was imported, else the highest status of the failed ones. */
typedef void (*zi_result_fn)(void *ud, const zi_result_t *res, int status);
int zi_import_tinydns(zi_t *z, const zi_input_t *in, const char *zone, zi_result_fn fn, void *ud);

#endif
