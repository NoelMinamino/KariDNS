#ifndef DNS_PDNS_READER_H
#define DNS_PDNS_READER_H

/*
 * dns_pdns_reader.h - PowerDNS 5.1 reader core (beta design 3.1-3.5, milestone B2).
 *
 * Turns the rows of one PowerDNS zone (domains.name, records, domainmetadata) into a parsed zone_arena_t, the list of
 * empty non-terminals, the zone flags, the settings text and, on request, the KDB1 messages of dns_db_stream.h.
 * No DB driver, no I/O: the caller (a driver callback in karidns-dbloader / karicheck, or a test) hands over rows
 * that are already in memory.  Ordinary process code (malloc allowed, the server's no-allocation and sandbox rules do not apply); every
 * byte of every row is untrusted DB content.
 *
 * How a zone is converted (design 3.4): each enabled row becomes one zone-file line under "$ORIGIN ."
 *     <owner>. <ttl> IN <TYPE> [<prio>] <content>
 * and the text is parsed by parse_zone_fast().  PowerDNS stores absolute names without the trailing dot, which is a
 * name relative to the root, so $ORIGIN . makes every relative name in `content` absolute exactly as PowerDNS
 * means it.  One row = one line = one record, so parser errors map back to records.id.
 *
 * Row rules (design 3.3), in the order they are applied:
 *   1. disabled                          skipped (before every other check)
 *   2. type NULL                         empty non-terminal: no RR; (name, ordername) kept in z->ents (B5)
 *   3. type token                        letters, digits, '-', first character a letter, <= 32.  ALIAS and LUA (B9a, design 3.6b) are
 *                                        accepted: the zone parser makes them TYPE65401 / TYPE65402 as PowerDNS transfers them; an ALIAS
 *                                        beside an A / AAAA RRset or in a zone with DNSSEC records, and domainmetadata
 *                                        ENABLE-LUA-RECORDS=1, fail the zone
 *   4. owner                             not empty; the zone name or below it at a label boundary (compared in C,
 *                                        never with SQL collations); safe as a zone-file token
 *   5. ttl                               NULL -> opts.default_ttl (one aggregated warning per zone); outside
 *                                        0..2^31-1 -> error
 *   6. prio                              MX with 1 content field / SRV with 3: the prio is prepended (NULL = 0,
 *                                        must be 0..65535); MX with 2 / SRV with 4 fields and prio != 0: error
 *                                        (ambiguous); any other type with prio != 0: warning, ignored
 *   7. content                           must not be empty; line-safety rules below
 *   8. after parsing                     a PRESIGNED zone gets the NSEC3PARAM / NSEC3 / NSEC RRs PowerDNS does not store
 *                                        (dns_presigned.h, design 3.6); every record is written in uncompressed wire form and read back with the decoder
 *                                        the Backend uses for a transferred zone (parse_resource_record); one it refuses (the zone parser itself refuses
 *                                        such generic RDATA since D15-2; this is defence in depth) fails the zone with its records.id, as
 *                                        does a record whose RDATA does not fit the 65,535 octets of a record
 *
 * Line-safety rules (pdns_text_check(); RFC 1035 5.1 master file format, and the tokenizer of dns_zone_parser.c
 * which is what decides): a stored value must not be able to end its own line, hide the rest of the line, start a
 * directive, open a group that spans lines, or swallow the newline that follows it.  Rejected:
 *   - NUL, LF, CR and every other control character except TAB (0x01-0x08, 0x0B-0x1F, 0x7F)
 *   - ';' outside quotes and outside a backslash escape (starts a comment: RFC 1035 5.1)
 *   - a content that starts with '$' (directive: $ORIGIN, $TTL, $INCLUDE, $GENERATE, ...)
 *   - an unbalanced '"' (a quoted string must be closed on its line), unbalanced or nested '(' ')' outside quotes
 *     (a '(' opens a group in which newlines are blanks: the next row would become part of this one)
 *   - a trailing lone backslash (the tokenizer would take the line terminator as the escaped character)
 *   - a bare "@" token (zone-file shorthand for the origin; here the origin is the root, which is not what the
 *     PowerDNS content means)
 * Backslash escapes are followed exactly as the tokenizer does ('\' takes the next character literally).  Owners
 * additionally must not contain whitespace, '"', '(' or ')' at all, and are written back in the canonical form of
 * dns_name_normalize().  Rows are written by this code only: nothing of a row's text reaches another line.
 *
 * Errors: every failure names the zone and the records.id (first failing row; one failing row fails the whole
 * zone, design D7).  Warnings are collected in z->warnings and are never fatal.
 *
 * String lifetime: the strings of a row are copied at once (into the text buffer or the entry list); the caller
 * may free its row as soon as pdns_zone_add_record() returns.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "dns_wire.h"
#include "dns_zone_parser.h"
#include "dns_db_stream.h"
#include "dns_presigned.h"
#include "dns_zone_image.h"

/* ------------------------------------------------------------------ row structs (design 2.1) */
/* bad: NULL, or why a cell of the row is no value (the table, the row id and the column), valid until the callback returns; that cell is NULL or 0 in the row.  Only a connection that was opened with
 * db_source_t.bad_rows gets such a row; every driver sets the member.  The readers below (pdns_zone_add_*()) do not look at it: the caller refuses the zone of the row. */
typedef struct {                                /* one row of `domains` with its apex SOA */
    int64_t id;
    const char *name;                           /* as stored (lowercase, no trailing dot) */
    const char *type;                           /* NATIVE MASTER SLAVE PRODUCER CONSUMER */
    const char *master;                         /* NULL if NULL */
    const char *catalog;                        /* NULL if NULL */
    const char *soa_content;                    /* NULL when the zone has no enabled apex SOA */
    const char *bad;                            /* (below) */
} db_zone_row_t;

typedef struct {                                /* one row of `records` */
    int64_t id, ttl, prio;
    bool ttl_null, prio_null, disabled;
    const char *name, *type, *content, *ordername;   /* type NULL = ENT row; ordername NULL if NULL */
    const char *bad;
} db_record_row_t;

typedef struct { int64_t domain_id; const char *kind, *content, *bad; } db_meta_row_t;
/* B8: rows of the extension tables (design 3.7).  karidns_record_tags: record_id -> location_tag, ecs_tag (NULL or "" = no tag).
 * karidns_record_tinydns: record_id -> ttd (unix time of the TAI64 time stamp; NULL = none), loc (1-2 characters, NULL = none),
 * countdown (a ttd that is the expiry of a countdown TTL).  karidns_zone_tagdefs: kind 'location' | 'ecs' | 'tinydns', tag,
 * cidr; the rows of a zone are given in table order (the order of the definitions in a zone file: the first tag that matches wins). */
typedef struct { int64_t record_id; const char *location_tag, *ecs_tag, *bad; } db_tag_row_t;
typedef struct { int64_t record_id; bool ttd_null; int64_t ttd; const char *loc; bool countdown; const char *bad; } db_tinydns_row_t;
typedef struct { const char *kind, *tag, *cidr, *bad; } db_tagdef_row_t;
/* pos: where the row is in the order that the cursor of changes_max() / changes_since() is in (0.6.0 item C): SQLite3 the seq (the cursor is the highest seq, a row is read by a snapshot whose cursor is >= pos); PostgreSQL the xid8 of the
 * transaction that wrote the row (the cursor is the xmin of a snapshot: the row is in every snapshot whose xmin is > pos) */
typedef struct { uint64_t seq; int64_t domain_id; uint64_t pos; } db_change_row_t;
/* Strings in rows stay valid until the callback returns (zero copy from sqlite3_column_text / PQgetvalue).  They
 * are C strings: a driver must reject (or never pass) a value that has an embedded NUL (sqlite3_column_bytes() !=
 * strlen()); pdns_text_check() rejects NUL for callers that have a length. */

/* ------------------------------------------------------------------ limits */
#define PDNS_DEFAULT_TTL 3600u
#define PDNS_MAX_TTL 2147483647u                /* RFC 2181 8 / RFC 8767 4: 2^31 - 1 */
#define PDNS_MAX_CONTENT (1u << 20)             /* bytes of one records.content */
#define PDNS_MAX_TYPE_LEN 32
#define PDNS_MAX_META_ROWS 65536
#define PDNS_MAX_META_CONTENT 4096
#define PDNS_MAX_SETTINGS 65535                 /* a KDB1 TLV length is a u16 */
#define PDNS_MAX_WARNINGS 64                    /* kept; further ones are counted in warnings_dropped */
#define PDNS_ERR_LEN 600

typedef struct {
    uint32_t default_ttl;       /* for a NULL records.ttl; 0 = PDNS_DEFAULT_TTL (an explicit TTL 0 cannot be a default) */
    uint64_t max_records;       /* max-zone-records: RRs of the zone (the SOA once: the n_rrs of the zone image = ZONE_BEGIN rr_count), and,\n                                   separately, enabled rows incl. ENT rows; 0 = KDB_DEFAULT_MAX_ZONE_RECORDS */
    uint64_t max_text_bytes;    /* generated zone text; 0 = 4 GiB */
    uint64_t max_zone_bytes;    /* the size of the zone image; 0 = KDB_DEFAULT_MAX_ZONE_BYTES */
} pdns_opts_t;

typedef struct { int64_t row_id; char *name; char *ordername; } pdns_ent_t;   /* name canonical absolute; ordername NULL if NULL */

/* zone flags */
#define PDNS_F_PRESIGNED 0x1u   /* domainmetadata PRESIGNED = 1 */
#define PDNS_F_TINYDNS 0x2u     /* domainmetadata X-KARIDNS-FORMAT = tinydns (tinydns zones are encoded in B8) */

typedef struct {
    char kind[65];
    char *content;
} pdns_meta_t;

typedef struct { size_t defs_cap; int last_cap; } pdns_defs_cap_t;

typedef struct pdns_zone_s {
    /* ---- input state (private) */
    char name[DNS_NAME_TEXT_SIZE];  /* canonical absolute zone name */
    pdns_opts_t opts;
    char *text;                     /* the generated zone text, "$ORIGIN .\n" first */
    size_t text_len, text_cap;
    size_t *line_off;               /* [i] = offset of the line of enabled record row i */
    int64_t *line_id;               /* [i] = records.id of that row (0 for a record added by presigned_rebuild()) */
    size_t *ord_off;                /* [i] = 1 + offset of the row's ordername in ord_pool, 0 = NULL (kept for the presigned checks) */
    char *ord_pool;
    size_t ord_len, ord_cap;
    char *text2;                    /* NSEC3 / NSEC lines synthesized by presigned_rebuild(); the arena points into them */
    size_t n_rows, rows_cap;        /* rows that became a line */
    uint64_t n_seen;                /* enabled rows incl. ENT rows (against max_records) */
    pdns_meta_t *meta;
    size_t n_meta, meta_cap;
    size_t n_soa;
    int64_t soa_row_id;
    size_t soa_row_index;           /* index among the rows that became lines */
    uint64_t n_null_ttl, n_prio_ignored;
    int64_t first_null_ttl_id, first_prio_ignored_id;
    bool finished;

    /* ---- B8: the Extended AXFR attributes (design 3.6a, 3.7), checked when added, attached to the records by pdns_zone_finish() */
    struct pdns_tagrow { int64_t id; char *loc, *ecs; } *tags;
    size_t n_tags, tags_cap;
    struct pdns_tdrow { int64_t id; int64_t ttd; char loc[2]; bool countdown; } *tdns;
    size_t n_tdns, tdns_cap;
    ecs_tag_def_t *loc_defs, *ecs_defs;       /* $LOCATION-TAG / $ECS-SUBNET-TAG; at finish they move into arena.bind_*_tags */
    int n_loc_defs, n_ecs_defs;
    pdns_defs_cap_t loc_cap, ecs_cap;         /* the room in those arrays and in the CIDR list of the last definition (growth by doubling) */
    tinydns_location_entry_t *locs;           /* the %% lines; at finish they move into arena.locations */
    int n_locs;
    size_t n_def_rows;

    /* ---- result (valid after pdns_zone_finish() returned 0) */
    zone_arena_t arena;             /* parsed, build_zone_index(false) done; arena.records[i] is row i of the text */
    bool arena_ready;
    size_t soa_index;               /* index of the apex SOA in arena.records */
    uint32_t serial;                /* SOA serial */
    uint32_t flags;                 /* PDNS_F_* */
    pdns_ent_t *ents;               /* empty non-terminals, in records.id order */
    size_t n_ents, ents_cap;
    char *settings;                 /* settings text (design 3.5), "" when the metadata give none */
    char profile[256];              /* X-KARIDNS-PROFILE, "" if none */
    uint8_t zkind;                  /* B7b: KDB_ZK_PRIMARY (0, rows), KDB_ZK_SECONDARY (SLAVE) or KDB_ZK_CATALOG (CONSUMER): no rows */
    char *master;                   /* B7b: domains.master of such a zone (private copy) */
    bool summary;                   /* D1a milestone 4: only the directory entry of a primary zone (serial, SOA timers, settings, flags): no rows */
    uint32_t sum_serial, sum_refresh, sum_retry, sum_expire;
    bool sum_timers;
    char *sum_apex;                 /* D1a step 6: the apex of the summary, one block: mname NUL rname NUL the NS names separated by LF NUL (pdns_zone_set_apex()) */
    const char *sum_mname, *sum_rname, *sum_ns;
    uint32_t sum_minimum, sum_soa_ttl, sum_ns_ttl;
    const uint8_t *sum_glue;        /* the glue of the apex (tag 21 of ZONE_BEGIN), inside sum_apex; NULL / 0: none */
    size_t sum_glue_len;
    uint8_t *sum_naddr;             /* D1a step 7: the addresses of the NS targets outside the zone (tag 22 of ZONE_BEGIN), malloc; NULL / 0: none (pdns_zone_set_notify_addrs()) */
    size_t sum_naddr_len;
    char *nsec3param;               /* NSEC3PARAM metadata (first row), NULL if none */
    presigned_mode_t presigned_mode;   /* PS_NSEC3 / PS_NSEC: the chain was rebuilt; PS_NONE: served as stored */
    size_t n_synth;                 /* records presigned_rebuild() added at the end of arena.records */
    bool has_ext;                   /* B8: the zone carries Extended AXFR records (tags, tag definitions, tinydns attributes or locations) */

    /* ---- diagnostics */
    char **warnings;
    size_t n_warnings;
    size_t warnings_dropped;
    bool failed;
    bool cname_beside;              /* 0.8: ... and the only fault of the zone is a CNAME beside other data (pdns_zone_finish_rows()) */
    int64_t error_row_id;           /* valid if error_has_row */
    bool error_has_row;
    char error[PDNS_ERR_LEN];       /* "zone 'x.test.' records.id 12: reason" */
} pdns_zone_t;

/* A new zone.  zone_name is domains.name (with or without the trailing dot).  NULL on out of memory; a zone name
 * that cannot be used (empty, root, bad escape, label or name too long) gives a zone that is already failed
 * (z->failed, z->error), so callers have one error path. */
pdns_zone_t *pdns_zone_new(const char *zone_name, const pdns_opts_t *opts);
void pdns_zone_free(pdns_zone_t *z);
/* The canonical absolute name pdns_zone_new() gives a zone called dbname (domains.name); false if that would be a failed zone
 * (empty, root, bad escape, label or name too long).  out: DNS_NAME_TEXT_SIZE bytes. */
bool pdns_canonical_zone_name(const char *dbname, char out[DNS_NAME_TEXT_SIZE]);

/* B7b: make the zone a SLAVE (kind KDB_ZK_SECONDARY) or a CONSUMER (KDB_ZK_CATALOG) before pdns_zone_finish(); master is
 * domains.master (NULL if the column is NULL).  Rows of `records` are then not needed (pdns_zone_add_record() is not called
 * by the loader); pdns_zone_finish() only converts the metadata and puts `masters { ... };` (every address of domains.master,
 * PowerDNS syntax ip, ip:port, [ip]:port, comma separated) in front of the settings text, and fails a zone without a usable
 * master.  Returns -1 on out of memory. */
int pdns_zone_set_secondary(pdns_zone_t *z, uint8_t kind, const char *master);

/* D1a milestone 4 (design 3.3, 6.3): make a primary zone a summary before pdns_zone_finish(): the part of it the Backend keeps in its zone
 * directory when the data is not in memory.  No rows are needed (pdns_zone_add_record() is not called); pdns_zone_finish() converts the
 * metadata into the settings text and the flags, and pdns_zone_encode_kdb() writes ZONE_BEGIN (KDB_ZF_SUMMARY, rr_count 0, a zero digest,
 * the serial and the SOA timers given here) and ZONE_END, no image, and never calls the digest gate.  serial and timers are those of the
 * zone's SOA as the loader read them from the zone list. */
void pdns_zone_set_summary(pdns_zone_t *z, uint32_t serial, bool has_timers, uint32_t refresh, uint32_t retry, uint32_t expire);

/* The order of the rows is part of the contract with the drivers (their ORDER BY clauses; dns_db_sqlite3.c, dns_db_pgsql.c):
 *   records            records.id (a bulk scan: domain_id, id); the generated lines and the digest follow it
 *   domainmetadata     id (rows of one kind are used in this order)
 *   karidns_zone_tagdefs   table order (rowid / id): the first tag that matches wins, and the consecutive rows of one tag are one definition
 *                      (pdns_zone_add_tagdef() starts a new definition when the tag changes; rows of one tag that are not adjacent become two)
 *   karidns_record_tags / _tinydns, karidns_domain_views   any order
 * One row of `records` (the driver passes them in records.id order).  0 = accepted or skipped; -1 = the zone has
 * failed (z->error says why, also for an out of memory; later calls return -1 at once, so a driver callback can stop its scan).
 * A zone made secondary (pdns_zone_set_secondary()) takes no rows: that is a failure of the caller. */
int pdns_zone_add_record(pdns_zone_t *z, const db_record_row_t *row);
/* One row of `domainmetadata` (domain_id is ignored).  Rows of one kind are used in the order given. */
int pdns_zone_add_meta(pdns_zone_t *z, const db_meta_row_t *row);
/* B8: one row of karidns_record_tags / karidns_record_tinydns / karidns_zone_tagdefs (before pdns_zone_finish(); any order relative to the
 * records).  A tag name is 1-63 printable characters without blanks ("none" and "default" are the zone file's way to clear a tag,
 * so they are no names); a tag definition CIDR must parse; a tinydns location definition is an IPv4 prefix; a countdown needs a ttd.
 * 0 = accepted (a row without any attribute is skipped); -1 = the zone has failed (z->error). */
int pdns_zone_add_tags(pdns_zone_t *z, const db_tag_row_t *row);
int pdns_zone_add_tinydns(pdns_zone_t *z, const db_tinydns_row_t *row);
int pdns_zone_add_tagdef(pdns_zone_t *z, const db_tagdef_row_t *row);
/* Parse, check and index.  0 = ok (result fields valid); -1 = failed.  Call once. */
int pdns_zone_finish(pdns_zone_t *z);
/* The same for one who reads the records of a zone that need not be one the server loads (a check that names every such owner, the RRsets of a change): 0 also when a CNAME beside other data is all that is wrong */
int pdns_zone_finish_rows(pdns_zone_t *z);

/* ------------------------------------------------------------------ helpers */
/* Third field of an SOA content: strict decimal digits only, <= 2^32 - 1.  Fields are separated by blanks; the
 * content may have leading / trailing blanks.  false if there are fewer than 3 fields or the serial is not valid.  Only the one-line
 * form is read (PowerDNS stores it so); a parenthesised multi-line SOA text of a zone file is not accepted. */
bool pdns_soa_serial(const char *content, uint32_t *serial);
/* The refresh, retry and expire (fields 4..6) of an SOA content, with the same rules.  false if a field is missing or not a number. */
bool pdns_soa_timers(const char *content, uint32_t *refresh, uint32_t *retry, uint32_t *expire);
/* D1a step 6: the two names (canonical absolute) and the minimum (field 7) of an SOA content.  false if one is missing or not valid. */
bool pdns_soa_apex(const char *content, char mname[DNS_NAME_TEXT_SIZE], char rname[DNS_NAME_TEXT_SIZE], uint32_t *minimum);
/* D1a step 6: the target of an NS record as the Backend gets it: a canonical absolute name.  false if it is not a name. */
bool pdns_apex_name(const char *raw, char out[DNS_NAME_TEXT_SIZE]);
/* The value of a PRESIGNED metadata row: is the zone presigned?  The rule of the zone body and of its summary (karidns-dbloader fetch_summary()): only the first
 * PRESIGNED row of a zone counts (in domainmetadata.id order, as the drivers read them; a row of more than PDNS_MAX_META_CONTENT octets is no row), and its content,
 * blanks (space, TAB) around it ignored, is "1". */
bool pdns_presigned_value(const char *content);
/* D1a step 6: give a summary (pdns_zone_set_summary()) the apex of the zone: the SOA's names and minimum, the TTLs (RFC 2181 8: at most 2^31 - 1, larger values are
 * rounded down), the NS targets, canonical absolute names separated by LF (1..KDB_APEX_NS_MAX of them), and the glue (glue_len octets, the records of tag 21 of
 * ZONE_BEGIN; none when 0).  Everything is copied.  -1: out of memory. */
int pdns_zone_set_apex(pdns_zone_t *z, const char *mname, const char *rname, uint32_t minimum, uint32_t soa_ttl, uint32_t ns_ttl, const char *ns_lf,
                       const uint8_t *glue, size_t glue_len);
/* D1a step 7: give the summary the addresses of its NS targets that are outside the zone (records of tag 22 of ZONE_BEGIN: ns index u8 | type u8 | address; sent only
 * with an apex).  Copied; len 0 drops them.  -1: out of memory. */
int pdns_zone_set_notify_addrs(pdns_zone_t *z, const uint8_t *naddrs, size_t len);
/* D1a step 6 (in-zone glue): the address of an A (type 1) or AAAA (type 28) record as the octets of its RDATA (RFC 1035 3.4.1, RFC 3596 2.2): 4 or 16, 0 if the
 * text is not an address of that kind. */
size_t pdns_apex_addr(uint16_t type, const char *content, uint8_t out[16]);

/* The line-safety rules above on s[0..len).  is_owner: the stricter owner rules.  Returns NULL if safe, else a
 * static reason text.  s may contain NUL (it is rejected). */
const char *pdns_text_check(const char *s, size_t len, bool is_owner);

/* ------------------------------------------------------------------ KDB1 encoding (design 1.4) */
typedef struct {
    uint16_t view;              /* ZONE_BEGIN view index */
    int64_t source_id;          /* domains.id */
    uint8_t zone_kind;          /* KDB_ZK_* */
    const char *profile;        /* NULL: z->profile when set */
    /* B6a: called once, after the digest is known and before anything is emitted.  Returns non-zero to skip the zone (the
     * loader already knows this exact version): pdns_zone_encode_kdb() then returns 1 and has emitted nothing. */
    int (*gate)(void *ud, uint32_t serial, const uint8_t digest[KDB_DIGEST_LEN]);
    void *gate_ud;
    /* B7a: the text of the profile the zone names (karidns_profiles.settings), "" or NULL = none.  It goes into the digest
     * (with the settings text and the profile name), so that editing the profile makes every zone that uses it new to a
     * loader that has the old version; the loader sends it itself as a PROFILE message. */
    const char *profile_text;
    /* D1a, fetch stream: the FETCH_REQ the zone answers (ZONE_BEGIN tag 11); 0 = none (the batch stream) */
    uint64_t request_id;
    /* 0.7: more ZONE_BEGIN flags (KDB_ZF_SIGNER_WAIT), ORed into tag 6 by pdns_zone_encode_image() */
    uint32_t zflags;
} pdns_kdb_params_t;

/* Called once per complete KDB1 message (12-byte header + body); the memory is valid during the call only.
 * Return 0, or -1 to stop (pdns_zone_encode_kdb() then returns -1). */
typedef int (*pdns_emit_fn)(void *ud, const uint8_t *msg, size_t len);

/* A zone with rows is ZONE_BEGIN (flag KDB_ZF_IMAGE), the zone image in ZONE_IMAGE messages and ZONE_END (pdns_zone_encode_image(): 0.7 M3, in this order and nothing else).
 *   rr_count    the n_rrs of the image: the RRs of the zone, the SOA once
 *   digest      SHA-256 of the image bytes, then the markers of a presigned zone, the settings text, the profile name and the profile text (B7a: a metadata-only
 *               edit changes the digest); the same rows give the same image and so the same digest, whoever sends them
 *   flags       bit0 presigned, bit1 extended (Extended AXFR attributes: tags, tinydns, SOA sets), bit2 tinydns, bit4 image
 *   B7b         a zone made secondary by pdns_zone_set_secondary() is encoded as ZONE_BEGIN (zone_kind secondary / catalog, serial 0,
 *               flags 0, rr_count 0, the settings text with the masters) and ZONE_END (0): no image.  Its digest covers the
 *               settings text, the profile name and the profile text only, so a loader that restarts finds the zone up to date.
 * Returns 1 (nothing emitted) when p->gate asked to skip the zone.  z->arena is changed for a zone with rows (see pdns_zone_build_image()).
 *
 * Fails (-1, *err filled) for a zone that does not make an image (what the Backend would refuse: pdns_zone_build_image() checks it) and above max_zone_bytes. */
int pdns_zone_encode_kdb(pdns_zone_t *z, const pdns_kdb_params_t *p, pdns_emit_fn emit, void *ud,
                         char *err, size_t errlen);

/* ------------------------------------------------------------------ zone images (0.7 M3) */
/* The zone as the image the Backend serves from, built here instead of there.  pdns_zone_build_image() takes the arena of a finished primary zone with rows
 * (not a summary, not a secondary): the reference SOA first (a SOA set has none: every SOA is a row), the tinydns flag, build_zone_index(true), zone_image_freeze()
 * with the zone name as the apex, and then zone_image_validate_ex() with what ZONE_BEGIN will say (a zone that the Backend would refuse is a failure of the loader, with
 * the zone named).  The same rows give the same image, byte for byte (zone_image_freeze() is deterministic).
 * z->arena is changed: the record order, the RRset TTLs and the indexes are those of the image, and z->soa_index and z->line_id follow; the zone can still be
 * encoded with pdns_zone_encode_kdb() afterwards (a stream with the harmonized TTLs).  NULL: failed, err says why.  Free with zone_image_free(). */
zone_image_t *pdns_zone_build_image(pdns_zone_t *z, char *err, size_t errlen);
/* ZONE_BEGIN (flag KDB_ZF_IMAGE, image_size, rr_count = n_rrs of the image), ZONE_IMAGE (the image in pieces of at most KDB_MAX_BODY) and ZONE_END, nothing else, with
 * the gate and the parameters of pdns_zone_encode_kdb().  The digest is SHA-256 of the image bytes, then the markers of a PRESIGNED zone, the settings text, the
 * profile and its text.  Returns 0, 1 (the gate said the Backend has this version: nothing emitted) or -1.  Changes z->arena as pdns_zone_build_image() does.
 * Only for a primary zone with rows: a secondary zone and a summary have no data and are encoded by pdns_zone_encode_kdb(). */
int pdns_zone_encode_image(pdns_zone_t *z, const pdns_kdb_params_t *p, pdns_emit_fn emit, void *ud, char *err, size_t errlen);

/* ------------------------------------------------------------------ catalog zone PRODUCER (0.8 A10, RFC 9432) */
/* A zone of domains.type PRODUCER is not read from `records` but made from the database: its own SOA and apex NS rows, the synthesized
 * `version.<P> TXT "2"` (RFC 9432 4.2.1) and one member node per member zone (RFC 9432 4.1: `<unique>.zones.<P> PTR <member>`, with the
 * properties coo (4.3.1) and group (4.3.2) below it).  The members are the rows of `domains` whose `catalog` names P and whose type is MASTER or
 * PRODUCER (what PowerDNS 5.1.4 lists), in P's view.  Everything here works on rows in memory: no driver, no I/O.  The options JSON and every
 * member row are untrusted database content (fuzzed: tests/fuzz/fuzz_pdns_catalog.c).
 *
 *   unique label   PowerDNS 5.1.4: base32hex (lower case, no padding) of SHA-1(wire form of the lower-cased member name | the decimal text of domains.id), no
 *                  iterations (the NSEC3 hash of RFC 5155 5 with the id as the salt), or domains.options {"producer":{"unique":"<one label>"}}.
 *   properties     domains.options {"producer":{"unique":..,"coo":"<name>","group":["g1",..]}}: group is sorted and de-duplicated (byte order), the
 *                  member of type PRODUCER gets the group "pdns-member-catalog" besides.  A property that is no value is dropped with a warning (an
 *                  empty coo is never emitted as `PTR .`); a unique that is no label, or that two members have, leaves the member out.
 *   own rows       only the enabled SOA and the apex NS rows of P are used; any other row of P is ignored (counted).  No NS: `P. 0 IN NS invalid.`
 *                  (RFC 9432 4).  The generated records have TTL 0 (RFC 9432 4.1: no meaning).
 *   digest         SHA-256 of the SOA fields but the serial, the NS rows and the sorted members (name, unique, coo, groups): the same content gives the
 *                  same digest whatever the serial; the loader gives a new serial when it differs from what the Backend has (pdns_catalog_next_serial()). */
typedef struct pdns_catalog pdns_catalog_t;

#define PDNS_CATALOG_UNIQUE_MAX 63              /* one DNS label */
#define PDNS_CATALOG_GROUP_MAX 255              /* one character-string of a TXT RR (RFC 1035 3.3) */
#define PDNS_CATALOG_GROUPS_MAX 64              /* groups of one member kept (the sorted first ones) */
#define PDNS_CATALOG_OPTIONS_MAX 65535          /* domains.options longer than this is not read */
#define PDNS_CATALOG_PRODUCER_GROUP "pdns-member-catalog"   /* the group PowerDNS 5.1.4 gives a member of type PRODUCER */

/* the properties of domains.options; strings are malloc'ed, free with pdns_catalog_props_free() */
typedef struct {
    char *unique;                               /* NULL: none (the computed label is used) */
    char *coo;                                  /* NULL: none */
    char **group;                               /* sorted, no duplicates */
    size_t n_group;
    char warn[160];                             /* "" or the first thing that was dropped (no log text from the database: sanitized) */
    bool unique_bad;                            /* a unique was given and is no label: the member is left out */
    bool json_bad;                              /* the text is no JSON object */
} pdns_catalog_props_t;
/* Read the properties of one options text.  0, or -1 on out of memory.  Always fills *p (a bad text gives no properties and json_bad). */
int pdns_catalog_options_parse(const char *json, pdns_catalog_props_t *p);
void pdns_catalog_props_free(pdns_catalog_props_t *p);
/* the label PowerDNS 5.1.4 gives member `name` (canonical absolute) with domains.id `id` when options name none; out: 33 bytes.  false: the name has no wire form */
bool pdns_catalog_default_unique(const char *name, int64_t id, char out[33]);
/* is s one label the catalog may use (1..63 octets, printable ASCII without dot, blank, quote, parenthesis, semicolon, backslash, '@', '$')? */
bool pdns_catalog_unique_ok(const char *s);

/* a candidate member row (db_zone_row_t of dns_pdns_reader.h and domains.options) */
typedef struct { db_zone_row_t zone; const char *options; } db_member_row_t;

pdns_catalog_t *pdns_catalog_new(const char *producer_name);      /* NULL: out of memory or the name is no zone name */
void pdns_catalog_free(pdns_catalog_t *c);
/* one row of `records` of the producer itself.  0, -1 out of memory.  Rows that are not the enabled SOA / apex NS are counted, not used. */
int pdns_catalog_add_own(pdns_catalog_t *c, const db_record_row_t *row);
/* one row of `domains` that may be a member.  0, -1 out of memory.  A row whose catalog is not this producer, or that is not a member, is counted or skipped
 * (warnings), not an error. */
int pdns_catalog_add_member(pdns_catalog_t *c, const db_member_row_t *row);
/* sort, drop the duplicates, make the digest of the member list (pdns_catalog_member_stamp()): all that the store stamp of the catalog needs, no SOA.  0, -1 out of memory */
int pdns_catalog_members_done(pdns_catalog_t *c);
/* members_done, then the SOA and the digest of the whole content.  0, -1 out of memory, -2 no catalog can be made: the producer has no usable SOA, or its name is too long (err says why) */
int pdns_catalog_finish(pdns_catalog_t *c, char *err, size_t errlen);
/* the domain ids of the members that are listed, ascending, malloc'ed (*n may be 0 and *ids NULL); after members_done.  0, -1 out of memory */
int pdns_catalog_member_ids(const pdns_catalog_t *c, int64_t **ids, size_t *n);
/* after finish */
size_t pdns_catalog_n_members(const pdns_catalog_t *c);            /* members listed */
size_t pdns_catalog_n_skipped(const pdns_catalog_t *c);            /* candidates left out (bad unique, duplicate, self, no SOA, bad name) */
size_t pdns_catalog_n_excluded(const pdns_catalog_t *c);           /* rows with catalog = P of a type PowerDNS does not list (NATIVE, SLAVE, CONSUMER, ...) */
size_t pdns_catalog_n_ignored(const pdns_catalog_t *c);            /* own rows that are neither the SOA nor an apex NS */
bool pdns_catalog_db_serial(const pdns_catalog_t *c, uint32_t *serial);        /* the serial of P's own SOA */
const uint8_t *pdns_catalog_digest(const pdns_catalog_t *c);        /* 32 octets: the content without the serial */
uint64_t pdns_catalog_member_stamp(const pdns_catalog_t *c);        /* 64 bits of the digest of the member list alone (the store stamp of P moves with it) */
size_t pdns_catalog_n_warnings(const pdns_catalog_t *c);
const char *pdns_catalog_warning(const pdns_catalog_t *c, size_t i);
size_t pdns_catalog_warnings_dropped(const pdns_catalog_t *c);
/* the rows into z (before pdns_zone_finish()): the SOA with `serial`, the NS rows, version, members.  0, -1 (z failed or out of memory) */
int pdns_catalog_fill(const pdns_catalog_t *c, pdns_zone_t *z, uint32_t serial);
/* RFC 1982 3.2 serial arithmetic */
bool pdns_serial_gt(uint32_t a, uint32_t b);                       /* a > b */
/* the serial of a changed catalog: max (RFC 1982) of the SOA serial of the database, the serial the Backend has + 1 (have_cur) and the clock */
uint32_t pdns_catalog_next_serial(uint32_t db_serial, bool have_cur, uint32_t cur_serial, uint32_t now_unix);

#endif
