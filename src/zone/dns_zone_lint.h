#ifndef DNS_ZONE_LINT_H
#define DNS_ZONE_LINT_H

/*
 * dns_zone_lint.h - the checks of `karicheck zone` that look at a parsed zone (zone_arena_t).
 *
 * They used to be part of tools/admin/karicheck.c.  `karidns-dbloader --check` (B12, beta design 7.2) runs the very same code on the zone
 * the PowerDNS reader built from the rows of a database, so a zone file and a database zone are judged by one implementation.
 * Ordinary process code (malloc allowed, the server's no-allocation and sandbox rules do not apply).
 *
 * Every finding goes through kc_error() / kc_warning() / kc_info() / kc_ok() / kc_detail() with a kc_tally_t; kc_error, _warning, _info and
 * _finding take the code of the message (dns_diag_codes.h).  Without a sink they print "[ERROR] ..." / "[WARNING] ..." on stderr and
 * "[INFO] ..." / "[OK] ..." on stdout, as karicheck always did (through dns_diag(): karicheck --json keeps them instead), and count in
 * the tally.  With a sink the code and the text (the printf result without its final line feed) go to the sink instead, and nothing is
 * printed.
 */

#include <stdbool.h>
#include <stddef.h>
#include "dns_zone_parser.h"
#include "dns_wire.h"
#include "dns_config_parser.h"   /* CHK_*, ZC_* */
#include "dns_diag.h"            /* the codes, and where the messages go */

/* level: 'E' error, 'W' warning, 'I' info, 'O' ok, 'D' detail (a continuation line of the previous finding) */
typedef void (*kc_sink_fn)(void *ud, char level, dns_diag_code_t code, const char *text);   /* code: DC_NONE for 'O' and 'D' */

typedef struct {
    int errors;
    int warnings;
    kc_sink_fn sink;            /* NULL: print */
    void *sink_ud;
} kc_tally_t;

/* t == NULL: print without counting (error / warning) */
void kc_error(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void kc_warning(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void kc_info(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
void kc_ok(kc_tally_t *t, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void kc_detail(kc_tally_t *t, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* The check-* policy as text, "mx-cname=warn,integrity=fail,names=ignore" (names = check-names of a primary zone), to hand to karidns-dbloader
 * --zone-checks.  _parse: 0, or -1 with the reason in err; chk[ZC_N] and *names are CHK_DEFAULT where the text says nothing.  _format: the
 * checks that are not CHK_DEFAULT (the empty string when none); returns its length. */
int zone_lint_policy_parse(const char *spec, uint8_t chk[ZC_N], uint8_t *names, char *err, size_t errlen);
size_t zone_lint_policy_format(const uint8_t chk[ZC_N], uint8_t names, char *out, size_t cap);
/* A finding whose severity a check-* option sets: sev = CHK_FAIL / CHK_WARN / CHK_IGNORE, or CHK_DEFAULT = dflt ('E', 'W', or 'N' for nothing) */
void kc_finding(kc_tally_t *t, uint8_t sev, char dflt, dns_diag_code_t code, const char *fmt, ...) __attribute__((format(printf, 5, 6)));

/* RFC 2181 5.2 (what: "zone file" or "database", for the message): RRs of one RRset with different TTLs, on the raw data of the source (call before the TTLs are harmonized:
 * before build_zone_index(arena, true); a zone the reader built (build_zone_index(false)) has its TTLs as written) */
void zone_lint_ttl(const zone_arena_t *arena, const char *what, kc_tally_t *t);

/* What getaddrinfo() says about a name (the look-ups of karicheck -i full, below) */
#define ZONE_LINT_ADDRS_MAX 64
typedef struct {
    enum { ZLA_FOUND, ZLA_NONE, ZLA_FAILED } status;   /* addresses; no such name or no address; the look-up itself failed (why) */
    char why[128];
    char canon[1025];                                  /* ZLA_FOUND: the canonical name, "" when not known */
    struct { bool v6; uint8_t a[16]; } addr[ZONE_LINT_ADDRS_MAX];
    size_t n;
    bool more;                                         /* there were more than ZONE_LINT_ADDRS_MAX */
} zone_lint_addrs_t;

/* The checks as BIND 9.20 named-checkzone makes them: the options of `karicheck zone` / `zones` (-k -m -M -n -r -S -T -W -i) and the
 * standalone zone file, whose defaults are those of named-checkzone.  The severities of -k -m -M -S -W are in zone_lint_in_t.chk / chk_names as for
 * the check-* options.  Each member turns one check on, so that an option changes no other check: what is false here is checked as karidns.conf says
 * (a zone file without a configuration has all of them).
 * Severities are CHK_FAIL / CHK_WARN / CHK_IGNORE. */
typedef struct {
    bool names;                 /* -k: check-names covers all the owners and names BIND checks, not only the ones of the option of karidns.conf */
    bool mx_address;            /* -m: check-mx also finds an address that was written without the final dot (the origin follows it), and with fail an MX
                                 * target of the zone without an address is an error */
    /* -i (all three), -m and -M (MX), -S (SRV): the target is looked up as a query would find it (wildcards, DNAME, delegations), and the MX and SRV
     * records of names at or below a delegation are not examined */
    bool ns_targets, mx_targets, srv_targets;
    uint8_t ns_address;         /* -n: an NS target that is an address */
    uint8_t identical;          /* -r: RRs that differ for DNSSEC only (the case of a name in the RDATA) */
    uint8_t spf;                /* -T: SPF (type 99) records without a TXT record that starts with v=spf1 */
    uint8_t ds;                 /* -i: DS records at a name that is no delegation */
    bool no_integrity;          /* -i none (the caller also sets ZC_INTEGRITY to CHK_IGNORE): no alias, SPF or DS check either */
    bool no_sibling;            /* -i full-sibling, local-sibling: glue that is below another delegation is not asked for */
    void (*lookup)(void *ud, const char *name, zone_lint_addrs_t *out);   /* -i full, full-sibling: asks the resolver of the host; NULL: no look-ups */
    void *lookup_ud;
} zone_lint_checkzone_t;

/* -l: the TTLs as written (call before the TTLs are harmonized, build_zone_index(arena, true)): the first record, in the order of the file, that
 * decides the TTL of its RRset (the first one of the RRset, as in BIND) and has a TTL above max.  -1: none, -2: out of memory */
long zone_lint_max_ttl(const zone_arena_t *arena, uint32_t max);

typedef struct {
    const char *domain;         /* the zone name, absolute with the final dot */
    const char *src;            /* where the zone comes from, for messages: a file path, or "domains.id 12" */
    const char *raw_text;       /* the text of a tinydns data file, for the checks of its raw lines; NULL: skip them */
    bool is_catalog;
    /* the tag definitions of the server configuration (options { ecs-tags / location-tags }) or of the zone's zone {} block: used when
     * the zone defines none of its own.  NULL / 0: none (a database zone is judged by its own definitions only unless the caller
     * says more). */
    const ecs_tag_def_t *ecs_tags;
    int ecs_tag_count;
    const ecs_tag_def_t *loc_tags;
    int loc_tag_count;
    /* the check-* options that apply to the zone (zone_veff_t.chk, ZC_N values of CHK_*, and the check-names value of the zone's type):
     * NULL = every check keeps the severity it had before check-* existed (CHK_DEFAULT) */
    const uint8_t *chk;
    uint8_t chk_names;
    const zone_lint_checkzone_t *cz;   /* NULL: the checks of karidns.conf only (karidns-dbloader, karidns-zone) */
    bool soa_rows;              /* the records are rows to write: the same SOA twice is an error too (its serial is raised in one row), not one RR */
} zone_lint_in_t;

/* Everything `karicheck zone` checks on a parsed and indexed zone after the parser and the zone-level validations (name lengths, DNAME,
 * ALIAS / LUA rules) passed: the printed "[OK] ... parsed" line and the final [RESULT] are the caller's. */
void zone_lint_records(const zone_arena_t *arena, const zone_lint_in_t *in, kc_tally_t *t);

/* Records that survive for the "LUA / ALIAS" notes of the zone (design 3.6b), printed through kc_info() / kc_warning() */
void zone_lint_pdns_types(const zone_arena_t *arena, const char *domain, kc_tally_t *t);

#endif /* DNS_ZONE_LINT_H */
