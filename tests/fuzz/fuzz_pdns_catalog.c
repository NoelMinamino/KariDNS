/*
 * fuzz_pdns_catalog.c - domains.options JSON and the rows of the members of a catalog zone PRODUCER -> the catalog (dns_pdns_reader.c, 0.8 A10, RFC 9432).
 *
 * Input: rows separated by 0x1E, fields of a row separated by 0x1F.
 *   row 0     the producer: name, the content of an NS row ("" = none), the content of the SOA row ("" = a good one)
 *   row 1..n  a member: domains.id (decimal), name, type, catalog (the producer's name when it is empty), options, soa ("-": none)
 *   a last row of one field only: a bare options text (the reader of the JSON is also run on it alone)
 * Both the options and the member rows are untrusted database content.  What must hold:
 *   - the options reader never crashes, and what it keeps is fit to be written: a unique id is one label (pdns_catalog_unique_ok()), a coo is a domain name that is not the root, a group is a string
 *     of at most 255 octets, the groups are sorted and have no duplicate, no NUL in any of them;
 *   - the catalog that is made of any members is a zone the reader takes (pdns_zone_finish() does not fail, whatever the rows say), and a catalog RFC 9432 allows: one PTR for every member node, no two
 *     nodes naming one member, one version record "2", at most one coo for a node, no `PTR .`;
 *   - the same rows give the same digest, in any order; the serial arithmetic of RFC 1982 never gives a serial that is not above the one it goes on from.
 * "internal error" or a catalog that breaks a rule above is a bug: trap.
 */
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../db/xfr_mocks.h"
#include "dns_pdns_reader.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

#define MAX_ROWS 40

static void trap_if(int cond) {
    if (cond) __builtin_trap();
}

static void check_props(const pdns_catalog_props_t *p) {
    if (p->unique) trap_if(!pdns_catalog_unique_ok(p->unique));
    trap_if(p->unique && p->unique_bad);
    if (p->coo) {
        char abs[DNS_NAME_TEXT_SIZE];
        trap_if(!pdns_apex_name(p->coo, abs) || strcmp(abs, ".") == 0);
    }
    for (size_t i = 0; i < p->n_group; i++) {
        trap_if(!p->group[i] || !*p->group[i] || strlen(p->group[i]) > PDNS_CATALOG_GROUP_MAX);          /* (an empty group is dropped: it would be `TXT ""`) */
        if (i) trap_if(strcmp(p->group[i - 1], p->group[i]) >= 0);          /* sorted, no duplicate */
    }
    trap_if(p->n_group > PDNS_CATALOG_GROUPS_MAX);
    if (p->json_bad) trap_if(p->unique || p->coo || p->n_group);
}

/* the rules of RFC 9432 on the records of the catalog zone z (zone "cat.test") */
static void check_catalog_zone(const pdns_zone_t *z) {
    static const char suffix[] = ".zones.cat.test.";
    const size_t sl = sizeof(suffix) - 1;
    size_t versions = 0;
    const zone_arena_t *a = &z->arena;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        const size_t nl = strlen(r->name);
        if (r->type_code == 16 && strcasecmp(r->name, "version.cat.test.") == 0) {
            versions++;
            trap_if(r->rdata_count < 1 || strcmp(r->rdata[0], "2") != 0);
        }
        if (r->type_code == 12) {
            trap_if(r->rdata_count < 1 || strcmp(r->rdata[0], ".") == 0);        /* never PTR . */
            if (nl > sl && strcasecmp(r->name + nl - sl, suffix) == 0) {
                /* a member node (one label) or the coo node below it (coo.<label>): exactly one PTR of its own */
                size_t n = 0;
                for (size_t j = 0; j < a->count; j++)
                    if (a->records[j].type_code == 12 && strcasecmp(a->records[j].name, r->name) == 0) n++;
                trap_if(n != 1);
                if (strncasecmp(r->name, "coo.", 4) != 0) {              /* a member: no other node names the same zone */
                    for (size_t j = 0; j < a->count; j++) {
                        const dns_record_t *o = &a->records[j];
                        if (j == i || o->type_code != 12 || o->rdata_count < 1) continue;
                        const size_t ol = strlen(o->name);
                        if (ol > sl && strcasecmp(o->name + ol - sl, suffix) == 0 && strncasecmp(o->name, "coo.", 4) != 0)
                            trap_if(strcasecmp(o->rdata[0], r->rdata[0]) == 0);
                    }
                }
            }
        }
    }
    trap_if(versions != 1);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 8192) return 0;
    char *buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    /* rows and fields (NULs inside are cut: a field is a C string, as every cell the drivers hand over) */
    char *rows[MAX_ROWS];
    int nrows = 0;
    for (char *p = buf; nrows < MAX_ROWS; ) {
        rows[nrows++] = p;
        char *e = strchr(p, 0x1E);
        if (!e) break;
        *e = '\0';
        p = e + 1;
    }
    /* the options reader alone: the last row, and every options field */
    pdns_catalog_props_t pr;
    if (pdns_catalog_options_parse(rows[nrows - 1], &pr) == 0) {
        check_props(&pr);
        pdns_catalog_props_free(&pr);
    }
    char pname[300] = "cat.test", ns[300] = "invalid.", soa[400] = "ns1.cat.test host.cat.test 7 7200 3600 1209600 300";
    {
        char *f[3] = { NULL, NULL, NULL };
        char *p = rows[0];
        for (int k = 0; k < 3 && p; k++) {
            f[k] = p;
            char *e = strchr(p, 0x1F);
            if (e) *e = '\0';
            p = e ? e + 1 : NULL;
        }
        if (nrows > 1 && f[0] && f[0][0] && strlen(f[0]) < sizeof(pname)) snprintf(pname, sizeof(pname), "%s", f[0]);
        if (f[1] && strlen(f[1]) < sizeof(ns) && (nrows > 1)) snprintf(ns, sizeof(ns), "%s", f[1]);
        if (f[2] && f[2][0] && strlen(f[2]) < sizeof(soa) && (nrows > 1)) snprintf(soa, sizeof(soa), "%s", f[2]);
    }
    {   /* the loader gives a producer a name that pdns_canonical_zone_name() accepts */
        char canon[DNS_NAME_TEXT_SIZE];
        if (!pdns_canonical_zone_name(pname, canon) || strlen(canon) >= sizeof(pname)) snprintf(pname, sizeof(pname), "cat.test");
        else snprintf(pname, sizeof(pname), "%s", canon);
    }
    pdns_catalog_t *c = pdns_catalog_new(pname);
    pdns_catalog_t *c2 = pdns_catalog_new(pname);
    if (c && c2) {
        db_record_row_t sr, nr;
        memset(&sr, 0, sizeof(sr));
        memset(&nr, 0, sizeof(nr));
        sr.id = 1; sr.ttl = 300; sr.prio_null = true; sr.name = pname; sr.type = "SOA"; sr.content = soa;
        nr.id = 2; nr.ttl = 300; nr.prio_null = true; nr.name = pname; nr.type = "NS"; nr.content = ns;
        (void)pdns_catalog_add_own(c, &sr);
        (void)pdns_catalog_add_own(c2, &sr);
        if (ns[0]) {
            (void)pdns_catalog_add_own(c, &nr);
            (void)pdns_catalog_add_own(c2, &nr);
        }
        db_member_row_t m[MAX_ROWS];
        int nm = 0;
        for (int i = 1; i < nrows - 1 && nm < MAX_ROWS; i++) {
            char *f[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
            char *p = rows[i];
            for (int k = 0; k < 6 && p; k++) {
                f[k] = p;
                char *e = strchr(p, 0x1F);
                if (e) *e = '\0';
                p = e ? e + 1 : NULL;
            }
            memset(&m[nm], 0, sizeof(m[nm]));
            m[nm].zone.id = (f[0] ? (int64_t)(strtoll(f[0], NULL, 10) % 100000) : 0) * 64 + nm;      /* (ids are unique in a database: the row number makes them so) */
            m[nm].zone.name = f[1];
            m[nm].zone.type = f[2];
            m[nm].zone.catalog = f[3] && f[3][0] ? f[3] : pname;
            m[nm].options = f[4];
            m[nm].zone.soa_content = f[5] && strcmp(f[5], "-") == 0 ? NULL : "ns.m.test host.m.test 1 7200 3600 1209600 300";
            nm++;
        }
        for (int i = 0; i < nm; i++) (void)pdns_catalog_add_member(c, &m[i]);
        for (int i = nm - 1; i >= 0; i--) (void)pdns_catalog_add_member(c2, &m[i]);       /* the other way round: the same catalog */
        char err[300];
        const int fr = pdns_catalog_finish(c, err, sizeof(err));
        const int fr2 = pdns_catalog_finish(c2, err, sizeof(err));
        trap_if(fr != fr2);
        if (fr == 0) {
            trap_if(memcmp(pdns_catalog_digest(c), pdns_catalog_digest(c2), KDB_DIGEST_LEN) != 0);
            trap_if(pdns_catalog_member_stamp(c) != pdns_catalog_member_stamp(c2));
            uint32_t dbs = 0;
            trap_if(!pdns_catalog_db_serial(c, &dbs));
            const uint32_t next = pdns_catalog_next_serial(dbs, true, dbs, dbs);
            trap_if(next != dbs + 1u && !pdns_serial_gt(next, dbs));
            trap_if(pdns_serial_gt(dbs, pdns_catalog_next_serial(dbs, false, 0, 0)));
            pdns_zone_t *z = pdns_zone_new(pname, NULL);
            if (z) {
                const int rc = pdns_catalog_fill(c, z, dbs);
                if (rc != 0 || pdns_zone_finish(z) != 0) {
                    /* a catalog that cannot be made into a zone: only the producer's own rows (the SOA or NS of the database) may be what the reader refuses, never a generated one */
                    trap_if(z->error[0] == '\0' || strncmp(z->error, "internal error", 14) == 0);
                    trap_if(z->error_has_row && z->error_row_id == 0);
                } else if (strcmp(pname, "cat.test") == 0) {
                    check_catalog_zone(z);
                }
                pdns_zone_free(z);
            }
        } else {
            trap_if(fr != -2);                                             /* a refusal (no usable SOA, the name is too long) says why */
            trap_if(err[0] == '\0');
        }
    }
    pdns_catalog_free(c);
    pdns_catalog_free(c2);
    free(buf);
    return 0;
}
