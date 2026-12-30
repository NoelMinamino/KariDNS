/*
 * dns_pdns_reader.c - PowerDNS 5.1 reader core (beta design 3.1-3.5).  See dns_pdns_reader.h for the rules.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/evp.h>

#include "dns_pdns_reader.h"
#include "dns_config_parser.h"   /* option ranges (NOTIFY_RETRIES_MAX, IXFR_HISTORY_MAX, KARIDNS_*_MIN/MAX) */
#include "dns_cidr.h"
#include "dns_utils.h"

#define PDNS_DEFAULT_MAX_TEXT (4ull << 30)
#define PDNS_MAX_LIST 1024
#define PDNS_MAX_NAME_TEXT 1024

static void ext_free(pdns_zone_t *z);

/* ------------------------------------------------------------------------------------------------------------- */
/* diagnostics                                                                                                    */
/* ------------------------------------------------------------------------------------------------------------- */

/* Messages are logged and sent to the operator: text that came from the DB (a domainmetadata kind or value, an owner)
 * must not carry control characters or line breaks into a log (log injection).  Done once, here, for every message. */
static void sanitize_msg(char *s) {
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7E) *s = '?';
}

static void zfail(pdns_zone_t *z, bool has_row, int64_t id, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void zfail(pdns_zone_t *z, bool has_row, int64_t id, const char *fmt, ...) {
    if (z->failed) return;
    char why[PDNS_ERR_LEN / 2];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof(why), fmt, ap);
    va_end(ap);
    sanitize_msg(why);
    z->failed = true;
    z->error_has_row = has_row;
    z->error_row_id = id;
    if (has_row)
        snprintf(z->error, sizeof(z->error), "zone '%s' records.id %lld: %s", z->name, (long long)id, why);
    else
        snprintf(z->error, sizeof(z->error), "zone '%s': %s", z->name, why);
}

static void zwarn(pdns_zone_t *z, bool has_row, int64_t id, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void zwarn(pdns_zone_t *z, bool has_row, int64_t id, const char *fmt, ...) {
    if (z->n_warnings >= PDNS_MAX_WARNINGS) {
        z->warnings_dropped++;
        return;
    }
    char why[PDNS_ERR_LEN / 2], line[PDNS_ERR_LEN];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof(why), fmt, ap);
    va_end(ap);
    sanitize_msg(why);
    if (has_row)
        snprintf(line, sizeof(line), "zone '%s' records.id %lld: %s", z->name, (long long)id, why);
    else
        snprintf(line, sizeof(line), "zone '%s': %s", z->name, why);
    char **nw = realloc(z->warnings, (z->n_warnings + 1) * sizeof(char *));
    if (!nw) return;
    z->warnings = nw;
    char *dup = strdup(line);
    if (!dup) return;
    z->warnings[z->n_warnings++] = dup;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* line safety (RFC 1035 5.1 and the tokenizer of dns_zone_parser.c)                                              */
/* ------------------------------------------------------------------------------------------------------------- */

const char *pdns_text_check(const char *s, size_t len, bool is_owner) {
    /* pass 1: characters that can end or hide a line, whatever the quoting */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0) return "contains a NUL byte";
        if (c == '\n' || c == '\r') return "contains a line break";
        if (c == '\t' || c == ' ') {
            if (is_owner) return "contains whitespace";
            continue;
        }
        if (c < 0x20 || c == 0x7F) return "contains a control character";
    }
    /* first non-blank character: '$' makes the line a directive */
    size_t first = 0;
    while (first < len && (s[first] == ' ' || s[first] == '\t')) first++;
    if (first < len && s[first] == '$') return "starts with '$' (zone file directive)";

    /* pass 2: follow the tokenizer.  '\' takes the next character literally, '"' toggles quoting, outside quotes
     * ';' starts a comment and '(' ')' open / close a group. */
    bool inq = false;
    int depth = 0;
    size_t tok_start = 0, tok_n = 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '\\') {
            if (i + 1 >= len) return "ends with a lone backslash";
            if (tok_n == 0) tok_start = i;
            tok_n += 2;
            i++;
            continue;
        }
        if (c == '"') {
            if (is_owner) return "contains a double quote";
            inq = !inq;
            if (tok_n == 0) tok_start = i;
            tok_n++;
            continue;
        }
        if (!inq) {
            bool boundary = false;
            if (c == ';') return "contains ';' outside quotes (comment)";
            if (c == '(') {
                if (is_owner) return "contains '('";
                if (depth) return "contains nested parentheses";
                depth = 1;
                boundary = true;
            } else if (c == ')') {
                if (is_owner) return "contains ')'";
                if (!depth) return "contains ')' without '('";
                depth = 0;
                boundary = true;
            } else if (c == ' ' || c == '\t') {
                boundary = true;
            }
            if (boundary) {
                if (tok_n == 1 && s[tok_start] == '@') return "contains a bare '@' token";
                tok_n = 0;
                continue;
            }
        }
        if (tok_n == 0) tok_start = i;
        tok_n++;
    }
    if (inq) return "has an unbalanced double quote";
    if (depth) return "has an unbalanced parenthesis";
    if (tok_n == 1 && s[tok_start] == '@') return "contains a bare '@' token";
    return NULL;
}

/* number of blank-separated fields (quotes and escapes as the tokenizer sees them); the text passed pdns_text_check() */
static int count_fields(const char *s, size_t len) {
    int n = 0;
    bool inq = false, in_tok = false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!inq && c != '\\' && c != '"' && (c == ' ' || c == '\t' || c == '(' || c == ')')) {
            in_tok = false;
            continue;
        }
        if (!in_tok) {
            in_tok = true;
            n++;
        }
        if (c == '\\')
            i++;
        else if (c == '"')
            inq = !inq;
    }
    return n;
}

/* An SOA serial or timer: decimal digits only, up to 4294967295 (RFC 1035 3.3.13: unsigned 32-bit), any number of leading
 * zeros (the zone parser reads them so; review of fuzz_pdns_content 2026-11-26: the reference serial was cut to 40 characters, a
 * serial with 60 leading zeros read 0 here and 1 in the zone, and the encoding of the zone failed). */
static bool soa_decimal(const char *d, const char *end, uint32_t *out) {
    if (d == end) return false;
    uint64_t v = 0;
    for (; d < end; d++) {
        if (*d < '0' || *d > '9') return false;
        v = v * 10 + (uint64_t)(*d - '0');
        if (v > 0xFFFFFFFFull) return false;
    }
    if (out) *out = (uint32_t)v;
    return true;
}

bool pdns_soa_serial(const char *content, uint32_t *serial) {
    if (!content) return false;
    const char *p = content;
    for (int field = 0; field < 3; field++) {
        while (*p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (p == start) return false;
        if (field < 2) continue;
        return soa_decimal(start, p, serial);
    }
    return false;
}

/* Fields 4, 5 and 6 of an SOA content (refresh, retry, expire), the same strict decimal rules as the serial. */
bool pdns_soa_timers(const char *content, uint32_t *refresh, uint32_t *retry, uint32_t *expire) {
    if (!content) return false;
    const char *p = content;
    uint32_t v[3] = { 0, 0, 0 };
    for (int field = 0; field < 6; field++) {
        while (*p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (p == start) return false;
        if (field < 3) continue;
        if (!soa_decimal(start, p, &v[field - 3])) return false;
    }
    if (refresh) *refresh = v[0];
    if (retry) *retry = v[1];
    if (expire) *expire = v[2];
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* names                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static bool name_to_absolute(const char *raw, size_t len, char *out, size_t cap);

bool pdns_apex_name(const char *raw, char out[DNS_NAME_TEXT_SIZE]) {
    return raw && name_to_absolute(raw, strlen(raw), out, DNS_NAME_TEXT_SIZE);
}

/* Fields 1, 2 and 7 of an SOA content (RFC 1035 3.3.13: MNAME, RNAME, ..., MINIMUM). */
bool pdns_soa_apex(const char *content, char mname[DNS_NAME_TEXT_SIZE], char rname[DNS_NAME_TEXT_SIZE], uint32_t *minimum) {
    if (!content) return false;
    const char *p = content;
    for (int field = 0; field < 7; field++) {
        while (*p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - start);
        if (len == 0) return false;
        if (field < 2) {
            if (!name_to_absolute(start, len, field == 0 ? mname : rname, DNS_NAME_TEXT_SIZE)) return false;
        } else if (field == 6) {
            uint64_t n = 0;
            for (const char *d = start; d < p; d++) {
                if (*d < '0' || *d > '9') return false;
                n = n * 10 + (uint64_t)(*d - '0');
                if (n > 0xFFFFFFFFull) return false;
            }
            if (minimum) *minimum = (uint32_t)n;
        }
    }
    return true;
}

/* raw (as stored, usually without the trailing dot) -> canonical absolute name.  false: not a name. */
static bool name_to_absolute(const char *raw, size_t len, char *out, size_t cap) {
    if (len == 0 || len > PDNS_MAX_NAME_TEXT) return false;
    char tmp[PDNS_MAX_NAME_TEXT + 2];
    memcpy(tmp, raw, len);
    tmp[len] = '\0';
    if (dns_name_len_no_root(tmp, len) == len) {   /* no unescaped trailing dot */
        tmp[len] = '.';
        tmp[len + 1] = '\0';
    }
    if (strcmp(tmp, ".") == 0) return false;       /* the root is not a record owner here */
    size_t n = dns_name_normalize(tmp, out, cap);
    return n != (size_t)-1 && n > 0 && out[n - 1] == '.';
}

/* ------------------------------------------------------------------------------------------------------------- */
/* zone object                                                                                                    */
/* ------------------------------------------------------------------------------------------------------------- */

pdns_zone_t *pdns_zone_new(const char *zone_name, const pdns_opts_t *opts) {
    pdns_zone_t *z = calloc(1, sizeof(*z));
    if (!z) return NULL;
    if (opts) z->opts = *opts;
    if (z->opts.default_ttl == 0) z->opts.default_ttl = PDNS_DEFAULT_TTL;
    if (z->opts.default_ttl > PDNS_MAX_TTL) z->opts.default_ttl = PDNS_MAX_TTL;
    if (z->opts.max_records == 0) z->opts.max_records = KDB_DEFAULT_MAX_ZONE_RECORDS;
    if (z->opts.max_text_bytes == 0) z->opts.max_text_bytes = PDNS_DEFAULT_MAX_TEXT;
    if (z->opts.max_zone_bytes == 0) z->opts.max_zone_bytes = KDB_DEFAULT_MAX_ZONE_BYTES;

    const char *zn = zone_name ? zone_name : "";
    const char *why = NULL;
    size_t zl = strlen(zn);
    if (zl == 0 || strcmp(zn, ".") == 0)
        why = "the root zone is not supported";
    else if ((why = pdns_text_check(zn, zl, true)) == NULL && !name_to_absolute(zn, zl, z->name, sizeof(z->name)))
        why = "not a valid zone name (bad escape, empty label, or name too long)";
    if (why) {
        /* keep a printable name for the message: printable ASCII only, at most 200 characters */
        size_t k = 0;
        for (; k < zl && k < 200; k++)
            z->name[k] = (zn[k] >= 0x20 && zn[k] < 0x7F) ? zn[k] : '?';
        z->name[k] = '\0';
        zfail(z, false, 0, "%s", why);
        return z;
    }
    const char *hdr = "$ORIGIN .\n";
    z->text_cap = 4096;
    z->text = malloc(z->text_cap);
    if (!z->text) {
        free(z);
        return NULL;
    }
    z->text_len = strlen(hdr);
    memcpy(z->text, hdr, z->text_len);
    return z;
}

/* B7b: make the zone a secondary (KDB_ZK_SECONDARY, a SLAVE) or a catalog consumer (KDB_ZK_CATALOG, a CONSUMER) whose masters are
 * domains.master.  Records are ignored; pdns_zone_finish() converts the metadata only. */
int pdns_zone_set_secondary(pdns_zone_t *z, uint8_t kind, const char *master) {
    char *m = master ? strdup(master) : NULL;
    if (master && !m) return -1;
    free(z->master);
    z->master = m;
    z->zkind = kind;
    return 0;
}

size_t pdns_apex_addr(uint16_t type, const char *content, uint8_t out[16]) {
    if (!content || (type != 1 && type != 28)) return 0;
    return inet_pton(type == 1 ? AF_INET : AF_INET6, content, out) == 1 ? (type == 1 ? 4u : 16u) : 0;
}

int pdns_zone_set_notify_addrs(pdns_zone_t *z, const uint8_t *naddrs, size_t len) {
    free(z->sum_naddr);
    z->sum_naddr = NULL;
    z->sum_naddr_len = 0;
    if (len == 0) return 0;
    z->sum_naddr = malloc(len);
    if (!z->sum_naddr) return -1;
    memcpy(z->sum_naddr, naddrs, len);
    z->sum_naddr_len = len;
    return 0;
}

int pdns_zone_set_apex(pdns_zone_t *z, const char *mname, const char *rname, uint32_t minimum, uint32_t soa_ttl, uint32_t ns_ttl, const char *ns_lf,
                       const uint8_t *glue, size_t glue_len) {
    size_t lm = strlen(mname), lr = strlen(rname), ln = strlen(ns_lf);
    char *b = malloc(lm + lr + ln + 3 + (glue_len ? glue_len : 0));
    if (!b) return -1;
    memcpy(b, mname, lm + 1);
    memcpy(b + lm + 1, rname, lr + 1);
    memcpy(b + lm + lr + 2, ns_lf, ln + 1);
    if (glue_len) memcpy(b + lm + lr + ln + 3, glue, glue_len);
    free(z->sum_apex);
    z->sum_apex = b;
    z->sum_mname = b;
    z->sum_rname = b + lm + 1;
    z->sum_ns = b + lm + lr + 2;
    z->sum_glue = glue_len ? (const uint8_t *)(b + lm + lr + ln + 3) : NULL;
    z->sum_glue_len = glue_len;
    z->sum_minimum = minimum > PDNS_MAX_TTL ? PDNS_MAX_TTL : minimum;       /* (the zone parser rounds a value with the top bit set down, RFC 8767 4) */
    z->sum_soa_ttl = soa_ttl > PDNS_MAX_TTL ? PDNS_MAX_TTL : soa_ttl;
    z->sum_ns_ttl = ns_ttl > PDNS_MAX_TTL ? PDNS_MAX_TTL : ns_ttl;
    return 0;
}

void pdns_zone_set_summary(pdns_zone_t *z, uint32_t serial, bool has_timers, uint32_t refresh, uint32_t retry, uint32_t expire) {
    z->summary = true;
    z->sum_serial = serial;
    z->sum_timers = has_timers;
    z->sum_refresh = refresh;
    z->sum_retry = retry;
    z->sum_expire = expire;
}

/* The canonical absolute name pdns_zone_new() would give a zone called dbname; false when it would be a failed zone. */
bool pdns_canonical_zone_name(const char *dbname, char out[DNS_NAME_TEXT_SIZE]) {
    if (!dbname) return false;
    size_t zl = strlen(dbname);
    if (zl == 0 || strcmp(dbname, ".") == 0) return false;
    if (pdns_text_check(dbname, zl, true) != NULL) return false;
    return name_to_absolute(dbname, zl, out, DNS_NAME_TEXT_SIZE);
}

void pdns_zone_free(pdns_zone_t *z) {
    if (!z) return;
    if (z->arena_ready) zone_arena_destroy(&z->arena);
    free(z->sum_apex);
    free(z->sum_naddr);
    free(z->text);
    free(z->line_off);
    free(z->line_id);
    free(z->ord_off);
    free(z->ord_pool);
    free(z->text2);
    for (size_t i = 0; i < z->n_meta; i++) free(z->meta[i].content);
    free(z->meta);
    for (size_t i = 0; i < z->n_ents; i++) {
        free(z->ents[i].name);
        free(z->ents[i].ordername);
    }
    free(z->ents);
    free(z->settings);
    free(z->master);
    ext_free(z);
    free(z->nsec3param);
    for (size_t i = 0; i < z->n_warnings; i++) free(z->warnings[i]);
    free(z->warnings);
    free(z);
}

/* 0 = room made; 1 = over the size limit; -1 = out of memory */
static int text_reserve(pdns_zone_t *z, size_t extra) {
    if (extra > z->opts.max_text_bytes || z->text_len > z->opts.max_text_bytes - extra) return 1;
    size_t need = z->text_len + extra + 1;
    if (need <= z->text_cap) return 0;
    size_t nc = z->text_cap;
    while (nc < need) {
        if (nc > SIZE_MAX / 2) return -1;
        nc *= 2;
    }
    char *nt = realloc(z->text, nc);
    if (!nt) return -1;
    z->text = nt;
    z->text_cap = nc;
    return 0;
}

static bool rows_reserve(pdns_zone_t *z) {
    if (z->n_rows < z->rows_cap) return true;
    if (z->rows_cap > SIZE_MAX / 2 / sizeof(int64_t)) return false;
    size_t nc = z->rows_cap ? z->rows_cap * 2 : 64;
    size_t *lo = realloc(z->line_off, nc * sizeof(size_t));
    if (!lo) return false;
    z->line_off = lo;
    int64_t *li = realloc(z->line_id, nc * sizeof(int64_t));
    if (!li) return false;
    z->line_id = li;
    size_t *oo = realloc(z->ord_off, nc * sizeof(size_t));
    if (!oo) return false;
    z->ord_off = oo;
    z->rows_cap = nc;
    return true;
}

static bool type_token_ok(const char *t) {
    size_t n = t ? strlen(t) : 0;
    if (n == 0 || n > PDNS_MAX_TYPE_LEN) return false;
    if (!isalpha((unsigned char)t[0])) return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)t[i]) && t[i] != '-') return false;
    return true;
}

/* The ordername of the row about to become row z->n_rows (presigned checks, dns_presigned.h).  The rows of one owner
 * carry the same value, so a value equal to the previous row's is stored once.  A value longer than the column
 * (255) is replaced by a marker that matches no hash and no name. */
static int store_ordername(pdns_zone_t *z, const char *on) {
    size_t i = z->n_rows;
    if (!on) {
        z->ord_off[i] = 0;
        return 0;
    }
    if (strlen(on) > 255) on = "\x01too-long";
    if (i > 0 && z->ord_off[i - 1] && strcmp(z->ord_pool + z->ord_off[i - 1] - 1, on) == 0) {
        z->ord_off[i] = z->ord_off[i - 1];
        return 0;
    }
    size_t n = strlen(on) + 1;
    if (z->ord_len + n > z->ord_cap) {
        size_t nc = z->ord_cap ? z->ord_cap : 1024;
        while (nc < z->ord_len + n) nc *= 2;
        char *np = realloc(z->ord_pool, nc);
        if (!np) return -1;
        z->ord_pool = np;
        z->ord_cap = nc;
    }
    memcpy(z->ord_pool + z->ord_len, on, n);
    z->ord_off[i] = z->ord_len + 1;
    z->ord_len += n;
    return 0;
}

int pdns_zone_add_record(pdns_zone_t *z, const db_record_row_t *row) {
    if (z->failed) return -1;
    if (z->finished) {
        zfail(z, false, 0, "internal error: record added after pdns_zone_finish()");
        return -1;
    }
    if (z->zkind != KDB_ZK_PRIMARY) {                              /* B7b: a SLAVE / CONSUMER zone has no rows to convert; the loader does not feed them (PowerDNS keeps its transfer copy in records) */
        zfail(z, false, 0, "internal error: record added to a secondary zone");
        return -1;
    }
    if (row->disabled) return 0;                                   /* rule 1 */
    int64_t id = row->id;
    if (++z->n_seen > z->opts.max_records) {
        zfail(z, id != 0, id, "more than %llu rows (max-zone-records)", (unsigned long long)z->opts.max_records);
        return -1;
    }

    /* owner: needed by ENT rows and normal rows alike */
    size_t nlen = row->name ? strlen(row->name) : 0;
    char owner[DNS_NAME_TEXT_SIZE];
    if (nlen == 0) {
        zfail(z, true, id, "empty owner name");
        return -1;
    }
    const char *why = pdns_text_check(row->name, nlen, true);
    if (why) {
        zfail(z, true, id, "owner name %s", why);
        return -1;
    }
    if (!name_to_absolute(row->name, nlen, owner, sizeof(owner))) {
        zfail(z, true, id, "owner name is not a valid domain name (bad escape, empty label, or too long)");
        return -1;
    }
    if (!domain_name_is_at_or_below(owner, z->name)) {
        zfail(z, true, id, "owner name '%.200s' is outside the zone", owner);
        return -1;
    }

    if (!row->type) {                                              /* rule 2: empty non-terminal */
        if (z->n_ents >= z->ents_cap) {
            size_t nc = z->ents_cap ? z->ents_cap * 2 : 16;
            pdns_ent_t *ne = z->ents_cap > SIZE_MAX / 2 / sizeof(*ne) ? NULL : realloc(z->ents, nc * sizeof(*ne));
            if (!ne) {
                zfail(z, true, id, "out of memory");
                return -1;
            }
            z->ents = ne;
            z->ents_cap = nc;
        }
        pdns_ent_t *e = &z->ents[z->n_ents];
        e->row_id = id;
        e->name = strdup(owner);
        /* the same bound as store_ordername(): a longer value (a damaged cell) is not kept whole, only marked */
        e->ordername = row->ordername ? strdup(strlen(row->ordername) > 255 ? "\x01too-long" : row->ordername) : NULL;
        if (!e->name || (row->ordername && !e->ordername)) {
            free(e->name);
            free(e->ordername);
            zfail(z, true, id, "out of memory");
            return -1;
        }
        z->n_ents++;
        return 0;
    }

    /* rule 3: type token */
    if (!type_token_ok(row->type)) {
        zfail(z, true, id, "bad record type token (letters, digits and '-' only, starting with a letter)");
        return -1;
    }
    char type[PDNS_MAX_TYPE_LEN + 1];
    size_t tl = strlen(row->type);
    for (size_t i = 0; i <= tl; i++) type[i] = (char)toupper((unsigned char)row->type[i]);
    /* ALIAS and LUA (B9a, design 3.6b) go through like any type: the zone parser turns the two mnemonics into PowerDNS's TYPE65401 / TYPE65402 form
     * (dns_zone_parser.c); their rules (an ALIAS beside A / AAAA or DNSSEC records) are checked on the parsed zone in pdns_zone_finish() */

    /* rule 5: ttl */
    uint32_t ttl;
    if (row->ttl_null) {
        ttl = z->opts.default_ttl;
        if (z->n_null_ttl++ == 0) z->first_null_ttl_id = id;
    } else if (row->ttl < 0 || row->ttl > (int64_t)PDNS_MAX_TTL) {
        zfail(z, true, id, "ttl %lld is outside 0..%u", (long long)row->ttl, PDNS_MAX_TTL);
        return -1;
    } else {
        ttl = (uint32_t)row->ttl;
    }

    /* rule 7: content */
    size_t clen = row->content ? strlen(row->content) : 0;
    if (clen > PDNS_MAX_CONTENT) {
        zfail(z, true, id, "content is longer than %u bytes", PDNS_MAX_CONTENT);
        return -1;
    }
    size_t cstart = 0;
    while (cstart < clen && (row->content[cstart] == ' ' || row->content[cstart] == '\t')) cstart++;
    if (cstart == clen && !(row->content && dns_type_has_deleginfos(get_type_code(type)))) {      /* (a DELEG without DelegInfos is a record, draft-ietf-deleg-13 3.1) */
        zfail(z, true, id, "empty content");
        return -1;
    }
    why = pdns_text_check(row->content, clen, false);
    if (why) {
        zfail(z, true, id, "content %s", why);
        return -1;
    }

    /* rule 6: prio */
    bool is_mx = strcmp(type, "MX") == 0, is_srv = strcmp(type, "SRV") == 0;
    bool prepend = false;
    unsigned prio_val = 0;
    bool prio_nz = !row->prio_null && row->prio != 0;
    if (is_mx || is_srv) {
        int nf = count_fields(row->content, clen);
        int have_prio_fields = is_mx ? 2 : 4;
        if (nf == have_prio_fields - 1) {
            if (!row->prio_null && (row->prio < 0 || row->prio > 65535)) {
                zfail(z, true, id, "prio %lld is outside 0..65535", (long long)row->prio);
                return -1;
            }
            prepend = true;
            prio_val = row->prio_null ? 0 : (unsigned)row->prio;
        } else if (nf == have_prio_fields && prio_nz) {
            zfail(z, true, id, "%s content already has a %s and prio is %lld: ambiguous", type,
                  is_mx ? "preference" : "priority", (long long)row->prio);
            return -1;
        }
    } else if (prio_nz) {
        if (z->n_prio_ignored++ == 0) z->first_prio_ignored_id = id;
    }

    /* SOA: at the apex, with a serial.  B8t-1: several rows are allowed (a tinydns zone has one SOA per location, a tagged zone one per
     * tag); they must have one serial (checked with the records in pdns_zone_finish()) */
    if (strcmp(type, "SOA") == 0) {
        if (!domain_names_match_ci(owner, z->name)) {
            zfail(z, true, id, "SOA record at '%.200s', not at the zone apex", owner);
            return -1;
        }
        if (z->n_soa++ == 0) {
            z->soa_row_id = id;
            z->soa_row_index = z->n_rows;     /* the row about to be added */
        }
        if (!pdns_soa_serial(row->content, NULL)) {
            zfail(z, true, id, "SOA serial is not a decimal number up to 4294967295");
            return -1;
        }
    }

    /* (the rows seen are counted against max-zone-records above: a row is one RR of the zone image, the SOA once as the image has it (0.7 M3; the ZONE_DATA stream counted it twice, RFC 5936 2.2),
     * so the count that ZONE_BEGIN carries cannot pass the limit that the Backend applies to it) */

    /* the line.  The canonical owner unescapes ';' '"' '(' ')' '$' '@' that the row escaped (pdns_text_check() saw them
     * escaped); written as they are they would start a comment or a directive in the line (RFC 1035 5.1) */
    char otok[2 * DNS_NAME_TEXT_SIZE];
    size_t olen = dns_name_zone_token(owner, otok, sizeof(otok));
    if (olen == (size_t)-1) {
        zfail(z, true, id, "owner name is too long");
        return -1;
    }
    int tr = text_reserve(z, olen + clen + tl + 64);
    if (tr == 0 && !rows_reserve(z)) tr = -1;
    if (tr != 0) {
        zfail(z, true, id, "%s", tr > 0 ? "zone text exceeds the size limit (max-text-bytes)" : "out of memory");
        return -1;
    }
    if (store_ordername(z, row->ordername) != 0) {
        zfail(z, true, id, "out of memory");
        return -1;
    }
    z->line_off[z->n_rows] = z->text_len;
    z->line_id[z->n_rows] = id;
    z->n_rows++;
    char *w = z->text + z->text_len;
    memcpy(w, otok, olen);
    w += olen;
    w += sprintf(w, " %u IN %s ", ttl, type);
    if (prepend) w += sprintf(w, "%u ", prio_val);
    memcpy(w, row->content, clen);
    w += clen;
    *w++ = '\n';
    *w = '\0';
    z->text_len = (size_t)(w - z->text);
    return 0;
}

int pdns_zone_add_meta(pdns_zone_t *z, const db_meta_row_t *row) {
    if (z->failed) return -1;
    if (z->finished) {
        zfail(z, false, 0, "internal error: metadata added after pdns_zone_finish()");
        return -1;
    }
    if (!row->kind || !*row->kind) return 0;
    size_t kl = strlen(row->kind);
    size_t cl = row->content ? strlen(row->content) : 0;
    if (kl > 64) {
        zwarn(z, false, 0, "domainmetadata kind longer than 64 bytes ignored");
        return 0;
    }
    if (cl > PDNS_MAX_META_CONTENT) {
        zwarn(z, false, 0, "domainmetadata %.64s content longer than %u bytes ignored", row->kind, PDNS_MAX_META_CONTENT);
        return 0;
    }
    if (z->n_meta >= PDNS_MAX_META_ROWS) {
        zfail(z, false, 0, "more than %u domainmetadata rows", PDNS_MAX_META_ROWS);
        return -1;
    }
    if (z->n_meta >= z->meta_cap) {
        size_t nc = z->meta_cap ? z->meta_cap * 2 : 16;
        pdns_meta_t *nm = realloc(z->meta, nc * sizeof(*nm));
        if (!nm) {
            zfail(z, false, 0, "out of memory");
            return -1;
        }
        z->meta = nm;
        z->meta_cap = nc;
    }
    pdns_meta_t *m = &z->meta[z->n_meta];
    memcpy(m->kind, row->kind, kl + 1);
    m->content = malloc(cl + 1);
    if (!m->content) {
        zfail(z, false, 0, "out of memory");
        return -1;
    }
    if (cl) memcpy(m->content, row->content, cl);
    m->content[cl] = '\0';
    z->n_meta++;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* B8: Extended AXFR attributes (design 3.6a, 3.7)                                                                */
/* ------------------------------------------------------------------------------------------------------------- */

#define PDNS_MAX_TAG 63             /* a tag state record carries at most 63 octets (axfr_session_t.current_*_tag) */
#define PDNS_MAX_TDNS_LOCS 4096     /* the limit of the tinydns data parser */

/* a tag name: 1-63 printable characters, no blank; "none" and "default" clear a tag in a zone file ($LOCATION none) */
static bool tag_name_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > PDNS_MAX_TAG) return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x21 || (unsigned char)s[i] > 0x7E) return false;
    return strcasecmp(s, "none") != 0 && strcasecmp(s, "default") != 0;
}

/* a tinydns location code: 1-2 printable characters (the data file takes any octet but the colon; the database keeps text) */
static bool tdns_code_ok(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 2) return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x21 || (unsigned char)s[i] > 0x7E) return false;
    return true;
}

static int ext_prep(pdns_zone_t *z, const char *what) {
    if (z->failed) return -1;
    if (z->finished) {
        zfail(z, false, 0, "internal error: %s added after pdns_zone_finish()", what);
        return -1;
    }
    return 0;
}

static bool ext_grow(void **v, size_t *cap, size_t n, size_t esz) {
    if (n < *cap) return true;
    size_t nc = *cap ? *cap * 2 : 16;
    void *nv = realloc(*v, nc * esz);
    if (!nv) return false;
    *v = nv;
    *cap = nc;
    return true;
}

int pdns_zone_add_tags(pdns_zone_t *z, const db_tag_row_t *row) {
    if (ext_prep(z, "record tags") != 0) return -1;
    const char *loc = row->location_tag && *row->location_tag ? row->location_tag : NULL;
    const char *ecs = row->ecs_tag && *row->ecs_tag ? row->ecs_tag : NULL;
    if (!loc && !ecs) return 0;
    if (loc && !tag_name_ok(loc)) {
        zfail(z, true, row->record_id, "karidns_record_tags.location_tag is not a tag name (1-63 printable characters without blanks; none and default are reserved)");
        return -1;
    }
    if (ecs && !tag_name_ok(ecs)) {
        zfail(z, true, row->record_id, "karidns_record_tags.ecs_tag is not a tag name (1-63 printable characters without blanks; none and default are reserved)");
        return -1;
    }
    if (z->n_tags >= z->opts.max_records) {
        zfail(z, false, 0, "more karidns_record_tags rows than max-zone-records");
        return -1;
    }
    char *l = loc ? strdup(loc) : NULL, *e = ecs ? strdup(ecs) : NULL;
    if ((loc && !l) || (ecs && !e) || !ext_grow((void **)&z->tags, &z->tags_cap, z->n_tags, sizeof(*z->tags))) {
        free(l);
        free(e);
        zfail(z, false, 0, "out of memory");
        return -1;
    }
    z->tags[z->n_tags++] = (struct pdns_tagrow){ row->record_id, l, e };
    return 0;
}

int pdns_zone_add_tinydns(pdns_zone_t *z, const db_tinydns_row_t *row) {
    if (ext_prep(z, "tinydns attributes") != 0) return -1;
    const char *loc = row->loc && *row->loc ? row->loc : NULL;
    int64_t ttd = row->ttd_null ? 0 : row->ttd;
    if (loc && !tdns_code_ok(loc)) {
        zfail(z, true, row->record_id, "karidns_record_tinydns.loc is not a location code (1 or 2 printable characters)");
        return -1;
    }
    if (ttd < 0) {
        zfail(z, true, row->record_id, "karidns_record_tinydns.ttd is negative");
        return -1;
    }
    if (row->countdown && ttd == 0) {
        zfail(z, true, row->record_id, "karidns_record_tinydns: countdown without a ttd");
        return -1;
    }
    if (!loc && ttd == 0) return 0;
    if (z->n_tdns >= z->opts.max_records) {
        zfail(z, false, 0, "more karidns_record_tinydns rows than max-zone-records");
        return -1;
    }
    if (!ext_grow((void **)&z->tdns, &z->tdns_cap, z->n_tdns, sizeof(*z->tdns))) {
        zfail(z, false, 0, "out of memory");
        return -1;
    }
    struct pdns_tdrow *t = &z->tdns[z->n_tdns++];
    t->id = row->record_id;
    t->ttd = ttd;
    t->loc[0] = loc ? loc[0] : 0;
    t->loc[1] = loc && loc[1] ? loc[1] : 0;
    t->countdown = row->countdown;
    return 0;
}

static void defs_free(ecs_tag_def_t *d, int n) {
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < d[i].cidr_count; j++) free(d[i].cidrs[j].cidr);
        free(d[i].cidrs);
        free(d[i].tag);
    }
    free(d);
}

/* a $LOCATION-TAG / $ECS-SUBNET-TAG line of a zone file is one definition (one tag, several CIDRs, first match wins); the
 * database has one CIDR per row, so the consecutive rows of one tag are one definition.  -1: out of memory */
static int defs_add(ecs_tag_def_t **defs, int *n, pdns_defs_cap_t *cap, const char *tag, const char *cidr) {
    if (*n > 0 && strcmp((*defs)[*n - 1].tag, tag) == 0) {
        ecs_tag_def_t *d = &(*defs)[*n - 1];
        if (d->cidr_count >= cap->last_cap) {        /* (a tag may have tens of thousands of prefixes: the list of the last definition grows by doubling) */
            int ncap = cap->last_cap > INT_MAX / 2 ? INT_MAX : cap->last_cap * 2;
            if (ncap <= d->cidr_count) return -1;
            ecs_cidr_entry_t *nc = realloc(d->cidrs, (size_t)ncap * sizeof(*nc));
            if (!nc) return -1;
            d->cidrs = nc;
            cap->last_cap = ncap;
        }
        char *c = strdup(cidr);
        if (!c) return -1;
        ecs_cidr_entry_t *e = &d->cidrs[d->cidr_count];
        memset(e, 0, sizeof(*e));
        e->cidr = c;
        cidr_entry_parse(&e->parsed, c);
        d->cidr_count++;
        return 0;
    }
    if ((size_t)*n >= cap->defs_cap) {
        size_t ncap = cap->defs_cap ? cap->defs_cap * 2 : 8;
        ecs_tag_def_t *grown = realloc(*defs, ncap * sizeof(**defs));
        if (!grown) return -1;
        *defs = grown;
        cap->defs_cap = ncap;
    }
    ecs_tag_def_t *nd = *defs;
    cap->last_cap = 1;
    ecs_tag_def_t *d = &nd[*n];
    memset(d, 0, sizeof(*d));
    d->tag = strdup(tag);
    d->cidrs = calloc(1, sizeof(*d->cidrs));
    if (d->cidrs) d->cidrs[0].cidr = strdup(cidr);
    if (!d->tag || !d->cidrs || !d->cidrs[0].cidr) {
        free(d->tag);
        if (d->cidrs) free(d->cidrs[0].cidr);
        free(d->cidrs);
        return -1;
    }
    cidr_entry_parse(&d->cidrs[0].parsed, d->cidrs[0].cidr);
    d->cidr_count = 1;
    (*n)++;
    return 0;
}

int pdns_zone_add_tagdef(pdns_zone_t *z, const db_tagdef_row_t *row) {
    if (ext_prep(z, "tag definitions") != 0) return -1;
    const char *kind = row->kind ? row->kind : "";
    const char *tag = row->tag ? row->tag : "";
    const char *cidr = row->cidr ? row->cidr : "";
    int k;
    if (strcasecmp(kind, "location") == 0) k = 0;
    else if (strcasecmp(kind, "ecs") == 0) k = 1;
    else if (strcasecmp(kind, "tinydns") == 0) k = 2;
    else {
        zwarn(z, false, 0, "karidns_zone_tagdefs row of kind '%.20s' ignored (location, ecs or tinydns)", kind);
        return 0;
    }
    if (z->n_def_rows >= z->opts.max_records) {
        zfail(z, false, 0, "more karidns_zone_tagdefs rows than max-zone-records");
        return -1;
    }
    cidr_entry_t ce;
    if (strlen(cidr) > 64 || !cidr_entry_parse(&ce, cidr) || ce.is_any) {
        zfail(z, false, 0, "karidns_zone_tagdefs (%.20s '%.40s'): '%.70s' is not an address or prefix", kind, tag, cidr);
        return -1;
    }
    z->n_def_rows++;
    if (k == 2) {
        if (!tdns_code_ok(tag)) {
            zfail(z, false, 0, "karidns_zone_tagdefs (tinydns): '%.40s' is not a location code (1 or 2 printable characters)", tag);
            return -1;
        }
        if (ce.family != AF_INET) {
            zfail(z, false, 0, "karidns_zone_tagdefs (tinydns '%.4s'): '%.70s' is not an IPv4 prefix (tinydns locations are IPv4 only)", tag, cidr);
            return -1;
        }
        if (z->n_locs >= PDNS_MAX_TDNS_LOCS) {
            zfail(z, false, 0, "more than %d tinydns location definitions", PDNS_MAX_TDNS_LOCS);
            return -1;
        }
        tinydns_location_entry_t *nl = realloc(z->locs, (size_t)(z->n_locs + 1) * sizeof(*nl));
        if (!nl) {
            zfail(z, false, 0, "out of memory");
            return -1;
        }
        z->locs = nl;
        tinydns_location_entry_t *e = &nl[z->n_locs++];
        memset(e, 0, sizeof(*e));
        e->code[0] = tag[0];
        e->code[1] = tag[1] ? tag[1] : 0;
        e->prefix_bits = ce.prefix;
        for (int i = 0; i < 4; i++) e->prefix[i] = (uint8_t)(ce.addr[i] & ce.mask[i]);     /* the network part only, as the data file parser does */
        return 0;
    }
    if (!tag_name_ok(tag)) {
        zfail(z, false, 0, "karidns_zone_tagdefs (%.20s): '%.70s' is not a tag name (1-63 printable characters without blanks; none and default are reserved)", kind, tag);
        return -1;
    }
    if (k == 0 ? defs_add(&z->loc_defs, &z->n_loc_defs, &z->loc_cap, tag, cidr) : defs_add(&z->ecs_defs, &z->n_ecs_defs, &z->ecs_cap, tag, cidr)) {
        zfail(z, false, 0, "out of memory");
        return -1;
    }
    return 0;
}

static void ext_free(pdns_zone_t *z) {
    for (size_t i = 0; i < z->n_tags; i++) {
        free(z->tags[i].loc);
        free(z->tags[i].ecs);
    }
    free(z->tags);
    free(z->tdns);
    defs_free(z->loc_defs, z->n_loc_defs);
    defs_free(z->ecs_defs, z->n_ecs_defs);
    free(z->locs);
}

typedef struct { int64_t id; size_t idx; } id_idx_t;

static int id_idx_cmp(const void *a, const void *b) {
    const id_idx_t *x = a, *y = b;
    if (x->id != y->id) return x->id < y->id ? -1 : 1;
    return x->idx < y->idx ? -1 : x->idx > y->idx;
}

/* the arena index of the row with records.id id, (size_t)-1 if no enabled non-ENT row has it */
static size_t id_find(const id_idx_t *v, size_t n, int64_t id) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (v[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && v[lo].id == id ? v[lo].idx : (size_t)-1;
}

/* Attach the attributes to the parsed records (one row = one line = one record, so arena.records[i] is the row z->line_id[i]) and
 * hand the zone level tables to the arena.  Before the presigned rebuild: the arena holds the rows only.  0, or -1 (zone failed). */
static int ext_apply(pdns_zone_t *z) {
    zone_arena_t *a = &z->arena;
    if (z->n_tags || z->n_tdns) {
        id_idx_t *v = malloc((a->count ? a->count : 1) * sizeof(*v));
        if (!v) {
            zfail(z, false, 0, "out of memory");
            return -1;
        }
        for (size_t i = 0; i < a->count; i++) {
            v[i].id = z->line_id[i];
            v[i].idx = i;
        }
        qsort(v, a->count, sizeof(*v), id_idx_cmp);
        size_t stale = 0;
        int64_t first_stale = 0;
        for (size_t t = 0; t < z->n_tags && !z->failed; t++) {
            size_t i = id_find(v, a->count, z->tags[t].id);
            if (i == (size_t)-1) {
                if (!stale++) first_stale = z->tags[t].id;
                continue;
            }
            dns_record_t *r = &a->records[i];
            if (r->bind_location_tag || r->ecs_subnet_tag) {
                zfail(z, true, z->tags[t].id, "two rows in karidns_record_tags for this record");
                break;
            }
            if ((z->tags[t].loc && !(r->bind_location_tag = arena_strdup(a, z->tags[t].loc))) ||
                (z->tags[t].ecs && !(r->ecs_subnet_tag = arena_strdup(a, z->tags[t].ecs)))) {
                zfail(z, false, 0, "out of memory");
                break;
            }
        }
        for (size_t t = 0; t < z->n_tdns && !z->failed; t++) {
            size_t i = id_find(v, a->count, z->tdns[t].id);
            if (i == (size_t)-1) {
                if (!stale++) first_stale = z->tdns[t].id;
                continue;
            }
            dns_record_t *r = &a->records[i];
            if (r->tinydns_ttd || r->tinydns_loc[0] || r->tinydns_loc[1]) {
                zfail(z, true, z->tdns[t].id, "two rows in karidns_record_tinydns for this record");
                break;
            }
            r->tinydns_ttd = (time_t)z->tdns[t].ttd;
            r->tinydns_ttl_countdown = z->tdns[t].countdown;
            r->tinydns_loc[0] = z->tdns[t].loc[0];
            r->tinydns_loc[1] = z->tdns[t].loc[1];
        }
        free(v);
        if (z->failed) return -1;
        if (stale)
            zwarn(z, true, first_stale, "%zu row(s) of karidns_record_tags / karidns_record_tinydns belong to no enabled record of the zone (first shown)", stale);
    }
    a->bind_location_tags = z->loc_defs;
    a->bind_location_tag_count = z->n_loc_defs;
    a->bind_ecs_tags = z->ecs_defs;
    a->bind_ecs_tag_count = z->n_ecs_defs;
    a->locations = z->locs;
    a->location_count = z->n_locs;
    z->loc_defs = z->ecs_defs = NULL;
    z->n_loc_defs = z->n_ecs_defs = 0;
    z->locs = NULL;
    z->n_locs = 0;
    if (z->flags & PDNS_F_TINYDNS) a->is_tinydns_format = true;
    z->has_ext = a->bind_location_tag_count || a->bind_ecs_tag_count || a->location_count;
    for (size_t i = 0; i < a->count && !z->has_ext; i++) {
        const dns_record_t *r = &a->records[i];
        if (r->bind_location_tag || r->ecs_subnet_tag || r->tinydns_ttd || r->tinydns_loc[0] || r->tinydns_loc[1]) z->has_ext = true;
    }
    if (z->n_soa > 1) z->has_ext = true;       /* B8t-2: several SOA rows travel in the version 3 encoding (SOA_SET) */
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* metadata -> flags, profile, settings text (design 3.5)                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct { char **v; size_t n, cap; } strlist_t;

static void strlist_free(strlist_t *l) {
    for (size_t i = 0; i < l->n; i++) free(l->v[i]);
    free(l->v);
    memset(l, 0, sizeof(*l));
}

/* adds s (copied) unless already present; false on out of memory */
static bool strlist_add(strlist_t *l, const char *s, bool *dup) {
    *dup = false;
    for (size_t i = 0; i < l->n; i++)
        if (strcmp(l->v[i], s) == 0) {
            *dup = true;
            return true;
        }
    if (l->n >= l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 8;
        char **nv = realloc(l->v, nc * sizeof(char *));
        if (!nv) return false;
        l->v = nv;
        l->cap = nc;
    }
    char *d = strdup(s);
    if (!d) return false;
    l->v[l->n++] = d;
    return true;
}

typedef struct { char *buf; size_t len, cap; bool oom; } sbuf_t;

static void sb_add(sbuf_t *b, const char *s) {
    size_t n = strlen(s);
    if (b->oom) return;
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 128;
        while (nc < b->len + n + 1) nc *= 2;
        char *nb = realloc(b->buf, nc);
        if (!nb) {
            b->oom = true;
            return;
        }
        b->buf = nb;
        b->cap = nc;
    }
    memcpy(b->buf + b->len, s, n + 1);
    b->len += n;
}

static void trim_blanks(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = '\0';
    size_t lead = 0;
    while (s[lead] == ' ' || s[lead] == '\t') lead++;
    if (lead) memmove(s, s + lead, strlen(s + lead) + 1);
}

bool pdns_presigned_value(const char *content) {
    if (!content) return false;
    while (*content == ' ' || *content == '\t') content++;
    if (content[0] != '1') return false;
    const char *p = content + 1;
    while (*p == ' ' || *p == '\t') p++;
    return *p == '\0';
}

static bool charset_ok(const char *s, size_t maxlen, const char *extra) {
    size_t n = strlen(s);
    if (n == 0 || n > maxlen) return false;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && !strchr(extra, s[i])) return false;
    return true;
}

/* address or CIDR prefix for an ACL: only characters that cannot change the syntax of the statement are let through,
 * then the real parser of the server decides */
static bool acl_addr_ok(const char *s) {
    if (!charset_ok(s, 64, ":./")) return false;
    for (const char *p = s; *p; p++)
        if (isalpha((unsigned char)*p) && !isxdigit((unsigned char)*p)) return false;
    cidr_entry_t e;
    return cidr_entry_parse(&e, s) && !e.is_any;
}

/* A TSIG key name.  In allow-update a key is kept in the ACL list as a bare name, and the config parser reads such an
 * entry as the built-in ACL names (any / none / localhost / localnets, any case) or as an address before it tries a
 * key: a key called "any" or "192.0.2.1" would be refused or, worse, turn into an address entry.  Such names are not
 * accepted here, so a key reference can never mean something else. */
static bool key_name_ok(const char *s) {
    if (!charset_ok(s, 255, "._-")) return false;
    size_t n = strlen(s);
    if (s[n - 1] == '.') n--;
    static const char *const builtin[] = { "any", "none", "localhost", "localnets" };
    for (size_t i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
        if (n == strlen(builtin[i]) && strncasecmp(s, builtin[i], n) == 0) return false;
    cidr_entry_t e;
    return !cidr_entry_parse(&e, s);
}

/* also-notify: ip, ip:port, [ip]:port or a bare IPv6 address -> "ip" / "ip port N" */
static bool notify_entry(const char *s, char *out, size_t cap) {
    char ip[64];
    long port = 0;
    size_t n = strlen(s);
    if (n == 0 || n > 80) return false;
    if (s[0] == '[') {
        const char *rb = strchr(s, ']');
        if (!rb || rb - s - 1 <= 0 || rb - s - 1 >= (long)sizeof(ip)) return false;
        memcpy(ip, s + 1, (size_t)(rb - s - 1));
        ip[rb - s - 1] = '\0';
        if (rb[1] == ':') {
            char *end;
            port = strtol(rb + 2, &end, 10);
            if (end == rb + 2 || *end || port < 1 || port > 65535) return false;
        } else if (rb[1] != '\0') {
            return false;
        }
        struct in6_addr a6;
        if (inet_pton(AF_INET6, ip, &a6) != 1) return false;
    } else {
        size_t colons = 0;
        for (const char *p = s; *p; p++) colons += (*p == ':');
        if (colons == 1) {
            const char *c = strchr(s, ':');
            if ((size_t)(c - s) >= sizeof(ip)) return false;
            memcpy(ip, s, (size_t)(c - s));
            ip[c - s] = '\0';
            char *end;
            port = strtol(c + 1, &end, 10);
            if (end == c + 1 || *end || port < 1 || port > 65535) return false;
            struct in_addr a4;
            if (inet_pton(AF_INET, ip, &a4) != 1) return false;
        } else {
            if (n >= sizeof(ip)) return false;
            memcpy(ip, s, n + 1);
            struct in_addr a4;
            struct in6_addr a6;
            if (inet_pton(AF_INET, ip, &a4) != 1 && inet_pton(AF_INET6, ip, &a6) != 1) return false;
        }
    }
    if (port) snprintf(out, cap, "%s port %ld", ip, port);
    else snprintf(out, cap, "%s", ip);
    return true;
}

/* value of an X-KARIDNS-<option>; on success *out is the text to emit */
typedef enum { OPT_INT, OPT_INT_SUFFIX, OPT_BACKOFF, OPT_AFA, OPT_BOOL, OPT_CACHE } opt_kind_t;
static const struct { const char *name; opt_kind_t kind; long long lo, hi; } k_options[] = {
    { "notify-retries", OPT_INT, 0, NOTIFY_RETRIES_MAX },
    { "notify-retry-interval", OPT_INT, 1, NOTIFY_RETRY_INTERVAL_MAX },
    { "notify-retry-backoff", OPT_BACKOFF, 0, 0 },
    { "notify-tcp-timeout", OPT_INT, 1, NOTIFY_TCP_TIMEOUT_MAX },
    { "ixfr-history", OPT_INT, 0, IXFR_HISTORY_MAX },
    { "additional-from-auth", OPT_AFA, 0, 0 },
    { "disable-auto-tc-flag", OPT_BOOL, 0, 0 },
    { "zone-udp-bufsize", OPT_INT, KARIDNS_UDP_BUFSIZE_MIN, KARIDNS_UDP_BUFSIZE_MAX },
    { "zone-tcp-mss", OPT_INT, KARIDNS_TCP_MSS_MIN, KARIDNS_TCP_MSS_MAX },
    { "zone-tcp-window", OPT_INT_SUFFIX, KARIDNS_TCP_BUF_MIN, KARIDNS_TCP_BUF_MAX },
    { "zone-tcp-sndbuf", OPT_INT_SUFFIX, KARIDNS_TCP_BUF_MIN, KARIDNS_TCP_BUF_MAX },
    { "cache", OPT_CACHE, 0, 0 },                      /* D1a step 5: pin | no-cache | auto (the memory limit of database { }) */
};
#define N_OPTIONS (sizeof(k_options) / sizeof(k_options[0]))

/* same acceptance rules as parse_transport_param() / parse_additional_from_auth() / parse_config_bool() in
 * dns_config_parser.c: the generated text must always be accepted by it */
static bool option_value_ok(size_t oi, const char *v) {
    switch (k_options[oi].kind) {
    case OPT_INT:
    case OPT_INT_SUFFIX: {
        size_t n = strlen(v);
        size_t dn = n;
        long long mult = 1;
        if (k_options[oi].kind == OPT_INT_SUFFIX && n > 1) {
            char s = v[n - 1];
            if (s == 'k' || s == 'K') { mult = 1024; dn = n - 1; }
            else if (s == 'm' || s == 'M') { mult = 1024 * 1024; dn = n - 1; }
        }
        if (dn == 0 || dn > 10) return false;
        long long x = 0;
        for (size_t i = 0; i < dn; i++) {
            if (v[i] < '0' || v[i] > '9') return false;
            x = x * 10 + (v[i] - '0');
        }
        if (x > k_options[oi].hi / mult) return false;
        x *= mult;
        return x >= k_options[oi].lo && x <= k_options[oi].hi;
    }
    case OPT_BACKOFF:
        return strcasecmp(v, "fixed") == 0 || strcasecmp(v, "exponential") == 0;
    case OPT_CACHE:
        return strcasecmp(v, "pin") == 0 || strcasecmp(v, "no-cache") == 0 || strcasecmp(v, "auto") == 0;
    case OPT_AFA:
        if (strcasecmp(v, "in-domain") == 0 || strcasecmp(v, "in-zone") == 0) return true;
        /* fallthrough */
    case OPT_BOOL:
        return strcasecmp(v, "yes") == 0 || strcasecmp(v, "true") == 0 || strcmp(v, "1") == 0 ||
               strcasecmp(v, "no") == 0 || strcasecmp(v, "false") == 0 || strcmp(v, "0") == 0;
    }
    return false;
}

static bool kind_answer_changing(const char *k) {
    static const char *const exact[] = { "ENABLE-LUA-RECORDS", "LUA-AXFR-SCRIPT", "NSEC3NARROW", "PUBLISH-CDS",
                                         "PUBLISH-CDNSKEY" };
    /* SOA-EDIT changes the SOA in answers and transfers; SOA-EDIT-API and SOA-EDIT-DNSUPDATE only act when the API or an UPDATE edits the zone (pdnsutil adds SOA-EDIT-API to every new zone: no warning) */
    if (strcasecmp(k, "SOA-EDIT") == 0) return true;
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++)
        if (strcasecmp(k, exact[i]) == 0) return true;
    return false;
}

/* B7b: domains.master of a SLAVE / CONSUMER zone -> "masters { ip; ip port N; }; ".  PowerDNS writes the addresses separated by
 * commas (blanks are tolerated), each ip, ip:port, [ip]:port or a bare IPv6 address; a host name is not supported (the Backend
 * connects to addresses only).  An entry that is none of these fails the zone: a transfer from a wrong master is worse than none. */
#define PDNS_MAX_MASTERS 16
#define MASTER_SEP ", \t\r\n"

static bool build_masters(pdns_zone_t *z, sbuf_t *sb) {
    strlist_t l = {0};
    char *copy = z->master ? strdup(z->master) : NULL;
    bool ok = true;
    if (z->master && !copy) {
        zfail(z, false, 0, "out of memory");
        return false;
    }
    for (char *save = NULL, *tok = copy ? strtok_r(copy, MASTER_SEP, &save) : NULL; tok && ok; tok = strtok_r(NULL, MASTER_SEP, &save)) {
        char ent[160];
        bool dup;
        if (!notify_entry(tok, ent, sizeof(ent))) {
            zfail(z, false, 0, "domains.master entry '%.64s' is not an IP address[:port] (host names are not supported)", tok);
            ok = false;
        } else if (l.n >= PDNS_MAX_MASTERS) {
            zwarn(z, false, 0, "domains.master has more than %d entries, the rest is ignored", PDNS_MAX_MASTERS);
            break;
        } else if (/* PowerDNS sends to port 53 when domains.master has none; KariDNS would take options { port } for a masters entry without a
                    * port (BIND, batch 10), so the PowerDNS meaning is written out (an entry is at most 75 octets: the suffix fits in ent) */
                   (strstr(ent, " port ") == NULL && strlcat(ent, " port 53", sizeof(ent)) >= sizeof(ent)) || !strlist_add(&l, ent, &dup)) {
            zfail(z, false, 0, "out of memory");
            ok = false;
        }
    }
    free(copy);
    if (ok && l.n == 0) {
        zfail(z, false, 0, "domains.master is %s: a %s zone needs at least one master address", z->master ? "empty" : "NULL",
              z->zkind == KDB_ZK_CATALOG ? "CONSUMER" : "SLAVE");
        ok = false;
    }
    if (ok) {
        sb_add(sb, "masters {");
        for (size_t i = 0; i < l.n; i++) {
            sb_add(sb, " ");
            sb_add(sb, l.v[i]);
            sb_add(sb, ";");
        }
        sb_add(sb, " }; ");
    }
    strlist_free(&l);
    return ok;
}

static bool build_settings(pdns_zone_t *z) {
    strlist_t axfr_from = {0}, axfr_keys = {0}, notify = {0}, upd_from = {0}, upd_keys = {0}, trusted = {0};
    bool have_axfr = false, have_upd = false, have_notify = false, have_nsec3param = false, have_presigned = false,
         have_format = false, have_profile = false, have_tsig = false, upd_from_rows = false, upd_keys_rows = false;
    char tsig_key[256] = "";
    char opt_val[N_OPTIONS][34];
    bool opt_set[N_OPTIONS];
    memset(opt_val, 0, sizeof(opt_val));
    memset(opt_set, 0, sizeof(opt_set));
    char *warned[32];
    size_t n_warned = 0;
    bool ok = true;

    for (size_t i = 0; i < z->n_meta && ok; i++) {
        const char *kind = z->meta[i].kind;
        char *content = z->meta[i].content;
        trim_blanks(content);
        bool dup;
        if (strcasecmp(kind, "PRESIGNED") == 0) {
            if (have_presigned) continue;
            have_presigned = true;
            if (pdns_presigned_value(content)) z->flags |= PDNS_F_PRESIGNED;
            else if (strcmp(content, "0") != 0 && *content)
                zwarn(z, false, 0, "PRESIGNED metadata value '%.32s' is not 1: zone treated as not presigned", content);
        } else if (strcasecmp(kind, "X-KARIDNS-FORMAT") == 0) {
            if (have_format) continue;
            have_format = true;
            if (strcasecmp(content, "tinydns") == 0) z->flags |= PDNS_F_TINYDNS;
            else if (strcasecmp(content, "bind") != 0 && strcasecmp(content, "zone") != 0)
                zwarn(z, false, 0, "X-KARIDNS-FORMAT value '%.32s' unknown, ignored", content);
        } else if (strcasecmp(kind, "X-KARIDNS-SIGNER") == 0) {
            /* 0.6.0 item C: the zone is kept signed by karidns-signer.  Nothing for the Backend to know: the signer's zone is served as it is (presigned); the
             * loader reads the kind itself (a change of the zone is not reloaded until the signer asks, karidns_dbloader.c) */
        } else if (strcasecmp(kind, "ENABLE-LUA-RECORDS") == 0) {
            /* B9a, D13: LUA records are not run.  PowerDNS answers them when this metadata is 1; here that would silently change the answers, so the
             * zone is refused (the version in service stays) until the operator takes the metadata away.  The rows themselves are kept for the
             * transfer (TYPE65402) and never answered, as in PowerDNS with enable-lua-records=no */
            if (strcmp(content, "1") == 0) {
                zfail(z, false, 0, "domainmetadata ENABLE-LUA-RECORDS is 1: LUA records are not supported (KariDNS keeps them for the zone transfer and does not answer them)");
                ok = false;
            }
        } else if (strcasecmp(kind, "NSEC3PARAM") == 0) {
            if (have_nsec3param) continue;
            have_nsec3param = true;
            z->nsec3param = strdup(content);
            if (!z->nsec3param) ok = false;
        } else if (strcasecmp(kind, "X-KARIDNS-PROFILE") == 0) {
            if (have_profile) continue;
            have_profile = true;
            if (charset_ok(content, 64, "._-")) snprintf(z->profile, sizeof(z->profile), "%s", content);
            else zwarn(z, false, 0, "X-KARIDNS-PROFILE value is not a valid profile name, ignored");
        } else if (strcasecmp(kind, "ALLOW-AXFR-FROM") == 0 || strcasecmp(kind, "ALLOW-DNSUPDATE-FROM") == 0) {
            bool upd = strcasecmp(kind, "ALLOW-DNSUPDATE-FROM") == 0;
            if (upd) have_upd = upd_from_rows = true;
            else have_axfr = true;
            strlist_t *l = upd ? &upd_from : &axfr_from;
            if (!acl_addr_ok(content)) {
                zwarn(z, false, 0, "%.40s entry '%.64s' is not an address or prefix (AUTO-NS and the like are not supported), ignored",
                      kind, content);
            } else if (l->n >= PDNS_MAX_LIST) {
                zwarn(z, false, 0, "%.40s has more than %d entries, rest ignored", kind, PDNS_MAX_LIST);
            } else if (!strlist_add(l, content, &dup)) {
                ok = false;
            }
        } else if (strcasecmp(kind, "TSIG-ALLOW-AXFR") == 0 || strcasecmp(kind, "TSIG-ALLOW-DNSUPDATE") == 0) {
            bool upd = strcasecmp(kind, "TSIG-ALLOW-DNSUPDATE") == 0;
            if (upd) have_upd = upd_keys_rows = true;
            else have_axfr = true;
            strlist_t *l = upd ? &upd_keys : &axfr_keys;
            if (!key_name_ok(content)) {
                zwarn(z, false, 0, "%.40s key name is not valid (letters, digits, '.', '_', '-'), ignored", kind);
            } else if (l->n >= PDNS_MAX_LIST) {
                zwarn(z, false, 0, "%.40s has more than %d entries, rest ignored", kind, PDNS_MAX_LIST);
            } else if (!strlist_add(l, content, &dup)) {
                ok = false;
            }
        } else if (strcasecmp(kind, "ALSO-NOTIFY") == 0) {
            have_notify = true;
            char ent[160];
            if (!notify_entry(content, ent, sizeof(ent))) {
                zwarn(z, false, 0, "ALSO-NOTIFY entry '%.64s' is not an address[:port], ignored", content);
            } else if (notify.n >= PDNS_MAX_LIST) {
                zwarn(z, false, 0, "ALSO-NOTIFY has more than %d entries, rest ignored", PDNS_MAX_LIST);
            } else if (!strlist_add(&notify, ent, &dup)) {
                ok = false;
            }
        } else if (strcasecmp(kind, "AXFR-MASTER-TSIG") == 0) {
            if (have_tsig) {
                zwarn(z, false, 0, "AXFR-MASTER-TSIG has more than one row, the first is used");
                continue;
            }
            have_tsig = true;
            if (key_name_ok(content)) snprintf(tsig_key, sizeof(tsig_key), "%s", content);
            else zwarn(z, false, 0, "AXFR-MASTER-TSIG key name is not valid, ignored");
        } else if (strcasecmp(kind, "X-KARIDNS-ECS-TRUSTED-RESOLVERS") == 0) {
            /* B8 (design 3.5): the resolvers whose EDNS Client Subnet option is believed (zone option ecs-trusted-resolvers): addresses / prefixes,
             * blank or comma separated, one or several rows, a leading '!' excludes (first match decides).  An entry that is not an address
             * or prefix fails the zone: dropping a '!' entry would trust more than the operator wrote.  The Backend bounds the list by
             * acl-ceiling when the query is answered (dns_edns_ecs.c). */
            char *copy = strdup(content);
            if (!copy) {
                ok = false;
                break;
            }
            for (char *save = NULL, *tok = strtok_r(copy, ", \t", &save); tok && ok; tok = strtok_r(NULL, ", \t", &save)) {
                if (!acl_addr_ok(tok[0] == '!' ? tok + 1 : tok)) {
                    zfail(z, false, 0, "X-KARIDNS-ECS-TRUSTED-RESOLVERS entry '%.64s' is not an address or prefix (a leading ! excludes)", tok);
                    ok = false;
                } else if (trusted.n >= PDNS_MAX_LIST) {
                    zwarn(z, false, 0, "X-KARIDNS-ECS-TRUSTED-RESOLVERS has more than %d entries, rest ignored", PDNS_MAX_LIST);
                    break;
                } else if (!strlist_add(&trusted, tok, &dup)) {
                    ok = false;
                }
            }
            free(copy);
        } else if (strncasecmp(kind, "X-KARIDNS-", 10) == 0) {
            size_t oi;
            for (oi = 0; oi < N_OPTIONS; oi++)
                if (strcasecmp(kind + 10, k_options[oi].name) == 0) break;
            if (oi == N_OPTIONS) {
                zwarn(z, false, 0, "unknown zone option %.60s, ignored", kind);
            } else if (opt_set[oi]) {
                zwarn(z, false, 0, "%.60s given more than once, the first is used", kind);
            } else if (strlen(content) > 32 || !option_value_ok(oi, content)) {
                zwarn(z, false, 0, "%.60s has an invalid value '%.32s', ignored", kind, content);
                opt_set[oi] = true;     /* a later row must not override the invalid first one */
            } else {
                opt_set[oi] = true;
                snprintf(opt_val[oi], sizeof(opt_val[oi]), "%s", content);
                opt_val[oi][33] = '\0';
            }
        } else if (kind_answer_changing(kind)) {
            bool seen = false;
            for (size_t w = 0; w < n_warned; w++)
                if (strcasecmp(warned[w], kind) == 0) seen = true;
            if (!seen) {
                zwarn(z, false, 0, "PowerDNS metadata %.60s changes answers in PowerDNS and has no effect here", kind);
                if (n_warned < sizeof(warned) / sizeof(warned[0])) warned[n_warned++] = z->meta[i].kind;
            }
        }
        /* any other kind: ignored */
    }

    sbuf_t sb = {0};
    if (ok) {
        char tmp[512];
        if (z->zkind != KDB_ZK_PRIMARY && !build_masters(z, &sb)) ok = false;
        if (ok && tsig_key[0]) {
            snprintf(tmp, sizeof(tmp), "tsig-key \"%s\"; ", tsig_key);
            sb_add(&sb, tmp);
        }
        if (have_axfr) {
            sb_add(&sb, "allow-transfer {");
            if (!axfr_from.n && !axfr_keys.n) sb_add(&sb, " none;");
            for (size_t i = 0; i < axfr_from.n; i++) { sb_add(&sb, " "); sb_add(&sb, axfr_from.v[i]); sb_add(&sb, ";"); }
            for (size_t i = 0; i < axfr_keys.n; i++) { sb_add(&sb, " key \""); sb_add(&sb, axfr_keys.v[i]); sb_add(&sb, "\";"); }
            sb_add(&sb, " }; ");
            /* D14 (B7a): PowerDNS allows an AXFR when ALLOW-AXFR-FROM matches or the request is signed with a
             * TSIG-ALLOW-AXFR key; karidns.conf's allow-transfer would need both.  transfer-acl-match says "either". */
            if (axfr_from.n && axfr_keys.n) sb_add(&sb, "transfer-acl-match any; ");
        }
        if (have_notify && notify.n) {
            sb_add(&sb, "also-notify {");
            for (size_t i = 0; i < notify.n; i++) { sb_add(&sb, " "); sb_add(&sb, notify.v[i]); sb_add(&sb, ";"); }
            sb_add(&sb, " }; ");
        }
        if (have_upd) {
            /* review pdns_reader [1]: a kind that has rows but no usable entry (each was warned about above) allows
             * nobody: dropping it would leave the other kind alone, which allows more than was written (any address
             * with the key, or any key from the address) */
            bool upd_none = (upd_from_rows && !upd_from.n) || (upd_keys_rows && !upd_keys.n);
            if (upd_none && (upd_from.n || upd_keys.n))
                zwarn(z, false, 0, "%s has no valid entry: dynamic updates are refused",
                      upd_from_rows && !upd_from.n ? "ALLOW-DNSUPDATE-FROM" : "TSIG-ALLOW-DNSUPDATE");
            sb_add(&sb, "allow-update {");
            if (upd_none || (!upd_from.n && !upd_keys.n)) {
                sb_add(&sb, " none;");
            } else {
                for (size_t i = 0; i < upd_from.n; i++) { sb_add(&sb, " "); sb_add(&sb, upd_from.v[i]); sb_add(&sb, ";"); }
                for (size_t i = 0; i < upd_keys.n; i++) { sb_add(&sb, " key \""); sb_add(&sb, upd_keys.v[i]); sb_add(&sb, "\";"); }
            }
            sb_add(&sb, " }; ");
            /* D14 (B7a): PowerDNS needs the address AND the TSIG key for an update; allow-update alone would take either */
            if (!upd_none && upd_from.n && upd_keys.n) sb_add(&sb, "update-acl-match all; ");
        }
        if (trusted.n) {
            sb_add(&sb, "ecs-trusted-resolvers {");
            for (size_t i = 0; i < trusted.n; i++) { sb_add(&sb, " "); sb_add(&sb, trusted.v[i]); sb_add(&sb, ";"); }
            sb_add(&sb, " }; ");
        }
        for (size_t oi = 0; oi < N_OPTIONS; oi++) {
            if (!opt_val[oi][0]) continue;
            snprintf(tmp, sizeof(tmp), "%s %s; ", k_options[oi].name, opt_val[oi]);
            sb_add(&sb, tmp);
        }
        if (sb.len > 0 && sb.buf[sb.len - 1] == ' ') sb.buf[--sb.len] = '\0';   /* no trailing blank */
    }
    strlist_free(&axfr_from);
    strlist_free(&axfr_keys);
    strlist_free(&notify);
    strlist_free(&upd_from);
    strlist_free(&upd_keys);
    strlist_free(&trusted);
    if (!ok || sb.oom) {
        free(sb.buf);
        zfail(z, false, 0, "out of memory");
        return false;
    }
    if (sb.len > PDNS_MAX_SETTINGS) {
        free(sb.buf);
        zfail(z, false, 0, "settings text from the metadata is longer than %u bytes", PDNS_MAX_SETTINGS);
        return false;
    }
    z->settings = sb.buf ? sb.buf : strdup("");
    if (!z->settings) {
        zfail(z, false, 0, "out of memory");
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* finish: parse, check, index                                                                                    */
/* ------------------------------------------------------------------------------------------------------------- */

/* The wire decoder (parse_resource_record(): what an AXFR and an UPDATE are read with) refuses some RDATA that the zone file parser took; in a zone image such a record would be served as
 * opaque data (a target that is no name, never followed or compressed), where the stream of an earlier version failed the zone at the Backend.  A record it refuses rejected the
 * whole zone message.  The zone file parser used to accept some RDATA the wire decoder refuses (D15-2; the RFC 3597 generic form
 * "\# 0" of a PTR, "\# 3 010203" of an NS, ...).  Every record is therefore written as the wire form of an RR and read
 * back by the decoder here, so such a row fails the zone with its records.id instead of the whole zone failing later at
 * the Backend.  0 = all records accepted; 1 = *bad is the first refused one (*why says how); -1 = out of memory. */
#define PDNS_WIRE_MSG 65535u
static int wire_check_all(const pdns_zone_t *z, size_t *bad, const char **why) {
    uint8_t *buf = malloc(PDNS_WIRE_MSG);
    if (!buf) return -1;
    zone_arena_t tmp;
    zone_arena_init(&tmp);
    int rc = 0;
    for (size_t i = 0; i < z->arena.count && rc == 0; i++) {
        uint16_t off = DNS_HEADER_SIZE;
        memset(buf, 0, DNS_HEADER_SIZE);
        if (serialize_dns_record(buf, PDNS_WIRE_MSG, &off, &z->arena.records[i], NULL, NULL, 0xFFFFFFFFu) != 0) {
            *bad = i;
            *why = "RR does not fit a DNS message";
            rc = 1;
            break;
        }
        dns_record_t back;
        memset(&back, 0, sizeof(back));
        size_t pos = DNS_HEADER_SIZE;
        uint16_t type = 0;
        if (parse_resource_record_flat(buf, off, &pos, &tmp, &back, &type) != 0 || pos != off) {
            *bad = i;
            *why = "RDATA is not valid wire data for the record type (the Backend would refuse the zone)";
            rc = 1;
        }
        if ((i & 511) == 511) zone_arena_free_builder(&tmp);     /* the decoded copies are not needed */
    }
    zone_arena_destroy(&tmp);
    free(buf);
    return rc;
}

/* index of the row whose line holds byte offset off; (size_t)-1 if off is in the header line */
static size_t row_at_offset(const pdns_zone_t *z, size_t off) {
    if (z->n_rows == 0 || off < z->line_off[0]) return (size_t)-1;
    size_t lo = 0, hi = z->n_rows;     /* last i with line_off[i] <= off */
    while (hi - lo > 1) {
        size_t mid = lo + (hi - lo) / 2;
        if (z->line_off[mid] <= off) lo = mid;
        else hi = mid;
    }
    return lo;
}

/* Presigned zones (design 3.6, dns_presigned.h): the NSEC3 / NSEC RRs PowerDNS does not store are rebuilt from the rows,
 * written as zone-file lines and parsed into the same arena after the rows (so the stream order is: rows in records.id
 * order; each synthesized RR right before the stored RRSIG row that covers it, the order of a signer's output). */
typedef struct { size_t anchor, line; } synth_pos_t;

static int synth_pos_cmp(const void *a, const void *b) {
    const synth_pos_t *x = a, *y = b;
    if (x->anchor != y->anchor) return x->anchor < y->anchor ? -1 : 1;
    return x->line < y->line ? -1 : x->line > y->line;
}

static int apply_presigned(pdns_zone_t *z) {
    const char **ord = NULL;
    presigned_ent_t *pe = NULL;
    presigned_out_t out;
    memset(&out, 0, sizeof(out));
    int rc = -1;
    if (z->n_rows) {
        ord = malloc(z->n_rows * sizeof(*ord));
        if (!ord) goto oom;
        for (size_t i = 0; i < z->n_rows; i++) ord[i] = z->ord_off[i] ? z->ord_pool + z->ord_off[i] - 1 : NULL;
    }
    if (z->n_ents) {
        pe = malloc(z->n_ents * sizeof(*pe));
        if (!pe) goto oom;
        for (size_t i = 0; i < z->n_ents; i++) {
            pe[i].name = z->ents[i].name;
            pe[i].ordername = z->ents[i].ordername;
        }
    }
    char err[PDNS_ERR_LEN / 2];
    if (presigned_rebuild(&z->arena, z->name, z->nsec3param, ord, pe, z->n_ents, &out, err, sizeof(err)) != 0) {
        zfail(z, false, 0, "presigned zone: %s", err);
        goto done;
    }
    z->presigned_mode = out.mode;
    if (out.param_ttl_from_soa)
        zwarn(z, false, 0, "presigned zone: no RRSIG(NSEC3PARAM) at the apex; the NSEC3PARAM TTL is the SOA MINIMUM (the TTL the signer used is unknown)");
    if (out.mode == PS_NSEC3 && z->nsec3param) {      /* open item 3: the cap stays 2500 (RFC 5155 s10.3); RFC 9276 s3.1 says 0 */
        presigned_n3param_t np;
        const char *why = NULL;
        if (presigned_parse_n3param(z->nsec3param, &np, &why) && np.iterations > 0)
            zwarn(z, false, 0, "NSEC3PARAM metadata: iterations %u; the iteration count MUST be 0 (RFC 9276 section 3.1)",
                  (unsigned)np.iterations);
    }
    if (out.mode == PS_NONE) {
        rc = 0;
        goto done;
    }
    z->text2 = out.text;                                     /* the arena keeps pointers into it */
    size_t before = z->arena.count;
    parse_error_t perr = {0};
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    ctx.err_out = &perr;
    if (parse_zone_fast(z->text2, out.text_len, &z->arena, &ctx) < 0 || z->arena.count != before + out.n_records) {
        zfail(z, false, 0, "internal error: the rebuilt NSEC/NSEC3 records were not accepted by the parser (%s)",
              perr.error_message ? perr.error_message : "record count");
        goto done;
    }
    int64_t *li = realloc(z->line_id, z->arena.count * sizeof(int64_t));
    if (!li) goto oom;
    z->line_id = li;
    for (size_t i = before; i < z->arena.count; i++) z->line_id[i] = 0;
    z->n_synth = out.n_records;
    /* every synthesized RR goes right before the stored RRSIG row that covers it (the signer's order of RRsets) */
    {
        size_t total = z->arena.count, ns = out.n_records;
        dns_record_t *tmp = malloc(total * sizeof(*tmp));
        int64_t *tid = malloc(total * sizeof(int64_t));
        synth_pos_t *srt = malloc(ns * sizeof(*srt));
        if (!tmp || !tid || !srt) {
            free(tmp);
            free(tid);
            free(srt);
            goto oom;
        }
        for (size_t i = 0; i < ns; i++) {                       /* lines ordered by (anchor, line) */
            srt[i].anchor = out.anchor[i];
            srt[i].line = i;
        }
        qsort(srt, ns, sizeof(*srt), synth_pos_cmp);
        size_t w = 0, s = 0;
        for (size_t i = 0; i < before; i++) {
            while (s < ns && srt[s].anchor == i) {
                tmp[w] = z->arena.records[before + srt[s].line];
                tid[w++] = 0;
                s++;
            }
            tmp[w] = z->arena.records[i];
            tid[w++] = z->line_id[i];
        }
        for (; s < ns; s++) {
            tmp[w] = z->arena.records[before + srt[s].line];
            tid[w++] = 0;
        }
        memcpy(z->arena.records, tmp, total * sizeof(*tmp));
        memcpy(z->line_id, tid, total * sizeof(int64_t));
        free(tmp);
        free(tid);
        free(srt);
        for (size_t i = 0; i < total; i++)
            if (z->arena.records[i].type_code == 6) z->soa_index = i;        /* the apex SOA moved if a line went before it */
    }
    rc = 0;
    goto done;
oom:
    zfail(z, false, 0, "out of memory");
done:
    free(ord);
    free(pe);
    free(out.anchor);
    return rc;
}

int pdns_zone_finish(pdns_zone_t *z) {
    if (z->failed) return -1;
    if (z->finished) {
        zfail(z, false, 0, "internal error: pdns_zone_finish() called twice");
        return -1;
    }
    z->finished = true;

    if (!build_settings(z)) return -1;
    if (z->zkind != KDB_ZK_PRIMARY) {      /* B7b: a secondary zone has no rows to convert; the settings text is all of it */
        z->serial = 0;
        return 0;
    }
    if (z->summary) {                      /* D1a: the directory entry only; the rows (and what they could say against the zone) come with the data */
        z->serial = z->sum_serial;
        return 0;
    }
    if (z->n_null_ttl)
        zwarn(z, true, z->first_null_ttl_id, "%llu record(s) have a NULL ttl; default-ttl %u used (first shown)",
              (unsigned long long)z->n_null_ttl, z->opts.default_ttl);
    if (z->n_prio_ignored)
        zwarn(z, true, z->first_prio_ignored_id, "%llu record(s) of a type other than MX/SRV have prio != 0; ignored (first shown)",
              (unsigned long long)z->n_prio_ignored);
    if (z->n_soa == 0) {
        zfail(z, false, 0, "no enabled SOA record at the apex");
        return -1;
    }

    zone_arena_init(&z->arena);
    z->arena_ready = true;
    z->text[z->text_len] = '\0';
    parse_error_t err = {0};
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    ctx.err_out = &err;
    ctx.no_check_svcb = true;   /* (PowerDNS serves an SVCB that BIND's check-svcb refuses) */
    ctx.pdns_svc_names = true;  /* (PowerDNS 5.1 writes ohttp and tls-supported-groups by name) */
    int rc = parse_zone_fast(z->text, z->text_len, &z->arena, &ctx);
    if (rc < 0) {
        size_t r = (size_t)-1;
        if (err.error_message && err.error_offset > 0) r = row_at_offset(z, err.error_offset);
        if (r == (size_t)-1 && z->arena.count > 0) r = z->arena.count - 1;    /* the record being filled in */
        if (r != (size_t)-1 && r >= z->n_rows) r = z->n_rows ? z->n_rows - 1 : (size_t)-1;
        const char *msg = err.error_message ? err.error_message : "record rejected by the zone file parser";
        if (r != (size_t)-1) zfail(z, true, z->line_id[r], "%s", msg);
        else zfail(z, false, 0, "%s", msg);
        return -1;
    }
    if (z->arena.count != z->n_rows) {
        zfail(z, false, 0, "internal error: %zu rows gave %zu records", z->n_rows, z->arena.count);
        return -1;
    }
    /* (a record the wire format cannot carry (X-32) fails the row at the parse above, zone_text_rdata_check(): no path is known that leaves one here; should one, the zone fails
     * with its count, it is not thinned out in silence) */
    {
        const size_t unenc = zone_arena_drop_unencodable(&z->arena, NULL, NULL);
        if (unenc > 0) {
            zfail(z, false, 0, "internal error: %zu record(s) cannot be encoded in wire format", unenc);
            return -1;
        }
    }
    {
        size_t bad = 0;
        const char *why = "";
        int wr = wire_check_all(z, &bad, &why);
        if (wr < 0) {
            zfail(z, false, 0, "out of memory");
            return -1;
        }
        if (wr > 0) {
            zfail(z, true, z->line_id[bad < z->n_rows ? bad : 0], "%s", why);
            return -1;
        }
    }
    /* every record must be the row it was written from: owner inside the zone, SOA records exactly where the SOA rows are */
    size_t nsoa_rec = 0;
    for (size_t i = 0; i < z->arena.count; i++) {
        const dns_record_t *r = &z->arena.records[i];
        if (!r->name || !domain_name_is_at_or_below(r->name, z->name)) {
            zfail(z, true, z->line_id[i], "internal error: parsed owner '%.200s' is outside the zone", r->name ? r->name : "");
            return -1;
        }
        if (r->type_code == 6) {
            if (!domain_names_match_ci(r->name, z->name)) {
                zfail(z, true, z->line_id[i], "SOA record is not an apex SOA row");
                return -1;
            }
            nsoa_rec++;
        }
    }
    if (nsoa_rec != z->n_soa) {
        zfail(z, true, z->soa_row_id, "an SOA row did not produce an SOA record");
        return -1;
    }
    if (ext_apply(z) != 0) return -1;
    /* B8t-1: the reference SOA (the SOA without location, time stamp or tag if there is one, else the first row) gives the zone
     * serial; every SOA must carry it (RFC 2181 s6.1), and a presigned zone cannot have several or restricted SOA RRs: the
     * signature of the SOA RRset would not hold for every client */
    {
        char serr[320];
        if (zone_arena_check_soa_set(&z->arena, z->name, serr, sizeof(serr)) < 0) {
            zfail(z, true, z->soa_row_id, "%s", serr);
            return -1;
        }
        const dns_record_t *ref = zone_arena_reference_soa(&z->arena, z->name);
        if (!ref) {
            zfail(z, true, z->soa_row_id, "SOA record has too few fields");
            return -1;
        }
        z->soa_index = (size_t)(ref - z->arena.records);
        bool several = false;                    /* (the same SOA again is one RR, RFC 2181 section 5) */
        for (size_t i = 0; z->n_soa > 1 && !several && i < z->arena.count; i++)
            several = z->arena.records[i].type_code == 6 && !compare_records(ref, &z->arena.records[i], true);
        if ((z->flags & PDNS_F_PRESIGNED) && (several || dns_record_is_restricted(ref))) {
            zfail(z, true, z->soa_row_id, "a presigned zone cannot have several or restricted (location, time stamp, tag) SOA records");
            return -1;
        }
        const char *st = ref->rdata_count > 2 && ref->rdata[2] ? ref->rdata[2] : "";
        if (!soa_decimal(st, st + strlen(st), &z->serial)) {
            zfail(z, true, z->soa_row_id, "SOA serial is not a decimal number up to 4294967295");
            return -1;
        }
    }
    {   /* BIND 9.20 dns_zone_cdscheck(): a primary zone whose CDS / CDNSKEY RRset names an algorithm no DNSKEY has, or holds the delete signal with
         * other records, is not loaded (the rows of a SLAVE / CONSUMER zone never come here) */
        char cerr[400];
        unsigned dep = 0;
        int cr = zone_arena_check_cds(&z->arena, z->name, &dep, cerr, sizeof(cerr));
        if (cr != 0) {
            zfail(z, false, 0, "%s", cerr);
            return -1;
        }
        if (dep & ZONE_CDS_DEPRECATED_SHA1) zwarn(z, false, 0, "deprecated CDS digest type 1 (SHA-1)");
        if (dep & ZONE_CDS_DEPRECATED_GOST) zwarn(z, false, 0, "deprecated CDS digest type 3 (GOST)");
    }
    if ((z->flags & PDNS_F_PRESIGNED) && apply_presigned(z) != 0) return -1;
    if (z->flags & PDNS_F_PRESIGNED) (void)presigned_upper_hash_owners(&z->arena);   /* open item 1: BIND's spelling */
    if (build_zone_index(&z->arena, false) != 0) {
        zfail(z, false, 0, "out of memory building the zone index");
        return -1;
    }
    parse_error_t verr = {0};
    if (validate_zone_dname(&z->arena, &verr) < 0 || validate_zone_name_lengths(&z->arena, &verr) < 0) {
        zfail(z, false, 0, "%s", verr.error_message ? verr.error_message : "zone check failed");
        return -1;
    }
    {   /* B9a: ALIAS beside A / AAAA, ALIAS in a zone with DNSSEC records (also a PRESIGNED zone), malformed ALIAS / LUA RDATA */
        char why[400];
        if (validate_zone_pdns_types(&z->arena, &verr, why, sizeof(why)) < 0) {
            zfail(z, false, 0, "%s", why);
            return -1;
        }
        if (z->flags & PDNS_F_PRESIGNED) {          /* the zone is served with the signatures it has, so an ALIAS answer could never be signed */
            for (size_t i = 0; i < z->arena.count; i++) {
                const dns_record_t *r = &z->arena.records[i];
                if (r->type_code == DNS_TYPE_PDNS_ALIAS && (r->class_val == 1 || r->class_val == 0)) {
                    zfail(z, false, 0, "the zone is PRESIGNED and has an ALIAS record at '%.200s': an ALIAS answer cannot be signed offline", r->name ? r->name : "");
                    return -1;
                }
            }
        }
        if (validate_zone_cname(&z->arena, &verr, why, sizeof(why)) < 0) {      /* (the last check: the rest of the zone is good, cname_beside) */
            zfail(z, false, 0, "%s", why);
            z->cname_beside = true;
            return -1;
        }
    }
    return 0;
}
int pdns_zone_finish_rows(pdns_zone_t *z) { return pdns_zone_finish(z) == 0 || z->cname_beside ? 0 : -1; }

/* ------------------------------------------------------------------------------------------------------------- */
/* KDB1 encoding                                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct { kdb_enc_t *enc; pdns_emit_fn emit; void *emit_ud; } emit_ud_t;

static int emit_msg(emit_ud_t *e) {
    if (e->enc->err) return -1;
    int rc = e->emit(e->emit_ud, e->enc->buf, e->enc->len);
    kdb_enc_reset(e->enc);
    return rc;
}

/* The settings text, the profile name and the profile text go into the digest (B7a: a metadata-only edit changes it), every field length-prefixed so that two different splits cannot give the
 * same input.  `kind` is the zone kind of a secondary or catalog zone (SLAVE and CONSUMER with the same masters differ), -1 for a primary.  0, or -1. */
static int digest_settings(EVP_MD_CTX *md, const pdns_zone_t *z, const pdns_kdb_params_t *p, const char *profile, int kind) {
    if (!((z->settings && *z->settings) || (profile && *profile))) return 0;
    const char *parts[3] = { z->settings ? z->settings : "", profile ? profile : "", p->profile_text ? p->profile_text : "" };
    static const uint8_t tag[] = "KDB1-SETTINGS";
    if (EVP_DigestUpdate(md, tag, sizeof(tag)) != 1) return -1;
    if (kind >= 0) {
        const uint8_t k = (uint8_t)kind;
        if (EVP_DigestUpdate(md, &k, 1) != 1) return -1;
    }
    for (int i = 0; i < 3; i++) {
        uint64_t n = strlen(parts[i]);
        uint8_t lb[8];
        for (int b = 0; b < 8; b++) lb[b] = (uint8_t)(n >> (56 - 8 * b));
        if (EVP_DigestUpdate(md, lb, 8) != 1 || EVP_DigestUpdate(md, parts[i], (size_t)n) != 1) return -1;
    }
    return 0;
}

/* A zone that has rows is a zone image (pdns_zone_encode_image()).  What has no rows, a secondary (SLAVE) or catalog (CONSUMER) zone and the summary of a primary, is ZONE_BEGIN and ZONE_END:
 *   secondary   zone_kind secondary / catalog, serial 0, flags 0, rr_count 0, the settings text with the masters; the digest covers the settings text, the profile name and the profile text only,
 *               so a loader that restarts finds the zone up to date (B7b)
 *   summary     (pdns_zone_set_summary()) ZONE_BEGIN with KDB_ZF_SUMMARY, rr_count 0, a zero digest, the serial and the SOA timers given there (and the apex, D1a step 6, when given), never the gate
 * Returns 1 (nothing emitted) when p->gate asked to skip the zone.  Fails (-1, *err filled) when a zone that has rows does not make an image (pdns_zone_encode_image()). */
int pdns_zone_encode_kdb(pdns_zone_t *z, const pdns_kdb_params_t *p, pdns_emit_fn emit, void *ud, char *err, size_t errlen) {
    char dummy[8];
    if (!err || errlen == 0) { err = dummy; errlen = sizeof(dummy); }
    const bool sec = z->zkind != KDB_ZK_PRIMARY;         /* B7b: no rows, the settings text is the zone */
    const bool sum = z->summary && !sec;                 /* D1a: the directory entry of a primary zone: no rows, a zero digest, no gate */
    if (z->failed || !z->finished || (!z->arena_ready && !sec && !sum)) {
        snprintf(err, errlen, "zone '%s': not converted", z->name);
        return -1;
    }
    if (!sec && !sum) return pdns_zone_encode_image(z, p, emit, ud, err, errlen);
    const char *profile = p->profile ? p->profile : z->profile;
    uint8_t digest[KDB_DIGEST_LEN];
    if (sum) {
        memset(digest, 0, KDB_DIGEST_LEN);                  /* a zone that is not in memory has no digest (INVENTORY says the same) */
    } else {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        unsigned dlen = 0;
        const bool ok = md && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1 && digest_settings(md, z, p, profile, z->zkind) == 0 &&
                        EVP_DigestFinal_ex(md, digest, &dlen) == 1 && dlen == KDB_DIGEST_LEN;
        EVP_MD_CTX_free(md);
        if (!ok) {
            snprintf(err, errlen, "zone '%s': digest failed", z->name);
            return -1;
        }
    }
    if (!sum && p->gate && p->gate(p->gate_ud, z->serial, digest) != 0) return 1;        /* the loader has this version already */

    kdb_enc_t enc;
    kdb_enc_init(&enc);
    emit_ud_t eu = { &enc, emit, ud };
    int rc = -1;
    if (kdb_enc_begin(&enc, KDB_T_ZONE_BEGIN) != 0 ||
        kdb_enc_u16(&enc, 1, p->view) != 0 || kdb_enc_name(&enc, 2, z->name) != 0 ||
        kdb_enc_i64(&enc, 3, p->source_id) != 0 || kdb_enc_u8(&enc, 4, sec ? z->zkind : p->zone_kind) != 0 ||
        kdb_enc_u32(&enc, 5, sec ? 0 : z->serial) != 0 ||
        kdb_enc_u32(&enc, 6, sec ? 0 : ((z->flags & PDNS_F_PRESIGNED ? KDB_ZF_PRESIGNED : 0) | (z->has_ext ? KDB_ZF_EXTENDED : 0) |
                                  (z->flags & PDNS_F_TINYDNS ? KDB_ZF_TINYDNS : 0) | (sum ? KDB_ZF_SUMMARY : 0))) != 0 ||
        kdb_enc_u64(&enc, 7, 0) != 0 || kdb_enc_bytes(&enc, 8, digest, KDB_DIGEST_LEN) != 0 ||
        (z->settings && *z->settings && kdb_enc_str(&enc, 9, z->settings) != 0) ||
        (profile && *profile && kdb_enc_str(&enc, 10, profile) != 0) ||
        (p->request_id && kdb_enc_u64(&enc, 11, p->request_id) != 0) ||
        (sum && z->sum_timers && (kdb_enc_u32(&enc, 12, z->sum_refresh) != 0 || kdb_enc_u32(&enc, 13, z->sum_retry) != 0 ||
                                  kdb_enc_u32(&enc, 14, z->sum_expire) != 0)) ||
        (sum && z->sum_timers && z->sum_apex &&                       /* D1a steps 6-7: the apex, for the answer to an SOA question and the NOTIFY while the zone is out of memory */
         kdb_enc_apex(&enc, z->sum_mname, z->sum_rname, z->sum_minimum, z->sum_soa_ttl, z->sum_ns_ttl, z->sum_ns, z->sum_glue, z->sum_glue_len,
                      z->sum_naddr, z->sum_naddr_len) != 0) ||
        kdb_enc_end(&enc) != 0 ||
        emit_msg(&eu) != 0) {
        snprintf(err, errlen, "zone '%s': ZONE_BEGIN could not be encoded or sent", z->name);
        goto out;
    }
    if (kdb_enc_begin(&enc, KDB_T_ZONE_END) != 0 || kdb_enc_u64(&enc, 1, 0) != 0 || kdb_enc_end(&enc) != 0 || emit_msg(&eu) != 0) {
        snprintf(err, errlen, "zone '%s': ZONE_END could not be encoded or sent", z->name);
        goto out;
    }
    rc = 0;
out:
    kdb_enc_free(&enc);
    return rc;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 M3: the zone image the Backend would build, built by the loader                                            */
/* ------------------------------------------------------------------------------------------------------------- */

/* The image of the zone, built from the arena the reader has: the arena is brought into the form of a zone as the server keeps it (what a zone that was transferred or
 * read from a file has):
 *   - the reference SOA is the first RR (a SOA set has no opening SOA in the arena: every SOA is a row), the others keep the order
 *   - the zone is a tinydns zone when a location definition, or an RR with a tinydns location or time stamp, is there
 *   - the RRset TTLs are harmonized (RFC 2181 5.2) and the indexes are built again for the new order
 * The image is frozen with the zone name as its apex. */
/* The flags of an RR in the image say how its record looked in the builder (zone_image_rr_t.flags): RAW = RDATA octets (generic_data), no text fields; NO_NAMEWIRE = no
 * preparsed owner wire (rdata_count 0).  A zone that comes by transfer or by UPDATE is read by parse_resource_record(), which decodes only the types below into text fields
 * and keeps the octets of every other type (RFC 3597 5), also CAA, SSHFP, DS, RRSIG, ...; of those only the DNSSEC types of decode_dnssec_rdata() (R-33) get text fields too,
 * and so a preparsed owner.  The zone parser makes text fields of every type it knows, so the image of the loader's builder has neither flag for them.  The octets of the RDATA
 * are the same either way (and so is what is served); the flags are given the value they have in a zone read the other way, which keeps the image of a zone one image
 * whichever way it came (the same rows as a transfer of the zone give the same bytes). */
static bool wire_decodes_to_text(uint16_t t) {
    switch (t) {
    case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 12: case 14: case 15: case 16: case 17: case 18: case 21:
    case 23: case 26: case 28: case 33: case 35: case 36: case 39: case 107:
        return true;
    default:
        return false;
    }
}

static bool wire_dnssec_text(uint16_t t) { return t == 43 || t == 46 || t == 47 || t == 48 || t == 50 || t == 51; }

/* Kept, it is not dead code: it brings the RR flags of an image frozen from the rows of the database to the form of an image the Backend made from wire RRs (the form of every image the store holds from before M3 and of a
 * zone that a transfer brings): a type that the wire decoder does not turn into text is RAW, and a RAW RR of a type that is not DNSSEC has no wire name.  Without it the same zone gives other bytes and another digest
 * depending on the source, the stored images of a zone would change at every reload, and the byte-for-byte differential test of tests/test_pdns_reader.c fails. */
static void image_wire_form_flags(zone_image_t *img) {
    zone_image_rr_t *rrs = (zone_image_rr_t *)(void *)((uint8_t *)img + img->off_rrs);
    for (uint32_t k = 0; k < img->n_rrs; k++) {
        if (!wire_decodes_to_text(rrs[k].type)) rrs[k].flags |= ZONE_IMAGE_RR_RAW;
        if ((rrs[k].flags & ZONE_IMAGE_RR_RAW) && !wire_dnssec_text(rrs[k].type)) rrs[k].flags |= ZONE_IMAGE_RR_NO_NAMEWIRE;
    }
}

zone_image_t *pdns_zone_build_image(pdns_zone_t *z, char *err, size_t errlen) {
    char dummy[8];
    if (!err || errlen == 0) { err = dummy; errlen = sizeof(dummy); }
    err[0] = '\0';
    if (z->failed || !z->finished || !z->arena_ready || z->zkind != KDB_ZK_PRIMARY || z->summary || z->arena.count == 0) {
        snprintf(err, errlen, "zone '%s': not converted, or a zone without rows", z->name);
        return NULL;
    }
    zone_arena_t *a = &z->arena;
    const bool soa_set = z->n_soa > 1 || dns_record_is_restricted(&a->records[z->soa_index]);
    if (soa_set && z->n_soa > KARIDNS_SOA_SET_MAX) {
        snprintf(err, errlen, "zone '%s': more than %u SOA records", z->name, (unsigned)KARIDNS_SOA_SET_MAX);
        return NULL;
    }
    if (!soa_set && z->soa_index != 0) {
        dns_record_t soa = a->records[z->soa_index];
        int64_t soa_id = z->line_id[z->soa_index];
        memmove(a->records + 1, a->records, z->soa_index * sizeof(a->records[0]));
        memmove(z->line_id + 1, z->line_id, z->soa_index * sizeof(z->line_id[0]));
        a->records[0] = soa;
        z->line_id[0] = soa_id;
        z->soa_index = 0;
    }
    bool tinydns = (z->flags & PDNS_F_TINYDNS) != 0 || a->location_count > 0;
    for (size_t i = 0; i < a->count && !tinydns; i++) {
        const dns_record_t *r = &a->records[i];
        const bool wrapped = xext_rr_is_tinydns(r->tinydns_loc, (int64_t)r->tinydns_ttd) || (soa_set && r->type_code == 6);
        if (wrapped && (r->tinydns_loc[0] || r->tinydns_loc[1] || r->tinydns_ttd || r->tinydns_ttl_countdown)) tinydns = true;
    }
    a->is_tinydns_format = tinydns;
    zone_arena_shrink_records(a);
    if (build_zone_index(a, true) != 0) {
        snprintf(err, errlen, "zone '%s': out of memory building the zone index", z->name);
        return NULL;
    }
    zone_image_t *img = zone_image_freeze(a, z->name);
    if (!img) {
        snprintf(err, errlen, "zone '%s': the zone image cannot be built (see the log)", z->name);
        return NULL;
    }
    image_wire_form_flags(img);
    /* what the Backend will check of what it receives, checked here: a zone it would refuse is the loader's failure, with the row's zone named */
    char why[300];
    zone_image_policy_t pol = { z->name, z->serial, img->n_rrs, img->total_size, z->opts.max_zone_bytes, z->opts.max_records, z->has_ext, tinydns, false };
    if (zone_image_validate_ex(img, img->total_size, &pol, why, sizeof(why)) != 0) {
        snprintf(err, errlen, "zone '%s': %s", z->name, why);
        zone_image_free(img);
        return NULL;
    }
    return img;
}

/* the digest of an image zone: SHA-256 of the image bytes (the same rows give the same bytes), then the markers that decide how the Backend serves the zone
 * and are not in the image (a PRESIGNED zone), and the settings text, the profile name and the profile text (B7a: a metadata-only edit changes the digest).
 * The tinydns flag is in the image header.  Every field is length-prefixed, so two different splits cannot give the same input. */
static int image_digest(const pdns_zone_t *z, const zone_image_t *img, const pdns_kdb_params_t *p, const char *profile, uint8_t digest[KDB_DIGEST_LEN]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int rc = -1;
    unsigned dlen = 0;
    if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 || EVP_DigestUpdate(md, img, img->total_size) != 1) goto out;
    if (z->flags & PDNS_F_PRESIGNED) {
        static const uint8_t ptag[] = "KDB1-PRESIGNED";
        if (EVP_DigestUpdate(md, ptag, sizeof(ptag)) != 1) goto out;
    }
    if (digest_settings(md, z, p, profile, -1) != 0) goto out;
    if (EVP_DigestFinal_ex(md, digest, &dlen) != 1 || dlen != KDB_DIGEST_LEN) goto out;
    rc = 0;
out:
    EVP_MD_CTX_free(md);
    return rc;
}

int pdns_zone_encode_image(pdns_zone_t *z, const pdns_kdb_params_t *p, pdns_emit_fn emit, void *ud, char *err, size_t errlen) {
    char dummy[8];
    if (!err || errlen == 0) { err = dummy; errlen = sizeof(dummy); }
    zone_image_t *img = pdns_zone_build_image(z, err, errlen);
    if (!img) return -1;
    int rc = -1;
    kdb_enc_t enc;
    kdb_enc_init(&enc);
    emit_ud_t eu = { &enc, emit, ud };
    uint8_t digest[KDB_DIGEST_LEN];
    const char *profile = p->profile ? p->profile : z->profile;
    if (image_digest(z, img, p, profile, digest) != 0) {
        snprintf(err, errlen, "zone '%s': digest failed", z->name);
        goto out;
    }
    if (p->gate && p->gate(p->gate_ud, z->serial, digest) != 0) {        /* the loader has this version already */
        rc = 1;
        goto out;
    }
    if (kdb_enc_begin(&enc, KDB_T_ZONE_BEGIN) != 0 ||
        kdb_enc_u16(&enc, 1, p->view) != 0 || kdb_enc_name(&enc, 2, z->name) != 0 ||
        kdb_enc_i64(&enc, 3, p->source_id) != 0 || kdb_enc_u8(&enc, 4, p->zone_kind) != 0 ||
        kdb_enc_u32(&enc, 5, z->serial) != 0 ||
        kdb_enc_u32(&enc, 6, (z->flags & PDNS_F_PRESIGNED ? KDB_ZF_PRESIGNED : 0) | (z->has_ext ? KDB_ZF_EXTENDED : 0) |
                             (img->flags & ZONE_IMAGE_F_TINYDNS ? KDB_ZF_TINYDNS : 0) | KDB_ZF_IMAGE | (p->zflags & (KDB_ZF_SIGNER_WAIT | KDB_ZF_CATALOG_PRODUCED))) != 0 ||
        kdb_enc_u64(&enc, 7, img->n_rrs) != 0 || kdb_enc_bytes(&enc, 8, digest, KDB_DIGEST_LEN) != 0 ||
        (z->settings && *z->settings && kdb_enc_str(&enc, 9, z->settings) != 0) ||
        (profile && *profile && kdb_enc_str(&enc, 10, profile) != 0) ||
        (p->request_id && kdb_enc_u64(&enc, 11, p->request_id) != 0) ||
        kdb_enc_u64(&enc, 23, img->total_size) != 0 || kdb_enc_end(&enc) != 0 || emit_msg(&eu) != 0) {
        snprintf(err, errlen, "zone '%s': ZONE_BEGIN could not be encoded or sent", z->name);
        goto out;
    }
    for (size_t off = 0; off < img->total_size;) {
        size_t n = img->total_size - off < KDB_MAX_BODY ? img->total_size - off : KDB_MAX_BODY;
        if (kdb_enc_raw_msg(&enc, KDB_T_ZONE_IMAGE, (const uint8_t *)img + off, n) != 0 || emit_msg(&eu) != 0) {
            snprintf(err, errlen, "zone '%s': the zone image could not be sent", z->name);
            goto out;
        }
        off += n;
    }
    if (kdb_enc_begin(&enc, KDB_T_ZONE_END) != 0 || kdb_enc_u64(&enc, 1, img->n_rrs) != 0 || kdb_enc_end(&enc) != 0 || emit_msg(&eu) != 0) {
        snprintf(err, errlen, "zone '%s': ZONE_END could not be encoded or sent", z->name);
        goto out;
    }
    rc = 0;
out:
    kdb_enc_free(&enc);
    zone_image_free(img);
    return rc;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* catalog zone PRODUCER (0.8 A10, RFC 9432): see dns_pdns_reader.h                                               */
/* ------------------------------------------------------------------------------------------------------------- */

/* RFC 1982 3.2: s1 > s2 */
bool pdns_serial_gt(uint32_t a, uint32_t b) {
    return (a < b && b - a > 0x80000000u) || (a > b && a - b < 0x80000000u);
}

uint32_t pdns_catalog_next_serial(uint32_t db_serial, bool have_cur, uint32_t cur_serial, uint32_t now_unix) {
    uint32_t s = db_serial;
    if (have_cur && pdns_serial_gt(cur_serial + 1u, s)) s = cur_serial + 1u;
    if (pdns_serial_gt(now_unix, s)) s = now_unix;
    return s;
}

bool pdns_catalog_default_unique(const char *name, int64_t id, char out[33]) {
    presigned_n3param_t p;
    memset(&p, 0, sizeof(p));
    int n = snprintf((char *)p.salt, sizeof(p.salt), "%lld", (long long)id);
    if (!name || n <= 0 || n >= (int)sizeof(p.salt)) return false;
    p.salt_len = (uint8_t)n;
    p.iterations = 0;
    return presigned_nsec3_hash(name, &p, out);
}

bool pdns_catalog_unique_ok(const char *s) {
    if (!s) return false;
    size_t n = strlen(s);
    if (n == 0 || n > PDNS_CATALOG_UNIQUE_MAX) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7F) return false;
        if (strchr(".\\\"();@$*", c)) return false;               /* ('*': a node `*.zones.<catalog>` would be a wildcard that answers for every name below zones., RFC 4592) */
    }
    return true;
}

/* ---- a small strict JSON reader (RFC 8259): only what the options need; depth and size are bounded ---- */
typedef struct { const unsigned char *p, *end; } cjs_t;
#define CJS_DEPTH 16

static void cjs_ws(cjs_t *j) {
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r')) j->p++;
}

static int cjs_hex4(const unsigned char *s, unsigned *v) {
    unsigned x = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = s[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return -1;
        x = x << 4 | d;
    }
    *v = x;
    return 0;
}

/* a string at j->p (the opening quote).  *out: malloc'ed UTF-8 text, NUL ended (it has no NUL inside).  0, -1 syntax, -2 out of memory */
static int cjs_string(cjs_t *j, char **out) {
    *out = NULL;
    if (j->p >= j->end || *j->p != '"') return -1;
    j->p++;
    size_t room = (size_t)(j->end - j->p);
    char *b = malloc(room + 1);
    if (!b) return -2;
    size_t n = 0;
    for (;;) {
        if (j->p >= j->end) goto bad;
        unsigned char c = *j->p++;
        if (c == '"') break;
        if (c < 0x20) goto bad;
        if (c != '\\') {
            b[n++] = (char)c;
            continue;
        }
        if (j->p >= j->end) goto bad;
        c = *j->p++;
        switch (c) {
        case '"': case '\\': case '/': b[n++] = (char)c; break;
        case 'b': b[n++] = '\b'; break;
        case 'f': b[n++] = '\f'; break;
        case 'n': b[n++] = '\n'; break;
        case 'r': b[n++] = '\r'; break;
        case 't': b[n++] = '\t'; break;
        case 'u': {
            unsigned v, w;
            if (j->end - j->p < 4 || cjs_hex4(j->p, &v) != 0) goto bad;
            j->p += 4;
            if (v >= 0xD800 && v <= 0xDBFF) {                    /* a high surrogate needs its low one (RFC 8259 7) */
                if (j->end - j->p < 6 || j->p[0] != '\\' || j->p[1] != 'u' || cjs_hex4(j->p + 2, &w) != 0 || w < 0xDC00 || w > 0xDFFF) goto bad;
                j->p += 6;
                v = 0x10000u + ((v - 0xD800u) << 10) + (w - 0xDC00u);
            } else if (v >= 0xDC00 && v <= 0xDFFF) {
                goto bad;
            }
            if (v == 0) goto bad;                                /* no NUL in a name or a group */
            if (v < 0x80) {
                b[n++] = (char)v;
            } else if (v < 0x800) {
                b[n++] = (char)(0xC0 | v >> 6);
                b[n++] = (char)(0x80 | (v & 0x3F));
            } else if (v < 0x10000) {
                b[n++] = (char)(0xE0 | v >> 12);
                b[n++] = (char)(0x80 | ((v >> 6) & 0x3F));
                b[n++] = (char)(0x80 | (v & 0x3F));
            } else {
                b[n++] = (char)(0xF0 | v >> 18);
                b[n++] = (char)(0x80 | ((v >> 12) & 0x3F));
                b[n++] = (char)(0x80 | ((v >> 6) & 0x3F));
                b[n++] = (char)(0x80 | (v & 0x3F));
            }
            break;
        }
        default: goto bad;
        }
    }
    b[n] = '\0';
    *out = b;
    return 0;
bad:
    free(b);
    return -1;
}

static int cjs_number(cjs_t *j) {
    const unsigned char *s = j->p;
    if (j->p < j->end && *j->p == '-') j->p++;
    if (j->p >= j->end) return -1;
    if (*j->p == '0') {
        j->p++;
    } else if (*j->p >= '1' && *j->p <= '9') {
        while (j->p < j->end && *j->p >= '0' && *j->p <= '9') j->p++;
    } else {
        return -1;
    }
    if (j->p < j->end && *j->p == '.') {
        j->p++;
        if (j->p >= j->end || *j->p < '0' || *j->p > '9') return -1;
        while (j->p < j->end && *j->p >= '0' && *j->p <= '9') j->p++;
    }
    if (j->p < j->end && (*j->p == 'e' || *j->p == 'E')) {
        j->p++;
        if (j->p < j->end && (*j->p == '+' || *j->p == '-')) j->p++;
        if (j->p >= j->end || *j->p < '0' || *j->p > '9') return -1;
        while (j->p < j->end && *j->p >= '0' && *j->p <= '9') j->p++;
    }
    return j->p > s ? 0 : -1;
}

static int cjs_lit(cjs_t *j, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(j->end - j->p) < n || memcmp(j->p, w, n) != 0) return -1;
    j->p += n;
    return 0;
}

/* any value, skipped (but checked) */
static int cjs_value(cjs_t *j, int depth) {
    if (depth > CJS_DEPTH) return -1;
    cjs_ws(j);
    if (j->p >= j->end) return -1;
    switch (*j->p) {
    case '"': {
        char *s;
        int rc = cjs_string(j, &s);
        free(s);
        return rc;
    }
    case '{':
    case '[': {
        const bool obj = *j->p == '{';
        const unsigned char close = obj ? '}' : ']';
        j->p++;
        cjs_ws(j);
        if (j->p < j->end && *j->p == close) {
            j->p++;
            return 0;
        }
        for (;;) {
            if (obj) {
                char *k;
                cjs_ws(j);
                int rc = cjs_string(j, &k);
                free(k);
                if (rc != 0) return rc;
                cjs_ws(j);
                if (j->p >= j->end || *j->p != ':') return -1;
                j->p++;
            }
            int rc = cjs_value(j, depth + 1);
            if (rc != 0) return rc;
            cjs_ws(j);
            if (j->p >= j->end) return -1;
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == close) {
                j->p++;
                return 0;
            }
            return -1;
        }
    }
    case 't': return cjs_lit(j, "true");
    case 'f': return cjs_lit(j, "false");
    case 'n': return cjs_lit(j, "null");
    default: return cjs_number(j);
    }
}

static int cmp_strp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void props_warn(pdns_catalog_props_t *p, const char *w) {
    if (!p->warn[0]) snprintf(p->warn, sizeof(p->warn), "%s", w);
}

void pdns_catalog_props_free(pdns_catalog_props_t *p) {
    if (!p) return;
    free(p->unique);
    free(p->coo);
    for (size_t i = 0; i < p->n_group; i++) free(p->group[i]);
    free(p->group);
    memset(p, 0, sizeof(*p));
}

/* the "group" array at j->p ('['): the strings are kept (sorted later), other elements dropped.  0, -1 syntax, -2 out of memory */
static int cjs_group(cjs_t *j, pdns_catalog_props_t *p, size_t *gcap) {
    j->p++;
    cjs_ws(j);
    if (j->p < j->end && *j->p == ']') {
        j->p++;
        return 0;
    }
    for (;;) {
        int rc;
        cjs_ws(j);
        if (j->p < j->end && *j->p == '"') {
            char *s;
            rc = cjs_string(j, &s);
            if (rc == 0) {
                if (s[0] == '\0') {                                    /* (an empty string would be the record `group TXT ""`, which names no group) */
                    free(s);
                    props_warn(p, "options: an empty group is dropped");
                } else if (strlen(s) > PDNS_CATALOG_GROUP_MAX) {
                    free(s);
                    props_warn(p, "options: a group is longer than 255 octets; dropped");
                } else if (p->n_group >= PDNS_CATALOG_GROUPS_MAX) {
                    free(s);
                    props_warn(p, "options: more than 64 groups; the rest is dropped");
                } else {
                    if (p->n_group >= *gcap) {
                        size_t nc = *gcap ? *gcap * 2 : 4;
                        char **ng = realloc(p->group, nc * sizeof(*ng));
                        if (!ng) {
                            free(s);
                            return -2;
                        }
                        p->group = ng;
                        *gcap = nc;
                    }
                    p->group[p->n_group++] = s;
                }
            }
        } else {
            rc = cjs_value(j, 2);
            if (rc == 0) props_warn(p, "options: a group that is not a string is dropped");
        }
        if (rc != 0) return rc;
        cjs_ws(j);
        if (j->p >= j->end) return -1;
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == ']') {
            j->p++;
            return 0;
        }
        return -1;
    }
}

/* the "producer" object (RFC 8259 4); keys of other names are skipped.  0, -1 syntax, -2 out of memory */
static int cjs_producer(cjs_t *j, pdns_catalog_props_t *p) {
    j->p++;                                                    /* '{' */
    cjs_ws(j);
    if (j->p < j->end && *j->p == '}') {
        j->p++;
        return 0;
    }
    size_t gcap = 0;
    for (;;) {
        char *key;
        cjs_ws(j);
        int rc = cjs_string(j, &key);
        if (rc != 0) return rc;
        cjs_ws(j);
        if (j->p >= j->end || *j->p != ':') {
            free(key);
            return -1;
        }
        j->p++;
        cjs_ws(j);
        if (j->p >= j->end) {
            free(key);
            return -1;
        }
        if (strcmp(key, "unique") == 0 || strcmp(key, "coo") == 0) {
            const bool is_unique = key[0] == 'u';
            if (*j->p == '"') {
                char *s;
                rc = cjs_string(j, &s);
                if (rc == 0) {
                    char **slot = is_unique ? &p->unique : &p->coo;
                    free(*slot);                                   /* (a key that comes twice: the last wins, as in PowerDNS's map) */
                    *slot = s;
                    if (is_unique) p->unique_bad = false;
                }
            } else {
                rc = cjs_value(j, 1);
                if (rc == 0) {
                    if (is_unique) {
                        free(p->unique);
                        p->unique = NULL;
                        p->unique_bad = true;
                        props_warn(p, "options: unique is not a string");
                    } else {
                        free(p->coo);
                        p->coo = NULL;
                        props_warn(p, "options: coo is not a string; dropped");
                    }
                }
            }
        } else if (strcmp(key, "group") == 0) {
            for (size_t i = 0; i < p->n_group; i++) free(p->group[i]);                    /* (the last wins) */
            p->n_group = 0;
            if (*j->p == '[') {
                rc = cjs_group(j, p, &gcap);
            } else {
                rc = cjs_value(j, 1);
                if (rc == 0) props_warn(p, "options: group is not an array; dropped");
            }
        } else {
            rc = cjs_value(j, 1);
        }
        free(key);
        if (rc != 0) return rc;
        cjs_ws(j);
        if (j->p >= j->end) return -1;
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            return 0;
        }
        return -1;
    }
}

/* the top-level object: only the key "producer" (an object) is read.  0, -1 syntax, -2 out of memory */
static int cjs_top(cjs_t *j, pdns_catalog_props_t *p) {
    cjs_ws(j);
    if (j->p >= j->end || *j->p != '{') return -1;
    j->p++;
    cjs_ws(j);
    if (j->p < j->end && *j->p == '}') {
        j->p++;
    } else {
        for (;;) {
            char *key;
            cjs_ws(j);
            int rc = cjs_string(j, &key);
            if (rc != 0) return rc;
            cjs_ws(j);
            if (j->p >= j->end || *j->p != ':') {
                free(key);
                return -1;
            }
            j->p++;
            cjs_ws(j);
            if (strcmp(key, "producer") == 0 && j->p < j->end && *j->p == '{') {
                pdns_catalog_props_free(p);                  /* (the last "producer" wins) */
                rc = cjs_producer(j, p);
            } else {
                if (strcmp(key, "producer") == 0) props_warn(p, "options: producer is not an object; ignored");
                rc = cjs_value(j, 1);
            }
            free(key);
            if (rc != 0) return rc;
            cjs_ws(j);
            if (j->p >= j->end) return -1;
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == '}') {
                j->p++;
                break;
            }
            return -1;
        }
    }
    cjs_ws(j);
    return j->p == j->end ? 0 : -1;                          /* text after the object is no JSON text */
}

int pdns_catalog_options_parse(const char *json, pdns_catalog_props_t *p) {
    memset(p, 0, sizeof(*p));
    if (!json) return 0;
    size_t n = strlen(json);
    if (n == 0) return 0;
    if (n > PDNS_CATALOG_OPTIONS_MAX) {
        p->json_bad = true;
        props_warn(p, "options: longer than 65535 octets; ignored");
        return 0;
    }
    cjs_t j = { (const unsigned char *)json, (const unsigned char *)json + n };
    int rc = cjs_top(&j, p);
    if (rc == -2) {
        pdns_catalog_props_free(p);
        return -1;
    }
    if (rc != 0) {                                                      /* malformed: no properties at all */
        pdns_catalog_props_free(p);
        p->json_bad = true;
        props_warn(p, "options: not a JSON object; the properties are ignored");
        return 0;
    }
    if (p->unique && !pdns_catalog_unique_ok(p->unique)) {
        free(p->unique);
        p->unique = NULL;
        p->unique_bad = true;
        props_warn(p, "options: unique is not one label (1 to 63 printable characters without '.')");
    }
    if (p->coo) {
        char abs[DNS_NAME_TEXT_SIZE];
        if (p->coo[0] == '\0') {
            free(p->coo);
            p->coo = NULL;
            props_warn(p, "options: coo is empty; ignored (never written as a PTR to the root)");
        } else if (pdns_text_check(p->coo, strlen(p->coo), true) != NULL || !pdns_apex_name(p->coo, abs) || strcmp(abs, ".") == 0) {
            free(p->coo);
            p->coo = NULL;
            props_warn(p, "options: coo is not a domain name; dropped");
        } else {
            char *c = strdup(abs);
            free(p->coo);
            p->coo = c;
            if (!c) {
                pdns_catalog_props_free(p);
                return -1;
            }
        }
    }
    if (p->n_group > 1) {                                               /* std::set<std::string>: byte order, no duplicates */
        qsort(p->group, p->n_group, sizeof(char *), cmp_strp);
        size_t w = 1;
        for (size_t i = 1; i < p->n_group; i++) {
            if (strcmp(p->group[i], p->group[w - 1]) == 0) free(p->group[i]);
            else p->group[w++] = p->group[i];
        }
        p->n_group = w;
    }
    return 0;
}

/* ---- the catalog ---- */
typedef struct {
    int64_t id;
    char *name;                         /* canonical absolute */
    char *unique;
    char *coo;                          /* canonical absolute, or NULL */
    char **groups;
    size_t ngroups;
    bool dup;                           /* a second member with this unique: left out */
} cmember_t;

typedef struct { int64_t id, ttl; bool ttl_null; char *content; } cown_t;

struct pdns_catalog {
    char pname[DNS_NAME_TEXT_SIZE];     /* canonical absolute, "cat.test." */
    char powner[DNS_NAME_TEXT_SIZE];    /* the same without the trailing dot, how a row names it */
    bool have_soa;
    cown_t soa;
    cown_t *ns;
    size_t nns, cns;
    size_t n_ignored, n_skipped, n_excluded;
    cmember_t *m;
    size_t nm, cm;
    char **warn;
    size_t nwarn, warn_dropped;
    uint8_t digest[KDB_DIGEST_LEN];
    uint8_t mh[KDB_DIGEST_LEN];         /* the digest of the member list alone */
    uint64_t mstamp;
    uint32_t db_serial;
    bool members_ok, finished;
};

#define CAT_WARN_MAX 64

static void cat_warn(pdns_catalog_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void cat_warn(pdns_catalog_t *c, const char *fmt, ...) {
    if (c->nwarn >= CAT_WARN_MAX) {
        c->warn_dropped++;
        return;
    }
    char t[600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t, sizeof(t), fmt, ap);
    va_end(ap);
    sanitize_msg(t);
    char **nw = realloc(c->warn, (c->nwarn + 1) * sizeof(*nw));
    if (!nw) {
        c->warn_dropped++;
        return;
    }
    c->warn = nw;
    c->warn[c->nwarn] = strdup(t);
    if (c->warn[c->nwarn]) c->nwarn++;
    else c->warn_dropped++;
}

pdns_catalog_t *pdns_catalog_new(const char *producer_name) {
    pdns_catalog_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    if (!pdns_canonical_zone_name(producer_name, c->pname)) {
        free(c);
        return NULL;
    }
    size_t n = strlen(c->pname);
    memcpy(c->powner, c->pname, n + 1);
    if (n > 1 && c->powner[n - 1] == '.' && !dns_char_is_escaped(c->pname, n - 1)) c->powner[n - 1] = '\0';
    return c;
}

static void cmember_free(cmember_t *m) {
    free(m->name);
    free(m->unique);
    free(m->coo);
    for (size_t i = 0; i < m->ngroups; i++) free(m->groups[i]);
    free(m->groups);
}

void pdns_catalog_free(pdns_catalog_t *c) {
    if (!c) return;
    free(c->soa.content);
    for (size_t i = 0; i < c->nns; i++) free(c->ns[i].content);
    free(c->ns);
    for (size_t i = 0; i < c->nm; i++) cmember_free(&c->m[i]);
    free(c->m);
    for (size_t i = 0; i < c->nwarn; i++) free(c->warn[i]);
    free(c->warn);
    free(c);
}

static bool owner_is_apex(const pdns_catalog_t *c, const char *name) {
    char abs[DNS_NAME_TEXT_SIZE];
    return name && name_to_absolute(name, strlen(name), abs, sizeof(abs)) && strcasecmp(abs, c->pname) == 0;
}

int pdns_catalog_add_own(pdns_catalog_t *c, const db_record_row_t *row) {
    if (row->disabled) return 0;
    if (!row->bad && row->type && owner_is_apex(c, row->name) && row->content) {
        if (strcasecmp(row->type, "SOA") == 0) {
            if (!c->have_soa) {
                char *s = strdup(row->content);
                if (!s) return -1;
                c->soa.id = row->id;
                c->soa.ttl = row->ttl;
                c->soa.ttl_null = row->ttl_null;
                c->soa.content = s;
                c->have_soa = true;
                return 0;
            }
        } else if (strcasecmp(row->type, "NS") == 0) {
            if (c->nns >= c->cns) {
                size_t nc = c->cns ? c->cns * 2 : 4;
                cown_t *nn = realloc(c->ns, nc * sizeof(*nn));
                if (!nn) return -1;
                c->ns = nn;
                c->cns = nc;
            }
            char *s = strdup(row->content);
            if (!s) return -1;
            c->ns[c->nns].id = row->id;
            c->ns[c->nns].ttl = row->ttl;
            c->ns[c->nns].ttl_null = row->ttl_null;
            c->ns[c->nns].content = s;
            c->nns++;
            return 0;
        }
    }
    c->n_ignored++;
    return 0;
}

static int cmember_cmp(const void *a, const void *b) {
    const cmember_t *x = a, *y = b;
    int r = strcasecmp(x->name, y->name);
    if (r) return r;
    r = strcmp(x->name, y->name);
    return r ? r : (x->id < y->id ? -1 : x->id > y->id);
}

static int cmember_ucmp(const void *a, const void *b) {
    const cmember_t *x = *(const cmember_t *const *)a, *y = *(const cmember_t *const *)b;
    int r = strcasecmp(x->unique, y->unique);
    return r ? r : (x->id < y->id ? -1 : x->id > y->id);
}

int pdns_catalog_add_member(pdns_catalog_t *c, const db_member_row_t *row) {
    const db_zone_row_t *z = &row->zone;
    char cat[DNS_NAME_TEXT_SIZE], name[DNS_NAME_TEXT_SIZE];
    if (z->bad) {                                                       /* a cell of the row is no value: it may be a member, it cannot be listed */
        c->n_skipped++;
        cat_warn(c, "domains.id %lld: %.300s; not listed", (long long)z->id, z->bad);
        return 0;
    }
    if (!z->catalog || !pdns_canonical_zone_name(z->catalog, cat) || strcasecmp(cat, c->pname) != 0) return 0;      /* (not one of this producer's) */
    if (!z->type || (strcasecmp(z->type, "MASTER") != 0 && strcasecmp(z->type, "PRODUCER") != 0)) {
        /* PowerDNS 5.1.4 lists MASTER and PRODUCER zones only (A10-P1): a NATIVE, SLAVE or CONSUMER zone with this catalog stays out */
        c->n_excluded++;
        if (c->n_excluded <= 3)
            cat_warn(c, "zone '%.200s' (domains.id %lld) has catalog '%.200s' but is of type %.20s: it is not listed, as in PowerDNS 5.1 (change the type to MASTER to list it)",
                     z->name ? z->name : "?", (long long)z->id, c->powner, z->type ? z->type : "NULL");
        return 0;
    }
    if (!z->name || !pdns_canonical_zone_name(z->name, name)) {
        c->n_skipped++;
        cat_warn(c, "domains.id %lld: the member name is not a valid domain name; not listed", (long long)z->id);
        return 0;
    }
    const char *tbad = pdns_text_check(name, strlen(name), true);          /* the PTR of the catalog is a zone file line: a name that cannot be written in one is not listed */
    if (tbad) {
        c->n_skipped++;
        cat_warn(c, "domains.id %lld: the member name %s; not listed", (long long)z->id, tbad);
        return 0;
    }
    if (strcasecmp(name, c->pname) == 0) {
        c->n_skipped++;
        cat_warn(c, "zone '%.200s' (domains.id %lld) has itself as its catalog; not listed (PowerDNS 5.1 fails the transfer of such a catalog)", name, (long long)z->id);
        return 0;
    }
    if (!z->soa_content) {
        c->n_skipped++;
        cat_warn(c, "zone '%.200s' (domains.id %lld) has no enabled apex SOA record; not listed", name, (long long)z->id);
        return 0;
    }
    pdns_catalog_props_t pr;
    if (pdns_catalog_options_parse(row->options, &pr) != 0) return -1;
    if (pr.warn[0]) cat_warn(c, "zone '%.200s' (domains.id %lld): %s", name, (long long)z->id, pr.warn);
    char uniq[PDNS_CATALOG_UNIQUE_MAX + 1];
    if (pr.unique_bad) {
        c->n_skipped++;
        cat_warn(c, "zone '%.200s' (domains.id %lld): the unique id in domains.options is not usable; not listed (a broken label would break the catalog)", name, (long long)z->id);
        pdns_catalog_props_free(&pr);
        return 0;
    }
    if (pr.unique) {
        snprintf(uniq, sizeof(uniq), "%s", pr.unique);
    } else if (!pdns_catalog_default_unique(name, z->id, uniq)) {
        c->n_skipped++;
        cat_warn(c, "zone '%.200s' (domains.id %lld): no unique id can be made for the name; not listed", name, (long long)z->id);
        pdns_catalog_props_free(&pr);
        return 0;
    }
    /* the longest owner it makes must be a name (RFC 1035 2.3.4): pdns_catalog_fill() */
    const bool prod = strcasecmp(z->type, "PRODUCER") == 0;            /* (is in a group, always) */
    char owner[DNS_NAME_TEXT_SIZE + 80], abs[DNS_NAME_TEXT_SIZE];
    snprintf(owner, sizeof(owner), "%s%s.zones.%s", prod || pr.n_group ? "group." : pr.coo ? "coo." : "", uniq, c->powner);
    if (!name_to_absolute(owner, strlen(owner), abs, sizeof(abs))) {
        c->n_skipped++;
        cat_warn(c, "zone '%.200s' (domains.id %lld): its node name in the catalog is too long; not listed", name, (long long)z->id);
        pdns_catalog_props_free(&pr);
        return 0;
    }
    if (c->nm >= c->cm) {
        size_t nc = c->cm ? c->cm * 2 : 64;
        cmember_t *nm = realloc(c->m, nc * sizeof(*nm));
        if (!nm) {
            pdns_catalog_props_free(&pr);
            return -1;
        }
        c->m = nm;
        c->cm = nc;
    }
    cmember_t *m = &c->m[c->nm];
    memset(m, 0, sizeof(*m));
    m->id = z->id;
    m->name = strdup(name);
    m->unique = strdup(uniq);
    m->coo = pr.coo;                                                   /* (moved) */
    pr.coo = NULL;
    bool has_pg = false;
    for (size_t i = 0; i < pr.n_group; i++) has_pg |= strcmp(pr.group[i], PDNS_CATALOG_PRODUCER_GROUP) == 0;
    const size_t ng = pr.n_group + (prod && !has_pg ? 1 : 0);
    m->groups = ng ? calloc(ng, sizeof(char *)) : NULL;
    if (!m->name || !m->unique || (ng && !m->groups)) {
        cmember_free(m);
        pdns_catalog_props_free(&pr);
        return -1;
    }
    for (size_t i = 0; i < pr.n_group; i++) {                           /* (moved) */
        m->groups[m->ngroups++] = pr.group[i];
        pr.group[i] = NULL;
    }
    if (prod && !has_pg) {
        char *g = strdup(PDNS_CATALOG_PRODUCER_GROUP);
        if (!g) {
            cmember_free(m);
            pdns_catalog_props_free(&pr);
            return -1;
        }
        m->groups[m->ngroups++] = g;
        qsort(m->groups, m->ngroups, sizeof(char *), cmp_strp);
    }
    pr.n_group = 0;
    pdns_catalog_props_free(&pr);
    c->nm++;
    return 0;
}

/* the SOA content without its serial: the other fields, one blank apart (the digest does not depend on how the row is spaced) */
static size_t soa_no_serial(const char *content, char *out, size_t cap) {
    size_t o = 0;
    int field = 0;
    const char *p = content;
    out[0] = '\0';
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (p == s) break;
        if (field++ == 2) continue;
        if (o + (size_t)(p - s) + 2 > cap) return 0;
        if (o) out[o++] = ' ';
        memcpy(out + o, s, (size_t)(p - s));
        o += (size_t)(p - s);
        out[o] = '\0';
    }
    return o;
}

static int cmp_i64_rd(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

static int cown_cmp(const void *a, const void *b) {
    const cown_t *x = a, *y = b;
    int r = strcasecmp(x->content, y->content);
    return r ? r : (x->ttl < y->ttl ? -1 : x->ttl > y->ttl);
}

static int cat_hash_u64(EVP_MD_CTX *md, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    return EVP_DigestUpdate(md, b, 8) == 1 ? 0 : -1;
}

static int cat_hash_str(EVP_MD_CTX *md, const char *s) {
    size_t n = s ? strlen(s) : 0;
    return cat_hash_u64(md, n) == 0 && (n == 0 || EVP_DigestUpdate(md, s, n) == 1) ? 0 : -1;
}

/* the members by name, then the duplicates out: the same name twice (rows that differ in case only) lists it once (the lowest id), the same unique twice
 * leaves both out (RFC 9432 4.1: one node per member).  0, -1 out of memory */
static int cat_dedup(pdns_catalog_t *c) {
    if (c->nm > 1) qsort(c->m, c->nm, sizeof(*c->m), cmember_cmp);
    size_t w = 0;
    for (size_t i = 0; i < c->nm; i++) {
        if (w && strcasecmp(c->m[w - 1].name, c->m[i].name) == 0) {
            c->n_skipped++;
            cat_warn(c, "domains.id %lld names '%.200s' again (domains.id %lld lists it); not listed twice", (long long)c->m[i].id, c->m[i].name, (long long)c->m[w - 1].id);
            cmember_free(&c->m[i]);
            continue;
        }
        if (w != i) c->m[w] = c->m[i];
        w++;
    }
    c->nm = w;
    if (c->nm < 2) return 0;
    cmember_t **by = malloc(c->nm * sizeof(*by));
    if (!by) return -1;
    for (size_t i = 0; i < c->nm; i++) by[i] = &c->m[i];
    qsort(by, c->nm, sizeof(*by), cmember_ucmp);
    for (size_t i = 0; i + 1 < c->nm; i++) {
        if (strcasecmp(by[i]->unique, by[i + 1]->unique) != 0) continue;
        by[i]->dup = by[i + 1]->dup = true;
        cat_warn(c, "the unique id '%.64s' is used by more than one member (domains.id %lld and %lld): none of them is listed", by[i]->unique, (long long)by[i]->id,
                 (long long)by[i + 1]->id);
    }
    free(by);
    w = 0;
    for (size_t i = 0; i < c->nm; i++) {
        if (c->m[i].dup) {
            c->n_skipped++;
            cmember_free(&c->m[i]);
            continue;
        }
        if (w != i) c->m[w] = c->m[i];
        w++;
    }
    c->nm = w;
    return 0;
}

/* the digest of the member list (name, unique, coo, groups of each, in name order) */
int pdns_catalog_members_done(pdns_catalog_t *c) {
    if (c->members_ok) return 0;
    if (cat_dedup(c) != 0) return -1;
    EVP_MD_CTX *mm = EVP_MD_CTX_new();
    unsigned ml = 0;
    bool ok = mm && EVP_DigestInit_ex(mm, EVP_sha256(), NULL) == 1 && cat_hash_u64(mm, c->nm) == 0;
    for (size_t i = 0; ok && i < c->nm; i++) {
        const cmember_t *m = &c->m[i];
        ok = cat_hash_str(mm, m->name) == 0 && cat_hash_str(mm, m->unique) == 0 && cat_hash_str(mm, m->coo) == 0 && cat_hash_u64(mm, m->ngroups) == 0;
        for (size_t g = 0; ok && g < m->ngroups; g++) ok = cat_hash_str(mm, m->groups[g]) == 0;
    }
    ok = ok && EVP_DigestFinal_ex(mm, c->mh, &ml) == 1 && ml == KDB_DIGEST_LEN;
    EVP_MD_CTX_free(mm);
    if (!ok) return -1;
    c->mstamp = 0;
    for (int i = 0; i < 8; i++) c->mstamp = c->mstamp << 8 | c->mh[i];
    c->members_ok = true;
    return 0;
}

int pdns_catalog_member_ids(const pdns_catalog_t *c, int64_t **ids, size_t *n) {
    *ids = NULL;
    *n = 0;
    if (c->nm == 0) return 0;
    int64_t *v = malloc(c->nm * sizeof(*v));
    if (!v) return -1;
    for (size_t i = 0; i < c->nm; i++) v[i] = c->m[i].id;
    for (size_t i = 1; i < c->nm; i++) {                                /* (the members are in name order: insertion sort would be O(n^2); qsort) */
        if (v[i] < v[i - 1]) {
            qsort(v, c->nm, sizeof(*v), cmp_i64_rd);
            break;
        }
    }
    *ids = v;
    *n = c->nm;
    return 0;
}

int pdns_catalog_finish(pdns_catalog_t *c, char *err, size_t errlen) {
    if (c->finished) return 0;
    if (!c->have_soa || !pdns_soa_serial(c->soa.content, &c->db_serial)) {
        snprintf(err, errlen, c->have_soa ? "the catalog producer zone '%s': its SOA record has no readable serial" : "the catalog producer zone '%s' has no enabled apex SOA record",
                 c->powner);
        sanitize_msg(err);
        return -2;
    }
    char version[DNS_NAME_TEXT_SIZE + 16], abs[DNS_NAME_TEXT_SIZE];      /* (every catalog has this record: RFC 9432 4.2.1) */
    snprintf(version, sizeof(version), "version.%s", c->powner);
    if (!name_to_absolute(version, strlen(version), abs, sizeof(abs))) {
        snprintf(err, errlen, "the name of the catalog producer zone is too long: 'version.<name>' would have more than 255 octets (RFC 9432 4.2.1, RFC 1035 2.3.4)");
        return -2;
    }
    char sn[2048];
    if (!soa_no_serial(c->soa.content, sn, sizeof(sn))) {
        snprintf(err, errlen, "the catalog producer zone '%s': its SOA record is too long", c->powner);
        sanitize_msg(err);
        return -2;
    }
    if (pdns_catalog_members_done(c) != 0) return -1;
    if (c->nns > 1) qsort(c->ns, c->nns, sizeof(*c->ns), cown_cmp);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned dl = 0;
    bool ok = md && EVP_DigestInit_ex(md, EVP_sha256(), NULL) == 1;
    ok = ok && cat_hash_str(md, "KCAT1") == 0 && cat_hash_str(md, c->pname) == 0 && cat_hash_u64(md, c->soa.ttl_null ? ~0ull : (uint64_t)c->soa.ttl) == 0 &&
         cat_hash_str(md, sn) == 0 && cat_hash_u64(md, c->nns) == 0;
    for (size_t i = 0; ok && i < c->nns; i++)
        ok = cat_hash_u64(md, c->ns[i].ttl_null ? ~0ull : (uint64_t)c->ns[i].ttl) == 0 && cat_hash_str(md, c->ns[i].content) == 0;
    ok = ok && EVP_DigestUpdate(md, c->mh, KDB_DIGEST_LEN) == 1 && EVP_DigestFinal_ex(md, c->digest, &dl) == 1 && dl == KDB_DIGEST_LEN;
    EVP_MD_CTX_free(md);
    if (!ok) return -1;
    c->finished = true;
    return 0;
}

size_t pdns_catalog_n_members(const pdns_catalog_t *c) { return c->nm; }
size_t pdns_catalog_n_skipped(const pdns_catalog_t *c) { return c->n_skipped; }
size_t pdns_catalog_n_excluded(const pdns_catalog_t *c) { return c->n_excluded; }
size_t pdns_catalog_n_ignored(const pdns_catalog_t *c) { return c->n_ignored; }
const uint8_t *pdns_catalog_digest(const pdns_catalog_t *c) { return c->digest; }
uint64_t pdns_catalog_member_stamp(const pdns_catalog_t *c) { return c->members_ok ? c->mstamp : 0; }
size_t pdns_catalog_n_warnings(const pdns_catalog_t *c) { return c->nwarn; }
const char *pdns_catalog_warning(const pdns_catalog_t *c, size_t i) { return i < c->nwarn ? c->warn[i] : ""; }
size_t pdns_catalog_warnings_dropped(const pdns_catalog_t *c) { return c->warn_dropped; }
bool pdns_catalog_db_serial(const pdns_catalog_t *c, uint32_t *serial) {
    if (!c->finished) return false;
    *serial = c->db_serial;
    return true;
}

/* one generated row of the catalog */
static int cat_row(pdns_zone_t *z, int64_t id, int64_t ttl, const char *owner, const char *type, const char *content) {
    db_record_row_t r;
    memset(&r, 0, sizeof(r));
    r.id = id;
    r.ttl = ttl;
    r.prio_null = true;
    r.name = owner;
    r.type = type;
    r.content = content;
    return pdns_zone_add_record(z, &r);
}

/* a character-string of a TXT RR in presentation form (RFC 1035 5.1): quotes, backslash and octets outside 0x20..0x7E escaped */
static char *cat_txt_quote(const char *s) {
    size_t n = strlen(s);
    char *o = malloc(n * 4 + 3);
    if (!o) return NULL;
    size_t k = 0;
    o[k++] = '"';
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '"' || ch == '\\') {
            o[k++] = '\\';
            o[k++] = (char)ch;
        } else if (ch < 0x20 || ch > 0x7E) {
            k += (size_t)snprintf(o + k, 5, "\\%03u", (unsigned)ch);
        } else {
            o[k++] = (char)ch;
        }
    }
    o[k++] = '"';
    o[k] = '\0';
    return o;
}

/* the SOA content with the third field (the serial) replaced; false: it does not fit */
static bool soa_with_serial(const char *content, uint32_t serial, char *out, size_t cap) {
    const char *p = content;
    size_t o = 0;
    int field = 0;
    out[0] = '\0';
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (p == s) break;
        if (o + (size_t)(p - s) + 14 > cap) return false;
        if (o) out[o++] = ' ';
        if (field++ == 2) {
            o += (size_t)snprintf(out + o, 12, "%u", (unsigned)serial);
        } else {
            memcpy(out + o, s, (size_t)(p - s));
            o += (size_t)(p - s);
        }
        out[o] = '\0';
    }
    return true;
}

int pdns_catalog_fill(const pdns_catalog_t *c, pdns_zone_t *z, uint32_t serial) {
    char content[2200];
    if (!soa_with_serial(c->soa.content, serial, content, sizeof(content))) return -1;
    db_record_row_t r;
    memset(&r, 0, sizeof(r));
    r.id = c->soa.id;                                                   /* the SOA: the row of the database with the serial this version gets */
    r.ttl = c->soa.ttl;
    r.ttl_null = c->soa.ttl_null;
    r.prio_null = true;
    r.name = c->powner;
    r.type = "SOA";
    r.content = content;
    if (pdns_zone_add_record(z, &r) != 0) return -1;
    if (c->nns == 0) {
        if (cat_row(z, 0, 0, c->powner, "NS", "invalid.") != 0) return -1;      /* RFC 9432 4: a single NS with the target "invalid." */
    } else {
        for (size_t i = 0; i < c->nns; i++) {
            memset(&r, 0, sizeof(r));
            r.id = c->ns[i].id;
            r.ttl = c->ns[i].ttl;
            r.ttl_null = c->ns[i].ttl_null;
            r.prio_null = true;
            r.name = c->powner;
            r.type = "NS";
            r.content = c->ns[i].content;
            if (pdns_zone_add_record(z, &r) != 0) return -1;
        }
    }
    char owner[DNS_NAME_TEXT_SIZE + 80];
    snprintf(owner, sizeof(owner), "version.%s", c->powner);
    if (cat_row(z, 0, 0, owner, "TXT", "\"2\"") != 0) return -1;              /* RFC 9432 4.2.1 */
    for (size_t i = 0; i < c->nm; i++) {
        const cmember_t *m = &c->m[i];
        snprintf(owner, sizeof(owner), "%s.zones.%s", m->unique, c->powner);
        if (cat_row(z, 0, 0, owner, "PTR", m->name) != 0) return -1;           /* RFC 9432 4.1 */
        if (m->coo) {
            snprintf(owner, sizeof(owner), "coo.%s.zones.%s", m->unique, c->powner);
            if (cat_row(z, 0, 0, owner, "PTR", m->coo) != 0) return -1;        /* RFC 9432 4.3.1 */
        }
        for (size_t g = 0; g < m->ngroups; g++) {
            char *q = cat_txt_quote(m->groups[g]);
            if (!q) return -1;
            snprintf(owner, sizeof(owner), "group.%s.zones.%s", m->unique, c->powner);
            int rc = cat_row(z, 0, 0, owner, "TXT", q);                          /* RFC 9432 4.3.2 */
            free(q);
            if (rc != 0) return -1;
        }
    }
    return 0;
}
