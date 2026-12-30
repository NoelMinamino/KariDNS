/* dag_plus_opts.c - dig 9.20's spelling of the "+keyword" options: abbreviations, aliases, case and "=value" (see dag_plus_opts.h).
 *
 * The table was measured against dig 9.20.31 (every prefix of every keyword, each with "no" and "=1", and the letters of each keyword
 * in upper case, and all 1-3 character names).  dig compares the first letters of a name one by one in lower case (its switch
 * statements) and the rest case-insensitively; the "sens" pattern of an entry marks those letters ('S').  A shorter spelling than
 * "min" is dig's "Invalid option". */
#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "dag_plus_opts.h"

enum { VM_NONE, VM_OPT, VM_REQ };   /* =value: ignored (+short=1 is +short), optional (+edns, +edns=1), required (+tries=3) */
#define F_NONO 1u                   /* no "+no" form: +nodomain, +notimeout, +nobufsize are invalid in dig */
#define F_NOEQ 2u                   /* "+noX=value" is invalid (only +nosplit=1) */

typedef struct {
    const char *kw;      /* dig's keyword: the abbreviation must be a prefix of it */
    const char *canon;   /* the spelling dag's parser reads */
    uint8_t min;         /* shortest accepted abbreviation */
    uint8_t vm;
    uint8_t flags;
    const char *sens;    /* letters that must match in lower case ('S'); the rest of the name is compared case-insensitively */
} plus_ent_t;

/* The first entry that fits wins, so an alias or a longer keyword comes after the keyword whose prefix it shares
 * (ttlid before ttlunits, retry before retries, aaflag before aaonly, idn before idnin). */
static const plus_ent_t PLUS_TAB[] = {
    { "aaflag",          "aaflag",         2, VM_NONE, 0,      "SS" },
    { "aaonly",          "aaflag",         3, VM_NONE, 0,      "SS" },
    { "additional",      "additional",     3, VM_NONE, 0,      "SSS" },
    { "adflag",          "adflag",         2, VM_NONE, 0,      "SSS" },
    { "all",             "all",            2, VM_NONE, 0,      "SS" },
    { "answer",          "answer",         2, VM_NONE, 0,      "SS" },
    { "authority",       "authority",      2, VM_NONE, 0,      "SS" },
    { "badcookie",       "badcookie",      2, VM_NONE, 0,      "SS" },
    { "besteffort",      "besteffort",     2, VM_NONE, 0,      "SS" },
    { "bufsize",         "bufsize",        2, VM_OPT,  F_NONO, "SS" },
    { "cdflag",          "cdflag",         2, VM_NONE, 0,      "SSS" },
    { "class",           "class",          2, VM_NONE, 0,      "SS" },
    { "cmd",             "cmd",            2, VM_NONE, 0,      "SS" },
    { "coflag",          "coflag",         2, VM_NONE, 0,      "SSS" },
    { "comments",        "comments",       3, VM_NONE, 0,      "SSS" },
    { "cookie",          "cookie",         3, VM_OPT,  0,      "SSS" },
    { "crypto",          "crypto",         2, VM_NONE, 0,      "SS" },
    { "defname",         "defname",        2, VM_NONE, 0,      "SS" },
    { "deflag",          "deflag",         4, VM_NONE, 0,      "SSSS" },     /* (dig 9.20 has none, and its +de and +def are +defname) */
    { "dnssec",          "dnssec",         4, VM_NONE, 0,      "SSSS" },
    { "do",              "dnssec",         2, VM_NONE, 0,      "SS" },
    { "domain",          "domain",         3, VM_REQ,  F_NONO, "SS" },
    { "dns64prefix",     "dns64prefix",    4, VM_NONE, 0,      "SSS" },
    { "edns",            "edns",           4, VM_OPT,  0,      "SSSS" },
    { "ednsflags",       "ednsflags",      5, VM_OPT,  0,      "SSSSS" },
    { "ednsnegotiation", "ednsnegotiation", 5, VM_NONE, 0,     "SSSSS" },
    { "ednsopt",         "ednsopt",        5, VM_OPT,  0,      "SSSSS" },
    { "expandaaaa",      "expandaaaa",     4, VM_NONE, 0,      "SSSS" },
    { "expire",          "expire",         4, VM_NONE, 0,      "SSSS" },
    { "fail",            "fail",           2, VM_NONE, 0,      "SS" },
    { "fuzztime",        "fuzztime",       2, VM_OPT,  0,      "SS" },
    { "header-only",     "header-only",    2, VM_NONE, 0,      "SS" },
    /* +http is dig's abbreviation of +https (TLS), not plain HTTP: plain HTTP is +http-plain; dig's prefixes between "http" and the
     * longer names (+htt, +http-p, +http-pla) read past its keyword table, they are not copied */
    { "https",           "https",          4, VM_OPT,  0,      "SS" },
    { "https-get",       "https-get",      7, VM_OPT,  0,      "SS" },
    { "https-post",      "https-post",     7, VM_OPT,  0,      "SS" },
    { "http-plain",      "http-plain",    10, VM_OPT,  0,      "SS" },
    { "http-plain-get",  "http-plain-get", 14, VM_OPT, 0,      "SS" },
    { "http-plain-post", "http-plain-post", 15, VM_OPT, 0,     "SS" },
    { "identify",        "identify",       3, VM_NONE, 0,      "SSS" },
    { "idn",             "idn",            3, VM_NONE, 0,      "SSS" },
    { "idnin",           "idnin",          4, VM_NONE, 0,      "SSSS" },
    { "idnout",          "idnout",         4, VM_NONE, 0,      "SSSS" },
    { "ignore",          "ignore",         1, VM_NONE, 0,      "S" },
    { "keepalive",       "keepalive",      5, VM_NONE, 0,      "SSSSS" },
    { "keepopen",        "keepopen",       5, VM_NONE, 0,      "SSSSS" },
    { "multiline",       "multiline",      2, VM_NONE, 0,      "SS" },
    { "ndots",           "ndots",          2, VM_REQ,  F_NONO, "SS" },
    { "nsid",            "nsid",           3, VM_NONE, 0,      "SSS" },
    { "nssearch",        "nssearch",       3, VM_NONE, 0,      "SSS" },
    { "onesoa",          "onesoa",         2, VM_NONE, 0,      "SS" },
    { "opcode",          "opcode",         2, VM_REQ,  0,      "SS" },
    /* dig wants +padding=N; dag also takes +padding and +nopadding (docs/dag.md), so the value is optional here */
    { "padding",         "padding",        2, VM_OPT,  0,      "SS" },
    { "proxy",           "proxy",          4, VM_OPT,  0,      "SS" },
    { "proxy-plain",     "proxy-plain",    7, VM_OPT,  0,      "SS" },
    { "qid",             "qid",            2, VM_REQ,  0,      "SS" },
    { "qr",              "qr",             2, VM_NONE, 0,      "SS" },
    { "question",        "question",       2, VM_NONE, 0,      "SS" },
    { "raflag",          "raflag",         2, VM_NONE, 0,      "SS" },
    { "rdflag",          "rdflag",         2, VM_NONE, 0,      "SS" },
    { "recurse",         "recurse",        3, VM_NONE, 0,      "SSS" },
    { "retry",           "retry",          3, VM_REQ,  F_NONO, "SSS" },
    { "retries",         "retry",          3, VM_REQ,  F_NONO, "SSS" },
    { "rrcomments",      "rrcomments",     2, VM_NONE, 0,      "SS" },
    { "search",          "search",         2, VM_NONE, 0,      "SS" },
    { "short",           "short",          4, VM_NONE, 0,      "SSSS" },
    { "showbadcookie",   "showbadcookie",  8, VM_NONE, 0,      "SSSSS..S" },
    { "showbadvers",     "showbadvers",    8, VM_NONE, 0,      "SSSSS..S" },
    { "showsearch",      "showsearch",     5, VM_NONE, 0,      "SSSSS" },
    { "split",           "split",          2, VM_OPT,  F_NOEQ, "SS" },
    { "stats",           "stats",          2, VM_NONE, 0,      "SS" },
    { "subnet",          "subnet",         2, VM_REQ,  0,      "SS" },
    { "tcflag",          "tcflag",         3, VM_NONE, 0,      "SSS" },
    { "tcp",             "tcp",            3, VM_NONE, 0,      "SSS" },
    { "timeout",         "timeout",        2, VM_REQ,  F_NONO, "SS" },
    { "tls",             "tls",            3, VM_NONE, 0,      "SSS" },
    { "tls-ca",          "tls-ca",         6, VM_OPT,  0,      "SSS.SS" },
    { "tls-certfile",    "tls-certfile",   6, VM_REQ,  0,      "SSS.SS" },
    { "tls-hostname",    "tls-hostname",   5, VM_REQ,  0,      "SSS.S" },
    { "tls-keyfile",     "tls-keyfile",    5, VM_REQ,  0,      "SSS.S" },
    { "trace",           "trace",          3, VM_NONE, 0,      "SSS" },
    { "tries",           "tries",          3, VM_REQ,  F_NONO, "SSS" },
    { "ttlid",           "ttlid",          3, VM_NONE, 0,      "SSSS" },
    { "ttlunits",        "ttlunits",       4, VM_NONE, 0,      "SSSS" },
    { "unknownformat",   "unknownformat",  3, VM_NONE, 0,      "S.S" },
    { "vc",              "vc",             1, VM_NONE, 0,      "S" },
    { "yaml",            "yaml",           1, VM_NONE, 0,      "S" },
    { "zflag",           "zflag",          1, VM_NONE, 0,      "S" },
};

/* Options only dag has (or whose spelling dag fixes): the parser reads them as they are, with their own "=value" and "no" forms. */
static const char *const PLUS_DAG_ONLY[] = {
    "allcompare", "ldnsz", "glue", "qmin", "roothints", "trace2", "trace2-maxqueries", "mqtype", "tcp-mss", "tcp-window", "tsig",
    "sig0", "sig0-pkey", "sig0-name", "sig0-alg", "sig0-keytag", "hexdump", "hexdump-query", "hexdump-response", "udp",
    "http-get", "http-post",
};

#define PLUS_NAME_MAX 24   /* longer than any keyword: http-plain-post is 15 */

static int plus_dag_only(const char *name) {
    for (size_t i = 0; i < sizeof(PLUS_DAG_ONLY) / sizeof(PLUS_DAG_ONLY[0]); i++)
        if (strcmp(name, PLUS_DAG_ONLY[i]) == 0) return 1;
    return 0;
}

static int plus_fits(const plus_ent_t *e, const char *kw, size_t len) {
    if (len < e->min || len > strlen(e->kw) || strncasecmp(kw, e->kw, len) != 0) return 0;
    for (size_t i = 0; i < len && e->sens[i]; i++)
        if (e->sens[i] == 'S' && kw[i] != e->kw[i]) return 0;
    return 1;
}

size_t dag_plus_canon(const char *arg, char *out, size_t cap) {
    if (!arg || arg[0] != '+') return 0;
    const char *eq = strchr(arg + 1, '=');
    size_t nlen = eq ? (size_t)(eq - (arg + 1)) : strlen(arg + 1);
    if (nlen == 0 || nlen >= PLUS_NAME_MAX) return 0;
    char name[PLUS_NAME_MAX];
    memcpy(name, arg + 1, nlen);
    name[nlen] = '\0';

    int neg = nlen > 2 && strncasecmp(name, "no", 2) == 0;
    const char *kw = neg ? name + 2 : name;
    if (plus_dag_only(name) || plus_dag_only(kw)) return 0;

    size_t klen = strlen(kw);
    const plus_ent_t *e = NULL;
    for (size_t i = 0; i < sizeof(PLUS_TAB) / sizeof(PLUS_TAB[0]); i++) {
        if (plus_fits(&PLUS_TAB[i], kw, klen)) { e = &PLUS_TAB[i]; break; }
    }
    if (!e) return 0;
    if (neg) {
        if ((e->flags & F_NONO) || (eq && (e->flags & F_NOEQ))) return 0;
    } else if (e->vm == VM_REQ && !eq) {
        return 0;
    }
    int keep_value = eq && !neg && e->vm != VM_NONE;
    size_t clen = strlen(e->canon);
    size_t vlen = keep_value ? strlen(eq) : 0;   /* "=value" with the '=' */
    size_t need = 1 + (neg ? 2 : 0) + clen + vlen + 1;
    size_t plen = neg ? 3 : 1;   /* "+" or "+no" */
    if (need == strlen(arg) + 1 && strncmp(arg, neg ? "+no" : "+", plen) == 0 && strncmp(arg + plen, e->canon, clen) == 0)
        return 0;   /* already canonical (the rest of the argument is the value) */
    if (cap >= need) {
        char *p = out;
        *p++ = '+';
        if (neg) { *p++ = 'n'; *p++ = 'o'; }
        memcpy(p, e->canon, clen);
        p += clen;
        if (keep_value) { memcpy(p, eq, vlen); p += vlen; }
        *p = '\0';
    }
    return need;
}

char *dag_canon_plus_argv(int argc, char **argv, int (*consume)(int argc, char **argv, int i)) {
    size_t total = 0;
    for (int pass = 0; pass < 2; pass++) {
        char *pool = NULL, *w = NULL;
        if (pass == 1) {
            if (total == 0) return NULL;
            pool = w = malloc(total);
            if (!pool) return NULL;
        }
        for (int i = 1; i < argc; ) {
            int n = consume ? consume(argc, argv, i) : 1;
            if (n < 1) n = 1;
            if (argv[i] && argv[i][0] == '+') {
                size_t rem = w ? total - (size_t)(w - pool) : 0;
                size_t need = dag_plus_canon(argv[i], w, rem);
                if (need) {
                    if (pass == 0) total += need;
                    else {
                        if (need > rem) break;
                        argv[i] = w; w += need;
                    }
                }
            }
            i += n;
        }
        if (pass == 1) return pool;
    }
    return NULL;   /* not reached */
}

/* ---- numbers ---- */

/* dig's isc_parse_uint32() and its limit: NULL if the value is taken, else dig's words for it. */
static const char *uint_why(const char *v, uint32_t max, int base) {
    if (!isalnum((unsigned char)v[0])) return "not a valid number";   /* (no sign, no space) */
    char *end;
    errno = 0;
    unsigned long long n = strtoull(v, &end, base);
    if (*end != '\0') return "not a valid number";
    if (errno == ERANGE || n > max) return "out of range";
    return NULL;
}

static int bad_uint(const char *v, uint32_t max, int base, const char *desc, int status) {
    const char *why = uint_why(v, max, base);
    if (!why) return 0;
    printf("invalid %s '%s': %s\n", desc, v, why);
    fflush(stdout);   /* (dig's warn() does: the two streams in one pipe keep their order) */
    fprintf(stderr, "dag: Couldn't parse %s\n", desc);
    return status;
}

int dag_edns_code(const char *code, size_t len) {
    static const struct { const char *name; int code; } NAMES[] = {
        {"LLQ", 1}, {"LLQ1", 1}, {"UPDATE-LEASE", 2}, {"UL", 2}, {"NSID", 3}, {"DAU", 5}, {"DHU", 6}, {"N3U", 7}, {"ECS", 8},
        {"EXPIRE", 9}, {"COOKIE", 10}, {"KEEPALIVE", 11}, {"PADDING", 12}, {"PAD", 12}, {"CHAIN", 13}, {"KEY-TAG", 14},
        {"EDE", 15}, {"CLIENT-TAG", 16}, {"SERVER-TAG", 17}, {"REPORT-CHANNEL", 18}, {"RC", 18}, {"ZONEVERSION", 19},
        {"DEVICEID", 26946},
    };
    for (size_t i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
        if (strlen(NAMES[i].name) == len && strncasecmp(code, NAMES[i].name, len) == 0) return NAMES[i].code;
    char buf[16];
    if (len == 0 || len >= sizeof(buf)) return -1;
    memcpy(buf, code, len);
    buf[len] = '\0';
    return uint_why(buf, 65535, 10) ? -1 : (int)strtoul(buf, NULL, 10);
}

/* "+ednsopt[=CODE[:hex]]" (v: what follows '=', NULL without one). */
static int check_ednsopt(const char *v) {
    while (v && *v == ':') v++;
    if (!v || !*v) {
        fprintf(stderr, "dag: ednsopt no code point specified\n");
        return 10;
    }
    const char *colon = strchr(v, ':');
    const size_t len = colon ? (size_t)(colon - v) : strlen(v);
    if (dag_edns_code(v, len) < 0) {
        char code[64];
        snprintf(code, sizeof(code), "%.*s", (int)len, v);
        const char *why = uint_why(code, 65535, 10);
        printf("invalid ednsopt '%s': %s\n", code, why ? why : "not a valid number");
        fflush(stdout);
        fprintf(stderr, "dag: bad edns code point: %s\n", code);
        return 1;
    }
    size_t digits = 0;
    for (const char *p = colon ? colon + 1 : ""; *p; p++) {
        if (isxdigit((unsigned char)*p)) digits++;
        else if (!isspace((unsigned char)*p)) { digits = 1; break; }
    }
    if (digits % 2) {
        fprintf(stderr, "dag: isc_hex_decodestring: bad hex encoding\n");
        return 1;
    }
    return 0;
}

/* One "+keyword[=value]" argument, in any spelling dig takes. */
static int check_plus(const char *arg) {
    static const struct {
        const char *name, *desc;
        uint32_t max;
        int base;
        int needs_value;   /* "+name=" is dig's "Invalid option"; else it is the same as "+name" */
    } NUMS[] = {
        {"timeout", "timeout", 65535, 10, 1},          {"tries", "tries", 0xffffffffu, 10, 1},
        {"retry", "retries", 0xfffffffeu, 10, 1},      {"ndots", "ndots", 65535, 10, 1},
        {"qid", "qid", 65535, 10, 1},                  {"opcode", "opcode", 15, 10, 1},
        {"bufsize", "buffer size", 65535, 10, 0},      {"edns", "edns", 255, 10, 0},
        {"ednsflags", "ednsflags", 65535, 0, 0},       {"padding", "padding", 512, 10, 0},
        {"split", "split", 1023, 10, 0},               {"fuzztime", "fuzztime", 0xffffffffu, 10, 0},
    };
    const char *eq = strchr(arg, '=');
    const size_t nlen = eq ? (size_t)(eq - arg) : strlen(arg);
    if (nlen + 2 > PLUS_NAME_MAX) return 0;
    char typed[PLUS_NAME_MAX + 1], canon[PLUS_NAME_MAX + 8];
    memcpy(typed, arg, nlen);
    snprintf(typed + nlen, sizeof(typed) - nlen, "%s", eq ? "=" : "");
    const size_t need = dag_plus_canon(typed, canon, sizeof(canon));
    if (!need || need > sizeof(canon)) snprintf(canon, sizeof(canon), "%s", typed);
    canon[strcspn(canon, "=")] = '\0';
    const char *name = canon + 1;

    if (strcmp(name, "ednsopt") == 0) return check_ednsopt(eq ? eq + 1 : NULL);
    if (!eq) return 0;
    for (size_t i = 0; i < sizeof(NUMS) / sizeof(NUMS[0]); i++) {
        if (strcmp(name, NUMS[i].name) != 0) continue;
        if (!eq[1]) {
            if (!NUMS[i].needs_value) return 0;
            fprintf(stderr, "Invalid option: %.*s\nUsage:  dag [@server] [-p port] [name] [type] [options]\n", (int)nlen, arg);
            return 1;
        }
        if (strcmp(name, "opcode") == 0) {   /* dig's names first (RESERVED3, RESERVED6 ...) */
            static const char *const OPCODES[16] = {
                "QUERY", "IQUERY", "STATUS", "RESERVED3", "NOTIFY", "UPDATE", "RESERVED6", "RESERVED7",
                "RESERVED8", "RESERVED9", "RESERVED10", "RESERVED11", "RESERVED12", "RESERVED13", "RESERVED14", "RESERVED15",
            };
            for (size_t k = 0; k < 16; k++)
                if (strcasecmp(eq + 1, OPCODES[k]) == 0) return 0;
        }
        return bad_uint(eq + 1, NUMS[i].max, NUMS[i].base, NUMS[i].desc, 10);
    }
    return 0;
}

static int check_ixfr(const char *arg) {
    return strncasecmp(arg, "ixfr=", 5) == 0 ? bad_uint(arg + 5, 0xffffffffu, 10, "serial number", 1) : 0;
}

int dag_check_values(int argc, char **argv, int (*consume)(int argc, char **argv, int i)) {
    for (int i = 1; i < argc; ) {
        const char *arg = argv[i], *value = i + 1 < argc ? argv[i + 1] : NULL;
        int rc = 0;
        if (arg[0] == '+') rc = check_plus(arg);
        else if (strcmp(arg, "-p") == 0 && value) rc = bad_uint(value, 65535, 10, "port number", 1);
        else if (strcmp(arg, "-b") == 0 && value && strchr(value, '#')) rc = bad_uint(strchr(value, '#') + 1, 65535, 10, "port number", 1);
        else if (strcmp(arg, "-t") == 0 && value) rc = check_ixfr(value);
        else if (arg[0] != '-' && arg[0] != '@') rc = check_ixfr(arg);
        if (rc) return rc;
        const int n = consume ? consume(argc, argv, i) : 1;
        i += n > 0 ? n : 1;
    }
    return 0;
}
