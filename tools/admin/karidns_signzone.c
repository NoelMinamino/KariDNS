/*
 * karidns_signzone.c - karidns-signzone: KariDNS's own DNSSEC zone signer (docs/karidns-signzone.md).
 *
 *   karidns-signzone keygen [options] <zone>             a new key (BIND "Private-key-format" text, the form cryptokeys.content has)
 *   karidns-signzone key import [options] <K*.private> [<K*.key>]    a BIND key file -> the content text
 *   karidns-signzone key export [options] <zone> <content-file|->    the content text -> K<zone>.+aaa+ttttt.key / .private
 *   karidns-signzone key dnskey --keys-fd N                          the DNSKEY RDATA and key tag of each key on a descriptor (karidns-signer)
 *   karidns-signzone dsfromkey [-2] [-4] <zone> [<file>|-]           DS records of DNSKEY records
 *   karidns-signzone sign [options] <zone> <in> <out>    the zone text in, the signed zone text out (and checked: the verifier below)
 *   karidns-signzone verify [options] <zone> <file>      check a signed zone
 *
 * A thin shell over the engine of src/zone/dns_zone_sign.c and the verifier of src/zone/dns_zone_dnssec_verify.c (the keys are
 * src/lib/dns_dnssec_key.c).  This file reads the keys (files, or an inherited descriptor), the zone, writes the output, and, on FreeBSD, enters
 * capability mode once everything it needs is open and OpenSSL is warm: the parsing of the zone text, the signing, the verifying and the
 * writing then run in the sandbox (cap_enter(); the file descriptors are limited with cap_rights_limit()).  Every buffer that held key text is
 * wiped with OPENSSL_cleanse(); the process takes no core dump.
 *
 * Ordinary process code (malloc allowed).  Exit status 0 ok, 1 failed (or the zone did not verify), 2 usage error.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "dns_dnssec_alg.h"
#include "dns_dnssec_key.h"
#include "dns_json.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_dnssec.h"
#include "dns_zone_dnssec_verify.h"
#include "dns_zone_masterfmt.h"
#include "dns_zone_rows.h"
#include "dns_zone_sign.h"
#include "dns_zone_text.h"

#ifndef KARIDNS_VERSION
#define KARIDNS_VERSION "dev"
#endif

#define SZ_FILE_MAX ((size_t)2 << 30)
#define SZ_KEYS_MAX ((size_t)4 << 20)
#define SZ_ERR 512

static const char *g_prog = "karidns-signzone";

static void die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void die(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "%s: fatal: ", g_prog);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static void usage_error(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void usage_error(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "%s: ", g_prog);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\nTry '%s --help'.\n", g_prog);
    exit(1);
}

static void warnf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void warnf(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "%s: warning: ", g_prog);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

static void usage(FILE *f) {
    fputs(
"usage: karidns-signzone <command> [options] ...\n"
"  keygen -a ALG [options] <zone>                 a new key as dnssec-keygen makes it: K<zone>+aaa+ttttt.key and .private in the directory (-K, default .), the stem on standard output\n"
"      options of BIND 9.20: -a ALG (required: RSASHA256 RSASHA512 ECDSAP256SHA256 ECDSAP384SHA384 ED25519 ED448, MLDSA44 or the numbers) -b BITS -f KSK|ZSK|REVOKE -K DIR -L TTL -M MIN:MAX -C -q\n"
"      -f ADT, also beside another -f: the ADT flag of draft-ietf-dnsop-delext (the zone proves the types of each delegation; only when every server of the zone knows DELEG)\n"
"      times: -P DATE|sync DATE -A DATE -R DATE -I DATE -D DATE|sync DATE -i INTERVAL -G -S KEY (DATE: YYYYMMDD[HHMMSS], +offset, now, none); karidns: --stdout (the key text on standard output,\n"
"      no files), --json, --avoid ALG+TAG,...|@FILE, --now T\n"
"  key import [--json] <K*.private> [<K*.key>]    BIND key file(s) to the key text (timing lines are dropped and listed on standard error)\n"
"  key export --flags 256|257|258|259 [--dir DIR] <zone> <key-text-file|->    the key text to K<zone>.+aaa+ttttt.key and .private\n"
"  key dnskey --keys-fd N                         the DNSKEY RDATA and key tag of each key of a key descriptor (the records of sign --keys-fd), one JSON line each\n"
"  dsfromkey [-2|-a ALG] [-A] [-C] [-T ttl] [-w] <keyfile>      DS records (SHA-256 by default; -a SHA-384; SHA-1 is refused) of a key file, of the DNSKEY RRs of a zone file (-f file [zone]: the keys with\n"
"                                                 the SEP flag, -A all), or of keyset-<name> (-s [-K dir] name); -C: CDS records\n"
"  sign [options] zonefile [key...]               sign a zone as dnssec-signzone does (options of BIND 9.20: -o -f -K -d -s -e -X -i -j -N -3 -H -A -u -x -z -k -P -a -R -Q -g -C -M -T -t -q -n ...;\n"
"                                                 `sign --help` lists them; keys: Kname+alg+tag; karidns extensions: --keys-fd N, --json, --now T, --deterministic, --zonemd, --no-reuse, --strict)\n"
"  verify [options] zonefile                      check a signed zone as dnssec-verify does (-o -x -z -q; karidns: --now T, --json, --strict)\n"
"  selftest-sandbox                               on FreeBSD: enter capability mode and check that a file cannot be opened by path (exit 0 when it holds)\n"
"  --version\n", f);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* small helpers                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

static char *read_fd_all(int fd, size_t max, size_t *len) {
    size_t cap = 65536, n = 0;
    char *b = malloc(cap + 1);
    if (!b) return NULL;
    for (;;) {
        if (n == cap) {
            if (cap >= max) { OPENSSL_cleanse(b, n); free(b); errno = EFBIG; return NULL; }
            size_t nc = cap * 2 > max ? max : cap * 2;
            char *nb = realloc(b, nc + 1);
            if (!nb) { OPENSSL_cleanse(b, n); free(b); return NULL; }
            b = nb;
            cap = nc;
        }
        ssize_t r = read(fd, b + n, cap - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            OPENSSL_cleanse(b, n);
            free(b);
            return NULL;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    b[n] = '\0';
    *len = n;
    return b;
}

static char *read_path_all(const char *path, size_t max, size_t *len) {
    int fd = strcmp(path, "-") == 0 ? 0 : open(path, O_RDONLY);
    if (fd < 0) return NULL;
    char *b = read_fd_all(fd, max, len);
    int e = errno;
    if (fd != 0) close(fd);
    errno = e;
    return b;
}

/* "zone." lower-cased?  the zone name as the keys and records carry it: absolute, one final dot, case kept */
static char *zone_abs(const char *z) {
    size_t n = strlen(z);
    char *r = malloc(n + 2);
    if (!r) die("out of memory");
    memcpy(r, z, n);
    if (n == 0 || r[n - 1] != '.') r[n++] = '.';
    r[n] = '\0';
    return r;
}

/* the same in the form in which the zone parser gives the owners (dns_name_normalize()): the engine and the verifier look for the apex by its text */
static char *zone_norm(const char *z) {
    char *a = zone_abs(z), n[DNS_NAME_TEXT_SIZE];
    if (dns_name_normalize(a, n, sizeof(n)) == (size_t)-1) return a;       /* (no name: the caller says it) */
    free(a);
    return zone_abs(n);
}

static int parse_alg(const char *s) {
    char *e;
    long v = strtol(s, &e, 10);
    if (*s && !*e && v > 0 && v < 256) return (int)v;
    for (unsigned a = 1; a < 256; a++) {
        const char *m = dns_dnssec_alg_mnemonic(a);
        if (m && strcasecmp(m, s) == 0) return (int)a;
    }
    return -1;
}


static uint64_t opt_uint(const char *name, const char *s, uint64_t max) {
    uint64_t v;
    if (!dns_parse_uint(s, max, &v)) usage_error("%s needs a whole number from 0 to %llu, not \"%s\"", name, (unsigned long long)max, s);
    return v;
}

static void print_hex_upper(FILE *f, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(f, "%02X", p[i]);
}

/* a zone name in a file name, as BIND dns_name_tofilenametext() writes it: lower case, an octet that is no letter, digit, '-' or '_' as %XX, the final dot.  False: name is no name */
static bool name_file_text(const char *name, char *out, size_t cap) {
    uint8_t w[256];
    size_t o = 0;
    if (write_uncompressed_name(w, 0, sizeof(w), name) < 0) return false;           /* (in lower case) */
    for (size_t i = 0; w[i]; i += 1 + (size_t)w[i]) {
        for (size_t k = 1; k <= w[i]; k++) {
            uint8_t ch = w[i + k];
            bool plain = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
            if (o + 5 > cap) return false;
            o += (size_t)snprintf(out + o, cap - o, plain ? "%c" : "%%%02X", ch);
        }
        out[o++] = '.';
    }
    if (o == 0) out[o++] = '.';
    out[o] = '\0';
    return true;
}
#define NAME_FILE_MAX 800           /* 255 octets, each at most three characters */

/* the name as BIND writes it (dns_name_totext()): a blank and the special characters with their escapes, the case as it is; name itself when it is no name */
static const char *name_bind_text(const char *name, char out[ZD_NAME_TEXT_MAX]) {
    uint8_t w[256];
    long n = write_uncompressed_name_ext(w, 0, sizeof(w), name, false);
    return n > 0 && zd_name_text(w, (size_t)n, out, ZD_NAME_TEXT_MAX) > 0 ? out : name;
}

/* the owner of a key file against the zone name: the same name, however it is written (letter case, escapes, the final dot) */
static bool name_is(const char *own, const char *zone) {
    uint8_t a[256], b[256];
    long al = write_uncompressed_name(a, 0, sizeof(a), own), bl = write_uncompressed_name(b, 0, sizeof(b), zone);       /* (in lower case) */
    return al > 0 && al == bl && memcmp(a, b, (size_t)al) == 0;
}

/* One entry of a .key file, as BIND's lexer reads it: the tokens of a line, and of the lines after it while a parenthesis is open; ';' starts a comment, "..." is one token (it keeps
 * its first quote), a backslash takes the character after it into the token.  The tokens are appended to tok[nt] (their text in buf).  blank: the entry starts with white space; bad:
 * a ')' too many, a parenthesis or a quote that is not closed, more tokens than there is room for (nothing is left out in silence).  False at the end of the text. */
#define RR_TOKENS 8192             /* (as many as fit in buf: each takes two octets of it at least) */
typedef struct { char buf[16384]; size_t used; char *tok[RR_TOKENS]; int nt; bool blank; const char *bad; } rr_t;

static bool rr_read(const char **pp, const char *end, rr_t *r) {
    const char *p = *pp;
    const int first = r->nt;
    int depth = 0;
    bool start = true, blank = false;
    while (p < end) {
        char ch = *p;
        if (ch == '\n') {
            p++;
            if (depth == 0 && r->nt > first) break;
            if (r->nt == first && depth == 0) { start = true; blank = false; }
        } else if (ch == ';') {
            while (p < end && *p != '\n') p++;
        } else if (ch == '(' || ch == ')') {
            if (ch == '(') depth++;
            else if (depth-- == 0) { r->bad = "unbalanced parentheses"; depth = 0; }
            p++;
        } else if (isspace((unsigned char)ch)) {
            if (start) blank = true;
            p++;
        } else {
            const char *t = p;
            if (ch == '"') {
                for (p++; p < end && *p != '"' && *p != '\n'; p++) if (*p == '\\' && p + 1 < end && p[1] != '\n') p++;
                if (p < end && *p == '"') p++;
                else r->bad = "unbalanced quotes";
            } else {
                for (; p < end && !isspace((unsigned char)*p) && *p != ';' && *p != '(' && *p != ')' && *p != '"'; p++) if (*p == '\\' && p + 1 < end && p[1] != '\n' && p[1] != '\r') p++;
            }
            size_t l = (size_t)(p - t);
            if (memchr(t, '\0', l)) r->bad = "unexpected token";
            if (r->nt < RR_TOKENS && r->used + l + 1 <= sizeof(r->buf)) {
                memcpy(r->buf + r->used, t, l);
                r->buf[r->used + l] = '\0';
                r->tok[r->nt++] = r->buf + r->used;
                r->used += l + 1;
            } else {
                r->bad = "ran out of space";
            }
        }
        if (ch != '\n') start = false;
    }
    if (depth > 0) r->bad = "unbalanced parentheses";
    *pp = p;
    if (r->nt == first) return false;
    r->blank = blank;
    return true;
}

/* the flags, protocol, algorithm and key of a DNSKEY, from the tokens after the type; NULL, or why they are no DNSKEY */
static const char *dnskey_tokens(char *const *tok, int nt, uint8_t *rdata, size_t cap, size_t *rlen) {
    if (nt < 4) return "unexpected end of input";
    char *e1, *e2, *e3;
    long fv = strtol(tok[0], &e1, strncasecmp(tok[0], "0x", 2) == 0 ? 16 : 10), pv = strtol(tok[1], &e2, 10), av = strtol(tok[2], &e3, 10);
    if (*e3) {                                              /* the mnemonic of the algorithm */
        for (av = 1; av < 256; av++) {
            const char *m = dns_dnssec_alg_mnemonic((unsigned)av);
            if (m && strcasecmp(m, tok[2]) == 0) break;
        }
    }
    if (*e1 || *e2 || fv < 0 || fv > 65535 || pv != 3 || av < 1 || av > 255) return "public key is invalid";
    char b64[8192];
    size_t bl = 0;
    for (int i = 3; i < nt; i++) {
        size_t tl = strlen(tok[i]);
        if (bl + tl >= sizeof(b64)) return "ran out of space";
        memcpy(b64 + bl, tok[i], tl);
        bl += tl;
    }
    size_t kl = 0;
    if (cap < 5 || dns_dnssec_b64_decode(b64, bl, rdata + 4, cap - 4, &kl) != 0) return "bad base64 encoding";
    rdata[0] = (uint8_t)(fv >> 8);
    rdata[1] = (uint8_t)fv;
    rdata[2] = 3;
    rdata[3] = (uint8_t)av;
    *rlen = 4 + kl;
    return NULL;
}

/* A .key file as BIND's dst_key_read_public() reads it: name [ttl] [class] DNSKEY rdata, the first record of the file only, nothing before it.  The RDATA, the owner (as it is written)
 * and the TTL (0: none).  NULL, or BIND's words for what is wrong */
typedef struct { uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX]; size_t rl; char owner[DNS_NAME_TEXT_SIZE]; uint32_t ttl; } keyfile_t;

static const char *key_file_read(const char *text, size_t len, keyfile_t *k) {
    const char *p = text, *end = text + len, *why;
    rr_t r;
    r.used = 0;
    r.nt = 0;
    r.bad = NULL;
    k->ttl = 0;
    while (r.nt < 4 && !(r.nt > 1 && strcasecmp(r.tok[r.nt - 1], "DNSKEY") == 0) && rr_read(&p, end, &r)) { }         /* (the line ends before the type do not count) */
    if (r.bad) return r.bad;
    if (r.nt == 0) return "end of file";
    uint8_t w[256];
    if (strcmp(r.tok[0], "@") == 0 || r.tok[0][0] == '"') return "unexpected token";
    if (strlen(r.tok[0]) >= sizeof(k->owner) || write_uncompressed_name(w, 0, sizeof(w), r.tok[0]) < 0) return "bad name";
    strcpy(k->owner, r.tok[0]);
    int i = 1;
    if (i < r.nt && parse_ttl_strict(r.tok[i], UINT32_MAX, &k->ttl)) i++;
    if (i < r.nt && (strcasecmp(r.tok[i], "IN") == 0 || strcasecmp(r.tok[i], "CLASS1") == 0 || strcasecmp(r.tok[i], "CH") == 0 || strcasecmp(r.tok[i], "HS") == 0)) i++;
    if (i < r.nt && strcasecmp(r.tok[i], "KEY") == 0) return "bad key type";
    if (i >= r.nt || strcasecmp(r.tok[i], "DNSKEY") != 0) return "unexpected token";
    i++;
    for (int j = i; j < r.nt; j++) if (r.tok[j][0] == '"') return "unexpected token";
    if ((why = dnskey_tokens(r.tok + i, r.nt - i, k->rd, sizeof(k->rd), &k->rl)) != NULL)
        for (int j = i + 3; j + 1 < r.nt; j++) if (strchr(r.tok[j], '=')) return "extra input text";
    return why;
}

/* ---- key text ---- */

static const char *k_timing[] = { "Created", "Publish", "Activate", "Revoke", "Inactive", "Delete", "SyncPublish", "SyncDelete", "DSPublish", "DSRemoved",
                                  "Retired", "Successor", "Predecessor", "Lifetime", "KSK", "ZSK", "PublishCDS", "DeleteCDS", "Algorithm_bits", NULL };

static bool is_timing_line(const char *line, size_t n) {
    for (const char **t = k_timing; *t; t++) {
        size_t tl = strlen(*t);
        if (n > tl && strncasecmp(line, *t, tl) == 0 && line[tl] == ':') return true;
    }
    return false;
}

static void get_key_name(char *out, size_t cap, const char *zone, unsigned alg, unsigned tag) {
    char zf[NAME_FILE_MAX];
    if (!name_file_text(zone, zf, sizeof(zf))) die("%s is no zone name", zone);
    snprintf(out, cap, "K%s+%03u+%05u", zf, alg, tag);
}

static void report_key_warnings(const dns_dnssec_key_t *k) {
    if (k->warnings & DNSSEC_KEYW_RSA_SMALL) warnf("the RSA key has fewer than 2048 bits (RFC 8624 section 3.1 / RFC 9904 asks for more); it is accepted for migration");
    if (k->warnings & DNSSEC_KEYW_MLDSA_EXPANDED) warnf("the ML-DSA-44 key is in the 2560-octet expanded form: it signs, but it has no seed and cannot be written as Private-key-format v1.3");
    if (k->warnings & DNSSEC_KEYW_ALG_NOT_RECOMMENDED) warnf("algorithm %u is NOT RECOMMENDED for DNSSEC signing (IANA registry, RFC 9904); use 13, 15 or 8", k->algorithm);
}


/* ------------------------------------------------------------------------------------------------------------- */
/* times, TTLs, file names as BIND 9.20 dnssec-signzone takes them (bin/dnssec/dnssectool.c, lib/dns/dst_api.c)       */
/* ------------------------------------------------------------------------------------------------------------- */

static bool isnone(const char *s) { return strcasecmp(s, "none") == 0 || strcasecmp(s, "never") == 0 || strcasecmp(s, "unset") == 0; }

/* 10y 3mo 2w 4d 5h 6mi 7s: a number with a unit (BIND time_units()) */
static int64_t time_units(int64_t offset, const char *suffix, const char *orig) {
    switch (suffix[0]) {
    case 'Y': case 'y': return offset * (365 * 24 * 3600);
    case 'M': case 'm':
        switch (suffix[1]) {
        case 'O': case 'o': return offset * (30 * 24 * 3600);
        case 'I': case 'i': return offset * 60;
        case '\0': die("'%s' ambiguous: use 'mi' for minutes or 'mo' for months", orig);
        default: die("time value %s is invalid", orig);
        }
    case 'W': case 'w': return offset * (7 * 24 * 3600);
    case 'D': case 'd': return offset * (24 * 3600);
    case 'H': case 'h': return offset * 3600;
    case 'S': case 's': case '\0': return offset;
    default: die("time value %s is invalid", orig);
    }
}

/* YYYYMMDDHHMMSS to seconds (BIND dns_time64_fromtext(): the ranges of the fields; the epoch is a UTC date by the proleptic Gregorian calendar) */
static bool time14(const char *s, int64_t *out) {
    for (int i = 0; i < 14; i++) if (s[i] < '0' || s[i] > '9') return false;
    int y = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0'), mo = (s[4] - '0') * 10 + (s[5] - '0'), d = (s[6] - '0') * 10 + (s[7] - '0');
    int hh = (s[8] - '0') * 10 + (s[9] - '0'), mi = (s[10] - '0') * 10 + (s[11] - '0'), ss = (s[12] - '0') * 10 + (s[13] - '0');
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] + (mo == 2 && leap ? 1 : 0) || hh > 23 || mi > 59 || ss > 60) return false;
    long yy = y - (mo <= 2), era = (yy >= 0 ? yy : yy - 399) / 400, yoe = yy - era * 400, doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    *out = ((int64_t)(era * 146097 + doe - 719468)) * 86400 + hh * 3600 + mi * 60 + ss;
    return true;
}

/* BIND strtotime(): "now[+-offset]", "YYYYMMDD[+-offset]", "YYYYMMDDhhmmss[+-offset]", "1234567890[+-offset]" (ten digits: the epoch), "Day Mon DD HH:MM:SS YYYY[+-offset]" (dnssec-settime -p),
 * "[+-]offset" from base (the start for -e and -X, now for -s), "none" / "0" / "-" are 0.  *setp is false for "none". */
static uint32_t strtotime(const char *str, int64_t now, int64_t base, bool *setp) {
    const char *orig = str;
    if (isnone(str)) { if (setp) *setp = false; return 0; }
    if (setp) *setp = true;
    if ((str[0] == '0' || str[0] == '-') && str[1] == '\0') return 0;
    size_t n = strspn(str, "0123456789");
    if ((n == 8 || n == 14) && (str[n] == '\0' || str[n] == '-' || str[n] == '+')) {
        char ts[15];
        memcpy(ts, str, n);
        if (n == 8) memcpy(ts + 8, "000000", 6);
        ts[14] = '\0';
        int64_t val;
        if (!time14(ts, &val)) die("time value %s is invalid: out of range", orig);
        base = val;
        str += n;
    } else if (n == 10 && (str[n] == '\0' || str[n] == '-' || str[n] == '+')) {
        base = strtoll(str, NULL, 0);
        str += 10;
    } else if (strncmp(str, "now", 3) == 0) {
        base = now;
        str += 3;
    } else if (str[0] >= 'A' && str[0] <= 'Z') {
        struct tm tm;
        memset(&tm, 0, sizeof(tm));
        const char *e = strptime(str, "%a %b %d %H:%M:%S %Y", &tm);
        if (!e || e != str + 24) die("time value %s is invalid", orig);
        tm.tm_isdst = -1;
        base = mktime(&tm);
        str += 24;
    }
    if (str[0] == '\0') return (uint32_t)base;
    if (str[0] != '+' && str[0] != '-') die("time value %s is invalid", orig);
    char *endp;
    int64_t off = strtol(str + 1, &endp, 0);
    off = time_units(off, endp, orig);
    return (uint32_t)(str[0] == '+' ? base + off : base - off);
}

/* --now (karidns): a time as -s takes it, or a whole number of seconds (the epoch) */
static uint32_t parse_now(const char *str, bool *setp) {
    size_t n = strspn(str, "0123456789");
    if (n > 0 && str[n] == '\0' && n != 8 && n != 14) { *setp = true; return (uint32_t)strtoull(str, NULL, 10); }
    return strtotime(str, (int64_t)time(NULL), (int64_t)time(NULL), setp);
}

/* BIND strtottl(): a number with a unit */
static uint32_t strtottl(const char *str) {
    if (isnone(str)) return 0;
    char *endp;
    long ttl = strtol(str, &endp, 0);
    if (ttl == 0 && endp == str) die("TTL must be numeric");
    return (uint32_t)time_units(ttl, endp, str);
}

/* the path of "name" + suffix below dir the way BIND dst_key_fromnamedfile() / addsuffix() builds it: an absolute name is not put below the directory; ".key", ".private" and a final "." of
 * the name are dropped first */
static char *key_file_path(const char *dir, const char *name, const char *suffix) {
    size_t ol = strlen(name);
    if (ol > 1 && name[ol - 1] == '.') ol--;
    else if (ol > 8 && strcmp(name + ol - 8, ".private") == 0) ol -= 8;
    else if (ol > 4 && strcmp(name + ol - 4, ".key") == 0) ol -= 4;
    bool below = dir && name[0] != '/';
    size_t cap = (below ? strlen(dir) + 1 : 0) + ol + strlen(suffix) + 1;
    char *r = malloc(cap);
    if (!r) die("out of memory");
    snprintf(r, cap, "%s%s%.*s%s", below ? dir : "", below ? "/" : "", (int)ol, name, suffix);
    return r;
}

static mode_t umask_read(void) {
    mode_t m = umask(0);
    (void)umask(m);
    return m;
}

/* The text BIND 9.20 prints for an errno of a file operation: isc_errno_toresult() (lib/isc/errno2result.c) and isc_result_totext() (result.c).
 * An errno it does not map is ISC_R_UNEXPECTED, "unexpected error" (BIND also prints a line of its own about it: "errno2result.c:123:...") */
static const char *isc_errno_text(int e) {
    switch (e) {
    case ENOTDIR: case ELOOP: case EINVAL: case ENAMETOOLONG: case EBADF: return "invalid file";
    case EISDIR: return "not a file";
    case ENOENT: return "file not found";
    case EACCES: case EPERM: case EROFS: return "permission denied";
    case EEXIST: return "file already exists";
    case EIO: return "I/O error";
    case ENOMEM: return "out of memory";
    case ENFILE: case EMFILE: return "too many open files";
    case EDQUOT: return "disc quota";
    case ENOSPC: return "disc full";
    case EOVERFLOW: return "out of range";
    case EPIPE: case ECONNRESET: case ECONNABORTED: return "connection reset";
    case ENOTCONN: return "socket is not connected";
    case ETIMEDOUT: return "timed out";
    case ENOBUFS: return "not enough free resources";
    case EAFNOSUPPORT: return "address family not supported";
    case ENETDOWN: return "network down";
    case EHOSTDOWN: return "host down";
    case ENETUNREACH: return "network unreachable";
    case EHOSTUNREACH: return "host unreachable";
    case EADDRINUSE: return "address in use";
    case EADDRNOTAVAIL: return "address not available";
    case ECONNREFUSED: return "connection refused";
    default: return "unexpected error";
    }
}

/* The output's temporary file could not be made (it is made before the sandbox): BIND makes it after the zone and the keys are loaded and the
 * dsset- / keyset- files are written, so the error is reported where the first record would be written (sink_text_line()); 0 = none */
static int g_out_errno;

/* indent as BIND masterdump.c indent(): at least one blank, tabs to the column, spaces for the rest (tab width 8) */
static void indent_to(FILE *f, unsigned *col, unsigned to) {
    unsigned from = *col;
    if (to < from + 1) to = from + 1;
    int ntabs = (int)(to / 8) - (int)(from / 8);
    if (ntabs < 0) ntabs = 0;
    for (int i = 0; i < ntabs; i++) fputc('\t', f);
    if (ntabs > 0) from = (to / 8) * 8;
    for (unsigned i = from; i < to; i++) fputc(' ', f);
    *col = to;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* openssl and the process                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

static void process_init(void) {
    struct rlimit rl = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &rl);                 /* no core dump with keys in it */
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS | OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS | OPENSSL_INIT_LOAD_CONFIG, NULL);
    uint8_t b[8];
    (void)RAND_bytes(b, sizeof(b));                   /* the random generator is seeded here, before the sandbox */
}

/* one signature and one verification with every algorithm the run uses, so that the providers are loaded before the sandbox */
static void warm_up(const zs_key_t *keys, size_t n) {
    uint8_t msg[8] = "warm", sig[DNSSEC_SIG_MAX];
    size_t sl;
    for (size_t i = 0; i < n; i++) {
        if (!keys[i].pkey) continue;
        if (dns_dnssec_sign(keys[i].pkey, keys[i].alg, 0, msg, sizeof(msg), sig, sizeof(sig), &sl) == 0) (void)dns_dnssec_verify(keys[i].pub, keys[i].alg, msg, sizeof(msg), sig, sl);
    }
    ERR_clear_error();
}

/* "capsicum" when the process is in capability mode, else "none" */
static const char *enter_sandbox(const int *rw_fds, size_t nrw, const int *w_fds, size_t nw, int dir_fd, int key_dir_fd, int ds_dir_fd) {
#ifdef __FreeBSD__
    cap_rights_t r;
    for (size_t i = 0; i < nrw; i++) {
        cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_FSTAT, CAP_FTRUNCATE, CAP_FSYNC);
        if (cap_rights_limit(rw_fds[i], &r) < 0) die("cap_rights_limit: %s", strerror(errno));
    }
    if (dir_fd >= 0) {                                 /* the directory of the output: the temporary file is renamed or removed in it, nothing else */
        cap_rights_init(&r, CAP_LOOKUP, CAP_FSYNC, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
        if (cap_rights_limit(dir_fd, &r) < 0) die("cap_rights_limit: %s", strerror(errno));
    }
    if (key_dir_fd >= 0) {                             /* the key directory: key files are opened below it, nothing else */
        cap_rights_init(&r, CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_SEEK);
        if (cap_rights_limit(key_dir_fd, &r) < 0) die("cap_rights_limit: %s", strerror(errno));
    }
    if (ds_dir_fd >= 0) {                              /* the DS directory: dsset-* files are read below it, the temporary DS files are renamed or removed in it */
        cap_rights_init(&r, CAP_LOOKUP, CAP_READ, CAP_FSTAT, CAP_SEEK, CAP_FSYNC, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
        if (cap_rights_limit(ds_dir_fd, &r) < 0) die("cap_rights_limit: %s", strerror(errno));
    }
    (void)close(STDIN_FILENO);                         /* what was to be read from it has been read */
    for (size_t i = 0; i < nw; i++) {
        cap_rights_init(&r, CAP_WRITE, CAP_FSTAT, CAP_SEEK);
        if (cap_rights_limit(w_fds[i], &r) < 0 && errno != EBADF) die("cap_rights_limit: %s", strerror(errno));
    }
#if defined(KARIDNS_COVERAGE_LINKAGE) || defined(SANITIZER_BUILD)
    /* A coverage build does not enter capability mode: the counters of what runs after it could not be written out (every other build runs the same tests in it).  Nor does a sanitizer
     * build (-DSANITIZER_BUILD, make karidns-signzone-asan / -tsan, never the binary that is installed): after cap_enter() a report needs the symbolizer (fork + exec) and the
     * process maps (sysctl), which capability mode refuses, so it hangs or dies in a CHECK instead of printing the error.  What it checks runs in the same order; the sandbox is
     * the Capsicum test of the other builds. */
    return "none";
#else
    if (cap_enter() < 0 && errno != ENOSYS) die("cap_enter: %s", strerror(errno));
    return cap_sandboxed() ? "capsicum" : "none";
#endif
#else
    (void)rw_fds; (void)nrw; (void)w_fds; (void)nw; (void)dir_fd; (void)key_dir_fd; (void)ds_dir_fd;
    return "none";
#endif
}

/* ------------------------------------------------------------------------------------------------------------- */
/* keygen                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static bool avoided(const char *avoid, unsigned alg, unsigned tag) {
    if (!avoid) return false;
    char *cp = strdup(avoid), *save = NULL;
    bool hit = false;
    if (!cp) die("out of memory");
    for (char *t = strtok_r(cp, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        unsigned a, g;
        if (sscanf(t, "%u+%u", &a, &g) == 2 && a == alg && g == tag) hit = true;
    }
    free(cp);
    return hit;
}

static int write_file_new(const char *path, const char *data, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, mode);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            unlink(path);
            errno = e;
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) < 0) { unlink(path); return -1; }
    return 0;
}

/* The contents of a file that is there, replaced whole or not at all: a new file beside it, flushed, renamed over it (a full disk or a crash leaves the old one).  Mode, owner and
 * group stay; what a symbolic link names is replaced, not the link.  A file of another user that this one may write becomes this user's (only root can give a file away; BIND 9.20
 * does the same), and when the group cannot stay either, only its owner may read it.  -1 with errno */
static int replace_file(const char *path, const char *data, size_t len) {
    static const char tname[] = ".kzkey-XXXXXX";                           /* (a name of its own: that of the file and a suffix can be too long) */
    char *real = realpath(path, NULL), *tmp = real ? malloc(strlen(real) + sizeof(tname)) : NULL;
    mode_t mode;
    struct stat old, sb;
    int fd = -1, e;
    if (!tmp || stat(real, &old) != 0) goto fail;
    if (old.st_uid != geteuid() && access(real, W_OK) != 0) goto fail;     /* (rename() does not ask for it: another user's file is taken over only when it may be written; one's own may be 0400) */
    strcpy(tmp, real);
    strcpy(strrchr(tmp, '/') + 1, tname);
    if ((fd = mkstemp(tmp)) < 0) goto fail;                                /* (mode 0600) */
    if (fstat(fd, &sb) != 0) goto fail_tmp;
    mode = old.st_mode & 07777;
    if ((sb.st_uid != old.st_uid || sb.st_gid != old.st_gid) && fchown(fd, old.st_uid, old.st_gid) != 0) {
        if (errno != EPERM) goto fail_tmp;
        if (sb.st_gid != old.st_gid && fchown(fd, (uid_t)-1, old.st_gid) != 0) mode &= S_IRUSR | S_IWUSR;
        warnf("%s: the file was another user's, it is now that of the user who runs %s", path, g_prog);
    }
    if (fchmod(fd, mode) != 0) goto fail_tmp;
    for (size_t off = 0; off < len;) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) goto fail_tmp;
        off += (size_t)w;
    }
    if (fsync(fd) != 0) goto fail_tmp;
    e = close(fd);
    fd = -1;
    if (e != 0 || rename(tmp, real) != 0) goto fail_tmp;
    *strrchr(real, '/') = '\0';
    fd = open(*real ? real : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);      /* (the rename itself on the disk; not every file system can) */
    if (fd >= 0) { (void)fsync(fd); (void)close(fd); }
    free(tmp);
    free(real);
    return 0;
fail_tmp:
    e = errno;
    (void)unlink(tmp);
    if (fd >= 0) (void)close(fd);
    errno = e;
fail:
    e = errno;
    free(tmp);
    free(real);
    errno = e;
    return -1;
}

static bool repo_name_ok(const char *name, const char *zone, size_t zl);

/* The key files as BIND 9.20 dnssec-keygen writes them (lib/dns/dst_api.c dst_key_tofile()): K<zone>+aaa+ttttt.private (0600: the key text, in format 1.3 with the numbers Predecessor / Successor and
 * the timing lines Created, Publish, Activate, Revoke, Inactive, Delete, SyncPublish, SyncDelete, or format 1.2 without them, -C) and .key (0644: the comments that say what the key is and the times,
 * then the DNSKEY RR with its base64 in words of 56 characters, and the TTL when -L gave one) */
typedef struct {
    bool has[8];
    uint32_t t[8];
} ktimes_t;
enum { KT_CREATED, KT_PUBLISH, KT_ACTIVATE, KT_REVOKE, KT_INACTIVE, KT_DELETE, KT_SYNCPUBLISH, KT_SYNCDELETE };
static const char *const kt_names[8] = { "Created", "Publish", "Activate", "Revoke", "Inactive", "Delete", "SyncPublish", "SyncDelete" };

/* the text of a .private file that has no timing lines yet, in the form of BIND: format 1.3 unless the key says 1.2 is what it is (oldstyle) */
static void key_private_text(char *out, size_t cap, const char *base, size_t bl, bool oldstyle, const ktimes_t *tm, int pred, int succ) {
    size_t o = 0;
    const char *v12 = "Private-key-format: v1.2\n";
    if (!oldstyle && bl >= strlen(v12) && memcmp(base, v12, strlen(v12)) == 0) {
        o += (size_t)snprintf(out + o, cap - o, "Private-key-format: v1.3\n");
        base += strlen(v12);
        bl -= strlen(v12);
    }
    if (o + bl + 1 > cap) die("the key text is too long");
    memcpy(out + o, base, bl);
    o += bl;
    if (o && out[o - 1] != '\n') out[o++] = '\n';
    if (!oldstyle) {
        if (pred >= 0) o += (size_t)snprintf(out + o, cap - o, "Predecessor: %d\n", pred);
        if (succ >= 0) o += (size_t)snprintf(out + o, cap - o, "Successor: %d\n", succ);
        for (int i = 0; i < 8; i++)
            if (tm->has[i]) {
                char tb[16];
                zd_time_text(tm->t[i], tb);
                o += (size_t)snprintf(out + o, cap - o, "%s: %s\n", kt_names[i], tb);
            }
    }
    out[o] = '\0';
}

/* a file of a new key that is not to stay: the key could not be finished */
static void remove_key_file(const char *dir, const char *stem, const char *suffix) {
    char path[2048];
    snprintf(path, sizeof(path), "%s/%s%s", dir, stem, suffix);
    (void)unlink(path);
}

/* K<zone>+aaa+ttttt.key and .private in dir, both or none; the stem is returned in stem */
static void write_bind_files(const char *dir, const char *zone, const dns_dnssec_key_t *k, unsigned flags, const char *text, size_t tlen, char *stem, size_t stemcap, bool have_ttl, uint32_t ttl,
                             const ktimes_t *tm, bool oldstyle, int pred, int succ) {
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k->pkey, k->algorithm, (uint16_t)flags, rd, sizeof(rd));
    if (rl == 0) die("the public key cannot be made");
    unsigned tag = dns_dnssec_key_tag(rd, rl);
    get_key_name(stem, stemcap, zone, k->algorithm, tag);
    char ztext[ZD_NAME_TEXT_MAX];
    zone = name_bind_text(zone, ztext);
    char path[2048], pub[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
    zd_b64_encode(rd + 4, rl - 4, pub);
    char keytext[16384];
    size_t o = (size_t)snprintf(keytext, sizeof(keytext), "; This is a %s%s-signing key, keyid %u, for %s\n", (flags & 0x80) ? "revoked " : "", (flags & 1) ? "key" : "zone", tag, zone);
    if (!oldstyle)
        for (int i = 0; i < 8; i++)
            if (tm->has[i]) {
                char tb[16], ct[64] = "";
                time_t tt = (time_t)tm->t[i];
                struct tm tmv;
                zd_time_text(tm->t[i], tb);
                if (localtime_r(&tt, &tmv)) strftime(ct, sizeof(ct), "%a %b %e %H:%M:%S %Y", &tmv);
                o += (size_t)snprintf(keytext + o, sizeof(keytext) - o, "; %s: %s (%s)\n", kt_names[i], tb, ct);
            }
    if (have_ttl) o += (size_t)snprintf(keytext + o, sizeof(keytext) - o, "%s %u IN DNSKEY %u 3 %u ", zone, ttl, flags, k->algorithm);
    else o += (size_t)snprintf(keytext + o, sizeof(keytext) - o, "%s IN DNSKEY %u 3 %u ", zone, flags, k->algorithm);
    size_t pl = strlen(pub);
    for (size_t i = 0; i < pl; i += 56) {
        size_t n = pl - i < 56 ? pl - i : 56;
        if (i) keytext[o++] = ' ';
        if (o + n + 8 > sizeof(keytext)) die("the key is too long");
        memcpy(keytext + o, pub + i, n);
        o += n;
    }
    keytext[o++] = '\n';
    char *ptext = malloc(tlen + 1024);
    if (!ptext) die("out of memory");
    key_private_text(ptext, tlen + 1024, text, tlen, oldstyle, tm, pred, succ);
    snprintf(path, sizeof(path), "%s/%s.private", dir, stem);
    if (write_file_new(path, ptext, strlen(ptext), 0600) < 0) die("%s: %s", path, strerror(errno));
    OPENSSL_cleanse(ptext, tlen + 1024);
    free(ptext);
    snprintf(path, sizeof(path), "%s/%s.key", dir, stem);
    if (write_file_new(path, keytext, o, 0644) < 0) {
        int e = errno;
        remove_key_file(dir, stem, ".private");
        die("%s: %s", path, strerror(e));
    }
}

/* dnssec-keygen key_collision(): the key exists, or its tag could collide with the tag of an existing key of the zone that is revoked (RFC 5011 changes the tag), or the tag is outside -M */
static bool key_collision(const char *dir, const char *zone, unsigned alg, unsigned id, unsigned rid, unsigned tag_min, unsigned tag_max) {
    if (tag_min != tag_max && (id < tag_min || id > tag_max || rid < tag_min || rid > tag_max)) {
        fprintf(stderr, "Key ID %u outside of [%u..%u]\n", id < tag_min || id > tag_max ? id : rid, tag_min, tag_max);
        return true;
    }
    DIR *d = dir ? opendir(dir) : NULL;                                 /* (no directory: the key is not written, only the range counts) */
    if (!d) return false;
    bool conflict = false;
    char zf[NAME_FILE_MAX];
    if (!name_file_text(zone, zf, sizeof(zf))) die("%s is no zone name", zone);
    size_t zl = strlen(zf);
    const struct dirent *de;
    while (!conflict && (de = readdir(d)) != NULL) {
        if (!repo_name_ok(de->d_name, zf, zl)) continue;
        unsigned a = (unsigned)strtoul(de->d_name + zl + 2, NULL, 10), oldid = (unsigned)strtoul(de->d_name + zl + 6, NULL, 10);
        if (a != alg) continue;
        char kp[1024], pp[1024];
        snprintf(pp, sizeof(pp), "%s/%s", dir, de->d_name);
        snprintf(kp, sizeof(kp), "%s/%.*s.key", dir, (int)(strlen(de->d_name) - 8), de->d_name);
        size_t pl = 0, kl = 0;
        char *pt = read_path_all(pp, SZ_KEYS_MAX, &pl), *kt = read_path_all(kp, SZ_KEYS_MAX, &kl);
        dns_dnssec_keymeta_t m;
        keyfile_t kf;
        if (pt && kt && (dns_dnssec_keymeta_parse(pt, pl, &m), !(m.major == 1 && m.minor <= 2)) && !key_file_read(kt, kl, &kf)) {
            kf.rd[1] ^= 0x80;
            unsigned roldid = dns_dnssec_key_tag(kf.rd, kf.rl);
            if (oldid == rid || roldid == id || id == oldid) conflict = true;
        }
        if (pt) { OPENSSL_cleanse(pt, pl); free(pt); }
        free(kt);
    }
    closedir(d);
    return conflict;
}

/* BIND isoptarg(): "-P sync DATE", "-D sync DATE": the option argument that names what the date is for, the date is the next argument */
static const char *kg_dated(const char *optarg_, const char *what, int argc, char **argv, bool *is_what) {
    *is_what = strcasecmp(optarg_, what) == 0;
    if (!*is_what) return optarg_;
    if (optind >= argc) usage_error("-%s needs a date", what);
    return argv[optind++];
}

static const dns_dnssec_key_opts_t bind_file = { .flags = DNSSEC_KEY_BIND_FILE };       /* a key file of BIND, not the text of a database */

static int cmd_keygen(int argc, char **argv) {
    enum { O_STDOUT = 1000, O_AVOID, O_KSK, O_ZSK, O_DIR, O_JSON, O_BITS, O_NOW };
    static const struct option lo[] = { { "avoid", 1, 0, O_AVOID }, { "ksk", 0, 0, O_KSK }, { "zsk", 0, 0, O_ZSK }, { "dir", 1, 0, O_DIR }, { "json", 0, 0, O_JSON }, { "bits", 1, 0, O_BITS },
                                        { "stdout", 0, 0, O_STDOUT }, { "now", 1, 0, O_NOW }, { "help", 0, 0, 'h' }, { 0, 0, 0, 0 } };
    const char *algname = NULL, *avoid = NULL, *dir = NULL, *pred_name = NULL;
    long bits = -1;
    bool wantksk = false, wantzsk = false, wantrev = false, wantadt = false, oldstyle = false, genonly = false, json = false, to_stdout = false, quiet = false, setttl = false, use_nsec3 = false;
    bool set[8] = { false }, unset[8] = { false };
    uint32_t tval[8] = { 0 };
    bool setsyncadd = false, setsyncdel = false;
    uint32_t syncadd = 0, syncdel = 0, ttl = 0;
    long prepub = -1;
    unsigned tag_min = 0, tag_max = 0;
    int64_t now = (int64_t)time(NULL);
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "+3A:a:b:Cc:D:d:E:Ff:GhI:i:K:k:L:l:M:m:n:P:p:qR:r:S:s:T:t:v:V", lo, NULL)) != -1) {
        bool sync;
        const char *arg;
        switch (c) {
        case '3': use_nsec3 = true; break;
        case 'a': algname = optarg; break;
        case 'b': { char *e; bits = strtol(optarg, &e, 10); if (*e || bits < 0) die("-b requires a non-negative number"); break; }
        case O_BITS: bits = (long)opt_uint("--bits", optarg, 65536); break;
        case 'C': oldstyle = true; break;
        case 'c': if (strcasecmp(optarg, "IN") != 0) die("class %s is not supported: only class IN has keys here", optarg); break;
        case 'd': { char *e; long v = strtol(optarg, &e, 10); if (*e || v < 0) die("-d requires a non-negative number"); break; }
        case 'E': die("-E: OpenSSL engines (HSM) are not supported: the keys are files (docs/karidns-signzone.md)");
        case 'F': die("-F: FIPS mode is not supported by karidns-signzone (use an OpenSSL that runs in FIPS mode)");
        case 'f':
            if (toupper((unsigned char)optarg[0]) == 'K') wantksk = true;
            else if (toupper((unsigned char)optarg[0]) == 'Z') wantzsk = true;
            else if (toupper((unsigned char)optarg[0]) == 'R') wantrev = true;
            else if (strcasecmp(optarg, "ADT") == 0) wantadt = true;      /* (karidns: with the other flags, -f KSK -f ADT) */
            else die("unknown flag '%s'", optarg);
            break;
        case O_KSK: wantksk = true; break;
        case O_ZSK: wantzsk = true; break;
        case 'K':
        case O_DIR: {
            dir = optarg;
            struct stat sb;
            if (stat(dir, &sb) != 0 || !S_ISDIR(sb.st_mode)) die("cannot open directory %s: %s", dir, stat(dir, &sb) != 0 ? strerror(errno) : "not a directory");
            break;
        }
        case 'k': die("-k: dnssec-policy is not supported (docs/karidns-signzone.md): keys are made by the caller's own timing, with -P -A -R -I -D");
        case 'l': die("-l: the dnssec-policy configuration file is not supported (docs/karidns-signzone.md)");
        case 'L': ttl = strtottl(optarg); setttl = true; break;
        case 'M': {
            char *e;
            unsigned long ul = strtoul(optarg, &e, 10);
            tag_min = (unsigned)ul;
            if (*e != ':' || ul > 0xffff) die("-M range invalid");
            ul = strtoul(e + 1, &e, 10);
            tag_max = (unsigned)ul;
            if (*e != '\0' || ul > 0xffff || tag_max <= tag_min) die("-M range invalid");
            if (tag_min + 255 > tag_max) die("-M range too small");   /* as the next BIND 9.20: 256 key tags or more, a key and its tag when revoked */
            break;
        }
        case 'm': break;
        case 'n': if (strcasecmp(optarg, "zone") != 0) die("-n %s: only zone keys (DNSKEY) are made; KEY records for SIG(0) are not supported", optarg); break;
        case 'p': { char *e; long v = strtol(optarg, &e, 10); if (*e || v < 0 || v > 255) die("-p must be followed by a number [0..255]"); if (v != 3) die("invalid DNSKEY protocol: %ld", v); break; }
        case 'q': quiet = true; break;
        case 'r': die("The -r option has been deprecated.\nSystem random data is always used.\n");
        case 's': die("-s: the signatory field of a KEY record is not supported (SIG(0) keys are not made)");
        case 'T': if (strcasecmp(optarg, "DNSKEY") != 0) die(strcasecmp(optarg, "KEY") == 0 ? "-T KEY: KEY records for SIG(0) are not supported" : "unknown type '%s'", optarg); break;
        case 't': die("-t: the KEY type is not supported (SIG(0) keys are not made)");
        case 'v': { char *e; (void)strtol(optarg, &e, 0); if (*e) die("-v must be followed by a number"); break; }
        case 'V': printf("%s %s\n", g_prog, KARIDNS_VERSION); return 0;
        case 'G': genonly = true; break;
        case 'P':
            arg = kg_dated(optarg, "sync", argc, argv, &sync);
            if (sync) {
                if (setsyncadd) die("-P sync specified more than once");
                syncadd = strtotime(arg, now, now, &setsyncadd);
                break;
            }
            if (strcasecmp(optarg, "dnskey") == 0) arg = kg_dated(optarg, "dnskey", argc, argv, &sync);
            if (set[KT_PUBLISH] || unset[KT_PUBLISH]) die("-P specified more than once");
            tval[KT_PUBLISH] = strtotime(arg, now, now, &set[KT_PUBLISH]);
            unset[KT_PUBLISH] = !set[KT_PUBLISH];
            break;
        case 'A':
            if (set[KT_ACTIVATE] || unset[KT_ACTIVATE]) die("-A specified more than once");
            tval[KT_ACTIVATE] = strtotime(optarg, now, now, &set[KT_ACTIVATE]);
            unset[KT_ACTIVATE] = !set[KT_ACTIVATE];
            break;
        case 'R':
            if (set[KT_REVOKE] || unset[KT_REVOKE]) die("-R specified more than once");
            tval[KT_REVOKE] = strtotime(optarg, now, now, &set[KT_REVOKE]);
            unset[KT_REVOKE] = !set[KT_REVOKE];
            break;
        case 'I':
            if (set[KT_INACTIVE] || unset[KT_INACTIVE]) die("-I specified more than once");
            tval[KT_INACTIVE] = strtotime(optarg, now, now, &set[KT_INACTIVE]);
            unset[KT_INACTIVE] = !set[KT_INACTIVE];
            break;
        case 'D':
            arg = kg_dated(optarg, "sync", argc, argv, &sync);
            if (sync) {
                if (setsyncdel) die("-D sync specified more than once");
                syncdel = strtotime(arg, now, now, &setsyncdel);
                break;
            }
            if (strcasecmp(optarg, "dnskey") == 0) arg = kg_dated(optarg, "dnskey", argc, argv, &sync);
            if (set[KT_DELETE] || unset[KT_DELETE]) die("-D specified more than once");
            tval[KT_DELETE] = strtotime(arg, now, now, &set[KT_DELETE]);
            unset[KT_DELETE] = !set[KT_DELETE];
            break;
        case 'S': pred_name = optarg; break;
        case 'i': prepub = (long)strtottl(optarg); break;
        case O_AVOID: avoid = optarg; break;
        case O_JSON: json = true; break;
        case O_STDOUT: to_stdout = true; break;
        case O_NOW: { bool s2; now = (int64_t)parse_now(optarg, &s2); break; }
        case 'h': usage(stdout); return 0;
        case '?':
        default:
            if (optopt) fprintf(stderr, "%s: invalid argument -%c\n", g_prog, optopt);
            usage(stderr);
            exit(1);
        }
    }
    if (argc == 1) { usage(stderr); exit(1); }
    if (!pred_name) {
        if (argc - optind < 1) die("the key name was not specified");
        if (argc - optind > 1) die("extraneous arguments");
    }
    bool files = !to_stdout && !(json && !dir);          /* --stdout and --json alone: the key text on standard output (the form the signer reads), no files */
    if (!dir) dir = ".";
    ktimes_t tm;
    memset(&tm, 0, sizeof(tm));
    int pred = -1, succ = -1;
    int alg = 0;
    char *zone = NULL;
    unsigned flags = 256;
    dns_dnssec_key_t prevk;
    char *avoid_text = NULL;
    char prevpath_priv[2048] = "";
    char *prevtext = NULL;
    size_t prevlen = 0;
    dns_dnssec_keymeta_t pm;
    memset(&pm, 0, sizeof(pm));
    memset(&prevk, 0, sizeof(prevk));
    if (!pred_name) {
        if (!algname) die("no algorithm specified");
        alg = parse_alg(algname);
        if (alg < 0) die("unknown algorithm %s", algname);
        if (prepub == -1) prepub = 0;
        zone = zone_abs(argv[optind]);
        if (!oldstyle && prepub > 0) {
            if (set[KT_PUBLISH] && set[KT_ACTIVATE] && (int64_t)tval[KT_ACTIVATE] - prepub < (int64_t)tval[KT_PUBLISH])
                die("Activation and publication dates are closer together than the\n\tprepublication interval.");
            if (!set[KT_PUBLISH] && !set[KT_ACTIVATE]) {
                set[KT_PUBLISH] = set[KT_ACTIVATE] = true;
                tval[KT_PUBLISH] = (uint32_t)now;
                tval[KT_ACTIVATE] = (uint32_t)(now + prepub);
            } else if (set[KT_PUBLISH] && !set[KT_ACTIVATE]) {
                set[KT_ACTIVATE] = true;
                tval[KT_ACTIVATE] = tval[KT_PUBLISH] + (uint32_t)prepub;
            } else if (set[KT_ACTIVATE] && !set[KT_PUBLISH]) {
                set[KT_PUBLISH] = true;
                tval[KT_PUBLISH] = tval[KT_ACTIVATE] - (uint32_t)prepub;
            }
            if ((int64_t)tval[KT_ACTIVATE] - prepub < now) die("Time until activation is shorter than the\n\tprepublication interval.");
        }
    } else {                                              /* -S: a successor of an existing key */
        if (prepub == -1) prepub = 30 * 86400;
        if (algname) die("-S and -a cannot be used together");
        if (bits >= 0) die("-S and -b cannot be used together");
        if (set[KT_PUBLISH] || unset[KT_PUBLISH]) die("-S and -P cannot be used together");
        if (set[KT_ACTIVATE] || unset[KT_ACTIVATE]) die("-S and -A cannot be used together");
        if (use_nsec3) die("-S and -3 cannot be used together");
        if (oldstyle) die("-S and -C cannot be used together");
        if (genonly) die("-S and -G cannot be used together");
        char *kp = key_file_path(dir, pred_name, ".key"), *pp = key_file_path(dir, pred_name, ".private");
        size_t kl = 0;
        char *kt = read_path_all(kp, SZ_KEYS_MAX, &kl);
        if (!kt) die("Invalid keyfile %s: %s", pred_name, errno == ENOENT ? "file not found" : strerror(errno));
        keyfile_t kf;
        const char *why = key_file_read(kt, kl, &kf);
        if (why) die("Invalid keyfile %s: %s", pred_name, why);
        dns_dnssec_keymeta_parse(kt, kl, &pm);
        free(kt);
        prevtext = read_path_all(pp, SZ_KEYS_MAX, &prevlen);
        if (!prevtext) die("%s is not a private key", pred_name);
        char err0[SZ_ERR];
        if (dns_dnssec_key_parse(prevtext, prevlen, &bind_file, &prevk, err0, sizeof(err0)) != 0) die("Invalid keyfile %s: %s", pred_name, err0);
        dns_dnssec_keymeta_t pm2;
        dns_dnssec_keymeta_parse(prevtext, prevlen, &pm2);
        dns_dnssec_keymeta_merge(&pm2, &pm);
        pm = pm2;
        snprintf(prevpath_priv, sizeof(prevpath_priv), "%s", pp);
        zone = zone_abs(kf.owner);
        alg = prevk.algorithm;
        flags = (unsigned)((kf.rd[0] << 8) | kf.rd[1]);
        free(kp);
        free(pp);
        if (!(pm.major == 1 && pm.minor >= 3)) die("Key %s has incompatible format version %d.%d\n\tIt is not possible to generate a successor key.", pred_name, pm.major, pm.minor);
        if (!pm.has_activate) die("Key %s has no activation date.\n\tYou must use dnssec-settime -A to set one before generating a successor.", pred_name);
        if (!pm.has_inactive) die("Key %s has no inactivation date.\n\tYou must use dnssec-settime -I to set one before generating a successor.", pred_name);
        tval[KT_ACTIVATE] = pm.inactive;
        tval[KT_PUBLISH] = pm.inactive - (uint32_t)prepub;
        if ((int64_t)tval[KT_PUBLISH] < now)
            die("Key %s becomes inactive\n\tsooner than the prepublication period for the new key ends.\n\tEither change the inactivation date with dnssec-settime -I,\n\tor use the -i option to set a shorter prepublication interval.", pred_name);
        if (!pm.has_delete) warnf("Key %s has no removal date;\n\t it will remain in the zone indefinitely after rollover.\n\t You can use dnssec-settime -D to change this.", pred_name);
        set[KT_PUBLISH] = set[KT_ACTIVATE] = true;
    }
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find((unsigned)alg);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE) die("algorithm %d cannot be used for new keys (8, 10, 13, 14, 15, 16 and 18 can)", alg);
    if (a->sign == DNSSEC_SIGN_WARN) warnf("algorithm %d (%s) is NOT RECOMMENDED for DNSSEC signing (IANA registry, RFC 9904)", alg, a->mnemonic);
    if (!pred_name) {
        flags = 256;
        if (wantksk) flags |= 1;
        if (wantrev) flags |= 0x80;
    }
    if (wantadt) {                                         /* (a successor has the flags of its predecessor: -S -f ADT adds this one) */
        flags |= ZD_KEYFLAG_ADT;
    }
    if (avoid && avoid[0] == '@') {                        /* --avoid @FILE: the list is in a file (a zone has many keys of one algorithm and the command line is short) */
        size_t al = 0;
        avoid_text = read_path_all(avoid + 1, SZ_KEYS_MAX, &al);
        if (!avoid_text) die("%s: %s", avoid + 1, strerror(errno));
        avoid = avoid_text;
    }
    (void)wantzsk;
    (void)quiet;
    (void)setsyncadd;
    process_init();
    /* the times (dnssec-keygen keygen(): none with -C) */
    if (!oldstyle) {
        tm.has[KT_CREATED] = true;
        tm.t[KT_CREATED] = (uint32_t)now;
        if (genonly && (set[KT_PUBLISH] || set[KT_ACTIVATE])) die("cannot use -G together with -P or -A options");
        if (set[KT_PUBLISH]) { tm.has[KT_PUBLISH] = true; tm.t[KT_PUBLISH] = tval[KT_PUBLISH]; }
        else if (set[KT_ACTIVATE] && !unset[KT_PUBLISH]) { tm.has[KT_PUBLISH] = true; tm.t[KT_PUBLISH] = tval[KT_ACTIVATE] - (uint32_t)prepub; }
        else if (!genonly && !unset[KT_PUBLISH]) { tm.has[KT_PUBLISH] = true; tm.t[KT_PUBLISH] = (uint32_t)now; }
        if (set[KT_ACTIVATE]) { tm.has[KT_ACTIVATE] = true; tm.t[KT_ACTIVATE] = tval[KT_ACTIVATE]; }
        else if (!genonly && !unset[KT_ACTIVATE]) { tm.has[KT_ACTIVATE] = true; tm.t[KT_ACTIVATE] = (uint32_t)now; }
        if (set[KT_REVOKE]) {
            if (!wantksk) warnf("Key is not flagged as a KSK, but -R was used. Revoking a ZSK is legal, but undefined.");
            tm.has[KT_REVOKE] = true;
            tm.t[KT_REVOKE] = tval[KT_REVOKE];
        }
        if (set[KT_INACTIVE]) { tm.has[KT_INACTIVE] = true; tm.t[KT_INACTIVE] = tval[KT_INACTIVE]; }
        if (set[KT_DELETE]) {
            if (set[KT_INACTIVE] && tval[KT_DELETE] < tval[KT_INACTIVE]) warnf("Key is scheduled to be deleted before it is scheduled to be made inactive.");
            tm.has[KT_DELETE] = true;
            tm.t[KT_DELETE] = tval[KT_DELETE];
        }
        if (setsyncadd) { tm.has[KT_SYNCPUBLISH] = true; tm.t[KT_SYNCPUBLISH] = syncadd; }
        if (setsyncdel) { tm.has[KT_SYNCDELETE] = true; tm.t[KT_SYNCDELETE] = syncdel; }
    } else {
        for (int i = 0; i < 8; i++)
            if (set[i] || unset[i]) die("cannot use -C together with -P, -A, -R, -I, -D, or -G options");
        if (genonly || setsyncadd || setsyncdel) die("cannot use -C together with -P, -A, -R, -I, -D, or -G options");
    }
    char err[SZ_ERR];
    dns_dnssec_key_t k;
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = 0;
    unsigned tag = 0;
    for (int tries = 0;; tries++) {
        if (tries >= (tag_min != tag_max ? 1000000 : 64)) die("no key with a key tag that does not collide with another key, is not on the --avoid list and is inside -M after %d tries", tag_min != tag_max ? 1000000 : 64);
        int kbits = pred_name ? ((alg == 8 || alg == 10) ? EVP_PKEY_bits(prevk.pkey) : 0) : bits < 0 ? 0 : (int)bits;
        if (dns_dnssec_key_generate((uint8_t)alg, (unsigned)kbits, &k, err, sizeof(err)) != 0) die("%s", err);
        rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, (uint16_t)flags, rd, sizeof(rd));
        if (rl == 0) die("the public key cannot be made");
        tag = dns_dnssec_key_tag(rd, rl);
        uint8_t rv[DNSSEC_DNSKEY_RDATA_MAX];
        memcpy(rv, rd, rl);
        rv[1] ^= 0x80;
        unsigned rid = dns_dnssec_key_tag(rv, rl);
        if (!avoided(avoid, k.algorithm, tag) && !(key_collision(files ? dir : NULL, zone, k.algorithm, tag, rid, tag_min, tag_max))) break;
        dns_dnssec_key_free(&k);
    }
    char *text = malloc(DNSSEC_KEY_TEXT_MAX);
    size_t tl = 0;
    if (!text) die("out of memory");
    if (dns_dnssec_key_write(&k, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err)) != 0) die("%s", err);
    char pub[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
    zd_b64_encode(rd, rl, pub);
    if (files) {
        char stem[256];
        if (pred_name) {                                  /* the key before names this one, and this one names the key before */
            uint8_t prd[DNSSEC_DNSKEY_RDATA_MAX];
            size_t prl = dns_dnssec_dnskey_rdata(prevk.pkey, prevk.algorithm, (uint16_t)flags, prd, sizeof(prd));
            pred = (int)dns_dnssec_key_tag(prd, prl);
            succ = -1;
            char *np = malloc(prevlen + 64);
            if (!np) die("out of memory");
            const char *created = strstr(prevtext, "\nCreated:");
            size_t head = created ? (size_t)(created - prevtext) + 1 : prevlen;
            char *pl = strstr(prevtext, "\nSuccessor:");
            if (pl && (!created || pl < created)) die("Key %s has a successor already", pred_name);
            size_t o = (size_t)snprintf(np, prevlen + 64, "%.*sSuccessor: %u\n%s", (int)head, prevtext, tag, prevtext + head);
            OPENSSL_cleanse(prevtext, prevlen);
            free(prevtext);
            prevtext = np;
            prevlen = o;
        }
        write_bind_files(dir, zone, &k, flags, text, tl, stem, sizeof(stem), setttl, ttl, &tm, oldstyle, pred, succ);
        if (pred_name && replace_file(prevpath_priv, prevtext, prevlen) != 0) {        /* no successor that the key before does not name: "sign -S" would publish it */
            int e = errno;
            remove_key_file(dir, stem, ".key");
            remove_key_file(dir, stem, ".private");
            die("failed to update predecessor %s: %s", pred_name, strerror(e));
        }
        if (json) {
            printf("{\"stem\":");
            dns_json_fput(stdout, stem);
            printf(",\"algorithm\":%u,\"tag\":%u,\"flags\":%u}\n", k.algorithm, tag, flags);
        } else {
            printf("%s\n", stem);
        }
    } else if (json) {
        printf("{\"algorithm\":%u,\"tag\":%u,\"flags\":%u,\"dnskey\":\"%s\",\"content\":", k.algorithm, tag, flags, pub);
        dns_json_fput(stdout, text);
        printf("}\n");
    } else {
        fwrite(text, 1, tl, stdout);
        fprintf(stderr, "key tag %u, algorithm %u, flags %u\n", tag, k.algorithm, flags);
    }
    if (prevtext) { OPENSSL_cleanse(prevtext, prevlen); free(prevtext); }
    if (pred_name) dns_dnssec_key_free(&prevk);
    free(avoid_text);
    OPENSSL_cleanse(text, DNSSEC_KEY_TEXT_MAX);
    free(text);
    dns_dnssec_key_free(&k);
    free(zone);
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* key import / export                                                                                             */
/* ------------------------------------------------------------------------------------------------------------- */

static int cmd_key_import(int argc, char **argv) {
    bool json = false;
    int c;
    static const struct option lo[] = { {"json", 0, 0, 'j'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    optind = 1;
    while ((c = getopt_long(argc, argv, "h", lo, NULL)) != -1) {
        if (c == 'j') json = true;
        else if (c == 'h') { usage(stdout); return 0; }
        else usage_error("bad option");
    }
    if (argc - optind < 1 || argc - optind > 2) usage_error("key import needs the private key file and, optionally, the .key file");
    process_init();
    size_t tl = 0;
    char *text = read_path_all(argv[optind], SZ_KEYS_MAX, &tl);
    if (!text) die("%s: %s", argv[optind], strerror(errno));
    char err[SZ_ERR];
    dns_dnssec_key_t k;
    if (dns_dnssec_key_parse(text, tl, &bind_file, &k, err, sizeof(err)) != 0) die("%s: %s", argv[optind], err);
    report_key_warnings(&k);
    /* flags and the check against the .key file */
    unsigned flags = 257;
    bool have_key_file = argc - optind == 2;
    keyfile_t kf;
    if (have_key_file) {
        size_t kl = 0;
        char *kt = read_path_all(argv[optind + 1], SZ_KEYS_MAX, &kl);
        if (!kt) die("%s: %s", argv[optind + 1], strerror(errno));
        const char *why = key_file_read(kt, kl, &kf);
        if (why) die("%s: no DNSKEY record: %s", argv[optind + 1], why);
        free(kt);
        flags = (unsigned)((kf.rd[0] << 8) | kf.rd[1]);
        if (kf.rd[3] != k.algorithm) die("the .key file has algorithm %u, the private key %u", kf.rd[3], k.algorithm);
    } else {
        warnf("no .key file: flags are taken as 257 (key-signing / CSK); pass the .key file to carry the real flags");
    }
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, (uint16_t)flags, rd, sizeof(rd));
    if (rl == 0) die("the public key cannot be made");
    if (have_key_file && (rl != kf.rl || memcmp(rd, kf.rd, rl) != 0)) die("the private key does not belong to the public key of the .key file");
    unsigned tag = dns_dnssec_key_tag(rd, rl);
    /* the file name says zone, algorithm and tag */
    const char *base = strrchr(argv[optind], '/');
    base = base ? base + 1 : argv[optind];
    char zone[DNS_NAME_TEXT_SIZE] = "";
    unsigned na, nt;
    if (base[0] == 'K') {
        const char *plus = strstr(base, ".+");
        if (plus && sscanf(plus + 2, "%u+%u", &na, &nt) == 2) {
            size_t zl = (size_t)(plus - base - 1) + 1;
            if (zl + 1 < sizeof(zone)) { memcpy(zone, base + 1, zl); zone[zl] = '\0'; }
            if (strchr(zone, '%')) {                          /* (name_file_text()) */
                char esc[2 * sizeof(zone)], *o = esc;
                for (const char *p = zone; *p; p++) {
                    unsigned v;
                    if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2]) && sscanf(p + 1, "%2x", &v) == 1) { o += sprintf(o, "\\%03u", v); p += 2; }
                    else *o++ = *p;
                }
                *o = '\0';
                (void)dns_name_normalize(esc, zone, sizeof(zone));
            }
            if (na != k.algorithm || nt != tag) die("the file name says algorithm %u key tag %u, the key is algorithm %u key tag %u", na, nt, k.algorithm, tag);
        }
    }
    /* the content: the key text without the timing lines */
    char *out = malloc(tl + 64);
    size_t ol = 0;
    if (!out) die("out of memory");
    char *dropped = malloc(tl + 1);
    size_t dl = 0;
    if (!dropped) die("out of memory");
    for (const char *p = text; p < text + tl;) {
        const char *eol = memchr(p, '\n', (size_t)(text + tl - p));
        size_t ll = eol ? (size_t)(eol - p) : (size_t)(text + tl - p);
        if (is_timing_line(p, ll)) { memcpy(dropped + dl, p, ll); dl += ll; dropped[dl++] = '\n'; }
        else { memcpy(out + ol, p, ll); ol += ll; out[ol++] = '\n'; }
        p += ll + (eol ? 1 : 0);
    }
    out[ol] = '\0';
    dropped[dl] = '\0';
    if (dl) fprintf(stderr, "%s: the timing lines are not kept (set active / published in the zone's key table):\n%s", g_prog, dropped);
    if (json) {
        printf("{\"algorithm\":%u,\"tag\":%u,\"flags\":%u,\"zone\":", k.algorithm, tag, flags);
        dns_json_fput(stdout, zone);
        printf(",\"content\":");
        dns_json_fput(stdout, out);
        printf("}\n");
    } else {
        fwrite(out, 1, ol, stdout);
    }
    OPENSSL_cleanse(text, tl);
    OPENSSL_cleanse(out, ol);
    free(text); free(out); free(dropped);
    dns_dnssec_key_free(&k);
    return 0;
}

static int cmd_key_export(int argc, char **argv) {
    static const struct option lo[] = { {"flags", 1, 0, 'f'}, {"dir", 1, 0, 'd'}, {"json", 0, 0, 'j'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    int c;
    unsigned flags = 0;
    const char *dir = ".";
    bool json = false;
    optind = 1;
    while ((c = getopt_long(argc, argv, "h", lo, NULL)) != -1) {
        switch (c) {
        case 'f': flags = (unsigned)opt_uint("--flags", optarg, 65535); break;
        case 'd': dir = optarg; break;
        case 'j': json = true; break;
        case 'h': usage(stdout); return 0;
        default: usage_error("bad option");
        }
    }
    if ((flags & ~(unsigned)ZD_KEYFLAG_ADT) != 256 && (flags & ~(unsigned)ZD_KEYFLAG_ADT) != 257) usage_error("key export needs --flags 256 or 257 (258 or 259 with the ADT flag)");
    if (argc - optind != 2) usage_error("key export needs the zone and the key text file");
    process_init();
    char *zone = zone_abs(argv[optind]);
    size_t tl = 0;
    char *text = read_path_all(argv[optind + 1], SZ_KEYS_MAX, &tl);
    if (!text) die("%s: %s", argv[optind + 1], strerror(errno));
    char err[SZ_ERR];
    dns_dnssec_key_t k;
    if (dns_dnssec_key_parse(text, tl, NULL, &k, err, sizeof(err)) != 0) die("%s", err);
    report_key_warnings(&k);
    char out[DNSSEC_KEY_TEXT_MAX];
    size_t ol = 0;
    if (dns_dnssec_key_write(&k, out, sizeof(out), &ol, err, sizeof(err)) != 0) die("%s", err);
    char stem[256];
    static const ktimes_t no_times;
    write_bind_files(dir, zone, &k, flags, out, ol, stem, sizeof(stem), false, 0, &no_times, true, -1, -1);
    if (json) {
        printf("{\"stem\":");
        dns_json_fput(stdout, stem);
        printf("}\n");
    } else {
        printf("%s\n", stem);
    }
    OPENSSL_cleanse(text, tl);
    OPENSSL_cleanse(out, sizeof(out));
    free(text);
    free(zone);
    dns_dnssec_key_free(&k);
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* dsfromkey                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

static int ds_digest_from_text(const char *t);

/* dnssec-dsfromkey (BIND 9.20): the DS (or CDS) RRs of a key file (the key file named, a ZSK too), of the DNSKEY RRs of a zone file (-f: the SEP keys, -A: all), or of keyset-<name> (-s).  Never for a
 * revoked key.  SHA-1 is refused (RFC 8624 section 3.3, RFC 9904). */
static void ds_emit(const char *zone, const uint8_t *owner, size_t ol, const uint8_t *rd, size_t rl, unsigned digests, bool showall, bool cds, bool emitttl, uint32_t ttl, bool wide, int *printed) {
    unsigned kfl = (unsigned)((rd[0] << 8) | rd[1]);
    if (kfl & ZD_KEYFLAG_REVOKE) return;
    if (!(kfl & ZD_KEYFLAG_SEP) && !showall) return;
    unsigned tag = dns_dnssec_key_tag(rd, rl);
    char ztext[ZD_NAME_TEXT_MAX];
    zone = name_bind_text(zone, ztext);
    for (int dt = 1; dt <= 4; dt++) {
        if (!(digests & (1u << dt))) continue;
        uint8_t dg[DNSSEC_DS_DIGEST_MAX];
        size_t dl = 0;
        if (dns_dnssec_ds_digest(owner, ol, rd, rl, dt, dg, sizeof(dg), &dl) != 0) die("can't build record");
        printf("%s ", zone);
        if (emitttl) printf("%u ", ttl);
        printf("IN %s %u %u %d ", cds ? "CDS" : "DS", tag, rd[3], dt);
        if (wide) {
            for (size_t i = 0; i < dl; i++) {
                if (i && i % 28 == 0) putchar(' ');
                printf("%02X", dg[i]);
            }
        } else {
            print_hex_upper(stdout, dg, dl);
        }
        putchar('\n');
        (*printed)++;
    }
}

static int ds_digest_arg(const char *s) {
    int v = ds_digest_from_text(s);
    if (v == 1) die("DS digest type 1 (SHA-1) is refused: MUST NOT be used for a new DS (RFC 8624 section 3.3, RFC 9904)");
    if (v != 2 && v != 4) die("unknown algorithm %s", s);
    return v;
}

static bool load_dnskeys(const char *text, size_t len, const char *zone, const char *what, zone_canon_rr_t **out, size_t *nout, char *err, size_t errlen);

static int cmd_dsfromkey(int argc, char **argv) {
    unsigned digests = 0;
    bool cds = false, emitttl = false, showall = false, usekeyset = false, wide = false;
    uint32_t ttl = 0;
    const char *file = NULL, *dir = NULL;
    int c;
    if (argc == 1) { usage(stderr); exit(1); }
    optind = 1;
    while ((c = getopt(argc, argv, "+12Aa:Cc:d:Ff:K:l:sT:v:whV")) != -1) {
        switch (c) {
        case '1': die("DS digest type 1 (SHA-1) is refused: MUST NOT be used for a new DS (RFC 8624 section 3.3, RFC 9904)");
        case '2': digests |= 1u << 2; break;
        case 'A': showall = true; break;
        case 'a': digests |= 1u << ds_digest_arg(optarg); break;
        case 'C': cds = true; break;
        case 'c': if (strcasecmp(optarg, "IN") != 0) die("class %s is not supported", optarg); break;
        case 'd': fprintf(stderr, "%s: the -d option is deprecated; use -K\n", g_prog);
            /* fall through */
        case 'K': dir = optarg; if (!*dir) die("directory must be non-empty string"); break;
        case 'f': file = optarg; break;
        case 'l': die("-l option (DLV lookaside) is obsolete");
        case 's': usekeyset = true; break;
        case 'T': emitttl = true; ttl = strtottl(optarg); break;
        case 'v': { char *e; (void)strtol(optarg, &e, 0); if (*e) die("-v must be followed by a number"); break; }
        case 'w': wide = true; break;
        case 'h': usage(stdout); return 0;
        case 'V': printf("%s %s\n", g_prog, KARIDNS_VERSION); return 0;
        case 'F':
        case '?':
        default:
            if (optopt) fprintf(stderr, "%s: invalid argument -%c\n", g_prog, optopt);
            usage(stderr);
            exit(1);
        }
    }
    if (usekeyset && file) die("cannot use both -s and -f");
    if (!file) showall = true;                                       /* when not using -f, -A is implicit */
    if (!digests) digests = 1u << 2;
    const char *arg1 = optind < argc ? argv[optind] : NULL;
    if (!arg1 && !file) die("the key file name was not specified");
    if (arg1 && optind + 1 < argc) die("extraneous arguments");
    int printed = 0;
    if (usekeyset || file) {
        const char *namestr = arg1 ? arg1 : file;
        char *zone = zone_abs(namestr);
        uint8_t owner[256];
        long ol = write_uncompressed_name(owner, 0, sizeof(owner), zone);
        if (ol < 0) die("could not initialize name %s", namestr);
        char path[2048];
        const char *src = file;
        if (usekeyset) {
            char zf[NAME_FILE_MAX], fn[NAME_FILE_MAX + 8];
            if (!name_file_text(zone, zf, sizeof(zf))) die("could not initialize name %s", namestr);
            snprintf(fn, sizeof(fn), "keyset-%s", zf);
            if (dir) snprintf(path, sizeof(path), "%s%s%s", dir, dir[strlen(dir) - 1] == '/' ? "" : "/", fn);
            else snprintf(path, sizeof(path), "%s", fn);
            src = path;
        }
        size_t tl = 0;
        char *text = read_path_all(src, SZ_FILE_MAX, &tl);
        if (!text) die("can't load %s: %s", src, errno == ENOENT ? "file not found" : strerror(errno));
        zone_canon_rr_t *keys;
        size_t nkeys;
        char err[SZ_ERR];
        if (!load_dnskeys(text, tl, zone, src, &keys, &nkeys, err, sizeof(err))) die("can't load %s: %s", src, err);
        if (nkeys == 0) die("no DNSKEY RR for %s in %s", zone, strcmp(src, "-") == 0 ? "input" : src);
        for (size_t i = 0; i < nkeys; i++) {
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&keys[i], &rl);
            ds_emit(zone, owner, (size_t)ol, rd, rl, digests, showall, cds, emitttl, ttl, wide, &printed);
        }
        zone_canon_free(keys, nkeys);
        free(text);
        free(zone);
    } else {
        char *kp = key_file_path(NULL, arg1, ".key");
        size_t kl = 0;
        char *kt = read_path_all(kp, SZ_KEYS_MAX, &kl);
        if (!kt) die("can't load %s: %s", arg1, errno == ENOENT ? "file not found" : strerror(errno));
        keyfile_t kf;
        const char *why = key_file_read(kt, kl, &kf);
        if (why) die("can't load %s: %s", arg1, why);
        char *zone = zone_abs(kf.owner);
        uint8_t owner[256];
        long ol = write_uncompressed_name(owner, 0, sizeof(owner), zone);
        if (ol < 0) die("can't print name");
        ds_emit(zone, owner, (size_t)ol, kf.rd, kf.rl, digests, true, cds, emitttl, ttl, wide, &printed);
        free(kt);
        free(kp);
        free(zone);
    }
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the zone in, the zone out                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    FILE *out;
    bool werr;
    bool quiet;
    zmf_t w;                   /* the zone text in the layout of BIND */
    bool dnssec_only;          /* -D: only the RRSIG, NSEC, NSEC3, NSEC3PARAM RRs (and the DNSKEY RRs of smart signing) */
    bool smart;
    bool zonemd;               /* --zonemd: the ZONEMD RR is made by the signer, so -D writes it like the NSEC RRs: the RRSIG over it and the type in the NSEC bitmaps are written, and without the RR the zone and the output together do not verify */
    zmf_t wv;                  /* -D: the whole zone, in memory: what the verification reads (BIND verifies its database, not the file) */
    bool have_wv;
} sink_ctx_t;

/* one record: -D keeps what BIND dumpnode() keeps */
static int sink_put(sink_ctx_t *s, const char *owner, uint32_t ttl, const char *type, const char *rdata) {
    if (s->have_wv && zmf_rr(&s->wv, owner, ttl, type, rdata) != 0) return -1;
    if (s->dnssec_only && strcmp(type, "RRSIG") != 0 && strcmp(type, "NSEC") != 0 && strcmp(type, "NSEC3") != 0 && strcmp(type, "NSEC3PARAM") != 0 &&
        !(s->smart && strcmp(type, "DNSKEY") == 0) && !(s->zonemd && strcmp(type, "ZONEMD") == 0))
        return 0;
    return zmf_rr(&s->w, owner, ttl, type, rdata);
}

/* "TTL IN TYPE RDATA" (after the owner) */
static int sink_text_line(sink_ctx_t *s, const char *owner, const char *line, size_t ll) {
    if (g_out_errno) die("failed to open temporary output file: %s", isc_errno_text(g_out_errno));
    static char *buf;                                        /* (a record has no bound but that of its RDATA: a long TXT, a CDNSKEY of an ML-DSA key) */
    static size_t cap;
    if (ll >= cap) {
        size_t nc = ll + 4096;
        char *nb = realloc(buf, nc);
        if (!nb) die("out of memory");
        buf = nb;
        cap = nc;
    }
    memcpy(buf, line, ll);
    buf[ll] = '\0';
    char *p = buf, *e;
    uint32_t ttl = (uint32_t)strtoul(p, &e, 10);
    if (*e != ' ') { warnf("%s: the record cannot be laid out: %.200s", owner, line); return -1; }
    p = e + 1;
    if (strncmp(p, "IN ", 3) == 0) p += 3;                    /* (the lines of the zone text have no class, those of the engine have) */
    char *type = p;
    char *sp = strchr(p, ' ');
    const char *rdata = "";
    if (sp) { *sp = '\0'; rdata = sp + 1; }
    return sink_put(s, owner, ttl, type, rdata);
}

static int sink_rrset(void *ud, const char *owner, const dns_record_t *const *recs, size_t n) {
    sink_ctx_t *s = ud;
    char err[SZ_ERR];
    char *lines = dns_zone_text_rrset_lines(recs, n, err, sizeof(err));
    if (!lines) {
        fprintf(stderr, "%s: %s: %s\n", g_prog, owner, err);
        s->werr = true;
        return -1;
    }
    for (const char *p = lines; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        if (sink_text_line(s, owner, p, ll) != 0) { free(lines); s->werr = true; return -1; }
        p += ll + (eol ? 1 : 0);
    }
    free(lines);
    return 0;
}

static int sink_line(void *ud, const char *str, size_t len) {
    sink_ctx_t *s = ud;
    for (const char *p = str; p < str + len;) {                 /* "OWNER TTL IN TYPE RDATA\n" for each record */
        const char *eol = memchr(p, '\n', (size_t)(str + len - p));
        size_t ll = eol ? (size_t)(eol - p) : (size_t)(str + len - p);
        const char *sp = memchr(p, ' ', ll);
        char owner[ZD_NAME_TEXT_MAX];
        if (!sp || (size_t)(sp - p) >= sizeof(owner)) { s->werr = true; return -1; }
        memcpy(owner, p, (size_t)(sp - p));
        owner[sp - p] = '\0';
        if (sink_text_line(s, owner, sp + 1, ll - (size_t)(sp + 1 - p)) != 0) { s->werr = true; return -1; }
        p += ll + (eol ? 1 : 0);
    }
    return 0;
}

static void sink_warn(void *ud, const char *msg) {
    sink_ctx_t *s = ud;
    if (!s->quiet) warnf("%s", msg);
}

/* the zone text into an arena (the apex is the zone; the data outside the zone is dropped) */
static void load_zone_text(char *text, size_t len, const char *zone, zone_arena_t *arena, const char *what) {
    char apex[512], err[SZ_ERR];
    if (!zrows_load_zone_text(text, len, NULL, zone, arena, apex, sizeof(apex), NULL, err, sizeof(err))) die("%s: %s", what, err);
}

/* $INCLUDE (BIND dnssec-signzone: any path, absolute or with "..", relative to the working directory): the files are read before the sandbox, where the
 * zone is read once with a callback that reads them from the disk and keeps them; in the sandbox the same parse is given the kept files */
static struct { char *path; char *text; dev_t dev; ino_t ino; } *g_inc;
static size_t g_ninc;
static bool g_inc_record;

static char *include_cb(parse_context_t *ctx, const char *path, dev_t *dev, ino_t *ino) {
    (void)ctx;
    if (g_inc_record) {
        char *t = zone_read_include_file(path, ZONE_INCLUDE_MAX_BYTES, dev, ino);
        if (!t) return NULL;
        for (size_t i = 0; i < g_ninc; i++) if (strcmp(g_inc[i].path, path) == 0) return t;
        void *n = realloc(g_inc, (g_ninc + 1) * sizeof(*g_inc));
        char *p = strdup(path), *c = strdup(t);
        if (!n || !p || !c) { free(p); free(c); free(t); errno = ENOMEM; return NULL; }
        g_inc = n;
        g_inc[g_ninc].path = p;
        g_inc[g_ninc].text = c;
        g_inc[g_ninc].dev = *dev;
        g_inc[g_ninc].ino = *ino;
        g_ninc++;
        return t;
    }
    for (size_t i = 0; i < g_ninc; i++)
        if (strcmp(g_inc[i].path, path) == 0) {
            char *t = strdup(g_inc[i].text);
            if (t) { *dev = g_inc[i].dev; *ino = g_inc[i].ino; }
            return t;
        }
    errno = ENOENT;
    return NULL;
}

/* before the sandbox: the zone is read once so that the files it includes are known and read (a zone without an $INCLUDE line is not) */
static void preload_includes(const char *text, size_t len, const char *zone) {
    bool any = false;
    for (size_t i = 0; i + 8 <= len && !any; i++)
        if ((i == 0 || text[i - 1] == '\n') && strncasecmp(text + i, "$INCLUDE", 8) == 0) any = true;
    if (!any) return;
    zone_arena_t a;
    char apex[512], err[SZ_ERR];
    g_inc_record = true;
    if (zrows_load_zone_text_inc(text, len, "standard input", include_cb, zone, &a, apex, sizeof(apex), err, sizeof(err))) zone_arena_destroy(&a);
    g_inc_record = false;
}

/* the zone file in the sandbox: $INCLUDE gets the files kept before */
static void load_zone_input(char *text, size_t len, const char *zone, zone_arena_t *arena, const char *what) {
    char apex[512], err[SZ_ERR];
    /* BIND: "fatal: failed loading zone from '<file>': <reason>"; the reason says the file and the line ("-": standard input) */
    const char *shown = strcmp(what, "-") == 0 ? "standard input" : what;
    if (!zrows_load_zone_text_inc(text, len, shown, include_cb, zone, arena, apex, sizeof(apex), err, sizeof(err))) die("failed loading zone from '%s': %s", what, err);
}

/* The DNSKEY RRset of the zone in a zone file (BIND dnssec-dsfromkey loadset(): the file is read as a zone, the RRset in the order of its RDATA, a record that is there twice once).
 * No sandbox here: the files of $INCLUDE are read as they are met.  False: err says why; else free *out with zone_canon_free() */
static bool load_dnskeys(const char *text, size_t len, const char *zone, const char *what, zone_canon_rr_t **out, size_t *nout, char *err, size_t errlen) {
    zone_arena_t arena;
    char apex[DNS_NAME_TEXT_SIZE], origin[DNS_NAME_TEXT_SIZE];
    size_t n = 0, m = 0;
    if (dns_name_normalize(zone, origin, sizeof(origin)) == (size_t)-1) { snprintf(err, errlen, "could not initialize name %s", zone); return false; }     /* (the parser gives the owners in this form) */
    g_inc_record = true;
    bool ok = zrows_load_zone_text_inc(text, len, strcmp(what, "-") == 0 ? "standard input" : what, include_cb, origin, &arena, apex, sizeof(apex), err, errlen);
    g_inc_record = false;
    if (!ok) return false;
    zone_canon_rr_t *v = malloc((arena.count + 1) * sizeof(*v));
    if (!v) die("out of memory");
    for (size_t i = 0; i < arena.count; i++) {
        const dns_record_t *r = &arena.records[i];
        if (r->type_code != 48 || !name_is(r->name, zone)) continue;
        if (!zone_canon_rr(r, &v[n])) die("out of memory");             /* (the parser refused a record that has no wire form) */
        n++;
    }
    qsort(v, n, sizeof(*v), zone_canon_cmp);
    for (size_t i = 0; i < n; i++) {
        if (m > 0 && zone_canon_cmp(&v[m - 1], &v[i]) == 0) free(v[i].wire);
        else v[m++] = v[i];
    }
    for (size_t i = 0; i < m; i++) v[i].rec = NULL;                      /* (the records go with the arena; the wire forms are the array's own) */
    zone_arena_destroy(&arena);
    *out = v;
    *nout = m;
    return true;
}

static void report_cb(void *ud, const char *msg) {
    (void)ud;
    fprintf(stderr, "%s: %s\n", g_prog, msg);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* sign                                                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    char **files;           /* private key files; flags from the .key file next to each */
    bool *ksk;              /* -k: treated as a key-signing key whatever the flags say */
    size_t nfiles, cap;
} keyfiles_t;

static void kf_add(keyfiles_t *k, const char *path, bool ksk) {
    if (k->nfiles == k->cap) {
        k->cap = k->cap ? k->cap * 2 : 4;
        k->files = realloc(k->files, k->cap * sizeof(*k->files));
        k->ksk = realloc(k->ksk, k->cap * sizeof(*k->ksk));
        if (!k->files || !k->ksk) die("out of memory");
    }
    k->ksk[k->nfiles] = ksk;
    k->files[k->nfiles++] = strdup(path);
}

static void kf_free(keyfiles_t *k) {
    for (size_t i = 0; i < k->nfiles; i++) free(k->files[i]);
    free(k->files);
    free(k->ksk);
    memset(k, 0, sizeof(*k));
}


static uint32_t g_now;                      /* the clock, for the timing metadata of key files */
static int g_kdfd = -1;                     /* the key directory (-K) */
static const char *g_zone;                  /* the zone name, as -o gives it with the final dot */
static char g_keyzone[NAME_FILE_MAX];       /* the zone name in the names of its files (name_file_text()) */
static dns_dnssec_key_t g_dirpk[ZS_MAX_KEYS];   /* the keys keyload_dir() found */
static size_t g_ndirpk;
static zs_key_t g_keys[ZS_MAX_KEYS];
static dns_dnssec_key_t g_pk[ZS_MAX_KEYS];
static size_t g_nkeys;

/* What `sign` cleans up when it ends, also when die() ends it: the temporary output file (while it has not been renamed) and the keys (wiped) */
static struct {
    int dfd;
    char tmp[64];
    bool pending;
} g_out = { -1, "", false };

static void sign_cleanup(void);

/* the base name of the output path; *dir is the directory (malloc'ed; "." for a name without one) */
static const char *split_out_path(const char *path, char **dir) {
    const char *slash = strrchr(path, '/');
    if (!slash) { *dir = strdup("."); }
    else if (slash == path) { *dir = strdup("/"); }
    else { *dir = strndup(path, (size_t)(slash - path)); }
    if (!*dir) die("out of memory");
    return slash ? slash + 1 : path;
}

/* The key directory (-K): the private key of a DNSKEY of the zone is K<zone>+aaa+ttttt.private there (BIND dnssec-signzone without keys on the command line).  The directory was opened
 * before the sandbox; here the file is opened below it. */
static const char *g_keyload_error;      /* BIND's words, when the .private file of a DNSKEY of the zone is damaged or holds another key: BIND stops there */

/* A .private file of dnssec-importkey: an "External:" line instead of a key, which is kept elsewhere.  BIND takes such a key as one with no private key here.  (A file it refuses for
 * another line is no such file.) */
static bool key_file_external(const char *text, size_t len) {
    char why[SZ_ERR];
    for (size_t i = 0; i < len; i++) {
        if ((i == 0 || text[i - 1] == '\n') && len - i >= 9 && memcmp(text + i, "External:", 9) == 0) return dns_dnssec_keyfile_check(text, len, why, sizeof(why));
    }
    return false;
}

static bool try_key_file(unsigned alg, unsigned tag, const uint8_t *rd, size_t rl, unsigned flags, dns_dnssec_key_t *k, dns_dnssec_keymeta_t *meta, int *open_errno) {
    char name[600];
    snprintf(name, sizeof(name), "K%s+%03u+%05u.key", g_keyzone, alg, tag);      /* BIND reads it first: without it the private file is not looked at */
    int fd = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    *open_errno = fd < 0 ? errno : 0;
    if (fd < 0) return false;
    close(fd);
    snprintf(name, sizeof(name), "K%s+%03u+%05u.private", g_keyzone, alg, tag);
    fd = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    *open_errno = fd < 0 ? errno : 0;
    if (fd < 0) return false;
    size_t tl = 0;
    char *text = read_fd_all(fd, SZ_KEYS_MAX, &tl);
    close(fd);
    if (!text) return false;
    if (key_file_external(text, tl)) {                       /* (no warning either: BIND has none) */
        OPENSSL_cleanse(text, tl);
        free(text);
        return false;
    }
    char err[SZ_ERR];
    bool ok = dns_dnssec_key_parse(text, tl, &bind_file, k, err, sizeof(err)) == 0;
    dns_dnssec_keymeta_parse(text, tl, meta);
    /* (a key of an algorithm this program does not sign with - RSA/SHA-1 - is not used and not an error: BIND signs with it) */
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    bool used = a && a->sign != DNSSEC_SIGN_REFUSE;
    static char refused[SZ_ERR];
    if (!ok && used) {
        const char *why = "private key is invalid";
        if (tl == 0) why = "end of file";
        else if (!dns_dnssec_keyfile_check(text, tl, refused, sizeof(refused))) {
            const char *colon = strrchr(refused, ':');    /* "line N (\"Name:\"): why" */
            why = colon ? colon + 2 : refused;
        }
        g_keyload_error = why;
    }
    OPENSSL_cleanse(text, tl);
    free(text);
    if (!ok) { warnf("%s: %s", name, err); return false; }
    uint8_t mine[DNSSEC_DNSKEY_RDATA_MAX];
    size_t ml = dns_dnssec_dnskey_rdata(k->pkey, k->algorithm, (uint16_t)flags, mine, sizeof(mine));
    if (k->algorithm != alg || ml != rl || memcmp(mine + 4, rd + 4, rl - 4) != 0) {         /* (the flags may differ: the key is the key by its public part) */
        warnf("%s: it is not the key of the DNSKEY of the zone", name);
        /* two keys may have one tag: the file is then the other one's, and BIND goes on without it; a key that has another tag means the file is damaged.  The other one may be a KSK
         * where this DNSKEY is a ZSK, or revoked: the flags are part of the tag. */
        bool same_tag = false;
        for (unsigned v = 0; v < 4 && k->algorithm == alg && ml >= 4 && !same_tag; v++) {
            unsigned f = (flags & ~(unsigned)(ZD_KEYFLAG_SEP | ZD_KEYFLAG_REVOKE)) | (v & 1 ? ZD_KEYFLAG_SEP : 0) | (v & 2 ? ZD_KEYFLAG_REVOKE : 0);
            mine[0] = (uint8_t)(f >> 8);
            mine[1] = (uint8_t)f;
            same_tag = dns_dnssec_key_tag(mine, ml) == tag;
        }
        if (used && !same_tag) g_keyload_error = "private key is invalid";
        dns_dnssec_key_free(k);
        return false;
    }
    return true;
}

/* BIND reads K<zone>+aaa+ttttt.key of every DNSKEY of the zone before its private key: one that is there and is not the file of that key stops the run (no file, or one that cannot be
 * opened, does not) */
static void check_key_file(unsigned alg, unsigned tag) {
    char name[600];
    snprintf(name, sizeof(name), "K%s+%03u+%05u.key", g_keyzone, alg, tag);
    int fd = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    const char *why = NULL;
    char *kt = NULL;
    size_t kl = 0;
    if (fstat(fd, &st) == 0 && !S_ISREG(st.st_mode)) why = "not a file";
    else kt = read_fd_all(fd, SZ_KEYS_MAX, &kl);
    close(fd);
    if (kt) {
        keyfile_t kf;
        why = key_file_read(kt, kl, &kf);
        if (!why && (kf.rd[3] != alg || dns_dnssec_dnskey_bind_error(kf.rd, kf.rl))) why = "public key is invalid";
        else if (!why && (dns_dnssec_key_tag(kf.rd, kf.rl) != tag || !name_is(kf.owner, g_zone))) why = "private key is invalid";
        free(kt);
    }
    if (why) { warnf("%s: %s", name, why); g_keyload_error = why; }
}

static bool keyload_dir(void *ud, uint8_t alg, uint16_t tag, const uint8_t *rd, size_t rl, zs_key_t *out) {
    (void)ud;
    if (g_kdfd < 0 || g_ndirpk >= ZS_MAX_KEYS) return false;
    if (rl < 5 || rl > DNSSEC_DNSKEY_RDATA_MAX) return false;        /* (the RDATA is the zone's: no key of an algorithm has more) */
    if (dns_dnssec_alg_bind_reads(alg) || dns_dnssec_alg_can_sign(alg)) check_key_file(alg, tag);
    if (g_keyload_error) return false;
    unsigned flags = (unsigned)rd[0] << 8 | rd[1];
    dns_dnssec_key_t *k = &g_dirpk[g_ndirpk];
    dns_dnssec_keymeta_t meta;
    int oe = 0;
    bool found = try_key_file(alg, tag, rd, rl, flags, k, &meta, &oe);
    if (!found && oe == ENOENT && (flags & ZD_KEYFLAG_REVOKE)) {
        /* BIND: a revoked key whose file is not there may have been revoked by named: the file of the key as it was before (dns_dnssec_keylistfromrdataset) */
        uint8_t un[DNSSEC_DNSKEY_RDATA_MAX];
        memcpy(un, rd, rl);
        un[0] = (uint8_t)((flags & ~(unsigned)ZD_KEYFLAG_REVOKE) >> 8);
        un[1] = (uint8_t)(flags & ~(unsigned)ZD_KEYFLAG_REVOKE);
        found = try_key_file(alg, dns_dnssec_key_tag(un, rl), rd, rl, flags, k, &meta, &oe);
    }
    /* BIND 9.20 dns_dnssec_keylistfromrdataset() says so of a key of an algorithm it implements (it goes on: the key is a public key of its key list), with the name of the key in the zone.
     * ML-DSA-44 is said too: signatures of such a key may be dropped, and nothing else would name it */
    if (!found && (oe == ENOENT || oe == EACCES) && (dns_dnssec_alg_bind_reads(alg) || dns_dnssec_alg_can_sign(alg)))
        warnf("dns_dnssec_keylistfromrdataset: error reading K%s+%03u+%05u.private: %s", g_keyzone, (unsigned)alg, (unsigned)tag, oe == ENOENT ? "file not found" : "permission denied");
    if (!found) return false;
    report_key_warnings(k);
    char err[SZ_ERR];
    if (!zs_key_init(out, k->pkey, k->algorithm, (uint16_t)flags, NULL, 0, true, true, err, sizeof(err))) { warnf("%s", err); dns_dnssec_key_free(k); return false; }
    out->meta = meta;
    out->inactive = !dns_dnssec_keymeta_active(&meta, g_now);
    g_ndirpk++;
    return true;
}

/* The key file of a key that a signature of the input names (BIND keythatsigned()): K<zone>+aaa+ttttt.key says what the key is, the .private file next to it that it is not only a public key */
static bool keyfind_dir(void *ud, uint8_t alg, uint16_t tag, uint8_t *rdata, size_t *rdlen, bool *has_private, bool *elsewhere, bool *active) {
    (void)ud;
    if (g_kdfd < 0) return false;
    char name[600];
    snprintf(name, sizeof(name), "K%s+%03u+%05u.key", g_keyzone, alg, tag);
    int fd = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t kl = 0;
    char *kt = read_fd_all(fd, SZ_KEYS_MAX, &kl);
    close(fd);
    if (!kt) return false;
    keyfile_t kf;
    bool ok = key_file_read(kt, kl, &kf) == NULL && name_is(kf.owner, g_zone) && kf.rd[3] == alg && dns_dnssec_key_tag(kf.rd, kf.rl) == tag;
    dns_dnssec_keymeta_t meta;
    dns_dnssec_keymeta_parse(kt, kl, &meta);
    free(kt);
    if (!ok || kf.rl > *rdlen) return false;
    memcpy(rdata, kf.rd, kf.rl);
    *rdlen = kf.rl;
    snprintf(name, sizeof(name), "K%s+%03u+%05u.private", g_keyzone, alg, tag);
    int pf = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    *has_private = pf >= 0;
    *elsewhere = false;
    if (pf >= 0) {                                      /* the metadata of the private file win (a .key file has them as comments too) */
        size_t pl = 0;
        char *pt = read_fd_all(pf, SZ_KEYS_MAX, &pl);
        close(pf);
        if (pt) { *elsewhere = key_file_external(pt, pl); dns_dnssec_keymeta_parse(pt, pl, &meta); OPENSSL_cleanse(pt, pl); free(pt); }
    }
    *active = dns_dnssec_keymeta_active(&meta, g_now);
    return true;
}

/* ---- the key repository of smart signing (-S): BIND 9.20 findmatchingkeys() ---- */

static zs_key_t *g_repo;                    /* the key files of the key directory that are the zone's (format 1.3) */
static dns_dnssec_key_t *g_repopk;
static size_t g_nrepo;

static int cmp_names(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* K<zone>+NNN+NNNNN.private: the zone as the file name text of the zone name (the name is compared without regard to case) */
static bool repo_name_ok(const char *name, const char *zone, size_t zl) {
    size_t n = strlen(name);
    if (name[0] != 'K' || n < zl + 1 + 1 || name[zl + 1] != '+' || strncasecmp(name + 1, zone, zl) != 0) return false;
    size_t i = zl + 2;
    for (size_t d = 0; d < 3; d++, i++) if (!isdigit((unsigned char)name[i])) return false;
    if (name[i++] != '+') return false;
    for (size_t d = 0; d < 5; d++, i++) if (!isdigit((unsigned char)name[i])) return false;
    return strcmp(name + i, ".private") == 0;
}

/* The key files of the zone in the key directory, read before the sandbox (BIND: any order of the directory; here the order of the names).  A key file that cannot be read is a warning and the
 * key is not used (BIND logs it). */
static void load_repo(void) {
    if (g_kdfd < 0) return;
    int dfd = dup(g_kdfd);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!d) { if (dfd >= 0) close(dfd); return; }
    char **names = NULL;
    size_t nn = 0, cap = 0, zl = strlen(g_keyzone);
    const struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!repo_name_ok(de->d_name, g_keyzone, zl)) continue;
        if (nn == cap) {
            cap = cap ? cap * 2 : 16;
            names = realloc(names, cap * sizeof(*names));
            if (!names) die("out of memory");
        }
        names[nn] = strdup(de->d_name);
        if (!names[nn++]) die("out of memory");
    }
    closedir(d);
    if (nn > 1) qsort(names, nn, sizeof(*names), cmp_names);
    size_t rcap = 0;
    for (size_t i = 0; i < nn; i++) {
        const char *name = names[i];
        char kname[400];
        snprintf(kname, sizeof(kname), "%.*s.key", (int)(strlen(name) - 8), name);
        int pf = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC), kfd = openat(g_kdfd, kname, O_RDONLY | O_CLOEXEC);
        size_t pl = 0, kl = 0;
        char *pt = pf >= 0 ? read_fd_all(pf, SZ_KEYS_MAX, &pl) : NULL, *kt = kfd >= 0 ? read_fd_all(kfd, SZ_KEYS_MAX, &kl) : NULL;
        if (pf >= 0) close(pf);
        if (kfd >= 0) close(kfd);
        keyfile_t kf;
        char err[SZ_ERR];
        dns_dnssec_key_t pk;
        const char *why = !kt ? "no .key file" : !pt ? "no .private file" : key_file_read(kt, kl, &kf);
        if (!why && !name_is(kf.owner, g_zone)) why = "the key of another zone";       /* (BIND takes it and signs in the name of that zone, which its own check then refuses) */
        if (why) { warnf("%s: cannot load the key (%s)", name, why); goto next; }
        if (g_nrepo == rcap) {
            rcap = rcap ? rcap * 2 : 16;
            g_repo = realloc(g_repo, rcap * sizeof(*g_repo));
            g_repopk = realloc(g_repopk, rcap * sizeof(*g_repopk));
            if (!g_repo || !g_repopk) die("out of memory");
        }
        bool external = key_file_external(pt, pl);           /* the key is published as its .key file says, and signs nothing here */
        memset(&pk, 0, sizeof(pk));
        if (!external && dns_dnssec_key_parse(pt, pl, &bind_file, &pk, err, sizeof(err)) != 0) { warnf("%s: %s", name, err); goto next; }
        zs_key_t zk;
        if (!zs_key_init(&zk, pk.pkey, pk.algorithm, (uint16_t)((unsigned)kf.rd[0] << 8 | kf.rd[1]), external ? kf.rd : NULL, external ? kf.rl : 0, false, false, err, sizeof(err))) { warnf("%s: %s", name, err); dns_dnssec_key_free(&pk); goto next; }
        if (zk.dnskey_len != kf.rl || memcmp(zk.dnskey, kf.rd, kf.rl) != 0) { warnf("%s: invalid private key", name); zs_key_clear(&zk); dns_dnssec_key_free(&pk); goto next; }
        zk.elsewhere = external;
        dns_dnssec_keymeta_parse(pt, pl, &zk.meta);
        dns_dnssec_keymeta_t km;
        dns_dnssec_keymeta_parse(kt, kl, &km);
        dns_dnssec_keymeta_merge(&zk.meta, &km);
        zk.ttl = kf.ttl;
        g_repo[g_nrepo] = zk;
        g_repopk[g_nrepo] = pk;
        g_nrepo++;
    next:
        if (pt) { OPENSSL_cleanse(pt, pl); free(pt); }
        free(kt);
    }
    for (size_t i = 0; i < nn; i++) free(names[i]);
    free(names);
}

/* -G sync-records (BIND add_digest()): "cdnskey" and "cds:<digest>", separated by commas.  SHA-1 is refused (RFC 8624 section 3.3: MUST NOT for a DS; RFC 9904) */
static int ds_digest_from_text(const char *t) {
    static const struct { const char *n; int v; } tab[] = { { "SHA-1", 1 }, { "SHA1", 1 }, { "SHA-256", 2 }, { "SHA256", 2 }, { "GOST", 3 }, { "SHA-384", 4 }, { "SHA384", 4 } };
    for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) if (strcasecmp(t, tab[i].n) == 0) return tab[i].v;
    char *e;
    unsigned long v = strtoul(t, &e, 10);
    if (*t && !*e && isdigit((unsigned char)*t) && v <= 255) return (int)v;
    return -1;
}

static void parse_sync_records(const char *s, bool *cdnskey, unsigned *digests) {
    *cdnskey = false;
    *digests = 0;
    if (!*s) return;
    for (const char *d = s;;) {
        const char *comma = strchr(d, ',');
        size_t dl = comma ? (size_t)(comma - d) : strlen(d);
        if (dl == 7 && strncmp(d, "cdnskey", 7) == 0) {
            *cdnskey = true;
        } else {
            if (dl < 5 || strncmp(d, "cds:", 4) != 0) die("digest must specify cds:algorithm ('%.*s')", (int)dl, d);
            char nm[32];
            if (dl - 4 >= sizeof(nm)) die("bad digest '%.*s'", (int)dl, d);
            memcpy(nm, d + 4, dl - 4);
            nm[dl - 4] = '\0';
            int v = ds_digest_from_text(nm);
            if (v < 0) die("bad digest '%.*s'", (int)dl, d);
            if (v == 1) die("digest '%.*s': SHA-1 must not be used for a DS or CDS (RFC 8624 section 3.3, RFC 9904); use cds:sha-256", (int)dl, d);
            if (v != 2 && v != 4) die("unsupported digest '%.*s'", (int)dl, d);
            *digests |= 1u << v;
        }
        if (!comma) break;
        d = comma + 1;
    }
}

/* a private key into g_keys; false with the reason in eout ("<what>: <why>") */
static bool add_private_key(const char *text, size_t tl, unsigned flags, bool active, bool published, bool file, const char *what, char *eout, size_t ecap) {
    if (g_nkeys >= ZS_MAX_KEYS) { snprintf(eout, ecap, "more than %d keys", ZS_MAX_KEYS); return false; }
    dns_dnssec_keymeta_t meta;
    dns_dnssec_keymeta_parse(text, tl, &meta);
    char err[SZ_ERR];
    if (dns_dnssec_key_parse(text, tl, file ? &bind_file : NULL, &g_pk[g_nkeys], err, sizeof(err)) != 0) { snprintf(eout, ecap, "%s: %s", what, err); return false; }
    report_key_warnings(&g_pk[g_nkeys]);
    if (!zs_key_init(&g_keys[g_nkeys], g_pk[g_nkeys].pkey, g_pk[g_nkeys].algorithm, (uint16_t)flags, NULL, 0, active, published, err, sizeof(err))) {
        dns_dnssec_key_free(&g_pk[g_nkeys]);
        snprintf(eout, ecap, "%s: %s", what, err);
        return false;
    }
    g_keys[g_nkeys].meta = meta;
    g_keys[g_nkeys].inactive = !dns_dnssec_keymeta_active(&meta, g_now);
    if (!file) {                                          /* a database's text is read as it is; what BIND would refuse in a .private file is said, with the key named */
        char why[SZ_ERR];
        if (!dns_dnssec_keyfile_check(text, tl, why, sizeof(why)))
            warnf("zone %s: the key with algorithm %u and key tag %u: %s", g_zone ? g_zone : "?", (unsigned)g_keys[g_nkeys].alg, (unsigned)g_keys[g_nkeys].tag, why);
    }
    g_nkeys++;
    return true;
}

/* The records of a key descriptor (sign --keys-fd, key dnskey --keys-fd): "FLAGS ACTIVE PUBLISHED LENGTH\n" then LENGTH octets of key text, then an optional LF.  Each record is
 * given to fn; a framing error stops the program.  The buffer is wiped. */
typedef void (*keyrec_fn_t)(void *ud, const char *text, size_t len, unsigned flags, bool active, bool published);
static char *keys_fd_read(int fd, size_t *n) {
    char *b = read_fd_all(fd, SZ_KEYS_MAX, n);
    if (!b) die("the key descriptor %d cannot be read: %s", fd, strerror(errno));
    return b;
}

/* the records of b (n octets, read by keys_fd_read()), each given to fn; b is wiped and freed */
static void keys_buf_each(char *b, size_t n, keyrec_fn_t fn, void *ud) {
    size_t i = 0;
    while (i < n) {
        char *eol = memchr(b + i, '\n', n - i);
        if (!eol) die("the key descriptor has a record without a header line");
        *eol = '\0';
        unsigned f, a, p;
        size_t len;
        if (sscanf(b + i, "%u %u %u %zu", &f, &a, &p, &len) != 4 || f > 65535 || a > 1 || p > 1) die("the key descriptor has a bad header line");
        size_t start = (size_t)(eol - b) + 1;
        if (len > n - start) die("the key descriptor is truncated");
        fn(ud, b + start, len, f, a != 0, p != 0 || a != 0);
        i = start + len;
        if (i < n && b[i] == '\n') i++;
    }
    OPENSSL_cleanse(b, n);
    free(b);
}

static void keyrec_add(void *ud, const char *text, size_t len, unsigned flags, bool active, bool published) {
    (void)ud;
    char e[SZ_ERR + 64];
    if (!add_private_key(text, len, flags, active, published, false, "the key descriptor", e, sizeof(e))) die("%s", e);
}

static void load_keys_fd(int fd) {
    size_t n = 0;
    char *b = keys_fd_read(fd, &n);
    keys_buf_each(b, n, keyrec_add, NULL);
}

/* key dnskey: one JSON line per record of the descriptor, in its order: the DNSKEY RDATA (presentation form), the key tag (RFC 4034 appendix B) and the algorithm,
 * or {"error": why} for a record whose key cannot be read (karidns-signer: the DNSKEY RRset of a zone and the key tags of its keys, with no key arithmetic in Node).
 * The flags must have the Zone Key bit and no other bit than SEP, REVOKE and ADT (RFC 4034 section 2.1.1, RFC 5011 section 2.1, draft-ietf-dnsop-delext section 6.1).  ud: "capsicum" or "none", what enter_sandbox() said
 * (every line has it: the key text, which the database gives, is read in the sandbox). */
static void keyrec_dnskey(void *ud, const char *text, size_t len, unsigned flags, bool active, bool published) {
    (void)active; (void)published;
    const char *sandbox = ud;
    char err[SZ_ERR];
    dns_dnssec_key_t k;
    if (!(flags & ZD_KEYFLAG_ZONE) || (flags & ~(unsigned)(ZD_KEYFLAG_ZONE | ZD_KEYFLAG_SEP | ZD_KEYFLAG_REVOKE | ZD_KEYFLAG_ADT)))
        snprintf(err, sizeof(err), "the key has flags %u: 256 or 257 (384 or 385 when revoked; 2 more with the ADT flag) is expected", flags);
    else if (dns_dnssec_key_parse(text, len, NULL, &k, err, sizeof(err)) == 0)
        err[0] = '\0';
    if (err[0]) {
        printf("{\"error\":");
        dns_json_fput(stdout, err);
        printf(",\"sandbox\":\"%s\"}\n", sandbox);
        return;
    }
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, (uint16_t)flags, rd, sizeof(rd));
    if (rl < 4) {
        printf("{\"error\":\"the public key cannot be made\",\"sandbox\":\"%s\"}\n", sandbox);
    } else {
        char pub[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
        zd_b64_encode(rd + 4, rl - 4, pub);
        printf("{\"algorithm\":%u,\"tag\":%u,\"flags\":%u,\"warnings\":%u,\"dnskey\":\"%u 3 %u %s\",\"sandbox\":\"%s\"}\n", k.algorithm, dns_dnssec_key_tag(rd, rl), flags, k.warnings, flags,
               k.algorithm, pub, sandbox);
    }
    dns_dnssec_key_free(&k);
}

/* key dnskey reads the keys in the sandbox: the key types of every algorithm it signs with are fetched before it (the providers loaded, the configuration read), so that
 * nothing is opened after cap_enter() (RFC 5702, RFC 6605, RFC 8080, draft-westerbaan-dnssec-mldsa-04).  A type this OpenSSL does not have (ML-DSA-44 before 3.5) is
 * not fetched: the key of it then says why, as it does outside the sandbox. */
static void warm_up_key_types(void) {
    static const unsigned algs[] = { DNSSEC_ALG_RSASHA256, DNSSEC_ALG_ECDSAP256SHA256, DNSSEC_ALG_ED25519, DNSSEC_ALG_ED448, DNSSEC_ALG_MLDSA44 };
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++)
        EVP_KEYMGMT_free(EVP_KEYMGMT_fetch(NULL, dns_dnssec_alg_find(algs[i])->evp_type, NULL));
    ERR_clear_error();
}

static int cmd_key_dnskey(int argc, char **argv) {
    static const struct option lo[] = { {"keys-fd", 1, 0, 'k'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    int c, fd = -1;
    optind = 1;
    while ((c = getopt_long(argc, argv, "h", lo, NULL)) != -1) {
        if (c == 'k') {
            uint64_t v;
            if (!dns_parse_uint(optarg, INT_MAX, &v) || v < 3) usage_error("--keys-fd needs a descriptor number of 3 or more, not \"%s\"", optarg);
            fd = (int)v;
        } else if (c == 'h') {
            usage(stdout);
            return 0;
        } else {
            usage_error("bad option");
        }
    }
    if (fd < 0 || argc != optind) usage_error("key dnskey needs --keys-fd N and no other argument");
    process_init();
    size_t n = 0;
    char *b = keys_fd_read(fd, &n);
    (void)close(fd);
    warm_up_key_types();
    /* the key text comes from the database (cryptokeys.content): it is read in capability mode, with no descriptor but stdout and stderr (write only) */
    const int wr[2] = { 1, 2 };
    keys_buf_each(b, n, keyrec_dnskey, (void *)enter_sandbox(NULL, 0, wr, 2, -1, -1, -1));
    return 0;
}

/* the DS directory (-d): where dsset-<zone> / keyset-<zone> are written and the dsset-<child> files of -g are read */
static int g_dsfd = -1;
/* what dsload_dir() gave to the engine, one block per file read for -g: the arena of its records and the DS records made from a keyset file.  The engine keeps the pointers it was given
 * until it has copied the records, so a block is never moved or freed before sign_cleanup(). */
typedef struct {
    zone_arena_t ar;
    dns_record_t *made;
    size_t nmade;
    const dns_record_t **list;
} dsblock_t;
static dsblock_t **g_dsblk;
static size_t g_ndsblk;

/* The output of the DS set: BIND writes dsset-<zone> (and keyset-<zone> with -C) to the DS directory before it signs; the temporary files were made before the sandbox */
static struct {
    int fd[2];                          /* the open temporary files: [0] dsset, [1] keyset (-1: none) */
    FILE *fp[2];                        /* the same as streams (made before the sandbox: fdopen() needs fcntl) */
    char tmp[2][64];
    char final[2][NAME_FILE_MAX + 8];
    int dirfd;
    bool pending[2];
    size_t klen[ZS_MAX_KEYS * 4];
    size_t nk;
    const uint8_t *owner;
    size_t ol;
    const char *zone;
    uint32_t keyset_ttl;
    bool keyset_full;
} g_ds = { { -1, -1 }, { NULL, NULL }, { "", "" }, { "", "" }, -1, { false, false }, { 0 }, 0, NULL, 0, NULL, 0, false };
static uint8_t g_dskeys[ZS_MAX_KEYS * 4][DNSSEC_DNSKEY_RDATA_MAX];      /* (not in g_ds, which has initial values: they would be in the file) */

static void sign_cleanup(void) {
    if (g_out.pending) {
        (void)unlinkat(g_out.dfd, g_out.tmp, 0);
        g_out.pending = false;
    }
    for (int f = 0; f < 2; f++)
        if (g_ds.pending[f]) {
            (void)unlinkat(g_ds.dirfd, g_ds.tmp[f], 0);
            g_ds.pending[f] = false;
        }
    for (size_t i = 0; i < g_nkeys; i++) { zs_key_clear(&g_keys[i]); dns_dnssec_key_free(&g_pk[i]); }
    g_nkeys = 0;
    for (size_t i = 0; i < g_ndirpk; i++) dns_dnssec_key_free(&g_dirpk[i]);
    g_ndirpk = 0;
    for (size_t i = 0; i < g_nrepo; i++) { zs_key_clear(&g_repo[i]); dns_dnssec_key_free(&g_repopk[i]); }
    g_nrepo = 0;
    for (size_t i = 0; i < g_ndsblk; i++) {
        dsblock_t *b = g_dsblk[i];
        for (size_t k = 0; k < b->nmade; k++) {
            for (int j = 0; j < 4; j++) free(b->made[k].rdata[j]);
            free(b->made[k].rdata);
        }
        free(b->made);
        free(b->list);
        zone_arena_destroy(&b->ar);
        free(b);
    }
    free(g_dsblk);
    g_dsblk = NULL;
    g_ndsblk = 0;
}

static int sink_dskey(void *ud, const uint8_t *rd, size_t len, uint32_t ttl) {
    (void)ud;
    g_ds.keyset_ttl = ttl;
    if (rd) {
        if (g_ds.nk >= sizeof(g_ds.klen) / sizeof(g_ds.klen[0]) || len < 5 || len > DNSSEC_DNSKEY_RDATA_MAX) return -1;
        memcpy(g_dskeys[g_ds.nk], rd, len);
        g_ds.klen[g_ds.nk++] = len;
        return 0;
    }
    /* the end: write the files.  The records are in the canonical order of the RDATA of a DS RRset / DNSKEY RRset (BIND keeps an RRset sorted) */
    size_t order[ZS_MAX_KEYS * 4];
    for (size_t i = 0; i < g_ds.nk; i++) order[i] = i;
    for (int f = 0; f < 2; f++) {
        if (g_ds.fd[f] < 0) continue;
        FILE *o = g_ds.fp[f];
        if (!o) return -1;
        /* DS: key tag, algorithm, digest type 2, digest; sorted by the RDATA octets.  DNSKEY: flags, protocol, algorithm, key */
        uint8_t (*rec)[DNSSEC_DS_DIGEST_MAX + 4] = malloc(g_ds.nk * sizeof(*rec) + 1);
        size_t *rlen = malloc(g_ds.nk * sizeof(*rlen) + 1);
        if (!rec || !rlen) { free(rec); free(rlen); fclose(o); return -1; }
        for (size_t i = 0; i < g_ds.nk; i++) {
            if (f == 0) {
                uint8_t dg[DNSSEC_DS_DIGEST_MAX];
                size_t dl = 0;
                if (dns_dnssec_ds_digest(g_ds.owner, g_ds.ol, g_dskeys[i], g_ds.klen[i], 2, dg, sizeof(dg), &dl) != 0) { free(rec); free(rlen); fclose(o); return -1; }
                unsigned tag = dns_dnssec_key_tag(g_dskeys[i], g_ds.klen[i]);
                rec[i][0] = (uint8_t)(tag >> 8); rec[i][1] = (uint8_t)tag; rec[i][2] = g_dskeys[i][3]; rec[i][3] = 2;
                memcpy(rec[i] + 4, dg, dl);
                rlen[i] = 4 + dl;
            } else {
                rlen[i] = 0;
            }
        }
        for (size_t i = 1; i < g_ds.nk; i++)                     /* a few keys: insertion sort by the RDATA (canonical order of an RRset, RFC 4034 section 6.3) */
            for (size_t j = i; j > 0; j--) {
                const uint8_t *a = f == 0 ? rec[order[j - 1]] : g_dskeys[order[j - 1]], *b = f == 0 ? rec[order[j]] : g_dskeys[order[j]];
                size_t la = f == 0 ? rlen[order[j - 1]] : g_ds.klen[order[j - 1]], lb = f == 0 ? rlen[order[j]] : g_ds.klen[order[j]];
                int c = memcmp(a, b, la < lb ? la : lb);
                if (c < 0 || (c == 0 && la <= lb)) break;
                size_t t = order[j]; order[j] = order[j - 1]; order[j - 1] = t;
            }
        char name[ZD_NAME_TEXT_MAX];
        zd_name_text(g_ds.owner, g_ds.ol, name, sizeof(name));
        for (size_t ii = 0; ii < g_ds.nk; ii++) {
            size_t i = order[ii];
            unsigned col = 0;
            if (f == 0) {
                /* dsstyle: no TTL, class at column 24, then single blanks; the digest in words of 56 hex digits */
                col = (unsigned)fprintf(o, "%s", name);
                indent_to(o, &col, 24);
                fputs("IN DS ", o);
                fprintf(o, "%u %u 2 ", (unsigned)((rec[i][0] << 8) | rec[i][1]), rec[i][2]);
                for (size_t k = 4; k < rlen[i]; k++) {
                    if (k > 4 && (k - 4) % 28 == 0) fputc(' ', o);
                    fprintf(o, "%02X", rec[i][k]);
                }
                fputc('\n', o);
            } else {
                char b64[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
                zd_b64_encode(g_dskeys[i] + 4, g_ds.klen[i] - 4, b64);
                col = (unsigned)fprintf(o, "%s", name);
                indent_to(o, &col, 24);
                fprintf(o, "%u IN DNSKEY\t%u 3 %u ", g_ds.keyset_ttl, (unsigned)((g_dskeys[i][0] << 8) | g_dskeys[i][1]), g_dskeys[i][3]);
                for (size_t k = 0; b64[k]; k++) {
                    if (k > 0 && k % 56 == 0) fputc(' ', o);
                    fputc(b64[k], o);
                }
                fputc('\n', o);
            }
        }
        free(rec);
        free(rlen);
        if (fflush(o) != 0 || ferror(o)) { fclose(o); return -1; }
        if (fsync(g_ds.fd[f]) < 0 && errno != EINVAL) { fclose(o); return -1; }
        if (fclose(o) != 0) return -1;
        g_ds.fd[f] = -1;
        g_ds.fp[f] = NULL;
        if (renameat(g_ds.dirfd, g_ds.tmp[f], g_ds.dirfd, g_ds.final[f]) < 0) return -1;
        g_ds.pending[f] = false;
    }
    return 0;
}

static void verify_usage(FILE *f) {
    fputs(
"Usage:\n"
"\tkaridns-signzone verify [options] zonefile\n"
"\n"
"Options: (default value in parenthesis)\n"
"\t-v debuglevel (0)\n\t-q quiet\n\t-V:\tprint version information\n"
"\t-o origin:\n\t\tzone origin (name of zonefile)\n"
"\t-I format:\n\t\tfile format of input zonefile (text)\n"
"\t-c class (IN)\n"
"\t-x:\tDNSKEY record signed with KSKs only, not ZSKs\n"
"\t-z:\tAll records signed with KSKs\n"
"\tkaridns extensions: --now T (the time the signatures are checked at), --json, --strict (also the checks of the RFCs that BIND does not make: docs/karidns-signzone.md)\n", f);
}

/* a key named on the command line (BIND loadexplicitkeys()): Kname+alg+tag, .key and .private below the key directory; the flags come from the .key file.  The files are read here,
 * before the sandbox.  A key that cannot be read is BIND's fatal error, which BIND reports after the zone is read (and after the keys of the zone with -S or without key arguments):
 * false, the message in err (zs_params_t.key_error) */
static bool load_named_key(const char *name, const char *dir, bool ksk, const char *zone, char *err, size_t errlen) {
    bool ok = false;
    char *kp = key_file_path(dir, name, ".key"), *pp = key_file_path(dir, name, ".private");
    size_t kl = 0, tl = 0;
    char *kt = read_path_all(kp, SZ_KEYS_MAX, &kl);
    if (!kt) { snprintf(err, errlen, "cannot load dnskey %s: %s", name, errno == ENOENT ? "file not found" : strerror(errno)); goto out; }
    keyfile_t kf;
    const char *why = key_file_read(kt, kl, &kf);
    if (why) {
        free(kt);
        snprintf(err, errlen, "cannot load dnskey %s: %s", name, why);
        goto out;
    }
    dns_dnssec_keymeta_t kmeta;
    dns_dnssec_keymeta_parse(kt, kl, &kmeta);                  /* a .key file has the timing metadata as comments too */
    free(kt);
    if (!name_is(kf.owner, zone)) { snprintf(err, errlen, "key %s not at origin\n", name); goto out; }
    char *text = read_path_all(pp, SZ_KEYS_MAX, &tl);
    if (!text) { snprintf(err, errlen, "cannot load dnskey %s: %s", name, errno == ENOENT ? "file not found" : strerror(errno)); goto out; }
    size_t before = g_nkeys;
    bool added = add_private_key(text, tl, (unsigned)((kf.rd[0] << 8) | kf.rd[1]), true, true, true, name, err, errlen);
    OPENSSL_cleanse(text, tl);
    free(text);
    if (!added) goto out;
    zs_key_t *nk = &g_keys[g_nkeys - 1];
    if (nk->dnskey_len != kf.rl || memcmp(nk->dnskey, kf.rd, kf.rl) != 0) { snprintf(err, errlen, "cannot load dnskey %s: invalid private key", name); goto out; }
    nk->ksk_forced = ksk;
    nk->ttl = kf.ttl;
    dns_dnssec_keymeta_merge(&nk->meta, &kmeta);
    nk->inactive = !dns_dnssec_keymeta_active(&nk->meta, g_now);
    for (size_t i = 0; i < before; i++)                       /* a key with the algorithm and the key tag of a key named before takes its place (BIND: the last one is the key, the same one or not) */
        if (g_keys[i].alg == nk->alg && g_keys[i].tag == nk->tag) {
            zs_key_replace(nk, &g_keys[i]);
            zs_key_clear(&g_keys[i]);
            dns_dnssec_key_free(&g_pk[i]);
            g_keys[i] = *nk;
            g_pk[i] = g_pk[g_nkeys - 1];
            g_nkeys--;
            memset(&g_keys[g_nkeys], 0, sizeof(g_keys[g_nkeys]));
            memset(&g_pk[g_nkeys], 0, sizeof(g_pk[g_nkeys]));
            break;
        }
    ok = true;
out:
    free(kp);
    free(pp);
    return ok;
}

static void sign_usage(FILE *f) {
    fputs(
"Usage:\n"
"\tkaridns-signzone sign [options] zonefile [keys]\n"
"\n"
"Options: (default value in parenthesis)\n"
"\t-S:\tsmart signing: automatically finds key files for the zone and determines how they are to be used\n"
"\t-K directory:\n\t\tdirectory to find key files (.)\n"
"\t-d directory:\n\t\tdirectory to find dsset-* files (.)\n"
"\t-g:\tupdate DS records based on child zones' dsset-* files\n"
"\t-G sync-records:\twhat CDNSKEY and CDS to publish\n"
"\t-s [YYYYMMDDHHMMSS|+offset]:\n\t\tRRSIG start time - absolute|offset (now - 1 hour)\n"
"\t-e [YYYYMMDDHHMMSS|+offset|\"now\"+offset]:\n\t\tRRSIG end time - absolute|from start|from now (now + 30 days)\n"
"\t-X [YYYYMMDDHHMMSS|+offset|\"now\"+offset]:\n\t\tDNSKEY RRSIG end - absolute|from start|from now (matches -e)\n"
"\t-i interval:\n\t\tcycle interval - resign if < interval from end ( (end-start)/4 )\n"
"\t-j jitter:\n\t\trandomize signature end time up to jitter seconds\n"
"\t-v debuglevel (0)\n\t-q quiet\n\t-V:\tprint version information\n"
"\t-o origin:\n\t\tzone origin (name of zonefile)\n"
"\t-f outfile:\n\t\tfile the signed zone is written in (zonefile + .signed; - is standard output)\n"
"\t-I format:\n\t\tfile format of input zonefile (text)\n"
"\t-O format:\n\t\tfile format of signed zone file (text; full)\n"
"\t-N format:\n\t\tsoa serial format of signed zone file (keep; increment, unixtime, date)\n"
"\t-D:\n\t\toutput only DNSSEC-related records\n"
"\t-a:\tverify generated signatures\n"
"\t-c class (IN)\n"
"\t-P:\tdisable post-sign verification\n"
"\t-Q:\tremove signatures from keys that are no longer active\n"
"\t-R:\tremove signatures from keys that no longer exist\n"
"\t-T TTL:\tTTL for newly added DNSKEYs\n"
"\t-M maxttl:\tthe maximum TTL of the zone\n"
"\t-t:\tprint statistics\n"
"\t-u:\tupdate or replace an existing NSEC/NSEC3 chain\n"
"\t-x:\tsign DNSKEY record with KSKs only, not ZSKs\n"
"\t-z:\tsign all records with KSKs\n"
"\t-C:\tgenerate a keyset file, for compatibility with older versions of dnssec-signzone -g\n"
"\t-n ncpus (number of cpus present)\n"
"\t-k key_signing_key\n"
"\t-3 NSEC3 salt\n\t-H NSEC3 additional iterations (0)\n\t-A NSEC3 optout (-A -A: no optout)\n"
"\tkaridns extensions: --keys-fd N (keys on a descriptor), --json, --now T, --deterministic, --zonemd sha384|sha512, --no-reuse, --strict (the verification also makes the checks of the RFCs that BIND does not make)\n"
"\n"
"Signing Keys: (default: all zone keys that have private keys)\n"
"\tkeyfile (Kname+alg+tag)\n", f);
}

static FILE *g_infof;                   /* where the lines of BIND's report() go: standard output, standard error with -f - */
static bool g_json;

static void info_line(void *ud, const char *msg) {
    (void)ud;
    if (g_infof) fprintf(g_infof, "%s\n", msg);
}

/* the DS file -g reads: dsset-<child> of the DS directory, else keyset-<child> (BIND loadds(); the TTL is set by the engine) */
static char *ds_file_name(const char *prefix, const char *child) {
    char cf[NAME_FILE_MAX];
    char *r = malloc(strlen(prefix) + sizeof(cf));
    if (!r) die("out of memory");
    if (!name_file_text(child, cf, sizeof(cf))) die("%s is no zone name", child);
    sprintf(r, "%s%s", prefix, cf);
    return r;
}

static size_t dsload_dir(void *ud, const char *child, const dns_record_t *const **recs) {
    (void)ud;
    *recs = NULL;
    if (g_dsfd < 0) return 0;
    char *child_abs = zone_abs(child);
    for (int pass = 0; pass < 2; pass++) {
        char *fn = ds_file_name(pass == 0 ? "dsset-" : "keyset-", child_abs);
        int fd = openat(g_dsfd, fn, O_RDONLY | O_CLOEXEC);
        free(fn);
        if (fd < 0) continue;
        size_t tl = 0;
        char *text = read_fd_all(fd, SZ_KEYS_MAX, &tl);
        close(fd);
        if (!text) continue;
        dsblock_t *blk = calloc(1, sizeof(*blk));
        dsblock_t **nb = blk ? realloc(g_dsblk, (g_ndsblk + 1) * sizeof(*g_dsblk)) : NULL;
        if (!nb) die("out of memory");
        g_dsblk = nb;
        zone_arena_t *ar = &blk->ar;
        char apex[512], err[SZ_ERR];
        if (!zrows_load_zone_text(text, tl, NULL, child_abs, ar, apex, sizeof(apex), NULL, err, sizeof(err))) { free(blk); free(text); continue; }
        free(text);
        g_dsblk[g_ndsblk++] = blk;
        size_t n = 0;
        const dns_record_t **list = malloc((ar->count + 1) * sizeof(*list));
        if (!list) die("out of memory");
        blk->list = list;
        for (size_t i = 0; i < ar->count; i++) {
            const dns_record_t *r = &ar->records[i];
            if (pass == 0 && r->type_code == 43 && domain_names_match_ci(r->name, child_abs)) list[n++] = r;
        }
        if (pass == 1) {
            /* keyset: DS records (SHA-256) of its DNSKEY records */
            blk->made = calloc(ar->count + 1, sizeof(*blk->made));
            if (!blk->made) die("out of memory");
            uint8_t owner[256];
            long ol = write_uncompressed_name(owner, 0, sizeof(owner), child_abs);
            for (size_t i = 0; i < ar->count && ol > 0; i++) {
                const dns_record_t *r = &ar->records[i];
                if (r->type_code != 48 || !domain_names_match_ci(r->name, child_abs)) continue;
                zone_canon_rr_t rr;
                if (!zone_canon_rr(r, &rr)) continue;
                size_t rl;
                const uint8_t *rd = rr.wire + rr.rdata_off;
                rl = rr.len - rr.rdata_off;
                uint8_t dg[DNSSEC_DS_DIGEST_MAX];
                size_t dl = 0;
                if (rl >= 5 && dns_dnssec_ds_digest(owner, (size_t)ol, rd, rl, 2, dg, sizeof(dg), &dl) == 0) {
                    dns_record_t *d = &blk->made[blk->nmade];
                    memset(d, 0, sizeof(*d));
                    *d = *r;
                    d->type_code = 43;
                    d->rdata_count = 4;
                    char **rdv = calloc(5, sizeof(char *));
                    char *hex = malloc(dl * 2 + 1);
                    if (!rdv || !hex) die("out of memory");
                    for (size_t k = 0; k < dl; k++) sprintf(hex + k * 2, "%02X", dg[k]);
                    char t1[16], t2[16];
                    snprintf(t1, sizeof(t1), "%u", dns_dnssec_key_tag(rd, rl));
                    snprintf(t2, sizeof(t2), "%u", rd[3]);
                    rdv[0] = strdup(t1); rdv[1] = strdup(t2); rdv[2] = strdup("2"); rdv[3] = hex;
                    d->rdata = rdv;
                    d->is_cached = false;
                    d->generic_data = NULL;
                    list[n++] = d;
                    blk->nmade++;
                }
                free(rr.wire);
            }
        }
        if (n > 0) { free(child_abs); *recs = (const dns_record_t *const *)list; return n; }
        free(list);
        blk->list = NULL;
    }
    free(child_abs);
    return 0;
}

static void sign_stdout_flush(void) { (void)fflush(stdout); (void)fflush(stderr); }

static int cmd_sign(int argc, char **argv) {
    enum { O_KEYSFD = 1000, O_NOW, O_ZONEMD, O_NOREUSE, O_JSON, O_DET, O_STRICT };
    static const struct option lo[] = { {"keys-fd", 1, 0, O_KEYSFD}, {"now", 1, 0, O_NOW}, {"zonemd", 1, 0, O_ZONEMD}, {"no-reuse", 0, 0, O_NOREUSE}, {"json", 0, 0, O_JSON},
                                        {"deterministic", 0, 0, O_DET}, {"strict", 0, 0, O_STRICT}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    const char *startstr = NULL, *endstr = NULL, *dnskey_endstr = NULL, *origin_arg = NULL, *classname = NULL, *outfile = NULL, *dsdir = NULL, *keydir = NULL;
    const char *infmt = NULL, *outfmt = NULL, *serialfmt = NULL;
    bool opt_R = false, opt_Q = false, opt_q = false, opt_P = false, opt_t = false, opt_a = false, opt_g = false, opt_C = false, opt_D = false, opt_S = false, opt_u = false;
    bool nsec3 = false, have_iter = false, have_optout = false, optout = false, noreuse = false, det = false, have_now = false, have_keyttl = false, have_maxttl = false;
    bool opt_x = false, opt_z = false, strict = false;
    uint32_t keyttl = 0, maxttl = 0, now_arg = 0, jitter = 0;
    long cycle = -1;
    int keys_fd = -1, zonemd = 0;
    unsigned nloops = 0;
    unsigned long iterations = 0;
    uint8_t salt[255];
    size_t salt_len = 0;
    keyfiles_t kskfiles = {0};
    const char *syncrecords = NULL;
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "+3:AaCc:Dd:E:e:f:FgG:hH:i:I:j:J:K:k:L:l:m:M:n:N:o:O:PpQqRr:s:ST:tuUv:VX:xzZ:", lo, NULL)) != -1) {
        char *endp;
        switch (c) {
        case '3':
            nsec3 = true;
            if (strcmp(optarg, "-") != 0 && optarg[0] != '\0') {
                /* isc_hex_decodestring(): white space is skipped, an odd number of digits or another character is "bad hex encoding", more than 255 octets "ran out of space" */
                int hi = -1;
                for (const char *q = optarg; *q; q++) {
                    if (isspace((unsigned char)*q)) continue;
                    int v = isdigit((unsigned char)*q) ? *q - '0' : (tolower((unsigned char)*q) >= 'a' && tolower((unsigned char)*q) <= 'f') ? tolower((unsigned char)*q) - 'a' + 10 : -1;
                    if (v < 0) die("isc_hex_decodestring(salt): bad hex encoding");
                    if (hi < 0) { hi = v; continue; }
                    if (salt_len >= sizeof(salt)) die("isc_hex_decodestring(salt): ran out of space");
                    salt[salt_len++] = (uint8_t)(hi << 4 | v);
                    hi = -1;
                }
                if (hi >= 0) die("isc_hex_decodestring(salt): bad hex encoding");
            }
            break;
        case 'A': optout = !optout; have_optout = true; break;                  /* BIND: -A toggles, -A -A clears */
        case 'a': opt_a = true; break;
        case 'C': opt_C = true; break;
        case 'c': classname = optarg; break;
        case 'D': opt_D = true; break;
        case 'd': dsdir = optarg; if (!*dsdir) die("DS directory must be non-empty string"); break;
        case 'E': die("-E: OpenSSL engines (HSM) are not supported: the keys are files (docs/karidns-signzone.md)");
        case 'e': endstr = optarg; break;
        case 'f': outfile = optarg; break;
        case 'F': die("-F: FIPS mode is not supported by karidns-signzone (use an OpenSSL that runs in FIPS mode)");
        case 'g': opt_g = true; break;
        case 'G': syncrecords = optarg; break;
        case 'h': sign_usage(stdout); return 0;
        case 'H':
            if (strcmp(optarg, "too-many") == 0) die("-H too-many is not supported");
            have_iter = true;
            iterations = strtoul(optarg, &endp, 0);
            if (*endp != '\0') die("iterations must be numeric");
            if (iterations > 0xffffU) die("iterations too big");
            break;
        case 'I': infmt = optarg; break;
        case 'i':
            cycle = strtol(optarg, &endp, 0);
            if (*endp != '\0' || cycle < 0) die("cycle period must be numeric and positive");
            break;
        case 'j':
            { long jj = strtol(optarg, &endp, 0); if (*endp != '\0' || jj < 0) die("jitter must be numeric and positive"); jitter = (uint32_t)jj; }
            break;
        case 'J': die("-J: journals are not supported");
        case 'K': keydir = optarg; break;
        case 'k': kf_add(&kskfiles, optarg, true); break;
        case 'L': (void)strtol(optarg, &endp, 0); if (*endp != '\0') die("source serial number must be numeric"); break;      /* only for raw output: nothing to do */
        case 'l': die("-l option (DLV lookaside) is obsolete");
        case 'm': break;
        case 'M':
            { long mm = strtol(optarg, &endp, 0); if (*endp != '\0') die("maximum TTL must be numeric"); maxttl = (uint32_t)mm; have_maxttl = true; }
            break;
        case 'N': serialfmt = optarg; break;
        case 'n':
            { long nn = strtol(optarg, &endp, 0); if (*endp != '\0' || nn > INT32_MAX || nn < 0) die("number of cpus must be numeric"); nloops = (unsigned)nn; }
            break;
        case 'O': outfmt = optarg; break;
        case 'o': origin_arg = optarg; break;
        case 'P': opt_P = true; break;
        case 'p': die("The -p option has been deprecated.\n");
        case 'Q': opt_Q = true; break;
        case 'q': opt_q = true; break;
        case 'R': opt_R = true; break;
        case 'r': die("The -r options has been deprecated.\n");
        case 'S': opt_S = true; break;
        case 's': startstr = optarg; break;
        case 'T': keyttl = strtottl(optarg); have_keyttl = true; break;
        case 't': opt_t = true; break;
        case 'u': opt_u = true; break;
        case 'U': break;                                             /* BIND: an undocumented switch of its tests (it lets a key of an unknown algorithm through); nothing here, every DNSKEY of the zone is kept as it is */
        case 'v': (void)strtol(optarg, &endp, 0); if (*endp != '\0') die("verbose level must be numeric"); break;
        case 'V': printf("%s %s\n", g_prog, KARIDNS_VERSION); return 0;
        case 'X': dnskey_endstr = optarg; break;
        case 'x': opt_x = true; break;
        case 'z': opt_z = true; break;
        case 'Z': break;
        case O_KEYSFD: { uint64_t v; if (!dns_parse_uint(optarg, INT_MAX, &v) || v < 3) usage_error("--keys-fd needs a descriptor number of 3 or more, not \"%s\"", optarg); keys_fd = (int)v; break; }
        case O_NOW: { bool set; now_arg = parse_now(optarg, &set); have_now = true; break; }
        case O_ZONEMD:
            if (strcmp(optarg, "sha384") == 0) zonemd = 1;
            else if (strcmp(optarg, "sha512") == 0) zonemd = 2;
            else usage_error("--zonemd is sha384 or sha512");
            break;
        case O_NOREUSE: noreuse = true; break;
        case O_STRICT: strict = true; break;
        case O_JSON: g_json = true; break;
        case O_DET: det = true; break;
        case '?':
        default:
            if (optopt) fprintf(stderr, "%s: invalid argument -%c\n", g_prog, optopt);
            sign_usage(stderr);
            exit(1);
        }
    }
    (void)opt_x; (void)opt_z;
    if (argc - optind < 1) { sign_usage(stderr); exit(1); }
    const char *zonefile = argv[optind++];
    int nkeyargs = argc - optind;
    char **keyargs = argv + optind;
    /* BIND: now, the validity (dnssec-signzone main()) */
    int64_t now = have_now ? (int64_t)now_arg : (int64_t)time(NULL);
    uint32_t starttime = startstr ? strtotime(startstr, now, now, NULL) : (uint32_t)(now - 3600);
    uint32_t endtime = endstr ? strtotime(endstr, now, starttime, NULL) : (uint32_t)(starttime + 30u * 24 * 60 * 60);
    uint32_t dnskey_endtime = endtime;
    if (dnskey_endstr) {
        dnskey_endtime = strtotime(dnskey_endstr, now, starttime, NULL);
        if (endstr && dnskey_endtime == endtime) fprintf(stderr, "WARNING: -e and -X were both set, but have identical values.\n");
    }
    if (cycle == -1) cycle = (long)((uint32_t)(endtime - starttime) / 4);
    if (nloops == 0) { long nc = sysconf(_SC_NPROCESSORS_ONLN); nloops = nc > 0 ? (unsigned)nc : 1; }
    if (nloops > 64) nloops = 64;
    if (classname && strcasecmp(classname, "IN") != 0) {
        if (strcasecmp(classname, "CH") == 0 || strcasecmp(classname, "HS") == 0 || strcasecmp(classname, "CHAOS") == 0 || strcasecmp(classname, "HESIOD") == 0 || strcasecmp(classname, "ANY") == 0)
            die("class %s is not supported: only class IN can be signed", classname);
        die("unknown class %s", classname);
    }
    if (!keydir) keydir = ".";
    const char *zbase = strrchr(zonefile, '/');
    zbase = zbase ? zbase + 1 : zonefile;
    const char *origin = origin_arg ? origin_arg : zbase;
    char *defout = NULL;
    if (!outfile) {
        size_t n = strlen(zonefile) + sizeof(".signed");
        defout = malloc(n);
        if (!defout) die("out of memory");
        snprintf(defout, n, "%s.signed", zonefile);
        outfile = defout;
    }
    bool out_stdout = strcmp(outfile, "-") == 0;
    bool fmt_full = out_stdout;
    if (infmt && strcasecmp(infmt, "text") != 0) die("unknown file format: %s%s", infmt, strncasecmp(infmt, "raw", 3) == 0 ? " (the raw format of BIND is not supported: text only)" : "");
    if (outfmt) {
        if (strcasecmp(outfmt, "text") == 0) fmt_full = false;
        else if (strcasecmp(outfmt, "full") == 0) fmt_full = true;
        else die("unknown file format: %s%s", outfmt, strncasecmp(outfmt, "raw", 3) == 0 ? " (the raw format of BIND is not supported: text and full only)" : "");
    }
    zs_serial_mode_t smode = ZS_SERIAL_KEEP;
    if (serialfmt) {
        if (strcasecmp(serialfmt, "keep") == 0) smode = ZS_SERIAL_KEEP;
        else if (strcasecmp(serialfmt, "increment") == 0 || strcasecmp(serialfmt, "incr") == 0) smode = ZS_SERIAL_INCREMENT;
        else if (strcasecmp(serialfmt, "unixtime") == 0) smode = ZS_SERIAL_UNIXTIME;
        else if (strcasecmp(serialfmt, "date") == 0) smode = ZS_SERIAL_DATE;
        else die("unknown soa serial format: %s", serialfmt);
    }
    if (opt_D && smode != ZS_SERIAL_KEEP) die("option -D can only be used with \"-N keep\"");
    if (opt_D && have_maxttl) die("option -D cannot be used with -M");
    if (have_maxttl && have_keyttl && keyttl > maxttl) { warnf("Specified key TTL %u exceeds maximum zone TTL; reducing to %u", keyttl, maxttl); keyttl = maxttl; }
    g_now = (uint32_t)now;
    g_infof = (opt_q || g_json) ? NULL : (out_stdout ? stderr : stdout);
    if (nsec3 && iterations > 0) warnf("NSEC3 iterations %lu: RFC 9276 section 3.1 says 0 MUST be used", iterations);
    if (nsec3 && salt_len > 0) warnf("an NSEC3 salt: RFC 9276 section 3.1 says a salt SHOULD NOT be used");
    if (nsec3 && optout) warnf("opt-out: RFC 9276 recommends it only for very large, sparsely signed zones");
    char *zone = zone_norm(origin);
    g_zone = zone;
    if (!name_file_text(zone, g_keyzone, sizeof(g_keyzone))) die("failed converting name '%s' to dns format", origin);
    process_init();
    atexit(sign_cleanup);                  /* the keys are wiped and the temporary output is removed on every way out, die() included */

    /* the keys named: the arguments, then -k (key-signing keys) (BIND: loadexplicitkeys(argv), loadexplicitkeys(dskeyfile, setksk)).  The first that cannot be read stops BIND after
     * the zone is read: its message waits for that (p.key_error) */
    static char key_error[SZ_ERR + 1024];
    bool key_failed = false;
    for (int i = 0; i < nkeyargs && !key_failed; i++) key_failed = !load_named_key(keyargs[i], keydir, false, zone, key_error, sizeof(key_error));
    for (size_t i = 0; i < kskfiles.nfiles && !key_failed; i++) key_failed = !load_named_key(kskfiles.files[i], keydir, true, zone, key_error, sizeof(key_error));
    kf_free(&kskfiles);
    if (keys_fd >= 0) { load_keys_fd(keys_fd); (void)close(keys_fd); }          /* read, and not an open descriptor in the sandbox */
    warm_up(g_keys, g_nkeys);
    /* the key directory (opened here: in the sandbox it is all that is left of it): with no key named, the keys of the DNSKEY RRset of the zone are looked for in it, and the keys that
     * signatures of the input name, whichever keys are named */
    g_kdfd = open(keydir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g_kdfd < 0 && g_nkeys == 0 && !key_failed) die("%s: %s", keydir, strerror(errno));
    bool sync_cdnskey = true;
    unsigned sync_digests = 1u << 2;
    if (opt_S) {
        parse_sync_records(syncrecords ? syncrecords : "cdnskey,cds:sha-256", &sync_cdnskey, &sync_digests);
        load_repo();
    }
    if (dsdir) {
        g_dsfd = open(dsdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (g_dsfd < 0) die("cannot open directory %s: %s", dsdir, strerror(errno));
    } else {
        g_dsfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    /* dsset-<zone> (and keyset-<zone> with -C): new files in the DS directory, made now (the sandbox cannot make files), renamed into place when they are written */
    {
        static uint8_t ownerbuf[256];
        long ol = write_uncompressed_name(ownerbuf, 0, sizeof(ownerbuf), zone);
        if (ol < 0) die("failed converting name '%s' to dns format", origin);
        g_ds.owner = ownerbuf;
        g_ds.ol = (size_t)ol;
        g_ds.zone = zone;
        g_ds.dirfd = g_dsfd;
        for (int f = 0; f < (opt_C ? 2 : 1) && g_dsfd >= 0; f++) {
            snprintf(g_ds.final[f], sizeof(g_ds.final[f]), "%s%s", f == 0 ? "dsset-" : "keyset-", g_keyzone);
            for (int tries = 0; tries < 16 && g_ds.fd[f] < 0; tries++) {
                uint8_t rb[4] = { 0 };
                (void)RAND_bytes(rb, sizeof(rb));
                snprintf(g_ds.tmp[f], sizeof(g_ds.tmp[f]), ".kzds-%ld-%02x%02x%02x%02x.tmp", (long)getpid(), rb[0], rb[1], rb[2], rb[3]);
                g_ds.fd[f] = openat(g_dsfd, g_ds.tmp[f], O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
                if (g_ds.fd[f] < 0 && errno != EEXIST) break;
            }
            if (g_ds.fd[f] < 0) die("failed to open temporary DS file: %s", strerror(errno));
            g_ds.pending[f] = true;
            (void)fchmod(g_ds.fd[f], 0644 & ~umask_read());
            g_ds.fp[f] = fdopen(g_ds.fd[f], "w");
            if (!g_ds.fp[f]) die("%s: %s", g_ds.final[f], strerror(errno));
        }
    }

    /* the output: a new file in the directory of the output path, renamed over it when the zone is signed and verified, as BIND does (isc_file_openunique(),
     * isc_file_rename()): what the path names is replaced, never written through, also a FIFO, a device or a symbolic link; a directory makes the rename fail
     * ("not a file"), and a directory where no file can be made (/dev for -f /dev/null or /dev/stdout) the temporary file.  The directory is opened here: in
     * the sandbox it is all that is left of the file system.  A failure is reported where BIND reports it (g_out_errno). */
    char *outdir = NULL;
    const char *outbase = out_stdout ? "-" : split_out_path(outfile, &outdir);
    int dfd = -1, outfd = -1;
    if (!out_stdout) {
        size_t basel = strlen(outbase);
        if (basel == 0 || basel > 240 || strcmp(outbase, ".") == 0 || strcmp(outbase, "..") == 0) die("\"%s\" is no file name for the output", outfile);
        dfd = open(outdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) g_out_errno = errno;
        /* A character or block device is never replaced (an intended difference: BIND on Linux renames its zone over /dev/null when /dev takes a file;
         * on FreeBSD devfs takes none).  It fails as it fails in BIND 9.20 on FreeBSD, with the error devfs gives the temporary file there
         * (EOPNOTSUPP, BIND: "unexpected error"), on every system.  The path itself is looked at: a symbolic link to a device is replaced, as in BIND */
        struct stat ost;
        if (dfd >= 0 && fstatat(dfd, outbase, &ost, AT_SYMLINK_NOFOLLOW) == 0 && (S_ISCHR(ost.st_mode) || S_ISBLK(ost.st_mode))) {
            g_out_errno = EOPNOTSUPP;
            close(dfd);
            dfd = -1;
        }
        for (int tries = 0; dfd >= 0 && tries < 16 && outfd < 0; tries++) {
            uint8_t rb[4] = { 0 };
            (void)RAND_bytes(rb, sizeof(rb));
            snprintf(g_out.tmp, sizeof(g_out.tmp), ".kzsign-%ld-%02x%02x%02x%02x.tmp", (long)getpid(), rb[0], rb[1], rb[2], rb[3]);
            outfd = openat(dfd, g_out.tmp, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (outfd < 0 && errno != EEXIST) break;
        }
        if (dfd >= 0 && outfd < 0) g_out_errno = errno;
        if (outfd >= 0) {
            g_out.dfd = dfd;
            g_out.pending = true;
            /* BIND: mode 0666 less the umask, whatever the path held before (it is replaced) */
            if (fchmod(outfd, 0666 & ~umask_read()) < 0) die("%s: %s", outfile, strerror(errno));
        }
        if (g_out_errno == 0 && outfd < 0) g_out_errno = EIO;
    }
    /* the input is read here */
    size_t inlen = 0;
    char *in = read_path_all(zonefile, SZ_FILE_MAX, &inlen);
    if (!in) die("failed loading zone from '%s': %s", zonefile, strerror(errno));
    preload_includes(in, inlen, zone);
    FILE *out = NULL;
    char *membuf = NULL;
    size_t memlen = 0;
    if (out_stdout || outfd < 0) {
        out = open_memstream(&membuf, &memlen);                 /* (outfd < 0: nothing is written to it; the first record ends the run with g_out_errno) */
    } else {
        out = fdopen(outfd, "w+");
        static char outbuf[1 << 16];
        if (out) setvbuf(out, outbuf, _IOFBF, sizeof(outbuf));
    }
    if (!out) die("%s: %s", outfile, strerror(errno));
    (void)fflush(stdout);
    int rwfds[3], nrw = 0;
    if (outfd >= 0) rwfds[nrw++] = outfd;
    for (int f = 0; f < 2; f++) if (g_ds.fd[f] >= 0) rwfds[nrw++] = g_ds.fd[f];
    const int wr[2] = { 1, 2 };
    struct timespec t_run0;
    clock_gettime(CLOCK_MONOTONIC, &t_run0);
    char hdr_time[80] = "";                                    /* the local time, asked before the sandbox (it reads the time zone file) */
    {
        time_t tnow = time(NULL);
        struct tm tmv, *tmp = localtime_r(&tnow, &tmv);
        if (!tmp || strftime(hdr_time, sizeof(hdr_time), "%a %b %e %H:%M:%S %Y", tmp) == 0) hdr_time[0] = '\0';
    }
    uint32_t date_base = 0;                                    /* -N date: the date of `now` in the local time zone, as BIND takes it (asked here for the same reason) */
    {
        time_t tdate = (time_t)now;
        struct tm tmd;
        if (localtime_r(&tdate, &tmd)) date_base = (uint32_t)((tmd.tm_year + 1900) * 1000000 + (tmd.tm_mon + 1) * 10000 + tmd.tm_mday * 100);
    }
    const char *sandbox = enter_sandbox(rwfds, (size_t)nrw, wr, 2, dfd, g_kdfd, g_dsfd);

    zone_arena_t arena;
    load_zone_input(in, inlen, zone, &arena, zonefile);
    zs_params_t p;
    memset(&p, 0, sizeof(p));
    p.keys = g_keys;
    p.nkeys = g_nkeys;
    /* BIND main(): loadzonekeys() before the keys named with -S or no key argument (-k keys only).  The keys of --keys-fd are keys named, as key arguments are: the
     * signer names its keys so, and the private keys of the other DNSKEYs of the zone are not looked for in the key directory */
    p.zone_keys_first = opt_S || (nkeyargs == 0 && keys_fd < 0);
    p.keys_distinct = keys_fd >= 0;                            /* a key of the descriptor is its text, not the name of a file: two of them may have the same key tag */
    p.key_error = key_failed ? key_error : NULL;
    p.smart = opt_S;
    p.repo = g_repo;
    p.nrepo = g_nrepo;
    p.sync_cdnskey = sync_cdnskey;
    p.sync_digests = sync_digests;
    if (g_kdfd >= 0) { p.keyload = keyload_dir; p.keyload_error = &g_keyload_error; p.keyfind = keyfind_dir; }
    p.remove_orphans = opt_R;
    p.remove_inactive = opt_Q;
    p.dnskey_ttl_set = have_keyttl;
    p.dnskey_ttl = keyttl;
    p.mode = opt_z ? ZS_MODE_CSK : opt_x ? ZS_MODE_SPLIT : ZS_MODE_DEFAULT;
    p.no_check = opt_P;
    p.now = (uint32_t)now;
    p.inception = starttime;
    p.expiration = endtime;
    p.dnskey_expiration = dnskey_endtime;
    p.jitter = jitter;
    p.refresh = (uint32_t)cycle;
    p.serial_mode = smode;
    p.nsec3 = nsec3;
    p.optout = optout;
    p.optout_set = have_optout;
    p.iter_set = have_iter;
    p.update_chain = opt_u;
    memcpy(p.salt, salt, salt_len);
    p.salt_len = (uint8_t)salt_len;
    p.iterations = (uint16_t)iterations;
    p.zonemd = zonemd;
    p.serial_date_base = date_base;
    p.maxttl_set = have_maxttl;
    p.maxttl = maxttl;
    p.verify_new = opt_a;
    p.generate_ds = opt_g;
    if (opt_g) p.dsload = dsload_dir;
    p.sign_flags = det ? DNSSEC_SIGN_DETERMINISTIC : 0;
    p.threads = nloops;
    p.no_reuse = noreuse;
    sink_ctx_t sc = { .out = out, .dnssec_only = opt_D, .smart = opt_S, .zonemd = zonemd != 0 };
    zmf_init(&sc.w, out, fmt_full, opt_D);
    char *vbuf = NULL;
    size_t vlen = 0;
    if (opt_D) {
        FILE *vf = open_memstream(&vbuf, &vlen);
        if (!vf) die("out of memory");
        zmf_init(&sc.wv, vf, false, false);
        sc.have_wv = true;
    }
    if (hdr_time[0]) fprintf(out, "; File written on %s\n", hdr_time);        /* the two lines BIND writes first (print_time(), print_version()) */
    fprintf(out, "; %s version %s\n", g_prog, KARIDNS_VERSION);

    zs_sink_t sk = { sink_rrset, sink_line, sink_warn, &sc, sink_dskey, info_line };
    zs_stats_t st;
    char err[SZ_ERR];
    struct timespec t_sign0, t_sign1;
    clock_gettime(CLOCK_MONOTONIC, &t_sign0);
    g_ds.keyset_ttl = 0;
    if (zs_sign_zone(&arena, zone, &p, &sk, &st, err, sizeof(err)) != 0) die("%s", err);
    if (zmf_finish(&sc.w) != 0) die("%s: %s", outfile, strerror(errno));
    zmf_free(&sc.w);
    if (sc.have_wv) {
        if (zmf_finish(&sc.wv) != 0 || fflush(sc.wv.f) != 0) die("out of memory");
        fclose(sc.wv.f);
        zmf_free(&sc.wv);
    }
    clock_gettime(CLOCK_MONOTONIC, &t_sign1);
    if (fflush(out) != 0 || ferror(out)) die("%s: %s", outfile, strerror(errno));
    zone_arena_destroy(&arena);
    memset(&arena, 0, sizeof(arena));
    free(in);

    /* the second reading: the text that was written, parsed again */
    int verified = -1;
    zv_stats_t vs;
    memset(&vs, 0, sizeof(vs));
    bool vfailed = false;
    if (!opt_P) {
        size_t olen;
        char *obuf;
        if (sc.have_wv) {
            olen = vlen;
            obuf = malloc(olen + 1);
            if (!obuf) die("out of memory");
            memcpy(obuf, vbuf, olen);
        } else if (out_stdout) {
            olen = memlen;
            obuf = malloc(olen + 1);
            if (!obuf) die("out of memory");
            memcpy(obuf, membuf, olen);
        } else {
            struct stat sb;
            if (fstat(outfd, &sb) < 0) die("%s: %s", outfile, strerror(errno));
            olen = (size_t)sb.st_size;
            obuf = malloc(olen + 1);
            if (!obuf) die("out of memory");
            size_t got = 0;
            while (got < olen) {
                ssize_t r = pread(outfd, obuf + got, olen - got, (off_t)got);
                if (r <= 0) die("%s: cannot be read back", outfile);
                got += (size_t)r;
            }
        }
        obuf[olen] = '\0';
        zone_arena_t va;
        load_zone_text(obuf, olen, zone, &va, outfile);
        zv_params_t vp = { .now = (uint32_t)now, .ignore_kskflag = opt_z, .keyset_kskonly = opt_x, .zonemd = zonemd != 0, .strict = strict, .info = info_line };
        int vr = zv_verify_zone(&va, zone, &vp, report_cb, NULL, &vs, err, sizeof(err));
        if (vr < 0) die("%s", err);
        verified = vr == 0 ? 1 : 0;
        vfailed = vr != 0;
        zone_arena_destroy(&va);
        free(obuf);
        if (vfailed) fprintf(out_stdout ? stderr : stdout, "Zone verification failed (failure)\n");
    }
    if (out_stdout) {
        fclose(out);                                    /* BIND writes the zone to standard output whether it verified or not */
        fwrite(membuf, 1, memlen, stdout);
        free(membuf);
    } else if (vfailed) {
        (void)fclose(out);                              /* BIND removes the temporary file: the output path keeps what it had */
        sign_cleanup();
    } else {
        if (fsync(outfd) < 0) die("%s: %s", outfile, strerror(errno));
        if (fclose(out) != 0) die("%s: %s", outfile, strerror(errno));
        if (renameat(dfd, g_out.tmp, dfd, outbase) < 0) die("failed to rename temp file to %s: %s", outfile, isc_errno_text(errno));
        g_out.pending = false;
        if (fsync(dfd) < 0 && errno != EINVAL) warnf("%s: the directory could not be flushed: %s", outdir, strerror(errno));
        if (g_json) {
            printf("{\"serial\":%u,\"serial_old\":%u,\"min_expire\":%u,\"rrsets_signed\":%zu,\"signatures\":{\"new\":%zu,\"kept\":%zu,\"dropped\":%zu},"
                   "\"chain_records\":%zu,\"duplicates\":%zu,\"ttl_mismatches\":%zu,\"verified\":%s,\"sandbox\":\"%s\"}\n",
                   st.serial_new, st.serial_old, st.earliest_expiration, st.rrsets_signed, st.sigs_new, st.sigs_kept, st.sigs_dropped, st.nsec_records, st.duplicates,
                   st.ttl_mismatches, verified < 0 ? "null" : (verified ? "true" : "false"), sandbox);
        } else {
            printf("%s\n", outfile);
        }
    }
    if (opt_t) {
        FILE *o = out_stdout ? stderr : stdout;
        struct timespec t_end;
        clock_gettime(CLOCK_MONOTONIC, &t_end);
        uint64_t sign_us = (uint64_t)(t_sign1.tv_sec - t_sign0.tv_sec) * 1000000u + (uint64_t)((t_sign1.tv_nsec - t_sign0.tv_nsec) / 1000), run_us = (uint64_t)(t_end.tv_sec - t_run0.tv_sec) * 1000000u + (uint64_t)((t_end.tv_nsec - t_run0.tv_nsec) / 1000);
        fprintf(o, "Signatures generated:               %10zu\n", st.sigs_new);
        fprintf(o, "Signatures retained:                %10zu\n", st.sigs_kept);
        fprintf(o, "Signatures dropped:                 %10zu\n", st.sigs_dropped);
        fprintf(o, "Signatures successfully verified:   %10zu\n", st.sigs_verified);
        fprintf(o, "Signatures unsuccessfully verified: %10zu\n", st.sigs_verify_failed);
        fprintf(o, "Signing time in seconds:           %7u.%03u\n", (unsigned)(sign_us / 1000000), (unsigned)((sign_us / 1000) % 1000));
        if (sign_us > 0) { uint64_t sig_ms = (uint64_t)st.sigs_new * 1000000000u / sign_us; fprintf(o, "Signatures per second:             %7u.%03u\n", (unsigned)sig_ms / 1000, (unsigned)sig_ms % 1000); }
        fprintf(o, "Runtime in seconds:                %7u.%03u\n", (unsigned)(run_us / 1000000), (unsigned)((run_us / 1000) % 1000));
    }
    sign_stdout_flush();
    sign_cleanup();
    free(zone);
    free(outdir);
    free(defout);
    return vfailed ? 1 : 0;
}

static int cmd_verify(int argc, char **argv) {
    static const struct option lo[] = { {"now", 1, 0, 'n'}, {"json", 0, 0, 'j'}, {"strict", 0, 0, 's'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    bool json = false, have_now = false, vx = false, vz = false, vq = false, vstrict = false;
    uint32_t now = 0;
    const char *origin_arg = NULL, *classname = NULL, *infmt = NULL;
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "+c:E:hI:J:m:o:qv:Vxz", lo, NULL)) != -1) {
        char *endp;
        switch (c) {
        case 'c': classname = optarg; break;
        case 'E': die("-E: OpenSSL engines (HSM) are not supported: the keys are files (docs/karidns-signzone.md)");
        case 'I': infmt = optarg; break;
        case 'J': die("-J: journals are not supported");
        case 'm': break;
        case 'o': origin_arg = optarg; break;
        case 'q': vq = true; break;
        case 'v': (void)strtol(optarg, &endp, 0); if (*endp != '\0') die("verbose level must be numeric"); break;
        case 'V': printf("%s %s\n", g_prog, KARIDNS_VERSION); return 0;
        case 'x': vx = true; break;
        case 'z': vz = true; break;
        case 'n': { bool set; now = parse_now(optarg, &set); have_now = true; break; }
        case 'j': json = true; break;
        case 's': vstrict = true; break;
        case 'h': verify_usage(stdout); return 0;
        case '?':
        default:
            if (optopt) fprintf(stderr, "%s: invalid argument -%c\n", g_prog, optopt);
            verify_usage(stderr);
            exit(1);
        }
    }
    if (argc - optind < 1) { verify_usage(stderr); exit(1); }
    if (classname && strcasecmp(classname, "IN") != 0) die("unknown class %s", classname);
    if (infmt && strcasecmp(infmt, "text") != 0) die("unknown file format: %s", infmt);
    const char *file = argv[optind];
    const char *fbase = strrchr(file, '/');
    fbase = fbase ? fbase + 1 : file;
    const char *origin = origin_arg ? origin_arg : fbase;
    if (!have_now) now = (uint32_t)time(NULL);
    char *zone = zone_norm(origin);
    process_init();
    size_t len = 0;
    char *text = read_path_all(file, SZ_FILE_MAX, &len);
    if (!text) die("failed loading zone from '%s': %s", file, strerror(errno));
    if (!vq && !json) printf("Loading zone '%s' from file '%s'\n\n", origin, file);
    (void)fflush(stdout);
    preload_includes(text, len, zone);
    const int wr[2] = { 1, 2 };
    const char *sandbox = enter_sandbox(NULL, 0, wr, 2, -1, -1, -1);
    zone_arena_t arena;
    load_zone_input(text, len, zone, &arena, file);
    g_infof = (vq || json) ? NULL : stdout;
    zv_params_t vp = { .now = now, .ignore_kskflag = vz, .keyset_kskonly = vx, .zonemd = vstrict, .strict = vstrict, .info = info_line };
    zv_stats_t vs;
    char err[SZ_ERR];
    int r = zv_verify_zone(&arena, zone, &vp, report_cb, NULL, &vs, err, sizeof(err));
    if (r < 0) die("%s", err);
    if (json)
        printf("{\"verified\":%s,\"errors\":%zu,\"rrsets\":%zu,\"signatures\":%zu,\"signatures_ok\":%zu,\"chain_records\":%zu,\"nsec3\":%s,\"opt_out\":%s,\"zonemd\":%s,\"sandbox\":\"%s\"}\n",
               r == 0 ? "true" : "false", vs.errors, vs.rrsets, vs.rrsigs, vs.rrsigs_ok, vs.chain_records, vs.nsec3 ? "true" : "false", vs.optout ? "true" : "false",
               vs.zonemd ? "true" : "false", sandbox);
    zone_arena_destroy(&arena);
    free(text);
    free(zone);
    return r == 0 ? 0 : 1;
}

/* A test of the sandbox: after entering it, opening a file by path must fail (ECAPMODE); prints what happened.  Exit 0 only when the sandbox holds. */
static int cmd_selftest_sandbox(void) {
    process_init();
    (void)fflush(stdout);
    const int wr[2] = { 1, 2 };
    const char *sb = enter_sandbox(NULL, 0, wr, 2, -1, -1, -1);
    int fd = open("/etc/passwd", O_RDONLY);
    int e = errno;
    if (fd >= 0) close(fd);
    printf("sandbox=%s open=%s\n", sb, fd >= 0 ? "allowed" : strerror(e));
    uint8_t b[16];
    if (RAND_bytes(b, sizeof(b)) != 1) { printf("random=failed\n"); return 1; }
    printf("random=ok\n");
    return strcmp(sb, "capsicum") == 0 && fd < 0 ? 0 : 3;
}

/* a descriptor 0, 1 or 2 that is closed (`0<&-`, `1>&-`) is filled with /dev/null before anything is opened: otherwise the first open() (the directory of the output, the temporary
 * file) would get that number, and enter_sandbox() closes 0 and limits 1 and 2 to write-only */
static void fill_std_fds(void) {
    for (int fd = 0; fd < 3; fd++) {
        if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF) continue;
        int n = open("/dev/null", O_RDWR);
        if (n >= 0 && n != fd) { (void)dup2(n, fd); (void)close(n); }
    }
}

static int run_command(int argc, char **argv) {
    /* the zone is read as dnssec-signzone and dnssec-verify read it: BIND's check of the NSEC3 owner is a check-names rule of named and
     * named-checkzone (master.c DNS_MASTER_CHECKNAMES), which these tools do not turn on (measured: dnssec-verify 9.20.31 takes such an owner) */
    zrows_nsec3_owner_check = false;
    if (argc < 2) { usage(stderr); return 1; }
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) { usage(stdout); return 0; }
    if (strcmp(cmd, "--version") == 0) { printf("karidns-signzone %s\n", KARIDNS_VERSION); return 0; }
    if (strcmp(cmd, "keygen") == 0) return cmd_keygen(argc - 1, argv + 1);
    if (strcmp(cmd, "dsfromkey") == 0) return cmd_dsfromkey(argc - 1, argv + 1);
    if (strcmp(cmd, "sign") == 0) return cmd_sign(argc - 1, argv + 1);
    if (strcmp(cmd, "verify") == 0) return cmd_verify(argc - 1, argv + 1);
    if (strcmp(cmd, "selftest-sandbox") == 0) return cmd_selftest_sandbox();
    if (strcmp(cmd, "key") == 0) {
        if (argc < 3) usage_error("key needs import, export or dnskey");
        if (strcmp(argv[2], "import") == 0) return cmd_key_import(argc - 2, argv + 2);
        if (strcmp(argv[2], "export") == 0) return cmd_key_export(argc - 2, argv + 2);
        if (strcmp(argv[2], "dnskey") == 0) return cmd_key_dnskey(argc - 2, argv + 2);
        usage_error("key needs import, export or dnskey");
    }
    usage_error("unknown command \"%s\"", cmd);
}

int main(int argc, char **argv) {
    fill_std_fds();
    int rc = run_command(argc, argv);
    /* What a command wrote to standard output has to be there.  fflush() alone does not say it: a long output is written while it is printed, and when such a write failed the
     * buffer is empty and fflush() succeeds; the error stays in ferror() */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "%s: fatal: standard output: write error\n", g_prog);
        if (rc == 0) rc = 1;
    }
    return rc;
}
