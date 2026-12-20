/*
 * karidns_signzone.c - karidns-signzone: KariDNS's own DNSSEC zone signer (docs/karidns-signzone.md).
 *
 *   karidns-signzone keygen [options] <zone>             a new key (BIND "Private-key-format" text, the form cryptokeys.content has)
 *   karidns-signzone key import [options] <K*.private> [<K*.key>]    a BIND key file -> the content text
 *   karidns-signzone key export [options] <zone> <content-file|->    the content text -> K<zone>.+aaa+ttttt.key / .private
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
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_dnssec.h"
#include "dns_zone_dnssec_verify.h"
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
    fprintf(stderr, "%s: ", g_prog);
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
    exit(2);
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
"  keygen [-a ALG] [-b BITS] [--ksk | --zsk] [--avoid ALG+TAG,...|@FILE] [--dir DIR] [--json] <zone>\n"
"      a new key; the key text on standard output (or K<zone>.+aaa+ttttt.key/.private in DIR).  ALG: a number or an IANA name\n"
"      (RSASHA256, RSASHA512, ECDSAP256SHA256 (default), ECDSAP384SHA384, ED25519, ED448, MLDSA44)\n"
"  key import [--json] <K*.private> [<K*.key>]    BIND key file(s) to the key text (timing lines are dropped and listed on standard error)\n"
"  key export --flags 256|257 [--dir DIR] <zone> <key-text-file|->    the key text to K<zone>.+aaa+ttttt.key and .private\n"
"  dsfromkey [-2] [-4] [-A] <zone> [<file>|-]     DS records (SHA-256 type 2, default; SHA-384 type 4) of the key-signing (SEP) DNSKEY lines of <zone> in a file; -A: every non-revoked zone key\n"
"  sign [options] <zone> <in> <out>               sign the zone text <in> (- is standard input) into <out>\n"
"      keys:   --key FILE.private (flags from FILE.key)   --published-key FILE.key   --keys-fd N\n"
"      times:  --validity SECONDS (2592000)  --inception T  --expiration T  --refresh SECONDS  --jitter SECONDS  --now EPOCH\n"
"      chain:  --nsec (default) | --nsec3 [--salt HEX|-] [--iterations N] [--opt-out]\n"
"      other:  --mode csk|split  --serial keep|increment|unixtime|date  --zonemd sha384|sha512  --threads N  --no-reuse\n"
"              --no-verify  --json  --deterministic\n"
"  verify [--now EPOCH] [--json] <zone> <file>    check a signed zone (signatures, chain, ZONEMD)\n"
"  selftest-sandbox                               on FreeBSD: enter capability mode and check that a file cannot be opened by path (exit 0 when it holds)\n"
"  --version\n", f);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* small helpers                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

static void jstr(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') fprintf(f, "\\%c", c);
        else if (c == '\n') fputs("\\n", f);
        else if (c == '\t') fputs("\\t", f);
        else if (c < 0x20 || c >= 0x80) fprintf(f, "\\u%04x", c);     /* a byte >= 0x80 is no UTF-8 by itself: the JSON text stays valid UTF-8 */
        else fputc(c, f);
    }
    fputc('"', f);
}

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

static bool parse_time(const char *s, uint32_t *out) {
    if (dns_dnssec_time_from_text(s, out)) return true;
    return false;
}

/* A whole decimal number in 0..max: no sign, no space, no trailing text, no overflow.  false when it is not. */
static bool parse_uint(const char *s, uint64_t max, uint64_t *out) {
    if (!s || !isdigit((unsigned char)*s)) return false;
    char *e;
    errno = 0;
    unsigned long long v = strtoull(s, &e, 10);
    if (errno == ERANGE || *e != '\0' || v > max) return false;
    *out = v;
    return true;
}

static uint64_t opt_uint(const char *name, const char *s, uint64_t max) {
    uint64_t v;
    if (!parse_uint(s, max, &v)) usage_error("%s needs a whole number from 0 to %llu, not \"%s\"", name, (unsigned long long)max, s);
    return v;
}

static void print_hex_upper(FILE *f, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(f, "%02X", p[i]);
}

/* ---- base64 (RFC 4648 section 4): for the DNSKEY text of .key files ---- */
static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool b64_decode(const char *in, size_t n, uint8_t *out, size_t cap, size_t *olen) {
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0, pad = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isspace(c)) continue;
        if (c == '=') { pad++; continue; }
        if (pad) return false;
        int v = b64v(c);
        if (v < 0) return false;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return false;
            out[o++] = (uint8_t)(acc >> bits);
            acc &= (1u << bits) - 1;
        }
    }
    *olen = o;
    return true;
}

/* the first DNSKEY RR of a text: flags, protocol, algorithm, key (the RDATA in wire form), and its owner (in/out: the owner of the line before, RFC 1035 section 5.1, where a line starts with white space; "" before the first owner).  One RR on a line (the key may be split into
 * several words); a line that starts with ';' is a comment.  *next is where the text goes on. */
static bool dnskey_from_text(const char *text, size_t len, uint8_t *rdata, size_t cap, size_t *rlen, const char **next, char *owner, size_t ocap) {
    const char *p = text, *end = text + len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol) eol = end;
        const char *q = p;
        while (q < eol && isspace((unsigned char)*q)) q++;
        bool blank_owner = q > p;                       /* the line starts with white space: the owner of the line before (RFC 1035 section 5.1) */
        p = eol < end ? eol + 1 : end;
        if (q >= eol || *q == ';') continue;
        char line[8192];
        size_t ll = (size_t)(eol - q);
        if (ll >= sizeof(line)) ll = sizeof(line) - 1;
        memcpy(line, q, ll);
        line[ll] = '\0';
        char *tok[64], *save = NULL;
        int nt = 0;
        for (char *t = strtok_r(line, " \t\r", &save); t && nt < 64; t = strtok_r(NULL, " \t\r", &save)) tok[nt++] = t;
        int k = -1;
        for (int i = 0; i < nt; i++)
            if (strcasecmp(tok[i], "DNSKEY") == 0) { k = i; break; }
        if (owner && ocap && nt > 0 && !blank_owner && k != 0 && tok[0][0] != '$') snprintf(owner, ocap, "%s", tok[0]);       /* every line sets the owner, not only a DNSKEY */
        if (k < 0 || k + 4 >= nt) continue;
        char *e1, *e2, *e3;
        long fv = strtol(tok[k + 1], &e1, 10), pv = strtol(tok[k + 2], &e2, 10), av = strtol(tok[k + 3], &e3, 10);
        if (*e1 || *e2 || *e3 || fv < 0 || fv > 65535 || pv != 3 || av < 1 || av > 255) continue;
        char b64[8192];
        size_t bl = 0;
        for (int i = k + 4; i < nt; i++) {
            size_t tl = strlen(tok[i]);
            if (bl + tl >= sizeof(b64)) { bl = sizeof(b64); break; }
            memcpy(b64 + bl, tok[i], tl);
            bl += tl;
        }
        size_t kl = 0;
        if (bl >= sizeof(b64) || cap < 5 || !b64_decode(b64, bl, rdata + 4, cap - 4, &kl) || kl == 0) continue;
        rdata[0] = (uint8_t)(fv >> 8);
        rdata[1] = (uint8_t)fv;
        rdata[2] = 3;
        rdata[3] = (uint8_t)av;
        *rlen = 4 + kl;
        if (next) *next = p;
        return true;
    }
    return false;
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
    snprintf(out, cap, "K%s+%03u+%05u", zone, alg, tag);
}

static void report_key_warnings(const dns_dnssec_key_t *k) {
    if (k->warnings & DNSSEC_KEYW_RSA_SMALL) warnf("the RSA key has fewer than 2048 bits (RFC 8624 section 3.1 / RFC 9904 asks for more); it is accepted for migration");
    if (k->warnings & DNSSEC_KEYW_MLDSA_EXPANDED) warnf("the ML-DSA-44 key is in the 2560-octet expanded form: it signs, but it has no seed and cannot be written as Private-key-format v1.3");
    if (k->warnings & DNSSEC_KEYW_ALG_NOT_RECOMMENDED) warnf("algorithm %u is NOT RECOMMENDED for DNSSEC signing (IANA registry, RFC 9904); use 13, 15 or 8", k->algorithm);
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
static const char *enter_sandbox(const int *rw_fds, size_t nrw, const int *w_fds, size_t nw, int dir_fd, int key_dir_fd) {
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
    (void)close(STDIN_FILENO);                         /* what was to be read from it has been read */
    for (size_t i = 0; i < nw; i++) {
        cap_rights_init(&r, CAP_WRITE, CAP_FSTAT, CAP_SEEK);
        if (cap_rights_limit(w_fds[i], &r) < 0 && errno != EBADF) die("cap_rights_limit: %s", strerror(errno));
    }
    if (cap_enter() < 0 && errno != ENOSYS) die("cap_enter: %s", strerror(errno));
    return cap_sandboxed() ? "capsicum" : "none";
#else
    (void)rw_fds; (void)nrw; (void)w_fds; (void)nw; (void)dir_fd; (void)key_dir_fd;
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

/* K<zone>.+aaa+ttttt.key and .private in dir; the stem is returned in stem */
static void write_bind_files(const char *dir, const char *zone, const dns_dnssec_key_t *k, unsigned flags, const char *text, size_t tlen, char *stem, size_t stemcap) {
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k->pkey, k->algorithm, (uint16_t)flags, rd, sizeof(rd));
    if (rl == 0) die("the public key cannot be made");
    unsigned tag = dns_dnssec_key_tag(rd, rl);
    get_key_name(stem, stemcap, zone, k->algorithm, tag);
    char path[2048], pub[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
    zd_b64_encode(rd + 4, rl - 4, pub);
    char keytext[8192];
    int kl = snprintf(keytext, sizeof(keytext), "; This is a %s, keyid %u, for %s\n%s IN DNSKEY %u 3 %u %s\n", (flags & 1) ? "key-signing key" : "zone-signing key", tag, zone, zone,
                      flags, k->algorithm, pub);
    snprintf(path, sizeof(path), "%s/%s.private", dir, stem);
    if (write_file_new(path, text, tlen, 0600) < 0) die("%s: %s", path, strerror(errno));
    snprintf(path, sizeof(path), "%s/%s.key", dir, stem);
    if (write_file_new(path, keytext, (size_t)kl, 0644) < 0) die("%s: %s", path, strerror(errno));
}

static int cmd_keygen(int argc, char **argv) {
    static const struct option lo[] = { {"avoid", 1, 0, 'A'}, {"ksk", 0, 0, 'K'}, {"zsk", 0, 0, 'Z'}, {"dir", 1, 0, 'd'}, {"json", 0, 0, 'j'}, {"bits", 1, 0, 'b'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    int alg = DNSSEC_ALG_DEFAULT, bits = 0, c;
    unsigned flags = 256;
    const char *avoid = NULL, *dir = NULL;
    bool json = false;
    optind = 1;
    while ((c = getopt_long(argc, argv, "a:b:h", lo, NULL)) != -1) {
        switch (c) {
        case 'a': alg = parse_alg(optarg); if (alg < 0) usage_error("unknown algorithm \"%s\"", optarg); break;
        case 'b': bits = (int)opt_uint("-b", optarg, 65536); break;
        case 'A': avoid = optarg; break;
        case 'K': flags = 257; break;
        case 'Z': flags = 256; break;
        case 'd': dir = optarg; break;
        case 'j': json = true; break;
        case 'h': usage(stdout); return 0;
        default: usage_error("bad option");
        }
    }
    if (argc - optind != 1) usage_error("keygen needs one argument: the zone");
    char *avoid_text = NULL;
    if (avoid && avoid[0] == '@') {                        /* --avoid @FILE: the list is in a file (a zone has many keys of one algorithm and the command line is short) */
        size_t al = 0;
        avoid_text = read_path_all(avoid + 1, SZ_KEYS_MAX, &al);
        if (!avoid_text) die("%s: %s", avoid + 1, strerror(errno));
        avoid = avoid_text;
    }
    char *zone = zone_abs(argv[optind]);
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find((unsigned)alg);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE) die("algorithm %d cannot be used for new keys (8, 10, 13, 14, 15, 16 and 18 can)", alg);
    if (a->sign == DNSSEC_SIGN_WARN) warnf("algorithm %d (%s) is NOT RECOMMENDED for DNSSEC signing (IANA registry, RFC 9904)", alg, a->mnemonic);
    process_init();
    char err[SZ_ERR];
    dns_dnssec_key_t k;
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = 0;
    unsigned tag = 0;
    for (int tries = 0;; tries++) {
        if (tries >= 64) die("no key with a key tag outside the --avoid list after 64 tries");
        if (dns_dnssec_key_generate((uint8_t)alg, (unsigned)bits, &k, err, sizeof(err)) != 0) die("%s", err);
        rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, (uint16_t)flags, rd, sizeof(rd));
        if (rl == 0) die("the public key cannot be made");
        tag = dns_dnssec_key_tag(rd, rl);
        if (!avoided(avoid, k.algorithm, tag)) break;
        dns_dnssec_key_free(&k);
    }
    char *text = malloc(DNSSEC_KEY_TEXT_MAX);
    size_t tl = 0;
    if (!text) die("out of memory");
    if (dns_dnssec_key_write(&k, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err)) != 0) die("%s", err);
    char pub[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
    zd_b64_encode(rd, rl, pub);
    if (dir) {
        char stem[256];
        write_bind_files(dir, zone, &k, flags, text, tl, stem, sizeof(stem));
        if (json) {
            printf("{\"stem\":");
            jstr(stdout, stem);
            printf(",\"algorithm\":%u,\"tag\":%u,\"flags\":%u}\n", k.algorithm, tag, flags);
        } else {
            printf("%s\n", stem);
        }
    } else if (json) {
        printf("{\"algorithm\":%u,\"tag\":%u,\"flags\":%u,\"dnskey\":\"%s\",\"content\":", k.algorithm, tag, flags, pub);
        jstr(stdout, text);
        printf("}\n");
    } else {
        fwrite(text, 1, tl, stdout);
        fprintf(stderr, "key tag %u, algorithm %u, flags %u\n", tag, k.algorithm, flags);
    }
    free(avoid_text);
    OPENSSL_cleanse(text, DNSSEC_KEY_TEXT_MAX);
    free(text);
    dns_dnssec_key_free(&k);
    free(zone);
    return fflush(stdout) == 0 ? 0 : 1;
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
    if (dns_dnssec_key_parse(text, tl, NULL, &k, err, sizeof(err)) != 0) die("%s: %s", argv[optind], err);
    report_key_warnings(&k);
    /* flags and the check against the .key file */
    unsigned flags = 257;
    bool have_key_file = argc - optind == 2;
    uint8_t krd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t krl = 0;
    if (have_key_file) {
        size_t kl = 0;
        char *kt = read_path_all(argv[optind + 1], SZ_KEYS_MAX, &kl);
        if (!kt) die("%s: %s", argv[optind + 1], strerror(errno));
        if (!dnskey_from_text(kt, kl, krd, sizeof(krd), &krl, NULL, NULL, 0)) die("%s: no DNSKEY record", argv[optind + 1]);
        free(kt);
        flags = (unsigned)((krd[0] << 8) | krd[1]);
        if (krd[3] != k.algorithm) die("the .key file has algorithm %u, the private key %u", krd[3], k.algorithm);
    } else {
        warnf("no .key file: flags are taken as 257 (key-signing / CSK); pass the .key file to carry the real flags");
    }
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, (uint16_t)flags, rd, sizeof(rd));
    if (rl == 0) die("the public key cannot be made");
    if (have_key_file && (rl != krl || memcmp(rd, krd, rl) != 0)) die("the private key does not belong to the public key of the .key file");
    unsigned tag = dns_dnssec_key_tag(rd, rl);
    /* the file name says zone, algorithm and tag */
    const char *base = strrchr(argv[optind], '/');
    base = base ? base + 1 : argv[optind];
    char zone[256] = "";
    unsigned na, nt;
    if (base[0] == 'K') {
        const char *plus = strstr(base, ".+");
        if (plus && sscanf(plus + 2, "%u+%u", &na, &nt) == 2) {
            size_t zl = (size_t)(plus - base - 1) + 1;
            if (zl + 1 < sizeof(zone)) { memcpy(zone, base + 1, zl); zone[zl] = '\0'; }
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
        jstr(stdout, zone);
        printf(",\"content\":");
        jstr(stdout, out);
        printf("}\n");
    } else {
        fwrite(out, 1, ol, stdout);
    }
    OPENSSL_cleanse(text, tl);
    OPENSSL_cleanse(out, ol);
    free(text); free(out); free(dropped);
    dns_dnssec_key_free(&k);
    return fflush(stdout) == 0 ? 0 : 1;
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
    if (flags != 256 && flags != 257) usage_error("key export needs --flags 256 or 257");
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
    write_bind_files(dir, zone, &k, flags, out, ol, stem, sizeof(stem));
    if (json) {
        printf("{\"stem\":");
        jstr(stdout, stem);
        printf("}\n");
    } else {
        printf("%s\n", stem);
    }
    OPENSSL_cleanse(text, tl);
    OPENSSL_cleanse(out, sizeof(out));
    free(text);
    free(zone);
    dns_dnssec_key_free(&k);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* dsfromkey                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

/* the owner as a file writes it against the zone name: case-insensitive, "@" is the zone, a missing final dot is the same name */
static bool name_is(const char *own, const char *zone) {
    if (strcmp(own, "@") == 0) return true;
    size_t ol = strlen(own), zl = strlen(zone);
    if (ol > 0 && own[ol - 1] == '.') ol--;
    if (zl > 0 && zone[zl - 1] == '.') zl--;
    return ol == zl && strncasecmp(own, zone, ol) == 0;
}

static int cmd_dsfromkey(int argc, char **argv) {
    bool d2 = false, d4 = false, all = false;
    int c;
    optind = 1;
    while ((c = getopt(argc, argv, "12A4h")) != -1) {
        switch (c) {
        case '1': die("DS digest type 1 (SHA-1) is refused: MUST NOT be used for a new DS (RFC 9904 table 3)");
        case '2': d2 = true; break;
        case 'A': all = true; break;
        case '4': d4 = true; break;
        case 'h': usage(stdout); return 0;
        default: usage_error("bad option");
        }
    }
    if (!d2 && !d4) d2 = true;
    if (argc - optind < 1 || argc - optind > 2) usage_error("dsfromkey needs the zone and, optionally, a file with DNSKEY records");
    char *zone = zone_abs(argv[optind]);
    uint8_t owner[256];
    long ol = write_uncompressed_name(owner, 0, sizeof(owner), zone);
    if (ol < 0) die("the zone name is not a domain name");
    size_t tl = 0;
    char *text = read_path_all(argc - optind == 2 ? argv[optind + 1] : "-", SZ_KEYS_MAX, &tl);
    if (!text) die("%s", strerror(errno));
    const char *p = text, *end = text + tl;
    char own[512] = "";
    int found = 0, matched = 0;
    while (p < end) {
        uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX + 8];
        size_t rl = 0;
        const char *next = end;
        if (!dnskey_from_text(p, (size_t)(end - p), rd, sizeof(rd), &rl, &next, own, sizeof(own))) break;
        p = next;
        /* as BIND 9.20 dnssec-dsfromkey -f (measured): only the DNSKEY RRs of the zone name; no DS for a key with the Zone Key bit clear or the REVOKE bit
         * set (RFC 4034 section 2.1.1, RFC 5011 section 2.1: such a key is no trust anchor); a key without the SEP flag only with -A */
        if (own[0] && !name_is(own, zone)) continue;
        matched++;
        unsigned kfl = (unsigned)((rd[0] << 8) | rd[1]);
        if (!(kfl & ZD_KEYFLAG_ZONE) || (kfl & ZD_KEYFLAG_REVOKE)) continue;
        if (!(kfl & ZD_KEYFLAG_SEP) && !all) continue;
        found++;
        unsigned tag = dns_dnssec_key_tag(rd, rl);
        for (int t = 0; t < 2; t++) {
            int dt = t == 0 ? 2 : 4;
            if ((dt == 2 && !d2) || (dt == 4 && !d4)) continue;
            uint8_t dg[DNSSEC_DS_DIGEST_MAX];
            size_t dl = 0;
            if (dns_dnssec_ds_digest(owner, (size_t)ol, rd, rl, dt, dg, sizeof(dg), &dl) != 0) die("the DS digest cannot be computed");
            printf("%s IN DS %u %u %d ", zone, tag, rd[3], dt);
            print_hex_upper(stdout, dg, dl);
            putchar('\n');
        }
    }
    if (!matched) die("no DNSKEY record for %s found", zone);
    if (!found) die("no DS made: the DNSKEY records of %s are revoked, are no zone keys or have no SEP flag (-A: keys without the SEP flag too)", zone);
    free(text);
    free(zone);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the zone in, the zone out                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
    FILE *out;
    bool werr;
    bool quiet;
} sink_ctx_t;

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
        fputs(owner, s->out);
        fputc(' ', s->out);
        fwrite(p, 1, ll, s->out);
        fputc('\n', s->out);
        p += ll + (eol ? 1 : 0);
    }
    free(lines);
    return ferror(s->out) ? -1 : 0;
}

static int sink_line(void *ud, const char *str, size_t len) {
    sink_ctx_t *s = ud;
    fwrite(str, 1, len, s->out);
    return ferror(s->out) ? -1 : 0;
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

static char *key_sibling(const char *path, const char *ext) {
    size_t n = strlen(path);
    const char *dot = strrchr(path, '.');
    size_t stem = dot && strcmp(dot, ".private") == 0 ? (size_t)(dot - path) : n;
    char *r = malloc(stem + strlen(ext) + 1);
    if (!r) die("out of memory");
    memcpy(r, path, stem);
    strcpy(r + stem, ext);
    return r;
}

static uint32_t g_now;                      /* the clock, for the timing metadata of key files */
static int g_kdfd = -1;                     /* the key directory (-K) */
static const char *g_keyzone;               /* the zone name of the key file names */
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

static void sign_cleanup(void) {
    if (g_out.pending) {
        (void)unlinkat(g_out.dfd, g_out.tmp, 0);
        g_out.pending = false;
    }
    for (size_t i = 0; i < g_nkeys; i++) { zs_key_clear(&g_keys[i]); dns_dnssec_key_free(&g_pk[i]); }
    g_nkeys = 0;
    for (size_t i = 0; i < g_ndirpk; i++) dns_dnssec_key_free(&g_dirpk[i]);
    g_ndirpk = 0;
}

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
static bool try_key_file(unsigned alg, unsigned tag, const uint8_t *rd, size_t rl, unsigned flags, dns_dnssec_key_t *k, dns_dnssec_keymeta_t *meta) {
    char name[600];
    snprintf(name, sizeof(name), "K%s+%03u+%05u.private", g_keyzone, alg, tag);
    int fd = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    size_t tl = 0;
    char *text = read_fd_all(fd, SZ_KEYS_MAX, &tl);
    close(fd);
    if (!text) return false;
    char err[SZ_ERR];
    bool ok = dns_dnssec_key_parse(text, tl, NULL, k, err, sizeof(err)) == 0;
    dns_dnssec_keymeta_parse(text, tl, meta);
    OPENSSL_cleanse(text, tl);
    free(text);
    if (!ok) { warnf("%s: %s", name, err); return false; }
    uint8_t mine[DNSSEC_DNSKEY_RDATA_MAX];
    size_t ml = dns_dnssec_dnskey_rdata(k->pkey, k->algorithm, (uint16_t)flags, mine, sizeof(mine));
    if (k->algorithm != alg || ml != rl || memcmp(mine + 4, rd + 4, rl - 4) != 0) {         /* (the flags may differ: the key is the key by its public part) */
        warnf("%s: it is not the key of the DNSKEY of the zone", name);
        dns_dnssec_key_free(k);
        return false;
    }
    return true;
}

static bool keyload_dir(void *ud, uint8_t alg, uint16_t tag, const uint8_t *rd, size_t rl, zs_key_t *out) {
    (void)ud;
    if (g_kdfd < 0 || g_ndirpk >= ZS_MAX_KEYS) return false;
    unsigned flags = (unsigned)rd[0] << 8 | rd[1];
    dns_dnssec_key_t *k = &g_dirpk[g_ndirpk];
    dns_dnssec_keymeta_t meta;
    bool found = try_key_file(alg, tag, rd, rl, flags, k, &meta);
    if (!found && (flags & ZD_KEYFLAG_REVOKE)) {
        /* BIND: a revoked key whose file is not there may have been revoked by named: the file of the key as it was before (dns_dnssec_keylistfromrdataset) */
        uint8_t un[DNSSEC_DNSKEY_RDATA_MAX];
        memcpy(un, rd, rl);
        un[0] = (uint8_t)((flags & ~(unsigned)ZD_KEYFLAG_REVOKE) >> 8);
        un[1] = (uint8_t)(flags & ~(unsigned)ZD_KEYFLAG_REVOKE);
        found = try_key_file(alg, dns_dnssec_key_tag(un, rl), rd, rl, flags, k, &meta);
    }
    if (!found) return false;
    report_key_warnings(k);
    char err[SZ_ERR];
    if (!zs_key_init(out, k->pkey, k->algorithm, (uint16_t)flags, NULL, 0, true, true, err, sizeof(err))) { warnf("%s", err); dns_dnssec_key_free(k); return false; }
    out->inactive = !dns_dnssec_keymeta_active(&meta, g_now);
    g_ndirpk++;
    return true;
}

/* The key file of a key that a signature of the input names (BIND keythatsigned()): K<zone>+aaa+ttttt.key says what the key is, the .private file next to it that it is not only a public key */
static bool keyfind_dir(void *ud, uint8_t alg, uint16_t tag, uint8_t *rdata, size_t *rdlen, bool *has_private, bool *active) {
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
    uint8_t krd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t krl = 0;
    bool ok = dnskey_from_text(kt, kl, krd, sizeof(krd), &krl, NULL, NULL, 0) && krd[3] == alg && dns_dnssec_key_tag(krd, krl) == tag;
    dns_dnssec_keymeta_t meta;
    dns_dnssec_keymeta_parse(kt, kl, &meta);
    free(kt);
    if (!ok) return false;
    memcpy(rdata, krd, krl);
    *rdlen = krl;
    snprintf(name, sizeof(name), "K%s+%03u+%05u.private", g_keyzone, alg, tag);
    int pf = openat(g_kdfd, name, O_RDONLY | O_CLOEXEC);
    *has_private = pf >= 0;
    if (pf >= 0) {                                      /* the metadata of the private file win (a .key file has them as comments too) */
        size_t pl = 0;
        char *pt = read_fd_all(pf, SZ_KEYS_MAX, &pl);
        close(pf);
        if (pt) { dns_dnssec_keymeta_parse(pt, pl, &meta); OPENSSL_cleanse(pt, pl); free(pt); }
    }
    *active = dns_dnssec_keymeta_active(&meta, g_now);
    return true;
}

static void add_private_key(const char *text, size_t tl, unsigned flags, bool active, bool published, const char *what) {
    if (g_nkeys >= ZS_MAX_KEYS) die("more than %d keys", ZS_MAX_KEYS);
    dns_dnssec_keymeta_t meta;
    dns_dnssec_keymeta_parse(text, tl, &meta);
    char err[SZ_ERR];
    if (dns_dnssec_key_parse(text, tl, NULL, &g_pk[g_nkeys], err, sizeof(err)) != 0) die("%s: %s", what, err);
    report_key_warnings(&g_pk[g_nkeys]);
    if (!zs_key_init(&g_keys[g_nkeys], g_pk[g_nkeys].pkey, g_pk[g_nkeys].algorithm, (uint16_t)flags, NULL, 0, active, published, err, sizeof(err))) die("%s: %s", what, err);
    g_keys[g_nkeys].inactive = !dns_dnssec_keymeta_active(&meta, g_now);
    g_nkeys++;
}

/* the records of --keys-fd: "FLAGS ACTIVE PUBLISHED LENGTH\n" then LENGTH octets of key text, then an optional LF */
static void load_keys_fd(int fd) {
    size_t n = 0;
    char *b = read_fd_all(fd, SZ_KEYS_MAX, &n);
    if (!b) die("the key descriptor %d cannot be read: %s", fd, strerror(errno));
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
        add_private_key(b + start, len, f, a != 0, p != 0 || a != 0, "the key descriptor");
        i = start + len;
        if (i < n && b[i] == '\n') i++;
    }
    OPENSSL_cleanse(b, n);
    free(b);
}

static int cmd_sign(int argc, char **argv) {
    enum { O_KEY = 1000, O_PUBKEY, O_KEYSFD, O_VALIDITY, O_INCEPTION, O_EXPIRATION, O_REFRESH, O_JITTER, O_NOW, O_NSEC, O_NSEC3, O_SALT, O_ITER, O_OPTOUT, O_MODE,
           O_SERIAL, O_ZONEMD, O_THREADS, O_NOREUSE, O_NOVERIFY, O_JSON, O_DET, O_QUIET };
    static const struct option lo[] = {
        {"key", 1, 0, O_KEY}, {"published-key", 1, 0, O_PUBKEY}, {"keys-fd", 1, 0, O_KEYSFD}, {"validity", 1, 0, O_VALIDITY}, {"inception", 1, 0, O_INCEPTION},
        {"expiration", 1, 0, O_EXPIRATION}, {"refresh", 1, 0, O_REFRESH}, {"jitter", 1, 0, O_JITTER}, {"now", 1, 0, O_NOW}, {"nsec", 0, 0, O_NSEC}, {"nsec3", 0, 0, O_NSEC3},
        {"salt", 1, 0, O_SALT}, {"iterations", 1, 0, O_ITER}, {"opt-out", 0, 0, O_OPTOUT}, {"mode", 1, 0, O_MODE}, {"serial", 1, 0, O_SERIAL}, {"zonemd", 1, 0, O_ZONEMD},
        {"threads", 1, 0, O_THREADS}, {"no-reuse", 0, 0, O_NOREUSE}, {"no-verify", 0, 0, O_NOVERIFY}, {"json", 0, 0, O_JSON}, {"deterministic", 0, 0, O_DET},
        {"quiet", 0, 0, O_QUIET}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    keyfiles_t kf = {0}, pubkf = {0};
    int keys_fd = -1;
    uint64_t validity = 2592000;
    bool have_inc = false, have_exp = false, have_validity = false, have_refresh = false, have_now = false;
    uint32_t inception = 0, expiration = 0, now = 0, refresh = 0, jitter = 0;
    bool nsec3 = false, optout = false, noreuse = false, noverify = false, json = false, det = false, quiet = false;
    uint8_t salt[255];
    size_t salt_len = 0;
    unsigned long iterations = 0;
    bool have_iter = false, have_optout = false, update_chain = false;
    zs_mode_t mode = ZS_MODE_DEFAULT;
    zs_serial_mode_t smode = ZS_SERIAL_KEEP;
    int zonemd = 0;
    unsigned threads = 1;
    int c;
    optind = 1;
    const char *keydir = ".";
    bool have_keyttl = false;
    uint32_t keyttl = 0;
    bool opt_R = false, opt_Q = false;
    while ((c = getopt_long(argc, argv, "hk:xzPK:T:RQ3:H:Au", lo, NULL)) != -1) {
        switch (c) {
        case 'R': opt_R = true; break;
        case 'Q': opt_Q = true; break;
        case 'K': keydir = optarg; break;
        case 'T': keyttl = (uint32_t)opt_uint("-T", optarg, 0x7FFFFFFFu); have_keyttl = true; break;
        case O_KEY: kf_add(&kf, optarg, false); break;
        case 'k': kf_add(&kf, optarg, true); break;
        case 'x': mode = ZS_MODE_SPLIT; break;
        case 'z': mode = ZS_MODE_CSK; break;
        case 'P': noverify = true; break;
        case O_PUBKEY: kf_add(&pubkf, optarg, false); break;
        case O_KEYSFD: { uint64_t v; if (!parse_uint(optarg, INT_MAX, &v) || v < 3) usage_error("--keys-fd needs a descriptor number of 3 or more, not \"%s\"", optarg); keys_fd = (int)v; break; }
        case O_VALIDITY: validity = opt_uint("--validity", optarg, 0x7FFFFFFFu); have_validity = true; break;     /* RFC 4034 section 3.1.5: serial arithmetic, less than 2^31 seconds */
        case O_INCEPTION: if (!parse_time(optarg, &inception)) usage_error("bad time \"%s\"", optarg); have_inc = true; break;
        case O_EXPIRATION: if (!parse_time(optarg, &expiration)) usage_error("bad time \"%s\"", optarg); have_exp = true; break;
        case O_REFRESH: refresh = (uint32_t)opt_uint("--refresh", optarg, UINT32_MAX); have_refresh = true; break;
        case O_JITTER: jitter = (uint32_t)opt_uint("--jitter", optarg, UINT32_MAX); break;
        case O_NOW: if (!parse_time(optarg, &now)) usage_error("bad time \"%s\"", optarg); have_now = true; break;
        case O_NSEC: nsec3 = false; break;
        case O_NSEC3: nsec3 = true; break;
        case '3': nsec3 = true;                                    /* -3 salt: '-' is none */
            __attribute__((fallthrough));
        case O_SALT:
            if (strcmp(optarg, "-") == 0 || optarg[0] == '\0') salt_len = 0;
            else {
                size_t hl = strlen(optarg);
                if (hl % 2 || hl > 510) usage_error("the salt is hex, at most 255 octets");
                size_t r = hex_to_bytes(optarg, salt, sizeof(salt));
                if (r == (size_t)-1) usage_error("the salt is hex");
                salt_len = r;
            }
            break;
        case 'H': __attribute__((fallthrough));
        case O_ITER: iterations = (unsigned long)opt_uint(c == 'H' ? "-H" : "--iterations", optarg, 65535); have_iter = true; break;
        case 'A': __attribute__((fallthrough));
        case O_OPTOUT: optout = !optout; have_optout = true; break;          /* BIND: -A toggles, so -A -A clears the flag of a chain that has it */
        case 'u': update_chain = true; break;
        case O_MODE: if (strcmp(optarg, "csk") == 0) mode = ZS_MODE_CSK; else if (strcmp(optarg, "split") == 0) mode = ZS_MODE_SPLIT; else if (strcmp(optarg, "default") == 0) mode = ZS_MODE_DEFAULT; else usage_error("--mode is default, split or csk"); break;
        case O_SERIAL:
            if (strcmp(optarg, "keep") == 0) smode = ZS_SERIAL_KEEP;
            else if (strcmp(optarg, "increment") == 0) smode = ZS_SERIAL_INCREMENT;
            else if (strcmp(optarg, "unixtime") == 0) smode = ZS_SERIAL_UNIXTIME;
            else if (strcmp(optarg, "date") == 0) smode = ZS_SERIAL_DATE;
            else usage_error("--serial is keep, increment, unixtime or date");
            break;
        case O_ZONEMD:
            if (strcmp(optarg, "sha384") == 0) zonemd = 1;
            else if (strcmp(optarg, "sha512") == 0) zonemd = 2;
            else usage_error("--zonemd is sha384 or sha512");
            break;
        case O_THREADS: threads = (unsigned)opt_uint("--threads", optarg, 64); if (threads < 1) usage_error("--threads is 1 to 64"); break;
        case O_NOREUSE: noreuse = true; break;
        case O_NOVERIFY: noverify = true; break;
        case O_JSON: json = true; break;
        case O_DET: det = true; break;
        case O_QUIET: quiet = true; break;
        case 'h': usage(stdout); return 0;
        default: usage_error("bad option");
        }
    }
    if (argc - optind != 3) usage_error("sign needs the zone, the input file and the output file");

    if (nsec3 && iterations > 0) warnf("NSEC3 iterations %lu: RFC 9276 section 3.1 says 0 MUST be used", iterations);
    if (nsec3 && salt_len > 0) warnf("an NSEC3 salt: RFC 9276 section 3.1 says a salt SHOULD NOT be used");
    if (nsec3 && optout) warnf("opt-out: RFC 9276 recommends it only for very large, sparsely signed zones");
    if (!have_now) now = (uint32_t)time(NULL);
    g_now = now;
    if (!have_inc) inception = now - 3600;                      /* BIND 9.20: now - 1 hour (measured) */
    if (!have_exp) expiration = have_validity ? (uint32_t)(now + validity) : (uint32_t)(inception + 2592000u);   /* BIND 9.20: 30 days after the start */
    if (!have_refresh) refresh = (uint32_t)((uint32_t)(expiration - inception) / 4);     /* BIND 9.20: a quarter of the validity */
    char *zone = zone_abs(argv[optind]);
    g_keyzone = zone;
    const char *inpath = argv[optind + 1], *outpath = argv[optind + 2];
    if (strcmp(outpath, "-") == 0) usage_error("the output must be a file (it is read back and verified)");

    process_init();
    atexit(sign_cleanup);                  /* the keys are wiped and the temporary output is removed on every way out, die() included */
    /* the keys */
    for (size_t i = 0; i < kf.nfiles; i++) {
        size_t tl = 0;
        char *text = read_path_all(kf.files[i], SZ_KEYS_MAX, &tl);
        if (!text) die("%s: %s", kf.files[i], strerror(errno));
        char *kp = key_sibling(kf.files[i], ".key");
        size_t kl = 0;
        char *kt = read_path_all(kp, SZ_KEYS_MAX, &kl);
        if (!kt) die("%s: %s (the flags of the key come from it)", kp, strerror(errno));
        uint8_t krd[DNSSEC_DNSKEY_RDATA_MAX];
        size_t krl = 0;
        if (!dnskey_from_text(kt, kl, krd, sizeof(krd), &krl, NULL, NULL, 0)) die("%s: no DNSKEY record", kp);
        add_private_key(text, tl, (unsigned)((krd[0] << 8) | krd[1]), true, true, kf.files[i]);
        g_keys[g_nkeys - 1].ksk_forced = kf.ksk[i];
        OPENSSL_cleanse(text, tl);
        free(text); free(kt); free(kp);
    }
    for (size_t i = 0; i < pubkf.nfiles; i++) {
        size_t kl = 0;
        char *kt = read_path_all(pubkf.files[i], SZ_KEYS_MAX, &kl);
        if (!kt) die("%s: %s", pubkf.files[i], strerror(errno));
        uint8_t krd[DNSSEC_DNSKEY_RDATA_MAX];
        size_t krl = 0;
        char err[SZ_ERR];
        if (!dnskey_from_text(kt, kl, krd, sizeof(krd), &krl, NULL, NULL, 0)) die("%s: no DNSKEY record", pubkf.files[i]);
        if (g_nkeys >= ZS_MAX_KEYS) die("more than %d keys", ZS_MAX_KEYS);
        if (!zs_key_init(&g_keys[g_nkeys], NULL, 0, 0, krd, krl, false, true, err, sizeof(err))) die("%s: %s", pubkf.files[i], err);
        g_nkeys++;
        free(kt);
    }
    if (keys_fd >= 0) { load_keys_fd(keys_fd); (void)close(keys_fd); }          /* read, and not an open descriptor in the sandbox */
    kf_free(&kf);
    kf_free(&pubkf);
    warm_up(g_keys, g_nkeys);
    /* the key directory (opened here: in the sandbox it is all that is left of it): with no key named, the keys of the DNSKEY RRset of the zone are looked for in it, and the keys that
     * signatures of the input name, whichever keys are named */
    g_kdfd = open(keydir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g_kdfd < 0 && g_nkeys == 0) die("%s: %s", keydir, strerror(errno));

    /* the output: a new file in the directory of the output path, renamed over it when the zone is signed and verified (rename(2) is atomic: a run that fails
     * leaves what was there; a symbolic link is replaced, never followed).  The directory is opened here: in the sandbox it is all that is left of the file system. */
    char *outdir = NULL;
    const char *outbase = split_out_path(outpath, &outdir);
    size_t basel = strlen(outbase);
    if (basel == 0 || basel > 240 || strcmp(outbase, ".") == 0 || strcmp(outbase, "..") == 0) usage_error("\"%s\" is no file name for the output", outpath);
    char failname[256], failpath[4096];
    snprintf(failname, sizeof(failname), "%s.failed", outbase);
    snprintf(failpath, sizeof(failpath), "%s.failed", outpath);
    int dfd = open(outdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) die("%s: %s", outdir, strerror(errno));
    mode_t omode = 0600;
    struct stat osb;
    if (fstatat(dfd, outbase, &osb, AT_SYMLINK_NOFOLLOW) == 0) {
        if (S_ISREG(osb.st_mode)) omode = osb.st_mode & 0777;           /* the new file has the permissions of the one it replaces (no set-id bits) */
        else if (!S_ISLNK(osb.st_mode)) die("%s: not a regular file (it is not replaced)", outpath);
    } else if (errno != ENOENT) {
        die("%s: %s", outpath, strerror(errno));
    }
    int outfd = -1;
    for (int tries = 0; tries < 16 && outfd < 0; tries++) {
        uint8_t rb[4] = { 0 };
        (void)RAND_bytes(rb, sizeof(rb));
        snprintf(g_out.tmp, sizeof(g_out.tmp), ".kzsign-%ld-%02x%02x%02x%02x.tmp", (long)getpid(), rb[0], rb[1], rb[2], rb[3]);
        outfd = openat(dfd, g_out.tmp, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (outfd < 0 && errno != EEXIST) break;
    }
    if (outfd < 0) die("%s: the temporary file cannot be made: %s", outdir, strerror(errno));
    g_out.dfd = dfd;
    g_out.pending = true;
    if (fchmod(outfd, omode) < 0) die("%s: %s", outpath, strerror(errno));
    /* the input is read here */
    size_t inlen = 0;
    char *in = read_path_all(inpath, SZ_FILE_MAX, &inlen);
    if (!in) die("%s: %s", inpath, strerror(errno));
    FILE *out = fdopen(outfd, "w+");
    if (!out) die("%s: %s", outpath, strerror(errno));
    static char outbuf[1 << 16];
    setvbuf(out, outbuf, _IOFBF, sizeof(outbuf));
    (void)fflush(stdout);
    const int rw[1] = { outfd }, wr[2] = { 1, 2 };
    const char *sandbox = enter_sandbox(rw, 1, wr, 2, dfd, g_kdfd);

    zone_arena_t arena;
    load_zone_text(in, inlen, zone, &arena, inpath);
    zs_params_t p;
    memset(&p, 0, sizeof(p));
    p.keys = g_keys;
    p.nkeys = g_nkeys;
    if (g_kdfd >= 0) { p.keyload = keyload_dir; p.keyfind = keyfind_dir; }
    p.remove_orphans = opt_R;
    p.remove_inactive = opt_Q;
    p.dnskey_ttl_set = have_keyttl;
    p.dnskey_ttl = keyttl;
    p.mode = mode;
    p.no_check = noverify;
    p.now = now;
    p.inception = inception;
    p.expiration = expiration;
    p.jitter = jitter;
    p.refresh = refresh;
    p.serial_mode = smode;
    p.nsec3 = nsec3;
    p.optout = optout;
    p.optout_set = have_optout;
    p.iter_set = have_iter;
    p.update_chain = update_chain;
    memcpy(p.salt, salt, salt_len);
    p.salt_len = (uint8_t)salt_len;
    p.iterations = (uint16_t)iterations;
    p.zonemd = zonemd;
    p.sign_flags = det ? DNSSEC_SIGN_DETERMINISTIC : 0;
    p.threads = threads;
    p.no_reuse = noreuse;
    sink_ctx_t sc = { out, false, quiet };
    zs_sink_t sk = { sink_rrset, sink_line, sink_warn, &sc };
    zs_stats_t st;
    char err[SZ_ERR];
    if (zs_sign_zone(&arena, zone, &p, &sk, &st, err, sizeof(err)) != 0) {
        die("%s", err);
    }
    if (fflush(out) != 0 || ferror(out)) die("%s: %s", outpath, strerror(errno));
    zone_arena_destroy(&arena);
    memset(&arena, 0, sizeof(arena));
    free(in);

    /* the second reading: the text that was written, parsed again */
    int verified = -1;
    zv_stats_t vs;
    memset(&vs, 0, sizeof(vs));
    if (!noverify) {
        struct stat sb;
        if (fstat(outfd, &sb) < 0) die("%s: %s", outpath, strerror(errno));
        size_t olen = (size_t)sb.st_size;
        char *obuf = malloc(olen + 1);
        if (!obuf) die("out of memory");
        size_t got = 0;
        while (got < olen) {
            ssize_t r = pread(outfd, obuf + got, olen - got, (off_t)got);
            if (r <= 0) die("%s: cannot be read back", outpath);
            got += (size_t)r;
        }
        obuf[olen] = '\0';
        zone_arena_t va;
        load_zone_text(obuf, olen, zone, &va, outpath);
        zv_params_t vp = { .now = now, .ignore_kskflag = mode == ZS_MODE_CSK, .keyset_kskonly = mode == ZS_MODE_SPLIT };
        int vr = zv_verify_zone(&va, zone, &vp, report_cb, NULL, &vs, err, sizeof(err));
        if (vr < 0) die("%s", err);
        verified = vr == 0 ? 1 : 0;
        zone_arena_destroy(&va);
        free(obuf);
        if (vr != 0) {
            /* what was written is kept for a look, as <output>.failed; the output path keeps what it had */
            (void)fclose(out);
            if (renameat(dfd, g_out.tmp, dfd, failname) < 0) die("the signed zone does not verify (%zu problems); it could not be kept as %s: %s", vs.errors, failpath, strerror(errno));
            g_out.pending = false;
            fprintf(stderr, "%s: the signed zone does not verify (%zu problems); it is kept as %s for inspection, %s is not changed\n", g_prog, vs.errors, failpath, outpath);
            sign_cleanup();
            return 1;
        }
    }
    if (fsync(outfd) < 0) die("%s: %s", outpath, strerror(errno));
    if (fclose(out) != 0) die("%s: %s", outpath, strerror(errno));
    if (renameat(dfd, g_out.tmp, dfd, outbase) < 0) die("%s: %s", outpath, strerror(errno));
    g_out.pending = false;
    if (fsync(dfd) < 0 && errno != EINVAL) warnf("%s: the directory could not be flushed: %s", outdir, strerror(errno));
    if (json) {
        printf("{\"serial\":%u,\"serial_old\":%u,\"min_expire\":%u,\"rrsets_signed\":%zu,\"signatures\":{\"new\":%zu,\"kept\":%zu,\"dropped\":%zu},"
               "\"chain_records\":%zu,\"duplicates\":%zu,\"ttl_mismatches\":%zu,\"verified\":%s,\"sandbox\":\"%s\"}\n",
               st.serial_new, st.serial_old, st.earliest_expiration, st.rrsets_signed, st.sigs_new, st.sigs_kept, st.sigs_dropped, st.nsec_records, st.duplicates,
               st.ttl_mismatches, verified < 0 ? "null" : (verified ? "true" : "false"), sandbox);
    } else if (!quiet) {
        printf("%s: signed: serial %u, %zu RRsets, %zu new / %zu kept / %zu dropped signatures, %zu %s records%s\n", g_prog, st.serial_new, st.rrsets_signed,
               st.sigs_new, st.sigs_kept, st.sigs_dropped, st.nsec_records, st.nsec3 ? "NSEC3" : "NSEC", verified == 1 ? ", verified" : "");
    }
    sign_cleanup();
    free(zone);
    free(outdir);
    return fflush(stdout) == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* verify                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static void info_cb(void *ud, const char *msg) {
    (void)ud;
    printf("%s\n", msg);
}

static int cmd_verify(int argc, char **argv) {
    static const struct option lo[] = { {"now", 1, 0, 'n'}, {"json", 0, 0, 'j'}, {"help", 0, 0, 'h'}, {0, 0, 0, 0} };
    bool json = false, have_now = false, vx = false, vz = false, vq = false;
    uint32_t now = 0;
    int c;
    optind = 1;
    while ((c = getopt_long(argc, argv, "hxzq", lo, NULL)) != -1) {
        switch (c) {
        case 'x': vx = true; break;
        case 'z': vz = true; break;
        case 'q': vq = true; break;
        case 'n': if (!parse_time(optarg, &now)) usage_error("bad time \"%s\"", optarg); have_now = true; break;
        case 'j': json = true; break;
        case 'h': usage(stdout); return 0;
        default: usage_error("bad option");
        }
    }
    if (argc - optind != 2) usage_error("verify needs the zone and the file");
    if (!have_now) now = (uint32_t)time(NULL);
    char *zone = zone_abs(argv[optind]);
    process_init();
    size_t len = 0;
    char *text = read_path_all(argv[optind + 1], SZ_FILE_MAX, &len);
    if (!text) die("%s: %s", argv[optind + 1], strerror(errno));
    (void)fflush(stdout);
    const int wr[2] = { 1, 2 };
    const char *sandbox = enter_sandbox(NULL, 0, wr, 2, -1, -1);
    zone_arena_t arena;
    load_zone_text(text, len, zone, &arena, argv[optind + 1]);
    zv_params_t vp = { .now = now, .ignore_kskflag = vz, .keyset_kskonly = vx, .info = (vq || json) ? NULL : info_cb };
    zv_stats_t vs;
    char err[SZ_ERR];
    int r = zv_verify_zone(&arena, zone, &vp, report_cb, NULL, &vs, err, sizeof(err));
    if (r < 0) die("%s", err);
    if (json)
        printf("{\"verified\":%s,\"errors\":%zu,\"rrsets\":%zu,\"signatures\":%zu,\"signatures_ok\":%zu,\"chain_records\":%zu,\"nsec3\":%s,\"opt_out\":%s,\"zonemd\":%s,\"sandbox\":\"%s\"}\n",
               r == 0 ? "true" : "false", vs.errors, vs.rrsets, vs.rrsigs, vs.rrsigs_ok, vs.chain_records, vs.nsec3 ? "true" : "false", vs.optout ? "true" : "false",
               vs.zonemd ? "true" : "false", sandbox);
    else if (r == 0)
        printf("%s: the zone is signed correctly: %zu RRsets, %zu signatures, %zu %s records%s\n", g_prog, vs.rrsets, vs.rrsigs, vs.chain_records, vs.nsec3 ? "NSEC3" : "NSEC",
               vs.zonemd ? ", ZONEMD" : "");
    else
        printf("%s: the zone does not verify: %zu problems\n", g_prog, vs.errors);
    zone_arena_destroy(&arena);
    free(text);
    free(zone);
    return r == 0 ? (fflush(stdout) == 0 ? 0 : 1) : 1;
}

/* A test of the sandbox: after entering it, opening a file by path must fail (ECAPMODE); prints what happened.  Exit 0 only when the sandbox holds. */
static int cmd_selftest_sandbox(void) {
    process_init();
    (void)fflush(stdout);
    const int wr[2] = { 1, 2 };
    const char *sb = enter_sandbox(NULL, 0, wr, 2, -1, -1);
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

int main(int argc, char **argv) {
    fill_std_fds();
    if (argc < 2) { usage(stderr); return 2; }
    const char *cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "help") == 0) { usage(stdout); return 0; }
    if (strcmp(cmd, "--version") == 0) { printf("karidns-signzone %s\n", KARIDNS_VERSION); return 0; }
    if (strcmp(cmd, "keygen") == 0) return cmd_keygen(argc - 1, argv + 1);
    if (strcmp(cmd, "dsfromkey") == 0) return cmd_dsfromkey(argc - 1, argv + 1);
    if (strcmp(cmd, "sign") == 0) return cmd_sign(argc - 1, argv + 1);
    if (strcmp(cmd, "verify") == 0) return cmd_verify(argc - 1, argv + 1);
    if (strcmp(cmd, "selftest-sandbox") == 0) return cmd_selftest_sandbox();
    if (strcmp(cmd, "key") == 0) {
        if (argc < 3) usage_error("key needs import or export");
        if (strcmp(argv[2], "import") == 0) return cmd_key_import(argc - 2, argv + 2);
        if (strcmp(argv[2], "export") == 0) return cmd_key_export(argc - 2, argv + 2);
        usage_error("key needs import or export");
    }
    usage_error("unknown command \"%s\"", cmd);
}
