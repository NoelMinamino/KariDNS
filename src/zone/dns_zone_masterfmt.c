/*
 * dns_zone_masterfmt.c - the zone file text of BIND 9.20 dnssec-signzone: see dns_zone_masterfmt.h.
 *
 * What is ported, and from where (BIND 9.20.30, measured with the same input):
 *   lib/dns/masterdump.c   the styles dns_master_style_explicitttl and dns_master_style_full (columns, line length, the flags), indent(), rdataset_totext(): the owner
 *                          only for the first RR of a name (explicit TTL style), the class only for the first RR of a name, dump_order()
 *   lib/dns/rdata.c        dns_rdata_tofmttext(): the line break string is "\n" and the tabs to the RDATA column in the multi-line style, one blank otherwise; the
 *                          words of base64 and hex are the line length less the RDATA column, less 4 (60 less 4 in the one-line style)
 *   lib/dns/rdata/generic  soa_6.c (the comments of the fields, dns_ttl_totext() in units), dnskey_48.c ("; KSK; alg = ...; key id = ..."), rrsig_46.c, ds_43.c,
 *                          nsec3_50.c (one line for the hash, one for each window of the type bitmap), the RFC 3597 form of rdata.c unknown_totext()
 */

#include "dns_zone_masterfmt.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <arpa/inet.h>
#include <openssl/evp.h>

#include "dns_dnssec_alg.h"
#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"

typedef struct {
    unsigned ttl_col, class_col, type_col, rdata_col, tab;
    unsigned width;            /* the width the words of base64 and hex are made from (the style's own: 80 - 40, 60 for the one-line style) */
    bool multiline;
    char linebreak[40];
} style_t;

static void style_init(style_t *s, bool full) {
    memset(s, 0, sizeof(*s));
    s->tab = 8;
    if (full) {                                                           /* dns_master_style_full: COMMENT | RESIGN, 46 46 46 64, line length 120 */
        s->ttl_col = s->class_col = s->type_col = 46;
        s->rdata_col = 64;
        s->width = 60;
        s->multiline = false;
        strcpy(s->linebreak, " ");
    } else {                                                              /* dns_master_style_explicitttl: MULTILINE | RRCOMMENT, 24 32 32 40, line length 80 */
        s->ttl_col = 24;
        s->class_col = s->type_col = 32;
        s->rdata_col = 40;
        s->width = 40;
        s->multiline = true;
        s->linebreak[0] = '\n';
        size_t n = 1;
        for (unsigned c = 0; c / s->tab < s->rdata_col / s->tab; c = (c / s->tab + 1) * s->tab) s->linebreak[n++] = '\t';
        s->linebreak[n] = '\0';
    }
}

static void put(zd_str_t *b, const char *s) { zd_str_mem(b, s, strlen(s)); }

/* masterdump.c indent(): tabs and blanks from column *col to column `to` (at least one blank) */
static void indent(zd_str_t *b, unsigned *col, unsigned to, unsigned tab) {
    unsigned from = *col;
    if (to < from + 1) to = from + 1;
    unsigned ntabs = to / tab > from / tab ? to / tab - from / tab : 0;
    for (unsigned i = 0; i < ntabs; i++) zd_str_mem(b, "\t", 1);
    if (ntabs > 0) from = (to / tab) * tab;
    for (unsigned i = from; i < to; i++) zd_str_mem(b, " ", 1);
    *col = to;
}

/* dns_ttl_totext(): 90 is "1 minute 30 seconds", 1209600 "2 weeks" */
static void ttl_units(zd_str_t *b, uint32_t v) {
    unsigned secs = v % 60, mins = (v / 60) % 60, hours = (v / 3600) % 24, days = (v / 86400) % 7, weeks = v / 604800;
    unsigned x = 0;
    const struct { unsigned n; const char *u; } p[5] = { { weeks, "week" }, { days, "day" }, { hours, "hour" }, { mins, "minute" }, { secs, "second" } };
    for (int i = 0; i < 5; i++) {
        if (p[i].n == 0 && !(i == 4 && weeks == 0 && days == 0 && hours == 0 && mins == 0)) continue;
        zd_str_printf(b, "%s%u %s%s", x > 0 ? " " : "", p[i].n, p[i].u, p[i].n == 1 ? "" : "s");
        x++;
    }
}

static size_t split(char *s, char **tok, size_t max) {
    size_t n = 0;
    while (*s && n < max) {
        while (*s == ' ') *s++ = '\0';
        if (!*s) break;
        tok[n++] = s;
        while (*s && *s != ' ') s++;
    }
    return n;
}

/* the tokens from `from` on as one string (the words of a base64 or hex blob, written in any number of pieces) */
static char *join(char **tok, size_t from, size_t n, size_t *len) {
    size_t total = 0;
    for (size_t i = from; i < n; i++) total += strlen(tok[i]);
    char *r = malloc(total + 1);
    if (!r) return NULL;
    size_t o = 0;
    for (size_t i = from; i < n; i++) { size_t l = strlen(tok[i]); memcpy(r + o, tok[i], l); o += l; }
    r[o] = '\0';
    *len = o;
    return r;
}

static void words(zd_str_t *b, const char *s, size_t n, size_t per, const char *lb) {
    for (size_t i = 0; i < n; i += per) {
        if (i) put(b, lb);
        zd_str_mem(b, s + i, n - i < per ? n - i : per);
    }
}

static size_t per_b64(const style_t *s) { size_t wl = s->width - 4; return ((wl + 3) / 4) * 4; }
static size_t per_hex(const style_t *s) { size_t wl = s->width - 4; return ((wl + 1) / 2) * 2; }

static int b64_decode(const char *s, size_t n, uint8_t *out, size_t cap, size_t *olen) {
    if (n == 0 || n % 4 || n / 4 * 3 > cap) return -1;
    int r = EVP_DecodeBlock(out, (const unsigned char *)s, (int)n);
    if (r < 0) return -1;
    size_t pad = (n >= 1 && s[n - 1] == '=') + (n >= 2 && s[n - 2] == '=');
    *olen = (size_t)r - pad;
    return 0;
}

static void upper(char *s, size_t n) { for (size_t i = 0; i < n; i++) s[i] = (char)toupper((unsigned char)s[i]); }

/* ---- the RDATA of the types that BIND lays out over several lines ---- */

static void rd_soa(zd_str_t *b, const style_t *s, char **t, size_t n) {
    if (n != 7) { for (size_t i = 0; i < n; i++) { if (i) put(b, " "); put(b, t[i]); } return; }
    put(b, t[0]); put(b, " "); put(b, t[1]);
    if (!s->multiline) { for (size_t i = 2; i < 7; i++) { put(b, " "); put(b, t[i]); } return; }
    static const char *const cm[5] = { "serial", "refresh", "retry", "expire", "minimum" };
    put(b, " (");
    for (size_t i = 0; i < 5; i++) {
        put(b, s->linebreak);
        zd_str_printf(b, "%-10s ; %s", t[2 + i], cm[i]);
        if (i >= 1) { put(b, " ("); ttl_units(b, (uint32_t)strtoull(t[2 + i], NULL, 10)); put(b, ")"); }
    }
    put(b, s->linebreak);
    put(b, ")");
}

/* flags protocol algorithm base64: DNSKEY and CDNSKEY (dnskey_48.c) */
static void rd_dnskey(zd_str_t *b, const style_t *s, char **t, size_t n, bool comment) {
    size_t kl = 0;
    char *key = n >= 4 ? join(t, 3, n, &kl) : NULL;
    if (!key) { for (size_t i = 0; i < n; i++) { if (i) put(b, " "); put(b, t[i]); } return; }
    zd_str_printf(b, "%s %s %s", t[0], t[1], t[2]);
    put(b, s->multiline ? " (" : " ");
    put(b, s->multiline ? s->linebreak : "");
    words(b, key, kl, per_b64(s), s->linebreak);
    if (s->multiline) {
        put(b, s->linebreak);
        put(b, ")");
        if (comment) {
            uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
            size_t kb = 0;
            unsigned flags = (unsigned)strtoul(t[0], NULL, 10), alg = (unsigned)strtoul(t[2], NULL, 10);
            if (b64_decode(key, kl, rd + 4, sizeof(rd) - 4, &kb) == 0) {
                rd[0] = (uint8_t)(flags >> 8); rd[1] = (uint8_t)flags; rd[2] = (uint8_t)strtoul(t[1], NULL, 10); rd[3] = (uint8_t)alg;
                /* BIND 9.20 generic_totext_key(): dns_secalg_format() (its names, else the number), the name / OID at the start of the key for
                 * 253 / 254 (RFC 4034 appendix A.1.1), and dst_region_computeid(): the sum of RFC 4034 appendix B for every algorithm, 1 included */
                char am[1024];
                if (alg > 255) snprintf(am, sizeof(am), "%u", alg);              /* (a text that is no algorithm octet: as it was written) */
                else dns_dnssec_alg_comment((uint8_t)alg, rd + 4, kb, am, sizeof(am));
                zd_str_printf(b, " ; %s%s; alg = %s ; key id = %u", ((flags & 1) && (flags & 0x80)) ? "revoked " : "", (flags & 1) ? "KSK" : "ZSK", am,
                              (unsigned)dns_dnssec_key_id_bind(rd, kb + 4));
            }
        }
    }
    free(key);
}

/* covered algorithm labels ttl expiration inception tag signer base64 */
static void rd_rrsig(zd_str_t *b, const style_t *s, char **t, size_t n) {
    size_t sl = 0;
    char *sig = n >= 9 ? join(t, 8, n, &sl) : NULL;
    if (!sig) { for (size_t i = 0; i < n; i++) { if (i) put(b, " "); put(b, t[i]); } return; }
    zd_str_printf(b, "%s %s %s %s", t[0], t[1], t[2], t[3]);
    if (s->multiline) { put(b, " ("); put(b, s->linebreak); } else put(b, " ");
    zd_str_printf(b, "%s %s %s %s", t[4], t[5], t[6], t[7]);
    put(b, s->linebreak);
    words(b, sig, sl, per_b64(s), s->linebreak);
    if (s->multiline) put(b, " )");
    free(sig);
}

/* `lead` numbers and then a hex blob: DS, CDS, SSHFP, TLSA, SMIMEA, ZONEMD */
static void rd_hex(zd_str_t *b, const style_t *s, char **t, size_t n, size_t lead) {
    size_t hl = 0;
    char *hex = n > lead ? join(t, lead, n, &hl) : NULL;
    if (!hex) { for (size_t i = 0; i < n; i++) { if (i) put(b, " "); put(b, t[i]); } return; }
    upper(hex, hl);
    for (size_t i = 0; i < lead; i++) { if (i) put(b, " "); put(b, t[i]); }
    if (s->multiline) { put(b, " ("); put(b, s->linebreak); } else put(b, " ");
    words(b, hex, hl, per_hex(s), s->linebreak);
    if (s->multiline) put(b, " )");
    free(hex);
}

static int type_code(const char *t) {
    if (strncmp(t, "TYPE", 4) == 0) return atoi(t + 4);
    static const int extra[] = { 32768, 32769 };
    for (int c = 1; c < 400; c++) { const char *m = dns_type_to_string((uint16_t)c); if (m && strcmp(m, t) == 0) return c; }
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) { const char *m = dns_type_to_string((uint16_t)extra[i]); if (m && strcmp(m, t) == 0) return extra[i]; }
    return -1;
}

/* algorithm flags iterations salt next-hash types...: the hash on a line of its own, then one line for each window of the type bitmap (typemap_totext() with a line break) */
static void rd_nsec3(zd_str_t *b, const style_t *s, char **t, size_t n) {
    if (n < 5) { for (size_t i = 0; i < n; i++) { if (i) put(b, " "); put(b, t[i]); } return; }
    zd_str_printf(b, "%s %s %s %s", t[0], t[1], t[2], t[3]);
    if (s->multiline) put(b, " (");
    put(b, s->linebreak);
    put(b, t[4]);
    int window = -1;
    for (size_t i = 5; i < n; i++) {
        int c = type_code(t[i]);
        int w = c < 0 ? window : (c >> 8);
        put(b, i == 5 || w != window ? s->linebreak : " ");
        window = w;
        put(b, t[i]);
    }
    if (s->multiline) put(b, " )");
}

/* "\# length hex": an RDATA BIND does not know, or the type is unknown (rdata.c unknown_totext()) */
static void rd_unknown(zd_str_t *b, const style_t *s, char **t, size_t n) {
    zd_str_printf(b, "\\# %s", t[1]);
    size_t hl = 0;
    char *hex = n > 2 ? join(t, 2, n, &hl) : NULL;
    if (!hex) return;
    upper(hex, hl);
    put(b, s->multiline ? " ( " : " ");
    words(b, hex, hl, per_hex(s), s->linebreak);
    if (s->multiline) put(b, " )");
    free(hex);
}

/* aaaa_28.c: inet_ntop(): the longest run of zero groups is "::" (the first of two), "::ffff:192.0.2.1" for a mapped address */
static void rd_aaaa(zd_str_t *b, const char *rdata) {
    struct in6_addr a;
    char buf[INET6_ADDRSTRLEN];
    if (inet_pton(AF_INET6, rdata, &a) == 1 && inet_ntop(AF_INET6, &a, buf, sizeof(buf))) put(b, buf);
    else put(b, rdata);
}

static void rdata_text(zd_str_t *b, const style_t *s, const char *type, const char *rdata) {
    size_t len = strlen(rdata);
    char *copy = malloc(len + 1);
    char **tok = malloc((len / 2 + 2) * sizeof(*tok));
    if (!copy || !tok) { free(copy); free(tok); b->oom = true; return; }
    memcpy(copy, rdata, len + 1);
    size_t n = split(copy, tok, len / 2 + 1);
    if (n >= 2 && strcmp(tok[0], "\\#") == 0) rd_unknown(b, s, tok, n);
    else if (strcmp(type, "SOA") == 0) rd_soa(b, s, tok, n);
    else if (strcmp(type, "DNSKEY") == 0) rd_dnskey(b, s, tok, n, true);
    else if (strcmp(type, "CDNSKEY") == 0) rd_dnskey(b, s, tok, n, true);
    else if (strcmp(type, "RRSIG") == 0) rd_rrsig(b, s, tok, n);
    else if (strcmp(type, "DS") == 0 || strcmp(type, "CDS") == 0 || strcmp(type, "TLSA") == 0 || strcmp(type, "SMIMEA") == 0 || strcmp(type, "ZONEMD") == 0) rd_hex(b, s, tok, n, 3);
    else if (strcmp(type, "SSHFP") == 0) rd_hex(b, s, tok, n, 2);
    else if (strcmp(type, "NSEC3") == 0) rd_nsec3(b, s, tok, n);
    else if (strcmp(type, "AAAA") == 0) rd_aaaa(b, rdata);
    else put(b, rdata);
    free(copy);
    free(tok);
}

/* ---- the records ---- */

void zmf_init(zmf_t *w, FILE *f, bool full, bool per_rrset) {
    memset(w, 0, sizeof(*w));
    w->f = f;
    w->full = full;
    w->per_rrset = per_rrset;
    zd_str_init(&w->buf);
}

void zmf_free(zmf_t *w) { zd_str_free(&w->buf); }

int zmf_dump_order(uint16_t type, bool sig) {
    int t = type == 6 ? 0 : type == 2 ? 1 : (int)type + 2;
    return (t << 1) + (sig ? 1 : 0);
}

static int flush(zmf_t *w) {
    if (w->buf.oom || (w->buf.len && fwrite(w->buf.p, 1, w->buf.len, w->f) != w->buf.len)) w->failed = true;
    zd_str_reset(&w->buf);
    return w->failed ? -1 : 0;
}

/* the "; resign=" line of the RRSIG RRset that was written last (full style) */
static void end_set(zmf_t *w) {
    if (w->full && w->set_sig && w->resign[0]) zd_str_printf(&w->buf, "; resign=%s\n", w->resign);
    w->resign[0] = '\0';
    w->set_sig = false;
}

int zmf_rr(zmf_t *w, const char *owner, uint32_t ttl, const char *type, const char *rdata) {
    style_t s;
    style_init(&s, w->full);
    bool sig = strcmp(type, "RRSIG") == 0;
    char covered[32] = "";
    if (sig) { size_t i = 0; while (rdata[i] && rdata[i] != ' ' && i < sizeof(covered) - 1) { covered[i] = rdata[i]; i++; } covered[i] = '\0'; }
    const char *settype = sig ? covered : type;
    bool new_name = !w->have_owner || strcasecmp(owner, w->owner) != 0;
    bool new_set = new_name || w->set_sig != sig || strcmp(w->set_type, settype) != 0;
    if (new_set) end_set(w);
    if (new_name || (w->per_rrset && new_set)) w->class_printed = false;
    else if (new_set) w->class_printed = true;                            /* masterdump.c: the class counts as printed once the RRset that printed it is done, so every RR of the first RRset has it */
    bool first_of_name = new_name || (w->per_rrset && new_set);
    bool print_owner = w->full || first_of_name;
    bool print_class = w->full || !w->class_printed;
    unsigned col = 0;
    if (print_owner) { put(&w->buf, owner); col += (unsigned)strlen(owner); }
    indent(&w->buf, &col, s.ttl_col, s.tab);
    char tb[16];
    int tl = snprintf(tb, sizeof(tb), "%u", ttl);
    put(&w->buf, tb);
    col += (unsigned)tl;
    if (print_class) { indent(&w->buf, &col, s.class_col, s.tab); put(&w->buf, "IN"); col += 2; }
    indent(&w->buf, &col, s.type_col, s.tab);
    put(&w->buf, type);
    col += (unsigned)strlen(type);
    indent(&w->buf, &col, s.rdata_col, s.tab);
    rdata_text(&w->buf, &s, type, rdata);
    put(&w->buf, "\n");
    if (sig) {                                                            /* the earliest expiration of the RRset: the fifth field */
        const char *p = rdata;
        for (int k = 0; k < 4 && p; k++) { p = strchr(p, ' '); if (p) p++; }
        char exp[16] = "";
        if (p) { size_t i = 0; while (p[i] && p[i] != ' ' && i < sizeof(exp) - 1) { exp[i] = p[i]; i++; } exp[i] = '\0'; }
        if (exp[0] && (!w->resign[0] || strcmp(exp, w->resign) < 0)) snprintf(w->resign, sizeof(w->resign), "%s", exp);
    }
    snprintf(w->owner, sizeof(w->owner), "%s", owner);
    snprintf(w->set_type, sizeof(w->set_type), "%s", settype);
    w->set_sig = sig;
    w->have_owner = true;
    return flush(w);
}

int zmf_finish(zmf_t *w) {
    end_set(w);
    return flush(w);
}
