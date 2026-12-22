/* the text parsers the client tools share (dq_text.h).  The command line, the rc files, the messages of a controller: every value is checked. */
#include "dq_text.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

/* from dns_utils.c (its header is not included: it pulls in POSIX-only headers) */
uint16_t get_type_code(const char *type_str);

/* ---------------------------------------------------------------- numbers, addresses, types */
bool dq_parse_u64(const char *s, uint64_t *out, uint64_t max) {
    if (!s || *s < '0' || *s > '9') return false;
    char *e;
    errno = 0;
    unsigned long long v = strtoull(s, &e, 10);
    if (errno) return false;
    uint64_t mult = 1;
    if (*e == 'k' || *e == 'K') { mult = 1000; e++; }
    else if (*e == 'm' || *e == 'M') { mult = 1000000; e++; }
    else if (*e == 'g' || *e == 'G') { mult = 1000000000; e++; }
    if (*e) return false;
    if (v > max / mult) return false;
    *out = (uint64_t)v * mult;
    return true;
}

bool dq_parse_dbl(const char *s, double *out, double min, double max) {
    if (!s || !((*s >= '0' && *s <= '9') || *s == '.')) return false;
    char *e;
    double v = strtod(s, &e);
    if (*e || !isfinite(v) || v < min || v > max) return false;
    *out = v;
    return true;
}

bool dq_parse_ip(const char *s, uint8_t ip[16], int *family) {
    struct in_addr a4;
    struct in6_addr a6;
    memset(ip, 0, 16);
    if (inet_pton(AF_INET, s, &a4) == 1) { memcpy(ip, &a4, 4); if (family) *family = 1; return true; }
    if (inet_pton(AF_INET6, s, &a6) == 1) { memcpy(ip, &a6, 16); if (family) *family = 2; return true; }
    return false;
}

int dq_parse_qtypes(const char *s, uint16_t *types, uint32_t *weights, char *err, size_t errlen) {
    int n = 0;
    char buf[128];
    if (strlen(s) >= sizeof buf) { snprintf(err, errlen, "the type list is too long"); return -1; }
    strcpy(buf, s);
    char *save = buf;
    while (*save) {
        char *comma = strchr(save, ',');
        if (comma) *comma = '\0';
        char *colon = strchr(save, ':');
        uint64_t w = 1;
        if (colon) {
            *colon++ = '\0';
            if (!dq_parse_u64(colon, &w, 1000000) || w == 0) { snprintf(err, errlen, "bad weight '%.20s' in the type list", colon); return -1; }
        }
        uint16_t t = get_type_code(save);
        if (!t) { snprintf(err, errlen, "unknown type '%.20s' in the type list", save); return -1; }
        if (n >= DQ_MAXTYPES) { snprintf(err, errlen, "more than %d types in the list", DQ_MAXTYPES); return -1; }
        types[n] = t;
        weights[n] = (uint32_t)w;
        n++;
        if (!comma) break;
        save = comma + 1;
    }
    if (n == 0) { snprintf(err, errlen, "the type list is empty"); return -1; }
    return n;
}

/* "10.0.0.1:5353", "[2001:db8::1]:5353", "5353" (loopback), an address alone (port 53) */
bool dq_split_hostport(const char *s, char *host, size_t hostlen, int *port) {
    uint64_t p = 53;
    if (!*s) return false;
    if (s[0] >= '0' && s[0] <= '9' && !strchr(s, '.') && !strchr(s, ':')) {
        if (!dq_parse_u64(s, &p, 65535) || p == 0) return false;
        snprintf(host, hostlen, "127.0.0.1");
        *port = (int)p;
        return true;
    }
    const char *h = s, *pt = NULL;
    size_t hl;
    if (s[0] == '[') {
        const char *rb = strchr(s, ']');
        if (!rb) return false;
        h = s + 1;
        hl = (size_t)(rb - h);
        if (rb[1] == ':') pt = rb + 2;
        else if (rb[1]) return false;
    } else {
        const char *c1 = strchr(s, ':');
        if (c1 && !strchr(c1 + 1, ':')) { hl = (size_t)(c1 - s); pt = c1 + 1; }
        else hl = strlen(s);
    }
    if (hl == 0 || hl >= hostlen) return false;
    if (pt && (!dq_parse_u64(pt, &p, 65535) || p == 0)) return false;
    memcpy(host, h, hl);
    host[hl] = '\0';
    *port = (int)p;
    return true;
}

/* ADDR:PORT, [ADDR]:PORT or NAME:PORT, the port required (dq_split_hostport defaults it to 53) */
bool dq_hostport_strict(const char *s, char *host, size_t hostlen, int *port) {
    if (!dq_split_hostport(s, host, hostlen, port)) return false;
    if (s[0] == '[') return strstr(s, "]:") != NULL;
    const char *c = strchr(s, ':');
    return c && !strchr(c + 1, ':');
}

/* ---------------------------------------------------------------- source prefix */
static void mask_make(uint8_t mask[16], unsigned len) {
    memset(mask, 0, 16);
    for (unsigned i = 0; i < 16; i++) {
        unsigned have = len > i * 8 ? len - i * 8 : 0;
        mask[i] = have >= 8 ? 0xFF : have ? (uint8_t)(0xFFu << (8 - have)) : 0;
    }
}

bool dq_parse_prefix(const char *s, dq_srcpfx_t *p) {
    char buf[80];
    const char *sl = strchr(s, '/');
    if (!sl || (size_t)(sl - s) >= sizeof buf || !sl[1]) return false;
    memcpy(buf, s, (size_t)(sl - s));
    buf[sl - s] = '\0';
    unsigned len = 0;
    for (const char *d = sl + 1; *d; d++) {   /* digits only: dq_parse_u64 would take 16k */
        if (*d < '0' || *d > '9' || len > 1000) return false;
        len = len * 10 + (unsigned)(*d - '0');
    }
    uint8_t ip[16];
    int fam;
    if (!dq_parse_ip(buf, ip, &fam) || len > (fam == 1 ? 32u : 128u)) return false;
    memset(p, 0, sizeof *p);
    p->on = true;
    p->v6 = fam == 2;
    p->len = len;
    mask_make(p->mask, len);
    if (!p->v6) memset(p->mask + 4, 0, 12);
    for (unsigned i = 0; i < 16; i++) p->base[i] = (uint8_t)(ip[i] & p->mask[i]);
    return true;
}

bool dq_prefix_reserved(const dq_srcpfx_t *p) {
    static const uint8_t r198[4] = { 198, 18, 0, 0 }, r240[4] = { 240, 0, 0, 0 }, r2001[16] = { 0x20, 0x01, 0x0d, 0xb8 };
    const uint8_t *rb;
    unsigned rl;
    for (int k = 0; k < (p->v6 ? 1 : 2); k++) {
        if (p->v6) { rb = r2001; rl = 32; }
        else if (k == 0) { rb = r198; rl = 15; }
        else { rb = r240; rl = 4; }
        uint8_t m[16];
        mask_make(m, rl);
        bool in = p->len >= rl;
        for (unsigned i = 0; in && i < (p->v6 ? 16u : 4u); i++)
            if ((p->base[i] & m[i]) != (rb[i] & m[i])) in = false;
        if (in) return true;
    }
    return false;
}

void dq_prefix_pick(const dq_srcpfx_t *p, uint64_t *rng, uint8_t out[16]) {
    uint8_t rb[16];
    uint64_t a = dq_rng_next(rng), b = p->v6 ? dq_rng_next(rng) : 0;
    memcpy(rb, &a, 8);
    memcpy(rb + 8, &b, 8);
    for (unsigned i = 0; i < 16; i++) out[i] = (uint8_t)(p->base[i] | (rb[i] & ~p->mask[i]));
    if (!p->v6) memset(out + 4, 0, 12);
}

bool dq_prefix_slice(const dq_srcpfx_t *p, unsigned k, unsigned i, dq_srcpfx_t *out) {
    unsigned bits = 0;
    while (bits < 31 && (1u << bits) < k) bits++;
    if (k == 0 || i >= k || p->len + bits > (p->v6 ? 128u : 32u)) return false;
    *out = *p;
    out->len = p->len + bits;
    mask_make(out->mask, out->len);
    if (!p->v6) memset(out->mask + 4, 0, 12);
    for (unsigned b = 0; b < bits; b++) {
        unsigned pos = p->len + b;
        if ((i >> (bits - 1 - b)) & 1) out->base[pos / 8] |= (uint8_t)(0x80u >> (pos % 8));
    }
    return true;
}

void dq_prefix_format(const dq_srcpfx_t *p, char *buf, size_t n) {
    char a[64];
    if (!inet_ntop(p->v6 ? AF_INET6 : AF_INET, p->base, a, sizeof a)) a[0] = '\0';
    snprintf(buf, n, "%s/%u", a, p->len);
}

/* ---------------------------------------------------------------- random numbers, names */
uint64_t dq_rng_next(uint64_t *s) {
    uint64_t x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545F4914F6CDD1Dull;
}

size_t dq_name_to_wire(const char *s, uint8_t *out, size_t cap) {
    if (s[0] == '\0' || (s[0] == '.' && s[1] == '\0')) {
        if (cap < 1) return 0;
        out[0] = 0;
        return 1;
    }
    if (cap < 2) return 0;
    size_t pos = 1, lab = 0, llen = 0;
    out[0] = 0;
    for (const char *p = s; *p;) {
        if (*p == '.') {
            if (llen == 0) return 0;
            out[lab] = (uint8_t)llen;
            if (pos >= cap) return 0;
            lab = pos;
            out[pos++] = 0;
            llen = 0;
            p++;
            continue;
        }
        uint8_t ch;
        if (*p == '\\') {
            p++;
            if (p[0] >= '0' && p[0] <= '9' && p[1] >= '0' && p[1] <= '9' && p[2] >= '0' && p[2] <= '9') {
                unsigned v = (unsigned)(p[0] - '0') * 100 + (unsigned)(p[1] - '0') * 10 + (unsigned)(p[2] - '0');
                if (v > 255) return 0;
                ch = (uint8_t)v;
                p += 3;
            } else if (*p) {
                ch = (uint8_t)*p++;
            } else {
                return 0;
            }
        } else {
            ch = (uint8_t)*p++;
        }
        if (llen >= 63 || pos >= cap) return 0;
        out[pos++] = ch;
        llen++;
    }
    if (llen > 0) {
        out[lab] = (uint8_t)llen;
        if (pos >= cap) return 0;
        out[pos++] = 0;
    }
    return pos <= 255 ? pos : 0;
}
