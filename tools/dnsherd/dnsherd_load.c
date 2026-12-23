/* dnsherd: the names and the arrivals (dnsherd_load.h) */
#include "dnsherd_load.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint16_t get_type_code(const char *type_str);   /* dns_utils.c (its header pulls in POSIX-only headers) */

#define NAMES_MAX 5000000u
#define FILE_MAX_BYTES (512u << 20)

/* ---------------------------------------------------------------- names */
int hd_names_add(hd_names_t *t, const char *name, const char *type, char *err, size_t errlen) {
    uint8_t w[255];
    size_t n = dq_name_to_wire(name, w, sizeof w);
    if (!n) { snprintf(err, errlen, "bad name '%.80s'", name); return -1; }
    uint16_t qt = 0;
    if (type && !(qt = get_type_code(type))) { snprintf(err, errlen, "unknown type '%.20s'", type); return -1; }
    if (t->count >= NAMES_MAX) { snprintf(err, errlen, "more than %u names", NAMES_MAX); return -1; }
    if (t->len + n > t->bcap) {
        size_t c = t->bcap ? t->bcap * 2 : 4096;
        uint8_t *b = realloc(t->buf, c);
        if (!b) goto nomem;
        t->buf = b;
        t->bcap = c;
    }
    if (t->count == t->ncap) {
        size_t c = t->ncap ? t->ncap * 2 : 64;
        hd_name_t *e = realloc(t->n, c * sizeof *e);
        if (!e) goto nomem;
        t->n = e;
        t->ncap = c;
    }
    memcpy(t->buf + t->len, w, n);
    t->n[t->count++] = (hd_name_t){ .off = (uint32_t)t->len, .qtype = qt, .nlen = (uint8_t)n };
    t->len += n;
    return 0;
nomem:
    snprintf(err, errlen, "out of memory");
    return -1;
}

int hd_names_text(hd_names_t *t, const char *s, size_t len, char *err, size_t errlen) {
    unsigned line = 0;
    for (size_t i = 0; i < len; ) {
        char b[1100], why[160];
        const char *nl = memchr(s + i, '\n', len - i);
        size_t l = nl ? (size_t)(nl - (s + i)) : len - i;
        line++;
        if (l >= sizeof b || memchr(s + i, '\0', l)) { snprintf(err, errlen, "line %u: too long, or a NUL in it", line); return -1; }
        memcpy(b, s + i, l);
        b[l] = '\0';
        i += l + 1;
        static const char ws[] = " \t\r";
        char *name = b + strspn(b, ws);
        if (!*name || *name == '#' || *name == ';') continue;
        char *type = name + strcspn(name, ws);
        if (*type) { *type++ = '\0'; type += strspn(type, ws); type[strcspn(type, ws)] = '\0'; }
        if (hd_names_add(t, name, *type ? type : NULL, why, sizeof why) < 0) { snprintf(err, errlen, "line %u: %s", line, why); return -1; }
    }
    return 0;
}

int hd_names_file(hd_names_t *t, const char *path, char *err, size_t errlen) {
    FILE *f = fopen(path, "rb");
    if (!f) { snprintf(err, errlen, "cannot read %.200s", path); return -1; }
    char *b = NULL, why[200];
    size_t n = 0, cap = 0, r;
    int rc = -1;
    do {
        if (n == cap) {
            cap = cap ? cap * 2 : 65536;
            char *nb = cap > FILE_MAX_BYTES ? NULL : realloc(b, cap);
            if (!nb) { snprintf(err, errlen, "%.200s is too large", path); goto out; }
            b = nb;
        }
        r = fread(b + n, 1, cap - n, f);
        n += r;
    } while (r);
    if (ferror(f)) { snprintf(err, errlen, "cannot read %.200s", path); goto out; }
    if (hd_names_text(t, b, n, why, sizeof why) < 0) { snprintf(err, errlen, "%.150s: %s", path, why); goto out; }
    rc = 0;
out:
    free(b);
    fclose(f);
    return rc;
}

int hd_names_ready(hd_names_t *t, double zipf, const char *qtypes, double miss, char *err, size_t errlen) {
    if (!t->count) { snprintf(err, errlen, "no names to ask for"); return -1; }
    int n = dq_parse_qtypes(qtypes, t->types, t->weights, err, errlen);
    if (n < 0) return -1;
    t->ntypes = (unsigned)n;
    t->wsum = 0;
    for (int i = 0; i < n; i++) t->wsum += t->weights[i];
    t->miss = miss;
    t->cum = malloc(t->count * sizeof *t->cum);
    if (!t->cum) { snprintf(err, errlen, "out of memory"); return -1; }
    double s = 0;
    for (size_t k = 0; k < t->count; k++) { s += pow((double)k + 1, -zipf); t->cum[k] = s; }
    return 0;
}

void hd_names_free(hd_names_t *t) {
    free(t->buf);
    free(t->n);
    free(t->cum);
    memset(t, 0, sizeof *t);
}

static double unit(uint64_t *rng) { return (double)(dq_rng_next(rng) >> 11) / 9007199254740992.0; }   /* [0, 1) */

size_t hd_names_draw(const hd_names_t *t, uint64_t *rng, bool hottest, uint8_t *out, uint16_t *qtype) {
    size_t lo = 0, hi = t->count - 1;
    if (!hottest) {
        double x = unit(rng) * t->cum[hi];
        while (lo < hi) {   /* the first name whose sum is above x */
            size_t mid = lo + (hi - lo) / 2;
            if (t->cum[mid] > x) hi = mid; else lo = mid + 1;
        }
    }
    const hd_name_t *e = &t->n[lo];
    *qtype = e->qtype;
    if (!e->qtype) {
        uint32_t w = (uint32_t)(dq_rng_next(rng) >> 33) % t->wsum;
        unsigned i = 0;
        while (w >= t->weights[i]) w -= t->weights[i++];
        *qtype = t->types[i];
    }
    size_t at = 0;
    if (!hottest && t->miss > 0 && unit(rng) < t->miss && e->nlen + 15u <= 255) {   /* a random label below the name: "nx" and 12 hex digits */
        static const char hex[] = "0123456789abcdef";
        uint64_t r = dq_rng_next(rng);
        out[0] = 14; out[1] = 'n'; out[2] = 'x';
        for (unsigned i = 0; i < 12; i++, r >>= 4) out[3 + i] = (uint8_t)hex[r & 15];
        at = 15;
    }
    memcpy(out + at, t->buf + e->off, e->nlen);
    return at + e->nlen;
}

/* ---------------------------------------------------------------- arrivals */
static double gap(hd_arr_t *a, double rate) { return -log(1.0 - unit(&a->rng)) / rate * 1e9; }   /* Poisson: exponential gaps */

void hd_arr_init(hd_arr_t *a, const hd_arrcfg_t *c, uint64_t seed) {
    memset(a, 0, sizeof *a);
    a->c = *c;
    a->rng = seed ? seed : 1;
    a->base_t = c->rate > 0 ? gap(a, c->rate) : INFINITY;
    a->flash_t = c->rate > 0 && c->flash_factor > 1 ? gap(a, c->rate * (c->flash_factor - 1)) : INFINITY;
    a->sync_t = c->sync_ns ? c->sync_ns : UINT64_MAX;
}

/* The base process runs on a clock that stands still between the bursts: on_ns of it are on_ns + off_ns of real time, so at the average rate it must be
 * (on + off) / on times as fast. */
static uint64_t base_real(const hd_arr_t *a) {
    double t = a->base_t;
    if (a->c.off_ns) {
        double all = (double)a->c.on_ns + (double)a->c.off_ns, on = (double)a->c.on_ns;
        t = t * on / all;
        double k = floor(t / on);
        t = k * all + (t - k * on);
    }
    return t < 9e18 ? (uint64_t)t : UINT64_MAX;
}

uint64_t hd_arr_peek(const hd_arr_t *a, int *kind) {
    uint64_t b = base_real(a), f = a->flash_t < (double)a->c.flash_len ? a->c.flash_at + (uint64_t)a->flash_t : UINT64_MAX, t = b;
    *kind = b == UINT64_MAX ? HD_ARR_NONE : HD_ARR_BASE;
    if (f < t) { t = f; *kind = HD_ARR_FLASH; }
    if (a->sync_t < t) { t = a->sync_t; *kind = HD_ARR_SYNC; }
    return t;
}

int hd_arr_take(hd_arr_t *a, unsigned *client) {
    int kind;
    hd_arr_peek(a, &kind);
    if (kind == HD_ARR_SYNC) {
        *client = a->sync_i++;
        if (a->sync_i >= a->c.nclients) { a->sync_i = 0; a->sync_t += a->c.sync_ns; }
        return kind;
    }
    *client = (unsigned)(dq_rng_next(&a->rng) >> 33) % a->c.nclients;
    if (kind == HD_ARR_FLASH) a->flash_t += gap(a, a->c.rate * (a->c.flash_factor - 1));
    else if (kind == HD_ARR_BASE) a->base_t += gap(a, a->c.rate);
    return kind;
}
