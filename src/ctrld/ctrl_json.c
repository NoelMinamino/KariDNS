/*
 * ctrl_json.c - the JSON of karidns-ctrl.  See ctrl_json.h.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lib/dns_json.h"
#include "ctrl_json.h"

/* === reading ================================================================================================================================================ */

typedef struct {
    const char *start, *p, *end;
    char *out;                                   /* where the next string goes, in d->text */
    char *err;
    size_t errlen;
} in_t;

static bool wrong(in_t *i, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static bool wrong(in_t *i, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(i->err, i->errlen, fmt, ap);
    va_end(ap);
    if (n >= 0 && (size_t)n < i->errlen) snprintf(i->err + n, i->errlen - (size_t)n, " (character %zu)", (size_t)(i->p - i->start) + 1);
    return false;
}

static void blank(in_t *i) { while (i->p < i->end && (*i->p == ' ' || *i->p == '\t' || *i->p == '\n' || *i->p == '\r')) i->p++; }

static bool take(in_t *i, char c) {
    blank(i);
    if (i->p == i->end || *i->p != c) return false;
    i->p++;
    return true;
}

static int hex_digit(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }

/* the four digits of \uXXXX; -1: they are not there */
static long unit(in_t *i) {
    long v = 0;
    if (i->end - i->p < 4) return -1;
    for (int k = 0; k < 4; k++) {
        const int h = hex_digit(i->p[k]);
        if (h < 0) return -1;
        v = v << 4 | h;
    }
    i->p += 4;
    return v;
}

/* what follows a backslash.  The result is never longer than its spelling, so d->text (as long as the input) is enough */
static bool escape(in_t *i) {
    static const char FROM[] = "\"\\/bfnrt", TO[] = "\"\\/\b\f\n\r\t";
    const char c = i->p < i->end ? *i->p++ : 0;
    const char *const at = c ? strchr(FROM, c) : NULL;
    if (at) {
        *i->out++ = TO[at - FROM];
        return true;
    }
    long v = c == 'u' ? unit(i) : -1;
    if (v < 0) return wrong(i, "a bad escape in a string");
    if (v >= 0xD800 && v < 0xDC00) {                                     /* a pair of surrogates */
        const bool two = i->end - i->p >= 6 && i->p[0] == '\\' && i->p[1] == 'u';
        if (two) i->p += 2;
        const long w = two ? unit(i) : -1;
        if (w < 0xDC00 || w > 0xDFFF) return wrong(i, "half of a surrogate pair");
        v = 0x10000 + ((v - 0xD800) << 10) + (w - 0xDC00);
    } else if (v >= 0xDC00 && v <= 0xDFFF) {
        return wrong(i, "half of a surrogate pair");
    }
    if (v == 0) return wrong(i, "U+0000 in a string");
    if (v < 0x80) {
        *i->out++ = (char)v;
    } else if (v < 0x800) {
        *i->out++ = (char)(0xC0 | v >> 6);
        *i->out++ = (char)(0x80 | (v & 63));
    } else if (v < 0x10000) {
        *i->out++ = (char)(0xE0 | v >> 12);
        *i->out++ = (char)(0x80 | (v >> 6 & 63));
        *i->out++ = (char)(0x80 | (v & 63));
    } else {
        *i->out++ = (char)(0xF0 | v >> 18);
        *i->out++ = (char)(0x80 | (v >> 12 & 63));
        *i->out++ = (char)(0x80 | (v >> 6 & 63));
        *i->out++ = (char)(0x80 | (v & 63));
    }
    return true;
}

/* the opening quote has been read */
static bool string(in_t *i, const char **s, size_t *len) {
    char *const at = i->out;
    for (;;) {
        if (i->p == i->end) return wrong(i, "a string without its end");
        const unsigned char c = (unsigned char)*i->p;
        if (c == '"') break;
        if (c < 0x20) return wrong(i, "a control character in a string");
        if (c == '\\') {
            i->p++;
            if (!escape(i)) return false;
            continue;
        }
        const size_t n = dns_json_utf8_len(i->p, (size_t)(i->end - i->p));
        if (!n) return wrong(i, "a string that is not UTF-8");
        memcpy(i->out, i->p, n);
        i->out += n;
        i->p += n;
    }
    i->p++;
    *s = at;
    *len = (size_t)(i->out - at);
    *i->out++ = '\0';                                                    /* (its two quotes were longer) */
    return true;
}

static bool number(in_t *i, uint64_t *v) {
    const char *const at = i->p;
    *v = 0;
    while (i->p < i->end && *i->p >= '0' && *i->p <= '9') {
        const uint64_t d = (uint64_t)(*i->p - '0');
        if (*v > (UINT64_MAX - d) / 10) return wrong(i, "a number that is too large");
        *v = *v * 10 + d;
        i->p++;
    }
    if (i->p == at || (*at == '0' && i->p - at > 1) || (i->p < i->end && strchr(".eE+-", *i->p))) return wrong(i, "a number that is not a whole one from 0 on");
    return true;
}

static bool word(in_t *i, const char *w) {
    const size_t n = strlen(w);
    if ((size_t)(i->end - i->p) < n || memcmp(i->p, w, n) != 0) return false;
    i->p += n;
    return true;
}

/* a value that is no object; in: the member it belongs to */
static bool value(in_t *i, cj_member_t *m) {
    const char c = i->p < i->end ? *i->p : 0;
    if (c == '"') {
        i->p++;
        m->type = CJ_STRING;
        return string(i, &m->str, &m->len);
    }
    if ((c >= '0' && c <= '9') || c == '-') {
        m->type = CJ_NUMBER;
        return number(i, &m->num);
    }
    m->on = word(i, "true");
    m->type = CJ_BOOL;
    if (m->on || word(i, "false")) return true;
    m->type = CJ_NULL;
    if (word(i, "null")) return true;
    return wrong(i, c == '[' ? "an array, which is not used here" : "no value");
}

static bool members(cj_doc_t *d, in_t *i) {
    int in = -1;
    bool first = true;
    if (!take(i, '{')) return wrong(i, "not an object");
    for (;;) {
        if (take(i, '}')) {                                              /* the end of an object */
            if (in < 0) return true;
            in = -1;
            first = false;
            continue;
        }
        if (!first && !take(i, ',')) return wrong(i, "no comma and no end of the object");
        if (!take(i, '"')) return wrong(i, "no name of a member");
        if (d->n == CJ_MEMBERS) return wrong(i, "too many members");
        cj_member_t *const m = &d->m[d->n];
        size_t len;
        memset(m, 0, sizeof(*m));
        m->in = in;
        if (!string(i, &m->key, &len)) return false;
        if (cj_get(d, in, m->key)) return wrong(i, "a member that is there twice");
        if (!take(i, ':')) return wrong(i, "no colon after a name");
        blank(i);
        first = false;
        if (in < 0 && take(i, '{')) {
            m->type = CJ_OBJECT;
            in = d->n;
            first = true;
        } else if (!value(i, m)) {
            return false;
        }
        d->n++;
    }
}

bool cj_parse(cj_doc_t *d, const char *p, size_t n, char *err, size_t errlen) {
    memset(d, 0, sizeof(*d));
    d->cap = n + 1;
    d->text = malloc(d->cap);
    if (!d->text) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    in_t i = { .start = p, .p = p, .end = p + n, .out = d->text, .err = err, .errlen = errlen };
    if (!members(d, &i)) return false;
    blank(&i);
    return i.p == i.end || wrong(&i, "something after the object");
}

void cj_free(cj_doc_t *d) {
    volatile char *const t = d->text;
    for (size_t i = 0; t && i < d->cap; i++) t[i] = 0;
    free(d->text);
    memset(d, 0, sizeof(*d));
}

const cj_member_t *cj_get(const cj_doc_t *d, int in, const char *key) {
    for (int i = 0; i < d->n; i++) if (d->m[i].in == in && strcmp(d->m[i].key, key) == 0) return &d->m[i];
    return NULL;
}

int cj_index(const cj_doc_t *d, const cj_member_t *m) { return (int)(m - d->m); }

/* === writing ================================================================================================================================================ */

void cj_out_init(cj_out_t *o, size_t max) {
    memset(o, 0, sizeof(*o));
    o->max = max;
}

void cj_out_free(cj_out_t *o) {
    free(o->p);
    memset(o, 0, sizeof(*o));
}

/* room for n more octets and the NUL */
static bool grow(cj_out_t *o, size_t n) {
    if (o->bad || n > o->max || o->len > o->max - n) {
        o->bad = true;
        return false;
    }
    if (o->len + n < o->cap) return true;
    size_t cap = o->cap ? o->cap : 256;
    while (cap <= o->len + n) cap *= 2;
    char *const p = realloc(o->p, cap);
    if (!p) {
        o->bad = true;
        return false;
    }
    o->p = p;
    o->cap = cap;
    return true;
}

static void put(cj_out_t *o, const char *s, size_t n) {
    if (!grow(o, n)) return;
    memcpy(o->p + o->len, s, n);
    o->len += n;
    o->p[o->len] = '\0';
}

void cj_raw(cj_out_t *o, const char *s) { put(o, s, strlen(s)); }

static void text(cj_out_t *o, const char *s, size_t n) {
    put(o, "\"", 1);
    for (size_t i = 0; i < n;) {
        size_t k = i;                                                    /* up to the next C1 control character, which a terminal may obey: C2 80 to C2 9F */
        while (k < n && !(k + 1 < n && (unsigned char)s[k] == 0xC2 && (unsigned char)s[k + 1] >= 0x80 && (unsigned char)s[k + 1] < 0xA0)) k++;
        if (grow(o, 6 * (k - i))) o->len += dns_json_escape(o->p + o->len, 6 * (k - i) + 1, s + i, k - i);
        if (k < n) {
            char u[8];
            snprintf(u, sizeof(u), "\\u00%02x", (unsigned)(unsigned char)s[k + 1]);
            put(o, u, 6);
            k += 2;
        }
        i = k;
    }
    put(o, "\"", 1);
}

static void name(cj_out_t *o, const char *key) {
    if (o->some) put(o, ",", 1);
    o->some = true;
    if (!key) return;
    text(o, key, strlen(key));
    put(o, ":", 1);
}

void cj_open(cj_out_t *o, const char *key, char bracket) {
    name(o, key);
    put(o, &bracket, 1);
    o->some = false;
}

void cj_close(cj_out_t *o, char bracket) {
    put(o, &bracket, 1);
    o->some = true;
}

void cj_str(cj_out_t *o, const char *key, const char *s, size_t n) {
    name(o, key);
    text(o, s, n);
}

void cj_u64(cj_out_t *o, const char *key, uint64_t v) {
    char t[24];
    name(o, key);
    snprintf(t, sizeof(t), "%llu", (unsigned long long)v);
    cj_raw(o, t);
}

void cj_i64(cj_out_t *o, const char *key, int64_t v) {
    char t[24];
    name(o, key);
    snprintf(t, sizeof(t), "%lld", (long long)v);
    cj_raw(o, t);
}

void cj_bool(cj_out_t *o, const char *key, bool v) {
    name(o, key);
    cj_raw(o, v ? "true" : "false");
}

void cj_hex(cj_out_t *o, const char *key, const uint8_t *b, size_t n) {
    name(o, key);
    put(o, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        char t[4];
        snprintf(t, sizeof(t), "%02x", b[i]);
        put(o, t, 2);
    }
    put(o, "\"", 1);
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void cj_base64(cj_out_t *o, const char *key, const uint8_t *b, size_t n) {
    name(o, key);
    put(o, "\"", 1);
    for (size_t i = 0; i < n; i += 3) {
        const unsigned v = (unsigned)b[i] << 16 | (i + 1 < n ? (unsigned)b[i + 1] << 8 : 0) | (i + 2 < n ? b[i + 2] : 0);
        const char t[4] = { B64[v >> 18], B64[v >> 12 & 63], i + 1 < n ? B64[v >> 6 & 63] : '=', i + 2 < n ? B64[v & 63] : '=' };
        put(o, t, 4);
    }
    put(o, "\"", 1);
}

bool cj_unhex(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n) return false;
    for (size_t i = 0; i < n; i++) {
        const int a = hex_digit(s[2 * i]), b = hex_digit(s[2 * i + 1]);
        if (a < 0 || b < 0) return false;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return true;
}

long cj_unbase64(const char *s, size_t len, uint8_t *out, size_t cap) {
    size_t o = 0;
    if (len % 4) return -1;
    for (size_t i = 0; i < len; i += 4) {
        const bool last = i + 4 == len;
        const int pad = last && s[i + 3] == '=' ? (s[i + 2] == '=' ? 2 : 1) : 0;
        unsigned v = 0;
        for (int k = 0; k < 4; k++) {
            const char *const at = k >= 4 - pad ? B64 : s[i + (size_t)k] ? strchr(B64, s[i + (size_t)k]) : NULL;
            if (!at) return -1;
            v = v << 6 | (unsigned)(at - B64);
        }
        if ((pad == 1 && v & 0xff) || (pad == 2 && v & 0xffff)) return -1;   /* there is one spelling of each value */
        for (int k = 0; k < 3 - pad; k++) {
            if (o == cap) return -1;
            out[o++] = (uint8_t)(v >> (16 - 8 * k));
        }
    }
    return (long)o;
}
