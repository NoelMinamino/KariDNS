/*
 * dns_json.c - a text as a JSON string (see dns_json.h).
 */
#include <stdbool.h>
#include <string.h>
#include "dns_json.h"

typedef struct {
    void (*put)(void *ud, const char *s, size_t n);
    void *ud;
    bool octets;                /* a bad byte as \u00XX, not as U+FFFD */
} esc_sink_t;

/* the length of the valid UTF-8 sequence at s[0..n) (RFC 3629: no overlong forms, no surrogates, nothing above U+10FFFF), or 0 */
size_t dns_json_utf8_len(const char *in, size_t n) {
    const unsigned char *s = (const unsigned char *)in;
    if (n == 0) return 0;
    unsigned char c = s[0];
    if (c < 0x80) return 1;
    if (c >= 0xC2 && c <= 0xDF) return n >= 2 && (s[1] & 0xC0) == 0x80 ? 2 : 0;
    if (c >= 0xE0 && c <= 0xEF) {
        if (n < 3 || (s[2] & 0xC0) != 0x80) return 0;
        unsigned char lo = c == 0xE0 ? 0xA0 : 0x80, hi = c == 0xED ? 0x9F : 0xBF;
        return s[1] >= lo && s[1] <= hi ? 3 : 0;
    }
    if (c >= 0xF0 && c <= 0xF4) {
        if (n < 4 || (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80) return 0;
        unsigned char lo = c == 0xF0 ? 0x90 : 0x80, hi = c == 0xF4 ? 0x8F : 0xBF;
        return s[1] >= lo && s[1] <= hi ? 4 : 0;
    }
    return 0;
}

static void esc_core(const unsigned char *s, size_t n, const esc_sink_t *k) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0, run = 0;
    while (i < n) {
        unsigned char c = s[i];
        bool special = c < 0x20 || c == 0x7F || c == '"' || c == '\\';
        size_t l = special ? 0 : dns_json_utf8_len((const char *)s + i, n - i);
        if (l > 0) {                                             /* part of the plain run */
            i += l;
            continue;
        }
        if (i > run) k->put(k->ud, (const char *)s + run, i - run);
        if (c == '"') k->put(k->ud, "\\\"", 2);
        else if (c == '\\') k->put(k->ud, "\\\\", 2);
        else if (c < 0x80 || k->octets) {
            char u[6] = { '\\', 'u', '0', '0', hex[c >> 4], hex[c & 15] };
            k->put(k->ud, u, 6);
        } else {
            k->put(k->ud, "\xEF\xBF\xBD", 3);                    /* U+FFFD for a byte that starts no valid sequence */
        }
        run = ++i;
    }
    if (i > run) k->put(k->ud, (const char *)s + run, i - run);
}

typedef struct { char *out; size_t cap, len; } esc_buf_t;

static void esc_put_buf(void *ud, const char *s, size_t n) {
    esc_buf_t *b = ud;
    if (b->cap > 0 && b->len < b->cap - 1) {
        size_t room = b->cap - 1 - b->len;
        memcpy(b->out + b->len, s, n < room ? n : room);
    }
    b->len += n;
}

size_t dns_json_escape(char *out, size_t cap, const char *in, size_t n) {
    esc_buf_t b = { out, cap, 0 };
    esc_sink_t k = { esc_put_buf, &b, false };
    esc_core((const unsigned char *)in, n, &k);
    if (cap > 0) out[b.len < cap - 1 ? b.len : cap - 1] = '\0';
    return b.len;
}

static void esc_put_file(void *ud, const char *s, size_t n) {
    (void)!fwrite(s, 1, n, (FILE *)ud);
}

static void fput_string(FILE *fp, const char *s, bool octets) {
    if (!s) {
        fputs("null", fp);
        return;
    }
    esc_sink_t k = { esc_put_file, fp, octets };
    fputc('"', fp);
    esc_core((const unsigned char *)s, strlen(s), &k);
    fputc('"', fp);
}

void dns_json_fput(FILE *fp, const char *s) { fput_string(fp, s, false); }
void dns_json_fput_octets(FILE *fp, const char *s) { fput_string(fp, s, true); }
