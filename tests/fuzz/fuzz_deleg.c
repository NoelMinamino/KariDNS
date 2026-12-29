/*
 * fuzz_deleg.c - the DelegInfos of DELEG and DELEGPARAM (dns_deleg.h; draft-ietf-deleg-13): RDATA octets to text and back, text to octets and back.
 *
 * Byte 0 says what the rest is.  Even: RDATA octets.  What dns_deleg_check() takes has a text (dns_deleg_to_text()), and dns_deleg_from_text() makes the same octets of it; what it refuses has no
 * text.  Odd: a text, split at blanks outside quotes as the zone file parser does.  The octets made of it pass dns_deleg_check(), and their text gives them again.  dns_deleg_lint() reads both.
 * A difference aborts.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* the fuzz object flags define it too */
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>

#include "dns_deleg.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

/* the tokens of a line, in place; at most cap */
static int split(char *p, const char **tok, int cap) {
    int n = 0;
    while (*p) {
        while (*p == ' ') p++;
        if (!*p || n == cap) break;
        tok[n++] = p;
        for (bool q = false; *p && (q || *p != ' '); p++) {
            if (*p == '\\' && p[1]) p++;
            else if (*p == '"') q = !q;
        }
        if (*p) *p++ = '\0';
    }
    return n;
}

static const char *read_text(char *text, uint8_t *out, size_t *len) {
    static const char *tok[70000];
    const int n = split(text, tok, 70000);
    if (n >= 2 && strcmp(tok[0], "\\#") == 0) {       /* (the parser reads the generic form itself) */
        *len = 0;
        return NULL;
    }
    return dns_deleg_from_text(tok, n, "example.test.", out, 65535, len);
}

static void octets(const uint8_t *rd, size_t len) {
    static uint8_t back[65535];
    char *t = dns_deleg_text_dup(rd, len);
    (void)dns_deleg_lint(rd, len, "sub.example.test.");
    if (dns_deleg_check(rd, len) != NULL) {
        if (t) abort();
        return;
    }
    if (!t) abort();
    char *copy = strdup(t);
    size_t n = 0;
    if (!copy) abort();
    const char *why = read_text(t, back, &n);
    if (why || n != len || (len && memcmp(back, rd, len) != 0)) {
        fprintf(stderr, "fuzz_deleg: %s: the text '%s' gives %zu octets, not the %zu\n", why ? why : "no error", copy, n, len);
        abort();
    }
    free(copy);
    free(t);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t rd[65535];
    if (size < 1 || size > 4096) return 0;
    if (!(data[0] & 1)) {
        octets(data + 1, size - 1);
        return 0;
    }
    char *text = malloc(size);
    if (!text) return 0;
    size_t w = 0, len = 0;
    for (size_t i = 1; i < size; i++) text[w++] = data[i] >= 0x20 && data[i] < 0x7F ? (char)data[i] : ' ';
    text[w] = '\0';
    if (read_text(text, rd, &len) == NULL) {
        if (dns_deleg_check(rd, len) != NULL) abort();
        octets(rd, len);
    }
    free(text);
    return 0;
}
