/*
 * test_error_codes.c - the table of the error codes of the server's log (src/lib/dns_error_codes.h, 0.8 B4).
 *
 * What is checked: every entry has its form (ID = the code in capitals, "area.subject[.detail]", levels, prefixes, a description), no code or ID is
 * there twice, and none is a code of karicheck.  The calls and docs/errors.md are compared
 * with the table by tests/check_error_codes.pl.  Portable: no server.
 */
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef struct { const char *id, *code, *levels; int calls; const char *prefix, *desc; } err_code_t;
#define X(ID, code, levels, calls, prefix, desc) { #ID, code, levels, calls, prefix, desc },
static const err_code_t k_codes[] = {
#include "dns_error_codes.h"
};
#undef X
#define N_CODES (sizeof(k_codes) / sizeof(k_codes[0]))

/* the IDs as an enum: one that is there twice does not compile */
#define X(ID, code, levels, calls, prefix, desc) ERR_##ID,
enum {
#include "dns_error_codes.h"
    ERR_COUNT
};
#undef X

#define X(ID, name, sev, desc) name,
#define XR(ID, name, sev, desc) name,
static const char *const k_karicheck[] = {
#include "dns_diag_codes.h"
};
#undef X
#undef XR

static int g_run, g_fail;
#define CHECK(cond, ...) do { g_run++; if (!(cond)) { g_fail++; fprintf(stderr, "[FAIL] line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)

/* area.subject[.detail]...: words of a-z 0-9, joined by '-' inside a part */
static bool code_form(const char *s) {
    int dots = 0;
    char prev = '.';
    for (; *s; prev = *s++) {
        if (*s == '.' || *s == '-') {
            if (prev == '.' || prev == '-') return false;
            dots += *s == '.';
        } else if (!islower((unsigned char)*s) && !isdigit((unsigned char)*s)) return false;
    }
    return dots >= 1 && prev != '.' && prev != '-';
}

/* some of C E W, in this order, each once */
static bool levels_form(const char *s) {
    const char *all = "CEW";
    if (!*s) return false;
    for (; *s; s++) {
        const char *p = strchr(all, *s);
        if (!p) return false;
        all = p + 1;
    }
    return true;
}

static void test_forms(void) {
    CHECK(code_form("zone.load.parse") && code_form("conf.reload.restart-needed"), "good codes");
    CHECK(!code_form("zone") && !code_form(".zone") && !code_form("zone.") && !code_form("zone..a") && !code_form("zone.-a") && !code_form("zone.A") && !code_form("zone.a b") && !code_form(""), "bad codes");
    CHECK(levels_form("CEW") && levels_form("EW") && !levels_form("") && !levels_form("D") && !levels_form("WE") && !levels_form("EE") && !levels_form("N"), "levels");
}

static void test_table(void) {
    /* A chosen list: a code is for a line that somebody has to act on, and has a row in docs/errors.md and docs/monitoring.md.  Not one for every warning: whoever comes to the upper limit looks
     * first whether the new one, or an old one, is worth it, and then raises it */
    CHECK((size_t)ERR_COUNT == N_CODES && N_CODES >= 30 && N_CODES <= 70, "%zu codes: a curated list, not one for every warning", N_CODES);
    for (size_t i = 0; i < N_CODES; i++) {
        const err_code_t *c = &k_codes[i];
        char id[64];
        size_t n = 0;
        for (; c->code[n] && n < sizeof(id) - 1; n++) id[n] = c->code[n] == '.' || c->code[n] == '-' ? '_' : (char)toupper((unsigned char)c->code[n]);
        id[n] = '\0';
        CHECK(strcmp(id, c->id) == 0, "%s: the ID is %s, not %s", c->code, c->id, id);
        CHECK(code_form(c->code) && n <= 32, "%s: the form", c->code);
        CHECK(levels_form(c->levels), "%s: the levels '%s'", c->code, c->levels);
        CHECK(c->calls >= 1, "%s: the number of calls", c->code);
        CHECK(isalpha((unsigned char)c->prefix[0]) && c->prefix[strspn(c->prefix, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz ")] == '\0', "%s: the prefixes '%s'", c->code, c->prefix);
        CHECK(c->desc[0] && strlen(c->desc) <= 160 && !strchr(c->desc, '|'), "%s: the description", c->code);
        for (size_t j = 0; j < i; j++) CHECK(strcmp(c->code, k_codes[j].code) != 0, "%s is there twice", c->code);
        for (size_t j = 0; j < sizeof(k_karicheck) / sizeof(k_karicheck[0]); j++) CHECK(strcmp(c->code, k_karicheck[j]) != 0, "%s is a code of karicheck too", c->code);
    }
}

int main(void) {
    test_forms();
    test_table();
    printf("test_error_codes: %zu codes, %d checks, %d failed\n", N_CODES, g_run, g_fail);
    return g_fail ? 1 : 0;
}
