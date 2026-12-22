/* libFuzzer harness of the anonymizer and the secret redactor of karictl support-report (tools/admin/karictl_report.c): the
 * configuration walker and the free text, with and without --names.  Not only "no crash": the input also makes a secret, and
 * the secret must not be in what is written.
 *
 *   byte 0      the characters of the secret: even = letters and digits, odd = every printable one
 *   byte 1      its length: 8 to 57 characters
 *   then        the characters of the secret after "Qz" (no pseudonym and no fixed text of the report has a "Qz")
 *   the rest    the text; a byte 1 in it stands for the secret
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "../../tools/admin/karictl_report.h"

/* secret NULL: the text without it, also without one the fuzzer wrote there itself (no "Q" stays) */
static void put_text(kr_buf_t *b, const uint8_t *d, size_t n, const char *secret) {
    for (size_t i = 0; i < n; i++) {
        if (d[i] != 1) kr_put(b, !secret && d[i] == 'Q' ? "q" : (const char *)d + i, 1);
        else if (secret) kr_puts(b, secret);
    }
}

static void check(const kr_buf_t *out, const char *secret, const char *what, int names) {
    const size_t l = strlen(secret);
    if (out->oom) __builtin_trap();
    for (size_t i = 0; i + l <= out->len; i++) {
        if (memcmp(out->p + i, secret, l) != 0) continue;
        fprintf(stderr, "the secret <%s> is in the output of %s (names %d):\n%.*s\n", secret, what, names, (int)out->len, out->p);
        __builtin_trap();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2 || size > (1u << 16)) return 0;
    const bool any = data[0] & 1;
    const size_t body = 6 + data[1] % 50;
    char secret[64] = "Qz";
    data += 2; size -= 2;
    if (size < body) return 0;
    for (size_t i = 0; i < body; i++) {
        static const char an[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        char c = any ? (char)('!' + data[i] % 94) : an[data[i] % 62];
        if (c == '"' || c == '\\') c = '\'';         /* (they end or change a quoted text) */
        secret[2 + i] = c;
    }
    data += body; size -= body;

    kr_buf_t known = { 0 }, plain = { 0 }, conf = { 0 }, text = { 0 };
    put_text(&known, data, size, secret);
    put_text(&plain, data, size, NULL);
    /* the same text without the secret, then the places where a secret nobody has named is recognized */
    kr_put(&conf, plain.p, plain.len);
    kr_puts(&conf, "\ndatabase { conninfo \"host=h password="); kr_puts(&conf, secret);
    kr_puts(&conf, " user=u\"; dsn \"postgres://joe:"); kr_puts(&conf, secret);
    kr_puts(&conf, "@h/db\"; };\n");
    kr_put(&text, plain.p, plain.len);
    static const char *const before[] = { "\npassword=", " x\npostgres://joe:", "@h/db x\nBearer ", " x\nAuthorization: Basic " };
    for (size_t i = 0; i < sizeof(before) / sizeof(before[0]); i++) { kr_puts(&text, before[i]); kr_puts(&text, secret); }
    kr_puts(&text, "\n");

    for (int names = 0; names < 2; names++) {
        kr_buf_t out = { 0 };
        kr_anon_t *a = kr_anon_new(names);
        if (!a) __builtin_trap();
        /* a secret nobody has named */
        kr_text(a, text.p, text.len, &out);
        check(&out, secret, "kr_text, a secret by its place", names);
        kr_buf_free(&out);
        kr_config(a, conf.p, conf.len, &out);
        check(&out, secret, "kr_config, a secret by its place", names);
        kr_buf_free(&out);
        kr_anon_free(a);

        /* a secret of the configuration, wherever it comes again */
        a = kr_anon_new(names);
        if (!a) __builtin_trap();
        kr_buf_t key = { 0 };
        kr_puts(&key, "key k { secret \""); kr_puts(&key, secret); kr_puts(&key, "\"; };\n");
        kr_learn_config(a, key.p, key.len);
        kr_buf_free(&key);
        kr_config(a, known.p ? known.p : "", known.len, &out);
        check(&out, secret, "kr_config", names);
        kr_buf_free(&out);
        kr_text(a, known.p ? known.p : "", known.len, &out);
        check(&out, secret, "kr_text", names);
        kr_buf_free(&out);
        if (known.p) kr_path(a, known.p, &out);
        check(&out, secret, "kr_path", names);
        kr_buf_free(&out);
        if (kr_anon_failed(a)) __builtin_trap();
        kr_anon_free(a);
    }
    kr_buf_free(&known);
    kr_buf_free(&plain);
    kr_buf_free(&conf);
    kr_buf_free(&text);
    return 0;
}
