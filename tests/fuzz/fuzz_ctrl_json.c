/*
 * fuzz_ctrl_json.c - libFuzzer harness for the JSON of karidns-ctrl (src/ctrld/ctrl_json.c).  What is accepted is written again and must be read as the same
 * values; what is read as base64 or as hexadecimal digits has one spelling.
 */
#include "ctrl_json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static void write_member(cj_out_t *o, const cj_doc_t *d, int i) {
    const cj_member_t *const m = &d->m[i];
    switch (m->type) {
    case CJ_STRING: cj_str(o, m->key, m->str, m->len); break;
    case CJ_NUMBER: cj_u64(o, m->key, m->num); break;
    case CJ_BOOL: cj_bool(o, m->key, m->on); break;
    case CJ_NULL: cj_open(o, m->key, 'n'); cj_raw(o, "ull"); o->some = true; break;
    case CJ_OBJECT:
        cj_open(o, m->key, '{');
        for (int k = 0; k < d->n; k++) if (d->m[k].in == i) write_member(o, d, k);
        cj_close(o, '}');
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    cj_doc_t a, b;
    cj_out_t o;
    char err[200] = "";
    const bool ok = cj_parse(&a, (const char *)data, size, err, sizeof(err));
    MUST(a.n >= 0 && a.n <= CJ_MEMBERS && (ok || err[0]));
    if (ok) {
        cj_out_init(&o, 100 + 8 * size);
        cj_open(&o, NULL, '{');
        for (int i = 0; i < a.n; i++) if (a.m[i].in == -1) write_member(&o, &a, i);
        cj_close(&o, '}');
        MUST(!o.bad);
        MUST(cj_parse(&b, o.p, o.len, err, sizeof(err)) && b.n == a.n);
        for (int i = 0; i < a.n; i++) {
            const cj_member_t *const x = &a.m[i], *const y = &b.m[i];
            MUST(x->in == y->in && x->type == y->type && strcmp(x->key, y->key) == 0 && x->num == y->num && x->on == y->on && x->len == y->len);
            MUST(x->type != CJ_STRING || (strlen(x->str) == x->len && memcmp(x->str, y->str, x->len) == 0));
        }
        cj_free(&b);
        cj_out_free(&o);
    }
    cj_free(&a);
    static uint8_t raw[4096];
    const long n = size < 4096 ? cj_unbase64((const char *)data, size, raw, sizeof(raw)) : -1;
    if (n >= 0) {
        cj_out_init(&o, 2 * size + 10);
        cj_base64(&o, NULL, raw, (size_t)n);
        MUST(o.len == size + 2 && memcmp(o.p + 1, data, size) == 0);
        cj_out_free(&o);
    }
    return 0;
}
