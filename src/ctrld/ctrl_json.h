#ifndef CTRL_JSON_H
#define CTRL_JSON_H

/*
 * ctrl_json.h - the JSON of karidns-ctrl (RFC 8259): it reads one object of strings, whole numbers and booleans, and writes such objects.
 *
 * The reader is strict, because a request that is understood by half would be executed by half: unknown forms, a key twice, a number that is not a whole one
 * from 0 to 2^64 - 1, arrays, a second level of nesting, U+0000 and octets that are not UTF-8 are errors.  It has no recursion.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CJ_MEMBERS 32
typedef enum { CJ_STRING = 1, CJ_NUMBER, CJ_BOOL, CJ_NULL, CJ_OBJECT } cj_type_t;
typedef struct {
    int in;                                      /* the member whose object it is in, -1: the top */
    cj_type_t type;
    const char *key, *str;                       /* str: CJ_STRING, NUL-terminated */
    size_t len;                                  /* of str */
    uint64_t num;
    bool on;                                     /* CJ_BOOL */
} cj_member_t;
typedef struct {
    int n;
    cj_member_t m[CJ_MEMBERS];
    char *text;                                  /* the keys and strings */
    size_t cap;
} cj_doc_t;
/* p[0..n) is one object, with white space around it at most.  false: err says what is wrong and where.  cj_free() in both cases */
bool cj_parse(cj_doc_t *d, const char *p, size_t n, char *err, size_t errlen);
void cj_free(cj_doc_t *d);                       /* wipes the text */
const cj_member_t *cj_get(const cj_doc_t *d, int in, const char *key);     /* NULL: there is none */
int cj_index(const cj_doc_t *d, const cj_member_t *m);

/* A text that grows up to a limit.  Once something did not fit, `bad` stays set and nothing more is written */
typedef struct {
    char *p;
    size_t len, cap, max;
    bool bad, some;                              /* some: a member was written, so the next one needs a comma */
} cj_out_t;
void cj_out_init(cj_out_t *o, size_t max);
void cj_out_free(cj_out_t *o);
void cj_raw(cj_out_t *o, const char *s);
void cj_open(cj_out_t *o, const char *key, char bracket);        /* { or [; key NULL: no key */
void cj_close(cj_out_t *o, char bracket);                        /* } or ] */
/* s of n octets: escaped; an octet that is no UTF-8 becomes U+FFFD (src/lib/dns_json.c), DEL and the C1 control characters are escaped too */
void cj_str(cj_out_t *o, const char *key, const char *s, size_t n);
void cj_u64(cj_out_t *o, const char *key, uint64_t v);
void cj_i64(cj_out_t *o, const char *key, int64_t v);
void cj_bool(cj_out_t *o, const char *key, bool v);
void cj_hex(cj_out_t *o, const char *key, const uint8_t *b, size_t n);
void cj_base64(cj_out_t *o, const char *key, const uint8_t *b, size_t n);

/* text to octets: exactly n of them, or false */
bool cj_unhex(const char *s, uint8_t *out, size_t n);
/* RFC 4648 section 4 with its padding.  The number of octets, -1: not base64, or more than cap */
long cj_unbase64(const char *s, size_t len, uint8_t *out, size_t cap);

#endif
