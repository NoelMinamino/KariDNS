/*
 * fuzz_zone_krs.c - the reader of KRS1 streams (dns_zone_krs.c, docs/krs1-spec.md), which reads the zones of another server.
 *
 * The first octet is the size of the chunks the stream comes in (0: all at once), the rest is the stream.  Each chunk is a buffer of its own, so
 * a read behind it is found.  The invariant (the harness aborts when it fails): there is one encoding for one content, so what the reader accepts
 * is written again octet by octet as it was read, and has the same content id.  Seeds: the streams of tests/vectors/krs1.txt.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dns_zone_krs.h"

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) { (void)path; (void)flags; (void)mode; (void)writable; return -1; }

typedef struct { const uint8_t *want; size_t left; } cmp_t;
static int compare(void *ud, const uint8_t *p, size_t n) {
    cmp_t *c = ud;
    if (n > c->left || memcmp(p, c->want, n) != 0) abort();
    c->want += n;
    c->left -= n;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    const size_t chunk = data[0] ? data[0] : size;
    data++;
    size--;
    cmp_t c = { data, size };
    krs_reader_t *r = krs_reader_new(false);
    krs_writer_t *w = krs_writer_new(false, compare, &c);
    if (!r || !w) abort();
    krs_rc_t rc = KRS_MORE;
    krs_item_t it;
    for (size_t at = 0; at < size && rc == KRS_MORE; at += chunk) {
        const size_t n = size - at < chunk ? size - at : chunk;
        uint8_t *part = malloc(n);
        if (!part) abort();
        memcpy(part, data + at, n);
        krs_reader_feed(r, part, n);
        while ((rc = krs_reader_next(r, &it)) == KRS_OK)
            if (krs_writer_put(w, &it) != KRS_OK) abort();
        free(part);
    }
    uint8_t a[KRS_ID_LEN], b[KRS_ID_LEN];
    if (rc >= 0 && krs_reader_finish(r, a) == KRS_OK) {
        if (krs_writer_finish(w, b, NULL) != KRS_OK || c.left != 0 || memcmp(a, b, sizeof(a)) != 0) abort();
    } else if (krs_reader_why(r)[0] == '\0') {
        abort();      /* refused without a reason */
    }
    krs_reader_free(r);
    krs_writer_free(w);
    return 0;
}
