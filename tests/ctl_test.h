#ifndef CTL_TEST_H
#define CTL_TEST_H

/*
 * ctl_test.h - what the tests of src/ctl/ share: a check, a repeatable random generator, and the rule for a libcrypto without ML-KEM / ML-DSA.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static uint64_t t_seed = 20260101;               /* a test can begin another sequence */
static inline uint64_t t_rand(void) {            /* splitmix64: the same sequence in every run */
    uint64_t z = (t_seed += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline void t_fill(void *p, size_t n) { for (size_t i = 0; i < n; i++) ((uint8_t *)p)[i] = (uint8_t)t_rand(); }

/* a template for mkdtemp() or mkstemp(), below TMPDIR */
static inline void t_template(char *out, size_t cap, const char *what) {
    const char *const tmp = getenv("TMPDIR");
    snprintf(out, cap, "%s/%s.XXXXXX", tmp && *tmp ? tmp : "/tmp", what);
}

/* a SKIP is a failure where OpenSSL 3.5 is expected */
static inline void t_no_pq(const char *what) {
    printf("  (SKIP %s: no ML-KEM-1024 / ML-DSA-87 in this OpenSSL; it needs OpenSSL 3.5 or later)\n", what);
    if (getenv("KARIDNS_REQUIRE_MLDSA")) { fprintf(stderr, "FAIL: KARIDNS_REQUIRE_MLDSA is set\n"); exit(1); }
}

#define RUN(f) do { printf("  %s\n", #f); fflush(stdout); f(); } while (0)

#endif
