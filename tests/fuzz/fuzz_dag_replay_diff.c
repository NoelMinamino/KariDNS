#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

#include "../../tools/dag/dag_replay.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

/* The result is the same the other way round, and the classes do not contradict the differences they stand for. */
static void diff_both_ways(const uint8_t *r1, size_t l1, const uint8_t *r2, size_t l2, bool ignore_ttl) {
    diff_result_t d, r;
    diff_dns_responses(r1, l1, r2, l2, ignore_ttl, &d);
    diff_dns_responses(r2, l2, r1, l1, ignore_ttl, &r);
    if (d.match != r.match || d.incomparable != r.incomparable || d.diff_flags != r.diff_flags || d.known_flags != r.known_flags ||
        d.known_only != r.known_only || d.ttl_only != r.ttl_only) abort();
    if (d.match && (d.incomparable || d.diff_flags || d.known_flags || d.known_only || d.ttl_only)) abort();
    if (!d.match && !d.incomparable && !d.diff_flags) abort();
    if (d.known_only && (!d.known_flags || d.ttl_only)) abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 65536) return 0;

    diff_result_t diff;
    memset(&diff, 0, sizeof(diff));
    bool ignore_ttl = (data[0] & 1);

    // Test identical responses (reflexivity test)
    diff_dns_responses(data, size, data, size, ignore_ttl, &diff);
    if (diff.match == diff.incomparable || diff.form_only) abort();

    // Test degenerate/NULL inputs
    diff_dns_responses(NULL, 0, data, size, ignore_ttl, &diff);
    diff_dns_responses(data, size, NULL, 0, ignore_ttl, &diff);
    diff_dns_responses(NULL, 0, NULL, 0, ignore_ttl, &diff);
    if (diff.match || !diff.incomparable) abort();   // two missing answers are no match

    // Test splitting data into two responses
    if (size >= 2) {
        size_t split_point = (size_t)data[0] % size;
        const uint8_t *resp1 = data + 1;
        size_t len1 = split_point;
        if (len1 > size - 1) len1 = size - 1;

        const uint8_t *resp2 = data + 1 + len1;
        size_t len2 = (size - 1) - len1;

        diff_both_ways(resp1, len1, resp2, len2, ignore_ttl);
    }

    // Test equal halves split
    size_t half = size / 2;
    diff_both_ways(data, half, data + half, size - half, ignore_ttl);

    return 0;
}
