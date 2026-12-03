/* libFuzzer harness: the bytes dnsqps reads from a TCP connection (RFC 7766): the stream assembler (a two-octet length and that many octets, RFC 1035 4.2.2)
 * fed in chunks of any size, and the answer parser on every message it returns.  The first octet of the input picks the chunk size; the checks are the
 * sanitizers and the invariants below. */
#include "../../tools/dnsqps.h"
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    size_t chunk = (size_t)(data[0] % 61) + 1;
    data++;
    size--;
    dq_tcp_rx_t rx;
    dq_tcp_rx_init(&rx);
    size_t fed = 0, taken = 0;
    while (fed < size) {
        size_t n = size - fed < chunk ? size - fed : chunk, av;
        uint8_t *sp = dq_tcp_rx_space(&rx, &av);
        if (!sp) break;
        if (n > av) n = av;
        memcpy(sp, data + fed, n);
        dq_tcp_rx_commit(&rx, n);
        fed += n;
        const uint8_t *m;
        size_t ml;
        while (dq_tcp_rx_next(&rx, &m, &ml)) {
            taken += 2 + ml;
            if (ml >= 12) {
                dq_resp_t r;
                dq_resp_parse(m, ml, &r);
            }
        }
    }
    if (taken > fed) abort();                       /* more consumed than fed */
    if ((taken < fed) != dq_tcp_rx_partial(&rx)) abort();   /* what is left is an unfinished message, and only that */
    dq_tcp_rx_free(&rx);
    return 0;
}
