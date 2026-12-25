/* libFuzzer harness: what dnsherd reads from the network (tools/dnsherd): an answer goes to the client's state machine as the reply to a query of its own, then
 * into a forwarder's cache.  The first octet chooses the client's options and whether the answer gets the right ID, the rest is the answer; the virtual clock
 * runs on.  Every input is a packet from an untrusted peer; the checks are the sanitizers, and that a lookup ends. */
#include "../../tools/dnsherd/dnsherd_cache.h"
#include "../../tools/dnsherd/dnsherd_client.h"
#include <stdlib.h>
#include <string.h>

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const uint8_t name[] = { 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
    if (size < 1 || size > 4096) return 0;
    uint8_t opt = data[0];
    data++;
    size--;
    uint8_t *p = malloc(size ? size : 1);   /* a block of its own: a read past the end is seen */
    if (!p) return 0;
    if (size) memcpy(p, data, size);
    hd_ccfg_t cfg = { .nsrv = 2, .select = opt & 3 ? HD_SEL_RR : HD_SEL_RTT, .timeout_ns = 1000000000, .max_timeout_ns = 4000000000, .backoff = 2, .tries = 3, .dead_after = 2,
                      .reprobe_ns = 5000000000, .edns = !(opt & 4), .cookies = !(opt & 8), .rd = true, .bufsize = 1232, .edns_timeouts = 1, .edns_hold_ns = 9000000000 };
    static hd_counts_t ct;
    static hd_ans_t ans;
    hd_mach_t m = { &cfg, &ct, 1u + opt };
    hd_srv_t srv[2];
    hd_client_t c;
    hd_cache_t *cache = hd_cache_new(4);
    hd_client_init(&m, &c, srv);
    uint64_t now = 1000000000;
    for (int round = 0; cache && round < 3; round++) {
        hd_lookup_t l;
        memset(&l, 0, sizeof l);
        memcpy(l.name, name, sizeof name);
        l.nlen = sizeof name;
        l.qtype = opt & 16 ? 28 : 1;
        int a = hd_lookup_start(&m, &c, &l, now), n = 0;
        while (a == HD_SEND || a == HD_WAIT) {
            uint8_t q[HD_QMAX];
            if (++n > 64) abort();   /* a lookup that never ends */
            if (a == HD_WAIT) {
                now = l.deadline;
                a = hd_lookup_timeout(&m, &c, &l, now);
                continue;
            }
            if (!hd_lookup_query(&m, &c, &l, q, sizeof q)) abort();
            if (!(opt & 32) && size >= 2) { p[0] = (uint8_t)(l.id >> 8); p[1] = (uint8_t)l.id; }
            for (size_t i = 0; l.cookie_sent && opt & 64 && i + 8 <= size; i++)   /* the client cookie, where the input has eight 'C' */
                if (!memcmp(data + i, "CCCCCCCC", 8)) { memcpy(p + i, l.cc, 8); break; }
            now += 1000000;
            a = hd_lookup_answer(&m, &c, &l, now, p, size);
        }
        hd_resp_t r;
        if (a == HD_OK && hd_resp_parse(p, size, &r) == 0) {
            hd_resp_answer(p, size, &r, l.name, l.nlen, l.qtype, &ans);
            hd_cache_put(cache, now, &ans, l.qtype, false);
            hd_cache_get(cache, now, l.name, l.nlen, l.qtype, false);
            hd_cache_get(cache, now + 5000000000, ans.name[ans.n], ans.nlen[ans.n], l.qtype, false);
        }
    }
    hd_cache_free(cache);
    free(p);
    return 0;
}
