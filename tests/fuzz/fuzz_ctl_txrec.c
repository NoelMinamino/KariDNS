/*
 * fuzz_ctl_txrec.c - libFuzzer harness for what karidns-ctrl-tx reads (src/ctl/ctl_txrec.c): a configuration set, then records in pieces of any size.
 * The oracle is written on its own: whatever the guards let through is a datagram that a responder sends, to an address that may get one, and no more of
 * them than the rates allow.
 */
#include "ctl_txrec.h"

#include <stdio.h>
#include <stdlib.h>

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static bool may(const ctl_set_t *s, const ctl_txrec_t *r, const uint8_t *p) {
    const uint8_t *const a = r->to.addr;
    if (r->len < 33 || r->len > 1200 || (p[0] != 2 && p[0] != 3 && p[0] != 5) || p[1] != 1 || r->to.port == 0) return false;
    if (r->to.family == 4 && (a[0] == 0 || a[0] >= 224)) return false;
    if (r->to.family == 6 && (a[0] == 0xff || (a[0] == 0xfe && a[1] >= 0x80 && a[1] < 0xc0))) return false;
    if (!s->allow_set) return true;
    for (unsigned i = 0; i < s->nallow; i++) {
        unsigned k = 0;
        if (s->allow[i].family != r->to.family) continue;
        while (k < s->allow[i].prefix && ((s->allow[i].addr[k / 8] ^ a[k / 8]) & (0x80 >> k % 8)) == 0) k++;
        if (k == s->allow[i].prefix) return true;
    }
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static ctl_set_t set;
    static ctl_set_rd_t srd;
    static ctl_txrec_rd_t rd;
    static uint8_t again[CTL_SET_MAX > CTL_TXREC_MAX ? CTL_SET_MAX : CTL_TXREC_MAX];
    ctl_txguard_t g;
    if (size < 1) return 0;
    const size_t step = 1 + data[0];
    size_t at = 1, n;
    int got = 0;
    memset(&srd, 0, sizeof(srd));
    memset(&rd, 0, sizeof(rd));
    memset(&set, 0, sizeof(set));
    while (got == 0) {
        const size_t start = srd.have;
        uint8_t *p = ctl_set_room(&srd, &n);
        MUST(p == srd.b + start && n > 0 && start + n <= sizeof(srd.b));
        if (n > step) n = step;
        if (n > size - at) n = size - at;
        if (n == 0) return 0;
        memcpy(p, data + at, n);
        at += n;
        got = ctl_set_took(&srd, n, &set);
    }
    if (got < 0) return 0;
    MUST(ctl_set_put(again, &set) == at - 1 && memcmp(again, data + 1, at - 1) == 0);      /* there is one form of a set */
    uint64_t mono = 5 * CTL_SEC, answers = 0, sent = 0;
    const uint64_t t0 = mono;
    ctl_txguard_init(&g, &set, mono);
    for (;;) {
        uint8_t *p = ctl_txrec_room(&rd, &n);
        MUST(p >= rd.b && n > 0 && p + n <= rd.b + sizeof(rd.b));
        if (n > step) n = step;
        if (n > size - at) n = size - at;
        if (n == 0) return 0;
        memcpy(p, data + at, n);
        at += n;
        const int r = ctl_txrec_took(&rd, n);
        if (r < 0) return 0;
        if (r == 0) continue;
        MUST(ctl_txrec_put(again, &rd.rec, rd.b + CTL_TXREC_HDR) == CTL_TXREC_HDR + (size_t)rd.rec.len && memcmp(again, rd.b, CTL_TXREC_HDR + (size_t)rd.rec.len) == 0);
        if (rd.rec.kind == CTL_TX_FLUSH) {
            mono += 1000;
            continue;
        }
        const uint8_t *const pay = rd.b + CTL_TXREC_HDR;
        const int why = ctl_txguard(&g, &set, data[0] & 1 ? 4 : 6, &rd.rec, pay, mono);
        MUST(why >= 0 && why < CTL_TXG_COUNT);
        if (why == CTL_TXG_SEND) {
            MUST(may(&set, &rd.rec, pay));
            sent++;
            answers += pay[0] != 3;
            MUST(answers <= 160 + (mono - t0) * 160 / CTL_SEC + 1);
            MUST(sent <= set.dgrams + (mono - t0) * set.dgrams / CTL_SEC + 1);
        } else if (why != CTL_TXG_HS_RATE && why != CTL_TXG_RATE) {
            MUST(why == CTL_TXG_ADDRESS || !may(&set, &rd.rec, pay));
        }
    }
}
