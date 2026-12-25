/* The end of a zone transfer: the SOA records of its messages (dig 9.20 bin/dig/dighost.c check_for_more_data()).  No state but the caller's: used by the threads of dag_replay.c too */
#include "dag_xfr_scan.h"
#include "dns_wire.h"

/* isc_serial_ge(a, b) of BIND (lib/isc/serial.c): RFC 1982 a >= b (the pair 2^31 apart is "less" there) */
static bool axfr_serial_ge(uint32_t a, uint32_t b) {
    return a == b || (int32_t)(a - b) > 0;
}

void check_axfr_soa(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len, const char *name, const uint8_t *hdr, uint16_t rdlen) {
    (void)name;
    if (!state || !state->is_axfr || state->axfr_complete) return;
    const uint8_t *rdata = hdr + 10;

    size_t next1, next2;
    if (skip_wire_name(pkt, pkt_len, (size_t)(rdata - pkt), &next1) != 0) return;
    if (skip_wire_name(pkt, pkt_len, next1, &next2) != 0) return;
    if (next2 + 20 > (size_t)(rdata - pkt) + rdlen) return;

    const uint32_t serial = ((uint32_t)pkt[next2] << 24) | ((uint32_t)pkt[next2 + 1] << 16) | ((uint32_t)pkt[next2 + 2] << 8) | pkt[next2 + 3];
    if (state->soa_seen_count == 0) {
        state->first_serial = serial;
        state->soa_seen_count = 1;
        /* dig (bin/dig/dighost.c check_for_more_data()): an IXFR whose first SOA is not newer than the serial of the request (RFC 1982
         * comparison) is up to date, whatever follows it */
        if (state->is_ixfr && axfr_serial_ge(state->req_serial, serial)) state->axfr_complete = true;
    } else {
        /* dig: an AXFR ends at the second SOA, whatever it holds; for an IXFR a SOA with the serial of the first one is a boundary */
        bool same = state->is_ixfr ? serial == state->first_serial : true;
        /* RFC 1995 section 4: an incremental IXFR is the new SOA, then (old SOA, deletions, new SOA, additions)
         * for every step, then the new SOA again. Its second RR is a different SOA. The new SOA comes back at the
         * start of the first addition block, so only its second repeat ends the transfer (as dig does). A full
         * zone answered to an IXFR (RFC 1995 section 4, last paragraph) ends at the first repeat, like AXFR. */
        if (state->is_ixfr && state->rr_count == 2 && !same)
            state->ixfr_incr = true;
        if (same) {
            if (!state->ixfr_incr || state->first_repeat)
                state->axfr_complete = true;
            else
                state->first_repeat = true;
        }
        state->soa_seen_count++;
    }
}

void axfr_count_rr(axfr_state_t *state) {
    if (state && state->is_axfr && !state->axfr_complete) state->rr_count++;   /* (dig: not what a message has behind the last SOA) */
}

/* The records of the answer section of one message of a transfer, for the output modes that do not walk them while printing (+yaml) and for --replay (several threads: no arena):
 * counts the RRs and looks at the SOAs, so that the end of the transfer is found as in the other modes */
void axfr_scan_message(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len) {
    if (!state || !state->is_axfr || pkt_len < 12) return;
    uint16_t qd = (uint16_t)((pkt[4] << 8) | pkt[5]), an = (uint16_t)((pkt[6] << 8) | pkt[7]);
    size_t off = 12;
    for (uint16_t i = 0; i < qd; i++) {
        size_t next;
        if (skip_wire_name(pkt, pkt_len, off, &next) != 0 || next + 4 > pkt_len) return;
        off = next + 4;
    }
    for (uint16_t i = 0; i < an; i++) {
        size_t next;
        if (skip_wire_name(pkt, pkt_len, off, &next) != 0 || next + 10 > pkt_len) return;
        uint16_t type = (uint16_t)((pkt[next] << 8) | pkt[next + 1]);
        uint16_t rdlen = (uint16_t)((pkt[next + 8] << 8) | pkt[next + 9]);
        if (next + 10 + rdlen > pkt_len) return;
        axfr_count_rr(state);
        if (type == 6) check_axfr_soa(state, pkt, pkt_len, NULL, pkt + next, rdlen);
        off = next + 10 + rdlen;
    }
}
