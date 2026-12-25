#ifndef DAG_XFR_SCAN_H
#define DAG_XFR_SCAN_H

/* When a zone transfer has ended: shared by dag.c and dag_replay.c (which includes no dag_internal.h: both wrap the Winsock calls) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct axfr_state_s axfr_state_t;
struct axfr_state_s {
    bool is_axfr;
    bool is_ixfr;
    unsigned soa_seen_count;
    uint32_t req_serial;    /* IXFR: the serial of the request */
    uint32_t first_serial;  /* the serial of the first SOA */
    unsigned rr_count;      /* RR の通し番号 (応答メッセージをまたいで数える; IXFR の 2 番目の RR の判定用) */
    bool ixfr_incr;     /* IXFR の応答は増分形式 (2 番目の RR が、最初と異なる SOA) */
    bool first_repeat;  /* 増分形式で、最初の SOA の 1 回目の繰り返しを見た */
    bool axfr_complete;
    bool failed;        /* dig と同じく "; Transfer failed." などを出して終えた (axfr_judge_message()): 統計は出さない */
};

void check_axfr_soa(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len, const char *name, const uint8_t *hdr, uint16_t rdlen);
void axfr_count_rr(axfr_state_t *state); /* call once for every RR of a transfer, before check_axfr_soa for a SOA */
void axfr_scan_message(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len); /* the same for a whole message (+yaml) */

#endif
