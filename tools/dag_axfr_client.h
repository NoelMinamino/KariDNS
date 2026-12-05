#ifndef DAG_AXFR_CLIENT_H
#define DAG_AXFR_CLIENT_H

#include "dag_internal.h"

struct axfr_state_s {
    bool is_axfr;
    bool is_ixfr;
    char first_soa_name[256];
    uint8_t first_soa_norm[1024];
    size_t first_soa_norm_len;
    int soa_seen_count;
    uint32_t req_serial;    /* IXFR: the serial of the request */
    uint32_t first_serial;  /* the serial of the first SOA */
    int rr_count;      /* RR の通し番号 (応答メッセージをまたいで数える; IXFR の 2 番目の RR の判定用) */
    bool ixfr_incr;     /* IXFR の応答は増分形式 (2 番目の RR が、最初と異なる SOA) */
    bool first_repeat;  /* 増分形式で、最初の SOA の 1 回目の繰り返しを見た */
    bool axfr_complete;
    bool failed;        /* 最初のメッセージがエラー RCODE: dig と同じく "; Transfer failed." を出して統計は出さない */
};

void check_axfr_soa(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len, const char *name, const uint8_t *hdr, uint16_t rdlen);
void axfr_count_rr(axfr_state_t *state); /* call once for every RR of a transfer, before check_axfr_soa for a SOA */
void axfr_scan_message(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len); /* the same for a whole message (+yaml) */
ssize_t do_axfr_recv_next(int tcp_sock, const query_opts_t *qo, uint8_t *resp, size_t resp_cap);

#endif /* DAG_AXFR_CLIENT_H */
