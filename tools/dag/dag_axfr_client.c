#include "dag_axfr_client.h"

ssize_t do_axfr_recv_next(int tcp_sock, const query_opts_t *qo, uint8_t *resp, size_t resp_cap) {
    if (qo && qo->use_tls) {
        if (g_cached_conn.is_tls && g_cached_conn.ssl) {
            return do_tls_recv_response(g_cached_conn.ssl, resp, resp_cap);
        }
        return -1;
    } else if (qo && qo->use_doh) {
        if (g_cached_conn.is_tls && g_cached_conn.ssl) {
            return do_tls_recv_response(g_cached_conn.ssl, resp, resp_cap);
        } else if (g_cached_conn.sock >= 0) {
            return do_tcp_recv_response(g_cached_conn.sock, resp, resp_cap);
        }
        return -1;
    } else {
        if (tcp_sock >= 0) {
            return do_tcp_recv_response(tcp_sock, resp, resp_cap);
        } else if (g_cached_conn.sock >= 0 && !g_cached_conn.is_tls) {
            return do_tcp_recv_response(g_cached_conn.sock, resp, resp_cap);
        }
        return -1;
    }
}

void axfr_judge_message(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len, bool first) {
    dag_parse_t ps;
    dag_parse_message(pkt, pkt_len, &ps);
    if (!ps.fatal && ps.count[1] > 0) {
        size_t off = 12, next = 0;
        for (int i = 0; i < ps.count[0] && skip_wire_name(pkt, pkt_len, off, &next) == 0; i++) off = next + 4;
        if (!first || skip_wire_name(pkt, pkt_len, off, &next) != 0 || next + 2 > pkt_len || (pkt[next] == 0 && pkt[next + 1] == 6)) return;
        printf("; Transfer failed.  Didn't start with SOA answer.\n");
    } else if (!ps.fatal) {
        printf("; Transfer failed.\n");
    }
    state->failed = state->axfr_complete = true;
}
