#ifndef DAG_AXFR_CLIENT_H
#define DAG_AXFR_CLIENT_H

#include "dag_internal.h"
#include "dag_xfr_scan.h"

/* What dig says of a message of a transfer after its records (check_for_more_data()): no record in the answer section (as in an error answer), or a transfer that does not begin with
 * a SOA, is the end of it.  first: no message before it had a record.  A message that cannot be parsed ends it as well (print_parse_diagnostics() said so). */
void axfr_judge_message(axfr_state_t *state, const uint8_t *pkt, size_t pkt_len, bool first);
ssize_t do_axfr_recv_next(int tcp_sock, const query_opts_t *qo, uint8_t *resp, size_t resp_cap);

#endif /* DAG_AXFR_CLIENT_H */
