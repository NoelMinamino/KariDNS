/* libFuzzer harness: what an agent and a controller of dnsswarm read from the control connection (tools/common/dq_agent.c, tools/dnsswarm/dnsswarm_report.c,
 * tools/dnsswarm/dnsswarm_opts.c): the first octet chooses the number of servers, the rest is a message: the result of an agent with its counters and its
 * histogram, and the options a controller sends.  Every input is untrusted; the checks are the sanitizers, that a result that was taken is written and read
 * again, and that no option of the agent's host comes in. */
#include "../../tools/dnsswarm/dnsswarm.h"
#include <stdlib.h>
#include <string.h>

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}
int sw_finish(const sw_cfg_t *c, const sw_report_t *r) { (void)c; (void)r; return 0; }   /* (of dnsswarm.c) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static sw_report_t r, sum;
    static sw_cfg_t c;
    if (size < 1 || size > DQ_MSG_MAX) return 0;
    unsigned ns = data[0] % (SW_MAXSRV + 1);
    data++;
    size--;
    char err[300];
    char *buf = malloc(size + 1);   /* (the parser ends the last line itself) */
    if (!buf) return 0;
    memcpy(buf, data, size);
    dq_msg_t m;
    if (dq_msg_parse(buf, size, &m, err, sizeof err) == 0) {
        if (sw_result_get(&m, ns, &r, err, sizeof err) == 0) {
            memset(&sum, 0, sizeof sum);
            dq_hist_init(&sum.h);
            sw_report_merge(&sum, &r);
            sw_report_merge(&sum, &r);
            dq_msgb_t b;
            dq_msg_t m2;
            if (dq_msgb_init(&b, "RESULT") && sw_result_put(&b, &r) == 0) {
                char *t = malloc(b.len - 4 + 1);
                if (t) memcpy(t, b.p + 4, b.len - 4);
                if (t && (dq_msg_parse(t, b.len - 4, &m2, err, sizeof err) < 0 || sw_result_get(&m2, ns, &sum, err, sizeof err) < 0 || memcmp(&sum.c, &r.c, sizeof r.c))) abort();
                free(t);
            }
            dq_msgb_free(&b);
        }
        char *toks[DQ_MAXTOK];
        int n = 0;
        for (unsigned i = 0; i < m.n && n < DQ_MAXTOK; i++)
            if (!strcmp(m.k[i], "arg")) toks[n++] = m.v[i];
        if (sw_agent_check_tokens(n, toks, err, sizeof err) == 0) {
            sw_cfg_default(&c);
            if (sw_parse_args(&c, n, toks, err, sizeof err) == 0) {
                if (c.nsrc || c.iface[0] || c.pfx.on || c.allow_any_source || c.agent[0] || c.agents[0] || c.agent_key[0] || c.threads != 1) abort();
                sw_cfg_check(&c, err, sizeof err);
            }
        }
    }
    free(buf);
    return 0;
}
