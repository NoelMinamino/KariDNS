/* libFuzzer harness: what dnsswarm reads from its command line and from the names file (tools/dnsswarm/dnsswarm_opts.c, tools/dnsswarm/dnsswarm_load.c): the input is
 * the words of a command line, then the tokens a controller sends to an agent, then a file of names.  The checks are the sanitizers, and that
 * `sw_agent_check_tokens()` accepts the tokens a controller of the same version makes from a command line it accepted. */
#include "../../tools/dnsswarm/dnsswarm.h"
#include <stdlib.h>
#include <string.h>

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}
int sw_finish(const sw_cfg_t *c, const sw_report_t *r) { (void)c; (void)r; return 0; }   /* (of dnsswarm.c) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static sw_cfg_t c, c2;
    if (size > 8192) return 0;
    char err[300];
    char *s = malloc(size + 1);
    if (!s) return 0;
    memcpy(s, data, size);
    s[size] = '\0';
    char *argv[64];
    int argc = 0;
    for (char *p = s; *p && argc < 64;) {
        while (*p == ' ' || *p == '\n') p++;
        if (!*p) break;
        argv[argc++] = p;
        while (*p && *p != ' ' && *p != '\n') p++;
        if (*p) *p++ = '\0';
    }
    sw_cfg_default(&c);
    if (sw_parse_args(&c, argc, argv, err, sizeof err) == 0 && sw_cfg_check(&c, err, sizeof err) == 0 && !c.agent[0]) {
        for (unsigned i = 0; i < 3; i += 2) {
            static dq_args_t a;
            if (sw_ctl_args(&c, argc, argv, 3, i, &a, err, sizeof err) < 0) continue;
            if (sw_agent_check_tokens(a.n, a.t, err, sizeof err) < 0) abort();
            sw_cfg_default(&c2);
            if (sw_parse_args(&c2, a.n, a.t, err, sizeof err) == 0) sw_cfg_check(&c2, err, sizeof err);
            dq_args_free(&a);
        }
    }
    sw_agent_check_tokens(argc, argv, err, sizeof err);
    memcpy(s, data, size);

    sw_names_t t;
    memset(&t, 0, sizeof t);
    if (sw_names_text(&t, s, size, err, sizeof err) == 0 && sw_names_ready(&t, 1, "A:70,AAAA:30", 0.5, err, sizeof err) == 0) {
        uint64_t rng = 1 + size;
        uint8_t w[256];
        uint16_t qt;
        for (int i = 0; i < 8; i++)
            if (sw_names_draw(&t, &rng, i == 0, w, &qt) > 255) abort();   /* (RFC 1035 2.3.4) */
    }
    sw_names_free(&t);
    free(s);
    return 0;
}
