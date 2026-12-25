/* libFuzzer harness: what dnsherd reads from its command line and from the names file (tools/dnsherd/dnsherd_opts.c, tools/dnsherd/dnsherd_load.c): the input is
 * the words of a command line, then the tokens a controller sends to an agent, then a file of names.  The checks are the sanitizers, and that
 * `hd_agent_check_tokens()` accepts the tokens a controller of the same version makes from a command line it accepted. */
#include "../../tools/dnsherd/dnsherd.h"
#include <stdlib.h>
#include <string.h>

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}
int hd_finish(const hd_cfg_t *c, const hd_report_t *r) { (void)c; (void)r; return 0; }   /* (of dnsherd.c) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static hd_cfg_t c, c2;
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
    hd_cfg_default(&c);
    if (hd_parse_args(&c, argc, argv, err, sizeof err) == 0 && hd_cfg_check(&c, err, sizeof err) == 0 && !c.agent[0]) {
        for (unsigned i = 0; i < 3; i += 2) {
            static dq_args_t a;
            if (hd_ctl_args(&c, argc, argv, 3, i, &a, err, sizeof err) < 0) continue;
            if (hd_agent_check_tokens(a.n, a.t, err, sizeof err) < 0) abort();
            hd_cfg_default(&c2);
            if (hd_parse_args(&c2, a.n, a.t, err, sizeof err) == 0) hd_cfg_check(&c2, err, sizeof err);
            dq_args_free(&a);
        }
    }
    hd_agent_check_tokens(argc, argv, err, sizeof err);
    memcpy(s, data, size);

    hd_names_t t;
    memset(&t, 0, sizeof t);
    if (hd_names_text(&t, s, size, err, sizeof err) == 0 && hd_names_ready(&t, 1, "A:70,AAAA:30", 0.5, err, sizeof err) == 0) {
        uint64_t rng = 1 + size;
        uint8_t w[256];
        uint16_t qt;
        for (int i = 0; i < 8; i++)
            if (hd_names_draw(&t, &rng, i == 0, w, &qt) > 255) abort();   /* (RFC 1035 2.3.4) */
    }
    hd_names_free(&t);
    free(s);
    return 0;
}
