/*
 * karidns-ctrl - the remote control channel of KariDNS (docs/karidns-ctrl.md, docs/kdctl1-spec.md): the client commands for the host that controls a server, and `serve`, the process
 * that the manager of karidns starts on the server.  `serve` and its helper karidns-ctrl-tx are for FreeBSD only; everything else also runs on Linux.
 */
#include <errno.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ctl_selftest.h"
#include "ctrl_client.h"
#ifdef __FreeBSD__
#include "ctrl_serve.h"
#endif

static void usage(FILE *f) {
    fputs("Usage:\n"
          "  karidns-ctrl call    --server NAME [--state-dir DIR] [--timeout SEC]\n"
          "  karidns-ctrl call    --profile-fd N [--profile-out-fd M] [--state-dir DIR] [--timeout SEC]\n"
          "                       requests on standard input, answers on standard output, one JSON object per line\n"
          "  karidns-ctrl enroll  --server ADDR[:PORT] --name NAME [--profile-out-fd M] [--state-dir DIR] [--timeout SEC]\n"
          "                       the code of `karictl remote enroll` is read from the terminal or standard input\n"
          "  karidns-ctrl keygen  --name NAME [--pubkey-out FILE] [--state-dir DIR]\n"
          "  karidns-ctrl rotate  --server NAME [--state-dir DIR] [--timeout SEC]\n"
          "                       a new key for this host.  If the key may be known to somebody else: do not rotate\n"
          "                       it, revoke the peer on the server and enroll this host again\n"
          "  karidns-ctrl reset-clock --server NAME | --profile-fd N [--state-dir DIR]\n"
          "  karidns-ctrl --self-test | --version | --help\n"
          "\n"
          "NAME is the name that this host gives to the server.  Without a port: UDP 954.  DIR: default $HOME/.karidns-ctrl.\n"
          "Exit status: 0 done, 1 at least one answer is not ok, 2 usage or a local error, 9 no answer.\n", f);
}

/* the known-answer tests of docs/kdctl1-spec.md 14.8 */
static int self_test(void) {
    ctl_crypto_t *c;
    const char *what = "libcrypto";
    int rc = ctl_crypto_new(&c);
    if (c) rc = ctl_selftest(c, &what);
    ctl_crypto_free(c);
    if (rc == CTL_OK) printf("self-test passed: %s\n", OpenSSL_version(OPENSSL_VERSION));
    else if (rc == CTL_ERR_NO_PQ) printf("self-test FAILED: %s has no ML-KEM-1024 and ML-DSA-87; OpenSSL 3.5 or later is needed\n", OpenSSL_version(OPENSSL_VERSION));
    else printf("self-test FAILED: %s, with %s\n", what, OpenSSL_version(OPENSSL_VERSION));
    return rc == CTL_OK ? 0 : 78;                /* CTL_EXIT_SELFTEST */
}

typedef struct {
    const char *server, *name, *state_dir, *pubkey_out;
    int profile_fd, out_fd;                      /* -1: not given */
    unsigned timeout;                            /* 0: not given */
} opts_t;

/* lo..hi, or -1 */
static long number(const char *s, long lo, long hi) {
    char *end = NULL;
    errno = 0;
    const long v = strtol(s, &end, 10);
    return errno == 0 && end != s && *end == '\0' && v >= lo && v <= hi ? v : -1;
}

/* allowed: the options of this command.  NULL: they are right; else what is wrong */
static const char *options(int argc, char **argv, const char *allowed, opts_t *o) {
    static char text[200];
    memset(o, 0, sizeof(*o));
    o->profile_fd = o->out_fd = -1;
    for (int i = 0; i < argc; i++) {
        char word[40];
        const char *eq = strchr(argv[i], '=');   /* --name=value and --name value */
        const size_t n = eq ? (size_t)(eq - argv[i]) : strlen(argv[i]);
        snprintf(word, sizeof(word), " %.*s ", (int)(n < 36 ? n : 36), argv[i]);
        if (strncmp(argv[i], "--", 2) != 0 || !strstr(allowed, word)) {
            snprintf(text, sizeof(text), "unknown option %.100s", argv[i]);
            return text;
        }
        const char *const v = eq ? eq + 1 : i + 1 < argc ? argv[++i] : NULL;
        word[n + 1] = '\0';
        long num = 0;
        bool twice = false;
        if (!v || !*v) {
            snprintf(text, sizeof(text), "%s needs a value", word + 1);
            return text;
        }
        if (strcmp(word, " --server") == 0) twice = o->server, o->server = v;
        else if (strcmp(word, " --name") == 0) twice = o->name, o->name = v;
        else if (strcmp(word, " --state-dir") == 0) twice = o->state_dir, o->state_dir = v;
        else if (strcmp(word, " --pubkey-out") == 0) twice = o->pubkey_out, o->pubkey_out = v;
        else if (strcmp(word, " --timeout") == 0) twice = o->timeout, num = number(v, 1, 600), o->timeout = (unsigned)num;
        else if (strcmp(word, " --profile-fd") == 0) twice = o->profile_fd >= 0, num = number(v, 3, INT_MAX), o->profile_fd = (int)num;
        else twice = o->out_fd >= 0, num = number(v, 3, INT_MAX), o->out_fd = (int)num;
        if (num < 0 || twice) {
            snprintf(text, sizeof(text), twice ? "%s is given twice" : "%s: not a number that is possible here (a time is 1 to 600 s; descriptors 0 to 2 have their own use)", word + 1);
            return text;
        }
    }
    return o->profile_fd >= 0 && o->profile_fd == o->out_fd ? "--profile-fd and --profile-out-fd are the same descriptor" : NULL;
}

static int bad_usage(const char *why) {
    fprintf(stderr, "karidns-ctrl: %s\n(`karidns-ctrl --help` lists the commands)\n", why);
    return CL_LOCAL;
}

static int client(const char *cmd, int argc, char **argv) {
    static const struct { const char *cmd, *allowed; } C[] = {
        { "call", " --server --profile-fd --profile-out-fd --state-dir --timeout " }, { "enroll", " --server --name --profile-out-fd --state-dir --timeout " },
        { "keygen", " --name --pubkey-out --state-dir " }, { "rotate", " --server --state-dir --timeout " }, { "reset-clock", " --server --profile-fd --state-dir " },
    };
    opts_t o;
    size_t k = 0;
    while (k < sizeof(C) / sizeof(C[0]) && strcmp(C[k].cmd, cmd) != 0) k++;
    if (k == sizeof(C) / sizeof(C[0])) return bad_usage("unknown command");
    const char *const why = options(argc, argv, C[k].allowed, &o);
    if (why) return bad_usage(why);
    const bool one = (o.server != NULL) != (o.profile_fd >= 0);
    switch (k) {
    case 0: return one && !(o.server && o.out_fd >= 0) ? cl_cmd_call(o.state_dir, o.server, o.profile_fd, o.out_fd, o.timeout ? o.timeout : 15)
                                                       : bad_usage("call needs either --server NAME or --profile-fd N, and --profile-out-fd belongs to the second one");
    case 1: return o.server && o.name ? cl_cmd_enroll(o.state_dir, o.server, o.name, o.out_fd, o.timeout ? o.timeout : 600) : bad_usage("enroll needs --server ADDR[:PORT] and --name NAME");
    case 2: return o.name && ctl_name_ok(o.name) ? cl_cmd_keygen(o.state_dir, o.name, o.pubkey_out) : bad_usage("keygen needs --name NAME, the name of this host on the server: 1 to 63 characters of A-Z a-z 0-9 . _ -");
    case 3: return o.server ? cl_cmd_rotate(o.state_dir, o.server, o.timeout ? o.timeout : 15) : bad_usage("rotate needs --server NAME");
    default: return one ? cl_cmd_reset_clock(o.state_dir, o.server, o.profile_fd) : bad_usage("reset-clock needs either --server NAME or --profile-fd N");
    }
}

#ifdef KARIDNS_UNIT_TEST
int ctrl_main(int argc, char **argv);
int ctrl_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
    /* no openssl.cnf: the algorithms come from the library itself, and no file can bring a provider into a process that holds keys */
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
    if (argc < 2) {
        usage(stderr);
        return CL_LOCAL;
    }
    const char *const cmd = argv[1];
    if (argc == 2 && (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0)) return usage(stdout), 0;
    if (argc == 2 && strcmp(cmd, "--version") == 0) return printf("karidns-ctrl %s, %s\n", KARIDNS_VERSION, OpenSSL_version(OPENSSL_VERSION)), 0;
    if (argc == 2 && strcmp(cmd, "--self-test") == 0) return self_test();
    if (strcmp(cmd, "serve") == 0) {
#ifdef __FreeBSD__
        static ctrl_serve_t s;
        const int bad = serve_args(argc - 2, argv + 2, &s);
        if (bad == CTL_EXIT_USAGE) fprintf(stderr, "karidns-ctrl serve is started by karidns (options { remote-control { ... }; }), not by hand\n");
        return bad ? bad : serve_main(&s);
#else
        return bad_usage("`serve` is a part of the KariDNS server, which runs on FreeBSD only");
#endif
    }
    return client(cmd, argc - 2, argv + 2);
}
