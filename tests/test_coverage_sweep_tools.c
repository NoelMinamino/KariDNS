/*
 * test_coverage_sweep_tools.c - coverage sweeps for karicheck and karictl.
 *
 *   karicheck: every lint rule is fed a zone (BIND and tinydns-data) or config that
 *              triggers it, via karicheck's real main() run in a forked child.
 *   karictl:   a fake control socket implements the CHALLENGE/AUTH handshake and
 *              answers every command (status/reload/.../observatory) and error path.
 * karicheck.c / karictl.c are compiled in with main() renamed.
 */
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

#include "sweep_watchdog.h"
#include "test_tmpdir.h"

#define main karicheck_main
#include "../tools/admin/karicheck.c"
#undef main

int karictl_main(int argc, char **argv);
int karictl_test_read_line_ends(void);
int karictl_test_support_report(void);

#define N(a) (sizeof(a) / sizeof((a)[0]))
static char g_tmp[256];
static int g_runs;

static const char *g_out_path;   /* when set: the child's stdout goes to this file */

static int run_child(int (*fn)(int, char **), int argc, char **argv) {
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (pid == 0) {
        if (!getenv("SWTOOLS_VERBOSE")) { int dn = open("/dev/null", O_WRONLY); dup2(dn, 1); dup2(dn, 2); }
        if (g_out_path) { int of = open(g_out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600); if (of >= 0) dup2(of, 1); }
        wd_child();
        alarm(20);
        exit(fn(argc, argv) & 0xFF);
    }
    int st = 0; waitpid(pid, &st, 0);
    g_runs++;
    if (WIFSIGNALED(st) && WTERMSIG(st) != SIGALRM) {
        fprintf(stderr, "  !! crashed (signal %d):", WTERMSIG(st));
        for (int i = 0; i < argc; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, "\n");
        assert(!"tool crashed");
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int run_tool(int (*fn)(int, char **), const char *name, ...) {
    char *argv[16]; int argc = 0; argv[argc++] = (char *)name;
    va_list ap; va_start(ap, name);
    for (const char *a; (a = va_arg(ap, const char *)) != NULL && argc < 15;) argv[argc++] = (char *)a;
    va_end(ap); argv[argc] = NULL;
    return run_child(fn, argc, argv);
}

static const char *wfile(const char *name, const char *text) {
    static char paths[64][300]; static int n;
    char *p = paths[n++ % 64];
    snprintf(p, 300, "%s/%s", g_tmp, name);
    FILE *f = fopen(p, "w"); assert(f); fputs(text, f); fclose(f);
    return p;
}

/* ---------------------------------------------------------------- karicheck */
#define HDR(z) "$ORIGIN " z "\n$TTL 300\n@ IN SOA ns1." z " h." z " 2026092501 7200 3600 1209600 300\n@ IN NS ns1." z "\nns1 IN A 192.0.2.1\n"

static const char *BIND_ZONES[] = {
    HDR("a.test.") "www IN A 192.0.2.2\n",
    HDR("a.test.") "$LOCATION-TAG office 10.0.0.0/8\n$LOCATION office\nx IN A 192.0.2.3\n$LOCATION nosuchtag\ny IN A 192.0.2.4\n",
    HDR("a.test.") "$ECS-SUBNET-TAG eu 198.51.100.0/24\n$ECS-SUBNET eu\ne IN A 192.0.2.5\n$ECS-SUBNET missing\nf IN A 192.0.2.6\n",
    HDR("a.test.") "svc IN SVCB 1 target.a.test alpn=h2\nhttps IN HTTPS 1 other.test alpn=h3\nsvc2 IN SVCB 0 alias.test.\n",
    HDR("a.test.") "hip IN HIP 2 200100107B1A74DF365639CC39F1D578\ngpos IN GPOS 1 2\nisdn IN ISDN \"1\" \"2\" \"3\"\n",
    HDR("a.test.") "sub IN NS ns.sub.a.test.\nsub IN NS ns.other.test.\nsub2 IN NS ns.sub2.a.test.\nns.sub2 IN A 192.0.2.9\n"
                   "ns.other.test. IN A 192.0.2.10\nsub3 IN NS ns.sub3.a.test.\nns.sub3 IN AAAA not:an:ip\n",
    "$ORIGIN a.test.\n$TTL 300\n@ IN SOA mn.a.test. h.a.test. 1 2 3 4 5\n@ IN NS ns1.a.test.\nns1 IN A 192.0.2.1\nmn IN CNAME ns1.a.test.\n",
    HDR("a.test.") "m IN TYPE251 \\# 0\nm2 IN TYPE252 \\# 0\nm3 IN OPT \\# 0\nm4 IN TYPE255 \\# 0\n",
    HDR("a.test.") "@ IN NSEC3PARAM 1 1 10 AABB\na0 IN NSEC3 1 1 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A\n@ IN NSEC3PARAM 2 0 200 -\n",
    HDR("a.test.") "@ IN DNSKEY 257 3 99 AwEAAQ==\n@ IN DS 1 13 0 00\n@ IN DS 1 13 9 AABB\n@ IN CDS 0 0 0 00\n@ IN CDS 1 13 0 AA\n@ IN RRSIG A 200 2 300 20300101000000 20200101000000 1 a.test. AAAA\n",
    HDR("a.test.") "@ IN ZONEMD 1 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n"
                   "@ IN ZONEMD 2026092501 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n"
                   "@ IN ZONEMD 2026092501 2 240 AABBCCDDEEFF001122334455\n",   /* (scheme 2: not verified; 12 octets, RFC 8976 2.2.4; a private hash: SHA384 is 48 octets whatever the scheme) */
    HDR("a.test.") "@ IN ZONEMD 2026092501 1 2 AABB\n",   /* (a SHA512 digest of 2 octets: an error of the line since 0.7 #338) */
    HDR("a.test.") "a IN A 192.0.2.1\na IN CNAME b.a.test.\nc IN CNAME c.a.test.\n*.w IN CNAME x.test.\nd IN DNAME e.test.\nf.d IN A 192.0.2.1\n",
    HDR("a.test.") "t IN TXT \"" "0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345" "\"\nmx IN MX 10 cname.a.test.\ncname IN CNAME www.a.test.\nsrv IN SRV 1 1 1 cname.a.test.\n",
    HDR("a.test.") "$INCLUDE inc_missing.zone\n",
    HDR("a.test.") "bad IN A 999.1.1.1\n",
    HDR("a.test.") "long.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa IN A 192.0.2.1\n",
    "$ORIGIN a.test.\n$TTL 300\nwww IN A 192.0.2.1\n",
    "$ORIGIN a.test.\n$TTL 300\n@ IN SOA ns1.a.test. h.a.test. 1 2 3 4 5\n@ IN SOA ns1.a.test. h.a.test. 2 2 3 4 5\n",
    "",
    "$ORIGIN other.test.\n@ 300 IN SOA a. b. 1 2 3 4 5\n",
    HDR("a.test.") "out.of.zone.test. IN A 192.0.2.1\n",
    HDR("a.test.") "ttl 4294967295 IN A 192.0.2.1\nttl2 0 IN A 192.0.2.2\nttl2 60 IN A 192.0.2.3\n",
    /* one lint issue per zone, so that a parse error elsewhere cannot hide it */
    HDR("a.test.") "hip IN HIP 2 200100107B1A74DF365639CC39F1D578\n",
    HDR("a.test.") "hip IN HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAb\n",
    HDR("a.test.") "hip IN HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAQ== rvs.a.test.\n",
    HDR("a.test.") "w IN WKS 192.0.2.1 zzz smtp\n",
    HDR("a.test.") "@ IN ZONEMD 1 1\n",
    HDR("a.test.") "sub IN ZONEMD 2026092501 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n",
    HDR("a.test.") "@ IN DNSKEY 257 3 5 AwEAAQ==\n@ IN CDNSKEY 0 3 0 AA==\n@ IN DNSKEY 256 3 1 AwEAAQ==\n@ IN RRSIG A 3 2 300 20300101000000 20200101000000 1 a.test. AAAA\n",
    HDR("a.test.") "@ IN DS 1 8 1 AABBCCDDEEFF00112233445566778899AABBCCDD\n@ IN CDS 1 5 3 AABB\n",
    HDR("a.test.") "sub IN NS ns.other.test.\nns.other.test. IN A 192.0.2.10\n",
    HDR("a.test.") "sub IN NS ns.sub.a.test.\n",
    HDR("a.test.") "sub IN NS ns.sub.a.test.\nns.sub IN AAAA 2001:db8::1\n",
    HDR("a.test.") "s IN SRV 1 2 3 .\ns2 IN SRV 1 2 3 nx.a.test.\n",
};

static const char *CATALOG_ZONES[] = {
    HDR("cat.test.") "version IN TXT \"2\"\nu1.zones IN PTR m1.test.\ngroup.u1.zones IN TXT \"g\"\ngroup.u2.zones IN TXT \"orphan\"\ncoo.u1.zones IN PTR other.cat.\n",
    HDR("cat.test.") "version IN TXT \"1\"\nu1.zones IN PTR m1.test.\nu2.zones IN PTR m1.test.\nu3.zones IN TXT \"x\"\n",
    HDR("cat.test.") "u1.zones IN PTR m1.test.\n",
    HDR("cat.test.") "version IN TXT \"2\"\ngroup.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.zones IN TXT \"g\"\n",
};

static const char *TINY_ZONES[] = {
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n.a.test.:192.0.2.1:ns1:300\n+www.a.test.:192.0.2.2:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\nSs.a.test.:192.0.2.3:t:5060:99999:70000:300\nSs2.a.test.::t.a.test.:x:y:z\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\nNn.a.test.:99999:1:u:E2U+sip:!x!y!:.:300\nNn2.a.test.:x:y:::\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n_s.a.test.:300:1:0123:300\n_s2.a.test.:0:9:zz\n_s3.a.test.:5:0:0123456789abcdef\n_s4.a.test.:1:2:\n_s5.a.test.:x:y:12\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n3v6.a.test.:20010db8000000000000000000000001:300\n6v6b.a.test.:zz:300\n3short.a.test.:2001:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n%in:192.0.2\n%xx:1.2.3.4.5\n%ab\n+loc.a.test.:192.0.2.9:300::in\n+loc2.a.test.:192.0.2.9:300::zz\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n+x.other.test.:192.0.2.1\n",
    "+nosoa.a.test.:192.0.2.1\n",
    "garbage line\n?\n",
    /* one raw-line lint issue per file */
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\nSs.a.test.:192.0.2.3:t:5060:99999:70000:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\nSs.a.test.:192.0.2.3:t:5060:x:y:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\n_s.a.test.:9:9:0123\n_s.a.test.:x:y:0123\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\n_s.a.test.:1:1:zz\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\nNn.a.test.:70000:x:u:E2U+sip:!x!y!:.:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\n3v6.a.test.:2001:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\n6v6.a.test.:20010db800000000000000000000zz01:300\n",
    "Za.test.:ns1.a.test.:h.a.test.:1:2:3:4:5:300\n&a.test.::ns1.a.test.:300\n%ab:192.0.2\n%ab:198.51.100\n%cd:10.1.2.3.4\n+l.a.test.:192.0.2.9:300::ab\n",
};

static const char *CONFS[] = {
    "options { directory \"%s\"; user \"nobody\"; allow-program-zones yes; bind-address { 127.0.0.1; }; port 5300; };\n"
    "zone \"a.test\" { type master; file \"%s/z0.zone\"; };\n"
    "zone \"t.test\" { type master; file \"%s/t0.data\"; file-format \"tinydns\"; };\n"
    "zone \"p.test\" { type program; program \"/bin/cat\"; program-user \"root\"; };\n"
    "zone \"p2.test\" { type program; program \"/bin/cat\"; };\n"
    "zone \"f.test\" { type forward; forwarders { 127.0.0.1 port 5300; 127.0.0.1; 192.0.2.1; }; };\n"
    "zone \"f2.test\" { type forward; };\n"
    "zone \"s.test\" { type slave; file \"%s/s.zone\"; masters { 192.0.2.1; }; };\n"
    "zone \"c.test\" { type master; file \"%s/c0.zone\"; catalog-zone yes; };\n",
    "options { directory \"%s\"; };\nzone \"p.test\" { type program; program \"/bin/cat\"; program-args { "
    "\"1\";\"2\";\"3\";\"4\";\"5\";\"6\";\"7\";\"8\";\"9\";\"10\";\"11\";\"12\";\"13\";\"14\";\"15\";\"16\";\"17\";\"18\";\"19\";\"20\";"
    "\"21\";\"22\";\"23\";\"24\";\"25\";\"26\";\"27\";\"28\";\"29\";\"30\";\"31\";\"32\";\"33\";\"34\";\"35\";\"36\";\"37\";\"38\";\"39\";\"40\";"
    "\"41\";\"42\";\"43\";\"44\";\"45\";\"46\";\"47\";\"48\";\"49\";\"50\";\"51\";\"52\";\"53\";\"54\";\"55\";\"56\";\"57\";\"58\";\"59\";\"60\";"
    "\"61\";\"62\";\"63\";\"64\"; }; };\n",
    "options { directory \"%s\"; };\nzone \"p.test\" { type program; };\n",
    "options { directory \"%s\"; allow-program-zones no; };\nzone \"p.test\" { type program; program \"/bin/cat\"; };\n",
    "options { directory \"%s\"; };\nzone \"a.test\" { type master; };\nzone \"b.test\" { type master; file \"/nonexistent/b.zone\"; };\n",
    "this is not a config {\n",
};

static void test_karicheck(void) {
    printf("[TEST] tools sweep: karicheck lint rules...\n");
    char nm[64], cfg[8192];
    for (size_t i = 0; i < N(BIND_ZONES); i++) {
        snprintf(nm, sizeof(nm), "z%zu.zone", i);
        const char *p = wfile(nm, BIND_ZONES[i]);
        run_tool(karicheck_main, "karicheck", "zone", "a.test", p, NULL);
        run_tool(karicheck_main, "karicheck", "zone", "a.test.", p, NULL);
    }
    for (size_t i = 0; i < N(TINY_ZONES); i++) {
        snprintf(nm, sizeof(nm), "t%zu.data", i);
        wfile(nm, TINY_ZONES[i]);
    }
    for (size_t i = 0; i < N(CATALOG_ZONES); i++) {
        snprintf(nm, sizeof(nm), "c%zu.zone", i);
        wfile(nm, CATALOG_ZONES[i]);
    }
    wfile("s.zone", HDR("s.test."));
    {   /* review Z-2: a zone file with a NUL byte is refused (io.nul-byte; the parser stopped at the NUL and the check said OK) */
        static const char nul_zone[] = HDR("a.test.") "\0www IN A 192.0.2.2\n";
        char np[300];
        snprintf(np, sizeof(np), "%s/nul.zone", g_tmp);
        FILE *f = fopen(np, "wb");
        assert(f);
        size_t wrote = fwrite(nul_zone, 1, sizeof(nul_zone) - 1, f);
        fclose(f);
        assert(wrote == sizeof(nul_zone) - 1);
        int rc = run_tool(karicheck_main, "karicheck", "zone", "a.test", np, NULL);
        assert(rc != 0);
    }
    /* configs that point at the tinydns and catalog files in turn */
    for (size_t t = 0; t < N(TINY_ZONES) || t < N(CATALOG_ZONES) || t < N(BIND_ZONES); t++) {
        snprintf(cfg, sizeof(cfg),
            "options { directory \"%s\"; };\n"
            "zone \"a.test\" { type master; file \"%s/z%zu.zone\"; };\n"
            "zone \"t.test\" { type master; file \"%s/t%zu.data\"; file-format \"tinydns\"; };\n"
            "zone \"cat.test\" { type master; file \"%s/c%zu.zone\"; catalog-zone yes; };\n",
            g_tmp, g_tmp, t % N(BIND_ZONES), g_tmp, t % N(TINY_ZONES), g_tmp, t % N(CATALOG_ZONES));
        const char *cp = wfile("sweep.conf", cfg);
        run_tool(karicheck_main, "karicheck", "zones", cp, NULL);
        run_tool(karicheck_main, "karicheck", "zone", "t.test", cp, NULL);
        run_tool(karicheck_main, "karicheck", "zone", "cat.test", cp, NULL);
    }
    for (size_t c = 0; c < N(CONFS); c++) {
        snprintf(cfg, sizeof(cfg), CONFS[c], g_tmp, g_tmp, g_tmp, g_tmp, g_tmp, g_tmp);
        snprintf(nm, sizeof(nm), "c%zu.conf", c);
        const char *cp = wfile(nm, cfg);
        run_tool(karicheck_main, "karicheck", "conf", cp, NULL);
        run_tool(karicheck_main, "karicheck", "zones", cp, NULL);
        run_tool(karicheck_main, "karicheck", "zone", "p.test", cp, NULL);
        run_tool(karicheck_main, "karicheck", "zone", "missing.test", cp, NULL);
    }
    run_tool(karicheck_main, "karicheck", NULL);
    run_tool(karicheck_main, "karicheck", "-v", NULL);
    run_tool(karicheck_main, "karicheck", "bogus", NULL);
    run_tool(karicheck_main, "karicheck", "zone", NULL);
    run_tool(karicheck_main, "karicheck", "zone", "a.test", "/nonexistent.zone", NULL);
    run_tool(karicheck_main, "karicheck", "conf", "/nonexistent.conf", NULL);
    run_tool(karicheck_main, "karicheck", "zone", "a.test", g_tmp, NULL);          /* a directory */
    printf("  -> karicheck runs done (%d).\n", g_runs);
}

/* ---------------------------------------------------------------- karictl */
/* karictl.conf readers of tools/admin/karictl.c (the sweep compiles karictl.c as another unit) */
char *extract_secret_from_config(const char *path);
char *extract_socket_from_config(const char *path);
char *extract_algorithm_from_config(const char *path);
static char g_sock[200];
static volatile int g_ctl_mode;
static _Atomic int g_ctl_up;   /* the server thread runs */
static const char *CTL_SECRET_B64 = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0";
static const char *CTL_SECRET_RAW = "secretsecretsecretsecret";     /* CTL_SECRET_B64 decoded */
static volatile int g_ctl_auth_ok;                                  /* mode 9: result of the HMAC check */
static const char *g_ctl_raw;                                         /* mode 9: the secret the check uses instead of CTL_SECRET_RAW, when set */

static void *ctl_server(void *arg) {
    int ls = *(int *)arg;
    atomic_store(&g_ctl_up, 1);
    for (;;) {
        int c = accept(ls, NULL, NULL);
        if (c < 0) break;
        int mode = g_ctl_mode;
        if (mode < 0) { close(c); break; }
        const char *chal = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        char b[1024];
        if (mode == 1) { close(c); continue; }                                            /* hang up */
        if (mode == 2) { send(c, "HELLO\n", 6, 0); close(c); continue; }                  /* bad challenge */
        if (mode == 3) { send(c, "CHALLENGE abc\n", 14, 0); close(c); continue; }         /* bad length */
        int n = snprintf(b, sizeof(b), "CHALLENGE %s\n", chal); send(c, b, (size_t)n, 0);
        ssize_t r = recv(c, b, sizeof(b) - 1, 0);
        if (r <= 0 || mode == 4) { close(c); continue; }                                  /* no auth reply */
        if (mode == 9) {                                  /* verify an HMAC-SHA512 challenge response */
            b[r] = 0;
            unsigned char md[EVP_MAX_MD_SIZE]; unsigned int md_len = 0;
            HMAC(EVP_sha512(), g_ctl_raw ? g_ctl_raw : CTL_SECRET_RAW, strlen(g_ctl_raw ? g_ctl_raw : CTL_SECRET_RAW), (const unsigned char *)chal, 64, md, &md_len);
            char want[2 * EVP_MAX_MD_SIZE + 8] = "AUTH ";
            for (unsigned int k = 0; k < md_len; k++) snprintf(want + 5 + 2 * k, 3, "%02x", md[k]);
            strcat(want, "\n");
            g_ctl_auth_ok = (strcmp(b, want) == 0);
            if (!g_ctl_auth_ok) { send(c, "DENIED\n", 7, 0); close(c); continue; }
        }
        if (mode == 5) { send(c, "DENIED\n", 7, 0); close(c); continue; }
        send(c, "OK\n", 3, 0);
        r = recv(c, b, sizeof(b) - 1, 0);
        if (r <= 0) { close(c); continue; }
        b[r] = 0;
        if (mode == 10 && !strncmp(b, "observatory", 11)) {   /* T4-L1: a snapshot whose strings fill their arrays (no NUL) */
            zone_observatory_snapshot_t z; memset(&z, 0, sizeof(z));
            memset(z.domain, 'A', sizeof(z.domain)); memset(z.view_name, 'B', sizeof(z.view_name)); memset(z.shared_views, 'C', sizeof(z.shared_views));
            send(c, "OK 1\n", 5, 0);
            send(c, &z, sizeof(z), 0);
        } else if (!strncmp(b, "status", 6)) {
            karidns_status_t st; memset(&st, 0, sizeof(st));
            st.boot_time = time(NULL) - 100000; st.last_configured_time = time(NULL) - 50; st.num_zones = 3;
            st.worker_threads = 4; st.frontend_alive = mode != 6; st.query_logging = true; st.rrl_dropped = 5;
            st.dnstap_dropped_queue_full = 7; st.dnstap_dropped_not_connected = 2; st.dnstap_reconnects = 1;   /* 0.7 */
            st.dnstap_link = mode == 6 ? KARIDNS_DNSTAP_LINK_DOWN : KARIDNS_DNSTAP_LINK_UP;
            st.reclaim_snapshots_waiting = 2; st.reclaim_oldest_age_ms = 61500; st.reclaim_zone_versions_waiting = 3; st.reclaim_warnings = 1;   /* 0.7 R1 */
            st.db_state = mode == 6 ? KARIDNS_DB_STATE_STARTING : (mode & 1) ? KARIDNS_DB_STATE_READY : KARIDNS_DB_STATE_NONE;   /* 0.8 K6: the three states */
            st.db_state_ms = 7400; st.db_zones_unread = 12034; st.db_start_dropped = 3121;
            st.store_fill = mode; st.store_fill_since = 1000000000;                                                               /* 0.8: every state of the first fill (and a value of a newer server) */
            snprintf(st.config_file, sizeof(st.config_file), "/etc/karidns.conf");
            char out[3 + sizeof(st)]; memcpy(out, "OK ", 3); memcpy(out + 3, &st, sizeof(st));
            send(c, out, mode == 7 ? 5 : sizeof(out), 0);
        } else if (!strncmp(b, "stats", 5)) {                 /* karictl stats: the totals */
            karidns_stats_total_t tt; memset(&tt, 0, sizeof(tt));
            tt.zones = 3; tt.queries_total = 10; tt.tcp_queries = 4; tt.responses_noerror = 6; tt.responses_nodata = 1;
            tt.unzoned_responses[5] = 2; tt.unzoned_responses[1] = 1; tt.unzoned_responses[9] = 1; tt.alerts_active = 1;
            char out[3 + sizeof(tt)]; memcpy(out, "OK ", 3); memcpy(out + 3, &tt, sizeof(tt));
            if (mode == 8) send(c, "ERROR command not allowed\n", 26, 0);
            else send(c, out, mode == 7 ? 5 : sizeof(out), 0);
        } else if (!strncmp(b, "obspage", 7)) {                /* karictl stats: a page of zones (the first page says there are more) */
            zone_observatory_snapshot_t z[2]; memset(z, 0, sizeof(z));
            snprintf(z[0].domain, sizeof(z[0].domain), "a\"b\\c.test."); snprintf(z[0].view_name, sizeof(z[0].view_name), "v1\xE9\xC3\xA9");
            snprintf(z[1].domain, sizeof(z[1].domain), "d.test."); z[1].is_secondary = true; z[1].last_transfer_time = 1700000000;
            z[0].queries_total = 5; z[0].tcp_queries = 2; z[1].queries_total = 7;
            bool first = strstr(b, " -\n") != NULL;   /* (no cursor) */
            if (strstr(b, " stale")) {
                static const char stale[] = "ERROR cursor is stale: the zones were reloaded, start the listing again\n";
                send(c, stale, sizeof(stale) - 1, 0);
                close(c);
                continue;
            }
            const char *hdr = first ? "OK 2 0.2.abc\n" : "OK 1 -\n";
            send(c, hdr, strlen(hdr), 0);
            send(c, z, first ? 2 * sizeof(z[0]) : sizeof(z[0]), 0);
        } else if (mode == 11 && !strncmp(b, "store", 5)) {    /* a store on ZFS: karictl adds the figures of the ARC */
            static const char *const rep[3] = {
                "OK\nmemory:\n  copy_mode = 1\n  limit_bytes = 0\n  backend_all_bytes = 1073741824\n  loader_all_bytes = 1048576\ncache:\n  kind = arc\n",
                ("{\"schema\":1,\"store.memory.copy_mode\":1,\"store.memory.limit_bytes\":0,\"store.memory.backend_all_bytes\":1073741824,"
                "\"store.memory.loader_all_bytes\":1048576,\"store.cache.kind\":\"arc\"}\n"),
                "schema=1\nstore.memory.copy_mode=1\nstore.memory.limit_bytes=0\nstore.memory.backend_all_bytes=1073741824\nstore.memory.loader_all_bytes=1048576\nstore.cache.kind=arc\n" };
            const char *resp = rep[strstr(b, " -j") ? 1 : strstr(b, " -k") ? 2 : 0];
            send(c, resp, strlen(resp), 0);
        } else if (mode == 8) {
            send(c, "ERR unknown zone\n", 17, 0);
        } else {
            const char *resp = "OK\nzone a.test. serial 5\nqueries 10\n";
            for (int i = 0; i < 3; i++) send(c, resp, strlen(resp), 0);
        }
        close(c);
    }
    return NULL;
}

static void test_karictl(void) {
    printf("[TEST] tools sweep: karictl against a fake control socket...\n");
    mode_t old_umask = umask(077);   /* T4-L3: karictl refuses a karictl.conf with a secret that others can read: the files of this test are 0600 */
    snprintf(g_sock, sizeof(g_sock), "/tmp/kctl_%d.sock", (int)getpid());
    unlink(g_sock);
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un; memset(&un, 0, sizeof(un)); un.sun_family = AF_UNIX;
    snprintf(un.sun_path, sizeof(un.sun_path), "%.100s", g_sock);
    if (bind(ls, (struct sockaddr *)&un, sizeof(un)) != 0 || listen(ls, 16) != 0) { perror("bind/listen (control socket)"); abort(); }
    atomic_store(&g_ctl_up, 0);
    pthread_t t; assert(pthread_create(&t, NULL, ctl_server, &ls) == 0);
    /* run_tool() fork()s: not beside a thread that is starting (under ASan the fork() can stand still for ever) */
    for (int i = 0; i < 60000 && !atomic_load(&g_ctl_up); i++) usleep(1000);
    assert(atomic_load(&g_ctl_up));
    char conf[600];
    snprintf(conf, sizeof(conf), "control-channel {\n  socket \"%s\";\n  algorithm \"hmac-sha256\";\n  secret \"%s\";\n};\n", g_sock, CTL_SECRET_B64);
    const char *cp = wfile("karictl.conf", conf);
    const char *cp_nosock = wfile("karictl2.conf", "key \"karictl\" { algorithm hmac-sha256; secret \"c2VjcmV0\"; };\n");
    const char *cp_nosecret = wfile("karictl3.conf", "control-channel { socket \"/tmp/x\"; };\n");
    const char *cp_long = wfile("karictl4.conf", "control-channel { secret \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"; };\n");
    const char *cp_bad = wfile("karictl5.conf", "control-channel { secret \"@@@@\"; };\n");
    const char *cmds[][3] = { { "status", NULL, NULL }, { "reload", NULL, NULL }, { "reload", "a.test", NULL }, { "reconfig", NULL, NULL },
                              { "stop", NULL, NULL }, { "notify", "a.test", NULL }, { "retransfer", "a.test", NULL },
                              { "zonestatus", "a.test", NULL }, { "observatory", NULL, NULL }, { "observatory", "a.test", "extra" },
                              { "querylog", "on", NULL }, { "bogus", NULL, NULL } };
    for (int mode = 0; mode <= 8; mode++) {
        g_ctl_mode = mode;
        for (size_t c = 0; c < N(cmds); c++) {
            if (mode != 0 && c > 1) break;
            run_tool(karictl_main, "karictl", "-c", cp, cmds[c][0], cmds[c][1], cmds[c][2], NULL);
        }
    }
    /* karictl stats (0.6.1): every fake-server mode, both formats, the paging, the filters and the usage errors */
    for (int mode = 0; mode <= 8; mode++) {
        g_ctl_mode = mode;
        run_tool(karictl_main, "karictl", "-c", cp, "stats", NULL);
    }
    g_ctl_mode = 0;
    {   /* RFC 8259 8.1: a view name with an octet that is no UTF-8 */
        char jp[300], js[16384];
        snprintf(jp, sizeof(jp), "%s/stats.json", g_tmp);
        g_out_path = jp;
        assert(run_tool(karictl_main, "karictl", "-c", cp, "stats", "-f", "json", NULL) == 0);
        g_out_path = NULL;
        FILE *jf = fopen(jp, "r");
        assert(jf);
        js[fread(js, 1, sizeof(js) - 1, jf)] = '\0';
        fclose(jf);
        assert(strstr(js, "{\"zone\":\"a\\\"b\\\\c.test.\",\"view\":\"v1\xEF\xBF\xBD\xC3\xA9\","));
        /* the same name as a Prometheus label: the page must be UTF-8 too, and the octet stays visible */
        g_out_path = jp;
        assert(run_tool(karictl_main, "karictl", "-c", cp, "stats", NULL) == 0);
        g_out_path = NULL;
        jf = fopen(jp, "r");
        assert(jf);
        js[fread(js, 1, sizeof(js) - 1, jf)] = '\0';
        fclose(jf);
        assert(strstr(js, "zone=\"a\\\"b\\\\c.test.\",view=\"v1\\\\233\xC3\xA9\""));
        assert(!strstr(js, "\xE9\xC3\xA9"));
    }
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "--format=prometheus", "--limit", "2", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "--format", "json", "--limit", "1", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "--zones", "*.test", "--after", "0.2.abc", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "--limit", "3", "--after", "stale", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "a.test", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "stats", "a.test", "v1", "-f", "json", NULL);
    /* store on ZFS, the three formats (the figures of the ARC are added only where ZFS is loaded) */
    g_ctl_mode = 11;
    assert(run_tool(karictl_main, "karictl", "-c", cp, "store", NULL) == 0);
    assert(run_tool(karictl_main, "karictl", "-c", cp, "store", "-j", NULL) == 0);
    assert(run_tool(karictl_main, "karictl", "-c", cp, "store", "-k", NULL) == 0);
    g_ctl_mode = 0;
    /* external audit 2026-12: F-29 a line the server cut ends with a NUL; F-30 a zone or view with a newline, a tab or a control character is refused */
    assert(karictl_test_read_line_ends());
    assert(karictl_test_support_report());
    const char *bad_stats[][4] = { { "a.test\nstatus", NULL, NULL, NULL }, { "a.test", "v\tx", NULL, NULL }, { "a\001", NULL, NULL, NULL },
                                   { "-f", "xml", NULL, NULL }, { "--limit", "0", NULL, NULL }, { "--limit", "x", NULL, NULL }, { "--limit", "-3", NULL, NULL },
                                   { "--zones", NULL, NULL, NULL }, { "--zones", "a b", NULL, NULL }, { "--bogus", NULL, NULL, NULL },
                                   { "a", "b", "c", NULL }, { "a.test", "--zones", "x", NULL }, { "--after-view", "v", NULL, NULL }, { "--after", "", NULL, NULL } };
    for (size_t bi = 0; bi < N(bad_stats); bi++)
        assert(run_tool(karictl_main, "karictl", "-c", cp, "stats", bad_stats[bi][0], bad_stats[bi][1], bad_stats[bi][2], NULL) == 2);
    /* tools review 2026-11-23 */
    {
        /* T4-L1: observatory prints the strings of a snapshot that has no NUL in them only up to their arrays' end */
        char outp[300];
        snprintf(outp, sizeof(outp), "%s/obs.out", g_tmp);
        g_ctl_mode = 10;
        g_out_path = outp;
        assert(run_tool(karictl_main, "karictl", "-c", cp, "observatory", "a.test", NULL) == 0);
        g_out_path = NULL;
        g_ctl_mode = 0;
        FILE *of = fopen(outp, "r"); assert(of);
        char line[2048] = "";
        assert(fgets(line, sizeof(line), of));
        fclose(of);
        size_t na = strspn(line + 6, "A");
        assert(strncmp(line, "Zone: ", 6) == 0 && na == 255 && strncmp(line + 6 + na, " (view: ", 8) == 0);
        assert(strspn(line + 6 + na + 8, "B") == 63);
        /* T4-L2: a word with white space, a newline or another control character, an empty word, too many words, a line too long: exit 2,
         * nothing sent (the fake server would answer anything) */
        static char longw[600];
        memset(longw, 'x', sizeof(longw) - 1);
        const char *badw[][5] = { { "reload", "a b", NULL, NULL, NULL }, { "reload", "a\nstop", NULL, NULL, NULL }, { "notify", "", NULL, NULL, NULL },
                                  { "zonestatus", "a\tb", NULL, NULL, NULL }, { "reload", "a.test", "v", "force", "extra" }, { "reload", longw, NULL, NULL, NULL },
                                  { "store", "zone", "a\x01" "b", NULL, NULL }, { "reload\x7f", NULL, NULL, NULL, NULL } };
        for (size_t bi = 0; bi < N(badw); bi++)
            assert(run_tool(karictl_main, "karictl", "-c", cp, badw[bi][0], badw[bi][1], badw[bi][2], badw[bi][3], badw[bi][4], NULL) == 2);
        assert(run_tool(karictl_main, "karictl", "-c", cp, "reload", "a.test", "v", "force", NULL) == 0);   /* four words still go */
        /* T4-L3: a karictl.conf with the secret that group or others can read is refused; without a secret the mode does not matter */
        char opn[300];
        snprintf(opn, sizeof(opn), "%s/karictl_open.conf", g_tmp);
        FILE *cf = fopen(opn, "w"); assert(cf); fputs(conf, cf); fclose(cf);
        assert(chmod(opn, 0644) == 0);
        assert(run_tool(karictl_main, "karictl", "-c", opn, "reconfig", NULL) == 2);
        assert(chmod(opn, 0620) == 0);
        assert(run_tool(karictl_main, "karictl", "-c", opn, "reconfig", NULL) == 2);
        assert(chmod(opn, 0600) == 0);
        assert(run_tool(karictl_main, "karictl", "-c", opn, "reconfig", NULL) == 0);
        assert(chmod(opn, 0400) == 0);
        assert(run_tool(karictl_main, "karictl", "-c", opn, "reconfig", NULL) == 0);
        assert(run_tool(karictl_main, "karictl", "-c", g_tmp, "reconfig", NULL) == 2);   /* a directory */
        unlink(opn);
    }
    run_tool(karictl_main, "karictl", "-f", cp_nosock, "-s", g_sock, "status", NULL);
    run_tool(karictl_main, "karictl", "-c", cp_nosecret, "status", NULL);
    run_tool(karictl_main, "karictl", "-c", cp_long, "status", NULL);
    run_tool(karictl_main, "karictl", "-c", cp_bad, "status", NULL);
    run_tool(karictl_main, "karictl", "-c", "/nonexistent.conf", "status", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "-s", "/tmp/definitely-not-a-socket", "status", NULL);
    run_tool(karictl_main, "karictl", "-c", cp, "-s",
             "/tmp/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sock", "status", NULL);
    /* control-channel algorithm: karictl uses the algorithm of karictl.conf (quoted or bare) */
    {
        char c512[600], c256[600], cbad[600], cbare[600];
        snprintf(c512, sizeof(c512), "socket \"%s\";\nkey \"k\" { algorithm \"hmac-sha512\"; secret \"%s\"; };\n", g_sock, CTL_SECRET_B64);
        snprintf(cbare, sizeof(cbare), "socket \"%s\";\nkey \"k\" { algorithm hmac-sha512; secret \"%s\"; };\n", g_sock, CTL_SECRET_B64);
        snprintf(c256, sizeof(c256), "socket \"%s\";\nkey \"k\" { algorithm hmac-sha256; secret \"%s\"; };\n", g_sock, CTL_SECRET_B64);
        snprintf(cbad, sizeof(cbad), "socket \"%s\";\nkey \"k\" { algorithm hmac-sha999; secret \"%s\"; };\n", g_sock, CTL_SECRET_B64);
        const char *p512 = wfile("karictl_512.conf", c512);
        const char *pbare = wfile("karictl_bare.conf", cbare);
        const char *p256 = wfile("karictl_256.conf", c256);
        const char *pbad = wfile("karictl_bad_alg.conf", cbad);
        g_ctl_mode = 9;
        g_ctl_auth_ok = 0;
        assert(run_tool(karictl_main, "karictl", "-c", p512, "reconfig", NULL) == 0);
        assert(g_ctl_auth_ok == 1);
        g_ctl_auth_ok = 0;
        assert(run_tool(karictl_main, "karictl", "-c", pbare, "reconfig", NULL) == 0);
        assert(g_ctl_auth_ok == 1);
        assert(run_tool(karictl_main, "karictl", "-c", p256, "reconfig", NULL) == 2);   /* wrong algorithm: denied */
        assert(g_ctl_auth_ok == 0);
        assert(run_tool(karictl_main, "karictl", "-c", pbad, "reconfig", NULL) == 2);   /* unsupported: no connect */
        g_ctl_mode = 0;
    }
    /* L1: karictl.conf in the shape of the shipped sample.  The comments carry `secret "..."` / `socket "..."` text before the real
     * statements (the sample's own comment has `{ secret "..."; }`): only the statements outside comments and strings count. */
    {
        char csample[900], cws[900];
        snprintf(csample, sizeof(csample),
                 "// control-channel { secret \"%s\"; } is what the server writes\n# secret \"AAAA\"\n/* socket \"/tmp/not-this.sock\"; algorithm \"hmac-sha1\"; */\n"
                 "// socket \"/tmp/not-this-either.sock\";\nsocket \"%s\";\n"
                 "key \"karictl\" {\n    algorithm \"hmac-sha512\";\n    // secret \"BBBB\";\n    secret \"%s\";\n};\n",
                 "UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy", g_sock, CTL_SECRET_B64);
        /* R5: 25 bytes encode to 4n chars ending in "=="; a trailing space must not change how many bytes the secret has */
        snprintf(cws, sizeof(cws), "socket \"%s\";\nkey \"k\" { algorithm hmac-sha512; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0WA== \"; };\n", g_sock);
        const char *psample = wfile("karictl_sample.conf", csample);
        const char *pws = wfile("karictl_ws.conf", cws);
        g_ctl_mode = 9;
        g_ctl_auth_ok = 0;
        assert(run_tool(karictl_main, "karictl", "-c", psample, "reconfig", NULL) == 0);
        assert(g_ctl_auth_ok == 1);
        g_ctl_raw = "secretsecretsecretsecretX";
        g_ctl_auth_ok = 0;
        assert(run_tool(karictl_main, "karictl", "-c", pws, "reconfig", NULL) == 0);
        assert(g_ctl_auth_ok == 1);
        g_ctl_raw = NULL;
        g_ctl_mode = 0;
        char *s1 = extract_secret_from_config(psample);
        assert(s1 && strcmp(s1, CTL_SECRET_B64) == 0);
        free(s1);
        char *a1 = extract_algorithm_from_config(psample);
        assert(a1 && strcmp(a1, "hmac-sha512") == 0);
        free(a1);
        char *k1 = extract_socket_from_config(psample);
        assert(k1 && strcmp(k1, g_sock) == 0);
        free(k1);
        /* the sample itself (the tests run from the top of the source tree): its comment line holds `{ secret "..."; }` before the key */
        FILE *sf = fopen("karictl.conf.sample", "r");
        if (sf) {
            fclose(sf);
            char *ss = extract_secret_from_config("karictl.conf.sample");
            assert(ss && strcmp(ss, "UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy") == 0);
            free(ss);
            char *sk = extract_socket_from_config("karictl.conf.sample");
            assert(sk == NULL);   /* the sample's socket line is a comment */
            free(sk);
        }
    }
    run_tool(karictl_main, "karictl", "tsig-keygen", NULL);
    run_tool(karictl_main, "karictl", "tsig-keygen", "mykey", NULL);
    run_tool(karictl_main, "karictl", "-v", NULL);
    run_tool(karictl_main, "karictl", "--version", NULL);
    run_tool(karictl_main, "karictl", "-x", NULL);
    run_tool(karictl_main, "karictl", NULL);
    g_ctl_mode = -1;
    int k = socket(AF_UNIX, SOCK_STREAM, 0); connect(k, (struct sockaddr *)&un, sizeof(un)); close(k);
    pthread_join(t, NULL);
    close(ls); unlink(g_sock);
    umask(old_umask);
    printf("  -> karictl runs done.\n");
}

/* ---------------------------------------------------------------- the zone checks of dns_zone_lint.c, message by message
 * (the runs above only execute them: here a zone is fed to the checks and the findings are compared) */
typedef struct { char text[16384]; } lint_out_t;

static bool g_lint_codes;                       /* the code goes before the text: "W [zone.spf.no-txt] ..." */

static void lint_sink(void *ud, char level, dns_diag_code_t code, const char *text) {
    lint_out_t *o = ud;
    size_t l = strlen(o->text);
    if (g_lint_codes) snprintf(o->text + l, sizeof(o->text) - l, "%c [%s] %s\n", level, dns_diag_code_name(code), text);
    else snprintf(o->text + l, sizeof(o->text) - l, "%c %s\n", level, text);
}

extern int zone_lint_test_nomem;                /* dns_zone_lint.c (unit tests): the n-th sort buffer of the TTL / catalog checks is not allocated */
static bool g_lint_catalog;                     /* lint_zone(): the zone is a catalog zone */
static const zone_lint_checkzone_t *g_lint_cz;  /* lint_zone(), r3z1_lint(): zone_lint_in_t.cz, and with it chk / chk_names */
static const uint8_t *g_lint_chk;
static uint8_t g_lint_names = CHK_DEFAULT;

/* Parse `body` (after a plain header) as a BIND zone of a.test. and run the checks; fix lets a test change the arena first.  Returns the
 * findings, one per line ("E ..." / "W ..."). */
static void lint_zone(lint_out_t *o, const char *body, const char *raw, void (*fix)(zone_arena_t *)) {
    memset(o, 0, sizeof(*o));
    char text[4096];
    snprintf(text, sizeof(text), "$ORIGIN a.test.\n$TTL 300\n@ IN SOA ns1.a.test. h.a.test. 1 7200 3600 1209600 300\n@ IN NS ns1.a.test.\nns1 IN A 192.0.2.1\n%s", body);
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "a.test.";
    ctx.err_out = &err;
    ctx.is_standalone_mode = true;
    char *buf = arena_strdup(&a, text);
    assert(buf);
    if (parse_zone_fast(buf, strlen(buf), &a, &ctx) < 0) {
        fprintf(stderr, "lint_zone: the parser refused the zone: %s\n%s\n", err.error_message ? err.error_message : "?", body);
        assert(0);
    }
    build_zone_index(&a, true);
    if (fix) fix(&a);
    kc_tally_t t = { 0, 0, lint_sink, o };
    zone_lint_ttl(&a, "zone file", &t);
    zone_lint_in_t in;
    memset(&in, 0, sizeof(in));
    in.domain = "a.test.";
    in.src = "lint.zone";
    in.raw_text = raw;
    in.is_catalog = g_lint_catalog;
    in.cz = g_lint_cz;
    zone_lint_records(&a, &in, &t);
    zone_arena_destroy(&a);
}

/* zone_lint_ttl() on the zone as parsed, before build_zone_index() harmonizes the TTLs (the order of karicheck zone) */
static void lint_ttl_zone(lint_out_t *o, const char *body) {
    memset(o, 0, sizeof(*o));
    char text[4096];
    snprintf(text, sizeof(text), "$ORIGIN a.test.\n$TTL 300\n@ IN SOA ns1.a.test. h.a.test. 1 7200 3600 1209600 300\n@ IN NS ns1.a.test.\n%s", body);
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "a.test.";
    ctx.err_out = &err;
    char *buf = arena_strdup(&a, text);
    assert(buf && parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0);
    kc_tally_t t = { 0, 0, lint_sink, o };
    zone_lint_ttl(&a, "zone file", &t);
    zone_arena_destroy(&a);
}

static void lint_expect(const char *label, const lint_out_t *o, const char *needle) {
    if (!strstr(o->text, needle)) {
        fprintf(stderr, "lint: %s: no \"%s\" in\n%s", label, needle, o->text);
        assert(0);
    }
}

/* a key that is not base64: the parser refuses such a line (zone.rdata.unencodable), so the record is changed after the parse */
static void fix_key_not_base64(zone_arena_t *a) {
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == 48 && a->records[i].rdata_count == 4) a->records[i].rdata[3] = (char *)"!!!!";
}

static void fix_tinydns(zone_arena_t *a) {
    tinydns_location_entry_t *locs = calloc(3, sizeof(*locs));      /* the arena frees it */
    memcpy(locs[0].code, "ab", 2); locs[0].prefix_bits = 33;
    memcpy(locs[1].code, "cd", 2); locs[1].prefix_bits = 8;
    memcpy(locs[2].code, "cd", 2); locs[2].prefix_bits = 16;
    a->is_tinydns_format = true;
    a->locations = locs;
    a->location_count = 3;
}

static void fix_soa_restricted(zone_arena_t *a) {
    tinydns_location_entry_t *locs = calloc(1, sizeof(*locs));
    memcpy(locs[0].code, "ab", 2);
    locs[0].prefix_bits = 8;
    a->is_tinydns_format = true;
    a->locations = locs;
    a->location_count = 1;
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == 6) {
            a->records[i].tinydns_ttd = 1;                 /* a countdown time stamp in the past */
            a->records[i].tinydns_ttl_countdown = true;
        }
}

static void fix_soa_loc(zone_arena_t *a) {
    fix_soa_restricted(a);
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == 6) {
            a->records[i].tinydns_ttd = 0;
            a->records[i].tinydns_loc[0] = 'z';             /* a location the zone does not define */
            a->records[i].tinydns_loc[1] = 'z';
        }
}

/* record shapes the parser never produces (lint is also fed the zones a database reader builds): the arena is changed after the parse */
static int g_mut;
static void fix_mutate(zone_arena_t *a) {
    for (size_t i = 0; i < a->count; i++) {
        dns_record_t *r = &a->records[i];
        if (!r->name || strncmp(r->name, "x.", 2) != 0) continue;
        switch (g_mut) {
        case 1: if (r->type_code == 1) r->rdata_count = 0; break;
        case 2: if (r->type_code == 1) r->rdata[0] = (char *)"999.1.1.1"; break;
        case 3: if (r->type_code == 28) r->rdata_count = 0; break;
        case 4: if (r->type_code == 28) r->rdata[0] = (char *)"2001:zz::1"; break;
        case 5: if (r->type_code == 64) r->rdata[1] = (char *)"target"; break;
        case 6: if (r->type_code == 27) r->rdata_count = 2; break;
        case 7: if (r->type_code == 19) r->rdata_count = 0; break;
        case 8: if (r->type_code == 20) r->rdata_count = 0; break;
        case 9: if (r->type_code == 1) r->type_code = 251; break;
        case 10: if (r->type_code == 62) r->rdata[3] = (char *)"NOSUCHTYPE"; break;
        case 11: if (r->type_code == 63) r->rdata[1] = (char *)"300"; break;                 /* ZONEMD scheme and hash algorithm: a text line with 300 is refused by the parser */
        case 12: if (r->type_code == 63) r->rdata[2] = (char *)"300"; break;     /* (the parser refuses such a type name now) */
        }
    }
}

static void test_lint_messages(void) {
    printf("[TEST] tools: zone checks, message by message...\n");
    lint_out_t o;
    /* ML-DSA-44 (draft-westerbaan-dnssec-mldsa): the sizes of the key and the signature */
    lint_zone(&o, "@ IN DNSKEY 257 3 18 AwEAAQ==\n", NULL, NULL);
    lint_expect("mldsa key", &o, "algorithm 18 (MLDSA44) public key must be 1312 octets, found 4");
    lint_zone(&o, "@ IN RRSIG A 18 2 300 20300101000000 20200101000000 1 a.test. AwEAAQ==\n", NULL, NULL);
    lint_expect("mldsa signature", &o, "algorithm 18 (MLDSA44) signature must be 2420 octets, found 4");
    lint_zone(&o, "@ IN DNSKEY 257 3 18 AwEAAQ==\n", NULL, fix_key_not_base64);
    lint_expect("mldsa base64", &o, "public key is not valid base64");
    /* NSEC3 chains the server does not use or that are unwise (RFC 5155, RFC 9276) */
    lint_zone(&o, "2t7b4g4vsa5smi47k61mv5bv1a22bojr IN NSEC3 2 0 1 AABB 2t7b4g4vsa5smi47k61mv5bv1a22bojr A\n", NULL, NULL);
    lint_expect("nsec3 algorithm", &o, "only hash algorithm 1 (SHA-1) is defined (RFC 5155 section 3.1.1)");
    lint_expect("nsec3 iterations", &o, "the iteration count MUST be 0 (RFC 9276 section 3.1)");
    lint_expect("nsec3 salt", &o, "operators SHOULD NOT use a salt");
    lint_expect("nsec3 param", &o, "matches no NSEC3PARAM with Flags 0 at the apex");
    lint_zone(&o, "2t7b4g4vsa5smi47k61mv5bv1a22bojr IN NSEC3 1 128 1 AABB 2t7b4g4vsa5smi47k61mv5bv1a22bojr A\n", NULL, NULL);
    lint_expect("nsec3 flags", &o, "have reserved Flags bits set; only bit 0 (opt-out) is defined (RFC 5155 section 3.1.2)");
    lint_zone(&o, "2t7b4g4vsa5smi47k61mv5bv1a22bojr IN NSEC3 1 0 600 AABB 2t7b4g4vsa5smi47k61mv5bv1a22bojr A\n", NULL, NULL);
    lint_expect("nsec3 excessive", &o, "W NSEC3 chain (iterations 600, salt AABB; 1 RRs) in zone 'a.test.': iterations value is excessively high");
    lint_expect("nsec3 excessive unused", &o, "above 150 (RFC 9276 section 3.2) the server does not use this chain for denial of existence");

    /* tinydns: locations and the raw lines of the data file */
    lint_zone(&o, "", "", fix_tinydns);
    lint_expect("location /33", &o, "E Location prefix length /33 exceeds /32 for location 'ab' in zone 'a.test.'");
    lint_expect("duplicate location", &o, "W Duplicate location code 'cd' in zone 'a.test.' (lint.zone)");
    /* the raw lines: their field checks are the parser's (dns_tinydns_parser.c refuses the line with the code of the check:
     * tests/test_tinydns_parser.c, tests/run_karicheck_codes_test.sh tfix); the zone checks only note the ip6.int PTR of a 6 line
     * (dns_diag, not the tally) and say nothing of these lines */
    lint_zone(&o,
              "",
              "-comment\r\n"
              "6x.a.test.:zz:300\r\n"
              "3v6.a.test.:2001:300\n"
              "Ss.a.test.:192.0.2.3:t:99999:70000:80000:300\n"
              "Nn.a.test.:70000:80000:u:E2U+sip:!x!y!:.:300\n"
              "_k.a.test.:300:9:0123\n"
              "_k2.a.test.:1:1:zz\n",
              fix_tinydns);
    assert(!strstr(o.text, "(line "));

    /* the apex SOA that no client sees */
    lint_zone(&o, "", "", fix_soa_restricted);
    lint_expect("soa expired", &o, "has expired (countdown time stamp in the past): no client sees it");
    lint_zone(&o, "", "", fix_soa_loc);
    lint_expect("soa location", &o, "is restricted to location 'zz', which the zone does not define: no client sees it");
    /* shapes of records that the zone parser would not accept: A / AAAA parameters and addresses, SVCB target, GPOS / X25 / ISDN fields, meta-types */
    static const struct { int mut; const char *body; const char *needle; } shapes[] = {
        { 1, "x IN A 192.0.2.7\n", "E A record must have exactly 1 parameter for name 'x.a.test.'" },
        { 2, "x IN A 192.0.2.7\n", "E Invalid IPv4 address '999.1.1.1' for name 'x.a.test.'" },
        { 3, "x IN AAAA 2001:db8::1\n", "E AAAA record must have exactly 1 parameter for name 'x.a.test.'" },
        { 4, "x IN AAAA 2001:db8::1\n", "E Invalid IPv6 address '2001:zz::1' for name 'x.a.test.'" },
        { 5, "x IN SVCB 1 target.a.test. alpn=h2\n", "W SVCB record TargetName 'target' does not end with a dot" },
        { 6, "x IN GPOS 1 2 3\n", "W GPOS record requires exactly 3 fields" },
        { 7, "x IN X25 12345\n", "W X25 record requires at least 1 field for name 'x.a.test.'" },
        { 8, "x IN ISDN \"150862028003217\"\n", "W ISDN record requires 1 or 2 fields for name 'x.a.test.'" },
        { 9, "x IN A 192.0.2.7\n", "E type 251 is a meta-type and must not appear as a standalone RRset in zone 'a.test.'" },
        { 10, "x IN CSYNC 1 0 A NS\n", "CSYNC record contains unknown type 'NOSUCHTYPE'" },
        { 11, "x IN ZONEMD 2026092501 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n", "ZONEMD scheme '300' is not a valid number (0-255)" },
        { 12, "x IN ZONEMD 2026092501 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n", "ZONEMD hash algorithm '300' is not a valid number (0-255)" },
    };
    for (size_t i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
        g_mut = shapes[i].mut;
        lint_zone(&o, shapes[i].body, NULL, fix_mutate);
        lint_expect("record shape", &o, shapes[i].needle);
    }
    /* review Z-6: the TTLs of an RRset of more than 64 RRs are all compared (the pairs of the first 64 only were); and an unrestricted and a
     * restricted RR with different TTLs past the 64th */
    {
        char body[3000];
        size_t l = 0;
        for (int i = 1; i <= 70; i++) l += (size_t)snprintf(body + l, sizeof(body) - l, "big %d IN A 192.0.2.%d\n", i == 70 ? 600 : 300, i);
        lint_ttl_zone(&o, body);
        lint_expect("TTL of the 70th RR", &o, "W RRset 'big.a.test.' type 1 has inconsistent TTLs (300 vs 600)");
        l = 0;
        for (int i = 1; i <= 69; i++) l += (size_t)snprintf(body + l, sizeof(body) - l, "big IN A 192.0.2.%d\n", i);
        snprintf(body + l, sizeof(body) - l, "$LOCATION xx\nbig 600 IN A 192.0.2.70\n");
        lint_ttl_zone(&o, body);
        lint_expect("unrestricted / restricted TTL past the 64th", &o, "W RRset 'big.a.test.' type 1: an RR that every client sees and an RR with a "
                    "location, time stamp or tag have different TTLs (300 vs 600)");
        if (strstr(o.text, "has inconsistent TTLs")) { fprintf(stderr, "lint: different visibilities taken as one RRset:\n%s", o.text); assert(0); }
        /* review Z L14: no memory for the sort buffer: the TTLs are not checked, and that is an error (it returned silently, as if checked) */
        zone_lint_test_nomem = 1;
        lint_ttl_zone(&o, "big 300 IN A 192.0.2.1\nbig 600 IN A 192.0.2.2\n");
        lint_expect("TTL check without memory", &o, "E out of memory while checking the TTLs of the RRsets in the zone file: they were not checked");
        if (zone_lint_test_nomem != 0 || strstr(o.text, "inconsistent TTLs")) { fprintf(stderr, "lint: TTL check without memory:\n%s", o.text); assert(0); }
        /* ... and the sibling, the member nodes of a catalog zone */
        g_lint_catalog = true;
        lint_zone(&o, "version IN TXT \"2\"\nm1.zones IN PTR x.test.\nm2.zones IN PTR x.test.\n", NULL, NULL);
        lint_expect("catalog members", &o, "name the same zone 'x.test.'");
        zone_lint_test_nomem = 2;                                           /* (the first buffer is the TTL check's: lint_zone() runs it first) */
        lint_zone(&o, "version IN TXT \"2\"\nm1.zones IN PTR x.test.\nm2.zones IN PTR x.test.\n", NULL, NULL);
        if (zone_lint_test_nomem != 0) { fprintf(stderr, "lint: %d allocations left to fail\n", zone_lint_test_nomem); assert(0); }
        g_lint_catalog = false;
        lint_expect("catalog members without memory", &o, "E out of memory while checking the member nodes of catalog zone 'a.test.': they were not checked");
        if (strstr(o.text, "name the same zone")) { fprintf(stderr, "lint: catalog check without memory:\n%s", o.text); assert(0); }
    }
    printf("  -> zone check messages compared.\n");
}

/* ---------------------------------------------------------------- R3-Z1 (review of 2026-12-11): the walks of one name in dns_zone_lint.c are linear */
static double r3z1_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* The time bound of the checks below is relative: the time it took to parse and index the same zone (linear, and as fast or slow as the host is) times 10, plus 50 ms.
 * zone_lint_records() takes about a fifth of that time now, and the old walks 50 to 200 times it, so the margin is 10x or more on both sides at any speed of the host. */
static double g_r3z1_prep;
#define R3Z1_FAST(dt) ((dt) <= 10.0 * g_r3z1_prep + 0.05)

/* the checks of a zone of a.test. (the header of lint_zone(), then `body`, any size) with check-dup-records on or off; *secs = the time of zone_lint_records() */
static void r3z1_lint(lint_out_t *o, const char *body, bool dup_on, double *secs) {
    memset(o, 0, sizeof(*o));
    static const char *HEAD = "$ORIGIN a.test.\n$TTL 300\n@ IN SOA ns1.a.test. h.a.test. 1 100 200 300 300\n@ IN NS ns1.a.test.\nns1 IN A 192.0.2.1\n";
    char *text = malloc(strlen(HEAD) + strlen(body) + 1);
    assert(text);
    strcpy(text, HEAD);
    strcat(text, body);
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "a.test.";
    ctx.err_out = &err;
    ctx.is_standalone_mode = true;
    double tp = r3z1_now();
    char *buf = arena_strdup(&a, text);
    free(text);
    int rc = buf ? parse_zone_fast(buf, strlen(buf), &a, &ctx) : -1;
    if (rc < 0) fprintf(stderr, "r3z1_lint: the parser refused the zone text (%d), line %zu: %s\n", rc, err.error_line, !buf ? "no memory" : err.error_message ? err.error_message : "(no message)");
    assert(rc >= 0);
    build_zone_index(&a, true);
    g_r3z1_prep = r3z1_now() - tp;
    uint8_t chk[ZC_N];
    memset(chk, CHK_DEFAULT, sizeof(chk));
    if (dup_on) chk[ZC_DUP_RECORDS] = CHK_WARN;
    kc_tally_t t = { 0, 0, lint_sink, o };
    zone_lint_in_t in;
    memset(&in, 0, sizeof(in));
    in.domain = "a.test.";
    in.src = "lint.zone";
    in.chk = chk;
    in.is_catalog = g_lint_catalog;
    if (g_lint_cz) {
        in.cz = g_lint_cz;
        in.chk_names = g_lint_names;
        if (g_lint_chk) in.chk = g_lint_chk;
    }
    double t0 = r3z1_now();
    zone_lint_records(&a, &in, &t);
    *secs = r3z1_now() - t0;
    zone_arena_destroy(&a);
}

/* n lines of fmt, then tail.  fmt holds one or two conversions, each of a size_t: both get the number of the line (C11 7.21.6.1: an argument too many is ignored,
 * one too few is undefined: the salts of the NSEC3 lines below were once whatever the register held, and a zone with an odd number of hex digits was refused) */
static char *r3z1_body(size_t n, const char *fmt, const char *tail) {
    size_t conv = 0;
    for (const char *f = fmt; (f = strchr(f, '%')); f++) conv++;
    assert(conv >= 1 && conv <= 2 && !strstr(fmt, "%%"));
    char *b = malloc(n * 160 + strlen(tail) + 16), *p = b;
    assert(b);
    *p = '\0';
    for (size_t i = 0; i < n; i++) p += sprintf(p, fmt, i, i);
    strcpy(p, tail);
    return b;
}

#define R3Z1_LINT_N 100000       /* (the SOA timers and the NSEC types took 1.6 s and 3.1 s for 40000 on the host: the old walks need this many) */
#define R3Z1_LINT_DUP_N 20000    /* (check-dup-records took 14 s for 20000 and 56 s for 40000) */

static void test_r3z1_lint_walks(void) {
    printf("[TEST] R3-Z1: the walks of the records of one name (SOA timers, NSEC types) and check-dup-records are linear...\n");
    lint_out_t *o = malloc(sizeof(*o));
    assert(o);
    double dt;
    char *b;

    /* the SOA timers: lint_soa_timers() stepped through the records of the apex from the head of the chain each time (retry 200 > refresh 100 warns) */
    b = r3z1_body(R3Z1_LINT_N, "@ TXT \"t%zu\"\n", "");
    r3z1_lint(o, b, false, &dt);
    free(b);
    printf("  -> SOA timers beside %d apex TXT: %.4f s\n", R3Z1_LINT_N, dt);
    if (!R3Z1_FAST(dt) || !strstr(o->text, "the retry interval 200 is longer than the refresh interval 100")) fprintf(stderr, "R3-Z1 SOA timers: %.3f s\n%.2000s", dt, o->text);
    assert(R3Z1_FAST(dt) && strstr(o->text, "the retry interval 200 is longer than the refresh interval 100"));

    /* the types of an NSEC: one NSEC at the apex that lists a type too few; the apex has 40000 TXT */
    b = r3z1_body(R3Z1_LINT_N, "@ TXT \"t%zu\"\n", "@ NSEC ns1 A NS SOA TXT NSEC RRSIG\n");
    r3z1_lint(o, b, false, &dt);
    free(b);
    printf("  -> NSEC types beside %d apex TXT: %.4f s\n", R3Z1_LINT_N, dt);
    if (!R3Z1_FAST(dt) || !strstr(o->text, "does not match the types there: listed but not there: A RRSIG")) fprintf(stderr, "R3-Z1 NSEC types: %.3f s\n%.2000s", dt, o->text);
    assert(R3Z1_FAST(dt) && strstr(o->text, "does not match the types there: listed but not there: A RRSIG"));

    /* check-dup-records: 40000 different TXT at one owner (the old code compared each with the rest of the chain) and one twin at the end */
    b = r3z1_body(R3Z1_LINT_DUP_N, "@ TXT \"t%zu\"\n", "@ TXT \"t7\"\n");
    r3z1_lint(o, b, true, &dt);
    free(b);
    printf("  -> check-dup-records on %d TXT of one owner: %.4f s\n", R3Z1_LINT_DUP_N, dt);
    if (!R3Z1_FAST(dt) || !strstr(o->text, "'a.test.' TXT has duplicate rdata (check-dup-records)")) fprintf(stderr, "R3-Z1 dup: %.3f s\n%.2000s", dt, o->text);
    assert(R3Z1_FAST(dt) && strstr(o->text, "'a.test.' TXT has duplicate rdata (check-dup-records)"));
    {
        size_t n = 0;
        for (const char *p = o->text; (p = strstr(p, "has duplicate rdata")); p++) n++;
        assert(n == 1);
    }

    /* an NS at the owner of the data (lint_cut_data()): 100000 TXT at one child name without an NS ask for it once, not 100000 times */
    b = r3z1_body(R3Z1_LINT_N, "c TXT \"t%zu\"\n", "");
    r3z1_lint(o, b, false, &dt);
    free(b);
    printf("  -> cut data beside %d TXT of one child name: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N, dt, g_r3z1_prep);
    if (!R3Z1_FAST(dt) || strstr(o->text, "delegation point")) fprintf(stderr, "R3-Z1 cut data: %.3f s\n%.2000s", dt, o->text);
    assert(R3Z1_FAST(dt) && !strstr(o->text, "delegation point"));

    /* the MX records of one target that holds many records and is no CNAME (lint_cname_targets()) */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N, "www TXT \"t%zu\"\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "@ MX %zu www.a.test.\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d MX to one target of %d TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || strstr(o->text, "CNAME")) fprintf(stderr, "R3-Z1 MX targets: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && !strstr(o->text, "CNAME"));
    }

    /* 100000 CNAMEs at one name (lint_cname_coexistence(), and the chain walk of lint_cname_targets()): no other record there, so none coexists */
    b = r3z1_body(R3Z1_LINT_N, "c CNAME t%zu.a.test.\n", "");
    r3z1_lint(o, b, false, &dt);
    free(b);
    printf("  -> %d CNAMEs at one name: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N, dt, g_r3z1_prep);
    if (!R3Z1_FAST(dt) || strstr(o->text, "coexists")) fprintf(stderr, "R3-Z1 CNAMEs: %.3f s\n%.2000s", dt, o->text);
    assert(R3Z1_FAST(dt) && !strstr(o->text, "coexists"));

    /* lint_delegation_occlusion(): 40000 TXT at a name that has no NS and 40000 names below it (the question "is there an NS" once per name) */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "p TXT \"t%zu\"\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "c%zu.p A 192.0.2.1\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d names below a name of %d TXT without an NS: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || strstr(o->text, "occluded")) fprintf(stderr, "R3-Z1 occlusion, no NS: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && !strstr(o->text, "occluded"));
    }

    /* the glue test: a cut with 50000 TXT beside its NS, and 50000 address records below it that are the glue of NS records at another cut */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "p TXT \"t%zu\"\n", "p NS ns.p.a.test.\nns.p A 192.0.2.5\n"), *b2 = r3z1_body(R3Z1_LINT_N / 2, "c%zu.p A 192.0.2.1\n", ""),
             *b3 = r3z1_body(R3Z1_LINT_N / 2, "q NS c%zu.p.a.test.\n", "");
        b = malloc(strlen(b1) + strlen(b2) + strlen(b3) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        strcat(b, b3);
        free(b1);
        free(b2);
        free(b3);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d glue records below a cut that holds %d TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || strstr(o->text, "occluded")) fprintf(stderr, "R3-Z1 occlusion, glue: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && !strstr(o->text, "occluded"));
    }

    /* its findings: records below a cut are occluded, but the glue of an NS record of the cut and the glue of another cut are not (one warning per record, naming the NS) */
    r3z1_lint(o,
              "sub NS ns.sub.a.test.\nsub NS ns2.other.a.test.\nns.sub A 192.0.2.8\nx.sub A 192.0.2.1\nx.sub TXT \"t\"\ny.sub AAAA 2001:db8::1\n"
              "other NS ns3.other2.a.test.\nns2.other A 192.0.2.3\nNS3.OTHER2 A 192.0.2.4\nz.other A 192.0.2.6\nns2.other2 A 192.0.2.7\n"
              "deep.x.sub MX 10 mx.a.test.\nmx A 192.0.2.9\nno.cut A 192.0.2.10\n", false, &dt);
    {
        static const char WANT[] =
            "W Record 'x.sub.a.test. A' is occluded by delegation at 'sub.a.test.'\n"
            "W Record 'x.sub.a.test. TXT' is occluded by delegation at 'sub.a.test.'\n"
            "W Record 'y.sub.a.test. AAAA' is occluded by delegation at 'sub.a.test.'\n"
            "W Record 'deep.x.sub.a.test. MX' is occluded by delegation at 'sub.a.test.'\n"
            "W Record 'z.other.a.test. A' is occluded by delegation at 'other.a.test.'\n"
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 occlusion findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* the NSEC chain (lint_nsec_name_kind(): is there a DNAME at the apex, an NS or DNAME above a name, asked for every name of the zone): 50000 TXT at the apex and
     * 50000 other names, one NSEC (every name without one is a finding, so the text of the findings is cut at its buffer) */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "@ TXT \"t%zu\"\n", "@ NSEC ns1 A NS SOA TXT NSEC RRSIG\n"), *b2 = r3z1_body(R3Z1_LINT_N / 2, "n%zu A 192.0.2.1\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> NSEC name kinds, %d names beside %d apex TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || !strstr(o->text, "has authoritative data but no NSEC record")) fprintf(stderr, "R3-Z1 NSEC kinds: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && strstr(o->text, "has authoritative data but no NSEC record"));
    }
    /* the kinds of names of an NSEC chain: a delegation point, a name below one, a name with a DNAME, plain data; the findings as one text */
    r3z1_lint(o,
              "sub NS ns.sub.a.test.\nns.sub A 192.0.2.8\nx.sub A 192.0.2.1\ndn DNAME t.a.test.\nauth A 192.0.2.2\n"
              "@ NSEC auth A NS SOA NSEC RRSIG\nauth NSEC sub A RRSIG NSEC\nsub NSEC dn NS NSEC RRSIG\nx.sub NSEC dn A NSEC RRSIG\ndn NSEC a.test. DNAME NSEC RRSIG\n", false, &dt);
    {
        static const char WANT[] =
            "W Record 'x.sub.a.test. A' is occluded by delegation at 'sub.a.test.'\n"
            "W Record 'x.sub.a.test. NSEC' is occluded by delegation at 'sub.a.test.'\n"
            "W NSEC record at 'x.sub.a.test.' in zone 'a.test.': the name is below a delegation or a DNAME, where no NSEC belongs (RFC 4035 section 2.3)\n"
            "W NSEC record at 'auth.a.test.' in zone 'a.test.' names 'sub.a.test.' as the next name; the next owner of the chain in canonical order is 'dn.a.test.' (RFC 4034 sections 4.1.1, 6.1)\n"
            "W NSEC record at 'dn.a.test.' in zone 'a.test.' names 'a.test.' as the next name; the next owner of the chain in canonical order is 'sub.a.test.' (RFC 4034 sections 4.1.1, 6.1)\n"
            "W The NSEC chain of zone 'a.test.' is not closed: the last NSEC (at 'sub.a.test.') names 'dn.a.test.', not the apex (RFC 4034 section 4.1.1)\n"
            "W Name 'ns1.a.test.' in zone 'a.test.' has authoritative data but no NSEC record; the zone has an NSEC chain, which must cover it (RFC 4035 section 2.3)\n"
            "W The type bitmap of the NSEC record at 'a.test.' in zone 'a.test.' does not match the types there: listed but not there: A RRSIG (RFC 4034 section 4.1.2)\n"
            "W The type bitmap of the NSEC record at 'auth.a.test.' in zone 'a.test.' does not match the types there: listed but not there: RRSIG (RFC 4034 section 4.1.2)\n"
            "W The type bitmap of the NSEC record at 'dn.a.test.' in zone 'a.test.' does not match the types there: listed but not there: RRSIG (RFC 4034 section 4.1.2)\n"
            "W The type bitmap of the NSEC record at 'sub.a.test.' in zone 'a.test.' does not match the types there: listed but not there: RRSIG (RFC 4034 section 4.1.2)\n"
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* the catalog zone checks (RFC 9432): 50000 TXT then 50000 PTR at one member node, the orphan check of 50000 group TXT records whose PTR name holds 50000 TXT,
     * and 50000 SOA records whose MNAME holds 50000 TXT */
    g_lint_catalog = true;
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "m.zones TXT \"t%zu\"\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "m.zones PTR z%zu.example.\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> catalog member node with %d PTR after %d TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || !strstr(o->text, "has more than one PTR record")) fprintf(stderr, "R3-Z1 catalog PTRs: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && strstr(o->text, "has more than one PTR record"));

        b1 = r3z1_body(R3Z1_LINT_N / 2, "x.zones TXT \"t%zu\"\n", "");
        b2 = r3z1_body(R3Z1_LINT_N / 2, "group.x.zones TXT \"g%zu\"\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> catalog orphan check, %d group TXT, %d TXT at their PTR name: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || !strstr(o->text, "Orphaned group TXT record")) fprintf(stderr, "R3-Z1 catalog orphans: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && strstr(o->text, "Orphaned group TXT record"));
    }
    g_lint_catalog = false;
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "ns1 TXT \"t%zu\"\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "@ SOA ns1.a.test. h.a.test. %zu 100 200 300 300\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d SOA records with one MNAME that holds %d TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt)) fprintf(stderr, "R3-Z1 SOA MNAME: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt));
    }
    /* the catalog findings of a small zone, and the MNAME that is a CNAME */
    g_lint_catalog = true;
    r3z1_lint(o, "m.zones PTR a.example.\nm.zones PTR b.example.\nn.zones PTR a.example.\nk.zones PTR c.example.\nk.zones PTR c.example.\ngroup.g.zones TXT \"x\"\ngroup.m.zones TXT \"y\"\n"
                "ns1 CNAME cn.a.test.\n", false, &dt);
    g_lint_catalog = false;
    {
        static const char WANT[] =
            "W SOA MNAME for 'a.test.' points to a CNAME 'ns1.a.test.' (RFC 1912)\n"
            "W CNAME 'ns1.a.test.' co-exists with other records (type 1) (RFC 1912)\n"
            "E Catalog zone 'a.test.' is missing 'version.a.test. TXT \"2\"'\n"
            "E Catalog zone 'a.test.': member node 'm.zones.a.test.' has more than one PTR record (RFC 9432 section 5.1); the catalog zone is broken and karidns will not process it\n"
            "E Catalog zone 'a.test.': the member nodes 'm.zones.a.test.' and 'n.zones.a.test.' name the same zone 'a.example.' (RFC 9432 section 5.1); the catalog zone is broken and karidns will not process it\n"
            "E Catalog zone 'a.test.': member node 'k.zones.a.test.' has more than one PTR record (RFC 9432 section 5.1); the catalog zone is broken and karidns will not process it\n"
            "W Orphaned group TXT record 'group.g.zones.a.test.' (no corresponding PTR record 'g.zones.a.test.')\n"
            "E CNAME record at 'ns1.a.test.' coexists with other record type 'A'\n"
            "E NS record 'a.test.' points to CNAME target 'ns1.a.test.' (RFC 2181 section 10.3)\n"
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* ZONEMD (RFC 8976 section 4, step 4): 50000 apex ZONEMD RRs of one Scheme and Hash (the digests differ) beside 50000 other records: one finding, for the first */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "@ ZONEMD 1 1 1 %096zx\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "z%zu A 192.0.2.1\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d ZONEMD of one Scheme and Hash beside %d records: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || !strstr(o->text, "has more than one ZONEMD with Scheme 1 and Hash 1")) fprintf(stderr, "R3-Z1 ZONEMD: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && strstr(o->text, "has more than one ZONEMD with Scheme 1 and Hash 1"));
    }
    /* its findings: a serial that is not the SOA's (still counted for step 4), two of one Scheme and Hash, one of another Hash with a wrong digest, an unsupported Scheme */
    r3z1_lint(o,
              "@ ZONEMD 5 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000\n"
              "@ ZONEMD 1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001\n"
              "@ ZONEMD 1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002\n"
              "@ ZONEMD 1 1 2 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003\n"
              /* (a SHA384 digest is 48 octets whatever the scheme: BIND 9.20 fromtext_zonemd()) */
              "@ ZONEMD 1 2 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004\n", false, &dt);
    {
        static const char WANT[] =
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n"
            "W ZONEMD serial 5 does not match SOA serial 1 in zone 'a.test.'\n"
            "W ZONEMD (Scheme 1, Hash 2) for 'a.test.' is INVALID.\n"
            "D        Expected: 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003\n"
            "D        Computed: ac582733552b0be457afdea4dd221003b6acb65f236ce3670363a3fae4dd42fdf57d34e87dca75e41f00b122e76ab94df91311e5e026680dd6bdb132b8ea8c5c\n"
            "I ZONEMD (Scheme 2, Hash 1) for 'a.test.' is not verified: unsupported scheme or hash algorithm (RFC 8976 section 4)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }
    r3z1_lint(o,
              "@ ZONEMD 1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001\n"
              "@ ZONEMD 1 1 1 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002\n"
              "@ ZONEMD 1 1 2 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003\n", false, &dt);
    {
        static const char WANT[] =
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n"
            "W Zone 'a.test.' has more than one ZONEMD with Scheme 1 and Hash 1; none of them can be verified (RFC 8976 section 4, step 4)\n"
            "W ZONEMD (Scheme 1, Hash 2) for 'a.test.' is INVALID.\n"
            "D        Expected: 00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003\n"
            "D        Computed: ac582733552b0be457afdea4dd221003b6acb65f236ce3670363a3fae4dd42fdf57d34e87dca75e41f00b122e76ab94df91311e5e026680dd6bdb132b8ea8c5c\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* the NSEC3 chains (lint_nsec3()): 50000 chains of one RR each, all with salts of their own, no NSEC3PARAM, beside 50000 apex TXT.  The old scan of the arena for each
     * chain takes 47 s here against 0.24 s (parse and index 0.5 s): ten times over the bound */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "%032zx NSEC3 1 0 0 %08zx 00000000000000000000000000000000 A\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "@ TXT \"t%zu\"\n", "");
        b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(o, b, false, &dt);
        free(b);
        printf("  -> %d NSEC3 chains and no NSEC3PARAM beside %d apex TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        if (!R3Z1_FAST(dt) || !strstr(o->text, "matches no NSEC3PARAM")) fprintf(stderr, "R3-Z1 NSEC3 chains: %.3f s\n%.2000s", dt, o->text);
        assert(R3Z1_FAST(dt) && strstr(o->text, "matches no NSEC3PARAM"));
        /* (each RR is a chain of its own: the first one, and the second right after it) */
        static const char *const CHAINS[] = { "NSEC3 chain (hash algorithm 1, iterations 0, salt 00000000; 1 RRs)", "NSEC3 chain (hash algorithm 1, iterations 0, salt 00000001; 1 RRs)" };
        for (size_t i = 0; i < N(CHAINS); i++) {
            if (!strstr(o->text, CHAINS[i])) fprintf(stderr, "R3-Z1 NSEC3 chains: no finding for \"%s\"\n%.2000s", CHAINS[i], o->text);
            assert(strstr(o->text, CHAINS[i]));
        }
    }
    /* their findings: a chain that an NSEC3PARAM (Flags 0) selects, one it does not select, a chain of another hash algorithm and one with iterations */
    r3z1_lint(o,
              "@ NSEC3PARAM 1 0 0 aabbccdd\n@ NSEC3PARAM 1 1 0 11111111\n"
              "00000000000000000000000000000001 NSEC3 1 0 0 aabbccdd 00000000000000000000000000000000 A\n"
              "00000000000000000000000000000002 NSEC3 1 0 0 11111111 00000000000000000000000000000000 A\n"
              "00000000000000000000000000000003 NSEC3 2 0 0 aabbccdd 00000000000000000000000000000000 A\n"
              "00000000000000000000000000000004 NSEC3 1 1 5 - 00000000000000000000000000000000 A\n", false, &dt);
    {
        static const char WANT[] =
            "W NSEC3PARAM for 'a.test.' uses salt aabbccdd; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n"
            "W NSEC3PARAM for 'a.test.' has Flags 1; the Flags field must be 0 (the opt-out flag is only meaningful in NSEC3 records) and an NSEC3PARAM with other Flags MUST be ignored (RFC 5155 section 4.1.2), so the server ignores it\n"
            "W NSEC3PARAM for 'a.test.' uses salt 11111111; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n"
            "W NSEC3 chain (iterations 0, salt 11111111; 1 RRs) in zone 'a.test.' uses a salt; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n"
            "W NSEC3 chain (hash algorithm 1, iterations 0, salt 11111111; 1 RRs) in zone 'a.test.' matches no NSEC3PARAM with Flags 0 at the apex; the server does not use it (RFC 5155 section 4)\n"
            "W NSEC3 chain (iterations 0, salt aabbccdd; 1 RRs) in zone 'a.test.' uses a salt; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n"
            "W NSEC3 opt-out is set on 1 RR(s) of the chain (iterations 5, salt -) in zone 'a.test.'; RFC 9276 section 3.1 recommends opt-out only for very large, sparsely signed zones\n"
            "W NSEC3 chain (iterations 5, salt -; 1 RRs) in zone 'a.test.': the iteration count MUST be 0 (RFC 9276 section 3.1)\n"
            "W NSEC3 chain (hash algorithm 1, iterations 5, salt -; 1 RRs) in zone 'a.test.' matches no NSEC3PARAM with Flags 0 at the apex; the server does not use it (RFC 5155 section 4)\n"
            "W NSEC3 chain (hash algorithm 2, iterations 0, salt aabbccdd; 1 RRs) in zone 'a.test.': only hash algorithm 1 (SHA-1) is defined (RFC 5155 section 3.1.1)\n"
            "W NSEC3 chain (iterations 0, salt aabbccdd; 1 RRs) in zone 'a.test.' uses a salt; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n"
            "W NSEC3 chain (hash algorithm 2, iterations 0, salt aabbccdd; 1 RRs) in zone 'a.test.' matches no NSEC3PARAM with Flags 0 at the apex; the server does not use it (RFC 5155 section 4)\n"
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* the findings of these checks, in order: data at a delegation point (a TXT, an MX, the same TXT twice; A and AAAA are left alone), the CNAME that
     * coexists with data, the MX / NS / SRV that point to a CNAME, a CNAME chain and a loop */
    r3z1_lint(o,
              "sub NS ns.sub.a.test.\nsub TXT \"x\"\nsub TXT \"y\"\nsub MX 10 mx.a.test.\nsub A 192.0.2.7\nns.sub A 192.0.2.8\nok TXT \"z\"\nok TXT \"z2\"\n"
              "mx A 192.0.2.9\nal CNAME mx.a.test.\nal TXT \"beside\"\nal2 CNAME al3.a.test.\nal3 CNAME mx.a.test.\nl1 CNAME l2.a.test.\nl2 CNAME l1.a.test.\n"
              "m1 MX 10 al.a.test.\nm2 MX 20 al.a.test.\n_s._tcp SRV 1 2 3 al.a.test.\n_t._tcp SRV 1 2 3 al.a.test.\nm3 MX 30 mx.a.test.\n"
              "dn NS al.a.test.\n", false, &dt);
    {
        static const char WANT[] =
            "W CNAME 'al.a.test.' co-exists with other records (type 16) (RFC 1912)\n"
            "E CNAME record at 'al.a.test.' coexists with other record type 'TXT'\n"
            "W Record 'sub.a.test. TXT' is at a delegation point, where only NS, DS, Delegation Types and DNSSEC records belong (RFC 4035 section 2.2)\n"
            "W Record 'sub.a.test. TXT' is at a delegation point, where only NS, DS, Delegation Types and DNSSEC records belong (RFC 4035 section 2.2)\n"
            "W Record 'sub.a.test. MX' is at a delegation point, where only NS, DS, Delegation Types and DNSSEC records belong (RFC 4035 section 2.2)\n"
            "E MX record 'm1.a.test.' points to CNAME target 'al.a.test.' (RFC 2181 section 10.3)\n"
            "E MX record 'm2.a.test.' points to CNAME target 'al.a.test.' (RFC 2181 section 10.3)\n"
            "E NS record 'dn.a.test.' points to CNAME target 'al.a.test.' (RFC 2181 section 10.3)\n"
            "W SRV record '_s._tcp.a.test.' points to CNAME target 'al.a.test.' (RFC 2782)\n"
            "W SRV record '_t._tcp.a.test.' points to CNAME target 'al.a.test.' (RFC 2782)\n"
            "W CNAME chain detected: 'al2.a.test.' points to CNAME 'al3.a.test.'\n"
            "W CNAME loop detected: 'l1.a.test.' leads back to itself (via 'l2.a.test.'); a lookup of it fails\n"
            "W CNAME loop detected: 'l2.a.test.' leads back to itself (via 'l1.a.test.'); a lookup of it fails\n"
            "W SOA of zone 'a.test.': the retry interval 200 is longer than the refresh interval 100; retry is a fraction of refresh (RFC 1912 section 2.2)\n"
            "W SOA of zone 'a.test.': the expire time 300 is not greater than the minimum 300 (RFC 1912 section 2.2)\n";
        if (strcmp(o->text, WANT) != 0) fprintf(stderr, "R3-Z1 findings differ:\n%s", o->text);
        assert(strcmp(o->text, WANT) == 0);
    }

    /* the findings of check-dup-records, one per record that has a later twin, in record order: the owner and the RDATA are compared without case, a name
     * RDATA and an address in two spellings are the same, different types, owners, classes of tag and RDATA are not, the TTL is not compared */
    r3z1_lint(o,
              "d A 192.0.2.1\nd A 192.0.2.1\nd A 192.0.2.2\nD a 192.0.2.1\n"
              "t TXT \"x\"\nt 600 TXT \"x\"\nt TXT \"x\"\nt TXT \"X\"\n"
              "u MX 10 m.a.test.\nu MX 10 M.A.TEST.\nu MX 20 m.a.test.\n"
              "v AAAA 2001:db8::1\nv AAAA 2001:0db8:0:0:0:0:0:1\nv A 192.0.2.1\n"
              "w A 192.0.2.5\nx A 192.0.2.5\n", true, &dt);
    {
        static const char *const WANT[] = { "'d.a.test.' A has duplicate rdata", "'d.a.test.' A has duplicate rdata", "'t.a.test.' TXT has duplicate rdata",
                                            "'t.a.test.' TXT has duplicate rdata", "'u.a.test.' MX has duplicate rdata", "'v.a.test.' AAAA has duplicate rdata" };
        const char *p = o->text;
        for (size_t i = 0; i < N(WANT); i++) {
            const char *f = strstr(p, WANT[i]);
            if (!f) fprintf(stderr, "R3-Z1 dup finding %zu '%s' missing after:\n%s", i, WANT[i], p);
            assert(f);
            p = f + 1;
        }
        size_t n = 0;
        for (const char *q = o->text; (q = strstr(q, "has duplicate rdata")); q++) n++;
        if (n != N(WANT)) fprintf(stderr, "R3-Z1 dup findings: %zu\n%s", n, o->text);
        assert(n == N(WANT));
    }

    /* the SOA timers and the NSEC types of small zones: the same findings as before */
    r3z1_lint(o, "@ TXT \"a\"\n@ TXT \"b\"\n@ NSEC ns1 A NS SOA NSEC RRSIG\n", false, &dt);
    assert(strstr(o->text, "not listed: TXT; listed but not there: A RRSIG (RFC 4034 section 4.1.2)"));
    assert(strstr(o->text, "the retry interval 200 is longer than the refresh interval 100") && strstr(o->text, "the expire time 300 is not greater than the minimum 300"));
    printf("  -> R3-Z1 lint walks passed.\n");
    free(o);
}

/* ---------------------------------------------------------------- the checks of named-checkzone (karicheck zone -k -m -M -n -r -S -T -W -i -l) */
/* a resolver that knows these names; everything else does not exist.  It counts the questions. */
static int g_lookups;
static void fake_lookup(void *ud, const char *name, zone_lint_addrs_t *out) {
    assert(ud == &g_lookups);
    assert(name[0] && name[strlen(name) - 1] == '.');       /* (a name of a record, never the length or the hex digits of an RFC 3597 form) */
    g_lookups++;
    memset(out, 0, sizeof(*out));
    out->status = ZLA_FOUND;
    if (strcmp(name, "alias.test.") == 0) snprintf(out->canon, sizeof(out->canon), "real.test");
    else if (strcmp(name, "plain.test.") == 0) snprintf(out->canon, sizeof(out->canon), "PLAIN.test");
    else if (strcmp(name, "fail.test.") == 0 || strcmp(name, "ns.failing.a.test.") == 0) {
        out->status = ZLA_FAILED;
        snprintf(out->why, sizeof(out->why), "try again");
    } else if (strcmp(name, "ns.child.a.test.") == 0 || strcmp(name, "ns.many.a.test.") == 0) {      /* the child has 192.0.2.1, 192.0.2.3 and 2001:db8::1 */
        snprintf(out->canon, sizeof(out->canon), "%s", name[3] == 'c' ? "other.child.a.test." : name);
        inet_pton(AF_INET, "192.0.2.1", out->addr[0].a);
        inet_pton(AF_INET, "192.0.2.3", out->addr[1].a);
        out->addr[2].v6 = true;
        inet_pton(AF_INET6, "2001:db8::1", out->addr[2].a);
        out->n = 3;
        out->more = name[3] == 'm';
    } else out->status = ZLA_NONE;
}

static void fake_ask(const char *name, zone_lint_addrs_t *out) { fake_lookup(&g_lookups, name, out); }

/* octets that are no name where the RFC 3597 form of an MX record has its exchange: a compression pointer, a label that does not end, nothing */
static int g_bad_name;
static void fix_generic_mx(zone_arena_t *a) {
    static uint8_t bad[3][4] = { { 0, 10, 0xc0, 0x00 }, { 0, 10, 5, 'c' }, { 0, 10, 0, 0 } };
    static const uint16_t len[3] = { 4, 4, 2 };
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == 15) {
            assert(a->records[i].generic_data);
            a->records[i].generic_data = bad[g_bad_name];
            a->records[i].generic_len = len[g_bad_name];
        }
}

static void fix_generic_srv(zone_arena_t *a) {
    static uint8_t bad[8] = { 3, 'x', 'y', 'z', 0, 0, 0xc0, 0x00 };
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == 33) {
            assert(a->records[i].generic_data);
            a->records[i].generic_data = bad;
            a->records[i].generic_len = sizeof(bad);
        }
}

/* karicheck_main() with no descriptor left to open /dev/null with; what it prints on stderr goes to g_err_path */
static const char *g_err_path;
static int karicheck_no_fd(int argc, char **argv) {
    const int fd = open(g_err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    struct rlimit old, none;
    assert(fd > 2 && dup2(fd, 2) == 2 && getrlimit(RLIMIT_NOFILE, &old) == 0);
    close(fd);
    none = old;
    none.rlim_cur = 3;
    assert(setrlimit(RLIMIT_NOFILE, &none) == 0);
    const int rc = karicheck_main(argc, argv);
    setrlimit(RLIMIT_NOFILE, &old);
    return rc;
}

static size_t lint_count(const lint_out_t *o, const char *needle) {
    size_t n = 0;
    for (const char *p = o->text; (p = strstr(p, needle)); p++) n++;
    return n;
}

static void lint_absent(const char *label, const lint_out_t *o, const char *needle) {
    if (strstr(o->text, needle)) {
        fprintf(stderr, "lint: %s: \"%s\" in\n%s", label, needle, o->text);
        assert(0);
    }
}

static void test_checkzone_options(void) {
    printf("[TEST] tools: the checks of named-checkzone (look-ups with a resolver of the test, no memory, the TTL limit, the walks)...\n");
    static lint_out_t o;
    uint8_t chk[ZC_N];
    memset(chk, CHK_DEFAULT, sizeof(chk));
    chk[ZC_MX_CNAME] = CHK_FAIL;
    zone_lint_checkzone_t cz = { .names = true, .mx_address = true, .ns_targets = true, .mx_targets = true, .srv_targets = true, .ns_address = CHK_WARN, .identical = CHK_WARN, .spf = CHK_WARN, .ds = CHK_FAIL, .lookup = fake_lookup, .lookup_ud = &g_lookups };
    g_lint_cz = &cz;
    g_lint_chk = chk;
    double dt;

    /* -i full: the MX and SRV targets the zone does not answer for, each asked for once */
    r3z1_lint(&o, "@ MX 1 alias.test.\n@ MX 2 plain.test.\n@ MX 3 gone.test.\n@ MX 4 fail.test.\nm MX 1 alias.test.\n@ MX 5 .\n@ MX 6 ns1\n"
                  "_a._tcp SRV 0 0 1 alias.test.\n_b._tcp SRV 0 0 1 gone.test.\ncut NS ns1\n@ MX 7 host.cut\n", false, &dt);
    lint_expect("MX alias", &o, "E MX record 'a.test.' points to 'alias.test.' (outside the zone), which is an alias of 'real.test'");
    lint_expect("SRV alias", &o, "W SRV record '_a._tcp.a.test.' points to 'alias.test.' (outside the zone), which is an alias of 'real.test'");
    lint_expect("MX without address", &o, "W MX record 'a.test.': the target 'gone.test.' (outside the zone) has no A/AAAA record");
    lint_expect("MX below a delegation", &o, "W MX record 'a.test.': the target 'host.cut.a.test.' (outside the zone) has no A/AAAA record");
    lint_expect("SRV without address", &o, "W SRV record '_b._tcp.a.test.': the target 'gone.test.' (outside the zone) has no A/AAAA record");
    lint_expect("MX look-up failed", &o, "W MX record 'a.test.': the look-up of the target 'fail.test.' failed: try again");
    lint_absent("MX that is fine", &o, "plain.test");
    if (g_lookups != 7) { fprintf(stderr, "lint: %d look-ups, expected 7\n", g_lookups); assert(0); }

    /* -i full: the glue against the addresses of the child zone */
    r3z1_lint(&o, "child NS ns.child\nns.child A 192.0.2.1\nns.child A 192.0.2.2\nns.child AAAA 2001:db8::2\nmany NS ns.many\nns.many A 192.0.2.9\n"
                  "failing NS ns.failing\nns.failing A 192.0.2.1\nnone NS ns.none\nother NS ns.child\n", false, &dt);
    lint_expect("child alias", &o, "W NS record 'child.a.test.' points to 'ns.child.a.test.', which is an alias of 'other.child.a.test.' in the child zone");
    lint_expect("extra A", &o, "W NS record 'child.a.test.': the glue A 192.0.2.2 of 'ns.child.a.test.' is not an address of it in the child zone");
    lint_expect("extra AAAA", &o, "W NS record 'child.a.test.': the glue AAAA 2001:db8::2 of 'ns.child.a.test.' is not an address of it in the child zone");
    lint_expect("missing A", &o, "W NS record 'child.a.test.': 'ns.child.a.test.' has the address 192.0.2.3 in the child zone, which is not in the glue");
    lint_expect("missing AAAA", &o, "W NS record 'child.a.test.': 'ns.child.a.test.' has the address 2001:db8::1 in the child zone, which is not in the glue");
    lint_absent("the address in both", &o, "192.0.2.1 ");
    lint_expect("child look-up failed", &o, "W NS record 'failing.a.test.': the look-up of 'ns.failing.a.test.' failed: try again");
    lint_expect("no glue", &o, "W In-bailiwick NS target 'ns.none.a.test.' of delegation 'none.a.test.' lacks A/AAAA glue record");
    lint_expect("child without address", &o, "W NS record 'none.a.test.': 'ns.none.a.test.' has no A/AAAA record in the child zone");
    lint_absent("an incomplete list is not compared", &o, "192.0.2.9");
    lint_absent("one look-up for a name server", &o, "'other.a.test.'");

    /* -i full and RDATA in the RFC 3597 form (alias.test. as MX, as SRV in several tokens, the glue of child): the names are asked for, not the tokens */
    g_lookups = 0;
    r3z1_lint(&o, "@ MX \\# 14 000a05616c6961730474657374 00\n_a._tcp SRV \\# 18 0000 0000 0001 05616c696173 0474657374 00\n"
                  "child NS \\# 17 026e73 056368696c64 0161 0474657374 00\nns.child A \\# 4 C0000201\nns.child A \\# 4 C0000202\n"
                  "ns.child AAAA \\# 16 20010db8000000000000000000000001\n", false, &dt);
    lint_expect("MX \\# alias", &o, "E MX record 'a.test.' points to 'alias.test.' (outside the zone), which is an alias of 'real.test'");
    lint_expect("SRV \\# alias", &o, "W SRV record '_a._tcp.a.test.' points to 'alias.test.' (outside the zone), which is an alias of 'real.test'");
    lint_expect("extra A \\#", &o, "W NS record 'child.a.test.': the glue A 192.0.2.2 of 'ns.child.a.test.' is not an address of it in the child zone");
    lint_expect("missing A beside A \\#", &o, "W NS record 'child.a.test.': 'ns.child.a.test.' has the address 192.0.2.3 in the child zone, which is not in the glue");
    lint_absent("A \\# in both", &o, "192.0.2.1 ");
    lint_absent("AAAA \\# in both", &o, "2001:db8::1");
    lint_absent("the glue of NS \\#", &o, "occluded");
    if (g_lookups != 3) { fprintf(stderr, "lint: %d look-ups, expected 3\n", g_lookups); assert(0); }

    /* the codes of the findings */
    g_lint_codes = true;
    r3z1_lint(&o, "@ MX 4 fail.test.\nfailing NS ns.failing\nns.failing A 192.0.2.1\nchild NS ns.child\nns.child A 192.0.2.2\nnone NS ns.none\n"
                  "ip NS 192.0.2.1.\ns SPF \"v=spf1\"\n", false, &dt);
    lint_expect("code: MX look-up failed", &o, "W [zone.lookup.failed] MX record 'a.test.'");
    lint_expect("code: NS look-up failed", &o, "W [zone.lookup.failed] NS record 'failing.a.test.'");
    lint_expect("code: extra glue", &o, "W [zone.glue.mismatch] NS record 'child.a.test.': the glue A 192.0.2.2");
    lint_expect("code: glue that is not there", &o, "W [zone.glue.mismatch] NS record 'child.a.test.': 'ns.child.a.test.' has the address 192.0.2.3");
    lint_expect("code: no glue", &o, "W [zone.glue.missing] In-bailiwick NS target 'ns.none.a.test.'");
    lint_expect("code: no address in the child", &o, "W [zone.target.no-address] NS record 'none.a.test.'");
    lint_expect("code: NS address", &o, "W [zone.ns.address] NS record 'ip.a.test.'");
    lint_expect("code: SPF", &o, "W [zone.spf.no-txt] 's.a.test.'");
    g_lint_codes = false;

    /* one question for a name in a run: from an NS, an MX and an SRV record, from two zones, and in the other case of its letters */
    {
        kc_answers_t c = { fake_ask, NULL, 0, 0 };
        cz.lookup = kc_lookup;
        cz.lookup_ud = &c;
        g_lookups = 0;
        for (int k = 0; k < 2; k++) {
            r3z1_lint(&o, "child NS ns.child\nns.child A 192.0.2.1\n@ MX 1 ns.child\n@ MX 2 NS.child\n_a._tcp SRV 0 0 1 ns.child\n", false, &dt);
            lint_expect("the kept answer: NS", &o, "W NS record 'child.a.test.' points to 'ns.child.a.test.', which is an alias");
            lint_expect("the kept answer: MX", &o, "E MX record 'a.test.' points to 'ns.child.a.test.' (outside the zone), which is an alias");
            lint_expect("the kept answer: SRV", &o, "W SRV record '_a._tcp.a.test.' points to 'ns.child.a.test.' (outside the zone), which is an alias");
        }
        if (g_lookups != 1) { fprintf(stderr, "lint: %d look-ups of one name\n", g_lookups); assert(0); }
        zone_lint_addrs_t ad;
        for (int k = 0; k < 400; k++) {
            char name[32];
            snprintf(name, sizeof(name), "h%d.test.", k % 200);
            kc_lookup(&c, name, &ad);
            assert(ad.status == ZLA_NONE);
        }
        kc_lookup(&c, "FAIL.test.", &ad);
        kc_lookup(&c, "NS.child.A.test.", &ad);
        assert(ad.status == ZLA_FOUND && ad.n == 3 && g_lookups == 202 && c.n == 202);
        for (size_t k = 0; k < c.cap; k++)
            if (c.slot[k]) {
                free(c.slot[k]->name);
                free(c.slot[k]);
            }
        free(c.slot);
        cz.lookup_ud = &g_lookups;
    }
    cz.lookup = NULL;

    /* NS targets that are aliases without a CNAME of their own */
    r3z1_lint(&o, "dn DNAME x.test.\n*.w CNAME ns1\ns1 NS a.dn\ns2 NS a.w\n", false, &dt);
    lint_expect("NS below a DNAME", &o, "W NS record 's1.a.test.' points to 'a.dn.a.test.', which is an alias (below the DNAME dn.a.test.)");
    lint_expect("NS at a wildcard CNAME", &o, "W NS record 's2.a.test.' points to 'a.w.a.test.', which is an alias (of a wildcard CNAME)");

    /* check-names: records only some of the types have */
    g_lint_names = CHK_WARN;
    r3z1_lint(&o, "x WKS 192.0.2.1 6 25\nx_1 WKS 192.0.2.1 6 25\nx_2 MG m.test.\nmb. MB m.test.\na6 A6 64 ::1 p_1.test.\na6 A6 0 2001:db8::1\n"
                  "ds DSYNC CDS NOTIFY 5300 d_1.test.\nmi MINFO . one.\ns SVCB 1 .\n", false, &dt);
    lint_expect("WKS owner", &o, "W WKS record owner 'x_1.a.test.' is not a valid host name");
    lint_expect("A6 prefix name", &o, "W A6 record 'a6.a.test.': the name 'p_1.test.' is not a valid host name");
    lint_expect("DSYNC target", &o, "W DSYNC record 'ds.a.test.': the name 'd_1.test.' is not a valid host name");
    lint_expect("a mailbox of one label", &o, "W MINFO record 'mi.a.test.': the name 'one.' is not a valid mailbox name");
    lint_expect("MB owner of one label", &o, "W MB record owner 'mb.' is not a valid host name");
    if (lint_count(&o, "check-names") != 5) { fprintf(stderr, "lint: names:\n%s", o.text); assert(0); }
    g_lint_names = CHK_DEFAULT;

    /* no memory: said, not silently left out */
    zone_lint_test_nomem = 1;
    r3z1_lint(&o, "s NS ns.s\n", false, &dt);
    lint_expect("integrity without memory", &o, "E out of memory while checking the glue of zone 'a.test.'");
    zone_lint_test_nomem = 2;
    r3z1_lint(&o, "d LP 10 NS1\nd LP 10 ns1\n", false, &dt);
    lint_expect("-r without memory", &o, "E out of memory while looking for identical records in zone 'a.test.'");
    assert(zone_lint_test_nomem == 0);
    for (int k = 1; k <= 2; k++) {        /* the copy of the records, the text of one */
        zone_lint_test_nomem = k;
        r3z1_lint(&o, "c CNAME ns1\n@ MX \\# 12 000a 0163 0161 0474657374 00\n", false, &dt);
        lint_expect("targets without memory", &o, "E out of memory while reading the targets of zone 'a.test.'");
        lint_absent("targets without memory", &o, "points to");
        assert(zone_lint_test_nomem == 0);
    }

    /* the walks are linear: N MX with one target at a wildcard that owns N records, N SPF beside N TXT, N LP of one owner */
    {
        char *b1 = r3z1_body(R3Z1_LINT_N / 2, "*.w TXT \"t%zu\"\n", ""), *b2 = r3z1_body(R3Z1_LINT_N / 2, "@ MX %zu q.w\n", "");
        char *b = malloc(strlen(b1) + strlen(b2) + 1);
        assert(b);
        strcpy(b, b1);
        strcat(b, b2);
        free(b1);
        free(b2);
        r3z1_lint(&o, b, false, &dt);
        free(b);
        printf("  -> %d MX of one wildcard name with %d records: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        assert(R3Z1_FAST(dt) && lint_count(&o, "In-bailiwick MX target 'q.w.a.test.' has no A/AAAA record") == 1);
        b = r3z1_body(R3Z1_LINT_N / 2, "s SPF \"v=spf1 %zu\"\ns TXT \"t\"\n", "");
        r3z1_lint(&o, b, false, &dt);
        free(b);
        printf("  -> %d SPF beside as many TXT: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_N / 2, dt, g_r3z1_prep);
        assert(R3Z1_FAST(dt) && lint_count(&o, "has an SPF record") == 1);
        b = r3z1_body(R3Z1_LINT_DUP_N, "l LP %zu NS1.a.test.\n", "l LP 7 ns1.a.test.\n");
        r3z1_lint(&o, b, false, &dt);
        free(b);
        printf("  -> %d LP of one owner: %.4f s (parse and index %.4f s)\n", R3Z1_LINT_DUP_N, dt, g_r3z1_prep);
        assert(R3Z1_FAST(dt) && lint_count(&o, "'l.a.test.' LP has semantically identical records") == 1);
    }
    g_lint_cz = NULL;
    g_lint_chk = NULL;

    /* the RFC 3597 form with the checks of karidns.conf, and with octets that no parser lets through */
    lint_zone(&o, "c CNAME ns1\n@ MX \\# 12 000a 0163 0161 0474657374 00\n", NULL, NULL);
    lint_expect("MX \\# to a CNAME", &o, "E MX record 'a.test.' points to CNAME target 'c.a.test.'");
    for (g_bad_name = 0; g_bad_name < 3; g_bad_name++) {
        lint_zone(&o, "c CNAME ns1\n@ MX \\# 12 000a 0163 0161 0474657374 00\n", NULL, fix_generic_mx);
        lint_absent("MX \\# without a name", &o, "MX");
    }
    g_lint_cz = &cz;                          /* (-i full: a pointer to the first octets of the RDATA, which read as the name "xyz.") */
    cz.lookup = fake_lookup;
    g_lookups = 0;
    lint_zone(&o, "_a._tcp SRV \\# 18 0000 0000 0001 05616c696173 0474657374 00\n", NULL, NULL);
    lint_expect("SRV \\# under -i full", &o, "SRV record '_a._tcp.a.test.' points to 'alias.test.'");
    assert(g_lookups == 1);
    lint_zone(&o, "_a._tcp SRV \\# 18 0000 0000 0001 05616c696173 0474657374 00\n", NULL, fix_generic_srv);
    lint_absent("SRV \\# with a compressed target", &o, "SRV");
    assert(g_lookups == 1);
    cz.lookup = NULL;
    g_lint_cz = NULL;

    /* -l without memory; the rest of it is in tests/run_karicheck_checkzone_flags_test.sh */
    dns_record_t rec[2];
    memset(rec, 0, sizeof(rec));
    rec[0].name = rec[1].name = (char *)"x.a.test.";
    rec[0].type_code = rec[1].type_code = 1;
    rec[0].ttl_value = 60;
    rec[1].ttl_value = 600;
    zone_arena_t a;
    memset(&a, 0, sizeof(a));
    a.records = rec;
    a.count = 2;
    assert(zone_lint_max_ttl(&a, 600) == -1 && zone_lint_max_ttl(&a, 300) == -1 && zone_lint_max_ttl(&a, 59) == 0);
    zone_lint_test_nomem = 1;
    assert(zone_lint_max_ttl(&a, 300) == -2);
    rec[0].name = NULL;                                                      /* a record without an owner does not hide the others */
    assert(zone_lint_max_ttl(&a, 300) == 1);
    rec[0].name = rec[1].name;
    char *covers[2] = { (char *)"A", (char *)"AAAA" };                       /* RRSIG: an RRset for each covered type, in text and as octets */
    uint8_t octets[2] = { 0, 1 };
    rec[0].type_code = rec[1].type_code = 46;
    rec[0].rdata = &covers[0];
    rec[1].rdata = &covers[1];
    rec[0].rdata_count = rec[1].rdata_count = 1;
    assert(zone_lint_max_ttl(&a, 300) == 1);
    rec[1].generic_data = octets;
    rec[1].generic_len = 2;
    assert(zone_lint_max_ttl(&a, 300) == -1);
    octets[1] = 28;
    assert(zone_lint_max_ttl(&a, 300) == 1);
    rec[0].type_code = rec[1].type_code = 24;                                 /* SIG: one RRset whatever it covers (BIND 9.20.32) */
    assert(zone_lint_max_ttl(&a, 300) == -1);
    rec[0].type_code = rec[1].type_code = 46;

    /* the resolver of the host: addresses and a name that cannot be asked for (no question leaves the host) */
    zone_lint_addrs_t ad;
    uint8_t want[16];
    kc_getaddrs("192.0.2.1", &ad);
    assert(inet_pton(AF_INET, "192.0.2.1", want) == 1);
    assert(ad.status == ZLA_FOUND && ad.n == 1 && !ad.more && !ad.addr[0].v6 && memcmp(ad.addr[0].a, want, 4) == 0);
    kc_getaddrs("2001:db8::1", &ad);
    assert(inet_pton(AF_INET6, "2001:db8::1", want) == 1);
    assert(ad.status == ZLA_FOUND && ad.n == 1 && !ad.more && ad.addr[0].v6 && memcmp(ad.addr[0].a, want, 16) == 0);
    kc_getaddrs("a..b.", &ad);
    assert(ad.status != ZLA_FOUND && ad.why[0]);

    /* the command line, in the program */
    const char *z = wfile("cz.zone", HDR("a.test.") "b_1 IN A 192.0.2.2\nm IN MX 10 ns1.a.test.\nt 900 IN A 192.0.2.3\n");
    assert(run_tool(karicheck_main, "karicheck", "zone", "a.test.", z, NULL) == 0);
    assert(run_tool(karicheck_main, "karicheck", "zone", "-k", "fail", "a.test.", z, NULL) == 1);
    assert(run_tool(karicheck_main, "karicheck", "zone", "-qkignore", "-M", "warn", "-S", "warn", "-i", "full", "--", "a.test.", z, NULL) == 0);
    assert(run_tool(karicheck_main, "karicheck", "zone", "-l", "300", "a.test.", z, NULL) == 1);
    assert(run_tool(karicheck_main, "karicheck", "zone", "-l", "900", "-i", "none", "a.test.", z, NULL) == 0);
    assert(run_tool(karicheck_main, "karicheck", "zone", "-W", "fail", "a.test.", z, NULL) == 2);
    assert(run_tool(karicheck_main, "karicheck", "--json", "zone", "-q", "a.test.", z, NULL) == 2);
    char errf[300], line[256] = "";
    snprintf(errf, sizeof(errf), "%s/no_fd.err", g_tmp);
    g_err_path = errf;
    assert(run_tool(karicheck_no_fd, "karicheck", "zone", "-q", "a.test.", z, NULL) == 1);
    FILE *ef = fopen(errf, "r");
    assert(ef && fgets(line, sizeof(line), ef));
    fclose(ef);
    if (!strstr(line, "karicheck: -q: cannot send the output to /dev/null: ")) { fprintf(stderr, "-q without a descriptor: %s\n", line); assert(0); }
    printf("  -> the checks of named-checkzone compared.\n");
}

int main(void) {
    wd_start("test_coverage_sweep_tools", 300);
    printf("=== Tools Coverage Sweep Tests ===\n");
    signal(SIGPIPE, SIG_IGN);
#ifdef KARIDNS_DIAG_CODELOG        /* make test_coverage_sweep_tools-codelog */
    if (getenv("KARICHECK_CODE_LOG")) dns_diag_code_log(getenv("KARICHECK_CODE_LOG"));     /* tests/run_karicheck_codes_test.sh: the codes the lint checks hand to the sink below */
#endif
    snprintf(g_tmp, sizeof(g_tmp), "/tmp/ktools_XXXXXX");
    if (!mkdtemp(g_tmp)) { perror("mkdtemp"); return 1; }
    WD_PHASE("test_karicheck"); test_karicheck();
    WD_PHASE("test_lint_messages"); test_lint_messages();
    WD_PHASE("test_r3z1_lint_walks"); test_r3z1_lint_walks();
    WD_PHASE("test_checkzone_options"); test_checkzone_options();
    WD_PHASE("test_karictl"); test_karictl();
    tmpdir_remove(g_tmp);
    printf("=== All Tools Coverage Sweep Tests PASSED (%d runs) ===\n", g_runs);
    return 0;
}
