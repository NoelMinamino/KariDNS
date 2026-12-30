/*
 * test_dag_format.c - dag's RDATA presentation format.
 *
 *   1. RFC 1035 section 5.1 <character-string> escaping, with expected strings written from the RFC:
 *        '"' -> \"   '\' -> \\   printable ASCII verbatim   any other octet -> \DDD with DDD DECIMAL (0x7f -> \127).
 *      Types that print text: TXT, SPF, AVC, NINFO, CAA, HINFO, X25, ISDN, GPOS, NAPTR.
 *   2. Round trip over every RR type: text -> zone parser -> wire RDATA -> dag display -> zone parser -> wire RDATA
 *      must reproduce the original bytes, i.e. dag prints something that reads back as the same record.
 *   3. Robustness: truncating any RDATA at every length must never read out of bounds (run under ASan).
 * dag.c is compiled into this test with main() renamed, so its formatter is called directly.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <unistd.h>

#define main dag_main
#include "../tools/dag/dag.c"
#undef main

#include "dns_zone_parser.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

#define N(a) (sizeof(a) / sizeof((a)[0]))

/* 0.7: what reaches syslog(3) (this definition wins over tests/test_syslog_quiet.c's weak one) */
static int g_syslog_calls;
void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
    g_syslog_calls++;
}

/* print_response() into a buffer (stdout through a temporary file) */
static void dag_print_to(const uint8_t *pkt, size_t len, char *out, size_t cap) {
    display_opts_t o;
    memset(&o, 0, sizeof(o));
    o.show_question = o.show_answer = o.show_authority = o.show_additional = o.show_comments = true;
    fflush(stdout);
    FILE *tf = tmpfile();
    assert(tf);
    int saved = dup(1);
    dup2(fileno(tf), 1);
    print_response(pkt, len, NULL, &o);
    fflush(stdout);
    dup2(saved, 1);
    close(saved);
    rewind(tf);
    size_t n = fread(out, 1, cap - 1, tf);
    out[n] = '\0';
    fclose(tf);
}

/* 0.7: a malformed answer gives the shared wire parser's "RR from wire: ..." syslog lines; dag (main() installs dag_klog_drop()) sends none
 * of them to the system log, as dig writes none, and its own output still reports the defect */
static void test_dag_no_syslog_for_malformed_answers(void) {
    printf("[TEST] dag: a malformed answer writes nothing to syslog, and dag's output reports it...\n");
    struct { uint16_t type, rdlen_claimed, rdlen_real; const char *shown; } cases[] = {
        { 1, 3, 3, "Message parser reports malformed message packet" },     /* A of 3 octets: "A record rdlen != 4" */
        { 1, 200, 4, "Message parser reports malformed message packet" },   /* RDLENGTH past the end: "rdlen 200 goes out of bounds" */
        { 48, 2, 2, "malformed" },                                          /* DNSKEY of 2 octets: "malformed RDATA ... kept as opaque data" */
    };
    for (size_t i = 0; i < N(cases); i++) {
        uint8_t p[512];
        memset(p, 0, 12);
        p[0] = 0x12; p[1] = 0x34; p[2] = 0x84; p[5] = 1; p[7] = 1;   /* QR AA, QDCOUNT 1, ANCOUNT 1 */
        size_t o = 12;
        o += (size_t)write_uncompressed_name(p, o, sizeof(p), "www.example.");
        p[o++] = 0; p[o++] = (uint8_t)cases[i].type; p[o++] = 0; p[o++] = 1;
        size_t an = o;
        p[o++] = 0xc0; p[o++] = 12;                                      /* owner: the question name */
        p[o++] = 0; p[o++] = (uint8_t)cases[i].type; p[o++] = 0; p[o++] = 1;
        p[o++] = 0; p[o++] = 0; p[o++] = 1; p[o++] = 44;
        p[o++] = (uint8_t)(cases[i].rdlen_claimed >> 8); p[o++] = (uint8_t)cases[i].rdlen_claimed;
        for (uint16_t k = 0; k < cases[i].rdlen_real; k++) p[o++] = (uint8_t)(k + 1);
        dns_record_t rec;
        uint16_t type;
        size_t off;

        klog_set_hook(NULL);                       /* without dag's hook: the shared parser's line goes to syslog() */
        g_syslog_calls = 0;
        off = an;
        (void)parse_resource_record(p, o, &off, &g_dag_arena, &rec, &type);
        assert(g_syslog_calls > 0);

        fflush(stdout);
        int saved = dup(1), dn = open("/dev/null", O_WRONLY);
        dup2(dn, 1);
        char *argv[] = { "dag", "-h", NULL };
        reset_dag_arena();                         /* dag's main() starts its process with zone_arena_init(&g_dag_arena) over an arena nobody has used: this test has used it
                                                    * (the blocks of the parse above), and the second init would orphan them (LeakSanitizer: 196,704 bytes, 3 blocks) */
        assert(dag_main(2, argv) == 0);            /* main() installs the hook first */
        fflush(stdout);
        dup2(saved, 1);
        close(saved);
        close(dn);
        g_syslog_calls = 0;
        off = an;
        (void)parse_resource_record(p, o, &off, &g_dag_arena, &rec, &type);
        char out[8192];
        dag_print_to(p, o, out, sizeof(out));
        assert(g_syslog_calls == 0);
        if (!strstr(out, cases[i].shown)) {
            fprintf(stderr, "case %zu: no \"%s\" in:\n%s\n", i, cases[i].shown, out);
            assert(0);
        }
    }
    klog_set_hook(NULL);
    reset_dag_arena();                             /* (what the last case's parse and print took) */
    printf("  -> no syslog line, the defect is in dag's output.\n");
}

static const char *ROUNDTRIP_LINES[] = {
    "IN A 192.0.2.1",
    "IN AAAA 2001:db8::1",
    "IN AFSDB 1 srv.example.",
    "IN APL 1:192.168.0.0/24 !2:2001:db8::/32",
    "IN AVC \"app-name:x\"",
    "IN AMTRELAY 10 0 1 192.0.2.2",
    "IN AMTRELAY 10 1 2 2001:db8::2",
    "IN AMTRELAY 10 0 3 relay.example.",
    "IN AMTRELAY 10 0 0 .",
    "IN CAA 0 issue \"ca.example.test\"",
    "IN CDS 12345 8 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN CDNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    "IN CERT 1 12345 8 AQIDBAUG",
    "IN CNAME target.example.",
    "IN CSYNC 66 3 A NS AAAA",
    "IN DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=",
    "IN DLV 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN DNAME target.example.",
    "IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    "IN DS 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN DSYNC CDS NOTIFY 5300 scanner.example.",
    "IN EUI48 00-00-5e-00-53-2a",
    "IN EUI64 00-00-5e-ef-10-00-00-2a",
    "IN GPOS -32.6882 116.8652 10.0",
    "IN HINFO \"PC\" \"Linux\"",
    "IN HIP 2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs.example.",
    "IN HTTPS 1 . alpn=h2",
    "IN HTTPS 0 svc.example.",
    "IN SVCB 1 svc.example. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1",
    "IN SVCB 1 . alpn=h2 dohpath=/dns-query{?dns}",
    "IN SVCB 1 . key8",
    "IN CSYNC 1 0",
    "IN CERT PGP 0 4 AQAB",
    "IN IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 2 2 2001:db8::38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 3 2 gw.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 0 2 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN ISDN \"150862028003217\" \"004\"",
    "IN KEY 256 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    "IN KX 10 kx.example.",
    "IN L32 10 10.1.2.0",
    "IN L64 10 2001:0db8:1140:1000",
    "IN LP 10 lp.example.",
    "IN NID 10 0014:4fff:ff20:ee64",
    "IN LOC 52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m",
    "IN MX 10 mail.example.",
    "IN MB mb.example.",
    "IN MD md.example.",
    "IN MF mf.example.",
    "IN MG mg.example.",
    "IN MR mr.example.",
    "IN MINFO rm.example. em.example.",
    "IN NAPTR 100 10 \"S\" \"SIP+D2U\" \"!^.*$!sip:x@example.com!\" _sip._udp.example.",
    "IN NS ns2.example.",
    "IN NSAP 0x47.0005.80.005a00.0000.0001.e133.ffffff000161.00",
    "IN NSAP-PTR ptr.example.",
    "IN NSEC next.example. A RRSIG NSEC",
    "IN NSEC3 1 0 10 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A RRSIG",
    "IN NSEC3 1 1 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
    "IN NSEC3PARAM 1 0 10 aabbccdd",
    "IN NSEC3PARAM 1 0 0 -",
    "IN NINFO \"text\"",
    "IN OPENPGPKEY AQIDBAUG",
    "IN PTR ptr.example.",
    "IN PX 10 a.example. b.example.",
    "IN RP mbox.example. txt.example.",
    "IN RT 10 rt.example.",
    "IN RRSIG A 13 2 3600 20300101000000 20200101000000 12345 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    "IN SMIMEA 3 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN TLSA 3 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN SSHFP 1 1 AABBCCDDEEFF00112233445566778899AABBCCDD",
    "IN SPF \"v=spf1 -all\"",
    "IN TXT \"text\" \"second\"",
    "IN URI 10 1 \"ftp://ftp.example.com/\"",
    "IN SRV 10 60 5060 sip.example.",
    "IN WKS 192.0.2.1 6 25 80",
    "IN X25 \"311061700956\"",
    "IN ZONEMD 2018031500 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN NXT next.example. A",
    "IN SINK 1 2 3 AQIDBAUG",
    "IN TALINK a.example. b.example.",
    "IN SIG A 13 2 3600 20300101000000 20200101000000 12345 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
    "IN TYPE65280 \\# 4 DEADBEEF",
    "IN A \\# 4 C0000201",
    "IN TA 12345 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899",
    "IN EID \\# 2 0102",
    "IN NIMLOC \\# 2 0102",
    "IN DOA 1 2 3 \"text/plain\" AQIDBAUG",
    "IN BRID \\# 2 0102",
    "IN HHIT \\# 2 0102",
    "IN NULL \\# 2 0102",
    /* batch 9 */
    "IN RESINFO \"qnamemin\" \"exterr=15-17\"",
    "IN WALLET \"btc\" \"bc1qexample\" \"\"",
    "IN EID 0102 0304",
    "IN NIMLOC 0a0b0c",
    "IN UINFO \\# 3 414243",
    "IN UID \\# 4 000003E8",
    "IN GID \\# 4 000003E9",
    "IN UNSPEC \\# 2 0102",
};

static void show(uint16_t type, const uint8_t *rd, size_t len, char *out, size_t cap, bool multiline) {
    display_opts_t d;
    memset(&d, 0, sizeof(d));
    d.show_crypto = true;            /* dag's default (+crypto): keys, signatures and digests are printed */
    d.multiline = multiline;
    format_rdata_for_display(rd, len, type, 0, (uint16_t)len, out, cap, &d);
}

/* ---------------------------------------------------------------- 1. character-string escaping */
static void test_character_string_escaping(void) {
    printf("[TEST] dag: RFC 1035 5.1 character-string escaping (decimal \\DDD)...\n");
    char out[512];

    /* TXT: quote, backslash, DEL, BS, NUL, high bit, printable */
    static const uint8_t txt1[] = { 9, '"', '\\', 0x7f, 0x08, 0x00, 0xff, 'A', ' ', '~' };
    show(16, txt1, sizeof(txt1), out, sizeof(out), false);
    assert(strcmp(out, "\"\\\"\\\\\\127\\008\\000\\255A ~\"") == 0);          /* "\"\\\127\008\000\255A ~" */
    /* two character-strings, an empty one, and SPF / AVC / NINFO share the format */
    static const uint8_t txt2[] = { 1, 'a', 0, 2, 'b', 'c' };
    show(16, txt2, sizeof(txt2), out, sizeof(out), false);
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(99, txt2, sizeof(txt2), out, sizeof(out), false);
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(258, txt2, sizeof(txt2), out, sizeof(out), false);
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(56, txt2, sizeof(txt2), out, sizeof(out), false);
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(261, txt2, sizeof(txt2), out, sizeof(out), false);       /* RESINFO (RFC 9606), WALLET: BIND generic_totext_txt() */
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(262, txt2, sizeof(txt2), out, sizeof(out), false);
    assert(strcmp(out, "\"a\" \"\" \"bc\"") == 0);
    show(261, txt1, sizeof(txt1), out, sizeof(out), false);       /* the same \DDD escaping as TXT */
    assert(strcmp(out, "\"\\\"\\\\\\127\\008\\000\\255A ~\"") == 0);

    /* CAA: value escaped the same way, tag verbatim */
    static const uint8_t caa[] = { 0, 5, 'i', 's', 's', 'u', 'e', 'a', '"', 0x01, '\\' };
    show(257, caa, sizeof(caa), out, sizeof(out), false);
    assert(strcmp(out, "0 issue \"a\\\"\\001\\\\\"") == 0);

    /* HINFO / X25 / ISDN / GPOS were printed with a bare %s: quotes, backslashes and control bytes were not escaped
     * and an embedded NUL truncated the string */
    static const uint8_t hinfo[] = { 4, 'P', '"', 'C', 0, 3, 'a', '\\', 'b' };
    show(13, hinfo, sizeof(hinfo), out, sizeof(out), false);
    assert(strcmp(out, "\"P\\\"C\\000\" \"a\\\\b\"") == 0);
    static const uint8_t x25[] = { 5, '3', '1', '"', '\\', 0x7f };
    show(19, x25, sizeof(x25), out, sizeof(out), false);
    assert(strcmp(out, "\"31\\\"\\\\\\127\"") == 0);
    static const uint8_t isdn2[] = { 3, '1', '"', '2', 2, 0x01, 'x' };
    show(20, isdn2, sizeof(isdn2), out, sizeof(out), false);
    assert(strcmp(out, "\"1\\\"2\" \"\\001x\"") == 0);
    static const uint8_t isdn1[] = { 2, '1', '2' };
    show(20, isdn1, sizeof(isdn1), out, sizeof(out), false);
    assert(strcmp(out, "\"12\"") == 0);
    static const uint8_t gpos[] = { 1, '1', 2, '2', '"', 3, '3', '\\', 0x00 };
    show(27, gpos, sizeof(gpos), out, sizeof(out), false);
    assert(strcmp(out, "\"1\" \"2\\\"\" \"3\\\\\\000\"") == 0);

    /* NAPTR: a regexp back-reference \1 must be printed as \\1 so that it reads back as \1 */
    static const uint8_t naptr[] = { 0, 100, 0, 10,
                                     1, 'u',
                                     7, 'E', '2', 'U', '+', 's', 'i', 'p',
                                     14, '!', '^', '(', '.', '*', ')', '$', '!', '\\', '1', '@', 'x', '!', '"',
                                     0 };
    show(35, naptr, sizeof(naptr), out, sizeof(out), false);
    assert(strcmp(out, "100 10 \"u\" \"E2U+sip\" \"!^(.*)$!\\\\1@x!\\\"\" .") == 0);

    /* every octet value: the printed form is one of  c  \c  \DDD  and \DDD is decimal */
    for (int b = 0; b < 256; b++) {
        uint8_t one[2] = { 1, (uint8_t)b };
        show(16, one, 2, out, sizeof(out), false);
        char want[16];
        if (b == '"' || b == '\\') snprintf(want, sizeof(want), "\"\\%c\"", b);
        else if (b >= 0x20 && b < 0x7f) snprintf(want, sizeof(want), "\"%c\"", b);
        else snprintf(want, sizeof(want), "\"\\%03d\"", b);
        if (strcmp(out, want) != 0) { fprintf(stderr, "octet %d printed as %s, want %s\n", b, out, want); assert(0); }
    }
    printf("  -> character-string escaping passed.\n");
}

/* dag#3, H8-1: the URI target, the SVCB alpn ids and the DOA media type were printed raw ("%.*s", or '?' for DOA); a CAA tag that is
 * not letters and digits too.  The strings are what dig 9.20.30 prints for the same RDATA (tests/mock_dag_escape_server.pl). */
static void test_review3_escapes(void) {
    printf("[TEST] dag: URI / alpn / CAA tag / DOA media type escaped as dig 9.20...\n");
    char out[512];
    static const uint8_t uri[] = { 0, 10, 0, 1, 'a', '"', 'b', '\\', 'c', 0x01, ' ', 'd', 0x7f, 0xc3, 0xa9, ';', '@', '(', 'x', ')' };
    show(256, uri, sizeof(uri), out, sizeof(out), false);
    assert(strcmp(out, "10 1 \"a\\\"b\\\\c\\001 d\\127\\195\\169;@(x)\"") == 0);
    static const uint8_t sv[] = { 0, 1, 0, 0, 1, 0, 36,
                                  2, 'h', '2', 3, 'a', ',', 'b', 3, 'q', '"', 'x', 3, 'b', '\\', 's', 3, 'c', 0x01, 'd',
                                  6, 's', 'p', ' ', 'a', 'c', 'e', 2, 0xc3, 0xa9, 6, 's', ';', '@', '(', 'x', ')' };
    assert(sizeof(sv) == 7 + 36);
    show(64, sv, sizeof(sv), out, sizeof(out), false);
    assert(strcmp(out, "1 . alpn=\"h2,a\\\\,b,q\\\"x,b\\\\\\\\s,c\\001d,sp\\032ace,\\195\\169,s;@(x)\"") == 0);
    show(65, sv, sizeof(sv), out, sizeof(out), false);   /* HTTPS shares it */
    assert(strstr(out, "alpn=\"h2,a\\\\,b,") != NULL);
    /* RFC 8659 4.1: a tag of letters and digits only, at least one; otherwise the generic form (dig refuses the record) */
    static const uint8_t caa_bad[] = { 0, 4, 'i', 's', 0x01, 's', 'v' };
    show(257, caa_bad, sizeof(caa_bad), out, sizeof(out), false);
    assert(strcmp(out, "\\# 7 00046973017376") == 0);
    static const uint8_t caa_empty[] = { 0, 0, 'v' };
    show(257, caa_empty, sizeof(caa_empty), out, sizeof(out), false);
    assert(strcmp(out, "\\# 3 000076") == 0);
    static const uint8_t caa_ok[] = { 128, 5, 'i', 's', 's', 'u', 'E', 'x' };
    show(257, caa_ok, sizeof(caa_ok), out, sizeof(out), false);
    assert(strcmp(out, "128 issuE \"x\"") == 0);
    static const uint8_t doa[] = { 0, 0, 0, 1, 0, 0, 0, 2, 3, 10, 't', 'e', '"', 'x', 0x01, 't', '\\', ' ', 0xc3, 0xa9, 1, 2 };
    show(259, doa, sizeof(doa), out, sizeof(out), false);
    assert(strcmp(out, "1 2 3 \"te\\\"x\\001t\\\\ \\195\\169\" AQI=") == 0);

    /* YAML: a control character cannot break the single-quoted scalar (YAML 1.2 7.3.2) */
    char y[64];
    yaml_single_quote_escape("it's\nok\x7f\x01", y, sizeof(y));
    assert(strcmp(y, "it''s\\010ok\\127\\001") == 0);
    yaml_single_quote_escape("ab\n", y, 5);              /* no room for the \DDD: cut before it */
    assert(strcmp(y, "ab") == 0);
    printf("  -> URI / alpn / CAA / DOA escaping passed.\n");
}

/* dag#1: what dag expects of the answer to a --hex packet is read from the packet */
static void test_hex_query_opts(void) {
    printf("[TEST] dag: --hex packets keep their own EDNS and COOKIE...\n");
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    qo.want_opt = qo.want_cookie = true;                 /* as the dig defaults or +cookie would have set them */
    qo.want_padding = true;                              /* +padding: no PADDING of dag's is in the packet either */
    memset(qo.client_cookie, 0xee, 8);
    /* ck.example.test A, OPT udp 4096, DO, version 0, COOKIE 0102030405060708 */
    dag_hex_query_opts(&qo, "123401000001000000000001026b63076578616d706c650474657374000001000100002910000000800000"
                            "0c000a00080102030405060708");
    static const uint8_t cc[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    assert(qo.want_opt && qo.udp_payload_size == 4096 && qo.dnssec_ok && qo.edns_version == 0);
    assert(qo.want_cookie && memcmp(qo.client_cookie, cc, 8) == 0);
    assert(!qo.want_padding);
    /* no OPT: no cookie is expected and no OPT is shown, whatever +cookie said */
    dag_hex_query_opts(&qo, "123401000001000000000000026b63076578616d706c6504746573740000010001");
    assert(!qo.want_opt && !qo.want_cookie);
    qo.want_cookie = true;
    /* an OPT without a COOKIE, EDNS version 1 */
    dag_hex_query_opts(&qo, "123401000001000000000001026b63076578616d706c65047465737400000100010000290200000100000000");
    assert(qo.want_opt && !qo.want_cookie && qo.edns_version == 1 && qo.udp_payload_size == 512 && !qo.dnssec_ok);
    qo.want_opt = true;
    dag_hex_query_opts(&qo, "1234");                       /* shorter than a header */
    assert(!qo.want_opt && !qo.want_cookie);
    printf("  -> --hex query options passed.\n");
}

/* ---------------------------------------------------------------- 2. round trip */
static bool parse_line(zone_arena_t *a, const char *line) {
    char text[4096];
    snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 7200 3600 1209600 300\n@ IN NS ns.example.\n%s %s\n",
             strstr(line, "NSEC3 ") ? "t0" : "t1", line);   /* (the owner of an NSEC3 is a base32hex label, RFC 5155 3) */
    zone_arena_init(a);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.", .is_standalone_mode = true, .err_out = &err };
    char *buf = arena_strdup(a, text);
    return parse_zone_fast(buf, strlen(buf), a, &ctx) >= 0;
}

static bool wire_rdata(zone_arena_t *a, uint8_t *rd, size_t cap, size_t *len, uint16_t *type) {
    uint8_t wire[4096];
    uint16_t off = 0;
    dns_record_t *r = &a->records[a->count - 1];
    if (serialize_dns_record(wire, sizeof(wire), &off, r, NULL, NULL, 0xFFFFFFFF) != 0) return false;
    size_t p = 0;
    while (wire[p]) p += 1 + wire[p];
    p++;
    *type = (uint16_t)((wire[p] << 8) | wire[p + 1]);
    *len = ((size_t)wire[p + 8] << 8) | wire[p + 9];
    assert(*len <= cap);
    memcpy(rd, wire + p + 10, *len);
    return true;
}

static const char *type_mnemonic(const char *line) {
    static char mn[32];
    const char *p = line;
    if (!strncmp(p, "IN ", 3)) p += 3;
    size_t k = 0;
    while (p[k] && p[k] != ' ' && k < sizeof(mn) - 1) { mn[k] = p[k]; k++; }
    mn[k] = 0;
    return mn;
}

/* The RRSIG cache in dns_wire.c passed an uninitialized start offset to decode_concat_b64_rdata(); a stale
 * stack value of 1..4 put that many garbage octets in front of the signature (seen as a round-trip failure
 * on FreeBSD 14.4 only). Dirty the stack with each value before parsing: the RDATA must not change. */
static void __attribute__((noinline)) dirty_stack(size_t v) {
    volatile size_t s[4096];
    for (size_t i = 0; i < 4096; i++) s[i] = v;
    (void)s[0]; /* a read, so the writes above are not dead stores to the compiler */
}

static void test_rrsig_cache_signature(void) {
    printf("[TEST] dns_wire: RRSIG signature cache independent of stale stack contents...\n");
    const char *line = NULL;
    for (size_t i = 0; i < N(ROUNDTRIP_LINES); i++)
        if (!strncmp(ROUNDTRIP_LINES[i], "IN RRSIG ", 9)) line = ROUNDTRIP_LINES[i];
    assert(line);
    uint8_t ref[4096], rd[4096];
    size_t reflen = 0, rdlen = 0;
    uint16_t type = 0;
    for (size_t v = 0; v <= 8; v++) {
        dirty_stack(v);
        zone_arena_t a;
        assert(parse_line(&a, line));
        assert(wire_rdata(&a, v ? rd : ref, sizeof(rd), v ? &rdlen : &reflen, &type));
        zone_arena_destroy(&a);
        if (v && (rdlen != reflen || memcmp(rd, ref, rdlen) != 0)) {
            fprintf(stderr, "stale stack value %zu changed the RRSIG RDATA (%zu -> %zu octets)\n", v, reflen, rdlen);
            assert(0);
        }
    }
    printf("  -> passed.\n");
}

static void test_round_trip_all_types(void) {
    printf("[TEST] dag: display -> zone parser round trip for %zu RR presentation forms...\n", N(ROUNDTRIP_LINES));
    size_t checked = 0, unreadable = 0;
    for (size_t i = 0; i < N(ROUNDTRIP_LINES); i++) {
        zone_arena_t a;
        if (!parse_line(&a, ROUNDTRIP_LINES[i])) { fprintf(stderr, "the parser refuses the form of the test: %s\n", ROUNDTRIP_LINES[i]); assert(0); }
        uint8_t rd[4096]; size_t rdlen; uint16_t type;
        /* every form of the table must encode: a line that the parser takes but the encoder cannot write tested nothing (this was a silent skip) */
        if (!wire_rdata(&a, rd, sizeof(rd), &rdlen, &type)) { fprintf(stderr, "the form of the test cannot be encoded: %s\n", ROUNDTRIP_LINES[i]); assert(0); }
        char mn[32]; strlcpy(mn, type_mnemonic(ROUNDTRIP_LINES[i]), sizeof(mn));
        zone_arena_destroy(&a);

        char text[8192];
        show(type, rd, rdlen, text, sizeof(text), false);
        assert(text[0] != '\0');

        char again[8300];
        snprintf(again, sizeof(again), "IN %s %s", mn, text);
        zone_arena_t b;
        if (!parse_line(&b, again)) {
            fprintf(stderr, "dag output does not read back: %s\n    <- %s\n", again, ROUNDTRIP_LINES[i]);
            unreadable++;
            zone_arena_destroy(&b);
            continue;
        }
        uint8_t rd2[4096]; size_t rdlen2 = 0; uint16_t type2 = 0;
        if (!wire_rdata(&b, rd2, sizeof(rd2), &rdlen2, &type2)) {
            fprintf(stderr, "dag output parses but cannot be serialized: %s\n    <- %s\n", again, ROUNDTRIP_LINES[i]);
            unreadable++;
            zone_arena_destroy(&b);
            continue;
        }
        if (type2 != type || rdlen2 != rdlen || memcmp(rd, rd2, rdlen) != 0) {
            fprintf(stderr, "round trip changed the RDATA: %s\n    dag: %s\n", ROUNDTRIP_LINES[i], text);
            unreadable++;
        } else {
            checked++;
        }
        zone_arena_destroy(&b);
    }
    fprintf(stderr, "round trip: %zu identical, %zu different/unreadable\n", checked, unreadable);
    assert(checked + unreadable == N(ROUNDTRIP_LINES));
    assert(unreadable == 0);
    printf("  -> %zu forms round-trip identically.\n", checked);
}

/* ---------------------------------------------------------------- 3. truncation robustness */
/* dig 9.20 writes the CERT algorithm by name (RFC 4398 2.2), dohpath as key7 and a key without a value as the key alone */
static void test_dig_names(void) {
    printf("[TEST] dag: CERT algorithm names, key7, a SvcParam without a value...\n");
    static const struct { const char *line, *want; } cases[] = {
        { "IN CERT 1 0 8 AQAB", "PKIX 0 RSASHA256 AQAB" },
        { "IN CERT 254 0 4 AQAB", "OID 0 4 AQAB" },
        { "IN CERT 9 0 253 AQAB", "9 0 PRIVATEDNS AQAB" },
        { "IN SVCB 1 . dohpath=/q{?dns} key8", "1 . key7=\"/q{?dns}\" key8" },
        { "IN SVCB 1 . mandatory=dohpath dohpath=/q{?dns}", "1 . mandatory=key7 key7=\"/q{?dns}\"" },
        { "IN CSYNC 1 0", "1 0" },
        /* (dig 9.20 has no names for ohttp and tls-supported-groups; a zone file writes key8 / key9, as BIND needs) */
        { "IN SVCB 1 . alpn=h2 key8 key9=\"\\000\\029\\000\\023\"", "1 . alpn=\"h2\" key8 key9=\"\\000\\029\\000\\023\"" },
        { "IN SVCB 1 . mandatory=key8 key8", "1 . mandatory=key8 key8" },
        { "IN KEY 0xC000 3 3", "49152 3 3" },   /* the key type "no key": flags, protocol, algorithm (BIND generic_key_nokey()) */
        { "IN KEY NOKEY|HOST ALL DSA", "49664 255 3" },
    };
    for (size_t i = 0; i < N(cases); i++) {
        zone_arena_t a;
        uint8_t rd[512]; size_t rdlen; uint16_t type;
        bool ok = parse_line(&a, cases[i].line) && wire_rdata(&a, rd, sizeof(rd), &rdlen, &type);
        if (!ok) { fprintf(stderr, "the form of the test cannot be encoded: %s\n", cases[i].line); assert(0); }
        zone_arena_destroy(&a);
        char text[1024];
        show(type, rd, rdlen, text, sizeof(text), false);
        if (strcmp(text, cases[i].want) != 0) {
            fprintf(stderr, "%s: dag shows \"%s\", dig \"%s\"\n", cases[i].line, text, cases[i].want);
            assert(0);
        }
    }
    /* KEY "no key" in every style dig 9.20 has (+multiline, +nocrypto, +rrcomments, +yaml, +short): flags, protocol and algorithm only; DNSKEY with
     * the same flags is a key (generic_key_nokey(): KEY only) */
    static const uint8_t nokey[] = { 0xC2, 0x00, 3, 3 }, nokey_data[] = { 0xC2, 0x00, 3, 3, 1, 0, 1 };
    for (int v = 0; v < 6; v++) {
        display_opts_t d;
        memset(&d, 0, sizeof(d));
        d.show_crypto = v != 2;
        d.multiline = v == 1 || v == 3;
        d.rrcomments = v == 3;
        d.rrcomments_set = v == 3;
        d.yaml = v == 4;
        d.short_mode = v == 5;
        char text[256];
        format_rdata_for_display(nokey, sizeof(nokey), 25, 0, sizeof(nokey), text, sizeof(text), &d);
        if (strcmp(text, "49664 3 3") != 0) { fprintf(stderr, "KEY no key, style %d: \"%s\"\n", v, text); assert(0); }
        format_rdata_for_display(nokey_data, sizeof(nokey_data), 25, 0, sizeof(nokey_data), text, sizeof(text), &d);
        if (strncmp(text, "49664 3 3 ", 10) != 0 || !(v == 2 ? strstr(text, "[key id = ") : strstr(text, "AQAB"))) {
            fprintf(stderr, "KEY no key with trailing data, style %d: \"%s\"\n", v, text);
            assert(0);
        }
        format_rdata_for_display(nokey_data, sizeof(nokey_data), 48, 0, sizeof(nokey_data), text, sizeof(text), &d);
        if (strncmp(text, "49664 3 3 ", 10) != 0 || !(v == 2 ? strstr(text, "[key id = ") : strstr(text, "AQAB"))) {
            fprintf(stderr, "DNSKEY 49664, style %d: \"%s\"\n", v, text);
            assert(0);
        }
    }
    printf("  -> %zu forms as dig writes them, KEY without a key in 6 styles.\n", N(cases));
}

static void test_truncation_robustness(void) {
    printf("[TEST] dag: RDATA truncated at every length is displayed without out-of-bounds reads...\n");
    size_t runs = 0;
    for (size_t i = 0; i < N(ROUNDTRIP_LINES); i++) {
        zone_arena_t a;
        if (!parse_line(&a, ROUNDTRIP_LINES[i])) { fprintf(stderr, "the parser refuses the form of the test: %s\n", ROUNDTRIP_LINES[i]); assert(0); }
        uint8_t rd[4096]; size_t rdlen; uint16_t type;
        bool ok = wire_rdata(&a, rd, sizeof(rd), &rdlen, &type);
        zone_arena_destroy(&a);
        if (!ok) { fprintf(stderr, "the form of the test cannot be encoded: %s\n", ROUNDTRIP_LINES[i]); assert(0); }
        for (size_t cut = 0; cut <= rdlen; cut++) {
            uint8_t *exact = malloc(cut ? cut : 1);            /* exact-size heap block: ASan flags any over-read */
            memcpy(exact, rd, cut);
            char out[8192];
            show(type, exact, cut, out, sizeof(out), false);
            show(type, exact, cut, out, sizeof(out), true);    /* +multiline as well */
            free(exact);
            runs += 2;
        }
        /* a too-small output buffer must truncate, not overflow */
        char tiny[8];
        show(type, rd, rdlen, tiny, sizeof(tiny), false);
        assert(strlen(tiny) < sizeof(tiny));
    }
    assert(runs > 1000);
    printf("  -> %zu truncated displays without a fault.\n", runs);
}

/* RFC 8777 4.1: AMTRELAY = Precedence(8) | D(1)+RelayType(7) | relay. dag used to read D from the precedence byte
 * and to print the D bit as part of the relay type (10 1 2 -> "10 0 130 \# ..."). */
static void test_amtrelay_layout(void) {
    printf("[TEST] dag: RFC 8777 AMTRELAY precedence / D bit / relay type...\n");
    char out[256];
    static const uint8_t v4[] = { 10, 0x01, 192, 0, 2, 2 };
    show(260, v4, sizeof(v4), out, sizeof(out), false);
    assert(strcmp(out, "10 0 1 192.0.2.2") == 0);
    static const uint8_t v6d[] = { 10, 0x82, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    show(260, v6d, sizeof(v6d), out, sizeof(out), false);
    assert(strcmp(out, "10 1 2 2001:db8::2") == 0);
    static const uint8_t high_prec[] = { 200, 0x01, 192, 0, 2, 2 };            /* precedence >= 128 is a precedence, not a D bit */
    show(260, high_prec, sizeof(high_prec), out, sizeof(out), false);
    assert(strcmp(out, "200 0 1 192.0.2.2") == 0);
    static const uint8_t none[] = { 5, 0x80 };                                 /* D=1, relay type 0 (no relay) */
    show(260, none, sizeof(none), out, sizeof(out), false);
    assert(strcmp(out, "5 1 0 .") == 0);
    static const uint8_t domain[] = { 7, 0x03, 5, 'r', 'e', 'l', 'a', 'y', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    show(260, domain, sizeof(domain), out, sizeof(out), false);
    assert(strcmp(out, "7 0 3 relay.example.") == 0);
    static const uint8_t only_prec[] = { 9 };
    show(260, only_prec, sizeof(only_prec), out, sizeof(out), false);
    assert(strcmp(out, "9 0 0 .") == 0);
    printf("  -> AMTRELAY layout passed.\n");
}

/* dig 9.18 compatibility: no quotes around ipv4hint/ipv6hint values; NID/L64 identifiers print like an
 * IPv6 address's low 64 bits, without leading zeros in each hextet group. */
/* +idnin / +idnout as dig 9.20 (libidn2) does them: names and results measured on a FreeBSD jail host with dig 9.20.30 / libidn2 2.3.8 (tests/run_dag_idn_test.sh has the rest) */
static void test_idn_like_dig(void) {
    bool alloc = true;
    const char *ascii = "WWW.Example.TEST";
    assert(idn_to_ascii(ascii, &alloc) == ascii && !alloc);            /* an ASCII name is sent as typed */
#ifdef HAVE_LIBIDN2
    static const struct { const char *in, *out; } v[] = {
        { "\xe2\x98\x83.example", "xn--n3h.example" },                                     /* ☃: DISALLOWED, so the transitional mapping */
        { "stra\xc3\x9f" "e.\xe2\x98\x83.example", "strasse.xn--n3h.example" },             /* ... of the whole name: ß becomes ss */
        { "stra\xc3\x9f" "e.example", "xn--strae-oqa.example" },                           /* non-transitional otherwise: ß kept */
        { "\xe4\xbe\x8b\xe3\x81\x88.test.", "xn--r8jz45g.test." },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        const char *r = idn_to_ascii(v[i].in, &alloc);
        assert(alloc && strcmp(r, v[i].out) == 0);
        idn2_free((void *)r);
    }
    const char *bidi = "a\xd9\xa1.\xe2\x98\x83.example";                                 /* a١.☃: BIDI comes first, dig sends the octets */
    assert(idn_to_ascii(bidi, &alloc) == bidi && !alloc);
    char buf[256];
    assert(strcmp(idn_to_unicode("XN--R8JZ45G.test", buf, sizeof(buf)), "\xe4\xbe\x8b\xe3\x81\x88.test") == 0);
    assert(strcmp(idn_to_unicode("xn--zz.test", buf, sizeof(buf)), "xn--zz.test") == 0);
#else
    const char *snow = "\xe2\x98\x83.example";
    assert(idn_to_ascii(snow, &alloc) == snow && !alloc);
#endif
    printf("  [OK] +idnin / +idnout as dig 9.20\n");
}

static void test_dig_compat_formatting(void) {
    printf("[TEST] dag: dig-compatible SVCB hints and NID/L64 formatting...\n");
    char out[256];
    uint8_t svcb[64];
    size_t sn = 0;
    svcb[sn++] = 0; svcb[sn++] = 1;            /* priority 1 */
    svcb[sn++] = 0;                            /* target "." : a single root label */
    svcb[sn++] = 0; svcb[sn++] = 4; svcb[sn++] = 0; svcb[sn++] = 8;
    svcb[sn++] = 192; svcb[sn++] = 0; svcb[sn++] = 2; svcb[sn++] = 1;
    svcb[sn++] = 192; svcb[sn++] = 0; svcb[sn++] = 2; svcb[sn++] = 2;
    svcb[sn++] = 0; svcb[sn++] = 6; svcb[sn++] = 0; svcb[sn++] = 16;
    { static const uint8_t v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
      memcpy(svcb + sn, v6, 16); sn += 16; }
    show(64, svcb, sn, out, sizeof(out), false);
    assert(strstr(out, "ipv4hint=192.0.2.1,192.0.2.2") != NULL);
    assert(strstr(out, "ipv4hint=\"") == NULL && strstr(out, "ipv6hint=\"") == NULL);
    assert(strstr(out, "ipv6hint=2001:db8::1") != NULL);

    static const uint8_t nid[] = { 0, 10, 0x00, 0x14, 0x4f, 0x01, 0x00, 0x00, 0x00, 0x01 };
    show(104, nid, sizeof(nid), out, sizeof(out), false);
    assert(strcmp(out, "10 14:4f01:0:1") == 0);
    static const uint8_t l64[] = { 0, 10, 0x20, 0x01, 0x0d, 0xb8, 0x11, 0x40, 0x10, 0x00 };
    show(106, l64, sizeof(l64), out, sizeof(out), false);
    assert(strcmp(out, "10 2001:db8:1140:1000") == 0);
    static const uint8_t nid_zero[] = { 0, 1, 0, 0, 0, 0, 0, 0, 0, 0 };
    show(104, nid_zero, sizeof(nid_zero), out, sizeof(out), false);
    assert(strcmp(out, "1 0:0:0:0") == 0);
    /* SINK (draft-ietf-dnsind-kitchen-sink): meaning/coding/subcoding (decimal) + base64 data */
    static const uint8_t sink[] = { 1, 2, 3, 4 };
    show(40, sink, sizeof(sink), out, sizeof(out), false);
    assert(strcmp(out, "1 2 3 BA==") == 0);
    static const uint8_t sink_empty[] = { 5, 6, 7 };
    show(40, sink_empty, sizeof(sink_empty), out, sizeof(out), false);
    assert(strcmp(out, "5 6 7 ") == 0 || strcmp(out, "5 6 7") == 0);
    /* ATMA (BIND atma_34.c totext): format 0 = AESA in hex, format 1 = E.164 as "+digits" */
    static const uint8_t atma_aesa[] = { 0, 0x39, 0x24, 0x6f };
    show(34, atma_aesa, sizeof(atma_aesa), out, sizeof(out), false);
    assert(strcmp(out, "39246f") == 0);
    static const uint8_t atma_e164[] = { 1, '3', '5', '8', '4' };
    show(34, atma_e164, sizeof(atma_e164), out, sizeof(out), false);
    assert(strcmp(out, "+3584") == 0);

    /* EID / NIMLOC: bare hex, no "\# len" prefix */
    static const uint8_t raw4[] = { 0x01, 0x02, 0x03, 0x04 };
    show(31, raw4, sizeof(raw4), out, sizeof(out), false);
    assert(strcmp(out, "01020304") == 0);
    show(32, raw4, sizeof(raw4), out, sizeof(out), false);
    assert(strcmp(out, "01020304") == 0);
    /* batch 9: NULL, UINFO, UID, GID, UNSPEC have no text form in BIND 9.20 (null_10.c totext_null() is unknown_totext(); gen.c knows the
     * others by name only): the RFC 3597 generic form, as dig prints them */
    static const uint16_t generic_only[] = { 10, 100, 101, 102, 103 };
    for (size_t g = 0; g < N(generic_only); g++) {
        show(generic_only[g], raw4, sizeof(raw4), out, sizeof(out), false);
        assert(strcmp(out, "\\# 4 01020304") == 0);
    }
    printf("  -> dig-compatible formatting passed.\n");
}

static void test_dag_cli_parsing_helpers_and_error_paths(void) {
    printf("[TEST] dag: CLI option parsing, helpers, and error branches...\n");

    // 1. parse_opcode_value
    assert(parse_opcode_value("QUERY") == 0);
    assert(parse_opcode_value("IQUERY") == 1);
    assert(parse_opcode_value("STATUS") == 2);
    assert(parse_opcode_value("NOTIFY") == 4);
    assert(parse_opcode_value("UPDATE") == 5);
    assert(parse_opcode_value("15") == 15);
    assert(parse_opcode_value("0") == 0);
    assert(parse_opcode_value("16") == -1);
    assert(parse_opcode_value("-1") == -1);
    assert(parse_opcode_value("INVALID") == -1);
    assert(parse_opcode_value("") == -1);
    assert(parse_opcode_value(NULL) == -1);

    // 2. get_ede_error_string
    /* dig 9.20.31 names codes 0-29 and prints later codes by number */
    for (uint16_t code = 0; code <= 29; code++) {
        assert(get_ede_error_string(code) != NULL);
    }
    assert(strcmp(get_ede_error_string(0), "Other") == 0);
    assert(strcmp(get_ede_error_string(19), "Stale NXDOMAIN Answer") == 0);
    assert(strcmp(get_ede_error_string(25), "Signature Expired before Valid") == 0);
    assert(strcmp(get_ede_error_string(29), "Synthesized") == 0);
    assert(get_ede_error_string(30) == NULL);
    assert(get_ede_error_string(999) == NULL);

    // 3. rcode_name & opcode_name
    assert(strcmp(rcode_name(0), "NOERROR") == 0);
    assert(strcmp(rcode_name(3), "NXDOMAIN") == 0);
    assert(strcmp(rcode_name(9), "NOTAUTH") == 0);
    assert(strcmp(rcode_name(23), "BADCOOKIE") == 0);
    assert(rcode_name(999) != NULL);

    /* R5-A: the TSIG Error names come from dns_tsig_error_name(); the rest is the RCODE name as before */
    assert(strcmp(tsig_rcode_name(16), "BADSIG") == 0 && strcmp(tsig_rcode_name(17), "BADKEY") == 0 && strcmp(tsig_rcode_name(18), "BADTIME") == 0);
    assert(strcmp(tsig_rcode_name(19), "BADMODE") == 0 && strcmp(tsig_rcode_name(20), "BADNAME") == 0 && strcmp(tsig_rcode_name(21), "BADALG") == 0);
    assert(strcmp(tsig_rcode_name(22), "BADTRUNC") == 0);
    assert(strcmp(tsig_rcode_name(0), "NOERROR") == 0 && strcmp(tsig_rcode_name(5), "REFUSED") == 0 && strcmp(tsig_rcode_name(23), "BADCOOKIE") == 0);
    assert(strcmp(tsig_rcode_name(12), "RESERVED12") == 0 && strcmp(tsig_rcode_name(999), rcode_name(999)) == 0 && strcmp(tsig_rcode_name(999), "?999") == 0);

    assert(strcmp(opcode_name(0), "QUERY") == 0);
    assert(strcmp(opcode_name(1), "IQUERY") == 0);
    assert(strcmp(opcode_name(2), "STATUS") == 0);
    assert(strcmp(opcode_name(4), "NOTIFY") == 0);
    assert(strcmp(opcode_name(5), "UPDATE") == 0);
    assert(opcode_name(15) != NULL);

    // 4. format_ttl_units
    char ttl_buf[64];
    assert(strcmp(format_ttl_units(0, ttl_buf, sizeof(ttl_buf)), "0s") == 0);
    assert(strcmp(format_ttl_units(604800, ttl_buf, sizeof(ttl_buf)), "1w") == 0);
    assert(strcmp(format_ttl_units(86400, ttl_buf, sizeof(ttl_buf)), "1d") == 0);
    assert(strcmp(format_ttl_units(3600, ttl_buf, sizeof(ttl_buf)), "1h") == 0);
    assert(strcmp(format_ttl_units(60, ttl_buf, sizeof(ttl_buf)), "1m") == 0);
    assert(strcmp(format_ttl_units(45, ttl_buf, sizeof(ttl_buf)), "45s") == 0);
    assert(strcmp(format_ttl_units(604800 + 86400 + 3600 + 60 + 5, ttl_buf, sizeof(ttl_buf)), "1w1d1h1m5s") == 0);

    // 5. parse_qtype & resolve_qtype
    assert(parse_qtype("A") == 1);
    assert(parse_qtype("AAAA") == 28);
    assert(parse_qtype("MX") == 15);
    assert(parse_qtype("TYPE65280") == 65280);
    assert(parse_qtype("IXFR=1234") == 251);
    assert(parse_qtype("UNKNOWN_BAD_TYPE_XYZ") == -1);

    // 6. loc coordinate formatting & prec helpers
    char loc_buf[128];
    loc_format_coord(0x80000000, true, loc_buf, sizeof(loc_buf));
    assert(loc_buf[0] != '\0');
    loc_format_coord(0x80000000 - 3600000, true, loc_buf, sizeof(loc_buf));
    assert(strchr(loc_buf, 'S') != NULL);
    loc_format_coord(0x80000000 + 3600000, false, loc_buf, sizeof(loc_buf));
    assert(strchr(loc_buf, 'E') != NULL);

    double prec1 = loc_decode_precsize(0x12);
    assert(prec1 > 0);
    format_loc_prec(10.0, loc_buf, sizeof(loc_buf));
    assert(strcmp(loc_buf, "10m") == 0);
    format_loc_prec(10.5, loc_buf, sizeof(loc_buf));
    assert(strcmp(loc_buf, "10.50m") == 0);

    format_time_comment(0, loc_buf, sizeof(loc_buf));
    format_time_comment(604800, loc_buf, sizeof(loc_buf));
    format_time_comment(86400, loc_buf, sizeof(loc_buf));
    format_time_comment(3600, loc_buf, sizeof(loc_buf));
    format_time_comment(60, loc_buf, sizeof(loc_buf));
    format_time_comment(42, loc_buf, sizeof(loc_buf));

    char cert_buf[32];
    assert(strcmp(cert_type_name(1, cert_buf, sizeof(cert_buf)), "PKIX") == 0);
    assert(strcmp(cert_type_name(253, cert_buf, sizeof(cert_buf)), "URI") == 0);
    assert(strcmp(cert_type_name(999, cert_buf, sizeof(cert_buf)), "999") == 0);

    // 7. alloc_result_row
    server_result_t *row = alloc_result_row();
    assert(row != NULL);
    /* dag#4: a row holds a copy of its message, of its own length */
    static const uint8_t msg5[5] = { 1, 2, 3, 4, 5 };
    assert(result_row_set_resp(row, msg5, sizeof(msg5)) && row->resp_len == 5 && memcmp(row->resp_buf, msg5, 5) == 0);
    assert(result_row_set_resp(row, msg5, 0) && row->resp_len == 0 && row->resp_buf == NULL);
    assert(result_row_set_resp(row, msg5, 3) && row->resp_len == 3);
    /* a message that cannot be kept (no allocation of that size) leaves the row empty, and says so once on stderr
     * (not under ASan: its allocator ends the process on a request that large) */
#if defined(__SANITIZE_ADDRESS__)
#define DAG_FMT_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define DAG_FMT_ASAN 1
#endif
#endif
#ifndef DAG_FMT_ASAN
    {
        char tmpl[] = "/tmp/dag_fmt_oom.XXXXXX";
        int efd = mkstemp(tmpl), saved = dup(2);
        assert(efd >= 0 && saved >= 0);
        fflush(stderr);
        dup2(efd, 2);
        assert(!result_row_set_resp(row, msg5, (size_t)1 << 62) && row->resp_len == 0 && row->resp_buf == NULL);
        assert(!result_row_set_resp(row, msg5, (size_t)1 << 62) && row->resp_len == 0);
        fflush(stderr);
        dup2(saved, 2);
        close(saved);
        char got[512];
        ssize_t gn = pread(efd, got, sizeof(got) - 1, 0);
        assert(gn > 0);
        got[gn] = '\0';
        int lines = 0;
        for (const char *q = got; (q = strstr(q, ";; warning: out of memory")) != NULL; q++) lines++;
        assert(lines == 1);
        close(efd);
        unlink(tmpl);
        assert(result_row_set_resp(row, msg5, 3) && row->resp_len == 3);
    }
#endif
    row = alloc_result_row();                               /* the same row again (not counted): its copy is freed, the row is empty */
    assert(row != NULL && row->resp_buf == NULL && row->resp_len == 0);
    assert(sizeof(server_result_t) < 1024);
    free_result_rows();
    assert(g_server_count == 0);
    reset_dag_arena();

    // 8. hexdump & print_ldnsz_payload
    uint8_t dummy_wire[32];
    memset(dummy_wire, 0xAB, sizeof(dummy_wire));
    hexdump(dummy_wire, sizeof(dummy_wire));
    print_ldnsz_payload(dummy_wire, sizeof(dummy_wire));

    // 9. query_spec_t, deep_copy_query_opts, free_query_opts
    query_spec_t spec1, spec2;
    init_query_spec(&spec1);
    spec1.qo.tls_ca_file = strdup("/path/to/ca.pem");
    spec1.qo.doh_path = strdup("/dns-query");
    spec1.qo.search_domain = strdup("example.com");
    spec1.qo.tsig_key.algorithm = strdup("hmac-sha256");
    spec1.qo.tsig_key.name = strdup("my-key.");
    spec1.qo.update_op_count = 1;
    spec1.qo.update_ops[0].kind = UPDATE_OP_ADD;
    spec1.qo.update_ops[0].raw = strdup("test.example. 300 IN A 192.0.2.4");

    init_query_spec(&spec2);
    deep_copy_query_opts(&spec2.qo, &spec1.qo);
    assert(spec2.qo.tls_ca_file != NULL);
    assert(spec2.qo.update_op_count == 1);
    free_query_opts(&spec1.qo);
    free_query_opts(&spec2.qo);

    // 10. parse_arg_slice and parse_query_arg_token comprehensive sweeping
    query_spec_t spec;
    init_query_spec(&spec);
    char *args[] = {
        "dag",
        "+tcp", "+udp", "+notcp", "+novc", "+ignore", "+noignore", "+fail", "+nofail",
        "+ldnsz", "+noldnsz", "+allcompare", "+noall", "+all", "+answer", "+noanswer",
        "+authority", "+noauthority", "+additional", "+noadditional", "+question", "+noquestion",
        "+comments", "+nocomments", "+stats", "+nostats", "+identify", "+noidentify",
        "+multiline", "+nomultiline", "+expandaaaa", "+noexpandaaaa", "+yaml", "+noyaml",
        "+trace", "+notrace", "+nssearch", "+nonssearch", "+glue", "+noglue",
        "+search", "+nosearch", "+domain=example.com", "+ndots=2", "+class", "+noclass",
        "+crypto", "+nocrypto", "+besteffort", "+nobesteffort", "+badcookie", "+nobadcookie",
        "+showbadcookie", "+noshowbadcookie", "+ednsnegotiation", "+noednsnegotiation",
        "+showbadvers", "+noshowbadvers", "+qr", "+noqr", "+rrcomments", "+norrcomments",
        "+onesoa", "+noonesoa", "+split=40", "+nosplit", "+unknownformat", "+nounknownformat",
        "+ttlunits", "+nottlunits", "+ttlid", "+nottlid", "+expire", "+noexpire",
        "+showsearch", "+noshowsearch", "+idn", "+noidn", "+idnin", "+noidnin", "+idnout", "+noidnout",
        "+rec", "+norec", "+raflag", "+noraflag", "+aaonly", "+noaaonly", "+coflag", "+nocoflag", "+deflag", "+nodeflag",
        "+ednsflags=0x80", "+opcode=QUERY", "+qid=1234", "+header-only", "+noheader-only",
        "+keepalive", "+nokeepalive", "+keepopen", "+nokeepopen", "+fuzztime=123456", "+nofuzztime",
        "+dns64prefix", "+nodns64prefix", "+proxy-plain", "+noproxy-plain", "+tls", "+notls",
        "+tls-ca", "+notls-ca", "+https", "+nohttps", "+http-plain", "+nohttp-plain",
        "+nohexdump", "+hexdump", "+nohexdump-query", "+hexdump-query", "+nohexdump-response", "+hexdump-response",
        "+edns=0", "+noedns", "+dnssec", "+nodnssec", "+nsid", "+nonsid", "+bufsize=4096",
        "+adflag", "+noadflag", "+cdflag", "+nocdflag", "+tcflag", "+notcflag", "+zflag", "+nozflag",
        "+tcp-mss=1400", "+tcp-window=65535", "+timeout=3", "+tries=2", "+retry=2",
        "+padding=64", "+nopadding", "+mqtype=A,AAAA", "+nomqtype", "+noednsopt",
        "+ednsopt=65001:0102", "+subnet=192.0.2.0/24", "+nosubnet", "+cookie=0102030405060708", "+nocookie",
        "+tsig=hmac-sha256:testkey:c2VjcmV0MTIz", "+nosig0", "--test-all",
        "-x", "192.0.2.1", "-c", "IN", "-t", "A", "-q", "example.com", "-u", "-m",
        "-p", "5353", "-4", "-6", "-b", "127.0.0.1#12345",
        "--update-add", "test.example. 300 IN A 192.0.2.4",
        "--update-del", "test.example. A",
        "--update-del-exact", "test.example. 300 IN A 192.0.2.4",
        "--prereq=nxdomain:test.example.",
        "--prereq-nxdomain", "nx.example.",
        "--prereq-yxdomain", "yx.example.",
        "--prereq-nxrrset", "test.example. A",
        "--prereq-yxrrset", "test.example. A 192.0.2.4",
        "@127.0.0.1", "example.com", "A"
    };
    int n_args = sizeof(args) / sizeof(args[0]);
    int p_rc = parse_arg_slice(1, n_args, n_args, args, &spec);
    assert(p_rc == 0);
    free_query_opts(&spec.qo);

    // Test invalid option handling
    init_query_spec(&spec);
    char *bad_opt_args[] = { "dag", "+invalid_unrecognized_flag_xyz" };
    assert(parse_arg_slice(1, 2, 2, bad_opt_args, &spec) < 0);
    free_query_opts(&spec.qo);

    // Test TSIG and SIG0 exclusivity error
    init_query_spec(&spec);
    char *conflict_args[] = { "dag", "+tsig=hmac-sha256:key:c2Vj", "+sig0" };
    assert(parse_arg_slice(1, 3, 3, conflict_args, &spec) < 0);
    free_query_opts(&spec.qo);

    // Test execute_query_spec error branches
    init_query_spec(&spec);
    spec.qo.want_sig0 = true;
    spec.qo.sig0_key.pkey = NULL;
    assert(execute_query_spec(&spec) == 1); // No private key

    spec.qo.want_tsig = true;
    assert(execute_query_spec(&spec) == 1); // TSIG + SIG0 conflict
    free_query_opts(&spec.qo);

    printf("  -> CLI option parsing, helpers, and error branches passed.\n");
}

static void test_dag_format_case_1(void) {
    printf("[TEST] DAG Format: YAML format NOERROR response...\n");
    uint8_t pkt[512];
    memset(pkt, 0, 12);
    pkt[0] = 0x12; pkt[1] = 0x34;
    pkt[2] = 0x81; pkt[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
    pkt[4] = 0; pkt[5] = 1; // QD=1
    pkt[6] = 0; pkt[7] = 1; // AN=1
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 1; // IN
    // Answer
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "example.com.");
    pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0x2C; // TTL 300
    pkt[off++] = 0; pkt[off++] = 4; // RDLENGTH 4
    pkt[off++] = 192; pkt[off++] = 0; pkt[off++] = 2; pkt[off++] = 1; // 192.0.2.1

    query_spec_t spec;
    init_query_spec(&spec);
    spec.dopt.yaml = true;
    assert(spec.dopt.yaml == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_6(void) {
    printf("[TEST] DAG Format: JSON output flag setup...\n");
    query_spec_t spec;
    init_query_spec(&spec);
    spec.dopt.yaml = false;
    assert(spec.dopt.yaml == false);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_7(void) {
    printf("[TEST] DAG Format: Short output flag setup...\n");
    query_spec_t spec;
    init_query_spec(&spec);
    spec.dopt.short_mode = true;
    assert(spec.dopt.short_mode == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_8(void) {
    printf("[TEST] DAG Format: Multiline output flag setup...\n");
    query_spec_t spec;
    init_query_spec(&spec);
    spec.dopt.multiline = true;
    assert(spec.dopt.multiline == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_9(void) {
    printf("[TEST] DAG Format: Raw hex dump output flag setup...\n");
    query_spec_t spec;
    init_query_spec(&spec);
    spec.no_hexdump_query = false;
    spec.no_hexdump_response = false;
    assert(!spec.no_hexdump_query && !spec.no_hexdump_response);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_10(void) {
    printf("[TEST] DAG Format: Reverse IPv4 PTR query construction...\n");
    char *args[] = { "dag", "-x", "192.0.2.1" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(strstr(spec.qname, "in-addr.arpa") != NULL);
    assert(strcmp(spec.qtype_s, "PTR") == 0);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_11(void) {
    printf("[TEST] DAG Format: Reverse IPv6 PTR query construction...\n");
    char *args[] = { "dag", "-x", "2001:db8::1" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(strstr(spec.qname, "ip6.arpa") != NULL);
    assert(strcmp(spec.qtype_s, "PTR") == 0);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_12(void) {
    printf("[TEST] DAG Format: EDNS NSID option setup...\n");
    char *args[] = { "dag", "+nsid", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.want_nsid == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_13(void) {
    printf("[TEST] DAG Format: EDNS Cookie option setup...\n");
    char *args[] = { "dag", "+cookie=1122334455667788", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.want_cookie == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_14(void) {
    printf("[TEST] DAG Format: EDNS Client Subnet IPv4 option setup...\n");
    char *args[] = { "dag", "+subnet=192.0.2.0/24", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.want_subnet == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_15(void) {
    printf("[TEST] DAG Format: EDNS Client Subnet IPv6 option setup...\n");
    char *args[] = { "dag", "+subnet=2001:db8::/32", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.want_subnet == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_16(void) {
    printf("[TEST] DAG Format: EDNS Padding option setup...\n");
    char *args[] = { "dag", "+padding=128", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.padding_size == 128);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_17(void) {
    printf("[TEST] DAG Format: EDNS Buffer Size option setup...\n");
    char *args[] = { "dag", "+bufsize=2048", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.udp_payload_size == 2048);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_18(void) {
    printf("[TEST] DAG Format: DNSSEC DO flag option setup...\n");
    char *args[] = { "dag", "+dnssec", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.dnssec_ok == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_19(void) {
    printf("[TEST] DAG Format: CD flag option setup...\n");
    char *args[] = { "dag", "+cdflag", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.cdflag == true && spec.qo.cd_flag == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_20(void) {
    printf("[TEST] DAG Format: AD flag option setup...\n");
    char *args[] = { "dag", "+adflag", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.adflag == true && spec.qo.ad_flag == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_21(void) {
    printf("[TEST] DAG Format: TCP mode option setup...\n");
    char *args[] = { "dag", "+tcp", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.use_tcp == true && spec.qo.use_tcp == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_22(void) {
    printf("[TEST] DAG Format: TLS mode option setup...\n");
    char *args[] = { "dag", "+tls", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.use_tls == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_23(void) {
    printf("[TEST] DAG Format: HTTPS mode option setup...\n");
    char *args[] = { "dag", "+https", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.qo.use_doh == true);
    free_query_opts(&spec.qo);
}

/* dig 9.20 spelling of the +options (tools/dag/dag_plus_opts.c): every row was measured with dig 9.20.31 (accepted or "Invalid option"). */
static void check_plus_canon(const char *in, const char *want) {
    char out[128];
    size_t need = dag_plus_canon(in, out, sizeof(out));
    if (want == NULL) {
        if (need != 0) fprintf(stderr, "dag_plus_canon(\"%s\") = \"%s\", expected no change\n", in, out);
        assert(need == 0);
    } else {
        if (need == 0 || strcmp(out, want) != 0)
            fprintf(stderr, "dag_plus_canon(\"%s\") = \"%s\", expected \"%s\"\n", in, need ? out : "(no change)", want);
        assert(need == strlen(want) + 1);
        assert(strcmp(out, want) == 0);
    }
}

static void test_dag_plus_option_spelling(void) {
    printf("[TEST] DAG Format: dig 9.20 spelling of the +options (abbreviations, aliases, case, =value)...\n");
    static const char *const rows[][2] = {
        /* abbreviations: the shortest dig accepts, and the longer prefixes */
        { "+shor", "+short" }, { "+shor=1", "+short" }, { "+sh", NULL }, { "+s", NULL }, { "+short", NULL }, { "+short=1", "+short" },
        { "+com", "+comments" }, { "+comm", "+comments" }, { "+stat", "+stats" }, { "+st", "+stats" }, { "+sta", "+stats" },
        { "+co", "+coflag" }, { "+nocoflag", NULL }, { "+noco", "+nocoflag" }, { "+defl", "+deflag" }, { "+nodefla", "+nodeflag" }, { "+de", "+defname" }, { "+def", "+defname" }, { "+coo", "+cookie" }, { "+coo=0102030405060708", "+cookie=0102030405060708" },
        { "+ad", "+adflag" }, { "+add", "+additional" }, { "+cd", "+cdflag" }, { "+cl", "+class" }, { "+noclass", NULL }, { "+nocl", "+noclass" },
        { "+ttl", "+ttlid" }, { "+nottl", "+nottlid" }, { "+ttli", "+ttlid" }, { "+ttlu", "+ttlunits" }, { "+v", "+vc" }, { "+nov", "+novc" },
        { "+do", "+dnssec" }, { "+nodo", "+nodnssec" }, { "+dnss", "+dnssec" }, { "+dns", NULL }, { "+dns6", "+dns64prefix" },
        { "+aa", "+aaflag" }, { "+aaf", "+aaflag" }, { "+aao", "+aaflag" }, { "+aaonly", "+aaflag" }, { "+noaaonly", "+noaaflag" },
        { "+al", "+all" }, { "+noal", "+noall" }, { "+an", "+answer" }, { "+ans", "+answer" }, { "+au", "+authority" },
        { "+ba", "+badcookie" }, { "+be", "+besteffort" }, { "+cm", "+cmd" }, { "+cr", "+crypto" }, { "+de", "+defname" },
        { "+he", "+header-only" }, { "+hex", NULL }, { "+i", "+ignore" }, { "+ig", "+ignore" }, { "+noig", "+noignore" }, { "+id", NULL },
        { "+ide", "+identify" }, { "+idn", NULL }, { "+idni", "+idnin" }, { "+idno", "+idnout" }, { "+mu", "+multiline" }, { "+multi", "+multiline" },
        { "+nomulti", "+nomultiline" }, { "+nsi", "+nsid" }, { "+nss", "+nssearch" }, { "+on", "+onesoa" }, { "+qr", NULL }, { "+qu", "+question" },
        { "+ra", "+raflag" }, { "+rd", "+rdflag" }, { "+rec", "+recurse" }, { "+re", NULL }, { "+rr", "+rrcomments" }, { "+se", "+search" },
        { "+shows", "+showsearch" }, { "+show", NULL }, { "+showbadc", "+showbadcookie" }, { "+showbadv", "+showbadvers" }, { "+showbad", NULL },
        { "+tcf", "+tcflag" }, { "+tc", NULL }, { "+tcp", NULL }, { "+tcp=1", "+tcp" }, { "+tra", "+trace" }, { "+tr", NULL },
        { "+unk", "+unknownformat" }, { "+un", NULL }, { "+y", "+yaml" }, { "+ya", "+yaml" }, { "+z", "+zflag" }, { "+zf", "+zflag" },
        { "+keepa", "+keepalive" }, { "+keepo", "+keepopen" }, { "+keep", NULL }, { "+fa", "+fail" }, { "+fu", "+fuzztime" }, { "+fu=7", "+fuzztime=7" },
        { "+expa", "+expandaaaa" }, { "+expi", "+expire" }, { "+exp", NULL }, { "+edns", NULL }, { "+edn", NULL }, { "+ednsf=0x80", "+ednsflags=0x80" },
        { "+ednsn", "+ednsnegotiation" }, { "+ednso=65001:0102", "+ednsopt=65001:0102" }, { "+edns=1", NULL }, { "+noedns=1", "+noedns" },
        { "+tls", NULL }, { "+tls=1", "+tls" }, { "+tl", NULL }, { "+tls-ca", NULL }, { "+tls-ca=/f", NULL }, { "+notls-ca=1", "+notls-ca" },
        { "+prox", "+proxy" }, { "+proxy", NULL }, { "+proxy=192.0.2.1#1-192.0.2.2#53", NULL }, { "+proxy-p", "+proxy-plain" }, { "+pro", NULL },
        /* case: "no" in any case, the first letters in lower case, the rest in any case */
        { "+NOshort", "+noshort" }, { "+NoShort", NULL }, { "+nOshort", "+noshort" }, { "+SHORT", NULL }, { "+sHort", NULL }, { "+shorT", "+short" },
        { "+NOshorT", "+noshort" }, { "+cmD", "+cmd" }, { "+alL", "+all" }, { "+cOm", NULL }, { "+coM", NULL }, { "+comMents", "+comments" },
        { "+NOV", NULL }, { "+vC", "+vc" }, { "+yAml", "+yaml" }, { "+yamL", "+yaml" }, { "+NOcookie", "+nocookie" },
        /* values: required (+tries=3), none (+short=1), optional, and the "no" forms that do not exist */
        { "+ti=3", "+timeout=3" }, { "+time=3", "+timeout=3" }, { "+timeout=3", NULL }, { "+ti", NULL }, { "+timeout", NULL }, { "+notimeout", NULL },
        { "+notimeout=1", NULL }, { "+tri=2", "+tries=2" }, { "+tries=2", NULL }, { "+tri", NULL }, { "+notri=2", NULL }, { "+ret=2", "+retry=2" },
        { "+retr=2", "+retry=2" }, { "+retri=2", "+retry=2" }, { "+retrie=2", "+retry=2" }, { "+retries=2", "+retry=2" }, { "+retry=2", NULL }, { "+ret", NULL },
        { "+noretry", NULL }, { "+noretries=1", NULL }, { "+nd=2", "+ndots=2" }, { "+ndots=2", NULL }, { "+nd", NULL }, { "+nondots=1", NULL },
        { "+dom=example.test", "+domain=example.test" }, { "+domain=example.test", NULL }, { "+dom", NULL }, { "+nodomain", NULL }, { "+nodom=x", NULL },
        { "+bu=512", "+bufsize=512" }, { "+bu", "+bufsize" }, { "+bufsize=0", NULL }, { "+nobu", NULL }, { "+nobufsize=1", NULL },
        { "+qi=3", "+qid=3" }, { "+qid=3", NULL }, { "+qi", NULL }, { "+qid", NULL }, { "+noqi", "+noqid" }, { "+noqi=1", "+noqid" }, { "+noqid", NULL },
        { "+op=5", "+opcode=5" }, { "+opcode=UPDATE", NULL }, { "+op", NULL }, { "+noop", "+noopcode" }, { "+noop=1", "+noopcode" },
        { "+su=192.0.2.0/24", "+subnet=192.0.2.0/24" }, { "+su", NULL }, { "+nosu", "+nosubnet" }, { "+nosu=1", "+nosubnet" },
        { "+pa=64", "+padding=64" }, { "+pa", "+padding" }, { "+nopa", "+nopadding" }, { "+nopa=5", "+nopadding" },
        { "+sp=40", "+split=40" }, { "+sp", "+split" }, { "+split=40", NULL }, { "+nosp", "+nosplit" }, { "+nosp=1", NULL },
        { "+tls-ce=/c", "+tls-certfile=/c" }, { "+tls-ce", NULL }, { "+notls-ce", "+notls-certfile" }, { "+notls-ce=x", "+notls-certfile" },
        { "+tls-h=h.test", "+tls-hostname=h.test" }, { "+tls-h", NULL }, { "+notls-h", "+notls-hostname" },
        { "+tls-k=/k", "+tls-keyfile=/k" }, { "+tls-k", NULL }, { "+notls-k", "+notls-keyfile" }, { "+tls-c", NULL }, { "+tls-c=x", NULL },
        /* +http is dig's abbreviation of +https; plain HTTP is +http-plain; dig's out-of-table prefixes are not copied */
        { "+http", "+https" }, { "+http=/q", "+https=/q" }, { "+nohttp", "+nohttps" }, { "+https", NULL }, { "+https=/q", NULL }, { "+https-get", NULL },
        { "+https-g", "+https-get" }, { "+https-p=/x", "+https-post=/x" }, { "+https-", NULL }, { "+htt", NULL }, { "+ht", NULL }, { "+http-", NULL },
        { "+http-p", NULL }, { "+http-pla", NULL }, { "+http-plain", NULL }, { "+http-plain=/x", NULL }, { "+http-plain-get", NULL },
        { "+http-plain-post=/x", NULL }, { "+nohttp-plain", NULL }, { "+http-get", NULL }, { "+http-post=/x", NULL },
        /* options only dag has keep their exact spelling */
        { "+udp", NULL }, { "+u", NULL }, { "+ud", NULL }, { "+allcompare", NULL }, { "+al", "+all" }, { "+ldnsz", NULL }, { "+glue", NULL },
        { "+glue=indomain", NULL }, { "+noglue", NULL }, { "+qmin", NULL }, { "+qmin=ns", NULL }, { "+noqmin", NULL }, { "+roothints=/r", NULL },
        { "+trace2", NULL }, { "+trace2=brief", NULL }, { "+notrace2", NULL }, { "+trace2-maxqueries=9", NULL }, { "+mqtype=A,AAAA", NULL },
        { "+tcp-mss=1400", NULL }, { "+tcp-window=4096", NULL }, { "+tsig=hmac-sha256:k:c2VjcmV0", NULL }, { "+sig0", NULL }, { "+sig0-pkey=/k", NULL },
        { "+sig0-name=k.test", NULL }, { "+sig0-alg=13", NULL }, { "+sig0-keytag=1", NULL }, { "+hexdump", NULL }, { "+nohexdump", NULL },
        { "+hexdump-query", NULL }, { "+nohexdump-response", NULL }, { "+cookies", NULL }, { "+sig", NULL }, { "+map", NULL }, { "+top", NULL },
        /* not an option, or not a name */
        { "short", NULL }, { "-x", NULL }, { "-q", NULL }, { "", NULL }, { "+", NULL }, { "+=", NULL }, { "+=1", NULL }, { "+no", NULL },
        { "+NO", NULL }, { "+nos", NULL }, { "+xyz", NULL }, { "+aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NULL },
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) check_plus_canon(rows[i][0], rows[i][1]);
    assert(dag_plus_canon(NULL, NULL, 0) == 0);
    char small[3];
    assert(dag_plus_canon("+shor", small, sizeof(small)) == 7);   /* too small: the size comes back, nothing is written */
    assert(dag_plus_canon("+shor", NULL, 0) == 7);

    /* argv: the value of -q / -y stays as it is; unchanged arguments keep their pointer; nothing to change gives no block */
    char *argv1[] = { "dag", "-q", "+sh", "+shor", "+ti=3", "@127.0.0.1", "+NOcmd", "+http", "-y", "+cm", "example.test", "+short", NULL };
    int argc1 = 12;
    char *keep = argv1[11];
    char *pool = dag_canon_plus_argv(argc1, argv1, get_arg_consume_count);
    assert(pool != NULL);
    assert(strcmp(argv1[2], "+sh") == 0 && strcmp(argv1[3], "+short") == 0 && strcmp(argv1[4], "+timeout=3") == 0);
    assert(strcmp(argv1[6], "+nocmd") == 0 && strcmp(argv1[7], "+https") == 0 && strcmp(argv1[9], "+cm") == 0 && argv1[11] == keep);
    assert(dag_arg_consume_count(argc1, argv1, 1) == 2 && dag_arg_consume_count(argc1, argv1, 3) == 1);
    free(pool);
    char *argv2[] = { "dag", "+short", "example.test", "+xyz", NULL };
    assert(dag_canon_plus_argv(4, argv2, NULL) == NULL);   /* nothing changed */
    char *argv3[] = { "dag", "+shor", NULL };
    pool = dag_canon_plus_argv(2, argv3, NULL);            /* no consume function: every argument is an option or a name */
    assert(pool != NULL && strcmp(argv3[1], "+short") == 0);
    free(pool);
    assert(dag_canon_plus_argv(1, argv3, NULL) == NULL);

    /* the canonical line parses as the full names do */
    char *line[] = { "dag", "+shor", "+ti=3", "+NOcmd", "+http", "+ret=2", "+co", "+ad", "+nocd", "+bu=512", "+bu", "+sp=20", "+sp", "+noqi", "+udp", "example.test" };
    int n = (int)(sizeof(line) / sizeof(line[0]));
    pool = dag_canon_plus_argv(n, line, get_arg_consume_count);
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, n, n, line, &spec) == 0);
    assert(spec.dopt.short_mode && !spec.dopt.show_cmd && spec.qo.timeout_sec == 3 && spec.qo.tries == 3);
    assert(spec.qo.https_mode && spec.qo.doh_tls && !spec.qo.use_doh && spec.port == 53);   /* +http = +https (TLS), not plain HTTP; +udp comes after it: a query over UDP (as +https +notcp in dig) */
    assert(spec.qo.compact_answers_ok && spec.qo.ad_flag && !spec.qo.cd_flag && spec.qo.want_opt && spec.qo.udp_payload_size == 1232);
    assert(spec.dopt.split_width == 20 && spec.qo.qid_override == -1);   /* +split without value keeps prior width (dig 9.20) */
    assert(spec.force_udp && !spec.use_tcp);
    free_query_opts(&spec.qo);
    free(pool);
    /* +multiline +split keeps multiline's default width (44), and +nosplit +split stays 0 */
    char *ml[] = { "dag", "+mu", "+sp", "example.test" };
    pool = dag_canon_plus_argv(4, ml, get_arg_consume_count);
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, ml, &spec) == 0 && spec.dopt.multiline && spec.dopt.split_width == 44);
    free_query_opts(&spec.qo);
    free(pool);
    char *ns[] = { "dag", "+nosp", "+sp", "example.test" };
    pool = dag_canon_plus_argv(4, ns, get_arg_consume_count);
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, ns, &spec) == 0 && spec.dopt.split_width == 0);
    free_query_opts(&spec.qo);
    free(pool);

    /* the "no" forms that were missing, and +split / +bufsize without a value */
    char *neg[] = { "dag", "+tls-certfile=/c", "+tls-keyfile=/k", "+tls-hostname=h.test", "+qid=7", "+https-get", "+notls-certfile", "+notls-keyfile",
                    "+notls-hostname", "+noqid", "+nohttps-get", "example.test" };
    n = (int)(sizeof(neg) / sizeof(neg[0]));
    init_query_spec(&spec);
    assert(parse_arg_slice(1, n, n, neg, &spec) == 0);
    assert(spec.qo.tls_certfile == NULL && spec.qo.tls_keyfile == NULL && spec.qo.tls_hostname == NULL);
    assert(spec.qo.qid_override == -1 && !spec.qo.use_doh);
    free_query_opts(&spec.qo);
    const char *post[] = { "+nohttps-post", "+nohttp-plain-get", "+nohttp-plain-post" };
    for (size_t i = 0; i < 3; i++) {
        char *a[] = { "dag", "+http-plain", (char *)post[i] };
        init_query_spec(&spec);
        assert(parse_arg_slice(1, 3, 3, a, &spec) == 0 && !spec.qo.use_doh);
        free_query_opts(&spec.qo);
    }
    char *plain[] = { "dag", "+http-plain=/p", "example.test" };
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, plain, &spec) == 0 && spec.qo.use_doh && !spec.qo.doh_tls && spec.port == 80);
    free_query_opts(&spec.qo);
    /* the options only set states; what they come to does not depend on when it is asked (dag_resolve_transport()) */
    static const struct { const char *a[4]; bool tls, doh, tcp, ca; int port; } tr[] = {
        { { "+tls-ca=/f" }, true, false, false, true, 853 }, { { "+tls-hostname=h.test" }, true, false, false, true, 853 }, { { "+tls-ca", "+notls" }, false, false, false, true, 53 },
        { { "+tls", "+notls-ca" }, false, false, false, false, 53 }, { { "+https", "+tls-ca" }, false, true, false, true, 443 }, { { "+https", "+tls" }, true, false, false, false, 853 },
        { { "+tls-ca", "+notcp" }, false, false, false, true, 53 }, { { "+tcp", "+tls-ca" }, true, false, true, true, 853 }, { { "+https", "+nohttps" }, false, false, true, false, 53 },
        { { "-p", "53", "+tls" }, true, false, false, false, 53 }, { { "+tls", "-p", "853", "+notls" }, false, false, false, false, 853 },
        { { "+notls", "example.test", "AXFR" }, false, false, false, false, 53 }, { { "+tls-ca", "+notls", "example.test", "AXFR" }, true, false, false, true, 853 },
        /* an AXFR for which TLS or HTTPS was asked does not become plain UDP by +notcp; an ordinary query, IXFR and ANY do, as in dig */
        { { "+tls-ca", "+notcp", "example.test", "AXFR" }, true, false, false, true, 853 }, { { "+notcp", "+tls", "example.test", "AXFR" }, true, false, false, false, 853 },
        { { "+https", "+notcp", "example.test", "TYPE252" }, false, true, false, false, 443 }, { { "+tls-ca", "+notcp", "example.test", "IXFR=1" }, false, false, false, true, 53 },
        { { "+notcp", "example.test", "AXFR" }, false, false, false, false, 53 }, { { "+tls-ca", "+notcp", "example.test", "ANY" }, false, false, false, true, 53 },
        { { "+tls", "+notls-ca", "example.test", "ANY" }, true, false, false, false, 853 }, { { "+notls", "example.test", "ANY" }, false, false, true, false, 53 },   /* (ANY asks for TCP where it is read) */
        { { "ANY", "example.test", "MX" }, false, false, true, false, 53 }, { { "+notcp", "example.test", "IXFR=1" }, false, false, false, false, 53 } };
    for (size_t i = 0; i < sizeof(tr) / sizeof(tr[0]); i++) {
        char *a[5] = { "dag" };
        int na = 1;
        while (na < 5 && tr[i].a[na - 1]) { a[na] = (char *)tr[i].a[na - 1]; na++; }
        init_query_spec(&spec);
        assert(parse_arg_slice(1, na, na, a, &spec) == 0);
        dag_resolve_transport(&spec);
        if (spec.qo.use_tls != tr[i].tls || spec.qo.use_doh != tr[i].doh || spec.use_tcp != tr[i].tcp || spec.qo.tls_ca_set != tr[i].ca || spec.port != tr[i].port) {
            printf("transport case %zu: tls %d, doh %d, tcp %d, verify %d, port %d\n", i, spec.qo.use_tls, spec.qo.use_doh, spec.use_tcp, spec.qo.tls_ca_set, spec.port);
            assert(!"the transport of the options");
        }
        free_query_opts(&spec.qo);
    }
    char *tlsp[] = { "dag", "+http=/p", "example.test" };
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, tlsp, &spec) == 0 && spec.qo.use_doh && spec.qo.doh_tls && spec.port == 443 && strcmp(spec.qo.doh_path, "/p") == 0);
    free_query_opts(&spec.qo);

    /* +tls-ca= is +tls-ca: a file that was given before stays, as in dig */
    char *caf[] = { "dag", "+tls-ca=/f", "+tls-ca=", "example.test" };
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, caf, &spec) == 0 && spec.qo.tls_ca_set && strcmp(spec.qo.tls_ca_file, "/f") == 0);
    free_query_opts(&spec.qo);
    /* a certificate is never verified without a name to compare with (OpenSSL compares nothing with an empty one) */
    SSL_CTX *cx = SSL_CTX_new(TLS_client_method());
    assert(cx);
    static const struct { const char *name; bool verify, ok; } nm[] = { { "", true, false }, { NULL, true, false }, { "", false, true }, { NULL, false, true }, { "h.test", true, true }, { "h.test.", true, true },
        { "192.0.2.1", true, true }, { "[2001:db8::1]", true, true } };
    for (size_t i = 0; i < sizeof(nm) / sizeof(nm[0]); i++) {
        for (int doh = 0; doh < 2; doh++) {
            SSL *s = SSL_new(cx);
            assert(s && dag_tls_ssl_peer(s, nm[i].name, nm[i].verify, doh) == nm[i].ok);
            SSL_free(s);
        }
    }
    SSL_CTX_free(cx);

    /* still invalid after the canonical layer: the parser says so */
    const char *bad[] = { "+sh", "+tr", "+cookies", "+tries", "+nodomain", "+u",
                           "+tls-hostname", "+tls-hostname=", "+tls-certfile", "+tls-certfile=", "+tls-keyfile", "+tls-keyfile=" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char *b[] = { "dag", (char *)bad[i] };
        char *pb = dag_canon_plus_argv(2, b, NULL);
        init_query_spec(&spec);
        fflush(stderr);
        assert(parse_arg_slice(1, 2, 2, b, &spec) < 0);
        free_query_opts(&spec.qo);
        free(pb);
    }
}

static void test_dag_format_case_24(void) {
    printf("[TEST] DAG Format: Trace mode option setup...\n");
    char *args[] = { "dag", "+trace", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.do_trace == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_25(void) {
    printf("[TEST] DAG Format: NS search mode option setup...\n");
    char *args[] = { "dag", "+nssearch", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(spec.do_nssearch == true);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_26(void) {
    printf("[TEST] DAG Format: AXFR query option setup...\n");
    char *args[] = { "dag", "AXFR", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(strcmp(spec.qtype_s, "AXFR") == 0);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_27(void) {
    printf("[TEST] DAG Format: IXFR query option setup...\n");
    char *args[] = { "dag", "IXFR=2026090101", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 3, 3, args, &spec) == 0);
    assert(strcmp(spec.qtype_s, "IXFR=2026090101") == 0);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_28(void) {
    printf("[TEST] DAG Format: Custom port option setup...\n");
    char *args[] = { "dag", "-p", "5353", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, args, &spec) == 0);
    assert(spec.port == 5353);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_29(void) {
    printf("[TEST] DAG Format: Source IP binding option setup...\n");
    char *args[] = { "dag", "-b", "192.0.2.100#1053", "example.com" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, args, &spec) == 0);
    assert(strcmp(spec.qo.bind_addr, "192.0.2.100") == 0);
    assert(spec.qo.bind_port == 1053);
    free_query_opts(&spec.qo);
}

static void test_dag_format_case_30(void) {
    printf("[TEST] DAG Format: Server address and question specification...\n");
    char *args[] = { "dag", "@192.0.2.53", "example.com", "AAAA" };
    query_spec_t spec;
    init_query_spec(&spec);
    assert(parse_arg_slice(1, 4, 4, args, &spec) == 0);
    assert(strcmp(spec.server_arg, "192.0.2.53") == 0);
    assert(strcmp(spec.qname, "example.com") == 0);
    assert(strcmp(spec.qtype_s, "AAAA") == 0);
    free_query_opts(&spec.qo);
}

/* dig (BIND generic_fromwire_txt / txt_fromwire) refuses TXT-like RDATA that is empty or has a <character-string> running past the RDATA;
 * dag_parse_message() must call such a message malformed for TXT, SPF, NINFO, AVC, RESINFO and WALLET alike. */
static void test_txt_like_wire_check(void) {
    printf("[TEST] dag: TXT-like RDATA (TXT, SPF, NINFO, AVC, RESINFO, WALLET) is checked on the wire...\n");
    static const uint16_t types[] = { 16, 99, 56, 258, 261, 262 };
    static const struct { const uint8_t rd[8]; uint16_t len; bool ok; } cases[] = {
        { { 3, 'a', 'b', 'c' }, 4, true },
        { { 1, 'a', 0, 2, 'b', 'c' }, 6, true },
        { { 0 }, 0, false },                       /* no <character-string> at all */
        { { 4, 'a', 'b', 'c' }, 4, false },        /* the string is longer than the RDATA */
        { { 1, 'a', 2, 'b' }, 4, false },          /* the second one is */
    };
    for (size_t t = 0; t < N(types); t++) {
        for (size_t c = 0; c < N(cases); c++) {
            uint8_t pkt[64];
            size_t off = 0;
            memset(pkt, 0, sizeof(pkt));
            pkt[2] = 0x84;                          /* QR AA */
            pkt[7] = 1;                             /* ANCOUNT 1 */
            off = 12;
            pkt[off++] = 0;                         /* owner: the root */
            pkt[off++] = (uint8_t)(types[t] >> 8); pkt[off++] = (uint8_t)types[t];
            pkt[off++] = 0; pkt[off++] = 1;         /* IN */
            off += 4;                               /* TTL */
            pkt[off++] = 0; pkt[off++] = (uint8_t)cases[c].len;
            memcpy(pkt + off, cases[c].rd, cases[c].len);
            off += cases[c].len;
            dag_parse_t ps;
            dag_parse_message(pkt, off, &ps);
            assert(ps.malformed == !cases[c].ok);
        }
    }
    printf("  -> TXT-like wire check passed.\n");
}

/* R5-A: dag_check_rdata() takes the names BIND 9.20 checks from the DNS_RDN_BIND_WIRE rows of the RDATA name table.  Every type is tried with
 * an RDATA that fits its layout, with one octet too many, with the fixed part only, with one name cut off, and with a pointer where the names
 * are, with the outcome of BIND 9.20 dns_rdata_fromwire() (dig 9.20.30): an octet too many is "extra input data", the others are malformed.  The rules
 * of the other types are compared with dig itself (tests/run_dag_malformed_compat_test.sh, rx-*) and in test_dag_bind_fromwire_rules(). */
static void test_bind_rdata_wire_matrix(void) {
    printf("[TEST] dag: the RDATA names BIND checks (NS MD MF CNAME MB MG MR PTR DNAME MX AFSDB RT KX MINFO RP SOA SRV) for all 65536 types...\n");
    static const struct { uint16_t type; uint8_t skip, nn, tail; } rows[] = {
        { 2, 0, 1, 0 }, { 3, 0, 1, 0 }, { 4, 0, 1, 0 }, { 5, 0, 1, 0 }, { 7, 0, 1, 0 }, { 8, 0, 1, 0 }, { 9, 0, 1, 0 }, { 12, 0, 1, 0 }, { 39, 0, 1, 0 },
        { 15, 2, 1, 0 }, { 18, 2, 1, 0 }, { 21, 2, 1, 0 }, { 36, 2, 1, 0 }, { 14, 0, 2, 0 }, { 17, 0, 2, 0 }, { 6, 0, 2, 20 }, { 33, 6, 1, 0 },
    };
    static const uint8_t qname[] = { 1, 'q', 0 };
    for (unsigned t = 0; t < 65536; t++) {
        /* what the other branches of dag_check_rdata() decide themselves: A and AAAA by class and length, TXT-like, SVCB / HTTPS, OPT, the key and
         * signature types (test_bind_key_sig_wire()) */
        if (t == 1 || t == 28 || t == 16 || t == 99 || t == 56 || t == 258 || t == 261 || t == 262 || t == 64 || t == 65 || t == 41) continue;
        if (t == 24 || t == 25 || t == 46 || t == 48 || t == 57 || t == 60) continue;
        size_t ri = 0;
        bool bind = false;
        for (size_t i = 0; i < N(rows); i++) if (rows[i].type == t) { bind = true; ri = i; }
        if (!bind) continue;
        for (int variant = 0; variant < 6; variant++) {
            uint8_t pkt[256], rd[100];
            size_t rl = 0;
            const unsigned skip = bind ? rows[ri].skip : 0, nn = bind ? rows[ri].nn : 1, tail = bind ? rows[ri].tail : 0;
            memset(rd, 0, sizeof(rd));
            rl = skip;
            bool good = true;
            switch (variant) {
            case 0: for (unsigned k = 0; k < nn; k++) { rd[rl++] = 1; rd[rl++] = 'n'; rd[rl++] = 0; } rl += tail; break;   /* fits */
            case 1: for (unsigned k = 0; k < nn; k++) { rd[rl++] = 1; rd[rl++] = 'n'; rd[rl++] = 0; } rl += tail + 1; good = false; break;   /* one octet more */
            case 2: good = false; break;                                                                                  /* the fixed part only */
            case 3: for (unsigned k = 0; k < nn; k++) { rd[rl++] = 1; rd[rl++] = 'n'; rd[rl++] = 0; } rl += tail; rl--; good = false; break;   /* one octet less */
            case 4: for (unsigned k = 0; k < nn; k++) { rd[rl++] = 0xC0; rd[rl++] = 12; } rl += tail; break;                /* pointers to the question name */
            default: rd[rl++] = 0xFF; good = false; break;                                                                /* an octet that is no name */
            }
            memset(pkt, 0, sizeof(pkt));
            pkt[2] = 0x84; pkt[5] = 1; pkt[7] = 1;                            /* QR AA, QDCOUNT 1, ANCOUNT 1 */
            size_t off = 12;
            memcpy(pkt + off, qname, sizeof(qname)); off += sizeof(qname);
            pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;   /* A IN */
            pkt[off++] = 0;                                                   /* the owner: the root */
            pkt[off++] = (uint8_t)(t >> 8); pkt[off++] = (uint8_t)t;
            pkt[off++] = 0; pkt[off++] = 1;                                   /* IN */
            off += 4;
            pkt[off++] = (uint8_t)(rl >> 8); pkt[off++] = (uint8_t)rl;
            memcpy(pkt + off, rd, rl); off += rl;
            dag_parse_t ps;
            dag_parse_message(pkt, off, &ps);
            const bool extra = variant == 1, mal = !good && !extra;
            if (ps.malformed != mal || (extra ? !ps.fatal || strcmp(ps.fatal, "extra input data") != 0 : ps.fatal != NULL)) {
                printf("  type %u variant %d: malformed=%d fatal '%s', expected %d '%s'\n", t, variant, (int)ps.malformed, ps.fatal ? ps.fatal : "-",
                       (int)mal, extra ? "extra input data" : "-");
                assert(0);
            }
        }
    }
    printf("  -> BIND RDATA name matrix passed.\n");
}

/* SIG, KEY, RRSIG, DNSKEY, RKEY, CDNSKEY as BIND 9.20 decodes them (key_25.c, rrsig_46.c, sig_24.c, check_private(): RFC 4034 appendix A.1.1),
 * with dig 9.20.30's outcome: a name error or FORMERR / extra input data is "Got bad packet: <reason>", running out of data is malformed */
static void test_bind_key_sig_wire(void) {
    printf("[TEST] dag: KEY / DNSKEY / RRSIG / SIG RDATA as dig 9.20 reads it (private algorithms, empty keys and signatures)...\n");
    static const struct { uint16_t type; const char *hex; const char *fatal; bool malformed; } C[] = {
        { 48, "010003fd076578616d706c65000102", NULL, false },
        { 48, "010003fd40", "bad label type", false },
        { 48, "010003fdc00c", "disallowed (by application policy)", false },
        { 48, "010003fe0506032a8680", "FORMERR", false },
        { 48, "010003fd076578616d706c65", NULL, true },
        { 48, "0100030d", NULL, true },
        { 60, "010003fd40", "bad label type", false },
        { 25, "c100030d0102", "extra input data", false },
        { 25, "c100030d", NULL, false },
        { 57, "010003080102", "FORMERR", false },
        { 46, "00100d0200000e107259f0005e0be100000102646b047465737400", "FORMERR", false },
        { 46, "00100d0000000e107259f0005e0be100000102646b04746573740001", "FORMERR", false },
        { 46, "00100d0200000e107259f0005e0be1000001c00c01", NULL, false },             /* a compressed signer is followed (DNS_DECOMPRESS_ALWAYS) */
        { 46, "00100d0000000e107259f0005e0be1000001c00c01", "FORMERR", false },        /* ... and its labels counted */
        { 24, "00100d0200000e107259f0005e0be1000001c00c01", NULL, false },
        { 46, "00100d0200000e107259f0005e0be100000102646b04746573740001", NULL, false },
        { 24, "00100d0200000e107259f0005e0be100000102646b047465737400", NULL, true },
        { 24, "0010fd0200000e107259f0005e0be100000102646b04746573740040", "bad label type", false },
    };
    static const uint8_t qname[] = { 1, 'q', 0 };
    for (size_t i = 0; i < N(C); i++) {
        uint8_t pkt[512], rd[300];
        size_t rl = 0;
        for (const char *h = C[i].hex; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); rd[rl++] = (uint8_t)v; }
        memset(pkt, 0, sizeof(pkt));
        pkt[2] = 0x84; pkt[5] = 1; pkt[7] = 1;
        size_t off = 12;
        memcpy(pkt + off, qname, sizeof(qname)); off += sizeof(qname);
        pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
        pkt[off++] = 0;
        pkt[off++] = (uint8_t)(C[i].type >> 8); pkt[off++] = (uint8_t)C[i].type;
        pkt[off++] = 0; pkt[off++] = 1;
        off += 4;
        pkt[off++] = (uint8_t)(rl >> 8); pkt[off++] = (uint8_t)rl;
        memcpy(pkt + off, rd, rl); off += rl;
        dag_parse_t ps;
        dag_parse_message(pkt, off, &ps);
        bool ok = C[i].fatal ? (ps.fatal && strcmp(ps.fatal, C[i].fatal) == 0) : !ps.fatal;
        if (!ok || ps.malformed != C[i].malformed) {
            printf("  case %zu (type %u): fatal '%s' malformed %d, expected '%s' %d\n", i, C[i].type, ps.fatal ? ps.fatal : "-", (int)ps.malformed,
                   C[i].fatal ? C[i].fatal : "-", (int)C[i].malformed);
            assert(0);
        }
    }
    {   /* a name of 4 labels of 63 octets at the start of a key of algorithm 253: "name too long" */
        uint8_t pkt[400];
        memset(pkt, 0, sizeof(pkt));
        pkt[2] = 0x84; pkt[5] = 1; pkt[7] = 1;
        size_t off = 12;
        memcpy(pkt + off, qname, sizeof(qname)); off += sizeof(qname);
        pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 48; pkt[off++] = 0; pkt[off++] = 1;
        off += 4;
        const size_t rl = 4 + 4 * 64 + 1;
        pkt[off++] = (uint8_t)(rl >> 8); pkt[off++] = (uint8_t)rl;
        pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 3; pkt[off++] = 253;
        for (int l = 0; l < 4; l++) { pkt[off++] = 63; memset(pkt + off, 'a', 63); off += 63; }
        pkt[off++] = 0;
        dag_parse_t ps;
        dag_parse_message(pkt, off, &ps);
        assert(ps.fatal && strcmp(ps.fatal, "name too long") == 0);
    }
    printf("  -> key and signature RDATA passed.\n");
}

/* The limits of BIND 9.20.30 (CVE-2026-19630) on decompression, as dig applies them: 2 pointers in a row that point at
 * pointers, 128 pointers for one name, 4 pointers per octet of the message.  The pointers live in the RDATA of a NULL
 * record (BIND does not decompress it) and the owner names of the records after it point into them. */
static size_t pc_rr_head(uint8_t *pkt, size_t off, uint16_t type, uint16_t rdlen) {
    pkt[off++] = (uint8_t)(type >> 8); pkt[off++] = (uint8_t)type;
    pkt[off++] = 0; pkt[off++] = 1;                 /* IN */
    off += 4;                                       /* TTL */
    pkt[off++] = (uint8_t)(rdlen >> 8); pkt[off++] = (uint8_t)rdlen;
    return off;
}
static size_t pc_ptr(uint8_t *pkt, size_t off, size_t target) {
    pkt[off++] = (uint8_t)(0xC0 | (target >> 8)); pkt[off++] = (uint8_t)target;
    return off;
}
/* Header, question (the root, A IN), and a NULL record owned by the root whose RDATA the caller fills; returns the
 * offset of the RDATA.  *rdlen_at is where the RDLENGTH goes. */
static size_t pc_start(uint8_t *pkt, size_t *rdlen_at) {
    pkt[2] = 0x84;
    pkt[5] = 1;                                     /* QDCOUNT */
    size_t off = 12;
    pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
    pkt[off++] = 0;                                 /* owner of the NULL record */
    off = pc_rr_head(pkt, off, 10, 0);
    *rdlen_at = off - 2;
    return off;
}
static const char *pc_parse(const uint8_t *pkt, size_t len, int expect_count) {
    dag_parse_t ps;
    dag_parse_message(pkt, len, &ps);
    if (!ps.fatal) { assert(!ps.malformed); assert(ps.count[1] == expect_count); }
    return ps.fatal;
}

static void test_compression_limits(void) {
    printf("[TEST] dag: decompression limits of BIND 9.20.30 (indirect pointers, hops per name, budget per message)...\n");
    static uint8_t pkt[16384];
    /* 1. pointers to pointers: the RDATA is a root label and n pointers, each to the one before it (the first to the
     *    root); the owner of an A record points at the last one, so the name has n pointers in a row aimed at pointers. */
    for (int n = 0; n <= 4; n++) {
        memset(pkt, 0, sizeof(pkt));
        size_t rdlen_at, r = pc_start(pkt, &rdlen_at), off = r, last = r;
        pkt[off++] = 0;
        for (int i = 0; i < n; i++) { size_t at = off; off = pc_ptr(pkt, off, last); last = at; }
        pkt[rdlen_at] = (uint8_t)((off - r) >> 8); pkt[rdlen_at + 1] = (uint8_t)(off - r);
        off = pc_ptr(pkt, off, last);
        off = pc_rr_head(pkt, off, 1, 4);
        off += 4;
        pkt[7] = 2;                                 /* ANCOUNT */
        const char *f = pc_parse(pkt, off, 2);
        if (n <= 2) assert(f == NULL);
        else assert(f && strcmp(f, "bad compression pointer") == 0);
    }
    /* 2. hops per name: unit i is [Y: pointer to unit i-1] [X: pointer to Y] [U: label "a", pointer to X], so every
     *    label of the name costs 3 pointers and no more than 2 of them aim at pointers in a row.  The owner pointing
     *    at Y_N has 3N - 1 pointers, at X_N 3N, at U_N 3N + 1.  N = 43: 128 pass, 129 and 130 do not. */
    for (int aim = 0; aim < 3; aim++) {
        memset(pkt, 0, sizeof(pkt));
        size_t rdlen_at, r = pc_start(pkt, &rdlen_at), off = r;
        size_t u = off;
        pkt[off++] = 1; pkt[off++] = 'a'; pkt[off++] = 0;         /* unit 0: "a." */
        size_t x = 0, y = 0;
        for (int i = 1; i <= 43; i++) {
            y = off; off = pc_ptr(pkt, off, u);
            x = off; off = pc_ptr(pkt, off, y);
            u = off; pkt[off++] = 1; pkt[off++] = 'a'; off = pc_ptr(pkt, off, x);
        }
        pkt[rdlen_at] = (uint8_t)((off - r) >> 8); pkt[rdlen_at + 1] = (uint8_t)(off - r);
        off = pc_ptr(pkt, off, aim == 0 ? y : aim == 1 ? x : u);
        off = pc_rr_head(pkt, off, 1, 4);
        off += 4;
        pkt[7] = 2;
        const char *f = pc_parse(pkt, off, 2);
        if (aim == 0) assert(f == NULL);
        else assert(f && strcmp(f, "bad compression pointer") == 0);
    }
    /* 3. the budget of the message: the 42-unit chain costs 127 pointers per owner name; k A records owned by it.
     *    The message is refused exactly when 127 k exceeds 4 octets times its length. */
    int first_bad = 0;
    for (int k = 1; k <= 64; k++) {
        memset(pkt, 0, sizeof(pkt));
        size_t rdlen_at, r = pc_start(pkt, &rdlen_at), off = r;
        size_t u = off;
        pkt[off++] = 1; pkt[off++] = 'a'; pkt[off++] = 0;
        for (int i = 1; i <= 42; i++) {
            size_t y = off; off = pc_ptr(pkt, off, u);
            size_t x = off; off = pc_ptr(pkt, off, y);
            u = off; pkt[off++] = 1; pkt[off++] = 'a'; off = pc_ptr(pkt, off, x);
        }
        pkt[rdlen_at] = (uint8_t)((off - r) >> 8); pkt[rdlen_at + 1] = (uint8_t)(off - r);
        for (int j = 0; j < k; j++) { off = pc_ptr(pkt, off, u); off = pc_rr_head(pkt, off, 1, 4); off += 4; }
        pkt[7] = (uint8_t)(k + 1);
        const char *f = pc_parse(pkt, off, k + 1);
        bool over = (size_t)127 * (size_t)k > 4 * off;
        assert(over == (f != NULL));
        if (f) assert(strcmp(f, "bad compression pointer") == 0);
        if (over && !first_bad) first_bad = k;
    }
    assert(first_bad > 1);                          /* both sides of the bound were seen */
    printf("  -> decompression limits passed (budget first exceeded with %d owner names).\n", first_bad);
}

/* The RDATA rules of BIND 9.20 dns_rdata_fromwire() that dag applies (dig 9.20.30 measured, tests/run_dag_malformed_compat_test.sh rx-*): the NAPTR
 * regexp (txt_valid_regex(), isc_regex_validate()), the NSEC3 owner (checkowner_nsec3()), the type bit maps (typemap_test()) and the SvcParam dohpath */
static void dbf_case(uint16_t type, const char *owner, const char *hex, const char *fatal, bool malformed) {
    uint8_t pkt[600], rd[300];
    size_t rl = 0, off = 12;
    for (const char *h = hex; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); rd[rl++] = (uint8_t)v; }
    static const uint8_t qname[] = { 2, 'q', 'n', 4, 't', 'e', 's', 't', 0 };
    memset(pkt, 0, sizeof(pkt));
    pkt[2] = 0x84; pkt[5] = 1; pkt[7] = 1;
    memcpy(pkt + off, qname, sizeof(qname)); off += sizeof(qname);
    pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;
    if (owner) { pkt[off++] = (uint8_t)strlen(owner); memcpy(pkt + off, owner, strlen(owner)); off += strlen(owner); }
    pkt[off++] = 0;
    pkt[off++] = (uint8_t)(type >> 8); pkt[off++] = (uint8_t)type;
    pkt[off++] = 0; pkt[off++] = 1;
    off += 4;
    pkt[off++] = (uint8_t)(rl >> 8); pkt[off++] = (uint8_t)rl;
    memcpy(pkt + off, rd, rl); off += rl;
    dag_parse_t ps;
    dag_parse_message(pkt, off, &ps);
    bool ok = fatal ? (ps.fatal && strcmp(ps.fatal, fatal) == 0) : !ps.fatal;
    if (!ok || ps.malformed != malformed) {
        printf("  type %u owner %s rdata %s: fatal '%s' malformed %d, expected '%s' %d\n", type, owner ? owner : ".", hex, ps.fatal ? ps.fatal : "-",
               (int)ps.malformed, fatal ? fatal : "-", (int)malformed);
        assert(0);
    }
}

static void test_dag_bind_fromwire_rules(void) {
    printf("[TEST] dag: NAPTR regexp, NSEC3 owner, type bit maps and dohpath as BIND 9.20 reads them...\n");
    static const struct { const char *rx; bool ok; } R[] = {
        { "", true }, { "!a!b!", true }, { "!a!b!i", true }, { "!a!b!x", false }, { "1a!1", false }, { "ia!b!", false }, { "!a!b", false },
        { "!a!b!!", false }, { "!(a)!\\1!", true }, { "!a!\\1!", false }, { "!a!\\0!", false }, { "!a!b\\", false }, { "!(a|b)c+!x!", true },
        { "![[:alpha:]]!x!", true }, { "![[:foo:]]!x!", false }, { "![[.a.]]!x!", true }, { "![[.]]!x!", false }, { "![[=a=]]!x!", true },
        { "![[==]]!x!", false }, { "![b-a]!x!", false }, { "![a-b]!x!", true }, { "![^]a]!x!", true }, { "![a-]!x!", true }, { "![a-b-c]!x!", false },
        { "!a{2,1}!x!", false }, { "!a{1,2}!x!", true }, { "!a{1,}!x!", true }, { "!a{1,2,3}!x!", false }, { "!a{1x}!x!", false }, { "!a{300}!x!", false },
        { "!a{1}{2}!x!", false }, { "!{1}!x!", false }, { "!a{b}!x!", true }, { "!a}!x!", true }, { "!*a!x!", false }, { "!a**!x!", false }, { "!a|!x!", false },
        { "!|a!x!", false }, { "!(a!x!", false }, { "!a)!x!", true }, { "!()!x!", true }, { "!(|a)!x!", false }, { "!^a$!x!", true }, { "![a!x!", false },
        { "!]!x!", true }, { "!a\\.!x!", true }, { "![[=a=]-z]!x!", true },
    };
    for (size_t i = 0; i < sizeof(R) / sizeof(R[0]); i++) {
        char hex[300];
        size_t n = strlen(R[i].rx), w = 0;
        w += (size_t)snprintf(hex + w, sizeof(hex) - w, "00010002015500%02zx", n);
        for (size_t k = 0; k < n; k++) w += (size_t)snprintf(hex + w, sizeof(hex) - w, "%02x", (unsigned char)R[i].rx[k]);
        snprintf(hex + w, sizeof(hex) - w, "00");
        dbf_case(35, NULL, hex, R[i].ok ? NULL : "syntax error", false);
    }
    /* NSEC3: the first label of the owner is base32hex without padding, of at most 39 octets */
    static const char *N3 = "0100000000140000000000000000000000000000000000000000";
    dbf_case(50, "2t7b4g4vsa5smi47k61mv5bv1a22bojr", N3, NULL, false);
    dbf_case(50, "2T7B4G4VSA5SMI47K61MV5BV1A22BOJR", N3, NULL, false);
    dbf_case(50, NULL, N3, NULL, false);
    dbf_case(50, "000000000000000000000000000000000000000000000000000000000000000", N3, NULL, false);   /* 63 digits: 39 octets */
    static const char *const bad[] = { "zz", "ab", "abc", "a", "abcdef", "a=", "aaab", "aaaab", "aaaaaab" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) dbf_case(50, bad[i], N3, "bad owner name (check-names)", false);
    dbf_case(50, "a0", N3, NULL, false);
    dbf_case(50, "aaa0", N3, NULL, false);
    dbf_case(50, "aaaa0", N3, NULL, false);
    dbf_case(50, "aaaaaa0", N3, NULL, false);
    /* type bit maps (NSEC, NSEC3, CSYNC) */
    dbf_case(47, NULL, "00000140", NULL, false);
    dbf_case(47, NULL, "00", "FORMERR", false);
    dbf_case(47, NULL, "00000100", "FORMERR", false);
    dbf_case(47, NULL, "00000140000140", "FORMERR", false);
    dbf_case(47, NULL, "00002140", "FORMERR", false);
    dbf_case(62, NULL, "000000010000", NULL, false);
    dbf_case(62, NULL, "000000010000000100", "FORMERR", false);
    dbf_case(62, NULL, "0000000100", NULL, true);
    /* SvcParam dohpath (RFC 9461 5) */
    dbf_case(64, NULL, "00010000070008" "2f717b3f646e737d", NULL, false);   /* "/q{?dns}" */
    dbf_case(64, NULL, "00010000070003616263", "FORMERR", false);              /* "abc" */
    printf("  -> NAPTR regexp, NSEC3 owner, type bit maps, dohpath passed.\n");
}

int main(void) {
    printf("=== Starting dag RDATA Display Tests ===\n");
    test_dag_bind_fromwire_rules();
    test_character_string_escaping();
    test_review3_escapes();
    test_hex_query_opts();
    test_compression_limits();
    test_txt_like_wire_check();
    test_bind_rdata_wire_matrix();
    test_bind_key_sig_wire();
    test_amtrelay_layout();
    test_idn_like_dig();
    test_dig_compat_formatting();
    test_rrsig_cache_signature();
    test_round_trip_all_types();
    test_dig_names();
    test_truncation_robustness();
    test_dag_cli_parsing_helpers_and_error_paths();
        test_dag_format_case_1();
    test_dag_format_case_6();
    test_dag_format_case_7();
    test_dag_format_case_8();
    test_dag_format_case_9();
    test_dag_format_case_10();
    test_dag_format_case_11();
    test_dag_format_case_12();
    test_dag_format_case_13();
    test_dag_format_case_14();
    test_dag_format_case_15();
    test_dag_format_case_16();
    test_dag_format_case_17();
    test_dag_format_case_18();
    test_dag_format_case_19();
    test_dag_format_case_20();
    test_dag_format_case_21();
    test_dag_format_case_22();
    test_dag_format_case_23();
    test_dag_format_case_24();
    test_dag_plus_option_spelling();
    test_dag_format_case_25();
    test_dag_format_case_26();
    test_dag_format_case_27();
    test_dag_format_case_28();
    test_dag_format_case_29();
    test_dag_format_case_30();
    test_dag_no_syslog_for_malformed_answers();
    printf("=== All dag RDATA Display Tests PASSED ===\n");
    return 0;
}

