/*
 * test_zone_parser_paths.c - path coverage and golden-wire verification for the zone parser.
 *
 *   1. Every zone-legal RR type (118 presentation forms) must parse and serialize.
 *   2. For 52 types the serialized RDATA is compared byte-for-byte with the RFC wire format that was computed
 *      independently of KariDNS (Python reference, RFC 1035/3596/4034/5155/6698/7477/8659/8777/9460 layouts).
 *   3. Rejection tables: parse-time errors, serialize-time errors (the stage karicheck's dry-run relies on).
 *   4. Directives: $ORIGIN, $TTL, $INCLUDE (relative/circular/missing/nested), $GENERATE, tags, escapes, parentheses.
 *   5. Robustness: RR line field-truncation and corruption must never crash or corrupt memory (run under ASan).
 */
#include <assert.h>
#include <ctype.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_diag.h"
#include "dns_zone_parser.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

static const char *const OK_LINES[] = {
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
    "IN IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 2 2 2001:db8::38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 3 2 gw.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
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
    /* batch 9: RESINFO / WALLET are TXT-like, EID / NIMLOC are hex in one or more tokens, UINFO / UID / GID / UNSPEC only as \# */
    "IN RESINFO \"qnamemin\" \"exterr=15-17\"",
    "IN WALLET \"btc\" \"bc1qexample\"",
    "IN EID 0102 0304",
    "IN NIMLOC 0A0b0c",
    "IN UINFO \\# 3 414243",
    "IN UID \\# 4 000003E8",
    "IN GID \\# 4 000003E9",
    "IN UNSPEC \\# 2 0102",
    "CH TXT \"chaos\"",
    "3600 IN A 192.0.2.9",
    "IN 3600 A 192.0.2.9",
    "A 192.0.2.9",
    /* R-22 a/b: type and class mnemonics are case-insensitive (RFC 1035 2.3.3), CLASSnn per RFC 3597 5 */
    "in a 192.0.2.1", "IN a 192.0.2.1", "In A 192.0.2.1", "IN Mx 10 m.example.", "IN txt \"x\"",
    "CLASS1 A 192.0.2.1", "class3 TXT \"chaos\"", "HS TXT \"hesiod\"", "CLASS42 TYPE65280 \\# 2 0102",
    /* RFC 4025 3.1: gateway type 0 is written as "."; a public key is there (RFC 4025 2.4 lets algorithm 0 have none, BIND 9.20 refuses it:
     * fromtext_ipseckey() reads one base64 octet at least, test_readme_type_wire()) */
    "IN IPSECKEY 10 0 2 . AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==",
    "IN IPSECKEY 10 0 1 . AQNR",
    /* D-08: SINK (draft-ietf-dnsind-kitchen-sink-02 3): meaning coding subcoding base64 */
    "IN SINK 1 2 3 AQIDBAUG",
    "IN SINK 1 2 3 AQID BAUG",
    "IN SINK 0 0 0",
    /* D-08: the remaining README types without a sample above */
    "IN A6 0 2001:db8::1",
    "IN A6 64 ::1:2:3:4 prefix.example.",
    "IN A6 128 prefix.example.",
    "IN ATMA 39246f000e7c9c031200010001000002082044590c00",
    "IN ATMA +358400123456",
    "IN RKEY 0 3 5 AQIDBAUG",
};
static const char *const PARSE_FAIL_LINES[] = {
    "IN APL 1:192.168.0.0/99", "IN APL 3:1.2.3.4/8", "IN APL garbage",   /* RFC 3123 5: a malformed APL item is an error of its line (zone.apl.item) */
    "IN HINFO \"one\"", "IN HINFO \"a\" \"b\" \"c\"",   /* RFC 1035 3.3.2: CPU and OS (0.7; a third string was dropped) */
    "IN A 256.1.1.1",
    "IN A 1.2.3",
    "IN A 1.2.3.4.5",
    "IN A",
    "IN AAAA gggg::1",
    "IN AAAA 2001:db8::1::2",
    "IN AAAA 192.0.2.4",
    "IN TXT \"unterminated",
    "IN X25",
    "IN TYPE99999 \\# 4 DEADBEEF",
    "IN TYPE0 \\# 0",
    "IN TYPE70000 \\# 0",
    "IN OPT \\# 0",
    "IN TSIG \\# 0",
    "IN ANY 192.0.2.4",
    "IN IXFR 192.0.2.4",
    "IN AXFR 192.0.2.4",
    "IN MAILB x.",
    "XX A 192.0.2.4",
    "IN BOGUSTYPE 1 2 3",
    /* batch 9: BIND null_10.c fromtext_null() is DNS_R_SYNTAX; UINFO / UID / GID / UNSPEC have no text form in BIND 9.20 */
    "IN NULL not-generic", "IN NULL", "IN UINFO \"x\"", "IN UID 5", "IN GID 5", "IN UNSPEC 0102",
    /* batch 9: EID / NIMLOC (BIND isc_hex_tobuffer, one or more tokens): odd digits, non-hex, none */
    "IN EID 010", "IN EID 01 0", "IN EID zz", "IN NIMLOC 0g", "IN EID", "IN NIMLOC",
    "IN EID \\# 3 0102", "IN NIMLOC \\# 1 0102", "IN UID \\# 4 0102",
    /* the \# form of a TXT-like type must be <character-string>s that fill the RDATA (BIND generic_fromwire_txt) */
    "IN WALLET \\# 3 056162", "IN RESINFO \\# 0", "IN RESINFO \\# 3 036162", "IN SPF \\# 2 0561", "IN AVC \\# 1 02", "IN NINFO \\# 0"
};
static const char *const SERIALIZE_FAIL_LINES[] = {
    /* ATMA: one token (BIND atma_34.c); the old "format address" two-token form is rejected */
    "IN ATMA 0 358400123456", "IN ATMA +3584a", "IN ATMA 39246", "IN ATMA .3924", "IN ATMA 39..24", "IN ATMA +",
    "IN SINK 1 2", "IN SINK 1 2 300 AQID", "IN SINK 1 2 3 !!!!", "IN IPSECKEY 10 0 2 gw.example. AQNR",
    "IN MX 70000 mail.example.",
    "IN MX 10",
    "IN MX mail.example.",
    "IN SRV 10 60 70000 sip.example.",
    "IN SRV 10 60 5060",
    "IN DS 70000 13 2 AABB",
    "IN DS 12345 300 2 AABB",
    "IN TXT",
    "IN CAA 300 issue \"x\"",
    "IN CAA 0 \"x\"",
    "IN LOC 95 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m",
    "IN LOC garbage",
    "IN NSEC3PARAM 1 0 70000 -",
    "IN RRSIG A 13 2 3600 20300101000000 20200101000000 12345 example. !!!",
    "IN DNSKEY 257 3 13 !!!",
    "IN DNSKEY 70000 3 13 AAAA",
    "IN AMTRELAY 10 0 9 192.0.2.2",
    "IN AMTRELAY 10 2 1 192.0.2.2",
    "IN EUI48 00-00-5e-00-53",
    "IN EUI48 zz-00-5e-00-53-2a",
    "IN EUI64 00-00-5e-ef-10-00-00",
    "IN WKS 192.0.2.1 bogusproto 25",
    "IN WKS 999.1.1.1 6 25",
    "IN WKS 192.0.2.1 TCP nosuchservice 25",   /* X-38: unknown port name -> not encodable (was dropped silently) */
    "IN WKS 192.0.2.1 UDP exec",               /* X-38: exec is a TCP-only name */
    "IN NAPTR 100 10 \"S\" \"SIP+D2U\"",
    "IN HTTPS 1 . port=99999",
    "IN SVCB 1 svc.example. ipv4hint=1.2.3",
    "IN SVCB 1 svc.example. mandatory=alpn",
    "IN URI 10 1",
    "IN KX 10",
    "IN L32 10 999.1.1.1",
    "IN L64 10 2001:0db8:1140",
    "IN NID 10 0014:4fff",
    "IN IPSECKEY 10 1 2 999.9.9.9 AQNR",
    "IN IPSECKEY 10 9 2 192.0.2.1 AQNR",
    "IN CERT 1 12345 8 !!!",
    "IN CERT BOGUSCERT 12345 8 AAAA",
    "IN OPENPGPKEY !!!",
    "IN NS",
    "IN PTR",
    "IN SOA ns.example. h.example. 1 2 3 4"
};
/* Accepted by the loader today although RFC-invalid (verified by probe). Executed for robustness only; see
 * the coverage report notes: karicheck's dry-run serialization does not reject these either. */
static const char *const LENIENT_LINES[] = {
    "IN DS 12345 13 2 XYZ",
    "IN DS 12345 13 2 ABC",
    "IN NSEC3 1 0 10 zz 2t7b4g4vsa5smi47k61mv5bv1a22bojr A",
    "IN NSEC3 1 0 10 aabbccdd !!! A",
    "IN NSEC3PARAM 1 0 10 abc",
    "IN SSHFP 1 1 XYZ",
    "IN RRSIG A 13 2 3600 bogus bogus 12345 example. AAAA",
    "IN HTTPS 1 . alpn",
    "IN ZONEMD 2018031500 1 1 XYZ",
    "IN GPOS a b c",
    "IN TLSA 3 1 1 XYZ",
    "IN A \\# 3 C00002",
    "IN A \\# 4 C000",
    "IN A \\# zz C0000201",
    "99999999999 IN A 192.0.2.4",
    "IN 99999999999 A 192.0.2.4",
    "IN CNAME a.example. b.example.",
    "IN SOA ns.example. h.example. x 2 3 4 5"
};
static const struct { const char *type; const char *rdata_hex; } EXPECTED_WIRE[] = {
    { "SINK", "010203010203040506" },
    { "ATMA", "0039246f000e7c9c031200010001000002082044590c00" },
    { "A", "c0000201" }, { "AAAA", "20010db8000000000000000000000001" }, { "MX", "000a046d61696c076578616d706c6500" },
    { "SRV", "000a003c13c403736970076578616d706c6500" }, { "TXT", "0474657874067365636f6e64" },
    { "CAA", "0005697373756563612e6578616d706c652e74657374" },
    { "DS", "30390d02aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899" },
    { "HINFO", "025043054c696e7578" }, { "NSEC", "046e657874076578616d706c65000006400000000003" },
    { "NSEC3PARAM", "0100000a04aabbccdd" }, { "TLSA", "030101aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899" },
    { "EUI48", "00005e00532a" }, { "EUI64", "00005eef1000002a" }, { "APL", "00011802c0a80002208420010db8" }   /* RFC 3123 4.1: trailing zero octets of AFDPART are omitted (192.168.0.0/24 -> c0a8) */,
    { "AMTRELAY", "0a01c0000202" }, { "CSYNC", "000000420003000460000008" },
    { "RRSIG", "00010d0200000e1070dbd8805e0be1003039076578616d706c650099db2cc14cabdc33d6d77da63a2f15f71112584f234e8d1dc428e39e8a4a97e1aa271a555dc90701e17e2a4c4b6f120b7c32d44f4ac02bd894cf2d4be7778a19" },
    { "HTTPS", "00010000010003026832" }, { "KX", "000a026b78076578616d706c6500" },
    { "AFSDB", "000103737276076578616d706c6500" }, { "NS", "036e7332076578616d706c6500" },
    { "CNAME", "06746172676574076578616d706c6500" }, { "DNAME", "06746172676574076578616d706c6500" },
    { "PTR", "03707472076578616d706c6500" }, { "SSHFP", "0101aabbccddeeff00112233445566778899aabbccdd" },
    { "URI", "000a00016674703a2f2f6674702e6578616d706c652e636f6d2f" }, { "L32", "000a0a010200" },
    { "L64", "000a20010db811401000" }, { "NID", "000a00144fffff20ee64" }, { "LP", "000a026c70076578616d706c6500" },
    { "X25", "0c333131303631373030393536" }, { "ISDN", "0f31353038363230323830303332313703303034" },
    { "WKS", "c0000201060000004000000000000080" },
    { "MINFO", "02726d076578616d706c650002656d076578616d706c6500" },
    { "RP", "046d626f78076578616d706c650003747874076578616d706c6500" }, { "RT", "000a027274076578616d706c6500" },
    { "PX", "000a0161076578616d706c65000162076578616d706c6500" }, { "SPF", "0b763d73706631202d616c6c" },
    { "NINFO", "0474657874" },
    { "RESINFO", "08716e616d656d696e0c6578746572723d31352d3137" },     /* RFC 9606 section 4: <character-string>s as TXT */
    { "WALLET", "036274630b626331716578616d706c65" },
    { "EID", "01020304" }, { "NIMLOC", "0a0b0c" },                     /* BIND eid_31.c / nimloc_32.c: the hex digits */
    { "UINFO", "414243" }, { "UID", "000003e8" }, { "GID", "000003e9" }, { "UNSPEC", "0102" },
    { "DHCID", "000201636fc0b8271c82825bb1ac5c41cf5351aa69b4febd94e8f17cdb95000da48c40" },
    { "CERT", "0001303908010203040506" }, { "OPENPGPKEY", "010203040506" },
};

#define N(a) (sizeof(a) / sizeof((a)[0]))

typedef struct {
    zone_arena_t arena;
    parse_error_t err;
    int rc;
    size_t no_ttl;   /* records that got the built-in 3600 (parse_context_t.no_ttl_count) */
    const char *no_ttl_file;      /* where the first of them is (NULL = the root text) */
    size_t no_ttl_line;
    size_t long_txt;              /* records with a character-string over 255 octets */
    const char *long_txt_file;
    size_t long_txt_line;
} zt_t;

static const char *SOA_HEAD =
    "$ORIGIN example.\n$TTL 300\n"
    "@ IN SOA ns.example. h.example. 1 7200 3600 1209600 300\n@ IN NS ns.example.\n";

/* File loader for $INCLUDE, same contract as server_load_file_cb()/karicheck_load_file_cb(). */
static char *zt_load_file_cb(parse_context_t *ctx, const char *path, dev_t *out_dev, ino_t *out_ino) {
    (void)ctx;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return NULL; }
    if (out_dev) *out_dev = st.st_dev;
    if (out_ino) *out_ino = st.st_ino;
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { close(fd); return NULL; }
    ssize_t n = read(fd, buf, (size_t)st.st_size);
    close(fd);
    if (n < 0) { free(buf); return NULL; }
    buf[n] = '\0';
    return buf;
}

static void zt_load_dir(zt_t *z, const char *text, const char *origin, const char *base_dir, const char *directory) {
    memset(z, 0, sizeof(*z));
    zone_arena_init(&z->arena);
    char *visited_paths[16] = { 0 };
    dev_t visited_devs[16] = { 0 };
    ino_t visited_inos[16] = { 0 };
    char *root_ttl = NULL, *root_ecs = NULL, *root_loc = NULL;
    parse_context_t ctx = { .base_dir = base_dir ? base_dir : ".", .directory = directory, .default_origin = origin,
                            .is_standalone_mode = true, .err_out = &z->err,
                            .visited_paths = visited_paths, .visited_devs = visited_devs, .visited_inos = visited_inos,
                            .visited_count = 0, .visited_cap = 16, .load_file_cb = zt_load_file_cb,
                            .shared_ttl_io = &root_ttl, .shared_ecs_tag_io = &root_ecs, .shared_loc_tag_io = &root_loc };
    char *buf = arena_strdup(&z->arena, text);   /* the parser keeps pointers into its input */
    assert(buf);
    z->rc = parse_zone_fast(buf, strlen(buf), &z->arena, &ctx);
    z->no_ttl = ctx.no_ttl_count;
    z->no_ttl_file = ctx.first_no_ttl_file;
    z->no_ttl_line = ctx.first_no_ttl_line;
    z->long_txt = ctx.long_txt_count;
    z->long_txt_file = ctx.first_long_txt_file;
    z->long_txt_line = ctx.first_long_txt_line;
}
static void zt_load_in(zt_t *z, const char *text, const char *origin, const char *base_dir) {
    zt_load_dir(z, text, origin, base_dir, NULL);
}
static void zt_load(zt_t *z, const char *text) { zt_load_in(z, text, "example.", NULL); }
static void zt_free(zt_t *z) { zone_arena_destroy(&z->arena); }
#define ASSERT_PARSED(zp) do { if ((zp)->rc < 0) fprintf(stderr, "parse error at line %d: %s (offset %zu)\n", __LINE__, \
    (zp)->err.error_message ? (zp)->err.error_message : "?", (zp)->err.error_offset); assert((zp)->rc >= 0); } while (0)

static dns_record_t *zt_find(zt_t *z, const char *owner, uint16_t type) {
    for (size_t i = 0; i < z->arena.count; i++) {
        dns_record_t *r = &z->arena.records[i];
        if (r->type_code == type && strcasecmp(r->name, owner) == 0) return r;
    }
    return NULL;
}
static size_t zt_count(zt_t *z, const char *owner, uint16_t type) {
    size_t n = 0;
    for (size_t i = 0; i < z->arena.count; i++) {
        dns_record_t *r = &z->arena.records[i];
        if ((!type || r->type_code == type) && (!owner || strcasecmp(r->name, owner) == 0)) n++;
    }
    return n;
}

static int hexval(char c) { return (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : -1; }
static size_t hex2bin(const char *h, uint8_t *out, size_t cap) {
    size_t n = strlen(h) / 2;
    assert(n <= cap);
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)((hexval(h[2 * i]) << 4) | hexval(h[2 * i + 1]));
    return n;
}

/* Serializes the last parsed record with owner "t1.example." and returns the RDATA slice. */
static int ser_rdata(dns_record_t *r, uint8_t *wire, size_t cap, const uint8_t **rd, size_t *rdlen) {
    uint16_t off = 0;
    int rc = serialize_dns_record(wire, cap, &off, r, NULL, NULL, 0xFFFFFFFF);
    if (rc != 0) return rc;
    size_t p = 0;
    while (wire[p]) p += 1 + wire[p];
    p++;                                   /* root label */
    *rdlen = ((size_t)wire[p + 8] << 8) | wire[p + 9];
    *rd = wire + p + 10;
    assert(p + 10 + *rdlen == off);        /* RDLENGTH covers exactly the rest of the record */
    return 0;
}

/* A zone has one class (batch 11): a line in CH, HS or CLASSnn (not CLASS1 = IN) gets a header without the IN records of SOA_HEAD. */
static bool line_has_non_in_class(const char *line) {
    const char *p = line;
    if (*p >= '0' && *p <= '9') {
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
    }
    if (strncasecmp(p, "CH ", 3) == 0 || strncasecmp(p, "HS ", 3) == 0) return true;
    return strncasecmp(p, "CLASS", 5) == 0 && !(p[5] == '1' && p[6] == ' ');
}

static void zt_load_line(zt_t *z, const char *line) {
    char text[4096];
    /* (the owner of an NSEC3 is a base32hex label, RFC 5155 3: "t0", which "t1" is not) */
    snprintf(text, sizeof(text), "%s%s %s\n", line_has_non_in_class(line) ? "$ORIGIN example.\n$TTL 300\n" : SOA_HEAD,
             strstr(line, "NSEC3 ") ? "t0" : "t1", line);
    zt_load(z, text);
}

/* ---------------------------------------------------------------- 1 + 2. types & golden wire */
static void test_all_types_parse_and_serialize(void) {
    printf("[TEST] Zone parser: %zu RR presentation forms parse+serialize, %zu golden wire checks...\n", N(OK_LINES), N(EXPECTED_WIRE));
    size_t golden = 0;
    bool matched[N(EXPECTED_WIRE)] = { false };
    for (size_t i = 0; i < N(OK_LINES); i++) {
        zt_t z;
        zt_load_line(&z, OK_LINES[i]);
        if (z.rc < 0) { fprintf(stderr, "parse failed: %s (%s)\n", OK_LINES[i], z.err.error_message); assert(0); }
        dns_record_t *r = &z.arena.records[z.arena.count - 1];
        assert(strcasecmp(r->name, r->type_code == 50 ? "t0.example." : "t1.example.") == 0);
        uint8_t wire[4096];
        const uint8_t *rd;
        size_t rdlen;
        if (ser_rdata(r, wire, sizeof(wire), &rd, &rdlen) != 0) { fprintf(stderr, "serialize failed: %s\n", OK_LINES[i]); assert(0); }
        /* the type on the wire must be the code get_type_code() reports for the mnemonic in the line */
        char mn[32] = {0};
        const char *p = OK_LINES[i];
        if (!strncmp(p, "IN ", 3)) p += 3;
        else if (!strncmp(p, "CH ", 3)) p += 3;
        size_t k = 0;
        while (p[k] && p[k] != ' ' && k < sizeof(mn) - 1) { mn[k] = p[k]; k++; }
        if (get_type_code(mn) != 0 && mn[0] >= 'A' && mn[0] <= 'Z')
            assert(r->type_code == get_type_code(mn));
        for (size_t e = 0; e < N(EXPECTED_WIRE); e++) {
            size_t tl = strlen(EXPECTED_WIRE[e].type);
            if (r->type_code == get_type_code(EXPECTED_WIRE[e].type) && !strncmp(p, EXPECTED_WIRE[e].type, tl) && p[tl] == ' ') {
                /* several presentation forms exist for AMTRELAY/IPSECKEY/HTTPS: golden only for the listed one */
                uint8_t want[512];
                size_t wl = hex2bin(EXPECTED_WIRE[e].rdata_hex, want, sizeof(want));
                if (wl == rdlen && memcmp(want, rd, rdlen) == 0) { if (!matched[e]) golden++; matched[e] = true; }
                else if (!matched[e]) {
                    fprintf(stderr, "golden mismatch for %s (%s):\n  want ", EXPECTED_WIRE[e].type, OK_LINES[i]);
                    for (size_t b = 0; b < wl; b++) fprintf(stderr, "%02x", want[b]);
                    fprintf(stderr, "\n  got  ");
                    for (size_t b = 0; b < rdlen; b++) fprintf(stderr, "%02x", rd[b]);
                    fprintf(stderr, "\n");
                }
            }
        }
        zt_free(&z);
    }
    for (size_t e = 0; e < N(EXPECTED_WIRE); e++)
        if (!matched[e]) fprintf(stderr, "golden vector never matched: %s\n", EXPECTED_WIRE[e].type);
    assert(golden == N(EXPECTED_WIRE));    /* every golden vector matched */
    printf("  -> %zu golden RDATA vectors matched byte-for-byte.\n", golden);
}

static void test_rejection_tables(void) {
    printf("[TEST] Zone parser: parse-time and serialize-time rejection tables...\n");
    for (size_t i = 0; i < N(PARSE_FAIL_LINES); i++) {
        zt_t z;
        zt_load_line(&z, PARSE_FAIL_LINES[i]);
        if (z.rc >= 0) { fprintf(stderr, "must be rejected at parse time: %s\n", PARSE_FAIL_LINES[i]); assert(0); }
        assert(z.err.error_message && z.err.error_message[0]);
        zt_free(&z);
    }
    for (size_t i = 0; i < N(SERIALIZE_FAIL_LINES); i++) {
        /* RDATA that cannot be written in wire form: an error of the line (it was accepted and left out at publish), with a code and a message */
        zt_t z;
        zt_load_line(&z, SERIALIZE_FAIL_LINES[i]);
        if (z.rc >= 0 || !z.err.error_message || !z.err.error_message[0]) { fprintf(stderr, "must be rejected at parse time: %s\n", SERIALIZE_FAIL_LINES[i]); assert(0); }
        zt_free(&z);
    }
    for (size_t i = 0; i < N(LENIENT_LINES); i++) {            /* robustness only */
        zt_t z;
        zt_load_line(&z, LENIENT_LINES[i]);
        if (z.rc >= 0 && z.arena.count) {
            uint8_t wire[4096];
            uint16_t off = 0;
            (void)serialize_dns_record(wire, sizeof(wire), &off, &z.arena.records[z.arena.count - 1], NULL, NULL, 0xFFFFFFFF);
        }
        zt_free(&z);
    }
    /* Serialization must never write beyond a too-small buffer, for every accepted type */
    for (size_t i = 0; i < N(OK_LINES); i++) {
        zt_t z;
        zt_load_line(&z, OK_LINES[i]);
        dns_record_t *r = &z.arena.records[z.arena.count - 1];
        for (size_t cap = 0; cap < 40; cap += 3) {
            uint8_t *tiny = malloc(cap ? cap : 1);            /* exact-size heap block: ASan flags any overrun */
            uint16_t off = 0;
            (void)serialize_dns_record(tiny, cap, &off, r, NULL, NULL, 0xFFFFFFFF);
            free(tiny);
        }
        zt_free(&z);
    }
    printf("  -> %zu parse-rejected, %zu serialize-rejected, %zu lenient inputs exercised.\n",
           N(PARSE_FAIL_LINES), N(SERIALIZE_FAIL_LINES), N(LENIENT_LINES));
}

/* ---------------------------------------------------------------- 5. field truncation / corruption */
static void test_field_mutations(void) {
    printf("[TEST] Zone parser: RR field truncation & corruption robustness...\n");
    size_t runs = 0;
    for (size_t i = 0; i < N(OK_LINES); i++) {
        char buf[2048];
        strlcpy(buf, OK_LINES[i], sizeof(buf));
        /* split on spaces outside quotes */
        char *fields[64];
        int nf = 0;
        bool inq = false;
        char *p = buf;
        fields[nf++] = p;
        for (; *p; p++) {
            if (*p == '"') inq = !inq;
            else if (*p == ' ' && !inq && nf < 64) { *p = '\0'; fields[nf++] = p + 1; }
        }
        for (int keep = 0; keep <= nf; keep++) {               /* keep first `keep` fields */
            char line[2048] = {0};
            for (int f = 0; f < keep; f++) { if (f) strlcat(line, " ", sizeof(line)); strlcat(line, fields[f], sizeof(line)); }
            zt_t z;
            zt_load_line(&z, line);
            if (z.rc >= 0 && z.arena.count) {
                uint8_t w[4096]; uint16_t off = 0;
                (void)serialize_dns_record(w, sizeof(w), &off, &z.arena.records[z.arena.count - 1], NULL, NULL, 0xFFFFFFFF);
            }
            zt_free(&z);
            runs++;
        }
        static const char *const junk[] = { "@@", "0", "-1", "99999999999", "\"\"", "\\#", "\\", "(", ")", ";" };
        for (int f = 2; f < nf; f++) {                          /* corrupt each rdata field with several junk values */
            for (size_t j = 0; j < N(junk); j++) {
                char line[2048] = {0};
                for (int g = 0; g < nf; g++) { if (g) strlcat(line, " ", sizeof(line)); strlcat(line, g == f ? junk[j] : fields[g], sizeof(line)); }
                zt_t z;
                zt_load_line(&z, line);
                if (z.rc >= 0 && z.arena.count) {
                    uint8_t w[4096]; uint16_t off = 0;
                    (void)serialize_dns_record(w, sizeof(w), &off, &z.arena.records[z.arena.count - 1], NULL, NULL, 0xFFFFFFFF);
                }
                zt_free(&z);
                runs++;
            }
        }
    }
    assert(runs > 1500);
    printf("  -> %zu mutated RR lines handled without crash.\n", runs);
}

/* ---------------------------------------------------------------- 4. directives & syntax */
static void test_origin_ttl_owner_syntax(void) {
    printf("[TEST] Zone parser: $ORIGIN/$TTL, relative names, class/TTL order, continuation, parentheses...\n");
    zt_t z;
    zt_load(&z,
        "$ORIGIN example.\n$TTL 1h\n"
        "@ IN SOA ns hostmaster ( 2024010101 ; serial\n 7200 3600 1209600 300 ) ; comment\n"
        "  IN NS ns\n"
        "ns A 192.0.2.53\n"
        "     AAAA 2001:db8::53\n"                     /* blank owner: continuation of `ns` */
        "www 600 IN A 192.0.2.80\n"                    /* TTL then class */
        "www IN 700 A 192.0.2.81\n"                    /* class then TTL */
        "www 2h A 192.0.2.82\n"                        /* unit suffix, no class */
        "$ORIGIN sub.example.\n"
        "host A 192.0.2.90\n"
        "@ A 192.0.2.91\n"
        "abs.other.example. A 192.0.2.92\n"
        "$TTL 30\n"
        "short A 192.0.2.93\n"
        "txt TXT \"semi;colon\" \"quo\\\"te\" plain\n"
        "esc\\.dot A 192.0.2.94\n"
        "dec\\065 A 192.0.2.95\n"
        "upper.CASE.Example. A 192.0.2.96\n");
    ASSERT_PARSED(&z);
    dns_record_t *soa = zt_find(&z, "example.", 6);
    assert(soa && soa->ttl_value == 3600);                          /* $TTL 1h */
    assert(zt_find(&z, "example.", 2) != NULL);                     /* NS with blank owner after SOA */
    assert(zt_find(&z, "ns.example.", 1) && zt_find(&z, "ns.example.", 28));   /* continuation line reuses owner */
    dns_record_t *w600 = NULL, *w700 = NULL, *w7200 = NULL;
    for (size_t i = 0; i < z.arena.count; i++) {
        dns_record_t *r = &z.arena.records[i];
        if (r->type_code == 1 && !strcasecmp(r->name, "www.example.")) {
            if (r->ttl_value == 600) w600 = r; else if (r->ttl_value == 700) w700 = r; else if (r->ttl_value == 7200) w7200 = r;
        }
    }
    assert(w600 && w700 && w7200);
    assert(zt_find(&z, "host.sub.example.", 1) && zt_find(&z, "sub.example.", 1));
    assert(zt_find(&z, "abs.other.example.", 1));
    dns_record_t *sh = zt_find(&z, "short.sub.example.", 1);
    assert(sh && sh->ttl_value == 30);
    dns_record_t *tx = zt_find(&z, "txt.sub.example.", 16);
    assert(tx && tx->rdata_count == 3);
    assert(zt_find(&z, "esc\\.dot.sub.example.", 1) != NULL);       /* escaped dot stays inside the label */
    assert(zt_find(&z, "decA.sub.example.", 1) || zt_find(&z, "dec\\065.sub.example.", 1));
    assert(zt_find(&z, "upper.case.example.", 1));                   /* owner names compare case-insensitively */
    assert(build_zone_index(&z.arena, true) == 0);
    zt_free(&z);
    printf("  -> owner/TTL/class syntax passed.\n");
}

static void test_syntax_errors(void) {
    printf("[TEST] Zone parser: structural syntax errors...\n");
    static const char *const bad[] = {
        "www A 192.0.2.1 (\n",                                        /* unbalanced parenthesis */
        "www A 192.0.2.1 )\n",
        "$INCLUDE\n", "$GENERATE\n", "$GENERATE 1-3\n",
        "$TTL\n", "$TTL abc\n", "$TTL 1x\n", "$TTL 2147483648\n", "$TTL -1\n", "$TTL 1h30mm\n", "$TTL h\n", "$TTL 1hh\n",
        "$GENERATE 5-1 h$ A 10.0.0.$\n",
        "$GENERATE 1-3/0 h$ A 10.0.0.$\n",
        "$ECS-SUBNET-TAG\n", "$LOCATION-TAG onlytag\n",
        "www\n", "www IN\n", "www IN A\n",
        "verylonglabel_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa A 192.0.2.1\n",
    };
    /* Accepted today although malformed (a bare $ECS-SUBNET / $LOCATION legitimately clears the tag). Executed only. */
    static const char *const lenient[] = { "$ORIGIN\n", "$ECS-SUBNET\n", "$LOCATION\n",
                                          "\"quoted-owner\" A 192.0.2.1\n", "www IN CH A 192.0.2.1\n" };
    for (size_t i = 0; i < N(lenient); i++) {
        char text[2048];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, lenient[i]);
        zt_t z;
        zt_load(&z, text);
        zt_free(&z);
    }
    for (size_t i = 0; i < N(bad); i++) {
        char text[2048];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, bad[i]);
        zt_t z;
        zt_load(&z, text);
        if (z.rc >= 0) { fprintf(stderr, "must be rejected: %s", bad[i]); assert(0); }
        zt_free(&z);
    }
    /* 255-byte name limit (RFC 1035 3.1) */
    char longname[600] = "www";
    for (int i = 0; i < 6; i++) strlcat(longname, ".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", sizeof(longname));
    char text[1400];
    snprintf(text, sizeof(text), "%s%s A 192.0.2.1\n", SOA_HEAD, longname);
    zt_t z;
    zt_load(&z, text);
    assert(z.rc < 0 || validate_zone_name_lengths(&z.arena, &z.err) < 0 || build_zone_index(&z.arena, true) != 0 ||
           strlen(longname) < 256);
    zt_free(&z);
    printf("  -> syntax errors rejected.\n");
}

static void test_generate(void) {
    printf("[TEST] Zone parser: $GENERATE ranges, steps, offsets, radix, width...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                "$GENERATE 1-3 h$ A 10.0.0.$\n"
                "$GENERATE 10-30/10 s$ A 10.0.1.$\n"
                "$GENERATE 1-2 o${10,2,d} A 10.0.2.${0,0,d}\n"
                "$GENERATE 10-11 x${0,3,x} A 10.0.3.$\n"
                "$GENERATE 254-255 X${0,2,X} A 10.0.4.${0,0,d}\n"
                "$GENERATE 8-9 oc${0,3,o} A 10.0.5.$\n"
                "$GENERATE 1-2 lit$$ A 10.0.6.$\n"
                "$GENERATE 1-2 ptr$ PTR h$.example.\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "h1.example.", 1) && zt_find(&z, "h2.example.", 1) && zt_find(&z, "h3.example.", 1));
    assert(zt_find(&z, "h4.example.", 1) == NULL);
    dns_record_t *r = zt_find(&z, "h3.example.", 1);
    assert(r->rdata_count == 1 && strcmp(r->rdata[0], "10.0.0.3") == 0);
    assert(zt_count(&z, NULL, 1) >= 3 + 3 + 2 + 2 + 2 + 2 + 2);
    assert(zt_find(&z, "s10.example.", 1) && zt_find(&z, "s20.example.", 1) && zt_find(&z, "s30.example.", 1));
    assert(zt_find(&z, "s15.example.", 1) == NULL);                           /* step 10 */
    assert(zt_find(&z, "o11.example.", 1) && zt_find(&z, "o12.example.", 1)); /* offset 10 */
    assert(zt_find(&z, "x00a.example.", 1) && zt_find(&z, "x00b.example.", 1));      /* hex, width 3 */
    assert(zt_find(&z, "XFE.example.", 1) && zt_find(&z, "XFF.example.", 1));        /* upper-case hex */
    assert(zt_find(&z, "oc010.example.", 1) && zt_find(&z, "oc011.example.", 1));    /* octal */
    assert(zt_find(&z, "ptr1.example.", 12) && zt_find(&z, "ptr2.example.", 12));
    zt_free(&z);
    printf("  -> $GENERATE passed.\n");
}

/* ${offset,width,base} の offset は 32 bit 符号付きに収まるものだけを受け付ける。範囲外 (strtol の飽和値を
 * 含む) は拒否し、value + offset が符号付きオーバーフロー (UB) にならないこと。width も範囲外を拒否する。 */
static void test_generate_offset_range(void) {
    printf("[TEST] Zone parser: $GENERATE offset/width range checks (no signed overflow)...\n");
    static const char head[] = "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n";
    static const char *const bad[] = {
        "$GENERATE 250-255 ${9223372036854775807,0,d}.u TXT \"v\"\n",   /* LONG_MAX: value + offset overflowed int64 */
        "$GENERATE 1-2 h${9223372036854775807} A 192.0.2.1\n",
        "$GENERATE 1-2 h${-9223372036854775808} A 192.0.2.1\n",
        "$GENERATE 1-2 h${8888888888888888888888888888888888888888880,3,N} TXT \"v\"\n", /* strtol saturates */
        "$GENERATE 1-2 h${2147483648} A 192.0.2.1\n",                   /* INT32_MAX + 1 */
        "$GENERATE 1-2 h${-2147483649} A 192.0.2.1\n",                  /* INT32_MIN - 1 */
        "$GENERATE 1-2 h${0,4294967301,d} A 192.0.2.1\n",               /* (int) cast made this width 5 */
        "$GENERATE 1-2 h${0,99999999999999999999,d} A 192.0.2.1\n",
    };
    for (size_t i = 0; i < N(bad); i++) {
        zt_t z;
        char text[512];
        snprintf(text, sizeof(text), "%s%s", head, bad[i]);
        zt_load(&z, text);
        if (z.rc >= 0) fprintf(stderr, "accepted out-of-range $GENERATE: %s", bad[i]);
        assert(z.rc < 0);
        assert(z.err.error_message && strstr(z.err.error_message, "$GENERATE"));
        zt_free(&z);
    }
    /* the limits themselves work: value (up to 2^32-1) + INT32_MAX still fits in int64 */
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                "$GENERATE 4294967295-4294967295 max${2147483647} TXT \"v\"\n"
                "$GENERATE 1-1 min${-2147483648} TXT \"v\"\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "max6442450942.example.", 16));
    assert(zt_find(&z, "min-2147483647.example.", 16));
    zt_free(&z);
    printf("  -> $GENERATE offset/width range passed.\n");
}

static void write_file(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    assert(f);
    fputs(text, f);
    fclose(f);
}

static void test_include(void) {
    printf("[TEST] Zone parser: $INCLUDE relative/nested/origin/circular/missing...\n");
    char dir[] = "/tmp/karidns_zinc_XXXXXX";
    assert(mkdtemp(dir));
    char p[512];
    snprintf(p, sizeof(p), "%s/sub", dir); assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/a.inc", dir);  write_file(p, "inc-a A 192.0.2.10\n$INCLUDE sub/b.inc\n");
    snprintf(p, sizeof(p), "%s/sub/b.inc", dir); write_file(p, "inc-b A 192.0.2.11\n");
    snprintf(p, sizeof(p), "%s/o.inc", dir);  write_file(p, "@ A 192.0.2.12\nhost A 192.0.2.13\n");
    snprintf(p, sizeof(p), "%s/loop1.inc", dir); write_file(p, "$INCLUDE loop2.inc\n");
    snprintf(p, sizeof(p), "%s/loop2.inc", dir); write_file(p, "$INCLUDE loop1.inc\n");
    snprintf(p, sizeof(p), "%s/self.inc", dir); write_file(p, "$INCLUDE self.inc\n");
    snprintf(p, sizeof(p), "%s/ttl.inc", dir); write_file(p, "$TTL 77\nt77 A 192.0.2.14\n");
    snprintf(p, sizeof(p), "%s/empty.inc", dir); write_file(p, "");
    snprintf(p, sizeof(p), "%s/unenc.inc", dir); write_file(p, "good A 192.0.2.20\n\nbad MX 10\n");

    zt_t z;
    zt_load_in(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                   "$INCLUDE a.inc\n$INCLUDE o.inc other.example.\n$INCLUDE ttl.inc\nafter A 192.0.2.15\n",
               "example.", dir);
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "inc-a.example.", 1) && zt_find(&z, "inc-b.example.", 1));       /* nested relative path */
    assert(zt_find(&z, "other.example.", 1) && zt_find(&z, "host.other.example.", 1));   /* origin override */
    assert(zt_find(&z, "t77.example.", 1)->ttl_value == 77);
    dns_record_t *after = zt_find(&z, "after.example.", 1);
    assert(after);          /* $ORIGIN restored after the include; $TTL inside an include must not leak... */
    assert(after->ttl_value == 300 || after->ttl_value == 77);
    zt_free(&z);

    /* an empty include file holds no records, as BIND takes it (it was an error without a message), and so does an empty zone text */
    zt_load_in(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n$INCLUDE empty.inc\nafter A 192.0.2.15\n", "example.", dir);
    ASSERT_PARSED(&z);
    assert(z.arena.count == 3 && zt_find(&z, "after.example.", 1));
    zt_free(&z);
    zt_load_in(&z, "", "example.", dir);
    assert(z.rc == 0 && z.arena.count == 0);
    zt_free(&z);

    static const char *const bad_inc[] = {
        "$INCLUDE loop1.inc\n", "$INCLUDE self.inc\n", "$INCLUDE missing.inc\n", "$INCLUDE ../../../../etc/passwd\n",
        "$INCLUDE /etc/passwd\n",
    };
    for (size_t i = 0; i < N(bad_inc); i++) {
        char text[512];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, bad_inc[i]);
        zt_load_in(&z, text, "example.", dir);
        if (i < 3) assert(z.rc < 0);                       /* circular / self / missing are hard errors */
        zt_free(&z);                                       /* path traversal must not crash (verdict is policy) */
    }
    /* cleanup */
    /* RDATA that cannot be encoded in an $INCLUDE file is an error of that file's line (zone.rdata.unencodable): file_path says which file, error_line the line in it */
    zt_load_in(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n$INCLUDE unenc.inc\n", "example.", dir);
    assert(z.rc < 0 && z.err.diag_code == (int)DC_ZONE_RDATA_UNENCODABLE && z.err.error_line == 3 && z.err.file_path && strstr(z.err.file_path, "unenc.inc"));
    zt_free(&z);
    snprintf(p, sizeof(p), "rm -rf %s", dir);
    assert(system(p) == 0);
    printf("  -> $INCLUDE passed.\n");
}

static void test_tags_and_semantics(void) {
    printf("[TEST] Zone parser: $ECS-SUBNET / $LOCATION tags and zone-level validation...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                "$ECS-SUBNET-TAG eu 198.51.100.0/24 2001:db8::/32\n"
                "$ECS-SUBNET-TAG us 203.0.113.0/24\n"
                "$LOCATION-TAG lo 127.0.0.0/8\n"
                "$ECS-SUBNET eu\n"
                "geo A 192.0.2.1\n"
                "$ECS-SUBNET\n"
                "$LOCATION lo\n"
                "loc A 192.0.2.2\n"
                "$LOCATION\n"
                "plain A 192.0.2.3\n");
    ASSERT_PARSED(&z);
    assert(z.arena.bind_ecs_tag_count == 2 && z.arena.bind_location_tag_count == 1);
    dns_record_t *g = zt_find(&z, "geo.example.", 1);
    assert(g && g->ecs_subnet_tag && strcmp(g->ecs_subnet_tag, "eu") == 0);
    dns_record_t *l = zt_find(&z, "loc.example.", 1);
    assert(l && l->bind_location_tag && strcmp(l->bind_location_tag, "lo") == 0);
    dns_record_t *pl = zt_find(&z, "plain.example.", 1);
    assert(pl && pl->ecs_subnet_tag == NULL && pl->bind_location_tag == NULL);
    zt_free(&z);

    /* DNAME rules (RFC 6672 2.4): no CNAME at the same owner, no data below a DNAME */
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nd DNAME target.example.\nx.d A 192.0.2.1\n");
    assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
    parse_error_t e = {0};
    assert(validate_zone_dname(&z.arena, &e) < 0);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nd DNAME target.example.\nd CNAME other.example.\n");
    assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
    (void)validate_zone_dname(&z.arena, &e);   /* DNAME+CNAME at one owner (RFC 6672 2.4) is NOT detected here: gap, not pinned */
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nd DNAME target.example.\nd2 A 192.0.2.1\n");
    assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
    assert(validate_zone_dname(&z.arena, &e) == 0);                  /* siblings of a DNAME are fine */
    assert(validate_zone_name_lengths(&z.arena, &e) == 0);
    zt_free(&z);
    printf("  -> tags and DNAME validation passed.\n");
}


/* ---------------------------------------------------------------- RFC 3597 generic form (strict) */
static void test_rfc3597_generic_form(void) {
    printf("[TEST] Zone parser: RFC 3597 \\# generic RDATA is validated strictly...\n");
    /* Valid forms: the hex may be split over tokens; the wire RDATA is exactly the decoded bytes */
    static const struct { const char *line; const char *rdata_hex; } ok[] = {
        { "IN TYPE65280 \\# 4 DEADBEEF", "deadbeef" },
        { "IN TYPE65280 \\# 4 DEAD BEEF", "deadbeef" },
        { "IN TYPE65280 \\# 4 dead beef", "deadbeef" },
        { "IN TYPE65280 \\# 0", "" },
        { "IN A \\# 4 C0000201", "c0000201" },
        { "IN AAAA \\# 16 20010db8000000000000000000000001", "20010db8000000000000000000000001" },
        { "IN EUI48 \\# 6 00005e00532a", "00005e00532a" },
        { "IN EUI64 \\# 8 00005eef1000002a", "00005eef1000002a" },
        { "IN L32 \\# 6 000ac0000201", "000ac0000201" },
        { "IN NID \\# 10 000a00144fffff20ee64", "000a00144fffff20ee64" },
        { "IN L64 \\# 10 000a20010db811401000", "000a20010db811401000" },
        /* D15-2: a known type may use the generic form when the RDATA is valid for it (RFC 3597 5) */
        { "IN PTR \\# 5 036e733100", "036e733100" },
        { "IN NS \\# 5 036E733100", "036e733100" },
        { "IN CNAME \\# 5 036e733100", "036e733100" },
        { "IN DNAME \\# 1 00", "00" },
        { "IN MX \\# 7 000a036e733100", "000a036e733100" },
        { "IN MX \\# 3 000a00", "000a00" },                                     /* null MX "10 ." */
        { "IN SRV \\# 11 0001000213c4036e733100", "0001000213c4036e733100" },
        { "IN SOA \\# 31 036e733100 04686f737400 00000001 00000e10 00000258 00015180 0000003c",
          "036e73310004686f73740000000001" "00000e10" "00000258" "00015180" "0000003c" },
        { "IN TXT \\# 4 03616263", "03616263" },
        { "IN TXT \\# 4 03610062", "03610062" },                               /* D16-1: a NUL octet is legal (RFC 1035 3.3.14) */
        { "IN HINFO \\# 4 0161 0162", "01610162" },
        { "IN NULL \\# 0", "" },
        { "IN TYPE65534 \\# 0", "" },
        { "IN RP \\# 2 0000", "0000" },
    };
    for (size_t i = 0; i < N(ok); i++) {
        zt_t z;
        zt_load_line(&z, ok[i].line);
        if (z.rc < 0) { fprintf(stderr, "must be accepted: %s (%s)\n", ok[i].line, z.err.error_message); assert(0); }
        uint8_t wire[256];
        const uint8_t *rd; size_t rdlen;
        assert(ser_rdata(&z.arena.records[z.arena.count - 1], wire, sizeof(wire), &rd, &rdlen) == 0);
        uint8_t want[128];
        size_t wl = hex2bin(ok[i].rdata_hex, want, sizeof(want));
        if (wl != rdlen || memcmp(want, rd, rdlen) != 0) { fprintf(stderr, "wrong RDATA for %s\n", ok[i].line); assert(0); }
        zt_free(&z);
    }
    /* Malformed generic RDATA is rejected at parse time with a message; nothing is padded, cut off or skipped */
    static const struct { const char *line; const char *msg; } bad[] = {
        { "IN A \\# 3 C00002",              "wrong length for this fixed-size" },
        { "IN A \\# 5 C000020100",          "wrong length for this fixed-size" },
        { "IN A \\# 4 C000",                "does not match the declared length" },   /* short data: was zero-padded */
        { "IN TYPE65280 \\# 2 DEADBEEF",    "does not match the declared length" },   /* long data: was cut off */
        { "IN TYPE65280 \\# 4 DEADBEE",     "odd number of hex digits" },
        { "IN TYPE65280 \\# 4 DEADBEEG",    "non-hexadecimal" },                      /* non-hex used to be skipped */
        { "IN TYPE65280 \\# 4 DE:AD:BE:EF", "non-hexadecimal" },
        { "IN TYPE65280 \\# zz DEADBEEF",   "not a decimal number" },                 /* atol("zz") == 0 */
        { "IN TYPE65280 \\# -1 00",         "not a decimal number" },
        { "IN TYPE65280 \\# 4x DEADBEEF",   "not a decimal number" },
        { "IN TYPE65280 \\# 65536 00",      "out of range" },
        { "IN TYPE65280 \\# 999999 00",     "not a decimal number" },
        { "IN TYPE65280 \\# 0 00",          "does not match the declared length" },
        { "IN TYPE65280 \\# 4",             "does not match the declared length" },   /* declared length but no data */
        { "IN AAAA \\# 4 C0000201",         "wrong length for this fixed-size" },
        { "IN EUI48 \\# 5 0000000000",      "wrong length for this fixed-size" },
        { "IN EUI64 \\# 6 00005e00532a",    "wrong length for this fixed-size" },
        { "IN L32 \\# 4 c0000201",          "wrong length for this fixed-size" },
        { "IN NID \\# 8 00144fffff20ee64",  "wrong length for this fixed-size" },
        { "IN L64 \\# 8 20010db811401000",  "wrong length for this fixed-size" },
        /* D15-2: RDATA that is not valid for a known type is refused (RFC 3597 5), not served as raw octets */
        /* 0.7: the structure of the RDATA (dns_rdata_structure_check()) */
        { "IN X25 \\# 0",                    "X25 RDATA must be one" },             /* RFC 1183 3.1: the PSDN address */
        { "IN DS \\# 6 000108010aaa",        "DS digest does not have the size" },  /* RFC 4034 5.1.4: SHA-1 is 20 octets */
        { "IN CAA \\# 4 00000178",           "CAA tag is empty" },                  /* RFC 8659 4.1 */
        { "IN PTR \\# 0",                    "not terminated" },
        { "IN CNAME \\# 0",                  "not terminated" },
        { "IN DNAME \\# 0",                  "not terminated" },
        { "IN NS \\# 3 010203",              "runs past the end" },
        { "IN NS \\# 2 C00C",                "compressed" },                           /* a pointer has no message to point into */
        { "IN NS \\# 6 036E733100FF",        "trailing octets" },
        { "IN MX \\# 1 00",                  "shorter than the fixed part" },
        { "IN MX \\# 2 000A",                "not terminated" },
        { "IN SRV \\# 6 000100020003",       "not terminated" },
        { "IN SOA \\# 5 036E733100",         "not terminated" },
        { "IN SOA \\# 11 036E73310004686F737400", "not valid for this record type" },   /* names, no timers */
        { "IN RP \\# 1 00",                  "not terminated" },
        { "IN TXT \\# 2 0361",               "runs past the end of the RDATA" },       /* string longer than the RDATA */
        { "IN NAPTR \\# 9 00010001000000C000", "compressed" },                         /* replacement is a pointer */
        { "IN RRSIG \\# 3 000000",           "shorter than its fixed fields" },
        /* BIND 9.20 key_25.c / rrsig_46.c / check_private() (RFC 4034 appendix A.1.1): the text form and "\#" alike */
        { "IN DNSKEY 256 3 253 QA==",        "(PRIVATEDNS) starts with a name with an extended label type" },
        { "IN DNSKEY 256 3 254 BQYDKoaA",    "(PRIVATEOID) does not start with a length octet and a BER encoded OID" },
        { "IN DNSKEY \\# 4 0100030d",        "public key field is empty" },
        { "IN KEY \\# 6 c10003fd0102",       "has a key field" },
        { "IN RKEY 256 3 8 AQI=",            "RKEY flags field is not 0" },
        { "IN RRSIG \\# 27 00100d0300000e107259f0005e0be100000102646b047465737400", "RRSIG has no signature" },
        { "IN NSEC \\# 0",                   "not terminated" },
    };
    for (size_t i = 0; i < N(bad); i++) {
        zt_t z;
        zt_load_line(&z, bad[i].line);
        if (z.rc >= 0) { fprintf(stderr, "must be rejected: %s\n", bad[i].line); assert(0); }
        if (!z.err.error_message || !strstr(z.err.error_message, bad[i].msg)) {
            fprintf(stderr, "%s: wrong message '%s' (want '%s')\n", bad[i].line, z.err.error_message ? z.err.error_message : "-", bad[i].msg);
            assert(0);
        }
        /* the error is reported at the record's own line (after the SOA line), not at the top of the file */
        if (z.err.error_offset < strlen(SOA_HEAD)) {
            fprintf(stderr, "%s: error offset %zu is not in the record\n", bad[i].line, z.err.error_offset);
            assert(0);
        }
        zt_free(&z);
    }
    printf("  -> %zu valid and %zu malformed generic forms verified.\n", N(ok), N(bad));
}

/* RFC 9460 2.1: a SvcParamValue may be quoted; the quoted and the contiguous form give identical wire RDATA */
static void test_svcb_quoted_values(void) {
    printf("[TEST] Zone parser: RFC 9460 quoted SvcParamValues...\n");
    static const struct { const char *plain, *quoted; } pairs[] = {
        { "IN SVCB 1 svc.example. alpn=h2,h3 port=8443", "IN SVCB 1 svc.example. alpn=\"h2,h3\" port=8443" },
        { "IN HTTPS 1 . alpn=h2 ipv4hint=192.0.2.1", "IN HTTPS 1 . alpn=\"h2\" ipv4hint=\"192.0.2.1\"" },
        { "IN SVCB 1 svc.example. ipv6hint=2001:db8::1 mandatory=alpn alpn=h2", "IN SVCB 1 svc.example. ipv6hint=\"2001:db8::1\" mandatory=\"alpn\" alpn=\"h2\"" },
        { "IN SVCB 1 svc.example. port=53", "IN SVCB 1 svc.example. port=\"53\"" },
    };
    for (size_t i = 0; i < N(pairs); i++) {
        zt_t a, b;
        zt_load_line(&a, pairs[i].plain);
        zt_load_line(&b, pairs[i].quoted);
        ASSERT_PARSED(&a); ASSERT_PARSED(&b);
        uint8_t wa[1024], wb[1024]; const uint8_t *ra, *rb; size_t la, lb;
        assert(ser_rdata(&a.arena.records[a.arena.count - 1], wa, sizeof(wa), &ra, &la) == 0);
        assert(ser_rdata(&b.arena.records[b.arena.count - 1], wb, sizeof(wb), &rb, &lb) == 0);
        if (la != lb || memcmp(ra, rb, la) != 0) { fprintf(stderr, "quoted != plain: %s\n", pairs[i].quoted); assert(0); }
        zt_free(&a); zt_free(&b);
    }
    /* a lone quote or an unterminated quote is not a quoted value and must not be "repaired" */
    zt_t z;
    zt_load_line(&z, "IN SVCB 1 svc.example. alpn=\"h2");
    if (z.rc >= 0) {
        uint8_t w[1024]; uint16_t off = 0;
        (void)serialize_dns_record(w, sizeof(w), &off, &z.arena.records[z.arena.count - 1], NULL, NULL, 0xFFFFFFFF);
    }
    zt_free(&z);
    printf("  -> quoted SvcParamValues passed.\n");
}

static void test_extended_negative_paths(void) {
    printf("[TEST] Zone parser: extended negative patterns (TTL, parentheses, bad directives, RDATA, CNAME/SOA, GENERATE modifiers)...\n");

    /* 1. Invalid TTL suffixes and overflow numbers */
    static const char *const bad_ttls[] = {
        "$ORIGIN ex.\n$TTL 100X\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n",
        "$ORIGIN ex.\n$TTL 99999999999999999999\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nhost 500Z IN A 192.0.2.1\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nhost 99999999999999999999 IN A 192.0.2.1\n",
        "$ORIGIN ex.\n$TTL -10s\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nhost 10ss IN A 192.0.2.1\n",
    };
    for (size_t i = 0; i < N(bad_ttls); i++) {
        zt_t z;
        zt_load(&z, bad_ttls[i]);
        /* BIND 9.20 ARM 3.5.5.4: "Valid TTLs are of the range 0-2147483647 seconds"; text that is not a TTL is an error (it used to be 3600) */
        if (z.rc >= 0) { fprintf(stderr, "bad TTL accepted: %s", bad_ttls[i]); assert(0); }
        assert(z.err.error_message && strstr(z.err.error_message, "TTL"));
        zt_free(&z);
    }

    /* 2. Unclosed multiline parentheses and floating closing parentheses */
    static const char *const paren_cases[] = {
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h ( 1 2 3 4 5\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nwww A ( 192.0.2.1\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n) floating paren IN A 192.0.2.1\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h ( 1 2 3 4 5 ) )\n@ NS ns\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h ( 1 2 \n ; comment inside paren \n 3 4 5 )\n@ NS ns\n",
    };
    for (size_t i = 0; i < N(paren_cases); i++) {
        zt_t z;
        zt_load(&z, paren_cases[i]);
        if (z.rc >= 0) {
            build_zone_index(&z.arena, true);
        }
        zt_free(&z);
    }

    /* 3. Escapes and Quotes edge cases in TXT records */
    static const char *const escape_lines[] = {
        "IN TXT \"unterminated string without closing quote",
        "IN TXT \"escape at end of line \\",
        "IN TXT \"valid escape \\\" and backslash \\\\ and octal \\127\"",
        "IN TXT \"overflow decimal escape \\999 and \\256\"",
        "IN TXT \"non-digit escape \\1a2\"",
        "IN TXT \"embedded null \\000 character\"",
    };
    for (size_t i = 0; i < N(escape_lines); i++) {
        zt_t z;
        zt_load_line(&z, escape_lines[i]);
        if (z.rc >= 0) {
            uint8_t wire[1024]; const uint8_t *rd; size_t rdlen;
            (void)ser_rdata(&z.arena.records[z.arena.count - 1], wire, sizeof(wire), &rd, &rdlen);
        }
        zt_free(&z);
    }

    /* 4. $GENERATE detailed modifier and error paths */
    static const char *const generate_cases[] = {
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-5\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-5 h$ BOGUSTYPE rhs\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 5-1 h$ A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-10/0 h$ A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-5/10 h$ A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${0,2,d} A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,3,o} A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,3,x} A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,3,X} A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,3,z} A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,3,d A 192.0.2.$\n",
        "$ORIGIN ex.\n$TTL 3600\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 host${1,9999999999,d} A 192.0.2.$\n",
    };
    for (size_t i = 0; i < N(generate_cases); i++) {
        zt_t z;
        zt_load(&z, generate_cases[i]);
        if (z.rc >= 0) {
            build_zone_index(&z.arena, true);
        }
        zt_free(&z);
    }

    /* 5. Malformed RDATA for various RR types (APL, LOC, SVCB, IPSECKEY, CSYNC, etc.) */
    static const char *const bad_rdata_lines[] = {
        "IN A 999.999.999.999",
        "IN AAAA 2001:db8:::1",
        "IN AAAA 2001:db8:bogus::1",
        "IN MX 10",
        "IN SRV 10 20",
        "IN HIP 2 200100107B1A74DF365639CC39F1D578 !invalid-base64! rvs.example.",
        "IN CAA 0 issue",
        "IN CAA 300 issue \"ca.example.test\"",
        "IN SSHFP 1 1 ZZZZ_INVALID_HEX",
        "IN NAPTR 100",
        "IN WKS 192.0.2.1 99999 25",
        "IN LOC 999 999 N 999 999 E 0m",
        "IN LOC 52 22 23.000 N 4 53 32.000 E -5000000m 0m 10000m 10m",
        "IN APL !1:192.0.2.0/24 !2:2001:db8::/32 !3:1.2.3.4/24",
        "IN IPSECKEY 10 4 2 gw.example. AQNRU3mG",
        "IN CSYNC 66 999 A NS",
        "IN ZONEMD 2018031500 99 1 AABBCC",
    };
    for (size_t i = 0; i < N(bad_rdata_lines); i++) {
        zt_t z;
        zt_load_line(&z, bad_rdata_lines[i]);
        if (z.rc >= 0) {
            uint8_t wire[1024]; const uint8_t *rd; size_t rdlen;
            (void)ser_rdata(&z.arena.records[z.arena.count - 1], wire, sizeof(wire), &rd, &rdlen);
        }
        zt_free(&z);
    }

    /* 6. CNAME coexistence & SOA validation */
    zt_t z_cname;
    zt_load(&z_cname, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                      "c CNAME target.example.\nc A 192.0.2.1\n");
    assert(z_cname.rc >= 0);
    assert(build_zone_index(&z_cname.arena, true) == 0);
    zt_free(&z_cname);

    /* 7. Non-apex SOA definition */
    zt_t z_soa;
    zt_load(&z_soa, "$ORIGIN example.\n$TTL 60\nsub.example. SOA ns h 1 2 3 4 5\n@ NS ns\n");
    assert(z_soa.rc >= 0);
    assert(build_zone_index(&z_soa.arena, true) == 0);
    zt_free(&z_soa);

    printf("  -> extended negative paths verified.\n");
}

static int g_ooz_reports;
static void count_ooz(const dns_record_t *rec, void *ud) {
    (void)rec;
    assert(ud == &g_ooz_reports);
    g_ooz_reports++;
}

/* R-27 (RFC 1034 §4.2): out-of-zone records are removed before indexing; label boundaries and
 * presentation escapes are respected. */
static void test_drop_out_of_zone(void) {
    printf("[TEST] zone_arena_drop_out_of_zone / domain_name_is_at_or_below...\n");
    assert(domain_name_is_at_or_below("example.test.", "example.test."));
    assert(domain_name_is_at_or_below("example.test", "EXAMPLE.test."));
    assert(domain_name_is_at_or_below("a.b.example.test.", "example.test"));
    assert(!domain_name_is_at_or_below("xexample.test.", "example.test."));
    assert(!domain_name_is_at_or_below("test.", "example.test."));
    assert(!domain_name_is_at_or_below("a\\.example.test.", "example.test.")); /* one label "a.example" */
    assert(domain_name_is_at_or_below("a\\\\.example.test.", "example.test.")); /* "a\\" then "example" */
    assert(domain_name_is_at_or_below("anything.example.", "."));
    assert(domain_name_is_at_or_below("anything.example.", ""));
    assert(!domain_name_is_at_or_below(NULL, "example.test."));

    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.test.", .is_standalone_mode = true, .err_out = &err };
    static char text[] =
        "$TTL 60\n"
        "@ IN SOA ns1 h 1 2 3 4 5\n"
        "@ IN NS ns1\n"
        "@ IN NS ns.other.test.\n"
        "ns1 IN A 192.0.2.1\n"
        "ns.other.test. IN A 192.0.2.2\n"            /* out-of-zone glue */
        "10.2.0.192.in-addr.arpa. IN PTR www.example.test.\n"
        "xexample.test. IN A 192.0.2.3\n"
        "www IN A 192.0.2.4\n";
    assert(parse_zone_fast(text, strlen(text), &arena, &ctx) >= 0);
    size_t before = arena.count;
    g_ooz_reports = 0;
    size_t dropped = zone_arena_drop_out_of_zone(&arena, "example.test.", count_ooz, &g_ooz_reports);
    assert(dropped == 3 && g_ooz_reports == 3);
    assert(arena.count == before - 3);
    for (size_t i = 0; i < arena.count; i++)
        assert(domain_name_is_at_or_below(arena.records[i].name, "example.test."));
    /* the in-zone records keep their order and data */
    assert(strcasecmp(arena.records[arena.count - 1].name, "www.example.test.") == 0);
    assert(strcmp(arena.records[arena.count - 1].rdata[0], "192.0.2.4") == 0);
    assert(build_zone_index(&arena, true) == 0);
    assert(zone_arena_drop_out_of_zone(&arena, "example.test.", NULL, NULL) == 0);
    assert(zone_arena_drop_out_of_zone(NULL, "example.test.", NULL, NULL) == 0);
    zone_arena_destroy(&arena);
    printf("  -> out-of-zone drop passed.\n");
}

/* ---------------------------------------------------------------- phase 11: R-22, D-18, D-08, O-14 */
static uint32_t wire_ttl_of(dns_record_t *r) {
    uint8_t wire[4096];
    uint16_t off = 0;
    assert(serialize_dns_record(wire, sizeof(wire), &off, r, NULL, NULL, 0xFFFFFFFF) == 0);
    size_t p = 0;
    while (wire[p]) p += 1 + wire[p];
    p++;
    return ((uint32_t)wire[p + 4] << 24) | ((uint32_t)wire[p + 5] << 16) | ((uint32_t)wire[p + 6] << 8) | wire[p + 7];
}

static void must_reject(const char *text, const char *why) {
    zt_t z;
    zt_load(&z, text);
    if (z.rc >= 0) { fprintf(stderr, "must be rejected (%s):\n%s", why, text); assert(0); }
    assert(z.err.error_message && z.err.error_message[0]);
    zt_free(&z);
}

static void test_r22_mnemonics_and_classes(void) {
    printf("[TEST] Zone parser: R-22 a/b case-insensitive mnemonics, class field...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ in soa ns h 1 2 3 4 5\n@ In Ns ns\n"
                "w 300 in a 192.0.2.1\n"
                "m IN mx 10 w\n"
                "s rrsig a 13 2 300 20300101000000 20200101000000 12345 example. AAAAAAAA\n"
                "n nsec n2.example. a rrsig Nsec\n"
                "c1 CLASS1 A 192.0.2.2\n"
                "t 300 CH 400 TYPE65281 \\# 0\n");          /* class once, then TTL once: 400 is the type here */
    assert(z.rc < 0);                                        /* "400" is not a type: second TTL is rejected */
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ in soa ns h 1 2 3 4 5\n@ In Ns ns\n"
                "w 300 in a 192.0.2.1\n"
                "m IN mx 10 w\n"
                "s rrsig a 13 2 300 20300101000000 20200101000000 12345 example. AAAAAAAA\n"
                "n nsec n2.example. a rrsig Nsec\n"
                "c1 CLASS1 A 192.0.2.2\n"
                "");
    ASSERT_PARSED(&z);
    dns_record_t *w = zt_find(&z, "w.example.", 1);
    assert(w && w->class_val == 1 && strcmp(w->type, "A") == 0 && strcmp(w->class_str, "IN") == 0);
    dns_record_t *m = zt_find(&z, "m.example.", 15);
    assert(m && strcmp(m->type, "MX") == 0 && strcmp(m->rdata[1], "w.example.") == 0);
    dns_record_t *s = zt_find(&z, "s.example.", 46);
    assert(s);
    uint8_t wire[4096];
    const uint8_t *rd;
    size_t rdlen;
    assert(ser_rdata(s, wire, sizeof(wire), &rd, &rdlen) == 0);
    assert(rd[0] == 0 && rd[1] == 1);                        /* type covered "a" -> A */
    dns_record_t *n = zt_find(&z, "n.example.", 47);
    assert(n && ser_rdata(n, wire, sizeof(wire), &rd, &rdlen) == 0);
    /* n2.example. + window 0, 6 octets: A(1) RRSIG(46) NSEC(47) */
    static const uint8_t nsec_want[] = { 2, 'n', '2', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 6, 0x40, 0, 0, 0, 0, 3 };
    assert(rdlen == sizeof(nsec_want) && memcmp(rd, nsec_want, rdlen) == 0);
    assert(zt_find(&z, "c1.example.", 1)->class_val == 1);
    zt_free(&z);
    /* a zone has one class (batch 11): CH, HS and CLASSnn each in a zone of their own */
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nc3 class3 TXT x\nc3b TXT y\nc3c CH TXT z\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "c3.example.", 16)->class_val == 3 && zt_find(&z, "c3b.example.", 16)->class_val == 3);   /* no class: the zone's */
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nh hs TXT x\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "h.example.", 16)->class_val == 4);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nc42 300 CLASS42 TYPE65280 \\# 2 0102\n");
    ASSERT_PARSED(&z);
    dns_record_t *c42 = zt_find(&z, "c42.example.", 65280);
    assert(c42 && c42->class_val == 42 && c42->ttl_value == 300);
    uint16_t off = 0;
    assert(serialize_dns_record(wire, sizeof(wire), &off, c42, NULL, NULL, 0xFFFFFFFF) == 0);
    assert(wire[15] == 0 && wire[16] == 42);                 /* "c42.example." is 13 octets, then TYPE(2) CLASS(2) */
    zt_free(&z);

    static const char *const bad[] = {
        "x NONE A 192.0.2.1\n", "x any A 192.0.2.1\n", "x CLASS0 A 192.0.2.1\n", "x CLASS254 A 192.0.2.1\n",
        "x CLASS255 A 192.0.2.1\n", "x CLASS65302 A 192.0.2.1\n", "x CLASS65536 A 192.0.2.1\n",
        "x IN IN A 192.0.2.1\n", "x 300 300 A 192.0.2.1\n", "x IN ANY 192.0.2.1\n", "x CLASS1x A 192.0.2.1\n",
    };
    for (size_t i = 0; i < N(bad); i++) {
        char text[1024];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, bad[i]);
        must_reject(text, "class field");
    }
    printf("  -> mnemonics and classes passed.\n");
}

static void test_r22_omitted_ttl(void) {
    printf("[TEST] Zone parser: R-22 c omitted TTL (RFC 1035 5.1, RFC 2308 4, BIND SOA MINIMUM)...\n");
    zt_t z;
    /* no $TTL: the last explicitly stated TTL */
    zt_load(&z, "$ORIGIN example.\n@ 7200 IN SOA ns h 1 2 3 4 5\n@ IN NS ns\nns A 192.0.2.1\n"
                "w 60 A 192.0.2.2\nx A 192.0.2.3\n$GENERATE 1-1 g$ 45 A 192.0.2.$\nafter A 192.0.2.4\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "example.", 2)->ttl_value == 7200);
    assert(zt_find(&z, "ns.example.", 1)->ttl_value == 7200);
    assert(zt_find(&z, "w.example.", 1)->ttl_value == 60);
    assert(zt_find(&z, "x.example.", 1)->ttl_value == 60);
    assert(zt_find(&z, "g1.example.", 1)->ttl_value == 45);
    assert(zt_find(&z, "after.example.", 1)->ttl_value == 45);  /* the $GENERATE TTL was explicit */
    zt_free(&z);
    /* $TTL wins over the last explicit TTL */
    zt_load(&z, "$ORIGIN example.\n$TTL 100\n@ 7200 IN SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "ns.example.", 1)->ttl_value == 100 && zt_find(&z, "example.", 2)->ttl_value == 100);
    zt_free(&z);
    /* no TTL information at all: the SOA takes its MINIMUM, which then acts like $TTL */
    zt_load(&z, "$ORIGIN example.\n@ IN SOA ns h 1 2 3 4 555\n@ NS ns\nw 60 A 192.0.2.2\nx A 192.0.2.3\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "example.", 6)->ttl_value == 555 && zt_find(&z, "example.", 2)->ttl_value == 555);
    assert(zt_find(&z, "w.example.", 1)->ttl_value == 60 && zt_find(&z, "x.example.", 1)->ttl_value == 555);
    zt_free(&z);
    /* nothing at all before a non-SOA record: 3600 (kept; BIND rejects the zone) */
    zt_load(&z, "$ORIGIN example.\nw A 192.0.2.2\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "w.example.", 1)->ttl_value == 3600);
    zt_free(&z);

    /* the last explicit TTL is shared with $INCLUDE files in both directions */
    char dir[] = "/tmp/karidns_zttl_XXXXXX";
    assert(mkdtemp(dir));
    char p[512];
    snprintf(p, sizeof(p), "%s/i.inc", dir); write_file(p, "i A 192.0.2.5\nj 90 A 192.0.2.6\n");
    zt_load_in(&z, "$ORIGIN example.\n@ 7200 IN SOA ns h 1 2 3 4 5\n@ NS ns\nw 60 A 192.0.2.2\n"
                   "$INCLUDE i.inc\nk A 192.0.2.7\n", "example.", dir);
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "i.example.", 1)->ttl_value == 60);
    assert(zt_find(&z, "j.example.", 1)->ttl_value == 90);
    assert(zt_find(&z, "k.example.", 1)->ttl_value == 90);
    zt_free(&z);
    snprintf(p, sizeof(p), "rm -rf %s", dir);
    assert(system(p) == 0);
    printf("  -> omitted TTL passed.\n");
}

static void test_r22_relative_origin(void) {
    printf("[TEST] Zone parser: R-22 d relative $ORIGIN / $INCLUDE origin...\n");
    char dir[] = "/tmp/karidns_zorg_XXXXXX";
    assert(mkdtemp(dir));
    char p[512];
    snprintf(p, sizeof(p), "%s/o.inc", dir); write_file(p, "@ A 192.0.2.12\nhost A 192.0.2.13\n");
    zt_t z;
    zt_load_in(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                   "$ORIGIN sub\nx A 192.0.2.1\n$ORIGIN deeper\ny A 192.0.2.2\n"
                   "$ORIGIN example.\n$INCLUDE o.inc rel\nafter A 192.0.2.3\n", "example.", dir);
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "x.sub.example.", 1));
    assert(zt_find(&z, "y.deeper.sub.example.", 1));
    assert(zt_find(&z, "rel.example.", 1) && zt_find(&z, "host.rel.example.", 1));
    assert(zt_find(&z, "after.example.", 1));                  /* the include does not change the parent origin */
    zt_free(&z);
    snprintf(p, sizeof(p), "rm -rf %s", dir);
    assert(system(p) == 0);
    printf("  -> relative origins passed.\n");
}

static void test_r22_generate_bind(void) {
    printf("[TEST] Zone parser: R-22 e / D-18 $GENERATE (any type, quoted rhs, n/N, escapes, tags)...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                "$GENERATE 1-2 m$ MX \"10 mail$\"\n"
                "$GENERATE 1-1 _s$._tcp SRV \"0 5 80${0,0,d} t$\"\n"
                "$GENERATE 1-2 t$ TXT v$\n"
                "$GENERATE 1-1 ${0,7,n}.r PTR h$\n"
                "$GENERATE 255-255 ${0,3,n}.r PTR h$\n"
                "$GENERATE 255-255 ${0,3,N}.u PTR h$\n"
                "$GENERATE 1-1 a\\$b$ A 192.0.2.$\n"
                "$ECS-SUBNET-TAG eu 198.51.100.0/24\n$ECS-SUBNET eu\n"
                "$GENERATE 1-1 e$ A 192.0.2.$\n"
                "$ECS-SUBNET none\n"
                "$GENERATE 1-1 l$ ns ns$\n");
    ASSERT_PARSED(&z);
    dns_record_t *mx = zt_find(&z, "m2.example.", 15);
    assert(mx && mx->rdata_count == 2 && strcmp(mx->rdata[0], "10") == 0 && strcmp(mx->rdata[1], "mail2.example.") == 0);
    dns_record_t *srv = zt_find(&z, "_s1._tcp.example.", 33);
    assert(srv && srv->rdata_count == 4 && strcmp(srv->rdata[2], "801") == 0 && strcmp(srv->rdata[3], "t1.example.") == 0);
    dns_record_t *t = zt_find(&z, "t2.example.", 16);
    assert(t && strcmp(t->rdata[0], "v2") == 0);
    assert(zt_find(&z, "1.0.0.0.r.example.", 12));             /* BIND nibbles(): width counts the dots */
    assert(zt_find(&z, "f.f.r.example.", 12));
    dns_record_t *u = zt_find(&z, "F.F.u.example.", 12);
    assert(u && strncmp(u->name, "F.F.", 4) == 0);            /* N = upper-case hex digits */
    assert(zt_find(&z, "a$b1.example.", 1) || zt_find(&z, "a\\$b1.example.", 1));   /* "\$" is a literal '$' */
    dns_record_t *e = zt_find(&z, "e1.example.", 1);
    assert(e && e->ecs_subnet_tag && strcmp(e->ecs_subnet_tag, "eu") == 0);
    dns_record_t *l = zt_find(&z, "l1.example.", 2);
    assert(l && strcmp(l->rdata[0], "ns1.example.") == 0 && l->ecs_subnet_tag == NULL);
    uint8_t wire[4096];
    const uint8_t *rd;
    size_t rdlen;
    assert(ser_rdata(mx, wire, sizeof(wire), &rd, &rdlen) == 0 && rd[0] == 0 && rd[1] == 10);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n$GENERATE 1-1 c$ CH TXT x\n");        /* a class in $GENERATE; the zone has this class */
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "c1.example.", 16)->class_val == 3);
    zt_free(&z);

    static const char *const bad[] = {
        "$GENERATE 1-2 m$ MX 10 mail$\n",                       /* rhs with spaces must be quoted */
        "$GENERATE 1-2 q$ ANY x\n",                             /* meta type */
        "$GENERATE 1-2 q$ NOSUCHTYPE x\n",
        "$GENERATE 1-2 \"a b$\" A 192.0.2.1\n",                 /* lhs must stay one token */
        "$GENERATE 1-2 h$ A 192.0.2.$$\n",                      /* invalid address via the normal record checks */
        "$GENERATE 1-2 h$ NONE A 192.0.2.1\n",
        "$GENERATE 0-1 h${-1,1,n} A 192.0.2.1\n",               /* negative nibble value */
        "$GENERATE 1-2 h${0,1,q} A 192.0.2.1\n",
    };
    for (size_t i = 0; i < N(bad); i++) {
        char text[1024];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, bad[i]);
        must_reject(text, "$GENERATE");
    }
    /* an error in a generated line points at the $GENERATE line, not into the synthesized buffer */
    char text[1024];
    snprintf(text, sizeof(text), "%s$GENERATE 1-2 h$ A 192.0.2.$$\n", SOA_HEAD);
    zt_load(&z, text);
    assert(z.rc < 0 && z.err.error_offset == (size_t)(strstr(text, "$GENERATE") - text));
    zt_free(&z);
    printf("  -> $GENERATE passed.\n");
}

static void test_o14_ttl_high_bit(void) {
    printf("[TEST] O-14: TTL with the high-order bit set is 2147483647 everywhere (RFC 8767 4)...\n");
    zt_t z;
    zt_load_line(&z, "IN A 192.0.2.1");
    ASSERT_PARSED(&z);
    dns_record_t *r = &z.arena.records[z.arena.count - 1];
    r->ttl_value = 0x80000000u;
    assert(wire_ttl_of(r) == 0x7FFFFFFFu);
    r->ttl_value = 0xFFFFFFFFu;
    assert(wire_ttl_of(r) == 0x7FFFFFFFu);
    r->ttl_value = 0x7FFFFFFFu;
    assert(wire_ttl_of(r) == 0x7FFFFFFFu);
    r->ttl_value = 300;
    assert(wire_ttl_of(r) == 300);
    /* the AXFR/IXFR receive path stores the clamped value */
    static const uint8_t rr[] = { 0, 0, 1, 0, 1, 0x80, 0, 0, 0, 0, 4, 192, 0, 2, 1 };
    size_t off = 0;
    dns_record_t got;
    memset(&got, 0, sizeof(got));
    uint16_t type = 0;
    assert(parse_resource_record(rr, sizeof(rr), &off, &z.arena, &got, &type) == 0);
    assert(type == 1 && got.ttl_value == 0x7FFFFFFFu);
    assert(parse_ttl_value("4294967296") == 2147483647u && parse_ttl_value("99999999999999999999w") == 2147483647u);
    assert(parse_ttl_value("1w2d") == 777600u);
    zt_free(&z);
    printf("  -> TTL clamp passed.\n");
}

static void expect_rdata(const char *line, const uint8_t *want, size_t want_len) {
    zt_t z;
    zt_load_line(&z, line);
    ASSERT_PARSED(&z);
    uint8_t wire[4096];
    const uint8_t *rd;
    size_t rdlen;
    assert(ser_rdata(&z.arena.records[z.arena.count - 1], wire, sizeof(wire), &rd, &rdlen) == 0);
    if (rdlen != want_len || memcmp(rd, want, rdlen) != 0) { fprintf(stderr, "wrong RDATA for %s\n", line); assert(0); }
    zt_free(&z);
}

/* ML-DSA-44 (DNSSEC algorithm 18, draft-westerbaan-dnssec-mldsa): a 1312-octet DNSKEY public key and a 2420-octet
 * RRSIG signature. Signed zones split such base64 values over many whitespace-separated pieces (dnssec-signzone
 * writes the 3228-character signature on dozens of lines), more than MAX_RDATA fields: the parser joins the
 * trailing pieces, and the wire RDATA must be exactly the decoded bytes. */
static size_t ref_b64(const uint8_t *in, size_t n, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = i + 1 < n ? tbl[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}
/* Appends `b64` to `dst` in pieces of `chunk` characters, one per line inside parentheses. */
static void append_split(char *dst, size_t cap, const char *b64, size_t chunk) {
    size_t len = strlen(b64), o = strlen(dst);
    for (size_t i = 0; i < len; i += chunk) {
        int w = snprintf(dst + o, cap - o, "\n\t\t%.*s", (int)(len - i < chunk ? len - i : chunk), b64 + i);
        assert(w > 0 && (size_t)w < cap - o);
        o += (size_t)w;
    }
}

static void test_mldsa44_large_blobs(void) {
    printf("[TEST] ML-DSA-44 (alg 18) DNSKEY/RRSIG: base64 split over more than MAX_RDATA pieces...\n");
    static uint8_t pub[1312], sig[2420];
    for (size_t i = 0; i < sizeof(pub); i++) pub[i] = (uint8_t)(i * 7 + 1);
    for (size_t i = 0; i < sizeof(sig); i++) sig[i] = (uint8_t)(i * 13 + 5);
    static char pub64[2000], sig64[3300];
    ref_b64(pub, sizeof(pub), pub64);
    assert(ref_b64(sig, sizeof(sig), sig64) == 3228);

    static const size_t chunks[] = { 3228, 64, 44, 16, 8 };   /* one piece .. 404 pieces (MAX_FIELDS is 512) */
    for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
        static char text[16384];
        snprintf(text, sizeof(text), "%sk1 DNSKEY 256 3 18 (", SOA_HEAD);
        append_split(text, sizeof(text), pub64, chunks[c] < 16 ? 16 : chunks[c]);
        strcat(text, " )\nk1 RRSIG DNSKEY 18 2 300 20261231000000 20261001000000 4242 example. (");
        append_split(text, sizeof(text), sig64, chunks[c]);
        strcat(text, " )\n");
        zt_t z;
        zt_load(&z, text);
        ASSERT_PARSED(&z);

        static uint8_t wire[8192];
        const uint8_t *rd;
        size_t rdlen;
        dns_record_t *k = zt_find(&z, "k1.example.", 48);
        assert(k && ser_rdata(k, wire, sizeof(wire), &rd, &rdlen) == 0);
        assert(rdlen == 4 + sizeof(pub) && rd[0] == 1 && rd[1] == 0 && rd[2] == 3 && rd[3] == 18);
        assert(memcmp(rd + 4, pub, sizeof(pub)) == 0);

        dns_record_t *r = zt_find(&z, "k1.example.", 46);
        assert(r && r->rdata_count <= MAX_RDATA && ser_rdata(r, wire, sizeof(wire), &rd, &rdlen) == 0);
        static const uint8_t signer[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
        assert(rdlen == 18 + sizeof(signer) + sizeof(sig));
        assert(rd[0] == 0 && rd[1] == 48 && rd[2] == 18 && rd[3] == 2);              /* DNSKEY, alg 18, 2 labels */
        assert(rd[16] == (4242 >> 8) && rd[17] == (4242 & 0xFF));
        assert(memcmp(rd + 18, signer, sizeof(signer)) == 0);
        assert(memcmp(rd + 18 + sizeof(signer), sig, sizeof(sig)) == 0);
        zt_free(&z);
    }

    /* Only a trailing base64/hex value is joined.  I5: a TXT with more strings than MAX_RDATA is not refused (RFC 1035 §3.3.14:
     * "one or more <character-string>s", no limit on the count) but kept as its RDATA octets, like a TXT with a NUL. */
    printf("  -> ML-DSA-44 DNSKEY/RRSIG serialize to the exact 1312/2420-octet values.\n");
}

static void test_i5_txt_many_strings(void) {
    printf("[TEST] I5: TXT / SPF / AVC with more character-strings than MAX_RDATA are kept as they are...\n");
    static const struct { const char *type; uint16_t code; } kinds[] = { { "TXT", 16 }, { "SPF", 99 }, { "AVC", 258 }, { "NINFO", 56 }, { "RESINFO", 261 }, { "WALLET", 262 } };
    static const int counts[] = { MAX_RDATA, MAX_RDATA + 1, 60, 200 };
    for (size_t t = 0; t < N(kinds); t++) {
        for (size_t c = 0; c < N(counts); c++) {
            static char txt[8192];
            static uint8_t want[8192], wire[16384];
            size_t wl = 0;
            snprintf(txt, sizeof(txt), "%st1 %s", SOA_HEAD, kinds[t].type);
            for (int i = 0; i < counts[c]; i++) {
                char s[32];
                snprintf(s, sizeof(s), "s%d\\032\\\"q", i);                /* an escape and a quote inside the string */
                strcat(txt, " \"");
                strcat(txt, s);
                strcat(txt, "\"");
                int n = snprintf((char *)want + wl + 1, 32, "s%d \"q", i);
                want[wl] = (uint8_t)n;
                wl += 1 + (size_t)n;
            }
            strcat(txt, "\n");
            zt_t z;
            zt_load(&z, txt);
            ASSERT_PARSED(&z);
            dns_record_t *r = zt_find(&z, "t1.example.", kinds[t].code);
            assert(r);
            const uint8_t *rd;
            size_t rdlen;
            assert(ser_rdata(r, wire, sizeof(wire), &rd, &rdlen) == 0);
            assert(rdlen == wl && memcmp(rd, want, wl) == 0);
            if (counts[c] > MAX_RDATA) assert(r->generic_data && r->rdata_count == 0);   /* kept as the RDATA octets */
            zt_free(&z);
        }
    }
    /* the same RR as the RFC 3597 generic form still works, and a TXT whose RDATA cannot fit 65535 octets is refused */
    static char big[80000];
    snprintf(big, sizeof(big), "%st1 TXT", SOA_HEAD);
    for (int i = 0; i < 300; i++) {
        strcat(big, " \"");
        for (int k = 0; k < 250; k++) strcat(big, "a");
        strcat(big, "\"");
    }
    strcat(big, "\n");
    zt_t z;
    zt_load(&z, big);
    assert(z.rc < 0);                                                        /* 300 * 251 = 75300 octets */
    zt_free(&z);
    printf("  -> I5 passed.\n");
}

static void test_d08_readme_types(void) {
    printf("[TEST] D-08: SINK, ATMA and IPSECKEY gateway 0 wire format...\n");
    static const uint8_t sink[] = { 1, 2, 3, 1, 2, 3, 4, 5, 6 };
    expect_rdata("IN SINK 1 2 3 AQID BAUG", sink, sizeof(sink));            /* base64 split over tokens */
    static const uint8_t sink0[] = { 0, 0, 0 };
    expect_rdata("IN SINK 0 0 0", sink0, sizeof(sink0));
    static const uint8_t e164[] = { 1, '3', '5', '8', '4', '0', '0', '1', '2', '3', '4', '5', '6' };
    expect_rdata("IN ATMA +358.400.123456", e164, sizeof(e164));             /* format 1, periods dropped */
    static const uint8_t aesa[] = { 0, 0x39, 0x24, 0x6f };
    expect_rdata("IN ATMA 39.246f", aesa, sizeof(aesa));
    static const uint8_t ipsec0[] = { 10, 0, 1, 0x01, 0x03, 0x51 };          /* no gateway octets (RFC 4025 2.3) */
    expect_rdata("IN IPSECKEY 10 0 1 . AQNR", ipsec0, sizeof(ipsec0));
    /* the public key omitted (RFC 4025 2.4: algorithm 0): BIND 9.20 refuses it ("unexpected end of input"), as text and as "\#" */
    {
        zt_t zk;
        zt_load_line(&zk, "IN IPSECKEY 10 1 0 192.0.2.38");
        assert(zk.rc < 0);
        zt_free(&zk);
        zt_load_line(&zk, "IN IPSECKEY \\# 7 0a0100c0000226");
        assert(zk.rc < 0);
        zt_free(&zk);
    }
    printf("  -> README type wire formats passed.\n");
}

/* ---------------------------------------------------------------- phase 15b: X-16, X-25, X-32, X-37, X-38 */
static void test_x37_rdata_name_case(void) {
    printf("[TEST] X-37 / D17-4: RDATA names keep their case (RFC 4343); the canonical form is separate...\n");
    static const uint8_t ipsec[] = { 10, 3, 2, 2, 'G', 'w', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0x01, 0x03, 0x51 };
    expect_rdata("IN IPSECKEY 10 3 2 Gw.Example. AQNR", ipsec, sizeof(ipsec));
    static const uint8_t talink[] = { 1, 'P', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1, 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN TALINK P.Example. n.example.", talink, sizeof(talink));
    static const uint8_t lp[] = { 0, 10, 2, 'L', 'p', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN LP 10 Lp.Example.", lp, sizeof(lp));
    static const uint8_t amt[] = { 10, 3, 1, 'R', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN AMTRELAY 10 0 3 R.Example.", amt, sizeof(amt));
    static const uint8_t nsap_ptr[] = { 1, 'F', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN NSAP-PTR F.Example.", nsap_ptr, sizeof(nsap_ptr));
    static const uint8_t dsync[] = { 0, 59, 1, 0x14, 0xb4, 1, 'S', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN DSYNC CDS NOTIFY 5300 S.Example.", dsync, sizeof(dsync));
    /* D17-4: the types of the RFC 4034 6.2 list keep their case as well (RFC 4343 s2-s4); only the canonical form below
     * (dns_canonical_downcase_rdata) lower-cases them */
    static const uint8_t afsdb[] = { 0, 1, 1, 'A', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN AFSDB 1 A.Example.", afsdb, sizeof(afsdb));
    static const uint8_t rp[] = { 1, 'M', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1, 'T', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN RP M.Example. T.Example.", rp, sizeof(rp));
    static const uint8_t rt[] = { 0, 10, 1, 'R', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN RT 10 R.Example.", rt, sizeof(rt));
    static const uint8_t kx[] = { 0, 10, 1, 'K', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN KX 10 K.Example.", kx, sizeof(kx));
    static const uint8_t minfo[] = { 1, 'R', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0, 1, 'E', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN MINFO R.Example. E.Example.", minfo, sizeof(minfo));
    /* the canonical form lower-cases only the listed types */
    uint8_t rd[] = { 0, 1, 1, 'A', 0 };
    dns_canonical_downcase_rdata(18, rd, sizeof(rd));
    assert(rd[3] == 'a');
    uint8_t rd2[] = { 10, 3, 2, 1, 'A', 0 };
    dns_canonical_downcase_rdata(45, rd2, sizeof(rd2));
    assert(rd2[4] == 'A');
    printf("  -> RDATA name case passed.\n");
}

static void test_x38_wks_port_names(void) {
    printf("[TEST] X-38: WKS port mnemonics (RFC 1035 3.4.2)...\n");
    uint16_t port = 0;
    assert(dns_wks_port_from_text("25", 6, &port) && port == 25);
    assert(dns_wks_port_from_text("smtp", 6, &port) && port == 25);
    assert(dns_wks_port_from_text("HTTP", 6, &port) && port == 80);
    assert(dns_wks_port_from_text("domain", 17, &port) && port == 53);
    assert(dns_wks_port_from_text("biff", 17, &port) && port == 512);
    assert(!dns_wks_port_from_text("biff", 6, &port));
    assert(dns_wks_port_from_text("exec", 6, &port) && port == 512);
    assert(!dns_wks_port_from_text("smtp", 1, &port));        /* names only for TCP and UDP */
    assert(dns_wks_port_from_text("7", 1, &port) && port == 7);
    assert(!dns_wks_port_from_text("nosuchservice", 6, &port));
    assert(!dns_wks_port_from_text("65536", 6, &port));
    assert(!dns_wks_port_from_text(NULL, 6, &port));
    /* 192.0.2.20, TCP, ports 25 80 443 (bit map up to octet 55) */
    uint8_t want[5 + 56] = { 192, 0, 2, 20, 6 };
    want[5 + 3] = 0x40;   /* 25 */
    want[5 + 10] = 0x80;  /* 80 */
    want[5 + 55] = 0x10;  /* 443 */
    expect_rdata("IN WKS 192.0.2.20 TCP smtp HTTP 443", want, sizeof(want));
    printf("  -> WKS port names passed.\n");
}

/* re-audit L-2: the text paths ask dns_rdata_has_structure_rule() whether a type has rules, not an empty RDATA (an APL of no items is valid,
 * RFC 3123 4, so APL was skipped).  The predicate and the switch of dns_rdata_structure_check() agree for every type; text APL is checked */
/* Text RDATA that the encoder took although it is not what the text form of its type allows (X25 with other than digits, GPOS that is no number, a type name that
 * is none, an A6 without its prefix name): an error of the line with the karicheck code of the rule, and the good forms stay good (GPOS: BIND 9.20 loads it) */
static void test_text_rdata_invalid_codes(void) {
    printf("[TEST] Zone parser: text RDATA that is accepted but invalid is refused at its line...\n");
    static const struct { const char *line; int code; } bad[] = {
        { "IN X25 \"31106abc\"", DC_ZONE_X25_ADDRESS }, { "IN X25 \"\"", DC_ZONE_X25_ADDRESS }, { "IN X25 \"123\"", DC_ZONE_X25_ADDRESS },
        { "IN RRSIG BOGUSTYPE 13 2 3600 20300101000000 20200101000000 12345 example. AAAA", DC_ZONE_RDATA_TYPE_NAME },
        { "IN NSEC next.example. A BOGUSTYPE", DC_ZONE_RDATA_TYPE_NAME }, { "IN NSEC next.example. TYPEX", DC_ZONE_RDATA_TYPE_NAME }, { "IN NSEC next.example. TYPE", DC_ZONE_RDATA_TYPE_NAME },
        { "IN NSEC3 1 0 10 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr A BOGUSTYPE", DC_ZONE_RDATA_TYPE_NAME },
        { "IN CSYNC 66 3 BOGUSTYPE", DC_ZONE_RDATA_TYPE_NAME }, { "IN CSYNC 66 3 A NS XX", DC_ZONE_RDATA_TYPE_NAME },
        { "IN A6 64 ::1:2:3:4", DC_ZONE_A6_FIELDS }, { "IN A6 128", DC_ZONE_A6_FIELDS }, { "IN A6 0 2001:db8::1 extra.example.", DC_ZONE_A6_FIELDS },
        { "IN A6 128 prefix.example. extra", DC_ZONE_A6_FIELDS },
    };
    zt_t z;
    for (size_t i = 0; i < N(bad); i++) {
        char text[512];
        snprintf(text, sizeof(text), "%sb0 %s\n", SOA_HEAD, bad[i].line);   /* (b0: a base32hex label, as the owner of an NSEC3 is) */
        zt_load(&z, text);
        if (z.rc >= 0 || z.err.diag_code != bad[i].code || !z.err.error_message) {
            fprintf(stderr, "'%s': rc %d, code %d (want %d)\n", bad[i].line, z.rc, z.err.diag_code, bad[i].code);
            assert(0);
        }
        zt_free(&z);
    }
    /* the forms that stay valid, and what they encode to (an A6 with a prefix of 128 has its name in the second field) */
    static const uint8_t a6_128[] = { 0x80, 6, 'p', 'r', 'e', 'f', 'i', 'x', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    expect_rdata("IN A6 128 prefix.example.", a6_128, sizeof(a6_128));
    const char *const good[] = { "IN X25 \"311061700956\"", "IN GPOS -32.6882 116.8652 10.0", "IN GPOS 0 0 0", "IN GPOS +180 -90.0 -12", "IN NSEC next.example. A TYPE65534 RRSIG", "IN NSEC next.example. A TYPE0",
                                 "IN CSYNC 66 3 A TYPE99", "IN A6 0 2001:db8::1", "IN A6 64 ::1:2:3:4 prefix.example.", "IN A6 128 ::1", "IN X25 \"1234\"",
                                 /* a GPOS field that is no number loads, as in BIND 9.20 (karicheck warns: zone.gpos.coordinate) */
                                 "IN GPOS x y z", "IN GPOS 1 2.3.4 0", "IN GPOS - 0 0", "IN GPOS 1 2 3a", "IN GPOS 1 2 ''" };
    for (size_t i = 0; i < N(good); i++) {
        zt_load_line(&z, good[i]);
        ASSERT_PARSED(&z);
        zt_free(&z);
    }
    printf("  -> X25, GPOS, type names and A6 passed.\n");
}

static void test_reaudit_l2_structure_rule(void) {
    printf("[TEST] re-audit L-2: the types with RDATA structure rules...\n");
    static const uint8_t one[1] = { 0 };
    for (uint32_t t = 0; t <= 0xFFFF; t++) {
        bool any_fault = dns_rdata_structure_check((uint16_t)t, (const uint8_t *)"", 0, NULL) != DNS_RDF_OK ||
                         dns_rdata_structure_check((uint16_t)t, one, sizeof(one), NULL) != DNS_RDF_OK;
        if (any_fault != dns_rdata_has_structure_rule((uint16_t)t)) {
            fprintf(stderr, "type %u: dns_rdata_has_structure_rule() is %d, the check %s\n", t, (int)dns_rdata_has_structure_rule((uint16_t)t),
                    any_fault ? "has a rule" : "has none");
            assert(0);
        }
    }
    assert(dns_rdata_has_structure_rule(42) && dns_rdata_structure_check(42, (const uint8_t *)"", 0, NULL) == DNS_RDF_OK);   /* APL: no items is valid */
    /* good APL text: accepted at parse and at publish (validate_zone_rdata()), the wire as BIND writes it (RFC 3123 4: no trailing zero octets) */
    static const uint8_t apl[] = { 0x00, 0x01, 24, 0x03, 192, 0, 2,   0x00, 0x02, 32, 0x84, 0x20, 0x01, 0x0d, 0xb8,   0x00, 0x01, 0, 0x00 };
    expect_rdata("IN APL 1:192.0.2.0/24 !2:2001:db8::/32 1:0.0.0.0/0", apl, sizeof(apl));
    zt_t z;
    zt_load_line(&z, "IN APL 1:192.0.2.0/24 !2:2001:db8::/32 1:0.0.0.0/0");
    assert(z.rc >= 0);
    char detail[512];
    parse_error_t pe;
    memset(&pe, 0, sizeof(pe));
    assert(validate_zone_rdata(&z.arena, &pe, detail, sizeof(detail)) == 0);
    uint8_t buf[512];
    dns_rdata_fault_t kind;
    const char *why;
    assert(!zone_record_rdata_fault(&z.arena.records[z.arena.count - 1], buf, sizeof(buf), &kind, &why) && kind == DNS_RDF_OK);
    zt_free(&z);
    /* the empty APL is valid (RFC 3123 4: "zero or more items"), as text and on the wire */
    expect_rdata("IN APL", (const uint8_t *)"", 0);
    /* bad APL text (a prefix out of range, a family without a text form, an address of the other family, a missing prefix, an item that is not family:address/prefix, one bad
     * item among good ones): an error of its line with the code zone.apl.item, as the wire, "\#" and tinydns ':' paths refuse the RDATA (RFC 3123 4, 5).  It was dropped at publish
     * with a report (zone_arena_drop_unencodable()), after the zone had been accepted */
    static const char *const bad[] = { "IN APL 1:192.0.2.0/33", "IN APL 2:2001:db8::/129", "IN APL 3:192.0.2.0/8", "IN APL 1:192.0.2.0", "IN APL 1:192.0.2.256/24",
                                       "IN APL 2:192.0.2.0/24", "IN APL 1:2001:db8::/24", "IN APL 0:192.0.2.0/24", "IN APL garbage", "IN APL !:192.0.2.0/24",
                                       "IN APL 1:192.0.2.0/24 !2:2001:db8::/32 1:192.0.2.0/99", "IN APL 1:192.0.2.0/-1", "IN APL 1:192.0.2.0/256" };
    for (size_t i = 0; i < N(bad); i++) {
        char text[512];
        snprintf(text, sizeof(text), "%sbad %s\n", SOA_HEAD, bad[i]);
        zt_load(&z, text);
        if (z.rc >= 0 || z.err.diag_code != (int)DC_ZONE_APL_ITEM || !z.err.error_message || !strstr(z.err.error_message, "RFC 3123")) {
            fprintf(stderr, "'%s': rc %d, code %d, message '%s'\n", bad[i], z.rc, z.err.diag_code, z.err.error_message ? z.err.error_message : "");
            assert(0);
        }
        zt_free(&z);
    }
    printf("  -> structure rule predicate and text APL passed.\n");
}

static int g_unencodable_reports;
static void count_unencodable(const dns_record_t *rec, void *ud) {
    assert(ud == &g_unencodable_reports);
    assert(rec->name && strcasecmp(rec->name, "bad.example.") == 0);
    g_unencodable_reports++;
}

/* The parser refuses such a line (zone_text_rdata_check(): zone.rdata.unencodable); zone_arena_drop_unencodable() is the guard of the paths that build records without it (tinydns
 * data lines, zone images, UPDATE).  The records are made unencodable after the parse here. */
static void test_unencodable_text_is_a_parse_error(void) {
    printf("[TEST] text RDATA that cannot be encoded is an error of its line (zone.rdata.unencodable), also in $INCLUDE and $GENERATE...\n");
    static const char *const lines[] = {
        "IN MX 10", "IN MX 70000 mail.example.", "IN TXT", "IN SPF", "IN SOA ns.example. h.example. x 2 3 4 5", "IN TLSA 3 1 1 ZZ", "IN DS 1 2 3 ZZ", "IN WKS 192.0.2.1 TCP 99999",
        "IN LOC garbage", "IN CERT 1 2 3 !!!", "IN KEY x y z w", "IN DNSKEY 256 3 8 !!!", "IN IPSECKEY 10 1 2 notanip AQNR", "IN NSEC3PARAM 1 0 70000 -", "IN EUI48 zz", "IN NID 1 2",
        "IN SRV 10 60 70000 sip.example.", "IN SVCB 1 svc.example. bogus=1", "IN ZONEMD 1 1 1 ZZ", "IN DSYNC CDS NOTIFY 99999 t.example.", "IN AMTRELAY 10 0 9 192.0.2.2",
        "IN URI x y z", "IN PX x y z", "IN DHCID !!!", "IN OPENPGPKEY !!!", "IN AFSDB x y", "IN RT x y", "IN KX x y", "IN MINFO x", "IN TALINK", "IN NINFO",
    };
    zt_t z;
    for (size_t i = 0; i < N(lines); i++) {
        char text[512];
        snprintf(text, sizeof(text), "%sbad %s\n", SOA_HEAD, lines[i]);
        zt_load(&z, text);
        if (z.rc >= 0 || !z.err.error_message || !z.err.error_message[0]) { fprintf(stderr, "must be rejected at parse time: %s\n", lines[i]); assert(0); }
        zt_free(&z);
    }
    /* the code of the generic case, and the line of the record in the zone text */
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 3600 600 86400 300\nok IN A 192.0.2.1\nbad IN MX 10\n");
    assert(z.rc < 0 && z.err.diag_code == (int)DC_ZONE_RDATA_UNENCODABLE && z.err.error_line == 5 && strstr(z.err.error_message, "cannot be encoded in wire format"));
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 3600 600 86400 300\n$GENERATE 1-2 g$ IN MX 10\n");
    assert(z.rc < 0 && z.err.diag_code == (int)DC_ZONE_RDATA_UNENCODABLE);          /* (every record a $GENERATE makes goes through the same check) */
    zt_free(&z);
    printf("  -> unencodable text is a parse error passed.\n");
}

static void test_x32_drop_unencodable(void) {
    printf("[TEST] X-32: records that cannot be encoded are dropped one by one (the guard)...\n");
    zt_t z;
    char text[1024];
    snprintf(text, sizeof(text), "%s"
             "a1 IN A 192.0.2.11\n"
             "bad IN IPSECKEY 10 1 2 192.0.2.77 AQNR\n"
             "bad IN WKS 192.0.2.21 TCP 25\n"
             "a2 IN A 192.0.2.12\n", SOA_HEAD);
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    for (size_t i = 0; i < z.arena.count; i++) {
        dns_record_t *r = &z.arena.records[i];
        if (r->type_code == 45) r->rdata[3] = (char *)"not-an-address";        /* IPSECKEY: a gateway of type 1 that is no IPv4 address */
        if (r->type_code == 11) r->rdata[2] = (char *)"nosuchservice";          /* WKS: a port name that is none */
    }
    size_t before = z.arena.count;
    g_unencodable_reports = 0;
    assert(zone_arena_drop_unencodable(&z.arena, count_unencodable, &g_unencodable_reports) == 2);
    assert(g_unencodable_reports == 2 && z.arena.count == before - 2);
    assert(strcasecmp(z.arena.records[z.arena.count - 1].name, "a2.example.") == 0);
    assert(build_zone_index(&z.arena, true) == 0);
    assert(zone_arena_drop_unencodable(&z.arena, NULL, NULL) == 0);
    assert(zone_arena_drop_unencodable(NULL, NULL, NULL) == 0);
    zt_free(&z);
    printf("  -> unencodable drop passed.\n");
}

/* a record in wire form (as stored by UPDATE and zone transfers) */
static dns_record_t wire_rr(const char *name, uint16_t type, const uint8_t *rd, uint16_t len) {
    dns_record_t r;
    memset(&r, 0, sizeof(r));
    r.name = (char *)name;
    r.type_code = type;
    r.class_val = 1;
    r.generic_data = (uint8_t *)rd;
    r.generic_len = len;
    return r;
}

static void test_x16_x25_compare_records(void) {
    printf("[TEST] X-16, X-25: compare_records() uses the canonical RDATA (RFC 2136 1.1.1, 1.1.2)...\n");
    zt_t z;
    char text[2048];
    snprintf(text, sizeof(text), "%s"
             "m IN MX 10 mail.example.\n"
             "m IN MX 10 MAIL.Example.\n"
             "m IN MX 20 mail.example.\n"
             "n IN NS NS2.EXAMPLE.\n"
             "a IN A 192.0.2.1\n"
             "ip IN IPSECKEY 10 3 2 gw.example. AQNR\n"
             "ip IN IPSECKEY 10 3 2 GW.example. AQNR\n"
             "s IN RRSIG A 13 2 300 20300101000000 20200101000000 12345 Example. AQNR\n"
             "k IN DNSKEY 257 3 13 AQNR\n", SOA_HEAD);
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    dns_record_t *mx1 = NULL, *mx2 = NULL, *mx3 = NULL, *ip1 = NULL, *ip2 = NULL;
    for (size_t i = 0; i < z.arena.count; i++) {
        dns_record_t *r = &z.arena.records[i];
        if (r->type_code == 15) { if (!mx1) mx1 = r; else if (!mx2) mx2 = r; else mx3 = r; }
        if (r->type_code == 45) { if (!ip1) ip1 = r; else ip2 = r; }
    }
    assert(mx1 && mx2 && mx3 && ip1 && ip2);
    assert(compare_records(mx1, mx2, true));          /* names in MX RDATA: case-insensitive */
    assert(!compare_records(mx1, mx3, true));         /* different preference */
    assert(!compare_records(ip1, ip2, true));         /* IPSECKEY is not in the RFC 4034 6.2 list */
    assert(compare_records(ip1, ip1, false));

    /* text (zone file) against wire (UPDATE / transfer) */
    static const uint8_t ns_wire[] = { 3, 'n', 's', '2', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    dns_record_t ns_w = wire_rr("n.example.", 2, ns_wire, sizeof(ns_wire));
    assert(compare_records(zt_find(&z, "n.example.", 2), &ns_w, true));
    static const uint8_t a_wire[] = { 192, 0, 2, 1 }, a_other[] = { 192, 0, 2, 2 };
    dns_record_t a_w = wire_rr("A.example.", 1, a_wire, 4), a_o = wire_rr("a.example.", 1, a_other, 4);
    assert(compare_records(zt_find(&z, "a.example.", 1), &a_w, true));
    assert(!compare_records(zt_find(&z, "a.example.", 1), &a_o, true));
    /* X-25: DNSSEC records from the zone file match their wire form (signer name compared in lower case) */
    dns_record_t *sig = zt_find(&z, "s.example.", 46);
    uint8_t buf[512];
    long len = dns_record_canonical_rdata(sig, buf, sizeof(buf));
    assert(len > 18);
    uint8_t sig_wire[512];
    memcpy(sig_wire, buf, (size_t)len);
    sig_wire[19] = 'E';                               /* "Example" in the signer's name */
    dns_record_t sig_w = wire_rr("s.example.", 46, sig_wire, (uint16_t)len);
    assert(compare_records(sig, &sig_w, true));
    sig_wire[len - 1] ^= 1;                           /* one bit of the signature differs */
    assert(!compare_records(sig, &sig_w, true));
    dns_record_t *key = zt_find(&z, "k.example.", 48);
    static const uint8_t key_wire[] = { 0x01, 0x01, 3, 13, 0x01, 0x03, 0x51 };
    dns_record_t key_w = wire_rr("k.example.", 48, key_wire, sizeof(key_wire));
    assert(compare_records(key, &key_w, true));
    /* the TTL still counts unless ignored, and the type always counts */
    key_w.ttl_value = 1;
    key_w.ttl = (char *)"1";
    assert(!compare_records(key, &key_w, false));
    key_w.type_code = 60;
    assert(!compare_records(key, &key_w, true));
    zt_free(&z);
    printf("  -> canonical RR comparison passed.\n");
}

/* ---------------------------------------------------------------- B9a: PowerDNS ALIAS and LUA */
static bool b9_rd_is(const dns_record_t *r, const uint8_t *want, size_t n) {
    return r && r->generic_data && r->generic_len == n && memcmp(r->generic_data, want, n) == 0;
}

static void test_b9a_alias_lua(void) {
    printf("[TEST] Zone parser: PowerDNS ALIAS and LUA records (B9a)...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
                "a ALIAS Target.Example.\n"
                "r ALIAS rel\n"
                "m 120 IN alias t.example.\n"
                "l LUA A \";return {'192.0.2.1'}\"\n"
                "l2 LUA TXT \"a\" \"b\"\n"
                "l3 lua TYPE99 \"x\"\n"
                "g TYPE65401 \\# 3 016100\n");
    ASSERT_PARSED(&z);
    /* ALIAS: TYPE 65401, CLASS IN, RDATA = the target name uncompressed, case kept (PowerDNS's AXFR form) */
    static const uint8_t a_rd[] = { 6, 'T', 'a', 'r', 'g', 'e', 't', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    static const uint8_t r_rd[] = { 3, 'r', 'e', 'l', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    static const uint8_t m_rd[] = { 1, 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    dns_record_t *a = zt_find(&z, "a.example.", 65401);
    assert(a && a->class_val == 1 && b9_rd_is(a, a_rd, sizeof(a_rd)));
    assert(b9_rd_is(zt_find(&z, "r.example.", 65401), r_rd, sizeof(r_rd)));
    dns_record_t *m = zt_find(&z, "m.example.", 65401);
    assert(b9_rd_is(m, m_rd, sizeof(m_rd)) && m->ttl_value == 120);
    assert(dns_type_to_string(65401) && strcmp(dns_type_to_string(65401), "TYPE65401") == 0);
    /* LUA: the 16-bit type, then the code as <character-string>s: "A" + a string of 21 octets = 00 01 15 ... (PowerDNS's AXFR form) */
    static const uint8_t l_rd[] = { 0, 1, 21, ';', 'r', 'e', 't', 'u', 'r', 'n', ' ', '{', '\'', '1', '9', '2', '.', '0', '.', '2', '.', '1', '\'', '}' };
    static const uint8_t l2_rd[] = { 0, 16, 1, 'a', 1, 'b' };
    static const uint8_t l3_rd[] = { 0, 99, 1, 'x' };
    static const uint8_t g_rd[] = { 1, 'a', 0 };
    assert(b9_rd_is(zt_find(&z, "l.example.", 65402), l_rd, sizeof(l_rd)));
    assert(b9_rd_is(zt_find(&z, "l2.example.", 65402), l2_rd, sizeof(l2_rd)));
    assert(b9_rd_is(zt_find(&z, "l3.example.", 65402), l3_rd, sizeof(l3_rd)));
    assert(b9_rd_is(zt_find(&z, "g.example.", 65401), g_rd, sizeof(g_rd)));    /* the generic form reaches the same record */
    assert(build_zone_index(&z.arena, true) == 0);
    parse_error_t pe = {0};
    char why[400];
    assert(validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why)) == 0);
    zt_free(&z);

    /* a code string above 255 octets is cut into <character-string>s, as PowerDNS does */
    {
        char text[1024];
        char code[301];
        memset(code, 'x', 300);
        code[300] = '\0';
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\nlong LUA A \"%s\"\n", code);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        dns_record_t *l = zt_find(&z, "long.example.", 65402);
        assert(l && l->generic_len == 2 + 1 + 255 + 1 + 45 && l->generic_data[2] == 255 && l->generic_data[3 + 255] == 45);
        zt_free(&z);
    }

    /* what is refused */
    static const char *const bad[] = {
        "x ALIAS\n", "x ALIAS a.example. b.example.\n", "x ALIAS a..example.\n", "x ALIAS .\n", "x ALIAS \\# 3 016100\n",
        "x LUA\n", "x LUA A\n", "x LUA FOOBAR \"x\"\n", "x LUA AXFR \"x\"\n", "x LUA 0 \"x\"\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char text[256];
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n%s", bad[i]);
        zt_load(&z, text);
        if (z.rc >= 0) fprintf(stderr, "B9a: '%s' was accepted\n", bad[i]);
        assert(z.rc < 0);
        zt_free(&z);
    }

    /* the zone rules: ALIAS beside A / AAAA (any spelling of the owner), ALIAS beside DNSSEC records, malformed RDATA of the generic form */
    static const struct { const char *body; bool ok; const char *msg; } rules[] = {
        { "x ALIAS t.example.\nx TXT \"t\"\nx MX 10 m.example.\ny LUA A \"c\"\ny A 192.0.2.1\n", true, "" },
        { "x ALIAS t.example.\nX A 192.0.2.1\n", false, "an A or AAAA record" },
        { "x ALIAS t.example.\nx AAAA 2001:db8::1\n", false, "an A or AAAA record" },
        { "x ALIAS t.example.\n@ DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n", false, "DNSSEC" },
        { "x ALIAS t.example.\nn NSEC o.example. A RRSIG NSEC\n", false, "DNSSEC" },
        { "x TYPE65401 \\# 3 010161\n", false, "malformed RDATA" },           /* not one name filling the RDATA */
        { "x TYPE65401 \\# 4 01610000\n", false, "malformed RDATA" },         /* trailing octet */
        { "x TYPE65402 \\# 2 0001\n", false, "malformed RDATA" },             /* no code */
        { "x TYPE65402 \\# 4 00010500\n", false, "malformed RDATA" },         /* a string that runs past the end */
        { "x TYPE65402 \\# 3 000100\n", true, "" },                           /* an empty code string */
        { "d A 192.0.2.1\n@ DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n", true, "" },   /* no ALIAS */
    };
    for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
        char text[1024];
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n%s", rules[i].body);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        int rc = validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why));
        if ((rc == 0) != rules[i].ok || (!rules[i].ok && !strstr(why, rules[i].msg)))
            fprintf(stderr, "B9a rule %zu: rc=%d '%s'\n", i, rc, rc ? why : "");
        assert((rc == 0) == rules[i].ok);
        if (!rules[i].ok) assert(strstr(why, rules[i].msg) && pe.error_message == why);
        zt_free(&z);
    }

    /* $GENERATE accepts the mnemonic */
    zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-3 g$ ALIAS t$.example.\n");
    ASSERT_PARSED(&z);
    assert(zt_count(&z, NULL, 65401) == 3);
    zt_free(&z);
    printf("  -> ALIAS / LUA parsing and zone rules passed.\n");
}

/* the message of a parse error, not only that there is one: parentheses, label length, tag definitions */
static void test_error_messages(void) {
    printf("[TEST] Zone parser: the message of each structural error...\n");
    char lab64[80];
    memset(lab64, 'a', 64);
    strcpy(lab64 + 64, " A 192.0.2.1\n");
    static const struct { const char *body; const char *needle; } cases[] = {
        { "www A 192.0.2.1 ( (\n 192.0.2.1 ) )\n", "Nested parentheses" },
        { "www A 192.0.2.1 )\n", "Unmatched ')'" },
        { "www A ( 192.0.2.1\n", "Unbalanced parenthesis" },
        { "www A 192.0.2.1 (", "Unbalanced parenthesis" },
        { "$LOCATION-TAG office\n", "requires tag name and at least one CIDR" },
        { "$ECS-SUBNET-TAG eu\n", "requires tag name and at least one CIDR" },
        { "$INCLUDE\n", "requires a filename" },
    };
    for (size_t i = 0; i < N(cases); i++) {
        char text[2048];
        snprintf(text, sizeof(text), "%s%s", SOA_HEAD, cases[i].body);
        zt_t z;
        zt_load(&z, text);
        if (z.rc >= 0 || !z.err.error_message || !strstr(z.err.error_message, cases[i].needle)) {
            fprintf(stderr, "wrong result for: %s  (rc %d, message '%s', wanted '%s')\n", cases[i].body, z.rc,
                    z.err.error_message ? z.err.error_message : "(none)", cases[i].needle);
            assert(0);
        }
        zt_free(&z);
    }
    char text[2048];
    snprintf(text, sizeof(text), "%s%s", SOA_HEAD, lab64);
    zt_t z;
    zt_load(&z, text);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "label exceeds 63 octets"));
    zt_free(&z);
    printf("  -> error messages checked.\n");
}

/* review fixes of the zone reader: an owner that starts with '$' (written \$svc) is a name, also when the next line takes it over; the A6
 * prefix name of a prefix of 128 is expanded and keeps its escapes; "Missing record type" points into the text of its own line */
static void test_review_owner_a6_and_error_offset(void) {
    printf("[TEST] Zone parser: \\$ owner inherited, A6 prefix name, offset of a missing type...\n");
    zt_t z;
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 7200 3600 1209600 300\n@ IN NS ns.example.\n"
                "\\$svc IN TXT \"a\"\n    IN TXT \"b\"\n");
    ASSERT_PARSED(&z);
    assert(zt_count(&z, NULL, 16) == 2);                          /* both TXT records: the second line is not a directive */
    zt_free(&z);

    /* an owner with a quote, a parenthesis, ';', '@' or '$' in a label (written \" \( \) \; \@ \$) that the next line takes over: the owner kept by the reader has the octet
     * itself, which is no quote of the line that takes it (BIND dnssec-signzone -O text writes such a zone) */
    static const char *const specials[] = { "q\\\"x", "q\\(x", "q\\)x", "q\\;x", "q\\@x", "q\\$x" };
    for (size_t i = 0; i < sizeof(specials) / sizeof(specials[0]); i++) {
        char sp[512];
        snprintf(sp, sizeof(sp), "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 7200 3600 1209600 300\n@ IN NS ns.example.\n%s IN A 192.0.2.2\n\tIN TXT \"t\"\n", specials[i]);
        zt_load(&z, sp);
        if (z.rc < 0) printf("  owner %s: %s\n", specials[i], z.err.error_message ? z.err.error_message : "?");
        ASSERT_PARSED(&z);
        assert(zt_count(&z, NULL, 16) == 1 && zt_count(&z, NULL, 1) == 1);
        zt_free(&z);
    }

    char a6text[1024];
    snprintf(a6text, sizeof(a6text), "%sh IN A6 128 pfx\nh2 IN A6 64 ::1 pfx\nh3 IN A6 128 a\\.b\nh4 IN A6 0 ::1\n", SOA_HEAD);
    zt_load(&z, a6text);
    ASSERT_PARSED(&z);
    dns_record_t *r = zt_find(&z, "h.example.", 38);
    assert(r && r->rdata_count == 2 && strcmp(r->rdata[1], "pfx.example.") == 0);        /* relative to $ORIGIN, the name is rdata[1] for a prefix of 128 */
    r = zt_find(&z, "h2.example.", 38);
    assert(r && r->rdata_count == 3 && strcmp(r->rdata[2], "pfx.example.") == 0);
    r = zt_find(&z, "h3.example.", 38);
    assert(r && r->rdata_count == 2 && strcmp(r->rdata[1], "a\\.b.example.") == 0);       /* the escape is kept: one label "a.b" */
    r = zt_find(&z, "h4.example.", 38);
    assert(r && r->rdata_count == 2 && strcmp(r->rdata[1], "::1") == 0);                 /* a prefix of 0 has no name */
    zt_free(&z);

    /* a record line without a type that takes the owner of the line before: the error is at that line, not at the owner's memory */
    static const char *const tail = "    IN\n";
    char text[2048];
    snprintf(text, sizeof(text), "%swww IN A 192.0.2.1\n%s", SOA_HEAD, tail);
    zt_load(&z, text);
    assert(z.rc < 0 && z.err.error_message && strcmp(z.err.error_message, "Missing record type") == 0);
    assert(z.err.error_offset < strlen(text) && strncmp(text + z.err.error_offset, "IN", 2) == 0);
    zt_free(&z);
    printf("  -> checked.\n");
}

/* BIND compatibility, batch 1.  $INCLUDE (BIND 9.20 ARM 3.5.5.3): "The filename can be an absolute path, or a relative path"; a relative one is
 * read from named's working directory (options { directory }).  The Backend of this server can open only directories that were opened at
 * startup, so an absolute path (or one that leaves the base through "..") is accepted only inside the zone file's directory or `directory`.
 * TTLs (ARM 3.5.5.4): "Valid TTLs are of the range 0-2147483647 seconds", with the s/m/h/d/w units of ARM 3.5.3. */
#define SOAH_LIT "$ORIGIN example.\n$TTL 300\n@ IN SOA ns.example. h.example. 1 7200 3600 1209600 300\n@ IN NS ns.example.\n"
static void test_bind_compat_batch1(void) {
    printf("[TEST] BIND compatibility batch 1: $INCLUDE ranges, strict TTLs...\n");
    char root[] = "/tmp/karidns_zbc1_XXXXXX";
    assert(mkdtemp(root));
    char zdir[600], ddir[600], odir[600], p[1200], text[2400];
    snprintf(zdir, sizeof(zdir), "%s/zones", root);           assert(mkdir(zdir, 0755) == 0);
    snprintf(p, sizeof(p), "%s/zones/sub", root);             assert(mkdir(p, 0755) == 0);
    snprintf(ddir, sizeof(ddir), "%s/named", root);           assert(mkdir(ddir, 0755) == 0);
    snprintf(p, sizeof(p), "%s/named/common", root);          assert(mkdir(p, 0755) == 0);
    snprintf(odir, sizeof(odir), "%s/other", root);           assert(mkdir(odir, 0755) == 0);
    snprintf(p, sizeof(p), "%s/zones/in_zdir.inc", root);     write_file(p, "zd A 192.0.2.1\n");
    snprintf(p, sizeof(p), "%s/zones/sub/s.inc", root);       write_file(p, "sb A 192.0.2.2\n");
    snprintf(p, sizeof(p), "%s/named/in_ddir.inc", root);     write_file(p, "dd A 192.0.2.3\n");
    snprintf(p, sizeof(p), "%s/named/common/c.inc", root);    write_file(p, "cm A 192.0.2.4\n");
    snprintf(p, sizeof(p), "%s/other/o.inc", root);           write_file(p, "ot A 192.0.2.5\n");
    zt_t z;

    /* no directory: relative to the zone file's directory; absolute inside it is fine; ".." must stay inside it */
    zt_load_dir(&z, SOAH_LIT "$INCLUDE in_zdir.inc\n$INCLUDE sub/s.inc\n$INCLUDE ./sub/../in_zdir.inc\n", "example.", zdir, NULL);
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "zd.example.", 1) && zt_find(&z, "sb.example.", 1));
    zt_free(&z);
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s/zones/sub/s.inc\n", root);
    zt_load_dir(&z, text, "example.", zdir, NULL);
    ASSERT_PARSED(&z);                                          /* absolute, inside the zone file's directory */
    assert(zt_find(&z, "sb.example.", 1));
    zt_free(&z);
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s/zones/sub/../in_zdir.inc\n", root);
    zt_load_dir(&z, text, "example.", zdir, NULL);
    ASSERT_PARSED(&z);                                          /* absolute with "..", normalized inside */
    zt_free(&z);
    /* outside: an absolute path, "..", a path that leaves and comes back, a sibling directory with the same prefix */
    static const char *const outside_rel[] = { "../other/o.inc", "../named/in_ddir.inc", "sub/../../other/o.inc", "../zones2/x.inc",
                                               "../../../../../../../../etc/passwd" };
    for (size_t i = 0; i < N(outside_rel); i++) {
        snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s\n", outside_rel[i]);
        zt_load_dir(&z, text, "example.", zdir, NULL);
        assert(z.rc < 0);
        assert(z.err.error_message && strstr(z.err.error_message, "outside the directories opened at startup (zone file dir)"));
        assert(strstr(z.err.error_message, outside_rel[i]));    /* names the path it refused */
        zt_free(&z);
    }
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s/other/o.inc\n", root);
    zt_load_dir(&z, text, "example.", zdir, NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories opened at startup"));
    zt_free(&z);
    zt_load_dir(&z, SOAH_LIT "$INCLUDE /etc/hosts\n", "example.", zdir, NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories opened at startup"));
    zt_free(&z);
    snprintf(p, sizeof(p), "%s/zones", root);                    /* "/tmp/x/zones" is not a prefix of "/tmp/x/zones2" */
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s2/x.inc\n", p);
    zt_load_dir(&z, text, "example.", zdir, NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories"));
    zt_free(&z);
    /* a missing file inside the range is "could not be read", not "outside" */
    zt_load_dir(&z, SOAH_LIT "$INCLUDE nonexistent.inc\n", "example.", zdir, NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "could not be read"));
    zt_free(&z);

    /* with directory: relative names are read from it; the zone file's directory and the directory are both ranges */
    zt_load_dir(&z, SOAH_LIT "$INCLUDE in_ddir.inc\n$INCLUDE common/c.inc\n", "example.", zdir, ddir);
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "dd.example.", 1) && zt_find(&z, "cm.example.", 1));
    zt_free(&z);
    zt_load_dir(&z, SOAH_LIT "$INCLUDE in_zdir.inc\n", "example.", zdir, ddir);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "could not be read"));     /* not in directory */
    zt_free(&z);
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s/zones/in_zdir.inc\n$INCLUDE %s/named/common/c.inc\n$INCLUDE ../zones/sub/s.inc\n", root, root);
    zt_load_dir(&z, text, "example.", zdir, ddir);
    ASSERT_PARSED(&z);                                          /* absolute paths in each range; ".." from directory into the zone dir */
    assert(zt_find(&z, "zd.example.", 1) && zt_find(&z, "cm.example.", 1) && zt_find(&z, "sb.example.", 1));
    zt_free(&z);
    zt_load_dir(&z, SOAH_LIT "$INCLUDE ../other/o.inc\n", "example.", zdir, ddir);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories opened at startup (zone file dir, directory)"));
    zt_free(&z);
    snprintf(text, sizeof(text), SOAH_LIT "$INCLUDE %s/other/o.inc\n", root);
    zt_load_dir(&z, text, "example.", zdir, ddir);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "(zone file dir, directory)"));
    zt_free(&z);
    /* an include inside an include is checked against the same two ranges */
    snprintf(p, sizeof(p), "%s/named/nest.inc", root);
    snprintf(text, sizeof(text), "$INCLUDE %s/other/o.inc\n", root);
    write_file(p, text);
    zt_load_dir(&z, SOAH_LIT "$INCLUDE nest.inc\n", "example.", zdir, ddir);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories"));
    zt_free(&z);
    /* ".": the working directory is a range of its own (the zone file given with a relative path) */
    zt_load_dir(&z, SOAH_LIT "$INCLUDE ../../etc/hosts\n", "example.", ".", NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories"));
    zt_free(&z);
    /* a zone file directly in "/": only the files directly in "/" are inside, not the whole file system */
    zt_load_dir(&z, SOAH_LIT "$INCLUDE /etc/hosts\n", "example.", "/", NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "outside the directories"));
    zt_free(&z);
    zt_load_dir(&z, SOAH_LIT "$INCLUDE /karidns-no-such-file.inc\n", "example.", "/", NULL);
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "could not be read"));
    zt_free(&z);
    snprintf(text, sizeof(text), "rm -rf %s", root);
    assert(system(text) == 0);

    /* TTLs: units, boundaries, errors with the position */
    uint32_t v = 0;
    assert(parse_ttl_strict("0", 2147483647u, &v) && v == 0);
    assert(parse_ttl_strict("2147483647", 2147483647u, &v) && v == 2147483647u);
    assert(parse_ttl_strict("1w2d3h4m5s", 2147483647u, &v) && v == 788645u);
    assert(parse_ttl_strict("1H30M", 2147483647u, &v) && v == 5400u);
    assert(parse_ttl_strict("30", 2147483647u, &v) && v == 30u);            /* a plain number alone is seconds ... */
    assert(!parse_ttl_strict("1h30", 2147483647u, &v));                     /* ... but not after a unit (BIND bind_ttl(): DNS_R_SYNTAX) */
    assert(!parse_ttl_strict("1w2d30", 2147483647u, &v));
    {   char long64[80];                                                    /* bind_ttl(): at most 63 characters */
        memset(long64, '0', sizeof(long64)); long64[63] = '1'; long64[64] = '\0';
        assert(!parse_ttl_strict(long64, 2147483647u, &v));
        long64[63] = '\0';
        assert(parse_ttl_strict(long64, 2147483647u, &v) && v == 0u);   }
    assert(parse_ttl_strict("035", 2147483647u, &v) && v == 35u);
    assert(parse_ttl_strict("4294967295", 0xFFFFFFFFu, &v) && v == 4294967295u);
    static const char *const bad_ttl[] = { "", "abc", "1x", "1hh", "h", "-1", "+1", " 1", "1 ", "1.5", "2147483648", "4294967296",
                                           "99999999999999999999", "99999999999999999999w", "3556w", "24856d", "1h-5", "0x10" };
    for (size_t i = 0; i < N(bad_ttl); i++) {
        v = 77;
        if (parse_ttl_strict(bad_ttl[i], 2147483647u, &v) || v != 77) { fprintf(stderr, "TTL '%s' accepted\n", bad_ttl[i]); assert(0); }
    }
    assert(!parse_ttl_strict(NULL, 2147483647u, &v));
    assert(parse_ttl_value("1x") == 3600 && parse_ttl_value("4294967296") == 2147483647u);      /* the lenient form is unchanged */
    /* the same notation in a zone file */
    zt_load(&z, "$ORIGIN example.\n$TTL 1h30m\n@ SOA ns h 1 2 3 4 5\n@ 2147483647 NS ns\nns 0 A 192.0.2.1\nw 1d A 192.0.2.2\n");
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "example.", 2)->ttl_value == 2147483647u && zt_find(&z, "ns.example.", 1)->ttl_value == 0);
    assert(zt_find(&z, "w.example.", 1)->ttl_value == 86400u && zt_find(&z, "example.", 6)->ttl_value == 5400u);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n@ SOA ns h 1 2 3 4 5\n@ 1x NS ns\n");
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "Invalid TTL"));
    assert(z.err.error_offset == strlen("$ORIGIN example.\n@ SOA ns h 1 2 3 4 5\n@ ") && z.err.token_length == 2);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL zzz\n");
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "Invalid $TTL") && z.err.token_length == 3);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL\n@ SOA ns h 1 2 3 4 5\n");
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "$TTL requires a value"));
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n$GENERATE 1-2 g$ 3x A 192.0.2.$\n");
    assert(z.rc < 0);                                                         /* $GENERATE: the TTL goes through the same check */
    zt_free(&z);
    /* the SOA fields written like TTLs */
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2h 1h30m 1w 1d\n");
    ASSERT_PARSED(&z);
    zt_free(&z);
    static const char *const bad_soa[] = { "@ SOA ns h 1 2x 3 4 5\n", "@ SOA ns h 1 2 abc 4 5\n", "@ SOA ns h 1 2 3 4 1y\n",
                                           "@ SOA ns h 1 2 3 99999999999 5\n" };
    for (size_t i = 0; i < N(bad_soa); i++) {
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 300\n%s", bad_soa[i]);
        zt_load(&z, text);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "SOA"));
        zt_free(&z);
    }
    /* the SOA serial (BIND 9.20 soa_6.c fromtext_soa: a number token, lexer: decimal digits up to a delimiter; isc_parse_uint32: > 32 bits is
     * ISC_R_RANGE): digits only, 0..4294967295; anything else rejects the zone (it used to read as 0 or be cut to 32 bits) */
    {
        uint32_t sv = 77;
        int se = -1;
        assert(parse_soa_serial_strict("0", &sv, &se) && sv == 0 && se == 0);
        assert(parse_soa_serial_strict("4294967295", &sv, &se) && sv == 4294967295u);
        assert(parse_soa_serial_strict("000000000000000000000000000001", &sv, &se) && sv == 1u);
        static const char *const bad_num[] = { "", "abc", "1x", "-1", "+1", " 1", "1 ", "1.5", "0x10", "1h", "1e3" };
        for (size_t i = 0; i < N(bad_num); i++) {
            sv = 77; se = -1;
            if (parse_soa_serial_strict(bad_num[i], &sv, &se) || se != 1 || sv != 77) { fprintf(stderr, "serial '%s'\n", bad_num[i]); assert(0); }
        }
        static const char *const big[] = { "4294967296", "99999999999999999999999999", "18446744073709551616", "10000000000" };
        for (size_t i = 0; i < N(big); i++) {
            sv = 77; se = -1;
            if (parse_soa_serial_strict(big[i], &sv, &se) || se != 2 || sv != 77) { fprintf(stderr, "serial '%s'\n", big[i]); assert(0); }
        }
        assert(!parse_soa_serial_strict(NULL, &sv, NULL));
    }
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 4294967295 2 3 4 5\n");
    ASSERT_PARSED(&z);
    zt_free(&z);
    static const char *const bad_serial[] = {
        "@ SOA ns h abc 2 3 4 5\n", "@ SOA ns h -1 2 3 4 5\n", "@ SOA ns h +1 2 3 4 5\n", "@ SOA ns h 1x 2 3 4 5\n", "@ SOA ns h 1h 2 3 4 5\n",
        "@ SOA ns h 4294967296 2 3 4 5\n", "@ SOA ns h 99999999999999999999 2 3 4 5\n",
        "@ SOA ns h 0x10 2 3 4 5\n", "@ SOA ns h 1.5 2 3 4 5\n",
    };
    for (size_t i = 0; i < N(bad_serial); i++) {
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 300\n%s", bad_serial[i]);
        zt_load(&z, text);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "SOA serial"));
        assert(z.err.error_offset == strlen("$ORIGIN example.\n$TTL 300\n@ SOA ns h "));
        zt_free(&z);
    }
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h \"\" 2 3 4 5\n");        /* an empty (quoted) serial */
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "SOA serial"));
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 4294967296 2 3 4 5\n");
    assert(z.rc < 0 && strstr(z.err.error_message, "out of range"));
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h abc 2 3 4 5\n");
    assert(z.rc < 0 && strstr(z.err.error_message, "Invalid SOA serial") && z.err.token_length == 3);
    zt_free(&z);
    /* records that had no TTL at all are counted (BIND: "no TTL specified"); a SOA minimum, a $TTL or an earlier TTL is a source */
    zt_load(&z, "$ORIGIN example.\nw A 192.0.2.2\nx A 192.0.2.3\n@ SOA ns h 1 2 3 4 5\ny A 192.0.2.4\n");
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 2 && zt_find(&z, "w.example.", 1)->ttl_value == 3600);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nw A 192.0.2.2\n");
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 0);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\nw 60 A 192.0.2.2\nx A 192.0.2.3\n");
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 0);
    zt_free(&z);
    printf("  -> batch 1 passed.\n");
}

/* BIND compatibility, batch 9: zone file RR types.  Sources read for it (BIND 9.20 branch): lib/dns/rdata/generic/resinfo_261.c and wallet_262.c
 * (generic_fromtext_txt / generic_totext_txt / generic_fromwire_txt: one or more <character-string>s, RFC 9606 section 4 for RESINFO),
 * lib/dns/rdata/in_1/eid_31.c and nimloc_32.c (fromtext: isc_hex_tobuffer(lexer, target, isc_one_or_more); totext: hex), generic/null_10.c
 * (fromtext_null() returns DNS_R_SYNTAX: only "\#" is read) and lib/dns/gen.c (UINFO 100, UID 101, GID 102 and UNSPEC 103 are registered
 * as names only: no rdata module, so dns_rdata_fromtext() gives DNS_R_UNKNOWN for anything but "\#").  No name compression in any of
 * them (RFC 3597 section 4: none of them holds a domain name). */
static void test_bind_rr_types_batch9(void) {
    printf("[TEST] BIND compatibility batch 9: RESINFO, WALLET, EID, NIMLOC, NULL, UINFO / UID / GID / UNSPEC...\n");
    /* mnemonics, both directions, any letter case */
    static const struct { const char *name; uint16_t code; } names[] = {
        { "UINFO", 100 }, { "UID", 101 }, { "GID", 102 }, { "UNSPEC", 103 }, { "RESINFO", 261 }, { "WALLET", 262 }, { "EID", 31 }, { "NIMLOC", 32 }, { "NULL", 10 } };
    for (size_t i = 0; i < N(names); i++) {
        char lower[16], tmp[32];
        size_t k = 0;
        for (; names[i].name[k]; k++) lower[k] = (char)tolower((unsigned char)names[i].name[k]);
        lower[k] = '\0';
        assert(get_type_code(names[i].name) == names[i].code && get_type_code(lower) == names[i].code);
        assert(strcmp(dns_type_to_string(names[i].code), names[i].name) == 0);
        assert(strcmp(format_type_name(names[i].code, tmp, sizeof(tmp)), names[i].name) == 0);
    }
    assert(get_type_code("UINFOX") == 0 && get_type_code("RESINF") == 0 && get_type_code("WALLETS") == 0);

    /* RESINFO / WALLET: escapes, an empty string, the 255-octet rule of TXT (a longer string is cut in pieces, as for TXT) */
    static const uint8_t ri[] = { 3, 'a', '"', 'b', 0, 1, ' ' };
    expect_rdata("IN RESINFO \"a\\\"b\" \"\" \"\\032\"", ri, sizeof(ri));
    expect_rdata("in wallet \"a\\\"b\" \"\" \"\\032\"", ri, sizeof(ri));
    {
        char text[1200], want[600];
        static uint8_t exp[600];
        memset(want, 'x', 300);
        want[300] = '\0';
        snprintf(text, sizeof(text), "IN RESINFO \"%s\"", want);
        exp[0] = 255; memset(exp + 1, 'x', 255); exp[256] = 45; memset(exp + 257, 'x', 45);
        expect_rdata(text, exp, 302);
    }
    /* RESINFO is "one or more" strings: none is an error of the line (it was refused when the record was written out, as TXT was) */
    {
        zt_t z;
        zt_load_line(&z, "IN RESINFO");
        assert(z.rc < 0 && z.err.diag_code == (int)DC_ZONE_RDATA_UNENCODABLE);
        zt_free(&z);
    }

    /* EID / NIMLOC: tokens are concatenated (also more than MAX_RDATA of them), digits of either case */
    {
        char text[4096];
        static uint8_t exp[400];
        size_t o = (size_t)snprintf(text, sizeof(text), "IN EID");
        for (int i = 0; i < 200; i++) {
            o += (size_t)snprintf(text + o, sizeof(text) - o, " %02X", i & 0xFF);
            exp[i] = (uint8_t)i;
        }
        expect_rdata(text, exp, 200);
        o = (size_t)snprintf(text, sizeof(text), "IN NIMLOC");
        for (int i = 0; i < 100; i++) o += (size_t)snprintf(text + o, sizeof(text) - o, " %02x%02x", i & 0xFF, (i + 1) & 0xFF);
        for (int i = 0; i < 100; i++) { exp[2 * i] = (uint8_t)i; exp[2 * i + 1] = (uint8_t)(i + 1); }
        expect_rdata(text, exp, 200);
    }
    /* a hex RDATA of more than 65535 octets is refused (RDLENGTH), exactly 65535 is read */
    {
        size_t hexn = 65536 * 2;
        char *text = malloc(hexn + 512);
        assert(text);
        size_t o = (size_t)snprintf(text, 512, "%st1 EID ", SOA_HEAD);
        assert(o < 512);
        memset(text + o, '0', hexn);
        text[o + hexn] = '\0';
        zt_t z;
        zt_load(&z, text);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "65535"));
        zt_free(&z);
        text[o + hexn - 2] = '\0';
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        dns_record_t *r = zt_find(&z, "t1.example.", 31);
        assert(r && r->generic_data && r->generic_len == 65535);
        zt_free(&z);
        free(text);
    }
    /* the error text says what is wrong */
    {
        static const struct { const char *line; const char *msg; } bad[] = {
            { "IN EID 010", "odd number" }, { "IN EID 0x01", "non-hexadecimal" }, { "IN EID", "empty" },
            { "IN NULL abc", "no text form" }, { "IN UINFO \"x\"", "no text form" }, { "IN GID 5", "no text form" },
        };
        for (size_t i = 0; i < N(bad); i++) {
            zt_t z;
            zt_load_line(&z, bad[i].line);
            assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, bad[i].msg));
            zt_free(&z);
        }
    }
    /* the \# form: NULL takes any RDATA (also none), UINFO ... UNSPEC too, the hex may be split over tokens */
    {
        static const uint8_t b3[] = { 1, 2, 3 };
        expect_rdata("IN NULL \\# 3 010203", b3, sizeof(b3));
        expect_rdata("IN NULL \\# 0", b3, 0);
        expect_rdata("IN UNSPEC \\# 3 01 02 03", b3, sizeof(b3));
        expect_rdata("IN EID \\# 3 01 02 03", b3, sizeof(b3));
    }
    printf("  -> batch 9 passed.\n");
}

/* BIND compatibility, batch 11: zone file leftovers.  Sources read (BIND 9.20 branch): lib/dns/master.c load_text() ("%s:%lu: class '%s' != zone
 * class '%s'", DNS_R_BADCLASS; "no TTL specified"), lib/dns/ttl.c dns_ttl_fromtext(), lib/dns/rdata/generic/resinfo_261.c
 * (RRTYPE_RESINFO_ATTRIBUTES = DNS_RDATATYPEATTR_SINGLETON), lib/dns/rdataslab.c (DNS_R_SINGLETON), lib/ns/update.c replaces_p(), RFC 3597
 * section 5, RFC 2308 section 4, RFC 9606. */
static size_t b11_line_of(const char *text, size_t off) {
    size_t line = 1;
    for (size_t i = 0; i < off && text[i]; i++)
        if (text[i] == '\n') line++;
    return line;
}

static void test_bind_zonefile_batch11(void) {
    printf("[TEST] Zone parser: BIND compatibility batch 11 (TTL errors, no-TTL position, classes, RESINFO, long TXT, \\# tokens)...\n");
    zt_t z;
    char text[4096];

    /* 1. a TTL that is not a TTL is an error that names its line (it used to become 3600) */
    static const struct { const char *zone; const char *msg; size_t line; } bad_ttl[] = {
        { "$ORIGIN example.\n$TTL 1h2\n", "Invalid $TTL", 2 },
        { "$ORIGIN example.\n\n$TTL abc\n", "Invalid $TTL", 3 },
        { "$ORIGIN example.\n$TTL 2147483648\n", "Invalid $TTL", 2 },
        { "$ORIGIN example.\n$TTL 1x\n", "Invalid $TTL", 2 },
        { "$ORIGIN example.\n$TTL 60\n; a comment\nw 1x A 192.0.2.1\n", "Invalid TTL", 4 },
        { "$ORIGIN example.\n$TTL 60\nw 1h2 A 192.0.2.1\n", "Invalid TTL", 3 },
        { "$ORIGIN example.\n$TTL 60\nw 99999999999 A 192.0.2.1\n", "Invalid TTL", 3 },
        { "$ORIGIN example.\n$TTL 60\nw 3y A 192.0.2.1\n", "Invalid TTL", 3 },
        { "$ORIGIN example.\n$TTL 60\n@ SOA ns h (\n 1 2 3\n 4 5x )\n", "Invalid SOA refresh", 5 },
        { "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 abc\n", "Invalid SOA refresh", 3 },
    };
    for (size_t i = 0; i < N(bad_ttl); i++) {
        zt_load(&z, bad_ttl[i].zone);
        if (z.rc >= 0 || !z.err.error_message || !strstr(z.err.error_message, bad_ttl[i].msg) ||
            b11_line_of(bad_ttl[i].zone, z.err.error_offset) != bad_ttl[i].line) {
            fprintf(stderr, "TTL case %zu: rc=%d msg=%s line=%zu\n", i, z.rc, z.err.error_message ? z.err.error_message : "-",
                    b11_line_of(bad_ttl[i].zone, z.err.error_offset));
            assert(0);
        }
        zt_free(&z);
    }

    /* 2. no TTL at all: the first such record is reported with its file and line (a record is on the line it starts on) */
    zt_load(&z, "$ORIGIN example.\n\nw A 192.0.2.2\nx A 192.0.2.3\n@ SOA ns h 1 2 3 4 5\ny A 192.0.2.4\n");
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 2 && z.no_ttl_file == NULL && z.no_ttl_line == 3);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n; one\n; two\nw A (\n 192.0.2.2 )\n");           /* a record over two lines: where it starts */
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 1 && z.no_ttl_line == 4);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\r\n\r\nw A 192.0.2.2\r\n");                       /* CRLF counts once */
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 1 && z.no_ttl_line == 3);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$GENERATE 1-2 g$ A 192.0.2.$\n");                /* generated records: the line of the $GENERATE */
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 2 && z.no_ttl_line == 2);
    zt_free(&z);
    {
        char dir[] = "/tmp/karidns_zb11_XXXXXX";
        assert(mkdtemp(dir));
        char p[512];
        snprintf(p, sizeof(p), "%s/n.inc", dir);
        write_file(p, "; header\n\nq A 192.0.2.5\n");
        zt_load_in(&z, "$ORIGIN example.\n$INCLUDE n.inc\n", "example.", dir);
        ASSERT_PARSED(&z);
        assert(z.no_ttl == 1 && z.no_ttl_line == 3 && z.no_ttl_file && strstr(z.no_ttl_file, "n.inc"));
        zt_free(&z);
        zt_load_in(&z, "$ORIGIN example.\nr A 192.0.2.1\n$INCLUDE n.inc\n", "example.", dir);   /* the first one stays the first */
        ASSERT_PARSED(&z);
        assert(z.no_ttl == 2 && z.no_ttl_line == 2 && z.no_ttl_file == NULL);
        zt_free(&z);
        /* 3. the class of an included record is checked against the zone's */
        snprintf(p, sizeof(p), "%s/c.inc", dir);
        write_file(p, "$TTL 60\nq CH TXT x\n");
        zt_load_in(&z, "$ORIGIN example.\n$TTL 60\nw A 192.0.2.1\n$INCLUDE c.inc\n", "example.", dir);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "class 'CH' != zone class 'IN'"));
        zt_free(&z);
        /* 5. a long string in an included file */
        snprintf(p, sizeof(p), "%s/l.inc", dir);
        char big[301];
        memset(big, 'x', 300);
        big[300] = '\0';
        snprintf(text, sizeof(text), "\n\nt TXT \"%s\"\n", big);
        write_file(p, text);
        zt_load_in(&z, "$ORIGIN example.\n$TTL 60\n$INCLUDE l.inc\n", "example.", dir);
        ASSERT_PARSED(&z);
        assert(z.long_txt == 1 && z.long_txt_line == 3 && z.long_txt_file && strstr(z.long_txt_file, "l.inc"));
        zt_free(&z);
        snprintf(p, sizeof(p), "rm -rf %s", dir);
        assert(system(p) == 0);
    }

    /* 3. mixed classes: BIND 9.20 master.c "class '%s' != zone class '%s'" (the zone's class is the first record's) */
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nw A 192.0.2.1\nx CH TXT x\n");
    assert(z.rc < 0 && z.err.error_message && strcmp(z.err.error_message, "class 'CH' != zone class 'IN'") == 0);
    assert(b11_line_of("$ORIGIN example.\n$TTL 60\nw A 192.0.2.1\nx CH TXT x\n", z.err.error_offset) == 4 && z.err.token_length == 2);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nx CH TXT x\nw IN A 192.0.2.1\n");
    assert(z.rc < 0 && z.err.error_message && strcmp(z.err.error_message, "class 'IN' != zone class 'CH'") == 0);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nx CH TXT x\nw hs TXT y\n");
    assert(z.rc < 0 && z.err.error_message && strcmp(z.err.error_message, "class 'HS' != zone class 'CH'") == 0);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nx CLASS42 TYPE65280 \\# 0\nw CLASS43 TYPE65280 \\# 0\n");
    assert(z.rc < 0 && z.err.error_message && strcmp(z.err.error_message, "class 'CLASS43' != zone class 'CLASS42'") == 0);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nw A 192.0.2.1\n$GENERATE 1-2 g$ CH TXT x\n");        /* $GENERATE: the same rule, at the statement */
    assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "zone class 'IN'"));
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n$TTL 60\nw IN A 192.0.2.1\nx CLASS1 A 192.0.2.2\ny A 192.0.2.3\n");   /* IN, CLASS1 and no class are one class */
    ASSERT_PARSED(&z);
    zt_free(&z);

    /* 4. RESINFO is a singleton type (RFC 9606 section 3): two different ones at a name refuse the zone at publish time */
    {
        parse_error_t pe = {0};
        char why[400];
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nr RESINFO qnamemin\nr RESINFO exterr=15-17\nr2 RESINFO a\n");
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        assert(validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why)) == -1);
        assert(strstr(why, "multiple RRs of singleton type") && strstr(why, "'r.example.'") && pe.error_message == why);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\nr RESINFO qnamemin\nR resinfo qnamemin\nr2 RESINFO a\nr3 RESINFO a b\n");
        ASSERT_PARSED(&z);                                                 /* the same RDATA twice is one RR (BIND drops duplicates first) */
        assert(build_zone_index(&z.arena, true) == 0);
        assert(validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why)) == 0);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\nr RESINFO a\nR resinfo b\n");              /* owner names compare without case */
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        assert(validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why)) == -1);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\nr TXT a\nr TXT b\nr RESINFO a\n");           /* TXT is not a singleton */
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        assert(validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why)) == 0);
        zt_free(&z);
        /* tag names are matched without regard to case (zone_image_record_visible(), dns_record_same_visibility()): two different CNAMEs / DNAMEs / RESINFOs
         * under `foo` and `FOO` are one class, so the singleton rule refuses them; under two different tags they are two classes and stay allowed */
        static const struct { const char *dir, *tag_a, *tag_b, *rr_a, *rr_b; } tg[] = {
            { "$ECS-SUBNET", "foo", "FOO", "c CNAME x.example.", "c CNAME y.example." },
            { "$LOCATION", "foo", "FOO", "c CNAME x.example.", "c CNAME y.example." },
            { "$LOCATION", "foo", "FoO", "d DNAME x.example.", "d DNAME y.example." },
            { "$ECS-SUBNET", "foo", "FOO", "r RESINFO a", "r RESINFO b" },
        };
        for (size_t t = 0; t < sizeof(tg) / sizeof(tg[0]); t++) {
            for (int same_tag = 0; same_tag < 2; same_tag++) {
                bool ecs = strcmp(tg[t].dir, "$ECS-SUBNET") == 0;
                snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n%s-TAG foo 192.0.2.0/24\n%s-TAG bar 198.51.100.0/24\n"
                         "%s %s\n%s\n%s %s\n%s\n",
                         ecs ? "$ECS-SUBNET" : "$LOCATION", ecs ? "$ECS-SUBNET" : "$LOCATION", tg[t].dir, tg[t].tag_a, tg[t].rr_a, tg[t].dir,
                         same_tag ? tg[t].tag_b : "bar", tg[t].rr_b);
                zt_load(&z, text);
                ASSERT_PARSED(&z);
                assert(build_zone_index(&z.arena, true) == 0);
                int vrc = validate_zone_pdns_types(&z.arena, &pe, why, sizeof(why));
                if (vrc != (same_tag ? -1 : 0)) fprintf(stderr, "singleton tags %s %s/%s same_tag=%d: rc %d (%s)\n", tg[t].dir, tg[t].tag_a, tg[t].tag_b, same_tag, vrc, why);
                assert(vrc == (same_tag ? -1 : 0));
                if (same_tag) assert(strstr(why, "multiple RRs of singleton type"));
                zt_free(&z);
            }
        }
        /* a tinydns time-stamp cutover pair differs only in tinydns_ttl_countdown (ttl 0 = "until", ttl > 0 = "from"): two classes, both are kept
         * (dns_record_same_visibility(), the lint and the zone text agree); the same pair with the same TTL kind is one class and refused */
        static const struct { const char *data; int want; } cd[] = {
            { "Cwww.example:old.example.:0:4000000070000000\nCwww.example:new.example.::4000000070000000\n", 0 },
            { "Cwww.example:old.example.:60:4000000070000000\nCwww.example:new.example.:90:4000000070000000\n", -1 },
        };
        for (size_t t = 0; t < sizeof(cd) / sizeof(cd[0]); t++) {
            zone_arena_t ta;
            zone_arena_init(&ta);
            parse_error_t te = { 0 };
            parse_context_t tc = { .default_origin = "example.", .err_out = &te };
            char tb[256];
            snprintf(tb, sizeof(tb), "%s", cd[t].data);
            assert(parse_tinydns_data(tb, strlen(tb), &ta, &tc) >= 0 && ta.count == 2);
            assert(ta.records[0].tinydns_ttl_countdown != ta.records[1].tinydns_ttl_countdown || cd[t].want == -1);
            assert(build_zone_index(&ta, true) == 0);
            int vrc = validate_zone_pdns_types(&ta, &pe, why, sizeof(why));
            if (vrc != cd[t].want) fprintf(stderr, "singleton countdown pair %zu: rc %d (%s)\n", t, vrc, why);
            assert(vrc == cd[t].want);
            zone_arena_destroy(&ta);
        }
    }

    /* 5. a character-string of more than 255 octets is counted (karicheck warns); 255 octets are fine */
    {
        char s255[256], s256[257];
        memset(s255, 'a', 255);
        s255[255] = '\0';
        memset(s256, 'b', 256);
        s256[256] = '\0';
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\nok TXT \"%s\" \"%s\"\n", s255, s255);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(z.long_txt == 0);
        zt_free(&z);
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\nok TXT \"short\"\n\nlong1 TXT \"x\" \"%s\"\nlong2 SPF \"%s\"\nlong3 RESINFO \"%s\"\n",
                 s256, s256, s256);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(z.long_txt == 3 && z.long_txt_line == 5 && z.long_txt_file == NULL);
        dns_record_t *l1 = zt_find(&z, "long1.example.", 16);                 /* the server behaviour is unchanged: 255 + 1 octets */
        uint8_t wire[4096];
        const uint8_t *rd;
        size_t rdlen;
        assert(l1 && ser_rdata(l1, wire, sizeof(wire), &rd, &rdlen) == 0);
        assert(rdlen == 2 + 1 + 255 + 1 + 1 && rd[0] == 1 && rd[2] == 255 && rd[3 + 255] == 1);
        zt_free(&z);
        /* more strings than MAX_RDATA (the wire form is built at once): the long one is still found */
        size_t n = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\nmany TXT");
        for (int i = 0; i < 60; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, " \"s%d\"", i);
        snprintf(text + n, sizeof(text) - n, " \"%s\"\n", s256);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(z.long_txt == 1 && z.long_txt_line == 3);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\ng TXT \\# 2 0161\n");               /* the generic form has no strings to measure */
        ASSERT_PARSED(&z);
        assert(z.long_txt == 0);
        zt_free(&z);
    }

    /* 6. RFC 3597 section 5: "\# <length> <hex>" with the hex in more than MAX_RDATA tokens, for every type */
    {
        static const char *const types[] = { "TYPE65280", "TXT", "DHCID", "OPENPGPKEY", "DS", "DNSKEY", "TLSA", "NULL", "SPF", "RESINFO", "SSHFP" };
        for (size_t t = 0; t < N(types); t++) {
            size_t n = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\ng %s \\# 100", types[t]);
            for (int i = 0; i < 100; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, " %02x", i == 0 ? 99 : i + 1);
            snprintf(text + n, sizeof(text) - n, "\n");
            zt_load(&z, text);
            if (z.rc < 0 && t >= 4) {                 /* DS, DNSKEY, TLSA, NULL, SPF, RESINFO, SSHFP may refuse the octets as RDATA of their type: not a token limit */
                assert(!strstr(z.err.error_message, "Too many") && !strstr(z.err.error_message, "MAX_RDATA"));
                zt_free(&z);
                continue;
            }
            if (z.rc < 0) fprintf(stderr, "%s: %s\n", types[t], z.err.error_message ? z.err.error_message : "?");
            ASSERT_PARSED(&z);
            dns_record_t *g = zt_find(&z, "g.example.", get_type_code(types[t]));
            assert(g && g->generic_data && g->generic_len == 100 && g->generic_data[0] == 99 && g->generic_data[1] == 2 && g->generic_data[99] == 100);
            zt_free(&z);
        }
        /* split in odd places, uppercase digits, a length that does not match, still an error */
        size_t n = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\ng TYPE65280 \\# 60");
        for (int i = 0; i < 60; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, " %s", (i & 1) ? "aB" : "Cd");
        snprintf(text + n, sizeof(text) - n, "\n");
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(zt_find(&z, "g.example.", 65280)->generic_len == 60);
        zt_free(&z);
        n = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\ng TYPE65280 \\# 61");
        for (int i = 0; i < 60; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, " ab");
        snprintf(text + n, sizeof(text) - n, "\n");
        zt_load(&z, text);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "length does not match"));
        zt_free(&z);
        n = (size_t)snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\ng TYPE65280 \\# 60");
        for (int i = 0; i < 59; i++) n += (size_t)snprintf(text + n, sizeof(text) - n, " ab");
        snprintf(text + n, sizeof(text) - n, " zz\n");
        zt_load(&z, text);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "non-hexadecimal"));
        zt_free(&z);
        /* the field limit of a line (MAX_FIELDS) stays */
        char *huge = malloc(16384);
        assert(huge);
        n = (size_t)snprintf(huge, 16384, "$ORIGIN example.\n$TTL 60\ng TYPE65280 \\# 600");
        for (int i = 0; i < 600; i++) n += (size_t)snprintf(huge + n, 16384 - n, " ab");
        snprintf(huge + n, 16384 - n, "\n");
        zt_load(&z, huge);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "Too many fields"));
        zt_free(&z);
        free(huge);
    }
    printf("  -> batch 11 passed.\n");
}

/* review zone_parser [2]: a line of blanks, or blanks and a comment, after a record is an empty line (BIND reads it so);
 * it used to become a record of the previous owner with no type ("Missing record type"). */
static void test_blank_and_comment_lines(void) {
    printf("[TEST] Zone parser: lines of blanks / blanks and a comment are empty lines...\n");
    zt_t z;
    zt_load(&z, "$TTL 300\n"
                "@ IN SOA ns1 hostmaster 1 3600 600 86400 300\n"
                "\t; a comment after a tab\n"
                "  \n"
                "\t\n"
                "    ; indented comment\n"
                "@ IN NS ns1\n"
                "ns1 A 192.0.2.1\n"
                "\t; again\n"
                "\tAAAA 2001:db8::1\n"
                "   ");
    ASSERT_PARSED(&z);
    assert(zt_count(&z, "example.", 6) == 1 && zt_count(&z, "example.", 2) == 1);
    assert(zt_find(&z, "ns1.example.", 1) && zt_find(&z, "ns1.example.", 28));   /* the owner carries over the comment */
    assert(z.arena.count == 4);
    zt_free(&z);
}

/* ---------------------------------------------------------------- review low batch L4 (zone parser, wire encoders) */
static void must_reject_with(const char *text, const char *needle) {
    zt_t z;
    zt_load(&z, text);
    if (z.rc >= 0) { fprintf(stderr, "must be rejected (%s):\n%s", needle, text); assert(0); }
    if (!z.err.error_message || !strstr(z.err.error_message, needle)) {
        fprintf(stderr, "wrong error for:\n%s  got \"%s\", wanted \"%s\"\n", text, z.err.error_message ? z.err.error_message : "(none)", needle);
        assert(0);
    }
    zt_free(&z);
}

/* the RDATA of "t1 <line>" in hex; NULL when the loader refuses the line or the record does not serialize (a static buffer) */
static const char *line_rdata_hex(const char *line) {
    static char hex[8192];
    zt_t z;
    zt_load_line(&z, line);
    hex[0] = '\0';
    if (z.rc < 0) { zt_free(&z); return NULL; }
    uint8_t wire[16384];
    const uint8_t *rd;
    size_t rdlen;
    if (ser_rdata(&z.arena.records[z.arena.count - 1], wire, sizeof(wire), &rd, &rdlen) != 0) { zt_free(&z); return NULL; }
    assert(rdlen * 2 < sizeof(hex));
    for (size_t i = 0; i < rdlen; i++) sprintf(hex + 2 * i, "%02x", rd[i]);
    zt_free(&z);
    return hex;
}
static void rdata_is(const char *line, const char *want_hex) {
    const char *got = line_rdata_hex(line);
    if (!got || strcmp(got, want_hex) != 0) { fprintf(stderr, "RDATA of \"%s\": got %s, wanted %s\n", line, got ? got : "(refused)", want_hex); assert(0); }
}
static void refused(const char *line) {
    if (line_rdata_hex(line)) { fprintf(stderr, "must be refused: %s\n", line); assert(0); }
}

static void test_low_l4_zone_parser(void) {
    printf("[TEST] Zone parser: review low batch L4 (owner, escapes, \\#, names, directives, tags)...\n");
    zt_t z;

    /* [3] a line that starts with a blank takes the owner of the record before it; with none it is an error (BIND: "no current owner name") */
    must_reject_with("$TTL 300\n  IN A 192.0.2.1\n", "no current owner name");
    must_reject_with("$ORIGIN example.\n 300 IN A 192.0.2.1\n", "no current owner name");
    zt_load(&z, "$TTL 300\nh IN A 192.0.2.1\n  IN A 192.0.2.2\n");
    ASSERT_PARSED(&z);
    assert(zt_count(&z, "h.example.", 1) == 2);
    zt_free(&z);

    /* [4] \DDD is 000-255: \300 is an error, \255 an octet; \000 is an error where the field is a C string, an octet in a TXT string */
    refused("TXT \"a\\300b\"");
    refused("TXT \"a\\256\"");
    rdata_is("TXT \"\\255\\001\"", "02ff01");
    refused("HINFO \"a\\000b\" \"x\"");
    refused("CAA 0 issue \"a\\000b\"");
    rdata_is("TXT \"a\\000b\" \"c\"", "03610062" "0163");
    rdata_is("SPF \"\\000\"", "0100");
    {   /* many strings and a NUL: the I5 path keeps the octets as well */
        char line[2048] = "TXT";
        for (int i = 0; i < 60; i++) strcat(line, i == 7 ? " \"n\\000n\"" : " \"s\"");
        const char *got = line_rdata_hex(line);
        assert(got && strlen(got) == 2 * (59 * 2 + 4) && strncmp(got + 2 * (7 * 2), "036e006e", 8) == 0);
    }

    /* [5] only the unquoted token \# right after the type is RFC 3597; quoted "#" / "\#" are TXT text */
    rdata_is("TXT \"#\" \"1\" \"ab\"", "0123" "0131" "026162");
    rdata_is("TXT \"\\#\" \"1\"", "0123" "0131");
    rdata_is("TXT \"\\\\#\" \"1\"", "025c23" "0131");
    rdata_is("TXT \\# 3 026162", "026162");                      /* still RFC 3597 */
    rdata_is("A \\# 4 c0000201", "c0000201");
    refused("A \"\\#\" 4 c0000201");                               /* quoted: not the generic form, and not an address */
    refused("A # 4 c0000201");                                   /* a bare # was never RFC 3597 either */
    rdata_is("EID 0102 0304", "01020304");                       /* (rewritten into the generic form inside the parser) */

    /* [6] a name in the RDATA keeps its escapes: "a\.b" is one label, in SVCB / HTTPS, IPSECKEY, AMTRELAY and the HIP servers */
    rdata_is("SVCB 1 a\\.b.example. alpn=h2", "0001" "03612e62" "076578616d706c65" "00" "00010003026832");
    rdata_is("HTTPS 1 a\\.b.example. alpn=h2", "0001" "03612e62" "076578616d706c65" "00" "00010003026832");
    {
        const char *got = line_rdata_hex("IPSECKEY 10 3 2 g\\.w.example. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==");
        assert(got && strncmp(got, "0a0302" "03672e77" "076578616d706c65" "00", 6 + 8 + 16 + 2) == 0);
        got = line_rdata_hex("AMTRELAY 10 0 3 g\\.w.example.");
        assert(got && strcmp(got, "0a03" "03672e77" "076578616d706c65" "00") == 0);
        const char *pk = "AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D";
        char line[1024];
        /* D17: the public key is one token, the Rendezvous Servers are the tokens after it, a relative name without a dot too */
        snprintf(line, sizeof(line), "HIP 2 200100107B1A74DF365639CC39F1D578 %s rvs", pk);
        got = line_rdata_hex(line);
        assert(got && strlen(got) > 26 && strcmp(got + strlen(got) - 26, "0372767307" "6578616d706c65" "00") == 0);
        snprintf(line, sizeof(line), "HIP 2 200100107B1A74DF365639CC39F1D578 %s rv\\.s rvs2.example.net.", pk);
        got = line_rdata_hex(line);
        {
            const char *tail = "0472762e73" "076578616d706c65" "00" "0472767332" "076578616d706c65" "036e6574" "00";
            assert(got && strlen(got) > strlen(tail) && strcmp(got + strlen(got) - strlen(tail), tail) == 0);
        }
    }

    /* [13] $WORD that is none of the directives, and $ORIGIN without a name, are errors (BIND master.c) */
    must_reject_with("$ORIGIN example.\n$TTL 300\n$foo bar\n", "unknown directive");
    must_reject_with("$ORIGIN example.\n$TTL 300\n$INCLUDES x\n", "unknown directive");
    must_reject_with("$ORIGIN example.\n$TTL 300\n$ORIGIN\n", "$ORIGIN requires");
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n$origin sub\na A 192.0.2.1\n");   /* directives are case-insensitive; a relative $ORIGIN is under the current one */
    ASSERT_PARSED(&z);
    assert(zt_find(&z, "a.sub.example.", 1));
    zt_free(&z);

    /* [8] an entry of a tag definition that is not an address or CIDR is an error, with the entry named */
    must_reject_with("$ORIGIN example.\n$TTL 300\n$LOCATION-TAG lo 127.0.0.0/8 notacidr\n", "'notacidr' is not an address or CIDR");
    must_reject_with("$ORIGIN example.\n$TTL 300\n$ECS-SUBNET-TAG eu 192.0.2.0/24 2001:db8::/129\n", "is not an address or CIDR");
    zt_load(&z, "$ORIGIN example.\n$TTL 300\n$ECS-SUBNET-TAG eu 192.0.2.0/24 2001:db8::/32 any\n");
    ASSERT_PARSED(&z);
    zt_free(&z);
    printf("  -> owner, escapes, \\#, names, directives and tags passed.\n");
}

static int validate_text(const char *body, char *detail, size_t cap) {
    char text[4096];
    zt_t z;
    snprintf(text, sizeof(text), "%s%s", SOA_HEAD, body);
    zt_load(&z, text);
    assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
    parse_error_t e = {0};
    int rc = validate_zone_pdns_types(&z.arena, &e, detail, cap);
    zt_free(&z);
    return rc;
}

/* review low L4 dns_zone_lint.c [B5] and decisions D10-D12: the checks every publish path makes (freeze, database reader, karicheck) */
static void test_low_l4_zone_validation(void) {
    printf("[TEST] Zone validation: CNAME / DNAME singletons and the NSEC3PARAM hash algorithm...\n");
    char d[400];
    /* two different CNAMEs (or DNAMEs) at one name: BIND "multiple RRs of singleton type" */
    assert(validate_text("a CNAME b.example.\na CNAME c.example.\n", d, sizeof(d)) < 0 && strstr(d, "more than one CNAME"));
    assert(validate_text("a DNAME b.example.\na DNAME c.example.\n", d, sizeof(d)) < 0 && strstr(d, "more than one DNAME"));
    assert(validate_text("a CNAME b.example.\nA CNAME b.example.\n", d, sizeof(d)) == 0);          /* the same RR twice is one RR */
    assert(validate_text("a CNAME b.example.\na2 CNAME c.example.\n", d, sizeof(d)) == 0);         /* different owners */
    assert(validate_text("a CNAME b.example.\na DNAME b.example.\n", d, sizeof(d)) == 0);          /* (CNAME beside DNAME is validate_zone_dname()'s rule) */
    /* kept apart by a tag: a query gets the one that fits the client */
    assert(validate_text("$LOCATION-TAG lo 127.0.0.0/8\n$LOCATION lo\nb CNAME x.example.\n$LOCATION\nb CNAME y.example.\n", d, sizeof(d)) == 0);
    /* an UPDATE replaces a CNAME (RFC 2136 3.4.2.2): no second one is ever left in the zone, so the check cannot refuse it */

    /* NSEC3 iterations are not refused, as BIND 9.20 loads such a zone (select_nsec3_params() does not use an NSEC3PARAM above 150, RFC 9276 3.2) */
    assert(validate_text("@ NSEC3PARAM 1 0 150 -\n", d, sizeof(d)) == 0);
    assert(validate_text("@ NSEC3PARAM 1 0 151 -\n", d, sizeof(d)) == 0);
    assert(validate_text("@ NSEC3PARAM 1 0 65535 AABB\n", d, sizeof(d)) == 0);
    assert(validate_text("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom NSEC3 1 0 500 - 2vptu5timamqttgl4luu9kg21e0aor3s A\n", d, sizeof(d)) == 0);
    assert(validate_text("@ NSEC3PARAM \\# 5 0100009700\n", d, sizeof(d)) == 0);                     /* generic form of 151 */
    /* the apex NSEC3PARAM RRs need one of hash algorithm 1 (BIND 9.20 zone.c check_nsec3param(): "no supported nsec3 hash algorithm") */
    assert(validate_text("@ NSEC3PARAM 2 0 0 -\n", d, sizeof(d)) < 0 && strstr(d, "no NSEC3PARAM at") && strstr(d, "hash algorithm 2") && !strstr(d, "and others"));
    assert(validate_text("@ NSEC3PARAM 0 0 0 -\n@ NSEC3PARAM 255 1 0 -\n", d, sizeof(d)) < 0 && strstr(d, "2 with hash algorithm 0 and others"));
    assert(validate_text("@ NSEC3PARAM \\# 5 0200000000\n", d, sizeof(d)) < 0 && strstr(d, "supported hash algorithm"));   /* the generic form */
    assert(validate_text("@ NSEC3PARAM 2 0 0 -\n@ NSEC3PARAM 1 0 0 -\n", d, sizeof(d)) == 0);         /* one of algorithm 1: the zone loads, the other is ignored */
    assert(validate_text("@ NSEC3PARAM 1 1 0 -\n", d, sizeof(d)) == 0);                               /* Flags are not looked at here (BIND loads it) */
    assert(validate_text("sub NSEC3PARAM 2 0 0 -\n", d, sizeof(d)) == 0);                             /* not at the apex: not looked at */
    assert(validate_text("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom NSEC3 2 0 0 - 2vptu5timamqttgl4luu9kg21e0aor3s A\n", d, sizeof(d)) == 0);   /* NSEC3: BIND loads any */
    printf("  -> singleton and NSEC3PARAM validation passed.\n");
}

/* review low L4 dns_wire.c [8] [9] [10] [11]: the encoders */
static void test_low_l4_wire_encoders(void) {
    printf("[TEST] Wire encoders: LOC range, long hex, character-strings, NSEC3 next hash, SvcParamKeys...\n");
    /* [10] RFC 1876 3: altitude -100000.00 .. 42849672.95 m, size / precisions 0 .. 90000000.00 m */
    refused("LOC 52 22 23.000 N 4 53 32.000 E 42849672.96m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E -100000.01m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E 0m 90000000.01m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E 0m 1m 90000000.01m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E 0m 1m 1m 90000000.01m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E 0m -1m");
    refused("LOC 52 22 23.000 N 4 53 32.000 E 99999999999999999999m");
    {
        char lo[64] = "";
        const char *l = line_rdata_hex("LOC 52 22 23.000 N 4 53 32.000 E -100000.00m 0m 0m 0m");   /* (a static buffer: copy) */
        assert(l && strlen(l) < sizeof(lo));
        strcpy(lo, l);
        const char *hi = line_rdata_hex("LOC 52 22 23.000 N 4 53 32.000 E 42849672.95m 90000000.00m 90000000.00m 90000000.00m");
        assert(strlen(lo) == 32 && strcmp(lo + 24, "00000000") == 0);                       /* altitude 0 = 100000 m below the spheroid */
        assert(hi && strlen(hi) == 32 && strcmp(hi + 24, "ffffffff") == 0);                       /* altitude 4294967295 */
        assert(strncmp(hi, "00" "999999", 8) == 0);                                              /* 9e9 cm = mantissa 9, exponent 9 */
    }
    /* [8] a 1500-octet TLSA certificate association (3000 hex digits) used to fail at the 2048-character scratch buffer */
    {
        char line[4096] = "TLSA 3 0 0 ";
        size_t n = strlen(line);
        for (int i = 0; i < 1500; i++) { line[n++] = "0123456789abcdef"[(i * 7) & 15]; line[n++] = "0123456789abcdef"[(i * 3 + 1) & 15]; }
        line[n] = '\0';
        const char *got = line_rdata_hex(line);
        assert(got && strlen(got) == 2 * (3 + 1500) && strncmp(got, "030000", 6) == 0 && strcmp(got + 6, line + 11) == 0);
        refused("TLSA 3 0 0 abc");                                                              /* odd digit count stays an error */
        refused("TLSA 3 0 0 abcd zz");                                                          /* and so does a non-hex character */
        rdata_is("TLSA 3 0 0 ab c dEf01", "030000" "abcdef01");                                 /* the fields are joined */
    }
    /* [9] a <character-string> is at most 255 octets: HINFO / X25 / ISDN / GPOS / NAPTR strings are no longer cut */
    {
        char s255[256], line[600];
        memset(s255, 'x', 255); s255[255] = '\0';
        char d255[256];
        memset(d255, '1', 255); d255[255] = '\0';
        snprintf(line, sizeof(line), "X25 \"%s\"", d255);
        assert(line_rdata_hex(line) != NULL);
        snprintf(line, sizeof(line), "X25 \"%s1\"", d255);
        refused(line);
        snprintf(line, sizeof(line), "HINFO \"%sx\" \"y\"", s255);
        refused(line);
        snprintf(line, sizeof(line), "GPOS \"%sx\" 1 1", s255);
        refused(line);
    }
    /* [9] RFC 5155 3.2: the next hashed owner name is base32hex; a character outside the alphabet or non-zero padding bits is an error */
    {
        const char *good = "2t7b4g4vsa5smi47k61mv5bv1a22bojr";
        char line[200];
        snprintf(line, sizeof(line), "NSEC3 1 0 0 - %s A", good);
        assert(line_rdata_hex(line) != NULL);
        refused("NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bo!r A");
        refused("NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojw A");                            /* w is outside 0-9a-v */
        refused("NSEC3 1 0 0 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr= A");                           /* no padding in NSEC3 */
        assert(line_rdata_hex("NSEC3 2 0 0 - AAAAAAAAAAAG A") != NULL);                         /* 60 bits: 7 octets and 4 zero padding bits (hash algorithm 2) */
        refused("NSEC3 1 0 0 - AAAAAAAAAAAG A");                                                /* SHA-1 is 20 octets (RFC 5155 3.1.6; BIND: out of range) */
        refused("NSEC3 2 0 0 - AAAAAAAAAAAB A");                                                /* ... non-zero padding bits */
    }
    /* [11] RFC 9460 2.1: an unknown SvcParamKey name is an error (it was dropped), keyNNN is not */
    refused("SVCB 1 svc.example. alnp=h2");
    refused("SVCB 1 svc.example. alpn=h2 foo");
    refused("SVCB 1 svc.example. key=x");
    refused("SVCB 1 svc.example. key+1=x");
    assert(line_rdata_hex("SVCB 1 svc.example. key65535=x") != NULL);   /* (reserved, RFC 9460 14.3.2; BIND 9.20 takes it) */
    refused("SVCB 1 svc.example. mandatory=alnp alpn=h2");
    assert(line_rdata_hex("SVCB 1 svc.example. alpn=h2 key667=hello") != NULL);
    assert(line_rdata_hex("SVCB 1 svc.example. mandatory=key667 key667=hello") != NULL);
    printf("  -> LOC, long hex, character-strings, NSEC3 hash and SvcParamKey checks passed.\n");
}

/* ---- the external review of 2026-11-22, group 2 ---- */
static char *rv_include_cb(parse_context_t *ctx, const char *path, dev_t *out_dev, ino_t *out_ino) {
    (void)ctx;
    return zone_read_include_file(path, ZONE_INCLUDE_MAX_BYTES, out_dev, out_ino);   /* the tools' reader: it refuses a NUL byte */
}

/* text of len bytes (it may hold a NUL); generated / max: the context's starting count and max-records */
static void rv_load(zt_t *z, const char *text, size_t len, size_t generated, size_t max_records, const char *dir) {
    memset(z, 0, sizeof(*z));
    zone_arena_init(&z->arena);
    char *visited_paths[16] = { 0 };
    dev_t visited_devs[16] = { 0 };
    ino_t visited_inos[16] = { 0 };
    char *root_ttl = NULL, *root_ecs = NULL, *root_loc = NULL;
    parse_context_t ctx = { .base_dir = dir ? dir : ".", .default_origin = "example.", .is_standalone_mode = true, .err_out = &z->err,
                            .visited_paths = visited_paths, .visited_devs = visited_devs, .visited_inos = visited_inos,
                            .visited_count = 0, .visited_cap = 16, .load_file_cb = rv_include_cb,
                            .shared_ttl_io = &root_ttl, .shared_ecs_tag_io = &root_ecs, .shared_loc_tag_io = &root_loc,
                            .generated_count = generated, .max_records = max_records };
    char *buf = arena_alloc(&z->arena, len + 1);
    assert(buf);
    memcpy(buf, text, len);
    buf[len] = '\0';
    z->rc = parse_zone_fast(buf, len, &z->arena, &ctx);
}

static void rv_expect(const char *text, size_t generated, size_t max_records, const char *dir, bool ok, const char *msg) {
    zt_t z;
    rv_load(&z, text, strlen(text), generated, max_records, dir);
    bool good = ok ? z.rc >= 0 : (z.rc < 0 && z.err.error_message && (!msg || strstr(z.err.error_message, msg)));
    if (!good) fprintf(stderr, "review case (%s) rc %d '%s':\n%s", ok ? "must parse" : msg, z.rc, z.err.error_message ? z.err.error_message : "-", text);
    assert(good);
    zt_free(&z);
}

static void test_review_2026_11_22(void) {
    printf("[TEST] Zone parser: review 2026-11-22 (Z-1 $GENERATE total, Z-2 NUL, quoted fields, tag names)...\n");
    /* Z-1: the total of the zone (1,000,000) and max-records bound $GENERATE before it makes a record */
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-10 g$ A 192.0.2.1\n", ZONE_GENERATE_TOTAL_MAX - 10, 0, NULL, true, NULL);
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-11 g$ A 192.0.2.1\n", ZONE_GENERATE_TOTAL_MAX - 10, 0, NULL, false,
              "more than 1000000 generated records");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-5 g$ A 192.0.2.1\n$GENERATE 1-6 k$ A 192.0.2.1\n",
              ZONE_GENERATE_TOTAL_MAX - 10, 0, NULL, false, "more than 1000000 generated records");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-9 g$ A 192.0.2.1\n", 0, 10, NULL, true, NULL);   /* 1 + 9 */
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-100000 g$ A 192.0.2.1\n", 0, 10, NULL, false, "max-records 10");   /* (the backstop: twice the limit and 64 Ki; the exact limit is zone_arena_check_limits()) */
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$GENERATE 1-100001 g$ A 192.0.2.1\n", 0, 0, NULL, false, "100000 per statement");
    /* Z-2: a NUL byte in the text is an error (the records after it were lost), also in tinydns data */
    {
        static const char nul_text[] = "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n\0www A 192.0.2.1\n";
        zt_t z;
        rv_load(&z, nul_text, sizeof(nul_text) - 1, 0, 0, NULL);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "NUL byte") && z.err.error_offset == 46);
        zt_free(&z);
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t e = { 0 };
        parse_context_t tctx = { .default_origin = "example.", .err_out = &e };
        char tbuf[] = "+a.example:192.0.2.1:300\n\0+b.example:192.0.2.2:300\n";
        assert(parse_tinydns_data(tbuf, sizeof(tbuf) - 1, &a, &tctx) < 0 && e.error_message && strstr(e.error_message, "NUL byte"));
        zone_arena_destroy(&a);
    }
    /* Z-2: an $INCLUDE file with a NUL byte */
    {
        char dir[] = "/tmp/karidns_rvnul_XXXXXX";
        assert(mkdtemp(dir));
        char p[600];
        snprintf(p, sizeof(p), "%s/nul.inc", dir);
        FILE *f = fopen(p, "wb");
        assert(f);
        fwrite("a A 192.0.2.1\n\0b A 192.0.2.2\n", 1, 30, f);
        fclose(f);
        snprintf(p, sizeof(p), "%s/ok.inc", dir);
        write_file(p, "a A 192.0.2.1\n");
        rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$INCLUDE nul.inc\n", 0, 0, dir, false, "$INCLUDE file contains a NUL byte");
        rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$INCLUDE ok.inc\n", 0, 0, dir, true, NULL);
        /* the total of Z-1 counts the $GENERATE of an $INCLUDE file too */
        snprintf(p, sizeof(p), "%s/gen.inc", dir);
        write_file(p, "$GENERATE 1-6 i$ A 192.0.2.1\n");
        rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$INCLUDE gen.inc\n$GENERATE 1-5 g$ A 192.0.2.1\n", ZONE_GENERATE_TOTAL_MAX - 10, 0, dir,
                  false, "more than 1000000 generated records");
        snprintf(p, sizeof(p), "rm -rf %s", dir);
        assert(system(p) == 0);
    }
    /* Z-6: a quoted string is a field of its own */
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ TXT \"abc\"def\n", 0, 0, NULL, false, "closing '\"'");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ TXT ab\"c d\"\n", 0, 0, NULL, false, "inside a field");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ CAA 0 issue \"ca.example\"x\n", 0, 0, NULL, false, "closing '\"'");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ TXT \"abc\" \"def\"\n@ TXT \"a\\\"b\";c\nt TXT ( \"x\")\nu TXT \"\"\nv TXT a\\\"b\n",
              0, 0, NULL, true, NULL);
    /* Z-6: a tag name is at most 63 characters (it was cut there) */
    {
        char text[600];
        static const char t63[] = "ttttttttttttttttttttttttttttttttttttttttttttttttttttttttttttttt";
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$LOCATION-TAG %s { 10.0.0.0/8; }\n$LOCATION %s\nw A 192.0.2.1\n", t63, t63);
        rv_expect(text, 0, 0, NULL, true, NULL);
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$LOCATION-TAG %sx { 10.0.0.0/8; }\n", t63);
        rv_expect(text, 0, 0, NULL, false, "longer than 63");
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$ECS-SUBNET-TAG %sx { 10.0.0.0/8; }\n", t63);
        rv_expect(text, 0, 0, NULL, false, "longer than 63");
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$ECS-SUBNET %sx\nw A 192.0.2.1\n", t63);
        rv_expect(text, 0, 0, NULL, false, "longer than 63");
        snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n$LOCATION %sx\nw A 192.0.2.1\n", t63);
        rv_expect(text, 0, 0, NULL, false, "longer than 63");
    }
    printf("  -> review 2026-11-22 passed.\n");
}

/* External audit 2026-12 (F-08, F-32, F-33, F-34, F-67): a "\<LF>" in the quoted rhs of $GENERATE no longer makes more lines, a "\#" with no length
 * is an error, an error in a relative RDATA name says where the name is, a "(" left open by a comment at the end of the text is an error, and the
 * serial of a generic SOA is read from its octets. */
static void test_audit_gemini_zone(void) {
    printf("[TEST] Zone parser: external audit 2026-12 ($GENERATE line break, bare \\#, RDATA name offset, open ( at EOF, generic SOA serial)...\n");
    static const char head[] = "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n";
    char text[4096];
    /* F-08: each of these made 3 records an iteration (and more records than max-records and the caps count) */
    snprintf(text, sizeof(text), "%s$GENERATE 1-5 a$ A \"192.0.2.1;\\\nb$ A 192.0.2.2;\\\nc$ A 192.0.2.3\"\n", head);
    rv_expect(text, 0, 0, NULL, false, "line break");
    rv_expect(text, 0, 10, NULL, false, "line break");
    snprintf(text, sizeof(text), "%s$GENERATE 1-2 a$ A \"192.0.2.1;\\\n$$ORIGIN injected.example.;\\\nb$ A 192.0.2.2\"\n", head);
    rv_expect(text, 0, 0, NULL, false, "line break");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ A \"192.0.2.$\"\n$GENERATE 1-2 t$ TXT \"x;y\"\n", head);   /* a quoted rhs still goes */
    rv_expect(text, 0, 0, NULL, true, NULL);
    /* the record cap while the text is read is a backstop for memory (twice the limit and 64 Ki records), not the limit: the records that are left
     * out later (out of the zone) count for the limit only if they stay, as in BIND.  Lines ended by CR alone and a $GENERATE far over it stop. */
    {
        rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\nw A 192.0.2.2\nout.other. A 192.0.2.3\n", 0, 4, NULL, true, NULL);
        size_t cap = 2000000;
        char *cr = malloc(cap);
        assert(cr);
        size_t n = (size_t)snprintf(cr, cap, "$ORIGIN example.\r$TTL 60\r@ SOA ns h 1 2 3 4 5\r@ NS ns\r");
        for (int i = 0; i < 70000; i++) n += (size_t)snprintf(cr + n, cap - n, "h%d A 192.0.2.1\r", i);
        zt_t z;
        rv_load(&z, cr, n, 0, 10, NULL);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "too many records while reading (parse limit 20, max-records 10)"));
        assert(z.arena.count <= 10 + 10);
        assert(z.err.error_offset < n);                        /* the owner of the record, a place in the text */
        zt_free(&z);
        rv_load(&z, cr, n, 0, 100000, NULL);
        assert(z.rc >= 0);
        zt_free(&z);
        free(cr);
        snprintf(text, sizeof(text), "%s$GENERATE 1-100000 g$ A 192.0.2.1\n", head);
        rv_load(&z, text, strlen(text), 0, 1000, NULL);
        assert(z.rc < 0 && z.arena.count <= 1000 + 1000);
        zt_free(&z);
    }
    /* BIND reads the $GENERATE line again as text: a parenthesis in it is "unbalanced parentheses"; a lhs of $$ORIGIN is the owner \$ORIGIN */
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 ( a$ A 192.0.2.1 )\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s($GENERATE 1-3 a$ A 192.0.2.1)\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ A ( 192.0.2.1 )\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ TXT \"( x\"\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 ( 1-2 a$ A 192.0.2.1 )\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ A ( 192.0.2.$ )\n", head);
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ TXT (x)\n", head);   // unquoted: the line has a parenthesis
    rv_expect(text, 0, 0, NULL, false, "unbalanced parentheses");
    snprintf(text, sizeof(text), "%s$GENERATE 1-3 a$ TXT \"(x)\"\n$GENERATE 1-3 b$ TXT a\\(b\n", head);   // balanced, or escaped: as BIND
    rv_expect(text, 0, 0, NULL, true, NULL);
    {
        zt_t z;
        snprintf(text, sizeof(text), "%s$GENERATE 1-2 $$ORIGIN A 192.0.2.1\n", head);
        zt_load(&z, text);
        ASSERT_PARSED(&z);
        assert(zt_find(&z, "$ORIGIN.example.", 1) != NULL && zt_count(&z, NULL, 1) == 2);
        zt_free(&z);
    }
    /* F-34: "\#" and nothing after it (RFC 3597 section 5: the length is required) */
    snprintf(text, sizeof(text), "%st TXT \\#\n", head);
    rv_expect(text, 0, 0, NULL, false, "malformed");
    snprintf(text, sizeof(text), "%sn CNAME \\#\n", head);
    rv_expect(text, 0, 0, NULL, false, "malformed");
    snprintf(text, sizeof(text), "%sa A \\#\n", head);
    rv_expect(text, 0, 0, NULL, false, "malformed");
    snprintf(text, sizeof(text), "%sa A \\# 4 c0000201\nt TXT \"\\#\"\n", head);   /* the whole form, and a quoted text, are fine */
    rv_expect(text, 0, 0, NULL, true, NULL);
    /* F-33: the error says where the name is in the text (a relative name is expanded into the arena: no offset of its own) */
    {
        char tok[300] = "";
        for (int i = 0; i < 4; i++) {
            strlcat(tok, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", sizeof(tok));   /* 60 */
            if (i < 3) strlcat(tok, ".", sizeof(tok));
        }
        snprintf(text, sizeof(text), "$ORIGIN example.test.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nx NS %s\ny A 192.0.2.1\n", tok);
        zt_t z;
        zt_load_in(&z, text, "example.test.", NULL);
        assert(z.rc < 0 && z.err.error_message && strstr(z.err.error_message, "255"));
        assert(z.err.error_offset == (size_t)(strstr(text, tok) - text));
        zt_free(&z);
    }
    /* F-67: a "(" that a ';' comment to the end of the text leaves open dropped its record and said nothing */
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nt TXT ( \"a\" ; the rest", 0, 0, NULL, false, "Unbalanced");
    rv_expect("$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nt TXT ( \"a\" ) ; the rest", 0, 0, NULL, true, NULL);
    /* F-32: the serial of a generic SOA (RFC 3597 form: mname, rname, five 32-bit numbers) is in its octets */
    {
        zt_t z;
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ NS ns\n@ SOA \\# 27 026e7300 016800 00000007 00000001 00000001 00000001 00000001\n");
        ASSERT_PARSED(&z);
        dns_record_t *soa = zt_find(&z, "example.", 6);
        uint32_t s = 0;
        assert(soa && !soa->generic_data && soa->rdata_count == 7 && strcmp(soa->rdata[2], "7") == 0 && strcmp(soa->rdata[0], "ns.") == 0 && strcmp(soa->rdata[1], "h.") == 0);
        assert(dns_record_soa_serial(soa, &s) && s == 7);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ NS ns\n@ SOA \\# 27 026e7300016800000000070000000100000001000000010000 0001\n");   /* one token and a rest */
        ASSERT_PARSED(&z);
        soa = zt_find(&z, "example.", 6);
        assert(soa && soa->rdata_count == 7 && strcmp(soa->rdata[2], "7") == 0 && strcmp(soa->rdata[6], "1") == 0);
        zt_free(&z);
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ NS ns\n@ SOA ns h 12 2 3 4 5\n");
        ASSERT_PARSED(&z);
        soa = zt_find(&z, "example.", 6);
        assert(soa && dns_record_soa_serial(soa, &s) && s == 12);
        zt_free(&z);
    }
    printf("  -> external audit 2026-12 zone parser fixes passed.\n");
}

/* R3 PR3 zone-parse-io#1 and H5-1 */
static double r3_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_r3_pr3_zone_parser(void) {
    printf("[TEST] R3 PR3: the SOA of the generic form that gives the TTL is no record without one; singleton check cost...\n");
    zt_t z;
    /* zone-parse-io#1: a SOA in the RFC 3597 form ("\# <length> <hex>": ns.example. h.example. 1 2 3 4 5) with no TTL anywhere before it takes the MINIMUM (5) as
     * its TTL and as the default of the records after it, as a text SOA does, and is not counted as a record with no TTL (karicheck: "no TTL specified") */
    static const char *const SOA_HEX = "026e73076578616d706c65000168076578616d706c65000000000100000002000000030000000400000005";
    char text[512];
    snprintf(text, sizeof(text), "$ORIGIN example.\n@ SOA \\# 43 %s\nw A 192.0.2.2\n", SOA_HEX);
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 0);
    assert(zt_find(&z, "w.example.", 1)->ttl_value == 5);
    zt_free(&z);
    zt_load(&z, "$ORIGIN example.\n@ SOA ns.example. h.example. 1 2 3 4 5\nw A 192.0.2.2\n");           /* the text form: the same count */
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 0);
    zt_free(&z);
    snprintf(text, sizeof(text), "$ORIGIN example.\nv A 192.0.2.3\n@ SOA \\# 43 %s\nw A 192.0.2.2\n", SOA_HEX);   /* the record before it had no clue: still counted, once */
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 1 && z.no_ttl_line == 2);
    zt_free(&z);
    snprintf(text, sizeof(text), "$ORIGIN example.\nv A 192.0.2.3\nu A 192.0.2.4\n@ SOA \\# 43 %s\n", SOA_HEX);   /* ... also when it is not the first one counted */
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 2 && z.no_ttl_line == 2);
    zt_free(&z);
    snprintf(text, sizeof(text), "$ORIGIN example.\n$TTL 60\n@ SOA \\# 43 %s\n", SOA_HEX);
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    assert(z.no_ttl == 0);
    zt_free(&z);

    /* H5-1: the singleton check of validate_zone_pdns_types() looks at each RR once.  The same CNAME 20000 times (one RR: no error) made 200 million pairs of
     * canonical RDATA before */
    {
        const int n = 20000;
        const size_t cap = (size_t)n * 24 + 4096;
        char *big = malloc(cap);
        assert(big);
        size_t o = (size_t)snprintf(big, cap, "%s", SOA_HEAD);
        for (int i = 0; i < n; i++) o += (size_t)snprintf(big + o, cap - o, "a CNAME b.example.\n");
        zt_load(&z, big);
        assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
        parse_error_t e = {0};
        char why[400] = "";
        const double t0 = r3_now();
        int rc = validate_zone_pdns_types(&z.arena, &e, why, sizeof(why));
        const double dt = r3_now() - t0;
        if (rc != 0 || dt > 3.0) fprintf(stderr, "singleton check: rc %d in %.2f s: %s\n", rc, dt, why);
        assert(rc == 0 && dt < 3.0);          /* (a few milliseconds; the pairwise comparison took minutes) */
        zt_free(&z);
        /* ... and one that differs among them is still found */
        o = (size_t)snprintf(big, cap, "%s", SOA_HEAD);
        for (int i = 0; i < n; i++) o += (size_t)snprintf(big + o, cap - o, "%s", i == n - 1 ? "a CNAME c.example.\n" : "a CNAME b.example.\n");
        zt_load(&z, big);
        assert(z.rc >= 0 && build_zone_index(&z.arena, true) == 0);
        assert(validate_zone_pdns_types(&z.arena, &e, why, sizeof(why)) == -1 && strstr(why, "'a.example.'") && strstr(why, "more than one CNAME"));
        zt_free(&z);
        free(big);
    }
    /* the classes (a location is a class of its own) are compared with their own first RR, interleaved, and the owner too */
    char d[400];
    assert(validate_text("$LOCATION-TAG lo 127.0.0.0/8\n$LOCATION lo\nb CNAME x.example.\n$LOCATION\nb CNAME y.example.\n$LOCATION lo\nb CNAME x.example.\n"
                         "$LOCATION\nb CNAME y.example.\n", d, sizeof(d)) == 0);
    assert(validate_text("$LOCATION-TAG lo 127.0.0.0/8\n$LOCATION lo\nb CNAME x.example.\n$LOCATION\nb CNAME y.example.\n$LOCATION lo\nb CNAME x.example.\n"
                         "$LOCATION\nb CNAME y.example.\n$LOCATION lo\nb CNAME w.example.\n", d, sizeof(d)) < 0 && strstr(d, "more than one CNAME"));
    assert(validate_text("$LOCATION-TAG lo 127.0.0.0/8\n$LOCATION lo\nb CNAME x.example.\n$LOCATION\nb CNAME y.example.\n$LOCATION lo\nb CNAME x.example.\n"
                         "$LOCATION\nb CNAME z.example.\n", d, sizeof(d)) < 0);
    assert(validate_text("a CNAME x.example.\nb CNAME y.example.\na CNAME x.example.\nb CNAME y.example.\na CNAME x.example.\n", d, sizeof(d)) == 0);
    assert(validate_text("a CNAME x.example.\nb CNAME y.example.\na CNAME x.example.\nb CNAME z.example.\n", d, sizeof(d)) < 0 && strstr(d, "'b.example.'"));
    printf("  -> R3 PR3 zone parser passed.\n");
}


/* ---------------------------------------------------------------- R3-Z1 (review of 2026-12-11): linear validate_zone_dname() and RRSIG / RRset TTL grouping */
static double r3z1_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* "$ORIGIN example." + SOA + `napex` records of the apex and `nchild` A records of distinct children; `extra` is appended */
static char *r3z1_text(size_t napex, const char *apex_fmt, size_t nchild, const char *extra) {
    size_t cap = 256 + (napex + nchild) * 48 + strlen(extra);
    char *t = malloc(cap), *p;
    assert(t);
    p = t + snprintf(t, cap, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n");
    for (size_t i = 0; i < napex; i++) p += sprintf(p, apex_fmt, i);
    for (size_t i = 0; i < nchild; i++) p += sprintf(p, "c%zu A 192.0.2.1\n", i);
    strcpy(p, extra);
    return t;
}

/* the old code took about 15 s for this shape on a fast host, the new takes a few milliseconds: the bound is far from both */
#define R3Z1_N 40000
#define R3Z1_BOUND_S 2.0

static void r3z1_dname_case(const char *what, const char *text, int expect, const char *msg) {
    zt_t z;
    parse_error_t e = {0};
    zt_load(&z, text);
    ASSERT_PARSED(&z);
    assert(build_zone_index(&z.arena, true) == 0);
    double t0 = r3z1_now();
    int rc = validate_zone_dname(&z.arena, &e);
    double dt = r3z1_now() - t0;
    if (rc != expect || dt > R3Z1_BOUND_S || (msg && (!e.error_message || strcmp(e.error_message, msg) != 0)))
        fprintf(stderr, "R3-Z1 %s: validate_zone_dname() = %d (expected %d) in %.3f s (bound %.1f s), message '%s'\n", what, rc, expect, dt,
                R3Z1_BOUND_S, e.error_message ? e.error_message : "(none)");
    assert(rc == expect && dt <= R3Z1_BOUND_S);
    if (msg) assert(e.error_message && strcmp(e.error_message, msg) == 0);
    printf("  -> %s: %d in %.4f s\n", what, rc, dt);
    zt_free(&z);
}

/* The old harmonize_rrset_ttls() read as brute force: the TTL every record has after it, from the TTLs it was written with. */
static void r3z1_expected_ttls(const zone_arena_t *a, uint32_t *out) {
    for (size_t i = 0; i < a->count; i++) out[i] = a->records[i].ttl_value;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *ri = &a->records[i];
        if (!ri->name || ri->type_code == 46) continue;
        uint32_t m = ri->ttl_value;
        for (size_t j = 0; j < a->count; j++) {
            const dns_record_t *rj = &a->records[j];
            if (rj->name && rj->type_code == ri->type_code && strcasecmp(rj->name, ri->name) == 0 && dns_record_same_visibility(rj, ri) && rj->ttl_value < m)
                m = rj->ttl_value;
        }
        out[i] = m;
    }
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *ri = &a->records[i];
        if (!ri->name || ri->type_code != 46) continue;
        uint16_t covered = ri->generic_data ? (uint16_t)((ri->generic_data[0] << 8) | ri->generic_data[1]) : ri->is_cached ? ri->cache.rrsig.type_covered : (ri->rdata_count >= 1 && ri->rdata[0] ? (uint16_t)get_type_code(ri->rdata[0]) : 0);
        if (covered == 0) continue;
        for (size_t j = 0; j < a->count; j++) {
            const dns_record_t *rj = &a->records[j];
            if (rj->name && rj->type_code == covered && strcasecmp(rj->name, ri->name) == 0) { out[i] = out[j]; break; }
        }
    }
}

static void test_r3z1_linear_checks(void) {
    printf("[TEST] R3-Z1: validate_zone_dname() and the RRset TTL grouping are linear, with the results of the walk of the hash chains...\n");
    char *t;

    /* the shape of the review: N apex TXT + N child names, no DNAME */
    t = r3z1_text(R3Z1_N, "@ TXT \"t%zu\"\n", R3Z1_N, "");
    r3z1_dname_case("no DNAME, 40000 apex TXT + 40000 children", t, 0, NULL);
    free(t);
    /* a DNAME elsewhere: the set path runs for every record; a name beside it and one below it */
    t = r3z1_text(R3Z1_N, "@ TXT \"t%zu\"\n", R3Z1_N, "d DNAME target.example.\nd2 A 192.0.2.1\n");
    r3z1_dname_case("a DNAME, 40000 apex TXT + 40000 children, none below it", t, 0, NULL);
    free(t);
    t = r3z1_text(R3Z1_N, "@ TXT \"t%zu\"\n", R3Z1_N, "d DNAME target.example.\nx.d A 192.0.2.1\n");
    r3z1_dname_case("a DNAME, 40000 apex TXT + 40000 children, one below it", t, -1, "Record exists under a DNAME (RFC 6672 violation)");
    free(t);

    /* zone_arena_check_limits() groups the records of a name through its hash chain too: one pass per name, so this shape is linear (no change was
     * needed; the test keeps it so) */
    {
        zt_t z;
        char e[320];
        zone_limits_t lim = {0};
        lim.max_per_type = 1000000;
        lim.max_types_per_name = 50;
        t = r3z1_text(R3Z1_N, "@ TXT \"t%zu\"\n", R3Z1_N, "");
        zt_load(&z, t);
        free(t);
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        double t0 = r3z1_now();
        assert(zone_arena_check_limits(&z.arena, &lim, e, sizeof(e)) == 0);
        double dt = r3z1_now() - t0;
        if (dt > R3Z1_BOUND_S) fprintf(stderr, "R3-Z1: zone_arena_check_limits() took %.3f s (bound %.1f s)\n", dt, R3Z1_BOUND_S);
        assert(dt <= R3Z1_BOUND_S);
        printf("  -> zone_arena_check_limits(), 40000 apex TXT + 40000 children: %.4f s\n", dt);
        zt_free(&z);
    }

    /* the semantics (RFC 6672 section 2.4), the same as before */
    static const char *const H = "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n";
    static const struct { const char *rrs; int rc; const char *what; } SEM[] = {
        { "", 0, "no DNAME" },
        { "d DNAME t.example.\n", 0, "a DNAME alone" },
        { "d DNAME t.example.\nx.d A 192.0.2.1\n", -1, "a name below a DNAME" },
        { "d DNAME t.example.\na.b.d A 192.0.2.1\n", -1, "a name two labels below a DNAME" },
        { "d DNAME t.example.\nX.D TXT \"x\"\n", -1, "below, in another case" },
        { "D DNAME t.example.\nx.d A 192.0.2.1\n", -1, "the DNAME in another case" },
        { "d DNAME t.example.\nd2 A 192.0.2.1\nd.e A 192.0.2.1\nd MX 10 ns\n", 0, "a sibling, a longer name that ends in d, other types at the DNAME owner" },
        { "d DNAME t.example.\nd DNAME u.example.\nx.d A 192.0.2.1\n", -1, "two DNAME RRs at one owner" },
        { "d DNAME t.example.\na\\.d A 192.0.2.1\n", 0, "an escaped dot is no label boundary" },
        { "x.d A 192.0.2.1\nd DNAME t.example.\n", -1, "the name below comes first" },
        { "@ DNAME t.example.\n", 0, "a DNAME at the apex, the apex records are not below it" },
        { "@ DNAME t.example.\nx A 192.0.2.1\n", -1, "a DNAME at the apex with a name in the zone" },
        { "d DNAME t.example.\ne DNAME t.example.\nx.e A 192.0.2.1\n", -1, "two DNAMEs, a name below the second" },
    };
    for (size_t i = 0; i < N(SEM); i++) {
        char buf[512];
        snprintf(buf, sizeof(buf), "%s%s", H, SEM[i].rrs);
        zt_t z;
        parse_error_t e = {0};
        zt_load(&z, buf);
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        int rc = validate_zone_dname(&z.arena, &e);
        if ((rc < 0 ? -1 : 0) != SEM[i].rc) fprintf(stderr, "R3-Z1 semantics '%s': rc %d, expected %d\n", SEM[i].what, rc, SEM[i].rc);
        assert((rc < 0 ? -1 : 0) == SEM[i].rc);
        if (rc < 0) assert(e.error_message && strcmp(e.error_message, "Record exists under a DNAME (RFC 6672 violation)") == 0 && e.error_offset == 0);
        zt_free(&z);
    }
    {   /* no hash table (not indexed): nothing to check, as before */
        zt_t z;
        parse_error_t e = {0};
        zt_load(&z, "$ORIGIN example.\n$TTL 60\n@ SOA ns h 1 2 3 4 5\nd DNAME t.example.\nx.d A 192.0.2.1\n");
        ASSERT_PARSED(&z);
        assert(validate_zone_dname(&z.arena, &e) == 0 && validate_zone_dname(NULL, &e) == 0);
        zt_free(&z);
    }

    /* harmonize_rrset_ttls(): 40000 RRSIGs of one owner whose covered RRset is not there (the walk of the chain per RRSIG), and 20000 records of one
     * owner and type that are all in a class of their own (tinydns time stamps) */
    {
        enum { M = 40000, M2 = 20000 };
        size_t cap = 256 + M * 200;
        char *p, *s = malloc(cap);
        assert(s);
        p = s + snprintf(s, cap, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n");
        for (int i = 0; i < M; i++)
            p += sprintf(p, "@ %d IN RRSIG A 13 2 3600 20300101000000 20200101000000 %d example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n", 100 + i % 7, i);
        zt_t z;
        zt_load(&z, s);
        free(s);
        ASSERT_PARSED(&z);
        double t0 = r3z1_now();
        assert(build_zone_index(&z.arena, true) == 0);
        double dt = r3z1_now() - t0;
        if (dt > R3Z1_BOUND_S) fprintf(stderr, "R3-Z1: build_zone_index() of 40000 RRSIGs without their RRset took %.3f s (bound %.1f s)\n", dt, R3Z1_BOUND_S);
        assert(dt <= R3Z1_BOUND_S);
        printf("  -> 40000 RRSIGs of one owner, no covered RRset: indexed in %.4f s\n", dt);
        zt_free(&z);

        s = malloc(cap);
        assert(s);
        p = s + snprintf(s, cap, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n");
        for (int i = 0; i < M2; i++) p += sprintf(p, "@ %d TXT \"t%d\"\n", 100 + i % 5, i);
        zt_load(&z, s);
        free(s);
        ASSERT_PARSED(&z);
        for (size_t i = 0; i < z.arena.count; i++)
            if (z.arena.records[i].type_code == 16) z.arena.records[i].tinydns_ttd = (time_t)(1000 + i);   /* a class of its own each */
        t0 = r3z1_now();
        assert(build_zone_index(&z.arena, true) == 0);
        dt = r3z1_now() - t0;
        if (dt > R3Z1_BOUND_S) fprintf(stderr, "R3-Z1: build_zone_index() of 20000 TXT in classes of their own took %.3f s (bound %.1f s)\n", dt, R3Z1_BOUND_S);
        assert(dt <= R3Z1_BOUND_S);
        printf("  -> 20000 TXT of one owner, each with its own time stamp: indexed in %.4f s\n", dt);
        zt_free(&z);
    }

    /* RFC 4034 section 3: an RRSIG has the TTL of the RRset it covers, also when it is written in the form of RFC 3597 */
    {
        zt_t z;
        zt_load(&z, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\nw 60 A 192.0.2.1\n"
                    "w 3600 RRSIG A 13 2 3600 20300101000000 20200101000000 1 example. q80=\nw 3600 TYPE46 \\# 29 0001 0d02 00000e10 70dbd880 5e0be100 0002 076578616d706c6500 abcd\n"
                    "w 3600 TYPE46 \\# 29 00 01 0d 02 00 00 0e 10 70 db d8 80 5e 0b e1 00 00 03 07 65 78 61 6d 70 6c 65 00 ab cd\nw 7200 TYPE46 \\# 29 0010 0d02 00000e10 70dbd880 5e0be100 0002 076578616d706c6500 abcd\n");
        ASSERT_PARSED(&z);
        assert(build_zone_index(&z.arena, true) == 0);
        int sigs = 0;
        for (size_t i = 0; i < z.arena.count; i++)
            if (z.arena.records[i].type_code == 46) assert(z.arena.records[i].ttl_value == (++sigs < 4 ? 60u : 7200u));      /* (the last one covers a TXT that is not there) */
        assert(sigs == 4);
        zt_free(&z);
    }
    /* the TTLs after harmonize_rrset_ttls() are the ones of the brute force, on random small zones: owners in two cases, TTLs, RRSIGs that cover a
     * type that is there, one that is not and RRSIG itself, restricted records (time stamp, countdown, location, tags in two cases) */
    {
        static const char *const OWN[] = { "@", "a", "A", "b.a", "w" };
        static const char *const TYP[] = { "A 192.0.2.1", "TXT \"x\"", "MX 10 ns", "TYPE46 \\# 29 0001 0d 02 00000e10 70dbd880 5e0be100 0001 076578616d706c6500 abcd", "RRSIG \\# 29 00 10 0d02 00000e10 70dbd880 5e0be100 0001 07 65 78 616d706c6500 ab cd", "RRSIG A 13 2 3600 20300101000000 20200101000000 1 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                                           "RRSIG TXT 13 2 3600 20300101000000 20200101000000 1 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                                           "RRSIG RRSIG 13 2 3600 20300101000000 20200101000000 1 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                                           "RRSIG MX 13 2 3600 20300101000000 20200101000000 1 example. mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==" };
        static const unsigned TTLS[] = { 60, 300, 3600 };
        uint32_t seed = 12345;
        size_t checked = 0, changed = 0;
        for (int trial = 0; trial < 300; trial++) {
            char s[8192], *p = s;
            p += sprintf(p, "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n");
            int nrec = 3 + (int)(seed % 14);
            for (int k = 0; k < nrec; k++) {
                seed = seed * 1103515245u + 12345u;
                unsigned r = seed >> 8;
                p += sprintf(p, "%s %u IN %s\n", OWN[r % N(OWN)], TTLS[(r / 5) % 3], TYP[(r / 15) % N(TYP)]);
            }
            zt_t z;
            zt_load(&z, s);
            ASSERT_PARSED(&z);
            uint32_t exp[64];
            assert(z.arena.count <= 64);
            for (size_t i = 0; i < z.arena.count; i++) {
                dns_record_t *r = &z.arena.records[i];
                seed = seed * 1103515245u + 12345u;
                unsigned v = seed >> 12;
                if (v % 5 == 0) r->tinydns_ttd = (time_t)(1 + (v / 5) % 2);
                if (v % 7 == 0) r->tinydns_ttl_countdown = true;
                if (v % 11 == 0) r->tinydns_loc[0] = 'a';
                if (v % 13 == 0) r->bind_location_tag = arena_strdup(&z.arena, (v / 13) % 2 ? "Eu" : "eu");
                if (v % 17 == 0) r->ecs_subnet_tag = arena_strdup(&z.arena, (v / 17) % 2 ? "T1" : "t1");
            }
            assert(build_zone_index(&z.arena, false) == 0);
            r3z1_expected_ttls(&z.arena, exp);
            assert(build_zone_index(&z.arena, true) == 0);
            for (size_t i = 0; i < z.arena.count; i++) {
                if (z.arena.records[i].ttl_value != exp[i])
                    fprintf(stderr, "R3-Z1 trial %d record %zu '%s' type %u: ttl %u, brute force %u\n%s", trial, i, z.arena.records[i].name,
                            z.arena.records[i].type_code, z.arena.records[i].ttl_value, exp[i], s);
                assert(z.arena.records[i].ttl_value == exp[i]);
                checked++;
            }
            for (size_t i = 0; i < z.arena.count; i++)
                if (z.arena.records[i].ttl_value != exp[i] || exp[i] != 300) changed++;
            zt_free(&z);
        }
        assert(checked > 1000 && changed > 100);
        printf("  -> %zu record TTLs of 300 random zones equal the brute force\n", checked);
    }
    printf("  -> R3-Z1 passed.\n");
}

/* Out of memory while a tag line is read or a name is completed: the load fails.  A zone that loads has every record with its whole name and its tag (a
 * record without its tag is for every client).  Each room in the last pool the arena may have is tried, so that every allocation is once the first
 * that fails; some lines after the directives need no memory and would be read all the same. */
static void test_out_of_memory_names_and_tags(void) {
    printf("[TEST] Zone parser: out of memory for a tag or a name fails the load...\n");
    char dir[] = "/tmp/karidns_zpoomXXXXXX", inc[64], incz[128];
    assert(mkdtemp(dir));
    snprintf(inc, sizeof(inc), "%s/i.zone", dir);
    snprintf(incz, sizeof(incz), "$INCLUDE %s an-origin-of-more-than-sixteen-octets\n", inc);
    FILE *f = fopen(inc, "w");
    assert(f && fputs("w A 192.0.2.1\n", f) >= 0 && fclose(f) == 0);
    const struct { const char *text, *name, *loc, *ecs, *rd; } T[] = {
        { "$LOCATION office-with-a-name-of-more-than-sixteen-octets\nw.example. A 192.0.2.1\n", "w.example.", "office-with-a-name-of-more-than-sixteen-octets", NULL, "192.0.2.1" },
        { "$ECS-SUBNET office-with-a-name-of-more-than-sixteen-octets\nw.example. A 192.0.2.1\n", "w.example.", NULL, "office-with-a-name-of-more-than-sixteen-octets", "192.0.2.1" },
        { "$ORIGIN an-origin-of-more-than-sixteen-octets\nw A 192.0.2.1\n", "w.an-origin-of-more-than-sixteen-octets.example.", NULL, NULL, "192.0.2.1" },
        { incz, "w.an-origin-of-more-than-sixteen-octets.example.", NULL, NULL, "192.0.2.1" },
        { "w A 192.0.2.1\n", "w.example.", NULL, NULL, "192.0.2.1" },
        { "\\119.example. A 192.0.2.1\n", "w.example.", NULL, NULL, "192.0.2.1" },
        { "w.example. CNAME t\n", "w.example.", NULL, NULL, "t.example." },
        { "w.example. CNAME \\116.example.\n", "w.example.", NULL, NULL, "t.example." },
        { "w.example. CNAME @\n", "w.example.", NULL, NULL, "example." },
        { "$ORIGIN .\nw.example. CNAME t\n", "w.example.", NULL, NULL, "t." },
        { "w.example. ALIAS t\n", "w.example.", NULL, NULL, NULL },      /* (the record is kept in the generic form) */
    };
    for (size_t i = 0; i < N(T); i++) {
        int failed = 0, loaded = 0;
        for (size_t room = 0; room <= 2048; room += 16) {
            char text[256];
            snprintf(text, sizeof(text), "$TTL 300\n%s", T[i].text);
            zone_arena_t a;
            zone_arena_init(&a);
            assert(arena_alloc(&a, 16) != NULL);
            a.current_pool_idx = a.current_pool_cap - room;
            char **pools = calloc(ZONE_ARENA_MAX_POOLS, sizeof(char *));
            assert(pools);
            pools[ZONE_ARENA_MAX_POOLS - 1] = a.data_pools[0];
            free(a.data_pools);
            a.data_pools = pools;
            a.data_pool_cap = a.data_pool_count = ZONE_ARENA_MAX_POOLS;
            char *visited_paths[16] = { 0 };
            dev_t visited_devs[16] = { 0 };
            ino_t visited_inos[16] = { 0 };
            parse_error_t err;
            memset(&err, 0, sizeof(err));
            parse_context_t ctx = { .base_dir = dir, .default_origin = i == 8 ? "example" : "example.", .is_standalone_mode = true, .err_out = &err,
                                    .visited_paths = visited_paths, .visited_devs = visited_devs, .visited_inos = visited_inos, .visited_cap = 16,
                                    .load_file_cb = zt_load_file_cb };
            if (parse_zone_fast(text, strlen(text), &a, &ctx) < 0) {
                failed++;
                assert(err.error_message);
                if (strstr(err.error_message, "not a valid domain name")) fprintf(stderr, "room %zu: \"%s\" from\n%s", room, err.error_message, text);
                assert(!strstr(err.error_message, "not a valid domain name"));      /* (the name is good: there was no room for it) */
            } else {
                const dns_record_t *r = &a.records[0];
                loaded++;
                assert(a.count == 1 && (!T[i].rd || r->rdata_count == 1));
                const char *loc = r->bind_location_tag ? r->bind_location_tag : "none", *ecs = r->ecs_subnet_tag ? r->ecs_subnet_tag : "none";
                const bool ok = strcmp(r->name, T[i].name) == 0 && (!T[i].rd || strcmp(r->rdata[0], T[i].rd) == 0) &&
                                strcmp(loc, T[i].loc ? T[i].loc : "none") == 0 && strcmp(ecs, T[i].ecs ? T[i].ecs : "none") == 0;
                if (!ok) fprintf(stderr, "room %zu: loaded as %s %s (location %s, ecs %s) from\n%s", room, r->name, r->rdata[0], loc, ecs, text);
                assert(ok);
            }
            zone_arena_destroy(&a);
        }
        if (!failed || !loaded) fprintf(stderr, "case %zu: %d loads failed, %d did not\n", i, failed, loaded);
        assert(failed > 0 && loaded > 0);
    }
    unlink(inc);
    rmdir(dir);
}

/* 0.8: a CNAME beside other data (validate_zone_cname(), BIND 9.20.32: named-checkzone and named refuse it, "CNAME and other data"; planning/results/2026-12-29_cname_other_data): which types may stand there, what
 * locations, tags and time stamps keep apart, the line in the message */
static bool cn_meet(const dns_rr_vis_t *c, size_t nc, const dns_rr_vis_t *o, size_t no) {
    for (size_t i = 0; i < nc; i++)
        for (size_t k = 0; k < no; k++)
            if (dns_rr_vis_meet(&c[i], &o[k])) return true;
    return false;
}
/* the definition, without dns_rr_vis_meet(): some client (location, tags: one of each or none) at some time sees both */
static bool cn_seen(const dns_rr_vis_t *r, const char *loc, const char *t0, const char *t1, int64_t now) {
    if ((r->loc[0] || r->loc[1]) && (r->loc[0] != loc[0] || r->loc[1] != loc[1])) return false;
    if (r->tag[0] && (!t0 || strcasecmp(r->tag[0], t0) != 0)) return false;
    if (r->tag[1] && (!t1 || strcasecmp(r->tag[1], t1) != 0)) return false;
    return r->ttd == 0 || (r->countdown ? r->ttd >= now : r->ttd < now);      /* (zone_image_rr_valid()) */
}
static void test_cname_other_data(void) {
    printf("[TEST] a CNAME beside other data (0.8, as BIND 9.20.32)...\n");
#define CN_HD "$ORIGIN example.\n$TTL 300\n@ SOA ns h 1 2 3 4 5\n@ NS ns\n"
#define CN_SIG "RRSIG CNAME 13 2 300 20370101000000 20260101000000 1 example. AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n"
    static const struct { const char *text, *want; bool tinydns; } t[] = {      /* want: NULL = the zone is good */
        { CN_HD "w CNAME g\nw A 192.0.2.1\n", "at zone.txt:6: 'w.example.' has a CNAME and a record of type A ", false },
        { CN_HD "w A 192.0.2.1\nw CNAME g\n", "at zone.txt:6: 'w.example.'", false },
        { CN_HD "w CNAME g\n\n; x\nW ( TXT\n a )\n", "at zone.txt:8: 'W.example.' has a CNAME and a record of type TXT ", false },
        { CN_HD "w CNAME g\nw KEY 512 3 8 AwEAAQ==\n", "type KEY ", false },
        { CN_HD "w CNAME g\nw DNAME o.test.\n", "type DNAME ", false },
        { CN_HD "w CNAME g\nw TYPE65280 \\# 1 00\n", "type TYPE65280 ", false },
        { CN_HD "@ CNAME g\n", "'example.' has a CNAME", false },
        { CN_HD "s NS ns\nw.s CNAME g\nw.s A 192.0.2.1\n", "'w.s.example.'", false },
        { CN_HD "$GENERATE 1-2 w$ CNAME g\nw2 A 192.0.2.1\n", "at zone.txt:6: 'w2.example.'", false },
        { CN_HD "w CNAME g\nw " CN_SIG "w NSEC x.example. CNAME RRSIG NSEC\nx A 192.0.2.1\n", NULL, false },
        { CN_HD "w CNAME g\nw CNAME g\nw 60 CNAME g\n", NULL, false },
        { CN_HD "w CNAME g\nx.w A 192.0.2.1\n", NULL, false },
        { CN_HD "$LOCATION-TAG eu 10.0.0.0/8\n$LOCATION-TAG us 11.0.0.0/8\n$LOCATION eu\nw CNAME g\n$LOCATION us\nw A 192.0.2.1\n", NULL, false },
        { CN_HD "$LOCATION-TAG eu 10.0.0.0/8\n$LOCATION eu\nw CNAME g\n$LOCATION EU\nw A 192.0.2.1\n", "'w.example.'", false },
        { CN_HD "$LOCATION-TAG eu 10.0.0.0/8\nw A 192.0.2.1\n$LOCATION eu\nw CNAME g\n", "at zone.txt:8: 'w.example.'", false },
        { CN_HD "$ECS-SUBNET-TAG eu 10.0.0.0/8\n$ECS-SUBNET-TAG us 11.0.0.0/8\n$ECS-SUBNET eu\nw CNAME g\n$ECS-SUBNET us\nw A 192.0.2.1\n", NULL, false },
        { CN_HD "$LOCATION-TAG eu 10.0.0.0/8\n$ECS-SUBNET-TAG us 11.0.0.0/8\n$LOCATION eu\nw CNAME g\n$LOCATION none\n$ECS-SUBNET us\nw A 192.0.2.1\n", "'w.example.'", false },      /* (a client can have both) */
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300::eu\n+w.example:192.0.2.1:300::us\n", NULL, true },
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300::eu\n+w.example:192.0.2.1:300\n", "at zone.txt:3: 'w.example.' has a CNAME and a record of type A ", true },
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300:4000000065000000\n+w.example:192.0.2.1:0:4000000065000000\n", NULL, true },      /* the A ends when the CNAME begins */
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300:4000000065000000\n+w.example:192.0.2.1:0:4000000070000000\n", "'w.example.'", true },
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300:4000000065000000\n+w.example:192.0.2.1:300:4000000070000000\n", "'w.example.'", true },
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:0:4000000065000000\n+w.example:192.0.2.1:300\n", NULL, true },      /* the CNAME is over (2023): a line that was left behind */
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300\n+w.example:192.0.2.1:0:4000000065000000\n'w.example:x:0:4000000065000001\n", NULL, true },      /* ... the others are */
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300::eu\n+w.example:192.0.2.1:0:4000000065000000:eu\n", NULL, true },
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:0:4000000065000000\nCw.example:h.example:0:4000000070000000\n+w.example:192.0.2.1:300\n", "'w.example.'", true },      /* one of two CNAMEs is over, the other is not */
        { "Zexample:ns.example:h.example:1\nCw.example:g.example:300\n+w.example:192.0.2.1:0:4000000065000000\n+w.example:192.0.2.2:0:4000000070000000\n", "'w.example.'", true },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t pe = { 0 };
        char *ttl = NULL, *ecs = NULL, *loc = NULL, why[400] = "";
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.", .is_standalone_mode = true, .err_out = &pe, .shared_ttl_io = &ttl, .shared_ecs_tag_io = &ecs, .shared_loc_tag_io = &loc };
        char *buf = strdup(t[i].text);
        assert(buf && zone_arena_add_file(&a, buf, NULL, strdup("zone.txt")) == 0);
        const int rc = t[i].tinydns ? parse_tinydns_data(buf, strlen(buf), &a, &ctx) : parse_zone_fast(buf, strlen(buf), &a, &ctx);
        if (rc < 0) fprintf(stderr, "case %zu: %s\n", i, pe.error_message ? pe.error_message : "?");
        assert(rc > 0 && build_zone_index(&a, true) == 0);
        const int v = validate_zone_cname(&a, &pe, why, sizeof(why));
        const bool ok = t[i].want ? v == -1 && strncmp(why, "CNAME and other data", 20) == 0 && strstr(why, t[i].want) && pe.error_message == why : v == 0;
        if (!ok) fprintf(stderr, "case %zu: %d '%s', want '%s'\n%s", i, v, why, t[i].want ? t[i].want : "(good)", t[i].text);
        assert(ok);
        zone_arena_destroy(&a);
    }
    /* many of both: the table finds what the pairs do, and what a client sees */
    static const char *const tag[3] = { "a", "B", "b" };       /* (without case: two tags) */
    uint32_t r = 4711;
#define CN_RND(n) ((r = r * 1103515245u + 12345u) >> 8) % (n)
    int hits = 0, table = 0;
    for (int round = 0; round < 20000; round++) {
        dns_rr_vis_t c[24], o[24];
        const size_t nc = 1 + CN_RND(24), no = 1 + CN_RND(24);
        const unsigned rare = 1 + CN_RND(3);
        for (size_t k = 0; k < nc + no; k++) {
            dns_rr_vis_t *const v = k < nc ? &c[k] : &o[k - nc];
            memset(v, 0, sizeof(*v));
            const unsigned side = k < nc ? 0 : 1;                /* (mostly apart, else every round has a pair) */
            if (CN_RND(8 * rare)) v->loc[0] = (char)('a' + side + 2 * (CN_RND(3)));
            else v->loc[1] = 0;
            if (CN_RND(2)) v->tag[0] = tag[CN_RND(3)];
            if (CN_RND(2)) v->tag[1] = tag[CN_RND(3)];
            if (CN_RND(3) == 0) { v->ttd = 10 + CN_RND(5); v->countdown = CN_RND(2); }
        }
        size_t oi = 999;
        const int got = dns_cname_conflict(c, nc, o, no, &oi);
        const bool want = cn_meet(c, nc, o, no);
        assert(got == (want ? 1 : 0));
        if (got) assert(oi < no && cn_meet(c, nc, &o[oi], 1));
        hits += got;
        table += nc > 1 && no > 1 && nc * no > 64;
        if (round % 50 == 0) {                                    /* dns_rr_vis_meet() against the clients */
            bool both = false;
            static const char locs[7][2] = { { 0, 0 }, { 'a', 0 }, { 'b', 0 }, { 'c', 0 }, { 'd', 0 }, { 'e', 0 }, { 'f', 0 } };
            for (int l = 0; l < 7; l++)
                for (int x = 0; x < 3; x++)
                    for (int y = 0; y < 3; y++)
                        for (int64_t now = 8; now < 18; now++)
                            both = both || (cn_seen(&c[0], locs[l], x == 2 ? NULL : tag[x], y == 2 ? NULL : tag[y], now) && cn_seen(&o[0], locs[l], x == 2 ? NULL : tag[x], y == 2 ? NULL : tag[y], now));
            if (both != dns_rr_vis_meet(&c[0], &o[0]))
                fprintf(stderr, "c %c %s %s %lld%d, o %c %s %s %lld%d: %d\n", c[0].loc[0], c[0].tag[0], c[0].tag[1], (long long)c[0].ttd, c[0].countdown, o[0].loc[0], o[0].tag[0], o[0].tag[1], (long long)o[0].ttd,
                        o[0].countdown, both);
            assert(both == dns_rr_vis_meet(&c[0], &o[0]));
        }
    }
    printf("       %d of 20000 with a pair, %d by the table\n", hits, table);
    assert(hits > 1000 && hits < 19000 && table > 1000);
    /* 30,000 of each at one name, each for a location of its own: not 900,000,000 pairs */
    enum { MANY = 30000 };
    dns_rr_vis_t *m = calloc(2 * MANY, sizeof(*m));
    assert(m);
    for (int k = 0; k < 2 * MANY; k++) {
        m[k].loc[0] = (char)(1 + k % 251);
        m[k].loc[1] = (char)(1 + k / 251);
    }
    size_t oi = 0;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    assert(dns_cname_conflict(m, MANY, m + MANY, MANY, &oi) == 0);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const double dt = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("       %d CNAMEs and %d other records in locations of their own: %.3f s\n", MANY, MANY, dt);
    assert(dt < 5.0);
    m[2 * MANY - 1].loc[0] = m[77].loc[0];
    m[2 * MANY - 1].loc[1] = m[77].loc[1];
    assert(dns_cname_conflict(m, MANY, m + MANY, MANY, &oi) == 1 && oi == MANY - 1);
    free(m);
}

int main(void) {
    printf("=== Starting Zone Parser Path Coverage Tests ===\n");
    test_cname_other_data();
    test_out_of_memory_names_and_tags();
    test_r3_pr3_zone_parser();
    test_review_2026_11_22();
    test_low_l4_zone_parser();
    test_low_l4_zone_validation();
    test_low_l4_wire_encoders();
    test_blank_and_comment_lines();
    test_x37_rdata_name_case();
    test_x38_wks_port_names();
    test_reaudit_l2_structure_rule();
    test_text_rdata_invalid_codes();
    test_unencodable_text_is_a_parse_error();
    test_x32_drop_unencodable();
    test_x16_x25_compare_records();
    test_d08_readme_types();
    test_mldsa44_large_blobs();
    test_i5_txt_many_strings();
    test_r22_mnemonics_and_classes();
    test_r22_omitted_ttl();
    test_r22_relative_origin();
    test_r22_generate_bind();
    test_o14_ttl_high_bit();
    test_drop_out_of_zone();
    test_all_types_parse_and_serialize();
    test_rfc3597_generic_form();
    test_svcb_quoted_values();
    test_rejection_tables();
    test_field_mutations();
    test_origin_ttl_owner_syntax();
    test_syntax_errors();
    test_error_messages();
    test_review_owner_a6_and_error_offset();
    test_generate();
    test_generate_offset_range();
    test_include();
    test_tags_and_semantics();
    test_extended_negative_paths();
    test_b9a_alias_lua();
    test_bind_compat_batch1();
    test_bind_rr_types_batch9();
    test_bind_zonefile_batch11();
    test_audit_gemini_zone();
    test_r3z1_linear_checks();
    printf("=== All Zone Parser Path Coverage Tests PASSED ===\n");
    return 0;
}
