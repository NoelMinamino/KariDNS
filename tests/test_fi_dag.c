#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <fcntl.h>
#include "fi/kari_fi.h"
#include "../tools/dag/dag_internal.h"
#include "../tools/dag/dag_output_yaml.h"
#include "../tools/dag/dag_edns_client.h"
#include "../tools/dag/dag_tsig_client.h"
#include "dns_wire.h"

#define main dag_main
#include "../tools/dag/dag.c"
#undef main

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

static void test_fi_dag_build_packet(void) {
    query_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.udp_payload_size = 4096;
    opts.dnssec_ok = true;
    opts.want_opt = true;
    opts.edns_version = 0;

    FI_SWEEP({
        uint8_t pkt[4096];
        build_query_packet(pkt, sizeof(pkt), "example.com.", 1 /* A */, &opts);
    });
}

static void test_fi_dag_replay_mode_stub(void) {
    char *argv[] = { (char*)"dag", (char*)"--replay", NULL };
    int rc = run_replay_mode(2, argv);
    assert(rc == 1);
}

/* --replay --compare-recorded that cannot get its buffers ends with 1 (every message was dropped and the status was 0) */
static void test_fi_dag_replay_no_memory(void) {
    static const uint8_t pcap[] = {
        0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 101,   /* LINKTYPE_RAW, one query without a response */
        0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 47, 0, 0, 0, 47,
        0x45, 0, 0, 47, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 0x30, 0x39, 0, 53, 0, 27, 0, 0,
        0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1,
    };
    const char *tmp = getenv("TMPDIR");
    char path[128];
    snprintf(path, sizeof(path), "%.90s/fi_dag_replay.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    int fd = mkstemp(path);
    assert(fd >= 0);
    ssize_t w = write(fd, pcap, sizeof(pcap));
    assert(w == (ssize_t)sizeof(pcap));
    close(fd);
    char *argv[] = { (char*)"dag", (char*)"--replay", path, (char*)"--server1", (char*)"127.0.0.1:9", (char*)"--compare-recorded", NULL };
    fi_reset();
    int rc = run_replay_mode(6, argv);
    unsigned total = fi_count(FI_ALLOC);
    assert(rc == 0 && total >= 5);   /* the arguments, the queue, the I/O buffer, the pair table, the TCP streams */
    for (unsigned n = 1; n <= total; n++) {
        fi_reset();
        fi_arm_nth(FI_ALLOC, n);
        rc = run_replay_mode(6, argv);
        if (rc != 1) printf("allocation %u of %u failed: exit status %d\n", n, total, rc);
        assert(rc == 1);
    }
    fi_reset();
    unlink(path);
}

/* a comparison without memory is incomparable for that reason, also for the same octets, and never malformed */
static void test_fi_dag_replay_diff_no_memory(void) {
    static const uint8_t m[] = {
        0, 1, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 'x', 0, 0, 2, 0, 1,
        0xC0, 12, 0, 2, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 'n', 0xC0, 12,
    };
    diff_result_t d;
    fi_reset();
    diff_dns_responses(m, sizeof(m), m, sizeof(m), false, &d);
    unsigned total = fi_count(FI_ALLOC);
    assert(d.match && !d.out_of_memory && total == 4);
    for (unsigned n = 1; n <= total; n++) {
        fi_reset();
        fi_arm_nth(FI_ALLOC, n);
        diff_dns_responses(m, sizeof(m), m, sizeof(m), false, &d);
        assert(!d.match && d.incomparable && d.out_of_memory && !strstr(d.diff_desc, "Malformed"));
    }
    fi_reset();
}

static void test_fi_dag_ldnsz_payload(void) {
    uint8_t dummy[64];
    memset(dummy, 0xAB, sizeof(dummy));
    print_ldnsz_payload(dummy, sizeof(dummy));
    print_ldnsz_payload(dummy, 0);
}

static void test_fi_dag_formatters_and_helpers(void) {
    char buf[256];
    format_loc_prec(100.0, buf, sizeof(buf));
    (void)loc_decode_precsize(0x12);
    loc_format_coord(2147483648u, true, buf, sizeof(buf));
    loc_format_coord(2147483648u, false, buf, sizeof(buf));
    format_time_comment(3600, buf, sizeof(buf));
    (void)cert_type_name(1, buf, sizeof(buf));
    (void)cert_type_name(999, buf, sizeof(buf));

    uint8_t bm[] = { 0x00, 0x02, 0x40, 0x01 };
    decode_type_bitmap(bm, sizeof(bm), buf, sizeof(buf));

    uint8_t raw_data[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    dns_base32hex_encode(raw_data, sizeof(raw_data), buf, sizeof(buf));
    format_rrsig_time(1700000000, buf, sizeof(buf));

    format_edns_flags(true, true, true, buf, sizeof(buf));
    assert(strcmp(buf, " do co de") == 0);
    format_edns_flags(false, false, false, buf, sizeof(buf));

    char rev[256];
    assert(make_reverse_name("192.0.2.1", rev, sizeof(rev)));
    assert(make_reverse_name("2001:db8::1", rev, sizeof(rev)));
    /* dig reverses whatever stands between the dots */
    assert(make_reverse_name("invalid-ip", rev, sizeof(rev)) && strcmp(rev, "invalid-ip.in-addr.arpa") == 0);
    assert(make_reverse_name("1.2", rev, sizeof(rev)) && strcmp(rev, "2.1.in-addr.arpa") == 0);
    assert(make_reverse_name("192.0.2.1", rev, sizeof(rev)) && strcmp(rev, "1.2.0.192.in-addr.arpa") == 0);
    assert(!make_reverse_name("", rev, sizeof(rev)));
    assert(!make_reverse_name("192.0.2.1", rev, 8));

    uint16_t qc = 0;
    assert(is_known_qclass_str("IN", &qc));
    assert(is_known_qclass_str("CH", &qc));
    assert(is_known_qclass_str("HS", &qc));
    assert(is_known_qclass_str("CLASS255", &qc)); /* numeric CLASS form: ANY = 255 */
    assert(is_known_qclass_str("any", &qc) && qc == 255);
    assert(is_known_qclass_str("NONE", &qc) && qc == 254);
    assert(is_known_qclass_str("RESERVED0", &qc) && qc == 0);
    assert(!is_known_qclass_str("INVALID", &qc));

    assert(is_known_qtype("A"));
    assert(is_known_qtype("AAAA"));
    assert(is_known_qtype("ANY"));
    assert(!is_known_qtype("UNKNOWN_TYPE_XYZ"));

    assert(is_qtype_syntax_or_known("A"));
    assert(is_qtype_syntax_or_known("TYPE1"));
    assert(!is_qtype_syntax_or_known("INVALID_TYPE"));
    /* X-49: like dig, TYPE<n> / CLASS<n> only up to 65535; larger numbers or trailing junk make a domain name */
    assert(is_qtype_syntax_or_known("TYPE65535"));
    assert(!is_qtype_syntax_or_known("TYPE65536"));
    assert(!is_qtype_syntax_or_known("type70000"));
    assert(is_known_qclass_str("CLASS65535", &qc) && qc == 65535);
    assert(!is_known_qclass_str("CLASS65536", &qc));
    assert(!is_known_qclass_str("CLASS70000", &qc));
    assert(!is_known_qclass_str("CLASS1x", &qc));

    assert(parse_opcode_value("QUERY") == 0);
    assert(parse_opcode_value("IQUERY") == 1);
    assert(parse_opcode_value("STATUS") == 2);
    assert(parse_opcode_value("NOTIFY") == 4);
    assert(parse_opcode_value("UPDATE") == 5);
    assert(parse_opcode_value("3") == 3);   /* numeric in-range (0-15) */
    assert(parse_opcode_value("15") == 15); /* numeric boundary */
    assert(parse_opcode_value("99") == -1); /* out of valid opcode range */
    assert(parse_opcode_value("INVALID") == -1);

    char search_doms[4][256];
    (void)get_system_search_domains(search_doms, 4);
    assert(dag_system_resolver(AF_UNSPEC)[0] != 0);

    char cand[8][512];
    int cand_count = 0;
    add_search_candidate(cand, &cand_count, "host", "example.com");
    assert(cand_count == 1);
    add_search_candidate(cand, &cand_count, "host", "example.com"); /* no dedup: count becomes 2 */
    assert(cand_count == 2);

    uint8_t ip6_addr[16] = { 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1 };
    char pfx_str[64];
    int pfx_len = 0;
    detect_dns64_prefix_from_aaaa(ip6_addr, pfx_str, sizeof(pfx_str), &pfx_len);

    (void)calc_wire_rr_hash("example.com.", 1, 1, 300, (const uint8_t*)"\xc0\x00\x02\x01", 4);
    (void)calc_record_rr_hash("example.com.", 1, 1, 300, "192.0.2.1");

    uint8_t dns_pkt[512];
    uint16_t off = 0;
    /* Write 12-byte DNS header manually (no dns_header_t in dns_wire.h). */
    /* ID = 0x1234 */
    dns_pkt[off++] = 0x12; dns_pkt[off++] = 0x34;
    /* FLAGS = 0x8180 (QR=1, AA=1, RD=1) */
    dns_pkt[off++] = 0x81; dns_pkt[off++] = 0x80;
    /* QDCOUNT = 1 */
    dns_pkt[off++] = 0x00; dns_pkt[off++] = 0x01;
    /* ANCOUNT = 1 */
    dns_pkt[off++] = 0x00; dns_pkt[off++] = 0x01;
    /* NSCOUNT = 0 */
    dns_pkt[off++] = 0x00; dns_pkt[off++] = 0x00;
    /* ARCOUNT = 0 */
    dns_pkt[off++] = 0x00; dns_pkt[off++] = 0x00;
    compress_ctx_t cctx;
    compress_ctx_init(&cctx);
    /* Question: name + QTYPE(A) + QCLASS(IN) */
    write_dns_name_str(dns_pkt, &off, "example.com.", &cctx, sizeof(dns_pkt));
    dns_pkt[off++] = 0; dns_pkt[off++] = 1; // A
    dns_pkt[off++] = 0; dns_pkt[off++] = 1; // IN
    /* Answer: name + TYPE(A) + CLASS(IN) + TTL(300) + RDLEN(4) + RDATA */
    write_dns_name_str(dns_pkt, &off, "example.com.", &cctx, sizeof(dns_pkt));
    dns_pkt[off++] = 0; dns_pkt[off++] = 1; // A
    dns_pkt[off++] = 0; dns_pkt[off++] = 1; // IN
    dns_pkt[off++] = 0; dns_pkt[off++] = 0; dns_pkt[off++] = 1; dns_pkt[off++] = 0x2c; // TTL=300
    dns_pkt[off++] = 0; dns_pkt[off++] = 4; // RDLEN=4
    dns_pkt[off++] = 192; dns_pkt[off++] = 0; dns_pkt[off++] = 2; dns_pkt[off++] = 1;

    uint32_t wh = 0, rh = 0;
    calculate_packet_hashes(dns_pkt, off, &wh, &rh);

    dag_parse_t ps;
    dag_parse_message(dns_pkt, off, &ps);

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    display_opts_t dopt;
    memset(&dopt, 0, sizeof(dopt));
    print_sent_query(dns_pkt, off, NULL, 53, false, &qo, &dopt);

    (void)count_non_opt_rrs(dns_pkt, off, 12, 0);

    query_spec_t spec;
    init_query_spec(&spec);
    char *args[] = { (char*)"dag", (char*)"@127.0.0.1", (char*)"-p", (char*)"5353", (char*)"+tcp", (char*)"+dnssec", (char*)"+short", (char*)"example.com", (char*)"A", NULL };
    prescan_always_global_options(9, args, &spec);
    for (int i = 1; i < 9; ) {
        int consumed = parse_query_arg_token(9, args, i, &spec);
        i += (consumed > 0 ? consumed : 1);
    }
    query_opts_t qo_copy;
    deep_copy_query_opts(&qo_copy, &spec.qo);
    free_query_opts(&qo_copy);
    free_query_opts(&spec.qo);
}

int main(void) {
    printf("[*] Running test_fi_dag...\n");
    test_fi_dag_replay_mode_stub();
    test_fi_dag_replay_no_memory();
    test_fi_dag_replay_diff_no_memory();
    test_fi_dag_ldnsz_payload();
    test_fi_dag_formatters_and_helpers();
    test_fi_dag_build_packet();
    printf("[+] test_fi_dag passed successfully.\n");
    return 0;
}
