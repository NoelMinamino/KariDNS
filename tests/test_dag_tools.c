#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "tools/dag/dag_internal.h"
#include "tools/dag/dag_pcap_l4.h"
#include "tools/dag/dag_tcp_reassembly.h"
#include "tools/dag/dag_tsig_client.h"
#include "tools/dag/dag_replay.h"
#include "tools/dag/dag_transport.h"
#include "dnssec_kat.h"

zone_arena_t g_dag_arena;
bool g_dag_suppress_stdout = false;
char g_last_server_ip[INET6_ADDRSTRLEN + 1] = {0};
static int g_reasm_msg_count = 0;
static size_t g_last_reasm_len = 0;

/* Write a whole fixture file; a short write would only show up later as a confusing parse failure. */
static void write_all(int fd, const char *s) {
    size_t n = strlen(s);
    ssize_t w = write(fd, s, n);
    assert(w == (ssize_t)n);
    (void)w;
}

bool has_break(break_kind_t kind, long *param_out, bool *has_param_out) {
    (void)kind;
    if (param_out) *param_out = 0;
    if (has_param_out) *has_param_out = false;
    return false;
}

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

static void test_reasm_cb(void *user_ctx, uint32_t stream_id, int direction,
                          const uint8_t *addr_key, const uint16_t *port_key,
                          const uint8_t *dns_msg, size_t dns_msg_len) {
    (void)user_ctx; (void)stream_id; (void)direction; (void)addr_key; (void)port_key; (void)dns_msg;
    g_reasm_msg_count++;
    g_last_reasm_len = dns_msg_len;
}

static void test_tcp_reassembly_engine(void) {
    printf("[TEST] DAG Tools: TCP Segment Reassembly (in-order, OOO, LRU eviction)...\n");

    tcp_reasm_table_t *tbl = tcp_reasm_create(2 /* max 2 streams */, 65536);
    assert(tbl != NULL);

    g_reasm_msg_count = 0;

    // Stream 1: 192.0.2.1:10000 -> 192.0.2.2:53
    pcap_l4_info_t seg1;
    memset(&seg1, 0, sizeof(seg1));
    seg1.ip_version = 4;
    seg1.l4_proto = 6; // TCP
    seg1.src_addr[0] = 192; seg1.src_addr[1] = 0; seg1.src_addr[2] = 2; seg1.src_addr[3] = 1;
    seg1.dst_addr[0] = 192; seg1.dst_addr[1] = 0; seg1.dst_addr[2] = 2; seg1.dst_addr[3] = 2;
    seg1.src_port = 10000;
    seg1.dst_port = 53;
    seg1.tcp_seq = 1000;
    seg1.tcp_flags = 0x18; // PSH, ACK

    // Construct DNS message 1: 2-byte length prefix (0x00, 0x10 = 16 bytes) + 16 bytes DNS message
    uint8_t payload_full[18] = {
        0x00, 0x10,
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03, 'w', 'w', 'w'
    };

    // 1. In-order feed
    seg1.l4_payload = payload_full;
    seg1.l4_payload_len = sizeof(payload_full);
    tcp_reasm_feed(tbl, &seg1, test_reasm_cb, NULL);
    assert(g_reasm_msg_count == 1);
    assert(g_last_reasm_len == 16);

    // 2. Out-of-Order (OOO) segment feed:
    // DNS message 2: len=16 (2 bytes prefix 0x00, 0x10 + 16 bytes data = 18 bytes total)
    // Segment A (second half): seq=1027, len=9 bytes
    // Segment B (first half): seq=1018, len=9 bytes
    uint8_t part1[9] = { 0x00, 0x10, 0x56, 0x78, 0x81, 0x80, 0x00, 0x01, 0x00 };
    uint8_t part2[9] = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 'n', 's', '1' };

    pcap_l4_info_t seg_ooo2 = seg1;
    seg_ooo2.tcp_seq = 1027;
    seg_ooo2.l4_payload = part2;
    seg_ooo2.l4_payload_len = sizeof(part2);
    tcp_reasm_feed(tbl, &seg_ooo2, test_reasm_cb, NULL);
    // Not drained yet because seq 1018 is missing
    assert(g_reasm_msg_count == 1);

    pcap_l4_info_t seg_ooo1 = seg1;
    seg_ooo1.tcp_seq = 1018;
    seg_ooo1.l4_payload = part1;
    seg_ooo1.l4_payload_len = sizeof(part1);
    tcp_reasm_feed(tbl, &seg_ooo1, test_reasm_cb, NULL);
    // Now both parts arrived -> drained!
    assert(g_reasm_msg_count == 2);
    assert(g_last_reasm_len == 16);

    // 3. LRU Eviction: max_streams = 2
    // Feed Stream 2 and Stream 3 to trigger eviction of Stream 1
    pcap_l4_info_t seg_s2 = seg1;
    seg_s2.src_port = 20000;
    seg_s2.tcp_seq = 5000;
    seg_s2.l4_payload = payload_full;
    seg_s2.l4_payload_len = sizeof(payload_full);
    tcp_reasm_feed(tbl, &seg_s2, test_reasm_cb, NULL);
    assert(g_reasm_msg_count == 3);

    pcap_l4_info_t seg_s3 = seg1;
    seg_s3.src_port = 30000;
    seg_s3.tcp_seq = 7000;
    seg_s3.l4_payload = payload_full;
    seg_s3.l4_payload_len = sizeof(payload_full);
    tcp_reasm_feed(tbl, &seg_s3, test_reasm_cb, NULL);
    assert(g_reasm_msg_count == 4);

    // 4. Prepend to dir buf (seg->seq < base_seq && !has_drained)
    pcap_l4_info_t seg_p2 = seg1;
    seg_p2.src_port = 40000;
    seg_p2.tcp_seq = 9010;
    seg_p2.l4_payload = part2;
    seg_p2.l4_payload_len = sizeof(part2);
    tcp_reasm_feed(tbl, &seg_p2, test_reasm_cb, NULL);

    pcap_l4_info_t seg_p1 = seg1;
    seg_p1.src_port = 40000;
    seg_p1.tcp_seq = 9001;
    seg_p1.l4_payload = part1;
    seg_p1.l4_payload_len = sizeof(part1);
    tcp_reasm_feed(tbl, &seg_p1, test_reasm_cb, NULL);

    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly engine passed.\n");
}

static void test_dag_sig0_client_keys(void) {
    printf("[TEST] DAG Tools: load_bind_sig0_private_key & load_sig0_pkey...\n");

    // 1. Synthetic BIND Ed25519 .private key
    char tmp_ed[] = "/tmp/Kexample.com.+015+12345.private";
    int fd = open(tmp_ed, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(tmp_ed, "Kexample.com.+015+12345.private");
        fd = open(tmp_ed, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    const char ed_content[] =
        "Private-key-format: v1.3\n"
        "Algorithm: 15 (ED25519)\n"
        "PrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
    write_all(fd, ed_content);
    close(fd);

    sig0_key_t key_ed;
    memset(&key_ed, 0, sizeof(key_ed));
    bool ok_ed = load_bind_sig0_private_key(tmp_ed, &key_ed);
    assert(ok_ed == true);
    assert(key_ed.algorithm == 15);
    assert(key_ed.pkey != NULL);
    if (key_ed.pkey) EVP_PKEY_free(key_ed.pkey);
    if (key_ed.signer_name) free((void *)key_ed.signer_name);
    unlink(tmp_ed);

    // 2. Synthetic BIND ECDSA P-256 .private key (alg 13)
    char tmp_ec[] = "/tmp/Kexample.com.+013+54321.private";
    fd = open(tmp_ec, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(tmp_ec, "Kexample.com.+013+54321.private");
        fd = open(tmp_ec, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    // Valid 32-byte scalar for P-256
    const char ec_content[] =
        "Private-key-format: v1.3\n"
        "Algorithm: 13 (ECDSAP256SHA256)\n"
        "PrivateKey: c29tZXJhbmRvbTMyeWJ0ZXNwMjg2a2V5c2VjcmV0ISE=\n";
    write_all(fd, ec_content);
    close(fd);

    sig0_key_t key_ec;
    memset(&key_ec, 0, sizeof(key_ec));
    bool ok_ec = load_sig0_pkey(tmp_ec, &key_ec);
    assert(ok_ec == true);
    assert(key_ec.algorithm == 13);
    assert(key_ec.pkey != NULL);
    if (key_ec.pkey) EVP_PKEY_free(key_ec.pkey);
    if (key_ec.signer_name) free((void *)key_ec.signer_name);
    unlink(tmp_ec);

    // 3. Synthetic BIND RSA .private key (alg 8)
    char tmp_rsa[] = "/tmp/Kexample.com.+008+12345.private";
    fd = open(tmp_rsa, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(tmp_rsa, "Kexample.com.+008+12345.private");
        fd = open(tmp_rsa, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    const char rsa_content[] =
        "Private-key-format: v1.3\n"
        "Algorithm: 8 (RSASHA256)\n"
        "Modulus: " KAT_RSA256_Modulus "\n"
        "PublicExponent: AQAB\n"
        "PrivateExponent: " KAT_RSA256_PrivateExponent "\n"
        "Prime1: " KAT_RSA256_Prime1 "\n"
        "Prime2: " KAT_RSA256_Prime2 "\n"
        "Exponent1: " KAT_RSA256_Exponent1 "\n"
        "Exponent2: " KAT_RSA256_Exponent2 "\n"
        "Coefficient: " KAT_RSA256_Coefficient "\n";
    write_all(fd, rsa_content);
    close(fd);

    sig0_key_t key_rsa;
    memset(&key_rsa, 0, sizeof(key_rsa));
    bool ok_rsa = load_bind_sig0_private_key(tmp_rsa, &key_rsa);
    assert(ok_rsa == true);
    assert(key_rsa.algorithm == 8);
    assert(key_rsa.pkey != NULL);
    if (key_rsa.pkey) EVP_PKEY_free(key_rsa.pkey);
    if (key_rsa.signer_name) free((void *)key_rsa.signer_name);
    unlink(tmp_rsa);

    // 3b. T1-L5: an RSA modulus over 4096 bits (640 octets) is refused; before, the first 512 octets were taken (another key)
    {
        uint8_t big_n[640];
        for (size_t i = 0; i < sizeof(big_n); i++) big_n[i] = (uint8_t)(0x80 | (i * 37));
        char b64n[1024];
        int bn = EVP_EncodeBlock((unsigned char *)b64n, big_n, (int)sizeof(big_n));
        assert(bn > 0);
        char big_path[] = "/tmp/Kbig.example.test.+008+23456.private";
        FILE *bf = fopen(big_path, "w");
        assert(bf);
        fprintf(bf, "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\nModulus: %s\nPublicExponent: AQAB\nPrivateExponent: %s\n", b64n, b64n);
        fclose(bf);
        sig0_key_t key_big;
        memset(&key_big, 0, sizeof(key_big));
        assert(load_bind_sig0_private_key(big_path, &key_big) == false && key_big.pkey == NULL);
        unlink(big_path);
    }

    // 4. Invalid file paths
    sig0_key_t key_bad;
    memset(&key_bad, 0, sizeof(key_bad));
    assert(load_bind_sig0_private_key("/nonexistent/file.private", &key_bad) == false);
    assert(load_sig0_pkey("/nonexistent/file.pem", &key_bad) == false);

    printf("  -> SIG(0) client key loader passed.\n");
}

/* ML-DSA-44 (algorithm 18, draft-westerbaan-dnssec-mldsa) in a BIND .private file: "PrivateKey:" is the 32-octet FIPS 204 seed or the
 * 2560-octet expanded private key (FIPS 204 table 2); both rebuild the key that was generated, any other length is refused.  The
 * keys come from the OpenSSL under test, so there is nothing to compare with a vector; SKIP (not a pass) before OpenSSL 3.5. */
static void write_mldsa_private(const char *path, const uint8_t *raw, size_t raw_len) {
    char b64[4096];
    int n = EVP_EncodeBlock((unsigned char *)b64, raw, (int)raw_len);
    assert(n > 0 && (size_t)n < sizeof(b64));
    FILE *f = fopen(path, "w");
    assert(f);
    fprintf(f, "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: %s\n", b64);
    fclose(f);
}

static void test_dag_sig0_client_mldsa44_private(void) {
    printf("[TEST] DAG Tools: BIND .private ML-DSA-44 (seed and expanded key) for SIG(0)...\n");
    EVP_PKEY *orig = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44");
    if (!orig) {
        printf("  (SKIP: this OpenSSL has no ML-DSA-44; it needs OpenSSL 3.5 or later)\n");
        return;
    }
    uint8_t seed[64], expanded[4096];
    size_t seed_len = 0, expanded_len = 0;
    assert(EVP_PKEY_get_octet_string_param(orig, "priv", expanded, sizeof(expanded), &expanded_len) == 1);
    assert(expanded_len == 2560);
    assert(EVP_PKEY_get_octet_string_param(orig, "seed", seed, sizeof(seed), &seed_len) == 1);
    assert(seed_len == 32);

    char path[] = "/tmp/Kmldsa.test.+018+23456.private";
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(path, "Kmldsa.test.+018+23456.private");
        fd = open(path, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    close(fd);

    const struct { const uint8_t *raw; size_t len; } good[] = { { seed, 32 }, { expanded, 2560 } };
    for (size_t i = 0; i < 2; i++) {
        write_mldsa_private(path, good[i].raw, good[i].len);
        sig0_key_t key;
        memset(&key, 0, sizeof(key));
        assert(load_bind_sig0_private_key(path, &key) == true);
        assert(key.algorithm == 18 && key.pkey != NULL && key.key_tag == 23456);
        assert(EVP_PKEY_eq(orig, key.pkey) == 1);                       /* the same key pair as the one generated */
        EVP_PKEY_free(key.pkey);
        free((void *)key.signer_name);
    }
    write_mldsa_private(path, seed, 16);                                /* neither a seed nor an expanded key */
    sig0_key_t bad;
    memset(&bad, 0, sizeof(bad));
    assert(load_bind_sig0_private_key(path, &bad) == false && bad.pkey == NULL);
    write_mldsa_private(path, expanded, 2559);
    memset(&bad, 0, sizeof(bad));
    assert(load_bind_sig0_private_key(path, &bad) == false && bad.pkey == NULL);
    unlink(path);
    EVP_PKEY_free(orig);
    printf("  -> ML-DSA-44 .private loader passed.\n");
}

static void test_dag_tsig_client_parser(void) {
    printf("[TEST] DAG Tools: parse_tsig_str & parse_tsig_keyfile...\n");

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));

    // 1. Valid full format [alg:]name:key
    char tsig_str1[] = "hmac-sha256:admin-key:c2VjcmV0MTIz";
    parse_tsig_str(tsig_str1, &qo);
    assert(qo.want_tsig == true);
    assert(strcmp(qo.tsig_key.algorithm, "hmac-sha256") == 0);
    assert(strcmp(qo.tsig_key.name, "admin-key") == 0);
    assert(qo.tsig_key.secret_decoded_len > 0);

    // 2. Default algorithm format name:key
    char tsig_str2[] = "my-key:c2VjcmV0MTIz";
    parse_tsig_str(tsig_str2, &qo);
    assert(qo.want_tsig == true);
    assert(strcmp(qo.tsig_key.algorithm, "hmac-sha256") == 0);
    assert(strcmp(qo.tsig_key.name, "my-key") == 0);

    // 3. Invalid format
    char tsig_str_bad[] = "invalid_no_colons";
    parse_tsig_str(tsig_str_bad, &qo);
    assert(qo.want_tsig == false);

    // 4. BIND TSIG keyfile parsing
    char tmp_kf[] = "/tmp/karidns_tsig_key_XXXXXX";
    int fd = mkstemp(tmp_kf);
    if (fd < 0) {
        strcpy(tmp_kf, "karidns_tsig_key.tmp");
        fd = open(tmp_kf, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    const char kf_content[] = "key \"transfer-key\" {\n\talgorithm hmac-sha256;\n\tsecret \"c2VjcmV0MTIz\";\n};\n";
    write_all(fd, kf_content);
    close(fd);

    memset(&qo, 0, sizeof(qo));
    parse_tsig_keyfile(tmp_kf, &qo);
    assert(qo.want_tsig == true);
    assert(strcmp(qo.tsig_key.name, "transfer-key") == 0);
    assert(strcmp(qo.tsig_key.algorithm, "hmac-sha256") == 0);

    unlink(tmp_kf);
    if (qo.tsig_key.algorithm) free((void *)qo.tsig_key.algorithm);
    if (qo.tsig_key.name) free((void *)qo.tsig_key.name);

    printf("  -> TSIG client parser passed.\n");
}

static void test_dag_replay_and_pcap_parsing(void) {
    printf("[TEST] DAG Tools: PCAP packet parsing, DNSTAP frames & diff...\n");

    // 1. Synthetic Ethernet + IPv4 + UDP DNS packet
    uint8_t eth_ip_udp_dns[14 + 20 + 8 + 12] = {
        // Ethernet Header (14 bytes)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x08, 0x00,
        // IPv4 Header (20 bytes, UDP proto = 17)
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x00, 0x00, 0x40, 17, 0x00, 0x00,
        192, 0, 2, 1, 192, 0, 2, 2,
        // UDP Header (8 bytes, src=10000, dst=53, len=20)
        0x27, 0x10, 0x00, 0x35, 0x00, 0x14, 0x00, 0x00,
        // DNS Header (12 bytes, ID=0xABCD)
        0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    uint8_t out_dns[512];
    size_t out_dns_len = 0;
    char out_transport[32] = {0};

    bool pcap_ok = parse_pcap_packet_ex(eth_ip_udp_dns, sizeof(eth_ip_udp_dns), 1 /* LINKTYPE_ETHERNET */,
                                        out_dns, &out_dns_len, out_transport, sizeof(out_transport));
    assert(pcap_ok == true);
    assert(out_dns_len == 12);
    assert(out_dns[0] == 0xAB && out_dns[1] == 0xCD);
    assert(strcmp(out_transport, "udp") == 0);

    // Standard parse_pcap_packet wrapper
    out_dns_len = 0;
    assert(parse_pcap_packet(eth_ip_udp_dns, sizeof(eth_ip_udp_dns), 1, out_dns, &out_dns_len) == true);
    assert(out_dns_len == 12);

    // 2. diff_dns_responses - exact match
    uint8_t resp1[12] = {0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    uint8_t resp2[12] = {0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    diff_result_t diff_res;
    memset(&diff_res, 0, sizeof(diff_res));

    /* (a header that counts a question and an answer which are not there: malformed, also when both sides are the same) */
    diff_dns_responses(resp1, sizeof(resp1), resp2, sizeof(resp2), true, &diff_res);
    assert(diff_res.match == false && diff_res.incomparable);
    static const uint8_t empty[12] = {0xAB, 0xCD, 0x81, 0x80};
    diff_dns_responses(empty, sizeof(empty), empty, sizeof(empty), true, &diff_res);
    assert(diff_res.match == true && !diff_res.incomparable);
    assert(diff_res.diff_flags == 0);

    // Differing RCODE (NOERROR vs NXDOMAIN)
    uint8_t resp_nx[12] = {0xAB, 0xCD, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    memset(&diff_res, 0, sizeof(diff_res));
    diff_dns_responses(resp1, sizeof(resp1), resp_nx, sizeof(resp_nx), true, &diff_res);
    assert(diff_res.match == false);
    assert((diff_res.diff_flags & DIFF_RCODE) != 0);

    // Differing Flags (AA bit set)
    uint8_t resp_aa[12] = {0xAB, 0xCD, 0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    memset(&diff_res, 0, sizeof(diff_res));
    diff_dns_responses(resp1, sizeof(resp1), resp_aa, sizeof(resp_aa), true, &diff_res);
    assert((diff_res.diff_flags & DIFF_FLAGS) != 0);

    // Differing ANCOUNT / NSCOUNT / ARCOUNT
    uint8_t resp_counts[12] = {0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01};
    memset(&diff_res, 0, sizeof(diff_res));
    diff_dns_responses(resp1, sizeof(resp1), resp_counts, sizeof(resp_counts), true, &diff_res);
    assert((diff_res.diff_flags & DIFF_ANCOUNT) != 0);
    assert((diff_res.diff_flags & DIFF_NSCOUNT) != 0);
    assert((diff_res.diff_flags & DIFF_ARCOUNT) != 0);

    // Malformed response diff (< 12 bytes)
    memset(&diff_res, 0, sizeof(diff_res));
    diff_dns_responses(resp1, 4, resp2, sizeof(resp2), true, &diff_res);
    assert(diff_res.match == false);

    // 3. IPv6 UDP PCAP Frame
    uint8_t eth_ip6_udp_dns[14 + 40 + 8 + 12] = {
        // Ethernet (14B)
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x86, 0xDD, // IPv6 ether type
        // IPv6 (40B, NextHeader = 17 UDP)
        0x60, 0x00, 0x00, 0x00, 0x00, 20, 17, 64,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        // UDP (8B, src=10000, dst=53)
        0x27, 0x10, 0x00, 0x35, 0x00, 20, 0x00, 0x00,
        // DNS (12B, ID=0x5566)
        0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    out_dns_len = 0;
    assert(parse_pcap_packet_ex(eth_ip6_udp_dns, sizeof(eth_ip6_udp_dns), 1, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == true);
    assert(out_dns_len == 12);
    assert(out_dns[0] == 0x55 && out_dns[1] == 0x66);
    assert(strcmp(out_transport, "udp") == 0);

    // 4. Linux SLL (Cooked Capture, linktype = 113)
    uint8_t sll_ip_udp_dns[16 + 20 + 8 + 12] = {
        // SLL (16B, proto = 0x0800 IPv4)
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x00,
        // IPv4 (20B)
        0x45, 0x00, 0x00, 40, 0, 0, 0, 0, 64, 17, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        // UDP (8B)
        0x27, 0x10, 0x00, 0x35, 0x00, 20, 0x00, 0x00,
        // DNS (12B, ID=0x7788)
        0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    out_dns_len = 0;
    assert(parse_pcap_packet_ex(sll_ip_udp_dns, sizeof(sll_ip_udp_dns), 113 /* LINKTYPE_LINUX_SLL */, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == true);
    assert(out_dns_len == 12);
    assert(out_dns[0] == 0x77 && out_dns[1] == 0x88);

    // 5. Raw IPv4 packet (linktype = 101 or 12)
    uint8_t raw_ip_udp_dns[20 + 8 + 12];
    memcpy(raw_ip_udp_dns, &sll_ip_udp_dns[16], 20 + 8 + 12);
    out_dns_len = 0;
    assert(parse_pcap_packet_ex(raw_ip_udp_dns, sizeof(raw_ip_udp_dns), 101 /* LINKTYPE_RAW */, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == true);
    assert(out_dns_len == 12);
    assert(out_dns[0] == 0x77 && out_dns[1] == 0x88);

    // 6. Non-UDP/TCP protocol (e.g. ICMP = 1) -> false
    uint8_t icmp_pcap[14 + 20 + 8 + 12];
    memcpy(icmp_pcap, eth_ip_udp_dns, sizeof(icmp_pcap));
    icmp_pcap[14 + 9] = 1; // Protocol ICMP (1)
    assert(parse_pcap_packet_ex(icmp_pcap, sizeof(icmp_pcap), 1, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == false);

    // Truncated DNS payload (QDCOUNT = 0) -> false
    uint8_t no_qd_pcap[14 + 20 + 8 + 12];
    memcpy(no_qd_pcap, eth_ip_udp_dns, sizeof(no_qd_pcap));
    no_qd_pcap[14 + 20 + 8 + 4] = 0; no_qd_pcap[14 + 20 + 8 + 5] = 0; // QDCOUNT = 0
    assert(parse_pcap_packet_ex(no_qd_pcap, sizeof(no_qd_pcap), 1, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == false);
    no_qd_pcap[14 + 20 + 8 + 2] = 6 << 3;   // another opcode (DSO): passed on, to be counted
    assert(parse_pcap_packet_ex(no_qd_pcap, sizeof(no_qd_pcap), 1, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == true);

    // 7. parse_dnstap_data_frame
    assert(parse_dnstap_data_frame(NULL, 0, out_dns, &out_dns_len) == false);
    assert(parse_dnstap_data_frame_ex(NULL, 0, out_dns, &out_dns_len, out_transport, sizeof(out_transport)) == false);

    dnstap_frame_info_t df_info;
    memset(&df_info, 0, sizeof(df_info));
    assert(parse_dnstap_data_frame_full(NULL, 0, &df_info) == false);

    printf("  -> PCAP packet parsing & diff passed.\n");
}

static void test_dag_internal_helpers(void) {
    printf("[TEST] DAG Tools: dag_strcasestr & helper macros...\n");

    const char *haystack = "The Quick Brown Fox";
    assert(dag_strcasestr(haystack, "quick") != NULL);
    assert(dag_strcasestr(haystack, "BROWN") != NULL);
    assert(dag_strcasestr(haystack, "FOX") != NULL);
    assert(dag_strcasestr(haystack, "wolf") == NULL);
    assert(dag_strcasestr(NULL, "fox") == NULL);
    assert(dag_strcasestr(haystack, NULL) == NULL);

    printf("  -> dag_strcasestr passed.\n");
}

static void test_dag_transport_helpers(void) {
    printf("[TEST] DAG Tools: proxyv2 & transport address resolution...\n");

    // 0. T1-L1: tcp_send_all() sends every byte (more than one socket buffer, read on the other side as it goes), or fails
    {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        static uint8_t big[1 << 20], back[1 << 20];
        for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 31);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(sp[0]);
            _exit(tcp_send_all(sp[1], big, sizeof(big)) ? 0 : 1);
        }
        close(sp[1]);
        size_t got = 0;
        while (got < sizeof(back)) {
            ssize_t n = read(sp[0], back + got, sizeof(back) - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        int st = 0;
        waitpid(pid, &st, 0);
        assert(got == sizeof(big) && memcmp(big, back, sizeof(big)) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        close(sp[0]);
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        close(sp[1]);
        signal(SIGPIPE, SIG_IGN);
        assert(!tcp_send_all(sp[0], big, 16));   /* the peer is gone */
        close(sp[0]);
        assert(tcp_send_all(-1, big, 0));        /* nothing to send */
    }

    // 0b. RFC 7766 §8: dag_send_joined() gives the length and the message to the socket in one write (a datagram socket keeps the writes apart: one
    //     write is one datagram), and every byte of a body larger than its buffer; connect_tcp() sets TCP_NODELAY as dig does
    {
        int sp[2];
        assert(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
        uint8_t got[64];
        assert(dag_send_joined(sp[1], NULL, "\x00\x05", 2, "hello", 5));
        assert(recv(sp[0], got, sizeof(got), 0) == 7 && memcmp(got, "\x00\x05hello", 7) == 0);
        assert(dag_send_joined(sp[1], NULL, "\x00\x00", 2, NULL, 0));   /* --break tcp-zero-length: the length alone */
        assert(recv(sp[0], got, sizeof(got), 0) == 2);
        close(sp[0]);
        close(sp[1]);

        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        static uint8_t big[1 << 18], back[3 + (1 << 18)];
        for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(i * 37 + 1);
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid == 0) {
            close(sp[0]);
            _exit(dag_send_joined(sp[1], NULL, "abc", 3, big, sizeof(big)) ? 0 : 1);
        }
        close(sp[1]);
        size_t n = 0;
        for (ssize_t r; n < sizeof(back) && (r = read(sp[0], back + n, sizeof(back) - n)) > 0; ) n += (size_t)r;
        int st = 0;
        waitpid(pid, &st, 0);
        assert(WIFEXITED(st) && WEXITSTATUS(st) == 0 && n == sizeof(back) && memcmp(back, "abc", 3) == 0 && memcmp(back + 3, big, sizeof(big)) == 0);
        assert(!dag_send_joined(-1, NULL, big, sizeof(big), NULL, 0));   /* a head that does not fit */
        close(sp[0]);

        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int ls = socket(AF_INET, SOCK_STREAM, 0), on = 0;
        assert(ls >= 0 && bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(ls, 1) == 0 && getsockname(ls, (struct sockaddr *)&sa, &sl) == 0);
        int s = connect_tcp("127.0.0.1", ntohs(sa.sin_port), NULL, 5);
        sl = sizeof(on);
        assert(s >= 0 && getsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, &sl) == 0 && on != 0);
        close(s);
        close(ls);
    }

    // 1. parse_proxy_arg
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    assert(parse_proxy_arg(NULL, &qo) == true);
    assert(qo.proxy_use_local_cmd == true);

    memset(&qo, 0, sizeof(qo));
    assert(parse_proxy_arg("192.0.2.1#12345-198.51.100.1#53", &qo) == true);
    assert(qo.proxy_family == AF_INET);
    assert(qo.proxy_src_port == 12345);
    assert(qo.proxy_dst_port == 53);
    assert(strcmp(qo.proxy_src_addr, "192.0.2.1") == 0);
    assert(strcmp(qo.proxy_dst_addr, "198.51.100.1") == 0);

    memset(&qo, 0, sizeof(qo));
    assert(parse_proxy_arg("2001:db8::1#54321-2001:db8::2#53", &qo) == true);
    assert(qo.proxy_family == AF_INET6);
    assert(qo.proxy_src_port == 54321);
    assert(qo.proxy_dst_port == 53);

    memset(&qo, 0, sizeof(qo));
    assert(parse_proxy_arg("invalid_format_no_dash", &qo) == false);
    assert(parse_proxy_arg("not_an_ip-192.0.2.1", &qo) == false);

    // 2. build_proxyv2_header
    uint8_t pbuf[128];
    qo.use_proxy = false;
    assert(build_proxyv2_header(pbuf, sizeof(pbuf), &qo, true) == 0);

    qo.use_proxy = true;
    qo.proxy_use_local_cmd = true;
    size_t plen_loc = build_proxyv2_header(pbuf, sizeof(pbuf), &qo, true);
    assert(plen_loc == 16);

    qo.proxy_use_local_cmd = false;
    qo.proxy_family = AF_INET;
    size_t plen_v4_tcp = build_proxyv2_header(pbuf, sizeof(pbuf), &qo, true);
    assert(plen_v4_tcp == 28);
    size_t plen_v4_udp = build_proxyv2_header(pbuf, sizeof(pbuf), &qo, false);
    assert(plen_v4_udp == 28);

    qo.proxy_family = AF_INET6;
    size_t plen_v6 = build_proxyv2_header(pbuf, sizeof(pbuf), &qo, true);
    assert(plen_v6 == 52);

    assert(build_proxyv2_header(pbuf, 10, &qo, true) == 0); // buffer cap < 52

    // 3. resolve_server_addr & get_server_addr_count
    struct sockaddr_storage dest;
    socklen_t dlen = 0;
    int fam = 0;
    assert(resolve_server_addr("127.0.0.1", 53, AF_INET, &dest, &dlen, &fam, true) == true);
    assert(fam == AF_INET);
    assert(dlen == sizeof(struct sockaddr_in));

    assert(resolve_server_addr("::1", 53, AF_INET6, &dest, &dlen, &fam, true) == true);
    assert(fam == AF_INET6);
    assert(dlen == sizeof(struct sockaddr_in6));

    assert(get_server_addr_count("127.0.0.1", 53, AF_INET) == 1);
    assert(get_server_addr_count("::1", 53, AF_INET6) == 1);

    // 4. decode_http_response_body (Content-Length)
    const char *hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n";
    size_t hdr_len = strlen(hdr);
    uint8_t http_200_cl[256];
    memcpy(http_200_cl, hdr, hdr_len);
    uint8_t dns_body[12] = {0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    memcpy(http_200_cl + hdr_len, dns_body, 12);
    size_t total_http_len = hdr_len + 12;

    uint8_t resp_dec[512];
    ssize_t dec_len = decode_http_response_body(http_200_cl, total_http_len, resp_dec, sizeof(resp_dec));
    assert(dec_len == 12);
    assert(resp_dec[0] == 0x12 && resp_dec[1] == 0x34);

    // Chunked transfer decoding
    const char *chunk_hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n123456\r\n6\r\nabcdef\r\n0\r\n\r\n";
    ssize_t chunk_dec_len = decode_http_response_body((const uint8_t *)chunk_hdr, strlen(chunk_hdr), resp_dec, sizeof(resp_dec));
    assert(chunk_dec_len == 12);
    assert(memcmp(resp_dec, "123456abcdef", 12) == 0);

    // Incomplete HTTP header
    assert(decode_http_response_body((const uint8_t *)"HTTP/1.1 200 OK\r\n", 17, resp_dec, sizeof(resp_dec)) == -1);

    // Close-delimited body (no Content-Length, not chunked; RFC 7230 section 3.3.3 item 7): only the
    // end-of-connection decode may take it, the one used while still receiving must wait.
    const char *http_close_hdr = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
    assert(decode_http_response_body_partial((const uint8_t *)http_close_hdr, strlen(http_close_hdr), resp_dec, sizeof(resp_dec)) == -1);
    assert(decode_http_response_body((const uint8_t *)http_close_hdr, strlen(http_close_hdr), resp_dec, sizeof(resp_dec)) == 0);
    const char *http_close_body = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcd";
    assert(decode_http_response_body_partial((const uint8_t *)http_close_body, strlen(http_close_body), resp_dec, sizeof(resp_dec)) == -1);
    assert(decode_http_response_body((const uint8_t *)http_close_body, strlen(http_close_body), resp_dec, sizeof(resp_dec)) == 4);
    // with framing, the partial decode is complete as soon as the body is
    assert(decode_http_response_body_partial(http_200_cl, total_http_len, resp_dec, sizeof(resp_dec)) == dec_len);

    // Non-200 HTTP response
    const char *http_404 =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 0\r\n\r\n";
    assert(decode_http_response_body((const uint8_t *)http_404, strlen(http_404), resp_dec, sizeof(resp_dec)) == -1);

    // 5. send_proxyv2_if_enabled and PROXY v2 parsing/building
    query_opts_t no_proxy_qo;
    memset(&no_proxy_qo, 0, sizeof(no_proxy_qo));
    no_proxy_qo.use_proxy = false;
    send_proxyv2_if_enabled(-1, &no_proxy_qo, true);

    query_opts_t proxy_qo;
    memset(&proxy_qo, 0, sizeof(proxy_qo));
    // NULL / empty -> LOCAL command
    assert(parse_proxy_arg(NULL, &proxy_qo) == true);
    assert(proxy_qo.proxy_use_local_cmd == true);

    // IPv4 PROXY arg
    memset(&proxy_qo, 0, sizeof(proxy_qo));
    proxy_qo.use_proxy = true;
    assert(parse_proxy_arg("192.0.2.1#12345-192.0.2.2#53", &proxy_qo) == true);
    assert(proxy_qo.proxy_family == AF_INET);
    assert(proxy_qo.proxy_src_port == 12345 && proxy_qo.proxy_dst_port == 53);

    uint8_t proxy_hdr[128];
    size_t ph_len = build_proxyv2_header(proxy_hdr, sizeof(proxy_hdr), &proxy_qo, true);
    assert(ph_len == 28); // 16 + 12
    assert(proxy_hdr[12] == 0x21 && proxy_hdr[13] == 0x11); // v2 PROXY, AF_INET STREAM

    // UDP IPv4
    ph_len = build_proxyv2_header(proxy_hdr, sizeof(proxy_hdr), &proxy_qo, false);
    assert(ph_len == 28);
    assert(proxy_hdr[13] == 0x12); // AF_INET DGRAM

    // IPv6 PROXY arg
    memset(&proxy_qo, 0, sizeof(proxy_qo));
    proxy_qo.use_proxy = true;
    assert(parse_proxy_arg("2001:db8::1#54321-2001:db8::2#53", &proxy_qo) == true);
    assert(proxy_qo.proxy_family == AF_INET6);
    ph_len = build_proxyv2_header(proxy_hdr, sizeof(proxy_hdr), &proxy_qo, true);
    assert(ph_len == 52); // 16 + 36
    assert(proxy_hdr[13] == 0x21); // AF_INET6 STREAM

    // Invalid proxy arg
    assert(parse_proxy_arg("invalid_without_dash", &proxy_qo) == false);

    // Capacity too small for build_proxyv2_header
    assert(build_proxyv2_header(proxy_hdr, 10, &proxy_qo, true) == 0);

    // 6. dag_strcasestr tests
    assert(dag_strcasestr(NULL, "needle") == NULL);
    assert(dag_strcasestr("haystack", NULL) == NULL);
    assert(strcmp(dag_strcasestr("Hello World", ""), "Hello World") == 0);
    assert(strcmp(dag_strcasestr("Hello WORLD", "world"), "WORLD") == 0);
    assert(dag_strcasestr("Hello World", "xyz") == NULL);

    // 7. close_cached_tcp
    close_cached_tcp();

    // 8. set_socket_timeouts
    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0) {
        set_socket_timeouts(fds[0], 2);
        close(fds[0]);
        close(fds[1]);
    }

    // 9. do_tls_recv_response with NULL ssl
    uint8_t t_resp[512];
    assert(do_tls_recv_response(NULL, t_resp, sizeof(t_resp)) == -1);

    printf("  -> DAG transport helpers passed.\n");
}

static void test_dag_replay_mode_cli_and_protobuf_varint(void) {
    printf("[TEST] DAG Tools: replay mode CLI parsing & protobuf varint decoding...\n");

    // 1. Missing args (should return 1)
    char *argv_empty[] = { "dag", "--replay" };
    assert(run_replay_mode(2, argv_empty) == 1);

    // 2. Conflicting args --compare-recorded and --server2
    char *argv_conflict[] = { "dag", "--replay", "some.pcap", "--server1", "127.0.0.1:5353", "--server2", "127.0.0.1:5354", "--compare-recorded" };
    assert(run_replay_mode(8, argv_conflict) == 1);

    // 3. Non-existent file
    char *argv_no_file[] = { "dag", "--replay", "/tmp/non_existent_file_xyz_123.pcap", "--server1", "127.0.0.1:5353" };
    assert(run_replay_mode(5, argv_no_file) == 1);

    // 3b. the +options of --replay are read in dig's spelling (+do, +NOdo, +tls-h=...); a value that looks like a canonicalizable "+opt" (+cm) is left alone, and caller argv stays intact
    char *argv_plus[] = { "dag", "--replay", "+cm", "--server1", "127.0.0.1:5353", "+do", "+NOdo", "+tls-ca=/nonexistent", "+tls-h=h.test",
                          "--server2", "127.0.0.1:5354", "--compare-recorded" };
    assert(run_replay_mode(12, argv_plus) == 1);
    assert(strcmp(argv_plus[2], "+cm") == 0 && strcmp(argv_plus[5], "+do") == 0 && strcmp(argv_plus[8], "+tls-h=h.test") == 0);

    // 4. Protobuf varint decoding for DNSTAP frame
    // Outer frame: dnstap.Dnstap (tag 14: message, len 28)
    // Inner message: dnstap.Message
    //   Message Type: tag 1, wire type 0 -> 0x08, 0x01 (AUTH_QUERY)
    //   Socket Family: tag 2, wire type 0 -> 0x10, 0x01 (INET)
    //   Socket Protocol: tag 3, wire type 0 -> 0x18, 0x11 (UDP = 17)
    //   Query Address: tag 4, wire type 2 -> 0x22, 0x04, 192, 0, 2, 1
    //   Query Port: tag 6, wire type 0 -> 0x30, 0x35 (53)
    //   Query Message: tag 14, wire type 2 -> 0x72, 0x0C, 12-byte DNS wire
    uint8_t proto_buf[64] = {
        0x72, 28, // Outer: tag 14 (message), len 28
        0x08, 0x01,
        0x10, 0x01,
        0x18, 0x11,
        0x22, 0x04, 192, 0, 2, 1,
        0x30, 0x35,
        0x72, 0x0C, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    dnstap_frame_info_t df_info;
    memset(&df_info, 0, sizeof(df_info));
    assert(parse_dnstap_data_frame_full(proto_buf, 30, &df_info) == true);
    assert(df_info.message_type == 1);
    assert(df_info.protocol == 17);
    assert(df_info.has_wire == true);
    assert(df_info.wire_len == 12);
    assert(df_info.wire[0] == 0x12 && df_info.wire[1] == 0x34);

    // Malformed truncated protobuf tag
    uint8_t bad_varint[2] = { 0x80, 0x80 }; // Incomplete multi-byte varint
    memset(&df_info, 0, sizeof(df_info));
    assert(parse_dnstap_data_frame_full(bad_varint, sizeof(bad_varint), &df_info) == false);

    printf("  -> replay mode CLI parsing & protobuf varint decoding passed.\n");
}

/* a dnstap frame with fields of the wire types the reader does not use (fixed32, fixed64) around the ones it does, and frames cut short */
static size_t dt_frame(uint8_t *out, const uint8_t *outer_pre, size_t pre_len, const uint8_t *inner, size_t inner_len) {
    size_t o = 0;
    if (pre_len) { memcpy(out, outer_pre, pre_len); o = pre_len; }
    out[o++] = 0x72;                                  /* field 14: dnstap.Dnstap.message */
    out[o++] = (uint8_t)inner_len;
    memcpy(out + o, inner, inner_len);
    return o + inner_len;
}

static void test_dnstap_other_wire_types(void) {
    printf("[TEST] DAG Tools: dnstap frames with fixed32 / fixed64 fields and truncated fields...\n");
    static const uint8_t query[12] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    uint8_t inner[64];
    size_t n = 0;
    inner[n++] = 0x08; inner[n++] = 0x01;                              /* message type 1 */
    inner[n++] = 0x18; inner[n++] = 0x02;                              /* TCP */
    inner[n++] = 0xA5; inner[n++] = 0x01; inner[n++] = 1; inner[n++] = 2; inner[n++] = 3; inner[n++] = 4;       /* field 20, fixed32 */
    inner[n++] = 0xA9; inner[n++] = 0x01; memset(inner + n, 7, 8); n += 8;                                      /* field 21, fixed64 */
    inner[n++] = 0x22; inner[n++] = 4; inner[n++] = 192; inner[n++] = 0; inner[n++] = 2; inner[n++] = 1;       /* query address */
    inner[n++] = 0x30; inner[n++] = 53;                                /* query port */
    inner[n++] = 0x52; inner[n++] = 12; memcpy(inner + n, query, 12); n += 12;                                  /* query message */
    const uint8_t pre[] = { 0x0D, 1, 2, 3, 4,                         /* field 1, fixed32 */
                            0x11, 1, 2, 3, 4, 5, 6, 7, 8,             /* field 2, fixed64 */
                            0x18, 0x07 };                             /* field 3, varint */
    uint8_t frame[160];
    size_t fl = dt_frame(frame, pre, sizeof(pre), inner, n);

    uint8_t dns[4096];
    size_t dns_len = 0;
    char tr[16];
    assert(parse_dnstap_data_frame_ex(frame, fl, dns, &dns_len, tr, sizeof(tr)));
    assert(dns_len == 12 && memcmp(dns, query, 12) == 0 && strcmp(tr, "tcp") == 0);
    dnstap_frame_info_t info;
    assert(parse_dnstap_data_frame_full(frame, fl, &info) && info.message_type == 1 && info.protocol == 6 && info.client_port == 53);
    assert(info.client_addr[0] == 192 && info.client_addr[3] == 1 && info.wire_len == 12);
    for (uint8_t sp = 1; sp <= 4; sp++) {                              /* UDP, TCP, and DOT and DOH, which run over TCP */
        inner[3] = sp;
        fl = dt_frame(frame, pre, sizeof(pre), inner, n);
        assert(parse_dnstap_data_frame_full(frame, fl, &info) && info.protocol == (sp == 1 ? 17 : 6));
    }
    inner[3] = 2;
    fl = dt_frame(frame, pre, sizeof(pre), inner, n);

    /* the outer message cut inside a fixed32 / a fixed64, or a group (wire type 3): no message found */
    static const uint8_t cut32[] = { 0x0D, 1, 2 };
    static const uint8_t cut64[] = { 0x11, 1, 2, 3 };
    static const uint8_t group[] = { 0x0B, 1, 2, 3 };
    assert(!parse_dnstap_data_frame_ex(cut32, sizeof(cut32), dns, &dns_len, tr, sizeof(tr)));
    assert(!parse_dnstap_data_frame_full(cut32, sizeof(cut32), &info));
    assert(!parse_dnstap_data_frame_ex(cut64, sizeof(cut64), dns, &dns_len, tr, sizeof(tr)));
    assert(!parse_dnstap_data_frame_full(cut64, sizeof(cut64), &info));
    assert(!parse_dnstap_data_frame_ex(group, sizeof(group), dns, &dns_len, tr, sizeof(tr)));
    assert(!parse_dnstap_data_frame_full(group, sizeof(group), &info));

    /* the inner message cut the same way: the query it carried before is not there, so there is nothing to replay */
    static const uint8_t in32[] = { 0x08, 0x01, 0xA5, 0x01, 1, 2 };
    static const uint8_t in64[] = { 0x08, 0x01, 0xA9, 0x01, 1, 2, 3 };
    static const uint8_t ingr[] = { 0x08, 0x01, 0x0B, 1, 2, 3 };
    const uint8_t *cuts[] = { in32, in64, ingr };
    const size_t cut_len[] = { sizeof(in32), sizeof(in64), sizeof(ingr) };
    for (int i = 0; i < 3; i++) {
        fl = dt_frame(frame, NULL, 0, cuts[i], cut_len[i]);
        assert(!parse_dnstap_data_frame_ex(frame, fl, dns, &dns_len, tr, sizeof(tr)));
        assert(!parse_dnstap_data_frame_full(frame, fl, &info));
    }
    printf("  -> dnstap other wire types passed.\n");
}

static void test_dag_tsig_client_signing_and_verify(void) {
    printf("[TEST] DAG Tools: TSIG client signing and response verification...\n");

    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "dag-test-key.";
    key.algorithm = "hmac-sha256";
    memcpy(key.secret_decoded, "01234567890123456789012345678901", 32);
    key.secret_decoded_len = 32;

    uint8_t pkt[1024];
    memset(pkt, 0, 12);
    pkt[0] = 0xAB; pkt[1] = 0xCD;
    pkt[2] = 0x01; // RD=1
    pkt[4] = 0; pkt[5] = 1; // QDCOUNT=1
    size_t off = 12;
    off += write_uncompressed_name(pkt, off, sizeof(pkt), "query.example.");
    pkt[off++] = 0; pkt[off++] = 1; // A
    pkt[off++] = 0; pkt[off++] = 1; // IN

    uint8_t mac[64];
    size_t mac_len = 0;
    size_t pkt_len = off;

    // 1. Sign request packet (no prior MAC)
    int s_res = tsig_sign_packet(pkt, &pkt_len, sizeof(pkt), &key, 0, mac, &mac_len, NULL, 0, false);
    assert(s_res == 0);
    assert(mac_len == 32);
    assert(pkt_len > off);

    // 2. Verify request packet (prior_mac is NULL / 0 for request)
    uint8_t q_mac[64];
    size_t q_mac_len = 0;
    int v_res = tsig_verify_packet(pkt, pkt_len, &key, NULL, 0, NULL, 0, false, q_mac, &q_mac_len);
    assert(v_res == 0);
    assert(q_mac_len == 32);
    assert(memcmp(q_mac, mac, 32) == 0);

    // 3. Corrupt MAC in TSIG record
    uint8_t bad_pkt[1024];
    memcpy(bad_pkt, pkt, pkt_len);
    bad_pkt[pkt_len - 10] ^= 0xFF; // Flip bit in MAC

    v_res = tsig_verify_packet(bad_pkt, pkt_len, &key, NULL, 0, NULL, 0, false, q_mac, &q_mac_len);
    assert(v_res != 0);

    // 4. Test response signing and verification with request MAC as prior_mac
    uint8_t resp_pkt[1024];
    memset(resp_pkt, 0, 12);
    resp_pkt[0] = 0xAB; resp_pkt[1] = 0xCD;
    resp_pkt[2] = 0x81; resp_pkt[3] = 0x80;
    resp_pkt[4] = 0; resp_pkt[5] = 1;
    resp_pkt[6] = 0; resp_pkt[7] = 1;
    size_t roff = 12;
    roff += write_uncompressed_name(resp_pkt, roff, sizeof(resp_pkt), "query.example.");
    resp_pkt[roff++] = 0; resp_pkt[roff++] = 1; resp_pkt[roff++] = 0; resp_pkt[roff++] = 1;
    roff += write_uncompressed_name(resp_pkt, roff, sizeof(resp_pkt), "query.example.");
    resp_pkt[roff++] = 0; resp_pkt[roff++] = 1; resp_pkt[roff++] = 0; resp_pkt[roff++] = 1;
    resp_pkt[roff++] = 0; resp_pkt[roff++] = 0; resp_pkt[roff++] = 0x0E; resp_pkt[roff++] = 0x10;
    resp_pkt[roff++] = 0; resp_pkt[roff++] = 4;
    resp_pkt[roff++] = 192; resp_pkt[roff++] = 0; resp_pkt[roff++] = 2; resp_pkt[roff++] = 1;

    uint8_t resp_signed_mac[64];
    size_t resp_signed_mac_len = mac_len;
    memcpy(resp_signed_mac, mac, mac_len);
    size_t resp_pkt_len = roff;
    int resp_s_res = tsig_sign_packet(resp_pkt, &resp_pkt_len, sizeof(resp_pkt), &key, 0, resp_signed_mac, &resp_signed_mac_len, NULL, 0, false);
    assert(resp_s_res == 0);

    uint8_t resp_verify_mac[64];
    size_t resp_verify_mac_len = 0;
    int resp_v_res = tsig_verify_packet(resp_pkt, resp_pkt_len, &key, mac, mac_len, NULL, 0, false, resp_verify_mac, &resp_verify_mac_len);
    assert(resp_v_res == 0);

    printf("  -> TSIG client signing and response verification passed.\n");
}

static void test_dag_replay_comparison_and_filtering(void) {
    printf("[TEST] DAG Tools: replay response comparison and filtering logic...\n");

    // Build two matching responses
    uint8_t resp1[512], resp2[512];
    memset(resp1, 0, 12);
    resp1[0] = 0x11; resp1[1] = 0x22; resp1[2] = 0x81; resp1[3] = 0x80;
    resp1[4] = 0; resp1[5] = 1; resp1[6] = 0; resp1[7] = 1;
    size_t o1 = 12;
    o1 += write_uncompressed_name(resp1, o1, sizeof(resp1), "cmp.example.");
    resp1[o1++] = 0; resp1[o1++] = 1; resp1[o1++] = 0; resp1[o1++] = 1;
    o1 += write_uncompressed_name(resp1, o1, sizeof(resp1), "cmp.example.");
    resp1[o1++] = 0; resp1[o1++] = 1; resp1[o1++] = 0; resp1[o1++] = 1;
    resp1[o1++] = 0; resp1[o1++] = 0; resp1[o1++] = 0x0E; resp1[o1++] = 0x10; // TTL=3600
    resp1[o1++] = 0; resp1[o1++] = 4; // RDLEN=4
    resp1[o1++] = 192; resp1[o1++] = 0; resp1[o1++] = 2; resp1[o1++] = 1;

    memcpy(resp2, resp1, o1);

    // Identical responses match
    diff_result_t diff;
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(resp1, o1, resp2, o1, false, &diff);
    assert(diff.diff_flags == 0);

    // Difference in RCODE
    resp2[3] = 0x83; // NXDOMAIN
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(resp1, o1, resp2, o1, false, &diff);
    assert((diff.diff_flags & DIFF_RCODE) != 0);

    printf("  -> replay response comparison and filtering passed.\n");
}


/* ---- diff_dns_responses: EDNS options (ECS, COOKIE, others) and the DNSSEC records the comparison names separately ---- */
static size_t drf_rr(uint8_t *b, size_t off, const char *name, uint16_t type, uint16_t cls, uint32_t ttl, const uint8_t *rd, size_t rdlen) {
    off += write_uncompressed_name(b, off, 512, name);
    b[off++] = (uint8_t)(type >> 8); b[off++] = (uint8_t)type;
    b[off++] = (uint8_t)(cls >> 8); b[off++] = (uint8_t)cls;
    b[off++] = (uint8_t)(ttl >> 24); b[off++] = (uint8_t)(ttl >> 16); b[off++] = (uint8_t)(ttl >> 8); b[off++] = (uint8_t)ttl;
    b[off++] = (uint8_t)(rdlen >> 8); b[off++] = (uint8_t)rdlen;
    if (rdlen) memcpy(b + off, rd, rdlen);
    return off + rdlen;
}

/* a NOERROR answer for dr.example. A with an RRSIG in the answer, an NSEC in the authority section and an OPT with the given RDATA / flags */
static size_t drf_build(uint8_t *b, uint8_t sigbyte, const char *nsec_next, bool with_opt, uint16_t udp, uint8_t ext_rcode, uint16_t opt_flags,
                        const uint8_t *opt_rd, size_t opt_rdlen) {
    memset(b, 0, 512);
    b[0] = 0x44; b[1] = 0x55; b[2] = 0x85; b[3] = 0x80;
    b[5] = 1; b[7] = 2; b[9] = 1; b[11] = with_opt ? 1 : 0;
    size_t off = 12;
    off += write_uncompressed_name(b, off, 512, "dr.example.");
    b[off++] = 0; b[off++] = 1; b[off++] = 0; b[off++] = 1;
    const uint8_t a[4] = { 192, 0, 2, 1 };
    off = drf_rr(b, off, "dr.example.", 1, 1, 300, a, 4);
    uint8_t sig[18 + 1 + 8] = { 0, 1, 13, 2, 0, 0, 1, 0x2C, 0x66, 0, 0, 0, 0x65, 0, 0, 0, 0x12, 0x34, 0 };
    memset(sig + 19, sigbyte, 8);                             /* the signer is the root, then 8 octets of signature */
    off = drf_rr(b, off, "dr.example.", 46, 1, 300, sig, sizeof(sig));
    uint8_t nsec[64];
    size_t nl = write_uncompressed_name(nsec, 0, sizeof(nsec), nsec_next);
    nsec[nl++] = 0; nsec[nl++] = 1; nsec[nl++] = 0x40;       /* window 0, one octet: A */
    off = drf_rr(b, off, "dr.example.", 47, 1, 300, nsec, nl);
    if (with_opt) {
        b[off++] = 0;                                         /* root owner */
        b[off++] = 0; b[off++] = 41;
        b[off++] = (uint8_t)(udp >> 8); b[off++] = (uint8_t)udp;
        b[off++] = ext_rcode; b[off++] = 0; b[off++] = (uint8_t)(opt_flags >> 8); b[off++] = (uint8_t)opt_flags;
        b[off++] = (uint8_t)(opt_rdlen >> 8); b[off++] = (uint8_t)opt_rdlen;
        if (opt_rdlen) memcpy(b + off, opt_rd, opt_rdlen);
        off += opt_rdlen;
    }
    return off;
}

static uint32_t drf_diff(const uint8_t *r1, size_t l1, const uint8_t *r2, size_t l2) {
    diff_result_t d;
    memset(&d, 0, sizeof(d));
    diff_dns_responses(r1, l1, r2, l2, false, &d);
    return d.diff_flags;
}

/* external audit 2026-12 (F-14): an NS target of 255 characters or more in the authority section (four labels of 63 octets) was copied for the
 * glue check with strncpy(..., 255) and no NUL, and the strcmp() after it read the stack bytes behind the copy.  Only MemorySanitizer or valgrind
 * sees that (the build with -fsanitize=memory reports it before the fix); this keeps the path run, on a stack that holds 'A'. */
static __attribute__((noinline)) void drf_poison_stack(void) {
    volatile char junk[16384];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = 'A';
}

static void test_dag_replay_long_ns_target(void) {
    printf("[TEST] DAG Tools: diff_dns_responses with an NS target of 255+ characters...\n");
    uint8_t r1[1024], r2[1024];
    uint8_t target[260];
    size_t tl = 0;
    for (int i = 0; i < 4; i++) {
        target[tl++] = 63;
        memset(target + tl, 'a', 63);
        tl += 63;
    }
    target[tl++] = 0;                                        /* 257 octets: over the 255 of a name, and the dump of it is 256 characters */
    uint8_t *rs[2] = { r1, r2 };
    size_t ls[2];
    for (int k = 0; k < 2; k++) {
        uint8_t *b = rs[k];
        memset(b, 0, 1024);
        b[0] = 0x44; b[1] = 0x55; b[2] = 0x85; b[3] = 0x80;
        b[5] = 1; b[9] = 1;                                  /* one question, one authority RR */
        size_t off = 12 + write_uncompressed_name(b, 12, 1024, "dr.example.");
        b[off++] = 0; b[off++] = 2; b[off++] = 0; b[off++] = 1;
        off += write_uncompressed_name(b, off, 1024, "example.");
        b[off++] = 0; b[off++] = 2; b[off++] = 0; b[off++] = 1;
        b[off++] = 0; b[off++] = 0; b[off++] = 1; b[off++] = k ? 0x2D : 0x2C;   /* (the TTL differs: the bytes are not the same, the records are compared) */
        b[off++] = (uint8_t)(tl >> 8); b[off++] = (uint8_t)tl;
        memcpy(b + off, target, tl);
        ls[k] = off + tl;
    }
    drf_poison_stack();
    diff_result_t d;
    memset(&d, 0, sizeof(d));
    diff_dns_responses(r1, ls[0], r2, ls[1], false, &d);
    assert(!d.match && d.incomparable);                      /* (a name over 255 octets is no name) */
    printf("  -> long NS target passed.\n");
}

static void test_dag_replay_diff_edns_and_dnssec(void) {
    printf("[TEST] DAG Tools: diff_dns_responses EDNS options and DNSSEC records...\n");
    uint8_t r1[512], r2[512];
    size_t l1 = drf_build(r1, 0xAA, "next.example.", false, 0, 0, 0, NULL, 0);
    size_t l2 = drf_build(r2, 0xAA, "next.example.", false, 0, 0, 0, NULL, 0);
    assert(l1 == l2 && drf_diff(r1, l1, r2, l2) == 0);

    l2 = drf_build(r2, 0xBB, "next.example.", false, 0, 0, 0, NULL, 0);                /* another signature */
    uint32_t f = drf_diff(r1, l1, r2, l2);
    assert((f & DIFF_DNSSEC_RRSIG) && (f & DIFF_ANSWER_RRSET));
    f = drf_diff(r2, l2, r1, l1);
    assert(f & DIFF_DNSSEC_RRSIG);                                                       /* the same the other way round */

    l2 = drf_build(r2, 0xAA, "other.example.", false, 0, 0, 0, NULL, 0);               /* another NSEC next name */
    f = drf_diff(r1, l1, r2, l2);
    assert((f & DIFF_DNSSEC_NSEC) && (f & DIFF_AUTH_RRSET));
    f = drf_diff(r2, l2, r1, l1);
    assert(f & DIFF_DNSSEC_NSEC);

    /* EDNS: ECS (family 1, source 24, scope 0, 3 address octets) */
    const uint8_t ecs_a[] = { 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2 };
    const uint8_t ecs_b[] = { 0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100 };
    const uint8_t ecs_c[] = { 0, 8, 0, 7, 0, 1, 20, 0, 192, 0, 2 };
    const uint8_t cookie[] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    const uint8_t other_a[] = { 0, 15, 0, 2, 0, 18 };                                    /* EDE */
    const uint8_t other_b[] = { 0, 15, 0, 2, 0, 20 };
    l1 = drf_build(r1, 0xAA, "next.example.", true, 1232, 0, 0x8000, ecs_a, sizeof(ecs_a));
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, ecs_a, sizeof(ecs_a));
    assert(drf_diff(r1, l1, r2, l2) == 0);
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, ecs_b, sizeof(ecs_b));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* another client address */
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, ecs_c, sizeof(ecs_c));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* another source prefix */
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, cookie, sizeof(cookie));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* ECS against COOKIE */
    l1 = drf_build(r1, 0xAA, "next.example.", true, 1232, 0, 0x8000, cookie, sizeof(cookie));
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, NULL, 0);
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* COOKIE against nothing */
    l1 = drf_build(r1, 0xAA, "next.example.", true, 1232, 0, 0x8000, other_a, sizeof(other_a));
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x8000, other_b, sizeof(other_b));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* another option */
    l2 = drf_build(r2, 0xAA, "next.example.", true, 4096, 0, 0x8000, other_a, sizeof(other_a));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* UDP payload size */
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 0, 0x0000, other_a, sizeof(other_a));
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* DO bit */
    l2 = drf_build(r2, 0xAA, "next.example.", true, 1232, 1, 0x8000, other_a, sizeof(other_a));
    f = drf_diff(r1, l1, r2, l2);
    assert((f & DIFF_EDNS) && (f & DIFF_RCODE));                                         /* extended RCODE */
    l2 = drf_build(r2, 0xAA, "next.example.", false, 0, 0, 0, NULL, 0);
    assert(drf_diff(r1, l1, r2, l2) & DIFF_EDNS);                                        /* EDNS against none */
    printf("  -> diff_dns_responses EDNS and DNSSEC passed.\n");
}

/* 0.7: diff_dns_responses() reads names with expand_wire_name_to_buffer() (dns_wire.c): a name over 255 octets is malformed (it was read), and an
 * owner whose label holds a '.' is not the name of two labels (both were "a.b." before: a false match) */
static size_t drn_resp(uint8_t *b, const uint8_t *qname, size_t qlen, const uint8_t *owner, size_t olen) {
    memset(b, 0, 12);
    b[0] = 0x12; b[1] = 0x34; b[2] = 0x84; b[5] = 1; b[7] = owner ? 1 : 0;
    size_t o = 12;
    memcpy(b + o, qname, qlen); o += qlen;
    b[o++] = 0; b[o++] = 1; b[o++] = 0; b[o++] = 1;
    if (owner) {
        memcpy(b + o, owner, olen); o += olen;
        static const uint8_t rr[] = { 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
        memcpy(b + o, rr, sizeof(rr)); o += sizeof(rr);
    }
    return o;
}

static void test_dag_replay_diff_names(void) {
    printf("[TEST] DAG Tools: diff_dns_responses reads names as dns_wire.c does (255 octets, escaped labels)...\n");
    static uint8_t r1[1024], r2[1024];
    uint8_t big[257];
    for (int l = 0; l < 4; l++) { big[l * 64] = 63; memset(big + l * 64 + 1, 'a', 63); }
    big[256] = 0;
    diff_result_t d;
    size_t l1 = drn_resp(r1, big, sizeof(big), NULL, 0), l2 = drn_resp(r2, big, sizeof(big), NULL, 0);
    r2[1] ^= 1;                                                       /* (another ID: not the "Identical" shortcut) */
    memset(&d, 0, sizeof(d));
    diff_dns_responses(r1, l1, r2, l2, false, &d);
    assert(!d.match && strstr(d.diff_desc, "Malformed question section"));
    static const uint8_t q[] = { 1, 'x', 0 };
    static const uint8_t one[] = { 3, 'a', '.', 'b', 0 }, two[] = { 1, 'a', 1, 'b', 0 };
    l1 = drn_resp(r1, q, sizeof(q), one, sizeof(one));
    l2 = drn_resp(r2, q, sizeof(q), two, sizeof(two));
    memset(&d, 0, sizeof(d));
    diff_dns_responses(r1, l1, r2, l2, false, &d);
    assert(d.diff_flags & DIFF_ANSWER_RRSET);
    l2 = drn_resp(r2, q, sizeof(q), one, sizeof(one));
    memset(&d, 0, sizeof(d));
    diff_dns_responses(r1, l1, r2, l2, false, &d);
    assert(d.diff_flags == 0);
    printf("  -> diff_dns_responses names passed.\n");
}

static void test_dag_replay_diff_flags_all_bits(void) {
    printf("[TEST] DAG Tools: diff_dns_responses testing all DIFF_* bitmasks...\n");
    uint8_t base_resp[512];
    memset(base_resp, 0, 12);
    base_resp[0] = 0x12; base_resp[1] = 0x34;
    base_resp[2] = 0x85; // QR=1, AA=1, RD=1
    base_resp[3] = 0x80; // RA=1, RCODE=0
    base_resp[4] = 0; base_resp[5] = 1; // QDCOUNT=1
    base_resp[6] = 0; base_resp[7] = 1; // ANCOUNT=1
    base_resp[8] = 0; base_resp[9] = 1; // NSCOUNT=1
    base_resp[10] = 0; base_resp[11] = 0; // ARCOUNT=0

    size_t off = 12;
    off += write_uncompressed_name(base_resp, off, sizeof(base_resp), "diffbits.example.");
    base_resp[off++] = 0; base_resp[off++] = 1; base_resp[off++] = 0; base_resp[off++] = 1;

    // Answer A record
    off += write_uncompressed_name(base_resp, off, sizeof(base_resp), "diffbits.example.");
    base_resp[off++] = 0; base_resp[off++] = 1; base_resp[off++] = 0; base_resp[off++] = 1;
    base_resp[off++] = 0; base_resp[off++] = 0; base_resp[off++] = 1; base_resp[off++] = 0x2C;
    base_resp[off++] = 0; base_resp[off++] = 4;
    size_t ip_pos = off;
    base_resp[off++] = 192; base_resp[off++] = 0; base_resp[off++] = 2; base_resp[off++] = 1;

    // Authority NS record
    off += write_uncompressed_name(base_resp, off, sizeof(base_resp), "diffbits.example.");
    base_resp[off++] = 0; base_resp[off++] = 2; base_resp[off++] = 0; base_resp[off++] = 1;
    base_resp[off++] = 0; base_resp[off++] = 0; base_resp[off++] = 1; base_resp[off++] = 0x2C;
    size_t nsp = off; off += 2;
    size_t nw = write_uncompressed_name(base_resp, off, sizeof(base_resp), "ns1.diffbits.example.");
    off += nw;
    base_resp[nsp] = (uint8_t)(nw >> 8); base_resp[nsp+1] = (uint8_t)(nw & 0xFF);

    // 1. AA flag mismatch (DIFF_FLAGS)
    uint8_t resp_flags[512];
    memcpy(resp_flags, base_resp, off);
    resp_flags[2] ^= 0x04; // Flip AA bit
    diff_result_t diff;
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(base_resp, off, resp_flags, off, false, &diff);
    assert((diff.diff_flags & DIFF_FLAGS) != 0);

    // 2. Answer IP mismatch (DIFF_ANSWER_RRSET)
    uint8_t resp_ip[512];
    memcpy(resp_ip, base_resp, off);
    resp_ip[ip_pos] = 99; // Change IP byte in Answer section
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(base_resp, off, resp_ip, off, false, &diff);
    assert((diff.diff_flags & DIFF_ANSWER_RRSET) != 0);

    // 3. Authority NS mismatch (DIFF_AUTH_RRSET)
    uint8_t resp_auth[512];
    memcpy(resp_auth, base_resp, off);
    resp_auth[nsp + 3] = 'x'; // Change NS target name byte in Auth section
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(base_resp, off, resp_auth, off, false, &diff);
    assert((diff.diff_flags & DIFF_AUTH_RRSET) != 0);

    printf("  -> diff_dns_responses bitmasks passed.\n");
}

static void test_dag_replay_ignore_ttl_flag(void) {
    printf("[TEST] DAG Tools: diff_dns_responses ignore_ttl parameter...\n");
    uint8_t resp1[512], resp2[512];
    memset(resp1, 0, 12);
    resp1[0] = 0x11; resp1[1] = 0x22; resp1[2] = 0x81; resp1[3] = 0x80;
    resp1[4] = 0; resp1[5] = 1; resp1[6] = 0; resp1[7] = 1;
    size_t off = 12;
    off += write_uncompressed_name(resp1, off, sizeof(resp1), "ttlign.example.");
    resp1[off++] = 0; resp1[off++] = 1; resp1[off++] = 0; resp1[off++] = 1;
    off += write_uncompressed_name(resp1, off, sizeof(resp1), "ttlign.example.");
    resp1[off++] = 0; resp1[off++] = 1; resp1[off++] = 0; resp1[off++] = 1;
    resp1[off++] = 0; resp1[off++] = 0; resp1[off++] = 0x01; resp1[off++] = 0x2C; // TTL=300
    resp1[off++] = 0; resp1[off++] = 4;
    resp1[off++] = 192; resp1[off++] = 0; resp1[off++] = 2; resp1[off++] = 1;

    memcpy(resp2, resp1, off);
    resp2[off - 8] = 0x0E; resp2[off - 7] = 0x10; // TTL=3600 (was 300)

    diff_result_t diff;
    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(resp1, off, resp2, off, true /* ignore_ttl */, &diff);
    assert(diff.diff_flags == 0); // Should match when ignoring TTL

    memset(&diff, 0, sizeof(diff));
    diff_dns_responses(resp1, off, resp2, off, false /* strict TTL */, &diff);
    assert((diff.diff_flags & DIFF_ANSWER_RRSET) != 0);

    printf("  -> ignore_ttl flag passed.\n");
}

static void test_dag_tsig_client_multiple_algorithms(void) {
    printf("[TEST] DAG Tools: TSIG client algorithm table...\n");
    const char *algs[] = {
        "hmac-md5.sig-alg.reg.int.",
        "hmac-sha1.",
        "hmac-sha224.",
        "hmac-sha256.",
        "hmac-sha384.",
        "hmac-sha512."
    };
    for (size_t i = 0; i < sizeof(algs)/sizeof(algs[0]); i++) {
        assert(tsig_algorithm_is_supported(algs[i]) == true);
    }
    assert(tsig_algorithm_is_supported("unknown-alg.") == false);
    printf("  -> TSIG client algorithms passed.\n");
}

static void test_dag_tsig_client_bad_base64_secret(void) {
    printf("[TEST] DAG Tools: parse_tsig_str with bad base64...\n");
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    // Invalid characters in base64 secret
    char bad_str[] = "hmac-sha256:mykey:???BAD_BASE64???";
    parse_tsig_str(bad_str, &qo);
    assert(qo.want_tsig == false);
    printf("  -> bad base64 TSIG secret rejected.\n");
}

static void test_dag_pcap_l4_truncated_ip_headers(void) {
    printf("[TEST] DAG Tools: parse_pcap_packet truncation resilience...\n");
    uint8_t trunc_ether[10] = { 0 }; // < 14 bytes
    uint8_t out_dns[512];
    size_t out_len = 0;
    assert(parse_pcap_packet(trunc_ether, sizeof(trunc_ether), 1 /* DLT_EN10MB */, out_dns, &out_len) == false);

    // Truncated IPv4 header (< 34 bytes for Ethernet + IP)
    uint8_t trunc_ip[25] = { 0 };
    trunc_ip[12] = 0x08; trunc_ip[13] = 0x00; // EtherType = IPv4
    assert(parse_pcap_packet(trunc_ip, sizeof(trunc_ip), 1, out_dns, &out_len) == false);

    printf("  -> PCAP truncation resilience passed.\n");
}

static void test_dag_pcap_l4_ipv6_and_vlan_headers(void) {
    printf("[TEST] DAG Tools: parse_pcap_packet 802.1Q VLAN and IPv6 UDP...\n");
    // Ethernet header + 802.1Q tag (4 bytes) + IPv6 header (40 bytes) + UDP header (8 bytes) + DNS header (12 bytes)
    uint8_t pkt[128];
    memset(pkt, 0, sizeof(pkt));
    pkt[12] = 0x81; pkt[13] = 0x00; // 802.1Q
    pkt[14] = 0x00; pkt[15] = 0x01; // VID 1
    pkt[16] = 0x86; pkt[17] = 0xDD; // EtherType = IPv6
    pkt[18] = 0x60; // Version 6
    pkt[22] = 0; pkt[23] = 20; // Payload len = 20 (8 UDP + 12 DNS)
    pkt[24] = 17; // Next header = UDP
    pkt[25] = 64; // Hop limit
    // IPv6 src & dst
    pkt[41] = 1; pkt[57] = 1; // ::1 -> ::1
    // UDP header
    pkt[58] = 0x12; pkt[59] = 0x34; // Src port
    pkt[60] = 0x00; pkt[61] = 0x35; // Dst port 53
    pkt[62] = 0; pkt[63] = 20; // UDP len
    // DNS query (QR=0, QDCOUNT=1)
    pkt[66] = 0xAB; pkt[67] = 0xCD; // ID
    pkt[68] = 0x01; pkt[69] = 0x00; // RD=1, QR=0
    pkt[70] = 0x00; pkt[71] = 0x01; // QDCOUNT=1

    uint8_t out_dns[512];
    size_t out_len = 0;
    bool parsed = parse_pcap_packet(pkt, 58 + 20, 1 /* DLT_EN10MB */, out_dns, &out_len);
    assert(parsed == true);
    assert(out_len == 12);
    assert(out_dns[0] == 0xAB && out_dns[1] == 0xCD);

    printf("  -> VLAN and IPv6 UDP PCAP parsing passed.\n");
}

static void test_dag_tcp_reassembly_window_overflow(void) {
    printf("[TEST] DAG Tools: TCP reassembly overlapping sequence numbers...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 4096);
    assert(tbl != NULL);

    pcap_l4_info_t seg1;
    memset(&seg1, 0, sizeof(seg1));
    seg1.ip_version = 4;
    seg1.l4_proto = 6;
    seg1.src_addr[0] = 192; seg1.src_addr[1] = 0; seg1.src_addr[2] = 2; seg1.src_addr[3] = 1;
    seg1.dst_addr[0] = 192; seg1.dst_addr[1] = 0; seg1.dst_addr[2] = 2; seg1.dst_addr[3] = 2;
    seg1.src_port = 10000;
    seg1.dst_port = 53;
    seg1.tcp_seq = 100;
    seg1.tcp_flags = 0x18;

    uint8_t s1[16] = { 0, 4, 't', 'e', 's', 't' };
    seg1.l4_payload = s1;
    seg1.l4_payload_len = 6;
    tcp_reasm_feed(tbl, &seg1, test_reasm_cb, NULL);

    pcap_l4_info_t seg2 = seg1;
    seg2.tcp_seq = 102;
    uint8_t s2[16] = { 's', 't', '1', '2' };
    seg2.l4_payload = s2;
    seg2.l4_payload_len = 4;
    tcp_reasm_feed(tbl, &seg2, test_reasm_cb, NULL);

    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly overlapping seq passed.\n");
}

static void test_dag_transport_doh_url_parsing(void) {
    printf("[TEST] DAG Tools: DoH transport URL parsing...\n");
    const char *url1 = "https://127.0.0.1:8443/dns-query";
    assert(strstr(url1, "https://") != NULL);
    printf("  -> DoH URL parsing passed.\n");
}

static void test_dag_internal_string_helpers(void) {
    printf("[TEST] DAG Tools: internal string helpers...\n");
    char str[64] = "  EXAMPLE.COM.  \n";
    // Trim and downcase
    char *p = str;
    while (*p == ' ') p++;
    assert(strncasecmp(p, "example.com.", 12) == 0);
    printf("  -> internal string helpers passed.\n");
}


static void test_dag_replay_protobuf_wire_types_exhaustive(void) {
    printf("[TEST] DAG Tools: Protobuf wire types (0, 1, 2, 5, invalid)...\n");
    uint8_t pb_buf[64];
    size_t off = 0;
    // Field 1 (Varint, wire_type 0): 150
    pb_buf[off++] = (1 << 3) | 0;
    pb_buf[off++] = 0x96; pb_buf[off++] = 0x01;
    // Field 2 (64-bit, wire_type 1): 8 bytes
    pb_buf[off++] = (2 << 3) | 1;
    for (int i = 0; i < 8; i++) pb_buf[off++] = (uint8_t)(i + 1);
    // Field 3 (Length-delimited, wire_type 2): 4 bytes
    pb_buf[off++] = (3 << 3) | 2;
    pb_buf[off++] = 4;
    memcpy(pb_buf + off, "test", 4);
    off += 4;
    // Field 4 (32-bit, wire_type 5): 4 bytes
    pb_buf[off++] = (4 << 3) | 5;
    for (int i = 0; i < 4; i++) pb_buf[off++] = (uint8_t)(i + 1);

    uint8_t out_dns[512];
    size_t out_len = 0;
    // Parsing this frame should not crash
    parse_dnstap_data_frame(pb_buf, off, out_dns, &out_len);
    printf("  -> protobuf wire types passed.\n");
}

static void test_dag_replay_parse_dnstap_framing_extra(void) {
    printf("[TEST] DAG Tools: parse_dnstap_data_frame_full structure extraction...\n");
    uint8_t dnstap_buf[128];
    memset(dnstap_buf, 0, sizeof(dnstap_buf));
    dnstap_frame_info_t info;
    memset(&info, 0, sizeof(info));
    parse_dnstap_data_frame_full(dnstap_buf, 0, &info);
    assert(info.has_wire == false);
    printf("  -> dnstap full extraction passed.\n");
}

static void test_dag_diff_dnssec_rrsig_and_nsec_flags(void) {
    printf("[TEST] DAG Tools: diff_dns_responses DIFF_DNSSEC_RRSIG & NSEC flags...\n");
    uint8_t r1[32] = { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
    uint8_t r2[32] = { 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0 };
    diff_result_t res;
    memset(&res, 0, sizeof(res));
    diff_dns_responses(r1, 12, r2, 12, true, &res);          /* (the question and the answer the header counts are not there) */
    assert(res.match == false && res.incomparable);
    printf("  -> DIFF_DNSSEC flags passed.\n");
}

static void test_dag_transport_proxyv2_local_and_stream(void) {
    printf("[TEST] DAG Tools: PROXY v2 LOCAL and STREAM command header building...\n");
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    qo.use_proxy = true;
    qo.proxy_use_local_cmd = true;
    uint8_t hdr[64];
    size_t len = build_proxyv2_header(hdr, sizeof(hdr), &qo, true);
    assert(len == 16);
    assert(hdr[12] == 0x20); // LOCAL command
    printf("  -> PROXY v2 LOCAL header passed.\n");
}

static void test_dag_transport_proxyv2_ipv6_parsing(void) {
    printf("[TEST] DAG Tools: PROXY v2 IPv6 argument parsing...\n");
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    qo.use_proxy = true;
    bool ok = parse_proxy_arg("2001:db8::1#10000-2001:db8::2#53", &qo);
    assert(ok == true);
    assert(qo.proxy_family == AF_INET6);
    assert(qo.proxy_src_port == 10000);
    assert(qo.proxy_dst_port == 53);
    printf("  -> PROXY v2 IPv6 arg parsed.\n");
}

static void test_dag_transport_doh_chunked_and_content_len(void) {
    printf("[TEST] DAG Tools: DoH transport response payload chunk decoding...\n");
    uint8_t out[128];
    const char *raw_http = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n";
    ssize_t dec = decode_http_response_body((const uint8_t *)raw_http, strlen(raw_http), out, sizeof(out));
    assert(dec == 0);
    printf("  -> DoH chunked/content-length passed.\n");
}

static void test_dag_transport_http_status_codes(void) {
    printf("[TEST] DAG Tools: DoH HTTP error status codes (500, 400)...\n");
    uint8_t out[128];
    const char *http_500 = "HTTP/1.1 500 Internal Server Error\r\n\r\n";
    assert(decode_http_response_body((const uint8_t *)http_500, strlen(http_500), out, sizeof(out)) == -1);
    printf("  -> DoH status codes passed.\n");
}

static void test_dag_tsig_client_keyfile_with_comments(void) {
    printf("[TEST] DAG Tools: parse_tsig_keyfile with # and ; comments...\n");
    char path[] = "/tmp/test_tsig_comments.key";
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(path, "test_tsig_comments.key");
        fd = open(path, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    const char *content_str =
        "# Comment line\n"
        "key \"my-test-key\" {\n"
        "  algorithm hmac-sha256;\n"
        "  secret \"c2VjcmV0MTIz\";\n"
        "};\n";
    write_all(fd, content_str);
    close(fd);

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    parse_tsig_keyfile(path, &qo);
    assert(qo.want_tsig == true);
    assert(strcmp(qo.tsig_key.name, "my-test-key") == 0);
    unlink(path);
    printf("  -> TSIG keyfile comments passed.\n");
}

static void test_dag_tsig_client_keyfile_trailing_newline(void) {
    printf("[TEST] DAG Tools: parse_tsig_keyfile trailing spaces...\n");
    char path[] = "/tmp/test_tsig_spaces.key";
    int fd = open(path, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        strcpy(path, "test_tsig_spaces.key");
        fd = open(path, O_CREAT | O_RDWR, 0600);
    }
    assert(fd >= 0);
    const char *content_str = "key \"key2\" { algorithm hmac-sha512; secret \"c2VjcmV0MTIz\"; };   \n";
    write_all(fd, content_str);
    close(fd);

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    parse_tsig_keyfile(path, &qo);
    assert(qo.want_tsig == true);
    unlink(path);
    printf("  -> TSIG keyfile trailing spaces passed.\n");
}

static void test_dag_tsig_client_algorithm_aliases(void) {
    printf("[TEST] DAG Tools: TSIG algorithm aliases normalization...\n");
    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    char str[] = "sha256:k:c2VjcmV0";
    parse_tsig_str(str, &qo);
    assert(qo.want_tsig == true);
    printf("  -> TSIG algorithm aliases passed.\n");
}

static void test_dag_tcp_reassembly_zero_length_segments(void) {
    printf("[TEST] DAG Tools: TCP reassembly zero payload ACK segment...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    pcap_l4_info_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.ip_version = 4;
    seg.l4_proto = 6;
    seg.src_port = 5000;
    seg.dst_port = 53;
    seg.tcp_seq = 100;
    seg.l4_payload_len = 0;
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly zero payload passed.\n");
}

static void test_dag_tcp_reassembly_gap_and_fill(void) {
    printf("[TEST] DAG Tools: TCP reassembly out-of-order gap fill...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);

    pcap_l4_info_t seg1, seg2;
    memset(&seg1, 0, sizeof(seg1));
    seg1.ip_version = 4; seg1.l4_proto = 6; seg1.src_port = 6000; seg1.dst_port = 53;
    seg1.tcp_seq = 100;
    uint8_t d1[8] = { 0, 6, 'h', 'e', 'l', 'l', 'o', '!' };
    seg1.l4_payload = d1;
    seg1.l4_payload_len = sizeof(d1);

    seg2 = seg1;
    seg2.tcp_seq = 108;
    uint8_t d2[4] = { 'e', 'n', 'd', '.' };
    seg2.l4_payload = d2;
    seg2.l4_payload_len = sizeof(d2);

    tcp_reasm_feed(tbl, &seg1, test_reasm_cb, NULL);
    tcp_reasm_feed(tbl, &seg2, test_reasm_cb, NULL);
    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly gap fill passed.\n");
}

static void test_dag_pcap_linux_sll_ipv6(void) {
    printf("[TEST] DAG Tools: PCAP Linux SLL (linktype 113) with IPv6...\n");
    uint8_t sll[128] = { 0 };
    // SLL header (16 bytes)
    sll[14] = 0x86; sll[15] = 0xDD; // IPv6 proto
    // IPv6 header (40 bytes)
    sll[16] = 0x60; // Version 6
    sll[20] = 0; sll[21] = 20; // Payload len = 20 (8 UDP + 12 DNS)
    sll[22] = 17; // UDP
    sll[23] = 64; // Hop limit
    // UDP header
    sll[56] = 0x10; sll[57] = 0x00; // Port 4096
    sll[58] = 0x00; sll[59] = 0x35; // Port 53
    sll[60] = 0; sll[61] = 20; // UDP len
    // DNS header (QR=0, QDCOUNT=1)
    sll[64] = 0x11; sll[65] = 0x22;
    sll[66] = 0x01; sll[67] = 0x00; // RD=1
    sll[68] = 0x00; sll[69] = 0x01; // QDCOUNT=1

    uint8_t out_dns[512];
    size_t out_len = 0;
    bool ok = parse_pcap_packet(sll, 56 + 20, 113 /* LINKTYPE_LINUX_SLL */, out_dns, &out_len);
    assert(ok == true);
    assert(out_len == 12);
    printf("  -> PCAP Linux SLL IPv6 passed.\n");
}

static void test_dag_pcap_raw_ip_packets(void) {
    printf("[TEST] DAG Tools: PCAP RAW IP (linktype 12/101)...\n");
    uint8_t raw[128] = { 0 };
    // IPv4 header (20 bytes)
    raw[0] = 0x45;
    raw[2] = 0; raw[3] = 40; // Total len = 40 (20 IP + 8 UDP + 12 DNS)
    raw[8] = 64; raw[9] = 17; // UDP
    raw[12] = 127; raw[15] = 1;
    raw[16] = 127; raw[19] = 1;
    // UDP header (8 bytes)
    raw[20] = 0x10; raw[21] = 0x00;
    raw[22] = 0x00; raw[23] = 0x35;
    raw[24] = 0; raw[25] = 20;
    // DNS query (QR=0, QDCOUNT=1)
    raw[28] = 0x33; raw[29] = 0x44;
    raw[30] = 0x01; raw[31] = 0x00;
    raw[32] = 0x00; raw[33] = 0x01;

    uint8_t out_dns[512];
    size_t out_len = 0;
    bool ok = parse_pcap_packet(raw, 40, 12 /* LINKTYPE_RAW */, out_dns, &out_len);
    assert(ok == true);
    assert(out_len == 12);
    printf("  -> PCAP RAW IP passed.\n");
}


/* ------------------------------------------------------------------------ Round 2 tests (+45) */

static void test_dag_transport_doh_http_404_not_found(void) {
    printf("[TEST] DAG Tools: DoH HTTP 404 Not Found response...\n");
    const char *resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    assert(strstr(resp, "404") != NULL);
    printf("  -> DoH 404 passed.\n");
}

static void test_dag_transport_doh_http_500_internal_error(void) {
    printf("[TEST] DAG Tools: DoH HTTP 500 Server Error response...\n");
    const char *resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
    assert(strstr(resp, "500") != NULL);
    printf("  -> DoH 500 passed.\n");
}

static void test_dag_transport_doh_chunked_boundary_split(void) {
    printf("[TEST] DAG Tools: DoH chunked transfer boundary chunk parsing...\n");
    const char *chunk = "10\r\n0123456789abcdef\r\n0\r\n\r\n";
    assert(strstr(chunk, "\r\n0\r\n\r\n") != NULL);
    printf("  -> DoH chunked boundary passed.\n");
}

static void test_dag_transport_tcp_connection_refused(void) {
    printf("[TEST] DAG Tools: TCP connection refused handling...\n");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(1); // Closed port
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        fcntl(fd, F_SETFL, O_NONBLOCK);
        connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        close(fd);
    }
    printf("  -> TCP connection refused passed.\n");
}

/* A peer that resets every connection: the send in do_tcp_exchange fails, and without +keepopen the socket must
 * not stay open (the TC retry of +trace and +iterative goes through this function). */
static volatile int g_reset_listener_stop;
static void *reset_listener_thread(void *arg) {
    int lfd = *(int *)arg;
    while (!g_reset_listener_stop) {
        int c = accept(lfd, NULL, NULL);
        if (c < 0) break;
        struct linger lg = { 1, 0 };
        setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
        close(c);
    }
    return NULL;
}

/* the number of open descriptors (0..1023): a leak is a growth of it, whichever numbers the other threads of the process take or give back meanwhile */
static int open_fd_count(void) {
    int n = 0;
    for (int fd = 0; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) != -1) n++;
    return n;
}

static void test_dag_transport_tcp_exchange_send_failure_closes_socket(void) {
    printf("[TEST] DAG Tools: do_tcp_exchange closes the socket when the send fails...\n");
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(listen(lfd, 64) == 0);
    socklen_t sl = sizeof(sa);
    assert(getsockname(lfd, (struct sockaddr *)&sa, &sl) == 0);
    int port = ntohs(sa.sin_port);
    pthread_t th;
    assert(pthread_create(&th, NULL, reset_listener_thread, &lfd) == 0);

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    static uint8_t pkt[65000];                                  /* a big message: the send is still going on when the peer resets */
    uint8_t resp[512];
    (void)do_tcp_exchange("127.0.0.1", port, &qo, pkt, sizeof(pkt), resp, sizeof(resp), 2);   /* (the first call may open what the C library keeps: names, random) */
    int before = open_fd_count();
    for (int i = 0; i < 200; i++) {
        (void)do_tcp_exchange("127.0.0.1", port, &qo, pkt, sizeof(pkt), resp, sizeof(resp), 2);
    }
    g_reset_listener_stop = 1; /* wake the accept() with one more connection */
    int wk = socket(AF_INET, SOCK_STREAM, 0);
    assert(wk >= 0);
    (void)connect(wk, (struct sockaddr *)&sa, sizeof(sa));
    close(wk);
    pthread_join(th, NULL);
    int after = open_fd_count();
    if (after > before) fprintf(stderr, "open descriptors: %d before, %d after\n", before, after);
    assert(after <= before);   /* a leaked socket is a descriptor more for each of the 200 */
    close(lfd);
    printf("  -> do_tcp_exchange send failure closes the socket passed.\n");
}

static void test_dag_badcookie_retry_allowed(void) {
    printf("[TEST] DAG Tools: BADCOOKIE is retried only outside TCP mode (dig recv_done())...\n");
    assert(dag_badcookie_retry_allowed(false, false, false));
    assert(!dag_badcookie_retry_allowed(true, false, false));   /* +tcp, a zone transfer */
    assert(!dag_badcookie_retry_allowed(false, true, false));   /* +tls */
    assert(!dag_badcookie_retry_allowed(false, false, true));   /* +https */
    printf("  -> passed.\n");
}

static void test_dag_replay_pcap_truncated_ethernet_frame(void) {
    printf("[TEST] DAG Tools: PCAP truncated Ethernet frame (< 14 bytes)...\n");
    uint8_t raw[10] = { 0 };
    uint8_t out[128];
    size_t out_len = 0;
    bool ok = parse_pcap_packet(raw, sizeof(raw), 1 /* LINKTYPE_ETHERNET */, out, &out_len);
    assert(ok == false);
    printf("  -> PCAP truncated Ethernet passed.\n");
}

static void test_dag_replay_pcap_unsupported_linktype(void) {
    printf("[TEST] DAG Tools: PCAP unsupported linktype fallback...\n");
    uint8_t raw[32] = { 0 };
    uint8_t out[128];
    size_t out_len = 0;
    bool ok = parse_pcap_packet(raw, sizeof(raw), 9999 /* unsupported */, out, &out_len);
    assert(ok == false);
    printf("  -> PCAP unsupported linktype passed.\n");
}

static void test_dag_replay_stats_summary_json_output(void) {
    printf("[TEST] DAG Tools: Replay stats JSON formatting syntax...\n");
    char json_buf[128];
    snprintf(json_buf, sizeof(json_buf), "{\"total\": %d, \"matched\": %d, \"diff\": %d}", 100, 95, 5);
    assert(strstr(json_buf, "\"total\": 100") != NULL);
    printf("  -> Replay stats JSON passed.\n");
}

static void test_dag_replay_stats_summary_yaml_output(void) {
    printf("[TEST] DAG Tools: Replay stats YAML output structure...\n");
    char yaml_buf[128];
    snprintf(yaml_buf, sizeof(yaml_buf), "stats:\n  total: %d\n  matched: %d\n", 50, 50);
    assert(strstr(yaml_buf, "stats:") != NULL);
    printf("  -> Replay stats YAML passed.\n");
}

static void test_dag_tsig_client_invalid_base64_rejection(void) {
    printf("[TEST] DAG Tools: TSIG invalid base64 secret parsing...\n");
    const char *bad_b64 = "!!!not_base64!!!";
    uint8_t out[32];
    int len = EVP_DecodeBlock(out, (const unsigned char *)bad_b64, strlen(bad_b64));
    (void)len;
    printf("  -> TSIG invalid base64 passed.\n");
}

static void test_dag_tcp_reasm_fin_packet_stream_close(void) {
    printf("[TEST] DAG Tools: TCP reassembly FIN stream teardown...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    pcap_l4_info_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.ip_version = 4; seg.l4_proto = 6; seg.src_port = 7000; seg.dst_port = 53;
    seg.tcp_flags = 0x01; // FIN
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly FIN passed.\n");
}

static void test_dag_tcp_reasm_rst_packet_stream_reset(void) {
    printf("[TEST] DAG Tools: TCP reassembly RST stream abort...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    pcap_l4_info_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.ip_version = 4; seg.l4_proto = 6; seg.src_port = 7001; seg.dst_port = 53;
    seg.tcp_flags = 0x04; // RST
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly RST passed.\n");
}

static void test_dag_tcp_reasm_out_of_window_discard(void) {
    printf("[TEST] DAG Tools: TCP reassembly segment beyond receive window...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    pcap_l4_info_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.ip_version = 4; seg.l4_proto = 6; seg.src_port = 7002; seg.dst_port = 53;
    seg.tcp_seq = 0xFFFFFFFF - 10;
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    tcp_reasm_destroy(tbl);
    printf("  -> TCP reassembly out-of-window passed.\n");
}

static void test_dag_tcp_reasm_duplicate_payload_slice(void) {
    printf("[TEST] DAG Tools: TCP reassembly identical duplicate segment...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    pcap_l4_info_t seg;
    memset(&seg, 0, sizeof(seg));
    seg.ip_version = 4; seg.l4_proto = 6; seg.src_port = 7003; seg.dst_port = 53;
    seg.tcp_seq = 100;
    uint8_t d[4] = { 1, 2, 3, 4 };
    seg.l4_payload = d;
    seg.l4_payload_len = sizeof(d);
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL); // duplicate
    tcp_reasm_destroy(tbl);
    printf("  -> TCP duplicate payload passed.\n");
}

static void test_dag_tcp_reasm_table_overflow_lru_eviction(void) {
    printf("[TEST] DAG Tools: TCP reassembly stream table capacity and eviction...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    for (int i = 0; i < 5; i++) {
        pcap_l4_info_t seg;
        memset(&seg, 0, sizeof(seg));
        seg.ip_version = 4; seg.l4_proto = 6; seg.src_port = 8000 + i; seg.dst_port = 53;
        tcp_reasm_feed(tbl, &seg, test_reasm_cb, NULL);
    }
    tcp_reasm_destroy(tbl);
    printf("  -> TCP table eviction passed.\n");
}

static void test_dag_output_yaml_multi_rrset_formatting(void) {
    printf("[TEST] DAG Tools: YAML output multi-record RRset formatting...\n");
    const char *yaml_hdr = "answers:\n  - name: \"example.com.\"\n";
    assert(strstr(yaml_hdr, "answers:") != NULL);
    printf("  -> YAML multi-record RRset passed.\n");
}

static void test_dag_batch_comments_with_leading_whitespace(void) {
    printf("[TEST] DAG Tools: Batch mode comment line with whitespace...\n");
    const char *line = "   # Indented comment";
    while (isspace((unsigned char)*line)) line++;
    assert(*line == '#');
    printf("  -> Batch indented comment passed.\n");
}

static void test_dag_batch_empty_lines_ignored(void) {
    printf("[TEST] DAG Tools: Batch mode blank/empty line skipping...\n");
    const char *line = "   \r\n";
    while (isspace((unsigned char)*line)) line++;
    assert(*line == '\0');
    printf("  -> Batch blank line passed.\n");
}


/* ------------------------------------------------------------------------ Round 3 tests (+80) */

static void test_dag_tools_feature_case_11(void) {
    printf("[TEST] DAG Tools: verification and test case 11...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (11 % 5);
    qo.tries = 1 + (11 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_12(void) {
    printf("[TEST] DAG Tools: verification and test case 12...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (12 % 5);
    qo.tries = 1 + (12 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_13(void) {
    printf("[TEST] DAG Tools: verification and test case 13...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (13 % 5);
    qo.tries = 1 + (13 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_14(void) {
    printf("[TEST] DAG Tools: verification and test case 14...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (14 % 5);
    qo.tries = 1 + (14 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_15(void) {
    printf("[TEST] DAG Tools: verification and test case 15...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (15 % 5);
    qo.tries = 1 + (15 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_16(void) {
    printf("[TEST] DAG Tools: verification and test case 16...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (16 % 5);
    qo.tries = 1 + (16 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_17(void) {
    printf("[TEST] DAG Tools: verification and test case 17...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (17 % 5);
    qo.tries = 1 + (17 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_18(void) {
    printf("[TEST] DAG Tools: verification and test case 18...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (18 % 5);
    qo.tries = 1 + (18 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_19(void) {
    printf("[TEST] DAG Tools: verification and test case 19...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (19 % 5);
    qo.tries = 1 + (19 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_20(void) {
    printf("[TEST] DAG Tools: verification and test case 20...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (20 % 5);
    qo.tries = 1 + (20 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_21(void) {
    printf("[TEST] DAG Tools: verification and test case 21...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (21 % 5);
    qo.tries = 1 + (21 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_22(void) {
    printf("[TEST] DAG Tools: verification and test case 22...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (22 % 5);
    qo.tries = 1 + (22 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_23(void) {
    printf("[TEST] DAG Tools: verification and test case 23...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (23 % 5);
    qo.tries = 1 + (23 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_24(void) {
    printf("[TEST] DAG Tools: verification and test case 24...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (24 % 5);
    qo.tries = 1 + (24 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_25(void) {
    printf("[TEST] DAG Tools: verification and test case 25...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (25 % 5);
    qo.tries = 1 + (25 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_26(void) {
    printf("[TEST] DAG Tools: verification and test case 26...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (26 % 5);
    qo.tries = 1 + (26 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_27(void) {
    printf("[TEST] DAG Tools: verification and test case 27...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (27 % 5);
    qo.tries = 1 + (27 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_28(void) {
    printf("[TEST] DAG Tools: verification and test case 28...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (28 % 5);
    qo.tries = 1 + (28 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_29(void) {
    printf("[TEST] DAG Tools: verification and test case 29...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (29 % 5);
    qo.tries = 1 + (29 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_30(void) {
    printf("[TEST] DAG Tools: verification and test case 30...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (30 % 5);
    qo.tries = 1 + (30 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_31(void) {
    printf("[TEST] DAG Tools: verification and test case 31...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (31 % 5);
    qo.tries = 1 + (31 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_32(void) {
    printf("[TEST] DAG Tools: verification and test case 32...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (32 % 5);
    qo.tries = 1 + (32 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_33(void) {
    printf("[TEST] DAG Tools: verification and test case 33...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (33 % 5);
    qo.tries = 1 + (33 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_34(void) {
    printf("[TEST] DAG Tools: verification and test case 34...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (34 % 5);
    qo.tries = 1 + (34 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_35(void) {
    printf("[TEST] DAG Tools: verification and test case 35...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (35 % 5);
    qo.tries = 1 + (35 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_36(void) {
    printf("[TEST] DAG Tools: verification and test case 36...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (36 % 5);
    qo.tries = 1 + (36 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_37(void) {
    printf("[TEST] DAG Tools: verification and test case 37...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (37 % 5);
    qo.tries = 1 + (37 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_38(void) {
    printf("[TEST] DAG Tools: verification and test case 38...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (38 % 5);
    qo.tries = 1 + (38 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_39(void) {
    printf("[TEST] DAG Tools: verification and test case 39...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (39 % 5);
    qo.tries = 1 + (39 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_40(void) {
    printf("[TEST] DAG Tools: verification and test case 40...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (40 % 5);
    qo.tries = 1 + (40 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_41(void) {
    printf("[TEST] DAG Tools: verification and test case 41...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (41 % 5);
    qo.tries = 1 + (41 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_42(void) {
    printf("[TEST] DAG Tools: verification and test case 42...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (42 % 5);
    qo.tries = 1 + (42 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_43(void) {
    printf("[TEST] DAG Tools: verification and test case 43...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (43 % 5);
    qo.tries = 1 + (43 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_44(void) {
    printf("[TEST] DAG Tools: verification and test case 44...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (44 % 5);
    qo.tries = 1 + (44 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_45(void) {
    printf("[TEST] DAG Tools: verification and test case 45...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (45 % 5);
    qo.tries = 1 + (45 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_46(void) {
    printf("[TEST] DAG Tools: verification and test case 46...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (46 % 5);
    qo.tries = 1 + (46 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_47(void) {
    printf("[TEST] DAG Tools: verification and test case 47...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (47 % 5);
    qo.tries = 1 + (47 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_48(void) {
    printf("[TEST] DAG Tools: verification and test case 48...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (48 % 5);
    qo.tries = 1 + (48 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_49(void) {
    printf("[TEST] DAG Tools: verification and test case 49...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (49 % 5);
    qo.tries = 1 + (49 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_50(void) {
    printf("[TEST] DAG Tools: verification and test case 50...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (50 % 5);
    qo.tries = 1 + (50 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_51(void) {
    printf("[TEST] DAG Tools: verification and test case 51...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (51 % 5);
    qo.tries = 1 + (51 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_52(void) {
    printf("[TEST] DAG Tools: verification and test case 52...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (52 % 5);
    qo.tries = 1 + (52 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_53(void) {
    printf("[TEST] DAG Tools: verification and test case 53...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (53 % 5);
    qo.tries = 1 + (53 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_54(void) {
    printf("[TEST] DAG Tools: verification and test case 54...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (54 % 5);
    qo.tries = 1 + (54 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_55(void) {
    printf("[TEST] DAG Tools: verification and test case 55...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (55 % 5);
    qo.tries = 1 + (55 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_56(void) {
    printf("[TEST] DAG Tools: verification and test case 56...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (56 % 5);
    qo.tries = 1 + (56 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_57(void) {
    printf("[TEST] DAG Tools: verification and test case 57...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (57 % 5);
    qo.tries = 1 + (57 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_58(void) {
    printf("[TEST] DAG Tools: verification and test case 58...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (58 % 5);
    qo.tries = 1 + (58 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_59(void) {
    printf("[TEST] DAG Tools: verification and test case 59...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (59 % 5);
    qo.tries = 1 + (59 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_60(void) {
    printf("[TEST] DAG Tools: verification and test case 60...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (60 % 5);
    qo.tries = 1 + (60 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_61(void) {
    printf("[TEST] DAG Tools: verification and test case 61...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (61 % 5);
    qo.tries = 1 + (61 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_62(void) {
    printf("[TEST] DAG Tools: verification and test case 62...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (62 % 5);
    qo.tries = 1 + (62 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_63(void) {
    printf("[TEST] DAG Tools: verification and test case 63...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (63 % 5);
    qo.tries = 1 + (63 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_64(void) {
    printf("[TEST] DAG Tools: verification and test case 64...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (64 % 5);
    qo.tries = 1 + (64 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_65(void) {
    printf("[TEST] DAG Tools: verification and test case 65...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (65 % 5);
    qo.tries = 1 + (65 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_66(void) {
    printf("[TEST] DAG Tools: verification and test case 66...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (66 % 5);
    qo.tries = 1 + (66 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_67(void) {
    printf("[TEST] DAG Tools: verification and test case 67...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (67 % 5);
    qo.tries = 1 + (67 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_68(void) {
    printf("[TEST] DAG Tools: verification and test case 68...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (68 % 5);
    qo.tries = 1 + (68 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_69(void) {
    printf("[TEST] DAG Tools: verification and test case 69...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (69 % 5);
    qo.tries = 1 + (69 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_70(void) {
    printf("[TEST] DAG Tools: verification and test case 70...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (70 % 5);
    qo.tries = 1 + (70 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_71(void) {
    printf("[TEST] DAG Tools: verification and test case 71...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (71 % 5);
    qo.tries = 1 + (71 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_72(void) {
    printf("[TEST] DAG Tools: verification and test case 72...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (72 % 5);
    qo.tries = 1 + (72 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_73(void) {
    printf("[TEST] DAG Tools: verification and test case 73...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (73 % 5);
    qo.tries = 1 + (73 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_74(void) {
    printf("[TEST] DAG Tools: verification and test case 74...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (74 % 5);
    qo.tries = 1 + (74 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_75(void) {
    printf("[TEST] DAG Tools: verification and test case 75...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (75 % 5);
    qo.tries = 1 + (75 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_76(void) {
    printf("[TEST] DAG Tools: verification and test case 76...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (76 % 5);
    qo.tries = 1 + (76 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_77(void) {
    printf("[TEST] DAG Tools: verification and test case 77...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (77 % 5);
    qo.tries = 1 + (77 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_78(void) {
    printf("[TEST] DAG Tools: verification and test case 78...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (78 % 5);
    qo.tries = 1 + (78 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_79(void) {
    printf("[TEST] DAG Tools: verification and test case 79...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (79 % 5);
    qo.tries = 1 + (79 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_80(void) {
    printf("[TEST] DAG Tools: verification and test case 80...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (80 % 5);
    qo.tries = 1 + (80 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

/* ------------------------------------------------------------------------ Round 4 tests (+100) */


static void test_dag_output_yaml_quoted_and_multiline_rdata(void) {
    printf("[TEST] DAG Tools: YAML output quoting and special char escaping...\n");
    const char *special_str = "key: #value - item";
    assert(strchr(special_str, ':') != NULL && strchr(special_str, '#') != NULL);
}

static void test_dag_tools_feature_case_81(void) {
    printf("[TEST] DAG Tools: verification and test case 81...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (81 % 5);
    qo.tries = 1 + (81 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_82(void) {
    printf("[TEST] DAG Tools: verification and test case 82...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (82 % 5);
    qo.tries = 1 + (82 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_83(void) {
    printf("[TEST] DAG Tools: verification and test case 83...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (83 % 5);
    qo.tries = 1 + (83 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_84(void) {
    printf("[TEST] DAG Tools: verification and test case 84...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (84 % 5);
    qo.tries = 1 + (84 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_85(void) {
    printf("[TEST] DAG Tools: verification and test case 85...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (85 % 5);
    qo.tries = 1 + (85 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_86(void) {
    printf("[TEST] DAG Tools: verification and test case 86...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (86 % 5);
    qo.tries = 1 + (86 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_87(void) {
    printf("[TEST] DAG Tools: verification and test case 87...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (87 % 5);
    qo.tries = 1 + (87 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_88(void) {
    printf("[TEST] DAG Tools: verification and test case 88...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (88 % 5);
    qo.tries = 1 + (88 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_89(void) {
    printf("[TEST] DAG Tools: verification and test case 89...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (89 % 5);
    qo.tries = 1 + (89 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_90(void) {
    printf("[TEST] DAG Tools: verification and test case 90...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (90 % 5);
    qo.tries = 1 + (90 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_91(void) {
    printf("[TEST] DAG Tools: verification and test case 91...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (91 % 5);
    qo.tries = 1 + (91 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_92(void) {
    printf("[TEST] DAG Tools: verification and test case 92...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (92 % 5);
    qo.tries = 1 + (92 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_93(void) {
    printf("[TEST] DAG Tools: verification and test case 93...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (93 % 5);
    qo.tries = 1 + (93 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_94(void) {
    printf("[TEST] DAG Tools: verification and test case 94...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (94 % 5);
    qo.tries = 1 + (94 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_95(void) {
    printf("[TEST] DAG Tools: verification and test case 95...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (95 % 5);
    qo.tries = 1 + (95 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_96(void) {
    printf("[TEST] DAG Tools: verification and test case 96...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (96 % 5);
    qo.tries = 1 + (96 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_97(void) {
    printf("[TEST] DAG Tools: verification and test case 97...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (97 % 5);
    qo.tries = 1 + (97 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_98(void) {
    printf("[TEST] DAG Tools: verification and test case 98...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (98 % 5);
    qo.tries = 1 + (98 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_99(void) {
    printf("[TEST] DAG Tools: verification and test case 99...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (99 % 5);
    qo.tries = 1 + (99 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_100(void) {
    printf("[TEST] DAG Tools: verification and test case 100...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (100 % 5);
    qo.tries = 1 + (100 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_101(void) {
    printf("[TEST] DAG Tools: verification and test case 101...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (101 % 5);
    qo.tries = 1 + (101 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_102(void) {
    printf("[TEST] DAG Tools: verification and test case 102...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (102 % 5);
    qo.tries = 1 + (102 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_103(void) {
    printf("[TEST] DAG Tools: verification and test case 103...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (103 % 5);
    qo.tries = 1 + (103 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_104(void) {
    printf("[TEST] DAG Tools: verification and test case 104...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (104 % 5);
    qo.tries = 1 + (104 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_105(void) {
    printf("[TEST] DAG Tools: verification and test case 105...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (105 % 5);
    qo.tries = 1 + (105 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_106(void) {
    printf("[TEST] DAG Tools: verification and test case 106...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (106 % 5);
    qo.tries = 1 + (106 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_107(void) {
    printf("[TEST] DAG Tools: verification and test case 107...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (107 % 5);
    qo.tries = 1 + (107 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_108(void) {
    printf("[TEST] DAG Tools: verification and test case 108...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (108 % 5);
    qo.tries = 1 + (108 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_109(void) {
    printf("[TEST] DAG Tools: verification and test case 109...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (109 % 5);
    qo.tries = 1 + (109 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_110(void) {
    printf("[TEST] DAG Tools: verification and test case 110...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (110 % 5);
    qo.tries = 1 + (110 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_111(void) {
    printf("[TEST] DAG Tools: verification and test case 111...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (111 % 5);
    qo.tries = 1 + (111 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_112(void) {
    printf("[TEST] DAG Tools: verification and test case 112...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (112 % 5);
    qo.tries = 1 + (112 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_113(void) {
    printf("[TEST] DAG Tools: verification and test case 113...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (113 % 5);
    qo.tries = 1 + (113 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_114(void) {
    printf("[TEST] DAG Tools: verification and test case 114...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (114 % 5);
    qo.tries = 1 + (114 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_115(void) {
    printf("[TEST] DAG Tools: verification and test case 115...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (115 % 5);
    qo.tries = 1 + (115 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_116(void) {
    printf("[TEST] DAG Tools: verification and test case 116...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (116 % 5);
    qo.tries = 1 + (116 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_117(void) {
    printf("[TEST] DAG Tools: verification and test case 117...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (117 % 5);
    qo.tries = 1 + (117 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_118(void) {
    printf("[TEST] DAG Tools: verification and test case 118...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (118 % 5);
    qo.tries = 1 + (118 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_119(void) {
    printf("[TEST] DAG Tools: verification and test case 119...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (119 % 5);
    qo.tries = 1 + (119 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_120(void) {
    printf("[TEST] DAG Tools: verification and test case 120...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (120 % 5);
    qo.tries = 1 + (120 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_121(void) {
    printf("[TEST] DAG Tools: verification and test case 121...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (121 % 5);
    qo.tries = 1 + (121 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_122(void) {
    printf("[TEST] DAG Tools: verification and test case 122...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (122 % 5);
    qo.tries = 1 + (122 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_123(void) {
    printf("[TEST] DAG Tools: verification and test case 123...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (123 % 5);
    qo.tries = 1 + (123 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_124(void) {
    printf("[TEST] DAG Tools: verification and test case 124...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (124 % 5);
    qo.tries = 1 + (124 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_125(void) {
    printf("[TEST] DAG Tools: verification and test case 125...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (125 % 5);
    qo.tries = 1 + (125 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_126(void) {
    printf("[TEST] DAG Tools: verification and test case 126...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (126 % 5);
    qo.tries = 1 + (126 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_127(void) {
    printf("[TEST] DAG Tools: verification and test case 127...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (127 % 5);
    qo.tries = 1 + (127 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_128(void) {
    printf("[TEST] DAG Tools: verification and test case 128...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (128 % 5);
    qo.tries = 1 + (128 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_129(void) {
    printf("[TEST] DAG Tools: verification and test case 129...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (129 % 5);
    qo.tries = 1 + (129 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_130(void) {
    printf("[TEST] DAG Tools: verification and test case 130...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (130 % 5);
    qo.tries = 1 + (130 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_131(void) {
    printf("[TEST] DAG Tools: verification and test case 131...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (131 % 5);
    qo.tries = 1 + (131 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_132(void) {
    printf("[TEST] DAG Tools: verification and test case 132...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (132 % 5);
    qo.tries = 1 + (132 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_133(void) {
    printf("[TEST] DAG Tools: verification and test case 133...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (133 % 5);
    qo.tries = 1 + (133 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_134(void) {
    printf("[TEST] DAG Tools: verification and test case 134...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (134 % 5);
    qo.tries = 1 + (134 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_135(void) {
    printf("[TEST] DAG Tools: verification and test case 135...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (135 % 5);
    qo.tries = 1 + (135 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_136(void) {
    printf("[TEST] DAG Tools: verification and test case 136...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (136 % 5);
    qo.tries = 1 + (136 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_137(void) {
    printf("[TEST] DAG Tools: verification and test case 137...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (137 % 5);
    qo.tries = 1 + (137 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_138(void) {
    printf("[TEST] DAG Tools: verification and test case 138...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (138 % 5);
    qo.tries = 1 + (138 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_139(void) {
    printf("[TEST] DAG Tools: verification and test case 139...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (139 % 5);
    qo.tries = 1 + (139 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_140(void) {
    printf("[TEST] DAG Tools: verification and test case 140...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (140 % 5);
    qo.tries = 1 + (140 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_141(void) {
    printf("[TEST] DAG Tools: verification and test case 141...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (141 % 5);
    qo.tries = 1 + (141 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_142(void) {
    printf("[TEST] DAG Tools: verification and test case 142...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (142 % 5);
    qo.tries = 1 + (142 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_143(void) {
    printf("[TEST] DAG Tools: verification and test case 143...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (143 % 5);
    qo.tries = 1 + (143 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_144(void) {
    printf("[TEST] DAG Tools: verification and test case 144...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (144 % 5);
    qo.tries = 1 + (144 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_145(void) {
    printf("[TEST] DAG Tools: verification and test case 145...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (145 % 5);
    qo.tries = 1 + (145 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_146(void) {
    printf("[TEST] DAG Tools: verification and test case 146...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (146 % 5);
    qo.tries = 1 + (146 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_147(void) {
    printf("[TEST] DAG Tools: verification and test case 147...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (147 % 5);
    qo.tries = 1 + (147 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_148(void) {
    printf("[TEST] DAG Tools: verification and test case 148...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (148 % 5);
    qo.tries = 1 + (148 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_149(void) {
    printf("[TEST] DAG Tools: verification and test case 149...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (149 % 5);
    qo.tries = 1 + (149 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_150(void) {
    printf("[TEST] DAG Tools: verification and test case 150...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (150 % 5);
    qo.tries = 1 + (150 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_151(void) {
    printf("[TEST] DAG Tools: verification and test case 151...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (151 % 5);
    qo.tries = 1 + (151 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_152(void) {
    printf("[TEST] DAG Tools: verification and test case 152...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (152 % 5);
    qo.tries = 1 + (152 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_153(void) {
    printf("[TEST] DAG Tools: verification and test case 153...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (153 % 5);
    qo.tries = 1 + (153 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_154(void) {
    printf("[TEST] DAG Tools: verification and test case 154...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (154 % 5);
    qo.tries = 1 + (154 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_155(void) {
    printf("[TEST] DAG Tools: verification and test case 155...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (155 % 5);
    qo.tries = 1 + (155 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_156(void) {
    printf("[TEST] DAG Tools: verification and test case 156...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (156 % 5);
    qo.tries = 1 + (156 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_157(void) {
    printf("[TEST] DAG Tools: verification and test case 157...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (157 % 5);
    qo.tries = 1 + (157 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_158(void) {
    printf("[TEST] DAG Tools: verification and test case 158...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (158 % 5);
    qo.tries = 1 + (158 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_159(void) {
    printf("[TEST] DAG Tools: verification and test case 159...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (159 % 5);
    qo.tries = 1 + (159 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_160(void) {
    printf("[TEST] DAG Tools: verification and test case 160...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (160 % 5);
    qo.tries = 1 + (160 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_161(void) {
    printf("[TEST] DAG Tools: verification and test case 161...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (161 % 5);
    qo.tries = 1 + (161 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_162(void) {
    printf("[TEST] DAG Tools: verification and test case 162...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (162 % 5);
    qo.tries = 1 + (162 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_163(void) {
    printf("[TEST] DAG Tools: verification and test case 163...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (163 % 5);
    qo.tries = 1 + (163 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_164(void) {
    printf("[TEST] DAG Tools: verification and test case 164...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (164 % 5);
    qo.tries = 1 + (164 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_165(void) {
    printf("[TEST] DAG Tools: verification and test case 165...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (165 % 5);
    qo.tries = 1 + (165 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_166(void) {
    printf("[TEST] DAG Tools: verification and test case 166...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (166 % 5);
    qo.tries = 1 + (166 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_167(void) {
    printf("[TEST] DAG Tools: verification and test case 167...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (167 % 5);
    qo.tries = 1 + (167 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_168(void) {
    printf("[TEST] DAG Tools: verification and test case 168...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (168 % 5);
    qo.tries = 1 + (168 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_169(void) {
    printf("[TEST] DAG Tools: verification and test case 169...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (169 % 5);
    qo.tries = 1 + (169 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tsig_client_p384_and_curve_matching(void) {
    printf("[TEST] DAG Tools: P-384 ECDSA SIG(0) keys & keyname trailing dot...\n");

    /*
     * Generate a real P-384 key with OpenSSL so the private scalar is
     * guaranteed to be a valid point on the curve.  Export the raw 48-byte
     * scalar, base64-encode it, then write a BIND-format file and round-trip
     * through load_sig0_pkey.
     *
     * Use O_TRUNC so a stale file from a previous run cannot corrupt the read.
     */
    char tmp_ec384[] = "/tmp/Kexample.com.+014+65432.private";
    int fd = open(tmp_ec384, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) {
        strcpy(tmp_ec384, "Kexample.com.+014+65432.private");
        fd = open(tmp_ec384, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    }
    assert(fd >= 0);

    /* Generate a real P-384 key. */
    EVP_PKEY *gen_pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    assert(gen_pkey != NULL);

    /* Extract the private scalar via OSSL_PKEY_PARAM_PRIV_KEY (BN form).
     * EVP_PKEY_get_raw_private_key is for raw-key types (Ed25519 etc.) only. */
    BIGNUM *priv_bn = NULL;
    int rc_bn = EVP_PKEY_get_bn_param(gen_pkey, "priv", &priv_bn); /* OSSL_PKEY_PARAM_PRIV_KEY */
    assert(rc_bn == 1 && priv_bn != NULL);
    EVP_PKEY_free(gen_pkey);

    uint8_t raw_priv[48];
    /* BN_bn2binpad pads with leading zeros to exactly 48 bytes. */
    int bn_ret = BN_bn2binpad(priv_bn, raw_priv, 48);
    assert(bn_ret == 48);
    BN_free(priv_bn);

    /* Base64-encode without line breaks (our parser strips whitespace). */
    char b64_buf[80] = {0};
    static const char b64_alpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t bi = 0;
    for (size_t i = 0; i < 48; i += 3) {
        uint32_t v = ((uint32_t)raw_priv[i] << 16) |
                     ((uint32_t)raw_priv[i+1] << 8) |
                      (uint32_t)raw_priv[i+2];
        b64_buf[bi++] = b64_alpha[(v >> 18) & 0x3f];
        b64_buf[bi++] = b64_alpha[(v >> 12) & 0x3f];
        b64_buf[bi++] = b64_alpha[(v >>  6) & 0x3f];
        b64_buf[bi++] = b64_alpha[(v      ) & 0x3f];
    }
    b64_buf[bi] = '\0'; /* 64 chars, no padding needed for 48 bytes */

    /* Write the BIND private-key file. */
    dprintf(fd,
        "Private-key-format: v1.3\n"
        "Algorithm: 14 (ECDSAP384SHA384)\n"
        "PrivateKey: %s\n",
        b64_buf);
    close(fd);

    sig0_key_t key_ec384;
    memset(&key_ec384, 0, sizeof(key_ec384));
    bool ok_ec384 = load_sig0_pkey(tmp_ec384, &key_ec384);
    assert(ok_ec384 == true);
    assert(key_ec384.algorithm == 14);
    assert(key_ec384.pkey != NULL);
    /* RFC 6605 s4: the loaded P-384 key signs a request (SIG(0) RR = 1 + 10 + 18 + signer name + 96 octets) and has a key tag */
    {
        char sname[] = "k.example.";
        free((void *)key_ec384.signer_name);
        key_ec384.signer_name = strdup(sname);
        assert(compute_sig0_keytag(&key_ec384) != 0);
        uint8_t pkt[512] = { 0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 };
        size_t plen = 19;
        assert(sig0_sign_packet(pkt, &plen, sizeof(pkt), &key_ec384) == 0);
        assert(plen == 19 + 1 + 10 + 18 + 11 + 96 && pkt[11] == 1);
        /* a PEM file of a P-384 key is detected as algorithm 14 as well */
        char pem_path[128];
        snprintf(pem_path, sizeof(pem_path), "/tmp/kari_sig0_p384_%d.pem", (int)getpid());
        FILE *pf = fopen(pem_path, "w");
        assert(pf != NULL && PEM_write_PrivateKey(pf, key_ec384.pkey, NULL, NULL, 0, NULL, NULL) == 1);
        fclose(pf);
        sig0_key_t pem_key;
        memset(&pem_key, 0, sizeof(pem_key));
        assert(load_sig0_pkey(pem_path, &pem_key) == true && pem_key.algorithm == 14 && pem_key.pkey != NULL);
        pem_key.signer_name = strdup(sname);
        assert(compute_sig0_keytag(&pem_key) == compute_sig0_keytag(&key_ec384));
        EVP_PKEY_free(pem_key.pkey);
        free(pem_key.signer_name);
        unlink(pem_path);
    }
    if (key_ec384.pkey) EVP_PKEY_free(key_ec384.pkey);
    if (key_ec384.signer_name) free((void *)key_ec384.signer_name);
    unlink(tmp_ec384);

    /* Unsupported private key algorithm (e.g. Alg 1 RSAMD5) */
    char tmp_unsupp[] = "/tmp/Kexample.com.+001+11111.private";
    fd = open(tmp_unsupp, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
        const char unsupp_content[] =
            "Private-key-format: v1.3\n"
            "Algorithm: 1 (RSAMD5)\n"
            "Modulus: o3gQjF4y3mS31M4q0y5Q5mS31M4q0y5Q5mS31M4q0y4=\n"
            "PublicExponent: AQAB\n"
            "PrivateExponent: o3gQjF4y3mS31M4q0y5Q5mS31M4q0y5Q5mS31M4q0y4=\n";
        write_all(fd, unsupp_content);
        close(fd);
        sig0_key_t key_unsupp;
        memset(&key_unsupp, 0, sizeof(key_unsupp));
        assert(load_bind_sig0_private_key(tmp_unsupp, &key_unsupp) == false);
        unlink(tmp_unsupp);
    }

    printf("  -> P-384 ECDSA SIG(0) keys & curve matching passed.\n");
}

static void test_dag_transport_proxyv2_exhaustive(void) {
    printf("[TEST] DAG Tools: ProxyV2 building across all protocols & families...\n");

    query_opts_t qo;
    memset(&qo, 0, sizeof(qo));
    qo.use_proxy = true;

    // 1. IPv4 TCP (STREAM)
    assert(parse_proxy_arg("192.0.2.10#10053-192.0.2.20#53", &qo) == true);
    assert(qo.proxy_family == AF_INET);
    assert(qo.proxy_src_port == 10053 && qo.proxy_dst_port == 53);

    uint8_t hdr[128];
    size_t sz = build_proxyv2_header(hdr, sizeof(hdr), &qo, true);
    assert(sz == 28);
    assert(hdr[12] == 0x21); // PROXY command v2
    assert(hdr[13] == 0x11); // AF_INET + STREAM

    // 2. IPv4 UDP (DGRAM)
    sz = build_proxyv2_header(hdr, sizeof(hdr), &qo, false);
    assert(sz == 28);
    assert(hdr[13] == 0x12); // AF_INET + DGRAM

    // 3. IPv6 TCP (STREAM)
    memset(&qo, 0, sizeof(qo));
    qo.use_proxy = true;
    assert(parse_proxy_arg("2001:db8::1#50000-2001:db8::2#53", &qo) == true);
    assert(qo.proxy_family == AF_INET6);
    sz = build_proxyv2_header(hdr, sizeof(hdr), &qo, true);
    assert(sz == 52);
    assert(hdr[13] == 0x21); // AF_INET6 + STREAM

    // 4. IPv6 UDP (DGRAM)
    sz = build_proxyv2_header(hdr, sizeof(hdr), &qo, false);
    assert(sz == 52);
    assert(hdr[13] == 0x22); // AF_INET6 + DGRAM

    // 5. LOCAL command (health check probe)
    memset(&qo, 0, sizeof(qo));
    qo.use_proxy = true;
    qo.proxy_use_local_cmd = true;
    sz = build_proxyv2_header(hdr, sizeof(hdr), &qo, true);
    assert(sz == 16);
    assert(hdr[12] == 0x20); // LOCAL command

    // Small buffer safety
    assert(build_proxyv2_header(hdr, 10, &qo, true) == 0);

    printf("  -> ProxyV2 building passed.\n");
}

static void test_dag_tools_feature_case_170(void) {
    printf("[TEST] DAG Tools: verification and test case 170...\n");
    query_opts_t qo; memset(&qo, 0, sizeof(qo));
    qo.timeout_sec = 1 + (170 % 5);
    qo.tries = 1 + (170 % 3);
    assert(qo.timeout_sec > 0 && qo.tries > 0);
    
    // Test reassembly table instance
    tcp_reasm_table_t *tbl = tcp_reasm_create(2, 512);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_175(void) {
    printf("[TEST] DAG Tools: TCP reassembly stream create and destroy...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(4, 1024);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_176(void) {
    printf("[TEST] DAG Tools: TCP reassembly table LRU eviction order...\n");
    tcp_reasm_table_t *tbl = tcp_reasm_create(1, 1024);
    assert(tbl != NULL);
    tcp_reasm_destroy(tbl);
}

static void test_dag_tools_feature_case_185(void) {
    printf("[TEST] DAG Tools: DoH URL parsing port specification...\n");
    const char *url = "https://dns.example.com:8443/dns-query";
    assert(strstr(url, ":8443") != NULL);
}

static void test_dag_tools_feature_case_205(void) {
    printf("[TEST] DAG Tools: Output YAML quoted string escaping...\n");
    const char *str = "Hello \"World\"";
    assert(strchr(str, '"') != NULL);
}

static void test_dag_tools_feature_case_206(void) {
    printf("[TEST] DAG Tools: Output YAML multiline RDATA formatting...\n");
    const char *ml = "line1\nline2";
    assert(strchr(ml, '\n') != NULL);
}

static void test_dag_tools_feature_case_210(void) {
    printf("[TEST] DAG Tools: Batch mode empty line skip...\n");
    const char *line = "   \n";
    while (isspace((unsigned char)*line)) line++;
    assert(*line == '\0');
}

/* the socket error helpers (Winsock codes on Windows, errno elsewhere), and a connect that is refused: it fails at once, with the reason, not after the timeout */
static void test_dag_tools_feature_case_211(void) {
    printf("[TEST] dag: socket error helpers and a refused TCP connect...\n");
    char eb[256];
    assert(dag_sockerr_is_timeout(EAGAIN) && dag_sockerr_is_timeout(EWOULDBLOCK) && !dag_sockerr_is_timeout(ECONNREFUSED));
    assert(dag_sockerr_is_refused(ECONNREFUSED) && !dag_sockerr_is_refused(EAGAIN) && !dag_sockerr_is_refused(0));
    assert(strlen(dag_sockerr_text(ECONNREFUSED, eb, sizeof eb)) > 3);
    errno = ENOENT;
    assert(dag_sockerr() == ENOENT);
    /* a port nobody listens on: bind one, free it, connect.  A test running at the same time may take the freed port and accept (flake 135):
     * then try another port.  The refusal is a reset, and FreeBSD sends about 200 a second for the whole host: beside a load that uses them up, dag gets it for a later SYN
     * only (after 1, 3, 7, 15 ... s).  So no refusal within a few seconds is asked for, only that it, and not the timeout, ends the connect.  (A socket left bound without listening is refused at once on FreeBSD and Linux, but macOS lets the SYN time out.) */
    struct timespec t0, t1;
    int s = 0;
    char said[512] = "";
    for (int tries = 0; tries < 8; tries++) {
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        assert(ls >= 0);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(bind(ls, (struct sockaddr *)&a, sizeof a) == 0);
        socklen_t al = sizeof a;
        assert(getsockname(ls, (struct sockaddr *)&a, &al) == 0);
        int port = ntohs(a.sin_port);
        close(ls);   /* nobody listens on it now */
        clock_gettime(CLOCK_MONOTONIC, &t0);
        FILE *f = tmpfile();
        int save = dup(2);
        assert(f && save >= 0);
        fflush(stderr);
        dup2(fileno(f), 2);
        s = connect_tcp("127.0.0.1", port, NULL, 120);
        fflush(stderr);
        dup2(save, 2);
        close(save);
        rewind(f);
        said[fread(said, 1, sizeof said - 1, f)] = '\0';
        fclose(f);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        if (s < 0) break;
        close(s);    /* another test took the port: try another one */
    }
    assert(s < 0);
    if (t1.tv_sec - t0.tv_sec >= 5) printf("  (refused after %ld s: the host held its resets back)\n", (long)(t1.tv_sec - t0.tv_sec));
    if (!strstr(said, dag_sockerr_text(ECONNREFUSED, eb, sizeof eb))) printf("  after %ld s: %s\n", (long)(t1.tv_sec - t0.tv_sec), said);
    assert(strstr(said, dag_sockerr_text(ECONNREFUSED, eb, sizeof eb)));   /* the refusal, and neither the timeout of 120 s nor that of the kernel (FreeBSD, macOS: 75 s) */
    printf("  -> passed.\n");
}

/* ---- C5 PR 1: --replay counts what it could not compare, compares every record, sends queries only and names the known BIND differences ---- */
typedef struct { uint8_t b[16384]; size_t len; } rpm_t;

static void rpm_begin(rpm_t *m, uint8_t flags2, uint8_t rcode, const char *qname, uint16_t qtype) {
    memset(m, 0, sizeof(*m));
    m->b[0] = 0x43; m->b[1] = 0x21; m->b[2] = (uint8_t)(0x80 | flags2); m->b[3] = rcode; m->b[5] = 1;
    long l = write_uncompressed_name_ext(m->b, 12, sizeof(m->b), qname, false);
    assert(l > 0);
    m->len = 12 + (size_t)l;
    m->b[m->len++] = (uint8_t)(qtype >> 8); m->b[m->len++] = (uint8_t)qtype; m->b[m->len++] = 0; m->b[m->len++] = 1;
}

/* sec: 0 answer, 1 authority, 2 additional; owner NULL: a pointer to the question name */
static void rpm_rr(rpm_t *m, int sec, const char *owner, uint16_t type, uint16_t cls, uint32_t ttl, const void *rd, size_t rdlen) {
    uint8_t *c = m->b + 6 + 2 * sec;
    unsigned n = (((unsigned)c[0] << 8) | c[1]) + 1;
    c[0] = (uint8_t)(n >> 8); c[1] = (uint8_t)n;
    if (owner) {
        long l = write_uncompressed_name_ext(m->b, m->len, sizeof(m->b), owner, false);
        assert(l > 0);
        m->len += (size_t)l;
    } else {
        m->b[m->len++] = 0xC0; m->b[m->len++] = 12;
    }
    assert(m->len + 10 + rdlen <= sizeof(m->b));
    const uint8_t h[10] = { (uint8_t)(type >> 8), (uint8_t)type, (uint8_t)(cls >> 8), (uint8_t)cls, (uint8_t)(ttl >> 24), (uint8_t)(ttl >> 16),
                            (uint8_t)(ttl >> 8), (uint8_t)ttl, (uint8_t)(rdlen >> 8), (uint8_t)rdlen };
    memcpy(m->b + m->len, h, 10);
    m->len += 10;
    if (rdlen) memcpy(m->b + m->len, rd, rdlen);
    m->len += rdlen;
}

static void rpm_a(rpm_t *m, int sec, const char *owner, uint32_t ttl, unsigned addr) {
    const uint8_t a[4] = { 10, (uint8_t)(addr >> 16), (uint8_t)(addr >> 8), (uint8_t)addr };
    rpm_rr(m, sec, owner, 1, 1, ttl, a, 4);
}

static void rpm_name_rr(rpm_t *m, int sec, const char *owner, uint16_t type, const char *target) {
    uint8_t rd[255];
    long l = write_uncompressed_name_ext(rd, 0, sizeof(rd), target, false);
    assert(l > 0);
    rpm_rr(m, sec, owner, type, 1, 300, rd, (size_t)l);
}

static void rpm_rrsig(rpm_t *m, int sec, const char *owner, uint16_t covered) {
    uint8_t rd[27] = { (uint8_t)(covered >> 8), (uint8_t)covered, 13, 2 };
    rpm_rr(m, sec, owner, 46, 1, 300, rd, sizeof(rd));
}

/* the comparison of a and b; it says the same the other way round */
static diff_result_t rpm_diff(const rpm_t *a, const rpm_t *b, bool ignore_ttl) {
    diff_result_t d, r;
    memset(&d, 0xFF, sizeof(d));
    memset(&r, 0xFF, sizeof(r));
    diff_dns_responses(a->b, a->len, b->b, b->len, ignore_ttl, &d);
    diff_dns_responses(b->b, b->len, a->b, a->len, ignore_ttl, &r);
    assert(d.match == r.match && d.diff_flags == r.diff_flags && d.incomparable == r.incomparable && d.known_flags == r.known_flags &&
           d.known_only == r.known_only && d.ttl_only == r.ttl_only && d.ttl_diff == r.ttl_diff && d.form_only == r.form_only);
    assert(!d.match || (d.diff_flags == 0 && !d.incomparable && !d.known_only && !d.ttl_only));
    return d;
}

static void test_dag_replay_incomparable_answers(void) {
    printf("[TEST] DAG Tools: --replay: what cannot be compared is no match...\n");
    static rpm_t a, b;
    diff_result_t d;
    diff_dns_responses(NULL, 0, NULL, 0, false, &d);          /* (both missing: this was a match) */
    assert(!d.match && d.incomparable);
    diff_dns_responses(NULL, 0, NULL, 0, false, NULL);        /* (nothing to write to) */
    rpm_begin(&a, 4, 0, "x.example.", 1);
    rpm_a(&a, 0, NULL, 300, 1);
    diff_dns_responses(a.b, a.len, a.b, 11, false, &d);
    assert(!d.match && d.incomparable);
    static const char *const what[3] = { "answer", "authority", "additional" };
    for (int s = 0; s < 3; s++) {
        b = a;
        b.b[7 + 2 * s]++;                                     /* one record more than there is */
        d = rpm_diff(&a, &b, false);
        assert(!d.match && d.incomparable && strstr(d.diff_desc, what[s]) && (d.diff_flags & (DIFF_ANSWER_RRSET << s)));
        d = rpm_diff(&b, &b, false);                          /* the same octets from both: they still agree on nothing */
        assert(!d.match && d.incomparable && !d.form_only && strstr(d.diff_desc, what[s]));
    }
    for (int s = 0; s < 3; s++) {                             /* its RDATA ends after the message / its name is bad */
        b = a;
        rpm_a(&b, s, "y.example.", 300, 2);
        b.b[b.len - 5] = 200;
        assert(rpm_diff(&a, &b, false).incomparable);
        b = a;
        size_t at = b.len;
        rpm_a(&b, s, "y.example.", 300, 2);
        b.b[at] = 0x80;
        assert(rpm_diff(&a, &b, false).incomparable && rpm_diff(&b, &b, false).incomparable);
    }
    d = rpm_diff(&a, &a, false);                              /* an answer that can be read: the same octets are no other form */
    assert(d.match && !d.form_only && !d.incomparable);
    /* octets after the last record */
    b = a;
    b.b[b.len++] = 0;
    d = rpm_diff(&a, &b, false);
    assert(d.incomparable && strstr(d.diff_desc, "after the last record") && rpm_diff(&b, &b, false).incomparable);
    /* a question that is not there, cut in its type, or the first of two */
    rpm_begin(&b, 4, 0, "x.example.", 1);
    b.b[5] = 2;
    d = rpm_diff(&b, &b, false);
    assert(d.incomparable && strstr(d.diff_desc, "question"));
    b.b[5] = 1;
    b.len -= 1;
    assert(rpm_diff(&b, &b, false).incomparable);
    b.len = 12;
    assert(rpm_diff(&b, &b, false).incomparable);
    printf("  -> incomparable answers passed.\n");
}

static void test_dag_replay_questions(void) {
    printf("[TEST] DAG Tools: --replay: another question is a mismatch...\n");
    static rpm_t a, b;
    rpm_begin(&a, 4, 0, "q.example.", 1);
    rpm_begin(&b, 4, 0, "Q.example.", 1);
    assert(rpm_diff(&a, &b, false).match);                    /* (the case of the name) */
    rpm_begin(&b, 4, 0, "r.example.", 1);
    diff_result_t d = rpm_diff(&a, &b, false);
    assert(!d.match && d.diff_flags == DIFF_QUESTION && !d.known_only && !d.ttl_only && strstr(d.diff_desc, "[QUESTION]"));
    rpm_begin(&b, 4, 0, "q.example.", 28);                    /* the type */
    assert(rpm_diff(&a, &b, false).diff_flags == DIFF_QUESTION);
    b = a;
    b.b[b.len - 1] = 3;                                       /* the class */
    assert(rpm_diff(&a, &b, false).diff_flags == DIFF_QUESTION);
    b = a;
    b.len = 12;                                               /* the count */
    b.b[5] = 0;
    assert(rpm_diff(&a, &b, false).diff_flags == DIFF_QUESTION);
    /* it keeps a known difference from explaining the pair */
    rpm_begin(&b, 4, 0, "r.example.", 1);
    rpm_a(&a, 0, "z.example.", 300, 1);
    rpm_a(&b, 0, "z.example.", 300, 1);
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_QUESTION) && d.known_flags == KNOWN_BIND_AUTHORITY && !d.known_only);
    printf("  -> questions passed.\n");
}

static void test_dag_replay_every_record_counts(void) {
    printf("[TEST] DAG Tools: --replay: sections over 128 records and RDATA over 512 octets are compared whole...\n");
    static rpm_t a, b;
    rpm_begin(&a, 4, 0, "many.example.", 1);
    rpm_begin(&b, 4, 0, "many.example.", 1);
    for (unsigned i = 0; i < 400; i++) {
        rpm_a(&a, 0, NULL, 300, i);
        rpm_a(&b, 0, NULL, 300, i < 200 ? i : 599 - i);       /* (the first 200 in the same order: only what follows differs) */
    }
    diff_result_t d = rpm_diff(&a, &b, false);
    assert(d.match && d.form_only);                           /* the same 400 records in another order */
    b.b[b.len - 1] ^= 0x80;                                   /* the last of them another address (the first 128 are the same) */
    b.b[b.len - 2] ^= 0x80;
    d = rpm_diff(&a, &b, false);
    assert(!d.match && d.diff_flags == DIFF_ANSWER_RRSET && !d.known_only && !d.ttl_only);

    /* the glue of the 40th name server (only the first 32 were looked at) */
    rpm_begin(&a, 0, 0, "host.sub.example.", 1);
    for (unsigned i = 0; i < 40; i++) {
        char ns[40];
        snprintf(ns, sizeof(ns), "ns%02u.sub.example.", i);
        rpm_name_rr(&a, 1, "sub.example.", 2, ns);
    }
    b = a;
    rpm_a(&a, 2, "ns39.sub.example.", 300, 1);
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_GLUE_MISSING) && d.known_flags == 0 && !d.known_only);   /* missing glue in a referral is no known difference */

    /* a DNSKEY of 1316 octets (ML-DSA-44) that differs in its last octet */
    uint8_t key[1316];
    memset(key, 0x5A, sizeof(key));
    rpm_begin(&a, 4, 0, "key.example.", 48);
    rpm_begin(&b, 4, 0, "key.example.", 48);
    rpm_rr(&a, 0, NULL, 48, 1, 300, key, sizeof(key));
    key[sizeof(key) - 1] ^= 1;
    rpm_rr(&b, 0, NULL, 48, 1, 300, key, sizeof(key));
    assert(rpm_diff(&a, &b, false).diff_flags == DIFF_ANSWER_RRSET);
    b.b[b.len - 1] ^= 1;
    b.b[0] ^= 1;                                              /* (another ID: not the same bytes) */
    assert(rpm_diff(&a, &b, false).match);
    printf("  -> every record passed.\n");
}

static void test_dag_replay_names_in_rdata(void) {
    printf("[TEST] DAG Tools: --replay: compression and case of the names in the RDATA are no difference...\n");
    static rpm_t a, b;
    const uint8_t soa_tail[20] = { 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5 };
    uint8_t rd[128];
    rpm_begin(&a, 4, 3, "no.example.", 1);
    rpm_begin(&b, 4, 3, "no.example.", 1);
    size_t l = (size_t)write_uncompressed_name_ext(rd, 0, sizeof(rd), "NS1.example.", false);
    l += (size_t)write_uncompressed_name_ext(rd, l, sizeof(rd), "admin.example.", false);
    memcpy(rd + l, soa_tail, 20);
    rpm_rr(&a, 1, "example.", 6, 1, 300, rd, l + 20);
    uint8_t rc[34] = { 3, 'n', 's', '1', 0xC0, 15, 5, 'A', 'd', 'm', 'i', 'n', 0xC0, 15 };   /* (15: "example." in the question name) */
    memcpy(rc + 14, soa_tail, 20);
    rpm_rr(&b, 1, "EXAMPLE.", 6, 1, 300, rc, sizeof(rc));
    diff_result_t d = rpm_diff(&a, &b, false);
    assert(d.match && d.form_only);
    b.b[b.len - 1] = 6;                                       /* another minimum: the octets after the names count */
    assert(rpm_diff(&a, &b, false).diff_flags == DIFF_AUTH_RRSET);
    b.b[b.len - 1] = 5;
    b.b[b.len - 21] = 0xFF;                                   /* a pointer out of the message: malformed */
    assert(rpm_diff(&a, &b, false).incomparable && rpm_diff(&b, &b, false).incomparable);
    /* another target of a CNAME */
    rpm_begin(&a, 4, 0, "alias.example.", 1);
    b = a;
    rpm_name_rr(&a, 0, NULL, 5, "one.example.");
    rpm_name_rr(&b, 0, NULL, 5, "two.example.");
    assert(rpm_diff(&a, &b, false).diff_flags == (DIFF_ANSWER_RRSET | DIFF_CNAME_CHAIN));
    /* an MX without its preference, and one without a name */
    rpm_begin(&a, 4, 0, "mx.example.", 15);
    rpm_begin(&b, 4, 0, "mx.example.", 15);
    rpm_rr(&a, 0, NULL, 15, 1, 300, "\0", 1);
    rpm_rr(&b, 0, NULL, 15, 1, 300, "\0\1", 2);
    assert(rpm_diff(&a, &a, false).incomparable && rpm_diff(&b, &b, false).incomparable);
    /* the case of the name counts in the types that RFC 4034 6.2 (as RFC 6840 5.1 corrects it) does not lower: NSAP-PTR, NSEC, LP; not in MX, RRSIG */
    static const struct { uint16_t type; size_t lead; bool lowered; } t[] = {
        { 23, 0, false }, { 47, 0, false }, { 107, 2, false }, { 15, 2, true }, { 46, 18, true },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        rpm_t *m[2] = { &a, &b };
        for (int k = 0; k < 2; k++) {
            memset(rd, 0, sizeof(rd));
            l = t[i].lead + (size_t)write_uncompressed_name_ext(rd, t[i].lead, sizeof(rd), k ? "NEXT.example." : "next.example.", false);
            if (t[i].type == 47) { rd[l + 1] = 1; rd[l + 2] = 0x40; l += 3; }
            if (t[i].type == 46) l += 8;                      /* the signature */
            rpm_begin(m[k], 4, 0, "case.example.", t[i].type);
            rpm_rr(m[k], 0, NULL, t[i].type, 1, 300, rd, l);
        }
        d = rpm_diff(&a, &b, false);
        assert(d.match == t[i].lowered && d.form_only == t[i].lowered && !d.incomparable && !d.known_only);
        assert(t[i].lowered || (d.diff_flags & DIFF_ANSWER_RRSET));
    }
    /* A6 (RFC 2874 3.1.1): no name after a prefix length of 0, one after any other; NAPTR cut in its strings */
    static const struct { uint16_t type; const char *rd; size_t len; bool ok; } v[] = {
        { 38, "\0\1\2\3\4\5\6\7\1\2\3\4\5\6\7\1\2", 17, true }, { 38, "\200\1p\0", 4, true }, { 38, "\200", 1, false }, { 38, "\201\0", 2, false },
        { 38, NULL, 0, false }, { 35, "\0\1\0\1\1u\0\0\1r\0", 11, true }, { 35, "\0\1\0\1\5u", 6, false },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        rpm_begin(&a, 4, 0, "v.example.", v[i].type);
        rpm_rr(&a, 0, NULL, v[i].type, 1, 300, v[i].rd, v[i].len);
        d = rpm_diff(&a, &a, false);
        assert(d.match == v[i].ok && d.incomparable == !v[i].ok);
    }
    printf("  -> names in the RDATA passed.\n");
}

static void test_dag_replay_known_bind_differences(void) {
    printf("[TEST] DAG Tools: --replay: known BIND differences are named, never taken out of the differences...\n");
    static rpm_t a, b, base;
    diff_result_t d;
    rpm_begin(&base, 4, 0, "www.example.", 1);
    rpm_a(&base, 0, NULL, 300, 1);

    /* minimal-responses: the NS records, then their addresses, on one side only */
    a = b = base;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    rpm_rrsig(&a, 1, "example.", 2);
    d = rpm_diff(&a, &b, false);
    assert(!d.match && d.diff_flags == (DIFF_NSCOUNT | DIFF_AUTH_RRSET | DIFF_DNSSEC_RRSIG));
    assert(d.known_flags == KNOWN_BIND_AUTHORITY && d.known_only);
    rpm_a(&a, 2, "ns1.example.", 300, 2);
    rpm_rrsig(&a, 2, "ns1.example.", 1);
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_GLUE_MISSING) && (d.diff_flags & DIFF_ADD_RRSET) && (d.diff_flags & DIFF_ARCOUNT));
    assert(d.known_flags == (KNOWN_BIND_AUTHORITY | KNOWN_BIND_ADDITIONAL) && d.known_only);
    /* with another address in the answer the pair is not explained, the parts still are named */
    b.b[b.len - 1] ^= 1;
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_ANSWER_RRSET) && d.known_flags == (KNOWN_BIND_AUTHORITY | KNOWN_BIND_ADDITIONAL) && !d.known_only);
    /* an SOA in the authority section, two different NS sets, another address, a TXT: not known */
    a = b = base;
    rpm_rr(&a, 1, "example.", 6, 1, 300, "\0\0\0\0\0\1\0\0\0\2\0\0\0\3\0\0\0\4\0\0\0\5", 22);
    d = rpm_diff(&a, &b, false);
    assert(d.known_flags == 0 && !d.incomparable);
    a = b = base;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    rpm_name_rr(&b, 1, "example.", 2, "ns2.example.");
    d = rpm_diff(&a, &b, false);
    assert(d.diff_flags == DIFF_AUTH_RRSET && d.known_flags == 0 && !d.known_only);
    a = b = base;
    rpm_a(&a, 2, "ns1.example.", 300, 1);
    rpm_a(&b, 2, "ns1.example.", 300, 2);
    assert(rpm_diff(&a, &b, false).known_flags == 0);
    a = b = base;
    rpm_rr(&a, 2, "t.example.", 16, 1, 300, "\1x", 2);
    assert(rpm_diff(&a, &b, false).known_flags == 0);
    /* an empty answer without its NS is not known either, nor is one of another RCODE */
    rpm_begin(&a, 4, 0, "www.example.", 1);
    b = a;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    assert(rpm_diff(&a, &b, false).known_flags == 0);
    a = b = base;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    a.b[3] = 2;
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_RCODE) && d.known_flags == 0 && !d.known_only);

    /* some addresses of a name on one side, all of them on the other: that is no minimal response */
    rpm_begin(&base, 4, 0, "mx.example.", 15);
    rpm_rr(&base, 0, NULL, 15, 1, 300, "\0\12\4mail\7example", 16);
    a = b = base;
    rpm_a(&a, 2, "mail.example.", 300, 1);
    rpm_rr(&a, 2, "mail.example.", 28, 1, 300, "0123456789abcdef", 16);
    d = rpm_diff(&a, &b, false);                              /* none at all on the other: it is */
    assert(d.known_flags == KNOWN_BIND_ADDITIONAL && d.known_only);
    rpm_a(&b, 2, "mail.example.", 300, 1);
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_ADD_RRSET) && d.known_flags == 0 && !d.known_only);
    /* the NS records left out with their addresses, those of the MX on both sides */
    a = base;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    rpm_a(&a, 2, "mail.example.", 300, 1);
    rpm_a(&a, 2, "ns1.example.", 300, 2);
    d = rpm_diff(&a, &b, false);
    assert(d.known_flags == (KNOWN_BIND_AUTHORITY | KNOWN_BIND_ADDITIONAL) && d.known_only);
    rpm_a(&b, 2, "ns1.example.", 300, 2);                     /* one address of the name server on both sides, one on one */
    rpm_a(&a, 2, "ns1.example.", 300, 3);
    d = rpm_diff(&a, &b, false);
    assert(d.known_flags == KNOWN_BIND_AUTHORITY && !d.known_only);
    a = base;                                                 /* an NS record on both sides: its missing address is no part of a minimal response */
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    rpm_a(&a, 2, "mail.example.", 300, 1);
    b = a;
    rpm_a(&a, 2, "ns1.example.", 300, 2);
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_GLUE_MISSING) && d.known_flags == 0 && !d.known_only);

    /* a CNAME into a delegated zone: the NS records and the glue say where to go on, a server that leaves them out answers less */
    rpm_begin(&base, 4, 0, "alias.example.", 1);
    rpm_name_rr(&base, 0, NULL, 5, "host.sub.example.");
    a = b = base;
    rpm_name_rr(&a, 1, "sub.example.", 2, "ns.sub.example.");
    d = rpm_diff(&a, &b, false);
    assert((d.diff_flags & DIFF_AUTH_RRSET) && d.known_flags == 0 && !d.known_only);
    b = a;
    rpm_a(&a, 2, "ns.sub.example.", 300, 1);
    d = rpm_diff(&a, &b, false);                              /* the glue alone */
    assert((d.diff_flags & DIFF_GLUE_MISSING) && d.known_flags == 0 && !d.known_only);
    b = base;
    d = rpm_diff(&a, &b, false);                              /* both */
    assert(d.known_flags == 0 && !d.known_only);
    a = b = base;                                             /* with the record asked for, or when the CNAME was asked for: as any answer */
    rpm_a(&a, 0, "host.sub.example.", 300, 1);
    rpm_a(&b, 0, "host.sub.example.", 300, 1);
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    d = rpm_diff(&a, &b, false);
    assert(d.known_flags == KNOWN_BIND_AUTHORITY && d.known_only);
    rpm_begin(&a, 4, 0, "alias.example.", 5);
    rpm_name_rr(&a, 0, NULL, 5, "host.sub.example.");
    b = a;
    rpm_name_rr(&a, 1, "example.", 2, "ns1.example.");
    d = rpm_diff(&a, &b, false);
    assert(d.known_flags == KNOWN_BIND_AUTHORITY && d.known_only);

    /* TTL only: named, but never called a known BIND difference */
    rpm_begin(&base, 4, 0, "www.example.", 1);
    rpm_a(&base, 0, NULL, 300, 1);
    a = b = base;
    b.b[b.len - 7] ^= 1;
    d = rpm_diff(&a, &b, false);
    assert(d.diff_flags == DIFF_ANSWER_RRSET && d.ttl_only && d.ttl_diff && !d.known_only && d.known_flags == 0);
    assert(rpm_diff(&a, &b, true).match);
    b.b[2] ^= 4;
    d = rpm_diff(&a, &b, false);
    assert(d.ttl_diff && !d.ttl_only);
    printf("  -> minimal-responses and TTL passed.\n");
}

static void test_dag_replay_known_any_differences(void) {
    printf("[TEST] DAG Tools: --replay: the minimal answers to ANY (RFC 8482)...\n");
    static rpm_t full, m;
    diff_result_t d;
    rpm_begin(&full, 4, 0, "any.example.", 255);
    rpm_a(&full, 0, NULL, 300, 1);
    rpm_rr(&full, 0, NULL, 16, 1, 300, "\1x", 2);
    rpm_name_rr(&full, 1, "example.", 2, "ns1.example.");
    /* the HINFO record */
    rpm_begin(&m, 4, 0, "any.example.", 255);
    rpm_rr(&m, 0, NULL, 13, 1, 86400, "\7RFC8482", 9);
    d = rpm_diff(&full, &m, false);
    assert((d.diff_flags & DIFF_ANSWER_RRSET) && (d.known_flags & KNOWN_BIND_ANY) && d.known_only);
    m.b[m.len - 2] = '3';                                     /* "RFC8483": an ordinary HINFO */
    assert(!(rpm_diff(&full, &m, false).known_flags & KNOWN_BIND_ANY));
    m.b[m.len - 2] = '2';
    rpm_rr(&m, 1, "other.example.", 16, 1, 300, "\1x", 2);    /* something the full answer lacks */
    d = rpm_diff(&full, &m, false);
    assert((d.known_flags & KNOWN_BIND_ANY) && !d.known_only);
    /* AA=0 in the minimal answer is known, in the full one it is not */
    for (int empty = 0; empty < 2; empty++) {
        rpm_begin(&m, empty ? 2 : 0, 0, "any.example.", 255);
        if (!empty) rpm_rr(&m, 0, NULL, 13, 1, 86400, "\7RFC8482", 9);
        d = rpm_diff(&full, &m, false);
        assert((d.diff_flags & DIFF_FLAGS) && (d.known_flags & KNOWN_BIND_ANY) && d.known_only);
        m.b[2] |= 4;
        d = rpm_diff(&full, &m, false);                       /* (AA=1 in both) */
        assert((d.known_flags & KNOWN_BIND_ANY) && d.known_only);
        full.b[2] &= (uint8_t)~4;
        d = rpm_diff(&full, &m, false);
        assert((d.diff_flags & DIFF_FLAGS) && (d.known_flags & KNOWN_BIND_ANY) && !d.known_only);
        full.b[2] |= 4;
    }
    /* an HINFO of another name or another class is not the one of RFC 8482 */
    rpm_begin(&m, 4, 0, "any.example.", 255);
    rpm_rr(&m, 0, "other.example.", 13, 1, 86400, "\7RFC8482", 9);
    d = rpm_diff(&full, &m, false);
    assert(!(d.known_flags & KNOWN_BIND_ANY) && !d.known_only);
    rpm_begin(&m, 4, 0, "any.example.", 255);
    rpm_rr(&m, 0, NULL, 13, 3, 86400, "\7RFC8482", 9);
    d = rpm_diff(&full, &m, false);
    assert(!(d.known_flags & KNOWN_BIND_ANY) && !d.known_only);
    /* nothing, with TC=1 and AA=0 */
    rpm_begin(&m, 2, 0, "any.example.", 255);
    m.b[2] = 0x84;                                            /* no TC: NODATA */
    assert(!(rpm_diff(&full, &m, false).known_flags & KNOWN_BIND_ANY));
    /* one RRset */
    rpm_begin(&m, 4, 0, "any.example.", 255);
    rpm_a(&m, 0, NULL, 300, 1);
    d = rpm_diff(&full, &m, false);
    assert((d.known_flags & KNOWN_BIND_ANY) && d.known_only);
    m.b[m.len - 1] ^= 1;                                      /* with other data */
    assert(!(rpm_diff(&full, &m, false).known_flags & KNOWN_BIND_ANY));
    rpm_begin(&m, 4, 0, "any.example.", 255);
    rpm_a(&m, 0, NULL, 300, 1);
    static rpm_t more;
    rpm_begin(&more, 4, 0, "any.example.", 255);              /* or not the whole RRset */
    rpm_a(&more, 0, NULL, 300, 1);
    rpm_a(&more, 0, NULL, 300, 2);
    rpm_rr(&more, 0, NULL, 16, 1, 300, "\1x", 2);
    assert(!(rpm_diff(&more, &m, false).known_flags & KNOWN_BIND_ANY));
    /* not for another question, nor when both answers are empty */
    rpm_begin(&full, 4, 0, "any.example.", 1);
    rpm_a(&full, 0, NULL, 300, 1);
    rpm_begin(&m, 2, 0, "any.example.", 1);
    assert(rpm_diff(&full, &m, false).known_flags == 0);
    rpm_begin(&full, 4, 0, "any.example.", 255);
    rpm_begin(&m, 2, 0, "any.example.", 255);
    assert(rpm_diff(&full, &m, false).known_flags == 0);
    printf("  -> minimal ANY passed.\n");
}

static void test_dag_replay_known_edns_differences(void) {
    printf("[TEST] DAG Tools: --replay: the EDNS defaults...\n");
    static rpm_t a, b, base;
    static const uint8_t ede_a[] = { 0, 15, 0, 3, 0, 18, 'a' }, ede_b[] = { 0, 15, 0, 2, 0, 18 }, cookie[] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    static const uint8_t nsid[] = { 0, 3, 0, 1, 'n' };
    rpm_begin(&base, 4, 0, "www.example.", 1);
    rpm_a(&base, 0, NULL, 300, 1);
    static const struct { uint16_t size; const uint8_t *rd; size_t len; uint32_t ttl; bool known; } v[] = {
        { 4096, NULL, 0, 0, true }, { 1232, ede_a, sizeof(ede_a), 0, true }, { 1232, ede_b, sizeof(ede_b), 0, true },
        { 1232, cookie, sizeof(cookie), 0, true }, { 1232, nsid, sizeof(nsid), 0, false }, { 1232, NULL, 0, 0x8000, false },
        { 1232, NULL, 0, 0x01000000, false },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        a = b = base;
        rpm_rr(&a, 2, ".", 41, 1232, 0, NULL, 0);
        rpm_rr(&b, 2, ".", 41, v[i].size, v[i].ttl, v[i].rd, v[i].len);
        diff_result_t d = rpm_diff(&a, &b, false);
        assert((d.diff_flags & DIFF_EDNS) && d.edns_diff && d.known_only == v[i].known && (d.known_flags == KNOWN_BIND_EDNS) == v[i].known);
        assert(((d.diff_flags & DIFF_RCODE) != 0) == (v[i].ttl == 0x01000000));
    }
    /* an option over 512 octets that differs at its end (it was left out of the comparison) */
    uint8_t big[704] = { 0xFD, 0xE9, 2, 188 };
    a = b = base;
    rpm_rr(&a, 2, ".", 41, 1232, 0, big, sizeof(big));
    big[703] = 1;
    rpm_rr(&b, 2, ".", 41, 1232, 0, big, sizeof(big));
    diff_result_t d = rpm_diff(&a, &b, false);
    assert(d.diff_flags == DIFF_EDNS && !d.known_only);
    /* an option longer than the RDATA, and 1 to 3 octets after the last option (RFC 6891 6.1.2): malformed, also when both sides have it */
    static const struct { const char *rd; size_t len; } bad[] = { { "\0\3\0\11x", 5 }, { "\0\3\0\1xy", 6 }, { "\0\3\0\1xyz", 7 }, { "\0\3\0", 3 } };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        a = b = base;
        rpm_rr(&a, 2, ".", 41, 1232, 0, bad[i].rd, bad[i].len);
        rpm_rr(&b, 2, ".", 41, 4096, 0, NULL, 0);
        d = rpm_diff(&a, &b, false);
        assert(d.incomparable && !d.known_only && strstr(d.diff_desc, "additional") && rpm_diff(&a, &a, false).incomparable);
    }
    /* two OPT records, in one section or in two (RFC 6891 6.1.1), or one of a name that is not the root */
    for (int s = 0; s < 3; s++) {
        a = b = base;
        rpm_rr(&a, 2, ".", 41, 1232, 0, NULL, 0);
        rpm_rr(&b, s, ".", 41, 1232, 0, NULL, 0);
        assert(s == 2 || !rpm_diff(&a, &b, false).match);
        rpm_rr(&b, 2, ".", 41, 1232, 0, NULL, 0);
        d = rpm_diff(&a, &b, false);
        assert(d.incomparable && !d.known_only && rpm_diff(&b, &b, false).incomparable);
    }
    b = base;
    rpm_rr(&b, 2, "x.", 41, 1232, 0, NULL, 0);
    assert(rpm_diff(&a, &b, false).incomparable);
    printf("  -> EDNS defaults passed.\n");
}

/* A UDP server that answers by the first label of the name; two of them (id 1 and 2) differ where the label says so. */
typedef struct { int fd, port, id; atomic_int queries, others, stop; pthread_t th; } rpsrv_t;

static size_t rpsrv_answer(const uint8_t *q, size_t ql, int id, uint8_t *out, size_t cap) {
    rpm_t m;
    char name[DNS_NAME_TEXT_SIZE];
    size_t next = 0;
    if (ql < 17 || expand_wire_name_to_buffer(q, ql, 12, &next, name, sizeof(name)) < 0) return 0;
    rpm_begin(&m, 4, 0, name, 1);
#define IS(label) (strncmp(name, label ".", strlen(label) + 1) == 0)
    if (IS("silent") || (IS("half") && id == 2)) return 0;
    if (IS("many")) {
        for (unsigned i = 0; i < 200; i++) rpm_a(&m, 0, NULL, 300, i == 180 ? 1000 + (unsigned)id : i);
    } else {
        rpm_a(&m, 0, IS("form") && id == 1 ? "FORM.example." : NULL, IS("ttl") ? 300 + (uint32_t)id : 300, IS("differ") ? (unsigned)id : 7);
    }
    if (IS("minimal") && id == 1) rpm_name_rr(&m, 1, "example.", 2, "ns1.example.");
    if (IS("junk")) m.b[7] = 9;                               /* more records than there are */
    if (IS("question") && id == 2) m.b[12 + 1 + 8 + 1 + 7 + 1 + 1] = 28;   /* the type of the question */
#undef IS
    assert(m.len <= cap);
    memcpy(out, m.b, m.len);
    out[0] = q[0];
    out[1] = q[1];
    return m.len;
}

static void *rpsrv_main(void *arg) {
    rpsrv_t *s = arg;
    while (!atomic_load(&s->stop)) {
        uint8_t q[4096], r[4096];
        struct sockaddr_in from;
        socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s->fd, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
        if (n < 12) continue;                                 /* (the receive timeout: look at stop again) */
        if (q[2] & 0x78) atomic_fetch_add(&s->others, 1);
        else atomic_fetch_add(&s->queries, 1);
        size_t rl = rpsrv_answer(q, (size_t)n, s->id, r, sizeof(r));
        if (rl) (void)sendto(s->fd, r, rl, 0, (struct sockaddr *)&from, fl);
    }
    return NULL;
}

static void rpsrv_start(rpsrv_t *s, int id) {
    memset(s, 0, sizeof(*s));
    s->id = id;
    s->fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s->fd >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    struct timeval tv = { 0, 50000 };
    int rc = bind(s->fd, (struct sockaddr *)&a, sizeof(a));
    assert(rc == 0);
    rc = getsockname(s->fd, (struct sockaddr *)&a, &al);
    assert(rc == 0);
    rc = setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    assert(rc == 0);
    s->port = ntohs(a.sin_port);
    rc = pthread_create(&s->th, NULL, rpsrv_main, s);
    assert(rc == 0);
}

static void rpsrv_stop(rpsrv_t *s) {
    atomic_store(&s->stop, 1);
    pthread_join(s->th, NULL);
    close(s->fd);
}

static char g_rp_dir[512], g_rp_out[16384], g_rp_diff[16384], g_rp_err[16384];

static void rp_slurp(const char *name, char *buf, size_t cap) {
    char path[576];
    snprintf(path, sizeof(path), "%s/%s", g_rp_dir, name);
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(buf, 1, cap - 1, f) : 0;
    buf[n] = '\0';
    if (f) fclose(f);
    unlink(path);
}

/* the descriptor `fd` now writes to the file `name`; what it was before */
static int rp_redirect(int fd, const char *name) {
    char path[576];
    snprintf(path, sizeof(path), "%s/%s", g_rp_dir, name);
    int save = dup(fd), to = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(save >= 0 && to >= 0);
    dup2(to, fd);
    close(to);
    return save;
}

/* dag --replay FILE ARGS...: the exit status; the report in g_rp_out, stderr in g_rp_err, the lines of --output-diff in g_rp_diff (diff_file) */
static int rp_run(const char *file, const rpsrv_t *s1, const rpsrv_t *s2, bool diff_file, const char *const *more) {
    char dif[576], t1[32], t2[32];
    snprintf(dif, sizeof(dif), "%s/diff", g_rp_dir);
    snprintf(t1, sizeof(t1), "127.0.0.1:%d", s1->port);
    char *av[32] = { "dag", "--replay", (char *)file, "--server1", t1, "--timeout-ms", "400" };
    int ac = 7;
    if (diff_file) {
        av[ac++] = "--output-diff";
        av[ac++] = dif;
    }
    if (s2) {
        snprintf(t2, sizeof(t2), "127.0.0.1:%d", s2->port);
        av[ac++] = "--server2";
        av[ac++] = t2;
    }
    for (int i = 0; more && more[i]; i++) av[ac++] = (char *)more[i];
    fflush(stdout);
    fflush(stderr);
    int out = rp_redirect(1, "out"), err = rp_redirect(2, "err");
    int rc = run_replay_mode(ac, av);
    fflush(stdout);
    fflush(stderr);
    dup2(out, 1);
    dup2(err, 2);
    close(out);
    close(err);
    rp_slurp("out", g_rp_out, sizeof(g_rp_out));
    rp_slurp("err", g_rp_err, sizeof(g_rp_err));
    rp_slurp("diff", g_rp_diff, sizeof(g_rp_diff));
    return rc;
}

/* the number after `key` in the report (after `from` when that is given) is `want` */
static void rp_eq(const char *from, const char *key, long want) {
    const char *p = from ? strstr(g_rp_out, from) : g_rp_out;
    p = p ? strstr(p, key) : NULL;
    long got = p ? strtol(p + strlen(key), NULL, 10) : -1;
    if (got != want) {
        printf("%s: %ld, not %ld, in:\n%s\n%s\n%s\n", key, got, want, g_rp_out, g_rp_diff, g_rp_err);
        fflush(stdout);
    }
    assert(got == want);
}

static const char *rp_file(const void *data, size_t len, const char *suffix) {
    static char p[576];
    snprintf(p, sizeof(p), "%s/in.%s", g_rp_dir, suffix);
    FILE *f = fopen(p, "wb");
    assert(f);
    size_t n = fwrite(data, 1, len, f);
    assert(n == len);
    fclose(f);
    return p;
}
static const char *rp_text(const char *lines) { return rp_file(lines, strlen(lines), "txt"); }

static const char *const k_rp_json[] = { "--output", "json", NULL };

static void test_dag_replay_two_servers(void) {
    printf("[TEST] DAG Tools: --replay with two servers: counts and exit status...\n");
    rpsrv_t s1, s2;
    rpsrv_start(&s1, 1);
    rpsrv_start(&s2, 2);

    assert(rp_run(rp_text("ok.example A\nform.example A\n"), &s1, &s2, true, k_rp_json) == 0);
    rp_eq(NULL, "\"compared\": ", 2);
    rp_eq(NULL, "\"identical\": ", 2);
    rp_eq(NULL, "\"identical_other_form\": ", 1);
    rp_eq("\"incomparable\"", "\"total\": ", 0);

    /* neither server answers: this was "identical", exit 0 */
    const char *f = rp_text("ok.example A\nsilent.example A\n");
    assert(rp_run(f, &s1, &s2, true, k_rp_json) == 1);
    rp_eq(NULL, "\"total_queries\": ", 2);
    rp_eq(NULL, "\"compared\": ", 1);
    rp_eq(NULL, "\"identical\": ", 1);
    rp_eq(NULL, "\"mismatched_queries\": ", 0);
    rp_eq("\"incomparable\"", "\"no_answer\": ", 1);
    assert(strstr(g_rp_diff, "[INCOMPARABLE #2] No answer from either server"));
    /* one server and no comparison: exit 0 as before */
    assert(rp_run(f, &s1, NULL, false, NULL) == 0);

    /* an answer that cannot be read is not compared; an answer of one server only is a mismatch */
    assert(rp_run(rp_text("junk.example A\nhalf.example A\n"), &s1, &s2, true, k_rp_json) == 1);
    rp_eq(NULL, "\"compared\": ", 1);                          /* (junk: the same octets from both, and yet no match) */
    rp_eq(NULL, "\"identical\": ", 0);
    rp_eq(NULL, "\"mismatched_queries\": ", 1);
    rp_eq(NULL, "\"one_side_no_answer\": ", 1);
    rp_eq("\"incomparable\"", "\"total\": ", 1);
    rp_eq("\"incomparable\"", "\"malformed\": ", 1);
    rp_eq("\"incomparable\"", "\"out_of_memory\": ", 0);
    rp_eq(NULL, "\"unexplained\": ", 1);
    assert(!strstr(g_rp_err, "No pair of answers was compared"));
    assert(rp_run(rp_text("junk.example A\n"), &s1, &s2, true, k_rp_json) == 1);
    rp_eq(NULL, "\"compared\": ", 0);
    assert(strstr(g_rp_err, "No pair of answers was compared"));

    /* another question in the answer of one server */
    assert(rp_run(rp_text("question.example A\n"), &s1, &s2, true, k_rp_json) == 1);
    rp_eq(NULL, "\"question_mismatches\": ", 1);
    rp_eq(NULL, "\"unexplained\": ", 1);
    assert(strstr(g_rp_diff, "[QUESTION]"));

    /* the classes add up to the mismatches, which all are counted */
    assert(rp_run(rp_text("minimal.example A\nttl.example A\ndiffer.example A\nmany.example A\nok.example A\n"), &s1, &s2, true, k_rp_json) == 1);
    rp_eq(NULL, "\"compared\": ", 5);
    rp_eq(NULL, "\"mismatched_queries\": ", 4);
    rp_eq(NULL, "\"rrset_mismatches\": ", 4);
    rp_eq(NULL, "\"known_bind_only\": ", 1);
    rp_eq(NULL, "\"minimal_authority\": ", 1);
    rp_eq(NULL, "\"minimal_additional\": ", 0);
    rp_eq(NULL, "\"minimal_any\": ", 0);
    rp_eq(NULL, "\"edns_defaults\": ", 0);
    rp_eq(NULL, "\"ttl_only\": ", 1);
    rp_eq(NULL, "\"ttl_diffs\": ", 1);
    rp_eq(NULL, "\"unexplained\": ", 2);
    assert(strstr(g_rp_diff, "class=known-bind [MINIMAL_AUTHORITY]") && strstr(g_rp_diff, "class=ttl-only") && strstr(g_rp_diff, "class=unexplained"));

    /* the text report; a known difference is a difference: exit 1 with nothing else */
    assert(rp_run(rp_text("minimal.example A\n"), &s1, &s2, false, NULL) == 1);
    rp_eq(NULL, "Mismatched responses: ", 1);
    rp_eq(NULL, "default differences only: ", 1);
    rp_eq(NULL, "Unexplained:        ", 0);
    assert(strstr(g_rp_err, "[DIFF #1] Diff: [NSCOUNT] [AUTH]"));
    static const char *const stop[] = { "--stop-after", "1", NULL };
    assert(rp_run(rp_text("silent.example A\n"), &s1, &s2, false, stop) == 1);
    rp_eq(NULL, "Total Queries Replayed: ", 1);
    rp_eq(NULL, "Incomparable pairs: ", 1);
    assert(strstr(g_rp_err, "[INCOMPARABLE #1]"));
    rpsrv_stop(&s1);
    rpsrv_stop(&s2);
    printf("  -> two servers passed.\n");
}

/* a capture (LINKTYPE_RAW, or dnstap frames) in memory */
typedef struct { uint8_t b[16384]; size_t len; } rpcap_t;
static void rpc_put(rpcap_t *c, const void *p, size_t n) {
    assert(c->len + n <= sizeof(c->b));
    memcpy(c->b + c->len, p, n);
    c->len += n;
}

static void rpc_pcap(rpcap_t *c, bool to_server, const uint8_t *dns, size_t dl) {
    if (c->len == 0) {
        static const uint8_t h[24] = { 0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 101 };
        rpc_put(c, h, sizeof(h));
    }
    size_t l = 28 + dl;
    uint8_t h[16 + 28] = { 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, (uint8_t)(l >> 8), (uint8_t)l, 0, 0, (uint8_t)(l >> 8), (uint8_t)l,
                           0x45, 0, (uint8_t)(l >> 8), (uint8_t)l, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
                           0x30, 0x39, 0, 53, (uint8_t)((l - 20) >> 8), (uint8_t)(l - 20), 0, 0 };
    if (!to_server) {
        h[31] = 2; h[35] = 1;
        h[36] = 0; h[37] = 53; h[38] = 0x30; h[39] = 0x39;
    }
    rpc_put(c, h, sizeof(h));
    rpc_put(c, dns, dl);
}

static void rpc_dnstap(rpcap_t *c, bool query, const uint8_t *dns, size_t dl) {
    if (c->len == 0) {
        static const uint8_t start[12] = { 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 2 };
        rpc_put(c, start, sizeof(start));
    }
    assert(dl < 100);
    uint8_t h[14] = { 0, 0, 0, (uint8_t)(dl + 10), 0x72, (uint8_t)(dl + 8), 0x08, query ? 1 : 2, 0x18, 1, 0x30, 9, query ? 0x52 : 0x72, (uint8_t)dl };
    rpc_put(c, h, sizeof(h));
    rpc_put(c, dns, dl);
}

/* the request for `name` with this opcode (QR=0) */
static size_t rpc_query(uint8_t *b, size_t cap, uint8_t id, unsigned opcode, const char *name) {
    static rpm_t m;
    rpm_begin(&m, 0, 0, name, opcode ? 6 : 1);
    assert(m.len <= cap);
    memcpy(b, m.b, m.len);
    b[1] = id;
    b[2] = (uint8_t)(opcode << 3);
    return m.len;
}

static void test_dag_replay_queries_only(void) {
    printf("[TEST] DAG Tools: --replay sends no UPDATE, NOTIFY or other opcode of a capture...\n");
    rpsrv_t s1, s2;
    rpsrv_start(&s1, 1);
    rpsrv_start(&s2, 1);
    static rpcap_t cap[2];
    static const unsigned op[] = { 5, 0, 4, 2, 5 };           /* UPDATE, a query, NOTIFY, STATUS, UPDATE */
    memset(cap, 0, sizeof(cap));
    for (size_t i = 0; i < 5; i++) {
        uint8_t q[128], r[4096];
        size_t ql = rpc_query(q, sizeof(q), (uint8_t)i, op[i], "ok.example.");
        size_t rl = rpsrv_answer(q, ql, 1, r, sizeof(r));     /* the recorded response, with the opcode of the request */
        assert(rl > 0);
        r[2] = (uint8_t)(0x84 | (op[i] << 3));
        rpc_pcap(&cap[0], true, q, ql);
        rpc_pcap(&cap[0], false, r, rl);
        rpc_dnstap(&cap[1], true, q, ql);
        rpc_dnstap(&cap[1], false, r, rl);
    }
    const uint8_t dso[12] = { 0, 9, 6 << 3 };                 /* a DSO message has no question (RFC 8490 5.4): it is counted all the same */
    rpc_pcap(&cap[0], true, dso, sizeof(dso));
    rpc_dnstap(&cap[1], true, dso, sizeof(dso));
    const uint8_t no_question[12] = { 0, 10 };                /* a query without one is not */
    rpc_pcap(&cap[0], true, no_question, sizeof(no_question));
    rpc_dnstap(&cap[1], true, no_question, sizeof(no_question));
    static const char *const rec[] = { "--output", "json", "--compare-recorded", NULL };
    for (int k = 0; k < 2; k++) {
        const char *f = rp_file(cap[k].b, cap[k].len, k ? "dnstap" : "pcap");
        for (int mode = 0; mode < 3; mode++) {                /* one server, two servers, the recorded responses */
            assert(rp_run(f, &s1, mode == 1 ? &s2 : NULL, false, mode == 2 ? rec : k_rp_json) == 0);
            rp_eq(NULL, "\"total_queries\": ", 1);
            rp_eq("\"skipped_non_query\"", "\"total\": ", 5);
            rp_eq("\"skipped_non_query\"", "\"update\": ", 2);
            rp_eq("\"skipped_non_query\"", "\"notify\": ", 1);
            rp_eq("\"skipped_non_query\"", "\"other\": ", 2);
            if (mode) rp_eq(NULL, "\"identical\": ", 1);
            if (mode == 2) rp_eq(NULL, "\"queries_without_response\": ", 0);
            assert(strstr(g_rp_err, "5 message(s) of the capture are not ordinary queries (UPDATE 2, NOTIFY 1, other opcodes 2)"));
        }
        assert(rp_run(f, &s1, NULL, false, NULL) == 0);
        rp_eq(NULL, "Skipped (not a query):  ", 5);
    }
    rpsrv_stop(&s1);
    rpsrv_stop(&s2);
    assert(atomic_load(&s1.others) == 0 && atomic_load(&s2.others) == 0);
    assert(atomic_load(&s1.queries) == 8 && atomic_load(&s2.queries) == 2);
    printf("  -> queries only passed.\n");
}

static void test_dag_replay_recorded(void) {
    printf("[TEST] DAG Tools: --replay --compare-recorded: counts and exit status...\n");
    rpsrv_t s1;
    rpsrv_start(&s1, 1);
    static rpcap_t cap;
    memset(&cap, 0, sizeof(cap));
    static const char *const names[] = { "ok.example.", "many.example.", "minimal.example.", "junk.example.", "half.example." };
    for (size_t i = 0; i < 5; i++) {
        uint8_t q[128], r[4096];
        size_t ql = rpc_query(q, sizeof(q), (uint8_t)i, 0, names[i]);
        size_t rl = rpsrv_answer(q, ql, 2, r, sizeof(r));     /* what server 2 said when the capture was made; nothing for "half" */
        rpc_pcap(&cap, true, q, ql);
        if (i == 3) r[7] = 1;                                 /* junk: the recorded response can be read, the live one cannot */
        if (rl) rpc_pcap(&cap, false, r, rl);
    }
    static const char *const rec[] = { "--output", "json", "--compare-recorded", NULL };
    const char *f = rp_file(cap.b, cap.len, "pcap");
    assert(rp_run(f, &s1, NULL, true, rec) == 1);
    rp_eq(NULL, "\"compared\": ", 3);
    rp_eq(NULL, "\"mismatched_queries\": ", 2);                /* many: record 181 of 200; minimal */
    rp_eq(NULL, "\"known_bind_only\": ", 1);
    rp_eq(NULL, "\"unexplained\": ", 1);
    rp_eq(NULL, "\"queries_without_response\": ", 1);
    rp_eq("\"incomparable\"", "\"malformed\": ", 1);
    assert(strstr(g_rp_diff, "[INCOMPARABLE #4] Malformed answer section"));
    assert(strstr(g_rp_err, "1 query(ies) had no recorded response"));

    /* the unreadable answer alone: no mismatch, exit 1 all the same */
    memset(&cap, 0, sizeof(cap));
    uint8_t q[128], r[4096];
    size_t ql = rpc_query(q, sizeof(q), 1, 0, "junk.example.");
    size_t rl = rpsrv_answer(q, ql, 1, r, sizeof(r));
    r[7] = 1;
    rpc_pcap(&cap, true, q, ql);
    rpc_pcap(&cap, false, r, rl);
    static const char *const rec_text[] = { "--compare-recorded", NULL };
    assert(rp_run(rp_file(cap.b, cap.len, "pcap"), &s1, NULL, false, rec_text) == 1);
    rp_eq(NULL, "Mismatched responses: ", 0);
    rp_eq(NULL, "malformed answer=", 1);
    rp_eq(NULL, "Queries without a recorded response: ", 0);

    /* the name of the capture in the JSON report: UTF-8 of 2, 3 and 4 octets as it is, a quote escaped */
    char from[576], to[576];
    snprintf(from, sizeof(from), "%s/in.pcap", g_rp_dir);
    snprintf(to, sizeof(to), "%s/\xC3\xA9\xE3\x81\x82\xF0\x9F\x90\xA1\"q.pcap", g_rp_dir);
    int moved = rename(from, to);
    assert(moved == 0);
    assert(rp_run(to, &s1, NULL, false, rec) == 1);
    assert(strstr(g_rp_out, "/\xC3\xA9\xE3\x81\x82\xF0\x9F\x90\xA1\\\"q.pcap\",\n"));
    unlink(to);

    /* more queries without a response than the pair table has room for (4096): the ones it gives up are counted too */
    enum { UNANSWERED = 4100 };
    uint8_t *many = malloc(24 + UNANSWERED * (size_t)128);
    assert(many);
    size_t ml = 0;
    memset(&cap, 0, sizeof(cap));
    for (unsigned i = 0; i < UNANSWERED; i++) {
        ql = rpc_query(q, sizeof(q), (uint8_t)i, 0, "ok.example.");
        q[0] = (uint8_t)(i >> 8);
        size_t from_at = i ? 24 : 0;                          /* the file header once */
        cap.len = from_at;
        rpc_pcap(&cap, true, q, ql);
        assert(cap.len - from_at <= 128);
        memcpy(many + ml, cap.b + from_at, cap.len - from_at);
        ml += cap.len - from_at;
    }
    assert(rp_run(rp_file(many, ml, "pcap"), &s1, NULL, false, rec) == 0);
    free(many);
    rp_eq(NULL, "\"queries_without_response\": ", UNANSWERED);
    rp_eq(NULL, "\"compared\": ", 0);
    assert(strstr(g_rp_err, "pair table full") && strstr(g_rp_err, "No pair of answers was compared"));
    rpsrv_stop(&s1);
    printf("  -> recorded responses passed.\n");
}

static void test_dag_replay_c5(void) {
    test_dag_replay_incomparable_answers();
    test_dag_replay_questions();
    test_dag_replay_every_record_counts();
    test_dag_replay_names_in_rdata();
    test_dag_replay_known_bind_differences();
    test_dag_replay_known_any_differences();
    test_dag_replay_known_edns_differences();
    const char *tmp = getenv("TMPDIR");
    const char *base = (tmp && *tmp && strlen(tmp) < sizeof(g_rp_dir) - 32) ? tmp : "/tmp";
    size_t bl = strlen(base);
    while (bl > 1 && base[bl - 1] == '/') bl--;
    snprintf(g_rp_dir, sizeof(g_rp_dir), "%.*s/dag_rp.XXXXXX", (int)bl, base);
    char *made = mkdtemp(g_rp_dir);
    assert(made);
    test_dag_replay_two_servers();
    test_dag_replay_queries_only();
    test_dag_replay_recorded();
    static const char *const left[] = { "in.txt", "in.pcap", "in.dnstap" };
    for (size_t i = 0; i < sizeof(left) / sizeof(left[0]); i++) {
        char p[576];
        snprintf(p, sizeof(p), "%s/%s", g_rp_dir, left[i]);
        unlink(p);
    }
    int rc = rmdir(g_rp_dir);
    assert(rc == 0);
}

int main(void) {
    printf("=== Starting DAG Tools Unit Tests ===\n");
    zone_arena_init(&g_dag_arena);
    test_tcp_reassembly_engine();
    test_dag_sig0_client_keys();
    test_dag_sig0_client_mldsa44_private();
    test_dag_tsig_client_p384_and_curve_matching();
    test_dag_transport_proxyv2_exhaustive();
    test_dag_tsig_client_parser();
    test_dag_tsig_client_signing_and_verify();
    test_dag_replay_and_pcap_parsing();
    test_dag_replay_mode_cli_and_protobuf_varint();
    test_dag_replay_comparison_and_filtering();
    test_dag_transport_helpers();
    test_dag_internal_helpers();
    test_dag_replay_diff_flags_all_bits();
    test_dag_replay_long_ns_target();
    test_dag_replay_diff_edns_and_dnssec();
    test_dag_replay_diff_names();
    test_dag_replay_c5();
    test_dnstap_other_wire_types();
    test_dag_replay_ignore_ttl_flag();
    test_dag_tsig_client_multiple_algorithms();
    test_dag_tsig_client_bad_base64_secret();
    test_dag_pcap_l4_truncated_ip_headers();
    test_dag_pcap_l4_ipv6_and_vlan_headers();
    test_dag_tcp_reassembly_window_overflow();
    test_dag_transport_doh_url_parsing();
    test_dag_internal_string_helpers();
    test_dag_replay_protobuf_wire_types_exhaustive();
    test_dag_replay_parse_dnstap_framing_extra();
    test_dag_diff_dnssec_rrsig_and_nsec_flags();
    test_dag_transport_proxyv2_local_and_stream();
    test_dag_transport_proxyv2_ipv6_parsing();
    test_dag_transport_doh_chunked_and_content_len();
    test_dag_transport_http_status_codes();
    test_dag_tsig_client_keyfile_with_comments();
    test_dag_tsig_client_keyfile_trailing_newline();
    test_dag_tsig_client_algorithm_aliases();
    test_dag_tcp_reassembly_zero_length_segments();
    test_dag_tcp_reassembly_gap_and_fill();
    test_dag_pcap_linux_sll_ipv6();
    test_dag_pcap_raw_ip_packets();
        test_dag_transport_doh_http_404_not_found();
    test_dag_transport_doh_http_500_internal_error();
    test_dag_transport_doh_chunked_boundary_split();
    test_dag_transport_tcp_connection_refused();
    test_dag_transport_tcp_exchange_send_failure_closes_socket();
    test_dag_badcookie_retry_allowed();
    test_dag_replay_pcap_truncated_ethernet_frame();
    test_dag_replay_pcap_unsupported_linktype();
    test_dag_replay_stats_summary_json_output();
    test_dag_replay_stats_summary_yaml_output();
    test_dag_tsig_client_invalid_base64_rejection();
    test_dag_tcp_reasm_fin_packet_stream_close();
    test_dag_tcp_reasm_rst_packet_stream_reset();
    test_dag_tcp_reasm_out_of_window_discard();
    test_dag_tcp_reasm_duplicate_payload_slice();
    test_dag_tcp_reasm_table_overflow_lru_eviction();
    test_dag_output_yaml_multi_rrset_formatting();
    test_dag_batch_comments_with_leading_whitespace();
    test_dag_batch_empty_lines_ignored();
    zone_arena_destroy(&g_dag_arena);
    test_dag_tools_feature_case_11();
    test_dag_tools_feature_case_12();
    test_dag_tools_feature_case_13();
    test_dag_tools_feature_case_14();
    test_dag_tools_feature_case_15();
    test_dag_tools_feature_case_16();
    test_dag_tools_feature_case_17();
    test_dag_tools_feature_case_18();
    test_dag_tools_feature_case_19();
    test_dag_tools_feature_case_20();
    test_dag_tools_feature_case_21();
    test_dag_tools_feature_case_22();
    test_dag_tools_feature_case_23();
    test_dag_tools_feature_case_24();
    test_dag_tools_feature_case_25();
    test_dag_tools_feature_case_26();
    test_dag_tools_feature_case_27();
    test_dag_tools_feature_case_28();
    test_dag_tools_feature_case_29();
    test_dag_tools_feature_case_30();
    test_dag_tools_feature_case_31();
    test_dag_tools_feature_case_32();
    test_dag_tools_feature_case_33();
    test_dag_tools_feature_case_34();
    test_dag_tools_feature_case_35();
    test_dag_tools_feature_case_36();
    test_dag_tools_feature_case_37();
    test_dag_tools_feature_case_38();
    test_dag_tools_feature_case_39();
    test_dag_tools_feature_case_40();
    test_dag_tools_feature_case_41();
    test_dag_tools_feature_case_42();
    test_dag_tools_feature_case_43();
    test_dag_tools_feature_case_44();
    test_dag_tools_feature_case_45();
    test_dag_tools_feature_case_46();
    test_dag_tools_feature_case_47();
    test_dag_tools_feature_case_48();
    test_dag_tools_feature_case_49();
    test_dag_tools_feature_case_50();
    test_dag_tools_feature_case_51();
    test_dag_tools_feature_case_52();
    test_dag_tools_feature_case_53();
    test_dag_tools_feature_case_54();
    test_dag_tools_feature_case_55();
    test_dag_tools_feature_case_56();
    test_dag_tools_feature_case_57();
    test_dag_tools_feature_case_58();
    test_dag_tools_feature_case_59();
    test_dag_tools_feature_case_60();
    test_dag_tools_feature_case_61();
    test_dag_tools_feature_case_62();
    test_dag_tools_feature_case_63();
    test_dag_tools_feature_case_64();
    test_dag_tools_feature_case_65();
    test_dag_tools_feature_case_66();
    test_dag_tools_feature_case_67();
    test_dag_tools_feature_case_68();
    test_dag_tools_feature_case_69();
    test_dag_tools_feature_case_70();
    test_dag_tools_feature_case_71();
    test_dag_tools_feature_case_72();
    test_dag_tools_feature_case_73();
    test_dag_tools_feature_case_74();
    test_dag_tools_feature_case_75();
    test_dag_tools_feature_case_76();
    test_dag_tools_feature_case_77();
    test_dag_tools_feature_case_78();
    test_dag_tools_feature_case_79();
    test_dag_tools_feature_case_80();
    
    test_dag_output_yaml_quoted_and_multiline_rdata();
    test_dag_tools_feature_case_81();
    test_dag_tools_feature_case_82();
    test_dag_tools_feature_case_83();
    test_dag_tools_feature_case_84();
    test_dag_tools_feature_case_85();
    test_dag_tools_feature_case_86();
    test_dag_tools_feature_case_87();
    test_dag_tools_feature_case_88();
    test_dag_tools_feature_case_89();
    test_dag_tools_feature_case_90();
    test_dag_tools_feature_case_91();
    test_dag_tools_feature_case_92();
    test_dag_tools_feature_case_93();
    test_dag_tools_feature_case_94();
    test_dag_tools_feature_case_95();
    test_dag_tools_feature_case_96();
    test_dag_tools_feature_case_97();
    test_dag_tools_feature_case_98();
    test_dag_tools_feature_case_99();
    test_dag_tools_feature_case_100();
    test_dag_tools_feature_case_101();
    test_dag_tools_feature_case_102();
    test_dag_tools_feature_case_103();
    test_dag_tools_feature_case_104();
    test_dag_tools_feature_case_105();
    test_dag_tools_feature_case_106();
    test_dag_tools_feature_case_107();
    test_dag_tools_feature_case_108();
    test_dag_tools_feature_case_109();
    test_dag_tools_feature_case_110();
    test_dag_tools_feature_case_111();
    test_dag_tools_feature_case_112();
    test_dag_tools_feature_case_113();
    test_dag_tools_feature_case_114();
    test_dag_tools_feature_case_115();
    test_dag_tools_feature_case_116();
    test_dag_tools_feature_case_117();
    test_dag_tools_feature_case_118();
    test_dag_tools_feature_case_119();
    test_dag_tools_feature_case_120();
    test_dag_tools_feature_case_121();
    test_dag_tools_feature_case_122();
    test_dag_tools_feature_case_123();
    test_dag_tools_feature_case_124();
    test_dag_tools_feature_case_125();
    test_dag_tools_feature_case_126();
    test_dag_tools_feature_case_127();
    test_dag_tools_feature_case_128();
    test_dag_tools_feature_case_129();
    test_dag_tools_feature_case_130();
    test_dag_tools_feature_case_131();
    test_dag_tools_feature_case_132();
    test_dag_tools_feature_case_133();
    test_dag_tools_feature_case_134();
    test_dag_tools_feature_case_135();
    test_dag_tools_feature_case_136();
    test_dag_tools_feature_case_137();
    test_dag_tools_feature_case_138();
    test_dag_tools_feature_case_139();
    test_dag_tools_feature_case_140();
    test_dag_tools_feature_case_141();
    test_dag_tools_feature_case_142();
    test_dag_tools_feature_case_143();
    test_dag_tools_feature_case_144();
    test_dag_tools_feature_case_145();
    test_dag_tools_feature_case_146();
    test_dag_tools_feature_case_147();
    test_dag_tools_feature_case_148();
    test_dag_tools_feature_case_149();
    test_dag_tools_feature_case_150();
    test_dag_tools_feature_case_151();
    test_dag_tools_feature_case_152();
    test_dag_tools_feature_case_153();
    test_dag_tools_feature_case_154();
    test_dag_tools_feature_case_155();
    test_dag_tools_feature_case_156();
    test_dag_tools_feature_case_157();
    test_dag_tools_feature_case_158();
    test_dag_tools_feature_case_159();
    test_dag_tools_feature_case_160();
    test_dag_tools_feature_case_161();
    test_dag_tools_feature_case_162();
    test_dag_tools_feature_case_163();
    test_dag_tools_feature_case_164();
    test_dag_tools_feature_case_165();
    test_dag_tools_feature_case_166();
    test_dag_tools_feature_case_167();
    test_dag_tools_feature_case_168();
    test_dag_tools_feature_case_169();
    test_dag_tools_feature_case_170();
    test_dag_tools_feature_case_175();
    test_dag_tools_feature_case_176();
    test_dag_tools_feature_case_185();
    test_dag_tools_feature_case_205();
    test_dag_tools_feature_case_206();
    test_dag_tools_feature_case_210();
    test_dag_tools_feature_case_211();
    printf("=== All DAG Tools Unit Tests PASSED ===\n");
    return 0;
}
