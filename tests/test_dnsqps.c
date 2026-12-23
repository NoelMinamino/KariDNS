/* Unit tests of dnsqps (tools/dnsqps/dnsqps_*.c): the encoder, the options, the query table and the generator, the answer parser, the histogram, the frames of
 * the kernel-bypass paths (checksums, parse, ARP, neighbor discovery, reflector), and the socket paths against the loopback reflector.  No server needed;
 * portable (Linux, FreeBSD, macOS).  Built with the sources of the modules (tools/dnsqps/dnsqps.c, the engine, has its own tests in run_dnsqps_test.sh). */
#include "../tools/dnsqps/dnsqps.h"
#include "../tools/dnsqps/dnsqps_tls.h"
#include "../tools/common/dq_close.h"
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fail, g_checks;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static void test_names(void) {
    uint8_t w[256];
    CHECK(dq_name_to_wire("a.example.test", w, sizeof w) == 16);
    CHECK(w[0] == 1 && w[1] == 'a' && w[2] == 7 && w[15] == 0);
    CHECK(dq_name_to_wire("a.example.test.", w, sizeof w) == 16);
    CHECK(dq_name_to_wire(".", w, sizeof w) == 1 && w[0] == 0);
    CHECK(dq_name_to_wire("", w, sizeof w) == 1);
    CHECK(dq_name_to_wire("a..b", w, sizeof w) == 0);
    CHECK(dq_name_to_wire(".a", w, sizeof w) == 0);
    CHECK(dq_name_to_wire("a\\.b.test", w, sizeof w) == 10 && w[0] == 3 && w[2] == '.');
    CHECK(dq_name_to_wire("a\\046b", w, sizeof w) == 5 && w[2] == '.');
    CHECK(dq_name_to_wire("a\\999", w, sizeof w) == 0);
    CHECK(dq_name_to_wire("a\\", w, sizeof w) == 0);
    char big[300];
    memset(big, 'a', 64);
    big[64] = '\0';
    CHECK(dq_name_to_wire(big, w, sizeof w) == 0);   /* a label of 64 */
    memset(big, 'a', 63);
    big[63] = '\0';
    CHECK(dq_name_to_wire(big, w, sizeof w) == 65);
    char longname[400] = "";
    for (int i = 0; i < 5; i++) { strcat(longname, big); strcat(longname, "."); }
    CHECK(dq_name_to_wire(longname, w, sizeof w) == 0);   /* 5 x 64 + 1 > 255 */
    CHECK(dq_name_to_wire("a.example.test", w, 10) == 0);
}

static size_t make_query(const dq_qopts_t *o, const char *name, uint16_t qtype, uint8_t *out, size_t cap) {
    dq_prof_t p;
    uint8_t w[256];
    size_t nl = dq_name_to_wire(name, w, sizeof w);
    CHECK(dq_prof_make(&p, o));
    return dq_compose(out, cap, &p, w, nl, qtype);
}

static void test_compose(void) {
    dq_qopts_t o;
    uint8_t q[DQ_MAXQ];
    char err[100];
    dq_qopts_default(&o);
    size_t n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n == 32);
    CHECK(q[2] == 0x01 && q[3] == 0 && q[4] == 0 && q[5] == 1 && q[11] == 0);   /* RD, one question, no OPT */
    CHECK(q[28] == 0 && q[29] == 1 && q[30] == 0 && q[31] == 1);                  /* A IN */
    CHECK(dq_qopts_parse_tok(&o, "+dnssec", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 28, q, sizeof q);
    CHECK(n == 43 && q[11] == 1 && q[28] == 0 && q[29] == 28);
    CHECK(q[32] == 0 && q[33] == 0 && q[34] == 41 && q[35] == 0x04 && q[36] == 0xD0 && q[39] == 0x80);   /* OPT, 1232, DO */
    CHECK(dq_qopts_parse_tok(&o, "+noedns", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n == 32 && q[11] == 0);
    CHECK(dq_qopts_parse_tok(&o, "+bufsize=4096", err, sizeof err) == 0 && o.edns);
    CHECK(dq_qopts_parse_tok(&o, "+nsid", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n == 32 + 11 + 4 && q[35] == 0x10 && q[36] == 0x00 && q[43] == 0 && q[44] == 3 && q[45] == 0 && q[46] == 0);
    CHECK(dq_qopts_parse_tok(&o, "+cookie", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n == 32 + 11 + 4 + 12);
    CHECK(dq_qopts_parse_tok(&o, "+subnet=192.0.2.77/24", err, sizeof err) == 0 && o.sn_family == 1 && o.sn_prefix == 24 && o.sn_addr[2] == 2 && o.sn_addr[3] == 0);
    n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n == 32 + 11 + 4 + 12 + 8 + 3);
    CHECK(dq_qopts_parse_tok(&o, "+padding=128", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 1, q, sizeof q);
    CHECK(n % 128 == 0 && n >= 32 + 11 + 4 + 12 + 11 + 4);
    size_t rd = ((size_t)q[32 + 9] << 8) | q[32 + 10];
    CHECK(rd == n - 32 - 11);   /* RDLEN covers every option, the padding included */
    n = make_query(&o, "a.example.test", 1, q, 40);
    CHECK(n == 0);   /* does not fit */
    /* header flags */
    dq_qopts_default(&o);
    CHECK(dq_qopts_parse_tok(&o, "+nord", err, sizeof err) == 0 && dq_qopts_parse_tok(&o, "+cd", err, sizeof err) == 0 &&
          dq_qopts_parse_tok(&o, "+ad", err, sizeof err) == 0 && dq_qopts_parse_tok(&o, "+aa", err, sizeof err) == 0 &&
          dq_qopts_parse_tok(&o, "+opcode=4", err, sizeof err) == 0 && dq_qopts_parse_tok(&o, "+class=CH", err, sizeof err) == 0);
    n = make_query(&o, "a.example.test", 16, q, sizeof q);
    CHECK(q[2] == ((4 << 3) | 0x04) && q[3] == 0x30 && q[30] == 0 && q[31] == 3);
    /* the bad ones */
    CHECK(dq_qopts_parse_tok(&o, "+bogus", err, sizeof err) == -1 && strstr(err, "unknown"));
    CHECK(dq_qopts_parse_tok(&o, "+bufsize", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+bufsize=70000", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+opcode=16", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+subnet=zzz", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+subnet=192.0.2.0/33", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+padding=0", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+rd=1", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+class=XX", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "edns", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+", err, sizeof err) == -1);
    CHECK(dq_qopts_parse_tok(&o, "+subnet=2001:db8:1:2::/48", err, sizeof err) == 0 && o.sn_family == 2 && o.sn_addr[5] == 1 && o.sn_addr[7] == 0);
    CHECK(dq_qopts_parse_tok(&o, "+nosubnet", err, sizeof err) == 0 && !o.subnet);
    CHECK(dq_qopts_parse_tok(&o, "+nopadding", err, sizeof err) == 0 && o.padding == 0);
}

static void test_resp(void) {
    dq_qopts_t o;
    uint8_t q[DQ_MAXQ];
    char err[100];
    dq_qopts_default(&o);
    dq_qopts_parse_tok(&o, "+dnssec", err, sizeof err);
    size_t n = make_query(&o, "a.example.test", 1, q, sizeof q);
    dq_resp_t r;
    CHECK(dq_resp_parse(q, n, &r) == -1);   /* QR clear: a query is not an answer */
    q[2] |= 0x80;
    q[0] = 0x12; q[1] = 0x34; q[3] |= 3;
    CHECK(dq_resp_parse(q, n, &r) == 0 && r.id == 0x1234 && r.rcode == 3 && r.opt && r.qd == 1 && r.ar == 1);
    q[32 + 5] = 1;   /* the extended RCODE of the OPT record */
    CHECK(dq_resp_parse(q, n, &r) == 0 && r.rcode == 19);
    for (size_t k = 0; k < n; k++) {   /* every cut of the answer: no crash, a verdict */
        int v = dq_resp_parse(q, k, &r);
        CHECK(v == -1 || v == 1 || v == 0);
        if (k < 12) CHECK(v == -1);
    }
    CHECK(dq_resp_parse(q, n - 1, &r) == 1);
    uint8_t bad[40];
    memcpy(bad, q, 32);
    bad[12] = 0x80;   /* a reserved label type */
    CHECK(dq_resp_parse(bad, 32, &r) == 1);
    memcpy(bad, q, 32);
    bad[12] = 0xC0; bad[13] = 0x0C;   /* a pointer to itself is not followed */
    CHECK(dq_resp_parse(bad, 32, &r) != -1);
}

static void test_hist(void) {
    dq_hist_t h;
    dq_hist_init(&h);
    CHECK(dq_hist_pct(&h, 50) == 0);
    for (uint64_t v = 0; v < 70000; v += 7) {
        size_t b = dq_hist_bucket(v), b2 = dq_hist_bucket(v + 1);
        CHECK(b <= b2 && b < DQ_HBUCKETS && dq_hist_bucket_hi(b) >= v);
    }
    CHECK(dq_hist_bucket(UINT64_MAX) == DQ_HBUCKETS - 1);
    CHECK(dq_hist_bucket(15) == 15 && dq_hist_bucket(16) == 16);
    for (uint64_t v = 1; v <= 1000; v++) dq_hist_add(&h, v * 1000);
    uint64_t p50 = dq_hist_pct(&h, 50), p99 = dq_hist_pct(&h, 99), p999 = dq_hist_pct(&h, 99.9);
    CHECK(p50 >= 500000 * 0.9 && p50 <= 500000 * 1.12);
    CHECK(p99 >= 990000 * 0.9 && p99 <= 1000000);
    CHECK(p999 <= h.max_ns && p999 >= p99);
    CHECK(h.min_ns == 1000 && h.max_ns == 1000000 && h.count == 1000);
    dq_hist_t h2;
    dq_hist_init(&h2);
    dq_hist_add(&h2, 5);
    dq_hist_merge(&h2, &h);
    CHECK(h2.count == 1001 && h2.min_ns == 5);

    dq_report_t rep;
    memset(&rep, 0, sizeof rep);
    rep.h = h;
    rep.c.sent = 1100;
    rep.c.completed = 1000;
    rep.c.lost = 100;
    rep.c.rcode[0] = 900;
    rep.c.rcode[3] = 100;
    rep.run_s = 2.0;
    rep.io_name = "sendto";
    rep.threads = 2;
    rep.sockets = 1;
    snprintf(rep.server, sizeof rep.server, "192.0.2.1:53 \"x\"");
    FILE *f = tmpfile();
    if (f) {
        dq_print_text(f, &rep);
        dq_print_json(f, &rep);
        dq_print_interval(f, 1.0, 1.0, 10, 9, 1, 9000, 9);
        rewind(f);
        char buf[8192];
        size_t got = fread(buf, 1, sizeof buf - 1, f);
        buf[got] = '\0';
        fclose(f);
        CHECK(strstr(buf, "Queries sent:         1100"));
        CHECK(strstr(buf, "Queries lost:         100 (9.09%)"));
        CHECK(strstr(buf, "NOERROR 900 (90.00%), NXDOMAIN 100 (10.00%)"));
        CHECK(strstr(buf, "Queries per second:   500.0"));
        CHECK(strstr(buf, "\"sent\":1100") && strstr(buf, "\"qps\":500.000") && strstr(buf, "\"NXDOMAIN\":100"));
        CHECK(strstr(buf, "\"server\":\"192.0.2.1:53 \\\"x\\\"\""));
        CHECK(strstr(buf, "[Interval] t=1.0s sent=10"));
        CHECK(!strstr(buf, "Truncated") && strstr(buf, "\"truncated\":0"));   /* the text line only when there are any */
    }
    f = tmpfile();   /* RFC 8259 8.1: a server name with an octet that is no UTF-8, and one that is */
    if (f) {
        snprintf(rep.server, sizeof rep.server, "caf\xE9 \xC3\xA9\x7F");
        dq_print_json(f, &rep);
        rewind(f);
        char buf[8192];
        size_t got = fread(buf, 1, sizeof buf - 1, f);
        buf[got] = '\0';
        fclose(f);
        CHECK(strstr(buf, "\"server\":\"caf\xEF\xBF\xBD \xC3\xA9\\u007f\","));
    }
    /* TC=1 answers (an RRL slip): counted, merged, in the text and the JSON */
    rep.c.truncated = 250;
    dq_counts_t sum;
    memset(&sum, 0, sizeof sum);
    dq_counts_add(&sum, &rep.c);
    dq_counts_add(&sum, &rep.c);
    CHECK(sum.truncated == 500 && sum.completed == 2000);
    f = tmpfile();
    if (f) {
        dq_print_text(f, &rep);
        dq_print_json(f, &rep);
        rewind(f);
        char buf[8192];
        size_t got = fread(buf, 1, sizeof buf - 1, f);
        buf[got] = '\0';
        fclose(f);
        CHECK(strstr(buf, "Truncated (TC=1):     250 (25.00%)") && strstr(buf, "\"truncated\":250"));
    }
}

/* the ID slots of a channel: a query whose answer never comes holds its slot until the timeout, and the IDs go on around it */
static void test_chan(void) {
    dq_chan_t ch;
    memset(&ch, 0, sizeof ch);
    ch.sent_ns = calloc(DQ_SLOTS, sizeof(uint64_t));
    ch.mask = DQ_SLOTS - 1;
    CHECK(ch.sent_ns != NULL);
    /* slot 0 is sent at t = 1000 and never answered; the next 65535 queries are answered at once */
    CHECK(dq_chan_room(&ch, 1) == 1);
    ch.sent_ns[0] = 1000;
    ch.next = 1;
    ch.inflight = 1;
    for (unsigned i = 1; i < DQ_SLOTS; i++) {
        CHECK(dq_chan_room(&ch, 1) == 1);
        ch.next++;   /* sent and answered: the slot stays free */
    }
    /* the IDs have come round to the lost query: it is skipped, not waited for (next is 65536 now, slot 0) */
    CHECK(ch.next == DQ_SLOTS && (ch.next & (DQ_SLOTS - 1)) == 0);
    uint64_t room = dq_chan_room(&ch, 32);
    CHECK(room == 32 && ch.next == DQ_SLOTS + 1);   /* a batch of 32 free slots from slot 1 */
    CHECK(dq_chan_reap(&ch, 1000 + 5000000, 5000000) == 0 && ch.inflight == 1);   /* not older than the timeout yet */
    CHECK(dq_chan_reap(&ch, 1000 + 5000001, 5000000) == 1 && ch.inflight == 0 && ch.sent_ns[0] == 0);
    /* a run stops at the next busy slot */
    ch.sent_ns[(ch.next + 3) & (DQ_SLOTS - 1)] = 77;
    ch.inflight = 1;
    CHECK(dq_chan_room(&ch, 32) == 3);
    /* every slot busy: no room, and no looking for one */
    ch.inflight = DQ_SLOTS;
    CHECK(dq_chan_room(&ch, 32) == 0);
    free(ch.sent_ns);
    /* a channel of a worker with many: fewer slots, the same rules (an ID is the slot) */
    CHECK(dq_chan_slots(1) == DQ_SLOTS && dq_chan_slots(64) == DQ_SLOTS && dq_chan_slots(1024) == 4096 && dq_chan_slots(60000) == 1024);
    memset(&ch, 0, sizeof ch);
    ch.sent_ns = calloc(1024, sizeof(uint64_t));
    ch.mask = 1023;
    CHECK(ch.sent_ns != NULL && dq_chan_room(&ch, 8) == 8);
    for (unsigned i = 0; i < 1023; i++) ch.sent_ns[i] = 5;   /* all busy but slot 1023 */
    ch.inflight = 1023;
    CHECK(dq_chan_room(&ch, 8) == 1 && (ch.next & ch.mask) == 1023);
    ch.sent_ns[1023] = 5;
    ch.inflight = 1024;
    CHECK(dq_chan_room(&ch, 8) == 0);
    free(ch.sent_ns);
    /* the stamps of a send wrap with the channel's own mask (a worker with 128 channels has 32768 slots each, not 65536: the stamps used to be written with the
     * mask of 65536 slots, past the array, after 32768 queries on a channel); the array is exactly its slots long, so a write beyond it is for ASan to find */
    memset(&ch, 0, sizeof ch);
    ch.mask = dq_chan_slots(128) - 1;
    CHECK(ch.mask == 32767);
    ch.sent_ns = calloc((size_t)ch.mask + 1, sizeof(uint64_t));
    CHECK(ch.sent_ns != NULL);
    ch.next = 32760;
    dq_chan_mark(&ch, 0, 16, 77);
    CHECK(ch.sent_ns[32760] == 77 && ch.sent_ns[32767] == 77 && ch.sent_ns[0] == 77 && ch.sent_ns[7] == 77 && ch.sent_ns[8] == 0);
    dq_chan_mark(&ch, 10, 16, 0);   /* a send that took 10 of 16: the six after them are cleared again */
    CHECK(ch.sent_ns[32769 & ch.mask] == 77 && ch.sent_ns[(32760 + 10) & ch.mask] == 0 && ch.sent_ns[7] == 0);
    ch.next = 0xFFFFFFF8u;   /* the counter wraps too */
    ch.mask = 1023;
    free(ch.sent_ns);
    ch.sent_ns = calloc(1024, sizeof(uint64_t));
    dq_chan_mark(&ch, 0, 16, 5);
    CHECK(ch.sent_ns[1023 & 0xFFFFFFF8u] == 5 && ch.sent_ns[7] == 5);
    free(ch.sent_ns);
    /* answers of a pipeline come in any order, and a second answer to an ID is nobody's */
    memset(&ch, 0, sizeof ch);
    ch.mask = 1023;
    ch.sent_ns = calloc(1024, sizeof(uint64_t));
    for (uint32_t id = 10; id < 14; id++) ch.sent_ns[id] = 100 + id;
    ch.inflight = 4;
    uint64_t st = 0;
    CHECK(dq_chan_take(&ch, 12, &st) && st == 112 && ch.inflight == 3);
    CHECK(dq_chan_take(&ch, 10, &st) && st == 110);
    CHECK(!dq_chan_take(&ch, 12, &st) && ch.inflight == 2);   /* a duplicate */
    CHECK(!dq_chan_take(&ch, 500, &st) && !dq_chan_take(&ch, 1024, &st) && !dq_chan_take(&ch, 65535, &st));   /* an ID that is free, or was never given out */
    CHECK(dq_chan_take(&ch, 13, &st) && dq_chan_take(&ch, 11, &st) && ch.inflight == 0);
    /* a connection lost with queries on it: all of them are given up */
    ch.sent_ns[3] = ch.sent_ns[900] = 7;
    ch.inflight = 2;
    CHECK(dq_chan_drop(&ch) == 2 && ch.inflight == 0 && ch.sent_ns[3] == 0 && ch.sent_ns[900] == 0 && dq_chan_drop(&ch) == 0);
    free(ch.sent_ns);
    /* the IDs skip the busy slots, so the slots are not in the order of their stamps: the slot at tail holds a young query (its old one was answered
     * and the IDs came round to it) while the lost one of an earlier lap, past the timeout, sits behind it.  It is freed, not kept until tail gets to it */
    memset(&ch, 0, sizeof ch);
    ch.mask = 1023;
    ch.sent_ns = calloc(1024, sizeof(uint64_t));
    ch.sent_ns[0] = 900000000;      /* tail: young */
    ch.sent_ns[10] = 1000;          /* lost, long past the timeout */
    ch.sent_ns[20] = 899999000;     /* young */
    ch.tail = 0;
    ch.next = 50;
    ch.inflight = 3;
    CHECK(dq_chan_reap(&ch, 900000500, 5000000) == 1 && ch.inflight == 2 && ch.sent_ns[10] == 0 && ch.sent_ns[0] != 0 && ch.sent_ns[20] != 0);
    CHECK(dq_chan_reap(&ch, 900000600, 5000000) == 0);   /* the look is not made at every call, and there is nothing more to free */
    /* next has come round to tail (a window of more than the ring): the whole ring is looked at, once */
    ch.next = 3000;
    ch.sent_ns[500] = 2000;
    ch.sent_ns[1023] = 3000;
    ch.inflight = 4;
    CHECK(dq_chan_reap(&ch, 900000500 + 5000000 / 8, 5000000) == 2 && ch.inflight == 2 && ch.sent_ns[500] == 0 && ch.sent_ns[1023] == 0);
    free(ch.sent_ns);
    CHECK(dq_fd_limit() >= 16);


}

static void test_opts(void) {
    dq_cfg_t c;
    char err[300];
    dq_cfg_default(&c);
    char *a1[] = { "-s", "192.0.2.1", "-p5300", "-Q", "50k", "+dnssec", "@192.0.2.9", "--io=sendto", "-d", "q.txt", "-T", "3", "--json", "-r", "-S", "0.5" };
    CHECK(dq_parse_args(&c, 16, a1, err, sizeof err) == 0);
    CHECK(!strcmp(c.server, "192.0.2.9") && c.port == 5300 && c.rate == 50000 && c.qo.dnssec && c.qo.edns && c.io == DQ_IO_SENDTO && c.threads == 3 && c.json &&
          c.ignore_rc && c.interval == 0.5);
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0 && c.duration == 30);
    dq_cfg_default(&c);
    char *a2[] = { "--rate", "5M", "--timeout=2.5", "--null-target=sink", "--zipf", "0.8", "--miss", "0.25", "--qtypes", "A:7,MX", "--next-hop-mac", "02:00:00:00:00:01",
                   "--next-hop", "192.0.2.254", "--xdp-mode", "skb", "--queue", "2", "--sport-base", "41000", "--seed", "42", "--no-pin", "-v" };
    CHECK(dq_parse_args(&c, 24, a2, err, sizeof err) == 0);
    CHECK(c.rate == 5000000 && c.timeout == 2.5 && c.null_target && c.null_sink && c.zipf == 0.8 && c.miss == 0.25 && !strcmp(c.qtypes, "A:7,MX") && c.queue == 2 &&
          c.sport_base == 41000 && c.seed == 42 && c.no_pin && c.verbose && !strcmp(c.xdp_mode, "skb"));
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);   /* no queries */
    char *bad[][3] = { { "-Z", NULL, NULL }, { "--rate", NULL, NULL }, { "-Q", "0", NULL }, { "+bogus", NULL, NULL }, { "--io", "rio", NULL }, { "-p", "70000", NULL },
                       { "--rate=", NULL, NULL }, { "--json=1", NULL, NULL }, { "-jv", NULL, NULL }, { "stray", NULL, NULL }, { "--xdp-mode", "fast", NULL },
                       { "--next-hop-mac", "zz", NULL }, { "--qtypes", "A:0", NULL }, { "--qtypes", "NOSUCH", NULL }, { "--null-target=x", NULL, NULL },
                       { "--reflect", "70000", NULL }, { "-t", "-1", NULL }, { "--time", "nan", NULL }, { "-T", "0", NULL }, { "-c", "60001", NULL }, { "-B", "1025", NULL },
                       { "@", NULL, NULL }, { "--miss", "1.5", NULL }, { "--sport-base", "80", NULL }, { "-q", NULL, NULL } };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        int n = bad[i][1] ? 2 : 1;
        dq_cfg_default(&c);
        CHECK(dq_parse_args(&c, n, bad[i], err, sizeof err) == -1 && err[0]);
    }
    dq_cfg_default(&c);
    c.qfile[0] = 'q';
    c.zfile[0] = 'z';
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    c.zfile[0] = 0;
    c.miss = 0.1;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    c.miss = 0;
    c.null_target = true;
    c.io = DQ_IO_XDP;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    dq_cfg_default(&c);
    c.zfile[0] = 'z';
    c.runs = 2;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    /* the rc file */
    dq_cfg_default(&c);
    const char *rc = "# defaults\n-T 2 +dnssec\n'--server' \"192.0.2.7\"   # comment\n-h\n";
    CHECK(dq_parse_rc_buf(&c, rc, strlen(rc), err, sizeof err) == 0);
    CHECK(c.threads == 2 && c.qo.dnssec && !strcmp(c.server, "192.0.2.7") && !c.help);
    CHECK(dq_parse_rc_buf(&c, "'unterminated", 13, err, sizeof err) == -1);
    CHECK(dq_parse_rc_buf(&c, "--bogus", 7, err, sizeof err) == -1);
    char *huge = malloc(70000);
    memset(huge, 'a', 70000);
    CHECK(dq_parse_rc_buf(&c, huge, 70000, err, sizeof err) == -1);
    free(huge);
    char many[3000];
    many[0] = 0;
    for (int i = 0; i < 400; i++) strcat(many, "-v ");
    CHECK(dq_parse_rc_buf(&c, many, strlen(many), err, sizeof err) == -1);
    /* the words of the rc file, for the agents (a controller sends them ahead of its command line) */
    {
        char dir[] = "/tmp/dqrcXXXXXX";
        CHECK(mkdtemp(dir) != NULL);
        char path[64];
        snprintf(path, sizeof path, "%s/.dnsqpsrc", dir);
        char *old_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
        setenv("HOME", dir, 1);
        dq_cfg_t rcc;
        dq_cfg_default(&rcc);
        int nw = -1;
        CHECK(dq_load_rc(&rcc, err, sizeof err) == 0);
        const char *const *w = dq_rc_words(&nw);
        CHECK(nw == 0);   /* no file: no words */
        FILE *rf = fopen(path, "w");
        CHECK(rf != NULL);
        fputs("# defaults\n-d 'a b.txt' -T 2\n", rf);
        fclose(rf);
        CHECK(dq_load_rc(&rcc, err, sizeof err) == 0);
        w = dq_rc_words(&nw);
        CHECK(rcc.threads == 2 && nw == 4 && !strcmp(w[0], "-d") && !strcmp(w[1], "a b.txt") && !strcmp(w[2], "-T") && !strcmp(w[3], "2"));
        rf = fopen(path, "w");
        fputs("'unterminated\n", rf);
        fclose(rf);
        CHECK(dq_load_rc(&rcc, err, sizeof err) == -1 && dq_rc_words(&nw) != NULL && nw == 0 && strstr(err, ".dnsqpsrc") != NULL);
        unlink(path);
        rmdir(dir);
        if (old_home) { setenv("HOME", old_home, 1); free(old_home); } else unsetenv("HOME");
    }
    /* small parsers */
    uint64_t u;
    CHECK(dq_parse_u64("12", &u, 100) && u == 12 && dq_parse_u64("3k", &u, 1000000) && u == 3000 && dq_parse_u64("2M", &u, 1000000000) && u == 2000000);
    CHECK(!dq_parse_u64("101", &u, 100) && !dq_parse_u64("-1", &u, 100) && !dq_parse_u64("", &u, 100) && !dq_parse_u64("1x", &u, 100) && !dq_parse_u64("99999999999999999999", &u, UINT64_MAX));
    CHECK(!dq_parse_u64("20000000000G", &u, UINT64_MAX));
    double d;
    CHECK(dq_parse_dbl("0.5", &d, 0, 1) && d == 0.5 && !dq_parse_dbl("2", &d, 0, 1) && !dq_parse_dbl("x", &d, 0, 1) && !dq_parse_dbl("inf", &d, 0, 1) && !dq_parse_dbl("1e999", &d, 0, 1e300));
    uint8_t mac[6], ip[16];
    int fam;
    CHECK(dq_parse_mac("02:aa:BB:00:10:ff", mac) && mac[0] == 2 && mac[2] == 0xBB && mac[5] == 0xFF && dq_parse_mac("02-aa-bb-00-10-ff", mac));
    CHECK(!dq_parse_mac("02:aa:bb:00:10", mac) && !dq_parse_mac("02:aa:bb:00:10:ff:", mac) && !dq_parse_mac("0g:aa:bb:00:10:ff", mac));
    CHECK(dq_parse_ip("192.0.2.1", ip, &fam) && fam == 1 && ip[3] == 1 && dq_parse_ip("2001:db8::2", ip, &fam) && fam == 2 && ip[15] == 2 && !dq_parse_ip("host", ip, &fam));
    uint16_t ty[DQ_MAXTYPES];
    uint32_t wt[DQ_MAXTYPES];
    CHECK(dq_parse_qtypes("A:70,AAAA:20,MX", ty, wt, err, sizeof err) == 3 && ty[0] == 1 && ty[1] == 28 && ty[2] == 15 && wt[0] == 70 && wt[2] == 1);
    CHECK(dq_parse_qtypes("a,type65280", ty, wt, err, sizeof err) == 2 && ty[1] == 65280);
    CHECK(dq_parse_qtypes("", ty, wt, err, sizeof err) == -1);
    char host[64];
    int port;
    CHECK(dq_split_hostport("5300", host, sizeof host, &port) && !strcmp(host, "127.0.0.1") && port == 5300);
    CHECK(dq_split_hostport("192.0.2.1:53", host, sizeof host, &port) && !strcmp(host, "192.0.2.1") && port == 53);
    CHECK(dq_split_hostport("[2001:db8::1]:5353", host, sizeof host, &port) && !strcmp(host, "2001:db8::1") && port == 5353);
    CHECK(dq_split_hostport("2001:db8::1", host, sizeof host, &port) && port == 53);
    CHECK(dq_split_hostport("192.0.2.1", host, sizeof host, &port) && port == 53);
    CHECK(!dq_split_hostport("", host, sizeof host, &port) && !dq_split_hostport("[::1", host, sizeof host, &port) && !dq_split_hostport("1.2.3.4:0", host, sizeof host, &port) &&
          !dq_split_hostport("[::1]x", host, sizeof host, &port) && !dq_split_hostport("1.2.3.4:99999", host, sizeof host, &port));
}

static void test_table(void) {
    dq_cfg_t c;
    char err[200];
    dq_cfg_default(&c);
    const char *txt = "a.example.test A\nb.example.test MX +dnssec\n# comment\n; another\n\nc.example.test TYPE65280 +nord\r\nd.example.test\ne.example.test +cd\n";
    dq_qtab_t t;
    CHECK(dq_qtab_from_lines(&t, &c, txt, strlen(txt), err, sizeof err) == 0);
    CHECK(t.n == 5 && t.nprof == 4);
    CHECK(t.ents[0].prof == t.ents[3].prof && t.ents[1].qtype == 15 && t.ents[2].qtype == 65280 && t.ents[3].qtype == 1 && t.ents[4].qtype == 1);
    uint8_t q[DQ_MAXQ];
    dq_cur_t cur;
    dq_cur_init(&cur, &t, 0, 1, 1);
    size_t l = dq_next_query(&t, &cur, q, sizeof q, 1);
    CHECK(l == 32 && q[11] == 0 && q[2] == 1);
    l = dq_next_query(&t, &cur, q, sizeof q, 1);
    CHECK(l == 43 && q[11] == 1 && q[29] == 15);
    l = dq_next_query(&t, &cur, q, sizeof q, 1);
    CHECK(l == 32 && q[2] == 0 && q[28] == 0xFF && q[29] == 0);   /* +nord, TYPE65280 */
    CHECK(dq_next_query(&t, &cur, q, sizeof q, 1) == 32);
    CHECK(dq_next_query(&t, &cur, q, sizeof q, 1) == 32 && (q[3] & 0x10));
    CHECK(dq_next_query(&t, &cur, q, sizeof q, 1) == 0);   /* one pass */
    /* two workers share a pass by stride */
    dq_cur_t c0, c1;
    dq_cur_init(&c0, &t, 0, 2, 1);
    dq_cur_init(&c1, &t, 1, 2, 1);
    int n0 = 0, n1 = 0;
    while (dq_next_query(&t, &c0, q, sizeof q, 1)) n0++;
    while (dq_next_query(&t, &c1, q, sizeof q, 1)) n1++;
    CHECK(n0 == 3 && n1 == 2);
    /* two passes, and unlimited passes wrap */
    dq_cur_init(&c0, &t, 0, 1, 1);
    int n = 0;
    while (dq_next_query(&t, &c0, q, sizeof q, 2)) n++;
    CHECK(n == 10);
    dq_cur_init(&c0, &t, 0, 1, 1);
    for (int i = 0; i < 23; i++) CHECK(dq_next_query(&t, &c0, q, sizeof q, 0) != 0);
    /* a worker without entries ends at once */
    dq_cur_init(&c0, &t, 7, 8, 1);
    CHECK(dq_next_query(&t, &c0, q, sizeof q, 0) == 0);
    dq_qtab_free(&t);
    /* errors */
    const char *bad[] = { "a..b A\n", "a.example.test NOSUCHTYPE\n", "a.example.test A +bogus\n", "a.example.test A extra\n", "\n\n# only comments\n" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(dq_qtab_from_lines(&t, &c, bad[i], strlen(bad[i]), err, sizeof err) == -1);
    char longline[1100];
    memset(longline, 'a', sizeof longline);
    CHECK(dq_qtab_from_lines(&t, &c, longline, sizeof longline, err, sizeof err) == -1);
    char manyopts[1000] = "a.example.test A";
    for (int i = 0; i < 30; i++) strcat(manyopts, " +rd");
    CHECK(dq_qtab_from_lines(&t, &c, manyopts, strlen(manyopts), err, sizeof err) == -1);   /* too many fields */
    /* more option sets than the table keeps */
    char *prof = malloc(20000);
    prof[0] = 0;
    for (int i = 0; i < DQ_MAXPROF + 2; i++) {
        char ln[80];
        snprintf(ln, sizeof ln, "a.example.test A +bufsize=%d\n", 600 + i);
        strcat(prof, ln);
    }
    CHECK(dq_qtab_from_lines(&t, &c, prof, strlen(prof), err, sizeof err) == -1 && strstr(err, "option sets"));
    free(prof);
}

static void test_generated(void) {
    const char *path = "dnsqps_test_names.tmp";
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f) return;
    for (int i = 0; i < 1000; i++) fprintf(f, "host%d.zone%d.example.test.  3600 IN A 192.0.2.1\n", i, i % 7);
    fprintf(f, "# comment\n\n");
    fclose(f);
    dq_cfg_t c;
    char err[200];
    dq_cfg_default(&c);
    snprintf(c.zfile, sizeof c.zfile, "%s", path);
    c.miss = 0.2;
    c.zipf = 1.0;
    c.seed = 42;
    snprintf(c.qtypes, sizeof c.qtypes, "A:3,AAAA:1");
    dq_qtab_t t;
    CHECK(dq_qtab_load(&t, &c, err, sizeof err) == 0);
    CHECK(t.gen && t.nhit == 1000 && t.nmiss == 65536 && t.ntypes == 2);
    uint8_t q[DQ_MAXQ], first[DQ_MAXQ];
    dq_cur_t cur, cur2;
    dq_cur_init(&cur, &t, 0, 1, c.seed);
    dq_cur_init(&cur2, &t, 0, 1, c.seed);
    int miss = 0, a = 0, hot = 0, total = 20000;
    uint8_t w0[256];
    size_t w0l = dq_name_to_wire("host0.zone0.example.test.", w0, sizeof w0);
    for (int i = 0; i < total; i++) {
        size_t l = dq_next_query(&t, &cur, q, sizeof q, 0), l2 = dq_next_query(&t, &cur2, first, sizeof first, 0);
        CHECK(l > 0 && l == l2 && memcmp(q, first, l) == 0);   /* the same seed, the same queries */
        if (q[13] == 'n' && q[14] == 'x') miss++;
        uint16_t qt = (uint16_t)((q[l - 4] << 8) | q[l - 3]);
        if (qt == 1) a++;
        else CHECK(qt == 28);
        if (l == 12 + w0l + 4 && memcmp(q + 12, w0, w0l) == 0) hot++;
    }
    CHECK(miss > total * 0.15 && miss < total * 0.25);
    CHECK(a > total * 0.70 && a < total * 0.80);
    CHECK(hot > total * 0.05);   /* the most popular name: about 13 % of the hits */
    dq_qtab_free(&t);
    c.miss = 0;
    c.zipf = 0;
    c.qtypes[0] = 0;
    CHECK(dq_qtab_load(&t, &c, err, sizeof err) == 0 && t.nmiss == 0);
    dq_cur_init(&cur, &t, 0, 1, 7);
    int h0 = 0;
    for (int i = 0; i < total; i++) {
        size_t l = dq_next_query(&t, &cur, q, sizeof q, 0);
        CHECK(q[l - 3] == 1);
        if (l == 12 + w0l + 4 && memcmp(q + 12, w0, w0l) == 0) h0++;
    }
    CHECK(h0 < total / 200);   /* uniform: 0.1 % */
    dq_qtab_free(&t);
    snprintf(c.zfile, sizeof c.zfile, "dnsqps_no_such_file.tmp");
    CHECK(dq_qtab_load(&t, &c, err, sizeof err) == -1);
    c.zfile[0] = 0;
    CHECK(dq_qtab_load(&t, &c, err, sizeof err) == -1);
    remove(path);
}

static void test_frames(void) {
    const uint8_t smac[6] = { 2, 0, 0, 0, 0, 1 }, dmac[6] = { 2, 0, 0, 0, 0, 2 };
    const uint8_t sip[4] = { 192, 0, 2, 1 }, dip[4] = { 192, 0, 2, 2 };
    uint8_t payload[100], fr[2048], out[2048];
    for (int i = 0; i < 100; i++) payload[i] = (uint8_t)(i * 7 + 3);
    payload[2] = 0;
    dq_frame_tpl_t t;
    dq_frame_tpl_init(&t, smac, dmac, false, sip, dip, 40001, 5300);
    for (size_t pl = 12; pl <= 100; pl += 17) {   /* odd and even lengths */
        size_t n = dq_frame_build(&t, fr, sizeof fr, payload, pl);
        CHECK(n == 42 + pl);
        CHECK(dq_csum_fold(dq_csum_add(0, fr + 14, 20)) == 0xFFFF);   /* the IPv4 header sums to all ones */
        uint32_t s = dq_csum_add(0, sip, 4);
        s = dq_csum_add(s, dip, 4) + 17 + (uint32_t)(8 + pl);
        CHECK(dq_csum_fold(dq_csum_add(s, fr + 34, 8 + pl)) == 0xFFFF);   /* and so does the UDP checksum with its pseudo header */
        dq_udp_view_t v;
        CHECK(dq_frame_parse_udp(fr, n, false, dip, &v) == 0 && v.sport == 40001 && v.dport == 5300 && v.plen == pl && memcmp(v.payload, payload, pl) == 0);
        CHECK(!memcmp(v.sip, sip, 4) && !memcmp(v.smac, smac, 6));
        CHECK(dq_frame_parse_udp(fr, n, false, sip, &v) == -1);   /* not addressed to us */
        CHECK(dq_frame_parse_udp(fr, n, true, dip, &v) == -1);
        for (size_t k = 0; k < n; k++) dq_frame_parse_udp(fr, k, false, dip, &v);   /* every cut: no read past the end */
    }
    CHECK(dq_frame_build(&t, fr, 40, payload, 20) == 0);
    /* a fragment, a bad header length, a VLAN tag */
    size_t n = dq_frame_build(&t, fr, sizeof fr, payload, 30);
    dq_udp_view_t v;
    uint8_t m[2048];
    memcpy(m, fr, n);
    m[14 + 6] |= 0x20;   /* more fragments */
    CHECK(dq_frame_parse_udp(m, n, false, dip, &v) == -1);
    memcpy(m, fr, n);
    m[14] = 0x44;
    CHECK(dq_frame_parse_udp(m, n, false, dip, &v) == -1);
    memcpy(m, fr, n);
    m[14 + 9] = 6;   /* TCP */
    CHECK(dq_frame_parse_udp(m, n, false, dip, &v) == -1);
    memcpy(m, fr, 12);
    m[12] = 0x81; m[13] = 0x00; m[14] = 0; m[15] = 5; m[16] = 0x08; m[17] = 0;
    memcpy(m + 18, fr + 14, n - 14);
    CHECK(dq_frame_parse_udp(m, n + 4, false, dip, &v) == 0 && v.plen == 30);
    /* the reflector: the frame comes back as the answer */
    size_t rn = dq_frame_reflect(fr, n, false, dip, dmac, 5300, out, sizeof out);
    CHECK(rn == n);
    CHECK(dq_frame_parse_udp(out, rn, false, sip, &v) == 0 && v.sport == 5300 && v.dport == 40001 && (v.payload[2] & 0x80) && !memcmp(v.smac, dmac, 6));
    CHECK(dq_csum_fold(dq_csum_add(0, out + 14, 20)) == 0xFFFF);
    CHECK(dq_frame_reflect(fr, n, false, dip, dmac, 5301, out, sizeof out) == 0);   /* another port */
    CHECK(dq_frame_reflect(fr, n, false, sip, dmac, 5300, out, sizeof out) == 0);   /* another address */
    /* ARP */
    uint8_t arp[128], mac[6];
    size_t an = dq_arp_request(arp, sizeof arp, smac, sip, dip);
    CHECK(an == 60 && arp[0] == 0xFF && arp[12] == 8 && arp[13] == 6 && arp[21] == 1);
    CHECK(dq_arp_request(arp, 50, smac, sip, dip) == 0);
    size_t rn2 = dq_frame_reflect(arp, an, false, dip, dmac, 5300, out, sizeof out);
    CHECK(rn2 == 60 && dq_arp_reply_parse(out, rn2, dip, mac) && !memcmp(mac, dmac, 6));
    CHECK(!dq_arp_reply_parse(out, rn2, sip, mac) && !dq_arp_reply_parse(out, 30, dip, mac));
    CHECK(dq_frame_reflect(arp, an, false, sip, dmac, 5300, out, sizeof out) == 0);   /* asks for someone else */
    /* IPv6 */
    uint8_t s6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, d6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    dq_frame_tpl_t t6;
    dq_frame_tpl_init(&t6, smac, dmac, true, s6, d6, 40002, 5300);
    n = dq_frame_build(&t6, fr, sizeof fr, payload, 31);
    CHECK(n == 62 + 31);
    uint32_t s = dq_csum_add(dq_csum_add(0, s6, 16), d6, 16) + 17 + (uint32_t)(8 + 31);
    CHECK(dq_csum_fold(dq_csum_add(s, fr + 54, 8 + 31)) == 0xFFFF);
    CHECK(dq_frame_parse_udp(fr, n, true, d6, &v) == 0 && v.v6 && v.plen == 31 && v.sport == 40002 && !memcmp(v.sip, s6, 16));
    for (size_t k = 0; k < n; k++) dq_frame_parse_udp(fr, k, true, d6, &v);
    rn = dq_frame_reflect(fr, n, true, d6, dmac, 5300, out, sizeof out);
    CHECK(rn == n && dq_frame_parse_udp(out, rn, true, s6, &v) == 0 && v.dport == 40002);
    /* neighbor discovery: the solicitation is for the solicited-node address; the advertisement is read for its target */
    size_t nn = dq_nd_solicit(arp, sizeof arp, smac, s6, d6);
    CHECK(nn == 86 && arp[0] == 0x33 && arp[1] == 0x33 && arp[2] == 0xFF && arp[5] == 2 && arp[14 + 7] == 255 && arp[14 + 40] == 135);
    CHECK(dq_nd_solicit(arp, 50, smac, s6, d6) == 0);
    uint8_t na[128];
    memset(na, 0, sizeof na);
    memcpy(na + 6, dmac, 6);
    na[12] = 0x86; na[13] = 0xDD;
    na[14] = 0x60; na[14 + 5] = 32; na[14 + 6] = 58; na[14 + 7] = 255;
    na[54] = 136;
    memcpy(na + 54 + 8, d6, 16);
    na[54 + 24] = 2; na[54 + 25] = 1;
    memcpy(na + 54 + 26, dmac, 6);
    CHECK(dq_nd_adv_parse(na, 86, d6, mac) && !memcmp(mac, dmac, 6));
    CHECK(!dq_nd_adv_parse(na, 86, s6, mac) && !dq_nd_adv_parse(na, 60, d6, mac));
    na[14 + 7] = 254;   /* RFC 4861: hop limit 255 only */
    CHECK(!dq_nd_adv_parse(na, 86, d6, mac));
    na[14 + 7] = 255;
    na[54 + 25] = 0;   /* an option of length 0 ends the walk; the sender of the frame is the answer */
    CHECK(dq_nd_adv_parse(na, 86, d6, mac) && !memcmp(mac, dmac, 6));
    for (size_t k = 0; k < 90; k++) dq_nd_adv_parse(na, k, d6, mac);
}

typedef struct { bool ok; uint8_t reply[2048]; unsigned rlen; uint8_t our_ip[4]; uint8_t our_mac[6]; } fakeif_t;

static int fake_tx(void *ctx, const uint8_t *f, unsigned len) {
    fakeif_t *x = ctx;
    x->rlen = (unsigned)dq_frame_reflect(f, len, false, x->our_ip, x->our_mac, 1, x->reply, sizeof x->reply);
    return 0;
}

static int fake_rx(void *ctx, const uint8_t **f, unsigned *len, unsigned wait_ms) {
    fakeif_t *x = ctx;
    (void)wait_ms;
    if (!x->rlen) return 0;
    *f = x->reply;
    *len = x->rlen;
    x->rlen = 0;
    return 1;
}

static void test_resolve(void) {
    fakeif_t x;
    memset(&x, 0, sizeof x);
    x.our_ip[0] = 192; x.our_ip[2] = 2; x.our_ip[3] = 2;
    memcpy(x.our_mac, "\x02\x00\x00\x00\x00\x09", 6);
    dq_rawif_t r = { fake_tx, fake_rx, &x };
    dq_target_t tg;
    char err[200];
    memset(&tg, 0, sizeof tg);
    memcpy(tg.src_mac, "\x02\x00\x00\x00\x00\x01", 6);
    tg.src_ip[0] = 192; tg.src_ip[2] = 2; tg.src_ip[3] = 1;
    memcpy(tg.arp_ip, tg.src_ip, 16);
    memcpy(tg.hop_ip, x.our_ip, 4);
    CHECK(dq_raw_resolve_mac(&r, &tg, err, sizeof err) == 0 && tg.have_dst_mac && !memcmp(tg.dst_mac, x.our_mac, 6));
    CHECK(dq_raw_resolve_mac(&r, &tg, err, sizeof err) == 0);   /* already known: nothing is sent */
}

/* ---------------------------------------------------------------- sockets against the reflector */
typedef struct { dq_sock_t s; atomic_bool stop; bool mmsg; } refl_arg_t;

static void *refl_thread(void *p) {
    refl_arg_t *a = p;
    dq_reflect_loop(a->s, &a->stop, a->mmsg);
    return NULL;
}

static void run_io(const dq_io_ops_t *ops, bool mmsg) {
    refl_arg_t ra;
    char err[200];
    int port;
    ra.mmsg = mmsg;
    atomic_init(&ra.stop, false);
    CHECK(dq_reflect_socket("127.0.0.1", 0, &ra.s, &port, err, sizeof err) == 0);
    pthread_t th;
    pthread_create(&th, NULL, refl_thread, &ra);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.batch = 16;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    CHECK(ops->open(&io, &c, &tg, 0, 2, err, sizeof err) == 0);
    if (io) {
        uint8_t pk[8][40];
        dq_tx_t tx[8];
        for (int i = 0; i < 8; i++) {
            memset(pk[i], 0, sizeof pk[i]);
            pk[i][1] = (uint8_t)(i + 1);
            pk[i][5] = 1;
            tx[i].buf = pk[i];
            tx[i].len = 40;
        }
        CHECK(ops->send(io, 1, tx, 8) == 8);
        CHECK(ops->send(io, 0, tx, 2) == 2);
        dq_rx_t rx[16];
        int got = 0, on1 = 0, on0 = 0;
        for (int tries = 0; tries < 200 && got < 10; tries++) {
            int g = ops->recv(io, rx, 16, 50000);
            CHECK(g >= 0);
            for (int i = 0; i < g; i++) {
                CHECK(rx[i].len == 40 && (rx[i].buf[2] & 0x80) && rx[i].buf[1] >= 1 && rx[i].buf[1] <= 8);
                if (rx[i].chan == 1) on1++; else on0++;
            }
            got += g > 0 ? g : 0;
        }
        CHECK(got == 10 && on1 == 8 && on0 == 2);
        CHECK(ops->recv(io, rx, 16, 0) == 0);
        ops->close(io);
    }
    atomic_store(&ra.stop, true);
    pthread_join(th, NULL);
}

static void test_io(void) {
    const char *why;
    run_io(&dq_io_sendto, false);
    const dq_io_ops_t *mm = dq_io_for(DQ_IO_MMSG, &why);
#if defined(__linux__) || defined(__FreeBSD__)
    CHECK(mm != NULL);
    if (mm) run_io(mm, true);
#else
    CHECK(mm == NULL && why[0]);
#endif
    CHECK(dq_io_for(DQ_IO_SENDTO, &why) == &dq_io_sendto);
#ifndef HAVE_XDP
    CHECK(dq_io_for(DQ_IO_XDP, &why) == NULL && why[0]);
#endif
#ifndef __FreeBSD__
    CHECK(dq_io_for(DQ_IO_NETMAP, &why) == NULL && why[0]);
#endif
    CHECK(dq_io_for(99, &why) == NULL);
    /* a sink target: sent, never answered */
    dq_sock_t sink;
    int port;
    char err[200];
    CHECK(dq_reflect_socket("127.0.0.1", 0, &sink, &port, err, sizeof err) == 0);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.null_sink = true;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    CHECK(dq_io_sendto.open(&io, &c, &tg, 0, 1, err, sizeof err) == 0);
    uint8_t pk[20] = { 0 };
    dq_tx_t tx = { pk, 20 };
    CHECK(dq_io_sendto.send(io, 0, &tx, 1) == 1);
    dq_io_sendto.close(io);
}

/* ---------------------------------------------------------------- 0.7: pre-built frames, cookie per query, source prefix, agent messages */
static uint64_t g_rng = 88172645463325252ull;
static uint64_t rnd(void) { return dq_rng_next(&g_rng); }

/* the frame a full recomputation gives for these values (the reference for the incremental update) */
static size_t reference_frame(uint8_t *out, bool v6, const uint8_t *sip, uint16_t sport, const uint8_t *payload, size_t pl) {
    const uint8_t smac[6] = { 2, 0, 0, 0, 0, 1 }, dmac[6] = { 2, 0, 0, 0, 0, 2 };
    const uint8_t d4[4] = { 192, 0, 2, 2 }, d6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 };
    dq_frame_tpl_t t;
    dq_frame_tpl_init(&t, smac, dmac, v6, sip, v6 ? d6 : d4, sport, 5300);
    return dq_frame_build(&t, out, 2048, payload, pl);
}

static void test_emit_one(bool v6) {
    const uint8_t b4[4] = { 198, 18, 0, 0 }, b6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const uint8_t *base = v6 ? b6 : b4;
    unsigned hlen = v6 ? 62 : 42, copos = 30;   /* the cookie in the DNS message: any offset, odd ones too */
    uint8_t payload[100], tmpl[2048], want[2048], got[2048], pl2[100];
    int bad = 0;
    for (int it = 0; it < 30000; it++) {
        size_t pl = 40 + (rnd() % 60);
        copos = 12 + (unsigned)(rnd() % 20);
        for (size_t i = 0; i < pl; i++) payload[i] = (uint8_t)rnd();
        payload[0] = payload[1] = 0;
        size_t fl = reference_frame(tmpl, v6, base, 40000, payload, pl);
        CHECK(fl == hlen + pl);
        dq_fsend_t s;
        memset(&s, 0, sizeof s);
        s.frame = tmpl;
        s.flen = (uint16_t)fl;
        s.plen = (uint16_t)pl;
        s.id = (uint16_t)rnd();
        s.set_sip = (it & 1) != 0;
        s.cookie_off = (it & 2) ? (uint16_t)(hlen + copos) : 0;
        uint64_t r = rnd();
        memcpy(s.cookie, &r, 8);
        uint8_t sip[16] = { 0 };
        memcpy(sip, base, v6 ? 16 : 4);
        if (s.set_sip) {
            for (int i = v6 ? 4 : 2; i < (v6 ? 16 : 4); i++) sip[i] = (uint8_t)rnd();
            memcpy(s.sip, sip, 16);
        }
        uint16_t sport = (uint16_t)(40000 + rnd() % 64);
        CHECK(dq_frame_emit(got, sizeof got, &s, v6, sport) == fl);
        memcpy(pl2, payload, pl);
        pl2[0] = (uint8_t)(s.id >> 8);
        pl2[1] = (uint8_t)s.id;
        if (s.cookie_off) memcpy(pl2 + copos, s.cookie, 8);
        size_t wl = reference_frame(want, v6, sip, sport, pl2, pl);
        if (wl != fl || memcmp(want, got, fl) != 0) bad++;
    }
    CHECK(bad == 0);
    /* RFC 768: a computed checksum of zero is sent as 0xFFFF.  Find a payload word that makes the template's checksum zero, then every id */
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < 60; i++) payload[i] = (uint8_t)rnd();
        payload[0] = payload[1] = 0;
        size_t fl = 0;
        unsigned w;
        for (w = 0; w < 65536; w++) {
            payload[58] = (uint8_t)(w >> 8);
            payload[59] = (uint8_t)w;
            fl = reference_frame(tmpl, v6, base, 40000, payload, 60);
            if (tmpl[hlen - 2] == 0xFF && tmpl[hlen - 1] == 0xFF) break;   /* the field holds 0xFFFF: the sum came to zero */
        }
        CHECK(w < 65536);
        dq_fsend_t s;
        memset(&s, 0, sizeof s);
        s.frame = tmpl;
        s.flen = (uint16_t)fl;
        s.plen = 60;
        int zero_after = 0, n_bad = 0;
        for (unsigned id = 0; id < 65536; id += 1) {   /* from the zero case to every other value, and back to zero for one id */
            s.id = (uint16_t)id;
            dq_frame_emit(got, sizeof got, &s, v6, 40000);
            memcpy(pl2, payload, 60);
            pl2[0] = (uint8_t)(id >> 8);
            pl2[1] = (uint8_t)id;
            size_t wl = reference_frame(want, v6, base, 40000, pl2, 60);
            if (wl != fl || memcmp(want, got, fl) != 0) n_bad++;
            if (got[hlen - 2] == 0xFF && got[hlen - 1] == 0xFF) zero_after++;
        }
        CHECK(n_bad == 0 && zero_after >= 1);
    }
}

static void test_emit(void) {
    test_emit_one(false);
    test_emit_one(true);
    /* too small a buffer, a frame shorter than the headers, a cookie offset outside the frame (ignored) */
    uint8_t payload[40] = { 0 }, tmpl[2048], out[2048];
    const uint8_t sip[4] = { 198, 18, 0, 0 };
    size_t fl = reference_frame(tmpl, false, sip, 40000, payload, 40);
    dq_fsend_t s;
    memset(&s, 0, sizeof s);
    s.frame = tmpl;
    s.flen = (uint16_t)fl;
    CHECK(dq_frame_emit(out, fl - 1, &s, false, 40000) == 0);
    s.flen = 30;
    CHECK(dq_frame_emit(out, sizeof out, &s, false, 40000) == 0);
    s.flen = (uint16_t)fl;
    s.cookie_off = (uint16_t)(fl - 4);
    CHECK(dq_frame_emit(out, sizeof out, &s, false, 40000) == fl && memcmp(out + 42, payload, 40) == 0);
}

static void test_prefix(void) {
    dq_srcpfx_t p, q;
    CHECK(dq_parse_prefix("198.18.0.0/16", &p) && p.on && !p.v6 && p.len == 16 && p.mask[1] == 0xFF && p.mask[2] == 0 && p.base[1] == 18);
    CHECK(dq_parse_prefix("198.19.7.9/24", &p) && p.base[2] == 7 && p.base[3] == 0);   /* the host bits are cleared */
    CHECK(dq_parse_prefix("2001:db8:1:2::/48", &p) && p.v6 && p.len == 48 && p.base[5] == 1 && p.base[6] == 0 && p.mask[5] == 0xFF && p.mask[6] == 0);
    CHECK(dq_parse_prefix("0.0.0.0/0", &p) && p.len == 0 && p.mask[0] == 0);
    CHECK(dq_parse_prefix("198.18.0.1/32", &p) && p.len == 32 && p.mask[3] == 0xFF);
    CHECK(dq_parse_prefix("2001:db8::1/128", &p) && p.len == 128 && p.mask[15] == 0xFF);
    const char *bad[] = { "198.18.0.0", "198.18.0.0/", "198.18.0.0/33", "2001:db8::/129", "198.18.0.0/1x", "198.18.0.0/16k", "host/16", "/16", "198.18.0.0/-1",
                          "198.18.0.0/99999999999" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(!dq_parse_prefix(bad[i], &p));
    /* the guard: inside 198.18.0.0/15, 240.0.0.0/4, 2001:db8::/32 */
    struct { const char *s; bool res; } g[] = {
        { "198.18.0.0/15", true }, { "198.18.0.0/16", true }, { "198.19.255.255/32", true }, { "198.18.5.0/24", true }, { "198.19.0.0/16", true },
        { "198.16.0.0/14", false }, { "198.16.0.0/15", false }, { "198.20.0.0/16", false }, { "198.17.255.255/32", false }, { "198.18.0.0/14", false },
        { "0.0.0.0/0", false }, { "192.0.2.1/32", false }, { "192.168.0.0/24", false },
        { "240.0.0.0/4", true }, { "250.1.2.0/24", true }, { "255.255.255.255/32", true }, { "224.0.0.0/4", false }, { "128.0.0.0/1", false }, { "240.0.0.0/3", false },
        { "2001:db8::/32", true }, { "2001:db8:ffff::/48", true }, { "2001:db8::1/128", true }, { "2001:db8::/31", false }, { "2001:db9::/32", false },
        { "::/0", false }, { "2001::/16", false }, { "fe80::/10", false },
    };
    for (size_t i = 0; i < sizeof g / sizeof g[0]; i++) {
        CHECK(dq_parse_prefix(g[i].s, &p));
        if (dq_prefix_reserved(&p) != g[i].res) fprintf(stderr, "guard: %s expected %d\n", g[i].s, g[i].res);
        CHECK(dq_prefix_reserved(&p) == g[i].res);
    }
    /* the pick: uniform over the host bits, network bits kept; the families */
    dq_parse_prefix("198.18.0.0/16", &p);
    uint64_t rng = 12345;
    unsigned hits[256];
    memset(hits, 0, sizeof hits);
    uint8_t a[16];
    for (int i = 0; i < 65536; i++) {
        dq_prefix_pick(&p, &rng, a);
        CHECK(a[0] == 198 && a[1] == 18);
        hits[a[2]]++;
    }
    int lo = 1 << 30, hi = 0;
    for (int i = 0; i < 256; i++) { if ((int)hits[i] < lo) lo = (int)hits[i]; if ((int)hits[i] > hi) hi = (int)hits[i]; }
    CHECK(lo > 150 && hi < 370);   /* 256 each, on average */
    dq_parse_prefix("198.18.0.7/32", &p);
    dq_prefix_pick(&p, &rng, a);
    CHECK(a[3] == 7 && a[1] == 18);   /* /32 is one address */
    dq_parse_prefix("2001:db8:1::/48", &p);
    int seen_hi = 0;
    for (int i = 0; i < 100; i++) {
        dq_prefix_pick(&p, &rng, a);
        CHECK(a[0] == 0x20 && a[3] == 0xb8 && a[5] == 1 && a[4] == 0);
        if (a[15] || a[8]) seen_hi++;
    }
    CHECK(seen_hi > 90);
    /* slices: equal, inside the prefix */
    dq_parse_prefix("198.18.0.0/16", &p);
    char txt[80];
    for (unsigned k = 1; k <= 5; k++)
        for (unsigned i = 0; i < k; i++) {
            CHECK(dq_prefix_slice(&p, k, i, &q) && q.len == 16 + (k == 1 ? 0 : k == 2 ? 1 : k <= 4 ? 2 : 3));
            CHECK(dq_prefix_reserved(&q));
        }
    CHECK(dq_prefix_slice(&p, 4, 2, &q));
    dq_prefix_format(&q, txt, sizeof txt);
    CHECK(!strcmp(txt, "198.18.128.0/18"));
    CHECK(dq_prefix_slice(&p, 3, 2, &q) && q.len == 18);
    dq_prefix_format(&q, txt, sizeof txt);
    CHECK(!strcmp(txt, "198.18.128.0/18"));
    CHECK(!dq_prefix_slice(&p, 4, 4, &q) && !dq_prefix_slice(&p, 0, 0, &q));
    dq_parse_prefix("198.18.0.1/32", &p);
    CHECK(!dq_prefix_slice(&p, 2, 0, &q) && dq_prefix_slice(&p, 1, 0, &q));
    dq_parse_prefix("2001:db8::/32", &p);
    CHECK(dq_prefix_slice(&p, 16, 15, &q) && q.len == 36 && q.base[4] == 0xF0);
    dq_prefix_format(&q, txt, sizeof txt);
    CHECK(!strcmp(txt, "2001:db8:f000::/36"));
    /* the options and the checks that need the whole command line */
    dq_cfg_t c;
    char err[300];
    char *o1[] = { "-b", "198.18.0.0/16", "--io=netmap", "--iface", "em0", "-d", "q.txt" };
    dq_cfg_default(&c);
    CHECK(dq_parse_args(&c, 7, o1, err, sizeof err) == 0 && c.srcpfx.on && !c.bind[0]);
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    c.io = DQ_IO_SENDTO;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0 && strstr(err, "kernel-bypass"));
    c.io = DQ_IO_AUTO;
    c.iface[0] = '\0';
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    snprintf(c.iface, sizeof c.iface, "em0");
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);   /* auto with --iface: a raw path is tried */
    dq_parse_prefix("192.0.2.0/24", &c.srcpfx);
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0 && strstr(err, "backscatter"));
    c.allow_any_source = true;
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    dq_parse_prefix("0.0.0.0/0", &c.srcpfx);
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);   /* any length, with the flag */
    c.allow_any_source = false;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    char *o2[] = { "-b", "198.18.0.0/99" };
    dq_cfg_default(&c);
    CHECK(dq_parse_args(&c, 2, o2, err, sizeof err) < 0);
    char *o3[] = { "-b", "192.0.2.5", "--allow-any-source", "--frame-mem", "64" };
    dq_cfg_default(&c);
    CHECK(dq_parse_args(&c, 5, o3, err, sizeof err) == 0 && !c.srcpfx.on && !strcmp(c.bind, "192.0.2.5") && c.allow_any_source && c.frame_mem_mb == 64);
    /* parse with a mask: a reply to any address of the range */
    uint8_t smac[6] = { 2, 0, 0, 0, 0, 1 }, dmac[6] = { 2, 0, 0, 0, 0, 2 };
    const uint8_t srv[4] = { 192, 0, 2, 2 }, cl[4] = { 198, 18, 77, 5 }, base[4] = { 198, 18, 0, 0 }, mask[4] = { 255, 255, 0, 0 };
    uint8_t fr[2048], pay[20] = { 0 };
    dq_frame_tpl_t t;
    dq_frame_tpl_init(&t, smac, dmac, false, srv, cl, 5300, 40001);
    size_t n = dq_frame_build(&t, fr, sizeof fr, pay, 20);
    dq_udp_view_t v;
    CHECK(dq_frame_parse_udp_pfx(fr, n, false, base, mask, &v) == 0 && v.dport == 40001);
    CHECK(dq_frame_parse_udp_pfx(fr, n, false, base, NULL, &v) == -1);
    const uint8_t other[4] = { 198, 20, 0, 0 };
    CHECK(dq_frame_parse_udp_pfx(fr, n, false, other, mask, &v) == -1);
    /* the raw reflector drops a frame with a bad checksum */
    uint8_t out[2048];
    dq_frame_tpl_init(&t, smac, dmac, false, cl, srv, 40001, 5300);
    n = dq_frame_build(&t, fr, sizeof fr, pay, 20);
    CHECK(dq_frame_reflect(fr, n, false, srv, dmac, 5300, out, sizeof out) == n);
    fr[14 + 12] ^= 1;   /* the source address: the IPv4 header checksum is wrong */
    CHECK(dq_frame_reflect(fr, n, false, srv, dmac, 5300, out, sizeof out) == 0);
    fr[14 + 12] ^= 1;
    fr[n - 1] ^= 0x10;   /* the payload: the UDP checksum is wrong */
    CHECK(dq_frame_reflect(fr, n, false, srv, dmac, 5300, out, sizeof out) == 0);
    fr[n - 1] ^= 0x10;
    fr[14 + 20 + 6] = fr[14 + 20 + 7] = 0;   /* RFC 768: over IPv4 the checksum may be left out */
    CHECK(dq_frame_reflect(fr, n, false, srv, dmac, 5300, out, sizeof out) == n);
}

static void test_cookie_and_frames(void) {
    dq_qopts_t o;
    char err[120];
    dq_qopts_default(&o);
    CHECK(dq_qopts_parse_tok(&o, "+cookie=random", err, sizeof err) == 0 && o.cookie && o.cookie_rand && o.edns && !o.cookie_set);
    CHECK(dq_qopts_parse_tok(&o, "+cookie=0123456789abcdEF", err, sizeof err) == 0 && o.cookie && !o.cookie_rand && o.cookie_set && o.cookie_val[0] == 0x01 &&
          o.cookie_val[7] == 0xEF);
    CHECK(dq_qopts_parse_tok(&o, "+cookie=random", err, sizeof err) == 0);
    CHECK(dq_qopts_parse_tok(&o, "+nocookie", err, sizeof err) == 0 && !o.cookie && !o.cookie_rand);
    const char *bad[] = { "+cookie=", "+cookie=012345", "+cookie=0123456789abcdeg", "+cookie=0123456789abcdef00", "+cookie=Random", "+nocookie=random" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) CHECK(dq_qopts_parse_tok(&o, bad[i], err, sizeof err) == -1);
    /* a table with random and fixed cookies: the pick says where the cookie bytes are, the pre-built frame has the same offset */
    dq_cfg_t c;
    dq_cfg_default(&c);
    const char *txt = "a.example.test A +cookie=random\nbb.example.test AAAA +nsid +cookie=random +padding=128\nc.example.test A +cookie\nd.example.test A\n";
    dq_qtab_t t;
    CHECK(dq_qtab_from_lines(&t, &c, txt, strlen(txt), err, sizeof err) == 0 && t.n == 4 && t.nprof == 4);
    dq_cur_t cur;
    dq_cur_init(&cur, &t, 0, 1, 1);
    dq_pick_t pk[4];
    uint8_t q[DQ_MAXQ];
    for (int i = 0; i < 4; i++) CHECK(dq_next_pick(&t, &cur, &pk[i], 1));
    CHECK(!dq_next_pick(&t, &cur, &pk[0], 1));
    CHECK(pk[0].cookie_poff == 12 + 16 + 4 + 11 + 4 && pk[1].cookie_poff == 12 + 17 + 4 + 11 + 4 + 4 && pk[2].cookie_poff == 0 && pk[3].cookie_poff == 0);
    size_t l = dq_compose_pick(&t, &pk[0], q, sizeof q);
    CHECK(l == 32 + 11 + 12 && !memcmp(q + pk[0].cookie_poff - 4, "\x00\x0a\x00\x08", 4));   /* the option code and length precede the cookie */
    l = dq_compose_pick(&t, &pk[1], q, sizeof q);
    CHECK(l % 128 == 0 && !memcmp(q + pk[1].cookie_poff - 4, "\x00\x0a\x00\x08", 4));
    /* frames: sized exactly, one per entry, equal to what dq_frame_build gives for the composed message */
    const uint8_t smac[6] = { 2, 0, 0, 0, 0, 1 }, dmac[6] = { 2, 0, 0, 0, 0, 2 }, sip[4] = { 198, 18, 0, 0 }, dip[4] = { 192, 0, 2, 2 };
    dq_frame_tpl_t tpl;
    dq_frame_tpl_init(&tpl, smac, dmac, false, sip, dip, 40000, 5300);
    dq_pf_t pf;
    uint64_t need = dq_pf_size(&t, &tpl);
    CHECK(dq_pf_build(&pf, &t, &tpl, err, sizeof err) == 0 && pf.n == 4 && pf.bytes == need);
    uint64_t sum = 0;
    for (int i = 0; i < 4; i++) {
        uint16_t fl, co;
        const uint8_t *f = dq_pf_get(&pf, dq_pf_index(&t, &pk[i]), &fl, &co);
        uint8_t want[2048];
        size_t ql = dq_compose_pick(&t, &pk[i], q, sizeof q);
        size_t wl = dq_frame_build(&tpl, want, sizeof want, q, ql);
        CHECK(fl == wl && !memcmp(f, want, wl) && co == (pk[i].cookie_poff ? 42 + pk[i].cookie_poff : 0));
        sum += 8 + 4 + wl;
    }
    CHECK(sum == need);
    dq_pf_free(&pf);
    dq_qtab_free(&t);
    /* a generated table has a frame per name and type */
    const char *path = "dnsqps_test_names2.tmp";
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f) return;
    for (int i = 0; i < 50; i++) fprintf(f, "h%d.example.test.\n", i);
    fclose(f);
    dq_cfg_default(&c);
    snprintf(c.zfile, sizeof c.zfile, "%s", path);
    snprintf(c.qtypes, sizeof c.qtypes, "A:2,AAAA:1,MX:1");
    c.miss = 0.5;
    c.miss_pool = 10;
    dq_qopts_parse_tok(&c.qo, "+cookie=random", err, sizeof err);
    CHECK(dq_qtab_load(&t, &c, err, sizeof err) == 0 && t.n == 60);
    CHECK(dq_pf_build(&pf, &t, &tpl, err, sizeof err) == 0 && pf.n == 180);
    dq_cur_init(&cur, &t, 0, 1, 5);
    for (int i = 0; i < 2000; i++) {
        dq_pick_t p;
        bool got = dq_next_pick(&t, &cur, &p, 0);
        CHECK(got);
        if (!got) break;   /* p is not set: GCC with -flto warns otherwise */
        uint16_t fl, co;
        const uint8_t *fr = dq_pf_get(&pf, dq_pf_index(&t, &p), &fl, &co);
        dq_udp_view_t v;
        CHECK(dq_frame_parse_udp(fr, fl, false, dip, &v) == 0);
        size_t ql = dq_compose_pick(&t, &p, q, sizeof q);
        CHECK(v.plen == ql && !memcmp(v.payload, q, ql) && co == 42 + p.cookie_poff && p.cookie_poff);
    }
    dq_pf_free(&pf);
    dq_qtab_free(&t);
    remove(path);
}

/* a connected pair, non-blocking as the sockets of the agent protocol are */
static bool sockpair(int sv[2]) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return false;
    for (int i = 0; i < 2; i++) fcntl(sv[i], F_SETFL, fcntl(sv[i], F_GETFL, 0) | O_NONBLOCK);
    return true;
}

static void test_agent_msgs(void) {
    char err[100], buf[512];
    dq_msg_t m;
    const char *good = "RUN\nv=1\narg=-d\narg=q.txt\narg=--seed=7\n";
    memcpy(buf, good, strlen(good));
    CHECK(dq_msg_parse(buf, strlen(good), &m, err, sizeof err) == 0 && !strcmp(m.verb, "RUN") && m.n == 4 && !strcmp(dq_msg_get(&m, "arg"), "-d"));
    uint64_t u;
    CHECK(dq_msg_u64(&m, "v", &u) && u == 1 && !dq_msg_u64(&m, "nokey", &u));
    memcpy(buf, "PROG\nsent=12\nverb=ok", 20);   /* no newline at the end is fine */
    CHECK(dq_msg_parse(buf, 20, &m, err, sizeof err) == 0 && m.n == 2);
    CHECK(dq_msg_u64(&m, "sent", &u) && u == 12 && !dq_msg_u64(&m, "verb", &u));
    const char *badm[] = { "", "run\n", "RUNNNNNNNNNNNNNNNN\n", "RUN\n\n", "RUN\nnoequals\n", "RUN\n=v\n", "RUN\nUPPER=1\n", "RUN\nk k=1\n",
                           "RUN\nkey_that_is_longer_than_thirty_two_chars=1\n", "RUN\na=b\1" };
    for (size_t i = 0; i < sizeof badm / sizeof badm[0]; i++) {
        size_t bl = strlen(badm[i]);
        memcpy(buf, badm[i], bl);
        if (i == 9) buf[bl - 1] = '\0';   /* a NUL inside */
        CHECK(dq_msg_parse(buf, bl, &m, err, sizeof err) == -1);
    }
    /* numbers: digits only, at most 2^58 */
    const char *nums[] = { "n=0", "n=288230376151711744", "n=288230376151711745", "n=-1", "n=1k", "n=", "n=99999999999999999999", "n= 1", "n=0x10" };
    bool want[] = { true, true, false, false, false, false, false, false, false };
    for (size_t i = 0; i < sizeof nums / sizeof nums[0]; i++) {
        char t2[64];
        snprintf(t2, sizeof t2, "X\n%s\n", nums[i]);
        CHECK(dq_msg_parse(t2, strlen(t2), &m, err, sizeof err) == 0);
        CHECK(dq_msg_u64(&m, "n", &u) == want[i]);
    }
    /* too many lines, too long */
    char *big = malloc(DQ_MSG_MAX + 2);
    CHECK(big != NULL);
    if (!big) return;
    memset(big, 'a', DQ_MSG_MAX + 2); /* the over-long parse below reads past bl */
    size_t bl = (size_t)snprintf(big, DQ_MSG_MAX + 2, "X\n");
    for (int i = 0; i < DQ_MSG_MAXKV + 1 && bl < DQ_MSG_MAX; i++)
        bl += (size_t)snprintf(big + bl, DQ_MSG_MAX + 2 - bl, "a=%d\n", i);
    CHECK(dq_msg_parse(big, bl, &m, err, sizeof err) == -1);
    CHECK(dq_msg_parse(big, DQ_MSG_MAX + 1, &m, err, sizeof err) == -1);
    free(big);
    /* the builder */
    dq_msgb_t b;
    CHECK(dq_msgb_init(&b, "RUN") && dq_msgb_kv(&b, "arg", "a b") && dq_msgb_u64(&b, "n", 77) && !b.ovf);
    CHECK(!dq_msgb_kv(&b, "arg", "x\ny") && b.ovf);
    dq_msgb_free(&b);
    CHECK(dq_msgb_init(&b, "X"));
    char *huge = malloc(DQ_MSG_MAX);
    memset(huge, 'a', DQ_MSG_MAX - 1);
    huge[DQ_MSG_MAX - 1] = '\0';
    CHECK(!dq_msgb_kv(&b, "k", huge) && b.ovf);
    free(huge);
    dq_msgb_free(&b);
    /* a connection: a message in pieces, two messages in one write, a bad length, a short close, a NUL inside */
    int sv[2];
    CHECK(sockpair(sv));
    dq_conn_t rx, tx;
    dq_conn_init(&rx, sv[0]);
    dq_conn_init(&tx, sv[1]);
    CHECK(dq_msgb_init(&b, "PING") && dq_msgb_u64(&b, "n", 5));
    CHECK(dq_conn_send(&tx, &b, 1000) == 0);
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "PING") && dq_msg_u64(&m, "n", &u) && u == 5);
    CHECK(dq_conn_recv(&rx, 20, &m, err, sizeof err) == 0);   /* nothing more */
    uint8_t two[64];
    memcpy(two, "\0\0\0\x02" "A\n" "\0\0\0\x02" "B\n", 12);
    CHECK(write(sv[1], two, 5) == 5);   /* the first message, cut inside */
    CHECK(dq_conn_recv(&rx, 20, &m, err, sizeof err) == 0);
    CHECK(write(sv[1], two + 5, 7) == 7);
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "A"));
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "B"));
    CHECK(write(sv[1], "\0\0\0\0", 4) == 4);   /* length 0 */
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == -1 && strstr(err, "length"));
    dq_conn_close(&rx);
    dq_conn_close(&tx);
    CHECK(sockpair(sv));
    dq_conn_init(&rx, sv[0]);
    CHECK(write(sv[1], "\xff\xff\xff\xff", 4) == 4);   /* a length of 4 GiB */
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == -1);
    dq_conn_close(&rx);
    close(sv[1]);
    CHECK(sockpair(sv));
    dq_conn_init(&rx, sv[0]);
    CHECK(write(sv[1], "\0\0\0\x10" "abc", 7) == 7);
    close(sv[1]);   /* the peer goes away in the middle of a message */
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == -1 && strstr(err, "closed"));
    dq_conn_close(&rx);
    CHECK(sockpair(sv));
    dq_conn_init(&rx, sv[0]);
    CHECK(write(sv[1], "\0\0\0\x05" "ab\0cd", 9) == 9);   /* a NUL inside */
    CHECK(dq_conn_recv(&rx, 1000, &m, err, sizeof err) == -1);
    dq_conn_close(&rx);
    close(sv[1]);
    dq_msgb_free(&b);
    /* T3-L1: authenticated messages both ways; a changed line, a reflected message, a replayed one, a wrong key and an unsigned ERR fail */
    {
        static const char key[] = "a-shared-secret-of-some-length", key2[] = "another-secret-of-some-length!";
        static const char na[] = "00112233445566778899aabbccddeeff", nc[] = "ffeeddccbbaa99887766554433221100";
        dq_conn_t ag, ct;
        CHECK(sockpair(sv));
        dq_conn_init(&ag, sv[0]);
        dq_conn_init(&ct, sv[1]);
        dq_conn_auth(&ag, key, strlen(key), true, nc, na);
        dq_conn_auth(&ct, key, strlen(key), false, na, nc);
        CHECK(dq_msgb_init(&b, "RUN") && dq_msgb_kv(&b, "arg", "-N") && dq_msgb_kv(&b, "arg", "10"));
        CHECK(dq_conn_send(&ct, &b, 1000) == 0);
        dq_msgb_free(&b);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "RUN") && m.n == 2 && !dq_msg_get(&m, "mac"));
        CHECK(dq_msgb_init(&b, "READY"));
        CHECK(dq_conn_send(&ag, &b, 1000) == 0);
        dq_msgb_free(&b);
        CHECK(dq_conn_recv(&ct, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "READY"));
        /* the controller's second message, sent again: its sequence number is gone */
        CHECK(dq_msgb_init(&b, "GO"));
        CHECK(dq_conn_send(&ct, &b, 1000) == 0);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == 1 && !strcmp(m.verb, "GO"));
        CHECK(b.len < 128);
        CHECK(write(sv[1], b.p, b.len) == (ssize_t)b.len);   /* the same bytes again */
        dq_msgb_free(&b);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == -1 && strstr(err, "not authenticated"));
        dq_conn_close(&ag);
        dq_conn_close(&ct);
        /* one octet of an option changed on the path */
        CHECK(sockpair(sv));
        dq_conn_init(&ag, sv[0]);
        dq_conn_init(&ct, sv[1]);
        dq_conn_auth(&ag, key, strlen(key), true, nc, na);
        dq_conn_auth(&ct, key, strlen(key), false, na, nc);
        CHECK(dq_msgb_init(&b, "RUN") && dq_msgb_kv(&b, "arg", "10"));
        /* build the signed bytes by hand: send to a socket pair of our own, read them back, change one octet, pass them on */
        int sv2[2];
        CHECK(sockpair(sv2));
        dq_conn_t tmp;
        dq_conn_init(&tmp, sv2[1]);
        dq_conn_auth(&tmp, key, strlen(key), false, na, nc);
        CHECK(dq_conn_send(&tmp, &b, 1000) == 0);
        dq_msgb_free(&b);
        uint8_t sig[256];
        ssize_t sl = read(sv2[0], sig, sizeof sig);
        CHECK(sl > 20);
        ssize_t at = -1;
        for (ssize_t i = 0; i + 6 <= sl; i++)
            if (!memcmp(sig + i, "arg=10", 6)) { at = i; break; }
        CHECK(at >= 0);
        sig[at + 4] = '9';                               /* arg=90 */
        CHECK(write(sv[1], sig, (size_t)sl) == sl);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == -1 && strstr(err, "not authenticated"));
        dq_conn_close(&tmp);
        close(sv2[0]);
        dq_conn_close(&ag);
        dq_conn_close(&ct);
        /* a message sent back to its sender (c2a taken as a2c), a wrong key, an unsigned ERR (its text is kept in the error) */
        CHECK(sockpair(sv));
        dq_conn_init(&ag, sv[0]);
        dq_conn_init(&ct, sv[1]);
        dq_conn_auth(&ct, key, strlen(key), false, na, nc);
        dq_conn_auth(&ag, key, strlen(key), false, nc, na);   /* the wrong side: expects c2a, gets c2a bound to another nonce */
        CHECK(dq_msgb_init(&b, "GO"));
        CHECK(dq_conn_send(&ct, &b, 1000) == 0);
        dq_msgb_free(&b);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == -1);
        dq_conn_close(&ag);
        dq_conn_close(&ct);
        CHECK(sockpair(sv));
        dq_conn_init(&ag, sv[0]);
        dq_conn_init(&ct, sv[1]);
        dq_conn_auth(&ct, key2, strlen(key2), false, na, nc);
        dq_conn_auth(&ag, key, strlen(key), true, nc, na);
        CHECK(dq_msgb_init(&b, "GO"));
        CHECK(dq_conn_send(&ct, &b, 1000) == 0);
        dq_msgb_free(&b);
        CHECK(dq_conn_recv(&ag, 1000, &m, err, sizeof err) == -1);
        dq_conn_close(&ag);
        dq_conn_close(&ct);
        CHECK(sockpair(sv));
        dq_conn_init(&ct, sv[0]);
        dq_conn_auth(&ct, key, strlen(key), false, na, nc);
        CHECK(write(sv[1], "\0\0\0\x1e" "ERR\nmsg=authentication failed\n", 34) == 34);
        CHECK(dq_conn_recv(&ct, 1000, &m, err, sizeof err) == -1 && strstr(err, "not authenticated: ERR authentication failed"));
        dq_conn_close(&ct);
        close(sv[1]);
        /* tools#2: the text of such an ERR is printed: an escape sequence in it reaches the terminal as '?' */
        CHECK(sockpair(sv));
        dq_conn_init(&ct, sv[0]);
        dq_conn_auth(&ct, key, strlen(key), false, na, nc);
        CHECK(write(sv[1], "\0\0\0\x10" "ERR\nmsg=a\033[2Jb\x9b\n", 20) == 20);
        CHECK(dq_conn_recv(&ct, 1000, &m, err, sizeof err) == -1 && strstr(err, "not authenticated: ERR a?[2Jb?") && !strchr(err, '\033'));
        dq_conn_close(&ct);
        close(sv[1]);
    }
    /* T3-L3: a transmit buffer smaller than the largest frame is refused when the path opens */
    CHECK(dq_frame_cap_check(DQ_FRMAX, "x", err, sizeof err) == 0);
    CHECK(dq_frame_cap_check(1024, "vale0:a", err, sizeof err) == -1 && strstr(err, "vale0:a") && strstr(err, "1024"));
    /* the tokens an agent takes */
    char *ok1[] = { "-d", "q.txt", "-Q", "100", "+dnssec", "--seed", "7" };
    CHECK(dq_agent_check_tokens(ok1, 7, err, sizeof err) == 0);
    const char *banned[] = { "--agent", "--agent=1.2.3.4:5", "--agents", "--agent-key", "--no-local", "--reflect", "--reflect=5", "-h", "--help", "-V", "--version" };
    for (size_t i = 0; i < sizeof banned / sizeof banned[0]; i++) {
        char *tk[1] = { (char *)banned[i] };
        CHECK(dq_agent_check_tokens(tk, 1, err, sizeof err) == -1);
    }
    /* the command line of one sender: the controller's own options are dropped, the shares are added */
    dq_cfg_t c;
    dq_cfg_default(&c);
    char *av[] = { "--agents", "h1:5301,h2:5301", "-d", "q.txt", "--agent-key=/k", "-Q", "1000", "-S", "1", "-j", "--agent-timeout", "5", "+cookie=random", "--no-local",
                   "-b", "198.18.0.0/16", "-N", "10", "-S2", "-q", "7" };
    char perr[200];
    CHECK(dq_parse_args(&c, 21, av, perr, sizeof perr) == 0);
    c.seed = 100;
    dq_args_t a;
    CHECK(dq_ctl_args(&c, 21, av, 3, 1, &a, err, sizeof err) == 0);
    char joined[400] = "";
    for (int i = 0; i < a.n; i++) { strcat(joined, a.t[i]); strcat(joined, " "); }
    CHECK(strstr(joined, "-d q.txt -Q 1000 +cookie=random -b 198.18.0.0/16 -N 10 -q 7 -Q 333 -N 3 -q 2 -b 198.18.64.0/18 --seed ") == joined);
    CHECK(!strstr(joined, "--agents") && !strstr(joined, "-j") && !strstr(joined, "-S") && !strstr(joined, "--no-local") && !strstr(joined, "--agent-"));
    dq_args_free(&a);
    CHECK(dq_ctl_args(&c, 21, av, 3, 0, &a, err, sizeof err) == 0);
    dq_args_free(&a);
    CHECK(dq_share(10, 3, 0) == 4 && dq_share(10, 3, 1) == 3 && dq_share(10, 3, 2) == 3 && dq_share(2, 3, 2) == 0);
    c.count = 2;
    CHECK(dq_ctl_args(&c, 21, av, 3, 2, &a, err, sizeof err) == -1 && strstr(err, "fewer"));
    c.count = 0;
    dq_parse_prefix("198.18.0.1/32", &c.srcpfx);   /* a /32 cannot be shared */
    CHECK(dq_ctl_args(&c, 21, av, 2, 1, &a, err, sizeof err) == -1);
    /* options: --agent, --agents, the checks */
    dq_cfg_default(&c);
    char *ag1[] = { "--agent", "127.0.0.1:5301" };
    CHECK(dq_parse_args(&c, 2, ag1, err, sizeof err) == 0 && dq_cfg_check(&c, err, sizeof err) == 0);
    const char *agbad[] = { "0.0.0.0:5301", "127.0.0.1", "::1", "[::]:5301", "127.0.0.1:0", "*:5301" };
    for (size_t i = 0; i < sizeof agbad / sizeof agbad[0]; i++) {
        dq_cfg_default(&c);
        snprintf(c.agent, sizeof c.agent, "%s", agbad[i]);
        CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    }
    /* off loopback an agent needs a key, or --agent-no-key; --agent-no-key alone, or on a controller, is refused */
    dq_cfg_default(&c);
    snprintf(c.agent, sizeof c.agent, "192.0.2.41:5301");
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0 && strstr(err, "--agent-key") != NULL);
    c.agent_no_key = true;
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    c.agent_no_key = false;
    snprintf(c.agent_key, sizeof c.agent_key, "k.txt");
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    dq_cfg_default(&c);
    char *ag2[] = { "--agent-no-key", "-d", "q" };
    CHECK(dq_parse_args(&c, 3, ag2, err, sizeof err) == 0 && dq_cfg_check(&c, err, sizeof err) < 0);
    char nk0[] = "--agent-no-key";
    char *nk[] = { nk0 };
    CHECK(dq_agent_check_tokens(nk, 1, err, sizeof err) < 0);   /* a controller cannot send it */
    {   /* the sending path is the agent's own: the controller's --io, --iface, -T, -c, -b ADDR, ... are replaced; the load options stay */
        dq_cfg_t ac, rc;
        dq_cfg_default(&ac);
        char *ha[] = { "--agent", "127.0.0.1:5301", "--io", "netmap", "--iface", "em9", "-T", "3", "-c", "4", "-b", "192.0.2.7", "--frame-mem", "8", "--no-pin",
                       "--src-mac", "02:00:00:00:00:01", "--next-hop", "192.0.2.1", "--queue", "2", "--sport-base", "50000", "--cpu-base", "1", "-B", "16" };
        CHECK(dq_parse_args(&ac, (int)(sizeof ha / sizeof ha[0]), ha, err, sizeof err) == 0);
        dq_cfg_default(&rc);
        char *ra[] = { "-s", "192.0.2.53", "-d", "q", "--io", "sendto", "--iface", "em0", "-T", "9", "-c", "1", "-b", "192.0.2.99", "-Q", "5000", "--no-pin" };
        CHECK(dq_parse_args(&rc, (int)(sizeof ra / sizeof ra[0]), ra, err, sizeof err) == 0);
        dq_cfg_take_host(&rc, &ac);
        CHECK(rc.io == DQ_IO_NETMAP && !strcmp(rc.iface, "em9") && rc.threads == 3 && rc.sockets == 4 && !strcmp(rc.bind, "192.0.2.7") && rc.frame_mem_mb == 8);
        CHECK(rc.no_pin && !strcmp(rc.src_mac, "02:00:00:00:00:01") && !strcmp(rc.next_hop, "192.0.2.1") && rc.queue == 2 && rc.sport_base == 50000);
        CHECK(rc.cpu_base == 1 && rc.batch == 16 && rc.rate == 5000 && !strcmp(rc.server, "192.0.2.53") && !strcmp(rc.qfile, "q") && !rc.agent[0]);
        dq_cfg_default(&rc);
        char *rb[] = { "-s", "192.0.2.53", "-d", "q", "-b", "198.18.4.0/24" };
        CHECK(dq_parse_args(&rc, (int)(sizeof rb / sizeof rb[0]), rb, err, sizeof err) == 0);
        dq_cfg_take_host(&rc, &ac);
        CHECK(rc.srcpfx.on && !rc.bind[0]);   /* a -b prefix is the controller's share, not the agent's -b ADDR */
    }
#ifdef __FreeBSD__
    {   /* netmap on the interface that carries the control connection is refused: a socket on 127.0.0.1 is on lo0 */
        dq_cfg_t nc;
        dq_cfg_default(&nc);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_port = htons(9);
        sa.sin_addr.s_addr = htonl(0x7f000001);
        CHECK(s >= 0 && connect(s, (struct sockaddr *)&sa, sizeof sa) == 0);
        snprintf(nc.iface, sizeof nc.iface, "lo0");
        nc.io = DQ_IO_NETMAP;
        CHECK(dq_ctl_over_netmap(&nc, s));
        nc.io = DQ_IO_AUTO;
        CHECK(dq_ctl_over_netmap(&nc, s));
        nc.io = DQ_IO_SENDTO;
        CHECK(!dq_ctl_over_netmap(&nc, s));
        nc.io = DQ_IO_NETMAP;
        snprintf(nc.iface, sizeof nc.iface, "nosuch9");
        CHECK(!dq_ctl_over_netmap(&nc, s));
        nc.iface[0] = '\0';
        CHECK(!dq_ctl_over_netmap(&nc, s));
        if (s >= 0) close(s);
        snprintf(nc.iface, sizeof nc.iface, "lo0");
        CHECK(!dq_ctl_over_netmap(&nc, -1));   /* getsockname fails */
    }
#endif
    dq_cfg_default(&c);
    snprintf(c.agent, sizeof c.agent, "[::1]:5301");
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    snprintf(c.agents, sizeof c.agents, "h:1");
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);   /* both */
    c.agent[0] = 0;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);   /* no queries */
    snprintf(c.qfile, sizeof c.qfile, "q");
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    snprintf(c.agents, sizeof c.agents, "h1:5301,[::1]:5302");
    CHECK(dq_cfg_check(&c, err, sizeof err) == 0);
    snprintf(c.agents, sizeof c.agents, "h1:5301,noport");
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    c.agents[0] = 0;
    c.no_local = true;
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    c.no_local = false;
    snprintf(c.agent_key, sizeof c.agent_key, "k");
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
    dq_cfg_default(&c);
    char list[300] = "h0:1";
    for (int i = 1; i < DQ_MAXAGENTS + 1; i++) strcat(list, ",h:1");
    snprintf(c.agents, sizeof c.agents, "%s", list);
    snprintf(c.qfile, sizeof c.qfile, "q");
    CHECK(dq_cfg_check(&c, err, sizeof err) < 0);
}

static void test_result_msgs(void) {
    dq_report_t r, r2;
    memset(&r, 0, sizeof r);
    dq_hist_init(&r.h);
    for (uint64_t v = 1; v <= 5000; v++) dq_hist_add(&r.h, v * 997);
    r.c.sent = 6000;
    r.c.completed = 5000;
    r.c.lost = 1000;
    r.c.rcode[0] = 4000;
    r.c.rcode[3] = 1000;
    r.c.recv_bytes = 123456;
    r.c.truncated = 700;
    r.run_s = 1.5;
    r.threads = 2;
    r.sockets = 1;
    r.io_name = "netmap";
    dq_msgb_t b;
    CHECK(dq_msgb_init(&b, "RESULT") && dq_result_put(&b, &r) == 0);
    char *copy = malloc(b.len + 1);
    memcpy(copy, b.p + 4, b.len - 4);
    dq_msg_t m;
    char err[100];
    CHECK(dq_msg_parse(copy, b.len - 4, &m, err, sizeof err) == 0 && !strcmp(m.verb, "RESULT"));
    CHECK(dq_result_get(&m, &r2, err, sizeof err) == 0);
    CHECK(r2.c.sent == 6000 && r2.c.completed == 5000 && r2.c.rcode[3] == 1000 && r2.c.truncated == 700 && r2.threads == 2 && !strcmp(r2.io_name, "netmap") && r2.run_s == 1.5);
    /* an agent built before the truncated field: the field is absent, read as 0 */
    {
        dq_msg_t mo = m;
        unsigned w = 0;
        for (unsigned k = 0; k < mo.n; k++)
            if (strcmp(mo.k[k], "truncated")) { mo.k[w] = mo.k[k]; mo.v[w] = mo.v[k]; w++; }
        CHECK(w == m.n - 1);
        mo.n = w;
        CHECK(dq_result_get(&mo, &r2, err, sizeof err) == 0 && r2.c.truncated == 0 && r2.c.completed == 5000);
    }
    CHECK(r2.h.count == 5000 && r2.h.min_ns == r.h.min_ns && r2.h.max_ns == r.h.max_ns && r2.h.sum_ns == r.h.sum_ns &&
          !memcmp(r2.h.b, r.h.b, sizeof r.h.b));   /* exact */
    CHECK(dq_hist_pct(&r2.h, 99) == dq_hist_pct(&r.h, 99));
    /* tampering: each of these must be refused */
    struct { const char *key, *val; } tam[] = {
        { "completed", "6001" }, { "lost", "6001" }, { "rc", "1,2,3" }, { "rc", "4000,0,0,1000,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0" }, { "hcount", "4999" },
        { "hb", "5:1,3:2" }, { "hb", "5000:1" }, { "hb", "x" }, { "hb", "1:2," }, { "sent", "-1" }, { "hmin", "999999999" },
        { "io", "an-io-path-name-that-is-far-too-long" }, { "run_ns", "99999999999999999999" }, { "truncated", "5001" }, { "truncated", "x" },
    };
    for (size_t i = 0; i < sizeof tam / sizeof tam[0]; i++) {
        dq_msg_t m2 = m;
        for (unsigned k = 0; k < m2.n; k++)
            if (!strcmp(m2.k[k], tam[i].key)) m2.v[k] = (char *)tam[i].val;
        CHECK(dq_result_get(&m2, &r2, err, sizeof err) == -1);
    }
    /* tools#2: the I/O path name is printed by the controller: only [a-z0-9_-] is taken */
    const char *bad_io[] = { "net\033[2Jmap", "NETMAP", "net map", "x\177", "" };
    for (size_t i = 0; i < sizeof bad_io / sizeof bad_io[0]; i++) {
        dq_msg_t m2 = m;
        for (unsigned k = 0; k < m2.n; k++)
            if (!strcmp(m2.k[k], "io")) m2.v[k] = (char *)bad_io[i];
        CHECK(dq_result_get(&m2, &r2, err, sizeof err) == -1 && strstr(err, "I/O path"));
    }
    /* tools#1: a sum of ns or octets (hsum, sent_bytes, recv_bytes, t_conn_sum) takes any 64-bit value: 2^58 is reached in a long run */
    {
        dq_msg_t m2 = m;
        for (unsigned k = 0; k < m2.n; k++) {
            if (!strcmp(m2.k[k], "hsum")) m2.v[k] = (char *)"288230376151711745";          /* 2^58 + 1 */
            if (!strcmp(m2.k[k], "sent_bytes")) m2.v[k] = (char *)"18446744073709551615";  /* UINT64_MAX */
            if (!strcmp(m2.k[k], "recv_bytes")) m2.v[k] = (char *)"9223372036854775808";
        }
        CHECK(m2.n + 2 <= DQ_MSG_MAXKV);
        m2.k[m2.n] = (char *)"tcp"; m2.v[m2.n++] = (char *)"1";
        m2.k[m2.n] = (char *)"t_conn_sum"; m2.v[m2.n++] = (char *)"1000000000000000000";
        int g = dq_result_get(&m2, &r2, err, sizeof err);
        if (g) fprintf(stderr, "result with large sums: %s\n", err);
        CHECK(g == 0 && r2.h.sum_ns == ((uint64_t)1 << 58) + 1 && r2.c.sent_bytes == UINT64_MAX && r2.c.recv_bytes == ((uint64_t)1 << 63) &&
              r2.c.conn_sum_ns == 1000000000000000000ULL && r2.tcp);
        for (unsigned k = 0; k < m2.n; k++)
            if (!strcmp(m2.k[k], "hsum")) m2.v[k] = (char *)"18446744073709551616";   /* UINT64_MAX + 1 */
        CHECK(dq_result_get(&m2, &r2, err, sizeof err) == -1);
        for (unsigned k = 0; k < m2.n; k++) {
            if (!strcmp(m2.k[k], "hsum")) m2.v[k] = (char *)"5";
            if (!strcmp(m2.k[k], "sent")) m2.v[k] = (char *)"288230376151711745";       /* a count stays at most 2^58 */
        }
        CHECK(dq_result_get(&m2, &r2, err, sizeof err) == -1);
    }
    {
        char t3[128];
        uint64_t u = 0;
        snprintf(t3, sizeof t3, "X\nn=18446744073709551615\nb=18446744073709551616\nc=288230376151711745\n");
        dq_msg_t mn;
        CHECK(dq_msg_parse(t3, strlen(t3), &mn, err, sizeof err) == 0);
        CHECK(dq_msg_sum(&mn, "n", &u) && u == UINT64_MAX && !dq_msg_sum(&mn, "b", &u) && !dq_msg_sum(&mn, "none", &u));
        CHECK(dq_msg_sum(&mn, "c", &u) && u == ((uint64_t)1 << 58) + 1 && !dq_msg_u64(&mn, "c", &u));
        /* the controller adds such sums saturating */
        CHECK(dq_sat_add(UINT64_MAX - 1, 5) == UINT64_MAX && dq_sat_add(2, 3) == 5 && dq_sat_add(UINT64_MAX, 0) == UINT64_MAX);
        dq_counts_t ca, cb;
        memset(&ca, 0, sizeof ca);
        memset(&cb, 0, sizeof cb);
        ca.sent_bytes = ca.recv_bytes = ca.conn_sum_ns = UINT64_MAX - 1;
        cb.sent_bytes = cb.recv_bytes = cb.conn_sum_ns = 7;
        ca.sent = 1; cb.sent = 2;
        dq_counts_add(&ca, &cb);
        CHECK(ca.sent_bytes == UINT64_MAX && ca.recv_bytes == UINT64_MAX && ca.conn_sum_ns == UINT64_MAX && ca.sent == 3);
        dq_hist_t ha, hb2;
        dq_hist_init(&ha);
        dq_hist_init(&hb2);
        ha.sum_ns = UINT64_MAX - 2;
        hb2.sum_ns = 10;
        dq_hist_merge(&ha, &hb2);
        CHECK(ha.sum_ns == UINT64_MAX);
    }
    dq_msg_t m3 = m;
    m3.n--;   /* the last field (hb) is missing */
    CHECK(dq_result_get(&m3, &r2, err, sizeof err) == -1);
    free(copy);
    dq_msgb_free(&b);
    /* an empty histogram */
    dq_hist_init(&r.h);
    r.c.completed = 0;
    r.c.truncated = 0;   /* (never more than completed) */
    r.c.rcode[0] = r.c.rcode[3] = 0;
    CHECK(dq_msgb_init(&b, "RESULT") && dq_result_put(&b, &r) == 0);
    copy = malloc(b.len + 1);
    memcpy(copy, b.p + 4, b.len - 4);
    CHECK(dq_msg_parse(copy, b.len - 4, &m, err, sizeof err) == 0);
    int gr = dq_result_get(&m, &r2, err, sizeof err);
    if (gr) fprintf(stderr, "result: %s\n", err);
    CHECK(gr == 0 && r2.h.count == 0 && r2.h.min_ns == UINT64_MAX);
    free(copy);
    dq_msgb_free(&b);
    /* the histogram text */
    dq_hist_t h, h2;
    dq_hist_init(&h);
    dq_hist_init(&h2);
    char *txt = malloc(DQ_HBUCKETS * 24);
    dq_hist_add(&h, 5);
    dq_hist_add(&h, 5);
    dq_hist_add(&h, UINT64_MAX / 2);
    CHECK(dq_hist_encode(&h, txt, DQ_HBUCKETS * 24) > 0 && dq_hist_decode(&h2, txt) && h2.count == 3 && !memcmp(h.b, h2.b, sizeof h.b));
    CHECK(dq_hist_encode(&h, txt, 4) == (size_t)-1);
    free(txt);
}

/* ---------------------------------------------------------------- DNS over TCP (RFC 7766, RFC 1035 4.2.2) */
/* a stream of messages (a header-sized answer, a longer one, a length of 0, a message shorter than a header) in the chunks of every size: the same messages */
static size_t tcp_stream(uint8_t *out) {
    static const uint8_t m1[12] = { 0x12, 0x34, 0x81, 0x80, 0, 1 }, m2[100] = { 0x56, 0x78, 0x81, 0x80 }, m4[5] = { 1, 2, 3, 4, 5 };
    size_t n = 0;
    out[n++] = 0; out[n++] = 12; memcpy(out + n, m1, 12); n += 12;
    out[n++] = 0; out[n++] = 100; memcpy(out + n, m2, 100); n += 100;
    out[n++] = 0; out[n++] = 0;
    out[n++] = 0; out[n++] = 5; memcpy(out + n, m4, 5); n += 5;
    return n;
}

static void tcp_feed(const uint8_t *s, size_t n, size_t chunk, unsigned *nmsg, size_t lens[8]) {
    dq_tcp_rx_t rx;
    dq_tcp_rx_init(&rx);
    *nmsg = 0;
    for (size_t off = 0; off < n; ) {
        size_t c = n - off < chunk ? n - off : chunk, av;
        uint8_t *sp = dq_tcp_rx_space(&rx, &av);
        CHECK(sp != NULL && av >= DQ_TCP_READ);
        memcpy(sp, s + off, c);
        dq_tcp_rx_commit(&rx, c);
        off += c;
        const uint8_t *m;
        size_t ml;
        while (dq_tcp_rx_next(&rx, &m, &ml)) {
            if (*nmsg < 8) lens[*nmsg] = ml;
            if (ml == 100) CHECK(m[0] == 0x56 && m[1] == 0x78);
            (*nmsg)++;
        }
    }
    CHECK(!dq_tcp_rx_partial(&rx));
    dq_tcp_rx_free(&rx);
}

typedef struct { dq_sock_t s; atomic_bool stop; unsigned close_after; } tcp_refl_arg_t;

static void *tcp_refl_thread(void *p) {
    tcp_refl_arg_t *a = p;
    dq_reflect_tcp_loop(a->s, &a->stop, a->close_after);
    return NULL;
}

/* what the worker keeps for the connections: the queries outstanding on each channel (inflight), and the drop it is called back with */
typedef struct { dq_chan_t ch[8]; unsigned dropped[8], ndrops; } tcp_world_t;

static void tw_drop(void *ctx, unsigned chan) {
    tcp_world_t *w = ctx;
    w->dropped[chan] += w->ch[chan].inflight;
    w->ch[chan].inflight = 0;
    w->ndrops++;
}

/* sends n queries on chan the way the worker does: the slots are counted after the send */
static int tw_send(tcp_world_t *w, dq_io_t *io, unsigned chan, const dq_tx_t *tx, unsigned n) {
    int r = dq_io_tcp.send(io, chan, tx, n);
    if (r > 0) w->ch[chan].inflight += (unsigned)r;
    return r;
}

static int tw_recv(tcp_world_t *w, dq_io_t *io, dq_rx_t *rx, unsigned max, unsigned wait_us) {
    int g = dq_io_tcp.recv(io, rx, max, wait_us);
    for (int i = 0; i < g; i++) if (w->ch[rx[i].chan].inflight) w->ch[rx[i].chan].inflight--;
    return g;
}

static void run_tcp_io(bool keep, unsigned close_after) {
    tcp_refl_arg_t ra;
    char err[200];
    int port;
    ra.close_after = close_after;
    atomic_init(&ra.stop, false);
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ra.s, &port, err, sizeof err) == 0);
    int nodelay = 0;
    socklen_t ndl = sizeof nodelay;
    CHECK(getsockopt(ra.s, IPPROTO_TCP, TCP_NODELAY, &nodelay, &ndl) == 0 && nodelay != 0);   /* the answers to pipelined queries are not held back (Nagle) */
    pthread_t th;
    pthread_create(&th, NULL, tcp_refl_thread, &ra);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.batch = 16;
    c.qo.tcp = true;
    c.qo.keepopen = keep;
    c.pipeline = 8;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    tcp_world_t w;
    memset(&w, 0, sizeof w);
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 2, err, sizeof err) == 0);
    if (io) {
        dq_io_tcp.bind(io, w.ch, tw_drop, &w);
        uint8_t pk[8][40];
        dq_tx_t tx[8];
        for (int i = 0; i < 8; i++) {
            memset(pk[i], 0, sizeof pk[i]);
            pk[i][1] = (uint8_t)(i + 1);
            pk[i][5] = 1;
            tx[i].buf = pk[i];
            tx[i].len = 40;
        }
        dq_rx_t rx[16];
        unsigned got = 0;
        dq_counts_t cn;
        memset(&cn, 0, sizeof cn);
        CHECK(dq_io_tcp.pick(io, 1) == 1 && dq_io_tcp.pick(io, 0) == 0);
        if (close_after) {   /* the reflector closes the connection after 3 answers: of 5 queries on it, 2 are never answered, and the worker is told */
            CHECK(tw_send(&w, io, 1, tx, 5) == 5);
            for (int tries = 0; tries < 200 && got < 3; tries++) { int g = tw_recv(&w, io, rx, 16, 50000); got += g > 0 ? (unsigned)g : 0; }
            CHECK(got == 3);
            int pc = -1;
            for (int tries = 0; tries < 400 && pc != 1; tries++) {   /* (the close is read, the connect is made: both in recv) */
                tw_recv(&w, io, rx, 16, 20000);
                dq_counts_t t2;
                memset(&t2, 0, sizeof t2);
                dq_io_tcp.stats(io, &t2);
                cn.server_closes += t2.server_closes;
                cn.connects += t2.connects;
                pc = cn.server_closes ? dq_io_tcp.pick(io, 1) : -1;
            }
            CHECK(pc == 1 && cn.server_closes >= 1);
            CHECK(w.dropped[1] == 2 && w.ch[1].inflight == 0 && w.dropped[0] == 0);   /* the two that were lost are given up at once, nothing else */
            CHECK(tw_send(&w, io, 1, tx, 1) == 1);
            got = 0;
            for (int tries = 0; tries < 200 && got < 1; tries++) { int g = tw_recv(&w, io, rx, 16, 50000); got += g > 0 ? (unsigned)g : 0; }
            CHECK(got == 1);
        } else {
            unsigned want;
            if (keep) {
                CHECK(tw_send(&w, io, 1, tx, 8) == 8);   /* the whole pipeline in one write */
                CHECK(tw_send(&w, io, 1, tx, 1) == 0);   /* ... and no room for a ninth */
                CHECK(tw_send(&w, io, 0, tx, 2) == 2);
                want = 10;
            } else {
                CHECK(tw_send(&w, io, 1, tx, 8) == 1);   /* one query per connection */
                CHECK(tw_send(&w, io, 1, tx, 1) == 0);
                CHECK(tw_send(&w, io, 0, tx, 2) == 1);
                want = 2;
            }
            for (int tries = 0; tries < 200 && got < want; tries++) {
                int g = tw_recv(&w, io, rx, 16, 50000);
                CHECK(g >= 0);
                for (int i = 0; i < g; i++) CHECK(rx[i].len == 40 && rx[i].wire == 0 && (rx[i].buf[2] & 0x80) && rx[i].buf[1] >= 1 && rx[i].buf[1] <= 8 && rx[i].chan < 2);
                got += g > 0 ? (unsigned)g : 0;
            }
            CHECK(got == want);
            if (keep) {   /* an answer longer than DQ_RXMAX: its first DQ_RXMAX octets are kept, wire says how long it was */
                static uint8_t big[6000];
                memset(big, 0, sizeof big);
                big[1] = 99;
                big[5] = 1;
                dq_tx_t bt = { big, sizeof big };
                CHECK(tw_send(&w, io, 0, &bt, 1) == 1);
                got = 0;
                for (int tries = 0; tries < 200 && got < 1; tries++) {
                    int g = tw_recv(&w, io, rx, 16, 50000);
                    for (int i = 0; i < g; i++) CHECK(rx[i].len == DQ_RXMAX && rx[i].wire == 6000 && rx[i].buf[1] == 99 && (rx[i].buf[2] & 0x80));
                    got += g > 0 ? (unsigned)g : 0;
                }
                CHECK(got == 1);
            }
            if (!keep) {   /* each connection is closed after its answer and made again */
                for (int tries = 0; tries < 200 && cn.connects < 2; tries++) {
                    tw_recv(&w, io, rx, 16, 20000);
                    dq_counts_t t2;
                    memset(&t2, 0, sizeof t2);
                    dq_io_tcp.stats(io, &t2);
                    cn.connects += t2.connects;
                }
                CHECK(cn.connects >= 2);
            }
            CHECK(w.ndrops == (keep ? 0u : w.ndrops) && w.dropped[0] == 0 && w.dropped[1] == 0);   /* nothing was lost with a connection */
        }
        dq_io_tcp.close(io);
    }
    atomic_store(&ra.stop, true);
    pthread_join(th, NULL);
    close(ra.s);
}

/* one query per connection, more answers ready than one call takes (-B): the answers of the backlog end their connection too (a second query must not go on it) */
static void run_tcp_backlog(void) {
    tcp_refl_arg_t ra;
    char err[200];
    int port;
    ra.close_after = 0;
    atomic_init(&ra.stop, false);
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ra.s, &port, err, sizeof err) == 0);
    pthread_t th;
    pthread_create(&th, NULL, tcp_refl_thread, &ra);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.batch = 2;
    c.qo.tcp = true;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    tcp_world_t w;
    memset(&w, 0, sizeof w);
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 6, err, sizeof err) == 0);
    if (io) {
        dq_io_tcp.bind(io, w.ch, tw_drop, &w);
        uint8_t pk[40];
        memset(pk, 0, sizeof pk);
        pk[5] = 1;
        dq_tx_t tx = { pk, 40 };
        for (unsigned i = 0; i < 6; i++) { pk[1] = (uint8_t)(i + 1); CHECK(tw_send(&w, io, i, &tx, 1) == 1); }
        usleep(100000);   /* (all six answers are on their sockets: a call takes two) */
        dq_rx_t rx[2];
        unsigned got = 0, ready_after = 0;
        for (int tries = 0; tries < 50 && got < 6; tries++) {
            int g = tw_recv(&w, io, rx, 2, 20000);
            for (int i = 0; i < g; i++) {
                /* the channel of an answer taken is not offered a query on the connection it came on: the connection is closed (a new one is not up yet) */
                if (dq_io_tcp.pick(io, rx[i].chan) == (int)rx[i].chan) ready_after++;
            }
            got += g > 0 ? (unsigned)g : 0;
        }
        CHECK(got == 6);
        CHECK(ready_after == 0);
        dq_io_tcp.close(io);
    }
    atomic_store(&ra.stop, true);
    pthread_join(th, NULL);
    close(ra.s);
}

/* a server that accepts and closes at once: the client does not reconnect as fast as it can (the wait of a failure doubles) */
static void *tcp_accept_close_thread(void *p) {
    tcp_refl_arg_t *a = p;
    while (!atomic_load(&a->stop)) {
        struct timeval tv = { 0, 5000 };
        fd_set fs;
        FD_ZERO(&fs);
        FD_SET(a->s, &fs);
        if (select(a->s + 1, &fs, NULL, NULL, &tv) > 0) {
            int s = accept(a->s, NULL, NULL);
            if (s >= 0) { a->close_after++; close(s); }   /* (close_after counts the accepts here) */
        }
    }
    return NULL;
}

static void run_tcp_storm(void) {
    tcp_refl_arg_t ra;
    char err[200];
    int port;
    ra.close_after = 0;
    atomic_init(&ra.stop, false);
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ra.s, &port, err, sizeof err) == 0);
    pthread_t th;
    pthread_create(&th, NULL, tcp_accept_close_thread, &ra);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.qo.tcp = true;
    c.qo.keepopen = true;
    c.timeout = 5;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    tcp_world_t w;
    memset(&w, 0, sizeof w);
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 1, err, sizeof err) == 0);
    if (io) {
        dq_io_tcp.bind(io, w.ch, tw_drop, &w);
        dq_rx_t rx[4];
        dq_counts_t cn;
        memset(&cn, 0, sizeof cn);
        for (int i = 0; i < 40; i++) {   /* 400 ms */
            tw_recv(&w, io, rx, 4, 10000);
            usleep(1000);
        }
        dq_io_tcp.stats(io, &cn);
        /* with waits of 5, 10, 20, 40, 80, 160 ms about seven connections fit in 400 ms; without them there would be hundreds */
        CHECK(cn.connects + 1 <= 12);
        dq_io_tcp.close(io);
    }
    atomic_store(&ra.stop, true);
    pthread_join(th, NULL);
    close(ra.s);
}

/* a call that is full: the connection after that which filled it is the first of the next one, so that a full pipeline on one connection does not hold up the answers of the others */
static void run_tcp_fair(void) {
    dq_sock_t ls, as[3];
    char err[200];
    int port;
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ls, &port, err, sizeof err) == 0);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.batch = 1;
    c.qo.tcp = c.qo.keepopen = true;
    c.pipeline = 8;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    tcp_world_t w;
    memset(&w, 0, sizeof w);
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 3, err, sizeof err) == 0);
    if (io) {
        dq_io_tcp.bind(io, w.ch, tw_drop, &w);
        uint8_t pk[8][12];
        dq_tx_t tx[8];
        memset(pk, 0, sizeof pk);
        for (int i = 0; i < 8; i++) tx[i] = (dq_tx_t){ pk[i], 12 };
        for (unsigned i = 0; i < 3; i++) {   /* the ID says which channel a connection of the listener is */
            for (int k = 0; k < 8; k++) pk[k][0] = (uint8_t)i;
            CHECK(tw_send(&w, io, i, tx, i ? 1 : 8) == (i ? 1 : 8));
        }
        for (int i = 0; i < 3; i++) as[i] = DQ_BADSOCK;
        uint8_t b[8 * 14];
        for (int i = 0; i < 3; i++) {
            fd_set f;
            struct timeval tv = { 5, 0 };
            FD_ZERO(&f);
            FD_SET(ls, &f);
            CHECK(select(ls + 1, &f, NULL, NULL, &tv) == 1);
            int s = accept(ls, NULL, NULL);
            CHECK(s >= 0);
            if (s < 0) continue;
            fcntl(s, F_SETFL, 0);   /* (it may have the O_NONBLOCK of the listener) */
            CHECK(recv(s, b, 14, MSG_WAITALL) == 14 && b[2] < 3 && as[b[2] % 3] == DQ_BADSOCK);
            as[b[2] % 3] = s;
        }
        for (int i = 2; i >= 0; i--) {   /* the answers, those of channel 0 last: when they are there, the others are */
            size_t n = i ? 14 : sizeof b;
            memset(b, 0, sizeof b);
            for (size_t k = 0; k < n; k += 14) { b[k + 1] = 12; b[k + 4] = 0x80; }
            CHECK(send(as[i], b, n, 0) == (ssize_t)n);
        }
        usleep(50000);
        dq_rx_t rx[1];
        unsigned got = 0, at[3] = { 0, 0, 0 };
        for (int tries = 0; tries < 200 && got < 10; tries++)
            if (tw_recv(&w, io, rx, 1, 20000) == 1) { got++; if (!at[rx[0].chan]) at[rx[0].chan] = got; }
        CHECK(got == 10 && at[0] && at[1] && at[1] <= 3 && at[2] && at[2] <= 3);   /* (10 at the end of the pipeline of channel 0 when every call started with it) */
        dq_io_tcp.close(io);
        for (int i = 0; i < 3; i++) if (as[i] != DQ_BADSOCK) close(as[i]);
    }
    close(ls);
}

static void test_tcp(void) {
    uint8_t s[400];
    size_t n = tcp_stream(s), lens[8];
    unsigned nm;
    static const size_t chunks[] = { 1, 2, 3, 7, 13, 64, 400 };
    for (size_t i = 0; i < sizeof chunks / sizeof chunks[0]; i++) {
        tcp_feed(s, n, chunks[i], &nm, lens);
        CHECK(nm == 4 && lens[0] == 12 && lens[1] == 100 && lens[2] == 0 && lens[3] == 5);   /* a zero length and a short one come back as they are: the caller counts them */
    }
    /* an unfinished message is partial, and is whole when the rest comes */
    dq_tcp_rx_t rx;
    dq_tcp_rx_init(&rx);
    size_t av;
    uint8_t *sp = dq_tcp_rx_space(&rx, &av);
    CHECK(sp && !dq_tcp_rx_partial(&rx));
    sp[0] = 0; sp[1] = 20; memset(sp + 2, 7, 5);
    dq_tcp_rx_commit(&rx, 7);
    const uint8_t *m;
    size_t ml;
    CHECK(dq_tcp_rx_partial(&rx) && dq_tcp_rx_next(&rx, &m, &ml) == 0 && dq_tcp_rx_partial(&rx));
    sp = dq_tcp_rx_space(&rx, &av);
    memset(sp, 8, 15);
    dq_tcp_rx_commit(&rx, 15);
    CHECK(dq_tcp_rx_next(&rx, &m, &ml) == 1 && ml == 20 && m[0] == 7 && m[5] == 8 && !dq_tcp_rx_partial(&rx));
    /* the largest message, 65535 octets, in reads of 4096 */
    for (size_t off = 0, total = 2 + 65535; off < total; ) {
        sp = dq_tcp_rx_space(&rx, &av);
        CHECK(sp != NULL);
        size_t c = total - off < 4096 ? total - off : 4096;
        for (size_t k = 0; k < c; k++) sp[k] = off + k < 2 ? 0xFF : (uint8_t)((off + k) & 0xFF);
        dq_tcp_rx_commit(&rx, c);
        off += c;
        if (off < total) CHECK(dq_tcp_rx_next(&rx, &m, &ml) == 0);
    }
    CHECK(dq_tcp_rx_next(&rx, &m, &ml) == 1 && ml == 65535 && !dq_tcp_rx_partial(&rx));
    dq_tcp_rx_free(&rx);

    /* the options */
    dq_qopts_t o;
    char err[200];
    dq_qopts_default(&o);
    CHECK(!o.tcp && !o.keepopen);
    CHECK(dq_qopts_parse_tok(&o, "+tcp", err, sizeof err) == 0 && o.tcp);
    CHECK(dq_qopts_parse_tok(&o, "+notcp", err, sizeof err) == 0 && !o.tcp);
    CHECK(dq_qopts_parse_tok(&o, "+vc", err, sizeof err) == 0 && o.tcp);
    CHECK(dq_qopts_parse_tok(&o, "+keepopen", err, sizeof err) == 0 && o.keepopen);
    CHECK(dq_qopts_parse_tok(&o, "+tcp=1", err, sizeof err) < 0);
    dq_cfg_t c;
    char *good[] = { "-d", "q.txt", "+tcp", "+keepopen", "--pipeline", "16", "-c", "4000" };
    dq_cfg_default(&c);
    CHECK(dq_parse_args(&c, 8, good, err, sizeof err) == 0 && dq_cfg_check(&c, err, sizeof err) == 0 && c.qo.tcp && c.qo.keepopen && c.pipeline == 16 && c.sockets == 4000);
    char *bad1[] = { "-d", "q.txt", "+keepopen" };
    char *bad2[] = { "-d", "q.txt", "+tcp", "--pipeline", "4" };
    char *bad3[] = { "-d", "q.txt", "+tcp", "--io", "netmap" };
    char *bad9[] = { "-d", "q.txt", "+tcp", "--io", "mmsg" };
    char *bad4[] = { "-d", "q.txt", "+tcp", "--iface", "em0" };
    char *bad5[] = { "-d", "q.txt", "+tcp", "-b", "198.18.0.0/24", "--io", "netmap", "--iface", "em0" };
    char *bad6[] = { "-d", "q.txt", "+tcp", "--null-target=sink" };
    char *bad7[] = { "-d", "q.txt", "--reflect-close-after", "3" };
    char *bad8[] = { "-d", "q.txt", "+tcp", "--pipeline", "0" };
    char **bads[] = { bad1, bad2, bad3, bad4, bad5, bad6, bad7, bad8, bad9 };
    int nb[] = { 3, 5, 5, 5, 9, 4, 4, 5, 5 };
    for (size_t i = 0; i < sizeof bads / sizeof bads[0]; i++) {
        dq_cfg_default(&c);
        err[0] = '\0';
        CHECK(dq_parse_args(&c, nb[i], bads[i], err, sizeof err) < 0 || dq_cfg_check(&c, err, sizeof err) < 0);
        CHECK(err[0]);
    }
    /* +tcp is for the whole run: a query-file line may not change it */
    dq_cfg_default(&c);
    dq_qtab_t t;
    CHECK(dq_qtab_from_lines(&t, &c, "a.example.test A +tcp\n", 22, err, sizeof err) < 0 && strstr(err, "whole run"));
    CHECK(dq_qtab_from_lines(&t, &c, "a.example.test A +dnssec\n", 25, err, sizeof err) == 0);
    dq_qtab_free(&t);
    c.qo.tcp = true;   /* the run is TCP: a line that says +tcp too says nothing new */
    CHECK(dq_qtab_from_lines(&t, &c, "a.example.test A +tcp\n", 22, err, sizeof err) == 0);
    dq_qtab_free(&t);

    /* the connections: against the TCP reflector, one query per connection and kept open, and a reflector that closes after 3 answers */
    run_tcp_io(false, 0);
    run_tcp_io(true, 0);
    run_tcp_io(true, 3);
    run_tcp_backlog();
    run_tcp_fair();
    run_tcp_storm();
    /* nobody listens: the open says so */
    dq_sock_t ls;
    int port;
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ls, &port, err, sizeof err) == 0);
    dq_target_t tg;
    dq_cfg_default(&c);
    c.qo.tcp = true;
    c.timeout = 0.5;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    close(ls);
    dq_io_t *io = NULL;
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 2, err, sizeof err) < 0 && strstr(err, "cannot connect"));
}

/* ---------------------------------------------------------------- DNS over TLS (RFC 7858); the handshakes themselves: tests/run_dnsqps_tls_test.sh */
/* a command line (words apart by one space) with a query file: 0 = taken by the parser and the check */
static int tls_cfg(dq_cfg_t *c, const char *line, char *err, size_t errlen) {
    static char buf[1024];   /* (static: the checks look at strings copied out of it, not at it) */
    char *av[32];
    int n = 0;
    snprintf(buf, sizeof buf, "-d q.txt %s", line);
    for (char *p = strtok(buf, " "); p && n < 32; p = strtok(NULL, " ")) av[n++] = p;
    dq_cfg_default(c);
    err[0] = '\0';
    return dq_parse_args(c, n, av, err, errlen) < 0 ? -1 : dq_cfg_check(c, err, errlen);
}

/* dq_close.h: the kept sockets, the oldest closed for a new one, and the end: at once when the peers have closed, bounded when one never does or never stops sending */
static void test_closing(void) {
    dq_sock_t mem[4];
    dq_closing_t k;
    int sv[6][2];
    char b[8];
    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < 6; i++) CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv[i]) == 0);
    dq_closing_init(&k, mem, 4);
    k.keep = 3;
    for (int i = 0; i < 3; i++) dq_closing_add(&k, sv[i][0]);
    CHECK(k.n == 3 && recv(sv[0][1], b, sizeof b, 0) == 0);                                              /* our direction is closed ... */
    CHECK(send(sv[0][1], "bye", 3, 0) == 3);                                                             /* ... and what the peer sends is still taken */
    dq_closing_add(&k, sv[3][0]);                                                                        /* the oldest goes */
    CHECK(k.n == 3 && send(sv[0][1], "x", 1, 0) < 0 && send(sv[1][1], "x", 1, 0) == 1);
    for (int i = 1; i < 4; i++) close(sv[i][1]);
    uint64_t t0 = dq_now_ns();
    dq_closing_end(&k, t0 + 20000000000u);
    CHECK(k.n == 0 && dq_now_ns() - t0 < 10000000000u);                                                  /* (the peers are gone: no wait to speak of) */
    dq_closing_add(&k, sv[4][0]);
    dq_closing_add(&k, sv[5][0]);
    close(sv[4][1]);
    t0 = dq_now_ns();
    dq_closing_end(&k, t0 + 100000000);                                                                  /* one never closes */
    CHECK(k.n == 0 && dq_now_ns() - t0 >= 100000000 && send(sv[5][1], "x", 1, 0) < 0);
    close(sv[0][1]);
    close(sv[5][1]);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv[0]) == 0);
    k.keep = 0;
    dq_closing_add(&k, sv[0][0]);                                                                        /* no room: closed at once */
    CHECK(k.n == 0 && send(sv[0][1], "x", 1, 0) < 0);
    close(sv[0][1]);
}

/* the source ports of this host run out: said to be this host's trouble, counted, and told before it happens */
static void test_tcp_ports(void) {
    tcp_refl_arg_t ra;
    char err[400], why[320];
    int port;
    ra.close_after = 0;
    atomic_init(&ra.stop, false);
    CHECK(dq_reflect_tcp_socket("127.0.0.1", 0, &ra.s, &port, err, sizeof err) == 0);
    pthread_t th;
    pthread_create(&th, NULL, tcp_refl_thread, &ra);
    dq_cfg_t c;
    dq_cfg_default(&c);
    c.batch = 16;
    c.qo.tcp = true;
    c.threads = 1;
    c.timeout = 0.3;
    dq_target_t tg;
    CHECK(dq_target_resolve(&tg, &c, "127.0.0.1", port, err, sizeof err) == 0);
    dq_io_t *io = NULL;
    dq_test_connect_errno = EADDRNOTAVAIL;
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 1, err, sizeof err) < 0 && strstr(err, "cannot connect") && strstr(err, "this host's trouble"));
    CHECK(strstr(err, "no source port is free"));
    static const struct { int e; const char *say; } hints[] = { { EPERM, "packet filter" }, { EACCES, "packet filter" }, { ENOBUFS, "no buffer" }, { EMFILE, "no descriptor" } };
    c.timeout = 0.1;
    for (size_t i = 0; i < sizeof hints / sizeof hints[0]; i++) {
        dq_test_connect_errno = hints[i].e;
        CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 1, err, sizeof err) < 0 && strstr(err, "this host's trouble") && strstr(err, hints[i].say) && !strstr(err, "source port"));
    }
    dq_test_connect_errno = 0;
    c.timeout = 5;
    dq_test_ports = 8;   /* half of them: 4 connections */
    CHECK(dq_tcp_port_rate(&tg.dst) == 0);
    dq_test_ports = 600;
    CHECK(dq_tcp_port_rate(&tg.dst) == 10);
    dq_test_ports = 8;
    tcp_world_t w;
    memset(&w, 0, sizeof w);
    CHECK(dq_io_tcp.open(&io, &c, &tg, 0, 1, err, sizeof err) == 0);
    if (io) {
        dq_io_tcp.bind(io, w.ch, tw_drop, &w);
        uint8_t pk[40] = { 0, 1, 0, 0, 0, 1 };
        dq_tx_t tx = { pk, sizeof pk };
        dq_rx_t rx[16];
        dq_counts_t cn;
        for (int n = 1; n <= 5; n++) {   /* a connection each */
            memset(&cn, 0, sizeof cn);
            int got = 0;
            for (int tries = 0; tries < 400 && dq_io_tcp.pick(io, 0) != 0; tries++) tw_recv(&w, io, rx, 16, 20000);
            if (n == 5) dq_test_connect_errno = EADDRNOTAVAIL;   /* (the one after it cannot be made) */
            CHECK(tw_send(&w, io, 0, &tx, 1) == 1);
            for (int tries = 0; tries < 400 && got < 1; tries++) { int g = tw_recv(&w, io, rx, 16, 20000); got += g > 0 ? g : 0; }
            CHECK(got == 1);
            if (n < 5) dq_io_tcp.stats(io, &cn);
            CHECK(cn.ports_short == (n == 4) && cn.local_errors == 0);
        }
        dq_io_tcp.why(io, why, sizeof why);
        CHECK(why[0] == '\0');
        for (int tries = 0; tries < 400 && !why[0]; tries++) { tw_recv(&w, io, rx, 16, 1000); dq_io_tcp.why(io, why, sizeof why); }
        memset(&cn, 0, sizeof cn);
        dq_io_tcp.stats(io, &cn);
        CHECK(strstr(why, "this host's trouble") && cn.local_errors >= 1 && cn.local_errors == cn.connect_fails);
        dq_io_tcp.finish(io, dq_now_ns() + 1000000000);   /* (plain TCP: nothing to wait for) */
        dq_io_tcp.close(io);
    }
    dq_test_connect_errno = 0;
    dq_test_ports = 0;
    c.qo.keepopen = true;
    unsigned ports = 0;
    double wait_s = 0;
    if (dq_port_room(&tg.dst, &ports, &wait_s)) CHECK(ports > 0 && wait_s > 0);
    memset(&tg.dst, 0, sizeof tg.dst);
    tg.dst.ss_family = AF_INET6;   /* (the unspecified address is as good as one of this host) */
    dq_port_room(&tg.dst, &ports, &wait_s);
    CHECK(dq_sock_local_trouble(EADDRNOTAVAIL) && dq_sock_local_trouble(EMFILE) && !dq_sock_local_trouble(ECONNREFUSED) && !dq_sock_local_trouble(ETIMEDOUT) && !dq_sock_local_trouble(0));
    atomic_store(&ra.stop, true);
    pthread_join(th, NULL);
    close(ra.s);
}

static void test_tls_opts(void) {
    dq_cfg_t c;
    char err[320];
    static const char *const same[] = { "--tls", "+tls", "--proto tls", "--proto=tls", "--proto tcp --tls" };
    for (size_t i = 0; i < sizeof same / sizeof same[0]; i++)
        CHECK(tls_cfg(&c, same[i], err, sizeof err) == 0 && c.qo.tls && c.qo.tcp && c.port == 853 && c.qo.edns && c.qo.padding == 128 && !c.tls_insecure && !c.tls_no_resume);
    /* the port: 853 only when none is given, and never 53 (RFC 7858 3.1) */
    CHECK(tls_cfg(&c, "", err, sizeof err) == 0 && !c.qo.tls && !c.qo.tcp && c.port == 53 && c.qo.padding == 0 && !c.qo.edns);
    CHECK(tls_cfg(&c, "--proto tcp", err, sizeof err) == 0 && !c.qo.tls && c.qo.tcp && c.port == 53);
    CHECK(tls_cfg(&c, "--tls --proto udp", err, sizeof err) == 0 && !c.qo.tls && !c.qo.tcp && c.port == 53);
    CHECK(tls_cfg(&c, "--tls +notls", err, sizeof err) == 0 && !c.qo.tls && c.port == 53);
    CHECK(tls_cfg(&c, "--tls -p 8853", err, sizeof err) == 0 && c.port == 8853);
    CHECK(tls_cfg(&c, "-p 853 --tls", err, sizeof err) == 0 && c.port == 853);
    CHECK(tls_cfg(&c, "--tls -p 53", err, sizeof err) < 0 && strstr(err, "port 53"));
    /* the padding: 128, unless the options say otherwise */
    CHECK(tls_cfg(&c, "--tls +nopadding", err, sizeof err) == 0 && c.qo.padding == 0 && !c.qo.edns);
    CHECK(tls_cfg(&c, "--tls +padding=468", err, sizeof err) == 0 && c.qo.padding == 468 && c.qo.edns);
    CHECK(tls_cfg(&c, "--tls +noedns", err, sizeof err) == 0 && !c.qo.edns);
    CHECK(tls_cfg(&c, "--tls +noedns +dnssec", err, sizeof err) == 0 && c.qo.edns && c.qo.padding == 128);
    /* the certificate, the versions, the sessions, the queries of a connection */
    CHECK(tls_cfg(&c, "--tls --tls-ca ca.pem --tls-sni dns.example.test --tls-min 1.3 --no-tls-resume", err, sizeof err) == 0 && !strcmp(c.tls_ca, "ca.pem") && !strcmp(c.tls_sni, "dns.example.test") &&
          c.tls_min == 13 && c.tls_no_resume);
    CHECK(tls_cfg(&c, "--tls --tls-insecure --tls-min=1.2 --no-tls-resume --tls-resume", err, sizeof err) == 0 && c.tls_insecure && c.tls_min == 12 && !c.tls_no_resume);
    CHECK(tls_cfg(&c, "--tls +keepopen --pipeline 8 --queries-per-conn 100", err, sizeof err) == 0 && c.pipeline == 8 && c.queries_per_conn == 100);
    CHECK(tls_cfg(&c, "+tcp +keepopen --queries-per-conn 0", err, sizeof err) == 0 && c.queries_per_conn == 0);
    /* the sockets of ended connections are kept where connections end as a matter of course, and only over TLS */
    CHECK(tls_cfg(&c, "--tls -c 10", err, sizeof err) == 0 && dq_tcp_old_socks(&c) == 74);
    CHECK(tls_cfg(&c, "--tls -c 10 +keepopen --queries-per-conn 5", err, sizeof err) == 0 && dq_tcp_old_socks(&c) == 74);
    CHECK(tls_cfg(&c, "--tls -c 10 +keepopen", err, sizeof err) == 0 && dq_tcp_old_socks(&c) == 0);
    CHECK(tls_cfg(&c, "+tcp -c 10", err, sizeof err) == 0 && dq_tcp_old_socks(&c) == 0);
    static const struct { const char *line, *say; } bad[] = {
        { "--proto quic", "udp, tcp or tls" }, { "--proto", "needs a value" }, { "--tls=1", "takes no value" }, { "--tls --tls-min 1.1", "1.2 or 1.3" }, { "--tls --tls-min 1.30", "1.2 or 1.3" },
        { "--tls --tls-min", "needs a value" }, { "--tls --tls-ca=", "tls-ca" }, { "--tls --tls-sni=", "tls-sni" }, { "--tls-ca ca.pem", "need --tls" }, { "--tls-sni a.test", "need --tls" },
        { "--tls-insecure +tcp", "need --tls" }, { "--tls-min 1.2", "need --tls" }, { "--no-tls-resume", "need --tls" }, { "--tls-resume", "need --tls" }, { "--tls --tls-insecure --tls-ca ca.pem", "tls-insecure" },
        { "--tls --io xdp", "--tls runs on stream sockets" }, { "--tls --io=netmap --iface em0", "--tls runs on stream sockets" }, { "--tls --io mmsg", "--tls runs on stream sockets" },
        { "--tls --null-target", "no TLS" }, { "--tls --reflect 127.0.0.1:5300", "no TLS" }, { "--tls --pipeline 4", "+keepopen" }, { "--tls --queries-per-conn 4", "+keepopen" },
        { "+keepopen --queries-per-conn 4", "needs +tcp" }, { "--tls +keepopen --queries-per-conn x", "queries per connection" }, { "+tls=1", "takes no value" } };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        bool ok = tls_cfg(&c, bad[i].line, err, sizeof err) < 0 && strstr(err, bad[i].say);
        if (!ok) fprintf(stderr, "'%s': '%s'\n", bad[i].line, err);
        CHECK(ok);
    }
    /* a query-file line cannot leave TLS; it has the padding of the run, or its own */
    CHECK(tls_cfg(&c, "--tls", err, sizeof err) == 0);
    dq_qtab_t t;
    CHECK(dq_qtab_from_lines(&t, &c, "a.example.test A +notls\n", 24, err, sizeof err) < 0 && strstr(err, "whole run"));
    CHECK(dq_qtab_from_lines(&t, &c, "a.example.test A\nb.example.test A +dnssec\nc.example.test A +nopadding\nd.example.test A +noedns\n", 94, err, sizeof err) == 0 && t.n == 4);
    dq_cur_t cur;
    uint8_t q[DQ_MAXQ];
    dq_cur_init(&cur, &t, 0, 1, 1);
    CHECK(dq_next_query(&t, &cur, q, sizeof q, 1) == 128 && dq_next_query(&t, &cur, q, sizeof q, 1) == 128 && dq_next_query(&t, &cur, q, sizeof q, 1) == 32 + 11 && dq_next_query(&t, &cur, q, sizeof q, 1) == 32);
    dq_qtab_free(&t);
    /* what cannot be used says so when the path is opened */
    CHECK(tls_cfg(&c, "--tls --tls-ca /nonexistent/ca.pem", err, sizeof err) == 0 && dq_tls_new(&c, 1, err, sizeof err) == NULL && strstr(err, "--tls-ca /nonexistent/ca.pem"));
    static const char *const names[] = { "dns.example.test", "dns.example.test.", "192.0.2.1", "2001:db8::1" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        CHECK(tls_cfg(&c, "--tls --tls-insecure", err, sizeof err) == 0);
        snprintf(c.tls_sni, sizeof c.tls_sni, "%s", names[i]);
        dq_tls_t *tl = dq_tls_new(&c, 3, err, sizeof err);
        CHECK(tl != NULL && dq_tls_errstr(tl)[0] == '\0');
        dq_tls_free(tl);
    }
    dq_tls_free(NULL);
    dq_tls_end(NULL);
}

/* a TLS server in this thread, on a socket pair with the client of dnsqps_tls.c; its certificate is its own trust anchor and has the subjectAltName san */
typedef struct { SSL_CTX *sx; SSL *s; int sv[2]; dq_tls_t *t; dq_tlsc_t *c; char err[320]; } tls_pair_t;

static int tls_pair_open(tls_pair_t *p, const char *san, const char *name) {   /* what the handshake of the client came to */
    memset(p, 0, sizeof *p);
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    CHECK(x && EVP_PKEY_keygen_init(x) == 1 && EVP_PKEY_CTX_set_ec_paramgen_curve_nid(x, NID_X9_62_prime256v1) == 1 && EVP_PKEY_keygen(x, &k) == 1);
    EVP_PKEY_CTX_free(x);
    X509 *ce = X509_new();
    X509_set_version(ce, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(ce), 1);
    X509_gmtime_adj(X509_getm_notBefore(ce), -86400);
    X509_gmtime_adj(X509_getm_notAfter(ce), 86400);
    X509_NAME *n = X509_NAME_new();
    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"test", -1, -1, 0);
    X509_set_subject_name(ce, n);
    X509_set_issuer_name(ce, n);
    X509_NAME_free(n);
    X509_set_pubkey(ce, k);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, san);
    CHECK(e && X509_add_ext(ce, e, -1) == 1 && X509_sign(ce, k, EVP_sha256()) > 0);
    X509_EXTENSION_free(e);
    char path[] = "/tmp/dnsqps_unit_ca.XXXXXX";
    int fd = mkstemp(path);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    CHECK(f && PEM_write_X509(f, ce) == 1);
    if (f) fclose(f);

    dq_cfg_t c;
    CHECK(tls_cfg(&c, "--tls", p->err, sizeof p->err) == 0);
    snprintf(c.tls_ca, sizeof c.tls_ca, "%s", path);
    snprintf(c.tls_sni, sizeof c.tls_sni, "%s", name);
    p->t = dq_tls_new(&c, 1, p->err, sizeof p->err);
    unlink(path);
    p->sx = SSL_CTX_new(TLS_server_method());
    CHECK(p->t && p->sx && SSL_CTX_use_certificate(p->sx, ce) == 1 && SSL_CTX_use_PrivateKey(p->sx, k) == 1);
    X509_free(ce);
    EVP_PKEY_free(k);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, p->sv) == 0);
    for (int i = 0; i < 2; i++) {
        int size = 400000;
        setsockopt(p->sv[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
        setsockopt(p->sv[i], SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
        fcntl(p->sv[i], F_SETFL, O_NONBLOCK);
    }
    p->s = SSL_new(p->sx);
    SSL_set_fd(p->s, p->sv[1]);
    p->c = dq_tls_start(p->t, p->sv[0]);
    CHECK(p->c != NULL);
    int r = DQ_TLS_WANT_READ, a = 0;
    for (int i = 0; i < 50 && p->c && (a != 1 || r != 1); i++) {   /* (no waits: what one side wrote is there for the other) */
        if (r != 1) r = dq_tls_handshake(p->c);
        if (r != 1 && r != DQ_TLS_WANT_READ && r != DQ_TLS_WANT_WRITE) break;
        if (a != 1) a = SSL_accept(p->s);
    }
    return r;
}

static void tls_pair_close(tls_pair_t *p) {
    dq_tls_end(p->c);
    dq_tls_free(p->t);
    SSL_free(p->s);
    SSL_CTX_free(p->sx);
    close(p->sv[0]);
    close(p->sv[1]);
}

static void test_tls_pair(void) {
    tls_pair_t p;
    char d[400];
    /* who the server is: a name goes out as SNI; an address does not (RFC 6066 3), with the zone of a scoped one either, and is looked for among the addresses of the certificate */
    static const struct { const char *san, *name, *sni, *verified; int r; } who[] = {
        { "DNS:dns.example.test", "dns.example.test", "dns.example.test", "verified for dns.example.test", 1 },
        { "IP:fe80::1", "fe80::1", NULL, "verified for fe80::1", 1 },
        { "IP:fe80::1", "fe80::1%em0", NULL, "verified for fe80::1", 1 },
        { "IP:fe80::2", "fe80::1%em0", NULL, NULL, DQ_TLS_ERR },
        { "IP:192.0.2.1", "192.0.2.1%em0", "192.0.2.1%em0", NULL, DQ_TLS_ERR } };   /* (IPv4 has no zones: that is no address) */
    for (size_t i = 0; i < sizeof who / sizeof who[0]; i++) {
        int r = tls_pair_open(&p, who[i].san, who[i].name);
        const char *sni = SSL_get_servername(p.s, TLSEXT_NAMETYPE_host_name);
        bool ok = r == who[i].r && (sni && who[i].sni ? !strcmp(sni, who[i].sni) : sni == who[i].sni);
        if (ok && r == 1) {
            dq_tls_describe(p.c, d, sizeof d);
            size_t dl = strlen(d), vl = strlen(who[i].verified);
            ok = dl > vl && !strcmp(d + dl - vl, who[i].verified) && !dq_tls_resumed(p.c);
        }
        if (!ok) fprintf(stderr, "%s, %s: handshake %d (%s), SNI %s\n", who[i].san, who[i].name, r, dq_tls_errstr(p.t), sni ? sni : "none");
        CHECK(ok);
        tls_pair_close(&p);
    }

    /* a server that sends nothing but key updates (RFC 8446 4.6.3), 27 octets each, and then an answer: one call reads the socket a few times and comes back; the answer is found all the same */
    CHECK(tls_pair_open(&p, "DNS:dns.example.test", "dns.example.test") == 1 && SSL_version(p.s) == TLS1_3_VERSION);
    BIO *mem = BIO_new(BIO_s_mem());
    SSL_set0_wbio(p.s, mem);
    bool made = true;
    for (int i = 0; i < 12000 && made; i++) made = SSL_key_update(p.s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(p.s) == 1;
    CHECK(made && SSL_write(p.s, "an answer", 9) == 9);
    char *flood;
    long len = BIO_get_mem_data(mem, &flood), off = 0;
    int r = DQ_TLS_WANT_READ, most_there = 0, most_read = 0;
    unsigned calls = 0;
    char b[64];
    while (r == DQ_TLS_WANT_READ && calls < 10000) {
        ssize_t w;
        while (off < len && (w = send(p.sv[1], flood + off, len - off < 16384 ? (size_t)(len - off) : 16384, 0)) > 0) off += w;
        int before = 0, after = 0;
        CHECK(ioctl(p.sv[0], FIONREAD, &before) == 0);
        r = dq_tls_read(p.c, b, sizeof b);
        CHECK(ioctl(p.sv[0], FIONREAD, &after) == 0);
        if (before > most_there) most_there = before;
        if (before - after > most_read) most_read = before - after;
        calls++;
        if (r == DQ_TLS_WANT_READ && before == 0 && off == len) break;   /* (nothing left to read, and no answer) */
    }
    if (r != 9 || most_there < 100000 || most_read > 70000)
        fprintf(stderr, "%ld octets of key updates: read %d (%s) after %u calls, up to %d of %d octets in one\n", len, r, dq_tls_errstr(p.t), calls, most_read, most_there);
    CHECK(r == 9 && !memcmp(b, "an answer", 9));
    CHECK(most_there >= 100000 && most_read <= 70000);   /* (four reads of a record buffer, 16 KiB and some) */
    CHECK(dq_tls_write(p.c, "x", 1) == 1);
    tls_pair_close(&p);
}

/* RFC 7830 3, RFC 8467 4.1 around the exact multiples: for every length of a name one OPT record, one padding option, the last one, zeros, and no more octets than needed */
static void test_tls_padding(void) {
    dq_cfg_t c;
    char err[320];
    static const char *const with[] = { "--tls", "--tls +dnssec +nsid +bufsize=4096", "--tls +cookie=0011223344556677 +subnet=2001:db8::/56", "--tls +padding=1", "--tls +padding=512" };
    unsigned exact = 0;
    for (size_t k = 0; k < sizeof with / sizeof with[0]; k++) {
        CHECK(tls_cfg(&c, with[k], err, sizeof err) == 0);
        dq_prof_t p;
        CHECK(dq_prof_make(&p, &c.qo));
        for (size_t nl = 3; nl <= 255; nl++) {   /* a name of nl octets: labels of 63 and one of the rest (its own octets do not matter here) */
            uint8_t w[256], q[DQ_MAXQ];
            memset(w, 'a', sizeof w);
            w[nl - 1] = 0;
            size_t bare = 12 + nl + 4 + p.tail_len, n = dq_compose(q, sizeof q, &p, w, nl, 1), b = c.qo.padding, at = 12 + nl + 4;
            unsigned npad = 0;
            bool ok = n && n % b == 0 && n >= bare + 4 && n - (bare + 4) < b && q[10] == 0 && q[11] == 1 && q[at] == 0 && q[at + 2] == 41;
            ok = ok && ((size_t)q[at + 9] << 8 | q[at + 10]) == n - at - 11;
            for (at += 11; ok && at + 4 <= n; ) {
                size_t l = (size_t)q[at + 2] << 8 | q[at + 3];
                if (q[at] == 0 && q[at + 1] == 12) {
                    npad++;
                    ok = at + 4 + l == n;
                    if (l == 0) exact++;
                    for (size_t i = 0; ok && i < l; i++) ok = q[at + 4 + i] == 0;
                }
                at += 4 + l;
            }
            CHECK(ok && npad == 1 && at == n);
            CHECK(dq_compose(q, n - 1, &p, w, nl, 1) == 0 && dq_compose(q, n, &p, w, nl, 1) == n);   /* (one octet short: refused, not cut) */
        }
    }
    CHECK(exact >= 253 + 3);   /* the padding option of no octets was reached with a block of 128 too */
}

/* a report as text or JSON */
static char *report_str(const dq_report_t *r, bool json, char *buf, size_t n) {
    FILE *f = tmpfile();
    CHECK(f != NULL);
    if (!f) { buf[0] = '\0'; return buf; }
    if (json) dq_print_json(f, r);
    else dq_print_text(f, r);
    rewind(f);
    buf[fread(buf, 1, n - 1, f)] = '\0';
    fclose(f);
    return buf;
}

static void test_tls_report(void) {
    static dq_report_t r, r2;
    static char s[8192];
    char err[200];
    memset(&r, 0, sizeof r);
    dq_hist_init(&r.h);
    r.io_name = "tls";
    r.tcp = r.tls = r.tls_resume = true;
    r.pipeline = 1;
    r.run_s = 1;
    r.c.sent = r.c.completed = r.c.rcode[0] = 10;
    r.c.tls_handshakes = 10; r.c.tls_resumed = 6; r.c.tls_errors = 2;
    r.threads = 3;
    CHECK(!strstr(report_str(&r, false, s, sizeof s), "Stopped early") && strstr(report_str(&r, true, s, sizeof s), ",\"gave_up\":0"));
    CHECK(!strstr(s, "port_rate") && strstr(s, ",\"local_errors\":0,\"ports_short\":0"));
    r.c.gave_up = 2; r.c.local_errors = r.c.connect_fails = 7; r.c.ports_short = 1; r.port_rate = 925;
    CHECK(strstr(report_str(&r, false, s, sizeof s), "  Errors of this host:  7 connection(s) ") && strstr(s, "  Source ports:         running short on 1 of 3 thread(s); about 925 new connections a second "));
    CHECK(strstr(report_str(&r, true, s, sizeof s), ",\"local_errors\":7,\"ports_short\":1,\"port_rate\":925"));
    CHECK(strstr(report_str(&r, false, s, sizeof s), "  Stopped early:        2 of 3 thread(s) gave up, ") && strstr(report_str(&r, true, s, sizeof s), ",\"gave_up\":2"));
    r.c.tls_full_sum_ns = 8000000; r.c.tls_res_sum_ns = 3000000; r.c.tls_max_ns = 4000000;
    CHECK(strstr(report_str(&r, false, s, sizeof s), "resumption on; handshakes 10 (full 4, resumed 6), errors 2\n"));
    CHECK(strstr(s, "Handshake time (s):   full avg 0.002000, resumed avg 0.000500, max 0.004000 "));
    CHECK(strstr(report_str(&r, true, s, sizeof s),
                 ",\"tls\":{\"resumption\":true,\"tls_handshakes\":10,\"tls_resumed\":6,\"tls_errors\":2,\"handshake_s\":{\"full_avg\":0.002000000,\"resumed_avg\":0.000500000,\"max\":0.004000000}},\"sent_bytes\""));
    /* two senders: sums, the longest; a sum does not wrap */
    dq_counts_t a = r.c;
    a.tls_max_ns = 9;
    a.tls_res_sum_ns = UINT64_MAX - 5;
    dq_counts_add(&a, &r.c);
    CHECK(a.tls_handshakes == 20 && a.tls_resumed == 12 && a.tls_errors == 4 && a.gave_up == 4 && a.local_errors == 14 && a.ports_short == 2 && a.tls_full_sum_ns == 16000000 && a.tls_res_sum_ns == UINT64_MAX && a.tls_max_ns == 4000000);
    /* the result of an agent and back */
    dq_msgb_t b;
    CHECK(dq_msgb_init(&b, "RESULT") && dq_result_put(&b, &r) == 0);
    char *copy = malloc(b.len + 1);
    memcpy(copy, b.p + 4, b.len - 4);
    dq_msg_t m;
    CHECK(dq_msg_parse(copy, b.len - 4, &m, err, sizeof err) == 0 && dq_result_get(&m, &r2, err, sizeof err) == 0);
    CHECK(r2.tls && r2.tls_resume && r2.tcp && !strcmp(r2.io_name, "tls") && !memcmp(&r2.c, &r.c, sizeof r.c) && r2.port_rate == 925);
    static const struct { const char *key, *val; } tam[] = { { "tls_resumed", "11" }, { "tls_resumed", "x" }, { "tls_handshakes", "-1" }, { "tls_errors", "" }, { "tls_full_sum", "18446744073709551616" },
                                                             { "tls_max", "1.5" }, { "tls_resume", "yes" }, { "tls", "y" }, { "t_gave_up", "x" }, { "t_gave_up", "4" }, { "t_ports_short", "4" }, { "t_ports_short", "x" }, { "t_local_errors", "8" }, { "t_local_errors", "" }, { "t_port_rate", "-1" } };   /* (more than the threads) */
    for (size_t i = 0; i < sizeof tam / sizeof tam[0]; i++) {
        dq_msg_t m2 = m;
        for (unsigned k = 0; k < m2.n; k++)
            if (!strcmp(m2.k[k], tam[i].key)) m2.v[k] = (char *)(uintptr_t)tam[i].val;
        CHECK(dq_result_get(&m2, &r2, err, sizeof err) == -1 && err[0]);
    }
    for (unsigned k = 0; k < m.n; k++)   /* an agent built before the field: nobody is said to have given up */
        if (!strcmp(m.k[k], "t_gave_up")) m.k[k] = (char *)(uintptr_t)"other";
    CHECK(dq_result_get(&m, &r2, err, sizeof err) == 0 && r2.c.gave_up == 0);
    for (unsigned k = 0; k < m.n; k++)   /* a field that is not there */
        if (!strcmp(m.k[k], "tls_errors")) m.k[k] = (char *)(uintptr_t)"other";
    CHECK(dq_result_get(&m, &r2, err, sizeof err) == -1);
    free(copy);
    dq_msgb_free(&b);
    /* no handshake: no times; without resumption; and nothing about TLS in a report of plain TCP, nor in its message */
    memset(&r.c, 0, sizeof r.c);
    r.tls_resume = false;
    CHECK(strstr(report_str(&r, false, s, sizeof s), "resumption off; handshakes 0 (full 0, resumed 0), errors 0\n") && !strstr(s, "Handshake time"));
    CHECK(strstr(report_str(&r, true, s, sizeof s), ",\"tls\":{\"resumption\":false,\"tls_handshakes\":0,\"tls_resumed\":0,\"tls_errors\":0},"));
    r.tls = false;
    CHECK(!strstr(report_str(&r, false, s, sizeof s), "TLS") && !strstr(report_str(&r, true, s, sizeof s), "tls_"));
    CHECK(dq_msgb_init(&b, "RESULT") && dq_result_put(&b, &r) == 0 && b.len > 4);
    b.p[b.len - 1] = '\0';
    CHECK(!strstr((const char *)b.p + 4, "tls_"));
    dq_msgb_free(&b);
}

int main(void) {
    dq_net_init();
    test_names();
    test_compose();
    test_resp();
    test_hist();
    test_chan();
    test_opts();
    test_table();
    test_generated();
    test_frames();
    test_resolve();
    test_io();
    test_tcp();
    test_closing();
    test_tcp_ports();
    test_tls_opts();
    test_tls_pair();
    test_tls_padding();
    test_tls_report();
    test_emit();
    test_prefix();
    test_cookie_and_frames();
    test_agent_msgs();
    test_result_msgs();
    CHECK(dq_now_ns() > 0 && dq_ncpus() >= 1);
    dq_sleep_us(1000);
    if (g_fail) {
        fprintf(stderr, "dnsqps unit tests: %d of %d checks failed\n", g_fail, g_checks);
        return 1;
    }
    printf("dnsqps unit tests: all %d checks passed\n", g_checks);
    return 0;
}
