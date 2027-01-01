/*
 * test_park_worker.c - a worker parks a UDP query for a zone that is not in memory, and answers it later (dns_server_core.c: udp_one(),
 * park_service(); dns_park.c; D1a milestone 2, design 4.1 - 4.4).
 *
 * The directory of the view lists the zone park.test. but the test has taken its data out of memory (the entry of the element is NULL: the
 * state of an evicted zone; nothing in the server does that yet).  udp_one() is the code every UDP request runs through, park_service() the
 * code that starts a parked request again.  Checked:
 *   - a zone in memory is answered at once, as before (the first pass and the second one are the same function)
 *   - a query for the zone that is not in memory is parked, not answered; the first one asks for the zone (one request on the worker's fetch
 *     ring), a second one for the same zone asks for nothing
 *   - the zone is back and the ingest thread says so (a key on the wake ring): both queries are answered from the zone, once, on the socket
 *     they came in on, with their own IDs
 *   - the zone is still not there after a wake-up: the query is parked again, with the deadline it had
 *   - the time is up: SERVFAIL with Extended DNS Error 14 (RFC 8914 4.15), the question kept; so is a failed fetch (answered at once), a full
 *     park table, a request too big to park and a worker that has no park table
 *   - the request log and the dnstap query event of a parked request are written once (not again when it comes back)
 *   - 0.7 P-B, the gate: with memory-limit a first query for a zone out of memory marks the zone as claimed before it parks and asks (the request carries
 *     PARK_PRIO_CLAIMED); it is never refused for the lack of a place, a token or room (the ingest thread keeps the request waiting); the park table or the ring being
 *     full clears the mark; a zone that is LOADING, an ERROR zone and a server without memory-limit are not claimed
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <poll.h>
#include <fcntl.h>
#include <time.h>
#include <syslog.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/param.h>
#include <sys/user.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_var.h>
#include <netinet/udp.h>
#include <netinet/udp_var.h>

#include "dns_config_parser.h"
#include "dns_db_stream.h"
#include "dns_park.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)

void udp_one(udp_pass_t *w, udp_ipc_t *ipc_msg, uint8_t *req_buf, ssize_t payload_received);
/* C1-f: udp_one() runs inside the caller's read section (the batch loops of the worker and park_service() enter it) */
static void udp_one_rcu(udp_pass_t *w, udp_ipc_t *ipc_msg, uint8_t *req_buf, ssize_t payload_received) {
    rcu_reader_enter(w->ctx);
    udp_one(w, ipc_msg, req_buf, payload_received);
    rcu_reader_exit(w->ctx);
}
void park_service(udp_pass_t *w, int kq);
extern _Atomic bool dns_core_test_lookup_force;

/* a query for www.park.test. A, with an OPT record when edns; id as given; padding: bytes of an EDNS padding option (RFC 7830) */
static size_t build_query(uint8_t *b, uint16_t id, bool edns, size_t padding) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[2] = 0x01;                                   /* RD */
    b[5] = 1;                                      /* QDCOUNT */
    b[11] = edns ? 1 : 0;                          /* ARCOUNT */
    size_t o = 12;
    static const uint8_t qn[] = { 3, 'w', 'w', 'w', 4, 'p', 'a', 'r', 'k', 4, 't', 'e', 's', 't', 0 };
    memcpy(b + o, qn, sizeof(qn));
    o += sizeof(qn);
    b[o++] = 0; b[o++] = 1; b[o++] = 0; b[o++] = 1;     /* A IN */
    if (edns) {
        b[o++] = 0;                                /* root */
        b[o++] = 0; b[o++] = 41;                   /* OPT */
        b[o++] = 0x04; b[o++] = 0xD0;              /* UDP payload size 1232 */
        b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 0;
        size_t rdlen = padding ? 4 + padding : 0;
        b[o++] = (uint8_t)(rdlen >> 8); b[o++] = (uint8_t)rdlen;
        if (padding) {
            b[o++] = 0; b[o++] = 12;               /* option code 12: padding */
            b[o++] = (uint8_t)(padding >> 8); b[o++] = (uint8_t)padding;
            memset(b + o, 0, padding);
            o += padding;
        }
    }
    return o;
}

/* The datagrams the kernel dropped before a socket could queue them, host-wide since boot: the IP input queue of netisr (net.inet.ip.intr_queue_drops,
 * the "QDrops" of ip in netstat -Q; loopback queues every datagram there, and the queue, net.route.netisr_maxqlen = 256, is the host's: other tests
 * running beside this one fill it too) and full UDP socket buffers (udps_fullsock).  Other processes' drops count too: an upper bound for a test's. */
static uint64_t kernel_udp_drops(void) {
    uint64_t total = 0;
    unsigned int q = 0;
    size_t ql = sizeof(q);
    if (sysctlbyname("net.inet.ip.intr_queue_drops", &q, &ql, NULL, 0) == 0) total += q;
    struct udpstat us;
    size_t ul = sizeof(us);
    if (sysctlbyname("net.inet.udp.stats", &us, &ul, NULL, 0) == 0) total += us.udps_fullsock;
    return total;
}

/* One datagram from uc to `to`, queued on the socket rs that nobody reads meanwhile: true once rs holds len more bytes (FIONREAD).  A datagram the
 * kernel dropped on the way (kernel_udp_drops() grew) is sent again, after 200 ms, for 60 s at most; each wait is bounded (2 s).  A loss the kernel did not
 * count fails */
static bool udp_send_queued(int uc, const struct sockaddr_in *to, int rs, const void *pkt, size_t len) {
    int nr0 = 0;
    if (ioctl(rs, FIONREAD, &nr0) != 0) return false;
    const time_t end = time(NULL) + 60;
    for (;;) {
        const uint64_t d0 = kernel_udp_drops();
        ssize_t s;
        for (int t = 0; (s = sendto(uc, pkt, len, 0, (const struct sockaddr *)to, sizeof(*to))) < 0 && errno == ENOBUFS && t < 10000; t++) usleep(100);
        if (s != (ssize_t)len) return false;
        int nr = 0;
        for (int t = 0; t < 2000; t++) {
            if (ioctl(rs, FIONREAD, &nr) == 0 && nr >= nr0 + (int)len) return true;
            if (t >= 200 && kernel_udp_drops() != d0) break;
            usleep(1000);
        }
        if (kernel_udp_drops() == d0 || time(NULL) >= end) {
            printf("    a datagram of %zu bytes was not queued (%d bytes held, %d before; kernel drops +%llu)\n", len, nr, nr0,
                   (unsigned long long)(kernel_udp_drops() - d0));
            return false;
        }
    }
}

/* The bytes in the receive queue of the socket fd, one sockaddr_in a datagram included (kinfo_file's kf_sock_recvq): FIONREAD gives the data alone, which is
 * nothing for datagrams of 0 octets */
static long udp_queue_bytes(int fd) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_FILEDESC, getpid() };
    static char b[1 << 18];
    size_t len = sizeof(b);
    if (sysctl(mib, 4, b, &len, NULL, 0) != 0) return -1;
    for (const char *p = b; p < b + len;) {
        const struct kinfo_file *const kf = (const struct kinfo_file *)(const void *)p;
        if (kf->kf_structsize <= 0) break;
        if (kf->kf_fd == fd && kf->kf_type == KF_TYPE_SOCKET) return (long)kf->kf_un.kf_sock.kf_sock_recvq;
        p += kf->kf_structsize;
    }
    return -1;
}

/* n datagrams of 0 octets from uc to `to`, all of them queued on rs, which nobody reads meanwhile.  What the kernel dropped on the way is sent again, as in
 * udp_send_queued(); a loss it did not count fails */
static bool udp_send_queued_empty(int uc, const struct sockaddr_in *to, int rs, int n) {
    const long each = (long)sizeof(struct sockaddr_in), r0 = udp_queue_bytes(rs);
    if (r0 < 0) return false;
    long have = 0;
    const time_t end = time(NULL) + 60;
    for (;;) {
        const uint64_t d0 = kernel_udp_drops();
        for (long k = have; k < n; k++) {
            ssize_t s;
            for (int t = 0; (s = sendto(uc, "", 0, 0, (const struct sockaddr *)to, sizeof(*to))) < 0 && errno == ENOBUFS && t < 10000; t++) usleep(100);
            if (s != 0) return false;
        }
        for (int t = 0; t < 2000; t++) {
            have = (udp_queue_bytes(rs) - r0) / each;
            if (have >= n || (t >= 200 && kernel_udp_drops() != d0)) break;
            usleep(1000);
        }
        if (have == n) return true;
        if (have > n || kernel_udp_drops() == d0 || time(NULL) >= end) {
            printf("    %ld of %d datagrams of 0 bytes queued (kernel drops +%llu)\n", have, n, (unsigned long long)(kernel_udp_drops() - d0));
            return false;
        }
    }
}

/* a query for www.late.test. A (no zone of the test has it): the lookup path */
static size_t build_lk_query(uint8_t *b, uint16_t id) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[2] = 0x01;
    b[5] = 1;
    static const uint8_t qn[] = { 3, 'w', 'w', 'w', 4, 'l', 'a', 't', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
    memcpy(b + 12, qn, sizeof(qn));
    return 12 + sizeof(qn);
}

/* the same with an OPT record (EDNS0, RFC 6891: UDP size 1232): an error answer then carries an Extended DNS Error (RFC 8914) */
static size_t build_lk_query_edns(uint8_t *b, uint16_t id) {
    size_t o = build_lk_query(b, id);
    b[11] = 1;
    static const uint8_t opt[] = { 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0 };
    memcpy(b + o, opt, sizeof(opt));
    return o + sizeof(opt);
}

/* a NOTIFY (opcode 4) or an UPDATE (opcode 5) for `name`: the zone / question section is "name SOA IN" (RFC 1996, RFC 2136 2.3) */
static size_t build_op(uint8_t *b, uint16_t id, int opcode, const char *name) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[2] = (uint8_t)(opcode << 3);
    b[5] = 1;
    size_t o = 12;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        b[o++] = (uint8_t)l;
        memcpy(b + o, name, l);
        o += l;
        name += l + (dot ? 1 : 0);
    }
    b[o++] = 0;
    b[o++] = 0; b[o++] = 6; b[o++] = 0; b[o++] = 1;                       /* SOA IN */
    return o;
}

/* an IXFR question for park.test over UDP (RFC 1995 4.2) with the client's SOA (serial `serial`) in Authority; no_soa: leave it out (RFC 1995 3: FORMERR) */
static size_t build_ixfr(uint8_t *b, uint16_t id, uint32_t serial, bool no_soa) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[5] = 1;
    b[9] = no_soa ? 0 : 1;
    b[11] = 1;                                     // an OPT record, so that an error carries the EDE
    size_t o = 12;
    static const uint8_t qn[] = { 4, 'p', 'a', 'r', 'k', 4, 't', 'e', 's', 't', 0 };
    memcpy(b + o, qn, sizeof(qn));
    o += sizeof(qn);
    b[o++] = 0; b[o++] = 251; b[o++] = 0; b[o++] = 1;
    if (!no_soa) {
    b[o++] = 0xC0; b[o++] = 12;
    b[o++] = 0; b[o++] = 6; b[o++] = 0; b[o++] = 1; b[o++] = 0; b[o++] = 0; b[o++] = 0; b[o++] = 0;
    static const uint8_t rd[] = { 2, 'n', 's', 0xC0, 12, 1, 'h', 0xC0, 12 };
    size_t rl = sizeof(rd) + 20;
    b[o++] = (uint8_t)(rl >> 8); b[o++] = (uint8_t)rl;
    memcpy(b + o, rd, sizeof(rd));
    o += sizeof(rd);
    b[o++] = (uint8_t)(serial >> 24); b[o++] = (uint8_t)(serial >> 16); b[o++] = (uint8_t)(serial >> 8); b[o++] = (uint8_t)serial;
    memset(b + o, 0, 16);
    o += 16;
    }
    static const uint8_t opt[] = { 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0 };
    memcpy(b + o, opt, sizeof(opt));
    o += sizeof(opt);
    return o;
}

/* a query for `name` and `qtype` (no EDNS) */
static size_t build_q(uint8_t *b, uint16_t id, const char *name, uint16_t qtype) {
    memset(b, 0, 12);
    b[0] = (uint8_t)(id >> 8); b[1] = (uint8_t)id;
    b[2] = 0x01;
    b[5] = 1;
    size_t o = 12;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        b[o++] = (uint8_t)l;
        memcpy(b + o, name, l);
        o += l;
        name += l + (dot ? 1 : 0);
    }
    b[o++] = 0;
    b[o++] = (uint8_t)(qtype >> 8); b[o++] = (uint8_t)qtype; b[o++] = 0; b[o++] = 1;
    return o;
}

/* the types of the RRs of a response, section by section (answer, authority, additional); returns how many */
static int rr_types(const uint8_t *m, size_t len, uint16_t t[3][8], int cnt[3]) {
    cnt[0] = cnt[1] = cnt[2] = 0;
    size_t o = 12;
    for (int q = (m[4] << 8) | m[5]; q > 0 && o < len; q--) {
        while (o < len && m[o] != 0) o += 1 + m[o];
        o += 5;
    }
    int counts[3] = { (m[6] << 8) | m[7], (m[8] << 8) | m[9], (m[10] << 8) | m[11] };
    for (int s = 0; s < 3; s++) {
        for (int r = 0; r < counts[s] && o + 11 <= len; r++) {
            size_t nl = 0;
            if (m[o] == 0) nl = 1;
            else if ((m[o] & 0xC0) == 0xC0) nl = 2;
            else { while (o + nl < len && m[o + nl] != 0) nl += 1 + m[o + nl]; nl++; }
            uint16_t type = (uint16_t)((m[o + nl] << 8) | m[o + nl + 1]);
            size_t rdlen = (size_t)((m[o + nl + 8] << 8) | m[o + nl + 9]);
            if (cnt[s] < 8) t[s][cnt[s]++] = type;
            o += nl + 10 + rdlen;
        }
    }
    return cnt[0] + cnt[1] + cnt[2];
}

static int g_bg_calls;
static char g_bg_view[64], g_bg_zone[256];
static void test_bg_hook(const char *view, const char *zone) {
    g_bg_calls++;
    snprintf(g_bg_view, sizeof(g_bg_view), "%s", view);
    snprintf(g_bg_zone, sizeof(g_bg_zone), "%s", zone);
}

static void mk_ipc(udp_ipc_t *i, int tag, size_t len) {
    memset(i, 0, sizeof(*i));
    i->sock_fd_idx = tag;
    i->addr_len = sizeof(struct sockaddr_in);
    i->payload_len = (uint16_t)len;
    i->client_addr.sin.sin_family = AF_INET;
    i->client_addr.sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    i->client_addr.sin.sin_port = htons(40000 + (uint16_t)tag);
#if defined(__FreeBSD__) || defined(__APPLE__)
    i->client_addr.sin.sin_len = sizeof(struct sockaddr_in);
#endif
}

/* the answer the worker sent, read from the other end of the datagram socket: header fields, and the EDE info code (-1: none) */
typedef struct {
    bool got;
    int sock_idx;
    uint16_t id;
    int rcode, ancount;
    int ede;
    size_t len;
} ans_t;

static uint8_t g_raw[4096];                       /* the last answer read, as it came */
static size_t g_raw_len;

/* The answer on fd, waited for up to wait_ms.  0 for "no answer" checks: the worker's answers are sent on the socketpair by this thread before the
 * call that makes them returns, so nothing comes later; a wait of a second there let the time of a parked query run out (0.7 #402: a parked query
 * waits at most PARK_ANSWER_BUDGET_MS, 800 ms) */
static ans_t read_answer_ms(int fd, int wait_ms) {
    ans_t a;
    memset(&a, 0, sizeof(a));
    a.ede = -1;
    uint8_t buf[sizeof(udp_ipc_t) + 4096];
    struct pollfd p = { fd, POLLIN, 0 };
    if (poll(&p, 1, wait_ms) <= 0) return a;
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < (ssize_t)sizeof(udp_ipc_t) + 12) return a;
    const udp_ipc_t *ipc = (const udp_ipc_t *)buf;
    const uint8_t *m = buf + sizeof(udp_ipc_t);
    size_t len = (size_t)n - sizeof(udp_ipc_t);
    a.got = true;
    a.sock_idx = ipc->sock_fd_idx;
    a.len = len;
    g_raw_len = len < sizeof(g_raw) ? len : sizeof(g_raw);
    memcpy(g_raw, m, g_raw_len);
    a.id = (uint16_t)((m[0] << 8) | m[1]);
    a.rcode = m[3] & 0x0F;
    a.ancount = (m[6] << 8) | m[7];
    int ar = (m[10] << 8) | m[11];
    size_t o = 12;
    for (int q = (m[4] << 8) | m[5]; q > 0 && o < len; q--) {          /* the question (names are not compressed there) */
        while (o < len && m[o] != 0) o += 1 + m[o];
        o += 5;
    }
    for (int r = a.ancount + ((m[8] << 8) | m[9]) + ar; r > 0 && o + 11 <= len; r--) {
        size_t nl = 0;
        if (m[o] == 0) nl = 1;
        else if ((m[o] & 0xC0) == 0xC0) nl = 2;
        else {
            while (o + nl < len && m[o + nl] != 0) nl += 1 + m[o + nl];
            nl++;
        }
        uint16_t type = (uint16_t)((m[o + nl] << 8) | m[o + nl + 1]);
        size_t rdlen = (size_t)((m[o + nl + 8] << 8) | m[o + nl + 9]);
        size_t rd = o + nl + 10;
        if (type == 41) {                                                /* OPT: look for the EDE option (code 15) */
            for (size_t k = rd; k + 4 <= rd + rdlen && k + 4 <= len;) {
                uint16_t code = (uint16_t)((m[k] << 8) | m[k + 1]), ol = (uint16_t)((m[k + 2] << 8) | m[k + 3]);
                if (code == 15 && ol >= 2) a.ede = (m[k + 4] << 8) | m[k + 5];
                k += 4 + ol;
            }
        }
        o = rd + rdlen;
    }
    return a;
}
static ans_t read_answer(int fd) { return read_answer_ms(fd, 1000); }

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

static zdir_elem_t *the_elem(void) {
    zone_db_snapshot_t *s = acquire_retained_zone_snapshot();
    zdir_elem_t *e = zdir_find_exact(snapshot_find_view(s, "default"), "park.test.");
    release_zone_snapshot(s);
    return e;
}

/* the iovecs fv[0 .. UDP_BATCH_SIZE) set to f (ipc_reply_flush() pads the lengths of packed frames in place): returns fv */
static struct iovec *fvs_fill(struct iovec *fv, struct iovec f) {
    for (int i = 0; i < UDP_BATCH_SIZE; i++) fv[i] = f;
    return fv;
}

/* 0.7 work stealing, concurrently (run under ThreadSanitizer by test_park_worker-tsan): an owner and two thieves read one loopback UDP socket with the
 * steal protocol of dns_server_core.c (steal_owner_note(), steal_pick(), steal_may_sleep(), steal_thief_step(), the EVFILT_USER wake-up) while a sender
 * sends ST_N numbered datagrams.  Checked: every number is read exactly once (no duplicate; none lost but by the kernel, and those are sent again),
 * the thieves read some of them (the owner is slow on purpose and starts only when ST_HEAD are queued, so it is behind: a thief that does nothing fails), nobody stays asleep while the owner is
 * behind (the run ends within its bound), and the shared state is race-free (TSan).  The datagrams are not DNS queries: the protocol is what is
 * tested here; worker_udp_steal() itself is tested above on real queries. */
#define ST_N 20000
#define ST_HEAD 100
#define ST_LEAD 200
#define ST_THIEVES 2
static int st_fd = -1;
static _Atomic uint8_t st_seen[ST_N];
static _Atomic int st_read_total, st_dups, st_bad, st_sent;
static _Atomic int st_read_by[1 + ST_THIEVES];
static _Atomic bool st_stop;
static int st_kq[1 + ST_THIEVES];

static int st_read_batch(int who) {
    uint8_t b[UDP_BATCH_SIZE][16];
    struct iovec iov[UDP_BATCH_SIZE];
    struct mmsghdr m[UDP_BATCH_SIZE];
    memset(m, 0, sizeof(m));
    for (int k = 0; k < UDP_BATCH_SIZE; k++) {
        iov[k].iov_base = b[k];
        iov[k].iov_len = sizeof(b[k]);
        m[k].msg_hdr.msg_iov = &iov[k];
        m[k].msg_hdr.msg_iovlen = 1;
    }
    const int n = recvmmsg(st_fd, m, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
    for (int k = 0; k < n; k++) {
        uint32_t v;
        if (m[k].msg_len != sizeof(v)) { atomic_fetch_add(&st_bad, 1); continue; }
        memcpy(&v, b[k], sizeof(v));
        if (v >= ST_N) { atomic_fetch_add(&st_bad, 1); continue; }
        if (atomic_exchange(&st_seen[v], 1)) atomic_fetch_add(&st_dups, 1);
    }
    if (n > 0) {
        atomic_fetch_add(&st_read_total, n);
        atomic_fetch_add(&st_read_by[who], n);
    }
    return n > 0 ? n : 0;
}

static void *st_owner(void *arg) {
    (void)arg;
    while (atomic_load(&st_sent) < ST_HEAD && !atomic_load(&st_stop)) usleep(1000);   /* (behind from the start) */
    while (!atomic_load(&st_stop)) {
        struct pollfd p = { st_fd, POLLIN, 0 };
        if (poll(&p, 1, 10) != 1) continue;
        int full = 0;
        for (;;) {                                         /* worker_udp_rx(): batches until a short one; behind after the second full one */
            const int n = st_read_batch(0);
            usleep(1000);                                  /* (slow: the thieves have something to take) */
            if (n < UDP_BATCH_SIZE) break;
            (void)steal_owner_note(0, 0, ++full, false);
        }
        (void)steal_owner_note(0, 0, 0, true);
    }
    return NULL;
}

static void *st_thief(void *arg) {
    const int self = (int)(intptr_t)arg;
    steal_register(self, st_kq[self]);
    steal_thief_t t = { 0 };
    int mode = STEAL_BLOCK;
    while (!atomic_load(&st_stop)) {                      /* worker_thread_func(): the wait, the steal round, the next wait */
        struct kevent ev;
        struct timespec ts = { 0, mode == STEAL_WARM ? (long)STEAL_POLL_US * 1000L : 0L }, longest = { 0, 50000000L };
        const struct timespec *tp = &ts;
        if (mode == STEAL_BLOCK && steal_may_sleep(self)) tp = &longest;   /* ("asleep": bounded only so that the test cannot hang; the wake-up itself is checked one step at a time above) */
        (void)kevent(st_kq[self], NULL, 0, &ev, 1, tp);
        steal_awake(self);
        int a = -1, got = 0;
        const int v = steal_pick(self, &a);
        if (v == 0 && a == 0) got = st_read_batch(self);
        else if (v >= 0) atomic_fetch_add(&st_bad, 1);
        mode = steal_thief_step(&t, self, got);
    }
    return NULL;
}

#define ST_SECONDS 60
/* At most ST_LEAD ahead of the readers.  A datagram the kernel dropped is never read, so the kernel's drops since st_drops_start count as read here: without
 * that, 200 drops would make every later send wait out its bound (3 s). */
static uint64_t st_drops_start;
static void st_send(int sc, const struct sockaddr_in *to, uint32_t v) {
    for (int t = 0; t < 30000 && (int)atomic_load(&st_sent) - atomic_load(&st_read_total) >= ST_LEAD; t++) {
        if ((int64_t)atomic_load(&st_sent) - atomic_load(&st_read_total) - (int64_t)(kernel_udp_drops() - st_drops_start) < ST_LEAD) break;
        usleep(100);
    }
    ssize_t s;
    while ((s = sendto(sc, &v, sizeof(v), 0, (const struct sockaddr *)to, sizeof(*to))) < 0 && errno == ENOBUFS) usleep(100);
    CHECK(s == (ssize_t)sizeof(v));
    atomic_fetch_add(&st_sent, 1);
}

static int st_missing(void) {
    int missing = 0;
    for (int v = 0; v < ST_N; v++) missing += !atomic_load(&st_seen[v]);
    return missing;
}

/* Waits until all ST_N numbers were read (st_read_total counts the reads: with no duplicate, the numbers), or until none more is coming: nothing
 * read for 5 s while the socket is empty (FIONREAD 0; a datagram in it is the owner's within 10 ms).  Bounded: 60 s (TSan is slow).
 * Returns the numbers not read. */
static int st_wait_read(void) {
    int last = atomic_load(&st_read_total), still_ms = 0;
    for (int t = 0; t < 60000 && atomic_load(&st_read_total) < ST_N && still_ms < 5000; t++) {
        usleep(1000);
        int queued = 0;
        const int now = atomic_load(&st_read_total);
        if (now != last || ioctl(st_fd, FIONREAD, &queued) != 0 || queued > 0) still_ms = 0;
        else still_ms++;
        last = now;
    }
    return st_missing();
}

static void test_steal_concurrent(void) {
    printf("[work stealing: an owner and %d thieves on one socket]\n", ST_THIEVES);
    const int saved_count = g_be_udp_count;
    g_be_udp_count = 1;
    steal_setup(1 + ST_THIEVES);
    int sc = socket(AF_INET, SOCK_DGRAM, 0);
    st_fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(st_fd >= 0 && sc >= 0);
    int rb = 1 << 20;
    setsockopt(st_fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof(rb));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
#if defined(__FreeBSD__) || defined(__APPLE__)
    a.sin_len = sizeof(a);
#endif
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    CHECK(bind(st_fd, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(st_fd, (struct sockaddr *)&a, &al) == 0);
    for (int i = 0; i <= ST_THIEVES; i++) {
        st_kq[i] = kqueue();
        CHECK(st_kq[i] >= 0);
        struct kevent ev;
        EV_SET(&ev, STEAL_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
        CHECK(kevent(st_kq[i], &ev, 1, NULL, 0, NULL) == 0);
    }
    pthread_t th[1 + ST_THIEVES];
    CHECK(pthread_create(&th[0], NULL, st_owner, NULL) == 0);
    for (int i = 1; i <= ST_THIEVES; i++) CHECK(pthread_create(&th[i], NULL, st_thief, (void *)(intptr_t)i) == 0);
    /* the sender: at most ST_LEAD ahead of the readers.  Loopback hands every datagram to the IP input queue of netisr first (net.route.netisr_maxqlen, 256
     * by default), which drops what does not fit: 4000 ahead lost about 400 of 20000 in 2 of 6 runs (a FreeBSD VM, 2026-11-27).  That queue is the host's, so
     * other loopback traffic fills it too: 200 ahead still lost 21 in CI, where other tests run beside this one (PR #295, 2026-11-28).
     * A datagram that reached the socket cannot be lost by the protocol here: the owner polls it every 10 ms until the end (level-triggered) and reads
     * until a short batch.  So a missing number is checked against the kernel's drop counters (kernel_udp_drops()) and sent again, for ST_SECONDS
     * at most (not a number of rounds: under a flood on lo0 five were not enough): the run fails if
     * more are missing than the kernel dropped, or if a number sent again is never read. */
    uint64_t drops0 = kernel_udp_drops();
    st_drops_start = drops0;
    for (uint32_t v = 0; v < ST_N; v++) st_send(sc, &a, v);
    int sent = ST_N, missing = st_wait_read(), resent = 0;
    uint64_t dropped = 0;
    const time_t end = time(NULL) + ST_SECONDS;
    for (int round = 0; missing > 0 && time(NULL) < end; round++) {
        const uint64_t d = kernel_udp_drops() - drops0;
        printf("  round %d: %d missing, the kernel dropped %llu meanwhile (host-wide: the IP input queue + full UDP socket buffers)\n", round, missing,
               (unsigned long long)d);
        CHECK((uint64_t)missing <= d);                     /* (more missing than the kernel dropped: the protocol lost some) */
        if ((uint64_t)missing > d) break;
        dropped += (uint64_t)missing;
        drops0 = kernel_udp_drops();
        for (uint32_t v = 0; v < ST_N; v++)
            if (!atomic_load(&st_seen[v])) { st_send(sc, &a, v); sent++; resent++; }
        missing = st_wait_read();
    }
    atomic_store(&st_stop, true);
    for (int i = 1; i <= ST_THIEVES; i++) {
        struct kevent ev;
        EV_SET(&ev, STEAL_WAKE_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
        (void)kevent(st_kq[i], &ev, 1, NULL, 0, NULL);
    }
    for (int i = 0; i <= ST_THIEVES; i++) pthread_join(th[i], NULL);
    missing = st_missing();
    const int stolen = atomic_load(&st_read_by[1]) + atomic_load(&st_read_by[2]);
    CHECK(atomic_load(&st_read_total) == ST_N && missing == 0 && atomic_load(&st_dups) == 0 && atomic_load(&st_bad) == 0);
    CHECK(stolen > 0);
    printf("  read %d of %d (sent %d; owner %d, thieves %d + %d), missing %d, duplicates %d, bad %d; sent again %d (dropped by the kernel %llu)\n",
           atomic_load(&st_read_total), ST_N, sent, atomic_load(&st_read_by[0]), atomic_load(&st_read_by[1]), atomic_load(&st_read_by[2]), missing,
           atomic_load(&st_dups), atomic_load(&st_bad), resent, (unsigned long long)dropped);
    int sa;
    CHECK(steal_pick(1, &sa) == -1);                       /* (the owner cleared its mark) */
    for (int i = 0; i <= ST_THIEVES; i++) close(st_kq[i]);
    close(st_fd);
    close(sc);
    steal_setup(0);
    g_be_udp_count = saved_count;
}

/* 0.7 the paused mark between the owner and the thieves (worker_udp_steal(), review of #402): a thief decides by the owner's stale clock that a paused
 * socket's queries are stale, and between that decision and its read the owner may resume, or another thief may read the socket empty.  Real threads
 * (run under ThreadSanitizer by test_park_worker-tsan); the moment between the decision and the read is held open by g_test_steal_stale_hook, so
 * the interleavings are the same in every run.  (A) The owner resumes meanwhile: the thief drops nothing of what the owner reads now.  (B) Two
 * thieves decided on one stale backlog: the first drops it, the second nothing of what came after.  (C) A free run for TSan: the owner pausing
 * and resuming, two thieves picking and stealing, the test's clock moving.  The queries are never run here (dropped, or left for the owner), so
 * any datagram will do.  Worker 1 is the owner (router 1 of 2), workers 0 and 2 the thieves (router 0) */
#define SR_ADDR 5
#define SR_RUN 2000
static _Atomic int sr_arrived;
static _Atomic bool sr_go[3], sr_stop;
typedef struct { udp_pass_t pass; int reply_fd; int got; long loops; } sr_thief_t;

static void sr_hook(int self) {
    atomic_fetch_add(&sr_arrived, 1);
    for (int i = 0; i < 50000 && self >= 0 && self < 3 && !atomic_load(&sr_go[self]); i++) usleep(100);   /* (bounded: 5 s) */
}

static void *sr_thief_once(void *arg) {
    sr_thief_t *t = arg;
    t->got = worker_udp_steal(&t->pass, 1, SR_ADDR, t->reply_fd);
    return NULL;
}

static void *sr_owner_resume(void *arg) {
    (void)arg;
    for (int i = 0; i < 50000 && atomic_load(&sr_arrived) < 1; i++) usleep(100);
    steal_paused_note(1, SR_ADDR, 0);                 /* (what worker_udp_rx() does once open again, before its first batch) */
    atomic_store(&sr_go[0], true);
    return NULL;
}

static _Atomic int sr_started;                      /* (the free run: thieves that entered their loop) */

static void *sr_owner_run(void *arg) {
    const uint32_t base = *(const uint32_t *)arg;
    /* (the owner starts once both thieves run: a slow host may not schedule a thief before the owner's loop ends, and then that thief never looks
     *  at the paused mark: CI flake row 125, "rounds 0 + 3580"; bounded: 5 s) */
    for (int i = 0; i < 50000 && atomic_load(&sr_started) < 2; i++) usleep(100);
    for (int i = 0; i < SR_RUN; i++) {
        steal_paused_note(1, SR_ADDR, base - 600 + (uint32_t)i);   /* (paused, its clock 600 ms back: stale for the thieves) */
        (void)steal_owner_note(1, SR_ADDR, 2, false);
        atomic_fetch_add(&g_test_now_ms, 1);
        steal_paused_note(1, SR_ADDR, 0);
        (void)steal_owner_note(1, SR_ADDR, 0, true);
    }
    return NULL;
}

static void *sr_thief_run(void *arg) {
    sr_thief_t *t = arg;
    atomic_fetch_add(&sr_started, 1);                 /* (sr_stop is set only after the owner ends, and the owner waits for this: one round at least) */
    while (!atomic_load(&sr_stop)) {
        int a = -1;
        const int v = steal_pick(t->pass.worker_idx, &a);
        if (v >= 0) (void)worker_udp_steal(&t->pass, v, a, t->reply_fd);
        t->loops++;
    }
    return NULL;
}

/* the datagrams held by socket fd, read off it */
static int sr_left(int fd) {
    uint8_t b[64];
    int n = 0;
    while (recv(fd, b, sizeof(b), MSG_DONTWAIT) >= 0) n++;
    return n;
}

static void test_steal_paused_race(void) {
    printf("[work stealing: the paused mark between an owner and two thieves (threads)]\n");
    const int saved_count = g_be_udp_count, nr0 = g_num_frontend_routers, fd0 = g_be_udp_fds[1][SR_ADDR];
    const bool adm0 = g_reply_admit;
    g_be_udp_count = SR_ADDR + 1;
    steal_setup(3);
    g_num_frontend_routers = 2;
    g_reply_admit = true;
    int vs = socket(AF_INET, SOCK_DGRAM, 0), sc = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(vs >= 0 && sc >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
#if defined(__FreeBSD__) || defined(__APPLE__)
    a.sin_len = sizeof(a);
#endif
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    CHECK(bind(vs, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(vs, (struct sockaddr *)&a, &al) == 0);
    fcntl(vs, F_SETFL, fcntl(vs, F_GETFL, 0) | O_NONBLOCK);
    g_be_udp_fds[1][SR_ADDR] = vs;
    static udp_batch_ctx_t sb[3];
    static worker_ctx_t sx[3];                      /* (a batch read by mistake is counted, not run on a NULL context: a check fails, not the run) */
    static sr_thief_t th[3];
    int rp[3][2];
    for (int i = 0; i < 3; i += 2) {
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, rp[i]) == 0);
        memset(&th[i], 0, sizeof(th[i]));
        th[i].pass.batch = &sb[i];
        th[i].pass.ctx = &sx[i];
        th[i].pass.worker_idx = i;
        th[i].reply_fd = rp[i][0];
    }
    const uint32_t TB = admit_now_ms() + 100000;      /* (after every time the tests before published) */
    atomic_store(&g_test_now_ms, TB);
    g_test_steal_stale_hook = sr_hook;
    const uint64_t st0 = ipcd_total(IPCD_WADMIT_STALE);
    #define SR_SEND(n) do { for (int i_ = 0; i_ < (n); i_++) CHECK(udp_send_queued(sc, &a, vs, "query", 5)); } while (0)
    #define SR_RESET() do { atomic_store(&sr_arrived, 0); for (int i_ = 0; i_ < 3; i_++) atomic_store(&sr_go[i_], false); } while (0)
    pthread_t to, t0, t2;

    /* (A) paused with a clock 600 ms back, 3 queries; thief 0 decides they are stale, then the owner resumes before its read */
    SR_RESET();
    steal_paused_note(1, SR_ADDR, TB - 600);
    CHECK(steal_owner_note(1, SR_ADDR, 2, false) == 0);
    SR_SEND(3);
    CHECK(pthread_create(&to, NULL, sr_owner_resume, NULL) == 0);
    CHECK(pthread_create(&t0, NULL, sr_thief_once, &th[0]) == 0);
    pthread_join(t0, NULL);
    pthread_join(to, NULL);
    CHECK(atomic_load(&sr_arrived) == 1 && th[0].got == 0 && ipcd_total(IPCD_WADMIT_STALE) == st0);
    CHECK(sr_left(vs) == 3);                          /* (the owner's to answer) */

    /* (B) paused again (1 s on, its clock 600 ms back: stale whatever (A) left in emptied_ms), 3 stale queries; both thieves decide, thief 0
     * reads them empty, 2 queries come, then thief 2 goes on */
    SR_RESET();
    atomic_store(&g_test_now_ms, TB + 1000);
    steal_paused_note(1, SR_ADDR, TB + 400);
    const uint64_t st1 = ipcd_total(IPCD_WADMIT_STALE);
    SR_SEND(3);
    CHECK(pthread_create(&t0, NULL, sr_thief_once, &th[0]) == 0);
    CHECK(pthread_create(&t2, NULL, sr_thief_once, &th[2]) == 0);
    for (int i = 0; i < 50000 && atomic_load(&sr_arrived) < 2; i++) usleep(100);
    CHECK(atomic_load(&sr_arrived) == 2);
    atomic_store(&sr_go[0], true);
    pthread_join(t0, NULL);
    CHECK(th[0].got == 0 && ipcd_total(IPCD_WADMIT_STALE) == st1 + 3);
    SR_SEND(2);
    atomic_store(&sr_go[2], true);
    pthread_join(t2, NULL);
    CHECK(th[2].got == 0 && ipcd_total(IPCD_WADMIT_STALE) == st1 + 3);
    CHECK(sr_left(vs) == 2);                          /* (came after the backlog: not stale, not dropped) */

    /* (C) the free run: nothing queued, nothing to drop; ThreadSanitizer looks at the accesses */
    g_test_steal_stale_hook = NULL;
    steal_paused_note(1, SR_ADDR, 0);
    CHECK(steal_owner_note(1, SR_ADDR, 0, true) == 0);
    atomic_store(&sr_stop, false);
    atomic_store(&sr_started, 0);
    uint32_t base = TB + 2000;
    const uint64_t st_run = ipcd_total(IPCD_WADMIT_STALE);
    atomic_store(&g_test_now_ms, base);
    CHECK(pthread_create(&t0, NULL, sr_thief_run, &th[0]) == 0);
    CHECK(pthread_create(&t2, NULL, sr_thief_run, &th[2]) == 0);
    CHECK(pthread_create(&to, NULL, sr_owner_run, &base) == 0);
    pthread_join(to, NULL);
    atomic_store(&sr_stop, true);
    pthread_join(t0, NULL);
    pthread_join(t2, NULL);
    uint32_t pf = 0;
    int sa = -1;
    CHECK(th[0].loops > 0 && th[2].loops > 0 && ipcd_total(IPCD_WADMIT_STALE) == st_run);
    CHECK(steal_paused_mask(1, SR_ADDR, &pf) == 0 && pf == 0 && steal_pick(0, &sa) == -1);
    printf("  thieves' rounds in the free run: %ld + %ld\n", th[0].loops, th[2].loops);
    #undef SR_SEND
    #undef SR_RESET

    atomic_store(&g_test_now_ms, 0);
    steal_owner_reset(1);
    g_be_udp_fds[1][SR_ADDR] = fd0;
    for (int i = 0; i < 3; i += 2) { close(rp[i][0]); close(rp[i][1]); }
    close(vs);
    close(sc);
    steal_setup(0);
    g_reply_admit = adm0;
    g_num_frontend_routers = nr0;
    g_be_udp_count = saved_count;
}

/* C1-f: ipc_reply_flush() can sleep up to 50 ms on a full queue to the router, so it must never run inside a read section: every send is looked at, and
 * the section of this thread (t_rcu_own_observed names the slot that rcu_reader_enter() took) must be idle.  Before the batch-level section, udp_one()
 * flushed the 16th reply of a batch before it left its own. */
static _Atomic int rcu_probe_calls, rcu_probe_inside;
static ssize_t rcu_probe_sendmsg(int fd, const struct msghdr *m, int flags) {
    atomic_fetch_add_explicit(&rcu_probe_calls, 1, memory_order_relaxed);
    if (t_rcu_own_observed && atomic_load_explicit(t_rcu_own_observed, memory_order_relaxed) != RCU_EPOCH_IDLE)
        atomic_fetch_add_explicit(&rcu_probe_inside, 1, memory_order_relaxed);
    return sendmsg(fd, m, flags);
}

int main(void) {
    printf("[a worker parks a query for a zone that is not in memory]\n");
    char dir[] = "/tmp/karidns_parkw_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char zf[300], conf[1200];
    snprintf(zf, sizeof(zf), "%s/park.test.zone", dir);
    FILE *fp = fopen(zf, "w");
    CHECK(fp != NULL);
    fputs("$ORIGIN park.test.\n$TTL 300\n@ IN SOA ns.park.test. h.park.test. 1 7200 3600 1209600 300\n@ IN NS ns.park.test.\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n", fp);
    fclose(fp);
    snprintf(conf, sizeof(conf), "options { directory \"%s\"; };\n"
             "key \"k1\" { algorithm hmac-sha256; secret \"c2VjcmV0LWtleS1vbmUtMTIzNDU2Nzg5MDEyMzQ1Ng==\"; };\n"
             "view \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir, zf);
    static server_config_t cfg;
    CHECK(parse_named_conf(conf, &cfg) == 0);
    cfg.send_extended_errors = true;
    atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    rebuild_zone_db_from_config(&cfg, false);
    acquire_zone_snapshot()->cfg = NULL;         /* (the tests below put configurations in force without making the zones again: the one in force counts, snapshot_config()) */
    zdir_elem_t *el = the_elem();
    CHECK(el != NULL && zdir_entry(el) != NULL);
    zone_db_entry_t *entry = zdir_entry(el);

    static worker_ctx_t wctx;
    memset(&wctx, 0, sizeof(wctx));
    static compress_ctx_t cc;
    memset(&cc, 0, sizeof(cc));
    int sk[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sk) == 0);
    int sndbuf = 1 << 20;
    setsockopt(sk[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    setsockopt(sk[1], SOL_SOCKET, SO_RCVBUF, &sndbuf, sizeof(sndbuf));

    park_table_t table;
    CHECK(park_init(&table, 8));
    park_register_worker(0, -1);
    udp_pass_t w;
    memset(&w, 0, sizeof(w));
    w.ctx = &wctx;
    w.batch = &wctx.batch;
    w.cc = &cc;
    w.active_fd = sk[0];
    w.park = &table;
    w.worker_idx = 0;
    w.park_timeout_ms = 5000;
    udp_batch_ctx_t *batch = &wctx.batch;
    uint8_t *rx = batch->rx_buffers[0];
    g_ipc_sendmsg_fn = rcu_probe_sendmsg;                                    /* C1-f: every reply flush of this test is looked at (the checks below, and at the end) */

    #define SEND_QUERY(id, edns, pad) do { size_t ql_ = build_query(rx + sizeof(udp_ipc_t), (id), (edns), (pad)); \
        mk_ipc((udp_ipc_t *)rx, 7, ql_); w.n_tx = 0; udp_one_rcu(&w, (udp_ipc_t *)rx, rx + sizeof(udp_ipc_t), (ssize_t)ql_); } while (0)
    #define FLUSH() do { if (w.n_tx > 0) { for (int k_ = 0; k_ < w.n_tx; k_++) send(sk[0], batch->tx_buffers[k_], batch->tx_iov[k_].iov_len, 0); w.n_tx = 0; } } while (0)

    /* -- in memory: answered at once, nothing parked */
    SEND_QUERY(0x1001, true, 0);
    CHECK(w.n_tx == 1 && table.nwait == 0);
    FLUSH();
    ans_t a = read_answer(sk[1]);
    CHECK(a.got && a.id == 0x1001 && a.rcode == 0 && a.ancount == 1 && a.ede == -1);

    /* -- not in memory: parked.  The first query for the zone asks for it, the second asks for nothing */
    atomic_store(&el->entry, NULL);
    atomic_store(&el->state, ZDIR_ST_ABSENT);
    SEND_QUERY(0x2001, true, 0);
    CHECK(w.n_tx == 0 && table.nwait == 1);
    park_fetch_req_t q;
    CHECK(park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.view, "default") == 0 && strcmp(q.zone, "park.test.") == 0 &&
          q.prio == KDB_FETCH_PRIO_QUERY && q.mode == KDB_FETCH_FULL);
    SEND_QUERY(0x2002, true, 0);
    CHECK(w.n_tx == 0 && table.nwait == 2 && !park_fetch_pop(park_fetch_ring(0), &q));
    CHECK(!read_answer_ms(sk[1], 0).got);                                    /* nothing was sent */

    /* -- the zone is back and the ingest thread says so: both are answered, on their socket, with their IDs */
    atomic_store(&el->entry, entry);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
    park_service(&w, -1);
    CHECK(table.nwait == 0 && table.nready == 0 && table.nfree == table.cap);
    ans_t a1 = read_answer(sk[1]), a2 = read_answer(sk[1]);
    CHECK(a1.got && a2.got && a1.sock_idx == 7 && a2.sock_idx == 7);
    CHECK((a1.id == 0x2001 && a2.id == 0x2002) || (a1.id == 0x2002 && a2.id == 0x2001));
    CHECK(a1.rcode == 0 && a1.ancount == 1 && a2.rcode == 0 && a2.ancount == 1);
    CHECK(!read_answer_ms(sk[1], 0).got);                                    /* once */

    /* -- 0.7 B3 phase 2, udp-receive backend: the query comes in on the worker's own UDP socket (worker_udp_rx(): the header from msg_name and the
     *    address the socket is bound to, socket index 2), is answered on the pair to the router with that index and the client's address; one for the
     *    zone that is not in memory parks with them and its answer, after the wake-up, goes out the same way (the entry's pair, not the pass's) */
    {
        int us = socket(AF_INET, SOCK_DGRAM, 0), uc = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(us >= 0 && uc >= 0);
        struct sockaddr_in ua, ucl;
        memset(&ua, 0, sizeof(ua));
        ua.sin_family = AF_INET;
#if defined(__FreeBSD__) || defined(__APPLE__)
        ua.sin_len = sizeof(ua);
#endif
        ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ucl = ua;
        socklen_t sl = sizeof(ua);
        CHECK(bind(us, (struct sockaddr *)&ua, sizeof(ua)) == 0 && getsockname(us, (struct sockaddr *)&ua, &sl) == 0);
        sl = sizeof(ucl);
        CHECK(bind(uc, (struct sockaddr *)&ucl, sizeof(ucl)) == 0 && getsockname(uc, (struct sockaddr *)&ucl, &sl) == 0);
        fcntl(us, F_SETFL, fcntl(us, F_GETFL, 0) | O_NONBLOCK);
        g_be_udp_count = 3;
        g_be_udp_wild[2] = false;
        struct sockaddr_storage bss;
        memset(&bss, 0, sizeof(bss));
        memcpy(&bss, &ua, sizeof(ua));
        CHECK(router_src_from_sockaddr(&bss, &g_be_udp_src[2]));
        const uint64_t q0 = atomic_load(&wctx.query_count), r0 = ipcd_wrecv(0);
        const uint64_t short0 = ipcd_total(IPCD_WURX_SHORT), trunc0 = ipcd_total(IPCD_WURX_TRUNC);
        uint8_t qb[600];
        #define UDP_IN(id) do { size_t ql_ = build_query(qb, (id), true, 0); CHECK(udp_send_queued(uc, &ua, us, qb, ql_)); } while (0)
        /* the raw answer on the router's pair: the header the router reads */
        #define RAW_ANSWER(hdr, id_out) do { uint8_t rb_[sizeof(udp_ipc_t) + 4096]; struct pollfd rp_ = { sk[1], POLLIN, 0 }; ssize_t rn_ = poll(&rp_, 1, 1000) == 1 ? \
            recv(sk[1], rb_, sizeof(rb_), 0) : -1; CHECK(rn_ > (ssize_t)sizeof(udp_ipc_t) + 12); memset(&(hdr), 0, sizeof(hdr)); (id_out) = 0; \
            if (rn_ > (ssize_t)sizeof(udp_ipc_t) + 12) { memcpy(&(hdr), rb_, sizeof(hdr)); (id_out) = (uint16_t)((rb_[sizeof(udp_ipc_t)] << 8) | rb_[sizeof(udp_ipc_t) + 1]); } } while (0)

        udp_ipc_t rh;
        uint16_t rid;
        UDP_IN(0x6101);                                              /* in memory: answered at once */
        CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1 && w.n_tx == 0 && table.nwait == 0);
        RAW_ANSWER(rh, rid);
        CHECK(rid == 0x6101 && rh.sock_fd_idx == 2 && rh.addr_len == sizeof(struct sockaddr_in) && rh.client_addr.sin.sin_port == ucl.sin_port &&
              rh.client_addr.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(rh.has_source_addr && rh.source_addr.sin.sin_family == AF_INET && rh.source_addr.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));

        atomic_store(&el->entry, NULL);                              /* not in memory: parked, nothing sent, the zone asked for */
        UDP_IN(0x6102);
        CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1 && table.nwait == 1);
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "park.test.") == 0);
        CHECK(!read_answer_ms(sk[1], 0).got);
        atomic_store(&el->entry, entry);
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
        w.active_fd = -1;                                            /* (the parked entry knows the pair; the pass's is not used) */
        park_service(&w, -1);
        w.active_fd = sk[0];
        CHECK(table.nwait == 0 && table.nready == 0);
        RAW_ANSWER(rh, rid);
        CHECK(rid == 0x6102 && rh.sock_fd_idx == 2 && rh.client_addr.sin.sin_port == ucl.sin_port && rh.has_source_addr &&
              rh.source_addr.sin.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(!read_answer_ms(sk[1], 0).got);                              /* once */

        /* a datagram shorter than a DNS header and one larger than the buffer (cut: MSG_TRUNC) are dropped and counted, never run */
        CHECK(udp_send_queued(uc, &ua, us, "short", 5));
        static uint8_t big[5000];
        memset(big, 0, sizeof(big));
        CHECK(udp_send_queued(uc, &ua, us, big, sizeof(big)));
        int runs = 0;
        for (int i = 0; i < 200 && (ipcd_total(IPCD_WURX_SHORT) < short0 + 1 || ipcd_total(IPCD_WURX_TRUNC) < trunc0 + 1); i++) {   /* (bounded: 2 s) */
            runs += worker_udp_rx(&w, us, 2, sk[0]);
            usleep(10000);
        }
        CHECK(runs == 0 && ipcd_total(IPCD_WURX_SHORT) == short0 + 1 && ipcd_total(IPCD_WURX_TRUNC) == trunc0 + 1);
        CHECK(!read_answer_ms(sk[1], 0).got);
        CHECK(atomic_load(&wctx.query_count) == q0 + 2 && ipcd_wrecv(0) == r0 + 2);
        /* a socket index the Backend does not have reads nothing */
        UDP_IN(0x6103);
        CHECK(worker_udp_rx(&w, us, 3, sk[0]) == 0 && worker_udp_rx(&w, us, -1, sk[0]) == 0);
        CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1);
        RAW_ANSWER(rh, rid);
        CHECK(rid == 0x6103 && rh.sock_fd_idx == 2);

        /* Hot path (C2-a): a socket of one address is read with recvfrom() (the wildcard read, recvmmsg() with a cmsg, is run on the same socket for the
         * other half).  A datagram of 0 bytes takes a slot and is counted (short); it never ends the read, and UDP_BATCH_SIZE of them in a row are not
         * 'the queue is empty' (the event is EV_CLEAR: nothing raises it again for the queries behind them).  So 2 batches and more of them, then a
         * query, are read by ONE call, which answers it, and the socket is empty after; a cut datagram (BUFFER_SIZE + 1) is counted (trunc) and the
         * query behind it answered; a datagram of exactly BUFFER_SIZE is not cut */
        for (int wild = 0; wild < 2; wild++) {
            g_be_udp_wild[2] = wild != 0;
            const uint64_t s1 = ipcd_total(IPCD_WURX_SHORT), t1 = ipcd_total(IPCD_WURX_TRUNC);
            uint8_t sink[16];
            CHECK(udp_send_queued_empty(uc, &ua, us, 2 * UDP_BATCH_SIZE + 4));
            UDP_IN(0x6110 + wild);
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1);
            RAW_ANSWER(rh, rid);
            CHECK(rid == 0x6110 + wild && rh.sock_fd_idx == 2 && rh.client_addr.sin.sin_port == ucl.sin_port);
            CHECK(ipcd_total(IPCD_WURX_SHORT) == s1 + 2 * UDP_BATCH_SIZE + 4);
            CHECK(recv(us, sink, sizeof(sink), MSG_DONTWAIT) < 0 && errno == EAGAIN);       /* (read to the end) */
            CHECK(!read_answer_ms(sk[1], 0).got);
            /* exactly UDP_BATCH_SIZE short datagrams, nothing behind: 15 zero-byte + 1 one-byte, all 16 queued on `us` before the single
             * worker_udp_rx() call */
            CHECK(udp_send_queued_empty(uc, &ua, us, UDP_BATCH_SIZE - 1));
            CHECK(udp_send_queued(uc, &ua, us, "x", 1));
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 0 && ipcd_total(IPCD_WURX_SHORT) == s1 + 3 * UDP_BATCH_SIZE + 4);
            CHECK(recv(us, sink, sizeof(sink), MSG_DONTWAIT) < 0 && errno == EAGAIN);
            /* a datagram of exactly BUFFER_SIZE is not cut (kills r >= BUFFER_SIZE mutant); one byte over is counted (trunc), then a query */
            static uint8_t over[4097];
            memset(over, 0, sizeof(over));
            CHECK(udp_send_queued(uc, &ua, us, over, BUFFER_SIZE));
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1 && ipcd_total(IPCD_WURX_TRUNC) == t1);
            CHECK(recv(us, sink, sizeof(sink), MSG_DONTWAIT) < 0 && errno == EAGAIN);
            (void)read_answer_ms(sk[1], 50);
            CHECK(udp_send_queued(uc, &ua, us, over, sizeof(over)));
            UDP_IN(0x6120 + wild);
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1);
            RAW_ANSWER(rh, rid);
            CHECK(rid == 0x6120 + wild && ipcd_total(IPCD_WURX_TRUNC) == t1 + 1);
            CHECK(recv(us, sink, sizeof(sink), MSG_DONTWAIT) < 0 && errno == EAGAIN);
        }
        g_be_udp_wild[2] = false;

        /* -- 0.7 work stealing: the socket `us` is worker 1's now; worker 0 (this pass, with the park table) is the
         *    thief.  A stolen batch is run as worker 0's own: its frames go on worker 0's pair (sk) with the listen address's index 2, so the router
         *    sends them on worker 0's socket of the same address (same address and port); stolen / lent count it; what is left stays for the owner */
        {
            int stk = kqueue();
            CHECK(stk >= 0);
            struct kevent kreg;
            EV_SET(&kreg, STEAL_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);  /* (as worker_thread_func() registers it) */
            CHECK(kevent(stk, &kreg, 1, NULL, 0, NULL) == 0);
            g_be_udp_fds[1][2] = us;
            g_be_udp_fds[0][2] = -1;
            steal_setup(1);
            CHECK(!steal_on());                                      /* one worker: nobody to steal from */
            CHECK(steal_owner_note(1, 2, 2, false) == 0 && worker_udp_steal(&w, 1, 2, sk[0]) == 0);
            steal_setup(2);
            CHECK(steal_on());
            steal_register(0, stk);
            steal_register(-1, stk);
            steal_register(2, stk);                                  /* (no such worker: nothing) */
            #define QUEUE(n, id0) do { for (int i_ = 0; i_ < (n); i_++) { size_t ql_ = build_query(qb, (uint16_t)((id0) + i_), true, 0); \
                CHECK(udp_send_queued(uc, &ua, us, qb, ql_)); } } while (0)
            /* the frames on the pair: how many, all with index 2 and this client; returns the number read */
            #define FRAMES(want) do { int nf_ = 0, bad_ = 0; uint8_t fb_[65536]; for (int t_ = 0; t_ < 100 && nf_ < (want); t_++) { \
                struct pollfd fp_ = { sk[1], POLLIN, 0 }; if (poll(&fp_, 1, 20) != 1) continue; ssize_t fn_ = recv(sk[1], fb_, sizeof(fb_), 0); \
                size_t fo_ = 0; const udp_ipc_t *fm_; while (fn_ > 0 && udp_ipc_frame_next(fb_, (size_t)fn_, &fo_, &fm_) == UDP_IPC_FRAME_OK) { nf_++; \
                if (fm_->sock_fd_idx != 2 || fm_->client_addr.sin.sin_port != ucl.sin_port) bad_++; } } \
                CHECK(nf_ == (want) && bad_ == 0); if (nf_ != (want) || bad_) printf("    frames %d (want %d), bad %d\n", nf_, (want), bad_); \
                CHECK(!read_answer_ms(sk[1], 0).got); } while (0)

            const uint64_t s0 = steal_stolen(0), l1 = steal_lent(1), r0w = ipcd_wrecv(0), q0w = atomic_load(&wctx.query_count);
            QUEUE(40, 0x6200);
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == UDP_BATCH_SIZE);      /* one batch, not the whole queue */
            CHECK(steal_stolen(0) == s0 + UDP_BATCH_SIZE && steal_lent(1) == l1 + UDP_BATCH_SIZE);
            CHECK(ipcd_wrecv(0) == r0w + UDP_BATCH_SIZE && atomic_load(&wctx.query_count) == q0w + UDP_BATCH_SIZE);
            FRAMES(UDP_BATCH_SIZE);
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 40 - UDP_BATCH_SIZE);  /* the rest is still there for the owner */
            FRAMES(40 - UDP_BATCH_SIZE);
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0);                  /* empty: nothing, nothing counted */
            CHECK(steal_stolen(0) == s0 + UDP_BATCH_SIZE);
            /* arguments the thief must not act on: itself, a worker or an address that does not exist, a socket it does not hold */
            CHECK(worker_udp_steal(&w, 0, 2, sk[0]) == 0 && worker_udp_steal(&w, 2, 2, sk[0]) == 0 && worker_udp_steal(&w, -1, 2, sk[0]) == 0);
            CHECK(worker_udp_steal(&w, 1, 3, sk[0]) == 0 && worker_udp_steal(&w, 1, -1, sk[0]) == 0);
            g_be_udp_fds[1][2] = -1;
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0);
            g_be_udp_fds[1][2] = us;
            w.worker_idx = 5;                                                /* (a thief that is not a worker) */
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0);
            w.worker_idx = 0;

            /* the owner's mark: one full batch is not "behind", the second in the same wake is; a short batch clears it; two addresses count once */
            int sa = -1;
            CHECK(steal_pick(0, &sa) == -1);
            CHECK(steal_owner_note(1, 2, 1, false) == 0 && steal_pick(0, &sa) == -1);
            CHECK(steal_owner_note(1, 2, 2, false) == 0 && steal_pick(0, &sa) == 1 && sa == 2);   /* (nobody sleeps: nobody woken) */
            CHECK(steal_owner_note(1, 2, 3, false) == 0 && steal_pick(1, &sa) == -1);            /* (set already; a worker never picks itself) */
            CHECK(steal_owner_note(1, 6, 2, false) == 0 && steal_pick(0, &sa) == 1 && sa == 6);   /* (no thief read 6 yet, 2 was read above) */
            CHECK(steal_owner_note(1, 2, 0, true) == 0 && steal_pick(0, &sa) == 1 && sa == 6);
            CHECK(steal_owner_note(1, 6, 0, true) == 0 && steal_pick(0, &sa) == -1);
            CHECK(steal_owner_note(1, 6, 0, true) == 0);                    /* (cleared already) */
            CHECK(steal_owner_note(1, -1, 2, false) == 0 && steal_owner_note(1, MAX_BIND_ADDRS, 2, false) == 0 && steal_owner_note(7, 2, 2, false) == 0);
            CHECK(steal_pick(-1, &sa) == -1 && steal_pick(2, &sa) == -1);

            /* the thief's waits: right away after a full batch, warm while a worker is busy and for STEAL_LINGER_POLLS looks after, then asleep */
            steal_thief_t th = { 0 };
            CHECK(steal_thief_step(&th, 0, 0) == STEAL_BLOCK);
            CHECK(steal_thief_step(&th, 0, UDP_BATCH_SIZE) == STEAL_NOW);
            for (int i = 0; i < STEAL_LINGER_POLLS; i++) CHECK(steal_thief_step(&th, 0, 3) == STEAL_WARM);
            CHECK(steal_thief_step(&th, 0, 0) == STEAL_BLOCK);
            CHECK(steal_owner_note(1, 2, 2, false) == 0);
            for (int i = 0; i < STEAL_LINGER_POLLS + 2; i++) CHECK(steal_thief_step(&th, 0, 0) == STEAL_WARM);   /* (busy: warm however long) */
            CHECK(steal_owner_note(1, 2, 0, true) == 0);

            /* sleeping and waking: a worker that sleeps is woken once, by EVFILT_USER on its kqueue, when another falls behind; one that went to sleep
             * while another was busy does not sleep (the order of the two stores and loads) */
            struct kevent kev;
            const struct timespec zero = { 0, 0 };
            CHECK(steal_may_sleep(0));                                       /* nothing busy: it may sleep (marked cold) */
            CHECK(steal_owner_note(1, 2, 2, false) == 1);                    /* worker 0 woken */
            CHECK(kevent(stk, NULL, 0, &kev, 1, &zero) == 1 && kev.filter == EVFILT_USER && kev.ident == STEAL_WAKE_IDENT);
            CHECK(kevent(stk, NULL, 0, &kev, 1, &zero) == 0);                /* once */
            CHECK(!steal_may_sleep(0));                                      /* busy now: stays awake */
            CHECK(steal_owner_note(1, 2, 0, true) == 0 && steal_owner_note(1, 2, 2, false) == 0);   /* (not cold: nobody woken) */
            CHECK(steal_owner_note(1, 2, 0, true) == 0);
            CHECK(steal_may_sleep(0));
            steal_awake(0);                                                  /* woken by its own socket: no longer cold */
            CHECK(steal_owner_note(1, 2, 2, false) == 0 && kevent(stk, NULL, 0, &kev, 1, &zero) == 0);
            CHECK(steal_owner_note(1, 2, 0, true) == 0);
            CHECK(steal_may_sleep(-1) && steal_may_sleep(2));                /* (not a worker: may sleep, nothing marked) */
            steal_awake(-1);
            steal_awake(1);                                                  /* (not cold: nothing to do) */
            /* ... and a full stolen batch wakes one more sleeper (the thieves grow with the backlog) */
            CHECK(steal_may_sleep(0));
            CHECK(steal_thief_step(&th, 1, UDP_BATCH_SIZE) == STEAL_NOW);
            CHECK(kevent(stk, NULL, 0, &kev, 1, &zero) == 1 && kev.ident == STEAL_WAKE_IDENT);

            /* nobody asleep: a full stolen batch wakes nobody (the count of sleepers is read, not the slots); going to sleep twice counts once */
            CHECK(steal_thief_step(&th, 1, UDP_BATCH_SIZE) == STEAL_NOW && kevent(stk, NULL, 0, &kev, 1, &zero) == 0);
            CHECK(steal_may_sleep(0) && steal_may_sleep(0));
            CHECK(steal_thief_step(&th, 1, UDP_BATCH_SIZE) == STEAL_NOW && kevent(stk, NULL, 0, &kev, 1, &zero) == 1);
            CHECK(steal_thief_step(&th, 1, UDP_BATCH_SIZE) == STEAL_NOW && kevent(stk, NULL, 0, &kev, 1, &zero) == 0);   /* (once: the count is 0 again) */
            /* a worker that ended (its kqueue given up, -1) is not triggered: its kqueue may be closed and the number reused */
            steal_register(0, -1);
            CHECK(steal_may_sleep(0) && steal_thief_step(&th, 1, UDP_BATCH_SIZE) == STEAL_NOW && kevent(stk, NULL, 0, &kev, 1, &zero) == 0);
            steal_register(0, stk);

            /* the owner's own read loop marks it: 40 queued = 16 + 16 + 8; the second full batch wakes the sleeping worker 0, the short one clears it */
            w.worker_idx = 1;
            CHECK(steal_may_sleep(0));
            QUEUE(40, 0x6300);
            CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 40);
            FRAMES(40);
            CHECK(kevent(stk, NULL, 0, &kev, 1, &zero) == 1 && kev.ident == STEAL_WAKE_IDENT);
            CHECK(steal_pick(0, &sa) == -1);                                 /* drained: not busy any more */
            QUEUE(20, 0x6400);                                               /* 16 + 4: one full batch only, not behind */
            CHECK(steal_may_sleep(0) && worker_udp_rx(&w, us, 2, sk[0]) == 20);
            FRAMES(20);
            CHECK(kevent(stk, NULL, 0, &kev, 1, &zero) == 0);
            steal_awake(0);

            /* a source gives a worker at most g_worker_rx_turn full batches a turn, so that its TCP clients and its other work get their time when the
             * source is never empty: what is left is marked (the next kevent() does not wait) and read in the next turn.  It stays busy for the
             * thieves and is not paused; a backlog of exactly the turn's batches is read empty the next time */
            {
                const int turn0 = g_worker_rx_turn, pair0 = g_ipc_fds[0][1][1], nrt0 = g_num_frontend_routers;
                uint32_t pfrom = 0;
                CHECK(turn0 == 64 && w.adm_nwait == 0 && !w.rx_more);
                g_worker_rx_turn = 2;
                QUEUE(40, 0x6420);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE && w.rx_more && w.adm_nwait == 1 && w.adm_udp[2].waiting);
                CHECK(steal_pick(0, &sa) == 1 && sa == 2 && steal_paused_mask(1, 2, &pfrom) == 0);
                CHECK(worker_admit_resume(&w, sk[0]) == 0 && w.rx_more && w.adm_nwait == 1);   /* (the same turn: not a second share) */
                #define NEXT_TURN() do { w.turn++; w.rx_more = false; } while (0)      /* (as the loop after its kevent()) */
                NEXT_TURN();
                CHECK(worker_admit_resume(&w, sk[0]) == 40 - 2 * UDP_BATCH_SIZE && !w.rx_more && w.adm_nwait == 0 && !w.adm_udp[2].waiting);
                CHECK(steal_pick(0, &sa) == -1);
                FRAMES(40);
                QUEUE(2 * UDP_BATCH_SIZE, 0x6420);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE && w.rx_more && w.adm_nwait == 1);
                NEXT_TURN();
                CHECK(worker_admit_resume(&w, sk[0]) == 0 && !w.rx_more && w.adm_nwait == 0 && steal_pick(0, &sa) == -1);
                FRAMES(2 * UDP_BATCH_SIZE);
                /* ... or a thief read the rest meanwhile */
                QUEUE(40, 0x6420);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE);
                w.worker_idx = 0;
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 40 - 2 * UDP_BATCH_SIZE);
                w.worker_idx = 1;
                NEXT_TURN();
                CHECK(worker_admit_resume(&w, sk[0]) == 0 && !w.rx_more && w.adm_nwait == 0 && steal_pick(0, &sa) == -1);
                FRAMES(40);
                /* a source that stays full has its share in every turn, through its event (first here) or the resume, never both */
                QUEUE(5 * UDP_BATCH_SIZE, 0x6420);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE && worker_admit_resume(&w, sk[0]) == 0);
                NEXT_TURN();
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE && w.rx_more && worker_admit_resume(&w, sk[0]) == 0 && w.adm_nwait == 1);
                NEXT_TURN();
                CHECK(worker_admit_resume(&w, sk[0]) == UDP_BATCH_SIZE && !w.rx_more && w.adm_nwait == 0);
                FRAMES(5 * UDP_BATCH_SIZE);
                /* the queue of a router (udp-receive frontend) the same way */
                g_ipc_fds[0][1][1] = sk[0];
                g_num_frontend_routers = 1;
                for (int k = 0; k < UDP_BATCH_SIZE; k++) {                   /* (as the worker's thread at its start) */
                    memset(&w.batch->rx_msgs[k], 0, sizeof(w.batch->rx_msgs[k]));
                    w.batch->rx_iov[k].iov_base = w.batch->rx_buffers[k];
                    w.batch->rx_msgs[k].msg_hdr.msg_iov = &w.batch->rx_iov[k];
                    w.batch->rx_msgs[k].msg_hdr.msg_iovlen = 1;
                }
                const uint64_t n0 = atomic_load(&wctx.query_count);
                for (int i = 0; i < 40; i++) {
                    _Alignas(8) uint8_t m[sizeof(udp_ipc_t) + sizeof(qb)];
                    udp_ipc_t mh;
                    const size_t ql = build_query(m + sizeof(mh), (uint16_t)(0x6440 + i), true, 0);
                    mk_ipc(&mh, 2, ql);
                    mh.client_addr.sin.sin_port = ucl.sin_port;
                    memcpy(m, &mh, sizeof(mh));
                    CHECK(send(sk[1], m, sizeof(mh) + ql, 0) == (ssize_t)(sizeof(mh) + ql));
                }
                const int rp0 = atomic_load_explicit(&rcu_probe_calls, memory_order_relaxed);
                const int ri0 = atomic_load_explicit(&rcu_probe_inside, memory_order_relaxed);
                worker_ipc_rx(&w, sk[0]);
                CHECK(atomic_load(&wctx.query_count) == n0 + 2 * UDP_BATCH_SIZE && w.rx_more && w.adm_nwait == 1 && w.adm_ipc[0].waiting);
                CHECK(worker_admit_resume(&w, sk[0]) == 0 && atomic_load(&wctx.query_count) == n0 + 2 * UDP_BATCH_SIZE);
                NEXT_TURN();
                CHECK(worker_admit_resume(&w, sk[0]) == 0);
                CHECK(atomic_load(&wctx.query_count) == n0 + 40 && !w.rx_more && w.adm_nwait == 0 && !w.adm_ipc[0].waiting);
                /* C1-f: 40 queries = two full batches of 16 (the 16th reply fills tx_iov: flushed inside udp_one() before) and one of 8 */
                const int rp1 = atomic_load_explicit(&rcu_probe_calls, memory_order_relaxed);
                const int ri1 = atomic_load_explicit(&rcu_probe_inside, memory_order_relaxed);
                CHECK_MSG(rp1 >= rp0 + 3 && ri1 == ri0, "C1-f: %d sends for 40 queries, %d of them inside a read section", rp1 - rp0, ri1 - ri0);
                FRAMES(40);
                g_ipc_fds[0][1][1] = pair0;
                g_num_frontend_routers = nrt0;
                g_worker_rx_turn = turn0;
            }

            /* an admission pause ends the owner's loop without a short read: the socket stays marked busy and is marked paused, with the owner's stale
             * clock (re-audit R-I6); a paused socket is read only by a thief whose replies go to another router (with 2 routers worker 0 -> router 0,
             * worker 1 -> router 1), within that thief's own reply budget, and what waited in it QUERY_ADMIT_MS is dropped by the thief as the owner
             * would; the owner's next read clears both marks.  The admission's clock is the test's here (g_test_now_ms, AT()): no check depends on
             * how long a step took (review of #402) */
            CHECK(steal_owner_note(1, 2, 2, false) == 0 && steal_pick(0, &sa) == 1 && sa == 2);
            {
                static _Alignas(8) uint8_t fr[(sizeof(udp_ipc_t) + 20 + UDP_IPC_FRAME_ALIGN - 1) / UDP_IPC_FRAME_ALIGN * UDP_IPC_FRAME_ALIGN];   /* (room for the padding of a packed frame) */
                udp_ipc_t fh;
                memset(&fh, 0, sizeof(fh));
                fh.sock_fd_idx = 2;
                fh.payload_len = 20;
                memcpy(fr, &fh, sizeof(fh));
                memset(fr + sizeof(fh), 0, 20);
                struct iovec fv = { fr, sizeof(fr) }, fvs[UDP_BATCH_SIZE];
                #define FVS() fvs_fill(fvs, fv)      /* (frames of no client, all in fr, read off the pair by DRAIN_PAIR(), not FRAMES(); udp_ipc_pack() pads their lengths: set again) */
                #define DRAIN_PAIR() do { uint8_t db_[65536]; while (recv(sk[1], db_, sizeof(db_), MSG_DONTWAIT) > 0) {} } while (0)
                const bool adm0 = g_reply_admit;
                const int nr0 = g_num_frontend_routers;
                const uint64_t stale0 = ipcd_total(IPCD_WADMIT_STALE), wst0 = ipcw_get(0, IPCW_ADMIT_STALE), wst1 = ipcw_get(1, IPCW_ADMIT_STALE);
                const uint32_t T = admit_now_ms();
                #define AT(ms) atomic_store(&g_test_now_ms, T + (ms))
                g_reply_admit = true;
                g_num_frontend_routers = 2;
                const int f0 = be_udp_reply_router(0, g_num_frontend_routers), f1 = be_udp_reply_router(1, g_num_frontend_routers);
                AT(0);
                uint32_t pf = 0;
                CHECK(steal_paused_mask(1, 2, &pf) == 0 && pf == 0);
                CHECK(ipc_reply_flush(sk[0], &fv, 1) == 0);                  /* a reply the router does not take ... */
                AT(250);                                                     /* ... for 250 ms: the admission closes */
                QUEUE(3, 0x6450);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 0);                 /* paused: nothing read */
                CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == T + 250 && pf == w.adm_udp[2].drained_ms);   /* (read short before: from the pause) */
                CHECK(steal_pick(0, &sa) == 1 && sa == 2);                   /* still busy: worker 0 (router 0) may read it */
                /* a thief of the owner's router may not: it would only add to the router that is behind (1 router: every worker on it).  With nothing
                 * else busy it is told so (STEAL_PICK_PAUSED) and looks again at the admission's pace (STEAL_ADMIT), not every STEAL_POLL_US as when
                 * something it may read is busy: an idle worker polling would take CPU from the router that is behind (review of #402) */
                g_num_frontend_routers = 1;
                CHECK(steal_pick(0, &sa) == STEAL_PICK_PAUSED);
                {
                    steal_thief_t tp = { 0 };
                    CHECK(steal_thief_step(&tp, 0, STEAL_ADMIT_CLOSED) == STEAL_ADMIT && tp.linger == 0);
                    CHECK(steal_thief_step(&tp, 0, 0) == STEAL_WARM);
                }
                w.worker_idx = 0;
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0);              /* (asked all the same: nothing read) */
                g_num_frontend_routers = 2;
                CHECK(steal_owner_note(1, 6, 2, false) == 0 && steal_pick(0, &sa) == 1 && sa == 6);   /* (a busy address not paused goes first) */
                CHECK(steal_owner_note(1, 6, 0, true) == 0);
                /* a thief whose own replies wait for its router (here the same pair) cannot help: it says so, and waits as a paused worker does */
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED);
                /* the router takes the reply (its stamp handed back for both workers' entries); the owner's entry is not, so it stays paused */
                uint8_t rf[512];
                CHECK(recv(sk[1], rf, sizeof(rf), MSG_DONTWAIT) > 0);
                const uint32_t st = ((const udp_ipc_t *)rf)->sent_ms;
                CHECK(st == T);
                reply_seen_publish(f0, 0, st);
                /* the thief's budget for a paused socket: its queue with one more batch must leave within 50 ms at the rate its router takes it, from
                 * what that router hands back (the thief's frames numbered as a worker thread's; the number of the last one taken, reply_seq_publish()).
                 * 40 sent, 10 taken, no rate known yet: no, and it waits as a paused worker (STEAL_ADMIT_CLOSED); its router takes 20 in the next 50 ms
                 * (the thief's checks 10 ms apart): 400/s, 10 waiting + 16 = 65 ms: no; 2 waiting, 45 ms: the 3 queries.  A rate not sampled for 2 s is
                 * forgotten (review of #402: an old rate must not decide after the load changed): 1 waiting and no rate known: no */
                reply_age_t *ra = reply_age_of(sk[0]);
                CHECK(ra != NULL);
                const uint32_t q0s = ra->seq, n0s = ra->sent;
                #define QS(n) ((q0s + (n)) & 0xFFFFFFu)
                t_reply_seq_on = true;
                AT(250);
                CHECK(ipc_reply_flush(sk[0], FVS(), UDP_BATCH_SIZE) == 0 && ipc_reply_flush(sk[0], FVS(), UDP_BATCH_SIZE) == 0 && ipc_reply_flush(sk[0], FVS(), 8) == 0);
                DRAIN_PAIR();
                CHECK(ra->seq == QS(40) && ra->sent == n0s + 40);
                reply_seen_publish(f0, 0, T + 250);                          /* (all 40 stamped T + 250: the age says nothing here, the depth does) */
                reply_seq_publish(f0, 0, QS(10), T + 250);
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED && ra->rate == 0);
                for (uint32_t ms = 260; ms < 300; ms += 10) {
                    AT(ms);
                    CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED);
                }
                AT(300);
                reply_seq_publish(f0, 0, QS(30), T + 250);
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED && ra->rate == 400 && ra->rate_ms == T + 300);
                AT(305);
                reply_seq_publish(f0, 0, QS(38), T + 250);
                {
                    /* (0.7 #402: the thief's parked UDP queries are answers it owes its queue: 3 owed, 2 + 3 + 16 = 52.5 ms: no) */
                    struct park_table *pk0 = w.park;
                    park_table_t pt3;
                    memset(&pt3, 0, sizeof(pt3));
                    pt3.nudp = 3;
                    w.park = &pt3;
                    CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED);
                    w.park = pk0;
                }
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 3);               /* (the pause began 55 ms ago: fresh, answered) */
                FRAMES(3);
                reply_seen_publish(f0, 0, T + 305);                          /* (the router took the 3 answers but one, by its number) */
                reply_seq_publish(f0, 0, QS(42), T + 305);
                AT(2305);
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == STEAL_ADMIT_CLOSED && ra->rate == 0);   /* (2 s without a sample: not known) */
                reply_seq_publish(f0, 0, QS(43), T + 305);
                t_reply_seq_on = false;
                ra->seq = ra->sent = ra->rate = ra->rate_ms = 0;
                ra->win = false;
                #undef QS
                /* a stale read of nothing (the pause is 2 s old by the owner's clock and the socket is empty); then the thieves' empty reads keep the
                 * owner's queries fresh: 300 ms later a thief reads it empty again (not stale: by the read before); 300 ms after that the owner, open
                 * again, finds its own clock 2.65 s old, but the socket was read empty 300 ms ago: it answers its 2 queries (not stale), reads short
                 * and clears both marks */
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0 && ipcd_total(IPCD_WADMIT_STALE) == stale0);
                AT(2605);
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0);
                AT(2905);
                QUEUE(2, 0x6460);
                reply_seen_publish(f0, 0, T + 2905);
                reply_seen_publish(f1, 1, T + 2905);
                w.worker_idx = 1;
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 && ipcd_total(IPCD_WADMIT_STALE) == stale0);
                FRAMES(2);
                CHECK(steal_pick(0, &sa) == -1 && steal_paused_mask(1, 2, &pf) == 0 && pf == 0);
                /* a paused socket whose queries waited QUERY_ADMIT_MS by the owner's stale clock: a thief reads it empty without an answer (counted as
                 * stale) once that clock is QUERY_ADMIT_MS old, as the owner would on resume; the owner then reads it short with nothing dropped */
                AT(3000);
                CHECK(ipc_reply_flush(sk[0], &fv, 1) == 0);
                AT(3250);
                QUEUE(3, 0x6465);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 0);
                CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == T + 3250);
                CHECK(recv(sk[1], rf, sizeof(rf), MSG_DONTWAIT) > 0);
                const uint32_t st8 = ((const udp_ipc_t *)rf)->sent_ms;
                CHECK(st8 == T + 3000);
                reply_seen_publish(f0, 0, st8);                               /* (the thief's: open) */
                AT(3750);
                w.worker_idx = 0;
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 0 && ipcd_total(IPCD_WADMIT_STALE) == stale0 + 3);
                CHECK(ipcw_get(0, IPCW_ADMIT_STALE) == wst0 + 3 && ipcw_get(1, IPCW_ADMIT_STALE) == wst1);   /* (the thief 0 read it: ipcworker.0.admit_dropped_stale) */
                CHECK(!read_answer_ms(sk[1], 0).got);
                reply_seen_publish(f1, 1, st8);                               /* (the stamp taken, not the clock) */
                w.worker_idx = 1;
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 0 && ipcd_total(IPCD_WADMIT_STALE) == stale0 + 3);
                CHECK(steal_pick(0, &sa) == -1 && steal_paused_mask(1, 2, &pf) == 0);
                /* a pause that comes before any read (no second full batch, so no mark yet) marks the socket too: its queries are not left unread
                 * while the owner may not read (re-audit R-I6); the owner open again reads it short and clears the marks */
                AT(4000);
                CHECK(ipc_reply_flush(sk[0], &fv, 1) == 0);
                AT(4250);
                QUEUE(1, 0x6470);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 0);
                CHECK(steal_pick(0, &sa) == 1 && sa == 2);
                CHECK(recv(sk[1], rf, sizeof(rf), MSG_DONTWAIT) > 0);
                const uint32_t st2 = ((const udp_ipc_t *)rf)->sent_ms;
                CHECK(st2 == T + 4000);
                reply_seen_publish(f1, 1, st2);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1 && ipcd_total(IPCD_WADMIT_STALE) == stale0 + 3);
                FRAMES(1);
                CHECK(steal_pick(0, &sa) == -1 && steal_paused_mask(1, 2, &pf) == 0);
                /* the stale clock after a full batch (review of #402): the owner reads a full batch and pauses on the depth of its queue (5 replies
                 * waiting 30 ms at its router's 100/s, then its 16 answers: 210 ms), its socket last read empty 780 ms before the pause.  The clock,
                 * and the thieves' paused mark with it, starts REPLY_ADMIT_MS before the pause, not at that read: 200 ms into the pause a thief of the
                 * other router still answers a batch of the 17 queries left (by the last empty read they would be 980 ms old and dropped), and the
                 * owner, open again, the last one.  (The thief and the owner share the test's pair here: each one's router entry is published so that
                 * only the thief's own budget decides.) */
                AT(5000);
                reply_seen_publish(f0, 0, T + 4250);
                reply_seen_publish(f1, 1, T + 4250);
                ra->first_ms = ra->last_ms = 0;                              /* (everything taken: the queue as new) */
                t_reply_seq_on = true;
                CHECK(ipc_reply_flush(sk[0], FVS(), 5) == 0);                  /* 5 replies the owner's router has not taken */
                DRAIN_PAIR();
                ra->rate = 100;                                              /* (the owner's router takes 100 a second, measured as above) */
                ra->rate_ms = T + 5000;
                AT(5030);
                QUEUE(UDP_BATCH_SIZE * 2 + 1, 0x6600);
                CHECK(w.adm_udp[2].drained_ms == T + 4250 && !w.adm_udp[2].paused);
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == UDP_BATCH_SIZE);    /* one full batch, then paused */
                FRAMES(UDP_BATCH_SIZE);
                CHECK(w.rx_clock_ms == 0 && steal_clock_get(1, 2) == 0);   /* (0.7 #402: that batch was read without a pause: no clock) */
                CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == T + 5030 - 200 && w.adm_udp[2].drained_ms == pf);
                AT(5230);
                reply_seen_publish(f0, 0, T + 5030);
                ra->rate = 1000;                                             /* (the thief's router: room for a batch) */
                ra->rate_ms = T + 5230;
                w.worker_idx = 0;
                CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == UDP_BATCH_SIZE && ipcd_total(IPCD_WADMIT_STALE) == stale0 + 3);
                FRAMES(UDP_BATCH_SIZE);
                CHECK(w.rx_clock_ms == T + 5030 - 200);                      /* (0.7 #402: the thief's batch is as old as the owner's stale clock) */
                reply_seen_publish(f1, 1, T + 5230);
                t_reply_seq_on = false;
                ra->seq = ra->sent = ra->rate = ra->rate_ms = 0;
                ra->win = false;
                w.worker_idx = 1;
                CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 1 && ipcd_total(IPCD_WADMIT_STALE) == stale0 + 3);
                FRAMES(1);
                CHECK(w.rx_clock_ms == T + 5030 - 200 && steal_clock_get(1, 2) == 0);   /* (the owner's resumed batch: its clock; read short: cleared) */
                CHECK(steal_pick(0, &sa) == -1 && steal_paused_mask(1, 2, &pf) == 0);
                /* two marked addresses (0 and 1): the thieves read the one they read longest ago (any read: full, short or empty), not always the
                 * lowest and not the one read empty longest ago, so neither an empty address nor a flooded one that never reads empty holds them while
                 * the other waits until its queries are stale (re-audit R-I6).  The thief reads both through the test socket; its frames (indexes 0
                 * and 1) are counted here, not by FRAMES() */
                #define FRAMES_ANY(want) do { int nf_ = 0; uint8_t fb_[65536]; for (int t_ = 0; t_ < 100 && nf_ < (want); t_++) { \
                    struct pollfd fp_ = { sk[1], POLLIN, 0 }; if (poll(&fp_, 1, 20) != 1) continue; ssize_t fn_ = recv(sk[1], fb_, sizeof(fb_), 0); \
                    size_t fo_ = 0; const udp_ipc_t *fm_; while (fn_ > 0 && udp_ipc_frame_next(fb_, (size_t)fn_, &fo_, &fm_) == UDP_IPC_FRAME_OK) nf_++; } \
                    CHECK(nf_ == (want)); if (nf_ != (want)) printf("    frames %d (want %d)\n", nf_, (want)); } while (0)
                /* the next read is stamped later than the last one (the test's clock: the next tick) */
                #define NEXT_TICK() atomic_fetch_add(&g_test_now_ms, 10)
                reply_seen_publish(be_udp_reply_router(0, g_num_frontend_routers), 0, admit_now_ms());   /* (the router took the replies: the thief's may go) */
                const int fd0 = g_be_udp_fds[1][0], fd1 = g_be_udp_fds[1][1];
                const bool wild0 = g_be_udp_wild[0], wild1 = g_be_udp_wild[1];
                const router_src_t src0 = g_be_udp_src[0], src1 = g_be_udp_src[1];
                g_be_udp_fds[1][0] = g_be_udp_fds[1][1] = us;
                g_be_udp_wild[0] = g_be_udp_wild[1] = g_be_udp_wild[2];
                g_be_udp_src[0] = g_be_udp_src[1] = g_be_udp_src[2];
                w.worker_idx = 0;
                CHECK(steal_owner_note(1, 0, 2, false) == 0 && steal_owner_note(1, 1, 2, false) == 0);
                CHECK(steal_pick(0, &sa) == 1 && sa == 0);                   /* (neither read by a thief yet: the lowest) */
                QUEUE(UDP_BATCH_SIZE, 0x6480);
                /* (0.7 #402: an owner that resumed after a pause and reads its backlog has cleared the paused mark but publishes its stale clock: a thief
                 * of the socket meanwhile reads queries that old (measured up to 430 ms with no clock in 7a0923b), and takes the clock, or its later
                 * empty read; none: 0) */
                const uint32_t c0 = admit_now_ms();
                steal_clock_note(1, 0, c0);
                CHECK(worker_udp_steal(&w, 1, 0, sk[0]) == UDP_BATCH_SIZE);  /* (a full batch: a flood would never read empty) */
                CHECK(w.rx_clock_ms == c0);
                FRAMES_ANY(UDP_BATCH_SIZE);
                CHECK(steal_pick(0, &sa) == 1 && sa == 1);                   /* (1: never read goes first, though 0 was never read empty) */
                NEXT_TICK();
                QUEUE(3, 0x64a0);
                CHECK(worker_udp_steal(&w, 1, 1, sk[0]) == 3);               /* (short) */
                FRAMES_ANY(3);
                CHECK(steal_pick(0, &sa) == 1 && sa == 0);                   /* (back to 0, read longest ago) */
                NEXT_TICK();
                CHECK(worker_udp_steal(&w, 1, 0, sk[0]) == 0);               /* (empty) */
                CHECK(w.rx_clock_ms == c0);
                const uint32_t te = admit_now_ms();
                NEXT_TICK();
                CHECK(worker_udp_steal(&w, 1, 0, sk[0]) == 0 && w.rx_clock_ms == te);   /* (read empty at te, after the clock) */
                steal_clock_note(1, 0, 0);
                CHECK(worker_udp_steal(&w, 1, 0, sk[0]) == 0 && w.rx_clock_ms == 0 && steal_clock_get(1, 0) == 0);
                CHECK(steal_pick(0, &sa) == 1 && sa == 1);
                CHECK(steal_owner_note(1, 6, 2, false) == 0 && steal_pick(0, &sa) == 1 && sa == 6);   /* (6: never read by a thief) */
                CHECK(steal_owner_note(1, 0, 0, true) == 0 && steal_owner_note(1, 1, 0, true) == 0 && steal_owner_note(1, 6, 0, true) == 0);
                CHECK(steal_pick(0, &sa) == -1);
                reply_seen_publish(be_udp_reply_router(0, g_num_frontend_routers), 0, admit_now_ms());
                g_be_udp_fds[1][0] = fd0;
                g_be_udp_fds[1][1] = fd1;
                g_be_udp_wild[0] = wild0;
                g_be_udp_wild[1] = wild1;
                g_be_udp_src[0] = src0;
                g_be_udp_src[1] = src1;
                /* the admission closes after a source had its batches of a turn: it is paused then, with the stale clock of a source that was not read
                 * empty (REPLY_ADMIT_MS before the pause), and counted once; open again, the rest is answered */
                {
                    const int turn0 = g_worker_rx_turn;
                    g_worker_rx_turn = 2;
                    w.worker_idx = 1;
                    t_reply_seq_on = false;
                    reply_seen_publish(f1, 1, admit_now_ms());
                    ra->first_ms = ra->last_ms = 0;
                    atomic_fetch_add(&g_test_now_ms, 10);                    /* (the answers below are later than what the router took) */
                    const uint32_t t1 = admit_now_ms();
                    QUEUE(40, 0x64b0);
                    CHECK(worker_udp_rx(&w, us, 2, sk[0]) == 2 * UDP_BATCH_SIZE && w.rx_more && w.adm_nwait == 1 && !w.adm_udp[2].paused);
                    atomic_fetch_add(&g_test_now_ms, 250);
                    NEXT_TURN();
                    CHECK(worker_admit_resume(&w, sk[0]) == 0 && !w.rx_more && w.adm_nwait == 1 && w.adm_udp[2].waiting && w.adm_udp[2].paused);
                    CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == t1 + 50);
                    FRAMES(2 * UDP_BATCH_SIZE);
                    reply_seen_publish(f1, 1, t1);
                    NEXT_TURN();
                    CHECK(worker_admit_resume(&w, sk[0]) == 40 - 2 * UDP_BATCH_SIZE && w.adm_nwait == 0 && !w.adm_udp[2].paused);
                    CHECK(steal_pick(0, &sa) == -1 && steal_paused_mask(1, 2, &pf) == 0);
                    FRAMES(40 - 2 * UDP_BATCH_SIZE);
                    g_worker_rx_turn = turn0;
                }
                #undef NEXT_TURN
                #undef FRAMES_ANY
                #undef NEXT_TICK
                #undef AT
                #undef DRAIN_PAIR
                #undef FVS
                atomic_store(&g_test_now_ms, 0);
                w.worker_idx = 1;
                g_reply_admit = adm0;
                g_num_frontend_routers = nr0;
            }
            /* the paused mark itself (steal_paused_note(), the owner's): set with the stale clock, set again with a new one, cleared with 0 (twice:
             * nothing); out of range: nothing */
            {
                uint32_t pf = 0;
                steal_paused_note(1, 2, 1234);
                CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == 1234);
                steal_paused_note(1, 2, 1300);
                steal_paused_note(1, 6, 77);
                CHECK(steal_paused_mask(1, 2, &pf) == ((1ull << 2) | (1ull << 6)) && pf == 1300);
                steal_paused_note(1, 6, 0);
                steal_paused_note(1, 6, 0);
                CHECK(steal_paused_mask(1, 6, &pf) == (1ull << 2) && pf == 0);
                steal_paused_note(-1, 2, 5); steal_paused_note(2, 2, 5); steal_paused_note(1, -1, 5); steal_paused_note(1, MAX_BIND_ADDRS, 5);
                CHECK(steal_paused_mask(1, 2, &pf) == (1ull << 2) && pf == 1300);
            }
            /* a worker that exits while marked takes its marks with it, busy and paused (nobody polls for it) */
            CHECK(steal_owner_note(1, 2, 2, false) == 0 && steal_owner_note(1, 6, 2, false) == 0 && steal_pick(0, &sa) == 1);
            steal_owner_reset(1);
            {
                uint32_t pf = 0;
                CHECK(steal_paused_mask(1, 2, &pf) == 0);
            }
            CHECK(steal_pick(0, &sa) == -1 && steal_may_sleep(0));
            steal_awake(0);
            steal_owner_reset(1);                                            /* (nothing marked: nothing to do) */
            steal_owner_reset(-1);
            /* 0.7: a worker that gave up its kqueue (steal_owner_orphan()) leaves every address busy and not paused (its paused mark and clock go),
             * for good: the other worker stays awake, picks it, steals its queries and still picks it after a short read (only the owner clears a
             * mark); marked twice it counts once; out of range nothing */
            w.worker_idx = 0;                                                /* (the thief) */
            steal_paused_note(1, 2, 777);
            steal_clock_note(1, 2, 555);
            CHECK(steal_owner_orphan(1) == 3);
            {
                uint32_t pf = 0;
                CHECK(steal_paused_mask(1, 2, &pf) == 0 && pf == 0 && steal_clock_get(1, 2) == 0);
            }
            CHECK(!steal_may_sleep(0));
            steal_awake(0);
            sa = -1;
            CHECK(steal_pick(0, &sa) == 1 && sa >= 0 && sa < 3);
            QUEUE(3, 0x6601);
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 3);
            FRAMES(3);
            CHECK(steal_pick(0, &sa) == 1 && steal_owner_orphan(1) == 3);
            steal_owner_reset(1);
            CHECK(steal_pick(0, &sa) == -1 && steal_may_sleep(0));           /* (nbusy was counted once: the reset brings it to 0) */
            steal_awake(0);
            CHECK(steal_owner_orphan(-1) == 0 && steal_owner_orphan(2) == 0 && steal_pick(0, &sa) == -1);

            /* a stolen query for the zone that is not in memory parks in the thief's table, with the thief's pair; after the wake-up its answer goes out
             * the same way (the thief's pair, index 2) */
            atomic_store(&el->entry, NULL);
            QUEUE(1, 0x6501);
            CHECK(worker_udp_steal(&w, 1, 2, sk[0]) == 1 && table.nwait == 1);
            CHECK(park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "park.test.") == 0);
            CHECK(!read_answer_ms(sk[1], 0).got);
            atomic_store(&el->entry, entry);
            CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
            w.active_fd = -1;
            park_service(&w, -1);
            w.active_fd = sk[0];
            CHECK(table.nwait == 0 && table.nready == 0);
            RAW_ANSWER(rh, rid);
            CHECK(rid == 0x6501 && rh.sock_fd_idx == 2 && rh.client_addr.sin.sin_port == ucl.sin_port);
            CHECK(!read_answer_ms(sk[1], 0).got);
            #undef QUEUE
            #undef FRAMES
            g_be_udp_fds[1][2] = -1;
            steal_setup(0);
            close(stk);
        }

        #undef UDP_IN
        #undef RAW_ANSWER
        g_be_udp_count = 0;
        close(us);
        close(uc);
    }

    /* -- woken while the zone is still not there: parked again, with the deadline it had; nothing asked again while a fetch is on its way (LOADING) ... */
    atomic_store(&el->entry, NULL);
    SEND_QUERY(0x3001, true, 0);
    CHECK(table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q));
    int64_t d0 = park_next_deadline_ms(&table, 0);
    atomic_store(&el->state, ZDIR_ST_LOADING);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
    park_service(&w, -1);
    CHECK(table.nwait == 1 && !park_fetch_pop(park_fetch_ring(0), &q) && !read_answer_ms(sk[1], 0).got);
    CHECK(park_next_deadline_ms(&table, 0) == d0);
    /* ... and asked again when nothing is on its way: the zone was taken out of memory again before the request could use it (the cache manager) */
    atomic_store(&el->state, ZDIR_ST_ABSENT);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
    park_service(&w, -1);
    CHECK(table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q) && !park_fetch_pop(park_fetch_ring(0), &q) && !read_answer_ms(sk[1], 0).got);
    CHECK(park_next_deadline_ms(&table, 0) == d0);
    atomic_store(&el->entry, entry);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(a.got && a.id == 0x3001 && a.rcode == 0 && a.ancount == 1 && table.nwait == 0);

    /* -- the time is up and the zone is not there: the query is dropped and counted (0.7: overload is never answered REFUSED or SERVFAIL for a zone the database may have) */
    atomic_store(&el->entry, NULL);
    w.park_timeout_ms = 5;
    SEND_QUERY(0x4001, true, 0);
    CHECK(table.nwait == 1);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    usleep(30000);
    const uint64_t zt0 = park_cnt_get(PARK_CNT_ZONE_TIMEOUT);
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(!a.got && table.nwait == 0 && table.nready == 0 && park_cnt_get(PARK_CNT_ZONE_TIMEOUT) == zt0 + 1);
    /* ... with options { not-ready-answer servfail; } (0.7 W6) the same query is answered SERVFAIL + EDE 14 when its time is up, and is not counted as dropped (0.8 K6 L1: each query once: the count of the queries not answered during the start sums these) */
    cfg.not_ready_answer = NOT_READY_SERVFAIL;
    SEND_QUERY(0x4002, true, 0);
    CHECK(table.nwait == 1);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    usleep(30000);
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(a.got && a.id == 0x4002 && a.rcode == 2 && a.ede == 14 && table.nwait == 0 && park_cnt_get(PARK_CNT_ZONE_TIMEOUT) == zt0 + 1);
    cfg.not_ready_answer = NOT_READY_DROP;
    w.park_timeout_ms = 5000;

    /* -- 0.7 #402: a parked query is answered within 1 s or not at all: with park-timeout 5000 (above the budget) and a new deadline from the store (an
     *    attach that did not work: park_retry_key() with now + 5000), its time is still up PARK_ANSWER_BUDGET_MS (800 ms) after the park, and it is
     *    dropped without an answer and counted (b21495d: still parked 850 ms later) */
    {
        const uint64_t zt1 = park_cnt_get(PARK_CNT_ZONE_TIMEOUT);
        SEND_QUERY(0x4003, true, 0);
        CHECK(table.nwait == 1);
        (void)park_fetch_pop(park_fetch_ring(0), &q);
        CHECK(park_wake_push_ex(park_wake_ring(0), "default", "park.test.", false, true));
        park_service(&w, -1);
        CHECK(table.nwait == 1 && !read_answer_ms(sk[1], 0).got);
        usleep((PARK_ANSWER_BUDGET_MS + 50) * 1000);
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0 && table.nready == 0 && park_cnt_get(PARK_CNT_ZONE_TIMEOUT) == zt1 + 1);
    }

    /* -- 0.7 #402: the budget counts from the receipt as far as the worker can bound it.  A query read from a source the reply admission had left
     *    unread (w.rx_clock_ms: that source's stale clock) 300 ms ago parks until 500 ms from that read at most, also after a new deadline from the
     *    store (park_retry_key() with now + 5000), and is owed to the queue while parked (nudp); one whose clock is 900 ms old is dropped at once and
     *    counted, with no request made (7a0923b: 800 ms from the park for both) */
    {
        struct timespec ts_;
        clock_gettime(CLOCK_MONOTONIC, &ts_);
        const int64_t now_ = (int64_t)ts_.tv_sec * 1000 + ts_.tv_nsec / 1000000;
        const uint64_t zt2 = park_cnt_get(PARK_CNT_ZONE_TIMEOUT);
        w.rx_clock_ms = (uint32_t)(now_ - 300);
        SEND_QUERY(0x4004, true, 0);
        CHECK(table.nwait == 1 && table.nudp == 1 && w.n_tx == 0);
        (void)park_fetch_pop(park_fetch_ring(0), &q);
        const park_entry_t *pe = NULL;
        for (uint32_t i = 0; i < table.cap; i++)
            if (table.e[i].state == PARK_WAIT) pe = &table.e[i];
        CHECK(pe && pe->deadline_ms == now_ + 500 && pe->limit_ms == now_ + 500);   /* (the park at p: p + 800 - (p - (now_ - 300))) */
        w.rx_clock_ms = 0;                                       /* (park_service() runs woken queries: their own deadline) */
        CHECK(park_wake_push_ex(park_wake_ring(0), "default", "park.test.", false, true));
        park_service(&w, -1);
        CHECK(table.nwait == 1 && pe->state == PARK_WAIT && pe->deadline_ms == now_ + 500 && !read_answer_ms(sk[1], 0).got);
        atomic_store(&el->entry, entry);
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false));
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x4004 && table.nwait == 0 && table.nudp == 0);
        atomic_store(&el->entry, NULL);
        w.rx_clock_ms = (uint32_t)(now_ - 900);
        SEND_QUERY(0x4005, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 0 && table.nudp == 0 && !park_fetch_pop(park_fetch_ring(0), &q) && park_cnt_get(PARK_CNT_ZONE_TIMEOUT) == zt2 + 1);
        w.rx_clock_ms = 0;
    }
    /* park_left_ms() itself: no clock: park-timeout up to PARK_ANSWER_BUDGET_MS; the clock's wait comes off the budget (and park-timeout is held to
     * what is left); a wait of the whole budget: 0 (dropped); a clock "ahead" of now (another clock's tick): no wait; the ms clock modulo 2^32;
     * a woken query: what is left of its deadline */
    {
        udp_pass_t lw;
        memset(&lw, 0, sizeof(lw));
        int64_t bud = 0;
        lw.park_timeout_ms = 800;
        CHECK(park_left_ms(&lw, 100000, &bud) == 800 && bud == 800);
        lw.rx_clock_ms = 100000 - 300;
        CHECK(park_left_ms(&lw, 100000, &bud) == 500 && bud == 500);
        lw.park_timeout_ms = 200;
        CHECK(park_left_ms(&lw, 100000, &bud) == 200 && bud == 500);
        lw.rx_clock_ms = 100000 - 800;
        CHECK(park_left_ms(&lw, 100000, &bud) == 0 && bud == 0);
        lw.rx_clock_ms = 100005;
        CHECK(park_left_ms(&lw, 100000, &bud) == 200 && bud == 800);
        lw.rx_clock_ms = 0xFFFFFFF0u;                          /* (16 ms before the wrap; now 16 ms after it) */
        CHECK(park_left_ms(&lw, 0x100000010ll, &bud) == 200 && bud == 800 - 32);
        lw.woken = true;
        lw.woken_deadline_ms = 100123;
        CHECK(park_left_ms(&lw, 100000, &bud) == 123 && bud == 123);
    }

    /* -- a failed fetch: not answered (0.7 first-fill latency: never SERVFAIL while the data is being loaded), counted at once */
    uint64_t zfd = park_cnt_get(PARK_CNT_ZONE_FAILED);
    SEND_QUERY(0x5001, true, 0);
    CHECK(table.nwait == 1);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(!a.got && table.nwait == 0 && park_cnt_get(PARK_CNT_ZONE_FAILED) == zfd + 1);
    /* ... without EDNS the same */
    SEND_QUERY(0x5002, false, 0);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(!a.got && park_cnt_get(PARK_CNT_ZONE_FAILED) == zfd + 2);

    /* -- a lost wake-up (the ring overflowed): every parked query looks again */
    SEND_QUERY(0x5101, true, 0);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    atomic_store(&el->entry, entry);
    atomic_store(&park_wake_ring(0)->overflow, true);
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(a.got && a.id == 0x5101 && a.rcode == 0 && a.ancount == 1);
    atomic_store(&el->entry, NULL);

    /* -- a request too big to park (more than PARK_UDP_MAX bytes) and a worker without a park table: dropped at once and counted (0.7 first-fill latency: not "not ready"); a full
     *    table is overload: the query is dropped and counted */
    SEND_QUERY(0x6001, true, PARK_UDP_MAX);
    CHECK(w.n_tx == 0 && table.nwait == 0 && table.n_toobig == 1 && park_cnt_get(PARK_CNT_ZONE_FAILED) == zfd + 3);
    FLUSH();
    a = read_answer(sk[1]);
    CHECK(!a.got);
    park_table_t tiny;
    CHECK(park_init(&tiny, 1));
    w.park = &tiny;
    SEND_QUERY(0x6002, true, 0);
    CHECK(tiny.nwait == 1 && w.n_tx == 0);
    SEND_QUERY(0x6003, true, 0);                                       /* the table is full */
    CHECK(w.n_tx == 0 && tiny.nwait == 1 && tiny.n_full == 1 && park_cnt_get(PARK_CNT_ZONE_ROOM) == 1);
    FLUSH();
    a = read_answer(sk[1]);
    CHECK(!a.got);
    w.park = NULL;
    SEND_QUERY(0x6004, true, 0);
    CHECK(w.n_tx == 0 && park_cnt_get(PARK_CNT_ZONE_FAILED) == zfd + 4);
    FLUSH();
    a = read_answer(sk[1]);
    CHECK(!a.got);
    park_free(&tiny);

    /* -- the time is up, but the zone is there when the request is looked at again: it is answered from the zone, not "not ready" (the TCP
     *    path does the same) */
    w.park = &table;
    w.park_timeout_ms = 5;
    SEND_QUERY(0x7001, true, 0);
    CHECK(table.nwait == 1);
    (void)park_fetch_pop(park_fetch_ring(0), &q);
    usleep(30000);
    atomic_store(&el->entry, entry);                                   /* (no wake-up message: the deadline alone runs the request again) */
    park_service(&w, -1);
    a = read_answer(sk[1]);
    CHECK(a.got && a.id == 0x7001 && a.rcode == 0 && a.ancount == 1 && a.ede == -1 && table.nwait == 0);
    atomic_store(&el->entry, NULL);
    w.park_timeout_ms = 5000;

    /* -- 0.7, the by-name lookup of a name that no zone covers (the store's first pass has not listed every zone: forced here): the query parks and asks for the lookup (FETCH_REQ mode 2).  A wake that is not
     *    the answer (every query is woken after a wake ring that overflowed) parks it again for the lookup, with the deadline it had, and asks again; only the answer (a wake by the name), a failure or the
     *    park-timeout end it, with the normal answer (REFUSED for a name no zone has) */
    {
        atomic_store(&dns_core_test_lookup_force, true);
        const uint64_t tf0 = park_lookup_take_fails();
        while (park_fetch_pop(park_fetch_ring(0), &q)) {}                                          /* (what the tests before left in the ring) */
        #define SEND_LK(id) do { size_t ql_ = build_lk_query(rx + sizeof(udp_ipc_t), (id)); \
            mk_ipc((udp_ipc_t *)rx, 7, ql_); w.n_tx = 0; udp_one_rcu(&w, (udp_ipc_t *)rx, rx + sizeof(udp_ipc_t), (ssize_t)ql_); } while (0)
        SEND_LK(0x7101);
        CHECK(w.n_tx == 0 && table.nwait == 1 && table.nlook == 1);
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "www.late.test.") == 0 && q.mode == KDB_FETCH_LOOKUP && !park_fetch_pop(park_fetch_ring(0), &q));
        const int64_t dl = park_next_deadline_ms(&table, 0);
        /* the spurious wake: parked again with the first deadline, the request is made again, nothing is answered */
        atomic_store(&park_wake_ring(0)->overflow, true);
        park_service(&w, -1);
        CHECK(table.nwait == 1 && table.nready == 0 && !read_answer_ms(sk[1], 0).got && table.nlook == 1);
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "www.late.test.") == 0 && q.mode == KDB_FETCH_LOOKUP);
        CHECK(park_next_deadline_ms(&table, 0) <= dl && park_next_deadline_ms(&table, 0) >= dl - 3);
        /* ... as often as it happens; and when the worker's ring to the ingest thread is full the request cannot be made: the query is parked all the same (it is not refused), the request is pending (PARK_PEND_LOOKUP)
         * and is made at a pass of the worker when the ring has room */
        while (park_fetch_push(park_fetch_ring(0), "default", "other.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY)) {}
        atomic_store(&park_wake_ring(0)->overflow, true);
        park_service(&w, -1);
        CHECK(table.nwait == 1 && table.nready == 0 && !read_answer_ms(sk[1], 0).got && table.nunsent == 1 && table.e[park_pending_head(&table) - table.e].pend == PARK_PEND_LOOKUP && park_lookup_take_fails() == tf0 + 1);
        park_service(&w, -1);                                                                      /* (the ring is still full: it waits) */
        CHECK(table.nwait == 1 && table.nunsent == 1 && !read_answer_ms(sk[1], 0).got);
        while (park_fetch_pop(park_fetch_ring(0), &q)) {}                                          /* (the ingest thread took them: there is room) */
        park_service(&w, -1);
        CHECK(table.nwait == 1 && table.nunsent == 0 && park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "www.late.test.") == 0 && q.mode == KDB_FETCH_LOOKUP && q.prio == KDB_FETCH_PRIO_QUERY &&
              !park_fetch_pop(park_fetch_ring(0), &q));
        /* the answer (a wake by the name): the query looks the name up again and, with no zone for it, is refused */
        CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", false));
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7101 && a.rcode == 5 && a.ancount == 0 && table.nwait == 0 && table.nready == 0 && table.nlook == 0);
        /* the same name asked for by a second query (the first one waits for it): one request, and the second only waits; the answer is for both */
        SEND_LK(0x7106);
        SEND_LK(0x7107);
        CHECK(table.nwait == 2 && table.nlook == 2 && park_fetch_pop(park_fetch_ring(0), &q) && !park_fetch_pop(park_fetch_ring(0), &q));
        CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", false));
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 5);
        a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 5 && table.nwait == 0 && table.nlook == 0);
        /* 0.7 (flake 137): a lookup that joins a cold wait receives the cold request with its own name (cold_pass()) when the maker leaves while queued */
        {
            park_set_worker(&table, 0);
            struct timespec ts_;
            clock_gettime(CLOCK_MONOTONIC, &ts_);
            const int64_t n_ = (int64_t)ts_.tv_sec * 1000 + ts_.tv_nsec / 1000000;
            udp_ipc_t ci_;
            uint8_t cp_[32];
            memset(cp_, 0, sizeof(cp_));
            mk_ipc(&ci_, 7, sizeof(cp_));
            const int32_t ch = park_udp(&table, n_, 800, "default", "www.late.test.", sk[0], &ci_, cp_, sizeof(cp_));
            CHECK(ch >= 0);
            table.e[ch].cold = 1;
            CHECK(park_cold_ask(&table, ch, 3, "default", "www.late.test.", true) == 1 && table.e[ch].cold_req == 1);
            const int32_t cx = park_udp(&table, n_, 800, "default", "old.late.test.", sk[0], &ci_, cp_, sizeof(cp_));
            CHECK(cx >= 0 && park_cold_ask(&table, cx, 3, "default", "old.late.test.", false) == 1);
            park_release(&table, &table.e[cx]);                                                    /* (its index keeps old.late.test. in its slot) */
            const uint64_t rj0 = park_cold_rejoin_count();
            SEND_LK(0x7108);
            CHECK(table.nwait == 2 && table.nlook == 1 && !park_fetch_pop(park_fetch_ring(0), &q));
            CHECK(table.e[cx].state == PARK_WAIT && table.e[cx].lookup);
            park_release(&table, &table.e[ch]);
            CHECK(park_cold_rejoin_count() == rj0 + 1 && table.e[cx].cold_req == 1);
            park_attach_req_t aq_;
            CHECK(park_attach_next(&aq_) && aq_.cold && aq_.worker == 0 && aq_.sview == 3 && strcmp(aq_.view, "default") == 0 && strcmp(aq_.zone, "www.late.test.") == 0);
            CHECK(!park_attach_next(&aq_));
            CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", false));
            park_service(&w, -1);
            a = read_answer(sk[1]);
            CHECK(a.got && a.id == 0x7108 && a.rcode == 5 && table.nwait == 0 && table.nlook == 0);
            park_set_worker(&table, -1);
        }
        /* the entries that wait for a lookup may take three quarters of the park table: the query that finds no room is dropped (nothing is answered, counted), never refused; the others are answered when the lookup is */
        {
            park_table_t small;
            CHECK(park_init(&small, 8));
            w.park = &small;
            const uint64_t lr0 = park_cnt_get(PARK_CNT_LK_ROOM);
            for (int i = 0; i < 7; i++) SEND_LK(0x7110 + i);
            CHECK(small.nwait == 6 && small.nlook == 6 && w.n_tx == 0 && park_cnt_get(PARK_CNT_LK_ROOM) == lr0 + 1);
            while (park_fetch_pop(park_fetch_ring(0), &q)) {}
            CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", false));
            park_service(&w, -1);
            int refused = 0;
            for (int i = 0; i < 7; i++) {
                a = read_answer(sk[1]);
                if (a.got && a.rcode == 5) refused++;
            }
            CHECK(refused == 6 && small.nwait == 0 && small.nlook == 0);
            /* the ingest thread dropped the lookup (its queue was full, or it waited too long): the queries are dropped, counted; a zone's wait queue that is full drops the queries that wait for the zone */
            const uint64_t lq0 = park_cnt_get(PARK_CNT_LK_QUEUE), zq0 = park_cnt_get(PARK_CNT_ZONE_QUEUE);
            SEND_LK(0x7120);
            SEND_LK(0x7121);
            CHECK(small.nwait == 2);
            park_wake_queue_drop_one(0, "default", "www.late.test.");
            park_service(&w, -1);
            a = read_answer(sk[1]);
            CHECK(!a.got && small.nwait == 0 && small.nready == 0 && small.nlook == 0 && park_cnt_get(PARK_CNT_LK_QUEUE) == lq0 + 2);
            SEND_QUERY(0x7130, true, 0);
            CHECK(small.nwait == 1);
            while (park_fetch_pop(park_fetch_ring(0), &q)) {}
            park_wake_queue_drop_one(0, "default", "park.test.");
            park_service(&w, -1);
            a = read_answer(sk[1]);
            CHECK(!a.got && small.nwait == 0 && small.nready == 0 && park_cnt_get(PARK_CNT_ZONE_QUEUE) == zq0 + 1);
            park_claim_release("default", "park.test.");
            w.park = &table;
            park_free(&small);
        }
        /* the lookup failed (the database, the loader): not answered (0.7 first-fill latency: never SERVFAIL while the data is being loaded), counted once as a failed lookup (not again as a zone) */
        const uint64_t zf_lk = park_cnt_get(PARK_CNT_ZONE_FAILED);
        {
            size_t ql_ = build_lk_query_edns(rx + sizeof(udp_ipc_t), 0x7102);
            mk_ipc((udp_ipc_t *)rx, 7, ql_); w.n_tx = 0; udp_one_rcu(&w, (udp_ipc_t *)rx, rx + sizeof(udp_ipc_t), (ssize_t)ql_);
        }
        CHECK(table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q));
        CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", true));
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0 && table.nlook == 0 && park_cnt_get(PARK_CNT_LK_FAILED) == 1 && park_cnt_get(PARK_CNT_ZONE_FAILED) == zf_lk);
        /* the ingest thread shed the lookup of the name lately and remembers it (park_shed_remember()): a query for it is dropped at once with no request, counted; when the names are released (the ingest thread has caught
         * up) the next query asks again.  A name that is not remembered is asked for as before. */
        {
            struct timespec tn;
            clock_gettime(CLOCK_MONOTONIC, &tn);
            const int64_t t_ms = (int64_t)tn.tv_sec * 1000 + tn.tv_nsec / 1000000;
            const uint64_t rk0 = park_cnt_get(PARK_CNT_LK_REMEMBERED);
            park_shed_set_ttl(60000);
            park_shed_remember(park_lookup_claim_key("default", "www.late.test."), t_ms);
            SEND_LK(0x7140);
            CHECK(w.n_tx == 0 && table.nwait == 0 && table.nlook == 0 && !park_fetch_pop(park_fetch_ring(0), &q) && !read_answer_ms(sk[1], 0).got && park_cnt_get(PARK_CNT_LK_REMEMBERED) == rk0 + 1);
            usleep(2000);                                                                         /* (a release frees what was stamped before its millisecond) */
            clock_gettime(CLOCK_MONOTONIC, &tn);                                                  /* (released: the next query for the name parks and asks) */
            park_shed_release((int64_t)tn.tv_sec * 1000 + tn.tv_nsec / 1000000);
            SEND_LK(0x7141);
            CHECK(w.n_tx == 0 && table.nwait == 1 && table.nlook == 1 && park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "www.late.test.") == 0 && q.mode == KDB_FETCH_LOOKUP &&
                  park_cnt_get(PARK_CNT_LK_REMEMBERED) == rk0 + 1);
            CHECK(park_wake_push(park_wake_ring(0), "default", "www.late.test.", false));
            park_service(&w, -1);
            a = read_answer(sk[1]);
            CHECK(a.got && a.id == 0x7141 && a.rcode == 5 && table.nwait == 0 && table.nlook == 0);
            park_shed_set_ttl(0);
        }
        /* the time is up: the answer of a query that has waited the park-timeout; and a wake of every query after the deadline does not park it again */
        w.park_timeout_ms = 5;
        const uint64_t lt0 = park_cnt_get(PARK_CNT_LK_TIMEOUT);
        SEND_LK(0x7103);
        CHECK(table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q));
        usleep(30000);
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0 && table.nlook == 0 && park_cnt_get(PARK_CNT_LK_TIMEOUT) == lt0 + 1);        /* (dropped, counted) */
        SEND_LK(0x7104);
        CHECK(table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q));
        usleep(30000);
        CHECK(park_wake_all(&table) == 1);                                                        /* (it is READY with its mark when the worker looks: the deadline has passed) */
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q) && park_cnt_get(PARK_CNT_LK_TIMEOUT) == lt0 + 2);
        w.park_timeout_ms = 5000;
        /* not wanted (the pass has ended: no force): refused at once, nothing parked or asked */
        atomic_store(&dns_core_test_lookup_force, false);
        SEND_LK(0x7105);
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7105 && a.rcode == 5);
        #undef SEND_LK
    }

    /* -- a caller that does not park (the engine looks the zone up itself): not REFUSED; an ordinary query is not answered (DNS_NR_DROP, 0.7 first-fill latency: zone transfers and
     *    UPDATE keep SERVFAIL + EDE 14, tests/run_db_firstfill_latency_test.sh) */
    {
        uint8_t qb2[512], rb2[4096];
        size_t ql2 = build_query(qb2, 0x7401, true, 0);
        rcu_reader_enter(&wctx);
        zone_db_snapshot_t *sn = acquire_zone_snapshot();
        int rl2 = process_dns_query_cap(qb2, ql2, rb2, 1232, 0, "www.park.test.", 1, "127.0.0.1", &cc, false, NULL, sn);
        rcu_reader_exit(&wctx);
        CHECK_MSG(rl2 == DNS_NR_DROP, "an ordinary query: %d", rl2);
        /* not-ready-answer servfail (0.7 W6): SERVFAIL + EDE 14 "Not Ready", AA=0, as BIND */
        const uint64_t nd0 = atomic_load(&g_not_ready_dropped_total);
        cfg.not_ready_answer = NOT_READY_SERVFAIL;
        ql2 = build_query(qb2, 0x7402, true, 0);
        rcu_reader_enter(&wctx);
        sn = acquire_zone_snapshot();
        rl2 = process_dns_query_cap(qb2, ql2, rb2, 1232, 0, "www.park.test.", 1, "127.0.0.1", &cc, false, NULL, sn);
        rcu_reader_exit(&wctx);
        cfg.not_ready_answer = NOT_READY_DROP;
        bool found = false;                                                     /* the EDE option: code 15, a length, info code 14 */
        for (int i = 12; i + 6 <= rl2; i++) if (rb2[i] == 0 && rb2[i + 1] == 15 && rb2[i + 4] == 0 && rb2[i + 5] == 14) found = true;
        CHECK_MSG(rl2 > 12 && rb2[0] == 0x74 && rb2[1] == 0x02 && (rb2[3] & 0x0F) == 2 && !(rb2[2] & 0x04) && found && atomic_load(&g_not_ready_dropped_total) == nd0,
                  "servfail: %d rcode %d EDE 14 %d", rl2, rl2 > 12 ? rb2[3] & 0x0F : -1, found);
    }

    /* -- 0.8 K6 (Q1): a name that no zone covers, while a server without the zone store is starting (g_db_start_gate, dns_db_ingest.c k6_gate_eval(), and the view armed: db_start_gate_arm()): an ordinary IN query is not answered and is counted, as for a zone
     *    whose data is being loaded; SERVFAIL + EDE 14 with not-ready-answer servfail; a zone transfer question, UPDATE, NOTIFY and a class other than IN (ANY) keep their answer; a view that is not armed, or was cleared (its
     *    first load worked), and every view after the start (the gate is off) are REFUSED as before */
    {
        uint8_t qb3[512], rb3[4096];
        #define ASK_NOZONE_C(id, qt, op, qc) ({ size_t ql3 = build_query(qb3, (id), true, 0); qb3[2] = (uint8_t)((qb3[2] & 0x87) | ((op) << 3)); qb3[29] = 0; qb3[30] = (uint8_t)(qc); /* (the class: after "www.park.test." and the type) */ \
            rcu_reader_enter(&wctx); zone_db_snapshot_t *sn3 = acquire_zone_snapshot(); \
            int rl3 = process_dns_query_cap(qb3, ql3, rb3, 1232, 0, "x.nozone.invalid.", (qt), "127.0.0.1", &cc, false, NULL, sn3); \
            rcu_reader_exit(&wctx); rl3; })
        #define ASK_NOZONE(id, qt, op) ASK_NOZONE_C(id, qt, op, 1)
        db_start_gate_reset();
        const uint64_t g0 = atomic_load(&g_not_ready_dropped_total);
        atomic_store(&g_db_start_gate, false);
        int r0 = ASK_NOZONE(0x7501, 1, 0);
        CHECK_MSG(r0 > 12 && (rb3[3] & 0x0F) == 5 && atomic_load(&g_not_ready_dropped_total) == g0, "no gate: REFUSED, not counted (%d)", r0);
        atomic_store(&g_db_start_gate, true);
        int r0b = ASK_NOZONE(0x7507, 1, 0);                                              /* (0.8 K6 D1: the gate is on and no view is armed: its first load has worked) */
        CHECK_MSG(r0b > 12 && (rb3[3] & 0x0F) == 5 && atomic_load(&g_not_ready_dropped_total) == g0, "gate on, the view is not armed: REFUSED, not counted (%d)", r0b);
        db_start_gate_arm("default");
        CHECK(db_start_gate_silent("default") && !db_start_gate_silent("other") && !db_start_gate_silent(NULL) && !db_start_gate_silent(""));
        int r1 = ASK_NOZONE(0x7502, 1, 0);
        CHECK_MSG(r1 == DNS_NR_DROP && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate: not answered and counted (%d)", r1);
        int r2 = ASK_NOZONE(0x7503, 252, 0);                                             /* (AXFR of a name with no zone: as before) */
        CHECK_MSG(r2 != DNS_NR_DROP && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate: AXFR is not dropped (%d)", r2);
        int r3 = ASK_NOZONE(0x7504, 1, 4);                                               /* (NOTIFY) */
        CHECK_MSG(r3 != DNS_NR_DROP && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate: NOTIFY is not dropped (%d)", r3);
        int r3b = ASK_NOZONE(0x7508, 1, 5);                                              /* (UPDATE) */
        CHECK_MSG(r3b != DNS_NR_DROP && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate: UPDATE is not dropped (%d)", r3b);
        int r3c = ASK_NOZONE_C(0x7509, 1, 0, 255);                                       /* (class ANY: a FORMERR, answered before the gate as every class but IN and CH) */
        CHECK_MSG(r3c > 12 && (rb3[3] & 0x0F) == 1 && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate: class ANY is a FORMERR, not dropped (%d)", r3c);
        cfg.not_ready_answer = NOT_READY_SERVFAIL;
        int r4 = ASK_NOZONE(0x7505, 1, 0);
        bool ede14 = false;
        for (int i = 12; i + 6 <= r4; i++) if (rb3[i] == 0 && rb3[i + 1] == 15 && rb3[i + 4] == 0 && rb3[i + 5] == 14) ede14 = true;
        CHECK_MSG(r4 > 12 && (rb3[3] & 0x0F) == 2 && ede14 && atomic_load(&g_not_ready_dropped_total) == g0 + 1, "gate + servfail: SERVFAIL + EDE 14, not counted (%d)", r4);
        cfg.not_ready_answer = NOT_READY_DROP;
        atomic_store(&g_db_start_gate, false);
        int r5 = ASK_NOZONE(0x7506, 1, 0);
        CHECK_MSG(r5 > 12 && (rb3[3] & 0x0F) == 5, "gate off again: REFUSED (%d)", r5);
        atomic_store(&g_db_start_gate, true);
        db_start_gate_clear("default");                                                  /* (its first load worked: REFUSED although the gate is on for others) */
        int r6 = ASK_NOZONE(0x750a, 1, 0);
        CHECK_MSG(r6 > 12 && (rb3[3] & 0x0F) == 5 && atomic_load(&g_not_ready_dropped_total) == g0 + 1 && !db_start_gate_silent("default"), "gate on, the view was cleared: REFUSED, not counted (%d)", r6);
        db_start_gate_arm("default");                                                    /* (a cleared view is not armed again) */
        CHECK(!db_start_gate_silent("default"));
        atomic_store(&g_db_start_gate, false);
        db_start_gate_reset();
        #undef ASK_NOZONE_C
        #undef ASK_NOZONE
    }

    /* -- the request to fetch cannot be handed over (the ring is full): the query is not answered "not ready" for that; it stays parked, the request is marked pending and the
     *    worker makes it again, at every pass, until the ring has room (0.7: a full ring is never a SERVFAIL) */
    while (park_fetch_push(park_fetch_ring(0), "default", "other.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY)) {}
    SEND_QUERY(0x7101, true, 0);
    CHECK(w.n_tx == 0 && table.nwait == 1 && table.nunsent == 1 && !read_answer_ms(sk[1], 0).got);
    park_service(&w, -1);                                                        /* (the ring is still full: it waits) */
    CHECK(w.n_tx == 0 && table.nwait == 1 && table.nunsent == 1 && !read_answer_ms(sk[1], 0).got);
    while (park_fetch_pop(park_fetch_ring(0), &q)) {}                           /* (the ingest thread took them: there is room) */
    park_service(&w, -1);
    CHECK(table.nwait == 1 && table.nunsent == 0 && park_fetch_pop(park_fetch_ring(0), &q) && strcmp(q.zone, "park.test.") == 0 && q.prio == KDB_FETCH_PRIO_QUERY && !park_fetch_pop(park_fetch_ring(0), &q));
    const uint64_t zf_ring = park_cnt_get(PARK_CNT_ZONE_FAILED);
    (void)park_fail(&table, "default", "park.test.");                           /* (the fetch failed: the query is dropped, counted) */
    park_service(&w, -1);
    FLUSH();
    a = read_answer(sk[1]);
    CHECK(!a.got && table.nwait == 0 && table.nfree == table.cap && park_cnt_get(PARK_CNT_ZONE_FAILED) == zf_ring + 1);

    /* -- a TSIG-signed request gets a signed "not ready" answer (RFC 8945 5.3: the key of the verified request, the request's MAC): the same
     *    handling as every other answer of the engine */
    {
        tsig_key_t *k1 = NULL;
        for (tsig_key_t *k = cfg.keys; k; k = k->next) if (strcmp(k->name, "k1") == 0) k1 = k;
        CHECK(k1 != NULL);
        w.park = NULL;
        uint8_t *qb = rx + sizeof(udp_ipc_t);
        size_t ql = build_query(qb, 0x7201, true, 0), sl = ql;
        CHECK(k1 && tsig_sign_packet(qb, &sl, 2000, k1, 0, NULL, NULL, NULL, 0, false) == 0);
        uint8_t req_copy[2048], req_mac[64], resp_mac[64];
        size_t req_mac_len = 0, resp_mac_len = 0;
        memcpy(req_copy, qb, sl);
        CHECK(k1 && tsig_verify_packet(req_copy, sl, k1, NULL, 0, NULL, 0, false, req_mac, &req_mac_len) == 0);
        mk_ipc((udp_ipc_t *)rx, 7, sl);
        w.n_tx = 0;
        const uint64_t zf_ts = park_cnt_get(PARK_CNT_ZONE_FAILED);
        udp_one_rcu(&w, (udp_ipc_t *)rx, qb, (ssize_t)sl);
        CHECK(w.n_tx == 0 && park_cnt_get(PARK_CNT_ZONE_FAILED) == zf_ts + 1);     /* (0.7 first-fill latency: a validly signed ordinary query is not answered "not ready" either: it is dropped) */
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(!a.got);
        (void)resp_mac;
        (void)resp_mac_len;
        uint8_t raw[sizeof(udp_ipc_t) + 4096];
        ssize_t rn;
        tsig_rr_t trr;
        const uint8_t *rm;
        size_t rml;
        /* a request with a wrong MAC is NOTAUTH, not "not ready" (the TSIG is checked first, RFC 8945 5.2) */
        sl = build_query(qb, 0x7202, true, 0);
        CHECK(k1 && tsig_sign_packet(qb, &sl, 2000, k1, 0, NULL, NULL, NULL, 0, false) == 0);
        qb[sl - 10] ^= 0x55;                                           /* (inside the MAC) */
        mk_ipc((udp_ipc_t *)rx, 7, sl);
        w.n_tx = 0;
        udp_one_rcu(&w, (udp_ipc_t *)rx, qb, (ssize_t)sl);
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7202 && a.rcode == 9);
        /* RFC 8945 5.3.2: BADTIME is answered NOTAUTH with a TSIG that IS signed (the server's time in Other Data); BADKEY is unsigned (MAC size
         * 0).  The same engine path decides for the "not ready" answer as for every other. */
        {
            tsig_sign_times_t tt = { (uint64_t)time(NULL) - 7200, 300 };      /* two hours ago: outside the fudge */
            sl = build_query(qb, 0x7203, true, 0);
            CHECK(k1 && tsig_sign_packet_ex(qb, &sl, 2000, k1, 0, NULL, NULL, NULL, 0, false, &tt) == 0);
            mk_ipc((udp_ipc_t *)rx, 7, sl);
            w.n_tx = 0;
            udp_one_rcu(&w, (udp_ipc_t *)rx, qb, (ssize_t)sl);
            FLUSH();
            struct pollfd pf2 = { sk[1], POLLIN, 0 };
            rn = poll(&pf2, 1, 1000) > 0 ? recv(sk[1], raw, sizeof(raw), MSG_PEEK) : -1;
            rm = raw + sizeof(udp_ipc_t);
            rml = rn > (ssize_t)sizeof(udp_ipc_t) ? (size_t)rn - sizeof(udp_ipc_t) : 0;
            CHECK(rml > 0 && tsig_parse_rr(rm, rml, &trr) == 1 && trr.error == 18 && trr.mac_size > 0 && trr.other_len == 6);
            a = read_answer(sk[1]);
            CHECK(a.got && a.id == 0x7203 && a.rcode == 9);
            /* BADKEY: a key the server does not have */
            tsig_key_t bad;
            memcpy(&bad, k1, sizeof(bad));
            bad.name = (char *)"nokey.";
            sl = build_query(qb, 0x7204, true, 0);
            CHECK(tsig_sign_packet(qb, &sl, 2000, &bad, 0, NULL, NULL, NULL, 0, false) == 0);
            mk_ipc((udp_ipc_t *)rx, 7, sl);
            w.n_tx = 0;
            udp_one_rcu(&w, (udp_ipc_t *)rx, qb, (ssize_t)sl);
            FLUSH();
            struct pollfd pf3 = { sk[1], POLLIN, 0 };
            rn = poll(&pf3, 1, 1000) > 0 ? recv(sk[1], raw, sizeof(raw), MSG_PEEK) : -1;
            rm = raw + sizeof(udp_ipc_t);
            rml = rn > (ssize_t)sizeof(udp_ipc_t) ? (size_t)rn - sizeof(udp_ipc_t) : 0;
            CHECK(rml > 0 && tsig_parse_rr(rm, rml, &trr) == 1 && trr.error == 17 && trr.mac_size == 0);
            a = read_answer(sk[1]);
            CHECK(a.got && a.id == 0x7204 && a.rcode == 9);
        }
    }

    /* -- with rate limiting on: an ordinary query for a zone that cannot be had is still not answered (0.7 first-fill latency; before, the "not ready" answer was rate limited: cut
     *    off (slip 0: dropped) */
    {
        static server_config_t cfg2;
        char conf2[1400];
        snprintf(conf2, sizeof(conf2), "options { directory \"%s\"; rate-limit { responses-per-second 1; errors-per-second 1; window 1; slip 0; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir, zf);
        CHECK(parse_named_conf(conf2, &cfg2) == 0);
        cfg2.send_extended_errors = true;
        atomic_store_explicit(&g_config_db.active, &cfg2, memory_order_release);
        int answered = 0;
        for (int i = 0; i < 12; i++) {
            SEND_QUERY(0x7300 + i, true, 0);
            answered += w.n_tx;
            FLUSH();
        }
        CHECK_MSG(answered == 0, "%d answered", answered);                               /* (0.7 first-fill latency: an ordinary query that cannot wait is dropped before rate limiting, never answered "not ready") */
        while (read_answer(sk[1]).got) {}
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    }

    /* -- allow-query is evaluated BEFORE the query parks or the zone is asked for: a client that may not ask gets REFUSED + EDE 18 as for a zone
     *    in memory, occupies no entry of the park table, makes no fetch request and does not count for the zone's frequency; the same on the path
     *    that does not park (DoT, DoH: the engine looks the zone up itself); a client that may ask still parks */
    {
        static server_config_t cfg3, cfg4;
        char conf3[1600];
        w.park = &table;
        for (int k = 0; k < 2; k++) {
            snprintf(conf3, sizeof(conf3), "options { directory \"%s\"; allow-query { %s; }; };\n"
                     "view \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir,
                     k == 0 ? "192.0.2.99" : "127.0.0.1", zf);
            server_config_t *c = k == 0 ? &cfg3 : &cfg4;
            CHECK(parse_named_conf(conf3, c) == 0);
            c->send_extended_errors = true;
        }
        atomic_store_explicit(&g_config_db.active, &cfg3, memory_order_release);
        uint32_t f0 = atomic_load(&el->freq);
        SEND_QUERY(0x7501, true, 0);
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7501 && a.rcode == 5 && a.ede == 18);
        CHECK(atomic_load(&el->freq) == f0);
        uint8_t qb3[512], rb3[4096];
        size_t ql3 = build_query(qb3, 0x7502, true, 0);
        rcu_reader_enter(&wctx);
        zone_db_snapshot_t *sn3 = acquire_zone_snapshot();
        int rl3 = process_dns_query_cap(qb3, ql3, rb3, 1232, 0, "www.park.test.", 1, "127.0.0.1", &cc, false, NULL, sn3);
        rcu_reader_exit(&wctx);
        CHECK(rl3 > 12 && (rb3[3] & 0x0F) == 5);
        atomic_store_explicit(&g_config_db.active, &cfg4, memory_order_release);
        SEND_QUERY(0x7503, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q) && atomic_load(&el->freq) == f0 + 1);
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
        park_service(&w, -1);
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0);                                    /* (the fetch failed: dropped, 0.7 first-fill latency) */
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
    }

    /* -- NOTIFY and UPDATE for a zone that is out of memory (until the transfer / UPDATE step of D1 they neither park nor ask for the zone nor count
     *    for its frequency): NOTIFY is NOERROR as for a primary zone in memory (BIND 9.20); UPDATE is checked (SOA question, the apex, allow-update from the settings
     *    kept in the element): REFUSED without allow-update, NOTAUTH for a name that is not the apex, SERVFAIL + EDE 14 where it may be made */
    {
        w.park = &table;
        uint32_t f1 = atomic_load(&el->freq);
        #define OPQ(id, opcode, name) do { size_t ql_ = build_op(rx + sizeof(udp_ipc_t), (id), (opcode), (name)); mk_ipc((udp_ipc_t *)rx, 7, ql_); \
            w.n_tx = 0; udp_one_rcu(&w, (udp_ipc_t *)rx, rx + sizeof(udp_ipc_t), (ssize_t)ql_); } while (0)
        OPQ(0x7601, 4, "park.test");
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7601 && a.rcode == 0);
        OPQ(0x7602, 5, "park.test");
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7602 && a.rcode == 5);                  /* (no allow-update: REFUSED) */
        static const char ust[] = "allow-update { 127.0.0.1; };";
        zone_ext_shared_t *ush = db_settings_parse(ust, strlen(ust), NULL, 0);
        CHECK(ush != NULL);
        atomic_store(&el->sh, ush);
        /* (a database zone's allow-update also needs the database's acl-ceiling to let the client in, dns_tsig_acl.c) */
        static server_config_t cfg5;
        char conf5[1600];
        snprintf(conf5, sizeof(conf5), "options { directory \"%s\"; database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { 127.0.0.1; }; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir, zf);
        CHECK(parse_named_conf(conf5, &cfg5) == 0);
        cfg5.send_extended_errors = true;
        atomic_store_explicit(&g_config_db.active, &cfg5, memory_order_release);
        OPQ(0x7603, 5, "park.test");
        /* D1a milestone 4: an UPDATE that may be made waits for the zone like a query (parked, the zone is asked for) and is applied when it is there;
         * it does not count for the zone's frequency.  When the read fails it is answered SERVFAIL (the query has no OPT, so no EDE) */
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q) && atomic_load(&el->freq) == f1);
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
        park_service(&w, -1);
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7603 && a.rcode == 2 && table.nwait == 0);
        OPQ(0x7604, 5, "x.park.test");
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7604 && a.rcode == 9);                  /* (not the apex: NOTAUTH) */
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        atomic_store(&el->sh, NULL);
        zone_ext_shared_unref(ush);
        CHECK(atomic_load(&el->freq) == f1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
    }

    /* -- D1a review 7c: an IXFR over UDP (RFC 1995 4.2) is a zone transfer question.  allow-transfer decides, for a zone in memory and for one that is out of memory:
     *    a client that may not transfer is REFUSED (EDE 18) without a fetch, a parked query or a count for the zone's frequency; one that may gets the one SOA from the
     *    summary (TC when it is behind) without the zone being read, byte for byte what the zone in memory answers; without a usable apex it waits for the zone like
     *    any query; a request without the client's SOA is FORMERR */
    {
        w.park = &table;
        uint32_t f2 = atomic_load(&el->freq);
        #define IXQ(id, serial, nosoa) do { size_t ql_ = build_ixfr(rx + sizeof(udp_ipc_t), (id), (serial), (nosoa)); mk_ipc((udp_ipc_t *)rx, 7, ql_); \
            w.n_tx = 0; udp_one_rcu(&w, (udp_ipc_t *)rx, rx + sizeof(udp_ipc_t), (ssize_t)ql_); } while (0)
        static server_config_t cfgD, cfgA;
        char confx[1600];
        snprintf(confx, sizeof(confx), "options { directory \"%s\"; };\nview \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir, zf);
        CHECK(parse_named_conf(confx, &cfgD) == 0);
        snprintf(confx, sizeof(confx), "options { directory \"%s\"; };\nview \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; allow-transfer { 127.0.0.1; }; }; };\n", dir, zf);
        CHECK(parse_named_conf(confx, &cfgA) == 0);
        cfgD.send_extended_errors = cfgA.send_extended_errors = true;
        /* the zone in memory, with and without allow-transfer: the answers to compare with */
        atomic_store(&el->entry, entry);
        atomic_store(&el->state, ZDIR_ST_RESIDENT);
        uint8_t res_up[4096], res_tc[4096];
        size_t res_up_len = 0, res_tc_len = 0;
        atomic_store_explicit(&g_config_db.active, &cfgD, memory_order_release);
        rebuild_zone_db_from_config(&cfgD, false);
        acquire_zone_snapshot()->cfg = NULL;
        el = the_elem();
        entry = zdir_entry(el);
        IXQ(0x7801, 1, false); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7801 && a.rcode == 5 && a.ede == 18 && a.ancount == 0);          /* (a zone in memory: REFUSED without allow-transfer) */
        atomic_store_explicit(&g_config_db.active, &cfgA, memory_order_release);
        rebuild_zone_db_from_config(&cfgA, false);
        acquire_zone_snapshot()->cfg = NULL;
        el = the_elem();
        entry = zdir_entry(el);
        IXQ(0x7802, 1, false); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 0 && a.ancount == 1 && !(g_raw[2] & 0x02));                   /* up to date: the one SOA, no TC */
        memcpy(res_up, g_raw, g_raw_len); res_up_len = g_raw_len;
        IXQ(0x7803, 0, false); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 0 && a.ancount == 1 && (g_raw[2] & 0x02));                    /* behind: the one SOA and TC */
        memcpy(res_tc, g_raw, g_raw_len); res_tc_len = g_raw_len;
        IXQ(0x7804, 0, true); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 1);                                                            /* (no SOA of the client: FORMERR) */
        /* the zone out of memory: the same, from the apex of its summary */
        uint8_t nm_wire[] = { 2, 'n', 's', 4, 'p', 'a', 'r', 'k', 4, 't', 'e', 's', 't', 0, 1, 'h', 4, 'p', 'a', 'r', 'k', 4, 't', 'e', 's', 't', 0 };
        zdir_apex_t *iap = calloc(1, sizeof(*iap) + sizeof(nm_wire) + 20);
        iap->serial = 1; iap->soa_ttl = 300; iap->refresh = 7200; iap->retry = 3600; iap->expire = 1209600; iap->minimum = 300; iap->ns_ttl = 300;
        iap->mname_len = 14; iap->rname_len = 13; iap->ns_len = 14; iap->n_ns = 1;
        memcpy(iap->data, nm_wire, 14 + 13);
        memcpy(iap->data + 27, nm_wire, 14);
        atomic_store(&el->serial, 1);
        atomic_store(&el->apex, iap);
        atomic_store(&el->entry, NULL);
        atomic_store(&el->state, ZDIR_ST_ABSENT);
        atomic_store_explicit(&g_config_db.active, &cfgD, memory_order_release);
        static const char tst[] = "";
        (void)tst;
        f2 = atomic_load(&el->freq);
        IXQ(0x7811, 1, false);
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7811 && a.rcode == 5 && a.ede == 18 && a.ancount == 0 && atomic_load(&el->freq) == f2);   /* (REFUSED: no allow-transfer, nothing parked or asked for) */
        /* allowed: the settings kept in the element (a database zone's allow-transfer needs the ceiling of the database block as well) */
        static const char ast[] = "allow-transfer { 127.0.0.1; };";
        zone_ext_shared_t *ash = db_settings_parse(ast, strlen(ast), NULL, 0);
        CHECK(ash != NULL);
        atomic_store(&el->sh, ash);
        static server_config_t cfgC;
        snprintf(confx, sizeof(confx), "options { directory \"%s\"; database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { 127.0.0.1; }; }; };\n"
                 "view \"default\" { match-clients { any; }; zone \"park.test\" { type master; file \"%s\"; }; };\n", dir, zf);
        CHECK(parse_named_conf(confx, &cfgC) == 0);
        cfgC.send_extended_errors = true;
        atomic_store_explicit(&g_config_db.active, &cfgC, memory_order_release);
        IXQ(0x7802, 1, false);
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 0 && a.ancount == 1 && g_raw_len == res_up_len && memcmp(g_raw, res_up, res_up_len) == 0);        /* (the bytes of the zone in memory) */
        IXQ(0x7803, 0, false);
        CHECK(w.n_tx == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 0 && a.ancount == 1 && (g_raw[2] & 0x02) && g_raw_len == res_tc_len && memcmp(g_raw, res_tc, res_tc_len) == 0);
        IXQ(0x7812, 9, false); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 0 && a.ancount == 1 && !(g_raw[2] & 0x02) && table.nwait == 0);          /* (a client that is ahead: up to date) */
        IXQ(0x7804, 0, true); FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.rcode == 1 && table.nwait == 0 && !park_fetch_pop(park_fetch_ring(0), &q));        /* (no SOA of the client: FORMERR, nothing asked for) */
        /* the apex describes another version than the directory has: the zone is waited for (an allowed client) */
        atomic_store(&el->serial, 5);
        IXQ(0x7813, 1, false);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q));
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
        park_service(&w, -1);
        FLUSH(); a = read_answer(sk[1]);
        CHECK(a.got && a.id == 0x7813 && a.rcode == 2 && table.nwait == 0);
        atomic_store(&el->serial, 1);
        atomic_store(&el->apex, NULL);
        free(iap);
        atomic_store(&el->sh, NULL);
        zone_ext_shared_unref(ash);
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        rebuild_zone_db_from_config(&cfg, false);
        acquire_zone_snapshot()->cfg = NULL;
        el = the_elem();
        entry = zdir_entry(el);
        atomic_store(&el->entry, NULL);
        atomic_store(&el->state, ZDIR_ST_ABSENT);
        #undef IXQ
    }

    /* -- D1a step 8 (design 5): a CNAME chain and the glue of a name server lead into a zone of the view that is in the directory and not in memory.  The answer
     *    is what it is without it (the chain stops at the CNAME: RFC 1034 4.3.2; no glue: RFC 9471 3.2) and the zone is asked for in the background once, through
     *    the hook of the engine (no waiting, no I/O); a zone that is in memory (or not in the directory) asks for nothing; the chain is whole when the zone is back */
    {
        char xz[300], oz[300], confb[1800];
        snprintf(xz, sizeof(xz), "%s/x.test.zone", dir);
        snprintf(oz, sizeof(oz), "%s/other.test.zone", dir);
        FILE *fx = fopen(xz, "w");
        CHECK(fx != NULL);
        fputs("$ORIGIN x.test.\n$TTL 300\n@ IN SOA ns.x.test. h.x.test. 1 7200 3600 1209600 300\n@ IN NS ns1.other.test.\ncn IN CNAME h.other.test.\next IN CNAME h.unknown.example.\n", fx);
        fclose(fx);
        FILE *fo = fopen(oz, "w");
        CHECK(fo != NULL);
        fputs("$ORIGIN other.test.\n$TTL 300\n@ IN SOA ns1.other.test. h.other.test. 1 7200 3600 1209600 300\n@ IN NS ns1.other.test.\nns1 IN A 192.0.2.53\nh IN A 192.0.2.99\n", fo);
        fclose(fo);
        snprintf(confb, sizeof(confb), "options { directory \"%s\"; };\nview \"default\" { match-clients { any; }; zone \"x.test\" { type master; file \"%s\"; }; "
                 "zone \"other.test\" { type master; file \"%s\"; }; };\n", dir, xz, oz);
        static server_config_t cfgB;
        CHECK(parse_named_conf(confb, &cfgB) == 0);
        cfgB.send_extended_errors = true;
        atomic_store_explicit(&g_config_db.active, &cfgB, memory_order_release);
        rebuild_zone_db_from_config(&cfgB, false);
        acquire_zone_snapshot()->cfg = NULL;
        zone_db_snapshot_t *snb = acquire_retained_zone_snapshot();
        zdir_elem_t *oel = zdir_find_exact(snapshot_find_view(snb, "default"), "other.test.");
        release_zone_snapshot(snb);
        CHECK(oel != NULL && zdir_entry(oel) != NULL);
        zone_db_entry_t *oentry = zdir_entry(oel);
        void (*old_hook)(const char *, const char *) = g_query_bg_fetch;
        g_query_bg_fetch = test_bg_hook;
        #define ASK(name, qt, out, outlen) do { uint8_t qb_[512]; size_t ql_ = build_q(qb_, 0x7901, (name), (qt)); \
            rcu_reader_enter(&wctx); zone_db_snapshot_t *sn_ = acquire_zone_snapshot(); \
            (outlen) = process_dns_query_cap(qb_, ql_, (out), 1232, 0, (name), (qt), "127.0.0.1", &cc, false, NULL, sn_); \
            rcu_reader_exit(&wctx); } while (0)
        uint8_t rb[4096];
        int rl;
        uint16_t ty[3][8];
        int cn[3];
        /* the zone is in memory: the whole chain, nothing asked for */
        g_bg_calls = 0;
        ASK("cn.x.test", 1, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(rl > 12 && cn[0] == 2 && ty[0][0] == 5 && ty[0][1] == 1 && g_bg_calls == 0);
        ASK("x.test", 2, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 1 && ty[0][0] == 2 && cn[2] == 1 && ty[2][0] == 1 && g_bg_calls == 0);            /* (the NS with its glue from the sibling) */
        /* the zone is out of memory */
        atomic_store(&oel->entry, NULL);
        atomic_store(&oel->state, ZDIR_ST_ABSENT);
        ASK("cn.x.test", 1, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(rl > 12 && (rb[3] & 0x0F) == 0 && cn[0] == 1 && ty[0][0] == 5);                            /* the CNAME alone */
        CHECK(g_bg_calls == 1 && strcmp(g_bg_view, "default") == 0 && strcmp(g_bg_zone, "other.test.") == 0);
        ASK("x.test", 2, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 1 && ty[0][0] == 2 && cn[2] == 0 && g_bg_calls == 2);                             /* the NS without its glue */
        ASK("ext.x.test", 1, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 1 && ty[0][0] == 5 && g_bg_calls == 2);                                            /* (a chain out of every zone of the view asks for nothing) */
        /* a fetch is on its way (LOADING) or the zone has no usable version (ERROR): not asked for */
        atomic_store(&oel->state, ZDIR_ST_LOADING);
        ASK("cn.x.test", 1, rb, rl);
        atomic_store(&oel->state, ZDIR_ST_ERROR);
        ASK("cn.x.test", 1, rb, rl);
        CHECK(g_bg_calls == 2);
        /* the zone is back: the whole chain, the glue */
        atomic_store(&oel->state, ZDIR_ST_RESIDENT);
        atomic_store(&oel->entry, oentry);
        ASK("cn.x.test", 1, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 2 && ty[0][0] == 5 && ty[0][1] == 1 && g_bg_calls == 2);
        ASK("x.test", 2, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 1 && cn[2] == 1 && g_bg_calls == 2);
        /* without a hook (the engine on its own) the partial answer is the same and nothing is asked */
        atomic_store(&oel->entry, NULL);
        atomic_store(&oel->state, ZDIR_ST_ABSENT);
        g_query_bg_fetch = NULL;
        ASK("cn.x.test", 1, rb, rl);
        rr_types(rb, (size_t)rl, ty, cn);
        CHECK(cn[0] == 1 && g_bg_calls == 2);
        atomic_store(&oel->state, ZDIR_ST_RESIDENT);
        atomic_store(&oel->entry, oentry);
        g_query_bg_fetch = old_hook;
        #undef ASK
        atomic_store_explicit(&g_config_db.active, &cfg, memory_order_release);
        rebuild_zone_db_from_config(&cfg, false);
        acquire_zone_snapshot()->cfg = NULL;
        el = the_elem();
        entry = zdir_entry(el);
        atomic_store(&el->entry, NULL);
        atomic_store(&el->state, ZDIR_ST_ABSENT);
        unlink(xz);
        unlink(oz);
    }

    /* -- 0.7 P-B: the worker's gate.  With memory-limit set (dbreg_cache_limit() != 0) a query that is the first for a zone that is out of memory marks the zone as claimed
     *    (fetch_gate(), the UDP path of udp_one()) and parks and asks with PARK_PRIO_CLAIMED.  It is never refused for fetch-concurrency, fetch-rate or the memory limit: the
     *    ingest thread keeps the request waiting.  Every way out of udp_park() that does not end in a request on the ring clears the mark. */
    {
        printf("[the gate of the worker]\n");
        park_stats_t g0, g1;
        #define RNOW() ({ struct timespec ts_; clock_gettime(CLOCK_MONOTONIC, &ts_); (int64_t)ts_.tv_sec * 1000 + ts_.tv_nsec / 1000000; })
        dbreg_cache_set_limit(1ull << 40);                                  /* (a limit that the zones in memory do not reach) */
        park_places_set_limit(2);
        park_rate_set(0);
        park_rate_reset();
        atomic_store(&el->entry, NULL);
        atomic_store(&el->state, ZDIR_ST_ABSENT);
        while (park_fetch_pop(park_fetch_ring(0), &q)) {}
        CHECK(park_places_used() == 0 && table.nwait == 0 && table.nfree == table.cap);
        const uint64_t key = park_claim_key("default", "park.test.");

        /* the first query marks the zone and asks with the claim; a second for the same zone asks for nothing; neither takes a place or a token (the ingest thread does) */
        park_stats_get(&g0);
        SEND_QUERY(0x9001, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_places_used() == 0 && park_claim_held(key));
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && (q.prio & PARK_PRIO_CLAIMED) && (q.prio & 0x7F) == KDB_FETCH_PRIO_QUERY && q.mode == KDB_FETCH_FULL);
        SEND_QUERY(0x9002, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 2 && park_places_used() == 0 && !park_fetch_pop(park_fetch_ring(0), &q));
        /* the ingest thread (the test) clears the claim mark when it is done with the request, and wakes the queries */
        park_claim_clear(key);
        CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", true));
        park_service(&w, -1);
        FLUSH();
        a = read_answer(sk[1]);
        CHECK(!a.got && table.nwait == 0 && park_places_used() == 0);           /* (both woken with "failed": dropped, 0.7 first-fill latency) */
        park_stats_get(&g1);
        CHECK(g1.full == g0.full && g1.ring_dropped == g0.ring_dropped);

        /* every place is taken (by fetches in flight) and the bucket is empty: the query is not refused, it parks and asks as any other (the request waits in the ingest thread) */
        CHECK(park_place_take() && park_place_take() && !park_place_avail());
        park_rate_set(1);
        park_rate_reset();
        CHECK(park_rate_take(RNOW(), false));
        SEND_QUERY(0x9101, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_places_used() == 2 && park_claim_held(key));
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && (q.prio & PARK_PRIO_CLAIMED) && (q.prio & 0x7F) == KDB_FETCH_PRIO_QUERY);
        CHECK(!park_rate_check(RNOW(), false));                              /* (the bucket was not touched) */
        park_claim_clear(key);
        (void)park_fail(&table, "default", "park.test.");
        {
            /* (done list: no cursor) */
            park_entry_t *pe;
            while ((pe = park_next_done(&table))) park_release(&table, pe);
        }
        park_place_give();
        park_place_give();
        park_rate_set(0);
        park_rate_reset();

        /* the park table is full: the query is dropped and counted (true overload), the mark goes back */
        {
            udp_ipc_t fi;
            memset(&fi, 0, sizeof(fi));
            uint8_t fp[32];
            memset(fp, 0, sizeof(fp));
            char fz[32];
            for (uint32_t i = 0; i < table.cap; i++) {
                snprintf(fz, sizeof(fz), "filler%u.test.", i);
                CHECK(park_udp(&table, 1, 100000, "default", fz, sk[0], &fi, fp, 20) >= 0);
            }
            const uint64_t zr0 = park_cnt_get(PARK_CNT_ZONE_ROOM);
            SEND_QUERY(0x9201, true, 0);
            CHECK(w.n_tx == 0 && table.nfree == 0 && !park_fetch_pop(park_fetch_ring(0), &q) && park_places_used() == 0 && !park_claim_held(key) && park_cnt_get(PARK_CNT_ZONE_ROOM) == zr0 + 1);
            FLUSH();
            a = read_answer(sk[1]);
            CHECK(!a.got);                                          /* (dropped, counted) */
            for (uint32_t i = 0; i < table.cap; i++) {
                snprintf(fz, sizeof(fz), "filler%u.test.", i);
                (void)park_fail(&table, "default", fz);
            }
            /* (done list: no cursor) */
            park_entry_t *pe;
            while ((pe = park_next_done(&table))) park_release(&table, pe);
            CHECK(table.nfree == table.cap);
        }

        /* the ring to the ingest thread is full: the query stays parked with its request pending, and the claim mark stays with it (the request is made again, with the claim); the mark
         * is given up when the entry is dropped without the request having been made */
        while (park_fetch_push(park_fetch_ring(0), "default", "other.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_SUMMARY)) {}
        park_stats_get(&g0);
        SEND_QUERY(0x9301, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && table.nunsent == 1 && park_places_used() == 0 && park_claim_held(key));
        park_stats_get(&g1);
        CHECK(g1.ring_dropped - g0.ring_dropped == 1);
        {
            park_entry_t *pe = park_pending_head(&table);
            CHECK(pe && pe->pend == PARK_PEND_FETCH && (pe->prio & PARK_PRIO_CLAIMED));
            park_release(&table, pe);                                           /* (the query is gone before the request was made: the mark goes with it) */
            CHECK(table.nunsent == 0 && table.nwait == 0 && !park_claim_held(key));
        }
        while (park_fetch_pop(park_fetch_ring(0), &q)) {}

        /* the zone is LOADING (a fetch is on its way): no claim, and the query parks and asks the old way (the request is a duplicate for the ingest thread, and
         * a zone that arrived meanwhile is woken: no wake-up is lost) */
        atomic_store(&el->state, ZDIR_ST_LOADING);
        SEND_QUERY(0x9501, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_places_used() == 0 && !park_claim_held(key));
        CHECK(park_fetch_pop(park_fetch_ring(0), &q) && !(q.prio & PARK_PRIO_CLAIMED) && q.prio == KDB_FETCH_PRIO_QUERY);
        (void)park_fail(&table, "default", "park.test.");
        {
            /* (done list: no cursor) */
            park_entry_t *pe;
            while ((pe = park_next_done(&table))) park_release(&table, pe);
        }
        atomic_store(&el->state, ZDIR_ST_ABSENT);

        /* no memory-limit: no claim at all (nothing is queued, the ingest thread's old way) */
        dbreg_cache_set_limit(0);
        SEND_QUERY(0x9601, true, 0);
        CHECK(w.n_tx == 0 && table.nwait == 1 && park_fetch_pop(park_fetch_ring(0), &q) && !(q.prio & PARK_PRIO_CLAIMED) && !park_claim_held(key));
        (void)park_fail(&table, "default", "park.test.");
        {
            /* (done list: no cursor) */
            park_entry_t *pe;
            while ((pe = park_next_done(&table))) park_release(&table, pe);
        }

        /* fetch_gate() itself: the zone out of memory is ABSENT; the results */
        dbreg_cache_set_limit(1ull << 40);
        CHECK(fetch_gate("default", el) == FETCH_GATE_TAKEN && park_claim_held(key) && park_places_used() == 0);
        park_claim_release("default", el->name);
        CHECK(!park_claim_held(key));
        atomic_store(&el->state, ZDIR_ST_ERROR);
        CHECK(fetch_gate("default", el) == FETCH_GATE_ASK && !park_claim_held(key));   /* (ERROR: the ingest thread answers it) */
        atomic_store(&el->state, ZDIR_ST_ABSENT);
        /* (B2 M1) the zone is claimed: the next worker asks without a claim, whatever the places say (the pool is full: still not a refusal); the claim of another view is a claim
         * of another zone; when the claim is released the next worker takes it */
        CHECK(fetch_gate("default", el) == FETCH_GATE_TAKEN);
        CHECK(fetch_gate("default", el) == FETCH_GATE_ASK && fetch_gate("default", el) == FETCH_GATE_ASK);
        CHECK(park_place_take() && park_place_take());
        CHECK(fetch_gate("default", el) == FETCH_GATE_ASK);
        CHECK(fetch_gate("other", el) == FETCH_GATE_TAKEN);                  /* (a zone of another view is not claimed; the full pool is no reason to refuse) */
        park_place_give();
        park_place_give();
        park_claim_release("other", el->name);
        park_claim_release("default", el->name);
        CHECK(park_places_used() == 0 && !park_claim_held(key));

        /* the database zones are over the hard limit (the test adds bytes to the database total: 1,000,000 against a limit of 100,000): the query is not refused, it is claimed,
         * parks and asks (the ingest thread makes room); the old refusal is gone */
        {
            park_places_set_limit(2);
            zone_bytes_resident_add(ZBYTES_DB, 1000000);
            dbreg_cache_set_limit(100000);
            CHECK(dbreg_cache_over_limit());
            CHECK(fetch_gate("default", el) == FETCH_GATE_TAKEN && park_claim_held(key));
            park_claim_release("default", el->name);
            SEND_QUERY(0xA002, true, 0);                                    /* (parked, one request with the claim, no answer now) */
            CHECK(w.n_tx == 0 && table.nwait == 1 && park_places_used() == 0 && park_claim_held(key));
            CHECK(park_fetch_pop(park_fetch_ring(0), &q) && (q.prio & PARK_PRIO_CLAIMED) && (q.prio & 0x7F) == KDB_FETCH_PRIO_QUERY && q.mode == KDB_FETCH_FULL);
            /* the ingest thread could not make room before the deadline: the query times out like any parked query (dropped, counted) */
            park_claim_clear(key);
            CHECK(park_expire(&table, RNOW() + 100000) == 1);
            park_service(&w, -1);
            FLUSH();
            a = read_answer(sk[1]);
            CHECK(!a.got && table.nwait == 0 && table.nfree == table.cap && park_places_used() == 0);
            zone_bytes_resident_add(ZBYTES_DB, -1000000);
            park_places_set_limit(1);
        }

        dbreg_cache_set_limit(0);
        park_places_set_limit(INT32_MAX);
        park_rate_set(0);
        park_rate_reset();
        while (park_fetch_pop(park_fetch_ring(0), &q)) {}
        CHECK(table.nwait == 0 && table.nready == 0 && table.nfree == table.cap);
    }

    /* -- nothing is parked and nobody said anything: park_service() returns at once (and with a key in the ring it does look) */
    w.park = &table;
    CHECK(table.nwait == 0 && table.nready == 0);
    park_service(&w, -1);
    CHECK(park_wake_push(park_wake_ring(0), "default", "park.test.", false) && park_wake_pending(park_wake_ring(0)));
    park_service(&w, -1);
    CHECK(!park_wake_pending(park_wake_ring(0)));

    park_unregister_worker(0);
    park_free(&table);
    atomic_store(&el->entry, entry);
    {
        const int calls = atomic_load_explicit(&rcu_probe_calls, memory_order_relaxed);
        const int inside = atomic_load_explicit(&rcu_probe_inside, memory_order_relaxed);
        CHECK_MSG(calls > 0 && inside == 0, "C1-f: %d reply sends in all, %d inside a read section", calls, inside);
    }
    g_ipc_sendmsg_fn = sendmsg;
    unlink(zf);
    rmdir(dir);
    test_steal_concurrent();
    test_steal_paused_race();
    gc_snapshot_wait_idle();
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) return 1;
    printf("=== test_park_worker: all checks passed ===\n");
    return 0;
}
