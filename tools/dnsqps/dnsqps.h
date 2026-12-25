/* dnsqps: a DNS query load generator (docs/dnsqps.md).  Shared declarations of its modules:
 *   dnsqps.c        main, the workers (the send / receive loops), the report
 *   dnsqps_opts.c   the command line, the rc file, the dig-style +options
 *   dnsqps_query.c  the query table (file or generated), the encoder of a query
 *   dnsqps_stats.c  the counters, the text and JSON reports
 *   dnsqps_frame.c  Ethernet / ARP / IPv4 / IPv6 / UDP frames for the kernel-bypass paths (portable, no I/O)
 *   dnsqps_io.c     the I/O interface, the sendto and sendmmsg paths, the loopback reflector
 *   dnsqps_tcp.c    DNS over TCP (RFC 7766): the connections, the TCP reflector
 *   dnsqps_tls.c    the TLS client of DNS over TLS (RFC 7858), under those connections (dnsqps_tls.h)
 *   dnsqps_xdp.c    AF_XDP (Linux, libxdp)        dnsqps_netmap.c  netmap (FreeBSD)
 *   dnsqps_agent.c  the options and the result an agent and a controller exchange
 * Shared with dnsswarm, in tools/common/: dq_plat (clock, threads, sockets), dq_text (text parsers), dq_resp (the parser of an answer, untrusted input), dq_hist (the
 * latency histogram), dq_tcp_rx (the TCP framing), dq_agent (the agent and controller protocol)
 * Everything here is written for this tool on top of dns_utils (type and rcode names); no code of dnsperf or resperf. */
#ifndef DNSQPS_H
#define DNSQPS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdatomic.h>
#include "dns_utils.h"
#include "dq_agent.h"
#include "dq_hist.h"
#include "dq_plat.h"
#include "dq_resp.h"
#include "dq_tcp_rx.h"
#include "dq_text.h"

#define DQ_MAXQ      1400   /* the largest query the encoder makes */
#define DQ_RXMAX     4096   /* the room for one answer */
#define DQ_TAILMAX   96     /* the OPT record of a profile, without the padding option */
#define DQ_MAXPROF   32     /* the distinct option sets of a query file */
#define DQ_MAXSOCK   60000  /* the most channels (sockets, source ports) of a worker the option takes; the open-file limit and the source ports left bound it further */
#define DQ_SMALLCHAN 4      /* up to this many sockets a worker scans them all for answers; with more it asks the kernel which are ready (epoll, kqueue, poll) */
/* the shortest wait of an open loop worker that has nothing to send yet (microseconds): a thread whose send slots are shorter than this spins */
#define DQ_IDLE_MIN_US 50
#define DQ_MAXBATCH  1024
#define DQ_NRCODE    18     /* RCODE 0-15, 16 = an extended RCODE, 17 = no valid header */

/* ---------------------------------------------------------------- query options (dig-style) */
typedef struct {
    bool tcp, keepopen;   /* +tcp / +vc: the queries go over TCP, one per connection; +keepopen: the connections stay and carry many (the whole run, not one query: not in a query-file line) */
    bool tls;             /* --tls / +tls: DNS over TLS, the whole run too; it is TCP (dq_cfg_check() sets tcp) */
    bool pad_set, noedns_set;   /* +padding / +nopadding, +noedns were given: --tls does not turn padding on by itself then */
    bool edns, dnssec, nsid, cookie, cookie_rand, cookie_set, rd, cd, ad, aa, subnet;   /* cookie_rand: a new client cookie per query; cookie_set: cookie_val was given (+cookie=HEX) */
    uint16_t bufsize, padding, qclass;
    uint8_t opcode, sn_family, sn_prefix;
    uint8_t sn_addr[16];
    uint8_t cookie_val[8];
} dq_qopts_t;

void dq_qopts_default(dq_qopts_t *o);
/* one "+opt" token (dig spelling); 0 = applied, -1 = unknown or bad value (err says which) */
int dq_qopts_parse_tok(dq_qopts_t *o, const char *tok, char *err, size_t errlen);

/* the fixed part of a query for one option set: the two flag bytes, the class and the OPT record */
typedef struct {
    uint8_t flags[2];
    bool cookie_rand;            /* the 8 cookie bytes at tail[cookie_toff] are replaced per query */
    uint16_t qclass, padding, tail_len, cookie_toff;
    uint8_t tail[DQ_TAILMAX];
} dq_prof_t;

bool dq_prof_make(dq_prof_t *p, const dq_qopts_t *o);
/* ID 0 | flags | 1 question | name | type | class | OPT (RFC 6891, with the RFC 7830 padding when asked); returns the length, 0 when it does not fit */
size_t dq_compose(uint8_t *out, size_t cap, const dq_prof_t *p, const uint8_t *wname, size_t nlen, uint16_t qtype);

/* ---------------------------------------------------------------- configuration */
enum { DQ_IO_AUTO = 0, DQ_IO_SENDTO, DQ_IO_MMSG, DQ_IO_XDP, DQ_IO_NETMAP };

typedef struct {
    char server[256], bind[64], qfile[512], zfile[512], reflect[128];
    char qtypes[128], iface[64], src_mac[24], next_hop_mac[24], next_hop[64], xdp_mode[8];
    int port;
    bool port_set;                /* -p was given (else --tls takes port 853) */
    char tls_ca[512], tls_sni[256];   /* --tls-ca FILE, --tls-sni NAME ("" = the system's anchors, the server as it was given) */
    bool tls_insecure, tls_no_resume, tls_opt;   /* tls_opt: an option that means nothing without --tls was given */
    unsigned tls_min;             /* --tls-min: 12, 13 (0 = 1.2) */
    double duration, timeout, interval, zipf, miss;
    uint64_t runs, count, rate, inflight, seed;
    unsigned threads, sockets, batch, miss_pool, queue, sport_base, cpu_base, frame_mem_mb;
    unsigned pipeline;            /* --pipeline N: queries outstanding per TCP connection (+tcp +keepopen; default 1) */
    uint64_t queries_per_conn;    /* --queries-per-conn N: a kept connection is closed after N queries (+tcp +keepopen; 0 = never) */
    unsigned reflect_close_after; /* --reflect-close-after N: the TCP reflector closes a connection after N answers (0 = never; for tests) */
    dq_srcpfx_t srcpfx;           /* -b with a /LEN */
    bool allow_any_source;
    char agent[128], agents[512], agent_key[512];   /* --agent ADDR:PORT, --agents H:P,H:P, --agent-key FILE */
    double agent_timeout;
    bool no_local;
    bool agent_no_key;   /* --agent-no-key: an agent on a non-loopback address without --agent-key */
    int io;
    bool json, null_target, null_sink, no_pin, help, version, ignore_rc, verbose;
    dq_qopts_t qo;
} dq_cfg_t;

void dq_cfg_default(dq_cfg_t *c);
/* an agent's own sending path replaces the controller's: --io, --iface, the MACs, --next-hop, --xdp-mode, -b ADDR, -T, -c, -B, --queue,
 * --sport-base, --cpu-base, --no-pin and --frame-mem describe a host, not the load (docs/dnsqps.md "Several client hosts") */
void dq_cfg_take_host(dq_cfg_t *dst, const dq_cfg_t *src);
/* argv without the program name; 0 = ok, -1 = error (err) */
int dq_parse_args(dq_cfg_t *c, int argc, char **argv, char *err, size_t errlen);
/* the text of an rc file (~/.dnsqpsrc): the same options, one or more per line, '#' starts a comment */
int dq_parse_rc_buf(dq_cfg_t *c, const char *buf, size_t len, char *err, size_t errlen);
int dq_load_rc(dq_cfg_t *c, char *err, size_t errlen);
/* the words of the ~/.dnsqpsrc that dq_load_rc() read (none: *nw = 0): the controller sends them to its agents ahead of the command line (an
 * agent reads no rc file).  Owned by the module. */
const char *const *dq_rc_words(int *nw);
/* the checks that need the whole command line */
int dq_cfg_check(dq_cfg_t *c, char *err, size_t errlen);
bool dq_parse_mac(const char *s, uint8_t mac[6]);

/* ---------------------------------------------------------------- the query table */
typedef struct { uint32_t name_off; uint16_t qtype; uint8_t prof; uint8_t nlen; } dq_ent_t;

typedef struct {
    uint8_t *names;
    size_t names_len, names_cap;
    dq_ent_t *ents;
    size_t n, cap;
    dq_prof_t profs[DQ_MAXPROF];
    unsigned nprof;
    /* generated mode */
    bool gen;
    size_t nhit, nmiss;
    unsigned ntypes;
    uint16_t types[DQ_MAXTYPES];
    uint32_t cum[DQ_MAXTYPES];   /* cumulative weight, scaled to 2^32 */
    uint32_t miss_thr;           /* a draw below this is a miss */
    double zipf_s, zipf_pow;
} dq_qtab_t;

typedef struct { uint64_t rng; size_t pos; unsigned stride; uint64_t runs_done; } dq_cur_t;

void dq_qtab_free(dq_qtab_t *t);
/* build the table: from the query file, or from the name list (generated mode); 0 = ok */
int dq_qtab_load(dq_qtab_t *t, const dq_cfg_t *c, char *err, size_t errlen);
/* a table of lines in memory (tests, fuzzing) */
int dq_qtab_from_lines(dq_qtab_t *t, const dq_cfg_t *c, const char *text, size_t len, char *err, size_t errlen);
void dq_cur_init(dq_cur_t *c, const dq_qtab_t *t, unsigned worker, unsigned nworkers, uint64_t seed);
/* the next query, ID 0, into out; returns the length, 0 when the worker has run its `runs` passes (file mode) */
size_t dq_next_query(const dq_qtab_t *t, dq_cur_t *c, uint8_t *out, size_t cap, uint64_t max_runs);

/* one query of the table, before it is put together: the entry, the slot of the type (generated mode), and where its 8 client-cookie bytes are
 * in the DNS message when the profile asks for a cookie per query (0 = none) */
typedef struct { size_t ent; unsigned tidx; uint16_t qtype, cookie_poff; uint8_t prof; } dq_pick_t;
/* the next query of the cursor; false when the worker has run its `runs` passes (file mode) */
bool dq_next_pick(const dq_qtab_t *t, dq_cur_t *c, dq_pick_t *p, uint64_t max_runs);
/* the DNS message of a pick, ID 0; the length, 0 when it does not fit */
size_t dq_compose_pick(const dq_qtab_t *t, const dq_pick_t *p, uint8_t *out, size_t cap);

/* ---------------------------------------------------------------- pre-built frames (raw paths) */
#define DQ_FRMAX (DQ_MAXQ + 64)   /* the largest frame: headers + the largest query */
/* every query of the table as a whole Ethernet / IP / UDP frame, built once.  Read only after the build, so the threads share it.  Record of frame i at
 * buf + off[i]: u16 frame length, u16 offset of the cookie bytes in the frame (0 = none), the frame.  Cost per frame: 8 (off) + 4 + headers (42 or 62)
 * + the DNS message (12 + name + 4 + the OPT record and padding of the profile) */
typedef struct { uint8_t *buf; uint64_t *off; size_t n; uint64_t bytes; } dq_pf_t;


/* ---------------------------------------------------------------- statistics */
typedef struct {
    uint64_t connects, connect_fails, resets, server_closes, short_reads, conn_sum_ns, conn_cnt, conn_max_ns;   /* TCP: connections made, refused or timed out, reset (RST), closed by the server, closed in the middle of an answer; the time of the connects */
    uint64_t tls_handshakes, tls_resumed, tls_errors, tls_full_sum_ns, tls_res_sum_ns, tls_max_ns;   /* TLS: handshakes finished (tls_resumed of them with a saved session), handshakes and connections that failed in TLS; the time of the full and of the resumed ones, the longest */
    uint64_t sent, completed, lost, malformed, unmatched, foreign, send_errs, recv_errs, sent_bytes, recv_bytes, truncated;   /* truncated: completed answers with TC=1 (an RRL slip, an answer too big for UDP) */
    uint64_t gave_up;   /* TCP: threads that stopped early, without a connection for a whole timeout */
    uint64_t local_errors, ports_short;   /* TCP: connections that could not be started for want of something of this host (they are in connect_fails too); threads that used up half of their source ports */
    uint64_t rcode[DQ_NRCODE];
} dq_counts_t;

typedef struct {   /* what a worker publishes while it runs (the interval lines) */
    _Atomic uint64_t sent, completed, lost, lat_sum, lat_cnt;
} dq_live_t;

typedef struct {
    dq_counts_t c;
    dq_hist_t h;
    double run_s;
    const char *io_name;
    unsigned threads, sockets;
    char server[300];
    char io_buf[24];             /* the I/O path name of a merged or received report (io_name points here) */
    bool sink;
    bool tcp, keepopen;          /* TCP: the queries went over connections (one per query, or kept) */
    unsigned pipeline;
    uint64_t port_rate;          /* dq_tcp_port_rate() of the sender, or the sum of the senders */
    bool tls, tls_resume;        /* DNS over TLS; with resumption */
} dq_report_t;

/* The query IDs of one socket (channel): a slot per 16-bit ID, holding the time the query was sent (0 = free).  A query is given the next free slot, so a lost
 * query keeps its ID only until it times out (reap) and the sender goes on at once with the IDs around it. */
#define DQ_SLOTS 65536u   /* the most slots of a channel (16-bit IDs) */
typedef struct {
    uint64_t *sent_ns;   /* by ID; 0 = free */
    uint32_t next, tail; /* where the next ID is looked for, and the oldest slot that may still be busy (both count up, the slot is the low bits, mask) */
    uint64_t sweep_ns;   /* reap: when the slots behind a young one at tail were last looked at for lost queries (0 = not yet) */
    uint32_t mask;       /* the slots are mask + 1, a power of two up to DQ_SLOTS: fewer with many channels: a worker's slots are 32 MiB at most up to 4096 channels, then 1024 (8 KiB) each */
    unsigned inflight;   /* the busy slots */
} dq_chan_t;
/* slots per channel for n channels (a power of two, DQ_SLOTS for a few channels, at least 1024) */
uint32_t dq_chan_slots(unsigned nchan);
/* an answer with this ID came: true when a query of ours is waiting for it (the slot is freed, sent_ns is when it was sent), false for an ID nobody waits for (a late or a
 * second answer, or an ID this channel never gave out) */
bool dq_chan_take(dq_chan_t *ch, uint32_t id, uint64_t *sent_ns);
/* gives up every query outstanding on the channel (its connection is gone); how many */
unsigned dq_chan_drop(dq_chan_t *ch);
/* the slots next+from .. next+to-1 (the low bits, mask) get ts: a send stamps its queries, a send that took fewer clears the rest with ts = 0 */
void dq_chan_mark(dq_chan_t *ch, unsigned from, unsigned to, uint64_t ts);
uint64_t dq_chan_room(dq_chan_t *ch, uint64_t want);   /* up to `want` free slots in a row from ch->next (after skipping the busy ones): the IDs of the next batch; 0 when all are busy */
unsigned dq_chan_reap(dq_chan_t *ch, uint64_t now, uint64_t timeout_ns);   /* frees the slots of the queries older than the timeout; how many */

void dq_counts_add(dq_counts_t *d, const dq_counts_t *s);
void dq_print_text(FILE *f, const dq_report_t *r);
void dq_print_json(FILE *f, const dq_report_t *r);
void dq_print_interval(FILE *f, double t, double dt, uint64_t sent, uint64_t done, uint64_t lost, uint64_t lat_sum, uint64_t lat_cnt);

/* ---------------------------------------------------------------- frames for the kernel-bypass paths */
typedef struct {
    uint8_t hdr[62];     /* Ethernet + IP + UDP, checksums unset */
    unsigned hlen;
    bool v6;
    uint32_t psum;       /* the pseudo-header addresses and protocol, summed; the length is added per frame */
} dq_frame_tpl_t;

typedef struct {
    const uint8_t *payload;
    unsigned plen;
    uint16_t sport, dport;
    uint8_t sip[16], smac[6];
    bool v6;
} dq_udp_view_t;

void dq_frame_tpl_init(dq_frame_tpl_t *t, const uint8_t smac[6], const uint8_t dmac[6], bool v6, const uint8_t *sip, const uint8_t *dip,
                       uint16_t sport, uint16_t dport);
/* the table as frames: the bytes needed (UINT64_MAX when a query does not fit), and the build (0 = ok) */
uint64_t dq_pf_size(const dq_qtab_t *t, const dq_frame_tpl_t *tpl);
int dq_pf_build(dq_pf_t *pf, const dq_qtab_t *t, const dq_frame_tpl_t *tpl, char *err, size_t errlen);
void dq_pf_free(dq_pf_t *pf);
size_t dq_pf_index(const dq_qtab_t *t, const dq_pick_t *p);
const uint8_t *dq_pf_get(const dq_pf_t *pf, size_t i, uint16_t *flen, uint16_t *cookie_off);

/* what one send changes in a frame of the table (or of a frame built just now) */
typedef struct {
    const uint8_t *frame;
    uint16_t flen, plen, id, cookie_off;   /* plen: the DNS message; cookie_off: the 8 cookie bytes in the frame, 0 = none */
    bool set_sip;
    uint8_t cookie[8], sip[16];
} dq_fsend_t;
/* copy the frame to dst and patch the DNS ID, the UDP source port, the source address (set_sip) and the cookie; the IPv4 header checksum and the UDP checksum
 * are updated incrementally (RFC 1624).  Returns the frame length, 0 when cap is too small */
size_t dq_frame_emit(uint8_t *dst, size_t cap, const dq_fsend_t *s, bool v6, uint16_t sport);
/* a transmit buffer of cap bytes takes every frame dnsqps builds (DQ_FRMAX); else -1 and why (a path checks it when it opens: a frame that can
 * never fit would be retried for ever) */
int dq_frame_cap_check(size_t cap, const char *what, char *err, size_t errlen);
/* header + payload with the lengths and checksums set; returns the frame length, 0 when cap is too small */
size_t dq_frame_build(const dq_frame_tpl_t *t, uint8_t *out, size_t cap, const uint8_t *payload, size_t plen);
/* a UDP datagram addressed to our_ip (4 or 16 bytes, family v6) in an Ethernet frame (one VLAN tag allowed); 0 = ok, -1 = anything else */
int dq_frame_parse_udp(const uint8_t *f, size_t n, bool v6, const uint8_t *our_ip, dq_udp_view_t *v);
/* the same for a destination in a range: our_ip and mask (the network bits, 4 or 16 bytes) say which addresses are ours; mask NULL = exactly our_ip */
int dq_frame_parse_udp_pfx(const uint8_t *f, size_t n, bool v6, const uint8_t *our_ip, const uint8_t *mask, dq_udp_view_t *v);
size_t dq_arp_request(uint8_t *out, size_t cap, const uint8_t smac[6], const uint8_t sip[4], const uint8_t tip[4]);
bool dq_arp_reply_parse(const uint8_t *f, size_t n, const uint8_t tip[4], uint8_t mac[6]);
size_t dq_nd_solicit(uint8_t *out, size_t cap, const uint8_t smac[6], const uint8_t sip[16], const uint8_t tip[16]);
bool dq_nd_adv_parse(const uint8_t *f, size_t n, const uint8_t tip[16], uint8_t mac[6]);
/* the reflector of the kernel-bypass test path: a frame for our_ip:port (UDP) becomes its own answer (QR set, addresses and ports swapped), an ARP request for
 * our_ip gets its reply with our_mac; returns the length written to out, 0 = not for us */
size_t dq_frame_reflect(const uint8_t *f, size_t n, bool v6, const uint8_t *our_ip, const uint8_t our_mac[6], uint16_t port, uint8_t *out, size_t cap);
uint16_t dq_csum_fold(uint32_t sum);
uint32_t dq_csum_add(uint32_t sum, const uint8_t *p, size_t n);

/* ---------------------------------------------------------------- the I/O interface */
typedef struct {
    struct sockaddr_storage dst;
    socklen_t dlen;
    bool v6;
    char ifname[64];
    uint8_t src_mac[6], dst_mac[6], src_ip[16], dst_ip[16], hop_ip[16];
    uint8_t arp_ip[16];       /* the sender address of the ARP / neighbor request: the interface address (src_ip, or the first of the prefix) */
    dq_srcpfx_t pfx;          /* -b ADDR/LEN: src_ip is its base address */
    bool have_dst_mac;
    uint16_t dport, sport_base;
    unsigned ports_per_worker;
} dq_target_t;

typedef struct { const uint8_t *buf; uint16_t len; } dq_tx_t;
typedef struct { const uint8_t *buf; uint16_t len; uint16_t chan; uint16_t wire; } dq_rx_t;   /* wire: nonzero when the answer was truncated at DQ_RXMAX (wire length on TCP and Linux UDP, or DQ_RXMAX when only truncation is known), else 0 */
typedef struct dq_io dq_io_t;

typedef struct {
    const char *name;
    /* nchan channels (sockets, or UDP source ports); worker is the index of the worker (the NIC queue of a raw path is queue + worker) */
    int (*open)(dq_io_t **io, const dq_cfg_t *c, dq_target_t *tg, unsigned worker, unsigned nchan, char *err, size_t errlen);
    /* up to n datagrams on one channel; returns how many were taken (0 = no room now, -1 = error) */
    int (*send)(dq_io_t *io, unsigned chan, const dq_tx_t *p, unsigned n);
    /* up to max answers; waits up to wait_us when none is ready (a backend that cannot wait that short may return at once); the buffers stay valid until the next call */
    int (*recv)(dq_io_t *io, dq_rx_t *p, unsigned max, unsigned wait_us);
    void (*close)(dq_io_t *io);
    /* the raw paths: send pre-built frames instead of send() (NULL on the socket paths) */
    int (*send_frames)(dq_io_t *io, unsigned chan, const dq_fsend_t *p, unsigned n);
    /* what the kernel gave the path (xdp: the attach mode and copy or zero-copy; netmap: the rings and slots; tls: what the handshake agreed on), for the status line; false when it is not what was asked (NULL: nothing to say) */
    bool (*describe)(dq_io_t *io, char *buf, size_t len);
    /* TCP only (NULL on the datagram paths): the first channel from start on (round the ring) that can take a query now (connected, not busy), -1 when none, -2 when the path cannot go on (no connection for a whole timeout) */
    int (*pick)(dq_io_t *io, unsigned start);
    /* TCP only: adds what the connections did to the counters (at the end of the run) */
    void (*stats)(dq_io_t *io, dq_counts_t *c);
    /* TCP only: the channels' ID slots (the queries outstanding on a connection are what the worker has in its slots), and a function to call when a connection was lost with queries
     * on it: the worker gives those up at once (counts them lost, frees the slots) instead of at the timeout */
    void (*bind)(dq_io_t *io, dq_chan_t *chans, void (*drop)(void *ctx, unsigned chan), void *ctx);
    /* TCP only: the run is over: ends every connection (TLS: with a close_notify) and waits until the server has closed them too, at most until the time `until` (dq_now_ns(); 0 = ends
     * them and does not wait; the call comes again) */
    void (*finish)(dq_io_t *io, uint64_t until);
    /* TCP only: why the last connection failed ("" = none has) */
    void (*why)(dq_io_t *io, char *buf, size_t n);
} dq_io_ops_t;

extern const dq_io_ops_t dq_io_sendto, dq_io_mmsg, dq_io_xdp, dq_io_netmap, dq_io_tcp, dq_io_tls;
uint64_t dq_tcp_port_rate(const struct sockaddr_storage *dst);   /* the new connections a second to one server that the source ports of this host allow for long; 0 = not known, or no limit */
#ifdef KARIDNS_UNIT_TEST
extern int dq_test_connect_errno;
extern unsigned dq_test_ports;
#endif
unsigned dq_tcp_old_socks(const dq_cfg_t *c);   /* the sockets of ended connections that a worker keeps for a while (TLS), beside its -c */
/* the path for cfg->io: ops for a mode (NULL = not available here, why in *why) */
const dq_io_ops_t *dq_io_for(int mode, const char **why);
/* the loopback reflector (--null-target, --reflect): answers every datagram it gets with QR set; runs until *stop */
int dq_reflect_socket(const char *addr, int port, dq_sock_t *s, int *bound_port, char *err, size_t errlen);
void dq_reflect_loop(dq_sock_t s, const atomic_bool *stop, bool mmsg);
/* ---------------------------------------------------------------- DNS over TCP (dnsqps_tcp.c; RFC 7766) */
/* the TCP reflector (--reflect ADDR:PORT +tcp, --null-target +tcp): answers every message with QR set; close_after > 0: closes a connection after that many answers */
int dq_reflect_tcp_socket(const char *addr, int port, dq_sock_t *s, int *bound_port, char *err, size_t errlen);
void dq_reflect_tcp_loop(dq_sock_t s, const atomic_bool *stop, unsigned close_after);

/* resolve and fill in the parts of a target every path needs */
int dq_target_resolve(dq_target_t *tg, const dq_cfg_t *c, const char *server, int port, char *err, size_t errlen);
/* the interface, the addresses and the MACs a raw path needs (the next-hop MAC is resolved by the first worker through the path itself) */
int dq_raw_prepare(dq_target_t *tg, const dq_cfg_t *c, char *err, size_t errlen);
typedef struct {
    int (*tx)(void *ctx, const uint8_t *f, unsigned len);
    int (*rx)(void *ctx, const uint8_t **f, unsigned *len, unsigned wait_ms);   /* 1 = a frame, 0 = none */
    void *ctx;
} dq_rawif_t;
int dq_raw_resolve_mac(const dq_rawif_t *r, dq_target_t *tg, char *err, size_t errlen);
/* the raw reflector of the netmap test (dnsqps --reflect with --io=netmap): returns when *stop is set */
int dq_netmap_reflect(const dq_cfg_t *c, const atomic_bool *stop, char *err, size_t errlen);

/* ---------------------------------------------------------------- the engine, and what its agent and controller send (dnsqps_agent.c; the protocol: dq_agent.h) */
/* runs one load (the engine of dnsqps.c): 0 = ran (rep filled), -1 = setup failed (err) */
typedef int (*dq_run_fn)(dq_cfg_t *cfg, const dq_run_hooks_t *hooks, dq_report_t *rep, char *err, size_t errlen);
/* the options an agent takes from a controller: nothing that starts another listener, controller or help run */
int dq_agent_check_tokens(char **t, int n, char *err, size_t errlen);
/* a result message of an agent: counters, the histogram; checked field by field (the agent is not trusted) */
int dq_result_put(dq_msgb_t *b, const dq_report_t *r);
int dq_result_get(const dq_msg_t *m, dq_report_t *r, char *err, size_t errlen);
/* the tokens for sender i of k senders: the controller's command line without the controller-only options, then this sender's share of the rate, count,
 * inflight, source prefix, and its own seed.  0 = ok */
int dq_ctl_args(const dq_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen);
/* true when c sends with netmap on its --iface and the connection s has a local address on that interface: netmap(4) takes the NIC's rings
 * from the host stack while it runs, so the control connection would stall (FreeBSD; false elsewhere) */
bool dq_ctl_over_netmap(const dq_cfg_t *c, dq_sock_t s);
/* the agent: serve until *quit; the controller: run the load on the senders and print the merged report; returns the exit status */
int dq_agent_serve(const dq_cfg_t *c, dq_run_fn run, const atomic_bool *quit, atomic_bool *stop);
int dq_controller(dq_cfg_t *c, int argc, char **argv, dq_run_fn run, atomic_bool *stop, FILE *st);

#endif
