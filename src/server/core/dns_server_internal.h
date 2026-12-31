#ifndef DNS_SERVER_INTERNAL_H
#define DNS_SERVER_INTERNAL_H

#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "ctl_age.h"
#include "dns_zone_parser.h"
#include "dns_config_parser.h"
#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_plugin_msg.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <sys/utsname.h>

#if defined(__APPLE__)
/* macOS has no recvmmsg/sendmmsg and no struct mmsghdr. The server itself is
 * FreeBSD-only, but portable modules (e.g. dns_tsig_acl.c, built on macOS for
 * the portable unit tests) include this header for its shared types. */
struct mmsghdr {
  struct msghdr msg_hdr;
  unsigned int msg_len;
};
#endif

#include "dns_dnstap.h"
#include "dns_edns_ecs.h"
#include "dns_rrl.h"
#include "dns_tsig_acl.h"
#include "dns_priv_sandbox.h"
#include "dns_crash_record.h"

extern int g_cwd_fd;
extern _Atomic int g_control_kq;
extern _Atomic bool g_manager_ended;        /* a worker has seen the end of the manager: the control thread ends the process (backend_manager_ended()) */
/* The end of the process (backend_shutdown()): the listening control socket is closed.  Does nothing in another thread than the control thread, which owns it */
void control_close_listener(void);
extern int g_notify_ipc[2];
extern int g_notify_resp_ipc[2];
extern char g_startup_cwd[PATH_MAX];

#define DNS_PORT 53
#define MAX_EVENTS 1024
#define BUFFER_SIZE 4096
#define MAX_BIND_ADDRS 64
#define MAX_FRONTEND_ROUTERS KARIDNS_ROUTER_THREADS_MAX

/* kevent idents / udata values of the control thread and the workers (the files that set and read them share the numbers) */
#define CTL_NOTIFY_EVENT 2                  /* control thread, EVFILT_USER: a zone wants a NOTIFY round (notify_request_send()) */
#define TCP_LISTEN_RESUME 1002              /* worker, EVFILT_TIMER udata: the pause of the TCP listener after EMFILE / ENFILE is over */

/* IXFR history (RFC 1995 §4): the most diffs one zone keeps. The configured depth (ixfr-history, 0..MAX_IXFR_HISTORY, default
 * IXFR_HISTORY_DEFAULT; dns_config_parser.h) is the number of versions a secondary may lag behind and still get an
 * incremental transfer. */
#define MAX_IXFR_HISTORY IXFR_HISTORY_MAX
_Static_assert(IXFR_HISTORY_MAX <= UINT8_MAX, "ixfr_history and the history ring counters are uint8_t");
#define MAX_TCP_CLIENTS 1000

/* ipc_sockaddr_t, udp_ipc_t, UDP_IPC_LOGSTATE and the framing of the worker -> router replies (B3 phase 3) */
#include "dns_ipc_frame.h"

/* What the router knows of the destination address of the queries that come in on one of its UDP sockets (run_frontend_router()): a socket
 * bound to a specific address always receives its queries at that address, so the address is taken from the bind() once, at start-up, and the socket
 * is not asked for the destination in a cmsg of every datagram (IP_RECVDSTADDR / IP_PKTINFO / IPV6_RECVPKTINFO: kernel work and a parse per query).
 * Only a wildcard socket is asked.  `valid` is false for a wildcard socket and for the sockets that only send NOTIFY (no destination is known). */
typedef struct {
  bool valid;
  ipc_sockaddr_t addr;   /* family and address, as the cmsg of the wildcard socket gave them (nothing else is set) */
} router_src_t;

#define UDP_BATCH_SIZE 16

/* recvmmsg() on a non-blocking socket that returned fewer datagrams than it was given room for has emptied the queue (the libc loop stops at the
 * first EAGAIN and returns what it had), so asking again would only cost a syscall that answers EAGAIN.  The kqueue filter is EV_CLEAR: a datagram
 * that arrives after the read (or while it is handled) raises the event again.  A full batch may have more behind it: read again. */
static inline bool udp_batch_drained(int n_recv) { return n_recv < UDP_BATCH_SIZE; }
#define UDP_IPC_PAYLOAD_MAX 65535
#define UDP_IPC_BUFFER_SIZE ((sizeof(udp_ipc_t) + UDP_IPC_PAYLOAD_MAX + 7) & ~7)

// Frontend ルーター用 UDP制御メッセージバッファ共用体 (the worker's own UDP sockets use it too: udp-receive backend)
#define ROUTER_CMSG_BUF_SIZE 128
typedef union {
  struct cmsghdr cmsg;
  uint8_t buf[ROUTER_CMSG_BUF_SIZE];
} router_cmsg_buf_t;

// ワーカーローカル用 UDPバッチコンテキスト (ヒープ保持)
typedef struct {
  struct mmsghdr rx_msgs[UDP_BATCH_SIZE];
  struct iovec   rx_iov[UDP_BATCH_SIZE];
  alignas(8) uint8_t rx_buffers[UDP_BATCH_SIZE][UDP_IPC_BUFFER_SIZE];
  struct sockaddr_storage rx_addrs[UDP_BATCH_SIZE];

  /* the replies, one frame each: ipc_reply_flush() gathers them into packed datagrams (B3 phase 3) */
  struct iovec   tx_iov[UDP_BATCH_SIZE];
  alignas(8) uint8_t tx_buffers[UDP_BATCH_SIZE][UDP_IPC_BUFFER_SIZE];

  /* udp-receive backend (B3 phase 2): the datagrams read from the worker's own UDP sockets go into rx_buffers too, behind the room of the udp_ipc_t
   * header that worker_udp_rx() fills in (the client from msg_name, the destination from the cmsg of a wildcard socket) */
  struct mmsghdr urx_msgs[UDP_BATCH_SIZE];
  struct iovec   urx_iov[UDP_BATCH_SIZE];
  router_cmsg_buf_t urx_cbuf[UDP_BATCH_SIZE];
} udp_batch_ctx_t;

// Frontend ルーター用 UDPバッチコンテキスト
typedef struct {
  struct mmsghdr rx_msgs[UDP_BATCH_SIZE];
  struct iovec   rx_iov[UDP_BATCH_SIZE];
  alignas(8) uint8_t rx_buffers[UDP_BATCH_SIZE][UDP_IPC_BUFFER_SIZE];
  struct sockaddr_storage rx_addrs[UDP_BATCH_SIZE];
  router_cmsg_buf_t rx_cbuf[UDP_BATCH_SIZE];

  struct mmsghdr ipc_tx_msgs[UDP_BATCH_SIZE];
  struct iovec   ipc_tx_iov[UDP_BATCH_SIZE];

  size_t         ipc_rx_len[UDP_BATCH_SIZE];   /* (the bytes of each datagram that recv() read into ipc_rx_buffers[k]) */
  alignas(8) uint8_t ipc_rx_buffers[UDP_BATCH_SIZE][UDP_IPC_BUFFER_SIZE];

  struct mmsghdr cli_tx_msgs[UDP_BATCH_SIZE];
  struct iovec   cli_tx_iov[UDP_BATCH_SIZE];
  struct sockaddr_storage cli_tx_addrs[UDP_BATCH_SIZE];
  router_cmsg_buf_t cli_tx_cbuf[UDP_BATCH_SIZE];
} frontend_router_ctx_t;

/* The client of a message that did not come over UDP (dns_server_core.c, msg_serve()): addresses from the kernel, and the client's as text */
typedef struct {
  char client_ip[INET6_ADDRSTRLEN];
  struct sockaddr_storage client_addr;
  socklen_t client_len;
  struct sockaddr_storage server_addr;
  socklen_t server_len;
  bool has_server_addr;
} msg_peer_t;

/* D1a milestone 2, a request parked for a zone that is not in memory (dns_park.h), and how it comes back.  The request stays where it is while it waits (plain TCP: in
 * the connection's buf).  slot, slot_gen: whom the park table names (park_msg()) */
typedef struct {
  uint32_t slot, slot_gen;
  bool parked, not_ready_now;
  uint8_t expired;                   /* the time of the request that was woken was up (udp_pass_t.expired): 0.7 */
  bool lookup_failed;                /* the lookup of the name of the request that was woken failed: SERVFAIL + EDE 14 for a name with no zone (0.7) */
  bool lookup_respark;               /* the request that was woken was parked for a by-name lookup and woken without its answer: it is parked again for the lookup, until park_deadline_ms (0.7) */
  bool drop_now;                     /* the ingest thread dropped what the parked request waited for (overload): the request is discarded when it is run again, and the connection stays open (0.7) */
  uint16_t resume_len;
  int64_t park_deadline_ms;         /* of the request that was parked first (0: none); a second park of the same request keeps it */
  int32_t park_idx;                 /* the handle of the parked entry (park_msg()'s index and the entry's generation), valid while `parked`: the close takes the entry without a search */
  uint32_t park_gen;
} msg_state_t;
/* The request of *st is over without an answer (MSG_DROPPED): nothing of it is left for the next one that uses *st.  Every caller of msg_serve() does it, whatever its transport: a deadline or
 * `drop_now` that stayed would drop the next request too.  (Not `parked` and the names: the entry of the park table is given back where it is taken) */
static inline void msg_state_reset(msg_state_t *st) {
  st->resume_len = 0;
  st->park_deadline_ms = 0;
  st->not_ready_now = false;
  st->lookup_failed = false;
  st->expired = 0;
  st->lookup_respark = false;
  st->drop_now = false;
}

/* How a request that waited comes back (park_msg_done()), into the state that it has had since it was first run */
static inline void msg_state_woken(msg_state_t *st, const msg_state_t *how) {
  st->parked = false;
  st->drop_now = how->drop_now;
  st->not_ready_now = how->not_ready_now;
  st->expired = how->expired;
  st->lookup_failed = how->lookup_failed;
  st->lookup_respark = how->lookup_respark;
}

// TCPストリーム解析ステート
typedef enum { TCP_STATE_READ_LEN, TCP_STATE_READ_BODY, TCP_STATE_WRITE } tcp_state_t;
typedef struct {
  tcp_state_t state;
  size_t accumulated;
  uint16_t msg_len;
  msg_peer_t peer;
  bool quota_yield;
  bool held;         /* TCP_NOPUSH is on (tcp_hold()) */
  struct timespec connect_time;
  /* zone-tcp-* の適用状態 (apply_zone_tcp_opts)。0 = 未適用 / 未取得 */
  int applied_mss;
  int applied_rcvbuf;
  int applied_sndbuf;
  int orig_rcvbuf;   /* ゾーン値を当てる前の SO_RCVBUF (未指定ゾーンへ戻すため)。-1 = 取得失敗 */
  int orig_sndbuf;
  /* 次のメッセージを受け取り終えるべき時刻 (CLOCK_MONOTONIC, ms)。accept 時に
   * tcp-initial-timeout、メッセージを1つ受け取り終えるたびに tcp-idle-timeout で決め、
   * メッセージの一部を受け取っても延ばさない (RFC 7766 §6.2.3)。 */
  int64_t idle_deadline_ms;
  /* A parked request (msg_state_t) stays in buf; the connection's read events are ignored while it waits (st.parked); a wake-up sets resume_pending and starts a short timer,
   * whose event runs the request again from the top of the connection loop, where st.resume_len says "the message in buf is the one to answer" */
  msg_state_t st;
  bool resume_pending;
  /* AXFR/IXFR-in (handle_axfr_event): max-transfer-time-in as a wall-clock time_t (0 = none).  read_dns_tcp_message() gives up when it is
   * passed, also inside one message: SO_RCVTIMEO restarts on every recv(), so a primary dripping bytes would never time out */
  time_t read_deadline;
  /* TCP_STATE_WRITE: the client did not take the whole answer at once: buf has the rest, out_off .. out_len (its 2 octets of length are 0 and 1), and
   * EVFILT_WRITE says when there is room.  Nothing is read from the connection meanwhile; idle_deadline_ms is the end of the answer's time.
   * close_after: the connection is closed when the answer is out */
  bool close_after;
  uint32_t out_off, out_len;
  int fd;                           /* the connection's socket, set by the worker that accepted it: a worker that makes a new kqueue watches it again (worker_kq_rebuild()) */
  /* buf は最後に置く: プールから払い出すときはこの手前までだけを 0 にする (D-04) */
  uint8_t buf[65536 + 2];
  uint32_t gen;                     /* changes every time the context is given out (after buf: not cleared); a parked entry names (slot, gen) */
} tcp_stream_ctx_t;

/* D-04: 平文 TCP の接続コンテキストは Backend 起動時に MAX_TCP_CLIENTS 個を確保し、
 * ロックフリーのフリーリストで使い回す (accept のたびに calloc しない)。 */
bool tcp_pool_init(void);
tcp_stream_ctx_t *tcp_ctx_alloc(void);
void tcp_ctx_free(tcp_stream_ctx_t *ctx);

/* DNS メッセージを 2 バイトの長さと一緒に1回の sendmsg() で送る (RFC 7766 §8)。
 * 送り切れなければ書き込み可能になるのを待って続ける。戻り値は送ったメッセージ長、失敗時 -1。
 * Only for the threads of the outbound transfers, one for each, which may wait (max-transfer-time-out and max-transfer-idle-out); a worker never waits for a client
 * (tcp_answer_send()). */
ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len);
/* max-transfer-time-out (its absolute deadline, CLOCK_MONOTONIC ms) / max-transfer-idle-out of the outbound AXFR/IXFR this thread serves (0 = none);
 * defined in dns_axfr_ixfr.c */
extern _Thread_local int64_t g_tcp_send_deadline_ms;
extern _Thread_local uint32_t g_tcp_send_idle_secs;

typedef struct {
  bool is_finished;
  bool is_ixfr;
  bool is_deleting;
  int soa_count;
  uint32_t initial_soa_serial;
  uint32_t client_serial;
  /* X-1: the client serves a version, so client_serial is its serial even when that is 0 (a valid serial: RFC 1982 §3 defines the arithmetic over every value); without it a client_serial of 0
   * means "no data yet" and any first SOA is taken (a new secondary).  A client_serial other than 0 implies a version. */
  bool client_has_version;
  /* I1 (RFC 1995 §4): the serial the next deletion sequence must start from: the client's serial for the first
   * sequence, then the serial of the SOA that ended the previous (addition) sequence */
  uint32_t ixfr_expected_serial;
  bool ixfr_bad_sequence;   /* the IXFR did not start from our serial or the sequences did not chain: ask for an AXFR */
  bool ixfr_missing_axfr;   /* ixfr-missing-record axfr: so does a deletion of a record that the zone does not have; false (ignore): it is counted and the rest is applied */
  uint32_t ixfr_missing;    /* those deletions, and the first of them */
  uint16_t ixfr_missing_type;
  char ixfr_missing_name[DNS_NAME_TEXT_SIZE];
  struct ixfr_same { int *tab; size_t size, n; } ixfr_same;      /* the records of names with many records, for the deletions (ixfr_delete_record()); memory of the zone that is being built */
  /* I2: the limits of one inbound transfer (0 = none; xfr_attempt() sets them from the zone / options): the RRs of the
   * zone being built and the octets of the messages read (the unsigned messages kept for TSIG are among them) */
  uint64_t max_records;
  uint64_t max_bytes;
  uint64_t tagdef_cidrs;    /* I3: CIDRs read in LOC_TAGDEF / ECS_TAGDEF records so far (XFR_TAGDEF_CIDR_MAX) */
  int loc_tagdef_cap, ecs_tagdef_cap; /* I3: the capacity of the builder's tag arrays (unpack_tag_def_rdata() grows them geometrically) */
  int trusted_cap, locdef_cap;        /* F-60: the same for the ECS trusted resolvers and the tinydns locations */
  /* I4: an escaped apex name can take up to DNS_NAME_TEXT_SIZE - 1 characters in text form */
  char initial_soa_name[DNS_NAME_TEXT_SIZE];
  bool is_extended_mode;
  int64_t asked_ms;       /* dns_mono_ms() before the question */
  bool has_expire;        /* RFC 7314: 最初の応答に付いていた EXPIRE の値 */
  uint32_t expire;
  char current_loc_tag[64];
  bool has_current_loc_tag;
  char current_ecs_tag[64];
  bool has_current_ecs_tag;
  uint32_t out_of_zone_skipped; /* R-27: 読み飛ばしたゾーン外 RR の数 */
  bool trailing_rrs;      /* AXFR: 終わりの SOA の後ろに同じメッセージの RR が続いていた (parse_xfr_packet() が転送を拒否し、この印で理由が分かる) */
  uint16_t query_id;      /* R-19: 送った要求の ID と QTYPE (xfr_check_response_header() が照合する) */
  uint16_t query_type;
  bool got_first_msg;
  uint8_t rcode;          /* エラーの RCODE で転送が終わったときの値 (0 = エラー応答ではない) */
  uint64_t ext_records;   /* B8: number of Extended AXFR marker / definition RRs (65401-65405, 65407) read: they count as RRs but are not kept, so the database loader's declared count is checked against them */
  uint64_t ext_wrapped;   /* B8: TINYDNS_WRAP (65406) records read; each is a normal RR in the zone (already in the RR count) */
  uint8_t ext_version;    /* B8t-2: the Extended AXFR version of the stream (2 or 3) the primary answered with; 0 = not extended */
  bool soa_set;           /* B8t-2 (v3): SOA_SET (TYPE 65409) was read: the opening and closing SOA is not zone data, and the apex SOA RRs follow as wrappers */
  uint32_t soa_set_expected, soa_set_seen; /* the number of body SOA RRs SOA_SET announced, and read */
  bool frame_valid;       /* soa_set: the numbers of the frame SOA (the reference SOA) that was not stored */
  uint32_t frame_refresh, frame_retry, frame_expire;
  bool has_settings;      /* B8t-2 (v3): a SETTINGS record (TYPE 65408) was read; its text is in settings_text */
  char settings_text[KARIDNS_SETTINGS_MAX + 1]; /* NUL terminated; not in the transfer's arena: an IXFR rebuilds the arena after the SETTINGS record */
  size_t settings_len;
  bool ext_probe;         /* B8t-2: version 3 was asked for and a standard answer means "try version 2" (xfr_ext_probe()) */
  bool no_ext_answer;     /* set when handle_axfr_event() stopped for that reason */
  bool deferred;          /* nothing was asked: karidns-tls has no place for the connection now (peer_open()) */
  /* batch 4 (BIND 9.20 zone.c refresh_callback(), zone_xfrdone()) */
  bool serial_behind;     /* the primary's serial is older than ours: "serial number received from primary < ours" -- not a failure, the next primary is asked */
  bool take_same_serial;  /* 0.7 (secondary store R2): an AXFR of our own serial is taken whole (a restored copy asks once for the settings its primary sends), not "up to date" */
  bool take_any_serial;   /* 0.7 round 3 (P1-B): an AXFR of the first refresh after a primary -> secondary change is taken whatever its serial (xfr_take_any_serial) */
  const xfr_eff_t *eff;   /* the transfer / timer options of the zone (NULL: the SOA timers are stored as received, no time limit) */
  time_t deadline;        /* max-transfer-time-in: the time at which the transfer is given up (0 = none) */
  uint32_t idle_secs;     /* max-transfer-idle-in: the longest wait for the next message (0 = none) */
} axfr_session_t;

// クエリログ用 固定長イベント構造体 (バイナリ保持)
// batch 14: the record also carries the event messages of the worker (0.7, K-11: in the worker's event ring ev_ring, not in the query log ring) (dns_log.h logev_*: update-security, update, xfer-out, query-errors).  A record of
// kind QLOG_KIND_EVENT has the finished text in qname, the client address as text in client_text and its port in client_port, the category and the
// level (LOG_LVL_*, or a debug level); everything else is unused.  Fixed size, nothing allocated, and the strings are cut.
/* What the flags of a query log line are made of, as in BIND 9.20 (lib/ns/query.c ns_client_log_flags()) */
#define QLOG_F_RD         0x01
#define QLOG_F_EDNS       0x02
#define QLOG_F_DO         0x04
#define QLOG_F_CD         0x08
#define QLOG_F_TSIG       0x10   /* it carries a TSIG (BIND: one that was verified; here the line is written before the check) */
#define QLOG_F_COOKIE     0x20
#define QLOG_F_COOKIE_OK  0x40   /* with a valid server cookie of this server */
/* the request of a query log line, read when the line is admitted (write_query_log()); client_ip: the client's address as text */
typedef struct { const uint8_t *msg; size_t len, question_end; const char *client_ip; } qlog_query_t;
#define QLOG_KIND_QUERY 0
#define QLOG_KIND_EVENT 1
typedef struct {
    struct timespec ts;
    union {
        struct sockaddr_storage client_addr;
        char client_text[INET6_ADDRSTRLEN + 2];     // QLOG_KIND_EVENT
    };
    socklen_t addr_len;
    uint16_t qtype;
    uint16_t qclass;
    uint8_t  edns_version;
    uint8_t  flags;       // QLOG_F_*
    uint8_t  protocol; // IPPROTO_UDP or IPPROTO_TCP
    uint8_t  kind;        // QLOG_KIND_*
    uint8_t  cat;         // QLOG_KIND_EVENT: log_cat_t
    int8_t   level;       // QLOG_KIND_EVENT: LOG_LVL_* or a debug level
    uint16_t client_port; // QLOG_KIND_EVENT
    char     qname[256];  // QLOG_KIND_EVENT: the text of the message
} qlog_event_t;

// Per-Worker SPSC (Single-Producer Single-Consumer) リングバッファ
typedef struct {
    qlog_event_t *events;
    uint32_t size;
    uint32_t mask;
    alignas(64) _Atomic uint32_t head;
    alignas(64) _Atomic uint32_t tail;
    alignas(64) _Atomic uint64_t dropped_count;      // queries that belong in the log and are not there: the ring was full, or the log was suspended for that (qlog_suspended())
    _Atomic uint64_t over_limit;        // queries left out for query-log-max-qps / max-qps.  Both are written by the worker alone (qlog_bump())
    _Atomic uint64_t ev_dropped;        // batch 14: event messages that found the ring too full (0.7: counted on the event ring)
} qlog_ring_t;

/* 0.7 (K-11): the event ring of a worker (worker_ctx_t.ev_ring) has query-log-buffer-size / QLOG_EV_RING_DIVISOR records, at least QLOG_EV_RING_MIN */
#define QLOG_EV_RING_DIVISOR 8u
#define QLOG_EV_RING_MIN 1024u

/* S5 B-3: the published version of a zone is a heap zone_version_t (image + glue + flags); a writer builds a new one and
 * publishes it with zone_publish(), the old one goes on the retire stack. Before the first publish `active` is
 * &zone_version_empty. */
typedef struct {
  _Atomic(zone_version_t *) active;
} zone_rcu_t;

struct worker_ctx {
  int thread_id;
  zone_rcu_t *rcu_db;
  qlog_ring_t qlog_ring;          /* the query log records (QLOG_KIND_QUERY) */
  qlog_ring_t ev_ring;            /* 0.7 (K-11): the worker's event and debug messages (QLOG_KIND_EVENT, qlog_event_sink()) */
  dnstap_ring_t dnstap_ring;
  alignas(64) _Atomic uint64_t query_count;
  alignas(64) _Atomic uint64_t rcu_observed_epoch;

  time_t log_current_sec;
  uint32_t log_emitted_this_sec;
  _Atomic bool startup_failed; /* X-33: このワーカーは起動に失敗して終わった (main() が join する) */

  udp_batch_ctx_t batch;
};

#include "dns_epoch_rcu.h"

/* D1a milestone 2: what one pass over a batch of UDP requests needs besides the request (udp_one() in dns_server_core.c): the worker's state, and
 * how a request that was parked comes back (the park table is dns_park.h's) */
struct park_table;
/* 0.7 reply admission (dns_server_core.c reply_admit()): one source of queries of a worker (its UDP socket of a listen address, or the queue of a router) */
typedef struct {
  uint32_t drained_ms;               /* when the worker last read it empty (0: not yet) */
  bool waiting;                      /* not read to the end: the replies waited for the router (read again when they no longer wait), or it had its batches of the turn */
  bool paused;                       /* left unread by the admission since it was last read empty (only then are its queries looked at for their age) */
  bool taken;                        /* a batch was taken from it and it was not read empty since (a pause that begins then keeps drained_ms) */
  uint32_t cut_turn;                 /* the turn (udp_pass_t.turn) in which it last had its batches and was left (admit_src_turn_over()): it is not read again in that turn */
} admit_src_t;
/* 0.7 reply admission: a thread's side of one queue to a router (its sends on descriptor fd1 - 1): last_ms, its last send; first_ms, its first send
 * since it last saw the router take everything (0: none); closed_ms, when the admission closed (0: open) */
typedef struct {
  int fd1;
  uint32_t last_ms, first_ms, closed_ms;
  /* depth-bounded admission (dns_server_core.c reply_depth_wait()), a worker thread's own frames only: seq, the 24-bit number of its last frame that
   * went (0: none yet); sent, the frames that went (held at 2^24: the bound of a depth); rate, the frames per second the router took from this queue
   * (a moving average; 0: not known yet), last sampled at rate_ms; the window it is measured over: since win_ms, from the router's number win_seen,
   * while every check (the last at chk_ms) saw frames waiting; chk_seq / chk_taken, the last frame sent and the router's number at that check;
   * acc_n frames in acc_ms of the busy pieces of ended windows, the first from acc_t0; win_gap, the window spans a gap (flake 128 fix) */
  uint32_t seq, sent, rate, rate_ms;
  uint32_t win_ms, win_seen, chk_ms, chk_seq, chk_taken;
  uint32_t acc_n, acc_ms, acc_t0;
  bool win, win_gap;
} reply_age_t;
typedef struct {
  worker_ctx_t *ctx;
  udp_batch_ctx_t *batch;
  compress_ctx_t *cc;
  int active_fd;
  int n_tx;                          /* answers in the batch of datagrams to send */
  bool qlog_enabled, rlog_enabled, blackhole_on;
  const server_config_t *cfg;    /* what blackhole_on was read from: a request that is judged by another one looks itself */
  uint32_t eff_max_qps;
  /* parking (park == NULL: this worker never parks) */
  struct park_table *park;
  int worker_idx;
  uint32_t park_timeout_ms;
  bool woken;                        /* this request was parked before: its deadline is the old one, and it asks no fetch again */
  int64_t woken_deadline_ms;
  bool lookup_woken;                 /* woken (w->woken) without the answer of its lookup (a wake of every query): it is parked again for the lookup, until its old deadline (0.7, udp_park_lookup()) */
  bool not_ready;                    /* answer SERVFAIL + EDE 14 (the fetch or the lookup failed) */
  uint8_t expired;                   /* 0.7: the time of the request was up (1: it waited for a zone, 2: for the lookup of its name): looked at again, it is answered if the zone is there, and dropped and counted if it is not */
  bool lookup_failed;                /* ... and it was the lookup of the name that failed: the zone is not known, the answer is built for a name with no zone (0.7, udp_one()) */
  int park_drop;                     /* udp_park() could not park the request because of overload: the PARK_CNT_* (plus one) to count, and the request is dropped (0.7) */
  /* 0.7 reply admission: the sources this worker reads (udp-receive backend: its sockets; frontend: the routers' queues), and how many wait */
  admit_src_t adm_udp[MAX_BIND_ADDRS];
  admit_src_t adm_ipc[KARIDNS_ROUTER_THREADS_MAX];
  int adm_nwait;
  bool rx_more;                      /* one of them had its batches of this turn and may hold more: the next kevent() does not wait (admit_src_turn_over()) */
  uint32_t turn;                     /* the turns of the worker's loop */
  uint32_t adm_now;                  /* the time of the last admission check (ms, reply_admit()) */
  uint32_t rx_clock_ms;              /* 0.7 #402: the batch being run came from a source the admission had left unread (paused): its stale clock (admit_src_t.drained_ms; a
                                      * thief's: the owner's, worker_udp_steal()), admit_now_ms() time; its queries may have waited unread since then, and a query parked
                                      * on its first run has that much less of PARK_ANSWER_BUDGET_MS (park_left_ms()).  0: read without a pause */
} udp_pass_t;

extern _Atomic(worker_ctx_t *) g_worker_ctxs;
extern _Atomic int g_worker_count;

typedef struct {
  uint32_t old_serial;
  uint32_t new_serial;
  dns_record_t *deleted;
  int deleted_count;
  dns_record_t *added;
  int added_count;
  _Atomic int ref_count;
  size_t bytes;       /* D1a (8.1): what the difference holds; counted in the zone memory totals while it is in a history (acct) */
  uint64_t rules;     /* 0.8: the rules for the transfers of the zone when it was made (zone_transfer_rules()): those of all that are kept (ixfr_rules_keep()) */
  int8_t acct;        /* 0 = not counted, else 1 + the ZBYTES_* class it was counted in (zone_resident_class()) */
  zone_arena_t arena;
} ixfr_txn_t;

/* S5 B-3: the ring is allocated on the first stored diff (a zone that never changes after loading pays nothing) with `cap` =
 * the configured depth at that time. A depth change trims the oldest diffs at once (ixfr_history_set_depth) and grows the
 * ring at the next diff. depth_p1 is the configured depth + 1; 0 (a zeroed entry) means IXFR_HISTORY_DEFAULT. */
typedef struct {
  ixfr_txn_t **entries;   /* NULL or `cap` slots: a ring, `count` diffs ending before `head` */
  pthread_mutex_t lock;
  uint8_t cap;
  uint8_t head;
  uint8_t count;
  uint8_t depth_p1;
  _Atomic uint32_t units; /* what the diffs of the ring hold, in IXFR_HISTORY_UNIT bytes (each rounded down); changed with the lock held, read without (ixfr_history_bytes()) */
} ixfr_history_t;
#define IXFR_TAGS_UNKNOWN 1u
#define IXFR_HISTORY_UNIT 16u

static inline int ixfr_history_depth(const ixfr_history_t *h) {
  return h->depth_p1 ? (int)h->depth_p1 - 1 : IXFR_HISTORY_DEFAULT;
}

typedef struct {
  char unique_id[256];
  char domain[256];
  char **groups;
  int group_count;
  char coo_target[256];
} catalog_member_id_t;

/* 0.7 store S5 (design 4.2, 6.1): the statistics of a zone are two parts.  The eight counters the query path keeps for every answer (queries, the five rcode classes, TCP, DO) are 32-bit
 * words in the entry core (zone_ctr_inc(): a zone that is attached from the store costs 32 octets for them); the rest -- and a carry that makes the eight 64-bit -- are in the entry's extension
 * (zone_x_t.obs), made for the zones that have transfers, NOTIFY, a received-settings merge ... (every entry that is not a light attach has its extension from the start).  A reader asks
 * zone_obs_read() for a plain copy of all of them. */
enum { ZCTR_QUERIES = 0, ZCTR_NOERROR, ZCTR_NXDOMAIN, ZCTR_NODATA, ZCTR_SERVFAIL, ZCTR_REFUSED, ZCTR_TCP, ZCTR_DO, ZCTR_N };
typedef struct {
  _Atomic uint64_t ecs_queries;
  _Atomic uint64_t edns_queries;
  _Atomic uint64_t rrl_dropped;
  _Atomic uint64_t rrl_slipped;
  _Atomic uint64_t notify_sent;
  _Atomic uint64_t notify_ack;
  _Atomic uint64_t axfr_success;
  _Atomic uint64_t ixfr_success;
  _Atomic uint64_t xfer_failed;        /* 0.6.1: a refresh that failed at every primary asked (axfr_bg_thread_func()) */
  _Atomic uint64_t wirecache_hits;
  _Atomic uint64_t wirecache_misses;
  _Atomic time_t   last_transfer_time;
  _Atomic time_t   last_notify_time;
} zone_observatory_t;
/* a reader's copy of every counter of a zone (zone_obs_read()) */
typedef struct {
  uint64_t queries_total, responses_noerror, responses_nxdomain, responses_nodata, responses_servfail, responses_refused, tcp_queries, dnssec_do_queries;
  uint64_t ecs_queries, edns_queries, rrl_dropped, rrl_slipped, notify_sent, notify_ack, axfr_success, ixfr_success, xfer_failed, wirecache_hits, wirecache_misses;
  time_t last_transfer_time, last_notify_time;
} zone_obs_view_t;

/* ゾーンの役割。リロードで既存エントリを再利用してよいかの判定に使う (O-13) */
typedef enum {
  ZONE_KIND_OTHER = 0,
  ZONE_KIND_PRIMARY,
  ZONE_KIND_SECONDARY,
  ZONE_KIND_FORWARD,
  ZONE_KIND_PROGRAM,
} zone_kind_t;

static inline zone_kind_t zone_kind_from_type(const char *type) {
  if (!type) return ZONE_KIND_OTHER;
  if (strcasecmp(type, "master") == 0 || strcasecmp(type, "primary") == 0) return ZONE_KIND_PRIMARY;
  if (strcasecmp(type, "slave") == 0 || strcasecmp(type, "secondary") == 0) return ZONE_KIND_SECONDARY;
  if (strcasecmp(type, "forward") == 0) return ZONE_KIND_FORWARD;
  if (strcasecmp(type, "program") == 0) return ZONE_KIND_PROGRAM;
  return ZONE_KIND_OTHER;
}

/* B-3: the primary a catalog member zone is transferred from (copied from the catalog zone's config when the member is added).  The two keys are
 * kept apart so that the precedence of batch 5 holds here too (peer_key_name()): `key` (written on the primaries element), then the key of the
 * `server` statement that covers the primary, then `zone_key` (the catalog zone's tsig-key).  port 0 = options { port } (config_target_port()). */
typedef struct {
  char ip[64];
  int port;
  peer_via_t via;
  char key[KARIDNS_KEY_NAME_MAX + 1];       /* a key name longer than that is refused when the key is defined (parse_key_block()), so none is cut */
  char zone_key[KARIDNS_KEY_NAME_MAX + 1];
} catalog_master_t;

/* ゾーンエントリの出どころ (zone_db_entry_t.source)。ZONE_SRC_DB はまだ使われない */
typedef enum {
  ZONE_SRC_CONFIG = 0, /* karidns.conf の zone {} */
  ZONE_SRC_CATALOG,    /* カタログゾーンのメンバー */
  ZONE_SRC_DB,         /* データベースから取り込んだゾーン */
  ZONE_SRC_REPLICA,    /* 0.8 B3: a zone of a feed of another server (replicate) */
} zone_source_t;

/* 0.7 store S5 (design 4.2): the entry is a hot core and an extension.  The core is what the query path and the registry read for every zone (the name, the kind and the flag octets, the
 * serial and the timers, the reference counts, the writer lock, the published version, the settings pointer, the eight counters); the extension (zone_x_t, below) is made when a zone
 * needs it -- the transfer state, received settings, the catalog fields, the version kept for rollback, the rest of the statistics -- and goes with the entry.  An entry that is not a light
 * attach (a zone of karidns.conf, a catalog member, a secondary, a database zone without the store) has its extension from the start (create_new_zone_entry()), so for them nothing is
 * lazy; a primary database zone of the store (create_light_zone_entry()) has none until it needs one (zone_x_need()), and costs the core alone: a slot of the entry pool (dns_snapshot_rcu.c).
 *
 * Reading a field of the extension: zone_xr(e)->field (a zeroed extension when there is none).  Writing one: zone_x_need(e) (NULL when there is no memory), under the lock the field belongs to.
 *
 * 0.7 (B2): the fields are grouped by size, so that the one-octet flags and the 32-bit values share words instead of each leaving the padding of a 64-bit field behind it. */
typedef struct zone_db_entry_s zone_db_entry_t;
/* 0.8: the settings of a zone with those that its primary sent, for the configuration of generation `gen`.  A reload makes them for the new configuration before it is in force; who still reads by the one
 * before gets `before` (NULL: there were none), which lives as long as that configuration does.  gen 0: for any.  none: the received settings are not in force (primary-settings no).
 * Only rx_config_new() makes one, and only rx_slot_get() and rx_slot_set() touch the slot: it is a struct, and the setter looks at the type, so that a plain zone_config_t in it does not compile */
typedef struct rx_config_s {
  zone_config_t c;               /* (first: it is freed as a zone_config_t) */
  uint64_t gen;
  struct rx_config_s *before;
  bool none;
} rx_config_t;
typedef struct { _Atomic(rx_config_t *) at; } rx_slot_t;
#define rx_slot_set(slot, rx) atomic_store_explicit(&(slot)->at, _Generic((rx), rx_config_t *: (rx)), memory_order_release)
static inline rx_config_t *rx_slot_get(const rx_slot_t *slot) { return atomic_load_explicit(&slot->at, memory_order_acquire); }
rx_config_t *rx_config_new(zone_config_t *c);      /* c becomes a part of it; NULL: no memory (or no c), and c is freed */
typedef struct zone_x_s zone_x_t;
struct zone_x_s {
  zone_observatory_t obs;                       /* the statistics that are not in the core (zone_obs_read() adds the two parts) */
  _Atomic uint32_t catalog_produced;            /* 0.8 A10: 0 = not a catalog the loader makes from the database; else the member nodes of the version in force + 1 (dbstatus) */
  _Atomic uint32_t ctr_carry[ZCTR_N];           /* how many times the 32-bit counter of the core passed a multiple of 2^31 (zone_ctr_get()): the counters are 64-bit while this exists */
  int catalog_member_count;
  /* catalog zones and their members (S5) */
  catalog_member_id_t *catalog_members;
  char **groups;
  catalog_master_t *catalog_master;             /* B-3: malloc, catalog members only (primary and TSIG key of the catalog zone) */
  char *catalog_member_unique_id;               /* S5: malloc.  NULL when the zone is not a catalog member (zone_entry_catalog_uid() reads it as "") */
  char *owning_catalog_domain;                  /* S5: malloc, the same */
  _Atomic(const char *) replica_feed;           /* 0.8 B3, ZONE_SRC_REPLICA: the feed that has the zone, or had it last; NULL: none did, it was a zone { } (zone_view_name() keeps the text) */
  _Atomic int64_t replica_confirmed;            /* ... when the server where the zone begins was last known to have the version that is served: a ctl_when_t (ctl_age.h) by dns_mono_ms(); 0: that is not known (dns_repl_link.h) */
  _Atomic uint64_t catalog_made;                /* 0.8 B3, a catalog zone: the publish_order of its version of which all members were made last; 0: of none yet, and nobody may say which there are.  Also of a broken version that came after a good one */
  _Atomic int64_t xfr_ok_ms;                    /* 0.8 B3, a secondary: dns_mono_ms() of its last refresh that succeeded; 0: none has since the start */
  _Atomic int64_t xfr_confirmed;                /* ... when the server where the zone begins was last known to have the version that is served, as that refresh and those before it have said (a ctl_when_t, ctl_age.h; valid when xfr_ok_ms is not 0) */
  _Atomic int64_t replica_held;                 /* ... no feed has it since then (unix time), and it is held over; 0: one has it */
  _Atomic uint8_t replica_is;                   /* ... what the feed says of the version that is served: REPLICA_IS_*, for karictl zonestatus */
  _Atomic bool xfr_failed;                      /* 0.8 B3, a secondary: the last refresh that was tried did not succeed */
  int group_count;
  /* B8t-2: the settings the primary sent with the zone (Extended AXFR v3).  rxcfg is the zone configuration in force: a copy of the zone's own block (karidns.conf zone {}, or dbcfg) in which the
   * statements the secondary did not write itself come from the received settings (zone_config_with_received()); NULL = no received settings in force.  Read by zone_entry_config(); replaced
   * through the S2 retire stack.  rx_sh (the parsed text), rx_base, rx_gen and rx_note belong to the writers (entry->writer_lock) */
  time_t xfr_ext_set;                           /* when it was learned */
  rx_slot_t rxcfg;
  zone_ext_shared_t *rx_sh;
  const zone_config_t *rx_base;                 /* the block rxcfg was made from (compared, never dereferenced) */
  uint64_t rx_gen;                              /* server_config_t.generation of that merge */
  char *rx_note;                                /* why part of the received settings is not in force (NULL or "" = all of it is); malloc, only when there is a note; under writer_lock, read by zone_rx_settings_status() */
  _Atomic(time_t) notify_next;                  /* notify-delay: the time before which the next set of NOTIFY messages for the zone is not sent (the control thread writes it; read when the zone leaves memory) */
  _Atomic(time_t) last_stale_log_time;
  /* 0.7 (secondary store D9): the `[Zone] (zone.expired) secondary-expired:` events of the control thread's tick (only it writes them): 0 not expired, 1 expired (the event was said), 2 the
   * secondary-stale-max limit was reached; exp_since is the deadline that passed.  xfr_refreshed: a refresh (transferred or up to date) ended since the start (with catalog_made the GC exemption of
   * a catalog's members, 5: dns_xfr_store.c cat_unknown()).  xfr_axfr_once: the next refresh asks for the whole zone (a restored copy whose received settings were not kept, R2) */
  time_t exp_since;
  _Atomic(const char *) tls_why;                /* 0.8 A3: why TLS kept a primary from being used at the last refresh (a constant text), NULL: nothing */
  _Atomic uint8_t tls_checked;                  /* how the primary of the last answer was verified (TLS_CHECK_*), 0: over TCP */
  uint8_t xfr_ext_state;                        /* B8t-2: what the primary speaks (XFR_EXT_*, dns_axfr_ixfr.h); written by the transfer thread only */
  bool notify_left;                             /* the zone was taken out of memory, and what its NOTIFY needs with it (dbreg_notify_claim(); under the lock of that table) */
  _Atomic uint32_t xfr_later;                   /* the primaries that the last refresh could not ask yet (a bit for each), when the others failed: the next one does not wait for the retry time once one of them can be, */
  _Atomic(time_t) xfr_later_at;                 /* from then on */
  _Atomic bool xfr_copy_unread;                 /* 0.8: the stored copy of the zone is one that the restore could not use, kept until the zone is stored again (dns_xfr_store.c restore_do()) */
  _Atomic bool xfr_refreshed;
  _Atomic bool xfr_first_pass;                  /* 0.8: a catalog: a pass over the copies was asked for after its first refresh (dns_xfr_store.c after_refresh()) */
  _Atomic bool xfr_axfr_once;
  /* 0.7 round 3 (P1-B): the zone holds the data of the database primary it was until a type change (dns_db_ingest.c handover_copy()), or a stored copy of it (XFR_SF_ANY_SERIAL):
   * the first refresh asks for the whole zone and takes it whatever its serial, smaller or equal too (the masters' serials are not the primary's lineage); cleared by that transfer */
  _Atomic bool xfr_take_any_serial;
  _Atomic bool xfr_retransfer;                  /* karictl retransfer: the next refresh starts from serial 0 (zone_retransfer_ask(); taken by the tick) */
  _Atomic bool read_hold;                       /* a reload holds the writer_lock of the zone for as long as it reads files: an update goes aside (dns_update_queue.c) */
  uint8_t exp_state;                            /* see exp_since */
  bool exp_stopped;                             /* the restore installed it expired (it expired while the server was stopped): the tick says so in its `expired` line */
  /* 0.7 (the unlogged first fill of the store): the store write of the last refresh was put off while the fill ended (XFR_OUT_* of it, 0: none) and the time of that attempt; the restore
   * thread's next pass writes it once the end is on disk (dns_xfr_store.c) */
  _Atomic int xfr_store_retry;
  _Atomic(time_t) xfr_store_retry_at;
  _Atomic int64_t xfr_db_sid;                   /* 0.7 (secondary store 3.3, P3): a database secondary or catalog consumer: the domains.id of its row, part of the identity of its copy (set by the ingest thread before the entry is registered) */
  _Atomic(time_t) last_denial_gap_log;          /* 0.7 (audit): when a missing NSEC / NSEC3 proof of this zone was last logged (dns_query_engine.c note_denial_gap()) */
  time_t last_loaded_mtime;
  off_t last_loaded_size;                       /* with the mtime: a reload re-reads a file only when one of them changed (reload_master_zone()) */
  long last_loaded_mtime_ns;                    /* 0.7 review: the file that was read is the same one (device and inode) and its mtime is the same to the nanosecond, */
  dev_t last_loaded_dev;                        /* not only to the second: a file rewritten in the same second with the same size, or another file of that */
  ino_t last_loaded_ino;                        /* size and mtime that the zone's file names now, is read again (zone_file_is_loaded()) */
  /* karictl rollback: the version that was served before the last zone-file reload or database install (not a dynamic UPDATE, not a transfer).  prev, prev_epoch and rolled_back's writers belong to
   * entry->writer_lock; readers of the zone never see prev (it is not reachable from rcu.active), so the query path is unchanged.  prev_next / prev_prev / prev_linked belong to g_prev_lock (the list
   * of the entries that hold a prev, oldest deadline first: the control thread's tick and the cache manager walk it; an entry on it has an extension).  prev_serial, prev_bytes, prev_deadline and
   * the rb_ group are atomics for zonestatus and dbstatus, which read them without the lock. */
  zone_version_t *prev;
  uint64_t prev_epoch;                          /* the RCU epoch at which prev left rcu.active (its retirement waits for it) */
  struct zone_db_entry_s *prev_next, *prev_prev;
  bool prev_linked;
  uint32_t read_gen;                            /* (the control thread) server_config_t.generation of the reload that has read the file before it put the configuration in force */
  _Atomic uint64_t prev_bytes;                  /* 0 = no prev */
  _Atomic(time_t) prev_deadline;                /* when the control thread's tick drops prev */
  _Atomic uint32_t prev_serial, rb_serial, rb_from;
  uint32_t ixfr_tags;                           /* (ixfr_history.lock) the tag definitions of the configuration that count for the zone, as a number (ixfr_tags_now()): 0 = none do, IXFR_TAGS_UNKNOWN = a secondary may have others.  See ixfr_tags_seen() */
  /* 0.8: a reload that changed the configuration and the data of the zone (zone_version_for()): who still reads by a configuration with a smaller rules_gen gets gate_old, the version before.  Written
   * before `gated` of the entry is set; gate_old lives as long as those configurations do */
  _Atomic(zone_version_t *) gate_old;
  _Atomic uint64_t gate_gen;                    /* (written after gate_old) */
};
/* Every zone that is not a light attach has one of these, a primary of karidns.conf too: with a million zones an octet of the allocator's block is a megabyte.  The blocks have 448, 512, 640 octets: in 0.7 the
 * struct had 424 (a block of 448), now it has 504 (a block of 512) */
#if UINTPTR_MAX > 0xffffffffu
_Static_assert(sizeof(zone_x_t) <= 512, "zone_x_t: one for every zone, and the allocator's next block has 640 octets");
#endif
struct zone_db_entry_s {
  /* The apex, FQDN with the trailing dot.  0.7 (B2): not an array of 256 octets in every entry (a database zone's name is about 20): create_new_zone_entry()
   * puts the text behind the struct in the same block (the name never changes), and a test that keeps an entry on its stack points it at a string of its own. */
  const char *domain;
  /* the name of the view, interned (zone_view_name(): one copy for every zone of the view, never freed); a test's entry points it at a string of its own */
  const char *view_name;
  /* 0.7 (NSD gap 5): the zone { } that find_zone_config_in_view() gave for this entry in the configuration whose zcfg_token is zcfg_token (0: none remembered yet; ZONE_ZCFG_BUSY: a
   * thread is writing the pair), so that a query reads it here instead of looking the name up again (zone_entry_config()).  zcfg points into that configuration and is used only by a
   * reader that holds the same one (the same token): a reload or a failed parse makes the token of the struct a new one or 0, before its blocks are freed.  Written by any reader
   * (zone_zcfg_remember(): only a newer token replaces an older one), read with zone_zcfg_cached(); never dereferenced here.  Not used for a database zone (dbcfg). */
  _Atomic uint64_t zcfg_token;
  _Atomic(const zone_config_t *) zcfg;
  zone_kind_t kind;
  uint8_t source; /* zone_source_t: どこから来たゾーンか。作成時に決まり、変わらない */
  bool is_catalog_member;
  bool is_secondary;
  bool evicted;                   /* the zone was taken out of memory (set under writer_lock): a writer that waited for the lock sees it and must not change this entry, the change would be lost */
  _Atomic bool refresh_now;
  _Atomic bool notify_now;
  _Atomic bool is_transferring;
  _Atomic bool updated;           /* (written under writer_lock; the cache manager's scan and dbstatus read it without: relaxed loads) a dynamic UPDATE changed this DB zone since it was read from the database (set under writer_lock): it is not taken out of memory, the change would be lost; the next install from the database clears it */
  _Atomic bool rx_present;        /* the extension has rx_sh (read without the lock by the control thread's tick) */
  /* 他のゾーンがこのゾーンの名前をグルーに使っている (prelink が印を付ける)。公開時に
   * 制御スレッドへ依存するゾーンのグルーの作り直しを頼む */
  _Atomic bool glue_provider;
  _Atomic bool rolled_back;       /* the served version is the result of a rollback; cleared by the next publication */
  uint8_t pooled;                 /* the entry (and the name behind it) is a slot of the entry pool, not a malloc block (zone_entry_free_block()) */
  uint32_t block_bytes;           /* 0.7 (B1): the size of the block create_new_zone_entry() got from the allocator (0: the entry is not from there); never changes */
  uint8_t light;                  /* 0.7 store S5: made by create_light_zone_entry(): no extension from the start, and a writer lock that libthr makes when it is first used */
  /* 0.7: the stored copy of this secondary has not been looked at yet: the tick does not refresh it (no serial-0 AXFR before the restore decided, no
   * transfer whose N+1 a later restore would overwrite with N).  Set at creation only when a restore will run (zone_restore_pending_mark()), cleared on every way out of the restore */
  _Atomic bool restore_pending;
  _Atomic bool gated;             /* 0.8: gate_gen and gate_old of the extension are to be looked at (zone_version_for()) */
  uint8_t xfr_origin;             /* 0.7: where the active version of a secondary came from (XFR_ORIGIN_*), written under writer_lock */
  zone_rcu_t rcu;
  pthread_mutex_t writer_lock;
  _Atomic(uint32_t) serial;
  _Atomic(uint32_t) refresh;
  _Atomic(uint32_t) retry;
  _Atomic(uint32_t) expire;
  _Atomic(int) active_axfr;
  _Atomic int snapshot_refs;
  _Atomic uint32_t fixed_charged; /* 0.7 (B1): what the entry itself costs (zone_entry_fixed_now()), counted in the zone memory totals with the first version that is resident (zone_publish_ex()) and given back when the entry is freed, or, evicted, moved to the retired total with the version (the writer's: the cache manager reads it) */
  _Atomic uint32_t ctr[ZCTR_N];   /* 0.7 S5: queries, the rcode classes, TCP, DO (zone_ctr_inc(), zone_ctr_get()) */
  _Atomic bool data_follows;      /* 0.8: settings are in force that came with a version which is still being installed: with other rules the one before is given to nobody (zone_version_t.rules_before).  Not in the extension: a light entry whose settings change needs none */
  _Atomic(time_t) next_check;
  size_t evicted_bytes;           /* D1a step 5: the bytes of the version served that were moved to the retired total when the zone was evicted (0: not evicted) */
  ixfr_history_t ixfr_history;
  /* source == ZONE_SRC_DB のゾーンの設定 (それ以外は NULL)。読むのは zone_entry_config() だけ。
   * 差し替えは新しい物を公開してから、古い物を zone_retire_object() で積む */
  _Atomic(const zone_config_t *) dbcfg;
  _Atomic(time_t) last_successful_transfer;
  /* RFC 7314 §4: セカンダリの expire タイマーが切れる時刻。0 なら
   * last_successful_transfer + expire (従来どおり SOA EXPIRE で数える)。 */
  _Atomic(time_t) expire_at;
  /* エントリごとに一意 (アドレスの再利用と区別する)。グルーの作り直しの判定に使う */
  uint64_t id;
  /* 最後に公開したときの全体の公開カウンタ */
  _Atomic uint64_t publish_order;
  _Atomic(zone_x_t *) ext;      /* NULL until the zone needs it: zone_x(), zone_x_need() */
};
/* 0.7 form A profile: the cache lines of an entry that a query reads (its kind and configuration, rcu, the counters, the expire fields and the
 * extension: the whole struct, 224 octets on amd64, so 4 or 5 lines as the allocator places it), asked for right after the zone lookup so that
 * they come while the request is parsed (20000 zones: they are not in the cache).  From the line of the first octet to the line of the last (an
 * entry is not 64-byte aligned).  A hint only: no load, no fault.  NULL: nothing. */
static inline void zone_entry_prefetch(const zone_db_entry_t *e) {
  if (!e) return;
  const uintptr_t first = (uintptr_t)e & ~(uintptr_t)63, last = ((uintptr_t)e + sizeof(*e) - 1) & ~(uintptr_t)63;
  for (uintptr_t a = first; a <= last; a += 64) __builtin_prefetch((const void *)a);
}
/* 制御チャネルで送る統計 (dns_wire.h、karictl も読む) も同じ長さで view 名を持つ */
_Static_assert(sizeof(((zone_observatory_snapshot_t *)0)->view_name) == KARIDNS_VIEW_NAME_MAX,
               "view name buffers must match KARIDNS_VIEW_NAME_MAX");

/* the extension of an entry (NULL: none), and a zeroed one to read from when there is none */
static const zone_x_t zone_x_zero;
static inline zone_x_t *zone_x(const zone_db_entry_t *e) { return atomic_load_explicit(&e->ext, memory_order_acquire); }
static inline const zone_x_t *zone_xr(const zone_db_entry_t *e) {
  const zone_x_t *x = zone_x(e);
  return x ? x : &zone_x_zero;
}
/* The extension of the entry, made if the entry has none (zeroed; the first caller's block wins, a loser frees its own).  NULL: no memory.  No lock is needed to make it (a block that is not
 * the first is freed here); the fields in it are written under the locks they belong to. */
static inline zone_x_t *zone_x_need(zone_db_entry_t *e) {
  zone_x_t *x = atomic_load_explicit(&e->ext, memory_order_acquire);
  if (x) return x;
  zone_x_t *n = calloc(1, sizeof(*n));
  if (!n) return NULL;
  zone_x_t *exp = NULL;
  if (atomic_compare_exchange_strong_explicit(&e->ext, &exp, n, memory_order_acq_rel, memory_order_acquire)) return n;
  free(n);
  return exp;
}

/* The eight counters of the core.  A counter is 32 bits wide; every time it passes a multiple of 2^31 the thread that did it adds one to the carry of the extension (when the entry has one: a light
 * attach has none, and its counter wraps at 2^32 answers -- the entry is a cache entry, its counters are "since it was attached", and are folded into the totals of the view when it leaves memory).
 * zone_ctr_get() is exact for an entry with an extension: bit 31 of the counter says how many crossings there were (odd or even), so a crossing whose carry is not added yet is seen. */
static inline void zone_ctr_inc(zone_db_entry_t *e, int k) {
  const uint32_t v = atomic_fetch_add_explicit(&e->ctr[k], 1, memory_order_relaxed) + 1u;
  if (__builtin_expect((v & 0x7FFFFFFFu) == 0, 0)) {
    zone_x_t *x = zone_x(e);
    if (x) atomic_fetch_add_explicit(&x->ctr_carry[k], 1, memory_order_release);
  }
}
static inline uint64_t zone_ctr_get(const zone_db_entry_t *e, int k) {
  const zone_x_t *x = zone_x(e);
  uint32_t carry = x ? atomic_load_explicit(&x->ctr_carry[k], memory_order_acquire) : 0;      /* (the carry first: a crossing adds to the counter, then to the carry) */
  const uint32_t c = atomic_load_explicit(&e->ctr[k], memory_order_relaxed);
  if (!x) return c;
  if (((c >> 31) & 1u) != (carry & 1u)) carry++;
  return ((uint64_t)carry << 31) | (c & 0x7FFFFFFFu);
}
/* 0.8: the published version of the zone for a request that is judged by cfg (snapshot_config()): the data and the rules of one configuration.  A reload that changes both puts them in force at one moment:
 * the new version is in place just before the new configuration is, and is not for those who read by the one before. */
static inline zone_version_t *zone_version_for(const zone_db_entry_t *e, const server_config_t *cfg) {
  zone_version_t *const v = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
  if (__builtin_expect(atomic_load_explicit(&e->gated, memory_order_relaxed), 0) && cfg) {      /* (set before the version that was read here was) */
    const zone_x_t *const x = zone_xr(e);
    if (cfg->rules_gen < atomic_load_explicit(&x->gate_gen, memory_order_acquire)) return atomic_load_explicit(&x->gate_old, memory_order_relaxed);
  }
  return v;
}
/* the 32-bit counter the cache manager folds into the frequency (low 32 bits of the total) */
static inline uint32_t zone_queries32(const zone_db_entry_t *e) { return atomic_load_explicit(&e->ctr[ZCTR_QUERIES], memory_order_relaxed); }
static inline void zone_obs_read(const zone_db_entry_t *e, zone_obs_view_t *o) {
  const zone_x_t *x = zone_xr(e);
  o->queries_total = zone_ctr_get(e, ZCTR_QUERIES);
  o->responses_noerror = zone_ctr_get(e, ZCTR_NOERROR);
  o->responses_nxdomain = zone_ctr_get(e, ZCTR_NXDOMAIN);
  o->responses_nodata = zone_ctr_get(e, ZCTR_NODATA);
  o->responses_servfail = zone_ctr_get(e, ZCTR_SERVFAIL);
  o->responses_refused = zone_ctr_get(e, ZCTR_REFUSED);
  o->tcp_queries = zone_ctr_get(e, ZCTR_TCP);
  o->dnssec_do_queries = zone_ctr_get(e, ZCTR_DO);
  o->ecs_queries = atomic_load_explicit(&x->obs.ecs_queries, memory_order_relaxed);
  o->edns_queries = atomic_load_explicit(&x->obs.edns_queries, memory_order_relaxed);
  o->rrl_dropped = atomic_load_explicit(&x->obs.rrl_dropped, memory_order_relaxed);
  o->rrl_slipped = atomic_load_explicit(&x->obs.rrl_slipped, memory_order_relaxed);
  o->notify_sent = atomic_load_explicit(&x->obs.notify_sent, memory_order_relaxed);
  o->notify_ack = atomic_load_explicit(&x->obs.notify_ack, memory_order_relaxed);
  o->axfr_success = atomic_load_explicit(&x->obs.axfr_success, memory_order_relaxed);
  o->ixfr_success = atomic_load_explicit(&x->obs.ixfr_success, memory_order_relaxed);
  o->xfer_failed = atomic_load_explicit(&x->obs.xfer_failed, memory_order_relaxed);
  o->wirecache_hits = atomic_load_explicit(&x->obs.wirecache_hits, memory_order_relaxed);
  o->wirecache_misses = atomic_load_explicit(&x->obs.wirecache_misses, memory_order_relaxed);
  o->last_transfer_time = atomic_load_explicit(&x->obs.last_transfer_time, memory_order_relaxed);
  o->last_notify_time = atomic_load_explicit(&x->obs.last_notify_time, memory_order_relaxed);
}
/* A counter of the extension's statistics for the zones that have an extension (a light attach does not count these): add n to the counter. */
#define ZONE_OBS_ADD(e, field, n) do { zone_x_t *zx_ = zone_x(e); if (zx_) atomic_fetch_add_explicit(&zx_->obs.field, (n), memory_order_relaxed); } while (0)

/* the name of a view, interned: one copy for the process (view names are the configuration's, a few); never freed */
const char *zone_view_name(const char *name);
/* the view name of an entry; an entry that a test kept on its stack and never named has none: "" (every entry of the server has one) */
static inline const char *zone_vname(const zone_db_entry_t *e) { return e->view_name ? e->view_name : ""; }

/* S5: カタログ関連の文字列は非カタログのゾーンでは NULL。比較や表示には空文字列として読む */
static inline const char *zone_entry_catalog_uid(const zone_db_entry_t *e) {
  const char *u = zone_xr(e)->catalog_member_unique_id;
  return u ? u : "";
}
static inline const char *zone_entry_catalog_owner(const zone_db_entry_t *e) {
  const char *o = zone_xr(e)->owning_catalog_domain;
  return o ? o : "";
}

/* The deadline of a zone of a feed.  0.8 B3: it goes by a clock that nobody sets.  kd-repl-in makes the times of the wall anew within a second when that clock was set; until then a zone that seems to be over is
 * looked at once more */
static __attribute__((noinline, unused)) time_t zone_replica_deadline(const zone_db_entry_t *e, time_t deadline, uint32_t expire) {
  const time_t now = time(NULL);
  const int64_t confirmed = deadline < now ? atomic_load_explicit(&zone_xr(e)->replica_confirmed, memory_order_acquire) : 0;
  const uint32_t age = confirmed ? ctl_age(dns_mono_ms(), confirmed) : CTL_AGE_NONE;
  return age != CTL_AGE_NONE && age <= expire ? now + (time_t)(expire - age) : deadline;
}
/* セカンダリゾーンが期限切れになる時刻。期限が無い (プライマリ、未転送) なら 0。  (Every query asks: what only a zone of a feed needs is not part of it) */
static inline __attribute__((always_inline)) time_t zone_expire_deadline(zone_db_entry_t *e) {
  time_t at = atomic_load_explicit(&e->expire_at, memory_order_acquire);
  if (at > 0) return at;
  time_t last_ok = atomic_load_explicit(&e->last_successful_transfer, memory_order_acquire);
  uint32_t expire = atomic_load_explicit(&e->expire, memory_order_acquire);
  if (last_ok <= 0 || expire == 0) return 0;
  const time_t deadline = last_ok + (time_t)expire;
  return e->source != ZONE_SRC_REPLICA ? deadline : zone_replica_deadline(e, deadline, expire);
}

/* 0.8 B3, a secondary zone: when the server where it begins was last known to have the version that is served, as the refreshes of its primaries have said (zone_x_t.xfr_confirmed).  Without a refresh since
 * the start: by the times that were stored with it, by the clock of the wall (wall) */
static inline ctl_when_t zone_confirmed(const zone_db_entry_t *e, int64_t now, time_t wall) {
  const zone_x_t *const x = zone_xr(e);
  if (atomic_load_explicit(&x->xfr_ok_ms, memory_order_acquire)) return atomic_load_explicit(&x->xfr_confirmed, memory_order_acquire);
  const time_t last = atomic_load_explicit(&e->last_successful_transfer, memory_order_acquire), at = atomic_load_explicit(&e->expire_at, memory_order_acquire);
  const int64_t expire = atomic_load_explicit(&e->expire, memory_order_acquire), gone = at > 0 && expire > at - last ? expire - (at - last) : 0;
  return ctl_when_stored(now, last > 0 ? (last < wall ? last : wall) - (time_t)gone : 0, wall);
}

/* RFC 7314 §3: EXPIRE オプションで返す値。プライマリは SOA EXPIRE、セカンダリは
 * expire タイマーの残り秒数 (期限切れなら 0)。
 * 0.8 B3: a secondary never says the whole SOA EXPIRE: who gets that takes the zone to begin here.  In a circle of secondaries without a primary each round costs a second, and the zone expires */
static inline uint32_t zone_expire_option_value(zone_db_entry_t *e, time_t now) {
  uint32_t expire = atomic_load_explicit(&e->expire, memory_order_acquire);
  if (!e->is_secondary) return expire;
  const uint32_t most = expire > 0 ? expire - 1 : 0;
  time_t deadline = zone_expire_deadline(e);
  if (deadline == 0) return most;
  if (deadline <= now) return 0;
  time_t left = deadline - now;
  if (left > (time_t)most && expire > 0) return most;
  return left > (time_t)UINT32_MAX ? UINT32_MAX : (uint32_t)left;   /* the option is 32 bits (RFC 7314 §3) */
}

/* ---- 0.7: the copies of the secondaries in the zone store (dns_xfr_store.c) ----
 * The modules that do not link the store (the transfer, the snapshot rebuild, the query path in the unit tests) reach it through g_xfr_ops, which dns_xfr_store.c sets
 * when the store core runs (NULL: no copies).  g_xfr_store_mode says whether a restore will run: XFRM_WANTED while the supervisor loads the configuration (a store is
 * configured; the core start clears the bits when it does not open), XFRM_ACTIVE once the restore thread runs with the reserved view, XFRM_OFF otherwise. */
enum { XFRM_OFF = 0, XFRM_WANTED = 1, XFRM_ACTIVE = 2 };
enum { REPLICA_IS_UNKNOWN = 0, REPLICA_IS_ITS, REPLICA_IS_OLD };      /* zone_x_t.replica_is: no list of the feed has come since the start; it is the one that the list names; it is another one */
enum { XFR_ORIGIN_NONE = 0, XFR_ORIGIN_FILE, XFR_ORIGIN_XFR, XFR_ORIGIN_STORE, XFR_ORIGIN_STORE_FILE };
enum { XFR_OUT_NONE = 0, XFR_OUT_TRANSFERRED, XFR_OUT_UPTODATE, XFR_OUT_FAILED };
typedef struct {
  void (*after_refresh)(zone_db_entry_t *e, int outcome, time_t attempt_at);   /* the end of a refresh (the transfer thread, it holds is_transferring and no lock) */
  void (*rebuilt)(void);                                                        /* a snapshot of the zones was published (a reconfiguration, a catalog change) */
  void (*db_gone)(void);                                                        /* 0.7 P3: a database secondary or catalog consumer left the registry (deleted, replaced): the next pass looks at the copies */
  void *(*leave_begin)(const char *view, const char *const *zone, size_t n);   /* 0.8: these catalog members leave: before the publish, no lock held; `zone` stays valid until leave_end() */
  void (*leave_end)(void *h, bool published);
  void (*db_leave)(const char *view, const char *zone, int64_t sid);           /* 0.8: the row of a zone of the database was deleted; before its record goes */
} xfr_store_ops_t;
extern _Atomic(const xfr_store_ops_t *) g_xfr_ops;
extern _Atomic int g_xfr_store_mode;
extern _Atomic uint64_t g_xfr_pending;                 /* entries with restore_pending (a gauge) */
extern _Atomic int64_t g_xfr_restore_progress_ms;     /* CLOCK_MONOTONIC ms of the restore thread's last step (the 30 s safety net of the tick, R2') */
extern _Atomic uint64_t g_secondary_stale_answers;    /* answers from an expired secondary with EDE 3 (secondary.stale_answers) */
/* a new secondary entry (a zone { type slave; }, a catalog member): restore_pending when a restore will run */
void zone_restore_pending_mark(zone_db_entry_t *e);
uint64_t zone_entry_last_id(void);                     /* the id of the entry that was made last */
/* clear the bit; true when it was set (the gauge follows) */
bool zone_restore_pending_clear(zone_db_entry_t *e);
/* secondary-stale-max of the zone (options, view, zone; 0 = no limit) and whether an expired zone answers with its data: serve-stale and not past the limit (RFC 8767 §4, §5) */
uint32_t zone_secondary_stale_max(const server_config_t *cfg, const zone_config_t *zcfg, const char *view);
bool zone_expired_serves_stale(const server_config_t *cfg, const zone_config_t *zcfg, const char *view, time_t deadline, time_t now);

/* ---- The zone directory (D1a, design 3.1, 3.2) ----
 * Every view has one directory: the list of the zones it can answer for, one element per zone name.  An element is the
 * DB zone registry's record of a zone (dbreg_zone_t is the same type), and the zones that do not come from the database
 * (zone { } blocks, catalog members, zones shared with another view by `in-view`) have elements too, as directory-owned,
 * always resident ones, so one index serves all of them.  The index of a view (find_zone_in_view() and its relatives) is an
 * open-addressing table of element pointers (zdir_tab_t); it is looked at without a lock, in an RCU read section or on a
 * retained snapshot, and changed in place by the writers (the ingest threads, a rebuild of the snapshot), who hold
 * g_zone_db_rebuild_lock and publish a new snapshot (a thin copy: names, match-clients and a reference of each directory)
 * after every change.  A directory is shared by the snapshots that follow each other until the configuration changes the
 * set of zones; a rebuild of that kind builds new directories.
 *
 * What a reader may rely on: a pointer it got from a lookup (an element, an entry) stays valid until it leaves its read
 * section or releases its retained snapshot.  What a writer takes out of an index (an element, a table that was replaced by a
 * bigger one, a tick list, a reference of an entry) goes on the garbage list of the snapshot that is retired by the next
 * publish, and is released when that snapshot and every older one are drained (see gc_snapshot_thread()).
 *
 * The entry of an element is read with zdir_entry().  In this milestone every element is resident, so it is never NULL
 * for an element a lookup returned; a later milestone returns elements whose zone is not in memory, and then NULL. */
typedef struct zdir_elem zdir_elem_t;
typedef struct zdir_tab zdir_tab_t;
typedef struct zdir_tick zdir_tick_t;
typedef struct zdir zdir_t;

/* zdir_elem_t.state */
enum { ZDIR_ST_ABSENT = 0, ZDIR_ST_RESIDENT, ZDIR_ST_LOADING, ZDIR_ST_ERROR,
       ZDIR_ST_REFUSED,        /* as ERROR, and the last version was read and refused for what it is (without the store): the zone is answered as one whose file could not be loaded (zref_t.refused) until a version comes */
       ZDIR_ST_REPLACED };     /* an element of the attach table whose zone a published element of the heap directory has: it answers the queries that were under way then, and goes; the lists of the zones skip it */
/* no version to answer with, and none on its way */
static inline bool zdir_st_failed(uint8_t st) { return st == ZDIR_ST_ERROR || st == ZDIR_ST_REFUSED; }
/* zdir_elem_t.flags */
#define ZDIR_F_PRESIGNED 0x0001u   /* the image holds a DNSSEC chain (NSEC / NSEC3): a presigned zone */
#define ZDIR_F_ALIAS     0x0002u   /* the image has an ALIAS RRset */
#define ZDIR_F_WILDCARD  0x0004u   /* the image has a wildcard owner */
#define ZDIR_F_PIN       0x0008u   /* never evicted (reserved: set by a later milestone) */
/* zdir_elem.sig_hold (0.7 signer-wait) */
#define ZDIR_SIG_MEM      0x01u   /* the version in memory is held (the database has a newer one that waits for the signer): not taken out, counted as pinned */
#define ZDIR_SIG_OLD      0x02u   /* the hold was made for a loader before the one that connected last, which has not said it again yet (without the store: dbreg_signer_carry()) */
#define ZDIR_SIG_UNSIGNED 0x04u   /* the zone waits for the signer but nothing of it is in memory: a fetch reads it as it is, and that is said (dbreg_signer_unsigned_take()) */
#define ZDIR_F_NOCACHE   0x0010u   /* never kept resident after an answer (reserved) */
#define ZDIR_F_NOTIFY_DEFER 0x0020u /* D1a step 7: the NOTIFY of this zone could not be queued (the ring was full): the control thread's sweep queues it later.  (D1b's "partly resident" bit, never used, gave the place; D1b takes another when it comes) */
#define ZDIR_F_EVICT_NEXT 0x0040u  /* take out of memory first (as soon as the queries it was loaded for are answered): a zone that was admitted against the frequency order, or a no-cache zone */
#define ZDIR_F_XFRLOAD   0x0400u   /* D1a step 7: together with EVICT_NEXT: a transfer (AXFR / IXFR) brought the zone into memory and nobody else needs it; the mark is dropped when queries ask for the zone (the cache manager's scan) */
#define ZDIR_F_NOTIFY_DUE 0x0800u  /* D1a step 7: the serial of the zone changed while its data is out of memory and the NOTIFY waits for the apex of the new version (dbreg_set_apex() queues it) */
#define ZDIR_F_WARM      0x0100u   /* the zone is in the ingest thread's list of zones to read before a query asks (pins): once, whatever the number of summaries */
#define ZDIR_F_NOAPEX    0x0200u   /* D1a step 6: a summary of this version came without an apex (the loader cannot give one: more than 8 NS names, more than 8 addresses for a name, location tags ...): the walk after a reload does not ask again; cleared when the serial changes */
#define ZDIR_F_BUSY      0x0080u   /* the ingest thread is installing a new version into the zone's entry (dbreg_lookup_entry_busy() .. dbreg_commit() / dbreg_reject()): it is not taken out of memory meanwhile */
#define ZDIR_F_QUEUED    0x1000u   /* a registry element waiting in the queue of additions */
#define ZDIR_F_DELETED   0x2000u   /* a registry element that left the registry (waiting to leave the index) */
#define ZDIR_F_BGLOAD    0x4000u   /* D1a step 8: only a background fetch (a CNAME or glue that leads into the zone) brought it into memory: the first to go when memory-limit needs room, but
                                    * kept while there is room (unlike EVICT_NEXT); the mark is dropped when queries ask for the zone (the cache manager's scan) */
/* (no flag says whether the control thread's tick looks at a zone: the kind of its entry does, zone_entry_ticks(); a TICK flag shared the bit of BGLOAD, and the
 * cache manager's scan that drops BGLOAD took a queried DB secondary out of the tick list.  0x8000 is ZDIR_F_GARB, dns_snapshot_rcu.c: the word is full.)
 * A NEW FLAG GOES INTO ZDIR_F_LIST below as well: a _Static_assert in dns_snapshot_rcu.c checks that no two flags of the list (and ZDIR_F_GARB) share a bit. */
#define ZDIR_F_LIST ZDIR_F_PRESIGNED, ZDIR_F_ALIAS, ZDIR_F_WILDCARD, ZDIR_F_PIN, ZDIR_F_NOCACHE, ZDIR_F_NOTIFY_DEFER, ZDIR_F_EVICT_NEXT, ZDIR_F_BUSY, \
                    ZDIR_F_WARM, ZDIR_F_NOAPEX, ZDIR_F_XFRLOAD, ZDIR_F_NOTIFY_DUE, ZDIR_F_QUEUED, ZDIR_F_DELETED, ZDIR_F_BGLOAD
/* (flags are changed under g_zone_db_rebuild_lock; a reader that needs one while a writer may change it reads it with an atomic load of
 * the whole word, a later milestone's job.  What a reader looks at today is in `kind`, which never changes.) */
/* zdir_elem_t.kind: what the element is, fixed when it is made (readers look at it without a lock) */
#define ZDIR_K_OWNED     0x01u     /* owned by the directory it is in (not by the registry): released with it */
#define ZDIR_K_STATIC    0x02u     /* the zone of a zone { } block of karidns.conf */
#define ZDIR_K_SHARED    0x04u     /* a zone shared from another view by `in-view`: the entry is the owner view's */
#define ZDIR_K_BORROWED  0x08u     /* the element holds no reference of its entry (unit tests, fuzzers) */
#define ZDIR_K_STORED    0x10u     /* 0.7 store S3: a database zone of the zone store that is in memory (attached) or on its way into it: the registry knows it, the directory's index does not (the attach table does: zid -> element, dns_db_store.c) */

/* D1a step 6 (design 12-12): the apex of a zone that is not in memory, from its summary: what the answer to an SOA question at the apex is made of
 * (RFC 1035 3.3.13, 3.3.11).  Names are wire names without compression (RFC 3597 4 does not apply: SOA and NS are well-known types).  data: MNAME,
 * RNAME, then n_ns NS targets one after the other, then glue_len octets of glue: the addresses of NS targets that are inside the zone, records of
 * ns index u8 | type u8 (1 A, 28 AAAA) | ttl u32 | address (4 or 16 octets), the indexes not decreasing, at most ZDIR_APEX_GLUE_PER_NS records for one (the
 * Additional section of the answer, RFC 2181 9); then naddr_len octets of NOTIFY addresses (D1a step 7): the addresses of NS targets that are NOT inside the zone,
 * which the loader found in the database by name, records of ns index u8 | type u8 | address (4 or 16 octets), at most ZDIR_APEX_GLUE_PER_NS for one index, for
 * the NOTIFY messages the Backend sends when the zone changes while its data is out of memory (RFC 1996 3.2).  They live in this block because they have
 * its lifetime (the version of the zone it describes, replaced and freed with the garbage of the retired snapshot) and cost nothing for a zone with no
 * apex or none of them.  `serial` is the serial of the version it describes; the block is not used for another one. */
typedef struct zdir_apex {
  uint32_t serial, soa_ttl, refresh, retry, expire, minimum, ns_ttl;
  uint16_t mname_len, rname_len, ns_len, glue_len, naddr_len;
  uint8_t n_ns;
  uint8_t from_image;        /* 1: made from the image of the zone when it left memory (apex_from_image()): an image has no address of a name outside the zone, so naddr_len 0 does
                              * not mean that the loader found none, and a NOTIFY looks for such an address in the zone that holds the name (notify_apex_targets()) */
  uint8_t data[];
} zdir_apex_t;
#define ZDIR_APEX_NS_MAX 8        /* NS targets of an apex (= KDB_APEX_NS_MAX, dns_db_stream.h; dns_db_ingest.c checks) */
#define ZDIR_APEX_GLUE_PER_NS 8   /* addresses of one NS target (= KDB_APEX_GLUE_PER_NS) */
#define ZDIR_APEX_GLUE_MAX (ZDIR_APEX_NS_MAX * ZDIR_APEX_GLUE_PER_NS * 22)   /* (= KDB_APEX_GLUE_BYTES with room to spare) */
#define ZDIR_APEX_NADDR_MAX (ZDIR_APEX_NS_MAX * ZDIR_APEX_GLUE_PER_NS * 18)   /* (= KDB_NOTIFY_ADDR_BYTES) */
#define ZDIR_APEX_MAX (sizeof(zdir_apex_t) + 2 * 255 + ZDIR_APEX_NS_MAX * 255 + ZDIR_APEX_GLUE_MAX + ZDIR_APEX_NADDR_MAX)
/* The SOA RR of an apex block, written at *offset_ptr of res (RFC 1035 3.3.13; the owner and the names of the RDATA are compressed with ctx, which is what the
 * zone image's serializer does for SOA, RFC 1035 4.1.4).  0 on success; -1 when it does not fit in max_len octets.  (Shared by the SOA answer of a zone out of
 * memory, dns_query_engine.c, and the IXFR answer of dns_axfr_ixfr.c.) */
static inline int apex_write_soa_rr(uint8_t *res, uint16_t *offset_ptr, size_t max_len, const char *zone_name, const zdir_apex_t *ap, compress_ctx_t *ctx) {
  uint16_t offset = *offset_ptr;
  if (write_dns_name_str(res, &offset, zone_name, ctx, max_len) != 0 || (size_t)offset + 10 > max_len) return -1;
  res[offset++] = 0; res[offset++] = 6; res[offset++] = 0; res[offset++] = 1;
  uint32_t v = ap->soa_ttl;
  res[offset++] = (uint8_t)(v >> 24); res[offset++] = (uint8_t)(v >> 16); res[offset++] = (uint8_t)(v >> 8); res[offset++] = (uint8_t)v;
  uint16_t rdl_at = offset;
  offset += 2;
  if (compress_name(res, &offset, ap->data, ctx, max_len) != 0 || compress_name(res, &offset, ap->data + ap->mname_len, ctx, max_len) != 0 ||
      (size_t)offset + 20 > max_len)
    return -1;
  const uint32_t nums[5] = { ap->serial, ap->refresh, ap->retry, ap->expire, ap->minimum };
  for (int i = 0; i < 5; i++) {
    res[offset++] = (uint8_t)(nums[i] >> 24); res[offset++] = (uint8_t)(nums[i] >> 16); res[offset++] = (uint8_t)(nums[i] >> 8); res[offset++] = (uint8_t)nums[i];
  }
  res[rdl_at] = (uint8_t)((offset - rdl_at - 2) >> 8);
  res[rdl_at + 1] = (uint8_t)(offset - rdl_at - 2);
  *offset_ptr = offset;
  return 0;
}
struct zdir_elem {
  struct zdir_elem *next;      /* the registry's hash chain; once the element is on a garbage list, that list */
  _Atomic(zone_db_entry_t *) entry;   /* the entry that answers for the name (RCU-published); the element holds a reference */
  int64_t source_id;           /* DB: the domain id of the zone; directory-owned elements: the listing order */
  _Atomic uint32_t serial;     /* DB: the serial of the version offered last (the SOA of the entry for a secondary).  Written under g_zone_db_rebuild_lock; a worker reads it (build_apex_soa_answer()): zdir_serial() */
  uint32_t refresh, retry, expire;   /* the SOA timers of the version served */
  uint32_t hash;               /* calc_fnv1a_strn(name, klen): the index hash */
  uint32_t zid;                /* ZDIR_K_STORED: the zone id in the store (dns_store.h) */
  uint16_t sview;              /* ... and the id of its view in the store */
  uint8_t sig_hold;            /* 0.7 signer-wait, ZDIR_SIG_* (under g_zone_db_rebuild_lock; in the padding after sview): MEM, a newer version waits for karidns-signer and this one keeps serving (dbreg_signer_hold()): not taken out of memory, as a pinned zone; all cleared when a version is registered */
  bool rec_newer : 1;          /* 0.8 B3: the store's record has a newer version than the one in memory, and the install of that one follows.  When the zone leaves memory before it, what a feed sees is another version (under g_zone_db_rebuild_lock) */
  bool loose : 1;              /* with the store: a primary of the heap directory with data in memory that may leave it (counted in g_heap_loose; set with pin_charge; under g_zone_db_rebuild_lock; in the last octet of the padding) */
  _Atomic uint32_t freq;     /* D1a step 5: how often the zone is asked for (GDSF, cache admission).  Non-resident zone: +1 per query that parks; the cache manager folds the queries of a resident zone in (observatory counter) and halves it at each round */
  uint32_t qseen;              /* D1a step 5: the zone entry's query counter (low 32 bits) when the cache manager last folded it into freq */
  uint32_t t_load;             /* D1a step 5: when the data came into memory (ms of a monotonic clock, 32 bits): a zone is not taken out again before its queries are answered */
  uint32_t t_age;              /* 0.7 store S5: the time (ms, 32 bits) up to which the frequency is aged: the sampler halves it once for every CACHE_AGE_MS since then */
  uint32_t pin_charge;         /* 0.7 store S5: the bytes this element adds to the pinned total (g_stored_pinned): set when the zone is registered, given back when the element leaves the registry */
  _Atomic uint8_t state;       /* ZDIR_ST_*: written under g_zone_db_rebuild_lock, read without it (a worker looks at it before it parks a query) */
  uint8_t last_result;         /* DBREG_APPLIED or DBREG_REJECTED (the last version offered) */
  bool shadowed;               /* a zone of karidns.conf (D-PRIO) or a catalog member (D17-1) with this name hides it: hidden elements are not in the index */
  uint8_t shadow_by;           /* DBREG_SH_*, meaningful while shadowed */
  uint16_t flags;              /* ZDIR_F_* (changed under g_zone_db_rebuild_lock) */
  uint8_t klen;                /* the name without the trailing dot */
  uint8_t kind;                /* ZDIR_K_* (never changes) */
  uint8_t *digest;             /* DB: the 32-byte digest the loader sent, in a block of its own that only a zone with data in memory has (malloc, freed with the element; NULL = none) */
  _Atomic(zdir_apex_t *) apex;       /* D1a step 6: the apex of the zone, from a summary (NULL: none).  Replaced under g_zone_db_rebuild_lock; the old block is given back with the garbage of the retired snapshot (a worker may be reading it). */
  _Atomic(zone_ext_shared_t *) sh;   /* DB: the interned settings of the zone (one reference), set when its data leaves memory: a query for the zone while it is out of memory
                                      * is checked against the zone's allow-query from it, before it parks (a zone in memory has its settings in the entry, dbcfg).  Replaced
                                      * by the next eviction; the old one is given back with the garbage of the retired snapshot, as a reader may hold it.  Read with zdir_settings() only */
  char name[];                 /* canonical absolute name, lower case, with the trailing dot */
};
/* Where a zone's settings (dbcfg) live when its data is not in memory (D1a, decision of milestone 2): the zone_config_t of an entry (169 bytes of
 * per-zone fields) is made again from the zone name and the interned settings when the entry is made, so what has to outlive the entry is the
 * interned zone_ext_shared_t (db_settings_intern(): one object for every zone with the same settings text, 8 bytes per zone for the pointer).
 * A later milestone adds that pointer to this element, next to the digest block; until then every element is resident and dbcfg stays in the
 * entry (zone_entry_config()). */
typedef zdir_elem_t dbreg_zone_t;
enum { DBREG_APPLIED = 0, DBREG_REJECTED = 1 };
enum { DBREG_SH_NONE = 0, DBREG_SH_CONFIG = 1, DBREG_SH_CATALOG = 2, DBREG_SH_VIEW = 3 /* "database none;" */, DBREG_SH_REPLICA = 4 /* a zone of another server's feed, until it goes */ };
/* a member of a catalog zone or a zone of a feed: the zone of the database that it hides takes its place as soon as it can be done */
static inline bool dbreg_sh_yields(uint8_t by) { return by == DBREG_SH_CATALOG || by == DBREG_SH_REPLICA; }
/* what hides a zone of the database, for the log and the answers of karictl */
static inline const char *dbreg_sh_text(uint8_t by) {
  return by == DBREG_SH_CATALOG ? "a catalog member" : by == DBREG_SH_REPLICA ? "a zone of another server's feed" : "a zone in karidns.conf";
}
/* a hidden zone stays in memory (it is one name that another zone has); not one that "database none;" hides with all the others of its view: memory-limit takes those out as any other */
static inline bool zdir_hide_keeps(const dbreg_zone_t *z) { return z->shadowed && z->shadow_by != DBREG_SH_VIEW; }

/* the open-addressing index of a directory: a power-of-two array of element pointers, NULL = empty, ZDIR_TOMB = removed */
struct zdir_tab {
  zdir_tab_t *gnext;           /* garbage list */
  size_t cap, mask;
  _Atomic uint32_t dmax;       /* 0.7: no name in the table has more labels than this (raised before an element is put in a slot, never lowered in a table): a lookup
                                * does not probe a longer suffix of the query name (zref_find_suffix(); "www.z1.test" asks only "z1.test" of a table of two-label zones) */
  _Atomic(zdir_elem_t *) slot[];
};
/* the elements the control thread's one-second tick must look at (zone_entry_ticks(): secondaries and catalog members, for their
 * refresh / expire timers and the settings received from the primary); replaced as a whole when the set changes.  The tick walks
 * every element only for a pending NOTIFY request (g_zone_notify_pending), so a million primary zones from the database cost
 * the tick nothing. */
struct zdir_tick {
  zdir_tick_t *gnext;
  size_t n;
  zdir_elem_t *e[];
};
struct zdir {
  _Atomic(zdir_tab_t *) tab;   /* NULL until the first element */
  _Atomic(zdir_tick_t *) tick;
  _Atomic int refs;            /* the views (snapshots) that point to the directory */
  /* the writers' counters (under g_zone_db_rebuild_lock; relaxed atomics for the readers who print them) */
  size_t used;                 /* slots that are not empty, tombstones included */
  _Atomic size_t live;         /* elements in the index (the shared ones included) */
  _Atomic size_t n_static;     /* of them the zones of zone { } blocks: a reload whose zone { } blocks all map to these reuses the directory (snapshot_views_reusable()) */
  _Atomic size_t n_shared;     /* of them the zones shared from another view (view_owns_elem() tells) */
  bool replicas;               /* 0.8 B3: there are zones of ZONE_SRC_REPLICA in it, or were */
};

/* what a retired snapshot keeps alive until it and every older snapshot are drained */
typedef struct zdir_gent {
  struct zdir_gent *next;
  zone_db_entry_t *entry;      /* one reference to give back (NULL: none) */
  bool served;                 /* (a replaced entry) it was the one in the index when it was replaced */
  zone_ext_shared_t *sh_old;   /* one reference of settings to give back (an eviction replaced the element's), NULL = none */
  zdir_apex_t *apex_old;       /* an apex block that was replaced (free() it), NULL = none */
} zdir_gent_t;
typedef struct {
  zdir_elem_t *elems;          /* chained through ->next */
  zdir_tab_t *tabs;            /* chained through ->gnext */
  zdir_tick_t *ticks;
  zdir_gent_t *ents;
} zdir_garbage_t;

/* D1a phase 2 (design 9): a zone of this view that is `zone "x" { in-view "v1"; }` where x is a zone of the database (or a member of a catalog zone) of v1.  The view's
 * directory has no element for it: the name is here and the lookup goes on in the directory of the owner view (src, a view of the same snapshot) when the name is not
 * found in the view's own.  So a zone that comes into the database of v1 or leaves it changes nothing here; only the names the configuration wrote are shared.
 * An open-addressing table (name == NULL: empty) of a power-of-two size. */
struct view_snapshot;
typedef struct {
  char *name;                    /* canonical absolute name, lower case, with the trailing dot (malloc) */
  uint32_t hash;                 /* zdir_name_hash(name) */
  uint8_t klen;                  /* the name without the trailing dot */
  const struct view_snapshot *src;   /* the owner view of the snapshot this view belongs to */
} zdir_ivdb_t;

typedef struct view_snapshot {
  char *name;
  char **match_clients;
  int match_clients_count;
  acl_entry_t *match_clients_parsed;
  /* Non-NULL when the view's match-clients has a `key` element (BIND get_matching_view_sync()): select_view_req() evaluates this list with the TSIG key
   * the request was verified with (this view's key ring), and the flat lists above are empty.  A reference (aml_ref()); released with the snapshot. */
  aml_t *match_aml;
  /* the zones of the view (one reference of the directory per snapshot that lists the view).  NULL: a view without zones */
  zdir_t *dir;
  /* the zones shared by in-view from the database of another view (D1a phase 2): see zdir_ivdb_t.  NULL: none (most views) */
  zdir_ivdb_t *ivdb;
  size_t ivdb_cap;               /* slots of the table (a power of two); 0 with ivdb == NULL */
  size_t ivdb_n;                 /* names in it */
  /* 0.7 store S3: the id of the view in the zone store (zref_view_sid()): 0 = not looked up yet; low 16 bits 0xFFFF = the view has none (the high 16 bits: the store's view generation at
   * that look, so that a view that the store gets later is found); else the store view id + 1.  Set lazily by the lookup. */
  _Atomic uint32_t sid_state;
  /* "database none;": the view takes no zone of the database.  Its elements of the registry are hidden (DBREG_SH_VIEW) and the lookup does not ask the store, which may have the zones of a
   * time when the view took them (zref_view_sid()) */
  bool db_none;
  /* 0.8, without the store: the refused zones of the view (dbreg_view_t.refd: elements of their own, ZDIR_ST_REFUSED, no entry), which the lookup asks at every suffix after `dir`, as it asks the store.  One reference
   * for each snapshot; NULL: none was refused yet.  Set under g_zone_db_rebuild_lock, also in the snapshot that is in force */
  _Atomic(zdir_t *) refd;
  uint64_t rrl_scope;            /* rrl_view_scope(name): the rate-limit accounts of this view */
} view_snapshot_t;

/* ---- 0.7 store S3: the zone store is the directory of the database zones (design 2.2) ----
 * With the store on, a database zone (a primary: not a catalog consumer, not a secondary) is found by the name index of the store (ix) and not in the view's heap directory.  The
 * heap directory keeps what is not in the store (zone { } blocks, catalog members, secondaries, the stubs of in-view, and the database zones of a server without a store).  The
 * lookup asks, at every suffix of the name, the heap directory first and then the store, so a zone of karidns.conf or a catalog member hides a database zone of the same name
 * (D-PRIO, D17-1) without a flag in the store, and a longer database apex wins over a shorter static one.  A database zone that is in memory (attached) has a registry element
 * (ZDIR_K_STORED) that the attach table (zid -> element, lock-free, dns_db_store.c) reaches; a zone that is not has none and costs no heap.  The result of a lookup is a zref_t. */
#define ZREF_NOZID 0xFFFFFFFFu
#define ZREF_NAME_SIZE 258        /* the canonical name of a store zone with its dot and NUL: the store keeps names up to 255 bytes of text (STORE_NAME_MAX; dns_db_store.c checks it) */
enum { ZREF_ST_NONE = 0, ZREF_ST_ABSENT, ZREF_ST_KNOWN };    /* a store zone that is not in memory: its image is stored / it has no image (it is read from the database) */
typedef struct zref {
  zone_db_entry_t *entry;        /* the data in memory (a heap element's, or the attached zone's); NULL: not in memory */
  zdir_elem_t *el;               /* the heap directory's element, or the registry's element of an attached store zone; NULL for a store zone that is not in memory */
  uint32_t zid;                  /* the zone id in the store; ZREF_NOZID: not a store zone */
  uint32_t serial;               /* a store zone that is not in memory: the serial of its record */
  uint32_t settings;             /* ... and the id of its settings (zref_settings()) */
  uint16_t flags;                /* ... and the flags of its record (STORE_F_*) */
  int16_t sview;                 /* the view's id in the store, -1: none */
  uint8_t zstate;                /* ZREF_ST_* */
  bool busy;                     /* the store had a cell that was being written: the zone is not known now (a worker parks the query for a store thread; it never waits) */
  bool refused;                  /* 0.8: no version can be served, and the one that the database has was read and refused for its data (CNAME and other data, a limit, ...): answered as a zone whose file could not be loaded
                                  * (SERVFAIL, whatever not-ready-answer says); nobody waits for it and nothing is read for it.  Never with entry, busy or cold */
  bool cold;                     /* 0.7: the lookup (a worker's, in the no-fault mode: store_reader_nofault()) met a page of the store's tables that is not in memory: which zone holds the name is not known without the disk.
                                  * Not "present": the worker hands the whole name to a store thread (dns_server_core.c), it neither parks for this suffix nor treats the name as having no zone */
  const char *hview;             /* the name of the view that holds the zone (the owner's for a zone shared by in-view) */
  char name[ZREF_NAME_SIZE];     /* a store zone that is not in memory: its canonical name with the trailing dot (use zref_name()) */
} zref_t;
static inline void zref_clear(zref_t *z) {
  z->entry = NULL; z->el = NULL; z->zid = ZREF_NOZID; z->serial = 0; z->settings = 0; z->flags = 0; z->sview = -1; z->zstate = ZREF_ST_NONE; z->busy = false; z->refused = false; z->cold = false; z->hview = NULL; z->name[0] = '\0';
}
static inline bool zref_present(const zref_t *z) { return z->el != NULL || z->zid != ZREF_NOZID || z->busy; }
static inline const char *zref_name(const zref_t *z) { return z->el ? z->el->name : z->name; }
/* the state of a zone out of memory the way the worker reads it: ZDIR_ST_ABSENT (a store zone: stored or known, or an element that is) / LOADING / ERROR */
static inline uint8_t zref_state(const zref_t *z) {
  return z->el ? atomic_load_explicit((const _Atomic uint8_t *)&z->el->state, memory_order_acquire) : (uint8_t)ZDIR_ST_ABSENT;
}
/* the settings (allow-query, allow-transfer ...) of a zone that is not in memory: the element's, or the interned block of the store's settings id; NULL: none.  Read section only. */
/* The settings of an element (zdir_elem_t.sh).  NULL and *known: the zone has none.  NULL and not *known: they have not been seen yet (nothing of the zone but its name has come from the database), which
 * says nothing about who may transfer or change it.  The word has a mark of its own for "none" (zdir_settings_word()), so that one load tells the two apart */
extern zone_ext_shared_t g_zdir_no_settings;
static inline zone_ext_shared_t *zdir_settings(const zdir_elem_t *e, bool *known) {
  zone_ext_shared_t *const sh = atomic_load_explicit(&((zdir_elem_t *)(uintptr_t)e)->sh, memory_order_acquire);
  if (known) *known = sh != NULL;
  return sh == &g_zdir_no_settings ? NULL : sh;
}
static inline zone_ext_shared_t *zdir_settings_word(zone_ext_shared_t *sh) { return sh ? sh : &g_zdir_no_settings; }
zone_ext_shared_t *zref_settings(const zref_t *z, bool *known);
/* a walk of the attach table in a read section that starts again when the table grows (fn returns false: stop, the walk returns false) */
bool attach_walk(bool (*fn)(zdir_elem_t *el, void *ud), void (*reset)(void *ud), void *ud);
#ifdef KARIDNS_UNIT_TEST
extern void (*g_attach_walk_between)(void);
#endif

/* What dns_db_store.c installs when the store is the directory (g_dbdir; NULL: no store, everything above is the heap directory only and the registry works as before 0.7).  All of it
 * is called by the registry and the lookup, which cannot link the store (the unit tests of the engine do not). */
typedef struct dbdir_rec {
  uint32_t zid;
  uint8_t state;                 /* STORE_STATE_KNOWN / STORE_STATE_STORED */
  uint16_t flags;                /* STORE_F_* */
  uint32_t serial, settings;
  int64_t source_id;
  uint64_t stamp_gen, stamp_time;   /* 0.7 WP7b: the version stamp of the record (the loader's manifest or change entry that asked for this version of the zone) */
  uint32_t seq;                  /* 0.7 M4: the sequence word of the store's cells at the read (store_zone_unchanged()): the commit of an attach asks "has the record stayed as it was read" with one word, inside the registry lock, instead of searching the name index and reading the cells again */
  bool seq_set;                  /* seq was filled in (a record that is read by the store; a test that makes a record by hand has none: the commit then reads the record again, as before) */
  uint8_t digest[32];
} dbdir_rec_t;
typedef struct dbdir_ops {
  int (*view_sid)(const char *view_name);                                    /* the store's id of the view, -1 none */
  uint32_t (*view_gen)(void);                                                /* changes when the store gets a view */
  unsigned (*depth_max)(int sid);                                            /* the most labels a stored zone of the view has (0: none) */
  unsigned (*depth_min)(int sid);                                            /* 0.7: the fewest labels a stored zone of the view has (0: not known, or the root: nothing is skipped) */
  bool (*find)(int sid, const char *fname, size_t len, zref_t *out);         /* one probe of the name index (the folded name, no trailing dot); out->busy: a cell was being written */
  zone_ext_shared_t *(*settings)(uint32_t id);                               /* the interned settings of a store settings id (not referenced) */
  uint32_t (*settings_id)(zone_ext_shared_t *sh);                            /* the id of settings (assigned and made durable when it has none); 0 = none */
  bool (*rec_get)(const char *view, const char *zone, dbdir_rec_t *out);     /* the store's record of a zone (the name with its trailing dot); not one that is only the memory of a secondary or catalog zone.  With STORE_F_NONSTORE: a secondary that is to become a primary, whose image no query gets */
  int (*rec_get_nb)(const char *view, const char *zone, dbdir_rec_t *out);   /* the same without ever sleeping (for a caller that holds the registry lock): 1 found, 0 none, -1 a cell was being written (not known now) */
  bool (*rec_unchanged)(const dbdir_rec_t *rec);                               /* 0.7 M4: is the record still the one that was read (rec->seq_set, rec->zid, rec->seq)?  One word, no lock, no sleep; NULL: not available */
  int (*put)(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid);
  int (*put_image)(const char *view, const char *zone, const struct zone_image_s *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid);   /* 0.7 M3: the same for an image without an entry (a bulk body: store only) */
  int (*del)(const char *view, const char *zone, int64_t source_id, bool *had);   /* delete by name (when source_id is 0 or the record's) */
  bool (*zid_name)(uint32_t zid, char *view, size_t vcap, char *zone, size_t zcap);   /* 0.8: the view and the name of a zone id (false: no zone has it now) */
  void (*set_known)(uint32_t zid);                                           /* the record loses its image (damaged, or the version is not trusted) */
  void (*note_flags)(uint32_t zid, uint16_t set, uint16_t clear);
  bool (*attach_reserve)(size_t n);                                          /* room for n more elements in the attach table (the registry lock is held): done before the registry changes anything, so that attach_put() cannot fail then */
  bool (*attach_put)(zdir_elem_t *el);                                       /* the attach table: the registry lock is held (all three) */
  void (*attach_remove)(const zdir_elem_t *el);
  size_t (*attach_count)(void);
  zdir_elem_t *(*attach_get)(uint32_t zid);
  size_t (*attach_pos)(const zdir_elem_t *el);                               /* where attach_next() comes to the element; SIZE_MAX: it is not in the table (read section) */
  zdir_elem_t *(*attach_next)(size_t *pos);                                  /* the elements of the attach table, in table order (read section); *pos starts at 0; NULL at the end */
  zdir_elem_t *(*attach_sample)(uint64_t r);                                    /* an element of the attach table picked at random (r: the random number; NULL: none); the registry lock is held (S5: eviction by sampling) */
  uint64_t (*attach_tab_id)(void);                                           /* identifies the table a position belongs to (a table that grew is another one) */
  bool (*worker_attach)(const view_snapshot_t *view, const zref_t *pel, int widx);   /* 0.7 fix 7: a worker, in its read section, attaches a zone of the store whose image is in the page cache (MAP mode) and answers from it: true: the zone is there (look it up again), false: not done, park the query as before (nothing was changed except a claim of the zone that the park keeps) */
  uint64_t (*counters)(int what);                                            /* the figures of the store for the status lines */
} dbdir_ops_t;
extern _Atomic(const dbdir_ops_t *) g_dbdir;
static inline const dbdir_ops_t *dbdir(void) { return atomic_load_explicit(&g_dbdir, memory_order_acquire); }
/* the longest-suffix match of qname and the zone named exactly domain, in the heap directory of the view and in the store: found (true) or not.  The store is asked at every suffix after the
 * heap directory (see above); the in-view names too (the owner view's store).  zdir_find_suffix() / zdir_find_exact() below stay the heap directory alone. */
bool zref_find_suffix(const view_snapshot_t *view, const char *qname, zref_t *out);
bool zref_store_walk(int sid, const char *qname, zref_t *out);      /* 0.7: a store thread walks a cold name (dns_snapshot_rcu.c) */
bool zref_find_exact(const view_snapshot_t *view, const char *domain, zref_t *out);
/* 0.8, without the store: the refused zone named exactly domain that zref_find_exact() did not find (it is in no directory): out->refused */
bool zref_find_refused(const view_snapshot_t *view, const char *domain, zref_t *out);
/* the store's id of the view (looked up once and kept in the view of the snapshot): -1 none */
int zref_view_sid(const view_snapshot_t *view);
/* The rest of find_zone_for_query_zref() for a question that the parent of a zone cut answers: *z is the zone that has qname, and becomes the one that answers */
zone_db_entry_t *find_zone_of_parent(view_snapshot_t *view, const server_config_t *cfg, const char *qname, uint16_t qtype, zref_t *z);
/* find_zone_for_query_ex() with a zref_t; the DS rule of R-32 as there.  qtype: dns_type_for_route() of the QTYPE (43 also stands for a Delegation Type that a client asks for with DE).
 * cfg: the configuration of the request, for zone_version_for(); NULL: the versions that are published now */
static inline zone_db_entry_t *find_zone_for_query_zref(view_snapshot_t *view, const server_config_t *cfg, const char *qname, uint16_t qtype, zref_t *z) {
  (void)zref_find_suffix(view, qname, z);
  if (__builtin_expect(qtype < 43, 1) || (qtype != 43 && qtype != DNS_TYPE_DELEG)) return z->entry;      /* (every query comes here: one comparison for the types that are asked for most) */
  return find_zone_of_parent(view, cfg, qname, qtype, z);
}

/* The view that holds the zone of an element a lookup in `view` returned: the view's own name, or -- for a zone shared by in-view from the database of another view -- the owner
 * view's.  It is the name the registry knows the zone by (a request to read a zone, a wake-up, a NOTIFY, the table of transfers). */
const char *zdir_holder_view(const view_snapshot_t *view, const zdir_elem_t *el);
/* The view's ivdb: view_ivdb_alloc() makes the table for `names` names (any earlier one is not freed), view_ivdb_add() puts a zone name in it (src: the owner view, of the
 * same snapshot; a name that is there already stays as it was), view_ivdb_free() frees it.  false: out of memory. */
bool view_ivdb_alloc(view_snapshot_t *view, size_t names);
bool view_ivdb_add(view_snapshot_t *view, const char *name, const view_snapshot_t *src);
void view_ivdb_free(view_snapshot_t *view);

/* the zone of exactly this name that the view's heap directory has itself (view_owns_elem()), or NULL */
zdir_elem_t *zdir_find_own(const view_snapshot_t *view, const char *domain);
/* Is the element a zone of this view, rather than a zone shared with an earlier view through zone { in-view } (the same
 * zone_db_entry_t as in the owner view; entry->view_name is the owner's)?  Anything that walks the zones of every view once per
 * zone must skip the shared ones. */
static inline bool view_owns_elem(const zdir_elem_t *e) { return !(e->kind & ZDIR_K_SHARED); }

typedef struct zone_db_snapshot {
  view_snapshot_t *views;
  size_t view_count;
  /* match-destinations, by view: the list as written (a reference), NULL for a view without one or with one that matches every address (it starts with
   * `any`).  NULL: no view has one, and select_view_req() does not look at the address the request came to */
  aml_t **match_dst;
  _Atomic(int) reader_count;
  uint64_t retire_epoch;
  int ixfr_history;   /* options { ixfr-history } the entries' depth was set with (a reused view redoes it when it changed) */
  /* removed from the directories while this snapshot was the current one (see the top of this section) */
  zdir_garbage_t garb;
  struct zone_db_snapshot *gc_next;   /* the retired snapshots that are not drained yet, oldest first (g_gc_lock) */
  bool gc_queued;
  bool gc_drained;                    /* its views are released: freed with its garbage once every older one is drained (g_gc_lock) */
  int64_t gc_retired_ms;              /* when it was retired (CLOCK_MONOTONIC, ms): the age of the oldest in karictl status */
  /* the configuration its views were built from (a delta or a catalog change keeps it), NULL: none.  Only compared, never read through: the buffer is used again two reconfigurations later, with another
   * generation, so the two together name one configuration (dbreg_config_hides_locked()) */
  const void *built_cfg;
  uint64_t built_gen;
  /* 0.8: the configuration whose zones these are, read with snapshot_config() by whoever took the snapshot in the same read section: the zones and the rules come into force together.  Set before the
   * snapshot is published.  NULL: none is known (a test's snapshot) */
  server_config_t *cfg;
} zone_db_snapshot_t;

/* A long walk over every zone (a rebuild at a million zones, the glue refresh, the registry walks of the ingest thread)
 * runs on the control or ingest thread, which shares its CPU with a pinned router or worker thread; ULE lets it run on
 * until its quantum ends, so queries on that CPU stall for the whole walk (sched_yield() does not give the CPU up).  The
 * walks call burst_yield() per item: every BURST_YIELD_CHECK items it looks at the clock, and after BURST_YIELD_MS of
 * running it sleeps BURST_YIELD_NS, which puts the thread at the back of the run queue.  The cost is one nanosleep (a
 * tick, about 1 ms) per BURST_YIELD_MS of work: a full rebuild at 1,000,000 database zones (a zone { } added) took 2.1 s
 * and takes 2.5 s; a reload that changes no zone set does not walk the zones at all (30 ms). */
#define BURST_YIELD_CHECK 256
#define BURST_YIELD_MS 4
#define BURST_YIELD_NS 500000L
typedef struct {
  unsigned n;
  int64_t since_ms;   /* when the burst started, CLOCK_MONOTONIC in ms; 0 = not started */
} burst_yield_t;
static inline int64_t burst_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static inline void burst_yield(burst_yield_t *y) {
  if (++y->n < BURST_YIELD_CHECK) return;
  y->n = 0;
  int64_t now = burst_now_ms();
  if (y->since_ms == 0) {
    y->since_ms = now;
  } else if (now - y->since_ms >= BURST_YIELD_MS) {
    struct timespec ts = { 0, BURST_YIELD_NS };
    nanosleep(&ts, NULL);
    y->since_ms = burst_now_ms();
  }
}
/* for a loop whose items are big (a zone installed, an inventory chunk): look at the clock every time */
static inline void burst_yield_check(burst_yield_t *y) {
  y->n = BURST_YIELD_CHECK - 1;
  burst_yield(y);
}
#define BURST_YIELD_INIT { 0, 0 }

typedef struct {
  _Atomic(server_config_t *) active;
  server_config_t config_a;
  server_config_t config_b;
  uint64_t retire_epoch;
  bool standby_pending; /* 退いた設定 (standby) がまだ確保されている。制御スレッドだけが読み書きする */
  uint64_t standby_freed;  /* 解放した退いた設定の数 (テスト用の計数) */
} config_rcu_t;

extern config_rcu_t g_config_db;

typedef struct {
  char domain[256];
  char old_catalog[256];
  char new_catalog[256];
} pending_coo_t;

/* One plugin process as the Backend sees it (0.6.2: started by the manager, dns_plugin_sup.h).  The object is published in
 * g_program_plugin_table and read by the pool threads in their RCU read section; a restart of the process, or a change of the zone, makes a
 * new object, and the old one (with its descriptors) is freed once no reader can hold it.  Only the fields marked "changes" are written
 * after the object is published. */
typedef struct program_plugin {
  char domain[256];      /* zone_db_entry_t->domain と同じ形式(FQDN, 末尾ドット) */
  char view_name[KARIDNS_VIEW_NAME_MAX]; /* 同じゾーン名が別の view にもあり得るので view と組で引く (O-12) */
  uint32_t slot;          /* the manager's slot of this zone's plugin */
  uint32_t gen;           /* the Backend's START number of the slot (the manager echoes it) */
  uint32_t seq;           /* the manager's start number of the process below; 0 = no process (the zone answers SERVFAIL) */
  pid_t pid;
  int proc_fd;            /* FreeBSD: pdfork() のプロセス記述子 (CAP_PDKILL のみ)。-1 = なし。
                           * capability mode では kill(pid) ができないので pdkill() で止める (X-11) */
  int stdin_fd;           /* karidns -> script への書き込み側 (CAP_WRITE|CAP_EVENT|CAP_FCNTL) */
  int stdout_fd;          /* script -> karidns への読み込み側 (CAP_READ|CAP_EVENT|CAP_FCNTL) */
  pthread_mutex_t lock;    /* 1子プロセスを複数workerから同時に叩かないための直列化 */
  uint32_t timeout_ms;
  uint32_t max_failures;
  bool disable_auto_tc_flag;
  bool reload_line;        /* program-reload-line yes: a reload writes the RELOAD line (0.6.2) */
  _Atomic bool reload_pending; /* (changes) a RELOAD line is owed: written by whoever holds the lock next (program_plugin_request_reload()) */
  _Atomic bool kill_owed;  /* (changes) the KILL record of program-max-failures could not be sent yet: the control thread's timer resends it */
  _Atomic unsigned int consecutive_failures; /* (changes) */
  _Atomic bool dead;        /* (changes) no process (seq 0), program-max-failures reached, or the manager said DOWN: SERVFAIL without
                             * I/O until the manager has started it again (that is a new object) */
  bool resync;             /* (changes, under lock) a query failed: drop what the pipe holds before the next one */
  /* 0.8 A2 */
  char user[48];           /* program-user as written (karictl plugins), "" = none; cut to fit */
  struct program_plugin_stats *stats; /* the entry of this zone in the static array of dns_plugin_sup.c (plug_stats()); NULL: a hand-made object of a test */
  bool guarded;            /* options { program-zone-mode guarded } when this object was made: every reply is checked against its query (strict), whatever came before */
  uint32_t max_waiting;    /* program-max-waiting: the queries that may hold or wait for the plugin at once (0 = KARIDNS_PROGRAM_MAX_WAITING_DEFAULT, a hand-made object of a test) */
  _Atomic uint32_t holders; /* (changes) the pool threads that hold or wait for this plugin now; past max_waiting a query is dropped (dispatch_to_program_zone()) */
  char config_fingerprint[PLUG_FP_MAX]; /* compute_program_zone_fingerprint(): what a reload compares */
} program_plugin_t;

/* The plugins, published through RCU (rcu_writer_publish(); the readers are the pool threads in their read section); written by the
 * control thread only (before the sandbox: the main thread) */
typedef struct program_plugin_table {
  int count;
  program_plugin_t *p[];
} program_plugin_table_t;

extern _Atomic(program_plugin_table_t *) g_program_plugin_table;

/* 0.8 A2: what the Backend counts for the plugin of one zone (karictl plugins, stats).  A static array of KARIDNS_PROGRAM_ZONES_MAX entries, one per (view, zone) (dns_plugin_sup.c),
 * so the counts go on through a restart of the plugin and through its replacement by a changed or reloaded one (new objects of the same zone take the same entry); an entry of
 * a zone that is gone is taken for the next new one and starts at zero.  Relaxed atomics, no lock; plug_stats(p) is the entry of an object. */
typedef struct program_plugin_stats {
  _Atomic uint64_t dropped_cap;   /* queries dropped because program-max-waiting were holding or waiting for the plugin */
  _Atomic uint64_t timeouts;      /* exchanges that ran out of their time (a part of failures) */
  _Atomic uint64_t failures;      /* exchanges that failed (the plugin did not answer, or not as it must): what program-max-failures counts in a row */
  _Atomic uint64_t starts;        /* processes of this slot that came up (UP records): restarts = starts - 1 */
  _Atomic int64_t last_status;    /* the wait status of the last process of the slot that ended; -1 = none yet */
  _Atomic int64_t warn_ms;        /* dns_mono_ms() + 1 of the last cap WARNING; 0 = none (plug_note_cap_drop()) */
  _Atomic uint64_t warn_dropped;  /* drops since that WARNING */
} program_plugin_stats_t;

#define RESP_LOG_RING_SIZE 8192

typedef enum {
    LOG_ACT_SENT,
    LOG_ACT_DROP_RRL,
    LOG_ACT_DROP_MALFORMED,
    LOG_ACT_DROP_NOT_READY      /* 0.7 first-fill latency: not answered while the data of its zone is being loaded (not-ready-answer drop) */
} log_action_t;

typedef struct {
    _Atomic bool ready;
    struct timespec ts;
    log_action_t action;
    char client_ip[INET6_ADDRSTRLEN];
    int client_port;
    char qname[256];
    uint16_t qclass;
    uint16_t qtype;
    uint8_t rcode;
    bool has_edns;
    bool dnssec_ok;
} resp_log_entry_t;

extern _Atomic int g_xfers_running;
/* 0.6.1 karictl stats / alerts: the server-wide response counters: every response by RCODE, those of queries no zone answered (REFUSED for a name
 * outside every zone, FORMERR, NOTIMP, ...), and the number sent over TCP.  One relaxed add in the calling thread's own cache line per response
 * (dns_query_engine.c); the zone counters stay where they were.  server_responses_get() sums the threads' slots (the control thread).
 * g_xfer_failed_total: refreshes that failed at every primary, all zones (the alerts' server counter). */
void server_response_count(unsigned rcode, bool is_tcp, bool zoned);
void server_responses_get(uint64_t resp[16], uint64_t unzoned[16], uint64_t *tcp);
extern _Atomic uint64_t g_xfer_failed_total;

server_config_t *acquire_config_snapshot(void);
/* the control thread, while it builds the zones of a configuration that is not in force yet: acquire_config_snapshot() is that one for it (dns_snapshot_rcu.c) */
extern _Thread_local server_config_t *t_config_next;
/* 0.8: the configuration of the zones of snap: every rule for a request is looked up in it, never in the one in force now, which can be the next one already (a zone that this one does not have any more
 * would be anybody's).  Only in the read section in which snap was taken from acquire_zone_snapshot(): a snapshot that is retained outlives its configuration */
static inline server_config_t *snapshot_config(const zone_db_snapshot_t *snap) { return snap && snap->cfg ? snap->cfg : acquire_config_snapshot(); }
/* 退いた設定 (standby) を、読み手が全員抜けていれば解放する。wait なら最大 10 秒待つ。
 * 解放した (または解放するものが無い) とき true。制御スレッド専用 */
bool config_standby_reap(bool wait);
void release_config_snapshot(server_config_t *snap);
zone_db_snapshot_t *acquire_zone_snapshot(void);
void retain_zone_snapshot(zone_db_snapshot_t *snap);
zone_db_snapshot_t *acquire_retained_zone_snapshot(void);
void release_zone_snapshot(zone_db_snapshot_t *snap);
/* the entries the control thread's tick looks at every second (view_snapshot_t.tick_entries) */
static inline bool zone_entry_ticks(const zone_db_entry_t *e) { return e->is_secondary || e->is_catalog_member; }
/* NOTIFY requests (karictl notify, UPDATE) made since the control thread's tick last walked every zone: the flag
 * notify_now can be set on any zone, so a pending request makes the next tick walk all of them once */
extern _Atomic uint32_t g_zone_notify_pending;
/* ... and requests that wait with a mark (for the end of notify-delay, for a place in the table): looked for once a second, not at each wake of the control thread, of which thousands of changes a second make as many */
extern _Atomic bool g_zone_notify_delayed;
static inline void zone_notify_request(zone_db_entry_t *e) {
  atomic_store_explicit(&e->notify_now, true, memory_order_release);
  atomic_fetch_add_explicit(&g_zone_notify_pending, 1, memory_order_release);
}
zone_config_t *find_zone_config_in_view(server_config_t *cfg, const char *view_name, const char *domain);
/* 0.7 (NSD gap 5): the zone { } an entry remembers for a configuration (zone_db_entry_t.zcfg).  A seqlock whose sequence is the token: true and *out = the pointer when
 * the pair is that of the configuration with token tok (the token read before and after the pointer is tok: a writer that started in between set ZONE_ZCFG_BUSY, and a later
 * writer only writes a larger token, so the pointer read is the one written with tok).  zone_zcfg_remember() writes the pair (dns_snapshot_rcu.c). */
#define ZONE_ZCFG_BUSY UINT64_MAX
static inline bool zone_zcfg_cached(const zone_db_entry_t *e, uint64_t tok, const zone_config_t **out) {
  if (atomic_load_explicit(&e->zcfg_token, memory_order_acquire) != tok) return false;
  const zone_config_t *z = atomic_load_explicit(&e->zcfg, memory_order_relaxed);
  atomic_thread_fence(memory_order_acquire);
  if (atomic_load_explicit(&e->zcfg_token, memory_order_relaxed) != tok) return false;
  *out = z;
  return true;
}
void zone_zcfg_remember(zone_db_entry_t *e, uint64_t tok, const zone_config_t *z);
/* ゾーンエントリの設定。DB のゾーンは entry->dbcfg、それ以外は cfg の索引 (find_zone_config_in_view)。
 * 無ければ NULL。返した物は cfg を保持している間 (DB のゾーンは読み取り区間の中) だけ有効
 * 0.7 (NSD gap 5): the received settings are looked at only when the entry has some (rx_present, in the core: a zone without them does not read the extension), and the
 * zone { } of a parsed configuration is remembered in the entry (zcfg, zcfg_token): the name is looked up once per entry and configuration, not per query. */
/* 0.8: those that count for who reads by cfg (NULL: by the newest) */
static inline const zone_config_t *rx_config_for(const rx_config_t *r, const server_config_t *cfg) {
  if (r && cfg && cfg->generation < r->gen) r = r->before;
  return r && !r->none ? &r->c : NULL;
}
/* are received settings in force for the zone? */
static inline bool zone_rx_on(const zone_db_entry_t *e) { return rx_config_for(rx_slot_get(&zone_xr(e)->rxcfg), NULL) != NULL; }
static inline const zone_config_t *zone_entry_config(server_config_t *cfg, const zone_db_entry_t *entry) {
  if (atomic_load_explicit(&entry->rx_present, memory_order_acquire)) {   /* B8t-2 (set before rxcfg is published, and while rx_sh is: rxcfg is NULL without it) */
    const zone_config_t *const rx = rx_config_for(rx_slot_get(&zone_xr(entry)->rxcfg), cfg);
    if (rx) return rx;
  }
  if (entry->source == ZONE_SRC_DB) return atomic_load_explicit(&entry->dbcfg, memory_order_acquire);
  const uint64_t tok = cfg ? cfg->zcfg_token : 0;
  const zone_config_t *z;
  if (tok && zone_zcfg_cached(entry, tok, &z)) return z;
  z = find_zone_config_in_view(cfg, zone_vname(entry), entry->domain);
  if (tok) zone_zcfg_remember((zone_db_entry_t *)entry, tok, z);
  return z;
}
/* 0.8 B3: the statement `replicate` of the feed that has this zone of ZONE_SRC_REPLICA; NULL: it is gone.  Valid as long as cfg */
static inline const replicate_t *zone_entry_replicate(const server_config_t *cfg, const zone_db_entry_t *e) {
  const char *const feed = atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire);
  return feed ? cfg_find_replicate(cfg, zone_vname(e), feed) : NULL;
}
/* The settings that say who may transfer the zone.  A member of a catalog zone has no zone { }: the allow-transfer of its view, else that of options, holds for it as for a secondary zone that has none of its
 * own (BIND 9.20 configures a member as such a zone).  *member is then its configuration, and valid as long as the entry.  A database zone without settings has NULL: those lists are not for it */
static inline const zone_config_t *zone_transfer_config(server_config_t *cfg, const zone_db_entry_t *entry, zone_config_t *member) {
  const zone_config_t *const z = zone_entry_config(cfg, entry);
  if (z || entry->source != ZONE_SRC_CATALOG) return z;
  memset(member, 0, sizeof(*member));
  member->domain = (char *)entry->domain;
  return member;
}
enum { ZX_LIVE = 0, ZX_STALE, ZX_EXPIRED };
/* The state of a zone whose expire timer may have run out (RFC 1034 §4.3.5), for an answer that reads it without having been routed to it and for an outbound transfer
 * (send_axfr_response(); review of 2026-12-11, R2-1): the same test as process_query_body()'s for the routed zone, with the same two functions (zone_expire_deadline(),
 * zone_expired_serves_stale(): serve-stale and secondary-stale-max, RFC 8767 §4, §5) and the same clock.  ZX_LIVE (a primary, a zone not transferred yet, or an expire
 * timer that has not run out), ZX_STALE (expired, and it answers with its data: EDE 3) or ZX_EXPIRED (SERVFAIL, EDE 24) */
static inline int zone_expiry_state(server_config_t *cfg, zone_db_entry_t *e) {
  const time_t deadline = zone_expire_deadline(e);
  if (deadline <= 0) return ZX_LIVE;
  const time_t now = time(NULL);
  if (now <= deadline) return ZX_LIVE;
  return zone_expired_serves_stale(cfg, cfg ? zone_entry_config(cfg, e) : NULL, zone_vname(e), deadline, now) ? ZX_STALE : ZX_EXPIRED;
}
/* B8t-2: the settings a primary sent with the zone.  zone_rx_settings_parse() reads the text with the restricted parser (NULL when
 * there is none, or it is not accepted: logged; the text is never trusted).  zone_rx_settings_apply_locked() makes sh (ownership
 * moves to the entry; NULL = none) the settings in force: it merges them with the zone's own configuration and publishes the result,
 * and returns the settings that were in force (the caller unrefs them, or puts them back when the data cannot be installed).  The
 * caller holds entry->writer_lock; the data is installed after the settings, so that the glue and the response cache of the new
 * version are built with them.  zone_rx_settings_refresh() redoes the merge when karidns.conf (or the settings block of a database
 * zone) changed under it (control thread, once per tick; skips the zone when a writer holds the entry). */
zone_ext_shared_t *zone_rx_settings_parse(const char *zone, const char *text, size_t len);
/* the same without the log line (err gets the reason); the result has the key of the text as settings.dat keeps it (0.7 P4, secondary store R1; dns_xfr_state.h), unless there was no
 * memory for it */
zone_ext_shared_t *zone_rx_settings_parse_ex(const char *text, size_t len, char *err, size_t errlen);
zone_ext_shared_t *zone_rx_settings_apply_locked(zone_db_entry_t *entry, zone_ext_shared_t *sh);
void zone_rx_settings_refresh(zone_db_entry_t *entry, server_config_t *cfg);
/* are received settings in force for the zone?  note (cap octets, may be NULL) gets why not all of them are ("" if all are, or when a writer
 * holds the entry at the moment) */
bool zone_rx_settings_status(zone_db_entry_t *entry, char *note, size_t cap);
zone_db_snapshot_t *rebuild_zone_db_snapshot(server_config_t *config,
                                             const char *target_view_name,
                                             zone_db_entry_t *catalog_entry_to_update,
                                             const zone_config_t *catalog_cfg,
                                             catalog_member_id_t *new_desired_members,
                                             int new_desired_count);

int thaw_zone_arena(const zone_version_t *src, zone_arena_t *dst);
void zone_arena_clear_data_pools(zone_arena_t *arena);
void compute_ixfr_diff(zone_db_entry_t *entry, const zone_version_t *old_ver, const zone_version_t *new_ver);
/* 0.8: zone_transfer_rules() of the zone in cfg (read section) */
uint64_t ixfr_rules_of(server_config_t *cfg, const zone_db_entry_t *entry);
/* ... as a version has them (zone_version_t.rules_before): never 0 */
static inline uint32_t rules_mark(uint64_t rules) {
  const uint32_t m = (uint32_t)(rules ^ rules >> 32);
  return m ? m : 1;
}
/* Before other settings of one zone come into force (those of a zone of the database, or that its primary sent): what the version that is served now was given out under.  The next version has no difference
 * from it for IXFR when the rules are others then: who may transfer the zone now need not have been allowed to see the records that are deleted in it */
void zone_rules_note(zone_db_entry_t *entry);
void free_ixfr_txn(ixfr_txn_t *txn);
/* B-3: set the IXFR history depth of a zone (0..MAX_IXFR_HISTORY); a lower depth drops the oldest diffs now */
void ixfr_history_set_depth(zone_db_entry_t *entry, int depth);
/* 0.7 (B2): the same for an entry that nobody can reach yet (the ingest's new entry, before it is registered): no lock is taken, so that the entry's
 * history lock is not made until something uses the history (create_new_zone_entry()) */
void ixfr_history_init_depth(zone_db_entry_t *entry, int depth);
/* frees the diffs and the ring */
void ixfr_history_clear(ixfr_history_t *h);
zone_db_entry_t *find_zone_in_view(view_snapshot_t *view, const char *qname);
zone_db_entry_t *find_zone_for_query(view_snapshot_t *view, const char *qname, uint16_t qtype);
/* The same, and the directory element of the zone the answer comes from in *elem_out (NULL: no zone).  When the element has no data in memory
 * (zdir_entry() == NULL) the return value is NULL and *elem_out is that element: the worker parks the query (dns_park.h). */
zone_db_entry_t *find_zone_for_query_ex(view_snapshot_t *view, const char *qname, uint16_t qtype, zdir_elem_t **elem_out);
zone_db_entry_t *find_zone_exact_in_view(view_snapshot_t *view, const char *domain);
view_snapshot_t *snapshot_find_view(zone_db_snapshot_t *snap, const char *view_name);
zone_db_entry_t *snapshot_get_zone_in_view(zone_db_snapshot_t *snap, const char *view_name, const char *domain);
void zone_glue_track_build(zone_version_t *ver, const char *zone_domain, view_snapshot_t *view,
                           additional_from_auth_t policy);
size_t zone_drop_unencodable_logged(zone_arena_t *a, const char *zone, const char *from);
/* S2: 公開、解放待ちの処理、兄弟ゾーンの変更に伴うグルーの作り直し (dns_snapshot_rcu.c) */
void zone_publish(zone_db_entry_t *entry, zone_version_t *next);
/* keep_prev_secs < 0: as zone_publish() (a dynamic UPDATE: prev is left as it is).  >= 0: a zone-file reload or a database install: the version
 * that is replaced becomes entry->prev for that many seconds (0: none is kept, and the prev of an earlier publication goes), see "karictl rollback"
 * below.  The writer_lock is held. */
void zone_publish_ex(zone_db_entry_t *entry, zone_version_t *next, int64_t keep_prev_secs);
/* From now on f is called (view, zone) after every zone_publish_ex(), by its thread and with the writer lock of the zone, and after every change of the registry of the database zones that
 * brings a zone, a body or a rejection (when a zone leaves memory with the lock of the registry held); the names are good for the call only.  NULL: nobody.  For the thread of the feeds (dns_repl_pub.c).
 * Not when a zone of the database only comes into memory: queries can bring tens of thousands of them a second, and none is another one than before */
void zone_published_hook(void (*f)(const char *view, const char *zone));
/* From now on f is called with a version that has data and has just been replaced, before it can be retired and with the writer lock of the zone, by a publication or a reload.  It can hold it
 * (xfr_entry_hold() and xfr_refs); it cannot let go of an entry.  NULL: nobody */
void zone_replaced_hook(void (*f)(zone_db_entry_t *e, zone_version_t *old));
/* also for the secondary zones, and for those of other servers' feeds (whoever sets it looks at them afterwards) */
enum { ZONE_SAY_SECONDARIES = 1, ZONE_SAY_REPLICAS = 2 };
extern _Atomic unsigned g_published_secondaries;
/* calls it: for what is noted of a zone in the store's record alone.  Not with a lock of the store */
void zone_published_say(const char *view, const char *zone);
/* what a feed sees of a zone of the database (dbreg_feed_look(), or its record in the store), and whether that is another thing now than before a change: then it is said */
typedef struct { bool asked; int there; uint64_t key; } zone_seen_t;
zone_seen_t zone_seen(const char *view, const char *zone);
void zone_published_new(const char *view, const char *zone, const zone_seen_t *before);
uint64_t zone_retire_process(bool wait);      /* how many nodes it kept (the upper half) and freed (the lower half) */
void dbreg_cache_retire_early(void);         /* the thread of the cache manager, every 50 ms: frees what left memory when a quarter of memory-limit waits */
#ifdef KARIDNS_UNIT_TEST
extern _Atomic uint64_t dbreg_test_retire_passes;
#endif
void dbreg_sold_reap(void);       /* the elements of the store that a heap element replaced, once no query from before is left: called now and then, does not wait */
bool zone_retire_object(zone_db_entry_t *entry, void *obj, void (*free_fn)(void *), uint64_t epoch);
/* builder を新しい版として公開する (dns_axfr_ixfr.c)。entry->writer_lock を持って呼ぶ。約束は定義の前の注釈に */
/* keep_prev: the version it replaces becomes entry->prev for the zone's rollback-window (a database install); false: zone_publish() */
int zone_install_builder(zone_db_entry_t *entry, zone_arena_t *builder, const char *what, bool keep_prev);
/* its second half (0.7 store S2): publish a version that is made already (glue, response cache flag, IXFR difference against cur_active (NULL: none), publication).  writer_lock is held */
void zone_install_version(zone_db_entry_t *entry, zone_version_t *standby, const zone_version_t *cur_active, bool keep_prev);
/* the size limits of the zone (max-records, ...) checked on a built zone before it is installed; 0 = ok (see dns_axfr_ixfr.c) */
int zone_limits_gate(zone_db_entry_t *entry, zone_arena_t *builder, const char *what);
/* the same on a zone image (0.7 M3, dns_db_install.c, dns_db_ingest.c): 0 = within the limits, -1 = refused (logged), -2 = out of memory (logged) */
int zone_limits_gate_image(zone_db_entry_t *entry, const struct zone_image_s *img, const char *what);
/* ... for a zone that has no entry: the interned settings `shared` (NULL: none) are the zone's options; a primary of the database */
int zone_limits_gate_settings(const char *view_name, const char *domain, zone_ext_shared_t *shared, const struct zone_image_s *img, const char *what);
/* 公開直前に呼ぶ: 応答キャッシュに入れてよいか (rcache_ok) を決める。ゾーンの設定は zone_entry_config(cfg, entry)
 * (DB のゾーンは dbcfg)。entry は view_name、domain、source (と DB のゾーンなら dbcfg) だけを読む */
void build_zone_response_cache(zone_version_t *ver, server_config_t *cfg, const zone_db_entry_t *entry);
void zone_glue_refresh_dependents(bool force);
bool zone_glue_thread_start(void);   /* 0.7 store: the thread that runs zone_glue_refresh_dependents(false) every few milliseconds (the control thread no longer does) */
/* 0.7 (B1): what the entry itself costs in memory (its block, its lock, a database zone's settings), counted with its first resident version (dns_snapshot_rcu.c) */
uint32_t zone_entry_fixed_now(const zone_db_entry_t *e);
/* 0.7 (B2): a zone that became reachable by `domain` in `view` (a first publication, an entry that came into the index): the next zone_glue_refresh_dependents()
 * looks at the zones that can use it, not at the whole directory.  Any thread, no lock.  zone_glue_stats(): full walks of the directory, ticks that were
 * targeted, and zones whose glue those looked up again (the tests; nothing resets them). */
void zone_glue_note_arrival(const char *view, const char *domain);
void zone_glue_stats(uint64_t *walks, uint64_t *targeted, uint64_t *targeted_zones);
uint64_t zone_entry_next_id(void);

/* ---- zone memory accounting (D1a, design 8.1; dns_snapshot_rcu.c) ----
 * The bytes of the zone versions that zones serve (the version, its image, its glue block) and of the IXFR differences they keep, and of
 * the versions that were replaced and are not freed yet (still on the retire stack: a reader or a transfer may hold them), per kind of
 * zone: those that come from the database, and the others (zone { } blocks, catalog members).  Read only: nothing limits them yet.
 * A version's size is recorded when it is frozen (zone_version_new(), zone_glue_track_build()); zone_publish() moves it from resident to
 * retired when a newer one replaces it, and the retire stack gives it back when it is freed.  An entry that goes takes its resident
 * bytes with it.  Scope: the version structure, its image and its glue block, and the data pools of an IXFR delta (its records, its arena);
 * not the zone entry, its observatory counters, the response cache or the settings blocks.  A delta that left the history is still counted
 * (resident) until the last transfer that reads it releases it (free_ixfr_txn()). */
enum { ZBYTES_DB = 0, ZBYTES_OTHER = 1, ZBYTES_CLASSES = 2 };
/* For zone_bytes_resident_add() only: bytes of ZBYTES_DB that belong to a secondary or catalog consumer of the database, which never leaves memory.  They are added to both totals at once, so
 * zone_bytes_db_sec() follows a transfer, the IXFR history, a restored copy, an expiry, a change of kind and a delete by itself (no lock, no walk, and a difference is given back where it was counted). */
#define ZBYTES_DB_SEC ZBYTES_CLASSES
typedef struct {
  uint64_t resident;   /* what the zones serve now, IXFR differences included */
  uint64_t retired;    /* replaced versions that are not freed yet */
  uint64_t previous;   /* the versions that zones keep for `karictl rollback` (entry->prev): nobody reads them, a rollback or the rollback-window ends them */
} zone_bytes_t;
void zone_bytes_get(int cls, zone_bytes_t *out);
/* 0.7 (memory-limit, option B): the retired bytes of class cls that a reader or a transfer holds (the versions a pass of zone_retire_process()
 * found held, until they are freed: dns_snapshot_rcu.c); the cache manager does not count them.  dbreg_cache_used_bytes(): what it counts. */
uint64_t zone_bytes_retired_held(int cls);
uint64_t dbreg_cache_used_bytes(const zone_bytes_t *zb, uint64_t held);
bool dbreg_cache_long_reader(void);              /* a thread of the server is in a read section for a second or more (sampled by the cache manager) */
#ifdef KARIDNS_UNIT_TEST
bool cache_reader_sample(int64_t now_ms);        /* (the cache manager's sampler: unit tests) */
void cache_reader_sample_reset_for_test(void);     /* (back to "never sampled") */
#endif
#ifdef KARIDNS_UNIT_TEST
void zone_retire_held_ms_set_for_test(int64_t ms);
#endif
int zone_bytes_class(const zone_db_entry_t *e);
int zone_resident_class(const zone_db_entry_t *e);   /* what zone_bytes_resident_add() takes for a zone: its class, or ZBYTES_DB_SEC */
uint64_t zone_bytes_db_sec(void);                    /* of the resident bytes of ZBYTES_DB: those of the database's secondaries and catalog consumers */
/* for the IXFR history (dns_axfr_ixfr.c): a difference was stored in / left the history of a zone of class cls */
void zone_bytes_resident_add(int cls, int64_t delta);

/* ---- karictl rollback (dns_snapshot_rcu.c) ---- */
typedef enum {
  ZRB_OK = 0,
  ZRB_NO_PREV,       /* no previous version (the zone was not reloaded since it was loaded, or the window ran out, or it was rolled back already) */
  ZRB_OFF,           /* rollback-window is 0 for the zone: no previous version is kept */
  ZRB_NOT_PRIMARY,   /* a secondary or a catalog member: its primary sends the data again */
  ZRB_SIGNED,        /* the zone holds RRSIG / DNSKEY: a new serial would break the signature of the SOA */
  ZRB_EVICTED,       /* the zone was taken out of memory meanwhile */
  ZRB_FAILED         /* out of memory, or the old version does not fit the limits now (syslog says) */
} zone_rollback_result_t;
/* Publish entry->prev again.  local false: with SOA serial = the current serial + 1 (RFC 1982), the IXFR difference and NOTIFY as for a reload, so
 * the secondaries follow; local true: unchanged, with its old serial, on this server only (no NOTIFY, the IXFR history is dropped).  Consumes prev.
 * *new_serial / *from_serial get the serial now served and the one it replaced.  Takes entry->writer_lock itself. */
zone_rollback_result_t zone_rollback(zone_db_entry_t *entry, bool local, uint32_t *new_serial, uint32_t *from_serial);
const char *zone_rollback_text(zone_rollback_result_t r);   /* the text after "ERROR " */
/* " rolled back (serial N, from M)" and " previous version kept (...)" for zonestatus; "" for neither */
void zone_rollback_status(const zone_db_entry_t *entry, char *out, size_t cap);
/* the effective rollback-window of the zone, in seconds (reads the configuration) */
uint32_t zone_rollback_window(zone_db_entry_t *entry);
/* the control thread's tick: drop the previous versions whose window is over */
void zone_prev_expire(time_t now);
/* the cache manager: drop previous versions of class cls (ZBYTES_*), the oldest first, until about `want` bytes are on their way to being freed; returns
 * the bytes dropped.  zone_prev_inflight(): the bytes dropped that the retire stack has not freed yet (class ZBYTES_DB) */
uint64_t zone_prev_free_oldest(int cls, uint64_t want);
uint64_t zone_prev_inflight(void);
/* a rolled-back zone whose file is still the one that was read (same mtime and size): a reload keeps the rolled-back version unless it is forced */
bool zone_rollback_keeps_file(const zone_db_entry_t *entry, const char *file);
bool zone_file_is_loaded(const zone_db_entry_t *entry, const struct stat *st);
/* drops all the diffs of the IXFR history of the zone (a local rollback: the serial goes back, the chain would not lead to it) */
void ixfr_history_reset(zone_db_entry_t *entry);
/* what the diffs in the IXFR history of the zone count in the zone memory totals (takes the history's lock, as the reset) */
uint64_t ixfr_history_bytes(const zone_db_entry_t *entry);

/* ---- DB zone registry and view delta (beta design 4.2, 4.4; implemented in dns_snapshot_rcu.c) ----
 * The registry is the source of truth for which DB zones exist: per view (by name) the zone directory's elements of the
 * database zones (zdir_elem_t, above), found by name.  Everything below takes g_zone_db_rebuild_lock itself (the "_locked" ones
 * expect it to be held); the ingest threads and the full-configuration rebuild are the only writers, queries never touch the
 * registry.  The registry's element holds one snapshot_refs reference of its entry; a directory-owned element holds one of
 * its own.  Callers on aux threads must rcu_aux_thread_pin() first (the commit reads the configuration inside the lock). */
extern pthread_mutex_t g_zone_db_rebuild_lock;

/* The entry of an element: the one that answers for the name (RCU-published; NULL when the zone is not resident, which no
 * element of a directory is in this milestone).  Valid as long as the element is. */
static inline zone_db_entry_t *zdir_entry(const zdir_elem_t *e) {
  return e ? atomic_load_explicit((_Atomic(zone_db_entry_t *) *)&e->entry, memory_order_acquire) : NULL;
}
/* the serial of the version the element describes (relaxed: a reader compares it with the serial of the apex block it loaded with acquire; the writer stores the serial before the block) */
static inline uint32_t zdir_serial(const zdir_elem_t *e) { return atomic_load_explicit(&((zdir_elem_t *)e)->serial, memory_order_relaxed); }
/* the longest-suffix match of qname (the zone that holds the name), and the zone named exactly domain, in the directory of the
 * view: the element, which a later milestone may return for a zone that is not in memory (then zdir_entry() is NULL).
 * find_zone_in_view() / find_zone_exact_in_view() / find_zone_for_query() return the entry of that element. */
zdir_elem_t *zdir_find_suffix(const view_snapshot_t *view, const char *qname);
zdir_elem_t *zdir_find_exact(const view_snapshot_t *view, const char *domain);
/* Walk the index of a view (slot order; the shared zones too).  An element that is inserted or removed meanwhile may or may not
 * be seen; one that is in the index for the whole walk is seen once. */
typedef struct { const zdir_tab_t *tab; size_t i; } zdir_iter_t;
void zdir_iter_init(zdir_iter_t *it, const view_snapshot_t *view);
zdir_elem_t *zdir_iter_next(zdir_iter_t *it);
/* the same, by slot number (a walk that does not start at the first slot, the control thread's tick): the number of slots of the table
 * the iterator holds, and the element in slot i (NULL: none, or i is beyond the table) */
int zdir_listing_cmp(const void *a, const void *b);   /* qsort() order of a list of zdir_elem_t *: the zones of zone { } blocks and the catalog members in the order of the configuration, then the rest */
size_t zdir_iter_slots(const zdir_iter_t *it);
zdir_elem_t *zdir_iter_at(const zdir_iter_t *it, size_t i);
/* the number of elements of the index, of those the zones that belong to the view (the shared ones left out), the zone { } blocks
 * among them, and the zones shared with another view (zdir_count() = owned + shared) */
static inline size_t zdir_count(const view_snapshot_t *view) {
  return (view && view->dir) ? atomic_load_explicit(&view->dir->live, memory_order_relaxed) : 0;
}
static inline size_t zdir_count_shared(const view_snapshot_t *view) {
  return (view && view->dir) ? atomic_load_explicit(&view->dir->n_shared, memory_order_relaxed) : 0;
}
static inline size_t zdir_count_static(const view_snapshot_t *view) {
  return (view && view->dir) ? atomic_load_explicit(&view->dir->n_static, memory_order_relaxed) : 0;
}
static inline size_t zdir_count_owned(const view_snapshot_t *view) { return zdir_count(view) - zdir_count_shared(view); }
/* Is the entry a zone of this view, rather than one shared from an earlier view (the owner view's name is in entry->view_name)? */
static inline bool view_owns_entry(const view_snapshot_t *vs, const zone_db_entry_t *e) {
  return zdir_count_shared(vs) == 0 || strcasecmp(zone_vname(e), vs->name) == 0;
}
/* the ticking zones of the view (zone_entry_ticks()): *n of them; valid while the caller is in a read section or holds the snapshot */
zdir_elem_t *const *zdir_tick_list(const view_snapshot_t *view, size_t *n);
/* unit tests and fuzzers: make the directory of `view` list the given entries (no reference is taken of them and they are not freed
 * with the view); directory-owned elements named after entries[i]->domain.  false: out of memory. */
bool view_set_entries(view_snapshot_t *view, zone_db_entry_t *const *entries, size_t n);
/* free the directory of a view built by view_set_entries() (and any other); the entries stay */
void view_clear_dir(view_snapshot_t *view);


/* Commit an installed zone.  entry is either a new entry (created = true, the registry takes over its initial
 * reference and the entry is queued to enter the view snapshot, unless a configured zone shadows it) or the entry
 * already registered under name.  *shadowed tells whether a zone of karidns.conf hides it.  0, -1 (out of
 * memory: the caller keeps ownership of a new entry), or DBREG_COMMIT_KEPT (round 3: the store could not take the new version of a zone that is in memory from the store, which keeps
 * serving the version of its record, or a full store kept the older image of a zone that is not in memory; no verdict on the version, the caller keeps ownership of a new entry), or DBREG_COMMIT_BUSY (round 3 EXTRA-1: the entry the new one replaces
 * could not be closed to UPDATEs now, its writer lock is held, or it changed after the copy of dbreg_commit_handover(); nothing changed, the caller keeps a new entry and tries again). */
#define DBREG_COMMIT_KEPT (-3)
#define DBREG_COMMIT_BUSY (-4)
int dbreg_commit(const char *view, const char *name, zone_db_entry_t *entry, bool created, int64_t source_id,
                 uint32_t serial, const uint8_t digest[32], bool *shadowed);
/* after a dbreg_commit() of a primary on this thread that returned 0: 0, or why the store does not have the version (a negative errno): it is served from memory, and a restart would answer with what is stored */
int dbreg_commit_put_err(void);
/* that version is written again, while it is the zone's (this serial and digest).  DONE: it is stored, and the zone is one of the store (it may be out of memory: the next query attaches it); LATER: not now (*err);
 * NONE: nothing to write any more, or nothing the store can hold */
enum { DBREG_AGAIN_DONE = 0, DBREG_AGAIN_LATER, DBREG_AGAIN_NONE };
int dbreg_store_again(const char *view, const char *name, uint32_t serial, const uint8_t digest[32], int *err);
/* round 3 EXTRA-1: the commit of a new entry (a database secondary) that has a copy of the data of `old`, the zone's entry until now (a primary of the database): `copied` is the publication order (publish_order, never 0 for a
 * version that was published) of the version of old that was copied.  old is closed to UPDATEs (as an eviction closes it) only if it still has that version; DBREG_COMMIT_BUSY otherwise.  As dbreg_commit() with created = true. */
int dbreg_commit_handover(const char *view, const char *name, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], bool *shadowed,
                          const zone_db_entry_t *old, uint64_t copied);
/* 0.7 M3: the image of a body that nobody waits for goes to the store alone (dns_snapshot_rcu.c): DBREG_STORE_ONLY, or DBREG_STORE_ENTRY (the caller installs an entry as before) */
#define DBREG_STORE_ONLY 0
#define DBREG_STORE_ENTRY 1
/* the cheap test before the stamp guard is taken: a zone that has no version here (no record with an image, no element, no entry), is not hidden by karidns.conf, and takes no cache mode that skips its data */
bool dbreg_store_only_candidate(const char *view, const char *name, uint32_t serial, zone_ext_shared_t *shared);
int dbreg_commit_store_only(const char *view, const char *name, const struct zone_image_s *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared);
/* The entry registered for (view, name) or NULL.  Valid while the caller is the only ingest thread working on that
 * name (the ingest thread serializes zones of the same name). */
zone_db_entry_t *dbreg_lookup_entry(const char *view, const char *name);
/* 0.7 P3 (secondary store 5): does the registry have a database secondary or catalog consumer of this name (in memory)?  *catalog: a consumer; *source_id: its domains.id (the identity of its copy).
 * Under the registry lock; nothing is held after the call */
bool dbreg_db_secondary_of(const char *view, const char *name, bool *catalog, int64_t *source_id);
/* the same for the ingest thread that is about to install a new version into the entry: the zone is marked busy (ZDIR_F_BUSY) until dbreg_commit() or dbreg_reject() for it, and is not taken out of memory meanwhile */
zone_db_entry_t *dbreg_lookup_entry_busy(const char *view, const char *name);
uint64_t zone_bytes_underflows(void);                             /* times a byte total would have gone below zero (a bug; 0) */
/* Record that the version offered for (view, name) was rejected (an existing entry keeps serving its last good
 * version; without one only the error is recorded).  false: out of memory. */
bool dbreg_reject(const char *view, const char *name, int64_t source_id, const char *reason);
/* mark_record false: the store's record is not marked (STORE_F_REJECTED_NEW): the rejected body was for a stamp the record no longer has (dns_db_ingest.c) */
/* 0.7 store S5 (design 6.1): what is kept of the counters of the zones that left memory.  dbreg_fold_totals(): the sum over every view (the eight counters of ZCTR_*, the number of zones folded); dbreg_fold_view_totals(): one
 * view's; dbreg_fold_topk(): the (at most ZFOLD_TOPK) zones with the most queries that are not in memory now, most queries first; dbreg_fold_stats(): zones folded, rows in the table, rows replaced by a busier zone. */
#define ZFOLD_TOPK 128
typedef struct {
  char view[KARIDNS_VIEW_NAME_MAX];
  char zone[256];                  /* canonical, with the trailing dot */
  uint64_t c[ZCTR_N];
  uint32_t detaches;
} zone_fold_row_t;
void dbreg_fold_totals(uint64_t out[ZCTR_N], uint64_t *zones);
/* the same with the number of folds so far; dbreg_fold_seq() later says whether another zone was folded (and so left the attach table or was replaced) since */
void dbreg_fold_totals_seq(uint64_t out[ZCTR_N], uint64_t *zones, uint64_t *seq);
uint64_t dbreg_fold_seq(void);
bool dbreg_fold_view_totals(const char *view, uint64_t out[ZCTR_N], uint64_t *zones);
size_t dbreg_fold_topk(zone_fold_row_t *out, size_t max);
void dbreg_fold_stats(uint64_t *folded, uint64_t *rows, uint64_t *replaced);
/* 0.7 store S5 (design 6.7): the text of the last rejection of a zone is kept in a bounded ring (512 zones) in memory, not in the zone's element: a rejected zone of the store has no element at all.
 * dbreg_err_note(): record the text (NULL: forget the zone's); zid: the zone's id in the store (0xFFFFFFFF: none).  dbreg_err_get(): the text (false: none, or it was pushed out by newer ones).  A store that keeps
 * the texts in a file (err.ring, keyed by zone id) installs its functions with dbreg_err_set_sink(): the ring in memory answers first, the sink behind it.  A zone id is reused after a delete, so the sink keeps
 * a tag (a hash of the view and the zone name) and the version stamp of the zone's record with the text, and its get() answers only for the same tag and stamp.  put() and clear() are called after the
 * registry's lock is released (a registry writer calls dbreg_err_forget() under the lock and dbreg_err_sink_clear() after it); get() may be called with it (the status commands), and is a lookup in a table. */
typedef struct dbreg_err_sink {
  void (*put)(uint32_t zid, uint32_t tag, uint64_t stamp, const char *text);
  bool (*get)(uint32_t zid, uint32_t tag, uint64_t stamp, char *out, size_t cap);
  void (*clear)(uint32_t zid);
} dbreg_err_sink_t;
void dbreg_err_set_sink(const dbreg_err_sink_t *sink);
/* stamp 0: the zone has none (the unit tests); the _st forms carry the version stamp of the store's record (dbreg_err_stamp()) */
void dbreg_err_note(const char *view, const char *zone, uint32_t zid, const char *text);
void dbreg_err_note_st(const char *view, const char *zone, uint32_t zid, uint64_t stamp, const char *text);
void dbreg_err_note_record(const char *view, const char *zone, const char *text);   /* zid and stamp of the store's record (none: nothing is kept); no lock held */
bool dbreg_err_get(const char *view, const char *zone, uint32_t zid, char *out, size_t cap);
bool dbreg_err_get_st(const char *view, const char *zone, uint32_t zid, uint64_t stamp, char *out, size_t cap);
/* the text of a zone for a caller that holds the registry lock (`karictl zonestatus`): the stamp of the store's record is looked up here (a cell that is being written: no sink text) */
bool dbreg_err_get_locked(const char *view, const char *zone, uint32_t zid, char *out, size_t cap);
bool dbreg_rejected_locked(const char *view, const dbreg_zone_t *z);
/* ... for a caller that has the stamp of the store's record (gen, time) */
bool dbreg_err_get_version(const char *view, const char *zone, uint32_t zid, uint64_t gen, uint64_t time, char *out, size_t cap);
/* forget the zone's text in the memory ring (callable with the registry lock held); true: a sink is installed and dbreg_err_sink_clear(zid) is to follow once no lock is held */
bool dbreg_err_forget(const char *view, const char *zone);
void dbreg_err_sink_clear(uint32_t zid);
/* 0.7 store S6: the store made the zone of this id KNOWN because its image is damaged (the scrub, the cleaner).  A zone of that id that is attached with a version for which backed() says it points into the
 * store's pages is taken out of memory, even when it is pinned (the record is KNOWN: it is read from the database again).  0: done, or nothing to do; 1: not now (a reader, a transfer, the writer lock of
 * the entry): the caller asks again.  Takes the registry lock: no lock of the store may be held. */
int dbreg_store_image_lost(uint32_t zid, bool (*backed)(const zone_version_t *v));
/* 0.7 store S5: a dynamic UPDATE or a rollback changed the zone of the entry (it is pinned in memory from now on) or it grew: the pinned total of the store counts the bytes it holds now.  The entry's writer lock must not be held. */
void dbreg_pin_changed(zone_db_entry_t *e);
/* 0.7 signer-wait (dns_db_store.c, a CHANGES upsert with KDB_EF_HOLD): on: does the zone (view, name: canonical, with the trailing dot) have a version in memory that is served (a primary
 * of the database, not hidden, not on its way out)?  When it has, the element is held (sig_hold): the cache manager and room on demand do not take it out, as for a pinned zone, until the next version is
 * registered or the hold is let go (on false: the loader released the zone).  Returns whether the zone is held now.  Takes the registry lock (the records lock may be held: it comes first). */
bool dbreg_signer_hold(const char *view, const char *name, bool on);
/* 0.7 signer-wait without the store protocol (ZONE_HOLD, dns_db_ingest.c): the loader says that the zone (view, name with the trailing dot, its database id: another id is ignored)
 * waits for the signer (keep: KDB_HOLD_KEEP), or no longer (KDB_HOLD_RELEASE).  keep holds the version in memory as dbreg_signer_hold() does (ZDIR_SIG_MEM), or, when the zone's data is out
 * of memory, marks it ZDIR_SIG_UNSIGNED: the fetch that a query makes reads it as it is, and dbreg_signer_unsigned_take() says so.  Returns ZDIR_SIG_MEM, ZDIR_SIG_UNSIGNED or 0 (no such
 * zone, another id, a secondary, a release), with ZDIR_SIG_OLD when the hold was one of an earlier loader that this one says again (dbreg_signer_carry()).  Takes the registry lock. */
int dbreg_signer_mark(const char *view, const char *name, int64_t source_id, bool keep);
/* the zone was marked ZDIR_SIG_UNSIGNED (above): true once, and the mark goes (a fetched body of it is installed now) */
bool dbreg_signer_unsigned_take(const char *view, const char *name);
/* 0.7 signer-wait (d), without the store: the holds of the elements live as long as the registry, across a restart of the loader.  end false (a loader connected): every hold is marked
 * ZDIR_SIG_OLD; end true (its first batch said which zones wait, BATCH_END KDB_BEF_SIGNER_SET): the holds it did not confirm are let go.  Returns the zones let go.  Takes the registry lock; walks it. */
size_t dbreg_signer_carry(bool end);
/* 0.7 signer-wait: the zones held in memory for the signer now and their bytes (a walk of the registry under its lock: for karictl dbstatus) */
void dbreg_signer_pinned(uint64_t *zones, uint64_t *bytes);
void dbreg_err_stats(size_t *n, uint64_t *noted, uint64_t *dropped);
#ifdef KARIDNS_UNIT_TEST
void dbreg_err_reset_for_test(void);
#endif
bool dbreg_reject_ex(const char *view, const char *name, int64_t source_id, const char *reason, bool mark_record);      /* (dbreg_reject_zone(): DATA when mark_record, else NONE) */
/* What was refused, without the store.  DATA: the version of a primary zone, which was read, for what it is: with no other version the zone is answered as refused (zref_t.refused).  KIND: the settings of a secondary or
 * catalog zone: it is no zone here, also when it was a refused primary before.  NONE: no verdict (no memory, a database that could not be read): what was refused before stays so */
enum { DBREG_REJ_NONE = 0, DBREG_REJ_DATA, DBREG_REJ_KIND };
bool dbreg_reject_zone(const char *view, const char *name, int64_t source_id, const char *reason, bool mark_record, int verdict);
/* without the store: a zone that is out of memory was read by itself, for a query, and refused for what it is: there is nothing to answer with.  has, source_id, serial: the version that the directory had when the read was
 * asked for (dbreg_zone_version()); another one came since: nothing is said of that */
void dbreg_fetch_refused(const char *view, const char *zone, bool has, int64_t source_id, uint32_t serial, const char *reason);
size_t dbreg_refused_count(void);
bool dbreg_is_refused(const char *view, const char *name);
/* ... every zone is offered from here on; and: the refused zones of the view (without a version to answer with) that have not been refused again since are gone from the database, and from here */
void dbreg_refused_offer(void);
void dbreg_refused_gone(const char *view);
/* how the store's record of a version that was refused for this reason is marked: STORE_F_REJECTED_NEW, and STORE_F_REJ_LIMIT when another configuration may take it */
uint16_t dbreg_reject_flags(const char *reason);
/* the install that dbreg_lookup_entry_busy() marked ended without dbreg_commit() or dbreg_reject(): the busy mark goes */
void dbreg_busy_clear(const char *view, const char *name);
/* ZONE_DELETE: forget the zone; its entry leaves the view snapshot with the next snapshot_apply_db_delta().  1:
 * removed, 0: not registered or registered with another source id (nothing done), -1: the store could not delete the zone's record (the zone stays). */
int dbreg_delete(const char *view, const char *name, int64_t source_id);
enum { DBREG_OWN_NONE = 0, DBREG_OWN_KNOWN, DBREG_OWN_READY };
bool dbreg_config_hides(const char *view, const char *name);      /* the configuration in force hides a zone of the database: "database none;", or a zone of its own with the name */
bool view_database_none(const char *view);      /* the view of the configuration in force says "database none;" */
int dbreg_own_zone(const char *view, const char *name, bool locked);     /* D17-1: does the database have a zone of this name, and can it answer (dns_snapshot_rcu.c) */
/* Publish the queued additions and removals (beta design 4.4, D1a): the directory of each view is changed in place, element by
 * element (no copy of the index unless it has to grow), and a new snapshot that shares the directories is published; what left
 * the index is freed once the readers that can still see it are gone.  Returns the number of elements added plus removed,
 * or -1 (out of memory, the queue is kept and nothing was changed). */
int snapshot_apply_db_delta(void);
/* Number of queued changes (cheap, no lock) */
size_t dbreg_pending_count(void);
/* The garbage entries of summaries passed their bound (dbreg_pending_count() counts it as one): the publication that drains them is due now, whatever the delta interval says */
bool dbreg_garbage_due(void);
uint64_t dbreg_garbage_forced(void);
void dbreg_warm_freq(const char *view, const char *zone, uint32_t freq);   /* a zone of the hot list that the warm-up read starts with this frequency (at least) */
void dbreg_touch_loaded(const char *view, const char *zone);       /* a fetch brought the zone: the time it is kept starts now (before its waiters are woken) */
/* the (source id, serial) the registry has for the zone (the version the directory knows); false: no such zone */
bool dbreg_zone_version(const char *view, const char *zone, int64_t *source_id, uint32_t *serial);                                /* how many times the bound was passed since the start */

/* A walk over the registry in steps (zero the cursor to start).  The position is an ordinal in a chain, so a zone that left a chain, or a rehash of the tables, since
 * the last step would make it skip a zone: the cursor remembers the generations and, when one moved, goes back to the start of the chain (a leave) or of the view (a
 * rehash).  A zone may then be seen twice; a zone that exists all along is seen. */
typedef struct { size_t view, bucket, skip; uint64_t unlink_gen, grow_gen; bool started; } dbreg_cursor_t;
/* Walk the registry from *cur; cb returns false to stop (the cursor then points at the zone that was refused).
 * Returns true when the end was reached. */
typedef bool (*dbreg_walk_cb)(void *ud, const char *view, const dbreg_zone_t *z);
bool dbreg_walk(dbreg_cursor_t *cur, dbreg_walk_cb cb, void *ud);
/* 0.8 B3 (the feeds): what an element says of a primary zone of the database.  1: it is there, with data that answers (in memory, or read when a query asks); 0: its name is known and no more;
 * -1: nothing here (another kind of zone, or its record in the store says it).  *key: 1: another value for another version, of the data or the settings; 0: DBREG_FEED_NEVER when nothing has to be
 * waited for (rejected, hidden by a zone of karidns.conf or a catalog member), else 0.  The registry lock is held (dbreg_walk()) */
#define DBREG_FEED_NEVER 2u
/* ... and of a secondary zone: that it is one, or a catalog zone that the database has this server take.  *key: 0 (it is looked at by its entry, dbreg_pin_entry()) */
enum { DBREG_FEED_SECONDARY = 2, DBREG_FEED_CATALOG = 3 };
int dbreg_feed_look(const dbreg_zone_t *z, uint64_t *key);
/* the same for one zone.  sh: a reference of its settings (NULL: none) */
int dbreg_feed_one(const char *view, const char *name, uint64_t *key, zone_ext_shared_t **sh);
static inline uint64_t dbreg_feed_key(const uint8_t digest[32]) {
  uint64_t k;
  memcpy(&k, digest, sizeof(k));      /* (of a hash) */
  return k | 1;                       /* (0: no version) */
}
/* The zones of the registry with this name, one at most in a view (view NULL: in every view), without a walk: cb under the lock, false ends it. */
void dbreg_each_named(const char *view, const char *name, dbreg_walk_cb cb, void *ud);
/* The zones of the store that are in memory with this name (view NULL: in every view), as a walk with attach_next() would find them and in its order, without one.  For a read section; *out is
 * the caller's to free, also after false (out of memory). */
typedef struct { zdir_elem_t *el; size_t pos; } dbreg_attached_t;
bool dbreg_attached_named(const char *view, const char *name, dbreg_attached_t **out, size_t *n);
/* What the directory costs (D1a, design 3.1), in bytes as requested from malloc: the registry's elements and hash tables (*registry_bytes,
 * *elements of them), and the index tables of the active snapshot's views with their tick lists (*index_bytes).  The entries and images are not in it. */
void dbreg_dir_bytes(size_t *elements, size_t *registry_bytes, size_t *index_bytes);
/* counts: zones with an entry (applied+shadowed), rejected-only records and shadowed ones */
void dbreg_counts(size_t *total, size_t *rejected, size_t *shadowed);
/* the same, with the shadowed zones told apart: by a zone of karidns.conf, by a catalog member (D17-1) */
void dbreg_counts2(size_t *total, size_t *rejected, size_t *shadowed_config, size_t *shadowed_catalog);
/* What the registry knows about a zone, copied under the lock (control commands, D17-2). */
typedef struct {
  char view[KARIDNS_VIEW_NAME_MAX];
  int64_t source_id;
  uint32_t serial;             /* the serial of the version served (0 without an entry) */
  uint32_t refresh;            /* SOA refresh of that version */
  bool has_entry;              /* a version was installed */
  uint8_t store_state;         /* 0.7: the zone has no registry element and the zone store holds it: 1 stored (an image), 2 known (no body yet); 0 otherwise */
  bool shadowed;
  uint8_t shadow_by;           /* DBREG_SH_* */
  uint8_t last_result;         /* DBREG_APPLIED / DBREG_REJECTED: the last version offered */
  uint16_t flags;              /* ZDIR_F_* of the element (unit tests) */
  char error[160];             /* last rejection / loader error, "" = none */
} dbreg_info_t;
/* The registry records of the zone `name` (any case, with or without the trailing dot) in the view `view` (NULL: every
 * view), at most max of them copied to out.  Returns how many there are. */
int dbreg_find_info(const char *view, const char *name, dbreg_info_t *out, int max);
/* The entry of a database zone for a control command (karictl notify, rollback, zonestatus), found in the snapshot of the command.  A zone of the heap directory is kept alive by the snapshot; a zone of the zone
 * store that is in memory is not (the attach table reaches it), so it is held here: *held says that the caller gives it back with xfr_entry_release().  NULL: the zone is not in memory, or it is hidden. */
zone_db_entry_t *dbreg_ctl_entry(zone_db_snapshot_t *snap, const char *view, const char *name, bool *held);
/* D1a step 5: the cache manager (memory-limit of database { }).  dbreg_cache_round() takes zones out of memory when the database zones hold more
 * than the high mark of the limit; the ingest thread's cache thread calls it every 100 ms. */
typedef struct {
  uint64_t limit, resident, retired, inflight;   /* bytes: the limit (0 = none), the version bytes in memory, replaced / evicted but not freed, evicted but not freed */
  uint64_t previous;                             /* versions kept for karictl rollback (not served); the manager drops them before it evicts a zone */
  uint64_t held;                                 /* of retired: what the cache manager does not weigh against the limit (held by a reader or a transfer) */
  bool long_reader;                              /* a thread has been in a read section for a second or more (dbreg_cache_long_reader()) */
  uint64_t evictions, rounds, cold, marked, misses;
  uint64_t xfr_marked;                           /* zones a transfer brought into memory that were marked evict-next (dbreg_xfr_loaded()) */
  uint64_t xfr[4];                               /* transfers of zones that were out of memory, by DBREG_XFR_* */
  uint64_t pinned_bytes, peak;                   /* pinned: every byte that the manager cannot take out of memory, the secondaries included */
  uint64_t sec_bytes;                            /* of pinned_bytes: the secondaries and catalog consumers of the database (zone_bytes_db_sec()) */
  uint32_t victim_freq;
  uint64_t room_evictions, room_relaxed;         /* zones taken out on demand for a query that waited for room (also in evictions), and of those the ones younger than the minimum residency */
  uint64_t sampled;                          /* zones of the store taken out because a sample of the attach table chose them (also in evictions): 0.7 store S5, design 4.4 */
  uint64_t evict_yields;                     /* 0.7 attach-align: times a round of sampled detaches let the registry lock go for the attaches that waited for it */
  uint64_t fixed;                            /* 0.7: the zone store's private table bytes, which memory-limit counts before the zones (dbreg_cache_set_fixed()) */
} dbreg_cache_stats_t;
void dbreg_cache_set_limit(uint64_t limit);                    /* the unit tests: a limit the manager's write-back leaves until it is set to 0 */
void dbreg_cache_apply_limit(uint64_t limit);                     /* the manager: memory-limit of the configuration (dns_db_ingest.c) */
void dbreg_cache_set_fixed(uint64_t bytes);                       /* 0.7: memory that memory-limit counts besides the zones: the zone store's private tables (the store glue, once a second) */
uint64_t dbreg_cache_limit(void);
uint32_t dbreg_cache_round(void);
void dbreg_cache_stats(dbreg_cache_stats_t *out);
/* D1a step 7 (design 8.4): the zones most asked for.  dbreg_hot_begin() starts a pass, dbreg_hot_step() does one slice of it (true: the pass is over), and
 * dbreg_hot_emit() hands the n_max with the highest frequency to add(), hottest first, and frees the pass.  Called by the ingest thread's cache thread only. */
typedef struct dbreg_hot dbreg_hot_t;
dbreg_hot_t *dbreg_hot_begin(uint32_t n_max);          /* NULL: out of memory, or n_max 0 */
bool dbreg_hot_step(dbreg_hot_t *h);
uint32_t dbreg_hot_emit(dbreg_hot_t *h, void (*add)(void *ud, const char *view, const char *zone), void *ud);
void dbreg_hot_free(dbreg_hot_t *h);                   /* a pass that is given up */
/* what the directory holds (karictl dbstatus): zones with data in memory, without, and the queries the database zones in memory answered (and those of the entries taken out) */
typedef struct { size_t total, resident, absent; uint64_t queries; } dbreg_residency_t;
void dbreg_residency(dbreg_residency_t *out);
bool dbreg_cache_manager_paused(void);                             /* false outside the unit tests: the cache thread (dns_db_ingest.c) skips its round while a test pauses the manager */
#ifdef KARIDNS_UNIT_TEST
void dbreg_cache_test_pause(bool on);                              /* TEST ONLY: the manager's thread makes no rounds of its own while paused; dbreg_cache_round() called by the test still runs */
void dbreg_test_pin(const char *view, const char *name, bool pin);       /* TEST ONLY: pins (or not) a zone of the store the way the settings do, with the bytes it adds to the pinned total */
void dbreg_test_reg_waiter(int d);                                 /* TEST ONLY: as if d more threads waited for the registry lock to register attaches (a round of sampled detaches lets the lock go) */
bool dbreg_test_in_heap_index(const char *view, const char *name);          /* TEST ONLY: the published index of the heap directory has the name */
uint16_t dbreg_test_flags(const char *view, const char *name);               /* TEST ONLY: the flags of the registry's element (under the registry lock) */
void dbreg_cache_test_set_victim_freq(uint32_t f);                 /* TEST ONLY: the frequency a zone that is loaded now is compared with */
void dbreg_cache_test_room_pause(bool on);                         /* TEST ONLY: dbreg_cache_make_room() takes nothing out while paused */
extern _Atomic uint32_t dbreg_test_rec_told_max;                   /* TEST ONLY: the zones the table of the announced serials has places for (0: as in production) */
void dbreg_test_rec_told(uint32_t *rows, uint32_t *lost);          /* TEST ONLY: its rows, and the zones that found no place */
extern _Atomic int dbreg_test_rec_told_nomem;                      /* TEST ONLY: so many of its next allocations fail */
int dbreg_test_told(int op, uint32_t zid, uint32_t hash, uint32_t rec, uint32_t *serial);      /* TEST ONLY: 0: what is kept of the zone (0: nothing, 1: *serial, 2: something was announced), 1: *serial was, 2: the row goes */
extern _Atomic int dbreg_test_store_nomem;                         /* TEST ONLY: so many of the next commits of a zone that is new in memory have no memory after the store took the version */
extern _Atomic int dbreg_test_commit_nomem;                        /* TEST ONLY: so many of the next commits into the heap directory have no memory */
extern _Atomic int dbreg_test_add_nomem;                           /* TEST ONLY: so many of the next zones that are new in the heap directory have no memory */
extern _Thread_local void (*dbreg_test_look_hook)(void);           /* TEST ONLY: the next look of this thread at the configuration (dbreg_config_shadows()) calls it once, after the look and before the registry lock is taken */
extern void (*dbreg_test_store_fallback_hook)(const char *view, const char *name);   /* TEST ONLY: dbreg_commit() calls it, without the registry lock, after the store path said -2 (round 3 rcu-log#2) */
extern void (*_Atomic dbreg_test_commit_window_hook)(int where, const char *view, const char *name);   /* TEST ONLY: the moments of dbreg_commit_store() and dbreg_commit_store_only() in which a query may attach the zone (0: before the look, 2: between the look and the write, 1: after the write) */
void dbreg_test_notify_ring_put(const char *view, const char *zone);   /* TEST ONLY: a zone in the ring of the NOTIFYs, in memory or not */
extern _Atomic int dbreg_test_notify_noapex;                       /* TEST ONLY: the next this many apexes of zones that leave memory cannot be made */
bool dbreg_test_queue_elem(const char *view, const char *name);   /* TEST ONLY (round 3 H3-1): the zone's element is queued for the heap index as a bug would queue it */
uint64_t dbreg_test_queued_defers(void);                           /* TEST ONLY (round 3 H3-1): the drops of the store that found an element queued and left it to the queue */
#endif
/* D1a step 7 (design 7): AXFR / IXFR of a zone that is in the directory and not in memory.  The transfer thread waits for the zone (a fetch it asks for), then
 * holds it with dbreg_xfr_acquire(): under the registry lock it reads the element's entry and holds it (xfr_entry_hold(): active_axfr and a reference), so that the
 * cache manager's eviction (same lock) cannot take the zone out between the two.  NULL: no data in memory now.  dbreg_xfr_loaded(): the zone is in memory
 * because a transfer asked for it: it is marked evict-next (and XFRLOAD) unless it is pinned, was changed by an UPDATE, or is asked for more often than the zones
 * the manager took out last (frequency); the first query that arrives drops the mark (the scan of the manager).  dbreg_bg_loaded(): the same for a zone that
 * only a background fetch brought (D1a step 8), marked BGLOAD instead: the first to go under memory pressure, kept while there is room.  dbreg_xfr_note():
 * the counters of karictl dbstatus. */
zone_db_entry_t *dbreg_xfr_acquire(zdir_elem_t *z);
/* R11: an outbound transfer's hold of its entry (a reference and active_axfr; dns_snapshot_rcu.c), and its release (the last reference frees the entry) */
void xfr_entry_hold(zone_db_entry_t *e);
void xfr_entry_release(zone_db_entry_t *e);
void dbreg_xfr_loaded(const char *view, const char *zone);
void dbreg_bg_loaded(const char *view, const char *zone);
enum { DBREG_XFR_WAITED = 0, DBREG_XFR_LOADED, DBREG_XFR_FAILED, DBREG_XFR_SUMMARY };   /* waited for a fetch; got the zone; gave up (SERVFAIL); answered an IXFR from the summary */
void dbreg_xfr_note(int kind);
void dbreg_cache_note_miss(void);                                 /* a query had to wait for a zone (the worker) */
bool dbreg_cache_over_high(uint64_t extra);                        /* would the zone databases be above the high mark with `extra` more bytes? (false without a limit) */
bool dbreg_cache_over_limit(void);                                 /* are the database zones above the limit itself? */
/* 0.7 B2 W8, room on demand: above the hard limit a query for a zone out of memory waits for room (it is never refused for it).  dbreg_cache_make_room(): called by the ingest thread only, with the database zones above the hard limit and `nwant` fetches waiting: takes out of memory, now, the coldest
 * zones (the order of the cache manager's round) until there is room for `nwant` more zones of the average size, at most down to the manager's low mark.  Zones older than
 * the minimum residency first; only if that is not enough, younger ones whose queries have been answered (at least one) and that have been in memory for ten milliseconds.
 * Returns how many were taken out; *relaxed (if not NULL) how many of them were younger than the minimum residency. */
uint32_t dbreg_cache_make_room(uint32_t nwant, uint32_t *relaxed);
/* A zone of a batch that is not kept in memory because the limit is reached: the directory element with the serial and the digest the loader sent,
 * no data (the next query for it fetches it).  0 on success. */
int dbreg_commit_cold(const char *view, const char *name, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared);
#define DBREG_COLD_RESIDENT 1     /* dbreg_commit_cold(): the zone has its data in memory (a fetch brought it), nothing was recorded */
void dbreg_set_pending_notify(void (*cb)(void));                  /* called (lock held) when a change is queued without the ingest thread: it wakes the thread */
size_t dbreg_count_updated(void);                                 /* zones changed by a dynamic UPDATE: pinned in memory until the next load from the database */
uint64_t dbreg_evictions(void);                                  /* zones evicted since the start */
uint64_t dbreg_evict_inflight(void);                              /* bytes of evicted zones whose entries are not freed yet (in the retired total) */
#if defined(KARIDNS_TEST_EVICT) || defined(KARIDNS_UNIT_TEST)
bool dbreg_test_evict(const char *view, const char *name);        /* TEST ONLY, see dns_snapshot_rcu.c */
void dbreg_test_holds(const char *view, const char *name, int *refs, int *retired);      /* TEST ONLY: the references of the entry, and those of them that are on the retire stack */
const char *dbreg_test_evict_why(const char *view, const char *name);   /* NULL: evicted; else the reason (karictl evict) */
#endif
/* D1a milestone 2: the fetch of a zone whose element is in the directory without its data.  dbreg_fetch_begin(): ABSENT -> LOADING under the
 * registry lock (DBREG_FETCH_STARTED: the caller asks the loader), or why not: the zone is in memory, a fetch is on its way, it is not in the
 * registry.  dbreg_fetch_end(): LOADING -> ABSENT again for an element that still has no data (the fetch failed or brought a summary; a fetch
 * that brought the data has made it resident through dbreg_commit()).  dbreg_apply_summary(): what a summary tells (serial, SOA timers) goes into
 * an element that has no data and the same source id; false when there is none such. */
enum { DBREG_FETCH_STARTED = 0, DBREG_FETCH_RESIDENT, DBREG_FETCH_BUSY, DBREG_FETCH_NONE };
int dbreg_fetch_begin(const char *view, const char *zone);
void dbreg_fetch_end(const char *view, const char *zone);
/* 0.7 store S2 (dns_db_store.c): an attach makes the entry of a zone that is out of memory from the store's record instead of asking the loader.  The store thread reads the record and
 * the image before it takes the registry's lock, makes the entry, and dbreg_attach_store() does the rest in ONE section of the lock: the zone's element (LOADING, from the record) and the
 * commit of the entry (the record is looked at once more inside the lock).  DBREG_ATT_STARTED: the entry is the zone's now; RESIDENT: in memory already; BUSY: a fetch or an attach is on its way; STALE: the record
 * is not the one the caller read (read it again); NOT: not a zone to attach (an element of another kind, out of memory): the caller keeps its entry.  dbreg_pin_entry(): the entry of a zone in memory, held (a reference and active_axfr) until xfr_entry_release();
 * the store's write-through keeps the version it copies from going away with it.  dbreg_set_evict_hook(): called, with the registry lock held, for every zone taken out of memory,
 * with DBREG_EVICT_* (the counters of `karictl store`; the hook must not lock). */
enum { DBREG_ATT_STARTED = 0, DBREG_ATT_RESIDENT, DBREG_ATT_BUSY, DBREG_ATT_NOT, DBREG_ATT_STALE };
typedef struct {                 /* what the commit checks against the element (dbreg_offered_still_locked()) */
  int64_t source_id;
  uint32_t serial;
  uint16_t flags;
  bool digest_set;
  bool bg;                       /* nobody waits for the zone: it goes first when memory-limit needs room */
  void (*under_lock)(void *);    /* called with the registry lock held, once, whatever the outcome, just before it is released (dbreg_attach_store(): the staged element leaves the staging table here) */
  void *under_arg;
  uint8_t digest[32];
} dbreg_attach_info_t;
int dbreg_attach_store(const char *view, const char *name, const dbdir_rec_t *rec, zone_db_entry_t *entry, bool bg, void (*under_lock)(void *), void *under_arg);
/* 0.7 M4: up to DBREG_ATT_BATCH attaches in one section of the registry's lock (the hot list).  Each item is judged as dbreg_attach_store() judges it; item->result is DBREG_ATT_*, and an entry is
 * the registry's only when its result is DBREG_ATT_STARTED (otherwise the caller frees it). */
#define DBREG_ATT_BATCH 32
typedef struct dbreg_att_item {
  const char *view, *name;
  const dbdir_rec_t *rec;
  zone_db_entry_t *entry;
  bool bg;
  int result;
} dbreg_att_item_t;
void dbreg_attach_store_n(dbreg_att_item_t *it, size_t n);
/* 0.7 fix 7, the worker's attach (dns_db_store.c): the worker makes the entry of a zone whose image is in the page cache and publishes a STAGED element for it (a zdir_elem_t that is not in the
 * registry: only the staging table of dns_db_store.c reaches it), takes no lock of the registry and answers from the entry; a store thread registers the entry (dbreg_attach_store() with the record
 * the staged element holds: dbreg_staged_rec()) and takes the staged element away (dbreg_staged_retire(): freed after the grace period; entry_dead: the registry did not take the entry, it goes too).
 * dbreg_staged_free() is for an element that was never published.  The entry's pointer is the element's `entry`. */
zdir_elem_t *dbreg_staged_new(const char *name, uint16_t sview, const dbdir_rec_t *rec, zone_db_entry_t *entry);
void dbreg_staged_rec(const zdir_elem_t *z, dbdir_rec_t *rec);
void dbreg_staged_retire(zdir_elem_t *z, bool entry_dead);
void dbreg_staged_free(zdir_elem_t *z);
/* 0.7 fix 8: the zones of the attach table with their scores (score << 32 | zone id), for hot.list; the registry lock is taken for the walk */
size_t dbreg_hot_collect(uint64_t *out, size_t cap);
zone_db_entry_t *dbreg_pin_entry(const char *view, const char *zone);
void dbreg_keep_in_memory(const char *view, const char *zone);      /* the entry the zone has is the only data that can be served: it is not taken out of memory while it is the zone's */
enum { DBREG_EVICT_OTHER = 0, DBREG_EVICT_LIMIT, DBREG_EVICT_ROOM };
void dbreg_set_evict_hook(void (*cb)(int reason));
bool dbreg_apply_summary(const char *view, const char *zone, int64_t source_id, uint32_t serial, bool has_timers, uint32_t refresh,
                         uint32_t retry, uint32_t expire);
enum { DBREG_SUM_NONE = 0, DBREG_SUM_SAME, DBREG_SUM_DIFFERS };
/* D1a step 6: give the element of a zone that has no data (same source id) the apex a summary brought (NULL: it brought none, the old one goes).  true: the
 * element took the block (the caller must not free it); false: the block is the caller's. */
bool dbreg_set_apex(const char *view, const char *zone, int64_t source_id, uint32_t serial, zdir_apex_t *apex);
/* ... and for a summary that brought no apex tags at all (the loader cannot give one for this version): the walk after a reload does not ask for it again (until the serial changes) */
void dbreg_note_no_apex(const char *view, const char *zone, int64_t source_id);
/* The list of zones to read before a query asks (ingest thread): dbreg_warm_mark() puts a zone in it (false: it is there already, or the zone is not a registry zone),
 * dbreg_warm_take() takes it out again: true when it is still worth a read (no data, not deleted, and pinned or without an apex); *whole: the zone is pinned and is
 * read whole, else only its summary (for the apex) is asked for. */
bool dbreg_warm_mark(const char *view, const char *zone);
bool dbreg_warm_take(const char *view, const char *zone, bool *whole);
bool dbreg_warm_take_hot(const char *view, const char *zone);       /* D1a step 7: a zone of the hot list; true when it is to be read whole */
/* D1a step 6 (design 12-12): does the zone keep the apex of its summary (notify or allow-transfer)?  The _cfg form takes the configuration the caller holds in a
 * read section.  dbreg_settings_ref(): the settings the registry kept for a zone out of memory, one reference (zone_ext_shared_unref()). */
bool dbreg_apex_wanted(const char *view, const char *zone, const zone_ext_shared_t *sh);
bool dbreg_apex_wanted_cfg(const server_config_t *cfg, const char *view, const char *zone, const zone_ext_shared_t *sh);
/* D1a step 7: does the zone send NOTIFY to the NS hosts of its apex (the effective notify is yes or primary-only, not no or explicit)?  Then the loader's addresses of
 * the NS targets outside the zone are kept with the apex. */
bool dbreg_apex_notify_ns_wanted(const char *view, const char *zone, const zone_ext_shared_t *sh);
/* D1a step 7: the NOTIFY of a zone whose data is out of memory.  dbreg_set_apex() queues (view, zone) when the serial changed (summary or a body that was left out)
 * and the apex of the new version is here; the control thread takes them with dbreg_notify_pop() (one consumer), looks the zone up and sends. */
bool dbreg_notify_pop(char *view, size_t vcap, char *zone, size_t zcap);
void dbreg_notify_sweep(void);          /* the control thread, every tick: queue the zones whose NOTIFY did not fit in the ring (ZDIR_F_NOTIFY_DEFER) */
void dbreg_notify_stats(uint64_t *queued, uint64_t *dropped);
/* notify-delay of the zones that are not in memory (a table of a fixed size; the control thread).  _sent(): NOTIFYs were sent, the next ones not before `until`.  _hold(): a zone that is not in memory: true: its
 * delay is not over, the NOTIFY waits in the table.  _claim(): a zone in memory: is a NOTIFY to be sent now?  _due(): the next NOTIFY whose time has come; *ap, *sh: the apex and the settings it
 * is sent from when the zone is not in memory (the caller frees the one and gives the reference of the other back), or NULL.
 * _peek(): the next zone of the ring, which stays there until dbreg_notify_pop(). */
typedef enum { DBREG_NOTIFY_NONE = 0, DBREG_NOTIFY_WAIT, DBREG_NOTIFY_SEND } dbreg_notify_claim_t;
bool dbreg_notify_peek(char *view, size_t vcap, char *zone, size_t zcap);
void dbreg_notify_sent(const char *view, const char *zone, time_t until);
bool dbreg_notify_hold(const char *view, const char *zone, time_t now);
dbreg_notify_claim_t dbreg_notify_claim(zone_db_entry_t *e, time_t now, bool request);
/* The NOTIFY waits in the table, for the control thread, for room (notify-rate, the answers that are awaited) or for the end of notify-delay (e: the zone in memory, whose mark goes: a mark is found by a walk of every
 * zone in memory, a place in the table is not; NULL: it is not in memory).  false: no place in the table */
bool dbreg_notify_later(zone_db_entry_t *e, const char *view, const char *zone);
/* The zones of the store whose NOTIFY found no place in the table: one bit for each zone id.  _owed_next(): the next one from *cursor (its bit stays until its NOTIFY is in the table or sent); false: the end.
 * _owed_done(): it is.  _backlog(): how many NOTIFYs wait for room or for the end of notify-delay, the owed ones too. */
bool dbreg_notify_owed_next(uint32_t *cursor, uint32_t *zid, char *view, size_t vcap, char *zone, size_t zcap);
void dbreg_notify_owed_done(uint32_t zid);
uint32_t dbreg_notify_owed(void);
uint32_t dbreg_notify_backlog(void);
int dbreg_notify_places(void);           /* so many more NOTIFYs may wait in the table before one is sent early */
/* a NOTIFY of the zone that waits only for its turn is taken out of the table (karictl notify: it goes first); *ap, *sh as for _due() */
bool dbreg_notify_pull(const char *view, const char *zone, time_t now, zdir_apex_t **ap, zone_ext_shared_t **sh);
#ifdef KARIDNS_UNIT_TEST
void dbreg_test_notify_owe(uint32_t zid);
#endif
bool dbreg_notify_due(time_t now, char *view, size_t vcap, char *zone, size_t zcap, zdir_apex_t **ap, zone_ext_shared_t **sh);
zone_ext_shared_t *dbreg_settings_ref(const char *view, const char *zone);
int dbreg_summary_check(const char *view, const char *zone, int64_t source_id, uint32_t serial);
/* The entry of the DB zone (view, name) when it is in the active snapshot, i.e. served (not shadowed), else NULL.  Valid
 * while the caller holds the snapshot (acquire_retained_zone_snapshot()). */
zone_db_entry_t *dbreg_snapshot_entry(zone_db_snapshot_t *snap, const char *view, const char *name);
/* Publish new settings for a DB zone; the old ones are freed after a grace period (zone_retire_object()).  cfg is
 * owned by the entry afterwards (freed with it). */
void db_entry_set_config(zone_db_entry_t *entry, const zone_config_t *cfg);
/* The same in two steps, so that settings can be taken back when the data that came with them is refused: swap publishes
 * cfg and returns the previous block without retiring it; retire hands a block (the previous one, or the one that was
 * taken back) to the S2 retire stack with the epoch swap returned. */
const zone_config_t *db_entry_swap_config(zone_db_entry_t *entry, const zone_config_t *cfg, uint64_t *epoch);
void db_entry_retire_config(zone_db_entry_t *entry, const zone_config_t *old, uint64_t epoch);
/* A zone_config_t for a DB zone: type "master", the zone name, and (B7a) the interned settings `shared` (may be NULL:
 * no options); the zone takes its own reference of shared. */
zone_config_t *db_zone_config_new(const char *domain, zone_ext_shared_t *shared);
/* B7b: kind 0 primary, 1 secondary (a SLAVE), 2 catalog consumer (a CONSUMER) */
zone_config_t *db_zone_config_new_kind(const char *domain, zone_ext_shared_t *shared, int kind);
/* Interned settings of DB zones (B7a, design 4.2).  The key is what makes two settings the same (profile name, profile text,
 * zone text).  find: a new reference of the object with this key, or NULL.  intern: enters `fresh` (refs 1, hash and key
 * set) into the table, or, when an equal object is there already, drops fresh and returns that one; the result carries a
 * reference for the caller.  Unused objects are dropped by a later intern. */
uint64_t db_settings_hash(const char *key, size_t len);
zone_ext_shared_t *db_settings_find(const char *key, size_t len);
zone_ext_shared_t *db_settings_intern(zone_ext_shared_t *fresh);
size_t db_settings_count(void);
void db_settings_reset(void);
/* true once any DB zone's settings carry zone-tcp-mss / zone-tcp-window / zone-tcp-sndbuf (cfg->any_zone_tcp_opts only
 * knows the zones of karidns.conf) */
extern _Atomic bool g_db_zone_tcp_opts;
/* Free every registry record and queued change (unit tests, fuzzers).  Entries lose the registry's reference. */
void dbreg_reset(void);
/* Fuzzers only: free the garbage that dbreg_reset() left, with no snapshot publication.  Never with live readers of the snapshot. */
void dbreg_reset_drain(void);

int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out, uint16_t *msg_len_out);
const char *strchr_unescaped(const char *s, char c);
void dec_tcp_clients(void);
void inc_tcp_clients(void);
void submit_response_log(log_action_t action, const char *client_ip, int client_port, const char *qname,
                        uint16_t qclass, uint16_t qtype, uint8_t rcode,
                        bool has_edns, bool dnssec_ok);
/* the pauses of a long work (dns_long_work.h) are for the queries: none while no query needs the CPU */
struct long_work;
void queries_watch(struct long_work *w);
size_t udp_late_frame(uint8_t *full, const udp_ipc_t *ipc, int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qtype, uint16_t qclass, bool has_edns, bool dnssec_ok,
                      const rate_limit_config_t *rrl_cfg, zone_db_entry_t *zone);
void submit_unanswered_log(int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, bool has_edns, bool dnssec_ok);
/* broker_connect_opts() がブローカー側で TCP ソケットへ設定する値 (0 = 未指定)。
 * rcvbuf / sndbuf は connect() 前に設定するので SYN で通知する初期ウィンドウから効く。
 * mss は FreeBSD では未接続ソケットに mssdflt (既定 536) を超える値を設定できないため、
 * connect() 成功後に設定する (送信 MSS を下げる方向のみ)。
 * connect_timeout_ms は接続完了を待つ上限 (0 = BROKER_CONNECT_TIMEOUT_MS)。待つのは
 * 要求側で、ブローカーは非ブロッキングの connect() を始めた fd をすぐに返す (O-04)。 */
typedef struct {
  int mss;
  int rcvbuf;
  int sndbuf;
  int connect_timeout_ms;
  /* transfer-source / primaries source (batch 4): the local address the connect broker binds (port 0) before connect(); the family is the
   * request's.  The broker refuses an address that was not in the configuration when the server started (config_xfr_source_allowed()). */
  uint8_t has_src;
  uint8_t src[16];
  uint8_t for_tls;         /* the connection goes on to karidns-tls: TCP_NODELAY is set by the broker (nobody can set an option later), and the socket stays as it is, not blocking */
} tcp_sockopts_t;
#define BROKER_CONNECT_TIMEOUT_MS 4000

/* ブローカーへの connect 代行要求 (要求側と子プロセスで共有する唯一の定義) */
typedef struct {
  int family;
  int type;
  struct sockaddr_storage addr;
  tcp_sockopts_t tcp_opts;
} broker_req_t;
/* family of a request that is no connect (0.7 M2): `type` bytes of a KLS1 record follow (dns_log_state.h), the broker answers one byte (0 taken) */
#define BROKER_REQ_LOGSTATE (-1)
bool broker_send_logstate(const uint8_t *rec, size_t n);

/* family は AF_INET / AF_INET6、または AF_UNIX (起動時に設定された dnstap ソケットだけ。
 * dnstap の再接続用)。戻り値は接続済みでブロッキングモードの fd (for_tls ならノンブロッキングのまま)、失敗時 -1。 */
int broker_connect(int family, int type, struct sockaddr *addr, size_t addr_len);
int broker_connect_opts(int family, int type, struct sockaddr *addr, size_t addr_len,
                        const tcp_sockopts_t *tcp_opts);
size_t resolve_ip_port_to_sockaddr(const char *ip, int port, struct sockaddr_storage *out);

void escape_qname_for_log(const char *src, char *dst, size_t dst_size);
uint32_t get_effective_query_log_max_qps(const server_config_t *cfg);
void log_write_rotated(log_channel_t *ch, const char *log_buf, int len, struct tm *tm_info);
void fill_observatory_snapshot(const zone_db_entry_t *e, server_config_t *cfg, zone_observatory_snapshot_t *out);

/* ---- 0.6.1: karictl stats and threshold alerts (dns_control_ops.c, dns_control.c, control thread) ---- */
/* Sums the counters of every zone of the snapshot (a shared zone once) and adds the counters that belong to no zone. */
void stats_collect_totals(zone_db_snapshot_t *snap, karidns_stats_total_t *t);
/* One page of zones from the cursor (NULL = the start) that match the glob `pattern` (NULL = all), in directory order (see obspage_select() in
 * dns_control_ops.c): at most `limit` entries of `snap` (valid while snap is held) in *out (free() it), their number in *n, and in cursor_out the
 * cursor of the next page ("" = the end).  Cost O(page + OBSPAGE_SCAN_MAX at the most).  OBSPAGE_STALE: the cursor does not fit the directories now. */
enum { OBSPAGE_OOM = -1, OBSPAGE_STALE = -2 };
int obspage_select(zone_db_snapshot_t *snap, const char *pattern, const char *cursor, size_t limit, const zone_db_entry_t ***out, size_t *n,
                   char *cursor_out, size_t cursor_cap);
/* The counters an alert is computed from (cumulative since the start; a counter that went back, because the zone was replaced, counts as new) */
typedef struct {
  uint64_t queries, responses, servfail, rrl_dropped, xfer_failed, reload_failed;
} alert_counters_t;
typedef struct {
  bool have_prev;
  time_t prev_time;
  alert_counters_t prev;
  bool active[ALERT_KIND_COUNT];
} alert_state_t;
enum { ALERT_EV_RAISED = 1, ALERT_EV_CLEARED, ALERT_EV_REMOVED };
typedef void (*alert_emit_fn)(void *ctx, int event, alert_kind_t kind, double value, double limit);
/* ratio alerts need this many responses in the interval to be computed (a SERVFAIL out of 3 answers is not an alert) */
#define ALERT_RATIO_MIN_RESPONSES 100
/* One check with the counters read at time t.  The first call only takes the baseline.  Raises an alert once when the value goes above its limit,
 * clears it once when the value is not above, and clears (EV_REMOVED) an alert whose limit left the configuration.  Returns the number raised now. */
int alert_check(alert_state_t *st, const alert_limits_t *lim, const alert_counters_t *now, time_t t, alert_emit_fn fn, void *ctx);
/* The control thread's timer: runs a check of the server and of the zones that have an alerts { } block when the interval is over. */
void alerts_tick(time_t now);
extern _Atomic uint64_t g_reload_failures_total;
extern uint64_t g_alerts_active;   /* alerts raised at the last check */
extern uint64_t g_alerts_zones, g_alerts_check_us, g_alerts_build_us;   /* zones looked at, time of the last check and of the last list build (microseconds) */
bool ensure_priv_dir_safe(const char *dir_buf);
/* dns_server_core.c: open the files of the channels in `list` (the other kinds of channel need nothing).  0 = all open; 1 = nothing wrong but a
 * file in a directory the sandbox cannot reach any more (a reload that names a new directory: it takes effect after a restart); -1 = a
 * file could not be opened or is refused (logged).  hand_off: give the files to the run user (the start-up does that later, see
 * hand_off_logging_channels()). */
int log_open_channels(log_channel_t *list, bool hand_off);
/* the files of the installed runtime: give them to the run user (root start-up with `user`), and take away the fchown right */
bool hand_off_logging_channels(void);
/* 0.7 M2: a start refused before that hand-off: the log files and directories it made go to the run user (the files that were there keep theirs) */
void log_startup_refused(void);
bool logging_drop_fchown(void);

/* dns_log.c: the operational log (see the top of that file) */
typedef struct log_runtime log_runtime_t;
typedef enum { LOGRT_OK = 0, LOGRT_RESTART, LOGRT_ERROR } logrt_status_t;
typedef enum { KLOG_ROLE_BACKEND = 0, KLOG_ROLE_AUX } klog_role_t;
typedef struct {
  char buf[32768];
  size_t len;
} klog_batch_t;
/* Build the runtime of a parsed `logging` statement and open its files.  NULL with *status LOGRT_RESTART: only a new directory stood in the way
 * (keep the runtime in use and report "restart needed"); LOGRT_ERROR: a file could not be opened (reject the configuration). */
log_runtime_t *log_runtime_build(const logging_config_t *lc, bool hand_off, logrt_status_t *status);
bool log_runtime_install(log_runtime_t *rt);   /* false: the runtime before the previous one is still in use; rt is not installed */
void log_runtime_free(log_runtime_t *rt);
void log_channel_free(log_channel_t *ch);
log_runtime_t *log_runtime_acquire(void);
void log_runtime_release(log_runtime_t *rt);
log_channel_t *log_runtime_current_channels(void);
log_channel_t *const *log_runtime_route(const log_runtime_t *rt, int cat, int *n);
void klog_set_role(klog_role_t role);
void klog_set_starting(bool on);   /* true: an error is also written to syslog(3) and standard error when no channel has sent it to syslog (the start) */
bool klog_guard_enter(void);
void klog_guard_leave(bool prev);
int klog_category_for_message(const char *fmt);
int klog_level_from_priority(int prio);
bool klog_level_passes(int channel_level, int level, int debug_level);   /* a channel severity, a message level, the debug level in force */
bool klog_channel_passes(const log_channel_t *ch, int level);            /* ... of a channel, at the level in force (and default_debug's rule) */
bool klog_parse_debug_level(const char *s, int *out);                    /* "0" .. "99" */
void klog_set_debug_level(int level);                                    /* the level in force, and g_logev_mask[] with it */
/* 0.7 M2 (dns_log_state.h): the KLS1 record of the level and the installed runtime, as the Backend sends it to the other processes (0: none;
 * *spec_dropped: the runtime did not fit, the record carries the level alone), and what such a process does with one it receives */
size_t klog_state_encode(uint8_t *buf, size_t cap, bool *spec_dropped);
bool klog_state_apply(const uint8_t *buf, size_t len, const char *who);
/* the manager, before the forks: what the processes that only append keep of the start (the run user, -1 for none; the floor; karidns.run) */
void klog_aux_init(uid_t run_user);
/* a duplicate of the installed runtime's descriptor of the built-in default_debug when it is the file `path` (-1: none) */
int log_runtime_dup_debug_fd(const char *path);
size_t klog_build_line(const log_channel_t *ch, int cat, int level, const struct timespec *ts, const char *msg, char *out, size_t n);
void klog_channel_emit(log_channel_t *ch, int cat, int level, const struct timespec *ts, const char *msg);
void klog_record(log_runtime_t *rt, int cat, int level, const struct timespec *ts, const char *msg);
void klog_batch_add(klog_batch_t *b, log_channel_t *ch, int cat, int level, const struct timespec *ts, const char *msg);
void klog_batch_flush(klog_batch_t *b, log_channel_t *ch);
const char *bind_error_hint(int err, int port);
int parse_cli_port_arg(const char *val, int *port_out);
const char *find_configured_domain(const char *arg, char *out_buf, size_t out_size);
void write_query_log(worker_ctx_t *ctx, const void *client_addr, socklen_t addr_len,
                     const char *qname, uint16_t qclass, uint16_t qtype,
                     const qlog_query_t *q, uint8_t protocol, uint32_t max_qps);
void *control_thread_func(void *arg);
/* Review of 2026-12-11, R2-2: the most control connections open at once (every state, a parked reload too: twice CTRL_PARK_MAX, so that the parked
 * reloads leave room for other commands; a compiled bound as CTRL_PARK_MAX is).  A connection beyond it is closed at once, so the control socket can
 * take no more of the process's descriptors (RLIMIT_NOFILE, shared with the TCP clients, the broker and the loader) than this */
#define CTRL_CLIENTS_MAX 64
void control_listen_pause(int kq, int err);   /* (dns_control.c; the control thread only) */
void *response_logger_thread_func(void *arg);
void *query_logger_thread_func(void *arg);
bool init_async_io_pool(void);
/* the event ring of a thread that is on the query path and no worker (0 to ASYNC_IO_POOL_SIZE - 1: async I/O, then UPDATE_THREADS_MAX for the updates): made before the thread, false: no memory; and
 * the calling thread's log lines go there from here on */
bool async_ev_ring_make(int i);
void async_ev_ring_use(int i);
int open_router_udp_sockets(server_config_t *cfg, int out_fds[MAX_BIND_ADDRS], bool out_is_wildcard[MAX_BIND_ADDRS], router_src_t out_src[MAX_BIND_ADDRS]);
int open_router_udp_sockets_given(server_config_t *cfg, int n_given, int *listeners, int out_fds[MAX_BIND_ADDRS], bool out_is_wildcard[MAX_BIND_ADDRS], router_src_t out_src[MAX_BIND_ADDRS]);
int open_notify_only_sockets(const server_config_t *cfg, int n, int out_fds[MAX_BIND_ADDRS], bool out_is_wildcard[MAX_BIND_ADDRS], router_src_t out_src[MAX_BIND_ADDRS]);
bool router_src_from_sockaddr(const struct sockaddr_storage *ss, router_src_t *out);

/* ---- 0.7 B3 phase 2: udp-receive backend (decision Q2) ----
 * The manager makes, before the Backend and the routers are forked, one SO_REUSEPORT_LB UDP socket per (worker, listen address): g_be_udp_fds[w][a],
 * a < g_be_udp_count (0: udp-receive frontend, the routers read the queries as before).  The Backend limits its descriptors to CAP_RECV + CAP_EVENT
 * (worker w reads its own row, and one batch of a busy worker's row when it is idle (0.7 work stealing), receive only: it never sends UDP, Rule 2); a router keeps the rows of the workers whose replies come to it
 * (be_udp_reply_router()), limited to CAP_SEND + CAP_CONNECT (sendmsg with a destination) + CAP_GETSOCKNAME, and never reads them.  The replies take
 * the Backend->Frontend IPC as before: sock_fd_idx a < g_be_udp_count names the address, and the router sends on its descriptor of that worker's
 * socket (router_reply_fd()), so the reply leaves from the socket and the address the query came to. */
#define BE_UDP_SOCKETS_MAX 4096              /* worker-threads x listen addresses: more is refused at start-up (be_udp_budget()) */
#define WORKER_UDP_UDATA 4096                /* kevent udata of the worker's UDP socket a: WORKER_UDP_UDATA + a (never a TCP context pointer) */
extern int g_be_udp_count;
extern int g_be_udp_fds[KARIDNS_WORKER_THREADS_MAX][MAX_BIND_ADDRS];
extern bool g_be_udp_wild[MAX_BIND_ADDRS];
extern router_src_t g_be_udp_src[MAX_BIND_ADDRS];
enum { UDP_RX_OK = 0, UDP_RX_TRUNC = 1, UDP_RX_SHORT = 2 };
int udp_ipc_from_recv(udp_ipc_t *msg, const struct msghdr *mh, size_t len, int32_t sock_idx, bool want_dst, const router_src_t *bound_src);
int router_reply_fd(int worker_idx, int32_t sock_idx, const int *local_fds, int num_local);
int be_udp_reply_router(int worker, int routers);
/* 0.7 router fairness (run_frontend_router()): a router reads at most ROUTER_FAIR_BATCHES batches from one worker's reply queue, or from one of its own
 * UDP sockets (udp-receive frontend), per turn of its event loop; a queue cut short is remembered (its descriptor is EV_CLEAR: data left raises no new
 * event) and read again, round the queues, after the turn's events, and the next kevent() does not block while one is remembered.  Index: the
 * kevent udata (a socket < MAX_BIND_ADDRS, worker w's queue MAX_BIND_ADDRS + w).  On the router's stack: no allocation */
#define ROUTER_FAIR_BATCHES 4
#define ROUTER_FAIR_N (MAX_BIND_ADDRS + KARIDNS_WORKER_THREADS_MAX)
typedef struct {
  uint32_t turn;                     /* the turn of the event loop (router_fair_turn()) */
  int lim;                           /* the indexes in use: MAX_BIND_ADDRS + the workers */
  int cur;                           /* where the next round of remembered queues starts */
  int npend;                         /* the queues remembered */
  bool pend[ROUTER_FAIR_N];          /* cut short with data left */
  uint32_t served[ROUTER_FAIR_N];    /* the turn it was last read in */
} router_fair_t;
void router_fair_init(router_fair_t *rf, int workers);
bool router_fair_turn(router_fair_t *rf);                 /* a new turn: true = a queue is remembered (kevent() must not block) */
void router_fair_take(router_fair_t *rf, uintptr_t ud);   /* queue ud is read in this turn (an event, or router_fair_next()) */
void router_fair_cut(router_fair_t *rf, uintptr_t ud);    /* ... and was cut short after ROUTER_FAIR_BATCHES with data left */
int router_fair_next(router_fair_t *rf);                  /* a remembered queue not read in this turn yet (round the queues), or -1 */
bool be_udp_budget(int workers, int addrs, int routers, long long nofile, char *err, size_t errlen);
bool open_backend_udp_sockets(server_config_t *cfg, int num_workers, char *err, size_t errlen);
void be_udp_close_all(void);
int worker_udp_rx(udp_pass_t *pass, int fd, int sock_idx, int reply_fd);
/* ---- 0.7 work stealing (udp-receive backend, 2 or more workers) ----
 * The kernel gives each client flow to one worker's socket by a hash, so with few flows one worker's socket overflows while others idle.  An idle
 * worker then reads one batch from a busy worker's socket (the Backend's threads hold every worker's receive-only descriptor already: nothing is
 * handed over) and answers it as its own: on its own pair to its own router, which sends it on its own socket of the same listen address (every
 * socket of an address has the same local address and port: RFC 1035 section 4.2.1 holds).  A worker is busy on an address after a second full
 * batch in one wake (32 or more were queued), not busy when a batch comes back short.  The router is not changed. */
#define STEAL_POLL_US 100u                   /* a warm thief looks again after this while some worker is busy */
#define STEAL_LINGER_POLLS 5                 /* ... and for this many looks after the last busy one, then sleeps until woken */
#define TCP_REST_IDENT 0x74637072u           /* "tcpr": EVFILT_USER on a worker's kqueue (an async I/O thread gives it a connection whose client does not read) */
#define STEAL_WAKE_IDENT 0x7374656cu         /* "stel": EVFILT_USER on a sleeping worker's kqueue (a worker became busy) */
enum { STEAL_BLOCK = 0, STEAL_WARM = 1, STEAL_NOW = 2, STEAL_ADMIT = 3 };   /* how the next kevent() waits (steal_thief_step(); STEAL_ADMIT: the thief's own
                                                                             * replies wait for its router, or only paused sockets it may not read
                                                                             * are busy: it looks again after IPC_REPLY_PAUSE_US) */
#define STEAL_ADMIT_CLOSED (-1)            /* worker_udp_steal(): this worker's replies wait for its router (its admission, or its reply budget for a
                                            * paused socket), nothing read; steal_thief_step() then waits as STEAL_ADMIT */
#define STEAL_PICK_PAUSED (-2)             /* steal_pick(): workers are busy, but only on paused sockets this worker may not read */
typedef struct { int linger; } steal_thief_t;
void steal_setup(int workers);               /* the Backend before the workers start: on with udp-receive backend and 2 or more workers */
bool steal_on(void);
void steal_register(int w, int kq);          /* the worker's kqueue, for the wake-up (-1: none, at the worker's exit) */
#ifdef KARIDNS_UNIT_TEST
void steal_owner_reset(int w);               /* (unit tests) worker w's busy, paused and clock marks cleared */
#endif
int steal_owner_orphan(int w);               /* a worker that gave up its kqueue: every address busy (not paused) for good, so the others read its sockets */
void steal_paused_note(int w, int a, uint32_t from);   /* the owner: its socket a paused by the admission, stale clock from (0: no longer paused) */
void steal_emptied_take(int w, int a, admit_src_t *s);   /* the owner before its batches of socket a: a thief's later empty read counts as its own */
void steal_clock_note(int w, int a, uint32_t c);   /* 0.7 #402: the owner: the stale clock of the backlog of its socket a it reads now (0: none), for the thieves (park_left_ms()) */
int steal_owner_note(int w, int a, int full_batches, bool drained);   /* the owner after a batch of its socket a; returns the workers woken (0 or 1) */
int steal_pick(int self, int *addr);         /* a busy worker other than self and its busy address, or -1 (none busy), or STEAL_PICK_PAUSED */
bool steal_may_sleep(int self);              /* before a kevent() without a timeout: false = a worker is busy, do not sleep */
void steal_awake(int self);                  /* after the kevent() */
int steal_thief_step(steal_thief_t *t, int self, int got);   /* after a steal round that read `got` datagrams (STEAL_ADMIT_CLOSED: none it may read): STEAL_* */
int worker_udp_steal(udp_pass_t *pass, int victim, int a, int reply_fd);   /* one batch of worker victim's socket a: the datagrams read (STEAL_ADMIT_CLOSED) */
uint64_t steal_stolen(int w);                /* the queries worker w ran from other workers' sockets (ipcworker.<w>.stolen) */
uint64_t steal_lent(int w);                  /* the queries other workers ran from worker w's sockets (ipcworker.<w>.lent) */
void setup_udp_socket_buffers(int fd, int desired_rcv, int desired_snd);
void apply_tcp_mss(int fd, tcp_stream_ctx_t *c, int mss);
void tcp_hold(tcp_stream_ctx_t *c, bool on);
tcp_sockopts_t xfr_tcp_sockopts(const server_config_t *cfg, const zone_config_t *zcfg);
void apply_zone_tcp_opts(int fd, tcp_stream_ctx_t *c, const zone_config_t *zcfg);

#define ASYNC_IO_POOL_SIZE 16
#define UPDATE_THREADS_MAX 4     /* dns_update_queue.h */
#define ASYNC_IO_QUEUE_CAPACITY 4096
_Static_assert(KARIDNS_PROGRAM_MAX_WAITING_MAX <= ASYNC_IO_POOL_SIZE, "program-max-waiting must not exceed the asynchronous threads");

typedef struct {
  bool is_tcp;
  bool is_tls, pad;   /* a message of DNS over TLS (is_tcp too), and its request had the Padding option (edns_resp_transport()) */
  int active_fd; // For UDP, IPC socket to frontend
  int client_fd; // For TCP, client socket
  union {
    udp_ipc_t ipc_hdr;            /* UDP */
    struct tls_late *tls;         /* DNS over TLS: where the answer goes (dns_tls_msg.h) */
  };
  uint8_t *req_buf;
  size_t req_buf_cap;
  size_t req_len;
  char client_ip[INET6_ADDRSTRLEN];
  int client_port;
  struct sockaddr_storage client_addr;
  socklen_t client_len;
  struct sockaddr_storage server_addr;
  socklen_t server_len;
  bool has_server_addr;
  char qname[DNS_NAME_TEXT_SIZE];
  uint16_t qtype;
  uint16_t qclass;
  bool has_edns;
  bool dnssec_ok;
  size_t question_end;
  zone_db_snapshot_t *snap;
  uint32_t tcp_send_limit_ms;   /* TCP: how long the answer has to leave (tcp-idle-timeout of the worker, S-1) */
  /* 0.7 (#402): the zone's budget (program-timeout / forward-timeout) ends at deadline_ms (monotonic_ms(), counted from when the worker read the query;
   * 0: no budget, a task of a test); UDP: the reply goes on router rf's queue of worker rw (-1: not known), whose waiting async replies are counted
   * (dns_server_core.c async_io_admit()) */
  int64_t deadline_ms;
  int16_t rf, rw;
  int16_t tcp_w;                /* TCP: the worker that sends what the client does not take at once (tcp_rest_give()) */
  struct update_place *update;  /* a dynamic update and its place in the queue; nothing else of the task is set (MSG_UPDATE) */
} async_io_task_t;
/* 0.7 (#402): why a program / forward query is not run (dns_server_core.c async_io_admit()) */
enum { ASYNC_ADMIT_OK = 0, ASYNC_ADMIT_LATE, ASYNC_ADMIT_BEHIND, ASYNC_ADMIT_FULL, ASYNC_ADMIT_CAP };
#define ASYNC_MIN_CALL_MS 100   /* the least of its budget a program / forward query must have left to be run (why 100: dns_server_core.c) */

typedef struct {
  async_io_task_t queue[ASYNC_IO_QUEUE_CAPACITY];
  size_t head;
  size_t tail;
  size_t count;
  pthread_mutex_t lock;
  pthread_cond_t cond_not_empty;
  pthread_t threads[ASYNC_IO_POOL_SIZE];
  bool running;
} async_io_pool_t;

extern async_io_pool_t g_async_io_pool;

/* D-13 / O-05: 設定の再読み込みの結果。karictl reload / reconfig の応答に使う */
typedef enum {
  CONFIG_RELOAD_OK = 0,
  CONFIG_RELOAD_ZONE_ERRORS, /* 設定は反映した。zones_failed 個のゾーンが読み込めなかった */
  CONFIG_RELOAD_READ_ERROR,  /* 設定ファイルを読めない。反映していない */
  CONFIG_RELOAD_PARSE_ERROR, /* 設定の誤り。反映していない */
  CONFIG_RELOAD_REJECTED,    /* 設定は正しいが適用できない (detail に理由)。反映していない */
  CONFIG_RELOAD_POSTPONED    /* 前の設定の読み手が残っている。制御スレッドが後で再試行する */
} config_reload_status_t;

typedef struct {
  config_reload_status_t status;
  int zones_failed;
  char detail[384];         /* 失敗したゾーン名、または拒否の理由 */
  char restart_needed[192]; /* O-09: 変わったが再起動まで反映されない設定 ("port, bind-address") */
  int tls_refused;          /* 0.8 A3: tls statements whose certificate or settings were refused; -1: not known yet, -2: karidns-tls does not run (tls_reload_wait()) */
} config_reload_result_t;
int format_reload_reply(const config_reload_result_t *r, const char *ok_text, char *buf, size_t sz);

/* ---- 0.7: the queries and replies that are lost between the Frontend routers and the Backend workers (dns_server_core.c) ----
 * Every place where one of them is dropped counts it (ipcd_add()), so that "sent = answered + counted drops" holds and a query that was lost
 * is never lost without a trace.  The routers are processes of their own: the counters are in an anonymous shared mapping made before the
 * fork, one slot per router and one for the Backend, relaxed atomic adds, no lock.  `karictl ipcstats` (and `karictl stats`) show the sums.
 * The pairs *_FULL / *_ERR are adjacent: sendmmsg_skip_failed() is given the first of a pair. */
typedef enum {
  IPCD_RTW_SPILLED,     /* queries that the worker chosen for a batch could not take (its queue full) and another worker took */
  IPCD_RTW_FULL,        /* queries dropped by a router: every worker's queue was full (one round) */
  IPCD_RTW_ERR,         /* queries dropped by a router: the send failed for another reason (EMSGSIZE, ...) */
  IPCD_RRX_TRUNC,       /* router: datagrams larger than the receive buffer (MSG_TRUNC) */
  IPCD_RRX_SHORT,       /* router: datagrams shorter than a DNS header */
  IPCD_RREP_SHORT,      /* router: replies of a worker shorter than the IPC header */
  IPCD_RREP_BADLEN,     /* router: replies of a worker whose payload_len does not fit the message */
  IPCD_RREP_BADSOCK,    /* router: replies of a worker for a socket index that does not exist */
  IPCD_RCLI_FULL,       /* router: replies the client socket refused (send buffer full) */
  IPCD_RCLI_ERR,        /* router: replies the client socket refused for another reason */
  IPCD_WRX_SHORT,       /* worker: messages of a router shorter than the IPC header */
  IPCD_WRX_BADLEN,      /* worker: messages whose payload_len does not fit, or is shorter than a DNS header */
  IPCD_WREP_FULL,       /* worker: replies the IPC to the router refused (queue full) */
  IPCD_WREP_ERR,        /* worker: replies the IPC refused for another reason */
  IPCD_WASYNC_FULL,     /* worker: queries dropped because the queue of the asynchronous resolution threads (program and forward zones) was full, or the query could not be copied */
  IPCD_WURX_TRUNC,      /* worker (udp-receive backend): datagrams of its own UDP socket larger than the receive buffer (MSG_TRUNC) */
  IPCD_WURX_SHORT,      /* worker (udp-receive backend): datagrams of its own UDP socket shorter than a DNS header */
  IPCD_RREP_CUT,        /* router (B3 phase 3): datagrams of a worker whose frames it stopped reading at a bad frame that was not the first (the bad frame is counted by RREP_SHORT / RREP_BADLEN; the replies behind it are lost, their number unknown: not in ipc.dropped.total) */
  IPCD_RCLI_RETRIED,    /* router (B3 phase 3): replies the client socket refused for a moment (ENOBUFS / EAGAIN) and took when sent again (router_send_clients()): not a loss, not in ipc.dropped.total */
  IPCD_WREP_RETRIED,    /* worker (0.7): replies the queue to the router refused for a moment (full) and took when sent again after a wait (ipc_reply_flush()): not a loss, not in ipc.dropped.total */
  IPCD_WADMIT_PAUSED,   /* worker (0.7, reply admission): the times a worker stopped reading queries because its replies waited REPLY_ADMIT_MS (200) or more for the router (reply_admit()): not a loss */
  IPCD_WADMIT_PAUSED_MS,/* worker (0.7, reply admission): the milliseconds it did not read (summed over the workers): not a loss */
  IPCD_WADMIT_STALE,    /* worker (0.7, reply admission): queries read and not answered because they waited QUERY_ADMIT_MS (500) or more in the socket while it was not read (admit_stale_drop()) */
  IPCD_WASYNC_LATE,     /* worker (0.7 #402): program / forward zone queries dropped unanswered because their zone's budget (program-timeout / forward-timeout, from when the worker read them) could not be kept: the queue of the asynchronous threads predicted too long a wait, or less than ASYNC_MIN_CALL_MS was left when a thread took the query (async_io_admit()) */
  IPCD_WASYNC_BEHIND,   /* worker (0.7 #402): program / forward zone queries dropped unanswered because the async replies already waiting in the queue to the router were REPLY_ADMIT_MS (200) old (async_io_admit()): more would hold the normal zones' answers behind them */
  IPCD_WASYNC_CAP,      /* worker (0.8 A2): program zone queries dropped unanswered because program-max-waiting queries were already holding or waiting for that plugin (dispatch_to_program_zone()); the plugin answers one at a time.  Per plugin: karictl plugins */
  IPCD_WNOTIFY_ANSWER,  /* worker (0.8): answers to NOTIFYs that the queue to the control thread refused (notify_answer_pass()): the NOTIFY is sent again; not in ipc.dropped.total */
  IPCD_RNOTIFY,         /* router (0.8): NOTIFYs that a socket refused (notify_send_note()): sent again; not in ipc.dropped.total */
  IPCD_COUNT
} ipcd_t;
typedef struct {
  alignas(64) _Atomic uint64_t c[IPCD_COUNT];
  _Atomic uint64_t routed;   /* router slots: the queries the router read from its UDP sockets and handed to the workers (not a loss: shown as ipcrouter.<r>.queries) */
} ipcd_slot_t;
#define IPCD_BACKEND_SLOT KARIDNS_ROUTER_THREADS_MAX   /* the slots below it are the routers' */
void ipcd_add(ipcd_t c, uint64_t n);
void ipcd_routed_add(uint64_t n);
uint64_t ipcd_routed(int slot);
void ipcd_wrecv_add(int worker, uint64_t n);   /* udp-receive backend: the queries worker `worker` read from its own UDP sockets (one writer per slot) */
uint64_t ipcd_wrecv(int worker);
uint64_t ipcd_total(ipcd_t c);
/* 0.7: the reply-admission counters of each worker (ipcworker.<w>.<name>), counted beside the totals above (ipcd_add()): the worker whose thread
 * paused / dropped; async: the worker whose queue the async reply would use (async_io_task_t.rw; -1, a TCP query: not counted per worker) */
typedef enum {
  IPCW_ADMIT_PAUSED,      /* ipcworker.<w>.admit_paused: IPCD_WADMIT_PAUSED */
  IPCW_ADMIT_PAUSED_MS,   /* ipcworker.<w>.admit_paused_ms: IPCD_WADMIT_PAUSED_MS */
  IPCW_ADMIT_STALE,       /* ipcworker.<w>.admit_dropped_stale: IPCD_WADMIT_STALE (a thief's read of a paused socket counts for the thief) */
  IPCW_ASYNC_DROPPED,     /* ipcworker.<w>.async_dropped: IPCD_WASYNC_LATE + IPCD_WASYNC_BEHIND */
  IPCW_REPLY_FULL,        /* ipcworker.<w>.reply_dropped_full: IPCD_WREP_FULL (an async thread's reply: the worker of its task) */
  IPCW_COUNT
} ipcw_t;
void ipcw_add(int worker, ipcw_t c, uint64_t n);
uint64_t ipcw_get(int worker, ipcw_t c);
size_t ipcd_format(char *buf, size_t cap);
bool ipcd_is_loss(ipcd_t c);   /* a counter that ipc.dropped.total adds up */
enum { SOCKBUF_IPC = 0, SOCKBUF_UDP = 1 };   /* sockbuf_note(): the queues between the routers and the workers, the UDP sockets of the routers */
/* dns_server_core.c log_rl_ok(): a log line about what comes at the rate of the packets, at most one a second per thread */
typedef struct { time_t last; unsigned long held; } log_rl_t;

/* 0.8 R4-B: what dns_server_core.c and dns_control.c (the control thread, moved out of the core) both use.  The globals were file-local
 * (g_cli_port_override, g_manager_pid, g_host_status_info) or declared for the unit tests only; udp_buf_name() and tcp_buf_name() were static. */
extern const char *g_config_path;
extern int g_cli_port_override;
extern pid_t g_manager_pid;   /* the manager that forked the Backend: only a SIGHUP it forwards reloads (P5) */
extern _Atomic bool g_control_signals_ready;
extern bool g_auxlog_ready;
extern int g_broker_sock;
extern int g_num_workers;
extern int g_num_frontend_routers;
extern int g_ipc_fds[KARIDNS_ROUTER_THREADS_MAX][KARIDNS_WORKER_THREADS_MAX][2];
extern size_t g_ipc_pack_max;
bool log_rl_ok(log_rl_t *rl, unsigned long n, unsigned long *held);
typedef struct {
  struct utsname un;
  int ncpus;
} host_status_info_t;
extern host_status_info_t g_host_status_info;   /* D-12: what karictl status returns about the host (taken before the sandbox) */
const char *udp_buf_name(const server_config_t *cfg, bool send);
const char *tcp_buf_name(const server_config_t *cfg, bool send);
void apply_tcp_listen_opts(int fd, const server_config_t *cfg, bool verbose);
#ifdef KARIDNS_TEST_EVICT
extern _Atomic uint32_t g_test_xfr_delay_ms;   /* TEST ONLY: set by karictl xfr-delay (the control thread), read by the TCP zone transfer dispatch */
extern _Atomic int g_test_xfr_fail;            /* TEST ONLY: set by karictl xfr-fail */
#endif

#ifdef KARIDNS_UNIT_TEST
extern pid_t g_broker_pid;
bool start_connect_broker(void);
extern pid_t g_supervisor_pid;
extern int g_pid_fd;
extern char g_pid_file_path[1024];
extern volatile sig_atomic_t g_supervisor_should_exit;
extern volatile sig_atomic_t g_supervisor_got_sighup;
extern _Atomic int g_backend_should_exit;

void tcp_rest_keep(tcp_stream_ctx_t *c, const uint8_t *msg, size_t len, size_t sent, bool close_after, uint32_t limit_ms);
int tcp_rest_send(tcp_stream_ctx_t *c);
void tcp_rest_register(int w, int kq);
bool tcp_rest_give(int w, int fd, const uint8_t *msg, size_t len, size_t sent, uint32_t limit_ms);
void tcp_rest_take(int w, int kq, bool last);
struct update_place;
void tcp_update_answer(struct update_place *p, uint8_t *full, int len, bool keep);
void udp_update_answer(struct update_place *p, uint8_t *full, int len, bool keep);
int async_io_admit(const async_io_task_t *t, int64_t now_ms, size_t queued);
void async_seen_sent(int f, int w, uint32_t s);
uint32_t async_seen_age(int f, int w, uint32_t now);
void async_svc_note(uint32_t ms);
extern _Atomic uint32_t g_async_svc_ms;
void *async_io_worker_func(void *arg);
config_reload_result_t reload_all_zones(void);
config_reload_result_t perform_config_reload(void);
config_reload_result_t perform_config_reload_ext(bool skip_unchanged);
int reload_readers_wait_ms(const server_config_t *cfg);   /* 0.7: how long an explicit reload waits for the readers of the configuration before */
int usable_cpu_count(void);   /* 0.7: the CPUs the process may run on (its affinity mask) */
void plan_threads(int cpus, uint32_t opt_routers, uint32_t opt_workers, int *routers, int *workers);   /* 0.7: routers and workers for the CPUs and router-threads / worker-threads */
void collect_restart_only_changes(const server_config_t *o, const server_config_t *n, char *buf, size_t sz);
int reload_previous_readers_wait_ms(void);              /* (the larger of the active and the standby configuration's, while the standby is not reaped) */
void escape_qname_for_log(const char *src, char *dst, size_t dst_size);
void write_query_log(worker_ctx_t *ctx, const void *client_addr, socklen_t addr_len,
                     const char *qname, uint16_t qclass, uint16_t qtype,
                     const qlog_query_t *q, uint8_t protocol,
                     uint32_t max_qps);
void fill_observatory_snapshot(const zone_db_entry_t *e, server_config_t *cfg,
                               zone_observatory_snapshot_t *out);
const char *find_configured_domain(const char *arg, char *out_buf, size_t out_size);
void setup_udp_socket_buffers(int fd, int desired_rcv, int desired_snd);
void backend_sig_handler(int sig, siginfo_t *si, void *uc);
void supervisor_sig_handler(int sig);
void cleanup_pid_file(void);
int manager_child_slot(pid_t pid, pid_t backend_pid, const pid_t *router_pids, int nrouters, char *kid, size_t cap);
void crash_record_dir(const char *directory, const char *pid_file, char *buf, size_t cap);
void save_crash_record(const crash_slot_t *rec, crec_state_t st, const char *kid, int status, int dirfd, const char *dir);
bool control_socket_in_use(const char *path);
bool ctl_bound_set(int dir_fd, const char *name);
void ctl_bound_unlink(void);
void ctl_bound_forget(void);
bool dir_is_below(const char *dir, const struct stat *anc);
bool startup_dir_shared_with_log(const char *path, const char *what);
bool daemonize(void);
void setup_ipc_tables(int num_workers);
int sendmmsg_skip_failed(int fd, struct mmsghdr *msgs, int n, const char *path, bool is_ipc, ipcd_t first);
int ipc_send_spill(int (*fds)[2], int nw, int *rr, struct mmsghdr *msgs, int n);
int ipc_reply_flush(int fd, struct iovec *iov, int n);
extern long g_ipc_reply_budget_us;
extern ssize_t (*g_ipc_sendmsg_fn)(int, const struct msghdr *, int);
extern bool g_reply_admit;
extern _Atomic uint32_t g_test_now_ms;   /* (admit_now_ms() returns it while it is not 0) */
extern _Atomic int g_test_async_tcp_res_fail_at, g_test_async_tcp_res_allocs, g_test_async_tcp_res_live;   /* (async_tcp_res_alloc(): fail buffer number N / count them) */
uint32_t admit_now_ms(void);
uint32_t reply_age_ms(reply_age_t *a, uint32_t seen, uint64_t seqv, uint32_t now);
bool reply_stamp_later(uint32_t cur, uint32_t sent_ms, uint32_t now);
void reply_seen_publish(int f, int w, uint32_t sent_ms);
extern _Thread_local bool t_reply_seq_on;
extern _Thread_local int t_ipcw_worker;
reply_age_t *reply_age_of(int fd);
bool reply_seq_later(uint32_t cur, uint32_t s);
uint32_t reply_seq_next(uint32_t s);
void reply_seq_publish(int f, int w, uint32_t seq, uint32_t ms);
uint32_t reply_seq_depth(const reply_age_t *a, uint32_t seen);
uint32_t reply_depth_wait(reply_age_t *a, int f, int w, uint32_t now);
uint64_t reply_seq_seen(int f, int w);   /* (the entry the router published: tests) */
uint64_t steal_paused_mask(int w, int a, uint32_t *from);   /* (worker w's paused mask and the stale clock of its address a: tests) */
uint32_t steal_clock_get(int w, int a);   /* (the clock of steal_clock_note(): tests) */
int64_t park_left_ms(const udp_pass_t *w, int64_t now, int64_t *budget);   /* (0.7 #402: the wait of a query that parks now, and its budget: tests) */
extern void (*g_test_steal_stale_hook)(int self);           /* (worker_udp_steal(): between a thief's stale decision and its read) */
bool reply_admit(udp_pass_t *pass, int fd, int f);
bool admit_src_take(udp_pass_t *pass, admit_src_t *s, int reply_fd, int f, int in_fd);
extern int g_worker_rx_turn;
void worker_ipc_rx(udp_pass_t *pass, int active_fd);
int worker_admit_resume(udp_pass_t *pass, int be_reply_fd);
size_t auxlog_rec_cap(void);
int router_send_clients(int fd, struct mmsghdr *msgs, int n, bool *stuck);
extern long g_router_tx_budget_us;
extern ssize_t (*g_sendmmsg_fn)(int, struct mmsghdr *, size_t, int);
void ipcd_set_self(int slot);
void ipcd_init(void);
unsigned long sockbuf_limit_for(unsigned long maxsockbuf);
unsigned long sockbuf_maxsockbuf_for(unsigned long size);
long long sockbuf_maxsockbuf(void);
int sockbuf_set(int fd, int opt, int want, int *err);
void sockbuf_note(int kind, int dir, int asked, int got);
void run_frontend_router(pid_t backend_pid, int router_id);
void *worker_thread_func(void *arg);
#endif


extern int g_control_sock;
extern time_t g_boot_time;
extern time_t g_last_configured_time;
extern _Atomic int g_tcp_clients;
extern _Atomic int g_tcp_high_water;
extern _Atomic int g_bound_workers;
extern _Atomic int g_worker_start_failures;
/* What the thread for DNS over TLS (dns_tls_msg.c) needs of the workers' and the asynchronous threads' side */
void qlog_event_sink(void *vctx, int cat, int level, const char *client_ip, int client_port, const char *msg);
int enqueue_async_io_task(const async_io_task_t *task);   /* ASYNC_ADMIT_OK: queued */
void async_drop_note(int why, int worker);
extern _Atomic bool g_frontend_alive;
extern _Atomic bool g_privilege_drop_complete;
/* Backend の通常の終了 (dnstap の STOP/FINISH の後に _exit)。O-03 / O-15 */
__attribute__((noreturn)) void backend_shutdown(int code);
void backend_note_stop(void);
bool backend_is_to_stop(void);
extern _Atomic bool g_qlog_circuit_broken;
void qlog_count_skipped(worker_ctx_t *ctx, uint32_t max_qps);
/* true: the query log is suspended (a ring was 80 % full), and the query is counted as missing from it.  Asked before write_query_log(), so that a worker in
 * overload does no more than this for the log; a query is counted once, here or there */
static inline bool qlog_suspended(worker_ctx_t *ctx, uint32_t max_qps) {
  if (__builtin_expect(!atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed), 1)) return false;
  qlog_count_skipped(ctx, max_qps);
  return true;
}
extern resp_log_entry_t g_resp_log_ring[RESP_LOG_RING_SIZE];
extern _Atomic uint64_t g_resp_log_tail;
extern _Atomic uint64_t g_resp_log_head;
#ifdef KARIDNS_UNIT_TEST
/* true: the logger threads and the control thread return (the unit tests stop them with it instead of pthread_cancel(), which TSan does not support) */
extern _Atomic bool g_test_threads_stop;
#define TEST_THREADS_STOPPING() atomic_load_explicit(&g_test_threads_stop, memory_order_acquire)
#else
#define TEST_THREADS_STOPPING() false
#endif

#endif /* DNS_SERVER_INTERNAL_H */
