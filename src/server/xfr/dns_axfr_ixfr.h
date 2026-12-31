#ifndef DNS_AXFR_IXFR_H
#define DNS_AXFR_IXFR_H

#include "dns_peer.h"
#include "dns_server_internal.h"
#include "dns_tsig_acl.h"

#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>

/* axfr_bg_thread_func は detached スレッドとして動作するため、
 * 引数 ctx 以外のヒープ・スタック構造体へのアクセスを避け、
 * tsig_key_t など呼び出し元のメモリを直接参照しないように
 * ポインタ参照を一切排除する。*/
/* One primary a secondary zone is refreshed from (batch 4: the refresh asks the primaries in order, BIND 9.20 zone.c refresh_callback()).
 * The key is copied by value (no pointer into the configuration). */
#define XFR_PRIMARIES_MAX 32
typedef struct {
  char ip[64];
  int port;
  peer_via_t via;
  bool has_tsig;
  char tsig_name[256];
  char tsig_algorithm[64];
  uint8_t tsig_secret_decoded[256];
  size_t tsig_secret_decoded_len;
  bool has_src;      /* the local address of the connection (the server statement's transfer-source, else the primaries source, else transfer-source), allowed at start-up only */
  uint8_t src[16];
  /* batch 5: what the `server` statement that covers this primary says about the requests to it.  Only what the statement wrote is set; a
   * zeroed primary (a unit test, a primary with no statement) asks as the zone says: IXFR, EXPIRE and EDNS. */
  uint8_t srv_request_ixfr, srv_request_expire;   /* request-ixfr / request-expire of the server statement: 0 = not written (the zone's eff applies), 1 = yes, 2 = no */
  uint8_t srv_ixfr_missing_axfr;                  /* ixfr-missing-record of the server statement: 0 = not written, 1 = axfr, 2 = ignore */
  bool per_ns_set;           /* `transfers` of the server statement (BIND dns_peer_gettransfers()) replaces transfers-per-ns for this primary */
  uint32_t per_ns;
  bool no_edns;              /* `edns no`: the requests carry no OPT (so neither EXPIRE nor the Extended AXFR option) */
  bool request_nsid;         /* `request-nsid yes`: an empty NSID option (RFC 5001) in the OPT */
  uint8_t edns_version;      /* `edns-version` */
  uint16_t edns_udp_size;    /* `edns-udp-size` (0 = the default 4096) */
} xfr_primary_t;

typedef struct {
  char domain[256];
  zone_db_entry_t *entry;
  zone_db_snapshot_t *snap;
  int nprim;
  xfr_primary_t prim[XFR_PRIMARIES_MAX];
  /* マスターへの TCP 接続に使う zone-tcp-* / tcp-* (xfr_tcp_sockopts()) */
  tcp_sockopts_t tcp_opts;
  /* I2: the most RRs and message octets one transfer of this zone may bring (max-zone-records / max-zone-bytes of the
   * zone, else of options; xfr_zone_limits()).  0 = no limit. */
  uint64_t max_records;
  uint64_t max_bytes;
  bool has_eff;               /* eff is filled in (the scheduler does); a zeroed context (a unit test) asks for IXFR with EXPIRE and has no time limits */
  xfr_eff_t eff;              /* the transfer / timer options of the zone (xfr_opts_effective()); multi-master is applied only with several primaries */
  uint32_t per_ns_limit;      /* transfers-per-ns */
  /* 0.7.1: why the try at a primary failed (a constant text; NULL: no reason noted), for the one line of the refresh (xfr_log_failures()), and whether
   * it was only that the primary could not be reached: said at info, and at error only when every primary of the zone failed */
  const char *fail_why[XFR_PRIMARIES_MAX];
  bool fail_unreachable[XFR_PRIMARIES_MAX];
  uint64_t gen;               /* peer_conf_gen() of the configuration that the primaries come from */
  bool outdated;              /* another one came into force meanwhile: the primaries that were not asked yet are asked with that one, at the next tick */
  bool fail_tls[XFR_PRIMARIES_MAX];      /* a matter of TLS: said by peer_tls_refused(), once for all zones */
  char over[PEER_OVER_MAX];              /* of the last connection: peer_over() */
  uint8_t over_check;
} axfr_bg_ctx_t;

static inline bool ctx_request_ixfr(const axfr_bg_ctx_t *c, const xfr_primary_t *p) {
  return !c->has_eff || (p->srv_request_ixfr ? p->srv_request_ixfr == 1 : c->eff.request_ixfr);
}
static inline bool ctx_ixfr_missing_axfr(const axfr_bg_ctx_t *c, const xfr_primary_t *p) {
  return c->has_eff && (p->srv_ixfr_missing_axfr ? p->srv_ixfr_missing_axfr == 1 : c->eff.ixfr_missing_axfr);
}
static inline bool ctx_request_expire(const axfr_bg_ctx_t *c, const xfr_primary_t *p) {
  return !p->no_edns && (!c->has_eff || (p->srv_request_expire ? p->srv_request_expire == 1 : c->eff.request_expire));
}
/* BIND (zoneconf.c) looks at multi-master only when the zone has more than one primary */
static inline bool ctx_multi_master(const axfr_bg_ctx_t *c) { return c->has_eff && c->eff.multi_master && c->nprim > 1; }
/* The primaries a secondary zone is refreshed from (dns_server_core.c; declared here so that a unit test can look at what it builds: the order, the
 * port, the key by the precedence of peer_key_name()).  entry: the zone's entry, zcfg: its configuration (NULL for a catalog member), snap: the
 * snapshot that holds the catalog zone of a member (may be NULL: the primary copied into the member is used). */
void xfr_build_primaries(server_config_t *active, zone_db_snapshot_t *snap, const zone_db_entry_t *entry, const zone_config_t *zcfg,
                         axfr_bg_ctx_t *ctx);
/* `zonestatus` of a secondary with a primary over TLS: its primaries, how the last transfer was verified, and what is wrong with TLS now.  Lines, or nothing.  Read section held */
size_t xfr_tls_zonestatus(server_config_t *active, zone_db_snapshot_t *snap, zone_db_entry_t *entry, char *out, size_t cap);

/* ---- batch 4: the policy of the secondary side, kept free of sockets so that it can be tested ---- */

/* The result of one try at a primary (xfr_run_primaries()) */
enum { XFR_R_FAILED = -1, XFR_R_TRANSFERRED = 1, XFR_R_UPTODATE = 2, XFR_R_BEHIND = 3, XFR_R_DEFERRED = 4 };
typedef int (*xfr_try_fn)(void *arg, int idx);
typedef struct {
  int tried;            /* primaries asked */
  int transferred_idx;  /* index of the primary the zone came from, -1 = none */
  int uptodate, behind, failed, deferred;
  uint32_t later;       /* the deferred ones, a bit for each index */
} xfr_run_t;
_Static_assert(XFR_PRIMARIES_MAX <= 32, "xfr_run_t.later");
/* BIND's order: the primaries are asked one after the other from the first; a failure, an up-to-date answer, a primary that is behind and
 * a primary that cannot be asked now (the per-server quota) all go on to the next; a transfer ends the refresh. */
void xfr_run_primaries(int n, xfr_try_fn fn, void *arg, xfr_run_t *out);
/* transfers-per-ns: at most `limit` inbound transfers from one remote address at a time.  false = the quota is full (counts nothing). */
bool xfr_ns_acquire(const struct sockaddr_storage *a, uint32_t limit);
/* Is it full now?  ip: a text; not an address: false */
bool xfr_ns_full(const char *ip, uint32_t limit);
void xfr_ns_release(const struct sockaddr_storage *a);
/* transfers-in / transfers-out: a counter taken up to limit */
bool xfr_counter_acquire(_Atomic int *c, uint32_t limit);

/* batch 14, category xfer-out (BIND lib/ns/xfrout.c).  Why an outbound transfer request is not served, for the log.  qtype 251 is an IXFR, anything else an
 * AXFR; qclass is the request's QCLASS, which the lines name (BIND: the class of the view); `limit` is the transfers-out value for XD_QUOTA and the xfr_shape_t of dns_wire.h for XD_BAD_REQUEST (a request that is not shaped like an AXFR / IXFR request: FORMERR, RFC 5936 2.2.1 note e).  Called from the TCP worker (the record goes into its ring) and from the UDP IXFR path of the
 * query engine; the transfer thread logs the rest itself (started, ended, aborted, fallbacks).  Nothing is formatted unless a channel passes the message. */
/* XD_BAD_OPTION: an EDNS error of the request (FORMERR); `limit` is the edns_req_err_t of dns_wire.h */
enum { XD_ACL = 1, XD_NOZONE, XD_TSIG_FORMERR, XD_TSIG_NOTAUTH, XD_BADVERS, XD_QUOTA, XD_NO_THREAD, XD_NO_MEMORY, XD_UDP_AXFR, XD_BAD_REQUEST, XD_BAD_OPTION, XD_TLS_VERSION, XD_TLS_ALPN, XD_CHANNELS };
void xfr_log_denied(const char *client_ip, int client_port, const char *zone, uint16_t qclass, uint16_t qtype, int why, uint32_t limit);
/* The UDP IXFR of the query engine (RFC 1995 4.2): the client is up to date (BIND: "IXFR poll up to date", debug 1) or behind (the answer is the SOA with TC=1:
 * the transfer itself follows over TCP and is logged by the transfer thread). */
void xfr_log_udp_ixfr(const char *client_ip, int client_port, const char *zone, uint32_t client_serial, uint32_t serial, bool up_to_date, bool from_summary);
void xfr_counter_release(_Atomic int *c);
/* What became of the requests for a transfer that came over TCP ([0]) and over TLS ([1]), since the start (BIND: XfrReqDone, XfrRej).  DONE: the client got the zone, the differences or the one SOA
 * that says it is up to date; REJECTED: an error answer, whatever the reason; ABORTED: cut short.  A transfer over TLS counts under the transport of its connection. */
enum { XFR_OUT_DONE = 0, XFR_OUT_REJECTED, XFR_OUT_ABORTED, XFR_OUT_RESULTS };
extern _Atomic uint64_t g_xfr_out_total[2][XFR_OUT_RESULTS];
void xfr_out_count(uint8_t transport, int result);      /* transport: XFR_OVER_TCP, XFR_OVER_TLS */
extern _Atomic int g_xfr_in_active;    /* inbound transfers in progress (the threads of the secondary side) */
extern _Atomic int g_xfr_out_active;   /* outbound AXFR / IXFR in progress */
/* serial-query-rate / notify-rate: at most `rate` operations in a wall-clock second (BIND setrl() spaces them evenly; the control thread
 * wakes once a second, so the budget is per second).  true = the operation may run now (and has used one); false = the budget of this
 * second is spent, ask again at the next tick.  The control thread only, one limiter per kind. */
typedef struct { time_t sec; uint32_t used; } xfr_rl_t;
bool xfr_rl_take(xfr_rl_t *rl, uint32_t rate, time_t now);
bool xfr_rl_left(const xfr_rl_t *rl, uint32_t rate, time_t now);      /* would xfr_rl_take() say yes? */
/* Can one of the primaries of the zone be asked now?  Not one with `tls` that karidns-tls cannot be asked for, nor one that is at its transfers-per-ns.  Looked at before the refresh takes its share of
 * serial-query-rate: else the zones that have to wait would leave nothing for those that need not.  only: not 0: one of these (zone_x_t.xfr_later).  *tls: -1 at the start of a tick; it is kept that there is no way over TLS.  dns_server_core.c */
bool xfr_can_start(server_config_t *active, zone_db_snapshot_t *snap, const zone_db_entry_t *entry, const zone_config_t *zcfg, uint32_t only, int *tls);
/* max-transfer-time-in / max-transfer-idle-in: the longest the next read may wait, given the start-up deadline: min(idle, deadline - now), 0 when
 * the deadline has passed (idle 0 = no idle limit, deadline 0 = no total limit; the result 0 with no limit at all would mean "forever", so
 * *expired tells the two apart) */
uint32_t xfr_read_budget(time_t now, time_t deadline, uint32_t idle_secs, bool *expired);
/* The serial-behind test of a refresh (RFC 1982): the primary is behind when its serial is older than ours */
bool xfr_serial_behind(uint32_t ours, uint32_t theirs);

/* Where an outbound transfer goes: a TCP connection, or (over TLS) a channel to karidns-tls, whose functions are in dns_tls_msg.c.  Only the transfer thread calls them */
typedef struct {
  void (*limits)(void *ch, int64_t idle_ms, int64_t until);      /* the client takes nothing for so long; the end of the transfer (dns_mono_ms()); 0: no limit */
  const char *(*room)(void *ch, size_t len);                     /* waits for room only: the next send() of so many octets does not wait.  As send() */
  const char *(*send)(void *ch, const uint8_t *msg, size_t len); /* waits for room.  NULL: it is on its way; else why nothing goes out any more */
  void (*complete)(void *ch);                                    /* that was the last message: karidns-tls has them all, as the kernel has over TCP, and nothing is waited for */
  void (*gone)(void *ch);   /* the last call.  A transfer that was not complete is cut: the client sees the end of its connection (RFC 5936 §2.3) */
} xfr_out_ops_t;
typedef struct {
  uint8_t transport;        /* XFR_OVER_TCP, XFR_OVER_TLS */
  int fd;                   /* TCP: the client's connection; the transfer thread closes it */
  const xfr_out_ops_t *ops; /* TLS */
  void *ch;
} xfr_out_t;

typedef struct {
  xfr_out_t out;
  char client_ip[INET6_ADDRSTRLEN];
  int client_port;
  struct sockaddr_storage client_addr;
  socklen_t client_len;
  struct sockaddr_storage server_addr;
  socklen_t server_len;
  bool has_server_addr;
  char qname[DNS_NAME_TEXT_SIZE];
  uint16_t qclass;
  uint16_t qtype;
  bool has_edns;
  bool dnssec_ok;
  bool send_ede;            /* send-extended-errors when the request was taken: the thread's error answers before it reads the configuration */
  uint8_t req[BUFFER_SIZE];
  uint16_t req_len;
  bool has_tsig;
  char tsig_name[256];
  char tsig_algorithm[64];
  uint8_t tsig_secret_decoded[256];
  size_t tsig_secret_decoded_len;
  uint8_t tsig_mac[64]; /* >= EVP_MAX_MD_SIZE */
  size_t tsig_mac_len;
  zone_db_entry_t *entry;   /* held by the caller with xfr_entry_hold() (R11: a reference and active_axfr); the thread gives it back (xfr_entry_release()) */
  zone_db_snapshot_t *snap; /* retained by the caller; the thread releases it as soon as it has the entry (or has copied the apex it answers from) */
  uint32_t idle_out_secs;   /* max-transfer-idle-out: the longest a send may wait for the client (0 = no limit) */
  uint32_t time_out_secs;   /* max-transfer-time-out: the longest the whole transfer may take (0 = no limit) */
  /* D1a step 7 (design 7, 12-6): the zone is in the directory and its data is not in memory: entry is NULL and elem is the zone's directory element, kept
   * valid by snap.  The thread answers an IXFR from the summary's apex when the client has the serial it describes, else calls await(elem, view_name),
   * which returns the zone's entry held with xfr_entry_hold() (db_ingest_xfr_await(), dbreg_xfr_acquire()), or NULL (then the client gets SERVFAIL +
   * EDE 14, RFC 5936 2.2, 4.1.2).  A caller that has the entry sets neither. */
  zdir_elem_t *elem;
  char view_name[KARIDNS_VIEW_NAME_MAX];
  zone_db_entry_t *(*await)(zdir_elem_t *elem, const char *view_name);
  /* 0.7 store S3: the zone is a zone of the store that is not in memory (it has no element): store_zone is its name with the trailing dot, and the thread waits for its entry with
   * await_zone(store_zone, view_name) (db_ingest_xfr_await_zone(): a store thread attaches it).  elem is NULL then.  The reply to IXFR is not made from an apex (there is none). */
  char store_zone[256];
  zone_db_entry_t *(*await_zone)(const char *zone, const char *view_name);
  /* 0.7 H2: the zone was allowed by the view's and options' allow-transfer alone (its own settings were not known in the dispatch): after the wait the thread checks the zone's own ACL against the entry it
   * got (the client's view is acl_view), and answers REFUSED when it denies.  The client's address and key are the ones above. */
  bool recheck_acl;
  bool refused;             /* 0.8: the zone has no version to send, and the one that the database has was refused (zref_t.refused): nothing is waited for */
  uint64_t rules_gen;                          /* 0.8: server_config_t.rules_gen of the configuration that allowed the transfer */
  uint64_t zone_rules;                         /* 0.8: zone_transfer_rules() of the settings that allowed it, when those of the zone can change without a reload; 0: they cannot, or its entry is not here yet */
  xfr_cert_t cert;          /* TLS: the client's certificate, for that check */
  char acl_view[KARIDNS_VIEW_NAME_MAX];
} axfr_worker_args_t;
_Static_assert(sizeof(((axfr_worker_args_t *)0)->req) >= XFR_REQUEST_MAX_LEN, "the transfer thread keeps the whole request (xfr_request_shape() accepts XFR_REQUEST_MAX_LEN)");



int parse_xfr_packet(const uint8_t *packet, size_t packet_len,
                     zone_arena_t *standby, const zone_version_t *active,
                     axfr_session_t *session, const char *domain);
/* R-19: 転送応答の1通のヘッダーと質問を session->query_id / query_type / domain と照合する
 * (RFC 5936 §2.2.1、§2.2.2)。0 = 問題なし、-1 = 応答として受け付けない (ログ済み)、
 * 1 = エラーの RCODE (session->rcode に設定、ログ済み)。 */
int xfr_check_response_header(const uint8_t *msg, size_t msg_len, axfr_session_t *session, const char *domain);

int handle_axfr_event(peer_conn_t *conn, zone_db_entry_t *entry,
                      tcp_stream_ctx_t *stream_ctx, axfr_session_t *session,
                      tsig_key_t *tsig_key,
                      const uint8_t *req_mac, size_t req_mac_len);

/* RFC 7314 §4: 転送 / 最新確認の結果からセカンダリの expire タイマー期限を決める (0 = SOA EXPIRE で数える) */
time_t xfr_expire_deadline(bool transferred, bool has_expire, uint32_t expire_opt,
                           uint32_t soa_expire, time_t cur_deadline, time_t now);

/* B8t-2: which Extended AXFR version a primary speaks, as a secondary learns it (kept per zone, in memory).  The secondary asks for
 * version 3; a standard transfer in answer may come from a primary that speaks version 2 only (it ignores a version it does not know), so
 * the transfer is asked again with version 2 (no SOA_SET, no settings, as before) and the result is remembered: XFR_EXT_V2 = version 2,
 * XFR_EXT_STANDARD = no extension at all (asked with version 3, accepted as it comes, no second request).  Both are forgotten after
 * XFR_EXT_REPROBE_SECS, so an upgraded primary is found; XFR_EXT_V3 and XFR_EXT_UNKNOWN ask for version 3 and fall back when the answer
 * is a standard transfer. */
enum { XFR_EXT_UNKNOWN = 0, XFR_EXT_STANDARD = 1, XFR_EXT_V2 = 2, XFR_EXT_V3 = 3 };
#define XFR_EXT_REPROBE_SECS (6 * 3600)
uint8_t xfr_ext_effective(uint8_t state, time_t set_at, time_t now);   /* the state to act on: STANDARD and V2 expire to UNKNOWN */
uint8_t xfr_ext_request_version(uint8_t state);                        /* 2 for V2, else 3 */
bool xfr_ext_probe(uint8_t state);                                      /* may a standard answer to version 3 mean "ask with version 2"? */
uint8_t xfr_ext_learn(bool answered_extended, uint8_t answered_version); /* the state after a transfer that finished */

void *axfr_bg_thread_func(void *arg);

/* the RCODE of the answer it sent (0 for a stream, also one that was cut short), for the response log (review of 2026-12-11) */
uint8_t send_axfr_response(const xfr_out_t *out, const char *qname __attribute__((unused)), uint8_t *req,
                        uint16_t req_len, tsig_key_t *tsig_key, zone_db_entry_t *entry,
                        uint8_t *req_mac, size_t req_mac_len,
                        const struct sockaddr_storage *client_addr, socklen_t client_len,
                        const struct sockaddr_storage *server_addr, bool has_server_addr);

/* the same for a client of the view view_name (NULL: none), whose allow-transfer the settings of an Extended AXFR carry */
uint8_t send_axfr_response_in_view(const xfr_out_t *out, const char *qname, uint8_t *req,
                        uint16_t req_len, tsig_key_t *tsig_key, zone_db_entry_t *entry, const char *view_name,
                        uint8_t *req_mac, size_t req_mac_len,
                        const struct sockaddr_storage *client_addr, socklen_t client_len,
                        const struct sockaddr_storage *server_addr, bool has_server_addr);

void *axfr_worker_thread(void *arg);

/* A transfer that has passed every check of msg_serve(): what its thread needs.  Everything is copied or held by xfr_out_start(). */
typedef struct {
  xfr_out_t out;
  int kq;                                      /* TCP: the kqueue that watches out.fd (EVFILT_READ, EVFILT_TIMER): both events go before the thread starts; TLS: -1 */
  const msg_peer_t *peer;
  int client_port;
  const char *qname;
  uint16_t qclass, qtype;
  bool has_edns, dnssec_ok, send_ede;
  const uint8_t *msg;
  uint16_t msg_len;
  const tsig_key_t *key;                       /* NULL: not signed */
  const uint8_t *req_mac;
  size_t req_mac_len;
  zone_db_entry_t *entry;                      /* the zone, or NULL and one of the next two (axfr_worker_args_t) */
  zdir_elem_t *elem;
  const char *store_zone;
  zone_db_entry_t *(*await)(zdir_elem_t *elem, const char *view_name);
  zone_db_entry_t *(*await_zone)(const char *zone, const char *view_name);
  const char *view_name, *acl_view;
  bool recheck_acl;
  bool refused;             /* 0.8: the zone has no version to send, and the one that the database has was refused (zref_t.refused): nothing is waited for */
  uint64_t rules_gen;                          /* 0.8: server_config_t.rules_gen of the configuration that allowed the transfer */
  uint64_t zone_rules;                         /* 0.8: zone_transfer_rules() of the settings that allowed it, when those of the zone can change without a reload; 0: they cannot, or its entry is not here yet */
  xfr_cert_t cert;                             /* TLS */
  uint32_t limit, idle_out_secs, time_out_secs;     /* transfers-out, max-transfer-idle-out, max-transfer-time-out */
  zone_db_snapshot_t *snap;
} xfr_out_req_t;
/* Takes a place of transfers-out and starts the thread, which then owns out.  0, or why not: XD_QUOTA, XD_NO_MEMORY, XD_NO_THREAD; nothing is held then, and out is still the caller's. */
int xfr_out_start(const xfr_out_req_t *r);

#endif /* DNS_AXFR_IXFR_H */
