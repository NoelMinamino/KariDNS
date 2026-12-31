#ifndef DNS_QUERY_ENGINE_H
#define DNS_QUERY_ENGINE_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "dns_wire.h"
#include "dns_config_parser.h"
#include "dns_zone_parser.h"
#include "dns_zone_image.h"
#include "dns_server_internal.h"
#include "dns_tsig_acl.h"

/* The queries that a zone was found for and that came over TLS: they are in the TCP counters of the zones too */
uint64_t qe_tls_queries(void);

/* D-05: 直前の process_dns_query*() が応答を作ったゾーンと、答えがワイルドカードから作られたか
 * (RRL のキー)。同じスレッドで、同じスナップショットを持っている間だけ有効。
 * zone は応答を作ったゾーンのエントリの名前 (domain) を指す借り物のポインタで、所有しない。呼び出し側は同じ読み取り区間の中で rrl_make_key() に渡して使い切る。 */
typedef struct {
  const char *zone;
  bool wildcard;     /* the first RRset of the answer is made from a wildcard: a wildcard behind a CNAME or DNAME does not count (BIND asks the limiter before it follows them) */
  uint64_t scope;    /* the RRL accounts of the client's view (rrl_key_t.scope), 0 without a view */
  /* what BIND 9.20 looks at beside the name (lib/ns/query.c query_checkrrl(), lib/ns/client.c ns_client_error()); see qe_rrl_allows() */
  uint8_t cookie;    /* QE_RRL_COOKIE_* */
  bool uncounted;    /* BADCOOKIE of the cookie policy, BADVERS, the answer to a query for a cookie alone: BIND sends them without asking the limiter */
  bool exempt;       /* the answer to a NOTIFY or an UPDATE: BIND asks the limiter for the answers to queries (query.c query_checkrrl()) and for errors (client.c ns_client_error()), not
                      * for what notify.c and update.c answer.  all-per-second does not hold for them either */
  bool slip_tc;      /* the limit is all-per-second, which a cookie does not lift: a slipped answer is TC=1, not BADCOOKIE */
  bool plugin;       /* the answer of a program zone: its limit protects the plugin too, so a cookie changes nothing (KariDNS only) */
  char zone_buf[256];
} query_rrl_info_t;
enum { QE_RRL_COOKIE_NONE = 0, QE_RRL_COOKIE_CLIENT /* a COOKIE option without a server cookie that is valid */, QE_RRL_COOKIE_VALID };
extern _Thread_local query_rrl_info_t t_query_rrl_info;

/* allow-query-on (BIND 9.20 ARM): the address the query came to.  A transport calls this right before every process_dns_query*()
 * (sa: sockaddr_in / sockaddr_in6 / ipc_sockaddr_t of the local address, NULL when unknown).  The query path reads it and forgets it,
 * so a caller that does not set it gives "unknown" (allow-query-on then matches only `any`). */
void query_set_local_addr(const void *sa);
/* The client's address in binary (the same client as client_ip), so that allow-query does not parse the text again; optional. */
void query_set_client_addr(const void *sa);
/* The port of the client of the request in progress (from query_set_client_addr()), 0 when it was not set: for the event messages of the log
 * (dns_log.h), which say "client <ip>#<port>". */
int query_client_port(void);

/* May the UDP answer res[0..res_len) that the last process_dns_query*() of this thread made go out under cfg (its rate-limit; NULL or not configured: always)?  false: *out_slip says
 * whether it goes out slipped (dns_rrl_slip_response()) or not at all.  As BIND 9.20: an answer to a query with a valid server cookie is not limited by the rate of its kind and not
 * counted there (the client has shown that the address is its own, RFC 7873 5.2.4), but an error is, whatever the cookie; an error is dropped and never slipped.  Not as BIND: all-per-second,
 * where it is configured, holds for every answer (a flood from real addresses).  Under the same conditions as dns_rrl_slip_response() */
bool qe_rrl_allows(const void *client_addr, const uint8_t *res, size_t res_len, const char *qname, uint16_t qtype, uint16_t qclass, const rate_limit_config_t *cfg, bool *out_slip);

/* the RCODE of the answer res[0..len), with its upper bits from the OPT RR (RFC 6891 6.1.3): what the response log says */
unsigned dns_response_rcode(const uint8_t *res, size_t len);

/* RRL の slip 応答: 直前の process_dns_query*() が作った応答 res[0..res_len) を TC=1 にして質問
 * と OPT だけに切り詰め、要求に TSIG があれば同じ鍵で署名し直す (X-20、RFC 8945 §5.3。BIND 9.20 の slip 応答も
 * 署名される)。同じスレッドで、同じ設定スナップショットの読み取り区間の中で呼ぶこと。戻り値は新しい長さ。
 * A query with a COOKIE option and no valid server cookie gets BADCOOKIE with a server cookie instead of TC=1, as from BIND: it can ask again over UDP and is not limited then. */
size_t dns_rrl_slip_response(uint8_t *res, size_t res_len, size_t buf_cap);

int process_dns_query(const uint8_t *req, size_t req_len, uint8_t *res,
                      size_t max_res_len, const char *qname, uint16_t qtype,
                      const char *client_ip, compress_ctx_t *comp_ctx,
                      bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                      zone_db_snapshot_t *snap);

int process_dns_query_impl(const uint8_t *req, size_t req_len, uint8_t *res,
                          size_t max_res_len, const char *qname, uint16_t qtype,
                          const char *client_ip, compress_ctx_t *comp_ctx,
                          bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                          zone_db_snapshot_t *snap, server_config_t *cfg,
                          zone_db_entry_t **out_matched_entry);

/* 0.8: an UPDATE that a worker has checked and handed over (DNS_UPDATE_PASSED) and that is checked again and done now.  As process_dns_query_cap(), but that it was counted as a query when it came;
 * its answer is counted here.  *entry: its zone, NULL when there is none any more.  can_wait: DNS_UPDATE_NO_ZONE (nothing is written) when the zone has been taken out of memory meanwhile;
 * it has been asked for, and the caller tries again */
int process_dns_update_again(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype, const char *client_ip,
                             compress_ctx_t *comp_ctx, bool is_tcp, const rate_limit_config_t **out_rrl_cfg, zone_db_snapshot_t *snap, zone_db_entry_t **entry, bool can_wait);

/* res_cap: res の実際の容量。0 なら max_res_len を容量とみなす (process_dns_query / _impl はこれ)。
 * max_res_len は応答の上限で、UDP では EDNS で通知されたサイズに置き換えられる。 */
int process_dns_query_cap(const uint8_t *req, size_t req_len, uint8_t *res,
                          size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                          const char *client_ip, compress_ctx_t *comp_ctx,
                          bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                          zone_db_snapshot_t *snap);
int process_dns_query_impl_cap(const uint8_t *req, size_t req_len, uint8_t *res,
                               size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                               const char *client_ip, compress_ctx_t *comp_ctx,
                               bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                               zone_db_snapshot_t *snap, server_config_t *cfg,
                               zone_db_entry_t **out_matched_entry);

typedef struct query_pre {
  dns_qsection_t qs;                    /* dns_question_section_check() of the request: the one FORMERR authority, walked once */
  char qname_lc[DNS_NAME_TEXT_SIZE];    /* the question name as text in ASCII lower case, NUL-ended (RFC 4343: only the lookup keys are folded; the answer keeps the case of the request) */
} query_pre_t;
/* C1-c: the question of one request, parsed once by the transport (UDP udp_one(), TCP) and handed to the engine inside the route, so that the engine
 * does not walk the question section and copy and fold the name again.  Valid for exactly this req / req_len / qname (the engine ignores it for the
 * TSIG-stripped request).  Stack only, nothing allocated. */
void query_pre_fill(query_pre_t *pre, const uint8_t *req, size_t req_len, const char *qname);

/* E2: the client's view and the closest zone that holds QNAME (find_zone_for_query(): QTYPE 0 for a non-QUERY opcode), when the
 * caller has already looked them up (to decide program / forward zones).  The *_routed functions take them instead of
 * looking them up again; route NULL = look them up (what the functions above do).  Valid only for the same snap, client_ip,
 * qname, qtype and opcode, inside the same read-side section.  entry may be NULL (no zone); view NULL then too.
 * tsig: the check of the request's TSIG against the key ring of `view` when select_view_req() has already made it (it does for a view whose
 * match-clients has a `key`), so that the engine does not verify the same MAC again; NULL = not made (the engine checks it).  A caller that
 * does not use select_view_req() sets it to NULL. */
typedef struct {
  view_snapshot_t *view;
  zone_db_entry_t *entry;
  const tsig_request_t *tsig;
  const query_pre_t *pre;               /* NULL = not parsed by the caller (the engine does it); every other field set the same way as before */
  bool no_tsig;                         /* C1-d: the caller has shown that the request carries no TSIG RR (query_no_tsig()): the engine does not look for one.  false = look */
} query_route_t;

/* C2: a sibling zone of the view that holds a glue target (append_glue_records(), additional-from-auth yes), and what is needed to
 * choose its records for this client with the sibling's own location tag definitions (zone_client_view(), without ECS: RFC 7871
 * §7.4).  NULL or view NULL = no sibling lookup. */
typedef struct {
  view_snapshot_t *view;
  server_config_t *cfg;
  const char *client_ip;
  const zone_glue_t *glue;      /* of the zone version the query was routed to: the targets whose siblings are watched (glue_target_watched()) */
} glue_sibling_ctx_t;
int process_dns_query_cap_routed(const uint8_t *req, size_t req_len, uint8_t *res,
                                 size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                                 const char *client_ip, compress_ctx_t *comp_ctx,
                                 bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                                 zone_db_snapshot_t *snap, const query_route_t *route);

/* D1a: the answer for a query whose zone is in the directory and not in memory when the caller cannot wait for it: SERVFAIL + Extended DNS Error 14
 * "Not Ready" (RFC 8914 4.15), through the same view, ACL (allow-query of the zone, the view and options, allow-query-on, key), TSIG
 * (RFC 8945 5.3, 5.3.2: a validly signed request gets the answer signed with its key, BADKEY / BADSIG an unsigned NOTAUTH, BADTIME / BADTRUNC a
 * signed one: the engine's one TSIG path decides) and rate limit handling as an answer from a zone.  elem: the directory element of the zone.
 * The arguments are those of process_dns_query_cap_routed().
 * probe: ask whether the query may wait for the zone.  DNS_NR_PERMITTED is returned (nothing written) when it may; any other value is a final
 * answer built into res (REFUSED for an ACL denial, FORMERR / NOTAUTH for a request or TSIG that is wrong, 0 for a message not to be answered)
 * and the query must neither park nor ask for the zone.
 * Not a probe: DNS_NR_DROP (nothing written) for an ordinary query (opcode QUERY, not AXFR / IXFR): it is not answered while the data of its answer is being loaded (0.7, never SERVFAIL
 * then); the caller sends nothing and counts it (PARK_CNT_ZONE_FAILED).  Zone transfers and UPDATE get SERVFAIL + EDE 14 "Not Ready". */
struct zref;
#define DNS_NR_PERMITTED (-2)
#define DNS_NR_DROP (-3)
/* 0.7 W6: ordinary queries the engine did not answer because the data of the answer was being loaded (DNS_NR_DROP: a database zone, a secondary before its first transfer;
 * options { not-ready-answer drop; }); karictl stats karidns_not_ready_dropped_total */
extern _Atomic uint64_t g_not_ready_dropped_total;
/* 0.8 K6 (Q1): true while the database of a server without the zone store is starting (the ingest thread writes it: dns_db_ingest.c k6_gate_eval()), and a view of it has not had its first load yet.  An
 * ordinary IN query whose name has no zone, in such a view (db_start_gate_silent(): the ingest thread arms the views that take zones from the database and clears each one when the loader's startup batch has read its
 * database), is then not answered (REFUSED would be wrong: the zone may not have come yet) and counted as not ready, or answered SERVFAIL + EDE 14 with `not-ready-answer servfail`.  One relaxed load, read only on the
 * branch of a name with no zone; the per-view table is read (lock-free, no allocation) only while the gate is on. */
extern _Atomic bool g_db_start_gate;
void db_start_gate_reset(void);                 /* the ingest thread, at its start: no view is armed */
void db_start_gate_arm(const char *view);       /* ... a view that takes zones from the database: silent until cleared (one that was cleared stays cleared) */
void db_start_gate_clear(const char *view);     /* ... its first load worked */
bool db_start_gate_silent(const char *view);    /* any thread: the view is armed and not cleared */
int process_dns_not_ready_routed(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname,
                                 uint16_t qtype, const char *client_ip, compress_ctx_t *comp_ctx, bool is_tcp,
                                 const rate_limit_config_t **out_rrl_cfg, zone_db_snapshot_t *snap, const query_route_t *route,
                                 const struct zref *elem, bool probe);
/* Internal / unit-test entry for a query with its route and configuration (process_dns_query_cap_routed() and process_dns_not_ready_routed() call it; tests
 * simulating a transport call it with a local configuration).  not_ready_zone: as elem above, or NULL. */
int process_dns_query_impl_cap_routed(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                                      const char *client_ip, compress_ctx_t *comp_ctx, bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                                      zone_db_snapshot_t *snap, server_config_t *cfg, zone_db_entry_t **out_matched_entry, const query_route_t *route,
                                      const struct zref *not_ready_zone);

/* D1a step 8: the hook the engine calls (view name, zone name) for a zone that a CNAME chain or the glue of a name server leads into and that is in the directory
 * without its data: it asks for the zone in the background.  Set by the server (dns_server_core.c); NULL = none. */
extern void (*g_query_bg_fetch)(const char *view_name, const char *zone);
/* 0.8: the same for a database zone that was refused and has no version (zref_t.refused), which was asked for: it is read again behind the SERVFAIL, now and then (dns_park.c park_refused_fetch()) */
extern void (*g_query_refused)(const char *view_name, const char *zone);
/* 0.7 store S3: the same for a zone of the store that is not in memory and whose image is stored: it is attached from the store (dns_park.c park_bg_attach()), not fetched */
extern void (*g_query_bg_attach)(const char *view_name, const char *zone);

/* The view of a client by its address alone: a view whose match-clients has a `key` element is evaluated as for an unsigned request, and a view with
 * match-destinations is not chosen (the address the request came to is not known). */
view_snapshot_t *select_view(zone_db_snapshot_t *snap, const char *client_ip);
/* The view of a request (BIND bin/named/server.c get_matching_view_sync()): the views are tried in order, and a view whose match-clients has a
 * `key` element is matched with the TSIG key the request verifies with in THAT view's key ring (tsig_check_request_nolog(cfg, view name, ...)):
 * a request signed with a key the view does not know or whose MAC fails does not match `key`, and an unsigned request never does; the address
 * elements of such a list still match it.  Views without a `key` are matched by address as select_view() does and cost the same; the TSIG is
 * parsed only when a view of that kind is reached and the message has an additional section.  When the view returned is one of the kind
 * with a `key` and the request carried a TSIG, *tsig_done is true and *tsig holds the check against that view (logged when it failed);
 * otherwise *tsig_done is false and *tsig is not meaningful.  cfg may be NULL (no key is known then); tsig and tsig_done may not be NULL.
 * dst: the address the request came to (sockaddr_in / sockaddr_in6 / ipc_sockaddr_t), for a view with match-destinations: both lists must allow the
 * request, with the same key.  NULL, or family 0 as udp_ipc_from_recv() and tcp_ctx_alloc() leave it: not known, and such a view is not chosen.
 * Without the statement in the configuration select_view_src() is taken, which does not look at dst (one branch here). */
view_snapshot_t *select_view_src(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *client_ip, const uint8_t *req,
                                 size_t req_len, bool no_tsig, tsig_request_t *tsig, bool *tsig_done);
view_snapshot_t *select_view_dst(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *client_ip, const void *dst, const uint8_t *req,
                                 size_t req_len, bool no_tsig, tsig_request_t *tsig, bool *tsig_done);
/* no_tsig: the caller has shown that the request has no TSIG RR (query_no_tsig() below), so the TSIG is not parsed for a view with a `key`; false = parse it when a view needs it. */
static inline view_snapshot_t *select_view_req(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *client_ip, const void *dst,
                                               const uint8_t *req, size_t req_len, bool no_tsig, tsig_request_t *tsig, bool *tsig_done) {
  *tsig_done = false;
  if (!snap) return NULL;
  if (__builtin_expect(snap->match_dst != NULL, 0)) return select_view_dst(snap, cfg, client_ip, dst, req, req_len, no_tsig, tsig, tsig_done);
  return select_view_src(snap, cfg, client_ip, req, req_len, no_tsig, tsig, tsig_done);
}
/* C1-d, RFC 8945 §5.1 (the TSIG is the last RR of the additional section): true only when the request provably has no TSIG RR, so that nothing parses the
 * additional section for one.  Exactly two shapes: no RR after the question (ANCOUNT, NSCOUNT and ARCOUNT all 0), or the one question followed by the one RR of
 * the additional section being an OPT (type 41, root owner), with ANCOUNT = NSCOUNT = 0.  Any other count (a TSIG put in the answer or authority section
 * together with an OPT is a FORMERR, RFC 8945 §5.2) takes the full check.  Precondition: qs MUST be the dns_question_section_check() result of the same
 * (req, req_len), so qs->ok guarantees req_len >= DNS_HEADER_SIZE. */
bool query_no_tsig_opt(const uint8_t *req, size_t req_len, const dns_qsection_t *qs);
static inline bool query_no_tsig(const uint8_t *req, size_t req_len, const dns_qsection_t *qs) {
  if (req_len < DNS_HEADER_SIZE) return false;
  if ((req[6] | req[7] | req[8] | req[9] | req[10] | req[11]) == 0) return true;
  return query_no_tsig_opt(req, req_len, qs);
}
void compute_program_zone_fingerprint(const zone_config_t *z, bool guarded, char *out, size_t out_cap);   /* guarded: options { program-zone-mode } is guarded (0.8 A2: a change of the mode restarts the plugin) */
/* 0.6.2: owe the plugin a RELOAD line (only with program-reload-line yes); written now when no exchange runs, else right after it */
void program_plugin_request_reload(program_plugin_t *p);
size_t get_question_end_offset(const uint8_t *pkt, size_t len, uint16_t qdcount);

void resolve_name(const char *qname, uint16_t qclass, const uint16_t *qtypes, int num_qtypes,
                  zone_db_entry_t **db_entry_ptr,
                  zone_version_t **current_zone_ptr, uint8_t *res,
                  size_t max_res_len, uint16_t *offset,
                  compress_ctx_t *comp_ctx, uint16_t *ancount,
                  uint16_t *nscount, uint16_t *arcount,
                  int minimal_mode,
                  int minimal_any, uint32_t minimal_any_ttl, bool dnssec_ok,
                  view_snapshot_t *view, uint32_t *qtx_included_out,
                  const char *client_ip, server_config_t *cfg,
                  bool ecs_trusted, const uint8_t *ecs_addr, uint16_t ecs_family,
                  uint8_t ecs_source_prefix,
                  uint8_t *out_ecs_scope_prefix);

/* Additional セクションに載せる名前 (MX/SRV/NS のターゲット)。16 個まで、同じ名前は 1 回 */
typedef struct {
  char targets[16][DNS_NAME_TEXT_SIZE];
  int count;
  bool minimal;
} glue_list_t;

typedef struct resolve_checkpoint {
    uint16_t offset;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} resolve_checkpoint_t;

/* 共有の応答キャッシュを bytes 以内で確保する (以前の表は捨てる)。0 なら使わない。確保した大きさを返す */
size_t response_cache_init(size_t bytes);
/* The Backend, right after its fork: its own key for the response cache and the CNAME loop check (not the manager's) */
void query_engine_key_redraw(void);
/* ゾーンのデータを公開するたび (と兄弟ゾーンが変わるたび) に使う、一意の版の番号 */
uint64_t zone_data_generation_next(void);
program_plugin_t *find_program_plugin(const char *view_name, const char *domain);

/* The denial records (NSEC / NSEC3) one answer has written, so that none is written twice (RFC 2181 §5): room for the proofs of a chain of
 * 16 wildcard CNAMEs (2 each, RFC 5155 §7.2.6), the answer's own proof (3 at most) and a referral's (2).  The `attached` arrays of
 * attach_nsec3_record() and of the query engine have this many entries. */
#define DENIAL_ATTACHED_MAX 40

/* What a zone cut (dns_zone_cut.h) at QNAME or above it does to the answer: nothing (there is none, or the question is one for the parent's side of the cut); a referral, which is written; or
 * CUT_HIDES: the cut has a Delegation Type and no NS, and the client did not set DE: it gets a negative answer, and *cut is the name of the cut (it points into qname) */
typedef enum { CUT_NONE = 0, CUT_REFERS, CUT_HIDES } cut_result_t;

#ifdef KARIDNS_UNIT_TEST
uint64_t rcache_tag(const char *qname_lc, uint16_t qtype, uint16_t qclass, uint64_t gen, uint64_t cfg_gen);
int rcache_lookup(uint64_t tag, bool with_do, uint16_t qtype, uint8_t *dst, size_t room,
                  uint16_t *an, uint16_t *ns, uint16_t *ar, unsigned *marks);
void rcache_store(uint64_t tag, bool with_do, uint16_t qtype, const uint8_t *body, size_t len,
                  uint16_t an, uint16_t ns, uint16_t ar, unsigned marks);
extern void (*g_rcache_test_resolved)(void);   /* an answer that may be stored is made and not stored yet */
void restore_checkpoint(const resolve_checkpoint_t *cp, uint16_t *offset,
                        uint16_t *ancount, uint16_t *nscount, uint16_t *arcount);
bool image_rr_currently_valid(const zone_image_t *img, uint32_t rr, time_t now,
                              const char client_loc[2],
                              const char *client_ecs_tag,
                              const char *client_loc_tag,
                              uint32_t *effective_ttl_out);
bool append_glue_records(const zone_image_t *img, const char *target,
                         const char *zone_apex, uint8_t *res,
                         size_t max_res_len, uint16_t *offset,
                         compress_ctx_t *comp_ctx, uint16_t *arcount,
                         const char client_loc[2],
                         const char *client_loc_tag,
                         additional_from_auth_t policy,
                         const glue_sibling_ctx_t *sib_ctx, bool dnssec_ok);
void collect_additional_rr_glue(const zone_image_t *img, uint32_t rr, glue_list_t *glue);
bool name_exists_in_zone(const zone_image_t *img, const char *name,
                         const char client_loc[2], const char *client_ecs_tag,
                         const char *client_loc_tag);
bool name_exists_up(const zone_image_t *img, const char *name, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag, bool to_root, const char **up);
const char *find_closest_encloser(const zone_image_t *img, const char *qname,
                                  const char *zone_apex, const char client_loc[2],
                                  const char *client_ecs_tag,
                                  const char *client_loc_tag);
size_t name_to_canonical_wire(const char *name, uint8_t *wire, size_t max_wire);
bool compute_nsec3_hash(const char *name, uint8_t algo, uint16_t iterations,
                        const uint8_t *salt, size_t salt_len,
                        char *out_b32, size_t out_b32_sz);
bool nsec3_covers_hash(const char *owner_hash, const char *next_hash, const char *target_hash);
/* NSEC3 の RR (イメージの添字) を返す。chain はイメージの NSEC3 チェーン番号、無ければ ZONE_IMAGE_NONE */
uint32_t find_matching_nsec3(const zone_image_t *img, uint32_t chain, const char *hash_b32, const char *apex);
uint32_t find_covering_nsec3(const zone_image_t *img, uint32_t chain, const char *target_hash);
bool find_next_closer_name(const char *qname, const char *encloser, char *out, size_t out_sz);
bool attach_nsec3_record(const zone_image_t *img, uint32_t rr,
                         uint8_t *res, size_t max_res_len, uint16_t *offset,
                         compress_ctx_t *comp_ctx, uint16_t *nscount,
                         const zone_image_rr_t **attached, int *attached_count);
cut_result_t find_delegation(const zone_image_t *img, const char *qname,
                     const char *zone_apex, uint8_t *res,
                     size_t max_res_len, uint16_t *offset,
                     compress_ctx_t *comp_ctx, uint16_t *nscount,
                     uint16_t *arcount, uint16_t qtype, bool de, const char **cut,
                     const char client_loc[2],
                     const char *client_ecs_tag,
                     const char *client_loc_tag,
                     additional_from_auth_t policy,
                     const glue_sibling_ctx_t *sib_ctx,
                     bool dnssec_ok,
                     zone_db_entry_t *gap_entry);   /* 0.7: the entry a missing proof is said for (note_denial_gap()), NULL: not said */
int build_synthetic_servfail(const uint8_t *req, size_t req_len,
                             uint8_t *res, size_t max_res_len);
bool question_section_matches(const uint8_t *resp, size_t resp_len,
                              const uint8_t *req, size_t req_len);
ssize_t write_all_timeout(int fd, const uint8_t *buf, size_t len, uint32_t timeout_ms);
ssize_t read_all_timeout(int fd, uint8_t *buf, size_t len, uint32_t timeout_ms);
int64_t monotonic_ms(void);
uint32_t remaining_ms(int64_t deadline);
int dispatch_to_program_zone(const char *view_name, const char *domain, const uint8_t *req, size_t req_len,
                             uint8_t *res, size_t max_res_len, size_t res_cap,
                             const char *client_ip, bool is_tcp);
ssize_t forward_via_tcp(const struct sockaddr_storage *ss, size_t ss_len,
                        const uint8_t *query, size_t query_len,
                        uint8_t *resp_out, size_t resp_out_cap,
                        uint32_t timeout_ms);
int dispatch_forward_zone(const zone_config_t *zcfg, const uint8_t *req, size_t req_len,
                          uint8_t *res, size_t max_res_len);
bool nsec_covers_name(const zone_image_t *img, uint32_t rr, const char *name);
uint32_t find_covering_nsec(const zone_image_t *img, const char *name);
void record_observatory_response(zone_db_entry_t *entry, uint8_t rcode, uint16_t ancount);
#endif

int64_t monotonic_ms(void);   /* (CLOCK_MONOTONIC in ms) */
/* 0.7 (#402): the absolute deadline (monotonic_ms()) of the query an asynchronous thread runs now, set by it around the query (dns_server_core.c
 * async_io_worker_func()); 0: none.  A program or forward zone's budget is held to it (async_deadline_cap()) */
extern _Thread_local int64_t t_async_deadline_ms;
extern _Thread_local bool t_async_late;   /* set when a program zone query was dropped for that (dispatch_to_program_zone(): the plugin's lock took the time) */
extern _Thread_local bool t_async_capped; /* 0.8 A2: set when a program zone query was dropped for program-max-waiting (dispatch_to_program_zone()); the async thread counts it (IPCD_WASYNC_CAP) */
static inline int64_t async_deadline_cap(int64_t deadline) {
  return (t_async_deadline_ms != 0 && t_async_deadline_ms < deadline) ? t_async_deadline_ms : deadline;
}

#endif /* DNS_QUERY_ENGINE_H */

