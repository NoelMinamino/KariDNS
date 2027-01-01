#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_log.h"
#include "dns_dnstap.h"
#include "dns_edns_ecs.h"
#include "dns_edns_resp.h"
#include "dns_rrl.h"
#include "dns_tsig_acl.h"
#include "dns_dynamic_update.h"
#include "dns_axfr_ixfr.h"
#include "dns_siphash.h"
#include "dns_zone_image.h"
#include "dns_zone_cut.h"
#include "dns_alias.h"
#include "dns_cookie_client.h"
#include "dns_plugin_sup.h"

#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#endif

/* STATIC_TEST marks the functions the unit tests call directly: they have external linkage in every build (dns_server_core.c defines it
 * the same way) */
#define STATIC_TEST

/* 名前解決が CNAME/DNAME で別のゾーンに移ったか (共有の応答キャッシュの鍵は最初のゾーンの版だけ
 * なので、移った応答は入れない: 移り先のゾーンが更新されても古い応答を返し続けてしまう) */
static _Thread_local bool t_resolve_crossed_zone;
/* 応答の大きさの上限で Additional を途中で打ち切ったか (TC は立てない、RFC 2181 §9)。キャッシュの鍵は
 * 問い合わせの受信バッファの大きさを含まないので、打ち切った応答は入れない */
static _Thread_local bool t_resolve_additional_cut;
/* C1: the Additional section holds (or looked for) glue of a sibling zone (append_glue_records() step 3).  The cache key holds only the
 * first zone's data generation; a sibling's publication reaches that generation later (g_glue_dirty and the control thread) and only for
 * the first MAX_PRELINK_TARGETS targets, so such an answer is not stored. */
static _Thread_local bool t_resolve_sibling_glue;
/* B9a: the answer holds ALIAS-expanded addresses (or an ALIAS target that could not be resolved): the result changes with the resolver's TTLs, so it
 * is not stored in the shared response cache; and the SERVFAIL gets an extended error */
static _Thread_local bool t_resolve_alias_expanded;
static _Thread_local bool t_resolve_alias_failed;
/* The answer followed a CNAME or a DNAME.  Which zone of the client's view holds the target is not in the cache key: a zone can come later (database, catalog, reconfig), and
 * another view that shares this zone can have one.  Such an answer is stored with a mark, and a hit looks the targets up again (rcache_chain_same()) */
static _Thread_local bool t_resolve_chained;
/* The answer has an RRset of the type that was asked for / a CNAME made from a DNAME: which answers with the DO bit are stored (rcache_do_stored()) */
static _Thread_local bool t_resolve_matched;
static _Thread_local bool t_resolve_dname;
static _Thread_local bool t_resolve_wildcard;     /* some RRset of the answer is made from a wildcard (t_query_rrl_info.wildcard: the first one) */
/* The answer is a referral, or a chain that ends in one (AA=1 then: RFC 1035 §4.1.1).  Neither is stored */
static _Thread_local bool t_resolve_referral;
/* The answer reads another zone of the view than the one the query was routed to (a CNAME / DNAME chain, the glue of an NS / MX / SRV target) and that
 * zone is a secondary whose SOA EXPIRE has passed (RFC 1034 §4.3.5, RFC 1035 §3.3.13).  The routed zone's own expiry is decided in process_query_body()
 * before the lookup; this is the same decision for a zone the lookup reaches.  xzone_expired: the chain leads into such a zone that does not serve stale
 * (serve-stale no, or secondary-stale-max has passed): the chain stops there, and process_query_body() answers SERVFAIL with EDE 24 to a query with RD=1 and the
 * chain up to there to one with RD=0 (as BIND 9.20 does, measured; see there).  xzone_stale: data of such a zone that serves stale is in the answer: EDE 3
 * (RFC 8767 §4, RFC 8914 §4.4); a chain sets the flag, and so does the glue of a sibling zone as soon as one of its records is written (also when the rest did not fit). */
static _Thread_local bool t_resolve_xzone_expired;
/* The CNAME / DNAME chain led into a zone of the view that has no data and will not get any by waiting: a zone file that could not be loaded (set with the chain cut there) */
static _Thread_local bool t_resolve_xzone_nodata;
static _Thread_local bool t_resolve_xzone_stale;
/* The query has the DE flag (draft-ietf-dnsop-delext-14 §2.3): set by process_query_body() around resolve_name(), whose other callers have no client that knows Delegation Types */
static _Thread_local bool t_resolve_de;
/* The answer is negative because of a zone cut with a Delegation Type and no NS, which this client does not know (EDE 34, draft-ietf-deleg-13 §5.2.2.1) */
static _Thread_local bool t_resolve_deleg_only;

/* (zone_expiry_state(), ZX_*: dns_server_internal.h, shared with the outbound transfers) */

/* D1a step 8 (design 5): a CNAME / DNAME chain or the glue of an NS / MX / SRV target leads into a zone of the view that is in the directory and whose data
 * is not in memory.  The answer is what it is without it -- the chain stops there (RFC 1034 4.3.2: the resolver follows it itself) and the sibling's glue is left
 * out (RFC 9471 3.2: glue is a SHOULD, and "not at hand" is a good reason) -- and is not stored in the response cache; the zone is asked for in the background so
 * that the next query finds it: the hook hands (view, zone) to the ingest thread (dns_park.c, park_bg_fetch(): the slots of the requests of threads that are not
 * workers, priority background, one request for a zone in a few seconds, and nothing while a fetch of it is on its way), no I/O and no waiting here.  NULL: no hook
 * (the engine on its own, a tool). */
void (*g_query_bg_fetch)(const char *view_name, const char *zone) = NULL;
void (*g_query_bg_attach)(const char *view_name, const char *zone) = NULL;
void (*g_query_refused)(const char *view_name, const char *zone) = NULL;
static void bg_fetch_nonresident(const view_snapshot_t *view, const zref_t *pel) {
  if (!pel || !view || !view->name || pel->entry || !zref_present(pel) || pel->busy) return;
  if (pel->refused) {                                /* (what refused it may be over: read again behind the answer, not more often than park_refused_fetch() says) */
    if (g_query_refused) g_query_refused(pel->hview ? pel->hview : view->name, zref_name(pel));
    return;
  }
  if (zref_state(pel) != ZDIR_ST_ABSENT) return;     /* (LOADING: on its way; ERROR: nothing to read) */
  const char *hv = pel->hview ? pel->hview : view->name;
  if (!pel->el && pel->zstate == ZREF_ST_ABSENT) {     /* 0.7 S3: a zone of the store with its image: a store thread attaches it */
    if (g_query_bg_attach) g_query_bg_attach(hv, zref_name(pel));
    return;
  }
  if (g_query_bg_fetch) g_query_bg_fetch(hv, zref_name(pel));
}

static _Atomic uint64_t g_tls_queries;
uint64_t qe_tls_queries(void) { return atomic_load_explicit(&g_tls_queries, memory_order_relaxed); }

/* allow-query / allow-query-on (BIND 9.20 ARM): what the ACL check needs besides the client address.  The transport sets the address
 * the query came to (query_set_local_addr()) right before it calls process_dns_query*(); the call reads it and clears it, so a caller
 * that does not set it (unit tests, fuzzers) gives "unknown".  t_qacl.key is the TSIG key the request was verified with. */
static _Thread_local struct {
  struct sockaddr_storage local;
  bool local_valid;
  struct sockaddr_storage client;   /* the client in binary, so that the check does not parse client_ip again */
  bool client_valid;
  const char *key;
} t_qacl;

static bool refused_zone_denies(const server_config_t *cfg, const view_snapshot_t *view, const zref_t *z, const char *client_ip);
static bool qacl_copy_addr(struct sockaddr_storage *dst, const void *sa) {
  if (!sa) return false;
  sa_family_t fam = ((const struct sockaddr *)sa)->sa_family;
  if (fam == AF_INET) {
    memcpy(dst, sa, sizeof(struct sockaddr_in));
  } else if (fam == AF_INET6) {
    memcpy(dst, sa, sizeof(struct sockaddr_in6));
  } else {
    return false;
  }
  return true;
}

void query_set_local_addr(const void *sa) {
  t_qacl.local_valid = qacl_copy_addr(&t_qacl.local, sa);
}

void query_set_client_addr(const void *sa) {
  t_qacl.client_valid = qacl_copy_addr(&t_qacl.client, sa);
  (void)client_ip_note(sa);   /* (audit L19: the client text the transport made parses back from here, without inet_pton: dns_cidr.h) */
}

/* batch 14, category query-errors (BIND lib/ns/query.c log_queryerror()): why an error answer was made.  The reason is the text the site gives
 * (qe_why()), else the text of the Extended DNS Error it attached (add_ede() of this file is qe_add_ede(): RFC 8914 texts such as "Zone expired"), else
 * a general one; process_dns_query_impl_cap_routed() reads and clears it when the answer is final. */
static _Thread_local const char *t_qerr_why;
static _Thread_local char t_qerr_ede[96];
static inline void qe_why(const char *why) { t_qerr_why = why; }
static void qe_add_ede(edns_info_t *edns, bool enabled, uint16_t code, const char *text) {
  if (text && *text) strlcpy(t_qerr_ede, text, sizeof(t_qerr_ede));
  add_ede(edns, enabled, code, text);
}
#define add_ede(...) qe_add_ede(__VA_ARGS__)

/* batch 14: event messages of the query path (dns_log.h logev_*).  The client is the address text the engine was given and the port the transport set
 * (query_set_client_addr(); 0 when it did not).  logev_wanted() is one atomic load; a caller checks it before it builds a name or a text. */
static inline int qe_client_port(void) {
  if (!t_qacl.client_valid) return 0;
  if (t_qacl.client.ss_family == AF_INET) return ntohs(((const struct sockaddr_in *)&t_qacl.client)->sin_port);
  if (t_qacl.client.ss_family == AF_INET6) return ntohs(((const struct sockaddr_in6 *)&t_qacl.client)->sin6_port);
  return 0;
}
int query_client_port(void) { return qe_client_port(); }

/* The final answer of a query is an error: log it in query-errors (BIND query.c log_queryerror(): "query failed (SERVFAIL) for name/class/type" at debug 1; the
 * other results at debug 3; INFO when the query log is on, as BIND's NS_SERVER_LOGQUERIES).  Only QUERYs (UPDATE, NOTIFY and the transfers have their own
 * categories).  Nothing is built unless some channel passes the level. */
static void qe_log_failure_slow(const server_config_t *cfg, const uint8_t *req, size_t req_len, const uint8_t *res, int len, const char *client_ip) {
  const char *why = t_qerr_why;
  t_qerr_why = NULL;
  if (len < DNS_HEADER_SIZE || req_len < DNS_HEADER_SIZE) return;
  unsigned rcode = res[3] & 0x0F;
  if (rcode != 1 && rcode != 2 && rcode != 4 && rcode != 5 && rcode != 9) return;
  uint8_t opcode = (req[2] >> 3) & 0x0F;
  if (opcode == 4 || opcode == 5) return;                  /* (notify.c, update.c: their own categories) */
  int level = cfg && cfg->logging.queries_enabled ? LOG_LVL_INFO : rcode == 2 ? 1 : 3;
  if (!logev_wanted(LOGC_QUERY_ERRORS, level)) return;
  char qn[DNS_NAME_TEXT_SIZE], name[300] = "-", tn[32], cb[16];
  const char *tstr = "-";
  uint16_t qt = 0, qc = 0;
  size_t qend = 0;
  const char *cls = "-";
  if (((req[4] << 8) | req[5]) == 1 && parse_query_question_fast(req, req_len, qn, sizeof(qn), &qt, &qc, &qend)) {
    if (qt == 251 || qt == 252) return;                    /* (xfer-out) */
    logev_name_text(qn, name, sizeof(name));
    tstr = format_type_name(qt, tn, sizeof(tn));
    cls = dns_class_text(qc, cb, sizeof(cb));
  }
  const char *reason = why ? why : t_qerr_ede[0] ? t_qerr_ede
                     : rcode == 1 ? "malformed query" : rcode == 2 ? "no answer could be made" : rcode == 5 ? "query refused"
                     : rcode == 4 ? "not implemented" : "not authorized";
  logev_post(LOGC_QUERY_ERRORS, level, client_ip, qe_client_port(), "query failed (%s) for %s/%s/%s: %s", dns_rcode_name(rcode), name, cls, tstr, reason);
}

/* C1-d: an answer that is no error (NOERROR, NXDOMAIN, no header) logs nothing: that is settled here, inline, and the reason of the last failure is cleared as
 * qe_log_failure_slow() does first of all. */
static inline void qe_log_failure(const server_config_t *cfg, const uint8_t *req, size_t req_len, const uint8_t *res, int len, const char *client_ip) {
  const unsigned rc = len >= DNS_HEADER_SIZE ? (unsigned)(res[3] & 0x0F) : 0;
  if (rc == 0 || rc == 3) {
    t_qerr_why = NULL;
    return;
  }
  qe_log_failure_slow(cfg, req, req_len, res, len, client_ip);
}

/* 0.7 M3, debug 3 in category client: the view and the zone a message was routed to and the RCODE of its answer, one line per message (through the
 * worker's ring, logev_post()).  The caller has checked logev_wanted(LOGC_CLIENT, 3): one atomic load for the query, nothing else at level 0. */
static void qe_log_route(const query_route_t *route, const char *qname, uint16_t qtype, const uint8_t *req, const uint8_t *res, int len, const char *client_ip,
                         bool signed_req) {
  if (len == DNS_UPDATE_PASSED) return;    /* (0.8: said when it is done, dns_update_queue.h) */
  char name[300], tn[32];
  logev_name_text(qname ? qname : "", name, sizeof(name));
  const view_snapshot_t *v = route ? route->view : NULL;
  const zone_db_entry_t *e = route ? route->entry : NULL;
  static const char *const ops[16] = { "query", "iquery", "status", "opcode 3", "notify", "update", "opcode 6", "opcode 7", "opcode 8", "opcode 9",
                                       "opcode 10", "opcode 11", "opcode 12", "opcode 13", "opcode 14", "opcode 15" };
  logev_post(LOGC_CLIENT, 3, client_ip, qe_client_port(), "%s %s/%s%s: view '%s', zone '%s': %s", ops[(req[2] >> 3) & 0x0F], name,
             format_type_name(qtype, tn, sizeof(tn)), signed_req ? " (signed)" : "", v ? (v->name ? v->name : "") : "(none matched)", e ? e->domain : "(none)",
             len >= DNS_HEADER_SIZE ? dns_rcode_name(res[3] & 0x0F) : "no answer now (parked until its zone is read, or dropped)");
}

/* UPDATE (RFC 2136) that never reaches the zone: the zone section is wrong (BIND lib/ns/update.c, category update, INFO: "update failed: ... (RCODE)") */
static void qe_log_update_zone_error(const char *client_ip, int zone_rcode, const char *zname) {
  if (!logev_wanted(LOGC_UPDATE, LOG_LVL_INFO)) return;
  char zn[512];
  logev_name_text(zname, zn, sizeof(zn));
  if (zone_rcode == 1) logev_post(LOGC_UPDATE, LOG_LVL_INFO, client_ip, qe_client_port(), "update failed: zone section is not of type SOA (FORMERR)");
  else logev_post(LOGC_UPDATE, LOG_LVL_INFO, client_ip, qe_client_port(), "update failed: %s: not authoritative for update zone (NOTAUTH)", zn);
}

/* Is there an update ACL (allow-update, an `update-acl`, an update-policy) for the zone at all?  BIND logs a refusal at ERROR when there is one and at
 * INFO when updates were never enabled (checkupdateacl()) */
static bool qe_update_acl_configured(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name) {
  const zone_ext_t *x = zext(zcfg);
  return x->upd_policy || x->allow_update_count > 0 || (cfg && config_acl_for(cfg, zcfg, view_name, AML_ACL_UPDATE) != NULL);
}

/* category update-security (BIND lib/ns/update.c checkupdateacl()): a signed request is logged first (`signer "k" approved|denied`, INFO), then
 * the decision on the zone: `update 'z/IN' denied` (ERROR with an update ACL, INFO without).  zone_class is IN: the engine serves IN only. */
static void qe_log_update_decision(const char *client_ip, const char *zone, const char *signer, bool approved, const server_config_t *cfg, const zone_config_t *zcfg,
                                   const char *view_name) {
  if (!logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR)) return;     /* (nothing passes ERROR: neither does INFO) */
  char zn[512], kn[512];
  logev_name_text(zone, zn, sizeof(zn));
  if (signer) {
    logev_name_text(signer, kn, sizeof(kn));
    logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, client_ip, qe_client_port(), "signer \"%s\" %s", kn, approved ? "approved" : "denied");
  }
  if (!approved) logev_post(LOGC_UPDATE_SECURITY, qe_update_acl_configured(cfg, zcfg, view_name) ? LOG_LVL_ERROR : LOG_LVL_INFO, client_ip, qe_client_port(), "update '%s/IN' denied", zn);
}

/* a secondary zone: BIND would forward the UPDATE (allow-update-forwarding); KariDNS does not, so it is refused (RFC 2136 §6 leaves it to the server) */
static void qe_log_update_secondary(const char *client_ip, const char *zone) {
  if (!logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_INFO)) return;
  char zn[512];
  logev_name_text(zone, zn, sizeof(zn));
  logev_post(LOGC_UPDATE_SECURITY, LOG_LVL_INFO, client_ip, qe_client_port(), "update forwarding '%s/IN' denied: this server does not forward updates to the primary", zn);
}

/* Does allow-query / allow-query-on of the zone `entry` (of this view) let the client in?  For the zone the query was routed to the
 * caller has the configuration; a zone that a CNAME or glue lookup reaches is looked up here.  No allocation. */
static inline bool zone_query_permitted(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *client_ip) {
  if (!cfg || !cfg_acl_query_active(cfg)) return true;
  return query_acl_permits_sa(cfg, zcfg, view_name, client_ip, t_qacl.client_valid ? &t_qacl.client : NULL, t_qacl.key,
                              t_qacl.local_valid ? &t_qacl.local : NULL);
}

/* UPDATE (RFC 2136 §3.3: the server's own policy): a client that allow-query does not let in may not update the zone either; the caller answers REFUSED
 * with EDE 18 (RFC 8914 §4.19).  BIND checks allow-query for a primary zone before allow-update / update-policy (lib/ns/update.c checkqueryacl()) and
 * logs `update 'z/IN' denied due to allow-query` in update-security, ERROR with an update ACL, INFO without.  allow-query-on is part of the check here,
 * as for a query (a request must be allowed by both).  zone_class is IN: the engine serves IN only. */
static bool qe_update_query_acl_denies(const server_config_t *cfg, const zone_config_t *zcfg, const char *view_name, const char *client_ip, const char *zone) {
  if (zone_query_permitted(cfg, zcfg, view_name, client_ip)) return false;
  if (logev_wanted(LOGC_UPDATE_SECURITY, LOG_LVL_ERROR)) {   /* (nothing passes ERROR: neither does INFO) */
    char zn[512];
    logev_name_text(zone, zn, sizeof(zn));
    logev_post(LOGC_UPDATE_SECURITY, qe_update_acl_configured(cfg, zcfg, view_name) ? LOG_LVL_ERROR : LOG_LVL_INFO, client_ip, qe_client_port(),
               "update '%s/IN' denied due to allow-query", zn);
  }
  return true;
}

/* S5 phase B-1: the engine reads the zone image (dns_zone_image.h), not zone_arena_t.records[]. A published version (zone_version_t) carries the image (with the zone level tables:
 * tinydns locations, tags), the response cache state and the generation. RRs are named by their index in the image. */

/* Final TTL serialize_dns_record() writes with an override: the smaller of the two (0xFFFFFFFF = no override). */
static inline uint32_t ttl_with_override(uint32_t ttl, uint32_t override_ttl) {
  return (override_ttl != 0xFFFFFFFF && override_ttl < ttl) ? override_ttl : ttl;
}

/* RRSIG RRs of the owner `name_id` that cover `type_covered`, in zone order (a key rollover leaves several, so no
 * break). owner_override is the QNAME of a wildcard expansion. false only when one does not fit.  f: only those that this client sees, as the set they cover (NULL: a proof of denial, all) */
struct rr_filter;
static bool rr_seen(const zone_image_t *img, uint32_t rr, const struct rr_filter *f);
static bool attach_covering_rrsig_ext(const zone_image_t *img, uint32_t name_id, const char *owner_override,
                                      uint16_t type_covered, uint8_t *res, size_t max_res_len, uint16_t *offset,
                                      compress_ctx_t *comp_ctx, uint16_t *count, uint32_t override_ttl, const struct rr_filter *f) {
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  uint32_t k = zone_image_name_first_rr(img, name_id);
  uint32_t end = k + zone_image_name_rr_count(img, name_id);
  for (; k < end; k++) {
    if (rrs[k].type != 46 /* RRSIG */ || (f && rrs[k].ext_idx != 0 && !rr_seen(img, k, f))) continue;
    uint16_t covered;
    if (zone_image_rrsig_covered(img, k, &covered) != 0 || covered != type_covered)
      continue; // a malformed RRSIG is skipped, not fatal
    if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, owner_override,
                           ttl_with_override(rrs[k].ttl, override_ttl)) < 0)
      return false; // only a full buffer is reported to the caller
    (*count)++;
  }
  return true;
}

static inline bool attach_covering_rrsig(const zone_image_t *img, uint32_t name_id, const char *owner_override,
                                         uint16_t type_covered, uint8_t *res, size_t max_res_len, uint16_t *offset,
                                         compress_ctx_t *comp_ctx, uint16_t *count, const struct rr_filter *f) {
  return attach_covering_rrsig_ext(img, name_id, owner_override, type_covered, res, max_res_len, offset, comp_ctx,
                                   count, 0xFFFFFFFF, f);
}

/* R-31: NSEC3 parameters of the zone's denial proofs, chosen once by build_zone_index() and kept in the image
 * (select_nsec3_params(): Flags 0, SHA-1, salt of 0-255 octets, complete chain first; RFC 5155 §4.1.2, §7.3). */
typedef struct {
  uint32_t chain;  /* chain index in the image, ZONE_IMAGE_NONE when the zone has no NSEC3 RR for the parameters */
  uint8_t algorithm;
  uint16_t iterations;
  uint8_t salt_len;
  const uint8_t *salt;
} zone_n3_t;

/* false when the zone has no usable NSEC3PARAM at apex_name: it then gives NSEC proofs (or none). */
static bool zone_nsec3(const zone_image_t *img, const char *apex_name, zone_n3_t *out) {
  if (img->n3_param_rr == ZONE_IMAGE_NONE) return false;
  if (!domain_names_match_ci(zone_image_name_text(img, zone_image_rr_name(img, img->n3_param_rr)), apex_name))
    return false;
  out->chain = img->n3_chain;
  out->algorithm = img->n3_algorithm;
  out->iterations = img->n3_iterations;
  out->salt_len = img->n3_salt_len;
  out->salt = zone_image_bytes(img, img->n3_salt_off);
  return true;
}

/* RFC 10029 §3.3: does a QT list of n (> 16) entries name a type twice, or the QTYPE of the question?  Linear in n with a bitmap of the
 * 65536 types (8 KB, on this frame only: a long list is rare, and no ordinary query pays for the room). */
static __attribute__((noinline)) bool mqtype_long_list_dup(const uint8_t *list, size_t n, uint16_t qtype) {
  uint64_t seen[65536 / 64];
  memset(seen, 0, sizeof(seen));
  seen[qtype >> 6] |= (uint64_t)1 << (qtype & 63);
  for (size_t i = 0; i < n; i++) {
    const uint16_t t = (uint16_t)((list[2 * i] << 8) | list[2 * i + 1]);
    if ((seen[t >> 6] >> (t & 63)) & 1) return true;
    seen[t >> 6] |= (uint64_t)1 << (t & 63);
  }
  return false;
}

/* RFC 10029 3.1 / 3.3: a QTYPE that is not a data RRTYPE (RFC 6895 3.1): 0 and 65535 are reserved, OPT (41) is a meta-type, and 128-255 are
 * the Q and Meta types (NXNAME 128, RFC 9824 3.5; TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY ...) */
static bool is_non_data_rrtype(uint16_t t) {
    return t == 0 || t == 41 || (t >= 128 && t <= 255) || t == 65535;
}

/* RFC 5155 §7.2.8: NSEC3 RR とそれを覆う RRSIG はハッシュ化した名前の NSEC3 チェーンのデータで、通常の
 * 名前空間の RR ではない。これしか持たない名前は (その下にも RR が無ければ) 存在しないものとして答える
 * (§7.2.2 の Name Error)。AXFR/IXFR はゾーンの全レコードを送るので、この判定を使わない。 */
static bool is_nsec3_chain_rr(const zone_image_t *img, uint32_t rr) {
  uint16_t type = zone_image_rrs(img)[rr].type;
  if (type == 50) return true;
  uint16_t covered = 0;
  return type == 46 && zone_image_rrsig_covered(img, rr, &covered) == 0 && covered == 50;
}

/* B9a (design 3.6b): PowerDNS's LUA records (TYPE 65402 of CLASS IN) are in the zone for the transfer only.  Like PowerDNS with
 * enable-lua-records=no, a query never sees them: not as an answer (not for QTYPE 65402 or ANY), and a name that holds nothing else
 * does not exist (NXDOMAIN).  KariDNS's own Extended AXFR record of the same number (CLASS 65302) is not a zone RR at all. */
static bool rr_not_served(const zone_image_t *img, uint32_t rr) {
  const zone_image_rr_t *r = &zone_image_rrs(img)[rr];
  if (r->type == DNS_TYPE_PDNS_LUA && r->class_val == 1) return true;
  return is_nsec3_chain_rr(img, rr);
}

static resolve_checkpoint_t save_checkpoint(uint16_t *offset, uint16_t *ancount,

                                             uint16_t *nscount, uint16_t *arcount) {
    resolve_checkpoint_t cp = { *offset, *ancount, *nscount, *arcount };
    return cp;
}

STATIC_TEST void restore_checkpoint(const resolve_checkpoint_t *cp, uint16_t *offset,
                                uint16_t *ancount, uint16_t *nscount, uint16_t *arcount) {
    *offset = cp->offset;
    *ancount = cp->ancount;
    *nscount = cp->nscount;
    *arcount = cp->arcount;
}

/* RR rr は「今このクエリ時点で」応答に含めるべきかを判定する。
 * 含めるべきならtrueを返し、*effective_ttl_out に配信すべきTTLを書く
 * (通常のRRならイメージのTTLをそのままコピーするだけ)。
 * 含めるべきでなければfalseを返す(呼び出し側はこのRRを無視する)。
 *
 * tinydns の時刻・location、ECSタグ、LOCATIONタグはイメージの ext[] にあり、無いRR(制限のないRR)は
 * 即座にtrueを返す。 */
STATIC_TEST bool image_rr_currently_valid(const zone_image_t *img, uint32_t rr, time_t now,
                                          const char client_loc[2],
                                          const char *client_ecs_tag,
                                          const char *client_loc_tag,
                                          uint32_t *effective_ttl_out) {
    return zone_image_rr_valid(img, rr, now, client_loc, client_ecs_tag, client_loc_tag, effective_ttl_out);
}

/* The common case (an RR with no ext[] entry) without the call */
static inline bool rr_valid(const zone_image_t *img, uint32_t rr, time_t now, const char client_loc[2],
                            const char *client_ecs_tag, const char *client_loc_tag, uint32_t *effective_ttl_out) {
    if (zone_image_rrs(img)[rr].ext_idx == 0) {
        *effective_ttl_out = zone_image_rr_ttl(img, rr);
        return true;
    }
    return image_rr_currently_valid(img, rr, now, client_loc, client_ecs_tag, client_loc_tag, effective_ttl_out);
}

/* RDATA decoded as text for CNAME/DNAME/NS targets. A raw RR (generic_data) has no fields in the builder, so it
 * has no target here either. */
static inline bool rr_target_text(const zone_image_t *img, uint32_t rr, char *buf, size_t cap) {
  if (zone_image_rrs(img)[rr].flags & ZONE_IMAGE_RR_RAW) return false;
  return zone_image_rr_target(img, rr, buf, cap) == 0;
}

/* Additional セクションに載せる名前 (MX/SRV/NS のターゲット) を glue に加える。同じ名前は 1 回だけ、16 個まで。 */
STATIC_TEST void collect_additional_rr_glue(const zone_image_t *img, uint32_t rr, glue_list_t *glue) {
  if (!img || !glue || glue->minimal) return;
  uint16_t t = zone_image_rr_type(img, rr);
  // MX (RFC 1035 §3.3.9), SRV (RFC 2782), NS: the target is the first name after the fixed fields
  if (t != 15 && t != 33 && t != 2) return;
  char target[DNS_NAME_TEXT_SIZE];
  if (!rr_target_text(img, rr, target, sizeof(target))) return; // a decoded name is never empty (the root is ".")

  for (int k = 0; k < glue->count; k++) {
    if (strcasecmp(glue->targets[k], target) == 0) {
      return;
    }
  }
  if (glue->count < 16) {
    strlcpy(glue->targets[glue->count++], target, sizeof(glue->targets[0]));
  }
}

/* 応答に載せるRRの絞り込み条件 (tinydns の location / 時刻、ECS / location タグ)。answer_scope が
 * NULL でなければ、見たRRごとに note_ecs_variant() で ECS SCOPE を記録する (Answer セクション用)。 */
typedef struct rr_filter {
  const char *client_loc;     /* char[2] */
  const char *client_ecs_tag;
  const char *client_loc_tag;
  uint8_t zone_scope;
  uint8_t *answer_scope;
} rr_filter_t;

static bool rr_seen(const zone_image_t *img, uint32_t rr, const struct rr_filter *f) {
  uint32_t ttl;
  return rr_valid(img, rr, (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &ttl);
}

enum { RRSIG_NONE, RRSIG_REQUIRED, RRSIG_OPTIONAL };

static inline void note_ecs_variant(const zone_image_t *img, uint32_t rr, uint16_t qtype, uint8_t zone_scope,
                                    uint8_t *answer_scope);

/* O-16 / R-03: 1 つの RRset (owner と type が同じRR全部) を書き、続けてその RRSIG を書く。
 * RRset のRRは隣り合わせにし、RRSIG を途中に挟まない (RFC 2181 §5、BIND/Unbound と同じ並び)。
 * name_id は owner のイメージ上の番号 (ZONE_IMAGE_NONE なら RRset は無い)、owner_override は
 * ワイルドカード展開のときの QNAME。
 * - RRset が入りきらない: RRset を丸ごと取り消して -1 (RFC 2181 §9: RRset の一部だけを返さない。呼び出し側で TC)。
 * - RRSIG が入りきらない: RRSIG だけ取り消す。rrsig_mode が RRSIG_REQUIRED (Answer / Authority) なら -1
 *   (RFC 4035 §3.1.1: TC を立てる)、RRSIG_OPTIONAL (Additional) なら RRset を残して成功扱い
 *   (§3.1.1: "MUST NOT set the TC bit solely because these RRSIG RRs didn't fit")。
 * 戻り値は書いたRR数 (有効なRRが無ければ 0)。 */
static int emit_rrset(const zone_image_t *img, uint32_t name_id, const char *owner_override, uint16_t type,
                      uint16_t qclass, const rr_filter_t *f, int rrsig_mode, uint8_t *res, size_t max_res_len,
                      uint16_t *offset, compress_ctx_t *comp_ctx, uint16_t *count, glue_list_t *glue) {
  if (name_id == ZONE_IMAGE_NONE) return 0;
  uint16_t start_offset = *offset, start_count = *count;
  time_t now = (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0;
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  int written = 0;
  uint32_t k = zone_image_name_first_rr(img, name_id);
  uint32_t end = k + zone_image_name_rr_count(img, name_id);
  for (; k < end; k++) {
    if (rrs[k].type != type) continue;
    if (rr_not_served(img, k)) continue; // RFC 5155 §7.2.8 / LUA: 否定の証明でだけ書く (attach_nsec3_record)
    if (qclass != 255 && qclass != rrs[k].class_val) continue;
    if (f->answer_scope) note_ecs_variant(img, k, type, f->zone_scope, f->answer_scope);
    uint32_t eff_ttl;
    if (!rr_valid(img, k, now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &eff_ttl))
      continue;
    if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, owner_override, eff_ttl) < 0) {
      *offset = start_offset;
      *count = start_count;
      return -1;
    }
    (*count)++;
    written++;
    if (glue) collect_additional_rr_glue(img, k, glue);
    /* B8t-1: a zone with restricted SOA RRs answers with the first SOA the client sees, never with several (as tinydns does, djbdns 1.05;
     * RFC 2181 §6.1: one SOA per zone) */
    if (type == 6 && (img->flags & ZONE_IMAGE_F_SOA_ATTR)) break;
  }
  if (written == 0 || rrsig_mode == RRSIG_NONE || type == 46) return written;
  uint16_t rrset_offset = *offset, rrset_count = *count;
  if (!attach_covering_rrsig(img, name_id, owner_override, type, res, max_res_len, offset, comp_ctx, count, f)) {
    *offset = rrset_offset;
    *count = rrset_count;
    if (rrsig_mode == RRSIG_REQUIRED) return -1;
    t_resolve_additional_cut = true;   /* (the RRset stays without its signatures: a larger answer has them) */
  }
  return written;
}

/* R-03: name はこのゾーンの権威データか。頂点より下の名前 (name 自身を含む) に NS RRset (or a Delegation Type that takes its place) があれば、そこはゾーン
 * カットで、name はグルー (権威データではなく署名されない。RFC 4035 §2.2、RFC 1034 §4.2.1)。 */
static bool name_is_authoritative(const zone_image_t *img, const char *name, const char *apex) {
  if (!domain_name_is_at_or_below(name, apex)) return false;
  for (const char *n = name; n && *n && !domain_names_match_ci(n, apex);) {
    uint32_t id = zone_image_find_name(img, n);
    if (id != ZONE_IMAGE_NONE && (zone_image_name_flags(img, id) & (ZONE_IMAGE_NAME_CUT | ZONE_IMAGE_NAME_DELEG))) return false;
    n = strchr_unescaped(n, '.');
    if (n) n++;
  }
  return true;
}

/* target (イメージ上の番号 id) の A と AAAA を Additional セクションに書く (RRset ごとに、A の後に AAAA)。
 * DO=1 で target がこのゾーンの権威データなら RRSIG も付ける (R-03、RFC 4035 §3.1.1。入りきらなければ
 * RRSIG だけ落とし TC は立てない)。戻り値: 書いたRR数、入りきらなければ -1。 */
static int append_additional_from_zone(const zone_image_t *img, const char *apex, const char *target, uint32_t id,
                                        bool dnssec_ok, const rr_filter_t *f, uint8_t *res, size_t max_res_len,
                                        uint16_t *offset, compress_ctx_t *comp_ctx, uint16_t *arcount) {
  if (id == ZONE_IMAGE_NONE) return 0;
  int mode = (dnssec_ok && name_is_authoritative(img, target, apex)) ? RRSIG_OPTIONAL : RRSIG_NONE;
  static const uint16_t types[2] = { 1, 28 };
  int total = 0;
  for (int t = 0; t < 2; t++) {
    int w = emit_rrset(img, id, NULL, types[t], 255, f, mode, res, max_res_len, offset, comp_ctx, arcount, NULL);
    if (w < 0) return -1;
    total += w;
  }
  return total;
}

/* No other zone of the view has an address for `target` now.  Does a zone that comes later give the version of this zone a new generation (zone_glue_refresh_dependents()), so that the
 * cached answer goes?  Only for the targets in the version's list.  There is none when additional-from-auth was not yes when the version was made (a reconfig does not make it again),
 * and it ends at MAX_PRELINK_TARGETS; only a full list is searched. */
static bool glue_target_watched(const zone_glue_t *g, const char *target) {
  if (!g) return false;
  if (!g->cut) return true;
  for (int i = 0; i < g->count; i++)
    if (domain_names_match_ci(g->targets[i], target)) return true;
  return false;
}

/* Additional-section addresses ignore ECS data (RFC 7871 §7.4: "Addresses in the Additional section SHOULD therefore ignore ECS
 * data"; §7.3.1: a resolver does not tie them to a network, so a tailored address would be cached for every client): the records
 * are chosen as for a query without ECS, i.e. only the ones without an ECS tag ($ECS-SUBNET default / none).  Location tags and
 * tinydns locations come from the client's own address and still apply. */
STATIC_TEST bool append_glue_records(const zone_image_t *img, const char *target,
                                     const char *zone_apex, uint8_t *res,
                                     size_t max_res_len, uint16_t *offset,
                                     compress_ctx_t *comp_ctx, uint16_t *arcount,
                                     const char client_loc[2],
                                     const char *client_loc_tag,
                                     additional_from_auth_t policy,
                                     const glue_sibling_ctx_t *sib_ctx, bool dnssec_ok) {

  if (!img || !target || policy == ADDITIONAL_AUTH_NO) return true;
  uint32_t id = zone_image_find_name(img, target);

  // 1. Fast path: the prelinked glue (zone_glue_track_build(): this zone's own A/AAAA of a NS/MX/SRV target,
  //    the RRs in zone order). It carries no RRSIGs, so DO=1 takes the lookup below (R-03).
  if (!dnssec_ok && id != ZONE_IMAGE_NONE && (zone_image_name_flags(img, id) & ZONE_IMAGE_NAME_GLUE) &&
      (policy != ADDITIONAL_AUTH_IN_DOMAIN || domain_name_is_at_or_below(target, zone_apex))) {
    time_t tinydns_now = (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0;
    uint16_t start_offset = *offset, start_arcount = *arcount;
    const zone_image_rr_t *rrs = zone_image_rrs(img);
    uint32_t k = zone_image_name_first_rr(img, id);
    uint32_t end = k + zone_image_name_rr_count(img, id);
    int linked = 0;
    for (; k < end; k++) {
      if (rrs[k].type != 1 && rrs[k].type != 28) continue;
      if (++linked > 32) break; // MAX_MATCH_RECS of zone_glue_track_build()
      uint32_t eff_ttl;
      if (!rr_valid(img, k, tinydns_now, client_loc, NULL, client_loc_tag, &eff_ttl)) continue;
      if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, NULL, eff_ttl) < 0) {
        // RFC 2181 §9: この名前のアドレスは一部だけ残さない
        *offset = start_offset;
        *arcount = start_arcount;
        return false;
      }
      (*arcount)++;
    }
    return true;
  }

  rr_filter_t f = { client_loc, NULL, client_loc_tag, 0, NULL };

  // 2. In-zone search (covers in-domain glue and out-of-zone glue in this zone)
  if (policy == ADDITIONAL_AUTH_IN_DOMAIN && !domain_name_is_at_or_below(target, zone_apex)) {
    return true;
  }

  int w = append_additional_from_zone(img, zone_apex, target, id, dnssec_ok, &f, res, max_res_len, offset,
                                      comp_ctx, arcount);
  if (w < 0) return false;
  if (w > 0) return true;

  // 3. Fallback: Search sibling authoritative zones in view dynamically if policy == ADDITIONAL_AUTH_YES
  if (policy == ADDITIONAL_AUTH_YES && sib_ctx && sib_ctx->view) {
    zref_t sib_pel;
    zone_db_entry_t *sib_entry = find_zone_for_query_zref(sib_ctx->view, sib_ctx->cfg, target, 0, &sib_pel);
    if (!sib_entry && zref_present(&sib_pel)) {
      /* a sibling zone that is in the directory and not in memory (D1a): no glue from it now, the answer is not stored, the zone is asked for in the background */
      t_resolve_sibling_glue = true;
      bg_fetch_nonresident(sib_ctx->view, &sib_pel);
    }
    if (!sib_entry && !t_resolve_sibling_glue && !glue_target_watched(sib_ctx->glue, target)) t_resolve_sibling_glue = true;
    if (sib_entry) {
      zone_version_t *sib_arena = zone_version_for(sib_entry, sib_ctx->cfg);
      const zone_image_t *sib = sib_arena ? sib_arena->image : NULL;
      if (sib != img || (!t_resolve_sibling_glue && !glue_target_watched(sib_ctx->glue, target))) t_resolve_sibling_glue = true; /* C1: the answer depends on another zone's version: not cached */
      /* allow-query of the sibling zone: no glue from a zone this client may not query */
      if (sib && sib != img && sib_ctx->cfg && cfg_acl_query_active(sib_ctx->cfg) &&
          !zone_query_permitted(sib_ctx->cfg, zone_entry_config(sib_ctx->cfg, sib_entry), sib_ctx->view->name, sib_ctx->client_ip))
        return true;
      /* RFC 1034 §4.3.5, RFC 1035 §3.3.13: a sibling secondary whose EXPIRE has passed gives no glue, unless it serves stale (RFC 8767 §4: then the
       * glue is its data, and the answer carries EDE 3, RFC 8914 §4.4; set below when an address was added) */
      bool sib_stale = false;
      if (sib && sib != img) {
        const int zx = zone_expiry_state(sib_ctx->cfg, sib_entry);
        if (zx == ZX_EXPIRED) return true;
        sib_stale = zx == ZX_STALE;
      }
      if (sib && sib != img) {
        /* C2: the sibling's records are chosen with the sibling's own tag definitions, as for a CNAME into another zone
         * (resolve_name_answer()); a sibling whose SOA this client does not see gives no glue (B8t-1).  Its view is taken
         * without ECS, as above (RFC 7871 §7.4), and the ECS SCOPE is not touched. */
        const zone_config_t *sib_zcfg = sib_ctx->cfg ? zone_entry_config(sib_ctx->cfg, sib_entry) : NULL;
        zone_image_view_t sv;
        zone_client_view(sib, sib_ctx->cfg, sib_zcfg, sib_ctx->client_ip, false, NULL, 0, &sv, NULL);
        if ((sib->flags & ZONE_IMAGE_F_SOA_ATTR) && zone_image_visible_soa(sib, &sv, NULL) == ZONE_IMAGE_NONE) return true;
        rr_filter_t sf = { sv.loc, NULL, sv.loc_tag, 0, NULL };
        const uint16_t sib_arcount0 = *arcount;
        const int sib_rc = append_additional_from_zone(sib, sib_entry->domain, target, zone_image_find_name(sib, target), dnssec_ok,
                                                       &sf, res, max_res_len, offset, comp_ctx, arcount);
        /* (also when the A fits and the AAAA does not: the address that stays is stale data) */
        if (sib_stale && *arcount != sib_arcount0) t_resolve_xzone_stale = true;
        if (sib_rc < 0) return false;
      }
    }
  }

  return true;
}

STATIC_TEST bool nsec_covers_name(const zone_image_t *img, uint32_t rr, const char *name) {
  char next[DNS_NAME_TEXT_SIZE];
  if (!img || rr == ZONE_IMAGE_NONE || !name || zone_image_rr_type(img, rr) != 47 ||
      zone_image_rr_target(img, rr, next, sizeof(next)) != 0)
    return false;
  const char *owner = zone_image_name_text(img, zone_image_rr_name(img, rr));
  int cmp_wrap = compare_canonical_name(owner, next);
  if (cmp_wrap < 0) {
    return (compare_canonical_name(owner, name) <= 0 &&
            compare_canonical_name(name, next) < 0);
  } else {
    return (compare_canonical_name(owner, name) <= 0 ||
            compare_canonical_name(name, next) < 0);
  }
}

/* NSEC index built at freeze (sorted in canonical order, RFC 4034 §6.1). No linear fallback (X-22): a zone whose
 * index could not be allocated is not loaded, so a zone without the index has no NSEC RRs. Returns the NSEC RR
 * (image index) that covers name, ZONE_IMAGE_NONE if there is none. */
STATIC_TEST uint32_t find_covering_nsec(const zone_image_t *img, const char *name) {
  if (!img || !name || img->n_nsec == 0) return ZONE_IMAGE_NONE;
  uint32_t best = zone_image_nsec_floor(img, name);
  // name is strictly smaller than the first NSEC owner: the last NSEC covers it (wrap-around, RFC 4034 §4.1.1)
  uint32_t rr = zone_image_nsec_rr(img, best != ZONE_IMAGE_NONE ? best : img->n_nsec - 1);
  return nsec_covers_name(img, rr, name) ? rr : ZONE_IMAGE_NONE;
}

/* The parent of a name (text form, absolute: ends in '.'): the name after its first unescaped '.'.  The parent of a top-level name
 * ("test.") is the root: with to_root the name's own final "." is returned, otherwise NULL (only a walk in the root zone goes up to the
 * root; in any other zone the apex stops the walk first).  NULL for the root itself.  The result points into name (no copy). */
static const char *name_parent_text(const char *name, bool to_root) {
  const char *dot = strchr_unescaped(name, '.');
  if (!dot || dot == name) return NULL;
  if (dot[1] != '\0') return dot + 1;
  return to_root ? dot : NULL;
}

/* The closest common ancestor of two names (canonical text, case ignored): the part of `name` from that label on (no copy), `name` itself when `other` is at or
 * below it, its end (the final "." or the NUL) when they have only the root in common */
static const char *common_ancestor(const char *name, const char *other) {
  size_t i = dns_name_len_no_root(name, strlen(name)), j = dns_name_len_no_root(other, strlen(other));
  const char *best = name + i;
  while (i > 0 && j > 0 && dns_ascii_ncase_eq(name + i - 1, other + j - 1, 1)) {
    i--;
    j--;
    if (name[i] == '.' && !dns_char_is_escaped(name, i) && !dns_char_is_escaped(other, j)) best = name + i + 1;
  }
  const bool name_ends = i == 0 || (name[i - 1] == '.' && !dns_char_is_escaped(name, i - 1));
  const bool other_ends = j == 0 || (other[j - 1] == '.' && !dns_char_is_escaped(other, j - 1));
  return (i == 0 || j == 0) && name_ends && other_ends ? name + i : best;
}

/* Is something below `name` there for this client?  pos: the first owner behind it in the canonical order, which is below it; those below it follow one another.  The first record decides nearly always: only
 * names that this client does not see are passed over (a LUA record counts: the name above it is there).  After ENT_LOOK_MAX records of such names the answer is yes, so that a large hidden part of a zone does not make
 * each question for its top a walk through all of it (then the client learns that there is something, and not what) */
#define ENT_LOOK_MAX 1000
static bool below_visible(const zone_image_t *img, const char *name, uint32_t pos, time_t now, const rr_filter_t *f) {
  unsigned looks = 0;
  for (const uint32_t n = zone_image_canon_count(img); pos < n; pos++) {
    const uint32_t id = zone_image_canon_name(img, pos);
    if (looks > 0 && !domain_name_is_at_or_below(zone_image_name_text(img, id), name)) return false;
    uint32_t k = zone_image_name_first_rr(img, id), ttl;
    for (const uint32_t end = k + zone_image_name_rr_count(img, id); k < end; k++) {
      if (++looks > ENT_LOOK_MAX) return true;
      if (f->answer_scope) note_ecs_variant(img, k, 255, f->zone_scope, f->answer_scope);
      if (rr_valid(img, k, now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &ttl)) return true;
    }
  }
  return false;
}

/* Does `name` exist for this client?  With up: *up is where a walk towards the apex goes on, the closest ancestor that can exist (it, or a name below it, has an RR;
 * NULL: none, the root only with to_root).  The owners at or below an ancestor are one run in the canonical order and `name` sorts into it, so the owner
 * before `name` or the one after it is in the run of every ancestor that exists: the one search that looks for an empty non-terminal also tells
 * how far up nothing is, and a walk costs the same however many labels the QNAME has.  An answer that comes from a wildcard because the name is hidden from this client's subnet depends on the subnet: the
 * records looked at count for f->answer_scope, whatever their type (RFC 7871 §7.2.1). */
static bool name_exists_for(const zone_image_t *img, const char *name, const rr_filter_t *f, bool to_root, const char **up) {
  if (up) *up = name ? name_parent_text(name, to_root) : NULL;
  if (!img || !name || img->n_names == 0) return false;
  time_t tinydns_now = (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0;

  // (a) Exact match
  uint32_t id = zone_image_find_name(img, name);
  if (id != ZONE_IMAGE_NONE) {
    uint32_t k = zone_image_name_first_rr(img, id);
    uint32_t end = k + zone_image_name_rr_count(img, id);
    for (; k < end; k++) {
      if (rr_not_served(img, k)) continue; // RFC 5155 §7.2.8, LUA
      uint32_t eff_ttl;
      if (f->answer_scope) note_ecs_variant(img, k, 255, f->zone_scope, f->answer_scope);
      if (rr_valid(img, k, tinydns_now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &eff_ttl)) return true;
    }
  }

  // (b) Empty Non-Terminal (ENT) check: the owner that follows name in canonical order
  const uint32_t floor_pos = zone_image_canon_floor(img, name, NULL);
  const uint32_t pos = floor_pos == ZONE_IMAGE_NONE ? 0 : floor_pos + 1;
  const char *before = floor_pos == ZONE_IMAGE_NONE ? NULL : zone_image_name_text(img, zone_image_canon_name(img, floor_pos));
  const char *after = pos >= zone_image_canon_count(img) ? NULL : zone_image_name_text(img, zone_image_canon_name(img, pos));

  // 正規順序で name の次に来る名前が name の下にあれば、name は空の非終端 (ENT).  (one whose names below are all hidden from this client does not exist for it, RFC 4592 2.2.2; *up is the parent then.  Not in a
  // zone with NSEC or NSEC3 records: these say to everybody that it exists, and a validator would refuse an answer that says otherwise)
  if (after && domain_name_is_at_or_below(after, name) && !domain_names_match_ci(after, name))
    return zone_image_nsec_count(img) > 0 || img->n3_param_rr != ZONE_IMAGE_NONE || below_visible(img, name, pos, tinydns_now, f);
  if (up && id == ZONE_IMAGE_NONE) {
    const char *a = before ? common_ancestor(name, before) : NULL, *b = after ? common_ancestor(name, after) : NULL;
    if (!a || (b && b < a)) a = b;                        /* (both point into name: the one further left has more labels) */
    *up = a && a[0] != '\0' && (a[0] != '.' || to_root) ? a : NULL;
  }
  return false;
}

STATIC_TEST bool name_exists_up(const zone_image_t *img, const char *name, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag,
                                bool to_root, const char **up) {
  const rr_filter_t f = { client_loc, client_ecs_tag, client_loc_tag, 0, NULL };
  return name_exists_for(img, name, &f, to_root, up);
}

STATIC_TEST bool name_exists_in_zone(const zone_image_t *img, const char *name, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag) {
  return name_exists_up(img, name, client_loc, client_ecs_tag, client_loc_tag, false, NULL);
}

/* the zone apex is the root (its text is "." or "") */
static inline bool apex_is_root(const char *apex) {
  return apex && (apex[0] == '\0' || (apex[0] == '.' && apex[1] == '\0'));
}

/* "*." followed by the name of the closest encloser (RFC 4592 §2.1.1, RFC 4035 §3.1.3, RFC 5155 §7.2): the wildcard of the root is
 * "*.", not "*.." (an empty label: no hash, no lookup, a wrong canonical order).  enc_len: the length of encloser.  false = too long. */
static bool wildcard_at(const char *encloser, size_t enc_len, char *out, size_t out_sz) {
  if (apex_is_root(encloser)) enc_len = 0;
  if (enc_len + 3 > out_sz) return false;
  out[0] = '*';
  out[1] = '.';
  memcpy(out + 2, encloser, enc_len);
  out[2 + enc_len] = '\0';
  return true;
}

STATIC_TEST const char *find_closest_encloser(const zone_image_t *img, const char *qname, const char *zone_apex, const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag) {
  if (!img || !qname || !zone_apex || img->n_names == 0)
    return zone_apex;
  for (const char *parent = name_parent_text(qname, false), *up = NULL; parent != NULL; parent = up) {
    if (domain_names_match_ci(parent, zone_apex))
      return zone_apex;
    if (!domain_name_is_at_or_below(parent, zone_apex))
      break; // Outside zone apex

    if (name_exists_up(img, parent, client_loc, client_ecs_tag, client_loc_tag, false, &up)) return parent;
  }
  return zone_apex;
}


/* RFC 5155 §5 / RFC 4034 §6.2: NSEC3 ハッシュの入力は、完全修飾・非圧縮・英字小文字化した
 * ワイヤ形式のオーナー名。表示形式のエスケープ (\., \DDD) はオクテットに戻す。失敗なら 0。 */
STATIC_TEST size_t name_to_canonical_wire(const char *name, uint8_t *wire, size_t max_wire) {
    if (!name || max_wire < 1) return 0;
    long w = write_uncompressed_name_ext(wire, 0, max_wire, name, true);
    return w > 0 ? (size_t)w : 0;
}

STATIC_TEST bool compute_nsec3_hash(const char *name, uint8_t algo, uint16_t iterations,
                               const uint8_t *salt, size_t salt_len,
                               char *out_b32, size_t out_b32_sz) {
    if (algo != 1) return false;
    uint8_t wire[256];
    size_t wire_len = name_to_canonical_wire(name, wire, sizeof(wire));
    if (wire_len == 0) return false;

    uint8_t digest[20];
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, wire, wire_len);
    if (salt_len > 0) SHA1_Update(&ctx, salt, salt_len);
    SHA1_Final(digest, &ctx);

    for (uint16_t i = 0; i < iterations; i++) {
        SHA1_Init(&ctx);
        SHA1_Update(&ctx, digest, 20);
        if (salt_len > 0) SHA1_Update(&ctx, salt, salt_len);
        SHA1_Final(digest, &ctx);
    }
    dns_base32hex_encode(digest, 20, out_b32, out_b32_sz);
    return true;
}

STATIC_TEST bool nsec3_covers_hash(const char *owner_hash, const char *next_hash, const char *target_hash) {
    if (!owner_hash || !next_hash || !target_hash) return false;
    int cmp_owner_next = strcasecmp(owner_hash, next_hash);
    int cmp_owner_tgt = strcasecmp(owner_hash, target_hash);
    int cmp_tgt_next = strcasecmp(target_hash, next_hash);

    if (cmp_owner_next < 0) {
        return (cmp_owner_tgt < 0 && cmp_tgt_next < 0);
    } else if (cmp_owner_next > 0) {
        return (cmp_owner_tgt < 0 || cmp_tgt_next < 0);
    } else {
        return (cmp_owner_tgt != 0);
    }
}

/* RFC 5155 §7.2: every NSEC3 RR of an answer belongs to the chain whose parameters were used for hashing, i.e.
 * the NSEC3PARAM the zone's proofs use. The chain is sorted in hash order (zone_image_freeze()), so both lookups
 * are binary searches (R-34); a zone without a chain for these parameters has no usable NSEC3 RR. `chain` is the
 * chain index (zone_n3_t.chain, ZONE_IMAGE_NONE: none). Both return an RR (image index) or ZONE_IMAGE_NONE. */
STATIC_TEST uint32_t find_matching_nsec3(const zone_image_t *img, uint32_t chain, const char *hash_b32,
                                         const char *apex) {
    if (!img || chain == ZONE_IMAGE_NONE || !hash_b32 || !apex) return ZONE_IMAGE_NONE;
    size_t tlen = strlen(hash_b32);
    uint32_t count = zone_image_n3chain(img, chain)->count;
    for (uint32_t i = zone_image_n3chain_lower_bound(img, chain, hash_b32, tlen); i < count; i++) {
        size_t hlen;
        const char *owner = zone_image_n3chain_hash(img, chain, i, &hlen);
        if (hlen != tlen || strncasecmp(owner, hash_b32, tlen) != 0) break;
        /* RFC 5155 §3: the owner is the hashed label directly below the zone apex. */
        if (domain_names_match_ci(owner + hlen + 1, apex)) return zone_image_n3chain_rr(img, chain, i);
    }
    return ZONE_IMAGE_NONE;
}

STATIC_TEST uint32_t find_covering_nsec3(const zone_image_t *img, uint32_t chain, const char *target_hash) {
    if (!img || chain == ZONE_IMAGE_NONE || !target_hash) return ZONE_IMAGE_NONE;
    uint32_t count = zone_image_n3chain(img, chain)->count;
    if (count == 0) return ZONE_IMAGE_NONE;
    /* RFC 5155 §3.1.7: the covering RR is the last one in hash order whose owner hash is below the target; below
     * the first owner, the last RR of the chain covers the target (its next hash wraps to the first owner). */
    uint32_t i = zone_image_n3chain_lower_bound(img, chain, target_hash, strlen(target_hash));
    uint32_t idx = i > 0 ? i - 1 : count - 1;
    uint32_t rr = zone_image_n3chain_rr(img, chain, idx);
    size_t hlen;
    const char *owner = zone_image_n3chain_hash(img, chain, idx, &hlen);
    char owner_hash[64];
    if (hlen >= sizeof(owner_hash)) return ZONE_IMAGE_NONE;
    memcpy(owner_hash, owner, hlen);
    owner_hash[hlen] = '\0';
    /* the next hashed owner is raw octets in the RDATA (RFC 5155 §3.2); the hash labels are base32hex (§3.3) */
    zone_image_nsec3_t v;
    char next_hash[512];
    if (zone_image_nsec3(img, rr, &v) != 0 || v.next_len == 0 || v.next_len > 255) return ZONE_IMAGE_NONE;
    dns_base32hex_encode(v.next, v.next_len, next_hash, sizeof(next_hash));
    return nsec3_covers_hash(owner_hash, next_hash, target_hash) ? rr : ZONE_IMAGE_NONE;
}

STATIC_TEST bool find_next_closer_name(const char *qname, const char *encloser, char *out, size_t out_sz) {
    if (!qname || !encloser || !out || out_sz == 0) return false;
    if (!domain_name_is_at_or_below(qname, encloser) || domain_names_match_ci(qname, encloser)) return false;
    /* RFC 5155 §1.3: next closer name = closest encloser に qname のラベルを 1 つ足した名前。
     * ラベル境界はエスケープされない '.' だけ。出力は末尾ドットなし。 */
    const char *start = qname;
    for (;;) {
        const char *dot = strchr_unescaped(start, '.');
        if (!dot) return false;
        if (domain_names_match_ci(dot + 1, encloser)) break;
        if (dot[1] == '\0') return false;
        start = dot + 1;
    }
    size_t nc_len = dns_name_len_no_root(start, strlen(start));
    if (nc_len + 1 >= out_sz) return false;
    memcpy(out, start, nc_len);
    out[nc_len] = '\0';
    return true;
}

/* O-17: 否定の証明に使う NSEC / NSEC3 を、その RRSIG と一緒に Authority に 1 回だけ書く (同じ RR が next closer の
 * cover とワイルドカードの証明を兼ねることがある。RFC 2181 §5: RRset に重複を入れない)。ttl は配信する TTL
 * (tinydns の有効期限による値。0xFFFFFFFF ならRRの TTL)。false = 入りきらない: 呼び出し側は証明を
 * 取り消して TC を立てる (RFC 4035 §3.1.1、§3.1.3)。attached[] は書いたRR (イメージ内のアドレスで区別する)。 */
static bool attach_denial_record(const zone_image_t *img, uint32_t rr, uint32_t ttl,
                                 uint8_t *res, size_t max_res_len, uint16_t *offset,
                                 compress_ctx_t *comp_ctx, uint16_t *nscount,
                                 const zone_image_rr_t **attached, int *attached_count) {
    if (rr == ZONE_IMAGE_NONE) return true;
    const zone_image_rr_t *key = &zone_image_rrs(img)[rr];
    for (int i = 0; i < *attached_count; i++) {
        if (attached[i] == key) return true;
    }
    if (*attached_count < DENIAL_ATTACHED_MAX) attached[(*attached_count)++] = key;

    if (image_serialize_rr(img, rr, res, max_res_len, offset, comp_ctx, NULL,
                           ttl != 0xFFFFFFFF ? ttl : key->ttl) < 0) {
        return false;
    }
    (*nscount)++;
    return attach_covering_rrsig(img, key->name_id, NULL, key->type, res, max_res_len, offset, comp_ctx, nscount, NULL);
}

STATIC_TEST bool attach_nsec3_record(const zone_image_t *img, uint32_t rr,
                                uint8_t *res, size_t max_res_len, uint16_t *offset,
                                compress_ctx_t *comp_ctx, uint16_t *nscount,
                                const zone_image_rr_t **attached, int *attached_count) {
    return attach_denial_record(img, rr, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx, nscount,
                                attached, attached_count);
}

/* 0.7 (audit Low): a proof that RFC 4035 §3.1.3 (NSEC) or RFC 5155 §7.2 (NSEC3) requires in a negative or wildcard answer, and that the
 * signed zone does not hold (a gap in its chain: the signer's fault, the server cannot make the record).  The answer goes out as before,
 * without it (the validator then fails it); the operator is told at warning, category dnssec, as BIND reports damaged zone data at
 * warning.  On the query path: logev_post() (a record into the worker's ring, the category's rate limit), no allocation, and at most
 * one line per zone a minute (last_denial_gap_log; a CAS, so two workers do not both write it).  Only reached when the proof is missing. */
#define DENIAL_GAP_LOG_INTERVAL 60
/* The NSEC3 that covers `hash` has the Opt-Out flag (RFC 5155 §3.1.2.1: the least significant bit of Flags, the second octet of the RDATA): a
 * name in its span may lawfully have no NSEC3 of its own (an empty non-terminal above an unsigned delegation, §6), so no gap is said. */
static bool nsec3_opt_out_at(const zone_image_t *img, uint32_t chain, const char *hash) {
  uint32_t c = find_covering_nsec3(img, chain, hash);
  return c != ZONE_IMAGE_NONE && zone_image_rr_rdlen(img, c) >= 2 && (zone_image_rr_rdata(img, c)[1] & 1);
}
#define DENIAL_GAP_SLOTS 64u
#ifdef KARIDNS_UNIT_TEST
_Atomic time_t g_denial_gap_log[DENIAL_GAP_SLOTS];       /* (a test resets it and asks whether a gap was said) */
#else
static _Atomic time_t g_denial_gap_log[DENIAL_GAP_SLOTS];
#endif
static void note_denial_gap(zone_db_entry_t *e, const char *name, const char *what) {
  if (!e || !logev_wanted(LOGC_DNSSEC, LOG_LVL_WARNING)) return;
  time_t now = time(NULL);
  /* the time of the last note is kept in a small table, not in the entry (0.7 S5: the entry of a light attach has no room for it and no memory is made here): two zones whose ids collide share one limit */
  _Atomic time_t *slot = &g_denial_gap_log[e->id % DENIAL_GAP_SLOTS];
  time_t last = atomic_load_explicit(slot, memory_order_relaxed);
  if (last != 0 && now >= last && now - last < DENIAL_GAP_LOG_INTERVAL) return;
  if (!atomic_compare_exchange_strong_explicit(slot, &last, now, memory_order_relaxed, memory_order_relaxed)) return;
  char zn[DNS_NAME_TEXT_SIZE], qn[DNS_NAME_TEXT_SIZE];
  logev_name_text(e->domain, zn, sizeof(zn));
  logev_name_text(name ? name : "", qn, sizeof(qn));
  logev_post(LOGC_DNSSEC, LOG_LVL_WARNING, NULL, 0, "[DNSSEC] zone '%s': no %s for '%s': the answer goes out without that proof (the zone's "
             "denial chain has a gap: sign the zone again); said once a minute", zn, what, qn);
}

/* RFC 5155 §7.2.1: the closest provable encloser of qname, for the closest encloser proof of a name error (§7.2.2), a DS NODATA (§7.2.4) and
 * a referral (§7.2.7).  It is the closest encloser (find_closest_encloser()) when an NSEC3 matches it.  When none does and the NSEC3 that
 * covers its hash has the Opt-Out flag, the closest encloser is an empty non-terminal that exists only above insecure delegations (§7.1:
 * it "MUST have a corresponding NSEC3 RR, unless the empty non-terminal is only derived from an insecure delegation covered by an Opt-Out
 * NSEC3 RR") and cannot be proved; "the closest enclosing authoritative name is used instead" (§7.2.1): the closest ancestor that an NSEC3
 * matches, the walk going on through names whose hash is in an Opt-Out span.  The validator then finds that name matched and the name one
 * label longer covered (§8.3).  *match = the matching NSEC3, ZONE_IMAGE_NONE when no name on the way has one (a gap of the chain: the closest
 * encloser itself is returned).  ce: the closest encloser of qname; the result points into it or is zone_apex; no copy, no allocation. */
static const char *closest_provable_encloser(const zone_image_t *img, const zone_n3_t *n3, const char *ce, const char *zone_apex, uint32_t *match) {
  if (!ce) ce = zone_apex;
  *match = ZONE_IMAGE_NONE;
  for (const char *c = ce;;) {
    char h[64];
    if (!compute_nsec3_hash(c, n3->algorithm, n3->iterations, n3->salt, n3->salt_len, h, sizeof(h))) break;
    uint32_t m = find_matching_nsec3(img, n3->chain, h, zone_apex);
    if (m != ZONE_IMAGE_NONE) {
      *match = m;
      return c;
    }
    if (domain_names_match_ci(c, zone_apex) || !nsec3_opt_out_at(img, n3->chain, h)) break;
    /* (up to the apex; in the root zone the apex is the root itself, which name_parent_text() reaches only there) */
    const char *up = name_parent_text(c, apex_is_root(zone_apex));
    if (!up || !domain_name_is_at_or_below(up, zone_apex)) break;
    c = up;
  }
  return ce;
}

/* RFC 5155 §7.2.4 (DS NODATA) / §7.2.7 (referral): no NSEC3 matches `name` (an unsigned delegation in an Opt-Out span): the closest provable
 * encloser proof (§7.2.1), the NSEC3 that matches the closest provable encloser and the one that covers the next closer name, which "MUST have
 * the Opt-Out bit set".  A part that the zone does not hold, or a cover without the Opt-Out flag (then the name needed an NSEC3 of its own,
 * §6), is a gap (note_denial_gap(); gap_entry NULL: not said; rfc names the section).  false = it did not fit (the caller sets TC). */
static bool attach_nsec3_optout_proof(const zone_image_t *img, const zone_n3_t *n3, const char *name,
                                      const char *zone_apex, const char client_loc[2], const char *client_ecs_tag,
                                      const char *client_loc_tag, uint8_t *res, size_t max_res_len, uint16_t *offset,
                                      compress_ctx_t *comp_ctx, uint16_t *nscount,
                                      const zone_image_rr_t **attached, int *attached_count,
                                      zone_db_entry_t *gap_entry, const char *rfc) {
  uint32_t ce_rec;
  const char *encloser = closest_provable_encloser(img, n3, find_closest_encloser(img, name, zone_apex, client_loc, client_ecs_tag, client_loc_tag), zone_apex, &ce_rec);
  char what[160];
  if (ce_rec == ZONE_IMAGE_NONE) {
    snprintf(what, sizeof(what), "NSEC3 that matches the closest provable encloser (%s)", rfc);
    note_denial_gap(gap_entry, encloser, what);
  }
  if (!attach_nsec3_record(img, ce_rec, res, max_res_len, offset, comp_ctx, nscount, attached, attached_count))
    return false;
  char nc_name[DNS_NAME_TEXT_SIZE];
  char h[64];
  if (find_next_closer_name(name, encloser, nc_name, sizeof(nc_name)) &&
      compute_nsec3_hash(nc_name, n3->algorithm, n3->iterations, n3->salt, n3->salt_len, h, sizeof(h))) {
    uint32_t nc = find_covering_nsec3(img, n3->chain, h);
    if (nc == ZONE_IMAGE_NONE) {
      snprintf(what, sizeof(what), "NSEC3 that covers the next closer name (%s)", rfc);
      note_denial_gap(gap_entry, nc_name, what);
    } else if (!nsec3_opt_out_at(img, n3->chain, h)) {
      snprintf(what, sizeof(what), "NSEC3 that matches the name, and it is in no Opt-Out span (%s)", rfc);
      note_denial_gap(gap_entry, name, what);
    }
    if (!attach_nsec3_record(img, nc, res, max_res_len, offset, comp_ctx, nscount, attached, attached_count))
      return false;
  }
  return true;
}

/* Is the name of the image a zone cut for this client: an NS RRset below the apex, or one of an NS-Omitting Delegation Type (DELEG), of which it sees a record?  0: neither, else the CUT_BY_* it has */
enum { CUT_BY_NS = 1, CUT_BY_DELEG = 2 };
static unsigned cut_seen(const zone_image_t *img, uint32_t id, time_t now, const rr_filter_t *f) {
  const uint32_t nf = zone_image_name_flags(img, id);
  const unsigned has = (nf & ZONE_IMAGE_NAME_CUT ? CUT_BY_NS : 0u) | (nf & ZONE_IMAGE_NAME_DELEG ? CUT_BY_DELEG : 0u);
  if (!has || !(img->flags & (ZONE_IMAGE_F_VIEW | ZONE_IMAGE_F_TINYDNS))) return has;
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  unsigned seen = 0;
  for (uint32_t k = zone_image_name_first_rr(img, id), end = k + zone_image_name_rr_count(img, id); k < end && seen != has; k++) {
    const unsigned by = rrs[k].type == 2 ? CUT_BY_NS : dns_type_ns_omitting(rrs[k].type) ? CUT_BY_DELEG : 0u;
    uint32_t ttl;
    if ((by & has & ~seen) && rr_valid(img, k, now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &ttl)) seen |= by;
  }
  return seen;
}

/* 委任 (referral) の応答を作る。apex に一番近いゾーンカット (NS RRset, or one of an NS-Omitting Delegation Type; dns_zone_cut.h) を qname から探し、
 * あれば Authority に NS、DS または DS の不在の証明、Additional にグルーを書いて CUT_REFERS を返す (cut_result_t)。
 * de: the client set DE (draft-ietf-dnsop-delext-14 §4.1): the NS-Omitting types of the cut go into the referral and NS and glue do not (a cut without them has its NS and glue as ever), the
 * NS-Preserving ones go beside either, an On-Demand type is left out, and a signed zone proves which types the name has, also when it has a DS.
 * denial_attached / denial_attached_cnt: the denial records the answer already holds (DENIAL_ATTACHED_MAX entries; NULL: none), so that the
 * proof of an insecure delegation does not write one of them again (RFC 2181 §5). */
static cut_result_t find_delegation_dd(const zone_image_t *img, const char *qname,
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
                            zone_db_entry_t *gap_entry,
                            const zone_image_rr_t **denial_attached, int *denial_attached_cnt) {
  if (!img || img->n_names == 0)
    return CUT_NONE;
  /* E3: no owner below the apex has an NS RR (or a DELEG): there is no zone cut to find, so skip the hash lookup per label */
  if (!(img->flags & (ZONE_IMAGE_F_CUT | ZONE_IMAGE_F_DELEG)))
    return CUT_NONE;
  time_t tinydns_now = (img->flags & ZONE_IMAGE_F_TINYDNS) ? time(NULL) : 0;
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  /* the referral NS and DS go in the Authority section, which a resolver does not tie to a network (RFC 7871 §7.3.1, §7.4:
   * SCOPE 0 on delegations): they are chosen without ECS, as the Additional section (append_glue_records()) */
  const rr_filter_t flt = { client_loc, NULL, client_loc_tag, 0, NULL };
  /* RFC 1034 §4.3.2 step 3 matches down from the apex, so the cut nearest to it counts: an NS RRset below another one is no longer this zone's (as BIND 9.20).
   * RFC 4035 §3.1.4.1: a DS query for the cut itself is answered here (phase 2), so a cut at the QNAME gives no referral then; with DE so are the Delegation Types (delext-14 §4.2). */
  const char *name = NULL;
  uint32_t id = ZONE_IMAGE_NONE;
  unsigned by = 0;
  const bool parent_side = dns_type_parent_side(qtype, de);
  for (const char *n = qname; n && *n && !domain_names_match_ci(n, zone_apex);) {
    const uint32_t i = zone_image_find_name(img, n);
    const unsigned b = i != ZONE_IMAGE_NONE ? cut_seen(img, i, tinydns_now, &flt) : 0;
    if (b && !(parent_side && n == qname && zone_cut_refers(b & CUT_BY_NS, de))) {
      name = n;
      id = i;
      by = b;
    }
    n = strchr_unescaped(n, '.');
    if (n) n++;
  }
  if (id == ZONE_IMAGE_NONE) return CUT_NONE;
  if (!zone_cut_refers(by & CUT_BY_NS, de)) {
    *cut = name;
    return CUT_HIDES;
  }
  const bool ns_omitted = de && (by & CUT_BY_DELEG);
  // 委任の NS は子ゾーンのデータで署名されない (RFC 4035 §2.2)。入りきらなければ NS を丸ごと外して TC。
  int written = ns_omitted ? 0 : emit_rrset(img, id, NULL, 2, 255, &flt, RRSIG_NONE, res, max_res_len, offset, comp_ctx, nscount, NULL);
  /* (each RRset once, in the order of the numbers.  At a wildcard they are data like any other, delext-14 §4.4) */
  const bool with_types = de && !(zone_image_name_flags(img, id) & ZONE_IMAGE_NAME_WILDCARD);
  for (uint32_t t = 0xF000u, next; with_types && written >= 0; t = next + 1) {
    next = 0x10000u;
    for (uint32_t k = zone_image_name_first_rr(img, id), end = k + zone_image_name_rr_count(img, id); k < end; k++)
      if ((dns_type_ns_omitting(rrs[k].type) || dns_type_ns_preserving(rrs[k].type)) && rrs[k].type >= t && rrs[k].type < next) next = rrs[k].type;
    if (next == 0x10000u) break;
    const int w = emit_rrset(img, id, NULL, (uint16_t)next, 255, &flt, dnssec_ok ? RRSIG_REQUIRED : RRSIG_NONE, res, max_res_len, offset, comp_ctx, nscount, NULL);
    written = w < 0 ? w : written + w;
  }
  if (written < 0) {
    res[2] &= ~0x04;
    res[2] |= 0x02;
    return CUT_REFERS;
  }
  if (written > 0) {
    res[2] &= ~0x04; // Clear AA (Referral response MUST NOT have AA set; behind a CNAME / DNAME resolve_name_answer() sets it again)

    // DNSSEC delegation handling (RFC 4035 §3.1.4 / RFC 5155 §7.2.3)
    if (dnssec_ok) {
      int ds_written = emit_rrset(img, id, NULL, 43, 255, &flt, RRSIG_REQUIRED, res,
                                  max_res_len, offset, comp_ctx, nscount, NULL);
      if (ds_written < 0) {
        res[2] |= 0x02;
        return CUT_REFERS;
      }
      if (ds_written == 0 || de) {
        // Insecure Delegation: Prove non-existence of DS (RFC 4035 §3.1.4 / RFC 5155 §7.2.3); with DE, which types the name has, whatever they are (delext-14 §4.1)
        const zone_image_rr_t *attached[DENIAL_ATTACHED_MAX];
        int attached_cnt = 0;
        /* the caller's list of the denial records already in the answer (the proofs of wildcard CNAMEs on the way): none twice */
        const zone_image_rr_t **dd = denial_attached ? denial_attached : attached;
        int *dd_cnt = denial_attached ? denial_attached_cnt : &attached_cnt;
        zone_n3_t n3;
        if (!zone_nsec3(img, zone_apex, &n3)) {
          uint32_t nsec = ZONE_IMAGE_NONE;
          uint32_t nsec_ttl = 0xFFFFFFFF;
          uint32_t k = zone_image_name_first_rr(img, id);
          uint32_t end = k + zone_image_name_rr_count(img, id);
          for (; k < end; k++) {
            if (rrs[k].type == 47 /* NSEC */) {
              if (rrs[k].rdata_len < 1) break;
              if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &nsec_ttl)) continue;
              nsec = k;
              break;
            }
          }
          if (nsec == ZONE_IMAGE_NONE) {
            /* RFC 4035 3.1.4: the NSEC of the delegation proves that it has no DS; a signed zone without it has a gap */
            if (zone_image_nsec_count(img) > 0) note_denial_gap(gap_entry, name, "NSEC of the delegation (RFC 4035 3.1.4)");
            nsec = find_covering_nsec(img, name);
            nsec_ttl = 0xFFFFFFFF;
          }
          if (!attach_denial_record(img, nsec, nsec_ttl, res, max_res_len, offset, comp_ctx, nscount,
                                    dd, dd_cnt)) {
            res[2] |= 0x02;
            return CUT_REFERS;
          }
        } else {
          // NSEC3 Insecure Delegation Proof (RFC 5155 §7.2.3)
          {
            char q_hash[64];
            if (compute_nsec3_hash(name, n3.algorithm, n3.iterations, n3.salt, n3.salt_len, q_hash, sizeof(q_hash))) {
              uint32_t m_rec = find_matching_nsec3(img, n3.chain, q_hash, zone_apex);
              if (m_rec != ZONE_IMAGE_NONE) {
                if (!attach_nsec3_record(img, m_rec, res, max_res_len, offset, comp_ctx, nscount, dd, dd_cnt)) {
                  res[2] |= 0x02;
                  return CUT_REFERS;
                }
              } else if (!attach_nsec3_optout_proof(img, &n3, name, zone_apex, client_loc, client_ecs_tag,
                                                    client_loc_tag, res, max_res_len, offset, comp_ctx, nscount,
                                                    dd, dd_cnt, gap_entry, "RFC 5155 7.2.7")) {
                // Opt-Out: Closest Provable Encloser matching NSEC3 and Next Closer covering NSEC3 (RFC 5155 §7.2.3)
                res[2] |= 0x02;
                return CUT_REFERS;
              }
            }
          }
        }
      }
    }

    /* glue for every NS of the delegation that this client sees (chosen as those of the Authority section above).
     * A1, RFC 9471: the glue of a name server inside the delegated zone (target at or below the cut, "in-domain") is required
     * (§3.1: MUST include all of it, else set TC=1; §3.3 the same for RFC 1034's algorithm).  The glue of the other name
     * servers (sibling, §3.2) SHOULD be included, but when it does not fit the server MAY set TC=1 and is not obliged to, and
     * RFC 2181 §9 says TC is not set merely because extra information did not fit.  So only a missing in-domain glue sets TC;
     * after the first sibling glue that does not fit no more sibling glue is added (as in the positive-answer path, Phase 10 of
     * resolve_name_answer(): the Additional section is cut there, without TC) while the in-domain glue of the later name
     * servers is still tried.  Without NS in the referral there is no glue: DELEG carries the addresses itself (deleg-13 §3.4) */
    if (ns_omitted) return CUT_REFERS;
    uint32_t k = zone_image_name_first_rr(img, id);
    uint32_t end = k + zone_image_name_rr_count(img, id);
    bool optional_full = false;
    for (; k < end; k++) {
      char target[DNS_NAME_TEXT_SIZE];
      uint32_t ns_ttl;
      if (rrs[k].type == 2 && rr_valid(img, k, tinydns_now, client_loc, NULL, client_loc_tag, &ns_ttl) && rr_target_text(img, k, target, sizeof(target))) {
        bool in_domain = domain_name_is_at_or_below(target, name);
        if (!in_domain && optional_full) continue;
        if (!append_glue_records(img, target, zone_apex, res,
                                 max_res_len, offset, comp_ctx, arcount, client_loc, client_loc_tag, policy, sib_ctx,
                                 dnssec_ok)) {
          if (in_domain) {
            res[2] |= 0x02;
            return CUT_REFERS;
          }
          optional_full = true;
          t_resolve_additional_cut = true;   /* (a referral is not stored, t_resolve_referral: its Additional section depends on the size all the same) */
        }
      }
    }
    return CUT_REFERS;
  }
  return CUT_NONE;
}

STATIC_TEST cut_result_t find_delegation(const zone_image_t *img, const char *qname, const char *zone_apex, uint8_t *res, size_t max_res_len,
                                 uint16_t *offset, compress_ctx_t *comp_ctx, uint16_t *nscount, uint16_t *arcount, uint16_t qtype, bool de, const char **cut,
                                 const char client_loc[2], const char *client_ecs_tag, const char *client_loc_tag,
                                 additional_from_auth_t policy, const glue_sibling_ctx_t *sib_ctx, bool dnssec_ok,
                                 zone_db_entry_t *gap_entry) {
  return find_delegation_dd(img, qname, zone_apex, res, max_res_len, offset, comp_ctx, nscount, arcount, qtype, de, cut, client_loc,
                            client_ecs_tag, client_loc_tag, policy, sib_ctx, dnssec_ok, gap_entry, NULL, NULL);
}

/* RFC 7871 §7.2.1: Answer セクションに入れる RRset にサブネット別の変種 (ECS タグ付きRR) が
 * あれば、クライアントに一致したかどうかに関係なく、応答はサブネットに依存する。そのゾーンで求めた
 * SCOPE を応答の SCOPE にする (複数の RRset や CNAME 先のゾーンがあれば最長のもの)。 */
static inline void note_ecs_variant(const zone_image_t *img, uint32_t rr, uint16_t qtype, uint8_t zone_scope,
                                    uint8_t *answer_scope) {
  const zone_image_ext_t *e = zone_image_rr_ext(img, rr);
  if (e == NULL || e->ecs_tag_off == 0) return;
  uint16_t t = zone_image_rr_type(img, rr);
  if (qtype != 255 && t != qtype && t != 5 && t != 39) return;
  if (zone_scope > *answer_scope) *answer_scope = zone_scope;
}

/* types[] にまだ無ければ t を加えて false、既にあれば true (同じ名前の RRset を 1 回だけ書くため) */
static bool rrset_type_seen(uint16_t types[64], int *count, uint16_t t) {
  for (int i = 0; i < *count; i++)
    if (types[i] == t) return true;
  if (*count < 64) types[(*count)++] = t;
  return false;
}

/* Is there an ALIAS RR at the name that this client sees?  (Asked only for a name that has one.)  Without one the name is as if it had none: the ALIAS is neither expanded nor does it stand before the other
 * records.  The answer depends on the client's subnet in either case (RFC 7871 §7.2.1) */
static bool alias_visible(const zone_image_t *img, uint32_t first, uint32_t end, time_t now, const rr_filter_t *f) {
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  bool seen = false;
  uint32_t ttl;
  for (uint32_t k = first; k < end; k++) {
    if (rrs[k].type != DNS_TYPE_PDNS_ALIAS || rrs[k].class_val != 1) continue;
    if (f->answer_scope) note_ecs_variant(img, k, 255, f->zone_scope, f->answer_scope);
    seen |= rr_valid(img, k, now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &ttl);
  }
  return seen;
}

/* B9a (design 3.6b): the A / AAAA RRsets that the ALIAS RRs of owner `name_id` stand for, from the result table of dns_alias.c (no allocation, no
 * waiting).  qtype 1, 28 or 255 (ANY: A then AAAA).  The TTL is the smaller of the ALIAS RR's and what is left of the upstream TTL.
 * Returns the RRs written (0 = NODATA), or -1 when they do not fit (nothing is left of them: the caller sets TC); *ok_types counts the
 * (ALIAS RR, type) pairs that had a usable result: when it stays 0 the caller answers SERVFAIL (PowerDNS does when it cannot resolve). */
static int answer_alias(const zone_image_t *img, uint32_t name_id, uint64_t key, const char *owner, uint16_t qtype, uint8_t *res,
                        size_t max_res_len, uint16_t *offset, compress_ctx_t *comp_ctx, uint16_t *ancount, int *ok_types, time_t now, const rr_filter_t *f) {
  static const uint16_t types[2] = { 1, 28 };
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  uint16_t start_offset = *offset, start_count = *ancount;
  int written = 0;
  *ok_types = 0;
  uint32_t k = zone_image_name_first_rr(img, name_id);
  uint32_t end = k + zone_image_name_rr_count(img, name_id);
  for (; k < end; k++) {
    uint32_t own_ttl;
    if (rrs[k].type != DNS_TYPE_PDNS_ALIAS || rrs[k].class_val != 1 || !rr_valid(img, k, now, f->client_loc, f->client_ecs_tag, f->client_loc_tag, &own_ttl)) continue;
    uint8_t target[256];
    size_t tlen;
    if (!alias_wire_lower(zone_image_rr_rdata(img, k), zone_image_rr_rdlen(img, k), target, &tlen)) continue;
    for (int t = 0; t < 2; t++) {
      if (qtype != 255 && qtype != types[t]) continue;
      alias_answer_t a;
      if (!alias_lookup(key, target, tlen, types[t], &a)) continue;
      (*ok_types)++;
      uint32_t ttl = a.ttl < own_ttl ? a.ttl : own_ttl;
      for (uint8_t i = 0; i < a.n; i++) {
        dns_record_t r;
        memset(&r, 0, sizeof(r));
        r.name = (char *)owner;
        r.type_code = types[t];
        r.class_val = 1;
        r.ttl_value = ttl;
        r.generic_data = (uint8_t *)(uintptr_t)(a.rdata + (size_t)i * a.rdlen);
        r.generic_len = a.rdlen;
        if (serialize_dns_record(res, max_res_len, offset, &r, comp_ctx, owner, 0xFFFFFFFF) < 0) {
          *offset = start_offset;
          *ancount = start_count;
          return -1;
        }
        (*ancount)++;
        written++;
      }
    }
  }
  return written;
}

/* A wildcard CNAME that was expanded on the way: the name that did not exist, and the zone (version, apex) the wildcard is in.  Every one of
 * them needs its own proof that the name is not there (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6), also when the chain goes on through other wildcard
 * CNAMEs, so the proofs are made when the chain has ended.  The names live in a pool: one entry per step of the chain (16 at most), and the
 * pool is large enough for any chain of ordinary names. */
#define WC_PROOF_MAX 16
#define WC_PROOF_POOL 4096
typedef struct {
  const char *qname;
  const char *apex;
  zone_version_t *zone;
  zone_db_entry_t *entry;     /* the zone's entry: a missing proof is said for it (note_denial_gap()) */
} wc_proof_t;

typedef struct {
  wc_proof_t e[WC_PROOF_MAX];
  int n;
  char pool[WC_PROOF_POOL];
  size_t used;
  bool overflow;              /* an entry did not fit: the chain cannot be proved, the answer is cut (TC) */
} wc_proofs_t;

static const char *wc_proof_dup(wc_proofs_t *p, const char *s) {
  size_t l = strlen(s) + 1;
  if (l > sizeof(p->pool) - p->used) return NULL;
  char *d = p->pool + p->used;
  memcpy(d, s, l);
  p->used += l;
  return d;
}

static void wc_proof_add(wc_proofs_t *p, const char *qname, const char *apex, zone_version_t *zone, zone_db_entry_t *entry) {
  const char *q = p->n < WC_PROOF_MAX ? wc_proof_dup(p, qname) : NULL;
  const char *a = q ? wc_proof_dup(p, apex) : NULL;
  if (!a) {
    p->overflow = true;
    t_resolve_additional_cut = true;   /* (with DO the answer gets TC, also in a zone without signatures, whose answers with and without DO share the cache entries) */
    return;
  }
  p->e[p->n].qname = q;
  p->e[p->n].apex = a;
  p->e[p->n].zone = zone;
  p->e[p->n].entry = entry;
  p->n++;
}

/* The proofs of the wildcard CNAMEs recorded in `p`, written to the Authority section: for each expansion the NSEC that covers the name
 * (RFC 4035 §3.1.3.3: "proving that the zone does not contain a closer match"), or with NSEC3 the NSEC3 that covers the next closer name of
 * the wildcard's closest encloser (RFC 5155 §7.2.6) and the NSEC3 of that encloser when the zone has it.  `client_*` is the client's view
 * of the zone where the chain is now (as before 0.7).  false: a proof did not fit (or the chain had more wildcards than can be recorded);
 * the caller takes the proofs out again and sets TC (RFC 4035 §3.1.1).  Stack only. */
static bool wc_proofs_emit(const wc_proofs_t *p, const char *client_loc, const char *client_ecs_tag, const char *client_loc_tag,
                           uint8_t *res, size_t max_res_len, uint16_t *offset, compress_ctx_t *comp_ctx, uint16_t *nscount,
                           const zone_image_rr_t **nsec_attached, int *nsec_attached_cnt,
                           const zone_image_rr_t **attached_nsec3, int *attached_nsec3_cnt) {
  if (p->overflow) return false;
  for (int wi = 0; wi < p->n; wi++) {
    const char *wc_qname = p->e[wi].qname;
    const zone_image_t *wc_img = p->e[wi].zone->image;
    const char *wc_apex = p->e[wi].apex;
    zone_n3_t wc_n3;
    if (!zone_nsec3(wc_img, wc_apex, &wc_n3)) {
      uint32_t cover = find_covering_nsec(wc_img, wc_qname);
      if (cover == ZONE_IMAGE_NONE && zone_image_nsec_count(wc_img) > 0)
        note_denial_gap(p->e[wi].entry, wc_qname, "NSEC that proves no closer match (RFC 4035 3.1.3.3)");
      if (!attach_denial_record(wc_img, cover, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx, nscount,
                                nsec_attached, nsec_attached_cnt))
        return false;
      continue;
    }
    const char *encloser = find_closest_encloser(wc_img, wc_qname, wc_apex, client_loc, client_ecs_tag, client_loc_tag);
    if (!encloser) encloser = wc_apex;
    char ce_hash[64];
    if (compute_nsec3_hash(encloser, wc_n3.algorithm, wc_n3.iterations, wc_n3.salt, wc_n3.salt_len, ce_hash, sizeof(ce_hash))) {
      uint32_t ce_rec = find_matching_nsec3(wc_img, wc_n3.chain, ce_hash, wc_apex);
      if (ce_rec != ZONE_IMAGE_NONE &&
          !attach_nsec3_record(wc_img, ce_rec, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, attached_nsec3_cnt))
        return false;
    }
    char nc_name[DNS_NAME_TEXT_SIZE];
    if (find_next_closer_name(wc_qname, encloser, nc_name, sizeof(nc_name))) {
      char nc_hash[64];
      if (compute_nsec3_hash(nc_name, wc_n3.algorithm, wc_n3.iterations, wc_n3.salt, wc_n3.salt_len, nc_hash, sizeof(nc_hash))) {
        uint32_t nc_cover = find_covering_nsec3(wc_img, wc_n3.chain, nc_hash);
        if (nc_cover == ZONE_IMAGE_NONE) note_denial_gap(p->e[wi].entry, nc_name, "NSEC3 that covers the next closer name (RFC 5155 7.2.6)");
        if (nc_cover != ZONE_IMAGE_NONE &&
            !attach_nsec3_record(wc_img, nc_cover, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, attached_nsec3_cnt))
          return false;
      }
    }
  }
  return true;
}

/* 0.7: a chain that went through a wildcard CNAME and stops before phase 8 (its target is in no zone served here, in a
 * zone not in memory or not permitted to the client, a loop, a referral or an invisible SOA in the next zone, a name too long after a
 * DNAME, or the 16-step limit) still owes the proofs of those expansions (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6): they are appended to the
 * Authority section here, and taken out again with TC when they do not fit, as phase 8 does.  Nothing is written after them (the
 * Additional section is empty at every such stop: see the referral case in resolve_name_answer()).  false: they did not fit (TC is set).
 * dd / dd_cnt: the list of the denial records written (DENIAL_ATTACHED_MAX entries) that the caller goes on with; NULL: a local one. */
static bool wc_proofs_at_stop(const wc_proofs_t *p, bool dnssec_ok, const char *client_loc, const char *client_ecs_tag,
                              const char *client_loc_tag, uint8_t *res, size_t max_res_len, uint16_t *offset,
                              compress_ctx_t *comp_ctx, uint16_t *ancount, uint16_t *nscount, uint16_t *arcount,
                              const zone_image_rr_t **dd, int *dd_cnt) {
  if (!dnssec_ok || (p->n == 0 && !p->overflow)) return true;
  resolve_checkpoint_t cp = save_checkpoint(offset, ancount, nscount, arcount);
  const zone_image_rr_t *attached[DENIAL_ATTACHED_MAX];
  int attached_cnt = 0;
  if (!dd) { dd = attached; dd_cnt = &attached_cnt; }
  /* one list for NSEC and NSEC3 records (they are told apart by their address in the image) */
  if (!wc_proofs_emit(p, client_loc, client_ecs_tag, client_loc_tag, res, max_res_len, offset, comp_ctx, nscount, dd, dd_cnt, dd, dd_cnt)) {
    restore_checkpoint(&cp, offset, ancount, nscount, arcount);
    res[2] |= 0x02;
    return false;
  }
  return true;
}

/* The names a CNAME / DNAME chain has visited (loop detection: RFC 1034 §5.2.2, "alias loops ... should be caught and an error condition passed back to the client", SERVFAIL with the RRs of
 * the loop, as BIND 9.20; many levels of aliases "should not be signalled as an error": a chain that is only long ends with NOERROR after 16 steps, where BIND answers SERVFAIL after 12).  64-bit hashes of the names (case-insensitive, one trailing dot ignored, as
 * domain_names_match_ci()) instead of 16 copies of a name: no stack buffer of 16 names, and nothing at all is done for a query without a
 * CNAME (the first name is entered at the first hop). */
typedef struct {
  uint64_t h[16];
  int n;
} qn_visited_t;

/* K-9 (0.7): the hash is SipHash-2-4 under the process's random key (g_rcache_key, the response cache's key), so that two names that
 * collide cannot be built offline.  The bytes hashed are the name lower-cased (ASCII), an unescaped trailing dot dropped, exactly what the
 * former unkeyed FNV-1a saw.  The name is normalised into a stack buffer (no allocation); a name longer than the buffer, which no caller
 * passes, is chained: the hash of the full buffer starts the next one. */
static uint64_t g_rcache_key[2];

/* Drawn before main() in every process that links the engine (the server's manager, the tools, the unit tests, the fuzz harnesses): each has
 * a key before its first query, whether the response cache is configured or not.  The server's Backend draws its own right after its fork
 * (query_engine_key_redraw()): this one is the manager's, and the processes forked from the manager hold copies of it. */
static void __attribute__((constructor)) query_engine_key_init(void) {
  arc4random_buf(g_rcache_key, sizeof(g_rcache_key));
}

/* The Backend, right after its fork and before its first thread (dns_server_core.c): a key that no other process has (0.6 drew it in
 * response_cache_init(), in the manager before the fork).  Nothing hashed under the old key survives: the response cache that the manager
 * allocated is empty (only the Backend's workers store into it, and none runs yet), and the loop-check hashes live for one query. */
void query_engine_key_redraw(void) {
  arc4random_buf(g_rcache_key, sizeof(g_rcache_key));
}

#ifdef KARIDNS_UNIT_TEST
/* Tests: replace or read the key (the hashes must change with it) */
void query_engine_set_key_for_test(uint64_t k0, uint64_t k1) {
  g_rcache_key[0] = k0;
  g_rcache_key[1] = k1;
}

void query_engine_get_key_for_test(uint64_t *k0, uint64_t *k1) {
  *k0 = g_rcache_key[0];
  *k1 = g_rcache_key[1];
}
#endif

static inline void qn_put(uint8_t *buf, size_t cap, size_t *n, uint8_t c) {
  if (*n == cap) {
    uint64_t h = dns_siphash24(buf, *n, g_rcache_key);
    memcpy(buf, &h, sizeof(h));
    *n = sizeof(h);
  }
  buf[(*n)++] = c;
}

STATIC_TEST uint64_t qn_hash64(const char *name) {
  uint8_t buf[DNS_NAME_TEXT_SIZE];
  size_t n = 0;
  bool esc = false, pending_dot = false;
  for (const char *p = name; *p; p++) {
    uint8_t c = (uint8_t)*p;
    if (!esc && c == '.') {
      if (pending_dot) qn_put(buf, sizeof(buf), &n, '.');
      pending_dot = true;
      continue;
    }
    if (pending_dot) {
      qn_put(buf, sizeof(buf), &n, '.');
      pending_dot = false;
    }
    esc = !esc && c == '\\';
    if (c >= 'A' && c <= 'Z') c |= 0x20;
    qn_put(buf, sizeof(buf), &n, c);
  }
  return dns_siphash24(buf, n, g_rcache_key);
}

/* true: `target` was visited already (a loop).  Otherwise it is entered (up to 16 names, as before) and false is returned.  `current` is the
 * name being followed; it is the first one entered. */
static bool qn_visit(qn_visited_t *v, const char *current, const char *target) {
  if (v->n == 0) v->h[v->n++] = qn_hash64(current);
  uint64_t th = qn_hash64(target);
  for (int i = 0; i < v->n; i++)
    if (v->h[i] == th) return true;
  if (v->n < 16) v->h[v->n++] = th;
  return false;
}

/* The DNAMEs a chain has used.  Each is written once, with its RRSIG (RFC 2181 §5), however many names it redirects.  A DNAME leaves the labels in front of its owner as they are, so when it is
 * used again and only DNAMEs were followed since, the names repeat with more labels each time and never end (`d DNAME sub.d`): `endless`.  (After a CNAME it can be used again without a loop.) */
#define DNAME_LOOP_STEPS 12      /* the CNAMEs in the answer of an endless chain: as BIND 9.20, max-query-restarts 11 */
typedef struct {
  uint64_t h[16];
  int8_t at[16];                 /* the step it was last used at */
  int n, cname_at;               /* cname_at: the step of the last CNAME, -1: none */
  bool endless;
} dname_used_t;

/* true: the DNAME at `owner` is in the answer already */
static bool dname_used(dname_used_t *u, const char *owner, int depth) {
  const uint64_t h = qn_hash64(owner);
  for (int i = 0; i < u->n; i++) {
    if (u->h[i] != h) continue;
    if (u->at[i] > u->cname_at) u->endless = true;
    u->at[i] = (int8_t)depth;
    return true;
  }
  if (u->n < 16) {
    u->h[u->n] = h;
    u->at[u->n++] = (int8_t)depth;
  }
  return false;
}

/* RFC 8482 4.2: the synthesized HINFO "RFC8482" "" (CPU "RFC8482", OS empty) at OWNER with the TTL of minimal-any-ttl.  -1: it does not fit. */
static int write_rfc8482_hinfo(uint8_t *res, size_t max_res_len, uint16_t *offset, compress_ctx_t *comp_ctx, const char *owner, uint32_t ttl) {
  dns_record_t hinfo_rec;
  memset(&hinfo_rec, 0, sizeof(hinfo_rec));
  hinfo_rec.name = (char *)owner;
  hinfo_rec.type_code = 13; // HINFO
  char ttl_str[32];
  snprintf(ttl_str, sizeof(ttl_str), "%u", ttl);
  hinfo_rec.ttl = ttl_str;
  char *hinfo_rd[2] = { "RFC8482", "" };
  hinfo_rec.rdata = hinfo_rd;
  hinfo_rec.rdata_count = 2;
  return serialize_dns_record(res, max_res_len, offset, &hinfo_rec, comp_ctx, NULL, 0xFFFFFFFF) < 0 ? -1 : 0;
}

static void resolve_name_answer(
const char *qname, uint16_t qclass, const uint16_t *qtypes, int num_qtypes,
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
                         uint8_t *answer_scope) {
  if (qtx_included_out) *qtx_included_out = 0;
  uint16_t initial_offset = *offset;
  uint16_t initial_ancount = *ancount;
  uint16_t initial_nscount = *nscount;
  uint16_t initial_arcount = *arcount;
  char current_qname[DNS_NAME_TEXT_SIZE];
  strlcpy(current_qname, qname, sizeof(current_qname));
  size_t current_qname_len = strlen(current_qname);
  qn_visited_t visited;
  visited.n = 0;
  dname_used_t dnames;
  dnames.n = 0;
  dnames.cname_at = -1;
  dnames.endless = false;
  glue_list_t glue;
  const glue_sibling_ctx_t sib_ctx = { view, cfg, client_ip, *current_zone_ptr ? (*current_zone_ptr)->glue : NULL };
  glue.count = 0;
  /* lib/ns/query.c ns_query_start(): an NS question always gets the NS authority and the glue, whatever minimal-responses says */
  if (num_qtypes >= 1 && qtypes[0] == 2) minimal_mode = MINIMAL_NO;
  glue.minimal = (minimal_mode == MINIMAL_YES);
  /* R-04: RRSIG 自体が要求されたとき (QTYPE RRSIG、または MQTYPE に RRSIG) は、その名前の RRSIG が全部その
   * RRset に入るので、他の RRset には付けない (同じ RRSIG を 2 回書かない。RFC 2181 §5)。 */
  bool rrsig_requested = false;
  for (int k = 0; k < num_qtypes; k++)
    if (qtypes[k] == 46) rrsig_requested = true;
  bool sign_answers = dnssec_ok && !rrsig_requested;
  const bool de = t_resolve_de;
  const bool parent_side = dns_type_parent_side(qtypes[0], de);   /* DS, and with DE the Delegation Types: what the parent of a zone cut answers */
  bool chain_exhausted = true;
  bool chain_in_zone = false;   /* additional-from-auth of the zone of the question is not yes: the chain does not leave that zone */
  wc_proofs_t wc_proofs;
  wc_proofs.n = 0;
  wc_proofs.used = 0;
  wc_proofs.overflow = false;
  /* a stop of the chain before phase 8: the proofs of the wildcard CNAMEs on the way (wc_proofs_at_stop()) */
#define WC_PROOFS_AT_STOP() wc_proofs_at_stop(&wc_proofs, dnssec_ok, client_loc, client_ecs_tag, client_loc_tag, res, max_res_len, offset, \
                                              comp_ctx, ancount, nscount, arcount, NULL, NULL)
  for (int depth = 0; depth < 16; depth++) {
    zone_db_entry_t *db_entry = *db_entry_ptr;
    zone_version_t *current_zone = *current_zone_ptr;
    if (!current_zone || !current_zone->image) {
      res[3] = (res[3] & 0xF0) | 0x02; // SERVFAIL
      *offset = initial_offset;
      *ancount = initial_ancount;
      *nscount = initial_nscount;
      *arcount = initial_arcount;
      return;
    }
    const zone_image_t *img = current_zone->image;
    const zone_image_name_t *img_names = zone_image_names(img);
    const zone_image_rr_t *img_rrs = zone_image_rrs(img);

    const zone_config_t *zcfg = (cfg && db_entry) ? zone_entry_config(cfg, db_entry) : NULL;
    zone_image_view_t cview;
    uint8_t zone_scope = 0;
    zone_client_view(img, cfg, zcfg, client_ip, ecs_trusted, ecs_addr, ecs_family, &cview, &zone_scope);
    time_t tinydns_now = cview.now;
    const char *client_loc = cview.loc;
    const char *client_loc_tag = cview.loc_tag;
    const char *client_ecs_tag = cview.ecs_tag;
    /* a zone whose SOA has a subnet tag is served to some subnets only: each answer from it depends on the subnet, and so does a chain that ends in front of it */
    if (zone_scope > 0 && (img->flags & ZONE_IMAGE_F_SOA_ATTR) && img->apex_name != ZONE_IMAGE_NONE)
      for (uint32_t k = zone_image_name_first_rr(img, img->apex_name), e = k + zone_image_name_rr_count(img, img->apex_name); k < e; k++) note_ecs_variant(img, k, 6, zone_scope, answer_scope);
    /* B8t-1: a zone cut over to by a CNAME whose SOA this client does not see is not served to it: the chain stops here
     * (the query's own zone was checked before, REFUSED) */
    if (depth > 0 && (img->flags & ZONE_IMAGE_F_SOA_ATTR) && zone_image_visible_soa(img, &cview, NULL) == ZONE_IMAGE_NONE) {
      WC_PROOFS_AT_STOP();
      return;
    }

    // ==== フェーズ1: 委任判定 ====
    additional_from_auth_t policy = (zcfg && zext(zcfg)->additional_from_auth_specified)
                                        ? zext(zcfg)->additional_from_auth
                                        : (cfg ? cfg->additional_from_auth : ADDITIONAL_AUTH_YES);
    if (depth == 0) chain_in_zone = policy != ADDITIONAL_AUTH_YES;
    const char *cut = NULL;
    resolve_checkpoint_t deleg_cp = save_checkpoint(offset, ancount, nscount, arcount);
    const uint8_t chain_aa = depth > 0 ? (uint8_t)(res[2] & 0x04) : 0;
    /* (find_delegation() begins with the same test: a zone without a cut is not made to pass it all of this) */
    const cut_result_t cut_does = !(img->flags & (ZONE_IMAGE_F_CUT | ZONE_IMAGE_F_DELEG)) ? CUT_NONE : find_delegation(img, current_qname, db_entry->domain, res,
                        max_res_len, offset, comp_ctx, nscount, arcount, qtypes[0], de, &cut, client_loc, client_ecs_tag, client_loc_tag, policy, &sib_ctx, dnssec_ok, db_entry);
    if (cut_does == CUT_REFERS) {
      /* RFC 1035 §4.1.1: with aliases the AA bit "corresponds to the name which matches the query name, or the first owner name in the answer section", and RFC 2181 §5.4.1: of an alias
       * "only the record describing that alias is necessarily authoritative".  That CNAME / DNAME is this server's own data, so a chain that ends in a referral keeps AA (as BIND 9.20);
       * the referral itself (depth 0) has AA=0 */
      t_resolve_referral = true;
      res[2] |= chain_aa;
      /* a wildcard CNAME on the way led to a referral: its proofs belong in the Authority section, and the referral has put its glue in
       * the Additional section already, so the referral is taken out, the proofs written and the referral written again (rare: DO=1 and
       * a wildcard CNAME into a delegation) */
      if (dnssec_ok && (wc_proofs.n > 0 || wc_proofs.overflow)) {
        restore_checkpoint(&deleg_cp, offset, ancount, nscount, arcount);
        /* one list of the denial records for both: the NSEC / NSEC3 that proves the delegation insecure can be one of the wildcard
         * proofs (RFC 2181 §5: not twice) */
        const zone_image_rr_t *dd[DENIAL_ATTACHED_MAX];
        int dd_cnt = 0;
        if (!wc_proofs_at_stop(&wc_proofs, dnssec_ok, client_loc, client_ecs_tag, client_loc_tag, res, max_res_len, offset, comp_ctx,
                               ancount, nscount, arcount, dd, &dd_cnt))
          return;
        (void)find_delegation_dd(img, current_qname, db_entry->domain, res, max_res_len, offset, comp_ctx, nscount, arcount, qtypes[0], de, &cut,
                                 client_loc, client_ecs_tag, client_loc_tag, policy, &sib_ctx, dnssec_ok, db_entry, dd, &dd_cnt);
        res[2] |= chain_aa;
      }
      return;
    }
    /* A cut of a Delegation Type alone, and a client that does not know it (deleg-13 §5.2.2.1): the zone has the name of the cut, with the types of zone_cut_holds(), and nothing below it, whatever
     * records are there */
    bool cut_here = false;
    const char *cut_above = NULL;
    if (__builtin_expect(cut_does == CUT_HIDES, 0)) {
      cut_here = cut == current_qname;
      if (!cut_here) cut_above = cut;
    }

    // ==== フェーズ2: QNAME完全一致検索 ====
    bool found = false, type_matched = false, cname_followed = false, wc_found = false;
    uint32_t qname_id = cut_above ? ZONE_IMAGE_NONE : zone_image_find_name(img, current_qname);
    uint32_t q_first = 0, q_end = 0;
    if (qname_id != ZONE_IMAGE_NONE) {
      q_first = img_names[qname_id].first_rr;
      q_end = q_first + (img_names[qname_id].rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
    }
    /* B9a: this owner has an ALIAS RR and the zone has resolvers (alias-resolver): the ALIAS is expanded, not answered */
    uint64_t alias_key = 0;
    if (qname_id != ZONE_IMAGE_NONE && (img_names[qname_id].rr_count_flags & ZONE_IMAGE_NAME_ALIAS) && (qclass == 1 || qclass == 255) && !cut_here)
      alias_key = alias_resolvers_key(cfg, zcfg, db_entry->source == ZONE_SRC_DB);
    uint16_t written_types[64];
    int written_count = 0;
    rr_filter_t flt = { client_loc, client_ecs_tag, client_loc_tag, zone_scope, answer_scope };
    if (alias_key && (img->flags & (ZONE_IMAGE_F_VIEW | ZONE_IMAGE_F_TINYDNS)) && !alias_visible(img, q_first, q_end, tinydns_now, &flt)) alias_key = 0;
    bool has_any = (qtypes[0] == 255);
    bool skip_synthesis = false;
    if (has_any && minimal_any) {
      bool name_exists = false, has_cname = false, has_rrsig = false;
      for (uint32_t k = q_first; k < q_end; k++) {
        if (rr_not_served(img, k)) continue; // RFC 5155 §7.2.8 / LUA: 名前の存在に数えない
        if (cut_here && !zone_cut_holds(img_rrs[k].type)) continue;
        uint32_t eff_ttl;
        note_ecs_variant(img, k, 255, zone_scope, answer_scope);
        if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
        name_exists = true;
        if (img_rrs[k].type == 5) has_cname = true;   // CNAME
        if (img_rrs[k].type == 46) has_rrsig = true;  // RRSIG
      }
      /* minimal-any rrset (RFC 8482 4.1, as BIND 9.20.31): one RRset of the name whatever DO and signing; hinfo: the HINFO of 4.2, except
       * with DO=1 at a signed name (one RRset and its RRSIGs) and at a CNAME owner (every RRset) */
      skip_synthesis = minimal_any == MINIMAL_ANY_RRSET || (dnssec_ok && has_rrsig);
      if (name_exists && !has_cname && !skip_synthesis) {
        if (write_rfc8482_hinfo(res, max_res_len, offset, comp_ctx, current_qname, minimal_any_ttl) < 0) {
          res[2] |= 0x02;
          return;
        }
        (*ancount)++;
        found = true;
        chain_exhausted = false;
        break;
      }
    }

    /* RFC 4035 §2.5 / RFC 2181 §10.1: a CNAME owner may also hold NSEC and RRSIG records, and a question for one of those types is about the
     * name itself, not about what the CNAME points to: the NSEC (RRSIG) RRset the name has is the answer, whichever of the records comes first
     * in the zone.  A name without such an RRset still follows its CNAME (a question for NSEC in an unsigned zone is an ordinary type). */
    bool qtype_is_at_cname_owner = false;
    if (qtypes[0] == 47 || qtypes[0] == 46) {
      for (uint32_t k = q_first; k < q_end; k++) {
        if (img_rrs[k].type != qtypes[0] || !(qclass == 255 || qclass == img_rrs[k].class_val) || rr_not_served(img, k)) continue;
        uint32_t eff_ttl;
        if (rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) { qtype_is_at_cname_owner = true; break; }
      }
    }

    uint16_t minimal_any_chosen_type = 0;
    for (uint32_t k = q_first; k < q_end; k++) {
      uint16_t r_class = img_rrs[k].class_val;
      bool class_matches = (qclass == 255 || qclass == r_class);
      if (!class_matches) continue;
      // RFC 5155 §7.2.8: NSEC3 チェーンのレコードは QTYPE NSEC3/RRSIG/ANY でも答えず、名前の存在にも数えない
      if (rr_not_served(img, k)) continue;
      if (__builtin_expect(cut_here, 0) && !zone_cut_holds(img_rrs[k].type)) continue;
      uint32_t eff_ttl;
      note_ecs_variant(img, k, qtypes[0], zone_scope, answer_scope);
      if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
      found = true;
      uint16_t rec_type = img_rrs[k].type;
      bool follow_cname = false;
      if (rec_type == 5) {
        if (qtypes[0] != 5 && qtypes[0] != 255 && !qtype_is_at_cname_owner) { follow_cname = true; }
      }
      if (follow_cname) {
        if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, NULL, eff_ttl) < 0) {
          res[2] |= 0x02;
          return;
        } else
          (*ancount)++;
        if (dnssec_ok) {
          if (!attach_covering_rrsig(img, qname_id, NULL, 5, res, max_res_len, offset, comp_ctx, ancount, &flt)) {
            res[2] |= 0x02;
            return;
          }
        }
        char target[DNS_NAME_TEXT_SIZE];
        if (rr_target_text(img, k, target, sizeof(target))) {
          bool loop_detected = qn_visit(&visited, current_qname, target);
          if (loop_detected) {
            res[3] = (res[3] & 0xF0) | 2; // SERVFAIL (RFC 1034 §5.2.2)
            qe_why("a CNAME or DNAME loop");
            WC_PROOFS_AT_STOP();
            return;
          }
          strlcpy(current_qname, target, sizeof(current_qname));
          current_qname_len = strlen(current_qname);
          cname_followed = true;
          dnames.cname_at = depth;
        }
        break;
      } else {
        /* B9a: with an alias-resolver the ALIAS RR itself is no answer (PowerDNS with expand-alias=yes), and ANY gives the expanded A and AAAA only */
        if (alias_key && ((rec_type == DNS_TYPE_PDNS_ALIAS && r_class == 1) || (has_any && rec_type != 5))) continue;
        /* [RFC 8482 §4.2] DNSSECゾーンでのANYクエリ: 最初に見つかった1つのRRsetのみを返し、他は展開しない */
        if (has_any && minimal_any && skip_synthesis) {
          if (rec_type != 46) {
            if (minimal_any_chosen_type == 0) {
              minimal_any_chosen_type = rec_type;
            } else if (minimal_any_chosen_type != rec_type) {
              continue;
            }
          } else {
            continue;
          }
        }
        if (qtypes[0] == 255 || qtypes[0] == rec_type) {
          // R-04: DO=1 の ANY では RRSIG は各 RRset の後ろに付けるだけで、単独のRRとしては書かない
          if (has_any && dnssec_ok && rec_type == 46) continue;
          type_matched = true;
          // O-16: RRset はタイプごとに 1 回、全RRを続けて書き、その後ろに RRSIG
          if (rrset_type_seen(written_types, &written_count, rec_type)) continue;
          if (emit_rrset(img, qname_id, NULL, rec_type, qclass, &flt,
                         (sign_answers && rec_type != 46) ? RRSIG_REQUIRED : RRSIG_NONE, res, max_res_len, offset,
                         comp_ctx, ancount, &glue) < 0) {
            res[2] |= 0x02;
            return;
          }
        }
      }
    }

    // ==== B9a: ALIAS の展開 (A / AAAA / ANY) ====
    if (alias_key && found && !type_matched && !cname_followed && (qtypes[0] == 1 || qtypes[0] == 28 || has_any)) {
      int ok_types = 0;
      t_resolve_alias_expanded = true;
      int w = answer_alias(img, qname_id, alias_key, current_qname, qtypes[0], res, max_res_len, offset, comp_ctx, ancount, &ok_types, tinydns_now, &flt);
      if (w < 0) {
        res[2] |= 0x02;
        return;
      }
      if (ok_types == 0) {                       // not resolved (yet), or the result is older than the stale limit
        t_resolve_alias_failed = true;
        res[3] = (res[3] & 0xF0) | 0x02;      // SERVFAIL
        *offset = initial_offset;
        *ancount = initial_ancount;
        *nscount = initial_nscount;
        *arcount = initial_arcount;
        return;
      }
      if (w > 0) type_matched = true;
    }

    /* (in the root zone the walks end at the root: a DNAME at the apex "." redirects every name below it: RFC 6672 §2.2 has no rule of its own for the root) */
    const bool root_zone = apex_is_root(db_entry->domain);
    const char *above = NULL;                  /* the closest ancestor of the QNAME that can exist: the walks of phases 3 and 4 begin there (below a cut: nowhere) */
    if (cut_here) found = true;                /* (the client saw the record that makes the cut) */
    const bool qname_exists = found || (!cut_above && name_exists_for(img, current_qname, &flt, root_zone, (img->flags & (ZONE_IMAGE_F_DNAME | ZONE_IMAGE_F_WILDCARD)) ? &above : NULL));

    // ==== フェーズ3: DNAME合成 ====
    if (!found) {
      bool dname_found = false;
      for (const char *dname_parent = above; (img->flags & ZONE_IMAGE_F_DNAME) && dname_parent != NULL; dname_parent = name_parent_text(dname_parent, root_zone)) {
        uint32_t pid = zone_image_find_name(img, dname_parent);
        if (pid != ZONE_IMAGE_NONE) {
          uint32_t k = img_names[pid].first_rr;
          uint32_t pend = k + (img_names[pid].rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
          for (; k < pend; k++) {
            if (img_rrs[k].type == 39) {
              uint32_t eff_ttl;
              note_ecs_variant(img, k, 39, zone_scope, answer_scope);
              if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
              dname_found = true;
              t_resolve_dname = true;
              char dname_target[DNS_NAME_TEXT_SIZE];
              if (!rr_target_text(img, k, dname_target, sizeof(dname_target))) break;

              // 先に DNAME RR自身を Answer セクションに追加
              if (!dname_used(&dnames, dname_parent, depth)) {
                if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, NULL, eff_ttl) < 0) {
                  res[2] |= 0x02;
                  return;
                }
                (*ancount)++;
                if (dnssec_ok) {
                  if (!attach_covering_rrsig(img, pid, NULL, 39, res, max_res_len, offset, comp_ctx, ancount, &flt)) {
                    res[2] |= 0x02;
                    return;
                  }
                }
              }

              // [RFC 6672 §4.1] 合成名が 255 オクテットを超えるなら、合成 CNAME は含めず、
              // DNAME のみを載せて YXDOMAIN を返す。長さはワイヤ形式で数える (テキストの長さは
              // エスケープの分だけ長い)。
              // RFC 6672 §2.2: the labels of the QNAME left of the owner, followed by the target.  The prefix keeps its last '.'
              // (with the root as owner, dname_parent is the QNAME's own final "."); a target that is the root adds nothing
              // (prefix "foo." + target "." is "foo.", not "foo..", which was refused as an empty label: YXDOMAIN).
              size_t prefix_len = (size_t)(dname_parent - current_qname) + (apex_is_root(dname_parent) ? 1 : 0);
              char synth_name[DNS_NAME_TEXT_SIZE];
              uint8_t synth_wire[256];
              memcpy(synth_name, current_qname, prefix_len);
              int written = snprintf(synth_name + prefix_len, sizeof(synth_name) - prefix_len, "%s",
                                     apex_is_root(dname_target) ? "" : dname_target);
              if (written < 0 || (size_t)written >= sizeof(synth_name) - prefix_len ||
                  write_uncompressed_name_ext(synth_wire, 0, sizeof(synth_wire), synth_name, false) < 0) {
                res[3] = (res[3] & 0xF0) | 6; // YXDOMAIN
                WC_PROOFS_AT_STOP();
                return;
              }

              // 255 バイト以内の場合は通常通り合成 CNAME を追加して追跡継続 (DNAME の TTL を写す)
              dns_record_t synth_cname;
              memset(&synth_cname, 0, sizeof(synth_cname));
              synth_cname.name = (char *)current_qname;
              synth_cname.type_code = 5;
              synth_cname.ttl_value = eff_ttl;
              char *synth_rd[1] = { synth_name };
              synth_cname.rdata = synth_rd;
              synth_cname.rdata_count = 1;
              if (serialize_dns_record(res, max_res_len, offset, &synth_cname, comp_ctx, NULL, 0xFFFFFFFF) < 0) {
                res[2] |= 0x02;
                return;
              }
              (*ancount)++;
              const char *target = synth_name;
              bool loop_detected = qn_visit(&visited, current_qname, target) || (dnames.endless && depth + 1 >= DNAME_LOOP_STEPS);
              if (loop_detected) {
                res[3] = (res[3] & 0xF0) | 2; // SERVFAIL (RFC 1034 §5.2.2)
                qe_why("a CNAME or DNAME loop");
                WC_PROOFS_AT_STOP();
                return;
              }
              strlcpy(current_qname, synth_name, sizeof(current_qname));
              current_qname_len = prefix_len + (size_t)written;
              cname_followed = true; found = true; break;
            }
          }
        }
        if (dname_found) break;
      }

      // ==== フェーズ4: ワイルドカード合成 ====
      // RFC 4592 2.2.1 / RFC 4035 3.1.3.3 / RFC 5155 B.2.1: a name that exists only as an Empty Non-Terminal
      // (it has descendants) still EXISTS, so a wildcard must not synthesize an answer for it (NODATA instead).
      // A zone with no wildcard owner has nothing to find: skip the walk up the name (ZONE_IMAGE_F_WILDCARD).
      if (!dname_found && (img->flags & ZONE_IMAGE_F_WILDCARD) && !qname_exists) {
        char wc_name[DNS_NAME_TEXT_SIZE];
        /* (the root zone's wildcard "*." is tried too, RFC 4592 §2.1.1: in any other zone the apex exists and stops the walk) */
        for (const char *parent = above, *up = NULL; parent != NULL; parent = up) {
          size_t parent_len = current_qname_len - (size_t)(parent - current_qname);
          if (!wildcard_at(parent, parent_len, wc_name, sizeof(wc_name))) break;
          wc_found = false;
          uint32_t wc_id = zone_image_find_name(img, wc_name);
          if (wc_id != ZONE_IMAGE_NONE) {
            uint16_t wc_written_types[64];
            int wc_written_count = 0;
            uint32_t k = img_names[wc_id].first_rr;
            uint32_t wend = k + (img_names[wc_id].rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
            /* 0.7: minimal-any for an answer from a wildcard (RFC 4592 3.3.1: the records of the wildcard with the QNAME as owner), the same
             * rules as at an existing name above: hinfo gives the HINFO at the QNAME, rrset (and hinfo with DO=1 at a signed wildcard) one
             * RRset; a CNAME at the wildcard keeps every RRset with hinfo.  (Before 0.7 a wildcard ANY was never minimized.) */
            bool wc_single = false;
            uint16_t wc_chosen_type = 0;
            if (has_any && minimal_any) {
              bool wc_exists = false, wc_cname = false, wc_rrsig = false;
              for (uint32_t s = k; s < wend; s++) {
                if (!(qclass == 255 || qclass == img_rrs[s].class_val) || rr_not_served(img, s)) continue;
                uint32_t s_ttl;
                note_ecs_variant(img, s, 255, zone_scope, answer_scope);
                if (!rr_valid(img, s, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &s_ttl)) continue;
                wc_exists = true;
                if (img_rrs[s].type == 5) wc_cname = true;
                if (img_rrs[s].type == 46) wc_rrsig = true;
              }
              wc_single = minimal_any == MINIMAL_ANY_RRSET || (dnssec_ok && wc_rrsig);
              if (wc_exists && !wc_cname && !wc_single) {
                if (write_rfc8482_hinfo(res, max_res_len, offset, comp_ctx, current_qname, minimal_any_ttl) < 0) {
                  res[2] |= 0x02;
                  return;
                }
                (*ancount)++;
                found = true;
                wc_found = true;
                type_matched = true;
                t_resolve_wildcard = true;
                if (depth == 0) t_query_rrl_info.wildcard = true; /* D-05 */
                k = wend;                         /* (the wildcard's own records are not listed) */
              }
            }
            /* H2-U1: RFC 4592 §3.3.3 treats a CNAME at the source of synthesis "essentially" as part 'a' treats one at an existing name, so what RFC
             * 4035 §2.5 / RFC 2181 §10.1 allow beside a CNAME applies here too: a question for NSEC or RRSIG is about the name itself, and the NSEC
             * (RRSIG) RRset the wildcard has, with the QNAME as owner, is the answer whichever of the records comes first in the zone; the CNAME is
             * not followed (BIND 9.20 answers the same at an existing name and at a wildcard).  The same test as at the existing name above. */
            bool wc_qtype_at_cname_owner = false;
            if (qtypes[0] == 47 || qtypes[0] == 46) {
              for (uint32_t s = k; s < wend; s++) {
                if (img_rrs[s].type != qtypes[0] || !(qclass == 255 || qclass == img_rrs[s].class_val) || rr_not_served(img, s)) continue;
                uint32_t s_ttl;
                if (rr_valid(img, s, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &s_ttl)) { wc_qtype_at_cname_owner = true; break; }
              }
            }
            for (; k < wend; k++) {
              uint16_t r_class = img_rrs[k].class_val;
              bool class_matches = (qclass == 255 || qclass == r_class);
              if (!class_matches) continue;
              if (rr_not_served(img, k)) continue; // LUA (B9a): a wildcard that holds only LUA records is not there
              uint32_t eff_ttl;
              note_ecs_variant(img, k, qtypes[0], zone_scope, answer_scope);
              if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
              found = true;
              wc_found = true;
              t_resolve_wildcard = true;
              if (depth == 0) t_query_rrl_info.wildcard = true; /* D-05: RRL は "*.<ゾーン>" で数える */
              uint16_t rec_type = img_rrs[k].type;
              bool follow_cname = false;
              if (rec_type == 5) {
                if (qtypes[0] != 5 && qtypes[0] != 255 && !wc_qtype_at_cname_owner) { follow_cname = true; }
              }
              if (follow_cname) {
                wc_proof_add(&wc_proofs, current_qname, db_entry->domain, current_zone, db_entry);   /* one proof per expansion (see wc_proof_t) */
                if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, current_qname, eff_ttl) < 0) {
                  res[2] |= 0x02;
                  return;
                } else
                  (*ancount)++;
                if (dnssec_ok) {
                  if (!attach_covering_rrsig(img, wc_id, current_qname, 5, res, max_res_len, offset, comp_ctx, ancount, &flt)) {
                    res[2] |= 0x02;
                    return;
                  }
                }
                char target[DNS_NAME_TEXT_SIZE];
                if (rr_target_text(img, k, target, sizeof(target))) {
                  bool loop_detected = qn_visit(&visited, current_qname, target);
                  if (loop_detected) {
                    res[3] = (res[3] & 0xF0) | 2; // SERVFAIL (RFC 1034 §5.2.2)
                    qe_why("a CNAME or DNAME loop");
                    WC_PROOFS_AT_STOP();
                    return;
                  }
                  strlcpy(current_qname, target, sizeof(current_qname));
                  current_qname_len = strlen(current_qname);
                  cname_followed = true;
                  dnames.cname_at = depth;
                }
                break;
              } else {
                if (dns_type_is_delegation(rec_type)) continue;   /* no delegation is made from a wildcard (delext-14 §4.4) */
                if (has_any && wc_single) {             /* minimal-any: the first RRset only (RRSIGs come with it when DO=1) */
                  if (rec_type == 46) continue;
                  if (wc_chosen_type == 0) wc_chosen_type = rec_type;
                  else if (wc_chosen_type != rec_type) continue;
                }
                if (qtypes[0] == 255 || qtypes[0] == rec_type) {
                  // R-04 / O-16: exact-name の場合と同じ (RRSIG は各 RRset の後ろ、RRset ごとに 1 回)
                  if (has_any && dnssec_ok && rec_type == 46) continue;
                  type_matched = true;
                  if (rrset_type_seen(wc_written_types, &wc_written_count, rec_type)) continue;
                  if (emit_rrset(img, wc_id, current_qname, rec_type, qclass, &flt,
                                 (sign_answers && rec_type != 46) ? RRSIG_REQUIRED : RRSIG_NONE, res, max_res_len,
                                 offset, comp_ctx, ancount, &glue) < 0) {
                    res[2] |= 0x02;
                    return;
                  }
                }
              }
            }
          }
          if (wc_found)
            break;

          // ★重要: RFC 4592 準拠 (親存在チェック)
          if (name_exists_for(img, parent, &flt, root_zone, &up))
            break;
        }
      }
    }

    // ==== フェーズ5: CNAMEチェーン処理・クロスゾーン切り替え ====
    if (cname_followed) {
      t_resolve_chained = true;
      /* X-27, RFC 1034 §4.3.2 step 3a: CNAME/DNAME の後は新しい QNAME で step 1 からやり直す。step 2 で
       * 「QNAME に最も近い祖先のゾーン」を選ぶので、対象が今のゾーンの下でも、同じビューに子ゾーンが
       * あればそちらで答える (以前は親ゾーンに留まり、子への委任を返していた)。DS は R-32 の規則で
       * find_zone_for_query() が親ゾーンを選ぶ。forward/program ゾーンのデータは持たないので CNAME で止める。 */
      zref_t new_pel;
      zref_clear(&new_pel);
      const uint16_t route_type = dns_type_for_route(qtypes[0], de);
      zone_db_entry_t *new_db_entry = view ? find_zone_for_query_zref(view, cfg, current_qname, route_type, &new_pel) : find_zone_for_query(view, current_qname, route_type);
      if (!view && domain_name_is_at_or_below(current_qname, db_entry->domain) &&
          !(parent_side && domain_names_match_ci(current_qname, db_entry->domain)))
        new_db_entry = db_entry; // ビューの無い呼び出し (応答キャッシュの構築など) はこのゾーンだけで続ける
      if (chain_in_zone && new_db_entry != db_entry) {
        /* additional-from-auth no / in-domain: the chain ends where it leaves the zone of the question, as BIND's does with recursion no (lib/ns/query.c, the check of
         * client->query.authdb), and nothing of the other zone is looked at: not its data, its allow-query nor its expiry (RFC 1034 §4.3.2 step 3a: the resolver goes on itself).
         * DS and DELEG at the apex: the zone above, which would be asked first, is another one, so this zone answers (NODATA), again as BIND */
        if ((route_type != 43 && route_type != DNS_TYPE_DELEG) || !domain_names_match_ci(current_qname, db_entry->domain)) {
          /* (a target inside the zone, in a zone of its own there: rcache_chain_same() would take it for one that this zone answered) */
          if (domain_name_is_at_or_below(current_qname, db_entry->domain)) t_resolve_crossed_zone = true;
          WC_PROOFS_AT_STOP();
          return;
        }
        new_db_entry = db_entry;
      }
      if (!new_db_entry && new_pel.refused) {
        /* a database zone that was refused and has no version to answer with: as a zone whose file could not be loaded (below), its allow-query first */
        t_resolve_crossed_zone = true;
        t_resolve_xzone_nodata = !refused_zone_denies(cfg, view, &new_pel, client_ip);
        bg_fetch_nonresident(view, &new_pel);
        WC_PROOFS_AT_STOP();
        return;
      }
      if (!new_db_entry && zref_present(&new_pel)) {
        /* the zone the chain leads into is in the directory and not in memory (D1a): the chain stops here, the answer is not stored (the zone may be
         * resident the next time), and the zone is asked for in the background */
        t_resolve_crossed_zone = true;
        bg_fetch_nonresident(view, &new_pel);
        WC_PROOFS_AT_STOP();
        return;
      }
      if (!new_db_entry || new_db_entry->kind == ZONE_KIND_FORWARD || new_db_entry->kind == ZONE_KIND_PROGRAM) {
        /* (a forward or program zone below this zone's apex: rcache_chain_same() takes a target inside the zone for one that the zone itself answered) */
        if (domain_name_is_at_or_below(current_qname, db_entry->domain)) t_resolve_crossed_zone = true;
        WC_PROOFS_AT_STOP();
        return;
      }
      if (new_db_entry != db_entry) {
        /* allow-query of the zone the CNAME leads into: a client that may not ask that zone gets the chain up to here (BIND stops
         * the same way: the partial answer is returned).  Never stored in the response cache (it depends on the client). */
        if (cfg && cfg_acl_query_active(cfg) && view &&
            !zone_query_permitted(cfg, zone_entry_config(cfg, new_db_entry), view->name, client_ip)) {
          t_resolve_crossed_zone = true;
          WC_PROOFS_AT_STOP();
          return;
        }
        /* RFC 1034 §4.3.5, RFC 1035 §3.3.13: the zone the chain leads into has expired: it is not answered from, as the routed zone is not (a
         * CNAME, a DNAME or a wildcard CNAME all come here).  The chain stops here, nothing of that zone is read, and the answer is not stored (as for an
         * allow-query refusal above).  What the query then gets is decided by process_query_body() as BIND 9.20.31 does (measured: an expired secondary,
         * serve-stale not set; a primary's CNAME, a CNAME chain and a DNAME into it, a CNAME to a name it does not have): RD=0, the chain up to here, NOERROR, no EDE;
         * RD=1, SERVFAIL, no EDE (here with EDE 24, as for the routed zone).  Serving stale (RFC 8767 §4) continues with the zone's data and the answer
         * carries EDE 3 (RFC 8914 §4.4). */
        const int zx = zone_expiry_state(cfg, new_db_entry);
        if (zx == ZX_EXPIRED) {
          t_resolve_xzone_expired = true;
          t_resolve_crossed_zone = true;
          WC_PROOFS_AT_STOP();
          return;
        }
        zone_version_t *const nzv = zone_version_for(new_db_entry, cfg);
        /* The zone has no data (its file could not be loaded; a secondary before its first transfer).  As for an expired one, and as BIND 9.20.32 (measured: a CNAME, a DNAME and a wildcard CNAME into a
         * zone whose file named refused): RD=0, the chain up to here, NOERROR; RD=1, SERVFAIL (process_query_body()) */
        if (!nzv || !nzv->image || nzv->image->n_rrs == 0) {
          t_resolve_xzone_nodata = true;
          t_resolve_crossed_zone = true;
          WC_PROOFS_AT_STOP();
          return;
        }
        if (zx == ZX_STALE) t_resolve_xzone_stale = true;
        *db_entry_ptr = new_db_entry;
        *current_zone_ptr = nzv;
        t_resolve_crossed_zone = true;
        /* whether the client's ECS counts is said by ecs-trusted-resolvers of the zone that answers, as if it had been asked for by name (RFC 7871 §7.1.3 leaves whom to trust to the operator) */
        const zone_version_t *const nv = *current_zone_ptr;
        ecs_trusted = ecs_addr && client_ip && cfg && cfg->ecs_enable && nv && nv->image && is_ecs_trusted_resolver(nv->image, cfg, zone_entry_config(cfg, new_db_entry), client_ip);
      }
      /* the 16th step: the chain ends here (chain_exhausted below) */
      if (depth == 15) WC_PROOFS_AT_STOP();
      continue;
    }

    // ==== フェーズ6: 複数QTYPE追加解決 ====
    bool all_matched = type_matched;
    t_resolve_matched = type_matched;
    uint32_t included_mask = 0;
    if (found && num_qtypes > 1) {
      uint32_t final_id = zone_image_find_name(img, current_qname);
      /* a DS question at a zone cut: every other type there is a referral (AA=0) when it is asked alone, so it is not answered here and not listed (RFC 10029 §3.4, §A.3): it is asked again by itself */
      const rr_filter_t cut_flt = { client_loc, NULL, client_loc_tag, 0, NULL };
      const unsigned cut_by = (img->flags & (ZONE_IMAGE_F_CUT | ZONE_IMAGE_F_DELEG)) && final_id != ZONE_IMAGE_NONE ? cut_seen(img, final_id, tinydns_now, &cut_flt) : 0;
      const bool at_cut = cut_by && zone_cut_refers(cut_by & CUT_BY_NS, de);
      for (int j = 1; j < num_qtypes; j++) {
        uint16_t qtx = qtypes[j];
        if (at_cut && !dns_type_parent_side(qtx, de)) continue;
        bool this_qtx_failed = false;
        bool qtx_matched = false;
        int saved_glue_count = glue.count;
        resolve_checkpoint_t cp = save_checkpoint(offset, ancount, nscount, arcount);
        int qtx_mode = (sign_answers && qtx != 46) ? RRSIG_REQUIRED : RRSIG_NONE;

        // O-16: RRset を続けて書き、その後ろに RRSIG (exact-name と同じヘルパー)
        int w = (alias_key && qtx == DNS_TYPE_PDNS_ALIAS) || (cut_here && !zone_cut_holds(qtx))   /* B9a: with an alias-resolver the ALIAS RR is not an answer (as for the first QTYPE) */
                    ? 0
                    : emit_rrset(img, final_id, NULL, qtx, qclass, &flt, qtx_mode, res,
                                 max_res_len, offset, comp_ctx, ancount, &glue);
        if (w < 0) this_qtx_failed = true;
        else if (w > 0) qtx_matched = true;

        /* B9a: the extra QTYPEs A / AAAA of an RFC 10029 query at an ALIAS name are expanded like the first one (a type without a usable
         * result is simply not matched here: only the first QTYPE decides SERVFAIL) */
        if (!qtx_matched && !this_qtx_failed && alias_key && (qtx == 1 || qtx == 28) && final_id == qname_id) {
          int ok_x = 0;
          t_resolve_alias_expanded = true;
          int wa = answer_alias(img, final_id, alias_key, current_qname, qtx, res, max_res_len, offset, comp_ctx, ancount, &ok_x, tinydns_now, &flt);
          if (wa < 0) this_qtx_failed = true;
          else if (wa > 0) qtx_matched = true;
        }

        /* RFC 4592 2.2.1 / 3.3.1: a wildcard answers only for a name that does not exist (the same check as phase 4);
         * at an existing name a type it lacks is NODATA for that type.  The flag is local: the wc_found of the
         * first QTYPE decides the proofs of phase 8 (review query_engine [2]). */
        if (!qtx_matched && !this_qtx_failed && (img->flags & ZONE_IMAGE_F_WILDCARD) &&
            !name_exists_for(img, current_qname, &flt, root_zone, &above)) {
          char wc_name[DNS_NAME_TEXT_SIZE];
          for (const char *parent = above, *up = NULL; parent != NULL; parent = up) {
            size_t parent_len = current_qname_len - (size_t)(parent - current_qname);
            if (!wildcard_at(parent, parent_len, wc_name, sizeof(wc_name))) break;
            bool wcx_found = false;
            uint32_t wc_id = zone_image_find_name(img, wc_name);
            if (wc_id != ZONE_IMAGE_NONE && !dns_type_is_delegation(qtx)) {
              int ww = emit_rrset(img, wc_id, current_qname, qtx, qclass, &flt, qtx_mode,
                                  res, max_res_len, offset, comp_ctx, ancount, &glue);
              if (ww < 0) this_qtx_failed = true;
              else if (ww > 0) wcx_found = qtx_matched = true;
              if (wcx_found) t_resolve_wildcard = true;
              if (wcx_found && depth == 0) t_query_rrl_info.wildcard = true; /* D-05 */
            }
            if (wcx_found || this_qtx_failed) break;

            // ★重要: RFC 4592 準拠 (親存在チェック)
            if (name_exists_for(img, parent, &flt, root_zone, &up))
              break;
          }
        }

        if (this_qtx_failed) {
          restore_checkpoint(&cp, offset, ancount, nscount, arcount);
          glue.count = saved_glue_count;
          break;
        } else {
          if (!qtx_matched) all_matched = false;
          included_mask |= (1 << j);
        }
      }
    }
    if (qtx_included_out) *qtx_included_out = included_mask;

    // RFC 8020 / RFC 4592 2.2.1: an Empty Non-Terminal (no records of its own, but descendants exist) EXISTS.
    // Asking for it is NODATA (NOERROR), never NXDOMAIN: NXDOMAIN would claim that nothing exists below it.
    bool ent_nodata = false;
    if (!found && qname_exists) {
      found = true;
      ent_nodata = true;
      all_matched = false;   // no RRset of the requested type(s): a NODATA proof is required
    }

    // ==== フェーズ7: ネガティブ応答(SOA)付加 ====
    if (!found || !type_matched) {
      if (cut_does == CUT_HIDES) t_resolve_deleg_only = true;
      if (!found)
        res[3] = (res[3] & 0xF0) | 3;
      else
        res[3] &= 0xF0;
      uint32_t apex_id = zone_image_find_name(img, db_entry->domain);
      if (apex_id != ZONE_IMAGE_NONE) {
        uint32_t k = img_names[apex_id].first_rr;
        uint32_t aend = k + (img_names[apex_id].rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
        for (; k < aend; k++) {
          if (img_rrs[k].type != 6) continue;
          uint32_t eff_ttl;
          if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
          uint32_t minimum_ttl = 3600;
          (void)zone_image_soa_minimum(img, k, &minimum_ttl);
          if (image_serialize_rr(img, k, res, max_res_len, offset, comp_ctx, NULL,
                                 ttl_with_override(eff_ttl, minimum_ttl)) < 0) {
            res[2] |= 0x02;
            return;
          } else
            (*nscount)++;
          if (dnssec_ok) {
            // RFC 2181 §5.2 / RFC 4035 §3.1.5: RRSIG TTL must match covered SOA minimum_ttl
            if (!attach_covering_rrsig_ext(img, apex_id, NULL, 6, res, max_res_len, offset, comp_ctx, nscount,
                                           minimum_ttl, &flt)) {
              res[2] |= 0x02;
              return;
            }
          }
          break;
        }
      }
    }

    // ==== フェーズ8: NSEC付加 ====
    resolve_checkpoint_t nsec_cp = save_checkpoint(offset, ancount, nscount, arcount);
    bool nsec_failed = false;
    const zone_image_rr_t *nsec_attached[DENIAL_ATTACHED_MAX];
    int nsec_attached_cnt = 0;
    const zone_image_rr_t *attached_nsec3[DENIAL_ATTACHED_MAX];
    int attached_nsec3_cnt = 0;
    zone_n3_t n3;
    bool has_n3 = dnssec_ok && zone_nsec3(img, db_entry->domain, &n3);
    if (dnssec_ok && !has_n3) {
      const bool nsec_signed = zone_image_nsec_count(img) > 0;   /* a zone without NSEC records is not signed: no proof is missing */
      /* O-17: attach_denial_record() は同じ NSEC を 2 回書かず、RRSIG が入らないときも失敗を返す */
      if (found && wc_found) {
        // RFC 4035 §3.1.3.3: Wildcard answer proof (QNAME non-existence)
        uint32_t cover = find_covering_nsec(img, current_qname);
        if (cover == ZONE_IMAGE_NONE && nsec_signed) note_denial_gap(db_entry, current_qname, "NSEC that proves no closer match (RFC 4035 3.1.3.3)");
        if (!attach_denial_record(img, cover, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx, nscount,
                                  nsec_attached, &nsec_attached_cnt))
          nsec_failed = true;
        if (!all_matched && !nsec_failed) {
          // RFC 4035 §3.1.3.4: wildcard NODATA: the NSEC of the wildcard owner proves the type is missing
          const char *encloser = find_closest_encloser(img, current_qname, db_entry->domain, client_loc, client_ecs_tag, client_loc_tag);
          if (encloser) {
            char wc_name[DNS_NAME_TEXT_SIZE];
            uint32_t wc_id = wildcard_at(encloser, strlen(encloser), wc_name, sizeof(wc_name)) ? zone_image_find_name(img, wc_name)
                                                                                               : ZONE_IMAGE_NONE;
            if (wc_id != ZONE_IMAGE_NONE) {
              uint32_t rk = zone_image_rrset_next(img, wc_id, 47, zone_image_name_first_rr(img, wc_id));
              if (rk != ZONE_IMAGE_NONE && !rr_seen(img, rk, &flt)) rk = ZONE_IMAGE_NONE;
              if (rk == ZONE_IMAGE_NONE && nsec_signed) note_denial_gap(db_entry, wc_name, "NSEC of the wildcard owner (RFC 4035 3.1.3.4)");
              if (rk != ZONE_IMAGE_NONE) {
                if (!attach_denial_record(img, rk, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx,
                                          nscount, nsec_attached, &nsec_attached_cnt))
                  nsec_failed = true;
              }
            }
          }
        }
      } else if (found && !all_matched) {
        bool nsec_at_name = false;
        uint32_t nid = zone_image_find_name(img, current_qname);
        if (nid != ZONE_IMAGE_NONE) {
          uint32_t k = img_names[nid].first_rr;
          uint32_t nend = k + (img_names[nid].rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
          for (; k < nend; k++) {
            if (img_rrs[k].type == 47 /* NSEC */) {
              if (img_rrs[k].rdata_len < 1) break; // 壊れたNSECは無視
              uint32_t eff_ttl;
              if (!rr_valid(img, k, tinydns_now, client_loc, client_ecs_tag, client_loc_tag, &eff_ttl)) continue;
              nsec_at_name = true;
              if (!attach_denial_record(img, k, eff_ttl, res, max_res_len, offset, comp_ctx, nscount,
                                        nsec_attached, &nsec_attached_cnt))
                nsec_failed = true;
              break;
            }
          }
        }
        if (ent_nodata && !nsec_failed && !nsec_at_name) {
          // An ENT owns no NSEC; the NSEC that covers it (its next name is a descendant) proves it exists.
          uint32_t cover = find_covering_nsec(img, current_qname);
          if (cover == ZONE_IMAGE_NONE && nsec_signed) note_denial_gap(db_entry, current_qname, "NSEC that covers the empty non-terminal (RFC 4035 3.1.3.1)");
          if (!attach_denial_record(img, cover, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx, nscount,
                                    nsec_attached, &nsec_attached_cnt))
            nsec_failed = true;
        }
        if (!ent_nodata && !nsec_at_name && nsec_signed) note_denial_gap(db_entry, current_qname, "NSEC of the name (RFC 4035 3.1.3.1)");
      } else if (!found) {
        uint32_t cover = find_covering_nsec(img, current_qname);
        if (cover == ZONE_IMAGE_NONE && nsec_signed) note_denial_gap(db_entry, current_qname, "NSEC that covers the name (RFC 4035 3.1.3.2)");
        if (!attach_denial_record(img, cover, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx, nscount,
                                  nsec_attached, &nsec_attached_cnt))
          nsec_failed = true;

        if (!nsec_failed) {
          const char *encloser = cut_above ? cut_above : find_closest_encloser(img, current_qname, db_entry->domain, client_loc, client_ecs_tag, client_loc_tag);
          if (encloser) {
            char wc_name[DNS_NAME_TEXT_SIZE];
            if (wildcard_at(encloser, strlen(encloser), wc_name, sizeof(wc_name))) {
              if (cover == ZONE_IMAGE_NONE || !nsec_covers_name(img, cover, wc_name)) {
                uint32_t wc_cover = find_covering_nsec(img, wc_name);
                if (wc_cover == ZONE_IMAGE_NONE && nsec_signed) note_denial_gap(db_entry, wc_name, "NSEC that covers the wildcard (RFC 4035 3.1.3.2)");
                if (!attach_denial_record(img, wc_cover, 0xFFFFFFFF, res, max_res_len, offset, comp_ctx,
                                          nscount, nsec_attached, &nsec_attached_cnt))
                  nsec_failed = true;
              }
            }
          }
        }
      }
    } else if (has_n3) {
      {
        uint8_t algo = n3.algorithm;
        uint16_t iterations = n3.iterations;
        const uint8_t *salt = n3.salt;
        size_t salt_len = n3.salt_len;

        if (found && wc_found) {
          // RFC 5155 §7.2.5 & §8.5: Wildcard answer proof (Closest Encloser & Next Closer covering)
          const char *encloser = find_closest_encloser(img, current_qname, db_entry->domain, client_loc, client_ecs_tag, client_loc_tag);
          if (!encloser) encloser = db_entry->domain;
          char ce_hash[64];
          if (compute_nsec3_hash(encloser, algo, iterations, salt, salt_len, ce_hash, sizeof(ce_hash))) {
            uint32_t ce_rec = find_matching_nsec3(img, n3.chain, ce_hash, db_entry->domain);
            /* a wildcard answer needs no NSEC3 of the closest encloser (§7.2.6: the expansion proves it); wildcard NODATA does (§7.2.5).
             * The encloser owns the wildcard, so it is an authoritative name (or an empty non-terminal made by it) and has an NSEC3 also
             * in an Opt-Out zone (§7.1) */
            if (ce_rec == ZONE_IMAGE_NONE && !all_matched) note_denial_gap(db_entry, encloser, "NSEC3 that matches the closest encloser (RFC 5155 7.2.5)");
            if (ce_rec != ZONE_IMAGE_NONE) {
              if (!attach_nsec3_record(img, ce_rec, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                nsec_failed = true;
              }
            }
          }

          char nc_name[DNS_NAME_TEXT_SIZE];
          if (!nsec_failed && find_next_closer_name(current_qname, encloser, nc_name, sizeof(nc_name))) {
            char nc_hash[64];
            if (compute_nsec3_hash(nc_name, algo, iterations, salt, salt_len, nc_hash, sizeof(nc_hash))) {
              uint32_t nc_cover = find_covering_nsec3(img, n3.chain, nc_hash);
              if (nc_cover == ZONE_IMAGE_NONE) note_denial_gap(db_entry, nc_name, "NSEC3 that covers the next closer name (RFC 5155 7.2.6)");
              if (nc_cover != ZONE_IMAGE_NONE) {
                if (!attach_nsec3_record(img, nc_cover, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                  nsec_failed = true;
                }
              }
            }
          }

          if (!all_matched && !nsec_failed) {
            char wc_name[DNS_NAME_TEXT_SIZE];
            char wc_hash[64];
            if (wildcard_at(encloser, strlen(encloser), wc_name, sizeof(wc_name)) &&
                compute_nsec3_hash(wc_name, algo, iterations, salt, salt_len, wc_hash, sizeof(wc_hash))) {
              uint32_t wc_rec = find_matching_nsec3(img, n3.chain, wc_hash, db_entry->domain);
              if (wc_rec == ZONE_IMAGE_NONE) note_denial_gap(db_entry, wc_name, "NSEC3 that matches the wildcard (RFC 5155 7.2.5)");
              if (wc_rec != ZONE_IMAGE_NONE) {
                if (!attach_nsec3_record(img, wc_rec, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                  nsec_failed = true;
                }
              }
            }
          }
        } else if (found && !all_matched) {
          // NODATA: matching NSEC3 for current_qname
          char q_hash[64];
          if (compute_nsec3_hash(current_qname, algo, iterations, salt, salt_len, q_hash, sizeof(q_hash))) {
            uint32_t m_rec = find_matching_nsec3(img, n3.chain, q_hash, db_entry->domain);
            /* §7.2.3 (the NSEC3 that matches the name).  Without one:
             *  - DS at an unsigned delegation in an Opt-Out span (§7.2.4): the closest provable encloser proof (review query_engine [9]);
             *  - another type at a name whose hash is in an Opt-Out span: an empty non-terminal that only insecure delegations make, which
             *    §7.1 lets have no NSEC3.  §7.2.3 cannot be met literally there; the answer carries §7.2.1's closest provable encloser
             *    proof (the NSEC3 of the closest provable encloser, the Opt-Out NSEC3 that covers the next closer name), as BIND 9.20
             *    does (named 9.20.30; delv 9.20.30 validates it as a negative response).  A part of it the zone lacks is a gap;
             *  - anything else is a gap of the chain: said, the answer goes out without it. */
            bool opt_out_ent = m_rec == ZONE_IMAGE_NONE && !parent_side && nsec3_opt_out_at(img, n3.chain, q_hash);
            if (m_rec == ZONE_IMAGE_NONE && !parent_side && !opt_out_ent) note_denial_gap(db_entry, current_qname, "NSEC3 that matches the name (RFC 5155 7.2.3)");
            if (m_rec != ZONE_IMAGE_NONE) {
              if (!attach_nsec3_record(img, m_rec, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                nsec_failed = true;
              }
            } else if ((parent_side || opt_out_ent) &&
                       !attach_nsec3_optout_proof(img, &n3, current_qname, db_entry->domain, client_loc, client_ecs_tag,
                                                  client_loc_tag, res, max_res_len, offset, comp_ctx, nscount,
                                                  attached_nsec3, &attached_nsec3_cnt, db_entry,
                                                  parent_side ? "RFC 5155 7.2.4" : "RFC 5155 7.2.1, no data at an Opt-Out empty non-terminal")) {
              nsec_failed = true;
            }
          }
        } else if (!found) {
          // NXDOMAIN (RFC 5155 §7.2.2): the closest provable encloser proof (§7.2.1: the closest encloser, or above an empty non-terminal
          // that only insecure delegations in an Opt-Out span make, the closest ancestor an NSEC3 matches), and the NSEC3 that covers the
          // wildcard at that encloser
          uint32_t ce_rec;
          const char *encloser = closest_provable_encloser(img, &n3, cut_above ? cut_above : find_closest_encloser(img, current_qname, db_entry->domain, client_loc, client_ecs_tag, client_loc_tag),
                                                           db_entry->domain, &ce_rec);
          if (ce_rec == ZONE_IMAGE_NONE) note_denial_gap(db_entry, encloser, "NSEC3 that matches the closest encloser (RFC 5155 7.2.2)");
          if (ce_rec != ZONE_IMAGE_NONE) {
            if (!attach_nsec3_record(img, ce_rec, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
              nsec_failed = true;
            }
          }

          char nc_name[DNS_NAME_TEXT_SIZE];
          if (!nsec_failed && find_next_closer_name(current_qname, encloser, nc_name, sizeof(nc_name))) {
            char nc_hash[64];
            if (compute_nsec3_hash(nc_name, algo, iterations, salt, salt_len, nc_hash, sizeof(nc_hash))) {
              uint32_t nc_cover = find_covering_nsec3(img, n3.chain, nc_hash);
              if (nc_cover == ZONE_IMAGE_NONE) note_denial_gap(db_entry, nc_name, "NSEC3 that covers the next closer name (RFC 5155 7.2.2)");
              if (nc_cover != ZONE_IMAGE_NONE) {
                if (!attach_nsec3_record(img, nc_cover, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                  nsec_failed = true;
                }
              }
            }
          }

          char wc_name[DNS_NAME_TEXT_SIZE];
          char wc_hash[64];
          if (!nsec_failed && wildcard_at(encloser, strlen(encloser), wc_name, sizeof(wc_name)) &&
              compute_nsec3_hash(wc_name, algo, iterations, salt, salt_len, wc_hash, sizeof(wc_hash))) {
            uint32_t wc_cover = find_covering_nsec3(img, n3.chain, wc_hash);
            /* (a wildcard that exists at a closest provable encloser above the closest encloser cannot be covered: no proof can be
             * made, and signing again would not change that; not a gap) */
            if (wc_cover == ZONE_IMAGE_NONE && find_matching_nsec3(img, n3.chain, wc_hash, db_entry->domain) == ZONE_IMAGE_NONE)
              note_denial_gap(db_entry, wc_name, "NSEC3 that covers the wildcard (RFC 5155 7.2.2)");
            if (wc_cover != ZONE_IMAGE_NONE) {
              if (!attach_nsec3_record(img, wc_cover, res, max_res_len, offset, comp_ctx, nscount, attached_nsec3, &attached_nsec3_cnt)) {
                nsec_failed = true;
              }
            }
          }
        }
      }
    }

    /* The wildcard CNAMEs expanded on the way here, each with the proof that its name does not exist (RFC 4035 §3.1.3.3, RFC 5155 §7.2.6): one
     * for every expansion, not only the first (a chain can go through several wildcards, also in other zones).  A chain with more of them
     * than can be recorded is not proved: the answer is cut (TC) like any proof that does not fit. */
    if (dnssec_ok && !nsec_failed &&
        !wc_proofs_emit(&wc_proofs, client_loc, client_ecs_tag, client_loc_tag, res, max_res_len, offset, comp_ctx, nscount,
                        nsec_attached, &nsec_attached_cnt, attached_nsec3, &attached_nsec3_cnt))
      nsec_failed = true;

    if (nsec_failed) {
      /* 決定事項 2: 否定の証明 (NSEC/NSEC3 と RRSIG) は Authority の署名付き RRset で、省けば署名の無い応答に
       * 見える。入りきらなければ証明を外して TC を立てる (RFC 4035 §3.1.1、§3.1.3)。 */
      restore_checkpoint(&nsec_cp, offset, ancount, nscount, arcount);
      res[2] |= 0x02;
      return;
    }

    // ==== フェーズ9: Authority NS/Glue付加 ====
    bool needs_ns = false;
    if (qtypes[0] != 2 && qtypes[0] != 255) { needs_ns = true; }
    if (type_matched && minimal_mode == MINIMAL_NO && needs_ns) {
      /* R-03: 頂点の NS は署名された RRset。DO=1 なら RRSIG(NS) も付け、入りきらなければ TC (RFC 4035 §3.1.1) */
      /* Authority section: without ECS (RFC 7871 §7.3.1), as find_delegation() */
      rr_filter_t ns_flt = { client_loc, NULL, client_loc_tag, 0, NULL };
      if (emit_rrset(img, zone_image_find_name(img, db_entry->domain), NULL, 2, 255, &ns_flt,
                     dnssec_ok ? RRSIG_REQUIRED : RRSIG_NONE, res, max_res_len, offset, comp_ctx, nscount,
                     &glue) < 0) {
        res[2] |= 0x02;
        return;
      }
    }

    // ==== フェーズ10: Additional Glue付加 ====
    if (minimal_mode != MINIMAL_YES && glue.count > 0 && policy != ADDITIONAL_AUTH_NO) {
      for (int k = 0; k < glue.count; k++) {
        if (!append_glue_records(img, glue.targets[k], db_entry->domain,
                                 res, max_res_len, offset, comp_ctx, arcount,
                                 client_loc, client_loc_tag, policy, &sib_ctx, dnssec_ok)) {
          t_resolve_additional_cut = true; // 応答キャッシュに入れない (大きいバッファの問い合わせにも返ってしまう)
          /* バッファ上限に達した場合は以後のグルー追加を中断 (RFC 2181 §9: TC は立てない)。委任の応答 (find_delegation()) も、
           * 入りきらない兄弟のグルーでは TC を立てず、以後の兄弟のグルーを足さない (RFC 9471 §3.2。A1)。 */
          break;
        }
      }
    }

    chain_exhausted = false;
    break;
  }
  if (chain_exhausted) {
    // 既に 1 つ以上の CNAME が Answer に格納されている場合は SERVFAIL にロールバックしない
    if (*ancount > initial_ancount) {
      // 解決できた CNAME 群を保持して正常終了 (NOERROR)
      res[3] &= 0xF0;
    } else {
      res[3] = (res[3] & 0xF0) | 0x02; // SERVFAIL
      *offset = initial_offset;
      *ancount = initial_ancount;
      *nscount = initial_nscount;
      *arcount = initial_arcount;
    }
  }
#undef WC_PROOFS_AT_STOP
}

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
                         uint8_t *out_ecs_scope_prefix) {
  /* SCOPE は SOURCE PREFIX-LENGTH で切り詰めない。長い SCOPE は「SOURCE では足りない」の
   * 意味になる (RFC 7871 §7.2.1)。 */
  (void)ecs_source_prefix;
  uint16_t initial_ancount = *ancount;
  uint8_t answer_scope = 0;
  resolve_name_answer(qname, qclass, qtypes, num_qtypes, db_entry_ptr, current_zone_ptr, res,
                      max_res_len, offset, comp_ctx, ancount, nscount, arcount, minimal_mode,
                      minimal_any, minimal_any_ttl, dnssec_ok, view, qtx_included_out, client_ip, cfg,
                      ecs_trusted, ecs_addr, ecs_family, &answer_scope);
  /* RFC 7871 §7.4: 否定応答 (NXDOMAIN/NODATA) と委任は SCOPE 0 (SHOULD)。SERVFAIL なども 0。 */
  bool positive = (res[3] & 0x0F) == 0 && *ancount > initial_ancount;
  if (out_ecs_scope_prefix) *out_ecs_scope_prefix = positive ? answer_scope : 0;
}

/* The end of the question section of a packet of len octets, in *end.  false: the section is malformed or runs past len (*end is not set). */
static bool question_end_strict(const uint8_t *pkt, size_t len, uint16_t qdcount, size_t *end) {
    size_t offset = DNS_HEADER_SIZE;
    for (int k = 0; k < qdcount; k++) {
        while (offset < len) {
            uint8_t l = pkt[offset];
            if (l == 0) { offset++; break; }
            /* [C-1] 圧縮ポインタの境界チェック */
            if ((l & 0xC0) == 0xC0) {
                if (offset + 2 > len) return false;
                offset += 2; break;
            }
            /* [C-1] ラベル読み越し防止: offset + l + 1 が len を超えないことを確認 */
            if (offset + 1 + l + 1 > len) return false;
            offset += l + 1;
        }
        /* [C-1] QTYPE/QCLASS (4バイト) の境界チェック */
        if (offset + 4 > len) return false;
        offset += 4; // QTYPE, QCLASS
    }
    if (offset > len) return false;
    *end = offset;
    return true;
}

/* As question_end_strict(), but a malformed section gives len (the callers cut at the end of what they have). */
size_t get_question_end_offset(const uint8_t *pkt, size_t len, uint16_t qdcount) {
    size_t end;
    return question_end_strict(pkt, len, qdcount, &end) ? end : len;
}

/* 0.6.2: the table is published through RCU (dns_plugin_sup.c); the caller is in its read section (the pool threads are, for the whole
 * exchange), so the object stays valid while it is used */
program_plugin_t *find_program_plugin(const char *view_name, const char *domain) {
  if (!view_name || !domain) return NULL;
  program_plugin_table_t *t = atomic_load_explicit(&g_program_plugin_table, memory_order_acquire);
  for (int i = 0; t && i < t->count; i++) {
    if (strcasecmp(t->p[i]->view_name, view_name) == 0 && strcasecmp(t->p[i]->domain, domain) == 0) return t->p[i];
  }
  return NULL;
}

STATIC_TEST int64_t monotonic_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* deadline(monotonic_ms()基準の絶対時刻)までの残り時間をmsで返す。
 * 既に締切を過ぎていれば0を返す(呼び出し先のwrite_all_timeout/read_all_timeoutは
 * timeout_ms=0で即座にタイムアウト扱いになる)。 */
STATIC_TEST uint32_t remaining_ms(int64_t deadline) {
  int64_t rem = deadline - monotonic_ms();
  if (rem <= 0) return 0;
  if (rem > UINT32_MAX) return UINT32_MAX; /* 実際には発生しないが念のため */
  return (uint32_t)rem;
}

/* FNV-1a over one field of the fingerprint; the 0xFF after it keeps "ab","c" apart from "a","bc" (0xFF is not in a path or an argument). */
static uint64_t fp_mix(uint64_t h, const void *p, size_t n) {
  const uint8_t *b = (const uint8_t *)p;
  for (size_t i = 0; i < n; i++) {
    h ^= b[i];
    h *= 1099511628211ULL;
  }
  h ^= 0xFF;
  return h * 1099511628211ULL;
}

/* A fingerprint of everything that decides how the plugin is started and spoken to (path, user, timeout, max failures, auto-TC flag, the
 * RELOAD line, program-max-waiting, program-zone-mode guarded or not, ALL arguments), as 16 hex
 * digits: a change in a late argument of a long list is noticed at reload (the text it used to be kept was cut at the size of the buffer). */
void compute_program_zone_fingerprint(const zone_config_t *z, bool guarded, char *out, size_t out_cap) {
  const zone_ext_t *x = zext(z);
  const char *path = x->program_path ? x->program_path : "", *user = x->program_user ? x->program_user : "";
  uint64_t h = 14695981039346656037ULL;
  h = fp_mix(h, path, strlen(path));
  h = fp_mix(h, user, strlen(user));
  uint32_t nums[6] = { x->program_timeout_ms, x->program_max_failures, x->disable_auto_tc_flag ? 1u : 0u, x->program_reload_line ? 1u : 0u,
                       program_max_waiting_of(x), guarded ? 1u : 0u };
  h = fp_mix(h, nums, sizeof(nums));
  for (int i = 0; i < x->program_args_count; i++)
    h = fp_mix(h, x->program_args[i], strlen(x->program_args[i]));
  snprintf(out, out_cap, "%016llx", (unsigned long long)h);
}

/* type "program"/"forward" ゾーンで、実際の応答を得られなかった場合に
 * 合成SERVFAILパケットを構築して返す共通ヘルパー。
 * (以前は単に0を返しており、これは「応答なし(サイレントドロップ)」を
 *  意味していた。クライアント視点ではタイムアウトとSERVFAILは挙動が
 *  大きく異なるため、ログの記述に合わせて実装側もSERVFAILを返す。) */
STATIC_TEST int build_synthetic_servfail(const uint8_t *req, size_t req_len,
                                       uint8_t *res, size_t max_res_len) {
  if (req_len < DNS_HEADER_SIZE || max_res_len < DNS_HEADER_SIZE) return 0; // 応答しようがない
  uint16_t qdcount = (req[4] << 8) | req[5];
  size_t q_end;
  /* [M-4] 質問セクションが入らないときと、読み取れないとき (壊れた要求で、全体を写すことになる) は QDCOUNT=0 でヘッダだけにする
   * (途中までの質問を返すと QDCOUNT と内容が食い違う)。*/
  bool no_question = !question_end_strict(req, req_len, qdcount, &q_end) || q_end > max_res_len;
  size_t copy_len = no_question ? DNS_HEADER_SIZE : q_end;
  memcpy(res, req, copy_len);
  dns_init_response_header(res, req, 2, false); // SERVFAIL、AA/TC/RA/Z/AD=0 (R-05)
  if (no_question) {
    res[4] = 0; res[5] = 0; // QDCOUNT=0 (切り詰め時)
  }
  res[6] = 0; res[7] = 0;   // ANCOUNT=0
  res[8] = 0; res[9] = 0;   // NSCOUNT=0
  res[10] = 0; res[11] = 0; // ARCOUNT=0
  return (int)copy_len;
}

STATIC_TEST ssize_t write_all_timeout(int fd, const uint8_t *buf, size_t len, uint32_t timeout_ms) {
  size_t written = 0;
  struct timespec start_ts, now_ts;
  clock_gettime(CLOCK_MONOTONIC, &start_ts);

  while (written < len) {
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    int64_t elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000 + (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000;
    if (elapsed_ms >= timeout_ms) return -1;
    int rem_ms = (int)(timeout_ms - elapsed_ms);

    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int ret = poll(&pfd, 1, rem_ms);
    if (ret < 0 && errno == EINTR) continue;   /* the loop recomputes what is left of the time */
    if (ret <= 0) return -1;

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if (pfd.revents & POLLOUT) {
      ssize_t n = write(fd, buf + written, len - written);
      if (n <= 0) {
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return -1;
      }
      written += (size_t)n;
    }
  }
  return (ssize_t)written;
}

STATIC_TEST ssize_t read_all_timeout(int fd, uint8_t *buf, size_t len, uint32_t timeout_ms) {
  size_t nread = 0;
  struct timespec start_ts, now_ts;
  clock_gettime(CLOCK_MONOTONIC, &start_ts);

  while (nread < len) {
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    int64_t elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000 + (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000;
    if (elapsed_ms >= timeout_ms) return -1;
    int rem_ms = (int)(timeout_ms - elapsed_ms);

    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int ret = poll(&pfd, 1, rem_ms);
    if (ret < 0 && errno == EINTR) continue;
    if (ret <= 0) return -1;

    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      if (!(pfd.revents & POLLIN)) return -1;
    }
    if (pfd.revents & POLLIN) {
      ssize_t n = read(fd, buf + nread, len - nread);
      if (n <= 0) {
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        return -1;
      }
      nread += (size_t)n;
    }
  }
  return (ssize_t)nread;
}

/* Design note (review dns_query_engine.c [7]): a program zone's plugin and a forward zone's forwarders are called from the worker that has the query,
 * which waits for the answer.  The wait is bounded by one absolute deadline per query (program-timeout / the forwarders' budget), a program plugin
 * serves one query at a time (its lock), and a plugin that fails repeatedly is marked dead and answered with SERVFAIL without I/O.  Dedicated threads for
 * these zones would take the wait off the workers, at the price of a hand-off per query; program and forward zones are for low query rates. */
#define PLUGIN_STALE_FRAMES 4 /* late replies dropped before the reply to this query */
STATIC_TEST bool question_section_matches(const uint8_t *resp, size_t resp_len, const uint8_t *req, size_t req_len);

/* 0.6.2: the RELOAD line (program-reload-line yes; docs/KariDNS_how_to_use_type_program_zone.md).  It is written between two exchanges,
 * under the plugin's lock, so that no QUERY is cut in two; no answer is read.  The thread that asks (the control thread, after a reload)
 * does not wait for an exchange: when the lock is taken it leaves the line owed (reload_pending), and the thread of the exchange writes it
 * after it has let the lock go.  (The pending flag is seq_cst and the lock's own operations are full barriers, so one of the two sees the
 * other; at worst the line goes out before the next query.)
 * The control thread never waits for the pipe (wait_ms 0): a plugin that does not read its stdin keeps the line owed, and the next exchange
 * writes it (with program-timeout), so a reload with hung plugins does not stop the control thread.  A line that does not go in time is
 * logged and dropped; a line written in part (the plugin would read the next QUERY after the fragment) is a failed exchange: the plugin is
 * marked dead and killed, and the manager starts it again. */
STATIC_TEST int plugin_write_reload_line(int fd, uint32_t wait_ms) {
  static const uint8_t line[] = "RELOAD\n";
  const size_t len = sizeof(line) - 1;
  size_t done = 0;
  int64_t deadline = monotonic_ms() + wait_ms;
  while (done < len) {
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int pr = poll(&pfd, 1, (int)remaining_ms(deadline));
    if (pr < 0 && errno == EINTR) continue;
    if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
    ssize_t n = write(fd, line + done, len - done);
    if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
    if (n <= 0) break;
    done += (size_t)n;
  }
  return done == len ? 1 : done == 0 ? 0 : -1;   /* 1: written, 0: nothing written, -1: a fragment */
}

/* (0.8 A2: the control thread's call is not counted in `holders` (program-max-waiting): it takes the lock with pthread_mutex_trylock() and never waits for an
 * exchange, and is not a pool thread; the pool thread of an exchange calls it after its unlock while it is still counted as the holder it is) */
static void plugin_flush_reload(program_plugin_t *p, bool wait) {
  while (atomic_load_explicit(&p->reload_pending, memory_order_seq_cst)) {
    if (pthread_mutex_trylock(&p->lock) != 0) return;   /* an exchange runs: it calls this after its unlock */
    if (atomic_exchange_explicit(&p->reload_pending, false, memory_order_seq_cst) &&
        !atomic_load_explicit(&p->dead, memory_order_acquire)) {
      int r = plugin_write_reload_line(p->stdin_fd, wait ? p->timeout_ms : 0);
      if (r == 0 && !wait) {
        atomic_store_explicit(&p->reload_pending, true, memory_order_seq_cst);   /* owed to the next exchange */
        pthread_mutex_unlock(&p->lock);
        return;
      }
      if (r == 0) {
        syslog(LOG_WARNING, "[Plugin] zone '%s': the RELOAD line could not be written in %u ms; dropped", p->domain, (unsigned)p->timeout_ms);
      } else if (r < 0) {
        atomic_store_explicit(&p->dead, true, memory_order_release);
        syslog(LOG_ERR, "[Plugin] zone '%s': the RELOAD line was written only in part; killing the plugin (the manager starts it again)",
               p->domain);
        plug_backend_kill(p);
      }
    }
    pthread_mutex_unlock(&p->lock);
  }
}

void program_plugin_request_reload(program_plugin_t *p) {
  if (!p || !p->reload_line) return;
  atomic_store_explicit(&p->reload_pending, true, memory_order_seq_cst);
  plugin_flush_reload(p, false);
}

/* The exchange with the plugin, under its lock (dispatch_to_program_zone() counts the threads that come here) */
static int program_exchange(program_plugin_t *plugin, const char *domain, const uint8_t *req, size_t req_len,
                            uint8_t *res, size_t max_res_len, size_t res_cap, const char *client_ip, bool is_tcp) {
  pthread_mutex_lock(&plugin->lock);
  /* Review query_engine [1]: another worker may have marked the plugin dead while this one waited for the lock */
  if (atomic_load_explicit(&plugin->dead, memory_order_acquire)) {
    pthread_mutex_unlock(&plugin->lock);
    return build_synthetic_servfail(req, req_len, res, max_res_len);
  }
  /* 0.7 #402: the plugin takes one query at a time, so this thread may have waited for the lock; with less than ASYNC_MIN_CALL_MS of the query's
   * budget left it is dropped unanswered (t_async_late: the async thread counts it as worker.async.dropped_late), not sent to the plugin: an
   * exchange with no time would fail and count as a failure of the plugin (consecutive_failures: max failures kill it), though it did nothing wrong */
  if (t_async_deadline_ms != 0 && t_async_deadline_ms - monotonic_ms() < ASYNC_MIN_CALL_MS) {
    pthread_mutex_unlock(&plugin->lock);
    t_async_late = true;
    return 0;
  }
  /* after a failure (a timeout) the pipe may hold the rest of a reply that came too late: drop what is there before
   * the query, and check the reply of this query (below) */
  const bool resync = plugin->resync;
  const bool strict = resync || plugin->guarded;   /* 0.8 A2: program-zone-mode guarded checks every reply, not only the ones after a failure */
  if (resync) {
    uint8_t junk[512];
    struct pollfd pfd = { .fd = plugin->stdout_fd, .events = POLLIN, .revents = 0 };
    while (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) && read(plugin->stdout_fd, junk, sizeof(junk)) > 0) {
    }
    plugin->resync = false;
  }

  // H-3: 1クエリ全体で共有する絶対締切。以降の全I/O呼び出しは
  // 「plugin->timeout_ms」ではなく「この締切までの残り時間」を使う。
  int64_t deadline = async_deadline_cap(monotonic_ms() + plugin->timeout_ms);   /* (0.7 #402: less the time the query waited in KariDNS) */

  char header[80];
  int hlen = snprintf(header, sizeof(header), "QUERY %s %s\n",
                      is_tcp ? "tcp" : "udp", client_ip ? client_ip : "127.0.0.1");

  uint8_t len_prefix[2] = { (uint8_t)(req_len >> 8), (uint8_t)(req_len & 0xFF) };

  bool ok = true;
  if (write_all_timeout(plugin->stdin_fd, (const uint8_t *)header, (size_t)hlen, remaining_ms(deadline)) != hlen) ok = false;
  if (ok && write_all_timeout(plugin->stdin_fd, len_prefix, 2, remaining_ms(deadline)) != 2) ok = false;
  if (ok && write_all_timeout(plugin->stdin_fd, req, req_len, remaining_ms(deadline)) != (ssize_t)req_len) ok = false;

  int result_len = 0;
  /* Review query_engine [1]: after a failure a reply is taken as the answer to this query only if it carries the
   * query's ID, QR=1 and the same question (RFC 1035 7.3, as dispatch_forward_zone checks).  A reply that came too
   * late for the query that failed is a whole frame: it is dropped and the next frame is read, within the deadline;
   * more than PLUGIN_STALE_FRAMES of them is a failure.  The same check is made on every reply in program-zone-mode guarded (0.8 A2: `strict`).
   * Otherwise (program-zone-mode free) the reply is passed on as the plugin wrote it: a plugin may send a malformed reply on purpose, to
   * test how the server and its clients take it (docs/karidns.md). */
  uint16_t qdcount = (uint16_t)((req[4] << 8) | req[5]);
  size_t req_qend = get_question_end_offset(req, req_len, qdcount);
  for (int frame = 0; ok && frame <= PLUGIN_STALE_FRAMES; frame++) {
    bool truncated = false;
    size_t raw_len = 0;
    uint8_t resp_len_prefix[2];
    if (read_all_timeout(plugin->stdout_fd, resp_len_prefix, 2, remaining_ms(deadline)) == 2) {
      uint32_t resp_len = ((uint32_t)resp_len_prefix[0] << 8) | resp_len_prefix[1];
      if (resp_len == 0) {
        result_len = 0; // 意図的な無応答
        ok = true;
        break;
      } else if (resp_len > 65535) {
        syslog(LOG_ERR, "[Plugin] zone '%s' returned response > 65535 bytes (%u); rejecting with SERVFAIL",
               domain, (unsigned int)resp_len);
        ok = false;
      } else if ((plugin->disable_auto_tc_flag && resp_len <= res_cap) || resp_len <= max_res_len) {
        // disable-auto-tc-flag yes (default: no): do not truncate or force TC=1; send full response as-is
        // (up to 65535, but never more than the response buffer holds: O-01)
        ok = read_all_timeout(plugin->stdout_fd, res, resp_len, remaining_ms(deadline)) == (ssize_t)resp_len;
        raw_len = resp_len;
      } else {
        syslog(LOG_INFO, "[Plugin] zone '%s' returned oversized response (%u > %zu); truncating with TC=1",
               domain, (unsigned int)resp_len, plugin->disable_auto_tc_flag ? res_cap : max_res_len);
        /* 最初の max_res_len 分を res に読み込み、残りを読み捨ててパイプの同期を保つ。
         * 共有締切の残り時間を使うため、宣言長がどれだけ大きくても合計の待ち時間は plugin->timeout_ms を超えない。 */
        size_t first_chunk = max_res_len;
        if (read_all_timeout(plugin->stdout_fd, res, first_chunk, remaining_ms(deadline)) == (ssize_t)first_chunk) {
          size_t remaining = resp_len - first_chunk;
          uint8_t drain_buf[512];
          while (remaining > 0) {
            size_t chunk = remaining < sizeof(drain_buf) ? remaining : sizeof(drain_buf);
            if (read_all_timeout(plugin->stdout_fd, drain_buf, chunk, remaining_ms(deadline)) != (ssize_t)chunk) {
              ok = false;
              break;
            }
            remaining -= chunk;
          }
          raw_len = first_chunk;
          truncated = true;
        } else {
          ok = false;
        }
      }
    } else {
      ok = false;
    }
    if (!ok) break;

    /* a cut reply whose first part is shorter than the question can be checked by its header only */
    bool answers = !strict || (raw_len >= DNS_HEADER_SIZE && res[0] == req[0] && res[1] == req[1] && (res[2] & 0x80) &&
                   (question_section_matches(res, raw_len, req, req_len) || (truncated && raw_len < req_qend)));
    if (!answers) {
      syslog(LOG_WARNING, "[Plugin] zone '%s' sent a reply that does not answer this query (ID %02x%02x, "
             "a late reply to an earlier query?); dropped", domain, res[0], res[1]);
      if (frame == PLUGIN_STALE_FRAMES) ok = false;
      continue;
    }
    if (truncated) {
      // TCビットをセットし、質問セクション以降をクリアして切り詰め応答とする
      size_t first_chunk = raw_len;
      res[0] = req[0]; res[1] = req[1]; // クエリのトランザクションIDを反映
      res[2] |= 0x82;                   // QR=1, TC=1
      res[4] = req[4]; res[5] = req[5]; // QDCOUNT
      res[6] = 0; res[7] = 0;           // ANCOUNT=0
      res[8] = 0; res[9] = 0;           // NSCOUNT=0
      res[10] = 0; res[11] = 0;         // ARCOUNT=0
      size_t qlen = 0;
      if (!question_end_strict(res, first_chunk, qdcount, &qlen) || qlen < DNS_HEADER_SIZE || qlen > first_chunk) {
        if (req_qend >= DNS_HEADER_SIZE && req_qend <= max_res_len) {
          memcpy(res + DNS_HEADER_SIZE, req + DNS_HEADER_SIZE, req_qend - DNS_HEADER_SIZE);
          qlen = req_qend;
        } else {
          res[4] = 0; res[5] = 0;       /* Rule 3: QDCOUNT must match the 12-byte header when the question does not fit */
          qlen = DNS_HEADER_SIZE;
        }
      }
      result_len = (int)qlen;
    } else {
      result_len = (int)raw_len;
    }
    break;
  }

  if (!ok) {
    unsigned int f = atomic_fetch_add_explicit(&plugin->consecutive_failures, 1, memory_order_acq_rel) + 1;
    plugin->resync = true;
    program_plugin_stats_t *st = plug_stats(plugin);   /* 0.8 A2: karictl plugins / stats */
    atomic_fetch_add_explicit(&st->failures, 1, memory_order_relaxed);
    if (remaining_ms(deadline) == 0) atomic_fetch_add_explicit(&st->timeouts, 1, memory_order_relaxed);
    syslog(LOG_ERR, "[Plugin] zone '%s' communication failure (%u/%u)", domain, f, plugin->max_failures);
    if (f >= plugin->max_failures) {
      atomic_store_explicit(&plugin->dead, true, memory_order_release);
      syslog(LOG_CRIT, "[Plugin] (program.ended) zone '%s' exceeded max failures; marking dead "
             "(SERVFAIL until the manager has started the plugin again)", domain);
      /* 0.6.2 (decision 5): killed (pdkill() on its process descriptor: kill(pid) is ECAPMODE here, X-11) and started again by the manager
       * with the backoff of a plugin that exited */
      plug_backend_kill(plugin);
    }
    result_len = build_synthetic_servfail(req, req_len, res, max_res_len); // M-1
  } else {
    atomic_store_explicit(&plugin->consecutive_failures, 0, memory_order_relaxed);
  }

  pthread_mutex_unlock(&plugin->lock);
  if (plugin->reload_line) plugin_flush_reload(plugin, true);   /* a RELOAD line asked for during the exchange */
  return result_len;
}

/* max_res_len: 応答の上限 (UDP ではクライアントの上限。超えたら TC=1 に切り詰める)。
 * res_cap: res の容量。disable-auto-tc-flag yes のときは max_res_len を超えてもそのまま返すが、
 * res_cap は超えない (O-01)。res_cap を超える応答は TC=1 に切り詰める。
 *
 * 0.8 A2 (program-max-waiting, also in program-zone-mode free): a plugin answers one query at a time, so the threads that hold or wait for its lock
 * are counted (`holders`, two atomics, nothing allocated), and a query that would be more than the cap is dropped at once, unanswered (0: the async thread
 * counts it, IPCD_WASYNC_CAP, and closes a TCP connection as for a query dropped late), instead of holding one more of the 16 pool threads for up to
 * program-timeout: a hung plugin takes at most the cap of them, and the other program and forward zones keep the rest.  Every path after the increment
 * leaves through the decrement below (program_exchange() returns, it never jumps out), so the count cannot leak. */
STATIC_TEST int dispatch_to_program_zone(const char *view_name, const char *domain,
                                    const uint8_t *req, size_t req_len,
                                    uint8_t *res, size_t max_res_len, size_t res_cap,
                                    const char *client_ip, bool is_tcp) {
  if (max_res_len > res_cap) max_res_len = res_cap;
  program_plugin_t *plugin = find_program_plugin(view_name, domain);
  if (!plugin || atomic_load_explicit(&plugin->dead, memory_order_acquire)) {
    return build_synthetic_servfail(req, req_len, res, max_res_len); // M-1
  }
  const uint32_t cap = plugin->max_waiting ? plugin->max_waiting : KARIDNS_PROGRAM_MAX_WAITING_DEFAULT;
  if (atomic_fetch_add_explicit(&plugin->holders, 1, memory_order_acq_rel) >= cap) {
    atomic_fetch_sub_explicit(&plugin->holders, 1, memory_order_acq_rel);
    plug_note_cap_drop(plugin, cap);
    t_async_capped = true;
    return 0;
  }
  const int r = program_exchange(plugin, domain, req, req_len, res, max_res_len, res_cap, client_ip, is_tcp);
  atomic_fetch_sub_explicit(&plugin->holders, 1, memory_order_acq_rel);
  return r;
}

/* reqのQuestion section(ヘッダ12バイトの直後から、QNAME + QTYPE/QCLASSの4バイトを
 * 含む部分)が、respの中に(先頭12バイトの直後に)存在するかを確認する。
 * QNAMEのドメイン名ラベル文字はRFCに準拠して大文字小文字を区別せず(case-insensitive)
 * 比較し、末尾のQTYPE/QCLASSは完全一致を検証する。 */
STATIC_TEST bool question_section_matches(const uint8_t *resp, size_t resp_len,
                                     const uint8_t *req, size_t req_len) {
  if (req_len <= DNS_HEADER_SIZE || resp_len <= DNS_HEADER_SIZE) return false;
  size_t roff = DNS_HEADER_SIZE;
  size_t soff = DNS_HEADER_SIZE;

  // QNAME のラベル比較 (case-insensitive)
  while (roff < req_len && soff < resp_len) {
    uint8_t rlen = req[roff];
    uint8_t slen = resp[soff];
    if (rlen != slen) return false;
    if (rlen == 0) {
      roff++;
      soff++;
      break; // QNAME 終端
    }
    if (rlen > 63 || roff + 1 + rlen > req_len || soff + 1 + slen > resp_len) return false;
    for (uint8_t j = 0; j < rlen; j++) {
      uint8_t rc = req[roff + 1 + j];
      uint8_t sc = resp[soff + 1 + j];
      if (rc >= 'A' && rc <= 'Z') rc += ('a' - 'A');
      if (sc >= 'A' && sc <= 'Z') sc += ('a' - 'A');
      if (rc != sc) return false;
    }
    roff += 1 + rlen;
    soff += 1 + slen;
  }

  // QTYPE (2バイト) + QCLASS (2バイト) の比較
  if (roff + 4 > req_len || soff + 4 > resp_len) return false;
  return memcmp(req + roff, resp + soff, 4) == 0;
}

/* 2 バイトの長さとメッセージを1回の writev() で書く (RFC 7766 §8)。書き切れなければ
 * timeout_ms まで書き込み可能を待って続ける。戻り値はメッセージ長、失敗時 -1。 */
static ssize_t write_dns_tcp_timeout(int fd, const uint8_t *msg, size_t len, uint32_t timeout_ms) {
  int64_t deadline = monotonic_ms() + timeout_ms;
  uint8_t prefix[2] = { (uint8_t)(len >> 8), (uint8_t)(len & 0xFF) };
  struct iovec iov[2] = { { .iov_base = prefix, .iov_len = 2 },
                          { .iov_base = (void *)(uintptr_t)msg, .iov_len = len } };
  struct iovec *cur = iov;
  int cnt = 2;
  while (cnt > 0) {
    uint32_t rem = remaining_ms(deadline);
    if (rem == 0) return -1;
    struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
    int ret = poll(&pfd, 1, (int)rem);
    if (ret < 0 && errno == EINTR) continue;
    if (ret <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return -1;
    ssize_t n = writev(fd, cur, cnt);
    if (n <= 0) {
      if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
      return -1;
    }
    while (cnt > 0 && (size_t)n >= cur->iov_len) {
      n -= (ssize_t)cur->iov_len;
      cur++;
      cnt--;
    }
    if (cnt > 0) {
      cur->iov_base = (uint8_t *)cur->iov_base + n;
      cur->iov_len -= (size_t)n;
    }
  }
  return (ssize_t)len;
}

STATIC_TEST ssize_t forward_via_tcp(const struct sockaddr_storage *ss, size_t ss_len,
                               const uint8_t *query, size_t query_len,
                               uint8_t *resp_out, size_t resp_out_cap,
                               uint32_t timeout_ms) {
  if (!ss || !query || !resp_out) return -1;
  /* D-20: 接続の完了待ちも同じ締切に含める (以前はブローカーの固定 4 秒) */
  tcp_sockopts_t copts = { .connect_timeout_ms = timeout_ms > 0 ? (int)timeout_ms : 1 };
  int64_t deadline = monotonic_ms() + timeout_ms;
  int fd = broker_connect_opts(ss->ss_family, SOCK_STREAM, (struct sockaddr *)ss, ss_len, &copts);
  if (fd < 0) return -1;

  /* write, length prefix and body share the one deadline: write_dns_tcp_timeout() and read_all_timeout() each start their own clock, so
   * each gets what is left (0 = already late: they fail at once) */
  if (query_len > 65535 || write_dns_tcp_timeout(fd, query, query_len, remaining_ms(deadline)) != (ssize_t)query_len) {
    close(fd);
    return -1;
  }

  uint8_t resp_len_prefix[2];
  if (read_all_timeout(fd, resp_len_prefix, 2, remaining_ms(deadline)) != 2) { close(fd); return -1; }
  uint16_t resp_len = (resp_len_prefix[0] << 8) | resp_len_prefix[1];
  if (resp_len == 0 || resp_len > resp_out_cap) { close(fd); return -1; }

  ssize_t got = read_all_timeout(fd, resp_out, resp_len, remaining_ms(deadline));
  close(fd);
  return got;
}

_Thread_local query_rrl_info_t t_query_rrl_info;
_Thread_local int64_t t_async_deadline_ms;   /* (dns_query_engine.h) */
_Thread_local bool t_async_late;
_Thread_local bool t_async_capped;
/* Server-wide response counters (karictl stats, alerts): every response by RCODE, those of queries no zone answered, and the TCP ones.  The zone
 * observatory counters would need a walk of all zones to be summed.  Each thread adds to its own slot (64-byte aligned, 320 bytes long: no two
 * threads share a cache line unless there are more than SRV_SLOTS of them) and the control thread sums them. */
#define SRV_SLOTS 16
typedef struct {
  _Atomic uint64_t resp[16];
  _Atomic uint64_t unzoned[16];
  _Atomic uint64_t tcp;
  uint64_t pad[7];
} srv_slot_t;
static srv_slot_t g_srv_slots[SRV_SLOTS] __attribute__((aligned(64)));
static _Atomic unsigned g_srv_next;
static _Thread_local unsigned t_srv_slot = UINT_MAX;
_Atomic uint64_t g_xfer_failed_total;

void server_response_count(unsigned rcode, bool is_tcp, bool zoned) {
  if (t_srv_slot == UINT_MAX) t_srv_slot = atomic_fetch_add_explicit(&g_srv_next, 1, memory_order_relaxed) % SRV_SLOTS;
  srv_slot_t *s = &g_srv_slots[t_srv_slot];
  atomic_fetch_add_explicit(&s->resp[rcode & 15], 1, memory_order_relaxed);
  if (!zoned) atomic_fetch_add_explicit(&s->unzoned[rcode & 15], 1, memory_order_relaxed);
  if (is_tcp) atomic_fetch_add_explicit(&s->tcp, 1, memory_order_relaxed);
}

void server_responses_get(uint64_t resp[16], uint64_t unzoned[16], uint64_t *tcp) {
  for (int r = 0; r < 16; r++) resp[r] = unzoned[r] = 0;
  *tcp = 0;
  for (int s = 0; s < SRV_SLOTS; s++) {
    for (int r = 0; r < 16; r++) {
      resp[r] += atomic_load_explicit(&g_srv_slots[s].resp[r], memory_order_relaxed);
      unzoned[r] += atomic_load_explicit(&g_srv_slots[s].unzoned[r], memory_order_relaxed);
    }
    *tcp += atomic_load_explicit(&g_srv_slots[s].tcp, memory_order_relaxed);
  }
}
/* D1a: process_dns_not_ready_routed() is asked whether the query may be parked (see there) */
static _Thread_local bool t_nr_probe;
_Atomic uint64_t g_not_ready_dropped_total;                /* 0.7 W6 (dns_query_engine.h) */
_Atomic bool g_db_start_gate;                             /* 0.8 K6 (dns_query_engine.h) */
/* 0.8 K6: the views that are silent while the start lasts (D1, user 2026-12-19: one view whose database cannot be read does not silence the others).  An open-addressing table of the 62-bit
 * hashes of their names: slot = key | armed (key: bit 1 always set, bit 0 clear; 0 = empty); written by the ingest thread only, read by every worker, one atomic word at a time (a slot is never freed: clearing only drops
 * bit 0, so a probe never ends early).  2048 views at most are armed (KARIDNS_DB_MAX_VIEWS 1024 listed), the table has 4096 slots. */
#define DB_GATE_SLOTS 4096u
static _Atomic uint64_t g_db_gate_tab[DB_GATE_SLOTS];
static uint64_t db_gate_key(const char *view) {
  uint64_t h = 1469598103934665603ull;                      /* FNV-1a, 64 bit */
  for (const unsigned char *p = (const unsigned char *)view; *p; p++) h = (h ^ *p) * 1099511628211ull;
  return (h & ~3ull) | 2ull;
}
void db_start_gate_reset(void) {
  for (unsigned i = 0; i < DB_GATE_SLOTS; i++) atomic_store_explicit(&g_db_gate_tab[i], 0, memory_order_relaxed);
}
/* the slot of key, or the empty slot where it belongs; DB_GATE_SLOTS: the table is full */
static unsigned db_gate_find(uint64_t key) {
  unsigned i = (unsigned)(key >> 2) & (DB_GATE_SLOTS - 1);
  for (unsigned n = 0; n < DB_GATE_SLOTS; n++, i = (i + 1) & (DB_GATE_SLOTS - 1)) {
    const uint64_t v = atomic_load_explicit(&g_db_gate_tab[i], memory_order_relaxed);
    if (v == 0 || (v & ~1ull) == key) return i;
  }
  return DB_GATE_SLOTS;
}
void db_start_gate_arm(const char *view) {
  if (!view || !*view) return;
  const uint64_t key = db_gate_key(view);
  const unsigned i = db_gate_find(key);
  if (i < DB_GATE_SLOTS && atomic_load_explicit(&g_db_gate_tab[i], memory_order_relaxed) == 0) atomic_store_explicit(&g_db_gate_tab[i], key | 1ull, memory_order_release);
}
void db_start_gate_clear(const char *view) {
  if (!view || !*view) return;
  const uint64_t key = db_gate_key(view);
  const unsigned i = db_gate_find(key);
  if (i < DB_GATE_SLOTS && atomic_load_explicit(&g_db_gate_tab[i], memory_order_relaxed) != 0) atomic_store_explicit(&g_db_gate_tab[i], key, memory_order_release);
}
bool db_start_gate_silent(const char *view) {
  if (!view || !*view) return false;
  const uint64_t key = db_gate_key(view);
  const unsigned i = db_gate_find(key);
  if (i >= DB_GATE_SLOTS) return false;
  const uint64_t v = atomic_load_explicit(&g_db_gate_tab[i], memory_order_acquire);
  return (v & ~1ull) == key && (v & 1ull) != 0;
}
/* X-20: 直前の要求の TSIG の状態 (鍵は設定スナップショット内)。RRL の slip 応答の署名に使う */
static _Thread_local tsig_request_t t_query_tsig;

bool qe_rrl_allows(const void *client_addr, const uint8_t *res, size_t res_len, const char *qname, uint16_t qtype, uint16_t qclass, const rate_limit_config_t *cfg, bool *out_slip) {
  query_rrl_info_t *const q = &t_query_rrl_info;
  *out_slip = q->slip_tc = false;
  if (!cfg || !cfg->configured || q->exempt) return true;
  const bool only_all = q->uncounted || (q->cookie == QE_RRL_COOKIE_VALID && get_rrl_class(res, res_len) != RRL_RESP_ERROR);
  if (only_all && cfg->all_per_second == 0) return true;
  /* D-05: BIND と同じキー (クライアントのプレフィックス + 応答の種類 + 名前) */
  rrl_key_t key;
  char name[DNS_NAME_TEXT_SIZE];
  rrl_make_key(&key, res, res_len, qname, qtype, qclass, q->zone, q->wildcard, name, sizeof(name));
  key.scope = q->scope;                                  /* the view counts apart */
  key.plugin = q->plugin;
  key.only_all = only_all;
  return rrl_check_key_ex(client_addr, &key, cfg, out_slip, &q->slip_tc);
}

/* res[0..len): the header, the question up to q_end and the OPT RR.  BADCOOKIE (RFC 7873 section 8: 23, 1 in the OPT and 7 in the header), AA, AD and TC off, as BIND's query_checkrrl() makes it.
 * false, and nothing is changed: no OPT, or no server cookie in it (none could be made): the client could not do better the next time, TC=1 is of more use to it */
static bool rrl_slip_badcookie(uint8_t *res, size_t len, size_t q_end) {
  if (len < q_end + 11 || res[q_end] != 0 || ((res[q_end + 1] << 8) | res[q_end + 2]) != 41) return false;
  const size_t end = q_end + 11 + (size_t)((res[q_end + 9] << 8) | res[q_end + 10]);
  bool has = false;
  for (size_t o = q_end + 11; o + 4 <= end && end <= len;) {
    const size_t ol = (size_t)((res[o + 2] << 8) | res[o + 3]);
    has = has || (((res[o] << 8) | res[o + 1]) == 10 && ol > 8);
    o += 4 + ol;
  }
  if (!has) return false;
  res[2] &= (uint8_t)~0x06;
  res[3] = (uint8_t)((res[3] & 0xD0) | 0x07);
  res[q_end + 5] = 1;
  return true;
}

unsigned dns_response_rcode(const uint8_t *res, size_t len) {
  if (len < DNS_HEADER_SIZE) return 0;
  const unsigned low = res[3] & 0x0F;
  size_t off = DNS_HEADER_SIZE, next;
  for (unsigned i = (unsigned)((res[4] << 8) | res[5]); i > 0; i--) {
    if (skip_wire_name(res, len, off, &next) != 0 || next + 4 > len) return low;
    off = next + 4;
  }
  const unsigned before = (unsigned)((res[6] << 8) | res[7]) + (unsigned)((res[8] << 8) | res[9]), all = before + (unsigned)((res[10] << 8) | res[11]);
  for (unsigned i = 0; i < all; i++) {
    if (skip_wire_name(res, len, off, &next) != 0 || next + 10 > len) return low;
    if (i >= before && res[off] == 0 && ((res[next] << 8) | res[next + 1]) == 41) return (unsigned)res[next + 4] << 4 | low;
    off = next + 10 + (size_t)((res[next + 8] << 8) | res[next + 9]);
  }
  return low;
}

size_t dns_rrl_slip_response(uint8_t *res, size_t res_len, size_t buf_cap) {
  if (res_len < DNS_HEADER_SIZE) return res_len;
  /* 質問の終わりは応答自身から求める (要求の質問を写していない応答 (QDCOUNT=0 の FORMERR など) でも
   * OPT の途中で切らない)。質問セクションまで切り詰めるが、OPT は残す (RFC 6891 §7) */
  size_t q_end;
  size_t len;
  if (question_end_strict(res, res_len, (uint16_t)((res[4] << 8) | res[5]), &q_end)) {
    len = dns_truncate_keep_opt(res, res_len, q_end);
    if (t_query_rrl_info.cookie != QE_RRL_COOKIE_CLIENT || t_query_rrl_info.slip_tc || !rrl_slip_badcookie(res, len, q_end)) res[2] |= 0x02; // TC=1
  } else {
    /* A relayed answer (a forward zone, a program zone) whose question section is malformed or runs past the message: where its question ends
     * and where an OPT RR starts cannot be told, so nothing of the payload is kept (get_question_end_offset() would give res_len here and
     * dns_truncate_keep_opt() would leave all of it: no slip, and stale bytes after the counts).  The header alone with TC=1 and every count 0
     * (RFC 1035 §4.1.1: the counts say what follows; TC=1: the client asks again over TCP, RFC 1035 §4.2.1). */
    res[2] |= 0x02;
    memset(res + 4, 0, DNS_HEADER_SIZE - 4);
    len = DNS_HEADER_SIZE;
  }
  if (t_query_tsig.status == TSIG_REQ_NONE || t_query_tsig.status == TSIG_REQ_FORMERR) return len;
  size_t limit = t_query_tsig.res_limit;
  if (limit == 0 || limit > buf_cap) limit = buf_cap;
  int signed_len = tsig_finish_response(res, len, limit, &t_query_tsig);
  if (signed_len >= DNS_HEADER_SIZE) return (size_t)signed_len;
  /* HMAC の計算に失敗したときだけ。以前と同じ無署名の TC 応答 (クライアントは TCP で問い直す) */
  logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[RRL] could not sign the slip response; sending it unsigned");
  return len;
}

/* the query to the forwarders: the client's message, plus an OPT RR (11 octets) and this server's COOKIE option when it had none */
_Thread_local static uint8_t s_forward_req_buf[65535 + 11 + CKC_OPTION_MAX];
_Thread_local static uint8_t s_forward_res_buf[65535];

/* 0.7: DNS Cookies (RFC 7873, dns_cookie_client.h) on the queries to the forwarders, as for the ALIAS resolvers (dns_alias.c).  A forward
 * zone is answered by several threads at once: the ASYNC_IO_POOL_SIZE threads of the async I/O pool that UDP and TCP hand these queries
 * to (dns_server_core.c async_io_worker_func(); this server has no DoT / DoH listeners).  Each of these
 * threads keeps its own table of forwarder addresses: no lock, and nothing shared on the query path but the process-wide marks of the
 * forwarders that send cookies (g_fwd_ck_marks, C11 atomics).  Each thread has its own client cookie per forwarder and learns that
 * forwarder's server cookie for it (RFC 7873 section 4.2: the server cookie is made from the client cookie it was sent, so every pair is
 * valid on its own).  Once one thread has seen a server cookie from a forwarder, every thread expects one from it (the mark,
 * ckc_expected()): the downgrade protection does not wait until each thread has learnt the forwarder, and the log lines come once per
 * forwarder.  The table is fixed (FWD_COOKIE_SLOTS addresses per thread, the least recently used one is reused): no
 * allocation (Rule 1). */
#define FWD_COOKIE_SLOTS 64
#define FWD_COOKIE_MARKS 256
static _Thread_local ckc_entry_t t_fwd_ck_slots[FWD_COOKIE_SLOTS];
static _Thread_local ckc_table_t t_fwd_ck;
static _Atomic uint64_t g_fwd_ck_marks[FWD_COOKIE_MARKS];

static ckc_table_t *fwd_ck_table(void) {
  if (!t_fwd_ck.slots)
    t_fwd_ck = (ckc_table_t){ .slots = t_fwd_ck_slots, .n = FWD_COOKIE_SLOTS, .who = "[Forward] forwarder", .unit = "queries",
                              .marks = g_fwd_ck_marks, .nmarks = FWD_COOKIE_MARKS };
  return &t_fwd_ck;
}

/* A reply with the header of the forwarder's response (src: DNS_HEADER_SIZE octets), the client's question and TC=1 (the client asks
 * again over TCP): for a response larger than the client takes, or a truncated one that TCP did not replace.  The question is the
 * client's own (it matched the response's, question_section_matches()); when even that does not fit, the header alone with QDCOUNT 0.
 * The caller adds the OPT RR (add_opt_to_bare_passthrough()). */
static int fwd_truncated_reply(const uint8_t *req, size_t req_len, const uint8_t *src, uint8_t *res, size_t max_res_len) {
  if (max_res_len < DNS_HEADER_SIZE) return 0;
  memcpy(res, src, DNS_HEADER_SIZE);
  res[0] = req[0]; res[1] = req[1];
  res[2] |= 0x82; // QR=1, TC=1
  memset(res + 4, 0, DNS_HEADER_SIZE - 4);
  uint16_t qdcount = (uint16_t)((req[4] << 8) | req[5]);
  size_t qend = get_question_end_offset(req, req_len, qdcount);
  if (qdcount == 0 || qend <= DNS_HEADER_SIZE || qend > req_len || qend > max_res_len) return DNS_HEADER_SIZE;
  memcpy(res + DNS_HEADER_SIZE, req + DNS_HEADER_SIZE, qend - DNS_HEADER_SIZE);
  res[4] = req[4]; res[5] = req[5];
  return (int)qend;
}

/* The reply to the client from the forwarder's response src[0..n).  When the query carried this server's cookie (cookied), the OPT RR
 * of the response belongs to this server's exchange with the forwarder (RFC 6891 section 6.1.1: an OPT RR is not forwarded): the
 * forwarder's COOKIE option is taken out and the client's (this server's cookie for the client, RFC 7873 section 5.2; ccopt) put in, and
 * an OPT RR that was added to a query without one (added) is removed again (RFC 6891 section 7: no OPT RR to a requestor without EDNS).
 * The forwarder's cookies never reach the client: with them a client could forge this server's next answers from that forwarder.  A
 * cookied response that cannot be walked is not relayed: TC=1 with the question when it was truncated, else SERVFAIL. */
static int fwd_reply(const uint8_t *req, size_t req_len, const uint8_t *src, size_t n, bool cookied, bool added, const uint8_t *ccopt,
                     size_t ccopt_len, uint8_t *res, size_t max_res_len) {
  if (cookied) {
    size_t m = ckc_msg_rewrite(src, n, res, max_res_len, ccopt, ccopt_len, added ? CKC_RW_DROP : CKC_RW_KEEP, NULL);
    if (m >= DNS_HEADER_SIZE) {
      res[0] = req[0]; res[1] = req[1]; // クライアントの元のトランザクションIDへ復元
      return (int)m;
    }
    ckc_msg_t mm;
    bool walks = ckc_msg_scan(src, n, &mm) && !mm.has_sig && mm.opt_count <= 1;
    if (walks || (src[2] & 0x02)) return fwd_truncated_reply(req, req_len, src, res, max_res_len);   /* larger than the client takes, or cut */
    return build_synthetic_servfail(req, req_len, res, max_res_len);
  }
  if (n > max_res_len) return fwd_truncated_reply(req, req_len, src, res, max_res_len);
  memcpy(res, src, n);
  res[0] = req[0]; res[1] = req[1]; // クライアントの元のトランザクションIDへ復元
  return (int)n;
}

static int dispatch_forward_zone_ck(const zone_config_t *zcfg, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                    const edns_info_t *edns);

STATIC_TEST int dispatch_forward_zone(const zone_config_t *zcfg, const uint8_t *req, size_t req_len,
                                 uint8_t *res, size_t max_res_len) {
  return dispatch_forward_zone_ck(zcfg, req, req_len, res, max_res_len, NULL);
}

/* edns: the client's EDNS state (its cookie and this server's cookie for it), NULL = none */
static int dispatch_forward_zone_ck(const zone_config_t *zcfg, const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len,
                                    const edns_info_t *edns) {
  const zone_ext_t *x = zext(zcfg);
  if (req_len < DNS_HEADER_SIZE || x->forwarders_count == 0) {
    return build_synthetic_servfail(req, req_len, res, max_res_len);
  }
  if (req_len > sizeof(s_forward_res_buf)) {
    return build_synthetic_servfail(req, req_len, res, max_res_len);
  }

  // H-3: 1クエリ全体で共有する絶対締切。以降の全I/O呼び出しは
  // 各フォワーダーにフル分与せず、この締切までの残り時間を使う。
  uint32_t total_budget = x->forward_timeout_ms > 0 ? x->forward_timeout_ms : KARIDNS_ZONE_ASYNC_TIMEOUT_DEFAULT_MS;
  int64_t deadline = async_deadline_cap(monotonic_ms() + total_budget);   /* (0.7 #402: less the time the query waited in KariDNS) */
  uint16_t fresh_id = (uint16_t)(arc4random() & 0xFFFF);

  /* the COOKIE option of the reply to the client: this server's own cookies for it (RFC 7873 section 5.2.1-5.2.4, made by the caller) */
  uint8_t ccopt[CKC_OPTION_MAX];
  size_t ccopt_len = 0;
  if (edns && edns->has_cookie)
    ccopt_len = ckc_option_put(ccopt, sizeof(ccopt), edns->client_cookie, edns->server_cookie, edns->server_cookie_len);
  ckc_table_t *ckt = fwd_ck_table();

  for (int i = 0; i < x->forwarders_count; i++) {
    uint32_t rem = remaining_ms(deadline);
    if (rem == 0) {
      logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': total timeout budget (%ums) expired; stopping forwarder loop",
             zcfg->domain, total_budget);
      break;
    }

    ip_port_t *fwd = &x->forwarders[i];
    struct sockaddr_storage ss;
    size_t ss_len = resolve_ip_port_to_sockaddr(fwd->ip, fwd->port, &ss);
    if (ss_len == 0) {
      logev_post(LOGC_GENERAL, LOG_LVL_ERROR, NULL, 0, "[Forward] zone '%s': forwarder '%s' is not a valid IP address, skipping",
             zcfg->domain, fwd->ip);
      continue;
    }

    /* D-20: 残り時間を、まだ試していないフォワーダー (このフォワーダーを含む) で等分する。
     * 最初のフォワーダーが応答しなくても、後ろのフォワーダーに時間が残る。 */
    uint32_t share = rem / (uint32_t)(x->forwarders_count - i);
    if (share == 0) share = 1;
    int64_t fwd_deadline = monotonic_ms() + share;

    ckc_entry_t *ck = ckc_get(ckt, &ss, monotonic_ms() / 1000);
    ssize_t got = -1;
    size_t qlen = req_len;
    bool cookied = false, added = false, accepted = false, mismatched = false, ck_bad = false, connect_failed = false, skipped = false;
    bool plain = false;               /* the client's message as it is, without this server's cookie */
    bool bad_twice = false;           /* BADCOOKIE also to the retry with the new server cookie: TCP (RFC 7873 section 5.3) */
    ckc_seen_t seen;
    memset(&seen, 0, sizeof(seen));
    /* attempt 2: after BADCOOKIE with the new server cookie (RFC 7873 section 5.3), or without the OPT RR this server added when a
     * forwarder without cookies answered FORMERR / NOTIMP without one (a server without EDNS, RFC 6891 section 7) */
    for (int attempt = 0; attempt < 2; attempt++) {
      cookied = false;
      if (!plain) {
        uint8_t opt[CKC_OPTION_MAX];
        size_t olen = ckc_option_put(opt, sizeof(opt), ck->cc, ck->sc, ck->sc_len);
        size_t ql = olen ? ckc_msg_rewrite(req, req_len, s_forward_req_buf, sizeof(s_forward_req_buf), opt, olen, CKC_RW_SET, &added) : 0;
        if (ql >= DNS_HEADER_SIZE) {
          cookied = true;
          qlen = ql;
        } else if (ckc_expected(ckt, ck)) {
          /* the message cannot carry a cookie (a SIG(0) RR must stay last): without one an answer from a forwarder that sends
           * cookies could be forged, so this forwarder is not asked */
          logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': the query cannot carry a DNS cookie; not sent to forwarder '%s:%d', which sends cookies",
                 zcfg->domain, fwd->ip, fwd->port);
          skipped = true;   /* no exchange: not counted against the forwarder (ckc_account) */
          break;
        }
      }
      if (!cookied) {
        memcpy(s_forward_req_buf, req, req_len);
        qlen = req_len;
        added = false;
      }
      s_forward_req_buf[0] = fresh_id >> 8;
      s_forward_req_buf[1] = fresh_id & 0xFF;

      int sock = broker_connect(ss.ss_family, SOCK_DGRAM, (struct sockaddr *)&ss, ss_len);
      if (sock < 0) {
        connect_failed = true;
        break;
      }
      got = -1;
      if (send(sock, s_forward_req_buf, qlen, 0) == (ssize_t)qlen) {
        /* ID・QR・質問が一致する応答だけを受け取る (RFC 5452 §9.1)。一致しないデータグラムは
         * 捨てて、このフォワーダーの持ち時間が尽きるまで待ち続ける (D-20)。
         * DNS Cookie (RFC 7873 §5.3): クライアントクッキーが違う・長さが不正・COOKIE が二つある応答、Cookie を返すと分かっている
         * フォワーダーからの Server Cookie のない UDP 応答 (ダウングレード) も捨てて待ち続ける。 */
        for (;;) {
          uint32_t wait_ms = remaining_ms(fwd_deadline);
          if (wait_ms == 0) break;
          struct pollfd pfd = { .fd = sock, .events = POLLIN };
          int pr = poll(&pfd, 1, (int)wait_ms);
          if (pr < 0 && errno == EINTR) continue;
          if (pr <= 0) break;
          ssize_t n = recv(sock, s_forward_res_buf, sizeof(s_forward_res_buf), 0);
          if (n < 0) break; /* ICMP unreachable など: 次のフォワーダーへ */
          if (n < (ssize_t)DNS_HEADER_SIZE || ((s_forward_res_buf[0] << 8) | s_forward_res_buf[1]) != fresh_id ||
              !(s_forward_res_buf[2] & 0x80) || !question_section_matches(s_forward_res_buf, (size_t)n, req, req_len)) {
            mismatched = true;
            continue;
          }
          if (cookied && (ckc_msg_check(s_forward_res_buf, (size_t)n, ck->cc, &seen) < 0 || !ckc_acceptable(ckt, ck, seen.kind))) {
            ck_bad = true;
            continue;
          }
          got = n;
          break;
        }
      }
      close(sock);
      if (got < (ssize_t)DNS_HEADER_SIZE) break;
      accepted = true;
      if (!cookied) break;
      ckc_learn(ckt, ck, seen.kind, seen.sc, seen.sc_len);
      if (seen.badcookie) {
        /* RFC 7873 §5.3: BADCOOKIE with our client cookie: once more with the server cookie it carried, within this forwarder's share.
         * A BADCOOKIE to that retry: the same query over TCP ("SHOULD retry using TCP", below).  A first one without a new server
         * cookie is no answer: the next forwarder */
        got = -1;
        if (seen.kind == CKC_SERVER && attempt == 0 && remaining_ms(fwd_deadline) > 0) continue;
        bad_twice = attempt == 1;
        break;
      }
      unsigned rc = s_forward_res_buf[3] & 0x0Fu;
      if (added && !seen.opt && !ckc_expected(ckt, ck) && (rc == 1 || rc == 4) && attempt == 0 && remaining_ms(fwd_deadline) > 0) {
        plain = true;
        got = -1;
        continue;
      }
      break;
    }
    if (!skipped) ckc_account(ckt, ck, accepted, monotonic_ms() / 1000);

    if (connect_failed) {
      logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': connect to forwarder '%s:%d' failed",
             zcfg->domain, fwd->ip, fwd->port);
      continue;
    }
    if (mismatched)
      logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': forwarder '%s:%d' returned a mismatched "
             "response (id/question mismatch), discarded", zcfg->domain, fwd->ip, fwd->port);
    if (ck_bad)
      logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': a response from forwarder '%s:%d' with a wrong or missing DNS cookie was discarded "
             "(RFC 7873 section 5.3)", zcfg->domain, fwd->ip, fwd->port);
    if (got < (ssize_t)DNS_HEADER_SIZE && !bad_twice) {
      logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': forwarder '%s:%d' timed out or failed, trying next",
             zcfg->domain, fwd->ip, fwd->port);
      continue;
    }

    if (bad_twice || (s_forward_res_buf[2] & 0x02)) { // BADCOOKIE twice, or the TC bit
      uint32_t rem_tcp = remaining_ms(deadline);
      uint8_t hdr[DNS_HEADER_SIZE];
      memcpy(hdr, s_forward_res_buf, sizeof(hdr));
      uint8_t *tbuf = s_forward_res_buf;
      if (rem_tcp > 0) {
        /* the same query (with the same cookie) over TCP.  A COOKIE option that is there must be right (RFC 7873 §5.3); one that is
         * missing is accepted over TCP, where an off-path forger cannot answer (the three-way handshake), as for ALIAS.  Of the UDP
         * answer only the header is kept: a truncated answer is not to be used for its content (RFC 2181 §9).  A BADCOOKIE over TCP is
         * no answer either (it is about this server's cookie to the forwarder, not about the client's) */
        ssize_t tcp_got = forward_via_tcp(&ss, ss_len, s_forward_req_buf, qlen, tbuf, sizeof(s_forward_res_buf), rem_tcp);
        if (tcp_got >= (ssize_t)DNS_HEADER_SIZE) {
          uint16_t tcp_resp_id = (tbuf[0] << 8) | tbuf[1];
          ckc_seen_t tseen;
          if (tcp_resp_id == fresh_id && (tbuf[2] & 0x80) &&
              question_section_matches(tbuf, (size_t)tcp_got, req, req_len) &&
              (!cookied || (ckc_msg_check(tbuf, (size_t)tcp_got, ck->cc, &tseen) == 0 && !tseen.badcookie))) {
            if (cookied) ckc_learn(ckt, ck, tseen.kind, tseen.sc, tseen.sc_len);
            return fwd_reply(req, req_len, tbuf, (size_t)tcp_got, cookied, added, ccopt, ccopt_len, res, max_res_len);
          }
        }
      }
      if (bad_twice) {
        logev_post(LOGC_GENERAL, LOG_LVL_WARNING, NULL, 0, "[Forward] zone '%s': forwarder '%s:%d' answered BADCOOKIE twice and not over TCP, trying next",
               zcfg->domain, fwd->ip, fwd->port);
        continue;
      }
      // TCP フォールバックが失敗した場合は、UDP で得た (TC 付きの) 応答のヘッダーとクライアントの質問を TC=1 で返す
      // (クライアントが TCP で問い直す。以前は UDP の応答をそのまま返していたが、TCP の応答で上書きされた後だった)。
      return fwd_truncated_reply(req, req_len, hdr, res, max_res_len);
    }
    return fwd_reply(req, req_len, s_forward_res_buf, (size_t)got, cookied, added, ccopt, ccopt_len, res, max_res_len);
  }

  logev_post(LOGC_GENERAL, LOG_LVL_ERROR, NULL, 0, "[Forward] zone '%s': all %d forwarder(s) failed or timed out", zcfg->domain, x->forwarders_count);
  return build_synthetic_servfail(req, req_len, res, max_res_len);
}

/* One view, by the address alone (the flat match-clients lists; an empty list matches every client) */
static bool view_match_addr(const view_snapshot_t *v, const char *client_ip) {
  if (v->match_clients_parsed && v->match_clients_count > 0) return check_acl_bin(client_ip, v->match_clients_parsed, v->match_clients_count);
  if (v->match_clients && v->match_clients_count > 0) return check_acl(client_ip, v->match_clients, v->match_clients_count);
  return true;
}

/* A view whose match-clients has a `key` element: the list is evaluated with the address and the TSIG key the request verified with (NULL: not
 * signed or not verified).  BIND dns_acl_allowed(): the first element that matches decides, a negated match denies, no match denies. */
static bool view_match_aml(const view_snapshot_t *v, const char *client_ip, const char *key) {
  return aml_allows_ip(v->match_aml, client_ip, key);
}

view_snapshot_t *select_view(zone_db_snapshot_t *snap, const char *client_ip) {
  if (!snap) return NULL;
  for (size_t i = 0; i < snap->view_count; i++) {
    view_snapshot_t *v = &snap->views[i];
    if (snap->match_dst && snap->match_dst[i]) continue;     /* the address the request came to is not known here */
    if (v->match_aml ? view_match_aml(v, client_ip, NULL) : view_match_addr(v, client_ip)) return v;
  }
  return NULL;
}

/* select_view_req() without a match-destinations in the configuration (snap is not NULL, *tsig_done is false) */
view_snapshot_t *select_view_src(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *client_ip, const uint8_t *req,
                                 size_t req_len, bool no_tsig, tsig_request_t *tsig, bool *tsig_done) {
  /* only a message with an additional section can carry a TSIG (RFC 8945 §5.1), and not one that the caller has shown to have none (query_no_tsig()) */
  const bool signed_possible = cfg && req && req_len >= DNS_HEADER_SIZE && !no_tsig && (req[10] | req[11]) != 0;
  for (size_t i = 0; i < snap->view_count; i++) {
    view_snapshot_t *v = &snap->views[i];
    if (!v->match_aml) {
      if (view_match_addr(v, client_ip)) return v;
      continue;
    }
    /* BIND get_matching_view_sync(): the signature is checked against the ring of this view, and the identity (the key name) is known only
     * when that succeeds */
    bool checked = false;
    const char *key = NULL;
    if (signed_possible) {
      tsig_check_request_nolog(cfg, v->name, req, req_len, tsig);
      checked = tsig->status != TSIG_REQ_NONE;
      if (tsig->status == TSIG_REQ_VALID && tsig->key) key = tsig->key->name;
    }
    if (view_match_aml(v, client_ip, key)) {
      if (checked) {
        tsig_log_request_error(tsig, client_ip);
        *tsig_done = true;
      }
      return v;
    }
  }
  return NULL;
}

/* select_view_req() when some view has match-destinations (snap is not NULL, *tsig_done is false).  BIND get_matching_view_sync(): both lists are asked
 * with the one identity of the request, and an element `key` of either needs the signature to verify in the ring of the view.  An address that is not
 * known (dst NULL) matches no view that has the statement: its list may say `!address; any;`.  No allocation, no text: dst is compared in binary. */
view_snapshot_t *select_view_dst(zone_db_snapshot_t *snap, const server_config_t *cfg, const char *client_ip, const void *dst, const uint8_t *req,
                                 size_t req_len, bool no_tsig, tsig_request_t *tsig, bool *tsig_done) {
  const bool signed_possible = cfg && req && req_len >= DNS_HEADER_SIZE && !no_tsig && (req[10] | req[11]) != 0;
  aml_subject_t to;
  aml_subject_from_sockaddr(&to, dst, NULL);
  for (size_t i = 0; i < snap->view_count; i++) {
    view_snapshot_t *v = &snap->views[i];
    const aml_t *md = snap->match_dst[i];
    if (md && !to.addr) continue;
    bool checked = false;
    const char *key = NULL;
    if (signed_possible && (v->match_aml || (md && md->has_key))) {
      tsig_check_request_nolog(cfg, v->name, req, req_len, tsig);
      checked = tsig->status != TSIG_REQ_NONE;
      if (tsig->status == TSIG_REQ_VALID && tsig->key) key = tsig->key->name;
    }
    if (!(v->match_aml ? view_match_aml(v, client_ip, key) : view_match_addr(v, client_ip))) continue;
    to.key = key;
    if (md && !aml_allows(md, &to)) continue;
    if (checked) {
      tsig_log_request_error(tsig, client_ip);
      *tsig_done = true;
    }
    return v;
  }
  return NULL;
}

/* ============================================================================
 * 共有の応答キャッシュ (全ワーカーで 1 つ、問い合わせで作った応答を入れる)
 *
 * 以前はゾーンを読み込むたびに全レコードの応答を resolve_name() で作り、ゾーンの arena に
 * 持っていた (読み込み時間の大半、メモリはゾーン数とレコード数に比例)。ここでは応答本体
 * (answer/authority/additional、OPT の前まで) を、実際に問い合わせが来た名前だけ、大きさが
 * 決まった表に入れる。
 * - 起動時に 1 回確保する (response-cache-size)。クエリの経路では malloc しない。
 * - 表はセットの並び。セットは 16 件分の索引と約 2 KiB のデータ領域を持ち (64 オクテットの行 36 本)、
 *   本体は 8 オクテット単位の可変長でデータ領域にリングバッファとして詰める (典型的な本体は
 *   16-130 オクテット)。上書きした範囲を指す索引は消す (セットの中では古いものから追い出される)。
 *   外れは tag の並びだけを読む (3 行)。
 * - DO の有無で変わる応答 (署名のあるゾーン) は大きいので、セットの 1/RCACHE_DO_SHARE を専用に
 *   使う: ほかの応答を追い出さない。
 * - セットごとの seqlock で守り、ロックは使わない (書き手が競合したら入れるのをやめるだけ、
 *   読み手は読む間に書き換わったら外れにする)。データは atomic の語単位で読み書きする。
 * - 鍵は (qname 小文字, qtype, qclass, ゾーンのデータの版, 設定の版) の SipHash-2-4。版は
 *   公開のたびに新しい値になるので、古い応答は引かれない (表全体を消す必要はない)。
 * ========================================================================== */
#define RCACHE_SET_ENTRIES 16
#define RCACHE_SET_WORDS 254
#define RCACHE_DO_SHARE 10
#define RCACHE_BODY_MAX 1204         /* a UDP answer of 1232 octets (the default max-udp-size) without the header, the shortest question and an OPT without options */
#define RCACHE_M_WILDCARD 1u /* marks of an entry: the answer came from a wildcard (RRL counts it so) */
#define RCACHE_M_CHAIN 2u    /* the answer followed a CNAME / DNAME (rcache_chain_same()) */

typedef struct {
  _Atomic uint32_t seq;  /* 偶数 = 安定、奇数 = 書き込み中 */
  _Atomic uint32_t head; /* 次に書く語の位置 (書き手だけが使う) */
  _Atomic uint32_t next; /* 空きが無いときに使う索引 (順に回す) */
  uint32_t pad;
  _Atomic uint64_t tag[RCACHE_SET_ENTRIES];  /* 鍵の SipHash。0 = 空き */
  _Atomic uint64_t meta[RCACHE_SET_ENTRIES]; /* rcache_meta_t */
  _Atomic uint64_t data[RCACHE_SET_WORDS];
} rcache_set_t;
_Static_assert(sizeof(rcache_set_t) == 36 * 64, "a set of the response cache is whole cache lines");

/* What an entry says of its body, in one word: a body of RCACHE_BODY_MAX octets has at most 109 RRs (11 octets each) */
typedef struct {
  uint32_t off;            /* データ領域の語の位置 */
  uint32_t len;            /* 本体の長さ */
  uint16_t an, ns, ar;
  unsigned marks;          /* RCACHE_M_* */
  uint16_t qtype;
} rcache_meta_t;
_Static_assert(RCACHE_SET_WORDS <= 256 && RCACHE_BODY_MAX < 2048 && RCACHE_BODY_MAX <= RCACHE_SET_WORDS * 8 && RCACHE_BODY_MAX / 11 < 256, "the fields of rcache_meta_t");
static inline uint64_t rcache_meta_pack(const rcache_meta_t *m) {
  return (uint64_t)m->off | (uint64_t)m->len << 8 | (uint64_t)m->an << 19 | (uint64_t)m->ns << 27 | (uint64_t)m->ar << 35 | (uint64_t)m->marks << 43 | (uint64_t)m->qtype << 47;
}
static inline rcache_meta_t rcache_meta_unpack(uint64_t v) {
  return (rcache_meta_t){ .off = v & 0xFF, .len = v >> 8 & 0x7FF, .an = v >> 19 & 0xFF, .ns = v >> 27 & 0xFF, .ar = v >> 35 & 0xFF, .marks = v >> 43 & 0xF, .qtype = v >> 47 & 0xFFFF };
}

static rcache_set_t *g_rcache;       /* aligned to a cache line, inside g_rcache_block */
static void *g_rcache_block;
static size_t g_rcache_sets;         /* the sets of the answers without DO, and of those that DO does not change; then */
static size_t g_rcache_do_sets;      /* the sets of the other answers with DO */
#ifdef KARIDNS_UNIT_TEST
void (*g_rcache_test_resolved)(void);
#endif
static _Atomic uint64_t g_zone_data_generation = 1;

uint64_t zone_data_generation_next(void) {
  return atomic_fetch_add_explicit(&g_zone_data_generation, 1, memory_order_relaxed);
}

size_t response_cache_init(size_t bytes) {
  free(g_rcache_block);
  g_rcache_block = NULL;
  g_rcache = NULL;
  g_rcache_sets = g_rcache_do_sets = 0;
  const size_t sets = bytes < 63 ? 0 : (bytes - 63) / sizeof(rcache_set_t);   /* (63: to a cache line) */
  if (sets == 0 || sets > UINT32_MAX) return 0;
  void *b = calloc(1, sets * sizeof(rcache_set_t) + 63);                      /* (its pages are taken as the answers come) */
  if (!b) return 0;
  /* the key (g_rcache_key) is query_engine_key_init()'s, drawn again in the Backend (query_engine_key_redraw()); the CNAME loop check shares it */
  g_rcache_block = b;
  g_rcache_do_sets = sets / RCACHE_DO_SHARE;
  g_rcache_sets = sets - g_rcache_do_sets;
  g_rcache = (rcache_set_t *)(((uintptr_t)b + 63) & ~(uintptr_t)63);
  return sets * sizeof(rcache_set_t);
}

STATIC_TEST uint64_t rcache_tag(const char *qname_lc, uint16_t qtype, uint16_t qclass, uint64_t gen, uint64_t cfg_gen) {
  uint8_t buf[DNS_NAME_TEXT_SIZE + 24];
  size_t n = strnlen(qname_lc, DNS_NAME_TEXT_SIZE);
  memcpy(buf, qname_lc, n);
  buf[n++] = (uint8_t)(qtype >> 8);
  buf[n++] = (uint8_t)qtype;
  buf[n++] = (uint8_t)(qclass >> 8);
  buf[n++] = (uint8_t)qclass;
  memcpy(buf + n, &gen, sizeof(gen));
  n += sizeof(gen);
  memcpy(buf + n, &cfg_gen, sizeof(cfg_gen));
  n += sizeof(cfg_gen);
  uint64_t t = dns_siphash24(buf, n, g_rcache_key);
  return t ? t : 1; /* 0 は空きの印 */
}

/* セット数は 2 の冪に限らない (設定した大きさを切り捨てない)。上位 32 ビットを掛けて割り当てる.  NULL: the cache is so small that it has no set for the answers with DO */
static inline rcache_set_t *rcache_set_of(uint64_t tag, bool with_do) {
  const size_t n = with_do ? g_rcache_do_sets : g_rcache_sets;
  return n == 0 ? NULL : &g_rcache[(with_do ? g_rcache_sets : 0) + (size_t)(((tag >> 32) * (uint64_t)n) >> 32)];
}

/* 見つかれば本体を dst に写して長さを返す。無い/入りきらない/書き込み中なら -1 */
STATIC_TEST int rcache_lookup(uint64_t tag, bool with_do, uint16_t qtype, uint8_t *dst, size_t room,
                         uint16_t *an, uint16_t *ns, uint16_t *ar, unsigned *marks) {
  rcache_set_t *set = rcache_set_of(tag, with_do);
  if (!set) return -1;
  uint32_t s1 = atomic_load_explicit(&set->seq, memory_order_acquire);
  if (s1 & 1) return -1;
  for (int i = 0; i < RCACHE_SET_ENTRIES; i++) {
    if (atomic_load_explicit(&set->tag[i], memory_order_relaxed) != tag) continue;
    const rcache_meta_t m = rcache_meta_unpack(atomic_load_explicit(&set->meta[i], memory_order_relaxed));
    const size_t words = m.len / 8, rest = m.len % 8;
    /* 書き換え中の値でもデータ領域の外は読まない (seq の確認は読んだ後) */
    if (m.qtype != qtype || m.len == 0 || m.len > RCACHE_BODY_MAX || m.len > room || m.off + words + (rest != 0) > RCACHE_SET_WORDS) return -1;
    const _Atomic uint64_t *src = &set->data[m.off];
    for (size_t w = 0; w < words; w++) {
      const uint64_t word = atomic_load_explicit(&src[w], memory_order_relaxed);
      memcpy(dst + w * 8, &word, 8);
    }
    if (rest) {
      const uint64_t word = atomic_load_explicit(&src[words], memory_order_relaxed);
      memcpy(dst + words * 8, &word, rest);
    }
    atomic_thread_fence(memory_order_acquire);
    if (atomic_load_explicit(&set->seq, memory_order_relaxed) != s1) return -1; /* 読む間に書き換わった */
    *an = m.an;
    *ns = m.ns;
    *ar = m.ar;
    *marks = m.marks;
    return (int)m.len;
  }
  return -1;
}

STATIC_TEST void rcache_store(uint64_t tag, bool with_do, uint16_t qtype, const uint8_t *body, size_t len,
                         uint16_t an, uint16_t ns, uint16_t ar, unsigned marks) {
  if (len == 0 || len > RCACHE_BODY_MAX || an > 255 || ns > 255 || ar > 255) return;
  rcache_set_t *set = rcache_set_of(tag, with_do);
  if (!set) return;
  uint32_t s0 = atomic_load_explicit(&set->seq, memory_order_relaxed);
  if ((s0 & 1) || !atomic_compare_exchange_strong_explicit(&set->seq, &s0, s0 + 1, memory_order_relaxed,
                                                          memory_order_relaxed))
    return; /* 他のワーカーが書いている: 入れない */
  atomic_thread_fence(memory_order_release);
  uint32_t words = (uint32_t)((len + 7) / 8);
  uint32_t off = atomic_load_explicit(&set->head, memory_order_relaxed);
  if (off + words > RCACHE_SET_WORDS) off = 0; /* 末尾に入らなければ先頭から */
  /* 上書きする範囲を指す索引と、同じ鍵の古い索引を消す。空いた索引を使う */
  int slot = -1;
  for (int i = 0; i < RCACHE_SET_ENTRIES; i++) {
    uint64_t t = atomic_load_explicit(&set->tag[i], memory_order_relaxed);
    if (t != 0) {
      const rcache_meta_t m = rcache_meta_unpack(atomic_load_explicit(&set->meta[i], memory_order_relaxed));
      if (t == tag || (m.off < off + words && off < m.off + (m.len + 7) / 8)) {
        atomic_store_explicit(&set->tag[i], 0, memory_order_relaxed);
        t = 0;
      }
    }
    if (t == 0 && slot < 0) slot = i;
  }
  if (slot < 0) {
    uint32_t n = atomic_load_explicit(&set->next, memory_order_relaxed);
    slot = (int)(n % RCACHE_SET_ENTRIES);
    atomic_store_explicit(&set->next, n + 1, memory_order_relaxed);
  }
  for (uint32_t w = 0; w < words; w++) {
    uint64_t word = 0;
    size_t chunk = len - w * 8 < 8 ? len - w * 8 : 8;
    memcpy(&word, body + w * 8, chunk);
    atomic_store_explicit(&set->data[off + w], word, memory_order_relaxed);
  }
  const rcache_meta_t m = { .off = off, .len = (uint32_t)len, .an = an, .ns = ns, .ar = ar, .marks = marks, .qtype = qtype };
  atomic_store_explicit(&set->tag[slot], tag, memory_order_relaxed);
  atomic_store_explicit(&set->meta[slot], rcache_meta_pack(&m), memory_order_relaxed);
  atomic_store_explicit(&set->head, off + words, memory_order_relaxed);
  atomic_store_explicit(&set->seq, s0 + 2, memory_order_release);
}

/* An answer with the DO bit from a zone with signatures: is it one that somebody who makes up names or types cannot have in any number?  Not from a wildcard or a DNAME (any name), nor a
 * CNAME without an RRset of the QTYPE behind it (any type), but for the types that resolvers ask for. */
static bool rcache_do_stored(uint16_t qtype) {
  if (t_resolve_wildcard || t_resolve_dname) return false;
  return t_resolve_matched || qtype == 1 || qtype == 28 || qtype == 65 /* HTTPS */;
}

/* Can an answer from the zone have other octets when the query has the DO bit?  Not in a zone without signatures and denial records, with one exception: the addresses of an NS, MX or SRV
 * target are written in the order of the zone without DO, 32 at most, and with DO the A before the AAAA, all of them (append_glue_records()). */
static bool zone_do_matters(const zone_image_t *img) {
  if (zone_image_nsec_count(img) > 0 || img->n3_param_rr != ZONE_IMAGE_NONE) return true;
  const zone_image_rr_t *rrs = zone_image_rrs(img);
  for (uint32_t id = 0; id < img->n_names; id++) {
    const bool glue = (zone_image_name_flags(img, id) & ZONE_IMAGE_NAME_GLUE) != 0;
    uint32_t k = zone_image_name_first_rr(img, id), addresses = 0;
    bool aaaa = false;
    for (const uint32_t end = k + zone_image_name_rr_count(img, id); k < end; k++) {
      const uint16_t t = rrs[k].type;
      if (t == 46 || t == 47 || t == 50) return true;
      if (!glue || (t != 1 && t != 28)) continue;
      if ((t == 1 && aaaa) || ++addresses > 32) return true;
      aaaa = t == 28;
    }
  }
  return false;
}

/* additional-from-auth of the zone is no or in-domain: a CNAME / DNAME chain that starts in it does not leave it (resolve_name_answer()) */
static bool chain_stays_in_zone(server_config_t *cfg, const zone_db_entry_t *entry) {
  const zone_config_t *zcfg = cfg ? zone_entry_config(cfg, entry) : NULL;
  if (zcfg && zext(zcfg)->additional_from_auth_specified) return zext(zcfg)->additional_from_auth != ADDITIONAL_AUTH_YES;
  return cfg && cfg->additional_from_auth != ADDITIONAL_AUTH_YES;
}

/* A cached answer that followed a CNAME / DNAME (res[body .. end), `an` answer RRs, for a name of `entry`): would the chain take the same way now, in this client's view?  The answers
 * that are stored never left their zone, so every target inside the zone was answered by the zone itself and any other one ended the chain: it had no zone here, or one without data
 * of its own (forward, program).  With additional-from-auth no / in-domain a target outside the zone always ends the chain, whoever has it, and the apex is the zone's own also for DS.
 * Only such answers pay for the lookups. */
static bool rcache_chain_same(server_config_t *cfg, view_snapshot_t *view, const zone_db_entry_t *entry, uint16_t qtype, const uint8_t *res, size_t body, size_t end, uint16_t an) {
  if (!view || !entry) return true;   /* (no view: the zone answers alone, resolve_name_answer()) */
  size_t p = body;
  for (uint16_t i = 0; i < an; i++) {
    if (skip_wire_name(res, end, p, &p) != 0 || p + 10 > end) return false;
    const uint16_t type = (uint16_t)((res[p] << 8) | res[p + 1]);
    const size_t rdlen = (size_t)((res[p + 8] << 8) | res[p + 9]);
    p += 10;
    if (type == 5) {
      char target[DNS_NAME_TEXT_SIZE];
      size_t next;
      if (expand_wire_name_to_buffer(res, end, p, &next, target, sizeof(target)) < 0) return false;
      if (qtype != 43 && domain_names_match_ci(target, entry->domain)) { p += rdlen; continue; }   /* (the apex: no longer apex can hold it; DS: find_zone_for_query_zref() asks the parent) */
      zref_t pel;
      zref_clear(&pel);
      const zone_db_entry_t *e = find_zone_for_query_zref(view, cfg, target, qtype, &pel);
      const bool inside = domain_name_is_at_or_below(target, entry->domain);
      if ((inside ? e != entry : e ? e->kind != ZONE_KIND_FORWARD && e->kind != ZONE_KIND_PROGRAM : zref_present(&pel)) &&
          !((!inside || domain_names_match_ci(target, entry->domain)) && chain_stays_in_zone(cfg, entry)))
        return false;
    }
    p += rdlen;
  }
  return true;
}

/* 公開する直前に呼ぶ。このゾーンの応答を共有キャッシュに入れてよいかを決める (応答がクライアントの
 * アドレス、ECS、時刻で変わるゾーンは入れない)。 */
void build_zone_response_cache(zone_version_t *arena, server_config_t *cfg, const zone_db_entry_t *entry) {
  if (!arena) return;
  arena->rcache_ok = false;
  arena->rcache_do = true;
  atomic_store_explicit(&arena->generation, zone_data_generation_next(), memory_order_release); /* 公開する版ごとに 1 回 */
  const zone_image_t *img = arena->image; /* zone_image_freeze() の後で呼ぶ */
  if (!img || img->n_rrs == 0) return;
  if (img->flags & (ZONE_IMAGE_F_TINYDNS | ZONE_IMAGE_F_SOA_ATTR)) return;
  if (zone_image_has_zattr(img)) { /* tinydns locations, $LOCATION / $ECS-SUBNET tag definitions: the answer depends on the client (trusted resolvers alone do not) */
    int nloc = 0;
    zone_image_tags_t lt, et;
    (void)zone_image_locations(img, &nloc);
    zone_image_tags_open(img, ZONE_IMAGE_TAGS_LOCATION, &lt);
    zone_image_tags_open(img, ZONE_IMAGE_TAGS_ECS, &et);
    if (nloc > 0 || lt.left > 0 || et.left > 0) return;
  }
  if (cfg && cfg->wire_cache_max_records > 0 && img->n_rrs > cfg->wire_cache_max_records) return;

  // O-07: 同じゾーン名が別の view にもあるので、このエントリの view の設定を見る
  const zone_config_t *zcfg = zone_entry_config(cfg, entry);
  if (zcfg) {
    if (zext(zcfg)->location_tags != NULL && zext(zcfg)->location_tag_count > 0) return;
    if (zext(zcfg)->ecs_tags != NULL && zext(zcfg)->ecs_tag_count > 0) return;
    if (zcfg->type && !dns_ascii_case_eq(zcfg->type, "master") && !dns_ascii_case_eq(zcfg->type, "primary") &&
        !dns_ascii_case_eq(zcfg->type, "slave") && !dns_ascii_case_eq(zcfg->type, "secondary")) return;
  }
  if (cfg) {
    if (cfg->location_tags != NULL && cfg->location_tag_count > 0) return;
    if (cfg->ecs_tags != NULL && cfg->ecs_tag_count > 0) return;
  }
  /* RR ごとの追加情報 (ext[]) に、応答がクライアントや時刻で変わるもの (location / ECS タグ、tinydns の時刻) があるか。
   * 大文字小文字だけ違う owner の綴りの印 (alt_text_off) は応答を変えない */
  for (uint32_t i = 0; i < img->n_ext; i++) {
    const zone_image_ext_t *e = &zone_image_exts(img)[i];
    if (e->loc_tag_off || e->ecs_tag_off || e->loc[0] || e->ttd || (e->flags & ZONE_IMAGE_EXT_COUNTDOWN))
      return;
  }
  arena->rcache_do = zone_do_matters(img);
  arena->rcache_ok = true;
}

/* program / forward ゾーンの応答のうち、質問セクションだけのもの (上限超過で切り詰めた TC=1 応答、
 * KariDNS が合成した SERVFAIL、上流が OPT なしで返したエラー) には OPT が無い。問い合わせに OPT が
 * あれば付ける (RFC 6891 §6.1.1、§7)。AR=0 なので TSIG の後ろに付けてしまうことはない。 */
static int add_opt_to_bare_passthrough(uint8_t *res, size_t max_res_len, int len,
                                       edns_info_t *edns, bool is_tcp, server_config_t *cfg) {
  if (len < DNS_HEADER_SIZE || !edns->present) return len;
  if ((res[6] | res[7] | res[8] | res[9] | res[10] | res[11]) != 0) return len;
  uint16_t offset = (uint16_t)len;
  uint16_t arcount = (uint16_t)((res[10] << 8) | res[11]);
  assemble_edns_opt(res, max_res_len, &offset, &arcount, edns, 0, is_tcp, cfg);
  res[10] = (uint8_t)(arcount >> 8);
  res[11] = (uint8_t)(arcount & 0xFF);
  return (int)offset;
}

/* RFC 7873 §5.2.3: the response to a query whose Server Cookie is wrong: BADCOOKIE (RCODE 7 with the extended bits), AA=0, a fresh Server Cookie in the
 * OPT, nothing else.  The question is already copied to res[0..q_offset). */
static int build_badcookie_response(uint8_t *res, size_t max_res_len, uint16_t q_offset, edns_info_t *edns, uint8_t ext_rcode_out, bool is_tcp,
                                    server_config_t *cfg) {
  t_query_rrl_info.uncounted = !t_query_rrl_info.plugin;      /* (BIND ns__query_start() sends it before the limiter is asked; it is no larger than the query) */
  uint16_t offset = q_offset, arcount = 0;
  res[2] &= ~0x04; // RFC 7873 §5.2.3: AA MUST be 0
  res[3] = (res[3] & 0xF0) | 0x07; // BADCOOKIE (Base RCODE 7)
  if (edns->present) {
    assemble_edns_opt(res, max_res_len, &offset, &arcount, edns, ext_rcode_out, is_tcp, cfg);
  }
  res[6] = 0; res[7] = 0;
  res[8] = 0; res[9] = 0;
  res[10] = (uint8_t)(arcount >> 8);
  res[11] = (uint8_t)(arcount & 0xFF);
  return offset;
}

/* The COOKIE option of a query (edns->has_cookie): the server cookie it carried checked (RFC 9018 §4.2-4.4: SipHash-2-4, Reserved hashed as
 * received, RFC 1982 timestamp window), and the server cookie of the answer made in edns: a fresh one for a client cookie alone (RFC 7873
 * §5.2.3), for one that is not valid, and for one older than 30 minutes (RFC 9018 §4.3); the valid one kept otherwise.  When no cookie can be
 * made the answer carries none (has_cookie = false).  The policy (BADCOOKIE, TC for ANY) is the caller's. */
typedef enum { QE_COOKIE_CLIENT_ONLY, QE_COOKIE_INVALID, QE_COOKIE_VALID } cookie_check_t;
static cookie_check_t qe_cookie_check(server_config_t *cfg, const char *client_ip, edns_info_t *edns) {
  cookie_check_t ck = QE_COOKIE_CLIENT_ONLY;
  bool need_new_cookie = true;
  if (edns->server_cookie_len != 0) {
    server_cookie_status_t cst = verify_server_cookie(cfg, client_ip, edns->client_cookie, edns->server_cookie, edns->server_cookie_len, (uint32_t)time(NULL));
    ck = cst == SERVER_COOKIE_INVALID ? QE_COOKIE_INVALID : QE_COOKIE_VALID;
    need_new_cookie = cst != SERVER_COOKIE_VALID;
  }
  if (need_new_cookie) {
    if (!generate_server_cookie(cfg, client_ip, edns->client_cookie, edns->server_cookie, (uint32_t)time(NULL))) {
      edns->server_cookie_len = 0;
      edns->has_cookie = false;
    } else {
      edns->server_cookie_len = SERVER_COOKIE_LEN;
    }
  }
  return ck;
}

/* Is the answer BADCOOKIE?  require-server-cookie (BIND lib/ns/query.c ns__query_start()): a UDP query that carries a client cookie but no
 * valid server cookie gets BADCOOKIE, with a new server cookie to repeat the query with (RFC 7873 §5.2.3); a query without a cookie option
 * is answered as usual.  A server cookie that is not valid is BADCOOKIE over UDP (§5.2.3).  For a zone in memory and one that is not. */
static bool qe_badcookie(cookie_check_t ck, bool req_has_cookie, bool is_tcp, server_config_t *cfg, const view_snapshot_t *view) {
  return req_has_cookie && !is_tcp &&
         (ck == QE_COOKIE_INVALID || (ck == QE_COOKIE_CLIENT_ONLY && config_require_server_cookie(cfg, view ? view->name : NULL)));
}

/* 0.7: RFC 8482 §4.4: an ANY query over UDP whose source is not known to be genuine (no valid server cookie of this server, RFC 7873 §5.2.4) is
 * answered with an empty, truncated response, so that ANY cannot be used to reflect and amplify traffic towards a spoofed address; a client
 * retries over TCP (RFC 7766 §5, RFC 1035 §4.2.1), where ANY is answered as before.  As BIND (main, lib/ns/query.c ns__query_start(): "ANY
 * queries are only answered to clients whose address is known not to be spoofed"): NOERROR, TC=1, AA=0, AD=0, the question and the OPT (with
 * the client's server cookie, which makes its next UDP query an answered one), whatever the answer would be and whatever minimal-any says.
 * The question is already copied to res[0..q_offset). */
/* 0.7: a forward or a program zone: the queries for it are relayed to the forwarders or answered by the plugin, so the ANY / RRSIG rules
 * of this server's own answers (TC=1 for ANY over UDP, FORMERR for RRSIG) and nocookie-udp-size do not apply to them */
static bool qe_relayed_zone(const zone_config_t *z) {
  return z && z->type && (dns_ascii_case_eq(z->type, "forward") || dns_ascii_case_eq(z->type, "program"));   /* (no locale lookup: 0.7 form A profile) */
}

static int build_any_udp_tc_response(uint8_t *res, size_t max_res_len, uint16_t q_offset, edns_info_t *edns, server_config_t *cfg) {
  uint16_t offset = q_offset, arcount = 0;
  res[2] = (uint8_t)((res[2] & ~0x04) | 0x02);   /* AA=0, TC=1 */
  res[3] &= (uint8_t)~0x2F;                      /* AD=0, RCODE NOERROR (RA, CD stay as the header was made) */
  if (edns->present) assemble_edns_opt(res, max_res_len, &offset, &arcount, edns, 0, false, cfg);
  res[6] = 0; res[7] = 0;
  res[8] = 0; res[9] = 0;
  res[10] = (uint8_t)(arcount >> 8);
  res[11] = (uint8_t)(arcount & 0xFF);
  return offset;
}

/* ---- Built-in CHAOS zones: version.bind, hostname.bind, id.server (BIND 9.20: bin/named/config.c defines them in the "_bind" view of class
 * CHAOS; bin/named/builtin.c answers them).  A zone has an SOA (MNAME = the zone, RNAME = hostmaster.<zone>, serial 0, 28800 7200 604800
 * 86400, TTL 86400), an NS at the apex (the zone itself, TTL 0) and, at the apex, a TXT of TTL 0 with the text of the option (version_lookup(),
 * hostname_lookup(), id_lookup()); no text (`none`, or server-id not written) leaves the apex without a TXT, so TXT is NODATA.  A name below
 * the apex is NXDOMAIN.  authors.bind is not served (BIND lists its authors there).  RFC 4892 §2: the identity of a server is asked for with
 * id.server / hostname.bind as TXT in class CHAOS.  The answers are built from the strings the parser resolved (chaos_finish()), into the
 * caller's buffer: no allocation. ---- */
static const char *const k_chaos_apex[3] = { "version.bind", "hostname.bind", "id.server" };

/* the built-in zone a name belongs to (index in k_chaos_apex), -1 for none; *at_apex: the name is the zone's apex */
static int chaos_zone_of(const char *qname, bool *at_apex) {
  size_t ql = dns_name_len_no_root(qname, strlen(qname));
  for (int i = 0; i < 3; i++) {
    size_t al = strlen(k_chaos_apex[i]);
    if (ql == al && strncasecmp(qname, k_chaos_apex[i], al) == 0) { *at_apex = true; return i; }
    if (ql > al + 1 && qname[ql - al - 1] == '.' && !dns_char_is_escaped(qname, ql - al - 1) && strncasecmp(qname + ql - al, k_chaos_apex[i], al) == 0) {
      *at_apex = false;
      return i;
    }
  }
  return -1;
}

/* append one RR (owner given as wire bytes, class CHAOS) to res; false when it does not fit below cap */
static bool chaos_put_rr(uint8_t *res, size_t cap, size_t *off, const uint8_t *owner, size_t owner_len, uint16_t type, uint32_t ttl,
                         const uint8_t *rdata, size_t rdlen) {
  if (*off + owner_len + 10 + rdlen > cap) return false;
  uint8_t *p = res + *off;
  memcpy(p, owner, owner_len);
  p += owner_len;
  *p++ = (uint8_t)(type >> 8); *p++ = (uint8_t)type;
  *p++ = 0; *p++ = 3;
  *p++ = (uint8_t)(ttl >> 24); *p++ = (uint8_t)(ttl >> 16); *p++ = (uint8_t)(ttl >> 8); *p++ = (uint8_t)ttl;
  *p++ = (uint8_t)(rdlen >> 8); *p++ = (uint8_t)rdlen;
  memcpy(p, rdata, rdlen);
  *off = (size_t)(p + rdlen - res);
  return true;
}

/* The answer for a question in class CHAOS about the built-in zone `zi` (the question is already copied to res[0..q_offset) and the header
 * flags are set, AA=1).  cap: room for the body (the OPT is reserved by the caller).  Returns the length of the whole response. */
static int chaos_build_response(const server_config_t *cfg, uint8_t *res, size_t cap, size_t max_res_len, size_t q_offset, int zi, bool at_apex,
                                uint16_t qtype, edns_info_t *edns, bool is_tcp, uint8_t ext_rcode_out, server_config_t *cfg_opt) {
  const chaos_cfg_t *c = &cfg->chaos;
  const bool has = zi == 0 ? c->has_version : zi == 1 ? c->has_hostname : c->has_id;
  const char *txt = zi == 0 ? c->r_version : zi == 1 ? c->r_hostname : c->r_id;
  uint8_t apex_w[32];
  long aw = write_uncompressed_name(apex_w, 0, sizeof(apex_w), k_chaos_apex[zi]);
  uint8_t soa[96];
  size_t sl = 0;
  if (aw > 0) {
    memcpy(soa, apex_w, (size_t)aw);                 /* MNAME */
    sl = (size_t)aw;
    soa[sl++] = 10;                                  /* RNAME: hostmaster.<zone> */
    memcpy(soa + sl, "hostmaster", 10);
    sl += 10;
    memcpy(soa + sl, apex_w, (size_t)aw);
    sl += (size_t)aw;
    static const uint32_t timers[5] = { 0, 28800, 7200, 604800, 86400 };   /* serial, refresh, retry, expire, minimum */
    for (int i = 0; i < 5; i++) {
      soa[sl++] = (uint8_t)(timers[i] >> 24); soa[sl++] = (uint8_t)(timers[i] >> 16);
      soa[sl++] = (uint8_t)(timers[i] >> 8); soa[sl++] = (uint8_t)timers[i];
    }
  }
  static const uint8_t qname_ptr[2] = { 0xC0, 0x0C };   /* the owner of an answer at the apex is the question's name */
  size_t off = q_offset;
  uint16_t an = 0, ns = 0;
  bool ok = aw > 0;
  if (ok && !at_apex) {
    res[3] = (res[3] & 0xF0) | 3;   /* NXDOMAIN */
    ok = chaos_put_rr(res, cap, &off, apex_w, (size_t)aw, 6, 86400, soa, sl);
    ns = ok ? 1 : 0;
  } else if (ok) {
    const bool any = qtype == 255;
    if ((any || qtype == 16) && has) {
      uint8_t td[CHAOS_TXT_MAX + 1];
      size_t tl = strlen(txt);
      td[0] = (uint8_t)tl;
      memcpy(td + 1, txt, tl);
      ok = chaos_put_rr(res, cap, &off, qname_ptr, 2, 16, 0, td, tl + 1);
      an += ok;
    }
    if (ok && (any || qtype == 6)) {
      ok = chaos_put_rr(res, cap, &off, qname_ptr, 2, 6, 86400, soa, sl);
      an += ok;
    }
    if (ok && (any || qtype == 2)) {
      ok = chaos_put_rr(res, cap, &off, qname_ptr, 2, 2, 0, apex_w, (size_t)aw);
      an += ok;
    }
    if (ok && an == 0) {   /* NODATA: the SOA tells the client how long to remember it */
      ok = chaos_put_rr(res, cap, &off, apex_w, (size_t)aw, 6, 86400, soa, sl);
      ns = ok ? 1 : 0;
    }
  }
  if (!ok) {   /* does not fit: nothing but the question, TC=1 (RFC 1035 §4.1.1) */
    off = q_offset;
    an = ns = 0;
    res[3] &= 0xF0;
    res[2] |= 0x02;
  }
  res[6] = (uint8_t)(an >> 8); res[7] = (uint8_t)an;
  res[8] = (uint8_t)(ns >> 8); res[9] = (uint8_t)ns;
  res[10] = 0; res[11] = 0;
  uint16_t offset16 = (uint16_t)off, arcount = 0;
  if (edns->present) {
    assemble_edns_opt(res, max_res_len, &offset16, &arcount, edns, ext_rcode_out, is_tcp, cfg_opt);
    res[10] = (uint8_t)(arcount >> 8);
    res[11] = (uint8_t)(arcount & 0xFF);
  }
  return offset16;
}

/* NOTIFY (RFC 1996; BIND lib/dns/zone.c dns_zone_notifyreceive(): the sender must be one of the
 * zone's primaries or match allow-notify): is client_ip one of the primaries listed in x, and, when that primary needs a TSIG key (its own `key`,
 * else the `keys` of the server statement covering the sender, else the zone's tsig-key: peer_key_name()), was the NOTIFY signed with it?  tkey = the key of a verified TSIG, or NULL. */
static bool notify_from_zone_primaries(const server_config_t *cfg, const char *view_name, const zone_ext_t *x, const char *client_ip,
                                        const tsig_key_t *tkey) {
  for (int k = 0; k < x->masters_count; k++) {
    if (!(x->masters_parsed ? cidr_entry_match_str(&x->masters_parsed[k], client_ip) : match_cidr(client_ip, x->masters[k].ip)))
      continue;
    /* the key by the precedence of the transfers (batch 5, peer_key_name()): the primaries element, the `keys` of the server statement
     * that covers the sender, the zone's tsig-key */
    const char *need = peer_key_name(x->masters[k].key, config_server_find_ip(cfg, view_name, client_ip), x->tsig_key);
    if (!need || (tkey && tsig_key_names_equal(tkey->name, need))) return true;
  }
  return false;
}

/* The same for a catalog member (RFC 9432: the member is a secondary of the catalog zone's
 * primaries).  The member has no zone { }, so zone_entry_config() is NULL for it: the primaries are those of its catalog zone, as the transfer
 * takes them (xfr_build_primaries()), and the single copy kept in the entry when the member was added is the fallback.  The TSIG rule is the
 * one of a configured secondary: the key of the primaries element, else the `keys` of the server statement, else the catalog zone's tsig-key. */
static bool notify_from_member_primaries(server_config_t *cfg, view_snapshot_t *view, const zone_db_entry_t *e, const char *client_ip,
                                         const tsig_key_t *tkey) {
  const char *owner = zone_xr(e)->owning_catalog_domain;
  if (owner) {
    zone_db_entry_t *cat = find_zone_in_view(view, owner);
    const zone_config_t *cc = cat && domain_names_match_ci(cat->domain, owner) ? zone_entry_config(cfg, cat) : NULL;
    if (cc && zext(cc)->masters_count > 0) return notify_from_zone_primaries(cfg, view->name, zext(cc), client_ip, tkey);
  }
  const catalog_master_t *m = zone_xr(e)->catalog_master;
  if (!m || !m->ip[0] || !match_cidr(client_ip, m->ip)) return false;
  const char *need = peer_key_name(m->key, config_server_find_ip(cfg, view->name, client_ip), m->zone_key);
  return !need || (tkey && tsig_key_names_equal(tkey->name, need));
}

/* minimal-responses of the client's view (lib/ns/query.c: client->view->minimalresponses), else options'; no-auth-recursive is no-auth for a query with RD set and
 * no for the others (ns_query_start()), so the mode returned is the one an answer is built with */
static int query_minimal_mode(const server_config_t *cfg, const view_snapshot_t *view, const uint8_t *req) {
  int mode = MINIMAL_NO;
  if (cfg) {
    const view_config_t *mr_view = (cfg->any_view_minimal && view) ? config_find_view(cfg, view->name) : NULL;
    mode = config_minimal_responses(cfg, mr_view);
    if (mode == MINIMAL_NO_AUTH_RECURSIVE) mode = (req[2] & 0x01) ? MINIMAL_NO_AUTH : MINIMAL_NO;
  }
  return mode;
}

/* The wire name at p (uncompressed, from the apex block) as text, for the directory lookup of an NS target. */
static bool apex_name_text(const uint8_t *p, size_t len, char *out, size_t cap) {
  size_t next;
  return extract_wire_name_to_buffer(p, len, 0, &next, out, cap) >= 0;
}

/* Two uncompressed wire names (RFC 1035 3.1) are the same name: labels compared without regard to case (RFC 4343 2.1). */
static bool wire_names_equal_ci(const uint8_t *a, const uint8_t *b) {
  for (;;) {
    uint8_t l = *a;
    if (l != *b) return false;
    if (l == 0) return true;
    for (uint8_t i = 1; i <= l; i++) {
      uint8_t x = a[i], y = b[i];
      if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32);
      if (y >= 'A' && y <= 'Z') y = (uint8_t)(y + 32);
      if (x != y) return false;
    }
    a += (size_t)l + 1;
    b += (size_t)l + 1;
  }
}

/* The size an answer may have on UDP when the query has EDNS: the size the client announced (512 at least) and no more than the server's limit (udp-bufsize,
 * zone-udp-bufsize, view max-udp-size, the `server` statement of the client: RFC 6891 6.2.3, 6.2.5), the capacity of res when it is known.  Clamps edns->udp_payload_size
 * too.  The limit the caller passed stays when the query has no EDNS, comes by TCP, or the caller's own buffer is smaller than a plain UDP answer (res[] must not be
 * written past its end).  One function for the answer of a zone in memory and for the answer from a summary: the two give the same bytes. */
static size_t edns_udp_limit(edns_info_t *edns, bool is_tcp, const server_config_t *cfg, const view_snapshot_t *view, const char *client_ip, size_t max_res_len,
                             size_t res_cap) {
  if (!edns->present) return max_res_len;
  /* (udp_payload_size is 512 at least: process_query_body() raised it when it parsed the OPT, RFC 6891 §6.2.3) */
  if (is_tcp) return max_res_len;
  uint16_t server_udp_size = edns->server_udp_size ? edns->server_udp_size : KARIDNS_UDP_BUFSIZE_DEFAULT;
  /* the server statement of the client can set the limit (batch 5; BIND ns client.c: max-udp-size of the peer replaces the view's
   * for this client, 512..4096).  Only looked for when some statement writes it; no allocation (the client's text parses back without inet_pton: dns_cidr.h ip_text_parse()). */
  if (cfg && cfg->any_server_max_udp) {
    const server_stmt_t *psrv = config_server_find_ip(cfg, view ? view->name : NULL, client_ip);
    if (psrv && (psrv->set & SV_MAX_UDP_SIZE)) server_udp_size = (uint16_t)psrv->max_udp_size;
  }
  if (edns->udp_payload_size > server_udp_size) edns->udp_payload_size = server_udp_size;
  /* UDP 応答の上限はクライアントが OPT で通知したサイズ (512 以上に丸め、サーバーの
   * udp-bufsize 以下。RFC 6891 §6.2.3、§6.2.5)。呼び出し側の max_res_len が大きくても小さくても
   * 置き換える (以前は 512 ちょうどのとき呼び出し側の値のままで、非同期経路では 4096 まで
   * 返しえた)。呼び出し側が 512 未満の小さなバッファを渡したときは広げない (res[] の範囲外へ
   * 書き込むため)。res_cap が分かっていればそれを超えない。 */
  if (max_res_len >= UDP_DEFAULT_MAX_RES_LEN) {
    max_res_len = edns->udp_payload_size;
    if (res_cap != 0 && max_res_len > res_cap) max_res_len = res_cap;
  }
  return max_res_len;
}

/* edns_udp_limit() for an answer to a query whose server cookie has not been found valid (the answers from a zone's summary while the zone
 * is not in memory: build_apex_soa_answer() leaves every query with a COOKIE option to the zone): over UDP, nocookie-udp-size limits it too
 * (BIND 9.20 client_allocsendbuf(); a zone in the directory is never a forward or program zone). */
static size_t edns_udp_limit_nocookie(edns_info_t *edns, bool is_tcp, const server_config_t *cfg, const view_snapshot_t *view, const char *client_ip,
                                      size_t max_res_len, size_t res_cap) {
  size_t l = edns_udp_limit(edns, is_tcp, cfg, view, client_ip, max_res_len, res_cap);
  if (!is_tcp) {
    const size_t nc = config_nocookie_udp_size(cfg, view ? view->name : NULL);
    if (l > nc) l = nc;
  }
  return l;
}

/* May this client transfer the zone (allow-transfer, the TSIG key, the zone's tsig-key, transfer-acl-match, acl-ceiling of a database zone)?  The question of an IXFR
 * over UDP, which the zone transfer thread never sees.  False when there is no view, configuration or zone settings to say yes. */
static bool udp_ixfr_allowed(const server_config_t *cfg, const zone_config_t *zcfg, const view_snapshot_t *view, const char *client_ip, const tsig_key_t *key) {
  const xfr_via_t via = { .transport = XFR_OVER_UDP, .port = xfr_local_port(cfg, t_qacl.local_valid ? &t_qacl.local : NULL, true) };
  return cfg && zcfg && view && client_ip && zone_transfer_acl_allows_in_view(cfg, zcfg, view->name, client_ip, key ? key->name : NULL, &via);
}

/* D1a step 6 (design 12-12): the answer to an SOA question at the apex of a zone that is not in memory, from the apex its summary brought.  It is what the
 * zone in memory gives, byte for byte: the SOA RR in Answer (RFC 1035 3.3.13, the names compressed as the zone image's serializer does, RFC 1035 4.1.4)
 * and, unless minimal-responses leaves it out, the NS RRset in Authority (RFC 1034 4.3.2 step 3a); the TTLs are the RRs' own (RFC 2181 5.2: the
 * NS RRset has the lowest of them).  A zone in memory also adds the addresses of the NS targets it serves to Additional (glue, RFC 2181 9 allows it,
 * and BIND does), and those are not in the summary: an NS target that a zone of this view contains (this zone, or a sibling) makes the summary
 * insufficient, and so does everything else the body of a query does that the summary cannot (a cookie, ECS, DO = 1: RRSIGs, MQTYPE ...): the query
 * then waits for the zone as before.  Returns the length of the response, or -1: not answered from the summary (nothing was written that matters). */
static int build_apex_soa_answer(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, const zdir_elem_t *elem, const zdir_apex_t *ap,
                                 edns_info_t *edns, bool is_tcp, int minimal_mode, additional_from_auth_t policy, view_snapshot_t *view, compress_ctx_t *comp_ctx,
                                 const tsig_request_t *tsig, server_config_t *cfg, const uint32_t *ixfr_serial) {
  if (ap->serial != zdir_serial(elem) || ap->n_ns == 0) return -1;
  if (edns->present && (edns->version != 0 || edns->dnssec_ok || edns->compact_answers_ok || edns->has_mqtype_query || edns->has_ecs || edns->has_malformed_ecs ||
                        edns->has_karidns_ext || edns->has_cookie || edns->has_malformed_cookie || edns->ede_count != 0 || (edns->has_expire_query && !ixfr_serial) ||
                        edns->has_expire_value))
    return -1;
  size_t q_end;
  if (skip_wire_name(req, req_len, DNS_HEADER_SIZE, &q_end) != 0 || q_end + 4 > req_len) return -1;
  if (((req[q_end + 2] << 8) | req[q_end + 3]) != 1) return -1;                  // (class IN)
  size_t q_offset = q_end + 4;
  const uint8_t *ns = ap->data + ap->mname_len + ap->rname_len;
  const bool with_ns = minimal_mode == MINIMAL_NO && !ixfr_serial;           /* (an IXFR answer is the one SOA) */
  /* the glue the zone in memory adds (append_glue_records()): the addresses of the NS targets, from the zone itself and, when the target is in another zone of
   * the view, from that zone.  The summary has the addresses of the targets inside this zone; a target that another zone of the view holds (a sibling, or this
   * zone's own name below a zone cut that is a zone of the view) makes the summary insufficient.  additional-from-auth: no = none at all, in-domain = only
   * the targets at or below the apex. */
  const bool with_glue = with_ns && policy != ADDITIONAL_AUTH_NO;
  if (with_glue) {
    char nm[DNS_NAME_TEXT_SIZE];
    for (size_t off = 0, k = 0; k < ap->n_ns; k++) {
      size_t nl = 0;
      while (off + nl < ap->ns_len && ns[off + nl] != 0) nl += (size_t)ns[off + nl] + 1;
      nl++;
      if (off + nl > ap->ns_len || !apex_name_text(ns + off, nl, nm, sizeof(nm))) return -1;
      off += nl;
      const bool in_zone = domain_name_is_at_or_below(nm, elem->name);
      if (policy == ADDITIONAL_AUTH_IN_DOMAIN && !in_zone) continue;
      zref_t pz;
      zone_db_entry_t *ze = find_zone_for_query_zref(view, NULL, nm, 1, &pz);
      if (ze != NULL || (zref_present(&pz) && pz.el != elem) || (in_zone && pz.el != elem)) return -1;
    }
  }
  size_t limit = max_res_len;                               /* what the body may use: the room for the OPT (RFC 6891 7) and for the TSIG (RFC 8945 5.3) is kept back */
  if (tsig) {
    size_t reserve = tsig_response_reserve(tsig);
    if (reserve > 0 && limit > reserve + DNS_HEADER_SIZE) limit -= reserve;
  }
  size_t body_max = limit;
  if (edns->present) {
    size_t opt_reserve = edns_opt_reserve_len(edns, is_tcp, cfg);
    if (limit > opt_reserve + DNS_HEADER_SIZE) body_max = limit - opt_reserve;
  }
  if (q_offset > body_max || body_max > UINT16_MAX) return -1;
  memcpy(res, req, q_offset);
  compress_ctx_init_packet(comp_ctx);
  register_wire_name_for_compression(res, q_offset, DNS_HEADER_SIZE, comp_ctx);
  dns_init_response_header(res, req, 0, true);
  if (ixfr_serial) {
    /* UDP IXFR (RFC 1995 4, as the zone in memory answers it below): the one SOA of the current version; TC when the client is behind, so that it asks again over
     * TCP; the RFC 7314 EXPIRE value of a primary is the SOA's */
    if (!(*ixfr_serial == ap->serial || serial_is_newer(*ixfr_serial, ap->serial))) res[2] |= 0x02;
    if (edns->present && edns->has_expire_query) {
      edns->send_expire = true;
      edns->send_expire_value = ap->expire;
    }
  }
  uint16_t offset = (uint16_t)q_offset, ancount = 0, nscount = 0, arcount = 0;
  /* SOA */

  if (apex_write_soa_rr(res, &offset, body_max, elem->name, ap, comp_ctx) != 0) return -1;
  uint32_t v;
  uint16_t rdl_at;
  ancount = 1;
  /* NS */
  if (with_ns) {
    const uint8_t *t = ns;
    for (unsigned k = 0; k < ap->n_ns; k++) {
      size_t nl = 0;
      while (t[nl] != 0) nl += (size_t)t[nl] + 1;
      nl++;
      if (write_dns_name_str(res, &offset, elem->name, comp_ctx, body_max) != 0 || (size_t)offset + 10 > body_max) return -1;
      res[offset++] = 0; res[offset++] = 2; res[offset++] = 0; res[offset++] = 1;
      v = ap->ns_ttl;
      res[offset++] = (uint8_t)(v >> 24); res[offset++] = (uint8_t)(v >> 16); res[offset++] = (uint8_t)(v >> 8); res[offset++] = (uint8_t)v;
      rdl_at = offset;
      offset += 2;
      if (compress_name(res, &offset, t, comp_ctx, body_max) != 0) return -1;
      res[rdl_at] = (uint8_t)((offset - rdl_at - 2) >> 8);
      res[rdl_at + 1] = (uint8_t)(offset - rdl_at - 2);
      nscount++;
      t += nl;
    }
  }
  /* the addresses of the NS targets inside the zone, in the order of the NS RRs and, for one target, of the zone (RFC 2181 9: the addresses of a name are all
   * there or none; the first target whose addresses do not fit ends the glue, without TC) */
  if (with_glue && ap->glue_len > 0) {
    const uint8_t *g = ns + ap->ns_len, *gend = g + ap->glue_len, *t = ns;
    for (unsigned k = 0; k < ap->n_ns && g < gend; k++) {
      size_t nl = 0;
      while (t[nl] != 0) nl += (size_t)t[nl] + 1;
      nl++;
      bool dup = false;                                      /* (the same target twice: one set of addresses) */
      for (const uint8_t *u = ns; u < t && !dup; ) {
        size_t ul = 0;
        while (u[ul] != 0) ul += (size_t)u[ul] + 1;
        ul++;
        dup = ul == nl && wire_names_equal_ci(u, t);
        u += ul;
      }
      const uint16_t so = offset, sa = arcount;
      bool fits = true;
      while (g < gend && g[0] == k) {
        const size_t al = g[1] == 1 ? 4 : 16;
        if (!dup) {
          if (compress_name(res, &offset, t, comp_ctx, body_max) != 0 || (size_t)offset + 10 + al > body_max) {
            fits = false;
            break;
          }
          res[offset++] = 0; res[offset++] = g[1]; res[offset++] = 0; res[offset++] = 1;
          memcpy(res + offset, g + 2, 4);
          offset += 4;
          res[offset++] = 0; res[offset++] = (uint8_t)al;
          memcpy(res + offset, g + 6, al);
          offset += (uint16_t)al;
          arcount++;
        }
        g += 6 + al;
      }
      if (!fits) {
        offset = so;
        arcount = sa;
        break;
      }
      t += nl;
    }
  }
  if (edns->present) assemble_edns_opt(res, limit, &offset, &arcount, edns, 0, is_tcp, cfg);
  res[4] = 0; res[5] = 1;
  res[6] = (uint8_t)(ancount >> 8); res[7] = (uint8_t)ancount;
  res[8] = (uint8_t)(nscount >> 8); res[9] = (uint8_t)nscount;
  res[10] = (uint8_t)(arcount >> 8); res[11] = (uint8_t)arcount;
  return offset;
}

/* SERVFAIL with Extended DNS Error 14 "Not Ready" (RFC 8914 4.15), keeping the question: the answer for a query whose zone is in the directory
 * and cannot be had in time (D1a design 4.4).  The request's own EDE options are not echoed.  Signing is the caller's (the TSIG handling around
 * process_query_body()).  req_edns: the request's OPT as process_query_body() parsed and checked it (its own EDE options taken off against
 * reflection, the server cookie of this server already made: RFC 7873 §5.2.3). */
static int build_not_ready_response(const uint8_t *req, size_t req_len, uint8_t *res, size_t cap, bool is_tcp, server_config_t *cfg,
                                    const edns_info_t *req_edns) {
  if (req_len < DNS_HEADER_SIZE) return 0;
  edns_info_t edns = *req_edns;
  add_ede(&edns, cfg ? cfg->send_extended_errors : false, 14, "Not Ready");
  return dns_build_error_response(req, req_len, res, cap, 2 /* SERVFAIL */, 0, 1, &edns, is_tcp, cfg);
}

int process_dns_query_impl(const uint8_t *req, size_t req_len, uint8_t *res,
                            size_t max_res_len, const char *qname, uint16_t qtype,
                            const char *client_ip, compress_ctx_t *comp_ctx,
                            bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                            zone_db_snapshot_t *snap, server_config_t *cfg,
                            zone_db_entry_t **out_matched_entry) {
  return process_dns_query_impl_cap(req, req_len, res, max_res_len, 0, qname, qtype, client_ip, comp_ctx,
                                    is_tcp, out_rrl_cfg, snap, cfg, out_matched_entry);
}

/* the ASCII lower case of a question name (at most DNS_NAME_TEXT_SIZE - 1 octets kept), NUL-ended */
static void query_pre_fold(char *dst, const char *src) {
  size_t n = 0;
  for (; src[n] != '\0' && n < DNS_NAME_TEXT_SIZE - 1; n++) {
    const char c = src[n];
    dst[n] = (c >= 'A' && c <= 'Z') ? (char)(c | 0x20) : c;
  }
  dst[n] = '\0';
}

bool query_no_tsig_opt(const uint8_t *req, size_t req_len, const dns_qsection_t *qs) {
  /* one question that parsed (n_read == QDCOUNT == 1), no answer and authority RRs, one additional RR (the header is there: query_no_tsig()) */
  if (!qs->ok || qs->n_read != 1 || req[4] != 0 || req[5] != 1 || (req[6] | req[7] | req[8] | req[9]) != 0 || req[10] != 0 || req[11] != 1) return false;
  const size_t o = qs->read_end;                  /* the offset after the question: where that RR starts */
  /* a root owner (0x00), TYPE 41 (RFC 6891 §6.1.2), and the 11 octets of an RR with an empty RDATA at least */
  return o + 11 <= req_len && req[o] == 0x00 && (uint16_t)((req[o + 1] << 8) | req[o + 2]) == 41;
}

void query_pre_fill(query_pre_t *pre, const uint8_t *req, size_t req_len, const char *qname) {
  dns_question_section_check(req, req_len, &pre->qs);
  query_pre_fold(pre->qname_lc, qname);
}

static int process_query_body(const uint8_t *req, size_t req_len, uint8_t *res,
                              size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                              const char *client_ip, compress_ctx_t *comp_ctx,
                              bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                              zone_db_snapshot_t *snap, server_config_t *cfg,
                              zone_db_entry_t **out_matched_entry, tsig_request_t *tsig,
                              const query_route_t *route, const zref_t *not_ready_zone);

int process_dns_query_impl_cap(const uint8_t *req, size_t req_len, uint8_t *res,
                               size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                               const char *client_ip, compress_ctx_t *comp_ctx,
                               bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                               zone_db_snapshot_t *snap, server_config_t *cfg,
                               zone_db_entry_t **out_matched_entry) {
  return process_dns_query_impl_cap_routed(req, req_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx,
                                           is_tcp, out_rrl_cfg, snap, cfg, out_matched_entry, NULL, NULL);
}

/* res_cap: res の実際の容量 (バイト)。0 なら不明で、従来どおり max_res_len (UDP では EDNS の
 * サイズに置き換えた後の値) を容量とみなす。max_res_len は応答の上限 (UDP ではクライアントの上限)。 */
/* RFC 8945 §5.2、§5.3: TSIG の付いた要求は、どの OPCODE でも先に TSIG を検証し (鍵は要求の鍵名と
 * アルゴリズムで決める)、TSIG RR を除いた要求を処理して、応答に TSIG を付ける (検証できれば同じ鍵で
 * 署名、鍵と MAC のエラーは無署名)。TSIG のエラーは NOTAUTH、解釈できない TSIG は FORMERR。 */
/* The route of a query whose transport has not looked for one.  *not_ready_zone is left alone, or points to *pel: the zone is in the directory and not in memory */
static void qe_own_route(zone_db_snapshot_t *snap, server_config_t *cfg, const uint8_t *req, size_t req_len, const char *qname, uint16_t qtype, const char *client_ip, query_route_t *route,
                         tsig_request_t *tsig, zref_t *pel, const zref_t **not_ready_zone) {
    bool done = false;
    route->view = select_view_req(snap, cfg, client_ip, t_qacl.local_valid ? &t_qacl.local : NULL, req, req_len, false, tsig, &done);
    zref_clear(pel);
    route->entry = route->view ? find_zone_for_query_zref(route->view, cfg, qname, ((req[2] >> 3) & 0x0F) == 0 ? dns_route_type(req, req_len, qtype) : 0, pel) : NULL;
    /* D1a: a zone that is in the directory and not in memory (TLS, DoH and the other callers that do not park): "not ready", not REFUSED.  A zone of the store is asked for in the background (the
     * next query finds it in memory) */
    if (!route->entry && zref_present(pel) && !*not_ready_zone) {
      *not_ready_zone = pel;
      if (!pel->refused) bg_fetch_nonresident(route->view, pel);      /* (a refused one: after its allow-query, process_query_body()) */
    }
    route->tsig = done ? tsig : NULL;
    route->pre = NULL;                                     /* (C1-c: the caller of the transport parsed no question) */
    route->no_tsig = false;                                /* (C1-d: and did not look for a TSIG) */
}

int process_dns_query_impl_cap_routed(const uint8_t *req, size_t req_len, uint8_t *res,
                                      size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                                      const char *client_ip, compress_ctx_t *comp_ctx,
                                      bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                                      zone_db_snapshot_t *snap, server_config_t *cfg,
                                      zone_db_entry_t **out_matched_entry, const query_route_t *route,
                                      const zref_t *not_ready_zone) {
  t_query_rrl_info.zone = NULL; /* D-05: 早い段階で返す応答 (エラー) のために先に消す */
  t_query_rrl_info.wildcard = false;
  t_query_rrl_info.scope = 0;
  t_query_rrl_info.cookie = QE_RRL_COOKIE_NONE;
  t_query_rrl_info.uncounted = t_query_rrl_info.exempt = t_query_rrl_info.slip_tc = t_query_rrl_info.plugin = false;
  t_qerr_why = NULL;
  t_qerr_ede[0] = '\0';
  if (req_len < DNS_HEADER_SIZE) {
    t_qacl.local_valid = t_qacl.client_valid = false;
    return 0; // 不正な短いパケットは無応答で破棄
  }
  tsig_request_t tsig;
  /* The view is chosen first, once, here when the caller has not (select_view_req(): by the client address, and by the TSIG key for a view whose
   * match-clients has a `key`, BIND get_matching_view_sync()); the body takes it with its zone.  Then the key of the request is looked for
   * among the global keys and that view's own (dns_message_checksig(message, view) with the view's ring): not again when select_view_req()
   * has made that very check (route->tsig).  Only a message that carries an additional section can be signed, so tsig_check_request()
   * returns at once for the others. */
  query_route_t own_route;
  zref_t own_pel;                                        /* (the zone that is not in memory: not_ready_zone points to it, so it lives as long as the function) */
  if (snap && !route) {
    qe_own_route(snap, cfg, req, req_len, qname, qtype, client_ip, &own_route, &tsig, &own_pel, &not_ready_zone);
    route = &own_route;
  }
  if (route && route->tsig) {
    if (route->tsig != &tsig) tsig = *route->tsig;
  } else if (route && route->no_tsig) {
    tsig.status = TSIG_REQ_NONE;          /* (C1-d: shown to carry no TSIG RR by query_no_tsig(): the request is not parsed for one, and nothing else of tsig is read when the status is NONE) */
  } else {
    tsig_check_request(cfg, route && route->view ? route->view->name : NULL, req, req_len, client_ip, &tsig);
  }
  t_query_tsig.status = TSIG_REQ_NONE; /* X-20: slip 応答の署名用。署名のない要求では使わない */
  if (tsig.status == TSIG_REQ_NONE) {
    int plain = process_query_body(req, req_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx,
                                   is_tcp, out_rrl_cfg, snap, cfg, out_matched_entry, NULL, route, not_ready_zone);
    qe_log_failure(cfg, req, req_len, res, plain, client_ip);
    if (logev_wanted(LOGC_CLIENT, 3)) qe_log_route(route, qname, qtype, req, res, plain, client_ip, false);
    t_qacl.local_valid = t_qacl.client_valid = false;   /* the address of the next query is set by its transport */
    t_qacl.key = NULL;
    return !is_tcp || plain < DNS_HEADER_SIZE ? plain : (int)edns_resp_pad(res, (size_t)plain, res_cap != 0 && max_res_len > res_cap ? res_cap : max_res_len, 0);
  }
  /* TSIG RR を除き ARCOUNT を 1 減らした要求 (RFC 8945 §5.2)。解釈できない TSIG はそのまま渡す。 */
  static _Thread_local uint8_t stripped[UINT16_MAX];
  const uint8_t *body_req = req;
  size_t body_len = req_len;
  if (tsig.status != TSIG_REQ_FORMERR && tsig.stripped_len <= sizeof(stripped)) {
    memcpy(stripped, req, tsig.stripped_len);
    uint16_t arcount = (uint16_t)(((req[10] << 8) | req[11]) - 1);
    stripped[10] = (uint8_t)(arcount >> 8);
    stripped[11] = (uint8_t)(arcount & 0xFF);
    body_req = stripped;
    body_len = tsig.stripped_len;
  }
  tsig.res_limit = max_res_len;
  query_route_t body_route;                              /* (C1-c: the question handed over describes req, not the request with its TSIG taken off) */
  const query_route_t *brt = route;
  if (route && route->pre) {
    body_route = *route;
    body_route.pre = NULL;
    brt = &body_route;
  }
  int ret = process_query_body(body_req, body_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx,
                               is_tcp, out_rrl_cfg, snap, cfg, out_matched_entry, &tsig, brt, not_ready_zone);
  qe_log_failure(cfg, req, req_len, res, ret, client_ip);
  if (logev_wanted(LOGC_CLIENT, 3)) qe_log_route(route, qname, qtype, req, res, ret, client_ip, true);
  t_qacl.local_valid = t_qacl.client_valid = false;
  t_qacl.key = NULL;
  if (ret < DNS_HEADER_SIZE) return ret;
  size_t limit = tsig.res_limit;
  if (res_cap != 0 && limit > res_cap) limit = res_cap;
  t_query_tsig = tsig;
  return tsig_finish_response(res, is_tcp ? edns_resp_pad_signed(res, (size_t)ret, limit, &tsig) : (size_t)ret, limit, &tsig);   /* (the TSIG RR stays the last one, RFC 8945 §5.1) */
}

/* the settings of a zone that is not in memory, as the ACL levels read them: the interned block that its element or its record in the store has; *seen: they are known (NULL then: it has none) */
static zone_config_t not_ready_config(const zref_t *z, bool *seen) {
  zone_config_t zc;
  memset(&zc, 0, sizeof(zc));
  zc.domain = (char *)zref_name(z);
  zone_ext_shared_t *const sh = zref_settings(z, seen);
  zc.ext = sh ? &sh->ext : NULL;
  zc.db = *seen ? ZONE_DB_YES : ZONE_DB_UNSEEN;
  return zc;
}
/* may the client not ask the refused zone that a chain leads into? */
static __attribute__((noinline)) bool refused_zone_denies(const server_config_t *cfg, const view_snapshot_t *view, const zref_t *z, const char *client_ip) {
  if (!cfg || !view || !cfg_acl_query_active(cfg)) return false;
  bool seen;
  const zone_config_t zc = not_ready_config(z, &seen);
  return !zone_query_permitted(cfg, &zc, view->name, client_ip);
}

/* The rate-limit that applies: the zone's, else the one of the client's view (BIND: client->view->rrl), else options'.  Each replaces the next as a whole.  The view is
 * only looked up when some view writes one, by the hash of its name (config_find_view() compares names: 4 % fewer answers per second). */
static const rate_limit_config_t *qe_rate_limit(const server_config_t *cfg, const zone_config_t *zcfg, const view_snapshot_t *view) {
  if (zcfg && zext(zcfg)->rrl.configured) return &zext(zcfg)->rrl;
  if (!cfg) return NULL;
  if (__builtin_expect(cfg->any_view_rrl, 0) && view) {
    const view_config_t *v = cfg->views;
    while (v && v->rrl_scope != view->rrl_scope) v = v->next;
    if (v && v->rrl.configured) return &v->rrl;
  }
  return &cfg->rrl;
}

static int process_query_body(const uint8_t *req, size_t req_len, uint8_t *res,
                              size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                              const char *client_ip, compress_ctx_t *comp_ctx,
                              bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                              zone_db_snapshot_t *snap, server_config_t *cfg,
                              zone_db_entry_t **out_matched_entry, tsig_request_t *tsig,
                              const query_route_t *route, const zref_t *not_ready_zone) {
  /* C1-c: the question the transport has parsed once (route->pre), else parsed here.  The name is only read below (the request's case is kept in the answer, RFC 4343). */
  const query_pre_t *pre = route ? route->pre : NULL;
  const char *current_qname = qname;
  char current_qname_lc_local[DNS_NAME_TEXT_SIZE];
  const char *current_qname_lc;
  if (pre) {
    current_qname_lc = pre->qname_lc;
  } else {
    query_pre_fold(current_qname_lc_local, qname);
    current_qname_lc = current_qname_lc_local;
  }
  zone_version_t *current_zone = NULL;
  zone_db_entry_t *db_entry = NULL;
  view_snapshot_t *view = NULL;
  t_qacl.key = (tsig && tsig->status == TSIG_REQ_VALID && tsig->key) ? tsig->key->name : NULL;   /* `key <name>` in allow-query */

  if (snap && route) {
    /* E2: the view and the zone were looked up by the caller or by process_dns_query_impl_cap_routed() (query_route_t; with a snapshot there
     * is always a route).  R-32: a DS for a child apex is answered by the parent zone (QUERY only): find_zone_for_query() knows. */
    view = route->view;
    db_entry = route->entry;
  }

  /* E2: the zone's configuration, looked up once (it is a hash lookup by view and zone name).  The later users below see the same
   * result as before: matched_zcfg is NULL without cfg, zone_cfg_any is not (a DB zone's own configuration needs no cfg). */
  const zone_config_t *zone_cfg_any = (db_entry && view) ? zone_entry_config(cfg, db_entry) : NULL;
  const zone_config_t *matched_zcfg = cfg ? zone_cfg_any : NULL;
  /* D-05: RRL のキー (NXDOMAIN はゾーン名、ワイルドカードの答えは "*.<ゾーン>") */
  t_query_rrl_info.zone = db_entry ? db_entry->domain : NULL;
  t_query_rrl_info.wildcard = false;
  t_query_rrl_info.scope = view ? view->rrl_scope : 0;
  t_query_rrl_info.plugin = db_entry && db_entry->kind == ZONE_KIND_PROGRAM;
  if (out_rrl_cfg) *out_rrl_cfg = qe_rate_limit(cfg, matched_zcfg, view);
  uint16_t qdcount = (req[4] << 8) | req[5],
           ancount_req = (req[6] << 8) | req[7],
           nscount_req = (req[8] << 8) | req[9],
           arcount_req = (req[10] << 8) | req[11];

  /* A question section that does not parse (dns_question_section_ok(): a name or class other than the first, a type twice, a question cut short, a NOTIFY or
   * UPDATE of class NONE or ANY -- RFC 2136 §2.3 and RFC 1996 §4 ask for the class of the zone; BIND refuses those while it parses, before the zone lookup of
   * RFC 2136 §3.1.1 that would answer NOTAUTH) is a FORMERR before anything else is looked at, as BIND's dns_message_parse() fails there and
   * ns_client_error() answers before the OPT, the EDNS version or the opcode are read: no OPT and no EDE, whatever the opcode (no NOTIMP) or the
   * version (no BADVERS); an UPDATE echoes the zone names before the bad one (dns_error_qd_echo()).  X-15, RFC 1035 §4.1.4: a pointer in the first
   * name can point to no earlier name (only into the header), so that section is not good either.  0.7: the section is walked once here (qs)
   * and every error answer below uses that walk (dns_build_error_response_qs()). */
  dns_qsection_t qs;
  if (pre) qs = pre->qs;
  else dns_question_section_check(req, req_len, &qs);
  if (!qs.ok) {
    qe_why(wire_question_name_compressed(req, req_len) ? "the question name is compressed (RFC 1035 4.1.4)" : "malformed question section");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, NULL, is_tcp, cfg);
  }

  edns_info_t edns;
  edns_info_reset(&edns);
  edns.present = false;
  /* OPT 自体が使えない (所有者名が root でない、追加セクション以外、複数、RDATA 切れ: RFC 6891 §6.1.1)、またはオプションが OPT の RDATA を
   * 越える (1-3 オクテットの端も。BIND の OPT fromwire が失敗する: review low L4 dns_wire.c [2], RFC 6891 §6.1.2): OPT なしの FORMERR。
   * 質問は BIND と同じく質問セクションが正しければ写す (dns_error_qd_echo()): §7 の最小の応答はヘッダと質問で、
   * BIND は質問セクションを解析できたメッセージの FORMERR には質問を付ける。ecs-enable / rfc10029-mqtype で切ったオプションもここで落とす。
   * (AXFR / IXFR の受付 (dns_server_core.c) も同じ関数を同じ順序で使う: dns_wire.h) */
  const edns_req_err_t opt_err = edns_request_opt_check(cfg, parse_edns_opt(req, req_len, qdcount, ancount_req, nscount_req, arcount_req, &edns), &edns);
  if (opt_err != EDNS_REQ_OK) {
    qe_why(edns_req_err_text(opt_err));
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, NULL, is_tcp, cfg);
  }
  edns.ede_count = 0; // 反射防止
  if (edns.present && edns.udp_payload_size < 512) {
    edns.udp_payload_size = 512;
  }
  /* udp-bufsize / zone-udp-bufsize: UDP 応答サイズの上限であり、OPT で通知する値。
   * 範囲はパーサで 512..4096 に制限済み (呼び出し側の UDP 応答バッファは >= 4096)。 */
  if (matched_zcfg && zext(matched_zcfg)->zone_udp_bufsize > 0)
    edns.server_udp_size = zext(matched_zcfg)->zone_udp_bufsize;
  else {
    /* view { max-udp-size } replaces options' for the clients of the view (only looked up when some view writes it) */
    const view_config_t *vcfg = (cfg && cfg->any_view_max_udp && view) ? config_find_view(cfg, view->name) : NULL;
    if (vcfg && vcfg->max_udp_size) edns.server_udp_size = vcfg->max_udp_size;
    else if (cfg && cfg->udp_bufsize > 0) edns.server_udp_size = cfg->udp_bufsize;
  }

  if (out_matched_entry) *out_matched_entry = db_entry;
  if (db_entry && out_matched_entry) {     /* (NULL: counted when it came, process_dns_update_again()) */
    zone_ctr_inc(db_entry, ZCTR_QUERIES);
    if (is_tcp) {
      zone_ctr_inc(db_entry, ZCTR_TCP);
      if (edns_resp_is_tls()) atomic_fetch_add_explicit(&g_tls_queries, 1, memory_order_relaxed);      /* (after the one above: never more than that) */
    }
    if (edns.present) {
      ZONE_OBS_ADD(db_entry, edns_queries, 1);
      if (edns.dnssec_ok) {
        zone_ctr_inc(db_entry, ZCTR_DO);
      }
      if (edns.has_ecs) {
        ZONE_OBS_ADD(db_entry, ecs_queries, 1);
      }
    }
  }

  server_config_t *cfg_for_ede = cfg;
  bool send_ede = (cfg_for_ede != NULL && cfg_for_ede->send_extended_errors);

  /* RFC 7873 §5.2.3 / §5.2.4: every answer from here on carries a server cookie this server made, never the one the request brought: a query,
   * NOTIFY, UPDATE, a zone not in memory, and the error answers (NOTAUTH of a TSIG error, FORMERR, NOTIMP, NOTAUTH of a NOTIFY), as BIND 9.20
   * (lib/ns/client.c: process_opt() handles the COOKIE before the request is looked at, so ns_client_error() answers carry the server cookie;
   * the TSIG is checked after it, in the view match).  BADVERS too: for an EDNS version it does not know, process_opt() still reads the NSID and
   * COOKIE options ("When returning BADVERSION, only process DNS_OPT_NSID or DNS_OPT_COOKIE options") and calls ns_client_addopt(), which adds
   * the server cookie, before ns_client_error(DNS_R_BADVERS).  The one exception: the FORMERR of a TSIG RR that does not parse has no OPT at all
   * (dns_message_parse() fails with DNS_R_BADTSIG, mapped to FORMERR, before process_opt() runs).  Checked once; a malformed
   * COOKIE (has_malformed_cookie) is no cookie and is a FORMERR below.  (QDCOUNT 0 is the cookie-only query below, which makes its own.) */
  const bool req_has_cookie = edns.has_cookie;
  cookie_check_t cookie_ck = QE_COOKIE_CLIENT_ONLY;
  if (req_has_cookie) cookie_ck = qe_cookie_check(cfg, client_ip, &edns);
  bool server_cookie_ok = req_has_cookie && cookie_ck == QE_COOKIE_VALID;   /* the query carried a valid server cookie of this server (RFC 7873 §5.2.4, RFC 9018 §4.3): its source is not spoofed */
  t_query_rrl_info.cookie = !req_has_cookie || t_query_rrl_info.plugin ? QE_RRL_COOKIE_NONE : server_cookie_ok ? QE_RRL_COOKIE_VALID : QE_RRL_COOKIE_CLIENT;

  /* RFC 8945 §5.2: 解釈できない TSIG は FORMERR (TSIG なし)。鍵・MAC・時刻・切り詰めのエラーは
   * NOTAUTH で、TSIG は process_dns_query_impl_cap() が付ける (§5.3.2)。どちらも要求の中身は処理しない。 */
  if (tsig && (tsig->status == TSIG_REQ_FORMERR || tsig->status == TSIG_REQ_ERROR)) {
    uint8_t rc = 1; // FORMERR
    qe_why("the TSIG record cannot be parsed");
    if (tsig->status == TSIG_REQ_ERROR) {
      qe_why(NULL);
      rc = 9;       // NOTAUTH
      if (((req[2] >> 3) & 0x0F) == 5 && tsig->error == 17) t_query_rrl_info.exempt = true;      /* (an UPDATE with an unknown key: BIND goes on to update.c, which answers it) */
      add_ede(&edns, send_ede, 18, "Invalid TSIG");
    }
    /* a TSIG RR that does not parse: FORMERR without OPT, as BIND 9.20 (dns_message_parse() fails on it, and ns_client_error() answers before
     * process_opt() has read the OPT: no OPT, no COOKIE, no EDE).  A FORMERR found while the MAC is verified (its size outside RFC 8945
     * §5.2.2.1; BIND dns_tsig_verify(): "signature length too big" / "below minimum" -> DNS_R_FORMERR) comes after process_opt() in BIND, so it
     * keeps the OPT and the server cookie. */
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, rc, 0, qs.echo, tsig->parse_failed ? NULL : &edns, is_tcp, cfg);
  }
  
  /* (an MQTYPE option without rfc10029-mqtype was dropped by edns_request_opt_check() above, RFC 6891 §6.1.2) */

  if (edns_version_unsupported(&edns)) {
    // RFC 6891 §6.1.3: BADVERS。オプションの意味はバージョンごとに決まるので、オプションの不正より先に返す。
    // AXFR/IXFR の受付 (dns_server_core.c) も同じ順序 (TSIG の検証の後、他の検査の前) で同じ関数を使う (X-28)。
    // 質問は BIND と同じく dns_error_qd_echo() の数 (QUERY / NOTIFY / UPDATE の正しい質問セクションだけ。不正なものは上で FORMERR)。
    /* (the server cookie made above goes with it: BIND 9.20 process_opt() reads the COOKIE also for BADVERS, see above) */
    t_query_rrl_info.uncounted = !t_query_rrl_info.plugin; /* (as in BIND, whose ns_client_error() asks no limiter while the view is not chosen yet) */
    return dns_build_badvers_response_qs(&qs, req, req_len, res, max_res_len, qs.echo, &edns, is_tcp, cfg);
  }

  /* 長さが不正な COOKIE (RFC 7873 §5.2.2)、不正な ECS (RFC 7871 §6、§7.2.1)、長さのある edns-tcp-keepalive は FORMERR。
   * RFC 6891 §7: オプションの不正による FORMERR には OPT を付ける (R-13)。 */
  const edns_req_err_t option_err = edns_request_option_check(&edns);
  if (option_err != EDNS_REQ_OK) {
    qe_why(edns_req_err_text(option_err));
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
  }
  /* The class of a request, as BIND 9.20 (lib/ns/client.c ns__client_request()): looked at before any view is chosen, so before the ACLs, the
   * cookie answers, the opcode, the question count and every zone.  0, NONE and ANY are a FORMERR (a NOTIFY / UPDATE of class NONE or ANY was one above); HS
   * is a class with no view here: REFUSED, EDE 18 Prohibited; any other than IN and CH is NOTIMP.  (CH: a NOTIFY or UPDATE has its rule below.)  An opcode
   * other than QUERY, NOTIFY and UPDATE: HS, NONE and ANY alike, without the question; every other class, 0 too, is the NOTIMP of the opcode below. */
  const uint8_t cls_opcode = (req[2] >> 3) & 0x0F;
  if (qdcount > 0) {
    const bool cls_known_op = cls_opcode == 0 || cls_opcode == 4 || cls_opcode == 5;
    const size_t c_end = qs.n_read == 1 ? qs.read_end : get_question_end_offset(req, req_len, 1);
    const uint16_t cls = c_end >= DNS_HEADER_SIZE + 5 ? (uint16_t)((req[c_end - 2] << 8) | req[c_end - 1]) : 1;
    if (__builtin_expect(cls != 1 && cls != 3, 0) && (cls_known_op || cls == 4 || cls == 254 || cls == 255)) {
      t_query_rrl_info.uncounted = !t_query_rrl_info.plugin;      /* (no view is chosen: as for BADVERS above) */
      qe_why("the query class is not supported");
      if (cls == 4) add_ede(&edns, send_ede, 18, "Query refused due to access control (no view matched)");
      const uint8_t rc = cls == 4 ? 5 : cls == 0 || cls == 254 || cls == 255 ? 1 : 4;
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, rc, 0, cls_known_op ? qs.echo : 0, &edns, is_tcp, cfg);
    }
  }

  /* RFC 10029 §3.3: an MQTYPE-Response option in a request, or two MQTYPE-Query options: FORMERR with OPT (RFC 6891 §7).  After BADVERS, as
   * the other option errors (the meaning of an option is the EDNS version's) */
  const edns_req_err_t mqtype_err = edns_request_mqtype_check(&edns);
  if (mqtype_err != EDNS_REQ_OK) {
    qe_why(edns_req_err_text(mqtype_err));
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
  }

  uint8_t opcode = (req[2] >> 3) & 0x0F;
  if (opcode != 0 && opcode != 4 && opcode != 5) {
    /* NOTIMP without a question: BIND's dns_message_reply() echoes the question section only for QUERY and NOTIFY (the zone section for UPDATE); the OPT
     * stays (the request was parsed) */
    add_ede(&edns, send_ede, 21, "This opcode is not supported by this server");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 4, 0, 0, &edns, is_tcp, cfg); // NOTIMP
  }

  // RFC 9619: OPCODE=0(QUERY) allows QDCOUNT 0 or 1; only QDCOUNT>1 is FORMERR.
  // OPCODE=4(NOTIFY)/5(UPDATE) still require QDCOUNT==1.
  // The FORMERR echoes the questions as BIND does (dns_error_qd_echo()): all of them, as they are one name and class with different types
  // (getquestions() accepts that section; ns_query_start() refuses QDCOUNT > 1; a section that is not good was answered above), with the OPT.
  bool qdcount_invalid = (opcode == 0) ? (qdcount > 1) : (qdcount != 1);
  if (qdcount_invalid) {
    qe_why("the question count is not valid for this opcode (RFC 9619)");
    add_ede(&edns, send_ede, 0, NULL);
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
  }
  /* RFC 10029 §3.3: an MQTYPE-Query option in a message whose opcode is not QUERY: FORMERR with OPT (RFC 6891 §7).  Once here, before the
   * zone, for NOTIFY and UPDATE alike and whether the zone is in memory or not (the UPDATE of a zone out of memory had no such check) */
  if (opcode != 0 && edns.has_mqtype_query) {
    qe_why("MQTYPE-Query option in a request other than QUERY (RFC 10029 3.3)");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
  }
  /* RFC 10029 §3.3: the rest of the request checks of an MQTYPE-Query option, here with the other checks of the message (before the zone, the
   * ACLs, the cookie policy and the ANY TC; a zone not in memory too): an empty list, a primary QTYPE that is not data, and every QTx -- an
   * invalid one, one twice, one that repeats QTYPE -- also those past max-mqtypes, which are then not answered (§4: the limit only bounds the
   * work), and those past the 16 the parser keeps (the list is read from the request; a longer one is checked for repeats apart,
   * mqtype_long_list_dup(): linear, its bitmap off this frame).  Only for a query that carries the option.  (QDCOUNT 0 is the FORMERR of the
   * cookie-only branch below.) */
  if (edns.has_mqtype_query && qdcount == 1) {
    if (edns.mqtype_count == 0 || is_non_data_rrtype(qtype)) {
      qe_why("invalid MQTYPE-Query option: no type, or a type that is not data (RFC 10029 3.3)");
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
    }
    const size_t mq_n = edns.mqtype_wire_count;
    if ((size_t)edns.mqtype_wire_off + 2 * mq_n > req_len) return -1;   /* (not reached: the parser read the option inside the request) */
    const bool mq_long = mq_n > 16;
    const bool mq_long_dup = mq_long && mqtype_long_list_dup(req + edns.mqtype_wire_off, mq_n, qtype);
    uint16_t mq_seen[17];
    int mq_seen_n = 0;
    mq_seen[mq_seen_n++] = qtype;
    for (size_t i = 0; i < mq_n; i++) {
      const uint16_t mq = (uint16_t)((req[edns.mqtype_wire_off + 2 * i] << 8) | req[edns.mqtype_wire_off + 2 * i + 1]);
      if (is_non_data_rrtype(mq)) {
        qe_why("invalid MQTYPE-Query option: a type that is not data (RFC 10029 3.3)");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
      }
      if (mq == 46 && !(cfg_for_ede && cfg_for_ede->answer_rrsig_queries)) {
        /* (an RRSIG question inside MQTYPE-Query is the standalone RRSIG query refused below) */
        qe_why("MQTYPE-Query option that asks for RRSIG (standalone RRSIG queries are not supported; answer-rrsig-queries)");
        add_ede(&edns, send_ede, 30, "RRSIG queries are not supported");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
      }
      bool dup = false;
      if (!mq_long) {
        for (int j = 0; j < mq_seen_n; j++) { if (mq_seen[j] == mq) { dup = true; break; } }
        mq_seen[mq_seen_n++] = mq;
      } else if (i + 1 == mq_n) {
        dup = mq_long_dup;                    /* (said after the other checks of every QTx) */
      }
      if (dup) {
        qe_why("invalid MQTYPE-Query option: a type twice (RFC 10029 3.3)");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
      }
    }
  }

  /* NOTIFY and UPDATE, before the zone, the ACLs and the keys are looked at (also for a zone out of memory below), as BIND 9.20: class CH (the other classes
   * than IN were answered above) is NOTIMP, as named answers; a NOTIFY whose question is not an SOA is a FORMERR (RFC 1996 §4.5,
   * §4.7: QTYPE=SOA; named answers FORMERR), the question echoed with the OPT.  (An UPDATE whose zone section is not an SOA is the FORMERR of the UPDATE code below.) */
  if (opcode == 4 || opcode == 5) {
    const size_t nu_end = get_question_end_offset(req, req_len, 1);
    const uint16_t nu_class = nu_end >= DNS_HEADER_SIZE + 5 ? (uint16_t)((req[nu_end - 2] << 8) | req[nu_end - 1]) : 1;
    if (nu_class != 1) return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 4, 0, 1, &edns, is_tcp, cfg); // NOTIMP
    t_query_rrl_info.exempt = true;
    if (opcode == 4 && qtype != 6) {
      add_ede(&edns, send_ede, 0, NULL);
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, 1, &edns, is_tcp, cfg); // FORMERR
    }
  }

  /* RFC 9824 3.5: an explicit query for the NXNAME meta-type MUST get FORMERR; EDE 30 Invalid Query Type is the MAY of the same section.
   * Before the zone, as the RRSIG question below; a name in a forward or program zone too: the question is not relayed ("MUST NOT forward" in 3.5, and named
   * refuses a meta-type before it recurses or forwards). */
  if (opcode == 0 && qdcount == 1 && qtype == 128) {
    qe_why("a question for the meta-type NXNAME (RFC 9824 3.5)");
    add_ede(&edns, send_ede, 30, "NXNAME queries are not allowed");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
  }

  /* The other meta-types in a question, as BIND 9.20 (lib/ns/query.c ns_query_start()): MAILB and MAILA are NOTIMP; OPT, TKEY, TSIG and the unassigned types
   * of 129-248 are FORMERR (NXNAME above; IXFR, AXFR and ANY have answers of their own).  Before the zone, as NXNAME: nor does a forward or program zone get
   * the question. */
  if (opcode == 0 && qdcount == 1 && __builtin_expect(qtype == 41 || (qtype > 128 && qtype < 255 && qtype != 251 && qtype != 252), 0)) {
    qe_why("a question for a meta-type");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, qtype == 253 || qtype == 254 ? 4 : 1, 0, qs.echo, &edns, is_tcp, cfg);
  }

  /* 0.7: a question for type RRSIG alone is a FORMERR with EDE 30 Invalid Query Type (IANA EDE registry), whatever the name, the class, the
   * transport, DO or the zone, as BIND (9.20.32 / 9.21.29, lib/ns/query.c ns_query_start(): "Standalone RRSIG queries are not supported"):
   * the signatures come with the RRsets they cover when DO=1 (RFC 4035 3.1.1), and an RRSIG question only collects every signature at a
   * name, which is an ANY by another name (RFC 4035 2.5 and RFC 2181 10.1 still apply with answer-rrsig-queries yes: at a CNAME owner the
   * name's own RRSIG RRset is the answer).  Before the zone, the ACLs, the cookie checks and the response cache, as BIND checks it before
   * its zone lookup: nothing is read, waited for or cached for it.  An MQTYPE-Query option that lists RRSIG is refused the same way below. */
  /* A forward or program zone is not this server's data: such a question goes to the forwarders or the plugin as before, which answer it
   * (BIND's refusal of a recursive ANY is not followed either).  The rule is for the answers this server makes itself. */
  if (opcode == 0 && qdcount == 1 && qtype == 46 && !(cfg_for_ede && cfg_for_ede->answer_rrsig_queries) && !qe_relayed_zone(zone_cfg_any)) {
    qe_why("a question for type RRSIG (standalone RRSIG queries are not supported; answer-rrsig-queries)");
    add_ede(&edns, send_ede, 30, "RRSIG queries are not supported");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
  }

  if (not_ready_zone && qdcount == 1) {
    /* D1a: the zone is in the directory and its data is not in memory, and the caller cannot wait for it (or has waited in vain).  After the
     * checks of the message above (a malformed request is still a FORMERR), before any work on the zone.  The answer is an error answer of that
     * zone for rate limiting (the limits of the client's view, else those of options { }), and goes through the TSIG handling of the caller like every other answer: signed with the
     * key of a verified request, RFC 8945 5.3 (the request given here has the TSIG record taken off, 5.2). */
    const char *nr_name = zref_name(not_ready_zone);
    if (!not_ready_zone->el && nr_name) {
      snprintf(t_query_rrl_info.zone_buf, sizeof(t_query_rrl_info.zone_buf), "%s", nr_name);
      t_query_rrl_info.zone = t_query_rrl_info.zone_buf;
    } else {
      t_query_rrl_info.zone = nr_name;
    }
    /* the zone's own settings come from the interned block the element kept when its data left memory (zdir_elem_t.sh); only the ACL levels read them */
    bool nr_seen;
    const zone_config_t zc = not_ready_config(not_ready_zone, &nr_seen);
    tsig_key_t *nr_tkey = (tsig && tsig->status == TSIG_REQ_VALID) ? tsig->key : NULL;
    if (opcode == 4) {
      /* NOTIFY: the zone is a primary (a zone that is a secondary is never taken out of memory), so as for a primary zone in memory (below, BIND
       * 9.20): NOERROR with AA and nothing else; a name below the apex is no zone of this server: NOTAUTH, AA=0.  Nothing is read for it and
       * nothing is counted: only a query (below) waits for a zone.  The same checks and log line as the zone in memory (below). */
      const bool nr_apex = view && domain_names_match_ci(zref_name(not_ready_zone), current_qname);
      if (logev_wanted(LOGC_NOTIFY, 1)) {
        char zn[300];
        logev_name_text(current_qname, zn, sizeof(zn));
        logev_post(LOGC_NOTIFY, 1, client_ip, qe_client_port(), "received NOTIFY for zone '%s' (view '%s')%s%s: %s (%s)", zn, view && view->name ? view->name : "",
                   tsig && tsig->status == TSIG_REQ_VALID ? ", signed with key " : ", unsigned",
                   tsig && tsig->status == TSIG_REQ_VALID && tsig->key && tsig->key->name ? tsig->key->name : "", nr_apex ? "answered" : "refused",
                   !view ? "no view for the client" : nr_apex ? "the zone is a primary (out of memory): nothing to do (NOERROR, as BIND)"
                                                           : "the name is not the apex of a zone of the client's view (NOTAUTH)");
      }
      if (!view) {
        add_ede(&edns, send_ede, 18, "Query refused due to access control");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, qdcount, &edns, is_tcp, cfg);
      }
      if (!nr_apex) return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 9, 0, qdcount, &edns, is_tcp, cfg);
      const int nlen = dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 0, 0, qdcount, &edns, is_tcp, cfg);
      if (nlen >= DNS_HEADER_SIZE) res[2] |= 0x04;
      return nlen;
    }
    if (opcode == 5) {
      /* UPDATE (RFC 2136): the zone is checked as for a zone in memory (3.1.1, 3.1.2: SOA question, the apex of this zone), then allow-update from the
       * settings kept in the element.  An UPDATE that may be made is answered SERVFAIL + EDE 14 now: it is applied to the zone in memory, which a
       * later step reads for it (design 7); nothing waits and nothing is read for it here. */
      int urc;                                          /* (a ZCLASS other than IN was a NOTIMP above) */
      if (qtype != 6) {
        urc = 1;                                        // FORMERR
        qe_log_update_zone_error(client_ip, urc, current_qname);
      } else if (!view || !domain_names_match_ci(zref_name(not_ready_zone), current_qname)) {
        urc = 9;                                        // NOTAUTH
        qe_log_update_zone_error(client_ip, urc, current_qname);
      } else if (qe_update_query_acl_denies(cfg, &zc, view->name, client_ip, zref_name(not_ready_zone))) {
        urc = 5;                                        // REFUSED: allow-query first, as for a zone in memory (a zone of the database is a primary)
        add_ede(&edns, send_ede, 18, "Query refused due to access control");
      } else {
        bool uauth = zext(&zc)->upd_policy ? nr_tkey != NULL
                                           : (cfg && zone_update_acl_allows_in_view(cfg, &zc, view->name, client_ip, nr_tkey ? nr_tkey->name : NULL));
        if (uauth) {
          /* D1a milestone 4 (design 7, 12-8): an UPDATE that may be made waits for the zone like a query (parked, the zone is read), and is applied
           * to it when it is there; the zone then stays in memory (pinned) until the next load from the database.  Where nothing can wait (TLS, DoH,
           * a table that is full, the time is up) the client is told to try again. */
          if (t_nr_probe && !not_ready_zone->refused) return DNS_NR_PERMITTED;
          urc = 2;                                      // SERVFAIL, Not Ready
          if (!not_ready_zone->refused) add_ede(&edns, send_ede, 14, "Not Ready");      /* (refused: as a zone whose file could not be loaded, which has nothing to apply it to) */
        } else {
          urc = 5;                                      // REFUSED
          add_ede(&edns, send_ede, 18, "Query refused due to access control");
          qe_log_update_decision(client_ip, zref_name(not_ready_zone), nr_tkey ? nr_tkey->name : NULL, false, cfg, &zc, view->name);
        }
      }
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, (uint8_t)urc, 0, urc == 1 ? qs.echo : qdcount, &edns,
                                      is_tcp, cfg);
    }
    /* allow-query first, exactly as for a zone in memory (below: once the zone is known, before anything else is done for the query): a client
     * that may not ask is refused, does not wait for the zone, does not make the server read it, and does not learn that the zone is in the
     * database. */
    if (opcode == 0 && view && cfg && cfg_acl_query_active(cfg) && !zone_query_permitted(cfg, &zc, view->name, client_ip)) {
      add_ede(&edns, send_ede, 18, "Query refused due to access control");
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
    }
    /* 0.8: the zone was refused and has no version to answer with: it goes the way of a zone whose file could not be loaded (the built-in CHAOS zones, BADCOOKIE, ANY, a class without a zone: below), to its SERVFAIL.
     * Nobody waits for it, and not-ready-answer has no say: nothing is being loaded */
    if (not_ready_zone->refused) {
      bg_fetch_nonresident(view, not_ready_zone);
      goto refused_zone;
    }
    /* 0.7: ANY over UDP without a valid server cookie is answered empty with TC=1 (RFC 8482 §4.4, as for a zone in memory below): it neither
     * waits for the zone nor makes the server read it.  As there (and BIND's ns__query_start()), a server cookie that is not valid (or a client
     * cookie alone with require-server-cookie) is BADCOOKIE first (RFC 7873 §5.2.3), and a signed answer is built within the client's limit
     * less the room of the TSIG RR (RFC 8945 §5.3; the caller signs within tsig->res_limit). */
    if (opcode == 0 && qtype == 255 && !is_tcp && !server_cookie_ok) {
      const size_t q_end = get_question_end_offset(req, req_len, 1);
      const size_t alimit = edns_udp_limit_nocookie(&edns, is_tcp, cfg, view, client_ip, max_res_len, res_cap);
      size_t blimit = alimit;
      const size_t tsig_limit = tsig ? tsig->res_limit : 0;
      if (tsig) {
        tsig->res_limit = alimit;
        const size_t reserve = tsig_response_reserve(tsig);
        if (reserve > 0 && blimit > reserve + DNS_HEADER_SIZE) blimit -= reserve;
      }
      if (q_end > DNS_HEADER_SIZE && q_end <= blimit) {
        memcpy(res, req, q_end);
        dns_init_response_header(res, req, 0, true);
        if (qe_badcookie(cookie_ck, req_has_cookie, is_tcp, cfg, view))
          return build_badcookie_response(res, blimit, (uint16_t)q_end, &edns, 1, is_tcp, cfg);
        return build_any_udp_tc_response(res, blimit, (uint16_t)q_end, &edns, cfg);
      }
      if (tsig) tsig->res_limit = tsig_limit;
    }
    if (opcode == 0 && qtype == 6 && qdcount == 1 && view && domain_names_match_ci(zref_name(not_ready_zone), current_qname)) {
      const zdir_apex_t *ap = (not_ready_zone->el ? atomic_load_explicit(&not_ready_zone->el->apex, memory_order_acquire) : NULL);
      if (ap) {
        /* the size the zone in memory would answer with (the EDNS size of the client on UDP), and the TSIG signing needs the same limit */
        const size_t alimit = edns_udp_limit_nocookie(&edns, is_tcp, cfg, view, client_ip, max_res_len, res_cap);
        const size_t tsig_limit = tsig ? tsig->res_limit : 0;
        if (tsig) tsig->res_limit = alimit;
        const additional_from_auth_t apolicy = zext(&zc)->additional_from_auth_specified ? zext(&zc)->additional_from_auth
                                                                                         : (cfg ? cfg->additional_from_auth : ADDITIONAL_AUTH_YES);
        int alen = build_apex_soa_answer(req, req_len, res, alimit, not_ready_zone->el, ap, &edns, is_tcp, query_minimal_mode(cfg, view, req), apolicy, view,
                                         comp_ctx, tsig, cfg, NULL);
        if (alen >= DNS_HEADER_SIZE) return alen;
        if (tsig) tsig->res_limit = tsig_limit;
      }
    }
    /* A UDP IXFR (RFC 1995 4.2) is a zone transfer question: allow-transfer decides, as for a zone in memory and as BIND's ns_xfr_start() does before it looks at
     * the transport -- a client that may not transfer is REFUSED here, without the zone being read.  One that may gets the answer from the summary (the one SOA,
     * TC when it is behind) when the apex describes the version the directory has, else it waits for the zone like any other query.  An AXFR over UDP has the
     * same checks and then its FORMERR (RFC 5936 §4.2), as for a zone in memory (below): it never makes the server read the zone. */
    if (opcode == 0 && (qtype == 251 || qtype == 252) && !is_tcp && qdcount == 1 && domain_names_match_ci(zref_name(not_ready_zone), current_qname)) {
      /* RFC 5936 §2.1.2, RFC 1995 §3: QCLASS is the class of the zone (IN): an IXFR of another class has no zone here, as for a zone in memory (below) */
      const size_t ix_qend = get_question_end_offset(req, req_len, 1);
      const uint16_t ix_class = ix_qend >= DNS_HEADER_SIZE + 5 ? (uint16_t)((req[ix_qend - 2] << 8) | req[ix_qend - 1]) : 1;
      if (ix_class != 1) {
        xfr_log_denied(client_ip, qe_client_port(), current_qname, ix_class, qtype, XD_NOZONE, 0);
        add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
      }
      if (!udp_ixfr_allowed(cfg, &zc, view, client_ip, nr_tkey)) {
        xfr_log_denied(client_ip, qe_client_port(), zref_name(not_ready_zone), 1, qtype, XD_ACL, 0);
        add_ede(&edns, send_ede, 18, "Query refused due to access control");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
      }
      if (qtype == 252) {
        xfr_log_denied(client_ip, qe_client_port(), zref_name(not_ready_zone), 1, 252, XD_UDP_AXFR, 0);
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
      }
      /* RFC 1995 §3, RFC 5936 §2.1: then the shape of the request, as on TCP (after the ACL, as BIND): a request that is not shaped like an IXFR request, with
       * no client SOA among the things that make it so, is a FORMERR; cs is the client's serial */
      uint32_t cs = 0;
      const xfr_shape_t shape = xfr_request_shape(req, req_len, NULL, NULL, &cs);
      if (shape != XFR_SHAPE_OK) {
        xfr_log_denied(client_ip, qe_client_port(), zref_name(not_ready_zone), 1, 251, XD_BAD_REQUEST, (uint32_t)shape);
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
      }
      /* (nothing is answered from the summary for a zone whose settings are not known: only acl-ceiling was asked above) */
      const zdir_apex_t *iap = (nr_seen && not_ready_zone->el ? atomic_load_explicit(&not_ready_zone->el->apex, memory_order_acquire) : NULL);
      if (iap) {
        const size_t alimit = edns_udp_limit_nocookie(&edns, is_tcp, cfg, view, client_ip, max_res_len, res_cap);
        const size_t tsig_limit = tsig ? tsig->res_limit : 0;
        if (tsig) tsig->res_limit = alimit;
        int ilen = build_apex_soa_answer(req, req_len, res, alimit, not_ready_zone->el, iap, &edns, is_tcp, MINIMAL_YES, ADDITIONAL_AUTH_YES, view, comp_ctx, tsig, cfg, &cs);
        if (ilen >= DNS_HEADER_SIZE) {
          if (logev_wanted(LOGC_XFER_OUT, 1))
            xfr_log_udp_ixfr(client_ip, qe_client_port(), zref_name(not_ready_zone), cs, iap->serial, cs == iap->serial || serial_is_newer(cs, iap->serial), true);
          return ilen;
        }
        if (tsig) tsig->res_limit = tsig_limit;
      }
    }
    if (t_nr_probe && opcode == 0) return DNS_NR_PERMITTED;
    /* 0.7 first-fill latency (W3, user 2026-11-27): an ordinary query is never answered SERVFAIL (or another error) while the data of its answer is being loaded, whatever kept it from the
     * data (its fetch or lookup failed, the loader is gone, it could not wait): nothing is sent, and the caller counts it (store.park.drop.failed).  A resolver retries a silent server; a
     * SERVFAIL it caches and holds against the server.  Zone transfers (AXFR, IXFR: above, and dns_axfr_ixfr.c) and UPDATE (above) are not ordinary queries: the secondary or the updater
     * gets SERVFAIL + EDE 14 "Not Ready", an answer it can act on (a NOTIFY was REFUSED above, the other opcodes NOTIMP before the zone). */
    /* options { not-ready-answer servfail; } (W6) answers it SERVFAIL + EDE 14, as BIND does; read only here, on the branch of a query that cannot be answered */
    if (opcode == 0 && qtype != 251 && qtype != 252 && !(cfg && cfg->not_ready_answer == NOT_READY_SERVFAIL)) {
      atomic_fetch_add_explicit(&g_not_ready_dropped_total, 1, memory_order_relaxed);
      return DNS_NR_DROP;
    }

    return build_not_ready_response(req, req_len, res, max_res_len, is_tcp, cfg, &edns);
  }
refused_zone:;

  // RFC 9619: QDCOUNT=0 QUERY – no question section.  Only a cookie-only query (RFC 7873 §5.4) is answered NOERROR with the cookies;
  // any other is a FORMERR without a question, as BIND 9.20 (ns__client_request(): no question and no COOKIE option), with OPT when
  // the request had one (RFC 6891 §7) and EDE 0 like the FORMERR for QDCOUNT > 1 above.
  if (opcode == 0 && qdcount == 0) {
    if (edns.has_mqtype_query) {
      // RFC 10029 §3.3: MQTYPE-Query option in a query with QDCOUNT=0 MUST be FORMERR.
      qe_why("MQTYPE-Query option in a query without a question (RFC 10029 3.3)");
      // RFC 6891 §7: オプションに起因する FORMERR には OPT を付ける。
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
    }
    if (!req_has_cookie) {   /* (the request's: qe_cookie_check() above clears has_cookie when it can make no server cookie) */
      qe_why("a query without a question and without a COOKIE option (RFC 9619, RFC 7873 5.4)");
      add_ede(&edns, send_ede, 0, NULL);
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, 0, &edns, is_tcp, cfg); // FORMERR
    }
    dns_init_response_header(res, req, 0, false); // NOERROR
    t_query_rrl_info.uncounted = true;                     /* (as in BIND, which sends it from ns_client_request_continue()) */
    res[4] = 0; res[5] = 0; // QDCOUNT=0
    res[6] = 0; res[7] = 0; // ANCOUNT=0
    res[8] = 0; res[9] = 0; // NSCOUNT=0
    uint16_t offset0 = DNS_HEADER_SIZE;
    uint16_t arcount0 = 0;
    /* RFC 7873 §5.4: a cookie-only query gets a fresh server cookie.  qe_cookie_check() above made one already, unless the request's was valid
     * and young (it keeps that one): only then is one made here.  When none can be made (the client address does not parse) the answer is
     * NOERROR without a COOKIE, as before. */
    if (edns.has_cookie && cookie_ck == QE_COOKIE_VALID) {
      if (!generate_server_cookie(cfg, client_ip, edns.client_cookie, edns.server_cookie, (uint32_t)time(NULL))) {
        edns.server_cookie_len = 0;
        edns.has_cookie = false;
      } else {
        edns.server_cookie_len = SERVER_COOKIE_LEN;
      }
    }
    assemble_edns_opt(res, max_res_len, &offset0, &arcount0, &edns, 0, is_tcp, cfg);
    res[10] = arcount0 >> 8;
    res[11] = arcount0 & 0xFF;
    return offset0;
  }

  if (opcode == 4) { // NOTIFY  (an MQTYPE-Query option in it was a FORMERR above, RFC 10029 §3.3)
    /* 0.7: the answers to a NOTIFY are BIND 9.20's (user decision 2026-12-05: "behave as BIND"; lib/ns/notify.c ns_notify_start() and
     * respond(), lib/dns/zone.c dns_zone_notifyreceive()).  RFC 1996 §4.5 makes the QNAME the zone's name and §4.7 says what a secondary does
     * with a NOTIFY "from one of its locally designated masters"; for everything else (§3.10: a NOTIFY from a host that is not a master
     * is ignored, with a message in the log) the RFC gives no answer, and BIND's is the one secondaries and primaries in the field expect:
     *  - no view for the client: REFUSED (as every request without a view);
     *  - the QNAME is not exactly a zone of the view (no zone, or a name below a zone's apex: dns_view_findzone() with DNS_ZTFIND_EXACT),
     *    or the zone is not one BIND takes a NOTIFY for (a forward or program zone: BIND's zone types other than primary, secondary,
     *    mirror and stub): NOTAUTH;
     *  - a primary zone: NOERROR and nothing else (dns_zone_notifyreceive(): "If we are a primary zone just succeed");
     *  - a secondary: from one of its primaries (with its key), or allowed by allow-notify, NOERROR and a refresh; else REFUSED.
     * AA is set on NOERROR only (respond(): AA for NOERROR, cleared for every other RCODE). */
    tsig_key_t *tkey = (tsig && tsig->status == TSIG_REQ_VALID) ? tsig->key : NULL;
    const zone_config_t *nzc = zone_cfg_any;
    const bool nz_relayed = qe_relayed_zone(nzc);
    const bool nz_exact = db_entry && domain_names_match_ci(db_entry->domain, current_qname) && !nz_relayed;
    bool auth = false, primary = false;
    uint8_t notify_rcode = 5; // REFUSED
    const char *by = "no view for the client";
    if (view && !nz_exact) {
      notify_rcode = 9; // NOTAUTH
      by = !db_entry ? "no zone of that name in the client's view (NOTAUTH)"
           : nz_relayed ? "a forward or program zone takes no NOTIFY (NOTAUTH)" : "the name is not the apex of a zone of the client's view (NOTAUTH)";
    } else if (view) {
      /* R-30: TSIG は process_dns_query_impl_cap() で検証済み (RFC 8945 §5.2)。ここに来るのは TSIG なしか検証できた要求だけで、応答の署名もそこで行う。 */
      const zone_config_t *zcfg = nzc;
      const zone_ext_t *zx = zext(zcfg);
      by = "not from a primary of the zone, nor allowed by allow-notify";
      /* from one of the primaries, signed with that primary's key (else the zone's tsig-key) when it has one */
      if (zcfg && zx->masters_count > 0 && db_entry->source != ZONE_SRC_REPLICA && (auth = notify_from_zone_primaries(cfg, view->name, zx, client_ip, tkey))) by = "from a primary of the zone";
      /* a catalog member has no zone { } of its own (or none with primaries): the primaries of its catalog zone */
      if (!auth && db_entry->is_catalog_member && (auth = notify_from_member_primaries(cfg, view, db_entry, client_ip, tkey))) by = "from a primary of its catalog zone";
      /* allow-notify (BIND 9.20 ARM): "in addition to the zone primaries"; it applies to the secondary zones, from the zone, the view
       * or options.  A `key` element is the TSIG key the NOTIFY was signed with.  (0.8 B3: not to a zone of another server's feed, for which there is nothing to refresh, as above:
       * one that is held over still has the primaries of its zone { } in its settings) */
      if (!auth && db_entry->is_secondary && db_entry->source != ZONE_SRC_REPLICA && (auth = zone_notify_acl_allows(cfg, zcfg, view->name, client_ip, tkey ? tkey->name : NULL))) by = "allow-notify";
      primary = !auth && !db_entry->is_secondary && !db_entry->is_catalog_member && !(zcfg && zx->masters_count > 0);
      if (primary) by = "the zone is a primary: nothing to do (NOERROR, as BIND)";
      if (auth || primary) notify_rcode = 0;
    }
    /* 0.7 M3, debug 1: why a NOTIFY was taken or refused (the refresh that it starts compares the serials: xfer-in) */
    if (logev_wanted(LOGC_NOTIFY, 1)) {
      char zn[300];
      logev_name_text(current_qname, zn, sizeof(zn));
      logev_post(LOGC_NOTIFY, 1, client_ip, qe_client_port(), "received NOTIFY for zone '%s' (view '%s')%s%s: %s (%s)", zn, view && view->name ? view->name : "",
                 tkey ? ", signed with key " : ", unsigned", tkey && tkey->name ? tkey->name : "",
                 auth ? "accepted, refresh scheduled" : primary ? "answered" : "refused", by);
    }

    if (auth) {
      atomic_store_explicit(&db_entry->refresh_now, true, memory_order_release);
      int kq = atomic_load_explicit(&g_control_kq, memory_order_acquire);
      if (kq != -1) {
        struct kevent ev;
        EV_SET(&ev, CTL_NOTIFY_EVENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
        kevent(kq, &ev, 1, NULL, 0, NULL);
      }
    } else if (notify_rcode == 5) {
      add_ede(&edns, send_ede, 18, "Query refused due to access control");
    }
    int offset = dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, notify_rcode, 0, qdcount,
                                      &edns, is_tcp, cfg);
    /* RFC 1996 §4.7: the answer to a NOTIFY that is taken has the flags QR AA (RD=0, CD=0: dns_init_response_header()); AA only on NOERROR */
    if (notify_rcode == 0 && offset >= DNS_HEADER_SIZE) res[2] |= 0x04;
    return offset;
  }

  if (opcode == 5) { // UPDATE
    if (db_entry && view) {
      const zone_config_t *zc = zone_cfg_any;
      if (zc && zc->type && (dns_ascii_case_eq(zc->type, "program") ||
                              dns_ascii_case_eq(zc->type, "forward"))) {
        /* R-12: 要求の本体は返さず質問セクションで切り、OPT と EDE 21 (RFC 8914 §4.22) を付ける。
         * RD=0、CD=0 (dns_init_response_header(): QUERY 以外の応答)。 */
        add_ede(&edns, send_ede, 21, "NOTIFY and UPDATE are not supported for this zone type");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 4, 0, qdcount, &edns, is_tcp, cfg);
      }
    }
    /* RFC 2136 §3.1.1, §3.1.2: ZTYPE が SOA でなければ FORMERR。ZNAME がこのサーバー
     * (クライアントのビュー) のゾーンでなければ NOTAUTH。どちらも権限の確認 (§3.3) より前に行う。
     * ZOCOUNT (QDCOUNT) != 1 は上で FORMERR にしている。上位のゾーンに一致しただけのときも NOTAUTH。
     * ZCLASS NONE / ANY (§2.3: ZCLASS はゾーンのクラス) は質問セクションの不正として冒頭で FORMERR (BIND getquestions())、
     * IN 以外の ZCLASS (CH、HS など) は上で NOTIMP (named と同じ: そのクラスのビューが無い)。*/
    int zone_rcode = 0;
    if (qtype != 6) {
      zone_rcode = 1; // FORMERR
    } else if (!db_entry || !view || !domain_names_match_ci(db_entry->domain, current_qname)) {
      zone_rcode = 9; // NOTAUTH
    }
    /* R-30: TSIG は process_dns_query_impl_cap() で検証済み (RFC 8945 §5.2)。ここに来るのは TSIG なしか
     * 検証できた要求だけ。allow-update はアドレスが一致するか、検証できた鍵の名前が書かれていれば許可
     * (BIND と同じく、アドレスで許可されたクライアントの署名付き要求も受け付ける)。
     * 許可されない更新は REFUSED (RFC 2136 §3.3)。署名は呼び出し側で付ける。 */
    tsig_key_t *tkey = (tsig && tsig->status == TSIG_REQ_VALID) ? tsig->key : NULL;
    bool auth = false;
    bool zone_is_master = false, query_denied = false;
    int prescan = 0;
    update_result_t prescan_res;
    if (zone_rcode == 0) {
      const zone_config_t *zcfg = zone_cfg_any; /* zone_rcode == 0: db_entry and view are set */
      if (zcfg) {
        if (zcfg->type && (dns_ascii_case_eq(zcfg->type, "master") || dns_ascii_case_eq(zcfg->type, "primary"))) {
          zone_is_master = true;
        }
      }
      /* allow-query first, as BIND (lib/ns/update.c checkqueryacl()): who may not ask costs no look at the changes, and nothing is said about a rule that decides (it logs the refusal itself) */
      query_denied = zone_is_master && qe_update_query_acl_denies(cfg, zcfg, view->name, client_ip, db_entry->domain);
      /* the address list, the named keys, update-acl-match and (DB zones) acl-ceiling: dns_tsig_acl.c */
      /* update-policy replaces allow-update: the UPDATE must be signed, and the rules decide each change (handle_dynamic_update()) */
      if (zcfg) auth = zext(zcfg)->upd_policy ? tkey != NULL : zone_update_acl_allows_in_view(cfg, zcfg, view->name, client_ip, tkey ? tkey->name : NULL);
      /* 0.8: not done here, but another thread will build the zone for it: first whether the policy grants what it asks for, as BIND does before update-quota */
      if (auth && zone_is_master && !query_denied && zext(zcfg)->upd_policy && update_is_not_here())
        prescan = update_prescan(req, req_len, db_entry, zext(zcfg)->upd_policy, tkey->name, &prescan_res);
      /* 0.7 M3, debug 1: the rule that decides the UPDATE */
      if (!query_denied && logev_wanted(LOGC_UPDATE, 1) && !(auth && zone_is_master && update_is_not_here() && !prescan)) {      /* (that one is said where it is done) */
        const bool pol = zcfg && zext(zcfg)->upd_policy;
        logev_post(LOGC_UPDATE, 1, client_ip, qe_client_port(), "UPDATE of zone '%s' (view '%s')%s%s: %s", db_entry->domain, view->name ? view->name : "",
                   tkey ? ", signed with key " : ", unsigned", tkey && tkey->name ? tkey->name : "",
                   !zone_is_master ? "the zone is not a primary: refused (updates are not forwarded)"
                   : pol ? (auth ? "update-policy: the request is signed, its rules decide each change" : "update-policy: refused, the request is not signed")
                   : auth ? "allowed by allow-update" : "refused by allow-update (no element matched the address or the key)");
      }
    }

    int rcode = 5; // REFUSED
    if (zone_rcode != 0) {
      rcode = zone_rcode;
      qe_log_update_zone_error(client_ip, zone_rcode, current_qname);
    } else if (!zone_is_master) {
      /* RFC 2136 §3.1.2 はセカンダリに UPDATE をプライマリへ転送させる (§6)。KariDNS は転送しない
       * ので、方針による拒否 (RFC 1035 §4.1.1 REFUSED) を返す。allow-update を満たしていても同じ。*/
      add_ede(&edns, send_ede, 18, "Updates are not accepted for a secondary zone");
      qe_log_update_secondary(client_ip, db_entry->domain);
    } else if (query_denied) {
      add_ede(&edns, send_ede, 18, "Query refused due to access control");   /* (allow-query, before allow-update / update-policy) */
    } else if (auth) {
      if (!prescan && update_is_handed_over()) return DNS_UPDATE_PASSED;
      if (prescan || !update_is_not_here()) qe_log_update_decision(client_ip, db_entry->domain, tkey ? tkey->name : NULL, true, cfg, zone_cfg_any, view->name);
      if (prescan) update_log_failure(db_entry, client_ip, prescan, &prescan_res);
      rcode = prescan ? prescan : handle_dynamic_update(req, req_len, db_entry, client_ip, tkey ? tkey->name : "<none>");
    } else {
      add_ede(&edns, send_ede, 18, "Query refused due to access control");
      qe_log_update_decision(client_ip, db_entry->domain, tkey ? tkey->name : NULL, false, cfg, zone_cfg_any, view->name);
    }

    /* RFC 2136 §3.8: ID と OPCODE を写し、ゾーンセクション以外のセクションは返さない (カウント 0)。
     * QR=1、RD=0、CD=0 (dns_init_response_header(): QUERY 以外の応答)。AA は UPDATE 応答では意味を持たないので 0。 */
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, (uint8_t)(rcode & 0x0F), 0,
                                    (rcode & 0x0F) == 1 ? qs.echo : qdcount, &edns, is_tcp, cfg);
  }

  if (db_entry) {
    current_zone = zone_version_for(db_entry, cfg);
  }
  compress_ctx_init_packet(comp_ctx);

  uint8_t ext_rcode_out = 0;
  bool is_badcookie = false;

  if (qe_badcookie(cookie_ck, req_has_cookie, is_tcp, cfg, view)) {   /* BADCOOKIE = combined RCODE 23 = (ext=1 << 4) | base=7 */
      is_badcookie = true;
      ext_rcode_out = 1;
  }

  max_res_len = edns_udp_limit(&edns, is_tcp, cfg, view, client_ip, max_res_len, res_cap);
  /* 0.7: nocookie-udp-size (BIND 9.20 lib/ns/client.c client_allocsendbuf(); RFC 7873 §5.2): a UDP answer to a query without a valid server
   * cookie is no larger than it, with the other UDP limits above (the smallest wins); larger answers are truncated (TC=1) as for those.  Not
   * for TCP, and not for a forward or program zone (their answers are relayed as they come, qe_relayed_zone()). */
  if (!is_tcp && !server_cookie_ok) {
    const size_t nc = config_nocookie_udp_size(cfg, view ? view->name : NULL);
    if (max_res_len > nc && !qe_relayed_zone(zone_cfg_any)) max_res_len = nc;   /* (the zone's type only when the limit would apply: its string is a cache miss per query, 0.7 form A profile) */
  }
  /* RFC 8945 §5.3: 署名する応答は、上限から TSIG RR の分を空けて組み立てる (切り詰めは TC=1 で表す) */
  if (tsig) {
    tsig->res_limit = max_res_len;
    size_t reserve = tsig_response_reserve(tsig);
    if (reserve > 0 && max_res_len > reserve + DNS_HEADER_SIZE) max_res_len -= reserve;
  }

  /* RFC 6891 §7: OPT 付きの問い合わせには、切り詰め (TC=1) 応答でも OPT を返す。
   * 本文 (回答・権威・追加セクション) の上限から OPT 分を先に差し引いておく。 */
  size_t body_max_len = max_res_len;
  if (edns.present) {
    size_t opt_reserve = edns_opt_reserve_len(&edns, is_tcp, cfg);
    if (max_res_len > opt_reserve + DNS_HEADER_SIZE)
      body_max_len = max_res_len - opt_reserve;
  }

  size_t q_offset = DNS_HEADER_SIZE;
  if (qs.n_read == 1) {
    q_offset = qs.read_end - 4;          /* (the one question that dns_question_section_check() has walked: its name ends 4 octets before read_end) */
  } else if (skip_wire_name(req, req_len, q_offset, &q_offset) != 0 || q_offset + 4 > req_len) {
    return -1;   /* (not reached: a question that is cut short was answered FORMERR by the question section check above) */
  }
  /* allow-query / allow-query-on (BIND 9.20 ARM): the zone's statement, else the view's, else options'.  A client that may not ask
   * gets REFUSED (RFC 1035 §4.1.1) with EDE 18 Prohibited (RFC 8914 §4.19), as for a transfer or an update that is not allowed.  This is
   * the first thing done for a QUERY once the zone is known -- before the zone's expiry, the cached wire answers and every lookup --
   * and the answers in the shared response cache do not depend on the client, so the cache never has to know who may ask. */
  if (db_entry && view && cfg && cfg_acl_query_active(cfg) && !zone_query_permitted(cfg, zone_cfg_any, view->name, client_ip)) {
    add_ede(&edns, send_ede, 18, "Query refused due to access control");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
  }
    uint16_t qclass = (req[q_offset + 2] << 8) | req[q_offset + 3];

    /* An AXFR over UDP (RFC 5936 §4.2: TCP only) is a FORMERR after the checks of a transfer, as BIND's ns_xfr_start() makes them whatever the transport: a
     * name that is not a zone here (a forward zone too) is refused as one, then a client that may not transfer is refused (the UDP IXFR below; a program
     * zone in the transfer checks of the zone types). */

  q_offset += 4;
  memcpy(res, req, q_offset);
  /* (the question name is put into the compression table only where an answer is written with it -- the two serializations below and, after the response cache missed, resolve_name(); a cache hit, the most frequent answer, copies its body whole and never reads the table.  compress_ctx_init_packet() above is still made for every query.) */
  /* R-05: RA/Z/AD/TC は問い合わせから写さない。AA=1 は権威データの応答の既定で、委任・REFUSED・
   * SERVFAIL・BADCOOKIE ではそれぞれの経路で落とす。 */
  dns_init_response_header(res, req, 0, true);
  /* Built-in CHAOS zones (version.bind, hostname.bind, id.server).  BIND answers a CHAOS question from its "_bind" view whatever the zones of the
   * other views are, so this comes before the zone of the IN view.  A zone of the same name in the configuration is served instead.  allow-query
   * and allow-query-on of options apply, and not those of the view that the client matches: BIND's configure_view_acl() gives the _bind view the options' ACLs. */
  bool ch_zone_here = false;                 /* a configured zone that carries the name of a built-in CHAOS zone is served instead of it */
  if (qclass == 3 && cfg) {
    bool at_apex = false;
    int zi = chaos_zone_of(current_qname_lc, &at_apex);
    ch_zone_here = zi >= 0 && db_entry && domain_names_match_ci(db_entry->domain, k_chaos_apex[zi]);
    if (zi >= 0 && !ch_zone_here) {
      if (!zone_query_permitted(cfg, NULL, NULL, client_ip)) {
        add_ede(&edns, send_ede, 18, "Query refused due to access control");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
      }
      if (!is_tcp && qtype == 252) {
        /* an AXFR over UDP of a built-in zone: FORMERR (RFC 5936 §4.2), as BIND answers it for the zones of its _bind view */
        xfr_log_denied(client_ip, qe_client_port(), current_qname, qclass, 252, XD_UDP_AXFR, 0);
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
      }
      if (is_badcookie) return build_badcookie_response(res, max_res_len, (uint16_t)q_offset, &edns, ext_rcode_out, is_tcp, cfg);
      if (qtype == 255 && !is_tcp && !server_cookie_ok) return build_any_udp_tc_response(res, max_res_len, (uint16_t)q_offset, &edns, cfg);   /* RFC 8482 §4.4 */
      return chaos_build_response(cfg, res, body_max_len, max_res_len, q_offset, zi, at_apex, qtype, &edns, is_tcp, ext_rcode_out, cfg);
    }
  }
  /* Every other question in class CH: all the zones of this server are of class IN (the "_bind" view of BIND is the only one in class CH and
   * holds only the built-in zones), so there is no zone for it.  BIND finds no zone for the name in a CH view and does not recurse: REFUSED,
   * AA=0 (RFC 1035 §4.1.1), with EDE 20 Not Authoritative (RFC 8914 §4.21).  It used to be looked up in the IN zone that holds the name and
   * answered NOERROR / NXDOMAIN with AA=1, or relayed to a forwarder. */
  if (qclass == 3 && !ch_zone_here && db_entry && current_zone && current_zone->image) {
    /* a zone of class CH (its apex records are in class CH) is looked up like any other */
    const zone_image_t *cimg = current_zone->image;
    uint32_t apex_id = zone_image_find_name(cimg, db_entry->domain);
    if (apex_id != ZONE_IMAGE_NONE) {
      const zone_image_name_t *cn = &zone_image_names(cimg)[apex_id];
      uint32_t ck = cn->first_rr, cend = ck + (cn->rr_count_flags & ZONE_IMAGE_NAME_COUNT_MASK);
      for (; ck < cend; ck++)
        if (zone_image_rrs(cimg)[ck].class_val == 3) { ch_zone_here = true; break; }
    }
  }
  /* 0.7: this server's own cookie policy, once for every answer that follows (RFC 7873 §5.2.3 / §5.2.4: BADCOOKIE over UDP to an invalid
   * server cookie, and to a client cookie alone with require-server-cookie; AA=0, a fresh server cookie, nothing else).  It comes before
   * the zone's own answer, as BIND makes the check in ns__query_start() before the zone is looked up, and the client gets the cookie to ask
   * again with: then the REFUSED (a name in no zone, a class without a zone, a zone not served to it), the SERVFAIL (an empty zone), the
   * program and forward zones (their transfer refusals too) and the authoritative answers.  A query refused here never reaches a
   * program zone's plugin or a forward zone's forwarders (they used to get it whatever the cookie was; over TCP it is answered, §5.2.3:
   * TCP authenticates the source, and a forward zone's reply carries a fresh server cookie, fwd_reply()).  The REFUSED / SERVFAIL paths
   * used to come first and put BADCOOKIE's upper RCODE bits (ext_rcode_out, RFC 6891 §6.1.3) on their own RCODE: wire RCODE 21 / 18.
   * (Only a built-in CHAOS zone is answered first, after its ACL and the UDP AXFR FORMERR, above.)  Below this, every OPT RR carries
   * extended RCODE 0. */
  if (is_badcookie) return build_badcookie_response(res, max_res_len, (uint16_t)q_offset, &edns, ext_rcode_out, is_tcp, cfg);
  /* 0.7: ANY over UDP without a valid server cookie: empty, TC=1 (RFC 8482 §4.4, build_any_udp_tc_response()), after BADCOOKIE as in BIND, before
   * every answer this server makes itself (a class or a name without a zone, the response cache, minimal-any).  A forward or program zone
   * relays it as before: the forwarder's or the plugin's answer is the client's (qe_relayed_zone()). */
  if (qtype == 255 && !is_tcp && !server_cookie_ok && !qe_relayed_zone(zone_cfg_any))
    return build_any_udp_tc_response(res, max_res_len, (uint16_t)q_offset, &edns, cfg);
  if (qclass == 3 && !ch_zone_here) {
    add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
  }
  /* The zone's expiry, after the cookie answers above: ns__query_start() of BIND 9.20 sends BADCOOKIE (and, from the next 9.20, TC=1 to ANY over UDP)
   * before the zone is looked up, so an expired zone is not a SERVFAIL to a client that does not get its data yet. */
    bool stale_ede_added = false;   /* the routed zone is expired and serves stale: EDE 3 is on the answer (a zone the chain leads into does not add a second one) */
    if (db_entry) {
        time_t deadline = zone_expire_deadline(db_entry);
        const time_t qnow = deadline > 0 ? time(NULL) : 0;
        if (deadline > 0 && qnow > deadline) {
            /* 0.7 (secondary store D9): serve-stale answers with the data (RFC 8767 §4) until secondary-stale-max, when set, has passed after the deadline (RFC 8767 §5: a bounded
             * stale period); then SERVFAIL + EDE 24 as without serve-stale.  (Only an expired zone gets here: the lookup of the limit is not on the path of a live zone.) */
            bool serve_stale = zone_expired_serves_stale(cfg_for_ede, zone_cfg_any, zone_vname(db_entry), deadline, qnow);
            if (serve_stale) atomic_fetch_add_explicit(&g_secondary_stale_answers, 1, memory_order_relaxed);
            if (!serve_stale) {
                /* R-18: 期限切れのゾーンは答えられない。RFC 8914 §4.25 (24 Invalid Data) が
                 * 「最新のゾーンが古すぎる、または期限切れ」を例に挙げる。EDE 3 (§4.4) は古いデータで
                 * 答えたときのもので、下の serve-stale の経路だけで使う。 */
                add_ede(&edns, send_ede, 24, "Zone expired (SOA EXPIRE exceeded)");
                return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 2, 0, 1, &edns, is_tcp, cfg);
            } else {
                add_ede(&edns, send_ede, 3, "Stale Answer (Zone EXPIRED)");
                stale_ede_added = true;
            }
        }
    }
  if (db_entry && view) {
    const zone_config_t *zcfg = zone_cfg_any;
    const bool fwd_zone = zcfg && zcfg->type && dns_ascii_case_eq(zcfg->type, "forward");
    const bool prog_zone = zcfg && zcfg->type && dns_ascii_case_eq(zcfg->type, "program");
    if ((qtype == 252 || qtype == 251) && (fwd_zone || prog_zone)) {
      /* A transfer question for a program or forward zone: the TCP dispatch (dns_server_core.c) leaves these zones to this path, so the checks it makes
       * on the request are made here, before anything is relayed.  A QCLASS other than IN has no zone (RFC 5936 §2.1.2, RFC 1995 §3), and a forward
       * zone has no data to transfer: this server is not authoritative for either, so REFUSED, AA=0, EDE 20 Not Authoritative (RFC 8914 §4.21), as the
       * TCP dispatch and the UDP IXFR answer a zone that is not ours, before the shape of the request is looked at (BIND refuses a forward zone's
       * transfer as a non-authoritative zone; a forward zone's transfer used to be relayed to the forwarders over UDP).  For a program zone a request
       * that is not shaped like a transfer request is a FORMERR (RFC 5936 §2.1, RFC 1995 §3, xfr_request_shape()); a good one goes to the plugin. */
      if (qclass != 1 || fwd_zone) {
        xfr_log_denied(client_ip, qe_client_port(), current_qname, qclass, qtype, XD_NOZONE, 0);
        add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
      }
      if (!is_tcp && qtype == 252) {
        xfr_log_denied(client_ip, qe_client_port(), db_entry->domain, 1, 252, XD_UDP_AXFR, 0);
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
      }
      const xfr_shape_t shape = xfr_request_shape(req, req_len, NULL, NULL, NULL);
      if (shape != XFR_SHAPE_OK) {
        xfr_log_denied(client_ip, qe_client_port(), db_entry->domain, 1, qtype, XD_BAD_REQUEST, (uint32_t)shape);
        return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
      }
    }
    if (prog_zone) {
      const rate_limit_config_t *rrl = qe_rate_limit(cfg, zcfg, view);
      if (!is_tcp && rrl && rrl->configured && rrl->early_drop) {
        struct sockaddr_storage ss;
        if (resolve_ip_port_to_sockaddr(client_ip, 0, &ss) > 0) {
          /* D-05: 応答を作る前なので、この名前・型への NOERROR のバケット (と all-per-second) を見る */
          rrl_key_t key = { .cls = RRL_RESP_NOERROR, .name = qname, .qtype = qtype, .qclass = qclass, .scope = t_query_rrl_info.scope };
          if (rrl_key_exhausted(&ss, &key, rrl)) {
            return 0; // スクリプトを叩かずにドロップ
          }
        }
      }
      int plugin_result_len = dispatch_to_program_zone(
          view->name, zcfg->domain, req, req_len, res, max_res_len,
          res_cap != 0 ? res_cap : max_res_len, client_ip, is_tcp);
      plugin_result_len = add_opt_to_bare_passthrough(res, max_res_len, plugin_result_len,
                                                            &edns, is_tcp, cfg);

      // programゾーンも他ゾーンと同じRRL設定(out_rrl_cfgは関数冒頭で既に
      // このゾーン用に正しくセット済み)でレート制限を受けさせる。
      // *out_rrl_cfg = NULL による無効化は絶対に行わないこと
      // (スプーフィングされたUDPクエリでプラグイン呼び出しを無制限に
      //  誘発できてしまい、RRLの存在意義そのものが破られる)。
      return plugin_result_len;
    }
    if (fwd_zone) {
      int fwd_len = dispatch_forward_zone_ck(zcfg, req, req_len, res, max_res_len, &edns);
      return add_opt_to_bare_passthrough(res, max_res_len, fwd_len, &edns, is_tcp, cfg);
    }
  }

  res[6] = 0; res[7] = 0;
  res[8] = 0; res[9] = 0;
  res[10] = 0; res[11] = 0;

  if (!current_zone && not_ready_zone && not_ready_zone->refused) goto no_data;
  if (!current_zone) {
    /* 0.8 K6 (Q1, user 2026-12-19): without the zone store, while the database is starting, a name that no zone covers may be one that the loader has not sent yet: an ordinary query is not answered, as for a zone whose
     * data is being loaded (the default; counted), or SERVFAIL + EDE 14 with `not-ready-answer servfail`.  Only an IN query, in a view that takes zones from the database and has not had its first load yet (db_start_gate_silent()); zone transfers, UPDATE and the other opcodes keep their answers.
     * After the start it is REFUSED as before.  One relaxed load, on the branch of a name with no zone only. */
    if (__builtin_expect(atomic_load_explicit(&g_db_start_gate, memory_order_relaxed), 0) && view && !view->db_none && opcode == 0 && qclass == 1 && qtype != 251 && qtype != 252 && db_start_gate_silent(view->name)) {
      if (!(cfg && cfg->not_ready_answer == NOT_READY_SERVFAIL)) {
        atomic_fetch_add_explicit(&g_not_ready_dropped_total, 1, memory_order_relaxed);
        return DNS_NR_DROP;
      }
      return build_not_ready_response(req, req_len, res, max_res_len, is_tcp, cfg, &edns);
    }
    res[2] &= ~0x04; // R-06: 権威を持たない名前への REFUSED は AA=0 (RFC 1035 §4.1.1)
    res[3] = (res[3] & 0xF0) | 5;
    if (!view) {
      add_ede(&edns, send_ede, 18, "Query refused due to access control (no view matched)");
    } else {
      add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
    }
    uint16_t offset = q_offset;
    uint16_t arcount = 0;
    if (edns.present) {
      assemble_edns_opt(res, max_res_len, &offset, &arcount, &edns, 0, is_tcp, cfg);
      res[10] = (uint8_t)(arcount >> 8);
      res[11] = (uint8_t)(arcount & 0xFF);
    }
    return offset;
  }

  /* (rcache_ok: the zone has data and its SOA is for everybody, build_zone_response_cache(): a hit does not touch the image) */
  const bool plain_zone = current_zone->rcache_ok;
  if (!plain_zone && (!current_zone->image || current_zone->image->n_rrs == 0)) {
    /* 0.7 W6: a secondary that has not loaded yet (its first transfer, or the restore of its stored copy, has not come: no version with data) is data being loaded: an ordinary query
     * gets what options { not-ready-answer } says, nothing (the default, counted) or the SERVFAIL + EDE 14 below.  Any other zone without data (a zone file that failed to load) is
     * SERVFAIL as before.  Read only on this branch. */
    if (db_entry && db_entry->is_secondary && opcode == 0 && qtype != 251 && qtype != 252 && !(cfg && cfg->not_ready_answer == NOT_READY_SERVFAIL)) {
      atomic_fetch_add_explicit(&g_not_ready_dropped_total, 1, memory_order_relaxed);
      return DNS_NR_DROP;
    }
  no_data:
    res[2] &= ~0x04; // R-27: データを持たないので AA=0
    res[3] = (res[3] & 0xF0) | 2; // SERVFAIL
    add_ede(&edns, send_ede, 14, "Zone not ready (empty)");
    uint16_t offset = q_offset;
    uint16_t arcount = 0;
    if (edns.present) {
      assemble_edns_opt(res, max_res_len, &offset, &arcount, &edns, 0, is_tcp, cfg);
      res[10] = (uint8_t)(arcount >> 8);
      res[11] = (uint8_t)(arcount & 0xFF);
    }
    return offset;
  }

  const zone_config_t *zcfg = zone_cfg_any;
  bool ecs_trusted = (cfg && cfg->ecs_enable && edns.has_ecs && client_ip &&
                      is_ecs_trusted_resolver(current_zone->image, cfg, zcfg, client_ip));

  /* B8t-1: a zone whose SOA RRs are restricted (tinydns location / time stamp, $LOCATION / $ECS-SUBNET tag) is served only to the
   * clients that see one of them. For the others it is a zone that is not served to them: REFUSED, AA=0, EDE 18 Prohibited
   * (RFC 1035 §4.1.1, RFC 8914 §4.19), as BIND 9.20 answers a client the zone is not served to (no matching view, allow-query
   * denial). The closest zone decides: there is no fall back to a parent zone's answer. tinydns differs (tdlookup.c: a
   * referral without AA, or no answer at all); documented in docs/karidns.md. */
  /* B8t-2: a SOA (or IXFR) question that carries the KariDNS extension option for this zone (a KariDNS secondary checking the serial)
   * is answered with the reference SOA, whatever location, tag or time the requester has: a secondary outside every SOA's location
   * must still be able to refresh.  The SOA of a zone is public data; the option adds nothing a plain query could not learn from a
   * client the zone is served to. */
  const bool ref_soa_ask = db_entry && (qtype == 6 || qtype == 251) && qclass == 1 && edns.has_karidns_ext &&
                           KARIDNS_EXT_VERSION_OK(edns.karidns_ext_version) &&
                           edns.karidns_ext_hash == calc_fnv1a_str(db_entry->domain) &&
                           domain_names_match_ci(current_qname_lc, db_entry->domain);

  if (!plain_zone && (current_zone->image->flags & ZONE_IMAGE_F_SOA_ATTR) && db_entry && !ref_soa_ask) {
    zone_image_view_t cv;
    uint8_t cv_scope;
    zone_client_view(current_zone->image, cfg, zcfg, client_ip, ecs_trusted, edns.ecs_addr, edns.ecs_family, &cv, &cv_scope);
    if (zone_image_visible_soa(current_zone->image, &cv, NULL) == ZONE_IMAGE_NONE) {
      res[2] &= ~0x04;
      res[3] = (res[3] & 0xF0) | 5;
      add_ede(&edns, send_ede, 18, "Query refused: the zone is not served to this client");
      uint16_t roff = q_offset;
      uint16_t rar = 0;
      if (edns.present) {
        assemble_edns_opt(res, max_res_len, &roff, &rar, &edns, 0, is_tcp, cfg);
        res[10] = (uint8_t)(rar >> 8);
        res[11] = (uint8_t)(rar & 0xFF);
      }
      return roff;
    }
  }

  /* RFC 7314 §3: 権威を持つゾーンへの EXPIRE 付き問い合わせには、SOA EXPIRE (プライマリ)
   * または expire タイマーの残り (セカンダリ) を返す。権威が無い応答 (上の REFUSED) には
   * 付けない (§3.3)。値は本体に依存しないので wire キャッシュのヒット時も同じく付く。 */
  if (edns.present && edns.has_expire_query && db_entry) {   /* (a BADCOOKIE was answered above, without it) */
    edns.send_expire = true;
    edns.send_expire_value = zone_expire_option_value(db_entry, time(NULL));
  }

  uint16_t offset = q_offset, ancount = 0, nscount = 0, arcount = 0;

  // UDP IXFR (RFC 1995 §4.2):
  // If client's SOA serial matches server's current serial (up-to-date), send single SOA response (NOERROR).
  // If update is needed (or diff required), set TC=1 and send current SOA to prompt client to retry over TCP.
  if (!is_tcp && (qtype == 251 || qtype == 252)) {
    /* RFC 5936 §2.1.2 (QCLASS: "the class of the zone requested"), RFC 1995 §3: every zone here is of class IN, so an IXFR of class CH or ANY (the other
     * classes were REFUSED above) has no zone: REFUSED, AA=0, EDE 20 as for a name this server is not authoritative for (R-06), before the ACL, as the TCP
     * dispatch refuses it.  BIND: "non-authoritative zone" (xfrout.c ns_xfr_start(), the zone is looked up in the views of that class). */
    /* A transfer is of the zone whose apex is the QNAME (RFC 5936 §2.1.1, RFC 1995 §3): a name inside a zone is no zone either, as the TCP dispatch and the
     * zone that is not in memory (above) answer it; BIND looks the zone up by the exact name (ns_xfr_start(): "non-authoritative zone").  A UDP IXFR for such a
     * name used to be answered with the zone's SOA. */
    if (qclass != 1 || !domain_names_match_ci(db_entry->domain, current_qname)) {
      xfr_log_denied(client_ip, qe_client_port(), current_qname, qclass, qtype, XD_NOZONE, 0);
      add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
    }
    /* allow-transfer applies to an IXFR over UDP as well (BIND xfrout.c ns_xfr_start() checks the transfer ACL first, whatever the transport): the one SOA of a
     * zone that is up to date, or the TC answer, are not for a client that may not transfer.  It used to be answered to anybody who may ask (allow-query). */
    zone_config_t member;
    if (!udp_ixfr_allowed(cfg, zone_transfer_config(cfg, db_entry, &member), view, client_ip, tsig && tsig->status == TSIG_REQ_VALID ? tsig->key : NULL)) {
      xfr_log_denied(client_ip, qe_client_port(), db_entry->domain, 1, qtype, XD_ACL, 0);
      add_ede(&edns, send_ede, 18, "Query refused due to access control");
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 5, 0, 1, &edns, is_tcp, cfg);
    }
    /* RFC 5936 §4.2: AXFR is not carried over UDP.  FORMERR after the zone and the ACL (BIND ns_xfr_start(): "attempted AXFR over UDP"); it used to come before
     * them, so a name that is not a zone here (a forward zone, which BIND calls non-authoritative) and a client that may not transfer got it too */
    if (qtype == 252) {
      xfr_log_denied(client_ip, qe_client_port(), db_entry->domain, 1, 252, XD_UDP_AXFR, 0);
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg); // FORMERR
    }
    /* RFC 1995 §3, RFC 5936 §2.1: then the shape of the request, as on TCP (after the ACL, as BIND): a request that is not shaped like an IXFR request, with no
     * client SOA among the things that make it so, is a FORMERR */
    uint32_t client_serial = 0;
    const xfr_shape_t shape = xfr_request_shape(req, req_len, NULL, NULL, &client_serial);
    if (shape != XFR_SHAPE_OK) {
      xfr_log_denied(client_ip, qe_client_port(), db_entry->domain, 1, 251, XD_BAD_REQUEST, (uint32_t)shape);
      return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 1, 0, qs.echo, &edns, is_tcp, cfg);
    }

    const zone_image_t *zimg = current_zone->image;
    /* B8t-1: the SOA this client sees (the zone has one, checked above); the serial is the zone's, the same in all of them */
    uint32_t soa_rr = ZONE_IMAGE_NONE;
    uint32_t soa_ttl = 0;
    {
      zone_image_view_t iv;
      uint8_t iv_scope;
      zone_client_view(zimg, cfg, zcfg, client_ip, ecs_trusted, edns.ecs_addr, edns.ecs_family, &iv, &iv_scope);
      soa_rr = zone_image_visible_soa(zimg, &iv, &soa_ttl);
      if (ref_soa_ask) {
        soa_rr = zone_image_apex_soa(zimg);
        if (soa_rr != ZONE_IMAGE_NONE) soa_ttl = zone_image_rr_ttl(zimg, soa_rr);
      }
    }

    uint32_t current_serial = 0;
    zone_image_soa_t soa_nums;
    if (soa_rr != ZONE_IMAGE_NONE && zone_image_soa(zimg, soa_rr, NULL, 0, NULL, 0, &soa_nums) == 0) {
      current_serial = soa_nums.serial;
    } else {
      current_serial = atomic_load_explicit(&db_entry->serial, memory_order_relaxed);
    }

    /* R-15, RFC 1995 §2: 同じか新しい版 (RFC 1982) なら最新なので、TC を立てずに SOA 1件で答える */
    bool is_up_to_date = (client_serial == current_serial || serial_is_newer(client_serial, current_serial));
    /* provide-ixfr no does not change this answer: BIND 9.20 lib/ns/xfrout.c ns_xfr_start() answers an IXFR from a client that is up to date (and every
     * IXFR over UDP) with the one SOA before it looks at provide-ixfr.  A client that is behind is sent to TCP (TC), where send_axfr_response() gives it
     * the whole zone when provide-ixfr is no. */
    if (!is_up_to_date) {
      res[2] |= 0x02; // Set TC (Truncated) bit to prompt TCP retry
    }
    if (logev_wanted(LOGC_XFER_OUT, is_up_to_date ? 1 : LOG_LVL_INFO))
      xfr_log_udp_ixfr(client_ip, qe_client_port(), db_entry->domain, client_serial, current_serial, is_up_to_date, false);

    if (soa_rr != ZONE_IMAGE_NONE) {
      register_wire_name_for_compression(res, q_offset, DNS_HEADER_SIZE, comp_ctx);
      if (image_serialize_rr(zimg, soa_rr, res, body_max_len, &offset, comp_ctx, NULL, soa_ttl) >= 0) {
        ancount = 1;
      }
    }
    res[6] = (uint8_t)(ancount >> 8);
    res[7] = (uint8_t)(ancount & 0xFF);
    res[8] = 0; res[9] = 0;
    if (edns.present) {
      assemble_edns_opt(res, max_res_len, &offset, &arcount, &edns, 0, is_tcp, cfg);
    }
    res[10] = (uint8_t)(arcount >> 8);
    res[11] = (uint8_t)(arcount & 0xFF);
    return offset;
  }

  if (ref_soa_ask && qtype == 6 && (current_zone->image->flags & ZONE_IMAGE_F_SOA_ATTR)) {
    const zone_image_t *zimg = current_zone->image;
    uint32_t soa_rr = zone_image_apex_soa(zimg);
    if (soa_rr != ZONE_IMAGE_NONE) register_wire_name_for_compression(res, q_offset, DNS_HEADER_SIZE, comp_ctx);
    if (soa_rr != ZONE_IMAGE_NONE &&
        image_serialize_rr(zimg, soa_rr, res, body_max_len, &offset, comp_ctx, NULL, zone_image_rr_ttl(zimg, soa_rr)) >= 0)
      ancount = 1;
    res[6] = (uint8_t)(ancount >> 8);
    res[7] = (uint8_t)(ancount & 0xFF);
    res[8] = 0; res[9] = 0;
    if (edns.present) {
      assemble_edns_opt(res, max_res_len, &offset, &arcount, &edns, 0, is_tcp, cfg);
    }
    res[10] = (uint8_t)(arcount >> 8);
    res[11] = (uint8_t)(arcount & 0xFF);
    return offset;
  }

  // Pre-rendered wire-format response cache (Fast Path)
  // [策A] プレーンな標準EDNSクエリ（MQTYPEなし, ECSなし等）のみ安全にキャッシュを適用し、
  // MQTYPE、ECS等の動的機能は通常パスへフォールバックさせる。DO は鍵に入る (rc_do)。
  // DNS Cookie (RFC 7873 / RFC 9018) は応答本体に影響しないのでキャッシュを使う。Server Cookie は
  // 上で検証・生成済みで、ヒット時も assemble_edns_opt() がクエリごとに OPT へ付ける
  // (body_max_len は Cookie 分を差し引き済み)。BADCOOKIE と不正な Cookie は通常パスで処理する。
  bool edns_safe_for_cache = (!edns.present) ||
      (edns.version == 0 &&
       !edns.compact_answers_ok &&
       !edns.has_mqtype_query &&
       !edns.has_ecs &&
       !edns.has_nsid_query &&
       !edns.has_keepalive_query &&
       !edns.has_karidns_ext &&
       edns.ede_count == 0 &&
       !edns.has_malformed_cookie);

  /* 共有の応答キャッシュ (response_cache_init)。鍵の版 (rc_gen、rc_tag の中) は名前解決の前に読む:
   * 解決中に版が上がっても、古い版の鍵で入れた応答は二度と引かれない。 */
  /* minimal-responses of the client's view (lib/ns/query.c: client->view->minimalresponses), else options'; no-auth-recursive is no-auth for a
   * query with RD set and no for the others (ns_query_start()), so mr_mode is what the body is built with */
  int mr_mode = query_minimal_mode(cfg_for_ede, view, req);
  /* A zone shared with in-view, reached through a view that does not own it, and with NS / MX / SRV targets (current_zone->glue): the sibling
   * zones whose addresses go into the Additional section are looked up in the CLIENT's view (append_glue_records() 3., as BIND's query_getzonedb()
   * uses client->view), while the version, and so the cache entries and the sibling tracking of zone_glue_track_build(), belong to the owner view.
   * What this view's siblings would give is not in the key and nothing bumps the version when they change, so such answers are neither looked up
   * in nor stored into the cache (an entry stored for the owner view's clients would also lack, or carry, the other view's glue). */
  bool rc_view_dependent = current_zone && current_zone->glue && db_entry && view && !view_owns_entry(view, db_entry);
  uint64_t rc_tag = 0;
  bool rc_do = false;
  if (g_rcache && edns_safe_for_cache && opcode == 0 && qdcount == 1 && qclass == 1 && !rc_view_dependent &&
      current_zone && current_zone->rcache_ok && max_res_len >= 512 && q_offset < body_max_len) {
    const uint64_t rc_gen = zone_arena_data_generation(current_zone);
    rc_do = edns.present && edns.dnssec_ok && current_zone->rcache_do;
    /* The key has no view in it: the cache is shared by every view (a zone that two views share, in-view, has one set of entries) and the
     * client's ACLs were checked above, so a hit is only ever served to a client that may ask.  What can make the same question to the same zone
     * data answer differently is the response variant: here the minimal-responses mode the client's view and its RD bit select (the high bits of
     * the class slot, which is 1 here), and the DO bit where it changes the answers of the zone (these have sets of their own, too).  Two views with the same mode share entries; the generation of the configuration covers every other
     * setting. */
    const bool rc_de = __builtin_expect(edns.delegation_ext, 0) && (current_zone->image->flags & ZONE_IMAGE_F_DELEG);   /* (no other zone answers a query with DE from what is stored otherwise than one without) */
    rc_tag = rcache_tag(current_qname_lc, qtype, (uint16_t)(qclass | (mr_mode << 12) | (rc_do ? 0x800 : 0) | (rc_de ? 0x400 : 0)), rc_gen, cfg ? cfg->generation : 0);
    uint16_t c_an, c_ns, c_ar;
    unsigned c_marks;
    int blen = rcache_lookup(rc_tag, rc_do, qtype, res + q_offset, body_max_len - q_offset, &c_an, &c_ns, &c_ar, &c_marks);
    if (blen > 0 && (__builtin_expect(!(c_marks & RCACHE_M_CHAIN), 1) || rcache_chain_same(cfg, view, db_entry, qtype, res, q_offset, q_offset + (size_t)blen, c_an))) {
      /* review query_engine [5]: an answer from a wildcard is counted by RRL under "*.<zone>" (D-05), also from the cache */
      t_query_rrl_info.wildcard = (c_marks & RCACHE_M_WILDCARD) != 0;
      uint16_t body_offset = (uint16_t)(q_offset + blen);
      uint16_t arcount = c_ar;
      res[2] |= 0x04; /* 入れるのは AA の応答だけ */
      if (edns.present) {
        assemble_edns_opt(res, max_res_len, &body_offset, &arcount, &edns, 0, is_tcp, cfg);
      }
      res[6] = (uint8_t)(c_an >> 8);
      res[7] = (uint8_t)(c_an & 0xFF);
      res[8] = (uint8_t)(c_ns >> 8);
      res[9] = (uint8_t)(c_ns & 0xFF);
      res[10] = (uint8_t)(arcount >> 8);
      res[11] = (uint8_t)(arcount & 0xFF);
      if (db_entry) ZONE_OBS_ADD(db_entry, wirecache_hits, 1);
      return body_offset;
    }
    if (db_entry) ZONE_OBS_ADD(db_entry, wirecache_misses, 1);
  }
  register_wire_name_for_compression(res, q_offset, DNS_HEADER_SIZE, comp_ctx);   /* (no cached body: the answer is built with compression from here on, and a lookup that was not made, a client that cannot be served from the cache, comes here too) */

  uint16_t qtypes[17];
  int num_qtypes = 1;
  qtypes[0] = qtype;

  if (edns.has_mqtype_query) {
    /* (the list was checked with the message above, RFC 10029 §3.3: here the first max-mqtypes QTx are taken, §4) */
    const int limit = (cfg_for_ede && cfg_for_ede->max_mqtypes > 0) ? cfg_for_ede->max_mqtypes : 4;
    for (size_t i = 0; i < edns.mqtype_wire_count && num_qtypes <= limit; i++)
      qtypes[num_qtypes++] = (uint16_t)((req[edns.mqtype_wire_off + 2 * i] << 8) | req[edns.mqtype_wire_off + 2 * i + 1]);
    edns.mqtype_count = num_qtypes - 1;
    for (int i = 0; i < edns.mqtype_count; i++) edns.mqtypes[i] = qtypes[i+1];
  }

  uint32_t qtx_included = 0;
  t_resolve_crossed_zone = false;
  t_resolve_additional_cut = false;
  t_resolve_sibling_glue = false;
  t_resolve_alias_expanded = false;
  t_resolve_chained = false;
  t_resolve_matched = false;
  t_resolve_dname = false;
  t_resolve_wildcard = false;
  t_resolve_referral = false;
  t_resolve_alias_failed = false;
  t_resolve_xzone_expired = false;
  t_resolve_xzone_nodata = false;
  t_resolve_xzone_stale = false;
  t_resolve_deleg_only = false;
  t_resolve_de = edns.delegation_ext;
  int minimal_mode = mr_mode;   /* minimal-responses of the client's view, no-auth-recursive resolved by the RD bit (above) */
  resolve_name(current_qname, qclass, qtypes, num_qtypes, &db_entry, &current_zone, res, body_max_len,
               &offset, comp_ctx, &ancount, &nscount, &arcount,
               minimal_mode,
               cfg_for_ede ? (int)cfg_for_ede->minimal_any : MINIMAL_ANY_NO,
               cfg_for_ede ? cfg_for_ede->minimal_any_ttl : 86400,
               edns.dnssec_ok, view, &qtx_included, client_ip,
               cfg, ecs_trusted, edns.has_ecs ? edns.ecs_addr : NULL, edns.ecs_family,
               edns.ecs_source_prefix,
               &edns.ecs_scope_prefix);
  t_resolve_de = false;
  if (t_resolve_deleg_only) add_ede(&edns, send_ede, DNS_EDE_NEW_DELEGATION_ONLY, "delegated with DELEG only");
  if (t_resolve_alias_failed && (res[3] & 0x0F) == 2) add_ede(&edns, send_ede, 22, "ALIAS target could not be resolved");   // 22: No Reachable Authority (RFC 8914)
  if ((t_resolve_xzone_expired || t_resolve_xzone_nodata) && (req[2] & 0x01)) {
    /* a chain into a zone of the view that has expired and does not serve stale, asked with RD=1: BIND 9.20.31 chases the chain into the zone and answers SERVFAIL
     * (measured: with recursion yes and with recursion no, no EDE; the same for the zone asked directly).  As for the routed zone (above): SERVFAIL with EDE 24 and
     * nothing else, so no EDE 3 and no count of a stale answer of the routed zone that the answer does not carry (R3 review L-1).  A query with RD=0 (a resolver
     * asking an authoritative server) gets the chain up to the expired zone instead (BIND does not chase it: NOERROR, no EDE, measured), so a live CNAME of this
     * zone is not hidden by the expiry of another zone (RFC 1034 §4.3.2 step 3a: the resolver follows it).
     * The same for a chain into a zone without data (BIND 9.20.32, measured), with the EDE that the zone gives when it is asked directly. */
    if (stale_ede_added) atomic_fetch_sub_explicit(&g_secondary_stale_answers, 1, memory_order_relaxed);
    edns.ede_count = 0;
    if (t_resolve_xzone_nodata) add_ede(&edns, send_ede, 14, "Zone not ready (empty)");
    else add_ede(&edns, send_ede, 24, "Zone expired (SOA EXPIRE exceeded)");
    return dns_build_error_response_qs(&qs, req, req_len, res, max_res_len, 2, 0, 1, &edns, is_tcp, cfg);
  }
  /* data of a stale sibling zone that is in the answer (a chain, glue): EDE 3, once */
  if (t_resolve_xzone_stale && !stale_ede_added) {
    atomic_fetch_add_explicit(&g_secondary_stale_answers, 1, memory_order_relaxed);
    add_ede(&edns, send_ede, 3, "Stale Answer (Zone EXPIRED)");
  }

  if (edns.has_mqtype_query) {
    if (res[2] & 0x02) {
      edns.mqtype_count = 0;
    } else {
      int new_count = 0;
      for (int i = 1; i < num_qtypes; i++) {
        if (qtx_included & (1 << i)) {
          edns.mqtypes[new_count++] = qtypes[i];
        }
      }
      edns.mqtype_count = new_count;
    }
  }

  /* 応答キャッシュに入れる: NOERROR、AA、TC なしで answer があり、EDE の付かない応答
   * (UDP の 512 オクテットに入る大きさに限る。DO で変わる応答は RCACHE_BODY_MAX まで: rcache_do_stored())。別のゾーンへ移った応答と、Additional を打ち切った応答、兄弟ゾーンのグルーを使った応答 (C1) は入れない */
  if (rc_tag && !t_resolve_crossed_zone && !t_resolve_additional_cut && !t_resolve_sibling_glue && !t_resolve_alias_expanded && !t_resolve_referral && (res[3] & 0x0F) == 0 && (res[2] & 0x04) && !(res[2] & 0x02) && ancount > 0 &&
      edns.ede_count == 0 && offset > q_offset && !dns_type_is_delegation(qtype) && (rc_do ? rcache_do_stored(qtype) : offset <= UDP_DEFAULT_MAX_RES_LEN)) {
#ifdef KARIDNS_UNIT_TEST
    if (g_rcache_test_resolved) g_rcache_test_resolved();
#endif
    rcache_store(rc_tag, rc_do, qtype, res + q_offset, (size_t)(offset - q_offset), ancount, nscount, arcount,
                 (t_query_rrl_info.wildcard ? RCACHE_M_WILDCARD : 0u) | (t_resolve_chained ? RCACHE_M_CHAIN : 0u));
  }

  if (edns.present) {
    assemble_edns_opt(res, max_res_len, &offset, &arcount, &edns, 0, is_tcp, cfg);
  }

  res[6] = (uint8_t)(ancount >> 8);
  res[7] = (uint8_t)(ancount & 0xFF);
  res[8] = (uint8_t)(nscount >> 8);
  res[9] = (uint8_t)(nscount & 0xFF);
  res[10] = (uint8_t)(arcount >> 8);
  res[11] = (uint8_t)(arcount & 0xFF);
  return offset;
}

STATIC_TEST void record_observatory_response(zone_db_entry_t *entry, uint8_t rcode, uint16_t ancount) {
    if (!entry) return;
    if (rcode == 0) {
        if (ancount == 0) {
            zone_ctr_inc(entry, ZCTR_NODATA);
        } else {
            zone_ctr_inc(entry, ZCTR_NOERROR);
        }
    } else if (rcode == 3) {
        zone_ctr_inc(entry, ZCTR_NXDOMAIN);
    } else if (rcode == 2) {
        zone_ctr_inc(entry, ZCTR_SERVFAIL);
    } else if (rcode == 5) {
        zone_ctr_inc(entry, ZCTR_REFUSED);
    }
}

int process_dns_query(const uint8_t *req, size_t req_len, uint8_t *res,
                      size_t max_res_len, const char *qname, uint16_t qtype,
                      const char *client_ip, compress_ctx_t *comp_ctx,
                      bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                      zone_db_snapshot_t *snap) {
  return process_dns_query_cap(req, req_len, res, max_res_len, 0, qname, qtype, client_ip, comp_ctx,
                               is_tcp, out_rrl_cfg, snap);
}

int process_dns_query_cap(const uint8_t *req, size_t req_len, uint8_t *res,
                          size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                          const char *client_ip, compress_ctx_t *comp_ctx,
                          bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                          zone_db_snapshot_t *snap) {
  return process_dns_query_cap_routed(req, req_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx,
                                      is_tcp, out_rrl_cfg, snap, NULL);
}

int process_dns_query_cap_routed(const uint8_t *req, size_t req_len, uint8_t *res,
                                 size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype,
                                 const char *client_ip, compress_ctx_t *comp_ctx,
                                 bool is_tcp, const rate_limit_config_t **out_rrl_cfg,
                                 zone_db_snapshot_t *snap, const query_route_t *route) {
  server_config_t *cfg = snapshot_config(snap);
  zone_db_entry_t *matched_entry = NULL;
  int ret = process_dns_query_impl_cap_routed(req, req_len, res, max_res_len, res_cap, qname, qtype,
                                              client_ip, comp_ctx, is_tcp, out_rrl_cfg, snap, cfg, &matched_entry,
                                              route, NULL);
  release_config_snapshot(cfg);
  if (ret >= DNS_HEADER_SIZE) {
    if (matched_entry) {
      uint8_t rcode = res[3] & 0x0F;
      uint16_t ancount = ((uint16_t)res[6] << 8) | (uint16_t)res[7];
      record_observatory_response(matched_entry, rcode, ancount);
    }
    /* the server-wide counters (karictl stats, the alerts of options { }): one add in this thread's own cache line */
    server_response_count(res[3] & 0x0F, is_tcp, matched_entry != NULL);
  }
  return ret;
}

int process_dns_update_again(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype, const char *client_ip,
                             compress_ctx_t *comp_ctx, bool is_tcp, const rate_limit_config_t **out_rrl_cfg, zone_db_snapshot_t *snap, zone_db_entry_t **entry, bool can_wait) {
  *entry = NULL;
  if (!snap || req_len < DNS_HEADER_SIZE) return 0;
  server_config_t *cfg = snapshot_config(snap);
  tsig_request_t tsig;
  query_route_t route;
  zref_t pel;
  const zref_t *not_ready = NULL;
  qe_own_route(snap, cfg, req, req_len, qname, qtype, client_ip, &route, &tsig, &pel, &not_ready);
  if (not_ready && can_wait && !not_ready->refused) {               /* (it has been asked for) */
    release_config_snapshot(cfg);
    return DNS_UPDATE_NO_ZONE;
  }
  if (route.entry && !update_is_not_here() && update_zone_is_held(route.entry)) {      /* (nothing is said and nothing counted: it comes again soon) */
    release_config_snapshot(cfg);
    return DNS_UPDATE_HELD;
  }
  update_judged_by(cfg);
  const int ret = process_dns_query_impl_cap_routed(req, req_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx, is_tcp, out_rrl_cfg, snap, cfg, NULL, &route, not_ready);
  release_config_snapshot(cfg);
  const update_again_t again = update_again();
  if (again == UPDATE_ASIDE) return DNS_UPDATE_HELD;
  if (again == UPDATE_AGAIN && can_wait) return DNS_UPDATE_NO_ZONE;       /* (nothing was done: again, by the new rules) */
  *entry = route.entry;
  if (ret >= DNS_HEADER_SIZE) {
    record_observatory_response(route.entry, res[3] & 0x0F, 0);
    server_response_count(res[3] & 0x0F, is_tcp, route.entry != NULL);
  }
  return ret;
}

/* D1a: the answer of the worker for a query whose zone is in the directory and not in memory, when it cannot wait for it: the same view, ACL,
 * TSIG (RFC 8945 5.3) and rate limit handling as an answer from a zone, with SERVFAIL + EDE 14 as the content (route as for
 * process_dns_query_cap_routed(); elem: the directory element of the zone).
 * probe: the worker asks whether the query may be parked.  A query that the zone's allow-query (the full chain of the normal path: the zone's
 * own statement, the view's, options', allow-query-on, a TSIG key) refuses gets REFUSED + EDE 18 exactly as for a zone in memory, and so does
 * every other answer that is final (a malformed request, a TSIG error: FORMERR, NOTAUTH); the return value is that answer's length, and the
 * query neither parks nor asks for the zone.  DNS_NR_PERMITTED is returned (nothing written) for a query that may wait for the zone. */
int process_dns_not_ready_routed(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname,
                                 uint16_t qtype, const char *client_ip, compress_ctx_t *comp_ctx, bool is_tcp,
                                 const rate_limit_config_t **out_rrl_cfg, zone_db_snapshot_t *snap, const query_route_t *route,
                                 const zref_t *elem, bool probe) {
  server_config_t *cfg = snapshot_config(snap);
  zone_db_entry_t *matched_entry = NULL;
  t_nr_probe = probe;
  int ret = process_dns_query_impl_cap_routed(req, req_len, res, max_res_len, res_cap, qname, qtype, client_ip, comp_ctx, is_tcp, out_rrl_cfg,
                                              snap, cfg, &matched_entry, route, elem);
  t_nr_probe = false;
  release_config_snapshot(cfg);
  return ret;
}

/* dnstap Message.query_zone (field 11) を埋める (O-03)。dnstap の送信スレッドが送る直前に
 * dnstap_set_zone_filler() 経由で呼ぶ (クエリの経路では呼ばない)。 */
void dnstap_fill_query_zone(dnstap_event_meta_t *meta, const uint8_t *wire, size_t wire_len) {
    meta->query_zone_len = 0;
    if (wire_len <= DNS_HEADER_SIZE || ((wire[4] << 8) | wire[5]) == 0) return;
    char qname[DNS_NAME_TEXT_SIZE];
    uint16_t qtype = 0, qclass = 0;
    size_t qend = 0;
    if (!parse_query_question_fast(wire, wire_len, qname, sizeof(qname), &qtype, &qclass, &qend)) return;
    char client_ip[IP_TEXT_SIZE];
    (void)client_ip_text(&meta->client_addr, client_ip);   /* (no sprintf, and the view lookup gets it back without inet_pton: dns_cidr.h) */

    /* 応答を作ったときと同じく、クライアントのビューで QNAME を含む最も近いゾーンを引く。
     * 送信時点のスナップショットなので、その間にリロードがあれば新しいゾーン構成で決まる。 */
    char zone[DNS_NAME_TEXT_SIZE];
    bool found = false;
    rcu_aux_read_lock();
    zone_db_snapshot_t *snap = acquire_zone_snapshot();
    /* the view as the engine chose it, with the TSIG of a query for a view whose match-clients has a `key`; a response is matched as an unsigned
     * message (its TSIG is checked against the query's MAC, which is not at hand) */
    tsig_request_t dtsig;
    bool dtsig_done;
    server_config_t *dcfg = snapshot_config(snap);
    view_snapshot_t *view = snap ? select_view_req(snap, dcfg, client_ip, meta->has_server_addr ? &meta->server_addr : NULL, (wire[2] & 0x80) ? NULL : wire, wire_len, false, &dtsig, &dtsig_done) : NULL;
    release_config_snapshot(dcfg);
    zone_db_entry_t *entry = view ? find_zone_in_view(view, qname) : NULL;
    if (entry) {
        strlcpy(zone, entry->domain, sizeof(zone));
        found = true;
    }
    rcu_aux_read_unlock();
    if (!found) return;
    if (zone[0] == '\0' || strcmp(zone, ".") == 0) {
        meta->query_zone[0] = 0; /* ルートゾーン */
        meta->query_zone_len = 1;
        return;
    }
    long n = write_uncompressed_name(meta->query_zone, 0, sizeof(meta->query_zone), zone);
    if (n > 0) meta->query_zone_len = (uint16_t)n;
}
