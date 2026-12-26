#ifndef DNS_MSG_SERVE_H
#define DNS_MSG_SERVE_H

/*
 * dns_msg_serve.h - one message that did not come over UDP: the part that plain TCP (the workers, dns_server_core.c) and DNS over TLS (0.8 A3) share.  UDP has udp_one(), which parks and answers
 * by the same rules (src/SIBLINGS).
 *
 * A header and not a function of its own file: msg_serve() is inlined into each thread's loop with its transport as a constant.
 */

#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>

#include "dns_axfr_ixfr.h"
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_dnstap.h"
#include "dns_dynamic_update.h"
#include "dns_edns_resp.h"
#include "dns_park.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"

/* ---- what msg_serve() and udp_one() share (dns_server_core.c, explained there) ---- */
typedef struct {
  const char *hv, *name;
  bool ask, attach;
  int gate;
} park_plan_t;
park_plan_t park_plan(const park_table_t *pt, const view_snapshot_t *view, const zref_t *pel, bool woken);
void park_ask(park_table_t *pt, int widx, int32_t pi, const park_plan_t *pp, const zref_t *pel);
bool lookup_wanted(const view_snapshot_t *view, uint8_t flags_byte, uint16_t qclass);
bool lookup_name(const char *qname, uint16_t qtype, char *out, size_t cap);
void lookup_ask(park_table_t *pt, int widx, int32_t pi, bool joined);
void cold_ask(park_table_t *pt, int32_t pi, int sid, bool joined);
bool worker_attach_try_nf(const view_snapshot_t *view, const zref_t *pel, int widx, bool nf);
bool not_ready_servfail(void);
uint32_t async_zone_budget_ms(const zone_db_entry_t *e);
void submit_unanswered_log(int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, bool has_edns, bool dnssec_ok);
#ifdef KARIDNS_TEST_EVICT
void xfr_test_delay(void);
#endif
/* the wake-ups and deadlines of a thread's park table; true: there are entries that are done */
bool park_collect(park_table_t *t, int widx, uint32_t park_timeout_ms);
/* what an entry that is done says to its request (msg_state_woken()); counts what is dropped or failed */
void park_msg_done(const park_entry_t *e, msg_state_t *how);

/* ---- one message that did not come over UDP ----
 * msg_serve() is everything between a message that was read and what is sent for it: the question, the view, TSIG, the transfer checks, zones that are not in memory, logs, dnstap.  One body
 * for plain TCP (transport MSG_TCP) and DNS over TLS (MSG_TLS): transport is a compile-time constant at each call, so that neither has a branch for the other.
 * What is to be done with the connection is the value it returns.  It touches the connection itself only for plain TCP, in three places where the order counts: the zone-tcp-* options have to
 * be set before the answer or the hand-over; the events of a connection that a transfer thread takes over have to be gone before the thread starts, which gets the descriptor. */
enum { MSG_TCP = 0, MSG_TLS };

typedef enum {                       /*                                                                              DNS over TLS */
  MSG_ANSWER,                        /* the answer is in res_buf */
  MSG_ANSWER_CLOSE,                  /* the same; plain TCP closes the connection when it is out                    as MSG_ANSWER */
  MSG_DROPPED,                       /* nothing is said; the next message is read.  The caller calls msg_state_reset(st)   the same */
  MSG_PARKED,                        /* it waits for its zone, *st says how (park_msg())                            one *st for each query that waits */
  MSG_TAKEN,                         /* an asynchronous thread is to answer it: *task is filled in, the caller adds its connection and queues it.  task->update_at: an UPDATE, which waits for its turn;
                                      * res_buf has the answer that says that it was not done, *answer_len octets */
  MSG_XFER,                          /* a transfer thread runs and has the connection                               never: transfers are refused */
  MSG_CLOSE                          /* the connection is closed: malformed, no memory, or a client in blackhole */
} msg_out_t;

/* What a message needs besides itself and its client: the thread's state, and the flags of this turn's configuration */
typedef struct {
  worker_ctx_t *ctx;
  park_table_t *park;                /* NULL: no query is parked */
  uint32_t park_timeout_ms;
  uint8_t *res_buf;                  /* 65535 octets */
  compress_ctx_t *cc;
  bool qlog_enabled;
  uint32_t eff_max_qps;
  bool blackhole_on;                 /* the configuration in force has options { blackhole } */
  bool update_room;                  /* DNS over TLS: an UPDATE that has passed the checks can wait for its turn */
  _Atomic uint64_t *updates_refused; /* DNS over TLS: counts those that could not */
  int kq;                            /* plain TCP: the worker's kqueue and the connection */
  tcp_stream_ctx_t *tcp;
} msg_env_t;

#define MSG_XFR_REFUSAL_MAX 1024     /* the longest refusal of a transfer */

/* What an asynchronous thread needs to answer the message, with a copy of it (D-04: the exception from "no memory is allocated on the path of a query").  The caller adds the snapshot and the time it
 * has.  false: no memory */
static inline bool msg_task(async_io_task_t *task, const msg_peer_t *peer, const uint8_t *msg, uint16_t msg_len, const char *qname, uint16_t qtype, uint16_t qclass, int client_port,
                            const edns_info_t *edns, bool is_tls) {
  uint8_t *const heap_req = malloc(msg_len);
  if (!heap_req) return false;
  memcpy(heap_req, msg, msg_len);
  memset(task, 0, sizeof(*task));
  task->is_tcp = true;
  if (is_tls) {
    task->is_tls = true;
    task->client_fd = task->tcp_w = -1;      /* (no socket here, and no worker: 0 would be a descriptor of the Backend) */
    task->pad = edns->has_padding;
  }
  task->req_buf = heap_req;
  task->req_buf_cap = msg_len;
  task->req_len = msg_len;
  strncpy(task->client_ip, peer->client_ip, sizeof(task->client_ip) - 1);
  task->client_port = client_port;
  task->client_addr = peer->client_addr;
  task->client_len = peer->client_len;
  task->has_server_addr = peer->has_server_addr;
  if (peer->has_server_addr) task->server_addr = peer->server_addr;
  strncpy(task->qname, qname, sizeof(task->qname) - 1);
  task->qtype = qtype;
  task->qclass = qclass;
  task->has_edns = edns->present;
  task->dnssec_ok = edns->dnssec_ok;
  task->rf = task->rw = -1;                  /* (no queue to a router) */
  return true;
}

/* options { blackhole } for a connection that was there before the list was, or before the client was in it: BIND 9.20 looks at each request as well (lib/ns/client.c ns__client_request()), and closes the
 * connection.  In a read section */
static inline bool msg_blackholed(const msg_peer_t *peer) {
  const server_config_t *const c = acquire_config_snapshot();
  aml_subject_t s;
  aml_subject_from_sockaddr(&s, &peer->client_addr, NULL);
  return c && c->blackhole && aml_allows(c->blackhole, &s);
}

/* resumed: the message waited for its zone and comes back.  *answer_len: MSG_ANSWER and MSG_ANSWER_CLOSE only (> 0); *task: MSG_TAKEN only.  Always inlined: one call for each transport, once
 * per message */
static inline __attribute__((always_inline)) msg_out_t msg_serve(const msg_env_t *env, const msg_peer_t *peer, msg_state_t *st, uint8_t *msg, const uint16_t msg_len, const bool resumed,
                                                                 int *answer_len, async_io_task_t *task, const int transport) {
  worker_ctx_t *const ctx = env->ctx;
  park_table_t *const park = env->park;
  const bool park_on = park != NULL;
  const uint32_t park_timeout_ms = env->park_timeout_ms;
  uint8_t *const res_buf = env->res_buf;
  compress_ctx_t *const cc = env->cc;
  const bool qlog_enabled = env->qlog_enabled;
  const uint32_t eff_max_qps = env->eff_max_qps;
  const bool is_tls = transport == MSG_TLS;
  const uint8_t tap_proto = is_tls ? DNSTAP_PROTO_DOT : IPPROTO_TCP;
  const park_kind_t park_kind = is_tls ? PARK_TLS : PARK_TCP;

  if (msg_len < DNS_HEADER_SIZE) {
    return MSG_CLOSE;
  }

  // [RFC 1035 §4.1.1 / RFC 5452] QR=1 (レスポンスパケット) の破棄
  if (msg_len >= DNS_HEADER_SIZE && (msg[2] & 0x80) != 0) {
    rcu_reader_enter(ctx);      /* submit_response_log() reads the configuration: inside a read section, like every other caller */
    submit_response_log(LOG_ACT_DROP_MALFORMED, peer->client_ip, 0, "<response-on-query-port>", 0, 0, 0, false, false);
    rcu_reader_exit(ctx);
    return MSG_CLOSE;
  }
  if (__builtin_expect(st->drop_now, 0)) {      /* 0.7: park_service() dropped what this request waited for (counted there): it is discarded, the connection stays and the next message is read */
    return MSG_DROPPED;
  }
  char qname[DNS_NAME_TEXT_SIZE];                /* (only the first octet: as for UDP, parse_query_question_fast() ends the name with a NUL) */
  qname[0] = '\0';
  uint16_t qtype = 0;
  uint16_t qclass = 1;
  size_t question_end = DNS_HEADER_SIZE;
  if (msg_len > DNS_HEADER_SIZE) {
    parse_query_question_fast(msg, msg_len, qname, sizeof(qname),
                              &qtype, &qclass, &question_end);
  }
  /* the peer address was stored in the context when the connection was accepted: no getpeername() per query */
  const struct sockaddr_storage client_addr = peer->client_addr;
  int client_port = 0;
  if (client_addr.ss_family == AF_INET)
    client_port = ntohs(((struct sockaddr_in *)&client_addr)->sin_port);
  else if (client_addr.ss_family == AF_INET6)
    client_port =
        ntohs(((struct sockaddr_in6 *)&client_addr)->sin6_port);
  edns_info_t edns;
  edns_info_reset(&edns); /* E11: the same as in process_query_body() */
  edns.present = false;
  int edns_rc = 0;                    /* parse_edns_opt(): the transfer dispatch below answers a request whose OPT cannot be used (edns_request_opt_check()) */
  if (msg_len >= DNS_HEADER_SIZE) {
    uint16_t qd = (msg[4] << 8) | msg[5];
    uint16_t an = (msg[6] << 8) | msg[7];
    uint16_t ns = (msg[8] << 8) | msg[9];
    uint16_t ar = (msg[10] << 8) | msg[11];
    edns_rc = parse_edns_opt(msg, msg_len, qd, an, ns, ar, &edns);
    if (edns_rc == 0) {
      edns.ede_count = 0; // 反射防止
    }
  }
  bool has_edns = edns.present;
  bool dnssec_ok = edns.dnssec_ok;
  rcu_reader_enter(ctx);
  if (__builtin_expect(env->blackhole_on, 0) && !resumed && msg_blackholed(peer)) {      /* (as over UDP: nothing is said, logged or counted) */
    rcu_reader_exit(ctx);
    return MSG_CLOSE;
  }
  if (!resumed) {                     /* (a request that comes back after it was parked was counted and logged the first time) */
    atomic_fetch_add_explicit(&ctx->query_count, 1, memory_order_relaxed);
    if (qlog_enabled && !qlog_suspended(ctx, eff_max_qps)) {
        write_query_log(ctx, &peer->client_addr, peer->client_len,
                        qname, qclass, qtype, &(qlog_query_t){ msg, msg_len, question_end, peer->client_ip }, IPPROTO_TCP, eff_max_qps);
    }
    write_dnstap_event(ctx, 1 /*AUTH_QUERY*/, msg, msg_len, &peer->client_addr, peer->client_len,
                       peer->has_server_addr ? &peer->server_addr : NULL,
                       peer->has_server_addr, tap_proto);
  }

  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  server_config_t *cfg = acquire_config_snapshot();
  /* the view of the request (a view whose match-clients has a `key` is matched with the TSIG key, select_view_req()); xfr_tsig is the
   * check of the TSIG against that view's key ring when it was made, so the transfer below does not verify the MAC twice */
  tsig_request_t xfr_tsig;
  bool xfr_tsig_done;
  query_pre_t pre;                    /* C1-c / C1-d: as udp_one(): the question once, and whether a TSIG RR is possible at all */
  query_pre_fill(&pre, msg, msg_len, qname);
  const bool no_tsig = query_no_tsig(msg, msg_len, &pre.qs);
  (void)client_ip_note(&peer->client_addr);
  view_snapshot_t *xfr_view = select_view_req(snap, cfg, peer->client_ip, &peer->server_addr, msg, msg_len, no_tsig, &xfr_tsig, &xfr_tsig_done);
  const zone_config_t *zcfg = xfr_view
      ? find_zone_config_in_view(cfg, xfr_view->name, qname)
      : NULL;
  zdir_elem_t *xfr_el = NULL;         /* D1a step 7: the database zone of the transfer when its data is not in memory (the thread waits for it) */
  bool xfr_nr = false;                /* ... the zone is in the directory and its data is not in memory: a heap element (xfr_el), or a zone of the store (0.7 S3: xfr_zr) */
  zref_t xfr_zr;
  zref_clear(&xfr_zr);
  zone_config_t xfr_nr_zc;            /* ... and its settings as the directory element keeps them (the ACL levels read them) */
  zone_db_entry_t *xfr_entry = NULL;  /* the zone of the transfer when its data is in memory */
  bool xfr_recheck = false;           /* the settings of the zone that is not in memory were not known: the thread checks the zone's own allow-transfer against the real entry before it streams (H2) */
  if (xfr_view && (qtype == 252 || qtype == 251) && qclass != 1) {
    /* RFC 5936 §2.1.2 (QCLASS: "the class of the zone requested"), RFC 1995 §3: every zone of KariDNS is of class IN, so a transfer of class CH,
     * ANY or any other has no zone: it is answered as a zone this server is not authoritative for (REFUSED, AA=0, below), before the ACL and the
     * shape of the request, and nothing is read.  BIND looks the zone up in the views of the request's class and answers "non-authoritative
     * zone" (xfrout.c ns_xfr_start()) */
    zcfg = NULL;
  } else if (xfr_view && (qtype == 252 || qtype == 251)) {
    if (!is_tls) tcp_hold(env->tcp, false);     /* the answers before it leave now: the lookup may read the store's tables from the disk, and the socket may go to a transfer's thread below (only from here) */
    /* The element of the zone is looked up once and its entry loaded once (one acquire): the memory cache (D1a) takes the data of a DB zone out of
     * memory and brings it back at any moment, so the settings, the "not in memory" path and the zone that is transferred are all decided from this
     * one reading.  (They were three readings: a zone evicted between them was answered "non-authoritative zone" (REFUSED), one that came into
     * memory between them was refused as an ACL denial.)  The entry stays valid while it is used: the read section (rcu_reader_enter() above),
     * then the transfer thread's hold (xfr_entry_hold(), R11); the element stays valid with the snapshot this thread holds, which the transfer
     * thread retains until it has the entry.  The exact name: a transfer is of the zone whose apex is the QNAME (RFC 5936 §2.1.1, RFC 1995 §3),
     * never of a zone that encloses it. */
    (void)zref_find_exact(xfr_view, qname, &xfr_zr);
    xfr_entry = xfr_zr.entry;
#ifdef KARIDNS_TEST_EVICT
    xfr_test_delay();                /* TEST ONLY: the window between the reading and the decisions (run_db_park_test.sh) */
#endif
    /* a DB zone has settings of its own (dbcfg), and a secondary may have settings received from its primary (B8t-2: rxcfg,
     * the zone's own statements first): the transfer checks below read them like a configured zone's */
    if (xfr_entry && (!zcfg || xfr_entry->source == ZONE_SRC_DB || atomic_load_explicit(&zone_xr(xfr_entry)->rxcfg, memory_order_acquire))) {
      const zone_config_t *ec = zone_entry_config(cfg, xfr_entry);
      if (ec) zcfg = ec;
    } else if (!xfr_entry && !zcfg && zref_present(&xfr_zr) && !xfr_zr.busy) {
      /* a zone of the database that is in the directory without its data (memory-limit): the allow-transfer / TSIG checks below are made with the
       * settings the element kept, before anything is read for the transfer (the same order as allow-query for a parked query: a client that is
       * refused costs no fetch).  If the data comes into memory meanwhile, the transfer thread finds it there (db_ingest_xfr_await()). */
      bool seen;
      zone_ext_shared_t *nsh = zref_settings(&xfr_zr, &seen);
      memset(&xfr_nr_zc, 0, sizeof(xfr_nr_zc));
      xfr_nr_zc.domain = (char *)zref_name(&xfr_zr);
      xfr_nr_zc.ext = nsh ? &nsh->ext : NULL;
      xfr_nr_zc.db = seen ? ZONE_DB_YES : ZONE_DB_UNSEEN;
      zcfg = &xfr_nr_zc;
      xfr_el = xfr_zr.el;
      xfr_nr = true;
      /* A zone whose settings are not known here (a record that is known and has no body yet, a settings id the store has no text for, an element that has been named only) has been judged by
       * acl-ceiling alone (ZONE_DB_UNSEEN), which nothing that a zone of the database allows can pass.  Whoever is within it is checked again against the zone's own settings
       * when its entry is there, before a byte of it is sent (axfr_worker_thread()). */
      xfr_recheck = !seen;
    }
  }
  bool is_synthetic_zone = (zcfg && zcfg->type &&
                            (dns_ascii_case_eq(zcfg->type, "program") ||
                             dns_ascii_case_eq(zcfg->type, "forward")));

  /* zone-tcp-*: zcfg は QNAME がゾーン頂点と一致したときだけ見つかるので
   * (AXFR/IXFR 用)、それ以外は QNAME を含む最も近いゾーンを引き直す。
   * どのゾーンにも指定がなければ検索自体を省く。AXFR ワーカーへ渡す前に
   * 適用しておくことで、転送スレッドもこの値で送信する。 */
  if (!is_tls && cfg && (cfg->any_zone_tcp_opts || atomic_load_explicit(&g_db_zone_tcp_opts, memory_order_relaxed))) {
    const zone_config_t *tcp_zcfg = zcfg;
    if (!tcp_zcfg && xfr_view) {
      zone_db_entry_t *tcp_entry = find_zone_in_view(xfr_view, qname);
      if (tcp_entry)
        tcp_zcfg = zone_entry_config(cfg, tcp_entry);
    }
    apply_zone_tcp_opts(env->tcp->fd, env->tcp, tcp_zcfg);
  }

  if ((qtype == 252 || qtype == 251) && !is_synthetic_zone) {
    /* R-07, R-10: TSIG を先に検証する (鍵は要求の鍵名とアルゴリズムで決める。RFC 8945 §5.2)。
     * TSIG のエラーは NOTAUTH、解釈できない TSIG は FORMERR。その後に allow-transfer を調べ、
     * 拒否は REFUSED。応答は tsig_finish_response() で署名する (検証できた要求には同じ鍵で)。 */
    tsig_request_t tsig;
    if (xfr_tsig_done) tsig = xfr_tsig;
    else tsig_check_request(cfg, xfr_view ? xfr_view->name : NULL, msg, msg_len, peer->client_ip, &tsig);
    tsig_key_t *matched_key = (tsig.status == TSIG_REQ_VALID) ? tsig.key : NULL;
    /* A question section that does not parse (dns_question_section_ok()) is a FORMERR without OPT before everything else, for every client: BIND's
     * dns_message_parse() fails there, before the TSIG, the EDNS version, the zone and the ACL are looked at (the query engine does the same) */
    dns_qsection_t xqs;                                 /* (walked once for every answer below, 0.7) */
    dns_question_section_check(msg, msg_len, &xqs);
    const bool q_bad = !xqs.ok;
    /* The EDNS errors of the request, with the functions and in the order of the query path (dns_wire.h; the query engine answers them for every
     * other request, and for an AXFR / IXFR over UDP): an OPT that cannot be used or an option that overruns it is a FORMERR without OPT before the TSIG
     * is looked at; after the TSIG, the EDNS version (X-28, RFC 6891 §6.1.3: BADVERS), then a malformed COOKIE (RFC 7873 §5.2.2), ECS (RFC 7871 §6,
     * §7.2.1) or edns-tcp-keepalive (RFC 7828 §3.2.1), then MQTYPE (RFC 10029 §3.3, rfc10029-mqtype yes: an MQTYPE-Response, two MQTYPE-Query, or
     * any MQTYPE-Query, as AXFR and IXFR are not data): a FORMERR with OPT (RFC 6891 §7), signed when the TSIG verified (RFC 8945 §5.3).  All of
     * them before allow-transfer: a request the query path would answer FORMERR never reaches the ACL or the zone.  BIND 9.20 fails these options
     * while it parses the message (lib/dns/rdata/generic/opt_41.c fromwire_opt(): DNS_R_OPTERR; lib/ns/client.c ns__client_request(): "if
     * (result == DNS_R_OPTERR) { (void)ns_client_addopt(...)" then ns_client_error()), before the request gets to ns_xfr_start(). */
    const bool tsig_bad = tsig.status == TSIG_REQ_ERROR || tsig.status == TSIG_REQ_FORMERR;
    edns_req_err_t edns_err = q_bad ? EDNS_REQ_OK : edns_request_opt_check(cfg, edns_rc, &edns);
    const bool opt_unusable = edns_err != EDNS_REQ_OK;   /* (FORMERR without OPT, before the TSIG) */
    bool badvers = !q_bad && !opt_unusable && !tsig_bad && edns_version_unsupported(&edns);
    if (!q_bad && !opt_unusable && !tsig_bad && !badvers) {
      edns_err = edns_request_option_check(&edns);
      if (edns_err == EDNS_REQ_OK) edns_err = edns_request_xfr_mqtype_check(&edns);
    }
    bool allowed = false;
    if (zcfg && !q_bad && edns_err == EDNS_REQ_OK && !badvers && !tsig_bad) {
      /* allow-transfer のアドレスと鍵 (鍵名は DNS 名として比較 D-03)、zone の tsig-key、transfer-acl-match、
       * DB ゾーンの acl-ceiling は zone_transfer_acl_allows() が見る (dns_tsig_acl.c) */
      allowed = zone_transfer_acl_allows_in_view(cfg, zcfg, xfr_view ? xfr_view->name : NULL, peer->client_ip,
                                                 matched_key ? matched_key->name : NULL);
    }
    uint8_t tsig_mac[64]; /* >= EVP_MAX_MD_SIZE */
    static_assert(sizeof(tsig_mac) >= sizeof(tsig.mac), "tsig_mac must hold the request MAC");
    size_t tsig_mac_len = matched_key ? tsig.mac_len : 0;
    if (tsig_mac_len > 0) memcpy(tsig_mac, tsig.mac, tsig_mac_len);
    zone_db_entry_t *entry = xfr_entry;   /* (the one reading above; with xfr_el NULL whenever it is not) */
    int xfr_deny = 0;                  /* batch 14: why the request is not served after it was allowed (XD_*, dns_axfr_ixfr.h), for the log */
    uint32_t xfr_deny_limit = 0;
    if (edns_err != EDNS_REQ_OK) {
      xfr_deny = XD_BAD_OPTION;
      xfr_deny_limit = (uint32_t)edns_err;
    }
    /* RFC 5936 §2.1 / RFC 1995 §3: a request that is not shaped like a transfer request (opcode, RCODE, the counts, the IXFR SOA, the Additional
     * section, trailing octets: xfr_request_shape()) is a FORMERR and no transfer, whatever else is wrong with it.  The place is BIND's: after the TSIG
     * (a request whose TSIG fails is NOTAUTH / FORMERR above; the FORMERR here is signed when the TSIG is good, RFC 8945 §5.3), the EDNS version and
     * allow-transfer (BIND's ns_xfr_start() checks the ACL before the IXFR SOA), and before the transfer is started or a zone is read.  So it is seen
     * only by a client that may transfer this zone: everybody else gets the REFUSED they got before, and the FORMERR tells nothing about a zone. */
    bool shape_bad = false;
    if (q_bad || (allowed && (entry || xfr_nr))) {   /* (a bad question section is never XFR_SHAPE_OK) */
      const xfr_shape_t shape = xfr_request_shape(msg, msg_len, NULL, NULL, NULL);
      if (shape != XFR_SHAPE_OK) {
        shape_bad = true;
        allowed = false;
        xfr_deny = XD_BAD_REQUEST;
        xfr_deny_limit = (uint32_t)shape;
      }
    }
    if (is_tls && allowed) {               /* 0.8 A3: a transfer over TLS has rules of its own (RFC 9103), which this server does not have yet */
      allowed = false;
      xfr_deny = XD_TLS;
    }
    if (!is_tls && allowed && (entry || xfr_nr)) {
      /* transfers-out and max-transfer-time-out / max-transfer-idle-out (BIND 9.20), read before the configuration is released */
      uint32_t out_limit = xfr_cfg_limit(cfg, XL_TRANSFERS_OUT);
      xfr_eff_t out_eff;
      /* the settings of the view that owns the zone, not of the view the client came through (a zone shared with in-view is one object) */
      xfr_opts_effective(cfg, zcfg, entry ? zone_vname(entry) : (xfr_zr.hview ? xfr_zr.hview : xfr_view->name), &out_eff);
      const bool out_send_ede = cfg ? cfg->send_extended_errors : false;   /* (read before the release, like the other values) */
      release_config_snapshot(cfg);
      if (!xfr_counter_acquire(&g_xfr_out_active, out_limit)) {
        allowed = false; /* "Zone transfer requests in excess of the limit are refused" (ARM transfers-out) */
        xfr_deny = XD_QUOTA;
        xfr_deny_limit = out_limit;
      } else {
        if (entry) xfr_entry_hold(entry);   /* R11: a reference and active_axfr (two atomics; the read section keeps the entry alive here) */
        axfr_worker_args_t *args = malloc(sizeof(axfr_worker_args_t));
#ifdef KARIDNS_TEST_EVICT
        if (args && atomic_load_explicit(&g_test_xfr_fail, memory_order_relaxed) == XD_NO_MEMORY) {   /* TEST ONLY: as if malloc() had failed */
          free(args);
          args = NULL;
        }
#endif
        if (args) {
          const int client_fd = env->tcp->fd;
          args->client_fd = client_fd;
          strncpy(args->client_ip, peer->client_ip, INET6_ADDRSTRLEN - 1);
          args->client_ip[INET6_ADDRSTRLEN - 1] = '\0';
          args->client_port = client_port;
          memcpy(&args->client_addr, &peer->client_addr, sizeof(peer->client_addr));
          args->client_len = peer->client_len;
          memcpy(&args->server_addr, &peer->server_addr, sizeof(peer->server_addr));
          args->server_len = peer->server_len;
          args->has_server_addr = peer->has_server_addr;
          strlcpy(args->qname, qname, sizeof(args->qname));
          args->qclass = qclass;
          args->qtype = qtype;
          args->has_edns = has_edns;
          args->dnssec_ok = dnssec_ok;
          args->send_ede = out_send_ede;
          args->req_len = msg_len > sizeof(args->req) ? sizeof(args->req) : msg_len;
          memcpy(args->req, msg, args->req_len);
          if (matched_key) {
            args->has_tsig = true;
            strncpy(args->tsig_name, matched_key->name ? matched_key->name : "", sizeof(args->tsig_name) - 1);
            args->tsig_name[sizeof(args->tsig_name) - 1] = '\0';
            strncpy(args->tsig_algorithm, matched_key->algorithm ? matched_key->algorithm : "", sizeof(args->tsig_algorithm) - 1);
            args->tsig_algorithm[sizeof(args->tsig_algorithm) - 1] = '\0';
            args->tsig_secret_decoded_len = matched_key->secret_decoded_len;
            if (args->tsig_secret_decoded_len > sizeof(args->tsig_secret_decoded))
              args->tsig_secret_decoded_len = sizeof(args->tsig_secret_decoded);
            memcpy(args->tsig_secret_decoded, matched_key->secret_decoded, args->tsig_secret_decoded_len);
          } else {
            args->has_tsig = false;
            args->tsig_secret_decoded_len = 0;
          }
          args->tsig_mac_len = tsig_mac_len;
          if (tsig_mac_len > 0) memcpy(args->tsig_mac, tsig_mac, tsig_mac_len);
          args->entry = entry;
          args->elem = entry ? NULL : xfr_el;
          args->await = entry || !xfr_el ? NULL : db_ingest_xfr_await;
          args->store_zone[0] = '\0';
          args->await_zone = NULL;
          args->recheck_acl = !entry && xfr_nr && xfr_recheck;
          snprintf(args->acl_view, sizeof(args->acl_view), "%s", xfr_view->name ? xfr_view->name : "");
          if (!entry && xfr_nr && !xfr_el) {                 /* 0.7 S3: a zone of the store that is not in memory: the thread has a store thread attach it */
            snprintf(args->store_zone, sizeof(args->store_zone), "%s", zref_name(&xfr_zr));
            args->await_zone = db_ingest_xfr_await_zone;
          }
          if (!entry && xfr_nr) snprintf(args->view_name, sizeof(args->view_name), "%s", xfr_zr.hview ? xfr_zr.hview : xfr_view->name);
          args->idle_out_secs = out_eff.xfer_idle_out;
          args->time_out_secs = out_eff.xfer_time_out;
          args->snap = snap;
          retain_zone_snapshot(args->snap);
          /* the socket stays non-blocking: send_tcp_dns_message() waits with poll() up to the transfer's deadline (S-1; a blocking
           * send that the client keeps feeding a byte at a time would not come back to check it) */

          // Item 1: AXFR UAF防止 - pthread_create直前にkqueueのEVFILT_READ / EVFILT_TIMERを削除
          struct kevent ev_del_axfr[2];
          EV_SET(&ev_del_axfr[0], client_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
          EV_SET(&ev_del_axfr[1], client_fd, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
          kevent(env->kq, ev_del_axfr, 2, NULL, 0, NULL);

          pthread_t t;
          int t_err;
#ifdef KARIDNS_TEST_EVICT
          if (atomic_load_explicit(&g_test_xfr_fail, memory_order_relaxed) == XD_NO_THREAD) t_err = EAGAIN;   /* TEST ONLY */
          else
#endif
          t_err = pthread_create(&t, NULL, axfr_worker_thread, args);
          if (t_err != 0) {
            release_zone_snapshot(args->snap);
            free(args);
            if (entry) xfr_entry_release(entry);
            xfr_counter_release(&g_xfr_out_active);
            allowed = false;
            xfr_deny = XD_NO_THREAD;
          } else {
            pthread_detach(t);
            /* fd は AXFR スレッドのもの。kevent は上で外してある */
            rcu_reader_exit(ctx);
            return MSG_XFER;
          }
        } else {
          if (entry) xfr_entry_release(entry);
          xfr_counter_release(&g_xfr_out_active);
          allowed = false;
          xfr_deny = XD_NO_MEMORY;
        }
      }
    }
    if (!allowed || (!entry && !xfr_nr)) {
      /* batch 14 (category xfer-out): the reason, first match: a quota or resource failure, a malformed request or EDNS option above, an EDNS version we do not speak (BADVERS), a TSIG
       * that cannot be parsed or does not verify, the transfer ACL, else the zone is not ours */
      const int deny = xfr_deny ? xfr_deny : badvers ? XD_BADVERS : tsig.status == TSIG_REQ_FORMERR ? XD_TSIG_FORMERR
                     : tsig.status == TSIG_REQ_ERROR ? XD_TSIG_NOTAUTH : (!zcfg && !entry && !xfr_nr) ? XD_NOZONE : !allowed ? XD_ACL : XD_NOZONE;
      xfr_log_denied(peer->client_ip, client_port, qname, qclass, qtype, deny, xfr_deny_limit);
      uint8_t rcode = 5; /* REFUSED: 方針による拒否 (RFC 1035 §4.1.1、RFC 5936 §5)。AA=0 (R-06) */
      uint16_t qd_echo = 1;
      int built;
      const bool send_ede = cfg ? cfg->send_extended_errors : false;
      if (is_tls) edns_resp_transport(true, edns.has_padding);
      /* 0.7, RFC 7873 §5.2.3, as the query path (dns_query_engine.c) and BIND 9.20: the answer carries a server cookie made now, not the
       * request's COOKIE, BADVERS included (process_opt() reads the COOKIE also then); a bad question section has no OPT, and the FORMERR
       * of a TSIG RR that does not parse none either (BIND fails while it parses the message: DNS_R_BADTSIG, before process_opt()), nor the FORMERR
       * of an OPT that cannot be used (edns_request_opt_check()).  An answer without OPT gets no cookie made for it. */
      const bool no_opt = q_bad || opt_unusable || (tsig.status == TSIG_REQ_FORMERR && tsig.parse_failed);
      edns_info_t *err_edns = no_opt ? NULL : &edns;
      if (!no_opt) edns_set_answer_cookie(cfg, peer->client_ip, &edns);
      if (badvers) {
        /* the questions as BIND echoes them (dns_error_qd_echo(): none for an opcode other than QUERY, NOTIFY and UPDATE) */
        built = dns_build_badvers_response_qs(&xqs, msg, msg_len, res_buf, MSG_XFR_REFUSAL_MAX, xqs.echo, &edns, true, cfg);
      } else {
        if (q_bad) {
          rcode = 1;       /* no OPT: dns_build_error_response() leaves it out of a FORMERR for a bad question section */
        } else if (opt_unusable) {
          rcode = 1;       /* RFC 6891 §6.1.1, §6.1.2: the OPT cannot be used: FORMERR without OPT (no_opt), before the TSIG (as the query path) */
        } else if (deny == XD_BAD_OPTION) {
          rcode = 1;       /* MQTYPE, COOKIE, ECS, keepalive (above): FORMERR with OPT (RFC 6891 §7); only found when the TSIG had no error */
        } else if (tsig.status == TSIG_REQ_FORMERR) {
          rcode = 1;       /* RFC 8945 §5.2: 解釈できない TSIG (no OPT for an RR that does not parse, as BIND: no_opt above) */
        } else if (tsig.status == TSIG_REQ_ERROR) {
          rcode = 9;       /* RFC 8945 §5.2.1-§5.2.4: TSIG のエラーは NOTAUTH */
          add_ede(&edns, send_ede, 18, "Invalid TSIG");
        } else if (shape_bad) {
          rcode = 1;       /* RFC 5936 §2.2.1 note e: a malformed request is a FORMERR */
        } else if (deny == XD_QUOTA) {
          /* transfers-out: a refusal for the server's own reason, not a policy about the client, so not 18 Prohibited: 0 Other (RFC 8914 §4.1) */
          add_ede(&edns, send_ede, 0, "Too many zone transfers in progress");
        } else if (is_tls && deny == XD_TLS) {
          add_ede(&edns, send_ede, 21, "Zone transfers over TLS are not supported");      /* RFC 8914 §4.22 Not Supported */
        } else if (deny == XD_NO_THREAD || deny == XD_NO_MEMORY) {
          /* an internal failure: 0 Other without a text, so the answer looks like any refusal and tells the client nothing about the server's
           * state; the reason is in the xfer-out log line above */
          add_ede(&edns, send_ede, 0, NULL);
        } else if (deny == XD_NOZONE && xfr_view) {
          /* a zone this server is not authoritative for (also a QCLASS other than IN): EDE 20 Not Authoritative (RFC 8914 §4.21), as the UDP IXFR and a
           * query for such a name are answered (dns_query_engine.c); 18 Prohibited (§4.19) is for a client a policy refuses */
          add_ede(&edns, send_ede, 20, "This server is not authoritative for the queried zone");
        } else if (deny == XD_NOZONE) {
          add_ede(&edns, send_ede, 18, "Query refused due to access control (no view matched)");
        } else {
          add_ede(&edns, send_ede, 18, "Query refused due to access control");
        }
        /* a FORMERR echoes the questions as BIND does (dns_error_qd_echo()) */
        if (rcode == 1) qd_echo = xqs.echo;
        /* 質問セクションまで (Rule 3)。TSIG なしの要求への応答は署名しない (RFC 8945 §5.3) */
        built = dns_build_error_response_qs(&xqs, msg, msg_len, res_buf, MSG_XFR_REFUSAL_MAX, rcode, 0, qd_echo,
                                         err_edns, true, cfg);
      }
      if (is_tls) {
        if (built >= DNS_HEADER_SIZE) built = (int)edns_resp_pad_signed(res_buf, (size_t)built, MSG_XFR_REFUSAL_MAX, &tsig);
        edns_resp_transport(false, false);
      }
      int signed_len = tsig_finish_response(res_buf, (size_t)built, MSG_XFR_REFUSAL_MAX, &tsig);
      if (signed_len < DNS_HEADER_SIZE) {
        release_config_snapshot(cfg);
        rcu_reader_exit(ctx);
        return MSG_CLOSE;
      }
      size_t copy_len = (size_t)signed_len;
      release_config_snapshot(cfg);
      write_dnstap_event(ctx, 2 /*AUTH_RESPONSE*/, res_buf, copy_len,
                         &peer->client_addr, peer->client_len,
                         peer->has_server_addr ? &peer->server_addr : NULL,
                         peer->has_server_addr, tap_proto);
      submit_response_log(LOG_ACT_SENT, peer->client_ip, client_port, qname,
                          qclass, qtype, res_buf[3] & 0x0F, has_edns, dnssec_ok);
      rcu_reader_exit(ctx);
      *answer_len = signed_len;
      return MSG_ANSWER_CLOSE;
    }
  } else {
    /* E2: same as udp_one() */
    query_route_t route;
    tsig_request_t route_tsig;   /* as in udp_one() */
    bool route_tsig_done;
    (void)client_ip_note(&peer->client_addr);   /* (the text of the connection parses back without inet_pton: dns_cidr.h) */
    route.view = select_view_req(snap, acquire_config_snapshot(), peer->client_ip, &peer->server_addr, msg, msg_len, no_tsig, &route_tsig, &route_tsig_done);
    route.tsig = route_tsig_done ? &route_tsig : NULL;
    route.pre = &pre;
    route.no_tsig = no_tsig;
    zref_t pel;
    bool wa_tried = false;                /* 0.7 fix 7: the worker attached the zone (or tried to) once for this query */
    bool nf_off = false;                  /* 0.7: as udp_one() */
  relookup_tcp:
    zref_clear(&pel);
    {
      const bool nf = park_on && st->park_deadline_ms == 0 && !nf_off;      /* (0.7: as udp_one(): the first lookup never waits for a page of the store's tables) */
      if (nf) (void)store_reader_nofault(true);
      route.entry = route.view ? find_zone_for_query_zref(route.view, qname, ((msg[2] >> 3) & 0x0F) == 0 ? qtype : 0, &pel) : NULL;
      zone_entry_prefetch(route.entry);   /* (0.7 form A: its lines are fetched while the request is parsed; 1-1.5 % of a worker at 20000 zones) */
      if (nf) (void)store_reader_nofault(false);
    }
    if (__builtin_expect(pel.cold, 0)) {                  /* 0.7: as udp_park_cold(): the connection is parked by the name and a store thread walks it */
      char lname[DNS_NAME_TEXT_SIZE];
      const int64_t pnow = dns_mono_ms();
      if (route.view && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && park_cold_fits(park, pel.sview, route.view->name, lname)) {
        const bool joined = park_has_wait(park, route.view->name, lname);
        if (!joined && !park_cold_admit(park)) {        /* (0.7: as udp_park_cold(): the store threads are behind: this message is dropped and counted, the connection stays open) */
          rcu_reader_exit(ctx);
          return MSG_DROPPED;
        }
        const uint64_t full0 = park->n_full;
        const int32_t pi = park_msg(park, pnow, (uint32_t)park_timeout_ms, route.view->name, lname, park_kind, st->slot, st->slot_gen);
        if (pi >= 0) {
          cold_ask(park, pi, pel.sview, joined);
          dbreg_cache_note_miss();
          st->park_deadline_ms = pnow + (int64_t)park_timeout_ms;
          st->park_idx = pi;
          st->park_gen = park->e[pi].gen;
          st->resume_len = msg_len;
          st->parked = true;
          rcu_reader_exit(ctx);
          return MSG_PARKED;
        }
        if (park->n_full != full0) {                       /* (no room in the park table: dropped and counted, the connection stays open) */
          park_cnt_note(PARK_CNT_ZONE_ROOM);
          rcu_reader_exit(ctx);
          return MSG_DROPPED;
        }
      }
      if (!is_tls) tcp_hold(env->tcp, false);              /* (the answers before this one do not wait for the disk) */
      nf_off = true;                                       /* (no hand-off: looked up again, waiting for the disk as before) */
      goto relookup_tcp;
    }
    bool not_ready = false, answered = false;
    int res_len = 0;
    const bool lk_failed_tcp = st->lookup_failed;   /* (the state is cleared below, before the answer is built: a failed lookup was counted at its wake-up) */
    if (__builtin_expect(st->expired == 2, 0) && !route.entry && !zref_present(&pel) && lookup_wanted(route.view, msg[2], qclass)) {      /* 0.7: as udp_one(): the time of the lookup was up and still no zone has the name: dropped (the connection stays open), counted */
      if (!not_ready_servfail()) {
        park_cnt_note(PARK_CNT_LK_TIMEOUT);
        rcu_reader_exit(ctx);
        return MSG_DROPPED;
      }
      st->lookup_failed = true;              /* (0.7 W6, not-ready-answer servfail: answered "not ready" as a failed lookup is, below) */
    }
    if (__builtin_expect(st->lookup_failed, 0) && !route.entry && !zref_present(&pel)) {      /* 0.7: the lookup failed: "not ready" for a name with no zone (udp_one()) */
      char lname[DNS_NAME_TEXT_SIZE];
      pel.busy = true;
      if (lookup_name(qname, qtype, lname, sizeof(lname))) snprintf(pel.name, sizeof(pel.name), "%s", lname);
    }
    if (__builtin_expect(!route.entry && zref_present(&pel), 0)) {
      /* D1a: the zone is in the directory and its data is not in memory.  The client is checked first (allow-query as for a zone in
       * memory, TSIG, a wrong request): a final answer (REFUSED ...) is sent and nothing parks.  Otherwise the connection is parked:
       * one request per connection, kept in buf, read events ignored until park_service() starts it again */
      query_set_client_addr(&peer->client_addr);
      query_set_local_addr(peer->has_server_addr ? &peer->server_addr : NULL);   /* allow-query-on */
      if (is_tls) edns_resp_transport(true, edns.has_padding);
      res_len = process_dns_not_ready_routed(msg, msg_len, res_buf, 65535, 0, qname, qtype, peer->client_ip,
                                             cc, true, NULL, snap, &route, &pel, true);
      if (is_tls) edns_resp_transport(false, false);
      if (res_len != DNS_NR_PERMITTED) answered = true;
    }
    if (__builtin_expect(!route.entry && !zref_present(&pel) && park_on && (st->park_deadline_ms == 0 || st->lookup_respark) && !st->not_ready_now, 0) && lookup_wanted(route.view, msg[2], qclass)) {
      /* 0.7: as udp_one(): a name that no zone of the store covers while the first pass of the view is going on is looked up, and the connection parked (a request that was woken without the answer is parked again, until its first deadline) */
      char lname[DNS_NAME_TEXT_SIZE];
      const int64_t pnow = dns_mono_ms();
      const bool again = st->park_deadline_ms != 0;
      const int64_t left = again ? st->park_deadline_ms - pnow : (int64_t)park_timeout_ms;
      st->lookup_respark = false;
      if (left > 0 && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && park_shed_held(park_lookup_claim_key(route.view->name, lname), pnow)) {
        park_cnt_note(PARK_CNT_LK_REMEMBERED);          /* (the ingest thread shed the lookup of this name lately: as udp_park_lookup(), nothing is asked, the message is dropped) */
        rcu_reader_exit(ctx);
        return MSG_DROPPED;
      }
      if (route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && (left <= 0 || !park_lookup_room(park))) {
        park_cnt_note(left <= 0 ? PARK_CNT_LK_TIMEOUT : PARK_CNT_LK_ROOM);       /* 0.7: overload: nothing is answered (a dropped query); the connection stays open */
        rcu_reader_exit(ctx);
        return MSG_DROPPED;
      }
      if (left > 0 && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname))) {
        const bool joined = park_has_wait(park, route.view->name, lname);
        const uint64_t full0 = park->n_full;
        int32_t pi = park_msg(park, pnow, (uint32_t)left, route.view->name, lname, park_kind, st->slot, st->slot_gen);
        if (pi >= 0) {
          if (again) park_limit(park, pi, pnow + left);      /* (0.7 #402: parked again, it keeps its first deadline) */
          lookup_ask(park, ctx->thread_id, pi, joined);
          st->park_deadline_ms = pnow + left;
          st->park_idx = pi;
          st->park_gen = park->e[pi].gen;
          st->resume_len = msg_len;
          st->parked = true;
          rcu_reader_exit(ctx);
          return MSG_PARKED;
        }
        if (park->n_full != full0) {                       /* (no room in the park table: dropped, as above) */
          park_cnt_note(PARK_CNT_LK_ROOM);
          rcu_reader_exit(ctx);
          return MSG_DROPPED;
        }
      }
    }
    if (__builtin_expect(!route.entry && zref_present(&pel) && !answered, 0)) {
      if (st->park_deadline_ms == 0 && pel.el && ((msg[2] >> 3) & 0x0F) == 0) atomic_fetch_add_explicit(&pel.el->freq, 1, memory_order_relaxed);   /* once per query (an UPDATE does not count) */
      int64_t pnow = dns_mono_ms();
      int64_t left = st->park_deadline_ms ? st->park_deadline_ms - pnow : (int64_t)park_timeout_ms;
      if (park_on && !st->not_ready_now && left > 0) {
        if (!wa_tried && !pel.el) {
          wa_tried = true;
          if (!is_tls) tcp_hold(env->tcp, false);          /* (nor for this: the time to validate the image grows with the zone) */
          if (worker_attach_try_nf(route.view, &pel, ctx->thread_id, st->park_deadline_ms == 0)) goto relookup_tcp;      /* 0.7 fix 7: the image is in the page cache: attached here, no wait */
        }
        park_plan_t pp = park_plan(park, route.view, &pel, st->park_deadline_ms != 0);       /* (as udp_park(): the view that holds the zone, the claim, the attach) */
        const char *hv = pp.hv, *zname = pp.name;
        const bool attach = pp.attach;
        const int gate = pp.gate;
        const uint64_t zfull0 = park->n_full;
        int32_t pi = park_msg(park, pnow, (uint32_t)left, hv, zname, park_kind, st->slot, st->slot_gen);
        if (pi < 0 && gate == FETCH_GATE_TAKEN) park_claim_release(hv, zname);
        if (pi < 0 && park->n_full != zfull0) {            /* 0.7: no room in the park table: dropped and counted (the connection stays open), not answered "not ready" */
          park_cnt_note(PARK_CNT_ZONE_ROOM);
          rcu_reader_exit(ctx);
          return MSG_DROPPED;
        }
        if (pi >= 0) {
          if (st->park_deadline_ms != 0) park_limit(park, pi, pnow + left);      /* (0.7 #402: parked again, it keeps its first deadline) */
          if (attach) park_mark_attach(park, pi, dns_mono_ns());
          if (pp.ask) park_ask(park, ctx->thread_id, pi, &pp, &pel);
          if (st->park_deadline_ms == 0) dbreg_cache_note_miss();
          st->park_deadline_ms = pnow + left;
          st->park_idx = pi;
          st->park_gen = park->e[pi].gen;
          st->resume_len = msg_len;
          st->parked = true;
          rcu_reader_exit(ctx);
          return MSG_PARKED;
        }
      }
      if (st->expired || (park_on && !st->not_ready_now && left <= 0)) {      /* 0.7: its time was up and the zone is still not there: dropped (the connection stays open), counted */
        if (!not_ready_servfail()) {
          park_cnt_note(st->expired == 2 ? PARK_CNT_LK_TIMEOUT : PARK_CNT_ZONE_TIMEOUT);
          rcu_reader_exit(ctx);
          return MSG_DROPPED;
        }
      }
      not_ready = true;
    }
    st->park_deadline_ms = 0;
    st->not_ready_now = false;
    st->lookup_failed = false;
    st->expired = 0;
    st->lookup_respark = false;
    if (route.entry && (route.entry->kind == ZONE_KIND_PROGRAM || route.entry->kind == ZONE_KIND_FORWARD)) {
      /* forward / program ゾーン: 非同期 I/O スレッドへ渡すために要求を複製する
       * (D-04 で文書化した例外。平文 TCP のホットパスではない) */
      if (!msg_task(task, peer, msg, msg_len, qname, qtype, qclass, client_port, &edns, is_tls)) {
        rcu_reader_exit(ctx);
        return MSG_CLOSE;
      }
      task->snap = snap;
      task->deadline_ms = monotonic_ms() + (int64_t)async_zone_budget_ms(route.entry);   /* (0.7 #402) */
      retain_zone_snapshot(task->snap);
      rcu_reader_exit(ctx);
      return MSG_TAKEN;
    }
    /* D-04: 応答はワーカーごとのバッファ (起動時に確保) に組み立てる */
    query_set_client_addr(&peer->client_addr);
    query_set_local_addr(peer->has_server_addr ? &peer->server_addr : NULL);   /* allow-query-on */
    if (is_tls) edns_resp_transport(true, edns.has_padding);
    if (answered) {
      /* the answer was built by the check above (REFUSED, FORMERR, NOTAUTH ...) */
    } else if (__builtin_expect(not_ready, 0)) {
      res_len = process_dns_not_ready_routed(msg, msg_len, res_buf, 65535, 0,
                                             qname, qtype, peer->client_ip,
                                             cc, true, NULL, snap, &route, &pel, false);
    } else {
      res_len = process_dns_query_cap_routed(msg, msg_len, res_buf, 65535, 0,
                                             qname, qtype, peer->client_ip,
                                             cc, true, NULL, snap, &route);
    }
    if (is_tls) edns_resp_transport(false, false);
    if (is_tls && res_len > 0 && ((msg[2] >> 3) & 0x0F) == 5 && update_passed()) {      /* 0.8 A3: an UPDATE that may be done, but not by this thread (dns_dynamic_update.h) */
      if (env->update_room && msg_task(task, peer, msg, msg_len, qname, qtype, qclass, client_port, &edns, true)) {
        task->update_at = time(NULL);
        *answer_len = res_len;
        rcu_reader_exit(ctx);
        return MSG_TAKEN;
      }
      atomic_fetch_add_explicit(env->updates_refused, 1, memory_order_relaxed);
      char zn[DNS_NAME_TEXT_SIZE];
      logev_name_text(qname, zn, sizeof(zn));
      logev_post(LOGC_UPDATE, LOG_LVL_WARNING, peer->client_ip, client_port, "updating zone '%s/IN': update failed: too many updates wait for their turn (SERVFAIL)", zn);
    }
    if (res_len == DNS_NR_DROP) {                 /* 0.7 first-fill latency: not answered SERVFAIL while its data is being loaded (a database zone, counted; a secondary before its first transfer, review #279, 3):
                                                   * the message is dropped and logged as such, and the connection stays open (as tcp_drop_message() says), whatever tcp-connection-reuse says */
      if (not_ready && !lk_failed_tcp) park_cnt_note(PARK_CNT_ZONE_FAILED);
      submit_unanswered_log(res_len, peer->client_ip, client_port, qname, qclass, qtype, has_edns, dnssec_ok);
      rcu_reader_exit(ctx);
      return MSG_DROPPED;
    }
    if (res_len > 0) {
      submit_response_log(LOG_ACT_SENT, peer->client_ip, client_port, qname, qclass, qtype,
                          res_buf[3] & 0x0F, has_edns, dnssec_ok);
      write_dnstap_event(ctx, 2 /*AUTH_RESPONSE*/, res_buf, res_len, &peer->client_addr, peer->client_len,
                         peer->has_server_addr ? &peer->server_addr : NULL, peer->has_server_addr, tap_proto);
    } else {
      submit_unanswered_log(res_len, peer->client_ip, client_port, qname, qclass, qtype, has_edns, dnssec_ok);
    }
    /* the configuration is read in the read section only (config_standby_reap()) */
    server_config_t *cfg = acquire_config_snapshot();
    bool reuse = is_tls || (cfg && cfg->tcp_connection_reuse);      /* (RFC 7858 §3.4: a TLS connection is not closed after each answer) */
    release_config_snapshot(cfg);
    /* H2: the answer is in this worker's res_buf and nothing below reads the zone data or the configuration: outside the read section */
    rcu_reader_exit(ctx);
    if (res_len <= 0) return reuse ? MSG_DROPPED : MSG_CLOSE;
    *answer_len = res_len;
    return reuse ? MSG_ANSWER : MSG_ANSWER_CLOSE;
  }
  return MSG_DROPPED;                /* (not reached: a transfer was started or refused above) */
}

#endif /* DNS_MSG_SERVE_H */
