/* dns_ctrl_enc.c - see dns_ctrl_enc.h */
#include "dns_ctrl_enc.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* ---- requests ---- */

enum { A_ZONE = 1, A_VIEW = 2, A_OPTION = 4, A_SERIAL = 8, A_PAGE = 16, A_NEEDS_ZONE = 32 };
static unsigned has(uint16_t op) {
  switch (op) {
    case CTL_OP_ZONESTATUS:
    case CTL_OP_OBSERVATORY: return A_ZONE | A_VIEW | A_NEEDS_ZONE;
    case CTL_OP_PLUGINS:
    case CTL_OP_STATS: return A_ZONE | A_VIEW;
    case CTL_OP_OBSPAGE: return A_PAGE;
    case CTL_OP_RELOAD_ZONE:
    case CTL_OP_ROLLBACK: return A_ZONE | A_VIEW | A_NEEDS_ZONE | A_SERIAL | A_OPTION;
    case CTL_OP_NOTIFY:
    case CTL_OP_RETRANSFER: return A_ZONE | A_VIEW | A_NEEDS_ZONE | A_SERIAL;
    default: return 0;                     /* (RELOAD too: what `reload -force` does is not to be had from afar, 12.3) */
  }
}

/* text without a control character, as a string; false: it is not, or does not fit */
static bool text_get(const ctl_tlv_t *t, char *out, size_t cap) {
  if (t->len >= cap) return false;
  for (uint32_t i = 0; i < t->len; i++) if (t->val[i] < 0x20 || t->val[i] == 0x7f) return false;
  memcpy(out, t->val, t->len);
  out[t->len] = '\0';
  return true;
}

uint16_t ctrl_args_get(const ctrl_wire_req_t *q, ctrl_args_t *a, const char **why) {
  const unsigned h = has(q->op);
  char name[DNS_NAME_TEXT_SIZE];
  size_t off = 0;
  ctl_tlv_t t;
  memset(a, 0, sizeof(*a));
  a->limit = CTRL_PAGE_MAX;
  *why = "";
  while (ctl_tlv_next(q->tlv, q->len, &off, &t) == 1) {
    bool ok = true, known = true;
    switch (t.tag) {
      case CTL_T_ZONE:
        known = h & A_ZONE;
        ok = known && text_get(&t, name, sizeof(name)) && dns_name_normalize(name, a->zone, sizeof(a->zone)) != (size_t)-1 && a->zone[0];
        if (known && !ok) *why = "this is no zone name";
        break;
      case CTL_T_VIEW:
        known = h & A_VIEW;
        ok = known && text_get(&t, a->view, sizeof(a->view));
        if (known && !ok) *why = "this is no name of a view";
        break;
      case CTL_T_OPTIONS:
        known = (h & A_OPTION) && (ctl_get32(t.val) & ~1u) == 0;
        a->force = known && ctl_get32(t.val);
        break;
      case CTL_T_IF_SERIAL:
        known = h & A_SERIAL;
        a->has_serial = known;
        a->serial = ctl_get32(t.val);
        break;
      case CTL_T_PATTERN: {
        unsigned stars = 0;                /* (a glob with many of them takes exponential time to refuse a name, as in obspage of karictl) */
        for (uint32_t i = 0; i < t.len; i++) stars += t.val[i] == '*';
        known = h & A_PAGE;
        ok = known && stars <= 4 && text_get(&t, a->pattern, sizeof(a->pattern));
        if (known && !ok) *why = stars > 4 ? "the pattern has more than 4 '*'" : "this is no pattern";
        break;
      }
      case CTL_T_CURSOR:
        known = h & A_PAGE;
        ok = known && text_get(&t, a->cursor, sizeof(a->cursor));
        if (known && !ok) *why = "this is no cursor";
        break;
      case CTL_T_LIMIT:
        known = h & A_PAGE;
        a->limit = ctl_get32(t.val);
        if (a->limit > CTRL_PAGE_MAX) a->limit = CTRL_PAGE_MAX;
        ok = a->limit > 0;
        if (known && !ok) *why = "limit is 0";
        break;
      case CTL_T_IF_INSTANCE: break;       /* (karidns-ctrl has looked at it) */
      default: known = !(t.tag & 0x8000); break;
    }
    if (!known) *why = "the request has something that this operation does not have";
    if (!known || !ok) return CTL_ST_BAD_REQUEST;
  }
  if ((h & A_NEEDS_ZONE) && !a->zone[0]) {
    *why = q->op == CTL_OP_OBSERVATORY ? "a zone is needed; obspage gives all of them" : "a zone is needed";
    return CTL_ST_BAD_REQUEST;
  }
  if (a->view[0] && !a->zone[0]) {
    *why = "a view without a zone";
    return CTL_ST_BAD_REQUEST;
  }
  return CTL_ST_OK;
}

/* ---- answers ---- */

/* What a function has begun is taken back when not all of it fits */
typedef struct { uint8_t *b; size_t cap, n; bool ok; } enc_t;
static enc_t begin(const ctrl_wire_answer_t *a) { return (enc_t){ a->tlv, a->cap, a->len, true }; }
static bool end(ctrl_wire_answer_t *a, const enc_t *e) {
  if (e->ok) a->len = e->n;
  return e->ok;
}

static void put(enc_t *e, uint16_t tag, const char *name, const void *v, size_t n) { e->ok = e->ok && ctl_tlv_put_named(e->b, e->cap, &e->n, tag, name, v, n) == CTL_OK; }
static void u64(enc_t *e, const char *name, uint64_t v) {
  uint8_t x[8];
  ctl_put64(x, v);
  put(e, CTL_T_NAMED_U64, name, x, sizeof(x));
}
static void i64(enc_t *e, const char *name, int64_t v) {
  uint8_t x[8];
  ctl_put64(x, (uint64_t)v);
  put(e, CTL_T_NAMED_I64, name, x, sizeof(x));
}
static void yes(enc_t *e, const char *name, bool v) {
  const uint8_t x = v;
  put(e, CTL_T_NAMED_BOOL, name, &x, 1);
}
static void str(enc_t *e, const char *name, const char *v, size_t cap) { put(e, CTL_T_NAMED_TEXT, name, v, strnlen(v, cap)); }

bool ctrl_enc_text(ctrl_wire_answer_t *a, const char *text) {
  size_t n = strlen(text);
  if (a->cap - a->len < CTL_TLV_HDR) return true;
  const size_t room = a->cap - a->len - CTL_TLV_HDR;
  if (n > room) for (n = room; n > 0 && ((uint8_t)text[n] & 0xC0) == 0x80;) n--;      /* (text[n] would be the first octet left out) */
  return ctl_tlv_put(a->tlv, a->cap, &a->len, CTL_T_TEXT, text, n) == CTL_OK;
}

bool ctrl_enc_code(ctrl_wire_answer_t *a, const char *code) { return ctl_tlv_put(a->tlv, a->cap, &a->len, CTL_T_DETAIL_CODE, code, strlen(code)) == CTL_OK; }

bool ctrl_enc_reply(ctrl_wire_answer_t *a, const char *reply) {
  char t[4096];
  if (strncmp(reply, "OK", 2) == 0) reply += 2;
  else if (strncmp(reply, "ERROR", 5) == 0) reply += 5;
  if (*reply == ' ') reply++;
  size_t n = strnlen(reply, sizeof(t) - 1);
  memcpy(t, reply, n);
  while (n > 0 && t[n - 1] == '\n') n--;
  t[n] = '\0';
  return n == 0 || ctrl_enc_text(a, t);
}

static const char *db_state(int s) { return s == KARIDNS_DB_STATE_STARTING ? "starting" : s == KARIDNS_DB_STATE_READY ? "ready" : "none"; }

bool ctrl_enc_status(ctrl_wire_answer_t *a, const karidns_status_t *st) {
  static const char *const fill[] = { "none", "on-disk", "running", "ending", "blocked" };
  enc_t e = begin(a);
#define S(name, f) str(&e, name, st->f, sizeof(st->f))
  S("version", version);
  S("hostname", hostname);
  S("os", os_name);
  S("os_release", os_release);
  S("machine", machine);
  S("config_file", config_file);
#undef S
  i64(&e, "boot_time", st->boot_time);
  i64(&e, "last_configured_time", st->last_configured_time);
  i64(&e, "zones", st->num_zones);
  i64(&e, "worker_threads", st->worker_threads);
  i64(&e, "transfers_running", st->xfers_running);
  i64(&e, "tcp_clients", st->tcp_clients);
  i64(&e, "tcp_clients_high_water", st->tcp_high_water);
  i64(&e, "cpus", st->ncpus);
  i64(&e, "debug_level", st->debug_level);
  yes(&e, "frontend_alive", st->frontend_alive);
  yes(&e, "query_logging", st->query_logging);
  yes(&e, "response_logging", st->response_logging);
  u64(&e, "zone_bytes_database_resident", st->db_bytes_resident);
  u64(&e, "zone_bytes_database_retired", st->db_bytes_retired);
  u64(&e, "zone_bytes_database_previous", st->db_bytes_previous);
  u64(&e, "zone_bytes_other_resident", st->other_bytes_resident);
  u64(&e, "zone_bytes_other_retired", st->other_bytes_retired);
  u64(&e, "zone_bytes_other_previous", st->other_bytes_previous);
  u64(&e, "reclaim_snapshots_waiting", st->reclaim_snapshots_waiting);
  u64(&e, "reclaim_oldest_snapshot_age_ms", st->reclaim_oldest_age_ms);
  u64(&e, "reclaim_zone_versions_waiting", st->reclaim_zone_versions_waiting);
  u64(&e, "reclaim_warnings", st->reclaim_warnings);
  u64(&e, "secondaries_expired_total", st->secondaries_expired);
  u64(&e, "secondaries_expired_stale", st->secondaries_expired_stale);
  u64(&e, "secondaries_expired_servfail", st->secondaries_expired_servfail);
  u64(&e, "not_ready_dropped", st->not_ready_dropped);
  str(&e, "db_state", db_state(st->db_state), 16);
  i64(&e, "db_start_ms", st->db_state_ms);
  u64(&e, "db_zones_unread", st->db_zones_unread);
  u64(&e, "db_start_dropped", st->db_start_dropped);
  str(&e, "store_fill", st->store_fill >= 0 && st->store_fill < 5 ? fill[st->store_fill] : fill[0], 16);
  i64(&e, "store_fill_since", st->store_fill_since);
  u64(&e, "updates_waiting", st->updates_waiting);
  u64(&e, "updates_running", st->updates_running);
  u64(&e, "updates_done", st->updates_done);
  u64(&e, "updates_dropped", st->updates_dropped);
  u64(&e, "updates_expired", st->updates_expired);
  u64(&e, "rrl_dropped", st->rrl_dropped);
  u64(&e, "rrl_slipped", st->rrl_slipped);
  u64(&e, "extended_errors_prohibited", st->ede_proh);
  u64(&e, "extended_errors_not_authoritative", st->ede_na);
  u64(&e, "extended_errors_not_supported", st->ede_ns);
  u64(&e, "extended_errors_other", st->ede_oth);
  u64(&e, "dnstap_truncated", st->dnstap_truncated);
  u64(&e, "dnstap_dropped_queue_full", st->dnstap_dropped_queue_full);
  u64(&e, "dnstap_dropped_not_connected", st->dnstap_dropped_not_connected);
  yes(&e, "dnstap_connected", st->dnstap_link == KARIDNS_DNSTAP_LINK_UP);
  u64(&e, "dnstap_reconnects", st->dnstap_reconnects);
  return end(a, &e);
}

/* "responses_" and the name of the RCODE; the first six always, the others when there were some */
static void rcode(enc_t *e, const char *what, int r, uint64_t v) {
  static const char *const n[KARIDNS_STATS_RCODES] = { "noerror", "formerr", "servfail", "nxdomain", "notimp", "refused", "yxdomain", "yxrrset", "nxrrset", "notauth", "notzone", "dsotypeni",
                                                       "rcode12", "rcode13", "rcode14", "rcode15" };
  char name[64];
  if (r > 5 && !v) return;
  snprintf(name, sizeof(name), "%s_%s", what, n[r]);
  u64(e, name, v);
}

bool ctrl_enc_stats(ctrl_wire_answer_t *a, const karidns_stats_total_t *t, int64_t dot) {
  enc_t e = begin(a);
  const uint64_t tls = dot < 0 ? 0 : (uint64_t)dot < t->tcp_queries ? (uint64_t)dot : t->tcp_queries;
  const uint64_t *const x = t->unzoned_responses;
  static const char *const out[2][3] = { { "transfers_out_tcp_done", "transfers_out_tcp_rejected", "transfers_out_tcp_aborted" },
                                         { "transfers_out_tls_done", "transfers_out_tls_rejected", "transfers_out_tls_aborted" } };
  u64(&e, "zones", t->zones);
  u64(&e, "queries_udp", t->queries_total - t->tcp_queries);
  u64(&e, "queries_tcp", t->tcp_queries - tls);
  if (dot >= 0) u64(&e, "queries_dot", tls);
  for (int r = 0; r < KARIDNS_STATS_RCODES; r++)
    rcode(&e, "responses", r, x[r] + (r == 0 ? t->responses_noerror + t->responses_nodata : r == 2 ? t->responses_servfail : r == 3 ? t->responses_nxdomain : r == 5 ? t->responses_refused : 0));
  u64(&e, "nodata_responses", t->responses_nodata);
  for (int r = 0; r < KARIDNS_STATS_RCODES; r++) rcode(&e, "unzoned_responses", r, x[r]);
  u64(&e, "edns_queries", t->edns_queries);
  u64(&e, "dnssec_ok_queries", t->dnssec_do_queries);
  u64(&e, "ecs_queries", t->ecs_queries);
  u64(&e, "notify_sent", t->notify_sent);
  u64(&e, "notify_acknowledged", t->notify_ack);
  u64(&e, "transfers_in_axfr", t->axfr_success);
  u64(&e, "transfers_in_ixfr", t->ixfr_success);
  u64(&e, "transfers_in_failures", t->xfer_failed);
  for (int p = 0; p < (dot >= 0 ? 2 : 1); p++)
    for (int r = 0; r < 3; r++) u64(&e, out[p][r], t->transfers_out[p][r]);
  u64(&e, "wirecache_hit", t->wirecache_hits);
  u64(&e, "wirecache_miss", t->wirecache_misses);
  u64(&e, "reload_failures", t->reload_failures);
  u64(&e, "alerts_active", t->alerts_active);
  u64(&e, "alerts_zones", t->alerts_zones);
  u64(&e, "alerts_check_us", t->alerts_check_us);
  u64(&e, "alerts_build_us", t->alerts_build_us);
  return end(a, &e);
}

/* What is written from r on (its header is left free) becomes one RECORD */
static size_t row_begin(enc_t *e) {
  const size_t at = e->n;
  e->ok = e->ok && e->cap - e->n >= CTL_TLV_HDR;
  if (e->ok) e->n += CTL_TLV_HDR;
  return at;
}
static void row_end(enc_t *e, size_t at) {
  if (!e->ok) return;
  ctl_put16(e->b + at, CTL_T_RECORD);
  ctl_put32(e->b + at + 2, (uint32_t)(e->n - at - CTL_TLV_HDR));
}

bool ctrl_enc_zone(ctrl_wire_answer_t *a, const zone_observatory_snapshot_t *z) {
  enc_t e = begin(a);
  const size_t at = row_begin(&e);
  str(&e, "zone", z->domain, sizeof(z->domain));
  str(&e, "view", z->view_name[0] ? z->view_name : "default", sizeof(z->view_name));
  str(&e, "role", z->is_secondary ? "secondary" : "primary", 16);
  u64(&e, "serial", z->soa_serial);
  i64(&e, "last_transfer_time", z->last_transfer_time > 0 ? z->last_transfer_time : 0);
  u64(&e, "queries_udp", z->queries_total - z->tcp_queries);
  u64(&e, "queries_tcp", z->tcp_queries);
  u64(&e, "responses_noerror", z->responses_noerror + z->responses_nodata);
  u64(&e, "responses_nxdomain", z->responses_nxdomain);
  u64(&e, "responses_servfail", z->responses_servfail);
  u64(&e, "responses_refused", z->responses_refused);
  u64(&e, "nodata_responses", z->responses_nodata);
  u64(&e, "edns_queries", z->edns_queries);
  u64(&e, "dnssec_ok_queries", z->dnssec_do_queries);
  u64(&e, "ecs_queries", z->ecs_queries);
  u64(&e, "rrl_dropped", z->rrl_dropped);
  u64(&e, "rrl_slipped", z->rrl_slipped);
  u64(&e, "notify_sent", z->notify_sent);
  u64(&e, "notify_acknowledged", z->notify_ack);
  u64(&e, "transfers_in_axfr", z->axfr_success);
  u64(&e, "transfers_in_ixfr", z->ixfr_success);
  u64(&e, "transfers_in_failures", z->xfer_failed);
  u64(&e, "wirecache_hit", z->wirecache_hits);
  u64(&e, "wirecache_miss", z->wirecache_misses);
  row_end(&e, at);
  return end(a, &e);
}

uint16_t ctrl_enc_too_many_views(ctrl_wire_answer_t *a) {
  a->len = 0;
  (void)ctrl_enc_text(a, "the zone is in too many views for one answer: name a view");
  return CTL_ST_TOO_LARGE;
}

bool ctrl_enc_cursor(ctrl_wire_answer_t *a, const char *cursor) { return !cursor[0] || ctl_tlv_put(a->tlv, a->cap, &a->len, CTL_T_CURSOR, cursor, strlen(cursor)) == CTL_OK; }

bool ctrl_enc_zonestatus(ctrl_wire_answer_t *a, const ctrl_zonestatus_t *z) {
  enc_t e = begin(a);
  u64(&e, "serial", z->serial);
  u64(&e, "refresh", z->refresh);
  if (z->database) {
    str(&e, "source", "database", 16);
    str(&e, "view", z->view, KARIDNS_VIEW_NAME_MAX);
    i64(&e, "source_id", z->source_id);
    str(&e, "result", z->result, 200);
  } else {
    u64(&e, "retry", z->retry);
    u64(&e, "expire", z->expire);
  }
  if (z->secondary) yes(&e, "expired", z->expired);
  return end(a, &e);
}

bool ctrl_enc_dbstatus(ctrl_wire_answer_t *a, int state, int64_t ms, uint64_t unread, uint64_t dropped) {
  enc_t e = begin(a);
  str(&e, "state", db_state(state), 16);
  i64(&e, "start_ms", ms);
  u64(&e, "zones_unread", unread);
  u64(&e, "start_dropped", dropped);
  return end(a, &e);
}

/* key[0..kn) = v[0..vn): a whole number is one, everything else, and what is named here, is text */
static void pair(enc_t *e, const char *key, size_t kn, const char *v, size_t vn, bool as_text) {
  static const char most[] = "18446744073709551615";
  char name[65], num[24];
  if (kn == 0 || kn >= sizeof(name)) {
    e->ok = false;
    return;
  }
  for (size_t i = 0; i < kn; i++) name[i] = isalnum((unsigned char)key[i]) || key[i] == '-' ? (char)tolower((unsigned char)key[i]) : '_';
  name[kn] = '\0';
  const size_t sign = vn > 1 && v[0] == '-';
  size_t digits = sign;
  while (digits < vn && v[digits] >= '0' && v[digits] <= '9') digits++;
  if (as_text || vn == 0 || digits != vn || vn - sign > (sign ? 18 : 20) || (vn == 20 && memcmp(v, most, 20) > 0)) {      /* (what no number of 64 bits can be sure to hold) */
    put(e, CTL_T_NAMED_TEXT, name, v, vn);
    return;
  }
  memcpy(num, v, vn);
  num[vn] = '\0';
  if (sign) i64(e, name, strtoll(num, NULL, 10));
  else u64(e, name, strtoull(num, NULL, 10));
}

bool ctrl_enc_lines(ctrl_wire_answer_t *a, const char *text) {
  enc_t e = begin(a);
  while (*text && e.ok) {
    const size_t n = strcspn(text, "\n"), k = strcspn(text, "=\n");
    if (k < n) pair(&e, text, k, text + k + 1, n - k - 1, false);
    text += n + (text[n] == '\n');
  }
  return end(a, &e);
}

/* Where the value of "view=" ends, v being its first octet and end the end of the line: a view can have any name, with spaces too, and "mode=" is what follows it */
static size_t view_len(const char *v, const char *end) {
  size_t n = strcspn(v, " \n");
  for (const char *p = v; end - p >= 6; p++) if (memcmp(p, " mode=", 6) == 0) n = (size_t)(p - v);
  return n;
}

bool ctrl_enc_rows(ctrl_wire_answer_t *a, const char *text) {
  static const char *const TEXTS[] = { "zone", "view", "mode", "state", "user", "last_exit", "breaker" };      /* (a user can be called 53) */
  enc_t e = begin(a);
  while (*text && e.ok) {
    const size_t n = strcspn(text, "\n");
    if (memchr(text, '=', n) == NULL) {      /* (a note, for example that lines are missing: it is no row) */
      text += n + (text[n] == '\n');
      continue;
    }
    const size_t at = row_begin(&e);
    for (size_t i = 0; i < n && e.ok;) {
      const size_t k = strcspn(text + i, "= \n");
      size_t w = strcspn(text + i, " \n");
      if (k == 4 && w > k && memcmp(text + i, "view", 4) == 0) w = k + 1 + view_len(text + i + k + 1, text + n);
      bool as_text = false;
      for (size_t j = 0; j < sizeof(TEXTS) / sizeof(TEXTS[0]); j++) as_text |= strlen(TEXTS[j]) == k && memcmp(TEXTS[j], text + i, k) == 0;
      if (k < w) pair(&e, text + i, k, text + i + k + 1, w - k - 1, as_text);
      i += w + 1;
    }
    row_end(&e, at);
    text += n + (text[n] == '\n');
  }
  return end(a, &e);
}

bool ctrl_enc_repl(ctrl_wire_answer_t *a, const repl_status_t *s, bool take) {
  static const char *const STATE[] = { "ok", "behind", "stale", "no-list", "refused" };
  enc_t e = begin(a);
  const size_t at = row_begin(&e);
  str(&e, "side", take ? "take" : "give", 8);
  str(&e, "view", s->view, sizeof(s->view));
  str(&e, "feed", s->feed, sizeof(s->feed));
  str(&e, "state", STATE[s->state], 16);
  str(&e, "why", s->why, sizeof(s->why));
  u64(&e, "zones", s->zones);
  u64(&e, "missing", s->missing);
  u64(&e, "unavailable", s->unavailable);
  u64(&e, "refused", s->refused);
  u64(&e, "held", s->held);
  if (s->age != CTL_AGE_NONE) u64(&e, "age", s->age);
  if (take) {
    str(&e, "upstream", s->upstream, sizeof(s->upstream));
    str(&e, "first", s->first, sizeof(s->first));
    i64(&e, "expires", s->expires);
  } else {
    yes(&e, "relay", s->relay);
    i64(&e, "whole", s->whole);
  }
  row_end(&e, at);
  return end(a, &e);
}

uint16_t ctrl_enc_reload(ctrl_wire_answer_t *a, const config_reload_result_t *r, const char *reply) {
  uint16_t st = CTL_ST_FAILED;
  const char *code = NULL;
  switch (r->status) {
    case CONFIG_RELOAD_OK:
      if (r->tls_refused > 0) code = "tls.cert.refused";
      else st = CTL_ST_OK, code = r->restart_needed[0] ? "conf.reload.restart-needed" : NULL;
      break;
    case CONFIG_RELOAD_ZONE_ERRORS: code = "zone.load.failed"; break;
    case CONFIG_RELOAD_POSTPONED: st = CTL_ST_POSTPONED; break;
    default: code = "conf.reload.failed"; break;
  }
  if (code) (void)ctrl_enc_code(a, code);
  (void)ctrl_enc_reply(a, reply);
  return st;
}
