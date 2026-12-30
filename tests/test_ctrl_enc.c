/*
 * test_ctrl_enc.c - the operations of the remote control channel on the wire (src/server/core/dns_ctrl_enc.c): what a request may have, and the values of the answers.  Every answer is read back
 * with the checks that a peer makes, and has to fit into the memory that karidns-ctrl gives its operation, also with the largest values there are.
 */
#include "dns_ctrl_enc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) { (void)path; (void)flags; (void)mode; (void)writable; return -1; }      /* (for the parser of the configuration, which is linked and not used) */

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define RUN(f) do { printf("  %s\n", #f); fflush(stdout); f(); } while (0)

static uint8_t g_b[262144];
static ctrl_wire_answer_t answer(uint16_t op) {
  memset(g_b, 0xee, sizeof(g_b));
  return (ctrl_wire_answer_t){ g_b, ctl_op_find(op)->resp_max - CTL_ENV_LEN, 0 };
}

/* the value of this name, on the first level or in row n; the message must be a right one, without a name twice and with names that `karidns-ctrl call` takes */
static const uint8_t *find(const uint8_t *b, size_t len, const char *name, uint16_t *tag, size_t *vl) {
  size_t off = 0;
  ctl_tlv_t t;
  const uint8_t *got = NULL;
  while (ctl_tlv_next(b, len, &off, &t) == 1) {
    const uint8_t *n, *v;
    size_t nl, l;
    if (t.tag < CTL_T_NAMED_U64 || t.tag > CTL_T_NAMED_BOOL) continue;
    ctl_tlv_named(&t, &n, &nl, &v, &l);
    CHECK(nl <= 64);
    for (size_t i = 0; i < nl; i++) CHECK((n[i] >= 'a' && n[i] <= 'z') || (n[i] >= '0' && n[i] <= '9') || n[i] == '_' || n[i] == '-');
    if (nl != strlen(name) || memcmp(n, name, nl) != 0) continue;
    CHECK(!got);
    got = v;
    *tag = t.tag;
    *vl = l;
  }
  return got;
}
static unsigned rows(const ctrl_wire_answer_t *a) {
  size_t off = 0;
  unsigned n = 0;
  ctl_tlv_t t;
  while (ctl_tlv_next(a->tlv, a->len, &off, &t) == 1) n += t.tag == CTL_T_RECORD;
  return n;
}
static ctl_tlv_t row(const ctrl_wire_answer_t *a, unsigned i) {
  size_t off = 0;
  ctl_tlv_t t;
  while (ctl_tlv_next(a->tlv, a->len, &off, &t) == 1) if (t.tag == CTL_T_RECORD && i-- == 0) return t;
  CHECK(0);
  return t;
}
static bool is_u64(const uint8_t *b, size_t len, const char *name, uint64_t v) { uint16_t t; size_t l; const uint8_t *p = find(b, len, name, &t, &l); return p && t == CTL_T_NAMED_U64 && ctl_get64(p) == v; }
static bool is_i64(const uint8_t *b, size_t len, const char *name, int64_t v) { uint16_t t; size_t l; const uint8_t *p = find(b, len, name, &t, &l); return p && t == CTL_T_NAMED_I64 && (int64_t)ctl_get64(p) == v; }
static bool is_str(const uint8_t *b, size_t len, const char *name, const char *v) { uint16_t t; size_t l; const uint8_t *p = find(b, len, name, &t, &l); return p && t == CTL_T_NAMED_TEXT && l == strlen(v) && memcmp(p, v, l) == 0; }
static bool is_yes(const uint8_t *b, size_t len, const char *name, bool v) { uint16_t t; size_t l; const uint8_t *p = find(b, len, name, &t, &l); return p && t == CTL_T_NAMED_BOOL && p[0] == v; }
static bool absent(const uint8_t *b, size_t len, const char *name) { uint16_t t; size_t l; return !find(b, len, name, &t, &l); }
static bool tlv_is(const ctrl_wire_answer_t *a, uint16_t tag, const char *v) { ctl_tlv_t t; return ctl_tlv_find(a->tlv, a->len, tag, &t) && t.len == strlen(v) && memcmp(t.val, v, t.len) == 0; }
#define A a.tlv, a.len
static void right(const ctrl_wire_answer_t *a) {
  CHECK(a->len <= a->cap && ctl_tlv_check(a->tlv, a->len) == CTL_OK);
  if (a->cap < sizeof(g_b)) CHECK(g_b[a->cap] == 0xee);
}

/* with less room nothing is written, and what was there stays */
#define SHORT(op, call) do { ctrl_wire_answer_t a = answer(op); CHECK(call); const size_t all = a.len; \
    for (size_t cap = 0; cap < all; cap += all < 600 ? 1 : 13) { a = answer(op); a.cap = cap; CHECK(!(call) && a.len == 0); for (size_t i = cap; i < cap + 20; i++) CHECK(g_b[i] == 0xee); } } while (0)

/* ==== requests ==== */

typedef struct { uint8_t b[3000]; size_t n; } req_t;
static void add(req_t *r, uint16_t tag, const void *v, size_t n) { CHECK(ctl_tlv_put(r->b, sizeof(r->b), &r->n, tag, v, n) == CTL_OK); }
static void add32(req_t *r, uint16_t tag, uint32_t v) { CHECK(ctl_tlv_put_u32(r->b, sizeof(r->b), &r->n, tag, v) == CTL_OK); }
static ctrl_args_t g_a;
static const char *g_why;
static uint16_t get(uint16_t op, const req_t *r) {
  const ctrl_wire_req_t q = { .op = op, .peer = "p", .tlv = r->b, .len = r->n };
  CHECK(ctl_tlv_check(r->b, r->n) == CTL_OK);
  return ctrl_args_get(&q, &g_a, &g_why);
}

static void arguments(void) {
  static const uint16_t OP[] = { CTL_OP_STATUS, CTL_OP_ZONESTATUS, CTL_OP_OBSERVATORY, CTL_OP_STATS, CTL_OP_OBSPAGE, CTL_OP_DBSTATUS, CTL_OP_STORE, CTL_OP_IPCSTATS, CTL_OP_PLUGINS, CTL_OP_RELOAD,
                                 CTL_OP_RELOAD_ZONE, CTL_OP_RECONFIG, CTL_OP_NOTIFY, CTL_OP_RETRANSFER, CTL_OP_ROLLBACK };
  /* which operation has what: n(othing is needed), z(one, needed), o(ptional zone), v(iew), s(erial), f(lag), p(age) */
  static const char *const HAS[] = { "n", "zv", "zv", "nov", "np", "n", "n", "n", "nov", "n", "zvsf", "n", "zvs", "zvs", "zvsf" };
  const uint8_t inst[16] = { 0 };
  for (size_t i = 0; i < sizeof(OP) / sizeof(OP[0]); i++) {
    const char *const h = HAS[i];
    const bool z = strchr(h, 'z') || strchr(h, 'o');
    req_t none = { .n = 0 }, one = { .n = 0 };
    CHECK(get(OP[i], &none) == (strchr(h, 'n') ? CTL_ST_OK : CTL_ST_BAD_REQUEST));
    CHECK(strchr(h, 'n') || strstr(g_why, "a zone is needed"));
    add(&none, CTL_T_IF_INSTANCE, inst, 16);
    add(&none, 0x0777, "x", 1);                /* a tag that nobody has to understand */
    CHECK(get(OP[i], &none) == (strchr(h, 'n') ? CTL_ST_OK : CTL_ST_BAD_REQUEST));
    if (z) add(&one, CTL_T_ZONE, "Example.Test", 12);
    const req_t zone = one;
    CHECK(get(OP[i], &one) == CTL_ST_OK && g_a.limit == CTRL_PAGE_MAX && !g_a.force && !g_a.has_serial);
    if (!z) { add(&one, CTL_T_ZONE, "a", 1); CHECK(get(OP[i], &one) == CTL_ST_BAD_REQUEST && strstr(g_why, "does not have")); }
    one = zone;
    add(&one, CTL_T_VIEW, "inside", 6);
    CHECK(get(OP[i], &one) == (strchr(h, 'v') ? CTL_ST_OK : CTL_ST_BAD_REQUEST) && (!strchr(h, 'v') || strcmp(g_a.view, "inside") == 0));
    one = zone;
    add32(&one, CTL_T_IF_SERIAL, 0xfffffffe);
    CHECK(get(OP[i], &one) == (strchr(h, 's') ? CTL_ST_OK : CTL_ST_BAD_REQUEST) && (!strchr(h, 's') || (g_a.has_serial && g_a.serial == 0xfffffffe)));
    for (uint32_t opt = 0; opt < 4; opt++) {   /* RELOAD has no option at all: 12.3 */
      one = zone;
      add32(&one, CTL_T_OPTIONS, opt);
      CHECK(get(OP[i], &one) == (strchr(h, 'f') && opt < 2 ? CTL_ST_OK : CTL_ST_BAD_REQUEST) && (!strchr(h, 'f') || opt > 1 || g_a.force == (opt == 1)));
    }
    static const uint16_t PAGE[] = { CTL_T_PATTERN, CTL_T_CURSOR };
    for (int k = 0; k < 2; k++) {
      one = zone;
      add(&one, PAGE[k], "a*", 2);
      CHECK(get(OP[i], &one) == (strchr(h, 'p') ? CTL_ST_OK : CTL_ST_BAD_REQUEST) && (!strchr(h, 'p') || strcmp(k ? g_a.cursor : g_a.pattern, "a*") == 0));
    }
    one = zone;
    add32(&one, CTL_T_LIMIT, 100000);
    CHECK(get(OP[i], &one) == (strchr(h, 'p') ? CTL_ST_OK : CTL_ST_BAD_REQUEST) && (!strchr(h, 'p') || g_a.limit == CTRL_PAGE_MAX));
    one = zone;
    add(&one, CTL_T_QUERY_REQUEST_ID, inst, 16);
    CHECK(get(OP[i], &one) == CTL_ST_BAD_REQUEST);
  }
}

static void bad_arguments(void) {
  static const struct { const char *z; size_t n; bool ok; const char *is; } Z[] = {
    { "a.test", 6, true, "a.test" }, { "a.test.", 7, true, "a.test." }, { "a\\046b.test", 11, true, "a\\.b.test" }, { ".", 1, true, "." }, { "a..b", 4, false, NULL }, { "a\0b", 3, false, NULL }, { "a\nb", 3, false, NULL },
    { "a\x7f", 2, false, NULL }, { "a\\", 2, false, NULL }, { "a\\999", 5, false, NULL },
  };
  char big[1004];
  for (size_t i = 0; i < sizeof(Z) / sizeof(Z[0]); i++) {
    req_t r = { .n = 0 };
    add(&r, CTL_T_ZONE, Z[i].z, Z[i].n);
    CHECK(get(CTL_OP_ZONESTATUS, &r) == (Z[i].ok ? CTL_ST_OK : CTL_ST_BAD_REQUEST));
    CHECK(Z[i].ok ? strcmp(g_a.zone, Z[i].is) == 0 : strcmp(g_why, "this is no zone name") == 0);
  }
  memset(big, 'a', sizeof(big));
  req_t r = { .n = 0 };
  add(&r, CTL_T_ZONE, big, sizeof(big));
  CHECK(get(CTL_OP_ZONESTATUS, &r) == CTL_ST_BAD_REQUEST);
  r.n = 0;
  add(&r, CTL_T_ZONE, "a", 1);
  add(&r, CTL_T_VIEW, big, 63);
  CHECK(get(CTL_OP_ZONESTATUS, &r) == CTL_ST_OK && strlen(g_a.view) == 63);
  r.n = 0;
  add(&r, CTL_T_ZONE, "a", 1);
  add(&r, CTL_T_VIEW, "a\tb", 3);
  CHECK(get(CTL_OP_ZONESTATUS, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "view"));
  r.n = 0;
  add(&r, CTL_T_VIEW, "a", 1);
  CHECK(get(CTL_OP_STATS, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "a view without a zone"));
  r.n = 0;
  CHECK(get(CTL_OP_OBSERVATORY, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "obspage"));
  r.n = 0;
  add32(&r, CTL_T_LIMIT, 0);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_BAD_REQUEST && strcmp(g_why, "limit is 0") == 0);
  r.n = 0;
  add32(&r, CTL_T_LIMIT, 7);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_OK && g_a.limit == 7);
  r.n = 0;
  add(&r, CTL_T_PATTERN, "*a*b*c*", 7);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_OK);
  r.n = 0;
  add(&r, CTL_T_PATTERN, "*a*b*c*d*", 9);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "more than 4"));
  r.n = 0;
  add(&r, CTL_T_PATTERN, big, 255);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_OK && strlen(g_a.pattern) == 255);
  r.n = 0;
  add(&r, CTL_T_PATTERN, "a\nb", 3);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "no pattern"));
  r.n = 0;
  add(&r, CTL_T_CURSOR, big, 64);
  CHECK(get(CTL_OP_OBSPAGE, &r) == CTL_ST_BAD_REQUEST && strstr(g_why, "no cursor"));
}

/* ==== answers ==== */

static void status(void) {
  static karidns_status_t s;
  ctrl_wire_answer_t a = answer(CTL_OP_STATUS);
  CHECK(ctrl_enc_status(&a, &s));
  right(&a);
  CHECK(is_str(A, "version", "") && is_str(A, "db_state", "none") && is_str(A, "store_fill", "none") && is_yes(A, "dnstap_connected", false) && is_i64(A, "zones", 0));
  /* every field has a value of its own */
  uint64_t n = 1000;
#define V(f) s.f = n++
  V(boot_time); V(last_configured_time); V(num_zones); V(xfers_running); V(tcp_clients); V(tcp_high_water); V(worker_threads); V(rrl_dropped); V(rrl_slipped); V(ede_proh); V(ede_na); V(ede_ns); V(ede_oth);
  V(dnstap_truncated); V(ncpus); V(db_bytes_resident); V(db_bytes_retired); V(other_bytes_resident); V(other_bytes_retired); V(db_bytes_previous); V(other_bytes_previous); V(debug_level);
  V(dnstap_dropped_queue_full); V(dnstap_dropped_not_connected); V(dnstap_reconnects); V(reclaim_snapshots_waiting); V(reclaim_oldest_age_ms); V(reclaim_zone_versions_waiting); V(reclaim_warnings);
  V(secondaries_expired); V(secondaries_expired_stale); V(secondaries_expired_servfail); V(not_ready_dropped); V(db_state_ms); V(db_zones_unread); V(db_start_dropped); V(store_fill_since); V(updates_waiting); V(updates_running); V(updates_done); V(updates_dropped); V(updates_expired);
#undef V
  strcpy(s.config_file, "/etc/k.conf"); strcpy(s.version, "0.8.0"); strcpy(s.hostname, "ns1"); strcpy(s.os_name, "FreeBSD"); strcpy(s.os_release, "15.1"); strcpy(s.machine, "arm64");
  s.frontend_alive = s.response_logging = true;
  s.db_state = KARIDNS_DB_STATE_READY;
  s.store_fill = KARIDNS_FILL_BLOCKED;
  s.dnstap_link = KARIDNS_DNSTAP_LINK_UP;
  a = answer(CTL_OP_STATUS);
  CHECK(ctrl_enc_status(&a, &s));
  right(&a);
  static const struct { const char *name; bool sign; } N[] = {
    { "boot_time", 1 }, { "last_configured_time", 1 }, { "zones", 1 }, { "transfers_running", 1 }, { "tcp_clients", 1 }, { "tcp_clients_high_water", 1 }, { "worker_threads", 1 }, { "rrl_dropped", 0 }, { "rrl_slipped", 0 },
    { "extended_errors_prohibited", 0 }, { "extended_errors_not_authoritative", 0 }, { "extended_errors_not_supported", 0 }, { "extended_errors_other", 0 }, { "dnstap_truncated", 0 }, { "cpus", 1 },
    { "zone_bytes_database_resident", 0 }, { "zone_bytes_database_retired", 0 }, { "zone_bytes_other_resident", 0 }, { "zone_bytes_other_retired", 0 }, { "zone_bytes_database_previous", 0 },
    { "zone_bytes_other_previous", 0 }, { "debug_level", 1 }, { "dnstap_dropped_queue_full", 0 }, { "dnstap_dropped_not_connected", 0 }, { "dnstap_reconnects", 0 }, { "reclaim_snapshots_waiting", 0 },
    { "reclaim_oldest_snapshot_age_ms", 0 }, { "reclaim_zone_versions_waiting", 0 }, { "reclaim_warnings", 0 }, { "secondaries_expired_total", 0 }, { "secondaries_expired_stale", 0 },
    { "secondaries_expired_servfail", 0 }, { "not_ready_dropped", 0 }, { "db_start_ms", 1 }, { "db_zones_unread", 0 }, { "db_start_dropped", 0 }, { "store_fill_since", 1 }, { "updates_waiting", 0 }, { "updates_running", 0 }, { "updates_done", 0 }, { "updates_dropped", 0 }, { "updates_expired", 0 },
  };
  for (size_t i = 0; i < sizeof(N) / sizeof(N[0]); i++) CHECK(N[i].sign ? is_i64(A, N[i].name, 1000 + (int64_t)i) : is_u64(A, N[i].name, 1000 + i));
  CHECK(is_str(A, "config_file", "/etc/k.conf") && is_str(A, "version", "0.8.0") && is_str(A, "hostname", "ns1") && is_str(A, "os", "FreeBSD") && is_str(A, "os_release", "15.1") && is_str(A, "machine", "arm64"));
  CHECK(is_yes(A, "frontend_alive", true) && is_yes(A, "query_logging", false) && is_yes(A, "response_logging", true) && is_yes(A, "dnstap_connected", true) && is_str(A, "db_state", "ready") && is_str(A, "store_fill", "blocked"));
  s.db_state = KARIDNS_DB_STATE_STARTING;
  s.store_fill = 77;
  s.dnstap_link = KARIDNS_DNSTAP_LINK_DOWN;
  a = answer(CTL_OP_STATUS);
  CHECK(ctrl_enc_status(&a, &s) && is_str(A, "db_state", "starting") && is_str(A, "store_fill", "none") && is_yes(A, "dnstap_connected", false));
  SHORT(CTL_OP_STATUS, ctrl_enc_status(&a, &s));
  /* the longest strings, without their NUL; the counters of karidns-ctrl (docs/kdctl1-spec.md 15) come behind: about 35, of at most 40 octets */
  memset(&s, 0xff, sizeof(s));
  memset(s.config_file, 'c', sizeof(s.config_file)); memset(s.version, 'v', sizeof(s.version)); memset(s.hostname, 'h', sizeof(s.hostname));
  memset(s.os_name, 'n', sizeof(s.os_name)); memset(s.os_release, 'r', sizeof(s.os_release)); memset(s.machine, 'm', sizeof(s.machine));
  s.frontend_alive = s.query_logging = s.response_logging = true;
  a = answer(CTL_OP_STATUS);
  CHECK(ctrl_enc_status(&a, &s));
  right(&a);
  printf("    (the longest STATUS: %zu octets of %zu)\n", a.len, a.cap);
  CHECK(a.len <= 2500);                        /* (what karidns-ctrl adds: test_ctrl_serve) */
}

static void stats(void) {
  static karidns_stats_total_t t;
  uint64_t *const f = (uint64_t *)(void *)&t;
  for (size_t i = 0; i < sizeof(t) / 8; i++) f[i] = 1u << (i % 30);
  t.queries_total = 1000;
  t.tcp_queries = 300;
  t.unzoned_responses[9] = 0;
  ctrl_wire_answer_t a = answer(CTL_OP_STATS);
  CHECK(ctrl_enc_stats(&a, &t, -1));
  right(&a);
  const uint64_t *const x = t.unzoned_responses;
  CHECK(is_u64(A, "zones", t.zones) && is_u64(A, "queries_udp", 700) && is_u64(A, "queries_tcp", 300) && absent(A, "queries_dot"));
  CHECK(is_u64(A, "responses_noerror", t.responses_noerror + t.responses_nodata + x[0]) && is_u64(A, "responses_formerr", x[1]) && is_u64(A, "responses_servfail", t.responses_servfail + x[2]) &&
        is_u64(A, "responses_nxdomain", t.responses_nxdomain + x[3]) && is_u64(A, "responses_notimp", x[4]) && is_u64(A, "responses_refused", t.responses_refused + x[5]) && is_u64(A, "responses_yxdomain", x[6]) &&
        absent(A, "responses_notauth") && is_u64(A, "responses_rcode15", x[15]) && is_u64(A, "unzoned_responses_noerror", x[0]) && absent(A, "unzoned_responses_notauth") && is_u64(A, "nodata_responses", t.responses_nodata));
  CHECK(is_u64(A, "edns_queries", t.edns_queries) && is_u64(A, "dnssec_ok_queries", t.dnssec_do_queries) && is_u64(A, "ecs_queries", t.ecs_queries) && is_u64(A, "notify_sent", t.notify_sent) &&
        is_u64(A, "notify_acknowledged", t.notify_ack) && is_u64(A, "transfers_in_axfr", t.axfr_success) && is_u64(A, "transfers_in_ixfr", t.ixfr_success) && is_u64(A, "transfers_in_failures", t.xfer_failed));
  CHECK(is_u64(A, "wirecache_hit", t.wirecache_hits) && is_u64(A, "wirecache_miss", t.wirecache_misses) && is_u64(A, "reload_failures", t.reload_failures) && is_u64(A, "alerts_active", t.alerts_active) &&
        is_u64(A, "alerts_zones", t.alerts_zones) && is_u64(A, "alerts_check_us", t.alerts_check_us) && is_u64(A, "alerts_build_us", t.alerts_build_us));
  CHECK(is_u64(A, "transfers_out_tcp_done", t.transfers_out[0][0]) && is_u64(A, "transfers_out_tcp_rejected", t.transfers_out[0][1]) && is_u64(A, "transfers_out_tcp_aborted", t.transfers_out[0][2]) &&
        absent(A, "transfers_out_tls_done") && absent(A, "transfers_out_tls_rejected") && absent(A, "transfers_out_tls_aborted"));
  a = answer(CTL_OP_STATS);
  CHECK(ctrl_enc_stats(&a, &t, 100) && is_u64(A, "queries_tcp", 200) && is_u64(A, "queries_dot", 100));      /* (a listener of DNS over TLS: its queries and transfers are apart) */
  CHECK(is_u64(A, "transfers_out_tcp_done", t.transfers_out[0][0]) && is_u64(A, "transfers_out_tls_done", t.transfers_out[1][0]) && is_u64(A, "transfers_out_tls_rejected", t.transfers_out[1][1]) &&
        is_u64(A, "transfers_out_tls_aborted", t.transfers_out[1][2]));
  a = answer(CTL_OP_STATS);
  CHECK(ctrl_enc_stats(&a, &t, 301) && is_u64(A, "queries_tcp", 0) && is_u64(A, "queries_dot", 300));      /* (two counters that are read one after the other) */
  SHORT(CTL_OP_STATS, ctrl_enc_stats(&a, &t, 0));
  memset(&t, 0, sizeof(t));                    /* the first six are there also when there were none */
  a = answer(CTL_OP_STATS);
  CHECK(ctrl_enc_stats(&a, &t, -1) && is_u64(A, "responses_formerr", 0) && is_u64(A, "unzoned_responses_refused", 0) && absent(A, "responses_yxdomain"));
}

static void zones(void) {
  static zone_observatory_snapshot_t z;
  ctrl_wire_answer_t a = answer(CTL_OP_OBSPAGE);
  strcpy(z.domain, "example.test.");
  z.soa_serial = 0xffffffff;
  z.queries_total = 10; z.tcp_queries = 3; z.responses_noerror = 5; z.responses_nodata = 2; z.responses_nxdomain = 11; z.responses_servfail = 12; z.responses_refused = 13; z.edns_queries = 14; z.dnssec_do_queries = 15;
  z.ecs_queries = 16; z.rrl_dropped = 17; z.rrl_slipped = 18; z.notify_sent = 19; z.notify_ack = 20; z.axfr_success = 21; z.ixfr_success = 22; z.xfer_failed = 23; z.wirecache_hits = 24; z.wirecache_misses = 25;
  z.last_transfer_time = -1;
  CHECK(ctrl_enc_zone(&a, &z));
  z.is_secondary = true;
  z.last_transfer_time = 1700000000;
  strcpy(z.view_name, "inside");
  CHECK(ctrl_enc_zone(&a, &z) && ctrl_enc_cursor(&a, "") && ctrl_enc_cursor(&a, "1.2.3f"));
  right(&a);
  CHECK(rows(&a) == 2 && tlv_is(&a, CTL_T_CURSOR, "1.2.3f"));
  ctl_tlv_t t = row(&a, 0);
#define R t.val, t.len
  CHECK(is_str(R, "zone", "example.test.") && is_str(R, "view", "default") && is_str(R, "role", "primary") && is_u64(R, "serial", 0xffffffff) && is_i64(R, "last_transfer_time", 0));
  static const struct { const char *n; uint64_t v; } N[] = { { "queries_udp", 7 }, { "queries_tcp", 3 }, { "responses_noerror", 7 }, { "nodata_responses", 2 }, { "responses_nxdomain", 11 }, { "responses_servfail", 12 },
    { "responses_refused", 13 }, { "edns_queries", 14 }, { "dnssec_ok_queries", 15 }, { "ecs_queries", 16 }, { "rrl_dropped", 17 }, { "rrl_slipped", 18 }, { "notify_sent", 19 }, { "notify_acknowledged", 20 },
    { "transfers_in_axfr", 21 }, { "transfers_in_ixfr", 22 }, { "transfers_in_failures", 23 }, { "wirecache_hit", 24 }, { "wirecache_miss", 25 } };
  for (size_t i = 0; i < sizeof(N) / sizeof(N[0]); i++) CHECK(is_u64(R, N[i].n, N[i].v));
  t = row(&a, 1);
  CHECK(is_str(R, "view", "inside") && is_str(R, "role", "secondary") && is_i64(R, "last_transfer_time", 1700000000));
  SHORT(CTL_OP_OBSPAGE, ctrl_enc_zone(&a, &z));
  /* a whole page of the longest names, in octets and in TLVs (4,096 in a message) */
  memset(z.domain, 'd', sizeof(z.domain));
  memset(z.view_name, 'v', sizeof(z.view_name));
  a = answer(CTL_OP_OBSPAGE);
  for (int i = 0; i < CTRL_PAGE_MAX; i++) CHECK(ctrl_enc_zone(&a, &z));
  CHECK(ctrl_enc_cursor(&a, "123456789012345678901234567890123456789012345678901234567890123"));
  right(&a);
  CHECK(rows(&a) == CTRL_PAGE_MAX);
  a = answer(CTL_OP_OBSERVATORY);              /* one zone in some views */
  for (int i = 0; i < 3; i++) CHECK(ctrl_enc_zone(&a, &z));
  right(&a);
  while (ctrl_enc_zone(&a, &z)) { }            /* in too many */
  CHECK(ctrl_enc_too_many_views(&a) == CTL_ST_TOO_LARGE && rows(&a) == 0 && tlv_is(&a, CTL_T_TEXT, "the zone is in too many views for one answer: name a view"));
  right(&a);
}

static void zone_and_database(void) {
  ctrl_wire_answer_t a = answer(CTL_OP_ZONESTATUS);
  ctrl_zonestatus_t z = { .serial = 7, .refresh = 1, .retry = 2, .expire = 3 };
  CHECK(ctrl_enc_zonestatus(&a, &z));
  right(&a);
  CHECK(is_u64(A, "serial", 7) && is_u64(A, "refresh", 1) && is_u64(A, "retry", 2) && is_u64(A, "expire", 3) && absent(A, "source") && absent(A, "expired"));
  z.secondary = true;
  a = answer(CTL_OP_ZONESTATUS);
  CHECK(ctrl_enc_zonestatus(&a, &z) && is_yes(A, "expired", false));
  z.expired = true;
  a = answer(CTL_OP_ZONESTATUS);
  static char longest[2560];                   /* the most text that `zonestatus` makes, behind the values */
  memset(longest, 'x', sizeof(longest) - 1);
  CHECK(ctrl_enc_zonestatus(&a, &z) && ctrl_enc_reply(&a, longest) && is_yes(A, "expired", true) && tlv_is(&a, CTL_T_TEXT, longest));
  right(&a);
  z = (ctrl_zonestatus_t){ .serial = 7, .refresh = 1, .database = true, .view = "v", .result = "applied", .source_id = -5 };
  a = answer(CTL_OP_ZONESTATUS);
  CHECK(ctrl_enc_zonestatus(&a, &z));
  right(&a);
  CHECK(is_u64(A, "serial", 7) && absent(A, "retry") && is_str(A, "source", "database") && is_str(A, "view", "v") && is_str(A, "result", "applied") && is_i64(A, "source_id", -5));
  SHORT(CTL_OP_ZONESTATUS, ctrl_enc_zonestatus(&a, &z));
  a = answer(CTL_OP_DBSTATUS);
  CHECK(ctrl_enc_dbstatus(&a, KARIDNS_DB_STATE_STARTING, 5, 6, 7));
  right(&a);
  CHECK(is_str(A, "state", "starting") && is_i64(A, "start_ms", 5) && is_u64(A, "zones_unread", 6) && is_u64(A, "start_dropped", 7));
  SHORT(CTL_OP_DBSTATUS, ctrl_enc_dbstatus(&a, 0, 0, 0, 0));
}

static void texts(void) {
  static const struct { const char *in, *out; } T[] = {
    { "OK\n", NULL }, { "OK reloaded\n", "reloaded" }, { "ERROR zone not found\n", "zone not found" }, { "OK serial=1\nStore: off\n", "serial=1\nStore: off" }, { "zone a: unchanged\n", "zone a: unchanged" }, { "ERROR", NULL }, { "", NULL },
  };
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
    ctrl_wire_answer_t a = answer(CTL_OP_NOTIFY);
    CHECK(ctrl_enc_reply(&a, T[i].in));
    right(&a);
    CHECK(T[i].out ? tlv_is(&a, CTL_T_TEXT, T[i].out) : a.len == 0);
  }
  /* too long: cut, and never in the middle of a character */
  static char s[70000];
  memset(s, 'x', sizeof(s) - 1);
  for (int k = 0; k < 4; k++) {
    ctrl_wire_answer_t a = answer(CTL_OP_NOTIFY);
    memset(s, 'x', sizeof(s) - 1);
    memcpy(s + a.cap - CTL_TLV_HDR - k, "\xe2\x82\xac", 3);
    CHECK(ctrl_enc_text(&a, s));
    right(&a);
    ctl_tlv_t t;
    CHECK(ctl_tlv_find(a.tlv, a.len, CTL_T_TEXT, &t) && t.len == a.cap - CTL_TLV_HDR - (size_t)(k == 3 ? 0 : k));
  }
  ctrl_wire_answer_t a = answer(CTL_OP_NOTIFY);
  a.cap = 5;
  CHECK(ctrl_enc_text(&a, "text") && a.len == 0);
  a = answer(CTL_OP_NOTIFY);
  CHECK(ctrl_enc_reply(&a, s));                /* (4,095 octets are looked at) */
  right(&a);
  CHECK(ctrl_enc_code(&a, "a.b") == false);
}

static void lines_and_rows(void) {
  ctrl_wire_answer_t a = answer(CTL_OP_IPCSTATS);
  CHECK(ctrl_enc_lines(&a, "ipc.router.worker.spilled=0\nipcworker.12.queries=18446744073709551615\nstore.state=on-disk\nneg=-42\nbig=18446744073709551616\nlow=-9223372036854775809\nlong=184467440737095516150\nwith-Dash=3\nsize=1.5\nempty=\nno line\nlast=7"));
  right(&a);
  CHECK(is_u64(A, "ipc_router_worker_spilled", 0) && is_u64(A, "ipcworker_12_queries", UINT64_MAX) && is_str(A, "store_state", "on-disk") && is_i64(A, "neg", -42) && is_str(A, "big", "18446744073709551616") &&
        is_str(A, "low", "-9223372036854775809") && is_str(A, "long", "184467440737095516150") && is_u64(A, "with-dash", 3) && is_str(A, "size", "1.5") && is_str(A, "empty", "") && is_u64(A, "last", 7));
  SHORT(CTL_OP_IPCSTATS, ctrl_enc_lines(&a, "a.b=1\nc=2\n"));
  a = answer(CTL_OP_IPCSTATS);
  CHECK(!ctrl_enc_lines(&a, "a=1\naaaaaaaaaabbbbbbbbbbccccccccccddddddddddeeeeeeeeeeffffffffffggggg=1\n") && a.len == 0);      /* a name of 65: nothing of ours, and never half an answer */
  /* the largest `ipcstats` there is: 128 workers with eight lines each */
  static char s[70000];
  size_t n = 0;
  for (int w = 0; w < 128; w++) for (int k = 0; k < 8; k++) n += (size_t)snprintf(s + n, sizeof(s) - n, "ipcworker.%d.admit_dropped_stale%d=18446744073709551615\n", w, k);
  a = answer(CTL_OP_IPCSTATS);
  CHECK(ctrl_enc_lines(&a, s));
  right(&a);
  a = answer(CTL_OP_PLUGINS);
  CHECK(ctrl_enc_rows(&a, "zone=a.test. view=- mode=guarded state=up pid=77 user=53 starts=1 last_exit=- breaker=closed\nzone=b view=v word u=5 pid=0\n... and more, cut\n"));
  right(&a);
  CHECK(rows(&a) == 2);
  ctl_tlv_t t = row(&a, 0);
  CHECK(is_str(R, "zone", "a.test.") && is_str(R, "view", "-") && is_u64(R, "pid", 77) && is_str(R, "user", "53") && is_u64(R, "starts", 1) && is_str(R, "breaker", "closed"));
  t = row(&a, 1);
  CHECK(is_str(R, "zone", "b") && is_u64(R, "u", 5) && is_u64(R, "pid", 0));
  /* the feeds */
  repl_status_t f = { .view = "v", .feed = "all", .state = REPL_ST_NO_LIST, .why = "the catalog zone 'c.test.' has not been received yet", .zones = 7, .unavailable = 2, .age = CTL_AGE_NONE, .whole = 5, .relay = true };
  a = answer(CTL_OP_REPLSTATUS);
  CHECK(ctrl_enc_repl(&a, &f, false));
  f = (repl_status_t){ .feed = "from", .state = REPL_ST_OK, .zones = 3, .age = 12, .upstream = "ns1", .up = 1, .nup = 2, .expires = 99, .first = "x.test." };
  CHECK(ctrl_enc_repl(&a, &f, true) && rows(&a) == 2);
  right(&a);
  t = row(&a, 0);
  CHECK(is_str(R, "side", "give") && is_str(R, "view", "v") && is_str(R, "feed", "all") && is_str(R, "state", "no-list") && is_u64(R, "zones", 7) && is_u64(R, "unavailable", 2) && is_u64(R, "missing", 0));
  CHECK(is_str(R, "why", "the catalog zone 'c.test.' has not been received yet") && !is_u64(R, "age", 0));
  t = row(&a, 1);
  CHECK(is_str(R, "side", "take") && is_str(R, "state", "ok") && is_u64(R, "age", 12) && is_str(R, "upstream", "ns1") && is_str(R, "first", "x.test."));
  SHORT(CTL_OP_REPLSTATUS, ctrl_enc_repl(&a, &f, true));
  /* names of views as the configuration allows them */
  static const char *const VIEW[] = { "my view", "a  b ", " x", "v=1 state=up", "in mode=free", "mode=", "=" };
  for (size_t i = 0; i < sizeof(VIEW) / sizeof(VIEW[0]); i++) {
    char l[200];
    snprintf(l, sizeof(l), "zone=a.test. view=%s mode=guarded state=down pid=5\nzone=b view=- mode=free pid=6\n", VIEW[i]);
    a = answer(CTL_OP_PLUGINS);
    CHECK(ctrl_enc_rows(&a, l) && rows(&a) == 2);
    right(&a);
    t = row(&a, 0);
    CHECK(is_str(R, "zone", "a.test.") && is_str(R, "view", VIEW[i]) && is_str(R, "mode", "guarded") && is_str(R, "state", "down") && is_u64(R, "pid", 5));
    t = row(&a, 1);
    CHECK(is_str(R, "view", "-") && is_u64(R, "pid", 6));
  }
  SHORT(CTL_OP_PLUGINS, ctrl_enc_rows(&a, "zone=a pid=1\nzone=b pid=2\n"));
  a = answer(CTL_OP_PLUGINS);
  CHECK(ctrl_enc_rows(&a, "") && a.len == 0);
}

static void reloads(void) {
  static const struct { config_reload_status_t s; int tls; const char *restart; uint16_t st; const char *code; } T[] = {
    { CONFIG_RELOAD_OK, 0, "", CTL_ST_OK, NULL }, { CONFIG_RELOAD_OK, -1, "", CTL_ST_OK, NULL }, { CONFIG_RELOAD_OK, 2, "", CTL_ST_FAILED, "tls.cert.refused" }, { CONFIG_RELOAD_OK, 0, "port", CTL_ST_OK, "conf.reload.restart-needed" },
    { CONFIG_RELOAD_ZONE_ERRORS, 0, "", CTL_ST_FAILED, "zone.load.failed" }, { CONFIG_RELOAD_READ_ERROR, 0, "", CTL_ST_FAILED, "conf.reload.failed" }, { CONFIG_RELOAD_PARSE_ERROR, 0, "", CTL_ST_FAILED, "conf.reload.failed" },
    { CONFIG_RELOAD_REJECTED, 0, "", CTL_ST_FAILED, "conf.reload.failed" }, { CONFIG_RELOAD_POSTPONED, 0, "", CTL_ST_POSTPONED, NULL },
  };
  for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
    config_reload_result_t r = { .status = T[i].s, .tls_refused = T[i].tls };
    strcpy(r.restart_needed, T[i].restart);
    ctrl_wire_answer_t a = answer(CTL_OP_RELOAD);
    CHECK(ctrl_enc_reload(&a, &r, "OK said\n") == T[i].st && tlv_is(&a, CTL_T_TEXT, "said"));
    right(&a);
    ctl_tlv_t t;
    CHECK(T[i].code ? tlv_is(&a, CTL_T_DETAIL_CODE, T[i].code) : !ctl_tlv_find(a.tlv, a.len, CTL_T_DETAIL_CODE, &t));
    /* karidns-ctrl keeps 176 octets of it for a client that asks again: the code has to be among them */
    CHECK(!T[i].code || strlen(T[i].code) + CTL_TLV_HDR <= CTL_IDEM_RESULT);
  }
}

int main(void) {
  printf("test_ctrl_enc\n");
  RUN(arguments);
  RUN(bad_arguments);
  RUN(status);
  RUN(stats);
  RUN(zones);
  RUN(zone_and_database);
  RUN(texts);
  RUN(lines_and_rows);
  RUN(reloads);
  printf("OK\n");
  return 0;
}
