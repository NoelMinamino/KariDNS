#include "dns_dynamic_update.h"
#include "dns_notify.h"
#include "dns_update_apply.h"
#include "dns_server_internal.h"
#include "dns_wire.h"
#include "dns_query_engine.h"
#include "dns_utils.h"
#include "dns_zone_image.h"
#include "dns_axfr_ixfr.h"
#include "dns_catalog_zone.h"
#include "dns_snapshot_rcu.h"
#include "dns_config_parser.h"
#include "dns_log.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 頂点の SOA のシリアルを 1 増やし、新しいシリアルを返す。0 は失敗 (SOA が無い、arena の確保失敗)。
 * 増やした結果の 0 は 1 にするので、成功時に 0 は返らない。 */
/* RFC 1982 serial arithmetic: a > b */
static bool serial_gt(uint32_t a, uint32_t b) {
  return (a < b && (b - a) > 0x80000000u) || (a > b && (a - b) < 0x80000000u);
}

/* The serial after an UPDATE that changed the zone (BIND 9.20 lib/dns/update.c dns_update_soaserial(), method = serial-update-method):
 * increment adds 1 (RFC 1982; 0 is skipped), unixtime uses the clock, date uses YYYYMMDD00 of the local date.  A unixtime / date value that is
 * not greater than the current serial falls back to increment, as BIND does. */
uint32_t update_next_serial(uint32_t serial, int method, time_t now) {
  uint32_t ns = serial + 1;
  if (ns == 0) ns = 1;
  if (method == SUM_INCREMENT) return ns;
  uint32_t cand = 0;
  if (method == SUM_UNIXTIME) {
    cand = (uint32_t)now;
  } else {
    struct tm tmv, *tm = localtime_r(&now, &tmv);
    if (tm) cand = (uint32_t)(((tm->tm_year + 1900) * 10000) + ((tm->tm_mon + 1) * 100) + tm->tm_mday) * 100;
  }
  return (cand != 0 && serial_gt(cand, serial)) ? cand : ns;
}

uint32_t bump_soa_serial_in_arena(zone_arena_t *arena, const char *zone_name) {
  return bump_soa_serial_method(arena, zone_name, SUM_INCREMENT, 0);
}

/* Writes serial as the serial of the SOA record i of the arena (arena_strdup, then the cached form is made again).  false: out of memory. */
static bool soa_write_serial(zone_arena_t *arena, size_t i, uint32_t serial) {
  char buf[32];
  snprintf(buf, sizeof(buf), "%u", serial);
  /* [C-2] arena_strdup 失敗時は NULL が代入されることを防ぐ */
  char *new_rdata = arena_strdup(arena, buf);
  if (!new_rdata) return false;
  arena->records[i].rdata[2] = new_rdata;
  arena->records[i].is_cached = false;
  dns_record_preparse_cache(arena, &arena->records[i]);
  return true;
}

uint32_t bump_soa_serial_method(zone_arena_t *arena, const char *zone_name, int method, time_t now) {
  if (!arena || !zone_name) return 0;
  uint32_t new_serial = 0;
  /* B8t-1: a zone can hold several apex SOA RRs (tinydns locations, tags), all with the one zone serial (RFC 2181 §6.1):
   * every one gets the new serial, computed once from the first. */
  for (size_t i = 0; i < arena->count; i++) {
    if (arena->records[i].type_code == 6 && domain_names_match_ci(arena->records[i].name, zone_name) && arena->records[i].rdata_count >= 3) {
      if (arena->records[i].rdata[2]) {
        if (new_serial == 0) {
          new_serial = update_next_serial((uint32_t)strtoul(arena->records[i].rdata[2], NULL, 10), method, now);
        }
        if (!soa_write_serial(arena, i, new_serial)) {
          syslog(LOG_ERR, "[Update] arena_strdup failed bumping SOA serial; aborting update");
          return 0;
        }
      }
    }
  }
  return new_serial;
}

/* karictl rollback, and an UPDATE with a SOA: every apex SOA RR of the zone gets `serial` (the SOA RRs of one zone have one serial).  false: no SOA, or out of memory. */
bool set_soa_serial_in_arena(zone_arena_t *arena, const char *zone_name, uint32_t serial) {
  if (!arena || !zone_name) return false;
  bool found = false;
  for (size_t i = 0; i < arena->count; i++) {
    if (arena->records[i].type_code == 6 && domain_names_match_ci(arena->records[i].name, zone_name) && arena->records[i].rdata_count >= 3 &&
        arena->records[i].rdata[2]) {
      if (!soa_write_serial(arena, i, serial)) return false;
      found = true;
    }
  }
  return found;
}

/* batch 14, category update (BIND lib/ns/update.c update_log(): "updating zone 'z/IN': update failed: <reason> (<RCODE>)", INFO): why an UPDATE
 * the zone is authoritative for was not applied.  Only the reasons the client causes; the server-side failures (SERVFAIL) log themselves. */
void update_log_failure(const zone_db_entry_t *entry, const char *client_ip, int rcode, const update_result_t *res) {
  if (!logev_wanted(LOGC_UPDATE, LOG_LVL_INFO)) return;
  char zn[512], tn[32], what[320];
  logev_name_text(entry->domain, zn, sizeof(zn));
  const char *why;
  what[0] = '\0';
  switch (rcode) {
    case 1: why = "malformed update message"; break;
    case 3: case 6: case 7: case 8: why = "prerequisite not satisfied"; break;
    case 10: why = "name outside the zone"; break;
    case 5:
      if (res->why == UPD_WHY_POLICY) {
        char dn[300];
        logev_name_text(res->deny_name, dn, sizeof(dn));
        snprintf(what, sizeof(what), ": %s %s", dn, format_type_name(res->deny_type, tn, sizeof(tn)));
        why = "rejected by secure update";
      } else if (res->why == UPD_WHY_TOO_MANY) {
        why = "too many records in the update message";
      } else if (res->why == UPD_WHY_DELEG) {
        why = "a delegation type (DELEG) at the zone apex, at a wildcard or at a name that is no delegation";
      } else {
        why = "refused";
      }
      break;
    default: return;
  }
  logev_post(LOGC_UPDATE, LOG_LVL_INFO, client_ip, query_client_port(), "updating zone '%s/IN': update failed: %s (%s)%s", zn, why, dns_rcode_name((unsigned)rcode), what);
}

/* Design note (review dns_dynamic_update.c [11]): an UPDATE builds the whole next version of the zone (thaw, apply, index, freeze) and holds the zone's
 * writer_lock for that time (an outbound transfer of the zone does not hold it up: it sends the version it pinned, R11).  That is the cost of the
 * immutable image design (readers never see a half-built zone, no lock on the query path); an incremental image update would be a change of that
 * design, not of this function.  Dynamic Update is transient in KariDNS (lost on reload), meant for small, infrequent changes. */
static _Thread_local update_who_t t_update_who;
static _Thread_local bool t_update_passed;
static _Thread_local uint64_t t_update_rules;          /* 0.8: rules_gen of the configuration that allowed the update (0: not known) */
static _Thread_local update_again_t t_update_again;
void update_judged_by(const server_config_t *cfg) {
  t_update_rules = cfg ? cfg->rules_gen : 0;
  t_update_again = UPDATE_DONE;
}
/* 0.8: a reload has the zone, for seconds when its files are big: the updates of other zones do not wait for that (dns_update_queue.c) */
bool update_zone_is_held(const zone_db_entry_t *entry) { return atomic_load_explicit(&zone_xr(entry)->read_hold, memory_order_relaxed); }
update_again_t update_again(void) {
  const update_again_t again = t_update_again;
  t_update_again = UPDATE_DONE;
  t_update_rules = 0;
  return again;
}
void update_who(update_who_t who) { t_update_who = who; }
bool update_is_not_here(void) { return t_update_who != UPDATE_HERE; }
bool update_is_handed_over(void) { return t_update_who == UPDATE_HANDED_OVER; }
bool update_passed(void) {
  const bool passed = t_update_passed;
  t_update_passed = false;
  return passed;
}

/* update_policy_prescan(): the types at a name of the version that is served, but for the records that only some clients see, which such an UPDATE leaves alone */
static bool update_all_types(void *zone, const char *name, const update_policy_t *pol, const char *signer, uint16_t *denied) {
  const zone_image_t *const img = zone;
  const uint32_t id = img ? zone_image_find_name(img, name) : ZONE_IMAGE_NONE;
  if (id == ZONE_IMAGE_NONE) return true;
  const uint32_t first = zone_image_name_first_rr(img, id), n = zone_image_name_rr_count(img, id);
  uint32_t last = 0x10000;                 /* (no type) */
  for (uint32_t rr = first; rr < first + n; rr++) {
    const uint16_t type = zone_image_rr_type(img, rr);
    const zone_image_ext_t *const x = zone_image_rr_ext(img, rr);
    if (type == last || (x && (x->ttd != 0 || x->loc[0] || x->loc[1] || x->ecs_tag_off || x->loc_tag_off))) continue;
    if (!update_policy_allows(pol, signer, name, type)) {
      *denied = type;
      return false;
    }
    last = type;
  }
  return true;
}

int update_prescan(const uint8_t *req, size_t req_len, zone_db_entry_t *entry, const update_policy_t *pol, const char *signer, update_result_t *res) {
  const zone_version_t *const v = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  return update_policy_prescan(req, req_len, entry->domain, pol, signer, res, update_all_types, v ? (void *)(uintptr_t)v->image : NULL);
}

int handle_dynamic_update(const uint8_t *req, size_t req_len,
                          zone_db_entry_t *entry,
                          const char *client_ip,
                          const char *matched_key_name) {
  if (t_update_who != UPDATE_HERE) {
    t_update_passed = true;
    return 2;                              /* SERVFAIL: nothing was changed */
  }
  if (t_update_rules && update_zone_is_held(entry)) {
    t_update_again = UPDATE_ASIDE;
    return 2; // SERVFAIL
  }
  pthread_mutex_lock(&entry->writer_lock);
  if (t_update_rules) {
    /* 0.8: a reload came while the update waited for the zone: it was allowed for the zone and by the rules of before.  Nothing is done, and it is judged again (process_dns_update_again()) */
    const server_config_t *const now = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    if (now && now->rules_gen != t_update_rules) {
      pthread_mutex_unlock(&entry->writer_lock);
      t_update_again = UPDATE_AGAIN;
      return 2; // SERVFAIL
    }
  }
  if (entry->evicted) {
    /* D1a: the zone was taken out of memory between the lookup of the query and now (the cache manager takes it under this lock): this entry is
     * going to the garbage and a change made to it would be lost while the client was told NOERROR.  Until a later step pins an updated zone, the
     * client is told to try again (the zone is read when a query needs it). */
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_WARNING, "[Update] Dynamic update on zone '%s' not applied: the zone was taken out of memory meanwhile (try again).", entry->domain);
    return 2; // SERVFAIL
  }

  zone_version_t *z_active = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  /* S5 B-2: the update is applied to a builder thawed from the published image (S5 B-3: a stack builder freed on every
   * way out; the result is published as a new version, the old one goes on the retire stack) */
  zone_arena_t z_builder;
  zone_arena_t *z_standby = &z_builder;
  zone_arena_init(z_standby);
  if (thaw_zone_arena(z_active, z_standby) != 0) {
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Update] Dynamic update on zone '%s' aborted: cannot rebuild the zone from its image", entry->domain);
    return 2; // SERVFAIL
  }

  /* batch 7: the zone's serial-update-method and size limits (max-records, max-records-per-type, max-types-per-name, max-zone-ttl) */
  server_config_t *cfg_now = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
  const zone_config_t *zcfg_now = zone_entry_config(cfg_now, entry);
  zone_veff_t veff;
  zone_limits_t limits;
  zone_vopts_effective(cfg_now, zcfg_now, zone_vname(entry), &veff);
  zone_limits_effective(cfg_now, zcfg_now, zone_vname(entry), &limits);

  update_result_t result;
  int rcode = process_update_sections_policy(req, req_len, entry->domain, z_standby, &result, zcfg_now ? zext(zcfg_now)->upd_policy : NULL,
                                              matched_key_name);
  /* 0.7 M3, debug 2: the result of the prerequisites (RFC 2136 §3.2) and of the update section, before anything is published */
  logev_post(LOGC_UPDATE, 2, client_ip, query_client_port(), "[Update] zone '%s': %d prerequisite(s), %d update RR(s): %s (%s)", entry->domain, result.prcount,
             result.upcount, rcode == 3 ? "prerequisite failed: a name that must be in use is not (RFC 2136 3.2.5)"
             : rcode == 6 ? "prerequisite failed: a name that must not be in use is (RFC 2136 3.2.5)"
             : rcode == 7 ? "prerequisite failed: an RRset that must not exist does (RFC 2136 3.2.5)"
             : rcode == 8 ? "prerequisite failed: an RRset that must exist does not, or differs (RFC 2136 3.2.5)"
             : rcode == 5 ? (result.why == UPD_WHY_POLICY ? "an update RR refused by update-policy" : "refused")
             : rcode != 0 ? "the message cannot be applied"
             : result.changed ? "prerequisites satisfied, the zone changes" : "prerequisites satisfied, nothing changes", dns_rcode_name((unsigned)rcode));
  if (rcode != 0 || !result.changed) {
    /* エラーなら何も適用しない (RFC 2136 §3.4.2.1)。何も変わらなかった UPDATE (前提条件だけ、
     * 無視された RR や既存と同じ RR だけ) はシリアルを上げず、公開も NOTIFY もしない (§3.6)。*/
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    if (rcode != 0) update_log_failure(entry, client_ip, rcode, &result);
    if (rcode == 0) {
      syslog(LOG_INFO, "[Update] client=%s key=%s zone='%s' prcount=%d upcount=%d: no change",
             client_ip, matched_key_name, entry->domain, result.prcount, result.upcount);
    }
    return rcode;
  }

  /* RFC 2136 §3.6: UPDATE が SOA を新しいシリアルで置き換えたときはそのシリアルを使い、
   * それ以外はサーバーがシリアルを増やす。*/
  /* max-zone-ttl: BIND reduces the TTL of an added RR to it (lib/ns/update.c, "reducing TTL to the configured max-zone-ttl") */
  if (limits.max_zone_ttl) {
    for (size_t i = 0; i < z_standby->count; i++)
      if (z_standby->records[i].ttl_value > limits.max_zone_ttl) z_standby->records[i].ttl_value = limits.max_zone_ttl;
  }
  uint32_t new_serial;
  bool serial_set;
  if (result.soa_replaced) {
    new_serial = result.soa_serial;                           /* (a zone with several SOA RRs, B8t-1: the others get it too) */
    serial_set = set_soa_serial_in_arena(z_standby, entry->domain, new_serial);
  } else {
    new_serial = bump_soa_serial_method(z_standby, entry->domain, veff.serial_method, time(NULL));
    serial_set = new_serial != 0;
  }
  if (!serial_set) {
    /* X-17: シリアルを上げられなかった (arena の確保失敗、または頂点の SOA が無い)。変更したゾーンを
     * 同じシリアルで公開するとセカンダリが転送しない (RFC 2136 §3.6) ので、UPDATE 全体を捨てて
     * SERVFAIL にする (§3.4.2.1 と同じく何も適用しない)。 */
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Update] client=%s zone='%s': SOA serial could not be set; update aborted",
           client_ip, entry->domain);
    return 2; // SERVFAIL
  }

  /* S5 B-2: an RR that cannot be written in wire format is dropped with a warning, the rest of the UPDATE is applied
   * (as for a zone file); the published image holds only RRs that can be served */
  zone_drop_unencodable_logged(z_standby, entry->domain, "the dynamic update");

  zone_arena_shrink_records(z_standby);
  if (build_zone_index(z_standby, true) != 0) {
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Zone] Memory allocation failed while building index after Update for '%s'", entry->domain);
    return 2; // SERVFAIL
  }
  /* max-records, max-records-per-type, max-types-per-name: an UPDATE that would break one is not applied (BIND lib/ns/update.c: DNS_R_TOOMANYRECORDS) */
  {
    char lim_err[320];
    if (zone_arena_check_limits(z_standby, &limits, lim_err, sizeof(lim_err)) < 0) {
      zone_arena_destroy(z_standby);
      pthread_mutex_unlock(&entry->writer_lock);
      syslog(LOG_ERR, "[Update] client=%s zone='%s': update refused: %s", client_ip, entry->domain, lim_err);
      return 2; // SERVFAIL
    }
  }

  /* S5 B-1: 応答を作る側が読むイメージ。公開の直前に 1 回だけ作る。作れなければ索引を作れなかったときと同じく UPDATE を捨てる */
  z_standby->image = zone_image_freeze(z_standby, entry->domain);
  if (!z_standby->image) {
    zone_arena_destroy(z_standby);
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Zone] Failed to build the zone image after Update for '%s'", entry->domain);
    return 2; // SERVFAIL
  }
  zone_arena_free_builder(z_standby);
  zone_version_t *z_next = zone_version_new(z_standby);
  zone_arena_destroy(z_standby);
  if (!z_next) {
    pthread_mutex_unlock(&entry->writer_lock);
    syslog(LOG_ERR, "[Update] Dynamic update on zone '%s' aborted: out of memory", entry->domain);
    return 2; // SERVFAIL
  }

  zone_db_snapshot_t *cur_snap = acquire_zone_snapshot();
  if (cur_snap) retain_zone_snapshot(cur_snap);
  server_config_t *active_cfg_prelink = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
  const zone_config_t *zcfg = zone_entry_config(active_cfg_prelink, entry);
  const bool is_catalog = zcfg && zcfg->is_catalog;
  additional_from_auth_t policy = (zcfg && zext(zcfg)->additional_from_auth_specified)
                                      ? zext(zcfg)->additional_from_auth
                                      : (active_cfg_prelink ? active_cfg_prelink->additional_from_auth : ADDITIONAL_AUTH_YES);
  zone_glue_track_build(z_next, entry->domain, snapshot_find_view(cur_snap, zone_vname(entry)), policy);
  build_zone_response_cache(z_next, active_cfg_prelink, entry);
  if (cur_snap) release_zone_snapshot(cur_snap);

  compute_ixfr_diff(entry, z_active, z_next);
  /* 公開する直前に記録する (索引の構築に失敗して公開しなかった UPDATE のシリアルを残さない) */
  atomic_store_explicit(&entry->serial, new_serial, memory_order_release);

  /* (the settings of a version that is still being installed are in force: this one is of before, too) */
  if (atomic_load_explicit(&entry->data_follows, memory_order_acquire))
    atomic_store_explicit(&z_next->rules_before, atomic_load_explicit(&z_active->rules_before, memory_order_relaxed), memory_order_release);
  zone_publish(entry, z_next);
  if (is_catalog) atomic_store(&g_catalog_recheck, true);      /* (RFC 9432: its members follow it.  The control thread makes them, within a second) */
  if (entry->source == ZONE_SRC_DB) atomic_store_explicit(&entry->updated, true, memory_order_release);      /* D1a: the cache manager does not take the zone out of memory: the UPDATE lives only there */
  pthread_mutex_unlock(&entry->writer_lock);
  dbreg_pin_changed(entry);                                   /* (0.7 store S5: the zone is pinned from here on, with the bytes of this version: the pinned total of the store) */
  logev_post(LOGC_UPDATE, 2, client_ip, query_client_port(), "[Update] zone '%s': published serial %u (%s); NOTIFY is sent at the next tick", entry->domain,
             new_serial, result.soa_replaced ? "the SOA of the UPDATE" : "serial-update-method");

  notify_request_send(entry);

  syslog(LOG_NOTICE,
         "[Update] client=%s key=%s zone='%s' prcount=%d upcount=%d "
         "(in-memory only, will revert on reload)",
         client_ip, matched_key_name, entry->domain, result.prcount, result.upcount);

  return 0; // NOERROR
}
