/* dns_control_ops.c - the operations of the control channel: what each command of karictl does and answers.
 * Moved out of dns_control.c (0.8 B1).  They run on the control thread. */
#define STATIC_TEST
#include "dns_control_ops.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dns_axfr_ixfr.h"
#include "dns_catalog_zone.h"
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_log.h"
#include "dns_notify.h"
#include "dns_plugin_sup.h"
#include "dns_query_engine.h"
#include "dns_rrl.h"
#include "dns_siphash.h"
#include "dns_snapshot_rcu.h"
#include "dns_store_status.h"
#include "dns_thread_name.h"
#include "dns_tls_link.h"
#include "dns_update_queue.h"
#include "dns_utc_text.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_repl_sub.h"
#include "dns_xfr_store.h"

#ifdef KARIDNS_TEST_EVICT
/* TEST ONLY (as xfr-delay): `karictl rcu-hold <ms>` starts a thread that holds an auxiliary read section for that long (at most 120 s), so that a test can
 * hold back the grace periods of the writers with a reader that is not a transfer (R11: a transfer holds none while it waits for its client;
 * run_rcu_reclaim_status_test.sh).  The command answers once the thread is inside its section. */
static _Atomic int g_test_rcu_hold_in;
static void *test_rcu_hold_thread(void *arg) {
  dns_thread_name("kd-testrcu");
  const uint32_t ms = (uint32_t)(uintptr_t)arg;
  rcu_aux_read_lock();
  atomic_store_explicit(&g_test_rcu_hold_in, 1, memory_order_release);
  struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
  nanosleep(&ts, NULL);
  rcu_aux_read_unlock();
  return NULL;
}
/* TEST ONLY (as xfr-delay): `karictl crash-test <kind>` ends the Backend the way the name says, on the control thread, inside the sandbox
 * (tests/run_restart_crash_record_test.sh).  Returns only for a word it does not know (and for `trap` in a build without the sandbox). */
static int test_crash_deep(volatile int *p) {
  volatile int here[256];
  here[0] = *p + 1;
  return here[0] == 0 ? 0 : test_crash_deep(here) + here[0];
}
static void test_crash(const char *kind) {
  volatile int zero = 0;
  if (strcmp(kind, "segv") == 0) *(volatile int *)(uintptr_t)(0x10 + zero) = 1;
  else if (strcmp(kind, "abort") == 0) abort();
  else if (strcmp(kind, "overflow") == 0) zero = test_crash_deep(&zero);
  else if (strcmp(kind, "trap") == 0) (void)open("/etc/passwd", O_RDONLY | O_CLOEXEC);      /* (a Capsicum violation: SIGTRAP, TRAP_CAP) */
  else if (strcmp(kind, "exit") == 0) backend_exit(3);
}
static bool test_rcu_hold(uint32_t ms) {
  pthread_t t;
  atomic_store_explicit(&g_test_rcu_hold_in, 0, memory_order_relaxed);
  if (pthread_create(&t, NULL, test_rcu_hold_thread, (void *)(uintptr_t)ms) != 0) return false;
  pthread_detach(t);
  for (int i = 0; i < 5000 && !atomic_load_explicit(&g_test_rcu_hold_in, memory_order_acquire); i++) {
    struct timespec w = { 0, 1000000L };
    nanosleep(&w, NULL);
  }
  return atomic_load_explicit(&g_test_rcu_hold_in, memory_order_acquire) != 0;
}
#endif

/* 0.7 WP5: the memory figures of `karictl store` (the inputs of dns_db_ingest.c's ma_inputs(), fetch-concurrency left at its default) */
static bool ctrl_store_memory(ma_est_t *out) {
  dbreg_residency_t rs;
  zone_bytes_t zdb;
  ma_in_t in;
  dbreg_residency(&rs);
  zone_bytes_get(ZBYTES_DB, &zdb);
  memset(&in, 0, sizeof(in));
  in.zones = rs.total;
  in.resident_zones = rs.resident;
  in.resident_bytes = zdb.resident;
  in.limit = dbreg_cache_limit();
  in.ram = db_ingest_ram();                              /* 0.7.x (audit L18): the store's page cache against the RAM */
  if (dbdir()) db_store_ma_inputs(&in);                  /* 0.7 D6: the store's mode and the size of its images */
  ma_estimate(&in, out);
  return true;
}

/* ---- the answer ---- */

/* one line, "OK ...\n" or "ERROR ...\n": karictl gets it as it is, a peer the status and the text behind the first word */
static void ctrl_say(const ctrl_cmd_t *x, uint16_t status, const char *line) {
  if (!x->remote) {
    (void)ctl_send_all(x->cfd, line, strlen(line));
    return;
  }
  x->remote->status = status;
  x->remote->a->len = 0;
  (void)ctrl_enc_reply(x->remote->a, line);
}

/* the values of an answer to a peer are written, or did not fit */
static void ctrl_remote_done(const ctrl_cmd_t *x, bool fits) {
  x->remote->status = fits ? CTL_ST_OK : CTL_ST_TOO_LARGE;
  if (!fits) x->remote->a->len = 0;
}

/* `zonestatus`: the lines that karictl shows, which a peer gets behind the values */
static void ctrl_say_zone(const ctrl_cmd_t *x, const ctrl_zonestatus_t *z, const char *lines, size_t len) {
  if (!x->remote) (void)ctl_send_all(x->cfd, lines, len);
  else ctrl_remote_done(x, ctrl_enc_zonestatus(x->remote->a, z) && ctrl_enc_reply(x->remote->a, lines));
}
static void zone_expiry(ctrl_zonestatus_t *z, zone_db_entry_t *e) {
  const time_t deadline = zone_expire_deadline(e);
  z->secondary = e->is_secondary;
  z->expired = e->is_secondary && deadline > 0 && time(NULL) > deadline;
}

/* a peer may name the serial that the zone has to have (IF_SERIAL): somebody else may have changed it since the peer looked */
static bool ctrl_serial_ok(const ctrl_cmd_t *x, uint32_t serial) {
  if (!x->remote || !x->remote->args.has_serial || x->remote->args.serial == serial) return true;
  char m[80];
  snprintf(m, sizeof(m), "ERROR the zone has serial %u, not %u\n", serial, x->remote->args.serial);
  ctrl_say(x, CTL_ST_PRECONDITION, m);
  return false;
}

static void ctl_notify_ok(const ctrl_cmd_t *x, bool sent) { ctrl_say(x, CTL_ST_OK, sent ? "OK\n" : "OK (sent when notify-delay is over)\n"); }

/* ---- a peer that waits for the loader (`reload <zone>` of a database zone) ---- */
static struct {
  uint64_t req_id;                        /* 0: free */
  uint32_t later;                         /* ctrl_wire_finish() */
  time_t deadline;
  uint8_t member;                         /* as ctrl_client_t.park_member */
} s_remote_park[CTRL_WIRE_PARK];

static void remote_finish(int i, uint16_t status, const char *line) {
  uint8_t tlv[512];
  ctrl_wire_answer_t a = { tlv, sizeof(tlv), 0 };
  (void)ctrl_enc_reply(&a, line);
  ctrl_wire_finish(&g_ctrl_wire, s_remote_park[i].later, status, a.tlv, a.len);
  s_remote_park[i].req_id = 0;
  g_ctrl_parked--;
}

static bool reload_not_found(const db_reload_result_t *r) { return !r->ok && strncmp(r->text, "zone not found", 14) == 0; }

static const char k_member_reloaded[] = "OK reloaded (slave)\n";
static const char k_reload_which_view[] = "ERROR zone exists in multiple views; specify view (e.g. 'reload <zone> <view>')\n";
const char *ctrl_member_answer(const db_reload_result_t *r, uint8_t member) {
  if (member == PARK_ZONE || !reload_not_found(r)) return NULL;
  return member == PARK_MEMBER ? k_member_reloaded : k_reload_which_view;
}

bool ctrl_remote_result(const db_reload_result_t *r) {
  for (int i = 0; i < CTRL_WIRE_PARK; i++) {
    if (r->id == 0 || s_remote_park[i].req_id != r->id) continue;
    syslog(LOG_NOTICE, "[Control] reload of a database zone answered: %s", r->text);
    const char *const own = ctrl_member_answer(r, s_remote_park[i].member);
    if (own) remote_finish(i, s_remote_park[i].member == PARK_MEMBER ? CTL_ST_OK : CTL_ST_AMBIGUOUS_VIEW, own);
    else remote_finish(i, r->ok ? CTL_ST_OK : reload_not_found(r) ? CTL_ST_NOT_FOUND : CTL_ST_FAILED, r->text);
    return true;
  }
  return false;
}

void ctrl_remote_timeouts(time_t now) {
  for (int i = 0; i < CTRL_WIRE_PARK; i++) {
    if (!s_remote_park[i].req_id || now < s_remote_park[i].deadline) continue;
    syslog(LOG_WARNING, "[Control] reload of a database zone timed out (request %llu)", (unsigned long long)s_remote_park[i].req_id);
    db_ingest_reload_cancel(s_remote_park[i].req_id);
    char msg[400], why[200];
    if (!db_store_no_changes(why, sizeof(why))) snprintf(why, sizeof(why), "the database loader did not answer within db-reload-timeout");
    snprintf(msg, sizeof(msg), "%s; the reload may still be applied (see dbstatus)", why);
    remote_finish(i, CTL_ST_TIMEOUT, msg);
  }
}

/* `rollback <zone> [view] [local]` for the zone entry e (zcfg: its zone { } block, NULL for a zone of the database and for a member of a catalog zone): the refusals that depend on the kind of
 * zone, then zone_rollback(); one line of reply. */
static void ctrl_rollback_zone(const ctrl_cmd_t *x, zone_db_entry_t *e, const zone_config_t *zcfg, bool local) {
  char reply[256];
  uint16_t st = CTL_ST_FAILED;
  if (zcfg && zcfg->is_catalog) {
    snprintf(reply, sizeof(reply), "ERROR a catalog zone cannot be rolled back (its members would have to be redone)\n");
  } else if (zcfg && zcfg->type && strcasecmp(zcfg->type, "program") == 0) {
    snprintf(reply, sizeof(reply), "ERROR a program zone cannot be rolled back (the plugin owns its data)\n");
  } else if (zcfg && zcfg->type && strcasecmp(zcfg->type, "master") != 0 && strcasecmp(zcfg->type, "primary") != 0) {
    snprintf(reply, sizeof(reply), "ERROR %s\n", zone_rollback_text(ZRB_NOT_PRIMARY));
  } else {
    uint32_t ns = 0, from = 0;
    if (!ctrl_serial_ok(x, (uint32_t)e->serial)) return;
    zone_rollback_result_t rr = zone_rollback(e, local, &ns, &from);
    if (rr == ZRB_OK) st = CTL_ST_OK;
    if (rr == ZRB_OK)
      snprintf(reply, sizeof(reply), "OK rolled back%s: serial %u (was %u)%s\n", local ? " (local)" : "", ns, from,
                    local ? "; the secondaries do not follow" : "");
    else
      snprintf(reply, sizeof(reply), "ERROR %s\n", zone_rollback_text(rr));
  }
  ctrl_say(x, st, reply);
}

/* karictl retransfer, reload of a secondary: the next refresh takes the whole zone whatever its serial.  The tick sets the serial to 0 when it starts that refresh, not here: a
 * transfer that runs now installs its version with its own serial, which would undo it, and its stored copy is made by that serial (dns_xfr_store.c pin_active()) */
static void zone_retransfer_ask(zone_db_entry_t *e) {
  zone_x_t *x = zone_x_need(e);
  if (x) atomic_store_explicit(&x->xfr_retransfer, true, memory_order_release);
  atomic_store_explicit(&e->refresh_now, true, memory_order_release);
}

/* `reload <zone>` of a zone of the database: the request goes to the loader (view "": every view that takes database zones) and the client is parked until its answer or until tmo
 * seconds are over.  kind: PARK_*; member (PARK_MEMBER) is transferred again, whatever the loader finds.  An error is answered. */
static void db_reload_park(const ctrl_cmd_t *x, const char *view, const char *zone, bool force, uint32_t tmo, uint8_t kind, zone_db_entry_t *member) {
  int place = -1;                         /* of a peer: it is there when there is one for later (CTRL_WIRE_PARK both) */
  for (int i = 0; x->remote && x->remote->q->later && place < 0 && i < CTRL_WIRE_PARK; i++) if (!s_remote_park[i].req_id) place = i;
  if (g_ctrl_parked >= CTRL_PARK_MAX || (x->remote && place < 0)) {
    ctrl_say(x, CTL_ST_BUSY, "ERROR too many reloads are waiting for the database loader; try again later\n");
    return;
  }
  uint64_t id = db_ingest_reload(false, view, zone, force);
  if (id == 0) {
    ctrl_say(x, CTL_ST_BUSY, "ERROR cannot queue the reload request for the database loader\n");
    return;
  }
  syslog(LOG_NOTICE, "[Control] Received reload command for database zone: %s (%s%s)%s", zone,
         view[0] ? "view " : "every view", view, force ? ", force" : "");
  if (member) {
    syslog(LOG_NOTICE, "[Control] Triggering retransfer for catalog member %s on reload", member->domain);
    zone_retransfer_ask(member);
  }
  const time_t deadline = time(NULL) + (time_t)tmo;
  g_ctrl_parked++;
  if (x->remote) {
    s_remote_park[place].req_id = id;
    s_remote_park[place].later = x->remote->q->later;
    s_remote_park[place].deadline = deadline;
    s_remote_park[place].member = kind;
    x->remote->status = CTRL_WIRE_LATER;
    return;
  }
  x->c->state = CTRL_STATE_PARKED;
  x->c->req_id = id;
  x->c->park_deadline = deadline;
  x->c->park_member = kind;
}

/* The zones of the database with this name: how many views serve one (view: only that one; but: all others), and the first of them in *out.  A record that is hidden (the view says
 * "database none;" now and the store still has it, or another zone of the view has the name) answers no query and is not counted; when there is nothing else the first of them is in *out, for
 * the commands that say so.  out->view is "" when no view knows the name.  Every view is asked for itself: a hidden record says nothing about the next view. */
static int db_zone_find(const zone_db_snapshot_t *snap, const char *view, const char *but, const char *zone, dbreg_info_t *out) {
  int n = 0;
  memset(out, 0, sizeof(*out));
  for (size_t v = 0; snap && v < snap->view_count; v++) {
    const char *const vn = snap->views[v].name;
    dbreg_info_t i;
    if (!vn || (view && strcasecmp(vn, view) != 0) || (but && strcasecmp(vn, but) == 0) || dbreg_find_info(vn, zone, &i, 1) <= 0) continue;
    if (i.shadowed ? !out->view[0] : n == 0) *out = i;
    if (!i.shadowed) n++;
  }
  return n;
}

/* D17-2 / B6a: a command about a zone that is not in karidns.conf, which may be a zone of the database.  Returns true
 * when it was answered (or the client was parked), false when there is no such DB zone ("zone not found").  The registry
 * is looked at without any wait for the loader; `reload` hands the request to the ingest thread and parks the client. */
static bool db_zone_command(const ctrl_cmd_t *x, const char *zone, const char *view_arg, bool force /* reload: force; rollback: local */) {
  const char *const cmd = x->cmd;
  server_config_t *cfg = acquire_config_snapshot();
  bool enabled = cfg && cfg->database.enabled;
  /* D1a phase 2: the view named is one that shares the zone with `zone "x" { in-view "owner"; }` and has no zone of that name itself: the zone is the owner's */
  char owner[KARIDNS_VIEW_NAME_MAX];
  if (cfg && view_arg && cfg->any_in_view) {
    for (const view_config_t *v = cfg->views; v; v = v->next) {
      if (!v->name || strcasecmp(v->name, view_arg) != 0) continue;
      const zone_config_t *stub = view_find_in_view(v, zone);
      if (stub && stub->ext->iv->db_target && stub->ext->iv->view && !view_find_zone_config(v, zone)) {
        snprintf(owner, sizeof(owner), "%s", stub->ext->iv->view);
        view_arg = owner;
      }
      break;
    }
  }
  uint32_t tmo = cfg && cfg->database.db_reload_timeout ? cfg->database.db_reload_timeout : 30;
  release_config_snapshot(cfg);
  if (!enabled || !db_ingest_enabled()) return false;
  bool is_reload = strcmp(cmd, "reload") == 0;
  dbreg_info_t info;
  zone_db_snapshot_t *vsnap = acquire_retained_zone_snapshot();
  int n = db_zone_find(vsnap, view_arg, NULL, zone, &info);
  if (vsnap) release_zone_snapshot(vsnap);
  bool only_hidden = n == 0 && info.view[0];
  /* B6b: `reload <zone>` with several views that take database zones and none named asks every one of them: a mapping
   * (karidns_domain_views) may have moved the zone to another view, which only the loader can tell */
  bool all_views = false;
  char view[KARIDNS_VIEW_NAME_MAX];
  if (is_reload && !view_arg) {
    char why0[200];
    const bool some = db_ingest_pick_view(NULL, view, sizeof(view), why0, sizeof(why0));
    all_views = some && !view[0];
    if (some) only_hidden = false;        /* (a view that takes database zones may have got one of the name) */
  }
  if (only_hidden) n = 1;                 /* the answer says that it is hidden */
  if (n >= 2 && !all_views) {
    char m[160];
    snprintf(m, sizeof(m), "ERROR zone exists in multiple views; specify view (e.g. '%s <zone> <view>')\n", cmd);
    ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, m);
    return true;
  }
  if (n == 0 && !is_reload) return false;
  if (all_views) {
    /* view stays empty: dns_db_ingest.c asks every view that takes database zones */
  } else if (n == 1) {
    snprintf(view, sizeof(view), "%s", info.view);
  } else { /* not in the registry yet: a zone added to the database; ask the loader for it */
    char why[200];
    if (!db_ingest_pick_view(view_arg, view, sizeof(view), why, sizeof(why))) {
      char m[300];
      snprintf(m, sizeof(m), "ERROR zone not found (%s)\n", why);
      ctrl_say(x, CTL_ST_NOT_FOUND, m);
      return true;
    }
  }
  if (x->remote && x->remote->args.has_serial && n != 1) {      /* (a zone that has several serials here, or none yet) */
    ctrl_say(x, CTL_ST_PRECONDITION, n ? "ERROR the zone is in several views: name the view for a condition on its serial\n" : "ERROR the zone has no serial yet\n");
    return true;
  }
  if (n == 1 && !ctrl_serial_ok(x, info.serial)) return true;
  if (is_reload) {
    db_reload_park(x, view, zone, force, tmo, PARK_ZONE, NULL);
    return true;
  }
  const dbreg_info_t *zi = &info;
  if (strcmp(cmd, "rollback") == 0) {
    zone_db_snapshot_t *rbsnap = acquire_retained_zone_snapshot();
    bool rbheld = false;
    zone_db_entry_t *rbe = rbsnap ? dbreg_ctl_entry(rbsnap, zi->view, zone, &rbheld) : NULL;
    if (rbe) {
      ctrl_rollback_zone(x, rbe, NULL, force);
      if (rbheld) xfr_entry_release(rbe);
    } else if (zi->store_state) {
      /* a zone of the zone store that is not in memory: the version before the last one is kept with the zone in memory (the store holds the current image only), so there is nothing to go back to */
      ctrl_say(x, CTL_ST_FAILED, "ERROR the zone is in the zone store and not in memory: it has no previous version to roll back to (read it with `karictl reload` or ask for it first; a rollback needs the version it replaced)\n");
    } else if (zi->shadowed) {
      ctrl_say(x, CTL_ST_FAILED, "ERROR zone is not served from the database (hidden by another zone of the same name); nothing to roll back\n");
    } else {
      /* memory-limit took the data out (D1a): the version it replaced went with it */
      ctrl_say(x, CTL_ST_FAILED, "ERROR the zone was taken out of memory; nothing to roll back (the previous version is kept with the zone in memory only)\n");
    }
    if (rbsnap) release_zone_snapshot(rbsnap);
    return true;
  }
  if (strcmp(cmd, "zonestatus") == 0) {
    char m[1100];
    char shb[80];
    snprintf(shb, sizeof(shb), "shadowed (hidden by %s)", dbreg_sh_text(zi->shadow_by));
    const char *res = !zi->shadowed ? (zi->last_result == DBREG_REJECTED ? "rejected" : "applied") : zi->shadow_by == DBREG_SH_VIEW ? "shadowed (the view says \"database none;\")" : shb;
    /* B8t-2: a database secondary with settings received from its primary */
    bool rx_on = false;
    char rbtxt[160];
    rbtxt[0] = '\0';
    char sttxt[1100];                                /* 0.7 P4 (secondary store 11): a database secondary's copy in the store, its refresh times and, when it is expired, how it answers */
    sttxt[0] = '\0';
    ctrl_zonestatus_t z = { .serial = zi->serial, .refresh = zi->refresh, .database = true, .view = zi->view, .result = res, .source_id = (int64_t)zi->source_id };
    {
      zone_db_snapshot_t *zsnap = acquire_retained_zone_snapshot();
      bool zheld = false;
      zone_db_entry_t *ze = zsnap ? dbreg_ctl_entry(zsnap, zi->view, zone, &zheld) : NULL;
      if (ze) {
        rx_on = zone_rx_settings_status(ze, NULL, 0);
        zone_rollback_status(ze, rbtxt, sizeof(rbtxt));
        if (ze->is_secondary) {
          rcu_aux_read_lock();
          server_config_t *zcfg = acquire_config_snapshot();
          const size_t stl = xfr_store_zonestatus(ze, zcfg, sttxt, sizeof(sttxt));
          (void)xfr_tls_zonestatus(zcfg, zsnap, ze, sttxt + stl, sizeof(sttxt) - stl);
          release_config_snapshot(zcfg);
          rcu_aux_read_unlock();
        }
        zone_expiry(&z, ze);
        if (zheld) xfr_entry_release(ze);
      }
      if (zsnap) release_zone_snapshot(zsnap);
    }
    const char *where = zi->has_entry ? "" : zi->store_state == 1 ? " (in the zone store, not in memory)"
                                          : zi->store_state == 2 ? " (in the zone store without a body yet: it is read from the database when it is asked for)"
                                          : zi->last_result == DBREG_APPLIED && !zi->shadowed ? " (not in memory: memory-limit; a query reads it)" : " (no version loaded)";
    int l = snprintf(m, sizeof(m), "OK serial=%u refresh=%u source=database view=%s id=%lld result=%s%s%s%s%s%s\n", zi->serial,
                     zi->refresh, zi->view, (long long)zi->source_id, res, where,
                     zi->error[0] ? " last-error: " : "", zi->error, rx_on ? " settings=primary" : "", rbtxt);
    if (l >= (int)sizeof(m)) l = (int)sizeof(m) - 1, m[l - 1] = '\n';
    if (sttxt[0] && l > 0 && (size_t)l < sizeof(m) - 1) {
      const int n = snprintf(m + l, sizeof(m) - (size_t)l, "%s", sttxt);
      l = n < 0 ? l : (size_t)n >= sizeof(m) - (size_t)l ? (int)sizeof(m) - 1 : l + n;
      if (m[l - 1] != '\n') m[l - 1] = '\n';
    }
    ctrl_say_zone(x, &z, m, (size_t)l);
    return true;
  }
  if (strcmp(cmd, "notify") == 0) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    bool nheld = false;
    zdir_apex_t *wap = NULL;
    zone_ext_shared_t *wsh = NULL;
    zone_db_entry_t *e = snap ? dbreg_ctl_entry(snap, zi->view, zone, &nheld) : NULL;
    if (e) {
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s)", zone, zi->view);
      const bool sent = notify_entry_first(e);
      if (nheld) xfr_entry_release(e);
      ctl_notify_ok(x, sent);
    } else if (zi->shadowed) {
      const char *msg = zi->shadow_by == DBREG_SH_VIEW ? "ERROR zone is not served from the database (the view says \"database none;\")\n"
                                                       : "ERROR zone is not served from the database (hidden by another zone of the same name)\n";
      ctrl_say(x, CTL_ST_FAILED, msg);
    } else if (dbreg_notify_pull(zi->view, zone, time(NULL), &wap, &wsh)) {
      /* its NOTIFY waits for its turn (notify-rate, thousands of zones that changed): the operator's goes first */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: its NOTIFY waited for its turn and goes now)", zone, zi->view);
      bool now_sent = false;
      if (wap) {
        rcu_aux_read_lock();
        now_sent = notify_from_apex(zi->view, zone, wap, wsh);
        rcu_aux_read_unlock();
      }
      free(wap);
      zone_ext_shared_unref(wsh);
      if (!now_sent) notify_zone_by_name(zi->view, zone);
      ctrl_say(x, CTL_ST_OK, "OK (the zone is not in memory: its NOTIFY waited for its turn and goes now)\n");
    } else if (dbreg_notify_hold(zi->view, zone, time(NULL))) {        /* (as for a zone in memory, where the request is a mark of the entry) */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: sent when notify-delay is over)", zone, zi->view);
      ctrl_say(x, CTL_ST_OK, "OK (the zone is not in memory: sent when notify-delay is over)\n");
    } else if (zi->store_state) {
      /* a zone of the zone store that is not in memory: it is asked for in the background and its NOTIFY is sent when it is there (the wait table of the control thread, as for a NOTIFY whose zone was detached) */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: it is attached first)", zone, zi->view);
      notify_zone_by_name(zi->view, zone);
      ctrl_say(x, CTL_ST_OK, "OK (the zone is not in memory: it is attached first)\n");
    } else if (notify_zone_by_name(zi->view, zone)) {
      /* a zone whose data is out of memory (memory-limit, D1a): sent from the apex of its summary, as when it changes there (notify_send_nonresident()).  A name server whose
       * address the apex does not give (an apex made from the image of a zone that left memory, or none for this serial) waits for the zone that holds it, or for this zone, to
       * be read as a query reads it (the control thread's wait table).  Until 0.7 the command answered that the zone was hidden and sent nothing */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: sent from its apex)", zone, zi->view);
      ctrl_say(x, CTL_ST_OK, "OK (the zone is not in memory: sent from its apex)\n");
    } else {
      /* the registry has a record of the zone but no version of it is served (rejected before one was applied) */
      ctrl_say(x, CTL_ST_FAILED, "ERROR the zone has no version loaded from the database (see 'karictl dbstatus <zone>'); nothing to notify\n");
    }
    if (snap) release_zone_snapshot(snap);
    return true;
  }
  /* retransfer: a SLAVE / CONSUMER zone of the database (B7b) transfers again from its masters, as a configured secondary does;
   * a primary zone's data comes from the loader, not from a primary server */
  zone_db_snapshot_t *rsnap = acquire_retained_zone_snapshot();
  zone_db_entry_t *re = rsnap ? dbreg_snapshot_entry(rsnap, zi->view, zone) : NULL;
  if (re && re->is_secondary) {
    syslog(LOG_NOTICE, "[Control] Received retransfer command for zone: %s (database zone, view %s)", zone, zi->view);
    zone_retransfer_ask(re);
    ctrl_say(x, CTL_ST_OK, "OK\n");
  } else {
    ctrl_say(x, CTL_ST_FAILED, "ERROR zone is a primary zone from the database; read it again with 'karictl reload <zone>'\n");
  }
  if (rsnap) release_zone_snapshot(rsnap);
  return true;
}


/* ---- 0.6.1: karictl stats: the totals and the pages of zones.  Nothing here runs on the query path: the counters are the ones the query path keeps already ---- */

/* an element of the attach table that a published element of the heap directory replaced (it waits for the queries from before): the lists show the zone once, with the new element */
static inline bool attached_replaced(const zdir_elem_t *el) { return atomic_load_explicit(&el->state, memory_order_acquire) == ZDIR_ST_REPLACED; }

/* the counters of one zone in memory added to the totals */
static void stats_add_zone(karidns_stats_total_t *t, const zone_db_entry_t *e) {
  zone_obs_view_t o;
  zone_obs_read(e, &o);
#define ST_ADD(f) t->f += o.f
  t->zones++;
  ST_ADD(queries_total); ST_ADD(tcp_queries);
  ST_ADD(responses_noerror); ST_ADD(responses_nodata); ST_ADD(responses_nxdomain); ST_ADD(responses_servfail); ST_ADD(responses_refused);
  ST_ADD(edns_queries); ST_ADD(dnssec_do_queries); ST_ADD(ecs_queries);
  ST_ADD(rrl_dropped); ST_ADD(rrl_slipped);
  ST_ADD(notify_sent); ST_ADD(notify_ack); ST_ADD(axfr_success); ST_ADD(ixfr_success); ST_ADD(xfer_failed);
  ST_ADD(wirecache_hits); ST_ADD(wirecache_misses);
#undef ST_ADD
}

/* the zones in memory: the directories of the snapshot and the attach table */
static void stats_walk_zones(zone_db_snapshot_t *snap, karidns_stats_total_t *t) {
  if (!snap) return;
  for (size_t v = 0; v < snap->view_count; v++) {
    zdir_iter_t it;
    zdir_iter_init(&it, &snap->views[v]);
    for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
      zone_db_entry_t *e = zdir_entry(el);
      if (!e || !view_owns_elem(el)) continue;   /* a shared zone is counted in its owner view */
      stats_add_zone(t, e);
    }
  }
  if (dbdir()) {                                 /* 0.7 S3: the zones of the store that are in memory are not in the directories (the ones that are not have no counters: design 6.1) */
    size_t pos = 0;
    for (zdir_elem_t *el; (el = dbdir()->attach_next(&pos)) != NULL;) {
      zone_db_entry_t *e = zdir_entry(el);
      if (!e) continue;
      stats_add_zone(t, e);                      /* (its counters are in no other place until it is retired and folded) */
      if (attached_replaced(el)) t->zones--;
    }
  }
}

#ifdef KARIDNS_UNIT_TEST
void (*g_stats_walk_hook)(int attempt);            /* called after the walk of the zones in memory, before the check of the fold sequence */
#endif
#define STATS_FOLD_TRIES 8

STATIC_TEST void stats_collect_totals(zone_db_snapshot_t *snap, karidns_stats_total_t *t) {
  /* A zone that is taken out of memory (or replaced) is added to the folded totals and leaves the attach table in one step of the registry; this walk has no lock, so it can see the zone in the table after
   * the fold was read, or not see it after it was.  The folded totals are read first with the sequence of the folds, and the walk is made again when a fold happened meanwhile (a bounded number of times:
   * under a steady eviction the last walk is kept, and the error is the counters of the zones that left meanwhile). */
  const bool fold = dbdir() != NULL;
  uint64_t f[ZCTR_N] = { 0 }, seq = 0;
  for (int attempt = 0;; attempt++) {
    memset(t, 0, sizeof(*t));
    if (fold) dbreg_fold_totals_seq(f, NULL, &seq);
    stats_walk_zones(snap, t);
#ifdef KARIDNS_UNIT_TEST
    if (g_stats_walk_hook) g_stats_walk_hook(attempt);
#endif
    if (!fold || attempt >= STATS_FOLD_TRIES || dbreg_fold_seq() == seq) break;
  }
  if (fold) {                                     /* 0.7 store S5: what the zones that left memory counted (design 6.1): the totals do not go back when a zone is taken out */
    t->queries_total += f[ZCTR_QUERIES]; t->tcp_queries += f[ZCTR_TCP];
    t->responses_noerror += f[ZCTR_NOERROR]; t->responses_nodata += f[ZCTR_NODATA]; t->responses_nxdomain += f[ZCTR_NXDOMAIN];
    t->responses_servfail += f[ZCTR_SERVFAIL]; t->responses_refused += f[ZCTR_REFUSED]; t->dnssec_do_queries += f[ZCTR_DO];
  }
  {
    uint64_t resp[KARIDNS_STATS_RCODES], tcp;
    server_responses_get(resp, t->unzoned_responses, &tcp);
  }
  t->reload_failures = atomic_load_explicit(&g_reload_failures_total, memory_order_relaxed);
  t->alerts_active = g_alerts_active;
  t->alerts_zones = g_alerts_zones;
  t->alerts_check_us = g_alerts_check_us;
  t->alerts_build_us = g_alerts_build_us;
  _Static_assert(sizeof(t->transfers_out) / sizeof(t->transfers_out[0][0]) == 2 * XFR_OUT_RESULTS, "karictl prints the results by their place");
  for (int p = 0; p < 2; p++)
    for (int r = 0; r < XFR_OUT_RESULTS; r++) t->transfers_out[p][r] = atomic_load_explicit(&g_xfr_out_total[p][r], memory_order_relaxed);
}

/* obspage: one page of zones, found in O(page) from a cursor.  The order is the order of the zone directories: the views in the order of the
 * snapshot, and in a view the slots of its open-addressing table (zdir_iter_at()), which is the order of the names' hashes, not alphabetical.
 * The cursor is "<view>.<slot>.<table id>"; the table id is made from the address and the size of the table the cursor points into (cursor_tab()), so a
 * cursor from before a reload that built new directories (or a table that grew) is refused: OBSPAGE_STALE.  A zone added or removed in
 * place between two pages may or may not be seen (the walk is not a point-in-time copy).  One call looks at no more than OBSPAGE_SCAN_MAX
 * slots (a glob that matches little returns a short page with a cursor), so the control thread is never held for a whole directory. */
#define OBSPAGE_SCAN_MAX 65536

static uint64_t obs_tab_id(const zdir_tab_t *t) {
  return t ? ((uint64_t)(uintptr_t)t * 0x9e3779b97f4a7c15ull) ^ (uint64_t)t->cap : 0;
}

/* the table id as a cursor has it.  A cursor also goes to the peers of karidns-ctrl, and no address of this process can be read from it */
static uint64_t cursor_tab(uint64_t id) {
  static uint64_t key[2];
  if (!key[0]) arc4random_buf(key, sizeof(key));
  return dns_siphash24((const uint8_t *)&id, sizeof(id), key);
}

/* does the zone match the glob of an obspage request (NULL: every zone)?  The name as stored and without the root label: `example.*` and `example.test.` both match example.test. */
static bool obs_name_ok(const char *pattern, const char *domain) {
  if (!pattern) return true;
  char bare[256];
  strlcpy(bare, domain, sizeof(bare));
  size_t bl = strlen(bare);
  if (bl > 1) bare[dns_name_len_no_root(bare, bl)] = '\0';   /* ("a\." ends in a label byte) */
  return fnmatch(pattern, domain, FNM_CASEFOLD) == 0 || fnmatch(pattern, bare, FNM_CASEFOLD) == 0;
}
static bool obs_pattern_ok(const char *pattern, const zone_db_entry_t *e) { return obs_name_ok(pattern, e->domain); }

/* 0.7 store S5 (design 6.1): a row of the table of the zones that left memory (dbreg_fold_topk()) in the form karictl reads: the counters the zone had while it was in memory, summed over its stays */
static void fill_fold_snapshot(const zone_fold_row_t *r, zone_observatory_snapshot_t *out) {
  memset(out, 0, sizeof(*out));
  strlcpy(out->domain, r->zone, sizeof(out->domain));
  strlcpy(out->view_name, r->view, sizeof(out->view_name));
  out->queries_total = r->c[ZCTR_QUERIES];
  out->tcp_queries = r->c[ZCTR_TCP];
  out->responses_noerror = r->c[ZCTR_NOERROR];
  out->responses_nxdomain = r->c[ZCTR_NXDOMAIN];
  out->responses_nodata = r->c[ZCTR_NODATA];
  out->responses_servfail = r->c[ZCTR_SERVFAIL];
  out->responses_refused = r->c[ZCTR_REFUSED];
  out->dnssec_do_queries = r->c[ZCTR_DO];
}

STATIC_TEST int obspage_select(zone_db_snapshot_t *snap, const char *pattern, const char *cursor, size_t limit, const zone_db_entry_t ***out,
                               size_t *n_out, char *cursor_out, size_t cursor_cap) {
  *out = NULL;
  *n_out = 0;
  if (cursor_cap) cursor_out[0] = '\0';
  size_t v = 0, slot = 0;
  if (cursor) {
    unsigned long long cv, cs, ct;
    char tail;
    if (sscanf(cursor, "%llu.%llu.%llx%c", &cv, &cs, &ct, &tail) != 3) return OBSPAGE_STALE;
    if (snap && dbdir() && cv == snap->view_count + 1) return 0;     /* 0.7 store S5: the table of the zones that left memory comes after the zones in memory; this page has none of the latter (the caller continues with the table) */
    if (snap && dbdir() && cv == snap->view_count) {          /* 0.7 S3: the zones of the store that are in memory come after the views' directories: the cursor names the attach table */
      if (cursor_tab(dbdir()->attach_tab_id()) != (uint64_t)ct) return OBSPAGE_STALE;
      v = (size_t)cv;
      slot = (size_t)cs;
    } else {
      if (!snap || cv >= snap->view_count) return OBSPAGE_STALE;
      zdir_iter_t it;
      zdir_iter_init(&it, &snap->views[cv]);
      if (cursor_tab(obs_tab_id(it.tab)) != (uint64_t)ct || (it.tab && cs > it.tab->cap)) return OBSPAGE_STALE;
      v = (size_t)cv;
      slot = (size_t)cs;
    }
  }
  if (limit == 0) return 0;
  const zone_db_entry_t **page = malloc(limit * sizeof(*page));
  if (!page) return OBSPAGE_OOM;
  size_t n = 0, scanned = 0;
  bool done = false;
  while (snap && v < snap->view_count && n < limit && scanned < OBSPAGE_SCAN_MAX) {
    zdir_iter_t it;
    zdir_iter_init(&it, &snap->views[v]);
    size_t cap = zdir_iter_slots(&it);
    for (; slot < cap && n < limit && scanned < OBSPAGE_SCAN_MAX; slot++, scanned++) {
      zdir_elem_t *el = zdir_iter_at(&it, slot);
      if (!el) continue;
      const zone_db_entry_t *e = zdir_entry(el);
      if (!e || !view_owns_elem(el)) continue;
      if (!obs_pattern_ok(pattern, e)) continue;
      page[n++] = e;
    }
    if (slot >= cap) {   /* the view is done */
      v++;
      slot = 0;
    }
  }
  if (snap && v >= snap->view_count && dbdir()) {                 /* 0.7 S3: the zones of the store that are in memory (the views' directories are done) */
    size_t pos = slot;
    bool att_end = false;   /* only attach_next() saying "no more" ends the table: a page that the views' part (or the scan budget) filled before it was looked at goes on with it */
    while (n < limit && scanned < OBSPAGE_SCAN_MAX) {
      zdir_elem_t *el = dbdir()->attach_next(&pos);
      if (!el) {
        att_end = true;
        break;
      }
      scanned++;
      const zone_db_entry_t *e = zdir_entry(el);
      if (!e || attached_replaced(el) || !obs_pattern_ok(pattern, e)) continue;
      page[n++] = e;
    }
    slot = pos;
    if (att_end) done = true;
    else if (cursor_cap) snprintf(cursor_out, cursor_cap, "%zu.%zu.%llx", snap->view_count, slot, (unsigned long long)cursor_tab(dbdir()->attach_tab_id()));
  } else if (!snap || v >= snap->view_count) {
    done = true;
  }
  if (!done && cursor_cap && (!snap || v < snap->view_count)) {
    zdir_iter_t it;
    zdir_iter_init(&it, &snap->views[v]);
    snprintf(cursor_out, cursor_cap, "%zu.%zu.%llx", v, slot, (unsigned long long)cursor_tab(obs_tab_id(it.tab)));
  }
  *out = page;
  *n_out = n;
  return 0;
}


/* ---- the commands ---- */

/* does another view than that of the member lr serve a zone of the database with its name? */
static bool db_zone_elsewhere(const zone_db_snapshot_t *snap, const zone_lookup_result_t *lr, const char *zone) {
  dbreg_info_t info;
  return db_zone_find(snap, NULL, lr->view_name, zone, &info) > 0;
}

/* The zone that a command names: lookup_zone_across_views(), and what the database says about a name that a catalog lists too (D17-1: the zone of the database wins in its view).
 * 0: none that karidns.conf or a catalog has (the database may have it); 2 or more: name the view.  `reload` asks the loader itself (reload_member()). */
static int ctrl_find_zone(const ctrl_cmd_t *x, zone_db_snapshot_t *snap, server_config_t *cfg, const char *zone, zone_lookup_result_t *lr) {
  const int n = lookup_zone_across_views(snap, cfg, zone, x->view_arg, lr);
  if (n != 1 || lr->zcfg || !cfg->database.enabled || !db_ingest_enabled()) return n;
  dbreg_info_t info;
  if (db_zone_find(snap, lr->view_name, NULL, zone, &info) > 0) return 0;
  return !x->view_arg && strcmp(x->cmd, "reload") != 0 && db_zone_elsewhere(snap, lr, zone) ? 2 : 1;
}

/* retransfer, rollback and reload of a zone that comes from another server's feed: this server neither transfers it nor makes its versions.  true: refused, with the name of the feed */
static bool replica_refused(const ctrl_cmd_t *x, const zone_db_entry_t *e) {
  if (e->source != ZONE_SRC_REPLICA) return false;
  char m[300];
  const char *const feed = atomic_load_explicit(&zone_xr(e)->replica_feed, memory_order_acquire);
  snprintf(m, sizeof(m), "ERROR the zone comes from feed '%s' of another server: its versions are made there, and a new one is here at once\n", feed ? feed : "");
  ctrl_say(x, CTL_ST_FAILED, m);
  return true;
}

/* `reload` of a member of a catalog zone: a new transfer, as for any secondary.  The database may have got a zone of its name that the server does not know yet: where its view (or,
 * without a view in the command, any) takes zones from the database, the loader is asked as well.  A condition on the serial (IF_SERIAL) was one on the member: then only in its view */
static void reload_member(const ctrl_cmd_t *x, const server_config_t *cfg, const zone_lookup_result_t *lr, const char *zone) {
  char view[KARIDNS_VIEW_NAME_MAX], why[200];
  if (cfg->database.enabled && db_ingest_enabled() && db_ingest_pick_view(x->view_arg || (x->remote && x->remote->args.has_serial) ? lr->view_name : NULL, view, sizeof(view), why, sizeof(why))) {
    db_reload_park(x, view, zone, x->want_force, cfg->database.db_reload_timeout ? cfg->database.db_reload_timeout : 30, PARK_MEMBER, lr->entry);
    return;
  }
  syslog(LOG_NOTICE, "[Control] Triggering retransfer for catalog member %s on reload", lr->entry->domain);
  zone_retransfer_ask(lr->entry);
  ctrl_say(x, CTL_ST_OK, k_member_reloaded);
}

/* `reload` of a name that several views have, and none was named.  When they are all members of catalog zones the database may have got a zone of the name, as in reload_member(): the loader is
 * asked before the answer is that a view has to be named.  A condition on the serial needs the view in any case */
static void reload_which_view(const ctrl_cmd_t *x, const server_config_t *cfg, const char *zone) {
  char view[KARIDNS_VIEW_NAME_MAX], why[200];
  if (!x->view_arg && !(x->remote && x->remote->args.has_serial) && !config_find_zone_any_view(cfg, zone) && cfg->database.enabled && db_ingest_enabled() &&
      db_ingest_pick_view(NULL, view, sizeof(view), why, sizeof(why)))
    db_reload_park(x, view, zone, x->want_force, cfg->database.db_reload_timeout ? cfg->database.db_reload_timeout : 30, PARK_MEMBERS, NULL);
  else ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, k_reload_which_view);
}

static void cmd_reload(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  const bool want_force = x->want_force;
  const bool all_force = x->all_force;
  if (arg && strlen(arg) > 0 && !all_force) {
    char canon_buf[256];
    const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    server_config_t *active = acquire_config_snapshot();
    zone_lookup_result_t lr = {0};
    int nmatches = ctrl_find_zone(x, snap, active, canon_arg, &lr);
    if (nmatches == 0) {
      if (db_zone_command(x, canon_arg, view_arg, want_force)) {
        /* answered or parked (D17-2) */
      } else {
        syslog(LOG_ERR, "[Control] Command 'reload' failed: zone '%s' not found", canon_arg);
        ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
      }
    } else if (nmatches > 1) {
      reload_which_view(x, active, canon_arg);
    } else if (lr.entry && !lr.zcfg && !view_arg && x->remote && x->remote->args.has_serial && active->database.enabled && db_ingest_enabled() && db_zone_elsewhere(snap, &lr, canon_arg)) {
      ctrl_say(x, CTL_ST_PRECONDITION, "ERROR the zone is in several views: name the view for a condition on its serial\n");
    } else if (lr.entry && !ctrl_serial_ok(x, (uint32_t)lr.entry->serial)) {
      /* answered */
    } else if (lr.entry && lr.entry->source == ZONE_SRC_REPLICA) {      /* (the database may have got a zone of its name that the server does not know yet) */
      if (!db_zone_command(x, canon_arg, view_arg, want_force)) (void)replica_refused(x, lr.entry);
    } else if (lr.entry && !lr.zcfg) {
      reload_member(x, active, &lr, canon_arg);
    } else if (lr.entry && lr.zcfg) {
      syslog(LOG_NOTICE, "[Control] Received targeted reload command for zone: %s", canon_arg);
      if (lr.zcfg->type && (strcmp(lr.zcfg->type, "master") == 0 || strcmp(lr.zcfg->type, "primary") == 0)) {
        reload_result_t rr = RELOAD_OK;
        const bool rb_keep = !want_force && lr.entry && lr.zcfg->file && zone_rollback_keeps_file(lr.entry, lr.zcfg->file);
        if (rb_keep) {
            /* karictl rollback: reading the unchanged file again would bring back the data that was rolled back */
            syslog(LOG_NOTICE, "[Control] zone %s was rolled back and its file has not changed: keeping the rolled-back version", lr.zcfg->domain);
            ctrl_say(x, CTL_ST_OK, "OK kept the rolled-back version: the file has not changed since (reload <zone> force reads it again)\n");
        } else rr = reload_master_zone(lr.entry, lr.zcfg);
        if (!rb_keep) switch (rr) {
            case RELOAD_OK:
                syslog(LOG_NOTICE, "[Control] Targeted reload successful for %s", lr.zcfg->domain);
                if (lr.zcfg->is_catalog) {
                    void catalog_process_membership(zone_db_entry_t *catalog_entry, const zone_config_t *catalog_cfg, const char *view_name);
                    catalog_process_membership(lr.entry, lr.zcfg, lr.view_name);
                }
                ctrl_say(x, CTL_ST_OK, "OK reloaded\n");
                break;
            case RELOAD_ERR_FILE_READ:
                ctrl_say(x, CTL_ST_FAILED, "ERROR file read error\n");
                break;
            case RELOAD_ERR_PARSE:
                ctrl_say(x, CTL_ST_FAILED, "ERROR parse error\n");
                break;
            case RELOAD_ERR_MISSING_SOA:
                ctrl_say(x, CTL_ST_FAILED, "ERROR missing SOA\n");
                break;
        }
      } else if (lr.zcfg->type && (strcasecmp(lr.zcfg->type, "slave") == 0 || strcasecmp(lr.zcfg->type, "secondary") == 0)) {
        syslog(LOG_NOTICE, "[Control] Triggering retransfer for slave zone %s on reload", lr.zcfg->domain);
        zone_retransfer_ask(lr.entry);
        ctrl_say(x, CTL_ST_OK, "OK reloaded (slave)\n");
      } else if (lr.zcfg->type && strcasecmp(lr.zcfg->type, "program") == 0 && lr.view_name) {
        /* 0.6.2: a reload of this one zone (plug_backend_reconfigure_zone()): a new plugin when its program settings in the active
         * configuration are not those of the running one; else the RELOAD line with program-reload-line yes; else (unlike a full
         * reload, which leaves such a plugin alone) a new plugin with the same settings, because the operator who names the zone
         * asks for its data to be read again.  "force" has no meaning here. */
        const char *msg;
        switch (plug_backend_reconfigure_zone(active, lr.view_name, lr.zcfg->domain)) {
        case PLUG_ZR_RELOAD_LINE:
          msg = "OK reloaded (program zone: RELOAD line sent to the plugin)\n";
          break;
        case PLUG_ZR_RESTARTING:
          msg = "OK reloaded (program zone: no program-reload-line; a new plugin with the same settings was asked for, the old one answers until it is up)\n";
          break;
        case PLUG_ZR_REPLACING:
          msg = "OK reloaded (program zone: the program settings changed; a new plugin was asked for, the old one answers until it is up)\n";
          break;
        case PLUG_ZR_STARTING:
          msg = "OK reloaded (program zone: a plugin was asked for; the zone answers when it is up)\n";
          break;
        case PLUG_ZR_PENDING:
          msg = "OK reloaded (program zone: a new plugin with these settings is already on its way)\n";
          break;
        case PLUG_ZR_DISABLED:
          msg = "ERROR no plugin runs for this zone: allow-program-zones is not yes, or the zone has no program\n";
          break;
        case PLUG_ZR_NOMEM:
          msg = "ERROR no memory or no slot for the plugin; it was left as it was\n";
          break;
        default:
          msg = "ERROR zone not found\n";
          break;
        }
        syslog(LOG_NOTICE, "[Control] Targeted reload of program zone %s: %.*s", lr.zcfg->domain, (int)strcspn(msg, "\n"), msg);
        ctrl_say(x, strncmp(msg, "OK", 2) == 0 ? CTL_ST_OK : CTL_ST_FAILED, msg);
      } else {
        ctrl_say(x, CTL_ST_FAILED, "ERROR unknown zone type\n");
      }
    } else {
      ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
    }
    release_config_snapshot(active);
    release_zone_snapshot(snap);
  } else {
    syslog(LOG_NOTICE, "[Control] Received full reload command%s", all_force ? " (-force: the loader lists every zone again, and the mass-delete guard does not hold the sweep back)" : "");
    if (all_force) g_db_reload_force = true;   /* (a postponed `reload -force` stays one when another reload comes in between: run_config_reload() ends it) */
    /* B6a (design 5.2): after the configuration, ask the loader to compare its sources with the zones served (run_config_reload(); also
     * when the reload is postponed and the tick applies it); the answer is not waited for (karictl dbstatus shows the batch) */
    uint64_t rid = 0;
    config_reload_result_t rr = run_config_reload(false, true, false, &rid);
    reload_wait_tls(&rr);
    char reply[CTRL_RELOAD_REPLY_SIZE];
    int rlen = format_reload_reply(&rr, "OK reloaded", reply, sizeof(reply));
    if (rid && rlen > 0 && reply[rlen - 1] == '\n' && (size_t)rlen + 160 < sizeof(reply)) {
      rlen--;
      const uint32_t held = all_force ? 0 : db_ingest_signer_waiting();      /* (what is known now: the loader reads after this answer) */
      rlen += snprintf(reply + rlen, sizeof(reply) - (size_t)rlen, "; DB reload requested (request %llu)", (unsigned long long)rid);
      if (held) rlen += snprintf(reply + rlen, sizeof(reply) - (size_t)rlen, "; %u zone(s) held for the signer (dbstatus names them, reload -force reads them as they are)", (unsigned)held);
      reply[rlen++] = '\n';
      reply[rlen] = '\0';
    }
    if (x->remote) x->remote->status = ctrl_enc_reload(x->remote->a, &rr, reply);
    else (void)ctl_send_all(x->cfd, reply, (size_t)rlen);
  }
}

static void cmd_reconfig(const ctrl_cmd_t *x) {
  syslog(LOG_NOTICE, "[Control] Received reconfig command");
  config_reload_result_t rr = run_config_reload(true, false, false, NULL);
  reload_wait_tls(&rr);
  char reply[CTRL_RELOAD_REPLY_SIZE];
  int rlen = format_reload_reply(&rr, "OK", reply, sizeof(reply));
  if (x->remote) x->remote->status = ctrl_enc_reload(x->remote->a, &rr, reply);
  else (void)ctl_send_all(x->cfd, reply, (size_t)rlen);
}

static void cmd_stop(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  syslog(LOG_NOTICE, "[Control] Received stop command");
  backend_note_stop();   /* 0.8 A4: before router 0 ends on the message below */
  udp_ipc_t msg;
  memset(&msg, 0, sizeof(msg));
  msg.sock_fd_idx = -2;
  uint8_t pkt[sizeof(msg)];
  memcpy(pkt, &msg, sizeof(msg));
  send(g_notify_ipc[1], pkt, sizeof(pkt), 0);
  (void)ctl_send_all(cfd, "OK stopping\n", 12);
  control_drop_clients();
  backend_shutdown(0); /* O-15: exit() は他スレッドと並行して atexit を走らせる */
}

static void cmd_status(const ctrl_cmd_t *x) {
  karidns_status_t st;
  memset(&st, 0, sizeof(st));
  st.boot_time = g_boot_time;
  st.last_configured_time = g_last_configured_time;
  
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  if (snap) {
    for (size_t v = 0; v < snap->view_count; v++) {
      st.num_zones += zdir_count_owned(&snap->views[v]);   /* a zone shared with another view (in-view) is one zone */
    }
    release_zone_snapshot(snap);
  }

  st.xfers_running = atomic_load_explicit(&g_xfers_running, memory_order_relaxed);
  st.tcp_clients = atomic_load_explicit(&g_tcp_clients, memory_order_relaxed);
  st.tcp_high_water = atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed);
  st.worker_threads = atomic_load(&g_bound_workers);
  
  if (g_config_path) {
      strncpy(st.config_file, g_config_path, sizeof(st.config_file) - 1);
  }
  st.frontend_alive = atomic_load(&g_frontend_alive);
  
  server_config_t *active_cfg = acquire_config_snapshot();
  st.query_logging = (active_cfg && active_cfg->logging.queries_enabled);
  st.response_logging = (active_cfg && active_cfg->logging.responses_enabled);
  release_config_snapshot(active_cfg);
  
  st.rrl_dropped = atomic_load_explicit(&g_rrl_dropped_total, memory_order_relaxed);
  st.rrl_slipped = atomic_load_explicit(&g_rrl_slip_total, memory_order_relaxed);
  st.ede_proh = atomic_load_explicit(&g_ede_prohibited_total, memory_order_relaxed);
  st.ede_na = atomic_load_explicit(&g_ede_not_authoritative_total, memory_order_relaxed);
  st.ede_ns = atomic_load_explicit(&g_ede_not_supported_total, memory_order_relaxed);
  st.ede_oth = atomic_load_explicit(&g_ede_other_total, memory_order_relaxed);
  st.dnstap_truncated = atomic_load_explicit(&g_dnstap_truncated_total, memory_order_relaxed);
  {
    dnstap_counters_t dc;
    dnstap_get_counters(&dc);   /* sums the rings here, on the control thread */
    st.dnstap_dropped_queue_full = dc.queue_full;
    st.dnstap_dropped_not_connected = dc.not_connected;
    st.dnstap_reconnects = dc.reconnects;
    st.dnstap_link = dc.link;
  }
  {
    gc_reclaim_stats_t gs;
    gc_reclaim_stats(&gs);   /* R1: the reclaim queue of this process (the Backend's) */
    st.reclaim_snapshots_waiting = gs.snapshots_waiting;
    st.reclaim_oldest_age_ms = gs.oldest_age_ms;
    st.reclaim_zone_versions_waiting = gs.zone_retire_waiting;
    st.reclaim_warnings = gs.warnings;
  }
  /* (0.7: the gauges of the tick's last walk of the secondaries) */
  xfr_store_expired(&st.secondaries_expired, &st.secondaries_expired_stale, &st.secondaries_expired_servfail);
  st.not_ready_dropped = atomic_load_explicit(&g_not_ready_dropped_total, memory_order_relaxed);   /* (0.7 W6) */
  {                                                                       /* 0.8 K6: the state of the initial load of the database (dns_db_ingest.c) */
    db_start_info_t si;
    db_ingest_start_info(&si);
    st.db_state = si.state;
    st.db_state_ms = si.ms;
    st.db_zones_unread = si.unread;
    st.db_start_dropped = si.dropped;
  }
  store_status_fill(&st.store_fill, &st.store_fill_since);                 /* 0.8: is the first fill on disk? */
  {
    update_queue_stats_t us;
    update_queue_stats(&us);
    st.updates_waiting = us.waiting;
    st.updates_running = us.running;
    st.updates_done = us.done;
    st.updates_dropped = us.dropped;
    st.updates_expired = us.expired;
  }
  snprintf(st.version, sizeof(st.version), "%s", KARIDNS_VERSION);
  snprintf(st.hostname, sizeof(st.hostname), "%s", g_host_status_info.un.nodename);
  snprintf(st.os_name, sizeof(st.os_name), "%s", g_host_status_info.un.sysname);
  snprintf(st.os_release, sizeof(st.os_release), "%s", g_host_status_info.un.release);
  snprintf(st.machine, sizeof(st.machine), "%s", g_host_status_info.un.machine);
  st.ncpus = g_host_status_info.ncpus;
  st.debug_level = klog_debug_level();
  {
    zone_bytes_t zb_db, zb_other;
    zone_bytes_get(ZBYTES_DB, &zb_db);
    zone_bytes_get(ZBYTES_OTHER, &zb_other);
    st.db_bytes_resident = zb_db.resident;
    st.db_bytes_retired = zb_db.retired;
    st.other_bytes_resident = zb_other.resident;
    st.other_bytes_retired = zb_other.retired;
    st.db_bytes_previous = zb_db.previous;
    st.other_bytes_previous = zb_other.previous;
  }

  if (x->remote) {
    ctrl_remote_done(x, ctrl_enc_status(x->remote->a, &st));
    return;
  }
  /* "OK " and the structure in one buffer, written whole (the descriptor is non-blocking; no SCM_RIGHTS goes with it) */
  uint8_t st_reply[3 + sizeof(st)];
  memcpy(st_reply, "OK ", 3);
  memcpy(st_reply + 3, &st, sizeof(st));
  (void)ctl_send_all(x->cfd, st_reply, sizeof(st_reply));
}

static void cmd_zonestatus(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  char canon_buf[256];
  const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  zone_lookup_result_t lr = {0};
  int nmatches = ctrl_find_zone(x, snap, active_cfg, canon_arg, &lr);
  if (nmatches == 0) {
    if (!db_zone_command(x, canon_arg, view_arg, false)) {
      syslog(LOG_ERR, "[Control] Command 'zonestatus' failed: zone '%s' not found", canon_arg);
      ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
    }
  } else if (nmatches > 1) {
    ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, "ERROR zone exists in multiple views; specify view (e.g. 'zonestatus <zone> <view>')\n");
  } else if (lr.entry) {
    char smsg[2560];
    char rx_note[160];
    /* B8t-2: a secondary says that settings received from its primary are in force (and which part is not) */
    bool rx_on = zone_rx_settings_status(lr.entry, rx_note, sizeof(rx_note));
    /* refresh, retry and expire are the values the zone uses: a secondary holds the SOA's to min/max-refresh-time and
     * min/max-retry-time (batch 4) */
    char rbtxt[160];
    zone_rollback_status(lr.entry, rbtxt, sizeof(rbtxt));      /* " rolled back (serial N, from M)" and " previous version kept (...)" */
    int slen = snprintf(smsg, sizeof(smsg), "OK serial=%u refresh=%u retry=%u expire=%u%s%s%s%s\n", (uint32_t)lr.entry->serial,
                        (uint32_t)lr.entry->refresh, (uint32_t)lr.entry->retry, (uint32_t)lr.entry->expire,
                        rx_on ? " settings=primary" : "", rbtxt, rx_note[0] ? " note: " : "", rx_note);
    if (slen >= (int)sizeof(smsg)) slen = (int)sizeof(smsg) - 1, smsg[slen - 1] = '\n';
    /* 0.7 (secondary store 11, 4.5): a secondary's copy in the store, its refresh times and, when it is expired, how it answers */
    if (lr.entry->is_secondary && slen > 0 && (size_t)slen < sizeof(smsg) - 1) {
      rcu_aux_read_lock();
      slen += (int)xfr_store_zonestatus(lr.entry, active_cfg, smsg + slen, sizeof(smsg) - (size_t)slen);
      if ((size_t)slen < sizeof(smsg) - 1) slen += (int)xfr_tls_zonestatus(active_cfg, snap, lr.entry, smsg + slen, sizeof(smsg) - (size_t)slen);
      rcu_aux_read_unlock();
    }
    if (lr.entry->source == ZONE_SRC_REPLICA && slen > 0 && (size_t)slen < sizeof(smsg) - 1) slen += (int)repl_sub_zonestatus(lr.entry, smsg + slen, sizeof(smsg) - (size_t)slen);
    /* 0.8 A2: a program zone adds its plugin (the line of `karictl plugins`) */
    if (lr.zcfg && lr.zcfg->type && strcasecmp(lr.zcfg->type, "program") == 0 && lr.view_name && slen > 0 && (size_t)slen < sizeof(smsg) - 1) {
      char pl[PLUG_STATUS_LINE_MAX + 24];   /* (one zone in one view: one line) */
      const size_t pn = plug_format_status(pl, sizeof(pl), lr.view_name, lr.zcfg->domain);
      if (pn > 0) slen += snprintf(smsg + slen, sizeof(smsg) - (size_t)slen, "plugin: %s", pl);   /* (the line ends in a newline) */
      if (slen >= (int)sizeof(smsg)) {   /* cut: the reply says so */
        static const char cut[] = " [truncated]\n";
        slen = (int)sizeof(smsg) - 1;
        memcpy(smsg + slen - (sizeof(cut) - 1), cut, sizeof(cut) - 1);
      }
    }
    ctrl_zonestatus_t z = { .serial = (uint32_t)lr.entry->serial, .refresh = (uint32_t)lr.entry->refresh, .retry = (uint32_t)lr.entry->retry, .expire = (uint32_t)lr.entry->expire };
    zone_expiry(&z, lr.entry);
    ctrl_say_zone(x, &z, smsg, (size_t)slen);
  } else {
    ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
  }
  release_config_snapshot(active_cfg);
  release_zone_snapshot(snap);
}

/* the zones of an answer to a peer; false: they do not all fit */
static bool ctrl_enc_observed(const ctrl_cmd_t *x, zone_db_entry_t *const *e, size_t n, const zone_fold_row_t *fold, size_t nfold, server_config_t *cfg) {
  zone_observatory_snapshot_t item;
  for (size_t i = 0; i < n; i++) {
    memset(&item, 0, sizeof(item));
    rcu_aux_read_lock();
    fill_observatory_snapshot(e[i], cfg, &item);
    rcu_aux_read_unlock();
    if (!ctrl_enc_zone(x->remote->a, &item)) return false;
  }
  for (size_t i = 0; i < nfold; i++) {
    fill_fold_snapshot(&fold[i], &item);
    if (!ctrl_enc_zone(x->remote->a, &item)) return false;
  }
  return true;
}

/* one more entry in the list; false: out of memory */
static bool obs_push(zone_db_entry_t ***obs, size_t *n, size_t *cap, zone_db_entry_t *e) {
  if (*n >= *cap) {
    const size_t ncap = *cap ? *cap * 2 : 64;
    zone_db_entry_t **no = realloc(*obs, ncap * sizeof(*no));
    if (!no) return false;
    *obs = no;
    *cap = ncap;
  }
  (*obs)[(*n)++] = e;
  return true;
}

static void cmd_observatory(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  char canon_buf[256];
  const char *canon_arg = (arg && strlen(arg) > 0) ? find_configured_domain(arg, canon_buf, sizeof(canon_buf)) : NULL;

  /* The zones are collected first: the directories change under a snapshot (zone_db_snapshot_t), so the count sent in the
   * first line and the zones sent after it must come from one pass.  The entries stay valid while the snapshot is held. */
  uint32_t match_count = 0;
  zone_db_entry_t **obs = NULL;
  zone_fold_row_t *obs_fold = NULL;
  size_t obs_fold_n = 0;
  bool obs_oom = false;
  if (snap) {
    size_t cap = 0, n = 0;
    rcu_aux_read_lock();       /* 0.7 S3: the zones of the store that are in memory are not kept by the snapshot: they are held below, and found in this section */
    for (size_t v = 0; v < snap->view_count && !obs_oom; v++) {
      if (view_arg && strcasecmp(snap->views[v].name, view_arg) != 0) continue;
      if (canon_arg) {                             /* one zone: no walk over all of them while the control thread and the read section wait */
        zdir_elem_t *el = zdir_find_own(&snap->views[v], canon_arg);
        zone_db_entry_t *e = el ? zdir_entry(el) : NULL;
        if (e) obs_oom = !obs_push(&obs, &n, &cap, e);
        continue;
      }
      zdir_elem_t **els = NULL;
      size_t en = 0, ecap = 0;
      zdir_iter_t it;
      zdir_iter_init(&it, &snap->views[v]);
      for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
        zone_db_entry_t *e = zdir_entry(el);
        if (!e || !view_owns_elem(el)) continue;   /* a shared zone is listed once, in its owner view */
        if (en == ecap) {
          zdir_elem_t **ne = realloc(els, (ecap ? ecap * 2 : 64) * sizeof(*ne));
          if (!ne) { obs_oom = true; break; }
          els = ne;
          ecap = ecap ? ecap * 2 : 64;
        }
        els[en++] = el;
      }
      /* the zones of zone { } blocks and the catalog members first, in the order of the configuration, then the database zones */
      if (en > 1) qsort(els, en, sizeof(*els), zdir_listing_cmp);
      if (!obs_oom && n + en > cap) {
        zone_db_entry_t **no = realloc(obs, (n + en) * sizeof(*no));
        if (!no) obs_oom = true;
        else { obs = no; cap = n + en; }
      }
      for (size_t k = 0; !obs_oom && k < en; k++) obs[n++] = zdir_entry(els[k]);
      free(els);
    }
    if (canon_arg && !obs_oom) {                     /* 0.7 S3: the zones of the store that are in memory */
      dbreg_attached_t *att = NULL;
      size_t an = 0;
      obs_oom = !dbreg_attached_named(view_arg, canon_arg, &att, &an);
      for (size_t i = 0; !obs_oom && i < an; i++) {
        zone_db_entry_t *e = zdir_entry(att[i].el);
        if (e) obs_oom = !obs_push(&obs, &n, &cap, e);
      }
      free(att);
    } else if (dbdir() && !obs_oom) {
      size_t pos = 0;
      for (zdir_elem_t *el; !obs_oom && (el = dbdir()->attach_next(&pos)) != NULL;) {
        zone_db_entry_t *e = zdir_entry(el);
        if (!e || attached_replaced(el) || (view_arg && strcasecmp(zone_vname(e), view_arg) != 0)) continue;
        obs_oom = !obs_push(&obs, &n, &cap, e);
      }
    }
    match_count = (uint32_t)n;
    zone_fold_row_t *frows = NULL;                 /* 0.7 store S5: the zones that left memory with the most queries, after the zones in memory (design 6.1) */
    size_t fn = 0;
    if (dbdir() && !obs_oom) {
      frows = malloc(ZFOLD_TOPK * sizeof(*frows));
      if (frows) {
        const size_t all = dbreg_fold_topk(frows, ZFOLD_TOPK);
        for (size_t i = 0; i < all; i++) {
          if ((view_arg && strcasecmp(frows[i].view, view_arg) != 0) || (canon_arg && !domain_names_match_ci(frows[i].zone, canon_arg))) continue;
          frows[fn++] = frows[i];
        }
      }
    }
    obs_fold = frows;
    obs_fold_n = fn;
    if (dbdir()) for (size_t k = 0; k < n; k++) xfr_entry_hold(obs[k]);      /* (with the store: every entry of the list is held until the reply is sent, an eviction or a delete cannot free it meanwhile; the entries of the directories have the snapshot's reference) */
    rcu_aux_read_unlock();
  }

  if (obs_oom) {
    ctrl_say(x, CTL_ST_FAILED, "ERROR out of memory\n");
  } else if (x->remote) {
    if (match_count + obs_fold_n == 0) ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found, or not in memory\n");
    else if (ctrl_enc_observed(x, obs, match_count, obs_fold, obs_fold_n, active_cfg)) ctrl_remote_done(x, true);
    else x->remote->status = ctrl_enc_too_many_views(x->remote->a);
  } else {
    char resp_hdr[64];
    int hlen = snprintf(resp_hdr, sizeof(resp_hdr), "OK %zu\n", (size_t)match_count + obs_fold_n);
    const int64_t obs_deadline = dns_mono_ms() + CTL_REPLY_MS;   // (one deadline for the header and every item)
    bool obs_ok = ctl_send_until(cfd, resp_hdr, snprintf_len(hlen, sizeof(resp_hdr)), obs_deadline);

    for (uint32_t k = 0; obs_ok && k < match_count; k++) {
      zone_observatory_snapshot_t snap_item;
      memset(&snap_item, 0, sizeof(snap_item));
      // active arena を読むので読み取り区間に入れる (send は区間の外)
      rcu_aux_read_lock();
      fill_observatory_snapshot(obs[k], active_cfg, &snap_item);
      rcu_aux_read_unlock();
      obs_ok = ctl_send_until(cfd, &snap_item, sizeof(snap_item), obs_deadline);   // (a client that does not read: the reply is cut here and the connection closed below)
    }
    for (size_t k = 0; obs_ok && k < obs_fold_n; k++) {
      zone_observatory_snapshot_t snap_item;
      fill_fold_snapshot(&obs_fold[k], &snap_item);
      obs_ok = ctl_send_until(cfd, &snap_item, sizeof(snap_item), obs_deadline);
    }
  }
  if (dbdir()) for (uint32_t k = 0; k < match_count; k++) xfr_entry_release(obs[k]);
  free(obs);
  free(obs_fold);
  if (active_cfg) release_config_snapshot(active_cfg);
  if (snap) release_zone_snapshot(snap);
}

static void cmd_stats(const ctrl_cmd_t *x) {
  if (x->remote && x->arg) {               /* the counters of one zone, as `karictl stats <zone>` */
    cmd_observatory(x);
    return;
  }
  /* karictl stats: the sums over every zone and the counters of no zone (one walk of the zone directories) */
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  karidns_stats_total_t tot;
  stats_collect_totals(snap, &tot);
  if (snap) release_zone_snapshot(snap);
  if (x->remote) {
    char tls[2048];                        /* (the first line says whether there is a DNS-over-TLS listener) */
    const uint64_t dot = qe_tls_queries();
    (void)tls_format_stats(tls, sizeof(tls), dot);
    ctrl_remote_done(x, ctrl_enc_stats(x->remote->a, &tot, strncmp(tls, "tls.enabled=1", 13) == 0 ? (int64_t)dot : -1));
    return;
  }
  uint8_t reply[3 + sizeof(tot)];
  memcpy(reply, "OK ", 3);
  memcpy(reply + 3, &tot, sizeof(tot));
  (void)ctl_send_all(x->cfd, reply, sizeof(reply));
}

static void obspage_answer(const ctrl_cmd_t *x, unsigned long lim, const char *pat, const char *cursor);
static void cmd_obspage(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* obspage <limit> <pattern|-> <cursor|->: one page of the per-zone statistics, found from the cursor in O(page) (obspage_select()),
   * so that no reply holds all zones and no page walks the directory.  Reply "OK <n> <cursor|->\n" and n snapshots; cursor "-" = the end */
  char *pat = NULL, *cursor = NULL;
  char *save = view_arg;
  char *tokv[2] = {NULL, NULL};
  for (int ti = 0; ti < 2 && save; ti++) {
    tokv[ti] = save;
    char *sp = strchr(save, ' ');
    if (sp) {
      *sp = '\0';
      save = sp + 1;
      while (*save == ' ') save++;
    } else {
      save = NULL;
    }
  }
  if (tokv[0] && strcmp(tokv[0], "-") != 0) pat = tokv[0];
  if (tokv[1] && strcmp(tokv[1], "-") != 0) cursor = tokv[1];
  char *lend = NULL;
  unsigned long lim = strtoul(arg, &lend, 10);
  /* a glob with many '*' takes exponential time to refuse a name (fnmatch() backtracks) */
  size_t stars = 0;
  for (const char *pp = pat; pp && *pp; pp++) stars += (*pp == '*');
  if (stars > 4) {
    ctrl_say(x, CTL_ST_BAD_REQUEST, "ERROR pattern has more than 4 '*'\n");
  } else if (!tokv[1] || !*arg || *lend != '\0' || lim == 0 || lim > KARIDNS_OBSPAGE_MAX) {
    ctrl_say(x, CTL_ST_BAD_REQUEST, "ERROR usage: obspage <limit 1-5000> <pattern|-> <cursor|->\n");
  } else {
    obspage_answer(x, lim, pat, cursor);
  }
}

static void obspage_answer(const ctrl_cmd_t *x, unsigned long lim, const char *pat, const char *cursor) {
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  const zone_db_entry_t **page = NULL;
  size_t pn = 0;
  char next[KARIDNS_OBSPAGE_CURSOR_MAX];
  rcu_aux_read_lock();       /* 0.7 S3: the page may list zones of the store that are in memory: found and held in one read section */
  int prc = obspage_select(snap, pat, cursor, lim, &page, &pn, next, sizeof(next));
  if (dbdir()) for (size_t k = 0; prc == 0 && k < pn; k++) xfr_entry_hold((zone_db_entry_t *)page[k]);
  rcu_aux_read_unlock();
  if (prc == OBSPAGE_OOM) {
    ctrl_say(x, CTL_ST_FAILED, "ERROR out of memory\n");
  } else if (prc == OBSPAGE_STALE) {
    ctrl_say(x, CTL_ST_PRECONDITION, "ERROR cursor is stale: the zones were reloaded, start the listing again\n");
  } else {
    char resp_hdr[96];
    /* 0.7 store S5 (design 6.1): after the zones in memory, the zones that left it and had the most queries (the table of dbreg_fold_topk()), as rows of the same kind */
    zone_fold_row_t *frows = NULL;
    size_t fn = 0;
    if (dbdir() && snap && pn < lim && next[0] == '\0') {
      unsigned long long fcv = 0, fcs = 0, fct = 0;
      char ftail;
      size_t from = 0;
      if (cursor && sscanf(cursor, "%llu.%llu.%llx%c", &fcv, &fcs, &fct, &ftail) == 3 && fcv == snap->view_count + 1) from = (size_t)fcs;
      frows = malloc(ZFOLD_TOPK * sizeof(*frows));
      if (frows) {
        const size_t all = dbreg_fold_topk(frows, ZFOLD_TOPK);
        size_t seen = 0, take = 0;
        bool more = false;
        for (size_t i = 0; i < all; i++) {
          if (!obs_name_ok(pat, frows[i].zone)) continue;
          if (seen++ < from) continue;
          if (take < lim - pn) frows[take++] = frows[i];
          else more = true;
        }
        fn = take;
        if (more) snprintf(next, sizeof(next), "%zu.%zu.%x", snap->view_count + 1, from + take, 0u);
      }
    }
    if (x->remote) ctrl_remote_done(x, ctrl_enc_observed(x, (zone_db_entry_t *const *)(uintptr_t)page, pn, frows, fn, active_cfg) && ctrl_enc_cursor(x->remote->a, next));
    int hlen = snprintf(resp_hdr, sizeof(resp_hdr), "OK %zu %s\n", pn + fn, next[0] ? next : "-");
    const int64_t pdeadline = dns_mono_ms() + CTL_REPLY_MS;
    bool pok = !x->remote && ctl_send_until(x->cfd, resp_hdr, snprintf_len(hlen, sizeof(resp_hdr)), pdeadline);
    for (size_t k = 0; pok && k < pn; k++) {
      zone_observatory_snapshot_t snap_item;
      memset(&snap_item, 0, sizeof(snap_item));
      rcu_aux_read_lock();
      fill_observatory_snapshot(page[k], active_cfg, &snap_item);
      rcu_aux_read_unlock();
      pok = ctl_send_until(x->cfd, &snap_item, sizeof(snap_item), pdeadline);
    }
    for (size_t k = 0; pok && k < fn; k++) {
      zone_observatory_snapshot_t snap_item;
      fill_fold_snapshot(&frows[k], &snap_item);
      pok = ctl_send_until(x->cfd, &snap_item, sizeof(snap_item), pdeadline);
    }
    free(frows);
    if (dbdir()) for (size_t k = 0; k < pn; k++) xfr_entry_release((zone_db_entry_t *)page[k]);
  }
  free(page);
  if (active_cfg) release_config_snapshot(active_cfg);
  if (snap) release_zone_snapshot(snap);
}


static void cmd_notify(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  char canon_buf[256];
  const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  zone_lookup_result_t lr = {0};
  int nmatches = ctrl_find_zone(x, snap, active_cfg, canon_arg, &lr);
  if (nmatches == 0) {
    if (!db_zone_command(x, canon_arg, view_arg, false)) {
      syslog(LOG_ERR, "[Control] Command 'notify' failed: zone '%s' not found", canon_arg);
      ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
    }
  } else if (nmatches > 1) {
    ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, "ERROR zone exists in multiple views; specify view (e.g. 'notify <zone> <view>')\n");
  } else if (lr.entry && !ctrl_serial_ok(x, (uint32_t)lr.entry->serial)) {
    /* answered */
  } else if (lr.entry) {
    syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s", canon_arg);
    ctl_notify_ok(x, notify_entry_first(lr.entry));
  } else {
    ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
  }
  release_config_snapshot(active_cfg);
  release_zone_snapshot(snap);
}

static void cmd_retransfer(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  char canon_buf[256];
  const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  zone_lookup_result_t lr = {0};
  int nmatches = ctrl_find_zone(x, snap, active_cfg, canon_arg, &lr);
  if (nmatches == 0) {
    if (!db_zone_command(x, canon_arg, view_arg, false)) {
      syslog(LOG_ERR, "[Control] Command 'retransfer' failed: zone '%s' not found", canon_arg);
      ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
    }
  } else if (nmatches > 1) {
    ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, "ERROR zone exists in multiple views; specify view (e.g. 'retransfer <zone> <view>')\n");
  } else if (lr.entry && !lr.entry->is_secondary) {
    /* O-06: 転送元を持つのはセカンダリ (カタログのメンバーを含む) だけ。プライマリの
     * シリアルを 0 にすると UDP IXFR や karictl zonestatus の値が壊れる。 */
    syslog(LOG_ERR, "[Control] Command 'retransfer' failed: zone '%s' is not a secondary", canon_arg);
    ctrl_say(x, CTL_ST_FAILED, "ERROR zone is not a secondary\n");
  } else if (lr.entry && replica_refused(x, lr.entry)) {
    /* answered */
  } else if (lr.entry && !ctrl_serial_ok(x, (uint32_t)lr.entry->serial)) {
    /* answered */
  } else if (lr.entry) {
    syslog(LOG_NOTICE, "[Control] Received retransfer command for zone: %s", canon_arg);
    zone_retransfer_ask(lr.entry);
    ctrl_say(x, CTL_ST_OK, "OK\n");
  } else {
    ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
  }
  release_config_snapshot(active_cfg);
  release_zone_snapshot(snap);
}

static void cmd_rollback(const ctrl_cmd_t *x) {
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  const bool want_force = x->want_force;
  /* karictl rollback <zone> [view] [local]: publish the version that was served before the last reload / database install again */
  char canon_buf[256];
  const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  server_config_t *active_cfg = acquire_config_snapshot();
  zone_lookup_result_t lr = {0};
  int nmatches = ctrl_find_zone(x, snap, active_cfg, canon_arg, &lr);
  if (nmatches == 0) {
    if (!db_zone_command(x, canon_arg, view_arg, want_force)) {
      syslog(LOG_ERR, "[Control] Command 'rollback' failed: zone '%s' not found", canon_arg);
      ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
    }
  } else if (nmatches > 1) {
    ctrl_say(x, CTL_ST_AMBIGUOUS_VIEW, "ERROR zone exists in multiple views; specify view (e.g. 'rollback <zone> <view>')\n");
  } else if (lr.entry && replica_refused(x, lr.entry)) {
    /* answered */
  } else if (lr.entry) {
    ctrl_rollback_zone(x, lr.entry, lr.zcfg, want_force);
  } else {
    ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR zone not found\n");
  }
  release_config_snapshot(active_cfg);
  release_zone_snapshot(snap);
}

static void cmd_rollback_usage(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  (void)ctl_send_all(cfd, "ERROR rollback needs a zone name\n", 33);
}

#ifdef KARIDNS_TEST_EVICT
static void cmd_evict(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* TEST ONLY (karidns-evict, never a production build): take the data of a DB zone out of memory, as eviction will (D1a) */
  char ev_view[KARIDNS_VIEW_NAME_MAX], ev_why[200], ev_msg[300];
  const char *ev_reason;
  if (!db_ingest_pick_view(view_arg, ev_view, sizeof(ev_view), ev_why, sizeof(ev_why))) ev_reason = ev_why;      /* (no database block, no such view) */
  else if (!ev_view[0]) ev_reason = "several views take zones from the database: name the view";
  else {
    /* a version that was replaced a moment ago (the first fill can bring a zone twice: for a query and in the background) holds the entry until the control thread's next tick frees it: that is no reader */
    zone_retire_process(true);
    ev_reason = dbreg_test_evict_why(ev_view, arg);       /* (NULL: evicted; "no such zone in memory", or what holds the zone: a transfer, a pin, a queued NOTIFY, a reader) */
  }
  if (!ev_reason) (void)ctl_send_all(cfd, "OK\n", 3);
  else {
    const int ev_n = snprintf(ev_msg, sizeof(ev_msg), "ERROR %s\n", ev_reason);
    (void)ctl_send_all(cfd, ev_msg, snprintf_len(ev_n, sizeof(ev_msg)));
  }
}

static void cmd_xfr_delay(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  /* TEST ONLY (as evict): the wait of the TCP zone transfer dispatch after it has read the zone (xfr_test_delay()), in ms, at most 10 s */
  char *end = NULL;
  unsigned long ms = strtoul(arg, &end, 10);
  if (end && end != arg && *end == '\0' && ms <= 10000) {
    atomic_store_explicit(&g_test_xfr_delay_ms, (uint32_t)ms, memory_order_relaxed);
    (void)ctl_send_all(cfd, "OK\n", 3);
  } else (void)ctl_send_all(cfd, "ERROR bad delay\n", 16);
}

static void cmd_xfr_fail(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  /* TEST ONLY (as evict): the failure the TCP zone transfer dispatch acts out (g_test_xfr_fail) */
  const int f = strcmp(arg, "thread") == 0 ? XD_NO_THREAD : strcmp(arg, "memory") == 0 ? XD_NO_MEMORY : strcmp(arg, "off") == 0 ? 0 : -1;
  if (f >= 0) {
    atomic_store_explicit(&g_test_xfr_fail, f, memory_order_relaxed);
    (void)ctl_send_all(cfd, "OK\n", 3);
  } else (void)ctl_send_all(cfd, "ERROR expected thread, memory or off\n", 37);
}

static void cmd_rcu_hold(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  /* TEST ONLY (as evict): an auxiliary read section held for <ms> by a thread of its own (test_rcu_hold()), at most 120 s */
  char *end = NULL;
  unsigned long ms = strtoul(arg, &end, 10);
  if (end && end != arg && *end == '\0' && ms > 0 && ms <= 120000 && test_rcu_hold((uint32_t)ms))
    (void)ctl_send_all(cfd, "OK\n", 3);
  else (void)ctl_send_all(cfd, "ERROR bad hold\n", 15);
}

static void cmd_crash_test(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  /* TEST ONLY (as evict): a crash of the Backend (test_crash()) */
  test_crash(arg);
  (void)ctl_send_all(cfd, "ERROR no crash\n", 15);
}
#endif

static void cmd_trace(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  const char *const cmd = x->cmd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  char treply[128];
  int tl = ctrl_trace_command(cmd, arg, view_arg, treply, sizeof(treply));
  if (strncmp(treply, "OK", 2) == 0) {
    auxlog_changed();                /* 0.7 M2: the manager, the routers and the broker follow; the loader too */
    db_ingest_debug_changed();
  }
  (void)ctl_send_all(cfd, treply, (size_t)tl);
}

static void cmd_dbstatus(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* beta design 5.2: the loader, the batches and the DB zones of the registry */
  char dbbuf[8192];
  size_t dblen = db_ingest_status(arg, view_arg, dbbuf, sizeof(dbbuf));
  if (x->remote) {                         /* (without a database: the state "none", and no text) */
    db_start_info_t si;
    db_ingest_start_info(&si);
    ctrl_remote_done(x, ctrl_enc_dbstatus(x->remote->a, si.state, si.ms, si.unread, si.dropped) && (dblen == 0 || ctrl_enc_text(x->remote->a, dbbuf)));
    return;
  }
  if (dblen == 0) (void)ctl_send_all(cfd, "ERROR no database block is configured\n", 38);
  else (void)ctl_send_all(cfd, dbbuf, dblen);
}

static void cmd_store(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* 0.7 WP5: the zone store, the attach counters, the memory advice (dns_store_status.c; text, -j JSON, -k key=value, zone <name>) */
  char stbuf[STORE_STATUS_OUT_MAX];
  store_status_set_memory_fn(ctrl_store_memory);
  if (x->remote) {
    (void)store_status_control("-k", NULL, stbuf, sizeof(stbuf));
    ctrl_remote_done(x, ctrl_enc_lines(x->remote->a, stbuf));
    return;
  }
  size_t stlen = store_status_control(arg, view_arg, stbuf, sizeof(stbuf));
  (void)ctl_send_all(cfd, stbuf, stlen);
}

static void cmd_plugins(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* 0.8 A2: one line per program zone (plug_format_status()), `plugins [zone [view]]`; a read command */
  static char plbuf[PLUG_STATUS_MAX];   /* (the control thread is one: no two commands use it at once) */
  char canon_buf[256];
  const char *canon_arg = (arg && strlen(arg) > 0) ? find_configured_domain(arg, canon_buf, sizeof(canon_buf)) : NULL;
  size_t pllen = plug_format_status(plbuf, sizeof(plbuf), view_arg, canon_arg);
  if (x->remote) {
    if (pllen == 0 && arg) ctrl_say(x, CTL_ST_NOT_FOUND, "ERROR no program zone of this name has a plugin\n");
    else ctrl_remote_done(x, ctrl_enc_rows(x->remote->a, plbuf));
  } else if (pllen == 0) {
    static const char none[] = "(no program zone has a plugin)\n";
    (void)ctl_send_all(cfd, none, sizeof(none) - 1);
  } else {
    (void)ctl_send_all(cfd, plbuf, pllen);
  }
}

/* One feed as a line for people.  The first three words are for programs too: the side, the feed, and the state (karictl ends with 1 when one is not ok) */
STATIC_TEST size_t replstatus_line(char *out, size_t cap, const repl_status_t *s, bool take) {
  static const char *const STATE[] = { "ok", "behind", "stale", "no-list", "refused" };
  char view[80] = "", age[48] = "", when[32], more[420] = "";
  size_t n = 0;
  if (s->view[0] && strcmp(s->view, "__default__") != 0) snprintf(view, sizeof(view), " (view '%s')", s->view);
  if (s->age != CTL_AGE_NONE && (take || s->relay)) snprintf(age, sizeof(age), ", confirmed %u s ago", s->age);
  if (take && s->upstream[0]) n += (size_t)snprintf(more + n, sizeof(more) - n, " from %s (%u of %u),", s->upstream, s->up, s->nup);
  n += (size_t)snprintf(more + n, sizeof(more) - n, " %llu zone%s", (unsigned long long)s->zones, s->zones == 1 ? "" : "s");
  if (s->missing) n += (size_t)snprintf(more + n, sizeof(more) - n, ", %llu missing", (unsigned long long)s->missing);
  if (s->unavailable) n += (size_t)snprintf(more + n, sizeof(more) - n, ", %llu unavailable", (unsigned long long)s->unavailable);
  if (s->refused) n += (size_t)snprintf(more + n, sizeof(more) - n, ", %llu refused", (unsigned long long)s->refused);
  if (s->held) n += (size_t)snprintf(more + n, sizeof(more) - n, ", %llu held over", (unsigned long long)s->held);
  dns_utc_text((int64_t)s->expires, when, sizeof(when));      /* (localtime_r() can open a file, which ends this process) */
  if (s->expires > 0 && s->state != REPL_ST_OK)
    (void)snprintf(more + n, sizeof(more) - n, "; the first zone expires %s (%.200s)", when, s->first);
  const int k = snprintf(out, cap, "%s %s %s%s%s%s%s%s\n", take ? "take" : "give", s->feed, STATE[s->state], view, more, age, s->why[0] ? ": " : "", s->why);
  return k < 0 ? 0 : (size_t)k < cap ? (size_t)k : cap - 1;
}

/* 0.8 B3: `replstatus [feed]`, the feeds that this server takes and gives; a read command.  The two threads have written it down: no zone is looked at here */
static void cmd_replstatus(const ctrl_cmd_t *x) {
  static repl_status_t s[2 * REPL_STATUS_MAX];      /* (the control thread is one) */
  static char text[2 * REPL_STATUS_MAX * 900];
  const size_t take = repl_sub_status(s), all = take + repl_pub_status(s + take);
  size_t n = 0;
  bool ok = true;
  text[0] = '\0';
  for (size_t i = 0; i < all; i++) {
    if (x->arg && strcasecmp(x->arg, s[i].feed) != 0) continue;
    if (x->remote) ok = ok && ctrl_enc_repl(x->remote->a, &s[i], i < take);
    n += replstatus_line(text + n, sizeof(text) - n, &s[i], i < take);
  }
  if (x->remote) {
    ctrl_remote_done(x, ok && (n == 0 || ctrl_enc_text(x->remote->a, text)));
  } else if (n == 0) {
    static const char none[] = "(no feed is taken or given)\n", no[] = "ERROR no feed of this name\n";
    (void)ctl_send_all(x->cfd, x->arg ? no : none, (x->arg ? sizeof(no) : sizeof(none)) - 1);
  } else {
    (void)ctl_send_all(x->cfd, text, n);
  }
}

static void cmd_ipcstats(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  /* 0.7: the queries and replies lost between the routers and the workers (ipcd_t), as "ipc.<name>=<n>" lines (a read command) */
  char ipbuf[65536];        /* (udp-receive backend: eight ipcworker lines per worker, up to 128: about 47 KB) */
  size_t iplen = ipcd_format(ipbuf, sizeof(ipbuf));
  if (x->remote) {
    ctrl_remote_done(x, ctrl_enc_lines(x->remote->a, ipbuf));
    return;
  }
  (void)ctl_send_all(cfd, ipbuf, iplen);
}

static void cmd_tlsstats(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  /* 0.8 A3: the counters of karidns-tls as "tls.<name>=<n>" lines (a read command) */
  char tlsbuf[2048];
  const size_t tlslen = tls_format_stats(tlsbuf, sizeof(tlsbuf), qe_tls_queries());
  (void)ctl_send_all(cfd, tlsbuf, tlslen);
}

static void cmd_storeop(const ctrl_cmd_t *x) {
  const int cfd = x->cfd;
  char *const arg = x->arg;
  char *const view_arg = x->view_arg;
  /* 0.7 S6: karictl store compact | checkpoint | scrub start | scrub stop: they change the store, so a read-only key does not have them (control_command_perm(): not a read command) */
  char sobuf[512];
  size_t solen = store_status_op(arg, view_arg, sobuf, sizeof(sobuf));
  (void)ctl_send_all(cfd, sobuf, solen);
}

/* A page for a peer: the arguments come as they are, not as words of a line */
static void remote_obspage(const ctrl_cmd_t *x) {
  const ctrl_args_t *const g = &x->remote->args;
  obspage_answer(x, g->limit, g->pattern[0] ? g->pattern : NULL, g->cursor[0] ? g->cursor : NULL);
}

/* The local commands that no peer can ask for have no number (docs/kdctl1-spec.md 12.3): `stop`, `trace`, `storeop`; nor has `reload -force`: all_force is false here, whatever the zone is called */
uint16_t ctrl_remote_exec(void *arg, const ctrl_wire_req_t *q, ctrl_wire_answer_t *a) {
  static const struct { uint16_t op; const char *cmd; void (*run)(const ctrl_cmd_t *x); } OP[] = {
    { CTL_OP_STATUS, "status", cmd_status }, { CTL_OP_ZONESTATUS, "zonestatus", cmd_zonestatus }, { CTL_OP_OBSERVATORY, "observatory", cmd_observatory }, { CTL_OP_STATS, "stats", cmd_stats },
    { CTL_OP_OBSPAGE, "obspage", remote_obspage }, { CTL_OP_DBSTATUS, "dbstatus", cmd_dbstatus }, { CTL_OP_STORE, "store", cmd_store }, { CTL_OP_IPCSTATS, "ipcstats", cmd_ipcstats },
    { CTL_OP_PLUGINS, "plugins", cmd_plugins }, { CTL_OP_RELOAD, "reload", cmd_reload }, { CTL_OP_RELOAD_ZONE, "reload", cmd_reload }, { CTL_OP_RECONFIG, "reconfig", cmd_reconfig },
    { CTL_OP_NOTIFY, "notify", cmd_notify }, { CTL_OP_RETRANSFER, "retransfer", cmd_retransfer }, { CTL_OP_ROLLBACK, "rollback", cmd_rollback },
    { CTL_OP_REPLSTATUS, "replstatus", cmd_replstatus },
  };
  ctrl_remote_t r = { .q = q, .a = a, .status = CTL_ST_FAILED };
  const char *why;
  char cmd[16];
  (void)arg;
  if (ctrl_args_get(q, &r.args, &why) != CTL_ST_OK) {
    (void)ctrl_enc_text(a, why);
    return CTL_ST_BAD_REQUEST;
  }
  for (size_t i = 0; i < sizeof(OP) / sizeof(OP[0]); i++) {
    if (OP[i].op != q->op) continue;
    snprintf(cmd, sizeof(cmd), "%s", OP[i].cmd);
    const ctrl_cmd_t x = { .remote = &r, .cfd = -1, .cmd = cmd, .arg = r.args.zone[0] ? r.args.zone : NULL, .view_arg = r.args.view[0] ? r.args.view : NULL, .want_force = r.args.force };
    OP[i].run(&x);
    return r.status;
  }
  return CTL_ST_UNKNOWN_OP;
}

void ctrl_command(const ctrl_cmd_t *x) {
  const char *const cmd = x->cmd, *const arg = x->arg;
  if (strcmp(cmd, "reload") == 0) cmd_reload(x);
  else if (strcmp(cmd, "reconfig") == 0) cmd_reconfig(x);
  else if (strcmp(cmd, "stop") == 0) cmd_stop(x);
  else if (strcmp(cmd, "status") == 0) cmd_status(x);
  else if (strcmp(cmd, "zonestatus") == 0 && arg) cmd_zonestatus(x);
  else if (strcmp(cmd, "observatory") == 0) cmd_observatory(x);
  else if (strcmp(cmd, "stats") == 0) cmd_stats(x);
  else if (strcmp(cmd, "obspage") == 0 && arg) cmd_obspage(x);
  else if (strcmp(cmd, "notify") == 0 && arg) cmd_notify(x);
  else if (strcmp(cmd, "retransfer") == 0 && arg) cmd_retransfer(x);
  else if (strcmp(cmd, "rollback") == 0 && arg) cmd_rollback(x);
  else if (strcmp(cmd, "rollback") == 0) cmd_rollback_usage(x);
#ifdef KARIDNS_TEST_EVICT
  else if (strcmp(cmd, "evict") == 0 && arg) cmd_evict(x);
  else if (strcmp(cmd, "xfr-delay") == 0 && arg) cmd_xfr_delay(x);
  else if (strcmp(cmd, "xfr-fail") == 0 && arg) cmd_xfr_fail(x);
  else if (strcmp(cmd, "rcu-hold") == 0 && arg) cmd_rcu_hold(x);
  else if (strcmp(cmd, "crash-test") == 0 && arg) cmd_crash_test(x);
#endif
  else if (strcmp(cmd, "trace") == 0 || strcmp(cmd, "notrace") == 0) cmd_trace(x);
  else if (strcmp(cmd, "dbstatus") == 0) cmd_dbstatus(x);
  else if (strcmp(cmd, "store") == 0) cmd_store(x);
  else if (strcmp(cmd, "plugins") == 0) cmd_plugins(x);
  else if (strcmp(cmd, "replstatus") == 0) cmd_replstatus(x);
  else if (strcmp(cmd, "ipcstats") == 0) cmd_ipcstats(x);
  else if (strcmp(cmd, "tlsstats") == 0) cmd_tlsstats(x);
  else if (strcmp(cmd, "storeop") == 0) cmd_storeop(x);
  else {
    syslog(LOG_ERR, "[Control] Received unknown command: %s", cmd);
    (void)ctl_send_all(x->cfd, "ERROR unknown command\n", 22);
  }
}

