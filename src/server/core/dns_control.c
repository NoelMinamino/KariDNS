/* dns_control.c - the control thread (karictl command channel, reload, stats, alerts, the logging state sent to the other processes).
 * Moved out of dns_server_core.c (0.8 R4-B); the code is the same.  It shares the globals and helpers declared in dns_server_internal.h. */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#define STATIC_TEST
#include "dns_zone_parser.h"
#include "dns_config_parser.h"
#include "dns_diag.h"
#include "dns_long_work.h"
#include "dns_utils.h"
#include "dns_said_once.h"
#include "dns_kq_retry.h"
#include "dns_spin.h"
#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <grp.h>
#include <limits.h> // PATH_MAX, NAME_MAX
#include <netinet/in.h>
#include <netinet/tcp.h> // TCP_MAXSEG
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <poll.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include "dns_update_queue.h"
#include <sched.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/cpuset.h>
#endif
#include <pwd.h>
#include <signal.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h> // Capsicum capability mode / rights
#include <sys/file.h>     // flock
#include <sys/mman.h>     // mmap: the shared drop counters (ipcd_init)
#include <sys/event.h>    // kqueue
#include <sys/param.h>
#include <sys/procctl.h>  // PROC_TRAPCAP
#include <sys/resource.h> // getrlimit: the descriptors of udp-receive backend (be_udp_budget)
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>   // sysctlbyname: the buffer limits in the warnings
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "dns_log.h"
#include <time.h>
#include <unistd.h>
#include <sys/un.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/utsname.h>

#include "dns_wire.h" // 分離したワイヤーフォーマット操作用ヘッダ
#include "dns_server_internal.h"
#include "dns_log_state.h"
#include "dns_catalog_zone.h"
#include "dns_edns_ecs.h"
#include "dns_edns_resp.h"
#include "dns_rrl.h"
#include "dns_tsig_acl.h"
#include "dns_priv_sandbox.h"
#include "dns_notify.h"
#include "dns_repl_pub.h"
#include "dns_repl_sub.h"
#include "dns_axfr_ixfr.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "dns_db_supervisor.h"
#include "dns_plugin_sup.h"
#include "dns_tls_link.h"
#include "dns_ctrl_link.h"
#include "dns_control_ops.h"
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_xfr_store.h"
#include "dns_store_status.h"
#include "dns_db_stream.h"
#include "dns_park.h"
#include "dns_alias.h"
#include "dns_fd_guard.h"


#ifdef KARIDNS_TEST_EVICT
extern test_kq_fail_t g_test_kq_fail_ctrl;   /* TEST ONLY: the switch of the control loop (defined in dns_server_core.c, read by setup_ipc_tables() there) */
#endif

/* serial-query-rate: the budget of refresh checks a second (the control thread only) */
static xfr_rl_t g_serial_query_rl;
/* where the walk of the secondaries starts in this tick (the control thread only); see the loop */
static size_t g_tick_rotor;

// ============================================================================
// 12. Control Thread
// ============================================================================
static ctrl_client_t *g_ctrl_clients = NULL;
#define CTL_NOTIFY_RESP_BUDGET 64 /* (R2-9) the NOTIFY answers the control thread takes from the workers in one wake-up */
#define CTRL_LISTEN_RESUME 2 /* (R2-2) the ident of the one-shot timer that turns the control socket on again after EMFILE / ENFILE (control_listen_pause(); the 1 s timer is ident 1) */
int g_ctrl_parked = 0;
ctrl_wire_t g_ctrl_wire;                  /* the connection to karidns-ctrl (0.8 B1); set up and used by the control thread */
/* permissions-ceiling of a configuration: a peer has no right that is not in it, and none at all without a remote-control block */
static uint32_t remote_ceiling(const server_config_t *cfg) { return cfg && cfg->remote.present ? cfg->remote.ceiling : 0; }

static void free_ctrl_client(int fd) {
  ctrl_client_t **p = &g_ctrl_clients;
  while (*p) {
    if ((*p)->fd == fd) {
      ctrl_client_t *c = *p;
      *p = c->next;
      if (c->state == CTRL_STATE_PARKED) {
        g_ctrl_parked--;
        db_ingest_reload_cancel(c->req_id);
      }
      fdg_close(c->fd);                  /* (dns_fd_guard.h: what the client left in it may be a descriptor whose close() waits) */
      free(c);
      return;
    }
    p = &(*p)->next;
  }
}

/* 0.8: before the Backend ends (control thread): a descriptor that a client has sent and nobody has read is closed at the exit, where its close() can wait (dns_fd_guard.h): the
 * manager then has to kill the Backend, after 10 s.  So the connections are closed here, and those that were not accepted yet with the socket itself, last of all: until then it is what tells
 * another start that this server has not ended (control_socket_in_use(): the stop of the zone store can take two minutes, and there may be no PID file, or no manager that locks it) */
static _Thread_local bool t_control_thread;
void control_drop_clients(void) {
  while (g_ctrl_clients) free_ctrl_client(g_ctrl_clients->fd);
}
void control_close_listener(void) {
  if (!t_control_thread || g_control_sock < 0) return;
  fdg_close(g_control_sock);
  g_control_sock = -1;
}

static ctrl_client_t *get_ctrl_client(int fd) {
  ctrl_client_t *p = g_ctrl_clients;
  while (p) {
    if (p->fd == fd) return p;
    p = p->next;
  }
  return NULL;
}

/* The key a client authenticated with: the HMAC of the challenge is computed for the unnamed `secret` and for every key of
 * control-channel { keys { } }, each with its own algorithm, and every one is compared in constant time: the loop does not stop at the
 * first match, so the time does not tell which key (or how many) matched.  config_parse refuses two keys with one secret, so at most one
 * can match.  Returns true when one matched; name_out gets its name ("(main)" for the unnamed secret) and perm_out its CTLP_* mask. */
STATIC_TEST bool ctrl_auth_match(const server_config_t *cfg, const char *challenge, const char *client_hmac,
                                 char *name_out, size_t name_sz, uint32_t *perm_out) {
  if (!cfg || !cfg->control.enabled || !challenge || !client_hmac) return false;
  size_t clen = strlen(client_hmac);
  bool found = false;
  for (int i = cfg->control.secret_decoded_len > 0 ? -1 : 0; i < cfg->control.nkeys; i++) {
    const uint8_t *sec;
    size_t slen;
    const char *alg, *nm;
    uint32_t pm;
    if (i < 0) {
      sec = cfg->control.secret_decoded;
      slen = cfg->control.secret_decoded_len;
      alg = cfg->control.algorithm;
      nm = "(main)";
      pm = CTLP_FULL;
    } else {
      sec = cfg->control.keys[i].secret_decoded;
      slen = cfg->control.keys[i].secret_decoded_len;
      alg = cfg->control.keys[i].algorithm;
      nm = cfg->control.keys[i].name;
      pm = cfg->control.keys[i].perm;
    }
    /* control-channel { algorithm } / the key's algorithm (hmac-sha256 when not written); the names were checked when the configuration was read */
    const EVP_MD *md = alg ? tsig_algorithm_evp_md(alg) : EVP_sha256();
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    char expected[2 * EVP_MAX_MD_SIZE + 1];
    expected[0] = '\0';
    if (md && slen > 0 && HMAC(md, sec, slen, (const unsigned char *)challenge, 64, mac, &mac_len) != NULL) {
      for (unsigned int k = 0; k < mac_len; k++) snprintf(&expected[k * 2], 3, "%02x", mac[k]);
    }
    /* [H-5] timing: const_time_memcmp is always called, over the shorter length; the length is checked after.  elen == 0 is a failed HMAC:
     * an empty AUTH never matches it (fail-closed) */
    size_t elen = strlen(expected);
    bool eq = const_time_memcmp(client_hmac, expected, clen < elen ? clen : elen) == 0;
    if (eq && clen == elen && elen > 0 && !found) {
      found = true;
      snprintf(name_out, name_sz, "%s", nm);
      *perm_out = pm;
    }
  }
  return found;
}

/* Who may connect to the control socket (before the HMAC challenge, which every client still has to pass): the server's own user, root, or a
 * member of the allow-group (any of the groups of the peer's credentials, xucred cr_groups[0..cr_ngroups-1]: FreeBSD LOCAL_PEERCRED).  The
 * server is FreeBSD-only (kqueue, Capsicum, LOCAL_PEERCRED), so there is no Linux/SO_PEERCRED variant to keep in step. */
STATIC_TEST bool ctrl_peer_admitted(uid_t peer_uid, const gid_t *groups, int ngroups, uid_t my_uid, bool have_gid, gid_t allow_gid) {
  if (peer_uid == my_uid || peer_uid == 0) return true;
  if (!have_gid || !groups) return false;
  for (int i = 0; i < ngroups; i++)
    if (groups[i] == allow_gid) return true;
  return false;
}

/* A command line for the log: printable ASCII only, cut at 120 bytes (the client is authenticated but may still send anything). */
STATIC_TEST void ctrl_log_text(const char *line, char *out, size_t out_sz) {
  size_t o = 0;
  for (size_t i = 0; line[i] && o + 1 < out_sz && o < 120; i++, o++) out[o] = (line[i] >= 0x20 && line[i] < 0x7f) ? line[i] : '?';
  out[o] = '\0';
}

STATIC_TEST config_reload_result_t perform_config_reload_ext(bool skip_unchanged);

STATIC_TEST config_reload_result_t reload_all_zones(void) {
  return perform_config_reload_ext(false);
}

STATIC_TEST config_reload_result_t perform_config_reload(void) {
  return perform_config_reload_ext(true);
}

/* "a, b" の形で item を足す (重複は足さない)。入りきらなければ足さない */
static void append_list_item(char *buf, size_t sz, const char *item) {
  size_t used = strlen(buf);
  const size_t len = strlen(item);
  for (const char *p = buf; (p = strstr(p, item)) != NULL; p += len)   /* a whole item: "udp-receive" is not in "udp-receive-buffer" */
    if ((p == buf || p[-1] == ' ') && (p[len] == '\0' || p[len] == ',')) return;
  snprintf(buf + used, sz - used, "%s%s", used ? ", " : "", item);
}

static bool str_differs(const char *a, const char *b) {
  if (!a || !b) return a != b;
  return strcmp(a, b) != 0;
}

/* did a view of both configurations get "database none;", or lose it?  (D17-1: the zones that the store has of it stand in the way of the catalog members of their names, or no longer do) */
static bool database_none_changed(const server_config_t *o, const server_config_t *n) {
  for (const view_config_t *a = o ? o->views : NULL; a; a = a->next)
    for (const view_config_t *b = n->views; b; b = b->next)
      if (a->name && b->name && strcasecmp(a->name, b->name) == 0 && a->database_none != b->database_none) return true;
  return false;
}

/* O-09: 起動時にだけ使う設定 (docs/karidns.md "General syntax") が変わっていれば名前を並べる */
STATIC_TEST void collect_restart_only_changes(const server_config_t *o, const server_config_t *n, char *buf, size_t sz) {
  if (o->port != n->port) append_list_item(buf, sz, "port");
  bool addrs_differ = o->bind_address_count != n->bind_address_count;
  for (int i = 0; !addrs_differ && i < n->bind_address_count; i++)
    addrs_differ = str_differs(o->bind_addresses[i], n->bind_addresses[i]);
  if (addrs_differ) append_list_item(buf, sz, n->bind_address_count > 0 ? "bind-address" : "listen-on");   /* (the name the new file uses) */
  /* listen-on / listen-on-v6 (and the union with bind-address): the sockets are opened once, so a different set of addresses or ports
   * is a restart.  blackhole is a plain list the workers read from the snapshot, so it is applied by the reload. */
  bool listen_differs = o->listen_count != n->listen_count;
  for (int i = 0; !listen_differs && i < n->listen_count; i++)
    listen_differs = o->listen[i].family != n->listen[i].family || o->listen[i].port != n->listen[i].port ||
                     memcmp(o->listen[i].addr, n->listen[i].addr, 16) != 0;
  if (listen_differs && !strstr(buf, "port") && !strstr(buf, "bind-address")) append_list_item(buf, sz, "listen-on");
  /* notify-source / transfer-source / primaries source: the Router pre-binds its NOTIFY sockets and the connect broker learns the transfer
   * sources at start-up, so an address that was not in the configuration then needs a restart (until then the system chooses the source).
   * Compared with the start-up set, not with the previous reload, so that every reload keeps saying so. */
  for (int i = 0; i < n->xfr_source_count; i++) {
    const xfr_source_t *s = &n->xfr_sources[i];
    if ((s->notify && !config_xfr_source_allowed(s->family, s->addr, false)) || (s->xfer && !config_xfr_source_allowed(s->family, s->addr, true))) {
      syslog(LOG_WARNING, "[Config] %s: %s %s was not in the configuration when the server started; it is used after a restart (until then the "
                          "system chooses the source address)", s->loc[0] ? s->loc : "configuration", s->what, s->text);
      if (!strstr(buf, "source-address")) append_list_item(buf, sz, "source-address");
    }
  }
  /* 0.8 A3: karidns-tls gets its listeners at its start.  The certificates and everything else of a tls statement are taken by the reload (tls_reload_request()) */
  bool tls_differs = o->tls_listen_count != n->tls_listen_count;
  for (int i = 0; !tls_differs && i < n->tls_listen_count; i++)
    tls_differs = !listen_addr_same(&o->tls_listen[i].a, &n->tls_listen[i].a);
  if (tls_differs) append_list_item(buf, sz, "listen-on tls");
  /* the other karidns-tls: its descriptors are made at the start, so the first `tls` of a primary or a NOTIFY target needs one.  Compared with what runs, not with the reload before: every reload says so */
  bool tls_peers = false;
  (void)tls_peer_profiles(n, &tls_peers);
  if (tls_peers && !g_tls_cli.wanted) append_list_item(buf, sz, "the first tls of primaries / also-notify");
  if (cfg_tls_clients(o) != cfg_tls_clients(n)) append_list_item(buf, sz, "tls-clients");
  if (str_differs(cfg_tls_proxy_path(o), cfg_tls_proxy_path(n))) append_list_item(buf, sz, "tls-proxy-path");
  /* 0.8 B1: allow-from, permissions-ceiling and bulk-rate-limit are taken by the reload (ctrl_reload_say()) */
  const remote_control_config_t *const ro = &o->remote, *const rn = &n->remote;
  bool remote_differs = ro->present != rn->present || ro->listen_count != rn->listen_count;
  for (int i = 0; !remote_differs && i < rn->listen_count; i++) remote_differs = ro->listen[i].port != rn->listen[i].port || strcmp(ro->listen[i].text, rn->listen[i].text) != 0;
  if (remote_differs || str_differs(ro->user, rn->user) || str_differs(ro->tx_user, rn->tx_user) || str_differs(cfg_ctrl_state_dir(o), cfg_ctrl_state_dir(n)) ||
      str_differs(cfg_ctrl_socket(o), cfg_ctrl_socket(n)) || str_differs(cfg_ctrl_path(o), cfg_ctrl_path(n)) || str_differs(cfg_ctrl_tx_path(o), cfg_ctrl_tx_path(n)))
    append_list_item(buf, sz, "remote-control");
  if (str_differs(o->user, n->user)) append_list_item(buf, sz, "user");
  if (str_differs(o->group, n->group)) append_list_item(buf, sz, "group");
  if (str_differs(o->pid_file, n->pid_file)) append_list_item(buf, sz, "pid-file");
  if (n->directory_changed) append_list_item(buf, sz, "directory");
  if (o->udp_recvbuf_size != n->udp_recvbuf_size) append_list_item(buf, sz, udp_buf_name(n, false));
  if (o->udp_sndbuf_size != n->udp_sndbuf_size) append_list_item(buf, sz, udp_buf_name(n, true));
  if (cfg_tcp_rcvbuf(o) != cfg_tcp_rcvbuf(n)) append_list_item(buf, sz, tcp_buf_name(n, false));
  if (cfg_tcp_sndbuf(o) != cfg_tcp_sndbuf(n)) append_list_item(buf, sz, tcp_buf_name(n, true));
  if (o->response_cache_size != n->response_cache_size) append_list_item(buf, sz, "response-cache-size");
  if (o->router_threads != n->router_threads) append_list_item(buf, sz, "router-threads");
  if (o->worker_threads != n->worker_threads) append_list_item(buf, sz, "worker-threads");
  if (o->udp_receive != n->udp_receive) append_list_item(buf, sz, "udp-receive");
  if (o->restart_on_crash != n->restart_on_crash) append_list_item(buf, sz, "restart-on-crash");
  if (o->control.enabled != n->control.enabled || str_differs(o->control.socket_path, n->control.socket_path) ||
      o->control.has_allow_gid != n->control.has_allow_gid || (n->control.has_allow_gid && o->control.allow_gid != n->control.allow_gid))
    append_list_item(buf, sz, "control-channel socket / allow-group");
  if (o->dnstap.enabled != n->dnstap.enabled || str_differs(o->dnstap.socket_path, n->dnstap.socket_path))
    append_list_item(buf, sz, "dnstap socket");
  /* beta design 7.1: the loader is started once by the supervisor, so adding or removing the database block and
   * these options (driver, loader-user, loader-group, loader-path, loader-state-file) take effect only after a restart (everything else in the block reloads) */
  if (o->database.enabled != n->database.enabled) {
    append_list_item(buf, sz, "database block");
  } else if (o->database.enabled) {
    if (str_differs(o->database.driver, n->database.driver)) append_list_item(buf, sz, "database driver");
    if (str_differs(o->database.loader_user, n->database.loader_user)) append_list_item(buf, sz, "database loader-user");
    if (str_differs(o->database.loader_group, n->database.loader_group)) append_list_item(buf, sz, "database loader-group");
    if (str_differs(db_loader_path(o), db_loader_path(n))) append_list_item(buf, sz, "database loader-path");
    if (str_differs(o->database.loader_state_file, n->database.loader_state_file)) append_list_item(buf, sz, "database loader-state-file");
    if (str_differs(o->database.store_dir, n->database.store_dir) || o->database.store_none != n->database.store_none) append_list_item(buf, sz, "database store");
    if (o->database.store_mode != n->database.store_mode) append_list_item(buf, sz, "database store-mode");
    if (o->database.store_scrub_interval != n->database.store_scrub_interval) append_list_item(buf, sz, "database store-scrub-interval");
    if (o->database.store_segment_size != n->database.store_segment_size) append_list_item(buf, sz, "database store-segment-size");
    if (o->database.store_threads != n->database.store_threads) append_list_item(buf, sz, "database store-threads");
    if (o->database.store_max_zones != n->database.store_max_zones) append_list_item(buf, sz, "database store-max-zones");
    if (o->database.store_table_memory != n->database.store_table_memory) append_list_item(buf, sz, "database store-table-memory");
    if (o->database.store_hot_list != n->database.store_hot_list) append_list_item(buf, sz, "database store-hot-list");
    if (o->database.store_align != n->database.store_align) append_list_item(buf, sz, "database store-align");
  }
}

/* The readers of the configuration before (perform_config_reload_wait()).  An explicit reload (control channel, SIGHUP) waits for them as long as a
 * reader may stay in its section in normal operation: a worker that waits for a program zone's plugin (program-timeout) or for a forward zone's
 * forwarders (forward-timeout, one budget for all of them), plus a margin; at least RELOAD_WAIT_MIN_MS, at most RELOAD_WAIT_MAX_MS, which is also the
 * wait while a dynamic update is being done (a reader that
 * stays longer than that is not a normal one: the reload is postponed).  The control tick's retry of a postponed reload only tries
 * (RELOAD_RETRY_TRY_MS): it runs every second until the readers have left. */
#define RELOAD_WAIT_MIN_MS 1000
#define RELOAD_WAIT_MAX_MS 5000
#define RELOAD_WAIT_MARGIN_MS 500
#define RELOAD_RETRY_TRY_MS 100
STATIC_TEST int reload_readers_wait_ms(const server_config_t *cfg) {
  uint32_t longest = 0;
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next)
    for (const zone_config_t *z = v->zones; z; z = z->next) {
      if (!z->type) continue;
      uint32_t t = 0;
      if (dns_ascii_case_eq(z->type, "program")) t = zext(z)->program_timeout_ms > 0 ? zext(z)->program_timeout_ms : KARIDNS_ZONE_ASYNC_TIMEOUT_DEFAULT_MS;        /* (dns_plugin_sup.c) */
      else if (dns_ascii_case_eq(z->type, "forward")) t = zext(z)->forward_timeout_ms > 0 ? zext(z)->forward_timeout_ms : KARIDNS_ZONE_ASYNC_TIMEOUT_DEFAULT_MS;  /* (dispatch_forward_zone()) */
      if (t > longest) longest = t;
    }
  uint64_t ms = (uint64_t)longest + RELOAD_WAIT_MARGIN_MS;
  if (ms < RELOAD_WAIT_MIN_MS) ms = RELOAD_WAIT_MIN_MS;
  if (ms > RELOAD_WAIT_MAX_MS) ms = RELOAD_WAIT_MAX_MS;
  return (int)ms;
}

/* The readers an explicit reload waits for began under the configuration before the active one (the standby buffer, intact while it is not reaped):
 * the wait is sized from the larger of the two (a reload that removed a slow program zone still waits for its queries).
 * 0.8: a dynamic update that is being done is such a reader for as long as it builds its zone, pauses included (dns_long_work.h): seconds for some hundred thousand records.  Nobody knows how many
 * are left, so the wait is the longest there is; it ends when the update that began under that configuration ends, and those behind it are not waited for */
STATIC_TEST int reload_previous_readers_wait_ms(void) {
  update_queue_stats_t updates;
  update_queue_stats(&updates);
  if (updates.running) return RELOAD_WAIT_MAX_MS;
  const server_config_t *active = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
  int ms = reload_readers_wait_ms(active);
  if (g_config_db.standby_pending) {
    const server_config_t *standby = (active == &g_config_db.config_a) ? &g_config_db.config_b : &g_config_db.config_a;
    const int s = reload_readers_wait_ms(standby);
    if (s > ms) ms = s;
  }
  return ms;
}

static config_reload_result_t perform_config_reload_wait(bool skip_unchanged, int readers_wait_ms);
static bool notify_zone_again(const char *view, const char *zone);
STATIC_TEST config_reload_result_t perform_config_reload_ext(bool skip_unchanged) {
  return perform_config_reload_wait(skip_unchanged, reload_previous_readers_wait_ms());
}

/* rcu_writer_try_wait(), but a server that is to stop does not wait: this thread is the one that stops it (0.8: the wait can be RELOAD_WAIT_MAX_MS) */
static bool previous_readers_left(uint64_t retire_epoch, int wait_ms) {
  const int64_t end = dns_mono_ms() + wait_ms;
  for (int64_t left = wait_ms;; left = end - dns_mono_ms()) {
    if (rcu_writer_try_wait(retire_epoch, left < 50 ? (left > 0 ? (int)left : 0) : 50)) return true;
    if (left <= 50 || backend_is_to_stop()) return false;
  }
}

/* The new configuration comes into force with its zones (rebuild_zone_db_in_force()), under the lock of the registry */
static void config_in_force(server_config_t *config, bool published) {
  if (!published) {
    const server_config_t *const before = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
    db_store_views_change(before, config);      /* (before a query can see a view that is back) */
    /* 0.8 A3: the manager opens the certificates of the tls statements again.  Before the configuration is in force: from then on a client certificate counts only when it was checked with the ca-file
     * that this configuration names.  Not before the zones are read: karidns-tls would have the new statements long before the primaries and NOTIFY targets here do (dns_peer.c) */
    tls_ca_since(config, before, tls_reload_request());
    return;
  }
  g_config_db.retire_epoch = rcu_writer_publish(&g_config_db.active, config);
  g_config_db.standby_pending = true; /* 退いた設定 (旧 active) は猶予期間の後で config_standby_reap() が解放する */
  g_last_configured_time = time(NULL);
}

static config_reload_result_t perform_config_reload_wait(bool skip_unchanged, int readers_wait_ms) {
  config_reload_result_t res;
  memset(&res, 0, sizeof(res));
  char *config_str = read_entire_file(g_config_path, NULL, NULL);
  if (!config_str) {
    res.status = CONFIG_RELOAD_READ_ERROR;
    snprintf(res.detail, sizeof(res.detail), "cannot read %s", g_config_path ? g_config_path : "(no configuration file)");
    syslog(LOG_ERR, "[Config] (conf.reload.failed) Reload failed: %s; keeping the current configuration.", res.detail);
    return res;
  }
  server_config_t *active =
      atomic_load_explicit(&g_config_db.active, memory_order_acquire);
  server_config_t *standby = (active == &g_config_db.config_a)
                                 ? &g_config_db.config_b
                                 : &g_config_db.config_a;

  /* [H-2] 既存のリーダーが参照を終えるのを待機。
   * standby は前回の公開で退いた設定で、retire_epoch はその公開で得た値
   * (公開してから世代を進めるので、これ以下の世代のリーダーだけが standby を持ちうる)。
   * 設定の writer は制御スレッドだけで、ワーカー以外のスレッドも設定は
   * 読み取り区間の中で読むので、この待機の後は standby を解放してよい。
   * The configuration is double-buffered (config_a / config_b): the new one is parsed into the struct that a reader of the generation before
   * may still hold, so this check guards that reuse and stays.  0.7: an explicit reload waits readers_wait_ms (reload_readers_wait_ms(): the
   * readers of normal operation), the tick's retry a short try; a reader that stays longer makes the reload "postponed" (run_config_reload()
   * writes the log lines and remembers what the reload is to do). */
  if (!previous_readers_left(g_config_db.retire_epoch, readers_wait_ms)) {
    res.status = CONFIG_RELOAD_POSTPONED;
    snprintf(res.detail, sizeof(res.detail), "readers of the previous configuration are still active");
    free(config_str);
    return res;
  }
  config_standby_reap(false); /* 周期処理がまだ解放していなければここで (待ったので必ず解放できる) */

  free_server_config_fields(standby);
  klog_hold_begin(klog_category_for_message);   /* 0.7.1: its messages are written once, where its own `logging` says (below), or the one in use when it is refused */
  if (parse_named_conf_ext(config_str, g_config_path, standby) != 0) {
    res.status = CONFIG_RELOAD_PARSE_ERROR;
    snprintf(res.detail, sizeof(res.detail), "configuration error in %s (see syslog)", g_config_path);
    kdns_logc(LOGC_GENERAL, LOG_ERR, "[Config] (conf.reload.failed) Failed to reload configuration: parse error.");
    klog_hold_end(true);
    free(config_str);
    return res;
  }
  free(config_str);
  logev_post(LOGC_GENERAL, 2, NULL, 0, "[Config] %s: %s parsed; the readers of the configuration before have finished", skip_unchanged ? "reconfig" : "reload",
             g_config_path ? g_config_path : "");
  if (g_cli_port_override > 0) {
    standby->port = g_cli_port_override;
  }
  if (geteuid() == 0 && !standby->user) {
    syslog(LOG_ERR,
           "[Config] (conf.reload.failed) Reload rejected: running as root but new configuration has no 'user' directive in options{}.");
    klog_hold_end(true);
    free_server_config_fields(standby);
    res.status = CONFIG_RELOAD_REJECTED;
    snprintf(res.detail, sizeof(res.detail), "running as root but the configuration has no 'user' in options{}");
    return res;
  }
  /* P4 is not checked here: the Backend runs in capability mode and cannot resolve names (getpwnam() would open the user
   * database and trap).  user / group and loader-user / loader-group take effect only after a restart (the identities are
   * resolved then); the start refuses a root one (resolve_run_identity(), validate_program_zone_users()) and karicheck conf
   * shows it before.  The program-user of a program zone is resolved by the manager at every start of its plugin
   * (dns_plugin_sup.c), which refuses a root one too. */
  /* The new logging runtime (channels, files, the table of categories) is built before the configuration is published, so a file that
   * cannot be opened rejects the reload.  A file in a directory that was not opened before the sandbox cannot be opened by anyone now:
   * the logging in use stays as it is and a restart brings the new one (not a failure of the reload). */
  logrt_status_t log_status;
  log_runtime_t *new_rt = log_runtime_build(&standby->logging, true, &log_status);
  if (!new_rt && log_status != LOGRT_RESTART) {
    syslog(LOG_ERR, "[Config] (conf.reload.failed) Reload rejected: one or more log files could not be opened; "
                    "keeping the current configuration.");
    klog_hold_end(true);
    free_server_config_fields(standby);
    res.status = CONFIG_RELOAD_REJECTED;
    snprintf(res.detail, sizeof(res.detail), "one or more log files could not be opened");
    return res;
  }
  if (active) collect_restart_only_changes(active, standby, res.restart_needed, sizeof(res.restart_needed));
  const bool none_changed = database_none_changed(active, standby);
  if (!new_rt || !log_runtime_install(new_rt)) {
    if (new_rt) log_runtime_free(new_rt);
    append_list_item(res.restart_needed, sizeof(res.restart_needed), "logging (a log file in a directory not opened at start-up)");
  } else {
    auxlog_changed();   /* 0.7 M2: the manager, the routers and the broker take the new channels */
  }
  klog_hold_end(true);
  /* 応答キャッシュの鍵に入る: 設定が変われば以前の応答 (minimal-responses 等に依存) は引かれない */
  standby->generation = (active ? active->generation : 0) + 1;
  const bool rules_change = !active || active->text_hash != standby->text_hash;
  standby->rules_gen = (active ? active->rules_gen : 0) + rules_change;
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Config] %s: configuration generation %llu; logging %s; the zones are rebuilt now (%s)",
             skip_unchanged ? "reconfig" : "reload", (unsigned long long)standby->generation,
             strstr(res.restart_needed, "logging") ? "unchanged until a restart" : "taken from the new configuration",
             skip_unchanged ? "zone files whose mtime and size are unchanged are not read" : "every zone file is read");
  struct timespec rz0, rz1;
  clock_gettime(CLOCK_MONOTONIC, &rz0);
  res.zones_failed = rebuild_zone_db_in_force(standby, skip_unchanged, res.detail, sizeof(res.detail), config_in_force, rules_change);
  if (res.zones_failed < 0) {
    /* nothing was published: the zones and the rules are those of before, and so is the logging */
    log_status = LOGRT_RESTART;
    new_rt = active ? log_runtime_build(&active->logging, true, &log_status) : NULL;
    if (new_rt && log_runtime_install(new_rt)) auxlog_changed();
    else if (new_rt) log_runtime_free(new_rt);
    free_server_config_fields(standby);
    res.zones_failed = 0;
    res.status = CONFIG_RELOAD_REJECTED;
    snprintf(res.detail, sizeof(res.detail), "out of memory building the zones");
    return res;
  }
  // dnstap の接続先は起動時のみだが、出力するメッセージ種別はリロードで反映できる
  if (standby->dnstap.enabled) {
    dnstap_set_message_types(standby->dnstap.log_auth_query, standby->dnstap.log_auth_response);
  }
  if (none_changed) atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);      /* (the next tick looks at the members of the catalogs again) */
  clock_gettime(CLOCK_MONOTONIC, &rz1);
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Config] %s: zones rebuilt in %lld ms, %d failed to load", skip_unchanged ? "reconfig" : "reload",
             (long long)((rz1.tv_sec - rz0.tv_sec) * 1000 + (rz1.tv_nsec - rz0.tv_nsec) / 1000000), res.zones_failed);
  /* beta design 4.5: the loader gets a CONFIG with the new generation.  After the snapshot: the ingest thread answers it
   * with a walk of the registry (reeval_settings()) under the rebuild lock, which the rebuild would otherwise wait for. */
  db_ingest_config_changed();
  notify_tcp_reload();
  if (res.zones_failed > 0) {
    res.status = CONFIG_RELOAD_ZONE_ERRORS;
  }
  /* 0.6.2: the plugins follow the new configuration (the manager starts and stops them, dns_plugin_sup.c): a new program zone gets one,
   * a changed fingerprint a new one (the old one answers until the new one is up), a removed zone's plugin is stopped, an unchanged one is
   * left alone and gets the RELOAD line with program-reload-line yes */
  plug_backend_reconfigure(standby);
  ctrl_reload_say();        /* 0.8 B1: the manager reads allow-from and the limits of remote-control again */
  ctrl_wire_ceiling(&g_ctrl_wire, remote_ceiling(standby));      /* (here at once, whatever karidns-ctrl knows) */
  if (res.restart_needed[0])
    syslog(LOG_WARNING, "[Config] (conf.reload.restart-needed) Reload: changed settings take effect only after a restart: %s", res.restart_needed);
  if (res.status == CONFIG_RELOAD_ZONE_ERRORS)
    syslog(LOG_ERR, "[Config] (zone.load.failed) Configuration reloaded, but %d zone(s) failed to load: %s",
           res.zones_failed, res.detail);
  else
    syslog(LOG_NOTICE, "Configuration and zones reloaded successfully.");
  return res;
}

/* O-10: 延期したリロード。制御スレッドだけが読み書きする */
static bool g_reload_pending = false;
static bool g_reload_pending_full = false; /* 延期したものに全ゾーンの再読み込みが含まれる */

_Atomic uint64_t g_reload_failures_total = 0;   /* karictl stats, alerts reload-failures-above: reloads that failed or left zones unloaded (the control thread writes it) */

static bool g_reload_pending_db = false;   /* the postponed reload includes a full control-channel reload: ask the loader after it (B6a) */
static _Atomic int64_t g_reload_pending_logged;   /* when the postponement or its last reminder was logged (time(NULL)) */

/* A reload, and what follows it when it is applied.  ask_db (a full control-channel `reload`): the database loader is asked to compare its sources
 * with the zones served (B6a, design 5.2); *db_rid (may be NULL) gets the request id, 0 = none.  retry: the control tick's retry of a postponed
 * reload (a short try for the readers); otherwise an explicit one (the readers of normal operation are waited for; only the short try when a reload
 * is already postponed: the new one is merged into it).  A postponed reload is
 * remembered with what it was to do (full, the database request) and applied by the tick; the postponement is logged once, a reminder at
 * most once a minute, the outcome once. */
bool g_db_reload_force;            /* 0.7 WP7b: the full reload that is being run (or postponed) is `reload -force`: control thread only */
config_reload_result_t run_config_reload(bool skip_unchanged, bool ask_db, bool retry, uint64_t *db_rid) {
  if (db_rid) *db_rid = 0;
  bool full = !skip_unchanged || g_reload_pending_full;
  ask_db = ask_db || g_reload_pending_db;
  const bool was_pending = g_reload_pending;
  /* a reload while one is postponed is merged into it (full, the database request): only the short try, so that n commands do not stack n waits
   * on the control thread; the answer is "postponed" again unless the readers have left */
  repl_pub_reload(true);
  repl_sub_reload(true);
  config_reload_result_t r = perform_config_reload_wait(!full, retry || was_pending ? RELOAD_RETRY_TRY_MS : reload_previous_readers_wait_ms());
  repl_pub_reload(false);
  repl_pub_config();
  repl_sub_reload(false);
  repl_sub_config();
  if (r.status == CONFIG_RELOAD_READ_ERROR || r.status == CONFIG_RELOAD_PARSE_ERROR || r.status == CONFIG_RELOAD_REJECTED ||
      r.status == CONFIG_RELOAD_ZONE_ERRORS)
    atomic_fetch_add_explicit(&g_reload_failures_total, 1, memory_order_relaxed);
  if (r.status == CONFIG_RELOAD_POSTPONED) {
    const time_t now_s = time(NULL);
    if (!was_pending) {
      syslog(LOG_WARNING, "[Config] Reload postponed: readers of the previous configuration are still active; the server applies it when they have left");
      g_reload_pending_logged = now_s;
    } else if (dns_said_once_per(&g_reload_pending_logged, now_s, 60)) {
      syslog(LOG_NOTICE, "[Config] The postponed reload still waits for readers of the previous configuration");
    }
    g_reload_pending = true;
    g_reload_pending_full = full;
    g_reload_pending_db = ask_db;
    return r;
  }
  if (was_pending)
    syslog(r.status == CONFIG_RELOAD_OK ? LOG_NOTICE : LOG_WARNING, "[Config] The postponed reload was %s", r.status == CONFIG_RELOAD_OK ? "applied"
           : r.status == CONFIG_RELOAD_ZONE_ERRORS ? "applied, with zones that failed to load" : "not applied (see the lines above)");
  g_reload_pending = false;
  g_reload_pending_full = false;
  g_reload_pending_db = false;
  const bool force = g_db_reload_force;
  g_db_reload_force = false;
  if (ask_db && (r.status == CONFIG_RELOAD_OK || r.status == CONFIG_RELOAD_ZONE_ERRORS) && db_ingest_enabled()) {
    const uint64_t rid = db_ingest_reload(true, NULL, NULL, force);
    if (db_rid) *db_rid = rid;
  }
  return r;
}



/* ---- 0.7 M2: the debug level and the logging runtime in the other processes of the server ----
 * The Backend owns both (karictl trace / notrace / reload are commands of its control channel).  After a change the control thread sends the
 * KLS1 record (dns_log_state.h) to the manager (the pipe of the plugin requests), to every Frontend router (the IPC pair of worker 0) and to the
 * connect broker (its request stream): descriptors each of them has had since the start; nothing is opened (Rule 2).  A datagram that does not
 * go at once (a full queue) stays owed and the control thread's one-second timer sends it again (auxlog_push()): a router that is slow to read
 * never holds the control thread.  The manager keeps the level for the processes it starts later (karidns-dbloader --debug): it is the
 * authoritative copy for them because it outlives them.  The Backend, the routers and the broker are never started again on their own (when
 * one ends, the manager ends the server), so they need no copy elsewhere; the loader gets the level from the Backend as well (KDB1 DEBUG,
 * dns_db_ingest.c), so that a loader started just before a change does not miss it. */
#define AUXLOG_MANAGER 0x1u
#define AUXLOG_BROKER 0x2u
#define AUXLOG_ROUTER(r) (0x4u << (r))
STATIC_TEST bool g_auxlog_ready;          /* set in the Backend after the fork (the unit tests set it themselves) */
STATIC_TEST uint32_t g_auxlog_owed;       /* control thread only */
static bool g_auxlog_spec_warned;

STATIC_TEST bool auxlog_send_router(int r, const uint8_t *rec, size_t n) {
  udp_ipc_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.sock_fd_idx = UDP_IPC_LOGSTATE;
  hdr.payload_len = (uint16_t)n;
  struct iovec iov[2] = { { &hdr, sizeof(hdr) }, { (void *)(uintptr_t)rec, n } };
  struct msghdr mh;
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  return sendmsg(g_ipc_fds[r][0][1], &mh, MSG_NOSIGNAL) == (ssize_t)(sizeof(hdr) + n);      /* (no MSG_DONTWAIT: worker 0 sends on it too, ipc_send_frames()) */
}

/* The most bytes of a record: the routers get it as one unix datagram, and the kernel refuses a datagram above net.local.dgram.maxdgram
 * whatever the buffers are (EMSGSIZE; 8192 on FreeBSD 15.1, below KLS_MAX).  g_ipc_pack_max is that sysctl, read by setup_ipc_tables() before the fork (the
 * Backend cannot read it in capability mode); a router's datagram has the udp_ipc_t header in front.  A larger record would stay owed for ever and be sent
 * again every second: it goes as the level alone instead (klog_state_encode(), the WARNING below). */
STATIC_TEST size_t auxlog_rec_cap(void) {
  const size_t c = g_ipc_pack_max > sizeof(udp_ipc_t) ? g_ipc_pack_max - sizeof(udp_ipc_t) : 0;
  return c < KLS_MAX ? c : KLS_MAX;
}

/* a send that failed: EMSGSIZE never goes (net.local.dgram.maxdgram was lowered since the start), so it is not owed any more; anything else (a full queue) is
 * sent again by the timer */
static bool auxlog_gave_up(const char *who, int err) {
  if (err != EMSGSIZE) return false;
  syslog(LOG_WARNING, "[Logging] The debug level and the logging configuration do not fit one datagram to the %s (net.local.dgram.maxdgram is smaller than "
                      "at the start); it keeps what it has", who);
  return true;
}

STATIC_TEST void auxlog_push(void) {
  if (!g_auxlog_ready || g_auxlog_owed == 0) return;
  static uint8_t rec[KLS_MAX];
  bool dropped = false;
  const size_t cap = auxlog_rec_cap();
  size_t n = klog_state_encode(rec, cap, &dropped);
  if (n == 0) return;
  if (dropped && !g_auxlog_spec_warned) {
    g_auxlog_spec_warned = true;
    syslog(LOG_WARNING, "[Logging] The logging configuration does not fit the record for the manager, the routers and the broker (more than %zu "
                        "bytes: one datagram of net.local.dgram.maxdgram, or a file path longer than %d bytes); they follow the debug level but keep the "
                        "channels of the start-up",
           cap, KLS_PATH_MAX);
  }
  if (g_auxlog_owed & AUXLOG_MANAGER) {
    /* (a record is up to 66 cells of the pipe: the manager is given a moment to read; one that is stopped holds the control thread no longer than that, once a second) */
    if (g_plug_req_fd < 0 || plug_backend_write(rec, n, 20) || errno == EPIPE)
      g_auxlog_owed &= ~AUXLOG_MANAGER;
  }
  for (int r = 0; r < g_num_frontend_routers && r < MAX_FRONTEND_ROUTERS; r++)
    if ((g_auxlog_owed & AUXLOG_ROUTER(r)) && (g_num_workers <= 0 || auxlog_send_router(r, rec, n) || auxlog_gave_up("router", errno)))
      g_auxlog_owed &= ~AUXLOG_ROUTER(r);
  if (g_auxlog_owed & AUXLOG_BROKER) {
    if (!broker_send_logstate(rec, n) && g_broker_sock >= 0)
      syslog(LOG_WARNING, "[Logging] The connect broker did not take the debug level and the logging configuration");
    g_auxlog_owed &= ~AUXLOG_BROKER;      /* (a stream: it went, or the conversation with the broker is over) */
  }
}

/* the level or the runtime changed: every other process is owed the record */
STATIC_TEST void auxlog_changed(void) {
  g_auxlog_owed = AUXLOG_MANAGER | AUXLOG_BROKER;
  for (int r = 0; r < g_num_frontend_routers && r < MAX_FRONTEND_ROUTERS; r++) g_auxlog_owed |= AUXLOG_ROUTER(r);
  auxlog_push();
}

/* karictl trace [<level>] / notrace (rndc trace / notrace; BIND 9.20.4 bin/named/server.c named_server_setdebuglevel(): no level = one more, up to
 * 99; a level that is not a number from 0 to 99 is refused; then "debug level is now %u" in category general).  `extra` is a word after the level.
 * Changing the level opens and allocates nothing (dns_log.c klog_set_debug_level()).  Returns the length of the reply written to `reply`. */
STATIC_TEST int ctrl_trace_command(const char *cmd, const char *arg, const char *extra, char *reply, size_t n) {
  int lvl = 0;
  int r;
  if (n == 0) return 0;
  if (strcmp(cmd, "notrace") == 0 && arg) {
    r = snprintf(reply, n, "ERROR notrace takes no argument\n");
  } else if (strcmp(cmd, "notrace") != 0 && extra) {
    r = snprintf(reply, n, "ERROR trace takes one argument at most: the debug level (0-%d)\n", KLOG_DEBUG_LEVEL_MAX);
  } else if (strcmp(cmd, "notrace") != 0 && arg && !klog_parse_debug_level(arg, &lvl)) {
    r = snprintf(reply, n, "ERROR trace: the debug level must be a number from 0 to %d\n", KLOG_DEBUG_LEVEL_MAX);
  } else {
    if (strcmp(cmd, "notrace") == 0) lvl = 0;
    else if (!arg) lvl = klog_debug_level() < KLOG_DEBUG_LEVEL_MAX ? klog_debug_level() + 1 : KLOG_DEBUG_LEVEL_MAX;
    klog_set_debug_level(lvl);
    syslog(LOG_NOTICE, "[Control] debug level is now %d", lvl);
    r = snprintf(reply, n, "OK debug level is now %d\n", lvl);
  }
  return r < 0 ? 0 : (size_t)r < n ? r : (int)n - 1;
}

/* 0.8 A3: what became of the certificates (karidns-tls loads them after the reload): waited for by `karictl reload` / `reconfig`, not by SIGHUP */
#define RELOAD_TLS_WAIT_MS 3000
void reload_wait_tls(config_reload_result_t *r) {
  if (r->status == CONFIG_RELOAD_OK || r->status == CONFIG_RELOAD_ZONE_ERRORS) r->tls_refused = tls_reload_wait(RELOAD_TLS_WAIT_MS);
}

/* D-13: reload / reconfig の応答。失敗は "ERROR ..." にして karictl が終了コード 3 を返せるようにする */
STATIC_TEST int format_reload_reply(const config_reload_result_t *r, const char *ok_text, char *buf, size_t sz) {
  char note[sizeof(r->restart_needed) + 220] = "";
  if (r->restart_needed[0])
    snprintf(note, sizeof(note), " (restart needed for: %s)", r->restart_needed);
  if (r->tls_refused < 0)
    snprintf(note + strlen(note), sizeof(note) - strlen(note), " (DNS over TLS: %s; see the log and karictl tlsstats)",
             r->tls_refused == -2 ? "karidns-tls is not running, the certificates are loaded at its next start" : "karidns-tls has not loaded the certificates yet");
  int n;
  switch (r->status) {
  case CONFIG_RELOAD_OK:
    if (r->tls_refused > 0) {
      n = snprintf(buf, sz, "ERROR configuration applied, but the certificate, key or settings of %d tls statement(s) were refused; those in use stay, the log has the reason%s\n", r->tls_refused, note);
      break;
    }
    n = snprintf(buf, sz, "%s%s\n", ok_text, note);
    break;
  case CONFIG_RELOAD_ZONE_ERRORS:
    if (r->tls_refused > 0) snprintf(note + strlen(note), sizeof(note) - strlen(note), " (and the certificate, key or settings of %d tls statement(s) were refused)", r->tls_refused);
    n = snprintf(buf, sz, "ERROR configuration applied, but %d zone(s) failed to load: %s%s\n", r->zones_failed,
                 r->detail, note);
    break;
  case CONFIG_RELOAD_POSTPONED:
    n = snprintf(buf, sz, "ERROR reload postponed: %s; it is retried automatically\n", r->detail);
    break;
  default:
    n = snprintf(buf, sz, "ERROR configuration not applied: %s\n", r->detail);
    break;
  }
  if (n < 0) n = 0;
  if ((size_t)n >= sz) {
    n = (int)sz - 1;
    buf[n - 1] = '\n';
  }
  return n;
}

const char *find_configured_domain(const char *arg, char *out_buf, size_t out_size) {
  if (!out_buf || out_size == 0) return arg;
  /* karictl の引数も設定のゾーン名と同じ正規形 (dns_wire.h) にしてから比べる
   * ("sp\032ace.test" と "c\(p.test" などのエスケープの書き方の違いを吸収する)。 */
  char norm[DNS_NAME_TEXT_SIZE];
  if (dns_name_normalize(arg, norm, sizeof(norm)) != (size_t)-1) arg = norm;
  snprintf(out_buf, out_size, "%s", arg);
  server_config_t *active = acquire_config_snapshot();
  if (!active) return out_buf;
  const zone_config_t *zcfg = config_find_zone_any_view(active, arg);
  if (zcfg) snprintf(out_buf, out_size, "%s", zcfg->domain);
  release_config_snapshot(active);
  return out_buf;
}

/* The whole reply to a control client.  The client's descriptor is non-blocking: a plain send() takes what fits the socket buffer (net.local.stream.sendspace,
 * 64 KiB by default) and the rest of a long reply (karictl observatory: 664 bytes a zone) was lost, which desynchronised the stream the client reads.
 * Wait for the client to read (poll), but not for ever: a client that does not read for CTL_SEND_WAIT_MS is dropped by the caller (false), and so is
 * one that reads a byte at a time: the whole reply has CTL_REPLY_MS (a reply made of several calls shares one deadline, ctl_send_until()). */
#define CTL_SEND_WAIT_MS 3000
bool ctl_send_until(int fd, const void *buf, size_t len, int64_t deadline_ms) {
  const uint8_t *p = buf;
  size_t sent = 0;
  while (sent < len) {
    ssize_t n = send(fd, p + sent, len - sent, 0);
    if (n > 0) {
      sent += (size_t)n;
      if (sent < len && dns_mono_ms() >= deadline_ms) return false;
      continue;
    }
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int64_t left = deadline_ms - dns_mono_ms();
      if (left <= 0) return false;
      struct pollfd pfd = {.fd = fd, .events = POLLOUT};
      int pr = poll(&pfd, 1, left < CTL_SEND_WAIT_MS ? (int)left : CTL_SEND_WAIT_MS);
      if (pr > 0 || (pr < 0 && errno == EINTR)) continue;
    }
    return false;
  }
  return true;
}

bool ctl_send_all(int fd, const void *buf, size_t len) {
  return ctl_send_until(fd, buf, len, dns_mono_ms() + CTL_REPLY_MS);
}

/* B6a: an answer of the database loader for a parked `reload <zone>` client (control thread) */
static void control_db_results(void) {
  db_reload_result_t r;
  while (db_ingest_reload_result(&r)) {
    ctrl_client_t *c = g_ctrl_clients;
    while (c && !(c->state == CTRL_STATE_PARKED && c->req_id == r.id)) c = c->next;
    if (!c) {
      (void)ctrl_remote_result(&r);      /* (neither: the client left or timed out, nothing to do) */
      continue;
    }
    char reply[sizeof(r.text) + 16];
    const char *const own = ctrl_member_answer(&r, c->park_member);
    int n = own ? snprintf(reply, sizeof(reply), "%s", own) : snprintf(reply, sizeof(reply), "%s %s\n", r.ok ? "OK" : "ERROR", r.text);
    (void)ctl_send_all(c->fd, reply, snprintf_len(n, sizeof(reply)));
    syslog(LOG_NOTICE, "[Control] reload of a database zone answered: %s", r.text);
    c->state = CTRL_STATE_CMD_WAIT; /* it is no longer waiting: free_ctrl_client() must not cancel the finished request */
    g_ctrl_parked--;
    free_ctrl_client(c->fd);
  }
}

/* A NOTIFY of the zone that waits is made again, for its one target (notify_again()).  From the zone in memory, its apex, or its settings alone: they say everything about a target of also-notify, and one that is a
 * name server stays what it was.  Nothing is brought into memory for it and no place in a table is asked for: what waits for such a place can be the reason that the table has none (notify_room()).
 * false: the zone cannot be looked at now, for a moment */
static bool notify_zone_again(const char *view, const char *zone) {
  bool done = true;                                       /* (the view serves no such zone any more: nothing is to be sent) */
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  view_snapshot_t *v = snap ? snapshot_find_view(snap, view) : NULL;
  zref_t zr;
  if (v && zref_find_exact(v, zone, &zr)) {
    const zdir_apex_t *ap = zr.el ? atomic_load_explicit(&((zdir_elem_t *)zr.el)->apex, memory_order_acquire) : NULL;
    if (zr.entry) send_notify_to_all(zr.entry);
    else if (ap && ap->serial == zdir_serial(zr.el)) notify_send_nonresident(zr.el, v->name);
    else if (zr.busy) done = false;
    else {
      bool known;
      zone_ext_shared_t *const sh = zref_settings(&zr, &known);
      if (known) (void)notify_from_apex(v->name, zone, NULL, sh);      /* (else nothing of the zone but its name is here any more: when its data comes it is notified as one that has changed) */
    }
  }
  if (snap) release_zone_snapshot(snap);
  rcu_aux_read_unlock();
  return done;
}

/* D1a step 7 (design 7): the zones the ingest thread queued for a NOTIFY (dbreg_notify_pop()): a zone whose serial changed while its data is out of memory (the
 * apex of the new summary is here), or whose data came into memory with another serial.  The zone is looked up in the current snapshot; one that is in memory is
 * sent from its entry, as a reload does, one that is not from its apex (notify_send_nonresident()).  At most 256 a tick; the NOTIFY rate decides the pace after
 * that.  The control thread, which owns the table of NOTIFYs awaiting an answer.  false: the view serves no such zone (nothing was sent; karictl notify says so). */
STATIC_TEST bool notify_zone_by_name(const char *view, const char *zone) {
  bool found = false;
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  if (snap) {
    view_snapshot_t *v = snapshot_find_view(snap, view);
    zref_t zr;
    found = v && zref_find_exact(v, zone, &zr);
    zone_db_entry_t *e = found ? zr.entry : NULL;
    if (e) {
      send_notify_to_all(e);                              /* (it ends or renews the wait of the zone itself) */
    } else if (found && zr.el) {
      notify_send_nonresident(zr.el, v->name);
    } else if (found && (zr.zid != ZREF_NOZID || zr.busy)) {
      /* 0.7 L4: a zone of the store that is not in memory: it was detached between the moment its NOTIFY was queued and now (the queue's tail had moved on already), or this is the second look
       * of a NOTIFY that waits.  It is asked for in the background and the NOTIFY is made again a little later; a zone that cannot be brought in after a few tries loses its NOTIFY with a line in the log
       * (the secondaries find the change at their next refresh) */
      const char *hv = zr.hview ? zr.hview : v->name;
      if (!zr.busy && zr.zstate == ZREF_ST_ABSENT && g_query_bg_attach) g_query_bg_attach(hv, zref_name(&zr));
      else if (!zr.busy && zr.zstate == ZREF_ST_KNOWN && g_query_bg_fetch) g_query_bg_fetch(hv, zref_name(&zr));
      if (!notify_wait_add(view, zone))
        syslog(LOG_WARNING, "[Notify] zone '%s' (view '%s'): no NOTIFY is sent: the zone is not in memory and could not be brought in (the secondaries find the change at their next refresh)", zone, view);
    } else {
      found = false;
      notify_wait_drop(view, zone);                       /* (the zone is gone) */
    }
    release_zone_snapshot(snap);
  } else {
    notify_wait_drop(view, zone);
  }
  rcu_aux_read_unlock();
  return found;
}

/* The control thread's tick for a zone: a manual NOTIFY (karictl notify) that was asked for.  notify-delay (BIND 9.20 ARM): the delay between two sets of NOTIFY messages for a
 * zone; a request inside it waits.  The request is a mark of the entry until the NOTIFYs are sent: memory-limit may take the zone out of memory at any moment and then has the mark (dbreg_notify_claim(): one of
 * the two gets it).  The time is set by the send itself (notify_send_zone()): a zone that has nobody to tell does not wait.  request: the zone comes out of a queue. */
#ifdef KARIDNS_UNIT_TEST
void (*ctl_test_notify_tick_hook)(void);                /* after the look at the mark, before what is done about it */
#endif
/* The zones whose mark was seen while there was no room to send (notify_room()): looked at again as soon as there is, in their order.  A walk of every zone finds the marks too, but only once a second (it is long
 * with many zones), and what it could send then was the limit instead of notify-rate: 44 zones a second over TCP or TLS.  Only names, and the mark stays: a zone that is gone, or was notified meanwhile, is passed
 * over.  The control thread only */
#define NOTIFY_MARKED_MAX 32768
typedef struct notify_marked { struct notify_marked *next; const char *zone; char view[]; } notify_marked_t;      /* view, NUL, zone, NUL */
static notify_marked_t *g_marked, **g_marked_end = &g_marked;
static int g_nmarked;
static void notify_marked_drop(void) {
  notify_marked_t *const m = g_marked;
  if (!(g_marked = m->next)) g_marked_end = &g_marked;
  g_nmarked--;
  free(m);
}
/* false: too many, or no memory: the next walk finds it */
static bool notify_marked_add(const zone_db_entry_t *entry) {
  const char *const view = zone_vname(entry);
  const size_t nv = strlen(view) + 1, nz = strlen(entry->domain) + 1;
  notify_marked_t *const m = g_nmarked < NOTIFY_MARKED_MAX ? malloc(sizeof(*m) + nv + nz) : NULL;
  if (!m) return false;
  memcpy(m->view, view, nv);
  m->zone = memcpy(m->view + nv, entry->domain, nz);
  m->next = NULL;
  *g_marked_end = m;
  g_marked_end = &m->next;
  g_nmarked++;
  return true;
}

/* karictl notify: the NOTIFYs of the zone in memory go before all that wait for their turn.  false: notify-delay is not over, they go when it is */
bool notify_entry_first(zone_db_entry_t *entry) {
  const dbreg_notify_claim_t c = dbreg_notify_claim(entry, time(NULL), true);
  if (c == DBREG_NOTIFY_WAIT) {
    if (!(entry->source == ZONE_SRC_DB && dbreg_notify_later(entry, zone_vname(entry), entry->domain))) atomic_store_explicit(&g_zone_notify_delayed, true, memory_order_release);
    return false;
  }
  syslog(LOG_INFO, "[Control] Executing manual NOTIFY for %s", entry->domain);
  send_notify_to_all(entry);
  return true;
}
static void notify_entry(zone_db_entry_t *entry, time_t now, bool request) {
  const bool room = notify_room(now);
  if (!room && entry->source == ZONE_SRC_DB && dbreg_notify_later(entry, zone_vname(entry), entry->domain)) return;      /* (the table has it, not the mark: no walk of every zone in each tick until there is room) */
  if (!room) {
    if (request) atomic_store_explicit(&entry->notify_now, true, memory_order_release);
    if (!notify_marked_add(entry)) atomic_store_explicit(&g_zone_notify_delayed, true, memory_order_release);
    return;
  }
  const dbreg_notify_claim_t c = dbreg_notify_claim(entry, now, request);
  if (c == DBREG_NOTIFY_WAIT && !(entry->source == ZONE_SRC_DB && dbreg_notify_later(entry, zone_vname(entry), entry->domain))) atomic_store_explicit(&g_zone_notify_delayed, true, memory_order_release);
  if (c != DBREG_NOTIFY_SEND) return;
  syslog(LOG_INFO, "[Control] Executing manual NOTIFY for %s", entry->domain);
  send_notify_to_all(entry);
}
STATIC_TEST void tick_manual_notify(zone_db_entry_t *entry, time_t now) {
  if (!atomic_load_explicit(&entry->notify_now, memory_order_acquire)) return;
#ifdef KARIDNS_UNIT_TEST
  if (ctl_test_notify_tick_hook) ctl_test_notify_tick_hook();
#endif
  notify_entry(entry, now, false);
}

/* the NOTIFYs of a zone that is not in memory, from an apex (NULL: none) and settings that no element of a directory has (a read section is open) */
bool notify_from_apex(const char *view, const char *zone, zdir_apex_t *ap, zone_ext_shared_t *sh) {
  union { zdir_elem_t z; uint8_t room[sizeof(zdir_elem_t) + 256]; } u;
  memset(&u, 0, sizeof(u));
  snprintf(u.z.name, sizeof(u.room) - offsetof(zdir_elem_t, name), "%s", zone);
  atomic_store_explicit(&u.z.serial, ap ? ap->serial : 0, memory_order_relaxed);
  atomic_store_explicit(&u.z.sh, sh, memory_order_relaxed);
  atomic_store_explicit(&u.z.apex, ap, memory_order_relaxed);
  notify_send_nonresident(&u.z, view);
  return true;
}
/* The NOTIFY of a zone that comes out of a queue.  In memory: as a request that its entry has, with notify-delay (and what the table of the zones out of memory knew of it).  Not in memory: from the apex its element
 * has (`store none`), when it is that of the version; else from the apex and the settings that went with the NOTIFY (ap, sh: dbreg_notify_due()), which nothing has to be read for.  Without one the zone is brought
 * in (notify_zone_by_name()).  false: no room to send, and no place to wait: it stays where it is. */
static bool notify_queued(const char *view, const char *zone, time_t now, zdir_apex_t *ap, zone_ext_shared_t *sh) {
  bool done = false;
  zone_ext_shared_t *zesh = NULL;
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  view_snapshot_t *v = snap ? snapshot_find_view(snap, view) : NULL;
  zref_t zr;
  if (v && zref_find_exact(v, zone, &zr)) {
    const zdir_apex_t *ea = zr.el ? atomic_load_explicit(&((zdir_elem_t *)zr.el)->apex, memory_order_acquire) : NULL;
    if (zr.entry) {
      notify_entry(zr.entry, now, true);
      done = true;
    } else if (zr.el && ap && !(ea && ea->serial == zdir_serial(zr.el)) && (zesh = zdir_settings(zr.el, NULL)) != NULL && zesh != sh) {
      done = notify_from_apex(v->name, zone, ap, zesh);        /* (its settings are newer than those that went with the NOTIFY) */
    } else if (ap && !(ea && ea->serial == zdir_serial(zr.el))) {
      done = notify_from_apex(v->name, zone, ap, sh);
    }
  }
  if (snap) release_zone_snapshot(snap);
  rcu_aux_read_unlock();
  if (done || dbreg_notify_hold(view, zone, now)) return true;      /* (a zone of the ring whose notify-delay is not over waits for it in the table) */
  if (!notify_room(now) || !notify_wait_room()) return dbreg_notify_later(NULL, view, zone);
  notify_zone_by_name(view, zone);
  return true;
}

/* The first of the zones that wait with their mark */
static void notify_marked_next(time_t now) {
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  view_snapshot_t *v = snap ? snapshot_find_view(snap, g_marked->view) : NULL;
  zref_t zr;
  if (v && zref_find_exact(v, g_marked->zone, &zr) && zr.entry) tick_manual_notify(zr.entry, now);      /* (there is room: it does not come back) */
  if (snap) release_zone_snapshot(snap);
  rcu_aux_read_unlock();
  notify_marked_drop();
}

/* The NOTIFYs that wait in the ring, in the table and with their mark, as many as notify-rate and the answers that are awaited leave room for (a zone in memory of the ring goes on to the table when there is none: the ring keeps a
 * zone in memory).  At every tick, and when answers have made room. */
static bool g_notify_more;                                /* the last call left NOTIFYs that are due */
static void control_notify_send(time_t now) {
  char view[KARIDNS_VIEW_NAME_MAX], zone[256];
  g_notify_more = false;
  for (int n = 0; n < 1024 && dbreg_notify_peek(view, sizeof(view), zone, sizeof(zone)); n++) {
    if (!notify_queued(view, zone, now, NULL, NULL)) {
      g_notify_more = true;
      break;
    }
    (void)dbreg_notify_pop(view, sizeof(view), zone, sizeof(zone));
  }
  zdir_apex_t *ap;
  zone_ext_shared_t *sh;
  bool table = true;                                      /* by turns: neither the table nor the marked ones wait for the end of the others */
  for (int n = 0; n < 1024 && (table || g_marked); n++) {
    if (!notify_room(now)) {
      g_notify_more = true;
      return;
    }
    if (g_marked && (n & 1 || !table)) {
      notify_marked_next(now);
    } else if ((table = dbreg_notify_due(now, view, sizeof(view), zone, sizeof(zone), &ap, &sh)) != false) {
      (void)notify_queued(view, zone, now, ap, sh);
      free(ap);
      zone_ext_shared_unref(sh);
    }
  }
  if (!table && !g_marked) return;
  g_notify_more = true;                                   /* (so many in one turn: the other events first, and then the next ones) */
  notify_wake();
}

/* The zones of the store whose NOTIFY found no place in the table (dbreg_notify_owed_next()): while the table has room again, as many of them each tick as it has places for and as notify-rate lets go in the time (64 at
 * least) are asked for from the store; the attach puts the NOTIFY into the table, and so does this function for one that is in memory. */
STATIC_TEST int notify_owed_max(uint32_t rate, int places) {
  const int n = rate > 1024 ? 1024 : rate < 64 ? 64 : (int)rate;
  return n < places ? n : places;
}
static void control_notify_owed(void) {
  static uint32_t cur;
  char view[KARIDNS_VIEW_NAME_MAX], zone[256];
  uint32_t zid;
  if (dbreg_notify_owed() == 0) return;
  const int max = notify_owed_max(notify_rate_now(), dbreg_notify_places());
  for (int n = 0; n < max; n++) {
    if (!dbreg_notify_owed_next(&cur, &zid, view, sizeof(view), zone, sizeof(zone))) {
      cur = 0;
      break;
    }
    rcu_aux_read_lock();
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    view_snapshot_t *v = snap ? snapshot_find_view(snap, view) : NULL;
    zref_t zr;
    if (!v || !zref_find_exact(v, zone, &zr)) {
      dbreg_notify_owed_done(zid);                         /* (not served any more: a view with "database none;", a zone of karidns.conf) */
    } else if (zr.entry) {
      if (dbreg_notify_later(zr.entry, view, zone)) dbreg_notify_owed_done(zid);
    } else if (!zr.busy && zr.zid != ZREF_NOZID && zr.zstate == ZREF_ST_ABSENT && g_query_bg_attach) {
      g_query_bg_attach(zr.hview ? zr.hview : v->name, zref_name(&zr));
    }
    if (snap) release_zone_snapshot(snap);
    rcu_aux_read_unlock();
  }
}

STATIC_TEST void control_zone_notify_queue(time_t now) {
  char view[KARIDNS_VIEW_NAME_MAX], zone[256];
  dbreg_notify_sweep();
  control_notify_send(now);
  control_notify_owed();
  for (int n = 0; n < 256 && notify_wait_pop(view, sizeof(view), zone, sizeof(zone)); n++) notify_zone_by_name(view, zone);        /* (the NOTIFYs that waited for a zone of the store) */
  /* zones change faster than their NOTIFYs may go out, and that lasts: what waits is bounded (one for a zone), but the secondaries are told late */
  static time_t since;
  static _Atomic int64_t said;
  if (!g_notify_more && dbreg_notify_owed() == 0) since = 0;
  else if (!since) since = now;
  if (since && now - since >= 30 && dns_said_once_per(&said, dns_mono_ms(), 60000))
    syslog(LOG_WARNING, "[Notify] the NOTIFYs of %u zones wait: for %lld s zones have changed faster than notify-rate (%u a second) or the answers of the secondaries allow; each is sent when its turn comes",
           (unsigned)dbreg_notify_backlog() + (unsigned)g_nmarked, (long long)(now - since), (unsigned)notify_rate_now());
}

typedef struct { time_t now; } manual_notify_walk_t;
static bool manual_notify_walk_fn(zdir_elem_t *ael, void *ud) {
  const manual_notify_walk_t *mw = ud;
  zone_db_entry_t *aentry = zdir_entry(ael);
  if (aentry) tick_manual_notify(aentry, mw->now);        /* (a request is taken once: a second look at the zone does nothing) */
  return true;
}

/* B6a: parked clients whose db-reload-timeout has passed get an error; the request is forgotten */
static void control_park_timeouts(time_t now) {
  ctrl_remote_timeouts(now);
  ctrl_client_t *c = g_ctrl_clients;
  while (c) {
    ctrl_client_t *next = c->next;
    if (c->state == CTRL_STATE_PARKED && now >= c->park_deadline) {
      char msg[400], why[200];
      if (!db_store_no_changes(why, sizeof(why))) snprintf(why, sizeof(why), "the database loader did not answer within db-reload-timeout");
      snprintf(msg, sizeof(msg), "ERROR timeout: %s; the reload may still be applied (see 'karictl dbstatus')\n", why);
      (void)ctl_send_all(c->fd, msg, strlen(msg));
      syslog(LOG_WARNING, "[Control] reload of a database zone timed out (request %llu)", (unsigned long long)c->req_id);
      free_ctrl_client(c->fd); /* cancels the request */
    }
    c = next;
  }
}

/* P5: SIGHUP はバックエンドの全スレッドでブロックされ、保留のまま EVFILT_SIGNAL で通知される。
 * 保留分を sigtimedwait() で取り出して送信元を見る。pkill -HUP karidns のように全プロセスへ
 * 送られると、直接届いたものとマネージャーが転送したものの2つになり、両方でリロードすると
 * 2回になる。マネージャーからのもの (転送) だけをリロードの合図にし、それ以外は無視する。
 * SIGHUP は標準シグナルなので、保留中に届いた次の1つは保留中のものにまとまり (送信元は先のものだけが残る)、kqueue は
 * その配送で EVFILT_SIGNAL をもう一度上げる。取り出せる数 (drained) が配送の数 (delivered: kevent の data) より少ない分は
 * 送信元が分からない:
 *   - drained == 0: その配送は前回の取り出しにまとまった。前回リロードしたなら、それはまとまった分の後なので済んでいる
 *     (マネージャーからの転送と直接のものが続いて届き、両方でリロードすると2回になる)。前回無視したなら、まとまったのは
 *     マネージャーからの転送かもしれないのでリロードする (無視すると1回もリロードしない)。
 *   - drained < delivered: 取り出した送信元がマネージャーでなくても、まとまった分がそうかもしれないのでリロードする。 */
STATIC_TEST bool sighup_decide(int drained, bool from_manager, long delivered, bool *last_reload) {
  bool reload = drained == 0 ? !*last_reload : (from_manager || delivered > drained);
  *last_reload = reload;
  return reload;
}

static bool sighup_from_manager(long delivered) {
  static bool last_reload;
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGHUP);
  const struct timespec zero = {0, 0};
  siginfo_t si;
  int drained = 0;
  bool from_manager = false;
  pid_t other = 0;
  while (sigtimedwait(&set, &si, &zero) == SIGHUP) {
    drained++;
    if (g_manager_pid > 0 && si.si_pid == g_manager_pid)
      from_manager = true;
    else
      other = si.si_pid;
  }
  if (sighup_decide(drained, from_manager, delivered, &last_reload))
    return true;
  if (drained == 0) {
    syslog(LOG_NOTICE, "[Config] a SIGHUP already taken with the previous one is ignored (the reload after it has run)");
    return false;
  }
  syslog(LOG_NOTICE, "[Config] SIGHUP from pid %d sent to the backend directly is ignored; "
                     "the manager forwards SIGHUP (send it to the manager or use karictl reload)",
         (int)other);
  return false;
}

/* ============================================================================
 * 0.6.1: karictl stats (totals, pages of zones) and threshold alerts.  Control thread only; nothing here runs on the query path: the
 * counters are the ones the query path keeps already (zone observatory, g_unzoned_responses, g_rrl_dropped_total).
 * ============================================================================ */

/* ---- alerts ---- */

static uint64_t alert_delta(uint64_t now, uint64_t prev) { return now >= prev ? now - prev : now; }   /* a counter that restarted (replaced zone) */

STATIC_TEST int alert_check(alert_state_t *st, const alert_limits_t *lim, const alert_counters_t *now, time_t t, alert_emit_fn fn, void *ctx) {
  int raised = 0;
  bool any_limit = false;
  for (int k = 0; k < ALERT_KIND_COUNT; k++) {
    if (lim->set[k]) {
      any_limit = true;
    } else if (st->active[k]) {   /* the limit left the configuration while the alert was raised */
      st->active[k] = false;
      fn(ctx, ALERT_EV_REMOVED, (alert_kind_t)k, 0, 0);
    }
  }
  if (!any_limit) {
    st->have_prev = false;
    return 0;
  }
  if (!st->have_prev || t <= st->prev_time) {
    if (!st->have_prev || t < st->prev_time) {   /* the baseline (or a clock that went back: start again) */
      st->have_prev = true;
      st->prev = *now;
      st->prev_time = t;
    }
    for (int k = 0; k < ALERT_KIND_COUNT; k++) raised += st->active[k];
    return raised;
  }
  double secs = (double)(t - st->prev_time);
  uint64_t dresp = alert_delta(now->responses, st->prev.responses);
  double value[ALERT_KIND_COUNT];
  value[ALERT_QPS_ABOVE] = (double)alert_delta(now->queries, st->prev.queries) / secs;
  value[ALERT_SERVFAIL_RATIO_ABOVE] = dresp >= ALERT_RATIO_MIN_RESPONSES ? 100.0 * (double)alert_delta(now->servfail, st->prev.servfail) / (double)dresp : 0.0;
  value[ALERT_RRL_DROPS_ABOVE] = (double)alert_delta(now->rrl_dropped, st->prev.rrl_dropped);
  value[ALERT_TRANSFER_FAILURES_ABOVE] = (double)alert_delta(now->xfer_failed, st->prev.xfer_failed);
  value[ALERT_RELOAD_FAILURES_ABOVE] = (double)alert_delta(now->reload_failed, st->prev.reload_failed);
  for (int k = 0; k < ALERT_KIND_COUNT; k++) {
    if (!lim->set[k]) continue;
    if (value[k] > lim->limit[k]) {
      if (!st->active[k]) {
        st->active[k] = true;
        fn(ctx, ALERT_EV_RAISED, (alert_kind_t)k, value[k], lim->limit[k]);
      }
    } else if (st->active[k]) {
      st->active[k] = false;
      fn(ctx, ALERT_EV_CLEARED, (alert_kind_t)k, value[k], lim->limit[k]);
    }
    raised += st->active[k];
  }
  st->prev = *now;
  st->prev_time = t;
  return raised;
}

/* where an alert is reported (the log line says server, or the zone and its view) */
typedef struct {
  char scope[KARIDNS_VIEW_NAME_MAX + 280];
  uint32_t interval;
} alert_log_ctx_t;

static void alert_log(void *vctx, int event, alert_kind_t kind, double value, double limit) {
  const alert_log_ctx_t *c = vctx;
  char val[48];
  if (kind == ALERT_QPS_ABOVE) snprintf(val, sizeof(val), "%.1f queries/s", value);
  else if (kind == ALERT_SERVFAIL_RATIO_ABOVE) snprintf(val, sizeof(val), "%.2f%%", value);
  else snprintf(val, sizeof(val), "%.0f in %us", value, (unsigned)c->interval);
  if (event == ALERT_EV_RAISED)
    syslog(LOG_WARNING, "[Control] (alert.raised) alert: %s on %s: %s above %g", alert_kind_name(kind), c->scope, val, limit);
  else if (event == ALERT_EV_CLEARED)
    syslog(LOG_NOTICE, "[Control] alert cleared: %s on %s: %s, limit %g", alert_kind_name(kind), c->scope, val, limit);
  else
    syslog(LOG_NOTICE, "[Control] alert cleared: %s on %s: no longer checked (the limit or the zone left the configuration)",alert_kind_name(kind), c->scope);
}

/* The zones that have an effective alerts { } block, with their limits and state, built from the configuration when it changes (a new generation:
 * karidns.conf is read again) and kept between two checks.  A check looks at these zones only, each by one hash lookup in its view; the server's
 * own check reads the server-wide counters and walks nothing.  Bounded: ALERT_ZONES_MAX zones. */
#define ALERT_ZONES_MAX 4096
typedef struct {
  char view[KARIDNS_VIEW_NAME_MAX];
  char zone[256];
  bool carried;
  alert_limits_t lim;
  alert_state_t st;
} alert_zone_t;
static struct {
  alert_state_t server;
  alert_zone_t *zones;
  size_t nzones;
  time_t next_run;
  uint64_t cfg_generation;
  bool built;
  bool cap_warned;
} g_alerts;
uint64_t g_alerts_active;
uint64_t g_alerts_zones, g_alerts_check_us, g_alerts_build_us;


static void alert_scope_zone(alert_log_ctx_t *c, const char *zone, const char *view) {
  snprintf(c->scope, sizeof(c->scope), "zone %.255s (view %.63s)", zone, view);
}

/* the list of zones with a block, from `cfg` (a walk of the configured zones, once per configuration); the state of a zone that was in the old list
 * is kept (a zone that is gone while an alert of it is raised gets its "cleared" line) */
static void alerts_build_zone_list(const server_config_t *cfg, alert_log_ctx_t *lc) {
  alert_zone_t *nz = NULL;
  size_t nn = 0, ncap = 0;
  for (view_config_t *v = cfg->views; v; v = v->next) {
    if (!v->name) continue;
    for (zone_config_t *z = v->zones; z; z = z->next) {
      const zone_ext_t *x = zext(z);
      if (!x->alerts.configured || x->iv || !z->domain) continue;
      alert_limits_t zlim;
      alert_limits_for_zone(&cfg->alerts, &x->alerts, &zlim);
      bool any = false;
      for (int k = 0; k < ALERT_KIND_COUNT; k++) any = any || zlim.set[k];
      if (!any) continue;
      if (nn == ALERT_ZONES_MAX) {
        if (!g_alerts.cap_warned) {
          g_alerts.cap_warned = true;
          syslog(LOG_WARNING, "[Control] alerts: more than %d zones have an alerts { } block; the others are not checked", ALERT_ZONES_MAX);
        }
        continue;
      }
      if (nn == ncap) {
        size_t cap2 = ncap ? ncap * 2 : 16;
        alert_zone_t *t2 = realloc(nz, cap2 * sizeof(*t2));
        if (!t2) continue;
        nz = t2;
        ncap = cap2;
      }
      alert_zone_t *az = &nz[nn++];
      memset(az, 0, sizeof(*az));
      strlcpy(az->view, v->name, sizeof(az->view));
      strlcpy(az->zone, z->domain, sizeof(az->zone));
      az->lim = zlim;
      for (size_t i = 0; i < g_alerts.nzones; i++) {
        alert_zone_t *old = &g_alerts.zones[i];
        if (!old->carried && strcmp(old->view, az->view) == 0 && strcmp(old->zone, az->zone) == 0) {
          az->st = old->st;
          az->st.have_prev = false;   /* the limits may differ: take the baseline again */
          old->carried = true;
          break;
        }
      }
    }
  }
  for (size_t i = 0; i < g_alerts.nzones; i++) {
    const alert_zone_t *old = &g_alerts.zones[i];
    if (old->carried) continue;
    alert_scope_zone(lc, old->zone, old->view);
    for (int k = 0; k < ALERT_KIND_COUNT; k++)
      if (old->st.active[k]) alert_log(lc, ALERT_EV_REMOVED, (alert_kind_t)k, 0, 0);
  }
  free(g_alerts.zones);
  g_alerts.zones = nz;
  g_alerts.nzones = nn;
}

STATIC_TEST void alerts_tick(time_t now) {
  if (now < g_alerts.next_run) return;
  server_config_t *cfg = acquire_config_snapshot();
  if (!cfg) return;
  const uint64_t t_start = dns_mono_us();
  const uint32_t interval = cfg->alerts.interval ? cfg->alerts.interval : ALERT_INTERVAL_DEFAULT;
  alert_log_ctx_t lc;
  lc.interval = interval;
  if (!g_alerts.built || cfg->generation != g_alerts.cfg_generation) {   /* a new configuration: the limits may differ */
    g_alerts.built = true;
    g_alerts.cfg_generation = cfg->generation;
    g_alerts.server.have_prev = false;
    const uint64_t t_build = dns_mono_us();
    alerts_build_zone_list(cfg, &lc);
    g_alerts_build_us = dns_mono_us() - t_build;
  }
  uint64_t active = 0;

  /* the server: the options { alerts { } } limits against the server-wide counters (nothing is walked) */
  alert_limits_t slim;
  alert_limits_for_server(&cfg->alerts, &slim);
  alert_counters_t sc;
  memset(&sc, 0, sizeof(sc));
  uint64_t resp[KARIDNS_STATS_RCODES], unz[KARIDNS_STATS_RCODES], tcp;
  server_responses_get(resp, unz, &tcp);
  for (int r = 0; r < KARIDNS_STATS_RCODES; r++) sc.responses += resp[r];
  sc.queries = sc.responses;   /* (every query that reaches the query engine is answered; a rate-limited answer is counted before it is dropped) */
  sc.servfail = resp[2];
  sc.rrl_dropped = atomic_load_explicit(&g_rrl_dropped_total, memory_order_relaxed);
  sc.xfer_failed = atomic_load_explicit(&g_xfer_failed_total, memory_order_relaxed);
  sc.reload_failed = atomic_load_explicit(&g_reload_failures_total, memory_order_relaxed);
  snprintf(lc.scope, sizeof(lc.scope), "server");
  active += (uint64_t)alert_check(&g_alerts.server, &slim, &sc, now, alert_log, &lc);

  /* the zones with a block: one lookup each */
  if (g_alerts.nzones) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    for (size_t i = 0; i < g_alerts.nzones; i++) {
      alert_zone_t *az = &g_alerts.zones[i];
      const zone_db_entry_t *e = snap ? snapshot_get_zone_in_view(snap, az->view, az->zone) : NULL;
      if (!e) {   /* not loaded (yet): no counters; a raised alert of it is cleared */
        alert_limits_t none;
        memset(&none, 0, sizeof(none));
        alert_scope_zone(&lc, az->zone, az->view);
        alert_counters_t zero;
        memset(&zero, 0, sizeof(zero));
        (void)alert_check(&az->st, &none, &zero, now, alert_log, &lc);
        az->st.have_prev = false;
        continue;
      }
      zone_obs_view_t ov;
      zone_obs_read(e, &ov);
      alert_counters_t zc;
      memset(&zc, 0, sizeof(zc));
      zc.queries = ov.queries_total;
      zc.servfail = ov.responses_servfail;
      zc.responses = ov.responses_noerror + ov.responses_nodata + ov.responses_nxdomain + zc.servfail + ov.responses_refused;
      zc.rrl_dropped = ov.rrl_dropped;
      zc.xfer_failed = ov.xfer_failed;
      alert_scope_zone(&lc, az->zone, az->view);
      active += (uint64_t)alert_check(&az->st, &az->lim, &zc, now, alert_log, &lc);
    }
    if (snap) release_zone_snapshot(snap);
  }
  g_alerts_active = active;
  g_alerts_zones = g_alerts.nzones;
  g_alerts_check_us = dns_mono_us() - t_start;
  g_alerts.next_run = now + (time_t)interval;
  release_config_snapshot(cfg);
}

/* 0.7: a new kqueue for the control thread whose wait failed (see "a loop whose kevent() wait fails"): the signals, the 1 s timer, the user events,
 * the control socket, the NOTIFY answers, the plugin control socket (unless the manager went away: plug_watched) and every control connection
 * (a parked one too).  -1 (errno): none */
static int control_kq_rebuild(bool plug_watched) {
  const int kq = kqueue();
  if (kq < 0) return -1;
  struct kevent ev[6];
  EV_SET(&ev[0], SIGHUP, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[1], 1, EVFILT_TIMER, EV_ADD | EV_CLEAR, 0, 1000, NULL);
  EV_SET(&ev[2], CTL_NOTIFY_EVENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[3], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[4], SIGINT, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[5], DB_INGEST_CTL_EVENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  int err = kevent(kq, ev, 6, NULL, 0, NULL) == -1 ? errno : 0;
  if (!err && g_control_sock >= 0) {
    EV_SET(&ev[0], g_control_sock, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev, 1, NULL, 0, NULL) == -1) err = errno;
  }
  if (err) {
    close(kq);
    errno = err;
    return -1;
  }
  if (g_notify_resp_ipc[0] >= 0) {
    EV_SET(&ev[0], g_notify_resp_ipc[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev, 1, NULL, 0, NULL) == -1) syslog(LOG_ERR, "[Control] Cannot watch NOTIFY answers: %m (outbound NOTIFY is not retransmitted correctly)");
  }
  if (plug_watched && g_plug_ctrl_fd >= 0) {
    EV_SET(&ev[0], g_plug_ctrl_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev, 1, NULL, 0, NULL) == -1) syslog(LOG_ERR, "[Control] Cannot watch the plugin control socket: %m (program zones are not restarted)");
  }
  for (ctrl_client_t *c = g_ctrl_clients, *next; c; c = next) {
    next = c->next;
    EV_SET(&ev[0], c->fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)1);
    if (kevent(kq, ev, 1, NULL, 0, NULL) == -1) free_ctrl_client(c->fd);   /* (nobody would read it: closed, the client sees the end) */
  }
  return kq;
}

static int control_clients_open(void) {
  int n = 0;
  for (const ctrl_client_t *c = g_ctrl_clients; c; c = c->next) n++;
  return n;
}

/* Review of 2026-12-11, R2-2: accept() on the control socket failed with EMFILE / ENFILE.  The listener is level-triggered: left on, the waiting
 * connection would wake this thread again at once and it would spin until a descriptor is free.  As the workers' TCP listeners do (the TCP accept
 * loop), the listener is turned off for 10 ms (a one-shot timer, CTRL_LISTEN_RESUME, turns it on again) while the thread goes on with its timer,
 * signals and the open connections, which are what free descriptors.  If the timer cannot be set the listener stays on and the thread waits 10 ms
 * instead (never a listener that is off for good).  The line is said at most once a second. */
STATIC_TEST void control_listen_pause(int kq, int err) {
  struct kevent pe[2];
  EV_SET(&pe[0], g_control_sock, EVFILT_READ, EV_DISABLE, 0, 0, NULL);
  EV_SET(&pe[1], CTRL_LISTEN_RESUME, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 10, NULL);
  if (kevent(kq, pe, 2, NULL, 0, NULL) < 0) {
    EV_SET(&pe[0], g_control_sock, EVFILT_READ, EV_ENABLE, 0, 0, NULL);
    (void)kevent(kq, pe, 1, NULL, 0, NULL);
    usleep(10000);
  }
  static log_rl_t rl;
  unsigned long held = 0;
  if (log_rl_ok(&rl, 1, &held))
    syslog(LOG_WARNING, "[Control] cannot accept a control connection: %s (%d open); the control socket is paused for 10 ms (+%lu in the last second)",
           strerror(err), control_clients_open(), held);
}

void *control_thread_func(void *arg) {
  (void)arg;
  dns_thread_name("kd-control");
  t_control_thread = true;
  notify_again_by(notify_zone_again);
  /* 制御スレッドは設定・ゾーン DB・arena の writer で、ロックを持ったまま
   * 読み取り区間に入るので、スロットを常時確保しておく (空き待ちを起こさない)。
   * 設定の writer はこのスレッドだけなので、ここでの設定の読み取りは区間不要。*/
  rcu_aux_thread_pin();
  int kq = kqueue();
  if (kq < 0)
    pthread_exit(NULL);
  atomic_store_explicit(&g_control_kq, kq, memory_order_release);
  struct kevent ev_set[6];
  EV_SET(&ev_set[0], SIGHUP, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev_set[1], 1, EVFILT_TIMER, EV_ADD | EV_CLEAR, 0, 1000, NULL);
  EV_SET(&ev_set[2], CTL_NOTIFY_EVENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  /* SIGTERM / SIGINT: シグナルハンドラは起動後は何もせずに戻り、ここで受けた制御スレッドが
   * backend_shutdown() する (EVFILT_SIGNAL はハンドラがあっても配送を記録する) */
  EV_SET(&ev_set[3], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev_set[4], SIGINT, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev_set[5], DB_INGEST_CTL_EVENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL); /* B6a: an answer of the DB loader */
  if (kevent(kq, ev_set, 6, NULL, 0, NULL) == -1) {
    close(kq);
    pthread_exit(NULL);
  }
  atomic_store_explicit(&g_control_signals_ready, true, memory_order_release);
  if (g_control_sock >= 0) {
    EV_SET(&ev_set[0], g_control_sock, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev_set, 1, NULL, 0, NULL) == -1) {
      close(kq);
      pthread_exit(NULL);
    }
  }
  if (g_notify_resp_ipc[0] >= 0) {
    EV_SET(&ev_set[0], g_notify_resp_ipc[0], EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev_set, 1, NULL, 0, NULL) == -1)
      syslog(LOG_ERR, "[Control] Cannot watch NOTIFY answers: %m (outbound NOTIFY is not retransmitted correctly)");
  }
  /* 0.6.2: the manager's answers about the plugins (UP with the descriptors, DOWN), dns_plugin_sup.c */
  if (g_plug_ctrl_fd >= 0) {
    EV_SET(&ev_set[0], g_plug_ctrl_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, ev_set, 1, NULL, 0, NULL) == -1)
      syslog(LOG_ERR, "[Control] Cannot watch the plugin control socket: %m (program zones are not restarted)");
  }

  /* 0.8 B1: the pipes to every karidns-ctrl that is started (dns_ctrl_wire.c), and later the pipes themselves */
  ctrl_wire_init(&g_ctrl_wire, g_ctrl_link_fd, remote_ceiling(atomic_load_explicit(&g_config_db.active, memory_order_acquire)), ctrl_remote_exec, NULL);
  g_ctrl_wire.feed = repl_pub_feed;
  g_ctrl_wire.sub = repl_sub_feed;
  ctrl_wire_kqueue(&g_ctrl_wire, kq);

  /* O-18: main() の起動処理 (権限降格・Capsicum 突入) が終わるまで、制御コマンド・SIGHUP・
   * タイマーを処理しない。reload は設定の読み込みやログの所有者の引き渡しを行うので、
   * 起動途中の main() と並行して走らせない。kqueue の登録は済ませてあるので、その間の
   * 接続や SIGHUP は待たされるだけで失われない。 */
  while (!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire))
    usleep(1000);

  long_work_thread();              /* 0.8: a reload builds zones, beside the queries (dns_long_work.h) */
  struct kevent ev_list[4];
  bool plug_watched = true;            /* (the plugin control socket: until the manager's end of it closed) */
  int kq_fails = 0;                    /* (0.7: failed waits in a row: control_kq_rebuild()) */
  static kq_rl_t kq_rl;
#ifdef KARIDNS_TEST_EVICT
  const int64_t test_kq_start = test_kq_now_ms();
  int test_kq_done = 0;
#endif
  while (!TEST_THREADS_STOPPING()) {   /* (the timer above wakes the loop every second) */
    const int wire_ms = ctrl_wire_wait_ms(&g_ctrl_wire);
    const struct timespec wire_ts = { wire_ms / 1000, (long)(wire_ms % 1000) * 1000000L }, *const wire_to = wire_ms < 0 ? NULL : &wire_ts;
#ifdef KARIDNS_TEST_EVICT
    int n = test_kq_fail_now(&g_test_kq_fail_ctrl, 0, test_kq_start, &test_kq_done) ? -1 : kevent(kq, NULL, 0, ev_list, 4, wire_to);
#else
    int n = kevent(kq, NULL, 0, ev_list, 4, wire_to);
#endif
    if (n < 0) {
      if (errno == EINTR)
        continue;
      /* 0.7: before, the loop ended here without a word, and karictl, SIGHUP / SIGTERM and the 1 s housekeeping stopped.  Nobody can stand in for
       * this thread: it keeps trying (see "a loop whose kevent() wait fails") */
      const int err = errno;
      kq_fail_wait(&kq_rl, "[Control]", "the control socket, its connections, the signals and its timer", err, ++kq_fails, "");
      const int nkq = control_kq_rebuild(plug_watched);
      if (nkq < 0) {
        kq_rebuild_failed(&kq_rl, "[Control]");
        continue;
      }
      atomic_store_explicit(&g_control_kq, nkq, memory_order_release);   /* (the triggers go to the new one before the old one is closed) */
      struct kevent t[2];                /* (a wake-up that went to the old kqueue until the line above: looked at once on the new one) */
      EV_SET(&t[0], CTL_NOTIFY_EVENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
      EV_SET(&t[1], DB_INGEST_CTL_EVENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
      (void)kevent(nkq, t, 2, NULL, 0, NULL);
      ctrl_wire_kqueue(&g_ctrl_wire, nkq);
      kq_swap(&kq, nkq, err);
      syslog(LOG_WARNING, "[Control] watching the control socket on a new kqueue (%d control connection(s))", control_clients_open());
      continue;
    }
    kq_fails = 0;
    if (atomic_load_explicit(&g_manager_ended, memory_order_acquire)) {      /* (CTL_NOTIFY_EVENT woke us, or the tick) */
      control_drop_clients();
      backend_shutdown(0);
    }
    for (int i = 0; i < n; i++) {
      if (ctrl_wire_event(&g_ctrl_wire, &ev_list[i])) continue;
      if (ev_list[i].filter == EVFILT_USER && ev_list[i].ident == DB_INGEST_CTL_EVENT) {
        control_db_results();
        continue;
      }
      if (ev_list[i].filter == EVFILT_TIMER && ev_list[i].ident == CTRL_LISTEN_RESUME) {   /* (R2-2: the 10 ms pause after EMFILE / ENFILE is over; not the 1 s tick) */
        struct kevent re;
        EV_SET(&re, g_control_sock, EVFILT_READ, EV_ENABLE, 0, 0, NULL);
        if (g_control_sock >= 0) (void)kevent(kq, &re, 1, NULL, 0, NULL);
        continue;
      }
      if (ev_list[i].filter == EVFILT_READ && g_plug_ctrl_fd >= 0 && ev_list[i].ident == (uintptr_t)g_plug_ctrl_fd) {
        plug_backend_handle_ctrl();
        if (ev_list[i].flags & EV_EOF) {      /* the manager is gone: do not wake up for it again */
          struct kevent del;
          EV_SET(&del, g_plug_ctrl_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
          (void)kevent(kq, &del, 1, NULL, 0, NULL);
          plug_watched = false;
        }
        continue;
      }
      if (ev_list[i].filter == EVFILT_READ && g_notify_resp_ipc[0] >= 0 &&
          ev_list[i].ident == (uintptr_t)g_notify_resp_ipc[0]) {
        /* UDP ワーカーが回してきた NOTIFY の応答 (udp_ipc_t + DNS メッセージ) */
        /* Review of 2026-12-11, R2-9: at most CTL_NOTIFY_RESP_BUDGET answers a wake-up.  The queue is fed from the network (any UDP datagram with QR=1 and
         * opcode NOTIFY while a NOTIFY is pending), and draining it to the end kept karictl, SIGHUP and the 1 s tick waiting for as long as a flood lasted.  The
         * descriptor is level-triggered (control_thread_func(), control_kq_rebuild()): what is left wakes the thread again after the other events. */
        uint8_t nbuf[sizeof(udp_ipc_t) + 4096];
        ssize_t nlen;
        int nbudget = CTL_NOTIFY_RESP_BUDGET;
        while (nbudget-- > 0 && (nlen = recv(g_notify_resp_ipc[0], nbuf, sizeof(nbuf), MSG_DONTWAIT)) >= (ssize_t)sizeof(udp_ipc_t)) {
          udp_ipc_t *im = (udp_ipc_t *)nbuf;
          if (im->payload_len > nlen - (ssize_t)sizeof(udp_ipc_t)) continue;
          notify_handle_response(nbuf + sizeof(udp_ipc_t), im->payload_len, (const struct sockaddr *)&im->client_addr);
        }
        if (g_notify_more) control_notify_send(time(NULL));
        continue;
      }
      /* the filter as well as the ident: the signals (ident = the signal number), the 1 s timer (ident 1) and the user events share the ident space
       * with the descriptors, and a control socket that is fd 15 took SIGTERM for an accept (1 worker: the Backend then ignored the manager's SIGTERM
       * and was killed after 10 s) */
      if (ev_list[i].filter == EVFILT_READ && g_control_sock >= 0 && ev_list[i].ident == (uintptr_t)g_control_sock) {
        // リスニングソケットをノンブロッキング化して accept でのハングを完全防止
        int sflags = fcntl(g_control_sock, F_GETFL, 0);
        if (!(sflags & O_NONBLOCK)) {
          fcntl(g_control_sock, F_SETFL, sflags | O_NONBLOCK);
        }
        int ctrl_accept_count = 0;
        int ctrl_open = control_clients_open();   /* (review of 2026-12-11, R2-2: the connections against CTRL_CLIENTS_MAX) */
        while (ctrl_accept_count < 64) {
          struct sockaddr_un cli_addr;
          socklen_t cli_len = sizeof(cli_addr);
          int cfd = accept(g_control_sock, (struct sockaddr *)&cli_addr, &cli_len);
          if (cfd < 0) {
            if (errno == EMFILE || errno == ENFILE) control_listen_pause(kq, errno);
            break;
          }
          // クライアント側ソケットも直ちにノンブロッキング化
          fcntl(cfd, F_SETFL, fcntl(cfd, F_GETFL, 0) | O_NONBLOCK);
          ctrl_accept_count++;
          if (ctrl_open >= CTRL_CLIENTS_MAX) {
            /* R2-2: every descriptor of the process is shared (the TCP clients of the workers, the broker's connections, the loader's stream): a
             * connection beyond the cap is closed at once, before its credentials are read and before it is sent a challenge (the client sees the end
             * of the connection; karictl says it got no challenge) */
            fdg_close(cfd);
            static log_rl_t ctrl_cap_rl;
            unsigned long held = 0;
            if (log_rl_ok(&ctrl_cap_rl, 1, &held))
              syslog(LOG_WARNING, "[Control] %d control connections are open (the most there can be): a new connection was closed at once "
                     "(+%lu in the last second)", ctrl_open, held);
            continue;
          }
          struct xucred cr;
          socklen_t cr_len = sizeof(cr);
          if (getsockopt(cfd, 0, LOCAL_PEERCRED, &cr, &cr_len) == 0 && cr.cr_version == XUCRED_VERSION) {
            server_config_t *pcfg = acquire_config_snapshot();
            bool have_gid = pcfg && pcfg->control.has_allow_gid;
            gid_t allow_gid = have_gid ? (gid_t)pcfg->control.allow_gid : 0;
            release_config_snapshot(pcfg);
            int ng = cr.cr_ngroups < 0 ? 0 : (cr.cr_ngroups > XU_NGROUPS ? XU_NGROUPS : cr.cr_ngroups);
            bool allowed = ctrl_peer_admitted(cr.cr_uid, cr.cr_groups, ng, geteuid(), have_gid, allow_gid);
            if (!allowed) {
              fdg_close(cfd);
              continue;
            }
          } else {
            fdg_close(cfd);
            continue;
          }

          cap_rights_t rights;
          cap_rights_init(&rights, CAP_RECV, CAP_SEND, CAP_EVENT, CAP_GETSOCKOPT);
          if (!limit_fd_rights(cfd, &rights, "control connection")) {   /* (logged; review 2026-11-23 A-L1: a connection with wide rights is not served) */
            fdg_close(cfd);
            continue;
          }

          ctrl_client_t *c = calloc(1, sizeof(ctrl_client_t));
          if (!c) {
              syslog(LOG_ERR, "[Control] OOM allocating ctrl_client_t; dropping connection");
              fdg_close(cfd);
              continue;
          }
          c->fd = cfd;
          c->uid = cr.cr_uid;
          c->state = CTRL_STATE_NEW;
          c->connect_time = time(NULL);
          c->last_active = c->connect_time;
          c->next = g_ctrl_clients;
          g_ctrl_clients = c;
          ctrl_open++;   /* (one that is freed below in this loop leaves it counted: the cap errs on the side of fewer) */

          struct kevent ev_c;
          EV_SET(&ev_c, cfd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void*)1);
          kevent(kq, &ev_c, 1, NULL, 0, NULL);
          
          uint8_t rand_bytes[32];
          arc4random_buf(rand_bytes, 32);
          for(int k=0; k<32; k++) snprintf(&c->challenge[k*2], 3, "%02x", rand_bytes[k]);
          c->challenge[64] = '\0';
          
          char msg[128];
          int mlen = snprintf(msg, sizeof(msg), "CHALLENGE %s\n", c->challenge);
          if (!ctl_send_all(cfd, msg, snprintf_len(mlen, sizeof(msg)))) {   /* a client that does not take its challenge is dropped (the control thread waited CTL_REPLY_MS for it) */
            free_ctrl_client(cfd);
            continue;
          }
          c->state = CTRL_STATE_AUTH_WAIT;
        }
      } else if (ev_list[i].filter == EVFILT_READ && ev_list[i].udata == (void*)1) {   /* (a control connection) */
        int cfd = ev_list[i].ident;
        ctrl_client_t *c = get_ctrl_client(cfd);
        if (!c) continue;
        /* EV_EOF is the peer's FIN (or a reset), and kqueue(2) reports it while the bytes the peer sent before it are still in the receive buffer (ev_list[i].data):
         * a client that writes `AUTH ...` and its command and half-closes (shutdown(SHUT_WR)) is answered like any other (RFC 9293 section 3.6: a half-closed connection
         * still receives).  The buffer is read and its lines are handled first; what is left is closed below.  A reset fails the recv() and closes at once. */
        const bool ctl_eof = (ev_list[i].flags & EV_EOF) != 0;
        if (c->state == CTRL_STATE_PARKED) { /* waiting for the loader: nothing more is expected; a closed socket frees it */
          char junk[128];
          ssize_t pr = ctl_eof ? 0 : fdg_recv(cfd, junk, sizeof(junk), 0);
          if (pr == 0 || (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) free_ctrl_client(cfd);
          continue;
        }
        /* 行の処理後は buf_len < sizeof(c->buf) - 1 (改行の無いまま満杯になったクライアントは下で切断する) */
        size_t space_left = sizeof(c->buf) - c->buf_len - 1;
        ssize_t r = fdg_recv(cfd, c->buf + c->buf_len, space_left, 0);
        if (r <= 0) {
          free_ctrl_client(cfd);
          continue;
        }
        c->last_active = time(NULL);
        c->buf_len += r;
        c->buf[c->buf_len] = '\0';

      ctrl_next_line:;   /* H4: a second line that came in the same recv() is handled here too: the events are EV_CLEAR, so no new event announces it */
        char *nl = strchr(c->buf, '\n');
        if (nl) {
          *nl = '\0';
          if (nl > c->buf && *(nl - 1) == '\r') {
            *(nl - 1) = '\0';
          }
          if (c->state == CTRL_STATE_AUTH_WAIT) {
            server_config_t *cfg = acquire_config_snapshot();
            bool auth_ok = false;
            if (cfg && strncmp(c->buf, "AUTH ", 5) == 0)
              auth_ok = ctrl_auth_match(cfg, c->challenge, c->buf + 5, c->key_name, sizeof(c->key_name), &c->perm);
            release_config_snapshot(cfg);
            /* 0.7 M3: the result of the challenge, by the key's name only (never the secret, the challenge's HMAC or the line the client sent).
             * A failure is an error of the category general, as named's log_invalid() (bin/named/controlconf.c); logev_post() holds it to 20 lines a second */
            if (auth_ok) {
              logev_post(LOGC_SECURITY, 3, NULL, 0, "[Control] connection %d: authenticated with key \"%s\"", cfd, c->key_name);
              if (!ctl_send_all(cfd, "OK\n", 3)) {
                free_ctrl_client(cfd);
                continue;
              }
              c->state = CTRL_STATE_CMD_WAIT;
            } else {
              logev_post(LOGC_GENERAL, LOG_LVL_ERROR, NULL, 0, "[Control] (ctl.auth) connection %d of uid %lu: authentication failed (%s); the connection is closed", cfd, (unsigned long)c->uid,
                         strncmp(c->buf, "AUTH ", 5) != 0 ? "the first line is not AUTH" : "the answer to the challenge matches no key of the control channel");
              (void)ctl_send_all(cfd, "AUTH_FAILED\n", 12);
              free_ctrl_client(cfd);
              continue;
            }
          } else if (c->state == CTRL_STATE_CMD_WAIT) {
            char logline[128];
            ctrl_log_text(c->buf, logline, sizeof(logline));   /* before the line is split below */
            char *cmd = c->buf;
            char *arg = strchr(cmd, ' ');
            if (arg) {
              *arg = '\0';
              arg++;
              while (*arg == ' ' || *arg == '\t') arg++;
              if (*arg == '\0') arg = NULL;
            }
            
            char *view_arg = NULL;
            if (arg) {
              char *sp = strchr(arg, ' ');
              if (sp) {
                *sp = '\0';
                view_arg = sp + 1;
                while (*view_arg == ' ' || *view_arg == '\t') view_arg++;
                if (*view_arg == '\0') view_arg = NULL;
              }
            }
            
            /* `reload <zone> [<view>] [force]` (B6a), `rollback <zone> [<view>] [local]`: the option word is the last word (a view named "force" or
             * "local" is written twice: `reload z force force`) */
            bool want_force = false;
            const char *opt_word = strcmp(cmd, "reload") == 0 ? "force" : strcmp(cmd, "rollback") == 0 ? "local" : NULL;
            if (opt_word && view_arg) {
              char *fw = strrchr(view_arg, ' ');
              if (strcmp(view_arg, opt_word) == 0) {
                want_force = true;
                view_arg = NULL;
              } else if (fw && strcmp(fw + 1, opt_word) == 0) {
                want_force = true;
                while (fw > view_arg && fw[-1] == ' ') fw--;
                *fw = '\0';
              }
            }

            /* The permission of the key that authenticated this connection (a copy made at login).  Every command goes through this one check;
             * a refused command is answered and logged, and the connection stays open. */
            /* 0.7 WP7b: `reload -force` is the full reload whose pass the mass-delete guard of the zone store does not hold back (the operator's release; docs/karictl.md) */
            const bool all_force = strcmp(cmd, "reload") == 0 && arg && strcmp(arg, "-force") == 0 && !view_arg;
            const bool allowed = (c->perm & control_command_perm(cmd, arg != NULL && !all_force)) != 0;
            /* 0.7 M3, debug 3: how the line was taken apart and what the key's permissions said (the line itself is the NOTICE below) */
            logev_post(LOGC_GENERAL, 3, NULL, 0, "[Control] key \"%s\": command '%.32s', argument '%.64s', view '%.64s'%s: %s by the key's permissions", c->key_name, cmd,
                       arg ? arg : "", view_arg ? view_arg : "", want_force ? (opt_word && opt_word[0] == 'l' ? ", local" : ", force") : "",
                       allowed ? "allowed" : "refused");
            if (allowed) {
              /* obspage: one line per listing (its first page, cursor "-"), the later pages at debug level: `karictl stats` of 1M zones asks for
               * some 200 pages and filled the log with them (0.6.2) */
              const char *last_sp = view_arg ? strrchr(view_arg, ' ') : NULL;
              const bool later_page = strcmp(cmd, "obspage") == 0 && last_sp && strcmp(last_sp + 1, "-") != 0;
              syslog(later_page ? LOG_DEBUG : LOG_NOTICE, "[Control] key \"%s\": %s", c->key_name, logline);
            } else {
              char deny[192];
              int dl = snprintf(deny, sizeof(deny), "ERROR command not allowed for key \"%.100s\"\n", c->key_name);
              syslog(LOG_NOTICE, "[Control] key \"%s\": refused: %s", c->key_name, logline);
              if (!ctl_send_all(cfd, deny, snprintf_len(dl, sizeof(deny)))) {   /* the connection stays open after a refusal: one that does not read the answers would hold this thread CTL_REPLY_MS per line */
                free_ctrl_client(cfd);
                continue;
              }
            }

            if (allowed) {
              ctrl_command(&(ctrl_cmd_t){ .c = c, .cfd = cfd, .cmd = cmd, .arg = arg, .view_arg = view_arg, .want_force = want_force, .all_force = all_force });
              if (c->state != CTRL_STATE_PARKED) free_ctrl_client(cfd); /* a parked client waits for the loader's answer */
              continue;
            }
            /* refused: the line is consumed below and the client may send another command */
          }
          size_t rem = c->buf_len - (nl + 1 - c->buf);
          memmove(c->buf, nl + 1, rem);
          c->buf_len = rem;
          c->buf[c->buf_len] = '\0';
          if (strchr(c->buf, '\n')) goto ctrl_next_line;
        } else if (c->buf_len >= sizeof(c->buf) - 1) {
          /* X-47: 1 行がバッファ (1023 バイト + NUL) に収まらない。理由を返してから切断する */
          (void)ctl_send_all(cfd, "ERROR buffer overflow\n", 22);
          syslog(LOG_ERR, "[Control] Command buffer overflow, dropping client");
          free_ctrl_client(cfd);
          continue;
        }
        if (ctl_eof) {   /* every line that was in the buffer is handled (a command that was answered has closed the client above): read what the peer sent after them, then close */
          size_t sl = sizeof(c->buf) - c->buf_len - 1;
          ssize_t r2 = fdg_recv(cfd, c->buf + c->buf_len, sl, 0);
          if (r2 > 0) {
            c->buf_len += (size_t)r2;
            c->buf[c->buf_len] = '\0';
            goto ctrl_next_line;
          }
          free_ctrl_client(cfd);
          continue;
        }
      } else if (ev_list[i].filter == EVFILT_SIGNAL && ev_list[i].ident == SIGHUP) {
        /* O-10: EVFILT_SIGNAL (EV_CLEAR) は前回の取り出し以降の SIGHUP をまとめて1件にし、
         * data に回数を入れる。リロード中に届いた SIGHUP は次の1回のリロードにまとめる */
        if (ev_list[i].data > 1)
          syslog(LOG_NOTICE, "[Config] %ld SIGHUP signals arrived while busy; reloading once", (long)ev_list[i].data);
        if (sighup_from_manager((long)ev_list[i].data))
          run_config_reload(true, false, false, NULL);
      } else if (ev_list[i].filter == EVFILT_SIGNAL &&
                 (ev_list[i].ident == SIGTERM || ev_list[i].ident == SIGINT)) {
        /* O-03: 起動後の SIGTERM / SIGINT はここで受け、dnstap を閉じてから終了する */
        syslog(LOG_NOTICE, "[Backend] Received signal %d; shutting down", (int)ev_list[i].ident);
        control_drop_clients();
        backend_shutdown(0);
      } else if (ev_list[i].filter == EVFILT_TIMER ||
                 ev_list[i].filter == EVFILT_USER) {
        time_t now = time(NULL);
        /* 公開で不要になった古い版を猶予期間の後で解放する (兄弟ゾーンの公開をグルーに使うゾーンの応答の版に反映する zone_glue_refresh_dependents() は、0.7 store から
         * 専用のスレッド zone_glue_thread_start() が行う: karictl に答える制御スレッドは待たされない) */
        zone_retire_process(false);
        dbreg_sold_reap();
        catalog_recheck_tick();         /* a database zone left: the catalog member of its name is made */
        zone_prev_expire(now);          /* karictl rollback: the previous versions whose rollback-window is over */
        config_standby_reap(false);
        plug_backend_timer();           /* 0.6.2: freed plugin objects (and their STOPs), STARTs to ask again, owed KILLs */
        auxlog_push();                  /* 0.7 M2: a logging state a full queue did not take */
        tls_reload_again();             /* 0.8 A3: a request for the certificates that has no answer yet */
        if (g_reload_pending) {
          /* O-10: 読み手が残っていて延期したリロードを捨てずにやり直す (run_config_reload() logs the postponement once, a reminder a minute, the outcome) */
          run_config_reload(!g_reload_pending_full, false, true, NULL);
        }
        // Check control clients timeout: 5s unauthenticated or 15s inactive
        ctrl_client_t *curr_c = g_ctrl_clients;
        while (curr_c) {
          ctrl_client_t *next_c = curr_c->next;
          bool timed_out = false;
          if (curr_c->state == CTRL_STATE_PARKED) {
            curr_c = next_c;                             /* control_park_timeouts() below */
            continue;
          }
          if (curr_c->state != CTRL_STATE_CMD_WAIT) {
            if (now - curr_c->connect_time >= 5) {
              timed_out = true;
            }
          } else {
            if (now - curr_c->last_active >= 15) {
              timed_out = true;
            }
          }
          if (timed_out) {
            syslog(LOG_WARNING, "[Control] Disconnecting idle/unauthenticated control client fd %d", curr_c->fd);
            free_ctrl_client(curr_c->fd);
          }
          curr_c = next_c;
        }

        control_db_results(); /* an answer whose wake-up was missed */
        control_park_timeouts(now);
        control_zone_notify_queue(now); /* D1a step 7: NOTIFY of zones whose data is out of memory */
        notify_retransmit_due(now); /* RFC 1996 §3.6: 応答の無い NOTIFY の再送 */
        alerts_tick(now);           /* 0.6.1: options / zone alerts { } (does its work once an interval) */

        if (gc_has_unstarted()) gc_start_pending();       /* a snapshot cleanup thread that could not be started is tried again */
        server_config_t *active = acquire_config_snapshot();
        zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
        if (snap) {
            /* B7a: the settings block of a DB zone (entry->dbcfg) is replaced when the zone's metadata change and freed after a
             * grace period, so zone_entry_config() below must be read inside a read section (the blocks of file zones belong
             * to the configuration snapshot held in `active`).
             * Only the secondaries and catalog members (the view's tick list) have timers to look at; every zone is walked
             * only when a NOTIFY was requested since the last full walk (notify_now can be set on any zone).  A walk of every
             * entry costs about 100-250 ms with 1,000,000 database zones, during which this thread answers no karictl and the
             * read section held here blocks the grace period of the ingest thread's batch (zone_retire_process(true)). */
            static time_t walked;                           /* the second of the last walk */
            bool walk_all = atomic_exchange_explicit(&g_zone_notify_pending, 0, memory_order_acq_rel) != 0;
            int tls_way = -1;                               /* xfr_can_start() */
            if (walk_all || now != walked) {
              if (atomic_exchange_explicit(&g_zone_notify_delayed, false, memory_order_acq_rel)) walk_all = true;      /* (the walk sets it again for what still waits.  An exchange: a mark made before the flag is seen by the walk, one after it finds the flag down and puts it up) */
              if (walk_all) walked = now;
            }
            while (walk_all && g_marked) notify_marked_drop();      /* (the walk finds every mark) */
            const bool xfr_stuck = xfr_restore_stuck();     /* 0.7 (R2'): the restore thread made no progress for 30 s while entries wait for it */
            uint64_t xfr_timeouts = 0;
            xfr_expiry_begin(now);
            rcu_aux_read_lock();
            for (size_t v = 0; v < snap->view_count; v++) {
                /* The zones to look at: the view's tick list (the secondaries and catalog members, in the order of the configuration and then
                 * the database zones: the order in which refreshes start matters, transfers-per-ns lets only some of them run), and, for a
                 * walk of every zone, then every other slot of its directory.  The walk of the slots holds the table it started with:
                 * an element that is in the directory for the whole walk is seen. */
                zdir_iter_t dit;
                zdir_iter_init(&dit, &snap->views[v]);
                for (int phase = 0; phase < (walk_all ? 2 : 1); phase++) {
                zdir_elem_t *const *list = NULL;
                size_t count;
                bool slots = phase == 1;
                if (slots) count = zdir_iter_slots(&dit);
                else list = zdir_tick_list(&snap->views[v], &count);
                /* transfers-in and serial-query-rate leave a refresh that is over the limit for a later tick; the walk starts one entry
                 * further each tick so that the zones at the end of the list are not always the ones that wait (BIND queues them in order) */
                size_t rot = count ? g_tick_rotor % count : 0;
                for (size_t kk = 0; kk < count; kk++) {
                    size_t i = (kk + rot) % count;
                    zdir_elem_t *el = slots ? zdir_iter_at(&dit, i) : list[i];
                    zone_db_entry_t *entry = zdir_entry(el);
                    if (!entry || !view_owns_elem(el)) continue;   /* a zone shared with another view (in-view) is looked at in its owner view, once */
                    if (slots && zone_entry_ticks(entry)) continue;   /* (the tick list had it) */

                    /* B8t-2: settings received from the primary follow a changed karidns.conf (a secondary's own statements win) */
                    if (atomic_load_explicit(&entry->rx_present, memory_order_relaxed)) zone_rx_settings_refresh(entry, active);

                    tick_manual_notify(entry, now);
                    if (entry->source == ZONE_SRC_REPLICA) {      /* 0.8 B3: its versions come from the feed (dns_repl_sub.c); here it only expires */
                        xfr_expiry_entry(entry, active, now);
                        continue;
                    }

                    bool is_slave = false;
                    bool have_primary = false;
                    const zone_config_t *slave_zcfg = NULL; /* カタログのメンバーゾーンは zone{} を持たない */

                    if (entry->is_catalog_member) {
                        is_slave = true;
                        have_primary = zone_xr(entry)->catalog_master != NULL && zone_xr(entry)->catalog_master->ip[0] != '\0';
                    } else {
                        const zone_config_t *zcfg = zone_entry_config(active, entry);
                        slave_zcfg = zcfg;
                        if (zcfg && zcfg->type && (strcasecmp(zcfg->type, "slave") == 0 || strcasecmp(zcfg->type, "secondary") == 0) &&
                            zext(zcfg)->masters_count > 0 && zext(zcfg)->masters[0].ip != NULL) {
                            is_slave = true;
                            have_primary = true;
                        }
                    }

                    if (is_slave && have_primary && atomic_load_explicit(&entry->restore_pending, memory_order_acquire)) {
                        /* 0.7 (secondary store 4.1, M4): the stored copy is not looked at yet: no refresh, not even refresh_now or next_check (no serial-0 AXFR before the restore decided);
                         * the safety net of R2' gives up on the bit when the restore thread made no progress for 30 s */
                        if (xfr_stuck && zone_restore_pending_clear(entry)) xfr_timeouts++;
                        else continue;
                    }
                    if (is_slave && have_primary) {
                        /* 0.7 (D9): `[Zone] (zone.expired) secondary-expired:` lines with stable event tokens (expired, still-expired, stale-limit, refreshed, summary) instead of the free-form line */
                        xfr_expiry_entry(entry, active, now);

                        /* a request (a NOTIFY, karictl retransfer) that comes while a transfer runs stays set until the refresh after it takes it (BIND: DNS_ZONEFLG_NEEDREFRESH) */
                        const bool force = atomic_load_explicit(&entry->refresh_now, memory_order_acquire);
                        time_t entry_next_check = atomic_load_explicit(&entry->next_check, memory_order_acquire);
                        const bool due = force || entry_next_check == 0 || (entry_next_check > 0 && now >= entry_next_check);
                        /* (or not due, but a primary could not be asked the last time and the others failed) */
                        const zone_x_t *const lx = zone_xr(entry);
                        const uint32_t later = due || now < atomic_load_explicit(&lx->xfr_later_at, memory_order_relaxed) ? 0 : atomic_load_explicit(&lx->xfr_later, memory_order_relaxed);
                        if (due || later) {
                            bool expected = false;
                            if (atomic_compare_exchange_strong_explicit(
                                    &entry->is_transferring, &expected, true,
                                    memory_order_acquire, memory_order_relaxed)) {
                                /* transfers-in (concurrent inbound transfers) and serial-query-rate (refresh checks a second): a refresh over
                                 * a limit waits for a later tick, with its timers untouched (BIND queues the zone); so does one that no primary can be asked for now */
                                bool admitted = xfr_counter_acquire(&g_xfr_in_active, xfr_cfg_limit(active, XL_TRANSFERS_IN));
                                const uint32_t query_rate = xfr_cfg_limit(active, XL_SERIAL_QUERY_RATE);
                                if (admitted && !(xfr_rl_left(&g_serial_query_rl, query_rate, now) && xfr_can_start(active, snap, entry, slave_zcfg, later, &tls_way) &&
                                                  xfr_rl_take(&g_serial_query_rl, query_rate, now))) {
                                    xfr_counter_release(&g_xfr_in_active);
                                    admitted = false;
                                }
                                if (!admitted) {
                                    atomic_store_explicit(&entry->is_transferring, false, memory_order_release);
                                    continue;
                                }
                                const bool asked = atomic_exchange_explicit(&entry->refresh_now, false, memory_order_acquire);   /* taken: what is asked from here on is another refresh */
                                zone_x_t *const rtx = zone_x(entry);
                                const bool whole = rtx && atomic_exchange_explicit(&rtx->xfr_retransfer, false, memory_order_acquire);
                                if (whole) atomic_store_explicit(&entry->serial, 0, memory_order_release);
                                bool started = false;
                                uint32_t retry = atomic_load_explicit(&entry->retry, memory_order_acquire);
                                atomic_store_explicit(&entry->next_check, now + (retry ? retry : 60), memory_order_release);

                                axfr_bg_ctx_t *bg_ctx = calloc(1, sizeof(axfr_bg_ctx_t));
                                if (bg_ctx) {
                                    strncpy(bg_ctx->domain, entry->domain, sizeof(bg_ctx->domain) - 1);
                                    bg_ctx->entry = entry;
                                    bg_ctx->snap = snap;   /* retained below, once the thread is certain to start */
                                    bg_ctx->tcp_opts = xfr_tcp_sockopts(active, slave_zcfg);
                                    xfr_zone_limits(active, slave_zcfg, &bg_ctx->max_records, &bg_ctx->max_bytes); /* I2 */
                                    /* the primaries in order, with their keys copied by value ([H-4]: a pointer into the configuration would
                                     * dangle after a reload) and the options of the zone */
                                    xfr_build_primaries(active, snap, entry, slave_zcfg, bg_ctx);
                                    pthread_t bg_thread;
                                    pthread_attr_t attr;
                                    pthread_attr_init(&attr);
                                    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                                    pthread_attr_setstacksize(&attr, 2 * 1024 * 1024);
                                    retain_zone_snapshot(snap);
                                    if (bg_ctx->nprim == 0 || pthread_create(&bg_thread, &attr, axfr_bg_thread_func, bg_ctx) != 0) {
                                        release_zone_snapshot(snap);
                                        free(bg_ctx);
                                        xfr_counter_release(&g_xfr_in_active);
                                        atomic_store_explicit(&entry->is_transferring, false, memory_order_release);
                                    } else {
                                        started = true;
                                    }
                                    pthread_attr_destroy(&attr);
                                } else {
                                    xfr_counter_release(&g_xfr_in_active);
                                    atomic_store_explicit(&entry->is_transferring, false, memory_order_release);
                                }
                                if (!started) {   /* no memory or no thread: what was asked for is asked again at the next tick, not at the retry time */
                                    if (whole) atomic_store_explicit(&rtx->xfr_retransfer, true, memory_order_release);
                                    if (asked) atomic_store_explicit(&entry->refresh_now, true, memory_order_release);
                                }
                            }
                        }
                    }
                }
                }
            }
            if (walk_all && dbdir()) {      /* 0.7 S3: the zones of the store that are in memory are in the attach table, not in the directories: a manual NOTIFY asked for one of them is looked for here (a table that grows during the walk: it starts again) */
                manual_notify_walk_t mw = { .now = now };
                (void)attach_walk(manual_notify_walk_fn, NULL, &mw);
            }
            g_tick_rotor++;
            xfr_expiry_end(now);
            rcu_aux_read_unlock();
            xfr_restore_note_timeouts(xfr_timeouts);
            release_zone_snapshot(snap);
        }
        release_config_snapshot(active);
      }
    }
    ctrl_wire_turn(&g_ctrl_wire);        /* (one request of a remote peer at most, after everything local) */
  }
  atomic_store_explicit(&g_control_kq, -1, memory_order_release);   /* (the workers trigger events on it: not on a closed, reused descriptor) */
  close(kq);
  pthread_exit(NULL);
}

