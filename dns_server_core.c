#define OPENSSL_SUPPRESS_DEPRECATED 1
#define STATIC_TEST
#include "dns_zone_parser.h"
#include "dns_config_parser.h"
#include "dns_utils.h"
#include "dns_said_once.h"
#include "dns_kq_retry.h"
#include "dns_siphash.h"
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
#include "dns_rrl.h"
#include "dns_tsig_acl.h"
#include "dns_priv_sandbox.h"
#include "dns_dynamic_update.h"
#include "dns_axfr_ixfr.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "dns_db_supervisor.h"
#include "dns_plugin_sup.h"
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_xfr_store.h"
#include "dns_store_status.h"
#include "dns_db_stream.h"
#include "dns_park.h"
#include "dns_alias.h"

// karidns
// Copyright (c) 2026 Noel Minamino. Made with AI Assistance(Gemini, Claude)
// License: MIT
// All codes are developed by Gemini Pro, Claude Sonnet with Human Idea and
// test.

// ============================================================================
// 1. 定数・マクロ・IPC定義
// ============================================================================
#define DNS_PORT 53
#define MAX_EVENTS 1024
#define BUFFER_SIZE 4096


#define MAX_BIND_ADDRS 64
_Static_assert(KARIDNS_LISTEN_MAX == MAX_BIND_ADDRS, "the parser's limit on listen addresses is the number of Frontend sockets");


config_rcu_t g_config_db;

server_config_t *acquire_config_snapshot(void) {
  return atomic_load_explicit(&g_config_db.active, memory_order_acquire);
}

void release_config_snapshot(server_config_t *snap) {
  (void)snap;
}

/* S6a: 退いた設定の解放。公開した設定の入れ替え (制御スレッドだけが行う) で退いた設定は、retire_epoch 以下の
 * 世代で読み取り区間に入ったスレッドがいなくなれば誰からも見えない (ワーカー、ロガー、ゾーン転送スレッドなど
 * 制御スレッド以外は設定を読み取り区間の中でだけ読み、ポインタを区間の外へ持ち出さない)。
 * 以前は次のリロードまで退いた設定を持ち続けて 2 世代ぶん確保していた。 */
bool config_standby_reap(bool wait) {
  if (!g_config_db.standby_pending) return true;
  if (wait ? !rcu_writer_wait_until_safe(g_config_db.retire_epoch, 10000)
           : !rcu_writer_is_safe(g_config_db.retire_epoch))
    return false;
  server_config_t *active = atomic_load_explicit(&g_config_db.active, memory_order_acquire);
  server_config_t *standby = (active == &g_config_db.config_a) ? &g_config_db.config_b : &g_config_db.config_a;
  free_server_config_fields(standby);
  g_config_db.standby_pending = false;
  g_config_db.standby_freed++;
  return true;
}
/* written once by the control thread (release); the workers and transfer threads read it (acquire) */
_Atomic int g_control_kq = -1;
int g_cwd_fd = -1;
STATIC_TEST const char *g_config_path = NULL;
static int g_cli_port_override = 0;
_Atomic int g_bound_workers = 0;
STATIC_TEST _Atomic bool g_privilege_drop_complete = false;
// 制御スレッドが SIGTERM / SIGINT を EVFILT_SIGNAL で受けられるようになった (backend_sig_handler)
STATIC_TEST _Atomic bool g_control_signals_ready = false;
// P5: バックエンドを fork したマネージャーの PID。SIGHUP はマネージャーから転送されたものだけでリロードする
static pid_t g_manager_pid = 0;

#define NUM_FRONTEND_ROUTERS 2
#define MAX_FRONTEND_ROUTERS KARIDNS_ROUTER_THREADS_MAX
#define MAX_WORKERS KARIDNS_WORKER_THREADS_MAX

// Frontend/Backend IPC用グローバル変数
STATIC_TEST int g_num_frontend_routers = NUM_FRONTEND_ROUTERS;
STATIC_TEST int g_ipc_fds[MAX_FRONTEND_ROUTERS][MAX_WORKERS][2];
STATIC_TEST int g_num_workers = 0;
/* udp-receive backend (B3 phase 2, dns_server_internal.h): the workers' own UDP sockets, made by the manager before the forks (open_backend_udp_sockets());
 * g_be_udp_count = 0 is udp-receive frontend.  A descriptor that a process gave up is -1 */
int g_be_udp_count = 0;
int g_be_udp_fds[MAX_WORKERS][MAX_BIND_ADDRS];
bool g_be_udp_wild[MAX_BIND_ADDRS];
router_src_t g_be_udp_src[MAX_BIND_ADDRS];
char g_startup_cwd[PATH_MAX] = "";
int g_notify_ipc[2];
/* NOTIFY の応答 (QR=1, OPCODE=4) を UDP ワーカーから制御スレッドへ渡す (Backend の中だけで使う) */
int g_notify_resp_ipc[2] = {-1, -1};
int g_control_sock = -1;
_Atomic(bool) g_frontend_alive = true;

time_t g_boot_time = 0;
time_t g_last_configured_time = 0;

/* D-12: karictl status に返す karidns 自身の値。起動時 (サンドボックスの前) に1回だけ取る */
static struct {
  struct utsname un;
  int ncpus;
} g_host_status_info;

/* The CPUs this process may run on: its affinity mask (cpuset(1), a jail's cpuset), not the CPUs of the machine.  Under `cpuset -l 0` on an 8-CPU host
 * 2 routers and 6 workers measured half the throughput of 1 and 1 (about 3 context switches per query).  Never below 1; the CPUs of the machine when
 * the mask cannot be read.  Taken before the sandbox (the Backend cannot ask). */
STATIC_TEST int usable_cpu_count(void) {
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  int cpus = n > 0 ? (int)n : 1;
#ifdef __FreeBSD__
  cpuset_t set;
  if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(set), &set) == 0 && CPU_COUNT(&set) >= 1) cpus = CPU_COUNT(&set);
#endif
  return cpus;
}

/* The thread counts for `cpus` usable CPUs: 1-3 CPUs: 1 router (1 worker on 1-2 CPUs, 2 on 3); 4 or more: half the CPUs as routers (4: 2 + 2, 8: 4 + 4,
 * 16: 8 + 8) and the rest as workers.  A router costs about as much CPU per query as a worker (4.2 us and 4.4 us measured, B3 phase 0: 2 routers and
 * 6 workers topped out at 550k qps with the routers at 90 % of a CPU each, 4 and 4 passed 600k), so the split follows 1:1.  Then the clamps
 * (MAX_FRONTEND_ROUTERS, MAX_WORKERS), then options { router-threads; worker-threads; } (already in range; 0 = not written) replace each count;
 * the default of the one that is not written does not depend on the one that is. */
STATIC_TEST void plan_threads(int cpus, uint32_t opt_routers, uint32_t opt_workers, int *routers, int *workers) {
  if (cpus < 1) cpus = 1;
  *routers = cpus <= 3 ? 1 : cpus / 2;
  if (*routers > MAX_FRONTEND_ROUTERS) *routers = MAX_FRONTEND_ROUTERS;
  *workers = cpus - *routers;
  if (*workers < 1) *workers = 1;
  if (*workers > MAX_WORKERS) *workers = MAX_WORKERS;
  if (opt_routers) *routers = (int)opt_routers;
  if (opt_workers) *workers = (int)opt_workers;
}

STATIC_TEST void capture_host_status_info(void) {
  if (uname(&g_host_status_info.un) != 0) memset(&g_host_status_info.un, 0, sizeof(g_host_status_info.un));
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  g_host_status_info.ncpus = n > 0 ? (int)n : 1;
}

_Atomic int g_xfers_running = ATOMIC_VAR_INIT(0);
_Atomic int g_tcp_clients = ATOMIC_VAR_INIT(0);
_Atomic int g_tcp_high_water = ATOMIC_VAR_INIT(0);

#ifdef KARIDNS_TEST_EVICT
/* TEST ONLY (karidns-evict and the coverage build, never a production build): `karictl xfr-delay <ms>` makes the TCP zone transfer dispatch wait this
 * long after it has read the zone's element, so that a test can take the zone out of memory or bring it in while a transfer request is being decided
 * (run_db_park_test.sh).  0: no wait. */
static _Atomic uint32_t g_test_xfr_delay_ms;
static void xfr_test_delay(void) {
  const uint32_t ms = atomic_load_explicit(&g_test_xfr_delay_ms, memory_order_relaxed);
  if (ms == 0) return;
  struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
  nanosleep(&ts, NULL);
}
/* TEST ONLY (as xfr-delay): `karictl xfr-fail thread|memory|off` makes the TCP zone transfer dispatch behave as if pthread_create() (XD_NO_THREAD) or the
 * allocation of the transfer's arguments (XD_NO_MEMORY) had failed, so that the refusal of those branches can be tested (run_xfr_dispatch_fault_test.sh). */
static _Atomic int g_test_xfr_fail;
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

#define response_log_enabled(cfg) ((cfg) && (cfg)->logging.responses_enabled)

resp_log_entry_t g_resp_log_ring[RESP_LOG_RING_SIZE];
_Atomic uint64_t g_resp_log_tail = ATOMIC_VAR_INIT(0);
_Atomic uint64_t g_resp_log_head = ATOMIC_VAR_INIT(0);

_Atomic bool g_qlog_circuit_broken = ATOMIC_VAR_INIT(false);
_Atomic(worker_ctx_t *) g_worker_ctxs = ATOMIC_VAR_INIT(NULL);
_Atomic int g_worker_count = ATOMIC_VAR_INIT(0);

/* The limit of the query log lines per second through one channel: its own `max-qps` when it was written and is above 0, else options
 * query-log-max-qps (0 there: 5000, as write_query_log() has always read it).  own_set / own = max_qps_specified / max_qps of a channel
 * (false / 0 for a built-in channel or none). */
static uint32_t qlog_channel_limit(uint32_t opt_qps, bool own_set, uint32_t own) {
    if (own_set && own > 0) return own;
    return opt_qps > 0 ? opt_qps : 5000;
}

/* The rate at which the workers put query log lines into the rings.  The rings feed every channel of `category queries`, and each channel has
 * its own limit (`max-qps` of the channel, else query-log-max-qps), so the rings must admit what the most generous channel allows -- the first
 * channel alone (this used to be the rule) would throttle the others below their own limit, or let a channel with a lower limit decide for all;
 * query_logger_thread_func() then holds each channel to its own limit (qlog_rate_admit()).  Without a configuration: 0. */
uint32_t get_effective_query_log_max_qps(const server_config_t *cfg) {
    if (!cfg) return 0;
    const log_cat_cfg_t *cat = &cfg->logging.cat[LOGC_QUERIES];
    /* a built-in channel (or the default channel of `querylog yes` alone) has no max-qps of its own: the options value */
    uint32_t best = qlog_channel_limit(cfg->query_log_max_qps, false, 0);
    if (cat->n > 0) best = 0;
    for (int k = 0; k < cat->n; k++) {
        const log_channel_t *ch = NULL;
        for (const log_channel_t *c = cfg->logging.channels; c; c = c->next)
            if (c->name && strcmp(c->name, cat->name[k]) == 0) { ch = c; break; }   /* the newest definition, as the parser binds the name */
        uint32_t lim = qlog_channel_limit(cfg->query_log_max_qps, ch && ch->max_qps_specified, ch ? ch->max_qps : 0);
        if (lim > best) best = lim;
    }
    return best;
}

/* One line for a channel whose limit is `limit` per second: true = write it.  *sec / *count are the channel's second and the lines it has
 * written in it (the logger thread, which is the only caller, keeps one pair for each channel of the route). */
STATIC_TEST bool qlog_rate_admit(time_t now, time_t *sec, uint32_t *count, uint32_t limit) {
    if (*sec != now) {
        *sec = now;
        *count = 0;
    }
    if (*count >= limit) return false;
    (*count)++;
    return true;
}

void inc_tcp_clients(void) {
    int current = atomic_fetch_add_explicit(&g_tcp_clients, 1, memory_order_relaxed) + 1;
    int high = atomic_load_explicit(&g_tcp_high_water, memory_order_relaxed);
    while (current > high) {
        if (atomic_compare_exchange_weak_explicit(&g_tcp_high_water, &high, current, memory_order_relaxed, memory_order_relaxed)) {
            break;
        }
    }
}
void dec_tcp_clients(void) {
    atomic_fetch_sub_explicit(&g_tcp_clients, 1, memory_order_relaxed);
}


// -p の値の判定。全体が 10 進数字だけのときだけポート番号として扱う
// (先頭1文字だけで判定すると "1.pid" のような PID ファイル名がポートになる)。
// 戻り値: 1 = ポート (*port_out に格納), 0 = 数字以外を含む (PID ファイル), -1 = 範囲外のポート番号
int parse_cli_port_arg(const char *val, int *port_out) {
  if (!val || !*val) return 0;
  for (const char *p = val; *p; p++) {
    if (!isdigit((unsigned char)*p)) return 0;
  }
  char *end = NULL;
  errno = 0;
  long v = strtol(val, &end, 10);
  if (errno != 0 || *end != '\0' || v < 1 || v > 65535) return -1;
  if (port_out) *port_out = (int)v;
  return 1;
}

// リスニングソケットの bind() 失敗時にログへ添えるヒント。
const char *bind_error_hint(int err, int port) {
  if (err == EACCES && port > 0 && port < 1024)
    return " (ports below 1024 require root privileges: start karidns as root, "
           "or use a port >= 1024 such as 'port 10053;' / -p 10053)";
  if (err == EADDRINUSE)
    return " (address already in use by another process)";
  if (err == EADDRNOTAVAIL)
    return " (address is not configured on this host)";
  return "";
}

/* The socket address of one entry of server_config_t.listen (config_build_listen()).  The UDP sockets of the Frontend, the TCP sockets
 * of the workers and the start-up check all open the addresses of that list and nothing else. */
static socklen_t listen_addr_sockaddr(const listen_addr_t *la, struct sockaddr_storage *ss) {
  memset(ss, 0, sizeof(*ss));
  if (la->family == AF_INET) {
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    a4->sin_family = AF_INET;
    memcpy(&a4->sin_addr, la->addr, 4);
    a4->sin_port = htons(la->port);
    return sizeof(*a4);
  }
  struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
  a6->sin6_family = AF_INET6;
  memcpy(&a6->sin6_addr, la->addr, 16);
  a6->sin6_port = htons(la->port);
  return sizeof(*a6);
}

// ワーカースレッドのTCPリスニングソケットの bind() 失敗数。
// Backendは全ワーカーのbind完了後にこれを確認し、1件でもあれば起動を中止する。
STATIC_TEST _Atomic int g_tcp_bind_failures = 0;
// 起動に失敗したワーカースレッドの数 (X-33)。1 本でもあれば起動を中止する。
STATIC_TEST _Atomic int g_worker_start_failures = 0;

STATIC_TEST void auxlog_changed(void);   /* 0.7 M2 (below, with the control commands) */

/* 0.7: the longest the routers, the connect broker and the manager sleep with nothing to do (their loops): below vm.swap_idle_threshold1 of FreeBSD 14 (2 s), so that they are never
 * swapped out (CI flake rows 9 and 90, the routers' loop) */
#define KARIDNS_AUX_WAKE_MS 1000

// Broker
STATIC_TEST int g_broker_sock = -1;
STATIC_TEST pid_t g_broker_pid = -1;
STATIC_TEST char g_pid_file_path[1024];   /* defined below, with the supervisor's state */
STATIC_TEST int g_pid_fd;

/* false (logged): there is no broker (the socket pair or the fork failed), or the Backend's end of its socket kept wider rights than it needs
 * (review 2026-11-23 A-L1: it was not checked; the broker connects wherever it is asked to).  main() refuses the start: without a broker the
 * transfers, the forward zones and dnstap failed quietly before. */
__attribute__((unused)) STATIC_TEST bool start_connect_broker(void) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) < 0) {   /* (F-B2: no exec'd child inherits it) */
    syslog(LOG_CRIT, "[Broker] cannot create the connect broker's socket pair: %m");
    return false;
  }

  /* [SEC] このブローカー子プロセスが行うのは socket()+connect() の代行
   * だけであり、いずれもroot権限を必要としない。しかし従来はfork時点の
   * 実効ユーザー(多くの構成ではroot)のまま無期限に稼働し続けていた。
   * ブローカーはCapsicumサンドボックス突入後のワーカーからも
   * (family, type, addr) を渡すだけで任意の相手へconnect()させられる
   * ため、万一呼び出し側(サンドボックス内のワーカー)が何らかのバグで
   * 攻撃者に汚染された場合、本来Capsicumが塞ぐはずの「新規ソケット
   * 作成」をroot権限のまま代行してしまう"特権エスカレーション用の
   * オラクル"になり得る。connect()自体に特権は不要なため、fork直後・
   * 要求ループ開始前に、サーバ本体と同じ実行ユーザーへ降格する。
   * 降格に失敗した場合は稼働を継続させず終了する(fail-closed)。 */
  /* 降格先は main() が起動時に解決した g_run_identity (O-18: ここで名前を引き直さない) */
  bool need_drop = (geteuid() == 0);

  gc_snapshot_wait_idle();
  pid_t pid = fork();
  if (pid < 0) {
    syslog(LOG_CRIT, "[Broker] cannot fork the connect broker: %m");
    close(sv[0]);
    close(sv[1]);
    return false;
  }
  if (pid == 0) {
    dns_thread_name("kd-broker");
    klog_set_role(KLOG_ROLE_AUX);
    close(sv[0]);
    /* the PID file is locked before the broker is started (M4): its lock must go with the manager, as in the other children */
    g_pid_file_path[0] = '\0';
    if (g_pid_fd >= 0) {
      close(g_pid_fd);
      g_pid_fd = -1;
    }
    if (need_drop) {
      char id_err[256];
      if (!g_run_identity.privileged || !g_run_identity.has_user ||
          !apply_run_identity_id(&g_run_identity, id_err, sizeof(id_err))) {
        syslog(LOG_ERR, "[Broker] Failed to drop privileges; refusing to run as root");
        close(sv[1]);
        _exit(1);
      }
    }
    if (!logging_drop_fchown()) {
      syslog(LOG_ERR, "[Broker] Cannot take the fchown right off the log descriptors; refusing to run");
      close(sv[1]);
      _exit(1);
    }
    /* AF_UNIX で connect してよいのは起動時に設定された dnstap ソケットだけ (再接続用)。
     * それ以外のローカルソケットへ実行ユーザーとして接続させる口にはしない。 */
    char allowed_unix_path[sizeof(((struct sockaddr_un *)0)->sun_path)] = "";
    if (g_config_db.config_a.dnstap.enabled && g_config_db.config_a.dnstap.socket_path)
      strlcpy(allowed_unix_path, g_config_db.config_a.dnstap.socket_path, sizeof(allowed_unix_path));
    broker_req_t req;
    for (;;) {
      /* a wake-up at least once a second, so that FreeBSD 14 never swaps the idle broker out (the routers' loop says why): the connect of a transfer or a NOTIFY over TCP
       * would wait for the swap-in.  The request is read only when it has come (poll), so a wake-up never cuts one */
      struct pollfd bp = { .fd = sv[1], .events = POLLIN, .revents = 0 };
      const int pr = poll(&bp, 1, KARIDNS_AUX_WAKE_MS);
      if (pr == 0 || (pr < 0 && errno == EINTR)) continue;
      if (pr < 0 || recv(sv[1], &req, sizeof(req), MSG_WAITALL) != sizeof(req)) break;
      if (req.family == BROKER_REQ_LOGSTATE) {
        /* 0.7 M2: the debug level and the logging runtime of the Backend (dns_log_state.h; checked there as hostile input).  A length that
         * is not one of a record leaves the stream without a known boundary: the broker ends, as when a request is cut */
        static uint8_t rec[KLS_MAX];
        if (req.type < KLS_HEADER_LEN || req.type > KLS_MAX || recv(sv[1], rec, (size_t)req.type, MSG_WAITALL) != req.type) {
          syslog(LOG_ERR, "[Broker] A logging state from the Backend has a length that is not one of a record; the broker stops");
          break;
        }
        char ok = klog_state_apply(rec, (size_t)req.type, "Broker") ? 0 : 1;
        if (send(sv[1], &ok, 1, MSG_NOSIGNAL) != 1) break;
        continue;
      }
      size_t addr_len = 0;
      /* defence in depth against a compromised Backend: the address has to be of the family asked for, have a port, and not be a multicast
       * address (a TCP / UDP peer is never one); the sockets themselves are socket() + connect() of this unprivileged process only */
      const struct sockaddr *req_sa = (const struct sockaddr *)&req.addr;
      if (req.family == AF_INET && req_sa->sa_family == AF_INET) {
        const struct sockaddr_in *r4 = (const struct sockaddr_in *)&req.addr;
        if (r4->sin_port != 0 && !IN_MULTICAST(ntohl(r4->sin_addr.s_addr))) addr_len = sizeof(struct sockaddr_in);
      } else if (req.family == AF_INET6 && req_sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *r6 = (const struct sockaddr_in6 *)&req.addr;
        if (r6->sin6_port != 0 && !IN6_IS_ADDR_MULTICAST(&r6->sin6_addr)) addr_len = sizeof(struct sockaddr_in6);
      } else if (req.family == AF_UNIX && req.type == SOCK_STREAM && allowed_unix_path[0] != '\0') {
        struct sockaddr_un *sun = (struct sockaddr_un *)&req.addr;
        sun->sun_path[sizeof(sun->sun_path) - 1] = '\0';
        if (sun->sun_family == AF_UNIX && strcmp(sun->sun_path, allowed_unix_path) == 0)
          addr_len = sizeof(struct sockaddr_un);
      }
      if (addr_len == 0)
        logev_post(LOGC_GENERAL, 1, NULL, 0, "[Broker] A connect request of the Backend is refused: family %d, type %d is no address the broker "
                                             "connects to", req.family, req.type);
      int sock = addr_len > 0 ? socket(req.family, req.type, 0) : -1;
      int ret = -1;
      if (sock >= 0) {
        if (req.type == SOCK_STREAM && req.family != AF_UNIX) {
          /* zone-tcp-window / zone-tcp-sndbuf (または tcp-window): connect() 前なので
           * SYN で通知する初期ウィンドウから効く */
          if (req.tcp_opts.rcvbuf > 0)
            setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &req.tcp_opts.rcvbuf, sizeof(int));
          if (req.tcp_opts.sndbuf > 0)
            setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &req.tcp_opts.sndbuf, sizeof(int));
        }
        /* O-04: 接続の完了はここでは待たない。非ブロッキングで connect() を始めた fd を
         * すぐ返し、完了待ち (と TCP_MAXSEG) は要求側が自分の期限で行う。待っている間に
         * 他の要求 (別のゾーン転送や forward) がブローカーで止まらない。 */
        fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
        /* transfer-source / primaries source (batch 4): bind the local address (port 0) before connect().  Only an address that was in the
         * configuration when the server started is accepted -- the broker must not bind whatever a compromised Backend names -- and a bind
         * that fails fails the connection (the transfer is not made from another address than the operator asked for). */
        bool src_ok = true;
        if (req.type == SOCK_STREAM && req.family != AF_UNIX && req.tcp_opts.has_src) {
          /* a transfer source, or a NOTIFY source (a NOTIFY over TCP leaves from the address of the UDP one) */
          if (!config_xfr_source_allowed(req.family, req.tcp_opts.src, true) && !config_xfr_source_allowed(req.family, req.tcp_opts.src, false)) {
            src_ok = false;
          } else if (req.family == AF_INET) {
            struct sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            memcpy(&sin.sin_addr, req.tcp_opts.src, sizeof(sin.sin_addr));
            src_ok = bind(sock, (struct sockaddr *)&sin, sizeof(sin)) == 0;
          } else {
            struct sockaddr_in6 sin6;
            memset(&sin6, 0, sizeof(sin6));
            sin6.sin6_family = AF_INET6;
            memcpy(&sin6.sin6_addr, req.tcp_opts.src, sizeof(sin6.sin6_addr));
            src_ok = bind(sock, (struct sockaddr *)&sin6, sizeof(sin6)) == 0;
          }
        }
        if (src_ok) {
          ret = connect(sock, (struct sockaddr *)&req.addr, addr_len);
          if (ret < 0 && errno == EINPROGRESS)
            ret = 0;
        }
      }
      if (ret == 0) {
        struct msghdr msg = {0};
        struct cmsghdr *cmsg;
        char buf[CMSG_SPACE(sizeof(int))];
        memset(buf, 0, sizeof(buf));
        char data[1] = {0};
        struct iovec io = {.iov_base = data, .iov_len = 1};
        msg.msg_iov = &io;
        msg.msg_iovlen = 1;
        msg.msg_control = buf;
        msg.msg_controllen = sizeof(buf);
        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        *(int *)CMSG_DATA(cmsg) = sock;
        sendmsg(sv[1], &msg, 0);
      } else {
        char data[1] = {1};
        struct iovec io = {.iov_base = data, .iov_len = 1};
        struct msghdr msg = {.msg_iov = &io, .msg_iovlen = 1};
        sendmsg(sv[1], &msg, 0);
      }
      if (sock >= 0)
        close(sock);
    }
    close(sv[1]);
    exit(0);
  }
  close(sv[1]);
  g_broker_sock = sv[0];
  g_broker_pid = pid;
  cap_rights_t broker_rights;
  cap_rights_init(&broker_rights, CAP_SEND, CAP_RECV, CAP_EVENT, CAP_FCNTL, CAP_SHUTDOWN);   /* CAP_SHUTDOWN: broker_connect_opts() ends a conversation that lost a message */
  if (!limit_fd_rights(g_broker_sock, &broker_rights, "connect broker socket")) {
    close(g_broker_sock);                     /* (the broker reads the end of the stream and exits) */
    g_broker_sock = -1;
    return false;
  }
  return true;
}

int broker_connect(int family, int type, struct sockaddr *addr,
                   size_t addr_len) {
  return broker_connect_opts(family, type, addr, addr_len, NULL);
}

/* ブローカーから受け取った、接続を始めたばかりの fd の完了を待つ。
 * 成功時は TCP_MAXSEG を当て、ブロッキングモードへ戻して true。 */
static bool broker_finish_connect(int fd, int type, const tcp_sockopts_t *tcp_opts) {
  int timeout_ms = (tcp_opts && tcp_opts->connect_timeout_ms > 0) ? tcp_opts->connect_timeout_ms
                                                                    : BROKER_CONNECT_TIMEOUT_MS;
  struct pollfd pfd = { .fd = fd, .events = POLLOUT };
  int pr;
  do {
    pr = poll(&pfd, 1, timeout_ms);
  } while (pr < 0 && errno == EINTR);
  if (pr <= 0)
    return false;
  int so_error = 0;
  socklen_t elen = sizeof(so_error);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &elen) != 0 || so_error != 0)
    return false;
#ifdef TCP_MAXSEG
  /* zone-tcp-mss / tcp-mss: 確立後に送信 MSS を下げる (apply_tcp_mss() と同じ理由) */
  if (type == SOCK_STREAM && tcp_opts && tcp_opts->mss > 0)
    setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &tcp_opts->mss, sizeof(int));
#else
  (void)type;
#endif
  fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK);
  return true;
}

/* 要求と応答の対応を保つためだけの排他。ブローカーは connect() の完了を待たずに
 * 応答するので、保持するのは2回のシステムコールの間だけ (O-04)。 */
static pthread_mutex_t broker_lock = PTHREAD_MUTEX_INITIALIZER;

/* 0.7 M2: a KLS1 record for the broker (BROKER_REQ_LOGSTATE): the request, the record, the one-byte answer, under the lock of the connect
 * requests so that the stream keeps its order.  The broker answers at once (it does nothing else meanwhile); a failure ends the conversation
 * for good, as in broker_connect_opts().  true: the broker took it. */
bool broker_send_logstate(const uint8_t *rec, size_t n) {
  if (g_broker_sock < 0 || n == 0 || n > KLS_MAX) return false;
  broker_req_t req;
  memset(&req, 0, sizeof(req));
  req.family = BROKER_REQ_LOGSTATE;
  req.type = (int)n;
  struct iovec iov[2] = { { &req, sizeof(req) }, { (void *)(uintptr_t)rec, n } };
  struct msghdr mh;
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = iov;
  mh.msg_iovlen = 2;
  pthread_mutex_lock(&broker_lock);
  ssize_t sr;
  do {
    sr = sendmsg(g_broker_sock, &mh, MSG_NOSIGNAL);
  } while (sr < 0 && errno == EINTR);
  char ans = 1;
  ssize_t rr = -1;
  if (sr == (ssize_t)(sizeof(req) + n)) {
    do {
      rr = recv(g_broker_sock, &ans, 1, 0);
    } while (rr < 0 && errno == EINTR);
  }
  if (rr != 1) shutdown(g_broker_sock, SHUT_RDWR);
  pthread_mutex_unlock(&broker_lock);
  return rr == 1 && ans == 0;
}

int broker_connect_opts(int family, int type, struct sockaddr *addr,
                        size_t addr_len, const tcp_sockopts_t *tcp_opts) {
  if (g_broker_sock < 0)
    return -1;
  if (addr_len > sizeof(struct sockaddr_storage))
    return -1;
  broker_req_t req;
  memset(&req, 0, sizeof(req));
  req.family = family;
  req.type = type;
  memcpy(&req.addr, addr, addr_len);
  if (tcp_opts) req.tcp_opts = *tcp_opts;
  pthread_mutex_lock(&broker_lock);
  /* One request, one reply, in order: if a request or its reply is lost half way, the next caller would get the reply of this one
   * (a socket to another peer).  An interrupted call is repeated; any other failure ends the conversation for good (shutdown() makes
   * every later send / recvmsg fail), because nothing says whether the broker has answered. */
  ssize_t sr;
  do {
    sr = send(g_broker_sock, &req, sizeof(req), 0);
  } while (sr < 0 && errno == EINTR);
  if (sr != (ssize_t)sizeof(req)) {
    shutdown(g_broker_sock, SHUT_RDWR);
    pthread_mutex_unlock(&broker_lock);
    return -1;
  }
  struct msghdr msg = {0};
  char buf[CMSG_SPACE(sizeof(int))];
  memset(buf, 0, sizeof(buf));
  char data[1] = {1};
  struct iovec io = {.iov_base = data, .iov_len = 1};
  msg.msg_iov = &io;
  msg.msg_iovlen = 1;
  msg.msg_control = buf;
  msg.msg_controllen = sizeof(buf);
  ssize_t rr;
  do {
    rr = recvmsg(g_broker_sock, &msg, 0);
  } while (rr < 0 && errno == EINTR);
  if (rr <= 0) {                                /* error, or the broker is gone: the reply is not known */
    shutdown(g_broker_sock, SHUT_RDWR);
    pthread_mutex_unlock(&broker_lock);
    return -1;
  }
  int fd = -1;
  /* one descriptor is kept; CMSG_SPACE() rounds the buffer up so that a second one fits, and it (any other) is closed (0.6.2) */
  recv_take_rights(&msg, &fd, 1);
  pthread_mutex_unlock(&broker_lock);
  if (data[0] != 0) {                           /* the broker refused: close a descriptor that came with the answer anyway */
    if (fd >= 0) close(fd);
    return -1;
  }
  if (fd >= 0 && !broker_finish_connect(fd, type, tcp_opts)) {
    close(fd);
    return -1;
  }
  return fd;
}

/* ip_port_t(文字列IP+ポート)を sockaddr_storage へ変換する共通ヘルパー。
 * 戻り値: 成功時 sockaddr の実サイズ(sizeof(sockaddr_in) 等)、
 *         IPアドレスとして解釈できなければ 0。 */
size_t resolve_ip_port_to_sockaddr(const char *ip, int port,
                                   struct sockaddr_storage *out) {
  memset(out, 0, sizeof(*out));
  uint8_t a[16];
  const int fam = ip_text_parse(ip, a);           /* (inet_pton() AF_INET, then AF_INET6; the client's text on the query path without it: dns_cidr.h) */
  if (fam == AF_INET) {
    out->ss_family = AF_INET;
    memcpy(&((struct sockaddr_in *)out)->sin_addr, a, 4);
    ((struct sockaddr_in *)out)->sin_port = htons(port > 0 ? port : 53);
    return sizeof(struct sockaddr_in);
  }
  if (fam == AF_INET6) {
    out->ss_family = AF_INET6;
    memcpy(&((struct sockaddr_in6 *)out)->sin6_addr, a, 16);
    ((struct sockaddr_in6 *)out)->sin6_port = htons(port > 0 ? port : 53);
    return sizeof(struct sockaddr_in6);
  }
  return 0;
}
// ============================================================================
// 3. パーサー・各種ユーティリティ
// ============================================================================




int read_dns_tcp_message(int fd, tcp_stream_ctx_t *ctx, uint8_t **msg_out,
                         uint16_t *len_out) {
  while (1) {
    if (ctx->read_deadline && time(NULL) >= ctx->read_deadline) return -1;   /* max-transfer-time-in, also inside one message */
    if (ctx->state == TCP_STATE_READ_LEN) {
      ssize_t n =
          recv(fd, &ctx->buf[ctx->accumulated], 2 - ctx->accumulated, 0);
      if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
          return 0;
        return -1;
      }
      if (n == 0)
        return -1;
      ctx->accumulated += n;
      if (ctx->accumulated == 2) {
        ctx->msg_len = (ctx->buf[0] << 8) | ctx->buf[1];
        ctx->accumulated = 0;
        if (ctx->msg_len == 0) {
          *msg_out = &ctx->buf[2];
          *len_out = 0;
          ctx->state = TCP_STATE_READ_LEN;
          return 1;
        }
        ctx->state = TCP_STATE_READ_BODY;
      }
    }
    if (ctx->state == TCP_STATE_READ_BODY) {
      ssize_t n = recv(fd, &ctx->buf[2 + ctx->accumulated],
                       ctx->msg_len - ctx->accumulated, 0);
      if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
          return 0;
        return -1;
      }
      if (n == 0)
        return -1;
      ctx->accumulated += n;
      if (ctx->accumulated == ctx->msg_len) {
        *msg_out = &ctx->buf[2];
        *len_out = ctx->msg_len;
        ctx->state = TCP_STATE_READ_LEN;
        ctx->accumulated = 0;
        return 1;
      }
    }
  }
}

// ============================================================================
// 9. AXFR専用バックグラウンドスレッド (Detached)


// ============================================================================
// 10. Logging
// ============================================================================

/* 実行ユーザー(options { user / group })へ引き渡すログの所有者を求める。
 * root起動かつ user 指定時以外は (uid_t)-1 (所有者変更なし)。
 * O-18: main() が起動時に解決した g_run_identity を使う (user/group の変更は再起動が
 * 必要な設定なので、reload 時の設定から引き直さない)。 */
static void resolve_log_owner(uid_t *uid, gid_t *gid) {
  *uid = (uid_t)-1;
  *gid = (gid_t)-1;
  if (geteuid() == 0 && g_run_identity.has_user) {
    *uid = g_run_identity.uid;
    *gid = g_run_identity.gid;
  }
}

/* root起動時: ログファイルの親ディレクトリが無ければ作成し、このとき作ったディレクトリだけを
 * target_uid の所有にする。既にあるディレクトリの所有者は変えない (P2: 運用者が用意した
 * ディレクトリを root 権限で実行ユーザーのものにしない。BIND と同じく、既存のディレクトリは
 * 運用者が実行ユーザーが書ける状態にしておく。docs/karidns.md "logging")。 */
/* The directories this process created (startup opens the logs first and hands them over later, hand_off_logging_channels():
 * the second call finds the directory there and must still know that it made it). */
#define LOG_DIRS_CREATED_MAX 64
static char g_log_dirs_created[LOG_DIRS_CREATED_MAX][PATH_MAX];
static int g_log_dirs_created_n;

static bool log_dir_was_created(const char *dir) {
  for (int i = 0; i < g_log_dirs_created_n; i++)
    if (strcmp(g_log_dirs_created[i], dir) == 0) return true;
  return false;
}

static void prepare_log_dir(const char *file_path, uid_t target_uid, gid_t target_gid) {
  if (geteuid() != 0)
    return;
  char dirbuf[PATH_MAX], basebuf[PATH_MAX];
  if (split_path_for_openat(file_path, dirbuf, sizeof(dirbuf), basebuf, sizeof(basebuf))) {
    if (dirbuf[0] != '\0' && strcmp(dirbuf, ".") != 0) {
      /* [SEC] 以前は stat(dirbuf) -> mkdir(dirbuf) -> chown(dirbuf) と
       * パス文字列を都度再解決していたため、各呼び出しの間に
       * dirbuf を(攻撃者が書き込み可能な親ディレクトリ経由で)
       * シンボリックリンクへ差し替えられると、root権限で任意の
       * パス(例: /etc 配下)の所有者をサービス実行ユーザーへ
       * 変更されてしまうTOCTOUレースが存在した(CWE-367)。
       * ここでは親ディレクトリのfdを取得した上でmkdirat/openatを
       * 用い、最終的にO_NOFOLLOWで開いたディレクトリfdに対して
       * のみfchown()する。シンボリックリンクが置かれていた場合は
       * openatがELOOPで失敗し、所有者変更は行われない
       * (fail-closed)。 */
      char parent_buf[PATH_MAX], leaf_buf[PATH_MAX];
      int pfd = -1;
      const char *leaf = NULL;
      if (strcmp(dirbuf, "/") == 0) {
        pfd = -1; /* ルートは対象外 */
      } else if (split_path_for_openat(dirbuf, parent_buf, sizeof(parent_buf), leaf_buf, sizeof(leaf_buf))) {
        const char *popen_path = parent_buf[0] ? parent_buf : "/";
        pfd = open(popen_path, O_DIRECTORY | O_CLOEXEC | O_RDONLY);
        leaf = leaf_buf;
      }
      if (pfd >= 0 && leaf) {
        /* P2: only a directory this call made is handed to the run user; an existing one (EEXIST, or a
         * failure that openat below then explains) keeps its owner */
        bool created = mkdirat(pfd, leaf, 0755) == 0;
        if (created && g_log_dirs_created_n < LOG_DIRS_CREATED_MAX && strlen(dirbuf) < PATH_MAX)
          strcpy(g_log_dirs_created[g_log_dirs_created_n++], dirbuf);
        bool mine = created || log_dir_was_created(dirbuf);
        int ddfd = openat(pfd, leaf, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
        if (ddfd >= 0) {
          if (mine && target_uid != (uid_t)-1)
            fchown(ddfd, target_uid, target_gid);
          close(ddfd);
        }
        close(pfd);
      }
    }
  }
}

/* log_open_channels() (below) opens every channel of the runtime that has a file.  Start-up: a file that cannot be opened stops the
 * start, a reload that cannot open one is refused.  hand_off=false: the owner of directories and files is not changed.
 * 起動時は daemonize() 前にこれで open だけを済ませ、所有者の引き渡しは
 * pid file / 制御ソケットのディレクトリ検証 (ensure_priv_dir_safe) の後に
 * hand_off_logging_channels() で行う (ログと pid file が同じディレクトリの
 * 場合、先に実行ユーザーへ chown すると検証が失敗するため)。 */
/* P3: a log file that was just opened (O_CREAT | O_APPEND, through the directory fd) is written to, and as root
 * handed to the run user with fchown().  Only a plain file with one link whose owner is root, the user karidns runs
 * as now, or the run user it will drop to is accepted: a hard link planted at the log path would otherwise let the
 * file it points to be appended to and handed over.  Returns the file's size, or -1 (logged) when it is refused. */
static off_t log_file_accept(int fd, const char *path, uid_t target_uid) {
  struct stat st;
  const char *why = NULL;
  char detail[96] = "";
  if (fstat(fd, &st) != 0) {
    snprintf(detail, sizeof(detail), "fstat: %s", strerror(errno));
    why = detail;
  } else if (!S_ISREG(st.st_mode)) {
    why = "not a regular file";
  } else if (st.st_nlink != 1) {
    snprintf(detail, sizeof(detail), "it has %u links (a hard link?)", (unsigned)st.st_nlink);
    why = detail;
  } else if (st.st_uid != 0 && st.st_uid != geteuid() && (target_uid == (uid_t)-1 || st.st_uid != target_uid)) {
    snprintf(detail, sizeof(detail), "owned by uid %u, neither root nor the user karidns runs as", (unsigned)st.st_uid);
    why = detail;
  }
  if (why) {
    syslog(LOG_ERR, "[Logging] Refusing to use log file '%s': %s", path, why);
    fprintf(stderr, "[ERROR] [Logging] Refusing to use log file '%s': %s\n", path, why);
    return -1;
  }
  return st.st_size;
}

/* The built-in default_debug (karidns.run) that cannot be used: a warning, and a null channel.  BIND treats named.run that cannot be opened the
 * same way (isc_log_doit() skips the channel); a start or a reload never fails for it, and a later reload tries again. */
static void log_debug_file_unusable(log_channel_t *ch, const char *why) {
  syslog(LOG_WARNING, "[Logging] The debug file '%s' (built-in channel default_debug) is not used: %s; the debug output goes only to the "
                      "channels of the logging statement", ch->file_path, why);
  ch->dest = LOGDEST_NULL;
}

/* 0.7: the built-in default_debug (karidns.run in options { directory }).  That directory holds the configuration, the zone files, the loader's
 * state and an SQLite file, so no descriptor of it is cached for writing (the Backend would carry it into the sandbox): the start opens the file
 * by its path (open_without_dir_cache()), with the rights a line needs.  It is never rolled; a reload in the sandbox takes the descriptor of the
 * runtime in use (the same path; the path changes only with options { directory }, which needs a restart).  A reload that needs it when the
 * start did not open it (no category wrote to it then) leaves it null with a warning: a restart opens it.  Outside capability mode (the start,
 * the unit tests) it is opened by its path every time. */
static void log_open_debug_file(log_channel_t *ch, uid_t run_uid, uid_t target_uid, gid_t target_gid) {
  if (atomic_load_explicit(&g_capsicum_enabled, memory_order_acquire)) {
    ch->fd = log_runtime_dup_debug_fd(ch->file_path);
    if (ch->fd < 0) {
      log_debug_file_unusable(ch, "it was not open before (a reload in the sandbox cannot open it); it is used after a restart");
      return;
    }
  } else {
    const int fl = O_WRONLY | O_APPEND | O_NONBLOCK;   /* (a FIFO there must not hold the start in open()) */
    ch->fd = open_without_dir_cache(ch->file_path, fl, 0644);
    if (ch->fd < 0 && errno == ENOENT) {
      ch->fd = open_without_dir_cache(ch->file_path, fl | O_CREAT | O_EXCL, 0644);
      if (ch->fd >= 0) ch->created = true;
      else if (errno == EEXIST) ch->fd = open_without_dir_cache(ch->file_path, fl, 0644);
    }
    if (ch->fd < 0) {
      log_debug_file_unusable(ch, strerror(errno));
      return;
    }
    cap_rights_t rights;
    cap_rights_init(&rights, CAP_WRITE, CAP_SEEK, CAP_FSTAT, CAP_FCHOWN);   /* (CAP_FCHOWN until the hand-off: logging_drop_fchown()) */
    if (cap_rights_limit(ch->fd, &rights) != 0 && errno != ENOSYS) {
      int e = errno;
      close(ch->fd);
      ch->fd = -1;
      log_debug_file_unusable(ch, strerror(e));
      return;
    }
  }
  off_t size = log_file_accept(ch->fd, ch->file_path, run_uid);
  if (size < 0) {
    close(ch->fd);
    ch->fd = -1;
    log_debug_file_unusable(ch, "it was refused (see the message before)");
    return;
  }
  if (geteuid() == 0 && target_uid != (uid_t)-1) fchown(ch->fd, target_uid, target_gid);
  ch->current_size = size;
}

/* 0.7 M2: the files (and directories) of `list` that this process made at the start, handed to the run user through their descriptors (and the
 * directory descriptors prepare_log_dir() opens with O_NOFOLLOW): what hand_off_logging_channels() would have done, for a start that is
 * refused before it.  A file that was there before keeps its owner, as on any refused start; nothing is unlinked, nothing is changed by path.
 * Only as root with a run user (otherwise every file is already the user's own). */
static void log_hand_off_created(log_channel_t *list) {
  if (geteuid() != 0) return;
  uid_t uid;
  gid_t gid;
  resolve_log_owner(&uid, &gid);
  if (uid == (uid_t)-1) return;
  for (log_channel_t *ch = list; ch; ch = ch->next) {
    if (ch->dest != LOGDEST_FILE || !ch->file_path) continue;
    prepare_log_dir(ch->file_path, uid, gid);           /* (a directory this process made, also for a file that could not be opened) */
    if (ch->fd < 0 || !ch->created) continue;
    if (log_file_accept(ch->fd, ch->file_path, uid) >= 0 && fchown(ch->fd, uid, gid) != 0)
      syslog(LOG_WARNING, "[Logging] Could not hand log file '%s' to the run user: %s", ch->file_path, strerror(errno));
  }
}

int log_open_channels(log_channel_t *list, bool hand_off) {
  bool hard = false, restart = false;
  uid_t target_uid = (uid_t)-1;
  gid_t target_gid = (gid_t)-1;
  uid_t run_uid, run_gid;
  resolve_log_owner(&run_uid, &run_gid);   /* the run user: the owner of a log file from an earlier start (P3) */
  if (hand_off) {
    target_uid = run_uid;
    target_gid = run_gid;
  }

  for (log_channel_t *ch = list; ch; ch = ch->next) {
    if (ch->dest != LOGDEST_FILE || !ch->file_path)
      continue;
    prepare_log_dir(ch->file_path, target_uid, target_gid);

    /* 0.7 M2: an existing file is opened as it is; only a missing one is created (O_EXCL), and the channel remembers that this process made
     * it (log_hand_off_created(): a refused start hands it to the run user instead of leaving it root-owned) */
    ch->created = false;
    if (ch->debug_only) {
      log_open_debug_file(ch, run_uid, target_uid, target_gid);
      continue;
    }
    ch->fd = open_via_dir_cache(ch->file_path, O_WRONLY | O_APPEND, 0644, true);
    if (ch->fd < 0 && errno == ENOENT) {
      ch->fd = open_via_dir_cache(ch->file_path, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0644, true);
      if (ch->fd >= 0) ch->created = true;
      else if (errno == EEXIST) ch->fd = open_via_dir_cache(ch->file_path, O_WRONLY | O_APPEND, 0644, true);   /* (made by someone meanwhile) */
    }
    if (ch->fd >= 0) {
      off_t size = log_file_accept(ch->fd, ch->file_path, run_uid);
      if (size < 0) {
        close(ch->fd);
        ch->fd = -1;
        hard = true;
      } else {
        if (geteuid() == 0 && target_uid != (uid_t)-1) {
          fchown(ch->fd, target_uid, target_gid);
        }
        ch->current_size = size;
      }
    } else {
      int open_errno = errno;
#ifdef ENOTCAPABLE
      /* a reload names a directory that was not opened before the sandbox: nothing can open it now, a restart can */
      if (open_errno == ENOTCAPABLE && atomic_load_explicit(&g_capsicum_enabled, memory_order_acquire)) {
        syslog(LOG_WARNING, "[Logging] Log file '%s' is in a directory that was not opened at start-up; it is used after a restart "
                            "(until then the logging configuration in use stays as it is)", ch->file_path);
        restart = true;
        continue;
      }
#endif
      const char *hint = (open_errno == EACCES || open_errno == EPERM || open_errno == EROFS)
          ? " (not writable by the user karidns runs as; choose a log path in a directory that user can write to)"
          : "";
      syslog(LOG_ERR, "[Logging] Failed to open log file '%s': %s%s",
             ch->file_path, strerror(open_errno), hint);
      fprintf(stderr, "[ERROR] [Logging] Failed to open log file '%s': %s%s\n",
              ch->file_path, strerror(open_errno), hint);
      hard = true;
    }
    time_t now = time(NULL);
    struct tm tm_info;
    localtime_r(&now, &tm_info);
    ch->current_date = (tm_info.tm_year + 1900) * 10000 +
                       (tm_info.tm_mon + 1) * 100 + tm_info.tm_mday;
  }
  if (hard && !hand_off) log_hand_off_created(list);   /* 0.7 M2: the start stops here; the files it made so far are the run user's */
  return hard ? -1 : restart ? 1 : 0;
}

/* 0.7 M2: a start refused after the log files were opened and before hand_off_logging_channels() (a port that cannot be bound, a pid file or
 * control socket directory that is not safe, another instance, ...): the files and directories it made go to the run user, as they would have
 * at the hand-off, so that the next start (and its run-user Backend, which rolls them) finds them usable. */
void log_startup_refused(void) {
  log_hand_off_created(log_runtime_current_channels());
}

/* The files of the runtime installed at start-up (log_runtime_install()) are handed to the run user (root start-up with `user`); the
 * directory and the files were opened before, by log_open_channels(hand_off = false), so that the pid file / control socket checks
 * (ensure_priv_dir_safe) see the directories as root owned. */
bool hand_off_logging_channels(void) {
  uid_t target_uid;
  gid_t target_gid;
  resolve_log_owner(&target_uid, &target_gid);
  for (log_channel_t *ch = log_runtime_current_channels(); ch; ch = ch->next) {
    if (ch->dest != LOGDEST_FILE || !ch->file_path || ch->fd < 0)
      continue;
    if (target_uid != (uid_t)-1) {
      prepare_log_dir(ch->file_path, target_uid, target_gid);
      /* P3: the file was accepted when it was opened; a link added since would make the chown reach another name */
      if (log_file_accept(ch->fd, ch->file_path, target_uid) >= 0 && fchown(ch->fd, target_uid, target_gid) != 0)
        syslog(LOG_WARNING, "[Logging] Could not hand log file '%s' to the run user: %s", ch->file_path, strerror(errno));
    }
  }
  return logging_drop_fchown();
}

/* The log files and the writable directory fds keep CAP_FCHOWN only until the hand-off above (also called by a child
 * forked before it).  false = a descriptor kept the right (logged by cap_rights_limit's wrapper): the caller stops. */
bool logging_drop_fchown(void) {
  bool ok = true;
  for (log_channel_t *ch = log_runtime_current_channels(); ch; ch = ch->next)
    if (!fd_drop_fchown(ch->fd)) ok = false;
  if (!dir_fd_cache_drop_fchown()) ok = false;
  return ok;
}

void submit_response_log(log_action_t action, const char *client_ip, int client_port, const char *qname, 
                                uint16_t qclass, uint16_t qtype, uint8_t rcode, 
                                bool has_edns, bool dnssec_ok) {
    server_config_t *cfg = acquire_config_snapshot();
    if (!cfg) return;
    bool enabled = cfg->logging.responses_enabled;
    release_config_snapshot(cfg);
    if (!enabled) return;

    uint64_t t = atomic_load_explicit(&g_resp_log_tail, memory_order_relaxed);
    uint64_t h = atomic_load_explicit(&g_resp_log_head, memory_order_acquire);
    
    // ロックフリー CAS ループ (バッファフルまたはConsumer未処理時は安全にドロップ)
    while (1) {
        if (t - h >= RESP_LOG_RING_SIZE) return; 
        uint32_t idx = t & (RESP_LOG_RING_SIZE - 1);
        if (atomic_load_explicit(&g_resp_log_ring[idx].ready, memory_order_acquire)) {
            return;
        }
        if (atomic_compare_exchange_weak_explicit(&g_resp_log_tail, &t, t + 1, 
                                                  memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
        h = atomic_load_explicit(&g_resp_log_head, memory_order_acquire);
    }
    
    uint32_t idx = t & (RESP_LOG_RING_SIZE - 1);
    resp_log_entry_t *entry = &g_resp_log_ring[idx];
    
    clock_gettime(CLOCK_REALTIME, &entry->ts);
    entry->action = action;
    strncpy(entry->client_ip, client_ip, INET6_ADDRSTRLEN - 1);
    entry->client_ip[INET6_ADDRSTRLEN - 1] = '\0';
    entry->client_port = client_port;
    strncpy(entry->qname, qname, 255);
    entry->qname[255] = '\0';
    entry->qclass = qclass;
    entry->qtype = qtype;
    entry->rcode = rcode;
    entry->has_edns = has_edns;
    entry->dnssec_ok = dnssec_ok;
    
    // データ書き込み完了をConsumerに通知
    atomic_store_explicit(&entry->ready, true, memory_order_release);
}

/* (review #279, 3) the log of a query that got no answer: one that is not answered while the data of its zone is being loaded (DNS_NR_DROP: a database zone, a secondary before its
 * first transfer) is said as such, with its name and type; anything else is a message that could not be answered (malformed) */
static void submit_unanswered_log(int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, bool has_edns, bool dnssec_ok) {
  if (res_len == DNS_NR_DROP) submit_response_log(LOG_ACT_DROP_NOT_READY, client_ip, client_port, qname, qclass, qtype, 2, has_edns, dnssec_ok);
  else submit_response_log(LOG_ACT_DROP_MALFORMED, client_ip, client_port, "<malformed>", 0, 0, 0, false, false);
}
void escape_qname_for_log(const char *src, char *dst, size_t dst_size) {
  if (!dst || dst_size == 0) return;
  if (!src) {
    dst[0] = '\0';
    return;
  }

  size_t di = 0;
  for (size_t si = 0; src[si] != '\0' && di + 4 < dst_size; si++) {
    uint8_t c = (uint8_t)src[si];
    if (c >= 0x21 && c <= 0x7E && c != '\\' && c != '"' && c != ';') {
      dst[di++] = (char)c;
    } else if (c == '\\') {
      // qname は正規形 (dns_wire.h) で、エスケープ (\., \\, \DDD) 済み。二重にエスケープしない
      dst[di++] = '\\';
      if (src[si + 1] != '\0') dst[di++] = src[++si];
      else dst[di++] = '\\';
    } else if (c == '"') {
      dst[di++] = '\\';
      dst[di++] = '"';
    } else {
      // 改行(\n, \r)、タブ、スペース、制御文字、非ASCII文字を RFC 1035 §5.1 / BIND互換の \DDD 形式にエスケープ
      int n = snprintf(&dst[di], dst_size - di, "\\%03u", c);
      if (n > 0) {
          if ((size_t)n < dst_size - di) {
              di += (size_t)n;
          } else {
              di = dst_size - 1;
          }
      }
    }
  }
  dst[di < dst_size ? di : dst_size - 1] = '\0';
}

/* 同じ日付の日付付きログの連番の上限 (<path>.YYYYMMDD.1 .. .9999) */
#define LOG_TS_MAX_SEQ 9999

typedef struct {
    const char *base;  /* ログファイルのベース名 */
    size_t base_len;
    uint64_t *keys;    /* 日付 * 10000 + 連番 */
    size_t count, cap;
} ts_log_scan_t;

/* "<base>.YYYYMMDD" と "<base>.YYYYMMDD.N" (N は 1..9999) だけを数える。それ以外は消さない */
static void ts_log_scan_cb(const char *name, void *ud) {
    ts_log_scan_t *s = ud;
    if (strncmp(name, s->base, s->base_len) != 0 || name[s->base_len] != '.') return;
    const char *p = name + s->base_len + 1;
    uint64_t date = 0, seq = 0;
    for (int i = 0; i < 8; i++, p++) {
        if (!isdigit((unsigned char)*p)) return;
        date = date * 10 + (uint64_t)(*p - '0');
    }
    if (*p == '.') {
        p++;
        if (*p == '0') return; /* 作るのは先頭が 0 でない連番だけ */
        int n = 0;
        for (; isdigit((unsigned char)*p) && n < 5; p++, n++) seq = seq * 10 + (uint64_t)(*p - '0');
        if (n == 0 || n > 4 || seq == 0) return;
    }
    if (*p != '\0') return;
    if (s->count == s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 32;
        uint64_t *nk = realloc(s->keys, ncap * sizeof(*nk));
        if (!nk) return;
        s->keys = nk;
        s->cap = ncap;
    }
    s->keys[s->count++] = date * 10000 + seq;
}

static int ts_key_desc(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x < y) - (x > y);
}

/* D-21: suffix timestamp と versions <n> を併用したときは、日付付きのファイルを新しい順に n 個だけ残す
 * (BIND lib/isc/log.c の roll_timestamp() / remove_old_tsversions() と同じ。versions を省略した
 * ときは削除しない)。ロガースレッドだけが呼ぶ (クエリ処理のホットパスではない)。 */
static void prune_timestamped_logs(const char *file_path, int versions) {
    const char *slash = strrchr(file_path, '/');
    ts_log_scan_t s = { .base = slash ? slash + 1 : file_path };
    s.base_len = strlen(s.base);
    if (list_dir_via_dir_cache(file_path, ts_log_scan_cb, &s) != 0) {
        syslog(LOG_ERR, "[Logging] Cannot list the directory of '%s' to remove old log files: %m", file_path);
        free(s.keys);
        return;
    }
    if (s.count > (size_t)versions) {
        qsort(s.keys, s.count, sizeof(*s.keys), ts_key_desc);
        for (size_t i = (size_t)versions; i < s.count; i++) {
            char old_name[600];
            unsigned date = (unsigned)(s.keys[i] / 10000), seq = (unsigned)(s.keys[i] % 10000);
            int r = seq ? snprintf(old_name, sizeof(old_name), "%s.%08u.%u", file_path, date, seq)
                        : snprintf(old_name, sizeof(old_name), "%s.%08u", file_path, date);
            if (r > 0 && r < (int)sizeof(old_name) && unlink_via_dir_cache(old_name) != 0 && errno != ENOENT)
                syslog(LOG_ERR, "[Logging] Failed to remove old log file '%s': %m", old_name);
        }
    }
    free(s.keys);
}

/* BIND ISC_LOG_ROLLNEVER with a size (lib/isc/log.c isc_log_open(), isc_log_doit() FILE_MAXREACHED): a file with `size` but no `versions`
 * (and the default increment suffix) is never rolled.  When the next line does not fit, nothing more is written until the file is removed
 * or shorter than the limit -- BIND looks at every message, this looks about once a second.  Returns whether the line may be written.
 * ch->lock is held. */
static bool log_size_gate(log_channel_t *ch, int len) {
    if (ch->size_reached) {
        time_t now = time(NULL);
        if (now == ch->size_recheck) return false;
        ch->size_recheck = now;
        struct stat st;
        if (stat_via_dir_cache(ch->file_path, &st) == 0 && (uint64_t)st.st_size >= ch->size_limit) return false;
        if (ch->fd >= 0) close(ch->fd);
        ch->fd = open_via_dir_cache(ch->file_path, O_WRONLY | O_CREAT | O_APPEND, 0644, true);
        off_t size = ch->fd >= 0 ? log_file_accept(ch->fd, ch->file_path, (uid_t)-1) : -1;   /* P3 */
        if (ch->fd >= 0 && size < 0) {
            close(ch->fd);
            ch->fd = -1;
        }
        if (ch->fd < 0) return false;
        ch->current_size = size;
        ch->size_reached = false;
    }
    if (ch->current_size + (size_t)len <= ch->size_limit) return true;
    ch->size_reached = true;
    ch->size_recheck = time(NULL);
    syslog(LOG_WARNING, "[Logging] Log file '%s' reached its size limit of %zu bytes and has no 'versions': no more lines are written to it "
                        "until it is removed or shorter (add 'versions <n>' to keep old files)", ch->file_path, ch->size_limit);
    return false;
}

void log_write_rotated(log_channel_t *ch, const char *log_buf, int len, struct tm *tm_info) {
    int today = (tm_info->tm_year + 1900) * 10000 + (tm_info->tm_mon + 1) * 100 + tm_info->tm_mday;
    bool guard = klog_guard_enter();   /* what is logged below must not come back to this channel (its lock is held) */
    pthread_mutex_lock(&ch->lock);
    bool rotate = false;
    if (ch->size_limit > 0 && ch->versions == LOG_VERSIONS_UNSET && !ch->suffix_timestamp) {
        if (!log_size_gate(ch, len)) {
            pthread_mutex_unlock(&ch->lock);
            klog_guard_leave(guard);
            return;
        }
    } else if (ch->size_limit > 0 && ch->current_size + len > ch->size_limit)
        rotate = true;
    else if (ch->suffix_timestamp && ch->current_date != today)
        rotate = true;

    if (rotate) {
        int old_fd = ch->fd;
        int reopen_flags = O_WRONLY | O_CREAT | O_APPEND;
        bool rotate_rename_failed = false;

        if (ch->suffix_timestamp) {
            /* D-21: 同じ日に2回目以降のローテーションでは <path>.YYYYMMDD.N にして上書きしない */
            char new_name[600];
            struct stat ex;
            int r = snprintf(new_name, sizeof(new_name), "%s.%08d", ch->file_path, ch->current_date);
            for (int seq = 1; r > 0 && r < (int)sizeof(new_name) && seq <= LOG_TS_MAX_SEQ &&
                              stat_via_dir_cache(new_name, &ex) == 0; seq++)
                r = snprintf(new_name, sizeof(new_name), "%s.%08d.%d", ch->file_path, ch->current_date, seq);
            if (r <= 0 || r >= (int)sizeof(new_name) || stat_via_dir_cache(new_name, &ex) == 0) {
                rotate_rename_failed = true;
                syslog(LOG_ERR, "[Logging] Cannot rotate log file '%s': no free name for date %08d", ch->file_path,
                       ch->current_date);
            } else if (renameat_via_dir_cache(ch->file_path, new_name) != 0) {
                rotate_rename_failed = true;
                syslog(LOG_ERR, "[Logging] Failed to rotate log file '%s' to '%s': %m", ch->file_path, new_name);
            } else if (ch->versions > 0) {
                prune_timestamped_logs(ch->file_path, ch->versions);
            }
        } else if (ch->versions > 0 || ch->versions == LOG_VERSIONS_UNLIMITED) {
            /* .0 .. .(top-1) are kept (`versions <n>`: top = n - 1; unlimited: as many as exist) and shifted up by one; the files above the
             * first one that is missing do not move (BIND greatest_version() looks for the largest one instead) */
            int top = ch->versions > 0 ? ch->versions - 1 : INT_MAX;
            int m = 0;
            for (; m < top; m++) {
                char probe[600];
                struct stat ex;
                if (snprintf(probe, sizeof(probe), "%s.%d", ch->file_path, m) >= (int)sizeof(probe) ||
                    stat_via_dir_cache(probe, &ex) != 0)
                    break;
            }
            for (int i = m; i >= 0; i--) {
                char old_name[600], new_name[600];
                int r1 = (i == 0)
                             ? snprintf(old_name, sizeof(old_name), "%s", ch->file_path)
                             : snprintf(old_name, sizeof(old_name), "%s.%d", ch->file_path, i - 1);
                int r2 = snprintf(new_name, sizeof(new_name), "%s.%d", ch->file_path, i);
                if (r1 > 0 && r2 > 0) {
                    if (renameat_via_dir_cache(old_name, new_name) != 0 && i == 0) {
                        rotate_rename_failed = true;
                        syslog(LOG_ERR, "[Logging] Failed to rotate active log file '%s' to '%s': %m", old_name, new_name);
                    }
                }
            }
        } else {
            reopen_flags |= O_TRUNC;
        }

        if (!rotate_rename_failed || (reopen_flags & O_TRUNC)) {
            if (old_fd >= 0) close(old_fd);
            ch->fd = open_via_dir_cache(ch->file_path, reopen_flags, 0644, true);
            off_t size = ch->fd >= 0 ? log_file_accept(ch->fd, ch->file_path, (uid_t)-1) : -1;   /* P3 */
            if (ch->fd >= 0 && size < 0) {
                close(ch->fd);
                ch->fd = -1;
            }
            if (ch->fd >= 0) {
                ch->current_size = size;
                ch->current_date = today;
            } else {
                syslog(LOG_ERR, "[Logging] Failed to reopen log file '%s' after rotation: %m", ch->file_path);
                ch->current_size = 0;
            }
        } else {
            // リネーム失敗時: 古いFDが有効であれば維持してログ欠損を防ぎ、実ファイルサイズと同期
            if (old_fd >= 0) {
                struct stat st;
                if (fstat(old_fd, &st) == 0)
                    ch->current_size = st.st_size;
            } else {
                ch->fd = open_via_dir_cache(ch->file_path, O_WRONLY | O_APPEND, 0644, true);
                if (ch->fd >= 0) {
                    off_t size = log_file_accept(ch->fd, ch->file_path, (uid_t)-1);   /* P3 */
                    if (size < 0) {
                        close(ch->fd);
                        ch->fd = -1;
                    } else {
                        ch->current_size = size;
                    }
                }
            }
        }
    }
    if (ch->fd >= 0) {
        ssize_t w = write(ch->fd, log_buf, len);
        if (w > 0)
            ch->current_size += w;
    }
    pthread_mutex_unlock(&ch->lock);
    klog_guard_leave(guard);
}

/* class and type of a logged query in the text BIND prints: IN / CH / HS / NONE / ANY / CLASSn, and the type mnemonic */
static void query_log_class_type(uint16_t qclass, uint16_t qtype, char *class_str, size_t class_sz, char *type_buf, size_t type_sz,
                                 const char **type_str) {
    char cb[16];
    snprintf(class_str, class_sz, "%s", dns_class_text(qclass, cb, sizeof(cb)));
    *type_str = format_type_name(qtype, type_buf, type_sz);
}

#ifdef KARIDNS_UNIT_TEST
/* The unit tests stop the logger threads and the control thread with this flag and join them.  They used pthread_cancel(), which ThreadSanitizer does
 * not support: the cancelled thread is never finished in its thread registry, and pthread_join() waits for ever. */
_Atomic bool g_test_threads_stop;
#define TEST_THREADS_STOPPING() atomic_load_explicit(&g_test_threads_stop, memory_order_acquire)
#else
#define TEST_THREADS_STOPPING() false
#endif

void *response_logger_thread_func(void *arg) {
    dns_thread_name("kd-rsplog");
    (void)arg;
    while (!TEST_THREADS_STOPPING()) {
        uint64_t h = atomic_load_explicit(&g_resp_log_head, memory_order_relaxed);
        uint32_t idx = h & (RESP_LOG_RING_SIZE - 1);

        if (atomic_load_explicit(&g_resp_log_ring[idx].ready, memory_order_acquire)) {
            resp_log_entry_t *entry = &g_resp_log_ring[idx];
            rcu_slot_reader_enter(&g_resp_logger_rcu_ctx);
            server_config_t *cfg = acquire_config_snapshot();
            bool enabled = cfg && cfg->logging.responses_enabled;
            release_config_snapshot(cfg);
            rcu_slot_reader_exit(&g_resp_logger_rcu_ctx);
            /* the unit tests stop this thread with pthread_cancel(): not while it holds the runtime (it would never be put back) */
            int cancel_state;
            pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
            log_runtime_t *rt = enabled ? log_runtime_acquire() : NULL;

            if (rt) {
                char class_str[16];
                char type_str[32];
                const char *type_str_tmp;
                query_log_class_type(entry->qclass, entry->qtype, class_str, sizeof(class_str), type_str, sizeof(type_str), &type_str_tmp);

                // EDNSとRCODEの文字列化
                char edns_str[16] = "";
                if (entry->has_edns) snprintf(edns_str, sizeof(edns_str), "+E(0)%s", entry->dnssec_ok ? "D" : "K");

                const char *rcode_strs[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"};
                const char *rcode_str = (entry->rcode <= 10) ? rcode_strs[entry->rcode] : "UNKNOWN";

                const char *action_str = "";
                if (entry->action == LOG_ACT_DROP_RRL) action_str = " [DROP:RRL]";
                else if (entry->action == LOG_ACT_DROP_MALFORMED) action_str = " [DROP:MALFORMED]";
                else if (entry->action == LOG_ACT_DROP_NOT_READY) action_str = " [DROP:NOT-READY]";

                char safe_qname[512];
                escape_qname_for_log(entry->qname, safe_qname, sizeof(safe_qname));

                /* the text after "<time> responses: info: "; the channels add their own prefix (klog_record()) */
                char msg[1024];
                snprintf(msg, sizeof(msg), "client %s#%d (%s): response: %s %s %s %s -> %s%s",
                         entry->client_ip, entry->client_port,
                         safe_qname, safe_qname, class_str, type_str_tmp, edns_str, rcode_str, action_str);
                klog_record(rt, LOGC_RESPONSES, LOG_LVL_INFO, &entry->ts, msg);
            }
            log_runtime_release(rt);
            pthread_setcancelstate(cancel_state, NULL);

            // Consumerのポインタを進める
            atomic_store_explicit(&entry->ready, false, memory_order_release);
            atomic_fetch_add_explicit(&g_resp_log_head, 1, memory_order_release);
        } else {
            usleep(1000); // データ未着時は1msスリープしてCPU負荷を下げる
        }
    }
    return NULL;
}

/* batch 14: the sink of the event messages (dns_log.h logev_post()) of a worker thread.  0.7 (K-11): the record goes into the worker's own EVENT ring
 * (ev_ring; this thread is its one producer, as for the query log ring), not into the query log ring, so that events and debug lines can never take
 * room from the query log or bring it to the 80% at which it stops itself.  The query logger thread formats it and routes it to the channels.  Fixed
 * size, nothing allocated; the texts are cut.  Inside the event ring a debug record may fill it only to half, so that a debug flood always leaves the
 * other half to info and above; what does not fit is counted in ev_dropped.  Called only when a channel passes the message (logev_wanted()) and the
 * rate limit has admitted it.  0.7 review M-3: the general log lines of the thread (kdns_syslog(), dns_log.c klog_route()) come here too, after the
 * rate limit of their call site, so a worker never writes a log line itself. */
static void qlog_ring_post_event(qlog_ring_t *ring, int cat, int level, const char *client_ip, int client_port, const char *msg);

STATIC_TEST void qlog_event_sink(void *vctx, int cat, int level, const char *client_ip, int client_port, const char *msg) {
    worker_ctx_t *ctx = vctx;
    qlog_ring_post_event(&ctx->ev_ring, cat, level, client_ip, client_port, msg);
}

/* 0.7 review M-3: the threads of the async I/O pool (program and forward zones, dns_query_engine.c) are on the query path as well: each has an
 * event ring of its own (one producer, the query logger thread the consumer, as a worker's), made by init_async_io_pool() before the threads */
#define ASYNC_EV_RING_SIZE 64
static qlog_ring_t g_async_ev_rings[ASYNC_IO_POOL_SIZE];

static void async_event_sink(void *vctx, int cat, int level, const char *client_ip, int client_port, const char *msg) {
    qlog_ring_post_event((qlog_ring_t *)vctx, cat, level, client_ip, client_port, msg);
}

static void qlog_ring_post_event(qlog_ring_t *ring, int cat, int level, const char *client_ip, int client_port, const char *msg) {
    if (!ring->events) return;
    uint32_t h = atomic_load_explicit(&ring->head, memory_order_relaxed);
    uint32_t t = atomic_load_explicit(&ring->tail, memory_order_acquire);
    if (h - t >= (level > 0 ? ring->size / 2 : ring->size)) {
        atomic_fetch_add_explicit(&ring->ev_dropped, 1, memory_order_relaxed);
        return;
    }
    qlog_event_t *ev = &ring->events[h & ring->mask];
#ifdef CLOCK_REALTIME_FAST
    clock_gettime(CLOCK_REALTIME_FAST, &ev->ts);
#else
    clock_gettime(CLOCK_REALTIME, &ev->ts);
#endif
    ev->kind = QLOG_KIND_EVENT;
    ev->cat = (uint8_t)cat;
    ev->level = (int8_t)level;
    ev->client_port = (uint16_t)(client_port > 0 && client_port < 65536 ? client_port : 0);
    ev->addr_len = 0;
    if (client_ip) strlcpy(ev->client_text, client_ip, sizeof(ev->client_text));
    else ev->client_text[0] = '\0';
    strlcpy(ev->qname, msg, sizeof(ev->qname));
    atomic_store_explicit(&ring->head, h + 1, memory_order_release);
}

void write_query_log(worker_ctx_t *ctx,
                                   const void *client_addr,
                                   socklen_t addr_len,
                                   const char *qname, uint16_t qclass, uint16_t qtype,
                                   bool has_edns, bool dnssec_ok, uint8_t protocol,
                                   uint32_t max_qps) {
    if (!ctx) return;

    // 1. サーキットブレーカーが発動している場合は1命令で完全スキップ
    if (__builtin_expect(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed), 0)) {
        return;
    }

    // 2. max_qps による即時レートリミット (max_qps が 0 の場合でも暴走防止のためデフォルト5000で制限)
    uint32_t limit = (max_qps > 0) ? max_qps : 5000;
    time_t now_sec = time(NULL);
    if (ctx->log_current_sec != now_sec) {
        ctx->log_current_sec = now_sec;
        ctx->log_emitted_this_sec = 0;
    }
    int nw = atomic_load_explicit(&g_worker_count, memory_order_relaxed);
    uint32_t quota = (nw > 0 && limit >= (uint32_t)nw)
                     ? (limit / (uint32_t)nw) : 1;
    if (ctx->log_emitted_this_sec >= quota) {
        // 閾値超過: リングバッファ操作やメモリコピーを一切行わず即座にリターン
        return;
    }
    ctx->log_emitted_this_sec++;

    // 3. リングバッファへのプッシュ
    qlog_ring_t *ring = &ctx->qlog_ring;
    if (!ring->events) return;

    uint32_t h = atomic_load_explicit(&ring->head, memory_order_relaxed);
    uint32_t t = atomic_load_explicit(&ring->tail, memory_order_acquire);

    // バッファが80%以上埋まったら即座にブレーカーを発動させてクエリスレッドを保護
    if (h - t >= (ring->size * 8 / 10)) {
        atomic_store_explicit(&g_qlog_circuit_broken, true, memory_order_relaxed);
        atomic_fetch_add_explicit(&ring->dropped_count, 1, memory_order_relaxed);
        return;
    }

    uint32_t idx = h & ring->mask;
    qlog_event_t *ev = &ring->events[idx];

#ifdef CLOCK_REALTIME_FAST
    clock_gettime(CLOCK_REALTIME_FAST, &ev->ts);
#else
    clock_gettime(CLOCK_REALTIME, &ev->ts);
#endif

    if (client_addr && addr_len > 0) {
        size_t copy_len = addr_len < sizeof(ev->client_addr) ? addr_len : sizeof(ev->client_addr);
        memcpy(&ev->client_addr, client_addr, copy_len);
        if (copy_len < sizeof(ev->client_addr)) {
            memset((uint8_t *)&ev->client_addr + copy_len, 0, sizeof(ev->client_addr) - copy_len);
        }
    } else {
        memset(&ev->client_addr, 0, sizeof(ev->client_addr));
    }
    ev->addr_len = addr_len;
    ev->qtype = qtype;
    ev->qclass = qclass;
    ev->rcode = 0;
    ev->flags = 0;
    ev->protocol = protocol;
    ev->has_edns = has_edns;
    ev->dnssec_ok = dnssec_ok;
    ev->kind = QLOG_KIND_QUERY;

    if (qname) {
        strlcpy(ev->qname, qname, sizeof(ev->qname));
    } else {
        ev->qname[0] = '\0';
    }

    atomic_store_explicit(&ring->head, h + 1, memory_order_release);
}

/* 0.7 review M-3: one event record of a ring to the channels, or to syslog(3) when there is no logging runtime (rt NULL: what klog_route() does
 * with a line then; a record is never dropped here) */
static void qlog_event_out(log_runtime_t *rt, qlog_event_t *ev) {
    if (ev->kind != QLOG_KIND_EVENT || ev->cat >= LOGC_COUNT) return;
    char line[KLOG_MSG_MAX];
    ev->client_text[sizeof(ev->client_text) - 1] = '\0';
    ev->qname[sizeof(ev->qname) - 1] = '\0';
    logev_format_line(line, sizeof(line), ev->client_text, ev->client_port, ev->qname);
    for (char *p = line; *p; p++)
        if (((unsigned char)*p < 0x20 && *p != '\t') || *p == 0x7f) *p = '?';
    if (rt) klog_record(rt, ev->cat, ev->level, &ev->ts, line);
    else klog_syslog_level(ev->level, line);
}

/* the records of a ring that carries event lines only (an async I/O pool thread's); true when there were records */
static bool qlog_drain_event_ring(log_runtime_t *rt, qlog_ring_t *ring) {
    if (!ring->events) return false;
    uint32_t t = atomic_load_explicit(&ring->tail, memory_order_relaxed);
    const uint32_t h = atomic_load_explicit(&ring->head, memory_order_acquire);
    if (t == h) return false;
    for (; t != h; t++) qlog_event_out(rt, &ring->events[t & ring->mask]);
    atomic_store_explicit(&ring->tail, t, memory_order_release);
    return true;
}

void *query_logger_thread_func(void *arg) {
    dns_thread_name("kd-qlog");
    (void)arg;
    static klog_batch_t batches[LOG_ROUTE_MAX];   /* one per channel of the category: the lines of a drain of the rings, written at once */
    time_t chan_sec[LOG_ROUTE_MAX] = { 0 };       /* per channel: the second being counted and the lines written in it (qlog_rate_admit()) */
    uint32_t chan_count[LOG_ROUTE_MAX] = { 0 };
    time_t last_drop_report_time = time(NULL);
    uint64_t last_reported_dropped = 0;
    uint64_t last_reported_ev_dropped = 0;

    klog_set_sink_drainer(true);      /* 0.7 review M-3: the lines of the query path go to the rings while this thread empties them */
    while (!TEST_THREADS_STOPPING()) {
        rcu_slot_reader_enter(&g_query_logger_rcu_ctx);
        server_config_t *cfg = acquire_config_snapshot();
        bool enabled = cfg && cfg->logging.queries_enabled;
        const uint32_t opt_qps = cfg ? cfg->query_log_max_qps : 0;
        release_config_snapshot(cfg);
        rcu_slot_reader_exit(&g_query_logger_rcu_ctx);

        int cancel_state;   /* as in the response logger: no cancellation while the runtime is held */
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel_state);
        /* batch 14: the runtime is held also when the query log is off -- the rings carry the event messages as well (update-security, update,
         * xfer-out, query-errors), which go to their own channels */
        log_runtime_t *rt = log_runtime_acquire();
        int nch = 0;
        log_channel_t *const *route = rt && enabled ? log_runtime_route(rt, LOGC_QUERIES, &nch) : NULL;
        if (rt) logev_flush_suppressed((int64_t)time(NULL));
        klog_sites_flush((int64_t)time(NULL));         /* 0.7 review M-3: the reports of the query path's rate limit, with or without a runtime (then to syslog) */
        /* each channel is held to its own limit (the rings admit what the most generous channel allows: get_effective_query_log_max_qps()) */
        uint32_t chan_limit[LOG_ROUTE_MAX];
        for (int i = 0; i < nch; i++) chan_limit[i] = qlog_channel_limit(opt_qps, route[i]->max_qps_specified, route[i]->max_qps);
        const time_t drain_sec = time(NULL);

        int num_workers = atomic_load_explicit(&g_worker_count, memory_order_acquire);
        worker_ctx_t *workers = atomic_load_explicit(&g_worker_ctxs, memory_order_acquire);
        bool any_work = false;
        for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) any_work |= qlog_drain_event_ring(rt, &g_async_ev_rings[i]);   /* (no runtime: the records go to syslog) */

        if (rt && num_workers > 0 && workers) {
            /* 0.7 (K-11): two rings per worker, each with one producer (the worker) and this one consumer.  Each pass takes, worker by worker, the
             * event ring and then the query log ring, each up to what its producer had written when the pass reached it: neither waits for the other
             * for more than one pass, and an event of warning or above waits at most behind the debug records already in its ring (half of it at most,
             * qlog_event_sink()), never behind query log records. */
            for (int w = 0; w < num_workers * 2; w++) {
                qlog_ring_t *ring = (w & 1) ? &workers[w / 2].qlog_ring : &workers[w / 2].ev_ring;
                if (!ring->events) continue;

                uint32_t t = atomic_load_explicit(&ring->tail, memory_order_relaxed);
                uint32_t h = atomic_load_explicit(&ring->head, memory_order_acquire);

                while (t != h) {
                    qlog_event_t *ev = &ring->events[t & ring->mask];
                    any_work = true;

                    if (ev->kind == QLOG_KIND_EVENT) {
                        /* an event message of the worker: the finished text, the client as text; to the channels of its category */
                        if (ev->cat < LOGC_COUNT) {
                            char line[KLOG_MSG_MAX];
                            ev->client_text[sizeof(ev->client_text) - 1] = '\0';
                            ev->qname[sizeof(ev->qname) - 1] = '\0';
                            logev_format_line(line, sizeof(line), ev->client_text, ev->client_port, ev->qname);
                            for (char *p = line; *p; p++)
                                if (((unsigned char)*p < 0x20 && *p != '\t') || *p == 0x7f) *p = '?';
                            klog_record(rt, ev->cat, ev->level, &ev->ts, line);
                        }
                        t++;
                        continue;
                    }
                    if (!enabled) {        /* the query log is off: the worker does not write queries, a record left from before is dropped */
                        t++;
                        continue;
                    }

                    char class_str[16];
                    char type_buf[32];
                    const char *type_str;
                    query_log_class_type(ev->qclass, ev->qtype, class_str, sizeof(class_str), type_buf, sizeof(type_buf), &type_str);

                    char edns_str[16] = "";
                    if (ev->has_edns)
                        snprintf(edns_str, sizeof(edns_str), "+E(0)%s", ev->dnssec_ok ? "D" : "K");

                    char safe_qname[512];
                    escape_qname_for_log(ev->qname, safe_qname, sizeof(safe_qname));

                    char client_ip[INET6_ADDRSTRLEN] = "unknown";
                    int client_port = 0;
                    if (ev->client_addr.ss_family == AF_INET) {
                        struct sockaddr_in *sin = (struct sockaddr_in *)&ev->client_addr;
                        ip_text(AF_INET, &sin->sin_addr, client_ip);
                        client_port = ntohs(sin->sin_port);
                    } else if (ev->client_addr.ss_family == AF_INET6) {
                        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ev->client_addr;
                        ip_text(AF_INET6, &sin6->sin6_addr, client_ip);
                        client_port = ntohs(sin6->sin6_port);
                    }

                    /* the text after "<time> queries: info: "; each channel adds its own prefix (klog_build_line()) */
                    char msg[1024];
                    snprintf(msg, sizeof(msg), "client %s#%d (%s): query: %s %s %s %s", client_ip, client_port,
                             safe_qname, safe_qname, class_str, type_str, edns_str);
                    for (int i = 0; i < nch; i++)
                        if (klog_channel_passes(route[i], LOG_LVL_INFO) &&
                            qlog_rate_admit(drain_sec, &chan_sec[i], &chan_count[i], chan_limit[i]))
                            klog_batch_add(&batches[i], route[i], LOGC_QUERIES, LOG_LVL_INFO, &ev->ts, msg);

                    t++;
                }

                atomic_store_explicit(&ring->tail, t, memory_order_release);
            }

            for (int i = 0; i < nch; i++)
                klog_batch_flush(&batches[i], route[i]);

            // サーキットブレーカー自動復帰判定 (リングバッファ滞留率10%未満)
            bool all_empty = true;
            for (int w = 0; w < num_workers; w++) {
                uint32_t t = atomic_load_explicit(&workers[w].qlog_ring.tail, memory_order_relaxed);
                uint32_t h = atomic_load_explicit(&workers[w].qlog_ring.head, memory_order_relaxed);
                if (h - t > (workers[w].qlog_ring.size / 10)) {
                    all_empty = false;
                    break;
                }
            }
            if (all_empty && atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed)) {
                atomic_store_explicit(&g_qlog_circuit_broken, false, memory_order_release);
            }

            // 定期的なドロップ統計レポート (5秒間隔)
            time_t now = time(NULL);
            if (now - last_drop_report_time >= 5) {
                last_drop_report_time = now;
                uint64_t total_dropped = 0;
                for (int w = 0; w < num_workers; w++) {
                    total_dropped += atomic_load_explicit(&workers[w].qlog_ring.dropped_count, memory_order_relaxed);
                }
                if (total_dropped > last_reported_dropped) {
                    uint64_t diff = total_dropped - last_reported_dropped;
                    last_reported_dropped = total_dropped;
                    syslog(LOG_WARNING, "[QueryLog] Dropped %" PRIu64 " queries due to ring buffer overflow (high load)", diff);
                }
                uint64_t ev_total = 0;
                for (int w = 0; w < num_workers; w++) ev_total += atomic_load_explicit(&workers[w].ev_ring.ev_dropped, memory_order_relaxed);
                for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) ev_total += atomic_load_explicit(&g_async_ev_rings[i].ev_dropped, memory_order_relaxed);
                if (ev_total > last_reported_ev_dropped) {
                    uint64_t diff = ev_total - last_reported_ev_dropped;
                    last_reported_ev_dropped = ev_total;
                    syslog(LOG_WARNING, "[QueryLog] Dropped %" PRIu64 " event log messages (events and debug lines of any category) because a worker's event ring was full (high load)", diff);
                }
            }
        } else if (num_workers > 0 && workers) {
            // クエリロギング未設定時はエントリを破棄してCPU消費を防ぐ (no logging runtime: the query log ring is emptied; the event lines go to syslog, as
            // klog_route() writes a line when there is no runtime: 0.7 review M-3, a worker's line is never lost for want of a runtime)
            for (int w = 0; w < num_workers; w++) {
                qlog_ring_t *ring = &workers[w].qlog_ring;
                if (ring->events) {
                    uint32_t h = atomic_load_explicit(&ring->head, memory_order_relaxed);
                    atomic_store_explicit(&ring->tail, h, memory_order_relaxed);
                }
                any_work |= qlog_drain_event_ring(rt, &workers[w].ev_ring);
            }
        }

        log_runtime_release(rt);
        pthread_setcancelstate(cancel_state, NULL);

        // 常に数ミリ秒休止してワーカースレッドにCPUを完全に明け渡す
        usleep(any_work ? 1000 : 10000);
    }
    /* the lines of the query path are written by their threads again; what is in the event rings now is written once more, so nothing is left there */
    klog_set_sink_drainer(false);
    {
        log_runtime_t *rt = log_runtime_acquire();
        const int num_workers = atomic_load_explicit(&g_worker_count, memory_order_acquire);
        worker_ctx_t *workers = atomic_load_explicit(&g_worker_ctxs, memory_order_acquire);
        for (int w = 0; workers && w < num_workers; w++) (void)qlog_drain_event_ring(rt, &workers[w].ev_ring);
        for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) (void)qlog_drain_event_ring(rt, &g_async_ev_rings[i]);
        if (rt) log_runtime_release(rt);
    }
    return NULL;
}

void fill_observatory_snapshot(const zone_db_entry_t *e, server_config_t *cfg, zone_observatory_snapshot_t *out) {
    if (!e || !out) return;
    strlcpy(out->domain, e->domain, sizeof(out->domain));
    strlcpy(out->view_name, zone_vname(e), sizeof(out->view_name));
    out->is_secondary = e->is_secondary;
    out->soa_serial = (uint32_t)atomic_load_explicit(&e->serial, memory_order_relaxed);

    const zone_config_t *zc = zone_entry_config(cfg, e);
    const notify_target_t *an = NULL;
    out->slaves_configured = also_notify_effective(cfg, zc, zone_vname(e), &an); /* the zone's, the view's or options' list */

    zone_obs_view_t ob;
    zone_obs_read(e, &ob);
    out->last_notify_time = ob.last_notify_time;
    out->last_transfer_time = ob.last_transfer_time;
    if (out->last_transfer_time == 0) {
        out->last_transfer_time = atomic_load_explicit(&e->last_successful_transfer, memory_order_relaxed);
    }

    out->queries_total = ob.queries_total;
    out->tcp_queries = ob.tcp_queries;
    out->responses_noerror = ob.responses_noerror;
    out->responses_nxdomain = ob.responses_nxdomain;
    out->responses_nodata = ob.responses_nodata;
    out->responses_servfail = ob.responses_servfail;
    out->responses_refused = ob.responses_refused;
    out->edns_queries = ob.edns_queries;
    out->dnssec_do_queries = ob.dnssec_do_queries;
    out->ecs_queries = ob.ecs_queries;
    out->rrl_dropped = ob.rrl_dropped;
    out->rrl_slipped = ob.rrl_slipped;
    out->notify_sent = ob.notify_sent;
    out->notify_ack = ob.notify_ack;
    out->axfr_success = ob.axfr_success;
    out->ixfr_success = ob.ixfr_success;
    out->xfer_failed = ob.xfer_failed;

    out->wirecache_hits = ob.wirecache_hits;
    out->wirecache_misses = ob.wirecache_misses;

    /* 応答キャッシュは全ゾーン共有 (response_cache_init) なので、ゾーンごとの件数は持たない */
    zone_version_t *active_arena = atomic_load_explicit(&e->rcu.active, memory_order_acquire);
    out->wirecache_enabled = active_arena && active_arena->rcache_ok;
    out->wirecache_entries = 0;
    out->wirecache_bytes = 0;
    out->shared_views[0] = '\0';
    if (cfg && cfg->any_in_view) (void)config_in_view_sharers(cfg, zone_vname(e), e->domain, out->shared_views, sizeof(out->shared_views));
}

// ============================================================================
// 11. TCP & Worker Threads (サンドボックス内)
// ============================================================================

/* The client does not take the rest of what was sent to it: the close that follows resets the connection (SO_LINGER 0) instead of leaving the rest in the
 * socket buffer for the kernel to trickle out to the same client (it would keep the connection, and the memory, for as long as the client goes on
 * reading slowly) */
static void tcp_reset_on_close(int fd) {
  struct linger lg = {.l_onoff = 1, .l_linger = 0};
  (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
}

/* The wait of an outbound transfer (a thread of its own) for the client to read (only after EAGAIN), until the deadline of the whole transfer at the latest.
 * wait_ms: the longest one wait may be (no progress for that long is a failure).  true: try the send again. */
static bool tcp_send_wait(int fd, int64_t wait_ms) {
  int64_t ms = wait_ms;
  if (g_tcp_send_deadline_ms) {
    int64_t left = g_tcp_send_deadline_ms - dns_mono_ms();
    if (left <= 0) goto stalled;
    if (left < ms) ms = left;
  }
  struct pollfd pfd = {.fd = fd, .events = POLLOUT};
  int pr = poll(&pfd, 1, ms > INT_MAX ? INT_MAX : (int)ms);
  if (pr > 0 || (pr < 0 && errno == EINTR)) return true;
  if (pr < 0) return false;
stalled:
  tcp_reset_on_close(fd);
  return false;
}

ssize_t send_tcp_dns_message(int fd, const uint8_t *msg, size_t len) {
  if (len > 65535)
    return -1;
  uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
  struct iovec iov[2] = {{.iov_base = prefix, .iov_len = 2},
                         {.iov_base = (void *)(uintptr_t)msg, .iov_len = len}};
  struct iovec *cur = iov;
  int cnt = 2;
  /* sendmsg(): クライアント fd の権限は CAP_SEND で、writev() の CAP_WRITE は無い */
  /* S-1: the socket is non-blocking.  max-transfer-idle-out: a wait with no progress for the idle time ends the transfer; without it one wait is at most 30 s.
   * max-transfer-time-out ends every wait, so a client that reads a little at a time cannot stretch it, and is also checked before each message. */
  if (g_tcp_send_deadline_ms && dns_mono_ms() >= g_tcp_send_deadline_ms)
    return -1;
  while (cnt > 0) {
    struct msghdr mh = {.msg_iov = cur, .msg_iovlen = cnt};
    ssize_t n = sendmsg(fd, &mh, 0);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
          tcp_send_wait(fd, g_tcp_send_idle_secs ? (int64_t)g_tcp_send_idle_secs * 1000 : 30000))
        continue;
      return -1;
    }
    if (n == 0)
      return -1;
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

// D-04: 平文 TCP の接続コンテキストのプール。フリーリストの先頭は (世代 << 32) | (添字 + 1)
// で、世代を CAS のたびに進めて ABA を防ぐ。払い出しと返却はどのワーカーからでもよい。
static tcp_stream_ctx_t *g_tcp_pool;
static _Atomic uint32_t *g_tcp_pool_next; /* 次の空きの 添字 + 1 (0 = 終端) */
static _Atomic uint64_t g_tcp_pool_head;

bool tcp_pool_init(void) {
  if (g_tcp_pool)
    return true;
  /* 約 66 KB × MAX_TCP_CLIENTS。ページは実際に使われるまで割り当てられない */
  g_tcp_pool = calloc(MAX_TCP_CLIENTS, sizeof(tcp_stream_ctx_t));
  g_tcp_pool_next = calloc(MAX_TCP_CLIENTS, sizeof(*g_tcp_pool_next));
  if (!g_tcp_pool || !g_tcp_pool_next) {
    free(g_tcp_pool);
    free(g_tcp_pool_next);
    g_tcp_pool = NULL;
    g_tcp_pool_next = NULL;
    return false;
  }
  for (uint32_t i = 0; i < MAX_TCP_CLIENTS; i++)
    atomic_init(&g_tcp_pool_next[i], i + 1 < MAX_TCP_CLIENTS ? i + 2 : 0);
  atomic_store_explicit(&g_tcp_pool_head, 1, memory_order_release);
  return true;
}

tcp_stream_ctx_t *tcp_ctx_alloc(void) {
  if (!g_tcp_pool)
    return NULL;
  uint64_t old = atomic_load_explicit(&g_tcp_pool_head, memory_order_acquire);
  for (;;) {
    uint32_t top = (uint32_t)old;
    if (top == 0)
      return NULL; /* MAX_TCP_CLIENTS 本すべて使用中 */
    uint32_t next = atomic_load_explicit(&g_tcp_pool_next[top - 1], memory_order_relaxed);
    uint64_t nw = (((old >> 32) + 1) << 32) | next;
    if (atomic_compare_exchange_weak_explicit(&g_tcp_pool_head, &old, nw, memory_order_acq_rel,
                                              memory_order_acquire)) {
      tcp_stream_ctx_t *c = &g_tcp_pool[top - 1];
      memset(c, 0, offsetof(tcp_stream_ctx_t, buf));
      c->gen++;                         /* (kept across the memset: it sits behind buf) */
      return c;
    }
  }
}

void tcp_ctx_free(tcp_stream_ctx_t *c) {
  if (!c || !g_tcp_pool)
    return;
  uint32_t idx = (uint32_t)(c - g_tcp_pool);
  uint64_t old = atomic_load_explicit(&g_tcp_pool_head, memory_order_relaxed);
  for (;;) {
    atomic_store_explicit(&g_tcp_pool_next[idx], (uint32_t)old, memory_order_relaxed);
    uint64_t nw = (((old >> 32) + 1) << 32) | (idx + 1);
    if (atomic_compare_exchange_weak_explicit(&g_tcp_pool_head, &old, nw, memory_order_release,
                                              memory_order_relaxed))
      return;
  }
}

/* The pool's contexts of the connections this worker thread accepted and still watches (one bit per context; set at accept, cleared by
 * tcp_client_forget(), which every close or hand-over of the worker goes through): a worker whose kqueue failed watches them again on a new one
 * (worker_kq_rebuild()), and one that gives up closes them (worker_tcp_close_all()).  A bit per accept and close, no lock: only the thread reads it */
static _Thread_local uint64_t t_tcp_own[(MAX_TCP_CLIENTS + 63) / 64];

static void tcp_own_note(const tcp_stream_ctx_t *c, bool on) {
  if (!g_tcp_pool || !c) return;
  const size_t i = (size_t)(c - g_tcp_pool);
  if (i >= MAX_TCP_CLIENTS) return;
  if (on) t_tcp_own[i / 64] |= 1ull << (i % 64);
  else t_tcp_own[i / 64] &= ~(1ull << (i % 64));
}

/* TCP クライアントのコンテキストをプールへ返す。同じ kevent() で受け取った後続のイベントの
 * うち、この接続のもの (ident と udata が一致) は無効にする (返したコンテキストを見ないように)。
 * kevent の登録は呼び出し側が先に外しておくこと。 */
static void tcp_client_forget(int client_fd, tcp_stream_ctx_t *ctx_tcp,
                              struct kevent *ev_list, int from, int n_events) {
  tcp_own_note(ctx_tcp, false);
  for (int j = from + 1; j < n_events; j++) {
    if (ev_list[j].ident == (uintptr_t)client_fd && ev_list[j].udata == ctx_tcp &&
        (ev_list[j].filter == EVFILT_READ || ev_list[j].filter == EVFILT_TIMER || ev_list[j].filter == EVFILT_WRITE)) {
      ev_list[j].udata = NULL;
      ev_list[j].filter = 0;
    }
  }
  tcp_ctx_free(ctx_tcp);
}

/* D1a: the park table of this worker thread (NULL: none).  tcp_client_close() takes the entry of a connection that is closed while it is
 * parked, so that no entry names a context that went back to the pool. */
static _Thread_local park_table_t *t_park_tbl;

/* TCP クライアントの接続を閉じる共通処理 (D-04: 以前は約10か所に複製され、後続イベントを
 * 無効にしない箇所があった)。 */
static void tcp_client_close(int kq, int client_fd, tcp_stream_ctx_t *ctx_tcp,
                             struct kevent *ev_list, int from, int n_events) {
  struct kevent ev_del[2];
  if (ctx_tcp->parked) {
    if (t_park_tbl) (void)park_cancel_tcp(t_park_tbl, ctx_tcp->park_idx, ctx_tcp->park_gen);
    ctx_tcp->parked = false;
  }
  /* READ を先に: 期限切れで消えた ONESHOT タイマーの削除が失敗しても READ は外れる */
  EV_SET(&ev_del[0], client_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
  EV_SET(&ev_del[1], client_fd, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
  kevent(kq, ev_del, 2, NULL, 0, NULL);
  if (ctx_tcp->state == TCP_STATE_WRITE) tcp_reset_on_close(client_fd);   /* (a part of an answer is of no use; its EVFILT_WRITE goes with the descriptor) */
  close(client_fd);
  dec_tcp_clients();
  tcp_client_forget(client_fd, ctx_tcp, ev_list, from, n_events);
}

/* ---- a TCP answer that the client does not take at once ----
 * A worker and an async I/O thread serve many clients and never wait for one: one sendmsg(), and what the kernel does not take stays in the connection's own
 * buffer, which is free then (the request in it is answered, and read_dns_tcp_message() never reads ahead).  The worker's kqueue says when the client reads
 * again (TCP_STATE_WRITE).  Meanwhile nothing is read from the connection, so a client that goes on asking is held back by TCP itself. */

/* One try: the octets that were taken, of the 2 octets of length and the message (0: none now), -1: failed */
static ssize_t tcp_send_try(int fd, const uint8_t *msg, size_t len) {
  if (len > 65535) return -1;
  uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)(len & 0xFF)};
  struct iovec iov[2] = {{.iov_base = prefix, .iov_len = 2}, {.iov_base = (void *)(uintptr_t)msg, .iov_len = len}};
  const struct msghdr mh = {.msg_iov = iov, .msg_iovlen = 2};
  ssize_t n;
  do {
    n = sendmsg(fd, &mh, 0);
  } while (n < 0 && errno == EINTR);
  return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : n;
}

/* Keeps what tcp_send_try() did not get out (`sent` octets did).  limit_ms: the time the client has for all of it (tcp-idle-timeout, RFC 7766 §6.2.3);
 * progress does not extend it */
STATIC_TEST void tcp_rest_keep(tcp_stream_ctx_t *c, const uint8_t *msg, size_t len, size_t sent, bool close_after, uint32_t limit_ms) {
  const size_t at = sent > 2 ? sent - 2 : 0;
  c->buf[0] = (uint8_t)(len >> 8);
  c->buf[1] = (uint8_t)(len & 0xFF);
  memcpy(c->buf + 2 + at, msg + at, len - at);
  c->state = TCP_STATE_WRITE;
  c->close_after = close_after;
  c->out_off = (uint32_t)sent;
  c->out_len = (uint32_t)(len + 2);
  c->idle_deadline_ms = dns_mono_ms() + limit_ms;
}

/* A worker's answer.  1: it is out, 0: the rest is kept (TCP_STATE_WRITE: the caller watches EVFILT_WRITE), -1: failed */
static int tcp_answer_send(tcp_stream_ctx_t *c, const uint8_t *msg, size_t len, bool close_after, uint32_t limit_ms) {
  const ssize_t n = tcp_send_try(c->fd, msg, len);
  if (n < 0) return -1;
  if ((size_t)n == len + 2) return 1;
  tcp_rest_keep(c, msg, len, (size_t)n, close_after, limit_ms);
  return 0;
}

/* TCP_STATE_WRITE: the client has room.  1: the answer is out (the next message is read from the start), 0: not yet, -1: failed */
STATIC_TEST int tcp_rest_send(tcp_stream_ctx_t *c) {
  while (c->out_off < c->out_len) {
    const ssize_t n = send(c->fd, c->buf + c->out_off, c->out_len - c->out_off, 0);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    c->out_off += (uint32_t)n;
  }
  c->state = TCP_STATE_READ_LEN;
  c->accumulated = 0;
  c->msg_len = 0;
  return 1;
}

/* 0.7: a TCP query that is dropped (overload: no room, the time was up, the ingest thread shed what it waits for) is discarded and counted; the connection is NOT closed (the client may have pipelined queries
 * for zones that are in memory, RFC 7766 §6.2.1.1).  The state is the one after an answered message: the next message is read from the start. */
/* 0.7 W6: options { not-ready-answer servfail; }: a query whose park-timeout ran out is answered "not ready" (SERVFAIL + EDE 14, as BIND), not dropped.  Read only on that cold branch */
static bool not_ready_servfail(void) {
  server_config_t *cfg = acquire_config_snapshot();
  const bool sf = cfg && cfg->not_ready_answer == NOT_READY_SERVFAIL;
  release_config_snapshot(cfg);
  return sf;
}

static void tcp_drop_message(tcp_stream_ctx_t *c) {
  c->state = TCP_STATE_READ_LEN;
  c->accumulated = 0;
  c->msg_len = 0;
  c->resume_len = 0;
  c->park_deadline_ms = 0;
  c->not_ready_now = false;
  c->lookup_failed = false;
  c->expired = 0;
  c->lookup_respark = false;
  c->drop_now = false;
}

/* The request that was parked is run again (park_service()): a 1 ms timer whose event takes the connection from the top of the loop.  The timer of the idle deadline of the message before is still in
 * the kqueue (a parked connection's timer events are skipped), so a connection that cannot be started again is closed the whole way (tcp_client_close() deletes both events): a bare close() would leave
 * that timer to fire on a context that went back to the pool and was given out again. */
static void tcp_resume_start(int kq, int fd, tcp_stream_ctx_t *c) {
  struct kevent ev;
  c->resume_pending = true;
  EV_SET(&ev, fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 1, c);
  if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) tcp_client_close(kq, fd, c, NULL, 0, 0);       /* (it cannot be started again: closing is better than a connection nobody looks at) */
}

/* 次のメッセージの期限までの時間 (ms、最小 1)。RFC 7766 §6.2.3 */
static uint32_t tcp_ms_until(int64_t deadline_ms, int64_t now_ms) {
  return deadline_ms > now_ms ? (uint32_t)(deadline_ms - now_ms) : 1;
}

/* A connection on a kqueue that does not know it: its read event and its timer, which every open one has (tcp_client_close() deletes both), and in TCP_STATE_WRITE the write
 * event.  One that cannot be watched is closed */
static void tcp_client_watch(int kq, tcp_stream_ctx_t *c, int64_t now) {
  struct kevent evs[3];
  EV_SET(&evs[0], c->fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, c);
  EV_SET(&evs[1], c->fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, (c->quota_yield || c->resume_pending) ? 1 : tcp_ms_until(c->idle_deadline_ms, now), c);
  EV_SET(&evs[2], c->fd, EVFILT_WRITE, EV_ADD, 0, 0, c);
  if (kevent(kq, evs, c->state == TCP_STATE_WRITE ? 3 : 2, NULL, 0, NULL) != 0) tcp_client_close(kq, c->fd, c, NULL, 0, 0);
}

/* What an async I/O thread (program and forward zones) could not send goes to the worker that had read the query: a list for each worker, linked through
 * g_tcp_pool_next (free while a context is in use).  top: 0 no worker takes any, 1 empty, else the context's index + 2 */
typedef struct {
  alignas(64) _Atomic uint32_t top;
  _Atomic int kq;
} tcp_rest_list_t;
static tcp_rest_list_t g_tcp_rest[KARIDNS_WORKER_THREADS_MAX];

/* the worker's kqueue, at its start and for each new one; a context that was given meanwhile to the old one is found by the trigger here */
STATIC_TEST void tcp_rest_register(int w, int kq) {
  struct kevent ev[2];
  EV_SET(&ev[0], TCP_REST_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[1], TCP_REST_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  uint32_t none = 0;
  atomic_store_explicit(&g_tcp_rest[w].kq, kq, memory_order_seq_cst);
  (void)atomic_compare_exchange_strong_explicit(&g_tcp_rest[w].top, &none, 1, memory_order_seq_cst, memory_order_seq_cst);
  (void)kevent(kq, ev, 2, NULL, 0, NULL);
}

/* The connection fd goes to worker w with the rest of its answer.  false: not possible, the caller closes it */
STATIC_TEST bool tcp_rest_give(int w, int fd, const uint8_t *msg, size_t len, size_t sent, uint32_t limit_ms) {
  if (w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return false;
  tcp_stream_ctx_t *const c = tcp_ctx_alloc();
  if (!c) return false;
  c->fd = fd;
  tcp_rest_keep(c, msg, len, sent, true, limit_ms);
  const uint32_t i = (uint32_t)(c - g_tcp_pool);
  uint32_t top = atomic_load_explicit(&g_tcp_rest[w].top, memory_order_relaxed);
  do {
    if (top == 0) {
      tcp_ctx_free(c);
      return false;
    }
    atomic_store_explicit(&g_tcp_pool_next[i], top, memory_order_relaxed);
  } while (!atomic_compare_exchange_weak_explicit(&g_tcp_rest[w].top, &top, i + 2, memory_order_seq_cst, memory_order_relaxed));
  struct kevent ev;
  EV_SET(&ev, TCP_REST_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(atomic_load_explicit(&g_tcp_rest[w].kq, memory_order_seq_cst), &ev, 1, NULL, 0, NULL);
  return true;
}

/* The worker takes over the connections it was given, and watches them.  last: it leaves; nothing more is given to it */
STATIC_TEST void tcp_rest_take(int w, int kq, bool last) {
  uint32_t top = atomic_exchange_explicit(&g_tcp_rest[w].top, last ? 0 : 1, memory_order_seq_cst);
  while (top > 1) {
    tcp_stream_ctx_t *const c = &g_tcp_pool[top - 2];
    top = atomic_load_explicit(&g_tcp_pool_next[top - 2], memory_order_relaxed);
    tcp_own_note(c, true);
    tcp_client_watch(kq, c, dns_mono_ms());
  }
}

/* A log line about what can come at the rate of the packets (a full queue, a datagram of a hostile Backend): at most one a second per thread (the
 * caller's log_rl_t is _Thread_local); the events held back meanwhile are added up and *held says how many in the next line. */
STATIC_TEST bool log_rl_ok(log_rl_t *rl, unsigned long n, unsigned long *held) {
  const time_t now = time(NULL);
  if (now == rl->last) {
    rl->held += n;
    return false;
  }
  rl->last = now;
  *held = rl->held;
  rl->held = 0;
  return true;
}

// UDP / IPC 送信失敗のログ。ホットパスで syslog が溢れないよう、スレッドごとに
// 1 秒 1 回へ間引き、間引いた件数を次のログにまとめて出す (log_rl_ok)。
// is_ipc: Frontend/Backend 間の AF_UNIX SOCK_DGRAM (EMSGSIZE は net.local.dgram.maxdgram 超過)
static void log_udp_send_drop(const char *path, bool is_ipc, int err, int dropped) {
  static _Thread_local log_rl_t rl;
  unsigned long suppressed = 0;
  if (!log_rl_ok(&rl, (unsigned long)dropped, &suppressed)) return;
  syslog(LOG_WARNING, "[%s] dropped %d UDP message(s): %s%s (+%lu suppressed in the last second)",
         path, dropped, strerror(err),
         (is_ipc && err == EMSGSIZE) ? "; reply exceeds net.local.dgram.maxdgram - IPC header" : "",
         suppressed);
}

/* ---- the size of a socket buffer (SO_RCVBUF / SO_SNDBUF): one helper for the IPC queues and the UDP sockets (0.7) ----
 * The kernel refuses a request above sb_max_adj = kern.ipc.maxsockbuf * MCLBYTES / (MSIZE + MCLBYTES) (sbreserve_locked(), sys/kern/uipc_sockbuf.c; ENOBUFS)
 * and the socket keeps the size it had: with the stock kern.ipc.maxsockbuf of 2 MB the 4 MB default would leave the queues at net.local.dgram.recvspace.  So
 * sockbuf_set() asks for the most the kernel takes: first sb_max_adj, as the sysctl is read once at the start, then half and half again if that was refused
 * as well, and never less than the socket has.  The sizes in force are noted for karictl ipcstats (kind 0: the queues between the routers and the workers,
 * kind 1: the UDP sockets of the routers; asked: the largest request, got: the smallest size in force). */
typedef struct {
  _Atomic int asked[2][2];     /* [kind][0 = receive, 1 = send] */
  _Atomic int got[2][2];       /* 0 = none noted yet */
} sockbuf_sizes_t;
static sockbuf_sizes_t g_sockbuf_fallback;
static sockbuf_sizes_t *g_sockbuf_sizes = &g_sockbuf_fallback;
/* 0.7: the Backend that is in the stop of its zone store (backend_shutdown(): the clean checkpoint and its fsync()s) says its pid here, in the
 * shared area of ipcd_init(), so that the Manager gives it up to SHUTDOWN_STORE_KILL_MS instead of SHUTDOWN_KILL_MS.  A kill in the middle of it
 * is a crash of the store: an unlogged first fill goes back to its last bulk checkpoint, with no bulk checkpoint yet the empty store (suite
 * 2026-11-26 on ZFS: the fsync() of the superblock waited for the pool's transaction group for more than 10 s).  0: none.  A pid that is
 * not the Backend's of now (a Backend that died in its stop) is not taken for it. */
typedef struct {
  _Atomic int store_stop_pid;
} stopshare_t;
static stopshare_t g_stopshare_fallback;
static stopshare_t *g_stopshare = &g_stopshare_fallback;
/* 0.7 reply admission (reply_admit()): for each router f and worker w, the sent_ms of the last reply frame router f took from w's queue and sent on to
 * its client (0: none yet).  Written by the router (one writer per entry), read by the worker, both relaxed: it is a time, nothing is ordered by it.
 * In the shared area of ipcd_init(), mapped before the fork (no descriptor, no right in the sandbox), released with the processes.
 * seq (depth-bounded admission, reply_seq_publish()): sent_ms << 32 | the 24-bit sequence number of the last frame of the worker thread that router f
 * took from w's queue (0: none), one 64-bit store so that the number and its time are read together.  8-byte aligned (ipcd_init() rounds the offset
 * up: the struct follows stopshare_t, 4 octets; a 64-bit atomic at 4 mod 8 is undefined behaviour and may straddle a cache line). */
typedef struct {
  _Atomic uint64_t seq[KARIDNS_ROUTER_THREADS_MAX][KARIDNS_WORKER_THREADS_MAX];
  _Atomic uint32_t ms[KARIDNS_ROUTER_THREADS_MAX][KARIDNS_WORKER_THREADS_MAX];
  /* pub (flake 128 fix): the router's clock (admit_now_ms()) when it stored a new seq entry; stored before the entry, which is stored with release
   * and read with acquire (reply_admit()): a worker that reads a number reads this time or a later one, never an earlier (reply_rate_piece()) */
  _Atomic uint32_t pub[KARIDNS_ROUTER_THREADS_MAX][KARIDNS_WORKER_THREADS_MAX];
} replyseen_t;
_Static_assert(_Alignof(replyseen_t) == 8 && _Alignof(_Atomic uint64_t) == 8, "replyseen_t: 64-bit atomics, placed at an 8-byte boundary by ipcd_init()");
#define IPCD_REPLYSEEN_ALIGN 8
static replyseen_t g_replyseen_fallback;
static replyseen_t *g_replyseen = &g_replyseen_fallback;

/* The value of a numeric sysctl for a log line, -1 when it cannot be read. */
static long long sysctl_num(const char *name) {
  unsigned long v = 0;
  size_t l = sizeof(v);
  if (sysctlbyname(name, &v, &l, NULL, 0) != 0 || l != sizeof(v)) return -1;
  return (long long)v;
}

/* sb_max_adj for a kern.ipc.maxsockbuf, and the kern.ipc.maxsockbuf that gives `size` (rounded up) */
STATIC_TEST unsigned long sockbuf_limit_for(unsigned long maxsockbuf) {
  return (unsigned long)((unsigned long long)maxsockbuf * MCLBYTES / (MSIZE + MCLBYTES));
}
STATIC_TEST unsigned long sockbuf_maxsockbuf_for(unsigned long size) {
  return (unsigned long)(((unsigned long long)size * (MSIZE + MCLBYTES) + MCLBYTES - 1) / MCLBYTES);
}

static long long g_sockbuf_maxsockbuf = -2;       /* kern.ipc.maxsockbuf, read once (-1: cannot be read) */
STATIC_TEST long long sockbuf_maxsockbuf(void) {
  if (g_sockbuf_maxsockbuf < -1) g_sockbuf_maxsockbuf = sysctl_num("kern.ipc.maxsockbuf");
  return g_sockbuf_maxsockbuf;
}

/* Sets option `opt` of fd to `want`, or to the most the kernel takes.  Returns the size in force (getsockopt; 0 when it cannot be read) and, in *err, the
 * errno of the request for `want` (0 when it was taken). */
STATIC_TEST int sockbuf_set(int fd, int opt, int want, int *err) {
  int cur = 0;
  socklen_t l = sizeof(cur);
  *err = 0;
  if (getsockopt(fd, SOL_SOCKET, opt, &cur, &l) != 0) cur = 0;
  if (setsockopt(fd, SOL_SOCKET, opt, &want, sizeof(want)) != 0) {
    *err = errno;
    if (*err == ENOBUFS || *err == EINVAL) {
      long long try = want;
      const long long mx = sockbuf_maxsockbuf();
      if (mx > 0 && (long long)sockbuf_limit_for((unsigned long)mx) < try) try = (long long)sockbuf_limit_for((unsigned long)mx);
      else try /= 2;
      for (; try > cur && try >= 4096; try /= 2) {
        const int v = (int)try;
        if (setsockopt(fd, SOL_SOCKET, opt, &v, sizeof(v)) == 0) break;
      }
    }
  }
  int got = 0;
  l = sizeof(got);
  if (getsockopt(fd, SOL_SOCKET, opt, &got, &l) != 0) got = 0;
  return got;
}

/* The sizes in force, for karictl ipcstats (a router process notes its UDP sockets in the shared area: ipcd_init()) */
STATIC_TEST void sockbuf_note(int kind, int dir, int asked, int got) {
  int a = atomic_load_explicit(&g_sockbuf_sizes->asked[kind][dir], memory_order_relaxed);
  while (asked > a && !atomic_compare_exchange_weak_explicit(&g_sockbuf_sizes->asked[kind][dir], &a, asked, memory_order_relaxed, memory_order_relaxed)) {}
  int g = atomic_load_explicit(&g_sockbuf_sizes->got[kind][dir], memory_order_relaxed);
  while ((g == 0 || got < g) && !atomic_compare_exchange_weak_explicit(&g_sockbuf_sizes->got[kind][dir], &g, got, memory_order_relaxed, memory_order_relaxed)) {}
}

/* ---- 0.7: counters of the queries and replies that are lost between the routers and the workers (dns_server_internal.h ipcd_t) ----
 * The slots are in an anonymous shared mapping (ipcd_init(), made before the Backend and the routers are forked: one slot per router, the
 * last is the Backend's), so the Backend can sum what the router processes counted.  g_ipcd_self is the slot of this process; until ipcd_set_self()
 * (and in a unit test) it is a private slot, so that ipcd_add() never needs a test for NULL.  Relaxed adds: nothing is ordered by them. */
#define IPCD_SLOTS (KARIDNS_ROUTER_THREADS_MAX + 1)
static ipcd_slot_t g_ipcd_fallback;
static ipcd_slot_t *g_ipcd_slots = NULL;
static ipcd_slot_t *g_ipcd_self = &g_ipcd_fallback;
static const char *const g_ipcd_names[IPCD_COUNT] = {
  "router.worker.spilled", "router.worker.dropped_full", "router.worker.dropped_error", "router.rx.truncated", "router.rx.short",
  "router.reply.short", "router.reply.bad_length", "router.reply.bad_socket", "router.client.dropped_full", "router.client.dropped_error",
  "worker.rx.short", "worker.rx.bad_length", "worker.reply.dropped_full", "worker.reply.dropped_error", "worker.async.dropped_full",
  "worker.udp.truncated", "worker.udp.short", "router.reply.cut", "router.client.retried", "worker.reply.retried",
  "worker.admit.paused", "worker.admit.paused_ms", "worker.admit.dropped_stale", "worker.async.dropped_late", "worker.async.dropped_behind",
};
_Static_assert(sizeof(g_ipcd_names) / sizeof(g_ipcd_names[0]) == IPCD_COUNT, "a name for every IPC counter");
/* udp-receive backend: the queries each worker read from its own UDP sockets (ipcworker.<w>.queries).  The workers are threads of the Backend, which
 * also formats the reply: no shared mapping is needed; one cache line per worker (one writer each) */
static struct { alignas(64) _Atomic uint64_t n; } g_ipcd_wrecv[KARIDNS_WORKER_THREADS_MAX];

/* 0.7: the reply-admission counters of each worker (ipcw_t, ipcworker.<w>.admit_* / async_dropped / reply_dropped_full), a line of its own per worker (no false
 * sharing with the steal slots).  They change only when a worker pauses or something is dropped, never on the open path.  Written with a relaxed add:
 * the worker's own thread mostly, but an async thread counts for the worker of its task (t_ipcw_worker), so there is no single writer.  The totals
 * (ipcd_add()) are counted at the same places: the per-worker values add up to them, except what has no worker (-1: a TCP async query, a thread that
 * is no worker's). */
static struct { alignas(64) _Atomic uint64_t c[IPCW_COUNT]; } g_ipcw[KARIDNS_WORKER_THREADS_MAX];
STATIC_TEST _Thread_local int t_ipcw_worker = -1;   /* the worker this thread counts for: a worker thread's own index; an async thread: the worker of the task it runs */

void ipcw_add(int worker, ipcw_t c, uint64_t n) {
  if (n && worker >= 0 && worker < KARIDNS_WORKER_THREADS_MAX) atomic_fetch_add_explicit(&g_ipcw[worker].c[c], n, memory_order_relaxed);
}

uint64_t ipcw_get(int worker, ipcw_t c) {
  return (worker >= 0 && worker < KARIDNS_WORKER_THREADS_MAX) ? atomic_load_explicit(&g_ipcw[worker].c[c], memory_order_relaxed) : 0;
}

STATIC_TEST void ipcd_init(void) {
  if (g_ipcd_slots) return;
  void *p = mmap(NULL, sizeof(ipcd_slot_t) * IPCD_SLOTS + sizeof(sockbuf_sizes_t) + sizeof(stopshare_t) + IPCD_REPLYSEEN_ALIGN + sizeof(replyseen_t),
                 PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) {
    syslog(LOG_WARNING, "[IPC] cannot map the shared drop counters (%m): what the routers drop is not counted in karictl ipcstats");
    return;
  }
  g_ipcd_slots = p;                  /* (zero filled) */
  g_sockbuf_sizes = (sockbuf_sizes_t *)(g_ipcd_slots + IPCD_SLOTS);
  g_stopshare = (stopshare_t *)(g_sockbuf_sizes + 1);
  g_replyseen = (replyseen_t *)(((uintptr_t)(g_stopshare + 1) + IPCD_REPLYSEEN_ALIGN - 1) & ~(uintptr_t)(IPCD_REPLYSEEN_ALIGN - 1));   /* (replyseen_t) */
  g_ipcd_self = &g_ipcd_slots[IPCD_BACKEND_SLOT];
}

STATIC_TEST void ipcd_set_self(int slot) {
  if (g_ipcd_slots && slot >= 0 && slot < IPCD_SLOTS) g_ipcd_self = &g_ipcd_slots[slot];
}

void ipcd_add(ipcd_t c, uint64_t n) {
  if (n) atomic_fetch_add_explicit(&g_ipcd_self->c[c], n, memory_order_relaxed);
}

/* A router counts the queries it passes on in its own slot (one writer: a plain load and store, no locked add); the Backend reads them for ipcstats */
void ipcd_routed_add(uint64_t n) {
  if (n) atomic_store_explicit(&g_ipcd_self->routed, atomic_load_explicit(&g_ipcd_self->routed, memory_order_relaxed) + n, memory_order_relaxed);
}

uint64_t ipcd_routed(int slot) {
  if (!g_ipcd_slots) return slot == 0 ? atomic_load_explicit(&g_ipcd_fallback.routed, memory_order_relaxed) : 0;   /* (no shared area: one private slot) */
  return (slot >= 0 && slot < IPCD_SLOTS) ? atomic_load_explicit(&g_ipcd_slots[slot].routed, memory_order_relaxed) : 0;
}

void ipcd_wrecv_add(int worker, uint64_t n) {
  if (n && worker >= 0 && worker < KARIDNS_WORKER_THREADS_MAX)
    atomic_store_explicit(&g_ipcd_wrecv[worker].n, atomic_load_explicit(&g_ipcd_wrecv[worker].n, memory_order_relaxed) + n, memory_order_relaxed);
}

uint64_t ipcd_wrecv(int worker) {
  return (worker >= 0 && worker < KARIDNS_WORKER_THREADS_MAX) ? atomic_load_explicit(&g_ipcd_wrecv[worker].n, memory_order_relaxed) : 0;
}

uint64_t ipcd_total(ipcd_t c) {
  uint64_t t = 0;
  if (!g_ipcd_slots) return atomic_load_explicit(&g_ipcd_fallback.c[c], memory_order_relaxed);
  for (int s = 0; s < IPCD_SLOTS; s++) t += atomic_load_explicit(&g_ipcd_slots[s].c[c], memory_order_relaxed);
  return t;
}

/* A counter of ipc.dropped.total: not a spill or a retry (served), a cut (a datagram: its bad frame is counted), a pause of the admission (nothing dropped) */
bool ipcd_is_loss(ipcd_t c) {
  return c != IPCD_RTW_SPILLED && c != IPCD_RREP_CUT && c != IPCD_RCLI_RETRIED && c != IPCD_WREP_RETRIED && c != IPCD_WADMIT_PAUSED && c != IPCD_WADMIT_PAUSED_MS;
}

/* The reply of `karictl ipcstats`: "ipc.<name>=<n>" lines, then ipc.dropped.total (every counter but the spills: a spilled query was served by
 * another worker).  Text, so that a karictl of another version still reads it. */
size_t ipcd_format(char *buf, size_t cap) {
  size_t len = 0;
  uint64_t dropped = 0;
  for (int i = 0; i < IPCD_COUNT; i++) {
    const uint64_t v = ipcd_total((ipcd_t)i);
    if (ipcd_is_loss((ipcd_t)i)) dropped += v;
    int w = snprintf(buf + len, cap - len, "ipc.%s=%llu\n", g_ipcd_names[i], (unsigned long long)v);
    if (w < 0 || (size_t)w >= cap - len) return len;
    len += (size_t)w;
  }
  int w = snprintf(buf + len, cap - len, "ipc.dropped.total=%llu\n", (unsigned long long)dropped);
  if (w > 0 && (size_t)w < cap - len) len += (size_t)w;
  /* the queries each router read and handed to the workers (B3: with several routers, SO_REUSEPORT_LB shares the clients' ports out; a router at 0 is idle) */
  for (int r = 0; r < g_num_frontend_routers && r < KARIDNS_ROUTER_THREADS_MAX; r++) {
    w = snprintf(buf + len, cap - len, "ipcrouter.%d.queries=%llu\n", r, (unsigned long long)ipcd_routed(r));
    if (w < 0 || (size_t)w >= cap - len) return len;
    len += (size_t)w;
  }
  /* udp-receive backend (B3 phase 2): the queries each worker read from its own UDP sockets (SO_REUSEPORT_LB shares the clients out over the workers;
   * the routers' lines then count only what came in on their NOTIFY sockets) */
  for (int wk = 0; g_be_udp_count > 0 && wk < g_num_workers && wk < KARIDNS_WORKER_THREADS_MAX; wk++) {
    /* (0.7 work stealing: stolen = the queries this worker ran from other workers' sockets, lent = the ones others ran from its sockets; the kernel's
     * share of its sockets is queries - stolen + lent) */
    w = snprintf(buf + len, cap - len, "ipcworker.%d.queries=%llu\nipcworker.%d.stolen=%llu\nipcworker.%d.lent=%llu\n", wk, (unsigned long long)ipcd_wrecv(wk),
                 wk, (unsigned long long)steal_stolen(wk), wk, (unsigned long long)steal_lent(wk));
    if (w < 0 || (size_t)w >= cap - len) return len;
    len += (size_t)w;
    /* 0.7: the reply-admission counters of this worker (ipcw_t); they add up to the ipc.worker.* totals above, but async_dropped, which leaves out the TCP
     * queries (no worker's queue) */
    w = snprintf(buf + len, cap - len, "ipcworker.%d.admit_paused=%llu\nipcworker.%d.admit_paused_ms=%llu\nipcworker.%d.admit_dropped_stale=%llu\n"
                 "ipcworker.%d.async_dropped=%llu\nipcworker.%d.reply_dropped_full=%llu\n",
                 wk, (unsigned long long)ipcw_get(wk, IPCW_ADMIT_PAUSED), wk, (unsigned long long)ipcw_get(wk, IPCW_ADMIT_PAUSED_MS),
                 wk, (unsigned long long)ipcw_get(wk, IPCW_ADMIT_STALE), wk, (unsigned long long)ipcw_get(wk, IPCW_ASYNC_DROPPED),
                 wk, (unsigned long long)ipcw_get(wk, IPCW_REPLY_FULL));
    if (w < 0 || (size_t)w >= cap - len) return len;
    len += (size_t)w;
  }
  /* the sizes of the socket buffers in force (smallest of each kind; asked = the largest request): ipcbuf.<kind>.<direction>.asked / .got, 0 = not set */
  static const char *const kinds[2] = { "queue", "udp" };
  static const char *const dirs[2] = { "rcv", "snd" };
  for (int k = 0; k < 2; k++)
    for (int d = 0; d < 2; d++) {
      w = snprintf(buf + len, cap - len, "ipcbuf.%s.%s.asked=%d\nipcbuf.%s.%s.got=%d\n", kinds[k], dirs[d],
                   atomic_load_explicit(&g_sockbuf_sizes->asked[k][d], memory_order_relaxed), kinds[k], dirs[d],
                   atomic_load_explicit(&g_sockbuf_sizes->got[k][d], memory_order_relaxed));
      if (w < 0 || (size_t)w >= cap - len) return len;
      len += (size_t)w;
    }
  return len;
}

/* the send of sendmmsg_run(): sendmmsg(2); a unit test puts a socket in its place that refuses a number of times (router_send_clients()) */
STATIC_TEST ssize_t (*g_sendmmsg_fn)(int, struct mmsghdr *, size_t, int) = sendmmsg;

/* sendmmsg() は途中の 1 通が失敗するとそこで止まり、送れた件数だけを返す
 * (失敗した 1 通以降は送られない)。戻り値を無視すると、過大な応答 (EMSGSIZE) や
 * 到達不能な宛先 (EHOSTUNREACH 等) 1 通のために同じバッチの他クライアント宛て応答まで
 * 捨ててしまうため、失敗した 1 通だけを飛ばして残りを送り直す。
 * EAGAIN / ENOBUFS (非ブロッキングで送信バッファ満杯) は送り直しても失敗するので、そこで止めて
 * 送れなかった残りの件数を返す (*rest: msgs[n - *rest .. n) が未送信)。
 * 戻り値: そのメッセージ自身の失敗で捨てた件数 (*last_err に最後の errno)。 */
static int sendmmsg_run(int fd, struct mmsghdr *msgs, int n, int *rest, int *last_err) {
  int off = 0;
  int hard = 0;
  *rest = 0;
  while (off < n) {
    int r = (int)g_sendmmsg_fn(fd, msgs + off, (size_t)(n - off), MSG_DONTWAIT);
    if (r > 0) {
      off += r;
      continue;
    }
    if (r < 0 && errno == EINTR)
      continue;
    int e = (r < 0) ? errno : EIO;
    *last_err = e;
    if (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS) {
      *rest = n - off;
      break;
    }
    hard++;  // msgs[off] だけを破棄して続行
    off++;
  }
  return hard;
}

/* One batch to one socket.  Whatever it cannot send is dropped, counted (`first` is the counter of "queue full", first + 1 the one of "other
 * failure"), and logged once a second.  Returns the number dropped. */
STATIC_TEST int sendmmsg_skip_failed(int fd, struct mmsghdr *msgs, int n, const char *path, bool is_ipc, ipcd_t first) {
  int rest = 0, last_err = 0;
  const int hard = sendmmsg_run(fd, msgs, n, &rest, &last_err);
  ipcd_add(first, (uint64_t)rest);
  ipcd_add((ipcd_t)(first + 1), (uint64_t)hard);
  if (hard + rest > 0)
    log_udp_send_drop(path, is_ipc, last_err, hard + rest);
  return hard + rest;
}

/* Router -> clients (B3 phase 3 fix): the replies msgs[0 .. n) on the client UDP socket fd.  A full queue (ENOBUFS: the interface's transmit
 * queue, as em0's one queue under 600k+ replies a second; EAGAIN: the socket) is a moment's state, not a reason to drop the rest of the batch
 * at once as sendmmsg_skip_failed() does: measured on the 8-CPU Xeon test server at 700k offered, 225 ENOBUFS a second cost 980 replies a second, about 4.4 replies
 * dropped per refusal.  The unsent tail is sent again, in order (so the replies of one socket keep their order): at once, then after pauses of
 * ROUTER_TX_PAUSE_US, until it has gone or ROUTER_TX_BUDGET_US have passed since the first refusal; what is still left is dropped and counted
 * (IPCD_RCLI_FULL: replies finally dropped; IPCD_RCLI_ERR: a reply that failed for its own reason, skipped as before).  The bound: one batch
 * holds the router at most ROUTER_TX_BUDGET_US plus one pause (nanosleep may overshoot by the timer's resolution, tens of microseconds).  A
 * socket that used up its budget is marked *stuck: its next batches are tried once without waiting (as before the fix) until one goes out
 * whole, so a socket that stays full costs the router one budget per episode, not one per batch, and the other sockets are not held.  The
 * replies that went out after a wait are counted as IPCD_RCLI_RETRIED (not a loss).  No allocation.  Returns the number dropped. */
#define ROUTER_TX_BUDGET_US 300
#define ROUTER_TX_PAUSE_US 20
/* the budget in force (a unit test widens it for the cases that must succeed: a loaded VM's nanosleep can overshoot 300 us; read only after a refusal) */
STATIC_TEST long g_router_tx_budget_us = ROUTER_TX_BUDGET_US;
STATIC_TEST int router_send_clients(int fd, struct mmsghdr *msgs, int n, bool *stuck) {
  int off = 0, hard = 0, last_err = 0, retried = 0, tries = 0;
  struct timespec t0 = { 0, 0 };
  while (off < n) {
    int rest = 0;
    const int h = sendmmsg_run(fd, msgs + off, n - off, &rest, &last_err);
    hard += h;
    if (tries > 0) retried += (n - off) - rest - h;   /* (sent in this round, after a refusal) */
    off = n - rest;
    if (rest == 0) break;
    if (*stuck) break;                            /* (this socket used its budget and has not sent a whole batch since) */
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (tries == 0) t0 = now;
    else if ((now.tv_sec - t0.tv_sec) * 1000000L + (now.tv_nsec - t0.tv_nsec) / 1000 >= g_router_tx_budget_us) {
      *stuck = true;
      break;
    }
    if (tries > 0) {
      const struct timespec pause = { 0, ROUTER_TX_PAUSE_US * 1000L };
      nanosleep(&pause, NULL);
    }
    tries++;
  }
  const int full = n - off;
  if (full == 0) *stuck = false;
  ipcd_add(IPCD_RCLI_FULL, (uint64_t)full);
  ipcd_add(IPCD_RCLI_ERR, (uint64_t)hard);
  ipcd_add(IPCD_RCLI_RETRIED, (uint64_t)retried);
  if (hard + full > 0) log_udp_send_drop("Frontend UDP", false, last_err, hard + full);
  return hard + full;
}

/* B3 phase 3: the most octets of one packed worker -> router datagram (dns_ipc_frame.h): net.local.dgram.maxdgram, read by setup_ipc_tables()
 * before the fork (the Backend cannot read a sysctl in capability mode).  Until then (unit tests) a small default. */
STATIC_TEST size_t g_ipc_pack_max = UDP_IPC_PACK_DEFAULT;

/* the send of ipc_send_frames(): sendmsg(2); a unit test puts a queue in its place that refuses a number of times (ipc_reply_flush()) */
STATIC_TEST ssize_t (*g_ipc_sendmsg_fn)(int, const struct msghdr *, int) = sendmsg;

/* One datagram of the frames iov[0 .. cnt): 0, or the errno (a datagram goes whole or not at all) */
static int ipc_send_frames(int fd, struct iovec *iov, int cnt) {
  struct msghdr mh;
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = iov;
  mh.msg_iovlen = cnt;
  ssize_t r;
  do {
    r = g_ipc_sendmsg_fn(fd, &mh, MSG_DONTWAIT);
  } while (r < 0 && errno == EINTR);
  return r < 0 ? errno : 0;
}

/* 0.7 (IPC backpressure): a worker -> router queue that is full is waited for, not dropped at once.  On 1 CPU the worker, woken by the network
 * interrupt, keeps the CPU and the router that empties its queue does not run: measured on a 1 vCPU VM (2026-11-22), every reply lost at 35k qps
 * was a reply this queue refused (ipc.worker.reply.dropped_full), and the router at nice -20 alone took the ceiling from 35k to 40-42.5k qps.
 * The wait cannot be an event: a unix datagram socket of FreeBSD 15 reports itself writable (poll POLLOUT, kevent EVFILT_WRITE with the whole
 * send buffer free) while its queue is full and sendmsg() fails with ENOBUFS (measured on 15.1; the queue of a connected pair is the
 * sender's SO_SNDBUF).  So the refused datagram is sent again, in order (the replies of one worker keep their order): at once, then after
 * pauses of IPC_REPLY_PAUSE_US, which give the CPU to the router,
 * until it goes or IPC_REPLY_BUDGET_US have passed since the first refusal of the batch; only what is still refused then is dropped and counted
 * (IPCD_WREP_FULL), as before.  Meanwhile the queries wait in the worker's UDP socket (the kernel drops there if it overflows, counted by netstat).
 * A queue that used up its budget is marked for this thread (a router that is stopped or hung): its next batches are tried once without waiting,
 * until one goes whole, so a dead router costs one budget per episode, not one per batch.  The replies that went out after a wait are counted as
 * IPCD_WREP_RETRIED (not a loss).  Nothing of this runs when the send succeeds: the clock, the marks and the pauses are after a refusal only.
 * Rule 2: no new descriptor and no new kind of I/O; the send is the one the worker always made, on the descriptor it holds.
 * The values, measured on the 1 vCPU VM (2026-11-22, 30 s runs, 3 per rate; before: 35k 2 of 3, 37.5k 0 of 3): pauses of 50 us and a budget of
 * 2 ms were no better (35k 2 of 3, 37.5k 0 of 3: the queue was still full after the budget), and 50 us with 20 ms collapsed (35k: 86-91 % lost,
 * the worker woke every 50 us and the router could not catch up); pauses of 1 ms let the router empty much of the queue in one go, and with a
 * budget of 50 ms no reply was dropped at the queue at 35k-45k qps (37.5k 3 of 3, 40k and 42.5k 3 of 6; what is lost above that is the worker's
 * UDP socket overflowing).  A wait is rare on several CPUs (the router runs beside the worker). */
#define IPC_REPLY_BUDGET_US 50000
#define IPC_REPLY_PAUSE_US 1000
/* the budget in force (a unit test sets it; read only after a refusal) */
STATIC_TEST long g_ipc_reply_budget_us = IPC_REPLY_BUDGET_US;
/* the router queues (descriptor + 1; 0 = a free slot) whose budget this thread used up and that have not taken a whole batch since.  A worker
 * talks to one router (udp-receive backend) or to each (frontend), an asynchronous thread to each: at most KARIDNS_ROUTER_THREADS_MAX */
static _Thread_local int t_ipc_marked[KARIDNS_ROUTER_THREADS_MAX];
static _Thread_local int t_ipc_nmarked;
typedef struct {
  int tries;              /* (the refusals waited for in this batch) */
  bool gave_up;           /* (the budget is used, or the queue was marked: no more waiting in this batch) */
  struct timespec t0;     /* (the first refusal) */
} ipc_wait_t;

static int ipc_mark_slot(int fd) {
  for (int i = 0; i < KARIDNS_ROUTER_THREADS_MAX; i++)
    if (t_ipc_marked[i] == fd + 1) return i;
  return -1;
}

/* After the refusal of a full queue: true = send again now (after a pause from the second refusal of the batch on), false = drop */
static bool ipc_wait_more(int fd, ipc_wait_t *w) {
  if (w->gave_up) return false;
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  if (w->tries == 0) {
    if (t_ipc_nmarked > 0 && ipc_mark_slot(fd) >= 0) {   /* (a queue that used its budget and has taken no whole batch since: not waited for) */
      w->gave_up = true;
      return false;
    }
    w->t0 = now;
  } else if ((now.tv_sec - w->t0.tv_sec) * 1000000L + (now.tv_nsec - w->t0.tv_nsec) / 1000 >= g_ipc_reply_budget_us) {
    w->gave_up = true;
    const int s = fd >= 0 ? ipc_mark_slot(-1) : -1;          /* (a free slot, value 0: there is always one, see t_ipc_marked) */
    if (s >= 0) {
      t_ipc_marked[s] = fd + 1;
      t_ipc_nmarked++;
    }
    return false;
  } else {
    const struct timespec pause = { 0, IPC_REPLY_PAUSE_US * 1000L };
    nanosleep(&pause, NULL);
  }
  w->tries++;
  return true;
}

/* ipc_send_frames(), waiting for a full queue within the batch's budget (ipc_wait_more()): 0, or the errno of the last refusal */
static int ipc_send_frames_wait(int fd, struct iovec *iov, int cnt, ipc_wait_t *w) {
  int e;
  while ((e = ipc_send_frames(fd, iov, cnt)) != 0 && (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS) && ipc_wait_more(fd, w)) {}
  return e;
}

/* ---- 0.7 reply admission: a worker takes no query whose reply would wait too long for its router ----
 * Found on a 1 vCPU VPS under host CPU steal (2026-12-02): the router, starved, sent ~2-2.5k replies/s; the worker went on answering into its queue to
 * the router (the sender's SO_SNDBUF, udp-sndbuf-size: 4 MB), which then held seconds of replies, and every reply left after its client's 1 s time-out:
 * goodput ~0 at 10k-40k qps although ~5k/s could be answered in time.  A queue sized in octets cannot say how long it is in time, so the worker
 * measures the time: each reply frame carries the time the worker sent it (udp_ipc_t.sent_ms), the router publishes the sent_ms of the last frame it
 * took and sent on to the client (g_replyseen, shared area), and the worker, which knows when it sent what (reply_age_t), has the age of the oldest
 * reply still waiting in its queue (reply_age_ms()).  While that age is REPLY_ADMIT_MS or more the worker reads no query whose reply would go into
 * that queue (its UDP sockets, the router's queue of queries, the sockets of the others it would steal from): the queries stay in the kernel's socket
 * buffer, which drops what does not fit -- overload is decided at admission, and an answer that was made is never dropped for being late.  It looks
 * again every IPC_REPLY_PAUSE_US (the worker's kevent() wait) and reads on when the age is below REPLY_ADMIT_MS.
 * What waited in the socket while it was not read is old: a source the admission left unread and that has not been read empty for QUERY_ADMIT_MS
 * or more is read empty without an answer when reading resumes (admit_stale_drop(), counted as worker.admit.dropped_stale): answering a query that
 * already waited that long in our own buffer only adds a late answer and keeps the queue of replies full; the queries that come after it are fresh.
 * It never happens without a preceding pause, so a busy worker whose router keeps up never drops a query here.
 * REPLY_ADMIT_MS = 200: a router that keeps up holds a reply for microseconds to a millisecond, and the existing wait for a full queue
 * (IPC_REPLY_BUDGET_US, 50 ms) handles a burst in octets below it.  QUERY_ADMIT_MS = 500: a query that waited less can still be answered inside the
 * client's 1 s (its reply then waits at most REPLY_ADMIT_MS, and the router and the network need a margin), so a router held for a few hundred ms
 * (or the 100-200 ms stop of tests/run_ipc_drops_test.sh E2) costs no query; one value for both would drop those that could still be answered.  Nothing changes when the router keeps up: one clock read and two loads of the shared entries per batch (the second: the depth, below).
 * Rule 2: no descriptor, no new right: the shared area exists since the start (ipcd_init()), the reads and the recv() are on the worker's own sockets. */
#define REPLY_ADMIT_MS 200
#define QUERY_ADMIT_MS 500
#define ADMIT_STALE_BACK_MS REPLY_ADMIT_MS   /* (admit_src_take(): the oldest a pause's stale clock starts before the pause) */
STATIC_TEST bool g_reply_admit;         /* on in the Backend when the shared area exists (backend main, before the workers start): off in a unit test */
#ifdef KARIDNS_UNIT_TEST
_Atomic uint32_t g_test_now_ms;         /* (unit tests only: a clock the test sets, so that no check depends on how long a step took; 0: the real one) */
#endif

STATIC_TEST uint32_t admit_now_ms(void) {
#ifdef KARIDNS_UNIT_TEST
  const uint32_t tv = atomic_load_explicit(&g_test_now_ms, memory_order_relaxed);
  if (tv) return tv;
#endif
  struct timespec ts;
#ifdef CLOCK_MONOTONIC_FAST
  clock_gettime(CLOCK_MONOTONIC_FAST, &ts);   /* (the tick: enough for 200 ms, and cheaper than CLOCK_MONOTONIC) */
#else
  clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
  const uint32_t v = (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
  return v ? v : 1;                             /* (0 is "none") */
}

/* (reply_age_t: dns_server_internal.h) */
static _Thread_local reply_age_t t_reply_age[KARIDNS_ROUTER_THREADS_MAX];

STATIC_TEST reply_age_t *reply_age_of(int fd) {
  reply_age_t *free_slot = NULL;
  for (int i = 0; i < KARIDNS_ROUTER_THREADS_MAX; i++) {
    if (t_reply_age[i].fd1 == fd + 1) return &t_reply_age[i];
    if (!free_slot && t_reply_age[i].fd1 == 0) free_slot = &t_reply_age[i];
  }
  if (free_slot) free_slot->fd1 = fd + 1;     /* (a worker has at most one queue per router; an asynchronous thread that sends on more is never asked) */
  return free_slot;
}

/* The age in ms of the oldest reply of this queue that the router has not taken, given seen (the router's g_replyseen entry), seqv (its number entry,
 * g_replyseen->seq: 0 when not known) and now.  The queue is FIFO: everything sent up to seen is taken.  Nothing sent after seen: 0, and first_ms is
 * cleared.  Else the oldest waiting reply was sent at the later of first_ms and seen (first_ms: no send of this thread before it is waiting, the
 * earlier ones were taken).  ms times compare modulo 2^32.
 * The stamp is the clock's tick (CLOCK_MONOTONIC_FAST: 10 ms on a VM with kern.hz=100), so the frames of a burst share one stamp, and "sent up to
 * seen" cannot tell the first frame of the last stamp from its last: with seen equal to the last send the age read 0 while ~930 of a burst of 1000
 * frames still waited, the worker read on, and its answers left after the client's 1 s (flake 124, 2026-12-04, pc101: 10-1409 late answers per run
 * of run_reply_admission_test.sh part B; 0 in 10 of 10 runs with this rule and the depth rule at any age).  So while the router's number says
 * frames of this thread still wait (reply_seq_depth() > 0) and the last frame it took carries the stamp of this thread's last send, the waiting
 * frames all carry that stamp: the age is from it.  (A number entry with an older stamp is the case above: the age from first_ms / seen.) */
STATIC_TEST uint32_t reply_seq_depth(const reply_age_t *a, uint32_t seen);   /* (below) */
STATIC_TEST uint32_t reply_age_ms(reply_age_t *a, uint32_t seen, uint64_t seqv, uint32_t now) {
  if (a->last_ms == 0) return 0;
  if (seen != 0 && (int32_t)(a->last_ms - seen) <= 0) {
    if (seqv != 0 && (uint32_t)(seqv >> 32) == a->last_ms && reply_seq_depth(a, (uint32_t)seqv) > 0) {
      const int32_t d = (int32_t)(now - a->last_ms);
      return d > 0 ? (uint32_t)d : 0;
    }
    a->first_ms = 0;
    return 0;
  }
  uint32_t head = a->first_ms ? a->first_ms : a->last_ms;
  if (seen != 0 && (int32_t)(seen - head) > 0) head = seen;
  const int32_t d = (int32_t)(now - head);
  return d > 0 ? (uint32_t)d : 0;
}

/* A send of this thread on fd at now (ipc_reply_flush()) */
static void reply_age_sent(int fd, uint32_t now) {
  reply_age_t *a = reply_age_of(fd);
  if (!a) return;
  if (a->first_ms == 0) a->first_ms = now;
  a->last_ms = now;
}

/* The router f took the frames up to sent_ms of worker w's queue and sent them on (the router's IPC read loop; router f is the only writer of the
 * entry).  A queue can have two senders: the worker, and an asynchronous thread that answers a program or forward zone on the worker's pair
 * (async_io_worker_func(): task.active_fd), each stamping its frames when its flush begins, so their frames can reach the queue out of stamp order.  The
 * entry therefore keeps the latest stamp taken, never an older one: an older stamp taken after a newer one would tell the worker that its newer
 * replies still wait, and a paused worker sends nothing that could correct it (re-audit R-I7).  The other way round (a newer stamp taken before the
 * worker's older frame) says "taken" early: the worker sees its waiting frames as taken until it sends again (reply_age_sent() starts a new
 * first_ms), so it may read on while they wait; it fails open (no pause, no drop), never closed. */
#define REPLY_SEEN_STALE_MS 10000

/* true: sent_ms replaces the entry cur.  A later stamp (ms times compare modulo 2^32) always; an earlier one never, however old the entry, so a
 * reordering in a stream can never move it back.  (The age of the entry tells nothing here: cur is the sender's stamp, not when the router took the
 * frame, so a router more than any bound behind would see every entry as old and take an older stamp: the permanent pause of R-I7.)  now != 0 (the
 * router's own clock, the same monotonic clock the stamps come from): an entry more than REPLY_SEEN_STALE_MS ahead of now cannot be a stamp taken
 * before now; it is an entry idle for 24.8 days or more, which modulo 2^32 looks "later" than every new stamp, and it takes any stamp.  now == 0:
 * never back (the frames of one batch). */
STATIC_TEST bool reply_stamp_later(uint32_t cur, uint32_t sent_ms, uint32_t now) {
  if (sent_ms == 0) return false;
  if (cur == 0 || (int32_t)(sent_ms - cur) > 0) return true;
  if (now == 0) return false;
  return (int32_t)(now - cur) < -REPLY_SEEN_STALE_MS;
}

STATIC_TEST void reply_seen_publish(int f, int w, uint32_t sent_ms) {
  if (sent_ms == 0 || f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return;
  _Atomic uint32_t *p = &g_replyseen->ms[f][w];
  const uint32_t cur = atomic_load_explicit(p, memory_order_relaxed);
  if (cur == sent_ms) return;                                       /* (a store per ms at most) */
  /* (the router's clock is read only for an earlier stamp: the usual later one needs none) */
  if (reply_stamp_later(cur, sent_ms, 0) || reply_stamp_later(cur, sent_ms, admit_now_ms())) atomic_store_explicit(p, sent_ms, memory_order_relaxed);
}

/* ---- 0.7 depth-bounded reply admission ----
 * The age of the oldest waiting reply bounds how long the head of the queue has waited, not how much waits behind it: with a backlog to read (its
 * socket after a pause, or a paused worker's socket it steals from) a worker could put seconds of its router's work into its queue within one
 * REPLY_ADMIT_MS, and every answer then left after the client's 1 s (measured 2026-12-04: 3227 reply frames waiting on average against 716, the
 * router taking ~1000 a second; planning/results/2026-12-04_pr402_load (c)).  So the worker also counts what waits: each frame of a worker thread
 * carries a 24-bit number (udp_ipc_t.seq, ipc_reply_flush()), the router hands back the number of the last one it took beside seen_ms
 * (reply_seq_publish(); the router only stores it), and the depth is what the worker sent after it (reply_seq_depth()).  The rate at which the router
 * takes this queue is measured by the worker (reply_depth_wait()): over windows of REPLY_RATE_WIN_MS or more in which frames waited at every check (a
 * check more than REPLY_RATE_GAP_MS after the last one starts a new window: the queue may have emptied unseen; not when a frame sent before
 * that check still waits, and the busy pieces of cut windows add up to samples: reply_rate_piece()), each sample at least REPLY_RATE_MIN
 * frames a second, averaged 3/4 old + 1/4 new; a rate not sampled for REPLY_RATE_TTL_MS is forgotten (not known: REPLY_START_RATE stands for it
 * until a new window ends), so a low rate measured under an earlier load cannot close the admission after the load changed (a router that keeps up rarely
 * leaves frames waiting for a whole window, so its rate would never be measured again).  reply_admit() also closes when depth / rate
 * (the wait of the last frame) is REPLY_ADMIT_MS or more, at any age of the oldest reply.  (Until flake 124 this was judged only from an age of 20 ms
 * on, so that a burst the router was taking was not judged; with a 10 ms clock tick the age of a waiting burst read 0-10 ms (reply_age_ms()), the
 * worker read on at a predicted wait of 1-4.5 s and those answers were late; with this rule and the age rule of
 * reply_age_ms(): 0 late in 10 of 10 runs, 73-93 pauses a run.)  The router's number is the
 * worker's hostile input: one "ahead" of what it sent is no frame of its own (depth 0: fails open, the age rule still holds) and a depth is never more
 * than it sent.  The asynchronous threads (program and forward zones) send on a worker's pair with number 0: not counted.  Measured with router
 * fairness and the pause-class steal mark (planning/results/2026-12-04_pr402_load (g)): under a starved router in time 931-946 k of 1.2 M against
 * 836-844 k without it, late answers 0.9-1.9 k; equal at 760k qps (+0.4 % worker CPU, within the noise).  Cost per admission check: one relaxed
 * 64-bit load and a few operations; 3 octets of each frame that were reserved. */
#define REPLY_SEQ_MASK 0xFFFFFFu
#define REPLY_SEQ_HALF 0x800000u
#define REPLY_RATE_WIN_MS 50
#define REPLY_RATE_GAP_MS 10
#define REPLY_RATE_MIN 100u
#define REPLY_RATE_TTL_MS 2000          /* (40 windows; twice the client's 1 s: a rate that old describes a load that has ended) */
/* Flake 128 (planning/results/2026-12-05_flake128): while no rate is known (none measured yet, or forgotten) the depth rule judged nothing (wait 0),
 * and only the age rule held.  On a host short of CPU the worker's checks came ~11 ms apart, just over REPLY_RATE_GAP_MS, so every check began a new
 * window and no rate was sampled for 0.2-1.2 s of an overload, or ever: a worker read up to ~1900 frames into its queue before the oldest reply was
 * REPLY_ADMIT_MS old, and those answers left after the client's 1 s (run_reply_admission_test.sh part B: 8771 late in 11 of 20 runs).  So with
 * frames waiting and no rate known the router is taken to take REPLY_START_RATE a second, which bounds what is admitted before the first sample to
 * REPLY_ADMIT_MS of it (100 frames).  500 is at or below the slowest rate measured for a router behind (467/s, 2026-12-04_pr402_load (l)); a
 * measured rate replaces it at the first sample, and with nothing waiting it is not used (owed answers alone do not close: as before) */
#define REPLY_START_RATE 500u
STATIC_TEST _Thread_local bool t_reply_seq_on;      /* this thread numbers its frames: a worker thread (worker_thread_func()) */

/* true: the 24-bit number s is later than cur (modulo 2^24, as the ms times modulo 2^32) */
STATIC_TEST bool reply_seq_later(uint32_t cur, uint32_t s) {
  const uint32_t d = (s - cur) & REPLY_SEQ_MASK;
  return d != 0 && d < REPLY_SEQ_HALF;
}

/* The number after s, modulo 2^24, never 0: 0 is the number of a frame that is not counted (the asynchronous threads, the admission off), and the
 * router skips it (run_frontend_router()).  (External audit F-54: frame 0 at the wrap was never handed back, so a burst ending on it left a depth
 * of 1 and the admission closed for good after REPLY_ADMIT_MS.)  Across the wrap a depth counts one frame too many until the router passes it */
STATIC_TEST uint32_t reply_seq_next(uint32_t s) {
  const uint32_t n = (s + 1u) & REPLY_SEQ_MASK;
  return n ? n : 1u;
}

/* Router f took worker w's frames up to number seq (sent at ms), after reply_seen_publish() (router f is the only writer of the entry).  Never back,
 * as the time: an earlier number does not replace the entry, except with a later ms (a new life of the sender, numbering from 1 again) or an entry
 * REPLY_SEEN_STALE_MS ahead of the router's clock (reply_stamp_later()) */
STATIC_TEST void reply_seq_publish(int f, int w, uint32_t seq, uint32_t ms) {
  if (seq == 0 || seq > REPLY_SEQ_MASK || f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return;
  _Atomic uint64_t *p = &g_replyseen->seq[f][w];
  const uint64_t cur = atomic_load_explicit(p, memory_order_relaxed);
  const uint32_t cs = (uint32_t)(cur & REPLY_SEQ_MASK), cm = (uint32_t)(cur >> 32);
  if (cur != 0 && cs == seq) return;                                /* (a store per batch at most) */
  if (cur == 0 || reply_seq_later(cs, seq) || reply_stamp_later(cm, ms, 0) || reply_stamp_later(cm, ms, admit_now_ms())) {
    atomic_store_explicit(&g_replyseen->pub[f][w], admit_now_ms(), memory_order_relaxed);
    atomic_store_explicit(p, ((uint64_t)ms << 32) | seq, memory_order_release);
  }
}

#ifdef KARIDNS_UNIT_TEST
uint64_t reply_seq_seen(int f, int w) {
  return atomic_load_explicit(&g_replyseen->seq[f][w], memory_order_relaxed);
}
#endif

/* The frames of the queue a (a worker thread's) that the router has not taken, given the number it handed back: what was sent after it.  A number
 * "ahead" of the last one sent: 0; never more than were sent */
STATIC_TEST uint32_t reply_seq_depth(const reply_age_t *a, uint32_t seen) {
  const uint32_t d = (a->seq - (seen & REPLY_SEQ_MASK)) & REPLY_SEQ_MASK;
  if (d >= REPLY_SEQ_HALF) return 0;
  return d > a->sent ? a->sent : d;
}

/* An admission check of the queue a (router f's of worker w) at now: the rate window (above), and the predicted wait in ms of what waits and of the
 * owed answers (0: nothing waits or is owed, or no rate is known and no frame waits).  owed (0.7 #402): the worker's parked UDP queries (park_table_t.nudp),
 * whose answers join the queue when their zones come.  Measured 2026-12-04 (planning/results/2026-12-04_pr402_load (l)): with every router behind
 * (cold burst, 2 routers / 4 workers, KARIDNS_TEST_ROUTER_REPLY_US=1000) a worker read on while its queue was short, as the queries it read parked and
 * left nothing in it; their zones came in tens of ms and the answers joined the queue together: 384 frames waiting at 467 a second, answers 0.7-0.84 s
 * in the queue after a park of 20 ms (254 answers after 1 s in one run of (k)).  Counted, a worker reads no more queries while the replies that
 * wait and the answers it owes would wait REPLY_ADMIT_MS or more, as for its own replies: the parked answers then wait at most that long, which
 * PARK_ANSWER_BUDGET_MS counts on (dns_park.h).  The rate window still looks at the frames that wait only.  A slow loader with a router that keeps
 * up changes nothing (no rate is measured: a router that keeps up leaves no frames waiting); with a router behind, parked queries that wait for a
 * slow zone hold back the reading of others until their park-timeout ends them (at most PARK_ANSWER_BUDGET_MS): what is read then could not be
 * answered in time either.  A worker with queues to several routers (udp-receive frontend) counts every parked UDP query against each of them
 * (the table does not say which queue an entry answers on): it may pause earlier, never later. */
/* One rate sample: n frames taken in ms of a busy queue; at least lo, averaged 3/4 old + 1/4 new.  lo: REPLY_RATE_MIN for a window of checks no
 * more than REPLY_RATE_GAP_MS apart; REPLY_START_RATE for one that spans a gap or for busy pieces (flake 128 fix): over a gap the router of a
 * starved host takes one batch per run of its own, and a batch is as large as the queue, so a queue held short by the admission measures a rate
 * that is short too, and the next admission shorter still (matrix 3h: 0.8-1.5 k in time against 2.7 k with the start rate alone; README 7).  The
 * start rate is what the admission assumes without any sample, so such a sample never makes it pause earlier than with no sample */
static void reply_rate_sample(reply_age_t *a, uint32_t n, uint32_t ms, uint32_t now, uint32_t lo) {
  uint64_t smp = (uint64_t)n * 1000u / ms;
  if (smp < lo) smp = lo;
  if (smp > UINT32_MAX / 4) smp = UINT32_MAX / 4;
  a->rate = a->rate ? (uint32_t)(((uint64_t)a->rate * 3 + smp) / 4) : (uint32_t)smp;
  a->rate_ms = now;
}

/* The window ends (nothing waits, or after a gap the queue may have emptied unseen): its busy part, from win_ms to the last check that saw frames
 * waiting (chk_ms), is kept.  Pieces add up until they cover REPLY_RATE_WIN_MS, then they are one sample; pieces older than REPLY_RATE_TTL_MS are
 * forgotten.  (Flake 128 fix: a worker that runs in slots shorter than a window -- its CPU starved, the router not -- had every window cut by the
 * gap rule, so no rate was ever measured and the start rate held it to ~100 frames a slot: 5.8 k in time against 15.5 k, matrix 3w of
 * planning/results/2026-12-05_flake128/matrix.)  Each piece was busy at every check no more than REPLY_RATE_GAP_MS apart, as a window is */
static void reply_rate_piece(reply_age_t *a, uint32_t now, uint32_t taken, uint32_t pub) {
  if (!a->win) return;
  uint32_t ms = a->chk_ms - a->win_ms, n = (a->chk_taken - a->win_seen) & REPLY_SEQ_MASK;
  /* The router took everything that waited at the last check, and said when it stored that number (pub, its clock, after it sent those replies
   * on): the queue was busy from the window's start to pub (FIFO: what waited at the last check was taken last; frames sent after that check can
   * only add idle time, an under-estimate).  Without this the piece ended at the last check and missed the router's batch in progress: with a
   * worker that runs 20 ms in 320 the pieces measured about half the router's rate (matrix 3w, variant I of README 7) */
  if (!reply_seq_later(taken, a->chk_seq) && (int32_t)(pub - a->chk_ms) > 0 && (int32_t)(now - pub) >= 0) {
    ms = pub - a->win_ms;
    n = (taken - a->win_seen) & REPLY_SEQ_MASK;
  }
  if (ms == 0 || ms >= 0x80000000u || n >= REPLY_SEQ_HALF) return;
  if (a->acc_ms != 0 && (int32_t)(now - a->acc_t0) >= REPLY_RATE_TTL_MS) a->acc_ms = a->acc_n = 0;
  if (a->acc_ms == 0) a->acc_t0 = a->win_ms;
  a->acc_ms += ms;
  a->acc_n += n;
  if (a->acc_ms >= REPLY_RATE_WIN_MS) {
    reply_rate_sample(a, a->acc_n, a->acc_ms, now, REPLY_START_RATE);
    a->acc_ms = a->acc_n = 0;
  }
}

static uint32_t reply_depth_wait_v(reply_age_t *a, uint64_t v, uint32_t pub, uint32_t now, uint32_t owed) {   /* (v, pub: the router's number entry and its time, read once by reply_admit()) */
  if (a->sent == 0) return 0;                                       /* (not a worker thread's queue, or nothing sent yet) */
  if (a->rate != 0 && (int32_t)(now - a->rate_ms) >= REPLY_RATE_TTL_MS) a->rate = 0;   /* (expired: not known) */
  const uint32_t depth = reply_seq_depth(a, (uint32_t)v);
  const uint32_t taken = (a->seq - depth) & REPLY_SEQ_MASK;         /* (the router's number, held to what was sent) */
  const bool gap = a->chk_ms == 0 || (int32_t)(now - a->chk_ms) > REPLY_RATE_GAP_MS;
  /* Flake 128 fix: after a gap the window goes on when the router has not yet taken the last frame sent before the last check (chk_seq): the queue
   * is FIFO, so that frame waited the whole time and the queue never emptied (the worker was only off its CPU).  Otherwise it may have emptied
   * unseen, and the window starts again, as before */
  const bool held = a->win && depth != 0 && v != 0 && reply_seq_later(taken, a->chk_seq);
  if (depth == 0 || v == 0) {
    reply_rate_piece(a, now, taken, pub);
    a->win = false;
  } else if (!a->win || (gap && !held)) {
    reply_rate_piece(a, now, taken, pub);
    a->win = true;
    a->win_gap = false;
    a->win_ms = now;
    a->win_seen = taken;
  } else {
    if (gap) a->win_gap = true;
    if ((int32_t)(now - a->win_ms) >= REPLY_RATE_WIN_MS) {
      const uint32_t ds = (taken - a->win_seen) & REPLY_SEQ_MASK;
      if (ds < REPLY_SEQ_HALF) reply_rate_sample(a, ds, (uint32_t)(now - a->win_ms), now, a->win_gap ? REPLY_START_RATE : REPLY_RATE_MIN);
      a->win_gap = false;
      a->win_ms = now;
      a->win_seen = taken;
    }
  }
  a->chk_ms = now;
  a->chk_seq = a->seq;
  a->chk_taken = taken;
  const uint64_t n = (uint64_t)depth + owed;
  const uint32_t r = a->rate ? a->rate : (depth ? REPLY_START_RATE : 0);   /* (flake 128: no rate known, frames waiting: the start rate) */
  return r && n ? (uint32_t)((n * 1000u + r - 1) / r) : 0;
}

STATIC_TEST uint32_t reply_depth_wait(reply_age_t *a, int f, int w, uint32_t now) {
  const uint64_t v = atomic_load_explicit(&g_replyseen->seq[f][w], memory_order_acquire);
  return reply_depth_wait_v(a, v, atomic_load_explicit(&g_replyseen->pub[f][w], memory_order_relaxed), now, 0);
}

/* true: the queries whose replies go on fd (router f's queue of this worker) may be read now.  Sets pass->adm_now; counts the pauses and their time */
STATIC_TEST bool reply_admit(udp_pass_t *pass, int fd, int f) {
  if (!g_reply_admit) return true;
  const int w = pass->worker_idx;
  if (fd < 0 || f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return true;
  reply_age_t *a = reply_age_of(fd);
  const uint32_t now = admit_now_ms();
  pass->adm_now = now;
  if (!a) return true;
  const uint64_t v = atomic_load_explicit(&g_replyseen->seq[f][w], memory_order_acquire);   /* (acquire: pub below is this number's or later) */
  const uint32_t pub = atomic_load_explicit(&g_replyseen->pub[f][w], memory_order_relaxed);
  const uint32_t age = reply_age_ms(a, atomic_load_explicit(&g_replyseen->ms[f][w], memory_order_relaxed), v, now);
  const uint32_t wait = reply_depth_wait_v(a, v, pub, now, pass->park ? pass->park->nudp : 0);   /* (every check: the rate window; 0.7 #402: with the answers owed) */
  const bool open = age < REPLY_ADMIT_MS && wait < REPLY_ADMIT_MS;
  if (!open && a->closed_ms == 0) {
    a->closed_ms = now;
    ipcd_add(IPCD_WADMIT_PAUSED, 1);
    ipcw_add(w, IPCW_ADMIT_PAUSED, 1);
  } else if (open && a->closed_ms != 0) {
    ipcd_add(IPCD_WADMIT_PAUSED_MS, (uint64_t)(uint32_t)(now - a->closed_ms));
    ipcw_add(w, IPCW_ADMIT_PAUSED_MS, (uint64_t)(uint32_t)(now - a->closed_ms));
    a->closed_ms = 0;
  }
  return open;
}

/* A source that waited QUERY_ADMIT_MS or more unread is read empty without an answer (see above); bounded, as datagrams may come as fast as they
 * are read: what comes during it is fresh.  recv() on the worker's own descriptor (CAP_RECV); a datagram longer than the buffer is dropped whole */
#define ADMIT_STALE_MAX (UDP_BATCH_SIZE * 1024)
static void admit_stale_read(udp_pass_t *pass, int fd) {   /* (also a thief's, on a paused worker's socket: worker_udp_steal()) */
  uint64_t n = 0;
  uint8_t *const buf = pass->batch->rx_buffers[0];
  while (n < ADMIT_STALE_MAX) {
    const ssize_t r = recv(fd, buf, sizeof(pass->batch->rx_buffers[0]), MSG_DONTWAIT);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    n++;
  }
  ipcd_add(IPCD_WADMIT_STALE, n);
  ipcw_add(pass->worker_idx, IPCW_ADMIT_STALE, n);       /* (the thread that read: a thief's read of a paused socket counts for the thief) */
}

static void admit_stale_drop(udp_pass_t *pass, admit_src_t *s, int fd) {
  admit_stale_read(pass, fd);
  s->drained_ms = pass->adm_now;
  s->paused = false;
}

/* Before a batch of the source s (descriptor in_fd) whose replies go on reply_fd (router f's queue): true = read it.  false: it is left waiting (the
 * worker looks again every IPC_REPLY_PAUSE_US, worker_admit_resume()) */
STATIC_TEST bool admit_src_take(udp_pass_t *pass, admit_src_t *s, int reply_fd, int f, int in_fd) {
  if (!reply_admit(pass, reply_fd, f)) {
    if (!s->waiting) {
      s->waiting = true;
      pass->adm_nwait++;
    }
    /* The stale clock of a pause that begins (it then holds until the source is read empty: a pause that ends and comes back keeps it, so under
     * sustained overload with many short pauses what waits is still dropped QUERY_ADMIT_MS after the clock).  The age of what waits in the source
     * cannot be read at no cost (a receive time per query, SO_TIMESTAMP, cost +4 to +10 % worker CPU at 760k qps and lowered the capacity,
     * planning/results/2026-12-04_pr402_load (f); FIONREAD would need a new right in the sandbox), so it is bounded:
     * - Its last batch came back short (or it was never read): it was emptied then, and what came since raised the event that brought the worker here
     *   (EV_CLEAR), so it is about as old as this pause: counted from now.  An idle socket's first query is not stale because the last empty read
     *   lay long back.
     * - Its last batch was full (taken): it holds a backlog, whose head is at most as old as the last empty read (or a thief's,
     *   steal_emptied_take()) -- but that bound alone lies arbitrarily far back: a worker (with its thieves) that reads at its capacity may not read
     *   its socket short for seconds while the socket holds a millisecond of queries, and the first resume after any pause then dropped those
     *   fresh queries (review of #402, 2026-12-04; the depth rule makes such pauses frequent).  So the clock is the later of that read and
     *   ADMIT_STALE_BACK_MS (REPLY_ADMIT_MS) before the pause: a backlog up to that old at the pause still makes the client's 1 s (it waits at most
     *   QUERY_ADMIT_MS - ADMIT_STALE_BACK_MS more, its reply at most REPLY_ADMIT_MS: 200 + 300 + 200 ms), and one older than that, which built
     *   up while the worker read full batches without a pause (its own CPU the limit, not the router: no admission involved), is dropped 300 ms
     *   into the pause instead of at once.  Counted from the pause itself (#402's first rule) assumed no backlog at all; measured, it was not
     *   worse than before #402 ((c): oC1), and the depth-bounded rule was measured with it ((g)). */
    if (!s->paused) {
      if (!s->taken || s->drained_ms == 0) {
        s->drained_ms = pass->adm_now;                  /* (never read empty yet: from now) */
      } else {
        const uint32_t back = pass->adm_now - ADMIT_STALE_BACK_MS;
        if ((int32_t)(back - s->drained_ms) > 0) s->drained_ms = back ? back : 1;   /* (0 is "never") */
      }
    }
    s->paused = true;
    return false;
  }
  if (s->waiting) {
    s->waiting = false;
    pass->adm_nwait--;
  }
  if (s->paused && (int32_t)(pass->adm_now - s->drained_ms) >= QUERY_ADMIT_MS) admit_stale_drop(pass, s, in_fd);
  s->taken = true;                                      /* (until the batch comes back short: admit_src_drained()) */
  return true;
}

/* The source s was read empty (a short batch) */
static void admit_src_drained(udp_pass_t *pass, admit_src_t *s) {
  s->taken = false;
  if (!g_reply_admit) return;
  s->drained_ms = pass->adm_now;
  s->paused = false;
}

/* TEST ONLY switch (KARIDNS_TEST_ROUTER_REPLY_US, setup_ipc_tables() of the test build): the router sleeps this long per reply it sends on, a router
 * starved of CPU (tests/run_reply_admission_test.sh).  0 in a release build */
STATIC_TEST long g_test_router_reply_us;
/* TEST ONLY switch (KARIDNS_TEST_REPLY_ADMIT=0, the test build): the admission off, the worker as before it (the same test shows the collapse) */
STATIC_TEST bool g_test_reply_admit_off;

/* The replies iov[0 .. n) of a worker (iov[i]: the udp_ipc_t header and the reply, batch->tx_iov for a batch) to its router on fd, packed into as
 * few datagrams as fit under g_ipc_pack_max (udp_ipc_pack(): no copy, the iovecs are gathered).  A full queue (EAGAIN / ENOBUFS) is waited for
 * (above); what still cannot go is dropped and counted in replies, not datagrams, as sendmmsg_skip_failed() counts them: a queue still full after
 * the wait stops the batch and counts every reply not sent as IPCD_WREP_FULL; another failure drops that datagram's replies (IPCD_WREP_ERR) and
 * goes on.  A packed datagram the kernel refuses as too long (EMSGSIZE: net.local.dgram.maxdgram lowered since the start) is sent again one reply
 * per datagram.  No allocation.  Returns the number dropped. */
STATIC_TEST int ipc_reply_flush(int fd, struct iovec *iov, int n) {
  if (n <= 0) return 0;
  if (n > UDP_BATCH_SIZE) n = UDP_BATCH_SIZE;
  const uint32_t now_ms = g_reply_admit ? admit_now_ms() : 0;      /* (reply admission: the time each frame was sent, for the router to hand back) */
  /* (depth-bounded admission: a worker thread numbers its frames after the last one that went; any other thread, or the admission off: 0) */
  reply_age_t *const sq = now_ms != 0 && t_reply_seq_on && fd >= 0 ? reply_age_of(fd) : NULL;
  const uint32_t seq0 = sq ? sq->seq : 0;
  uint32_t num = seq0;
  for (int i = 0; i < n; i++) {
    udp_ipc_t *const h = (udp_ipc_t *)iov[i].iov_base;
    h->sent_ms = now_ms;
    if (sq) num = reply_seq_next(num);
    udp_ipc_seq_put(h, sq ? num : 0);
  }
  udp_ipc_group_t g[UDP_BATCH_SIZE];
  const int ng = udp_ipc_pack(iov, n, g_ipc_pack_max, g);
  int full = 0, hard = 0, last_err = 0, retried = 0, last_went = -1;   /* (last_went: the index of the last frame that went) */
  ipc_wait_t w = { 0, false, { 0, 0 } };
  for (int k = 0; k < ng; k++) {
    int e = ipc_send_frames_wait(fd, &iov[g[k].first], g[k].count, &w);
    if (e == 0) {
      if (w.tries > 0) retried += g[k].count;
      last_went = g[k].first + g[k].count - 1;
      continue;
    }
    if (e == EMSGSIZE && g[k].count > 1) {
      /* (a padded frame sent alone ends with its zero padding: the router reads it as one frame) */
      for (int i = 0; i < g[k].count; i++) {
        e = ipc_send_frames_wait(fd, &iov[g[k].first + i], 1, &w);
        if (e == 0) {
          if (w.tries > 0) retried++;
          last_went = g[k].first + i;
          continue;
        }
        last_err = e;
        if (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS) {
          full += g[k].count - i;
          for (int j = k + 1; j < ng; j++) full += g[j].count;
          goto done;
        }
        hard++;
      }
      continue;
    }
    last_err = e;
    if (e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS) {
      for (int j = k; j < ng; j++) full += g[j].count;
      break;
    }
    hard += g[k].count;
  }
done:
  if (now_ms != 0 && full + hard < n) reply_age_sent(fd, now_ms);
  if (sq && last_went >= 0) {
    /* The numbers end at the last frame that went: a tail that did not go, refused by a full queue or for its own reason (EMSGSIZE), gives its
     * numbers back.  (Until 0.7 review core#2 a hard-failed tail kept them: the router never handed back a number that high, the depth stayed
     * >= 1 and the admission closed at REPLY_ADMIT_MS for good, as a closed worker sends nothing more.)  A frame that failed before one that
     * went keeps its number: the router's later number covers it */
    const uint32_t went = (uint32_t)(last_went + 1);
    sq->seq = udp_ipc_seq_get((const udp_ipc_t *)iov[last_went].iov_base);
    sq->sent = sq->sent > REPLY_SEQ_MASK - went ? REPLY_SEQ_MASK : sq->sent + went;
  }
  if (full == 0 && t_ipc_nmarked > 0 && fd >= 0) {          /* (a whole batch went: the queue is waited for again) */
    const int s = ipc_mark_slot(fd);
    if (s >= 0) {
      t_ipc_marked[s] = 0;
      t_ipc_nmarked--;
    }
  }
  ipcd_add(IPCD_WREP_FULL, (uint64_t)full);
  ipcw_add(t_ipcw_worker, IPCW_REPLY_FULL, (uint64_t)full);
  ipcd_add(IPCD_WREP_ERR, (uint64_t)hard);
  ipcd_add(IPCD_WREP_RETRIED, (uint64_t)retried);
  if (full + hard > 0) log_udp_send_drop("Backend->Frontend IPC", true, last_err, full + hard);
  return full + hard;
}

/* Router -> workers (0.7): the batch msgs[0..n) goes to the worker *rr; what that worker's queue refuses (EAGAIN / ENOBUFS: the worker is
 * busy for a moment) goes to the next worker, and so on, at most once round the nw workers.  Only what every queue refused is dropped and
 * counted (IPCD_RTW_FULL; a send that failed for its own reason: IPCD_RTW_ERR, not tried elsewhere).  *rr is left at the worker after the last
 * one tried, so without a spill it moves by one, as the round robin always did.  fds[w][0] is the router's end of worker w.  No allocation.
 * Returns the number dropped. */
STATIC_TEST int ipc_send_spill(int (*fds)[2], int nw, int *rr, struct mmsghdr *msgs, int n) {
  int off = 0, off_first = 0, hard_total = 0, hard_later = 0, last_err = 0, w = *rr;
  for (int tried = 0; off < n && tried < nw; tried++) {
    int rest = 0;
    const int hard = sendmmsg_run(fds[w][0], msgs + off, n - off, &rest, &last_err);
    hard_total += hard;
    if (tried > 0) hard_later += hard;
    off = n - rest;
    if (tried == 0) off_first = off;
    w = (w + 1) % nw;
  }
  *rr = w;
  const int full = n - off;
  ipcd_add(IPCD_RTW_SPILLED, (uint64_t)(off - off_first - hard_later));        /* (what the first worker refused and a later one took) */
  ipcd_add(IPCD_RTW_FULL, (uint64_t)full);
  ipcd_add(IPCD_RTW_ERR, (uint64_t)hard_total);
  if (full + hard_total > 0)
    log_udp_send_drop("Frontend->Backend IPC", true, last_err, full + hard_total);
  return full + hard_total;
}

async_io_pool_t g_async_io_pool;

/* ---- 0.7 (#402): program and forward zones (the asynchronous threads) under overload ----
 * Measured 2026-12-04 (planning/results/2026-12-04_pr402_load (j)): with the routers behind, 36-44 % of the forward zone answers left more than 1 s
 * after the query (up to 3.5 s) while the reply admission never closed: a forward query waits in the queue of the asynchronous threads (4096 tasks)
 * and then its reply waits in the worker's queue to the router, and the admission counts only the worker's own replies (their frames carry
 * the worker's numbers; an async reply carries number 0 and is stamped by the async thread, whose reply_age_t no worker reads).
 * The rules:
 * - A program or forward zone answers within its own budget, program-timeout / forward-timeout (default 3000 ms, 1..30000), counted from when the
 *   worker read the query: the time it waited in KariDNS comes off what the plugin or the forwarders get (t_async_deadline_ms, dns_query_engine.h).
 *   What happens when that time runs out at the plugin or the forwarders is unchanged: SERVFAIL (dispatch_forward_zone(), the plugin exchange).
 * - A query that cannot be answered within the budget is dropped without an answer, never queued to be late: at the enqueue, when the tasks ahead
 *   of it (the queue's count) at the measured time a thread spends on one (g_async_svc_ms, a moving average) over ASYNC_IO_POOL_SIZE threads leave
 *   less than ASYNC_MIN_CALL_MS of the budget; and when a thread takes it with less than that left (async_io_admit(): worker.async.dropped_late).
 *   ASYNC_MIN_CALL_MS = 100: a forwarder on the LAN answers in about a millisecond, one across the Internet in tens of ms; with less than 100 ms
 *   left the call mostly ends in the SERVFAIL of a time-out, which the client gets after it has waited nearly the whole budget, and the forward
 *   loop splits what is left among the forwarders (D-20).  The drop costs the upstream nothing.
 * - Isolation from the normal zones (the replies share the worker's queue to the router, FIFO): an async reply that waits there holds every normal
 *   answer behind it, so the async replies may hold that queue only as long as the worker's own may (REPLY_ADMIT_MS): their own account per queue,
 *   g_async_seen (the stamp of the first waiting and of the last async reply, against the router's g_replyseen time entry; async_seen_age()), and a
 *   query whose reply would join async replies 200 ms old is dropped (at the enqueue and when a thread takes it: worker.async.dropped_behind).  The
 *   async replies are not added to the worker's depth (B): a worker pauses only when its own replies wait (their age and number include the time
 *   the async replies ahead of them took), so a forward backlog cannot pause the normal zones beyond the 200 ms of queue it may hold, and normal
 *   load cannot starve forward zones beyond their budget: each side holds at most REPLY_ADMIT_MS of the shared queue, and the router takes it FIFO.
 *   So a forward zone's budget is spent in the async queue and at the forwarders, not in the queue to the router.  A separate IPC pair per worker for
 *   async replies would need new descriptors made before the sandbox, the router's event loop and fairness over twice the queues, and would not give
 *   the router more capacity: not done (design note of #402).  An async reply's stamp equal to the router's time entry counts as taken (the tick of
 *   CLOCK_MONOTONIC_FAST, as reply_age_ms() before flake 124): fails open by at most the async replies of one tick.
 * - Visibility: ipcstats worker.async.dropped_late / dropped_behind (losses), and a warning at most once a second per thread while drops go on.
 * Rule 1: nothing here allocates; the worker's cost is one clock read and the zone's settings per program / forward query.  Rule 2: no new I/O. */
typedef struct {
  _Atomic uint32_t last_ms;          /* the stamp of the last async reply sent on the queue (0: none yet) */
  _Atomic uint32_t first_ms;         /* the stamp of the oldest one that may still wait (0: none) */
} async_seen_t;
static async_seen_t g_async_seen[KARIDNS_ROUTER_THREADS_MAX][KARIDNS_WORKER_THREADS_MAX];
STATIC_TEST _Atomic uint32_t g_async_svc_ms;     /* the time an async thread spends on one query, ms, moving average 7/8 old + 1/8 new (0: none measured) */

/* An async reply stamped s (udp_ipc_t.sent_ms) went on router f's queue of worker w.  Several async threads send on one queue: compare-exchange */
STATIC_TEST void async_seen_sent(int f, int w, uint32_t s) {
  if (s == 0 || f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return;
  async_seen_t *q = &g_async_seen[f][w];
  const uint32_t seen = atomic_load_explicit(&g_replyseen->ms[f][w], memory_order_relaxed);
  uint32_t lm = atomic_load_explicit(&q->last_ms, memory_order_relaxed);
  uint32_t fm = atomic_load_explicit(&q->first_ms, memory_order_relaxed);
  /* (no async reply known to wait: the first one taken already, or none yet: this one is the first, unless some sent after seen still wait: from seen) */
  while (fm == 0 || (seen != 0 && (int32_t)(seen - fm) >= 0)) {
    const uint32_t nf = (lm != 0 && seen != 0 && (int32_t)(lm - seen) > 0) ? seen : s;
    if (atomic_compare_exchange_weak_explicit(&q->first_ms, &fm, nf, memory_order_relaxed, memory_order_relaxed)) break;
  }
  while ((lm == 0 || (int32_t)(s - lm) > 0) && !atomic_compare_exchange_weak_explicit(&q->last_ms, &lm, s, memory_order_relaxed, memory_order_relaxed)) {}
}

/* The age in ms of the oldest async reply that waits in router f's queue of worker w (0: none waits) */
STATIC_TEST uint32_t async_seen_age(int f, int w, uint32_t now) {
  if (f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return 0;
  const async_seen_t *q = &g_async_seen[f][w];
  const uint32_t lm = atomic_load_explicit(&q->last_ms, memory_order_relaxed);
  if (lm == 0) return 0;
  const uint32_t seen = atomic_load_explicit(&g_replyseen->ms[f][w], memory_order_relaxed);
  if (seen != 0 && (int32_t)(lm - seen) <= 0) return 0;                     /* (every async reply taken) */
  const uint32_t fm = atomic_load_explicit(&q->first_ms, memory_order_relaxed);
  uint32_t head = fm ? fm : lm;
  if (seen != 0 && (int32_t)(seen - head) > 0) head = seen;
  const int32_t d = (int32_t)(now - head);
  return d > 0 ? (uint32_t)d : 0;
}

/* One query took ms of an async thread (from its take to its answer) */
STATIC_TEST void async_svc_note(uint32_t ms) {
  if (ms == 0) ms = 1;
  const uint32_t o = atomic_load_explicit(&g_async_svc_ms, memory_order_relaxed);
  atomic_store_explicit(&g_async_svc_ms, o ? (uint32_t)(((uint64_t)o * 7 + ms) / 8) : ms, memory_order_relaxed);   /* (a lost update between threads costs one sample) */
}

/* May the task be run (queued: the tasks ahead of it, 0 when a thread takes it; now_ms: monotonic_ms())?  ASYNC_ADMIT_*; see above */
STATIC_TEST int async_io_admit(const async_io_task_t *t, int64_t now_ms, size_t queued) {
  if (t->deadline_ms != 0) {
    const uint64_t wait = (uint64_t)queued * atomic_load_explicit(&g_async_svc_ms, memory_order_relaxed) / ASYNC_IO_POOL_SIZE;
    if (now_ms + (int64_t)wait + ASYNC_MIN_CALL_MS > t->deadline_ms) return ASYNC_ADMIT_LATE;
  }
  if (!t->is_tcp && g_reply_admit && async_seen_age(t->rf, t->rw, admit_now_ms()) >= REPLY_ADMIT_MS) return ASYNC_ADMIT_BEHIND;
  return ASYNC_ADMIT_OK;
}

/* A program / forward query of worker `worker` (task.rw; -1: a TCP query, no worker's queue) dropped for why (ASYNC_ADMIT_*): counted (late and behind
 * also per worker, ipcworker.<w>.async_dropped), and a warning at most once a second per thread */
STATIC_TEST void async_drop_note(int why, int worker) {
  ipcd_add(why == ASYNC_ADMIT_LATE ? IPCD_WASYNC_LATE : why == ASYNC_ADMIT_BEHIND ? IPCD_WASYNC_BEHIND : IPCD_WASYNC_FULL, 1);
  if (why == ASYNC_ADMIT_LATE || why == ASYNC_ADMIT_BEHIND) ipcw_add(worker, IPCW_ASYNC_DROPPED, 1);
  static _Thread_local log_rl_t rl;
  unsigned long held = 0;
  if (!log_rl_ok(&rl, 1, &held)) return;
  syslog(LOG_WARNING, "[Async] a program / forward zone query was dropped unanswered: %s (+%lu suppressed in the last second; karictl ipcstats: ipc.worker.async.*)",
         why == ASYNC_ADMIT_LATE ? "its program-timeout / forward-timeout could not be kept (the asynchronous threads are behind)"
         : why == ASYNC_ADMIT_BEHIND ? "the program / forward replies wait 200 ms or more for the router" : "the queue of the asynchronous threads is full",
         held);
}

/* The router whose queue fd (this worker's end) is: -1 when none (the forward / program path only) */
static int reply_router_of(int w, int fd) {
  for (int r = 0; r < g_num_frontend_routers && r < KARIDNS_ROUTER_THREADS_MAX && w >= 0 && w < KARIDNS_WORKER_THREADS_MAX; r++)
    if (g_ipc_fds[r][w][1] == fd) return r;
  return -1;
}

/* The budget of a program or forward zone's query, ms: program-timeout / forward-timeout */
static uint32_t async_zone_budget_ms(const zone_db_entry_t *e) {
  const zone_config_t *z = e ? zone_entry_config(acquire_config_snapshot(), e) : NULL;
  const uint32_t t = !z ? 0 : e->kind == ZONE_KIND_PROGRAM ? zext(z)->program_timeout_ms : zext(z)->forward_timeout_ms;
  return t ? t : KARIDNS_ZONE_ASYNC_TIMEOUT_DEFAULT_MS;
}

/* ASYNC_ADMIT_OK: queued; else why not (ASYNC_ADMIT_FULL: the queue is full or the pool is stopped) */
STATIC_TEST int enqueue_async_io_task(const async_io_task_t *task) {
  const int64_t now = task->deadline_ms ? monotonic_ms() : 0;
  pthread_mutex_lock(&g_async_io_pool.lock);
  if (!g_async_io_pool.running || g_async_io_pool.count >= ASYNC_IO_QUEUE_CAPACITY) {
    pthread_mutex_unlock(&g_async_io_pool.lock);
    return ASYNC_ADMIT_FULL;
  }
  const int adm = async_io_admit(task, now, g_async_io_pool.count);
  if (adm != ASYNC_ADMIT_OK) {
    pthread_mutex_unlock(&g_async_io_pool.lock);
    return adm;
  }
  g_async_io_pool.queue[g_async_io_pool.tail] = *task;
  g_async_io_pool.tail = (g_async_io_pool.tail + 1) % ASYNC_IO_QUEUE_CAPACITY;
  g_async_io_pool.count++;
  pthread_cond_signal(&g_async_io_pool.cond_not_empty);
  pthread_mutex_unlock(&g_async_io_pool.lock);
  return ASYNC_ADMIT_OK;
}

#ifdef KARIDNS_UNIT_TEST
_Atomic int g_test_async_tcp_res_fail_at = -1;   /* (unit tests only: the answer buffer taken as number N, counted from 0 over all starts of the pool, is not allocated) */
_Atomic int g_test_async_tcp_res_allocs;         /* (unit tests only: the answer buffers taken; one for each thread, never one for each query) */
_Atomic int g_test_async_tcp_res_live;           /* (unit tests only: the answer buffers taken and not freed yet: LeakSanitizer is not there on every platform) */
#endif
/* The answer buffers of the async threads for their TCP queries (Rule 1, D-04: 64 KiB, too big for a thread's stack): taken by init_async_io_pool() before the
 * threads, so a thread that cannot answer a TCP query never exists; each thread frees its own when it ends (async_io_worker_func()) */
static uint8_t *g_async_tcp_res[ASYNC_IO_POOL_SIZE];
_Static_assert(ASYNC_IO_POOL_SIZE <= MAX_ASYNC_IO_RCU_WORKERS, "a thread index is never clamped by async_io_worker_func(): each thread has its own buffer");
static uint8_t *async_tcp_res_alloc(void) {
#ifdef KARIDNS_UNIT_TEST
  if (atomic_fetch_add_explicit(&g_test_async_tcp_res_allocs, 1, memory_order_relaxed) == atomic_load_explicit(&g_test_async_tcp_res_fail_at, memory_order_relaxed))
    return NULL;
#endif
  uint8_t *const p = malloc(65535);
#ifdef KARIDNS_UNIT_TEST
  if (p) atomic_fetch_add_explicit(&g_test_async_tcp_res_live, 1, memory_order_relaxed);
#endif
  return p;
}
static void async_tcp_res_free(uint8_t *p) {
#ifdef KARIDNS_UNIT_TEST
  if (p) atomic_fetch_sub_explicit(&g_test_async_tcp_res_live, 1, memory_order_relaxed);
#endif
  free(p);
}
/* frees the buffers of the threads first..ASYNC_IO_POOL_SIZE-1, which have not started */
static void async_tcp_res_free_from(int first) {
  for (int i = first; i < ASYNC_IO_POOL_SIZE; i++) {
    async_tcp_res_free(g_async_tcp_res[i]);
    g_async_tcp_res[i] = NULL;
  }
}

STATIC_TEST void *async_io_worker_func(void *arg) {
  dns_thread_namef("kd-aio", (unsigned)(uintptr_t)arg);
  int thread_idx = (int)(uintptr_t)arg;
  if (thread_idx < 0 || thread_idx >= MAX_ASYNC_IO_RCU_WORKERS) {
    thread_idx = 0;
  }
  /* 0.7 review M-3: the log lines of this thread (events and kdns_syslog()) go to its ring, never to a write() here (an index past the rings, which
   * init_async_io_pool() does not make, keeps the thread without a sink) */
  if (thread_idx < ASYNC_IO_POOL_SIZE && g_async_ev_rings[thread_idx].events) logev_set_thread_sink(async_event_sink, &g_async_ev_rings[thread_idx]);
  compress_ctx_t thread_compress_ctx = {0};
  /* Rule 1 / D-04: the answer buffer of the TCP queries was taken by init_async_io_pool() before this thread started, and is freed when the thread
   * ends: never per query */
  uint8_t *const tcp_res = g_async_tcp_res[thread_idx];
  while (1) {
    pthread_mutex_lock(&g_async_io_pool.lock);
    while (g_async_io_pool.running && g_async_io_pool.count == 0) {
      pthread_cond_wait(&g_async_io_pool.cond_not_empty, &g_async_io_pool.lock);
    }
    if (!g_async_io_pool.running && g_async_io_pool.count == 0) {
      pthread_mutex_unlock(&g_async_io_pool.lock);
      break;
    }
    async_io_task_t task = g_async_io_pool.queue[g_async_io_pool.head];
    g_async_io_pool.head = (g_async_io_pool.head + 1) % ASYNC_IO_QUEUE_CAPACITY;
    g_async_io_pool.count--;
    pthread_mutex_unlock(&g_async_io_pool.lock);

    /* 0.7 (#402): run only within the zone's budget and while the async replies do not hold the queue to the router (async_io_admit()); the
     * plugin or the forwarders get what is left of the budget (t_async_deadline_ms) */
    const int64_t t_take = monotonic_ms();
    t_ipcw_worker = task.rw;                              /* (the replies this thread drops count for the worker of the task, ipcw_add()) */
    const int adm = async_io_admit(&task, t_take, 0);
    if (adm != ASYNC_ADMIT_OK) {
      free(task.req_buf);
      release_zone_snapshot(task.snap);
      if (task.is_tcp) {
        close(task.client_fd);
        dec_tcp_clients();
      }
      async_drop_note(adm, task.rw);
      continue;
    }
    t_async_deadline_ms = task.deadline_ms;
    rcu_slot_reader_enter(&g_async_io_rcu_ctxs[thread_idx]);
    if (!task.is_tcp) {
      // UDP async resolution
      alignas(udp_ipc_t) uint8_t res_buf_full[UDP_IPC_BUFFER_SIZE];
      uint8_t *res_buf = res_buf_full + sizeof(udp_ipc_t);
      const rate_limit_config_t *rrl_cfg = NULL;
      size_t max_res = task.has_edns ? BUFFER_SIZE : UDP_DEFAULT_MAX_RES_LEN;
      query_set_client_addr(&task.client_addr);
      query_set_local_addr(task.has_server_addr ? &task.server_addr : NULL);   /* allow-query-on */
      int res_len = process_dns_query_cap(task.req_buf, task.req_len, res_buf, max_res,
                                          UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t),
                                          task.qname, task.qtype, task.client_ip,
                                      &thread_compress_ctx, false, &rrl_cfg, task.snap);
      free(task.req_buf);

      // rrl_cfg は設定の中を指し、submit_response_log() も設定を読むので、
      // 応答の送出まで読み取り区間を保つ (IPC への send は非ブロッキング。満杯の待ちは IPC_REPLY_BUDGET_US まで)。
      if (res_len > 0) {
        bool slip_triggered = false;
        /* D-05: ワーカーの UDP 経路と同じキー */
        rrl_key_t rrl_key;
        char rrl_name[DNS_NAME_TEXT_SIZE];
        rrl_make_key(&rrl_key, res_buf, (size_t)res_len, task.qname, task.qtype, task.qclass,
                     t_query_rrl_info.zone, t_query_rrl_info.wildcard, rrl_name, sizeof(rrl_name));
        if (rrl_check_key(&task.ipc_hdr.client_addr, &rrl_key, rrl_cfg, &slip_triggered)) {
          submit_response_log(LOG_ACT_SENT, task.client_ip, task.client_port, task.qname, task.qclass, task.qtype,
                              res_buf[3] & 0x0F, task.has_edns, task.dnssec_ok);
          write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, res_buf, res_len,
                             &task.client_addr, task.client_len,
                             task.has_server_addr ? &task.server_addr : NULL, task.has_server_addr, IPPROTO_UDP);
          udp_ipc_t *res_msg = (udp_ipc_t *)res_buf_full;
          *res_msg = task.ipc_hdr;
          res_msg->payload_len = res_len;
          struct iovec rv = { res_buf_full, sizeof(udp_ipc_t) + (size_t)res_len };
          if (ipc_reply_flush(task.active_fd, &rv, 1) == 0) async_seen_sent(task.rf, task.rw, res_msg->sent_ms);   /* (a full queue is waited for, as the workers' batches are) */
        } else if (slip_triggered) {
          submit_response_log(LOG_ACT_SENT, task.client_ip, task.client_port, task.qname, task.qclass, task.qtype,
                              res_buf[3] & 0x0F, task.has_edns, task.dnssec_ok);
          /* TC=1、質問と OPT だけ。署名付きの要求なら署名し直す (X-20) */
          int qlen = (int)dns_rrl_slip_response(res_buf, (size_t)res_len, UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t));
          write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, res_buf, qlen,
                             &task.client_addr, task.client_len,
                             task.has_server_addr ? &task.server_addr : NULL, task.has_server_addr, IPPROTO_UDP);
          udp_ipc_t *res_msg = (udp_ipc_t *)res_buf_full;
          *res_msg = task.ipc_hdr;
          res_msg->payload_len = qlen;
          struct iovec rv = { res_buf_full, sizeof(udp_ipc_t) + (size_t)qlen };
          if (ipc_reply_flush(task.active_fd, &rv, 1) == 0) async_seen_sent(task.rf, task.rw, res_msg->sent_ms);
        } else {
          submit_response_log(LOG_ACT_DROP_RRL, task.client_ip, task.client_port, task.qname,
                              task.qclass, task.qtype, res_buf[3] & 0x0F, task.has_edns, task.dnssec_ok);
        }
      } else {
        submit_unanswered_log(res_len, task.client_ip, task.client_port, task.qname, task.qclass, task.qtype, task.has_edns, task.dnssec_ok);
      }
      rcu_slot_reader_exit(&g_async_io_rcu_ctxs[thread_idx]);
      release_zone_snapshot(task.snap);
      t_async_deadline_ms = 0;
      if (t_async_late) async_drop_note(ASYNC_ADMIT_LATE, task.rw);
      t_async_late = false;
      async_svc_note((uint32_t)(monotonic_ms() - t_take));
    } else {
      // TCP async resolution
      query_set_client_addr(&task.client_addr);
      query_set_local_addr(task.has_server_addr ? &task.server_addr : NULL);   /* allow-query-on */
      int res_len = process_dns_query(task.req_buf, task.req_len, tcp_res, 65535,
                                      task.qname, task.qtype, task.client_ip,
                                      &thread_compress_ctx, true, NULL, task.snap);
      free(task.req_buf);
      // submit_response_log() は設定を読むので読み取り区間の中で呼ぶ。
      // 送信は区間の外で行う。
      if (res_len > 0) {
        submit_response_log(LOG_ACT_SENT, task.client_ip, task.client_port, task.qname, task.qclass, task.qtype,
                            tcp_res[3] & 0x0F, task.has_edns, task.dnssec_ok);
      } else {
        submit_unanswered_log(res_len, task.client_ip, task.client_port, task.qname, task.qclass, task.qtype, task.has_edns, task.dnssec_ok);
      }
      rcu_slot_reader_exit(&g_async_io_rcu_ctxs[thread_idx]);
      release_zone_snapshot(task.snap);
      bool given = false;                                   /* the connection is the worker's again */
      if (res_len > 0) {
        write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, tcp_res, res_len,
                           &task.client_addr, task.client_len,
                           task.has_server_addr ? &task.server_addr : NULL, task.has_server_addr, IPPROTO_TCP);
        const ssize_t sent = tcp_send_try(task.client_fd, tcp_res, (size_t)res_len);   /* RFC 7766 §8 */
        if (sent >= 0 && sent < (ssize_t)res_len + 2) {       /* the client does not read: the worker sends the rest, this thread goes on */
          given = tcp_rest_give(task.tcp_w, task.client_fd, tcp_res, (size_t)res_len, (size_t)sent, task.tcp_send_limit_ms);
          if (!given) tcp_reset_on_close(task.client_fd);
        }
      }
      if (!given) {
        close(task.client_fd);
        dec_tcp_clients();
      }
      t_async_deadline_ms = 0;
      if (t_async_late) async_drop_note(ASYNC_ADMIT_LATE, task.rw);
      t_async_late = false;
      async_svc_note((uint32_t)(monotonic_ms() - t_take));
    }
  }
  async_tcp_res_free(tcp_res);
  g_async_tcp_res[thread_idx] = NULL;
  return NULL;
}

/* 1本でも起動できなければ false (起動中止。O-15: 呼び出し側は backend_exit() で終わる) */
_Static_assert(offsetof(async_io_pool_t, queue) == 0, "the queue is the first member: init_async_io_pool() clears only what follows it");
bool init_async_io_pool(void) {
  /* 0.7: only the fields after the queue are cleared. The queue (ASYNC_IO_QUEUE_CAPACITY tasks, about 6 MB) is zero as all BSS is, and no entry is read
   * before enqueue_async_io_task() has copied a whole task into it (count guards the reads), so it would need no clear even if this ran again.
   * A memset of the whole pool made all of it resident in every Backend for nothing (about 6 MB of anon memory; checked by
   * test_async_io_pool_and_tasks() in tests/test_server_core.c).  It runs once, in the Backend before any async I/O thread exists. */
  memset((char *)&g_async_io_pool + offsetof(async_io_pool_t, head), 0, sizeof(g_async_io_pool) - offsetof(async_io_pool_t, head));
  pthread_mutex_init(&g_async_io_pool.lock, NULL);
  pthread_cond_init(&g_async_io_pool.cond_not_empty, NULL);
  g_async_io_pool.running = true;
  for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) {   /* 0.7 review M-3: the event rings of the threads, before the threads (never freed: they live as long as the process) */
    qlog_ring_t *r = &g_async_ev_rings[i];
    if (!r->events) {
      r->events = calloc(ASYNC_EV_RING_SIZE, sizeof(qlog_event_t));
      if (!r->events) {
        syslog(LOG_ERR, "[Backend] Failed to allocate the event ring of async I/O thread %d", i);
        return false;
      }
      r->size = ASYNC_EV_RING_SIZE;
      r->mask = ASYNC_EV_RING_SIZE - 1;
    }
  }
  for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) {   /* the TCP answer buffers of the threads, before the threads: out of memory stops the start, as a thread that cannot start does */
    g_async_tcp_res[i] = async_tcp_res_alloc();
    if (!g_async_tcp_res[i]) {
      syslog(LOG_ERR, "[Backend] Failed to allocate the TCP answer buffer of async I/O thread %d", i);
      async_tcp_res_free_from(0);
      return false;
    }
  }
  for (int i = 0; i < ASYNC_IO_POOL_SIZE; i++) {
    if (pthread_create(&g_async_io_pool.threads[i], NULL, async_io_worker_func, (void *)(uintptr_t)i) != 0) {
      syslog(LOG_ERR, "[Backend] Failed to start async I/O thread %d: %m", i);
      async_tcp_res_free_from(i);   /* (the threads before it own theirs) */
      return false;
    }
  }
  return true;
}

/* セカンダリゾーンがマスターから転送を受ける TCP 接続の値。ゾーン指定
 * (zone-tcp-mss / zone-tcp-window / zone-tcp-sndbuf) があればそれを、なければ
 * グローバルの tcp-mss / tcp-window を使う。受信側なので rcvbuf が主に効く。 */
STATIC_TEST tcp_sockopts_t xfr_tcp_sockopts(const server_config_t *cfg, const zone_config_t *zcfg) {
  tcp_sockopts_t o = {0};
  if (cfg) {
    o.mss = cfg->tcp_mss;
    o.rcvbuf = cfg_tcp_rcvbuf(cfg);
    o.sndbuf = cfg_tcp_sndbuf(cfg);
  }
  if (zcfg) {
    if (zext(zcfg)->zone_tcp_mss > 0) o.mss = zext(zcfg)->zone_tcp_mss;
    if (zext(zcfg)->zone_tcp_window > 0) o.rcvbuf = zext(zcfg)->zone_tcp_window;
    if (zext(zcfg)->zone_tcp_sndbuf > 0) o.sndbuf = zext(zcfg)->zone_tcp_sndbuf;
  }
  return o;
}

/* serial-query-rate: the budget of refresh checks a second (the control thread only) */
static xfr_rl_t g_serial_query_rl;
/* where the walk of the secondaries starts in this tick (the control thread only); see the loop */
static size_t g_tick_rotor;

/* Copies the TSIG key `name` as the view sees it (the view's own keys, then the global ones) into p by value ([H-4]: the thread must not
 * point into the configuration) */
static void xfr_primary_copy_key(const server_config_t *active, const char *view_name, const char *name, xfr_primary_t *p) {
  if (!name || !name[0] || !active) return;
  const tsig_key_t *k = find_tsig_key_in_view(active, view_name, name);
  if (!k) return;
  p->has_tsig = true;
  strlcpy(p->tsig_name, k->name, sizeof(p->tsig_name));
  strlcpy(p->tsig_algorithm, k->algorithm ? k->algorithm : "hmac-sha256", sizeof(p->tsig_algorithm));
  size_t copy_len = k->secret_decoded_len;
  if (copy_len > sizeof(p->tsig_secret_decoded)) copy_len = sizeof(p->tsig_secret_decoded);
  memcpy(p->tsig_secret_decoded, k->secret_decoded, copy_len);
  p->tsig_secret_decoded_len = copy_len;
}

/* What the `server` statement that covers primary p (NULL: none) says about the requests to it (batch 5): its request-ixfr, ixfr-missing-record, request-expire,
 * transfers, edns, edns-udp-size, edns-version and request-nsid (BIND lib/dns/zone.c soa_query(), xfrin.c, zmgr_start_xfrin_ifquota()). */
static void xfr_primary_apply_server(const server_stmt_t *srv, xfr_primary_t *p) {
  if (!srv) return;
  if (srv->xo.set & XO_B_REQUEST_IXFR) p->srv_request_ixfr = (srv->xo.bools & XO_B_REQUEST_IXFR) ? 1 : 2;
  if (srv->xo.set & XO_B_IXFR_MISSING_AXFR) p->srv_ixfr_missing_axfr = (srv->xo.bools & XO_B_IXFR_MISSING_AXFR) ? 1 : 2;
  if (srv->xo.set & XO_B_REQUEST_EXPIRE) p->srv_request_expire = (srv->xo.bools & XO_B_REQUEST_EXPIRE) ? 1 : 2;
  if (srv->set & SV_TRANSFERS) {
    p->per_ns_set = true;
    p->per_ns = srv->transfers;
  }
  if ((srv->set & SV_B_EDNS) && !(srv->bools & SV_B_EDNS)) p->no_edns = true;
  if ((srv->set & SV_B_REQUEST_NSID) && (srv->bools & SV_B_REQUEST_NSID)) p->request_nsid = true;
  if (srv->set & SV_EDNS_VERSION) p->edns_version = (uint8_t)srv->edns_version;
  if (srv->set & SV_EDNS_UDP_SIZE) p->edns_udp_size = (uint16_t)srv->edns_udp_size;
}

/* The local address of the connection to p: the `source` of the primaries list it is written in, else transfer-source(-v6) (BIND zone.c
 * soa_query(): the list's source unless it is `*`, then the zone's xfrsource).  Only an address the server had at start-up can be bound (the
 * connect broker was told then); another one is ignored with a warning, once per address, until a restart. */
static void xfr_primary_set_source(const xfr_eff_t *eff, const notify_target_t *t, xfr_primary_t *p, const char *domain) {
  struct in_addr a4;
  int fam = inet_pton(AF_INET, p->ip, &a4) == 1 ? AF_INET : AF_INET6;
  uint8_t src[16];
  if (!xfr_source_for(eff, t, fam, true, src)) return;
  if (config_xfr_source_allowed(fam, src, true)) {
    p->has_src = true;
    memcpy(p->src, src, sizeof(p->src));
    return;
  }
  static _Atomic uint32_t warned;
  if (atomic_fetch_add_explicit(&warned, 1, memory_order_relaxed) < 16) {
    char txt[INET6_ADDRSTRLEN];
    inet_ntop(fam, src, txt, sizeof(txt));
    syslog(LOG_WARNING, "[AXFR] zone %s: the transfer source address %s was not in the configuration at start-up; it is used after a restart "
                        "(until then the system chooses the source address)", domain, txt);
  }
}

/* Everything that depends on who the primary is (batch 5): the `server` statement that covers its address (the view's, else the top-level ones)
 * gives the TSIG key unless the primaries element has one of its own (BIND soa_query(): the element's key, then dns_view_getpeertsig(); the
 * zone's tsig-key after both, KariDNS), the source address (above the list's `source`), request-ixfr / request-expire, transfers and the
 * EDNS options of the requests.  element_key is the key written on the primaries element, zone_key the zone's tsig-key. */
static void xfr_primary_setup(const server_config_t *active, const zone_config_t *zone, const char *view_name, const char *element_key,
                              const char *zone_key, const notify_target_t *t, xfr_primary_t *p, axfr_bg_ctx_t *ctx) {
  const server_stmt_t *srv = config_server_find_ip(active, view_name, p->ip);
  xfr_primary_copy_key(active, view_name, peer_key_name(element_key, srv, zone_key), p);
  xfr_primary_apply_server(srv, p);
  xfr_eff_t peff;
  xfr_opts_effective_peer(active, zone, view_name, srv, &peff);
  xfr_primary_set_source(&peff, t, p, ctx->domain);
}

/* The primaries a secondary zone is refreshed from, in order, and the options that govern the refresh (batch 4).  A configured secondary
 * and a database secondary list them in their zone settings; a catalog member takes the primaries of its catalog zone (all of them; the
 * single copy kept in the entry when the member was created is the fallback).  The options (timers, multi-master, request-ixfr, sources)
 * are those of the zone, else of the catalog zone for a member, then the view's and options'. */
STATIC_TEST void xfr_build_primaries(server_config_t *active, zone_db_snapshot_t *snap, const zone_db_entry_t *entry,
                                     const zone_config_t *zcfg, axfr_bg_ctx_t *ctx) {
  const zone_config_t *mcfg = zcfg;
  if (entry->is_catalog_member) {
    mcfg = NULL;
    if (zone_xr(entry)->owning_catalog_domain && snap) {
      view_snapshot_t *vs = snapshot_find_view(snap, zone_vname(entry));
      zone_db_entry_t *cat = vs ? find_zone_in_view(vs, zone_xr(entry)->owning_catalog_domain) : NULL;
      const zone_config_t *cc = cat ? zone_entry_config(active, cat) : NULL;
      if (cc && zext(cc)->masters_count > 0) mcfg = cc;
    }
  }
  xfr_opts_effective(active, mcfg, zone_vname(entry), &ctx->eff);
  ctx->has_eff = true;
  ctx->per_ns_limit = xfr_cfg_limit(active, XL_TRANSFERS_PER_NS);
  int n = 0;
  if (mcfg) {
    const zone_ext_t *x = zext(mcfg);
    for (int i = 0; i < x->masters_count && n < XFR_PRIMARIES_MAX; i++) {
      if (!x->masters[i].ip) continue;
      xfr_primary_t *p = &ctx->prim[n++];
      strlcpy(p->ip, x->masters[i].ip, sizeof(p->ip));
      p->port = config_target_port(active, x->masters[i].port);   /* a database zone leaves 0 for an element without a port: options { port } */
      xfr_primary_setup(active, mcfg, zone_vname(entry), x->masters[i].key, x->tsig_key, &x->masters[i], p, ctx);
    }
    if (x->masters_count > XFR_PRIMARIES_MAX)
      syslog(LOG_WARNING, "[AXFR] zone %s: %d primaries are listed; only the first %d are used", ctx->domain, x->masters_count, XFR_PRIMARIES_MAX);
  } else if (zone_xr(entry)->catalog_master && zone_xr(entry)->catalog_master->ip[0]) {
    const catalog_master_t *cm = zone_xr(entry)->catalog_master;
    xfr_primary_t *p = &ctx->prim[n++];
    strlcpy(p->ip, cm->ip, sizeof(p->ip));
    p->port = config_target_port(active, cm->port);
    /* the same ranking as for a listed primary (peer_key_name()): the key of the primaries element, the key of the server statement, the catalog zone's tsig-key */
    xfr_primary_setup(active, NULL, zone_vname(entry), cm->key, cm->zone_key, NULL, p, ctx);
  }
  ctx->nprim = n;
}

/* tcp-window: listen() 前に listen ソケットの SO_RCVBUF / SO_SNDBUF を設定する。
 * accept 済みソケットはこの値を引き継ぐため、SYN-ACK で通知する初期ウィンドウから効く。
 * listen ソケットは reload で作り直さないので、変更の反映には再起動が必要。
 * (tcp-mss はここでは設定しない。FreeBSD の TCP_MAXSEG は現在の t_maxseg 以下しか
 * 受け付けず、未接続ソケットの t_maxseg は net.inet.tcp.mssdflt (既定 536) なので
 * 通常の値は EINVAL になるうえ、SYN-ACK の MSS は経路 MTU から決まり引き継がれない。
 * accept 直後に apply_tcp_mss() で各接続へ当てる。)
 * ワーカーごとに listen ソケットを作るので、ログは verbose なワーカーだけが出す。 */
STATIC_TEST void apply_tcp_listen_opts(int fd, const server_config_t *cfg, bool verbose) {
  if (!cfg || (cfg_tcp_rcvbuf(cfg) <= 0 && cfg_tcp_sndbuf(cfg) <= 0)) return;
  static const int opts[2] = { SO_RCVBUF, SO_SNDBUF };
  static const char *const names[2] = { "SO_RCVBUF", "SO_SNDBUF" };
  for (int k = 0; k < 2; k++) {
    int want = k == 0 ? cfg_tcp_rcvbuf(cfg) : cfg_tcp_sndbuf(cfg);   /* tcp-window, or tcp-receive-buffer / tcp-send-buffer */
    if (want <= 0) continue;
    if (setsockopt(fd, SOL_SOCKET, opts[k], &want, sizeof(want)) != 0) {
      if (verbose)
        syslog(LOG_WARNING, "[Network] Failed to set TCP %s to %d (tcp-window): %m", names[k], want);
      continue;
    }
    int actual = 0;
    socklen_t optlen = sizeof(actual);
    if (verbose && getsockopt(fd, SOL_SOCKET, opts[k], &actual, &optlen) == 0 && actual < want)
      syslog(LOG_WARNING,
             "[Network] TCP %s truncated by OS: requested %d bytes (tcp-window), got %d bytes "
             "(raise kern.ipc.maxsockbuf)", names[k], want, actual);
  }
}

/* tcp-mss / zone-tcp-mss: 確立済み接続の送信 MSS を下げる。FreeBSD の TCP_MAXSEG は
 * 現在の MSS を超える値を EINVAL にし、相手へ通知済みの MSS も変わらないため、
 * 一度下げた値は接続が終わるまで残る (複数の値が当たる場合は最小値が勝つ)。 */
STATIC_TEST void apply_tcp_mss(int fd, tcp_stream_ctx_t *c, int mss) {
#ifdef TCP_MAXSEG
  if (mss <= 0 || (c->applied_mss != 0 && mss >= c->applied_mss)) return;
  setsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &mss, sizeof(mss));
  c->applied_mss = mss;
#else
  (void)fd; (void)c; (void)mss;
#endif
}

/* zone-tcp-window / zone-tcp-sndbuf の1項目分。want == 0 (このゾーンは未指定) なら、
 * 以前のクエリで別ゾーンの値を当てていた場合に限り元の値へ戻す。 */
static void apply_zone_sockbuf(int fd, int opt, int want, int *applied, int *orig) {
  if (want > 0) {
    if (*applied == want) return;
    if (*orig == 0) {
      socklen_t optlen = sizeof(*orig);
      if (getsockopt(fd, SOL_SOCKET, opt, orig, &optlen) != 0 || *orig <= 0) *orig = -1;
    }
    setsockopt(fd, SOL_SOCKET, opt, &want, sizeof(want));
    *applied = want;
  } else if (*applied != 0) {
    if (*orig > 0) setsockopt(fd, SOL_SOCKET, opt, orig, sizeof(*orig));
    *applied = 0;
  }
}

/* zone-tcp-mss / zone-tcp-window / zone-tcp-sndbuf を accept 済みソケットへ適用する。
 * ゾーンはクエリを読むまで分からないため、1接続で複数ゾーンへ問い合わせると
 * クエリごとに切り替わる (値が変わるときだけ setsockopt する)。MSS だけは
 * apply_tcp_mss() の通り下げる方向のみで、戻さない。 */
STATIC_TEST void apply_zone_tcp_opts(int fd, tcp_stream_ctx_t *c, const zone_config_t *zcfg) {
  if (zcfg) apply_tcp_mss(fd, c, zext(zcfg)->zone_tcp_mss);
  apply_zone_sockbuf(fd, SO_RCVBUF, zcfg ? zext(zcfg)->zone_tcp_window : 0, &c->applied_rcvbuf, &c->orig_rcvbuf);
  apply_zone_sockbuf(fd, SO_SNDBUF, zcfg ? zext(zcfg)->zone_tcp_sndbuf : 0, &c->applied_sndbuf, &c->orig_sndbuf);
}

/* Is the peer sa (sockaddr_in / sockaddr_in6) matched by options { blackhole }?  Reads the list from the current configuration snapshot
 * (a reload that adds or removes it applies at once); the list is a plain aml_t, so there is no allocation. */
static bool blackhole_drops(worker_ctx_t *ctx, const void *sa) {
  bool drop = false;
  rcu_reader_enter(ctx);
  server_config_t *cfg = acquire_config_snapshot();
  if (cfg && cfg->blackhole) {
    aml_subject_t subj;
    aml_subject_from_sockaddr(&subj, sa, NULL);
    drop = aml_allows(cfg->blackhole, &subj);
  }
  release_config_snapshot(cfg);
  rcu_reader_exit(ctx);
  return drop;
}

/* D1a step 8: the engine asks for a zone in the background (a CNAME or the glue of an NS host leads into a zone that is not in memory) */
static void __attribute__((constructor)) bg_fetch_hook_init(void) {
  g_query_bg_fetch = park_bg_fetch;
  g_query_bg_attach = park_bg_attach;           /* 0.7 S3: a zone of the store that is not in memory is attached, not fetched */
}

/* ---- D1a milestone 2: parked queries (dns_park.h) ----
 * A query whose zone is in the directory without its data is parked, not answered: the worker asks the db ingest thread to fetch the zone,
 * and answers when the zone is there (a wake-up), or with SERVFAIL + EDE 14 when the time is up or the fetch failed.  Today every zone is in
 * memory, so none of this runs; udp_one() and the TCP loop are the only code the query takes, with and without it. */

/* (udp_pass_t is in dns_server_internal.h: what one pass over a batch of UDP requests needs besides the request) */



/* The worker's decision before it parks a query for a zone that is out of memory and asks for it (dns_park.h, "the worker's decision").  The query is never refused here (0.7
 * P-B: fetch-concurrency, fetch-rate and the memory limit make a request wait in the ingest thread, not a query fail): the gate only marks the zone as claimed, so that one
 * request is made for it however many workers ask.  The worker that finds the mark up parks and asks without a claim (the ingest thread drops that request while the mark is
 * up, and the claimed fetch wakes this query when it is done).
 *   FETCH_GATE_ASK    no claim: ask the old way (no memory-limit, so nothing is queued; or the zone is not ABSENT: LOADING means a fetch is on its way, and the query parks for
 *                     it and asks anyway: the request is a duplicate that the ingest thread drops, and a request that finds the zone resident by then wakes the query, so a
 *                     wake-up cannot be lost; ERROR and RESIDENT are answered by the ingest thread; or another worker has claimed the zone)
 *   FETCH_GATE_TAKEN  the zone is marked as claimed: ask with PARK_PRIO_CLAIMED; whoever does not make the request clears the mark (park_claim_release()) */
STATIC_TEST int fetch_gate(const char *view, const zdir_elem_t *pel) {
  if (!dbreg_cache_limit() || atomic_load_explicit((const _Atomic uint8_t *)&pel->state, memory_order_acquire) != ZDIR_ST_ABSENT) return FETCH_GATE_ASK;
  /* (B2 M1) The zone is LOADING only when the ingest thread has popped the request, so workers that look meanwhile all see it ABSENT.  The first marks the zone; the others
   * find the mark and park and ask without a claim.  No lock: the mark is one compare-and-swap (park_claim_mark(), the claims in dns_park.c). */
  uint64_t key = park_claim_key(view, pel->name);
  if (park_claim_held(key)) return FETCH_GATE_ASK;
  return park_claim_mark(key) ? FETCH_GATE_TAKEN : FETCH_GATE_ASK;       /* (another worker marked it between the look above and now: its claim stands) */
}

/* 0.7 store S3: fetch_gate() for the result of a lookup.  A zone of the store that is not in memory is attached from the store (no fetch, no claim) when its image is stored;
 * only a zone the store knows without an image is read from the database, and is claimed as a zone out of memory is. */
static int zref_fetch_gate(const char *view, const zref_t *pel) {
  if (pel->el) return fetch_gate(view, pel->el);
  if (!dbreg_cache_limit() || pel->zstate != ZREF_ST_KNOWN) return FETCH_GATE_ASK;
  uint64_t key = park_claim_key(view, pel->name);
  if (park_claim_held(key)) return FETCH_GATE_ASK;
  return park_claim_mark(key) ? FETCH_GATE_TAKEN : FETCH_GATE_ASK;
}

/* 0.7 fix 7: a zone of the store whose image is in the page cache is attached by the worker itself (dns_db_store.c, worker_attach()): true means the zone is in memory (staged) and the query is looked up
 * again and answered, false that nothing was done and the query parks as before.  Once per query: a zone that is out of memory again at the second look parks. */
static bool worker_attach_try(const view_snapshot_t *view, const zref_t *pel, int widx) {
  const dbdir_ops_t *d = dbdir();
  return d && d->worker_attach && d->worker_attach(view, pel, widx);
}

/* What a worker asks for when it parks a query for a zone that is not in memory (udp_park() and the TCP path).  ask: this query asks for the zone (the first one for it, or one that was
 * woken and finds the zone out of memory again: nothing is on its way and nobody else would wake it before its time is up); attach: a store thread makes the entry (the store holds
 * the image, or the lookup could not read a cell now and the store thread looks again), else the zone is fetched from the database. */
typedef struct {
  const char *hv, *name;
  bool ask, attach;
  int gate;
} park_plan_t;
static park_plan_t park_plan(const park_table_t *pt, const view_snapshot_t *view, const zref_t *pel, bool woken) {
  park_plan_t p;
  /* a zone that the view shares by in-view from the database of another view (D1a phase 2) is asked for, and woken, in the name of the view that holds it */
  p.hv = pel->hview ? pel->hview : view->name;
  p.name = zref_name(pel);
  const bool absent = zref_state(pel) == ZDIR_ST_ABSENT;
  p.ask = (!woken || absent) && !park_has_wait(pt, p.hv, p.name);
  p.attach = p.ask && absent && !pel->el && (pel->busy || pel->zstate == ZREF_ST_ABSENT);
  p.gate = p.ask && !p.attach ? zref_fetch_gate(p.hv, pel) : FETCH_GATE_ASK;
  return p;
}

/* The request that goes with a parked entry (the entry `pi` of the worker's table, just made by park_udp() / park_tcp()), by what park_plan() said:
 *   attach  a stored zone that is not in memory: the zone's id in the store goes to the store threads, one request for the zone across the workers (park_att_claim(): the first worker asks,
 *           the others join and are woken by the same attach); a zone the lookup could not name (its cell was being written) is asked for by name;
 *   else    a database zone: the fetch request to the ingest thread (claimed or not, by the gate).
 * A request that a full ring refuses is not a reason to answer the query or to read a stored zone from the database: the entry stays parked, marked pending (park_pending_set()), and
 * park_service() makes the request again; the park-timeout is the only end of the wait.  The same for UDP and TCP. */
static void park_ask(park_table_t *pt, int widx, int32_t pi, const park_plan_t *pp, const zref_t *pel) {
  park_entry_t *e = &pt->e[pi];
  if (pp->attach) {
    if (pel->zid != ZREF_NOZID && pel->sview >= 0) {
      const uint16_t sv = (uint16_t)pel->sview;
      park_entry_attach_zid(e, sv, pel->zid);               /* (a store thread that cannot name the zone says it by the id) */
      const int c = park_att_claim_tag(sv, pel->zid, widx, e->key);          /* (the key of the zone this query waits for: a store thread that finds another zone under the id wakes the waiters, dns_db_store.c att_take()) */
      if (c == 0) return;                                /* (the request of another worker's claim is in a ring: this entry is woken with it) */
      if (c > 0 ? park_attach_claimed(widx, sv, pel->zid) : park_attach_zid(widx, sv, pel->zid)) park_att_requested(sv, pel->zid);      /* (with the claim: a store thread drops the request unread once every worker of the claim has left it) */
      else park_pending_set(pt, e, PARK_PEND_ATTACH_ZID, ((uint64_t)sv << 32) | pel->zid, (uint8_t)widx);
    } else if (!park_attach_request_any(pp->hv, pp->name)) {
      park_pending_set(pt, e, PARK_PEND_ATTACH_NAME, 0, 0);
    }
    return;
  }
  const uint8_t prio = (uint8_t)(KDB_FETCH_PRIO_QUERY | (pp->gate == FETCH_GATE_TAKEN ? PARK_PRIO_CLAIMED : 0));
  if (!park_fetch_request(widx, pp->hv, pp->name, prio, KDB_FETCH_FULL)) park_pending_set(pt, e, PARK_PEND_FETCH, 0, prio);
}

/* the requests that a full ring refused, again (park_service()); the oldest first, and no more once one is refused */
static void park_ask_again(park_table_t *pt, int widx) {
  park_entry_t *e;
  while ((e = park_pending_head(pt))) {
    bool ok;
    switch (e->pend) {
    case PARK_PEND_ATTACH_ZID: {
      const uint16_t sv = (uint16_t)(e->preq >> 32);
      const uint32_t zid = (uint32_t)e->preq;
      uint32_t set;
      bool req;
      ok = park_att_peek(sv, zid, &set, &req) ? park_attach_claimed(widx, sv, zid) : park_attach_zid(widx, sv, zid);     /* (the claim the entry made or joined, unless there was no room for one) */
      if (ok) park_att_requested(sv, zid);
      break;
    }
    case PARK_PEND_ATTACH_NAME: ok = park_attach_request_any(park_entry_view(e), park_entry_zone(e)); break;
    case PARK_PEND_FETCH: ok = park_fetch_request(widx, park_entry_view(e), park_entry_zone(e), e->prio, KDB_FETCH_FULL); break;
    case PARK_PEND_LOOKUP: ok = park_fetch_request(widx, park_entry_view(e), park_entry_zone(e), KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP); break;     /* (0.7: the lookup of the name the entry is parked for) */
    case PARK_PEND_COLD: ok = park_cold_push(pt, (int32_t)(e - pt->e)); break;          /* (0.7: the hand-off of a cold name: the name is in the worker's table already) */
    default: ok = true; break;
    }
    if (!ok) break;
    park_pending_done(pt, e);
  }
}

/* 0.7 #402: how long a query that parks now may wait for its zone (ms; <= 0: its time is up: dropped and counted), and in *budget the latest its deadline
 * may become later (park_limit(): park_retry_key() and the other new deadlines are held to it).  A woken query (parked again): what is left of its
 * first deadline.  A first run: park-timeout, held to what is left of PARK_ANSWER_BUDGET_MS after the time the query may have waited unread in its
 * source: a batch the admission had left unread (w->rx_clock_ms, the stale clock of the source: what waited longer than QUERY_ADMIT_MS by it was
 * dropped before the read) holds queries up to now - rx_clock_ms old, and their answers must still leave within the client's 1 s.  Measured 2026-12-04
 * (planning/results/2026-12-04_pr402_load (l), cold burst with every router behind): parked queries had waited up to 490 ms unread, by a clock that
 * was never exceeded; with the budget counted from the park, that wait came on top of the park and of the queue to the router.  The ingest thread's
 * wait queue keeps park-timeout (a zone it brings late still answers the client's retry). */
STATIC_TEST int64_t park_left_ms(const udp_pass_t *w, int64_t now, int64_t *budget) {
  if (w->woken) return *budget = w->woken_deadline_ms - now;
  int64_t b = PARK_ANSWER_BUDGET_MS;
  if (w->rx_clock_ms != 0) {
    const int32_t waited = (int32_t)((uint32_t)now - w->rx_clock_ms);    /* (admit_now_ms()'s clock: CLOCK_MONOTONIC in ms modulo 2^32, as dns_mono_ms()) */
    if (waited > 0) b -= waited;
  }
  *budget = b;
  return (int64_t)w->park_timeout_ms < b ? (int64_t)w->park_timeout_ms : b;
}

/* Park the UDP request for the zone of `pel`.  true: parked (the caller answers nothing now). false: not parked (no park table, the time is
 * up, the table is full, the request too big): the caller answers "not ready". */
static bool udp_park(udp_pass_t *w, const view_snapshot_t *view, const zref_t *pel, const udp_ipc_t *ipc, const uint8_t *req, size_t len) {
  w->park_drop = 0;
  if (!w->park || !view->name) return false;
  int64_t now = dns_mono_ms(), budget;
  int64_t left = park_left_ms(w, now, &budget);
  if (left <= 0) {
    w->park_drop = PARK_CNT_ZONE_TIMEOUT + 1;           /* (0.7: the time of a query that was woken without its zone is up, or #402 a first run's unread wait took its answer budget: it is dropped, not answered "not ready") */
    return false;
  }
  park_plan_t pp = park_plan(w->park, view, pel, w->woken);
  const char *hv = pp.hv, *zname = pp.name;
  const bool attach = pp.attach;
  const int gate = pp.gate;
  const uint64_t full0 = w->park->n_full;
  int32_t pi = park_udp(w->park, now, (uint32_t)left, hv, zname, w->active_fd, ipc, req, len);
  if (pi >= 0) park_limit(w->park, pi, now + budget);      /* (0.7 #402: parked again, it keeps its first deadline; a first run, its budget) */
  if (pi < 0) {
    if (gate == FETCH_GATE_TAKEN) park_claim_release(hv, zname);
    if (w->park->n_full != full0) w->park_drop = PARK_CNT_ZONE_ROOM + 1;       /* (0.7: no room in the park table is overload: the query is dropped and counted, not answered; one that is too big is answered "not ready" as before) */
    return false;
  }
  if (attach) park_mark_attach(w->park, pi, dns_mono_ns());
  if (pp.ask) park_ask(w->park, w->worker_idx, pi, &pp, pel);
  if (!w->woken) dbreg_cache_note_miss();            /* a query that had to wait for its zone (the cache manager counts misses) */
  return true;
}

/* ---- 0.7: a query for a name that no zone of the store covers, while the first pass of the view has not listed every zone ----
 * Without this the query is refused as for any name the server does not serve, though the zone may be in the database further down the pass.  Now the worker parks it and asks the loader which zone of
 * the view encloses the name (a lookup: FETCH_REQ mode KDB_FETCH_LOOKUP, or KDB_FETCH_LOOKUP_FULL with the body of the zone, dns_db_ingest.c); the ingest thread records the zone it finds, wakes the query by the name (the
 * body installed, when it came with the answer), and the query is looked up again as after any wake-up: with a zone it parks for it as for a zone that is out of memory (or is answered from it), without one it is refused (the
 * normal answer).  Only the first run of a query does this (a query that comes back after a wake-up or a time-out is not parked again), only for a QUERY of the class IN, and only while the store has no complete list of the zones
 * of the view and the loader answers lookups: once the pass has ended an unknown name is refused at once, with no round trip.  A query is never refused for the lack of a place: the ingest thread gives a lookup a place
 * of fetch-concurrency as to a fetch and keeps it in a queue until it has one, and a request that the worker cannot make now (its ring to the ingest thread is full) leaves the entry parked as pending (PARK_PEND_LOOKUP,
 * park_ask_again()).  What is bounded is the share of the park table that the lookups may take (park_lookup_room(); a query that finds none is refused as without a lookup), the places and the queue of the ingest thread, and
 * every wait by park-timeout.  The answer of the lookup (a wake by the name) or its failure makes the query run again, and with no zone for its name it is refused then.  A wake that is not the answer (the wake of every
 * query after a wake ring that overflowed: park_wake_all()) leaves the mark of the entry (park_mark_lookup()), and the query is parked again for the lookup, with its first deadline, and the request is made again
 * (the ingest thread joins a lookup of the same name that is on its way): a zone that exists is never refused for a wake that said nothing.  A lookup that nobody answers ends with park-timeout and the same answer. */
_Atomic bool dns_core_test_lookup_force;                /* tests (test_park_worker.c, in every build: the coverage of the test programs and of karidns merges): the store says the first pass of the view is going on and the loader does lookups */
static bool lookup_wanted(const view_snapshot_t *view, uint8_t flags_byte, uint16_t qclass) {
  const bool force = atomic_load_explicit(&dns_core_test_lookup_force, memory_order_relaxed);
  if (!force && !db_store_directory_wait()) return false;           /* (one load: the first pass of some view is going on) */
  if (((flags_byte >> 3) & 0x0F) != 0 || qclass != 1 || !view || !view->name) return false;
  return force || (db_ingest_lookup_wanted() && db_store_view_pending(zref_view_sid(view)));
}

/* the name the lookup asks for: the query name in the canonical form the stream wants; for a DS query the parent name (the zone of a DS is the parent's: find_zone_for_query_ex(), RFC 4035 3.1.4.1, as the
 * lookup of the zone that follows will do); false: there is no name to look for (the root, a name that does not fit) */
static bool lookup_name(const char *qname, uint16_t qtype, char *out, size_t cap) {
  if (qtype == 43 /* DS */) {
    const char *dot = strchr_unescaped(qname, '.');
    if (!dot) return false;
    qname = dot + 1;
  }
  const size_t n = strlen(qname);
  if (n == 0 || n > PARK_ZONE_MAX) return false;
  const size_t r = dns_name_normalize(qname, out, cap);
  return r != 0 && r < cap && !(r == 1 && out[0] == '.');
}

/* the entry pi (just parked, for the lookup of its name) is marked and its request made: from this worker's ring to the ingest thread.  joined: another entry of this worker waits for the name already, and its request
 * is out (or pending: it passes to this entry if that one goes first, park_release()), so this one only waits.  A ring that is full leaves the entry pending: the worker asks again (park_ask_again()), the query is
 * not refused */
static void lookup_ask(park_table_t *pt, int widx, int32_t pi, bool joined) {
  park_mark_lookup(pt, pi);
  if (joined) return;
  park_entry_t *e = &pt->e[pi];
  if (!park_fetch_request(widx, park_entry_view(e), park_entry_zone(e), KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP)) {
    park_lookup_note_take_fail();
    park_pending_set(pt, e, PARK_PEND_LOOKUP, 0, KDB_FETCH_PRIO_QUERY);
  }
}

/* Park the UDP request for a lookup of its name.  1: parked (the caller answers nothing now).  0: not parked: the normal answer follows.  -1: dropped (overload: no room in the park table for another lookup, or its time
 * was up) and counted: the caller answers nothing */
static int udp_park_lookup(udp_pass_t *w, const view_snapshot_t *view, const char *qname, uint16_t qtype, const udp_ipc_t *ipc, const uint8_t *req, size_t len) {
  char lname[DNS_NAME_TEXT_SIZE];
  if (!w->park || !view->name || w->park_timeout_ms == 0 || !lookup_name(qname, qtype, lname, sizeof(lname))) return 0;
  const int64_t now = dns_mono_ms();
  int64_t budget;
  const int64_t left = park_left_ms(w, now, &budget);      /* (a query that is parked again keeps its first deadline; 0.7 #402: a first run, the answer budget) */
  if (left <= 0) {
    park_cnt_note(PARK_CNT_LK_TIMEOUT);
    return -1;
  }
  if (park_shed_held(park_lookup_claim_key(view->name, lname), now)) {      /* the ingest thread shed the lookup of this name lately: no request, it would be shed again */
    park_cnt_note(PARK_CNT_LK_REMEMBERED);
    return -1;
  }
  if (!park_lookup_room(w->park)) {
    park_cnt_note(PARK_CNT_LK_ROOM);
    return -1;
  }
  const bool joined = park_has_wait(w->park, view->name, lname);
  const uint64_t full0 = w->park->n_full;
  const int32_t pi = park_udp(w->park, now, (uint32_t)left, view->name, lname, w->active_fd, ipc, req, len);
  if (pi >= 0) park_limit(w->park, pi, now + budget);      /* (0.7 #402: parked again, it keeps its first deadline; a first run, its budget) */
  if (pi < 0) {
    if (w->park->n_full == full0) return 0;              /* (a request that is too big: the normal answer) */
    park_cnt_note(PARK_CNT_LK_ROOM);
    return -1;
  }
  lookup_ask(w->park, w->worker_idx, pi, joined);
  return 1;
}

/* ---- 0.7: a lookup that would wait for the disk (the cold overload of a large store) ----
 * A worker's first lookup of a query reads the store's tables in the no-fault mode (store_reader_nofault()): a page of ix, zt, zc or nx that is not in memory ends the lookup with zref.cold instead
 * of a fault that holds the worker for the disk (on the 8-CPU Xeon test server with 100M zones, four workers that took those faults one by one were the whole ceiling of the cold queries: 6.9k a second, and above it the
 * queries waited past their clients' time-out).  The query is parked by its name (the key of a lookup: the view and the name, lookup_name()) and the name is handed to the store threads (park_cold_ask()):
 * one of them walks it, taking the faults on its own thread (several at once), and wakes the name; the query runs again with faults allowed (once: it has waited) and is answered from what the walk
 * brought in, or parks for the attach of its zone as any query for a zone out of memory.  One hand-off per name per worker (the queries that come for the name meanwhile join the first), the newest-first
 * order of the store threads applies when they are behind, park-timeout ends every wait, and a query that cannot be parked is dropped and counted (no answer, no SERVFAIL), as a cold query is. */
static void cold_ask(park_table_t *pt, int32_t pi, int sid, bool joined) {
  park_entry_t *e = &pt->e[pi];
  e->cold = 1;
  if (park_cold_ask(pt, pi, sid, park_entry_view(e), park_entry_zone(e), !joined) == 0) park_pending_set(pt, e, PARK_PEND_COLD, 0, 0);     /* (a full ring: the worker asks again, park_ask_again()) */
}

/* Park the UDP request whose lookup met a cold page (pel->cold).  1: parked; 0: no hand-off here (no park table, the name does not fit, a request that is too big): the caller looks the name up again,
 * waiting for the disk as before; -1: dropped (no room in the park table, or its time is up) and counted: the caller answers nothing */
static int udp_park_cold(udp_pass_t *w, const view_snapshot_t *view, const zref_t *pel, const char *qname, uint16_t qtype, const udp_ipc_t *ipc, const uint8_t *req, size_t len) {
  char lname[DNS_NAME_TEXT_SIZE];
  if (!w->park || !view || !view->name || w->park_timeout_ms == 0 || !lookup_name(qname, qtype, lname, sizeof(lname)) || !park_cold_fits(w->park, pel->sview, view->name, lname)) return 0;
  const int64_t now = dns_mono_ms();
  int64_t budget;
  const int64_t left = park_left_ms(w, now, &budget);      /* (as udp_park()) */
  if (left <= 0) {
    park_cnt_note(PARK_CNT_ZONE_TIMEOUT);
    return -1;
  }
  const bool joined = park_has_wait(w->park, view->name, lname);
  if (!joined && !park_cold_admit(w->park)) return -1;   /* (0.7: the store threads are behind: dropped now, counted (store.cold_page.shed_admit), rather than answered after its client gave up) */
  const uint64_t full0 = w->park->n_full;
  const int32_t pi = park_udp(w->park, now, (uint32_t)left, view->name, lname, w->active_fd, ipc, req, len);
  if (pi >= 0) park_limit(w->park, pi, now + budget);      /* (0.7 #402: parked again, it keeps its first deadline; a first run, its budget) */
  if (pi < 0) {
    if (w->park->n_full == full0) return 0;              /* (a request that is too big) */
    park_cnt_note(PARK_CNT_ZONE_ROOM);
    return -1;
  }
  cold_ask(w->park, pi, pel->sview, joined);
  if (!w->woken) dbreg_cache_note_miss();
  return 1;
}

/* worker_attach_try() in the no-fault mode (nf): a page of the tables that is not resident is "not attached here", and the query parks for a store thread's attach (dns_db_store.c worker_attach()) */
static bool worker_attach_try_nf(const view_snapshot_t *view, const zref_t *pel, int widx, bool nf) {
  if (nf) (void)store_reader_nofault(true);
  const bool ok = worker_attach_try(view, pel, widx);
  if (nf) (void)store_reader_nofault(false);
  return ok;
}


/* One request of the UDP loop of the worker, from the question to the answer in the batch of datagrams to send (or the park table: a zone that
 * is in the directory without its data parks the query).  The first pass and the second one, after a wake-up or a time-out, are the same
 * code: w->woken says which.  The function enters and leaves the read section itself, on every path. */
STATIC_TEST void udp_one(udp_pass_t *w, udp_ipc_t *ipc_msg, uint8_t *req_buf, ssize_t payload_received) {
  worker_ctx_t *ctx = w->ctx;
  udp_batch_ctx_t *batch = w->batch;
  const int active_fd = w->active_fd;
  const bool qlog_enabled = w->qlog_enabled, rlog_enabled = w->rlog_enabled, blackhole_on = w->blackhole_on;
  const uint32_t eff_max_qps = w->eff_max_qps;
            ipc_sockaddr_t *client_addr = &ipc_msg->client_addr;

            /* options { blackhole } (BIND 9.20 lib/ns/client.c: "dropped request: blackholed peer"; the list's first match for the
             * source address is not negated): dropped before anything else looks at the packet, the response cache and the logs included,
             * and a NOTIFY answer from such an address is not passed on either.  No allocation: the subject lives on the stack. */
            if (__builtin_expect(blackhole_on, 0) && blackhole_drops(ctx, client_addr)) return;

            // クエリパケットの検証: QRビットが0(クエリ)であることを期待
            uint8_t flags = req_buf[2];
            if (!__builtin_expect((flags & 0x80) == 0, 1)) {
              /* RFC 1996 §3.6, §4.8: 送った NOTIFY の応答は制御スレッドが照合して再送を止める */
              /* (review of 2026-12-11, R2-9: only while a NOTIFY waits for its answer: otherwise nothing could match it, and a flood of forged answers
               * would only keep the control thread busy) */
              if (((flags >> 3) & 0x0F) == 4 && atomic_load_explicit(&g_notify_pending_count, memory_order_relaxed) > 0)
                send(g_notify_resp_ipc[1], ipc_msg, sizeof(udp_ipc_t) + (size_t)ipc_msg->payload_len, MSG_DONTWAIT);
              return;
            }

            char client_ip[IP_TEXT_SIZE];
            rcu_reader_enter(ctx);
            zone_db_snapshot_t *snap = acquire_zone_snapshot();
            /* audit L19: the text without sprintf (libc inet_ntop6() was a sixth of a worker for IPv6 clients), and the thread remembers it, so
             * the view, ACL, cookie and server lookups below get the address back without inet_pton() (dns_cidr.h ip_text_parse()) */
            (void)client_ip_text(client_addr, client_ip);

            // --- 高速ワンパス走査 ---
            /* B3 phase 3: only the first octet is cleared (the initialiser wrote all 1025 per query): parse_query_question_fast() ends
             * the name with a NUL on every path, and nothing reads past it */
            char qname[DNS_NAME_TEXT_SIZE];
            qname[0] = '\0';
            uint16_t qtype = 0;
            uint16_t qclass = 1;
            size_t question_end = DNS_HEADER_SIZE;
            bool has_edns = false;
            bool dnssec_ok = false;

            if (payload_received > DNS_HEADER_SIZE) {
              parse_query_question_fast(req_buf, (size_t)payload_received, qname, sizeof(qname),
                                        &qtype, &qclass, &question_end);
              size_t offset = question_end;
              size_t recv_len = (size_t)payload_received;

              // EDNSの走査 (Questionの直後から無駄なくスキャン)
              uint16_t arcount = (req_buf[10] << 8) | req_buf[11];
              if (arcount > 0 && offset < recv_len) {
                // 通常のクエリでは qd=1, an=0, ns=0 のため、offset は既に Additional Section の先頭
                if (offset + 10 <= recv_len) {
                  // OPTレコードの判定 (名前がルート 0x00 かつ TYPE 41)
                  size_t opt_offset = offset;
                  if (req_buf[opt_offset] == 0) {
                    opt_offset++;
                    if (opt_offset + 10 <= recv_len) {
                      uint16_t rt = (req_buf[opt_offset] << 8) | req_buf[opt_offset + 1];
                      if (rt == 41) {
                        has_edns = true;
                        uint32_t ttl = ((uint32_t)req_buf[opt_offset + 4] << 24) |
                                       ((uint32_t)req_buf[opt_offset + 5] << 16) |
                                       ((uint32_t)req_buf[opt_offset + 6] << 8) |
                                       req_buf[opt_offset + 7];
                        if (ttl & 0x00008000) dnssec_ok = true;
                      }
                    }
                  }
                }
              }
            }

            int client_port = 0;
            if (client_addr->ss_family == AF_INET)
              client_port = ntohs(client_addr->sin.sin_port);
            else if (client_addr->ss_family == AF_INET6)
              client_port =
                  ntohs(client_addr->sin6.sin6_port);

            if (!w->woken) {                    /* (a request that comes back after it was parked was logged the first time) */
              if (qlog_enabled && !__builtin_expect(atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed), 0)) {
                  write_query_log(ctx, client_addr, ipc_msg->addr_len,
                                  qname, qclass, qtype, has_edns, dnssec_ok, IPPROTO_UDP, eff_max_qps);
              }
              write_dnstap_event(ctx, 1 /*AUTH_QUERY*/, req_buf, payload_received, client_addr, ipc_msg->addr_len,
                                 ipc_msg->has_source_addr ? &ipc_msg->source_addr : NULL, ipc_msg->has_source_addr, IPPROTO_UDP);
            }

            /* E2: the view and the zone are looked up here once; process_dns_query_cap_routed() takes them instead of looking
             * them up again. */
            query_route_t route;
            tsig_request_t route_tsig;   /* written only when a view with `match-clients { key ...; }` has checked the TSIG (select_view_req()) */
            bool route_tsig_done;
            route.view = select_view_req(snap, acquire_config_snapshot(), client_ip, req_buf, (size_t)payload_received, &route_tsig, &route_tsig_done);
            route.tsig = route_tsig_done ? &route_tsig : NULL;
            zref_t pel;
            bool wa_tried = false;                /* 0.7 fix 7: the worker attached the zone (or tried to) once for this query */
            bool nf_off = false;                  /* 0.7: the name could not be handed off: it is looked up waiting for the disk */
          relookup_udp:
            zref_clear(&pel);
            {
              const bool nf = w->park && !w->woken && !nf_off;      /* (0.7: the first lookup of a query never waits for a page of the store's tables; a query that comes back has waited, and reads them) */
              if (nf) (void)store_reader_nofault(true);
              route.entry = route.view ? find_zone_for_query_zref(route.view, qname, ((req_buf[2] >> 3) & 0x0F) == 0 ? qtype : 0, &pel) : NULL;
              zone_entry_prefetch(route.entry);   /* (0.7 form A: its lines are fetched while the request is parsed; 1-1.5 % of a worker at 20000 zones) */
              if (nf) (void)store_reader_nofault(false);
            }
            if (__builtin_expect(pel.cold, 0)) {                  /* 0.7: the name's zone is not known without the disk: a store thread walks it (udp_park_cold()) */
              const int pc = udp_park_cold(w, route.view, &pel, qname, qtype, ipc_msg, req_buf, (size_t)payload_received);
              if (pc != 0) {
                rcu_reader_exit(ctx);
                return;                               /* parked for the walk of its name, or dropped (overload: counted) */
              }
              nf_off = true;
              goto relookup_udp;
            }
            uint8_t *res_buf = batch->tx_buffers[w->n_tx] + sizeof(udp_ipc_t);
            const rate_limit_config_t *rrl_cfg = NULL;
            int res_len = 0;
            bool not_ready = false, answered = false;
            if (__builtin_expect(!route.entry && !zref_present(&pel) && (!w->woken || w->lookup_woken) && !w->not_ready, 0) && lookup_wanted(route.view, req_buf[2], qclass)) {
              if (udp_park_lookup(w, route.view, qname, qtype, ipc_msg, req_buf, (size_t)payload_received) != 0) {
                rcu_reader_exit(ctx);
                return;                               /* 0.7: parked for the lookup of its name (answered when the zone is known, or REFUSED when no zone has the name), or dropped (overload: counted) */
              }
            }
            if (__builtin_expect(w->expired == 2, 0) && !route.entry && !zref_present(&pel) && lookup_wanted(route.view, req_buf[2], qclass)) {      /* 0.7: the time of the lookup was up and still no zone has the name: dropped, counted */
              park_cnt_note(PARK_CNT_LK_TIMEOUT);
              if (!not_ready_servfail()) {
                rcu_reader_exit(ctx);
                return;
              }
              w->lookup_failed = true;                    /* (0.7 W6, not-ready-answer servfail: answered "not ready" as a failed lookup is, below) */
            }
            if (__builtin_expect(w->lookup_failed, 0) && !route.entry && !zref_present(&pel)) {      /* 0.7: the lookup failed: the answer is "not ready", as for a zone whose fetch failed, built for a name with no zone */
              char lname[DNS_NAME_TEXT_SIZE];
              pel.busy = true;
              if (lookup_name(qname, qtype, lname, sizeof(lname))) snprintf(pel.name, sizeof(pel.name), "%s", lname);
            }
            if (__builtin_expect(!route.entry && zref_present(&pel), 0)) {
              /* D1a: the zone is in the directory and its data is not in memory.  First the question whether this client may ask at all (the
               * allow-query chain of the normal path, TSIG): if not, or if the request is wrong, the answer is final (REFUSED, FORMERR,
               * NOTAUTH ...) and nothing parks and nothing is fetched.  A request whose time was up (w->not_ready) is answered "not ready" only
               * if the zone is still not there: one that arrived is answered. */
              query_set_client_addr(client_addr);
              query_set_local_addr(ipc_msg->has_source_addr ? &ipc_msg->source_addr : NULL);   /* allow-query-on */
              res_len = process_dns_not_ready_routed(req_buf, payload_received, res_buf, UDP_DEFAULT_MAX_RES_LEN,
                                                     UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t), qname, qtype, client_ip, &(*w->cc), false,
                                                     &rrl_cfg, snap, &route, &pel, true);
              if (res_len != DNS_NR_PERMITTED) {
                answered = true;
              } else {
                if (!w->woken && pel.el && ((req_buf[2] >> 3) & 0x0F) == 0) atomic_fetch_add_explicit(&pel.el->freq, 1, memory_order_relaxed);        /* the zone is asked for (an UPDATE does not count), once per query (a query that comes back after a wake-up or a time-out is not counted again) */
                if (!w->not_ready && !wa_tried && !pel.el && ((wa_tried = true)) && worker_attach_try_nf(route.view, &pel, w->worker_idx, !w->woken)) goto relookup_udp;      /* 0.7 fix 7: the image is in the page cache: attached here, no wait */
                if (!w->not_ready && udp_park(w, route.view, &pel, ipc_msg, req_buf, (size_t)payload_received)) {
                  rcu_reader_exit(ctx);
                  return;                                 /* parked: it is answered when the zone is there, or its time is up */
                }
                if (w->park_drop) {                       /* 0.7: overload (no room in the park table, or its time is up): the query is dropped and counted, never answered REFUSED or SERVFAIL for a zone the database may have */
                  park_cnt_note(w->park_drop - 1);
                  w->park_drop = 0;
                  rcu_reader_exit(ctx);
                  return;
                }
                if (w->expired) {                         /* 0.7: its time was up and the zone is still not there: dropped, counted (W6: answered "not ready" with not-ready-answer servfail) */
                  park_cnt_note(w->expired == 2 ? PARK_CNT_LK_TIMEOUT : PARK_CNT_ZONE_TIMEOUT);
                  if (!not_ready_servfail()) {
                    rcu_reader_exit(ctx);
                    return;
                  }
                }
                not_ready = true;
              }
            }
            if (route.entry && (route.entry->kind == ZONE_KIND_PROGRAM || route.entry->kind == ZONE_KIND_FORWARD)) {
              uint8_t *heap_req = malloc((size_t)payload_received);
              if (!heap_req) {
                ipcd_add(IPCD_WASYNC_FULL, 1);
                if (rlog_enabled) {
                  submit_response_log(LOG_ACT_DROP_RRL, client_ip, client_port, qname, qclass, qtype, 2, has_edns, dnssec_ok);
                }
                rcu_reader_exit(ctx);
                return;
              }
              memcpy(heap_req, req_buf, (size_t)payload_received);

              async_io_task_t task = {0};
              task.is_tcp = false;
              task.active_fd = active_fd;
              task.ipc_hdr = *ipc_msg;
              task.req_buf = heap_req;
              task.req_buf_cap = (size_t)payload_received;
              task.req_len = (size_t)payload_received;
              strncpy(task.client_ip, client_ip, sizeof(task.client_ip) - 1);
              task.client_port = client_port;
              memcpy(&task.client_addr, client_addr, ipc_msg->addr_len <= sizeof(task.client_addr) ? ipc_msg->addr_len : sizeof(task.client_addr));
              task.client_len = ipc_msg->addr_len;
              task.has_server_addr = ipc_msg->has_source_addr;
              if (ipc_msg->has_source_addr) {
                memcpy(&task.server_addr, &ipc_msg->source_addr, sizeof(ipc_msg->source_addr));
              }
              strncpy(task.qname, qname, sizeof(task.qname) - 1);
              task.qtype = qtype;
              task.qclass = qclass;
              task.has_edns = has_edns;
              task.dnssec_ok = dnssec_ok;
              task.question_end = question_end;
              task.snap = acquire_zone_snapshot();
              /* (0.7 #402: the zone's budget from now, the time the worker read it; the queue its reply takes, for the async replies' account) */
              task.deadline_ms = monotonic_ms() + (int64_t)async_zone_budget_ms(route.entry);
              task.rw = (int16_t)w->worker_idx;
              task.rf = (int16_t)reply_router_of(w->worker_idx, active_fd);
              retain_zone_snapshot(task.snap);
              const int enq = enqueue_async_io_task(&task);
              if (enq != ASYNC_ADMIT_OK) {
                release_zone_snapshot(task.snap);
                free(task.req_buf);
                async_drop_note(enq, task.rw);
                if (rlog_enabled) {
                  submit_response_log(LOG_ACT_DROP_RRL, client_ip, client_port, qname, qclass, qtype, 2, has_edns, dnssec_ok);
                }
              }
              rcu_reader_exit(ctx);
              return;
            }

            query_set_client_addr(client_addr);
            query_set_local_addr(ipc_msg->has_source_addr ? &ipc_msg->source_addr : NULL);   /* allow-query-on */
            if (answered) {
              /* the answer was built by the check above (REFUSED, FORMERR, NOTAUTH ...) */
            } else if (__builtin_expect(not_ready, 0)) {
              /* D1a: the same view, TSIG and rate limit handling as an answer from the zone, with "not ready" as the content */
              res_len = process_dns_not_ready_routed(req_buf, payload_received, res_buf, UDP_DEFAULT_MAX_RES_LEN,
                                                     UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t), qname,
                                                     qtype, client_ip, &(*w->cc), false, &rrl_cfg, snap, &route, &pel, false);
            } else {
              res_len = process_dns_query_cap_routed(req_buf, payload_received, res_buf, UDP_DEFAULT_MAX_RES_LEN,
                                                     UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t), qname,
                                                     qtype, client_ip, &(*w->cc), false, &rrl_cfg, snap, &route);
            }
            if (res_len == DNS_NR_DROP) {                 /* 0.7 first-fill latency: an ordinary query is not answered SERVFAIL while its data is being loaded (a database zone, counted: a failed lookup was counted at
                                                           * its wake-up; a secondary before its first transfer, review #279, 3): dropped and logged as such */
              if (not_ready && !w->lookup_failed) park_cnt_note(PARK_CNT_ZONE_FAILED);
              if (rlog_enabled) submit_unanswered_log(res_len, client_ip, client_port, qname, qclass, qtype, has_edns, dnssec_ok);
              rcu_reader_exit(ctx);
              return;
            }
            if (res_len > 0) {
              bool drop_packet = false;
              bool tc_packet = false;

              if (__builtin_expect(rrl_cfg != NULL && rrl_cfg->configured, 0)) {
                bool slip_triggered = false;
                /* D-05: BIND と同じキー (クライアントのプレフィックス + 応答の種類 + 名前) */
                rrl_key_t rrl_key;
                char rrl_name[DNS_NAME_TEXT_SIZE];
                rrl_make_key(&rrl_key, res_buf, (size_t)res_len, qname, qtype, qclass, t_query_rrl_info.zone,
                             t_query_rrl_info.wildcard, rrl_name, sizeof(rrl_name));
                if (!rrl_check_key(&ipc_msg->client_addr, &rrl_key, rrl_cfg, &slip_triggered)) {
                  if (slip_triggered) {
                    tc_packet = true;
                  } else {
                    drop_packet = true;
                  }
                  zone_db_entry_t *rrl_z = route.entry; /* the zone the query was answered from (E2) */
                  if (rrl_z) {
                    if (tc_packet) {
                      ZONE_OBS_ADD(rrl_z, rrl_slipped, 1);
                    } else {
                      ZONE_OBS_ADD(rrl_z, rrl_dropped, 1);
                    }
                  }
                }
              }

              if (__builtin_expect(drop_packet, 0)) {
                if (rlog_enabled) {
                  submit_response_log(LOG_ACT_DROP_RRL, client_ip, client_port, qname, 
                                      qclass, qtype, res_buf[3] & 0x0F, has_edns, dnssec_ok);
                }
                rcu_reader_exit(ctx);
                return;
              }
              /* A FORMERR repeated to one client, port and ID is answered every time (UDP and TCP), as named 9.20 does: its ns_client_error()
               * formerrcache is set up again with every request (ns__client_setup()), so it never drops one.  No loop guard here on purpose. */

              if (rlog_enabled) {
                submit_response_log(LOG_ACT_SENT, client_ip, client_port, qname, qclass, qtype,
                                    res_buf[3] & 0x0F, has_edns, dnssec_ok);
              }

              udp_ipc_t *res_msg = (udp_ipc_t *)batch->tx_buffers[w->n_tx];
              res_msg->sock_fd_idx = ipc_msg->sock_fd_idx;
              res_msg->addr_len = ipc_msg->addr_len;
              res_msg->has_source_addr = ipc_msg->has_source_addr;
              if (ipc_msg->has_source_addr) {
                res_msg->source_addr = ipc_msg->source_addr;
              }
              size_t copy_len = (ipc_msg->addr_len <= sizeof(res_msg->client_addr)) ? ipc_msg->addr_len : sizeof(res_msg->client_addr);
              memcpy(&res_msg->client_addr, &ipc_msg->client_addr, copy_len);

              if (__builtin_expect(tc_packet, 0)) {
                /* TC=1、質問と OPT だけ。署名付きの要求なら署名し直す (X-20) */
                int qlen = (int)dns_rrl_slip_response(res_buf, (size_t)res_len,
                                                      UDP_IPC_BUFFER_SIZE - sizeof(udp_ipc_t));
                res_msg->payload_len = qlen;
                batch->tx_iov[w->n_tx].iov_len = sizeof(udp_ipc_t) + qlen;
              } else {
                res_msg->payload_len = res_len;
                batch->tx_iov[w->n_tx].iov_len = sizeof(udp_ipc_t) + res_len;
              }

              write_dnstap_event(ctx, 2 /*AUTH_RESPONSE*/, res_buf, res_msg->payload_len, client_addr, ipc_msg->addr_len,
                                 ipc_msg->has_source_addr ? &ipc_msg->source_addr : NULL, ipc_msg->has_source_addr, IPPROTO_UDP);

              batch->tx_iov[w->n_tx].iov_base = batch->tx_buffers[w->n_tx];
              w->n_tx++;
              if (w->n_tx == UDP_BATCH_SIZE) {
                ipc_reply_flush(active_fd, batch->tx_iov, w->n_tx);
                w->n_tx = 0;
              }
              rcu_reader_exit(ctx);
            } else {
              if (rlog_enabled) {
                submit_response_log(LOG_ACT_DROP_MALFORMED, client_ip, client_port, "<malformed>", 
                                    0, 0, 0, false, false);
              }
              rcu_reader_exit(ctx);
            }
}

/* What the ingest thread said (a zone is there, or the fetch failed), the deadlines, and then every parked query that is done: a UDP request is
 * put through udp_one() again exactly as if it had just come in (w->woken: its old deadline, no new fetch; w->not_ready: answer "not ready"),
 * a TCP connection is given a short timer whose event runs its request again from the top of the connection loop.  Only the worker calls it. */
STATIC_TEST void park_service(udp_pass_t *w, int kq) {
  park_table_t *t = w->park;
  park_wake_ring_t *ring = park_wake_ring(w->worker_idx);
  if (t->nwait == 0 && t->nready == 0 && !(ring && park_wake_pending(ring))) return;     /* nothing is parked and nobody said anything: no clock, no exchange */
  park_key_t k;
  while (ring && park_wake_pop(ring, &k)) {
    if (k.ask == 1) {                                   /* 0.7 store: no shared slot was free to ask the ingest thread: this worker asks from its own ring, the queries stay parked */
      const uint32_t n = park_ask_fetch_key(t, w->worker_idx, k.key, dns_mono_ms() + (int64_t)w->park_timeout_ms);
      for (uint32_t i = 0; i < n; i++) store_status_note_cold(0, STORE_COLD_FETCH);
    } else if (k.ask == 2) {                            /* the attach of a zone id failed and has no name: the queries that wait for the id ask for their zones */
      const uint32_t n = park_ask_fetch_zid(t, w->worker_idx, k.key, dns_mono_ms() + (int64_t)w->park_timeout_ms);
      for (uint32_t i = 0; i < n; i++) store_status_note_cold(0, STORE_COLD_FETCH);
    } else if (k.retry) {                                      /* 0.7 store S2: the attach did not work, or the zone is on its way by another route; the queries wait for it the park-timeout */
      uint32_t n = park_retry_key(t, k.key, dns_mono_ms() + (int64_t)w->park_timeout_ms);
      if (k.fetch)                                      /* (only a read from the database counts as one: a zone that another attach or fetch has is waited for) */
        for (uint32_t i = 0; i < n; i++) store_status_note_cold(0, STORE_COLD_FETCH);
    } else if (k.ask == PARK_ASK_DROP) {                  /* 0.7: the ingest thread dropped the lookup, or the fetch, that they wait for (its queue was full, or it waited too long): they are dropped (below) */
      (void)park_drop_key(t, k.key);
    } else if (k.failed) {
      (void)park_fail_key(t, k.key);
    } else {
      (void)park_wake_key(t, k.key);
    }
  }
  if (ring && park_wake_take_overflow(ring)) (void)park_wake_all(t);          /* a wake was lost: every query looks again */
  (void)park_expire(t, dns_mono_ms());
  if (t->nunsent) park_ask_again(t, w->worker_idx);     /* the requests that a full ring refused */
  if (t->nready == 0) return;
  park_entry_t *e;
  while ((e = park_next_done(t))) {
    bool timed_out = e->state == PARK_TIMEOUT;
    if (e->attach) store_status_note_cold(timed_out ? 0 : (uint64_t)(dns_mono_ns() - e->t_park_ns), timed_out ? STORE_COLD_TIMEOUT : STORE_COLD_ATTACH);       /* (0.7 store S2) */
    /* 0.7: a cold query that cannot be served is dropped and counted, like a query that RRL drops: never REFUSED or SERVFAIL for a zone the database may have.  The ingest thread said it dropped what the query waits for
     * (PARK_END_DROP): dropped now.  The time of the query is up (or a lookup was woken without its answer after that): the request is looked at once more, as the zone may have come with no wake-up; it is answered if it is there
     * and dropped if it is not (udp_one(), the TCP path: w->expired).  SERVFAIL + EDE 14 is for a failure (the fetch or the lookup failed). */
    const bool failed = timed_out && e->end == PARK_END_FAIL;
    const bool lk = e->lookup != 0;
    const bool late = !timed_out && lk && dns_mono_ms() >= e->deadline_ms;
    if (timed_out && e->end == PARK_END_DROP) {
      park_cnt_note(lk ? PARK_CNT_LK_QUEUE : PARK_CNT_ZONE_QUEUE);
      if (e->kind == PARK_UDP) {
        park_release(t, e);
      } else {
        uint32_t idx = e->ctx_idx, gen = e->ctx_gen;
        int fd = e->fd;
        park_release(t, e);
        tcp_stream_ctx_t *c = (g_tcp_pool && idx < MAX_TCP_CLIENTS) ? &g_tcp_pool[idx] : NULL;
        if (c && c->gen == gen && c->parked) {          /* (a TCP query that is dropped is discarded and nothing is said; the connection stays open: the request is run again at once, discarded, and the next message is read) */
          c->parked = false;
          c->drop_now = true;
          tcp_resume_start(kq, fd, c);
        }
      }
      continue;
    }
    const uint8_t expired = ((timed_out && !failed) || late) ? (uint8_t)(lk ? 2 : 1) : 0;
    if (failed && lk) park_cnt_note(PARK_CNT_LK_FAILED);
    if (e->kind == PARK_UDP) {
      udp_ipc_t *ipc = (udp_ipc_t *)w->batch->rx_buffers[0];
      *ipc = *park_entry_ipc(e);
      uint8_t *req = w->batch->rx_buffers[0] + sizeof(udp_ipc_t);
      uint16_t len = e->udp_len;
      memcpy(req, park_entry_req(e), len);
      w->active_fd = e->fd;
      w->woken = true;
      w->lookup_woken = (e->lookup || e->cold) && !timed_out && !late;      /* (parked for a lookup and woken without its answer: parked again for it; 0.7: a cold name's walk is over: a name that no zone has is looked up as at the first run) */
      w->woken_deadline_ms = e->deadline_ms;
      w->not_ready = timed_out || late;
      w->expired = expired;
      w->lookup_failed = failed && lk;
      park_release(t, e);                                 /* (before the request runs: it may park again, and takes a free entry) */
      w->n_tx = 0;
      udp_one(w, ipc, req, len);
      if (w->n_tx > 0) {
        ipc_reply_flush(w->active_fd, w->batch->tx_iov, w->n_tx);
        w->n_tx = 0;
      }
      w->woken = false;
      w->lookup_woken = false;
      w->not_ready = false;
      w->expired = 0;
      w->lookup_failed = false;
    } else {
      uint32_t idx = e->ctx_idx, gen = e->ctx_gen;
      int fd = e->fd;
      const bool lookup_woken = e->lookup || e->cold;      /* (0.7: as the UDP side) */
      const bool lookup_failed = e->lookup && failed;
      park_release(t, e);
      tcp_stream_ctx_t *c = (g_tcp_pool && idx < MAX_TCP_CLIENTS) ? &g_tcp_pool[idx] : NULL;
      if (c && c->gen == gen && c->parked) {                /* (the connection is still the one that parked) */
        c->parked = false;
        c->not_ready_now = timed_out || late;
        c->expired = expired;
        c->lookup_failed = lookup_failed;
        c->lookup_respark = lookup_woken && !timed_out && !late;
        tcp_resume_start(kq, fd, c);
      }
    }
  }
}

/* udp-receive backend (B3 phase 2): one batch of the queries on UDP socket sock_idx (descriptor fd, receive only), given the udp_ipc_t header the router
 * used to build (udp_ipc_from_recv(): the client, the destination, sock_idx), and run through udp_one() exactly as a message of a router; the replies
 * go on reply_fd, the IPC pair to the router that sends this worker's replies (be_udp_reply_router()), which sends them on its descriptor of this
 * worker's socket of the same listen address.  A query that parks keeps the header (and so sock_idx) and reply_fd in its entry (park_udp()).
 * No allocation: the batch buffers of the worker.  Returns what recvmmsg() returned (<= 0: nothing read); *served: the queries run. */
static int udp_rx_batch(udp_pass_t *pass, int fd, int sock_idx, int reply_fd, int *served) {
  udp_batch_ctx_t *batch = pass->batch;
  const bool want_dst = g_be_udp_wild[sock_idx];       /* (only a wildcard socket was asked for the destination: udp_listen_socket()) */
  const router_src_t *const bound_src = &g_be_udp_src[sock_idx];
  *served = 0;
  for (int k = 0; k < UDP_BATCH_SIZE; k++) {
    udp_ipc_t *h = (udp_ipc_t *)batch->rx_buffers[k];
    struct msghdr *mh = &batch->urx_msgs[k].msg_hdr;
    batch->urx_iov[k].iov_base = batch->rx_buffers[k] + sizeof(udp_ipc_t);
    batch->urx_iov[k].iov_len = BUFFER_SIZE;            /* (as the router: a larger datagram comes cut, MSG_TRUNC, and is dropped) */
    mh->msg_iov = &batch->urx_iov[k];
    mh->msg_iovlen = 1;
    mh->msg_name = &h->client_addr;
    mh->msg_namelen = sizeof(h->client_addr);
    mh->msg_control = want_dst ? batch->urx_cbuf[k].buf : NULL;
    mh->msg_controllen = want_dst ? sizeof(batch->urx_cbuf[k].buf) : 0;
    mh->msg_flags = 0;
  }
  const int n_recv = recvmmsg(fd, batch->urx_msgs, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
  if (n_recv <= 0) return n_recv;                       /* EAGAIN (EV_CLEAR: the next datagram raises the event again) */
  pass->active_fd = reply_fd;
  pass->n_tx = 0;
  pass->woken = false;
  int n_served = 0;
  for (int p = 0; p < n_recv; p++) {
    udp_ipc_t *h = (udp_ipc_t *)batch->rx_buffers[p];
    const int rx = udp_ipc_from_recv(h, &batch->urx_msgs[p].msg_hdr, batch->urx_msgs[p].msg_len, sock_idx, want_dst, bound_src);
    if (rx != UDP_RX_OK) {
      ipcd_add(rx == UDP_RX_TRUNC ? IPCD_WURX_TRUNC : IPCD_WURX_SHORT, 1);
      continue;
    }
    udp_one(pass, h, batch->rx_buffers[p] + sizeof(udp_ipc_t), h->payload_len);
    n_served++;
  }
  atomic_fetch_add_explicit(&pass->ctx->query_count, (uint64_t)n_served, memory_order_relaxed);
  ipcd_wrecv_add(pass->worker_idx, (uint64_t)n_served);
  if (pass->n_tx > 0) {
    ipc_reply_flush(reply_fd, batch->tx_iov, pass->n_tx);
    pass->n_tx = 0;
  }
  *served = n_served;
  return n_recv;
}

/* 0.7: the full batches that a worker reads from one source (its UDP socket of an address, the queue of a router) before it looks at the rest of its work.
 * Without a limit a worker that got more queries than it can answer never came back short, so it never left the source: its TCP clients, its other
 * sources and its parked queries waited for as long as that lasted (measured: 8 s and more).  64 batches are 1024 queries, about 1 ms at the 0.9 M
 * queries/s a worker was measured to answer at most; the rest is read in the next turn, whose kevent() does not wait (udp_pass_t.rx_more). */
#define WORKER_RX_TURN_BATCHES 64
STATIC_TEST int g_worker_rx_turn = WORKER_RX_TURN_BATCHES;

/* The source s has had its batches of this turn and may hold more: it is read again in the next one (worker_admit_resume()).  Not a pause of the admission:
 * a source that was not paused does not become one, and the marks for the thieves stay as they are (busy) */
static void admit_src_turn_over(udp_pass_t *pass, admit_src_t *s) {
  if (!s->waiting) {
    s->waiting = true;
    pass->adm_nwait++;
  }
  s->cut_turn = pass->turn;
  pass->rx_more = true;
}

/* udp-receive backend: the queries of this worker's own socket sock_idx, batch after batch until one comes back short (or the turn's share is read:
 * g_worker_rx_turn).  A second full batch in one wake says the socket is behind (32 or more were queued): the worker is marked busy on that address
 * and the other workers may read it too (steal_owner_note()); a short batch clears the mark.  Returns the number of queries run (the tests). */
int worker_udp_rx(udp_pass_t *pass, int fd, int sock_idx, int reply_fd) {
  if (sock_idx < 0 || sock_idx >= g_be_udp_count || sock_idx >= MAX_BIND_ADDRS) return 0;
  int total = 0, full = 0;
  bool drained = false;
  admit_src_t *const s = &pass->adm_udp[sock_idx];
  const int f = be_udp_reply_router(pass->worker_idx, g_num_frontend_routers);
  steal_emptied_take(pass->worker_idx, sock_idx, s);    /* (the thieves read it while this worker was paused) */
  while (admit_src_take(pass, s, reply_fd, f, fd)) {    /* (0.7 reply admission: no batch while the replies wait for the router) */
    pass->rx_clock_ms = s->paused ? s->drained_ms : 0;  /* (0.7 #402: a resumed source's queries may be as old as its stale clock: park_left_ms(); */
    steal_clock_note(pass->worker_idx, sock_idx, pass->rx_clock_ms);   /*  for the thieves too, before the paused mark goes) */
    steal_paused_note(pass->worker_idx, sock_idx, 0);   /* (reading again: no longer paused) */
    int served;
    const int n_recv = udp_rx_batch(pass, fd, sock_idx, reply_fd, &served);
    if (n_recv > 0) total += served;
    if (n_recv <= 0 || udp_batch_drained(n_recv)) {     /* (as the router and the IPC read loop) */
      admit_src_drained(pass, s);
      drained = true;
      break;
    }
    (void)steal_owner_note(pass->worker_idx, sock_idx, ++full, false);
    if (full >= g_worker_rx_turn) {
      admit_src_turn_over(pass, s);
      return total;
    }
  }
  /* only a short batch clears the mark (docs/karidns.md "busy for that address until a read comes back short").  A loop ended by an admission pause
   * (the only other way to come here) leaves the socket unread with queries in it (it was readable, or left waiting by an earlier pause), so it marks the
   * socket busy, also when the pause came before a second full batch or before any read (re-audit R-I6), and paused with its stale clock (the
   * paused mark, before the busy one: a thief that sees the busy bit through g_steal_nbusy sees it too): only a worker of another router may read
   * it then, within its own reply budget (steal_pick(), worker_udp_steal()).  The marks stay until this worker, open again, reads the socket. */
  if (drained) {
    steal_clock_note(pass->worker_idx, sock_idx, 0);
    (void)steal_owner_note(pass->worker_idx, sock_idx, 0, true);
  } else {
    steal_paused_note(pass->worker_idx, sock_idx, s->drained_ms ? s->drained_ms : pass->adm_now);
    (void)steal_owner_note(pass->worker_idx, sock_idx, 2, false);
  }
  return total;
}

/* ---- 0.7 work stealing (dns_server_internal.h; planning: planing_0.7.x_worker_steal.md) ----
 * One slot per worker.  busy: the owner's addresses that are behind (one writer, the owner; MAX_BIND_ADDRS = 64 bits); paused: those of them that
 * the owner's reply admission left unread (its router is behind: read only by thieves of another router, steal_pick()).  stolen: written by the worker
 * itself.  cold: the worker sleeps in kevent() without a timeout; a waker takes it with an exchange, so one worker is woken once.  kq1: the worker's
 * kqueue + 1 (0: none), for the EVFILT_USER wake-up.  These are the worker's own (and on the line the thieves read for busy); lent, added to by the
 * thieves once per stolen batch, has a line of its own.
 * g_steal_nbusy counts the busy workers (changed only when a worker's busy goes 0 <-> non-0): the load an idle worker pays.  g_steal_ncold counts the
 * cold flags that are set (changed with each flag, by the exchange that changed it), so a waker reads the slots only when someone sleeps.
 * Lost wake-up: the thief sets cold, adds itself to g_steal_ncold and then loads g_steal_nbusy; the owner changes g_steal_nbusy and then loads
 * g_steal_ncold and the flags (all seq_cst): one of the two sees the other.  An EVFILT_USER trigger stays pending until the kevent() that reads it. */
_Static_assert(MAX_BIND_ADDRS <= 64, "one busy bit per listen address");
typedef struct {
  alignas(64) _Atomic uint64_t busy;
  _Atomic uint64_t paused;                       /* the busy addresses the owner left unread because its replies wait for its router (one writer, the
                                                  * owner; read with busy): steal_paused_note() */
  _Atomic uint64_t stolen;
  _Atomic int kq1;
  _Atomic bool cold;
  alignas(64) _Atomic uint64_t lent;
  _Atomic uint32_t read_ms[MAX_BIND_ADDRS];      /* when a thief last read this worker's socket a, whatever it got (0: never): written by the thieves, in
                                                  * every mode; steal_pick() reads the address left unread longest */
  _Atomic uint32_t emptied_ms[MAX_BIND_ADDRS];   /* (reply admission on) when a thief last read this worker's socket a empty: written by the thieves (a
                                                  * stale read of a paused socket claims it by a compare-exchange, worker_udp_steal()), read by
                                                  * steal_emptied_take() for the owner's pause */
  _Atomic uint32_t paused_from[MAX_BIND_ADDRS];  /* the owner's stale clock of its paused socket a (admit_src_t.drained_ms at the pause; 0: not paused):
                                                  * written by the owner, read by the thieves (worker_udp_steal()) */
  _Atomic uint32_t clock_ms[MAX_BIND_ADDRS];     /* 0.7 #402: the owner's stale clock of socket a while it reads the backlog a pause left (admit_src_t.paused:
                                                  * from the resume to a short read; 0: none), when the paused mark is cleared already: a thief that reads the
                                                  * socket meanwhile reads queries that old (measured: up to 430 ms), and its parks count it (park_left_ms()) */
} steal_slot_t;
static steal_slot_t g_steal[KARIDNS_WORKER_THREADS_MAX];
static _Atomic int g_steal_nbusy;
static _Atomic int g_steal_ncold;
STATIC_TEST int g_steal_workers;          /* the workers that may steal (0: off); set before they start */

void steal_setup(int workers) {
  g_steal_workers = g_be_udp_count > 0 && workers >= 2 ? (workers < KARIDNS_WORKER_THREADS_MAX ? workers : KARIDNS_WORKER_THREADS_MAX) : 0;
}

bool steal_on(void) { return g_steal_workers >= 2; }

void steal_register(int w, int kq) {
  if (w >= 0 && w < g_steal_workers) atomic_store_explicit(&g_steal[w].kq1, kq >= 0 ? kq + 1 : 0, memory_order_release);
}

#ifdef KARIDNS_UNIT_TEST
/* (unit tests only, since 0.7: a worker that leaves its loop no longer clears its marks, steal_owner_orphan()) The busy, paused and clock marks of
 * worker w cleared, and g_steal_nbusy with them.  read_ms and emptied_ms stay: an old read_ms only makes that address go first, and an emptied_ms
 * older than a pause's start is not taken (steal_emptied_take()); a paused_from without its paused bit is not read */
void steal_owner_reset(int w) {
  if (w < 0 || w >= g_steal_workers) return;
  if (atomic_load_explicit(&g_steal[w].paused, memory_order_relaxed) != 0) atomic_store_explicit(&g_steal[w].paused, 0, memory_order_relaxed);
  for (int a = 0; a < MAX_BIND_ADDRS; a++)
    if (atomic_load_explicit(&g_steal[w].clock_ms[a], memory_order_relaxed) != 0) atomic_store_explicit(&g_steal[w].clock_ms[a], 0, memory_order_relaxed);
  if (atomic_exchange_explicit(&g_steal[w].busy, 0, memory_order_relaxed) != 0) atomic_fetch_sub_explicit(&g_steal_nbusy, 1, memory_order_seq_cst);
}
#endif

/* A worker that gave up its kqueue (worker_kq_recover()) leaves its loop with its UDP sockets open: the kernel goes on giving them its share of the
 * clients (SO_REUSEPORT_LB), so every address of it is marked busy and not paused, for good, and the other workers read them (steal_pick(),
 * worker_udp_steal(): a thief reads with the descriptor it holds already and needs nothing of the owner).  Nothing clears the marks: only the owner
 * does (a short read), and it is gone.  So g_steal_nbusy stays above 0 and the other workers look every
 * STEAL_POLL_US instead of sleeping: the cost of a degraded server, which the log says.  Its stale clocks are cleared (nobody resumes a pause), and its
 * cold flag (it never sleeps again: a wake-up must not go to it).  Returns the addresses marked */
static bool steal_uncold(steal_slot_t *s);
static int steal_wake_one(int from);
int steal_owner_orphan(int w) {
  if (w < 0 || w >= g_steal_workers) return 0;
  const int n = g_be_udp_count < MAX_BIND_ADDRS ? g_be_udp_count : MAX_BIND_ADDRS;
  if (n <= 0) return 0;
  steal_slot_t *s = &g_steal[w];
  (void)steal_uncold(s);
  for (int a = 0; a < n; a++) {
    steal_paused_note(w, a, 0);
    steal_clock_note(w, a, 0);
  }
  const uint64_t all = n >= 64 ? ~0ull : (1ull << n) - 1, cur = atomic_load_explicit(&s->busy, memory_order_relaxed);
  if ((cur & all) != all) atomic_store_explicit(&s->busy, cur | all, memory_order_relaxed);
  if (cur == 0) {
    atomic_fetch_add_explicit(&g_steal_nbusy, 1, memory_order_seq_cst);   /* (a release, as steal_owner_note()) */
    (void)steal_wake_one(w);
  }
  return n;
}

/* The owner w marks its socket a paused, with its stale clock from (!= 0), or clears the mark (0): before the busy mark of the pause, and after each
 * batch the admission lets it read.  Relaxed, like busy: advisory (a thief that reads a stale value takes, or leaves, one batch); a store only on a
 * change (the line is the owner's, the thieves read it) */
void steal_paused_note(int w, int a, uint32_t from) {
  if (w < 0 || w >= g_steal_workers || a < 0 || a >= MAX_BIND_ADDRS) return;
  steal_slot_t *s = &g_steal[w];
  const uint64_t bit = 1ull << a, cur = atomic_load_explicit(&s->paused, memory_order_relaxed);
  if (from == 0) {
    if (!(cur & bit)) return;
    atomic_store_explicit(&s->paused, cur & ~bit, memory_order_relaxed);
    atomic_store_explicit(&s->paused_from[a], 0, memory_order_relaxed);
    return;
  }
  if (atomic_load_explicit(&s->paused_from[a], memory_order_relaxed) != from) atomic_store_explicit(&s->paused_from[a], from, memory_order_relaxed);
  if (!(cur & bit)) atomic_store_explicit(&s->paused, cur | bit, memory_order_relaxed);
}

/* 0.7 #402: the owner w publishes the stale clock c of its socket a for the batch it reads now (pass->rx_clock_ms; 0: a fresh source, or read
 * short).  Relaxed and advisory, as the marks; a store only on a change */
void steal_clock_note(int w, int a, uint32_t c) {
  if (w < 0 || w >= g_steal_workers || a < 0 || a >= MAX_BIND_ADDRS) return;
  if (atomic_load_explicit(&g_steal[w].clock_ms[a], memory_order_relaxed) != c) atomic_store_explicit(&g_steal[w].clock_ms[a], c, memory_order_relaxed);
}

#ifdef KARIDNS_UNIT_TEST
uint32_t steal_clock_get(int w, int a) {
  return atomic_load_explicit(&g_steal[w].clock_ms[a], memory_order_relaxed);
}

uint64_t steal_paused_mask(int w, int a, uint32_t *from) {
  *from = atomic_load_explicit(&g_steal[w].paused_from[a], memory_order_relaxed);
  return atomic_load_explicit(&g_steal[w].paused, memory_order_relaxed);
}
#endif

/* The owner before its batches of socket a: while it was paused its mark stayed and the thieves read the socket; their last empty read is as good
 * as its own (admit_src_take() drops a paused source's queries only when nobody read it empty for QUERY_ADMIT_MS: queries that the thieves kept
 * fresh are not stale) */
void steal_emptied_take(int w, int a, admit_src_t *s) {
  if (!g_reply_admit || !s->paused || w < 0 || w >= g_steal_workers || a < 0 || a >= MAX_BIND_ADDRS) return;
  const uint32_t e = atomic_load_explicit(&g_steal[w].emptied_ms[a], memory_order_relaxed);
  if (e != 0 && (int32_t)(e - s->drained_ms) > 0) s->drained_ms = e;
}

/* The cold flag of slot s is cleared if it was set (and the count follows): true when this call cleared it */
static bool steal_uncold(steal_slot_t *s) {
  if (!atomic_load_explicit(&s->cold, memory_order_seq_cst) || !atomic_exchange_explicit(&s->cold, false, memory_order_seq_cst)) return false;
  atomic_fetch_sub_explicit(&g_steal_ncold, 1, memory_order_seq_cst);
  return true;
}

/* One sleeping worker other than `from` is woken (the first after it, round the workers): 1, or 0 when none sleeps (one load when nobody does) */
static int steal_wake_one(int from) {
  if (atomic_load_explicit(&g_steal_ncold, memory_order_seq_cst) <= 0) return 0;
  for (int k = 1; k < g_steal_workers; k++) {
    steal_slot_t *s = &g_steal[(from + k) % g_steal_workers];
    if (!steal_uncold(s)) continue;
    const int kq = atomic_load_explicit(&s->kq1, memory_order_acquire) - 1;
#ifdef __FreeBSD__
    if (kq >= 0) {
      struct kevent t;
      EV_SET(&t, STEAL_WAKE_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
      (void)kevent(kq, &t, 1, NULL, 0, NULL);
    }
#else
    (void)kq;
#endif
    return 1;
  }
  return 0;
}

int steal_owner_note(int w, int a, int full_batches, bool drained) {
  if (w < 0 || w >= g_steal_workers || a < 0 || a >= MAX_BIND_ADDRS) return 0;
  steal_slot_t *s = &g_steal[w];
  const uint64_t bit = 1ull << a, cur = atomic_load_explicit(&s->busy, memory_order_relaxed);
  if (drained) {
    if (!(cur & bit)) return 0;
    atomic_store_explicit(&s->busy, cur & ~bit, memory_order_relaxed);
    if ((cur & ~bit) == 0) atomic_fetch_sub_explicit(&g_steal_nbusy, 1, memory_order_seq_cst);
    return 0;
  }
  if (full_batches < 2 || (cur & bit)) return 0;
  atomic_store_explicit(&s->busy, cur | bit, memory_order_relaxed);
  if (cur != 0) return 0;
  atomic_fetch_add_explicit(&g_steal_nbusy, 1, memory_order_seq_cst);   /* (a release: a thief that sees the count sees the bit) */
  return steal_wake_one(w);
}

/* Of victim v's addresses b (set bits), the one that the thieves read longest ago (any read: full, short or empty), so that neither an empty address
 * nor a flooded one that never reads empty holds every thief while another (IPv6 beside IPv4) is left unread until its queries are stale.  An
 * address that no thief read yet (read_ms 0; admit_now_ms() is never 0) goes first; equal times: the lowest address.  The times are compared modulo
 * 2^32, as elsewhere (int32_t difference) */
static int steal_pick_addr(int v, uint64_t b) {
  int best = __builtin_ctzll(b);
  uint32_t best_ms = atomic_load_explicit(&g_steal[v].read_ms[best], memory_order_relaxed);
  for (b &= b - 1; b && best_ms != 0; b &= b - 1) {      /* (only the set bits: 1 to 3 as a rule) */
    const int a = __builtin_ctzll(b);
    const uint32_t e = atomic_load_explicit(&g_steal[v].read_ms[a], memory_order_relaxed);
    if (e == 0 || (int32_t)(e - best_ms) < 0) {
      best = a;
      best_ms = e;
    }
  }
  return best;
}

/* The victim is the next worker (round the workers) with a busy address that is not paused (steal_pick_addr()).  Only when there is none, a paused
 * one, and only of a worker whose replies go to another router than the thief's: a socket is paused because its owner's router is behind, and a
 * thief of the same router would only add to that router's queue (measured 2026-12-04, planning/results/2026-12-04_pr402_load (c): with every pause
 * open to every thief, the thieves pulled the paused sockets' backlog into their own queues at CPU speed and most answers left after the client's
 * 1 s).  Whether the thief's own queue has room for it is worker_udp_steal()'s (the thief's reply budget).  -1: nothing busy; STEAL_PICK_PAUSED:
 * busy sockets, all paused and of the thief's own router (one router, or the other router's sockets not paused): nothing this thief may read, and
 * no wake-up says when that changes (an owner that reads again clears its paused mark, and reading on it sets nothing new), so the thief looks again
 * at the admission's pace, not every STEAL_POLL_US (steal_thief_step()): polling would take CPU from the router that is behind */
int steal_pick(int self, int *addr) {
  if (self < 0 || self >= g_steal_workers || atomic_load_explicit(&g_steal_nbusy, memory_order_acquire) <= 0) return -1;
  const int rs = be_udp_reply_router(self, g_num_frontend_routers);
  int pv = -1;
  bool any = false;
  uint64_t pb = 0;
  for (int k = 1; k < g_steal_workers; k++) {
    const int v = (self + k) % g_steal_workers;          /* (from the next one: thieves start on different victims) */
    const uint64_t b = atomic_load_explicit(&g_steal[v].busy, memory_order_relaxed);
    if (!b) continue;
    any = true;
    const uint64_t p = b & atomic_load_explicit(&g_steal[v].paused, memory_order_relaxed);
    if (b & ~p) {
      *addr = steal_pick_addr(v, b & ~p);
      return v;
    }
    if (pv < 0 && be_udp_reply_router(v, g_num_frontend_routers) != rs) {
      pv = v;
      pb = p;
    }
  }
  if (pv < 0) return any ? STEAL_PICK_PAUSED : -1;
  *addr = steal_pick_addr(pv, pb);
  return pv;
}

bool steal_may_sleep(int self) {
  if (self < 0 || self >= g_steal_workers) return true;
  steal_slot_t *s = &g_steal[self];
  if (!atomic_exchange_explicit(&s->cold, true, memory_order_seq_cst)) atomic_fetch_add_explicit(&g_steal_ncold, 1, memory_order_seq_cst);
  if (atomic_load_explicit(&g_steal_nbusy, memory_order_seq_cst) <= 0) return true;
  /* a worker became busy meanwhile: stay awake, unless a waker took the mark already (its trigger is pending: the kevent() returns at once) */
  return !steal_uncold(s);
}

void steal_awake(int self) {
  if (self >= 0 && self < g_steal_workers) (void)steal_uncold(&g_steal[self]);
}

int steal_thief_step(steal_thief_t *t, int self, int got) {
  if (got < 0) return STEAL_ADMIT;                       /* (STEAL_ADMIT_CLOSED: nothing it may read now; the linger is left as it was) */
  if (got >= UDP_BATCH_SIZE) {                           /* (a full batch: more is probably there, and one more sleeping worker may help) */
    t->linger = STEAL_LINGER_POLLS;
    (void)steal_wake_one(self);
    return STEAL_NOW;
  }
  if (atomic_load_explicit(&g_steal_nbusy, memory_order_relaxed) > 0) {
    t->linger = STEAL_LINGER_POLLS;
    return STEAL_WARM;
  }
  if (t->linger > 0) {
    t->linger--;
    return STEAL_WARM;
  }
  return STEAL_BLOCK;
}

/* May a thief whose replies go on fd (router f's queue of worker w) take one batch of a paused worker's socket (depth-bounded admission)?  Its own queue
 * with one more batch must wait at most STEAL_PAUSED_BUDGET_MS at the rate its router takes it; with the rate not known yet, only an empty queue.  A
 * pause says the owner's router is behind, so the queries of such a socket are old already: their answers have to leave at once.  (Measured in place
 * of a gate "the thief's queue is empty and it was not paused itself within 1 s": in time 931-946 k against 836-844 k of 1.2 M under a starved
 * router, late answers 0.9-1.9 k against 1.3-1.4 k; planning/results/2026-12-04_pr402_load (g).)  reply_admit() ran just before: the rate is this
 * check's */
#define STEAL_PAUSED_BUDGET_MS 50
#ifdef KARIDNS_UNIT_TEST
void (*g_test_steal_stale_hook)(int self);   /* (unit tests only: called by a thief between its stale decision and the read, worker_udp_steal()) */
#endif
static bool steal_paused_budget(int fd, int f, int w, uint32_t owed) {   /* (owed: the thief's parked UDP queries, as reply_admit()) */
  reply_age_t *a = fd >= 0 ? reply_age_of(fd) : NULL;
  if (!a || f < 0 || f >= KARIDNS_ROUTER_THREADS_MAX || w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return false;
  const uint32_t depth = reply_seq_depth(a, (uint32_t)atomic_load_explicit(&g_replyseen->seq[f][w], memory_order_relaxed)) + owed;
  if (a->rate == 0) return depth == 0;
  return ((uint64_t)depth + UDP_BATCH_SIZE) * 1000u <= (uint64_t)STEAL_PAUSED_BUDGET_MS * a->rate;
}

int worker_udp_steal(udp_pass_t *pass, int victim, int a, int reply_fd) {
  const int self = pass->worker_idx;
  if (victim < 0 || victim >= g_steal_workers || victim == self || self < 0 || self >= g_steal_workers || a < 0 || a >= g_be_udp_count ||
      a >= MAX_BIND_ADDRS || g_be_udp_fds[victim][a] < 0)
    return 0;
  const int f = be_udp_reply_router(self, g_num_frontend_routers);
  const bool paused = (atomic_load_explicit(&g_steal[victim].paused, memory_order_relaxed) & (1ull << a)) != 0;
  if (paused && be_udp_reply_router(victim, g_num_frontend_routers) == f) return 0;   /* (steal_pick() offers none: a stale pick) */
  if (!reply_admit(pass, reply_fd, f)) return STEAL_ADMIT_CLOSED;   /* (0.7: this worker's replies wait for its router) */
  const uint32_t t = g_reply_admit && pass->adm_now ? pass->adm_now : admit_now_ms();   /* (admission on: reply_admit() read the clock just now) */
  _Atomic uint32_t *const r = &g_steal[victim].read_ms[a];
  pass->rx_clock_ms = 0;                                 /* (0.7 #402: a paused owner's socket: its stale clock, below) */
  if (paused) {
    /* A paused owner's socket: only within this thief's reply budget (steal_paused_budget(); without it this thief cannot help and waits at the
     * admission's pace, STEAL_ADMIT_CLOSED), and what waited in it unread for QUERY_ADMIT_MS by the owner's stale clock (or since a thief last read
     * it empty) is read empty without an answer, as the owner would on resume (admit_src_take()); the owner takes the empty read as its own
     * (steal_emptied_take()) */
    if (!steal_paused_budget(reply_fd, f, self, pass->park ? pass->park->nudp : 0)) return STEAL_ADMIT_CLOSED;
    const uint32_t pf = atomic_load_explicit(&g_steal[victim].paused_from[a], memory_order_relaxed);
    uint32_t e = atomic_load_explicit(&g_steal[victim].emptied_ms[a], memory_order_relaxed), from = pf;
    if (from != 0 && e != 0 && (int32_t)(e - from) > 0) from = e;
    if (from != 0 && (int32_t)(t - from) >= QUERY_ADMIT_MS) {
#ifdef KARIDNS_UNIT_TEST
      if (g_test_steal_stale_hook) g_test_steal_stale_hook(self);
#endif
      /* The marks are the owner's and change under the thief: looked at again just before the read, and the read claimed by moving emptied_ms from
       * the value the decision saw to now.  An owner that resumed meanwhile (its read clears the paused mark and the clock first,
       * steal_paused_note()) or another thief that read the socket empty since keeps this thief from dropping the queries they are answering or
       * that came after: one thief drops one stale backlog.  (Advisory, as the marks: what is left is the moment between this look and the
       * recv() calls, against the whole steal round before.) */
      if (!(atomic_load_explicit(&g_steal[victim].paused, memory_order_relaxed) & (1ull << a)) ||
          atomic_load_explicit(&g_steal[victim].paused_from[a], memory_order_relaxed) != pf ||
          !atomic_compare_exchange_strong_explicit(&g_steal[victim].emptied_ms[a], &e, t, memory_order_relaxed, memory_order_relaxed))
        return 0;
      admit_stale_read(pass, g_be_udp_fds[victim][a]);
      if (atomic_load_explicit(r, memory_order_relaxed) != t) atomic_store_explicit(r, t, memory_order_relaxed);
      return 0;
    }
    pass->rx_clock_ms = from;                            /* (what it holds waited unread since the owner's stale clock, or a thief's later empty read, at most) */
  } else {
    /* (an owner that resumed reads the backlog of its pause: its clock, or a thief's later empty read) */
    const uint32_t c = atomic_load_explicit(&g_steal[victim].clock_ms[a], memory_order_relaxed);
    if (c != 0) {
      const uint32_t e = atomic_load_explicit(&g_steal[victim].emptied_ms[a], memory_order_relaxed);
      pass->rx_clock_ms = e != 0 && (int32_t)(e - c) > 0 ? e : c;
    }
  }
  int served;
  const int n_recv = udp_rx_batch(pass, g_be_udp_fds[victim][a], a, reply_fd, &served);
  if (atomic_load_explicit(r, memory_order_relaxed) != t) atomic_store_explicit(r, t, memory_order_relaxed);   /* (steal_pick() rotates over the addresses by it; a store per ms at most: thieves share the line) */
  if (g_reply_admit && (n_recv <= 0 || udp_batch_drained(n_recv))) {    /* (read empty: the owner, paused, need not drop what comes after) */
    _Atomic uint32_t *const e = &g_steal[victim].emptied_ms[a];
    if (atomic_load_explicit(e, memory_order_relaxed) != t) atomic_store_explicit(e, t, memory_order_relaxed);
  }
  if (served > 0) {
    steal_slot_t *me = &g_steal[self];
    atomic_store_explicit(&me->stolen, atomic_load_explicit(&me->stolen, memory_order_relaxed) + (uint64_t)served, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_steal[victim].lent, (uint64_t)served, memory_order_relaxed);
  }
  return n_recv > 0 ? n_recv : 0;
}

uint64_t steal_stolen(int w) {
  return w >= 0 && w < KARIDNS_WORKER_THREADS_MAX ? atomic_load_explicit(&g_steal[w].stolen, memory_order_relaxed) : 0;
}

uint64_t steal_lent(int w) {
  return w >= 0 && w < KARIDNS_WORKER_THREADS_MAX ? atomic_load_explicit(&g_steal[w].lent, memory_order_relaxed) : 0;
}

/* udp-receive frontend: the queries a router sent on this worker's queue active_fd (its end of the pair), batch after batch until one comes back
 * short; the replies go back on the same pair.  0.7 reply admission: no batch while the replies of that pair wait for the router (admit_src_take()) */
STATIC_TEST void worker_ipc_rx(udp_pass_t *pass, int active_fd) {
  udp_batch_ctx_t *batch = pass->batch;
  const int w = pass->worker_idx;
  int f = -1;
  for (int r = 0; r < g_num_frontend_routers && r < KARIDNS_ROUTER_THREADS_MAX && w >= 0 && w < KARIDNS_WORKER_THREADS_MAX; r++)
    if (g_ipc_fds[r][w][1] == active_fd) f = r;
  admit_src_t *const s = f >= 0 ? &pass->adm_ipc[f] : NULL;
  int full = 0;
  while (!s || admit_src_take(pass, s, active_fd, f, active_fd)) {
    for (int k = 0; k < UDP_BATCH_SIZE; k++) {
      batch->rx_iov[k].iov_len = sizeof(batch->rx_buffers[k]);
    }
    int n_recv = recvmmsg(active_fd, batch->rx_msgs, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
    if (n_recv <= 0) {
      if (n_recv == 0) {
        atomic_store(&g_frontend_alive, false);
      } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        atomic_store(&g_frontend_alive, false);
      }
      if (s) admit_src_drained(pass, s);
      break;
    }

    pass->active_fd = active_fd;
    pass->n_tx = 0;
    pass->woken = false;
    pass->rx_clock_ms = s && s->paused ? s->drained_ms : 0;   /* (0.7 #402: as worker_udp_rx()) */
    int n_served = 0;                  /* (the messages that were run: not the ones dropped below) */
    for (int p = 0; p < n_recv; p++) {
      ssize_t received = (ssize_t)batch->rx_msgs[p].msg_len;
      if (received < (ssize_t)sizeof(udp_ipc_t)) {
        ipcd_add(IPCD_WRX_SHORT, 1);
        continue;
      }

      udp_ipc_t *ipc_msg = (udp_ipc_t *)batch->rx_buffers[p];
      if (ipc_msg->payload_len > received - (ssize_t)sizeof(udp_ipc_t) ||
          ipc_msg->payload_len < DNS_HEADER_SIZE) {
        ipcd_add(IPCD_WRX_BADLEN, 1);
        continue;
      }
      udp_one(pass, ipc_msg, batch->rx_buffers[p] + sizeof(udp_ipc_t), ipc_msg->payload_len);
      n_served++;
    }
    atomic_fetch_add_explicit(&pass->ctx->query_count, (uint64_t)n_served, memory_order_relaxed);
    if (pass->n_tx > 0) {
      ipc_reply_flush(active_fd, batch->tx_iov, pass->n_tx);
      pass->n_tx = 0;
    }
    if (udp_batch_drained(n_recv)) {
      if (s) admit_src_drained(pass, s);
      break;   // the queue was emptied by this batch (EV_CLEAR: a message that comes later raises the event again), as in the router
    }
    if (s && ++full >= g_worker_rx_turn) {       /* (0.7: as worker_udp_rx()) */
      admit_src_turn_over(pass, s);
      break;
    }
  }
}

/* 0.7 reply admission: the sources the admission left waiting are read again (the worker's loop calls this after each kevent() while some wait;
 * each one looks at the age of its replies again first), and those that had their batches of an earlier turn (admit_src_turn_over(); not of this one: its
 * event was served in it already).  Returns the queries of its own UDP sockets that were run */
STATIC_TEST int worker_admit_resume(udp_pass_t *pass, int be_reply_fd) {
  const int w = pass->worker_idx;
  int own = 0;
  if (w < 0 || w >= KARIDNS_WORKER_THREADS_MAX) return 0;
  for (int a = 0; a < g_be_udp_count && a < MAX_BIND_ADDRS && pass->adm_nwait > 0; a++)
    if (pass->adm_udp[a].waiting && pass->adm_udp[a].cut_turn != pass->turn) own += worker_udp_rx(pass, g_be_udp_fds[w][a], a, be_reply_fd);
  for (int f = 0; f < g_num_frontend_routers && f < KARIDNS_ROUTER_THREADS_MAX && pass->adm_nwait > 0; f++)
    if (pass->adm_ipc[f].waiting && pass->adm_ipc[f].cut_turn != pass->turn) worker_ipc_rx(pass, g_ipc_fds[f][w][1]);
  return own;
}

#ifdef KARIDNS_TEST_EVICT
/* TEST ONLY (dns_kq_retry.h): the switches of the worker, router and control loops, read by setup_ipc_tables() */
STATIC_TEST test_kq_fail_t g_test_kq_fail_worker = { -1, 0, 0 }, g_test_kq_fail_router = { -1, 0, 0 }, g_test_kq_fail_ctrl = { -1, 0, 0 };
#endif

/* ---- 0.7: a loop whose kevent() wait fails (a worker, the control thread, a Frontend router) ----
 * Before, a kevent() error other than EINTR ended the loop without a word.  A worker's UDP sockets then stayed open in their SO_REUSEPORT_LB groups,
 * and the kernel went on giving them the worker's share of the clients, which nobody read until a restart (its TCP listeners the same); the control
 * thread stopped answering karictl, the signals and its timer; a router returned and its process ended with status 0, which ended the server with no
 * reason given.  Now each logs the error (kq_fail_wait(): LOG_CRIT, errno, at most once a second) and, after a back-off (KQ_BACKOFF_MS, doubled per
 * failure in a row, at most KQ_BACKOFF_MAX_MS), makes a new kqueue that watches all it watched (worker_kq_rebuild(), control_kq_rebuild(),
 * router_kq_rebuild()), publishes it to whoever triggers events on it, and then closes the old one (not on EBADF: that number may be another
 * descriptor now, kq_swap()).  A read event added on a descriptor that holds data fires at once: what came meanwhile is not left waiting for the next
 * datagram.  After KQ_TRIES failures in a row (no wait that worked in between): a worker gives up when other workers can read its sockets (below), a
 * router ends with status 1 after a LOG_CRIT line (the Manager names it and the status), and the control thread and a worker that nobody can stand in
 * for keep trying, every KQ_BACKOFF_MAX_MS.  The Manager does not restart a Backend (the end of any child ends the server).
 * Capsicum: kqueue(2) and kevent(2) are allowed in capability mode and every descriptor watched has CAP_EVENT (the worker's UDP sockets, the IPC ends,
 * the TCP listeners and connections, the control socket and connections: dns_priv_sandbox.c and the rights set where they are made); EVFILT_PROC,
 * EVFILT_SIGNAL, EVFILT_USER and EVFILT_TIMER need no right (checked on FreeBSD 15.1 in capability mode).  Nothing is opened but the kqueue.  The
 * log line, the back-off, the swap and the test switches are shared with the ingest thread (dns_kq_retry.h). */
/* 0.7: a worker gives up only when other workers can read its sockets: with work stealing on, its addresses are marked busy for good and the
 * others read them (steal_owner_orphan()); it closes its TCP listeners (the kernel then gives new connections to the other workers' listeners) and
 * its connections, and leaves.  Without work stealing (one worker, or udp-receive frontend, where the routers hand it queries) nobody could read
 * them: it keeps trying. */
typedef struct {         /* what a worker watches on its kqueue, besides its TCP connections (t_tcp_own) */
  int w;
  bool park_on, steal_active;
  pid_t parent_pid;
  int ntcp;
  int tcp_lfd[MAX_BIND_ADDRS];                 /* its TCP listeners */
} worker_watch_t;

/* A new kqueue that watches what the worker's start registered (its UDP sockets, its IPC ends, its TCP listeners, the wake-ups, the parent) and its
 * open TCP connections: each with its read event and its timer (1 ms for one that was due to be run again, else its idle deadline: RFC 7766
 * section 6.2.3 as before; a parked one's timer is skipped as before).  A read event added on a socket that holds data fires at once, so nothing
 * that came meanwhile waits for the next datagram.  A connection that cannot be watched is closed.  -1 (errno): none */
static int worker_kq_rebuild(const worker_watch_t *ww) {
#ifdef KARIDNS_TEST_EVICT
  static _Thread_local bool nokq_used;
  const int kq = test_kq_nokq_now(&g_test_kq_fail_worker, ww->w, &nokq_used) ? -1 : kqueue();
#else
  const int kq = kqueue();
#endif
  if (kq < 0) return -1;
  struct kevent ev;
  int err = 0;
  for (int a = 0; a < g_be_udp_count && a < MAX_BIND_ADDRS && !err; a++) {
    EV_SET(&ev, g_be_udp_fds[ww->w][a], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)(WORKER_UDP_UDATA + a));
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  for (int f = 0; f < g_num_frontend_routers && f < KARIDNS_ROUTER_THREADS_MAX && !err; f++) {
    EV_SET(&ev, g_ipc_fds[f][ww->w][1], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)1);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  for (int i = 0; i < ww->ntcp && !err; i++) {
    EV_SET(&ev, ww->tcp_lfd[i], EVFILT_READ, EV_ADD, 0, 0, (void *)2);   /* (enabled: a listener paused after EMFILE simply comes back) */
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  if (ww->park_on && !err) {
    EV_SET(&ev, PARK_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  if (ww->steal_active && !err) {
    EV_SET(&ev, STEAL_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  if (err) {
    close(kq);
    errno = err;
    return -1;
  }
  EV_SET(&ev, ww->parent_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)(uintptr_t)1001);
  (void)kevent(kq, &ev, 1, NULL, 0, NULL);      /* (as at the start: the loop also looks at getppid() before it serves) */
  const int64_t now = dns_mono_ms();
  for (size_t k = 0; g_tcp_pool && k < sizeof(t_tcp_own) / sizeof(t_tcp_own[0]); k++) {
    for (uint64_t b = t_tcp_own[k]; b; b &= b - 1) {   /* (a copy: tcp_client_close() clears the bit) */
      tcp_stream_ctx_t *c = &g_tcp_pool[k * 64 + (size_t)__builtin_ctzll(b)];
      tcp_client_watch(kq, c, now);
    }
  }
  return kq;
}

static int worker_tcp_open(void) {
  int n = 0;
  for (size_t k = 0; k < sizeof(t_tcp_own) / sizeof(t_tcp_own[0]); k++) n += __builtin_popcountll(t_tcp_own[k]);
  return n;
}

/* The worker's kevent() wait on *kq failed (errno, not EINTR); *fails counts the failures in a row.  Logged, a back-off, and a new kqueue in place
 * of *kq: true, the loop goes on (also when no new one could be made: the next wait fails again and counts).  false: give up (KQ_TRIES failures,
 * and the other workers can read this one's sockets) */
static bool worker_kq_recover(const worker_watch_t *ww, int *kq, int *fails) {
  static _Thread_local kq_rl_t rl;
  const int err = errno;
  if (++*fails > KQ_TRIES && ww->steal_active) {
    if (err == EBADF) *kq = -1;                   /* (not closed at the exit: kq_swap()) */
    return false;
  }
  char who[48];
  snprintf(who, sizeof(who), "[Backend] worker %d", ww->w);
  kq_fail_wait(&rl, who, "its sockets", err, *fails, *fails > KQ_TRIES ? "; no other worker can read its sockets, so it keeps trying" : "");
  const int nkq = worker_kq_rebuild(ww);
  if (nkq < 0) {
    kq_rebuild_failed(&rl, who);
    return true;
  }
  tcp_rest_register(ww->w, nkq);
  if (ww->park_on) park_register_worker(ww->w, nkq);   /* (the wake-ups go to the new one before the old one is closed) */
  if (ww->steal_active) steal_register(ww->w, nkq);
  /* a wake-up that went to the old kqueue between the failed wait and the lines above (park_wake_flush(), steal_wake_one()) is made again on the new
   * one: parked queries are not left to their deadline (park_service() runs at the end of every turn that has events) */
  struct kevent t[2];
  int nt = 0;
  if (ww->park_on) EV_SET(&t[nt++], PARK_WAKE_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  if (ww->steal_active) EV_SET(&t[nt++], STEAL_WAKE_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  if (nt) (void)kevent(nkq, t, nt, NULL, 0, NULL);
  kq_swap(kq, nkq, err);
  syslog(LOG_WARNING, "[Backend] worker %d: watching its sockets on a new kqueue (%d UDP socket(s), %d TCP listener(s), %d TCP connection(s))", ww->w,
         g_be_udp_count, ww->ntcp, worker_tcp_open());
  return true;
}

/* At a worker's give-up (worker_kq_recover()): its TCP connections are closed (nobody would read them; the clients connect again, to another worker) */
static void worker_tcp_close_all(int kq) {
  for (size_t k = 0; g_tcp_pool && k < sizeof(t_tcp_own) / sizeof(t_tcp_own[0]); k++)
    for (uint64_t b = t_tcp_own[k]; b; b &= b - 1) {
      tcp_stream_ctx_t *c = &g_tcp_pool[k * 64 + (size_t)__builtin_ctzll(b)];
      tcp_client_close(kq, c->fd, c, NULL, 0, 0);
    }
}


void *worker_thread_func(void *arg) {
  worker_ctx_t *ctx = (worker_ctx_t *)arg;
  dns_thread_namef("kd-worker", (unsigned)ctx->thread_id);
  logev_set_thread_sink(qlog_event_sink, ctx);    // batch 14: the event messages of this thread go into its ring
  store_reader_nosleep(true);                     /* 0.7 S3: the zone store is looked at on the query path: a cell that is being written is waited for by a bounded spin, never by a yield or a sleep (the lookup then asks a store thread) */
  (void)store_reader_nofault_init();           /* 0.7: the cache of the no-fault lookups (dns_store.h store_reader_nofault()): made here, once, never on the query path */
  uint8_t *tcp_res_buf = NULL;
  park_table_t park;                                    /* D1a milestone 2: queries parked for a zone that is not in memory (dns_park.h) */
  memset(&park, 0, sizeof(park));
  bool park_on = false;
  uint32_t park_timeout_ms = PARK_DEFAULT_TIMEOUT_MS;
  /* The workers and the routers are not pinned to CPUs (0.6.1): a pinned worker that the scheduler puts behind another busy thread on its CPU
   * (a client or the signer on the same host) cannot move to an idle CPU, and the queries already in its socket wait for it, 0.5 to 2 s on a
   * 4 CPU host under load.  Measured without pinning: the same throughput, no such waits. */

  /* D-04: TCP 応答の組み立て用バッファはワーカーごとに起動時に1つ確保する
   * (以前はクエリごとに malloc(65535))。 */
  tcp_res_buf = malloc(65535);
  if (!tcp_res_buf)
    goto worker_startup_failed;
  int kq = kqueue();
  if (kq < 0)
    goto worker_startup_failed;
  int opt = 1;
  tcp_rest_register(ctx->thread_id, kq);
  worker_watch_t watch;                                 /* (what a new kqueue has to watch: worker_kq_recover()) */
  memset(&watch, 0, sizeof(watch));
  rcu_reader_enter(ctx);
  server_config_t *active_cfg = acquire_config_snapshot();
  int bind_count = active_cfg ? active_cfg->listen_count : 0;
  if (active_cfg && active_cfg->database.enabled) {     /* only a database zone can be out of memory; park-max and park-timeout are read once */
    park_timeout_ms = park_timeout_effective(active_cfg->database.park_timeout_ms);   /* (0.7 #402: at most PARK_ANSWER_BUDGET_MS, dns_park.h) */
    park_on = park_init(&park, active_cfg->database.park_max ? active_cfg->database.park_max : PARK_DEFAULT_MAX);
    if (park_on) {
      struct kevent ev_park;
      EV_SET(&ev_park, PARK_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
      park_on = kevent(kq, &ev_park, 1, NULL, 0, NULL) == 0;
      if (park_on) {
        park_register_worker(ctx->thread_id, kq);
        park_set_worker(&park, ctx->thread_id);
        t_park_tbl = &park;
      }
    }
    if (!park_on) syslog(LOG_ERR, "[Backend] worker %d: no park table; a query for a zone that is not in memory is answered \"not ready\" at once", ctx->thread_id);
  }

  for (int i = 0; i < bind_count; i++) {
    const listen_addr_t *la = &active_cfg->listen[i];
    struct sockaddr_storage addr;
    socklen_t addr_len = listen_addr_sockaddr(la, &addr);
    int tcp_fd = socket(la->family, SOCK_STREAM, 0);
    if (tcp_fd < 0) {
      /* like a bind() failure: the server must not start without the TCP listener of an address it serves on UDP */
      int sock_errno = errno;
      syslog(LOG_CRIT, "[Backend] Failed to create TCP%s socket for %s:%d: %s", la->family == AF_INET ? "v4" : "v6", la->text, (int)la->port,
             strerror(sock_errno));
      atomic_fetch_add(&g_tcp_bind_failures, 1);
      continue;
    }
    int flags = fcntl(tcp_fd, F_GETFL, 0);
    fcntl(tcp_fd, F_SETFL, flags | O_NONBLOCK);
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (la->family == AF_INET6) setsockopt(tcp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
#ifdef SO_REUSEPORT_LB
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEPORT_LB, &opt, sizeof(opt));
#else
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    apply_tcp_listen_opts(tcp_fd, active_cfg, ctx->thread_id == 0);
    if (bind(tcp_fd, (struct sockaddr *)&addr, addr_len) == 0) {
      if (listen(tcp_fd, 1024) != 0) {
        int listen_errno = errno;
        syslog(LOG_CRIT, "[Backend] Failed to listen on TCP%s socket %s:%d: %s", la->family == AF_INET ? "v4" : "v6", la->text, (int)la->port,
               strerror(listen_errno));
        atomic_fetch_add(&g_tcp_bind_failures, 1);
        close(tcp_fd);
      } else if (!limit_server_socket_rights(tcp_fd, true)) {     /* logged; a listener with wide rights is not served */
        atomic_fetch_add(&g_tcp_bind_failures, 1);
        close(tcp_fd);
      } else {
        struct kevent ev;
        EV_SET(&ev, tcp_fd, EVFILT_READ, EV_ADD, 0, 0, (void *)2);
        kevent(kq, &ev, 1, NULL, 0, NULL);
        if (watch.ntcp < MAX_BIND_ADDRS) watch.tcp_lfd[watch.ntcp++] = tcp_fd;
      }
    } else {
      int bind_errno = errno;
      syslog(LOG_CRIT, "[Backend] Failed to bind TCP%s socket to %s:%d: %s%s", la->family == AF_INET ? "v4" : "v6", la->text, (int)la->port,
             strerror(bind_errno), bind_error_hint(bind_errno, la->port));
      atomic_fetch_add(&g_tcp_bind_failures, 1);
      close(tcp_fd);
    }
  }
  release_config_snapshot(active_cfg);
  rcu_reader_exit(ctx);

  // 全FrontendからのUDP転送を受け取るIPCパイプをkqueueに登録 (udata=1)
  int w = ctx->thread_id;
  cap_rights_t ipc_rights;
  cap_rights_init(&ipc_rights, CAP_EVENT, CAP_READ, CAP_WRITE, CAP_RECV, CAP_SEND);
  for (int f = 0; f < g_num_frontend_routers; f++) {
    int my_ipc_fd = g_ipc_fds[f][w][1];
    if (!limit_fd_rights(my_ipc_fd, &ipc_rights, "worker IPC socket"))   /* (logged; review 2026-11-23 A-L1: the start fails, as for a socket it cannot watch) */
      goto worker_startup_failed;
    struct kevent ev_ipc;
    EV_SET(&ev_ipc, my_ipc_fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)1);
    kevent(kq, &ev_ipc, 1, NULL, 0, NULL);
  }
  /* udp-receive backend (B3 phase 2): this worker's own UDP sockets, one per listen address (receive only: the Backend limited them before the threads
   * started).  A socket that is not watched would keep its share of the clients unanswered: the start fails instead (X-33) */
  const int be_reply_fd = g_be_udp_count > 0 && g_num_frontend_routers > 0 ? g_ipc_fds[be_udp_reply_router(w, g_num_frontend_routers)][w][1] : -1;
  t_reply_seq_on = true;                       /* (0.7 depth-bounded admission: this thread's reply frames are numbered, ipc_reply_flush()) */
  t_ipcw_worker = w;                           /* (the per-worker drop counters, ipcw_add()) */
  for (int a = 0; a < g_be_udp_count; a++) {
    struct kevent ev_udp;
    EV_SET(&ev_udp, g_be_udp_fds[w][a], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)(WORKER_UDP_UDATA + a));
    if (kevent(kq, &ev_udp, 1, NULL, 0, NULL) != 0) {
      syslog(LOG_CRIT, "[Backend] worker %d: cannot watch its UDP socket %d (%m)", w, a);
      goto worker_startup_failed;
    }
  }
  /* 0.7 work stealing: a worker that sleeps is woken by EVFILT_USER STEAL_WAKE_IDENT when another one's socket falls behind (steal_owner_note()) */
  const bool steal_active = steal_on() && be_reply_fd >= 0;
  if (steal_active) {
    struct kevent ev_steal;
    EV_SET(&ev_steal, STEAL_WAKE_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(kq, &ev_steal, 1, NULL, 0, NULL) != 0) {
      syslog(LOG_CRIT, "[Backend] worker %d: cannot watch its wake-up event (%m)", w);
      goto worker_startup_failed;
    }
    steal_register(w, kq);
  }

  pid_t parent_pid = getppid();
  struct kevent ev_parent;
  EV_SET(&ev_parent, parent_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)(uintptr_t)1001);
  kevent(kq, &ev_parent, 1, NULL, 0, NULL);
  watch.w = w;
  watch.park_on = park_on;
  watch.steal_active = steal_active;
  watch.parent_pid = parent_pid;

  atomic_fetch_add(&g_bound_workers, 1);
  goto worker_startup_success;

worker_startup_failed:
  free(tcp_res_buf);
  /* X-33: 起動できなかったワーカーを main() に知らせる (このワーカーの IPC を読む者が
   * いなくなり、そこへ振り分けられた UDP クエリが黙って捨てられるのを防ぐ) */
  atomic_store_explicit(&ctx->startup_failed, true, memory_order_release);
  atomic_fetch_add(&g_worker_start_failures, 1);
  atomic_fetch_add(&g_bound_workers, 1);
  pthread_exit(NULL);

worker_startup_success:;
  // 特権分離(setuid/setgid/Capsicum)が完了するまで、
  // イベントループ(=信頼できないネットワーク入力の処理)を開始しない。
  SPIN_WAIT_WHILE(!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire));      /* (main() may wait for a CPU: back off to naps, dns_spin.h) */
  while (db_ingest_hold_queries())                       // database { warm-before-serve }: the sockets stay unread (the kernel queues what comes) until the hot list is read or the time is up
    usleep(1000);
  if (getppid() != parent_pid)
    backend_shutdown(0); /* O-15: スレッドが動いているので exit() は使わない */
  compress_ctx_t thread_compress_ctx = {0};
  struct kevent ev_list[MAX_EVENTS];

  udp_batch_ctx_t *batch = &ctx->batch;
  for (int k = 0; k < UDP_BATCH_SIZE; k++) {
    memset(&batch->rx_msgs[k], 0, sizeof(batch->rx_msgs[k]));
    batch->rx_iov[k].iov_base = batch->rx_buffers[k];
    batch->rx_iov[k].iov_len = sizeof(batch->rx_buffers[k]);
    batch->rx_msgs[k].msg_hdr.msg_iov = &batch->rx_iov[k];
    batch->rx_msgs[k].msg_hdr.msg_iovlen = 1;
  }

  udp_pass_t pass;
  memset(&pass, 0, sizeof(pass));
  pass.ctx = ctx;
  pass.batch = batch;
  pass.cc = &thread_compress_ctx;
  pass.park = park_on ? &park : NULL;
  pass.worker_idx = ctx->thread_id;
  pass.park_timeout_ms = park_timeout_ms;
  steal_thief_t steal_thief = { 0 };
  int steal_mode = STEAL_BLOCK;
  int kq_fails = 0;                                     /* (kevent() failures in a row: worker_kq_recover()) */
#ifdef KARIDNS_TEST_EVICT
  const int64_t test_kq_start = test_kq_now_ms();
  int test_kq_done = 0;
#endif

  while (1) {
    /* with queries parked the wait ends at the first deadline (and at a wake-up: EVFILT_USER, PARK_WAKE_IDENT) */
    struct timespec park_ts, *park_tp = NULL;
    if (park_on && park.nwait > 0) {
      int64_t left = park_next_deadline_ms(&park, dns_mono_ms());
      if (park.nunsent && left > 1) left = 1;            /* (a request that a full ring refused is made again: look again soon) */
      park_ts.tv_sec = left / 1000;
      park_ts.tv_nsec = (left % 1000) * 1000000;
      park_tp = &park_ts;
    }
    /* 0.7 work stealing: right away after a full stolen batch, STEAL_POLL_US while a worker is busy (and a little after), else asleep, marked cold
     * so that a worker that falls behind can wake it (steal_may_sleep() false: one became busy meanwhile) */
    struct timespec steal_ts;
    if (steal_active && !pass.rx_more && (steal_mode != STEAL_BLOCK || !steal_may_sleep(w))) {
      const long steal_ns = steal_mode == STEAL_WARM ? (long)STEAL_POLL_US * 1000L : steal_mode == STEAL_ADMIT ? IPC_REPLY_PAUSE_US * 1000L : 0L;
      if (!park_tp || park_tp->tv_sec > 0 || park_tp->tv_nsec > steal_ns) {
        steal_ts.tv_sec = 0;
        steal_ts.tv_nsec = steal_ns;
        park_tp = &steal_ts;
      }
    }
    /* 0.7 reply admission: while a source waits for the router to take the replies, the worker looks again every IPC_REPLY_PAUSE_US */
    struct timespec adm_ts;
    if (pass.adm_nwait > 0 && (!park_tp || park_tp->tv_sec > 0 || park_tp->tv_nsec > IPC_REPLY_PAUSE_US * 1000L)) {
      adm_ts.tv_sec = 0;
      adm_ts.tv_nsec = IPC_REPLY_PAUSE_US * 1000L;
      park_tp = &adm_ts;
    }
    if (pass.rx_more) {                  /* (a source with more queries than one turn takes: what else there is to do, and on) */
      adm_ts.tv_sec = 0;
      adm_ts.tv_nsec = 0;
      park_tp = &adm_ts;
    }
#ifdef KARIDNS_TEST_EVICT
    int n_events = test_kq_fail_now(&g_test_kq_fail_worker, w, test_kq_start, &test_kq_done) ? -1 : kevent(kq, NULL, 0, ev_list, MAX_EVENTS, park_tp);
#else
    int n_events = kevent(kq, NULL, 0, ev_list, MAX_EVENTS, park_tp);
#endif
    if (steal_active) steal_awake(w);
    if (n_events < 0) {
      if (errno == EINTR)
        continue;
      if (worker_kq_recover(&watch, &kq, &kq_fails)) continue;   /* (0.7: a new kqueue, logged; it gives up only when others can read its sockets) */
      break;
    }
    kq_fails = 0;
    pass.turn++;
    pass.rx_more = false;

    rcu_reader_enter(ctx);
    server_config_t *active = acquire_config_snapshot();
    bool qlog_enabled = (active && active->logging.queries_enabled);
    uint32_t eff_max_qps = qlog_enabled ? get_effective_query_log_max_qps(active) : 0;
    bool rlog_enabled = response_log_enabled(active);
    bool blackhole_on = (active && active->blackhole);   /* options { blackhole }: read from the snapshot per packet, below */
    pass.qlog_enabled = qlog_enabled;
    pass.rlog_enabled = rlog_enabled;
    pass.blackhole_on = blackhole_on;
    pass.eff_max_qps = eff_max_qps;
    /* D-06 / RFC 7766 §6.2.3: 最初のメッセージまでの待ち時間と、メッセージ間の待ち時間 */
    uint32_t tcp_initial_ms = (active && active->tcp_initial_timeout > 0) ? active->tcp_initial_timeout : 10000;
    uint32_t tcp_idle_ms = (active && active->tcp_idle_timeout > 0) ? active->tcp_idle_timeout : 10000;
    release_config_snapshot(active);
    rcu_reader_exit(ctx);

    int own_udp = 0;                     /* (0.7 work stealing: the queries this turn read from this worker's own UDP sockets) */
    for (int i = 0; i < n_events; i++) {
      if (ev_list[i].udata == (void *)(uintptr_t)1001) {
        backend_shutdown(0); /* Supervisor が終了した (O-15: exit() は使わない) */
      } else if (ev_list[i].filter == EVFILT_TIMER && ev_list[i].udata == (void *)(uintptr_t)TCP_LISTEN_RESUME) {
        struct kevent resume_ev;   /* the pause after EMFILE / ENFILE is over: the ident is the listening socket */
        EV_SET(&resume_ev, ev_list[i].ident, EVFILT_READ, EV_ENABLE, 0, 0, (void *)2);
        kevent(kq, &resume_ev, 1, NULL, 0, NULL);
      } else if (ev_list[i].filter == EVFILT_TIMER) {
        int client_fd = ev_list[i].ident;
        tcp_stream_ctx_t *ctx_tcp = (tcp_stream_ctx_t *)ev_list[i].udata;
        if (!ctx_tcp) continue;
        if (ctx_tcp->parked) continue;      /* D1a: waiting for a zone; the park table's deadline closes the matter */
        if (ctx_tcp->quota_yield || ctx_tcp->resume_pending) {
          ctx_tcp->quota_yield = false;
          ctx_tcp->resume_pending = false;   /* (a parked request that was woken: it is read from buf at the top of the loop) */
          goto process_tcp_client;
        }
        {
          /* D1a: a 1 ms resume timer of a parked request that a READ event already ran is not the idle timeout: the connection is looked at
           * again when its real deadline comes (a timer that fired early is the same case) */
          int64_t tnow = dns_mono_ms();
          if (tnow + 2 < ctx_tcp->idle_deadline_ms) {
            struct kevent ev_t;
            EV_SET(&ev_t, client_fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, tcp_ms_until(ctx_tcp->idle_deadline_ms, tnow), ctx_tcp);
            kevent(kq, &ev_t, 1, NULL, 0, NULL);
            continue;
          }
        }
        // RFC 7766 §6.2.3: 次のメッセージの期限が過ぎた (TCP_STATE_WRITE: the client did not take the answer in time)。接続を閉じる
        tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
      } else if (ev_list[i].udata == (void *)1) {
        // UDP (IPC経由: recvmmsg / sendmmsg によるバッチ送受信)
        worker_ipc_rx(&pass, (int)ev_list[i].ident);
      } else if (ev_list[i].filter == EVFILT_READ && (uintptr_t)ev_list[i].udata >= WORKER_UDP_UDATA &&
                 (uintptr_t)ev_list[i].udata < WORKER_UDP_UDATA + MAX_BIND_ADDRS) {
        // UDP (udp-receive backend: this worker's own socket of one listen address; the replies go to a router over the IPC)
        own_udp += worker_udp_rx(&pass, (int)ev_list[i].ident, (int)((uintptr_t)ev_list[i].udata - WORKER_UDP_UDATA), be_reply_fd);
      } else if (ev_list[i].filter == EVFILT_USER && ev_list[i].ident == STEAL_WAKE_IDENT) {
        /* 0.7 work stealing: woken because another worker fell behind; the steal round after this loop reads its socket */
      } else if (ev_list[i].filter == EVFILT_USER && ev_list[i].ident == TCP_REST_IDENT) {
        tcp_rest_take(w, kq, false);
      } else if (ev_list[i].udata == (void *)2) {
        // TCP
        int active_tcp_fd = ev_list[i].ident;
        int accept_count = 0;
        int accept_tcp_mss = 0;
        rcu_reader_enter(ctx);
        server_config_t *accept_cfg = acquire_config_snapshot();
        if (accept_cfg) accept_tcp_mss = accept_cfg->tcp_mss;
        release_config_snapshot(accept_cfg);
        rcu_reader_exit(ctx);
        while (accept_count < 100) {
          struct sockaddr_storage client_addr;
          socklen_t client_len = sizeof(client_addr);
          int client_fd = accept(active_tcp_fd, (struct sockaddr *)&client_addr,
                                 &client_len);
          if (client_fd < 0) {
            if (errno == EMFILE || errno == ENFILE) {
              /* FD exhaustion: stop reading the listening socket for 10 ms (no accept storm) without sleeping: this worker goes on with
               * UDP, the IPC and the open connections, which are what free descriptors.  The timer event (udata TCP_LISTEN_RESUME) turns the
               * listener on again. */
              struct kevent pause_ev[2];
              EV_SET(&pause_ev[0], active_tcp_fd, EVFILT_READ, EV_DISABLE, 0, 0, (void *)2);
              EV_SET(&pause_ev[1], active_tcp_fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, 10, (void *)(uintptr_t)TCP_LISTEN_RESUME);
              if (kevent(kq, pause_ev, 2, NULL, 0, NULL) < 0) {
                EV_SET(&pause_ev[0], active_tcp_fd, EVFILT_READ, EV_ENABLE, 0, 0, (void *)2);   /* never leave the listener off */
                kevent(kq, pause_ev, 1, NULL, 0, NULL);
                usleep(10000);
              }
            }
            break;
          }
          accept_count++;

          /* options { blackhole }: BIND refuses the connection of a blackholed peer (lib/ns/client.c, ns_client_checkaccept()); closed here
           * before a context is taken, so it is not read, answered or counted */
          if (__builtin_expect(blackhole_on, 0) && blackhole_drops(ctx, &client_addr)) {
            close(client_fd);
            continue;
          }

          /* 上限は開いている TCP 接続の数で数える (AXFR スレッドや非同期 I/O スレッドへ渡した
           * 接続はプールのコンテキストを返しているが、閉じるまで g_tcp_clients に数えられる) */
          if (atomic_load_explicit(&g_tcp_clients, memory_order_acquire) >= MAX_TCP_CLIENTS) {
            /* 0.7 M3, debug 3 (the ring of this worker, rate-limited): why a connection was closed at once */
            logev_post(LOGC_NETWORK, 3, NULL, 0, "[Network] TCP connection closed at accept: %d connections are open, the most there may be", MAX_TCP_CLIENTS);
            close(client_fd);
            continue;
          }
          /* a descriptor that keeps the wide rights it was accepted with is not served (logged) */
          if (!limit_client_socket_rights(client_fd)) {
            close(client_fd);
            continue;
          }
          /* D-04: コンテキストは起動時に確保したプールから取る */
          tcp_stream_ctx_t *ctx_tcp = tcp_ctx_alloc();
          if (!ctx_tcp) {
            close(client_fd);
            continue;
          }
          inc_tcp_clients();
          ctx_tcp->fd = client_fd;
          tcp_own_note(ctx_tcp, true);
          logev_post(LOGC_NETWORK, 3, NULL, 0, "[Network] TCP connection accepted (socket %d, %d open, first message within %d ms)", client_fd,
                     atomic_load_explicit(&g_tcp_clients, memory_order_relaxed), (int)tcp_initial_ms);

          int cflags = fcntl(client_fd, F_GETFL, 0);
          fcntl(client_fd, F_SETFL, cflags | O_NONBLOCK);
          clock_gettime(CLOCK_MONOTONIC, &ctx_tcp->connect_time);
          apply_tcp_mss(client_fd, ctx_tcp, accept_tcp_mss);
          /* D-06: 最初のメッセージの期限は tcp-initial-timeout (RFC 7766 §6.2.3) */
          ctx_tcp->idle_deadline_ms = (int64_t)ctx_tcp->connect_time.tv_sec * 1000 +
                                      ctx_tcp->connect_time.tv_nsec / 1000000 + tcp_initial_ms;
          struct kevent ev_timeout;
          EV_SET(&ev_timeout, client_fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0,
                 tcp_initial_ms, ctx_tcp);
          kevent(kq, &ev_timeout, 1, NULL, 0, NULL);

          memcpy(&ctx_tcp->client_addr, &client_addr, sizeof(client_addr));
          ctx_tcp->client_len = client_len;
          struct sockaddr_storage saddr;
          socklen_t slen = sizeof(saddr);
          if (getsockname(client_fd, (struct sockaddr *)&saddr, &slen) == 0) {
            memcpy(&ctx_tcp->server_addr, &saddr, sizeof(saddr));
            ctx_tcp->server_len = slen;
            ctx_tcp->has_server_addr = true;
          }
          (void)client_ip_text(&client_addr, ctx_tcp->client_ip);   /* (no sprintf: dns_cidr.h) */
          struct kevent ev_client;
          EV_SET(&ev_client, client_fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0,
                 ctx_tcp);
          kevent(kq, &ev_client, 1, NULL, 0, NULL);
        }
      } else {
process_tcp_client: ;
        // TCP 既存処理
        int client_fd = ev_list[i].ident;
        tcp_stream_ctx_t *ctx_tcp = (tcp_stream_ctx_t *)ev_list[i].udata;
        if (!ctx_tcp) continue;
        if (ctx_tcp->parked) continue;       /* D1a: parked for a zone; the connection is looked at again when the zone is there (park_service()) */
        /* RFC 1035 §4.2.2 (the server delays closing its end until all outstanding client requests have been satisfied) and RFC 7766 §6.2.1.1
         * (the server SHOULD answer all pipelined queries): a client that sends its queries and then closes its sending side (shutdown(SHUT_WR))
         * still gets its answers.  kqueue(2) reports EV_EOF while the data the peer sent before its FIN is still in the receive buffer, so EV_EOF
         * alone does not close: the queries in the buffer are read and answered below, and the read that finds the end of the stream (recv() == 0,
         * read_dns_tcp_message() < 0) closes.  A reset arrives as EV_EOF too (fflags = the socket error, ECONNRESET), and the same read closes at once: recv() reports it
         * as an error (tests/run_tcp_halfclose_test.sh).  EV_ERROR is for an element of the changelist that could not be registered: closes at once. */
        if (ev_list[i].flags & EV_ERROR) {
          tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
          continue;
        }

        if (ctx_tcp->state == TCP_STATE_WRITE) {
          /* nothing is read before the answer is out (the end of a client's sending side neither: RFC 7766 §6.2.1.1, as above); a reset makes the send fail.
           * The life limit below does not cut an answer, which has its own deadline */
          if (ev_list[i].filter != EVFILT_WRITE) continue;
          const int r = tcp_rest_send(ctx_tcp);
          if (r == 0) continue;
          if (r < 0 || ctx_tcp->close_after) {
            tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
            continue;
          }
          struct kevent ev_wr;
          EV_SET(&ev_wr, client_fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
          kevent(kq, &ev_wr, 1, NULL, 0, NULL);
          ctx_tcp->idle_deadline_ms = dns_mono_ms() + tcp_idle_ms;
          /* (and what the client sent meanwhile is read now: its READ event has passed) */
        }

        // [Slowloris対策] TCP接続全体の最大生存時間チェック (60秒)
        struct timespec now_mono;
        clock_gettime(CLOCK_MONOTONIC, &now_mono);
        int64_t elapsed_sec = (int64_t)(now_mono.tv_sec - ctx_tcp->connect_time.tv_sec);
        if (elapsed_sec >= 60) {
          tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
          continue;
        }

        int processed_queries = 0;
        bool client_closed = false;
        bool parked_out = false;        /* D1a: the request is parked: nothing more is read from this connection now */

        while (processed_queries < 16) {
          uint8_t *msg = NULL;
          uint16_t msg_len = 0;
          int ret;
          const bool resumed = ctx_tcp->resume_len != 0;
          if (resumed) {                      /* D1a: the request that was parked is still in buf; it is answered (or parked again) now */
            msg = &ctx_tcp->buf[2];
            msg_len = ctx_tcp->resume_len;
            ctx_tcp->resume_len = 0;
            ret = 1;
          } else {
            ret = read_dns_tcp_message(client_fd, ctx_tcp, &msg, &msg_len);
          }
          if (ret < 0) {
            tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
            client_closed = true;
            break;
          }
          if (ret == 0) {
            break;
          }

          if (msg_len < DNS_HEADER_SIZE) {
            tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
            client_closed = true;
            break;
          }

          // [RFC 1035 §4.1.1 / RFC 5452] QR=1 (レスポンスパケット) の破棄
          if (msg_len >= DNS_HEADER_SIZE && (msg[2] & 0x80) != 0) {
            rcu_reader_enter(ctx);      /* submit_response_log() reads the configuration: inside a read section, like every other caller */
            submit_response_log(LOG_ACT_DROP_MALFORMED, ctx_tcp->client_ip, 0, "<response-on-query-port>", 0, 0, 0, false, false);
            rcu_reader_exit(ctx);
            tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
            client_closed = true;
            break;
          }

          processed_queries++;
          /* メッセージを1つ受け取り終えたので、次のメッセージの期限を tcp-idle-timeout で決め直す
           * (RFC 7766 §6.2.3) */
          ctx_tcp->idle_deadline_ms = (int64_t)now_mono.tv_sec * 1000 + now_mono.tv_nsec / 1000000 + tcp_idle_ms;
          /* The idle timer is not deleted here and added again below: the EV_ADD at the end of the event replaces it (one kevent() per message,
           * not two).  This worker is the only thread that handles the event, so the timer cannot fire in between; a timer event that is already
           * in ev_list is judged against idle_deadline_ms like any early one (above).  The paths that leave without that EV_ADD close the
           * connection (tcp_client_close() deletes the timer), hand it to a thread (which deletes it first) or park it (the timer handler skips it). */
          if (__builtin_expect(ctx_tcp->drop_now, 0)) {      /* 0.7: park_service() dropped what this request waited for (counted there): it is discarded, the connection stays and the next message is read */
            tcp_drop_message(ctx_tcp);
            continue;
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
          const struct sockaddr_storage client_addr = ctx_tcp->client_addr;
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
          if (!resumed) {                     /* (a request that comes back after it was parked was counted and logged the first time) */
            atomic_fetch_add_explicit(&ctx->query_count, 1, memory_order_relaxed);
            if (qlog_enabled && !atomic_load_explicit(&g_qlog_circuit_broken, memory_order_relaxed)) {
                write_query_log(ctx, &ctx_tcp->client_addr, ctx_tcp->client_len,
                                qname, qclass, qtype, has_edns, dnssec_ok, IPPROTO_TCP, eff_max_qps);
            }
            write_dnstap_event(ctx, 1 /*AUTH_QUERY*/, msg, msg_len, &ctx_tcp->client_addr, ctx_tcp->client_len,
                               ctx_tcp->has_server_addr ? &ctx_tcp->server_addr : NULL,
                               ctx_tcp->has_server_addr, IPPROTO_TCP);
          }

          zone_db_snapshot_t *snap = acquire_zone_snapshot();
          server_config_t *cfg = acquire_config_snapshot();
          /* the view of the request (a view whose match-clients has a `key` is matched with the TSIG key, select_view_req()); xfr_tsig is the
           * check of the TSIG against that view's key ring when it was made, so the transfer below does not verify the MAC twice */
          tsig_request_t xfr_tsig;
          bool xfr_tsig_done;
          (void)client_ip_note(&ctx_tcp->client_addr);
          view_snapshot_t *xfr_view = select_view_req(snap, cfg, ctx_tcp->client_ip, msg, msg_len, &xfr_tsig, &xfr_tsig_done);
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
              zone_ext_shared_t *nsh = zref_settings(&xfr_zr);
              memset(&xfr_nr_zc, 0, sizeof(xfr_nr_zc));
              xfr_nr_zc.domain = (char *)zref_name(&xfr_zr);
              xfr_nr_zc.ext = nsh ? &nsh->ext : NULL;
              zcfg = &xfr_nr_zc;
              xfr_el = xfr_zr.el;
              xfr_nr = true;
              /* A zone whose settings are not known here (a record that is known and has no body yet, a settings id the store has no text for, an element without settings) has been judged by the view's and
               * options' allow-transfer alone, and the zone's own (a profile that denies, acl-ceiling) is not in that check.  Whatever the zone is allowed by the view is checked again against the zone's own settings
               * when its entry is there, before a byte of it is sent (axfr_worker_thread()). */
              xfr_recheck = nsh == NULL;
            }
          }
          bool is_synthetic_zone = (zcfg && zcfg->type &&
                                    (dns_ascii_case_eq(zcfg->type, "program") ||
                                     dns_ascii_case_eq(zcfg->type, "forward")));

          /* zone-tcp-*: zcfg は QNAME がゾーン頂点と一致したときだけ見つかるので
           * (AXFR/IXFR 用)、それ以外は QNAME を含む最も近いゾーンを引き直す。
           * どのゾーンにも指定がなければ検索自体を省く。AXFR ワーカーへ渡す前に
           * 適用しておくことで、転送スレッドもこの値で送信する。 */
          if (cfg && (cfg->any_zone_tcp_opts || atomic_load_explicit(&g_db_zone_tcp_opts, memory_order_relaxed))) {
            const zone_config_t *tcp_zcfg = zcfg;
            if (!tcp_zcfg && xfr_view) {
              zone_db_entry_t *tcp_entry = find_zone_in_view(xfr_view, qname);
              if (tcp_entry)
                tcp_zcfg = zone_entry_config(cfg, tcp_entry);
            }
            apply_zone_tcp_opts(client_fd, ctx_tcp, tcp_zcfg);
          }

          if ((qtype == 252 || qtype == 251) && !is_synthetic_zone) {
            /* R-07, R-10: TSIG を先に検証する (鍵は要求の鍵名とアルゴリズムで決める。RFC 8945 §5.2)。
             * TSIG のエラーは NOTAUTH、解釈できない TSIG は FORMERR。その後に allow-transfer を調べ、
             * 拒否は REFUSED。応答は tsig_finish_response() で署名する (検証できた要求には同じ鍵で)。 */
            tsig_request_t tsig;
            if (xfr_tsig_done) tsig = xfr_tsig;
            else tsig_check_request(cfg, xfr_view ? xfr_view->name : NULL, msg, msg_len, ctx_tcp->client_ip, &tsig);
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
              allowed = zone_transfer_acl_allows_in_view(cfg, zcfg, xfr_view ? xfr_view->name : NULL, ctx_tcp->client_ip,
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
            if (allowed && (entry || xfr_nr)) {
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
                  args->client_fd = client_fd;
                  strncpy(args->client_ip, ctx_tcp->client_ip, INET6_ADDRSTRLEN - 1);
                  args->client_ip[INET6_ADDRSTRLEN - 1] = '\0';
                  args->client_port = client_port;
                  memcpy(&args->client_addr, &ctx_tcp->client_addr, sizeof(ctx_tcp->client_addr));
                  args->client_len = ctx_tcp->client_len;
                  memcpy(&args->server_addr, &ctx_tcp->server_addr, sizeof(ctx_tcp->server_addr));
                  args->server_len = ctx_tcp->server_len;
                  args->has_server_addr = ctx_tcp->has_server_addr;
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
                  kevent(kq, ev_del_axfr, 2, NULL, 0, NULL);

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
                    tcp_client_forget(client_fd, ctx_tcp, ev_list, i, n_events);
                    client_closed = true;
                    rcu_reader_exit(ctx);
                    break;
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
              xfr_log_denied(ctx_tcp->client_ip, client_port, qname, qclass, qtype, deny, xfr_deny_limit);
              uint8_t res_buf[1024];
              uint8_t rcode = 5; /* REFUSED: 方針による拒否 (RFC 1035 §4.1.1、RFC 5936 §5)。AA=0 (R-06) */
              uint16_t qd_echo = 1;
              int built;
              const bool send_ede = cfg ? cfg->send_extended_errors : false;
              /* 0.7, RFC 7873 §5.2.3, as the query path (dns_query_engine.c) and BIND 9.20: the answer carries a server cookie made now, not the
               * request's COOKIE, BADVERS included (process_opt() reads the COOKIE also then); a bad question section has no OPT, and the FORMERR
               * of a TSIG RR that does not parse none either (BIND fails while it parses the message: DNS_R_BADTSIG, before process_opt()), nor the FORMERR
               * of an OPT that cannot be used (edns_request_opt_check()).  An answer without OPT gets no cookie made for it. */
              const bool no_opt = q_bad || opt_unusable || (tsig.status == TSIG_REQ_FORMERR && tsig.parse_failed);
              edns_info_t *err_edns = no_opt ? NULL : &edns;
              if (!no_opt) edns_set_answer_cookie(cfg, ctx_tcp->client_ip, &edns);
              if (badvers) {
                /* the questions as BIND echoes them (dns_error_qd_echo(): none for an opcode other than QUERY, NOTIFY and UPDATE) */
                built = dns_build_badvers_response_qs(&xqs, msg, msg_len, res_buf, sizeof(res_buf), xqs.echo, &edns, true, cfg);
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
                built = dns_build_error_response_qs(&xqs, msg, msg_len, res_buf, sizeof(res_buf), rcode, 0, qd_echo,
                                                 err_edns, true, cfg);
              }
              int signed_len = tsig_finish_response(res_buf, (size_t)built, sizeof(res_buf), &tsig);
              if (signed_len < DNS_HEADER_SIZE) {
                release_config_snapshot(cfg);
                tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
                client_closed = true;
                rcu_reader_exit(ctx);
                break;
              }
              size_t copy_len = (size_t)signed_len;
              release_config_snapshot(cfg);
              write_dnstap_event(ctx, 2 /*AUTH_RESPONSE*/, res_buf, copy_len,
                                 &ctx_tcp->client_addr, ctx_tcp->client_len,
                                 ctx_tcp->has_server_addr ? &ctx_tcp->server_addr : NULL,
                                 ctx_tcp->has_server_addr, IPPROTO_TCP);
              submit_response_log(LOG_ACT_SENT, ctx_tcp->client_ip, client_port, qname,
                                  qclass, qtype, res_buf[3] & 0x0F, has_edns, dnssec_ok);
              rcu_reader_exit(ctx);
              if (tcp_answer_send(ctx_tcp, res_buf, copy_len, true, tcp_idle_ms) != 0) {   /* 失敗しても閉じる */
                tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
                client_closed = true;
              }
              break;
            }
          } else {
            /* E2: same as the UDP path above */
            query_route_t route;
            tsig_request_t route_tsig;   /* as in the UDP path above */
            bool route_tsig_done;
            (void)client_ip_note(&ctx_tcp->client_addr);   /* (the text of the connection parses back without inet_pton: dns_cidr.h) */
            route.view = select_view_req(snap, acquire_config_snapshot(), ctx_tcp->client_ip, msg, msg_len, &route_tsig, &route_tsig_done);
            route.tsig = route_tsig_done ? &route_tsig : NULL;
            zref_t pel;
            bool wa_tried = false;                /* 0.7 fix 7: the worker attached the zone (or tried to) once for this query */
            bool nf_off = false;                  /* 0.7: as udp_one() */
          relookup_tcp:
            zref_clear(&pel);
            {
              const bool nf = park_on && ctx_tcp->park_deadline_ms == 0 && !nf_off;      /* (0.7: as udp_one(): the first lookup never waits for a page of the store's tables) */
              if (nf) (void)store_reader_nofault(true);
              route.entry = route.view ? find_zone_for_query_zref(route.view, qname, ((msg[2] >> 3) & 0x0F) == 0 ? qtype : 0, &pel) : NULL;
              zone_entry_prefetch(route.entry);   /* (0.7 form A: its lines are fetched while the request is parsed; 1-1.5 % of a worker at 20000 zones) */
              if (nf) (void)store_reader_nofault(false);
            }
            if (__builtin_expect(pel.cold, 0)) {                  /* 0.7: as udp_park_cold(): the connection is parked by the name and a store thread walks it */
              char lname[DNS_NAME_TEXT_SIZE];
              const int64_t pnow = dns_mono_ms();
              uint32_t cidx = (uint32_t)(ctx_tcp - g_tcp_pool);
              if (route.view && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && park_cold_fits(&park, pel.sview, route.view->name, lname)) {
                const bool joined = park_has_wait(&park, route.view->name, lname);
                if (!joined && !park_cold_admit(&park)) {        /* (0.7: as udp_park_cold(): the store threads are behind: this message is dropped and counted, the connection stays open) */
                  tcp_drop_message(ctx_tcp);
                  rcu_reader_exit(ctx);
                  continue;
                }
                const uint64_t full0 = park.n_full;
                const int32_t pi = park_tcp(&park, pnow, (uint32_t)park_timeout_ms, route.view->name, lname, client_fd, cidx, ctx_tcp->gen);
                if (pi >= 0) {
                  cold_ask(&park, pi, pel.sview, joined);
                  dbreg_cache_note_miss();
                  ctx_tcp->park_deadline_ms = pnow + (int64_t)park_timeout_ms;
                  ctx_tcp->park_idx = pi;
                  ctx_tcp->park_gen = park.e[pi].gen;
                  ctx_tcp->resume_len = msg_len;
                  ctx_tcp->parked = true;
                  rcu_reader_exit(ctx);
                  parked_out = true;
                  break;
                }
                if (park.n_full != full0) {                       /* (no room in the park table: dropped and counted, the connection stays open) */
                  park_cnt_note(PARK_CNT_ZONE_ROOM);
                  tcp_drop_message(ctx_tcp);
                  rcu_reader_exit(ctx);
                  continue;
                }
              }
              nf_off = true;                                       /* (no hand-off: looked up again, waiting for the disk as before) */
              goto relookup_tcp;
            }
            bool not_ready = false, answered = false;
            int res_len = 0;
            const bool lk_failed_tcp = ctx_tcp->lookup_failed;   /* (the state is cleared below, before the answer is built: a failed lookup was counted at its wake-up) */
            if (__builtin_expect(ctx_tcp->expired == 2, 0) && !route.entry && !zref_present(&pel) && lookup_wanted(route.view, msg[2], qclass)) {      /* 0.7: as udp_one(): the time of the lookup was up and still no zone has the name: dropped (the connection stays open), counted */
              park_cnt_note(PARK_CNT_LK_TIMEOUT);
              if (!not_ready_servfail()) {
                tcp_drop_message(ctx_tcp);
                rcu_reader_exit(ctx);
                continue;
              }
              ctx_tcp->lookup_failed = true;              /* (0.7 W6, not-ready-answer servfail: answered "not ready" as a failed lookup is, below) */
            }
            if (__builtin_expect(ctx_tcp->lookup_failed, 0) && !route.entry && !zref_present(&pel)) {      /* 0.7: the lookup failed: "not ready" for a name with no zone (udp_one()) */
              char lname[DNS_NAME_TEXT_SIZE];
              pel.busy = true;
              if (lookup_name(qname, qtype, lname, sizeof(lname))) snprintf(pel.name, sizeof(pel.name), "%s", lname);
            }
            if (__builtin_expect(!route.entry && zref_present(&pel), 0)) {
              /* D1a: the zone is in the directory and its data is not in memory.  The client is checked first (allow-query as for a zone in
               * memory, TSIG, a wrong request): a final answer (REFUSED ...) is sent and nothing parks.  Otherwise the connection is parked:
               * one request per connection, kept in buf, read events ignored until park_service() starts it again */
              query_set_client_addr(&ctx_tcp->client_addr);
              query_set_local_addr(ctx_tcp->has_server_addr ? &ctx_tcp->server_addr : NULL);   /* allow-query-on */
              res_len = process_dns_not_ready_routed(msg, msg_len, tcp_res_buf, 65535, 0, qname, qtype, ctx_tcp->client_ip,
                                                     &thread_compress_ctx, true, NULL, snap, &route, &pel, true);
              if (res_len != DNS_NR_PERMITTED) answered = true;
            }
            if (__builtin_expect(!route.entry && !zref_present(&pel) && park_on && (ctx_tcp->park_deadline_ms == 0 || ctx_tcp->lookup_respark) && !ctx_tcp->not_ready_now, 0) && lookup_wanted(route.view, msg[2], qclass)) {
              /* 0.7: as udp_one(): a name that no zone of the store covers while the first pass of the view is going on is looked up, and the connection parked (a request that was woken without the answer is parked again, until its first deadline) */
              char lname[DNS_NAME_TEXT_SIZE];
              const int64_t pnow = dns_mono_ms();
              const bool again = ctx_tcp->park_deadline_ms != 0;
              const int64_t left = again ? ctx_tcp->park_deadline_ms - pnow : (int64_t)park_timeout_ms;
              uint32_t cidx = (uint32_t)(ctx_tcp - g_tcp_pool);
              ctx_tcp->lookup_respark = false;
              if (left > 0 && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && park_shed_held(park_lookup_claim_key(route.view->name, lname), pnow)) {
                park_cnt_note(PARK_CNT_LK_REMEMBERED);          /* (the ingest thread shed the lookup of this name lately: as udp_park_lookup(), nothing is asked, the message is dropped) */
                tcp_drop_message(ctx_tcp);
                rcu_reader_exit(ctx);
                continue;
              }
              if (route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname)) && (left <= 0 || !park_lookup_room(&park))) {
                park_cnt_note(left <= 0 ? PARK_CNT_LK_TIMEOUT : PARK_CNT_LK_ROOM);       /* 0.7: overload: nothing is answered (a dropped query); the connection stays open */
                tcp_drop_message(ctx_tcp);
                rcu_reader_exit(ctx);
                continue;
              }
              if (left > 0 && route.view->name && park_timeout_ms != 0 && lookup_name(qname, qtype, lname, sizeof(lname))) {
                const bool joined = park_has_wait(&park, route.view->name, lname);
                const uint64_t full0 = park.n_full;
                int32_t pi = park_tcp(&park, pnow, (uint32_t)left, route.view->name, lname, client_fd, cidx, ctx_tcp->gen);
                if (pi >= 0) {
                  if (again) park_limit(&park, pi, pnow + left);      /* (0.7 #402: parked again, it keeps its first deadline) */
                  lookup_ask(&park, ctx->thread_id, pi, joined);
                  ctx_tcp->park_deadline_ms = pnow + left;
                  ctx_tcp->park_idx = pi;
                  ctx_tcp->park_gen = park.e[pi].gen;
                  ctx_tcp->resume_len = msg_len;
                  ctx_tcp->parked = true;
                  rcu_reader_exit(ctx);
                  parked_out = true;
                  break;
                }
                if (park.n_full != full0) {                       /* (no room in the park table: dropped, as above) */
                  park_cnt_note(PARK_CNT_LK_ROOM);
                  tcp_drop_message(ctx_tcp);
                  rcu_reader_exit(ctx);
                  continue;
                }
              }
            }
            if (__builtin_expect(!route.entry && zref_present(&pel) && !answered, 0)) {
              if (ctx_tcp->park_deadline_ms == 0 && pel.el && ((msg[2] >> 3) & 0x0F) == 0) atomic_fetch_add_explicit(&pel.el->freq, 1, memory_order_relaxed);   /* once per query (an UPDATE does not count) */
              int64_t pnow = dns_mono_ms();
              int64_t left = ctx_tcp->park_deadline_ms ? ctx_tcp->park_deadline_ms - pnow : (int64_t)park_timeout_ms;
              if (park_on && !ctx_tcp->not_ready_now && left > 0) {
                if (!wa_tried && !pel.el && ((wa_tried = true)) && worker_attach_try_nf(route.view, &pel, ctx->thread_id, ctx_tcp->park_deadline_ms == 0)) goto relookup_tcp;      /* 0.7 fix 7: the image is in the page cache: attached here, no wait */
                park_plan_t pp = park_plan(&park, route.view, &pel, ctx_tcp->park_deadline_ms != 0);       /* (as udp_park(): the view that holds the zone, the claim, the attach) */
                const char *hv = pp.hv, *zname = pp.name;
                const bool attach = pp.attach;
                const int gate = pp.gate;
                uint32_t cidx = (uint32_t)(ctx_tcp - g_tcp_pool);
                const uint64_t zfull0 = park.n_full;
                int32_t pi = park_tcp(&park, pnow, (uint32_t)left, hv, zname, client_fd, cidx, ctx_tcp->gen);
                if (pi < 0 && gate == FETCH_GATE_TAKEN) park_claim_release(hv, zname);
                if (pi < 0 && park.n_full != zfull0) {            /* 0.7: no room in the park table: dropped and counted (the connection stays open), not answered "not ready" */
                  park_cnt_note(PARK_CNT_ZONE_ROOM);
                  tcp_drop_message(ctx_tcp);
                  rcu_reader_exit(ctx);
                  continue;
                }
                if (pi >= 0) {
                  if (ctx_tcp->park_deadline_ms != 0) park_limit(&park, pi, pnow + left);      /* (0.7 #402: parked again, it keeps its first deadline) */
                  if (attach) park_mark_attach(&park, pi, dns_mono_ns());
                  if (pp.ask) park_ask(&park, ctx->thread_id, pi, &pp, &pel);
                  if (ctx_tcp->park_deadline_ms == 0) dbreg_cache_note_miss();
                  ctx_tcp->park_deadline_ms = pnow + left;
                  ctx_tcp->park_idx = pi;
                  ctx_tcp->park_gen = park.e[pi].gen;
                  ctx_tcp->resume_len = msg_len;
                  ctx_tcp->parked = true;
                  rcu_reader_exit(ctx);
                  parked_out = true;
                  break;
                }
              }
              if (ctx_tcp->expired || (park_on && !ctx_tcp->not_ready_now && left <= 0)) {      /* 0.7: its time was up and the zone is still not there: dropped (the connection stays open), counted */
                park_cnt_note(ctx_tcp->expired == 2 ? PARK_CNT_LK_TIMEOUT : PARK_CNT_ZONE_TIMEOUT);
                if (!not_ready_servfail()) {
                  tcp_drop_message(ctx_tcp);
                  rcu_reader_exit(ctx);
                  continue;
                }
              }
              not_ready = true;
            }
            ctx_tcp->park_deadline_ms = 0;
            ctx_tcp->not_ready_now = false;
            ctx_tcp->lookup_failed = false;
            ctx_tcp->expired = 0;
            ctx_tcp->lookup_respark = false;
            if (route.entry && (route.entry->kind == ZONE_KIND_PROGRAM || route.entry->kind == ZONE_KIND_FORWARD)) {
              /* forward / program ゾーン: 非同期 I/O スレッドへ渡すために要求を複製する
               * (D-04 で文書化した例外。平文 TCP のホットパスではない) */
              uint8_t *heap_req = malloc(msg_len);
              if (!heap_req) {
                tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
                client_closed = true;
                rcu_reader_exit(ctx);
                break;
              }
              memcpy(heap_req, msg, msg_len);

              struct kevent ev_del_syn[2];
              EV_SET(&ev_del_syn[0], client_fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
              EV_SET(&ev_del_syn[1], client_fd, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
              kevent(kq, ev_del_syn, 2, NULL, 0, NULL);

              async_io_task_t task = {0};
              task.is_tcp = true;
              task.tcp_send_limit_ms = tcp_idle_ms;
              task.tcp_w = (int16_t)w;
              task.client_fd = client_fd;
              task.req_buf = heap_req;
              task.req_buf_cap = msg_len;
              task.req_len = msg_len;
              strncpy(task.client_ip, ctx_tcp->client_ip, sizeof(task.client_ip) - 1);
              task.client_port = client_port;
              task.client_addr = ctx_tcp->client_addr;
              task.client_len = ctx_tcp->client_len;
              task.has_server_addr = ctx_tcp->has_server_addr;
              if (ctx_tcp->has_server_addr) task.server_addr = ctx_tcp->server_addr;
              strncpy(task.qname, qname, sizeof(task.qname) - 1);
              task.qtype = qtype;
              task.qclass = qclass;
              task.has_edns = has_edns;
              task.dnssec_ok = dnssec_ok;
              task.question_end = 0;
              task.snap = snap;
              task.deadline_ms = monotonic_ms() + (int64_t)async_zone_budget_ms(route.entry);   /* (0.7 #402; no queue to a router: rf / rw -1) */
              task.rf = task.rw = -1;
              retain_zone_snapshot(task.snap);
              /* fd は非同期 I/O スレッドのもの。kevent は上で外してある */
              tcp_client_forget(client_fd, ctx_tcp, ev_list, i, n_events);

              rcu_reader_exit(ctx);
              const int enq = enqueue_async_io_task(&task);
              if (enq != ASYNC_ADMIT_OK) {             /* (not run: the connection is closed, as for a full queue before) */
                release_zone_snapshot(task.snap);
                free(task.req_buf);
                close(client_fd);
                dec_tcp_clients();
                async_drop_note(enq, -1);
              }
              client_closed = true;
              break;
            }
            /* D-04: 応答はワーカーごとのバッファ (起動時に確保) に組み立てる */
            query_set_client_addr(&ctx_tcp->client_addr);
            query_set_local_addr(ctx_tcp->has_server_addr ? &ctx_tcp->server_addr : NULL);   /* allow-query-on */
            if (answered) {
              /* the answer was built by the check above (REFUSED, FORMERR, NOTAUTH ...) */
            } else if (__builtin_expect(not_ready, 0)) {
              res_len = process_dns_not_ready_routed(msg, msg_len, tcp_res_buf, 65535, 0,
                                                     qname, qtype, ctx_tcp->client_ip,
                                                     &thread_compress_ctx, true, NULL, snap, &route, &pel, false);
            } else {
              res_len = process_dns_query_cap_routed(msg, msg_len, tcp_res_buf, 65535, 0,
                                                     qname, qtype, ctx_tcp->client_ip,
                                                     &thread_compress_ctx, true, NULL, snap, &route);
            }
            if (res_len == DNS_NR_DROP) {                 /* 0.7 first-fill latency: not answered SERVFAIL while its data is being loaded (a database zone, counted; a secondary before its first transfer, review #279, 3):
                                                           * the message is dropped and logged as such, and the connection stays open (as tcp_drop_message() says), whatever tcp-connection-reuse says */
              if (not_ready && !lk_failed_tcp) park_cnt_note(PARK_CNT_ZONE_FAILED);
              submit_unanswered_log(res_len, ctx_tcp->client_ip, client_port, qname, qclass, qtype, has_edns, dnssec_ok);
              tcp_drop_message(ctx_tcp);
              rcu_reader_exit(ctx);
              continue;
            }
            if (res_len > 0) {
              submit_response_log(LOG_ACT_SENT, ctx_tcp->client_ip, client_port, qname, qclass, qtype,
                                  tcp_res_buf[3] & 0x0F, has_edns, dnssec_ok);
              write_dnstap_event(ctx, 2 /*AUTH_RESPONSE*/, tcp_res_buf, res_len, &ctx_tcp->client_addr, ctx_tcp->client_len,
                                 ctx_tcp->has_server_addr ? &ctx_tcp->server_addr : NULL, ctx_tcp->has_server_addr, IPPROTO_TCP);
            } else {
              submit_unanswered_log(res_len, ctx_tcp->client_ip, client_port, qname, qclass, qtype, has_edns, dnssec_ok);
            }
            /* the configuration is read in the read section only (config_standby_reap()) */
            server_config_t *cfg = acquire_config_snapshot();
            bool reuse = (cfg && cfg->tcp_connection_reuse);
            release_config_snapshot(cfg);
            /* H2: the answer is in this worker's tcp_res_buf and nothing below reads the zone data or the configuration: outside the read section */
            rcu_reader_exit(ctx);
            const int out = res_len > 0 ? tcp_answer_send(ctx_tcp, tcp_res_buf, (size_t)res_len, !reuse, tcp_idle_ms) : 1;
            if (out == 0) break;                  /* TCP_STATE_WRITE: watched below */
            if (out < 0 || !reuse) {
              tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);
              client_closed = true;
              break;
            }

            ctx_tcp->state = TCP_STATE_READ_LEN;
            ctx_tcp->accumulated = 0;
            ctx_tcp->msg_len = 0;
          }
        }

        if (!client_closed && !parked_out) {
          /* RFC 7766 §6.2.3: 期限はメッセージを受け取り終えたときにだけ延ばす (上で更新)。
           * メッセージの一部が届いても延ばさないので、少しずつ送り続けても居座れない。 */
          struct timespec ts_now;
          clock_gettime(CLOCK_MONOTONIC, &ts_now);
          int64_t now_ms = (int64_t)ts_now.tv_sec * 1000 + ts_now.tv_nsec / 1000000;

          struct kevent evs[2];
          const bool writing = ctx_tcp->state == TCP_STATE_WRITE;
          ctx_tcp->quota_yield = processed_queries >= 16 && !writing;
          uint32_t to_ms = ctx_tcp->quota_yield ? 1 : tcp_ms_until(ctx_tcp->idle_deadline_ms, now_ms);
          ctx_tcp->resume_pending = false;       /* D1a: the timer below replaces the 1 ms resume timer (a pipelined READ may have run the parked request first); its expiry is the idle timeout */
          EV_SET(&evs[0], client_fd, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0,
                 to_ms, ctx_tcp);
          int nev = 1;
          if (writing) {
            EV_SET(&evs[1], client_fd, EVFILT_WRITE, EV_ADD, 0, 0, ctx_tcp);
            nev = 2;
          } else if (ctx_tcp->quota_yield) {
            EV_SET(&evs[1], client_fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, ctx_tcp);
            nev = 2;
          }
          if (kevent(kq, evs, nev, NULL, 0, NULL) != 0 && writing) tcp_client_close(kq, client_fd, ctx_tcp, ev_list, i, n_events);   /* (nobody would send the rest) */
        }
      }
    }
    if (pass.adm_nwait > 0) own_udp += worker_admit_resume(&pass, be_reply_fd);   /* (0.7 reply admission: what was left waiting, if the replies no longer wait) */
    if (steal_active && own_udp >= UDP_BATCH_SIZE) {
      /* 0.7 work stealing: this turn read a full batch or more of its own: it has its own work and does not look at the others (with many flows
       * every worker is here near saturation, and pays nothing for the others' marks).  Not "no own query at all": a worker with a few flows of its
       * own reads one or two queries nearly every turn and would never help.  It sleeps as usual; a worker that falls behind can wake it */
      steal_mode = STEAL_BLOCK;
    } else if (steal_active) {
      /* 0.7 work stealing: less than a batch of its own this turn (served above); now one batch of a busy worker's socket, answered on this worker's
       * pair and socket of the same address (worker_udp_steal()), and the next kevent() looks at its own sockets again before any further batch */
      int steal_addr = -1, got = 0;
      const int victim = steal_pick(w, &steal_addr);
      if (victim >= 0) got = worker_udp_steal(&pass, victim, steal_addr, be_reply_fd);   /* (the pass's flags: this turn's snapshot, above) */
      else if (victim == STEAL_PICK_PAUSED) got = STEAL_ADMIT_CLOSED;   /* (only paused sockets it may not read: as below) */
      /* (its own replies wait for its router, or nothing it may read: it cannot help now, and polling every STEAL_POLL_US would take CPU from the
       * router that is behind: review of R-I6, of #402) */
      steal_mode = steal_thief_step(&steal_thief, w, got);
    }
    if (park_on) park_service(&pass, kq);        /* D1a: wake-ups, deadlines, the parked requests that are done */
  }
  /* 0.7: the only way out of the loop is a kqueue that failed KQ_TRIES times in a row with work stealing on (worker_kq_recover()).  Its UDP
   * sockets stay open and are marked busy for good, so the other workers read them; before, the exit cleared the marks and the kernel's share of the
   * clients for these sockets went unanswered without a word until a restart.  Its TCP listeners and connections are closed
   * (the kernel gives new connections to the other workers' listeners). */
  const int orphaned = steal_active ? steal_owner_orphan(w) : 0;
  if (steal_active) steal_register(w, -1);       /* (no wake-up goes to the kqueue once it is closed) */
  tcp_rest_take(w, kq, true);
  worker_tcp_close_all(kq);
  for (int i = 0; i < watch.ntcp; i++) close(watch.tcp_lfd[i]);
  if (park_on) {
    park_unregister_worker(ctx->thread_id);
    park_free(&park);
  }
  syslog(LOG_CRIT, "[Backend] worker %d gave up after %d failures of its kqueue in a row: the other workers read its %d UDP socket(s) from now on "
         "(it reads nothing, and they poll every %u us instead of sleeping); its %d TCP listener(s) are closed.  Restart the server to have it back",
         w, kq_fails, orphaned, STEAL_POLL_US, watch.ntcp);
  if (kq >= 0) close(kq);
  free(tcp_res_buf);
  pthread_exit(NULL);
}

// ============================================================================
// 12. Control Thread
// ============================================================================
typedef enum {
  CTRL_STATE_NEW,
  CTRL_STATE_AUTH_WAIT,
  CTRL_STATE_CMD_WAIT,
  CTRL_STATE_PARKED  /* B6a: `reload <zone>` of a database zone, waiting for the loader's answer (see db_ingest_reload) */
} ctrl_state_t;

typedef struct ctrl_client {
  int fd;
  ctrl_state_t state;
  time_t connect_time;
  time_t last_active;
  char challenge[65];
  char key_name[128];     /* CMD_WAIT: the key that authenticated ("(main)" = the unnamed secret) */
  uint32_t perm;          /* CMD_WAIT: a copy of that key's CTLP_* mask; a reconfig does not change an open connection */
  char buf[1024];
  size_t buf_len;
  uint64_t req_id;       /* PARKED: the reload request this client waits for */
  time_t park_deadline;  /* PARKED: answer "timeout" at this time (db-reload-timeout) */
  struct ctrl_client *next;
} ctrl_client_t;

static ctrl_client_t *g_ctrl_clients = NULL;
#define CTRL_PARK_MAX 32 /* parked clients: bounded, so the request rings never fill (dns_db_ingest.c) */
#define CTL_NOTIFY_RESP_BUDGET 64 /* (R2-9) the NOTIFY answers the control thread takes from the workers in one wake-up */
#define CTRL_LISTEN_RESUME 2 /* (R2-2) the ident of the one-shot timer that turns the control socket on again after EMFILE / ENFILE (control_listen_pause(); the 1 s timer is ident 1) */
static int g_ctrl_parked = 0;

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
      close(c->fd);
      free(c);
      return;
    }
    p = &(*p)->next;
  }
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
  if (strstr(buf, item)) return;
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
  if (addrs_differ) append_list_item(buf, sz, "bind-address");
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
  if (str_differs(o->user, n->user)) append_list_item(buf, sz, "user");
  if (str_differs(o->group, n->group)) append_list_item(buf, sz, "group");
  if (str_differs(o->pid_file, n->pid_file)) append_list_item(buf, sz, "pid-file");
  if (n->directory_changed) append_list_item(buf, sz, "directory");
  if (o->udp_recvbuf_size != n->udp_recvbuf_size) append_list_item(buf, sz, "udp-recvbuf-size");
  if (o->udp_sndbuf_size != n->udp_sndbuf_size) append_list_item(buf, sz, "udp-sndbuf-size");
  if (o->tcp_window != n->tcp_window) append_list_item(buf, sz, "tcp-window");
  if (cfg_tcp_rcvbuf(o) != cfg_tcp_rcvbuf(n) || cfg_tcp_sndbuf(o) != cfg_tcp_sndbuf(n)) append_list_item(buf, sz, "tcp-receive-buffer / tcp-send-buffer");
  if (o->response_cache_size != n->response_cache_size) append_list_item(buf, sz, "response-cache-size");
  if (o->router_threads != n->router_threads) append_list_item(buf, sz, "router-threads");
  if (o->worker_threads != n->worker_threads) append_list_item(buf, sz, "worker-threads");
  if (o->udp_receive != n->udp_receive) append_list_item(buf, sz, "udp-receive");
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
 * forwarders (forward-timeout, one budget for all of them), plus a margin; at least RELOAD_WAIT_MIN_MS, at most RELOAD_WAIT_MAX_MS (a reader that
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
 * the wait is sized from the larger of the two (a reload that removed a slow program zone still waits for its queries) */
STATIC_TEST int reload_previous_readers_wait_ms(void) {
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
STATIC_TEST config_reload_result_t perform_config_reload_ext(bool skip_unchanged) {
  return perform_config_reload_wait(skip_unchanged, reload_previous_readers_wait_ms());
}

static config_reload_result_t perform_config_reload_wait(bool skip_unchanged, int readers_wait_ms) {
  config_reload_result_t res;
  memset(&res, 0, sizeof(res));
  char *config_str = read_entire_file(g_config_path, NULL, NULL);
  if (!config_str) {
    res.status = CONFIG_RELOAD_READ_ERROR;
    snprintf(res.detail, sizeof(res.detail), "cannot read %s", g_config_path ? g_config_path : "(no configuration file)");
    syslog(LOG_ERR, "[Config] Reload failed: %s; keeping the current configuration.", res.detail);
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
  if (!rcu_writer_try_wait(g_config_db.retire_epoch, readers_wait_ms)) {
    res.status = CONFIG_RELOAD_POSTPONED;
    snprintf(res.detail, sizeof(res.detail), "readers of the previous configuration are still active");
    free(config_str);
    return res;
  }
  config_standby_reap(false); /* 周期処理がまだ解放していなければここで (待ったので必ず解放できる) */

  free_server_config_fields(standby);
  if (parse_named_conf_ext(config_str, g_config_path, standby) != 0) {
    res.status = CONFIG_RELOAD_PARSE_ERROR;
    snprintf(res.detail, sizeof(res.detail), "configuration error in %s (see syslog)", g_config_path);
    syslog(LOG_ERR, "Failed to reload configuration: parse error.");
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
           "[Config] Reload rejected: running as root but new configuration has no 'user' directive in options{}.");
    fprintf(stderr,
           "[ERROR] Reload rejected: running as root but new configuration has no 'user' directive in options{}.\n");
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
    syslog(LOG_ERR, "[Config] Reload rejected: one or more log files could not be opened; "
                    "keeping the current configuration.");
    fprintf(stderr, "[ERROR] Reload rejected: one or more log files could not be opened; "
                    "keeping the current configuration.\n");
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
  /* 応答キャッシュの鍵に入る: 設定が変われば以前の応答 (minimal-responses 等に依存) は引かれない */
  standby->generation = (active ? active->generation : 0) + 1;
  db_store_views_change(active, standby);               /* (before a query can see a view that is back) */
  g_config_db.retire_epoch = rcu_writer_publish(&g_config_db.active, standby);
  g_config_db.standby_pending = true; /* 退いた設定 (旧 active) は猶予期間の後で config_standby_reap() が解放する */
  g_last_configured_time = time(NULL);
  // dnstap の接続先は起動時のみだが、出力するメッセージ種別はリロードで反映できる
  if (standby->dnstap.enabled) {
    dnstap_set_message_types(standby->dnstap.log_auth_query, standby->dnstap.log_auth_response);
  }
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Config] %s: configuration generation %llu published; logging %s; the zones are rebuilt now (%s)",
             skip_unchanged ? "reconfig" : "reload", (unsigned long long)standby->generation,
             strstr(res.restart_needed, "logging") ? "unchanged until a restart" : "taken from the new configuration",
             skip_unchanged ? "zone files whose mtime and size are unchanged are not read" : "every zone file is read");
  struct timespec rz0, rz1;
  clock_gettime(CLOCK_MONOTONIC, &rz0);
  res.zones_failed = rebuild_zone_db_from_config_ext(standby, skip_unchanged, res.detail, sizeof(res.detail));
  if (none_changed) atomic_store_explicit(&g_catalog_recheck, true, memory_order_release);      /* (the next tick looks at the members of the catalogs again) */
  clock_gettime(CLOCK_MONOTONIC, &rz1);
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Config] %s: zones rebuilt in %lld ms, %d failed to load", skip_unchanged ? "reconfig" : "reload",
             (long long)((rz1.tv_sec - rz0.tv_sec) * 1000 + (rz1.tv_nsec - rz0.tv_nsec) / 1000000), res.zones_failed);
  /* beta design 4.5: the loader gets a CONFIG with the new generation.  After the snapshot: the ingest thread answers it
   * with a walk of the registry (reeval_settings()) under the rebuild lock, which the rebuild would otherwise wait for. */
  db_ingest_config_changed();
  if (res.zones_failed < 0) {
    res.zones_failed = 0;
    snprintf(res.detail, sizeof(res.detail), "zone database could not be rebuilt (out of memory)");
    res.status = CONFIG_RELOAD_ZONE_ERRORS;
  } else if (res.zones_failed > 0) {
    res.status = CONFIG_RELOAD_ZONE_ERRORS;
  }
  /* 0.6.2: the plugins follow the new configuration (the manager starts and stops them, dns_plugin_sup.c): a new program zone gets one,
   * a changed fingerprint a new one (the old one answers until the new one is up), a removed zone's plugin is stopped, an unchanged one is
   * left alone and gets the RELOAD line with program-reload-line yes */
  plug_backend_reconfigure(standby);
  if (res.restart_needed[0])
    syslog(LOG_WARNING, "[Config] Reload: changed settings take effect only after a restart: %s", res.restart_needed);
  if (res.status == CONFIG_RELOAD_ZONE_ERRORS)
    syslog(LOG_ERR, "[Config] Configuration reloaded, but %d zone(s) failed to load: %s",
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
static bool g_db_reload_force;            /* 0.7 WP7b: the full reload that is being run (or postponed) is `reload -force`: control thread only */
static config_reload_result_t run_config_reload(bool skip_unchanged, bool ask_db, bool retry, uint64_t *db_rid) {
  if (db_rid) *db_rid = 0;
  bool full = !skip_unchanged || g_reload_pending_full;
  ask_db = ask_db || g_reload_pending_db;
  const bool was_pending = g_reload_pending;
  /* a reload while one is postponed is merged into it (full, the database request): only the short try, so that n commands do not stack n waits
   * on the control thread; the answer is "postponed" again unless the readers have left */
  config_reload_result_t r = perform_config_reload_wait(!full, retry || was_pending ? RELOAD_RETRY_TRY_MS : reload_previous_readers_wait_ms());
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
  if (ask_db && (r.status == CONFIG_RELOAD_OK || r.status == CONFIG_RELOAD_ZONE_ERRORS) && db_ingest_enabled()) {
    const uint64_t rid = db_ingest_reload(true, NULL, NULL, g_db_reload_force);
    g_db_reload_force = false;
    if (db_rid) *db_rid = rid;
  }
  return r;
}

#define CTRL_RELOAD_REPLY_SIZE 768

/* ---- 0.7 M2: the debug level and the logging runtime in the other processes of the server ----
 * The Backend owns both (karictl trace / notrace / reload are commands of its control channel).  After a change the control thread sends the
 * KLS1 record (dns_log_state.h) to the manager (the plugin control pair), to every Frontend router (the IPC pair of worker 0) and to the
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
  return sendmsg(g_ipc_fds[r][0][1], &mh, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)(sizeof(hdr) + n);
}

/* The most bytes of a record: the manager and the routers get it as one unix datagram, and the kernel refuses a datagram above net.local.dgram.maxdgram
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
    if (g_plug_ctrl_fd < 0 || send(g_plug_ctrl_fd, rec, n, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)n || auxlog_gave_up("manager", errno))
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

/* D-13: reload / reconfig の応答。失敗は "ERROR ..." にして karictl が終了コード 3 を返せるようにする */
static int format_reload_reply(const config_reload_result_t *r, const char *ok_text, char *buf, size_t sz) {
  char note[sizeof(r->restart_needed) + 32] = "";
  if (r->restart_needed[0])
    snprintf(note, sizeof(note), " (restart needed for: %s)", r->restart_needed);
  int n;
  switch (r->status) {
  case CONFIG_RELOAD_OK:
    n = snprintf(buf, sz, "%s%s\n", ok_text, note);
    break;
  case CONFIG_RELOAD_ZONE_ERRORS:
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
#define CTL_REPLY_MS 10000
static bool ctl_send_until(int fd, const void *buf, size_t len, int64_t deadline_ms) {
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

static bool ctl_send_all(int fd, const void *buf, size_t len) {
  return ctl_send_until(fd, buf, len, dns_mono_ms() + CTL_REPLY_MS);
}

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

/* B6a: an answer of the database loader for a parked `reload <zone>` client (control thread) */
static void control_db_results(void) {
  db_reload_result_t r;
  while (db_ingest_reload_result(&r)) {
    ctrl_client_t *c = g_ctrl_clients;
    while (c && !(c->state == CTRL_STATE_PARKED && c->req_id == r.id)) c = c->next;
    if (!c) continue; /* the client left or timed out: nothing to do */
    char reply[sizeof(r.text) + 16];
    int n = snprintf(reply, sizeof(reply), "%s %s\n", r.ok ? "OK" : "ERROR", r.text);
    (void)ctl_send_all(c->fd, reply, snprintf_len(n, sizeof(reply)));
    syslog(LOG_NOTICE, "[Control] reload of a database zone answered: %s", r.text);
    c->state = CTRL_STATE_CMD_WAIT; /* it is no longer waiting: free_ctrl_client() must not cancel the finished request */
    g_ctrl_parked--;
    free_ctrl_client(c->fd);
  }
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

static void control_zone_notify_queue(void) {
  char view[KARIDNS_VIEW_NAME_MAX], zone[256];
  dbreg_notify_sweep();
  for (int n = 0; n < 256 && dbreg_notify_pop(view, sizeof(view), zone, sizeof(zone)); n++) notify_zone_by_name(view, zone);
  for (int n = 0; n < 256 && notify_wait_pop(view, sizeof(view), zone, sizeof(zone)); n++) notify_zone_by_name(view, zone);        /* (the NOTIFYs that waited for a zone of the store) */
}

/* The control thread's tick for a zone: a manual NOTIFY (karictl notify) that was asked for.  notify-delay (BIND 9.20 ARM): the delay between two sets of NOTIFY messages for a
 * zone; a request inside it waits. */
static void tick_manual_notify(zone_db_entry_t *entry, server_config_t *active, time_t now) {
  if (!atomic_exchange_explicit(&entry->notify_now, false, memory_order_acquire)) return;
  if (now < zone_xr(entry)->notify_next) {
    atomic_store_explicit(&entry->notify_now, true, memory_order_release);
    atomic_fetch_add_explicit(&g_zone_notify_pending, 1, memory_order_release);
  } else {
    xfr_eff_t nd;
    xfr_opts_effective(active, zone_entry_config(active, entry), zone_vname(entry), &nd);
    zone_x_t *nx = zone_x_need(entry);
    if (nx) nx->notify_next = now + (time_t)nd.notify_delay;
    syslog(LOG_INFO, "[Control] Executing manual NOTIFY for %s", entry->domain);
    send_notify_to_all(entry);
  }
}

typedef struct { server_config_t *active; time_t now; } manual_notify_walk_t;
static bool manual_notify_walk_fn(zdir_elem_t *ael, void *ud) {
  const manual_notify_walk_t *mw = ud;
  zone_db_entry_t *aentry = zdir_entry(ael);
  if (aentry) tick_manual_notify(aentry, mw->active, mw->now);        /* (a request is taken once: a second look at the zone does nothing) */
  return true;
}

/* B6a: parked clients whose db-reload-timeout has passed get an error; the request is forgotten */
static void control_park_timeouts(time_t now) {
  ctrl_client_t *c = g_ctrl_clients;
  while (c) {
    ctrl_client_t *next = c->next;
    if (c->state == CTRL_STATE_PARKED && now >= c->park_deadline) {
      static const char msg[] = "ERROR timeout: the database loader did not answer within db-reload-timeout; "
                                "the reload may still be applied (see 'karictl dbstatus')\n";
      (void)ctl_send_all(c->fd, msg, sizeof(msg) - 1);
      syslog(LOG_WARNING, "[Control] reload of a database zone timed out (request %llu)", (unsigned long long)c->req_id);
      free_ctrl_client(c->fd); /* cancels the request */
    }
    c = next;
  }
}

/* `rollback <zone> [view] [local]` for the zone entry e (zcfg: its zone { } block, NULL for a zone of the database): the refusals that depend on the kind of
 * zone, then zone_rollback(); one line of reply on cfd. */
STATIC_TEST void ctrl_rollback_zone(int cfd, zone_db_entry_t *e, const zone_config_t *zcfg, bool local) {
  char reply[256];
  int rl;
  if (zcfg && zcfg->is_catalog) {
    rl = snprintf(reply, sizeof(reply), "ERROR a catalog zone cannot be rolled back (its members would have to be redone)\n");
  } else if (zcfg && zcfg->type && strcasecmp(zcfg->type, "program") == 0) {
    rl = snprintf(reply, sizeof(reply), "ERROR a program zone cannot be rolled back (the plugin owns its data)\n");
  } else if (zcfg && zcfg->type && strcasecmp(zcfg->type, "master") != 0 && strcasecmp(zcfg->type, "primary") != 0) {
    rl = snprintf(reply, sizeof(reply), "ERROR %s\n", zone_rollback_text(ZRB_NOT_PRIMARY));
  } else {
    uint32_t ns = 0, from = 0;
    zone_rollback_result_t rr = zone_rollback(e, local, &ns, &from);
    if (rr == ZRB_OK)
      rl = snprintf(reply, sizeof(reply), "OK rolled back%s: serial %u (was %u)%s\n", local ? " (local)" : "", ns, from,
                    local ? "; the secondaries do not follow" : "");
    else
      rl = snprintf(reply, sizeof(reply), "ERROR %s\n", zone_rollback_text(rr));
  }
  (void)ctl_send_all(cfd, reply, snprintf_len(rl, sizeof(reply)));
}

/* karictl retransfer, reload of a secondary: the next refresh takes the whole zone whatever its serial.  The tick sets the serial to 0 when it starts that refresh, not here: a
 * transfer that runs now installs its version with its own serial, which would undo it, and its stored copy is made by that serial (dns_xfr_store.c pin_active()) */
static void zone_retransfer_ask(zone_db_entry_t *e) {
  zone_x_t *x = zone_x_need(e);
  if (x) atomic_store_explicit(&x->xfr_retransfer, true, memory_order_release);
  atomic_store_explicit(&e->refresh_now, true, memory_order_release);
}

/* D17-2 / B6a: a command about a zone that is not in karidns.conf, which may be a zone of the database.  Returns true
 * when it was answered (or the client was parked), false when there is no such DB zone ("zone not found").  The registry
 * is looked at without any wait for the loader; `reload` hands the request to the ingest thread and parks the client. */
static bool db_zone_command(ctrl_client_t *c, const char *cmd, const char *zone, const char *view_arg, bool force /* reload: force; rollback: local */) {
  int cfd = c->fd;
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
  dbreg_info_t info[2];
  int n = dbreg_find_info(view_arg, zone, info, 2);
  /* B6b: `reload <zone>` with several views that take database zones and none named asks every one of them: a mapping
   * (karidns_domain_views) may have moved the zone to another view, which only the loader can tell */
  bool all_views = false;
  char view[KARIDNS_VIEW_NAME_MAX];
  if (is_reload && !view_arg) {
    char why0[200];
    all_views = db_ingest_pick_view(NULL, view, sizeof(view), why0, sizeof(why0)) && !view[0];
  }
  if (n >= 2 && !all_views) {
    char m[160];
    int l = snprintf(m, sizeof(m), "ERROR zone exists in multiple views; specify view (e.g. '%s <zone> <view>')\n", cmd);
    (void)ctl_send_all(cfd, m, snprintf_len(l, sizeof(m)));
    return true;
  }
  if (n == 0 && !is_reload) return false;
  if (all_views) {
    /* view stays empty: dns_db_ingest.c asks every view that takes database zones */
  } else if (n == 1) {
    snprintf(view, sizeof(view), "%s", info[0].view);
  } else { /* not in the registry yet: a zone added to the database; ask the loader for it */
    char why[200];
    if (!db_ingest_pick_view(view_arg, view, sizeof(view), why, sizeof(why))) {
      char m[300];
      int l = snprintf(m, sizeof(m), "ERROR zone not found (%s)\n", why);
      (void)ctl_send_all(cfd, m, snprintf_len(l, sizeof(m)));
      return true;
    }
  }
  if (is_reload) {
    if (g_ctrl_parked >= CTRL_PARK_MAX) {
      static const char msg[] = "ERROR too many reloads are waiting for the database loader; try again later\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
      return true;
    }
    uint64_t id = db_ingest_reload(false, view, zone, force);
    if (id == 0) {
      static const char msg[] = "ERROR cannot queue the reload request for the database loader\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
      return true;
    }
    syslog(LOG_NOTICE, "[Control] Received reload command for database zone: %s (%s%s)%s", zone,
           all_views ? "every view" : "view ", view, force ? ", force" : "");
    c->state = CTRL_STATE_PARKED;
    c->req_id = id;
    c->park_deadline = time(NULL) + (time_t)tmo;
    g_ctrl_parked++;
    return true;
  }
  const dbreg_info_t *zi = &info[0];
  if (strcmp(cmd, "rollback") == 0) {
    zone_db_snapshot_t *rbsnap = acquire_retained_zone_snapshot();
    bool rbheld = false;
    zone_db_entry_t *rbe = rbsnap ? dbreg_ctl_entry(rbsnap, zi->view, zone, &rbheld) : NULL;
    if (rbe) {
      ctrl_rollback_zone(cfd, rbe, NULL, force);
      if (rbheld) xfr_entry_release(rbe);
    } else if (zi->store_state) {
      /* a zone of the zone store that is not in memory: the version before the last one is kept with the zone in memory (the store holds the current image only), so there is nothing to go back to */
      static const char msg[] = "ERROR the zone is in the zone store and not in memory: it has no previous version to roll back to (read it with `karictl reload` or ask for it first; a rollback needs the version it replaced)\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
    } else if (zi->shadowed) {
      static const char msg[] = "ERROR zone is not served from the database (hidden by another zone of the same name); nothing to roll back\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
    } else {
      /* memory-limit took the data out (D1a): the version it replaced went with it */
      static const char msg[] = "ERROR the zone was taken out of memory; nothing to roll back (the previous version is kept with the zone in memory only)\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
    }
    if (rbsnap) release_zone_snapshot(rbsnap);
    return true;
  }
  if (strcmp(cmd, "zonestatus") == 0) {
    char m[1100];
    const char *res = zi->shadowed ? (zi->shadow_by == DBREG_SH_CATALOG ? "shadowed (hidden by a catalog member)"
                                      : zi->shadow_by == DBREG_SH_VIEW  ? "shadowed (the view says \"database none;\")"
                                                                        : "shadowed (hidden by a zone in karidns.conf)")
                                   : (zi->last_result == DBREG_REJECTED ? "rejected" : "applied");
    /* B8t-2: a database secondary with settings received from its primary */
    bool rx_on = false;
    char rbtxt[160];
    rbtxt[0] = '\0';
    char sttxt[480];                                 /* 0.7 P4 (secondary store 11): a database secondary's copy in the store, its refresh times and, when it is expired, how it answers */
    sttxt[0] = '\0';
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
          (void)xfr_store_zonestatus(ze, zcfg, sttxt, sizeof(sttxt));
          release_config_snapshot(zcfg);
          rcu_aux_read_unlock();
        }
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
    (void)ctl_send_all(cfd, m, (size_t)l);
    return true;
  }
  if (strcmp(cmd, "notify") == 0) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    bool nheld = false;
    zone_db_entry_t *e = snap ? dbreg_ctl_entry(snap, zi->view, zone, &nheld) : NULL;
    if (e) {
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s)", zone, zi->view);
      zone_notify_request(e);
      if (nheld) xfr_entry_release(e);
      (void)ctl_send_all(cfd, "OK\n", 3);
    } else if (zi->shadowed) {
      const char *msg = zi->shadow_by == DBREG_SH_VIEW ? "ERROR zone is not served from the database (the view says \"database none;\")\n"
                                                       : "ERROR zone is not served from the database (hidden by another zone of the same name)\n";
      (void)ctl_send_all(cfd, msg, strlen(msg));
    } else if (zi->store_state) {
      /* a zone of the zone store that is not in memory: it is asked for in the background and its NOTIFY is sent when it is there (the wait table of the control thread, as for a NOTIFY whose zone was detached) */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: it is attached first)", zone, zi->view);
      notify_zone_by_name(zi->view, zone);
      static const char okmsg[] = "OK (the zone is not in memory: it is attached first)\n";
      (void)ctl_send_all(cfd, okmsg, sizeof(okmsg) - 1);
    } else if (notify_zone_by_name(zi->view, zone)) {
      /* a zone whose data is out of memory (memory-limit, D1a): sent from the apex of its summary, as when it changes there (notify_send_nonresident()).  A name server whose
       * address the apex does not give (an apex made from the image of a zone that left memory, or none for this serial) waits for the zone that holds it, or for this zone, to
       * be read as a query reads it (the control thread's wait table).  Until 0.7 the command answered that the zone was hidden and sent nothing */
      syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s (database zone, view %s, not in memory: sent from its apex)", zone, zi->view);
      static const char okmsg[] = "OK (the zone is not in memory: sent from its apex)\n";
      (void)ctl_send_all(cfd, okmsg, sizeof(okmsg) - 1);
    } else {
      /* the registry has a record of the zone but no version of it is served (rejected before one was applied) */
      static const char msg[] = "ERROR the zone has no version loaded from the database (see 'karictl dbstatus <zone>'); nothing to notify\n";
      (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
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
    (void)ctl_send_all(cfd, "OK\n", 3);
  } else {
    static const char msg[] = "ERROR zone is a primary zone from the database; read it again with 'karictl reload <zone>'\n";
    (void)ctl_send_all(cfd, msg, sizeof(msg) - 1);
  }
  if (rsnap) release_zone_snapshot(rsnap);
  return true;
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
}

/* obspage: one page of zones, found in O(page) from a cursor.  The order is the order of the zone directories: the views in the order of the
 * snapshot, and in a view the slots of its open-addressing table (zdir_iter_at()), which is the order of the names' hashes, not alphabetical.
 * The cursor is "<view>.<slot>.<table id>"; the table id is made from the address and the size of the table the cursor points into, so a
 * cursor from before a reload that built new directories (or a table that grew) is refused: OBSPAGE_STALE.  A zone added or removed in
 * place between two pages may or may not be seen (the walk is not a point-in-time copy).  One call looks at no more than OBSPAGE_SCAN_MAX
 * slots (a glob that matches little returns a short page with a cursor), so the control thread is never held for a whole directory. */
#define OBSPAGE_SCAN_MAX 65536

static uint64_t obs_tab_id(const zdir_tab_t *t) {
  return t ? ((uint64_t)(uintptr_t)t * 0x9e3779b97f4a7c15ull) ^ (uint64_t)t->cap : 0;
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
      if (dbdir()->attach_tab_id() != (uint64_t)ct) return OBSPAGE_STALE;
      v = (size_t)cv;
      slot = (size_t)cs;
    } else {
      if (!snap || cv >= snap->view_count) return OBSPAGE_STALE;
      zdir_iter_t it;
      zdir_iter_init(&it, &snap->views[cv]);
      if (obs_tab_id(it.tab) != (uint64_t)ct || (it.tab && cs > it.tab->cap)) return OBSPAGE_STALE;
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
    else if (cursor_cap) snprintf(cursor_out, cursor_cap, "%zu.%zu.%llx", snap->view_count, slot, (unsigned long long)dbdir()->attach_tab_id());
  } else if (!snap || v >= snap->view_count) {
    done = true;
  }
  if (!done && cursor_cap && (!snap || v < snap->view_count)) {
    zdir_iter_t it;
    zdir_iter_init(&it, &snap->views[v]);
    snprintf(cursor_out, cursor_cap, "%zu.%zu.%llx", v, slot, (unsigned long long)obs_tab_id(it.tab));
  }
  *out = page;
  *n_out = n;
  return 0;
}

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
    syslog(LOG_WARNING, "[Control] alert: %s on %s: %s above %g", alert_kind_name(kind), c->scope, val, limit);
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

  /* O-18: main() の起動処理 (権限降格・Capsicum 突入) が終わるまで、制御コマンド・SIGHUP・
   * タイマーを処理しない。reload は設定の読み込みやログの所有者の引き渡しを行うので、
   * 起動途中の main() と並行して走らせない。kqueue の登録は済ませてあるので、その間の
   * 接続や SIGHUP は待たされるだけで失われない。 */
  while (!atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire))
    usleep(1000);

  struct kevent ev_list[4];
  bool plug_watched = true;            /* (the plugin control socket: until the manager's end of it closed) */
  int kq_fails = 0;                    /* (0.7: failed waits in a row: control_kq_rebuild()) */
  static kq_rl_t kq_rl;
#ifdef KARIDNS_TEST_EVICT
  const int64_t test_kq_start = test_kq_now_ms();
  int test_kq_done = 0;
#endif
  while (!TEST_THREADS_STOPPING()) {   /* (the timer above wakes the loop every second) */
#ifdef KARIDNS_TEST_EVICT
    int n = test_kq_fail_now(&g_test_kq_fail_ctrl, 0, test_kq_start, &test_kq_done) ? -1 : kevent(kq, NULL, 0, ev_list, 4, NULL);
#else
    int n = kevent(kq, NULL, 0, ev_list, 4, NULL);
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
      kq_swap(&kq, nkq, err);
      syslog(LOG_WARNING, "[Control] watching the control socket on a new kqueue (%d control connection(s))", control_clients_open());
      continue;
    }
    kq_fails = 0;
    for (int i = 0; i < n; i++) {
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
            close(cfd);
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
              close(cfd);
              continue;
            }
          } else {
            close(cfd);
            continue;
          }

          cap_rights_t rights;
          cap_rights_init(&rights, CAP_RECV, CAP_SEND, CAP_EVENT, CAP_GETSOCKOPT);
          if (!limit_fd_rights(cfd, &rights, "control connection")) {   /* (logged; review 2026-11-23 A-L1: a connection with wide rights is not served) */
            close(cfd);
            continue;
          }

          ctrl_client_t *c = calloc(1, sizeof(ctrl_client_t));
          if (!c) {
              syslog(LOG_ERR, "[Control] OOM allocating ctrl_client_t; dropping connection");
              close(cfd);
              continue;
          }
          c->fd = cfd;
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
          ssize_t pr = ctl_eof ? 0 : recv(cfd, junk, sizeof(junk), 0);
          if (pr == 0 || (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) free_ctrl_client(cfd);
          continue;
        }
        /* 行の処理後は buf_len < sizeof(c->buf) - 1 (改行の無いまま満杯になったクライアントは下で切断する) */
        size_t space_left = sizeof(c->buf) - c->buf_len - 1;
        ssize_t r = recv(cfd, c->buf + c->buf_len, space_left, 0);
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
            /* 0.7 M3: the result of the challenge, by the key's name only (never the secret, the challenge's HMAC or the line the client sent) */
            if (auth_ok) {
              logev_post(LOGC_SECURITY, 3, NULL, 0, "[Control] connection %d: authenticated with key \"%s\"", cfd, c->key_name);
              if (!ctl_send_all(cfd, "OK\n", 3)) {
                free_ctrl_client(cfd);
                continue;
              }
              c->state = CTRL_STATE_CMD_WAIT;
            } else {
              logev_post(LOGC_SECURITY, 1, NULL, 0, "[Control] connection %d: authentication failed (%s); the connection is closed", cfd,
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

            if (!allowed) {
              /* answered above */
            } else if (strcmp(cmd, "reload") == 0) {
              if (arg && strlen(arg) > 0 && !all_force) {
                char canon_buf[256];
                const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
                zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
                server_config_t *active = acquire_config_snapshot();
                zone_lookup_result_t lr = {0};
                int nmatches = lookup_zone_across_views(snap, active, canon_arg, view_arg, &lr);
                if (nmatches == 0) {
                  if (db_zone_command(c, cmd, canon_arg, view_arg, want_force)) {
                    /* answered or parked (D17-2) */
                  } else {
                    syslog(LOG_ERR, "[Control] Command 'reload' failed: zone '%s' not found", canon_arg);
                    (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                  }
                } else if (nmatches > 1) {
                  static const char multi[] = "ERROR zone exists in multiple views; specify view (e.g. 'reload <zone> <view>')\n";
                  (void)ctl_send_all(cfd, multi, sizeof(multi) - 1);
                } else if (lr.entry && lr.zcfg) {
                  syslog(LOG_NOTICE, "[Control] Received targeted reload command for zone: %s", canon_arg);
                  if (lr.zcfg->type && (strcmp(lr.zcfg->type, "master") == 0 || strcmp(lr.zcfg->type, "primary") == 0)) {
                    reload_result_t rr = RELOAD_OK;
                    const bool rb_keep = !want_force && lr.entry && lr.zcfg->file && zone_rollback_keeps_file(lr.entry, lr.zcfg->file);
                    if (rb_keep) {
                        /* karictl rollback: reading the unchanged file again would bring back the data that was rolled back */
                        syslog(LOG_NOTICE, "[Control] zone %s was rolled back and its file has not changed: keeping the rolled-back version", lr.zcfg->domain);
                        static const char kept[] = "OK kept the rolled-back version: the file has not changed since (reload <zone> force reads it again)\n";
                        (void)ctl_send_all(cfd, kept, sizeof(kept) - 1);
                    } else rr = reload_master_zone(lr.entry, lr.zcfg);
                    if (!rb_keep) switch (rr) {
                        case RELOAD_OK:
                            syslog(LOG_NOTICE, "[Control] Targeted reload successful for %s", lr.zcfg->domain);
                            if (lr.zcfg->is_catalog) {
                                void catalog_process_membership(zone_db_entry_t *catalog_entry, const zone_config_t *catalog_cfg, const char *view_name);
                                catalog_process_membership(lr.entry, lr.zcfg, lr.view_name);
                            }
                            (void)ctl_send_all(cfd, "OK reloaded\n", 12);
                            break;
                        case RELOAD_ERR_FILE_READ:
                            (void)ctl_send_all(cfd, "ERROR file read error\n", 22);
                            break;
                        case RELOAD_ERR_PARSE:
                            (void)ctl_send_all(cfd, "ERROR parse error\n", 18);
                            break;
                        case RELOAD_ERR_MISSING_SOA:
                            (void)ctl_send_all(cfd, "ERROR missing SOA\n", 18);
                            break;
                    }
                  } else if (lr.zcfg->type && (strcasecmp(lr.zcfg->type, "slave") == 0 || strcasecmp(lr.zcfg->type, "secondary") == 0)) {
                    syslog(LOG_NOTICE, "[Control] Triggering retransfer for slave zone %s on reload", lr.zcfg->domain);
                    zone_retransfer_ask(lr.entry);
                    (void)ctl_send_all(cfd, "OK reloaded (slave)\n", 20);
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
                    (void)ctl_send_all(cfd, msg, strlen(msg));
                  } else {
                    (void)ctl_send_all(cfd, "ERROR unknown zone type\n", 24);
                  }
                } else {
                  (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                }
                release_config_snapshot(active);
                release_zone_snapshot(snap);
              } else {
                syslog(LOG_NOTICE, "[Control] Received full reload command%s", all_force ? " (-force: the loader lists every zone again, and the mass-delete guard does not hold the sweep back)" : "");
                g_db_reload_force = all_force;
                /* B6a (design 5.2): after the configuration, ask the loader to compare its sources with the zones served (run_config_reload(); also
                 * when the reload is postponed and the tick applies it); the answer is not waited for (karictl dbstatus shows the batch) */
                uint64_t rid = 0;
                config_reload_result_t rr = run_config_reload(false, true, false, &rid);
                char reply[CTRL_RELOAD_REPLY_SIZE];
                int rlen = format_reload_reply(&rr, "OK reloaded", reply, sizeof(reply));
                if (rid && rlen > 0 && reply[rlen - 1] == '\n' && (size_t)rlen + 64 < sizeof(reply)) {
                  rlen--;
                  rlen += snprintf(reply + rlen, sizeof(reply) - (size_t)rlen, "; DB reload requested (request %llu)\n",
                                   (unsigned long long)rid);
                }
                (void)ctl_send_all(cfd, reply, (size_t)rlen);
              }
            } else if (strcmp(cmd, "reconfig") == 0) {
              syslog(LOG_NOTICE, "[Control] Received reconfig command");
              config_reload_result_t rr = run_config_reload(true, false, false, NULL);
              char reply[CTRL_RELOAD_REPLY_SIZE];
              int rlen = format_reload_reply(&rr, "OK", reply, sizeof(reply));
              (void)ctl_send_all(cfd, reply, (size_t)rlen);
            } else if (strcmp(cmd, "stop") == 0) {
              syslog(LOG_NOTICE, "[Control] Received stop command");
              udp_ipc_t msg;
              memset(&msg, 0, sizeof(msg));
              msg.sock_fd_idx = -2;
              uint8_t pkt[sizeof(msg)];
              memcpy(pkt, &msg, sizeof(msg));
              send(g_notify_ipc[1], pkt, sizeof(pkt), 0);
              (void)ctl_send_all(cfd, "OK stopping\n", 12);
              backend_shutdown(0); /* O-15: exit() は他スレッドと並行して atexit を走らせる */
            } else if (strcmp(cmd, "status") == 0) {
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

              /* "OK " and the structure in one buffer, written whole (the descriptor is non-blocking; no SCM_RIGHTS goes with it) */
              uint8_t st_reply[3 + sizeof(st)];
              memcpy(st_reply, "OK ", 3);
              memcpy(st_reply + 3, &st, sizeof(st));
              (void)ctl_send_all(cfd, st_reply, sizeof(st_reply));
            } else if (strcmp(cmd, "zonestatus") == 0 && arg) {
              char canon_buf[256];
              const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
              zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
              server_config_t *active_cfg = acquire_config_snapshot();
              zone_lookup_result_t lr = {0};
              int nmatches = lookup_zone_across_views(snap, active_cfg, canon_arg, view_arg, &lr);
              if (nmatches == 0) {
                if (!db_zone_command(c, cmd, canon_arg, view_arg, false)) {
                  syslog(LOG_ERR, "[Control] Command 'zonestatus' failed: zone '%s' not found", canon_arg);
                  (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                }
              } else if (nmatches > 1) {
                static const char multi[] = "ERROR zone exists in multiple views; specify view (e.g. 'zonestatus <zone> <view>')\n";
                (void)ctl_send_all(cfd, multi, sizeof(multi) - 1);
              } else if (lr.entry) {
                char smsg[1024];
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
                  rcu_aux_read_unlock();
                }
                (void)ctl_send_all(cfd, smsg, slen);
              } else {
                (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
              }
              release_config_snapshot(active_cfg);
              release_zone_snapshot(snap);
            } else if (strcmp(cmd, "observatory") == 0) {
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
                  zdir_elem_t **els = NULL;
                  size_t en = 0, ecap = 0;
                  zdir_iter_t it;
                  zdir_iter_init(&it, &snap->views[v]);
                  for (zdir_elem_t *el; (el = zdir_iter_next(&it));) {
                    zone_db_entry_t *e = zdir_entry(el);
                    if (!e || !view_owns_elem(el)) continue;   /* a shared zone is listed once, in its owner view */
                    if (canon_arg && !domain_names_match_ci(e->domain, canon_arg)) continue;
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
                if (dbdir() && !obs_oom) {                       /* 0.7 S3: the zones of the store that are in memory */
                  size_t pos = 0;
                  for (zdir_elem_t *el; !obs_oom && (el = dbdir()->attach_next(&pos)) != NULL;) {
                    zone_db_entry_t *e = zdir_entry(el);
                    if (!e || attached_replaced(el) || (view_arg && strcasecmp(zone_vname(e), view_arg) != 0)) continue;
                    if (canon_arg && !domain_names_match_ci(e->domain, canon_arg)) continue;
                    if (n >= cap) {
                      size_t ncap = cap ? cap * 2 : 64;
                      zone_db_entry_t **no = realloc(obs, ncap * sizeof(*no));
                      if (!no) { obs_oom = true; break; }
                      obs = no;
                      cap = ncap;
                    }
                    obs[n++] = e;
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
                (void)ctl_send_all(cfd, "ERROR out of memory\n", 20);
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
            } else if (strcmp(cmd, "stats") == 0) {
              /* karictl stats: the sums over every zone and the counters of no zone (one walk of the zone directories) */
              zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
              karidns_stats_total_t tot;
              stats_collect_totals(snap, &tot);
              if (snap) release_zone_snapshot(snap);
              uint8_t reply[3 + sizeof(tot)];
              memcpy(reply, "OK ", 3);
              memcpy(reply + 3, &tot, sizeof(tot));
              (void)ctl_send_all(cfd, reply, sizeof(reply));
            } else if (strcmp(cmd, "obspage") == 0 && arg) {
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
                static const char many[] = "ERROR pattern has more than 4 '*'\n";
                (void)ctl_send_all(cfd, many, sizeof(many) - 1);
              } else if (!tokv[1] || !*arg || *lend != '\0' || lim == 0 || lim > KARIDNS_OBSPAGE_MAX) {
                static const char usage[] = "ERROR usage: obspage <limit 1-5000> <pattern|-> <cursor|->\n";
                (void)ctl_send_all(cfd, usage, sizeof(usage) - 1);
              } else {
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
                  (void)ctl_send_all(cfd, "ERROR out of memory\n", 20);
                } else if (prc == OBSPAGE_STALE) {
                  static const char stale[] = "ERROR cursor is stale: the zones were reloaded, start the listing again\n";
                  (void)ctl_send_all(cfd, stale, sizeof(stale) - 1);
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
                  int hlen = snprintf(resp_hdr, sizeof(resp_hdr), "OK %zu %s\n", pn + fn, next[0] ? next : "-");
                  const int64_t pdeadline = dns_mono_ms() + CTL_REPLY_MS;
                  bool pok = ctl_send_until(cfd, resp_hdr, snprintf_len(hlen, sizeof(resp_hdr)), pdeadline);
                  for (size_t k = 0; pok && k < pn; k++) {
                    zone_observatory_snapshot_t snap_item;
                    memset(&snap_item, 0, sizeof(snap_item));
                    rcu_aux_read_lock();
                    fill_observatory_snapshot(page[k], active_cfg, &snap_item);
                    rcu_aux_read_unlock();
                    pok = ctl_send_until(cfd, &snap_item, sizeof(snap_item), pdeadline);
                  }
                  for (size_t k = 0; pok && k < fn; k++) {
                    zone_observatory_snapshot_t snap_item;
                    fill_fold_snapshot(&frows[k], &snap_item);
                    pok = ctl_send_until(cfd, &snap_item, sizeof(snap_item), pdeadline);
                  }
                  free(frows);
                  if (dbdir()) for (size_t k = 0; k < pn; k++) xfr_entry_release((zone_db_entry_t *)page[k]);
                }
                free(page);
                if (active_cfg) release_config_snapshot(active_cfg);
                if (snap) release_zone_snapshot(snap);
              }
            } else if (strcmp(cmd, "notify") == 0 && arg) {
              char canon_buf[256];
              const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
              zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
              server_config_t *active_cfg = acquire_config_snapshot();
              zone_lookup_result_t lr = {0};
              int nmatches = lookup_zone_across_views(snap, active_cfg, canon_arg, view_arg, &lr);
              if (nmatches == 0) {
                if (!db_zone_command(c, cmd, canon_arg, view_arg, false)) {
                  syslog(LOG_ERR, "[Control] Command 'notify' failed: zone '%s' not found", canon_arg);
                  (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                }
              } else if (nmatches > 1) {
                static const char multi[] = "ERROR zone exists in multiple views; specify view (e.g. 'notify <zone> <view>')\n";
                (void)ctl_send_all(cfd, multi, sizeof(multi) - 1);
              } else if (lr.entry) {
                syslog(LOG_NOTICE, "[Control] Received notify command for zone: %s", canon_arg);
                zone_notify_request(lr.entry);
                (void)ctl_send_all(cfd, "OK\n", 3);
              } else {
                (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
              }
              release_config_snapshot(active_cfg);
              release_zone_snapshot(snap);
            } else if (strcmp(cmd, "retransfer") == 0 && arg) {
              char canon_buf[256];
              const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
              zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
              server_config_t *active_cfg = acquire_config_snapshot();
              zone_lookup_result_t lr = {0};
              int nmatches = lookup_zone_across_views(snap, active_cfg, canon_arg, view_arg, &lr);
              if (nmatches == 0) {
                if (!db_zone_command(c, cmd, canon_arg, view_arg, false)) {
                  syslog(LOG_ERR, "[Control] Command 'retransfer' failed: zone '%s' not found", canon_arg);
                  (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                }
              } else if (nmatches > 1) {
                static const char multi[] = "ERROR zone exists in multiple views; specify view (e.g. 'retransfer <zone> <view>')\n";
                (void)ctl_send_all(cfd, multi, sizeof(multi) - 1);
              } else if (lr.entry && !lr.entry->is_secondary) {
                /* O-06: 転送元を持つのはセカンダリ (カタログのメンバーを含む) だけ。プライマリの
                 * シリアルを 0 にすると UDP IXFR や karictl zonestatus の値が壊れる。 */
                syslog(LOG_ERR, "[Control] Command 'retransfer' failed: zone '%s' is not a secondary", canon_arg);
                (void)ctl_send_all(cfd, "ERROR zone is not a secondary\n", 30);
              } else if (lr.entry) {
                syslog(LOG_NOTICE, "[Control] Received retransfer command for zone: %s", canon_arg);
                zone_retransfer_ask(lr.entry);
                (void)ctl_send_all(cfd, "OK\n", 3);
              } else {
                (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
              }
              release_config_snapshot(active_cfg);
              release_zone_snapshot(snap);
            } else if (strcmp(cmd, "rollback") == 0 && arg) {
              /* karictl rollback <zone> [view] [local]: publish the version that was served before the last reload / database install again */
              char canon_buf[256];
              const char *canon_arg = find_configured_domain(arg, canon_buf, sizeof(canon_buf));
              zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
              server_config_t *active_cfg = acquire_config_snapshot();
              zone_lookup_result_t lr = {0};
              int nmatches = lookup_zone_across_views(snap, active_cfg, canon_arg, view_arg, &lr);
              if (nmatches == 0) {
                if (!db_zone_command(c, cmd, canon_arg, view_arg, want_force)) {
                  syslog(LOG_ERR, "[Control] Command 'rollback' failed: zone '%s' not found", canon_arg);
                  (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
                }
              } else if (nmatches > 1) {
                static const char multi[] = "ERROR zone exists in multiple views; specify view (e.g. 'rollback <zone> <view>')\n";
                (void)ctl_send_all(cfd, multi, sizeof(multi) - 1);
              } else if (lr.entry && lr.zcfg) {
                ctrl_rollback_zone(cfd, lr.entry, lr.zcfg, want_force);
              } else {
                (void)ctl_send_all(cfd, "ERROR zone not found\n", 21);
              }
              release_config_snapshot(active_cfg);
              release_zone_snapshot(snap);
            } else if (strcmp(cmd, "rollback") == 0) {
              (void)ctl_send_all(cfd, "ERROR rollback needs a zone name\n", 33);
#ifdef KARIDNS_TEST_EVICT
            } else if (strcmp(cmd, "evict") == 0 && arg) {
              /* TEST ONLY (karidns-evict, never a production build): take the data of a DB zone out of memory, as eviction will (D1a) */
              char ev_view[KARIDNS_VIEW_NAME_MAX], ev_why[200], ev_msg[300];
              const char *ev_reason;
              if (!db_ingest_pick_view(view_arg, ev_view, sizeof(ev_view), ev_why, sizeof(ev_why))) ev_reason = ev_why;      /* (no database block, no such view) */
              else if (!ev_view[0]) ev_reason = "several views take zones from the database: name the view";
              else ev_reason = dbreg_test_evict_why(ev_view, arg);       /* (NULL: evicted; "no such zone in memory", or what holds the zone: a transfer, a pin, a queued NOTIFY, a reader) */
              if (!ev_reason) (void)ctl_send_all(cfd, "OK\n", 3);
              else {
                const int ev_n = snprintf(ev_msg, sizeof(ev_msg), "ERROR %s\n", ev_reason);
                (void)ctl_send_all(cfd, ev_msg, snprintf_len(ev_n, sizeof(ev_msg)));
              }
            } else if (strcmp(cmd, "xfr-delay") == 0 && arg) {
              /* TEST ONLY (as evict): the wait of the TCP zone transfer dispatch after it has read the zone (xfr_test_delay()), in ms, at most 10 s */
              char *end = NULL;
              unsigned long ms = strtoul(arg, &end, 10);
              if (end && end != arg && *end == '\0' && ms <= 10000) {
                atomic_store_explicit(&g_test_xfr_delay_ms, (uint32_t)ms, memory_order_relaxed);
                (void)ctl_send_all(cfd, "OK\n", 3);
              } else (void)ctl_send_all(cfd, "ERROR bad delay\n", 16);
            } else if (strcmp(cmd, "xfr-fail") == 0 && arg) {
              /* TEST ONLY (as evict): the failure the TCP zone transfer dispatch acts out (g_test_xfr_fail) */
              const int f = strcmp(arg, "thread") == 0 ? XD_NO_THREAD : strcmp(arg, "memory") == 0 ? XD_NO_MEMORY : strcmp(arg, "off") == 0 ? 0 : -1;
              if (f >= 0) {
                atomic_store_explicit(&g_test_xfr_fail, f, memory_order_relaxed);
                (void)ctl_send_all(cfd, "OK\n", 3);
              } else (void)ctl_send_all(cfd, "ERROR expected thread, memory or off\n", 37);
            } else if (strcmp(cmd, "rcu-hold") == 0 && arg) {
              /* TEST ONLY (as evict): an auxiliary read section held for <ms> by a thread of its own (test_rcu_hold()), at most 120 s */
              char *end = NULL;
              unsigned long ms = strtoul(arg, &end, 10);
              if (end && end != arg && *end == '\0' && ms > 0 && ms <= 120000 && test_rcu_hold((uint32_t)ms))
                (void)ctl_send_all(cfd, "OK\n", 3);
              else (void)ctl_send_all(cfd, "ERROR bad hold\n", 15);
#endif
            } else if (strcmp(cmd, "trace") == 0 || strcmp(cmd, "notrace") == 0) {
              char treply[128];
              int tl = ctrl_trace_command(cmd, arg, view_arg, treply, sizeof(treply));
              if (strncmp(treply, "OK", 2) == 0) {
                auxlog_changed();                /* 0.7 M2: the manager, the routers and the broker follow; the loader too */
                db_ingest_debug_changed();
              }
              (void)ctl_send_all(cfd, treply, (size_t)tl);
            } else if (strcmp(cmd, "dbstatus") == 0) {
              /* beta design 5.2: the loader, the batches and the DB zones of the registry */
              char dbbuf[8192];
              size_t dblen = db_ingest_status(arg, view_arg, dbbuf, sizeof(dbbuf));
              if (dblen == 0) (void)ctl_send_all(cfd, "ERROR no database block is configured\n", 38);
              else (void)ctl_send_all(cfd, dbbuf, dblen);
            } else if (strcmp(cmd, "store") == 0) {
              /* 0.7 WP5: the zone store, the attach counters, the memory advice (dns_store_status.c; text, -j JSON, -k key=value, zone <name>) */
              char stbuf[STORE_STATUS_OUT_MAX];
              store_status_set_memory_fn(ctrl_store_memory);
              size_t stlen = store_status_control(arg, view_arg, stbuf, sizeof(stbuf));
              (void)ctl_send_all(cfd, stbuf, stlen);
            } else if (strcmp(cmd, "ipcstats") == 0) {
              /* 0.7: the queries and replies lost between the routers and the workers (ipcd_t), as "ipc.<name>=<n>" lines (a read command) */
              char ipbuf[65536];        /* (udp-receive backend: eight ipcworker lines per worker, up to 128: about 47 KB) */
              size_t iplen = ipcd_format(ipbuf, sizeof(ipbuf));
              (void)ctl_send_all(cfd, ipbuf, iplen);
            } else if (strcmp(cmd, "storeop") == 0) {
              /* 0.7 S6: karictl store compact | checkpoint | scrub start | scrub stop: they change the store, so a read-only key does not have them (control_command_perm(): not a read command) */
              char sobuf[512];
              size_t solen = store_status_op(arg, view_arg, sobuf, sizeof(sobuf));
              (void)ctl_send_all(cfd, sobuf, solen);
            } else {
              syslog(LOG_ERR, "[Control] Received unknown command: %s", cmd);
              (void)ctl_send_all(cfd, "ERROR unknown command\n", 22);
            }
            if (allowed) {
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
          ssize_t r2 = recv(cfd, c->buf + c->buf_len, sl, 0);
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
        control_zone_notify_queue(); /* D1a step 7: NOTIFY of zones whose data is out of memory */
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
            bool walk_all = atomic_exchange_explicit(&g_zone_notify_pending, 0, memory_order_acq_rel) != 0;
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

                    tick_manual_notify(entry, active, now);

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
                        /* 0.7 (D9): `[Zone] secondary-expired:` lines with stable event tokens (expired, still-expired, stale-limit, refreshed, summary) instead of the free-form line */
                        xfr_expiry_entry(entry, active, now);

                        /* a request (a NOTIFY, karictl retransfer) that comes while a transfer runs stays set until the refresh after it takes it (BIND: DNS_ZONEFLG_NEEDREFRESH) */
                        const bool force = atomic_load_explicit(&entry->refresh_now, memory_order_acquire);
                        time_t entry_next_check = atomic_load_explicit(&entry->next_check, memory_order_acquire);
                        if (force || entry_next_check == 0 || (entry_next_check > 0 && now >= entry_next_check)) {
                            bool expected = false;
                            if (atomic_compare_exchange_strong_explicit(
                                    &entry->is_transferring, &expected, true,
                                    memory_order_acquire, memory_order_relaxed)) {
                                /* transfers-in (concurrent inbound transfers) and serial-query-rate (refresh checks a second): a refresh over
                                 * a limit waits for a later tick, with its timers untouched (BIND queues the zone) */
                                bool admitted = xfr_counter_acquire(&g_xfr_in_active, xfr_cfg_limit(active, XL_TRANSFERS_IN));
                                if (admitted && !xfr_rl_take(&g_serial_query_rl, xfr_cfg_limit(active, XL_SERIAL_QUERY_RATE), now)) {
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
                manual_notify_walk_t mw = { .active = active, .now = now };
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
  }
  atomic_store_explicit(&g_control_kq, -1, memory_order_release);   /* (the workers trigger events on it: not on a closed, reused descriptor) */
  close(kq);
  pthread_exit(NULL);
}

// ============================================================================
// 13. Frontend Router Process (マルチプロセス UDP送受信ルーティング)
// ============================================================================

/* One UDP socket buffer: sockbuf_set() asks for `want`; the log says what it got and, when that is less, why and which sysctl to set (the sizes are also shown by
 * karictl ipcstats, sockbuf_note()).  `what` is the option's name in the message, `knob` the configuration statement. */
/* 0.7 (small-VPS defaults, user 2026-11-24): were udp-recvbuf-size / udp-sndbuf-size written?  Set by udp_buf_sizes() for the sockets made after it.  A size the
 * kernel does not give is a WARNING when the operator asked for it, a NOTICE for the default: a stock FreeBSD (kern.ipc.maxsockbuf 2 MB) gives about 1.8 MB of the
 * 4M default, and five WARNING lines at every start of a small host said nothing the operator had done wrong. */
static bool g_udp_buf_set[2];   /* [0] receive, [1] send */
STATIC_TEST int sockbuf_short_level(bool written) { return written ? LOG_WARNING : LOG_NOTICE; }

/* the sizes asked for the UDP sockets and the queues between the routers and the workers: the configuration's, else 4M (one place for the three users) */
static void udp_buf_sizes(const server_config_t *cfg, int *rcv, int *snd) {
  *rcv = cfg && cfg->udp_recvbuf_size > 0 ? cfg->udp_recvbuf_size : 4 * 1024 * 1024;
  *snd = cfg && cfg->udp_sndbuf_size > 0 ? cfg->udp_sndbuf_size : 4 * 1024 * 1024;
  g_udp_buf_set[0] = cfg && cfg->udp_recvbuf_set;
  g_udp_buf_set[1] = cfg && cfg->udp_sndbuf_set;
}

static void udp_sockbuf_one(int fd, int opt, int want, const char *what, const char *knob) {
  int err = 0;
  const int got = sockbuf_set(fd, opt, want, &err);
  sockbuf_note(SOCKBUF_UDP, opt == SO_RCVBUF ? 0 : 1, want, got);
  logev_post(LOGC_NETWORK, 2, NULL, 0, "[Network] UDP socket %d: %s requested %d, the system gives %d", fd, what, want, got);
  if (got >= want) return;
  if (got == 0 || (err != 0 && err != ENOBUFS && err != EINVAL)) {
    syslog(LOG_WARNING, "[Network] WARNING: failed to set %s to %d: %s", what, want, strerror(err));
    return;
  }
  const long long mx = sockbuf_maxsockbuf();
  const bool written = g_udp_buf_set[opt == SO_RCVBUF ? 0 : 1];
  syslog(sockbuf_short_level(written), "[Network] %s: UDP %s: asked %d%s, got %d (limited by kern.ipc.maxsockbuf=%lld; set it to %lu to get %d, or lower %s); a full socket buffer loses %s",
         written ? "WARNING" : "NOTICE", what, want, written ? "" : " (the default)", got, mx, sockbuf_maxsockbuf_for((unsigned long)want), want, knob, opt == SO_RCVBUF ? "queries" : "replies");
}

void setup_udp_socket_buffers(int fd, int desired_rcv, int desired_snd) {
  if (desired_rcv > 0) udp_sockbuf_one(fd, SO_RCVBUF, desired_rcv, "SO_RCVBUF", "udp-recvbuf-size");
  if (desired_snd > 0) udp_sockbuf_one(fd, SO_SNDBUF, desired_snd, "SO_SNDBUF", "udp-sndbuf-size");
}

/* The family and the address of a bound socket's sockaddr as the destination of its queries (see router_src_t); false (out->valid unset) for another family. */
bool router_src_from_sockaddr(const struct sockaddr_storage *ss, router_src_t *out) {
  memset(out, 0, sizeof(*out));
  if (ss->ss_family == AF_INET) {
    out->addr.sin.sin_family = AF_INET;
    out->addr.sin.sin_addr = ((const struct sockaddr_in *)ss)->sin_addr;
  } else if (ss->ss_family == AF_INET6) {
    out->addr.sin6.sin6_family = AF_INET6;
    out->addr.sin6.sin6_addr = ((const struct sockaddr_in6 *)ss)->sin6_addr;
  } else {
    return false;
  }
  out->valid = true;
  return true;
}

/* One UDP socket of the listen address la, with the options every UDP listener of the server has (the routers' of udp-receive frontend, the workers' of
 * udp-receive backend: one function, so the two cannot drift apart): the buffers, O_NONBLOCK, IPV6_V6ONLY, SO_REUSEPORT_LB (the kernel shares the clients
 * out over every socket of the address), and on a wildcard socket the destination of every query (IP_RECVDSTADDR / IPV6_RECVPKTINFO).  Returns the
 * descriptor; -1 when socket() fails (a family the host does not have: the address is skipped, as preflight_listen_ports() does); -2 when bind() fails
 * (logged with the hint; the caller ends the start: fail closed). */
static int udp_listen_socket(const listen_addr_t *la, int rcvbuf_size, int sndbuf_size, int extra_type) {
  int opt = 1;
  struct sockaddr_storage addr;
  socklen_t addr_len = listen_addr_sockaddr(la, &addr);
  const bool is_wildcard = la->wildcard;
  int udp_fd = socket(la->family, SOCK_DGRAM | extra_type, 0);
  if (udp_fd < 0) return -1;
  setup_udp_socket_buffers(udp_fd, rcvbuf_size, sndbuf_size);
  fcntl(udp_fd, F_SETFL, fcntl(udp_fd, F_GETFL, 0) | O_NONBLOCK);
  if (la->family == AF_INET6) setsockopt(udp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
#ifdef SO_REUSEPORT_LB
  int opt_lb = 1;
  if (setsockopt(udp_fd, SOL_SOCKET, SO_REUSEPORT_LB, &opt_lb, sizeof(opt_lb)) < 0) {
    int opt_reuse = 1;
    setsockopt(udp_fd, SOL_SOCKET, SO_REUSEPORT, &opt_reuse, sizeof(opt_reuse));
  }
#else
  int opt_reuse = 1;
  setsockopt(udp_fd, SOL_SOCKET, SO_REUSEPORT, &opt_reuse, sizeof(opt_reuse));
#endif
  if (is_wildcard && la->family == AF_INET) {
    int opt_dst = 1;
#ifdef IP_RECVDSTADDR
    setsockopt(udp_fd, IPPROTO_IP, IP_RECVDSTADDR, &opt_dst, sizeof(opt_dst));
#elif defined(IP_PKTINFO)
    setsockopt(udp_fd, IPPROTO_IP, IP_PKTINFO, &opt_dst, sizeof(opt_dst));
#endif
  } else if (is_wildcard) {
    int opt_pktinfo = 1;
#ifdef IPV6_RECVPKTINFO
    setsockopt(udp_fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &opt_pktinfo, sizeof(opt_pktinfo));
#elif defined(IPV6_PKTINFO)
    setsockopt(udp_fd, IPPROTO_IPV6, IPV6_PKTINFO, &opt_pktinfo, sizeof(opt_pktinfo));
#endif
  }
  if (bind(udp_fd, (struct sockaddr *)&addr, addr_len) != 0) {
    int bind_errno = errno;
    syslog(LOG_CRIT, "[Frontend] Failed to bind UDP%s socket to %s:%d: %s%s", la->family == AF_INET ? "v4" : "v6", la->text, (int)la->port,
           strerror(bind_errno), bind_error_hint(bind_errno, la->port));
    fprintf(stderr, "[ERROR] [Frontend] Failed to bind UDP%s socket to %s:%d: %s%s\n", la->family == AF_INET ? "v4" : "v6", la->text,
            (int)la->port, strerror(bind_errno), bind_error_hint(bind_errno, la->port));
    close(udp_fd);
    return -2;
  }
  return udp_fd;
}

/* The destination the queries of the bound listener la come to, for its sockets (router_src_t): none for a wildcard address (the cmsg tells) */
static void udp_listen_src(const listen_addr_t *la, router_src_t *out) {
  memset(out, 0, sizeof(*out));
  if (la->wildcard) return;
  struct sockaddr_storage addr;
  (void)listen_addr_sockaddr(la, &addr);
  (void)router_src_from_sockaddr(&addr, out);
}

/* Opens the router UDP sockets.  A wildcard socket asks the kernel for the destination of every query (IP_RECVDSTADDR / IPV6_RECVPKTINFO: the reply must leave
 * from that address); a socket bound to one address does not: out_src[i] keeps the address it was bound to (B3 phase 1: less work in the kernel and in the
 * router for every query).  The sockets that only send NOTIFY (an ephemeral port, no query ever comes in) have neither. */
int open_router_udp_sockets(server_config_t *cfg, int out_fds[MAX_BIND_ADDRS], bool out_is_wildcard[MAX_BIND_ADDRS], router_src_t out_src[MAX_BIND_ADDRS]) {
  return open_router_udp_sockets_given(cfg, -1, out_fds, out_is_wildcard, out_src);
}

/* n_given < 0: the listen sockets are opened here (udp-receive frontend).  n_given >= 0 (udp-receive backend): out_fds[0 .. n_given) and their
 * out_is_wildcard / out_src are filled already (the router's send descriptors of the workers' sockets of each listen address), and only the NOTIFY
 * sockets are added behind them. */
int open_router_udp_sockets_given(server_config_t *cfg, int n_given, int out_fds[MAX_BIND_ADDRS], bool out_is_wildcard[MAX_BIND_ADDRS], router_src_t out_src[MAX_BIND_ADDRS]) {
  int num_fds = n_given > 0 ? (n_given < MAX_BIND_ADDRS ? n_given : MAX_BIND_ADDRS) : 0;
  int opt = 1;
  int rcvbuf_size, sndbuf_size;
  udp_buf_sizes(cfg, &rcvbuf_size, &sndbuf_size);

  for (int i = 0; n_given < 0 && i < cfg->listen_count; i++) {
    const listen_addr_t *la = &cfg->listen[i];
    if (num_fds >= MAX_BIND_ADDRS) break;
    int udp_fd = udp_listen_socket(la, rcvbuf_size, sndbuf_size, 0);
    if (udp_fd == -1) continue;
    if (udp_fd < 0) exit(EXIT_FAILURE);
    logev_post(LOGC_NETWORK, 1, NULL, 0, "[Network] UDP listener %s#%d (socket %d)%s", la->text, (int)la->port, udp_fd,
               la->wildcard ? ": a wildcard address, the reply's source is taken from the destination of the query" : "");
    out_is_wildcard[num_fds] = la->wildcard;
    udp_listen_src(la, &out_src[num_fds]);
    out_fds[num_fds++] = udp_fd;
  }

  // Pre-bind the NOTIFY source addresses of the configuration (notify-source, notify-source-v6, the `source` of also-notify lists: every
  // distinct address in cfg->xfr_sources with notify set, from options, views, zones and lists) that no listening socket has yet.
  // The socket gets an ephemeral port (BIND 9.20 notify-source has no port): it only sends the NOTIFY and receives the answer, so it is
  // not another listening port of the server -- the old pre-bind used cfg->port (and its "already bound" test looked at the address
  // only), which made the server answer queries on the source address at the default port whatever listen-on said.  An address that a
  // listening socket has, at whatever port that statement gave it, is used as it is: the NOTIFY leaves from that socket.
  if (cfg) {
    for (int xi = 0; xi < cfg->xfr_source_count && num_fds < MAX_BIND_ADDRS; xi++) {
      const xfr_source_t *xs = &cfg->xfr_sources[xi];
      if (!xs->notify) continue;
      bool already_bound = false;
      for (int k = 0; k < num_fds && !already_bound; k++) {
        struct sockaddr_storage ss = {0};
        socklen_t slen = sizeof(ss);
        if (getsockname(out_fds[k], (struct sockaddr *)&ss, &slen) != 0 || ss.ss_family != xs->family) continue;
        if (xs->family == AF_INET)
          already_bound = memcmp(&((struct sockaddr_in *)&ss)->sin_addr, xs->addr, 4) == 0;
        else
          already_bound = memcmp(&((struct sockaddr_in6 *)&ss)->sin6_addr, xs->addr, 16) == 0;
      }
      if (already_bound) continue;
      int udp_fd = socket(xs->family, SOCK_DGRAM, 0);
      if (udp_fd < 0) continue;
      setup_udp_socket_buffers(udp_fd, rcvbuf_size, sndbuf_size);
      fcntl(udp_fd, F_SETFL, fcntl(udp_fd, F_GETFL, 0) | O_NONBLOCK);
      struct sockaddr_storage bs;
      memset(&bs, 0, sizeof(bs));
      socklen_t bl;
      if (xs->family == AF_INET) {
        struct sockaddr_in *b4 = (struct sockaddr_in *)&bs;
        b4->sin_family = AF_INET;
        memcpy(&b4->sin_addr, xs->addr, 4);
        bl = sizeof(*b4);
      } else {
        struct sockaddr_in6 *b6 = (struct sockaddr_in6 *)&bs;
        setsockopt(udp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
        b6->sin6_family = AF_INET6;
        memcpy(&b6->sin6_addr, xs->addr, 16);
        bl = sizeof(*b6);
      }
      if (bind(udp_fd, (struct sockaddr *)&bs, bl) == 0) {
        out_is_wildcard[num_fds] = false;
        memset(&out_src[num_fds], 0, sizeof(out_src[num_fds]));
        out_fds[num_fds++] = udp_fd;
      } else {
        // start-up already bound this address once (preflight_xfr_sources()), so this is rare; the NOTIFY then leaves from the system's choice
        int bind_errno = errno;
        syslog(LOG_WARNING, "[Frontend] %s: could not pre-bind the NOTIFY source %s: %s", xs->loc[0] ? xs->loc : "configuration", xs->text,
               strerror(bind_errno));
        close(udp_fd);
      }
    }
  }
  return num_fds;
}

/* The udp_ipc_t header of one datagram that recvmmsg() read from a UDP listener into the room behind the header (msg_name pointed at msg->client_addr):
 * the router's read loop (udp-receive frontend) and the worker's (udp-receive backend) both build it here.  sock_idx is the index the reply names; the
 * destination of the query (the reply's source) comes from the cmsg of a wildcard socket (want_dst: only those were asked for it), or is the address
 * a specific socket is bound to (bound_src).  UDP_RX_TRUNC: larger than the buffer (MSG_TRUNC: a cut message does not match its counts: UPDATE, TSIG,
 * so it is not answered); UDP_RX_SHORT: shorter than a DNS header.  Either is dropped and counted by the caller. */
int udp_ipc_from_recv(udp_ipc_t *msg, const struct msghdr *mh, size_t len, int32_t sock_idx, bool want_dst, const router_src_t *bound_src) {
  if (mh->msg_flags & MSG_TRUNC) return UDP_RX_TRUNC;
  if (len < DNS_HEADER_SIZE) return UDP_RX_SHORT;
  msg->sock_fd_idx = sock_idx;
  msg->addr_len = (uint16_t)(mh->msg_namelen <= sizeof(msg->client_addr) ? mh->msg_namelen : sizeof(msg->client_addr));
  msg->has_source_addr = false;
  memset(&msg->source_addr, 0, sizeof(msg->source_addr));
  msg->payload_len = (uint16_t)len;
  if (!want_dst && bound_src && bound_src->valid) {
    msg->has_source_addr = true;     /* the address the socket is bound to: where the query came in */
    msg->source_addr = bound_src->addr;
  }
  for (struct cmsghdr *cmsg = want_dst ? CMSG_FIRSTHDR(mh) : NULL; cmsg != NULL; cmsg = CMSG_NXTHDR(mh, cmsg)) {
#ifdef IP_RECVDSTADDR
    if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_RECVDSTADDR && cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_addr))) {
      msg->source_addr.sin.sin_family = AF_INET;
      memcpy(&msg->source_addr.sin.sin_addr, CMSG_DATA(cmsg), sizeof(struct in_addr));
      msg->has_source_addr = true;
      break;
    }
#endif
#ifdef IP_PKTINFO
    if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO && cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
      struct in_pktinfo pi;
      memcpy(&pi, CMSG_DATA(cmsg), sizeof(pi));
      msg->source_addr.sin.sin_family = AF_INET;
      msg->source_addr.sin.sin_addr = pi.ipi_addr;
      msg->has_source_addr = true;
      break;
    }
#endif
#ifdef IPV6_PKTINFO
    if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO && cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
      struct in6_pktinfo pi6;
      memcpy(&pi6, CMSG_DATA(cmsg), sizeof(pi6));
      msg->source_addr.sin6.sin6_family = AF_INET6;
      msg->source_addr.sin6.sin6_addr = pi6.ipi6_addr;
      msg->has_source_addr = true;
      break;
    }
#endif
  }
  return UDP_RX_OK;
}

/* udp-receive backend: the router that the replies of worker `worker` go to (each worker sends all of them on its pair to one router, so the routers
 * share the workers out: 4 + 4 is one worker per router) */
int be_udp_reply_router(int worker, int routers) {
  return routers > 0 && worker >= 0 ? worker % routers : 0;
}

/* ---- 0.7 router fairness (dns_server_internal.h router_fair_t) ----
 * A router read one worker's reply queue until a read came back short.  A worker that keeps its queue fed (a thief whose admission is open, or one
 * reading a backlog) held its router that way, and the other workers of that router aged past REPLY_ADMIT_MS and paused (measured 2026-12-04 under
 * a starved router, 2 routers / 4 workers: late answers 2.6-5.5 k with the cap against 34-52 k without, in time 822-840 k against 780-793 k of 1.2 M;
 * no visible cost at 760k qps).  Four batches per queue per turn: 1, 2 and 8 were measured too and were no better (planning/results/
 * 2026-12-04_pr402_load (e), on main before #402; the gain held with #402's other changes in (g)).  The turn counter wraps after 2^32 turns: a queue then skipped for one turn is read in the next */
void router_fair_init(router_fair_t *rf, int workers) {
  memset(rf, 0, sizeof(*rf));
  rf->lim = MAX_BIND_ADDRS + (workers < 0 ? 0 : workers < KARIDNS_WORKER_THREADS_MAX ? workers : KARIDNS_WORKER_THREADS_MAX);
}

bool router_fair_turn(router_fair_t *rf) {
  rf->turn++;
  return rf->npend > 0;
}

void router_fair_take(router_fair_t *rf, uintptr_t ud) {
  if (ud >= (uintptr_t)rf->lim) return;
  rf->served[ud] = rf->turn;
  if (rf->pend[ud]) {
    rf->pend[ud] = false;
    rf->npend--;
  }
}

void router_fair_cut(router_fair_t *rf, uintptr_t ud) {
  if (ud >= (uintptr_t)rf->lim || rf->pend[ud]) return;
  rf->pend[ud] = true;
  rf->npend++;
}

int router_fair_next(router_fair_t *rf) {
  if (rf->npend <= 0 || rf->lim <= 0) return -1;
  for (int s = 0; s < rf->lim; s++) {
    const int u = (rf->cur + s) % rf->lim;
    if (rf->pend[u] && rf->served[u] != rf->turn) {
      rf->cur = (u + 1) % rf->lim;
      return u;
    }
  }
  return -1;
}

/* The descriptor a router sends a worker's reply on.  sock_fd_idx comes from the Backend, which the router does not trust: an index outside the router's
 * table, a worker that does not exist, or the socket of a worker whose replies go to another router (the router closed that descriptor) gives -1, and
 * the caller drops the reply and counts it (IPCD_RREP_BADSOCK).  With udp-receive backend the first g_be_udp_count indices are the listen addresses
 * (the socket of the replying worker for that address: the reply leaves from the socket the query came in on), the ones above them the router's own
 * NOTIFY sockets; with udp-receive frontend every index is one of the router's sockets. */
int router_reply_fd(int worker_idx, int32_t sock_idx, const int *local_fds, int num_local) {
  if (sock_idx < 0 || sock_idx >= num_local || sock_idx >= MAX_BIND_ADDRS) return -1;
  if (sock_idx < g_be_udp_count) {
    if (worker_idx < 0 || worker_idx >= g_num_workers || worker_idx >= MAX_WORKERS) return -1;
    return g_be_udp_fds[worker_idx][sock_idx];
  }
  return local_fds[sock_idx];
}

/* udp-receive backend at start-up: the receive sockets (workers x listen addresses) must fit BE_UDP_SOCKETS_MAX, and the descriptors of the Backend that
 * grow with the workers (the receive sockets, the TCP listeners, the IPC pairs) and a reserve of 64 must fit the descriptor limit (RLIMIT_NOFILE,
 * nofile; < 0: not known, not checked).  Refused at the start with the reason, never by an EMFILE while the server runs.  false: err says why. */
bool be_udp_budget(int workers, int addrs, int routers, long long nofile, char *err, size_t errlen) {
  const long long socks = (long long)workers * addrs;
  if (socks > BE_UDP_SOCKETS_MAX) {
    snprintf(err, errlen, "udp-receive backend needs one UDP socket per worker and listen address: %d worker(s) x %d address(es) = %lld, more than %d; "
             "lower worker-threads, listen on fewer addresses, or set udp-receive frontend", workers, addrs, socks, BE_UDP_SOCKETS_MAX);
    return false;
  }
  const long long need = 2 * socks + (long long)routers * workers + 64;
  if (nofile >= 0 && need > nofile) {
    snprintf(err, errlen, "udp-receive backend: %d worker(s) x %d address(es) need about %lld descriptors, the limit (RLIMIT_NOFILE) is %lld; "
             "raise it (limits(1), login.conf openfiles), lower worker-threads, or set udp-receive frontend", workers, addrs, need, nofile);
    return false;
  }
  return true;
}

/* udp-receive backend: the manager makes the workers' receive sockets before the Backend and the routers are forked (as root: the port may be
 * privileged).  One socket per (worker, listen address) in the address's SO_REUSEPORT_LB group, with the options of every listener
 * (udp_listen_socket()); close-on-exec, nothing is executed with them.  A family the host does not have skips the address (as the routers do);
 * any other failure, or a bind that fails, refuses the start (err).  Sets g_be_udp_count, g_be_udp_wild, g_be_udp_src. */
bool open_backend_udp_sockets(server_config_t *cfg, int num_workers, char *err, size_t errlen) {
  int rcvbuf_size, sndbuf_size;
  udp_buf_sizes(cfg, &rcvbuf_size, &sndbuf_size);
  int a = 0;
  g_be_udp_count = 0;
  for (int i = 0; i < cfg->listen_count && a < MAX_BIND_ADDRS; i++) {
    const listen_addr_t *la = &cfg->listen[i];
    int w = 0;
    for (; w < num_workers && w < MAX_WORKERS; w++) {
      const int fd = udp_listen_socket(la, rcvbuf_size, sndbuf_size, SOCK_CLOEXEC);
      if (fd >= 0) {
        g_be_udp_fds[w][a] = fd;
        continue;
      }
      const int e = errno;
      for (int k = 0; k < w; k++) close(g_be_udp_fds[k][a]);
      if (fd == -1 && w == 0) break;        /* (no socket of this family: the address is skipped) */
      if (fd == -1) snprintf(err, errlen, "cannot make the UDP receive socket %d of %s#%d: %s", w, la->text, (int)la->port, strerror(e));
      else snprintf(err, errlen, "cannot bind the UDP receive socket %d of %s#%d (logged above)", w, la->text, (int)la->port);
      g_be_udp_count = a;
      be_udp_close_all();
      g_be_udp_count = 0;
      return false;
    }
    if (w == 0) continue;
    g_be_udp_wild[a] = la->wildcard;
    udp_listen_src(la, &g_be_udp_src[a]);
    logev_post(LOGC_NETWORK, 1, NULL, 0, "[Network] UDP listener %s#%d: %d receive socket(s), one per worker (udp-receive backend)%s", la->text, (int)la->port, w,
               la->wildcard ? "; a wildcard address, the reply's source is taken from the destination of the query" : "");
    a++;
  }
  g_be_udp_count = a;
  return true;
}

/* The descriptors of the workers' UDP sockets that this process still holds are closed (the manager after the forks; a failed start) */
void be_udp_close_all(void) {
  for (int w = 0; w < g_num_workers && w < MAX_WORKERS; w++)
    for (int a = 0; a < g_be_udp_count; a++)
      if (g_be_udp_fds[w][a] >= 0) {
        close(g_be_udp_fds[w][a]);
        g_be_udp_fds[w][a] = -1;
      }
}

/* 0.7: a new kqueue for a router whose wait failed (see "a loop whose kevent() wait fails"): its UDP sockets from index `first` (all of them with
 * udp-receive frontend; only the NOTIFY sockets with backend), the reply queues of every worker, the NOTIFY queue (router 0), the Backend and the
 * Manager, with the udata of the start, so router_fair_t's queues cut short keep their meaning.  A Backend or a Manager that is gone (the
 * registration fails) ends the router as at its start.  -1 (errno): none */
static int router_kq_rebuild(int router_id, const int *udp_fds, int first, int nudp, pid_t backend_pid, pid_t parent_pid) {
  const int kq = kqueue();
  if (kq < 0) return -1;
  struct kevent ev;
  int err = 0;
  for (int i = first; i < nudp && !err; i++) {
    EV_SET(&ev, udp_fds[i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)i);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  for (int i = 0; i < g_num_workers && !err; i++) {
    EV_SET(&ev, g_ipc_fds[router_id][i][0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)(MAX_BIND_ADDRS + i));
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  if (router_id == 0 && !err) {
    EV_SET(&ev, g_notify_ipc[0], EVFILT_READ, EV_ADD, 0, 0, (void *)(uintptr_t)999);   /* (level-triggered: R2-10, see the NOTIFY queue in run_frontend_router()) */
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) err = errno;
  }
  if (err) {
    close(kq);
    errno = err;
    return -1;
  }
  EV_SET(&ev, backend_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)1000);
  if (kevent(kq, &ev, 1, NULL, 0, NULL) < 0) {
    syslog(LOG_NOTICE, "[Frontend %d] Backend already exited (%m); router exiting.", router_id);
    exit(0);
  }
  EV_SET(&ev, parent_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)1001);
  if (kevent(kq, &ev, 1, NULL, 0, NULL) < 0 || getppid() != parent_pid) {
    syslog(LOG_NOTICE, "[Frontend %d] Manager already exited; router exiting.", router_id);
    exit(0);
  }
  return kq;
}

STATIC_TEST void run_frontend_router(pid_t backend_pid, int router_id) {
  (void)backend_pid;   /* (not pinned to a CPU, as the workers: see worker_thread_func()) */

  if (g_control_sock >= 0) {
    close(g_control_sock);
    g_control_sock = -1;
  }
  if (g_broker_sock >= 0) {
    close(g_broker_sock);
    g_broker_sock = -1;
  }

  // 自身が使用しない不要なIPCソケット端点を確実にクローズ (指示2)
  for (int f = 0; f < g_num_frontend_routers; f++) {
    for (int w = 0; w < g_num_workers; w++) {
      if (f != router_id) {
        close(g_ipc_fds[f][w][0]);
        close(g_ipc_fds[f][w][1]);
      } else {
        close(g_ipc_fds[f][w][1]); // 自身のWorker側端点をクローズ
      }
    }
  }
  if (router_id != 0) {
    close(g_notify_ipc[0]);
  }
  close(g_notify_ipc[1]);
  close(g_notify_resp_ipc[0]);
  close(g_notify_resp_ipc[1]);

  server_config_t *cfg = acquire_config_snapshot();

  // 特権破棄前に、外部UDPソケットをSO_REUSEPORT_LBでオープン・バインド (指示1: インデックス整合性の完全統一)
  int local_udp_fds[MAX_BIND_ADDRS];
  bool local_udp_is_wildcard[MAX_BIND_ADDRS];
  bool tx_stuck[MAX_BIND_ADDRS];                       /* per socket index: used its send budget (router_send_clients()) */
  memset(tx_stuck, 0, sizeof(tx_stuck));
  router_src_t local_udp_src[MAX_BIND_ADDRS];
  int local_num_udp_fds;
  /* udp-receive backend (B3 phase 2): the listen addresses are the workers' sockets, which the manager made; this router keeps the descriptors of the
   * workers whose replies come to it, plus those of one worker (router_id % workers) that stand for the listen addresses in local_udp_fds[0 .. count)
   * (the NOTIFY sockets, the pre-bind check), each limited to sending.  It never reads them and has no socket of its own in a listen address's
   * SO_REUSEPORT_LB group (it would take a share of the queries) */
  const int be_count = g_be_udp_count;
  if (be_count > 0) {
    const int hold = g_num_workers > 0 ? router_id % g_num_workers : -1;
    for (int w = 0; w < g_num_workers; w++) {
      const bool keep = w == hold || be_udp_reply_router(w, g_num_frontend_routers) == router_id;
      for (int a = 0; a < be_count; a++) {
        if (!keep) {
          close(g_be_udp_fds[w][a]);
          g_be_udp_fds[w][a] = -1;
        } else if (!limit_udp_send_rights(g_be_udp_fds[w][a])) {
          fprintf(stderr, "[ERROR] [Frontend %d] cannot limit a worker UDP socket to sending; aborting startup\n", router_id);
          exit(EXIT_FAILURE);
        }
      }
    }
    for (int a = 0; a < be_count; a++) {
      local_udp_fds[a] = hold >= 0 ? g_be_udp_fds[hold][a] : -1;
      local_udp_is_wildcard[a] = g_be_udp_wild[a];
      local_udp_src[a] = g_be_udp_src[a];
    }
    local_num_udp_fds = open_router_udp_sockets_given(cfg, be_count, local_udp_fds, local_udp_is_wildcard, local_udp_src);
  } else {
    local_num_udp_fds = open_router_udp_sockets(cfg, local_udp_fds, local_udp_is_wildcard, local_udp_src);
  }

  // 特権破棄 (setgid / setuid)。非root起動で user/group が実行ユーザー自身を
  // 指している場合は降格不要としてそのまま続行する (resolve_run_identity 参照)。
  // 降格先は main() が起動時に解決した g_run_identity (O-18)。
  {
    char id_err[512];
    if (!apply_run_identity_id(&g_run_identity, id_err, sizeof(id_err))) {
      syslog(LOG_ERR, "[Frontend %d] %s", router_id, id_err);
      fprintf(stderr, "[ERROR] [Frontend %d] %s\n", router_id, id_err);
      release_config_snapshot(cfg);
      exit(EXIT_FAILURE);
    }
  }
  release_config_snapshot(cfg);

  int kq = kqueue();
  if (kq < 0)
    exit(1);

  int notify_v4_sock = -1;
  int notify_v6_sock = -1;
  for (int i = 0; i < local_num_udp_fds; i++) {
    struct sockaddr_storage ss = {0};
    socklen_t slen = sizeof(ss);
    if (getsockname(local_udp_fds[i], (struct sockaddr *)&ss, &slen) == 0) {
      if (ss.ss_family == AF_INET) {
        if (notify_v4_sock == -1 || local_udp_is_wildcard[i]) {
          notify_v4_sock = local_udp_fds[i];
        }
      } else if (ss.ss_family == AF_INET6) {
        if (notify_v6_sock == -1 || local_udp_is_wildcard[i]) {
          notify_v6_sock = local_udp_fds[i];
        }
      }
    }
  }

  for (int i = be_count; i < local_num_udp_fds; i++) {     /* (udp-receive backend: the workers read the listen addresses; only the NOTIFY sockets are the router's to read) */
    struct kevent ev;
    EV_SET(&ev, local_udp_fds[i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0,
           (void *)(uintptr_t)i);
    kevent(kq, &ev, 1, NULL, 0, NULL);
  }
  for (int i = 0; i < g_num_workers; i++) {
    struct kevent ev;
    EV_SET(&ev, g_ipc_fds[router_id][i][0], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0,
           (void *)(uintptr_t)(MAX_BIND_ADDRS + i));
    kevent(kq, &ev, 1, NULL, 0, NULL);
  }
  /* SIGTERM / SIGINT / SIGCHLD / SIGHUP were reset by the fork site in main() before anything else ran; the calls
   * stay as the router's own statement of what it expects */
  signal(SIGCHLD, SIG_DFL);
  signal(SIGTERM, SIG_DFL);
  signal(SIGINT, SIG_DFL);
  signal(SIGHUP, SIG_IGN);
  if (router_id == 0) {
    struct kevent ev_notify;
    /* level-triggered (review of 2026-12-11, R2-10): the queue is read at most ROUTER_FAIR_BATCHES * UDP_BATCH_SIZE messages a turn, and what is left
     * raises the event again in the next turn, after the other queues */
    EV_SET(&ev_notify, g_notify_ipc[0], EVFILT_READ, EV_ADD, 0, 0,
           (void *)(uintptr_t)999);
    kevent(kq, &ev_notify, 1, NULL, 0, NULL);
  }

  pid_t parent_pid = getppid();
  struct kevent ev_proc;
  EV_SET(&ev_proc, backend_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)1000);
  /* A failed registration means the process is already gone (ESRCH: exited and reaped), so no NOTE_EXIT will ever
   * arrive: the router would wait for it forever and keep the UDP port. */
  if (kevent(kq, &ev_proc, 1, NULL, 0, NULL) < 0) {
    syslog(LOG_NOTICE, "[Frontend %d] Backend already exited (%m); router exiting.", router_id);
    exit(0);
  }
  struct kevent ev_parent;
  EV_SET(&ev_parent, parent_pid, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, (void *)1001);
  if (kevent(kq, &ev_parent, 1, NULL, 0, NULL) < 0 || getppid() != parent_pid) {
    syslog(LOG_NOTICE, "[Frontend %d] Manager already exited; router exiting.", router_id);
    exit(0);
  }

  frontend_router_ctx_t *fctx = calloc(1, sizeof(*fctx));
  if (!fctx) {
    syslog(LOG_CRIT, "[Frontend %d] Failed to allocate router context", router_id);
    exit(1);
  }
  for (int k = 0; k < UDP_BATCH_SIZE; k++) {
    udp_ipc_t *msg = (udp_ipc_t *)fctx->rx_buffers[k];
    fctx->rx_iov[k].iov_base = fctx->rx_buffers[k] + sizeof(udp_ipc_t);
    fctx->rx_iov[k].iov_len = BUFFER_SIZE;
    fctx->rx_msgs[k].msg_hdr.msg_iov = &fctx->rx_iov[k];
    fctx->rx_msgs[k].msg_hdr.msg_iovlen = 1;
    fctx->rx_msgs[k].msg_hdr.msg_name = &msg->client_addr;
    fctx->rx_msgs[k].msg_hdr.msg_namelen = sizeof(msg->client_addr);
    fctx->rx_msgs[k].msg_hdr.msg_control = fctx->rx_cbuf[k].buf;
    fctx->rx_msgs[k].msg_hdr.msg_controllen = sizeof(fctx->rx_cbuf[k].buf);

    fctx->ipc_tx_msgs[k].msg_hdr.msg_iov = &fctx->ipc_tx_iov[k];
    fctx->ipc_tx_msgs[k].msg_hdr.msg_iovlen = 1;
    fctx->ipc_tx_msgs[k].msg_hdr.msg_name = NULL;
    fctx->ipc_tx_msgs[k].msg_hdr.msg_namelen = 0;
    fctx->ipc_tx_msgs[k].msg_hdr.msg_control = NULL;
    fctx->ipc_tx_msgs[k].msg_hdr.msg_controllen = 0;

    fctx->ipc_rx_iov[k].iov_base = fctx->ipc_rx_buffers[k];
    fctx->ipc_rx_iov[k].iov_len = sizeof(fctx->ipc_rx_buffers[k]);
    fctx->ipc_rx_msgs[k].msg_hdr.msg_iov = &fctx->ipc_rx_iov[k];
    fctx->ipc_rx_msgs[k].msg_hdr.msg_iovlen = 1;
    fctx->ipc_rx_msgs[k].msg_hdr.msg_name = NULL;
    fctx->ipc_rx_msgs[k].msg_hdr.msg_namelen = 0;
    fctx->ipc_rx_msgs[k].msg_hdr.msg_control = NULL;
    fctx->ipc_rx_msgs[k].msg_hdr.msg_controllen = 0;

    fctx->cli_tx_msgs[k].msg_hdr.msg_iov = &fctx->cli_tx_iov[k];
    fctx->cli_tx_msgs[k].msg_hdr.msg_iovlen = 1;
    fctx->cli_tx_msgs[k].msg_hdr.msg_control = NULL;
    fctx->cli_tx_msgs[k].msg_hdr.msg_controllen = 0;
  }

  alignas(udp_ipc_t) uint8_t buffer[UDP_IPC_BUFFER_SIZE];
  int rr = 0; // ラウンドロビン分配用
  ipcd_set_self(router_id);   // 0.7: what this router drops is counted in its own slot of the shared area
  struct kevent ev_list[128];
  router_fair_t fair;                 /* 0.7: at most ROUTER_FAIR_BATCHES batches per queue per turn (router_fair_t) */
  router_fair_init(&fair, g_num_workers);
  syslog(LOG_NOTICE, "[Frontend %d] UDP Router process started.", router_id);
  char router_who[24];
  snprintf(router_who, sizeof(router_who), "Frontend %d", router_id);
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Frontend %d] %d UDP socket(s)%s, replies from %d worker(s)%s, debug level %d", router_id, local_num_udp_fds,
             be_count > 0 ? " (udp-receive backend: the workers read the queries, this router sends the replies)" : "",
             g_num_workers, router_id == 0 ? ", the NOTIFY sender" : "", klog_debug_level());

  int kq_fails = 0;                    /* (0.7: failed waits in a row: router_kq_rebuild()) */
  static kq_rl_t kq_rl;
#ifdef KARIDNS_TEST_EVICT
  const int64_t test_kq_start = test_kq_now_ms();
  int test_kq_done = 0;
#endif
  while (1) {
    /* The wait ends at least once a second (KARIDNS_AUX_WAKE_MS), with nothing to do (0.7, CI flake rows 9 and 90): FreeBSD 14 swaps out a whole process all of whose threads
     * have slept longer than vm.swap_idle_threshold1 (2 s by default) when memory is short, and a router that sleeps until the next reply was swapped out on a loaded host
     * (seen on the 14.4 CI runners: STAT W, free memory 300 MB); the replies of its workers then waited in the IPC until the swapper read it back from the disk, seconds on a
     * busy disk.  A router that wakes every second is never asleep that long.  (FreeBSD 15 no longer swaps out processes.)  The cost: one empty kevent() a second. */
    const struct timespec aux_wake = { KARIDNS_AUX_WAKE_MS / 1000, (KARIDNS_AUX_WAKE_MS % 1000) * 1000000L };
    static const struct timespec no_wait = { 0, 0 };
#ifdef KARIDNS_TEST_EVICT
    int n = test_kq_fail_now(&g_test_kq_fail_router, router_id, test_kq_start, &test_kq_done) ? -1
                                                                                                 : kevent(kq, NULL, 0, ev_list, 128, router_fair_turn(&fair) ? &no_wait : &aux_wake);
#else
    int n = kevent(kq, NULL, 0, ev_list, 128, router_fair_turn(&fair) ? &no_wait : &aux_wake);   /* (a queue cut short: no new event will come for it) */
#endif
    if (n < 0) {
      if (errno == EINTR)
        continue;
      /* 0.7: before, the router returned here and its process ended with status 0 without a word (the Manager then ended the server).  A new kqueue
       * (see "a loop whose kevent() wait fails"); after KQ_TRIES failures in a row the router ends with status 1, said here and by the Manager */
      const int err = errno;
      if (++kq_fails > KQ_TRIES) {
        syslog(LOG_CRIT, "[Frontend %d] router gives up: waiting for its events failed %d times in a row (kevent: %s); the router ends (status 1), "
               "and the server with it", router_id, kq_fails, strerror(err));
        exit(EXIT_FAILURE);
      }
      char who[32];
      snprintf(who, sizeof(who), "[Frontend %d]", router_id);
      kq_fail_wait(&kq_rl, who, "its sockets and the workers' reply queues", err, kq_fails, "");
      const int nkq = router_kq_rebuild(router_id, local_udp_fds, be_count, local_num_udp_fds, backend_pid, parent_pid);
      if (nkq < 0) {
        kq_rebuild_failed(&kq_rl, who);
        continue;
      }
      kq_swap(&kq, nkq, err);
      syslog(LOG_WARNING, "[Frontend %d] watching its sockets on a new kqueue (%d UDP socket(s), %d worker queue(s))", router_id,
             local_num_udp_fds - be_count, g_num_workers);
      continue;
    }
    kq_fails = 0;

    /* the turn's events, then the queues cut short and not read in this turn (router_fair_next()) */
    for (int i = 0;; i++) {
      uintptr_t ud;
      if (i < n) {
        ud = (uintptr_t)ev_list[i].udata;
      } else {
        const int u = router_fair_next(&fair);
        if (u < 0) break;
        ud = (uintptr_t)u;
      }
      router_fair_take(&fair, ud);
      if (ud == 1000) {
        if (router_id == 0) {
          while (1) {
            ssize_t len = recv(g_notify_ipc[0], buffer, sizeof(buffer), MSG_DONTWAIT);
            if (len < 0) break; // キューが空になった (EAGAIN等)
            if (len >= (ssize_t)sizeof(udp_ipc_t)) {
              udp_ipc_t *msg = (udp_ipc_t *)buffer;
              if (msg->sock_fd_idx == -2) {
                syslog(LOG_NOTICE, "[Frontend %d] Received stop command from backend. Shutting down cleanly.", router_id);
                exit(0);
              }
            }
          }
        }
        syslog(LOG_NOTICE, "[Frontend %d] Backend process (pid=%d) terminated. Shutting down.", router_id, backend_pid);
        exit(0);
      }
      if (ud == 1001) {
        syslog(LOG_NOTICE, "[Frontend %d] Parent supervisor process exited. Shutting down.", router_id);
        exit(0);
      }
      if (ud < MAX_BIND_ADDRS) {
        // (1) UDP Inbound -> IPC to Backend Worker (recvmmsg / sendmmsg バッチ化)
        int fd = local_udp_fds[ud];
        /* only a wildcard socket is given room for the destination cmsg (open_router_udp_sockets() asked for it there only) */
        const bool want_dst = local_udp_is_wildcard[ud];
        const router_src_t *const bound_src = &local_udp_src[ud];
        int fair_batches = 0;
        while (1) {
          for (int k = 0; k < UDP_BATCH_SIZE; k++) {
            udp_ipc_t *msg = (udp_ipc_t *)fctx->rx_buffers[k];
            fctx->rx_iov[k].iov_len = BUFFER_SIZE;
            fctx->rx_msgs[k].msg_hdr.msg_namelen = sizeof(msg->client_addr);
            fctx->rx_msgs[k].msg_hdr.msg_control = want_dst ? fctx->rx_cbuf[k].buf : NULL;
            fctx->rx_msgs[k].msg_hdr.msg_controllen = want_dst ? sizeof(fctx->rx_cbuf[k].buf) : 0;
          }
          int n_recv = recvmmsg(fd, fctx->rx_msgs, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
          if (n_recv <= 0)
            break; // EAGAIN

          int tx_count = 0;
          for (int k = 0; k < n_recv; k++) {
            const ssize_t len = (ssize_t)fctx->rx_msgs[k].msg_len;
            /* the header the worker reads (udp_ipc_from_recv(): the client, the destination); a datagram larger than BUFFER_SIZE comes cut with MSG_TRUNC and
             * is not answered, one shorter than a DNS header neither: both are counted */
            const int rx = udp_ipc_from_recv((udp_ipc_t *)fctx->rx_buffers[k], &fctx->rx_msgs[k].msg_hdr, (size_t)len, (int32_t)ud, want_dst, bound_src);
            if (rx != UDP_RX_OK) {
              ipcd_add(rx == UDP_RX_TRUNC ? IPCD_RRX_TRUNC : IPCD_RRX_SHORT, 1);
              continue;
            }
            fctx->ipc_tx_iov[tx_count].iov_base = fctx->rx_buffers[k];
            fctx->ipc_tx_iov[tx_count].iov_len = sizeof(udp_ipc_t) + len;
            tx_count++;
          }
          if (tx_count > 0 && g_num_workers > 0) {
            ipcd_routed_add((uint64_t)tx_count);
            ipc_send_spill(g_ipc_fds[router_id], g_num_workers, &rr, fctx->ipc_tx_msgs, tx_count);   /* (a worker whose queue is full: its part goes to the next worker) */
          }
          if (udp_batch_drained(n_recv))
            break;   // the queue was emptied by this batch (EV_CLEAR: a datagram that comes later raises the event again)
          if (++fair_batches >= ROUTER_FAIR_BATCHES) {
            router_fair_cut(&fair, ud);   /* (0.7: the other queues first; data left raises no new event: remembered) */
            break;
          }
        }
      } else if (ud == 999 && router_id == 0) {
        // (2) Notify Outbound -> Pre-opened UDP Sockets (Capsicum safe)
        /* Review of 2026-12-11, R2-10: as many messages a turn as the other queues may give (ROUTER_FAIR_BATCHES batches of UDP_BATCH_SIZE); the
         * descriptor is level-triggered, so what is left is read in the next turn after the UDP sockets and the workers' reply queues */
        int notify_budget = ROUTER_FAIR_BATCHES * UDP_BATCH_SIZE;
        while (notify_budget-- > 0) {
          ssize_t len = recv(g_notify_ipc[0], buffer, sizeof(buffer), MSG_DONTWAIT);
          if (len < (ssize_t)sizeof(udp_ipc_t))
            break; // EAGAIN

          udp_ipc_t *msg = (udp_ipc_t *)buffer;
          ssize_t max_valid_payload = len - (ssize_t)sizeof(udp_ipc_t);
          if (msg->payload_len > max_valid_payload) {
            static _Thread_local log_rl_t rl_notify;
            unsigned long held = 0;
            if (log_rl_ok(&rl_notify, 1, &held))
              syslog(LOG_WARNING, "[Frontend %d] Dropping NOTIFY message with inconsistent payload_len (%u > %zd; +%lu suppressed in the last second)",
                     router_id, msg->payload_len, max_valid_payload, held);
            continue;
          }
          if (msg->sock_fd_idx == -2) {
            syslog(LOG_NOTICE, "[Frontend %d] Received stop command from backend. Shutting down cleanly.", router_id);
            exit(0);
          }
          /* 0.7 review (Gemini F-02): the Backend is not trusted here (this process is outside capability mode).  A NOTIFY goes to an IPv4 or IPv6
           * address from a source of the same family (send_single_notify() makes nothing else); before, another family reached socket() and
           * sendto() of the one-off socket below (an AF_UNIX datagram to a local socket) */
          const int nfam = msg->client_addr.ss_family;
          if ((nfam != AF_INET && nfam != AF_INET6) || (msg->has_source_addr && msg->source_addr.ss_family != nfam)) {
            static _Thread_local log_rl_t rl_nfam;
            unsigned long held = 0;
            if (log_rl_ok(&rl_nfam, 1, &held))
              syslog(LOG_WARNING, "[Frontend %d] Dropping NOTIFY message of address family %d (source %d): not IPv4 or IPv6 (+%lu suppressed in the last second)",
                     router_id, nfam, msg->has_source_addr ? (int)msg->source_addr.ss_family : -1, held);
            continue;
          }
          int target_sock = -1;
          int target_sock_idx = -1;
          if (msg->has_source_addr) {
            for (int k = 0; k < local_num_udp_fds; k++) {
              struct sockaddr_storage ss;
              socklen_t slen = sizeof(ss);
              if (getsockname(local_udp_fds[k], (struct sockaddr *)&ss, &slen) == 0 &&
                  ss.ss_family == msg->source_addr.ss_family) {
                if (ss.ss_family == AF_INET) {
                  struct sockaddr_in *sin1 = (struct sockaddr_in *)&ss;
                  struct sockaddr_in *sin2 = &msg->source_addr.sin;
                  if (sin1->sin_addr.s_addr == sin2->sin_addr.s_addr) {
                    target_sock = local_udp_fds[k];
                    target_sock_idx = k;
                    break;
                  }
                } else if (ss.ss_family == AF_INET6) {
                  struct sockaddr_in6 *sin1 = (struct sockaddr_in6 *)&ss;
                  struct sockaddr_in6 *sin2 = &msg->source_addr.sin6;
                  if (memcmp(&sin1->sin6_addr, &sin2->sin6_addr, sizeof(struct in6_addr)) == 0) {
                    target_sock = local_udp_fds[k];
                    target_sock_idx = k;
                    break;
                  }
                }
              }
            }
          }
          if (target_sock < 0 && msg->has_source_addr) {
            /* 0.7 review (Gemini F-02 / R2 core#1): verify the Backend-supplied source against start-up NOTIFY sources BEFORE
             * falling back to a wildcard socket (which would otherwise send with IP_SENDSRCADDR/IPV6_PKTINFO unchecked) or a one-off socket. */
            uint8_t src16[16] = {0};
            if (nfam == AF_INET) memcpy(src16, &msg->source_addr.sin.sin_addr, sizeof(msg->source_addr.sin.sin_addr));
            else memcpy(src16, &msg->source_addr.sin6.sin6_addr, sizeof(msg->source_addr.sin6.sin6_addr));
            if (!config_xfr_source_allowed(nfam, src16, false)) {
              static _Thread_local log_rl_t rl_nsrc;
              unsigned long held = 0;
              if (log_rl_ok(&rl_nsrc, 1, &held))
                syslog(LOG_WARNING, "[Frontend %d] Dropping NOTIFY message: its source address is not a NOTIFY source of the start-up configuration "
                                    "(+%lu suppressed in the last second)", router_id, held);
              continue;
            }
            for (int k = 0; k < local_num_udp_fds; k++) {
              if (local_udp_is_wildcard[k]) {
                struct sockaddr_storage ss;
                socklen_t slen = sizeof(ss);
                if (getsockname(local_udp_fds[k], (struct sockaddr *)&ss, &slen) == 0 &&
                    ss.ss_family == msg->source_addr.ss_family) {
                  target_sock = local_udp_fds[k];
                  target_sock_idx = k;
                  break;
                }
              }
            }
          }
          if (target_sock < 0 && msg->has_source_addr) {
            int s = socket(nfam, SOCK_DGRAM, 0);
            if (s >= 0) {
              int opt_reuse = 1;
              setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &opt_reuse, sizeof(opt_reuse));
#ifdef SO_REUSEPORT
              setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &opt_reuse, sizeof(opt_reuse));
#endif
#ifdef SO_REUSEPORT_LB
              setsockopt(s, SOL_SOCKET, SO_REUSEPORT_LB, &opt_reuse, sizeof(opt_reuse));
#endif
              /* the source address is one the Backend found in the start-up configuration but the Router could not pre-bind (rare): a one-off
               * socket with an ephemeral port.  If even that cannot be bound the NOTIFY is not sent from another address than the operator named. */
              struct sockaddr_storage bind_sa;
              memset(&bind_sa, 0, sizeof(bind_sa));
              socklen_t b_len = 0;
              if (msg->source_addr.ss_family == AF_INET) {
                struct sockaddr_in *b_in = (struct sockaddr_in *)&bind_sa;
                b_in->sin_family = AF_INET;
                b_in->sin_addr = msg->source_addr.sin.sin_addr;
                b_len = sizeof(struct sockaddr_in);
              } else if (msg->source_addr.ss_family == AF_INET6) {
                struct sockaddr_in6 *b_in6 = (struct sockaddr_in6 *)&bind_sa;
                b_in6->sin6_family = AF_INET6;
                b_in6->sin6_addr = msg->source_addr.sin6.sin6_addr;
                b_len = sizeof(struct sockaddr_in6);
              }
              if (b_len > 0 && bind(s, (struct sockaddr *)&bind_sa, b_len) < 0) {
                syslog(LOG_WARNING, "[Frontend %d] Cannot bind the NOTIFY source address: %m; NOTIFY not sent", router_id);
                close(s);
                continue;
              }
              sendto(s, buffer + sizeof(udp_ipc_t), msg->payload_len, 0,
                     (struct sockaddr *)&msg->client_addr, udp_ipc_addr_len(msg));
              close(s);
              continue;
            }
          }
          if (target_sock < 0) {
            if (msg->client_addr.ss_family == AF_INET) {
              target_sock = notify_v4_sock;
            } else if (msg->client_addr.ss_family == AF_INET6) {
              target_sock = notify_v6_sock;
            }
            if (target_sock >= 0) {
              for (int k = 0; k < local_num_udp_fds; k++) {
                if (local_udp_fds[k] == target_sock) {
                  target_sock_idx = k;
                  break;
                }
              }
            }
          }
          if (target_sock >= 0) {
            bool is_wildcard = (target_sock_idx >= 0 && target_sock_idx < local_num_udp_fds) ? local_udp_is_wildcard[target_sock_idx] : false;
            struct msghdr out_msg;
            memset(&out_msg, 0, sizeof(out_msg));
            struct iovec out_iov;
            out_iov.iov_base = buffer + sizeof(udp_ipc_t);
            out_iov.iov_len = msg->payload_len;
            out_msg.msg_iov = &out_iov;
            out_msg.msg_iovlen = 1;
            out_msg.msg_name = &msg->client_addr;
            out_msg.msg_namelen = udp_ipc_addr_len(msg);   /* (from the Backend: never past client_addr) */

            router_cmsg_buf_t cbuf;
            memset(&cbuf, 0, sizeof(cbuf));

#ifdef IP_SENDSRCADDR
            if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET) {
              struct cmsghdr *cmsg = (struct cmsghdr *)cbuf.buf;
              cmsg->cmsg_level = IPPROTO_IP;
              cmsg->cmsg_type = IP_SENDSRCADDR;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
              struct in_addr *src = (struct in_addr *)CMSG_DATA(cmsg);
              *src = msg->source_addr.sin.sin_addr;
              out_msg.msg_control = cbuf.buf;
              out_msg.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
            }
#elif defined(IP_PKTINFO)
            if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET) {
              struct cmsghdr *cmsg = (struct cmsghdr *)cbuf.buf;
              cmsg->cmsg_level = IPPROTO_IP;
              cmsg->cmsg_type = IP_PKTINFO;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
              struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
              memset(pi, 0, sizeof(*pi));
              pi->ipi_spec_dst = msg->source_addr.sin.sin_addr;
              out_msg.msg_control = cbuf.buf;
              out_msg.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
            }
#endif
#ifdef IPV6_PKTINFO
            else if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET6) {
              struct cmsghdr *cmsg = (struct cmsghdr *)cbuf.buf;
              cmsg->cmsg_level = IPPROTO_IPV6;
              cmsg->cmsg_type = IPV6_PKTINFO;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
              struct in6_pktinfo *pi6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);
              memset(pi6, 0, sizeof(*pi6));
              pi6->ipi6_addr = msg->source_addr.sin6.sin6_addr;
              out_msg.msg_control = cbuf.buf;
              out_msg.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
            }
#endif
            if (out_msg.msg_control != NULL) {
              sendmsg(target_sock, &out_msg, 0);
            } else {
              sendto(target_sock, buffer + sizeof(udp_ipc_t), msg->payload_len, 0,
                     (struct sockaddr *)&msg->client_addr, udp_ipc_addr_len(msg));
            }
          } else {
            syslog(LOG_WARNING, "[Frontend %d] No suitable socket found to send NOTIFY (family=%d)",
                   router_id, (int)msg->client_addr.ss_family);
          }
        }
      } else if (ud >= MAX_BIND_ADDRS && ud < 999) {
        // (3) IPC Inbound from Backend -> UDP Outbound (recvmmsg / sendmmsg バッチ化)
        int worker_idx = ud - MAX_BIND_ADDRS;
        int fd = g_ipc_fds[router_id][worker_idx][0];
        int fair_batches = 0;
        while (1) {
          for (int k = 0; k < UDP_BATCH_SIZE; k++) {
            fctx->ipc_rx_iov[k].iov_len = sizeof(fctx->ipc_rx_buffers[k]);
          }
          int n_recv = recvmmsg(fd, fctx->ipc_rx_msgs, UDP_BATCH_SIZE, MSG_DONTWAIT, NULL);
          if (n_recv <= 0)
            break; // EAGAIN

          int cur_sock_idx = -1;
          int cur_fd = -1;
          int tx_count = 0;
          uint32_t seen_ms = 0;              /* (0.7 reply admission: the sent_ms of the last reply frame of the batch, handed back to the worker) */
          uint32_t seen_seq = 0, seen_seq_ms = 0;   /* (depth-bounded admission: the latest frame number of the batch and its sent_ms) */
          long n_rep = 0;

          for (int k = 0; k < n_recv; k++) {
            /* B3 phase 3: a datagram of a worker holds one or more frames (dns_ipc_frame.h), each a reply as one datagram used to be; every
             * frame is checked as the datagram was (hostile input).  The first bad frame ends the datagram: the frames before it were taken, what
             * is behind it cannot be found.  It is counted as before (short / bad_length), and once more as a cut datagram when it was not the
             * first frame (a packed datagram damaged half way: the replies behind it are lost and their number is not known). */
            uint8_t *const dg = fctx->ipc_rx_buffers[k];
            const size_t dlen = fctx->ipc_rx_msgs[k].msg_len;
            size_t foff = 0;
          for (;;) {
            const size_t fstart = foff;
            const udp_ipc_t *msg;
            const udp_ipc_frame_rc_t frc = udp_ipc_frame_next(dg, dlen, &foff, &msg);
            if (frc == UDP_IPC_FRAME_END) break;
            if (frc != UDP_IPC_FRAME_OK) {
              ipcd_add(frc == UDP_IPC_FRAME_SHORT ? IPCD_RREP_SHORT : IPCD_RREP_BADLEN, 1);
              if (fstart > 0) ipcd_add(IPCD_RREP_CUT, 1);
              static _Thread_local log_rl_t rl_badlen;
              unsigned long held = 0;
              if (frc == UDP_IPC_FRAME_BADLEN && log_rl_ok(&rl_badlen, 1, &held))
                syslog(LOG_WARNING, "[Frontend %d] Dropping backend reply with inconsistent payload_len (+%lu suppressed in the last second; "
                                    "counted: karictl ipcstats router.reply.bad_length)", router_id, held);
              break;
            }
            uint8_t *const payload = dg + (fstart + sizeof(udp_ipc_t));   /* (the frame's payload: inside dg, checked by udp_ipc_frame_next()) */
            if (msg->sock_fd_idx == UDP_IPC_LOGSTATE) {
              /* 0.7 M2: the debug level and the logging runtime of the Backend (hostile input: dns_log_state.h).  Not a reply: nothing is sent */
              (void)klog_state_apply(payload, msg->payload_len, router_who);
              continue;
            }
            /* the socket the reply leaves from (hostile input: an index that names no socket of this router, or the socket of a worker whose replies go
             * to another router, is dropped and counted; udp-receive backend: the replying worker's socket of that listen address) */
            /* (a time the Backend wrote: only handed back to it, never acted on here; the latest of the batch, as reply_seen_publish() keeps it) */
            if (reply_stamp_later(seen_ms, msg->sent_ms, 0)) seen_ms = msg->sent_ms;
            const uint32_t fseq = udp_ipc_seq_get(msg);   /* (a number the Backend wrote: likewise only handed back) */
            if (fseq != 0 && (seen_seq == 0 || reply_seq_later(seen_seq, fseq))) {
              seen_seq = fseq;
              seen_seq_ms = msg->sent_ms;
            }
            const int sfd = router_reply_fd(worker_idx, msg->sock_fd_idx, local_udp_fds, local_num_udp_fds);
            if (sfd < 0) {
              ipcd_add(IPCD_RREP_BADSOCK, 1);
              continue;
            }
            n_rep++;

            /* (a batch of client sends is one socket's, and at most UDP_BATCH_SIZE: one datagram of a worker can hold more replies than that) */
            if (tx_count > 0 && (msg->sock_fd_idx != cur_sock_idx || tx_count == UDP_BATCH_SIZE)) {
              router_send_clients(cur_fd, fctx->cli_tx_msgs, tx_count, &tx_stuck[cur_sock_idx]);
              tx_count = 0;
            }
            cur_sock_idx = msg->sock_fd_idx;
            cur_fd = sfd;

            fctx->cli_tx_iov[tx_count].iov_base = payload;
            fctx->cli_tx_iov[tx_count].iov_len = msg->payload_len;
            /* addr_len comes from the Backend (hostile input): the address is at most the header's client_addr, and the length handed to the kernel is the
             * length copied (a larger one would read past client_addr into the payload) */
            const size_t copy_len = udp_ipc_addr_len(msg);
            memset(&fctx->cli_tx_addrs[tx_count], 0, sizeof(fctx->cli_tx_addrs[tx_count]));
            memcpy(&fctx->cli_tx_addrs[tx_count], &msg->client_addr, copy_len);
            fctx->cli_tx_msgs[tx_count].msg_hdr.msg_name = &fctx->cli_tx_addrs[tx_count];
            fctx->cli_tx_msgs[tx_count].msg_hdr.msg_namelen = (socklen_t)copy_len;

            bool is_wildcard = (cur_sock_idx >= 0 && cur_sock_idx < local_num_udp_fds) ? local_udp_is_wildcard[cur_sock_idx] : false;
#ifdef IP_SENDSRCADDR
            if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET) {
              memset(&fctx->cli_tx_cbuf[tx_count], 0, sizeof(fctx->cli_tx_cbuf[tx_count]));
              struct cmsghdr *cmsg = (struct cmsghdr *)fctx->cli_tx_cbuf[tx_count].buf;
              cmsg->cmsg_level = IPPROTO_IP;
              cmsg->cmsg_type = IP_SENDSRCADDR;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
              struct in_addr *src = (struct in_addr *)CMSG_DATA(cmsg);
              *src = msg->source_addr.sin.sin_addr;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_control = fctx->cli_tx_cbuf[tx_count].buf;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
            }
#elif defined(IP_PKTINFO)
            if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET) {
              memset(&fctx->cli_tx_cbuf[tx_count], 0, sizeof(fctx->cli_tx_cbuf[tx_count]));
              struct cmsghdr *cmsg = (struct cmsghdr *)fctx->cli_tx_cbuf[tx_count].buf;
              cmsg->cmsg_level = IPPROTO_IP;
              cmsg->cmsg_type = IP_PKTINFO;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
              struct in_pktinfo *pi = (struct in_pktinfo *)CMSG_DATA(cmsg);
              memset(pi, 0, sizeof(*pi));
              pi->ipi_spec_dst = msg->source_addr.sin.sin_addr;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_control = fctx->cli_tx_cbuf[tx_count].buf;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
            }
#endif
#ifdef IPV6_PKTINFO
            else if (is_wildcard && msg->has_source_addr && msg->source_addr.ss_family == AF_INET6) {
              memset(&fctx->cli_tx_cbuf[tx_count], 0, sizeof(fctx->cli_tx_cbuf[tx_count]));
              struct cmsghdr *cmsg = (struct cmsghdr *)fctx->cli_tx_cbuf[tx_count].buf;
              cmsg->cmsg_level = IPPROTO_IPV6;
              cmsg->cmsg_type = IPV6_PKTINFO;
              cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
              struct in6_pktinfo *pi6 = (struct in6_pktinfo *)CMSG_DATA(cmsg);
              memset(pi6, 0, sizeof(*pi6));
              pi6->ipi6_addr = msg->source_addr.sin6.sin6_addr;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_control = fctx->cli_tx_cbuf[tx_count].buf;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
            }
#endif
            else {
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_control = NULL;
              fctx->cli_tx_msgs[tx_count].msg_hdr.msg_controllen = 0;
            }
            tx_count++;
          }
          }
          if (tx_count > 0 && cur_fd >= 0) {
            router_send_clients(cur_fd, fctx->cli_tx_msgs, tx_count, &tx_stuck[cur_sock_idx]);
            tx_count = 0;
          }
          if (g_test_router_reply_us > 0 && n_rep > 0) {   /* (TEST ONLY: a router starved of CPU, see g_test_router_reply_us) */
            const long us = g_test_router_reply_us * n_rep;
            const struct timespec d = { us / 1000000L, (us % 1000000L) * 1000L };
            nanosleep(&d, NULL);
          }
          reply_seen_publish(router_id, worker_idx, seen_ms);   /* (0.7 reply admission: after the replies were sent on to the clients) */
          reply_seq_publish(router_id, worker_idx, seen_seq, seen_seq_ms);
          if (udp_batch_drained(n_recv))
            break;   // (as for the UDP sockets above)
          if (++fair_batches >= ROUTER_FAIR_BATCHES) {
            router_fair_cut(&fair, ud);   /* (as for the UDP sockets above) */
            break;
          }
        }
      }
    }
  }
}

// ============================================================================
// 14. メインエントリーポイント & UDP/IPC 初期化
// ============================================================================

STATIC_TEST pid_t g_supervisor_pid = 0;
STATIC_TEST char g_pid_file_path[1024] = "";
STATIC_TEST int g_pid_fd = -1;
STATIC_TEST volatile sig_atomic_t g_supervisor_should_exit = 0;
STATIC_TEST volatile sig_atomic_t g_supervisor_got_sighup = 0;
STATIC_TEST volatile sig_atomic_t g_supervisor_term_count = 0; /* SIGTERM / SIGINT taken by the handler (not by sigtimedwait) */
#define SHUTDOWN_KILL_MS 10000   /* the manager SIGKILLs the children that ignore SIGTERM for this long */
#define SHUTDOWN_GIVEUP_MS 5000  /* ... and stops waiting for those that do not die from SIGKILL either */
#define SHUTDOWN_STORE_KILL_MS 120000   /* 0.7: a Backend in the stop of its zone store (stopshare_t) is killed only after this long */

/* X-01: ハンドラはどのスレッドでも動くので、volatile sig_atomic_t ではなくロックフリーの
 * atomic にする (C11 7.14.1.1 はハンドラと割り込まれたコードの間しか定めない)。 */
STATIC_TEST _Atomic int g_backend_should_exit = 0;
/* SIGTERM / SIGINT。起動が終わって制御スレッドがシグナルを受けられるようになった後は、
 * 制御スレッドが dnstap に STOP を送ってから終了する (O-03) ので、ここでは何もしない。
 * 起動中と、2回目のシグナル (終了処理が止まっている場合) はすぐに終了する。 */
STATIC_TEST void backend_sig_handler(int sig) {
  (void)sig;
  int already = atomic_exchange_explicit(&g_backend_should_exit, 1, memory_order_acq_rel);
  if (!already &&
      atomic_load_explicit(&g_privilege_drop_complete, memory_order_acquire) &&
      atomic_load_explicit(&g_control_signals_ready, memory_order_acquire)) {
    return;
  }
  backend_profile_flush();
  _exit(0);
}

/* P5: バックエンドの SIGHUP。保留させるためだけのハンドラ (sighup_from_manager())。SIG_IGN だと届いた時点で捨てられて
 * 送信元が取り出せず、SIG_DFL だとブロックしていないスレッドに届いたときにプロセスが終わる。全スレッドがブロックして
 * いる間は実行されない (保留のまま sigtimedwait() が取り出す) ので、単体テストが直接呼び、実際に配って確かめる。 */
STATIC_TEST void backend_sighup_noop(int sig) {
  (void)sig;
}

/* Backend の通常の終了 (SIGTERM、karictl stop、Supervisor の終了)。dnstap のリングを
 * 送り切って STOP / FINISH を交わしてから _exit() する (O-03、O-15)。複数のスレッドから
 * 同時に呼ばれたら、最初の1つだけが進み、残りはプロセスの終了を待つ。 */
static _Atomic bool g_backend_shutting_down = false;
__attribute__((noreturn)) void backend_shutdown(int code) {
  if (atomic_exchange_explicit(&g_backend_shutting_down, true, memory_order_acq_rel)) {
    for (;;)
      sleep(1);
  }
  syslog(LOG_NOTICE, "[Backend] Shutting down");
  dnstap_shutdown(DNSTAP_SHUTDOWN_WAIT_MS);
  if (db_store_enabled()) atomic_store_explicit(&g_stopshare->store_stop_pid, (int)getpid(), memory_order_release);   // 0.7: the Manager waits up to SHUTDOWN_STORE_KILL_MS (stopshare_t)
#ifdef KARIDNS_TEST_EVICT
  {
    /* TEST ONLY (karidns-evict, and the instrumented karidns of `make coverage`; never a production build): a stop of the store that takes this long
     * (tests/run_db_store_stop_wait_test.sh: the Manager does not kill it at SHUTDOWN_KILL_MS; without a store it is a Backend that is slow to end, which is killed) */
    const char *d = getenv("KARIDNS_TEST_STORE_STOP_DELAY_MS");
    const long ms = d ? atol(d) : 0;
    if (ms > 0) {
      struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
      while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
    }
  }
#endif
  db_store_stop();                       // 0.7 store S2: what is queued is written, the store is checkpointed
  atomic_store_explicit(&g_stopshare->store_stop_pid, 0, memory_order_release);
  backend_exit(code);
}

STATIC_TEST void supervisor_sig_handler(int sig) {
  if (sig == SIGHUP) {
    g_supervisor_got_sighup = 1;
  } else {
    g_supervisor_should_exit = 1;
    g_supervisor_term_count++;
  }
}

/* SIGCHLD only has to stay pending for the supervisor's sigtimedwait(); the children are collected with waitpid() */
STATIC_TEST void supervisor_sigchld_handler(int sig) {
  (void)sig;
}

/* M4: true when a server accepts connections on the UNIX socket `path` (a running instance's control socket, which the start must not unlink);
 * false when there is no such file, nobody listens on it (a stale file from a crash), or the path does not fit. */
STATIC_TEST bool control_socket_in_use(const char *path) {
  struct sockaddr_un un;
  memset(&un, 0, sizeof(un));
  un.sun_family = AF_UNIX;
  if (!path || strlen(path) >= sizeof(un.sun_path)) return false;
  strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  bool in_use = connect(fd, (struct sockaddr *)&un, sizeof(un)) == 0;
  close(fd);
  return in_use;
}

/* 0.7: the control socket this start bound, until the Backend has it.  A start that ends before (a refusal after the bind: allow-group, the
 * log hand-off, the loader / plugin pairs, the fork of the Backend; every exit() and return from main(), through atexit()) removes that file
 * and nothing else: through a descriptor of the directory that was checked (unlinkat), and only while the name is still the socket it made
 * (device and inode), so a socket another server bound meanwhile stays.  After the fork the socket is the Backend's: it stays after a stop, as
 * before, and the next start replaces it. */
static struct {
  bool bound;
  int dir_fd;                          /* a duplicate of the checked directory's descriptor; -1: bound by path */
  char name[sizeof(((struct sockaddr_un *)0)->sun_path)];   /* the name in dir_fd, or the path */
  dev_t dev;
  ino_t ino;
} g_ctl_bound = { false, -1, "", 0, 0 };

/* the start goes on (the Backend owns the socket) or the socket is gone: nothing to remove; the directory descriptor is closed (it must not
 * reach the Backend) */
STATIC_TEST void ctl_bound_forget(void) {
  if (g_ctl_bound.dir_fd >= 0) close(g_ctl_bound.dir_fd);
  g_ctl_bound.dir_fd = -1;
  g_ctl_bound.bound = false;
}

/* right after the bind: `name` in `dir_fd` (or the path when dir_fd < 0) is the socket this start made.  false: it cannot be told apart
 * (nothing will be removed) */
STATIC_TEST bool ctl_bound_set(int dir_fd, const char *name) {
  struct stat st;
  ctl_bound_forget();
  if (!name || strlen(name) >= sizeof(g_ctl_bound.name)) return false;
  g_ctl_bound.dir_fd = dir_fd >= 0 ? fcntl(dir_fd, F_DUPFD_CLOEXEC, 0) : -1;
  if ((dir_fd >= 0 && g_ctl_bound.dir_fd < 0) ||
      (g_ctl_bound.dir_fd >= 0 ? fstatat(g_ctl_bound.dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) : lstat(name, &st)) != 0 || !S_ISSOCK(st.st_mode)) {
    ctl_bound_forget();
    return false;
  }
  strlcpy(g_ctl_bound.name, name, sizeof(g_ctl_bound.name));
  g_ctl_bound.dev = st.st_dev;
  g_ctl_bound.ino = st.st_ino;
  g_ctl_bound.bound = true;
  return true;
}

/* atexit(): removes the socket this start bound (above); a no-op after ctl_bound_forget() */
STATIC_TEST void ctl_bound_unlink(void) {
  if (g_ctl_bound.bound) {
    struct stat st;
    int fd = g_ctl_bound.dir_fd;
    bool same = (fd >= 0 ? fstatat(fd, g_ctl_bound.name, &st, AT_SYMLINK_NOFOLLOW) : lstat(g_ctl_bound.name, &st)) == 0 && S_ISSOCK(st.st_mode) &&
                st.st_dev == g_ctl_bound.dev && st.st_ino == g_ctl_bound.ino;
    if (same && (fd >= 0 ? unlinkat(fd, g_ctl_bound.name, 0) : unlink(g_ctl_bound.name)) != 0)
      syslog(LOG_WARNING, "[Startup] Could not remove the control socket '%s' of the refused start: %s", g_ctl_bound.name, strerror(errno));
  }
  ctl_bound_forget();
}

STATIC_TEST void cleanup_pid_file(void) {
  if (g_supervisor_pid != 0 && getpid() == g_supervisor_pid) {
    if (g_pid_fd >= 0) {
      close(g_pid_fd);
      g_pid_fd = -1;
    }
    if (g_pid_file_path[0] != '\0') {
      unlink(g_pid_file_path);
      g_pid_file_path[0] = '\0';
    }
  }
}

/* false (errno set): a fork or setsid() failed; the caller, the process that started or the first child, refuses the start like any other
 * refusal before it (0.7: this used to exit() here, which left the log files it had made root-owned and the pid file behind) */
STATIC_TEST bool daemonize(void) {
  pid_t pid = fork();
  if (pid < 0)
    return false;
  if (pid > 0)
    exit(EXIT_SUCCESS);
  if (setsid() < 0)
    return false;
  pid = fork();
  if (pid < 0)
    return false;
  if (pid > 0)
    exit(EXIT_SUCCESS);
  /* No chdir("/") here (BIND's named_os_daemonize() does not either): the daemon keeps the directory it was started in, or options
   * { directory } (main() chdir()s there once), so that a relative UNIX socket path (control-channel, dnstap) means the same after this
   * point as before it.  A pid file and the other files are opened through absolute names or the directory fd cache anyway.  The cost is
   * the one BIND has: that directory's file system stays busy, and a core dump is written there. */
  close(STDIN_FILENO);
  close(STDOUT_FILENO);
  close(STDERR_FILENO);
  int fd = open("/dev/null", O_RDWR);
  if (fd < 0)
    return true; // /dev/null を開けなければ諦める
  if (fd != STDIN_FILENO) {
    /* [L-1] fd が stdin でない場合は dup2 で stdin に持ってきて元の fd を閉じる */
    dup2(fd, STDIN_FILENO);
    close(fd);
    fd = STDIN_FILENO;
  }
  dup2(fd, STDOUT_FILENO);
  dup2(fd, STDERR_FILENO);
  cap_rights_t io_rights;
  cap_rights_init(&io_rights, CAP_READ, CAP_WRITE, CAP_FSTAT);
  for (int stdio_fd = STDIN_FILENO; stdio_fd <= STDERR_FILENO; stdio_fd++)
    if (!limit_fd_rights(stdio_fd, &io_rights, "standard I/O"))   /* (logged, errno set; review 2026-11-23 A-L1: refused like a failed fork) */
      return false;
  return true;
}

/* SO_RCVBUF / SO_SNDBUF of an IPC socket.  A refusal or a smaller buffer than asked for (the kernel clamps to kern.ipc.maxsockbuf and
 * net.local.dgram.*) is counted; setup_ipc_tables() logs one warning for all of them. */
static int g_ipc_buf_short;
static int g_ipc_buf_asked, g_ipc_buf_got, g_ipc_buf_err;
static bool g_ipc_buf_written;    /* 0.7: a short one was a size the configuration wrote (udp-recvbuf-size / udp-sndbuf-size): WARNING, else NOTICE */
static void ipc_set_buf(int fd, int opt, int size, bool queue) {
  int err = 0;
  const int got = sockbuf_set(fd, opt, size, &err);          /* the size asked for, or the most the kernel takes (sockbuf_set()) */
  if (queue) sockbuf_note(SOCKBUF_IPC, opt == SO_RCVBUF ? 0 : 1, size, got);
  if (got < size) {
    g_ipc_buf_short++;
    if (queue && g_udp_buf_set[opt == SO_RCVBUF ? 0 : 1]) g_ipc_buf_written = true;
    g_ipc_buf_asked = size;
    g_ipc_buf_got = got;
    g_ipc_buf_err = err;
  }
}

STATIC_TEST void setup_ipc_tables(int num_workers) {
  g_num_workers = num_workers;
  g_ipc_buf_short = 0;
  g_ipc_buf_written = false;
  ipcd_init();   /* (before the Backend and the routers are forked: they share the counters) */
  /* B3 phase 3: the packed replies of a worker stay under the kernel's limit of one unix datagram (a larger one is EMSGSIZE whatever the buffers
   * are); 64 KiB at most, the size of the router's receive buffers.  Read here, before the fork: the Backend inherits it. */
  const long long maxdgram = sysctl_num("net.local.dgram.maxdgram");
  g_ipc_pack_max = maxdgram >= (long long)(sizeof(udp_ipc_t) + DNS_HEADER_SIZE) ? (maxdgram < 65536 ? (size_t)maxdgram : 65536) : UDP_IPC_PACK_DEFAULT;
  server_config_t *cfg = &g_config_db.config_a;
  int rcvbuf_size, sndbuf_size;
  udp_buf_sizes(cfg, &rcvbuf_size, &sndbuf_size);

  for (int f = 0; f < g_num_frontend_routers; f++) {
    for (int w = 0; w < num_workers; w++) {
      if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_ipc_fds[f][w]) < 0) {   /* (review 2026-11-23 F-B2: an exec'd child, the loader or a plugin, never inherits an end; fork() keeps them) */
        syslog(LOG_CRIT, "[IPC] Failed to create socketpair for router %d worker %d: %m", f, w);
        log_startup_refused();   // 0.7: (start-up only) the log files this start made go to the run user, as on the other refusals
        exit(1);
      }
      fcntl(g_ipc_fds[f][w][0], F_SETFL,
            fcntl(g_ipc_fds[f][w][0], F_GETFL, 0) | O_NONBLOCK);
      fcntl(g_ipc_fds[f][w][1], F_SETFL,
            fcntl(g_ipc_fds[f][w][1], F_GETFL, 0) | O_NONBLOCK);
      ipc_set_buf(g_ipc_fds[f][w][0], SO_RCVBUF, rcvbuf_size, true);
      ipc_set_buf(g_ipc_fds[f][w][0], SO_SNDBUF, sndbuf_size, true);
      ipc_set_buf(g_ipc_fds[f][w][1], SO_RCVBUF, rcvbuf_size, true);
      ipc_set_buf(g_ipc_fds[f][w][1], SO_SNDBUF, sndbuf_size, true);
    }
  }
#ifdef KARIDNS_TEST_EVICT
  /* TEST ONLY (karidns-evict, make evict, and the instrumented karidns of `make coverage`; never a production build: review 2026-11-23 F-B3, the
   * release binary read them from its environment unchecked).  tests/run_ipc_drops_test.sh E: the wait of a worker for a full queue to its router
   * (ipc_reply_flush(); 0 = drop at once, as before 0.7), and a small queue of the replies, so that a router held for a moment fills it: the send
   * buffer of the worker's end (a connected unix datagram socket of FreeBSD 15 queues what one sender sent up to the sender's SO_SNDBUF; the
   * receiver's SO_RCVBUF does not limit it, measured on 15.1) */
  const char *tb = getenv("KARIDNS_TEST_IPC_REPLY_BUDGET_US"), *tq = getenv("KARIDNS_TEST_IPC_REPLY_QUEUE");
  if (tb && *tb) g_ipc_reply_budget_us = atol(tb);
  const char *trr = getenv("KARIDNS_TEST_ROUTER_REPLY_US");   /* (0.7 reply admission: tests/run_reply_admission_test.sh, a slow router) */
  if (trr && atol(trr) > 0) g_test_router_reply_us = atol(trr);
  const char *tra = getenv("KARIDNS_TEST_REPLY_ADMIT");
  if (tra && strcmp(tra, "0") == 0) g_test_reply_admit_off = true;
  /* (0.7: a loop whose kevent() fails, test_kq_fail_now()) */
  test_kq_fail_parse(getenv("KARIDNS_TEST_WORKER_KEVENT_FAIL"), num_workers, &g_test_kq_fail_worker);
  test_kq_fail_parse(getenv("KARIDNS_TEST_ROUTER_KEVENT_FAIL"), g_num_frontend_routers, &g_test_kq_fail_router);
  test_kq_fail_parse(getenv("KARIDNS_TEST_CTRL_KEVENT_FAIL"), 0, &g_test_kq_fail_ctrl);
  if (tq && atoi(tq) > 0) {
    const int q = atoi(tq);
    for (int f = 0; f < g_num_frontend_routers; f++)
      for (int w = 0; w < num_workers; w++) {
        (void)setsockopt(g_ipc_fds[f][w][1], SOL_SOCKET, SO_SNDBUF, &q, sizeof(q));
        (void)setsockopt(g_ipc_fds[f][w][0], SOL_SOCKET, SO_RCVBUF, &q, sizeof(q));   /* (the router's end too: another kernel may count it there) */
      }
  }
#endif

  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_notify_ipc) < 0) {
    syslog(LOG_CRIT, "[IPC] Failed to create notify socketpair: %m");
    log_startup_refused();
    exit(1);
  }
  fcntl(g_notify_ipc[0], F_SETFL,
        fcntl(g_notify_ipc[0], F_GETFL, 0) | O_NONBLOCK);
  fcntl(g_notify_ipc[1], F_SETFL,
        fcntl(g_notify_ipc[1], F_GETFL, 0) | O_NONBLOCK);
  int nbufsize = 1024 * 1024; // 1MB
  ipc_set_buf(g_notify_ipc[0], SO_RCVBUF, nbufsize, false);
  ipc_set_buf(g_notify_ipc[0], SO_SNDBUF, nbufsize, false);
  ipc_set_buf(g_notify_ipc[1], SO_RCVBUF, nbufsize, false);
  ipc_set_buf(g_notify_ipc[1], SO_SNDBUF, nbufsize, false);
  if (g_ipc_buf_short > 0)
    syslog(sockbuf_short_level(g_ipc_buf_written), "[IPC] %s: %d socket buffer setting(s) between the routers and the workers did not get the size asked for (last: asked %d%s, got %d%s%s; limited by "
                        "kern.ipc.maxsockbuf=%lld; set it to %lu to get %d, or lower udp-recvbuf-size / udp-sndbuf-size).  A queue that is too small drops queries and replies when a "
                        "worker is busy (counted: karictl ipcstats).  net.local.dgram.recvspace=%lld is what a socket keeps when the kernel could not enlarge it; "
                        "net.local.dgram.maxdgram=%lld limits one message",
           g_ipc_buf_written ? "WARNING" : "NOTICE", g_ipc_buf_short, g_ipc_buf_asked, g_ipc_buf_written ? "" : " (the default)", g_ipc_buf_got, g_ipc_buf_err ? ", setsockopt: " : "", g_ipc_buf_err ? strerror(g_ipc_buf_err) : "",
           sockbuf_maxsockbuf(), sockbuf_maxsockbuf_for((unsigned long)g_ipc_buf_asked), g_ipc_buf_asked,
           sysctl_num("net.local.dgram.recvspace"), sysctl_num("net.local.dgram.maxdgram"));
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_notify_resp_ipc) < 0) {
    syslog(LOG_CRIT, "[IPC] Failed to create NOTIFY response socketpair: %m");
    log_startup_refused();
    exit(1);
  }
  fcntl(g_notify_resp_ipc[0], F_SETFL, fcntl(g_notify_resp_ipc[0], F_GETFL, 0) | O_NONBLOCK);
  fcntl(g_notify_resp_ipc[1], F_SETFL, fcntl(g_notify_resp_ipc[1], F_GETFL, 0) | O_NONBLOCK);
  /* the receiving ends [0] and the sending ends [1] of both NOTIFY pairs; review 2026-11-23 A-L1: a descriptor that keeps wider rights refuses the
   * start (it was not checked) */
  cap_rights_t n_rights_0, n_rights_1;
  cap_rights_init(&n_rights_0, CAP_RECV, CAP_EVENT);
  cap_rights_init(&n_rights_1, CAP_SEND, CAP_EVENT, CAP_FCNTL);
  if (!limit_fd_rights(g_notify_ipc[0], &n_rights_0, "NOTIFY IPC") || !limit_fd_rights(g_notify_ipc[1], &n_rights_1, "NOTIFY IPC") ||
      !limit_fd_rights(g_notify_resp_ipc[0], &n_rights_0, "NOTIFY response IPC") || !limit_fd_rights(g_notify_resp_ipc[1], &n_rights_1, "NOTIFY response IPC")) {
    log_startup_refused();
    exit(1);
  }
}

/* 非root起動時に、path (pid file / 制御ソケット) を作成できるかを
 * daemonize() 前に検査する。root起動時は ensure_priv_dir_safe() が
 * ディレクトリを用意するため対象外。daemonize() は cwd を変えないので、
 * 相対パスもデーモン起動時を含め、実際に使われるときと同じ cwd (起動ディレクトリ、
 * または options { directory }) で検査する。
 * check_existing: 既存ファイルを上書きオープンする場合 (pid file) は
 * ファイル自体の書き込み権も検査する。 */
STATIC_TEST bool preflight_writable_path(const char *path, const char *what, bool foreground,
                                         bool check_existing, const char *hint) {
  (void)foreground;
  if (!path || path[0] == '\0' || strcmp(path, "none") == 0 || geteuid() == 0)
    return true;

  char dir[PATH_MAX];
  if (strlen(path) >= sizeof(dir))
    return true; /* 長すぎるパスは後段の実処理がエラーにする */
  strcpy(dir, path);
  char *slash = strrchr(dir, '/');
  if (!slash)
    strcpy(dir, ".");
  else if (slash == dir)
    dir[1] = '\0';
  else
    *slash = '\0';

  const char *problem = NULL;
  int err = 0;
  if (access(dir, W_OK | X_OK) != 0) {
    err = errno;
    problem = dir;
  } else if (check_existing && access(path, F_OK) == 0 && access(path, W_OK) != 0) {
    err = errno;
    problem = path;
  }
  if (!problem)
    return true;
  syslog(LOG_ERR, "[Startup] Cannot create %s '%s': '%s' is not writable by uid %u (%s). %s",
         what, path, problem, (unsigned)geteuid(), strerror(err), hint);
  fprintf(stderr, "[ERROR] Cannot create %s '%s': '%s' is not writable by uid %u (%s). %s\n",
          what, path, problem, (unsigned)geteuid(), strerror(err), hint);
  return false;
}

/* A UNIX socket path (control-channel, dnstap) must fit sun_path.  Checked before daemonize() so that the message reaches the terminal
 * (the later bind() / connect() would cut the name or fail with ENAMETOOLONG after stderr is gone).  The name is used as written: a relative
 * one resolves against the working directory, which is options { directory } when that is set (main() chdir()s there). */
STATIC_TEST bool check_unix_socket_path(const char *path, const char *what) {
  struct sockaddr_un un;
  if (!path || strlen(path) < sizeof(un.sun_path))
    return true;
  syslog(LOG_ERR, "[Config] Refusing to start: the %s '%.40s...' is %zu bytes long; a UNIX socket path holds at most %zu bytes (sun_path). "
         "Use a shorter name: a relative one is resolved against options { directory } or the directory karidns was started in.",
         what, path, strlen(path), sizeof(un.sun_path) - 1);
  fprintf(stderr, "[ERROR] Refusing to start: the %s '%.40s...' is %zu bytes long; a UNIX socket path holds at most %zu bytes (sun_path). "
          "Use a shorter name: a relative one is resolved against options { directory } or the directory karidns was started in.\n",
          what, path, strlen(path), sizeof(un.sun_path) - 1);
  return false;
}

/* 非root起動時、type "program" ゾーンの program-user (未指定なら options.user を
 * 継承) が実行ユーザーと異なると、プラグイン子プロセスは setuid できず
 * 応答不能のまま動き続けてしまう。起動前に検出して起動を中止する。 */
STATIC_TEST bool validate_program_zone_users(server_config_t *cfg) {
  if (!cfg)
    return true;
  for (view_config_t *v = cfg->views; v; v = v->next) {
    for (zone_config_t *z = v->zones; z; z = z->next) {
      if (!z->type || strcasecmp(z->type, "program") != 0 || !zext(z)->program_user)
        continue;
      uid_t puid;
      gid_t pgid;
      bool found = lookup_user_ids(zext(z)->program_user, &puid, &pgid);
      /* P4: a program-user that is root by another name (uid 0, or the root group as its primary group) is refused,
       * as a start as root with no program-user is not run either (the manager, dns_plugin_sup.c) */
      char id_err[256];
      if (identity_names_root(zext(z)->program_user, NULL, id_err, sizeof(id_err))) {
        syslog(LOG_ERR, "[Config] Refusing: zone '%s': program-user: %s", z->domain, id_err);
        fprintf(stderr, "[ERROR] Refusing: zone '%s': program-user: %s\n", z->domain, id_err);
        return false;
      }
      if (geteuid() == 0)
        continue;
      if (found && puid == geteuid() && puid == getuid())
        continue;
      syslog(LOG_ERR, "[Config] Refusing to start: zone '%s': program-user '%s' %s; a non-root "
                      "process (uid %u) cannot switch to another user. Start karidns as root, or "
                      "set program-user to the user karidns runs as.",
             z->domain, zext(z)->program_user, found ? "differs from the running user" : "not found",
             (unsigned)geteuid());
      fprintf(stderr, "[ERROR] Refusing to start: zone '%s': program-user '%s' %s; a non-root "
                      "process (uid %u) cannot switch to another user. Start karidns as root, or "
                      "set program-user to the user karidns runs as.\n",
              z->domain, zext(z)->program_user, found ? "differs from the running user" : "not found",
              (unsigned)geteuid());
      return false;
    }
  }
  return true;
}

/* 待受アドレス/ポートへ UDP・TCP を実際に bind できるかを daemonize() 前に
 * 試す。ソケットオプションは open_router_udp_sockets() / worker_thread_func()
 * の実処理と揃え、結果が食い違わないようにする。確認後は即 close する
 * (実際の待受ソケットは Frontend / Backend 子プロセスが開く)。 */
STATIC_TEST bool preflight_listen_ports(server_config_t *cfg) {
  int opt = 1;

  for (int i = 0; i < cfg->listen_count; i++) {
    const listen_addr_t *la = &cfg->listen[i];
    struct sockaddr_storage addr;
    socklen_t addr_len = listen_addr_sockaddr(la, &addr);
    int family = la->family;
    for (int t = 0; t < 2; t++) {
      int type = (t == 0) ? SOCK_DGRAM : SOCK_STREAM;
      int fd = socket(family, type, 0);
      if (fd < 0)
        continue; /* 実処理と同じく、未対応のアドレスファミリは対象外 */
      if (type == SOCK_STREAM)
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
      if (family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
#ifdef SO_REUSEPORT_LB
      if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT_LB, &opt, sizeof(opt)) < 0)
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#else
      setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
      if (bind(fd, (struct sockaddr *)&addr, addr_len) != 0) {
        int err = errno;
        close(fd);
        const char *proto = (type == SOCK_DGRAM) ? "UDP" : "TCP";
        syslog(LOG_ERR, "[Startup] Refusing to start: cannot bind %s port %d on %s: %s%s",
               proto, (int)la->port, la->text, strerror(err), bind_error_hint(err, la->port));
        fprintf(stderr, "[ERROR] Refusing to start: cannot bind %s port %d on %s: %s%s\n",
                proto, (int)la->port, la->text, strerror(err), bind_error_hint(err, la->port));
        return false;
      }
      close(fd);
    }
  }
  /* a configuration that selects no address (listen-on { none; } and the like) would start a server that answers nobody */
  if (cfg->listen_count == 0) {
    syslog(LOG_ERR, "[Startup] Refusing to start: listen-on, listen-on-v6 and bind-address select no address to listen on");
    fprintf(stderr, "[ERROR] Refusing to start: listen-on, listen-on-v6 and bind-address select no address to listen on\n");
    return false;
  }
  return true;
}

/* notify-source / transfer-source (and their -v6 forms) and the `source` of primaries / also-notify lists: BIND refuses to start a
 * server whose source address it cannot bind.  Every distinct address of the configuration (server_config_t.xfr_sources, with the
 * place where it is written) is bound once, UDP for a NOTIFY source and TCP for a transfer source, with port 0, and closed again;
 * the sockets that are used are made later by the Router (NOTIFY) and the connect broker (transfers). */
STATIC_TEST bool preflight_xfr_sources(server_config_t *cfg) {
  for (int i = 0; i < cfg->xfr_source_count; i++) {
    const xfr_source_t *s = &cfg->xfr_sources[i];
    for (int t = 0; t < 2; t++) {
      if (t == 0 ? !s->notify : !s->xfer) continue;
      int fd = socket(s->family, t == 0 ? SOCK_DGRAM : SOCK_STREAM, 0);
      if (fd < 0) continue;
      struct sockaddr_storage ss;
      memset(&ss, 0, sizeof(ss));
      socklen_t sl;
      if (s->family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, s->addr, sizeof(sin->sin_addr));
        sl = sizeof(*sin);
      } else {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, s->addr, sizeof(sin6->sin6_addr));
        sl = sizeof(*sin6);
      }
      if (bind(fd, (struct sockaddr *)&ss, sl) != 0) {
        int err = errno;
        close(fd);
        syslog(LOG_ERR, "[Startup] Refusing to start: %s: %s %s: cannot use it as a source address: %s", s->loc[0] ? s->loc : "configuration",
               s->what, s->text, strerror(err));
        fprintf(stderr, "[ERROR] Refusing to start: %s: %s %s: cannot use it as a source address: %s\n", s->loc[0] ? s->loc : "configuration",
                s->what, s->text, strerror(err));
        return false;
      }
      close(fd);
    }
  }
  return true;
}

/* 0.7 review (Gemini F-53): the directory of the pid file or of the control socket was checked (ensure_priv_dir_safe()) but cannot be opened now
 * (dir_fd < 0, errno set by the open()).  As root that refuses the start: the file would be made by its path, whose components are looked up again
 * after the check (a directory above it swapped for a symlink in between redirects the root-owned create / unlink / bind), and the descriptor is
 * what keeps the check and the use on one directory.  A start as another user keeps the path (it has no rights to lend).  true: go on. */
STATIC_TEST bool priv_dir_fd_needed(int dir_fd, uid_t euid, const char *what, const char *dir_buf) {
  if (dir_fd >= 0 || euid != 0) return true;
  const int e = errno;
  syslog(LOG_ERR, "[Startup] Refusing to start: the directory '%s' of the %s cannot be opened: %s (as root it is not used by its path)", dir_buf, what,
         strerror(e));
  fprintf(stderr, "[ERROR] Refusing to start: the directory '%s' of the %s cannot be opened: %s (as root it is not used by its path)\n", dir_buf, what,
          strerror(e));
  return false;
}

/* The check on the descriptor itself: a directory opened with O_NOFOLLOW is root-owned and not writable by group / other.  The fd that passes is
 * the one the caller then creates files through (openat / bindat), so a path component swapped after the check cannot redirect them. */
static bool priv_dir_fd_safe(int dfd, const char *dir_buf) {
  struct stat st;
  bool ok = (fstat(dfd, &st) == 0) && S_ISDIR(st.st_mode) &&
            st.st_uid == 0 && !(st.st_mode & (S_IWGRP | S_IWOTH));
  if (!ok) {
    syslog(LOG_ERR, "[Startup] Refusing to use directory '%s': not root-owned and non-writable by "
                     "group/other (possible pre-planted directory attack)", dir_buf);
    fprintf(stderr, "[ERROR] Refusing to use directory '%s': not root-owned and non-writable by "
                     "group/other (possible pre-planted directory attack)\n", dir_buf);
  }
  return ok;
}

/* 0.7 review: the pid file or the control socket directly in "/" or with no directory in its name (the working directory) is made through a
 * descriptor of that directory, checked as ensure_priv_dir_safe() checks one: as root a directory that cannot be opened (priv_dir_fd_needed())
 * or that is not root-owned or is writable by group / other (priv_dir_fd_safe()) refuses the start.  Returns the descriptor, -1 (not root and
 * not openable: the caller uses the path as before) or -2 (refused, logged). */
STATIC_TEST int priv_top_dir_open(const char *dir, uid_t euid, const char *what) {
  const int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (!priv_dir_fd_needed(fd, euid, what, dir)) return -2;
  if (fd >= 0 && euid == 0 && !priv_dir_fd_safe(fd, dir)) {
    close(fd);
    return -2;
  }
  return fd;
}

/* [SEC] pidfile / control-socket 用ディレクトリの安全性検証。
 *
 * mkdir(dir_buf, 0755) 自体はシンボリックリンクを追跡しないため作成時の
 * 攻撃は受けないが、そのディレクトリが「既に存在していた」場合(mkdirが
 * EEXISTで返る場合)には何も検証していなかった。root権限で起動する前に、
 * 非rootユーザーがコンテナの共有ボリューム等を通じてそのパスへ罠の
 * ディレクトリ(自ユーザー所有・group/other書き込み可)を事前に用意して
 * いても、そのまま使ってしまう。
 *
 * ここではO_NOFOLLOW付きでディレクトリ自体をオープンし、そのfdに対して
 * fstat()することでシンボリックリンク追跡やTOCTOUなしに実体を検査する。
 * root所有でなく、group/otherに書き込み可能な場合は「事前に仕込まれた
 * ディレクトリ」の可能性があるため、起動をfail-closedで拒否する。
 * geteuid()!=0(非root実行)の場合は特権境界を跨がないため検証しない。 */
bool ensure_priv_dir_safe(const char *dir_buf) {
  if (!dir_buf || dir_buf[0] == '\0')
    return true;
  if (geteuid() != 0)
    return true; /* 非root実行では特権昇格の懸念がないため検証不要 */

  if (mkdir(dir_buf, 0755) != 0 && errno != EEXIST) {
    /* 作成失敗時は後続のopen()/bind()が本来のエラーを報告するので
     * ここではブロックしない。 */
    return true;
  }

  int dfd = open(dir_buf, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY);
  if (dfd < 0) {
    syslog(LOG_ERR, "[Startup] Failed to verify directory '%s': %s", dir_buf, strerror(errno));
    fprintf(stderr, "[ERROR] Failed to verify directory '%s': %s\n", dir_buf, strerror(errno));
    return false;
  }
  bool ok = priv_dir_fd_safe(dfd, dir_buf);
  close(dfd);
  return ok;
}

/* 0.7: true (logged; the start is refused) when the directory of `path` (the pid file or the control socket) is also the directory of a log
 * file, and this start made it for the log (prepare_log_dir() hands such a directory to the run user) or it is already not root-owned or
 * writable by group / other.  The run user writes to a log directory (it rolls and makes the files there); it must not be able to write to the
 * directory of the pid file or of the control socket (ensure_priv_dir_safe()): with both in one directory such a start worked once and the
 * next one was refused.  A root-owned directory that was there keeps working as before.  Only as root (the directories are compared by device
 * and inode; nothing is opened or changed). */
/* 0.7: true when the directory `anc` is a strict ancestor of the directory `dir`, or, when `dir` does not exist yet, `anc` is its parent or
 * above it (ensure_priv_dir_safe() makes `dir` in its parent; a parent that does not exist either fails there).  It walks up from the
 * directory itself with openat(fd, "..") and compares device and inode, so symlinks and ".." in `dir` cannot hide the relation; it stops at
 * "/" (or at the root of a jail or chroot), where ".." is the directory itself.  Only refuses a start: nothing is opened for use or changed. */
STATIC_TEST bool dir_is_below(const char *dir, const struct stat *anc) {
  int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  bool self = false;                              /* the directory in hand counts too (the parent of a `dir` still to be made) */
  if (fd < 0) {
    char parent[PATH_MAX], leaf[PATH_MAX];
    if (errno != ENOENT || !split_path_for_openat(dir, parent, sizeof(parent), leaf, sizeof(leaf))) return false;
    if ((fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0) return false;
    self = true;
  }
  struct stat cur;
  bool below = false;
  if (fstat(fd, &cur) == 0) {
    for (int depth = 0; depth < PATH_MAX / 2; depth++) {   /* (a bound: every step names at least "x/") */
      if (self && cur.st_dev == anc->st_dev && cur.st_ino == anc->st_ino) {
        below = true;
        break;
      }
      int up = openat(fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      close(fd);
      fd = up;
      struct stat next;
      if (fd < 0 || fstat(fd, &next) != 0 || (next.st_dev == cur.st_dev && next.st_ino == cur.st_ino)) break;
      cur = next;
      self = true;
    }
  }
  if (fd >= 0) close(fd);
  return below;
}

STATIC_TEST bool startup_dir_shared_with_log(const char *path, const char *what) {
  char dir[PATH_MAX], base[PATH_MAX];
  struct stat ds;
  const char *slash = path ? strrchr(path, '/') : NULL;
  /* (as in main(): a name without a directory, or in "/", gets no ensure_priv_dir_safe() check either) */
  if (geteuid() != 0 || !slash || slash == path || !split_path_for_openat(path, dir, sizeof(dir), base, sizeof(base))) return false;
  bool have_dir = stat(dir, &ds) == 0;            /* (ensure_priv_dir_safe() makes it after this check when it is not there yet) */
  for (log_channel_t *ch = log_runtime_current_channels(); ch; ch = ch->next) {
    char ldir[PATH_MAX], lbase[PATH_MAX];
    struct stat ls;
    if (ch->dest != LOGDEST_FILE || !ch->file_path || !split_path_for_openat(ch->file_path, ldir, sizeof(ldir), lbase, sizeof(lbase)) ||
        stat(ldir, &ls) != 0)
      continue;
    if (!have_dir || ls.st_dev != ds.st_dev || ls.st_ino != ds.st_ino) {
      /* a log directory this start made above the pid file / control socket directory: the run user gets it at the hand-off and could rename
       * the root-owned directory in it away and put one of its own there.  One that was there before is used as before. */
      if (!log_dir_was_created(ldir) || !dir_is_below(dir, &ls)) continue;
      syslog(LOG_ERR, "[Startup] Refusing to start: the directory '%s' of the log file '%s', made by this start, contains the %s directory '%s'; "
                      "the run user writes to a log directory, and could replace the %s directory in it: put the log files in a directory of their "
                      "own that is not above it", ldir, ch->file_path, what, dir, what);
      fprintf(stderr, "[ERROR] Refusing to start: the directory '%s' of the log file '%s', made by this start, contains the %s directory '%s'; "
                      "the run user writes to a log directory, and could replace the %s directory in it: put the log files in a directory of their "
                      "own that is not above it\n", ldir, ch->file_path, what, dir, what);
      return true;
    }
    if (!log_dir_was_created(ldir) && ds.st_uid == 0 && !(ds.st_mode & (S_IWGRP | S_IWOTH))) continue;
    syslog(LOG_ERR, "[Startup] Refusing to start: the %s directory '%s' is also the directory of the log file '%s'; the run user writes to a "
                    "log directory, and must not be able to write to the %s directory: put the log files in a directory of their own", what, dir,
           ch->file_path, what);
    fprintf(stderr, "[ERROR] Refusing to start: the %s directory '%s' is also the directory of the log file '%s'; the run user writes to a "
                    "log directory, and must not be able to write to the %s directory: put the log files in a directory of their own\n", what,
            dir, ch->file_path, what);
    return true;
  }
  return false;
}

#ifndef KARIDNS_UNIT_TEST
// 0.6.2: the supervisor of the program zone plugins (the manager uses it; the Backend and the routers only close its end)
static plug_sup_t g_plug_sup;

int main(int argc, char **argv) {
  assert(calc_fnv1a_str("*.") == FNV1A_WILDCARD_PREFIX_HASH);
  init_server_cookie_secret();
  tzset();
  g_boot_time = time(NULL);
  g_last_configured_time = g_boot_time;
  capture_host_status_info();

  // Force OpenSSL lazy initialization before entering Capsicum sandbox.
  // NOTE: RFC 9018 Server Cookie は SipHash-2-4 (OpenSSL非依存) になったため、従来のように
  // generate_server_cookie() を呼んでもOpenSSLは初期化されない。かつてはその内部の
  // HMAC(EVP_sha256) が副作用として初期化を済ませていたが、それに依存してはならない。
  // 初期化を怠ると、cap_enter() 後の最初のHMAC (TSIG検証/署名, karictl制御チャネルのAUTH) が
  // openssl.cnf を open() しようとして ECAPMODE -> SIGTRAP となりbackendが死ぬ。
  // 明示的に全TSIGアルゴリズムのHMACを事前実行する。
  const bool crypto_prewarm_ok = tsig_prewarm_crypto();  // 警告はopenlog()後に出す
  {
    SHA_CTX dummy_sha;
    uint8_t dummy_digest[20];
    SHA1_Init(&dummy_sha);
    SHA1_Update(&dummy_sha, "dummy", 5);
    SHA1_Final(dummy_digest, &dummy_sha);
  }

  /* KARIDNS_NOSYSLOG=1 (a test hook, docs/karidns.md ENVIRONMENT): what would go to syslog(3) goes to stderr only, in LOG_PERROR's form */
  klog_nosyslog_from_env("KariDNS");

  bool foreground = false;
  const char *config_file = NULL;
  const char *cli_pid_file = NULL;

  for (int i = 1; i < argc; i++) {
      if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
          printf("KariDNS %s\n", KARIDNS_VERSION);
          return 0;
      } else if (strcmp(argv[i], "-f") == 0) {
          foreground = true;
      } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
          config_file = argv[++i];
      } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
          const char *val = argv[++i];
          int port = 0;
          int kind = parse_cli_port_arg(val, &port);
          if (kind == 1) {
              g_cli_port_override = port;
              config_set_port_override(port);   /* the parse computes the listen addresses with it, and a reload keeps it */
          } else if (kind < 0) {
              fprintf(stderr, "[ERROR] Invalid port '%s' for -p (expected 1-65535)\n", val);
              return 2;
          } else {
              // 互換のため PID ファイル指定も受け付けるが、-P を案内する
              fprintf(stderr, "[WARNING] '-p %s' is taken as a PID file path; use -P <pid_file> for PID files "
                              "(-p <number> sets the port)\n", val);
              cli_pid_file = val;
          }
      } else if (strcmp(argv[i], "-P") == 0 && i + 1 < argc) {
          cli_pid_file = argv[++i];
      } else if (strcmp(argv[i], "-d") == 0) {
          /* named -d <debug-level>: the debug level in force from the start (karictl trace / notrace change it later) */
          int lvl;
          if (i + 1 >= argc || !klog_parse_debug_level(argv[i + 1], &lvl)) {
              fprintf(stderr, "[ERROR] Invalid debug level '%s' for -d (expected a number from 0 to %d)\n", i + 1 < argc ? argv[i + 1] : "",
                      KLOG_DEBUG_LEVEL_MAX);
              return 2;
          }
          i++;
          klog_set_debug_level(lvl);
      } else {
          config_file = argv[i];
      }
  }

  if (!config_file) {
    fprintf(stderr, "Usage: %s [-v | --version] [-f] [-d <debug_level>] [-p <port|pid_file>] [-P <pid_file>] [-c <config_file> | <config_file>]\n", argv[0]);
    syslog(LOG_ERR, "Usage: %s [-v | --version] [-f] [-d <debug_level>] [-p <port|pid_file>] [-P <pid_file>] [-c <config_file> | <config_file>]", argv[0]);
    return 2;
  }
  if (!getcwd(g_startup_cwd, sizeof(g_startup_cwd))) {
    g_startup_cwd[0] = '\0';
  }
  /* the parser makes the paths that the loader child (started from "/") and the pid file use absolute against this directory (or options { directory }) */
  config_set_base_cwd(g_startup_cwd[0] == '/' ? g_startup_cwd : NULL);
  signal(SIGPIPE, SIG_IGN);
  /* SIGHUP/SIGUSR1/SIGUSR2 の既定動作はプロセス終了。fork する全子プロセス (ブローカー・
   * フロントエンドルーター・バックエンド) のために fork 前に無視にしておく。pkill -HUP karidns の
   * ように全プロセスへ届いても、マネージャーが「子が signal 1 で死んだ」として全体を止めない。
   * リロードを行うマネージャーは後で SIGHUP のハンドラを設定し、バックエンドは kqueue の
   * EVFILT_SIGNAL (無視・ブロックされていても通知される) で受ける。 */
  signal(SIGHUP, SIG_IGN);
  signal(SIGUSR1, SIG_IGN);
  signal(SIGUSR2, SIG_IGN);
  g_cwd_fd = open(".", O_DIRECTORY | O_CLOEXEC | O_RDONLY);
  if (g_cwd_fd >= 0) {
    cap_rights_t cwd_rights;
    cap_rights_init(&cwd_rights, CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_CREATE,
                    CAP_FSTAT, CAP_FSTATFS, CAP_FTRUNCATE, CAP_SEEK,
                    CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT,
                    CAP_FCNTL);
    if (!limit_fd_rights(g_cwd_fd, &cwd_rights, "start-up directory")) {
      /* (logged; review 2026-11-23 A-L1) not kept with wider rights: without it the directories are opened by their relative path, as when it cannot be
       * opened (open_dir_by_path(), outside capability mode only, in the same working directory) */
      close(g_cwd_fd);
      g_cwd_fd = -1;
    }
  }

  g_config_path = config_file;

  openlog("KariDNS", LOG_PID | LOG_NDELAY | LOG_PERROR, LOG_DAEMON);
  syslog(LOG_INFO, "Starting KariDNS %s...", KARIDNS_VERSION);
  if (!crypto_prewarm_ok) {
    syslog(LOG_WARNING, "[Startup] OpenSSL HMAC pre-warm incomplete: some TSIG algorithms are unavailable in this OpenSSL build (e.g. FIPS mode)");
  }

  /* localhost / localnets in address match lists (BIND 9.20 ARM acl): the interfaces of this host, once, here.  The Backend
   * inherits the table through fork() and cannot ask again in capability mode; a reload keeps it (docs/karidns.md "localhost and
   * localnets"). */
  aml_init_interfaces();

  char *config_str = read_entire_file(g_config_path, NULL, NULL);
  if (!config_str)
    return 1;
  if (parse_named_conf_ext(config_str, g_config_path, &g_config_db.config_a) != 0) {
    free(config_str);
    return 1;
  }
  free(config_str);
  /* options { directory }: opened once, here, before any sandbox; a reload keeps using it (config_pin_directory) and reports a changed
   * value as needing a restart.  Its sub-directories (zone files below it, $INCLUDE files) are reached through this fd afterwards. */
  config_pin_directory(g_config_db.config_a.directory);
  if (g_config_db.config_a.directory && !dir_fd_cache_add_root(g_config_db.config_a.directory)) {
    syslog(LOG_ERR, "[Config] Refusing to start: options { directory \"%s\"; } cannot be opened: %s", g_config_db.config_a.directory,
           strerror(errno));
    fprintf(stderr, "[ERROR] Refusing to start: options { directory \"%s\"; } cannot be opened: %s\n", g_config_db.config_a.directory,
            strerror(errno));
    free_server_config_fields(&g_config_db.config_a);
    return 1;
  }
  /* BIND changes into the directory as soon as it has read the statement (directory_callback in bin/named/server.c).  Done once here, before
   * the start-up checks and daemonize() (which no longer leaves the directory): a relative control-channel or dnstap socket path is then
   * looked for in the same place by the pre-flight check, bind() and connect().  A reload never changes directory. */
  if (g_config_db.config_a.directory && chdir(g_config_db.config_a.directory) != 0) {
    syslog(LOG_ERR, "[Config] Refusing to start: cannot change to options { directory \"%s\"; }: %s", g_config_db.config_a.directory,
           strerror(errno));
    fprintf(stderr, "[ERROR] Refusing to start: cannot change to options { directory \"%s\"; }: %s\n", g_config_db.config_a.directory,
            strerror(errno));
    free_server_config_fields(&g_config_db.config_a);
    return 1;
  }
  g_config_db.config_a.generation = 1;
  /* 共有の応答キャッシュ: 起動時に 1 回だけ確保する (大きさの変更は再起動で反映) */
  if (g_config_db.config_a.response_cache_size > 0 &&
      response_cache_init(g_config_db.config_a.response_cache_size) == 0)
    syslog(LOG_WARNING, "[Startup] response-cache-size %zu is too small or could not be allocated; response cache disabled",
           g_config_db.config_a.response_cache_size);

  if (g_cli_port_override > 0) {
    g_config_db.config_a.port = g_cli_port_override;
  }

  const char *effective_pid_file = NULL;
  if (cli_pid_file) {
    effective_pid_file = cli_pid_file;
  } else if (g_config_db.config_a.pid_file) {
    effective_pid_file = g_config_db.config_a.pid_file;
  } else if (!foreground) {
    effective_pid_file = "/var/run/karidns/karidns.pid";
  }
  /* A relative pid file name from -P / -p is made absolute against the startup directory here, like the one from the configuration
   * (config_set_base_cwd): with options { directory } the process is in that directory by now, and -P is relative to where the command
   * was typed.  A name that does not fit g_pid_file_path is an error, never a truncated path. */
  char cli_pid_abs[sizeof(g_pid_file_path)];
  if (effective_pid_file && effective_pid_file == cli_pid_file && effective_pid_file[0] != '/' &&
      strcmp(effective_pid_file, "none") != 0 && effective_pid_file[0] != '\0' && g_startup_cwd[0] == '/') {
    int pn = snprintf(cli_pid_abs, sizeof(cli_pid_abs), "%s/%s", g_startup_cwd, effective_pid_file);
    if (pn < 0 || (size_t)pn >= sizeof(cli_pid_abs)) {
      syslog(LOG_ERR, "[Config] Refusing to start: the PID file '%.64s' is %d bytes long once it is made absolute against the directory "
             "karidns was started in (at most %zu); use a shorter path or an absolute one", effective_pid_file, pn, sizeof(cli_pid_abs) - 1);
      fprintf(stderr, "[ERROR] Refusing to start: the PID file '%.64s' is %d bytes long once it is made absolute against the directory "
              "karidns was started in (at most %zu); use a shorter path or an absolute one\n", effective_pid_file, pn, sizeof(cli_pid_abs) - 1);
      free_server_config_fields(&g_config_db.config_a);
      return 1;
    }
    effective_pid_file = cli_pid_abs;
  }
  if (effective_pid_file && strlen(effective_pid_file) >= sizeof(g_pid_file_path)) {
    syslog(LOG_ERR, "[Config] Refusing to start: the PID file path is %zu bytes long (at most %zu)", strlen(effective_pid_file),
           sizeof(g_pid_file_path) - 1);
    fprintf(stderr, "[ERROR] Refusing to start: the PID file path is %zu bytes long (at most %zu)\n", strlen(effective_pid_file),
            sizeof(g_pid_file_path) - 1);
    free_server_config_fields(&g_config_db.config_a);
    return 1;
  }

  // ---- 起動前検証 ----------------------------------------------------------
  // 失敗を端末(stderr)と終了コードで確実に返せるよう、daemonize() より前に行う。
  // (daemonize() 後は親プロセスが即 exit(0) し、stderr も /dev/null になるため)

  // 特権分離が本サーバの前提とするセキュリティモデルであるため、
  // rootとして起動された場合は user の明示的指定を必須とする。
  if (geteuid() == 0 && !g_config_db.config_a.user) {
    syslog(LOG_ERR,
           "[Config] Server started as root but no 'user' directive is set in options{}. "
           "Refusing to start: running as root without privilege drop is not permitted. "
           "Add 'user \"named\";' (and optionally 'group \"named\";') to the options block.");
    fprintf(stderr,
           "[ERROR] Server started as root but no 'user' directive is set in options{}. "
           "Refusing to start: running as root without privilege drop is not permitted. "
           "Add 'user \"named\";' (and optionally 'group \"named\";') to the options block.\n");
    free_server_config_fields(&g_config_db.config_a);
    return 1;
  }

  // user/group がこのプロセスで適用可能か (非root起動なら実行ユーザー自身か)。
  // O-18: 解決はここ (スレッドを作る前) の1回だけで、以後の降格 (frontend / backend /
  // broker) とログ・制御ソケットの所有者の引き渡しは g_run_identity を使う。
  {
    char id_err[512];
    if (!resolve_run_identity(g_config_db.config_a.user, g_config_db.config_a.group,
                              &g_run_identity, id_err, sizeof(id_err))) {
      syslog(LOG_ERR, "[Config] Refusing to start: %s", id_err);
      fprintf(stderr, "[ERROR] Refusing to start: %s\n", id_err);
      free_server_config_fields(&g_config_db.config_a);
      return 1;
    }
  }
  if (!validate_program_zone_users(&g_config_db.config_a) ||
      (g_config_db.config_a.control.enabled &&
       !check_unix_socket_path(g_config_db.config_a.control.socket_path ? g_config_db.config_a.control.socket_path :
                                   "/var/run/karidns/control.sock", "control-channel socket path")) ||
      (g_config_db.config_a.dnstap.enabled &&
       !check_unix_socket_path(g_config_db.config_a.dnstap.socket_path, "dnstap socket path")) ||
      !preflight_writable_path(effective_pid_file, "pid file", foreground, true,
                               "Use -P <path> or options { pid-file \"<path>\"; } to point it at a "
                               "directory you can write to, or pid-file \"none\".") ||
      (g_config_db.config_a.control.enabled &&
       !preflight_writable_path(g_config_db.config_a.control.socket_path ?
                                    g_config_db.config_a.control.socket_path :
                                    "/var/run/karidns/control.sock",
                                "control socket", foreground, false,
                                "Set control-channel { socket \"<path>\"; } to a path in a directory you "
                                "can write to, or disable the control channel."))) {
    free_server_config_fields(&g_config_db.config_a);
    return 1;
  }

  // beta design 1.2: loader-user / loader-group and loader-path are checked once, here, where stderr still
  // reaches the terminal.  Without a database block dbsup.enabled is false and nothing below touches it.
  db_sup_t dbsup;
  {
    char db_err[512];
    if (!db_sup_init(&dbsup, &g_config_db.config_a, db_err, sizeof(db_err))) {
      syslog(LOG_ERR, "[Config] Refusing to start: %s", db_err);
      fprintf(stderr, "[ERROR] Refusing to start: %s\n", db_err);
      free_server_config_fields(&g_config_db.config_a);
      return 1;
    }
  }

  // ログファイルを開く (開けなければ起動しない)。fd は daemonize() 後も引き継がれる。
  // 実行ユーザーへの所有者の引き渡しは pid file / 制御ソケットのディレクトリ検証の
  // 後 (hand_off_logging_channels) に行う。
  // From here on the messages of the server follow the logging statement (categories and channels, dns_log.c).
  {
    logrt_status_t log_status;
    log_runtime_t *start_rt = log_runtime_build(&g_config_db.config_a.logging, false, &log_status);
    if (!start_rt || !log_runtime_install(start_rt)) {
      if (start_rt) log_runtime_free(start_rt);
      syslog(LOG_ERR, "[Startup] Refusing to start: one or more log files could not be opened.");
      fprintf(stderr, "[ERROR] Refusing to start: one or more log files could not be opened.\n");
      free_server_config_fields(&g_config_db.config_a);
      return 1;
    }
    /* 0.7: what the manager, the broker and the routers keep of this start (klog_aux_init()): the run user, who owns every file they append to
     * once the hand-off below is done (they write only in role KLOG_ROLE_AUX, set after their fork), the start-up routing as the floor of
     * the warnings and errors, and karidns.run's descriptor.  Before start_connect_broker(): the broker inherits it. */
    uid_t log_uid;
    gid_t log_gid;
    resolve_log_owner(&log_uid, &log_gid);
    klog_aux_init(log_uid);
  }

  // 待受ポートを実際に bind できるか確認する (実際の bind は子プロセスで行う)。
  if (!preflight_listen_ports(&g_config_db.config_a)) {
    free_server_config_fields(&g_config_db.config_a);
    log_startup_refused();   // 0.7 M2: a refused start leaves no root-owned log file (or directory) it made
    return 1;
  }
  // notify-source / transfer-source / primaries の source: ここで bind できなければ起動しない (file:line 付き)。
  // 起動時の集合は子プロセス (Router、connect broker、Backend) が fork で引き継ぐ。リロードで増えた送信元は再起動まで使えない。
  if (!preflight_xfr_sources(&g_config_db.config_a)) {
    free_server_config_fields(&g_config_db.config_a);
    log_startup_refused();
    return 1;
  }
  config_set_startup_xfr_sources(&g_config_db.config_a);
  // ---------------------------------------------------------------------------

  /* M4: a second instance is refused here, before daemonize(), so that the refusal reaches the terminal with a non-zero exit status, and it
   * touches nothing of the running instance: the PID file is locked first (flock is kept across the fork of daemonize(), the PID is written
   * after it), and a control socket that a server answers on is not unlinked. */
  if (g_config_db.config_a.control.enabled) {
    const char *sock_path = g_config_db.config_a.control.socket_path ? g_config_db.config_a.control.socket_path : "/var/run/karidns/control.sock";
    if (control_socket_in_use(sock_path)) {
      syslog(LOG_ERR, "Another KariDNS instance is already running (control socket %s answers)", sock_path);
      fprintf(stderr, "Another KariDNS instance is already running (control socket %s answers).\n", sock_path);
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
  }
  /* 0.7: a log directory that is also the pid file or control socket directory (startup_dir_shared_with_log()), before daemonize() so that the
   * reason reaches the terminal */
  if ((effective_pid_file && strcmp(effective_pid_file, "none") != 0 && startup_dir_shared_with_log(effective_pid_file, "pid file")) ||
      (g_config_db.config_a.control.enabled &&
       startup_dir_shared_with_log(g_config_db.config_a.control.socket_path ? g_config_db.config_a.control.socket_path : "/var/run/karidns/control.sock",
                                   "control socket"))) {
    free_server_config_fields(&g_config_db.config_a);
    log_startup_refused();
    return 1;
  }
  if (effective_pid_file && strcmp(effective_pid_file, "none") != 0 && effective_pid_file[0] != '\0') {
    char dir_buf[1024];
    strncpy(dir_buf, effective_pid_file, sizeof(dir_buf) - 1);
    dir_buf[sizeof(dir_buf) - 1] = '\0';
    char *slash = strrchr(dir_buf, '/');
    int pid_dir_fd = -1;                       /* the checked directory: the PID file is created through this descriptor, not by path */
    const char *pid_leaf = effective_pid_file;
    if (slash && slash != dir_buf) {
      *slash = '\0';
      if (!ensure_priv_dir_safe(dir_buf)) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
      pid_leaf = effective_pid_file + (slash - dir_buf) + 1;
      pid_dir_fd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (geteuid() == 0 ? O_NOFOLLOW : 0));
      if (!priv_dir_fd_needed(pid_dir_fd, geteuid(), "pid file", dir_buf)) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
      if (pid_dir_fd >= 0 && geteuid() == 0 && !priv_dir_fd_safe(pid_dir_fd, dir_buf)) {
        close(pid_dir_fd);
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
    } else {                                   /* directly in "/", or a name without a directory (the working directory): the same rules */
      pid_leaf = slash ? effective_pid_file + 1 : effective_pid_file;
      pid_dir_fd = priv_top_dir_open(slash ? "/" : ".", geteuid(), "pid file");
      if (pid_dir_fd == -2) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
    }
    /* [SEC] O_NOFOLLOW必須: pidfileはroot権限(特権降格前)でO_CREAT|O_RDWR
     * オープンされ、直後にftruncate(0)してPIDを書き込む。もしこのパスの
     * 最終コンポーネントが(攻撃者が書き込み可能な親ディレクトリ経由で
     * 事前に設置された)シンボリックリンクであった場合、O_NOFOLLOWが
     * 無いとリンク先を追跡してオープン・0バイトへtruncate・上書きして
     * しまい、root権限による任意ファイル破壊/上書きプリミティブとなる。
     * O_NOFOLLOWを付与し、シンボリックリンクなら即座にELOOPで失敗させる
     * (fail-closed)。 */
    g_pid_fd = pid_dir_fd >= 0 ? openat(pid_dir_fd, pid_leaf, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644)
                               : open(effective_pid_file, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);
    if (pid_dir_fd >= 0) close(pid_dir_fd);
    if (g_pid_fd < 0) {
      if (errno == ELOOP) {
        syslog(LOG_ERR, "Refusing to open pidfile %s: path is a symlink (possible attack)", effective_pid_file);
        fprintf(stderr, "Refusing to open pidfile %s: path is a symlink (possible attack)\n", effective_pid_file);
      }
      syslog(LOG_ERR, "Failed to open pidfile %s: %s", effective_pid_file, strerror(errno));
      fprintf(stderr, "Failed to open pidfile %s: %s\n", effective_pid_file, strerror(errno));
      cleanup_pid_file();
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
    if (flock(g_pid_fd, LOCK_EX | LOCK_NB) < 0) {
      syslog(LOG_ERR, "Another KariDNS instance is already running (pidfile %s locked)", effective_pid_file);
      fprintf(stderr, "Another KariDNS instance is already running (pidfile %s locked).\n", effective_pid_file);
      close(g_pid_fd);                  /* the file is the running instance's: not unlinked (g_supervisor_pid is not set yet) */
      g_pid_fd = -1;
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
  }

  if (!foreground && !daemonize()) {
    /* 0.7: the fork or setsid() of daemonize() failed.  This process is the one that started (the first fork: exit status 1) or the first
     * child (the one that started has exited with 0); stderr is still the terminal's.  It holds the lock of the pid file: the file is this
     * start's and goes, as when a later step refuses the start */
    int e = errno;
    syslog(LOG_ERR, "[Startup] Refusing to start: cannot run as a daemon: %s", strerror(e));
    fprintf(stderr, "[ERROR] Refusing to start: cannot run as a daemon: %s\n", strerror(e));
    if (g_pid_fd >= 0) {
      strlcpy(g_pid_file_path, effective_pid_file, sizeof(g_pid_file_path));
      g_supervisor_pid = getpid();
      cleanup_pid_file();
    }
    free_server_config_fields(&g_config_db.config_a);
    log_startup_refused();
    return 1;
  }
  if (!start_connect_broker()) {
    /* (logged by it; the daemon's stderr is /dev/null by now, the foreground server's the terminal) */
    fprintf(stderr, "[ERROR] Refusing to start: the connect broker could not be started (see the log)\n");
    if (g_pid_fd >= 0) {
      strlcpy(g_pid_file_path, effective_pid_file, sizeof(g_pid_file_path));
      g_supervisor_pid = getpid();
      cleanup_pid_file();
    }
    free_server_config_fields(&g_config_db.config_a);
    log_startup_refused();
    return 1;
  }

  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGHUP);
  sigprocmask(SIG_BLOCK, &set, NULL);

  if (g_pid_fd >= 0) {
    /* the PID of the daemon, after the fork; from here on the file is ours and goes when we exit */
    strncpy(g_pid_file_path, effective_pid_file, sizeof(g_pid_file_path) - 1);
    g_pid_file_path[sizeof(g_pid_file_path) - 1] = '\0';
    g_supervisor_pid = getpid();
    atexit(cleanup_pid_file);
    ftruncate(g_pid_fd, 0);
    char pid_str[32];
    snprintf(pid_str, sizeof(pid_str), "%d\n", (int)getpid());
    write(g_pid_fd, pid_str, strlen(pid_str));
  }

  atomic_init(&g_config_db.active, &g_config_db.config_a);
  /* 0.7 (secondary store 4.1, R2): a store is configured, so the secondaries the initial load makes wait for the restore of their copies (the Backend's core start clears the bits
   * when the store does not open) */
  xfr_store_want(db_store_wanted(&g_config_db.config_a));
  {
    char failed_zones[384];
    int nfailed = rebuild_zone_db_from_config_ext(&g_config_db.config_a, false, failed_zones, sizeof(failed_zones));
    if (nfailed > 0)
      syslog(LOG_ERR, "[Startup] %d zone(s) failed to load and answer SERVFAIL until reloaded: %s", nfailed,
             failed_zones);
  }

  const int usable_cpus = usable_cpu_count();
  int num_workers = 1;
  plan_threads(usable_cpus, g_config_db.config_a.router_threads, g_config_db.config_a.worker_threads, &g_num_frontend_routers, &num_workers);
  {
    const bool ro = g_config_db.config_a.router_threads != 0, wo = g_config_db.config_a.worker_threads != 0;
    syslog(LOG_INFO, "[Startup] %d routers, %d workers (%d CPUs usable of %d)%s%s%s%s", g_num_frontend_routers, num_workers, usable_cpus,
           g_host_status_info.ncpus, ro || wo ? "; set by " : "", ro ? "router-threads" : "", ro && wo ? " and " : "", wo ? "worker-threads" : "");
  }

  setup_ipc_tables(num_workers);

  /* 0.7 B3 phase 2: udp-receive backend (the default): the workers' receive sockets are made now, as root and before any fork (the Backend and the
   * routers inherit them).  The counts are checked first: a server whose sockets would not fit is refused here, with the reason */
  if (g_config_db.config_a.udp_receive == UDP_RECEIVE_BACKEND) {
    char be_err[512];
    struct rlimit nofile;
    const long long lim = getrlimit(RLIMIT_NOFILE, &nofile) == 0 && nofile.rlim_cur != RLIM_INFINITY ? (long long)nofile.rlim_cur : -1;
    const int addrs = g_config_db.config_a.listen_count < MAX_BIND_ADDRS ? g_config_db.config_a.listen_count : MAX_BIND_ADDRS;
    if (!be_udp_budget(num_workers, addrs, g_num_frontend_routers, lim, be_err, sizeof(be_err)) ||
        !open_backend_udp_sockets(&g_config_db.config_a, num_workers, be_err, sizeof(be_err))) {
      syslog(LOG_ERR, "[Startup] Refusing to start: %s", be_err);
      fprintf(stderr, "[ERROR] Refusing to start: %s\n", be_err);
      if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
      cleanup_pid_file();
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
    syslog(LOG_INFO, "[Startup] udp-receive backend: %d UDP receive socket(s) (%d worker(s) x %d listen address(es)); the routers send the replies",
           num_workers * g_be_udp_count, num_workers, g_be_udp_count);
  }

  if (g_config_db.config_a.control.enabled) {
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    const char *sock_path = g_config_db.config_a.control.socket_path ?
                            g_config_db.config_a.control.socket_path :
                            "/var/run/karidns/control.sock";
    if (strlen(sock_path) >= sizeof(un.sun_path)) {
      syslog(LOG_ERR, "Control socket path too long (max %zu bytes): %s", sizeof(un.sun_path) - 1, sock_path);
      fprintf(stderr, "Control socket path too long (max %zu bytes): %s\n", sizeof(un.sun_path) - 1, sock_path);
      cleanup_pid_file();
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
    char dir_buf[1024];
    strncpy(dir_buf, sock_path, sizeof(dir_buf) - 1);
    dir_buf[sizeof(dir_buf) - 1] = '\0';
    char *slash = strrchr(dir_buf, '/');
    const char *leaf_name = sock_path;
    int dir_fd = -1;
    if (slash && slash != dir_buf) {
      *slash = '\0';
      leaf_name = strrchr(sock_path, '/') + 1;
      if (!ensure_priv_dir_safe(dir_buf)) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
      dir_fd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC | (geteuid() == 0 ? O_NOFOLLOW : 0));
      if (!priv_dir_fd_needed(dir_fd, geteuid(), "control socket", dir_buf)) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
      if (dir_fd >= 0 && geteuid() == 0 && !priv_dir_fd_safe(dir_fd, dir_buf)) {   /* the descriptor used below is the one that is checked */
        close(dir_fd);
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
    } else {                                   /* directly in "/", or a relative name (the working directory: options { directory }): the same rules */
      if (slash == dir_buf) leaf_name = sock_path + 1;
      dir_fd = priv_top_dir_open(slash ? "/" : ".", geteuid(), "control socket");
      if (dir_fd == -2) {
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
    }
    strncpy(un.sun_path, sock_path, sizeof(un.sun_path) - 1);
    /* with the directory open, the old socket is removed and the new one is made by name relative to that descriptor (unlinkat / bindat), so
     * the path above it is not looked up again; without it (the directory is not openable) the path is used as before */
    struct sockaddr_un rel_un;
    memset(&rel_un, 0, sizeof(rel_un));
    rel_un.sun_family = AF_UNIX;
    strlcpy(rel_un.sun_path, leaf_name, sizeof(rel_un.sun_path));
    if (dir_fd >= 0) unlinkat(dir_fd, leaf_name, 0);
    else unlink(un.sun_path);
    g_control_sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_control_sock >= 0) {
      mode_t old_mask = umask(0177);
      if ((dir_fd >= 0 ? bindat(dir_fd, g_control_sock, (struct sockaddr *)&rel_un, sizeof(rel_un))
                       : bind(g_control_sock, (struct sockaddr *)&un, sizeof(un))) == 0) {
        fcntl(g_control_sock, F_SETFL, fcntl(g_control_sock, F_GETFL, 0) | O_NONBLOCK);
        listen(g_control_sock, 128);
        if (ctl_bound_set(dir_fd, dir_fd >= 0 ? leaf_name : un.sun_path))
          atexit(ctl_bound_unlink);     /* 0.7: a start that ends before the Backend has the socket removes it (g_ctl_bound) */
        const bool want_grp = g_config_db.config_a.control.has_allow_gid;
        if (g_run_identity.has_user || want_grp) {
          /* [SEC] ソケットFDに対する fchown() は FreeBSD で EINVAL となるため、
           * 事前に O_DIRECTORY で開いた安全なディレクトリFD (dir_fd) と
           * AT_SYMLINK_NOFOLLOW を用いて fchownat() を実行し、
           * TOCTOU/シンボリックリンク攻撃を防ぎつつ所有者を変更する。 */
          /* allow-group: the socket belongs to that group and the group may write to it (mode 0660); without allow-group the
           * mode stays 0600 (umask 0177).  The directory is the operator's job: the group needs search (x) permission on it. */
          uid_t own_uid = g_run_identity.has_user ? g_run_identity.uid : (uid_t)-1;
          gid_t own_gid = want_grp ? (gid_t)g_config_db.config_a.control.allow_gid : g_run_identity.gid;
          bool ok_owner = dir_fd >= 0 && fchownat(dir_fd, leaf_name, own_uid, own_gid, AT_SYMLINK_NOFOLLOW) == 0;
          if (want_grp && !(ok_owner && fchmodat(dir_fd, leaf_name, 0660, AT_SYMLINK_NOFOLLOW) == 0)) {
            int e = errno;
            syslog(LOG_ERR, "[Startup] control-channel allow-group: cannot give the socket '%s' to group %s: %s", sock_path,
                   g_config_db.config_a.control.allow_group, dir_fd < 0 ? "directory not open" : strerror(e));
            fprintf(stderr, "[ERROR] control-channel allow-group: cannot give the socket '%s' to group %s: %s\n", sock_path,
                    g_config_db.config_a.control.allow_group, dir_fd < 0 ? "directory not open" : strerror(e));
            umask(old_mask);
            close(g_control_sock);
            g_control_sock = -1;
            if (dir_fd >= 0) close(dir_fd);
            cleanup_pid_file();
            free_server_config_fields(&g_config_db.config_a);
            log_startup_refused();
            return 1;
          }
        }
        if (dir_fd >= 0) {
          close(dir_fd);
          dir_fd = -1;
        }
        fcntl(g_control_sock, F_SETFL, fcntl(g_control_sock, F_GETFL, 0) | O_NONBLOCK);
        cap_rights_t ctrl_rights;
        cap_rights_init(&ctrl_rights, CAP_ACCEPT, CAP_EVENT, CAP_GETSOCKOPT, CAP_SETSOCKOPT, CAP_FCNTL, CAP_RECV, CAP_SEND);
        if (!limit_fd_rights(g_control_sock, &ctrl_rights, "control socket")) {   /* (logged; review 2026-11-23 A-L1) */
          fprintf(stderr, "[ERROR] Refusing to start: the rights of the control socket '%s' cannot be limited: %s\n", sock_path, strerror(errno));
          umask(old_mask);
          close(g_control_sock);
          g_control_sock = -1;
          cleanup_pid_file();                   /* (the socket file goes with ctl_bound_unlink() at exit) */
          free_server_config_fields(&g_config_db.config_a);
          log_startup_refused();
          return 1;
        }
      } else {
        // control-channel 有効時に制御ソケットを bind できなければ起動しない
        int bind_errno = errno;
        const char *hint = (bind_errno == EACCES || bind_errno == EPERM || bind_errno == EROFS ||
                            bind_errno == ENOENT)
            ? " (set control-channel { socket \"<path>\"; } to a path in a directory the user "
              "karidns runs as can write to, or remove the control-channel block)"
            : "";
        syslog(LOG_ERR, "[Startup] Failed to bind control socket '%s': %s%s",
               sock_path, strerror(bind_errno), hint);
        fprintf(stderr, "[ERROR] Failed to bind control socket '%s': %s%s\n",
                sock_path, strerror(bind_errno), hint);
        umask(old_mask);
        close(g_control_sock);
        g_control_sock = -1;
        if (dir_fd >= 0)
          close(dir_fd);
        cleanup_pid_file();
        free_server_config_fields(&g_config_db.config_a);
        log_startup_refused();
        return 1;
      }
      umask(old_mask);
    } else {
      int sock_errno = errno;
      syslog(LOG_ERR, "[Startup] Failed to create control socket: %s", strerror(sock_errno));
      fprintf(stderr, "[ERROR] Failed to create control socket: %s\n", strerror(sock_errno));
      if (dir_fd >= 0)
        close(dir_fd);
      cleanup_pid_file();
      free_server_config_fields(&g_config_db.config_a);
      log_startup_refused();
      return 1;
    }
  }

  // pid file / 制御ソケットのディレクトリを ensure_priv_dir_safe() で検証し終えた
  // 後で、ログのディレクトリとファイルを実行ユーザーへ引き渡す。先に chown すると、
  // ログと同じディレクトリに置いた pid file 等の検証が「root所有でない」として失敗する。
  if (!hand_off_logging_channels()) {
    syslog(LOG_CRIT, "[Startup] Cannot take the fchown right off the log descriptors; aborting startup");
    fprintf(stderr, "[ERROR] Cannot take the fchown right off the log descriptors; aborting startup\n");
    if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
    cleanup_pid_file();
    exit(1);
  }
  // 0.7 store S2: the zone store directory is opened (made, checked, locked) here, as root, and the Backend inherits the descriptor (design 2.1)
  {
    char st_msg[1024];
    int st_level = LOG_NOTICE;
    if (!db_store_frontend_open_cfg(&g_config_db.config_a, g_run_identity.privileged, g_run_identity.has_user ? g_run_identity.uid : (uid_t)-1,
                                    g_run_identity.has_group ? g_run_identity.gid : (gid_t)-1, st_msg, sizeof(st_msg), &st_level)) {
      syslog(LOG_CRIT, "[Startup] %s", st_msg);
      fprintf(stderr, "[ERROR] %s\n", st_msg);
      if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
      cleanup_pid_file();
      exit(1);
    }
    if (st_msg[0]) syslog(st_level, "[Startup] %s", st_msg);
  }
  // beta design 1.2 step 2: the loader sockets exist before the Backend is forked
  {
    char db_err[512];
    if (!db_sup_open_pairs(&dbsup, db_err, sizeof(db_err))) {
      syslog(LOG_CRIT, "[Startup] %s", db_err);
      if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
      cleanup_pid_file();
      exit(1);
    }
  }
  // 0.6.2: the plugins of the program zones are started by the manager; the pair to the Backend exists before the Backend is forked
  // (always: a reload may add a program zone)
  plug_sup_init(&g_plug_sup, &g_config_db.config_a, g_config_path);
  {
    char plug_err[256];
    if (!plug_sup_open_pair(&g_plug_sup, plug_err, sizeof(plug_err))) {
      syslog(LOG_CRIT, "[Startup] %s", plug_err);
      if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
      cleanup_pid_file();
      exit(1);
    }
  }

  gc_snapshot_wait_idle(); // GC threads of the startup configuration must be gone: the Backend is forked from one thread
  pid_t backend_pid = fork();
  if (backend_pid < 0) {
    syslog(LOG_CRIT, "fork for backend process failed: %m");
    if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
    cleanup_pid_file();
    exit(1);
  }
  ctl_bound_forget();   // 0.7: the control socket is the Backend's now (both processes; the directory descriptor does not reach the sandbox)

  if (backend_pid > 0) {
    // === Parent Process (Process Manager / Supervisor) ===
    dns_thread_name("kd-manager");
    klog_set_role(KLOG_ROLE_AUX);   // the Backend rolls the log files; this process appends to them by name
    db_sup_after_fork_supervisor(&dbsup); // the Backend's ends of the loader sockets belong to the Backend
    db_store_frontend_close();            // 0.7 store S2: the store directory is the Backend's (the routers and the loader do not get it)
    plug_sup_after_fork_manager(&g_plug_sup);
    g_plug_sup.logstate = klog_state_apply;   // 0.7 M2: the Backend's debug level and logging runtime come on the plugin pair
    sigset_t unblock_set;
    sigemptyset(&unblock_set);
    sigaddset(&unblock_set, SIGHUP);
    sigprocmask(SIG_UNBLOCK, &unblock_set, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = supervisor_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    /* A router must not run the handlers above: they only set a flag, so a SIGTERM that the manager sends while a
     * router is still starting up (before run_frontend_router() resets it) would be lost.  The signals are blocked
     * across the forks; the child resets the dispositions and then unblocks, so a signal that arrived meanwhile
     * stays pending and is delivered with its default action.  The parent unblocks after the last fork. */
    sigset_t fork_block, fork_orig;
    sigemptyset(&fork_block);
    sigaddset(&fork_block, SIGTERM);
    sigaddset(&fork_block, SIGINT);
    sigaddset(&fork_block, SIGHUP);
    sigaddset(&fork_block, SIGCHLD);
    sigprocmask(SIG_BLOCK, &fork_block, &fork_orig);

    pid_t router_pids[MAX_FRONTEND_ROUTERS];
    for (int r = 0; r < g_num_frontend_routers; r++) {
      gc_snapshot_wait_idle();
      pid_t rpid = fork();
      if (rpid < 0) {
        syslog(LOG_CRIT, "fork for frontend router %d failed: %m", r);
        kill(backend_pid, SIGTERM);
        for (int k = 0; k < r; k++) kill(router_pids[k], SIGTERM);
        if (g_broker_pid > 0) kill(g_broker_pid, SIGTERM);
        cleanup_pid_file();
        exit(1);
      }
      if (rpid == 0) {
        // Frontend Router Process
        dns_thread_namef("kd-router", (unsigned)r);
        klog_set_role(KLOG_ROLE_AUX);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_IGN);
        signal(SIGCHLD, SIG_DFL);
        sigprocmask(SIG_SETMASK, &fork_orig, NULL);
        g_pid_file_path[0] = '\0';
        if (g_pid_fd >= 0) {
          close(g_pid_fd);
          g_pid_fd = -1;
        }
        if (g_broker_sock >= 0) {
          close(g_broker_sock);
          g_broker_sock = -1;
        }
        db_sup_close_supervisor_ends(&dbsup);
        plug_sup_close_manager_end(&g_plug_sup);
        run_frontend_router(backend_pid, r);
        exit(0);
      }
      router_pids[r] = rpid;
    }
    sigprocmask(SIG_SETMASK, &fork_orig, NULL);
    logev_post(LOGC_GENERAL, 1, NULL, 0, "[Manager] children started: Backend pid %d, %d Frontend router(s) (first pid %d), connect broker pid %d; the end of any of "
               "them ends the server%s", (int)backend_pid, g_num_frontend_routers, g_num_frontend_routers > 0 ? (int)router_pids[0] : -1, (int)g_broker_pid,
               dbsup.enabled ? ", the database loader is restarted" : "");

    // 親プロセス（Manager）はすべての不要なIPCソケット・制御ソケットを確実にクローズ (指示2)
    for (int f = 0; f < g_num_frontend_routers; f++) {
      for (int w = 0; w < num_workers; w++) {
        close(g_ipc_fds[f][w][0]);
        close(g_ipc_fds[f][w][1]);
      }
    }
    be_udp_close_all();   // B3 phase 2: the workers' UDP sockets are the Backend's and the routers' (the loader and the plugins never get them)
    close(g_notify_ipc[0]);
    close(g_notify_ipc[1]);
    close(g_notify_resp_ipc[0]);
    close(g_notify_resp_ipc[1]);
    if (g_control_sock >= 0) {
      close(g_control_sock);
      g_control_sock = -1;
    }
    if (g_broker_sock >= 0) {
      close(g_broker_sock);
      g_broker_sock = -1;
    }

    // beta design 1.2 step 4: the loader is started last, when the Backend and the routers exist.  Its stderr is a pipe the loop below reads
    // (batch 14): SIGIO tells that it has data, the handler does nothing (the signal is blocked in the loop and taken with sigtimedwait())
    // 0.6.2: SIGIO also tells that the Backend has written a plugin request (plug_sup_after_fork_manager() armed it)
    {
      struct sigaction ioa;
      memset(&ioa, 0, sizeof(ioa));
      ioa.sa_handler = supervisor_sigchld_handler;
      sigemptyset(&ioa.sa_mask);
      sigaction(SIGIO, &ioa, NULL);
    }
    if (dbsup.enabled) {
      dbsup.want_sigio = true;
      db_sup_spawn(&dbsup);
    }
    // The loop keeps SIGCHLD / SIGTERM / SIGINT / SIGHUP blocked and takes them synchronously with sigtimedwait(),
    // so a signal cannot slip in between the checks and the sleep, and no handler runs inside the loop (handlers
    // that run late, as under ThreadSanitizer, left the supervisor deaf to SIGTERM with the earlier ppoll() wait).
    // SIGCHLD gets a handler that does nothing: with its default action (ignore) a blocked SIGCHLD may be discarded
    // instead of staying pending (POSIX leaves it unspecified).
    {
      struct sigaction ca;
      memset(&ca, 0, sizeof(ca));
      ca.sa_handler = supervisor_sigchld_handler;
      sigemptyset(&ca.sa_mask);
      ca.sa_flags = SA_NOCLDSTOP;
      sigaction(SIGCHLD, &ca, NULL);
    }
    sigset_t loop_block, loop_orig;
    sigemptyset(&loop_block);
    sigaddset(&loop_block, SIGCHLD);
    sigaddset(&loop_block, SIGTERM);
    sigaddset(&loop_block, SIGINT);
    sigaddset(&loop_block, SIGHUP);
    sigaddset(&loop_block, SIGIO);
    sigprocmask(SIG_BLOCK, &loop_block, &loop_orig);

    // 子プロセスの死活監視ループ (いずれかの子プロセスが終了した場合は全子プロセスを停止。
    // ただし karidns-dbloader の終了は致命的ではなく、待ち時間を置いて起動し直す)
    pid_t dead = 0;
    int child_exit_code = 0;
    while (!g_supervisor_should_exit) {
      if (g_supervisor_got_sighup) {
        g_supervisor_got_sighup = 0;
        syslog(LOG_INFO, "[Manager] Received SIGHUP. Forwarding to backend process %d", backend_pid);
        kill(backend_pid, SIGHUP);
      }
      int status;
      pid_t w;
      bool child_died = false;
      while ((w = waitpid(-1, &status, WNOHANG)) > 0) {
        if (db_sup_child_exited(&dbsup, w, status)) continue;
        if (plug_sup_child_exited(&g_plug_sup, w, status)) continue;   // (a plugin, where it is an ordinary child: without pdfork())
        dead = w;
        /* 0.7: which child it was (a router's end used to show as "Child process <pid> exited (status=0)" only) */
        char kid[40];
        if (w == backend_pid) snprintf(kid, sizeof(kid), "the Backend");
        else if (g_broker_pid > 0 && w == g_broker_pid) snprintf(kid, sizeof(kid), "the connect broker");
        else snprintf(kid, sizeof(kid), "a child");
        for (int r = 0; r < g_num_frontend_routers; r++)
          if (router_pids[r] == w) snprintf(kid, sizeof(kid), "Frontend router %d", r);
        if (WIFEXITED(status)) {
          int code = WEXITSTATUS(status);
          if (code != 0) child_exit_code = code;
          syslog(code == 0 ? LOG_NOTICE : LOG_CRIT,
                 "[Manager] Child process %d (%s) exited (status=%d). Terminating all children.", dead, kid, code);
        } else if (WIFSIGNALED(status)) {
          child_exit_code = 128 + WTERMSIG(status);
          syslog(LOG_CRIT, "[Manager] Child process %d (%s) killed by signal %d (%s). Terminating all children.", dead, kid, WTERMSIG(status),
                 strsignal(WTERMSIG(status)));
        } else {
          child_exit_code = 1;
        }
        child_died = true;
        break;
      }
      if (child_died) break;
      if (w < 0 && errno == ECHILD) {
        break;
      }
      db_sup_tick(&dbsup);
      /* 0.6.2: the Backend's plugin requests, plugins that ended, restarts that are due.  Before the loader's messages (0.7 M2): a new debug
       * level reaches this process on the plugin pair before the Backend tells the loader, so a debug line of the loader is never judged by
       * the level before it */
      plug_sup_tick(&g_plug_sup);
      bool log_more = db_sup_log_read(&dbsup);     // the loader's messages (the read is bounded: the signals above and below get their turn)
      struct timespec nap;
      int nap_ms = log_more ? 0 : db_sup_wait_ms(&dbsup);
      int plug_ms = plug_sup_wait_ms(&g_plug_sup);
      if (plug_ms >= 0 && (nap_ms < 0 || plug_ms < nap_ms)) nap_ms = plug_ms;
      /* never longer than KARIDNS_AUX_WAKE_MS (0.7): without a loader or a plugin the manager slept here until a signal, and FreeBSD 14 swapped it out
       * (the routers' loop says why); the plugins' UP relay, a SIGHUP's forward and a shutdown then waited for its swap-in */
      if (nap_ms < 0 || nap_ms > KARIDNS_AUX_WAKE_MS) nap_ms = KARIDNS_AUX_WAKE_MS;
      nap.tv_sec = nap_ms / 1000;
      nap.tv_nsec = (long)(nap_ms % 1000) * 1000000L;
      siginfo_t si;
      int sig = sigtimedwait(&loop_block, &si, &nap);
      if (sig == SIGHUP)
        g_supervisor_got_sighup = 1;
      else if (sig == SIGTERM || sig == SIGINT)
        g_supervisor_should_exit = 1;
      /* SIGCHLD, a timeout (the loader restart time) or EINTR: the top of the loop collects children and restarts */
    }
    sigprocmask(SIG_SETMASK, &loop_orig, NULL);
    if (g_supervisor_should_exit && dead <= 0) {
      syslog(LOG_INFO, "[Manager] Received termination signal. Shutting down children.");
    }
    plug_sup_stop_all(&g_plug_sup);              // 0.6.2: the plugins first (on FreeBSD they are no child the wait below collects)
    /* The children that have not been collected yet (the loader is tracked by dbsup).  A pid that was reaped is never
     * signalled again: it could belong to another process by now. */
    pid_t kids[MAX_FRONTEND_ROUTERS + 2];
    int nkids = 0;
    kids[nkids++] = backend_pid;
    for (int r = 0; r < g_num_frontend_routers; r++) kids[nkids++] = router_pids[r];
    if (g_broker_pid > 0) kids[nkids++] = g_broker_pid;
    for (int k = 0; k < nkids; k++) {
      if (kids[k] == dead) kids[k] = 0;
      else kill(kids[k], SIGTERM);
    }
    db_sup_signal(&dbsup, SIGTERM);
    /* The wait is bounded: a child that does not end on SIGTERM (stuck in a database call, a start-up that missed the
     * signal) is killed after SHUTDOWN_KILL_MS, and at once by a second SIGTERM / SIGINT to the manager.  Those
     * signals are taken by the handler now (the mask was restored above), which counts them. */
    const int shutdown_term_count = g_supervisor_term_count;
    int64_t shutdown_start_ms = 0, kill_sent_ms = 0;
    /* 0.7: a Backend that is still in the stop of its zone store at SHUTDOWN_KILL_MS (stopshare_t; kids[0] is the Backend) is left out of the kill
     * then (be_wait) and killed at SHUTDOWN_STORE_KILL_MS, SHUTDOWN_KILL_MS after its store stop ended, or at once on a second SIGTERM / SIGINT */
    bool be_wait = false;
    int64_t be_done_ms = 0;
    while (1) {
      int status;
      pid_t w = waitpid(-1, &status, WNOHANG);
      if (w == 0 || (w < 0 && errno == EINTR)) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t now_ms = (int64_t)now_ts.tv_sec * 1000 + now_ts.tv_nsec / 1000000;
        if (shutdown_start_ms == 0) shutdown_start_ms = now_ms;
        const bool again = g_supervisor_term_count != shutdown_term_count;
        const bool be_store = kids[0] != 0 && atomic_load_explicit(&g_stopshare->store_stop_pid, memory_order_acquire) == (int)kids[0];
        if (kill_sent_ms == 0 && (now_ms - shutdown_start_ms >= SHUTDOWN_KILL_MS || again)) {
          kill_sent_ms = now_ms;
          for (int k = 0; k < nkids; k++) {
            if (kids[k] == 0) continue;
            if (k == 0 && be_store && !again) {
              be_wait = true;
              syslog(LOG_NOTICE, "[Manager] the Backend (pid %d) is still writing the clean checkpoint of the zone store after %d s: it is given up to %d s "
                                 "(a kill now would be a crash of the store: a first fill would go back to its last bulk checkpoint); a second SIGTERM kills it at once",
                     (int)kids[0], SHUTDOWN_KILL_MS / 1000, SHUTDOWN_STORE_KILL_MS / 1000);
              continue;
            }
            syslog(LOG_WARNING, "[Manager] Child process %d did not stop; killing it", (int)kids[k]);
            kill(kids[k], SIGKILL);
          }
          if (dbsup.enabled && dbsup.pid > 0) {
            syslog(LOG_WARNING, "[Manager] Database loader (pid %d) did not stop; killing it", (int)dbsup.pid);
            db_sup_signal(&dbsup, SIGKILL);
          }
        } else if (be_wait) {
          if (!be_store && be_done_ms == 0) be_done_ms = now_ms;     /* (its store stop is over: the rest of its exit has the usual time) */
          if (kids[0] == 0) be_wait = false;
          else if (again || now_ms - shutdown_start_ms >= SHUTDOWN_STORE_KILL_MS || (be_done_ms != 0 && now_ms - be_done_ms >= SHUTDOWN_KILL_MS)) {
            syslog(LOG_WARNING, "[Manager] Child process %d did not stop; killing it (%lld s after the SIGTERM%s)", (int)kids[0],
                   (long long)((now_ms - shutdown_start_ms) / 1000), be_store ? ", still in the clean checkpoint of the zone store" : "");
            kill(kids[0], SIGKILL);
            be_wait = false;
            kill_sent_ms = now_ms;
          }
        } else if (kill_sent_ms != 0 && now_ms - kill_sent_ms >= SHUTDOWN_GIVEUP_MS) {
          /* a process that does not die even from SIGKILL (a hung kernel call): do not hold the pid file forever */
          syslog(LOG_CRIT, "[Manager] Child processes did not end after SIGKILL; giving up waiting");
          if (child_exit_code == 0) child_exit_code = 1;
          break;
        }
        usleep(20000);
        continue;
      }
      if (w > 0 && dbsup.enabled && w == dbsup.pid) {
        db_sup_log_finish(&dbsup);
        dbsup.pid = 0; // the loader's own status does not decide the exit code of the server
        continue;
      }
      if (w > 0) {
        for (int k = 0; k < nkids; k++)
          if (kids[k] == w) kids[k] = 0;
        if (WIFEXITED(status)) {
          int code = WEXITSTATUS(status);
          if (code != 0) {
            if (w == backend_pid || child_exit_code == 0) {
              child_exit_code = code;
            }
          }
        } else if (WIFSIGNALED(status)) {
          if (child_exit_code == 0 && WTERMSIG(status) != SIGTERM) {
            child_exit_code = 128 + WTERMSIG(status);
          }
        }
        continue;
      }
      break; // ECHILD: everything is collected
    }
    cleanup_pid_file();
    exit(child_exit_code);
  }

  // === Backend Process (backend_pid == 0) ===
  dns_thread_name("kd-backend");
  gc_snapshot_detach_only();
  query_engine_key_redraw();   /* K-9: a key of its own (not the manager's), before its first thread and its first query */
  struct sigaction b_sa;
  memset(&b_sa, 0, sizeof(b_sa));
  b_sa.sa_handler = backend_sig_handler;
  sigemptyset(&b_sa.sa_mask);
  b_sa.sa_flags = 0;
  sigaction(SIGTERM, &b_sa, NULL);
  sigaction(SIGINT, &b_sa, NULL);
  /* P5: SIGHUP は fork 前からブロックされている。SIG_IGN のままだと届いた時点で捨てられて
   * sigtimedwait() で送信元を取り出せないので、何もしないハンドラにして保留させる
   * (sighup_from_manager())。ブロックしていないスレッドに配られてもハンドラで消えるだけ */
  struct sigaction hup_sa;
  memset(&hup_sa, 0, sizeof(hup_sa));
  hup_sa.sa_handler = backend_sighup_noop;
  sigemptyset(&hup_sa.sa_mask);
  sigaction(SIGHUP, &hup_sa, NULL);
  g_manager_pid = getppid();
  g_auxlog_ready = true;   // 0.7 M2: the manager, the routers and the broker exist: a change of the level or of the logging goes to them

  g_pid_file_path[0] = '\0';
  if (g_pid_fd >= 0) {
    close(g_pid_fd);
    g_pid_fd = -1;
  }
  db_sup_close_supervisor_ends(&dbsup); // the loader sockets: the Backend keeps only its own ends
  plug_sup_close_manager_end(&g_plug_sup);  // 0.6.2: the Backend keeps g_plug_ctrl_fd

  // 指示2: Backendプロセス側もFrontend用端点を直ちにclose
  for (int f = 0; f < g_num_frontend_routers; f++) {
    for (int w = 0; w < num_workers; w++) {
      close(g_ipc_fds[f][w][0]); // Frontend側端点をクローズ
    }
  }
  close(g_notify_ipc[0]); // Frontend側端点をクローズ
  /* B3 phase 2 (udp-receive backend): the workers' UDP sockets may only receive here (CAP_RECV, CAP_EVENT), before any thread can use them: the Backend
   * never sends UDP itself (Rule 2: no egress with a destination); the routers send the replies on their descriptors of the same sockets */
  for (int w = 0; w < num_workers; w++)
    for (int a = 0; a < g_be_udp_count; a++)
      if (!limit_udp_recv_rights(g_be_udp_fds[w][a])) {
        fprintf(stderr, "[ERROR] [Backend] cannot limit a worker UDP socket to receiving; aborting startup\n");
        backend_exit(EXIT_FAILURE);
      }
  /* 0.7 work stealing: with 2 or more workers an idle one also reads a busy one's socket (the same receive-only descriptors: nothing new) */
  steal_setup(num_workers);
  server_config_t *cfg = &g_config_db.config_a;
  /* The ring of the threads that are not workers (AXFR, async I/O) has slots of 64 KB: about 270 MB of address space at the default queue size.
   * dnstap is switched on at start-up only, so it is allocated only then; without it write_dnstap_event() finds no ring and returns.
   * Set up before the first thread that can use it or read its counters starts (the async I/O threads below, then the control thread and the
   * workers): events, size and mask are plain fields; head, tail and the counters are zero as the global is (no atomic_init() needed). */
  if (cfg->dnstap.enabled && cfg->dnstap.socket_path) {
    uint32_t dnstap_aux_buf_size = (cfg->dnstap.queue_size >= 64) ? cfg->dnstap.queue_size : 4096;
    if ((dnstap_aux_buf_size & (dnstap_aux_buf_size - 1)) != 0) {
      uint32_t p = 1;
      while (p < dnstap_aux_buf_size) p <<= 1;
      dnstap_aux_buf_size = p;
    }
    g_aux_dnstap_ring.size = dnstap_aux_buf_size;
    g_aux_dnstap_ring.mask = dnstap_aux_buf_size - 1;
    g_aux_dnstap_ring.events = calloc(dnstap_aux_buf_size, sizeof(dnstap_aux_event_t));
  }
  // O-15: ここから先はスレッドが動いているので、致命的なエラーは backend_exit() (_exit) で終える
  if (!init_async_io_pool()) {
    fprintf(stderr, "[ERROR] [Backend] Failed to start the async I/O threads; aborting startup\n");
    backend_exit(EXIT_FAILURE);
  }
  if (!tcp_pool_init()) { /* D-04 */
    syslog(LOG_ERR, "[Backend] Cannot allocate the TCP connection pool; aborting startup");
    fprintf(stderr, "[ERROR] [Backend] Cannot allocate the TCP connection pool; aborting startup\n");
    backend_exit(EXIT_FAILURE);
  }
  rrl_init();

  uint32_t qlog_buf_size = cfg->query_log_buffer_size;
  if (qlog_buf_size < 1024 || (qlog_buf_size & (qlog_buf_size - 1)) != 0) {
    qlog_buf_size = 32768;
  }

  pthread_t *threads = calloc(num_workers, sizeof(pthread_t));
  /* worker_ctx_t has alignas(64) members (false-sharing padding): calloc() only promises alignof(max_align_t), so the array is aligned_alloc()ed */
  size_t ctxs_bytes = ((size_t)num_workers * sizeof(worker_ctx_t) + 63) & ~(size_t)63;
  worker_ctx_t *ctxs = aligned_alloc(64, ctxs_bytes);
  if (ctxs) memset(ctxs, 0, ctxs_bytes);
  if (!threads || !ctxs)
    backend_exit(1);
  for (int i = 0; i < num_workers; i++) {
    ctxs[i].thread_id = i;
    ctxs[i].qlog_ring.size = qlog_buf_size;
    ctxs[i].qlog_ring.mask = qlog_buf_size - 1;
    ctxs[i].qlog_ring.events = calloc(qlog_buf_size, sizeof(qlog_event_t));
    atomic_init(&ctxs[i].qlog_ring.head, 0);
    atomic_init(&ctxs[i].qlog_ring.tail, 0);
    atomic_init(&ctxs[i].qlog_ring.dropped_count, 0);
    atomic_init(&ctxs[i].qlog_ring.ev_dropped, 0);
    /* 0.7 (K-11): the event ring, an eighth of the query log ring and at least 1024 records (docs/karidns.md query-log-buffer-size) */
    uint32_t ev_buf_size = qlog_buf_size / QLOG_EV_RING_DIVISOR >= QLOG_EV_RING_MIN ? qlog_buf_size / QLOG_EV_RING_DIVISOR : QLOG_EV_RING_MIN;
    ctxs[i].ev_ring.size = ev_buf_size;
    ctxs[i].ev_ring.mask = ev_buf_size - 1;
    ctxs[i].ev_ring.events = calloc(ev_buf_size, sizeof(qlog_event_t));
    atomic_init(&ctxs[i].ev_ring.head, 0);
    atomic_init(&ctxs[i].ev_ring.tail, 0);
    atomic_init(&ctxs[i].ev_ring.dropped_count, 0);
    atomic_init(&ctxs[i].ev_ring.ev_dropped, 0);

    uint32_t dnstap_buf_size = (cfg->dnstap.queue_size >= 64) ? cfg->dnstap.queue_size : 4096;
    if ((dnstap_buf_size & (dnstap_buf_size - 1)) != 0) {
      uint32_t p = 1;
      while (p < dnstap_buf_size) p <<= 1;
      dnstap_buf_size = p;
    }
    ctxs[i].dnstap_ring.size = dnstap_buf_size;
    ctxs[i].dnstap_ring.mask = dnstap_buf_size - 1;
    ctxs[i].dnstap_ring.events = calloc(dnstap_buf_size, sizeof(dnstap_event_t));
    atomic_init(&ctxs[i].dnstap_ring.head, 0);
    atomic_init(&ctxs[i].dnstap_ring.tail, 0);
    atomic_init(&ctxs[i].dnstap_ring.dropped, 0);
    atomic_init(&ctxs[i].dnstap_ring.not_connected, 0);

    atomic_init(&ctxs[i].query_count, 0);
    atomic_init(&ctxs[i].rcu_observed_epoch, RCU_EPOCH_IDLE);
    if (!ctxs[i].qlog_ring.events || !ctxs[i].ev_ring.events || !ctxs[i].dnstap_ring.events)
      backend_exit(EXIT_FAILURE);
  }

  atomic_store_explicit(&g_worker_ctxs, ctxs, memory_order_release);
  atomic_store_explicit(&g_worker_count, num_workers, memory_order_release);

  pthread_t control_thread;
  if (pthread_create(&control_thread, NULL, control_thread_func, NULL) != 0)
    backend_exit(1);

  g_reply_admit = g_ipcd_slots != NULL && g_num_frontend_routers > 0 && !g_test_reply_admit_off;   /* (0.7 reply admission: the routers hand the times back in the shared area) */
  for (int i = 0; i < num_workers; i++) {
    if (pthread_create(&threads[i], NULL, worker_thread_func, &ctxs[i]) != 0)
      backend_exit(EXIT_FAILURE);
  }

  SPIN_WAIT_WHILE(atomic_load(&g_bound_workers) < num_workers);      /* (the workers that start need the CPUs: back off to naps, dns_spin.h) */

  // TCPリスニングソケットの bind() に失敗したワーカーがあれば起動を中止する
  // (UDP側の open_router_udp_sockets() と同じく fail-closed)。
  if (atomic_load(&g_tcp_bind_failures) > 0) {
    syslog(LOG_ERR, "[Backend] Failed to bind TCP listening socket(s); aborting startup");
    fprintf(stderr, "[ERROR] [Backend] Failed to bind TCP listening socket(s); aborting startup\n");
    backend_exit(EXIT_FAILURE);
  }
  // X-33: 起動できなかったワーカー (kqueue / バッファの確保の失敗) があれば中止する。
  // 以前はそのワーカーが受け持つ IPC を誰も読まないまま稼働していた。
  int failed_workers = atomic_load(&g_worker_start_failures);
  if (failed_workers > 0) {
    syslog(LOG_ERR, "[Backend] %d worker thread(s) failed to start; aborting startup", failed_workers);
    fprintf(stderr, "[ERROR] [Backend] %d worker thread(s) failed to start; aborting startup\n", failed_workers);
    for (int i = 0; i < num_workers; i++) {
      if (atomic_load_explicit(&ctxs[i].startup_failed, memory_order_acquire))
        pthread_join(threads[i], NULL); /* 終わったスレッドを回収する (O-15: _exit の前に) */
    }
    backend_exit(EXIT_FAILURE);
  }

  // 0.6.2: the plugins of the type "program" zones are started by the manager (it keeps the rights to switch to program-user, and it
  // can start them again).  The Backend only limits the pair to the manager and asks for every program zone (START).
  plug_backend_start(&g_config_db.config_a);

  {
    char id_err[512];
    if (!apply_run_identity_id(&g_run_identity, id_err, sizeof(id_err))) {
      syslog(LOG_ERR, "[Backend] %s", id_err);
      fprintf(stderr, "[ERROR] [Backend] %s\n", id_err);
      backend_exit(EXIT_FAILURE);
    }
  }

  // 重要: この行より後(Capsicumサンドボックス突入後)にワーカースレッド等から
  // 呼ばれるコードで、tzset()が内部的に別のTZ設定を要求する関数
  // (timegm()や、明示的にsetenv("TZ",...)する処理など)を新たに追加しないこと。
  // サンドボックス下でのタイムゾーンDBへの追加アクセスはECAPMODEでクラッシュする。
  // UTC固定の日時変換が必要な場合は、タイムゾーンDBに依存しない純計算
  // (parse_dnssec_time()のような日数計算アルゴリズム)を使うこと。
  tzset();
  pthread_t response_logger_thread;
  if (pthread_create(&response_logger_thread, NULL, response_logger_thread_func, NULL) != 0) backend_exit(1);
  pthread_t query_logger_thread;
  if (pthread_create(&query_logger_thread, NULL, query_logger_thread_func, NULL) != 0) backend_exit(1);

  if (cfg->dnstap.enabled && cfg->dnstap.socket_path) {
    dnstap_set_message_types(cfg->dnstap.log_auth_query, cfg->dnstap.log_auth_response);
    /* O-03: 切れた (または起動時に繋がらなかった) ときはブローカー経由で繋ぎ直す */
    dnstap_enable_reconnect(cfg->dnstap.socket_path);
    /* O-03: Message.query_zone は送信スレッドがゾーン DB から埋める */
    dnstap_set_zone_filler(dnstap_fill_query_zone);
    g_dnstap_sock = dnstap_connect_and_handshake(cfg->dnstap.socket_path, cfg->dnstap.identity, cfg->dnstap.version);
    if (g_dnstap_sock >= 0) {
      atomic_store_explicit(&g_dnstap_connected, true, memory_order_release);
      syslog(LOG_NOTICE, "[dnstap] connected and handshaked to %s", cfg->dnstap.socket_path);
      fprintf(stderr, "[dnstap] connected and handshaked to %s\n", cfg->dnstap.socket_path);
    } else {
      syslog(LOG_WARNING, "[dnstap] failed to connect to %s; retrying in the background", cfg->dnstap.socket_path);
      fprintf(stderr, "[dnstap] failed to connect to %s; retrying in the background\n", cfg->dnstap.socket_path);
      if (cfg->dnstap.require_connect) {
        syslog(LOG_ERR, "[dnstap] require-connect is enabled and connection failed, aborting startup");
        fprintf(stderr, "[dnstap] require-connect is enabled and connection failed, aborting startup\n");
        backend_exit(EXIT_FAILURE);
      }
    }
  }
  pthread_t dnstap_sender_thread;
  if (pthread_create(&dnstap_sender_thread, NULL, dnstap_sender_thread_func, NULL) != 0) {
    syslog(LOG_ERR, "[dnstap] failed to create sender thread");
    backend_exit(1);
  }
  /* 送信スレッドは終了時 (dnstap_shutdown) に自分で戻る。誰も join しない */
  pthread_detach(dnstap_sender_thread);

  // B9a: the thread that resolves the targets of ALIAS records (dns_alias.h).  It resolves through the broker like the forwarders of a
  // type forward zone and does nothing while no zone has an ALIAS record and an alias-resolver.
  if (!alias_start())
    syslog(LOG_ERR, "[Backend] Cannot start the ALIAS resolver thread; ALIAS records are not expanded");

  // 0.7 store: the glue of the zones that others take glue from is looked at again by a thread of its own, not by the control thread (karictl waited behind it during an attach burst)
  if (!zone_glue_thread_start())
    syslog(LOG_ERR, "[Backend] Cannot start the glue thread; the glue of zones that changed is looked at again by a reload only");

  // beta design 1.3 / 1.5: the db ingest thread.  It limits the rights of the two descriptors the supervisor made
  // (stream, control) and uses only them (read / write / recvmsg / kevent) once the sandbox is on.
  if (!db_store_start(cfg)) {     // 0.7 store S2: the store and its threads exist before the first zone is installed (0.7: also the core without a database block, for the secondaries' copies)
    syslog(LOG_ERR, "[Backend] Cannot start the zone store; aborting startup");
    fprintf(stderr, "[ERROR] [Backend] Cannot start the zone store; aborting startup\n");
    backend_exit(EXIT_FAILURE);
  }
  if (cfg->database.enabled && !db_ingest_start(g_db_stream_fd, g_db_ctrl_fd, g_db_fetch_fd)) {
    syslog(LOG_ERR, "[Backend] Cannot start the database ingest thread; aborting startup");
    fprintf(stderr, "[ERROR] [Backend] Cannot start the database ingest thread; aborting startup\n");
    backend_exit(EXIT_FAILURE);
  }

  enter_capsicum_sandbox(); // サンドボックス突入

  // 0.6.2: the plugins of the start-up configuration are up (or refused) before the first query, as when the Backend started them itself.
  // The control thread waits for g_privilege_drop_complete, so this thread is the only one that touches the plugin table here.
  plug_backend_wait_startup(5000);
  xfr_store_wait_start(5000);     // 0.7 (secondary store D4): the stored copies of the secondaries are restored before the first query, up to this budget; the rest in the background

  // 特権分離(setuid+Capsicum)が完了したため、各Workerスレッドにクエリ処理の開始を許可する
  atomic_store_explicit(&g_privilege_drop_complete, true, memory_order_release);
  db_store_hot_start();     // 0.7 fix 8: the zones of hot.list are attached in the background, after the queries

  for (int i = 0; i < num_workers; i++)
    pthread_join(threads[i], NULL);
  pthread_join(control_thread, NULL);

  // ワーカーと制御スレッドが通常終わることはない (終了は backend_shutdown() の _exit)。
  // ここへ来るのは全スレッドの kevent() が失敗したときだけ。dnstap の送信スレッドや
  // 非同期 I/O スレッドはまだ動いているので、リングや設定は解放せずに同じ終了処理を通す
  // (以前はここで送信スレッドと並行してリングを読み、解放していた)。
  syslog(LOG_ERR, "[Backend] All worker threads have stopped; shutting down");
  backend_shutdown(EXIT_FAILURE);
}
#endif /* !KARIDNS_UNIT_TEST */
