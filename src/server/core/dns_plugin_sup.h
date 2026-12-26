#ifndef DNS_PLUGIN_SUP_H
#define DNS_PLUGIN_SUP_H

/*
 * dns_plugin_sup.h - the plugins of type program zones (0.6.2, design part B): the supervisor in the manager process, and the Backend's
 * table of the running plugins.
 *
 * Manager (outside capability mode, as the karidns-dbloader supervisor, dns_db_supervisor.c):
 *   - creates the pair (AF_UNIX, SOCK_DGRAM: see dns_plugin_msg.h) and the pipe for the Backend's records before the Backend is forked (plug_sup_open_pair()); the
 *     Backend keeps g_plug_ctrl_fd and g_plug_req_fd;
 *   - on START it looks the zone up in its own copy of the configuration (and reads the configuration file again when the zone, or the
 *     fingerprint of its settings, is not in that copy), forks and execs the plugin with the steps of the earlier Backend code (program-user,
 *     closefrom, chdir /, an empty environment but TZ, the signals reset, no exec as root), and hands the Backend the write end of its stdin,
 *     the read end of its stdout and its process descriptor (UP, SCM_RIGHTS);
 *   - a plugin that ends (or that the Backend asks it to KILL: program-max-failures) is started again after 1, 2, 4 ... 60 s (back to 1 s
 *     after 10 minutes up), the loader's backoff; DOWN tells the Backend at once.  All starts take a token of a bucket of PLUG_START_BURST,
 *     refilled at PLUG_START_RATE per second, so a plugin that exits at once cannot make the manager fork without pause;
 *   - STOP ends a plugin for good.
 * The path, the arguments and the user always come from the manager's configuration, never from the Backend: the Backend names a zone and
 * the fingerprint it expects, and a mismatch is refused.
 *
 * 0.8 A2, program-zone-mode guarded (the default): every START goes through program_zone_guard_check() (a user of its own for each plugin, karidns started by
 * root); the child is made its own session leader, with no new privileges and resource limits before the exec; when a plugin stops, ends or is killed the manager
 * kills its process group and runs a helper that becomes the plugin's user and kills every process of that uid (plug_sweep_uid(): the uid is the plugin's own, so
 * that is the plugin and what it started, however it left the process group, the sweep going on pass after pass until nothing is left); a sweep that cannot be run is
 * owed, and no plugin of that user starts until it has been.  Because that kills every process of the uid on the host, a START for a user that has a process the manager
 * did not start is refused (uid_foreign_proc()), and who the server and the loader are is what they were started with (plug_sup_set_identities()).  program-zone-mode free
 * keeps the 0.7 steps.
 *
 * Backend: the table of the plugins (program_plugin_table_t) is published through RCU (rcu_writer_publish(), read by the pool threads in
 * their read section); it is rebuilt on the control thread only (startup, reload, UP / DOWN), never on the query path (Rule 1).  An object
 * that is replaced (a restart, a changed zone, a removed zone) is freed, and its descriptors closed, once no reader can hold it.
 */

#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <sys/types.h>
#include "dns_config_parser.h"
#include "dns_plugin_msg.h"
#include "dns_log_state.h"

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#define PLUG_START_BURST PLUG_MAX_ZONES /* a start of every zone at once */
#define PLUG_START_RATE 4               /* starts per second once the burst is used */
#define PLUG_BACKOFF_MAX 60
#define PLUG_UPTIME_RESET_MS (10 * 60 * 1000)

/* ---- manager ---- */

enum { PLUG_MS_FREE = 0, PLUG_MS_WAIT, PLUG_MS_RUN, PLUG_MS_REFUSED };

typedef struct {
  uint32_t gen;            /* the Backend's START number; 0 = free */
  uint32_t seq;            /* starts made for (slot, gen) */
  int state;
  pid_t pid;
  int pd;                  /* the process descriptor (FreeBSD), -1 = none */
  int64_t started_ms, start_at_ms;
  unsigned backoff_s;
  char zone[PLUG_ZONE_MAX], view[PLUG_VIEW_MAX];
  /* what is executed, copied from the configuration at START */
  char *path;
  char **argv;             /* argv[0] = path, NULL-terminated */
  char *user;              /* program-user, NULL = none */
  uid_t uid;
  gid_t gid;
  bool guarded;            /* 0.8 A2: options { program-zone-mode guarded } at this START: the child is hardened before exec, and its descendants are killed when it stops */
  int64_t started_wall_ms; /* CLOCK_REALTIME at the fork of the running process (the cut of a uid sweep that must spare a successor of the same uid) */
} plug_mslot_t;

typedef struct {
  pid_t pid;
  int pd;
} plug_stopping_t;

typedef struct {
  int fd;                  /* the manager's end of the pair (it only sends on it), -1 = none */
  int req_fd;              /* the read end of the pipe with the Backend's records, -1 = none (or the Backend closed it) */
  char config_path[PATH_MAX];
  const server_config_t *cfg;  /* the configuration the manager looks zones up in (the start-up one, or own_cfg) */
  server_config_t *own_cfg;    /* a configuration read again by the manager (heap), NULL = none */
  plug_mslot_t s[PLUG_SLOTS];
  plug_stopping_t stopping[PLUG_SLOTS];
  int nstopping;
  /* 0.8 A2: uids whose uid sweep could not be run (no fork): no plugin of such a uid is started until a sweep has succeeded (plug_sweep_uid()) */
  uid_t owed_uid[PLUG_SLOTS];
  int nowed;
  unsigned tokens;
  int64_t refill_ms;
  unsigned long starts;    /* forks made (tests, the log) */
  int64_t reread_ms;       /* the last reading of the configuration file (at most one a second) */
  unsigned long rereads;
  /* 0.7 M2: what the manager does with a KLS1 record (the Backend's debug level and logging runtime, dns_log_state.h) that comes on the pair;
   * dns_log.c klog_state_apply() in the server, NULL (the record is refused) where dns_log.c is not linked */
  bool (*logstate)(const uint8_t *rec, size_t len, const char *who);
  /* 0.8 A2: who the running server and the database loader are (the identities they were started with, never the ones of a configuration read again by a reload: user /
   * group / loader-user / loader-group are restart-only), the ones the rules of the plugin's user are checked against.  live_set = false: taken from the configuration */
  program_guard_live_t live;
  bool live_set;
  const program_guard_who_t *ctrl;         /* the two users of the remote control channel, where dns_ctrl_sup.c has them: they can become known later */
  /* what has been read of the Backend's pipe: a cell, and a record of more than one (dns_plugin_msg.h) */
  size_t cell_have, rec_have, rec_total;
  plug_cell_t cell;
  uint8_t rec[KLS_MAX];
} plug_sup_t;

/* The Backend's end of the pair (-1 when it could not be made, or in the manager after the fork) */
extern int g_plug_ctrl_fd;
/* The write end of the pipe with the Backend's records, as g_plug_ctrl_fd */
extern int g_plug_req_fd;

void plug_sup_init(plug_sup_t *s, const server_config_t *cfg, const char *config_path);
/* The identities the running server (uid and effective gid after the privilege drop; has_server = false: none) and the database loader (has_loader) were started with */
void plug_sup_set_identities(plug_sup_t *s, bool has_server, uid_t server_uid, gid_t server_gid, bool has_loader, uid_t loader_uid, gid_t loader_gid);
/* the two users of the remote control channel (0.8 B1); who stays valid */
void plug_sup_set_ctrl(plug_sup_t *s, const program_guard_who_t *who);
/* Create the pair and the pipe; call before forking the Backend.  false: err says why */
bool plug_sup_open_pair(plug_sup_t *s, char *err, size_t errlen);
/* In the manager after the fork: close the Backend's ends; arm SIGIO on the pipe (the loop takes it) */
void plug_sup_after_fork_manager(plug_sup_t *s);
/* In a child of the manager that must not hold the pair (the Backend, the routers) */
void plug_sup_close_manager_end(plug_sup_t *s);
/* Read the Backend's messages, collect the plugins that ended, start those whose time has come */
void plug_sup_tick(plug_sup_t *s);
/* How long the manager may sleep: the next start, at most 250 ms while a plugin runs (its end is noticed by a poll), -1 = no limit */
int plug_sup_wait_ms(const plug_sup_t *s);
/* A child of the manager ended (waitpid(-1)): true when it was a plugin (without pdfork(), where the plugins are ordinary children) */
bool plug_sup_child_exited(plug_sup_t *s, pid_t pid, int status);
/* Shut down: kill every plugin */
void plug_sup_stop_all(plug_sup_t *s);
/* (tests) handle one record as if it came from the Backend */
void plug_sup_handle(plug_sup_t *s, const plug_msg_t *m);

/* The process of one plugin, made by the manager (exported for the unit tests).  false: nothing was started (err says why), nothing leaked */
typedef struct {
  pid_t pid;
  int pd;
  int stdin_w;
  int stdout_r;
} plug_proc_t;
bool plug_spawn_process(const plug_mslot_t *m, plug_proc_t *out, char *err, size_t errlen);

/* ---- Backend ---- */

/* At start-up, before capability mode: limit the pair, refuse (exit) program zones without allow-program-zones, publish the table and send
 * a START for every program zone */
void plug_backend_start(const server_config_t *cfg);
/* After the sandbox is entered, before the queries are let in: handle the answers of the manager for at most ms milliseconds, until every
 * zone of the start-up configuration has had one */
void plug_backend_wait_startup(int ms);
/* A reload published cfg: new zones get a plugin, a changed fingerprint a new one (the old one goes when the new one is up), removed zones'
 * plugins are stopped, the others are left as they are and get the RELOAD line when they have program-reload-line yes */
void plug_backend_reconfigure(const server_config_t *cfg);
/* What `karictl reload <zone>` did to the plugin of one program zone */
typedef enum {
  PLUG_ZR_NOT_PROGRAM = 0,  /* cfg has no program zone of that name in that view: nothing was done */
  PLUG_ZR_DISABLED,         /* it has one, but allow-program-zones is not yes or the zone has no program: no plugin is run */
  PLUG_ZR_NOMEM,            /* no memory or no slot: the plugin was left as it was */
  PLUG_ZR_RELOAD_LINE,      /* the settings are unchanged and the zone has program-reload-line yes: the RELOAD line was written (or is owed) */
  PLUG_ZR_REPLACING,        /* the settings changed: a new plugin was asked for; the running one answers until it is up */
  PLUG_ZR_RESTARTING,       /* the settings are the same, there is no program-reload-line: a new plugin with them was asked for, as for a replacement */
  PLUG_ZR_STARTING,         /* a plugin that never came up (or has no running one) was asked for again */
  PLUG_ZR_PENDING           /* a replacement with these settings is already on its way */
} plug_zone_result_t;
/* plug_backend_reconfigure() for the one program zone (view, zone) of cfg, with the same rules except that a plugin with the same settings
 * and no program-reload-line is replaced by a new one (the operator named the zone: it must read its data again); every other plugin is
 * left as it is.
 * The control thread only (as plug_backend_reconfigure()) */
plug_zone_result_t plug_backend_reconfigure_zone(const server_config_t *cfg, const char *view, const char *zone);
/* The pair is readable (the control thread's kqueue): handle what the manager sent */
void plug_backend_handle_ctrl(void);
/* Free the objects no reader can hold any more (the control thread's timer) */
void plug_backend_reap(void);
/* The control thread's timer (every second): plug_backend_reap(); a START that was refused or could not be sent is sent again when its
 * backoff (1, 2, 4 ... 60 s) is over, one without an answer after 10 s; an owed KILL is sent again */
void plug_backend_timer(void);
/* A record of n bytes to the manager (a plug_msg_t, or a KLS1 record: control thread only), waiting at most wait_ms for room in the pipe.  false: errno */
bool plug_backend_write(const void *rec, size_t n, int wait_ms);
/* program-max-failures was reached (the thread of the exchange, under the plugin's lock): kill the process; the manager restarts it */
struct program_plugin;
void plug_backend_kill(struct program_plugin *p);
/* (tests) install n plugins as the table, without the manager; n == 0 empties it */
void program_plugins_set_for_test(struct program_plugin *arr, int n);

/* 0.8 A2: the Backend's counts of the plugin of one zone (dns_server_internal.h program_plugin_stats_t): the entry of the object's (view, zone), which goes on when the
 * plugin is started again or replaced; a hand-made object without one gets a scratch entry */
struct program_plugin_stats;
struct program_plugin_stats *plug_stats(const struct program_plugin *p);
/* A query of the plugin p was dropped because `cap` (program-max-waiting) queries were holding or waiting for it: counted in its slot, and a WARNING naming the zone
 * at most once a minute per plugin (the counts since the last one in it).  Any thread (the pool threads call it); no lock. */
void plug_note_cap_drop(struct program_plugin *p, uint32_t cap);
/* The rate limit of that WARNING for a clock of the caller's (tests): true when a WARNING is due at now_ms (monotonic ms) for st, which then holds the time; *dropped gets
 * the drops since the last one, and starts counting again */
bool plug_cap_warn_due(struct program_plugin_stats *st, int64_t now_ms, uint64_t *dropped);
/* What `karictl plugins` and zonestatus show of the program zones (dns_control_ops.c); one line per program zone, text */
size_t plug_format_status(char *buf, size_t cap, const char *only_view, const char *only_zone);
/* The longest line plug_format_status() writes (zone 255 + view 63 + user 47 + the fixed text and the 64-bit counts: about 650), and a buffer for every program zone.  A
 * buffer that is too small ends the output with the line PLUG_STATUS_TRUNC_NOTE (when that line fits) so that the missing plugins show */
#define PLUG_STATUS_LINE_MAX 704
#define PLUG_STATUS_MAX (PLUG_MAX_ZONES * PLUG_STATUS_LINE_MAX + 64)
#define PLUG_STATUS_TRUNC_NOTE "more: output truncated\n"
/* The numbers behind karictl stats (karidns_plugin_*): one row per plugin of the published table */
typedef struct {
  char zone[PLUG_ZONE_MAX], view[PLUG_VIEW_MAX];
  bool up, guarded;
  uint32_t slot, holders, max_waiting;
  uint64_t starts, dropped_cap, timeouts, failures;
} plug_stat_row_t;
size_t plug_stats_rows(plug_stat_row_t *out, size_t n);
/* (tests) apply one record as if it came from the manager, with the descriptors fds[0 .. nfds-1] */
void plug_backend_apply(const void *buf, size_t len, int msg_flags, int *fds, int nfds);
/* (tests) the expectations the Backend checks the manager's records against */
void plug_backend_expect(plug_expect_t *out, size_t n);

#endif /* DNS_PLUGIN_SUP_H */
