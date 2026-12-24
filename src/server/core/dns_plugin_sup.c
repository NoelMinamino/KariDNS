/*
 * dns_plugin_sup.c - the plugins of type program zones: the supervisor in the manager process and the Backend's table (see dns_plugin_sup.h,
 * design 0.6.2 part B).
 *
 * The manager part runs in the manager, which has no thread of its own; the zone-version garbage collector (dns_snapshot_rcu.c) may have
 * started detached threads, so plug_spawn_process() waits for them (gc_snapshot_wait_idle()) before it forks, as db_sup_spawn() does: the
 * child is then a copy of a single-threaded process.
 *
 * The Backend part runs on the control thread (and, before the sandbox, on the main thread before the control thread is let go); the pool
 * threads only read the published table and call plug_backend_kill().
 */
#include "dns_plugin_sup.h"
#include "dns_utils.h"
#include "dns_server_internal.h"
#include "dns_epoch_rcu.h"
#include "dns_snapshot_rcu.h"
#include "dns_priv_sandbox.h"
#include "dns_query_engine.h"
#include "dns_log.h"
#include "dns_log_state.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/procdesc.h>
#include <sys/procctl.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/proc.h>
#endif

/* 0.8 A2: program-zone-mode guarded needs procctl(PROC_NO_NEW_PRIVS_CTL) (FreeBSD 14): a build without it refuses to start a plugin in guarded mode (fail closed) */
#if defined(__FreeBSD__) && defined(PROC_NO_NEW_PRIVS_CTL) && defined(PROC_NO_NEW_PRIVS_ENABLE)
#define PLUG_HAVE_NO_NEW_PRIVS 1
#endif

int g_plug_ctrl_fd = -1;
int g_plug_req_fd = -1;

/* 0.8 A2: the limits of a guarded plugin (the user is its own: NPROC counts that user's processes only).  RLIMIT_CPU is not set: a long-lived plugin would die of
 * SIGXCPU in the end (cumulative CPU seconds); program-timeout bounds one answer.  Fixed in 0.8 (configurable later). */
#define PLUG_RLIMIT_NOFILE 64
#define PLUG_RLIMIT_NPROC 32
#define PLUG_RLIMIT_AS ((rlim_t)2 << 30)   /* 2 GiB of address space */


/* One record, with nfd descriptors (SCM_RIGHTS), on the non-blocking datagram socket of the pair.  A full socket buffer is waited for at most
 * wait_ms (0: not at all). */
static bool send_record(int fd, const plug_msg_t *m, const int *fds, int nfd, int wait_ms) {
  if (fd < 0) return false;
  struct iovec iov = { (void *)(uintptr_t)m, sizeof(*m) };
  union {
    struct cmsghdr h;
    char buf[CMSG_SPACE(sizeof(int) * PLUG_UP_NFDS)];
  } u;
  struct msghdr mh;
  memset(&mh, 0, sizeof(mh));
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  if (nfd > 0) {
    memset(&u, 0, sizeof(u));
    mh.msg_control = u.buf;
    mh.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfd);
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfd);
    memcpy(CMSG_DATA(c), fds, sizeof(int) * (size_t)nfd);
  }
  int64_t deadline = dns_mono_ms() + wait_ms;
  for (;;) {
    ssize_t n = sendmsg(fd, &mh, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n == (ssize_t)sizeof(*m)) return true;
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) {
      /* a datagram socket polls writable while the peer's queue is full (ENOBUFS): sleep a little instead of polling it */
      int64_t left = deadline - dns_mono_ms();
      if (left <= 0) return false;
      (void)poll(NULL, 0, left > 10 ? 10 : (int)left);
      continue;
    }
    return false;
  }
}

/* ======================================================================================================================================
 * manager
 * ====================================================================================================================================== */

void plug_sup_set_identities(plug_sup_t *s, bool has_server, uid_t server_uid, gid_t server_gid, bool has_loader, uid_t loader_uid, gid_t loader_gid) {
  memset(&s->live, 0, sizeof(s->live));
  s->live.server.present = has_server;
  s->live.server.uid_known = has_server;
  s->live.server.uid = server_uid;
  s->live.server.gid_known = has_server && server_gid != (gid_t)-1;
  s->live.server.gid = server_gid;
  s->live.loader.present = has_loader;
  s->live.loader.uid_known = has_loader && loader_uid != (uid_t)-1;
  s->live.loader.uid = loader_uid;
  s->live.loader.gid_known = has_loader && loader_gid != (gid_t)-1;
  s->live.loader.gid = loader_gid;
  s->live_set = true;
}

void plug_sup_set_ctrl(plug_sup_t *s, const program_guard_who_t *who) { s->ctrl = who; }

void plug_sup_init(plug_sup_t *s, const server_config_t *cfg, const char *config_path) {
  memset(s, 0, sizeof(*s));
  s->fd = -1;
  s->req_fd = -1;
  s->cfg = cfg;
  snprintf(s->config_path, sizeof(s->config_path), "%s", config_path ? config_path : "");
  for (int i = 0; i < PLUG_SLOTS; i++) s->s[i].pd = -1;
  s->tokens = PLUG_START_BURST;
  s->refill_ms = dns_mono_ms();
}

bool plug_sup_open_pair(plug_sup_t *s, char *err, size_t errlen) {
  int p[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p) != 0) {
    snprintf(err, errlen, "cannot create the plugin control socketpair: %s", strerror(errno));
    return false;
  }
  /* Room for a START of every slot: the Backend sends them at start-up, before the manager is in its loop */
  int sz = (int)(sizeof(plug_msg_t) * (PLUG_SLOTS + 16));
  for (int i = 0; i < 2; i++) {
    (void)setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    (void)setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    /* non-blocking: a property of the open file, so the Backend (in capability mode, without CAP_FCNTL) never sets it */
    int fl = fcntl(p[i], F_GETFL, 0);
    if (fl < 0 || fcntl(p[i], F_SETFL, fl | O_NONBLOCK) != 0) {
      snprintf(err, errlen, "cannot make the plugin control socket non-blocking: %s", strerror(errno));
      close(p[0]);
      close(p[1]);
      return false;
    }
  }
  /* The Backend's records come on a pipe, which carries no descriptor (dns_plugin_msg.h).  Its end of the pair cannot send at all.  (A pipe takes 128 records: the Backend waits for the manager to read when it has more at once, bk_turn_begin().) */
  int q[2];
  if (pipe2(q, O_CLOEXEC | O_NONBLOCK) != 0) {
    snprintf(err, errlen, "cannot create the pipe for the plugin requests: %s", strerror(errno));
    close(p[0]);
    close(p[1]);
    return false;
  }
  if (shutdown(p[1], SHUT_WR) != 0) {
    snprintf(err, errlen, "cannot make the plugin control socket one-way: %s", strerror(errno));
    for (int i = 0; i < 2; i++) {
      close(p[i]);
      close(q[i]);
    }
    return false;
  }
  s->fd = p[0];
  g_plug_ctrl_fd = p[1];
  s->req_fd = q[0];
  g_plug_req_fd = q[1];
  return true;
}

void plug_sup_after_fork_manager(plug_sup_t *s) {
  if (g_plug_ctrl_fd >= 0) close(g_plug_ctrl_fd);
  g_plug_ctrl_fd = -1;
  if (g_plug_req_fd >= 0) close(g_plug_req_fd);
  g_plug_req_fd = -1;
  if (s->req_fd < 0) return;
  /* SIGIO when the Backend writes: the manager's loop takes it with sigtimedwait() and calls plug_sup_tick() at once */
  int fl = fcntl(s->req_fd, F_GETFL, 0);
  if (fcntl(s->req_fd, F_SETOWN, getpid()) != 0 || fl < 0 || fcntl(s->req_fd, F_SETFL, fl | O_ASYNC) != 0)
    syslog(LOG_WARNING, "[Manager] Cannot arm SIGIO on the pipe of the plugin requests: %m; plugin requests wait for the next poll");
}

void plug_sup_close_manager_end(plug_sup_t *s) {
  if (s->fd >= 0) close(s->fd);
  s->fd = -1;
  if (s->req_fd >= 0) close(s->req_fd);
  s->req_fd = -1;
}

static bool m_send(plug_sup_t *s, const plug_msg_t *m, const int *fds, int nfd) {
  bool ok = send_record(s->fd, m, fds, nfd, 1000);
  if (!ok) syslog(LOG_ERR, "[Manager] Cannot send a plugin message to the Backend: %m");
  return ok;
}

static void m_kill(pid_t pid, int pd) {
#ifdef __FreeBSD__
  if (pd >= 0) {
    (void)pdkill(pd, SIGKILL);
    return;
  }
#else
  (void)pd;
#endif
  if (pid > 0) (void)kill(pid, SIGKILL);
}

/* A process that is no longer wanted: killed, and kept until it is collected */
static void m_stop_proc(plug_sup_t *s, pid_t pid, int pd) {
  if (pid <= 0) {
    if (pd >= 0) close(pd);
    return;
  }
  m_kill(pid, pd);
  if (s->nstopping < (int)(sizeof(s->stopping) / sizeof(s->stopping[0]))) {
    s->stopping[s->nstopping].pid = pid;
    s->stopping[s->nstopping].pd = pd;
    s->nstopping++;
  } else if (pd >= 0) {
    close(pd);   /* (no room: the last close of a process descriptor hands the process to init(8), which collects it) */
  }
}

/* ---- 0.8 A2: the descendants of a guarded plugin ----
 * A plugin may fork children, and a child may call setsid() or fork twice and leave its process group, so that nothing of the plugin's own is left to name it.  What the
 * plugin's user owns is the one thing they all keep: every guarded plugin has a user of its own (program_zone_guard_check()), so "every process of that uid" is exactly
 * the plugin and what it started.  When a plugin stops, ends or is killed (program-max-failures), the manager kills its process group, and then runs a short helper that
 * becomes that user and calls kill(-1, SIGKILL).  (The manager does not become a reaper (PROC_REAP_ACQUIRE): its waitpid(-1) loop would take a re-parented child for a
 * dead plugin.) */

#define PLUG_SWEEP_SLACK_MS 100   /* a process must have started this much before the cut of a sweep to be killed by it (one that started in the last 100 ms before the replacement is left to the sweep that comes when the replacement stops) */
#define PLUG_SWEEP_PASSES 1000    /* a sweep repeats until no process of the uid is left to kill, at most this often (about a second and a half): a descendant that forks while a pass runs is seen by the next one */
#define PLUG_SWEEP_PAUSE_MS 1     /* the pause between two passes: short, a process that the pass did not see (it was being forked) forks again every few ms, and the passes must outrun that */

/* CLOCK_REALTIME in ms: what the start time of a process (ki_start) is compared with */
static int64_t wall_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Every descriptor but stdin, stdout and stderr: what a child that becomes another user must not take with it */
static void close_fds_above_stderr(void) {
#ifdef __FreeBSD__
  closefrom(STDERR_FILENO + 1);
#else
  long maxfd = sysconf(_SC_OPEN_MAX);
  for (int fd = STDERR_FILENO + 1; fd < (maxfd > 0 ? maxfd : 1024); fd++) close(fd);
#endif
}

#ifdef __FreeBSD__
#ifndef SZOMB
#define SZOMB 5
#endif
/* The processes of `uid` (effective or real) in the process table that are not this process, not zombies (they hold nothing and cannot be killed again), not a pid of
 * skip[] and, when cut_ms != 0, started before that wall clock time; they get the signal sig (0: none, they are only counted).  Returns how many there were (-1: the table
 * could not be read), *first (if not NULL) = the pid of the first one, 0 = none. */
static int uid_procs(uid_t uid, int64_t cut_ms, int sig, const pid_t *skip, int nskip, pid_t *first) {
  static const int what[2] = { KERN_PROC_UID, KERN_PROC_RUID };
  int found = 0;
  if (first) *first = 0;
  for (int w = 0; w < 2; w++) {
    int mib[4] = { CTL_KERN, KERN_PROC, what[w], (int)uid };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) return -1;
    len += len / 4 + 64 * sizeof(struct kinfo_proc);        /* (processes come meanwhile) */
    struct kinfo_proc *kp = malloc(len);
    if (!kp) return -1;
    if (sysctl(mib, 4, kp, &len, NULL, 0) != 0) {
      free(kp);
      return -1;
    }
    for (size_t i = 0; i < len / sizeof(*kp); i++) {
      if (kp[i].ki_pid == getpid() || kp[i].ki_structsize != sizeof(*kp) || kp[i].ki_stat == SZOMB) continue;
      bool skipped = false;
      for (int k = 0; k < nskip && !skipped; k++) skipped = skip[k] == kp[i].ki_pid;
      if (skipped) continue;
      const int64_t st = (int64_t)kp[i].ki_start.tv_sec * 1000 + kp[i].ki_start.tv_usec / 1000;
      /* (the start time of a process is the boot time and the uptime added: it can differ from CLOCK_REALTIME by a step of the clock since the boot, so the slack keeps the
       * plugin that the cut belongs to out of reach) */
      if (cut_ms != 0 && st + PLUG_SWEEP_SLACK_MS >= cut_ms) continue;
      found++;
      if (first && !*first) *first = kp[i].ki_pid;
      if (sig) (void)kill(kp[i].ki_pid, sig);   /* (a process that is gone meanwhile: ESRCH, as good) */
    }
    free(kp);
  }
  return found;
}
#endif

static void sweep_pause(void) {
  const struct timespec ts = { 0, PLUG_SWEEP_PAUSE_MS * 1000000L };
  (void)nanosleep(&ts, NULL);
}

/* The helper's work, in a forked child that is already the plugin's user: every process of the uid, or (older_than_ms != 0) only those that started before that wall
 * clock time, so that a plugin of the same uid that came up meanwhile (the replacement of `karictl reload <zone>` runs beside the old one until it is up) is spared.  One
 * pass cannot be enough: a descendant that forks while the pass runs leaves a child the pass did not see, and a tree of processes that keep forking refills the places
 * of the processes that were killed (RLIMIT_NPROC leaves room as they die) faster than a pass can kill them.  So each pass first stops every process (a stopped process
 * forks no more, and its place stays taken), then kills them, and it goes on until a pass finds nothing left.
 * 0: done (nothing left is also done), else the exit status of the helper */
static int sweep_as_user(int64_t older_than_ms) {
  for (int pass = 0; pass < PLUG_SWEEP_PASSES; pass++) {
    if (older_than_ms == 0) {
      /* kill(-1) reports ESRCH when nothing at all could be found, and EPERM when there are processes (those of other users) and none of them may be signalled
       * by this user (killpg1() in the kernel keeps the last error unless one was signalled): either way no process of this user is left, the usual case */
      if (kill(-1, SIGSTOP) != 0) return errno == ESRCH || errno == EPERM ? 0 : 4;
      if (kill(-1, SIGKILL) != 0 && errno != ESRCH && errno != EPERM) return 4;
#ifdef __FreeBSD__
      /* kill(-1) goes on reporting success while a zombie of the uid is there, and the plugin that was just killed is one until the manager collects it (it is the manager's
       * child, and this helper runs before that): the processes that are left to kill are counted in the process table, which leaves zombies out */
      const int left = uid_procs(geteuid(), 0, 0, NULL, 0, NULL);
      if (left < 0) return 5;
      if (left == 0) return 0;
#endif
    } else {
#ifdef __FreeBSD__
      int n = uid_procs(geteuid(), older_than_ms, SIGSTOP, NULL, 0, NULL);
      if (n < 0) return 5;
      if (n == 0) return 0;
      (void)uid_procs(geteuid(), older_than_ms, SIGKILL, NULL, 0, NULL);
#else
      return 7;   /* no list of the processes of a user: the caller keeps the sweep owed */
#endif
    }
    sweep_pause();
  }
  return 8;   /* still processes after the last pass: not done (owed) */
}

/* Kill the processes of `uid` (see above).  true: the helper ran and reported success.  Never for root, never when the manager cannot become the user */
static bool plug_sweep_uid(uid_t uid, gid_t gid, int64_t older_than_ms) {
  if (uid == 0 || uid == (uid_t)-1 || gid == 0 || geteuid() != 0) return false;
  gc_snapshot_wait_idle();
  pid_t h = fork();
  if (h < 0) return false;
  if (h == 0) {
    static const int sigs[] = { SIGPIPE, SIGHUP, SIGUSR1, SIGUSR2, SIGTERM, SIGINT, SIGCHLD, SIGIO, SIGALRM };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) signal(sigs[i], SIG_DFL);
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    close_fds_above_stderr();   /* (the manager's sockets, the loader's, the log files: nothing of them goes to the plugin's user) */
    int rc = 3;
    if (setgroups(0, NULL) == 0 && setgid(gid) == 0 && setuid(uid) == 0 && getuid() == uid && geteuid() == uid) rc = sweep_as_user(older_than_ms);
    backend_profile_flush();    /* (coverage builds only: _exit() would lose the counts of this child) */
    _exit(rc);
  }
  int st = 0;
  pid_t w;
  while ((w = waitpid(h, &st, 0)) < 0 && errno == EINTR) {
  }
  if (w == h && WIFEXITED(st) && WEXITSTATUS(st) == 0) return true;
  /* (what the helper says: 3 could not become the user, 4 kill(-1) failed, 5 / 6 the process table could not be read, 7 none on this system, 8 processes were still there
   * after PLUG_SWEEP_PASSES passes) */
  syslog(LOG_ERR, "[Plugin] the sweep of uid %u failed: %s %d", (unsigned)uid, w != h ? "waitpid() returned" : WIFEXITED(st) ? "the helper exited with status" : "the helper was killed by signal",
         w != h ? (int)w : WIFEXITED(st) ? WEXITSTATUS(st) : WTERMSIG(st));
  return false;
}

/* 0.8 A2: a plugin's uid sweep kills EVERY process of that uid on the host, so the uid must be one nothing else uses.  The pid of the first process of `uid` that is not
 * ours (0: none; -1: the process table could not be read, or there is no list on this system: refused as well, fail closed).  The processes of a plugin that was just stopped
 * and is not collected yet are skipped (they are listed in stopping[]); a zombie holds nothing. */
static pid_t uid_foreign_proc(const plug_sup_t *s, uid_t uid) {
#ifdef __FreeBSD__
  pid_t skip[PLUG_SLOTS];
  int n = 0;
  for (int i = 0; i < s->nstopping && n < PLUG_SLOTS; i++) skip[n++] = s->stopping[i].pid;
  pid_t first = 0;
  if (uid_procs(uid, 0, 0, skip, n, &first) < 0) return -1;
  return first;
#else
  (void)s;
  (void)uid;
  return -1;
#endif
}

/* The start time of the oldest other running plugin of the same uid (a guarded one, or a free one of a mode that was changed by a reload: it runs beside the plugin that is
 * being stopped until it is up), 0 = there is none (then a sweep may take every process of the uid) */
static int64_t m_successor_cut(const plug_sup_t *s, const plug_mslot_t *self) {
  int64_t cut = 0;
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const plug_mslot_t *o = &s->s[i];
    if (o == self || o->state != PLUG_MS_RUN || o->uid != self->uid) continue;
    if (cut == 0 || o->started_wall_ms < cut) cut = o->started_wall_ms;
  }
  return cut;
}

static bool m_is_owed(const plug_sup_t *s, uid_t uid) {
  for (int i = 0; i < s->nowed; i++)
    if (s->owed_uid[i] == uid) return true;
  return false;
}

static void m_owe(plug_sup_t *s, uid_t uid, bool owe) {
  for (int i = 0; i < s->nowed; i++)
    if (s->owed_uid[i] == uid) {
      if (!owe) s->owed_uid[i] = s->owed_uid[--s->nowed];
      return;
    }
  if (owe && s->nowed < (int)(sizeof(s->owed_uid) / sizeof(s->owed_uid[0]))) s->owed_uid[s->nowed++] = uid;
}

/* The plugin of sl has ended or been killed: its process group (pgroup: only while the plugin is not collected yet, so that its pid cannot name another process), then
 * every process of its user (older than a running plugin of the same user, if there is one).  A sweep that cannot be run is logged, and no plugin of that user is
 * started until one has (m_try_start()) */
static void m_clean_up(plug_sup_t *s, const plug_mslot_t *sl, bool pgroup) {
  if (!sl->guarded || sl->uid == 0 || sl->uid == (uid_t)-1) return;
  if (pgroup && sl->pid > 0) (void)killpg(sl->pid, SIGKILL);   /* (the plugin made itself the leader of its group: setsid() in the child) */
  const int64_t cut = m_successor_cut(s, sl);
  if (plug_sweep_uid(sl->uid, sl->gid, cut)) {
    if (cut == 0) m_owe(s, sl->uid, false);
    logev_post(LOGC_GENERAL, 1, NULL, 0, "[Plugin] zone '%s' in view '%s': the processes of uid %u %swere killed", sl->zone, sl->view, (unsigned)sl->uid,
               cut ? "that are older than the plugin that runs beside it " : "");
  } else {
    m_owe(s, sl->uid, true);
    syslog(LOG_ERR, "[Plugin] zone '%s' in view '%s': cannot sweep the processes of uid %u (%m): a plugin of that user is not started until a sweep has succeeded",
           sl->zone, sl->view, (unsigned)sl->uid);
  }
}

static void m_free_exec(plug_mslot_t *sl) {
  if (sl->argv) {
    for (int i = 1; sl->argv[i]; i++) free(sl->argv[i]);
    free(sl->argv);
  }
  free(sl->path);
  free(sl->user);
  sl->argv = NULL;
  sl->path = sl->user = NULL;
}

/* The slot is given up: its process is stopped, everything it held is freed */
static void m_release(plug_sup_t *s, plug_mslot_t *sl) {
  if (sl->state == PLUG_MS_RUN) {
    m_stop_proc(s, sl->pid, sl->pd);
    m_clean_up(s, sl, true);                       /* (the process is killed, and collected later: its pid is still its own) */
  }
  m_free_exec(sl);
  memset(sl, 0, sizeof(*sl));
  sl->pd = -1;
}

/* The program zone (view, zone) of cfg; *differs: there is one, but its settings have another fingerprint */
static const zone_config_t *m_find_zone(const server_config_t *cfg, const char *view, const char *zone, const char *fp, bool *differs) {
  *differs = false;
  if (!cfg) return NULL;
  for (const view_config_t *v = cfg->views; v; v = v->next) {
    if (strcasecmp(v->name ? v->name : "", view) != 0) continue;
    for (const zone_config_t *z = v->zones; z; z = z->next) {
      if (!z->type || strcasecmp(z->type, "program") != 0 || !z->domain || strcasecmp(z->domain, zone) != 0) continue;
      char zfp[PLUG_FP_MAX];
      compute_program_zone_fingerprint(z, cfg->program_zone_mode == PROGRAM_ZONE_GUARDED, zfp, sizeof(zfp));
      if (strcmp(zfp, fp) == 0) return z;
      *differs = true;
      return NULL;
    }
  }
  return NULL;
}

static int m_config_category(const char *fmt) {
  (void)fmt;
  return LOGC_CONFIG;
}

/* The configuration file again (the Backend asks for a zone, or settings, that the manager's copy does not have: a reload changed them) */
static void m_reread(plug_sup_t *s) {
  if (!s->config_path[0]) return;
  char *txt = read_entire_file(s->config_path, NULL, NULL);
  if (!txt) {
    syslog(LOG_ERR, "[Manager] Cannot read %s for the program zones: %m", s->config_path);
    return;
  }
  server_config_t *c = calloc(1, sizeof(*c));
  if (!c) {
    free(txt);
    return;
  }
  klog_hold_begin(m_config_category);
  int rc = parse_named_conf_ext(txt, s->config_path, c);
  klog_hold_end(rc != 0);         /* 0.7.1: the Backend has read the same file and written what there is to say about it */
  free(txt);
  if (rc != 0) {
    syslog(LOG_ERR, "[Manager] %s does not parse; the program zones it adds or changes are not started", s->config_path);
    free_server_config_fields(c);
    free(c);
    return;
  }
  if (s->own_cfg) {
    free_server_config_fields(s->own_cfg);
    free(s->own_cfg);
  }
  s->own_cfg = c;
  s->cfg = c;
}

static void m_refuse(plug_sup_t *s, uint32_t slot, const char *why) {
  plug_mslot_t *sl = &s->s[slot];
  syslog(LOG_ERR, "[Plugin] (program.start) zone '%s' in view '%s': the plugin is not started: %s", sl->zone, sl->view, why);
  m_free_exec(sl);
  sl->state = PLUG_MS_REFUSED;
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_DOWN, slot, sl->gen, 0);
  m.flags = PLUG_DOWN_REFUSED;
  (void)m_send(s, &m, NULL, 0);
}

static char *dup_or_null(const char *p) {
  return p ? strdup(p) : NULL;
}

/* program_zone_guard_check()'s lookup of a user: the manager's own (the Backend is never asked) */
static bool plug_ident_lookup(const char *user, uid_t *uid, gid_t *gid, void *arg) {
  (void)arg;
  return lookup_user_ids(user, uid, gid);
}

static bool plug_group_lookup(const char *group, gid_t *gid, void *arg) {
  (void)arg;
  return lookup_group_id(group, gid);
}

/* Some other slot runs, or is about to restart, a plugin of `uid` (a guarded one, or a free one that a reload to guarded replaces): the processes of that user are the
 * manager's own then */
static bool m_uid_in_use(const plug_sup_t *s, const plug_mslot_t *self, uid_t uid) {
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const plug_mslot_t *o = &s->s[i];
    if (o != self && o->uid == uid && (o->state == PLUG_MS_RUN || o->state == PLUG_MS_WAIT)) return true;
  }
  return false;
}

static void m_start_request(plug_sup_t *s, const plug_msg_t *m) {
  plug_mslot_t *sl = &s->s[m->slot];
  /* a repeat (the Backend got no answer) is ignored; a refused START is evaluated again when the Backend asks again (its backoff, a reload) */
  if (sl->gen == m->gen && sl->state != PLUG_MS_REFUSED) return;
  m_release(s, sl);                               /* an earlier use of the slot (its STOP was lost, or the Backend reuses it) */
  sl->gen = m->gen;
  snprintf(sl->zone, sizeof(sl->zone), "%s", m->zone);
  snprintf(sl->view, sizeof(sl->view), "%s", m->view);
  bool differs = false;
  const zone_config_t *z = m_find_zone(s->cfg, m->view, m->zone, m->fingerprint, &differs);
  /* the file again, at most once a second: a Backend cannot make the manager (root) parse it for every START.  The STARTs of a reload
   * come in one burst and are all answered from that one reading; one refused meanwhile is asked for again by the Backend's backoff. */
  int64_t now = dns_mono_ms();
  if (!z && (s->rereads == 0 || now - s->reread_ms >= 1000)) {
    s->reread_ms = now;
    s->rereads++;
    m_reread(s);
    z = m_find_zone(s->cfg, m->view, m->zone, m->fingerprint, &differs);
  }
  if (!z) {
    m_refuse(s, m->slot, differs ? "its settings in the configuration file are not the ones the server loaded (changed again since the reload?)"
                                 : "it is not a program zone of the configuration file");
    return;
  }
  if (!s->cfg->allow_program_zones) {
    m_refuse(s, m->slot, "allow-program-zones is not yes");
    return;
  }
  const zone_ext_t *x = zext(z);
  if (!x->program_path) {
    m_refuse(s, m->slot, "the zone has no program");
    return;
  }
  /* the identity, resolved here (the child calls no getpwnam()); P4: never root, never the root group */
  uid_t uid = (uid_t)-1;
  gid_t gid = (gid_t)-1;
  const bool guarded = s->cfg->program_zone_mode == PROGRAM_ZONE_GUARDED;
  if (guarded) {
    /* 0.8 A2: the rules of program-zone-mode guarded, the one verdict karidns gives at start and karicheck gives (program_zone_guard_check()); the user is looked up
     * again here, the manager's own reading of the configuration decides (never the Backend's) */
    char why[512];
    /* who the server and the loader are: what they were started with, not what this reading of the file says (user / group / loader-user / loader-group take a restart) */
    program_guard_live_t cfg_live;
    const program_guard_live_t *live = &s->live;
    if (s->ctrl) memcpy(s->live.ctrl, s->ctrl, sizeof(s->live.ctrl));
    if (!s->live_set) {
      program_guard_live_from_cfg(s->cfg, plug_ident_lookup, plug_group_lookup, NULL, &cfg_live);
      live = &cfg_live;
    }
    if (program_zone_guard_check(s->cfg, z, geteuid() == 0, plug_ident_lookup, NULL, live, why, sizeof(why)) != PROGRAM_GUARD_OK) {
      m_refuse(s, m->slot, why);
      return;
    }
#ifndef PLUG_HAVE_NO_NEW_PRIVS
    m_refuse(s, m->slot, "this build has no procctl(PROC_NO_NEW_PRIVS_CTL), which program-zone-mode guarded needs; use program-zone-mode free;");
    return;
#endif
    if (!lookup_user_ids(x->program_user, &uid, &gid)) {   /* (the check above looked it up: a change in between) */
      m_refuse(s, m->slot, "program-user not found");
      return;
    }
    /* the cleanup of a plugin kills every process of its user on the host: a user that anything else runs a process as (a login, a daemon, `nobody`) is refused, naming the
     * process.  Not when a plugin of this user is ours already, or an earlier sweep of it is owed (what is there is the plugin's own) */
    if (!m_uid_in_use(s, sl, uid) && !m_is_owed(s, uid)) {
      const pid_t other = uid_foreign_proc(s, uid);
      if (other != 0) {
        char why2[300];
        if (other > 0)
          snprintf(why2, sizeof(why2), "program-user '%.64s' has other processes (pid %d): guarded kills every process of that user when a plugin stops, so it needs a dedicated user "
                   "nothing else on this host uses", x->program_user, (int)other);
        else
          snprintf(why2, sizeof(why2), "program-user '%.64s': the processes of that user cannot be listed here, so that nothing else runs as it cannot be checked", x->program_user);
        m_refuse(s, m->slot, why2);
        return;
      }
    }
  } else if (!x->program_user) {
    if (geteuid() == 0) {
      m_refuse(s, m->slot, "program-user is not set and karidns runs as root; refusing to exec the plugin as root");
      return;
    }
  } else {
    if (!lookup_user_ids(x->program_user, &uid, &gid)) {
      m_refuse(s, m->slot, "program-user not found");
      return;
    }
    if (uid == 0 || gid == 0) {
      m_refuse(s, m->slot, "program-user is uid 0 or in group 0; refusing to run the plugin as root or in the root group");
      return;
    }
    if (geteuid() != 0 && uid != geteuid()) {
      m_refuse(s, m->slot, "program-user differs from the non-root user karidns runs as");
      return;
    }
  }
  int nargs = x->program_args_count > 62 ? 62 : x->program_args_count;
  sl->path = strdup(x->program_path);
  sl->user = dup_or_null(x->program_user);
  sl->argv = calloc((size_t)nargs + 2, sizeof(char *));
  bool ok = sl->path && sl->argv && (!x->program_user || sl->user);
  if (ok) {
    sl->argv[0] = sl->path;
    for (int i = 0; i < nargs && ok; i++) ok = (sl->argv[i + 1] = strdup(x->program_args[i])) != NULL;
  }
  if (!ok) {
    m_refuse(s, m->slot, "out of memory");
    return;
  }
  sl->uid = uid;
  sl->gid = gid;
  sl->guarded = guarded;
  sl->state = PLUG_MS_WAIT;
  sl->start_at_ms = dns_mono_ms();
  sl->backoff_s = 1;
}

/* The plugin of the slot has ended (or could not be started): try again after the backoff of the loader */
static void m_schedule(plug_mslot_t *sl, int64_t now) {
  /* 0.7 M3, debug 1: why the wait is as long as it is (never the plugin's arguments: they can carry secrets) */
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Plugin] zone '%s' in view '%s': %s", sl->zone, sl->view,
             sl->started_ms && now - sl->started_ms >= PLUG_UPTIME_RESET_MS ? "it ran long enough: the restart backoff is reset to 1 s"
             : "it ended soon after its start (or did not start): the backoff doubles after this wait");
  if (sl->started_ms && now - sl->started_ms >= PLUG_UPTIME_RESET_MS) sl->backoff_s = 1;
  if (sl->backoff_s == 0) sl->backoff_s = 1;
  sl->state = PLUG_MS_WAIT;
  sl->start_at_ms = now + (int64_t)sl->backoff_s * 1000;
  syslog(LOG_NOTICE, "[Plugin] zone '%s' in view '%s': starting the plugin again in %u s", sl->zone, sl->view, sl->backoff_s);
  if (sl->backoff_s < PLUG_BACKOFF_MAX) {
    sl->backoff_s *= 2;
    if (sl->backoff_s > PLUG_BACKOFF_MAX) sl->backoff_s = PLUG_BACKOFF_MAX;
  }
}

/* stdin / stdout of the child: a descriptor that already has the number keeps it, without its close-on-exec flag */
static int child_fd_to(int fd, int target) {
  if (fd == target) return fcntl(fd, F_SETFD, 0);
  return dup2(fd, target) < 0 ? -1 : 0;
}

bool plug_spawn_process(const plug_mslot_t *m, plug_proc_t *out, char *err, size_t errlen) {
  out->pid = -1;
  out->pd = out->stdin_w = out->stdout_r = -1;
  if (!m->path || !m->argv) {
    snprintf(err, errlen, "no program path");
    return false;
  }
  /* S-1: an empty environment, but TZ (so that its time stamps match the server's).  Read before the fork (no getenv() in the child). */
  const char *tz = getenv("TZ");
  char tzenv[136] = "";
  char *envp[2] = { NULL, NULL };
  if (tz) {
    snprintf(tzenv, sizeof(tzenv), "TZ=%s", tz);
    envp[0] = tzenv;
  }
  /* The child writes its messages with write(2) from text made here */
  char msg_root[300], msg_user[300], msg_exec[300];
  int lr = snprintf(msg_root, sizeof(msg_root), "[FATAL] Zone '%s': 'program-user' is not set and karidns is running as root; "
                                                "refusing to exec plugin as root.\n", m->zone);
  int lu = snprintf(msg_user, sizeof(msg_user), "[FATAL] Zone '%s': program-user '%s' differs from the non-root user karidns runs as; "
                                                "refusing to exec plugin.\n", m->zone, m->user ? m->user : "");
  int le = snprintf(msg_exec, sizeof(msg_exec), "[ERROR] Zone '%s': cannot execute '%s'\n", m->zone, m->path);
  size_t root_len = lr < 0 ? 0 : (size_t)lr >= sizeof(msg_root) ? sizeof(msg_root) - 1 : (size_t)lr;
  size_t user_len = lu < 0 ? 0 : (size_t)lu >= sizeof(msg_user) ? sizeof(msg_user) - 1 : (size_t)lu;
  size_t exec_len = le < 0 ? 0 : (size_t)le >= sizeof(msg_exec) ? sizeof(msg_exec) - 1 : (size_t)le;
  /* 0.8 A2: what the child says when a step of the hardening of a guarded plugin fails (the child makes no snprintf() of its own) */
  static const char *const hard_what[3] = { "setsid()", "procctl(PROC_NO_NEW_PRIVS_CTL)", "setrlimit()" };
  char msg_hard[3][300];
  size_t hard_len[3];
  for (int i = 0; i < 3; i++) {
    int lh = snprintf(msg_hard[i], sizeof(msg_hard[i]), "[ERROR] Zone '%s': cannot harden the plugin process (%s, program-zone-mode guarded); not executed\n", m->zone, hard_what[i]);
    hard_len[i] = lh < 0 ? 0 : (size_t)lh >= sizeof(msg_hard[i]) ? sizeof(msg_hard[i]) - 1 : (size_t)lh;
  }

  int in_pipe[2], out_pipe[2];   /* in: karidns -> plugin stdin; out: plugin stdout -> karidns */
  if (pipe2(in_pipe, O_CLOEXEC) != 0) {
    snprintf(err, errlen, "pipe(): %s", strerror(errno));
    return false;
  }
  if (pipe2(out_pipe, O_CLOEXEC) != 0) {
    snprintf(err, errlen, "pipe(): %s", strerror(errno));
    close(in_pipe[0]);
    close(in_pipe[1]);
    return false;
  }
  gc_snapshot_wait_idle();
  int pd = -1;
#ifdef __FreeBSD__
  /* X-11: the Backend stops the plugin from inside the sandbox, so by its process descriptor (pdkill()), never by pid */
  pid_t pid = pdfork(&pd, PD_CLOEXEC);
#else
  pid_t pid = fork();
#endif
  if (pid < 0) {
    snprintf(err, errlen, "fork(): %s", strerror(errno));
    close(in_pipe[0]);
    close(in_pipe[1]);
    close(out_pipe[0]);
    close(out_pipe[1]);
    return false;
  }
  if (pid == 0) {
    /* The manager blocks its signals in its loop and has handlers for some: the plugin starts with the defaults and an empty mask (an
     * ignored disposition and the mask survive exec) */
    static const int sigs[] = { SIGPIPE, SIGHUP, SIGUSR1, SIGUSR2, SIGTERM, SIGINT, SIGCHLD, SIGIO, SIGALRM };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) signal(sigs[i], SIG_DFL);
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    if (child_fd_to(in_pipe[0], STDIN_FILENO) != 0 || child_fd_to(out_pipe[1], STDOUT_FILENO) != 0) _exit(126);
    /* every other inherited descriptor (the manager's sockets, the loader's, the log files) is closed; stderr is inherited */
    close_fds_above_stderr();
    /* never exec as root: no program-user while running as root is refused (the manager checked it before the fork; fail-closed here) */
    if (!m->user && geteuid() == 0) {
      (void)!write(STDERR_FILENO, msg_root, root_len);
      _exit(125);
    }
    if (m->user) {
      if (m->uid == 0 || m->gid == 0) _exit(126);
      if (geteuid() == 0) {
        if (setgroups(0, NULL) != 0 || setgid(m->gid) != 0 || setuid(m->uid) != 0) _exit(126);
      } else if (m->uid != geteuid() || m->uid != getuid()) {
        (void)!write(STDERR_FILENO, msg_user, user_len);
        _exit(126);
      }
    }
    if (m->guarded) {
      /* 0.8 A2, in this order, after the switch to the plugin's user: its own session and process group (the manager kills the group when the plugin stops), no privilege
       * back through a setuid binary it runs (inherited by its children), then the limits (lowering them needs no privilege) */
      if (setsid() < 0) {
        (void)!write(STDERR_FILENO, msg_hard[0], hard_len[0]);
        _exit(126);
      }
#ifdef PLUG_HAVE_NO_NEW_PRIVS
      int nnp = PROC_NO_NEW_PRIVS_ENABLE;
      if (procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &nnp) != 0) {
        (void)!write(STDERR_FILENO, msg_hard[1], hard_len[1]);
        _exit(126);
      }
#else
      (void)!write(STDERR_FILENO, msg_hard[1], hard_len[1]);   /* (m_start_request() refused it: fail closed) */
      _exit(126);
#endif
      static const struct { int res; rlim_t v; } lim[] = {
        { RLIMIT_CORE, 0 }, { RLIMIT_NOFILE, PLUG_RLIMIT_NOFILE }, { RLIMIT_NPROC, PLUG_RLIMIT_NPROC }, { RLIMIT_AS, PLUG_RLIMIT_AS },
      };
      for (size_t i = 0; i < sizeof(lim) / sizeof(lim[0]); i++) {
        /* never above the hard limit of the system (it may be lower than ours: setrlimit() would refuse to raise it) */
        struct rlimit rl = { lim[i].v, lim[i].v };
        struct rlimit cur;
        if (getrlimit(lim[i].res, &cur) == 0 && cur.rlim_max < rl.rlim_max) rl.rlim_cur = rl.rlim_max = cur.rlim_max;
        if (setrlimit(lim[i].res, &rl) != 0) {
          (void)!write(STDERR_FILENO, msg_hard[2], hard_len[2]);
          _exit(126);
        }
      }
    }
    /* the plugin runs in "/": it must not inherit the server's working directory (options { directory }, which program-user may not read) */
    if (chdir("/") != 0) _exit(126);
    execve(m->path, m->argv, envp);
    (void)!write(STDERR_FILENO, msg_exec, exec_len);
    _exit(127);
  }
  close(in_pipe[0]);
  close(out_pipe[1]);
  out->pid = pid;
  out->pd = pd;
  out->stdin_w = in_pipe[1];
  out->stdout_r = out_pipe[0];
  return true;
}

static void m_refill(plug_sup_t *s, int64_t now) {
  if (s->tokens >= PLUG_START_BURST || now < s->refill_ms) {   /* (full, or a refill time ahead of the clock: start counting now) */
    s->refill_ms = now;
    return;
  }
  int64_t add = (now - s->refill_ms) * PLUG_START_RATE / 1000;
  if (add <= 0) return;
  s->tokens = (unsigned)((int64_t)s->tokens + add > PLUG_START_BURST ? PLUG_START_BURST : (int64_t)s->tokens + add);
  s->refill_ms += add * 1000 / PLUG_START_RATE;
}

static void m_try_start(plug_sup_t *s, uint32_t slot, int64_t now) {
  plug_mslot_t *sl = &s->s[slot];
  plug_proc_t pr;
  char err[300];
  s->tokens--;
  /* 0.8 A2: an earlier sweep of this uid could not be run: the processes of the user may still be there, and a new plugin would share them */
  if (sl->guarded && m_is_owed(s, sl->uid)) {
    const int64_t cut = m_successor_cut(s, sl);
    if (!plug_sweep_uid(sl->uid, sl->gid, cut)) {
      syslog(LOG_ERR, "[Plugin] (program.start) zone '%s' in view '%s': not started: the processes of uid %u could not be swept yet", sl->zone, sl->view, (unsigned)sl->uid);
      sl->started_ms = 0;
      m_schedule(sl, now);
      return;
    }
    if (cut == 0) m_owe(s, sl->uid, false);
  }
  sl->started_wall_ms = wall_ms();
  if (!plug_spawn_process(sl, &pr, err, sizeof(err))) {
    syslog(LOG_ERR, "[Plugin] (program.start) zone '%s' in view '%s': cannot start the plugin: %s", sl->zone, sl->view, err);
    sl->started_ms = 0;
    m_schedule(sl, now);
    return;
  }
  s->starts++;
  sl->seq++;
  sl->state = PLUG_MS_RUN;
  sl->pid = pr.pid;
  sl->pd = pr.pd;
  sl->started_ms = now;
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_UP, slot, sl->gen, sl->seq);
  m.pid = (int32_t)pr.pid;
  int fds[3] = { pr.stdin_w, pr.stdout_r, pr.pd };
  bool sent = m_send(s, &m, fds, PLUG_UP_NFDS);
  close(pr.stdin_w);                               /* the Backend has its copies */
  close(pr.stdout_r);
  syslog(LOG_INFO, "[Plugin] Spawned program zone '%s' (view '%s') -> pid=%d exec='%s' (start %u)", sl->zone, sl->view, (int)pr.pid,
         sl->path, sl->seq);
  logev_post(LOGC_GENERAL, 1, NULL, 0, "[Plugin] zone '%s' in view '%s': start %u (slot %u, generation %u) %s the Backend; %u start token(s) "
             "left, a restart would wait %u s", sl->zone, sl->view, sl->seq, (unsigned)slot, sl->gen, sent ? "handed to" : "could not be sent to",
             s->tokens, sl->backoff_s ? sl->backoff_s : 1);
  if (!sent) {
    m_stop_proc(s, sl->pid, sl->pd);
    sl->pid = 0;
    sl->pd = -1;
    m_schedule(sl, now);
  }
}

/* The plugin of a slot ended with status st */
static void m_ended(plug_sup_t *s, uint32_t slot, int st, int64_t now) {
  plug_mslot_t *sl = &s->s[slot];
  if (WIFSIGNALED(st))
    syslog(LOG_WARNING, "[Plugin] (program.ended) zone '%s' in view '%s': the plugin (pid %d) was killed by signal %d", sl->zone, sl->view, (int)sl->pid,
           WTERMSIG(st));
  else
    syslog(LOG_WARNING, "[Plugin] (program.ended) zone '%s' in view '%s': the plugin (pid %d) exited with status %d", sl->zone, sl->view, (int)sl->pid,
           WIFEXITED(st) ? WEXITSTATUS(st) : -1);
  if (sl->pd >= 0) close(sl->pd);
  sl->pd = -1;
  m_clean_up(s, sl, false);                        /* 0.8 A2: what the plugin left behind (its process group was killed before it was collected, plug_sup_tick()) */
  sl->pid = 0;
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_DOWN, slot, sl->gen, sl->seq);
  m.status = st;
  (void)m_send(s, &m, NULL, 0);
  m_schedule(sl, now);
}

void plug_sup_handle(plug_sup_t *s, const plug_msg_t *m) {
  plug_mslot_t *sl = &s->s[m->slot];
  switch (m->type) {
  case PLUG_MSG_START:
    m_start_request(s, m);
    break;
  case PLUG_MSG_STOP:
    if (sl->gen == m->gen) {
      if (sl->state == PLUG_MS_RUN)
        syslog(LOG_INFO, "[Plugin] zone '%s' in view '%s': stopping the plugin (pid %d)", sl->zone, sl->view, (int)sl->pid);
      m_release(s, sl);
    }
    break;
  case PLUG_MSG_KILL:
    if (sl->gen == m->gen && sl->seq == m->seq && sl->state == PLUG_MS_RUN) {
      syslog(LOG_WARNING, "[Plugin] (program.ended) zone '%s' in view '%s': program-max-failures reached; killing the plugin (pid %d)", sl->zone, sl->view,
             (int)sl->pid);
      m_kill(sl->pid, sl->pd);                    /* collected by plug_sup_tick(), then started again */
    }
    break;
  default:
    break;
  }
}

static void m_read(plug_sup_t *s) {
  static unsigned long refused;
  for (int k = 0; k < 4 * PLUG_SLOTS; k++) {
    /* (an honest Backend writes whole cells; the part of one is kept for the next read) */
    ssize_t r = read(s->req_fd, (unsigned char *)&s->cell + s->cell_have, sizeof(s->cell) - s->cell_have);
    if (r < 0 && errno == EINTR) continue;
    if (r == 0) {                                 /* no writer is left: the manager's loop sees the Backend's exit, and a Backend that only closed it gets nothing more */
      close(s->req_fd);
      s->req_fd = -1;
    }
    if (r <= 0) return;
    s->cell_have += (size_t)r;
    if (s->cell_have < sizeof(s->cell)) continue;
    s->cell_have = 0;
    const uint8_t *buf = NULL;
    const ssize_t n = plug_cell_take(&s->cell, s->rec, sizeof(s->rec), &s->rec_have, &s->rec_total, &buf);
    if (n == 0) continue;
    if (n >= 4 && memcmp(buf, "KLS1", 4) == 0) {
      /* the Backend's debug level and logging runtime (dns_log_state.h): checked there as hostile input */
      if (!s->logstate || !s->logstate(buf, (size_t)n, "Manager")) {
        if (refused++ < 16) syslog(LOG_ERR, "[Manager] A logging state from the Backend was refused");
      }
      continue;
    }
    plug_msg_t m;
    plug_err_t e = plug_check_from_backend(buf, n > 0 ? (size_t)n : 0, 0, 0, &m);   /* (a cell that was refused: "not one record") */
    if (e != PLUG_OK) {
      if (refused++ < 16) syslog(LOG_ERR, "[Manager] A plugin message from the Backend was refused: %s", plug_err_text(e));
      continue;
    }
    plug_sup_handle(s, &m);
  }
}

void plug_sup_tick(plug_sup_t *s) {
  if (s->req_fd >= 0) m_read(s);
  int64_t now = dns_mono_ms();
  for (uint32_t i = 0; i < PLUG_SLOTS; i++) {
    plug_mslot_t *sl = &s->s[i];
    if (sl->state != PLUG_MS_RUN || sl->pid <= 0) continue;
    int st = 0;
    /* 0.8 A2: the end is looked at without collecting the process (WNOWAIT): until it is collected its pid names it and its group, so the group is killed before and
     * not after (a pid that is free again could be another process's group) */
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    if (waitid(P_PID, (id_t)sl->pid, &si, WEXITED | WNOHANG | WNOWAIT) == 0) {
      if (si.si_pid != sl->pid) continue;                                      /* still running */
      if (sl->guarded) (void)killpg(sl->pid, SIGKILL);
      pid_t w = waitpid(sl->pid, &st, WNOHANG);
      m_ended(s, i, w == sl->pid ? st : 0, now);
    } else if (errno == ECHILD) {
      m_ended(s, i, 0, now);
    }
  }
  for (int i = 0; i < s->nstopping;) {
    int st;
    pid_t w = waitpid(s->stopping[i].pid, &st, WNOHANG);
    if (w == s->stopping[i].pid || (w < 0 && errno == ECHILD)) {
      if (s->stopping[i].pd >= 0) close(s->stopping[i].pd);
      s->stopping[i] = s->stopping[--s->nstopping];
    } else {
      i++;
    }
  }
  m_refill(s, now);
  for (uint32_t i = 0; i < PLUG_SLOTS && s->tokens > 0; i++)
    if (s->s[i].state == PLUG_MS_WAIT && s->s[i].start_at_ms <= now) m_try_start(s, i, now);
}

int plug_sup_wait_ms(const plug_sup_t *s) {
  int64_t now = dns_mono_ms();
  int64_t t = -1;
  bool running = s->nstopping > 0;
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const plug_mslot_t *sl = &s->s[i];
    if (sl->state == PLUG_MS_RUN) running = true;
    if (sl->state != PLUG_MS_WAIT) continue;
    int64_t d = sl->start_at_ms - now;
    if (d < 0) d = 0;
    if (d == 0 && s->tokens == 0) d = 1000 / PLUG_START_RATE;   /* (the next token) */
    if (t < 0 || d < t) t = d;
  }
  if (running && (t < 0 || t > 250)) t = 250;
  return (int)t;
}

bool plug_sup_child_exited(plug_sup_t *s, pid_t pid, int status) {
  if (pid <= 0) return false;
  for (uint32_t i = 0; i < PLUG_SLOTS; i++)
    if (s->s[i].state == PLUG_MS_RUN && s->s[i].pid == pid) {
      m_ended(s, i, status, dns_mono_ms());
      return true;
    }
  for (int i = 0; i < s->nstopping; i++)
    if (s->stopping[i].pid == pid) {
      logev_post(LOGC_GENERAL, 1, NULL, 0, "[Plugin] a stopped plugin (pid %d) was reaped (status %d)", (int)pid, status);
      if (s->stopping[i].pd >= 0) close(s->stopping[i].pd);
      s->stopping[i] = s->stopping[--s->nstopping];
      return true;
    }
  return false;
}

void plug_sup_stop_all(plug_sup_t *s) {
  /* 0.8 A2: every plugin is killed first, then each guarded uid is swept once, whatever the plugins beside it (they are all going) */
  for (int i = 0; i < PLUG_SLOTS; i++) {
    plug_mslot_t *sl = &s->s[i];
    if (sl->state == PLUG_MS_RUN) {
      m_kill(sl->pid, sl->pd);
      if (sl->guarded && sl->pid > 0) (void)killpg(sl->pid, SIGKILL);
    }
  }
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const plug_mslot_t *sl = &s->s[i];
    if (sl->state != PLUG_MS_RUN || !sl->guarded) continue;
    bool again = false;
    for (int j = 0; j < i && !again; j++) again = s->s[j].state == PLUG_MS_RUN && s->s[j].guarded && s->s[j].uid == sl->uid;
    if (!again && !plug_sweep_uid(sl->uid, sl->gid, 0))
      syslog(LOG_ERR, "[Plugin] zone '%s' in view '%s': cannot sweep the processes of uid %u at shutdown (%m)", sl->zone, sl->view, (unsigned)sl->uid);
  }
  for (int i = 0; i < PLUG_SLOTS; i++) {
    plug_mslot_t *sl = &s->s[i];
    if (sl->state == PLUG_MS_RUN && sl->pd >= 0) close(sl->pd);
    m_free_exec(sl);
    memset(sl, 0, sizeof(*sl));
    sl->pd = -1;
  }
  for (int i = 0; i < s->nstopping; i++)
    if (s->stopping[i].pd >= 0) close(s->stopping[i].pd);
  s->nstopping = 0;
  if (s->own_cfg) {
    free_server_config_fields(s->own_cfg);
    free(s->own_cfg);
    s->own_cfg = NULL;
  }
}

/* ======================================================================================================================================
 * Backend
 * ====================================================================================================================================== */

_Atomic(program_plugin_table_t *) g_program_plugin_table;

#define PLUG_START_ANSWER_MS 10000   /* a START without an answer after this is sent again */

typedef struct {
  uint32_t gen;                 /* 0 = free */
  program_plugin_t *obj;        /* the slot's newest object: published, or (pending) a placeholder no reader has seen; NULL while retiring */
  bool pending;                 /* a replacement: its UP puts it in the place of `replaces` */
  int replaces;                 /* the slot of the plugin it replaces, -1 */
  bool answered;                /* the manager answered the START last sent (UP or DOWN) */
  bool first_answered;          /* it has answered one START of this slot (the start-up wait) */
  bool retiring;                /* the slot's plugin was replaced or its zone removed: its STOP goes after the readers (obj NULL) */
  int64_t start_sent_ms;        /* when the last START went, 0 = none outstanding */
  int64_t retry_at_ms;          /* a START to send again then (refused, or could not be sent), 0 = none */
  unsigned backoff_s;           /* the wait before the next retry */
} bslot_t;

typedef struct retire {
  struct retire *next;
  uint64_t epoch;
  program_plugin_t *obj;
  program_plugin_table_t *tab;
  int stop_slot;                /* the STOP to send once no reader can hold obj (the switch is made), -1 = none */
  uint32_t stop_gen;
} retire_t;

static bslot_t s_bs[PLUG_SLOTS];
static uint32_t s_next_gen = 1;
static retire_t *s_retire;
static bool s_ctrl_eof;
/* 0.8: one turn of the control thread (a reconfiguration, a tick of its timer; before the threads run: the start) waits for the manager once, however many records it has.  The pipe takes 128:
 * a manager that does not read (stopped, swapped out) would otherwise hold the thread for as long as that for every record more.  What did not go is owed: a START is asked for again a
 * second later, a STOP stays in the list of the retired */
#define PLUG_TURN_MS 2000
static struct {
  int64_t until_ms;             /* 0: no turn, or one that does not wait */
  int64_t said_ms;              /* the last line about it: one a minute */
  int unsent;
} s_turn;
static void bk_turn_begin(int ms) {
  s_turn.until_ms = ms > 0 ? dns_mono_ms() + ms : 0;
  s_turn.unsent = 0;
}
static void bk_turn_end(void) {
  const int64_t now = dns_mono_ms();
  if (s_turn.unsent > 0 && g_plug_req_fd >= 0 && (s_turn.said_ms == 0 || now - s_turn.said_ms >= 60000)) {
    s_turn.said_ms = now;
    syslog(LOG_ERR, "[Plugin] %d request(s) about plugins could not be sent: the manager does not read them; they are sent again every second (a zone whose plugin is new answers SERVFAIL until then)",
           s_turn.unsent);
  }
  s_turn.until_ms = 0;
}

/* ---- 0.8 A2: the counts of each plugin (karictl plugins, karictl stats), and the WARNING of the cap ---- */

static program_plugin_stats_t s_stats[PLUG_MAX_ZONES];
static struct { char view[PLUG_VIEW_MAX], zone[PLUG_ZONE_MAX]; bool used; } s_stats_key[PLUG_MAX_ZONES];
static program_plugin_stats_t s_stats_scratch;

program_plugin_stats_t *plug_stats(const program_plugin_t *p) {
  return p && p->stats ? p->stats : &s_stats_scratch;
}

static void stats_reset(program_plugin_stats_t *st) {
  atomic_store_explicit(&st->dropped_cap, 0, memory_order_relaxed);
  atomic_store_explicit(&st->timeouts, 0, memory_order_relaxed);
  atomic_store_explicit(&st->failures, 0, memory_order_relaxed);
  atomic_store_explicit(&st->starts, 0, memory_order_relaxed);
  atomic_store_explicit(&st->last_status, -1, memory_order_relaxed);
  atomic_store_explicit(&st->warn_ms, 0, memory_order_relaxed);
  atomic_store_explicit(&st->warn_dropped, 0, memory_order_relaxed);
}

static bool stats_in_use(const program_plugin_stats_t *st) {
  for (int i = 0; i < PLUG_SLOTS; i++)
    if (s_bs[i].gen && s_bs[i].obj && s_bs[i].obj->stats == st) return true;
  /* an object that is retired (its slot's obj is NULL) is still read by the pool threads until its epoch has passed: its counters are not free yet */
  for (const retire_t *r = s_retire; r; r = r->next)
    if (r->obj && r->obj->stats == st) return true;
  return false;
}

/* The entry of (view, zone): found, else a free one, else one no object of the slot table refers to (the zone it counted is gone).  The control thread only (obj_new()) */
static program_plugin_stats_t *stats_acquire(const char *view, const char *zone) {
  int fresh = -1;
  for (int i = 0; i < PLUG_MAX_ZONES; i++) {
    if (!s_stats_key[i].used) {
      if (fresh < 0) fresh = i;
    } else if (strcasecmp(s_stats_key[i].view, view) == 0 && strcasecmp(s_stats_key[i].zone, zone) == 0) {
      return &s_stats[i];
    }
  }
  for (int i = 0; fresh < 0 && i < PLUG_MAX_ZONES; i++)
    if (!stats_in_use(&s_stats[i])) fresh = i;
  if (fresh < 0) return &s_stats_scratch;   /* (more live zones than PLUG_MAX_ZONES: the parser refuses them) */
  s_stats_key[fresh].used = true;
  snprintf(s_stats_key[fresh].view, sizeof(s_stats_key[fresh].view), "%s", view);
  snprintf(s_stats_key[fresh].zone, sizeof(s_stats_key[fresh].zone), "%s", zone);
  stats_reset(&s_stats[fresh]);
  return &s_stats[fresh];
}

#define PLUG_CAP_WARN_MS 60000   /* the WARNING of a plugin whose queries are dropped for the cap: at most one in this time */

/* One winner among the threads that drop queries of one plugin: the thread that moves the time stamp from the value it read (a compare and swap), so that no more than
 * one WARNING a minute goes out per plugin however many threads drop (log_rl_t is per thread and would let 16 through).  The stamp is the time + 1, so 0 means "never". */
bool plug_cap_warn_due(program_plugin_stats_t *st, int64_t now_ms, uint64_t *dropped) {
  int64_t last = atomic_load_explicit(&st->warn_ms, memory_order_relaxed);
  const int64_t stamp = now_ms + 1;
  if (last != 0 && stamp - last < PLUG_CAP_WARN_MS) return false;   /* (a clock that went back is not a reason for a second WARNING) */
  if (!atomic_compare_exchange_strong_explicit(&st->warn_ms, &last, stamp, memory_order_relaxed, memory_order_relaxed)) return false;
  *dropped = atomic_exchange_explicit(&st->warn_dropped, 0, memory_order_relaxed);
  return true;
}

void plug_note_cap_drop(program_plugin_t *p, uint32_t cap) {
  program_plugin_stats_t *st = plug_stats(p);
  atomic_fetch_add_explicit(&st->dropped_cap, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&st->warn_dropped, 1, memory_order_relaxed);
  uint64_t n = 0;
  if (plug_cap_warn_due(st, dns_mono_ms(), &n))
    syslog(LOG_WARNING, "[Plugin] zone '%s' (view %s): %llu queries dropped since the last report (at most one a minute): the plugin had %u queries waiting or running "
           "(program-max-waiting %u); it answers slower than it is asked", p->domain, p->view_name, (unsigned long long)n, (unsigned)cap, (unsigned)cap);
}

size_t plug_stats_rows(plug_stat_row_t *out, size_t n) {
  size_t k = 0;
  for (int i = 0; i < PLUG_SLOTS && k < n; i++) {
    const bslot_t *b = &s_bs[i];
    if (!b->gen || !b->obj || b->retiring || b->pending) continue;
    const program_plugin_t *o = b->obj;
    const program_plugin_stats_t *st = plug_stats(o);
    plug_stat_row_t *r = &out[k++];
    memset(r, 0, sizeof(*r));
    snprintf(r->zone, sizeof(r->zone), "%s", o->domain);
    snprintf(r->view, sizeof(r->view), "%s", o->view_name);
    r->up = o->seq != 0 && !atomic_load_explicit(&o->dead, memory_order_acquire);
    r->guarded = o->guarded;
    r->slot = o->slot;
    r->holders = atomic_load_explicit(&o->holders, memory_order_relaxed);
    r->max_waiting = o->max_waiting ? o->max_waiting : KARIDNS_PROGRAM_MAX_WAITING_DEFAULT;
    r->starts = atomic_load_explicit(&st->starts, memory_order_relaxed);
    r->dropped_cap = atomic_load_explicit(&st->dropped_cap, memory_order_relaxed);
    r->timeouts = atomic_load_explicit(&st->timeouts, memory_order_relaxed);
    r->failures = atomic_load_explicit(&st->failures, memory_order_relaxed);
  }
  return k;
}

/* One line per program zone (view / zone filters NULL = all): `zone=... view=... mode=... state=... pid=... user=... starts=... last_exit=... waiting=... max_waiting=...
 * dropped_cap=... timeouts=... failures=... breaker=...`.  state: up; down (it ended or was killed: the manager starts it again after its backoff); refused (the manager would
 * not start it, see its log: the Backend asks again with a backoff); starting (the manager has not answered yet).  breaker=open: program-max-failures was reached (it is down
 * until the manager has started it again).  The control thread only. */
size_t plug_format_status(char *buf, size_t cap, const char *only_view, const char *only_zone) {
  size_t len = 0;
  if (cap == 0) return 0;
  buf[0] = '\0';
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const bslot_t *b = &s_bs[i];
    if (!b->gen || !b->obj || b->retiring || b->pending) continue;
    const program_plugin_t *o = b->obj;
    if ((only_view && strcasecmp(o->view_name, only_view) != 0) || (only_zone && strcasecmp(o->domain, only_zone) != 0)) continue;
    const program_plugin_stats_t *st = plug_stats(o);
    const bool dead = atomic_load_explicit(&o->dead, memory_order_acquire);
    const char *state = o->seq != 0 && !dead ? "up" : o->seq != 0 ? "down" : b->retry_at_ms || (b->answered && dead) ? "refused" : "starting";
    char last[24] = "-";
    const int64_t ls = atomic_load_explicit(&st->last_status, memory_order_relaxed);
    if (ls >= 0) {
      if (WIFSIGNALED((int)ls)) snprintf(last, sizeof(last), "signal:%d", WTERMSIG((int)ls));
      else snprintf(last, sizeof(last), "exit:%d", WIFEXITED((int)ls) ? WEXITSTATUS((int)ls) : -1);
    }
    const bool open = dead && o->seq != 0 && atomic_load_explicit(&o->consecutive_failures, memory_order_relaxed) >= o->max_failures;
    int w = snprintf(buf + len, cap - len, "zone=%s view=%s mode=%s state=%s pid=%d user=%s starts=%llu last_exit=%s waiting=%u max_waiting=%u dropped_cap=%llu "
                     "timeouts=%llu failures=%llu breaker=%s\n", o->domain, o->view_name[0] ? o->view_name : "-", o->guarded ? "guarded" : "free", state,
                     o->seq != 0 && !dead ? (int)o->pid : 0, o->user[0] ? o->user : "-", (unsigned long long)atomic_load_explicit(&st->starts, memory_order_relaxed), last,
                     (unsigned)atomic_load_explicit(&o->holders, memory_order_relaxed), (unsigned)(o->max_waiting ? o->max_waiting : KARIDNS_PROGRAM_MAX_WAITING_DEFAULT),
                     (unsigned long long)atomic_load_explicit(&st->dropped_cap, memory_order_relaxed),
                     (unsigned long long)atomic_load_explicit(&st->timeouts, memory_order_relaxed),
                     (unsigned long long)atomic_load_explicit(&st->failures, memory_order_relaxed), open ? "open" : "closed");
    if (w < 0 || (size_t)w >= cap - len) {        /* (a full buffer: the lines that fit, and a line cut short is taken out again, then a line that says so) */
      buf[len] = '\0';
      if (cap - len > sizeof(PLUG_STATUS_TRUNC_NOTE)) {
        memcpy(buf + len, PLUG_STATUS_TRUNC_NOTE, sizeof(PLUG_STATUS_TRUNC_NOTE));
        len += sizeof(PLUG_STATUS_TRUNC_NOTE) - 1;
      }
      break;
    }
    len += (size_t)w;
  }
  return len;
}

static void bk_send_simple(uint32_t type, uint32_t slot, uint32_t gen, uint32_t seq);
static bool bk_send_stop(uint32_t slot, uint32_t gen);

static void obj_free(program_plugin_t *p) {
  if (!p) return;
  if (p->stdin_fd >= 0) close(p->stdin_fd);
  if (p->stdout_fd >= 0) close(p->stdout_fd);
  if (p->proc_fd >= 0) close(p->proc_fd);
  pthread_mutex_destroy(&p->lock);
  free(p);
}

/* An object with the zone's settings and no process (dead) */
static program_plugin_t *obj_new(const zone_config_t *z, const char *view, uint32_t slot, uint32_t gen, const char *fp, bool guarded) {
  program_plugin_t *p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  const zone_ext_t *x = zext(z);
  snprintf(p->domain, sizeof(p->domain), "%s", z->domain);
  snprintf(p->view_name, sizeof(p->view_name), "%s", view);
  p->slot = slot;
  p->gen = gen;
  p->pid = -1;
  p->proc_fd = p->stdin_fd = p->stdout_fd = -1;
  pthread_mutex_init(&p->lock, NULL);
  p->timeout_ms = x->program_timeout_ms > 0 ? x->program_timeout_ms : KARIDNS_ZONE_ASYNC_TIMEOUT_DEFAULT_MS;
  p->max_failures = x->program_max_failures > 0 ? x->program_max_failures : 5;
  p->disable_auto_tc_flag = x->disable_auto_tc_flag;
  p->reload_line = x->program_reload_line;
  p->guarded = guarded;
  if (x->program_user) snprintf(p->user, sizeof(p->user), "%s", x->program_user);
  p->max_waiting = program_max_waiting_of(x);
  p->stats = stats_acquire(view, z->domain);
  atomic_init(&p->holders, 0);
  snprintf(p->config_fingerprint, sizeof(p->config_fingerprint), "%s", fp);
  atomic_init(&p->reload_pending, false);
  atomic_init(&p->kill_owed, false);
  atomic_init(&p->consecutive_failures, 0);
  atomic_init(&p->dead, true);
  return p;
}

/* The object of start seq of the same slot: the settings of src, the descriptors fds */
static program_plugin_t *obj_up(const program_plugin_t *src, uint32_t seq, pid_t pid, const int *fds) {
  program_plugin_t *p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  memcpy(p->domain, src->domain, sizeof(p->domain));
  memcpy(p->view_name, src->view_name, sizeof(p->view_name));
  memcpy(p->config_fingerprint, src->config_fingerprint, sizeof(p->config_fingerprint));
  p->slot = src->slot;
  p->gen = src->gen;
  p->seq = seq;
  p->pid = pid;
  p->stdin_fd = fds[0];
  p->stdout_fd = fds[1];
  p->proc_fd = PLUG_UP_NFDS > 2 ? fds[PLUG_UP_NFDS - 1] : -1;
  pthread_mutex_init(&p->lock, NULL);
  p->timeout_ms = src->timeout_ms;
  p->max_failures = src->max_failures;
  p->disable_auto_tc_flag = src->disable_auto_tc_flag;
  p->reload_line = src->reload_line;
  p->guarded = src->guarded;
  memcpy(p->user, src->user, sizeof(p->user));
  p->max_waiting = src->max_waiting;
  p->stats = src->stats;
  atomic_init(&p->holders, 0);
  atomic_init(&p->reload_pending, false);
  atomic_init(&p->kill_owed, false);
  atomic_init(&p->consecutive_failures, 0);
  atomic_init(&p->dead, false);
  return p;
}

/* obj (and tab) are freed once no reader can hold them; then the STOP of (stop_slot, stop_gen) is sent, if any (stop_slot -1: none) */
static void retire_add_stop(program_plugin_t *obj, program_plugin_table_t *tab, uint64_t epoch, int stop_slot, uint32_t stop_gen) {
  if (!obj && !tab && stop_slot < 0) return;
  retire_t *r = malloc(sizeof(*r));
  if (!r) {
    /* no memory for the list: wait for the readers here (the control thread; a reader holds a plugin for at most program-timeout) */
    (void)rcu_writer_wait_until_safe(epoch, 0);
    obj_free(obj);
    free(tab);
    if (stop_slot >= 0) {
      bk_send_simple(PLUG_MSG_STOP, (uint32_t)stop_slot, stop_gen, 0);
      if (s_bs[stop_slot].retiring && s_bs[stop_slot].gen == stop_gen) memset(&s_bs[stop_slot], 0, sizeof(s_bs[stop_slot]));
    }
    return;
  }
  r->epoch = epoch;
  r->obj = obj;
  r->tab = tab;
  r->stop_slot = stop_slot;
  r->stop_gen = stop_gen;
  r->next = s_retire;
  s_retire = r;
}

static void retire_add(program_plugin_t *obj, program_plugin_table_t *tab, uint64_t epoch) {
  retire_add_stop(obj, tab, epoch, -1, 0);
}

/* The running plugin of slot i is replaced or its zone removed: the slot keeps its number (and the manager its process) until the STOP that
 * plug_backend_reap() sends after the readers are gone (design: "the old one is stopped after the switch") */
static void retire_slot(int i, uint64_t epoch) {
  program_plugin_t *o = s_bs[i].obj;
  uint32_t gen = s_bs[i].gen;
  memset(&s_bs[i], 0, sizeof(s_bs[i]));
  s_bs[i].gen = gen;
  s_bs[i].retiring = true;
  s_bs[i].replaces = -1;
  retire_add_stop(o, NULL, epoch, i, gen);
}

void plug_backend_reap(void) {
  for (retire_t **pp = &s_retire; *pp;) {
    retire_t *r = *pp;
    if (rcu_writer_is_safe(r->epoch)) {
      obj_free(r->obj);
      free(r->tab);
      r->obj = NULL;
      r->tab = NULL;
      if (r->stop_slot >= 0) {
        if (!bk_send_stop((uint32_t)r->stop_slot, r->stop_gen)) {      /* (owed: the next turn; the slot stays taken) */
          pp = &r->next;
          continue;
        }
        bslot_t *b = &s_bs[r->stop_slot];
        if (b->retiring && b->gen == r->stop_gen) memset(b, 0, sizeof(*b));   /* (not when the slot was taken again meanwhile) */
      }
      *pp = r->next;
      free(r);
    } else {
      pp = &r->next;
    }
  }
}

static program_plugin_table_t *table_alloc(void) {
  program_plugin_table_t *t = malloc(sizeof(*t) + (size_t)PLUG_MAX_ZONES * sizeof(t->p[0]));
  if (t) t->count = 0;
  return t;
}

/* Publish t (NULL or empty: no plugin); the table it replaces is freed after the readers.  Never fails: the table was allocated before. */
static uint64_t publish_table(program_plugin_table_t *t) {
  if (t && t->count == 0) {
    free(t);
    t = NULL;
  }
  program_plugin_table_t *old = atomic_load_explicit(&g_program_plugin_table, memory_order_acquire);
  uint64_t epoch = rcu_writer_publish(&g_program_plugin_table, t);
  retire_add(NULL, old, epoch);
  return epoch ? epoch : 1;
}

/* The published objects, with from replaced by to (to == NULL: removed; from not there: to is added).  The retire epoch; 0 = nothing
 * changed (no memory, or the table would grow past PLUG_MAX_ZONES: logged) */
static uint64_t publish_replacing(program_plugin_t *from, program_plugin_t *to) {
  program_plugin_table_t *cur = atomic_load_explicit(&g_program_plugin_table, memory_order_acquire);
  bool found = false;
  for (int i = 0; cur && i < cur->count; i++)
    if (cur->p[i] == from) found = true;
  int n = (cur ? cur->count : 0) + (!found && to ? 1 : 0) - (found && !to ? 1 : 0);
  if (n > PLUG_MAX_ZONES) {
    syslog(LOG_ERR, "[Plugin] the table of the plugins would hold more than %d; zone '%s' is not added", PLUG_MAX_ZONES, to ? to->domain : "");
    return 0;
  }
  program_plugin_table_t *t = table_alloc();
  if (!t) return 0;
  for (int i = 0; cur && i < cur->count; i++) {
    if (cur->p[i] != from) t->p[t->count++] = cur->p[i];
    else if (to) t->p[t->count++] = to;
  }
  if (!found && to) t->p[t->count++] = to;
  return publish_table(t);
}

bool plug_backend_write(const void *rec, size_t n, int wait_ms) {
  if (g_plug_req_fd < 0) return false;
  const int64_t deadline = dns_mono_ms() + wait_ms;
  for (size_t off = 0; off < n;) {
    plug_cell_t c;
    plug_cell_make(&c, rec, n, off);
    const ssize_t w = write(g_plug_req_fd, &c, sizeof(c));     /* (non-blocking: the whole cell or nothing) */
    if (w == (ssize_t)sizeof(c)) {
      off += PLUG_CELL_DATA;
      continue;
    }
    if (w < 0 && errno == EINTR) continue;
    if (w >= 0 || errno != EAGAIN) return false;
    const int64_t left = deadline - dns_mono_ms();
    if (left <= 0) {
      errno = EAGAIN;
      return false;
    }
    struct pollfd p = { .fd = g_plug_req_fd, .events = POLLOUT, .revents = 0 };
    (void)poll(&p, 1, (int)left);
  }
  return true;
}

/* A record of the control thread, waiting no longer than its turn (bk_turn_begin()) */
static bool bk_send(const plug_msg_t *m) {
  const int64_t left = s_turn.until_ms ? s_turn.until_ms - dns_mono_ms() : 0;
  return plug_backend_write(m, sizeof(*m), left > 0 ? (int)left : 0);
}

static void bk_send_simple(uint32_t type, uint32_t slot, uint32_t gen, uint32_t seq) {
  plug_msg_t m;
  plug_msg_init(&m, type, slot, gen, seq);
  if (!bk_send(&m) && g_plug_req_fd >= 0)
    syslog(LOG_ERR, "[Plugin] Cannot send a message to the manager (type %u, slot %u): %m", (unsigned)type, (unsigned)slot);
}

/* false: the pipe is full, the STOP is still to be sent (any other failure is final: there is no manager) */
static bool bk_send_stop(uint32_t slot, uint32_t gen) {
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_STOP, slot, gen, 0);
  if (bk_send(&m) || g_plug_req_fd < 0 || errno != EAGAIN) return true;
  s_turn.unsent++;
  return false;
}

void plug_backend_expect(plug_expect_t *out, size_t n) {
  for (size_t i = 0; i < n && i < PLUG_SLOTS; i++) {
    bool live = s_bs[i].gen && s_bs[i].obj && !s_bs[i].retiring;   /* (a retiring slot takes no UP / DOWN) */
    out[i].gen = live ? s_bs[i].gen : 0;
    out[i].seq = live ? s_bs[i].obj->seq : 0;
  }
  for (size_t i = PLUG_SLOTS; i < n; i++) out[i].gen = out[i].seq = 0;
}

static int find_slot(const char *view, const char *domain, bool pending) {
  for (int i = 0; i < PLUG_SLOTS; i++) {
    const bslot_t *b = &s_bs[i];
    if (b->gen && b->obj && b->pending == pending && strcasecmp(b->obj->domain, domain) == 0 && strcasecmp(b->obj->view_name, view) == 0)
      return i;
  }
  return -1;
}

/* A free slot.  When every slot is in use, a retiring one is taken: its STOP goes now (the readers of its old plugin may still be there;
 * they get SERVFAIL).  With PLUG_SLOTS = 3 x PLUG_MAX_ZONES and at most one running and one pending plugin per zone, that needs a pile of
 * retirements from reloads within one grace period. */
static int alloc_slot(void) {
  for (int i = 0; i < PLUG_SLOTS; i++)
    if (s_bs[i].gen == 0) return i;
  for (int i = 0; i < PLUG_SLOTS; i++)
    if (s_bs[i].retiring) {
      (void)bk_send_stop((uint32_t)i, s_bs[i].gen);      /* (its retire record sends it again) */
      memset(&s_bs[i], 0, sizeof(s_bs[i]));   /* (its retire record still frees the object; its late STOP names the old generation) */
      return i;
    }
  return -1;
}

/* A replacement that is no longer wanted: STOP, and its placeholder freed (no reader has seen it) */
static void cancel_pending(int p) {
  if (!bk_send_stop((uint32_t)p, s_bs[p].gen)) retire_add_stop(NULL, NULL, 0, p, s_bs[p].gen);      /* (owed; epoch 0: no reader to wait for) */
  obj_free(s_bs[p].obj);
  memset(&s_bs[p], 0, sizeof(s_bs[p]));
}

static void bk_schedule_retry(int i, const char *why) {
  bslot_t *b = &s_bs[i];
  if (b->backoff_s == 0) b->backoff_s = 1;
  b->start_sent_ms = 0;
  b->retry_at_ms = dns_mono_ms() + (int64_t)b->backoff_s * 1000;
  syslog(LOG_NOTICE, "[Plugin] zone '%s' in view '%s': %s; asking the manager again in %u s", b->obj->domain, b->obj->view_name, why,
         b->backoff_s);
  if (b->backoff_s < PLUG_BACKOFF_MAX) {
    b->backoff_s *= 2;
    if (b->backoff_s > PLUG_BACKOFF_MAX) b->backoff_s = PLUG_BACKOFF_MAX;
  }
}

/* Send (or send again: the manager takes the same generation again when it refused it) the START of slot i */
static void bk_start(int i) {
  bslot_t *b = &s_bs[i];
  const program_plugin_t *o = b->obj;
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_START, (uint32_t)i, b->gen, 0);
  snprintf(m.zone, sizeof(m.zone), "%s", o->domain);
  snprintf(m.view, sizeof(m.view), "%s", o->view_name);
  snprintf(m.fingerprint, sizeof(m.fingerprint), "%s", o->config_fingerprint);
  b->retry_at_ms = 0;
  b->answered = false;
  if (bk_send(&m)) {
    b->start_sent_ms = dns_mono_ms();
  } else if (g_plug_req_fd >= 0 && errno == EAGAIN) {
    s_turn.unsent++;            /* (said once for all of them: bk_turn_end()) */
    b->start_sent_ms = 0;
    b->retry_at_ms = dns_mono_ms() + 1000;
  } else {
    syslog(LOG_ERR, "[Plugin] zone '%s' in view '%s': cannot ask the manager to start the plugin: %m (the zone answers SERVFAIL)", o->domain,
           o->view_name);
    bk_schedule_retry(i, "the START could not be sent");
  }
}

/* A slot whose plugin has never been up (refused, unanswered, not sent): a reload asks again at once (it is not "unchanged") */
static void bk_start_again_now(int i) {
  s_bs[i].backoff_s = 1;
  bk_start(i);
}

/* only_zone NULL: every program zone of cfg (a reload).  Else only the zone (only_view, only_zone), which is a program zone of cfg with a
 * plugin to run (the caller checked): every other plugin is left as it is, in the table and in the manager (karictl reload <zone>).
 * Returns what was done to that zone (PLUG_ZR_NOT_PROGRAM for a reload of all) */
static plug_zone_result_t plug_reconfigure(const server_config_t *cfg, const char *only_view, const char *only_zone) {
  plug_zone_result_t res = PLUG_ZR_NOT_PROGRAM;
  bk_turn_begin(PLUG_TURN_MS);
  plug_backend_reap();
  /* 1. the table is allocated before anything is changed: a failure leaves everything as it was */
  program_plugin_table_t *t = table_alloc();
  if (!t) {
    syslog(LOG_ERR, "[Plugin] no memory for the table of the plugins; the program zones are left as they were");
    bk_turn_end();
    return PLUG_ZR_NOMEM;
  }
  static struct {
    const zone_config_t *z;
    const char *vn;
    char fp[PLUG_FP_MAX];
    int a;
    bool same;   /* the settings are those of the running plugin a (a restart asked for by name) */
  } want[PLUG_MAX_ZONES];
  int nwant = 0, skipped = 0, nzones = 0;
  int again[PLUG_MAX_ZONES], nagain = 0, reload[PLUG_MAX_ZONES], nreload = 0;
  bool keep[PLUG_SLOTS];
  memset(keep, 0, sizeof(keep));
  if (only_zone) {
    /* the plugins of every other zone, running or on their way, stay as they are */
    for (int i = 0; i < PLUG_SLOTS; i++) {
      const bslot_t *b = &s_bs[i];
      if (!b->gen || b->retiring || !b->obj) continue;
      if (strcasecmp(b->obj->domain, only_zone) == 0 && strcasecmp(b->obj->view_name, only_view) == 0) continue;
      keep[i] = true;
      if (!b->pending && t->count < PLUG_MAX_ZONES) t->p[t->count++] = b->obj;
    }
  }
  /* 2. what stays, and what needs a new plugin; no message yet */
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next) {
    const char *vn = v->name ? v->name : "";
    if (only_zone && strcasecmp(vn, only_view) != 0) continue;
    for (const zone_config_t *z = v->zones; z; z = z->next) {
      if (!z->type || strcasecmp(z->type, "program") != 0 || !z->domain) continue;
      if (only_zone && strcasecmp(z->domain, only_zone) != 0) continue;
      if (!cfg->allow_program_zones) {
        skipped++;
        continue;
      }
      if (!zext(z)->program_path) {
        syslog(LOG_ERR, "[Plugin] zone '%s' has type program but no 'program' path set; skipping (will SERVFAIL)", z->domain);
        continue;
      }
      if (nzones >= PLUG_MAX_ZONES || t->count >= PLUG_MAX_ZONES) {   /* (the configuration parser refuses more; in only_zone mode step 1 already filled t->count slots) */
        syslog(LOG_ERR, "[Plugin] more than %d program zones; zone '%s' answers SERVFAIL", PLUG_MAX_ZONES, z->domain);
        if (only_zone) res = PLUG_ZR_NOMEM;
        continue;
      }
      nzones++;
      char fp[PLUG_FP_MAX];
      compute_program_zone_fingerprint(z, cfg->program_zone_mode == PROGRAM_ZONE_GUARDED, fp, sizeof(fp));
      int a = find_slot(vn, z->domain, false), p = find_slot(vn, z->domain, true);
      if ((a >= 0 && keep[a]) || (p >= 0 && keep[p])) continue;   /* the same zone twice in one view (the parser refuses it) */
      const bool same_a = a >= 0 && strcmp(s_bs[a].obj->config_fingerprint, fp) == 0;
      /* A zone named by `karictl reload <zone>` whose plugin has the same settings and no RELOAD line can be made to read its data again
       * only by starting it again: a new plugin with these settings goes through the replacement path below */
      const bool restart = only_zone && same_a && s_bs[a].obj->seq != 0 && !s_bs[a].obj->reload_line;
      if (same_a && !restart) {
        /* Decision 4: unchanged settings leave the plugin alone; program-reload-line yes gets the RELOAD line.  One that has never been
         * up (refused, unanswered) is asked for again. */
        keep[a] = true;
        if (t->count < PLUG_MAX_ZONES) t->p[t->count++] = s_bs[a].obj;
        if (s_bs[a].obj->seq == 0) {
          again[nagain++] = a;
          res = PLUG_ZR_STARTING;
        } else {
          reload[nreload++] = a;
          res = PLUG_ZR_RELOAD_LINE;                /* (for a named zone: not `restart`, so it has program-reload-line yes) */
        }
        continue;                                 /* (a pending replacement is not kept: cancelled below) */
      }
      if (p >= 0 && strcmp(s_bs[p].obj->config_fingerprint, fp) == 0) {
        keep[p] = true;                           /* the replacement asked for by an earlier reload is still the right one */
        res = PLUG_ZR_PENDING;
        if (!s_bs[p].answered || s_bs[p].retry_at_ms) {
          again[nagain++] = p;
          res = PLUG_ZR_STARTING;
        }
        if (a >= 0) {
          keep[a] = true;
          if (t->count < PLUG_MAX_ZONES) t->p[t->count++] = s_bs[a].obj;
        }
        continue;
      }
      want[nwant].z = z;
      want[nwant].vn = vn;
      memcpy(want[nwant].fp, fp, sizeof(fp));
      want[nwant].a = a;
      want[nwant].same = same_a;
      nwant++;
      if (a >= 0) {
        keep[a] = true;                           /* the running plugin keeps answering until the new one is up */
        if (t->count < PLUG_MAX_ZONES) t->p[t->count++] = s_bs[a].obj;
      }
    }
  }
  if (skipped)
    syslog(LOG_ERR, "[Plugin] (program.start) %d zone(s) with type \"program\" but allow-program-zones is not yes; they answer SERVFAIL", skipped);
  /* 3. replacements no longer wanted go at once (no reader has seen them); their slots are free before new ones are taken */
  for (int i = 0; i < PLUG_SLOTS; i++)
    if (s_bs[i].gen && !s_bs[i].retiring && !keep[i] && s_bs[i].pending) cancel_pending(i);
  bool gone[PLUG_SLOTS];
  for (int i = 0; i < PLUG_SLOTS; i++) gone[i] = s_bs[i].gen && !s_bs[i].retiring && !keep[i];
  /* 4. the new plugins (and the STARTs) */
  for (int w = 0; w < nwant; w++) {
    int ns = alloc_slot();
    program_plugin_t *o = NULL;
    uint32_t gen = s_next_gen++;
    if (s_next_gen == 0) s_next_gen = 1;
    if (ns >= 0) o = obj_new(want[w].z, want[w].vn, (uint32_t)ns, gen, want[w].fp, cfg->program_zone_mode == PROGRAM_ZONE_GUARDED);
    if (!o) {
      syslog(LOG_ERR, "[Plugin] zone '%s' in view '%s': no slot or no memory for its plugin; the next reload tries again", want[w].z->domain,
             want[w].vn);
      if (only_zone) res = PLUG_ZR_NOMEM;
      continue;
    }
    if (only_zone) res = want[w].same ? PLUG_ZR_RESTARTING : want[w].a >= 0 ? PLUG_ZR_REPLACING : PLUG_ZR_STARTING;
    memset(&s_bs[ns], 0, sizeof(s_bs[ns]));
    s_bs[ns].gen = gen;
    s_bs[ns].obj = o;
    s_bs[ns].pending = want[w].a >= 0;
    s_bs[ns].replaces = want[w].a;
    s_bs[ns].backoff_s = 1;
    if (want[w].a < 0 && t->count < PLUG_MAX_ZONES) t->p[t->count++] = o;
    bk_start(ns);
  }
  /* 5. the switch; the plugins of removed zones are stopped once no reader can hold them */
  uint64_t epoch = publish_table(t);
  for (int i = 0; i < PLUG_SLOTS; i++) {
    if (!gone[i]) continue;
    syslog(LOG_INFO, "[Plugin] zone '%s' in view '%s' is gone: stopping its plugin", s_bs[i].obj->domain, s_bs[i].obj->view_name);
    retire_slot(i, epoch);
  }
  for (int k = 0; k < nagain; k++) bk_start_again_now(again[k]);
  bk_turn_end();
  for (int k = 0; k < nreload; k++) program_plugin_request_reload(s_bs[reload[k]].obj);
  return res;
}

/* 0.8 A2: what the mode of the program zones is, said once when it begins (the start, or a reload that changes it): guarded is an INFO line, free (every plugin runs
 * with the authority of the user it runs as, unconfined) a WARNING.  The control thread only (and the main thread before it runs) */
static void plug_note_mode(const server_config_t *cfg) {
  static int noted = -1;
  int count = 0;
  for (const view_config_t *v = cfg->views; v; v = v->next)
    for (const zone_config_t *z = v->zones; z; z = z->next)
      if (z->type && strcasecmp(z->type, "program") == 0) count++;
  if (count == 0 || !cfg->allow_program_zones) {
    noted = -1;
    return;
  }
  if (noted == cfg->program_zone_mode) return;
  noted = cfg->program_zone_mode;
  if (cfg->program_zone_mode == PROGRAM_ZONE_FREE)
    syslog(LOG_WARNING, "[Plugin] program-zone-mode free: %d plugin(s) run unconfined with the authority of each plugin's program-user (default options { user }: %s; they can "
           "signal the server and read what it reads); no new-privileges flag, no resource limits, descendants are not killed, replies are not checked", count,
           cfg->user ? cfg->user : "the user karidns runs as");
  else
    syslog(LOG_INFO, "[Plugin] %d program zone(s) enabled (program-zone-mode guarded)", count);
}

void plug_backend_reconfigure(const server_config_t *cfg) {
  plug_note_mode(cfg);
  (void)plug_reconfigure(cfg, NULL, NULL);
}

plug_zone_result_t plug_backend_reconfigure_zone(const server_config_t *cfg, const char *view, const char *zone) {
  if (!cfg || !view || !zone) return PLUG_ZR_NOT_PROGRAM;
  const zone_config_t *found = NULL;
  for (const view_config_t *v = cfg->views; v && !found; v = v->next) {
    if (strcasecmp(v->name ? v->name : "", view) != 0) continue;
    for (const zone_config_t *z = v->zones; z; z = z->next)
      if (z->type && strcasecmp(z->type, "program") == 0 && z->domain && strcasecmp(z->domain, zone) == 0) {
        found = z;
        break;
      }
  }
  if (!found) return PLUG_ZR_NOT_PROGRAM;
  if (!cfg->allow_program_zones || !zext(found)->program_path) return PLUG_ZR_DISABLED;
  return plug_reconfigure(cfg, view, zone);
}

void plug_backend_start(const server_config_t *cfg) {
#ifdef __FreeBSD__
  if (g_plug_ctrl_fd >= 0) {
    cap_rights_t r, w;
    cap_rights_init(&r, CAP_RECV, CAP_EVENT);
    cap_rights_init(&w, CAP_WRITE, CAP_EVENT);
    if ((cap_rights_limit(g_plug_ctrl_fd, &r) != 0 || cap_rights_limit(g_plug_req_fd, &w) != 0) && errno != ENOSYS) {
      syslog(LOG_CRIT, "[Plugin] (start.sandbox) cap_rights_limit on the plugin control socket failed: %m");
      backend_exit(EXIT_FAILURE);
    }
  }
#endif
  int count = 0;
  for (const view_config_t *v = cfg->views; v; v = v->next)
    for (const zone_config_t *z = v->zones; z; z = z->next)
      if (z->type && strcasecmp(z->type, "program") == 0) count++;
  if (count == 0) return;
  if (!cfg->allow_program_zones) {
    syslog(LOG_CRIT, "[Plugin] (program.start) %d zone(s) with type \"program\" found but allow-program-zones is not set to yes in options{}. Refusing to start.",
           count);
    fprintf(stderr, "[FATAL] type \"program\" zones require 'allow-program-zones yes;' in options{}.\n");
    backend_exit(EXIT_FAILURE); /* O-15: the Backend's threads are running */
  }
  if (g_plug_ctrl_fd < 0) syslog(LOG_ERR, "[Plugin] no channel to the manager: the program zones answer SERVFAIL");
  plug_backend_reconfigure(cfg);
}

/* A record from the manager that passed plug_check_from_manager(), with its descriptors (already limited) */
static void bk_up(const plug_msg_t *m, int *fds) {
  bslot_t *b = &s_bs[m->slot];
  program_plugin_t *o = obj_up(b->obj, m->seq, (pid_t)m->pid, fds);
  if (!o) {
    for (int i = 0; i < PLUG_UP_NFDS; i++) close(fds[i]);
    syslog(LOG_ERR, "[Plugin] zone '%s': no memory for the plugin that was started; asking the manager to start it again", b->obj->domain);
    bk_send_simple(PLUG_MSG_KILL, m->slot, m->gen, m->seq);
    return;
  }
  program_plugin_t *old = b->pending ? (b->replaces >= 0 && s_bs[b->replaces].gen ? s_bs[b->replaces].obj : NULL) : b->obj;
  uint64_t epoch = publish_replacing(old, o);
  if (epoch == 0) {
    obj_free(o);
    syslog(LOG_ERR, "[Plugin] zone '%s': no memory for the table of the plugins; asking the manager to start the plugin again", b->obj->domain);
    bk_send_simple(PLUG_MSG_KILL, m->slot, m->gen, m->seq);
    return;
  }
  if (b->pending) {
    if (old) retire_slot(b->replaces, epoch);     /* the switch is made: the old plugin is stopped after the readers */
    obj_free(b->obj);                             /* the placeholder, never published */
    b->pending = false;
    b->replaces = -1;
  } else {
    retire_add(old, NULL, epoch);
  }
  b->obj = o;
  b->answered = b->first_answered = true;
  b->start_sent_ms = b->retry_at_ms = 0;
  b->backoff_s = 1;
  atomic_fetch_add_explicit(&plug_stats(o)->starts, 1, memory_order_relaxed);
  syslog(LOG_INFO, "[Plugin] zone '%s' in view '%s': the plugin is up (pid %d, start %u)", o->domain, o->view_name, (int)o->pid,
         (unsigned)o->seq);
}

static void bk_down(const plug_msg_t *m) {
  bslot_t *b = &s_bs[m->slot];
  b->answered = b->first_answered = true;
  b->start_sent_ms = 0;
  if (m->flags & PLUG_DOWN_REFUSED) {
    /* the manager would not start it (the configuration file changed again, no memory, program-user unknown, ...): asked again with the
     * backoff, and at the next reload.  A replacement that is refused leaves the running plugin serving. */
    syslog(LOG_ERR, "[Plugin] (program.start) zone '%s' in view '%s': the manager did not start the plugin (see its log); %s", b->obj->domain,
           b->obj->view_name, b->pending ? "the running plugin keeps serving" : "the zone answers SERVFAIL");
    bk_schedule_retry((int)m->slot, "refused");
    return;
  }
  atomic_store_explicit(&plug_stats(b->obj)->last_status, m->status, memory_order_relaxed);
  if (!b->pending) {
    atomic_store_explicit(&b->obj->dead, true, memory_order_release);
    syslog(LOG_WARNING, "[Plugin] (program.ended) zone '%s' in view '%s': the plugin (pid %d) has ended; SERVFAIL until the manager has started it again",
           b->obj->domain, b->obj->view_name, (int)b->obj->pid);
  }
}

/* Rule 2: the descriptors of an UP are limited at once, before any other use: write + poll + fcntl for stdin, read + poll + fcntl for
 * stdout, pdkill for the process descriptor.  The pipes must be pipes.  false: not usable (the caller closes them). */
static bool plug_limit_up_fds(const int *fds) {
#ifdef __FreeBSD__
  struct stat st;
  cap_rights_t rw, rr, rp;
  cap_rights_init(&rw, CAP_WRITE, CAP_EVENT, CAP_FCNTL);
  cap_rights_init(&rr, CAP_READ, CAP_EVENT, CAP_FCNTL);
  cap_rights_init(&rp, CAP_PDKILL);
  /* limit_fd_rights(): a kernel without Capsicum (ENOSYS) has no rights to keep, as for every other descriptor (0.7 review: cap_rights_limit()
   * itself refused the descriptors there, and a program zone never came up); another failure is logged and refuses them */
  return fstat(fds[0], &st) == 0 && S_ISFIFO(st.st_mode) && fstat(fds[1], &st) == 0 && S_ISFIFO(st.st_mode) &&
         limit_fd_rights(fds[0], &rw, "plugin request pipe") && limit_fd_rights(fds[1], &rr, "plugin answer pipe") &&
         limit_fd_rights(fds[2], &rp, "plugin process descriptor");
#else
  struct stat st;
  return fstat(fds[0], &st) == 0 && S_ISFIFO(st.st_mode) && fstat(fds[1], &st) == 0 && S_ISFIFO(st.st_mode);
#endif
}

void plug_backend_apply(const void *buf, size_t len, int msg_flags, int *fds, int nfds) {
  static unsigned long refused;
  plug_expect_t ex[PLUG_SLOTS];
  plug_backend_expect(ex, PLUG_SLOTS);
  plug_msg_t m;
  int nkeep = nfds < 8 ? nfds : 8;
  plug_err_t e = plug_check_from_manager(buf, len, msg_flags, nfds, ex, PLUG_SLOTS, &m);
  if (e != PLUG_OK) {
    for (int i = 0; i < nkeep; i++) close(fds[i]);
    if (refused++ < 16) syslog(LOG_ERR, "[Plugin] A message from the manager was refused: %s", plug_err_text(e));
    return;
  }
  if (m.type == PLUG_MSG_UP && !plug_limit_up_fds(fds)) {
    /* a valid record with descriptors that are not what they must be: a failed start.  The manager kills it and starts it again with the
     * backoff; the slot counts as answered (the start-up does not wait for it) */
    for (int i = 0; i < PLUG_UP_NFDS; i++) close(fds[i]);
    bslot_t *b = &s_bs[m.slot];
    b->answered = b->first_answered = true;
    b->start_sent_ms = 0;
    syslog(LOG_ERR, "[Plugin] zone '%s': the descriptors of the started plugin are refused (not pipes, or cannot be limited); asking the manager "
                    "to start it again", b->obj->domain);
    bk_send_simple(PLUG_MSG_KILL, m.slot, m.gen, m.seq);
    return;
  }
  if (m.type == PLUG_MSG_UP) bk_up(&m, fds);
  else bk_down(&m);
}

void plug_backend_handle_ctrl(void) {
  if (g_plug_ctrl_fd < 0 || s_ctrl_eof) return;
  for (int k = 0; k < 4 * PLUG_SLOTS; k++) {
    unsigned char buf[sizeof(plug_msg_t) + 1];
    union {
      struct cmsghdr h;
      char c[CMSG_SPACE(sizeof(int) * 8)];
    } u;
    struct iovec iov = { buf, sizeof(buf) };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.c;
    mh.msg_controllen = sizeof(u.c);
    ssize_t n = recvmsg(g_plug_ctrl_fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0) {
      if (errno != EAGAIN && errno != EWOULDBLOCK) {
        s_ctrl_eof = true;
        syslog(LOG_ERR, "[Plugin] The plugin control socket failed (%m); the program zones are no longer restarted");
      }
      return;
    }
    /* (an empty datagram is no end of the stream on this socket: it is refused below, as any record of the wrong size) */
    int fds[8];
    int nfds = recv_take_rights(&mh, fds, 8);
    plug_backend_apply(buf, (size_t)n, mh.msg_flags, fds, nfds);
  }
}

void plug_backend_wait_startup(int ms) {
  if (g_plug_ctrl_fd < 0) return;
  int64_t deadline = dns_mono_ms() + ms;
  for (;;) {
    int waiting = 0;
    for (int i = 0; i < PLUG_SLOTS; i++)
      if (s_bs[i].gen && s_bs[i].obj && !s_bs[i].first_answered) waiting++;
    if (waiting == 0) return;
    int64_t left = deadline - dns_mono_ms();
    if (left <= 0 || s_ctrl_eof) {
      syslog(LOG_WARNING, "[Plugin] %d plugin(s) are not up after %d ms; their zones answer SERVFAIL until they are", waiting, ms);
      return;
    }
    struct pollfd p = { .fd = g_plug_ctrl_fd, .events = POLLIN, .revents = 0 };
    (void)poll(&p, 1, left > 100 ? 100 : (int)left);
    plug_backend_handle_ctrl();
    plug_backend_timer();                         /* (a START that could not be sent is tried again) */
  }
}

/* The KILL of p.  pdkill() stops the process at once where there is a process descriptor; the record tells the manager (and is the only
 * way without pdfork()).  A record that does not go (a full pipe) stays owed and plug_backend_timer() sends it again. */
static void bk_send_kill(program_plugin_t *p) {
  plug_msg_t m;
  plug_msg_init(&m, PLUG_MSG_KILL, p->slot, p->gen, p->seq);
  if (plug_backend_write(&m, sizeof(m), 0)) atomic_store_explicit(&p->kill_owed, false, memory_order_release);
}

void plug_backend_kill(program_plugin_t *p) {
#ifdef __FreeBSD__
  /* X-11: inside the sandbox kill(pid) is ECAPMODE (and a SIGTRAP with PROC_TRAPCAP); the process descriptor it came with can */
  if (p->proc_fd >= 0 && p->pid > 0) (void)pdkill(p->proc_fd, SIGKILL);
#endif
  if (p->seq == 0) return;
  atomic_store_explicit(&p->kill_owed, true, memory_order_release);
  bk_send_kill(p);
}

void plug_backend_timer(void) {
  bk_turn_begin(0);             /* (every second: it does not wait at all) */
  plug_backend_reap();
  int64_t now = dns_mono_ms();
  for (int i = 0; i < PLUG_SLOTS; i++) {
    bslot_t *b = &s_bs[i];
    if (!b->gen || !b->obj || b->retiring) continue;
    if (b->retry_at_ms && b->retry_at_ms <= now) bk_start(i);                                      /* refused, or not sent */
    else if (!b->answered && b->start_sent_ms && now - b->start_sent_ms >= PLUG_START_ANSWER_MS) bk_start(i);   /* no answer */
  }
  bk_turn_end();
  program_plugin_table_t *t = atomic_load_explicit(&g_program_plugin_table, memory_order_acquire);
  for (int i = 0; t && i < t->count; i++)
    if (atomic_load_explicit(&t->p[i]->kill_owed, memory_order_acquire)) bk_send_kill(t->p[i]);
}

void program_plugins_set_for_test(program_plugin_t *arr, int n) {
  static program_plugin_table_t *t;
  if (!t) t = malloc(sizeof(*t) + 8 * sizeof(t->p[0]));
  if (!t || n <= 0) {
    atomic_store_explicit(&g_program_plugin_table, NULL, memory_order_release);
    return;
  }
  t->count = n > 8 ? 8 : n;
  for (int i = 0; i < t->count; i++) t->p[i] = &arr[i];
  atomic_store_explicit(&g_program_plugin_table, t, memory_order_release);
}
