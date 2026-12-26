/*
 * dns_child_sup.c - see dns_child_sup.h.
 *
 * The manager has no thread of its own, but the zone-version garbage collector (dns_snapshot_rcu.c) starts some; group_start() therefore waits for them
 * (gc_snapshot_wait_idle()) before fork(), so that the child is a copy of a single-threaded process and ordinary libc calls between fork() and exec are fine.
 */
#include "dns_child_sup.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/procctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include "dns_log.h"
#include "dns_snapshot_rcu.h"
#include "dns_utils.h"

#define CHILD_FD_FIRST 3
#define CHILD_KILL_MS 100                  /* a program that was killed and is not collected yet is killed again after this */
#define CHILD_RETRY_MS 20                  /* a message for the Backend that did not fit is tried again after this */

/* procctl(PROC_NO_NEW_PRIVS_CTL) (FreeBSD 14): a build without it refuses a program that asks for it (as dns_plugin_sup.c) */
#if defined(PROC_NO_NEW_PRIVS_CTL) && defined(PROC_NO_NEW_PRIVS_ENABLE)
#define CHILD_HAVE_NO_NEW_PRIVS 1
#else
#define CHILD_HAVE_NO_NEW_PRIVS 0
#endif

static void close_fd(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

/* ---- parts that a helper needs too ---- */

bool child_dgram_pair(int p[2], int room) {
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, p) != 0) return false;
  if (setsockopt(p[0], SOL_SOCKET, SO_SNDBUF, &room, sizeof(room)) == 0 && setsockopt(p[1], SOL_SOCKET, SO_RCVBUF, &room, sizeof(room)) == 0 && shutdown(p[1], SHUT_WR) == 0) return true;
  const int e = errno;
  close(p[0]);
  close(p[1]);
  errno = e;
  return false;
}

bool child_send_fds(int sock, const void *msg, size_t len, const int *fds, int nfd) {
  struct iovec iov = { (void *)(uintptr_t)msg, len };
  union {
    struct cmsghdr h;
    char buf[CMSG_SPACE(sizeof(int) * CHILD_HAND_FDS_MAX)];
  } u;
  struct msghdr m;
  if (nfd < 0 || nfd > CHILD_HAND_FDS_MAX) {
    errno = EINVAL;
    return false;
  }
  memset(&u, 0, sizeof(u));
  memset(&m, 0, sizeof(m));
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  if (nfd > 0) {
    m.msg_control = u.buf;
    m.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)nfd);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)nfd);
    memcpy(CMSG_DATA(c), fds, sizeof(int) * (size_t)nfd);
  }
  ssize_t n;
  do {
    n = sendmsg(sock, &m, MSG_DONTWAIT | MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  return n == (ssize_t)len;
}

bool child_fd_sigio(int fd) {
  const int fl = fcntl(fd, F_GETFL, 0);
  return fl >= 0 && fcntl(fd, F_SETOWN, getpid()) == 0 && fcntl(fd, F_SETFL, fl | O_ASYNC) == 0;
}

void child_reread_ask(child_reread_t *r, uint32_t seq) {
  r->asked = seq;
  r->wanted = true;
}

bool child_reread_due(child_reread_t *r) {
  const int64_t now = dns_mono_ms();
  if (!r->wanted || (r->read_ms != 0 && now - r->read_ms < CHILD_REREAD_MS)) return false;
  r->wanted = false;
  r->loaded = r->asked;                    /* (not before: a helper that is started while a request waits gets the configuration before, which is no answer to it) */
  r->read_ms = now;
  return true;
}

int child_reread_wait_ms(const child_reread_t *r) {
  if (!r->wanted) return -1;
  const int64_t left = r->read_ms == 0 ? 0 : r->read_ms + CHILD_REREAD_MS - dns_mono_ms();
  return left > 0 ? (int)left : 0;
}

static int config_category(const char *fmt) {
  (void)fmt;
  return LOGC_CONFIG;
}

server_config_t *child_config_read(const char *path, const char *tag) {
  char *txt = read_entire_file(path, NULL, NULL);
  server_config_t *c = txt ? calloc(1, sizeof(*c)) : NULL;
  if (!c) {
    syslog(LOG_ERR, "%s Cannot read %s again: %m; what is in use stays", tag, path);
    free(txt);
    return NULL;
  }
  klog_hold_begin(config_category);
  const int rc = parse_named_conf_ext(txt, path, c);
  klog_hold_end(rc != 0);
  free(txt);
  if (rc == 0) return c;
  syslog(LOG_ERR, "%s %s does not parse; what is in use stays", tag, path);
  free_server_config_fields(c);
  free(c);
  return NULL;
}

void child_arg(child_start_t *st, const char *fmt, ...) {
  if (st->refused) return;                 /* (the first reason is the one that is logged) */
  va_list ap;
  const size_t room = sizeof(st->text) - st->used;
  va_start(ap, fmt);
  const int n = vsnprintf(st->text + st->used, room, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= room || st->argc >= CHILD_ARGS_MAX) {
    st->refused = "too many arguments";
    return;
  }
  st->arg[st->argc++] = st->text + st->used;
  st->used += (size_t)n + 1;
}

/* A unix socket on which a program with these rights (NULL: those of fd) can send: a descriptor could come back */
static bool may_send_fds(int fd, const cap_rights_t *rights) {
  struct sockaddr_storage a;
  socklen_t l = sizeof(a);
  cap_rights_t own;
  char c;
  if (rights && !cap_rights_is_set(rights, CAP_SEND)) return false;
  if (cap_rights_get(fd, &own) == 0 && !cap_rights_is_set(&own, CAP_SEND)) return false;      /* (it cannot be given more than fd has) */
  memset(&a, 0, sizeof(a));
  if (getsockname(fd, (struct sockaddr *)&a, &l) == 0) {
    int listens = 0;                       /* (a listener has nobody at its other end; the sockets it accepts are those of clients) */
    socklen_t ll = sizeof(listens);
    return a.ss_family == AF_UNIX && !(getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listens, &ll) == 0 && listens);
  }
  if (errno == ENOTSOCK) return false;
  /* limited already, and not to be asked for its name: is it a socket at all?  (the rights to map memory contain those to read and to write) */
  return !(recv(fd, &c, 0, MSG_PEEK | MSG_DONTWAIT) < 0 && errno == ENOTSOCK);
}

void child_fd(child_start_t *st, int fd, const cap_rights_t *rights) {
  if (st->refused) return;
  if (st->nfd >= CHILD_FDS_MAX) st->refused = "too many descriptors";
  else if (fd < 0 || fcntl(fd, F_GETFD) < 0) st->refused = "a descriptor for it is not open";
  else if (may_send_fds(fd, rights)) st->refused = "a unix socket for it can be sent on";
  if (st->refused) return;
  st->fd[st->nfd++] = (child_fd_t){ fd, rights };
}

/* ---- the child, between fork() and exec ---- */

static void child_fail(const child_prog_t *pr, const char *what, const char *why) __attribute__((noreturn));
static void child_fail(const child_prog_t *pr, const char *what, const char *why) {
  char msg[600];
  const int n = snprintf(msg, sizeof(msg), "<3>%s %s is not started: %s%s\n", pr->log.tag, pr->name, what, why);
  (void)!write(STDERR_FILENO, msg, snprintf_len(n, sizeof(msg)));
  _exit(127);
}

/* NULL, or what could not be set (errno) */
static const char *limits_set(const child_limits_t *l) {
  const struct { int res; child_limit_t l; const char *name; } lim[] = {
    { RLIMIT_CORE, l->core, "RLIMIT_CORE" }, { RLIMIT_NOFILE, l->nofile, "RLIMIT_NOFILE" }, { RLIMIT_NPROC, l->nproc, "RLIMIT_NPROC" },
    { RLIMIT_SBSIZE, l->sbsize, "RLIMIT_SBSIZE" },
#ifndef SANITIZER_BUILD
    { RLIMIT_AS, l->as, "RLIMIT_AS" },
#endif
  };
  for (size_t i = 0; i < sizeof(lim) / sizeof(lim[0]); i++) {
    if (!lim[i].l.set) continue;
    /* never above the hard limit of the system (it may be lower than ours: setrlimit() would refuse to raise it) */
    struct rlimit rl = { lim[i].l.v, lim[i].l.v }, cur;
    if (getrlimit(lim[i].res, &cur) == 0 && cur.rlim_max < rl.rlim_max) rl.rlim_cur = rl.rlim_max = cur.rlim_max;
    if (setrlimit(lim[i].res, &rl) != 0) return lim[i].name;
  }
#if CHILD_HAVE_NO_NEW_PRIVS
  int nnp = PROC_NO_NEW_PRIVS_ENABLE;
  if (l->no_new_privs == CHILD_NNP_ON && procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &nnp) != 0) return "PROC_NO_NEW_PRIVS_CTL";
#endif
  return NULL;
}

static void child_exec(const child_group_t *g, int i, const child_start_t *st, int log_wfd, pid_t manager) __attribute__((noreturn));
static void child_exec(const child_group_t *g, int i, const child_start_t *st, int log_wfd, pid_t manager) {
  const child_prog_t *const pr = g->prog[i];
  const int total = CHILD_FD_FIRST + st->nfd;
  /* The manager blocked the signals across the fork: the dispositions are reset first, the mask is emptied last.  An ignored disposition survives the exec: a
   * "pkill -HUP karidns" cannot end a program that has not installed its handlers yet */
  static const int ign[] = { SIGHUP, SIGUSR1, SIGUSR2, SIGPIPE };
  static const int dfl[] = { SIGTERM, SIGINT, SIGCHLD, SIGIO };
  for (size_t k = 0; k < sizeof(ign) / sizeof(ign[0]); k++) signal(ign[k], SIG_IGN);
  for (size_t k = 0; k < sizeof(dfl) / sizeof(dfl[0]); k++) signal(dfl[k], SIG_DFL);
  sigset_t empty;
  sigemptyset(&empty);
  sigprocmask(SIG_SETMASK, &empty, NULL);
  const char *tz = getenv("TZ");
  char tzbuf[PATH_MAX] = "";               /* (a TZ that does not fit is not handed on: a cut zone name would be a different zone) */
  if (tz && strlen(tz) < sizeof(tzbuf)) snprintf(tzbuf, sizeof(tzbuf), "%s", tz);
  else tz = NULL;
  /* every source is copied above the targets first, so that no target can be the source of a later copy */
  int src[CHILD_FD_FIRST + CHILD_FDS_MAX];
  const int dn = open("/dev/null", O_RDWR | O_CLOEXEC);
  int bad_fd = dn < 0 ? errno : 0;
  for (int k = 0; !bad_fd && k < total; k++) {
    src[k] = fcntl(k < 2 ? dn : k == 2 ? log_wfd : st->fd[k - CHILD_FD_FIRST].fd, F_DUPFD, total);
    if (src[k] < 0) bad_fd = errno;
  }
  for (int k = 0; !bad_fd && k < total; k++)
    if (dup2(src[k], k) < 0) bad_fd = errno;
  if (bad_fd) {
    (void)dup2(log_wfd, STDERR_FILENO);
    child_fail(pr, "a descriptor cannot be given to it: ", strerror(bad_fd));
  }
  closefrom(total);                        /* before anything else: until the change of user this is root with the manager's memory */
  cap_rights_t in, out;                    /* (/dev/null, opened for both; stdio asks what kind of file it has) */
  cap_rights_init(&in, CAP_READ, CAP_FSTAT);
  cap_rights_init(&out, CAP_WRITE, CAP_FSTAT);
  for (int k = STDIN_FILENO; k < total; k++) {
    const cap_rights_t *const r = k == STDIN_FILENO ? &in : k == STDOUT_FILENO ? &out : k == STDERR_FILENO ? st->log_rights : st->fd[k - CHILD_FD_FIRST].rights;
    if (r && cap_rights_limit(k, r) != 0 && errno != ENOSYS) child_fail(pr, "the rights of a descriptor cannot be limited: ", strerror(errno));
  }
  /* the file that is checked is the file that runs: opened and checked here (as the manager's user, before the change), executed by its descriptor afterwards */
  char err[PATH_MAX + 200];
  const int xfd = exec_file_open_checked(g->path[i], geteuid(), pr->name, "the user running karidns", err, sizeof(err));
  if (xfd < 0) child_fail(pr, "", err);
  errno = 0;
  if (pr->nice != 0 && nice(pr->nice) == -1 && errno != 0) child_fail(pr, "nice(): ", strerror(errno));     /* (-1 is a value too) */
  if (g->id[i] && !apply_run_identity_id(g->id[i], err, sizeof(err))) child_fail(pr, "", err);
  const char *const bad = limits_set(&pr->lim);
  if (bad) {
    snprintf(err, sizeof(err), "%s: %s", bad, strerror(errno));
    child_fail(pr, "a limit cannot be set: ", err);
  }
  if (chdir("/") != 0) child_fail(pr, "chdir(\"/\"): ", strerror(errno));
  clearenv();
  if (tz) setenv("TZ", tzbuf, 1);
  char mp[16];
  snprintf(mp, sizeof(mp), "%d", (int)manager);
  char *argv[CHILD_ARGS_MAX + 4];
  int ac = 0;
  argv[ac++] = (char *)(uintptr_t)pr->name;
  for (int k = 0; k < st->argc; k++) argv[ac++] = (char *)(uintptr_t)st->arg[k];
  argv[ac++] = (char *)(uintptr_t)"--manager-pid";
  argv[ac++] = mp;
  argv[ac] = NULL;
  extern char **environ;
  exec_file_exec_fd(xfd, g->path[i], argv, environ);
  snprintf(err, sizeof(err), "'%s': %s", g->path[i], strerror(errno));
  child_fail(pr, "", err);
}

/* ---- the group ---- */

static bool any_left(const child_group_t *g) {
  for (int i = 0; i < g->n; i++)
    if (g->p[i].pid > 0) return true;
  return false;
}

static void signal_left(const child_group_t *g, int sig) {
  for (int i = 0; i < g->n; i++)
    if (g->p[i].pid > 0) kill(g->p[i].pid, sig);
}

static void hand_drop(child_group_t *g) {
  while (g->hand.nfd > 0) close(g->hand.fd[--g->hand.nfd]);
  g->hand.wanted = false;
}

static void schedule_restart(child_group_t *g) {
  if (g->shutdown) return;
  g->restart_pending = true;
  g->restart_at_ms = dns_mono_ms() + (int64_t)g->backoff_s * 1000;
  syslog(LOG_NOTICE, "[Manager] Starting %s again in %u s (UDP and TCP are not affected)", g->name, g->backoff_s);
  g->backoff_s = g->backoff_s * 2 > CHILD_BACKOFF_MAX_S ? CHILD_BACKOFF_MAX_S : g->backoff_s * 2;
}

/* Every program is collected */
static void group_down(child_group_t *g) {
  const bool served = g->served;
  hand_drop(g);
  g->up = g->stopping = g->killed = g->served = false;
  if (served && dns_mono_ms() - g->started_ms >= CHILD_UPTIME_RESET_MS) g->backoff_s = 1;
  if (served && g->ops->ended) g->ops->ended(g);
  schedule_restart(g);
}

static void log_close_rest(child_group_t *g, int i) {
  child_proc_t *const p = &g->p[i];
  for (int k = 0; k < 4 && p->log_fd >= 0; k++)
    if (child_log_read(p->log_fd, &p->log_rd) != CHILD_LOG_MORE) break;
  if (p->log_fd >= 0) child_logrd_flush(&p->log_rd, dns_mono_ms(), child_log_sink, (void *)(uintptr_t)&g->prog[i]->log);
  close_fd(&p->log_fd);
}

bool child_group_check(const child_group_t *g, char *err, size_t errlen) {
  for (int i = 0; i < g->n; i++) {
    const child_prog_t *const pr = g->prog[i];
    const child_limits_t *const l = &pr->lim;
    if (!l->nproc.set || !l->nofile.set || !l->core.set || !l->as.set || (l->no_new_privs != CHILD_NNP_ON && l->no_new_privs != CHILD_NNP_OFF)) {
      snprintf(err, errlen, "%s: its limits are not written in this build", pr->name);
      return false;
    }
    if (l->no_new_privs == CHILD_NNP_ON && !CHILD_HAVE_NO_NEW_PRIVS) {
      snprintf(err, errlen, "%s: this build has no procctl(PROC_NO_NEW_PRIVS_CTL), which it needs", pr->name);
      return false;
    }
    if (geteuid() == 0 && !g->id[i] && !pr->own_drop) {
      snprintf(err, errlen, "%s: no user to run it as: it would keep the rights of root", pr->name);
      return false;
    }
    const int fd = exec_file_open_checked(g->path[i], geteuid(), pr->name, "the user running karidns", err, errlen);
    if (fd < 0) return false;
    close(fd);
  }
  return true;
}

/* The pipe of a program's messages: *r for the manager, without waiting and with SIGIO; *w for the program (nonblock: without waiting too).  false: errno */
static bool log_pipe(int *r, int *w, bool nonblock) {
  int lp[2];
  if (pipe2(lp, O_CLOEXEC) != 0) return false;
  const int fl = fcntl(lp[0], F_GETFL, 0);
  const int fw = fcntl(lp[1], F_GETFL, 0);
  if (fl >= 0 && fcntl(lp[0], F_SETFL, fl | O_NONBLOCK) == 0 && child_fd_sigio(lp[0]) && (!nonblock || (fw >= 0 && fcntl(lp[1], F_SETFL, fw | O_NONBLOCK) == 0))) {
    *r = lp[0];
    *w = lp[1];
    return true;
  }
  const int e = errno;
  close(lp[0]);
  close(lp[1]);
  errno = e;
  return false;
}

#ifdef KARIDNS_UNIT_TEST
int g_child_test_fork_fail;                /* the n-th fork() from now fails (0: none) */
#endif
static pid_t fork_child(void) {
#ifdef KARIDNS_UNIT_TEST
  if (g_child_test_fork_fail > 0 && --g_child_test_fork_fail == 0) {
    errno = EAGAIN;
    return -1;
  }
#endif
  return fork();
}

/* The first line of severity LOG_ERR or worse in text: what it says */
static void first_error(char *text, char *said, size_t len) {
  for (char *l = strtok(text, "\n"); l; l = strtok(NULL, "\n")) {
    if (l[0] != '<' || l[1] < '0' || l[1] > '3' || l[2] != '>') continue;
    l += 3;
    if (*l == '[' && strstr(l, "] ")) l = strstr(l, "] ") + 2;
    if (*l == '(' && strstr(l, ") ")) l = strstr(l, ") ") + 2;
    snprintf(said, len, "%s", l);
    return;
  }
}

int child_group_once(child_group_t *g, const child_start_t *st, int ms, char *said, size_t len) {
  char text[4096];
  size_t n = 0;
  int lp[2], status = 0;
  snprintf(said, len, "it said nothing");
  if (st->refused || pipe2(lp, O_CLOEXEC) != 0) {
    snprintf(said, len, "%s", st->refused ? st->refused : strerror(errno));
    return -1;
  }
  gc_snapshot_wait_idle();
  sigset_t block, orig;
  sigfillset(&block);
  sigprocmask(SIG_BLOCK, &block, &orig);
  const pid_t manager = getpid(), pid = fork_child();
  if (pid == 0) child_exec(g, 0, st, lp[1], manager);
  const int e = errno;
  sigprocmask(SIG_SETMASK, &orig, NULL);
  close(lp[1]);
  if (pid < 0) {
    close(lp[0]);
    snprintf(said, len, "fork: %s", strerror(e));
    return -1;
  }
  /* until it has closed its end: it is over then, or nearly */
  const int64_t end = dns_mono_ms() + ms;
  bool late = false;
  for (;;) {
    struct pollfd p = { .fd = lp[0], .events = POLLIN };
    const int64_t left = end - dns_mono_ms();
    late = left <= 0;
    const int r = late ? 0 : poll(&p, 1, (int)left);
    if (late || (r < 0 && errno != EINTR)) break;
    if (r <= 0) continue;
    char more[512];
    const ssize_t k = read(lp[0], more, sizeof(more));
    if (k == 0 || (k < 0 && errno != EINTR)) break;
    if (k < 0) continue;
    const size_t fits = sizeof(text) - 1 - n < (size_t)k ? sizeof(text) - 1 - n : (size_t)k;      /* (what is more is not looked at) */
    memcpy(text + n, more, fits);
    n += fits;
  }
  text[n] = '\0';
  close(lp[0]);
  static const struct timespec nap = { 0, 2000000 };
  pid_t w = 0;
  while (!late && (w = waitpid(pid, &status, WNOHANG)) == 0) {      /* (it can close its messages and stay) */
    nanosleep(&nap, NULL);
    late = dns_mono_ms() >= end;
  }
  if (w == 0) {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
  }
  first_error(text, said, len);
  if (late) snprintf(said, len, "it did not end within %d s", ms / 1000);
  else if (WIFSIGNALED(status)) snprintf(said, len, "it was killed by signal %d (%s)", WTERMSIG(status), strsignal(WTERMSIG(status)));
  return !late && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void group_start(child_group_t *g) {
  static child_start_t st[CHILD_PAIR_MAX];
  char err[PATH_MAX + 400] = "";
  int wfd[CHILD_PAIR_MAX] = { -1, -1 };
  g->restart_pending = false;
  g->no_start = true;
  memset(st, 0, sizeof(st));
  if (!child_group_check(g, err, sizeof(err)) || !g->ops->prepare(g, st, err, sizeof(err))) {
    syslog(LOG_ERR, "[Manager] (%s) %s is not started: %s", g->codes.unusable, g->name, err);
    schedule_restart(g);
    return;
  }
  bool ok = true;
  for (int i = 0; ok && i < g->n; i++) {
    if (st[i].refused) snprintf(err, sizeof(err), "%s: %s", g->prog[i]->name, st[i].refused);
    else if (!log_pipe(&g->p[i].log_fd, &wfd[i], g->prog[i]->log_nonblock)) snprintf(err, sizeof(err), "no pipe for its messages: %s", strerror(errno));
    ok = err[0] == '\0';
  }
  /* fork from a single thread, with every signal held until the child has reset their handlers: the manager's only set a flag, so a SIGTERM that comes before the reset would be lost */
  if (ok) gc_snapshot_wait_idle();
  sigset_t block, orig;
  sigfillset(&block);
  sigprocmask(SIG_BLOCK, &block, &orig);
  const pid_t manager = getpid();
  for (int i = 0; ok && i < g->n; i++) {
    const pid_t pid = fork_child();
    if (pid == 0) child_exec(g, i, &st[i], wfd[i], manager);
    if (pid > 0) {
      g->p[i].pid = pid;
      child_logrd_init(&g->p[i].log_rd, &g->prog[i]->log);
      continue;
    }
    ok = false;
    snprintf(err, sizeof(err), "fork: %s", strerror(errno));
  }
  sigprocmask(SIG_SETMASK, &orig, NULL);
  for (int i = 0; i < g->n; i++) {
    close_fd(&wfd[i]);
    if (g->p[i].pid == 0) close_fd(&g->p[i].log_fd);
  }
  g->started_ms = dns_mono_ms();
  g->up = any_left(g);
  g->stopping = g->killed = false;
  g->served = ok;
  g->no_start = !ok;
  if (ok) {
    g->starts++;
    for (int i = 0; i < g->n; i++) syslog(LOG_INFO, "[Manager] %s started (pid %d%s)", g->path[i], (int)g->p[i].pid, g->starts > 1 ? ", restart" : "");
  }
  if (g->ops->started) g->ops->started(g, ok);
  if (ok) return;
  syslog(LOG_ERR, "[Manager] (%s) %s is not started: %s", g->codes.unusable, g->name, err);
  if (g->up) child_group_kill(g, NULL);    /* the first of two: its end leads to the next start */
  else schedule_restart(g);
}

static void group_stop(child_group_t *g, int sig, const char *why) {
  if (!g->up || g->killed) return;
  if (why) syslog(LOG_ERR, "[Manager] (%s) %s is stopped: %s", g->codes.stopped, g->name, why);
  if (sig == SIGKILL) g->killed = true;
  else if (g->stopping) return;
  else g->kill_at_ms = dns_mono_ms() + g->stop_ms;
  g->stopping = true;
  hand_drop(g);
  signal_left(g, sig);
}

void child_group_stop(child_group_t *g, const char *why) { group_stop(g, SIGTERM, why); }
void child_group_kill(child_group_t *g, const char *why) { group_stop(g, SIGKILL, why); }
bool child_group_running(const child_group_t *g) { return g->up && g->served && !g->stopping; }

/* true: the message is out */
static bool hand_try(child_group_t *g) {
  if (child_send_fds(g->hand.sock, g->hand.msg, g->hand.len, g->hand.fd, g->hand.nfd)) {
    hand_drop(g);
    return true;
  }
  const bool full = errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS;
  if (full && dns_mono_ms() < g->hand.until_ms) return false;
  char why[200];
  snprintf(why, sizeof(why), "its part cannot be handed to the Backend: %s", full ? "the Backend does not read" : strerror(errno));
  child_group_kill(g, why);
  return false;
}

bool child_group_hand(child_group_t *g, int sock, const void *msg, size_t len, const int *fds, int nfd) {
  if (!child_group_running(g)) {
    for (int i = 0; i < nfd; i++) close(fds[i]);
    return false;
  }
  if (g->hand.wanted || len > sizeof(g->hand.msg) || nfd < 0 || nfd > CHILD_HAND_FDS_MAX) {      /* (a mistake of the helper) */
    for (int i = 0; i < nfd; i++) close(fds[i]);
    child_group_kill(g, "the message for the Backend is not one that can be sent");
    return false;
  }
  g->hand.wanted = true;
  g->hand.sock = sock;
  g->hand.len = len;
  memcpy(g->hand.msg, msg, len);
  g->hand.nfd = nfd;
  if (nfd > 0) memcpy(g->hand.fd, fds, sizeof(int) * (size_t)nfd);
  g->hand.until_ms = dns_mono_ms() + CHILD_HAND_MS;
  return hand_try(g) || g->hand.wanted;
}

static void exit_line(const child_group_t *g, int i, pid_t pid, int status) {
  const child_prog_t *const pr = g->prog[i];
  char how[300];
  if (WIFSIGNALED(status)) {
    snprintf(how, sizeof(how), "killed by signal %d (%s)", WTERMSIG(status), strsignal(WTERMSIG(status)));
  } else {
    const char *const text = pr->exit_text ? pr->exit_text(WEXITSTATUS(status)) : NULL;
    snprintf(how, sizeof(how), "exited (status=%d%s%s)", WEXITSTATUS(status), text ? ": " : "", text ? text : "");
  }
  if (g->stopping) syslog(LOG_NOTICE, "[Manager] %s (pid %d) %s", pr->name, (int)pid, how);       /* (it was told to end) */
  else syslog(LOG_ERR, "[Manager] (%s) %s (pid %d) %s", g->codes.stopped, pr->name, (int)pid, how);
}

static bool group_tick(child_group_t *g) {
  bool more = false;
  if (g->hand.wanted) (void)hand_try(g);
  if (g->stopping && !g->killed && dns_mono_ms() >= g->kill_at_ms) child_group_kill(g, "it did not end when it was asked to");
  else if (g->killed) signal_left(g, SIGKILL);      /* until it is collected: one alone does not always end a process that is closing its descriptors */
  if (g->ops->tick) g->ops->tick(g);
  if (g->restart_pending && dns_mono_ms() >= g->restart_at_ms) group_start(g);
  for (int i = 0; i < g->n; i++) {
    child_proc_t *const p = &g->p[i];
    if (p->log_fd < 0) continue;
    const child_log_read_t r = child_log_read(p->log_fd, &p->log_rd);
    if (r == CHILD_LOG_MORE) more = true;
    else if (r != CHILD_LOG_EMPTY) close_fd(&p->log_fd);     /* (it closed its stderr; nothing of it is logged any more) */
  }
  return more;
}

static void sooner(int64_t *t, int64_t v) {
  if (v < 0) v = 0;
  if (*t < 0 || v < *t) *t = v;
}

static int group_wait_ms(const child_group_t *g) {
  const int64_t now = dns_mono_ms();
  int64_t t = -1;
  if (g->hand.wanted) sooner(&t, CHILD_RETRY_MS);
  if (g->stopping && !g->killed) sooner(&t, g->kill_at_ms - now);
  if (g->killed) sooner(&t, CHILD_KILL_MS);
  if (g->restart_pending) sooner(&t, g->restart_at_ms - now);
  for (int i = 0; i < g->n; i++)
    if (g->p[i].log_fd >= 0) sooner(&t, 1000);                /* (the backstop for a SIGIO that did not come, and child_logrd_tick()) */
  const int own = g->ops->wait_ms ? g->ops->wait_ms(g) : -1;
  if (own >= 0) sooner(&t, own);
  return (int)t;
}

/* ---- every registered group ---- */

static child_group_t *g_group[CHILD_GROUPS_MAX];
static int g_ngroup;
#define EACH_GROUP(g) for (int k_ = 0; k_ < g_ngroup; k_++) for (child_group_t *g = g_group[k_]; g && g->enabled; g = NULL)

bool child_sup_register(child_group_t *g) {
  if (g_ngroup >= CHILD_GROUPS_MAX || !g->name || !g->codes.stopped || !g->codes.unusable || !g->ops || !g->ops->prepare || g->n < 1 || g->n > CHILD_PAIR_MAX) return false;
  for (int i = 0; i < g->n; i++) {
    if (!g->prog[i] || !g->prog[i]->name || !g->prog[i]->log.tag || !g->prog[i]->log.who) return false;
    g->p[i].pid = 0;
    g->p[i].log_fd = -1;
  }
  g->backoff_s = 1;
  g_group[g_ngroup++] = g;
  return true;
}

bool child_sup_init_all(const child_env_t *env, char *err, size_t errlen) {
  for (int k = 0; k < g_ngroup; k++)       /* (it is this call that enables a group) */
    if (g_group[k]->ops->init && !g_group[k]->ops->init(g_group[k], env, err, errlen)) return false;
  return true;
}

bool child_sup_open_all(char *err, size_t errlen) {
  EACH_GROUP(g)
    if (g->ops->open && !g->ops->open(g, err, errlen)) return false;
  return true;
}

void child_sup_after_fork_manager(void) {
  EACH_GROUP(g)
    if (g->ops->after_fork_manager) g->ops->after_fork_manager(g);
}

void child_sup_close_in_child(child_role_t role) {
  EACH_GROUP(g) {
    if (g->ops->close_in_child) g->ops->close_in_child(g, role);
    hand_drop(g);
    for (int i = 0; i < g->n; i++) close_fd(&g->p[i].log_fd);
  }
  g_ngroup = 0;                            /* (their programs are no children of this process) */
}

void child_sup_start_all(void) { EACH_GROUP(g) group_start(g); }

bool child_sup_exited(pid_t pid, int status) {
  EACH_GROUP(g)
    for (int i = 0; i < g->n; i++) {
      if (pid <= 0 || g->p[i].pid != pid) continue;
      log_close_rest(g, i);                /* the rest of its messages first */
      exit_line(g, i, pid, status);
      g->p[i].status = status;
      g->p[i].pid = 0;
      if (!any_left(g)) group_down(g);
      else child_group_stop(g, NULL);      /* neither is ever left with a new partner */
      return true;
    }
  return false;
}

bool child_sup_tick_all(void) {
  bool more = false;
  EACH_GROUP(g)
    if (group_tick(g)) more = true;
  return more;
}

int child_sup_wait_ms(void) {
  int64_t t = -1;
  EACH_GROUP(g) {
    const int v = group_wait_ms(g);
    if (v >= 0) sooner(&t, v);
  }
  return (int)t;
}

void child_sup_signal_all(int sig) {
  EACH_GROUP(g) {
    g->shutdown = true;
    g->restart_pending = false;
    if (sig == SIGKILL)
      for (int i = 0; i < g->n; i++)
        if (g->p[i].pid > 0 && !g->killed) syslog(LOG_WARNING, "[Manager] %s (pid %d) did not stop; killing it", g->prog[i]->name, (int)g->p[i].pid);
    if (sig == SIGKILL) g->killed = true;
    signal_left(g, sig);
  }
}

bool child_sup_collected(pid_t pid) {
  EACH_GROUP(g)
    for (int i = 0; i < g->n; i++) {
      if (pid <= 0 || g->p[i].pid != pid) continue;
      log_close_rest(g, i);
      g->p[i].pid = 0;
      if (!any_left(g)) group_down(g);
      return true;
    }
  return false;
}

bool child_sup_all_gone(void) {
  EACH_GROUP(g)
    if (any_left(g)) return false;
  return true;
}
