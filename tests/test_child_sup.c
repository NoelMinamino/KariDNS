/*
 * test_child_sup.c - the helper programs of the manager (dns_child_sup.c, dns_parent_watch.h).
 *
 * The program that is started is this binary again, `test_child_sup --child MODE ...`: it reports what it was given, ends, hangs, ignores SIGTERM, floods its messages, tries to
 * fork.  The test is the manager; where the manager has to die it is a process of its own.  The hooks in main() of karidns are tests/run_child_sup_test.sh.
 *
 *   ./test_child_sup [NAME]      every part, or the one of that name
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dns_child_sup.h"
#include "dns_diag.h"
#include "dns_log.h"
#include "dns_parent_watch.h"
#include "dns_priv_sandbox.h"
#include "dns_utils.h"
#include "linger_sock.h"

extern char **environ;

/* what dns_priv_sandbox.c takes from the server: not used here */
char g_startup_cwd[PATH_MAX];
int g_cwd_fd = -1;
_Atomic int g_dnstap_sock = -1;
static int g_waits;
void gc_snapshot_wait_idle(void) { g_waits++; }
extern int g_child_test_fork_fail;         /* dns_child_sup.c: the n-th fork() from now fails */

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static int64_t ms_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ==== the program ==== */

static void kid_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void kid_say(const char *fmt, ...) {
  char b[700];
  va_list ap;
  va_start(ap, fmt);
  const int n = vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  (void)!write(2, b, (size_t)n < sizeof(b) ? (size_t)n : sizeof(b) - 1);
}

static bool limit_is(int res, rlim_t v) {
  struct rlimit rl;
  return getrlimit(res, &rl) == 0 && rl.rlim_cur == v && rl.rlim_max == v;
}

/* What a taken-over program would try first.  Every way must be refused, and with the limit, not by accident */
static int kid_fork(bool cap) {
  int pd = -1, made = 0;
  char how[200] = "";
  if (cap && cap_enter() != 0) kid_say("<3>[KID] cap_enter failed\n");
  for (int i = 0; i < 3; i++) {
    errno = 0;
    const pid_t p = i == 0 ? fork() : i == 1 ? pdfork(&pd, 0) : rfork(RFPROC | RFFDG);
    if (p == 0) _exit(0);
    if (p > 0) made++;
    snprintf(how + strlen(how), sizeof(how) - strlen(how), " %d", p > 0 ? 0 : errno);
  }
  kid_say("<6>[KID] forks made %d errno%s eagain %d\n", made, how, EAGAIN);
  return made ? 9 : 0;
}

static void kid_report(int argc, char **argv) {
  char b[600] = "", cwd[200] = "?";
  for (int i = 0; i < argc; i++) snprintf(b + strlen(b), sizeof(b) - strlen(b), " %s", argv[i]);
  kid_say("<6>[KID] argv%s\n", b);
  b[0] = '\0';
  for (char **e = environ; *e; e++)
    if (strncmp(*e, "__LLVM_PROFILE", 14) != 0) snprintf(b + strlen(b), sizeof(b) - strlen(b), " %s", *e);      /* (a coverage build sets it itself, in this process) */
  kid_say("<6>[KID] env%s\n", b);
  if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), "? %d", errno);
  kid_say("<6>[KID] cwd %s.\n", cwd);
  b[0] = '\0';
  for (int fd = 0; fd < 200; fd++)
    if (fcntl(fd, F_GETFD) >= 0 || errno != EBADF) snprintf(b + strlen(b), sizeof(b) - strlen(b), " %d", fd);
  kid_say("<6>[KID] fds%s\n", b);
  struct stat a, n;
  kid_say("<6>[KID] null %d\n", stat("/dev/null", &n) == 0 && fstat(0, &a) == 0 && a.st_rdev == n.st_rdev && fstat(1, &a) == 0 && a.st_rdev == n.st_rdev);
  const bool reads = read(0, cwd, 1) == 0 && read(1, cwd, 1) == -1 && errno == ENOTCAPABLE, writes = write(1, "x", 1) == 1 && write(0, "x", 1) == -1 && errno == ENOTCAPABLE;
  kid_say("<6>[KID] std %d %d\n", reads, writes);
  /* (the kernel makes RLIMIT_NPROC 0 a 1: the process itself; fork() is refused all the same, test_fork()) */
  kid_say("<6>[KID] limits %d %d %d", limit_is(RLIMIT_NPROC, 0) || limit_is(RLIMIT_NPROC, 1), limit_is(RLIMIT_NOFILE, 77), limit_is(RLIMIT_CORE, 0));
#ifdef SANITIZER_BUILD
  kid_say(" 1\n");
#else
  kid_say(" %d\n", limit_is(RLIMIT_AS, 300u << 20));
#endif
  struct rlimit sb = { 0, 0 };
  getrlimit(RLIMIT_SBSIZE, &sb);
  kid_say("<6>[KID] sbsize %lld.\n", (long long)sb.rlim_cur);
  int nnp = 0;
  (void)procctl(P_PID, 0, PROC_NO_NEW_PRIVS_STATUS, &nnp);
  gid_t gr[8];
  kid_say("<6>[KID] user %d %d nice %d nnp %d groups %d root %d\n", (int)getuid(), (int)geteuid(), getpriority(PRIO_PROCESS, 0), nnp == PROC_NO_NEW_PRIVS_ENABLE, getgroups(8, gr), setuid(0) == 0);
  sigset_t m;
  sigprocmask(SIG_BLOCK, NULL, &m);
  int blocked = 0;
  for (int s = 1; s < 32; s++) blocked += sigismember(&m, s) == 1;
  struct sigaction hup, term;
  sigaction(SIGHUP, NULL, &hup);
  sigaction(SIGTERM, NULL, &term);
  kid_say("<6>[KID] signals %d %d %d\n", blocked, hup.sa_handler == SIG_IGN, term.sa_handler == SIG_DFL);
  char c;
  const ssize_t r = write(3, "x", 1);
  const int we = errno;
  kid_say("<6>[KID] rights %d %d %d\n", (int)r, we == ENOTCAPABLE, (int)read(3, &c, 1));
  kid_say("<6>[KID] rights of 2 %d\n", fstat(2, &a) != 0 && errno == ENOTCAPABLE);
  struct rlimit nf = { 0, 0 };
  getrlimit(RLIMIT_NOFILE, &nf);
  kid_say("<6>[KID] nofile %lld %lld.\n", (long long)nf.rlim_cur, (long long)nf.rlim_max);
}

/* A program that sends descriptors (linger_sock.h) to whoever reads what it can write to */
static int kid_linger(int port, int seconds) {
  const bool a = linger_send(3, linger_sock(seconds, port)), b = linger_send(2, linger_sock(seconds, port));
  kid_say("<6>[KID] descriptors sent %d %d\n", a, b);
  return 0;
}

/* until SIGTERM, or the end of the manager */
static int kid_run(pid_t manager) {
  const int kq = kqueue();
  struct kevent ev;
  EV_SET(&ev, SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  if (kq < 0 || kevent(kq, &ev, 1, NULL, 0, NULL) != 0) return 8;
  signal(SIGTERM, SIG_IGN);
  if (!dns_parent_watch(kq, manager, NULL)) return 7;
  kid_say("<6>[KID] up\n");
  while (kevent(kq, NULL, 0, &ev, 1, NULL) != 1) {
  }
  return ev.filter == EVFILT_SIGNAL ? 0 : 7;
}

static int kid_main(int argc, char **argv) {
  const char *const mode = argv[2];
  const pid_t manager = argc > 4 && strcmp(argv[argc - 2], "--manager-pid") == 0 ? atoi(argv[argc - 1]) : 0;
  if (strcmp(mode, "run") == 0) return kid_run(manager);
  if (strcmp(mode, "exit") == 0) return atoi(argv[3]);
  if (strcmp(mode, "reason") == 0) {
    kid_say("<6>[KID] a note\n<4>[KID] (kid.warns) a warning\n<3>[KID] (kid.code) the reason: (one) [two] 3\n<2>[KID] and more\n");
    return 5;
  }
  if (strcmp(mode, "abort") == 0) {
    kid_say("<3>[KID] not this\n");
    abort();
  }
  if (strcmp(mode, "report") == 0) kid_report(argc, argv);
  if (strcmp(mode, "holds") == 0) {        /* it has sockets whose close() waits, and no ear for SIGTERM: what a program does that does not want to be replaced */
    char *sec = NULL;
    const int port = (int)strtol(argv[3], &sec, 10);
    (void)linger_sock(atoi(sec + 1), port);
    (void)linger_sock(atoi(sec + 1), port);
    signal(SIGTERM, SIG_IGN);
    kid_say("<6>[KID] up\n");
    for (;;) pause();
  }
  if (strcmp(mode, "fill") == 0) {         /* writes until nothing fits any more: stops there, or goes on when it may not wait */
    static char line[512];
    snprintf(line, sizeof(line), "<6>[KID] x\n");
    memset(line + 12, '.', sizeof(line) - 13);
    line[sizeof(line) - 1] = '\n';
    int n = 0;
    while (n < 100000 && write(2, line, sizeof(line)) == (ssize_t)sizeof(line)) n++;
    return n < 100000 && errno == EAGAIN ? 5 : 6;
  }
  if (strcmp(mode, "linger") == 0) {
    char *sec = NULL;
    const int port = (int)strtol(argv[3], &sec, 10);
    return kid_linger(port, atoi(sec + 1));
  }
  if (strcmp(mode, "which") == 0) {
    char a = '?', b = '?';
    (void)!pread(3, &a, 1, 0);
    (void)!pread(4, &b, 1, 0);
    kid_say("<6>[KID] which %c %c\n", a, b);
  }
  if (strcmp(mode, "fork") == 0) return kid_fork(false);
  if (strcmp(mode, "capfork") == 0) return kid_fork(true);
  if (strcmp(mode, "deaf") == 0) {         /* hangs, and has no ear for SIGTERM */
    signal(SIGTERM, SIG_IGN);
    kid_say("<6>[KID] up\n");
    while (getppid() == manager) usleep(20000);
  }
  if (strcmp(mode, "closed") == 0) {       /* closes its messages and goes on */
    close(2);
    return kid_run(manager);
  }
  if (strcmp(mode, "flood") == 0) {
    static char big[20000];
    signal(SIGTERM, SIG_DFL);
    for (size_t i = 0; i < sizeof(big); i++) big[i] = i % 10 == 9 ? '\n' : "<2>noise"[i % 10 < 8 ? i % 10 : 7];
    while (write(2, big, sizeof(big)) > 0) {
    }
  }
  return 0;
}

/* ==== the manager ==== */

static char g_self[PATH_MAX], g_dir[200];
static volatile sig_atomic_t g_term;
static void on_term(int sig) { g_term = sig; }          /* the manager's handler only sets a flag, too: in a child that still has it a SIGTERM is lost */

/* what was logged */
static struct { int cat, prio; char text[300]; } g_line[600];
static int g_lines;
static void hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
  char msg[KLOG_MSG_MAX];
  klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
  if (getenv("TEST_CHILD_SUP_LOG")) printf("    %d.%d %s\n", cat, prio, msg);
  if (g_lines < 600) {
    g_line[g_lines].cat = cat;
    g_line[g_lines].prio = prio;
    snprintf(g_line[g_lines].text, sizeof(g_line[0].text), "%s", msg);
  }
  g_lines++;
}
static int logged(const char *what) {      /* the number of lines that hold it */
  int n = 0;
  for (int i = 0; i < g_lines && i < 600; i++) n += strstr(g_line[i].text, what) != NULL;
  return n;
}
static int prio_of(const char *what) {
  for (int i = 0; i < g_lines && i < 600; i++)
    if (strstr(g_line[i].text, what)) return g_line[i].prio;
  return -1;
}
static void show_log(void) {
  for (int i = g_lines > 12 ? (g_lines < 600 ? g_lines : 600) - 12 : 0; i < g_lines && i < 600; i++) printf("    | %s\n", g_line[i].text);
}

static const char *code_text(int code) { return code == 78 ? "the self-test failed" : NULL; }

/* the group of the tests: program i runs mode[i] */
typedef struct {
  child_group_t g;
  child_prog_t prog[2];
  run_identity_t id;
  const char *mode[2];
  int with_fd[2];                          /* one more descriptor for the program, -1: none */
  const cap_rights_t *with_rights, *log_rights;
  bool raw;                                /* with_fd without the checks of child_fd(): what a helper must not do */
  bool shut_early;                         /* with_fd is closed again before the fork */
  int crossed[2];                          /* two more, 0: none */
  int prepared, started_ok, started_bad, ended, ticks;
  int code;                                /* of program 0, as ended() sees it */
  bool no_prepare, too_long, too_many;
  int tick_wait;
  void (*in_started)(void *);
} rig_t;

static bool rig_init(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  rig_t *const r = g->ctx;
  if (env && !env->config_path) {
    snprintf(err, errlen, "refused by the test");
    return false;
  }
  (void)r;
  for (int i = 0; i < g->n; i++) snprintf(g->path[i], sizeof(g->path[i]), "%s", g_self);
  g->enabled = true;
  return true;
}

static bool rig_prepare(child_group_t *g, child_start_t *st, char *err, size_t errlen) {
  rig_t *const r = g->ctx;
  r->prepared++;
  if (r->no_prepare) {
    snprintf(err, errlen, "nothing today");
    return false;
  }
  for (int i = 0; i < g->n; i++) {
    char mode[60], *sp;
    snprintf(mode, sizeof(mode), "%s", r->mode[i]);
    if ((sp = strchr(mode, ' '))) *sp++ = '\0';
    child_arg(&st[i], "--child");
    child_arg(&st[i], "%s", mode);
    if (sp) child_arg(&st[i], "%s", sp);
    st[i].log_rights = r->log_rights;
    if (r->with_fd[i] >= 0 && r->raw) st[i].fd[st[i].nfd++] = (child_fd_t){ r->with_fd[i], r->with_rights };
    else if (r->with_fd[i] >= 0) child_fd(&st[i], r->with_fd[i], r->with_rights);
    if (r->shut_early) close(r->with_fd[i]);
    for (int k = 0; k < 2; k++)
      if (r->crossed[k] > 0) child_fd(&st[i], r->crossed[k], NULL);
    if (r->too_long) child_arg(&st[i], "%0*d", CHILD_ARG_TEXT, 1);
    for (int k = 0; r->too_many && k <= CHILD_FDS_MAX; k++) child_fd(&st[i], 0, NULL);
  }
  return true;
}

static void rig_started(child_group_t *g, bool ok) {
  rig_t *const r = g->ctx;
  if (ok) r->started_ok++;
  else r->started_bad++;
  if (ok && r->in_started) r->in_started(r);
}
static void rig_ended(child_group_t *g) {
  rig_t *const r = g->ctx;
  r->ended++;
  r->code = WIFEXITED(g->p[0].status) ? WEXITSTATUS(g->p[0].status) : -1;
}
static void rig_tick(child_group_t *g) { ((rig_t *)g->ctx)->ticks++; }
static int rig_wait(const child_group_t *g) { return ((const rig_t *)g->ctx)->tick_wait; }

static const child_ops_t k_ops = { .init = rig_init, .prepare = rig_prepare, .started = rig_started, .ended = rig_ended, .tick = rig_tick, .wait_ms = rig_wait };

static void rig_make(rig_t *r, const char *a, const char *b) {
  static const child_prog_t base = {
    .name = "kid", .log = { "[KID]", "the kid", LOGC_NETWORK, LOG_ERR },
    .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(77), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(300u << 20), .no_new_privs = CHILD_NNP_ON }, .nice = 0, .exit_text = code_text,
  };
  memset(r, 0, sizeof(*r));
  r->prog[0] = r->prog[1] = base;
  r->prog[1].name = "kid-b";
  r->mode[0] = a;
  r->mode[1] = b;
  r->with_fd[0] = r->with_fd[1] = r->tick_wait = -1;
  r->g.name = b ? "kid and kid-b" : "kid";
  r->g.codes = (child_codes_t){ .stopped = "kid.stopped", .unusable = "kid.unusable" };
  r->g.ops = &k_ops;
  r->g.n = b ? 2 : 1;
  r->g.prog[0] = &r->prog[0];
  r->g.prog[1] = &r->prog[1];
  r->g.stop_ms = 500;
  r->g.ctx = r;
  char err[300];
  /* (root: the limit on processes is not in force for it, and no helper keeps it) */
  if (geteuid() == 0 && !resolve_run_identity("nobody", NULL, &r->id, err, sizeof(err))) abort();
  r->g.id[0] = r->g.id[1] = geteuid() == 0 ? &r->id : NULL;
}

static void rig_go(rig_t *r) {
  char err[400] = "";
  static const child_env_t env = { .config_path = "x" };
  child_sup_close_in_child(CHILD_ROLE_BACKEND);       /* (an empty list) */
  g_lines = 0;
  CHECK(child_sup_register(&r->g) && child_sup_init_all(&env, err, sizeof(err)) && child_sup_open_all(err, sizeof(err)));
  child_sup_after_fork_manager();
  child_sup_start_all();
}

/* the manager's loop until cond, at most ms */
static void kid_kill(pid_t p) {         /* (0 would be this process and all of its group) */
  CHECK(p > 0);
  if (p > 0) kill(p, SIGKILL);
}
static int64_t g_turn_ms;                 /* the longest turn */
static void turn(void) {
  int st;
  pid_t w;
  const int64_t t0 = ms_now();
  while ((w = waitpid(-1, &st, WNOHANG)) > 0)
    if (!child_sup_exited(w, st)) printf("  a child that is of no group: %d\n", (int)w);
  child_sup_tick_all();
  if (ms_now() - t0 > g_turn_ms) g_turn_ms = ms_now() - t0;
}
#define UNTIL(cond, ms) ({ const int64_t end_ = ms_now() + (ms); bool ok_; while (!(ok_ = (cond)) && ms_now() < end_) { turn(); usleep(1000); } ok_; })
#define NOW(r) ((r)->g.restart_at_ms = 0)              /* the wait before the next start is over */

static void rig_stop(rig_t *r) {
  child_sup_signal_all(SIGKILL);
  int st;
  pid_t w;
  while ((w = waitpid(-1, &st, 0)) > 0) CHECK(child_sup_collected(w));
  CHECK(child_sup_all_gone() && !r->g.restart_pending);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
}

static int open_fds(void) {
  int n = 0;
  for (int fd = 0; fd < 400; fd++)
    if (fcntl(fd, F_GETFD) >= 0) n++;
  return n;
}

/* ---- the parts ---- */

static void test_register(void) {
  static rig_t r[CHILD_GROUPS_MAX + 1];
  char err[600] = "";
  rig_make(&r[0], "run", NULL);
  const child_ops_t none = { .init = rig_init };
  child_group_t bad = r[0].g;
  bad.ops = &none;
  CHECK(!child_sup_register(&bad));                    /* no prepare() */
  bad = r[0].g;
  bad.n = 3;
  CHECK(!child_sup_register(&bad));
  bad.n = 0;
  CHECK(!child_sup_register(&bad));
  bad.n = 1;
  bad.name = NULL;
  CHECK(!child_sup_register(&bad));
  bad = r[0].g;
  bad.prog[0] = NULL;
  CHECK(!child_sup_register(&bad));
  bad = r[0].g;
  bad.codes.stopped = NULL;
  CHECK(!child_sup_register(&bad));
  bad = r[0].g;
  bad.codes.unusable = NULL;
  CHECK(!child_sup_register(&bad));
  for (int i = 0; i <= CHILD_GROUPS_MAX; i++) {
    rig_make(&r[i], "run", NULL);
    CHECK(child_sup_register(&r[i].g) == (i < CHILD_GROUPS_MAX));
  }
  /* registered and not enabled (no TLS listener in the configuration, say): nothing at all */
  child_sup_start_all();
  CHECK(!child_sup_tick_all() && child_sup_wait_ms() == -1 && !child_sup_exited(1, 0) && !child_sup_exited(0, 0) && !child_sup_collected(0) && child_sup_all_gone());
  CHECK(child_sup_open_all(err, sizeof(err)));
  child_sup_after_fork_manager();
  child_sup_signal_all(SIGTERM);
  CHECK(r[0].prepared == 0 && r[0].ticks == 0);
  /* a group that refuses the start */
  const child_env_t no = { 0 };
  CHECK(!child_sup_init_all(&no, err, sizeof(err)) && strcmp(err, "refused by the test") == 0);
  child_sup_close_in_child(CHILD_ROLE_ROUTER);
  CHECK(child_sup_init_all(&no, err, sizeof(err)));    /* the list is empty: that of a server without helpers */
  CHECK(!child_sup_tick_all() && child_sup_wait_ms() == -1 && child_sup_all_gone());
}

/* a limit that nobody wrote, no user for root, a program that is not one: refused where the terminal sees it */
static void test_check(void) {
  static rig_t r;
  char err[PATH_MAX + 300];
  for (int i = 0; i < 11; i++) {
    rig_make(&r, "run", NULL);
    CHECK(rig_init(&r.g, NULL, err, sizeof(err)));
    err[0] = '\0';
    const char *want = "its limits are not written";
    if (i == 0) want = NULL;
    if (i == 1) r.prog[0].lim.nofile.set = false;
    if (i == 2) r.prog[0].lim.as.set = false;
    if (i == 3) r.prog[0].lim.no_new_privs = 0;
    if (i == 4) snprintf(r.g.path[0], sizeof(r.g.path[0]), "/nonexistent/kid"), want = "'/nonexistent/kid': No such file";
    if (i == 5) snprintf(r.g.path[0], sizeof(r.g.path[0]), "%s", g_dir), want = "not a regular file";
    if (i == 6) r.prog[0].lim.no_new_privs = CHILD_NNP_OFF, want = NULL;
    if (i == 7) r.g.id[0] = NULL, want = geteuid() == 0 ? "no user to run it as" : NULL;
    if (i == 8) r.g.id[0] = NULL, r.prog[0].own_drop = true, want = NULL;
    if (i == 9) r.prog[0].lim.nproc = (child_limit_t){ 0 };
    if (i == 10) r.prog[0].lim.core = (child_limit_t){ 0 };
    const bool ok = child_group_check(&r.g, err, sizeof(err));
    CHECK(ok == !want && (ok || strstr(err, want)));
    if (ok != !want) printf("  case %d: %s\n", i, err);
  }
}

static void test_report(void) {
  static rig_t r;
  char b[300], path[300];
  cap_rights_t ro, wo;
  cap_rights_init(&ro, CAP_READ);
  cap_rights_init(&wo, CAP_WRITE);
  snprintf(path, sizeof(path), "%s/data", g_dir);
  const int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644), other = open("/dev/null", O_RDONLY);     /* (not close-on-exec: the program must not get it all the same) */
  CHECK(fd >= 0 && write(fd, "abc", 3) == 3 && lseek(fd, 0, SEEK_SET) == 0);
  setenv("TZ", "Asia/Tokyo", 1);
  setenv("SECRET", "x", 1);
  rig_make(&r, "report", NULL);
  r.prog[0].nice = 3;
  r.with_fd[0] = fd;
  r.with_rights = &ro;
  r.log_rights = &wo;
  const int waits = g_waits;
  /* (the signals this process holds are the same ones after the start) */
  sigset_t held, before, after;
  sigemptyset(&held);
  sigaddset(&held, SIGUSR1);
  sigaddset(&held, SIGWINCH);
  sigprocmask(SIG_BLOCK, &held, NULL);
  sigprocmask(SIG_BLOCK, NULL, &before);
  rig_go(&r);
  sigprocmask(SIG_BLOCK, NULL, &after);
  int moved = 0;
  for (int s = 1; s < NSIG; s++) moved += sigismember(&before, s) != sigismember(&after, s);
  CHECK(moved == 0 && sigismember(&after, SIGUSR1) == 1 && sigismember(&after, SIGTERM) == 0);
  sigprocmask(SIG_UNBLOCK, &held, NULL);
  CHECK(g_waits == waits + 1);                         /* (no fork beside the threads of the garbage collector) */
  CHECK(r.g.up && child_group_running(&r.g) && r.g.p[0].pid > 0 && fcntl(r.g.p[0].log_fd, F_GETFD) == FD_CLOEXEC);
  CHECK(child_sup_wait_ms() >= 0 && child_sup_wait_ms() <= 1000);
  const pid_t pid = r.g.p[0].pid;
  CHECK(UNTIL(r.ended == 1, 10000));
  snprintf(b, sizeof(b), "[KID] argv kid --child report --manager-pid %d", (int)getpid());
  CHECK(logged(b) == 1);
  CHECK(logged("[KID] env TZ=Asia/Tokyo") == 1 && logged("SECRET") == 0);
  CHECK(logged("[KID] cwd /.") == 1 && logged("[KID] fds 0 1 2 3") == 1 && logged("[KID] fds 0 1 2 3 ") == 0 && logged("[KID] null 1") == 1 && logged("[KID] std 1 1") == 1);
  CHECK(logged("[KID] limits 1 1 1 1") == 1);
  struct passwd *pw = getpwnam("nobody");
  const int uid = geteuid() == 0 && pw ? (int)pw->pw_uid : (int)getuid();
  snprintf(b, sizeof(b), "[KID] user %d %d nice %d nnp 1 ", uid, uid, getpriority(PRIO_PROCESS, 0) + 3);
  CHECK(logged(b) == 1 && logged(" root 0") == 1);
  CHECK(logged("[KID] signals 0 1 1") == 1);
  CHECK(logged("[KID] rights -1 1 1") == 1 && logged("[KID] rights of 2 1") == 1 && logged("[KID] nofile 77 77.") == 1);
  snprintf(b, sizeof(b), "[Manager] %s started (pid %d)", g_self, (int)pid);
  CHECK(logged(b) == 1);
  if (g_fails) show_log();
  /* the manager's own descriptor has all its rights still */
  CHECK(write(fd, "x", 1) == 1);
  rig_stop(&r);
  close(fd);
  close(other);
  unsetenv("TZ");
  unsetenv("SECRET");
}

/* A limit that is not set is the manager's own; one that is set is in force: the program's sockets cannot take more than that for their buffers */
static void test_optional_limit(void) {
  static rig_t r;
  struct rlimit mine;
  char want[60];
  CHECK(getrlimit(RLIMIT_SBSIZE, &mine) == 0);
  for (int i = 0; i < 2; i++) {
    rig_make(&r, "report", NULL);
    if (i) r.prog[0].lim.sbsize = (child_limit_t)CHILD_LIMIT(1u << 20);
    snprintf(want, sizeof(want), "[KID] sbsize %lld.", i ? 1ll << 20 : (long long)mine.rlim_cur);
    rig_go(&r);
    CHECK(UNTIL(r.ended == 1, 10000) && logged(want) == 1);
    rig_stop(&r);
  }
}

/* A limit above the hard one of the system is that one: raising it would be refused, and the program would never start */
static void test_hard_limit(void) {
  fflush(stdout);
  const pid_t p = fork();                  /* (the hard limit is not given back) */
  if (p == 0) {
    static rig_t r;
    const struct rlimit low = { 300, 300 };
    const int f0 = g_fails;
    CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
    rig_make(&r, "report", NULL);
    r.prog[0].lim.nofile = (child_limit_t)CHILD_LIMIT(5000);
    rig_go(&r);
    CHECK(UNTIL(r.ended == 1, 10000) && logged("[KID] nofile 300 300.") == 1);
    if (g_fails != f0) show_log();
    rig_stop(&r);
    fflush(stdout);
    _exit(g_fails == f0 ? 0 : 1);
  }
  int st = -1;
  CHECK(waitpid(p, &st, 0) == p && st == 0);
}

/* A message wakes the manager, which sleeps in sigtimedwait() */
static void nothing(int sig) { (void)sig; }
static void test_sigio(void) {
  static rig_t r;
  sigset_t io;
  const struct timespec most = { 10, 0 }, zero = { 0, 0 };
  signal(SIGIO, nothing);                  /* (one that is ignored is not even pending) */
  sigemptyset(&io);
  sigaddset(&io, SIGIO);
  sigprocmask(SIG_BLOCK, &io, NULL);
  while (sigtimedwait(&io, NULL, &zero) == SIGIO) {
  }
  rig_make(&r, "run", NULL);
  rig_go(&r);
  CHECK(sigtimedwait(&io, NULL, &most) == SIGIO);
  CHECK(UNTIL(logged("[KID] up") == 1, 10000));
  rig_stop(&r);
  sigprocmask(SIG_UNBLOCK, &io, NULL);
  signal(SIGIO, SIG_IGN);
}

/* A manager that does not read: a program with log_nonblock goes on, one without waits */
static void test_log_nonblock(void) {
  static rig_t r;
  for (int i = 0; i < 2; i++) {
    int st = 0;
    rig_make(&r, "fill", NULL);
    r.prog[0].log_nonblock = i == 0;
    cap_rights_t wo;
    r.log_rights = cap_rights_init(&wo, CAP_WRITE);
    rig_go(&r);
    const pid_t p = r.g.p[0].pid;
    pid_t w = 0;
    for (int k = 0; k < (i == 0 ? 1000 : 50) && (w = waitpid(p, &st, WNOHANG)) == 0; k++) usleep(10000);      /* (no turn of the loop: nobody reads) */
    CHECK(i == 0 ? w == p && WIFEXITED(st) && WEXITSTATUS(st) == 5 : w == 0);
    if (w == p) CHECK(child_sup_exited(p, st));
    rig_stop(&r);
  }
}

/* The number of milliseconds that close() takes */
static int64_t close_ms(int fd) {
  const int64_t t0 = ms_now();
  close(fd);
  return ms_now() - t0;
}

/* No descriptor comes back from a program, whatever it does (linger_sock.h) */
static void test_no_way_back(void) {
  static rig_t r;
  int p[2], port;
  char mode[60];
  cap_rights_t in, both;
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&both, CAP_READ, CAP_WRITE, CAP_EVENT);
  const int peer = linger_peer(&port);
  /* control: over an ordinary pair one does arrive */
  CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p) == 0);
  snprintf(mode, sizeof(mode), "linger %d,2", port);
  rig_make(&r, mode, NULL);
  r.with_fd[0] = p[1];
  r.raw = true;
  rig_go(&r);
  CHECK(UNTIL(r.ended == 1, 10000) && logged("[KID] descriptors sent 1 0") == 1);
  rig_stop(&r);
  close(p[1]);
  const int64_t slow = close_ms(p[0]);
  CHECK(slow >= 1000);
  /* the pair of child_dgram_pair(), with the rights to receive: nothing arrives, and nobody waits */
  CHECK(child_dgram_pair(p, 4096));
  snprintf(mode, sizeof(mode), "linger %d,6", port);
  rig_make(&r, mode, NULL);
  r.with_fd[0] = p[1];
  r.with_rights = &in;
  g_turn_ms = 0;
  rig_go(&r);
  CHECK(UNTIL(r.ended == 1, 10000) && logged("[KID] descriptors sent 0 0") == 1);
  rig_stop(&r);
  close(p[1]);
  const int64_t fast = close_ms(p[0]);
  CHECK(g_turn_ms < 3000 && fast < 3000);  /* (a descriptor that had come would hold it up for the 6 s of its SO_LINGER; a busy host makes gaps too) */
  printf("  the manager's longest turn: %lld ms (control: %lld ms)\n", (long long)g_turn_ms, (long long)slow);
  close(peer);

  /* each half of it alone: the direction is shut whatever the rights are ... */
  char b[8];
  CHECK(child_dgram_pair(p, 4096) && send(p[1], "x", 1, 0) == -1 && errno == EPIPE && send(p[0], "ab", 2, 0) == 2 && recv(p[1], b, sizeof(b), 0) == 2);
  /* ... and child_fd() refuses a unix socket that can be sent on, by the rights that are given or, without, by those the descriptor has */
  static child_start_t st;
  const int lim = dup(p[1]), named = dup(p[1]), mem = shm_open(SHM_ANON, O_RDWR | O_CLOEXEC, 0600);
  cap_rights_t map;
  cap_rights_init(&map, CAP_MMAP_RW);
  CHECK(cap_rights_limit(lim, &in) == 0 && cap_rights_limit(named, &both) == 0 && cap_rights_limit(mem, &map) == 0);
  const struct { int fd; const cap_rights_t *r; const char *why; } c[] = {
    { p[1], &in, NULL }, { p[1], NULL, "can be sent on" }, { p[1], &both, "can be sent on" }, { p[0], NULL, "can be sent on" }, { lim, NULL, NULL }, { lim, &both, NULL }, { named, NULL, "can be sent on" }, { mem, NULL, NULL }, { mem, &map, NULL }, { 0, NULL, NULL }, { -1, NULL, "not open" }, { 399, NULL, "not open" },
  };
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
    memset(&st, 0, sizeof(st));
    child_fd(&st, c[i].fd, c[i].r);
    CHECK(c[i].why ? st.refused && strstr(st.refused, c[i].why) && st.nfd == 0 : !st.refused && st.nfd == 1);
    child_fd(&st, 0, NULL);
    CHECK(st.nfd == (c[i].why ? 0 : 2));   /* (the first reason stays) */
  }
  const int udp = socket(AF_INET, SOCK_DGRAM, 0), un = socket(AF_UNIX, SOCK_STREAM, 0);
  memset(&st, 0, sizeof(st));
  child_fd(&st, udp, NULL);
  CHECK(!st.refused && st.nfd == 1);
  child_fd(&st, un, NULL);                 /* (one that is not connected has no name, and is one all the same) */
  CHECK(st.refused && st.nfd == 1);
  struct sockaddr_un ua;                   /* (one that listens: a program may have clients of its own there) */
  memset(&ua, 0, sizeof(ua));
  ua.sun_family = AF_UNIX;
  snprintf(ua.sun_path, sizeof(ua.sun_path), "%s/l.sock", g_dir);
  CHECK(bind(un, (struct sockaddr *)&ua, sizeof(ua)) == 0 && listen(un, 1) == 0);
  memset(&st, 0, sizeof(st));
  child_fd(&st, un, NULL);
  CHECK(!st.refused && st.nfd == 1);
  unlink(ua.sun_path);
  close(udp);
  close(un);
  close(lim);
  close(named);
  close(mem);
  /* the whole start is refused, and says why; one that finds its descriptor closed in the child does too */
  rig_make(&r, "run", NULL);
  r.with_fd[0] = p[1];
  rig_go(&r);
  CHECK(!r.g.up && r.g.restart_pending && r.started_bad == 1 && logged("(kid.unusable) kid is not started: kid: a unix socket for it can be sent on") == 1);
  rig_stop(&r);
  rig_make(&r, "run", NULL);
  r.with_fd[0] = fcntl(0, F_DUPFD_CLOEXEC, 90);          /* (a number that nothing else takes meanwhile) */
  r.shut_early = true;
  rig_go(&r);
  CHECK(UNTIL(r.ended == 1, 10000) && logged("[KID] kid is not started: a descriptor cannot be given to it: Bad file descriptor") == 1 && logged("(kid.stopped) kid (pid") == 1);
  rig_stop(&r);
  close(p[0]);
  close(p[1]);
  /* room that the system does not give is no pair, and leaves nothing open */
  const int before = open_fds();
  CHECK(!child_dgram_pair(p, INT_MAX) && errno == ENOBUFS && open_fds() == before);
}

/* A program that is killed ends, whatever descriptors it has (linger_sock.h): it is started again, and the end of the server does not wait for it */
static void test_killed_lingering(void) {
  static rig_t r;
  int port, st;
  char mode[60];
  const int peer = linger_peer(&port);
  snprintf(mode, sizeof(mode), "holds %d,8", port);
  rig_make(&r, mode, NULL);
  rig_go(&r);
  CHECK(UNTIL(logged("[KID] up"), 10000));
  int64_t t0 = ms_now();
  child_group_kill(&r.g, "it broke a rule");
  CHECK(child_sup_wait_ms() <= 100);
  CHECK(UNTIL(r.ended == 1, 20000) && ms_now() - t0 < 4000);
  g_lines = 0;
  NOW(&r);
  CHECK(UNTIL(logged("[KID] up"), 10000));
  const pid_t p = r.g.p[0].pid;
  child_sup_signal_all(SIGTERM);
  t0 = ms_now();
  pid_t w = 0;
  while ((w = waitpid(p, &st, WNOHANG)) == 0 && ms_now() - t0 < 20000) {      /* (the manager's loop at the end of the server) */
    child_sup_signal_all(SIGKILL);
    usleep(20000);
  }
  CHECK(w == p && ms_now() - t0 < 4000 && child_sup_collected(p) && child_sup_all_gone() && logged("did not stop; killing it") == 1);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  close(peer);
}

/* The manager's descriptors have the numbers the program's are to have, the other way round: every one arrives where it belongs */
static void test_numbers(void) {
  static rig_t r;
  int f[2], keep[2];
  for (int i = 0; i < 2; i++) {
    char path[300];
    snprintf(path, sizeof(path), "%s/n%d", g_dir, i);
    const int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    CHECK(write(fd, i ? "b" : "a", 1) == 1);
    f[i] = fcntl(fd, F_DUPFD_CLOEXEC, 20);
    close(fd);
    keep[i] = fcntl(3 + i, F_DUPFD_CLOEXEC, 20);        /* (what has the number in this process, if anything) */
  }
  CHECK(dup2(f[0], 4) == 4 && dup2(f[1], 3) == 3);
  rig_make(&r, "which", NULL);
  r.crossed[0] = 4;
  r.crossed[1] = 3;
  rig_go(&r);
  CHECK(UNTIL(r.ended == 1, 10000) && logged("[KID] which a b") == 1);
  rig_stop(&r);
  for (int i = 0; i < 2; i++) {
    close(f[i]);
    close(3 + i);
    if (keep[i] >= 0) dup2(keep[i], 3 + i), close(keep[i]);
  }
}

/* the end by itself, the wait before the next start and what the log says */
static void test_backoff(void) {
  static rig_t r;
  rig_make(&r, "exit 78", NULL);
  rig_go(&r);
  CHECK(UNTIL(r.ended == 1, 10000) && r.code == 78 && r.g.restart_pending && !r.g.up && !child_group_running(&r.g));
  CHECK(logged("[Manager] (kid.stopped) kid (pid ") == 1 && logged("exited (status=78: the self-test failed)") == 1 && prio_of("status=78") == LOG_ERR && logged("Starting kid again in 1 s") == 1);
  CHECK(child_sup_wait_ms() <= 1000 && child_sup_wait_ms() >= 0);
  CHECK(UNTIL(r.started_ok == 2, 10000) && logged(", restart)") == 1);
  for (unsigned s = 2, k = 2; k <= 9; k++, s = s * 2 > 60 ? 60 : s * 2) {
    char want[60];
    snprintf(want, sizeof(want), "Starting kid again in %u s", s);
    g_lines = 0;
    const int64_t t0 = dns_mono_ms();
    CHECK(UNTIL(r.ended == (int)k, 10000) && logged(want) == 1);
    CHECK(r.g.restart_at_ms >= t0 + (int64_t)s * 1000 && r.g.restart_at_ms <= dns_mono_ms() + (int64_t)s * 1000);
    NOW(&r);
    CHECK(UNTIL(r.started_ok == (int)k + 1, 10000));
  }
  /* ten minutes without an end: the wait starts at 1 s again */
  CHECK(UNTIL(r.ended == 10, 10000) && r.g.backoff_s == 60);
  r.mode[0] = "run";
  NOW(&r);
  CHECK(UNTIL(r.started_ok == 11 && logged("[KID] up"), 10000));
  r.g.started_ms -= CHILD_UPTIME_RESET_MS;
  kid_kill(r.g.p[0].pid);
  CHECK(UNTIL(r.ended == 11, 10000) && r.g.backoff_s == 2 && logged("killed by signal 9") == 1);
  /* the program is gone, then it is no program; then nothing can be prepared; then too much was: always another wait, never a loop */
  char bin[300];
  snprintf(bin, sizeof(bin), "%s/kid", g_dir);
  snprintf(r.g.path[0], sizeof(r.g.path[0]), "%s", bin);
  g_lines = 0;
  NOW(&r);
  turn();
  CHECK(r.g.restart_pending && r.g.backoff_s == 4 && !r.g.up && logged("kid is not started: kid '") == 1);
  const int fd = open(bin, O_WRONLY | O_CREAT | O_CLOEXEC, 0755);
  CHECK(write(fd, "\001no program\n", 12) == 12);
  close(fd);
  NOW(&r);
  turn();
  CHECK(r.g.up && UNTIL(!r.g.up, 10000) && r.g.restart_pending && r.g.backoff_s == 8 && logged("[KID] kid is not started: '") == 1 && logged("exited (status=127)") == 1);
  unlink(bin);
  snprintf(r.g.path[0], sizeof(r.g.path[0]), "%s", g_self);
  const int prepared = r.prepared, bad = r.started_bad;
  r.no_prepare = true;
  NOW(&r);
  turn();
  CHECK(r.prepared == prepared + 1 && r.started_bad == bad && r.g.backoff_s == 16 && logged("kid is not started: nothing today") == 1);
  r.no_prepare = false;
  r.too_long = true;
  NOW(&r);
  turn();
  CHECK(r.started_bad == bad + 1 && r.g.backoff_s == 32 && logged("too many arguments") == 1 && !r.g.up);
  r.too_long = false;
  r.too_many = true;
  NOW(&r);
  turn();
  CHECK(r.started_bad == bad + 2 && r.g.backoff_s == 60 && !r.g.up);
  rig_stop(&r);
}

static void test_fork(void) {
  for (int i = 0; i < 2; i++) {
    static rig_t r;
    rig_make(&r, i ? "capfork" : "fork", NULL);
    rig_go(&r);
    CHECK(UNTIL(r.ended == 1, 10000));
    CHECK(logged("[KID] forks made 0 ") == 1 && logged("exited (status=0)") == 1);
    if (!logged("[KID] forks made 0 ")) show_log();
    rig_stop(&r);
  }
}

/* a program that hangs: asked, then killed; killed at once; and one that listens is not killed */
static void test_hang(void) {
  static rig_t r;
  rig_make(&r, "deaf", NULL);
  rig_go(&r);
  CHECK(UNTIL(logged("[KID] up"), 10000));
  const int64_t t0 = ms_now();
  child_group_stop(&r.g, "the test wants it");
  const int64_t until = r.g.kill_at_ms;
  usleep(60000);
  child_group_stop(&r.g, "once more");                  /* (the time limit does not begin again) */
  CHECK(r.g.kill_at_ms == until && logged("(kid.stopped) kid is stopped: ") == 2);
  CHECK(!child_group_running(&r.g) && r.g.stopping && child_sup_wait_ms() <= 500);
  CHECK(UNTIL(r.ended == 1, 10000) && ms_now() - t0 >= 450 && !r.g.no_start);
  CHECK(logged("kid is stopped: the test wants it") == 1 && prio_of("the test wants it") == LOG_ERR && logged("it did not end when it was asked to") == 1 && prio_of("killed by signal 9") == LOG_NOTICE);
  CHECK(r.g.restart_pending);
  g_lines = 0;
  NOW(&r);
  CHECK(UNTIL(logged("[KID] up"), 10000));
  child_group_kill(&r.g, "it broke a rule");
  child_group_kill(&r.g, "it broke a rule");
  CHECK(UNTIL(r.ended == 2, 10000) && logged("kid is stopped: it broke a rule") == 1 && logged("did not end") == 0);
  child_group_kill(&r.g, "nobody is there");
  CHECK(logged("nobody is there") == 0);
  r.mode[0] = "run";
  g_lines = 0;
  NOW(&r);
  CHECK(UNTIL(logged("[KID] up"), 10000));
  child_group_stop(&r.g, NULL);
  CHECK(UNTIL(r.ended == 3, 10000) && logged("exited (status=0)") == 1 && logged("is stopped") == 0);
  rig_stop(&r);
}

/* A program that runs for a moment before the start: what it said and how it ended, and an end in any case */
static void test_once(void) {
  static const struct { const char *mode; int ms, rc; const char *said; } want[] = {
    { "exit 0", 10000, 0, "it said nothing" }, { "exit 3", 10000, 3, "it said nothing" }, { "reason", 10000, 5, "the reason: (one) [two] 3" },
    { "abort", 10000, -1, "it was killed by signal 6 (Abort trap)" }, { "deaf", 1000, -1, "it did not end within 1 s" }, { "closed", 1000, -1, "it did not end within 1 s" },
    { "flood", 1000, -1, "it did not end within 1 s" },
  };
  static rig_t r;
  static child_start_t st;
  char said[200], err[300];
  const int before = open_fds();
  for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
    rig_make(&r, want[i].mode, NULL);
    CHECK(rig_init(&r.g, NULL, err, sizeof(err)));
    memset(&st, 0, sizeof(st));
    CHECK(rig_prepare(&r.g, &st, err, sizeof(err)));
    const int64_t t0 = ms_now();
    const int rc = child_group_once(&r.g, &st, want[i].ms, said, sizeof(said));
    if (rc != want[i].rc || strcmp(said, want[i].said) != 0) printf("  %s: %d '%s'\n", want[i].mode, rc, said);
    CHECK(rc == want[i].rc && strcmp(said, want[i].said) == 0 && (want[i].ms == 10000 || ms_now() - t0 >= 1000));
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD && open_fds() == before && !r.g.up && r.g.starts == 0);
  }
  child_fd(&st, 399, NULL);
  CHECK(st.refused && child_group_once(&r.g, &st, 1000, said, sizeof(said)) == -1 && strcmp(said, st.refused) == 0);
}

/* a SIGTERM at any moment of the start ends the program: none is lost */
static void test_term_early(void) {
  static rig_t r;
  int lost = 0;
  rig_make(&r, "run", NULL);
  r.g.stop_ms = 60000;
  rig_go(&r);
  for (int i = 0; i < 60; i++) {
    CHECK(r.g.p[0].pid > 0);
    usleep((unsigned)(i % 30) * 1000);
    child_group_stop(&r.g, NULL);
    if (!UNTIL(!r.g.up, 10000)) {
      lost++;
      child_group_kill(&r.g, NULL);
      CHECK(UNTIL(!r.g.up, 10000));
    }
    NOW(&r);
    turn();
  }
  CHECK(lost == 0);
  rig_stop(&r);
}

/* messages without end: the manager's turn stays short, the log gets a bounded number of lines, none above the highest priority, and SIGTERM ends it */
static void test_flood(void) {
  static rig_t r;
  rig_make(&r, "flood", NULL);
  rig_go(&r);
  CHECK(UNTIL(logged("[KID] noise") >= CHILD_LOG_RATE_LINES, 10000));
  int more = 0;
  g_lines = 0;
  const int64_t t0 = ms_now();
  while (ms_now() - t0 < 2500) more += child_sup_tick_all();
  const int most = ((int)((ms_now() - t0) / 1000) + 2) * (CHILD_LOG_RATE_LINES + 1);      /* (the seconds the reader counts, and a line for what was dropped) */
  CHECK(more > 0);                                      /* the turn ended with more to read: the loop gets to its signals */
  int own = 0, loud = 0;
  for (int i = 0; i < g_lines && i < 600; i++) {
    if (strncmp(g_line[i].text, "[KID] ", 6) != 0) continue;
    own++;
    loud += g_line[i].prio < LOG_ERR || g_line[i].cat != LOGC_NETWORK;
  }
  CHECK(own >= CHILD_LOG_RATE_LINES && own <= most && loud == 0 && logged("of the kid's output were not logged") >= 1);
  if (loud || own > most) printf("  %d lines, %d too loud, at most %d\n", own, loud, most);
  child_group_stop(&r.g, NULL);
  CHECK(UNTIL(r.ended == 1, 10000) && !r.g.killed);
  /* one that closes its messages runs on */
  r.mode[0] = "closed";
  NOW(&r);
  CHECK(UNTIL(r.started_ok == 2 && r.g.p[0].log_fd < 0, 10000) && child_group_running(&r.g) && child_sup_wait_ms() == -1);
  rig_stop(&r);
}

/* two programs: one ends, the other is asked to end (and killed if it does not), and both are started again when both are collected */
static void test_pair(void) {
  static rig_t r;
  rig_make(&r, "run", "run");
  rig_go(&r);
  CHECK(UNTIL(logged("[KID] up") == 2, 10000) && r.started_ok == 1 && r.g.starts == 1);
  for (int k = 0; k < 2; k++) {
    const pid_t a = r.g.p[0].pid, b = r.g.p[1].pid;
    CHECK(a > 0 && b > 0);
    g_lines = 0;
    kid_kill(r.g.p[k].pid);
    CHECK(UNTIL(r.ended == k + 1, 10000) && r.g.p[0].pid == 0 && r.g.p[1].pid == 0 && r.g.restart_pending);
    CHECK(prio_of(k ? "kid-b (pid" : "kid (pid") == LOG_ERR && prio_of(k ? "kid (pid" : "kid-b (pid") == LOG_NOTICE);
    CHECK(logged("Starting kid and kid-b again") == 1);
    NOW(&r);
    CHECK(UNTIL(logged("[KID] up") == 2, 10000) && r.g.p[0].pid != a && r.g.p[1].pid != b);
  }
  /* both at once: one end of the group */
  kid_kill(r.g.p[0].pid);
  kid_kill(r.g.p[1].pid);
  CHECK(UNTIL(r.ended == 3, 10000) && r.prepared == 3);
  /* the one that is left does not listen */
  r.mode[1] = "deaf";
  g_lines = 0;
  NOW(&r);
  CHECK(UNTIL(logged("[KID] up") == 2, 10000));
  const int64_t t0 = ms_now();
  kid_kill(r.g.p[0].pid);
  CHECK(UNTIL(r.g.p[0].pid == 0, 10000) && r.g.p[1].pid > 0 && !r.g.restart_pending && !child_group_running(&r.g));
  CHECK(UNTIL(r.ended == 4, 10000) && ms_now() - t0 >= 450);
  /* the second cannot be forked: the first does not stay alone; the first cannot: nothing was started */
  r.mode[1] = "run";
  const int bad = r.started_bad;
  g_lines = 0;
  g_child_test_fork_fail = 2;
  NOW(&r);
  turn();
  CHECK(r.started_bad == bad + 1 && r.g.stopping && logged("kid and kid-b is not started: fork: ") == 1);
  CHECK(UNTIL(!r.g.up, 10000) && r.ended == 4 && r.g.restart_pending);
  g_child_test_fork_fail = 1;
  NOW(&r);
  turn();
  CHECK(r.started_bad == bad + 2 && !r.g.up && r.g.restart_pending && r.g.p[0].log_fd < 0 && r.g.p[1].log_fd < 0);
  rig_stop(&r);
}

/* ---- what the Backend gets ---- */

static int g_hand[2], g_hand_nfd, g_hand_len;
static bool g_hand_ret;
static void hand_it(void *arg) {
  rig_t *const r = arg;
  int fds[CHILD_HAND_FDS_MAX + 1];
  char msg[CHILD_HAND_MSG_MAX + 8] = "LINK";
  for (int i = 0; i < g_hand_nfd; i++) fds[i] = open("/dev/null", O_RDONLY | O_CLOEXEC);
  g_hand_ret = child_group_hand(&r->g, g_hand[0], msg, (size_t)g_hand_len, fds, g_hand_nfd);
}

static int take(int sock, int *nfd) {      /* octets of the next message; its descriptors are counted and closed */
  char b[200];
  union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int) * 64)]; } u;
  struct iovec iov = { b, sizeof(b) };
  struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.room, .msg_controllen = sizeof(u.room) };
  const ssize_t n = recvmsg(sock, &m, MSG_DONTWAIT);
  *nfd = 0;
  if (n < 0) return -1;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
    for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
      int fd;
      memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(fd));
      close(fd);
      (*nfd)++;
    }
  return (int)n;
}

/* Not even one octet fits any more.  The number of messages */
static int hand_fill(void) {
  static const char fill[200];
  int n = 0;
  for (size_t len = sizeof(fill); len > 0; len = len > 1 ? 1 : 0)
    while (send(g_hand[0], fill, len, MSG_DONTWAIT) > 0) n++;
  return n;
}

static void test_hand(void) {
  static rig_t r;
  int nfd;
  rig_make(&r, "run", NULL);
  CHECK(child_dgram_pair(g_hand, 20000) && (fcntl(g_hand[0], F_GETFL) & O_NONBLOCK) && fcntl(g_hand[1], F_GETFD) == FD_CLOEXEC);
  const int before = open_fds();
  r.in_started = hand_it;
  g_hand_nfd = CHILD_HAND_FDS_MAX;
  g_hand_len = 4;
  rig_go(&r);
  CHECK(g_hand_ret && !r.g.hand.wanted && take(g_hand[1], &nfd) == 4 && nfd == CHILD_HAND_FDS_MAX);
  CHECK(child_group_running(&r.g) && open_fds() == before + 1);         /* (the pipe of the messages) */
  child_group_kill(&r.g, NULL);
  CHECK(UNTIL(r.ended == 1, 10000));
  /* the Backend does not read just now: kept, and out with the first turn after it did */
  int full = hand_fill();
  CHECK(full > 0);
  g_hand_nfd = 3;
  NOW(&r);
  turn();
  r.g.hand.until_ms += 60000;
  CHECK(g_hand_ret && r.g.hand.wanted && r.g.hand.nfd == 3 && child_group_running(&r.g) && child_sup_wait_ms() <= 20);
  CHECK(!UNTIL(!r.g.hand.wanted, 200));
  while (full-- > 0) CHECK(take(g_hand[1], &nfd) > 0);
  CHECK(UNTIL(!r.g.hand.wanted, 10000) && take(g_hand[1], &nfd) == 4 && nfd == 3 && child_group_running(&r.g) && open_fds() == before + 1);
  child_group_kill(&r.g, NULL);
  CHECK(UNTIL(r.ended == 2, 10000));
  /* it never reads: the program cannot be used, and goes */
  (void)hand_fill();
  g_lines = 0;
  NOW(&r);
  turn();
  r.g.hand.until_ms += 60000;
  CHECK(r.g.hand.wanted);
  r.g.hand.until_ms = 0;
  CHECK(UNTIL(r.ended == 3, 10000) && logged("cannot be handed to the Backend: the Backend does not read") == 1 && !r.g.hand.wanted && open_fds() == before);
  /* the program ends while the message waits: that link is dead, its message is not sent any more */
  NOW(&r);
  turn();
  r.g.hand.until_ms += 60000;
  CHECK(r.g.hand.wanted);
  kid_kill(r.g.p[0].pid);
  CHECK(UNTIL(r.ended == 4, 10000) && !r.g.hand.wanted && open_fds() == before);
  /* the other processes keep nothing of it: neither the message nor the pipe */
  NOW(&r);
  turn();
  CHECK(r.g.hand.wanted && open_fds() == before + 4);
  fflush(stdout);
  const pid_t p = fork();
  if (p == 0) {
    child_sup_close_in_child(CHILD_ROLE_ROUTER);
    _exit(open_fds() == before && child_sup_wait_ms() == -1 && child_sup_all_gone() ? 0 : 1);
  }
  int st = -1;
  CHECK(waitpid(p, &st, 0) == p && st == 0);
  child_group_kill(&r.g, NULL);
  CHECK(UNTIL(r.ended == 5, 10000));
  /* a message that no socket takes: a mistake, said once, no descriptor lost */
  g_hand_nfd = CHILD_HAND_FDS_MAX + 1;
  NOW(&r);
  turn();
  CHECK(!g_hand_ret && UNTIL(r.ended == 6, 10000) && open_fds() == before);
  g_hand_nfd = 1;
  g_hand_len = CHILD_HAND_MSG_MAX + 1;
  NOW(&r);
  turn();
  CHECK(!g_hand_ret && UNTIL(r.ended == 7, 10000) && open_fds() == before);
  /* the Backend is gone */
  g_hand_len = 4;
  close(g_hand[1]);
  g_lines = 0;
  NOW(&r);
  turn();
  CHECK(!g_hand_ret && r.g.killed && UNTIL(r.ended == 8, 10000) && logged("cannot be handed to the Backend") == 1 && open_fds() == before - 1);
  rig_stop(&r);
  close(g_hand[0]);
  /* for a group that does not run nothing is sent and nothing is kept: not before a start, not after its end, not while it stops */
  CHECK(child_dgram_pair(g_hand + 0, 4096));
  for (int k = 0; k < 2; k++) {
    rig_make(&r, "deaf", NULL);
    if (k) {
      rig_go(&r);
      child_group_stop(&r.g, NULL);
      CHECK(r.g.up);
    }
    const int had = open_fds();
    g_hand_nfd = 3;
    hand_it(&r);
    CHECK(!g_hand_ret && !r.g.hand.wanted && open_fds() == had && take(g_hand[1], &nfd) == -1);
    if (k) rig_stop(&r);
  }
  close(g_hand[1]);
  CHECK(!child_send_fds(g_hand[0], "x", 1, NULL, -1) && errno == EINVAL);
  close(g_hand[0]);
}

/* ---- the end of the server ---- */

static void test_shutdown(void) {
  static rig_t r;
  int st;
  rig_make(&r, "run", "deaf");
  rig_go(&r);
  CHECK(UNTIL(logged("[KID] up") == 2, 10000) && !child_sup_all_gone());
  child_sup_signal_all(SIGTERM);
  const pid_t a = r.g.p[0].pid, b = r.g.p[1].pid;
  CHECK(waitpid(a, &st, 0) == a && child_sup_collected(a) && !child_sup_all_gone() && r.g.p[1].pid == b);
  CHECK(!child_sup_collected(a) && !child_sup_collected(getpid()));
  child_sup_signal_all(SIGKILL);
  CHECK(logged("kid-b (pid") == 1 && logged("did not stop; killing it") == 1);
  CHECK(waitpid(b, &st, 0) == b && child_sup_collected(b) && child_sup_all_gone());
  CHECK(r.ended == 1 && !r.g.restart_pending);          /* nothing is started into a server that ends */
  CHECK(!child_sup_tick_all() && r.prepared == 1 && child_sup_wait_ms() == -1);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  /* a stop while a start waits, and an end that is seen by the loop after the SIGTERM */
  rig_make(&r, "exit 1", NULL);
  rig_go(&r);
  CHECK(UNTIL(r.g.restart_pending, 10000));
  child_sup_signal_all(SIGTERM);
  NOW(&r);
  CHECK(!child_sup_tick_all() && r.prepared == 1);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
}

/* The manager dies at any moment after the fork: no program is left.  Every program holds the write end of a pipe; its end is the end of the last of them */
static void test_orphan(void) {
  const int runs = getenv("TEST_ORPHAN_RUNS") ? atoi(getenv("TEST_ORPHAN_RUNS")) : 200;
  int left = 0;
  int64_t worst = 0;
  fflush(stdout);
  for (int i = 0; i < runs && left < 3; i++) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) != 0) abort();
    const pid_t m = fork();
    if (m == 0) {
      static rig_t r;
      klog_set_hook(NULL);
      const int nul = open("/dev/null", O_WRONLY);
      dup2(nul, 1);
      dup2(nul, 2);
      rig_make(&r, "run", "run");
      r.with_fd[0] = r.with_fd[1] = p[1];
      static const child_env_t env = { .config_path = "x" };
      char err[300];
      child_sup_close_in_child(CHILD_ROLE_BACKEND);
      if (!child_sup_register(&r.g) || !child_sup_init_all(&env, err, sizeof(err))) _exit(1);
      child_sup_start_all();
      close(p[1]);
      close(p[0]);
      usleep((unsigned)(i % 16) * 1000);
      kill(getpid(), SIGKILL);
    }
    close(p[1]);
    int st = 0;
    CHECK(waitpid(m, &st, 0) == m && WIFSIGNALED(st));
    const int64_t t0 = ms_now();
    struct pollfd pf = { p[0], POLLIN, 0 };
    if (poll(&pf, 1, 10000) != 1) left++;
    if (ms_now() - t0 > worst) worst = ms_now() - t0;
    close(p[0]);
  }
  CHECK(left == 0);
  printf("  %d runs, %d with a program that was left, the last one gone after %lld ms at most\n", runs, left, (long long)worst);
}

/* dns_parent_watch(): the parent is watched; a number that is another process by now (the manager ended before the watch began, and its number was given away) is not taken for it,
 * nor is one that nobody has */
static void test_watch(void) {
  const int kq = kqueue();
  struct kevent ev;
  const struct timespec zero = { 0, 0 };
  CHECK(kq >= 0 && dns_parent_watch(kq, getppid(), NULL) && kevent(kq, NULL, 0, &ev, 1, &zero) == 0);
  fflush(stdout);
  const pid_t other = fork();
  if (other == 0) {
    pause();
    _exit(0);
  }
  errno = 0;
  CHECK(!dns_parent_watch(kq, other, NULL) && errno == ESRCH);
  kill(other, SIGKILL);
  CHECK(waitpid(other, NULL, 0) == other);
  errno = 0;
  CHECK(!dns_parent_watch(kq, other, NULL) && errno == ESRCH);
  close(kq);
}

/* many starts leave no descriptor and no process behind */
static void test_leak(void) {
  static rig_t r;
  rig_make(&r, "exit 0", "run");
  const int before = open_fds();
  rig_go(&r);
  for (int i = 1; i <= 30; i++) {
    CHECK(UNTIL(r.ended == i, 10000));
    CHECK(open_fds() == before);
    NOW(&r);
    turn();
  }
  rig_stop(&r);
  CHECK(open_fds() == before && waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
}

/* ---- the configuration that is read again ---- */

static void test_reread(void) {
  child_reread_t r = { 0 };
  CHECK(!child_reread_due(&r) && child_reread_wait_ms(&r) == -1);
  child_reread_ask(&r, 7);
  CHECK(child_reread_wait_ms(&r) == 0 && child_reread_due(&r) && r.loaded == 7 && !child_reread_due(&r) && child_reread_wait_ms(&r) == -1);
  /* one that asks without end is served once a second, and the number is that of a request before the reading, never of one that waits */
  const int64_t t0 = ms_now();
  uint32_t seq = 8;
  int served = 0;
  while (ms_now() - t0 < 2300) {
    child_reread_ask(&r, seq);
    if (child_reread_due(&r)) {
      served++;
      CHECK(r.loaded == seq);
    } else {
      CHECK(r.loaded < seq && child_reread_wait_ms(&r) >= 0 && child_reread_wait_ms(&r) <= CHILD_REREAD_MS);
    }
    seq++;
    usleep(1000);
  }
  CHECK(served >= 1 && served <= 1 + (int)((ms_now() - t0) / 1000));

  char path[300];
  snprintf(path, sizeof(path), "%s/a.conf", g_dir);
  g_lines = 0;
  CHECK(child_config_read(path, "[KID]") == NULL && logged("[KID] Cannot read ") == 1 && logged("No such file") == 1);
  FILE *f = fopen(path, "w");
  fputs("options { port 5301; };", f);
  fclose(f);
  server_config_t *c = child_config_read(path, "[KID]");
  CHECK(c && c->port == 5301);
  if (c) free_server_config_fields(c);
  free(c);
  f = fopen(path, "w");
  fputs("options { nonsense", f);
  fclose(f);
  CHECK(child_config_read(path, "[KID]") == NULL && logged("[KID] ") >= 2 && logged("does not parse; what is in use stays") == 1);
  unlink(path);
}

int main(int argc, char **argv) {
  if (argc > 2 && strcmp(argv[1], "--child") == 0) return kid_main(argc, argv);
  const char *const tmp = getenv("TMPDIR");
  snprintf(g_dir, sizeof(g_dir), "%s/karidns_child_XXXXXX", tmp && *tmp ? tmp : "/tmp");
  if (!mkdtemp(g_dir) || !realpath(argv[0], g_self)) return 1;
  chmod(g_dir, 0755);
  if (geteuid() == 0) {                    /* a program that is not root's is not started as root: a copy, which is */
    char cp[PATH_MAX + 300];
    snprintf(cp, sizeof(cp), "cp '%s' '%s/self' && chmod 755 '%s/self'", g_self, g_dir, g_dir);
    if (system(cp) != 0) return 1;
    snprintf(g_self, sizeof(g_self), "%s/self", g_dir);
  }
  /* (as in the manager: SIGIO of the pipes wakes the loop, and SIGHUP has a handler that a program must not keep) */
  signal(SIGIO, SIG_IGN);
  signal(SIGTERM, on_term);
  signal(SIGPIPE, SIG_IGN);
  klog_set_hook(hook);
  dns_diag_set_silent(true);
  static const struct { const char *name; void (*f)(void); } part[] = {
    { "register", test_register }, { "check", test_check }, { "report", test_report }, { "optional", test_optional_limit }, { "hard", test_hard_limit }, { "sigio", test_sigio }, { "nonblock", test_log_nonblock }, { "wayback", test_no_way_back }, { "holds", test_killed_lingering }, { "numbers", test_numbers }, { "backoff", test_backoff }, { "fork", test_fork }, { "hang", test_hang },
    { "term", test_term_early }, { "flood", test_flood }, { "pair", test_pair }, { "hand", test_hand }, { "shutdown", test_shutdown }, { "orphan", test_orphan }, { "watch", test_watch },
    { "leak", test_leak }, { "reread", test_reread }, { "once", test_once },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    if (argc > 1 && strcmp(argv[1], part[i].name) != 0) continue;
    const int f0 = g_fails;
    const int64_t t0 = ms_now();
    printf("[TEST] %s\n", part[i].name);
    fflush(stdout);
    part[i].f();
    if (g_fails != f0) show_log();
    if (ms_now() - t0 > 5000) printf("  (%lld ms)\n", (long long)(ms_now() - t0));
  }
  klog_set_hook(NULL);
  char cmd[300];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
  if (system(cmd) != 0) g_fails++;
  printf("test_child_sup: %d checks, %d failed\n", g_checks, g_fails);
  return g_fails ? 1 : 0;
}
