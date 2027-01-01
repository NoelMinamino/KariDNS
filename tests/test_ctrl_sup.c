/*
 * test_ctrl_sup.c - the manager's side of the remote control channel (src/server/core/dns_ctrl_sup.c) on the real supervisor (dns_child_sup.c).
 *
 * The two programs are this binary again, `serve ...` and `--link ...` (argv[0] says which): they write what they were given into a file and end when they are told to.  The test is
 * the manager and the Backend.  Without root nothing can be started as another user, so the identity of the programs is this user; geteuid(), the accounts and the user change are
 * replaced.  The hooks in main() of karidns are tests/run_ctrl_supervisor_test.sh.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dns_child_sup.h"
#include "dns_diag.h"
#include "dns_log.h"
#include "dns_priv_sandbox.h"
#include "dns_utils.h"

char g_startup_cwd[PATH_MAX];
int g_cwd_fd = -1;
_Atomic int g_dnstap_sock = -1;
void gc_snapshot_wait_idle(void) {}

static uid_t g_euid;                       /* what the supervisor sees as its own user when it asks whether it is root */
static struct passwd *f_getpwnam(const char *name);
static int g_bind_fails, g_pipe_fails;     /* the n-th call from now fails */
static bool g_no_way;                      /* no connect() works */
static int f_connect(int fd, const struct sockaddr *a, socklen_t l) { if (g_no_way) { errno = ENETUNREACH; return -1; } return connect(fd, a, l); }
static int f_bind(int fd, const struct sockaddr *a, socklen_t l) { if (g_bind_fails && --g_bind_fails == 0) { errno = EADDRINUSE; return -1; } return bind(fd, a, l); }
static int f_pipe2(int *p, int fl) { if (g_pipe_fails && --g_pipe_fails == 0) { errno = EMFILE; return -1; } return pipe2(p, fl); }
static bool g_pair_fails;
static int g_limit_fails, g_up_limit_fails;      /* the n-th call from now: for a pipe; for a socket to an upstream */
static bool f_pair(int p[2], int room) { if (g_pair_fails) { g_pair_fails = false; errno = EMFILE; return false; } return child_dgram_pair(p, room); }
static bool f_limit(int fd, const cap_rights_t *r, const char *what) {
  int *const n = strcmp(what, "socket to an upstream") == 0 ? &g_up_limit_fails : &g_limit_fails;
  if (*n && --*n == 0) { errno = EPERM; return false; }
  return limit_fd_rights(fd, r, what);
}
static uid_t f_geteuid(void) { return g_euid; }
#define getpwnam f_getpwnam
#define geteuid f_geteuid
#define bind f_bind
#define connect f_connect
#define pipe2 f_pipe2
#define child_dgram_pair f_pair
#define limit_fd_rights f_limit
#include "../src/server/core/dns_ctrl_sup.c"
#undef getpwnam
#undef geteuid
#undef bind
#undef connect
#undef pipe2
#undef child_dgram_pair
#undef limit_fd_rights

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static struct passwd *f_getpwnam(const char *name) {
  static struct passwd p;
  static const struct { const char *n; uid_t u; gid_t g; } T[] = { { "ctl", 70001, 70001 }, { "tx", 70002, 70002 }, { "zero", 0, 5 } };
  for (size_t i = 0; i < 3; i++) if (strcmp(T[i].n, name) == 0) { p.pw_uid = T[i].u; p.pw_gid = T[i].g; return &p; }
  return NULL;
}

/* ==== the programs ==== */

static void kid_note(const char *dir, const char *who, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void kid_note(const char *dir, const char *who, const char *fmt, ...) {
  char p[300], b[2000];
  va_list ap;
  snprintf(p, sizeof(p), "%s/%s", dir, who);
  va_start(ap, fmt);
  const int n = vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  const int fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0644);
  if (fd >= 0) { (void)!write(fd, b, (size_t)n); close(fd); }
}

/* What the manager says of the upstreams: the address, and the socket, on which a word goes out */
static void upstreams(const char *dir) {
  static struct { int fd, family; unsigned port; } sock[64];
  /* the manager's test did not get the word of a socket (up_hears()): it is said again on the newest one to that server */
  char again[300];
  snprintf(again, sizeof(again), "%s/again-up", dir);
  FILE *const f = fopen(again, "r");
  if (f) {
    int family;
    unsigned port;
    if (fscanf(f, "%d %u", &family, &port) == 2) {
      unlink(again);
      for (int i = 63; i >= 0; i--)
        if (sock[i].family == family && sock[i].port == port) { (void)!send(sock[i].fd, "hello", 5, 0); break; }
    }
    fclose(f);
  }
  uint8_t b[100];
  struct iovec v = { b, sizeof(b) };
  union { struct cmsghdr h; char c[CMSG_SPACE(2 * sizeof(int))]; } u;
  struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = sizeof(u.c) };
  const ssize_t n = recvmsg(CTL_FD_UPS, &h, MSG_DONTWAIT);
  ctl_upmsg_t m;
  cap_rights_t r, want;
  if (n < 0) return;
  const struct cmsghdr *const c = CMSG_FIRSTHDR(&h);
  if (ctl_upmsg_get(b, (size_t)n, &m) != CTL_OK || (c != NULL) == m.gone || (c && c->cmsg_len != CMSG_LEN(sizeof(int)))) {
    kid_note(dir, "serve", "up: damaged\n");
    return;
  }
  char a[INET6_ADDRSTRLEN];
  inet_ntop(m.to.family == 4 ? AF_INET : AF_INET6, m.to.addr, a, sizeof(a));
  if (m.gone) {
    kid_note(dir, "serve", "up %s %u gone\n", a, m.to.port);
    return;
  }
  int fd;
  memcpy(&fd, CMSG_DATA(c), sizeof(fd));
  cap_rights_init(&want, CAP_RECV, CAP_SEND, CAP_EVENT);
  const bool same = cap_rights_get(fd, &r) == 0 && cap_rights_contains(&r, &want) && cap_rights_contains(&want, &r);
  kid_note(dir, "serve", "up %s %u %s %s\n", a, m.to.port, same ? "limited" : "other rights", send(fd, "hello", 5, 0) == 5 ? "sent" : strerror(errno));
  for (int i = 0; i < 64; i++) if (!sock[i].family) { sock[i].fd = fd; sock[i].family = m.to.family; sock[i].port = m.to.port; break; }
}

/* Both: their arguments and descriptors, then every set that comes.  A file DIR/exit-WHO with a number ends the program with it */
static int program(int argc, char **argv, const char *dir) {
  const bool serve = strcmp(argv[1], "serve") == 0;
  const char *const who = serve ? "serve" : "tx";
  static ctl_set_rd_t rd;
  static ctl_set_t s;
  kid_note(dir, who, "start");
  for (int i = 1; i < argc; i++) kid_note(dir, who, " %s", argv[i]);
  kid_note(dir, who, "\nfds");
  for (int fd = 0; fd < 64; fd++) {
    cap_rights_t r;
    if (fcntl(fd, F_GETFD) < 0) continue;
    cap_rights_get(fd, &r);
    kid_note(dir, who, " %d:%s%s%s%s%s%s", fd, cap_rights_is_set(&r, CAP_READ) ? "r" : "", cap_rights_is_set(&r, CAP_WRITE) ? "w" : "", cap_rights_is_set(&r, CAP_CONNECT) ? "c" : "", cap_rights_is_set(&r, CAP_ACCEPT) ? "a" : "",
             cap_rights_is_set(&r, CAP_FCNTL) ? "F" : "", cap_rights_is_set(&r, CAP_GETPEERNAME) ? "n" : "");
  }
  kid_note(dir, who, "\nnice %d\n", getpriority(PRIO_PROCESS, 0));
  signal(SIGPIPE, SIG_IGN);
  char ex[300];
  snprintf(ex, sizeof(ex), "%s/exit-%s", dir, who);
  for (;;) {
    size_t n;
    uint8_t *const p = ctl_set_room(&rd, &n);
    const ssize_t k = read(3, p, n);
    if (k == 0) return 83;
    if (k > 0) {
      const int w = ctl_set_took(&rd, (size_t)k, &s);
      if (w < 0) return 9;
      if (w) kid_note(dir, who, "set %u %llu %u %d %u %lld\n", s.ceiling, (unsigned long long)s.rate, s.dgrams, s.allow_set, s.nallow, (long long)dns_mono_ms());
      continue;
    }
    char c;
    if (serve) upstreams(dir);
    const int pipe_of_partner = serve ? 6 : 4;
    if (read(pipe_of_partner, &c, 1) == 0) return 83;
    FILE *const f = fopen(ex, "r");
    int code = 0;
    if (f && fscanf(f, "%d", &code) == 1) { fclose(f); unlink(ex); return code; }
    if (f) fclose(f);
    usleep(5000);
  }
}

/* ==== the manager ==== */

static char g_top[] = "/tmp/ctrl_sup.XXXXXX", g_conf[100], g_self[PATH_MAX], g_prog[2][120];
static ctrl_sup_t S;
static server_config_t g_cfg;
static int g_port[2];

static int free_port(void) {
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t l = sizeof(a);
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0 || bind(fd, (struct sockaddr *)&a, l) != 0 || getsockname(fd, (struct sockaddr *)&a, &l) != 0) exit(1);
  close(fd);
  return ntohs(a.sin_port);
}

static char g_tail[4000];                  /* what stands behind options { } */
static void write_conf(const char *listen, const char *more) {
  FILE *const f = fopen(g_conf, "w");
  fprintf(f, "options { remote-control { %s user \"ctl\"; tx-user \"tx\"; state-dir \"%s/state\"; admin-socket \"%s/run/a.sock\"; ctrl-path \"%s\"; tx-path \"%s\"; %s }; };\n%s", listen, g_top, g_top, g_prog[0], g_prog[1], more, g_tail);
  fclose(f);
}

/* the file with other users */
static void conf_users(const char *user, const char *tx) {
  FILE *const f = fopen(g_conf, "w");
  fprintf(f, "options { remote-control { listen-on port %d { 127.0.0.1; }; user \"%s\"; tx-user \"%s\"; state-dir \"%s/state\"; admin-socket \"%s/run/a.sock\"; ctrl-path \"%s\"; tx-path \"%s\"; }; };\n", g_port[0], user, tx, g_top, g_top, g_prog[0],
          g_prog[1]);
  fclose(f);
}

static void conf(const char *more) {
  char l[200];
  snprintf(l, sizeof(l), "listen-on port %d { 127.0.0.1; }; listen-on port %d { ::1; };", g_port[0], g_port[1]);
  write_conf(l, more);
}

static bool load(void) {
  server_config_t *const c = child_config_read(g_conf, "[test]");
  if (!c) return false;
  g_cfg = *c;
  free(c);
  return true;
}

static char g_said[4000];
static bool init_with(bool restarted) {
  static const run_identity_t nobody = { .has_user = true, .uid = 65534, .gid = 65534 };
  const child_env_t env = { &g_cfg, g_conf, &nobody, NULL, restarted };
  ctrl_sup_setup(&S);
  /* (what needs root: the programs run as this user, and the helper does not change it) */
  S.prog[0].own_drop = true;
  S.prog[0].lim.nproc = S.prog[1].lim.nproc = (child_limit_t){ .set = true, .v = 1000 };
  g_said[0] = '\0';
  return S.g.ops->init(&S.g, &env, g_said, sizeof(g_said));
}

static const char *notes(const char *who) {
  static char b[20000];
  char p[300];
  snprintf(p, sizeof(p), "%s/%s", g_top, who);
  const int fd = open(p, O_RDONLY);
  const ssize_t n = fd >= 0 ? read(fd, b, sizeof(b) - 1) : 0;
  if (fd >= 0) close(fd);
  b[n > 0 ? n : 0] = '\0';
  return b;
}
static void forget(const char *who) { char p[300]; snprintf(p, sizeof(p), "%s/%s", g_top, who); unlink(p); }

/* the manager's loop for ms, or until `who` has noted `text` */
static bool turns(int ms, const char *who, const char *text) {
  const int64_t end = dns_mono_ms() + ms;
  for (;;) {
    int st;
    pid_t p;
    while ((p = waitpid(-1, &st, WNOHANG)) > 0) (void)child_sup_exited(p, st);
    (void)child_sup_tick_all();
    if (text && strstr(notes(who), text)) return true;
    if (dns_mono_ms() >= end) return false;
    const int w = child_sup_wait_ms();
    usleep(w >= 0 && w < 10 ? (useconds_t)w * 1000 : 10000);
  }
}

static int count(const char *in, const char *what) { int n = 0; for (const char *p = in; (p = strstr(p, what)); p++) n++; return n; }

static void refused(void) {
  printf("[TEST] what refuses the start of the server\n");
  conf("");
  CHECK(load());
  g_euid = 1001;
  CHECK(!init_with(false) && strstr(g_said, "started as root"));
  g_euid = 0;
  static const char *const WHY[] = { "does not exist", "root" };
  for (int i = 0; i < 2; i++) {
    server_config_t c = g_cfg;
    if (i == 0) c.remote.user = (char *)(uintptr_t)"nobody-here";
    else c.remote.tx_user = (char *)(uintptr_t)"zero";
    const child_env_t env = { &c, g_conf, NULL, NULL, false };
    ctrl_sup_setup(&S);
    CHECK(!S.g.ops->init(&S.g, &env, g_said, sizeof(g_said)) && strstr(g_said, WHY[i]));
  }
  free_server_config_fields(&g_cfg);
  g_euid = geteuid();                      /* from here on the files of this test are those of "root" */
}

/* h_init() asks geteuid() for two things: is this root, and who owns the files.  Without root the first one is skipped by filling S as it would */
static void ready_state(bool restarted) {
  CHECK(load());
  ctrl_sup_setup(&S);
  S.prog[0].own_drop = true;
  S.prog[0].lim.nproc = S.prog[1].lim.nproc = (child_limit_t){ .set = true, .v = 1000 };
  S.restarted = restarted;
  S.nsock = g_cfg.remote.listen_count;
  for (int i = 0; i < S.nsock; i++) S.addr[i] = g_cfg.remote.listen[i];
  snprintf(S.g.path[0], sizeof(S.g.path[0]), "%s", g_prog[0]);
  snprintf(S.g.path[1], sizeof(S.g.path[1]), "%s", g_prog[1]);
  snprintf(S.state_dir, sizeof(S.state_dir), "%s", cfg_ctrl_state_dir(&g_cfg));
  snprintf(S.admin_socket, sizeof(S.admin_socket), "%s", cfg_ctrl_socket(&g_cfg));
  snprintf(S.config_path, sizeof(S.config_path), "%s", g_conf);
  fixed_text(&g_cfg, S.fixed, sizeof(S.fixed));
  set_from(&S.set, &g_cfg.remote);
  ups_take(&S, &g_cfg);
  S.who[1].uid = 70002;
  S.who[1].gid = 70002;
  server_name(S.name);
  S.g.enabled = true;
}

/* the servers whose feeds are taken: two sockets of this test */
static int g_up[2] = { -1, -1 }, g_up_port[2];
static void ups_open(void) {
  for (int i = 0; i < 2; i++) {
    struct sockaddr_storage ss;
    socklen_t l = sizeof(ss);
    listen_addr_t a = { .family = i ? AF_INET6 : AF_INET };
    a.addr[i ? 15 : 3] = 1;
    if (!i) a.addr[0] = 127;
    g_up[i] = udp_socket(a.family);
    l = addr_fill(&ss, &a);
    CHECK(g_up[i] >= 0 && bind(g_up[i], (struct sockaddr *)&ss, l) == 0);
    l = sizeof(ss);
    CHECK(getsockname(g_up[i], (struct sockaddr *)&ss, &l) == 0);
    g_up_port[i] = ntohs(i ? ((struct sockaddr_in6 *)(void *)&ss)->sin6_port : ((struct sockaddr_in *)(void *)&ss)->sin_port);
  }
}
/* a word has come to the i-th one, and nothing more */
static bool up_heard(int i) {
  char b[10];
  struct pollfd p = { g_up[i], POLLIN, 0 };
  (void)poll(&p, 1, 1000);   /* (sent before the note; the loopback's queue may deliver it after the note) */
  const ssize_t n = recv(g_up[i], b, sizeof(b), MSG_DONTWAIT), more = recv(g_up[i], b, sizeof(b), MSG_DONTWAIT);
  return n == 5 && more == -1;
}
/* the same for a word that has been sent: the loopback's input queue is the host's and drops when it is full, so the program says it again while none
 * comes (every 200 ms, 100 times at most) */
static bool up_hears(int i) {
  struct pollfd p = { g_up[i], POLLIN, 0 };
  for (int round = 0; round < 100 && poll(&p, 1, 200) != 1; round++) kid_note(g_top, "again-up", "%d %u\n", i ? 6 : 4, (unsigned)g_up_port[i]);
  return up_heard(i);
}
static const char *up_note(int i, const char *what) {
  static char t[2][100];
  static int k;
  k ^= 1;
  snprintf(t[k], sizeof(t[k]), "up %s %d %s\n", i ? "::1" : "127.0.0.1", g_up_port[i], what);
  return t[k];
}

static void a_start(void) {
  char e[400] = "", want[300];
  printf("[TEST] a start: arguments, descriptors and their rights, the first set\n");
  ups_open();
  snprintf(g_tail, sizeof(g_tail), "replicate f { upstreams { a 127.0.0.1 port %d; }; };\n", g_up_port[0]);
  conf("allow-from { 192.0.2.0/24; }; permissions-ceiling { read; notify; };");
  g_euid = geteuid();
  ready_state(false);
  CHECK(child_sup_register(&S.g));
  CHECK(child_sup_open_all(e, sizeof(e)));
  if (e[0]) printf("  %s\n", e);
  struct stat st;
  char sock[200];
  snprintf(sock, sizeof(sock), "%s/run/a.sock", g_top);
  CHECK(stat(sock, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0600);
  child_sup_start_all();
  CHECK(turns(5000, "serve", "set ") && turns(5000, "tx", "set "));
  snprintf(want, sizeof(want), "start serve --link 4 --name %s --state-dir %s/state --addr 127.0.0.1#%d --addr ::1#%d --manager-pid %d\n", S.name, g_top, g_port[0], g_port[1], (int)getpid());
  CHECK(strstr(notes("serve"), want) != NULL);
  snprintf(want, sizeof(want), "start --link 4 --socks 46 --uid 70002 --gid 70002 --manager-pid %d\n", (int)getpid());
  CHECK(strstr(notes("tx"), want) != NULL);
  /* r w c(onnect) a(ccept) F(cntl) n(ames).  No right to change a flag, and the helper's sockets cannot be read */
  CHECK(strstr(notes("serve"), "fds 0:r 1:w 2:w 3:r 4:rwa 5:w 6:r 7:r 8:w 9:r 10:w 11:r 12:w 13:r 14:rn 15:rn\n") != NULL);
  CHECK(strstr(notes("tx"), "fds 0:r 1:w 2:w 3:r 4:r 5:w 6:wc 7:wc\n") != NULL);
  if (!strstr(notes("serve"), "fds 0:r 1:w 2:w 3:r 4:rwa")) printf("%s", notes("serve"));
  char nice_want[20];
  const int nice_of_it = getpriority(PRIO_PROCESS, 0) + 10;               /* (the test itself may run under nice(1); 20 is the largest) */
  snprintf(nice_want, sizeof(nice_want), "nice %d\n", nice_of_it > 20 ? 20 : nice_of_it);
  CHECK(strstr(notes("serve"), nice_want) && strstr(notes("serve"), "set 17 100000000 20000 1 1 ") && strstr(notes("tx"), "set 17 100000000 20000 1 1 "));
  CHECK(child_group_running(&S.g));
}

/* As the Backend: the six pipes to the karidns-ctrl that runs.  false: there is no message */
static int g_ask = -1, g_answer = -1, g_want = -1, g_zones = -1, g_got = -1, g_need = -1;
static uint32_t g_start;
static bool take_pipes(void) {
  ctrl_link_msg_t m = { 0, 0 };
  int fd[CTRL_LINK_FDS];
  struct iovec v = { &m, sizeof(m) };
  union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(fd))]; } u;
  struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = u.b, .msg_controllen = sizeof(u.b) };
  if (recvmsg(g_ctrl_link_fd, &h, MSG_DONTWAIT) < 0) return false;
  const struct cmsghdr *const c = CMSG_FIRSTHDR(&h);
  CHECK(m.magic == CTRL_LINK_MAGIC && c && c->cmsg_len == CMSG_LEN(sizeof(fd)) && !(h.msg_flags & (MSG_TRUNC | MSG_CTRUNC)));
  if (!c) return false;
  memcpy(fd, CMSG_DATA(c), sizeof(fd));
  close_fd(&g_ask);
  close_fd(&g_answer);
  close_fd(&g_want);
  close_fd(&g_zones);
  close_fd(&g_got);
  close_fd(&g_need);
  g_got = fd[CTRL_LINK_SUB_IN];
  g_need = fd[CTRL_LINK_SUB_OUT];
  g_ask = fd[CTRL_LINK_IN];
  g_answer = fd[CTRL_LINK_OUT];
  g_want = fd[CTRL_LINK_FEED_IN];
  g_zones = fd[CTRL_LINK_FEED_OUT];
  g_start = m.start;
  return true;
}

static void the_pipes(void) {
  printf("[TEST] the Backend's ends of the pipes: read only and write only, and karidns-ctrl has the others\n");
  cap_rights_t r, in, out;
  char c;
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&out, CAP_WRITE, CAP_EVENT);
  CHECK(cap_rights_get(g_ctrl_link_fd, &r) == 0 && cap_rights_contains(&in, &r) && !cap_rights_is_set(&r, CAP_WRITE));
  CHECK(take_pipes() && !take_pipes() && g_start == 1);
  CHECK(cap_rights_get(g_ask, &r) == 0 && cap_rights_contains(&in, &r) && cap_rights_contains(&r, &in));
  CHECK(cap_rights_get(g_answer, &r) == 0 && cap_rights_contains(&out, &r) && cap_rights_contains(&r, &out));
  CHECK(cap_rights_get(g_want, &r) == 0 && cap_rights_contains(&in, &r) && cap_rights_contains(&r, &in));
  CHECK(cap_rights_get(g_zones, &r) == 0 && cap_rights_contains(&out, &r) && cap_rights_contains(&r, &out));
  CHECK(cap_rights_get(g_got, &r) == 0 && cap_rights_contains(&in, &r) && cap_rights_contains(&r, &in));
  CHECK(cap_rights_get(g_need, &r) == 0 && cap_rights_contains(&out, &r) && cap_rights_contains(&r, &out));
  CHECK(read(g_got, &c, 1) == -1 && errno == EAGAIN && write(g_need, "x", 1) == 1);
  CHECK(read(g_ask, &c, 1) == -1 && errno == EAGAIN && write(g_answer, "x", 1) == 1);      /* (they do not block, and the other ends are open) */
  CHECK(read(g_want, &c, 1) == -1 && errno == EAGAIN && write(g_zones, "x", 1) == 1);
  /* the manager keeps none of them, so each side sees the end of the other */
  for (int i = 0; i < 2; i++) CHECK(S.start.ask[i] == -1 && S.start.answer[i] == -1 && S.start.want[i] == -1 && S.start.zones[i] == -1 && S.start.got[i] == -1 && S.start.need[i] == -1 && S.start.ups[i] == -1);
}

static void the_upstreams(void) {
  printf("[TEST] the sockets to the servers whose feeds are taken: at the start, after a reload, when the host's own address has changed\n");
  char both[200];
  CHECK(turns(3000, "serve", up_note(0, "limited sent")) && up_hears(0) && count(notes("serve"), "up ") == 1);
  /* another one comes with a reload, and the program goes on; nothing is said of the one that stays */
  const pid_t p = S.g.p[0].pid;
  const int was = S.up[0].fd;
  forget("serve");
  snprintf(both, sizeof(both), "replicate f { upstreams { a 127.0.0.1 port %d; b ::1 port %d; }; }; replicate g { upstreams { b ::1 port %d; }; };\n", g_up_port[0], g_up_port[1], g_up_port[1]);
  snprintf(g_tail, sizeof(g_tail), "%s", both);
  conf("");
  ctrl_reload_say();
  CHECK(turns(3000, "serve", up_note(1, "limited sent")) && up_hears(1) && !turns(300, "serve", up_note(0, "")) && S.up[0].fd == was && S.nup == 2 && S.g.p[0].pid == p);
  /* nothing changes: no socket is made, and nothing is said */
  forget("serve");
  S.up_look_ms = 0;
  CHECK(!turns(1200, "serve", "up ") && S.up[0].fd == was);
  /* this host sends from another address now */
  S.up[0].from[3] ^= 1;
  S.up_look_ms = 0;
  CHECK(turns(3000, "serve", up_note(0, "limited sent")) && up_hears(0) && !strstr(notes("serve"), "::1"));
  /* one goes; then there is no way to the one that comes, until there is one */
  forget("serve");
  snprintf(g_tail, sizeof(g_tail), "replicate g { upstreams { b ::1 port %d; }; };\n", g_up_port[1]);
  conf("");
  ctrl_reload_say();
  CHECK(turns(3000, "serve", up_note(0, "gone")) && !strstr(notes("serve"), "::1") && S.nup == 1);
  forget("serve");
  g_no_way = true;
  snprintf(g_tail, sizeof(g_tail), "%s", both);
  conf("");
  ctrl_reload_say();
  CHECK(!turns(1500, "serve", up_note(0, "limited sent")) && S.nup == 2 && S.up[1].fd == -1 && !up_heard(0));
  g_no_way = false;
  S.up_look_ms = 0;
  CHECK(turns(3000, "serve", up_note(0, "limited sent")) && up_hears(0) && !up_heard(1));
  /* the socket cannot be limited: it is not handed over before it can */
  forget("serve");
  S.up[1].due = true;
  g_up_limit_fails = 1;
  CHECK(turns(3000, "serve", up_note(0, "limited sent")) && g_up_limit_fails == 0 && up_hears(0) && count(notes("serve"), "up ") == 1);
  /* reloads that change all of them while the program does not listen: the table does not overflow, and the last word counts */
  const server_config_t keep = g_cfg;
  server_config_t c[4];
  for (int i = 0; i < 4; i++) {
    size_t o = 0;
    for (int k = 0; k < 8; k++) o += (size_t)snprintf(g_tail + o, sizeof(g_tail) - o, "replicate f%d { upstreams { a 127.0.%d.%d port 9; b 127.1.%d.%d port 9; }; };\n", k, i, k + 1, i, k + 1);
    conf("");
    CHECK(load());
    c[i] = g_cfg;
  }
  for (int i = 0; i < 4; i++) {
    ups_take(&S, &c[i]);
    int there = 0;
    for (int k = 0; k < S.nup; k++) there += !S.up[k].gone;
    CHECK(S.nup <= CTRL_UPS_MAX && there == (i < 1 ? 16 : i == 1 ? 14 : 0));      /* (2 were there before) */
  }
  ups_go_on(&S);
  ups_take(&S, &c[3]);
  CHECK(S.nup == 16);
  g_cfg = keep;
  for (int i = 0; i < 4; i++) free_server_config_fields(&c[i]);
  snprintf(g_tail, sizeof(g_tail), "%s", both);
  conf("");
  ctrl_reload_say();
  forget("serve");
  CHECK(turns(4000, "serve", up_note(1, "limited sent")) && turns(1000, "serve", up_note(0, "limited sent")) && S.g.p[0].pid == p);
  turns(300, NULL, NULL);
  CHECK(S.nup == 2);
  (void)up_heard(0);
  (void)up_heard(1);
}

static void a_reload(void) {
  printf("[TEST] a reload: the Backend says a number, the manager reads the file\n");
  forget("serve"); forget("tx");
  conf("allow-from { 192.0.2.0/24; 198.51.100.1; };");
  ctrl_reload_say();
  ctrl_reload_say();
  CHECK(turns(3000, "serve", "set 1 100000000 20000 1 2 ") && turns(1000, "tx", "set 1 100000000 20000 1 2 "));      /* both at once: the rate is the same */
  /* nothing has changed: nothing is sent */
  forget("serve"); forget("tx");
  ctrl_reload_say();
  CHECK(!turns(1300, "serve", "set "));
  /* a higher rate: the helper first, the other one a second later; the new allow-from does not wait */
  conf("allow-from { 192.0.2.7; }; bulk-rate-limit 1G;");
  ctrl_reload_say();
  CHECK(turns(3000, "tx", "set 1 1000000000 156250 1 1 "));
  CHECK(turns(300, "serve", "set 1 100000000 20000 1 1 ") && !strstr(notes("serve"), "set 1 1000000000"));
  CHECK(turns(3000, "serve", "set 1 1000000000 156250 1 1 "));
  long long t = 0, u = 0;
  CHECK(sscanf(strstr(notes("tx"), "set 1 1000000000"), "set %*u %*u %*u %*d %*u %lld", &t) == 1 && sscanf(strstr(notes("serve"), "set 1 1000000000"), "set %*u %*u %*u %*d %*u %lld", &u) == 1 && u - t >= 900);
  /* a lower one: the other way round */
  forget("serve"); forget("tx");
  conf("allow-from { 192.0.2.7; }; bulk-rate-limit 10M;");
  ctrl_reload_say();
  CHECK(turns(3000, "serve", "set 1 10000000 20000 1 1 ") && turns(300, "tx", "set 1 1000000000 156250 1 1 ") && !strstr(notes("tx"), "set 1 10000000 ") && turns(3000, "tx", "set 1 10000000 20000 1 1 "));
  /* a file that does not parse, the block gone, a user changed: what is in force stays */
  forget("serve"); forget("tx");
  conf("allow-from { nonsense; };");
  ctrl_reload_say();
  CHECK(!turns(1300, "serve", "set "));
  FILE *const f = fopen(g_conf, "w");
  fprintf(f, "options { };\n");
  fclose(f);
  ctrl_reload_say();
  CHECK(!turns(1300, "serve", "set "));
  char l[100];
  snprintf(l, sizeof(l), "listen-on port %d { 127.0.0.1; };", g_port[0]);
  write_conf(l, "allow-from { 192.0.2.7; }; bulk-rate-limit 10M;");
  ctrl_reload_say();
  CHECK(!turns(1300, "serve", "set ") && S.nsock == 2 && child_group_running(&S.g));
}

static void end_with(const char *who, int code) {
  char p[300];
  snprintf(p, sizeof(p), "%s/exit-%s", g_top, who);
  FILE *const f = fopen(p, "w");
  fprintf(f, "%d\n", code);
  fclose(f);
}

/* two starts of both programs are in the notes, or more */
static bool started_again(int ms) {
  const unsigned long n = S.g.starts;
  const int64_t end = dns_mono_ms() + ms;
  while (S.g.starts == n && dns_mono_ms() < end) turns(20, NULL, NULL);
  return S.g.starts > n && turns(3000, "serve", "set ") && turns(3000, "tx", "set ");
}

static void ends(void) {
  printf("[TEST] both end when one does, and start again together, with the set that is in force\n");
  for (int i = 0; i < 2; i++) {
    const pid_t a = S.g.p[0].pid, b = S.g.p[1].pid;
    forget("serve"); forget("tx");
    S.g.backoff_s = 1;
    end_with(i ? "tx" : "serve", i ? 1 : 80);
    CHECK(started_again(8000) && S.g.p[0].pid != a && S.g.p[1].pid != b && kill(a, 0) != 0 && kill(b, 0) != 0);
    char c;                                /* the old pipes have ended with the program, and new ones are there */
    CHECK(read(g_ask, &c, 1) == 0 && write(g_answer, "x", 1) == -1 && take_pipes() && !take_pipes() && g_start == S.g.starts && read(g_ask, &c, 1) == -1 && write(g_answer, "x", 1) == 1);
    CHECK(count(notes("serve"), "start ") == 1 && count(notes("tx"), "start ") == 1 && strstr(notes("serve"), "set 1 10000000 20000 1 1 "));
    CHECK(turns(2000, "serve", up_note(0, "limited sent")) && turns(500, "serve", up_note(1, "limited sent")) && up_hears(0) && up_hears(1));      /* (the new one gets the same sockets) */
  }
  printf("[TEST] a socket that was connected, or lost its address, is replaced\n");
  const struct sockaddr none = { .sa_family = AF_UNSPEC };
  struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_port = htons(9), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
  for (int i = 0; i < 4; i++) {            /* (from the second one on the socket that is replaced has SO_REUSEPORT itself) */
    const int k = i == 3;
    CHECK(connect(S.udp[k], k ? (struct sockaddr *)&to6 : (struct sockaddr *)&to, k ? sizeof(to6) : sizeof(to)) == 0);
    if (i == 1) (void)connect(S.udp[k], &none, sizeof(none));
    CHECK(!udp_sound(S.udp[k], &S.addr[k]) && udp_sound(S.udp[1 - k], &S.addr[1 - k]));
    S.g.backoff_s = 1;
    end_with("serve", CTL_EXIT_SOCKET);
    CHECK(started_again(8000) && udp_sound(S.udp[k], &S.addr[k]));
    /* and it is the one that receives */
    const int c = socket(k ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    char b[8] = "";
    to.sin_port = htons((uint16_t)g_port[0]);
    to6.sin6_port = htons((uint16_t)g_port[1]);
    struct pollfd p = { S.udp[k], POLLIN, 0 };
    bool there = false;
    for (int round = 0; round < 100 && !there; round++) {   /* (again: the loopback's input queue is the host's and drops when it is full) */
      CHECK(sendto(c, "hello", 5, 0, k ? (struct sockaddr *)&to6 : (struct sockaddr *)&to, k ? sizeof(to6) : sizeof(to)) == 5);
      there = poll(&p, 1, 200) == 1;
    }
    CHECK(there && recv(S.udp[k], b, sizeof(b), MSG_DONTWAIT) == 5);
    to.sin_port = htons(9);
    to6.sin6_port = htons(9);
    close(c);
  }
  printf("[TEST] a port that another program has taken: tried again, never another address\n");
  CHECK(connect(S.udp[0], (struct sockaddr *)&to, sizeof(to)) == 0);
  S.g.backoff_s = 1;
  g_bind_fails = 1;
  forget("serve");
  const unsigned long n = S.g.starts;
  end_with("serve", CTL_EXIT_SOCKET);
  CHECK(started_again(10000) && S.g.starts == n + 1 && g_bind_fails == 0 && udp_sound(S.udp[0], &S.addr[0]));
  printf("[TEST] no descriptors for the pipes: tried again\n");
  for (int i = 1; i <= 11; i++) {
    S.g.backoff_s = 1;
    if (i <= 10) g_pipe_fails = i;
    else g_pair_fails = true;
    end_with("tx", 1);
    CHECK(started_again(10000) && g_pipe_fails == 0 && !g_pair_fails);
  }
}

/* What cannot be given to the Backend with its rights is not given at all; and one that takes nothing for a long time costs the pair, not the manager */
static void not_handed(void) {
  printf("[TEST] pipes that cannot be handed over: the pair is stopped and started again\n");
  for (int i = 1; i <= 2; i++) {
    while (take_pipes()) { }
    const unsigned long n = S.g.starts;
    S.g.backoff_s = 1;
    g_limit_fails = i;
    end_with("tx", 1);
    const int64_t end = dns_mono_ms() + 15000;
    while (S.g.starts < n + 2 && dns_mono_ms() < end) turns(20, NULL, NULL);
    CHECK(S.g.starts == n + 2 && g_limit_fails == 0 && take_pipes() && !take_pipes() && g_start == n + 2);
  }
  /* room for some starts that the Backend has not looked at */
  int fits = 0;
  const ctrl_link_msg_t m = { CTRL_LINK_MAGIC, 7 };
  while (fits < 1000) {
    const int six[CTRL_LINK_FDS] = { g_ask, g_answer, g_want, g_zones, g_got, g_need };
    if (!child_send_fds(S.link_fd, &m, sizeof(m), six, CTRL_LINK_FDS)) break;
    fits++;
  }
  printf("  (%d messages fit)\n", fits);
  CHECK(fits >= 8 && fits < 1000);
  while (take_pipes()) { }
  CHECK(turns(3000, "serve", "set "));
}

static bool is_open(int fd) { return fcntl(fd, F_GETFD) >= 0; }

static volatile sig_atomic_t g_sigio;
static void on_sigio(int sig) { (void)sig; g_sigio = 1; }

/* the manager after its fork: it closes the Backend's ends, and a word of the Backend wakes it with SIGIO.  In a child, because this process plays the Backend too */
static int manager_part(void) {
  const int say = dup(g_ctrl_reload_fd), reload = g_ctrl_reload_fd, link = g_ctrl_link_fd;
  struct sigaction sa = { .sa_handler = on_sigio };
  char c = 'r';
  if (say < 0 || sigaction(SIGIO, &sa, NULL) != 0) return 1;
  child_sup_after_fork_manager();
  if (is_open(reload) || is_open(link) || g_ctrl_reload_fd != -1 || g_ctrl_link_fd != -1 || !is_open(S.req_fd) || !is_open(S.link_fd)) return 2;
  if (g_sigio || write(say, &c, 1) != 1) return 3;
  for (int i = 0; i < 300 && !g_sigio; i++) usleep(10000);
  if (read(S.req_fd, &c, 1) != 1) return 4;     /* (the pipe is that of the real manager too: nothing is left in it) */
  if (!g_sigio) return 5;
  /* without the pipe there is one line in the log, and the poll of the manager stays */
  int p[2];
  char b[400];
  if (pipe(p) != 0 || dup2(p[1], STDERR_FILENO) < 0) return 6;
  openlog("ctrl_sup", LOG_PERROR, LOG_USER);
  close_fd(&S.req_fd);
  child_sup_after_fork_manager();
  close(p[1]);
  close(STDERR_FILENO);
  const ssize_t n = read(p[0], b, sizeof(b) - 1);
  b[n > 0 ? n : 0] = '\0';
  return strstr(b, "Cannot arm SIGIO") ? 0 : 7;
}

static void other_processes(void) {
  printf("[TEST] what the other processes of the server keep\n");
  static const child_role_t ROLE[] = { CHILD_ROLE_BACKEND, CHILD_ROLE_ROUTER, CHILD_ROLE_BROKER };
  for (int i = 0; i < 3; i++) {
    fflush(NULL);
    const pid_t p = fork();
    if (p == 0) {
      const int mine[] = { S.udp[0], S.udp[1], S.admin_fd, S.req_fd, S.link_fd, S.feed[0].fd, S.feed[1].fd, S.up_fd, S.up[0].fd, S.up[1].fd }, say = g_ctrl_reload_fd, link = g_ctrl_link_fd;
      int rc = 0;
      for (size_t k = 0; k < 10; k++) rc |= !is_open(mine[k]);
      S.g.ops->close_in_child(&S.g, ROLE[i]);
      for (size_t k = 0; k < 10; k++) rc |= is_open(mine[k]);
      rc |= is_open(say) != (ROLE[i] == CHILD_ROLE_BACKEND) || is_open(link) != (ROLE[i] == CHILD_ROLE_BACKEND);
      _exit(rc);
    }
    int st;
    CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  }
  fflush(NULL);
  const pid_t m = fork();
  if (m == 0) _exit(manager_part());
  int ms;
  CHECK(waitpid(m, &ms, 0) == m && WIFEXITED(ms));
  if (WIFEXITED(ms) && WEXITSTATUS(ms) != 0) printf("  the manager's part: %d\n", WEXITSTATUS(ms));
  CHECK(WIFEXITED(ms) && WEXITSTATUS(ms) == 0);
  /* the Backend closes its end: the manager does not turn round and round */
  close_fd(&g_ctrl_reload_fd);
  turns(1200, NULL, NULL);
  CHECK(S.req_fd == -1);
}

static void the_end(void) {
  printf("[TEST] the end of the server\n");
  child_sup_signal_all(SIGTERM);
  int st;
  for (int i = 0; i < 300 && !child_sup_all_gone(); i++) {
    const pid_t p = waitpid(-1, &st, WNOHANG);
    if (p > 0) (void)child_sup_collected(p);
    usleep(10000);
  }
  CHECK(child_sup_all_gone());
  S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
}

static void admin_socket(void) {
  char e[400], path[200], dir[200];
  struct stat st;
  printf("[TEST] the admin socket: what is there already\n");
  snprintf(dir, sizeof(dir), "%s/run", g_top);
  snprintf(path, sizeof(path), "%s/a.sock", dir);
  g_euid = geteuid();
  CHECK(stat(path, &st) == 0);             /* the server above is gone and its file is not */
  const int a = admin_open(path, e, sizeof(e));
  CHECK(a >= 0);
  CHECK(admin_open(path, e, sizeof(e)) == -1 && strstr(e, "in use by another server") && stat(path, &st) == 0);
  close(a);
  unlink(path);
  const int f = open(path, O_WRONLY | O_CREAT, 0600);
  close(f);
  CHECK(admin_open(path, e, sizeof(e)) == -1 && strstr(e, "not a socket of an earlier start") && unlink(path) == 0);
  CHECK(chmod(dir, 0777) == 0 && admin_open(path, e, sizeof(e)) == -1 && strstr(e, "must not be writable by others") && chmod(dir, 0755) == 0);
  g_euid = 12345;
  CHECK(admin_open(path, e, sizeof(e)) == -1 && strstr(e, "must belong to root"));
  g_euid = geteuid();
  char l[230];
  snprintf(l, sizeof(l), "%s/link", g_top);
  CHECK(symlink(dir, l) == 0);
  snprintf(path, sizeof(path), "%s/link/a.sock", g_top);
  CHECK(admin_open(path, e, sizeof(e)) == -1 && strstr(e, "cannot open the directory") && unlink(l) == 0);
  snprintf(path, sizeof(path), "%s/new/a.sock", g_top);
  const int n = admin_open(path, e, sizeof(e));      /* a directory that is missing is made */
  CHECK(n >= 0);
  close(n);
  snprintf(path, sizeof(path), "%s/no/such/a.sock", g_top);
  CHECK(admin_open(path, e, sizeof(e)) == -1 && strstr(e, "cannot make the directory"));
  g_bind_fails = 0;
  for (int code = 60; code < 90; code++) CHECK((exit_text(code) != NULL) == (code == 64 || (code >= 78 && code <= 84)));
}

/* h_init() as root would run it: only up to what needs root */
static void init_checks(void) {
  char e[400];
  printf("[TEST] the checks before the start\n");
  conf("");
  CHECK(load());
  static const run_identity_t same = { .has_user = true, .uid = 70001, .gid = 1 }, other = { .has_user = true, .uid = 65534, .gid = 65534 };
  child_env_t env = { &g_cfg, g_conf, &same, NULL, false };
  g_euid = 0;
  ctrl_sup_setup(&S);
  CHECK(!S.g.ops->init(&S.g, &env, e, sizeof(e)) && strstr(e, "karidns runs as"));
  env.run_id = &other;
  env.loader_id = &same;
  ctrl_sup_setup(&S);
  CHECK(!S.g.ops->init(&S.g, &env, e, sizeof(e)) && strstr(e, "database loader"));
  env.loader_id = NULL;
  ctrl_sup_setup(&S);
  env.restarted = true;                    /* after a crash the server comes up whatever is wrong here */
  CHECK(S.g.ops->init(&S.g, &env, e, sizeof(e)) && S.g.enabled && S.g.id[0]->uid == 70001 && S.g.id[1] == NULL && S.who[1].uid == 70002);
  g_bind_fails = 1;
  CHECK(S.g.ops->open(&S.g, e, sizeof(e)) && S.udp[0] == -1);
  S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
  g_pipe_fails = 1;
  CHECK(S.g.ops->open(&S.g, e, sizeof(e)) && S.req_fd == -1);
  S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
  /* ... and without a way to the Backend the pair is not started: it would never get one */
  for (int i = 0; i < 2; i++) {
    child_start_t none[2];
    g_pair_fails = i == 0;
    g_limit_fails = i == 1;
    memset(none, 0, sizeof(none));
    CHECK(S.g.ops->open(&S.g, e, sizeof(e)) && S.link_fd == -1 && g_ctrl_link_fd == -1 && !g_pair_fails && !g_limit_fails);
    CHECK(!S.g.ops->prepare(&S.g, none, e, sizeof(e)) && strstr(e, "restart the server"));
    S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
    S.restarted = false;
    g_pair_fails = i == 0;
    g_limit_fails = i == 1;
    CHECK(!S.g.ops->open(&S.g, e, sizeof(e)) && strstr(e, i ? "cannot be limited" : "no descriptors for remote-control"));
    S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
    S.restarted = true;
  }
  /* ... also when a user is not one: the pair is not started, and the reason is said each time, until the account is there or the file names another one */
  child_start_t st[2];
  server_config_t wrong = g_cfg;
  wrong.remote.user = (char *)(uintptr_t)"nobody-here";
  const child_env_t after = { &wrong, g_conf, &other, NULL, true }, first = { &wrong, g_conf, &other, NULL, false };
  ctrl_sup_setup(&S);
  CHECK(!S.g.ops->init(&S.g, &first, e, sizeof(e)) && strstr(e, "does not exist"));
  ctrl_sup_setup(&S);
  CHECK(S.g.ops->init(&S.g, &after, e, sizeof(e)) && S.g.enabled && S.no_users && !S.who[0].present);
  g_bind_fails = 1;
  CHECK(S.g.ops->open(&S.g, e, sizeof(e)) && S.link_fd >= 0 && S.udp[0] == -1);
  conf_users("nobody-here", "tx");
  memset(st, 0, sizeof(st));
  CHECK(!S.g.ops->prepare(&S.g, st, e, sizeof(e)) && strstr(e, "user 'nobody-here' does not exist") && S.no_users);
  conf_users("ctl", "tx");
  g_bind_fails = 1;                        /* (it goes on to the sockets now, and that is far enough here) */
  CHECK(!S.g.ops->prepare(&S.g, st, e, sizeof(e)) && strstr(e, "cannot bind") && !S.no_users && S.id.uid == 70001 && S.g.id[0]->uid == 70001 && S.who[1].uid == 70002);
  S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
  /* not started as root any more: DNS comes up, and the pair says why it does not */
  g_euid = 1001;
  ctrl_sup_setup(&S);
  CHECK(S.g.ops->init(&S.g, &env, e, sizeof(e)) && S.g.enabled && !S.g.ops->prepare(&S.g, st, e, sizeof(e)) && strstr(e, "started as root"));
  g_euid = 0;
  S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
  env.restarted = false;
  if (geteuid() == 0) {                    /* (the programs and the directory have to belong to root) */
    ctrl_sup_setup(&S);
    CHECK(S.g.ops->init(&S.g, &env, e, sizeof(e)));
    g_bind_fails = 2;
    ctrl_sup_setup(&S);
    CHECK(!S.g.ops->init(&S.g, &env, e, sizeof(e)) && strstr(e, "cannot bind UDP ::1"));
    g_bind_fails = 1;
    ctrl_sup_setup(&S);
    S.g.enabled = true;
    S.nsock = 1;
    S.addr[0] = g_cfg.remote.listen[0];
    CHECK(!S.g.ops->open(&S.g, e, sizeof(e)) && strstr(e, "cannot bind UDP"));
    S.g.ops->close_in_child(&S.g, CHILD_ROLE_ROUTER);
  } else {
    ctrl_sup_setup(&S);
    CHECK(!S.g.ops->init(&S.g, &env, e, sizeof(e)));
  }
  free_server_config_fields(&g_cfg);
}

int main(int argc, char **argv) {
  if (argc > 1 && (strcmp(argv[1], "serve") == 0 || strcmp(argv[1], "--link") == 0)) {
    /* the directory of the notes is that of the program: the environment is empty.  argv[0] is only a name, so it stands in the arguments or beside the copy that runs */
    char dir[300] = "";
    for (int i = 1; i + 1 < argc; i++) if (strcmp(argv[i], "--state-dir") == 0) snprintf(dir, sizeof(dir), "%.*s", (int)(strlen(argv[i + 1]) - 6), argv[i + 1]);
    if (!dir[0]) {                         /* the helper: its manager's directory, by the number of the manager */
      for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--manager-pid") != 0) continue;
        char p[100];
        snprintf(p, sizeof(p), "/tmp/ctrl_sup.%s", argv[i + 1]);
        const ssize_t n = readlink(p, dir, sizeof(dir) - 1);
        dir[n > 0 ? n : 0] = '\0';
      }
    }
    return program(argc, argv, dir);
  }
  printf("Running tests of the manager's side of the remote control channel...\n");
  signal(SIGPIPE, SIG_IGN);
  g_port[0] = free_port();
  g_port[1] = free_port();
  char p[300], l[100];
  if (!mkdtemp(g_top) || !realpath(argv[0], g_self)) return 1;
  chmod(g_top, 0755);
  snprintf(l, sizeof(l), "/tmp/ctrl_sup.%d", (int)getpid());
  unlink(l);
  if (symlink(g_top, l) != 0) return 1;
  snprintf(g_conf, sizeof(g_conf), "%s/k.conf", g_top);
  snprintf(p, sizeof(p), "%s/run", g_top);
  mkdir(p, 0755);
  for (int i = 0; i < 2; i++) {
    snprintf(g_prog[i], sizeof(g_prog[i]), "%s/%s", g_top, i ? "karidns-ctrl-tx" : "karidns-ctrl");
    snprintf(p, sizeof(p), "cp %s %s && chmod 755 %s", g_self, g_prog[i], g_prog[i]);
    if (system(p) != 0) return 1;
  }
  refused();
  init_checks();
  a_start();
  the_pipes();
  the_upstreams();
  a_reload();
  ends();
  not_handed();
  other_processes();
  the_end();
  free_server_config_fields(&g_cfg);
  admin_socket();
  snprintf(p, sizeof(p), "rm -rf %s %s", g_top, l);
  if (system(p) != 0) g_fails++;
  printf("[*] %d checks, %d failed\n", g_checks, g_fails);
  printf(g_fails ? "[FAIL] ctrl_sup\n" : "[PASS] ctrl_sup\n");
  return g_fails != 0;
}
