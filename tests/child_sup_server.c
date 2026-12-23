/*
 * child_sup_server.c - a helper program for the real karidns (make karidns-childtest; tests/run_child_sup_test.sh), to see that main() calls every hook of dns_child_sup.h
 * where it has to.  It registers itself before main(): the server is the released one but for this file.
 *
 * KARIDNS_CHILDTEST is a directory (unset: no helper).  In it: `prog`, the program (a copy of test_child_sup); `mode`, what it does at the next start (its --child argument);
 * `refuse` / `openfail`, files that make the start of the server fail in init() / open().  The helper holds a UDP port, made without SO_REUSEPORT as the control channel's is: while
 * any process of the old server has it, the next image cannot start.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>
#include "dns_child_sup.h"

static const char *g_dir;
static int g_first = -1;                   /* the manager's, made in init(): the broker, which is forked before open(), has a copy of this one */
static int g_mgr = -1, g_be = -1, g_udp = -1;       /* the manager's, the Backend's, and one that the program shares with the manager */

static const char *in_dir(const char *name) {
  static char p[PATH_MAX];
  snprintf(p, sizeof(p), "%s/%s", g_dir, name);
  return p;
}

static void shut(int *fd) {
  if (*fd >= 0) close(*fd);
  *fd = -1;
}

static bool t_init(child_group_t *g, const child_env_t *env, char *err, size_t errlen) {
  g_dir = getenv("KARIDNS_CHILDTEST");
  if (!g_dir) return true;
  if (access(in_dir("refuse"), F_OK) == 0) {
    snprintf(err, errlen, "the test helper does not want %s", env->config_path);
    return false;
  }
  snprintf(g->path[0], sizeof(g->path[0]), "%s", in_dir("prog"));
  g->id[0] = env->run_id;
  g_first = open(in_dir("init.mgr.mark"), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  g->enabled = true;
  return child_group_check(g, err, errlen);
}

static bool t_open(child_group_t *g, char *err, size_t errlen) {
  struct sockaddr_in a;
  (void)g;
  g_mgr = open(in_dir("mgr.mark"), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  g_be = open(in_dir("be.mark"), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
  g_udp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons((uint16_t)atoi(getenv("KARIDNS_CHILDTEST_PORT")));
  if (access(in_dir("openfail"), F_OK) == 0) errno = EPERM;
  else if (g_mgr >= 0 && g_be >= 0 && g_udp >= 0 && bind(g_udp, (struct sockaddr *)&a, sizeof(a)) == 0) return true;
  snprintf(err, errlen, "the test helper has no sockets: %s", strerror(errno));
  return false;
}

static void t_after_fork(child_group_t *g) {
  (void)g;
  shut(&g_be);
}

static void t_close(child_group_t *g, child_role_t role) {
  (void)g;
  shut(&g_first);
  shut(&g_mgr);
  shut(&g_udp);
  if (role != CHILD_ROLE_BACKEND) shut(&g_be);
}

static bool t_prepare(child_group_t *g, child_start_t *st, char *err, size_t errlen) {
  char mode[60] = "", *sp;
  FILE *f = fopen(in_dir("mode"), "r");
  (void)g;
  if (!f || !fgets(mode, sizeof(mode), f)) {
    snprintf(err, errlen, "no mode: %s", strerror(errno));
    if (f) fclose(f);
    return false;
  }
  fclose(f);
  mode[strcspn(mode, "\n")] = '\0';
  if ((sp = strchr(mode, ' '))) *sp++ = '\0';
  child_arg(st, "--child");
  child_arg(st, "%s", mode);
  if (sp) child_arg(st, "%s", sp);
  child_fd(st, g_udp, NULL);
  return true;
}

static void t_ended(child_group_t *g) { syslog(LOG_NOTICE, "[Manager] the test helper is collected (start %lu)", g->starts); }

static const child_ops_t k_ops = { .init = t_init, .open = t_open, .after_fork_manager = t_after_fork, .close_in_child = t_close, .prepare = t_prepare, .ended = t_ended };
static const child_prog_t k_prog = {
  .name = "test-helper", .log = { "[HELPER]", "the test helper", LOGC_NETWORK, LOG_ERR }, .lim = { .nproc = CHILD_LIMIT(0), .nofile = CHILD_LIMIT(64), .core = CHILD_LIMIT(0), .as = CHILD_LIMIT(RLIM_INFINITY), .no_new_privs = CHILD_NNP_ON }, .nice = 0, .exit_text = NULL,
};
static child_group_t g_test = { .name = "test-helper", .codes = { .stopped = "test.helper.stopped", .unusable = "test.helper.unusable" }, .ops = &k_ops, .n = 1, .prog = { &k_prog }, .stop_ms = 2000 };

__attribute__((constructor)) static void t_register(void) {
  if (!child_sup_register(&g_test)) abort();
}
