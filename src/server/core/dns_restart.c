/* dns_restart.c - the restart of the server after a crash (0.8 A4; see dns_restart.h) */
#include "dns_restart.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif

void restart_watch_note(restart_watch_t *w, int status, bool first_backend, bool we_killed) {
  if (WIFSIGNALED(status)) {
    /* (the signal number decides: si_code is CLD_KILLED for a crash and for a kill alike) */
    const int sig = WTERMSIG(status);
    if (sig == SIGKILL) {
      if (!we_killed) w->killed = true;
    } else if (sig != SIGTERM && sig != SIGINT) {
      w->crashed = true;
    }
  } else if (WIFEXITED(status)) {
    if (WEXITSTATUS(status) != 0) w->crashed = true;
    else if (first_backend) w->stopped = true;
  }
}

bool restart_watch_wanted(const restart_watch_t *w) { return w->crashed && !w->killed && !w->stopped; }

int restart_plan(restart_hist_t *h, int64_t now_s) {
  int k = 0;
  for (int i = 0; i < h->n; i++)
    if (now_s - h->at[i] < RESTART_WINDOW_S) h->at[k++] = h->at[i];
  h->n = k;
  if (k >= RESTART_MAX) return -1;
  h->at[h->n++] = now_s;
  return 1 << k;
}

bool restart_env_format(const restart_hist_t *h, pid_t pid, char *buf, size_t cap) {
  int n = snprintf(buf, cap, "1:%d", (int)pid);
  for (int i = 0; i < h->n && n > 0 && (size_t)n < cap; i++) {
    const int m = snprintf(buf + n, cap - (size_t)n, "%c%" PRId64, i == 0 ? ':' : ',', h->at[i]);
    n = m < 0 ? m : n + m;
  }
  if (h->pid_file[0] && n > 0 && (size_t)n < cap) {
    const int m = snprintf(buf + n, cap - (size_t)n, ":%s", h->pid_file);
    n = m < 0 ? m : n + m;
  }
  return n > 0 && (size_t)n < cap;
}

/* A decimal number at *p, digits only (no sign, no blank) and at most max; *p moves behind it */
static bool take_number(const char **p, int64_t max, int64_t *out) {
  const char *s = *p;
  int64_t v = 0;
  if (*s < '0' || *s > '9') return false;
  for (; *s >= '0' && *s <= '9'; s++) {
    const int d = *s - '0';
    if (v > (max - d) / 10) return false;
    v = v * 10 + d;
  }
  *p = s;
  *out = v;
  return true;
}

bool restart_env_parse(const char *text, pid_t pid, int64_t now_s, restart_hist_t *h) {
  int64_t v;
  restart_hist_t got = { 0 };
  memset(h, 0, sizeof(*h));
  if (!text || strncmp(text, "1:", 2) != 0) return false;
  text += 2;
  if (!take_number(&text, INT32_MAX, &v) || v != (int64_t)pid || *text != ':') return false;
  do {
    text++;                                                   /* the ':' or the ',' */
    if (got.n == RESTART_MAX || !take_number(&text, INT64_MAX / 2, &v) || v > now_s || (got.n > 0 && v < got.at[got.n - 1])) return false;
    got.at[got.n++] = v;
  } while (*text == ',');
  if (*text == ':') {                                         /* the PID file: an absolute path, up to the end of the text */
    const size_t len = strlen(++text);
    if (*text != '/' || len >= sizeof(got.pid_file)) return false;
    memcpy(got.pid_file, text, len + 1);
  } else if (*text != '\0') return false;
  *h = got;
  return true;
}

bool restart_env_take(restart_hist_t *h) {
  const bool ok = restart_env_parse(getenv(RESTART_ENV), getpid(), restart_now_s(), h);
  unsetenv(RESTART_ENV);
  return ok;
}

void restart_pid_file_drop(const char *path, pid_t pid) {
  struct stat st, now;
  char is[32], want[32];
  if (!path[0]) return;
  const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return;
  snprintf(want, sizeof(want), "%d\n", (int)pid);
  /* (with the lock held no other server takes the file between the look and the unlink) */
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && flock(fd, LOCK_EX | LOCK_NB) == 0) {
    const ssize_t n = read(fd, is, sizeof(is) - 1);
    is[n > 0 ? n : 0] = '\0';
    if (strcmp(is, want) == 0 && lstat(path, &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino) unlink(path);
  }
  close(fd);
}

static char g_drop_path[RESTART_PID_FILE_MAX];
static pid_t g_drop_pid;

static void drop_at_exit(void) {
  if (getpid() == g_drop_pid) restart_pid_file_drop(g_drop_path, g_drop_pid);      /* (not in a child, which may be in the sandbox) */
}

void restart_pid_file_at_exit(const restart_hist_t *h) {
  if (!h->pid_file[0]) return;
  memcpy(g_drop_path, h->pid_file, sizeof(g_drop_path));
  g_drop_pid = getpid();
  atexit(drop_at_exit);
}

int64_t restart_now_s(void) {
  struct timespec ts = { 0, 0 };
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec;
}

void restart_self_path(const char *argv0, char *buf, size_t cap) {
#ifdef __FreeBSD__
  const int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
  size_t len = cap;
  if (sysctl(mib, 4, buf, &len, NULL, 0) == 0 && len > 1) return;
#endif
  snprintf(buf, cap, "%s", argv0 ? argv0 : "");
}

bool restart_backoff_wait(int ms, const volatile sig_atomic_t *stop) {
  sigset_t set;
  sigemptyset(&set);
  sigaddset(&set, SIGTERM);
  sigaddset(&set, SIGINT);
  sigaddset(&set, SIGHUP);
  sigprocmask(SIG_BLOCK, &set, NULL);                          /* (from here on a stop stays pending: none is lost between the test and the wait) */
  struct timespec now, end;
  clock_gettime(CLOCK_MONOTONIC, &end);
  end.tv_sec += ms / 1000;
  end.tv_nsec += (long)(ms % 1000) * 1000000L;
  if (end.tv_nsec >= 1000000000L) {
    end.tv_sec++;
    end.tv_nsec -= 1000000000L;
  }
  for (;;) {
    if (*stop) return false;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t left = (int64_t)(end.tv_sec - now.tv_sec) * 1000000000 + (end.tv_nsec - now.tv_nsec);
    if (left < 0) left = 0;                                    /* (one last look at what is pending) */
    const struct timespec nap = { .tv_sec = (time_t)(left / 1000000000), .tv_nsec = (long)(left % 1000000000) };
    const int sig = sigtimedwait(&set, NULL, &nap);
    if (sig == SIGTERM || sig == SIGINT) return false;
    if (sig < 0 && errno == EAGAIN && left == 0) return true;
  }
}

int restart_exec(const char *path, char *const argv[], const char *cwd, const sigset_t *mask, const restart_hist_t *h, const char **what) {
  char env[RESTART_ENV_LEN];
  /* the directory of the first start: the names on the command line (the configuration file, -P) are relative to it, not to options { directory } */
  *what = "the directory it was started in is not known";
  if (!cwd[0]) return ENOENT;
  *what = "cannot go back to the directory it was started in";
  if (chdir(cwd) != 0) return errno;
  *what = "cannot hand its state to the new image";
  if (!restart_env_format(h, getpid(), env, sizeof(env))) return EOVERFLOW;
  if (setenv(RESTART_ENV, env, 1) != 0) return errno;
  *what = "cannot execute the program";
  /* no descriptor of this image reaches the next one (the lock of the pid file goes with its descriptor, and the next image takes it again) */
#ifdef CLOSE_RANGE_CLOEXEC
  if (close_range(STDERR_FILENO + 1, ~0U, CLOSE_RANGE_CLOEXEC) != 0)
#endif
    closefrom(STDERR_FILENO + 1);
  /* a stop that comes now ends the process (the default action, before and after the exec): the handler of this image would only set a flag that
   * the exec forgets */
  signal(SIGTERM, SIG_DFL);
  signal(SIGINT, SIG_DFL);
  /* a reload that comes now must not end it: ignored, also in the next image until that one has its handler (an ignored signal stays ignored
   * across the exec, a handler becomes the default action) */
  signal(SIGHUP, SIG_IGN);
  sigprocmask(SIG_SETMASK, mask, NULL);
  execvp(path, argv);
  const int e = errno;
  unsetenv(RESTART_ENV);
  return e;
}
