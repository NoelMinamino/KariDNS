#ifndef DNS_RESTART_H
#define DNS_RESTART_H

/*
 * dns_restart.h - options { restart-on-crash yes; } (0.8 A4): the manager runs itself again, with the same PID, after the Backend, a router or the
 * connect broker crashed.
 *
 * The manager stops the other children as always, collects them, waits (the pid file stays locked meanwhile) and calls execvp() on its own binary.
 * How often it did so goes to the new image in one environment variable, which that image removes before it does anything else.  At most
 * RESTART_MAX restarts in RESTART_WINDOW_S seconds; the crash after that ends the server.  Nothing here logs: the manager does (dns_server_core.c).
 */

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RESTART_MAX 5
#define RESTART_WINDOW_S 600
#define RESTART_ENV "KARIDNS_RESTART_STATE"
#define RESTART_PID_FILE_MAX 1024      /* as g_pid_file_path */
#define RESTART_ENV_LEN (160 + RESTART_PID_FILE_MAX)      /* the longest text restart_env_format() writes, with its NUL */

/* What the next image gets: the restarts of the last RESTART_WINDOW_S seconds, oldest first (CLOCK_MONOTONIC seconds: a step of the wall clock does not
 * matter), and the PID file */
typedef struct {
  int n;
  int64_t at[RESTART_MAX];
  char pid_file[RESTART_PID_FILE_MAX]; /* the PID file the last image left for the next one, absolute; "": none */
} restart_hist_t;

/* What the ends of the children (the Backend, the routers, the broker) say about a restart */
typedef struct {
  bool crashed;                        /* one died by a signal (not SIGKILL / SIGTERM / SIGINT) or exited with a non-zero status */
  bool killed;                         /* one died by a SIGKILL that the manager did not send (an operator, the kernel out of memory) */
  bool stopped;                        /* a stop was asked for: karictl stop, or the Backend was the first to end, with status 0 */
} restart_watch_t;

/* One child was collected.  first_backend: it is the Backend, and no child ended before it; we_killed: the manager has sent SIGKILL */
void restart_watch_note(restart_watch_t *w, int status, bool first_backend, bool we_killed);
/* true: the server ended by a crash and by nothing else */
bool restart_watch_wanted(const restart_watch_t *w);

/* A crash at now_s: notes the restart in h and returns the seconds to wait before it (1, 2, 4, 8, 16), or -1 when RESTART_MAX restarts are less than
 * RESTART_WINDOW_S old (h is not changed but for the restarts that are too old to count) */
int restart_plan(restart_hist_t *h, int64_t now_s);

/* h as text for the process pid ("1:<pid>:<t>[,<t>...][:<pid file>]"), and back.  The parse takes only what the format writes: this version, this pid,
 * 1 to RESTART_MAX times in order and none after now_s, an absolute path.  false: h is empty */
bool restart_env_format(const restart_hist_t *h, pid_t pid, char *buf, size_t cap);
bool restart_env_parse(const char *text, pid_t pid, int64_t now_s, restart_hist_t *h);
/* RESTART_ENV of this process: removed from the environment in every case; true: this image was started by restart_exec() of this very process */
bool restart_env_take(restart_hist_t *h);

/* Removes the PID file path when it is a regular file that holds pid and nobody has locked it */
void restart_pid_file_drop(const char *path, pid_t pid);
/* The same with h->pid_file when this process exits: a restarted server that is refused before it has taken its PID file (a configuration that was broken
 * since) leaves none behind */
void restart_pid_file_at_exit(const restart_hist_t *h);

int64_t restart_now_s(void);
/* The path of the running binary, for restart_exec(); argv0 when the system does not tell */
void restart_self_path(const char *argv0, char *buf, size_t cap);

/* Waits ms milliseconds.  false: *stop was set or a SIGTERM / SIGINT came (at once).  SIGHUP is ignored.  true: the time is over, and SIGTERM / SIGINT
 * stay blocked for restart_exec() */
bool restart_backoff_wait(int ms, const volatile sig_atomic_t *stop);
/* Runs path with argv in this process: back in the directory cwd, with the signal mask `mask`, no descriptor above standard error, and h in RESTART_ENV.
 * SIGHUP is ignored until the new image has its handler.  Returns only when it failed, with the errno of the failure and in *what the step that failed
 * (the descriptors are still open then where the system has close_range(2)) */
int restart_exec(const char *path, char *const argv[], const char *cwd, const sigset_t *mask, const restart_hist_t *h, const char **what);

#endif
