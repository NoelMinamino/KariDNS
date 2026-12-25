#ifndef DNS_CHILD_SUP_H
#define DNS_CHILD_SUP_H

/*
 * dns_child_sup.h - the helper programs of the manager whose end is not the end of the server (0.8 A3): started with fork() and exec, limited, their messages read,
 * started again with growing waits, stopped with the server.  First user: karidns-tls (dns_tls_sup.c).
 *
 * A child_group_t is one program, or two that live and die together: if one ends, the other is stopped, and both start again when both are collected.  A helper fills
 * the constant part (child_prog_t, child_ops_t) and registers its group; the manager's main() calls the child_sup_*() functions below for every group of the list, so a new
 * helper adds a registration and no code in main().  Without a group each of them is a loop over nothing.
 *
 * karidns-dbloader (dns_db_supervisor.c) and the plugins (dns_plugin_sup.c) have supervisors of their own; the loader shares the reader of the messages (dns_child_log.h).
 * Only the manager calls these functions, from one thread; child_sup_close_in_child() is for the other processes, right after their fork.
 *
 * No descriptor may come back: the manager takes nothing from a program but octets, so that one that misbehaves cannot hold it up.  For every channel between processes that do not
 * trust each other the same:
 *   - the less trusted side writes to a pipe, to shared memory with a bell (eventfd), or to nothing.  It never gets a unix socket that it can send on, whoever has the other end:
 *     the manager holds both until they are handed over, and would close what lies in them (a unix socket that listens is not meant);
 *   - a unix socket is there for the descriptors that the more trusted side hands over.  It is one-way: child_dgram_pair() shuts the other direction, and the receiver has the
 *     rights to receive (CAP_READ, CAP_EVENT) and no more;
 *   - every descriptor of a program is given with the rights it needs, limited before the exec (child_fd(), child_start_t.log_rights).
 * child_fd() refuses a unix socket that can be sent on.  A record of PIPE_BUF (512) octets or less is written to a pipe at once or not at all.  For the ends of the Backend, which is
 * not started here, the helper sees to it itself (dns_tls_sup.c: the requests for a reload come on a pipe; dns_plugin_msg.h: longer records in cells).
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/capsicum.h>
#include <sys/resource.h>
#include <sys/types.h>
#include "dns_child_log.h"
#include "dns_config_parser.h"
#include "dns_priv_sandbox.h"

#define CHILD_GROUPS_MAX 8
#define CHILD_PAIR_MAX 2                   /* programs of a group */
#define CHILD_FDS_MAX 48                   /* descriptors a program is given, besides 0, 1 and 2 */
#define CHILD_ARGS_MAX 32
#define CHILD_ARG_TEXT 2048
#define CHILD_HAND_FDS_MAX 40              /* descriptors of one message to the Backend */
#define CHILD_HAND_MSG_MAX 64
#define CHILD_BACKOFF_MAX_S 60
#define CHILD_UPTIME_RESET_MS (10 * 60 * 1000)
#define CHILD_HAND_MS 5000                 /* so long the Backend's part of a start is offered again while the Backend's socket is full */

/* ---- what is constant about a program ---- */

/* The limits of a program (setrlimit(), procctl()), set after the change of user and before the exec, never above the hard limit of the system; one that cannot be set ends
 * the child before the exec.  Written with designated initializers.  The zero value of a field is "not set": the program keeps what the manager has.  Whoever adds a program has
 * to decide about the first five: one that is not set is a refused start (child_group_check()), and "no limit" is written as CHILD_LIMIT(RLIM_INFINITY).  A field that is added
 * later stays optional, so that it does not touch the programs there are.
 * What none of them stops: the pages of a memfd that is not mapped.  No limit does without a setting of the system (vm.overcommit, kern.racct.enable). */
typedef struct {
  bool set;
  rlim_t v;
} child_limit_t;
#define CHILD_LIMIT(n) { .set = true, .v = (n) }
enum { CHILD_NNP_ON = 1, CHILD_NNP_OFF = 2 };
typedef struct {
  child_limit_t nproc;                     /* 0: it cannot fork (not even in capability mode), so a SIGKILL is the end of all of its code.  Not in force for root */
  child_limit_t nofile;
  child_limit_t core;                      /* 0 for a program that holds keys */
  child_limit_t as;                        /* mapped memory.  Not set in sanitizer builds, whose shadow memory needs terabytes */
  int no_new_privs;                        /* CHILD_NNP_ON: no privilege through a setuid file any more; CHILD_NNP_OFF */
  child_limit_t sbsize;                    /* optional: the buffers of its own sockets.  It also stops the automatic growth of the send buffers: measure before it is set */
} child_limits_t;

/* The error codes of its lines in the log of the manager (dns_error_codes.h, docs/errors.md): written once here, as literals, and put in front by dns_child_sup.c
 * (tests/check_error_codes.pl reads both) */
typedef struct {
  const char *stopped;                     /* it ended by itself, was killed, or had to be stopped; it is started again */
  const char *unusable;                    /* it cannot be started */
} child_codes_t;

typedef struct {
  const char *name;                        /* "karidns-tls": argv[0], and in the log */
  child_log_src_t log;                     /* its messages: tag, name, category, highest priority */
  child_limits_t lim;
  int nice;                                /* added to the manager's; 0: none */
  bool own_drop;                           /* it is started as root and gives root up itself (it needs it, for chroot() say).  Without this a start as root without g->id[] is refused */
  bool log_nonblock;                       /* the writing end of its messages does not block: a manager that does not read (stopped, swapped out) loses lines and does not hold the program
                                            * up.  It cannot set that itself: its descriptor has the right to write and no other */
  const char *(*exit_text)(int code);      /* what an exit code means, for the log; NULL, or NULL returned: nothing is added */
} child_prog_t;

/* ---- one start ---- */

typedef struct {
  int fd;                                  /* the manager's; it stays open there */
  const cap_rights_t *rights;              /* the rights of the program's copy, limited before the exec; NULL: those of fd */
} child_fd_t;

/* What ops->prepare() fills for one program; all zero before.  The program gets fd[i] as descriptor 3 + i, 0 and 1 as /dev/null, 2 as the pipe of its messages, an environment with
 * TZ alone, "/" as its directory, and argv: name, the arguments of child_arg(), "--manager-pid", N. */
typedef struct {
  int nfd;
  child_fd_t fd[CHILD_FDS_MAX];
  const cap_rights_t *log_rights;          /* of descriptor 2; NULL: all */
  int argc;
  size_t used;
  const char *arg[CHILD_ARGS_MAX];
  char text[CHILD_ARG_TEXT];
  const char *refused;                     /* why the start is refused (an argument that did not fit, a descriptor that is not to be given); NULL: it is not */
} child_start_t;
void child_arg(child_start_t *st, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* The next descriptor of the program.  A number that is not open, and a unix socket that the program could send on, are a refused start */
void child_fd(child_start_t *st, int fd, const cap_rights_t *rights);

/* ---- the group ---- */

typedef enum { CHILD_ROLE_BACKEND, CHILD_ROLE_ROUTER, CHILD_ROLE_BROKER } child_role_t;

/* What the helpers are told when the server starts */
typedef struct {
  const server_config_t *cfg;
  const char *config_path;
  const run_identity_t *run_id;            /* options { user / group } */
  const run_identity_t *loader_id;         /* karidns-dbloader's; NULL: there is none */
  bool restarted;                          /* restart-on-crash: this server ran before.  What a first start refuses must not keep it down now */
} child_env_t;

typedef struct child_group child_group_t;

/* The helper's side.  Any of them may be NULL but prepare() */
typedef struct {
  /* Before daemonize(): everything that can refuse the start is checked here, where the terminal still sees the reason: files, users, paths, addresses.  Sets g->enabled when
   * there is something to run, g->path[] and g->id[].  false: err */
  bool (*init)(child_group_t *g, const child_env_t *env, char *err, size_t errlen);
  /* As root, before the Backend is forked: listeners and the sockets between the Backend and the manager.  false: err, the server does not start */
  bool (*open)(child_group_t *g, char *err, size_t errlen);
  void (*after_fork_manager)(child_group_t *g);                 /* in the manager: the Backend's ends are closed */
  void (*close_in_child)(child_group_t *g, child_role_t role);  /* in the Backend, a router or the broker: closes what is not for it (the broker is forked before open()) */
  /* A start: st[i] for program i.  false: err is logged, the start is tried again after the wait */
  bool (*prepare)(child_group_t *g, child_start_t st[CHILD_PAIR_MAX], char *err, size_t errlen);
  /* ok: every program was forked; now the Backend gets its part (child_group_hand()).  false: it did not come to that (no descriptors, no process): what prepare() made is closed.
   * In both cases the programs' ends are closed here.  Called once for every prepare() that returned true */
  void (*started)(child_group_t *g, bool ok);
  void (*ended)(child_group_t *g);                              /* every program of the group is collected (after a start that was `ok`) */
  void (*tick)(child_group_t *g);                               /* once in every turn of the manager's loop, before a start that is due */
  int (*wait_ms)(const child_group_t *g);                       /* how long the loop may sleep; -1: no limit of its own */
} child_ops_t;

typedef struct {
  pid_t pid;                               /* 0: not running (or collected) */
  int status;                              /* of its last end, as waitpid() gave it: for ops->ended() and the next ops->prepare() */
  int log_fd;                              /* its messages, -1: none */
  child_logrd_t log_rd;
} child_proc_t;

struct child_group {
  /* set by the helper before the registration ... */
  const char *name;                        /* in the log: "karidns-tls" */
  child_codes_t codes;
  const child_ops_t *ops;
  int n;                                   /* programs: 1 or 2 */
  const child_prog_t *prog[CHILD_PAIR_MAX];
  int stop_ms;                             /* a program that was asked to end (SIGTERM) is killed after this */
  void *ctx;                               /* the helper's own */
  /* ... and by ops->init() */
  bool enabled;                            /* false: nothing below is used, and nothing is started */
  char path[CHILD_PAIR_MAX][PATH_MAX];     /* checked at every start: owned by root (or by the manager's user), not writable by others */
  const run_identity_t *id[CHILD_PAIR_MAX];  /* who it runs as; NULL: not changed (child_prog_t.own_drop) */
  /* the state */
  child_proc_t p[CHILD_PAIR_MAX];
  bool up;                                 /* started, and not yet all collected */
  bool served;                             /* that start was `ok`: ops->ended() is owed */
  bool stopping;                           /* it was told to end; no program of it counts as running */
  bool killed;                             /* with SIGKILL */
  bool shutdown;                           /* the server ends: nothing is started again */
  int64_t kill_at_ms;                      /* stopping: SIGKILL then */
  bool restart_pending;
  bool no_start;                           /* the last start came to nothing: no program ran, so ops->ended() did not say so */
  int64_t started_ms, restart_at_ms;
  unsigned backoff_s;                      /* the wait after the next end */
  unsigned long starts;
  struct {                                 /* the Backend's part of this start, while its socket is full */
    bool wanted;
    int sock, nfd, fd[CHILD_HAND_FDS_MAX];
    size_t len;
    unsigned char msg[CHILD_HAND_MSG_MAX];
    int64_t until_ms;
  } hand;
};

/* Every program of g can be executed, and its limits are written.  For ops->init() */
bool child_group_check(const child_group_t *g, char *err, size_t errlen);
/* For ops->init(): program 0 runs once, now, with the descriptors and arguments of st and with everything else as in a start (user, limits, an empty environment), and its end is waited for, ms at most
 * (then it is killed).  Its exit status, or -1: it could not be run, or was killed (said).  said: its first line of severity error, without the severity and the "[Prefix] (code) ", or why -1 */
int child_group_once(child_group_t *g, const child_start_t *st, int ms, char *said, size_t len);
/* The Backend's part of a start, in ops->started(ok): one message with nfd descriptors on sock (SOCK_DGRAM or SOCK_SEQPACKET).  The descriptors are taken over: closed when they are sent,
 * or given up.  When the socket is full the message is tried again in every turn; after CHILD_HAND_MS, or at any other error, the group is killed (its end leads to the next start).  false: that happened now,
 * or the group does not run (nothing is sent for a program that is gone or was told to end) */
bool child_group_hand(child_group_t *g, int sock, const void *msg, size_t len, const int *fds, int nfd);
/* The programs are asked to end (SIGTERM, SIGKILL after stop_ms), and started again after the wait.  why: logged as an error; NULL: nothing is logged */
void child_group_stop(child_group_t *g, const char *why);
/* The same, with SIGKILL at once: for a program that broke the rules */
void child_group_kill(child_group_t *g, const char *why);
/* All programs run, and none was told to end */
bool child_group_running(const child_group_t *g);

/* ---- for the manager's main(): every registered group ---- */

/* false: the list is full, or g is not complete (a mistake of the program) */
bool child_sup_register(child_group_t *g);
bool child_sup_init_all(const child_env_t *env, char *err, size_t errlen);
bool child_sup_open_all(char *err, size_t errlen);
void child_sup_after_fork_manager(void);
void child_sup_close_in_child(child_role_t role);
void child_sup_start_all(void);
/* A child of the manager was collected.  true: it was one of a group (logged; a start is scheduled): not the end of the server */
bool child_sup_exited(pid_t pid, int status);
/* The turn of the loop.  true: more messages wait */
bool child_sup_tick_all(void);
int child_sup_wait_ms(void);               /* -1: no limit */
/* The shutdown.  SIGTERM: to every program, and none is started again; SIGKILL: to those that are left, with a line for each the first time.  It is sent again until they are
 * collected: one alone does not always end a process that is closing its descriptors */
void child_sup_signal_all(int sig);
/* While the server ends: true: pid was one of a group (its messages are read to the end; its status decides nothing) */
bool child_sup_collected(pid_t pid);
bool child_sup_all_gone(void);

/* ---- parts that a helper needs too ---- */

/* Two non-blocking close-on-exec SOCK_DGRAM sockets, one-way: p[0] sends, p[1] can only receive (the rule above).  Room for `room` octets of messages.  false: errno.
 * A message that does not fit now and one that never will are the same ENOBUFS: `room` is chosen from the largest record.  There is no end of the stream: a reader is not told that the
 * sender is gone; a sender gets ECONNRESET once, then EDESTADDRREQ, never EPIPE */
bool child_dgram_pair(int p[2], int room);
/* One message with nfd descriptors, without waiting.  false: errno (EAGAIN or ENOBUFS: the socket is full) */
bool child_send_fds(int sock, const void *msg, size_t len, const int *fds, int nfd);
/* Data on fd wakes the manager's loop (SIGIO) */
bool child_fd_sigio(int fd);

/* A configuration that is read again because the Backend says that it has taken a new one: at most once in CHILD_REREAD_MS, whatever the Backend sends.  A number in the answer
 * (`loaded`) is only ever that of a request whose file was really read */
#define CHILD_REREAD_MS 1000
typedef struct {
  bool wanted;
  uint32_t asked, loaded;                  /* the number of the last request, and of the last one that was served */
  int64_t read_ms;                         /* when; 0: never */
} child_reread_t;
void child_reread_ask(child_reread_t *r, uint32_t seq);
/* true: the file is to be read now (noted as done) */
bool child_reread_due(child_reread_t *r);
int child_reread_wait_ms(const child_reread_t *r);              /* -1: nothing is wanted */
/* The configuration file, read by the manager.  The Backend has said what there is to say about the text.  NULL: it cannot be read or does not parse (logged with tag).
 * The caller frees it with free_server_config_fields() and free() */
server_config_t *child_config_read(const char *path, const char *tag);

#endif /* DNS_CHILD_SUP_H */
