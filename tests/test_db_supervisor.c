/*
 * test_db_supervisor.c - the supervisor side of karidns-dbloader (dns_db_supervisor.c; beta design 1.2).
 *
 * The loader is a small shell script, started the way karidns starts it (fd 3, cleared environment, working directory /).
 * Cases: db_sup_init refuses a loader path that is missing / not a regular file / writable by group or others / not
 * executable / owned by somebody else, and (as root) a database block without loader-user or with loader-group alone;
 * db_sup_open_pairs; the first spawn uses pair A (the script writes to fd 3, the Backend end reads it), a restart makes a
 * new pair and hands the Backend end over pair C with SCM_RIGHTS; db_sup_child_exited for an exit and for a signal, for a
 * child that is not the loader; the restart backoff 1, 2, 4 ... 60 s, back to 1 s after ten minutes of uptime; the timeout
 * the supervisor polls with; db_sup_tick; a loader that disappeared or lost its mode is not started (and a restart is
 * scheduled); the Backend cannot be reached over pair C.
 *
 * Usage: test_db_supervisor
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <signal.h>
#include <dirent.h>
#include <grp.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <sys/wait.h>

#include <pwd.h>
#include "dns_db_supervisor.h"
#include "linger_sock.h"
#include "dns_priv_sandbox.h"
#include "dns_utils.h"
#include "dns_log.h"

/* what dns_priv_sandbox.c and dns_utils.c take from the server (dns_server_core.c, dns_dnstap.c, dns_wire.c, dns_snapshot_rcu.c): not used here */
char g_startup_cwd[PATH_MAX];
int g_cwd_fd = -1;
_Atomic int g_dnstap_sock = -1;
void gc_snapshot_wait_idle(void) {}
long write_uncompressed_name_ext(uint8_t *buf, size_t offset, size_t max_len, const char *name, bool downcase) {
    (void)buf; (void)offset; (void)max_len; (void)name; (void)downcase;
    return -1;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_HAS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || !strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" lacks \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)

static char g_dir[300];

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* a loader script: writes "hello" to fd 3, its arguments to the fetch stream on fd 4 (D1a), and exits with the status 3 */
static void write_loader(const char *path, mode_t mode) {
    FILE *f = fopen(path, "w");
    if (f) {
        fputs("#!/bin/sh\nprintf 'hello:%s' \"${KARIDNS_TEST_LEAK:-clean}\" >&3 2>/dev/null\nprintf 'args:%s' \"$*\" >&4 2>/dev/null\nexit 3\n", f);
        fclose(f);
    }
    chmod(path, mode);
}

/* a server configuration with a database block; the identity is the one the test runs as (root needs a loader-user) */
static void make_cfg(server_config_t *cfg, const char *path) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->database.enabled = true;
    cfg->database.loader_path = (char *)path;
    cfg->database.loader_user = geteuid() == 0 ? (char *)"nobody" : NULL;   /* P4: root by name is refused */
}

/* reap the loader: the status of the child the supervisor started */
static int reap(pid_t pid) {
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return st;
}

static void test_init(void) {
    printf("db_sup_init\n");
    char err[300], path[400];
    db_sup_t s;
    server_config_t cfg;

    memset(&cfg, 0, sizeof(cfg));
    CHECK(db_sup_init(&s, &cfg, err, sizeof(err)) && !s.enabled);          /* no database block: nothing to do */
    CHECK(s.ctrl_fd == -1 && s.first_fd == -1 && s.backoff_s == 1);
    CHECK(db_sup_timeout_ms(&s) == -1);
    CHECK(!db_sup_spawn(&s));
    CHECK(!db_sup_child_exited(&s, 1, 0));
    db_sup_tick(&s);
    db_sup_signal(&s, 0);
    db_sup_after_fork_supervisor(&s);
    db_sup_close_supervisor_ends(&s);

    snprintf(path, sizeof(path), "%s/missing", g_dir);
    make_cfg(&cfg, path);
    CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_HAS(err, "No such file or directory");

    snprintf(path, sizeof(path), "%s/dir", g_dir);
    mkdir(path, 0755);
    make_cfg(&cfg, path);
    CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_HAS(err, "is not a regular file");

    snprintf(path, sizeof(path), "%s/loader.sh", g_dir);
    write_loader(path, 0775);
    make_cfg(&cfg, path);
    CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_HAS(err, "is writable by group or others (mode 0775)");

    write_loader(path, 0644);
    CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_HAS(err, "is not executable by the user running karidns");

    write_loader(path, 0755);
    CHECK_MSG(db_sup_init(&s, &cfg, err, sizeof(err)), "%s", err);
    CHECK(s.enabled && strcmp(s.path, path) == 0 && s.backoff_s == 1 && s.starts == 0 && !s.restart_pending);

    {
        char longpath[PATH_MAX + 100];                                       /* a state file that does not fit is refused, not cut */
        memset(longpath, 'a', sizeof(longpath) - 1);
        longpath[0] = '/';
        longpath[sizeof(longpath) - 1] = '\0';
        cfg.database.loader_state_file = longpath;
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "is longer than");
        cfg.database.loader_state_file = NULL;
    }

    if (geteuid() == 0) {
        chown(path, 12345, 12345);                                           /* a loader that somebody else owns */
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "is owned by uid 12345; it must belong to root");
        chown(path, 0, 0);
        cfg.database.loader_user = NULL;
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "loader-user");
        cfg.database.loader_group = (char *)getgrgid(0)->gr_name;                      /* P4: the root group is refused by name */
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "is gid 0");
        cfg.database.loader_group = (char *)"nobody";                                  /* a group alone would leave the loader root */
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "database loader: running as root with 'group' but no 'user'");   /* resolve_run_identity() refuses it */
    } else {
        cfg.database.loader_user = (char *)"no-such-user-karidns-test";      /* not the user running karidns */
        CHECK(!db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_HAS(err, "database loader: ");
    }
    unlink(path);
    snprintf(path, sizeof(path), "%s/dir", g_dir);
    rmdir(path);
}

/* the fd that arrives over pair C: one byte "F" with an SCM_RIGHTS descriptor; -1 when nothing is there */
static int recv_fds(int ctrl, int *fetch_out);

/* the same with the second descriptor of the message (D1a: the fetch stream), -1 when there is none */
static int recv_fds(int ctrl, int *fetch_out) {
    char byte;
    struct iovec iov = { &byte, 1 };
    union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int) * 2)]; } u;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof(u.buf);
    ssize_t n;
    do { n = recvmsg(ctrl, &m, MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
    if (n != 1 || byte != 'F') return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) return -1;
    int fds[2] = { -1, -1 };
    size_t cnt = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    memcpy(fds, CMSG_DATA(c), (cnt > 2 ? 2 : cnt) * sizeof(int));
    if (fetch_out) *fetch_out = cnt >= 2 ? fds[1] : -1;
    else if (cnt >= 2) close(fds[1]);
    return fds[0];
}

/* read what the loader wrote to its fd 3 (until it closes the stream) */
static void read_all(int fd, char *out, size_t cap) {
    size_t n = 0;
    for (int tries = 0; tries < 200; tries++) {
        ssize_t r = read(fd, out + n, cap - 1 - n);
        if (r > 0) { n += (size_t)r; continue; }
        if (r == 0) break;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) { usleep(20000); continue; }
        break;
    }
    out[n] = '\0';
}

/* 0.8: what a Backend that has been taken over puts into the first streams, before the first loader has them: the supervisor closes its ends without waiting (dns_fd_guard.h) */
static void test_first_streams_linger(void) {
    printf("descriptors in the first streams\n");
    char err[300], path[400];
    int port, st;
    const int peer = linger_peer(&port);
    snprintf(path, sizeof(path), "%s/loader.sh", g_dir);
    write_loader(path, 0755);
    server_config_t cfg;
    make_cfg(&cfg, path);
    for (int i = 0; i < 2; i++) {
        db_sup_t s;
        CHECK(db_sup_init(&s, &cfg, err, sizeof(err)));
        CHECK_MSG(db_sup_open_pairs(&s, err, sizeof(err)), "%s", err);
        CHECK(linger_send(g_db_stream_fd, linger_sock(LINGER_SEC, port)) && linger_send(g_db_fetch_fd, linger_sock(LINGER_SEC, port)));
        const long t0 = linger_ms();
        if (i == 0) {                      /* no loader could be started until the end of the server */
            db_sup_close_supervisor_ends(&s);
        } else {                           /* a start that fails: the last holder of the loader's ends is this process */
            struct rlimit was, none = { 0, 0 };
            CHECK(getrlimit(RLIMIT_NPROC, &was) == 0);
            none.rlim_max = was.rlim_max;
            if (geteuid() != 0 && setrlimit(RLIMIT_NPROC, &none) == 0) {
                CHECK(!db_sup_spawn(&s));
                CHECK(setrlimit(RLIMIT_NPROC, &was) == 0);
            }
            db_sup_close_supervisor_ends(&s);
        }
        const long took = linger_ms() - t0;
        CHECK_MSG(took < LINGER_LIMIT_MS, "%ld ms", took);
        close(g_db_stream_fd);
        close(g_db_ctrl_fd);
        close(g_db_fetch_fd);
        g_db_stream_fd = g_db_ctrl_fd = g_db_fetch_fd = -1;
        if (s.pid > 0) (void)waitpid(s.pid, &st, 0);
    }
    close(peer);
    unlink(path);
}

static void test_spawn_and_restart(void) {
    printf("spawn, restart, backoff\n");
    char err[300], path[400], got[100];
    snprintf(path, sizeof(path), "%s/loader.sh", g_dir);
    write_loader(path, 0755);
    server_config_t cfg;
    make_cfg(&cfg, path);
    db_sup_t s;
    CHECK(db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_MSG(db_sup_open_pairs(&s, err, sizeof(err)), "%s", err);
    CHECK(s.ctrl_fd >= 0 && s.first_fd >= 0 && g_db_stream_fd >= 0 && g_db_ctrl_fd >= 0);
    CHECK(s.first_fetch_fd >= 0 && g_db_fetch_fd >= 0);                      /* D1a: the second pair, for the fetch stream */

    setenv("KARIDNS_TEST_LEAK", "leaked", 1);                                /* the loader runs with a cleared environment */
    CHECK(db_sup_spawn(&s));
    CHECK(s.pid > 0 && s.starts == 1 && s.first_fd == -1 && s.first_fetch_fd == -1 && !s.restart_pending);
    read_all(g_db_stream_fd, got, sizeof(got));
    CHECK_MSG(strcmp(got, "hello:clean") == 0, "the first loader writes to fd 3 (pair A) and sees no environment: \"%s\"", got);
    read_all(g_db_fetch_fd, got, sizeof(got));
    CHECK_MSG(strcmp(got, "args:-s 3 --fetch-fd 4 --log-stderr") == 0, "the first loader has the fetch stream on fd 4 and is told so: \"%s\"", got);
    pid_t first = s.pid;
    CHECK(WIFEXITED(reap(first)));
    int st = 3 << 8;                                                         /* "exited with status 3" */
    CHECK(!db_sup_child_exited(&s, first + 100000, st));                     /* another child of the supervisor */
    CHECK(s.pid == first);
    CHECK(db_sup_child_exited(&s, first, st));
    CHECK(s.pid == 0 && s.restart_pending && s.backoff_s == 2);
    int t = db_sup_timeout_ms(&s);
    CHECK_MSG(t > 0 && t <= 1000, "first restart in 1 s: %d ms", t);
    db_sup_tick(&s);                                                         /* not yet */
    CHECK(s.pid == 0 && s.starts == 1);

    s.restart_at_ms = now_ms() - 1;                                          /* its time has come */
    CHECK(db_sup_timeout_ms(&s) == 0);
    db_sup_tick(&s);
    CHECK(s.pid > 0 && s.starts == 2 && !s.restart_pending);
    int ffd = -1;
    int fd = recv_fds(g_db_ctrl_fd, &ffd);            /* the restart's Backend ends came over pair C: one message, the stream and the fetch stream */
    CHECK_MSG(fd >= 0 && ffd >= 0, "SCM_RIGHTS descriptors");
    if (fd >= 0) {
        read_all(fd, got, sizeof(got));
        CHECK_MSG(strcmp(got, "hello:clean") == 0, "the restarted loader writes to the passed stream: \"%s\"", got);
        close(fd);
    }
    if (ffd >= 0) {
        read_all(ffd, got, sizeof(got));
        CHECK_MSG(strcmp(got, "args:-s 3 --fetch-fd 4 --log-stderr") == 0, "... and to the passed fetch stream: \"%s\"", got);
        close(ffd);
    }
    db_sup_signal(&s, 0);                                                    /* signal 0: the loader exists */
    CHECK(WIFEXITED(reap(s.pid)));

    /* the backoff doubles up to 60 s, and an exit after ten minutes of uptime starts again at 1 s */
    pid_t second = s.pid;
    unsigned want[] = { 4, 8, 16, 32, 60, 60 };           /* the wait doubles after each exit ... */
    unsigned waits[] = { 2, 4, 8, 16, 32, 60 };           /* ... and each exit waits the previous value */
    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        s.pid = second;
        s.started_ms = now_ms();
        CHECK(db_sup_child_exited(&s, second, 9));                           /* killed by signal 9 */
        CHECK_MSG(s.backoff_s == want[i], "backoff after exit %zu: %u s", i + 3, s.backoff_s);
        int tm = db_sup_timeout_ms(&s);
        CHECK_MSG(tm > (int)(waits[i] - 1) * 1000 && tm <= (int)waits[i] * 1000, "wait before restart %zu: %d ms (want %u s)", i + 3, tm, waits[i]);
    }
    s.pid = second;
    s.started_ms = now_ms() - 11 * 60 * 1000;
    CHECK(db_sup_child_exited(&s, second, 0));
    CHECK_MSG(s.backoff_s == 2, "after ten minutes of uptime the wait is 1 s again (and the next one 2 s): %u", s.backoff_s);
    s.restart_at_ms = now_ms() + 5 * 3600 * 1000;
    CHECK(db_sup_timeout_ms(&s) == 3600 * 1000);                            /* never more than an hour */

    /* the loader lost its mode (or is gone): it is not started, and the next try is scheduled */
    write_loader(path, 0777);
    unsigned starts = s.starts;
    s.restart_pending = false;
    CHECK(!db_sup_spawn(&s));
    CHECK(s.restart_pending && s.starts == starts && s.pid == 0);
    unlink(path);
    s.restart_pending = false;
    CHECK(!db_sup_spawn(&s));
    CHECK(s.restart_pending);

    /* the Backend cannot take the stream (pair C is closed): the failure is logged and the loader, whose streams lead nowhere, is killed (or
     * has ended by itself already); it is reaped as any exit.  Review DB L-2: the spawn is a failure (it returned true and counted a start) */
    write_loader(path, 0755);
    close(g_db_ctrl_fd);
    g_db_ctrl_fd = -1;
    s.restart_pending = false;
    starts = s.starts;
    CHECK(!db_sup_spawn(&s));
    CHECK_MSG(s.pid > 0 && s.starts == starts && !s.restart_pending, "pid %d, starts %u (were %u), restart pending %d", (int)s.pid, s.starts, starts, s.restart_pending);
    /* one loader at a time: db_sup_spawn() does not start another while the exit of the first has not been seen */
    CHECK(!db_sup_spawn(&s));
    {
        pid_t kp = s.pid;
        int rst = reap(kp);
        CHECK(WIFEXITED(rst) || (WIFSIGNALED(rst) && WTERMSIG(rst) == SIGKILL));
        CHECK(db_sup_child_exited(&s, kp, rst));                             /* the reap schedules the next start, as for any exit */
        CHECK(s.pid == 0 && s.restart_pending && s.starts == starts);
    }
    unsetenv("KARIDNS_TEST_LEAK");

    db_sup_after_fork_supervisor(&s);                                        /* the supervisor drops the Backend's ends ... */
    CHECK(g_db_stream_fd == -1 && g_db_ctrl_fd == -1 && g_db_fetch_fd == -1);
    db_sup_close_supervisor_ends(&s);                                        /* ... and a child its own */
    CHECK(s.first_fd == -1 && s.ctrl_fd == -1);
    unlink(path);
}

/* ---- batch 14: the messages of the loader (child_logrd_t, the stderr pipe) ---- */

typedef struct {
    int n;
    int prio[400];
    int level[400];
    char text[400][CHILD_LOG_TEXT_MAX + 8];
} lines_t;

static void collect(int prio, int level, const char *text, void *ud) {
    lines_t *l = ud;
    if (l->n < 400) {
        l->prio[l->n] = prio;
        l->level[l->n] = level;
        snprintf(l->text[l->n], sizeof(l->text[0]), "%s", text);
    }
    l->n++;
}

static void feed_str(child_logrd_t *rd, const char *s, size_t n, int64_t t, lines_t *l) {
    child_logrd_feed(rd, s, n, t, collect, l);
}

/* the level hook of the event messages (logev_post()): the last line and its level */
static int g_ev_level;
static char g_ev_text[KLOG_MSG_MAX];
static void ev_hook(int cat, int level, const char *msg) {
    if (cat != LOGC_DATABASE) return;
    g_ev_level = level;
    snprintf(g_ev_text, sizeof(g_ev_text), "%s", msg);
}

static void test_log_reader(void) {
    printf("child_logrd: the loader's lines\n");
    child_logrd_t rd;
    lines_t l;

    /* the priority, the text, no priority */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    feed_str(&rd, "<3>[DB] hello\nplain\n<7>x\n", 25, 1000, &l);
    CHECK(l.n == 3);
    CHECK(l.prio[0] == 3 && strcmp(l.text[0], "[DB] hello") == 0);
    CHECK(l.prio[1] == 5 && strcmp(l.text[1], "plain") == 0);                       /* no priority: LOG_NOTICE */
    CHECK(l.prio[2] == 7 && strcmp(l.text[2], "x") == 0);

    /* a line in pieces; a piece ending in the middle of the "<N>" */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    feed_str(&rd, "<", 1, 1000, &l);
    feed_str(&rd, "4", 1, 1000, &l);
    feed_str(&rd, ">par", 4, 1000, &l);
    CHECK(l.n == 0);
    feed_str(&rd, "tial\n", 5, 1000, &l);
    CHECK(l.n == 1 && l.prio[0] == 4 && strcmp(l.text[0], "partial") == 0);

    /* byte by byte gives what one block gives */
    {
        const char *in = "<2>[DB] one\r\n<6>two\\x\n\nthree\r";
        lines_t a, b;
        memset(&a, 0, sizeof(a));
        memset(&b, 0, sizeof(b));
        child_logrd_init(&rd, &k_db_log_src);
        feed_str(&rd, in, strlen(in), 1000, &a);
        child_logrd_flush(&rd, 1000, collect, &a);
        child_logrd_init(&rd, &k_db_log_src);
        for (size_t i = 0; in[i]; i++) feed_str(&rd, in + i, 1, 1000, &b);
        child_logrd_flush(&rd, 1000, collect, &b);
        CHECK(a.n == 3 && b.n == a.n);
        for (int i = 0; i < a.n && i < b.n; i++) CHECK(a.prio[i] == b.prio[i] && strcmp(a.text[i], b.text[i]) == 0);
        CHECK(strcmp(a.text[0], "[DB] one") == 0);                                   /* CRLF: the CR is part of the line end */
        CHECK(strcmp(a.text[2], "three\\x0d") == 0);                                 /* a CR at the end of the stream is text */
    }

    /* no newline at the end of the stream: the flush forwards the line, once */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    feed_str(&rd, "<4>no newline", 13, 1000, &l);
    CHECK(l.n == 0);
    child_logrd_flush(&rd, 1000, collect, &l);
    CHECK(l.n == 1 && l.prio[0] == 4 && strcmp(l.text[0], "no newline") == 0);
    child_logrd_flush(&rd, 1000, collect, &l);
    CHECK(l.n == 1);

    /* NUL, CR inside a line, escape sequences, high bytes, tabs: nothing but printable ASCII reaches the sink */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    feed_str(&rd, "a\0b\n", 4, 1000, &l);
    feed_str(&rd, "x\ry\n", 4, 1000, &l);
    feed_str(&rd, "\x1b[31mred\x07\n", 10, 1000, &l);
    feed_str(&rd, "caf\xc3\xa9\tz\x7f\n", 9, 1000, &l);
    CHECK(l.n == 4);
    CHECK(strcmp(l.text[0], "a\\x00b") == 0);
    CHECK(strcmp(l.text[1], "x\\x0dy") == 0);
    CHECK(strcmp(l.text[2], "\\x1b[31mred\\x07") == 0);
    CHECK(strcmp(l.text[3], "caf\\xc3\\xa9 z\\x7f") == 0);
    for (int i = 0; i < l.n; i++)
        for (const char *p = l.text[i]; *p; p++) CHECK((unsigned char)*p >= 0x20 && (unsigned char)*p < 0x7f);

    /* empty lines and a bare priority say nothing; "<9>" is not a priority */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    feed_str(&rd, "\n\n<6>\n<6>   \n<9>x\n", 18, 1000, &l);
    CHECK(l.n == 1 && l.prio[0] == 5 && strcmp(l.text[0], "<9>x") == 0);

    /* 0.7 M2: "<7:L>" is a message at debug level L (1..99, no leading 0); any other text of that shape is text at LOG_NOTICE, and an old
     * "<N>" line keeps its priority and level 0 */
    {
        const char *in = "<7:1>[DB] a\n<7:42>b\n<7:99>c\n<7:0>d\n<7:100>e\n<6:3>f\n<7:05>g\n<7:3x\n<7:>h\n<3>old\n<7>dbg\n";
        memset(&l, 0, sizeof(l));
        child_logrd_init(&rd, &k_db_log_src);
        feed_str(&rd, in, strlen(in), 1000, &l);
        CHECK(l.n == 11);
        CHECK(l.prio[0] == 7 && l.level[0] == 1 && strcmp(l.text[0], "[DB] a") == 0);
        CHECK(l.prio[1] == 7 && l.level[1] == 42 && strcmp(l.text[1], "b") == 0);
        CHECK(l.prio[2] == 7 && l.level[2] == 99 && strcmp(l.text[2], "c") == 0);
        static const char *const as_text[] = { "<7:0>d", "<7:100>e", "<6:3>f", "<7:05>g", "<7:3x", "<7:>h" };
        for (int i = 0; i < 6; i++) CHECK_MSG(l.prio[3 + i] == 5 && l.level[3 + i] == 0 && strcmp(l.text[3 + i], as_text[i]) == 0, "line %d: %s", 3 + i, l.text[3 + i]);
        CHECK(l.prio[9] == 3 && l.level[9] == 0 && strcmp(l.text[9], "old") == 0);
        CHECK(l.prio[10] == 7 && l.level[10] == 0 && strcmp(l.text[10], "dbg") == 0);
        int p, lv;
        CHECK(child_logrd_prefix("", &p, &lv) == 0 && p == 5 && lv == 0);
        CHECK(child_logrd_prefix("<7:9>", &p, &lv) == 5 && p == 7 && lv == 9);
        child_log_sink(7, 2, "[DB] a debug line nobody wants", (void *)(uintptr_t)&k_db_log_src);          /* (no channel: dropped by logev_post()) */
        /* 0.7: a level above 10 (LOGEV_LEVEL_MAX, the highest of the server's messages) is logged at debug 10, not dropped */
        logev_set_mask(LOGC_DATABASE, ~0u);
        klog_set_level_hook(ev_hook);
        g_ev_level = -100;
        child_log_sink(7, 42, "[DB] a debug line at 42", (void *)(uintptr_t)&k_db_log_src);
        CHECK_MSG(g_ev_level == LOGEV_LEVEL_MAX && strstr(g_ev_text, "[DB] a debug line at 42"), "level %d", g_ev_level);
        child_log_sink(7, 99, "x", (void *)(uintptr_t)&k_db_log_src);
        CHECK(g_ev_level == LOGEV_LEVEL_MAX && strcmp(g_ev_text, "[DB] x") == 0);
        child_log_sink(7, 2, "[DB] at 2", (void *)(uintptr_t)&k_db_log_src);
        CHECK(g_ev_level == 2);
        klog_set_level_hook(NULL);
        logev_set_mask(LOGC_DATABASE, 0);
    }

    /* a line longer than the limit is cut and marked; so is a line of bytes that grow when escaped; the next line is fine */
    {
        static char big[20000];
        memset(&l, 0, sizeof(l));
        child_logrd_init(&rd, &k_db_log_src);
        memset(big, 'A', sizeof(big));
        big[sizeof(big) - 1] = '\n';
        feed_str(&rd, big, sizeof(big), 1000, &l);
        memset(big, 0x01, sizeof(big));                                              /* four output bytes for every input byte */
        big[sizeof(big) - 1] = '\n';
        feed_str(&rd, big, sizeof(big), 1000, &l);
        feed_str(&rd, "after\n", 6, 1000, &l);
        CHECK(l.n == 3);
        for (int i = 0; i < 2 && i < l.n; i++) {
            size_t len = strlen(l.text[i]);
            CHECK_MSG(len <= CHILD_LOG_TEXT_MAX && len > CHILD_LOG_TEXT_MAX - 8 && strcmp(l.text[i] + len - 3, "...") == 0, "cut line %d: %zu bytes", i, len);
        }
        CHECK(strcmp(l.text[2], "after") == 0);
    }

    /* the stream never ends a line: the memory used is the fixed buffer (a megabyte in, one line out) */
    {
        static char chunk[4096];
        memset(&l, 0, sizeof(l));
        child_logrd_init(&rd, &k_db_log_src);
        memset(chunk, 'B', sizeof(chunk));
        for (int i = 0; i < 256; i++) feed_str(&rd, chunk, sizeof(chunk), 1000, &l);
        CHECK(l.n == 0 && rd.len <= CHILD_LOG_TEXT_MAX);
        child_logrd_flush(&rd, 1000, collect, &l);
        CHECK(l.n == 1 && strlen(l.text[0]) <= CHILD_LOG_TEXT_MAX);
    }

    /* a flood: CHILD_LOG_RATE_LINES lines pass in a second, the rest are counted and reported once, in front of the next line that passes */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    for (int i = 0; i < 300; i++) feed_str(&rd, "<6>spam\n", 8, 5000 + i, &l);       /* 300 lines within 300 ms */
    CHECK_MSG(l.n == CHILD_LOG_RATE_LINES, "%d lines passed", l.n);
    feed_str(&rd, "<6>later\n", 9, 6500, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES + 2);
    CHECK_HAS(l.text[CHILD_LOG_RATE_LINES], "250 line(s) of the loader's output were not logged");
    CHECK(l.prio[CHILD_LOG_RATE_LINES] == 4 && strcmp(l.text[CHILD_LOG_RATE_LINES + 1], "later") == 0);
    /* ... a flood that stops is reported when its second is over, without waiting for another line (child_logrd_tick) */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    for (int i = 0; i < 70; i++) feed_str(&rd, "<6>spam\n", 8, 5000, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES);
    child_logrd_tick(&rd, 5900, collect, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES);                                         /* its second is not over */
    child_logrd_tick(&rd, 6000, collect, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES + 1);
    CHECK_HAS(l.text[CHILD_LOG_RATE_LINES], "20 line(s) of the loader's output were not logged");
    child_logrd_tick(&rd, 9000, collect, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES + 1);                                     /* said once */
    /* 0.7: warnings and errors have a budget of their own: a flood of info lines (the shared zone code: one per presigned zone) does not drop
     * them; their budget is as small, and the debug lines are in the budget of the info lines */
    {
        static const char *const in[] = { "<6>[Zone] info\n", "<3>[DB] an error\n", "<4>[DB] a warning\n", "<3>e\n", "<7:2>d\n", "<7>d\n" };
        memset(&l, 0, sizeof(l));
        child_logrd_init(&rd, &k_db_log_src);
        for (int i = 0; i < 200; i++) feed_str(&rd, in[0], strlen(in[0]), 7000, &l);
        feed_str(&rd, in[1], strlen(in[1]), 7000, &l);
        feed_str(&rd, in[2], strlen(in[2]), 7000, &l);
        CHECK_MSG(l.n == CHILD_LOG_RATE_LINES + 2, "%d lines passed", l.n);
        CHECK(l.prio[CHILD_LOG_RATE_LINES] == 3 && strcmp(l.text[CHILD_LOG_RATE_LINES], "[DB] an error") == 0);
        CHECK(l.prio[CHILD_LOG_RATE_LINES + 1] == 4 && strcmp(l.text[CHILD_LOG_RATE_LINES + 1], "[DB] a warning") == 0);
        for (int i = 0; i < 100; i++) feed_str(&rd, in[3], strlen(in[3]), 7000, &l);
        CHECK(l.n == 2 * CHILD_LOG_RATE_LINES);
        feed_str(&rd, in[4], strlen(in[4]), 7000, &l);
        feed_str(&rd, in[5], strlen(in[5]), 7000, &l);
        CHECK(l.n == 2 * CHILD_LOG_RATE_LINES);
        child_logrd_tick(&rd, 8000, collect, &l);
        CHECK(l.n == 2 * CHILD_LOG_RATE_LINES + 1);
        CHECK_HAS(l.text[2 * CHILD_LOG_RATE_LINES], "204 line(s) of the loader's output were not logged");
    }
    /* ... and a flood that ends with the stream is reported by the flush */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    for (int i = 0; i < 80; i++) feed_str(&rd, "x\n", 2, 100, &l);
    child_logrd_flush(&rd, 100, collect, &l);
    CHECK(l.n == CHILD_LOG_RATE_LINES + 1);
    CHECK_HAS(l.text[CHILD_LOG_RATE_LINES], "30 line(s)");
    /* the clock going back opens a new window instead of blocking for good */
    memset(&l, 0, sizeof(l));
    child_logrd_init(&rd, &k_db_log_src);
    for (int i = 0; i < 60; i++) feed_str(&rd, "y\n", 2, 900000, &l);
    feed_str(&rd, "z\n", 2, 10, &l);
    CHECK(strcmp(l.text[l.n - 1], "z") == 0);
}

/* the klog hook of the test: what the supervisor logs in the `database` category (and the rest of its messages, ignored) */
static lines_t g_logged;
static int g_hook_cat = LOGC_DATABASE;
static void test_hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
    char msg[KLOG_MSG_MAX];
    klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
    if (cat != g_hook_cat) return;
    collect(prio, 0, msg, &g_logged);
}

/* review 2026-11-23 D-L2: a loader line that does not start with "[DB] " gets one (it cannot pass for a line of the server), and no loader line is logged above LOG_ERR */
static void test_log_sink_spoof(void) {
    printf("child_log_sink: what the loader cannot pretend\n");
    memset(&g_logged, 0, sizeof(g_logged));
    klog_set_hook(test_hook);
    child_log_sink(LOG_EMERG, 0, "[Sandbox] cap_enter failed", (void *)(uintptr_t)&k_db_log_src);
    child_log_sink(LOG_CRIT, 0, "[DB] a loader line", (void *)(uintptr_t)&k_db_log_src);
    child_log_sink(LOG_WARNING, 0, "[DB]x", (void *)(uintptr_t)&k_db_log_src);
    child_log_sink(LOG_ERR, 0, "plain", (void *)(uintptr_t)&k_db_log_src);
    klog_set_hook(NULL);
    CHECK(g_logged.n == 4);
    CHECK_MSG(g_logged.prio[0] == LOG_ERR && strcmp(g_logged.text[0], "[DB] [Sandbox] cap_enter failed") == 0, "%d %s", g_logged.prio[0], g_logged.text[0]);
    CHECK_MSG(g_logged.prio[1] == LOG_ERR && strcmp(g_logged.text[1], "[DB] a loader line") == 0, "%d %s", g_logged.prio[1], g_logged.text[1]);
    CHECK_MSG(g_logged.prio[2] == LOG_WARNING && strcmp(g_logged.text[2], "[DB] [DB]x") == 0, "%d %s", g_logged.prio[2], g_logged.text[2]);
    CHECK_MSG(g_logged.prio[3] == LOG_ERR && strcmp(g_logged.text[3], "[DB] plain") == 0, "%d %s", g_logged.prio[3], g_logged.text[3]);

    /* 0.8 A3: the reader is not the loader's alone: the tag, the name, the category and the highest priority are those of the source */
    static const child_log_src_t other = { "[OTHER]", "a helper", LOGC_NETWORK, LOG_CRIT };
    void *const ud = (void *)(uintptr_t)&other;
    child_logrd_t rd;
    memset(&g_logged, 0, sizeof(g_logged));
    g_hook_cat = LOGC_NETWORK;
    klog_set_hook(test_hook);
    child_log_sink(LOG_EMERG, 0, "[DB] not the loader", ud);
    child_log_sink(LOG_CRIT, 0, "[OTHER] own", ud);
    child_logrd_init(&rd, &other);
    for (int i = 0; i < CHILD_LOG_RATE_LINES + 7; i++) child_logrd_feed(&rd, "<6>x\n", 5, 1000, child_log_sink, ud);
    child_logrd_tick(&rd, 2000, child_log_sink, ud);
    klog_set_hook(NULL);
    g_hook_cat = LOGC_DATABASE;
    CHECK_MSG(g_logged.n == CHILD_LOG_RATE_LINES + 3, "%d lines", g_logged.n);
    CHECK(g_logged.prio[0] == LOG_CRIT && strcmp(g_logged.text[0], "[OTHER] [DB] not the loader") == 0);
    CHECK(g_logged.prio[1] == LOG_CRIT && strcmp(g_logged.text[1], "[OTHER] own") == 0);
    CHECK_HAS(g_logged.text[CHILD_LOG_RATE_LINES + 2], "[OTHER] 7 line(s) of a helper's output were not logged");
}

static int count_open_fds(void) {
    int n = 0;
    for (int fd = 0; fd < 200; fd++)
        if (fcntl(fd, F_GETFD) >= 0) n++;
    return n;
}

/* a loader script that writes `body` (shell commands) and exits */
static void write_script(const char *path, const char *body) {
    FILE *f = fopen(path, "w");
    if (f) {
        fprintf(f, "#!/bin/sh\n%s\n", body);
        fclose(f);
    }
    chmod(path, 0755);
}

static void test_log_pipe(void) {
    printf("the loader's stderr pipe\n");
    char err[300], path[400];
    snprintf(path, sizeof(path), "%s/logger.sh", g_dir);
    server_config_t cfg;
    make_cfg(&cfg, path);
    write_script(path, "printf '<4>[DB] first warning\\n' >&2\n"
                       "printf 'plain\\tnoise\\n' >&2\n"
                       "printf 'two\\nlines\\n' >&2\n"
                       "printf '<3>cut off' >&2\n"
                       "exit 0");
    db_sup_t s;
    CHECK(db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK(s.log_fd == -1 && db_sup_wait_ms(&s) == -1);
    CHECK(!db_sup_log_read(&s));                                            /* no pipe: nothing to read */
    CHECK_MSG(db_sup_open_pairs(&s, err, sizeof(err)), "%s", err);
    klog_set_hook(test_hook);
    memset(&g_logged, 0, sizeof(g_logged));
    int fds_before = count_open_fds();
    CHECK(db_sup_spawn(&s));
    CHECK(s.log_fd >= 0);
    CHECK(fcntl(s.log_fd, F_GETFD) & FD_CLOEXEC);                           /* a later child does not inherit the read end */
    CHECK(db_sup_wait_ms(&s) == 1000);                                      /* the backstop for a SIGIO that does not come */
    pid_t pid = s.pid;
    reap(pid);
    CHECK(db_sup_child_exited(&s, pid, 0));                                 /* the rest of the pipe is logged before the exit message */
    CHECK(s.log_fd == -1);
    CHECK_MSG(g_logged.n == 5, "%d lines logged", g_logged.n);
    CHECK(g_logged.n >= 5 && g_logged.prio[0] == 4 && strcmp(g_logged.text[0], "[DB] first warning") == 0);
    CHECK(g_logged.n >= 5 && g_logged.prio[1] == 5 && strcmp(g_logged.text[1], "[DB] plain noise") == 0);
    CHECK(g_logged.n >= 5 && strcmp(g_logged.text[2], "[DB] two") == 0 && strcmp(g_logged.text[3], "[DB] lines") == 0);
    CHECK(g_logged.n >= 5 && g_logged.prio[4] == 3 && strcmp(g_logged.text[4], "[DB] cut off") == 0);   /* no newline at the end of the stream */

    /* a flood, a huge line, binary: bounded output; the read takes its budget and says there is more */
    write_script(path, "i=0; while [ $i -lt 2000 ]; do echo \"<6>flood $i\" >&2; i=$((i+1)); done\n"
                       "head -c 300000 /dev/zero | tr '\\0' 'Q' >&2\n"
                       "head -c 70000 /dev/urandom >&2\n"
                       "exit 0");
    memset(&g_logged, 0, sizeof(g_logged));
    s.restart_pending = false;
    CHECK(db_sup_spawn(&s));
    CHECK(s.log_fd >= 0);
    pid = s.pid;
    int st = 0;
    /* read while it writes: the pipe holds a few ten KiB, so a loader of this size blocks until it is read */
    for (int i = 0; i < 5000; i++) {
        db_sup_log_read(&s);
        if (waitpid(pid, &st, WNOHANG) == pid) break;
        usleep(1000);
    }
    CHECK(db_sup_child_exited(&s, pid, st));
    CHECK(s.log_fd == -1);
    int flood = 0, report = 0, longest = 0;
    for (int i = 0; i < g_logged.n && i < 400; i++) {
        if (strncmp(g_logged.text[i], "[DB] flood ", 11) == 0) flood++;
        if (strstr(g_logged.text[i], "were not logged")) report++;
        if ((int)strlen(g_logged.text[i]) > longest) longest = (int)strlen(g_logged.text[i]);
        for (const char *p = g_logged.text[i]; *p; p++) CHECK((unsigned char)*p >= 0x20 && (unsigned char)*p < 0x7f);
    }
    CHECK_MSG(flood <= 2 * CHILD_LOG_RATE_LINES + 10 && flood >= 1, "flood lines logged: %d", flood);
    CHECK_MSG(report >= 1, "the dropped lines were reported (%d)", report);
    CHECK_MSG(longest <= CHILD_LOG_TEXT_MAX + 8, "longest line %d", longest);
    CHECK_MSG(g_logged.n < 400, "%d lines logged for a flood", g_logged.n);

    /* the budget of one read: a file stands in for the pipe (a pipe never holds enough to show it) */
    {
        char big[400];
        snprintf(big, sizeof(big), "%s/bigout", g_dir);
        FILE *bf = fopen(big, "w");
        if (bf) {
            for (int i = 0; i < 20000; i++) fputs("<6>filler line of the loader\n", bf);
            fclose(bf);
        }
        memset(&g_logged, 0, sizeof(g_logged));
        child_logrd_init(&s.log_rd, &k_db_log_src);
        s.log_fd = open(big, O_RDONLY);
        CHECK(s.log_fd >= 0);
        CHECK(db_sup_log_read(&s));                                         /* 64 KiB taken, more is there */
        int calls = 1;
        while (db_sup_log_read(&s) && calls < 100) calls++;
        CHECK_MSG(calls >= 8 && calls <= 10 && s.log_fd == -1, "%d reads for 580000 bytes", calls);
        CHECK_MSG(g_logged.n <= 2 * CHILD_LOG_RATE_LINES + 2 && g_logged.n >= CHILD_LOG_RATE_LINES, "%d lines logged", g_logged.n);
        unlink(big);
    }

    /* many starts and ends leave no descriptor behind */
    write_script(path, "echo '<6>hi' >&2\nexit 0");
    for (int i = 0; i < 5; i++) {
        s.restart_pending = false;
        CHECK(db_sup_spawn(&s));
        pid = s.pid;
        reap(pid);
        CHECK(db_sup_child_exited(&s, pid, 0));
        int ffd = -1;
        int fd = recv_fds(g_db_ctrl_fd, &ffd);          /* the Backend ends of the restart's pairs: taken and closed, as the Backend would */
        if (fd >= 0) close(fd);
        if (ffd >= 0) close(ffd);
    }
    db_sup_after_fork_supervisor(&s);
    db_sup_close_supervisor_ends(&s);
    int fds_after = count_open_fds();
    CHECK_MSG(fds_after <= fds_before, "descriptors: %d before, %d after", fds_before, fds_after);

    /* review DB L-1: a read error is not an end of stream.  It closed the pipe without a word (a running loader's messages went nowhere, as far as
     * anybody could tell); it closes it and says so, once.  A descriptor open for writing only stands in for one whose read fails (EBADF; the ends of
     * a FreeBSD pipe can both be read). */
    {
        int ep[2];
        memset(&g_logged, 0, sizeof(g_logged));
        child_logrd_init(&s.log_rd, &k_db_log_src);
        s.log_fd = open("/dev/null", O_WRONLY);
        CHECK(s.log_fd >= 0);
        CHECK(!db_sup_log_read(&s));
        CHECK(s.log_fd == -1);
        CHECK_MSG(g_logged.n == 1 && g_logged.prio[0] == LOG_ERR && strstr(g_logged.text[0], "Cannot read the database loader's messages") &&
                  strstr(g_logged.text[0], "logs to syslog itself"), "%d lines logged, the first: %s", g_logged.n, g_logged.n ? g_logged.text[0] : "-");
        CHECK(!db_sup_log_read(&s));                                        /* closed: nothing more is read or said */
        CHECK(g_logged.n == 1);
        /* EAGAIN: nothing there yet, the pipe stays open and nothing is logged */
        CHECK(pipe(ep) == 0);
        CHECK(fcntl(ep[0], F_SETFL, fcntl(ep[0], F_GETFL, 0) | O_NONBLOCK) == 0);
        s.log_fd = ep[0];
        CHECK(!db_sup_log_read(&s));
        CHECK(s.log_fd == ep[0] && g_logged.n == 1);
        close(ep[1]);                                                       /* then the end of the stream: closed, silently */
        CHECK(!db_sup_log_read(&s));
        CHECK(s.log_fd == -1 && g_logged.n == 1);
    }

    /* an end of stream while the loader still runs (it closed its stderr) closes the pipe and goes on.  (New pairs: the ones above were closed, and a
     * spawn whose streams cannot be handed over kills its loader and fails, review DB L-2; this case ran on such a killed loader before.) */
    CHECK_MSG(db_sup_open_pairs(&s, err, sizeof(err)), "%s", err);
    write_script(path, "exec 2>&-\nsleep 1\nexit 0");
    s.restart_pending = false;
    CHECK(db_sup_spawn(&s));
    pid = s.pid;
    bool closed = false;
    for (int i = 0; i < 200 && !closed; i++) {
        db_sup_log_read(&s);
        closed = s.log_fd == -1;
        if (!closed) usleep(10000);
    }
    CHECK(closed);
    CHECK(db_sup_wait_ms(&s) == -1);
    reap(pid);
    CHECK(db_sup_child_exited(&s, pid, 0));
    db_sup_log_finish(&s);                                                  /* nothing open: harmless */
    db_sup_after_fork_supervisor(&s);
    db_sup_close_supervisor_ends(&s);
    klog_set_hook(NULL);
    unlink(path);
}

/* D-1 (review 2026-11-22): the exec of a loader with a path longer than the child's message buffer fails.  The message is cut to the buffer:
 * the length snprintf() returned (what the whole text needed) was written, which sent the bytes of the stack after the buffer down the pipe
 * (a NUL, logged as \x00, and what followed it). */
static void test_exec_failure_long_path(void) {
    printf("an exec failure with a long loader-path (D-1)\n");
    char dir[PATH_MAX], path[PATH_MAX], err[300], comp[201];
    memset(comp, 'd', 200);
    comp[200] = '\0';
    snprintf(dir, sizeof(dir), "%s/%s", g_dir, comp);
    CHECK(mkdir(dir, 0755) == 0);
    snprintf(path, sizeof(path), "%s/%s", dir, comp);           /* about 450 bytes: more than the 300 of the child's buffer */
    FILE *f = fopen(path, "w");
    if (f) {
        fputs("\x01\x02 not a program\n", f);                    /* executable mode, no format: the exec fails (ENOEXEC) after the checks */
        fclose(f);
    }
    chmod(path, 0755);
    server_config_t cfg;
    make_cfg(&cfg, path);
    db_sup_t s;
    CHECK(db_sup_init(&s, &cfg, err, sizeof(err)));
    CHECK_MSG(db_sup_open_pairs(&s, err, sizeof(err)), "%s", err);
    klog_set_hook(test_hook);
    memset(&g_logged, 0, sizeof(g_logged));
    CHECK(db_sup_spawn(&s));
    pid_t pid = s.pid;
    int st = reap(pid);
    CHECK_MSG(WIFEXITED(st) && WEXITSTATUS(st) == 127, "the child's status %d", st);
    CHECK(db_sup_child_exited(&s, pid, st));
    int found = 0;
    for (int i = 0; i < g_logged.n && i < 400; i++) {
        if (!strstr(g_logged.text[i], "cannot execute")) continue;
        found++;
        CHECK_MSG(!strstr(g_logged.text[i], "\\x"), "only the message, no byte after the buffer: %s", g_logged.text[i]);
        CHECK_MSG(strlen(g_logged.text[i]) < 300, "the message is cut to the buffer: %zu bytes", strlen(g_logged.text[i]));
    }
    CHECK_MSG(found == 1, "%d \"cannot execute\" line(s) among %d", found, g_logged.n);
    klog_set_hook(NULL);
    int ffd = -1;
    int fd = recv_fds(g_db_ctrl_fd, &ffd);                       /* (a restart's pairs, if any: taken and closed) */
    if (fd >= 0) close(fd);
    if (ffd >= 0) close(ffd);
    db_sup_after_fork_supervisor(&s);
    db_sup_close_supervisor_ends(&s);
    unlink(path);
    rmdir(dir);
}

/* P5 (a checked file is the file that runs), P1 (a file that fails the checks is not executed), P4 (root by another name) */
static bool copy_file(const char *from, const char *to, mode_t mode) {
    FILE *in = fopen(from, "rb"), *out = fopen(to, "wb");
    bool ok = in && out;
    char buf[8192];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0) ok = fwrite(buf, 1, n, out) == n;
    if (in) fclose(in);
    if (out && fclose(out) != 0) ok = false;
    if (ok) chmod(to, mode);
    return ok;
}

static int run_fd(int fd, const char *path) {   /* execute through exec_file_exec_fd() in a child; the exit status */
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = { (char *)"prog", NULL };
        char *envp[] = { NULL };
        exec_file_exec_fd(fd, path, argv, envp);
        _exit(99);
    }
    int st = reap(pid);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void test_exec_file(void) {
    printf("exec_file_open_checked / exec_file_exec_fd (P1, P5)\n");
    char err[300], path[400], old[400];
    uid_t me = geteuid();
    snprintf(path, sizeof(path), "%s/prog", g_dir);
    snprintf(old, sizeof(old), "%s/prog.old", g_dir);

    CHECK(exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err)) < 0);
    CHECK_HAS(err, "No such file or directory");
    mkdir(old, 0755);
    CHECK(exec_file_open_checked(old, me, "database loader", "this user", err, sizeof(err)) < 0);
    CHECK_HAS(err, "is not a regular file");
    rmdir(old);

    if (!copy_file("/usr/bin/true", path, 0755)) {
        printf("  (no /usr/bin/true to copy: the execution checks are skipped)\n");
        return;
    }
    chmod(path, 0775);
    CHECK(exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err)) < 0);
    CHECK_HAS(err, "is writable by group or others (mode 0775)");
    chmod(path, 0757);
    CHECK(exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err)) < 0);
    CHECK_HAS(err, "is writable by group or others (mode 0757)");
    chmod(path, 0644);
    CHECK(exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err)) < 0);
    CHECK_HAS(err, "is not executable by this user");
    chmod(path, 0755);
    if (me == 0) {
        chown(path, 12345, 12345);                                           /* P1: not root's, not the caller's */
        CHECK(exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err)) < 0);
        CHECK_HAS(err, "is owned by uid 12345; it must belong to root");
        chown(path, 0, 0);
    }

    /* P5: the descriptor that was checked is what runs: the path is replaced between the check and the exec */
    int fd = exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err));
    CHECK_MSG(fd >= 0, "%s", err);
    CHECK(rename(path, old) == 0);
    CHECK(copy_file("/usr/bin/false", path, 0755));                         /* what execv(path) would have run: exit 1 */
#ifdef __FreeBSD__
    CHECK_MSG(run_fd(fd, path) == 0, "the replaced file was run");
#endif
    close(fd);
    unlink(path);
    unlink(old);

    /* a script: run after the same checks (by its descriptor when fdescfs is there, else by its path) */
    FILE *f = fopen(path, "w");
    if (f) { fputs("#!/bin/sh\nexit 7\n", f); fclose(f); }
    chmod(path, 0755);
    fd = exec_file_open_checked(path, me, "database loader", "this user", err, sizeof(err));
    CHECK_MSG(fd >= 0, "%s", err);
    CHECK(run_fd(fd, path) == 7);
    close(fd);
    unlink(path);
}

/* send_fds SOCK FDS N : one byte with N descriptors (SCM_RIGHTS) */
static int send_fds(int sock, const int *fds, int n) {
    char byte = 0;
    struct iovec iov = { &byte, 1 };
    union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int) * 4)]; } u;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    memset(&u, 0, sizeof(u));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)n);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)n);
    memcpy(CMSG_DATA(c), fds, sizeof(int) * (size_t)n);
    return sendmsg(sock, &m, 0) == 1 ? 0 : -1;
}

/* recv_take_rights (0.6.2): the descriptors past cap are closed, also those that fit only because CMSG_SPACE() rounds the buffer up (the
 * connect broker's answer); a message without any gives 0 */
static void test_recv_take_rights(void) {
    printf("recv_take_rights: the first cap descriptors are kept, the others closed\n");
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) { CHECK(0); return; }
    int nul = open("/dev/null", O_RDONLY);
    CHECK(nul >= 0);
    int three[3] = { nul, nul, nul };
    for (int round = 0; round < 3; round++) {
        /* round 0: 3 descriptors into a room for 4, cap 1; round 1: 2 descriptors into CMSG_SPACE(sizeof(int)), cap 1 (the broker);
         * round 2: 1 descriptor, out NULL, cap 0 (the plugin supervisor's socket of a plugin) */
        int nsend = round == 0 ? 3 : round == 1 ? 2 : 1;
        CHECK(send_fds(sv[0], three, nsend) == 0);
        char byte;
        struct iovec iov = { &byte, 1 };
        union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int) * 4)]; } u;
        struct msghdr m;
        memset(&m, 0, sizeof(m));
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        m.msg_control = u.buf;
        m.msg_controllen = round == 1 ? CMSG_SPACE(sizeof(int)) : sizeof(u.buf);
        CHECK(recvmsg(sv[1], &m, 0) == 1);
        /* the descriptors as they came, before the helper closes any: to see that they are closed afterwards */
        int came[4] = { -1, -1, -1, -1 };
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        size_t ncame = 0;
        if (c && c->cmsg_type == SCM_RIGHTS) {
            ncame = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            if (ncame > 4) ncame = 4;
            memcpy(came, CMSG_DATA(c), sizeof(int) * ncame);
        }
        int keep = -1;
        int n = recv_take_rights(&m, round == 2 ? NULL : &keep, round == 2 ? 0 : 1);
        /* round 1: two come where CMSG_SPACE() rounds up to 8 octets (amd64, arm64); a kernel that cuts the message closes the second itself */
        CHECK_MSG(n == (int)ncame && (round == 1 ? ncame >= 1 : ncame == (size_t)nsend), "round %d: %d descriptors, sent %d (came %zu)", round, n, nsend, ncame);
        if (round == 2) {
            CHECK(keep == -1);
        } else {
            CHECK(keep >= 0 && keep == came[0] && fcntl(keep, F_GETFD) >= 0);
            if (keep >= 0) close(keep);
        }
        for (size_t i = (round == 2 ? 0 : 1); i < ncame; i++)
            CHECK_MSG(fcntl(came[i], F_GETFD) < 0 && errno == EBADF, "round %d: descriptor %zu left open", round, i);
    }
    /* a message without control data */
    char z = 0;
    CHECK(send(sv[0], &z, 1, 0) == 1);
    char byte;
    struct iovec iov = { &byte, 1 };
    union { struct cmsghdr h; char buf[CMSG_SPACE(sizeof(int))]; } u;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = u.buf;
    m.msg_controllen = sizeof(u.buf);
    CHECK(recvmsg(sv[1], &m, 0) == 1);
    int keep = -1;
    CHECK(recv_take_rights(&m, &keep, 1) == 0 && keep == -1);
    close(nul);
    close(sv[0]);
    close(sv[1]);
}

static void test_identity_names_root(void) {
    printf("identity_names_root / resolve_run_identity (P4)\n");
    char err[300];
    run_identity_t id;
    CHECK(identity_names_root("root", NULL, err, sizeof(err)));
    CHECK_HAS(err, "uid 0");
    CHECK(identity_names_root("root", "nobody", err, sizeof(err)));
    CHECK(!resolve_run_identity("root", NULL, &id, err, sizeof(err)));
    CHECK_HAS(err, "uid 0");
    if (getpwnam("toor")) {                                                  /* root by another name (FreeBSD: toor, uid 0) */
        CHECK(identity_names_root("toor", NULL, err, sizeof(err)));
        CHECK(!resolve_run_identity("toor", "nobody", &id, err, sizeof(err)));
        CHECK_HAS(err, "uid 0");
    }
    struct group *g0 = getgrgid(0);
    if (g0) {
        CHECK(identity_names_root(NULL, g0->gr_name, err, sizeof(err)));
        CHECK_HAS(err, "gid 0");
        CHECK(!resolve_run_identity(NULL, g0->gr_name, &id, err, sizeof(err)));
        if (getpwnam("nobody")) {
            CHECK(identity_names_root("nobody", g0->gr_name, err, sizeof(err)));   /* the group named is the one used */
            CHECK(!resolve_run_identity("nobody", g0->gr_name, &id, err, sizeof(err)));
        }
    }
    if (getpwnam("nobody")) {
        CHECK(!identity_names_root("nobody", NULL, err, sizeof(err)));
        CHECK(!identity_names_root("nobody", "nobody", err, sizeof(err)));
        if (geteuid() == 0) CHECK(resolve_run_identity("nobody", NULL, &id, err, sizeof(err)));
    }
    CHECK(!identity_names_root(NULL, NULL, err, sizeof(err)));
    CHECK(!identity_names_root("no-such-user-karidns-test", "no-such-group-karidns-test", err, sizeof(err)));
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof(g_dir), "%s/karidns_dbsup_XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        printf("  [FAIL] cannot create a temporary directory\n");
        return 1;
    }
    chmod(g_dir, 0755);
    signal(SIGPIPE, SIG_IGN);
    test_init();
    test_log_reader();
    test_log_sink_spoof();
    test_first_streams_linger();
    test_spawn_and_restart();
    test_log_pipe();
    test_exec_failure_long_path();
    test_exec_file();
    test_identity_names_root();
    test_recv_take_rights();
    rmdir(g_dir);
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
