/*
 * test_crash_record.c - the crash record and the restart after a crash (0.8 A4 / B4: dns_crash_record.c, dns_restart.c), without a server.
 *
 * The rules first (which end of a child is a crash, the budget and the waiting times, the text in the environment, the look-up of a module, the
 * words of a stack that are kept, a record written by a hostile child, the file), then real crashes: a forked child installs the handlers and
 * crashes in each of the ways, and the parent looks at the end waitpid() reports and at the record.  The server itself: run_restart_crash_record_test.sh.
 * FreeBSD and Linux.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/procctl.h>
#elif defined(__linux__)
#include <sys/prctl.h>
#endif

#include "dns_crash_record.h"
#include "dns_restart.h"
#include "dns_thread_name.h"

#if defined(SANITIZER_BUILD)
#define UNDER_SANITIZER 1
#else
#define UNDER_SANITIZER 0
#endif
#define NOSAN __attribute__((noinline, no_sanitize("address", "undefined")))

static int g_fail, g_checks;
#define CHECK(c)                                                                \
    do {                                                                        \
        g_checks++;                                                             \
        if (!(c)) {                                                             \
            g_fail++;                                                           \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                 \
        }                                                                       \
    } while (0)

/* ---- restart: which ends count ---- */

static bool wanted(int s1, bool be1, int s2, bool we_killed2) {
    restart_watch_t w = { 0 };
    restart_watch_note(&w, s1, be1, false);
    restart_watch_note(&w, s2, false, we_killed2);
    return restart_watch_wanted(&w);
}

static void test_watch(void) {
    const int ok = 0, exit1 = 1 << 8, segv = SIGSEGV, term = SIGTERM, killed = SIGKILL;     /* (the wait statuses of both systems) */
    CHECK(WIFEXITED(exit1) && WEXITSTATUS(exit1) == 1 && WIFSIGNALED(segv) && WTERMSIG(segv) == SIGSEGV);
    CHECK(wanted(segv, true, ok, false));
    CHECK(wanted(segv, false, ok, false));                  /* a router or the broker */
    CHECK(wanted(exit1, true, ok, false));
    CHECK(wanted(SIGABRT, true, term, false) && wanted(SIGTRAP, true, term, false) && wanted(SIGBUS, true, term, false));
    CHECK(wanted(ok, false, segv, false));                  /* a router saw the Backend go before the manager did */
    CHECK(wanted(segv, true, killed, true));                /* the manager's own SIGKILL to a child that did not stop */
    CHECK(!wanted(killed, true, ok, false));                /* A4-Q1: kill -9, out of memory */
    CHECK(!wanted(killed, false, exit1, false));
    CHECK(!wanted(ok, false, killed, false));
    CHECK(!wanted(segv, true, killed, false));
    CHECK(!wanted(ok, true, ok, false));                    /* karictl stop */
    CHECK(!wanted(ok, true, segv, false));                  /* a crash on the way out of a stop */
    CHECK(!wanted(term, true, term, false) && !wanted(SIGINT, false, SIGINT, false));
    CHECK(!wanted(ok, false, ok, false));
}

static void test_plan(void) {
    restart_hist_t h = { 0 };
    static const int delay[RESTART_MAX] = { 1, 2, 4, 8, 16 };
    for (int i = 0; i < RESTART_MAX; i++) {
        CHECK(restart_plan(&h, 1000 + i) == delay[i]);
        CHECK(h.n == i + 1 && h.at[i] == 1000 + i);
    }
    CHECK(restart_plan(&h, 1005) == -1 && h.n == RESTART_MAX);
    CHECK(restart_plan(&h, 1000 + RESTART_WINDOW_S - 1) == -1);
    CHECK(restart_plan(&h, 1000 + RESTART_WINDOW_S) == 16);      /* the first one is too old: four are left */
    CHECK(h.n == RESTART_MAX && h.at[0] == 1001 && h.at[4] == 1000 + RESTART_WINDOW_S);
    CHECK(restart_plan(&h, 1000 + 3 * RESTART_WINDOW_S) == 1 && h.n == 1);
}

static void test_env(void) {
    restart_hist_t h = { .n = 3, .at = { 10, 10, 25 } }, g;
    char t[RESTART_ENV_LEN], small[12];
    CHECK(restart_env_format(&h, 4711, t, sizeof(t)) && strcmp(t, "1:4711:10,10,25") == 0);
    CHECK(!restart_env_format(&h, 4711, small, sizeof(small)));
    CHECK(restart_env_parse(t, 4711, 25, &g) && g.n == 3 && g.at[0] == 10 && g.at[2] == 25);
    CHECK(!restart_env_parse(t, 4712, 25, &g) && g.n == 0);      /* another process: a variable that was inherited or made up */
    CHECK(!restart_env_parse(t, 4711, 24, &g));                  /* a time to come */
    const restart_hist_t big = { .n = RESTART_MAX, .at = { INT64_MAX / 2, INT64_MAX / 2, INT64_MAX / 2, INT64_MAX / 2, INT64_MAX / 2 } };
    CHECK(restart_env_format(&big, INT_MAX, t, sizeof(t)) && restart_env_parse(t, INT_MAX, INT64_MAX, &g) && g.n == RESTART_MAX);
    static restart_hist_t f = { .n = 1, .at = { 7 }, .pid_file = "/var/run/a:b,1/k.pid" };      /* with a PID file: whatever its name */
    CHECK(restart_env_format(&f, 9, t, sizeof(t)) && strcmp(t, "1:9:7:/var/run/a:b,1/k.pid") == 0);
    CHECK(!restart_env_format(&f, 9, small, sizeof(small)));
    CHECK(restart_env_parse(t, 9, 7, &g) && g.n == 1 && strcmp(g.pid_file, f.pid_file) == 0);
    CHECK(!restart_env_parse(t, 8, 7, &g) && g.pid_file[0] == '\0');
    memset(f.pid_file, 'x', sizeof(f.pid_file) - 1);
    f.pid_file[0] = '/';
    CHECK(restart_env_format(&f, INT_MAX, t, sizeof(t)) && restart_env_parse(t, INT_MAX, 7, &g) && strcmp(g.pid_file, f.pid_file) == 0);
    char over[RESTART_ENV_LEN + 1];
    snprintf(over, sizeof(over), "%sx", t);                      /* one octet more than a PID file has */
    CHECK(!restart_env_parse(over, INT_MAX, 7, &g) && g.n == 0 && g.pid_file[0] == '\0');
    static const char *const bad[] = { "", "1", "1:", "2:7:1", "1:7", "1:7:", "1:7:1,", "1:7:,1", "1:7:1,,2", "1:7:2,1", "1:7:1x", "1:7:-1", "1:7: 1", "1:+7:1", "1:7:1:2", "1:7:1:", "1:7:1:k.pid",
                                       "1:7:1,1,1,1,1,1", "1:7:99999999999999999999", "1:99999999999:1", "x1:7:1" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        g.n = 9;
        const bool r = restart_env_parse(bad[i], 7, 1000, &g);
        if (r) printf("  taken: '%s'\n", bad[i]);
        CHECK(!r && g.n == 0);
    }
    CHECK(!restart_env_parse(NULL, 7, 1000, &g));

    unsetenv(RESTART_ENV);
    CHECK(!restart_env_take(&g) && g.n == 0);
    h.at[0] = h.at[1] = h.at[2] = restart_now_s();
    CHECK(restart_env_format(&h, getpid(), t, sizeof(t)) && setenv(RESTART_ENV, t, 1) == 0);
    CHECK(restart_env_take(&g) && g.n == 3 && getenv(RESTART_ENV) == NULL);
    CHECK(restart_env_format(&h, getppid(), t, sizeof(t)) && setenv(RESTART_ENV, t, 1) == 0);
    CHECK(!restart_env_take(&g) && g.n == 0 && getenv(RESTART_ENV) == NULL);     /* refused, and gone all the same */
}

/* The PID file of the image before: removed only when it is this process's own and nobody holds it */
static void test_pid_file(void) {
    static restart_hist_t h;
    char dir[] = "karidns_pidf.XXXXXX", link[64], cwd[PATH_MAX / 2];
    struct stat st;
    int fd, ws = 1;
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL && mkdtemp(dir) != NULL);
    CHECK((size_t)snprintf(h.pid_file, sizeof(h.pid_file), "%s/%s/k.pid", cwd, dir) < sizeof(h.pid_file));
    snprintf(link, sizeof(link), "%s/link", dir);
    restart_pid_file_drop("", 4711);
    restart_pid_file_drop(h.pid_file, 4711);                /* (not there) */
    static const char *const others[] = { "4712\n", "4711", "4711\n4711\n", "" };
    for (int i = 0; i < 4; i++) {
        fd = open(h.pid_file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        CHECK(fd >= 0 && write(fd, others[i], strlen(others[i])) == (ssize_t)strlen(others[i]));
        close(fd);
        restart_pid_file_drop(h.pid_file, 4711);
        CHECK(stat(h.pid_file, &st) == 0);
    }
    fd = open(h.pid_file, O_RDWR | O_TRUNC | O_CLOEXEC);
    CHECK(fd >= 0 && write(fd, "4711\n", 5) == 5 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    restart_pid_file_drop(h.pid_file, 4711);                /* a server has it */
    CHECK(stat(h.pid_file, &st) == 0);
    close(fd);
    CHECK(symlink("k.pid", link) == 0);
    restart_pid_file_drop(link, 4711);
    CHECK(stat(h.pid_file, &st) == 0 && lstat(link, &st) == 0 && unlink(link) == 0);
    restart_pid_file_drop(dir, 4711);                       /* no regular file */
    restart_pid_file_drop(h.pid_file, 4711);
    CHECK(stat(h.pid_file, &st) != 0 && errno == ENOENT);

    fflush(stdout);
    const pid_t p = fork();                                 /* at the exit of the process that asked for it, and not of its child */
    if (p == 0) {
        static const restart_hist_t none;
        char b[32];
        restart_pid_file_at_exit(&none);
        restart_pid_file_at_exit(&h);
        fd = open(h.pid_file, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
        const int n = snprintf(b, sizeof(b), "%d\n", (int)getpid());
        if (fd < 0 || write(fd, b, (size_t)n) != n) _exit(1);
        close(fd);
        const pid_t c = fork();
        if (c == 0) exit(0);
        if (waitpid(c, &ws, 0) != c || ws != 0 || stat(h.pid_file, &st) != 0) _exit(2);
        exit(0);
    }
    CHECK(waitpid(p, &ws, 0) == p && ws == 0);
    CHECK(stat(h.pid_file, &st) != 0 && errno == ENOENT);
    CHECK(rmdir(dir) == 0);
}

static int64_t ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static pid_t signal_later(int sig, int ms) {
    const pid_t me = getpid(), p = fork();
    if (p == 0) {
        usleep((useconds_t)ms * 1000);
        kill(me, sig);
        _exit(0);
    }
    return p;
}

static void test_backoff_wait(void) {
    sigset_t before;
    volatile sig_atomic_t stop = 0;
    sigprocmask(SIG_BLOCK, NULL, &before);
    signal(SIGTERM, SIG_DFL);                               /* (a shell starts a background job with SIGINT ignored, and such a signal never gets pending; the manager has handlers) */
    signal(SIGINT, SIG_DFL);
    signal(SIGHUP, SIG_DFL);
    int64_t t0 = ms_now();
    CHECK(restart_backoff_wait(300, &stop));
    CHECK(ms_now() - t0 >= 299);
    t0 = ms_now();
    pid_t p = signal_later(SIGHUP, 50);                     /* a reload that comes now does not cut the wait short */
    CHECK(restart_backoff_wait(400, &stop) && ms_now() - t0 >= 399);
    waitpid(p, NULL, 0);
    static const int stops[] = { SIGTERM, SIGINT };
    for (int i = 0; i < 2; i++) {
        t0 = ms_now();
        p = signal_later(stops[i], 100);
        CHECK(!restart_backoff_wait(30000, &stop));
        CHECK(ms_now() - t0 < 15000);
        waitpid(p, NULL, 0);
    }
    raise(SIGTERM);                                         /* pending already (blocked by the calls above): not lost, also with no time to wait */
    CHECK(!restart_backoff_wait(0, &stop));
    stop = 1;
    CHECK(!restart_backoff_wait(30000, &stop));
    sigprocmask(SIG_SETMASK, &before, NULL);
}

/* ---- restart_exec(): this program again as the new image ---- */

static char g_self[PATH_MAX];

static int exec_child_main(int argc, char **argv) {
    /* the exit status names the first thing that is wrong */
    restart_hist_t h;
    char cwd[PATH_MAX];
    sigset_t m;
    if (argc != 4 || atol(argv[2]) != (long)getpid()) return 11;                /* the same PID */
    if (!restart_env_take(&h) || h.n != 2 || getenv(RESTART_ENV)) return 12;
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, argv[3]) != 0) return 13;
    for (int fd = 3; fd < 64; fd++)
        if (fcntl(fd, F_GETFD) != -1) return 14;
    sigprocmask(SIG_BLOCK, NULL, &m);
    if (sigismember(&m, SIGTERM) || sigismember(&m, SIGHUP) || !sigismember(&m, SIGUSR2)) return 15;
    struct sigaction hup;
    if (sigaction(SIGHUP, NULL, &hup) != 0 || hup.sa_handler != SIG_IGN) return 16;      /* a reload before the new image has its handler does not end it */
    return 42;
}

static void test_exec(void) {
    char cwd[PATH_MAX];
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL);
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
        char pid[24];
        volatile sig_atomic_t stop = 0;
        sigset_t mask;
        restart_hist_t h = { .n = 2, .at = { restart_now_s(), restart_now_s() } };
        snprintf(pid, sizeof(pid), "%ld", (long)getpid());
        char *const args[] = { g_self, (char *)"--exec-child", pid, cwd, NULL };
        sigemptyset(&mask);
        sigaddset(&mask, SIGUSR2);
        if (open("/dev/null", O_RDONLY) < 0 || dup2(0, 40) != 40 || chdir("/") != 0 || !restart_backoff_wait(0, &stop)) _exit(1);
        const char *what;
        restart_exec(g_self, args, cwd, &mask, &h, &what);
        _exit(2);
    }
    int st = 0;
    CHECK(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 42);
    if (WIFEXITED(st) && WEXITSTATUS(st) != 42) printf("  the new image says %d\n", WEXITSTATUS(st));

    const pid_t q = fork();                                 /* what fails leaves the process alive, with the reason */
    if (q == 0) {
        sigset_t mask;
        restart_hist_t h = { .n = 1, .at = { 1 } };
        char *const args[] = { g_self, NULL };
        sigemptyset(&mask);
        const char *what = "";
        if (restart_exec(g_self, args, "/nonexistent/dir", &mask, &h, &what) != ENOENT || !strstr(what, "go back to the directory")) _exit(1);
        if (restart_exec(g_self, args, "", &mask, &h, &what) != ENOENT || !strstr(what, "is not known")) _exit(2);
        if (restart_exec("", args, cwd, &mask, &h, &what) != ENOENT || !strstr(what, "execute")) _exit(3);
        if (restart_exec("/nonexistent/karidns", args, cwd, &mask, &h, &what) != ENOENT || !strstr(what, "execute") || getenv(RESTART_ENV)) _exit(4);
        _exit(0);
    }
    CHECK(waitpid(q, &st, 0) == q && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

static void test_self_path(void) {
    char b[PATH_MAX];
    struct stat a, c;
    restart_self_path(g_self, b, sizeof(b));
    CHECK(stat(b, &a) == 0 && stat(g_self, &c) == 0 && a.st_ino == c.st_ino);
    char tiny[2] = "x";
    restart_self_path("k", tiny, sizeof(tiny));             /* no room for the path of the system: argv[0] */
    CHECK(strcmp(tiny, "k") == 0);
    restart_self_path(NULL, tiny, 1);
    CHECK(tiny[0] == '\0');
}

/* ---- the record: modules, stack, formatting ---- */

static const crec_seg_t SEGS[] = {
    { 0x201000, 0x300000, 0x200000, "karidns" },
    { 0x800010000, 0x800020000, 0x800000000, "libc.so.7" },
};

static void test_lookup(void) {
    crec_loc_t l;
    CHECK(crec_lookup(SEGS, 2, 0x201000, &l) && strcmp(l.mod, "karidns") == 0 && l.off == 0x1000);
    CHECK(crec_lookup(SEGS, 2, 0x2fffff, &l) && l.off == 0xfffff);
    CHECK(!crec_lookup(SEGS, 2, 0x300000, &l) && l.mod[0] == '\0' && l.off == 0x300000);
    CHECK(!crec_lookup(SEGS, 2, 0x200fff, &l));             /* the module's data, not its code */
    CHECK(crec_lookup(SEGS, 2, 0x800012345, &l) && strcmp(l.mod, "libc.so.7") == 0 && l.off == 0x12345);
    CHECK(!crec_lookup(SEGS, 0, 0x201000, &l) && !crec_lookup(SEGS, 2, 0, &l));

    const crec_seg_t *s;
    crec_snapshot_modules();
    const int n = crec_modules(&s);
    CHECK(n >= 2 && n <= CREC_SEGS_MAX);
    CHECK(crec_lookup(s, n, (uint64_t)(uintptr_t)&test_lookup, &l) && l.off < 0x10000000);
    CHECK(crec_lookup(s, n, (uint64_t)(uintptr_t)&test_lookup, &l) && !strchr(l.mod, '/'));
    CHECK(!crec_lookup(s, n, (uint64_t)(uintptr_t)&g_fail, &l));
}

static void test_scan(void) {
    enum { N = CREC_SCAN_MAX / sizeof(uintptr_t) + 64 };
    uintptr_t *st = calloc(N, sizeof(*st));
    static crash_slot_t s;
    if (!st) abort();
    const uintptr_t lo = (uintptr_t)st, hi = (uintptr_t)(st + N);
    memset(&s, 0, sizeof(s));
    st[2] = 0x201234;                                       /* below sp */
    st[10] = 0x201500;
    st[11] = 0xdeadbeefcafe;                                /* data: not kept */
    st[12] = (uintptr_t)st;                                 /* a heap pointer: not kept */
    st[13] = 0x800010008;
    crec_scan_stack(&s, SEGS, 2, (uintptr_t)&st[5], lo, hi);
    CHECK(s.nstack == 2 && s.stack[0].off == 0x1500 && s.stack[1].off == 0x10008 && strcmp(s.stack[1].mod, "libc.so.7") == 0);
    s.nstack = 0;
    crec_scan_stack(&s, SEGS, 2, (uintptr_t)&st[5] + 1, lo, hi);                  /* a crooked sp: rounded up */
    CHECK(s.nstack == 2);
    s.nstack = 0;
    crec_scan_stack(&s, SEGS, 2, lo - 4096, lo, hi);        /* a stack overflow: from the low end */
    CHECK(s.nstack == 3 && s.stack[0].off == 0x1234);
    s.nstack = 0;
    crec_scan_stack(&s, SEGS, 2, hi, lo, hi);
    crec_scan_stack(&s, SEGS, 2, (uintptr_t)-3, lo, hi);
    crec_scan_stack(&s, SEGS, 2, lo, 0, 0);                 /* a thread whose stack is not known */
    CHECK(s.nstack == 0);
    /* a fault in the stack is one in its guard: what is above that page */
    CHECK(crec_stack_low(0x10010, 0x10000, 0x20000, 4096) == 0x11000 && crec_stack_low(0x1fff0, 0x10000, 0x20000, 4096) == 0x20000);
    CHECK(crec_stack_low(0x10, 0x10000, 0x20000, 4096) == 0x10000 && crec_stack_low(0x20000, 0x10000, 0x20000, 4096) == 0x10000);
    st[N - 1] = 0x201999;
    crec_scan_stack(&s, SEGS, 2, (uintptr_t)&st[20], lo, hi);
    CHECK(s.nstack == 0);                                   /* CREC_SCAN_MAX octets and no more */
    crec_scan_stack(&s, SEGS, 2, (uintptr_t)&st[N - 1], lo, hi);
    CHECK(s.nstack == 1 && s.stack[0].off == 0x1999);       /* the last word */
    s.nstack = 0;
    for (int i = 0; i < 100; i++) st[i] = 0x201000 + (uintptr_t)i;
    crec_scan_stack(&s, SEGS, 2, lo, lo, hi);
    CHECK(s.nstack == CREC_STACK_MAX && s.stack[CREC_STACK_MAX - 1].off == 0x1000 + CREC_STACK_MAX - 1);
    free(st);
}

static void fill(crash_slot_t *s) {
    memset((void *)s, 0, sizeof(*s));
    s->magic = CREC_MAGIC;
    s->version = CREC_VERSION;
    s->pid = 123;
    s->tid = 100123;
    s->when = 1766361600;                                   /* 2025-12-22T00:00:00Z */
    strcpy(s->role, "Backend");
    strcpy(s->thread, "kd-worker3");
    strcpy(s->server, "0.0.0");
    s->sig = SIGSEGV;
    s->code = SEGV_MAPERR;
    s->sysno = -1;
    s->addr = 0x10;
    strcpy(s->pc.mod, "karidns");
    s->pc.off = 0x1234;
    s->nregs = 2;
    s->regs[0] = 0x201234;
    s->nstack = 2;
    strcpy(s->stack[0].mod, "libc.so.7");
    s->stack[0].off = 0xabc;
    strcpy(s->stack[1].mod, "karidns");
    s->stack[1].off = 0xdef;
}

static void test_states(void) {
    static crash_slot_t s, r;
    memset(&s, 0, sizeof(s));
    CHECK(crash_record_take(NULL, &r) == CREC_EMPTY && crash_record_take(&s, &r) == CREC_EMPTY);
    CHECK(crec_claim(&s) && !crec_claim(&s));               /* one writer */
    int64_t t0 = ms_now();
    crec_wait_complete(&s, 30);
    CHECK(ms_now() - t0 >= 29);                             /* bounded */
    CHECK(crash_record_take(&s, &r) == CREC_WRITING && atomic_load(&s.state) == CREC_EMPTY);
    fill(&s);
    atomic_store(&s.state, CREC_CORE_DONE);
    CHECK(!crec_claim(&s));
    CHECK(crash_record_take(&s, &r) == CREC_CORE_DONE && r.sig == SIGSEGV && s.sig == 0);
    CHECK(crash_record_take(&s, &r) == CREC_EMPTY);         /* emptied: the next crash gets the slot */
    fill(&s);
    atomic_store(&s.state, CREC_COMPLETE);
    t0 = ms_now();
    crec_wait_complete(&s, 5000);
    CHECK(ms_now() - t0 < 2500);
    CHECK(crash_record_take(&s, &r) == CREC_COMPLETE && r.nstack == 2 && crec_claim(&s));

    /* a hostile child: texts without an end, control characters, counts and states out of range */
    memset((void *)&s, 0xff, sizeof(s));
    CHECK(crash_record_take(&s, &r) == CREC_WRITING);
    memset((void *)&s, 0x1b, sizeof(s));
    s.magic = CREC_MAGIC;
    s.version = CREC_VERSION;
    atomic_store(&s.state, CREC_COMPLETE);
    CHECK(crash_record_take(&s, &r) == CREC_COMPLETE);
    CHECK(r.nregs == CREC_REGS_MAX && r.nstack == CREC_STACK_MAX);
    CHECK(strlen(r.role) == sizeof(r.role) - 1 && r.role[0] == '?' && strlen(r.stack[31].mod) == CREC_MOD_NAME - 1);
    char text[CREC_TEXT_MAX];
    const size_t n = crec_format(&r, CREC_COMPLETE, "killed by signal 11", text, sizeof(text));
    CHECK(n == strlen(text) && n < sizeof(text) - 1 && !strchr(text, 0x1b));      /* the longest record fits */
    fill(&s);
    s.version++;
    atomic_store(&s.state, CREC_COMPLETE);
    CHECK(crash_record_take(&s, &r) == CREC_WRITING);
}

static void test_format(void) {
    static crash_slot_t s;
    char t[CREC_TEXT_MAX], line[256], small[64];
    fill(&s);
    size_t n = crec_format(&s, CREC_COMPLETE, "killed by signal 11", t, sizeof(t));
    CHECK(n == strlen(t));
    static const char *const want[] = { "KariDNS 0.0.0\n", "2025-12-22T00:00:00Z", "Backend, pid 123\n", "kd-worker3, tid 100123\n", "killed by signal 11\n", "signal:     11 (SIGSEGV)\n",
                                        "(SEGV_MAPERR: address not mapped)\n", "si_addr:    0x10\n", "pc:         karidns+0x1234\n", "#0  libc.so.7+0xabc\n", "#1  karidns+0xdef\n" };
    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
        if (!strstr(t, want[i])) printf("  not in the text: %s\n", want[i]);
        CHECK(strstr(t, want[i]) != NULL);
    }
    CHECK(!strstr(t, "si_syscall") && !strstr(t, "cut short"));
    if (crec_reg_name(0)) CHECK(strstr(t, " 0x0000000000201234\n") != NULL);
    CHECK(crec_reg_name(CREC_REGS_MAX) == NULL);
    crec_summary(&s, line, sizeof(line));
    CHECK(strstr(line, "signal 11 (SIGSEGV)") && strstr(line, "at karidns+0x1234") && strstr(line, "thread kd-worker3"));
    s.sysno = 499;
    s.pc.mod[0] = '\0';
    s.when = INT64_MAX;                                     /* no such date */
    crec_format(&s, CREC_CORE_DONE, "x", t, sizeof(t));
    CHECK(strstr(t, "si_syscall: 499") && strstr(t, "cut short by a fault") && strstr(t, "0x1234 (in no module)") && strstr(t, "time:       ?"));
    n = crec_format(&s, CREC_COMPLETE, "x", small, sizeof(small));
    CHECK(n == sizeof(small) - 1 && strlen(small) == n);

    static const int sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP };
    for (size_t i = 0; i < 6; i++) CHECK(strncmp(crec_sig_name(sigs[i]), "SIG", 3) == 0);
    CHECK(strcmp(crec_sig_name(SIGTERM), "?") == 0);
    CHECK(strstr(crec_code_name(SIGSEGV, SI_USER), "SI_USER") && strcmp(crec_code_name(SIGBUS, 4242), "?") == 0);
}

/* ---- the file ---- */

static char g_dir[PATH_MAX];

static void read_file(const char *name, char *buf, size_t cap) {
    char p[PATH_MAX + 64];
    snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    const int fd = open(p, O_RDONLY);
    const ssize_t n = fd >= 0 ? read(fd, buf, cap - 1) : -1;
    buf[n > 0 ? n : 0] = '\0';
    if (fd >= 0) close(fd);
}

static int count_files(void) {
    int n = 0;
    DIR *d = opendir(g_dir);
    for (struct dirent *e; d && (e = readdir(d));) n += strncmp(e->d_name, CREC_FILE, sizeof(CREC_FILE) - 1) == 0;
    if (d) closedir(d);
    return n;
}

static void test_write(void) {
    char b[64], tmp[64];
    struct stat st;
    snprintf(g_dir, sizeof(g_dir), "%s/karidns_crec.XXXXXX", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
    CHECK(mkdtemp(g_dir) != NULL);
    const int d = open(g_dir, O_RDONLY | O_DIRECTORY);
    CHECK(d >= 0);
    /* a link where the record or its temporary file goes is replaced, not followed */
    const int v = openat(d, "victim", O_WRONLY | O_CREAT, 0644);
    CHECK(v >= 0 && write(v, "victim", 6) == 6);
    close(v);
    snprintf(tmp, sizeof(tmp), CREC_FILE ".tmp.%d", (int)getpid());
    CHECK(symlinkat("victim", d, CREC_FILE) == 0 && symlinkat("victim", d, tmp) == 0);
    const mode_t um = umask(0);
    CHECK(crash_record_write(d, "record 0", 8));
    umask(um);
    CHECK(fstatat(d, CREC_FILE, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0600);
    read_file("victim", b, sizeof(b));
    CHECK(strcmp(b, "victim") == 0);
    unlinkat(d, CREC_FILE ".1", 0);                         /* (the link, moved out of the way) */
    for (int i = 1; i < 13; i++) {
        snprintf(b, sizeof(b), "record %d", i);
        CHECK(crash_record_write(d, b, strlen(b)));
    }
    CHECK(count_files() == CREC_FILES_KEPT);
    read_file(CREC_FILE, b, sizeof(b));
    CHECK(strcmp(b, "record 12") == 0);
    read_file(CREC_FILE ".1", b, sizeof(b));
    CHECK(strcmp(b, "record 11") == 0);
    read_file(CREC_FILE ".9", b, sizeof(b));
    CHECK(strcmp(b, "record 3") == 0);
    CHECK(!crash_record_write(-1, "x", 1) && errno == EBADF);
    /* a disk that is full: no half record, and the one before it stays */
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
        struct rlimit rl = { 4, 4 };
        signal(SIGXFSZ, SIG_IGN);
        setrlimit(RLIMIT_FSIZE, &rl);
        _exit(!crash_record_write(d, "too long", 8) && errno == EFBIG ? 0 : 1);
    }
    int ws = 1;
    CHECK(waitpid(p, &ws, 0) == p && ws == 0);
    read_file(CREC_FILE, b, sizeof(b));
    CHECK(strcmp(b, "record 12") == 0 && count_files() == CREC_FILES_KEPT);
    for (int i = 0; i < CREC_FILES_KEPT; i++) {
        snprintf(b, sizeof(b), i ? CREC_FILE ".%d" : CREC_FILE, i);
        unlinkat(d, b, 0);
    }
    unlinkat(d, "victim", 0);
    close(d);
    CHECK(rmdir(g_dir) == 0);
}

/* ---- real crashes ---- */

static crash_slot_t *g_s;

NOSAN static void do_segv(void) { *(volatile int *)(uintptr_t)0x10 = 1; }
NOSAN static int deep(volatile int *p) {
    volatile int here[256];
    here[0] = *p + 1;
    return here[0] == 0 ? 0 : deep(here) + here[0];
}
NOSAN static void do_overflow(void) {
    volatile int z = 0;
    z = deep(&z);
}
static void do_abort(void) { abort(); }
static void do_ill(void) { __builtin_trap(); }
static void do_user(void) { kill(getpid(), SIGSEGV); }
#if defined(__x86_64__) || defined(__amd64__)
static void do_wild_sp(void) { __asm__ volatile("movq $0x1000, %rsp; pushq $1"); }
#else
static void do_wild_sp(void) {}
#endif
#ifdef __FreeBSD__
static void do_trapcap(void) {
    int on = PROC_TRAPCAP_CTL_ENABLE;
    if (procctl(P_PID, 0, PROC_TRAPCAP_CTL, &on) != 0 || cap_enter() != 0) _exit(77);
    (void)open("/etc/passwd", O_RDONLY);
    _exit(78);                                              /* (the handler returned: the process went on after a violation) */
}
#endif

static void *thread_main(void *arg) {
    dns_thread_namef("kd-test", 7);
    (*(void (**)(void))arg)();
    return NULL;
}
static void in_thread(void (*f)(void), pthread_attr_t *a) {
    pthread_t t;
    if (pthread_create(&t, a, thread_main, &f) != 0) _exit(76);
    pthread_join(t, NULL);
    _exit(75);
}

/* Runs f in a child with the handlers on; the end of the child and its record */
static int crash(void (*f)(void), bool thread, crash_slot_t *r, crec_state_t *st) {
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
        struct rlimit rl = { 0, 0 };
        setrlimit(RLIMIT_CORE, &rl);
#ifdef __linux__
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);                 /* (a core_pattern that is a program is started in spite of the limit: half a second for each crash) */
#endif
        crec_install(g_s, "test child");
        dns_thread_name("kd-main");
        if (thread) in_thread(f, NULL);
        f();
        _exit(74);
    }
    int ws = 0;
    if (waitpid(p, &ws, 0) != p) return -1;
    *st = crash_record_take(g_s, r);
    CHECK(*st == CREC_EMPTY || r->pid == (int32_t)p);
    return ws;
}

static void expect(const char *what, void (*f)(void), bool thread, int sig, int code, const char *mod) {
    static crash_slot_t r;
    crec_state_t st = CREC_EMPTY;
    const int before = g_fail;
    const int ws = crash(f, thread, &r, &st);
    CHECK(WIFSIGNALED(ws) && WTERMSIG(ws) == sig);          /* the end is the one without a handler */
    CHECK(st == CREC_COMPLETE);
    if (st == CREC_COMPLETE) {
        CHECK(r.sig == sig && (code == 0 || r.code == code));
        CHECK(strcmp(r.thread, thread ? "kd-test7" : "kd-main") == 0 && strcmp(r.role, "test child") == 0 && r.tid != 0);
        CHECK(r.pc.mod[0] != '\0' && (!mod || strncmp(r.pc.mod, mod, strlen(mod)) == 0));
        CHECK(r.nstack >= 1 || f == do_wild_sp);            /* (a lost stack pointer: only the never used end of the stack is left to read) */
        CHECK(!crec_reg_name(0) || r.nregs >= 18);
    }
    if (g_fail != before) {
        char sum[256];
        crec_summary(&r, sum, sizeof(sum));
        printf("  %s%s: wait status 0x%x, state %d, %u stack words, %s\n", what, thread ? " in a thread" : "", (unsigned)ws, (int)st, (unsigned)r.nstack, sum);
    }
}

#define CROWD 8
static _Atomic int g_ready;
static void do_crowd_member(void) {
    atomic_fetch_add(&g_ready, 1);
    while (atomic_load(&g_ready) < CROWD) {}
    do_segv();
}
static void do_crowd(void) {
    pthread_t t[CROWD];
    static void (*f)(void) = do_crowd_member;
    for (int i = 0; i < CROWD; i++)
        if (pthread_create(&t[i], NULL, thread_main, &f) != 0) _exit(76);
    for (int i = 0; i < CROWD; i++) pthread_join(t[i], NULL);
}

#if (defined(__x86_64__) || defined(__amd64__)) && !defined(SANITIZER_BUILD)
/* The walk of the stack faults itself: the low end of the thread's stack is taken away, and SP is below it */
static unsigned char *g_low;
static void do_broken_walk(void) {
    mprotect(g_low, 65536, PROT_NONE);
    do_wild_sp();
}
static void do_broken_walk_main(void) {
    const size_t size = 1024 * 1024;
    pthread_attr_t a;
    g_low = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (g_low == MAP_FAILED || pthread_attr_init(&a) != 0 || pthread_attr_setstack(&a, g_low, size) != 0) _exit(76);
    in_thread(do_broken_walk, &a);
}
#endif

static void test_crashes(void) {
    CHECK(crash_record_init() && crash_record_init());
    CHECK(crash_record_slot(-1) == NULL && crash_record_slot(CREC_SLOTS) == NULL && crash_record_slot(CREC_SLOTS - 1) != NULL);
    g_s = crash_record_slot(CREC_SLOT_BACKEND);
    if (!g_s) abort();
    expect("bad pointer", do_segv, false, SIGSEGV, SEGV_MAPERR, NULL);
    expect("bad pointer", do_segv, true, SIGSEGV, SEGV_MAPERR, NULL);
    expect("abort", do_abort, false, SIGABRT, 0, "lib");
    expect("abort", do_abort, true, SIGABRT, 0, "lib");
    expect("trap instruction", do_ill, false,
#if defined(__aarch64__)
           SIGTRAP,
#else
           SIGILL,
#endif
           0, NULL);
    expect("kill -SEGV", do_user, false, SIGSEGV, SI_USER, NULL);
    expect("stack overflow", do_overflow, false, SIGSEGV, 0, NULL);
    expect("stack overflow", do_overflow, true, SIGSEGV, 0, NULL);
#if defined(__x86_64__) || defined(__amd64__)
    expect("wild stack pointer", do_wild_sp, true, SIGSEGV, 0, NULL);
#endif
    static crash_slot_t r;
    crec_state_t st;
#ifdef __FreeBSD__
    if (!UNDER_SANITIZER) {
        expect("Capsicum violation", do_trapcap, false, SIGTRAP, TRAP_CAP, "lib");
        const int ws = crash(do_trapcap, true, &r, &st);
        CHECK(WIFSIGNALED(ws) && WTERMSIG(ws) == SIGTRAP && r.sysno > 0 && r.err == ECAPMODE);
    }
#endif
#if (defined(__x86_64__) || defined(__amd64__)) && !defined(SANITIZER_BUILD)
    {
        const int ws = crash(do_broken_walk_main, false, &r, &st);
        CHECK(WIFSIGNALED(ws) && st == CREC_CORE_DONE && r.sig == SIGSEGV && r.nregs >= 18 && strcmp(r.thread, "kd-test7") == 0);
    }
#endif
    int whole = 0;
    const int rounds = UNDER_SANITIZER ? 20 : 300;
    for (int i = 0; i < rounds; i++) {
        const int ws = crash(do_crowd, false, &r, &st);
        whole += WIFSIGNALED(ws) && WTERMSIG(ws) == SIGSEGV && st == CREC_COMPLETE && r.sig == SIGSEGV;
    }
    if (whole != rounds) printf("  %d threads that crash together: %d whole records of %d\n", CROWD, whole, rounds);
    CHECK(whole == rounds);

    /* crash_record_child(): what the server calls; a sanitizer keeps its own handlers */
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
        struct sigaction sa;
        crash_record_child(CREC_SLOTS, "none");             /* (no slot: nothing is installed) */
        const bool off = g_dns_thread_hook == NULL;
        dns_thread_set_namef(pthread_self(), "kd-none", 1);  /* (as a creator names its thread: no hook in it) */
        dns_thread_started("kd-none");
        crash_record_child(CREC_SLOT_BACKEND, "Backend");
        dns_thread_started("kd-x");
        sigaction(SIGBUS, NULL, &sa);
        _exit(off && (UNDER_SANITIZER || ((sa.sa_flags & SA_ONSTACK) && g_dns_thread_hook)) ? 0 : 1);
    }
    int ws = 1;
    CHECK(waitpid(p, &ws, 0) == p && ws == 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--exec-child") == 0) return exec_child_main(argc, argv);
    if (!realpath(argv[0], g_self)) {
        perror(argv[0]);
        return 1;
    }
    test_watch();
    test_plan();
    test_env();
    test_pid_file();
    test_backoff_wait();
    test_exec();
    test_self_path();
    test_lookup();
    test_scan();
    test_states();
    test_format();
    test_write();
    test_crashes();
    printf("%s: %d checks, %d failed\n", g_fail ? "FAIL" : "PASS", g_checks, g_fail);
    return g_fail ? 1 : 0;
}
