/*
 * test_ctrl_client.c - the client commands of karidns-ctrl (src/ctrld/ctrl_main.c, ctrl_client.c, ctrl_call.c) against a server in another process (ctrl_responder.h): arguments, profiles,
 * the lock, enrollment, `call` with every status and exit code, and both rotations.  Every command runs as a child with real standard input and output.  The algorithms are the toy ones of
 * ctl_fake_pq.h, so this also runs where OpenSSL is older than 3.5.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#endif
#include "ctl_fake_pq.h"
#include "ctl_selftest.h"
#include "ctrl_responder.h"

/* The sandbox is real in tests/run_ctrl_supervisor_test.sh.  Here it would keep the coverage from being written */
#define cap_enter() 0
#define cap_rights_limit(a, b) ((void)(a), (void)(b), 0)
/* the disk of a busy host */
static unsigned g_fsync_ms;
static struct { uint64_t end; unsigned soon; } *g_slow;      /* (shared with the children) when the last slow one ended, and how many began less than 2.5 s later */
static uint64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static int slow_fsync(int fd) {
    if (g_fsync_ms) {
        if (g_slow->end && mono_ms() - g_slow->end < 2500) g_slow->soon++;
        usleep(g_fsync_ms * 1000);
        g_slow->end = mono_ms();
    }
    return fsync(fd);
}
#define fsync(fd) slow_fsync(fd)
/* whoever has to wait for a lock says so here */
static int g_waits = -1;
static int seen_flock(int fd, int op) {
    if (g_waits < 0 || op != LOCK_EX) return flock(fd, op);
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) return 0;
    (void)!write(g_waits, "x", 1);
    return flock(fd, op);
}
#define flock(fd, op) seen_flock(fd, op)
/* a process that is held between its look for a key and the key it makes */
static unsigned g_rand_ms;
static int slow_rand(uint8_t *p, size_t n) {
    if (g_rand_ms) usleep(g_rand_ms * 1000);
    return ctl_rand(p, n);
}
#define ctl_rand(p, n) slow_rand(p, n)
/* a way with an MTU that is smaller than a full datagram */
static size_t g_mtu;
static ssize_t small_send(int fd, const void *p, size_t n, int flags) {
    if (!g_mtu || n <= g_mtu) return send(fd, p, n, flags);
    errno = EMSGSIZE;
    return -1;
}
#define send(fd, p, n, flags) small_send(fd, p, n, flags)
#include "../src/ctrld/ctrl_client.c"
#undef send
#undef ctl_rand
#undef fsync
#include "../src/ctrld/ctrl_call.c"
#define usage main_usage
#define number main_number
#define ctl_selftest(c, w) (g_selftest ? (*(w) = "a part", g_selftest) : 0)
static int g_selftest;
#undef KARIDNS_UNIT_TEST
#define KARIDNS_UNIT_TEST 1
#include "../src/ctrld/ctrl_main.c"

static ctl_crypto_t *C;
static char g_top[] = "/tmp/ctrl_client.XXXXXX", g_dir[64], g_addr[40];

typedef struct {
    int rc;
    char out[600000], err[8000], prof[70000];
    size_t nout, nerr, nprof;
} result_t;
static result_t R;

static bool g_out_full;                          /* standard output of the next one does not block, and is full */

typedef struct {
    pid_t pid;
    int in, out, err, prof_in, prof;
} proc_t;

/* starts `karidns-ctrl args...`; descriptor 8 is the profile that goes in, 9 the one that comes out */
static proc_t begin(const char *args) {
    proc_t p;
    int in[2], out[2], err[2], pi[2], po[2];
    CHECK(pipe(in) == 0 && pipe(out) == 0 && pipe(err) == 0 && pipe(pi) == 0 && pipe(po) == 0);
    if (g_out_full) {
        char fill[1024];
        memset(fill, '-', sizeof(fill));
        CHECK(fcntl(out[1], F_SETFL, O_NONBLOCK) == 0);
        while (write(out[1], fill, sizeof(fill)) > 0) { }
    }
    fflush(NULL);
    p.pid = fork();
    CHECK(p.pid >= 0);
    if (p.pid == 0) {
        char t[2000], *v[40];
        int n = 0;
        v[n++] = (char *)(uintptr_t)"karidns-ctrl";
        snprintf(t, sizeof(t), "%s", args);
        for (char *w = strtok(t, " "); w; w = strtok(NULL, " ")) v[n++] = w;
        v[n] = NULL;
        signal(SIGPIPE, SIG_DFL);                /* (the test ignores it, the program has to do that by itself) */
        const int a = fcntl(pi[0], F_DUPFD, 40), b = fcntl(po[1], F_DUPFD, 40);
        dup2(in[0], 0);
        dup2(out[1], 1);
        dup2(err[1], 2);
        for (int fd = 3; fd < 40; fd++) close(fd);
        dup2(a, 8);
        dup2(b, 9);
        close(a);
        close(b);
        exit(ctrl_main(n, v));
    }
    close(in[0]);
    close(out[1]);
    close(err[1]);
    close(pi[0]);
    close(po[1]);
    p.in = in[1];
    p.out = out[0];
    p.err = err[0];
    p.prof_in = pi[1];
    p.prof = po[0];
    return p;
}

static void give(int *fd, const char *text) {
    if (text) (void)!write(*fd, text, strlen(text));
    close(*fd);
    *fd = -1;
}

/* reads everything until the end; the exit status */
static int end(proc_t *p) {
    struct pollfd f[3] = { { .fd = p->out, .events = POLLIN }, { .fd = p->err, .events = POLLIN }, { .fd = p->prof, .events = POLLIN } };
    char *const to[3] = { R.out, R.err, R.prof };
    size_t *const n[3] = { &R.nout, &R.nerr, &R.nprof };
    const size_t cap[3] = { sizeof(R.out), sizeof(R.err), sizeof(R.prof) };
    int left = 3, st;
    R.nout = R.nerr = R.nprof = 0;
    if (p->in >= 0) close(p->in);
    if (p->prof_in >= 0) close(p->prof_in);
    while (left) {
        CHECK(poll(f, 3, 60000) > 0);
        for (int i = 0; i < 3; i++) {
            if (!f[i].revents) continue;
            const ssize_t k = read(f[i].fd, to[i] + *n[i], cap[i] - 1 - *n[i]);
            if (k > 0) {
                *n[i] += (size_t)k;
                continue;
            }
            close(f[i].fd);
            f[i].fd = -1;
            left--;
        }
    }
    R.out[R.nout] = R.err[R.nerr] = R.prof[R.nprof] = '\0';
    CHECK(waitpid(p->pid, &st, 0) == p->pid);
    R.rc = WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
    return R.rc;
}

static int run(const char *args, const char *in, const char *prof) {
    proc_t p = begin(args);
    give(&p.in, in);
    give(&p.prof_in, prof);
    return end(&p);
}

#define WANT(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\nrc %d\nout: %.3000s\nerr: %s\nprofile: %.200s\n", __FILE__, __LINE__, #c, R.rc, R.out, R.err, R.prof); exit(1); } } while (0)
static int runf(const char *in, const char *prof, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int runf(const char *in, const char *prof, const char *fmt, ...) {
    char t[2000];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(t, sizeof(t), fmt, ap);
    va_end(ap);
    (void)z("quota");
    return run(t, in, prof);
}
/* The client and the server write a file to the disk before each handshake, and an fsync() takes seconds on a host whose disk has other work: a minute for what has to come, 7 s where the time has to run out */
static int call(const char *in) { return runf(in, NULL, "call --server ns1 --state-dir %s --timeout 60", g_dir); }
static int call_vain(const char *in) { return runf(in, NULL, "call --server ns1 --state-dir %s --timeout 7", g_dir); }
static int lines(const char *s) { int n = 0; for (; *s; s++) n += *s == '\n'; return n; }

/* --- */

static void main_arguments(void) {
    static const struct { const char *args; int rc; const char *err; } T[] = {
        { "", 2, "Usage:" }, { "--help", 0, "" }, { "-h", 0, "" }, { "--version", 0, "" }, { "--self-test", 0, "" }, { "nonsense", 2, "unknown command" }, { "--help x", 2, "unknown command" },
        { "call", 2, "either --server NAME or --profile-fd" }, { "call --server a --profile-fd 8", 2, "either" }, { "call --server a --profile-out-fd 9", 2, "either" },
        { "call --server", 2, "--server needs a value" }, { "call --server=", 2, "needs a value" }, { "call --server a --server b", 2, "--server is given twice" }, { "call --name a", 2, "unknown option --name" },
        { "call server", 2, "unknown option server" }, { "call --server a --timeout 0", 2, "--timeout: not a number" }, { "call --server a --timeout 601", 2, "not a number" }, { "call --server a --timeout 5s", 2, "not a number" },
        { "call --profile-fd 2", 2, "not a number" }, { "call --profile-fd 8 --profile-fd 9", 2, "twice" }, { "call --profile-fd 8 --profile-out-fd 8", 2, "the same descriptor" },
        { "enroll --server 192.0.2.1", 2, "enroll needs" }, { "enroll --no-approval yes", 2, "unknown option" }, { "keygen", 2, "keygen needs" }, { "keygen --name a/b", 2, "keygen needs" }, { "rotate", 2, "rotate needs" },
        { "reset-clock", 2, "reset-clock needs" }, { "rotate --profile-fd 8", 2, "unknown option" }, { "serve", 64, "not by hand" },
        { "call --a-very-long-option-name-that-is-longer-than-the-buffer x", 2, "unknown option" },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        run(T[i].args, NULL, NULL);
#ifndef __FreeBSD__
        if (strcmp(T[i].args, "serve") == 0) { WANT(R.rc == 2 && strstr(R.err, "FreeBSD only")); continue; }
#endif
        WANT(R.rc == T[i].rc && strstr(R.err, T[i].err) && (T[i].rc == 0) == (R.nout > 0));
    }
    WANT(run("--self-test", NULL, NULL) == 0 && strstr(R.out, "self-test passed: OpenSSL"));
    g_selftest = CTL_ERR_NO_PQ;
    WANT(run("--self-test", NULL, NULL) == 78 && strstr(R.out, "FAILED") && strstr(R.out, "3.5 or later is needed"));
    g_selftest = CTL_ERR;
    WANT(run("--self-test", NULL, NULL) == 78 && strstr(R.out, "FAILED: a part"));
    g_selftest = 0;
}

static void addresses(void) {
    static const struct { const char *in, *out; } T[] = {
        { "192.0.2.1", "192.0.2.1:954" }, { "192.0.2.1:1", "192.0.2.1:1" }, { "192.0.2.1:65535", "192.0.2.1:65535" }, { "2001:db8::1", "[2001:db8::1]:954" }, { "[2001:db8::1]", "[2001:db8::1]:954" },
        { "[2001:db8::1]:8530", "[2001:db8::1]:8530" }, { "::1", "[::1]:954" }, { "", NULL }, { "ns1.example", NULL }, { "192.0.2.1:", NULL }, { "192.0.2.1:0", NULL }, { "192.0.2.1:65536", NULL }, { "192.0.2.1:+5", NULL },
        { "192.0.2.1:5x", NULL }, { "192.0.2", NULL }, { "[192.0.2.1]:5", NULL }, { "[2001:db8::1", NULL }, { "[2001:db8::1]5", NULL }, { "[2001:db8::1]:", NULL }, { "0.0.0.0", NULL }, { "::", NULL }, { "224.0.0.1", NULL },
        { "fe80::1", NULL }, { "::ffff:192.0.2.1", NULL }, { "1111111111111111111111111111111111111111111111111111111111111111111111111111111111111", NULL },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        ctl_addr_t a;
        char t[64];
        CHECK(addr_parse(T[i].in, &a) == (T[i].out != NULL));
        if (!T[i].out) continue;
        addr_text(&a, t);
        CHECK(strcmp(t, T[i].out) == 0);
    }
}

static void profiles(void) {
    static profile_t p, q;
    char err[200];
    cj_out_t o;
    t_fill(&p, sizeof(p));
    snprintf(p.name, sizeof(p.name), "ns1");
    p.addr = (ctl_addr_t){ .family = 4, .addr = { 192, 0, 2, 1 }, .port = 954 };
    for (int k = 0; k < 8; k++) {
        p.approved = k & 1;
        p.have_next = k & 2;
        p.have_rotate = k & 4;
        cj_out_init(&o, PROFILE_MAX);
        profile_put(&p, &o);
        CHECK(!o.bad && o.p[o.len - 1] == '\n' && lines(o.p) == 1 && profile_get(&q, o.p, o.len, err, sizeof(err)));
        CHECK(strcmp(q.name, "ns1") == 0 && ctl_addr_eq(&p.addr, &q.addr) && memcmp(p.pk, q.pk, CTL_PK_LEN) == 0 && memcmp(p.locator, q.locator, 16) == 0 && memcmp(p.key_fpr, q.key_fpr, 16) == 0);
        CHECK(q.approved == p.approved && q.have_next == p.have_next && q.have_rotate == p.have_rotate);
        CHECK(!p.have_next || (memcmp(p.next_pk, q.next_pk, CTL_PK_LEN) == 0 && memcmp(p.next_locator, q.next_locator, 16) == 0));
        CHECK(!p.have_rotate || (memcmp(p.rot_locator, q.rot_locator, 16) == 0 && memcmp(p.rot_fpr, q.rot_fpr, 16) == 0));
        if (k < 7) { cj_out_free(&o); continue; }
        /* every member that is spelled wrongly is missed, wherever it is */
        static const char *const KEY[] = { "\"v\"", "\"name\"", "\"addr\"", "\"pk\"", "\"locator\"", "\"key_fpr\"", "\"approved\"", "\"next\"", "\"rotate\"" };
        for (size_t i = 0; i < sizeof(KEY) / sizeof(KEY[0]); i++) {
            for (char *at = o.p; (at = strstr(at, KEY[i])); at++) {
                at[1] ^= 1;
                CHECK(!profile_get(&q, o.p, o.len, err, sizeof(err)) && strstr(err, "missing or not valid"));
                at[1] ^= 1;
            }
        }
        for (const char *const *w = (const char *const[]){ "\"v\":1", "\"name\":\"", "\"addr\":\"1", "\"pk\":\"", "\"locator\":\"", "\"key_fpr\":\"", "\"next\":{", NULL }; *w; w++) {      /* and every value that is not one */
            char *const at = strstr(o.p, *w) + strlen(*w) - 1, was = *at;
            *at = was == '1' ? '9' : was == '"' ? '7' : '/';
            CHECK(!profile_get(&q, o.p, o.len, err, sizeof(err)));
            *at = was;
        }
        CHECK(profile_get(&q, o.p, o.len, err, sizeof(err)));
        cj_out_free(&o);
    }
}

/* the code is typed on a terminal: no echo, and the echo is there again whatever ends the program */
/* A profile goes into a pipe that is nearly full.  Signals come while it waits: write() writes a part, and then nothing (EINTR).  Or the pipe does not block: EAGAIN */
static void on_alarm(int sig) { (void)sig; }
static void profile_into(int flags) {
    static client_t cl;
    char a[PROFILE_MAX];
    int p[2], st;
    size_t before = 0;
    ssize_t k;
    cj_out_t o;
    memset(&cl, 0, sizeof(cl));
    t_fill(&cl.p, sizeof(cl.p));
    snprintf(cl.p.name, sizeof(cl.p.name), "ns1");
    cl.p.addr = (ctl_addr_t){ .family = 4, .addr = { 192, 0, 2, 1 }, .port = 954 };
    cl.p.approved = cl.p.have_next = cl.p.have_rotate = true;
    CHECK(pipe(p) == 0 && fcntl(p[1], F_SETFL, O_NONBLOCK) == 0);
    memset(a, '-', sizeof(a));
    while ((k = write(p[1], a, 4096)) > 0) before += (size_t)k;
    CHECK(fcntl(p[1], F_SETFL, flags) == 0 && read(p[0], a, 4096) == 4096);
    before -= 4096;
    cj_out_init(&o, PROFILE_MAX);
    profile_put(&cl.p, &o);
    CHECK(!o.bad && o.len > 4096 + 1000);
    fflush(NULL);
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {                              /* the reader comes late, and wants the whole profile */
        size_t n = 0;
        close(p[1]);
        usleep(200000);
        while (before > 0 && (k = read(p[0], a, before < sizeof(a) ? before : sizeof(a))) > 0) before -= (size_t)k;
        while ((k = read(p[0], a + n, sizeof(a) - n)) > 0) n += (size_t)k;
        _exit(before == 0 && n == o.len && memcmp(a, o.p, n) == 0 ? 0 : 1);
    }
    close(p[0]);
    struct sigaction sa, was;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    const struct itimerval on = { { 0, 20000 }, { 0, 20000 } }, off = { { 0, 0 }, { 0, 0 } };
    CHECK(sigaction(SIGALRM, &sa, &was) == 0 && setitimer(ITIMER_REAL, &on, NULL) == 0);
    cl.out_fd = p[1];
    cl.end = cl_now().mono + 20 * CTL_SEC;
    const int rc = cl_profile_save(&cl);
    CHECK(setitimer(ITIMER_REAL, &off, NULL) == 0 && sigaction(SIGALRM, &was, NULL) == 0);
    close(p[1]);
    CHECK(rc == CL_OK && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    cj_out_free(&o);
}
static void profile_into_a_pipe(void) {
    profile_into(0);
    profile_into(O_NONBLOCK);
}

static bool echo_is(int fd, bool on) {
    struct termios t;
    for (int i = 0; i < 500; i++) {
        if (tcgetattr(fd, &t) == 0 && !!(t.c_lflag & ECHO) == on) return true;
        usleep(10000);
    }
    return false;
}

static void terminal(void) {
    static const int SIG[] = { 0, SIGTERM, SIGINT, SIGHUP, SIGQUIT, 0 };      /* the last one: under nohup a SIGHUP changes nothing */
    const int m = posix_openpt(O_RDWR | O_NOCTTY);
    CHECK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0);
    const int s = open(ptsname(m), O_RDWR | O_NOCTTY);
    CHECK(s >= 0 && echo_is(s, true));
    for (size_t i = 0; i < sizeof(SIG) / sizeof(SIG[0]); i++) {
        int st;
        fflush(NULL);
        const pid_t pid = fork();
        if (pid == 0) {
            char code[20] = "";
            const struct rlimit none = { 0, 0 };
            setrlimit(RLIMIT_CORE, &none);
            for (size_t k = 1; k < 5; k++) signal(SIG[k], k == 3 && i == 5 ? SIG_IGN : SIG_DFL);      /* (this test can run under nohup itself) */
            dup2(s, 0);
            if (!freopen("/dev/null", "w", stderr)) _exit(3);
            _exit(code_read(code, sizeof(code)) && strcmp(code, "ABCD EFGH") == 0 ? 0 : 1);
        }
        CHECK(echo_is(s, false));
        if (SIG[i]) CHECK(kill(pid, SIG[i]) == 0);
        else {
            if (i == 5) CHECK(kill(pid, SIGHUP) == 0);
            CHECK(write(m, "ABCD EFGH\n", 10) == 10);
        }
        CHECK(waitpid(pid, &st, 0) == pid);
        if (!(SIG[i] ? WIFSIGNALED(st) && WTERMSIG(st) == SIG[i] : WIFEXITED(st) && WEXITSTATUS(st) == 0) || !echo_is(s, true)) {
            fprintf(stderr, "signal %d: status %x\n", SIG[i], (unsigned)st);
            CHECK(!"the end of the program on the terminal");
        }
    }
    close(s);
    close(m);
}

/* one octet that is certainly another one: a fixed one would be the right one in 1 run of 256 */
static bool flip(int fd, off_t at) {
    uint8_t b;
    if (pread(fd, &b, 1, at) != 1) return false;
    b ^= 0x55;
    return pwrite(fd, &b, 1, at) == 1;
}

static void state_directory(void) {
    char t[300];
    WANT(runf("", NULL, "call --server ns1 --state-dir %s", g_dir) == 2 && R.nout == 0 && strstr(R.err, "there is no client.key"));
    struct stat st;
    CHECK(stat(g_dir, &st) == 0 && (st.st_mode & 07777) == 0700);
    snprintf(t, sizeof(t), "%s/pk", g_top);
    WANT(runf(NULL, NULL, "keygen --name web1 --state-dir %s --pubkey-out %s", g_dir, t) == 0 && strstr(R.out, "Key fingerprint of this host: ") && strstr(R.out, "--name web1 --allow read --expect-fingerprint "));
    char first[100];
    snprintf(first, sizeof(first), "%.60s", R.out);
    CHECK(stat(t, &st) == 0 && st.st_size == CTL_PK_LEN);
    WANT(runf(NULL, NULL, "keygen --name web1 --state-dir %s", g_dir) == 0 && strncmp(R.out, first, 60) == 0);      /* the key that is there stays */
    WANT(runf(NULL, NULL, "keygen --name web1 --state-dir %s --pubkey-out /nonexistent/x", g_dir) == 2);
    WANT(runf("", NULL, "call --server ns1 --state-dir %s", g_dir) == 2 && strstr(R.err, "there is no server ns1"));
    WANT(runf("", NULL, "call --server ../x --state-dir %s", g_dir) == 2 && strstr(R.err, "is not a name"));
    WANT(runf("", NULL, "call --server .x --state-dir %s", g_dir) == 2 && strstr(R.err, "is not a name"));
    CHECK(chmod(g_dir, 0755) == 0);
    WANT(runf("", NULL, "call --server ns1 --state-dir %s", g_dir) == 2 && strstr(R.err, "mode 0700"));
    CHECK(chmod(g_dir, 0700) == 0);
    /* the default is below HOME */
    CHECK(setenv("HOME", g_top, 1) == 0);
    WANT(run("keygen --name a", NULL, NULL) == 0);
    snprintf(t, sizeof(t), "%s/.karidns-ctrl/client.key", g_top);
    CHECK(stat(t, &st) == 0 && (st.st_mode & 07777) == 0600);
    const int fd = open(t, O_RDWR);
    CHECK(fd >= 0 && flip(fd, 20) && close(fd) == 0);
    WANT(run("keygen --name a", NULL, NULL) == 2 && strstr(R.err, "damaged"));
    CHECK(unsetenv("HOME") == 0);
    WANT(run("keygen --name a", NULL, NULL) == 2 && strstr(R.err, "HOME is not set"));
}

/* Four processes find no key at the same time: there is one key in the end, and all four say its fingerprint */
static void first_key_of_several(void) {
    char args[200], first[100];
    proc_t p[4];
    snprintf(args, sizeof(args), "keygen --name web1 --state-dir %s/several", g_top);
    g_rand_ms = 500;
    for (int i = 0; i < 4; i++) p[i] = begin(args);
    g_rand_ms = 0;
    for (int i = 0; i < 4; i++) {
        WANT(end(&p[i]) == 0 && strncmp(R.out, "Key fingerprint of this host: ", 30) == 0);
        if (i == 0) snprintf(first, sizeof(first), "%.60s", R.out);
        WANT(strncmp(R.out, first, 60) == 0);
    }
    WANT(run(args, NULL, NULL) == 0 && strncmp(R.out, first, 60) == 0);
}

/* A way that takes no full datagram: said, because this host knows it; everything else that is silent has one text */
static void small_mtu(void) {
    g_mtu = 1000;
    WANT(runf("{\"id\":\"1\",\"op\":\"hello\"}\n", NULL, "call --server ns1 --state-dir %s --timeout 1", g_dir) == 9 && strstr(R.out, "no-answer") && strstr(R.err, "too large for the way"));
    g_mtu = 0;
}

/* waits until the client has put its question, and gives the name it proposes */
static void wait_confirmed(void) {
    int left = 1000;
    while (strncmp(z("waits"), "1 ", 2) != 0 && --left) usleep(10000);
    CHECK(left > 0);
}

static void enrollment(void) {
    char code[100], bad[100];
    snprintf(code, sizeof(code), "%s\n", z("enroll web1"));
    memcpy(bad, code, sizeof(bad));
    bad[5] = bad[5] == 'A' ? 'B' : 'A';
    WANT(runf(bad, NULL, "enroll --server %s --name ns1 --state-dir %s", g_addr, g_dir) == 2 && strstr(R.err, "not an enrollment code"));
    WANT(runf("", NULL, "enroll --server %s --name ns1 --state-dir %s", g_addr, g_dir) == 2);
    WANT(runf(code, NULL, "enroll --server ns1.example --name ns1 --state-dir %s", g_dir) == 2 && strstr(R.err, "names are not looked up"));
    WANT(runf(code, NULL, "enroll --server %s --name .a --state-dir %s", g_addr, g_dir) == 2);
    /* rejected: nothing of it stays */
    char args[400], file[200];
    snprintf(args, sizeof(args), "enroll --server %s --name ns1 --state-dir %s --timeout 60", g_addr, g_dir);
    snprintf(file, sizeof(file), "%s/servers/ns1", g_dir);
    proc_t p = begin(args);
    give(&p.in, code);
    wait_confirmed();
    CHECK(access(file, F_OK) == 0);              /* it is stored before the question, marked as not approved */
    (void)z("cancel");
    WANT(end(&p) == 1 && strstr(R.out, "Waiting for approval on the server.") && strstr(R.err, "did not approve") && access(file, F_OK) != 0);
    /* approved; the answer finds the client gone, and the next call works all the same */
    snprintf(code, sizeof(code), "%s", z("enroll web1"));
    (void)z("quota");
    p = begin(args);
    give(&p.in, code);
    wait_confirmed();
    CHECK(kill(p.pid, SIGKILL) == 0 && end(&p) == -SIGKILL);
    (void)z("approve web1");
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 0 && lines(R.out) == 1);
    WANT(runf(code, NULL, "enroll --server %s --name ns1 --state-dir %s", g_addr, g_dir) == 2 && strstr(R.err, "there is a server ns1 already"));
    (void)z("revoke web1");
    WANT(call_vain("{\"id\":\"1\",\"op\":\"status\"}") == 9 && strstr(R.err, "no answer from") && strcmp(R.out + 26, "") != 0 && strstr(R.out, "\"status\":\"no-answer\""));
    CHECK(unlink(file) == 0);
    /* the whole way.  The key was revoked, so this host needs another one */
    char key[200];
    snprintf(key, sizeof(key), "%s/client.key", g_dir);
    CHECK(unlink(key) == 0);
    snprintf(code, sizeof(code), "%s", z("enroll web1"));
    (void)z("quota");
    p = begin(args);
    give(&p.in, code);
    wait_confirmed();
    CHECK(strlen(z("waits")) > 2);
    (void)z("approve web1");
    WANT(end(&p) == 0 && strstr(R.out, "Enrolled: ns1"));
    /* out of time while root thinks about it: not decided, and the profile stays */
    snprintf(code, sizeof(code), "%s", z("enroll web2"));
    snprintf(args, sizeof(args), "enroll --server %s --name ns2 --state-dir %s/two --timeout 10", g_addr, g_top);
    WANT(runf(code, NULL, "%s", args) == 9 && strstr(R.err, "no decision in time"));
    (void)z("cancel");
    /* with a fingerprint that was announced nobody is asked, and the profile goes out over a descriptor: not approved, then approved */
    char h[40] = "";
    WANT(runf(NULL, NULL, "keygen --name web3 --state-dir %s/three", g_top) == 0);
    CHECK(sscanf(strstr(R.out, "--expect-fingerprint ") + 21, "%32s", h) == 1);
    char cmd[100];
    snprintf(cmd, sizeof(cmd), "enroll web3 %s", h);
    snprintf(code, sizeof(code), "%s", z(cmd));
    WANT(runf(code, NULL, "enroll --server %s --name ns3 --state-dir %s/three --profile-out-fd 9", g_addr, g_top) == 0);
    WANT(lines(R.prof) == 2 && strstr(R.prof, "\"approved\":false") && strstr(strchr(R.prof, '\n'), "\"approved\":true"));
    char three[200];
    snprintf(three, sizeof(three), "%s/three/servers/ns3", g_top);
    CHECK(access(three, F_OK) != 0);
    /* and that is what a stateless caller needs: the profile, and this directory for the key */
    char prof[10000];
    snprintf(prof, sizeof(prof), "%s", strchr(R.prof, '\n') + 1);
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", prof, "call --profile-fd 8 --profile-out-fd 9 --state-dir %s/three", g_top) == 0 && R.nprof == 0);
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", prof, "call --profile-fd 8 --state-dir %s", g_dir) == 2 && R.nout == 0 && strstr(R.err, "belongs to another key"));
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", "{}", "call --profile-fd 8 --state-dir %s/three", g_top) == 2 && strstr(R.err, "\"v\" is not 1"));
    WANT(runf(NULL, prof, "reset-clock --profile-fd 8 --state-dir %s/three", g_top) == 0);
    (void)z("revoke web3");
}

static void call_input(void) {
    static const struct { const char *in, *err; } T[] = {
        { "", "has no request" }, { "\n", "line 1: not an object" }, { "[]", "line 1: not an object" }, { "{\"id\":\"1\"}", "\"id\" and \"op\"" }, { "{\"id\":1,\"op\":\"status\"}", "\"id\" and \"op\"" },
        { "{\"id\":\"\",\"op\":\"status\"}", "1 to 64 characters" }, { "{\"id\":\"1\",\"op\":\"stop\"}", "does not have" }, { "{\"id\":\"1\",\"op\":\"key-rotate\"}", "does not have" },
        { "{\"id\":\"1\",\"op\":\"key-next-ack\"}", "does not have" }, { "{\"id\":\"1\",\"op\":\"enroll-confirm\"}", "does not have" }, { "{\"id\":\"1\",\"op\":\"repl-head\"}", "does not have" }, { "{\"id\":\"1\",\"op\":\"status\",\"froce\":true}", "not known" },
        { "{\"id\":\"1\",\"op\":\"status\",\"zone\":\"a\"}", "does not have: zone" }, { "{\"id\":\"1\",\"op\":\"reload\",\"force\":true}", "no force from afar" },
        { "{\"id\":\"1\",\"op\":\"reload-zone\"}", "needs a \"zone\"" }, { "{\"id\":\"1\",\"op\":\"observatory\"}", "needs a \"zone\"" }, { "{\"id\":\"1\",\"op\":\"reload-zone\",\"zone\":5}", "wrong type: zone" },
        { "{\"id\":\"1\",\"op\":\"reload-zone\",\"zone\":\"\"}", "\"zone\" has" }, { "{\"id\":\"1\",\"op\":\"reload-zone\",\"zone\":\"a\",\"view\":\"\"}", "\"view\" has" },
        { "{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"a\",\"force\":true}", "does not have: force" }, { "{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"a\",\"if_serial\":4294967296}", "up to 4294967295" },
        { "{\"id\":\"1\",\"op\":\"obspage\",\"limit\":0}", "1 to 100000" }, { "{\"id\":\"1\",\"op\":\"obspage\",\"limit\":100001}", "1 to 100000" }, { "{\"id\":\"1\",\"op\":\"obspage\",\"cursor\":\"x\"}", "next_cursor" },
        { "{\"id\":\"1\",\"op\":\"result\"}", "needs a \"query_request_id\"" }, { "{\"id\":\"1\",\"op\":\"result\",\"query_request_id\":\"00\"}", "32 hexadecimal digits" }, { "{\"id\":\"1\",\"op\":\"status\",\"request_id\":\"xx\"}", "32 hexadecimal digits" },
        { "{\"id\":\"1\",\"op\":\"status\",\"if_instance\":\"xx\"}", "32 hexadecimal digits" }, { "{\"id\":\"1\",\"op\":\"reconfig\",\"request_id\":\"00112233445566778899aabbccddeeff\"}", "needs \"if_instance\"" },
        { "{\"id\":\"1\",\"op\":\"status\"}\n{\"id\":\"1\",\"op\":\"status\"}", "line 2: this \"id\" was used" }, { "{\"id\":\"1\",\"op\":\"status\"}\n\n{\"id\":\"2\",\"op\":\"status\"}", "line 2: not an object" },
        { "{\"id\":\"1\",\"op\":\"reload\"}\n{\"id\":\"2\",\"op\":\"reload\",\"x\":{\"op\":1}}", "line 2: a member that is not known" },
        { "{\"id\":\"12345678901234567890123456789012345678901234567890123456789012345\",\"op\":\"status\"}", "1 to 64 characters" },
    };
    (void)z("execs");
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) WANT(call(T[i].in) == 2 && R.nout == 0 && strstr(R.err, T[i].err));
    CHECK(strcmp(z("execs"), "0") == 0);         /* no line of them ran, not the good ones before a bad one either */
    /* the limits of the input: one more line, one octet more */
    char *const big = malloc(1200000);
    CHECK(big);
    size_t o = 0;
    for (int i = 0; i < 1025; i++) o += (size_t)snprintf(big + o, 100, "{\"id\":\"%d\",\"op\":\"status\"}\n", i);
    char args[300];
    snprintf(args, sizeof(args), "call --server ns1 --state-dir %s", g_dir);
    proc_t p = begin(args);
    CHECK(write(p.in, big, o) == (ssize_t)o);
    WANT(end(&p) == 2 && strstr(R.err, "line 1025: more than 1,024 requests"));
    memset(big, ' ', 1200000);
    p = begin(args);
    (void)!write(p.in, big, 70000);
    WANT(end(&p) == 2 && strstr(R.err, "longer than 64 KiB"));
    p = begin(args);
    (void)!write(p.in, big, 1100000);
    WANT(end(&p) == 2 && strstr(R.err, "more than 1 MiB"));
    free(big);
}

/* the line of an id */
static const char *line_of(const char *id) {
    static char t[70000];
    char want[80];
    snprintf(want, sizeof(want), "{\"id\":\"%s\",", id);
    const char *const at = strstr(R.out, want);
    if (!at) return "";
    snprintf(t, sizeof(t), "%.*s", (int)strcspn(at, "\n"), at);
    return t;
}

static void call_answers(void) {
    WANT(call("{\"id\":\"s\",\"op\":\"status\"}\n{\"id\":\"z\",\"op\":\"zonestatus\",\"zone\":\"example.test\",\"view\":\"in\"}\n{\"id\":\"n\",\"op\":\"notify\",\"zone\":\"a.test\",\"if_serial\":7}\n"
              "{\"id\":\"f\",\"op\":\"reload-zone\",\"zone\":\"b.test\",\"force\":true}\n{\"id\":\"l\",\"op\":\"rollback\",\"zone\":\"b.test\",\"local\":true}\n{\"id\":\"g\",\"op\":\"rollback\",\"zone\":\"b.test\",\"local\":false}\n"
              "{\"id\":\"h\",\"op\":\"hello\"}\n{\"id\":\"\\u00e9\\u0001\",\"op\":\"stats\"}\n") == 0 && lines(R.out) == 8 && R.nerr == 0);
    const char *l = line_of("s");
    WANT(strstr(l, "\"op\":\"status\",\"status\":\"ok\",\"request_id\":\"") && strstr(l, "\"instance\":\""));
    WANT(strstr(l, "\"data\":{\"zones\":12,\"big\":18446744073709551615,\"offset\":-5,\"version\":\"0.8.0\\u001b[31m\",\"ready\":true}}"));
    WANT(strstr(line_of("z"), "\"text\":\"done: example.test in in\"}") && strstr(line_of("n"), "\"text\":\"done: a.test in - if 7\"}"));
    WANT(strstr(line_of("f"), "with options") && strstr(line_of("l"), "with options") && !strstr(line_of("g"), "with options"));
    WANT(strstr(line_of("h"), "\"server-name\":\"ns1\"") && strstr(line_of("h"), "\"rights\":\"read,reload,") && strstr(R.out, "{\"id\":\"\xc3\xa9\\u0001\",\"op\":\"stats\""));
    WANT(call("{\"id\":\"p\",\"op\":\"plugins\"}\n{\"id\":\"q\",\"op\":\"plugins\",\"zone\":\"a.test\",\"view\":\"my view\"}\n") == 0 && lines(R.out) == 2 && strstr(line_of("p"), "\"status\":\"ok\"") &&
         strstr(line_of("q"), "\"text\":\"done: a.test in my view"));
    /* not ok: the exit status says so, and each line why */
    WANT(call("{\"id\":\"1\",\"op\":\"reload-zone\",\"zone\":\"fail.test\"}\n{\"id\":\"2\",\"op\":\"reload-zone\",\"zone\":\"missing.test\"}\n{\"id\":\"3\",\"op\":\"zonestatus\",\"zone\":\"name.test\"}\n"
              "{\"id\":\"4\",\"op\":\"zonestatus\",\"zone\":\"twice.test\"}\n{\"id\":\"5\",\"op\":\"status\"}\n{\"id\":\"6\",\"op\":\"result\",\"query_request_id\":\"00112233445566778899aabbccddeeff\"}\n"
              "{\"id\":\"7\",\"op\":\"status\",\"if_instance\":\"00112233445566778899aabbccddeeff\"}") == 1 && lines(R.out) == 7);
    WANT(strstr(line_of("1"), "\"status\":\"failed\"") && strstr(line_of("1"), "\"code\":\"zone.load.parse\",\"text\":\"line 7: \\\"no\\\" \\u009b\xef\xbf\xbd\"}"));
    WANT(strstr(line_of("2"), "\"status\":\"not-found\"") && strstr(line_of("3"), "answer of the server is not valid") && strstr(line_of("4"), "answer of the server is not valid") && strstr(line_of("5"), "\"status\":\"ok\""));
    WANT(strstr(line_of("6"), "\"status\":\"not-found\"") && strstr(line_of("7"), "\"status\":\"instance-changed\"") && strstr(line_of("7"), "look at the state"));
    /* 40 requests, 8 at a time; BUSY is asked again, with the same id */
    char in[4000];
    size_t o = 0;
    for (int i = 0; i < 40; i++) o += (size_t)snprintf(in + o, sizeof(in) - o, "{\"id\":\"%d\",\"op\":\"notify\",\"zone\":\"z%d.test\"}\n", i, i);
    (void)z("busy 11");
    (void)z("execs");
    WANT(call(in) == 0 && lines(R.out) == 40);
    CHECK(atoi(z("execs")) == 51);
    (void)z("busy 100000");
    WANT(call_vain("{\"id\":\"1\",\"op\":\"status\"}") == 1 && strstr(line_of("1"), "\"status\":\"busy\"") && strstr(line_of("1"), "not executed"));
    (void)z("busy 0");
    /* an earlier request once more: the stored answer, and not a second run */
    char inst[40], again[300];
    WANT(call("{\"id\":\"1\",\"op\":\"hello\"}") == 0 && sscanf(strstr(R.out, "\"instance\":\"") + 12, "%32s", inst) == 1);
    snprintf(again, sizeof(again), "{\"id\":\"1\",\"op\":\"reconfig\",\"request_id\":\"00112233445566778899aabbccddeeff\",\"if_instance\":\"%s\"}", inst);
    (void)z("execs");
    WANT(call(again) == 0 && call(again) == 0);
    CHECK(strcmp(z("execs"), "1") == 0);
    WANT(call("{\"id\":\"1\",\"op\":\"result\",\"query_request_id\":\"00112233445566778899aabbccddeeff\"}") == 0);
}

static void call_pages(void) {
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\"}") == 0 && lines(R.out) == 1 && strstr(R.out, "\"next_cursor\":\"AAAAgA==\"}}") && strstr(R.out, "{\"zone\":\"z127.example\",\"serial\":127}]") && !strstr(R.out, "\"more\""));
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"cursor\":\"AAAAgA==\",\"limit\":2}") == 0 && strstr(R.out, "\"rows\":[{\"zone\":\"z128.example\",\"serial\":128},{\"zone\":\"z129.example\",\"serial\":129}],\"next_cursor\":\"AAAAgg==\""));
    /* all of them: one line a page, `more` on every one but the last, and every zone once */
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"all\":true}\n{\"id\":\"2\",\"op\":\"status\"}") == 0 && lines(R.out) == 4);
    int zones = 0, more = 0, cursors = 0;
    for (const char *p = R.out; (p = strstr(p, "\"zone\":")); p++) zones++;
    for (const char *p = R.out; (p = strstr(p, "\"more\":true")); p++) more++;
    for (const char *p = R.out; (p = strstr(p, "next_cursor")); p++) cursors++;
    WANT(zones == 300 && more == 2 && cursors == 0 && strstr(R.out, "\"z299.example\""));
    /* a limit stops it, and the last line says where to go on */
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"all\":true,\"limit\":130}") == 0 && lines(R.out) == 2);
    zones = 0;
    for (const char *p = R.out; (p = strstr(p, "\"zone\":")); p++) zones++;
    WANT(zones == 130 && strstr(R.out, "\"next_cursor\":\"AAAAgg==\""));
    /* the zones have changed: the pages before are not mixed with those of another state */
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"all\":true,\"pattern\":\"gone\"}") == 1 && lines(R.out) == 2 && strstr(strchr(R.out, '\n'), "\"status\":\"precondition\""));
    /* a page without a zone is not the end: the server looks at a part of its zones for each */
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"all\":true,\"pattern\":\"rare\"}") == 0 && lines(R.out) == 2 && strstr(R.out, "\"z0.example\"") && strstr(strchr(R.out, '\n'), "\"z290.example\"") &&
         !strstr(strchr(R.out, '\n'), "\"more\"") && !strstr(R.out, "next_cursor"));
    /* ... but the list has to go on */
    WANT(call("{\"id\":\"1\",\"op\":\"obspage\",\"all\":true,\"pattern\":\"still\"}") == 1 && lines(R.out) == 1 && strstr(R.out, "\"status\":\"failed\"") && strstr(R.out, "does not go on"));
}

/* a program that reads late, from a pipe that does not block */
static void call_slow_reader(void) {
    char args[300];
    for (int k = 0; k < 2; k++) {
        (void)z("quota");
        snprintf(args, sizeof(args), "call --server ns1 --state-dir %s --timeout %d", g_dir, k ? 7 : 60);      /* (the session is part of the time: with 1 s for both, a slow disk or CPU took it for the session, exit status 9) */
        g_out_full = true;
        proc_t p = begin(args);
        g_out_full = false;
        give(&p.in, "{\"id\":\"1\",\"op\":\"obspage\",\"all\":true}\n");
        if (k) {                                 /* nobody reads: it ends by itself */
            int st = 0, i = 0;
            while (waitpid(p.pid, &st, WNOHANG) == 0 && i++ < 300) usleep(100000);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 1 || i >= 300) fprintf(stderr, "nobody reads: status %#x after %d ms\n", (unsigned)st, i * 100);
            CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1 && i < 300);
            close(p.out);
            close(p.err);
            close(p.prof);
            close(p.prof_in);
            continue;
        }
        usleep(700000);
        const int rc = end(&p);
        const char *const at = R.out + strspn(R.out, "-");
        WANT(rc == 0 && lines(at) == 3 && at[0] == '{' && strstr(at, "\"z0.example\"") && strstr(at, "\"z299.example\"") && at[strlen(at) - 1] == '\n');
    }
}

static void call_losses(void) {
    /* the session ends in the middle: what changes something is lost and not repeated, what reads is asked again in a new session */
    (void)z("execs");
    WANT(call_vain("{\"id\":\"r\",\"op\":\"reload-zone\",\"zone\":\"hold.test\"}\n{\"id\":\"d\",\"op\":\"notify\",\"zone\":\"die.test\"}\n{\"id\":\"s\",\"op\":\"zonestatus\",\"zone\":\"hold.test\"}\n") == 1 && lines(R.out) == 3);
    WANT(strstr(line_of("r"), "\"status\":\"lost\"") || strstr(line_of("r"), "\"status\":\"timeout\""));
    /* the server ends the session right after its answer: the answer counts, and the rest goes over a new session */
    for (int i = 0; i < 5; i++) {
        (void)z("execs");
        WANT(call("{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"bye.test\"}") == 0 && lines(R.out) == 1 && strstr(R.out, "\"status\":\"ok\""));
        CHECK(strcmp(z("execs"), "1") == 0);
    }
    WANT(call("{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"bye.test\"}\n{\"id\":\"2\",\"op\":\"status\"}\n{\"id\":\"3\",\"op\":\"status\"}\n{\"id\":\"4\",\"op\":\"status\"}\n{\"id\":\"5\",\"op\":\"status\"}\n{\"id\":\"6\",\"op\":\"status\"}\n"
              "{\"id\":\"7\",\"op\":\"status\"}\n{\"id\":\"8\",\"op\":\"status\"}\n{\"id\":\"9\",\"op\":\"status\"}\n{\"id\":\"10\",\"op\":\"status\"}\n") == 0 && lines(R.out) == 10);
    /* the server ends the session and has not answered: the client says so at once, and does not wait until the time is up */
    (void)z("execs");
    WANT(call("{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"shut.test\"}") == 1 && lines(R.out) == 1 && strstr(R.out, "\"status\":\"lost\""));
    CHECK(strcmp(z("execs"), "1") == 0);
    /* no answer until the time is up */
    WANT(call_vain("{\"id\":\"1\",\"op\":\"reload-zone\",\"zone\":\"hold.test\"}") == 1 && (strstr(R.out, "\"status\":\"timeout\"") || strstr(R.out, "\"status\":\"lost\"")));
    /* the server is there, and its first datagrams are lost: the same bytes come once more after a second (the time is for a slow disk) */
    (void)z("lose 3");
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", NULL, "call --server ns1 --state-dir %s --timeout 60", g_dir) == 0);
    /* the timestamp takes 3.2 s to reach the disk: the client waits for the answer from then on, and does not make its next attempt instead */
    g_fsync_ms = 3200;
    memset(g_slow, 0, sizeof(*g_slow));
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", NULL, "call --server ns1 --state-dir %s --timeout 60", g_dir) == 0 && g_slow->end && g_slow->soon == 0);      /* (each attempt stores a timestamp, the next one 3 s after the disk is done; that of the host comes on top of the 3.2 s) */
    g_fsync_ms = 0;
    /* nobody is there */
    (void)z("deaf 1");
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}\n{\"id\":\"2\",\"op\":\"reload\"}", NULL, "call --server ns1 --state-dir %s --timeout 2", g_dir) == 9 && lines(R.out) == 2);
    WANT(strstr(line_of("2"), "\"status\":\"no-answer\"") && strstr(line_of("2"), "nothing was sent") && !strstr(R.out, "\"instance\""));
    (void)z("deaf 0");
    /* the caller does not read the answers any more */
    char args[300];
    snprintf(args, sizeof(args), "call --server ns1 --state-dir %s --timeout 60", g_dir);
    (void)z("quota");
    proc_t p = begin(args);
    int none[2];
    CHECK(pipe(none) == 0);
    close(none[1]);
    close(p.out);
    p.out = none[0];                             /* (at its end; poll() on macOS takes no device, /dev/null neither) */
    (void)z("execs");
    give(&p.in, "{\"id\":\"1\",\"op\":\"notify\",\"zone\":\"a.test\"}\n{\"id\":\"2\",\"op\":\"notify\",\"zone\":\"b.test\"}\n");
    WANT(end(&p) == 1);
    CHECK(strcmp(z("execs"), "2") == 0);         /* both ran */
}

/* A turn of the client takes 64 datagrams at most.  What it does not look at stays in the socket (the 65th was read and thrown away: a loss that nobody could explain).
 * A datagram need not be there when send() returns: FreeBSD hands it over in another thread when the host is busy.  A turn that has found fewer than 64 says nothing, and there is another one */
static void none_is_thrown_away(void) {
    static client_t cl;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof(a);
    CHECK(cl_open(&cl, g_dir, 60) == CL_OK && cl_key_load(&cl, false) == CL_OK && cl_profile_disk(&cl, "ns1") == CL_OK && cl_connect(&cl) == CL_OK && cl_session(&cl) == CL_OK);
    const int in = socket(AF_INET, SOCK_DGRAM, 0), out = socket(AF_INET, SOCK_DGRAM, 0), was = cl.sock;
    CHECK(in >= 0 && out >= 0 && bind(in, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(in, (struct sockaddr *)&a, &l) == 0 && connect(out, (struct sockaddr *)&a, sizeof(a)) == 0);
    CHECK(getsockname(out, (struct sockaddr *)&a, &l) == 0 && connect(in, (struct sockaddr *)&a, sizeof(a)) == 0);      /* (what the client sends goes there) */
    cl.sock = in;
    int first = 0;                               /* the number of the first one that was left */
    for (int round = 0; first != 64; round++) {
        CHECK(round < 100);
        for (uint8_t i = 0; i < 70; i++) CHECK(send(out, &(uint8_t){ (uint8_t)(i + 100) }, 1, 0) == 1);
        usleep((unsigned)round * 1000);
        CHECK(cl_pump(&cl, cl_now().mono));
        first = 70;
        for (uint8_t b[10] = { 0 }; b[0] != 169;) {      /* until the last one */
            struct pollfd p = { .fd = in, .events = POLLIN };
            CHECK(poll(&p, 1, 5000) == 1 && recv(in, b, sizeof(b), 0) == 1 && b[0] >= 100);
            if (b[0] - 100 < first) first = b[0] - 100;
        }
        CHECK(first <= 64);
    }
    cl.sock = was;
    close(in);
    close(out);
    cl_free(&cl);
}

static void lock_and_clock(void) {
    char name[33], path[200], t[400];
    static client_t cl;
    CHECK(cl_open(&cl, g_dir, 5) == CL_OK && cl_key_load(&cl, false) == CL_OK && cl_profile_disk(&cl, "ns1") == CL_OK);
    uint8_t h[48], b[SEQ_LEN];
    CHECK(ctl_hash1(C, cl.p.pk, CTL_PK_LEN, h) == CTL_OK && seq_name(cl.c, cl.own[0].h, h, name) == CTL_OK);
    snprintf(path, sizeof(path), "%s/seq/%s", g_dir, name);
    const int fd = open(path, O_RDWR);
    CHECK(fd >= 0 && pread(fd, b, sizeof(b), 0) == SEQ_LEN);
    const uint64_t before = ctl_get64(b), wall = cl_now().wall;
    CHECK(before <= wall && wall - before < 600 * CTL_SEC);
    /* another run has the lock: this one waits, and its time counts */
    CHECK(flock(fd, LOCK_EX) == 0);
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", NULL, "call --server ns1 --state-dir %s --timeout 1", g_dir) == 2 && R.nout == 0 && strstr(R.err, "another karidns-ctrl is connecting"));
    snprintf(t, sizeof(t), "call --server ns1 --state-dir %s --timeout 60", g_dir);
    proc_t p = begin(t);
    give(&p.in, "{\"id\":\"1\",\"op\":\"status\"}");
    usleep(300000);
    CHECK(flock(fd, LOCK_UN) == 0);
    WANT(end(&p) == 0);
    CHECK(pread(fd, b, sizeof(b), 0) == SEQ_LEN && ctl_get64(b) > before);
    /* a last timestamp far ahead: said, and mended by reset-clock.  One that is damaged says nothing */
    cl.lock = dup(fd);
    uint64_t after = 0;
    CHECK(save_last_sent(&cl, wall + 3600 * CTL_SEC, &after) == CTL_OK && after > 0);
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 2 && R.nout == 0 && strstr(R.err, "s ahead of this clock"));
    WANT(runf(NULL, NULL, "reset-clock --server ns1 --state-dir %s", g_dir) == 0 && strstr(R.out, "is forgotten"));
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 0);
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 0);
    CHECK(save_last_sent(&cl, wall + 3600 * CTL_SEC, &after) == CTL_OK && flip(fd, 12));
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 0);
    close(fd);
    cl_free(&cl);
    /* the clock of the server is wrong: silence */
    (void)z("wall 1000");
    WANT(runf("{\"id\":\"1\",\"op\":\"status\"}", NULL, "call --server ns1 --state-dir %s --timeout 1", g_dir) == 9);
    (void)z("wall 0");
    WANT(runf(NULL, NULL, "reset-clock --server nobody --state-dir %s", g_dir) == 2);
}

static void read_file(const char *name, char *out, size_t cap) {
    char p[200];
    snprintf(p, sizeof(p), "%s/%s", g_dir, name);
    const int fd = open(p, O_RDONLY);
    CHECK(fd >= 0);
    const ssize_t n = read(fd, out, cap - 1);
    CHECK(n > 0);
    out[n] = '\0';
    close(fd);
}

/* a rotation that is cut off after the server knew the new key, before it was used */
static void rotation_cut_off(void) {
    static client_t cl;
    static uint8_t tlv[CTL_ROTATE_TLVS];
    uint8_t *b;
    size_t n;
    ctl_tlv_t t;
    (void)z("quota");
    CHECK(cl_open(&cl, g_dir, 60) == CL_OK && cl_key_load(&cl, false) == CL_OK && cl_profile_disk(&cl, "ns1") == CL_OK);
    CHECK(ctl_rand(cl.key.next, 32) == CTL_OK && ctl_sig_from_seed(cl.c, cl.key.next, &cl.own[1]) == CTL_OK);
    cl.key.have_next = true;
    CHECK(cl_key_save(&cl) == CL_OK && cl_connect(&cl) == CL_OK && cl_session(&cl) == CL_OK && ctl_rotate_request(cl.c, &cl.s, &cl.own[0], &cl.own[1], cl.server.h, tlv) == CTL_OK);
    CHECK(cl_request(&cl, CTL_OP_KEY_ROTATE, tlv, sizeof(tlv), &b, &n, NULL) == CTL_ST_OK && ctl_tlv_find(b, n, CTL_T_NEW_LOCATOR, &t));
    cl.p.have_rotate = true;
    memcpy(cl.p.rot_locator, t.val, 16);
    memcpy(cl.p.rot_fpr, cl.own[1].h, 16);
    free(b);
    CHECK(cl_profile_save(&cl) == CL_OK);
    cl_free(&cl);
}

/* `serve` is writing the same profile: this one waits until it has, and neither takes the file of the other */
static void beside_serve(void) {
    static client_t cl;
    int p[2], st;
    char c;
    CHECK(cl_open(&cl, g_dir, 60) == CL_OK && cl_key_load(&cl, false) == CL_OK && cl_profile_disk(&cl, "ns1") == CL_OK && pipe(p) == 0);
    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        char dir[200];
        snprintf(dir, sizeof(dir), "%s/servers", g_dir);
        const int d = open(dir, O_RDONLY | O_DIRECTORY);
        if (d < 0 || flock(d, LOCK_EX) != 0) _exit(1);
        const int f = openat(d, ".ns1.tmp", O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (f < 0 || write(f, "x", 1) != 1 || write(p[1], "x", 1) != 1) _exit(2);
        usleep(300000);
        if (renameat(d, ".ns1.tmp", d, "ns1") != 0) _exit(3);
        _exit(0);                                /* (the lock goes with it) */
    }
    CHECK(read(p[0], &c, 1) == 1 && cl_profile_save(&cl) == CL_OK);
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(p[0]);
    close(p[1]);
    cl_free(&cl);
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 0);                /* what is there now is whole, and the right one */
}

/* Two `rotate` at once, for two servers: the other one is about to store the next key when this one has read client.key.  Both use the same */
static void two_rotations(void) {
    static client_t cl;
    char args[300];
    uint8_t next[32];
    (void)z("quota");
    CHECK(cl_open(&cl, g_dir, 60) == CL_OK && cl_key_load(&cl, false) == CL_OK && !cl.key.have_next && flock(cl.dir, LOCK_EX) == 0);
    snprintf(args, sizeof(args), "rotate --server ns1 --state-dir %s", g_dir);
    int w[2];
    char c;
    CHECK(pipe(w) == 0 && (g_waits = fcntl(w[1], F_DUPFD, 60)) >= 0 && close(w[1]) == 0);
    proc_t p = begin(args);
    close(g_waits);
    g_waits = -1;
    CHECK(read(w[0], &c, 1) == 1 && close(w[0]) == 0);                   /* it has read client.key, and waits for the lock; 0: it has ended without that */
    CHECK(ctl_rand(cl.key.next, 32) == CTL_OK);
    memcpy(next, cl.key.next, 32);
    cl.key.have_next = true;
    CHECK(cl_key_save(&cl) == CL_OK && flock(cl.dir, LOCK_UN) == 0);
    WANT(end(&p) == 0 && strstr(R.out, "Rotated: ns1"));
    CHECK(cl_key_load(&cl, false) == CL_OK && !cl.key.have_next && memcmp(cl.key.seed, next, 32) == 0);
    cl_free(&cl);
    WANT(call("{\"id\":\"1\",\"op\":\"status\"}") == 0);
}

static void rotate_own_key(void) {
    static char before[10000], after[10000], key[200];
    read_file("servers/ns1", before, sizeof(before));
    const char *const st = "{\"id\":\"1\",\"op\":\"status\"}";
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 0 && strstr(R.out, "Rotated: ns1"));
    read_file("servers/ns1", after, sizeof(after));
    CHECK(strcmp(before, after) != 0 && !strstr(after, "rotate"));
    read_file("client.key", key, sizeof(key));
    CHECK(key[5] == 0);                          /* no next key any more: the new one has taken its place */
    CHECK(strncmp(z("peer web1"), "0 1 ", 4) == 0);                      /* one ACTIVE key, the second one */
    WANT(call(st) == 0);
    /* cut off: the next run goes on with it */
    rotation_cut_off();
    CHECK(strncmp(z("peer web1"), "2 1 ", 4) == 0);
    WANT(call(st) == 0);
    CHECK(strncmp(z("peer web1"), "1 0 ", 4) == 0);                      /* used, so the old one is gone */
    read_file("servers/ns1", after, sizeof(after));
    CHECK(!strstr(after, "rotate"));
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 0 && strstr(R.out, "Rotated: ns1"));    /* only the old key in client.key was left to do */
    read_file("client.key", key, sizeof(key));
    CHECK(key[5] == 0);
    WANT(call(st) == 0);
    /* a second server that knows the old key: it stays until that one is rotated too */
    char cmd[400], other[200];
    snprintf(cmd, sizeof(cmd), "cp %s/servers/ns1 %s/servers/ns9 && sed -i.bak s/ns1/ns9/ %s/servers/ns9 && rm %s/servers/ns9.bak", g_dir, g_dir, g_dir, g_dir);
    CHECK(system(cmd) == 0);
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 0 && strstr(R.out, "The old key stays for: ns9"));
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 2 && strstr(R.err, "then there can be another one: ns9"));
    WANT(call(st) == 0);
    snprintf(other, sizeof(other), "%s/servers/ns9", g_dir);
    CHECK(unlink(other) == 0);
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 0 && call(st) == 0);
    /* the peer is removed in the middle of its rotation, and enrolled again with the key that it had; the rotation is then begun and ended as if nothing had been */
    char code[100], args[400];
    rotation_cut_off();
    read_file("client.key", key, sizeof(key));
    CHECK(key[5] == 1);
    (void)z("remove web1");
    WANT(runf(st, NULL, "call --server ns1 --state-dir %s --timeout 5", g_dir) == 9);      /* neither of its keys is known */
    snprintf(other, sizeof(other), "%s/servers/ns1", g_dir);
    CHECK(unlink(other) == 0);
    snprintf(code, sizeof(code), "%s", z("enroll web1"));
    (void)z("quota");
    snprintf(args, sizeof(args), "enroll --server %s --name ns1 --state-dir %s --timeout 60", g_addr, g_dir);
    proc_t p = begin(args);
    give(&p.in, code);
    wait_confirmed();
    (void)z("approve web1");
    WANT(end(&p) == 0 && strstr(R.out, "Enrolled: ns1"));
    WANT(call(st) == 0);
    CHECK(strncmp(z("peer web1"), "1 0 ", 4) == 0);
    (void)z("quota");
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 0 && strstr(R.out, "Rotated: ns1") && call(st) == 0);
    CHECK(strncmp(z("peer web1"), "0 1 ", 4) == 0);
    read_file("client.key", key, sizeof(key));
    CHECK(key[5] == 0);
    two_rotations();
    /* the server is in the middle of its own rotation */
    (void)z("quota");
    (void)z("rotate");
    WANT(runf(NULL, NULL, "rotate --server ns1 --state-dir %s", g_dir) == 1 && strstr(R.err, "is busy"));
}

/* the server has a new key since the end of rotate_own_key(); that run has confirmed it already */
static void rotate_server_key(void) {
    static char p1[12000], p2[70000], p3[70000];
    const char *const st = "{\"id\":\"1\",\"op\":\"status\"}";
    CHECK(strstr(z("peer web1"), " 1 ") && call(st) == 0);
    read_file("servers/ns1", p1, sizeof(p1));
    CHECK(strcmp(z("finish"), "0 0") == 0);
    WANT(call(st) == 0);
    /* over descriptors it takes two runs: the first gives the key out, and only the run that brings it back confirms it */
    (void)z("rotate");
    char state[200];
    snprintf(state, sizeof(state), "call --profile-fd 8 --profile-out-fd 9 --state-dir %s", g_dir);
    WANT(runf(st, p1, "%s", state) == 0 && lines(R.prof) == 1 && strstr(R.prof, "\"next\":{\"pk\":"));
    snprintf(p2, sizeof(p2), "%s", R.prof);
    CHECK(strncmp(z("peer web1") + 4, "0 ", 2) == 0);
    WANT(runf(st, p1, "%s", state) == 0 && strcmp(R.prof, p2) == 0);     /* the caller has not kept it: the same again, not confirmed */
    CHECK(strncmp(z("peer web1") + 4, "0 ", 2) == 0);
    /* a profile whose next key is not the one that the server offers: it is replaced, not confirmed */
    snprintf(p3, sizeof(p3), "%s", p2);
    char *const pk = strstr(p3, "\"next\":{\"pk\":\"") + 14;
    pk[0] = pk[0] == 'A' ? 'B' : 'A';
    WANT(runf(st, p3, "%s", state) == 0 && strcmp(R.prof, p2) == 0);
    CHECK(strncmp(z("peer web1") + 4, "0 ", 2) == 0);
    WANT(runf(st, p1, "call --profile-fd 8 --state-dir %s", g_dir) == 0 && strstr(R.err, "WARNING"));       /* nowhere to give it to */
    WANT(runf(st, p2, "%s", state) == 0 && lines(R.prof) == 1 && !strstr(R.prof, "\"next\""));
    snprintf(p3, sizeof(p3), "%s", R.prof);
    CHECK(strncmp(z("peer web1") + 4, "1 ", 2) == 0);
    WANT(runf(st, p2, "%s", state) == 0 && R.nprof == 0);                /* this write was lost: the old key works until --finish ... */
    CHECK(strcmp(z("finish"), "0 0") == 0);
    WANT(runf(st, p2, "%s --timeout 6", state) == 0 && strcmp(R.prof, p3) == 0);                            /* ... and then the next one is tried */
    WANT(runf(st, p3, "%s", state) == 0 && R.nprof == 0);
}

int main(void) {
    printf("Running tests of the client side of karidns-ctrl...\n");
    t_fake_pq = true;
    CHECK(ctl_crypto_new(&C) != CTL_ERR && mkdtemp(g_top));
    g_slow = mmap(NULL, sizeof(*g_slow), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(g_slow != MAP_FAILED);
    unsetenv("KARIDNS_CTRL_CLOCK");
    signal(SIGPIPE, SIG_IGN);                    /* a program that has ended before it read its input */
    snprintf(g_dir, sizeof(g_dir), "%s/state", g_top);
    z_start(C);
    snprintf(g_addr, sizeof(g_addr), "127.0.0.1:%u", Z.port);
    RUN(main_arguments);
    RUN(addresses);
    RUN(profiles);
    RUN(profile_into_a_pipe);
    RUN(state_directory);
    RUN(first_key_of_several);
    RUN(terminal);
    RUN(enrollment);
    RUN(call_input);
    RUN(call_answers);
    RUN(call_pages);
    RUN(call_slow_reader);
    RUN(call_losses);
    RUN(none_is_thrown_away);
    RUN(small_mtu);
    RUN(lock_and_clock);
    RUN(beside_serve);
    RUN(rotate_own_key);
    RUN(rotate_server_key);
    z_stop();
    char rm[100];
    snprintf(rm, sizeof(rm), "rm -rf %s", g_top);
    CHECK(system(rm) == 0);
    ctl_crypto_free(C);
    printf("[PASS] ctrl_client\n");
    return 0;
}
