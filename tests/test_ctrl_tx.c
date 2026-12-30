/*
 * test_ctrl_tx.c - karidns-ctrl-tx (src/ctrld/ctrl_tx.c): the test is the manager and the protocol process.  Every run is a child with the descriptors of a real start and
 * real UDP sockets on loopback; the calls that need root are replaced, and what was called in which order is in shared memory.
 */
#include <arpa/inet.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "ctl_test.h"
#include "ctl_txrec.h"
#include "test_fork.h"

typedef struct {
    char calls[400];
    char fail[40];                               /* this call fails */
    bool stays_root;                             /* setuid(0) works afterwards */
    unsigned dir_uid, dir_mode, entries;
    int send_errno;                              /* the next sendto() */
} shared_t;
static shared_t *X;

static int called(const char *what) {
    if (strlen(X->calls) + strlen(what) + 2 < sizeof(X->calls)) {
        strcat(X->calls, what);
        strcat(X->calls, " ");
    }
    if (strcmp(X->fail, what) != 0) return 0;
    X->fail[0] = 0;
    return -1;
}

#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <netinet/in.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int f_chdir(const char *p) { errno = EIO; return called(strcmp(p, "/") == 0 ? "chdir/" : "chdir"); }
static int f_chroot(const char *p) { errno = EPERM; return strcmp(p, "/var/empty") == 0 ? called("chroot") : -1; }
static int f_setgroups(int n, const gid_t *g) { errno = EPERM; return n == 1 && *g == 7002 ? called("setgroups") : -1; }
static int f_setgid(gid_t g) { errno = EPERM; return g == 7002 ? called("setgid") : -1; }
static int f_setuid(uid_t u) { errno = EPERM; return u == 0 ? (X->stays_root ? 0 : -1) : u == 7001 ? called("setuid") : -1; }
static int f_seteuid(uid_t u) { errno = EPERM; return u == 0 ? -1 : 0; }
static uid_t f_uid(void) { return 7001; }
static gid_t f_gid(void) { return 7002; }
static int f_setrlimit(int what, const struct rlimit *r) {
    errno = EPERM;
    if (what == RLIMIT_NOFILE) return r->rlim_cur == 6 + 2 + 1 && r->rlim_max == r->rlim_cur ? called("nofile") : -1;
    return r->rlim_cur == 0 && r->rlim_max == 0 ? called(what == RLIMIT_CORE ? "core" : what == RLIMIT_NPROC ? "nproc" : "fsize") : -1;
}
static int f_procctl(int t, int id, int cmd, void *arg) { (void)t; (void)id; errno = EPERM; return cmd == PROC_NO_NEW_PRIVS_CTL && *(int *)arg == PROC_NO_NEW_PRIVS_ENABLE ? called("nnp") : -1; }
static DIR *f_opendir(const char *p) { (void)p; errno = ENOENT; return called("opendir") == 0 ? opendir("/") : NULL; }
static int f_fstat(int fd, struct stat *st) { const int r = fstat(fd, st); st->st_uid = X->dir_uid; st->st_mode = X->dir_mode; return r; }
static struct dirent *f_readdir(DIR *d) { static unsigned n; (void)d; static struct dirent e; return n++ < X->entries ? &e : NULL; }
static ssize_t f_sendto(int fd, const void *b, size_t n, int fl, const struct sockaddr *a, socklen_t l) {
    if (X->send_errno) { errno = X->send_errno; X->send_errno = 0; return -1; }
    return sendto(fd, b, n, fl, a, l);
}
static int f_kqueue(void) { errno = EMFILE; return called("kqueue") == 0 ? kqueue() : -1; }
#define chdir f_chdir
#define chroot f_chroot
#define setgroups f_setgroups
#define setgid f_setgid
#define setuid f_setuid
#define seteuid f_seteuid
#define geteuid f_uid
#define getuid f_uid
#define getegid f_gid
#define getgid f_gid
#define setrlimit f_setrlimit
#define procctl(a, b, c, d) f_procctl((a), (b), (c), (d))
#define opendir f_opendir
#define fstat(a, b) f_fstat((a), (b))
#define readdir f_readdir
#define sendto f_sendto
#define kqueue f_kqueue
#include "../src/ctrld/ctrl_tx.c"

#define TEXT_(x) #x
#define TEXT(x) TEXT_(x)
#define LINK TEXT(CTL_LINK_VERSION)
#undef chdir
#undef chroot
#undef setgroups
#undef setgid
#undef setuid
#undef seteuid
#undef geteuid
#undef getuid
#undef getegid
#undef getgid
#undef setrlimit
#undef procctl
#undef opendir
#undef fstat
#undef readdir
#undef sendto
#undef kqueue

typedef struct {
    pid_t pid;
    int set, rec, flushed, log;                  /* the test's ends */
    int peer;                                    /* a UDP socket that receives */
    ctl_addr_t to;                               /* its address */
    char said[4000];
    size_t nsaid;
    bool ends;                                   /* it is made to end: it may be gone before all is written to it */
} child_t;

static int udp4(ctl_addr_t *a) {
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof(s);
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&s, l) == 0 && getsockname(fd, (struct sockaddr *)&s, &l) == 0);
    if (a) *a = (ctl_addr_t){ .family = 4, .addr = { 127, 0, 0, 1 }, .port = ntohs(s.sin_port) };
    return fd;
}

static void fresh(void) {
    memset(X, 0, sizeof(*X));
    X->dir_mode = S_IFDIR | 0555;
    X->entries = 2;
}

static void start_with(child_t *c, char *const argv[]) {
    int set[2], rec[2], fl[2], lg[2];
    memset(c, 0, sizeof(*c));
    c->peer = udp4(&c->to);
    const int s4 = udp4(NULL), s6 = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(pipe2(set, O_NONBLOCK) == 0 && pipe2(rec, O_NONBLOCK) == 0 && pipe(fl) == 0 && pipe(lg) == 0 && s6 >= 0);
    fflush(NULL);
    c->pid = fork();
    CHECK(c->pid >= 0);
    if (c->pid == 0) {
        const int src[] = { set[0], rec[0], fl[1], s4, s6 };
        int up[5], n = 0;
        while (argv[n]) n++;
        dup2(lg[1], 2);
        for (int i = 0; i < 5; i++) up[i] = fcntl(src[i], F_DUPFD, 50);
        for (int i = 0; i < 5; i++) dup2(up[i], 3 + i);
        closefrom(8);
        exit(ctrl_tx_main(n, (char **)(uintptr_t)argv));             /* exit(): the coverage is written */
    }
    close(set[0]);
    close(rec[0]);
    close(fl[1]);
    close(lg[1]);
    close(s4);
    close(s6);
    c->set = set[1];
    c->rec = rec[1];
    c->flushed = fl[0];
    c->log = lg[0];
}

static void start(child_t *c) {
    static char pid[20];
    snprintf(pid, sizeof(pid), "%d", (int)getpid());
    char *const argv[] = { "karidns-ctrl-tx", "--link", LINK, "--socks", "46", "--uid", "7001", "--gid", "7002", "--manager-pid", pid, NULL };
    start_with(c, argv);
}

static void give_set(child_t *c, bool allow, uint8_t net) {
    uint8_t b[CTL_SET_MAX];
    ctl_set_t s = { .ceiling = 1, .rate = 100000000, .dgrams = 20000, .allow_set = allow, .nallow = allow, .allow = { { 4, 8, { net } } } };
    const size_t n = ctl_set_put(b, &s);
    const ssize_t w = write(c->set, b, n);
    CHECK(w == (ssize_t)n || (c->ends && w < 0 && errno == EPIPE));
}

static void rec_to(child_t *c, uint8_t sock, const ctl_addr_t *to, uint8_t type, size_t len) {
    uint8_t b[CTL_TXREC_MAX], pay[CTL_DGRAM_MAX] = { type, 1 };
    const ctl_txrec_t r = { .kind = CTL_TX_SEND, .sock = sock, .to = *to, .len = (uint16_t)len };
    const size_t n = ctl_txrec_put(b, &r, pay);
    CHECK(write(c->rec, b, n) == (ssize_t)n);
}

static void put_flush(child_t *c) {
    uint8_t b[CTL_TXREC_MAX];
    const ctl_txrec_t r = { .kind = CTL_TX_FLUSH };
    const ssize_t w = write(c->rec, b, ctl_txrec_put(b, &r, NULL));
    CHECK(w == CTL_TXREC_HDR || (c->ends && w < 0 && errno == EPIPE));
}

static bool readable(int fd, int ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    return poll(&p, 1, ms) == 1;
}

/* everything written before this has been sent or dropped */
static void flushed(child_t *c) {
    char f;
    put_flush(c);
    CHECK(readable(c->flushed, 5000) && read(c->flushed, &f, 1) == 1 && f == 'F');
}

/* How many datagrams have arrived; at least `want` are waited for.  Loopback delivers in its own time, so the test sends one of its own, which comes after them */
static int arrived(child_t *c, int want) {
    uint8_t b[2000];
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(c->to.port) };
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    int n = 0;
    CHECK(fd >= 0 && sendto(fd, "", 1, 0, (struct sockaddr *)&s, sizeof(s)) == 1);
    for (bool mark = false; (!mark || n < want) && readable(c->peer, 5000);) {
        const ssize_t k = recv(c->peer, b, sizeof(b), 0);
        if (k == 1) mark = true;
        else n++;
    }
    close(fd);
    return n;
}

static int finish(child_t *c) {
    int st;
    for (;;) {
        const ssize_t n = read(c->log, c->said + c->nsaid, sizeof(c->said) - 1 - c->nsaid);
        if (n <= 0) break;
        c->nsaid += (size_t)n;
    }
    CHECK(waitpid(c->pid, &st, 0) == c->pid && WIFEXITED(st));
    close(c->set);
    close(c->rec);
    close(c->flushed);
    close(c->log);
    close(c->peer);
    return WEXITSTATUS(st);
}

static void arguments(void) {
    static const struct { const char *a[12]; int rc; } T[] = {
        { { "x" }, CTL_EXIT_USAGE }, { { "x", "--socks", "4" }, CTL_EXIT_USAGE }, { { "x", "--link", "zero" }, CTL_EXIT_USAGE }, { { "x", "--link", "2", "--what", "1" }, CTL_EXIT_LINK },
        { { "x", "--link", LINK }, CTL_EXIT_USAGE }, { { "x", "--link", LINK, "--socks", "4", "--uid", "1", "--gid", "1" }, CTL_EXIT_USAGE },
        { { "x", "--link", LINK, "--socks", "4", "--uid", "0", "--gid", "1", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "x", "--link", LINK, "--socks", "4", "--uid", "1", "--gid", "0", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "x", "--link", LINK, "--socks", "5", "--uid", "1", "--gid", "1", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "x", "--link", LINK, "--socks", "444466664", "--uid", "1", "--gid", "1", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "x", "--link", LINK, "--socks", "", "--uid", "1", "--gid", "1", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "x", "--link", LINK, "--socks", "4", "--uid", "1x", "--gid", "1", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "x", "--link", LINK, "--socks", "4", "--uid", "1", "--gid", "1", "--manager-pid", "99999999999" }, CTL_EXIT_USAGE }, { { "x", "--link", LINK, "--other", "4" }, CTL_EXIT_USAGE },
        { { "x", "--link", LINK, "--socks", "46664444", "--uid", "1", "--gid", "1", "--manager-pid", "5" }, 0 },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        tx_args_t a;
        int n = 0;
        while (n < 12 && T[i].a[n]) n++;
        CHECK(parse_args(n, (char **)(uintptr_t)T[i].a, &a) == T[i].rc);
        if (T[i].rc == 0) CHECK(a.nsock == 8 && a.family[0] == 4 && a.family[1] == 6 && a.family[7] == 4 && a.uid == 1 && a.gid == 1 && a.manager == 5);
    }
    char *odd[] = { "x", "--link", LINK, "--socks", "4", "--uid", "1", "--gid", "1", "--manager-pid", "5", "--uid", NULL };
    tx_args_t a;
    CHECK(parse_args(12, odd, &a) == CTL_EXIT_USAGE);
    child_t c;
    fresh();
    char *none[] = { "karidns-ctrl-tx", NULL };
    start_with(&c, none);
    CHECK(finish(&c) == CTL_EXIT_USAGE && strstr(c.said, "not by hand") && X->calls[0] == 0);
}

/* the order in which root is given up, and that each step that fails is the end, before anything is read */
static void no_way_back(void) {
    static const char ORDER[] = "opendir chdir chroot chdir/ setgroups setgid setuid core nproc fsize nofile nnp ";
    child_t c;
    fresh();
    start(&c);
    give_set(&c, false, 0);
    flushed(&c);
    CHECK(strncmp(X->calls, ORDER, strlen(ORDER)) == 0);
    kill(c.pid, SIGTERM);
    CHECK(finish(&c) == 0 && c.nsaid == 0);
    char steps[sizeof(ORDER) + 10];
    strcpy(steps, ORDER);
    strcat(steps, "kqueue");
    for (char *s = strtok(steps, " "); s; s = strtok(NULL, " ")) {
        fresh();
        snprintf(X->fail, sizeof(X->fail), "%s", s);
        start(&c);
        c.ends = true;
        give_set(&c, false, 0);
        put_flush(&c);
        CHECK(finish(&c) == 1 && strncmp(c.said, "<3>[CTRL] egress helper: ", 25) == 0);
    }
    for (int i = 0; i < 4; i++) {
        fresh();
        if (i == 0) X->stays_root = true;
        if (i == 1) X->dir_uid = 1000;
        if (i == 2) X->dir_mode = S_IFDIR | 0775;
        if (i == 3) X->entries = 3;
        start(&c);
        CHECK(finish(&c) == 1 && strstr(c.said, i ? "must belong to root" : "root was not given up"));
        CHECK(i == 0 || strstr(X->calls, "chroot") == NULL);
    }
    /* a manager that is not its parent */
    fresh();
    char *const argv[] = { "karidns-ctrl-tx", "--link", LINK, "--socks", "46", "--uid", "7001", "--gid", "7002", "--manager-pid", "1", NULL };
    start_with(&c, argv);
    CHECK(finish(&c) == 1);
}

static void sending(void) {
    child_t c;
    fresh();
    start(&c);
    rec_to(&c, 0, &c.to, CTL_HS2, 1200);         /* before the first set: it waits */
    usleep(100000);
    CHECK(arrived(&c, 0) == 0);
    give_set(&c, false, 0);
    flushed(&c);
    CHECK(arrived(&c, 1) == 1);
    for (int i = 0; i < 40; i++) rec_to(&c, 0, &c.to, CTL_DATA, 33 + (size_t)i);
    flushed(&c);
    CHECK(arrived(&c, 40) == 40);
    const ctl_addr_t six = { .family = 6, .addr = { [15] = 1 }, .port = 9 };
    rec_to(&c, 1, &six, CTL_DATA, 100);          /* nobody is there: the kernel's business */
    rec_to(&c, 0, &c.to, 1, 100);                /* what no responder sends */
    rec_to(&c, 1, &c.to, CTL_DATA, 100);         /* IPv4 through the IPv6 socket */
    rec_to(&c, 7, &c.to, CTL_DATA, 100);         /* a socket that is not there */
    flushed(&c);
    CHECK(arrived(&c, 0) == 0);
    /* a set that comes before a record holds for it, also when both wait */
    CHECK(test_stop(c.pid));
    rec_to(&c, 0, &c.to, CTL_DATA, 100);
    give_set(&c, true, 10);
    kill(c.pid, SIGCONT);
    flushed(&c);
    CHECK(arrived(&c, 0) == 0);
    give_set(&c, true, 10);
    give_set(&c, true, 127);
    usleep(50000);
    rec_to(&c, 0, &c.to, CTL_DATA, 100);
    flushed(&c);
    CHECK(arrived(&c, 1) == 1);
    /* errors that depend on the address do not end it */
    static const int E[] = { EAGAIN, ENOBUFS, EHOSTUNREACH, ENETUNREACH, EACCES, EMSGSIZE, EADDRNOTAVAIL, ECONNREFUSED };
    for (size_t i = 0; i < sizeof(E) / sizeof(E[0]); i++) {
        X->send_errno = E[i];
        rec_to(&c, 0, &c.to, CTL_DATA, 100);
        rec_to(&c, 0, &c.to, CTL_DATA, 100);
        flushed(&c);
        const int got = arrived(&c, 1);
        if (got != 1) fprintf(stderr, "error %d: %d datagrams\n", E[i], got);
        CHECK(got == 1);
    }
    kill(c.pid, SIGINT);                       /* a Ctrl-C reaches the whole process group; the manager decides when this one ends */
    flushed(&c);
    kill(c.pid, SIGTERM);
    CHECK(finish(&c) == 0);
    CHECK(strstr(c.said, "<4>[CTRL] egress helper: sent "));             /* one line for all of it: the next one is due in a minute */
    CHECK(strchr(c.said, '\n') == c.said + strlen(c.said) - 1);
}

static void ends(void) {
    child_t c;
    static const int E[] = { EBADF, ENOTSOCK, EISCONN, ENOTCAPABLE };
    for (size_t i = 0; i < sizeof(E) / sizeof(E[0]); i++) {
        fresh();
        start(&c);
        X->send_errno = E[i];
        give_set(&c, false, 0);
        rec_to(&c, 0, &c.to, CTL_DATA, 100);
        CHECK(finish(&c) == CTL_EXIT_SOCKET && strstr(c.said, "UDP socket 0 cannot be used"));
    }
    fresh();                                     /* the protocol process is gone */
    start(&c);
    give_set(&c, false, 0);
    rec_to(&c, 0, &c.to, CTL_DATA, 100);
    close(c.rec);
    CHECK(finish(&c) == CTL_EXIT_PARTNER);
    start(&c);                                   /* the manager's end of the configuration */
    close(c.set);
    CHECK(finish(&c) == CTL_EXIT_PARTNER);
    start(&c);                                   /* nobody reads the answers to FLUSH */
    give_set(&c, false, 0);
    close(c.flushed);
    put_flush(&c);
    CHECK(finish(&c) == CTL_EXIT_PARTNER);
    start(&c);
    give_set(&c, false, 0);
    CHECK(write(c.rec, "garbage garbage garbage garbage", 30) == 30);
    CHECK(finish(&c) == 1 && strstr(c.said, "a record of karidns-ctrl is not valid"));
    start(&c);
    CHECK(write(c.set, "garbage garbage", 15) == 15);
    CHECK(finish(&c) == 1 && strstr(c.said, "a configuration set of the manager is not valid"));
}

/* the manager dies: the helper sees it although every pipe is still open */
static void orphan(void) {
    int p[2];
    child_t c;
    fresh();
    CHECK(pipe(p) == 0);
    fflush(NULL);
    const pid_t m = fork();
    if (m == 0) {
        start(&c);
        give_set(&c, false, 0);
        flushed(&c);
        (void)!write(p[1], &c.pid, sizeof(c.pid));
        for (int i = 3; i < 60; i++) (void)fcntl(i, F_SETFD, 0);
        if (fork() == 0) {                       /* keeps the ends of the pipes */
            sleep(20);
            _exit(0);
        }
        _exit(0);
    }
    close(p[1]);
    pid_t h = 0;
    CHECK(read(p[0], &h, sizeof(h)) == sizeof(h) && h > 0 && waitpid(m, NULL, 0) == m);
    int left = 500;
    while (kill(h, 0) == 0 && --left) usleep(10000);
    CHECK(left > 0);
    close(p[0]);
}

int main(void) {
    printf("Running tests of karidns-ctrl-tx...\n");
    X = mmap(NULL, sizeof(*X), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(X != MAP_FAILED);
    signal(SIGPIPE, SIG_IGN);
    RUN(arguments);
    RUN(no_way_back);
    RUN(sending);
    RUN(ends);
    RUN(orphan);
    printf("[PASS] ctrl_tx\n");
    return 0;
}
