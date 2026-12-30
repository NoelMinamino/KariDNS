/*
 * test_ctrl_serve.c - `karidns-ctrl serve` (src/ctrld/ctrl_serve.c, ctrl_admin.c): the test is the manager, the egress helper, the Backend, root on the admin socket and the network.  The daemon is a child
 * with the descriptors of a real start and real UDP sockets on loopback; its clock can be moved, and the writes of its state files can fail.  The algorithms are the toy ones of ctl_fake_pq.h.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc_np.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ctl_fake_pq.h"
#include "ctl_kca.h"
#include "ctl_kcw.h"
#include "ctl_selftest.h"
#include "ctl_test.h"

/* So many seconds for what has to come.  The daemon writes a file to the disk before a start is over, before it answers a handshake and before it says OK, and an fsync() takes seconds on a host whose disk
 * has other work.  What must not come is waited for 2 s */
#define OK_S 60

typedef struct {
    int64_t mono, wall;                          /* added to the clocks of the daemon, microseconds */
    uid_t uid, peer;                             /* geteuid(), and who is on the admin socket */
    int selftest;
    int rename_fails, pwrite_fails;              /* so many of the next ones */
    int sync_fails;                              /* the n-th fsync() from now: 2 is that of the directory, after the file has been replaced */
    bool deaf;                                   /* the helper does not read */
    bool no_answer;                              /* ... and does not answer FLUSH */
    int be;                                      /* what the Backend does with the next request (BE_*) */
    unsigned be_asked;
    char be_peer[64];
    uint32_t be_rights;
} shared_t;
static shared_t *X;

static int f_clock(clockid_t id, struct timespec *t) {
    const int r = clock_gettime(id, t);
    const int64_t us = (int64_t)t->tv_sec * 1000000 + t->tv_nsec / 1000 + (id == CLOCK_REALTIME ? X->wall : X->mono);
    t->tv_sec = (time_t)(us / 1000000);
    t->tv_nsec = (long)(us % 1000000) * 1000;
    return r;
}
static uid_t f_uid(void) { return X->uid; }
static int f_peer(int fd, uid_t *u, gid_t *g) { const int r = getpeereid(fd, u, g); *u = X->peer; return r; }
static int f_rename(int a, const char *x, int b, const char *y) { if (X->rename_fails) { X->rename_fails--; errno = EIO; return -1; } return renameat(a, x, b, y); }
static int f_fsync(int fd) {
    if (X->sync_fails && --X->sync_fails == 0) { errno = EIO; return -1; }
    return fsync(fd);
}
static ssize_t f_pwrite(int fd, const void *p, size_t n, off_t o) { if (X->pwrite_fails) { X->pwrite_fails--; errno = EIO; return -1; } return pwrite(fd, p, n, o); }
#define renameat f_rename
#define fsync f_fsync
#define pwrite f_pwrite
#include "../src/ctrld/ctrl_state.c"
#undef renameat
#undef fsync
#undef pwrite
#define clock_gettime f_clock
#define geteuid f_uid
#define getpeereid f_peer
#define cap_enter() 0                            /* the sandbox is real in tests/run_ctrl_supervisor_test.sh; the rights of the descriptors are real here */
#define ctl_selftest(c, w) (*(w) = "a part", X->selftest)
#include "../src/ctrld/ctrl_serve.c"
static const char g_code[] = "SEVENTEEN-OCTETS!";      /* what must not be left in memory that is freed */
static unsigned g_frees, g_left;
static void f_free(void *p) {
    if (p) g_frees++;
    if (p && memmem(p, malloc_usable_size(p), g_code, sizeof(g_code) - 1)) g_left++;
    free(p);
}
#define free f_free
#include "../src/ctrld/ctrl_admin.c"
#undef free
#undef clock_gettime
#undef geteuid
#undef getpeereid
#undef cap_enter
#undef ctl_selftest
#undef bad
#include "../src/ctrld/ctrl_client.h"

#define TEXT_(x) #x
#define TEXT(x) TEXT_(x)
#define LINK TEXT(CTL_LINK_VERSION)
static ctl_crypto_t *C;
static char g_top[] = "/tmp/ctrl_serve.XXXXXX", g_state[80], g_admin[80];

typedef struct {
    pid_t pid, helper, backend;
    int set, flushed, log, rec;                  /* the ends of the test; rec and flushed: only when there is no helper */
    int ask, answer;                             /* of the Backend: reads requests, writes answers */
    int want, zones;                             /* ... and of its feeds */
    int need, got, ups;                          /* ... and of the zones that it takes from others; the manager's end for the sockets */
    int udp4, udp6;
    uint16_t port4, port6;
    char said[60000];
    size_t nsaid;
} serve_t;
static serve_t D;

static int udp(int family, uint16_t *port) {
    struct sockaddr_storage s;
    socklen_t l = sizeof(s);
    memset(&s, 0, sizeof(s));
    s.ss_family = (sa_family_t)family;
    if (family == AF_INET) ((struct sockaddr_in *)(void *)&s)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else ((struct sockaddr_in6 *)(void *)&s)->sin6_addr = in6addr_loopback;
    const int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&s, family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6)) == 0 && getsockname(fd, (struct sockaddr *)&s, &l) == 0);
    *port = ntohs(family == AF_INET ? ((struct sockaddr_in *)(void *)&s)->sin_port : ((struct sockaddr_in6 *)(void *)&s)->sin6_port);
    return fd;
}

/* karidns-ctrl-tx without its guards */
static void helper(int rec, int flushed, int u4, int u6) {
    static ctl_txrec_rd_t rd;
    for (;;) {
        size_t n;
        if (X->deaf) {
            usleep(1000);
            continue;
        }
        uint8_t *const p = ctl_txrec_room(&rd, &n);
        const ssize_t k = read(rec, p, n);
        if (k <= 0) _exit(0);
        const int w = ctl_txrec_took(&rd, (size_t)k);
        if (w < 0) _exit(9);
        if (!w) continue;
        if (rd.rec.kind == CTL_TX_FLUSH) {
            if (!X->no_answer) (void)!write(flushed, "F", 1);
            continue;
        }
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(rd.rec.to.port) };
        struct sockaddr_in6 b = { .sin6_family = AF_INET6, .sin6_port = htons(rd.rec.to.port) };
        memcpy(&a.sin_addr, rd.rec.to.addr, 4);
        memcpy(&b.sin6_addr, rd.rec.to.addr, 16);
        if ((rd.rec.to.family == 4) != (rd.rec.sock == 0)) _exit(9);     /* the socket that the client's datagram came on (G2) */
        if (rd.rec.sock == 0) (void)sendto(u4, rd.b + CTL_TXREC_HDR, rd.rec.len, 0, (struct sockaddr *)&a, sizeof(a));
        else (void)sendto(u6, rd.b + CTL_TXREC_HDR, rd.rec.len, 0, (struct sockaddr *)&b, sizeof(b));
    }
}

static void give_set(uint32_t ceiling, bool allow, uint8_t net, uint64_t rate) {
    uint8_t b[CTL_SET_MAX];
    ctl_set_t s = { .ceiling = ceiling, .rate = rate, .dgrams = ctl_set_dgrams(rate), .allow_set = allow, .nallow = allow, .allow = { { 4, 8, { net } } } };
    const size_t n = ctl_set_put(b, &s);
    CHECK(write(D.set, b, n) == (ssize_t)n);
}

/* The Backend: it says HELLO with the ceiling, and does with a request what X->be says */
enum { BE_OK = 0, BE_FALSE_FIRST, BE_CLOSE, BE_GARBAGE };
static unsigned long long shown(const char *item);
static void backend(uint32_t ceiling) {
    fflush(NULL);
    D.backend = fork();
    CHECK(D.backend >= 0);
    if (D.backend) {
        close(D.ask);
        close(D.answer);
        D.ask = D.answer = -1;
        for (int i = 0; i < OK_S * 100 && shown("backend-link") == 0; i++) usleep(10000);                /* its HELLO has been read: before that a request is answered with BACKEND_DOWN */
        return;
    }
    static uint8_t b[2 * CTL_KCW_REQ_MAX];
    uint8_t a[200];
    size_t have = 0;
    bool first = true;
    (void)!write(D.answer, a, ctl_kcw_put_hello(a, ceiling));
    for (;;) {
        ctl_kcw_t f;
        const int n = ctl_kcw_next(b, have, CTL_KCW_DAEMON, first, &f);
        if (n < 0) _exit(9);
        if (n == 0) {
            const ssize_t k = read(D.ask, b + have, sizeof(b) - have);
            if (k <= 0) _exit(0);
            have += (size_t)k;
            continue;
        }
        if (f.type == CTL_KCW_REQUEST) {
            size_t o = 0;
            snprintf(X->be_peer, sizeof(X->be_peer), "%s", f.peer);
            X->be_rights = f.rights;
            X->be_asked++;
            if (X->be == BE_CLOSE) _exit(0);
            if (X->be == BE_GARBAGE) (void)!write(D.answer, "garbage", 7);
            CHECK(ctl_tlv_put(a + CTL_KCW_RESP_HDR, 100, &o, CTL_T_TEXT, "from the server", 15) == CTL_OK);
            if (X->be == BE_FALSE_FIRST) {
                uint8_t t[CTL_REQID_LEN];
                memcpy(t, f.env.request_id, sizeof(t));
                t[11]++;
                ctl_kcw_put_response(a, f.env.op, CTL_ST_FAILED, t, o);
                uint8_t three[3 * sizeof(a)];     /* (in one write: they are read, and counted, together) */
                for (size_t i = 0; i < 3; i++) memcpy(three + i * (CTL_KCW_RESP_HDR + o), a, CTL_KCW_RESP_HDR + o);
                (void)!write(D.answer, three, 3 * (CTL_KCW_RESP_HDR + o));
            }
            ctl_kcw_put_response(a, f.env.op, f.env.op == CTL_OP_NOTIFY ? CTL_ST_NOT_FOUND : CTL_ST_OK, f.env.request_id, o);
            if (X->be < BE_CLOSE) (void)!write(D.answer, a, CTL_KCW_RESP_HDR + o);
        }
        first = false;
        have -= (size_t)n;
        memmove(b, b + n, have);
    }
}

enum { NO_HELPER = 1, NO_SET = 2, NO_FD = 4, OTHER_PARENT = 8, WITH_BULK = 16, FULL_PIPE = 32 };
/* a type of object, as version 1 has none: one object of 20,000 octets, whose id is all 7 */
static int b_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    (void)arg;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)((off + i) * 31 >> 3);
    return CTL_OK;
}
static int b_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    if (strcmp(peer, "web1") != 0 || id[0] != 7) return CTL_ERR_NOT_FOUND;
    d->total_len = 20000;
    *io = (ctl_bulk_io_t){ b_read, NULL, NULL };
    *obj = arg;
    return ctl_bulk_describe(((ctrl_serve_t *)arg)->c, io, d);
}
static void b_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    CHECK(arg == obj);
    ctrl_log(LOG_NOTICE, "object: %d %llu", result, (unsigned long long)resume);
}

static void start(int how) {
    int set[2], rec[2], fl[2], lg[2], ask[2], ans[2], want[2], zones[2], need[2], got[2], ups[2];
    char a4[40], a6[40], pid[20];
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    memset(&D, 0, sizeof(D));
    D.udp4 = udp(AF_INET, &D.port4);
    D.udp6 = udp(AF_INET6, &D.port6);
    snprintf(a4, sizeof(a4), "127.0.0.1#%u", D.port4);
    snprintf(a6, sizeof(a6), "::1#%u", D.port6);
    snprintf(pid, sizeof(pid), "%d", how & OTHER_PARENT ? 1 : (int)getpid());
    unlink(g_admin);
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", g_admin);
    const int adm = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    CHECK(adm >= 0 && bind(adm, (struct sockaddr *)&un, sizeof(un)) == 0 && listen(adm, 16) == 0);
    CHECK(pipe2(set, O_NONBLOCK) == 0 && pipe2(rec, O_NONBLOCK) == 0 && pipe2(fl, O_NONBLOCK) == 0 && pipe(lg) == 0 && pipe2(ask, O_NONBLOCK) == 0 && pipe2(ans, O_NONBLOCK) == 0 && pipe2(want, O_NONBLOCK) == 0 && pipe2(zones, O_NONBLOCK) == 0);
    CHECK(pipe2(need, O_NONBLOCK) == 0 && pipe2(got, O_NONBLOCK) == 0 && socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, ups) == 0);
    if (how & FULL_PIPE) while (write(got[1], "xxxxxxxxxxxxxxxx", 16) > 0) { }
    CHECK(fcntl(ask[0], F_SETFL, 0) == 0);       /* (the Backend of the test waits in read()) */
    CHECK(fcntl(rec[0], F_SETFL, 0) == 0 && fcntl(lg[0], F_SETFL, O_NONBLOCK) == 0);
    fflush(NULL);
    D.set = set[1];
    if (!(how & NO_SET)) give_set(CTL_R_READ | CTL_R_NOTIFY, false, 0, 100000000);
    D.pid = fork();
    CHECK(D.pid >= 0);
    if (D.pid == 0) {
        const int src[] = { set[0], adm, rec[1], fl[0], ans[0], ask[1], zones[0], want[1], need[0], got[1], ups[1], D.udp4, D.udp6 };
        enum { FDS = sizeof(src) / sizeof(src[0]) };
        _Static_assert(CTL_FD_SET + (int)FDS == CTL_FD_UDP + 2, "every descriptor of a real start");
        const char *argv[] = { "--link", LINK, "--name", "ns1", "--state-dir", g_state, "--addr", a4, "--addr", a6, "--manager-pid", pid };
        static ctrl_serve_t s;
        int up[FDS];
        dup2(lg[1], 2);
        for (int i = 0; i < FDS; i++) up[i] = fcntl(src[i], F_DUPFD, 60);
        for (int i = 0; i < FDS; i++) dup2(up[i], CTL_FD_SET + i);
        closefrom(CTL_FD_SET + FDS - (how & NO_FD ? 1 : 0));
        const int rc = serve_args(12, (char **)(uintptr_t)argv, &s);
        static ctrl_bulk_type_t t = { .type = 7, .right_get = CTL_R_NOTIFY, .get_open = b_open, .end = b_end };
        t.arg = &s;
        if (how & WITH_BULK) CHECK(ctrl_bulk_register(&s.bulk, &t));
        exit(rc ? rc : serve_main(&s));
    }
    if (!(how & NO_HELPER)) {
        D.helper = fork();
        CHECK(D.helper >= 0);
        if (D.helper == 0) {
            close(D.set);
            close(rec[1]);
            close(fl[0]);
            close(lg[1]);
            close(ask[0]); close(ask[1]); close(ans[0]); close(ans[1]); close(want[0]); close(want[1]); close(zones[0]); close(zones[1]);
            close(need[0]); close(need[1]); close(got[0]); close(got[1]); close(ups[0]); close(ups[1]);
            helper(rec[0], fl[1], D.udp4, D.udp6);
        }
        close(rec[0]);
        close(fl[1]);
        D.rec = D.flushed = -1;
    } else {
        D.rec = rec[0];
        D.flushed = fl[1];
    }
    close(set[0]);
    close(rec[1]);
    close(fl[0]);
    close(lg[1]);
    close(adm);
    close(ask[1]);
    close(ans[0]);
    close(want[1]);
    close(zones[0]);
    close(need[0]);
    close(got[1]);
    close(ups[1]);
    D.need = need[1];
    D.got = got[0];
    D.ups = ups[0];
    D.ask = ask[0];
    D.answer = ans[1];
    D.want = want[0];
    D.zones = zones[1];
    D.log = lg[0];
}

static void take_log(void) {
    ssize_t n;
    while (D.nsaid < sizeof(D.said) - 1 && (n = read(D.log, D.said + D.nsaid, sizeof(D.said) - 1 - D.nsaid)) > 0) D.nsaid += (size_t)n;
}

/* waits for a text in the log */
static bool said(const char *text) {
    for (int i = 0; i < OK_S * 100; i++) {
        take_log();
        if (strstr(D.said, text)) return true;
        usleep(10000);
    }
    fprintf(stderr, "not said: %s\n%s\n", text, D.said);
    return false;
}

/* the exit status of the daemon, which has to end by itself (sig 0) or after the signal */
static int ended(int sig) {
    int st, left = OK_S * 100;
    if (sig) kill(D.pid, sig);
    while (waitpid(D.pid, &st, WNOHANG) == 0 && --left) usleep(10000);
    take_log();
    if (!left) fprintf(stderr, "it does not end\n%s\n", D.said);
    CHECK(left > 0);
    if (D.helper) {
        X->deaf = false;
        kill(D.helper, SIGKILL);
        CHECK(waitpid(D.helper, NULL, 0) == D.helper);
    }
    int bs = 0;
    if (D.backend) CHECK(waitpid(D.backend, &bs, 0) == D.backend && WIFEXITED(bs) && WEXITSTATUS(bs) == 0);      /* (its pipe has ended; 9: what came was no request) */
    int *const fd[] = { &D.set, &D.log, &D.udp4, &D.udp6, &D.rec, &D.flushed, &D.ask, &D.answer, &D.want, &D.zones, &D.need, &D.got, &D.ups };
    for (size_t i = 0; i < sizeof(fd) / sizeof(fd[0]); i++) if (*fd[i] >= 0) close(*fd[i]);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}

static void wait_ready(void) { CHECK(said("ready: remote control on 2 addresses")); }

/* === root === */

static int adm_open(void) {
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", g_admin);
    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&un, sizeof(un)) == 0);
    return fd;
}

/* one line of the daemon, or what there is at the end of the connection */
static const char *adm_line(int fd) {
    static char l[9000];
    size_t n = 0;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (n < sizeof(l) - 1) {
        CHECK(poll(&p, 1, OK_S * 1000) == 1);
        const ssize_t k = read(fd, l + n, 1);
        if (k <= 0 || l[n] == '\n') break;
        n++;
    }
    l[n] = '\0';
    return l;
}

/* a whole command, and everything it says */
static const char *adm(const char *cmd) {
    static char a[70000];
    char line[9000];
    size_t n = 0;
    struct pollfd p = { .events = POLLIN };
    const int len = snprintf(line, sizeof(line), "KCA1 %s\n", cmd), fd = adm_open();
    p.fd = fd;
    CHECK(write(fd, line, (size_t)len) == len);
    for (;;) {
        CHECK(poll(&p, 1, OK_S * 1000) == 1);
        const ssize_t k = read(fd, a + n, sizeof(a) - 1 - n);
        if (k <= 0) break;
        n += (size_t)k;
    }
    a[n] = '\0';
    close(fd);
    return a;
}
static bool begins(const char *s, const char *with) { return strncmp(s, with, strlen(with)) == 0; }
#define ADM(cmd, want) do { const char *const r_ = adm(cmd); if (!begins(r_, want)) { take_log(); fprintf(stderr, "FAIL %s:%d: %s: %s\n%s\n", __FILE__, __LINE__, (cmd), r_, D.said); exit(1); } } while (0)

static unsigned long long shown(const char *item) {
    char want[80];
    snprintf(want, sizeof(want), "ROW item=%s value=", item);
    const char *const at = strstr(adm("show"), want);
    CHECK(at);
    return strtoull(at + strlen(want), NULL, 10);
}

/* A pipe takes 64 KiB.  It is one page when more than half of the memory for pipes is in use in the whole system (kern.ipc.pipekva, maxpipekva): a handshake does not fit then, and datagrams are
 * dropped and sent again */
static bool pipes_are_large(void) {
    static const char k[1024];
    int p[2];
    size_t n = 0;
    CHECK(pipe2(p, O_NONBLOCK) == 0);
    while (write(p[1], k, sizeof(k)) == (ssize_t)sizeof(k)) n += sizeof(k);
    close(p[0]);
    close(p[1]);
    return n >= 16384;
}

/* === clients === */

static void client_open(client_t *c, const char *dir, int family) {
    char p[200];
    snprintf(p, sizeof(p), "%s/%s", g_top, dir);
    CHECK(cl_open(c, p, OK_S) == CL_OK && cl_key_load(c, true) == CL_OK);
    c->p.addr = (ctl_addr_t){ .family = (uint8_t)family, .port = family == 4 ? D.port4 : D.port6 };
    if (family == 4) memcpy(c->p.addr.addr, "\x7f\0\0\1", 4);
    else c->p.addr.addr[15] = 1;
}

/* `karidns-ctrl enroll` in a process of its own */
static pid_t enroll(const char *dir, const char *name, const char *code, int family) {
    int in[2];
    CHECK(pipe(in) == 0);
    fflush(NULL);
    const pid_t pid = fork();
    if (pid == 0) {
        char p[200], a[60];
        dup2(in[0], 0);
        close(in[1]);
        const int nul = open("/dev/null", O_WRONLY);
        dup2(nul, 1);
        if (!getenv("CTRL_TEST_LOG")) dup2(nul, 2);
        snprintf(p, sizeof(p), "%s/%s", g_top, dir);
        snprintf(a, sizeof(a), family == 4 ? "127.0.0.1:%u" : "[::1]:%u", family == 4 ? D.port4 : D.port6);
        _exit(cl_cmd_enroll(p, a, name, -1, OK_S));
    }
    close(in[0]);
    CHECK(write(in[1], code, strlen(code)) == (ssize_t)strlen(code));
    close(in[1]);
    return pid;
}
static int waited(pid_t pid) { int st; CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st)); return WEXITSTATUS(st); }

/* one session with the server ns1 of `dir`, and one STATUS in it: its answer, or -1 without a session */
static uint8_t g_answer[CTL_KCW_RESP_MAX];           /* its TLVs */
static size_t g_answer_len;
static int one_status(const char *dir, unsigned timeout, int op) {
    client_t c;
    uint8_t *b = NULL;
    size_t n;
    char p[200];
    snprintf(p, sizeof(p), "%s/%s", g_top, dir);
    const int keep = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    int rc = cl_open(&c, p, timeout) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK ? 0 : -2;
    c.p.addr.port = c.p.addr.family == 4 ? D.port4 : D.port6;            /* (each start has other ports) */
    if (rc == 0) rc = cl_connect(&c) == CL_OK && cl_session(&c) == CL_OK ? cl_request(&c, (uint16_t)op, NULL, 0, &b, &n, NULL) : -1;
    g_answer_len = rc >= 0 && b && n <= sizeof(g_answer) ? n : 0;
    if (g_answer_len) memcpy(g_answer, b, n);
    free(b);
    cl_free(&c);
    dup2(keep, 2);
    close(keep);
    close(nul);
    return rc;
}

/* fetches the object of this type and id; its status, or -1 when the session ended */
static uint8_t g_object[20000];
static int c_store(void *arg, uint64_t off, const uint8_t *p, size_t n) { (void)arg; CHECK(off + n <= sizeof(g_object)); memcpy(g_object + off, p, n); return CTL_OK; }
static int c_load(void *arg, uint64_t off, uint8_t *p, size_t n) { (void)arg; CHECK(off + n <= sizeof(g_object)); memcpy(p, g_object + off, n); return CTL_OK; }
static int fetch(const char *dir, uint16_t type, uint8_t id) {
    client_t c;
    ctl_bulk_t b;
    char p[200];
    ctl_bulk_desc_t d = { .object_type = type, .chunk_size = CTL_CHUNK_MIN };
    const ctl_bulk_io_t io = { c_load, c_store, NULL };
    memset(d.object_id, id, sizeof(d.object_id));
    snprintf(p, sizeof(p), "%s/%s", g_top, dir);
    CHECK(cl_open(&c, p, OK_S) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK);
    c.p.addr.port = c.p.addr.family == 4 ? D.port4 : D.port6;
    CHECK(cl_connect(&c) == CL_OK && cl_session(&c) == CL_OK && ctl_bulk_get(&b, c.c, &c.s.conn, cl_now().mono, &d, NULL, sizeof(g_object), &io) == CTL_OK);
    bool up = true;
    while (cl_now().mono < c.end && ctl_bulk_pump(&b, cl_now().mono) == CTL_BULK_RUNNING && (up = cl_pump(&c, c.end))) { }
    const int st = !up ? -1 : b.result == CTL_BULK_COMPLETE ? CTL_ST_OK : b.status;
    for (int i = 0; i < 20 && up && (up = cl_pump(&c, cl_now().mono + 5 * CTL_MSEC)); i++) { }
    ctl_bulk_free(&b);
    cl_close(&c);
    cl_free(&c);
    return st;
}

/* a peer that root has approved, with the profile ns1 in `dir` */
static const char *g_allow = "read,notify";      /* of the next peers */
static void make_peer(const char *dir, const char *name, int family) {
    char cmd[200], code[100];
    const int a = adm_open();
    snprintf(cmd, sizeof(cmd), "KCA1 enroll name=%s allow=%s minutes=10\n", name, g_allow);
    CHECK(write(a, cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
    const char *l = adm_line(a);
    CHECK(begins(l, "CODE ") && strlen(l) == 5 + 71);
    snprintf(code, sizeof(code), "%s", l + 5);
    const pid_t c = enroll(dir, "ns1", code, family);
    l = adm_line(a);
    char fpr[40];
    snprintf(cmd, sizeof(cmd), "PENDING name=%s fpr=", name);
    CHECK(begins(l, cmd) && sscanf(l + strlen(cmd), "%32s", fpr) == 1 && strstr(l, family == 4 ? " from=127.0.0.1 port=" : " from=::1 port=") && strstr(l, " suggested="));
    snprintf(cmd, sizeof(cmd), "APPROVE %s\n", fpr);
    CHECK(write(a, cmd, strlen(cmd)) == (ssize_t)strlen(cmd));
    CHECK(strcmp(adm_line(a), "OK enrolled and approved") == 0 && waited(c) == 0);
    close(a);
}

/* === tests === */

/* After 2 ms of work it rests, so many times as long, but not when it has waited as long already, and 20 ms at most.  What it does not work at does not count */
static uint64_t rested(ctrl_serve_t *s, unsigned work_ms, unsigned waited_ms) {      /* the time that a rest takes after so much work, in ms */
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    const double end = (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6 + work_ms;
    s->rest_cpu = (uint64_t)t.tv_sec * CTL_SEC + (uint64_t)t.tv_nsec / 1000;
    s->waited = waited_ms * CTL_MSEC;
    do clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t); while ((double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6 < end);
    const uint64_t a = serve_now().mono;
    rest(s);
    return (serve_now().mono - a) / CTL_MSEC;
}
static void rests(void) {
    static ctrl_serve_t s;
    s.rest_times = 8;
    CHECK(rested(&s, 2, 0) >= 15 && s.waited == 0 && rested(&s, 2, 5) >= 10 && rested(&s, 30, 0) >= 19);
    uint64_t least[4] = { 99, 99, 99, 99 };      /* (none of these sleeps: the least of ten, because the machine is not ours alone) */
    for (int i = 0; i < 10; i++) {
        uint64_t is[4] = { rested(&s, 2, 60), rested(&s, 0, 0), 0, 0 };
        s.rest_times = 0;
        is[2] = rested(&s, 30, 0);
        s.rest_times = 8;
        is[3] = rested(&s, 1, 0);
        for (int k = 0; k < 4; k++) if (is[k] < least[k]) least[k] = is[k];
    }
    CHECK(least[0] < 5 && least[1] < 5 && least[2] < 5 && least[3] < 5);
}

static void arguments(void) {
    static const struct { const char *a[13]; int rc; } T[] = {
        { { NULL }, CTL_EXIT_USAGE }, { { "--name", "a" }, CTL_EXIT_USAGE }, { { "--link", "2" }, CTL_EXIT_LINK }, { { "--link", LINK }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#954", "--manager-pid", "5" }, 0 }, { { "--link", LINK, "--name", "a b", "--state-dir", "/x", "--addr", "192.0.2.1#954", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "x", "--addr", "192.0.2.1#954", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "0.0.0.0#954", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#0", "--manager-pid", "5" }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#70000", "--manager-pid", "5" }, CTL_EXIT_USAGE }, { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#954", "--manager-pid", "0" }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#954", "--manager-pid", "5", "--more" }, CTL_EXIT_USAGE }, { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--addr", "192.0.2.1#954", "--other", "5" }, CTL_EXIT_USAGE },
        { { "--link", LINK, "--name", "a", "--state-dir", "/x", "--manager-pid", "5" }, CTL_EXIT_USAGE },
    };
    static ctrl_serve_t s;
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        int n = 0;
        while (n < 13 && T[i].a[n]) n++;
        CHECK(serve_args(n, (char **)(uintptr_t)T[i].a, &s) == T[i].rc);
    }
    const char *nine[24] = { "--link", LINK, "--name", "a", "--state-dir", "/x" };
    for (int i = 0; i < 9; i++) nine[6 + 2 * i] = "--addr", nine[7 + 2 * i] = "2001:db8::1#954";
    CHECK(serve_args(22, (char **)(uintptr_t)nine, &s) == CTL_EXIT_USAGE && serve_args(24, (char **)(uintptr_t)nine, &s) == CTL_EXIT_USAGE && s.nsock == 8);
}

/* what NULL: the octet there becomes another one (a fixed one would be the right one in 1 run of 256) */
static void spoil(const char *name, long at, const char *what) {
    char p[200];
    snprintf(p, sizeof(p), "%s/%s", g_state, name);
    const int fd = open(p, O_RDWR | O_CREAT, 0600);
    char b[2] = "";
    if (!what) {
        CHECK(pread(fd, b, 1, at) == 1);
        b[0] = b[0] == 'x' ? 'y' : 'x';
        what = b;
    }
    CHECK(fd >= 0 && pwrite(fd, what, strlen(what), at) == (ssize_t)strlen(what) && close(fd) == 0);
}
static void drop_file(const char *name) { char p[200]; snprintf(p, sizeof(p), "%s/%s", g_state, name); CHECK(unlink(p) == 0); }

/* what keeps it from starting, each with its exit status and its reason */
static void refused(void) {
    X->uid = 0;
    start(0);
    CHECK(ended(0) == 1 && strstr(D.said, "does not run as root"));
    X->uid = 7001;
    start(NO_FD);
    CHECK(ended(0) == 1 && strstr(D.said, "a descriptor is missing"));
    X->selftest = CTL_ERR_NO_PQ;
    start(0);
    CHECK(ended(0) == CTL_EXIT_SELFTEST && begins(D.said, "<2>[CTRL] (ctrl.selftest) OpenSSL") && strstr(D.said, "3.5 or later is needed"));
    X->selftest = CTL_ERR;
    start(0);
    CHECK(ended(0) == CTL_EXIT_SELFTEST && strstr(D.said, "self-test of the algorithms failed (a part"));
    X->selftest = 0;
    CHECK(chmod(g_state, 0755) == 0);
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "(ctrl.state) the state directory") && chmod(g_state, 0700) == 0);
    X->rename_fails = 1;
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "cannot write server.key"));
    X->sync_fails = 2;
    start(0);
    CHECK(ended(0) == CTL_EXIT_TORN && begins(D.said, "<2>[CTRL] (ctrl.state) server.key was replaced"));
    /* the key is there now; one that is damaged is not replaced */
    spoil("server.key", 20, NULL);
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "server.key in ") && strstr(D.said, "is damaged"));
    /* ... and one that cannot be read says why */
    char k[200];
    snprintf(k, sizeof(k), "%s/server.key", g_state);
    CHECK(chmod(k, 0) == 0);
    if (geteuid() != 0) {
        start(0);
        CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "server.key in ") && strstr(D.said, "cannot be read (Permission denied; it has to be a file of the user"));
    }
    drop_file("server.key");
    spoil("peers", 0, "x");
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "has peers but no server.key"));
    drop_file("peers");
    start(NO_SET);
    CHECK(said("a new key of this server was made"));
    CHECK(write(D.set, "this is not a set", 17) == 17 && ended(0) == 1 && strstr(D.said, "a configuration set of the manager is not valid"));
    spoil("peers", 0, "KCPR nothing");
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "peers in ") && strstr(D.said, "is of format version 32, and this karidns-ctrl knows version 1 only, and is not used in part"));
    spoil("peers", 0, "KCPR\1nothing");
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "peers in ") && strstr(D.said, "is damaged, and is not used in part"));
    CHECK(!strstr(D.said, "no peers"));
    drop_file("peers");
    /* (a list that is gone is not a new server) */
    start(NO_SET);
    CHECK(said("but no peers: no peer is known, and no revoked key") && ended(SIGKILL) == -SIGKILL);
    drop_file("replay");
    char p[200];
    snprintf(p, sizeof(p), "%s/replay", g_state);
    CHECK(mkdir(p, 0700) == 0);
    start(0);
    CHECK(ended(0) == CTL_EXIT_STATE && strstr(D.said, "replay in ") && rmdir(p) == 0);
    start(NO_SET);
    CHECK(ended(0) == 1 && strstr(D.said, "no configuration came from the manager"));
    start(NO_SET);
    close(D.set);
    D.set = -1;
    CHECK(ended(0) == CTL_EXIT_PARTNER);
    start(OTHER_PARENT);
    CHECK(ended(0) == CTL_EXIT_PARTNER);
}

static void life(void) {
    drop_file("server.key");
    start(0);
    wait_ready();
    CHECK(strstr(D.said, "a new key of this server was made") && !strstr(D.said, "but no peers"));
    CHECK(strstr(D.said, "0 peers") && strstr(D.said, "permissions-ceiling: read notify; allow-from: not set") && strstr(D.said, "bulk-rate-limit 100000000 bit/s, at most 20000 datagrams/s"));
    char key[200];
    snprintf(key, sizeof(key), "%s", strstr(adm("show"), "item=server-key value="));
    CHECK(strstr(key, "\nROW item=next-server-key value=-\n") && strcmp(adm("peers"), "OK 0 peers, 0 revoked keys\n") == 0);
    CHECK(shown("sessions") == 0 && shown("allow-from") == 0 && shown("enrollment-open") == 0);
    kill(D.pid, SIGHUP);
    kill(D.pid, SIGINT);                         /* for the manager, not for it */
    CHECK(shown("backend-link") == 0 && ended(SIGTERM) == 0);
    start(0);
    wait_ready();
    char again[200];
    snprintf(again, sizeof(again), "%s", strstr(adm("show"), "item=server-key value="));
    CHECK(strcmp(key, again) == 0 && !strstr(D.said, "but no peers") && ended(SIGTERM) == 0);      /* (the empty list was stored with the key) */
}

static void sessions(void) {
    start(0);
    wait_ready();
    make_peer("web1", "web1", 4);
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_BACKEND_DOWN);
    CHECK(one_status("web1", OK_S, CTL_OP_NOTIFY) == CTL_ST_BACKEND_DOWN && one_status("web1", OK_S, CTL_OP_RELOAD) == CTL_ST_DENIED);
    make_peer("web2", "web2", 6);                /* the other socket: the helper of this test ends the run when the record names the wrong one */
    CHECK(one_status("web2", OK_S, CTL_OP_HELLO) == CTL_ST_OK);
    const char *const p = adm("peers");
    CHECK(strstr(p, "ROW name=web1 rights=read,notify key=") && strstr(p, "ROW name=web2 ") && strstr(p, " new-key=- last=20") && strstr(p, " out-until=- ") && strstr(p, " server-key=current\n") && strstr(p, "OK 2 peers, 0 revoked keys\n"));
    const unsigned long long dropped = shown("tx-queue-full");
    CHECK(shown("handshakes") >= 6 && shown("tx-datagrams-handshake") >= 36 && shown("tx-datagrams-session") > 0 && (dropped == 0 || !pipes_are_large()));
    /* everything is still there after a restart, and a handshake that is answered was written before */
    CHECK(ended(SIGTERM) == 0);
    start(0);
    wait_ready();
    CHECK(strstr(D.said, "2 peers") && one_status("web1", OK_S, CTL_OP_HELLO) == CTL_ST_OK);
    const unsigned long long w = shown("state-writes");
    CHECK(w == 1);
    /* the record cannot be written: no answer, and it is said */
    X->pwrite_fails = 100;
    CHECK(one_status("web1", 2, CTL_OP_HELLO) == -1 && said("<3>[CTRL] (ctrl.state) the replay file cannot be written") && shown("drop-storage") >= 1 && shown("replay-write-errors") >= 1);
    X->pwrite_fails = 0;
    /* what a reload brings: allow-from without this host, then with it; the ceiling.  A session that is open does not go on */
    client_t c;
    char dir[200];
    uint8_t *body = NULL;
    size_t blen;
    snprintf(dir, sizeof(dir), "%s/web1", g_top);
    usleep(1000000);
    CHECK(cl_open(&c, dir, OK_S) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK);
    c.p.addr.port = D.port4;
    CHECK(cl_connect(&c) == CL_OK && cl_session(&c) == CL_OK && cl_request(&c, CTL_OP_HELLO, NULL, 0, &body, &blen, NULL) == CTL_ST_OK && shown("sessions") >= 1);
    free(body);
    give_set(CTL_R_NOTIFY, true, 10, 200000000);
    CHECK(said("permissions-ceiling: notify; allow-from: addresses and prefixes: 1; bulk-rate-limit 200000000"));
    CHECK(said("ended: the address or a right is not allowed any more") && shown("sessions") == 0);
    const unsigned long long quiet = shown("tx-datagrams-session");
    c.end = cl_now().mono + 1500 * CTL_MSEC;
    CHECK(cl_request(&c, CTL_OP_HELLO, NULL, 0, &body, &blen, NULL) == -1 && shown("tx-datagrams-session") == quiet && shown("drop-data") >= 1);
    free(body);
    cl_free(&c);
    const unsigned long long before = shown("tx-datagrams-handshake");
    CHECK(one_status("web1", 2, CTL_OP_HELLO) == -1 && shown("drop-address") >= 6 && shown("tx-datagrams-handshake") == before);
    give_set(CTL_R_NOTIFY, true, 127, 200000000);
    CHECK(said("allow-from: addresses and prefixes: 1; bulk-rate-limit 200000000"));
    usleep(1000000);                             /* one handshake a second */
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_DENIED);
    give_set(0, false, 0, 200000000);
    CHECK(said("permissions-ceiling: none"));
    CHECK(ended(SIGTERM) == 0);
}

/* A type of object: the peer, its rights and what became of it get to the type; without one everything is refused */
static void objects(void) {
    start(0);
    wait_ready();
    CHECK(fetch("web1", 7, 7) == CTL_ST_NOT_FOUND);
    CHECK(ended(SIGTERM) == 0);
    start(WITH_BULK);
    wait_ready();
    uint8_t want[sizeof(g_object)];
    CHECK(b_read(NULL, 0, want, sizeof(want)) == CTL_OK);
    CHECK(fetch("web1", 7, 7) == CTL_ST_OK && memcmp(g_object, want, sizeof(want)) == 0 && said("<5>[CTRL] object: 1 "));
    CHECK(fetch("web1", 7, 8) == CTL_ST_NOT_FOUND && fetch("web1", 8, 7) == CTL_ST_NOT_FOUND);
    give_set(CTL_R_READ, false, 0, 100000000);
    CHECK(said("permissions-ceiling: read; ") && fetch("web1", 7, 7) == CTL_ST_DENIED);
    CHECK(ended(SIGTERM) == 0);
}

/* The operations of the feeds: the right, within the ceiling; this process answers them and the Backend hears nothing of it.  What they do is in tests/test_ctrl_repl.c */
static void feed_operations(void) {
    static const uint16_t OP[] = { CTL_OP_REPL_HEAD, CTL_OP_REPL_CHANGES, CTL_OP_REPL_PLAN, CTL_OP_REPL_BUCKETS, CTL_OP_REPL_EXPIRE };
    start(0);
    wait_ready();
    give_set(CTL_R_ALL, false, 0, 100000000);
    CHECK(said("permissions-ceiling: read reload reload-zone reconfig notify retransfer rollback bulk-get; "));
    g_allow = "read,bulk-get";
    make_peer("feed1", "feed1", 4);
    g_allow = "read,notify";
    make_peer("feed2", "feed2", 4);
    backend(CTL_R_ALL);
    X->be_asked = 0;
    CHECK(strcmp(adm("feeds"), "OK end\n") == 0);
    for (int i = 0; i < 5; i++) CHECK(one_status("feed1", OK_S, OP[i]) == CTL_ST_BAD_REQUEST && one_status("feed2", OK_S, OP[i]) == CTL_ST_DENIED);      /* (no feed is named) */
    CHECK(one_status("feed1", OK_S, 0x0406) == CTL_ST_UNKNOWN_OP && X->be_asked == 0);
    give_set(CTL_R_ALL & ~CTL_R_BULK_GET, false, 0, 100000000);
    CHECK(said("retransfer rollback; ") && one_status("feed1", OK_S, CTL_OP_REPL_HEAD) == CTL_ST_DENIED);
    CHECK(ended(SIGTERM) == 0);
}

/* The Backend is there: what a peer asks goes to it and comes back; what it does wrong ends this process, and nobody waits for an answer that does not come */
/* the next frame of karidns-ctrl on the pipe for the zones of others; its type, 0: none comes */
static ctl_kca_t F;
static int kca_next(bool first) {
    static uint8_t b[CTL_KCA_MAX];
    static size_t have, used;
    struct pollfd p = { .fd = D.got, .events = POLLIN };
    if (first) have = used = 0;
    memmove(b, b + used, have - used);
    have -= used;
    for (;;) {
        const int n = ctl_kca_next(b, have, CTL_KCA_DAEMON, first, &F);
        CHECK(n >= 0);
        used = (size_t)n;
        if (n) return F.type;
        if (poll(&p, 1, 5000) != 1) return 0;
        const ssize_t k = read(D.got, b + have, sizeof(b) - have);
        if (k <= 0) return 0;
        have += (size_t)k;
    }
}
static void kca_say(const uint8_t *b, size_t n) { CHECK(write(D.need, b, n) == (ssize_t)n); }
/* the manager hands over a socket to this port of loopback */
static ctl_addr_t up_give(uint16_t port) {
    ctl_upmsg_t m = { .to = { .family = 4, .port = port, .addr = { 127, 0, 0, 1 } } };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    uint8_t b[CTL_UPMSG_LEN];
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
    struct iovec v = { b, sizeof(b) };
    struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof(c) };
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof(a)) == 0);
    memset(&c, 0, sizeof(c));
    c.h.cmsg_len = CMSG_LEN(sizeof(int));
    c.h.cmsg_level = SOL_SOCKET;
    c.h.cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(&c.h), &fd, sizeof(fd));
    ctl_upmsg_put(b, &m);
    CHECK(sendmsg(D.ups, &h, 0) == (ssize_t)sizeof(b) && close(fd) == 0);
    return m.to;
}

/* the zones that this server takes from others (ctrl_sub.c has its own test): the pipes, the socket that the manager hands over, and what ends this process */
static void zones_of_others(void) {
    uint8_t b[CTL_KCA_SUB_MAX], d[CTL_DGRAM_MAX + 1];
    uint16_t port;
    const int there = udp(AF_INET, &port);
    struct pollfd p = { .fd = there, .events = POLLIN };
    start(0);
    wait_ready();
    CHECK(kca_next(true) == CTL_KCA_HELLO && F.version == CTL_KCA_VERSION);
    kca_say(b, ctl_kca_put_hello(b));
    ctl_kca_up_t up = { .name = "other", .addr = up_give(port) };
    kca_say(b, ctl_kca_put_sub(b, 1, "all", &up, 1));
    kca_say(b, ctl_kca_put_subs(b, 1));
    kca_say(b, ctl_kca_put_state(b, 1, NULL, CTL_AGE_NONE));
    usleep(300000);
    X->mono += 20 * CTL_SEC;
    CHECK(kca_next(false) == CTL_KCA_LINK && F.sub == 1 && F.state == 0 && memmem(F.data, F.len, "client.key", 10));
    /* a key and a profile, while it runs: a handshake goes out over the socket, and what comes back is read */
    st_key_t k = { .have_next = false };
    uint8_t f[ST_KEY_LEN];
    ctl_sigkey_t own, server;
    profile_t q = { .name = "other", .addr = up.addr, .approved = true };
    cj_out_t o;
    t_fill(k.seed, sizeof(k.seed));
    t_fill(k.next, sizeof(k.next));
    CHECK(ctl_sig_from_seed(C, k.seed, &own) == CTL_OK && ctl_sig_from_seed(C, k.next, &server) == CTL_OK && st_key_put(C, f, ST_CLIENT_KEY, k.seed, NULL) == CTL_OK);
    memcpy(q.pk, server.pk, sizeof(q.pk));
    memcpy(q.key_fpr, own.h, sizeof(q.key_fpr));
    cj_out_init(&o, PROFILE_MAX);
    profile_put(&q, &o);
    const int dir = open(g_state, O_RDONLY | O_DIRECTORY), servers = openat(dir, "servers", O_RDONLY | O_DIRECTORY);
    CHECK(servers >= 0 && st_write(servers, "other", o.p, o.len) == CTL_OK && st_write(dir, "client.key", f, sizeof(f)) == CTL_OK);
    X->mono += 60 * CTL_SEC;
    X->wall += 60 * CTL_SEC;
    CHECK(poll(&p, 1, OK_S * 1000) == 1);
    struct sockaddr_in from;
    socklen_t fl = sizeof(from);
    CHECK(recvfrom(there, d, sizeof(d), 0, (struct sockaddr *)&from, &fl) == CTL_DGRAM_MAX && d[0] == CTL_HS1);
    for (int i = 0; i < 100; i++) CHECK(sendto(there, d, 1 + (size_t)i * 12, 0, (struct sockaddr *)&from, sizeof(from)) > 0);
    usleep(200000);
    drop_file("client.key");
    drop_file("servers/other");
    cj_out_free(&o);
    close(dir);
    close(servers);
    /* the server breaks a rule: both processes begin again, and the reason is said */
    kca_say(b, ctl_kca_put_subs(b, 5));
    CHECK(said("(ctrl.link.broken) the server broke the rules of its connection to karidns-ctrl: a list of feeds that is not whole"));
    X->mono += 2 * CTL_SEC;
    CHECK(ended(0) == CTL_EXIT_BACKEND);
    /* the pipe has no room: it is written when there is some.  Its end ends this process too */
    start(FULL_PIPE);
    wait_ready();
    usleep(100000);
    for (char x[16];;) {
        struct pollfd p = { .fd = D.got, .events = POLLIN };
        CHECK(poll(&p, 1, OK_S * 1000) == 1 && read(D.got, x, sizeof(x)) == sizeof(x));
        if (x[0] == 'x') continue;
        CHECK(memcmp(x, "KCA1", 4) == 0 && x[4] == CTL_KCA_HELLO);
        break;
    }
    kca_say(b, ctl_kca_put_hello(b));
    close(D.need);
    D.need = -1;
    CHECK(said("the server has closed its connection to karidns-ctrl"));
    X->mono += 2 * CTL_SEC;
    CHECK(ended(0) == CTL_EXIT_BACKEND);
    /* a server that has closed it without a word takes no zones: remote control goes on */
    start(0);
    wait_ready();
    close(D.need);
    close(D.got);
    D.need = D.got = -1;
    usleep(100000);
    X->mono += 5 * CTL_SEC;
    CHECK(strstr(adm("show"), "ROW item=permissions-ceiling value=read,notify\n"));
    CHECK(ended(SIGTERM) == 0 && !strstr(D.said, "has closed its connection") && !strstr(D.said, "ctrl.link"));
    /* the manager */
    start(0);
    wait_ready();
    CHECK(send(D.ups, "x", 1, 0) == 1 && ended(0) == CTL_EXIT_PARTNER);
    close(there);
    X->mono = X->wall = 0;
}

static void server_process(void) {
    start(0);
    wait_ready();
    CHECK(shown("backend-link") == 0);
    backend(CTL_R_ALL);
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_OK && X->be_asked == 1 && strcmp(X->be_peer, "web1") == 0 && X->be_rights == (CTL_R_READ | CTL_R_NOTIFY));
    /* the counters of this process behind the values of the server; the longest STATUS of the server leaves 1,756 octets for them (test_ctrl_enc) */
    unsigned long long hs = 0;
    unsigned seen = 0;
    size_t at = 0;
    ctl_tlv_t t;
    while (ctl_tlv_next(g_answer, g_answer_len, &at, &t) == 1) {
        const uint8_t *name, *v;
        size_t nl, vl;
        if (t.tag != CTL_T_NAMED_U64) continue;
        ctl_tlv_named(&t, &name, &nl, &v, &vl);
        CHECK(nl > 5 && memcmp(name, "ctrl_", 5) == 0 && !memchr(name, '-', nl));
        if (nl == 15 && memcmp(name, "ctrl_handshakes", 15) == 0) hs = ctl_get64(v);
        seen++;
    }
    CHECK(hs == shown("handshakes") && hs > 0 && seen >= 16 + CTL_D_COUNT && g_answer_len > 900 && g_answer_len - 21 <= 4096 - CTL_ENV_LEN - 2300);
    CHECK(shown("backend-link") == 1 && one_status("web1", OK_S, CTL_OP_NOTIFY) == CTL_ST_NOT_FOUND && one_status("web1", OK_S, CTL_OP_RELOAD) == CTL_ST_DENIED && X->be_asked == 2);
    /* answers that no request waits for are dropped, and said once a minute */
    X->be = BE_FALSE_FIRST;
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_OK && said("<4>[CTRL] 3 answers of the server that no request waits for: dropped"));
    usleep(1100000);
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_OK);
    take_log();
    CHECK(!strstr(strstr(D.said, "that no request waits for") + 1, "that no request waits for"));
    X->mono += 60 * CTL_SEC;
    X->wall += 60 * CTL_SEC;
    CHECK(shown("backend-link") == 1);
    usleep(1300000);
    take_log();
    CHECK(strstr(strstr(D.said, "that no request waits for") + 1, "3 answers of the server that no request waits for"));
    X->be = BE_OK;
    CHECK(ended(SIGTERM) == 0);
    X->mono = X->wall = 0;
    /* its ceiling counts beside the one that the manager has read */
    start(0);
    wait_ready();
    client_t c;
    char dir[200];
    uint8_t *body = NULL;
    size_t blen;
    snprintf(dir, sizeof(dir), "%s/web1", g_top);
    CHECK(cl_open(&c, dir, OK_S) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK);
    c.p.addr.port = D.port4;
    CHECK(cl_connect(&c) == CL_OK && cl_session(&c) == CL_OK && cl_request(&c, CTL_OP_HELLO, NULL, 0, &body, &blen, NULL) == CTL_ST_OK);
    free(body);
    const unsigned long long held = shown("sessions");                    /* 2: the first handshake was answered after more than 3 s, and the client had begun another one */
    char ends[100];
    snprintf(ends, sizeof(ends), "%llu open session%s ended: the address or a right is not allowed any more", held, held == 1 ? "" : "s");
    CHECK(strstr(adm("show"), "ROW item=permissions-ceiling value=read,notify\n"));
    backend(CTL_R_NOTIFY | CTL_R_RELOAD);
    CHECK(held >= 1 && said(ends) && strstr(adm("show"), "ROW item=permissions-ceiling value=notify\n"));
    cl_free(&c);
    X->be_asked = 0;
    usleep(1100000);
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_DENIED && one_status("web1", OK_S, CTL_OP_NOTIFY) == CTL_ST_NOT_FOUND && X->be_asked == 1);
    CHECK(ended(SIGTERM) == 0);
    /* the end of the connection, and nonsense: the peer that waits is told, then both processes are started again */
    for (int i = 0; i < 4; i++) {
        start(0);
        wait_ready();
        X->be = i < 2 ? BE_CLOSE : BE_GARBAGE;
        backend(CTL_R_ALL);
        while (shown("backend-link") == 0) usleep(10000);
        CHECK(one_status("web1", 5, i % 2 ? CTL_OP_NOTIFY : CTL_OP_STATUS) == (i % 2 ? CTL_ST_TIMEOUT : CTL_ST_BACKEND_DOWN));
        CHECK(shown("backend-link") == 0);       /* it is there for another second: an answer that was lost is repeated */
        CHECK(ended(0) == CTL_EXIT_BACKEND && strstr(D.said, i < 2 ? "<5>[CTRL] the server has closed its connection to karidns-ctrl" : "<3>[CTRL] (ctrl.link.broken) the server broke the rules of its connection to karidns-ctrl: what it sent is no answer."));
        usleep(700000);
    }
    /* it closes the end on which it is asked: seen when there is something to write */
    start(0);
    wait_ready();
    uint8_t h[CTL_KCW_HELLO_LEN];
    CHECK(write(D.answer, h, ctl_kcw_put_hello(h, CTL_R_ALL)) == CTL_KCW_HELLO_LEN);
    while (shown("backend-link") == 0) usleep(10000);
    close(D.ask);
    D.ask = -1;
    CHECK(one_status("web1", OK_S, CTL_OP_STATUS) == CTL_ST_BACKEND_DOWN && ended(0) == CTL_EXIT_BACKEND);
    X->be = BE_OK;
}

static void enrollment(void) {
    char code[100], cmd[6000], fpr[40];
    client_t c;
    start(0);
    wait_ready();
    ADM("enroll name=web1 allow=read", "ERROR refused a peer has this name already");
    ADM("enroll name=a%20b allow=read", "ERROR refused a name is 1 to 63");
    ADM("enroll name=w allow=read minutes=11", "ERROR bad-request");
    ADM("enroll name=w allow=everything", "ERROR bad-request");
    ADM("enroll name=w allow=", "ERROR bad-request");
    ADM("enroll name=w allow=read fpr=12", "ERROR bad-request");
    ADM("enroll name=w allow=read auto=1", "ERROR bad-request");
    ADM("approve name=w fpr=00112233445566778899aabbccddeeff", "ERROR not-found");
    ADM("approve name=w fpr=xx", "ERROR bad-request");
    ADM("approve name=w", "ERROR bad-request");
    ADM("cancel", "ERROR not-found");
    /* a right that the ceiling of this server takes away again (it is read,notify here) */
    int o = adm_open();
    CHECK(write(o, "KCA1 enroll name=web9 allow=read,reload\n", 40) == 40 && begins(adm_line(o), "NOTE permissions-ceiling of this server does not allow: reload.") && begins(adm_line(o), "CODE "));
    close(o);
    ADM("cancel", "OK");
    /* rejected by the one who asked */
    int a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web3 allow=read,reload-zone\n", 45) == 45 && begins(adm_line(a), "NOTE "));
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    ADM("enroll name=other allow=read", "ERROR busy an enrollment window is open already, for the peer web3");
    CHECK(shown("enrollment-open") == 1 && shown("enrollment-waits") == 0);
    pid_t p = enroll("web3", "ns1", code, 4);
    CHECK(begins(adm_line(a), "PENDING name=web3 fpr=") && shown("enrollment-waits") == 1);
    CHECK(write(a, "REJECT\n", 7) == 7 && begins(adm_line(a), "ERROR rejected rejected or cancelled") && waited(p) == 1);
    close(a);
    /* another connection decides; a wrong fingerprint changes nothing */
    a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web3 allow=read minutes=5\n", 43) == 43);
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    p = enroll("web3", "ns1", code, 4);
    CHECK(sscanf(adm_line(a), "PENDING name=web3 fpr=%32s", fpr) == 1);
    ADM("approve name=web3 fpr=00112233445566778899aabbccddeeff", "ERROR not-found");
    X->rename_fails = 1;
    snprintf(cmd, sizeof(cmd), "approve name=web3 fpr=%s", fpr);
    ADM(cmd, "ERROR storage the peer could not be stored; the window is still open");
    ADM(cmd, "OK approved");
    CHECK(strcmp(adm_line(a), "OK enrolled and approved") == 0 && waited(p) == 0);
    close(a);
    /* the terminal of root is lost; the window stays, and root closes it.  The next one does not hear of the one before */
    a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web4 allow=read\n", 33) == 33 && begins(adm_line(a), "CODE "));
    close(a);
    usleep(50000);
    CHECK(shown("enrollment-open") == 1);
    ADM("cancel", "OK the enrollment window is closed");
    /* the window ends by itself */
    a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web4 allow=read minutes=1\n", 43) == 43 && begins(adm_line(a), "CODE "));
    X->mono += 61000000;
    X->wall += 61000000;
    CHECK(strcmp(adm_line(a), "ERROR rejected the window has ended") == 0);
    close(a);
    /* an answer that is none, and one that nobody has asked for */
    a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web4 allow=read\n", 33) == 33);
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    CHECK(write(a, "REJECT\n", 7) == 7 && begins(adm_line(a), "ERROR bad-request nothing was asked"));
    close(a);
    ADM("cancel", "OK");
    /* with a fingerprint or a key that was announced nobody is asked */
    client_open(&c, "web4", 4);
    char h[2 * CTL_PK_LEN + 1];
    hex(c.own[0].h, 16, h);
    a = adm_open();
    int n = snprintf(cmd, sizeof(cmd), "KCA1 enroll name=web4 allow=read fpr=%s\n", h);
    CHECK(write(a, cmd, (size_t)n) == n);
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    p = enroll("web4", "ns1", code, 4);
    CHECK(strcmp(adm_line(a), "OK enrolled and approved") == 0 && waited(p) == 0);
    close(a);
    hex(c.own[0].pk, CTL_PK_LEN, h);
    cl_free(&c);
    a = adm_open();
    n = snprintf(cmd, sizeof(cmd), "KCA1 enroll name=web5 allow=read pubkey=%s\n", h);       /* the key of web4: not the one that comes */
    CHECK(write(a, cmd, (size_t)n) == n);
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    close(a);
    ADM("cancel", "OK");
    a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web5 allow=read fpr=00112233445566778899aabbccddeeff\n", 70) == 70);
    snprintf(code, sizeof(code), "%s", adm_line(a) + 5);
    p = enroll("web5", "ns1", code, 4);
    CHECK(begins(adm_line(a), "ERROR rejected the key is not the one that was announced") && said("<2>[CTRL] (ctrl.alert) enrollment: the key is not the one"));
    kill(p, SIGKILL);
    CHECK(waitpid(p, NULL, 0) == p);
    close(a);
    /* no code in the log */
    code[8] = '\0';
    take_log();
    CHECK(!strstr(D.said, code) && ended(SIGTERM) == 0);
}

static void revocation(void) {
    start(0);
    wait_ready();
    ADM("revoke", "ERROR bad-request");
    ADM("revoke name=nobody", "ERROR not-found");
    ADM("revoke name=web4", "OK revoked: nothing is sent to this peer any more");
    CHECK(one_status("web4", 2, CTL_OP_HELLO) == -1 && shown("drop-locator") >= 6);
    ADM("peers", "ROW name=web1");
    CHECK(strstr(adm("peers"), "OK 3 peers, 1 revoked key\n"));
    /* what could not be stored is said, and the peer is gone all the same */
    X->rename_fails = 1;
    ADM("revoke name=web3", "ERROR storage the peer is out, but that could not be stored");
    CHECK(shown("removals-not-stored") == 1);
    CHECK(said("<2>[CTRL] (ctrl.alert) peer web3 revoked in memory only") && !strstr(adm("peers"), "web3"));
    CHECK(ended(SIGTERM) == 0);
    start(0);
    wait_ready();
    CHECK(strstr(adm("peers"), "web3"));         /* as it said */
    /* the same command again, before a restart, stores it.  web3 comes back with a new enrollment, for what follows */
    X->rename_fails = 2;
    ADM("revoke name=web3", "ERROR storage");
    ADM("revoke name=web3", "ERROR storage");
    ADM("revoke name=web3", "OK revoked");
    CHECK(said("the revocation or removal that could not be stored before is stored now") && shown("removals-not-stored") == 0);
    ADM("revoke name=web3", "ERROR not-found");
    CHECK(ended(SIGTERM) == 0);
    start(0);
    wait_ready();
    CHECK(!strstr(adm("peers"), "web3"));
    /* its key is on the list: the right code does not help, the client hears nothing, and root is told */
    char code[100];
    int e = adm_open();
    CHECK(write(e, "KCA1 enroll name=web3 allow=read\n", 33) == 33);
    snprintf(code, sizeof(code), "%s", adm_line(e) + 5);
    char gone[200];
    snprintf(gone, sizeof(gone), "%s/web3/servers/ns1", g_top);
    CHECK(unlink(gone) == 0);
    const unsigned long long quiet = shown("tx-datagrams-handshake");
    const pid_t d = enroll("web3", "ns1", code, 4);
    CHECK(begins(adm_line(e), "NOTE a client has used the code, but its key was revoked") && said("a client has the right code, but its key was revoked") && shown("tx-datagrams-handshake") == quiet);
    kill(d, SIGKILL);
    CHECK(waitpid(d, NULL, 0) == d);
    close(e);
    ADM("cancel", "OK");
    make_peer("web3y", "web3", 4);
    /* the directory cannot be made durable: neither yes nor no, and the end */
    X->sync_fails = 2;
    ADM("revoke name=web3", "");
    CHECK(ended(0) == CTL_EXIT_TORN && strstr(D.said, "(ctrl.state) peers was replaced"));
    /* the helper does not answer: both are started again, which empties the queue */
    start(0);
    wait_ready();
    CHECK(!strstr(adm("peers"), "web3"));
    X->no_answer = true;
    int a = adm_open();
    CHECK(write(a, "KCA1 revoke name=web2\n", 22) == 22);
    usleep(100000);
    ADM("revoke name=web1", "ERROR busy another peer is being revoked or removed");
    CHECK(strcmp(adm_line(a), "") == 0 && ended(0) == CTL_EXIT_PARTNER && strstr(D.said, "did not empty its queue"));
    X->no_answer = false;
    close(a);
}

static void rotation(void) {
    start(0);
    wait_ready();
    make_peer("web2b", "web2", 4);
    ADM("rotate", "ERROR bad-request");
    ADM("rotate server-key=1 finish=1 drop-pending=1", "ERROR bad-request");
    ADM("rotate server-key=1 force=1", "ERROR bad-request");
    ADM("rotate server-key=1 finish=1", "ERROR not-found");
    X->rename_fails = 1;
    ADM("rotate server-key=1", "ERROR storage");
    ADM("rotate server-key=1", "OK a new server key was made, fingerprint ");
    ADM("rotate server-key=1", "ERROR refused there is a new server key already");
    CHECK(strstr(adm("peers"), "server-key=unconfirmed") && strstr(adm("show"), "ROW item=next-key-unconfirmed value=web1\n"));
    ADM("rotate server-key=1 finish=1", "ERROR refused 2 peers have not confirmed the new key: web1, web2");
    char state[200], in[100] = "";
    snprintf(state, sizeof(state), "%s/web1", g_top);
    (void)in;
    client_t c;                                  /* web1 confirms it with its next connection */
    CHECK(cl_open(&c, state, OK_S) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK);
    c.p.addr.port = D.port4;
    CHECK(cl_connect(&c) == CL_OK && cl_session(&c) == CL_OK && cl_hello(&c) == CL_OK && !c.p.have_next);
    cl_free(&c);
    CHECK(strstr(adm("peers"), "server-key=confirmed"));
    int a = adm_open();
    CHECK(write(a, "KCA1 enroll name=web6 allow=read\n", 33) == 33 && begins(adm_line(a), "CODE "));
    ADM("rotate server-key=1 finish=1 force=1", "ERROR busy an enrollment window is open");
    ADM("cancel", "OK");
    close(a);
    X->rename_fails = 1;
    ADM("rotate server-key=1 finish=1 force=1", "ERROR storage");
    ADM("rotate server-key=1 finish=1 force=1", "OK the old server key was deleted; to be enrolled again: web2");
    usleep(1000000);
    CHECK(one_status("web1", OK_S, CTL_OP_HELLO) == CTL_ST_OK && one_status("web2b", 2, CTL_OP_HELLO) == -1);
    /* the clock */
    ADM("reset-clock name=web1", "ERROR bad-request");      /* (that is a command of the client only) */
    CHECK(strstr(adm("peers"), " out-until=- "));
    CHECK(ended(SIGTERM) == 0);
    /* a damaged record: refused for 250 s */
    char p[200];
    snprintf(p, sizeof(p), "%s/replay", g_state);
    CHECK(truncate(p, 100) == 0);
    start(0);
    wait_ready();
    CHECK(strstr(D.said, "<4>[CTRL] peer web1: its replay record is damaged") && strstr(adm("show"), "ROW item=recovery value=web1,2"));
    CHECK(strstr(adm("peers"), "ROW name=web1 ") && strstr(adm("peers"), " last=unknown out-until=20"));      /* (the record is ahead of the clock now, and no handshake was) */
    X->wall -= 3600000000;                       /* the clock was an hour ahead when that began: out for longer than the 250 s */
    X->mono += 260000000;
    X->wall += 260000000;
    CHECK(!strstr(adm("show"), "item=recovery") && strstr(adm("peers"), " last=unknown out-until=20"));
    CHECK(one_status("web1", 2, CTL_OP_HELLO) == -1);
    /* removed: gone at once and after a restart; the key is not on the list, and what could not be stored is said */
    ADM("remove", "ERROR bad-request remove needs name=");
    ADM("remove name=nobody", "ERROR not-found");
    char listed[100];                            /* "OK 0 peers, N revoked keys" */
    unsigned np = 0, nk = 0;
    CHECK(sscanf(strstr(adm("peers"), "OK "), "OK %u peer%*[s,] %u", &np, &nk) == 2 && np > 0);
    snprintf(listed, sizeof(listed), "OK %u peer%s, %u revoked key%s\n", np - 1, np == 2 ? "" : "s", nk, nk == 1 ? "" : "s");
    X->rename_fails = 1;
    ADM("remove name=web1", "ERROR storage the peer is out, but that could not be stored");
    CHECK(shown("removals-not-stored") == 1 && said("<2>[CTRL] (ctrl.alert) peer web1 removed in memory only") && !strstr(adm("peers"), "web1"));
    ADM("remove name=web1", "OK removed: nothing is sent to this peer any more.  Its key was not revoked");
    ADM("remove name=web1", "ERROR not-found");
    CHECK(!strstr(adm("peers"), "web1") && strcmp(strstr(adm("peers"), "OK "), listed) == 0 && ended(SIGTERM) == 0);
    X->mono = X->wall = 0;
    start(0);
    wait_ready();
    CHECK(!strstr(adm("peers"), "web1") && strcmp(strstr(adm("peers"), "OK "), listed) == 0);
    char gone[200];
    snprintf(gone, sizeof(gone), "%s/web1/servers/ns1", g_top);
    CHECK(unlink(gone) == 0);
    make_peer("web1", "web1", 6);                /* the same key, with a new code */
    CHECK(one_status("web1", OK_S, CTL_OP_HELLO) == CTL_ST_OK && ended(SIGTERM) == 0);
    X->mono = X->wall = 0;
}

/* what the helper could do to the shared sockets, and its pipes */
static void partners(void) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_port = htons(9), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    const struct sockaddr none = { .sa_family = AF_UNSPEC };
    for (int i = 0; i < 3; i++) {
        start(0);
        wait_ready();
        if (i == 2) CHECK(connect(D.udp6, (struct sockaddr *)&to6, sizeof(to6)) == 0);
        else CHECK(connect(D.udp4, (struct sockaddr *)&to, sizeof(to)) == 0);
        if (i == 1) (void)connect(D.udp4, &none, sizeof(none));
        CHECK(ended(0) == CTL_EXIT_SOCKET && strstr(D.said, i == 1 ? "it is not bound to its address" : "it was connected") && strstr(D.said, "<2>[CTRL] (ctrl.socket)"));
    }
    start(NO_HELPER);
    wait_ready();
    CHECK(write(D.flushed, "F", 1) == 1 && ended(0) == 1 && strstr(D.said, "answered what it was not asked"));
    start(NO_HELPER);
    wait_ready();
    close(D.flushed);
    D.flushed = -1;
    CHECK(ended(0) == CTL_EXIT_PARTNER);
    start(0);
    wait_ready();
    close(D.set);
    D.set = -1;
    CHECK(ended(0) == CTL_EXIT_PARTNER);
    /* EPIPE when it writes, with the flush pipe still open */
    start(NO_HELPER);
    wait_ready();
    close(D.rec);
    D.rec = -1;
    int a = adm_open();
    CHECK(write(a, "KCA1 revoke name=web1\n", 22) == 22 && ended(0) == CTL_EXIT_PARTNER);
    close(a);
    /* a manager that is killed is seen although all pipes are open */
}

/* a queue without room loses datagrams and never mixes two records */
static void full_queue(void) {
    start(0);
    wait_ready();
    make_peer("web1c", "web1", 4);
    X->deaf = true;
    client_t c;
    char p[200];
    snprintf(p, sizeof(p), "%s/web1c", g_top);
    const int keep = dup(2);
    CHECK(freopen("/dev/null", "w", stderr) != NULL);
    for (int i = 0; i < 12; i++) {               /* 6 datagrams of an answer each: more than a pipe takes */
        CHECK(cl_open(&c, p, 1) == CL_OK && cl_key_load(&c, false) == CL_OK && cl_profile_disk(&c, "ns1") == CL_OK && cl_connect(&c) == CL_OK);
        CHECK(cl_session(&c) == CL_NO_ANSWER);
        cl_free(&c);
        if (i > 3 && shown("tx-queue-full") > 0) break;
    }
    fflush(stderr);
    dup2(keep, 2);
    close(keep);
    CHECK(shown("tx-queue-full") > 0);
    X->deaf = false;                             /* the helper of this test ends when a record is not valid */
    CHECK(one_status("web1c", OK_S, CTL_OP_HELLO) == CTL_ST_OK);
    ADM("revoke name=web1", "OK");
    CHECK(waitpid(D.helper, NULL, WNOHANG) == 0 && ended(SIGTERM) == 0);
}

/* More useless datagrams than the governor lets through, until it has paused once more: a busy host sends less than 20,000/s now and then, and that is no flood */
static void flood(int fd, const uint8_t *junk) {
    const unsigned long long was = shown("governor-pauses");
    for (int k = 0; k < 50 && shown("governor-pauses") == was; k++) for (int i = 0; i < 60000; i++) {
#ifdef TEST_SLOW_SENDER                          /* the first rounds as on a host without time */
        if (k < 3 && i % 100 == 0) usleep(10000);
#endif
        (void)send(fd, junk, 40, 0);
    }
    CHECK(shown("governor-pauses") > was);
}
static void silence_and_governor(void) {
    start(0);
    wait_ready();
    make_peer("web7", "web7", 4);
    const unsigned long long sent = shown("tx-datagrams-handshake") + shown("tx-datagrams-session");
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(D.port4), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    static uint8_t junk[2000];
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&to, sizeof(to)) == 0);
    t_fill(junk, sizeof(junk));
    for (size_t n = 0; n <= 1500; n += 25) (void)send(fd, junk, n, 0);
    flood(fd, junk);                             /* the reading pauses for 20 ms at a time */
    CHECK(one_status("web7", OK_S, CTL_OP_HELLO) == CTL_ST_OK);
    /* said at once and once; a minute later what came since, and then nothing more */
    CHECK(said("<4>[CTRL] (ctrl.flood) more than 20,000 datagrams a second come that are of no use") && shown("governor-pauses") > 0);
    const char *const first = strstr(D.said, "(ctrl.flood)");
    CHECK(!strstr(first + 1, "(ctrl.flood)"));
    flood(fd, junk);
    CHECK(one_status("web7", OK_S, CTL_OP_HELLO) == CTL_ST_OK);
    take_log();
    CHECK(!strstr(strstr(D.said, "(ctrl.flood)") + 1, "(ctrl.flood)"));
    for (int m = 0; m < 2; m++) {
        X->mono += 60 * CTL_SEC;
        X->wall += 60 * CTL_SEC;
        if (m == 0) CHECK(said("(ctrl.flood) in the last "));
        else usleep(1500000);
        take_log();
        const char *const second = strstr(D.said, "(ctrl.flood) in the last ");
        unsigned long long secs = 0, times = 0, got = 0, dropped = 0;
        CHECK(second && !strstr(second + 1, "(ctrl.flood)"));
        CHECK(sscanf(second, "(ctrl.flood) in the last %llu s the reading paused %llu times; %llu datagrams were read, and %llu of them dropped", &secs, &times, &got, &dropped) == 4);
        CHECK(secs >= 60 && secs < 300 && times > 0 && got >= dropped && dropped > 1000);
    }
    CHECK(shown("drop-format") > 1000 && recv(fd, junk, sizeof(junk), MSG_DONTWAIT) == -1 && errno == EAGAIN);
    CHECK(shown("tx-datagrams-handshake") + shown("tx-datagrams-session") < sent + 30 && shown("state-writes") < 20);
    close(fd);
    CHECK(ended(SIGTERM) == 0);
    X->mono = X->wall = 0;
}

static void admin_protocol(void) {
    static char big[9000];
    start(0);
    wait_ready();
    static const struct { const char *in; size_t n; const char *out; } T[] = {
        { "KCA2 peers\n", 11, "ERROR bad-request karictl and karidns-ctrl are of different versions" }, { "\n", 1, "ERROR bad-request karictl" }, { "KCA1 nothing\n", 13, "ERROR bad-request a command that is not known" },
        { "KCA1 peers all=1\n", 17, "ERROR bad-request" }, { "KCA1 peers all\n", 15, "ERROR bad-request" }, { "KCA1 revoke name=%\n", 19, "ERROR bad-request" }, { "KCA1 revoke name=%4\n", 20, "ERROR bad-request" },
        { "KCA1 revoke name=%00\n", 21, "ERROR bad-request" }, { "KCA1 peers\nKCA1 peers\n", 22, "ERROR bad-request one line" }, { "KCA1 pe\0rs\n", 11, "ERROR bad-request one line" },
        { "KCA1 revoke a=1 b=1 c=1 d=1 e=1 f=1 g=1 h=1 i=1\n", 48, "ERROR bad-request" }, { "KCA1 revoke name=w%65b9\n", 24, "ERROR not-found" },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        const int a = adm_open();
        CHECK(write(a, T[i].in, T[i].n) == (ssize_t)T[i].n && begins(adm_line(a), T[i].out));
        close(a);
    }
    memset(big, 'a', sizeof(big));
    int a = adm_open();
    (void)!write(a, big, sizeof(big));
    CHECK(begins(adm_line(a), "ERROR bad-request one line is expected"));
    close(a);
    /* in pieces */
    a = adm_open();
    for (const char *p = "KCA1 peers\n"; *p; p++) { CHECK(write(a, p, 1) == 1); usleep(2000); }
    CHECK(begins(adm_line(a), "ROW name="));
    close(a);
    /* nobody but root */
    X->peer = 1000;
    a = adm_open();
    CHECK(strcmp(adm_line(a), "") == 0 && said("a process of uid 1000 was turned away"));
    close(a);
    X->peer = 0;
    /* eight at a time; the ninth is closed, and those that say nothing are closed after 10 s */
    int c[9];
    for (int i = 0; i < 9; i++) c[i] = adm_open();
    CHECK(strcmp(adm_line(c[8]), "") == 0);
    X->mono += 11000000;
    X->wall += 11000000;
    for (int i = 0; i < 8; i++) CHECK(strcmp(adm_line(c[i]), "") == 0);
    for (int i = 0; i < 9; i++) close(c[i]);
    CHECK(shown("sessions") == 0 && ended(SIGTERM) == 0);
    X->mono = X->wall = 0;
}

/* an answer that does not fit into the socket at once goes on when there is room, and ends the connection when nobody reads it.  An operation that the DNS process has accepted is named */
static void long_answers(void) {
    static ctrl_serve_t s;
    int p[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, p) == 0);
    memset(&s, 0, sizeof(s));
    s.adm_enroll = -1;
    s.kq = kqueue();
    admin_conn_t *const k = &s.adm[3];
    k->fd = p[0];
    k->state = ADM_COMMAND;
    for (int i = 0; i < 4000; i++) say(k, "ROW item=x%d value=%d\n", i, i);
    finish(&s, k, "OK", "end");
    CHECK(k->state == ADM_CLOSING && k->writing && admin_deadline(&s) == k->until);
    size_t n = 0;
    char b[5000];
    struct kevent ev;
    EV_SET(&ev, p[0], EVFILT_WRITE, 0, 0, 0, NULL);
    for (int i = 0; i < 1000 && k->state != ADM_FREE; i++) {
        ssize_t got;
        while ((got = read(p[1], b, sizeof(b))) > 0) n += (size_t)got;
        admin_event(&s, &ev);
    }
    for (ssize_t got; (got = read(p[1], b, sizeof(b))) > 0;) n += (size_t)got;
    CHECK(k->state == ADM_FREE && k->fd == -1 && n > 80000);
    admin_event(&s, &ev);                        /* an event of a connection that is closed already */
    close(p[1]);
    /* not more than the limit */
    static char line[1900];
    memset(line, 'y', sizeof(line) - 1);
    for (int i = 0; i < 200; i++) say(k, "%s\n", line);
    CHECK(k->out_len <= ADMIN_OUT_MAX && k->out_len > ADMIN_OUT_MAX - 2000);
    free(k->out);
    close(s.kq);
    /* the code of an enrollment is wiped wherever it was, sent or not (6.8) */
    for (int way = 0; way < 3; way++) {
        char code[CTL_CODE_TEXT];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, p) == 0);
        memset(&s, 0, sizeof(s));
        s.adm_enroll = -1;
        s.kq = kqueue();
        k->fd = p[0];
        k->state = ADM_ENROLL;
        snprintf(code, sizeof(code), "%s", g_code);
        g_frees = 0;
        say_code(k, code);
        CHECK(ctl_is_zero((const uint8_t *)code, sizeof(code)) && k->out_len == 5 + sizeof(g_code));
        for (int i = 0; way == 1 && i < 200; i++) say(k, "ROW item=x%d value=%d\n", i, i);      /* (it moves) */
        if (way != 2) conn_write(&s, k);
        else conn_close(&s, k);                  /* never sent */
        CHECK(g_left == 0 && g_frees >= (way == 1 ? 3u : 1u) && !k->out);
        if (way != 2) CHECK(read(p[1], b, sizeof(b)) >= 5 + (ssize_t)sizeof(g_code) && memcmp(b, "CODE SEVENTEEN-OCTETS!\n", 5 + sizeof(g_code)) == 0);
        if (way != 2) conn_close(&s, k);
        close(p[1]);
        close(s.kq);
    }
    char out[40];
    CHECK(strcmp(esc("a b%\x1b\xff~", 7, out), "a%20b%25%1B%FF~") == 0);
    static ctl_resp_t r;                         /* peers_with(): a long list is cut */
    char list[600];
    for (int i = 0; i < 100; i++) {
        r.peer[i].used = true;
        r.peer[i].state[1] = CTL_KEY_PENDING;
        snprintf(r.peer[i].name, sizeof(r.peer[i].name), "peer-with-a-long-name-%d", i);
    }
    peers_with(&r, true, list);
    CHECK(strlen(list) > 490 && strlen(list) < 600 && strcmp(list + strlen(list) - 5, ", ...") == 0);
}

int main(void) {
    printf("Running tests of karidns-ctrl serve...\n");
    t_fake_pq = true;
    signal(SIGPIPE, SIG_IGN);
    X = mmap(NULL, sizeof(*X), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    CHECK(X != MAP_FAILED && ctl_crypto_new(&C) != CTL_ERR && mkdtemp(g_top));
    X->uid = 7001;
    snprintf(g_state, sizeof(g_state), "%s/state", g_top);
    snprintf(g_admin, sizeof(g_admin), "%s/adm", g_top);
    CHECK(mkdir(g_state, 0700) == 0);
    RUN(rests);
    RUN(arguments);
    RUN(refused);
    RUN(life);
    RUN(sessions);
    RUN(objects);
    RUN(server_process);
    RUN(enrollment);
    RUN(revocation);
    RUN(rotation);
    RUN(partners);
    RUN(full_queue);
    RUN(silence_and_governor);
    RUN(admin_protocol);
    RUN(long_answers);
    RUN(feed_operations);
    RUN(zones_of_others);
    char rm[100];
    snprintf(rm, sizeof(rm), "rm -rf %s", g_top);
    CHECK(system(rm) == 0);
    ctl_crypto_free(C);
    printf("[PASS] ctrl_serve\n");
    return 0;
}
