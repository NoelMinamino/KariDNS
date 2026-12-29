/*
 * test_ctrl_kcw.c - the connection between karidns-ctrl and the Backend (docs/kdctl1-spec.md 14.7): both ends, src/ctrld/ctrl_kcw.c and src/server/core/dns_ctrl_wire.c, over real pipes
 * and a real kqueue, against each other and against somebody who breaks the rules.  The test is the manager, and the calls of karidns-ctrl are entries of a ctl_rpc_t without sessions.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#include "ctl_test.h"
#include "ctl_kcw.h"
#include "dns_utils.h"

/* ---- the Backend's end, with a clock, a log and a memory of the test ---- */
static int64_t g_late;                           /* ms, added to the clock */
static int g_malloc_fails, g_rights_fail;        /* the n-th call from now */
static char g_log[60000];
static size_t g_nlog;
static int64_t f_mono(void) { return dns_mono_ms() + g_late; }
static void *f_malloc(size_t n) { return g_malloc_fails && --g_malloc_fails == 0 ? NULL : malloc(n); }
static int f_limit(int fd, const cap_rights_t *r) { if (g_rights_fail && --g_rights_fail == 0) { errno = EPERM; return -1; } return cap_rights_limit(fd, r); }
static void f_syslog(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void f_syslog(int prio, const char *fmt, ...) {
    va_list ap;
    g_nlog += (size_t)snprintf(g_log + g_nlog, sizeof(g_log) - g_nlog, "<%d>", prio);
    va_start(ap, fmt);
    g_nlog += (size_t)vsnprintf(g_log + g_nlog, sizeof(g_log) - g_nlog, fmt, ap);
    va_end(ap);
    g_nlog += (size_t)snprintf(g_log + g_nlog, sizeof(g_log) - g_nlog, "\n");
    CHECK(g_nlog < sizeof(g_log) - 2000);
}
#define dns_mono_ms f_mono
#define malloc f_malloc
#define cap_rights_limit f_limit
#define syslog f_syslog
#include "../src/server/core/dns_ctrl_wire.c"
#undef dns_mono_ms
#undef malloc
#undef cap_rights_limit
#undef syslog

/* ---- karidns-ctrl's end: what a call is told is written down ---- */
static uint16_t g_told[CTL_CALLS];
static unsigned g_ntold;
static size_t g_told_len[CTL_CALLS];
static uint32_t g_told_order[4096];
static void f_finish(ctl_rpc_t *r, ctl_call_t *call, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    const size_t i = (size_t)(call - r->call);
    g_told[i] = status;
    g_told_len[i] = len;
    g_told_order[g_ntold++ % 4096] = (uint32_t)i;
    ctl_rpc_finish(r, call, mono, status, tlv, len);
}
#define ctl_rpc_finish f_finish
#include "../src/ctrld/ctrl_kcw.c"
#undef ctl_rpc_finish

static ctrl_wire_t W;
static ctrl_kcw_t K;
static ctl_rpc_t R;
static int g_kq, g_hand[2] = { -1, -1 };
static const ctl_now_t NOW = { 100 * CTL_SEC, 100 * CTL_SEC };

/* the operation of the test: what it was asked, and what it does */
static struct {
    unsigned runs;
    uint16_t op;
    char peer[CTL_NAME_LEN];
    uint8_t tlv[CTL_KCW_REQ_MAX];
    size_t len;
    uint32_t later[64];
    uint16_t status;
    size_t answer;                               /* octets of the value of one TEXT; 0: nothing */
    bool wait;                                   /* answer later, when there is a place */
    uint32_t finish;                             /* this one, meanwhile */
    uint32_t ceiling;                            /* a new one, meanwhile; ~0: none */
    bool close;
} X;
static uint16_t op_run(void *arg, const ctrl_wire_req_t *q, ctrl_wire_answer_t *a) {
    static uint8_t v[CTL_KCW_RESP_MAX];
    CHECK(arg == &X && a->len == 0);
    X.op = q->op;
    snprintf(X.peer, sizeof(X.peer), "%s", q->peer);
    memcpy(X.tlv, q->tlv, q->len);
    X.len = q->len;
    X.later[X.runs++ % 64] = q->later;
    memset(v, 'a' + X.runs % 26, sizeof(v));
    CHECK(a->cap == ctl_op_find(q->op)->resp_max - CTL_ENV_LEN);
    if (X.answer) CHECK(ctl_tlv_put(a->tlv, a->cap, &a->len, CTL_T_TEXT, v, X.answer) == CTL_OK);
    if (X.finish) {
        static uint8_t t[CTL_POOL_SMALL];
        size_t n = 0;
        CHECK(ctl_tlv_put(t, sizeof(t), &n, CTL_T_TEXT, X.tlv, 4000) == CTL_OK);
        ctrl_wire_finish(&W, X.finish, CTL_ST_OK, t, n);
    }
    if (X.ceiling != ~0u) ctrl_wire_ceiling(&W, X.ceiling);
    if (X.close) ctrl_wire_close(&W);
    if (X.wait) return q->later ? CTRL_WIRE_LATER : CTL_ST_BUSY;
    return X.status;
}

/* ---- the manager ---- */
static bool send_fds(const void *m, size_t len, const int *fd, int n) {
    struct iovec v = { (void *)(uintptr_t)m, len };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int) * 7)]; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1 };
    if (n) {
        h.msg_control = u.b;
        h.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)n);
        u.h.cmsg_level = SOL_SOCKET;
        u.h.cmsg_type = SCM_RIGHTS;
        u.h.cmsg_len = CMSG_LEN(sizeof(int) * (size_t)n);
        memcpy(CMSG_DATA(&u.h), fd, sizeof(int) * (size_t)n);
    }
    return sendmsg(g_hand[0], &h, 0) == (ssize_t)len;
}

static int g_ask, g_answer;                      /* the ends of karidns-ctrl: writes requests, reads answers */
static int g_want = -1, g_zones = -1;            /* ... and those of the feeds */
static int g_got = -1, g_need = -1;              /* ... and those of the zones of other servers */
static uint32_t g_start;                         /* the number of the last start */
enum { GOOD = 0, SWAPPED, FEED_SWAPPED, SUB_SWAPPED, ONE_FD, TWO_FDS, FOUR_FDS, SEVEN_FDS, MAGIC_WRONG, SHORT, NO_WRITE, TOO_MANY, FEED_TOO_MANY, SUB_TOO_MANY, TWICE };
static void hand(int how) {
    int p[6][2], fd[7];                          /* in the order of ctrl_link_fd_t: the Backend reads, writes, reads, writes, reads, writes */
    ctrl_link_msg_t m = { CTRL_LINK_MAGIC, how == TWICE ? g_start : ++g_start };
    cap_rights_t in, out, more;
    cap_rights_init(&in, CAP_READ, CAP_EVENT);
    cap_rights_init(&out, CAP_WRITE, CAP_EVENT);
    cap_rights_init(&more, CAP_READ, CAP_EVENT, CAP_FSTAT);
    if (how == NO_WRITE) cap_rights_init(&out, CAP_EVENT);
    for (int i = 0; i < 6; i++) {
        CHECK(pipe2(p[i], O_CLOEXEC | O_NONBLOCK) == 0);
        fd[i] = p[i][i & 1];
        const bool too = i == (how == TOO_MANY ? CTRL_LINK_IN : how == FEED_TOO_MANY ? CTRL_LINK_FEED_IN : how == SUB_TOO_MANY ? CTRL_LINK_SUB_IN : -1);
        CHECK(cap_rights_limit(fd[i], too ? &more : i & 1 ? &out : &in) == 0);
    }
    fd[6] = fd[0];
    if (how == SWAPPED) fd[0] = p[1][1], fd[1] = p[0][0];
    if (how == FEED_SWAPPED) fd[2] = p[3][1], fd[3] = p[2][0];
    if (how == SUB_SWAPPED) fd[4] = p[5][1], fd[5] = p[4][0];
    if (how == MAGIC_WRONG) m.magic++;
    CHECK(send_fds(&m, how == SHORT ? sizeof(m) - 1 : sizeof(m), fd, how == ONE_FD ? 1 : how == TWO_FDS ? 2 : how == FOUR_FDS ? 4 : how == SEVEN_FDS ? 7 : 6));
    for (int i = 0; i < 6; i++) close(p[i][i & 1]);
    if (g_got >= 0) close(g_got);
    if (g_need >= 0) close(g_need);
    g_got = p[4][1];
    g_need = p[5][0];
    if (g_want >= 0) close(g_want);
    if (g_zones >= 0) close(g_zones);
    g_ask = p[0][1];
    g_answer = p[1][0];
    g_want = p[2][1];
    g_zones = p[3][0];
}
/* the thread of the feeds, which gets the other two */
static int g_feed_in = -1, g_feed_out = -1, g_fed;
static void feed_take(int in, int out) {
    if (g_feed_in >= 0) close(g_feed_in);
    if (g_feed_out >= 0) close(g_feed_out);
    g_feed_in = in;
    g_feed_out = out;
    g_fed++;
}

static bool backend_turn(void) {                 /* true: something has happened */
    struct kevent ev[8];
    const struct timespec none = { 0, 0 };
    const int n = kevent(g_kq, NULL, 0, ev, 8, &none);
    const uint64_t did = W.requests;
    CHECK(n >= 0);
    for (int i = 0; i < n; i++) CHECK(ctrl_wire_event(&W, &ev[i]) || W.in < 0);
    ctrl_wire_turn(&W);
    CHECK(W.requests - did <= 1);
    return n > 0 || W.requests != did;
}
static void both(int turns) {
    while (turns-- > 0) {
        ctrl_kcw_write(&K, &R, NOW);
        (void)backend_turn();
        ctrl_kcw_read(&K, &R, NOW);
    }
}

static void backend_new(uint32_t ceiling) {
    ctrl_wire_close(&W);
    free(W.ib);
    free(W.ob);
    for (int i = 0; i < 2; i++) if (g_hand[i] >= 0) close(g_hand[i]);
    close(g_kq);
    CHECK((g_kq = kqueue()) >= 0 && socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, g_hand) == 0);
    memset(&X, 0, sizeof(X));
    X.ceiling = ~0u;
    ctrl_wire_init(&W, g_hand[1], ceiling, op_run, &X);
    ctrl_wire_kqueue(&W, g_kq);
    CHECK(ctrl_wire_wait_ms(&W) == -1);
    g_nlog = 0;
    g_log[0] = '\0';
}
static void daemon_new(void) {
    ctrl_kcw_free(&K);
    CHECK(ctrl_kcw_open(&K, g_answer, g_ask) && !K.up);
    memset(&R, 0, sizeof(R));
    memset(g_told, 0xff, sizeof(g_told));
    g_ntold = 0;
}
static void connected(uint32_t ceiling) {
    backend_new(ceiling);
    hand(GOOD);
    daemon_new();
    both(3);
    CHECK(K.up && !K.over && K.ceiling == ceiling && W.greeted && W.link == 1);
}
static void hang_up(void) {
    close(g_ask);
    close(g_answer);
}

/* a call as ctl_rpc.c would have started it; its place in the table */
static int call(uint16_t op, const uint8_t *tlv, size_t len) {
    int i = 0;
    while (R.call[i].used) i++;
    CHECK(i < CTL_CALLS);
    R.call[i] = (ctl_call_t){ .used = true, .running = true, .counts = true, .peer = 1, .op = ctl_op_find(op), .idem = -1, .seq = ++R.seq, .deadline = NOW.mono + 30 * CTL_SEC };
    CHECK(R.call[i].op);
    if (R.call[i].op->flags & CTL_OPF_BACKEND) {
        R.backend++;
        R.places[1]++;
    }
    g_told[i] = 0xffff;
    ctrl_kcw_exec(&K, &R, &R.call[i], NOW, "web1", CTL_R_ALL, tlv, len);
    return i;
}
static bool logged(const char *what) { return strstr(g_log, what) != NULL; }

/* === tests === */

/* what the manager hands over: two pipes with their rights in their order, or nothing is kept of it and karidns-ctrl sees the end */
static void handover(void) {
    static const struct { int how; const char *why; } T[] = {
        { SWAPPED, "the pipes do not have the rights they need" }, { FEED_SWAPPED, "the pipes do not have the rights they need" }, { NO_WRITE, "the pipes do not have the rights they need" },
        { TOO_MANY, "the pipes do not have the rights they need" }, { FEED_TOO_MANY, "the pipes do not have the rights they need" }, { SUB_SWAPPED, "the pipes do not have the rights they need" },
        { SUB_TOO_MANY, "the pipes do not have the rights they need" }, { ONE_FD, "is not known" }, { TWO_FDS, "is not known" }, { FOUR_FDS, "is not known" },
        { MAGIC_WRONG, "is not known" }, { SEVEN_FDS, "is damaged" }, { SHORT, "is damaged" },
    };
    char c;
    backend_new(CTL_R_READ);
    W.feed = feed_take;
    g_fed = 0;
    CHECK(!backend_turn() && W.in == -1);
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        g_nlog = 0;
        hand(T[i].how);
        CHECK(backend_turn() && W.in == -1 && W.out == -1 && logged("(ctrl.link.lost)") && logged(T[i].why));
        CHECK(read(g_answer, &c, 1) == 0 && write(g_ask, "x", 1) == -1 && errno == EPIPE);
        CHECK(g_fed == 0 && read(g_zones, &c, 1) == 0 && write(g_want, "x", 1) == -1 && errno == EPIPE);
        CHECK(read(g_need, &c, 1) == 0 && write(g_got, "x", 1) == -1 && errno == EPIPE);
        hang_up();
    }
    for (int i = 0; i < 3; i++) {                /* no memory for the buffers (there are none yet), a right that cannot be limited */
        g_nlog = 0;
        g_malloc_fails = i < 2 ? i + 1 : 0;
        g_rights_fail = i == 2 ? 2 : 0;
        if (i < 2) {
            free(W.ib);
            free(W.ob);
            W.ib = W.ob = NULL;
        }
        hand(GOOD);
        CHECK(backend_turn() && W.in == -1 && logged(i < 2 ? "no memory" : "rights") && read(g_answer, &c, 1) == 0 && !g_malloc_fails && !g_rights_fail);
        hang_up();
    }
    hand(GOOD);
    CHECK(backend_turn() && W.in >= 0 && g_fed == 1);
    CHECK(read(g_zones, &c, 1) == -1 && errno == EAGAIN && write(g_want, "x", 1) == 1 && read(g_feed_in, &c, 1) == 1 && write(g_feed_out, "y", 1) == 1 && read(g_zones, &c, 1) == 1 && c == 'y');
    CHECK(read(g_need, &c, 1) == 0 && write(g_got, "x", 1) == -1 && errno == EPIPE);      /* (nobody takes these two here, and they are closed) */
    W.sub = feed_take;                           /* now somebody does, after the other two */
    W.feed = NULL;
    /* the same message once more: refused, and the connection that stands goes on */
    const int was_ask = g_ask, was_answer = g_answer;
    g_nlog = 0;
    g_log[0] = '\0';
    hand(TWICE);
    CHECK(backend_turn() && W.link == 1 && W.in >= 0 && g_fed == 1 && logged("came twice") && read(g_answer, &c, 1) == 0 && read(g_zones, &c, 1) == 0);
    hang_up();
    g_ask = was_ask;
    g_answer = was_answer;
    cap_rights_t r, in, out;
    cap_rights_init(&in, CAP_READ, CAP_EVENT);
    cap_rights_init(&out, CAP_WRITE, CAP_EVENT);
    CHECK(cap_rights_get(W.in, &r) == 0 && cap_rights_contains(&in, &r) && cap_rights_get(W.out, &r) == 0 && cap_rights_contains(&out, &r));
    CHECK((fcntl(W.in, F_GETFD) & FD_CLOEXEC) && (fcntl(W.out, F_GETFD) & FD_CLOEXEC));
    /* another pair takes the place of this one, with half a frame in each direction; and two that come together: the last one counts */
    daemon_new();
    CHECK(write(g_ask, "KCW1\1", 5) == 5 && backend_turn() && W.ilen == 5);
    const int ask = g_ask, answer = g_answer;
    hand(GOOD);
    const int ask2 = g_ask, answer2 = g_answer;
    hand(GOOD);
    CHECK(backend_turn() && W.link == 3 && W.ilen == 0 && g_fed == 3);
    CHECK(read(g_need, &c, 1) == -1 && errno == EAGAIN && write(g_got, "z", 1) == 1 && read(g_feed_in, &c, 1) == 1 && c == 'z' && read(g_zones, &c, 1) == 0);
    W.feed = feed_take;
    W.sub = NULL;
    char b[64];
    CHECK(read(answer, b, 64) == 20 && read(answer, b, 1) == 0 && write(ask, "x", 1) == -1 && read(answer2, b, 64) == 20 && read(answer2, b, 1) == 0 && write(ask2, "x", 1) == -1);
    close(ask); close(answer); close(ask2); close(answer2);
    daemon_new();
    both(3);
    CHECK(K.up && W.greeted);
    hang_up();
    CHECK(backend_turn() && W.in == -1 && ctrl_wire_wait_ms(&W) == -1);
    /* the manager is gone, or has nothing to say */
    struct kevent ev;
    EV_SET(&ev, (uintptr_t)g_hand[1], EVFILT_READ, 0, 0, 0, NULL);
    CHECK(ctrl_wire_event(&W, &ev) && W.link == 3);
    EV_SET(&ev, 0, EVFILT_READ, 0, 0, 0, NULL);
    CHECK(!ctrl_wire_event(&W, &ev));
    /* without a remote-control block there is nothing to watch */
    static ctrl_wire_t none;
    ctrl_wire_init(&none, -1, CTL_R_ALL, op_run, &X);
    ctrl_wire_kqueue(&none, g_kq);
    ctrl_wire_turn(&none);
    CHECK(ctrl_wire_wait_ms(&none) == -1 && !ctrl_wire_event(&none, &ev));
}

static void one_operation(void) {
    uint8_t tlv[100];
    size_t n = 0;
    CHECK(ctl_tlv_put(tlv, sizeof(tlv), &n, CTL_T_ZONE, "exa\nmple.test", 13) == CTL_OK && ctl_tlv_put(tlv, sizeof(tlv), &n, CTL_T_VIEW, "inside", 6) == CTL_OK);
    /* before the Backend has said HELLO there is no Backend */
    backend_new(CTL_R_READ | CTL_R_NOTIFY);
    hand(GOOD);
    daemon_new();
    int c = call(CTL_OP_STATUS, NULL, 0);
    CHECK(g_told[c] == CTL_ST_BACKEND_DOWN && R.backend == 0 && !R.call[c].used);
    both(3);
    CHECK(K.up);
    X.answer = 100;
    c = call(CTL_OP_ZONESTATUS, tlv, n);
    CHECK(R.backend == 1);
    both(2);
    CHECK(X.runs == 1 && X.op == CTL_OP_ZONESTATUS && strcmp(X.peer, "web1") == 0 && X.len == n && memcmp(X.tlv, tlv, n) == 0 && g_told[c] == CTL_ST_OK && g_told_len[c] == 106 && R.backend == 0 && R.places[1] == 0 && !R.call[c].used);
    CHECK(!logged("[Control]"));                 /* (it changes nothing) */
    X.answer = 0;
    X.status = CTL_ST_NOT_FOUND;
    c = call(CTL_OP_NOTIFY, tlv, n);
    both(2);
    CHECK(g_told[c] == CTL_ST_NOT_FOUND && logged("<5>[Control] peer 'web1' (remote): notify exa?mple.test inside: not-found\n"));
    /* the Backend asks its own ceiling, whatever karidns-ctrl says; and what it does not know, or karidns-ctrl does itself, is unknown here */
    const unsigned runs = X.runs;
    c = call(CTL_OP_RELOAD, NULL, 0);
    both(2);
    CHECK(g_told[c] == CTL_ST_DENIED && X.runs == runs && W.denied == 1 && logged("reload: denied"));
    uint8_t b[CTL_KCW_REQ_MAX], t[CTL_REQID_LEN];
    ctl_env_t e;
    ctl_kcw_token_put(t, 9, 9);
    for (int i = 0; i < 2; i++) {
        const size_t len = ctl_kcw_put_request(b, sizeof(b), "web1", CTL_R_ALL, i ? 0x0999 : CTL_OP_KEY_ROTATE, 5000, t, NULL, 0);
        CHECK(write(g_ask, b, len) == (ssize_t)len && backend_turn() && read(g_answer, b, sizeof(b)) == 52 && ctl_env_get(b + 12, &e) == CTL_OK && e.status == CTL_ST_UNKNOWN_OP && X.runs == runs);
    }
    /* rights of the peer that are not enough */
    const size_t len = ctl_kcw_put_request(b, sizeof(b), "web1", CTL_R_READ, CTL_OP_NOTIFY, 5000, t, NULL, 0);
    CHECK(write(g_ask, b, len) == (ssize_t)len && backend_turn() && read(g_answer, b, sizeof(b)) == 52 && ctl_env_get(b + 12, &e) == CTL_OK && e.status == CTL_ST_DENIED && X.runs == runs);
    /* more than a REQUEST can hold is not sent at all */
    static uint8_t big[CTL_KCW_REQ_MAX];
    c = call(CTL_OP_STATUS, big, sizeof(big) - CTL_KCW_REQ_HDR + 1);
    CHECK(g_told[c] == CTL_ST_TOO_LARGE && !ctrl_kcw_waiting(&K));
    /* the deadline goes along within the bounds of the envelope */
    static const struct { uint64_t left, ms; } D[] = { { 0, 1000 }, { 1, 1000 }, { 7 * CTL_SEC, 7000 }, { 5000 * CTL_SEC, 600000 } };
    for (size_t i = 0; i < 4; i++) {
        c = call(CTL_OP_STATUS, NULL, 0);
        ctrl_kcw_write(&K, &R, NOW);
        CHECK(read(W.in, b, sizeof(b)) == CTL_KCW_REQ_HDR);
        R.call[c].deadline = NOW.mono + D[i].left;
        ctrl_kcw_exec(&K, &R, &R.call[c], NOW, "web1", 1, NULL, 0);
        ctrl_kcw_write(&K, &R, NOW);
        CHECK(read(W.in, b, sizeof(b)) == CTL_KCW_REQ_HDR && ctl_env_get(b + 84, &e) == CTL_OK && e.deadline_ms == D[i].ms);
        ctl_rpc_finish(&R, &R.call[c], NOW.mono, 0, NULL, 0);
    }
    hang_up();
}

/* every way to cut both streams gives the same */
static void pieces(void) {
    for (int step = 1; step < 200; step += step < 30 ? 1 : 37) {
        int q[2], a[2];
        connected(CTL_R_ALL);
        CHECK(pipe2(q, O_NONBLOCK) == 0 && pipe2(a, O_NONBLOCK) == 0);
        K.in = a[0];
        K.out = q[1];
        X.answer = 333;
        int c[5];
        for (int i = 0; i < 5; i++) c[i] = call(CTL_OP_STATS, NULL, 0);
        ctrl_kcw_write(&K, &R, NOW);
        for (int i = 0; i < 6000 && R.backend; i++) {
            char b[200];
            ssize_t n = read(q[0], b, (size_t)step);
            if (n > 0) CHECK(write(g_ask, b, (size_t)n) == n);
            (void)backend_turn();
            n = read(g_answer, b, (size_t)step);
            if (n > 0) CHECK(write(a[1], b, (size_t)n) == n);
            ctrl_kcw_read(&K, &R, NOW);
        }
        CHECK(R.backend == 0 && X.runs == 5 && !K.over && K.strays == 0 && K.ilen == 0);
        for (int i = 0; i < 5; i++) CHECK(g_told[c[i]] == CTL_ST_OK && g_told_len[c[i]] == 339 && g_told_order[i] == (uint32_t)c[i]);
        close(q[0]); close(q[1]); close(a[0]); close(a[1]);
        hang_up();
    }
}

/* one operation in a turn, however many wait; and the thread does not sleep while there are more */
static void turns(void) {
    connected(CTL_R_ALL);
    for (int i = 0; i < CTL_BACKEND_PLACES; i++) (void)call(CTL_OP_STATUS, NULL, 0);
    CHECK(R.backend == CTL_BACKEND_PLACES);
    ctrl_kcw_write(&K, &R, NOW);
    for (unsigned i = 1; i <= CTL_BACKEND_PLACES; i++) {
        (void)backend_turn();
        CHECK(X.runs == i && ctrl_wire_wait_ms(&W) == 0);
    }
    (void)backend_turn();
    CHECK(X.runs == CTL_BACKEND_PLACES && ctrl_wire_wait_ms(&W) == -1);
    ctrl_kcw_read(&K, &R, NOW);
    CHECK(R.backend == 0);
    /* all 32 with the longest request: they have room */
    static uint8_t tlv[CTL_KCW_REQ_MAX];
    size_t n = 0;
    CHECK(ctl_tlv_put(tlv, sizeof(tlv), &n, CTL_T_TEXT, X.tlv, CTL_KCW_REQ_MAX - CTL_KCW_REQ_HDR - CTL_TLV_HDR) == CTL_OK);
    for (int k = 0; k < 3; k++) {
        X.runs = 0;
        for (int i = 0; i < CTL_BACKEND_PLACES; i++) CHECK(g_told[call(CTL_OP_STATUS, tlv, n)] == 0xffff);
        both(5 + k);                             /* (the buffer is not empty when the next ones come) */
        for (int i = 0; i < 5 + k; i++) CHECK(g_told[call(CTL_OP_STATUS, tlv, n)] == 0xffff);
        both(60);
        CHECK(X.runs == CTL_BACKEND_PLACES + 5u + (unsigned)k && R.backend == 0 && K.oat == K.olen);
    }
    /* without a place of the table there would be no room: BUSY */
    K.olen = CTRL_KCW_OUT;
    CHECK(g_told[call(CTL_OP_STATUS, NULL, 0)] == CTL_ST_BUSY);
    K.olen = 0;
    hang_up();
}

/* karidns-ctrl takes nothing: no operation starts without room for its answer, nothing is lost, and after 30 s it is over */
static void no_reader(void) {
    connected(CTL_R_ALL);
    X.answer = 262144 - CTL_ENV_LEN - CTL_TLV_HDR;
    for (int i = 0; i < 12; i++) (void)call(CTL_OP_OBSPAGE, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    for (int i = 0; i < 40; i++) (void)backend_turn();
    CHECK(X.runs == 4 && W.in >= 0 && pending(&W) < CTRL_WIRE_OUT && W.writing);      /* 4 x 256 KiB, and a part of it is in the pipe: a fifth answer has no room */
    const int w = ctrl_wire_wait_ms(&W);
    CHECK(w > 25000 && w <= 30000);
    for (int i = 0; i < 400 && R.backend; i++) both(1);
    CHECK(X.runs == 12 && R.backend == 0 && !K.over && !W.writing && ctrl_wire_wait_ms(&W) == -1);
    for (int i = 0; i < 12; i++) CHECK(g_told_order[i] == (uint32_t)i);
    /* more requests than the input takes: it is not read any more, and goes on by itself */
    static uint8_t tlv[CTL_KCW_REQ_MAX];
    size_t n = 0;
    CHECK(ctl_tlv_put(tlv, sizeof(tlv), &n, CTL_T_TEXT, X.tlv, 8000) == CTL_OK);
    X.runs = 0;
    for (int i = 0; i < 30; i++) (void)call(CTL_OP_OBSPAGE, tlv, n);
    for (int i = 0; i < 40; i++) {
        ctrl_kcw_write(&K, &R, NOW);
        (void)backend_turn();
    }
    CHECK(X.runs == 4 && W.ilen == CTRL_WIRE_IN && !W.reading && ctrl_kcw_waiting(&K) && !backend_turn());
    for (int i = 0; i < 2000 && R.backend; i++) both(1);
    CHECK(X.runs == 30 && R.backend == 0 && W.reading);
    /* a connection that takes a little lives; one that takes nothing for 30 s does not */
    for (int i = 0; i < 4; i++) (void)call(CTL_OP_OBSPAGE, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    for (int i = 0; i < 10; i++) (void)backend_turn();
    static uint8_t b[65536];
    for (int i = 0; i < 3; i++) {
        g_late += 29000;
        CHECK(read(g_answer, b, sizeof(b)) > 4096);
        (void)backend_turn();
        CHECK(W.in >= 0);
    }
    /* the control thread was away for longer, in a reload; what has been read meanwhile counts, although nobody could see it */
    g_late += 45000;
    CHECK(read(g_answer, b, sizeof(b)) > 4096);
    ctrl_wire_turn(&W);
    CHECK(W.in >= 0 && W.broken == 0 && pending(&W) > 0);
    g_late += 30000;
    CHECK(ctrl_wire_wait_ms(&W) == 0);
    (void)backend_turn();
    CHECK(W.in == -1 && W.broken == 1 && logged("<3>[CTRL] (ctrl.link.broken) karidns-ctrl has taken no answer for 30 s"));
    hang_up();
}

/* The pipe is full, and nothing waits behind it: the 30 s begin with the first octet that does, and the next request is not forgotten */
static void full_pipe(void) {
    static uint8_t junk[4096];
    connected(CTL_R_ALL);
    while (write(W.out, junk, sizeof(junk)) > 0 || write(W.out, junk, 1) > 0) { }
    CHECK(pending(&W) == 0);
    g_late += 60000;
    for (int i = 0; i < 3; i++) (void)call(CTL_OP_STATUS, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    for (unsigned i = 1; i <= 3; i++) {
        (void)backend_turn();
        CHECK(W.in >= 0 && X.runs == i && ctrl_wire_wait_ms(&W) == 0);
    }
    (void)backend_turn();
    CHECK(W.in >= 0 && ctrl_wire_wait_ms(&W) > 25000 && pending(&W) == 3 * CTL_KCW_RESP_HDR);
    g_late += 30000;
    (void)backend_turn();
    CHECK(W.in == -1 && W.broken == 1);
    hang_up();
}

static void parked(void) {
    int c[CTRL_WIRE_PARK + 1];
    uint8_t zone[40], big[CTL_POOL_SMALL];
    size_t n = 0, nb = 0;
    CHECK(ctl_tlv_put(zone, sizeof(zone), &n, CTL_T_ZONE, "a.test", 6) == CTL_OK && ctl_tlv_put(big, sizeof(big), &nb, CTL_T_TEXT, X.tlv, PARK_TLVS - CTL_TLV_HDR) == CTL_OK && nb == PARK_TLVS);
    connected(CTL_R_ALL);
    X.wait = true;
    for (int i = 0; i <= CTRL_WIRE_PARK; i++) c[i] = call(CTL_OP_RELOAD_ZONE, zone, n);
    both(CTRL_WIRE_PARK + 3);
    CHECK(X.runs == CTRL_WIRE_PARK + 1 && X.later[CTRL_WIRE_PARK] == 0 && g_told[c[CTRL_WIRE_PARK]] == CTL_ST_BUSY && R.backend == CTRL_WIRE_PARK);
    for (int i = 0; i < CTRL_WIRE_PARK; i++) for (int k = 0; k < i; k++) CHECK(X.later[i] && X.later[i] != X.later[k]);
    CHECK(parked_room(&W) == (size_t)CTRL_WIRE_PARK * PARK_ROOM && !logged("reload-zone a.test: ok"));
    /* others go on meanwhile; the answers come in any order, once */
    X.wait = false;
    X.answer = 262144 - CTL_ENV_LEN - CTL_TLV_HDR;
    const int o = call(CTL_OP_OBSPAGE, NULL, 0);
    both(30);
    CHECK(g_told[o] == CTL_ST_OK);
    ctrl_wire_finish(&W, X.later[5], CTL_ST_OK, big, nb);
    ctrl_wire_finish(&W, X.later[5], CTL_ST_FAILED, NULL, 0);
    ctrl_wire_finish(&W, 0, CTL_ST_FAILED, NULL, 0);
    ctrl_wire_finish(&W, 77777, CTL_ST_FAILED, NULL, 0);
    ctrl_wire_finish(&W, X.later[3], CTL_ST_NOT_FOUND, big, nb + 1);
    both(2);
    CHECK(g_told[c[5]] == CTL_ST_OK && g_told_len[c[5]] > 0 && g_told[c[3]] == CTL_ST_TOO_LARGE && R.backend == CTRL_WIRE_PARK - 2 && K.strays == 0);
    CHECK(logged("<5>[Control] peer 'web1' (remote): reload-zone a.test: ok\n") && logged("reload-zone a.test: not-found\n"));
    /* the output is as full as it gets, and every operation that waits still has its room */
    for (int i = 0; i < 5; i++) (void)call(CTL_OP_OBSPAGE, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    for (int i = 0; i < 20; i++) (void)backend_turn();
    CHECK(pending(&W) > CTRL_WIRE_OUT / 2);
    for (int i = 0; i < CTRL_WIRE_PARK; i++) if (i != 5 && i != 3) ctrl_wire_finish(&W, X.later[i], CTL_ST_OK, big, nb);
    CHECK(pending(&W) <= CTRL_WIRE_OUT && parked_room(&W) == 0);
    for (int i = 0; i < 400 && R.backend; i++) both(1);
    CHECK(R.backend == 0 && K.strays == 0 && !K.over);
    /* answers to operations that waited come while another one runs, before its own, and its TLVs stay whole.  The ceiling comes before the answer of the reload that brought it */
    X.wait = true;
    X.answer = 0;
    X.runs = 0;
    const int first = call(CTL_OP_RELOAD_ZONE, zone, n);
    both(2);
    CHECK(X.runs == 1);
    X.wait = false;
    X.finish = X.later[0];
    X.ceiling = CTL_R_READ | 0xff00;             /* (what is no right is cut off) */
    X.answer = 3000;
    g_ntold = 0;
    const int second = call(CTL_OP_RELOAD, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    (void)backend_turn();
    ctl_kcw_t f;
    static uint8_t b[65536];
    const ssize_t got = read(g_answer, b, sizeof(b));
    int at = ctl_kcw_next(b, (size_t)got, CTL_KCW_BACKEND, false, &f);
    CHECK(at > 0 && f.type == CTL_KCW_RESPONSE && f.env.op == CTL_OP_RELOAD_ZONE);
    int k = ctl_kcw_next(b + at, (size_t)(got - at), CTL_KCW_BACKEND, false, &f);
    CHECK(k > 0 && f.type == CTL_KCW_CEILING && f.ceiling == CTL_R_READ);
    at += k;
    k = ctl_kcw_next(b + at, (size_t)(got - at), CTL_KCW_BACKEND, false, &f);
    CHECK(k == got - at && f.type == CTL_KCW_RESPONSE && f.env.op == CTL_OP_RELOAD && f.env.body_len == 3006);
    for (int i = 6; i < 3006; i++) CHECK(f.tlv[i] == 'a' + 2);
    (void)first;
    (void)second;
    X.ceiling = ~0u;
    X.finish = 0;
    ctrl_wire_ceiling(&W, CTL_R_READ);           /* nothing new: nothing is said */
    (void)backend_turn();
    CHECK(read(g_answer, b, sizeof(b)) == -1);
    ctrl_wire_ceiling(&W, CTL_R_ALL);
    (void)backend_turn();
    CHECK(read(g_answer, b, sizeof(b)) == 16);
    hang_up();
    /* the connection has gone: the operation goes on, its outcome is logged, and the next connection hears nothing of it */
    connected(CTL_R_ALL);
    X.wait = true;
    (void)call(CTL_OP_RELOAD_ZONE, zone, n);
    both(2);
    const uint32_t old = X.later[0];
    hang_up();
    CHECK(backend_turn() && W.in == -1);
    hand(GOOD);
    daemon_new();
    both(3);
    CHECK(K.up && W.link == 2 && parked_room(&W) == 0);
    ctrl_wire_finish(&W, old, CTL_ST_OK, NULL, 0);
    CHECK(logged("reload-zone a.test: ok") && pending(&W) == 0 && read(g_answer, b, 1) == -1 && errno == EAGAIN);
    /* ... or it goes while the operation runs */
    X.wait = false;
    X.close = true;
    (void)call(CTL_OP_RELOAD_ZONE, zone, n);
    both(2);
    CHECK(W.in == -1 && K.over && !K.why && pending(&W) == 0);
    hang_up();
}

/* an answer is taken by the call that waits for it, and by no other */
static void tokens(void) {
    uint8_t b[600], t[CTL_REQID_LEN];
    connected(CTL_R_ALL);
    const int c = call(CTL_OP_STATUS, NULL, 0), done = call(CTL_OP_STATS, NULL, 0);
    const uint64_t seq = R.call[c].seq, dseq = R.call[done].seq;
    ctl_rpc_finish(&R, &R.call[done], NOW.mono, 0, NULL, 0);
    const int hello = call(CTL_OP_HELLO, NULL, 0);                       /* (never sent in earnest: not an operation of the Backend) */
    const struct { uint32_t slot; uint64_t seq; uint16_t op; int tail; } T[] = {
        { (uint32_t)c, seq + 1, CTL_OP_STATUS, 0 }, { (uint32_t)c, seq, CTL_OP_STATS, 0 }, { (uint32_t)c, seq, CTL_OP_STATUS, 1 }, { (uint32_t)c + 1, seq, CTL_OP_STATUS, 0 }, { CTL_CALLS, seq, CTL_OP_STATUS, 0 },
        { 0xffffffff, seq, CTL_OP_STATUS, 0 }, { (uint32_t)done, dseq, CTL_OP_STATS, 0 }, { (uint32_t)hello, R.call[hello].seq, CTL_OP_HELLO, 0 }, { CTL_CALLS - 1, 0, CTL_OP_STATUS, 0 },
    };
    const unsigned told = g_ntold;
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        ctl_kcw_token_put(t, T[i].slot, T[i].seq);
        t[15] = (uint8_t)T[i].tail;
        ctl_kcw_put_response(b, T[i].op, CTL_ST_OK, t, 0);
        CHECK(write(W.out, b, CTL_KCW_RESP_HDR) == CTL_KCW_RESP_HDR);
        ctrl_kcw_read(&K, &R, NOW);
        CHECK(K.strays == i + 1 && g_ntold == told && !K.over && R.call[c].running);
    }
    /* the peer has got TIMEOUT meanwhile, or is gone: the answer frees the place all the same */
    R.call[c].answered = R.call[c].late = true;
    ctl_kcw_token_put(t, (uint32_t)c, seq);
    ctl_kcw_put_response(b, CTL_OP_STATUS, CTL_ST_OK, t, 0);
    const unsigned held = R.backend;
    CHECK(write(W.out, b, CTL_KCW_RESP_HDR) == CTL_KCW_RESP_HDR);
    ctrl_kcw_read(&K, &R, NOW);
    CHECK(g_told[c] == CTL_ST_OK && R.backend == held - 1 && !R.call[c].used && K.strays == 9);
    /* the same answer once more, also when a new call has the place */
    const int n = call(CTL_OP_STATUS, NULL, 0);
    CHECK(n == c && write(W.out, b, CTL_KCW_RESP_HDR) == CTL_KCW_RESP_HDR);
    ctrl_kcw_read(&K, &R, NOW);
    CHECK(K.strays == 10 && R.call[n].running);
    hang_up();
}

/* the end of the pipes, or somebody who breaks the rules: every call that runs is told, and every place is free */
static void ends(void) {
    static const struct { const char *b; size_t n; const char *why; } T[] = {
        { NULL, 0, NULL }, { "nonsense", 8, "what it sent is no answer" }, { "KCW1\2\0\0\0\0\0\0\4\0\0\1\0", 16, "what it sent is no answer" }, { "KCW1\1\0\0\0\0\0\0\x08\0\1\0\0\0\0\0\1", 20, "what it sent is no answer" },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        connected(CTL_R_ALL);
        const int a = call(CTL_OP_STATUS, NULL, 0), b = call(CTL_OP_NOTIFY, NULL, 0), late = call(CTL_OP_RELOAD, NULL, 0);
        R.call[late].answered = R.call[late].late = true;
        ctl_call_t *const w = &R.call[50];       /* one that waits for a place is not ours */
        *w = (ctl_call_t){ .used = true, .waiting = true, .op = ctl_op_find(CTL_OP_STATUS), .idem = -1 };
        if (T[i].b) CHECK(write(W.out, T[i].b, T[i].n) == (ssize_t)T[i].n);
        else ctrl_wire_close(&W);
        ctrl_kcw_read(&K, &R, NOW);
        CHECK(K.over && !K.up && g_told[a] == CTL_ST_BACKEND_DOWN && g_told[b] == CTL_ST_TIMEOUT && R.backend == 0 && R.places[1] == 0 && w->used && w->waiting);
        CHECK(T[i].why ? K.why && strcmp(K.why, T[i].why) == 0 : !K.why);
        const int more = call(CTL_OP_STATUS, NULL, 0);
        CHECK(g_told[more] == CTL_ST_BACKEND_DOWN && !ctrl_kcw_waiting(&K));
        const unsigned told = g_ntold;
        ctrl_kcw_read(&K, &R, NOW);              /* nothing happens any more */
        ctrl_kcw_write(&K, &R, NOW);
        CHECK(g_ntold == told);
        hang_up();
    }
    /* seen when it writes */
    connected(CTL_R_ALL);
    const int a = call(CTL_OP_STATUS, NULL, 0);
    ctrl_wire_close(&W);
    ctrl_kcw_write(&K, &R, NOW);
    CHECK(K.over && g_told[a] == CTL_ST_BACKEND_DOWN);
    hang_up();
    /* another version, and an answer that is longer than its operation may have */
    uint8_t b[20];
    static uint8_t big[8192], t[CTL_REQID_LEN];
    size_t n = 0;
    backend_new(CTL_R_ALL);
    hand(GOOD);
    daemon_new();
    ctl_kcw_put_hello(b, 1);
    b[13] = 2;
    CHECK(backend_turn() && read(g_answer, big, sizeof(big)) == 20 && write(W.out, b, 20) == 20);
    ctrl_kcw_read(&K, &R, NOW);
    CHECK(K.over && strcmp(K.why, "it speaks another version") == 0);
    hang_up();
    for (size_t len = CTL_POOL_SMALL - CTL_ENV_LEN; len <= CTL_POOL_SMALL - CTL_ENV_LEN + 1; len++) {
        connected(CTL_R_ALL);
        const int c = call(CTL_OP_STATUS, NULL, 0);
        n = 0;
        CHECK(ctl_tlv_put(big + CTL_KCW_RESP_HDR, 5000, &n, CTL_T_TEXT, X.tlv, len - CTL_TLV_HDR) == CTL_OK);
        ctl_kcw_token_put(t, (uint32_t)c, R.call[c].seq);
        ctl_kcw_put_response(big, CTL_OP_STATUS, CTL_ST_OK, t, n);
        CHECK(write(W.out, big, CTL_KCW_RESP_HDR + n) == (ssize_t)(CTL_KCW_RESP_HDR + n));
        ctrl_kcw_read(&K, &R, NOW);
        CHECK(len == CTL_POOL_SMALL - CTL_ENV_LEN ? !K.over && g_told[c] == CTL_ST_OK : K.over && strcmp(K.why, "an answer is too long") == 0 && g_told[c] == CTL_ST_BACKEND_DOWN);
        hang_up();
    }
    /* the Backend gives up too, and says what it was */
    static const struct { const char *b; size_t n; const char *why; } B[] = {
        { "nonsense", 8, "has sent what is no request" }, { "KCW1\1\0\0\0\0\0\0\x08\0\2\0\0\0\0\0\0", 20, "speaks another version of KCW1" }, { "KCW1\3\0\0\0\0\0\0\x70", 12, "has sent what is no request" },
    };
    for (size_t i = 0; i < 3; i++) {
        backend_new(CTL_R_ALL);
        hand(GOOD);
        CHECK(backend_turn() && write(g_ask, B[i].b, B[i].n) == (ssize_t)B[i].n && backend_turn() && W.in == -1 && W.broken == 1 && logged(B[i].why) && logged("DNS and karictl are not affected"));
        CHECK(read(g_answer, big, sizeof(big)) == 20 && read(g_answer, big, 1) == 0);
        hang_up();
    }
    /* karidns-ctrl does not read any more, but its other pipe is open */
    connected(CTL_R_ALL);
    (void)call(CTL_OP_STATUS, NULL, 0);
    ctrl_kcw_write(&K, &R, NOW);
    close(g_answer);
    CHECK(backend_turn() && W.in == -1 && W.broken == 0);
    close(g_ask);
    /* no memory */
    ctrl_kcw_free(&K);
    CHECK(K.over && !ctrl_kcw_waiting(&K));
}

/* The control thread has made a new kqueue: everything is watched there as it was */
static void another_kqueue(void) {
    for (int full = 0; full < 2; full++) {
        connected(CTL_R_ALL);
        X.answer = 262144 - CTL_ENV_LEN - CTL_TLV_HDR;
        if (full) {
            (void)call(CTL_OP_OBSPAGE, NULL, 0);
            ctrl_kcw_write(&K, &R, NOW);
            for (int i = 0; i < 4; i++) (void)backend_turn();
            CHECK(W.writing);
        }
        close(g_kq);
        CHECK((g_kq = kqueue()) >= 0);
        ctrl_wire_kqueue(&W, g_kq);
        const int c = full ? 0 : call(CTL_OP_OBSPAGE, NULL, 0);
        both(20);
        CHECK(g_told[c] == CTL_ST_OK && !W.writing);
        const int ask = g_ask, answer = g_answer;
        hand(GOOD);
        CHECK(backend_turn() && W.link == 2);
        close(ask);
        close(answer);
        hang_up();
    }
    /* ... and says so when it cannot */
    g_nlog = 0;
    ctrl_wire_kqueue(&W, g_ask);
    CHECK(logged("[CTRL] kevent"));
    W.kq = -1;
}

/* streams with an octet changed, left out or put in: neither side may go beyond its memory, wait for ever or answer a call twice */
static void damaged(void) {
    static uint8_t ask[40000], ans[40000];
    for (int round = 0; round < 3000; round++) {
        connected(CTL_R_ALL);
        X.answer = t_rand() % 900;
        X.wait = t_rand() % 3 == 0;
        for (int i = 0; i < 6; i++) (void)call(t_rand() % 2 ? CTL_OP_STATUS : CTL_OP_RELOAD_ZONE, NULL, 0);
        size_t n = K.olen - K.oat;
        memcpy(ask, K.ob + K.oat, n);
        ask[t_rand() % n] ^= (uint8_t)(1u << t_rand() % 8);
        if (t_rand() % 4 == 0) n -= t_rand() % n;
        CHECK(write(g_ask, ask, n) == (ssize_t)n);
        for (int i = 0; i < 9; i++) (void)backend_turn();
        ssize_t got = read(g_answer, ans, sizeof(ans));
        if (got > 0) {
            ans[t_rand() % (size_t)got] ^= (uint8_t)(1u << t_rand() % 8);
            int p[2];
            CHECK(pipe2(p, O_NONBLOCK) == 0 && write(p[1], ans, (size_t)got) == got);
            K.in = p[0];
            ctrl_kcw_read(&K, &R, NOW);
            close(p[1]);
            ctrl_kcw_read(&K, &R, NOW);
            close(p[0]);
            CHECK(K.over && R.backend == 0 && g_ntold == 6);
        }
        hang_up();
    }
}

int main(void) {
    printf("test_ctrl_kcw\n");
    signal(SIGPIPE, SIG_IGN);
    g_kq = kqueue();
    RUN(handover);
    RUN(one_operation);
    RUN(pieces);
    RUN(turns);
    RUN(no_reader);
    RUN(full_pipe);
    RUN(parked);
    RUN(tokens);
    RUN(ends);
    RUN(another_kqueue);
    RUN(damaged);
    ctrl_wire_close(&W);
    free(W.ib);
    free(W.ob);
    printf("OK\n");
    return 0;
}
