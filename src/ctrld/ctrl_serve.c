/*
 * ctrl_serve.c - the protocol process of the remote control channel (docs/kdctl1-spec.md 14).  See ctrl_serve.h.
 *
 * It holds the server's signing key and parses what anybody sends, so everything it can do is given to it before the first datagram is read: descriptors with the rights they
 * need (the manager limits them before the exec) and a directory of its own.  Nothing is said to a sender that is not authenticated, and what the kernel or the clock does to it is
 * not answered either: a datagram that is dropped is a counter, and the counters are read on the admin socket.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "../lib/dns_cpu_rest.h"
#include "../lib/dns_parent_watch.h"
#include "ctl_selftest.h"
#include "ctrl_serve.h"

#define FIRST_SET_MS 5000
#define FLUSH_US CTL_SEC
#define CHECK_US CTL_SEC                         /* the sockets are looked at this often */
#define FLOOD_US (60 * CTL_SEC)                  /* between two messages about a flood */
#define KCW_LAST_US CTL_SEC                      /* what the peers are told when the connection to the Backend has ended still goes out */

void ctrl_log(int prio, const char *fmt, ...) {
    char b[600];
    va_list ap;
    int n = snprintf(b, sizeof(b), "<%d>[CTRL] ", prio);
    va_start(ap, fmt);
    n += vsnprintf(b + n, sizeof(b) - (size_t)n - 1, fmt, ap);
    va_end(ap);
    if ((size_t)n > sizeof(b) - 2) n = (int)sizeof(b) - 2;
    b[n++] = '\n';
    (void)!write(STDERR_FILENO, b, (size_t)n);
}

/* === test hooks: only in karidns-ctrl-test (docs/kdctl1-spec.md 18.1), which is never installed ============================================================= */
#ifdef KARIDNS_CTRL_TEST
/* The file "test" in the state directory, read again in every turn: words like clock=-3600 (added to the wall clock, in seconds), fail-replay=N, fail-peers=N (the next N writes
 * fail; a new value counts from then on), die-after-persist=1 (SIGKILL between S14 and S15), leak=1 (an answer to every datagram that is dropped: the silence test must notice it),
 * forbidden=1 (once: records that the egress helper must not send) */
static struct { long clock, fail_replay, fail_peers, die, leak, forbidden; char text[200]; } H;
static void hooks_read(int dir) {
    char t[200] = "";
    const int fd = openat(dir, "test", O_RDONLY | O_CLOEXEC);
    const ssize_t n = fd >= 0 ? read(fd, t, sizeof(t) - 1) : 0;
    if (fd >= 0) close(fd);
    t[n > 0 ? n : 0] = '\0';
    if (strcmp(t, H.text) == 0) return;
    memset(&H, 0, sizeof(H));
    memcpy(H.text, t, sizeof(t));
    for (const char *p = t; p && *p; p = strchr(p, ' '), p = p ? p + 1 : p) {
        if (strncmp(p, "clock=", 6) == 0) H.clock = strtol(p + 6, NULL, 10);
        if (strncmp(p, "fail-replay=", 12) == 0) H.fail_replay = strtol(p + 12, NULL, 10);
        if (strncmp(p, "fail-peers=", 11) == 0) H.fail_peers = strtol(p + 11, NULL, 10);
        if (strncmp(p, "die-after-persist=", 18) == 0) H.die = strtol(p + 18, NULL, 10);
        if (strncmp(p, "leak=", 5) == 0) H.leak = strtol(p + 5, NULL, 10);
        if (strncmp(p, "forbidden=", 10) == 0) H.forbidden = strtol(p + 10, NULL, 10);
    }
}
static bool hook_fails(long *n) { return *n > 0 && (*n)-- > 0; }
static void cb_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len);
static void hook_forbidden(ctrl_serve_t *s) {
    static const struct { uint8_t type, family, a, d; uint16_t port, len; } T[] = {
        { CTL_DATA, 4, 224, 1, 4000, 100 }, { CTL_DATA, 4, 255, 255, 4000, 100 }, { CTL_DATA, 4, 0, 0, 4000, 100 }, { CTL_DATA, 4, 127, 1, 0, 100 }, { CTL_HS1, 4, 127, 1, 4000, CTL_DGRAM_MAX },
        { CTL_HS2, 4, 127, 1, 4000, 999 }, { 0, 4, 127, 1, 4000, 100 }, { 9, 4, 127, 1, 4000, 100 }, { CTL_DATA, 6, 0, 1, 4000, 100 },
    };
    uint8_t d[CTL_DGRAM_MAX] = { 0 };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        ctl_addr_t to = { .family = T[i].family, .port = T[i].port };
        to.addr[0] = T[i].a;
        to.addr[T[i].family == 4 ? 3 : 15] = T[i].d;
        d[0] = T[i].type;
        d[1] = CTL_VERSION;
        d[2] = CTL_SUITE;
        cb_send(s, &to, &s->addr[0], d, T[i].len);
    }
    H.forbidden = 0;
}

/* Bulk transfers (docs/kdctl1-spec.md 13): version 1 has no type, so the type of the tests is here.  An object that is fetched is made from its id; one object that was brought is kept, whole
 * or in part, and says in the log how it went */
#include "../../tests/ctrl_bulk_object.h"
static struct { uint8_t *data; ctl_bulk_desc_t d; uint64_t have; bool busy; } B;
/* What the rate of a transfer depends on, from its start to its end: said in the log behind the end, for whoever looks for the reason of a slow one.  waits: turns that ended because their time
 * was over, late: how much later than asked for (microseconds); window, rtt: sums over the turns with something in flight, of the session that has sent most */
static struct { uint64_t mono, cpu, sent, full, turns, waits, late, late_max, seen, window, rtt; } M;
static uint64_t hook_cpu(void) {
    struct rusage u;
    if (getrusage(RUSAGE_SELF, &u) != 0) return 0;
    return (uint64_t)(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * CTL_SEC + (uint64_t)(u.ru_utime.tv_usec + u.ru_stime.tv_usec);
}
static const ctl_cc_t *hook_cc(const ctrl_serve_t *s, uint64_t *packets) {
    const ctl_session_t *x = NULL;
    for (int i = 0; i < CTL_SESSIONS; i++) if (s->r->sess.s[i] && (!x || s->r->sess.s[i]->conn.next_pn > x->conn.next_pn)) x = s->r->sess.s[i];
    *packets = x ? x->conn.next_pn : 0;
    return x ? &x->conn.cc : NULL;
}
static void hook_measure(const ctrl_serve_t *s) {
    memset(&M, 0, sizeof(M));
    M.mono = serve_now().mono;
    M.cpu = hook_cpu();
    M.sent = s->tx_session;
    M.full = s->tx_full;
}
/* the wait of a turn is over: until: when it had to be, n: what kevent() said */
static void hook_waited(const ctrl_serve_t *s, uint64_t until, int n) {
    uint64_t packets;
    const ctl_cc_t *const c = hook_cc(s, &packets);
    const uint64_t now = serve_now().mono;
    M.turns++;
    if (n == 0 && now > until) {
        M.waits++;
        M.late += now - until;
        if (now - until > M.late_max) M.late_max = now - until;
    }
    if (!c || !c->flight_n) return;
    M.seen++;
    M.window += c->cwnd;
    M.rtt += c->srtt;
}
static void hook_measured(const ctrl_serve_t *s) {
    uint64_t packets;
    const ctl_cc_t *const c = hook_cc(s, &packets);
    const uint64_t seen = M.seen ? M.seen : 1;
    ctrl_log(LOG_NOTICE, "test: numbers: %.2f s, %.2f s of CPU, %llu datagrams, %llu without room in the pipe, %llu turns, %llu waits on average %llu us late (at most %llu); window %llu, rtt %llu us (least %llu) on average; of the "
             "session: %llu packets, %llu lost, %llu loss events", (double)(serve_now().mono - M.mono) / 1e6, (double)(hook_cpu() - M.cpu) / 1e6, (unsigned long long)(s->tx_session - M.sent), (unsigned long long)(s->tx_full - M.full),
             (unsigned long long)M.turns, (unsigned long long)M.waits, (unsigned long long)(M.late / (M.waits ? M.waits : 1)), (unsigned long long)M.late_max, (unsigned long long)(M.window / seen),
             (unsigned long long)(M.rtt / seen), (unsigned long long)(c ? c->min_rtt : 0), (unsigned long long)packets, (unsigned long long)(c ? c->lost_packets : 0), (unsigned long long)(c ? c->congestion_events : 0));
}
static int hook_put_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    (void)arg;
    memcpy(p, B.data + off, n);
    return CTL_OK;
}
static int hook_put_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    (void)arg;
    memcpy(B.data + off, p, n);
    return CTL_OK;
}
static int hook_get_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    (void)peer;
    bulk_object_t *const o = malloc(sizeof(*o));
    if (!o) return CTL_ERR_BUSY;
    *o = (bulk_object_t){ ctl_get64(id), ctl_get64(id + 8) };
    if (o->size > BULK_OBJECT_MAX) {
        free(o);
        return CTL_ERR_NOT_FOUND;
    }
    if (d->chunk_size > CTL_CHUNK_DEFAULT) d->chunk_size = CTL_CHUNK_DEFAULT;
    d->total_len = o->size;
    *io = (ctl_bulk_io_t){ bulk_object_read, NULL, o };
    *obj = o;
    const int rc = ctl_bulk_describe(((ctrl_serve_t *)arg)->c, io, d);
    hook_measure(arg);
    return rc;
}
static int hook_put_open(void *arg, const char *peer, const ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj, uint64_t *have) {
    (void)peer;
    if (B.busy || d->total_len > BULK_OBJECT_MAX) return CTL_ERR_BUSY;
    *have = B.data ? ctl_bulk_resume_at(d, &B.d, B.have) : 0;
    if (*have == 0) {
        free(B.data);
        if (!(B.data = malloc((size_t)d->total_len + 1))) return CTL_ERR_BUSY;
    }
    B.d = *d;
    B.busy = true;
    *io = (ctl_bulk_io_t){ hook_put_read, hook_put_write, NULL };
    *obj = &B;
    hook_measure(arg);
    return CTL_OK;
}
static void hook_bulk_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    static const char *const R[] = { "running", "complete", "partial", "aborted" };
    if (obj == &B) {
        B.busy = false;
        B.have = resume;
    } else {
        free(obj);
    }
    ctrl_log(LOG_NOTICE, "test: bulk %s ended: %s, resume at %llu", obj == &B ? "put" : "get", R[result], (unsigned long long)resume);
    hook_measured(arg);
}
static void hook_bulk(ctrl_serve_t *s) {
    static ctrl_bulk_type_t t = { .type = CTL_BULK_TYPE_TEST, .right_get = CTL_R_READ, .right_put = CTL_R_NOTIFY, .total_max = BULK_OBJECT_MAX, .get_open = hook_get_open, .put_open = hook_put_open,
                                  .end = hook_bulk_end };
    t.arg = s;
    (void)ctrl_bulk_register(&s->bulk, &t);
}
#endif

ctl_now_t serve_now(void) {
    struct timespec m, w;
    clock_gettime(CLOCK_MONOTONIC, &m);
    clock_gettime(CLOCK_REALTIME, &w);
#ifdef KARIDNS_CTRL_TEST
    w.tv_sec += H.clock;
#endif
    return (ctl_now_t){ (uint64_t)m.tv_sec * CTL_SEC + (uint64_t)m.tv_nsec / 1000, (uint64_t)w.tv_sec * CTL_SEC + (uint64_t)w.tv_nsec / 1000 };
}

void serve_end(ctrl_serve_t *s, int status) {
    if (s->over) return;                         /* (the first reason counts) */
    s->over = true;
    s->status = status;
}

static bool watch(ctrl_serve_t *s, uintptr_t ident, short filter, unsigned short flags) {
    struct kevent ev;
    EV_SET(&ev, ident, filter, flags, 0, 0, NULL);
    if (kevent(s->kq, &ev, 1, NULL, 0, NULL) == 0) return true;
    ctrl_log(LOG_ERR, "kevent: %s", strerror(errno));
    serve_end(s, 1);
    return false;
}

/* === the UDP sockets (14.2) ==================================================================================================================================== */

/* The egress helper has the same sockets and the right to connect them: one that has a peer, or is not bound to its address any more, receives nothing from anybody else, and the
 * kernel answers with ICMP.  It is not repaired here: the manager puts a new one in its place */
static bool sockets_ok(ctrl_serve_t *s) {
    for (unsigned i = 0; i < s->nsock; i++) {
        struct sockaddr_storage a;
        socklen_t l = sizeof(a);
        const char *bad = NULL;
        if (getpeername(CTL_FD_UDP + (int)i, (struct sockaddr *)&a, &l) == 0 || errno != ENOTCONN) bad = "it was connected";
        ctl_addr_t is = { .family = 0 };
        memset(&a, 0, sizeof(a));
        l = sizeof(a);
        if (!bad && getsockname(CTL_FD_UDP + (int)i, (struct sockaddr *)&a, &l) == 0) {
            const struct sockaddr_in *const a4 = (const struct sockaddr_in *)(const void *)&a;
            const struct sockaddr_in6 *const a6 = (const struct sockaddr_in6 *)(const void *)&a;
            if (a.ss_family == AF_INET) {
                is.family = 4;
                is.port = ntohs(a4->sin_port);
                memcpy(is.addr, &a4->sin_addr, 4);
            } else if (a.ss_family == AF_INET6) {
                is.family = 6;
                is.port = ntohs(a6->sin6_port);
                memcpy(is.addr, &a6->sin6_addr, 16);
            }
        }
        if (!bad && !ctl_addr_eq(&is, &s->addr[i])) bad = "it is not bound to its address";
        if (!bad) continue;
        ctrl_log(LOG_CRIT, "(ctrl.socket) UDP socket %u of the remote control channel cannot be used: %s; it is replaced", i, bad);
        serve_end(s, CTL_EXIT_SOCKET);
        return false;
    }
    return true;
}

/* === to the egress helper ========================================================================================================================================= */

static void rest_arm(ctrl_serve_t *s, bool on) {
    if (s->rest_armed == on) return;
    s->rest_armed = on;
    watch(s, CTL_FD_RECORDS, EVFILT_WRITE, on ? EV_ADD : EV_DELETE);
}

/* how much of it was taken; 0: no room */
static size_t record_write(ctrl_serve_t *s, const uint8_t *p, size_t n) {
    const ssize_t k = write(CTL_FD_RECORDS, p, n);
    if (k > 0) return (size_t)k;
    if (k < 0 && errno != EAGAIN && errno != EINTR) {
        if (errno != EPIPE) ctrl_log(LOG_ERR, "the pipe to the egress helper: %s", strerror(errno));
        serve_end(s, errno == EPIPE ? CTL_EXIT_PARTNER : 1);
    }
    return 0;
}

/* the rest of a record, and then the FLUSH that waits */
static void records_go_on(ctrl_serve_t *s) {
    if (s->rest_at < s->rest_len) s->rest_at += record_write(s, s->rest + s->rest_at, s->rest_len - s->rest_at);
    if (s->rest_at < s->rest_len) return rest_arm(s, true);
    s->rest_len = s->rest_at = 0;
    if (s->flush == FL_WANTED) {
        const ctl_txrec_t r = { .kind = CTL_TX_FLUSH };
        s->rest_len = ctl_txrec_put(s->rest, &r, NULL);
        s->flush = FL_SENT;
        return records_go_on(s);
    }
    rest_arm(s, false);
}

/* room for another datagram of a session.  A session that is told so makes none: one that is made and then dropped here would count as lost on the way, and halve its window */
static bool cb_may_send(void *arg) {
    ctrl_serve_t *const s = arg;
    if (s->rest_at < s->rest_len) records_go_on(s);
    return s->rest_len == 0;
}

static void cb_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    ctrl_serve_t *const s = arg;
    const bool answer = d[0] == CTL_HS2 || d[0] == CTL_EN2;
    if (answer && d[3] == 0) (void)sockets_ok(s);                        /* before the first datagram of an answer (14.2) */
    if (s->over) return;
    ctl_txrec_t r = { .kind = CTL_TX_SEND, .to = *to, .len = (uint16_t)len };
    while (r.sock < s->nsock && !ctl_addr_eq(&s->addr[r.sock], from)) r.sock++;
    if (s->rest_at < s->rest_len) records_go_on(s);
    if (s->rest_len) {                                                   /* no room: this datagram is lost, and loss recovery repeats it */
        s->tx_full++;
        return;
    }
    s->rest_len = ctl_txrec_put(s->rest, &r, d);
    s->rest_at = record_write(s, s->rest, s->rest_len);                  /* (what the pipe does not take now, or nothing of it, waits as the rest) */
    if (answer) s->tx_handshake++;
    else s->tx_session++;
    if (s->rest_at < s->rest_len) rest_arm(s, true);
    else s->rest_at = s->rest_len = 0;
}

bool serve_flush(ctrl_serve_t *s) {
    if (s->flush != FL_NONE) return false;
    s->flush = FL_WANTED;
    s->flush_until = serve_now().mono + FLUSH_US;
    records_go_on(s);
    return true;
}

static void flush_answer(ctrl_serve_t *s) {
    char b[8];
    const ssize_t n = read(CTL_FD_FLUSHED, b, sizeof(b));
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n <= 0) return serve_end(s, CTL_EXIT_PARTNER);
    if (n != 1 || s->flush != FL_SENT) {
        ctrl_log(LOG_ERR, "the egress helper answered what it was not asked");
        return serve_end(s, 1);
    }
    s->flush = FL_NONE;
    admin_flushed(s);
}

/* === the Backend (14.7) ===================================================================================================================================== */

/* What a peer may do: what the manager has read, and no more than the Backend itself allows */
static uint32_t ceiling_of(const ctrl_serve_t *s) { return s->set.ceiling & (s->kcw.up ? s->kcw.ceiling : (uint32_t)CTL_R_ALL); }

static void policy(ctrl_serve_t *s) {
    const unsigned ended = ctl_resp_policy(s->r, serve_now(), ceiling_of(s));      /* (allow-from is asked for in cb_allowed()) */
    if (ended) ctrl_log(LOG_NOTICE, "%u open session%s ended: the address or a right is not allowed any more", ended, ended == 1 ? "" : "s");
}

/* The request is written when the turn goes on: a pipe that has ended ends other calls too, and not from here */
static void cb_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    ctrl_serve_t *const s = arg;
    const ctl_peer_t *const p = &s->r->peer[k->peer];
    if (k->op->flags & CTL_OPF_FEED) return ctrl_repl_exec(s->repl, k, now, body, len);
    ctrl_kcw_exec(&s->kcw, &s->r->rpc, k, now, p->name, p->rights & s->r->ceiling, body, len);
}

/* STATUS: the counters of this process behind the values of the server, under the names of `karictl remote show` ("ctrl_drop_format") */
typedef struct { uint8_t *b; size_t cap, *len; } more_t;
static void more_put(void *arg, const char *item, uint64_t v) {
    const more_t *const m = arg;
    char name[64];
    uint8_t x[8];
    size_t n = (size_t)snprintf(name, sizeof(name), "ctrl_%s", item);
    while (n--) if (name[n] == '-') name[n] = '_';
    ctl_put64(x, v);
    (void)ctl_tlv_put_named(m->b, m->cap, m->len, CTL_T_NAMED_U64, name, x, sizeof(x));      /* (there is room for all of them: test_ctrl_enc, test_ctrl_serve) */
}
static void cb_more(void *arg, uint16_t op, uint8_t *tlv, size_t cap, size_t *len) {
    more_t m = { tlv, cap, len };
    if (op == CTL_OP_STATUS) ctrl_counters(arg, more_put, &m);
}

static void kcw_arm(ctrl_serve_t *s, bool on) {
    if (s->kcw_writing == on) return;
    s->kcw_writing = on;
    watch(s, CTL_FD_KCW_OUT, EVFILT_WRITE, on ? EV_ADD : EV_DELETE);
}

/* One of the two connections to it has ended, and says why.  This process ends too, and the manager starts it with new pipes */
static void backend_ended(ctrl_serve_t *s, const char *why) {
    if (s->kcw_until) return;
    if (why) ctrl_log(LOG_ERR, "(ctrl.link.broken) the server broke the rules of its connection to karidns-ctrl: %s.  Both processes of the remote control channel are started again", why);
    else ctrl_log(LOG_NOTICE, "the server has closed its connection to karidns-ctrl");
    s->kcw_until = serve_now().mono + KCW_LAST_US;
}

/* It has ended just now, and every call that waited has its answer.  Those go out first */
static void kcw_ended(ctrl_serve_t *s) {
    backend_ended(s, s->kcw.why);
    kcw_arm(s, false);
    watch(s, CTL_FD_KCW_IN, EVFILT_READ, EV_DELETE);
}

/* The feeds, once in a turn: when the next one is due */
static uint64_t repl_go_on(ctrl_serve_t *s, ctl_now_t now) {
    const char *why;
    char line[1400];
    const uint64_t next = ctrl_repl_turn(s->repl, now);
    for (int l; (l = ctrl_repl_says(s->repl, now, line, sizeof(line))) != REPL_QUIET;) {
        if (l == REPL_LATE_LINE) ctrl_log(LOG_WARNING, "(ctrl.feed.incomplete) %s", line);
        else ctrl_log(LOG_NOTICE, "%s", line);
    }
    if (!s->repl_ended && ctrl_repl_over(s->repl, &why)) {
        s->repl_ended = true;
        watch(s, CTL_FD_KCR_IN, EVFILT_READ, EV_DELETE);
        backend_ended(s, why);
    }
    return next;
}

/* The zones of others, once in a turn: when the next one is due */
static uint64_t subs_go_on(ctrl_serve_t *s, ctl_now_t now) {
    const char *why;
    const uint64_t next = ctrl_subs_turn(s->subs, now);
    if (s->subs_ended) return next;
    s->subs_ended = ctrl_subs_over(s->subs, &why);
    const bool writing = !s->subs_ended && ctrl_subs_waiting(s->subs);
    if (writing != s->subs_writing) watch(s, CTL_FD_KCA_OUT, EVFILT_WRITE, writing ? EV_ADD : EV_DELETE);
    s->subs_writing = writing;
    if (!s->subs_ended) return next;
    watch(s, CTL_FD_KCA_IN, EVFILT_READ, EV_DELETE);
    if (!ctrl_subs_unused(s->subs)) backend_ended(s, why);
    return next;
}

static void sock_watch(void *arg, int fd) { watch(arg, (uintptr_t)fd, EVFILT_READ, EV_ADD); }

static void kcw_read(ctrl_serve_t *s) {
    if (s->kcw.over) return;
    ctrl_kcw_read(&s->kcw, &s->r->rpc, serve_now());
    if (s->kcw.over) kcw_ended(s);
    if (s->r->ceiling != ceiling_of(s)) policy(s);
}

/* Once in a turn, before it waits.  true: answers have been made */
static bool kcw_go_on(ctrl_serve_t *s, uint64_t mono) {
    if (s->kcw_until) {
        if (mono >= s->kcw_until) serve_end(s, CTL_EXIT_BACKEND);
        return false;
    }
    if (s->kcw.strays != s->stray.strays && (!s->stray.at || mono - s->stray.at >= FLOOD_US)) {
        ctrl_log(LOG_WARNING, "%llu answer%s of the server that no request waits for: dropped", (unsigned long long)(s->kcw.strays - s->stray.strays), s->kcw.strays - s->stray.strays == 1 ? "" : "s");
        s->stray.at = mono;
        s->stray.strays = s->kcw.strays;
    }
    ctrl_kcw_write(&s->kcw, &s->r->rpc, serve_now());
    if (s->kcw.over) kcw_ended(s);
    else kcw_arm(s, ctrl_kcw_waiting(&s->kcw));
    return s->kcw.over;
}

/* === what the library asks for ===================================================================================================================================== */

static bool cb_allowed(void *arg, const ctl_addr_t *src) { return ctl_set_allowed(&((const ctrl_serve_t *)arg)->set, src); }

/* A file that was replaced but is not sure to stay: whoever waits for an answer must hear neither yes nor no.  The next start reads the one that is there (14.5) */
static int stored(int rc, const char *what) {
    if (rc != CTRL_ERR_TORN) return rc == CTL_OK ? CTL_OK : CTL_ERR_IO;
    ctrl_log(LOG_CRIT, "(ctrl.state) %s was replaced, but the directory could not be written: after a crash the old one can be there again.  Look at `karictl remote peers`", what);
    exit(CTL_EXIT_TORN);
}

static int cb_save_peers(void *arg) {
    ctrl_serve_t *const s = arg;
    uint8_t *b;
    size_t n;
    s->writes++;
#ifdef KARIDNS_CTRL_TEST
    if (hook_fails(&H.fail_peers)) return CTL_ERR_IO;
#endif
    if (st_peers_put(s->c, s->r, &b, &n) != CTL_OK) return CTL_ERR_IO;
    const int rc = st_write(s->dir, "peers", b, n);
    free(b);
    return stored(rc, "peers");
}

static int save_key(ctrl_serve_t *s, const uint8_t *seed, const uint8_t *next) {
    uint8_t f[ST_KEY_LEN];
    int rc = st_key_put(s->c, f, ST_SERVER_KEY, seed, next);
    s->writes++;
    if (rc == CTL_OK) rc = st_write(s->dir, "server.key", f, sizeof(f));
    OPENSSL_cleanse(f, sizeof(f));
    return stored(rc, "server.key");
}

static int cb_save_server(void *arg, const uint8_t *seed, const uint8_t *next) { return save_key(arg, seed, next); }

static int cb_write_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) {
    ctrl_serve_t *const s = arg;
    s->writes++;
#ifdef KARIDNS_CTRL_TEST
    if (hook_fails(&H.fail_replay)) return CTL_ERR_IO;
    const int rc = st_replay_write(s->replay, off, rec);
    if (H.die) raise(SIGKILL);
    return rc;
#else
    return st_replay_write(s->replay, off, rec);
#endif
}

static void cb_bulk(void *arg, ctl_session_t *x, ctl_now_t now) {
    ctrl_serve_t *const s = arg;
    const ctl_peer_t *const p = &s->r->peer[x->peer];
    ctrl_bulk_serve(&s->bulk, x, p->name, p->rights & s->r->ceiling, now);
}

static void cb_session_end(void *arg, ctl_session_t *x) { ctrl_bulk_session_end(&((ctrl_serve_t *)arg)->bulk, x); }

static void cb_log(void *arg, int level, const char *text) {
    ctrl_serve_t *const s = arg;
    if (strncmp(text, "enrollment: ", 12) == 0) snprintf(s->window_text, sizeof(s->window_text), "%s", text + 12);
    if (level == CTL_LOG_CRIT) ctrl_log(LOG_CRIT, "(ctrl.alert) %s", text);
    else if (level == CTL_LOG_ERROR) ctrl_log(LOG_ERR, "(ctrl.state) %s", text);
    else ctrl_log(level == CTL_LOG_WARNING ? LOG_WARNING : LOG_NOTICE, "%s", text);
}

/* === the configuration of the manager ================================================================================================================================ */

static void set_apply(ctrl_serve_t *s, bool rate_too) {
    char rights[128] = "";
    size_t n = 0;
    for (uint32_t bit = 1; ctl_right_name(bit); bit <<= 1) if (s->set.ceiling & bit) n += (size_t)snprintf(rights + n, sizeof(rights) - n, "%s%s", n ? " " : "", ctl_right_name(bit));
    if (rate_too) ctl_pool_set_rate(&s->r->pool, s->set.rate, serve_now().mono);
    char from[60] = "not set, datagrams are taken from everywhere";
    if (s->set.allow_set) snprintf(from, sizeof(from), "addresses and prefixes: %u", (unsigned)s->set.nallow);
    ctrl_log(LOG_NOTICE, "permissions-ceiling: %s; allow-from: %s; bulk-rate-limit %llu bit/s, at most %u datagrams/s", n ? rights : "none", from, (unsigned long long)s->set.rate, (unsigned)s->set.dgrams);
    policy(s);
}

/* every set that waits; true: one has come */
static bool sets_read(ctrl_serve_t *s) {
    bool some = false;
    while (!s->over) {
        size_t n;
        const uint64_t rate = s->set.rate;
        uint8_t *const p = ctl_set_room(&s->set_rd, &n);
        const ssize_t got = read(CTL_FD_SET, p, n);
        if (got < 0 && (errno == EAGAIN || errno == EINTR)) break;
        if (got <= 0) {
            serve_end(s, CTL_EXIT_PARTNER);                              /* the manager is gone */
            break;
        }
        const int whole = ctl_set_took(&s->set_rd, (size_t)got, &s->set);
        if (whole < 0) {
            ctrl_log(LOG_ERR, "a configuration set of the manager is not valid");
            serve_end(s, 1);
            break;
        }
        if (!whole) continue;
        some = s->have_set = true;
        if (s->r) set_apply(s, rate != s->set.rate);
    }
    return some;
}

/* === reading ================================================================================================================================================================ */

static void udp_pause(ctrl_serve_t *s, bool on) {
    if (s->paused == on) return;
    s->paused = on;
    s->pauses += on;
    for (unsigned i = 0; i < s->nsock; i++) watch(s, CTL_FD_UDP + i, EVFILT_READ, on ? EV_DISABLE : EV_ENABLE);      /* (the filter is level-triggered: it would not let the process sleep) */
}

/* A flood is said when the governor stops the reading for the first time, and then once a minute, with what came since: also once after its end, for the rest */
static void flood_tick(ctrl_serve_t *s, uint64_t mono) {
    uint64_t drops = 0;
    const uint64_t t = mono - s->flood.at;
    if (s->pauses == s->flood.pauses || (s->flood.at && t < FLOOD_US)) return;
    for (int i = 0; i < CTL_D_COUNT; i++) drops += s->r->drops[i];
    if (!s->flood.at || t >= 2 * FLOOD_US) {     /* (nothing was going on in the minute before this) */
        ctrl_log(LOG_WARNING, "(ctrl.flood) more than 20,000 datagrams a second come that are of no use: the reading pauses, what does not fit into the buffer of the socket is lost, and peers can stay without an answer.  DNS goes on");
    } else {
        ctrl_log(LOG_WARNING, "(ctrl.flood) in the last %llu s the reading paused %llu times; %llu datagrams were read, and %llu of them dropped", (unsigned long long)(t / CTL_SEC), (unsigned long long)(s->pauses - s->flood.pauses),
                 (unsigned long long)(s->received - s->flood.received), (unsigned long long)(drops - s->flood.drops));
    }
    s->flood.at = mono;
    s->flood.pauses = s->pauses;
    s->flood.received = s->received;
    s->flood.drops = drops;
}

/* one datagram; false: there is none */
static bool udp_one(ctrl_serve_t *s, unsigned i) {
    static uint8_t b[CTL_DGRAM_RX_MAX + 1];                              /* one more than the longest: a longer datagram has a wrong length too */
    struct sockaddr_storage ss;
    socklen_t l = sizeof(ss);
    const ssize_t n = recvfrom(CTL_FD_UDP + (int)i, b, sizeof(b), MSG_DONTWAIT, (struct sockaddr *)&ss, &l);
    if (n < 0) {
        if (errno == EAGAIN || errno == EINTR) return false;
        ctrl_log(LOG_ERR, "recvfrom: %s", strerror(errno));
        serve_end(s, 1);
        return false;
    }
    ctl_addr_t src = { .family = 0 };
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *const a = (const struct sockaddr_in *)(const void *)&ss;
        src.family = 4;
        src.port = ntohs(a->sin_port);
        memcpy(src.addr, &a->sin_addr, 4);
    } else {
        const struct sockaddr_in6 *const a = (const struct sockaddr_in6 *)(const void *)&ss;
        src.family = 6;
        src.port = ntohs(a->sin6_port);
        memcpy(src.addr, &a->sin6_addr, 16);
    }
    s->received++;
#ifdef KARIDNS_CTRL_TEST
    uint64_t before = 0, after = 0;
    for (int k = 0; k < CTL_D_COUNT; k++) before += s->r->drops[k];
#endif
    ctl_resp_datagram(s->r, serve_now(), &src, &s->addr[i], b, (size_t)n);      /* (a clock reading for each: S4 depends on it) */
#ifdef KARIDNS_CTRL_TEST
    for (int k = 0; k < CTL_D_COUNT; k++) after += s->r->drops[k];
    static const uint8_t no[64] = { CTL_DATA, CTL_VERSION, CTL_SUITE };
    if (H.leak && after != before) cb_send(s, &src, &s->addr[i], no, sizeof(no));
#endif
    return true;
}

/* at most 64 datagrams from all sockets together, one of each in turn, while the governor allows it (8.4) */
static void udp_read(ctrl_serve_t *s) {
    unsigned idle = 0;
    for (int k = 0; k < CTL_GOV_BATCH && idle < s->nsock && !s->over; k++) {
        if (!ctl_gov_may_read(&s->r->budget, serve_now().mono)) return udp_pause(s, true);
        const unsigned i = s->turn;
        s->turn = (s->turn + 1) % s->nsock;
        idle = udp_one(s, i) ? 0 : idle + 1;
    }
}

/* === the loop =============================================================================================================================================================== */

static void sooner(uint64_t *t, uint64_t v) { if (v < *t) *t = v; }

/* The CPU belongs to the queries.  After 2 ms of work it leaves it for some time, as long as it has not waited for events anyway: a peer that fetches many zones brings work without an end.  Small
 * requests one after the other do not come near that, and their answers wait REST_MAX at most when somebody else brings such work */
#define REST_MAX (40 * CTL_MSEC)
static void rest(ctrl_serve_t *s) {
    struct timespec t;
    if (!s->rest_times || clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t) != 0) return;
    const uint64_t cpu = (uint64_t)t.tv_sec * CTL_SEC + (uint64_t)t.tv_nsec / 1000;
    if (cpu - s->rest_cpu < CPU_REST_WORK_US) return;
    const uint64_t due = (cpu - s->rest_cpu) * s->rest_times, left = due > s->waited ? due - s->waited : 0;
    s->rest_cpu = cpu;
    s->waited = 0;
    if (left) usleep((useconds_t)(left < REST_MAX ? left : REST_MAX));
}

void serve_turn(ctrl_serve_t *s) {
    struct kevent ev[32];
    bool udp = false, ups = false;
#ifdef KARIDNS_CTRL_TEST
    hooks_read(s->dir);
    if (H.forbidden) hook_forbidden(s);
#endif
    /* what time brings, and what the last turn has queued.  It comes before the wait, so that nothing waits for a later event */
    const ctl_now_t now = serve_now();
    uint64_t next = ctl_resp_tick(s->r, now);
    admin_tick(s, now.mono);
    if (now.mono >= s->next_check) {
        (void)sockets_ok(s);
        s->next_check = now.mono + CHECK_US;
    }
    flood_tick(s, now.mono);
    if (s->flush != FL_NONE && now.mono >= s->flush_until) {
        ctrl_log(LOG_WARNING, "the egress helper did not empty its queue within 1 s; both processes are started again");
        serve_end(s, CTL_EXIT_PARTNER);
    }
    if (s->paused && ctl_gov_may_read(&s->r->budget, now.mono)) udp_pause(s, false);
    sooner(&next, repl_go_on(s, now));
    sooner(&next, subs_go_on(s, now));
    if (kcw_go_on(s, now.mono)) next = now.mono;
    if (s->over) return;
    if (s->kcw_until) sooner(&next, s->kcw_until);
    sooner(&next, s->next_check);
    sooner(&next, admin_deadline(s));
    if (s->paused) sooner(&next, s->r->budget.paused_until);
    if (s->flush != FL_NONE) sooner(&next, s->flush_until);
    rest(s);
    const uint64_t t = serve_now().mono, wait = next > t ? next - t : 0;
    const struct timespec ts = { (time_t)(wait / CTL_SEC), (long)(wait % CTL_SEC * 1000) };
    const int n = kevent(s->kq, NULL, 0, ev, 32, &ts);
    if (wait) s->waited += serve_now().mono - t;
#ifdef KARIDNS_CTRL_TEST
    hook_waited(s, t + wait, n);
#endif
    if (n < 0 && errno != EINTR) {
        ctrl_log(LOG_ERR, "kevent: %s", strerror(errno));
        return serve_end(s, 1);
    }
    /* The order is fixed: a narrower allow-from before anything else, root before the network */
    for (int i = 0; i < n; i++) {
        if (ev[i].filter == EVFILT_PROC) serve_end(s, CTL_EXIT_PARTNER);
        else if (ev[i].filter == EVFILT_SIGNAL) serve_end(s, 0);
        else if (ev[i].ident == CTL_FD_SET) (void)sets_read(s);
    }
    for (int i = 0; i < n && !s->over; i++) {
        if (ev[i].filter == EVFILT_READ && ev[i].ident == CTL_FD_FLUSHED) flush_answer(s);
        else if (ev[i].filter == EVFILT_WRITE && ev[i].ident == CTL_FD_RECORDS) records_go_on(s);
        else if (ev[i].filter == EVFILT_READ && ev[i].ident == CTL_FD_KCW_IN) kcw_read(s);
        else if (ev[i].filter == EVFILT_READ && ev[i].ident == CTL_FD_KCR_IN) ctrl_repl_read(s->repl);
        else if (ev[i].filter == EVFILT_READ && ev[i].ident == CTL_FD_KCA_IN) ctrl_subs_read(s->subs);
    }
    for (int i = 0; i < n && !s->over; i++) {
        if (ev[i].filter != EVFILT_READ && ev[i].filter != EVFILT_WRITE) continue;
        if (ev[i].ident == CTL_FD_ADMIN) admin_accept(s);
        else if (ev[i].ident >= CTL_FD_UDP && ev[i].ident < CTL_FD_UDP + s->nsock) udp = true;
        else if (ev[i].ident == CTL_FD_UPS) ups = true;
        else if (ev[i].ident >= CTL_FD_UDP + s->nsock && !ctrl_subs_dgram(s->subs, (int)ev[i].ident, serve_now())) admin_event(s, &ev[i]);
    }
    if (udp && !s->over) udp_read(s);
    if (ups && !s->over && !ctrl_subs_sockets(s->subs, serve_now())) serve_end(s, CTL_EXIT_PARTNER);      /* (the last one: it closes descriptors that an event above can name) */
}

/* === the start (the steps of 14.3) =============================================================================================================================================== */

/* "ADDRESS#PORT" */
static bool addr_get(const char *text, ctl_addr_t *a) {
    char t[80], *end = NULL;
    const int n = snprintf(t, sizeof(t), "%s", text);
    char *const hash = strrchr(t, '#');
    if (n < 0 || (size_t)n >= sizeof(t) || !hash) return false;
    *hash = '\0';
    const long port = strtol(hash + 1, &end, 10);
    memset(a, 0, sizeof(*a));
    a->port = (uint16_t)port;
    a->family = inet_pton(AF_INET, t, a->addr) == 1 ? 4 : inet_pton(AF_INET6, t, a->addr) == 1 ? 6 : 0;
    return a->family && port > 0 && port <= 65535 && end != hash + 1 && *end == '\0' && ctl_tx_address_ok(a);
}

int serve_args(int argc, char **argv, ctrl_serve_t *s) {
    memset(s, 0, sizeof(*s));
    s->kq = s->dir = s->replay = s->adm_enroll = -1;
    for (int i = 0; i < ADMIN_CONNS; i++) s->adm[i].fd = -1;
    if (argc < 2 || strcmp(argv[0], "--link") != 0) return CTL_EXIT_USAGE;
    if (strtol(argv[1], NULL, 10) != CTL_LINK_VERSION) return CTL_EXIT_LINK;                  /* (what the rest means depends on it) */
    for (int i = 2; i + 1 < argc; i += 2) {
        const char *const k = argv[i], *const v = argv[i + 1];
        bool ok = false;
        if (strcmp(k, "--name") == 0) {
            ok = ctl_name_ok(v);
            if (ok) snprintf(s->name, sizeof(s->name), "%s", v);
        } else if (strcmp(k, "--state-dir") == 0) {
            ok = v[0] == '/' && snprintf(s->state_dir, sizeof(s->state_dir), "%s", v) < (int)sizeof(s->state_dir);
        } else if (strcmp(k, "--addr") == 0) {
            ok = s->nsock < CTL_TX_SOCKS && addr_get(v, &s->addr[s->nsock]);
            s->nsock += ok;
        } else if (strcmp(k, "--manager-pid") == 0) {
            const long pid = strtol(v, NULL, 10);
            ok = pid > 0 && pid <= INT_MAX;
            s->manager = (pid_t)pid;
        }
        if (!ok) return CTL_EXIT_USAGE;
    }
    return argc % 2 == 0 && s->name[0] && s->state_dir[0] && s->nsock && s->manager ? 0 : CTL_EXIT_USAGE;
}

static int fail(int status, const char *what) {
    ctrl_log(LOG_ERR, "%s: %s", what, strerror(errno));
    return status;
}

static int crypto_start(ctrl_serve_t *s) {
    const char *what = "libcrypto";
    int rc = ctl_crypto_new(&s->c);
    if (s->c) rc = ctl_selftest(s->c, &what);
    if (rc == CTL_OK) return 0;
    if (rc == CTL_ERR_NO_PQ) ctrl_log(LOG_CRIT, "(ctrl.selftest) %s has no ML-KEM-1024 and ML-DSA-87: OpenSSL 3.5 or later is needed.  No remote control; DNS is not affected", OpenSSL_version(OPENSSL_VERSION));
    else ctrl_log(LOG_CRIT, "(ctrl.selftest) the self-test of the algorithms failed (%s, %s).  No remote control; DNS is not affected", what, OpenSSL_version(OPENSSL_VERSION));
    return CTL_EXIT_SELFTEST;
}

/* version: that of its header, or -1 */
static int not_usable(const ctrl_serve_t *s, const char *file, int rc, int e, int version, const char *then) {
    char why[200] = "is damaged";
    if (version >= 0 && version != ST_VERSION) snprintf(why, sizeof(why), "is of format version %d, and this karidns-ctrl knows version %d only", version, ST_VERSION);
    if (rc == CTL_ERR_IO) snprintf(why, sizeof(why), "cannot be read (%s; it has to be a file of the user that karidns-ctrl runs as)", strerror(e));
    ctrl_log(LOG_CRIT, "(ctrl.state) %s in %s %s%s.  Restore it, or empty the directory and enroll the peers again", file, s->state_dir, why, then);
    return CTL_EXIT_STATE;
}

/* server.key.  It is made when there is no state at all; beside a list of peers a new key would lock all of them out without a word */
static int key_load(ctrl_serve_t *s, st_key_t *k) {
    uint8_t *b;
    size_t n;
    int version = -1;
    int rc = st_read(s->dir, "server.key", ST_KEY_LEN, &b, &n);
    const int e = errno;
    if (rc == CTL_OK) {
        rc = st_key_get(s->c, b, n, ST_SERVER_KEY, k);
        version = st_version(b, n, ST_SERVER_KEY);
        st_free(b, n);
        if (rc == CTL_OK) return 0;
    } else if (rc == CTL_ERR_NOT_FOUND) {
        rc = st_read(s->dir, "peers", ST_PEERS_MAX, &b, &n);
        if (rc == CTL_ERR_NOT_FOUND) {
            memset(k, 0, sizeof(*k));
            if (ctl_rand(k->seed, sizeof(k->seed)) == CTL_OK && save_key(s, k->seed, NULL) == CTL_OK) {
                ctrl_log(LOG_NOTICE, "a new key of this server was made in %s", s->state_dir);
                s->fresh = true;
                return 0;
            }
            ctrl_log(LOG_ERR, "(ctrl.state) cannot write server.key in %s: %s", s->state_dir, strerror(errno));
            return CTL_EXIT_STATE;
        }
        if (rc == CTL_OK) st_free(b, n);
        ctrl_log(LOG_CRIT, "(ctrl.state) %s has peers but no server.key: a new key would lock every peer out.  Restore the file, or empty the directory and enroll the peers again", s->state_dir);
        return CTL_EXIT_STATE;
    }
    return not_usable(s, "server.key", rc, e, version, "");
}

static int peers_load(ctrl_serve_t *s, ctl_now_t now) {
    uint8_t *b;
    size_t n;
    int version = -1;
    int rc = st_read(s->dir, "peers", ST_PEERS_MAX, &b, &n);
    const int e = errno;
    if (rc == CTL_ERR_NOT_FOUND) {               /* it is made together with the key, so that a file that has gone is noticed */
        if (s->fresh) (void)cb_save_peers(s);
        else ctrl_log(LOG_WARNING, "there is a server.key in %s but no peers: no peer is known, and no revoked key.  If the file was lost, restore it before peers are enrolled again", s->state_dir);
        return 0;
    }
    if (rc == CTL_OK) {
        rc = st_peers_load(s->c, b, n, s->r, now);
        version = st_version(b, n, ST_PEERS);
        st_free(b, n);
        if (rc == CTL_OK) return 0;
    }
    return not_usable(s, "peers", rc, e, version, ", and is not used in part");
}

static int state_load(ctrl_serve_t *s) {
    static uint8_t replay[CTL_REPLAY_FILE];
    static const ctl_resp_cb_t CB = { .send = cb_send, .may_send = cb_may_send, .allowed = cb_allowed, .save_peers = cb_save_peers, .save_server = cb_save_server, .write_replay = cb_write_replay, .exec = cb_exec, .session_end = cb_session_end, .log = cb_log };
    char err[PATH_MAX + 200];
    st_key_t k;
    size_t have;
    s->dir = st_dir_open(AT_FDCWD, s->state_dir, false, err, sizeof(err));
    if (s->dir < 0) {
        ctrl_log(LOG_ERR, "(ctrl.state) %s", err);
        return CTL_EXIT_STATE;
    }
    int rc = key_load(s, &k);
    if (rc) return rc;
    struct timespec res;
    const uint64_t step = clock_getres(CLOCK_MONOTONIC, &res) == 0 && res.tv_nsec > 1000000 ? (uint64_t)res.tv_nsec / 1000 : CTL_MSEC;
    const ctl_now_t now = serve_now();
    ctl_resp_cb_t cb = CB;
    cb.arg = s;
    s->bulk.c = s->c;
#ifdef KARIDNS_CTRL_TEST
    hook_bulk(s);
#endif
    cb.bulk = cb_bulk;
    s->repl = ctrl_repl_open(s->c, s->dir, CTL_FD_KCR_IN, CTL_FD_KCR_OUT, &s->bulk);
    if (!s->repl) {
        ctrl_log(LOG_ERR, "(ctrl.state) the directory spool in %s cannot be used: %s", s->state_dir, strerror(errno));
        return CTL_EXIT_STATE;
    }
    ctrl_repl_began(s->repl, s->began);
    s->subs = ctrl_subs_open(s->c, s->dir, CTL_FD_KCA_IN, CTL_FD_KCA_OUT, CTL_FD_UPS, sock_watch, s);
    if (!s->subs) {
        ctrl_log(LOG_ERR, "the protocol cannot be started");
        return 1;
    }
    rc = ctl_resp_new(&s->r, s->c, &cb, s->name, k.seed, k.have_next ? k.next : NULL, CTL_RATE_MIN, step, now);
    OPENSSL_cleanse(&k, sizeof(k));
    if (rc != CTL_OK) {
        ctrl_log(LOG_ERR, "the protocol cannot be started");
        return 1;
    }
    ctrl_repl_attach(s->repl, s->r);
    rc = peers_load(s, now);
    if (rc) return rc;
    s->replay = st_replay_open(s->dir, replay, &have);
    if (s->replay < 0) {
        ctrl_log(LOG_ERR, "(ctrl.state) replay in %s cannot be used: %s", s->state_dir, strerror(errno));
        return CTL_EXIT_STATE;
    }
    ctl_resp_load_replay(s->r, replay, have, now);
    return 0;
}

/* The manager writes the first set before it starts this process */
static int first_set(ctrl_serve_t *s) {
    const uint64_t end = serve_now().mono + FIRST_SET_MS * CTL_MSEC;
    while (!s->have_set && !s->over) {
        struct pollfd p = { .fd = CTL_FD_SET, .events = POLLIN };
        const uint64_t now = serve_now().mono;
        if (now >= end) {
            ctrl_log(LOG_ERR, "no configuration came from the manager");
            return 1;
        }
        if (poll(&p, 1, (int)((end - now) / CTL_MSEC) + 1) > 0) (void)sets_read(s);
    }
    return s->over ? s->status : 0;
}

static bool rights(int fd, const cap_rights_t *r) { return cap_rights_limit(fd, r) == 0 || errno == ENOSYS; }

/* What the libraries look up in files at the first use, and then the sandbox */
static int sandbox(ctrl_serve_t *s) {
    cap_rights_t dir, rep, kq;
    const time_t now = time(NULL);
    struct tm tm;
    uint8_t r[16];
    tzset();
    if (!gmtime_r(&now, &tm) || !strerror(ENOENT)[0] || ctl_rand(r, sizeof(r)) != CTL_OK || ctl_rand_reseed() != CTL_OK) return fail(1, "the start of the libraries");
    cap_rights_init(&dir, CAP_LOOKUP, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_CREATE, CAP_FTRUNCATE, CAP_FSYNC, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_UNLINKAT);
    cap_rights_init(&rep, CAP_PREAD, CAP_PWRITE, CAP_FSYNC);
    cap_rights_init(&kq, CAP_KQUEUE);
    if (!rights(s->dir, &dir) || !rights(s->replay, &rep) || !rights(s->kq, &kq)) return fail(1, "the rights of a descriptor cannot be limited");
#ifndef SANITIZER_BUILD
#ifdef KARIDNS_CTRL_TEST
    int arg = PROC_TRAPCAP_CTL_ENABLE;           /* a call that the sandbox refuses is a crash in a test, not an error that nobody sees */
    if (procctl(P_PID, 0, PROC_TRAPCAP_CTL, &arg) != 0) return fail(1, "PROC_TRAPCAP_CTL");
#else
    int arg = PROC_TRACE_CTL_DISABLE;            /* no debugger: the keys are in this memory */
    if (procctl(P_PID, 0, PROC_TRACE_CTL, &arg) != 0) return fail(1, "PROC_TRACE_CTL");
#endif
#endif
    if (cap_enter() == 0) return 0;
    if (errno != ENOSYS) return fail(1, "cap_enter");
    ctrl_log(LOG_ERR, "Capsicum is not available in this kernel: running WITHOUT the capability-mode sandbox");      /* (as the Backend, dns_priv_sandbox.c) */
    return 0;
}

static int events_start(ctrl_serve_t *s) {
    s->kq = kqueue();
    if (s->kq < 0) return fail(1, "kqueue");
    if (!ctrl_kcw_open(&s->kcw, CTL_FD_KCW_IN, CTL_FD_KCW_OUT)) return fail(1, "the connection to the server");
    s->kcw.more = cb_more;
    s->kcw.arg = s;
    if (!dns_parent_watch(s->kq, s->manager, NULL)) return fail(CTL_EXIT_PARTNER, "the manager");
    watch(s, SIGTERM, EVFILT_SIGNAL, EV_ADD);
    signal(SIGTERM, SIG_IGN);                    /* (the kqueue sees it all the same; one that came before ended the process) */
    watch(s, CTL_FD_SET, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_FLUSHED, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_ADMIN, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_KCW_IN, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_KCR_IN, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_KCA_IN, EVFILT_READ, EV_ADD);
    watch(s, CTL_FD_UPS, EVFILT_READ, EV_ADD);
    for (unsigned i = 0; i < s->nsock; i++) watch(s, CTL_FD_UDP + i, EVFILT_READ, EV_ADD);
    return s->over ? s->status : 0;
}

int serve_main(ctrl_serve_t *s) {
    static const int IGNORE[] = { SIGPIPE, SIGHUP, SIGINT, SIGUSR1, SIGUSR2 };
    const struct rlimit none = { 0, 0 };
    s->began = serve_now().mono;
    if (geteuid() == 0) {
        ctrl_log(LOG_ERR, "it does not run as root");
        return 1;
    }
    for (size_t i = 0; i < sizeof(IGNORE) / sizeof(IGNORE[0]); i++) signal(IGNORE[i], SIG_IGN);
    if (setrlimit(RLIMIT_CORE, &none) != 0) return fail(1, "RLIMIT_CORE");
    for (int fd = CTL_FD_SET; fd < CTL_FD_UDP + (int)s->nsock; fd++) if (fcntl(fd, F_GETFD) < 0) return fail(1, "a descriptor is missing");
    int rc = crypto_start(s);
    if (!rc) rc = state_load(s);
    if (!rc) rc = first_set(s);
    if (!rc) rc = events_start(s);
    s->rest_times = cpus_usable() >= 8 ? 0 : cpu_rest_times();      /* (with so many nobody was seen to wait for it) */
    if (!rc) rc = sandbox(s);
    if (!rc) {
        unsigned peers = 0;
        for (int i = 0; i < CTL_PEERS; i++) peers += s->r->peer[i].used;
        ctrl_log(LOG_NOTICE, "ready: remote control on %u address%s, %u peer%s; %s", s->nsock, s->nsock == 1 ? "" : "es", peers, peers == 1 ? "" : "s", OpenSSL_version(OPENSSL_VERSION));
        while (!s->over) serve_turn(s);
        rc = s->status;
    }
    ctrl_kcw_free(&s->kcw);
    ctl_resp_free(s->r);                         /* the keys are wiped */
    ctrl_repl_free(s->repl);
    ctrl_subs_free(s->subs);
    ctl_crypto_free(s->c);
    s->r = NULL;
    s->c = NULL;
    return rc;
}
