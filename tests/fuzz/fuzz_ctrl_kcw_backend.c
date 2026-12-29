/*
 * fuzz_ctrl_kcw_backend.c - libFuzzer harness for the Backend's end of the connection to karidns-ctrl (src/server/core/dns_ctrl_wire.c, src/ctl/ctl_kcw.c) against a karidns-ctrl that
 * has been taken over (docs/kdctl1-spec.md 14.7).
 *
 * The input is a list of steps: octets of any kind, frames that are nearly right, reading some of the answers or none, and between them what the Backend does by itself: turns,
 * operations that end later, new ceilings, time.  Whatever the peer does: one operation at most runs in a turn, the memory for answers is enough for those that have started, what is
 * written is a stream of whole frames, and no request gets two answers.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <syslog.h>
#include <unistd.h>

#include "ctl_kcw.h"
#include "dns_ctrl_enc.h"
#include "dns_ctrl_link.h"
#include "dns_utils.h"
#include "tls_msg.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

/* The two pipes: what the peer has written and the Backend has not read, and the other way round */
static uint8_t g_ask[200000], g_got[3 * 1048576];
static size_t g_nask, g_ngot, g_room;            /* g_room: so much the pipe still takes */
static int64_t g_now;
static int64_t f_mono(void) { return g_now; }
static ssize_t f_read(int fd, void *p, size_t n) {
    MUST(fd == 3 && n > 0);
    if (g_nask == 0) { errno = EAGAIN; return -1; }
    if (n > g_nask) n = g_nask;
    memcpy(p, g_ask, n);
    memmove(g_ask, g_ask + n, g_nask - n);
    g_nask -= n;
    return (ssize_t)n;
}
static ssize_t f_write(int fd, const void *p, size_t n) {
    MUST(fd == 4 && n > 0);
    if (n > g_room) n = g_room;
    if (n > sizeof(g_got) - g_ngot) n = sizeof(g_got) - g_ngot;
    if (n == 0) { errno = EAGAIN; return -1; }
    memcpy(g_got + g_ngot, p, n);
    g_ngot += n;
    g_room -= n;
    return (ssize_t)n;
}
static int f_close(int fd) { MUST(fd >= 3 && fd < 3 + CTRL_LINK_FDS); return 0; }
static int f_kevent(int kq, const struct kevent *a, int na, struct kevent *b, int nb, const struct timespec *t) { (void)kq; (void)a; (void)na; (void)b; (void)nb; (void)t; return 0; }
static int g_hand;                               /* messages of the manager that wait */
static int f_recv(int sock, void *msg, size_t len, int *fds, int max) {
    static uint32_t start;
    const uint32_t m[2] = { 0x4b434c31u, ++start };
    MUST(sock == 9 && len == sizeof(m) && max == CTRL_LINK_FDS);
    if (!g_hand) { errno = EAGAIN; return -1; }
    g_hand--;
    memcpy(msg, m, sizeof(m));
    for (int i = 0; i < CTRL_LINK_FDS; i++) fds[i] = 3 + i;      /* (nobody takes those of the feeds here: they are closed) */
    return CTRL_LINK_FDS;
}
static int f_get(int fd, cap_rights_t *r) { (void)fd; (void)r; errno = ENOSYS; return -1; }
static void f_syslog(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void f_syslog(int prio, const char *fmt, ...) {
    static char b[2000];
    va_list ap;
    (void)prio;
    va_start(ap, fmt);
    const int n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    MUST(n > 0 && n < (int)sizeof(b));
    for (int i = 0; i < n; i++) MUST(b[i] >= ' ' && b[i] < 0x7f);      /* (a zone name of the peer is in it) */
}
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) { (void)path; (void)flags; (void)mode; (void)writable; errno = ENOENT; return -1; }      /* (linked with the names of zones, never called) */
#define dns_mono_ms f_mono
#define read f_read
#define write f_write
#define close f_close
#define kevent(a, b, c, d, e, f) f_kevent(a, b, c, d, e, f)
#define tls_recv_fds f_recv
#undef cap_rights_get
#define cap_rights_get f_get
#define syslog f_syslog
#include "../../src/server/core/dns_ctrl_wire.c"
#undef read
#undef write
#undef close
#undef kevent

static ctrl_wire_t W;
static const uint8_t *D;
static size_t N;
static unsigned g_runs, g_nlater, g_next;
static uint32_t g_later[64];
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

static uint16_t op_run(void *arg, const ctrl_wire_req_t *q, ctrl_wire_answer_t *a) {
    static const uint8_t v[262144];
    const ctl_op_t *const op = ctl_op_find(q->op);
    (void)arg;
    g_runs++;
    MUST(op && op->flags & CTL_OPF_BACKEND && (op->right & W.ceiling) == op->right && ctl_name_ok(q->peer) && ctl_tlv_check(q->tlv, q->len) == CTL_OK && a->len == 0 && a->cap == op->resp_max - CTL_ENV_LEN);
    a->tlv[0] = a->tlv[a->cap - 1] = 0;          /* (it is all there) */
    ctrl_args_t g;
    const char *why;
    const uint16_t ok = ctrl_args_get(q, &g, &why);
    MUST((ok == CTL_ST_OK) == (why[0] == 0) && (ok == CTL_ST_OK || ok == CTL_ST_BAD_REQUEST) && strlen(g.zone) < sizeof(g.zone) && strlen(g.view) < sizeof(g.view) && strlen(g.pattern) < sizeof(g.pattern) &&
         strlen(g.cursor) < sizeof(g.cursor) && (ok != CTL_ST_OK || (g.limit >= 1 && g.limit <= CTRL_PAGE_MAX)));
    const uint8_t how = next();
    if (how & 1 && g_nlater) ctrl_wire_finish(&W, g_later[--g_nlater], CTL_ST_OK, NULL, 0);
    if (how & 2) ctrl_wire_ceiling(&W, next());
    if (how & 4 && q->later && g_nlater < 64) {
        g_later[g_nlater++] = q->later;
        return CTRL_WIRE_LATER;
    }
    if (how & 16) {                              /* text of the Backend as values, here with whatever is in the request */
        char text[4096];
        const size_t l = q->len < sizeof(text) ? q->len : sizeof(text) - 1;
        memcpy(text, q->tlv, l);
        text[l] = '\0';
        if (how & 32) (void)ctrl_enc_rows(a, text);
        else if (how & 64) (void)ctrl_enc_lines(a, text);
        else (void)ctrl_enc_reply(a, text);
        MUST(a->len <= a->cap && ctl_tlv_check(a->tlv, a->len) == CTL_OK);
        a->len = 0;
    }
    const size_t n = how & 8 ? a->cap - CTL_TLV_HDR : (size_t)how * 7;
    MUST(ctl_tlv_put(a->tlv, a->cap, &a->len, CTL_T_TEXT, v, n) == CTL_OK);
    return how % (CTL_ST_MAX + 1) == CTL_ST_IN_PROGRESS ? CTL_ST_OK : how % (CTL_ST_MAX + 1);
}

/* what the Backend has written on this connection is whole frames, and no request has two answers.  asked: how often each token of the harness was in a request (a changed octet can make one
 * of two) */
static uint8_t g_times[256];
static void count(const ctl_kcw_t *f, int by) {
    uint32_t slot;
    uint64_t seq;
    if (!ctl_kcw_token_get(f->env.request_id, &slot, &seq) || slot != 77 || seq >= sizeof(g_times)) return;
    MUST(by > 0 || g_times[seq] > 0);
    if (g_times[seq] < 255) g_times[seq] = (uint8_t)(g_times[seq] + by);      /* (255: too many to be sure) */
}
static void look(unsigned asked) {
    size_t at = 0;
    unsigned answers = 0;
    int n;
    ctl_kcw_t f;
    while ((n = ctl_kcw_next(g_got + at, g_ngot - at, CTL_KCW_BACKEND, at == 0, &f)) > 0) {
        at += (size_t)n;
        if (f.type != CTL_KCW_RESPONSE) continue;
        answers++;
        count(&f, -1);
    }
    MUST(n == 0 && answers <= asked);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static uint8_t frame[CTL_KCW_REQ_MAX], sent[400000];
    size_t nsent = 0;                            /* everything that was asked on this connection */
    unsigned asked = 0;
    struct kevent ev;
    if (size > 60000) return 0;
    D = data;
    N = size;
    g_nask = g_ngot = 0;
    g_room = 0;
    g_now = 1000000;
    g_runs = g_nlater = g_next = 0;
    uint8_t *const ib = W.ib, *const ob = W.ob;
    ctrl_wire_init(&W, 9, CTL_R_ALL, op_run, NULL);
    W.ib = ib;                                   /* (kept from run to run: 1 MiB) */
    W.ob = ob;
    ctrl_wire_kqueue(&W, 1);
    g_hand = 1;
    while (N) {
        const uint8_t step = next();
        size_t n = 0;
        switch (step % 10) {
            case 0:                              /* octets */
                for (n = next(); n && N; n--) g_ask[g_nask++] = next();
                break;
            case 1:
                g_nask += ctl_kcw_put_hello(g_ask + g_nask, 0);
                break;
            case 2: case 3: {                    /* a request, with TLVs of the input and perhaps an octet that is wrong */
                static const uint16_t OP[] = { CTL_OP_STATUS, CTL_OP_ZONESTATUS, CTL_OP_OBSPAGE, CTL_OP_STATS, CTL_OP_RELOAD, CTL_OP_RELOAD_ZONE, CTL_OP_NOTIFY, CTL_OP_HELLO, CTL_OP_KEY_ROTATE, 0x7777 };
                uint8_t tlv[300], token[CTL_REQID_LEN];
                size_t o = 0;
                const uint16_t op = OP[next() % 10];
                const uint8_t rights = next() | (step & 0x10 ? 0x7f : 0), z = next() % 200;
                ctl_kcw_token_put(token, 77, g_next++);
                uint8_t zone[200];
                for (int i = 0; i < z; i++) zone[i] = next();
                if (z) (void)ctl_tlv_put(tlv, sizeof(tlv), &o, step & 0x20 ? CTL_T_VIEW : CTL_T_ZONE, zone, z);
                n = ctl_kcw_put_request(frame, sizeof(frame), "peer.1", rights & CTL_R_ALL, op, 5000, token, tlv, o);
                MUST(n > 0);
                if (step & 0x40) frame[next() % n] ^= (uint8_t)(1u << next() % 8);
                memcpy(g_ask + g_nask, frame, n);
                g_nask += n;
                break;
            }
            case 4:
                g_room += (size_t)next() * (step & 0x10 ? 4096 : 16);
                break;
            case 5:
                if (g_nlater) {
                    static const uint8_t v[255 * 17];
                    static uint8_t tlv[sizeof(v) + CTL_TLV_HDR];
                    MUST(ctl_tlv_put(tlv, sizeof(tlv), &n, CTL_T_TEXT, v, next() * 17u) == CTL_OK);
                    ctrl_wire_finish(&W, g_later[--g_nlater], CTL_ST_OK, tlv, n);
                }
                break;
            case 6:
                ctrl_wire_ceiling(&W, next());
                break;
            case 7:
                g_now += next() * 200;
                break;
            case 8:
                if (step == 248) g_hand = 1;
                break;
            default:
                break;
        }
        if (g_nask > sizeof(g_ask) - 9000) return 0;
        /* one turn of the control thread */
        const unsigned runs = g_runs;
        const uint32_t link = W.link;
        EV_SET(&ev, 9, EVFILT_READ, 0, 0, 0, NULL);
        const bool fresh = g_hand > 0;
        if (fresh) g_nask = g_ngot = 0;          /* (new pipes are empty) */
        MUST(ctrl_wire_event(&W, &ev));
        if (W.link != link) nsent = 0, asked = 0;
        const size_t was = g_nask;
        if (W.in >= 0) {
            memcpy(sent + nsent, g_ask, was);
            EV_SET(&ev, 3, EVFILT_READ, 0, 0, 0, NULL);
            if (W.reading) MUST(ctrl_wire_event(&W, &ev));
            nsent += was - g_nask;
            if (nsent > sizeof(sent) / 2) return 0;
        }
        if (W.out >= 0 && W.writing) {
            EV_SET(&ev, 4, EVFILT_WRITE, 0, 0, 0, NULL);
            MUST(ctrl_wire_event(&W, &ev));
        }
        ctrl_wire_turn(&W);
        MUST(g_runs - runs <= 1 && pending(&W) + parked_room(&W) <= CTRL_WIRE_OUT && W.olen <= CTRL_WIRE_OUT && W.oat <= W.olen && W.ilen <= CTRL_WIRE_IN);
        MUST(W.in >= 0 || (W.out < 0 && pending(&W) == 0 && W.ilen == 0 && !W.greeted));
        MUST(ctrl_wire_wait_ms(&W) >= -1 && ctrl_wire_wait_ms(&W) <= CTRL_WIRE_STALL_MS);
    }
    ctl_kcw_t f;
    int n;
    memset(g_times, 0, sizeof(g_times));
    for (size_t at = 0; (n = ctl_kcw_next(sent + at, nsent - at, CTL_KCW_DAEMON, at == 0, &f)) > 0; at += (size_t)n) {
        if (f.type != CTL_KCW_REQUEST) continue;
        asked++;
        count(&f, 1);
    }
    look(asked);
    return 0;
}
