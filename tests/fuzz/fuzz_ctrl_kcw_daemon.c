/*
 * fuzz_ctrl_kcw_daemon.c - libFuzzer harness for karidns-ctrl's end of the connection to the Backend (src/ctrld/ctrl_kcw.c, src/ctl/ctl_kcw.c) against a Backend that has been taken over
 * (docs/kdctl1-spec.md 14.7).
 *
 * The input is a list of steps: octets of any kind, answers that are nearly right, new calls, calls whose peer has gone, a pipe that takes little.  Whatever the Backend does: a call is told
 * once, by an answer with its token or by the end of the connection, its place is free then, and what goes out is a stream of whole requests.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ctl_kcw.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static uint8_t g_in[70000], g_got[1 << 20];
static size_t g_nin, g_ngot, g_room;
static bool g_eof;
static ssize_t f_read(int fd, void *p, size_t n) {
    MUST(fd == 3 && n > 0);
    if (g_nin == 0) { if (g_eof) return 0; errno = EAGAIN; return -1; }
    if (n > g_nin) n = g_nin;
    memcpy(p, g_in, n);
    memmove(g_in, g_in + n, g_nin - n);
    g_nin -= n;
    return (ssize_t)n;
}
static ssize_t f_write(int fd, const void *p, size_t n) {
    MUST(fd == 4 && n > 0);
    if (g_eof) { errno = EPIPE; return -1; }
    if (n > g_room) n = g_room;
    if (n > sizeof(g_got) - g_ngot) n = sizeof(g_got) - g_ngot;
    if (n == 0) { errno = EAGAIN; return -1; }
    memcpy(g_got + g_ngot, p, n);
    g_ngot += n;
    g_room -= n;
    return (ssize_t)n;
}
static unsigned g_told[CTL_CALLS];
static void f_finish(ctl_rpc_t *r, ctl_call_t *c, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    const size_t i = (size_t)(c - r->call);
    MUST(i < CTL_CALLS && c->used && c->running && g_told[i] == 0 && status <= CTL_ST_MAX && ctl_tlv_check(tlv, len) == CTL_OK && CTL_ENV_LEN + len <= c->op->resp_max);
    g_told[i]++;
    ctl_rpc_finish(r, c, mono, status, tlv, len);
    MUST(!c->used && !c->running);
}
#define read f_read
#define write f_write
#define ctl_rpc_finish f_finish
#include "../../src/ctrld/ctrl_kcw.c"
#undef read
#undef write
#undef ctl_rpc_finish

static const uint8_t *D;
static size_t N;
static uint8_t next(void) { return N ? (N--, *D++) : 0; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static ctrl_kcw_t K;
    static ctl_rpc_t R;
    static uint8_t frame[CTL_KCW_RESP_HDR + 9000];
    static const uint16_t OP[] = { CTL_OP_STATUS, CTL_OP_STATS, CTL_OP_RELOAD, CTL_OP_NOTIFY, CTL_OP_OBSPAGE };
    ctl_now_t now = { CTL_SEC, CTL_SEC };
    unsigned asked = 0;
    if (size > 60000) return 0;
    D = data;
    N = size;
    g_nin = g_ngot = g_room = 0;
    g_eof = false;
    memset(g_told, 0, sizeof(g_told));
    memset(&R, 0, sizeof(R));
    MUST(ctrl_kcw_open(&K, 3, 4));
    while (N) {
        const uint8_t step = next();
        size_t n = 0;
        switch (step % 9) {
            case 0:
                for (n = next(); n && N; n--) g_in[g_nin++] = next();
                break;
            case 1:
                g_nin += ctl_kcw_put_hello(g_in + g_nin, next() & CTL_R_ALL);
                break;
            case 2:
                g_nin += ctl_kcw_put_ceiling(g_in + g_nin, next() & CTL_R_ALL);
                break;
            case 3: case 4: {                    /* a new call; ctl_rpc.c starts no more than there are places */
                size_t i = next() % CTL_CALLS;
                while (i < CTL_CALLS && R.call[i].used) i++;
                if (i == CTL_CALLS || R.backend >= CTL_BACKEND_PLACES) break;
                R.call[i] = (ctl_call_t){ .used = true, .running = true, .peer = 1, .op = ctl_op_find(OP[next() % 5]), .idem = -1, .seq = ++R.seq, .deadline = now.mono + next() * CTL_SEC };
                R.backend++;
                R.places[1]++;
                g_told[i] = 0;
                const size_t o = step & 0x80 ? sizeof(frame) - 60 - next() * 8u : 0;
                ctrl_kcw_exec(&K, &R, &R.call[i], now, "peer.1", next() & CTL_R_ALL, frame, o > CTL_KCW_REQ_MAX ? o : 0);
                asked += !g_told[i];
                break;
            }
            case 5: case 6: {                    /* an answer to a call, or nearly */
                size_t i = next() % CTL_CALLS, o = 0;
                while (i < CTL_CALLS - 1 && !R.call[i].used) i++;
                uint8_t token[CTL_REQID_LEN];
                const uint8_t wrong = next();
                static const uint8_t v[255 * 35];
                const size_t len = (size_t)next() * (wrong & 0x10 ? 35u : 1u);
                ctl_kcw_token_put(token, (uint32_t)i, R.call[i].seq + (wrong & 1));
                if (wrong & 2) token[next() % 16] ^= (uint8_t)(1u << next() % 8);
                MUST(ctl_tlv_put(frame + CTL_KCW_RESP_HDR, sizeof(frame) - CTL_KCW_RESP_HDR, &o, CTL_T_TEXT, v, len) == CTL_OK);
                ctl_kcw_put_response(frame, wrong & 4 || !R.call[i].op ? OP[next() % 5] : R.call[i].op->op, next() % (CTL_ST_MAX + 2), token, o);
                n = CTL_KCW_RESP_HDR + o;
                if (wrong & 8) frame[next() % n] ^= (uint8_t)(1u << next() % 8);
                if (g_nin + n > sizeof(g_in)) return ctrl_kcw_free(&K), 0;
                memcpy(g_in + g_nin, frame, n);
                memset(frame, 0, CTL_KCW_RESP_HDR + 6);
                g_nin += n;
                break;
            }
            case 7:
                g_room += (size_t)next() * (step & 0x10 ? 1024 : 8);
                now.mono += CTL_SEC;
                break;
            default:
                if (step == 251) g_eof = true;
                break;
        }
        if (g_nin > sizeof(g_in) - 9100) break;
        const bool over = K.over;
        if (step & 0x20) ctrl_kcw_write(&K, &R, now);
        else ctrl_kcw_read(&K, &R, now);
        unsigned running = 0;
        for (int i = 0; i < CTL_CALLS; i++) running += R.call[i].running;
        MUST(running == R.backend && running == R.places[1] && K.ilen < CTL_KCW_RESP_MAX && K.oat <= K.olen && K.olen <= CTRL_KCW_OUT);
        MUST(!K.over || (running == 0 && !K.up && !ctrl_kcw_waiting(&K)));
        MUST(!over || K.over);
    }
    /* what went out: HELLO, and requests that the Backend can read */
    ctl_kcw_t f;
    int n = 0;
    unsigned out = 0;
    for (size_t at = 0; g_ngot && (n = ctl_kcw_next(g_got + at, g_ngot - at, CTL_KCW_DAEMON, at == 0, &f)) > 0; at += (size_t)n) out += f.type == CTL_KCW_REQUEST;
    MUST(n == 0 && out <= asked);
    ctrl_kcw_free(&K);
    return 0;
}
