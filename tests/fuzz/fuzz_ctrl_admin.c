/*
 * fuzz_ctrl_admin.c - libFuzzer harness for the admin socket of `karidns-ctrl serve` (src/ctrld/ctrl_admin.c): the input is lines, each a command on a connection of its own, or
 * an answer to the question of an enrollment.  Every connection ends with OK or ERROR or waits for something that is known; what comes out is lines of printing characters.
 */
#include <fcntl.h>

#include "../ctl_fake_pq.h"
#include "../../src/ctrld/ctrl_serve.c"
#include "../../src/ctrld/ctrl_admin.c"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ctl_crypto_t *C;
static int no_save(void *arg) { (void)arg; return CTL_OK; }
static int no_server(void *arg, const uint8_t *a, const uint8_t *b) { (void)arg; (void)a; (void)b; return CTL_OK; }
static int no_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) { (void)arg; (void)off; (void)rec; return CTL_OK; }

/* what came out of a connection */
static void look(int fd) {
    static char b[ADMIN_OUT_MAX + 1];
    size_t n = 0;
    ssize_t k;
    while ((k = read(fd, b + n, ADMIN_OUT_MAX - n)) > 0) n += (size_t)k;
    for (size_t i = 0; i < n; i++) MUST(b[i] == '\n' || (b[i] >= ' ' && b[i] < 0x7f));
    MUST(n == 0 || b[n - 1] == '\n');
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static ctrl_serve_t s;
    static const uint8_t seed[32] = { 1 };
    static const ctl_resp_cb_t CB = { .save_peers = no_save, .save_server = no_server, .write_replay = no_replay };
    static char line[CTRL_ADMIN_LINE_MAX + 8];
    if (!C) {
        t_fake_pq = true;
        MUST(ctl_crypto_new(&C) != CTL_ERR);
        for (int fd = 0; fd >= 0 && fd < CTL_FD_UDP;) fd = open("/dev/null", O_RDWR);        /* the numbers of the pipes */
    }
    if (size > 20000) return 0;
    const ctl_now_t now = serve_now();
    memset(&s, 0, sizeof(s));
    s.adm_enroll = -1;
    s.flush = FL_NONE;
    s.kq = kqueue();
    for (int i = 0; i < ADMIN_CONNS; i++) s.adm[i].fd = -1;
    MUST(ctl_resp_new(&s.r, C, &CB, "ns1", seed, NULL, 100000000, CTL_MSEC, now) == CTL_OK);
    ctl_sigkey_t k;
    uint8_t loc[16] = { 7 }, other[32] = { 9 };
    MUST(ctl_sig_from_seed(C, other, &k) == CTL_OK);
    const ctl_peer_load_t p = { .name = "a", .rights = 1, .key[0] = { CTL_KEY_ACTIVE, 0, k.pk }, .loc[0] = { .used = true, .locator = loc } };
    MUST(ctl_resp_load_peer(s.r, &p, now) == 0);
    static uint8_t none[CTL_REPLAY_FILE];
    ctl_resp_load_replay(s.r, none, 0, now);

    int pair[ADMIN_CONNS] = { -1, -1, -1, -1, -1, -1, -1, -1 };
    for (size_t at = 0, i = 0; at < size; i = (i + 1) % ADMIN_CONNS) {
        const uint8_t *const nl = memchr(data + at, '\n', size - at);
        size_t n = nl ? (size_t)(nl - (data + at)) : size - at;
        if (n > CTRL_ADMIN_LINE_MAX - 2) n = CTRL_ADMIN_LINE_MAX - 2;
        admin_conn_t *const c = &s.adm[i];
        if (c->state == ADM_FREE) {
            int fd[2];
            MUST(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fd) == 0);
            if (pair[i] >= 0) close(pair[i]);
            pair[i] = fd[1];
            c->fd = fd[0];
            c->state = ADM_COMMAND;
        }
        int len = snprintf(line, sizeof(line), "%s", c->state == ADM_COMMAND ? "KCA1 " : "");
        memcpy(line + len, data + at, n);
        len += (int)n;
        line[len++] = '\n';
        struct kevent ev;
        EV_SET(&ev, c->fd, EVFILT_READ, 0, 0, 0, NULL);
        MUST(write(pair[i], line, (size_t)len) == len);
        admin_event(&s, &ev);
        MUST(c->state == ADM_FREE || c->state == ADM_ENROLL || c->state == ADM_FLUSH || c->state == ADM_CLOSING);
        s.flush = FL_NONE;
        admin_flushed(&s);
        s.r->win.confirmed = s.r->win.open;      /* a client has come */
        admin_tick(&s, serve_now().mono);
        (void)admin_deadline(&s);
        look(pair[i]);
        at += n + 1;
    }
    for (int i = 0; i < ADMIN_CONNS; i++) {
        if (s.adm[i].state != ADM_FREE) conn_close(&s, &s.adm[i]);
        if (pair[i] >= 0) close(pair[i]);
    }
    s.r->win.key.pkey = NULL;
    ctl_resp_free(s.r);
    ctl_sig_free(&k);
    close(s.kq);
    return 0;
}
