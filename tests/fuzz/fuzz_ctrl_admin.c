/*
 * fuzz_ctrl_admin.c - libFuzzer harness for the admin socket of `karidns-ctrl serve` (src/ctrld/ctrl_admin.c): the input is lines, each a command on a connection of its own, or
 * an answer to the question of an enrollment.  Every connection ends with OK or ERROR or waits for something that is known; what comes out is lines of printing characters.
 */
#include <fcntl.h>
#include <stdlib.h>

#include "../ctl_fake_pq.h"
#include "../../src/ctrld/ctrl_serve.c"
#include "../../src/ctrld/ctrl_admin.c"
#include "dns_krm.h"

#define MUST(c) do { if (!(c)) { fprintf(stderr, "line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static ctl_crypto_t *C;
static int no_save(void *arg) { (void)arg; return CTL_OK; }
static int no_server(void *arg, const uint8_t *a, const uint8_t *b) { (void)arg; (void)a; (void)b; return CTL_OK; }
static int no_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) { (void)arg; (void)off; (void)rec; return CTL_OK; }

/* The feeds of `feeds`: ctrl_repl.c itself, which has heard of two of them over its pipe.  The daemon has one from state_load() on, before the admin socket is looked at, until after its last turn, also when that
 * pipe has ended: the second one here is such a one */
static ctrl_repl_t *g_repl[2];
static ctl_resp_t *g_peers;                      /* only the names of who asks there */
static ctrl_bulk_reg_t g_reg;
static char g_top[200];
static int g_dir;
static uint8_t g_id[KRM_ID_LEN];                 /* the manifest of "one" */
static const char *const PEER[] = { "a", "web1", "behind", "silent", "never" };       /* of "one"; "a" is enrolled, and "web1" can be */
enum { NPEER = sizeof(PEER) / sizeof(PEER[0]) };

static void clean(void) {
    const int d = openat(g_dir, "spool", O_RDONLY | O_DIRECTORY);
    char *const names = d < 0 ? NULL : st_list(d);
    for (const char *n = names; n && *n; n += strlen(n) + 1) (void)unlinkat(d, n, 0);
    free(names);
    (void)unlinkat(g_dir, "spool", AT_REMOVEDIR);
    (void)rmdir(g_top);
}
static void turns(ctrl_repl_t *r, ctl_now_t now) {
    ctrl_repl_read(r);
    for (int i = 0; i < 1000 && ctrl_repl_turn(r, now) == now.mono; i++) { }
}
/* what a peer has of the feed "one", when it asks for the present manifest */
static void asks(ctrl_repl_t *r, unsigned peer, const uint8_t *has, ctl_now_t now) {
    uint8_t b[200];
    size_t n = 0;
    ctl_call_t *const k = &g_peers->rpc.call[0];
    MUST(ctl_tlv_put(b, sizeof(b), &n, CTL_T_FEED, "one", 3) == CTL_OK && (!has || ctl_tlv_put(b, sizeof(b), &n, CTL_T_MANIFEST, has, KRM_ID_LEN) == CTL_OK));
    *k = (ctl_call_t){ .used = true, .running = true, .answered = true, .peer = peer, .op = ctl_op_find(CTL_OP_REPL_HEAD) };      /* (answered: the octets of the answer go nowhere) */
    ctrl_repl_exec(r, k, now, b, n);
    MUST(!k->running);
}
static ctrl_repl_t *repl(bool ends) {
    static uint8_t b[CTL_KCR_MAX], bucket[KRM_BUCKET_MAX], root[KRM_ROOT_MAX];
    static krm_root_t at;
    static const uint8_t zone[] = "\1z\4test";
    const ctl_now_t now = serve_now();
    char names[NPEER][16], *of[NPEER];
    int in[2], out[2];
    size_t n, len;
    const char *why;
    memset(&g_reg, 0, sizeof(g_reg));
    g_reg.c = C;
    MUST(pipe2(in, O_NONBLOCK) == 0 && pipe2(out, O_NONBLOCK) == 0);
    ctrl_repl_t *const r = ctrl_repl_open(C, g_dir, in[0], out[1], &g_reg);
    MUST(r);
    ctrl_repl_attach(r, g_peers);
    for (unsigned i = 0; i < NPEER; i++) snprintf(of[i] = names[i], sizeof(names[i]), "%s", PEER[i]);
    krm_entry_t e = { .name = zone, .name_len = sizeof(zone), .serial = 1, .size = 100 };
    memset(e.id, 7, sizeof(e.id));
#define SAY(f) do { n = (f); MUST(n && write(in[1], b, n) == (ssize_t)n); } while (0)
    SAY(ctl_kcr_put_hello(b));
    SAY(ctl_kcr_put_feed(b, 0, 1, "one", of, NPEER));
    SAY(ctl_kcr_put_feed(b, 1, 2, "two", of, 2));           /* (its set is never whole) */
    SAY(ctl_kcr_put_feeds(b, 2));
    SAY(ctl_kcr_put_zone(b, 0, zone, sizeof(zone), e.serial, e.size, e.id));
    SAY(ctl_kcr_put_complete(b, 0));
#undef SAY
    turns(r, now);
    const int k = krm_bucket_of(zone, sizeof(zone));
    uint8_t id[KRM_ID_LEN];
    memset(&at, 0, sizeof(at));
    MUST(k >= 0 && krm_bucket_encode((unsigned)k, &e, 1, bucket, sizeof(bucket), &len, &why) && krm_bucket_id(bucket, len, id));
    krm_root_set(&at, (unsigned)k, id);
    MUST(krm_manifest_id(root, krm_root_encode(&at, root), g_id));
    /* "behind" is fetching it */
    ctl_bulk_desc_t d = { .chunk_size = 16384 };
    ctl_bulk_io_t io;
    void *o;
    MUST(g_reg.type[0]->type == REPL_OBJ_ROOT && g_reg.type[0]->get_open(g_reg.type[0]->arg, "behind", g_id, &d, &io, &o) == CTL_OK);
    if (ends) {
        close(in[1]);
        turns(r, now);
        turns(r, now);
        MUST(ctrl_repl_over(r, &why));
    }
    return r;
}
/* They are heard of now, but for the one that is silent: for as long as the harness runs */
static void heard(ctrl_repl_t *r) {
    const ctl_now_t now = serve_now();
    asks(r, 0, g_id, now);
    asks(r, 1, g_id, now);
    asks(r, 2, NULL, now);
    if (now.mono > 2 * REPL_SILENT) asks(r, 3, g_id, (ctl_now_t){ now.mono - REPL_SILENT - CTL_SEC, now.wall });      /* (not on a host that was started a moment ago) */
}
static void feeds_start(void) {
    const char *const tmp = getenv("TMPDIR");
    snprintf(g_top, sizeof(g_top), "%s/fuzz_admin.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    MUST(mkdtemp(g_top) && (g_dir = open(g_top, O_RDONLY | O_DIRECTORY)) >= 0 && (g_peers = calloc(1, sizeof(*g_peers))) != NULL);
    for (unsigned i = 0; i < NPEER; i++) snprintf(g_peers->peer[i].name, sizeof(g_peers->peer[i].name), "%s", PEER[i]);
    atexit(clean);
    for (int i = 0; i < 2; i++) {
        g_repl[i] = repl(i);
        heard(g_repl[i]);
        /* every state is there, and one of them fetches something */
        static const ctrl_repl_state_t WANT[NPEER + 2] = { REPL_PEER_OK, REPL_PEER_OK, REPL_PEER_BEHIND, REPL_PEER_SILENT, REPL_PEER_NEVER, REPL_PEER_NO_LIST, REPL_PEER_NO_LIST };
        ctrl_repl_row_t w;
        unsigned n = 0;
        const ctl_now_t now = serve_now();
        for (unsigned at = 0; ctrl_repl_row(g_repl[i], &at, now, &w); n++) MUST(n < NPEER + 2 && (w.state == WANT[n] || (n == 3 && now.mono <= 2 * REPL_SILENT)) && w.fetches == (n == 2));
        MUST(n == NPEER + 2);
    }
}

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
        feeds_start();
    }
    if (size > 20000) return 0;
    const ctl_now_t now = serve_now();
    memset(&s, 0, sizeof(s));
    s.adm_enroll = -1;
    s.flush = FL_NONE;
    s.repl = g_repl[size & 1];
    heard(s.repl);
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
