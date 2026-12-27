#ifndef CTRL_RESPONDER_H
#define CTRL_RESPONDER_H

/*
 * ctrl_responder.h - a server of the control channel for the tests of the client: the responder of src/ctl/ in a process of its own, on a real UDP socket of loopback, with its state
 * in memory and operations that answer what a test wants.  The test talks to it with text commands on a socket pair, each with its length (2 octets) before it: macOS has no
 * SOCK_SEQPACKET, and a pair of SOCK_DGRAM does not say on every system that the other side has gone, which ends the server.
 */
#pragma GCC diagnostic ignored "-Wunused-function"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ctl_hs.h"
#include "ctl_test.h"

static struct {
    /* in the test */
    pid_t pid;
    int ctl;
    uint16_t port;
    /* in the server */
    ctl_crypto_t *c;
    ctl_resp_t *r;
    ctl_resp_cb_t cb;
    int sock;
    ctl_addr_t me;
    unsigned lose;                               /* the next datagrams are lost */
    bool deaf;
    unsigned busy;                               /* so many answers BUSY */
    unsigned execs;
    ctl_call_t *held[16];
    int nheld;
    uint8_t seed[2][32];
    long wall;                                   /* its clock is so many seconds ahead */
} Z;

static ctl_now_t z_now(void) {
    struct timespec m, w;
    clock_gettime(CLOCK_MONOTONIC, &m);
    clock_gettime(CLOCK_REALTIME, &w);
    return (ctl_now_t){ (uint64_t)m.tv_sec * CTL_SEC + (uint64_t)m.tv_nsec / 1000, (uint64_t)(w.tv_sec + Z.wall) * CTL_SEC + (uint64_t)w.tv_nsec / 1000 };
}

/* one command or answer; z_get(): its length, 0: the other side has gone */
static void z_put(int fd, const char *text) {
    uint8_t b[402];
    const size_t n = strlen(text);
    CHECK(n > 0 && n <= sizeof(b) - 2);
    ctl_put16(b, (uint16_t)n);
    memcpy(b + 2, text, n);
    CHECK(send(fd, b, n + 2, 0) == (ssize_t)(n + 2));
}
static size_t z_get(int fd, char out[401]) {
    uint8_t b[402];
    size_t have = 0, want = 2;
    while (have < want) {
        const ssize_t k = recv(fd, b + have, want - have, 0);
        if (k <= 0) return 0;
        have += (size_t)k;
        if (have == 2 && want == 2) want += ctl_get16(b);
        CHECK(want > 2 && want <= sizeof(b));
    }
    memcpy(out, b + 2, want - 2);
    out[want - 2] = '\0';
    return want - 2;
}

static void z_send(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(to->port) };
    (void)arg;
    (void)from;
    memcpy(&a.sin_addr, to->addr, 4);
    (void)sendto(Z.sock, d, len, 0, (struct sockaddr *)&a, sizeof(a));
}
static int z_ok(void *arg) { (void)arg; return CTL_OK; }
static int z_save_server(void *arg, const uint8_t *a, const uint8_t *b) { (void)arg; (void)a; (void)b; return CTL_OK; }
static int z_replay(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]) { (void)arg; (void)off; (void)rec; return CTL_OK; }

static void z_u64(uint8_t *b, size_t cap, size_t *o, const char *name, uint64_t v, uint16_t tag) {
    uint8_t x[8];
    ctl_put64(x, v);
    CHECK(ctl_tlv_put_named(b, cap, o, tag, name, x, 8) == CTL_OK);
}

/* the operations.  What the answer is depends on the name of the zone */
static void z_exec(void *arg, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    static uint8_t b[200000];
    char zone[1100] = "", view[70] = "";
    size_t o = 0;
    ctl_tlv_t t;
    uint16_t st = CTL_ST_OK;
    (void)arg;
    Z.execs++;
    if (ctl_tlv_find(body, len, CTL_T_ZONE, &t)) snprintf(zone, sizeof(zone), "%.*s", (int)t.len, (const char *)t.val);
    if (ctl_tlv_find(body, len, CTL_T_VIEW, &t)) snprintf(view, sizeof(view), "%.*s", (int)t.len, (const char *)t.val);
#define TEXT(tag, s) CHECK(ctl_tlv_put(b, sizeof(b), &o, (tag), (s), strlen(s)) == CTL_OK)
#define NAMED(name, s) CHECK(ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_TEXT, (name), (s), strlen(s)) == CTL_OK)
    if (Z.busy) {
        Z.busy--;
        st = CTL_ST_BUSY;
    } else if (k->op->op == CTL_OP_STATUS) {
        const uint8_t yes = 1;
        z_u64(b, sizeof(b), &o, "zones", 12, CTL_T_NAMED_U64);
        z_u64(b, sizeof(b), &o, "big", UINT64_MAX, CTL_T_NAMED_U64);
        z_u64(b, sizeof(b), &o, "offset", (uint64_t)-5, CTL_T_NAMED_I64);
        NAMED("version", "0.8.0\x1b[31m");
        CHECK(ctl_tlv_put_named(b, sizeof(b), &o, CTL_T_NAMED_BOOL, "ready", &yes, 1) == CTL_OK);
    } else if (k->op->op == CTL_OP_OBSPAGE) {
        uint32_t from = 0, limit = 128, total = 300;
        if (ctl_tlv_find(body, len, CTL_T_CURSOR, &t) && t.len == 4) from = ctl_get32(t.val);
        if (ctl_tlv_find(body, len, CTL_T_LIMIT, &t) && ctl_get32(t.val) < limit) limit = ctl_get32(t.val);
        if (ctl_tlv_find(body, len, CTL_T_PATTERN, &t) && t.len == 4 && memcmp(t.val, "gone", 4) == 0 && from) st = CTL_ST_PRECONDITION;      /* the zones have changed between two pages */
        const bool rare = ctl_tlv_find(body, len, CTL_T_PATTERN, &t) && t.len == 4 && memcmp(t.val, "rare", 4) == 0;      /* z0 and z290: the page between them is empty */
        const bool still = ctl_tlv_find(body, len, CTL_T_PATTERN, &t) && t.len == 5 && memcmp(t.val, "still", 5) == 0;    /* no page has a zone, and the cursor stays where it is */
        uint32_t i = from;
        if (still) total = UINT32_MAX;
        for (; st == CTL_ST_OK && !still && i < total && i < from + limit; i++) {
            uint8_t rec[200];
            char name[30];
            size_t n = 0;
            if (rare && i % 290) continue;
            snprintf(name, sizeof(name), "z%u.example", i);
            CHECK(ctl_tlv_put_named(rec, sizeof(rec), &n, CTL_T_NAMED_TEXT, "zone", name, strlen(name)) == CTL_OK);
            z_u64(rec, sizeof(rec), &n, "serial", i, CTL_T_NAMED_U64);
            CHECK(ctl_tlv_put(b, sizeof(b), &o, CTL_T_RECORD, rec, n) == CTL_OK);
        }
        if (st == CTL_ST_OK && i < total) CHECK(ctl_tlv_put_u32(b, sizeof(b), &o, CTL_T_CURSOR, i) == CTL_OK);
    } else if (strcmp(zone, "hold.test") == 0) {
        if (Z.nheld < 16) Z.held[Z.nheld++] = k;
        return;
    } else if (strcmp(zone, "die.test") == 0) {
        for (int i = 0; i < CTL_SESSIONS; i++) if (Z.r->sess.s[i]) Z.r->sess.s[i]->die_at = now.mono;       /* every session ends without a word */
        return;
    } else if (strcmp(zone, "bye.test") == 0) {  /* the answer, and the end of the session right after it */
        uint8_t d[CTL_DGRAM_MAX];
        ctl_session_t *const s = k->s;
        size_t n;
        ctl_rpc_finish(&Z.r->rpc, k, now.mono, CTL_ST_OK, NULL, 0);
        for (int i = 0; i < 2; i++) {
            while ((n = ctl_session_tx(Z.c, s, now.mono, d)) > 0) z_send(NULL, &s->remote, &Z.me, d, n);
            ctl_conn_close(&s->conn, CTL_CLOSE_SHUTDOWN);
        }
        return;
    } else if (strcmp(zone, "shut.test") == 0) { /* the end of the session, and no answer */
        uint8_t d[CTL_DGRAM_MAX];
        ctl_session_t *const s = k->s;
        size_t n;
        ctl_conn_close(&s->conn, CTL_CLOSE_SHUTDOWN);
        while ((n = ctl_session_tx(Z.c, s, now.mono, d)) > 0) z_send(NULL, &s->remote, &Z.me, d, n);
        return;
    } else if (strcmp(zone, "fail.test") == 0) {
        st = CTL_ST_FAILED;
        TEXT(CTL_T_DETAIL_CODE, "zone.load.parse");
        TEXT(CTL_T_TEXT, "line 7: \"no\" \xc2\x9b\xff");
    } else if (strcmp(zone, "missing.test") == 0) {
        st = CTL_ST_NOT_FOUND;
    } else if (strcmp(zone, "name.test") == 0) {
        NAMED("Bad Name", "x");
    } else if (strcmp(zone, "twice.test") == 0) {
        NAMED("a", "x");
        z_u64(b, sizeof(b), &o, "b", 1, CTL_T_NAMED_U64);
        NAMED("a", "y");
    } else {
        char s[1400];
        snprintf(s, sizeof(s), "done: %s in %s", zone, view[0] ? view : "-");
        if (ctl_tlv_find(body, len, CTL_T_OPTIONS, &t)) strcat(s, " with options");
        if (ctl_tlv_find(body, len, CTL_T_IF_SERIAL, &t)) snprintf(s + strlen(s), 40, " if %u", ctl_get32(t.val));
        TEXT(CTL_T_TEXT, s);
    }
#undef TEXT
#undef NAMED
    ctl_rpc_finish(&Z.r->rpc, k, now.mono, st, b, o);
}

static void z_log(void *arg, int level, const char *text) { (void)arg; if (getenv("CTRL_TEST_LOG")) fprintf(stderr, "server %d: %s\n", level, text); }

static void z_command(char *q) {
    char out[400] = "ok", *w = strtok(q, " "), *name = strtok(NULL, " "), *arg = strtok(NULL, " ");
    const ctl_now_t now = z_now();
    if (strcmp(w, "enroll") == 0) {
        uint8_t f[16];
        for (int i = 0; arg && i < 16; i++) { unsigned x; CHECK(sscanf(arg + 2 * i, "%2x", &x) == 1); f[i] = (uint8_t)x; }
        CHECK(ctl_resp_enroll(Z.r, now, name, CTL_R_ALL, 10, arg ? f : NULL, NULL, out) == CTL_OK);
    } else if (strcmp(w, "waits") == 0) {
        snprintf(out, sizeof(out), "%d %s", Z.r->win.open && Z.r->win.confirmed, Z.r->win.open ? Z.r->win.suggested : "-");
    } else if (strcmp(w, "approve") == 0) {
        CHECK(ctl_resp_approve(Z.r, now, name, Z.r->win.key.h) == CTL_OK);
    } else if (strcmp(w, "cancel") == 0) {
        CHECK(ctl_resp_cancel(Z.r, now) == CTL_OK);
    } else if (strcmp(w, "revoke") == 0) {
        CHECK(ctl_resp_revoke(Z.r, name) == CTL_OK);
    } else if (strcmp(w, "remove") == 0) {
        CHECK(ctl_resp_remove(Z.r, name) == CTL_OK);
    } else if (strcmp(w, "rotate") == 0) {
        CHECK(ctl_resp_rotate_server(Z.r, false) == CTL_OK);
    } else if (strcmp(w, "finish") == 0) {
        unsigned left;
        const int rc = ctl_resp_rotate_finish(Z.r, now, name != NULL, &left);
        snprintf(out, sizeof(out), "%d %u", rc, left);
    } else if (strcmp(w, "peer") == 0) {         /* its keys and whether it has confirmed the next key of the server */
        const int i = ctl_resp_find_peer(Z.r, name);
        if (i < 0) snprintf(out, sizeof(out), "none");
        else snprintf(out, sizeof(out), "%d %d %d %02x%02x", Z.r->peer[i].state[0], Z.r->peer[i].state[1], Z.r->peer[i].next_acked, Z.r->peer[i].key[Z.r->peer[i].state[0] == CTL_KEY_ACTIVE ? 0 : 1].h[0],
                      Z.r->peer[i].key[Z.r->peer[i].state[0] == CTL_KEY_ACTIVE ? 0 : 1].h[1]);
    } else if (strcmp(w, "lose") == 0) {
        Z.lose = (unsigned)atoi(name);
    } else if (strcmp(w, "deaf") == 0) {
        Z.deaf = atoi(name);
    } else if (strcmp(w, "busy") == 0) {
        Z.busy = (unsigned)atoi(name);
    } else if (strcmp(w, "wall") == 0) {
        Z.wall = atoi(name);
    } else if (strcmp(w, "execs") == 0) {
        snprintf(out, sizeof(out), "%u", Z.execs);
        Z.execs = 0;
    } else if (strcmp(w, "handshakes") == 0) {
        snprintf(out, sizeof(out), "%llu %u", (unsigned long long)Z.r->handshakes, ctl_sesstab_count(&Z.r->sess, -1, 0));
    } else if (strcmp(w, "quota") == 0) {        /* the budget of handshakes per peer (1 a second) is full again: the tests are faster than a person */
        for (int i = 0; i < CTL_PEERS; i++) if (Z.r->peer[i].used) ctl_peer_budget_init(&Z.r->peer[i].budget, now.mono);
        for (int i = 0; i < CTL_LOCATORS; i++) if (Z.r->loc[i].used) ctl_loc_budget_init(&Z.r->loc[i].budget, now.mono);
        const uint64_t key[2] = { 1, 2 };
        ctl_budget_init(&Z.r->budget, key, now.mono);
    } else {
        CHECK(!"command");
    }
    z_put(Z.ctl, out);
}

static void z_run(void) {
    uint8_t d[CTL_DGRAM_RX_MAX + 1];
    for (;;) {
        const ctl_now_t now = z_now();
        const uint64_t next = ctl_resp_tick(Z.r, now);
        struct pollfd p[2] = { { .fd = Z.sock, .events = POLLIN }, { .fd = Z.ctl, .events = POLLIN } };
        (void)poll(p, 2, next > now.mono ? (int)((next - now.mono) / CTL_MSEC) + 1 : 0);
        if (p[1].revents) {
            char q[401];
            if (!z_get(Z.ctl, q)) exit(0);
            z_command(q);
        }
        struct sockaddr_in a;
        socklen_t l = sizeof(a);
        ssize_t n;
        while ((n = recvfrom(Z.sock, d, sizeof(d), MSG_DONTWAIT, (struct sockaddr *)&a, &l)) >= 0) {
            ctl_addr_t src = { .family = 4, .port = ntohs(a.sin_port) };
            memcpy(src.addr, &a.sin_addr, 4);
            if (Z.lose) Z.lose--;
            else if (!Z.deaf) ctl_resp_datagram(Z.r, z_now(), &src, &Z.me, d, (size_t)n);
            l = sizeof(a);
        }
    }
}

/* starts the server; its address is 127.0.0.1 and Z.port */
static void z_start(ctl_crypto_t *c) {
    int s[2];
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof(a);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    Z.sock = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(Z.sock >= 0 && bind(Z.sock, (struct sockaddr *)&a, l) == 0 && getsockname(Z.sock, (struct sockaddr *)&a, &l) == 0);
    Z.port = ntohs(a.sin_port);
    fflush(NULL);
    Z.pid = fork();
    CHECK(Z.pid >= 0);
    if (Z.pid) {
        close(s[1]);
        close(Z.sock);
        Z.ctl = s[0];
        return;
    }
    close(s[0]);
    Z.ctl = s[1];
    Z.c = c;
    Z.me = (ctl_addr_t){ .family = 4, .addr = { 127, 0, 0, 1 }, .port = Z.port };
    Z.cb = (ctl_resp_cb_t){ .send = z_send, .save_peers = z_ok, .save_server = z_save_server, .write_replay = z_replay, .exec = z_exec, .log = z_log };
    t_fill(Z.seed, sizeof(Z.seed));
    CHECK(ctl_resp_new(&Z.r, c, &Z.cb, "ns1", Z.seed[0], NULL, 100000000, CTL_MSEC, z_now()) == CTL_OK);
    z_run();
}

/* a command, and its answer (until the next call) */
static const char *z(const char *cmd) {
    static char a[401];
    struct pollfd p = { .fd = Z.ctl, .events = POLLIN };
    z_put(Z.ctl, cmd);
    CHECK(poll(&p, 1, 20000) == 1 && z_get(Z.ctl, a) > 0);
    return a;
}

static void z_stop(void) {
    int st;
    close(Z.ctl);
    CHECK(waitpid(Z.pid, &st, 0) == Z.pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}

#endif
