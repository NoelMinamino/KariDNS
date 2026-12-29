/* notify_tls_cases.h - NOTIFY to targets with `tls` (0.8 A3): the list of a target, its places and what "not asked" means, with this test in the place of karidns-tls (tls_peer_rig.h).  Part of
 * test_dynamic_update_engine.c */
#include "dns_tls_link.h"
#include "dns_tls_peer.h"
#include "tls_peer.h"
#include "tls_peer_rig.h"

static tls_link_t *g_nl;
static link_rig_t g_nr;
static tls_pfront_t g_nf;
static struct { tls_dial_msg_t m; int state; uint8_t req[1024]; size_t len; } g_nd[TLS_PEER_PLACES];      /* state: 0: none, 1: it has the socket, 2: up */

static void nl_up(void) {
    g_nl = link_start(&g_nr);
    assert(g_nl);
    tls_peers_link(g_nl);
    tls_pf_init(&g_nf, g_nr.mem, g_tls_cli.n);
    memset(g_nd, 0, sizeof(g_nd));
}
static void nl_down(void) {
    link_down(g_nl);
    wait_idle();
    link_rig_free(&g_nr);
    g_nl = NULL;
}
static void nl_ring(void) {
    const uint64_t bits = tls_pf_rings(&g_nf);
    for (uint32_t i = 0; i < g_nf.n; i++)
        if (bits >> i & 1) tls_bell(&g_nr.mem->place[i].wait.v, TLS_WANT_DATA, &g_nr.mem->t_rings, g_nr.xbell[i]);
}
/* karidns-tls takes the next socket: its place, or -1: none comes in ms */
static int nl_dial(int ms) {
    for (;; ms--) {
        tls_dial_msg_t m;
        int fd;
        if (tls_recv_fds(g_nr.chan, &m, sizeof(m), &fd, 1) == 1) {
            close(fd);
            const int i = tls_pf_open(&g_nf, &m);
            assert(i >= 0 && g_nd[i].state == 0);
            g_nd[i].m = m;
            g_nd[i].state = 1;
            return i;
        }
        if (ms <= 0) return -1;
        usleep(1000);
    }
}
static void nl_closed(int i) {
    for (int k = 0; k < 5000 && tls_pf_left(&g_nf, (uint32_t)i) != 1; k++) usleep(1000);
    assert(tls_pf_left(&g_nf, (uint32_t)i) == 1);
    tls_pf_close(&g_nf, (uint32_t)i);
    g_nd[i].state = 0;
}
/* The connection of place i ends */
static void nl_end(int i, tls_end_why_t why) {
    tls_pf_end(&g_nf, (uint32_t)i, why, 0);
    nl_ring();
    nl_closed(i);
}
/* It is up, and the request has come */
static void nl_request(int i) {
    tls_up_msg_t u;
    memset(&u, 0, sizeof(u));
    u.version = 0x0304;
    u.dot = 1;
    u.check = (uint8_t)g_nd[i].m.check;
    memcpy(u.addr, g_nd[i].m.addr, sizeof(u.addr));
    memcpy(u.host, g_nd[i].m.host, sizeof(u.host));
    assert(tls_pf_up(&g_nf, (uint32_t)i, &u) == 1);
    nl_ring();
    uint8_t b[TLS_R_MAX];
    int n = 0;
    for (int k = 0; k < 5000 && (n = tls_pf_request(&g_nf, (uint32_t)i, b)) == 0; k++) usleep(1000);
    assert(n >= DNS_HEADER_SIZE && (size_t)n <= sizeof(g_nd[i].req) && (b[2] >> 3 & 15) == 4 && b[5] == 1);
    memcpy(g_nd[i].req, b, g_nd[i].len = (size_t)n);
    g_nd[i].state = 2;
}
static int nl_zone(int i) { return atoi((const char *)g_nd[i].req + DNS_HEADER_SIZE + 2); }
static void nl_answer(int i, int beh) {
    uint8_t out[1024];
    const size_t n = make_answer(g_nd[i].req, g_nd[i].len, beh, &nt_key, &nt_wrong, out, sizeof(out));
    assert(tls_pf_data(&g_nf, (uint32_t)i, out, (uint32_t)n) == 1);
    nl_ring();
    nl_closed(i);
}
/* Until there are so many exchanges (threads that end say so a moment later) */
static bool nt_flight(int n) {
    for (int i = 0; i < 6000 && notify_tcp_in_flight() != n; i++) usleep(1000);
    if (notify_tcp_in_flight() != n) printf("  %d in flight, not %d\n", notify_tcp_in_flight(), n);
    return notify_tcp_in_flight() == n;
}
static int g_nl_closed;
/* All that waits for TLS is answered; how many that were, and the zones in the order in which they came */
static int nl_answer_all(int *zones, int max) {
    int n = 0;
    for (int quiet = 0; quiet < 20;) {                     /* (what is in flight comes, or ends and makes room for others: a busy host takes its time) */
        const int i = nl_dial(300);
        if (i < 0) {
            if (notify_tcp_in_flight() == 0) {
                notify_retransmit_due(time(NULL));
                if (notify_tcp_in_flight() == 0) break;
            }
            quiet++;
            continue;
        }
        quiet = 0;
        n++;
        nl_request(i);
        if (n <= max) zones[n - 1] = nl_zone(i);
        nl_answer(i, PB_OK);
        for (; g_nl_closed < atomic_load(&g_peer_n) - 20; g_nl_closed++) {      /* (the other ends of the mock broker) */
            close(atomic_load(&g_peer_fd[g_nl_closed]));
            atomic_store(&g_peer_fd[g_nl_closed], -2);
        }
        notify_retransmit_due(time(NULL));
    }
    wait_idle();
    return n;
}

/* peer_open() and what goes through it, for a transfer: what is asked of karidns-tls comes from the configuration in force, and what it says is compared with that */
static struct { peer_via_t via; peer_conn_t *c; peer_fail_t no; _Atomic bool done; } g_po;
static void *po_thread(void *arg) {
    (void)arg;
    struct sockaddr_storage to = { .ss_family = AF_INET };
    memcpy(&((struct sockaddr_in *)&to)->sin_addr, "\xc0\x00\x02\x09", 4);
    const tcp_sockopts_t o = { .connect_timeout_ms = 3000 };
    g_po.c = peer_open(&g_po.via, &to, &o, PEER_FOR_TRANSFER, &g_po.no);
    atomic_store(&g_po.done, true);
    return NULL;
}
static pthread_t po_start(const char *name) {
    pthread_t t;
    g_po.via = (peer_via_t){ .way = PEER_TLS };
    snprintf(g_po.via.tls, sizeof(g_po.via.tls), "%s", name);
    atomic_store(&g_po.done, false);
    assert(pthread_create(&t, NULL, po_thread, NULL) == 0);
    return t;
}
static bool po_is(pthread_t t, peer_why_t why, int tls) {
    pthread_join(t, NULL);
    if (g_po.no.why != why || g_po.no.tls != tls) printf("  %d (%s), %d\n", g_po.no.why, g_po.no.text ? g_po.no.text : "-", g_po.no.tls);
    return g_po.no.why == why && g_po.no.tls == tls && (why == PEER_OPENED) == (g_po.c != NULL) && (why == PEER_OPENED || strlen(g_po.no.text) > 5);
}
extern int64_t g_peer_test_ahead_ms;
/* The connection of place i is up, as it was wanted, and the caller of peer_open() closes it */
static void po_up(pthread_t t, int i) {
    tls_up_msg_t u;
    memset(&u, 0, sizeof(u));
    u.version = 0x0304;
    u.dot = 1;
    u.check = (uint8_t)g_nd[i].m.check;
    memcpy(u.addr, g_nd[i].m.addr, sizeof(u.addr));
    memcpy(u.host, g_nd[i].m.host, sizeof(u.host));
    assert(tls_pf_up(&g_nf, (uint32_t)i, &u) == 1);
    nl_ring();
    assert(po_is(t, PEER_OPENED, 0));
    peer_close(g_po.c);
    nl_closed(i);
}
static void test_peer_tls(void) {
    printf("[TEST] a connection to a primary over TLS...\n");
    static tls_profile_t prof[2];
    static tcp_stream_ctx_t ctx;
    static const char *const X = "192.0.2.60";
    strcpy(prof[0].name, "named");
    prof[0].ca_file = (char *)(uintptr_t)"/ca.pem";
    prof[0].remote_hostname = (char *)(uintptr_t)"primary.example.test";
    prof[0].words = TLS_W_CA | TLS_W_NAME;
    strcpy(prof[1].name, "plain");
    peers_reset();
    (void)nt_setup(&X, 1, false, false, 0);
    nt_cfg.tls_profiles = prof;
    nt_cfg.tls_profile_count = 2;
    assert(po_is(po_start("other"), PEER_NO_TLS, 0) && atomic_load(&g_peer_n) == 0);      /* a name that is gone: no connection at all */
    assert(po_is(po_start("named"), PEER_LATER, TLS_E_LINK) && atomic_load(&g_peer_n) == 0);
    nl_up();
    g_tls_cli.wanted = false;
    assert(po_is(po_start("named"), PEER_NO_TLS, 0) && atomic_load(&g_peer_n) == 0);      /* the server was started without a tls for its peers */
    g_tls_cli.wanted = true;
    g_tls_cli.off = true;
    assert(po_is(po_start("named"), PEER_NO_TLS, 0) && atomic_load(&g_peer_n) == 0);
    g_tls_cli.off = false;
    /* what is asked */
    pthread_t t = po_start("NAMED");
    int i = nl_dial(3000);
    assert(i >= 0 && i < 32 && g_nd[i].m.check == TLS_CHECK_CA_NAME && strcmp(g_nd[i].m.host, "primary.example.test") == 0 && g_nd[i].m.ca_path == calc_fnv1a_str("/ca.pem"));
    assert(peer_wait(0) >= 0);                             /* (what the broker was asked is written before that) */
    assert(g_nd[i].m.v6 == 0 && memcmp(g_nd[i].m.addr, "\xc0\x00\x02\x09", 4) == 0 && g_peer_opts[0].for_tls == 1 && g_peer_opts[0].connect_timeout_ms == 3000);
    /* it says that it checked something else: refused, and nothing was sent */
    tls_up_msg_t u;
    memset(&u, 0, sizeof(u));
    u.version = 0x0304;
    u.dot = 1;
    u.check = TLS_CHECK_NONE;
    memcpy(u.addr, g_nd[i].m.addr, sizeof(u.addr));
    assert(tls_pf_up(&g_nf, (uint32_t)i, &u) == 1);
    nl_ring();
    assert(po_is(t, PEER_NO_TLS, TLS_E_CHECKED));
    nl_closed(i);
    /* what is wrong with the peer, and what is not its fault */
    static const struct { tls_end_why_t end; peer_why_t why; } ends[] = { { TLS_E_CHAIN, PEER_NO_TLS }, { TLS_E_FILES, PEER_NO_TLS }, { TLS_E_SETTINGS, PEER_LATER }, { TLS_E_TIME, PEER_NO_TLS } };
    for (size_t k = 0; k < sizeof(ends) / sizeof(ends[0]); k++) {
        t = po_start("plain");
        i = nl_dial(3000);
        assert(i >= 0 && g_nd[i].m.check == TLS_CHECK_NONE && g_nd[i].m.host[0] == '\0' && g_nd[i].m.ca_path == 0);
        tls_pf_end(&g_nf, (uint32_t)i, ends[k].end, 7);
        nl_ring();
        assert(po_is(t, ends[k].why, (int)ends[k].end) && g_po.no.note == 7);
        nl_closed(i);
    }
    /* open: the request, the answers, the idle time, the time that a transfer may take, and the end */
    static uint8_t msg[2 + 40] = { 0, 40, 1, 2, 4 << 3, 0, 0, 1 };      /* (nl_request() wants a NOTIFY) */
    for (int k = 0; k < 3; k++) {
        t = po_start("named");
        i = nl_dial(3000);
        assert(i >= 0);
        memset(&u, 0, sizeof(u));
        u.version = 0x0304;
        u.dot = 1;
        u.check = (uint8_t)g_nd[i].m.check;
        memcpy(u.addr, g_nd[i].m.addr, sizeof(u.addr));
        memcpy(u.host, g_nd[i].m.host, sizeof(u.host));
        assert(tls_pf_up(&g_nf, (uint32_t)i, &u) == 1);
        nl_ring();
        assert(po_is(t, PEER_OPENED, 0));
        uint8_t check = 0;
        assert(strcmp(peer_over(g_po.c, &check), " over TLS (tls 'named', verified: primary.example.test)") == 0 && check == TLS_CHECK_CA_NAME);
        peer_timeout(g_po.c, 1, true);
        assert(!peer_send(g_po.c, msg, 2));                /* (nothing in it) */
        assert(peer_send(g_po.c, msg, sizeof(msg)));
        uint8_t b[TLS_R_MAX];
        int n = 0;
        for (int w = 0; w < 5000 && (n = tls_pf_request(&g_nf, (uint32_t)i, b)) == 0; w++) usleep(1000);
        assert(n == 40 && memcmp(b, msg + 2, 40) == 0);
        uint8_t *got = NULL;
        uint16_t len = 0;
        memset(&ctx, 0, sizeof(ctx));
        assert(tls_pf_data(&g_nf, (uint32_t)i, msg + 2, 40) == 1);
        nl_ring();
        assert(peer_read(g_po.c, &ctx, &got, &len) == 1 && len == 40 && memcmp(got, msg + 2, 40) == 0);
        const int64_t t0 = dns_mono_ms();
        if (k == 0) {
            assert(peer_read(g_po.c, &ctx, &got, &len) == 0 && peer_end_text(g_po.c) == NULL);      /* idle for a second: as over TCP */
        } else if (k == 1) {
            peer_timeout(g_po.c, 60, true);
            ctx.read_deadline = time(NULL) + 1;
            assert(peer_read(g_po.c, &ctx, &got, &len) == 0);
        } else {
            tls_pf_end(&g_nf, (uint32_t)i, TLS_E_REFUSED, 0);
            nl_ring();
            assert(peer_read(g_po.c, &ctx, &got, &len) == -1 && strstr(peer_end_text(g_po.c), "our certificate"));
        }
        assert(dns_mono_ms() - t0 < 20000);                /* (a second, or two) */
        peer_done(g_po.c);
        nl_closed(i);
        assert((peer_end_text(g_po.c) != NULL) == (k == 2) && !peer_send(g_po.c, msg, sizeof(msg)));      /* (the place is given back, and the reason is still known) */
        peer_close(g_po.c);
    }
    /* all places are in use: it waits a moment for one, before it opens a connection and after that */
    tls_peer_t *held[32];
    int why;
    for (int k = 0; k < 32; k++) assert((held[k] = tls_peer_take(false, false, &why)) != NULL);
    const int conns = atomic_load(&g_peer_n);
    assert(po_is(po_start("plain"), PEER_LATER, TLS_E_FULL) && atomic_load(&g_peer_n) == conns);
    t = po_start("plain");
    usleep(50000);
    assert(atomic_load(&g_peer_n) == conns && !atomic_load(&g_po.done));
    tls_peer_give(held[7]);
    assert((i = nl_dial(3000)) == 7);
    nl_end(i, TLS_E_NO_TLS);
    assert(po_is(t, PEER_NO_TLS, TLS_E_NO_TLS));
    for (int k = 0; k < 32; k++)
        if (k != 7) tls_peer_give(held[k]);
    /* other settings for a minute are a failure, whatever other statements do meanwhile; and a time that nobody has asked about for a while is an old one */
    for (int k = 0; k < 9; k++) {
        t = po_start("NameD");
        assert((i = nl_dial(3000)) >= 0);
        tls_pf_end(&g_nf, (uint32_t)i, TLS_E_SETTINGS, 0);
        nl_ring();
        assert(po_is(t, k == 7 ? PEER_NO_TLS : PEER_LATER, TLS_E_SETTINGS));
        nl_closed(i);
        t = po_start("plain");
        assert((i = nl_dial(3000)) >= 0);
        po_up(t, i);
        g_peer_test_ahead_ms += k == 7 ? 11000 : 9000;
    }
    t = po_start("named");
    assert((i = nl_dial(3000)) >= 0);
    po_up(t, i);
    for (int c = 0; c <= TLS_CHECK_SYSTEM_NAME; c++) assert(strcmp(peer_check_text((uint8_t)c), "?") == 0 ? c == 0 : c != 0);
    /* verified by the address, as the log says it */
    prof[1].words = TLS_W_CA;
    prof[1].ca_file = (char *)(uintptr_t)"/ca.pem";
    t = po_start("plain");
    i = nl_dial(3000);
    assert(i >= 0 && g_nd[i].m.check == TLS_CHECK_CA_ADDR);
    memset(&u, 0, sizeof(u));
    u.version = 0x0304;
    u.dot = 1;
    u.check = TLS_CHECK_CA_ADDR;
    memcpy(u.addr, g_nd[i].m.addr, sizeof(u.addr));
    assert(tls_pf_up(&g_nf, (uint32_t)i, &u) == 1);
    nl_ring();
    assert(po_is(t, PEER_OPENED, 0) && strcmp(peer_over(g_po.c, NULL), " over TLS (tls 'plain', verified: 192.0.2.9)") == 0);
    peer_close(g_po.c);
    nl_closed(i);
    /* what TLS has refused: a line a minute for a peer, a statement and a reason, with the number; another reason, statement or peer has its own */
    const peer_fail_t old = { .why = PEER_NO_TLS, .text = "its certificate has expired", .tls = TLS_E_EXPIRED, .note = 1796119200 }, name = { .why = PEER_NO_TLS, .text = "its name", .tls = TLS_E_NAME, .note = 1796119200 };
    g_log_tls = 0;
    for (int k = 0; k < 1000; k++) peer_tls_refused(true, "a.example.", "192.0.2.1 port 853", "x", &old);
    assert(g_log_tls == 1 && strstr(g_log_tls_line, "primary 192.0.2.1 port 853 (tls 'x') is not used: its certificate has expired (valid until 2026-12-01 10:00:00 UTC)") && !strstr(g_log_tls_line, "times"));
    peer_tls_refused(true, "a.example.", "192.0.2.1 port 853", "x", &name);
    assert(g_log_tls == 2 && !strstr(g_log_tls_line, "valid"));
    peer_tls_refused(true, "a.example.", "192.0.2.1 port 853", "y", &old);
    peer_tls_refused(true, "a.example.", "192.0.2.2 port 853", "x", &old);
    peer_tls_refused(false, "a.example.", "192.0.2.1 port 853", "x", &old);
    assert(g_log_tls == 5 && strstr(g_log_tls_line, "gets no NOTIFY"));
    g_peer_test_ahead_ms += 61000;
    peer_tls_refused(true, "b.example.", "192.0.2.1 port 853", "x", &old);
    assert(g_log_tls == 6 && strstr(g_log_tls_line, "zone b.example.:") && strstr(g_log_tls_line, "(1000 times since the last line)"));
    peer_tls_refused(true, "a.example.", "192.0.2.3 port 853", "x", &(peer_fail_t){ .why = PEER_NO_TLS, .text = "t", .tls = TLS_E_EXPIRED, .note = UINT64_MAX });
    assert(g_log_tls == 7 && !strstr(g_log_tls_line, "valid"));
    for (int k = 0; k < 500; k++) {                        /* more than there is room for: some of them share a line */
        char at[40];
        snprintf(at, sizeof(at), "192.0.2.%d port %d", k % 250, 853 + k);
        peer_tls_refused(true, "a.example.", at, "x", &old);
    }
    assert(g_log_tls > 40 && g_log_tls < 100);
    g_peer_test_ahead_ms += 11 * 60 * 1000;                /* ... until the old ones are forgotten */
    const int l0 = g_log_tls;
    peer_tls_refused(true, "a.example.", "198.51.100.1 port 853", "x", &old);
    assert(g_log_tls == l0 + 1 && !strstr(g_log_tls_line, "times"));      /* (its number begins again) */
    /* no connection: that is the peer's, and karidns-tls hears nothing of it */
    atomic_store(&g_broker_on, 0);
    assert(po_is(po_start("named"), PEER_UNREACHABLE, 0) && nl_dial(20) == -1);
    atomic_store(&g_broker_on, 1);
    nl_down();
    /* it does not run: that is no failure, and after a minute a line says how many wait for it */
    g_log_tls = 0;
    for (int k = 0; k < 5; k++) assert(po_is(po_start("named"), PEER_LATER, TLS_E_LINK));
    assert(g_log_tls == 0);
    g_peer_test_ahead_ms += 61000;
    for (int k = 0; k < 5; k++) assert(po_is(po_start("named"), PEER_LATER, TLS_E_LINK));
    assert(g_log_tls == 1 && strstr(g_log_tls_line, "karidns-tls has not run for 6") && strstr(g_log_tls_line, " 6 times"));
    g_peer_test_ahead_ms += 61000;                         /* ... also when it is known before that a try is of no use */
    assert(peer_tls_waits(true) && peer_tls_waits(false) && g_log_tls == 2);
    /* the time begins again when it has run, also when no connection came of that: the peer cannot be reached, or somebody has only looked whether there is a place */
    for (int round = 0; round < 2; round++) {
        nl_up();
        atomic_store(&g_broker_on, 0);
        assert(round ? !peer_tls_waits(true) : po_is(po_start("named"), PEER_UNREACHABLE, 0));
        atomic_store(&g_broker_on, 1);
        nl_down();
        g_peer_test_ahead_ms += 61000;
        assert(po_is(po_start("named"), PEER_LATER, TLS_E_LINK) && g_log_tls == 2);
    }
    nt_teardown();
    peers_reset();
    printf("  -> a connection to a primary over TLS passed.\n");
}

/* After a reload nothing of an older configuration goes out: not in clear text to a target that has a `tls` now, nor with a tls statement that it does not have any more */
static peer_via_t g_conf_via[2];           /* how the targets g_conf_ip are reached now */
static const char *const *g_conf_ip;
static int g_conf_n;
static bool g_conf_later;                  /* the zones cannot be looked at */
static int g_conf_off = -1;                /* ... this one alone */
static void nt_conf(zone_db_entry_t *z, int i) {
    static char name[24];
    snprintf(name, sizeof(name), "z%d.example.", i);
    for (int k = 0; k < g_conf_n; k++) {
        nt_an[k].ip = (char *)(uintptr_t)g_conf_ip[k];
        nt_an[k].via = g_conf_via[k];
    }
    tzx(&nt_zone)->also_notify_count = g_conf_n;
    z->domain = nt_zone.domain = name;
    send_notify_to_all(z);
    z->domain = nt_zone.domain = "tcp.example.";
}
static bool nt_conf_again(const char *view, const char *zone) {
    (void)view;
    if (g_conf_later || atoi(zone + 1) == g_conf_off) return false;
    nt_conf(g_again_z, atoi(zone + 1));
    return true;
}
static zone_db_entry_t *nt_conf_setup(const char *const *ip, int n, int retries) {
    static tls_profile_t prof[2];
    strcpy(prof[0].name, "x");
    strcpy(prof[1].name, "y");
    g_again_z = nt_setup(ip, n, true, false, retries);
    nt_cfg.tls_profiles = prof;
    nt_cfg.tls_profile_count = 2;
    nt_cfg.generation = 1;
    g_conf_ip = ip;
    g_conf_n = n;
    g_conf_later = false;
    for (int k = 0; k < 2; k++) g_conf_via[k] = (peer_via_t){ .way = PEER_PLAIN };
    return g_again_z;
}
static void test_notify_reload_way(void) {
    printf("[TEST] NOTIFY: a reload that gives a target another way...\n");
    static const char *const tcp[4][2] = { { "192.0.2.81", "192.0.2.82" }, { "192.0.2.83", "192.0.2.84" }, { "192.0.2.86", "192.0.2.87" }, { "192.0.2.88", "192.0.2.89" } }, *const udp[] = { "198.51.100.81", "198.51.100.82" }, *const one[] = { "192.0.2.85" };
    static const peer_via_t x = { .way = PEER_TLS, .tls = "x" }, y = { .way = PEER_TLS, .tls = "y" };
    uint8_t req[1024];
    int i;
    nl_up();
    /* two targets with NOTIFYs in flight and in their lists, and one of them gets a `tls`: the one that the reload looks at first, or the other.  What was in flight has been answered,
     * and nobody has noticed yet (so there are places for what waits as soon as somebody looks: in the middle of the reload); or it is in the first of its two attempts */
    for (int round = 0; round < 4; round++) {
        const int which = round & 1;
        const bool answered = round < 2;
        zone_db_entry_t *const z = nt_conf_setup(tcp[round], 2, 0);
        const int first = atomic_load(&g_peer_n), last = atoi(strrchr(tcp[round][which], '.') + 1);
        for (i = 0; i < 10; i++) nt_conf(z, i);
        assert(nt_flight(8));                              /* (4 for each) */
        for (i = 0; i < 8; i++) assert(peer_wait(first + i) >= 0);
        for (i = 0; answered && i < 8; i++) peer_serve(first + i, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
        if (answered) wait_idle();
        nt_cfg.generation = 2;
        g_conf_via[which] = x;
        notify_again_by(nt_conf_again);
        notify_tcp_reload();
        for (i = first; !answered && i < first + 8; i++) { /* the first attempts fail */
            const int fd = atomic_load(&g_peer_fd[i]);
            atomic_store(&g_peer_fd[i], -2);
            close(fd);
        }
        int clear = 0, tls = 0;
        for (int next = first + 8, idle = 0; idle < 200; idle++) {
            for (; next < atomic_load(&g_peer_n); next++) {
                assert(peer_wait(next) >= 0);              /* (what is known of it is written before that) */
                if (g_peer_opts[next].for_tls) continue;
                if (g_peer_last[next] == last) printf("  in clear text to a target with a tls, round %d\n", round);
                assert(g_peer_last[next] != last);         /* never in clear text to the one that has a `tls` */
                peer_serve(next, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
                clear++;
                idle = 0;
            }
            if ((i = nl_dial(5)) >= 0) {
                assert(g_nd[i].m.addr[3] == last && strcmp(g_nd[i].m.profile, "x") == 0);
                nl_request(i);
                nl_answer(i, PB_OK);
                tls++;
                idle = 0;
            }
            notify_retransmit_due(time(NULL));
        }
        if (clear != tls || tls != (answered ? 6 : 10)) printf("  %d in clear text, %d over TLS\n", clear, tls);
        assert(clear == tls && tls == (answered ? 6 : 10));      /* and nothing is lost */
        nt_teardown();
    }
    /* another tls statement, while the NOTIFY is on its way: karidns-tls has the new settings already, so it comes back, and then the new statement counts */
    zone_db_entry_t *z = nt_conf_setup(one, 1, 0);
    g_conf_via[0] = x;
    nt_conf(z, 1);
    assert((i = nl_dial(3000)) >= 0 && strcmp(g_nd[i].m.profile, "x") == 0);
    nt_cfg.generation = 2;
    g_conf_via[0] = y;
    notify_again_by(nt_conf_again);
    notify_tcp_reload();
    nl_end(i, TLS_E_SETTINGS);
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    assert((i = nl_dial(3000)) >= 0 && strcmp(g_nd[i].m.profile, "y") == 0);
    nl_request(i);
    nl_answer(i, PB_OK);
    wait_idle();
    nt_teardown();
    /* a reload each time before the first of the two attempts fails: these are failures all the same, and it is seen that the target is quiet.  (Else its list holds up the zones of the others) */
    static const char *const dead[] = { "192.0.2.90" };
    z = nt_conf_setup(dead, 1, 0);
    int dead0 = atomic_load(&g_peer_n);
    for (i = 0; i < 12; i++) nt_conf(z, i);
    for (int round = 0; round < 3; round++) {
        if (!nt_flight(round < 2 ? 4 : 1)) printf("  round %d\n", round);
        const int n = round < 2 ? 4 : 1;
        assert(notify_tcp_in_flight() == n);
        for (i = 0; i < n; i++) assert(peer_wait(dead0 + i) >= 0);      /* (all of them are in their first attempt) */
        nt_cfg.generation++;
        notify_again_by(nt_conf_again);
        notify_tcp_reload();
        for (i = 0; round < 2 && i < n; i++) close(atomic_exchange(&g_peer_fd[dead0 + i], -2));
        if (round < 2) wait_idle();
        dead0 += n;
        if (round < 2) notify_retransmit_due(time(NULL));
    }
    atomic_store(&g_broker_on, 0);
    g_conf_n = 0;                                          /* (it is gone: so is what waits for it) */
    nt_cfg.generation++;
    notify_again_by(nt_conf_again);
    notify_tcp_reload();
    for (i = 0; i < PEERS_MAX; i++)
        if (i < atomic_load(&g_peer_n) && g_peer_last[i] == 90 && atomic_load(&g_peer_fd[i]) >= 0) close(atomic_exchange(&g_peer_fd[i], -2));
    wait_idle();
    notify_retransmit_due(time(NULL));
    assert(notify_tcp_in_flight() == 0);
    atomic_store(&g_broker_on, 1);
    nt_teardown();
    /* UDP: its next message.  One target has a `tls` now, the other is as it was, then gone; and a zone that cannot be looked at waits */
    nt_dgram_t dg[4];
    size_t dl[4];
    time_t now = time(NULL) + 100;
    z = nt_conf_setup(udp, 2, 5);
    nt_drain_ipc(dg, dl, 4);
    const int conns = atomic_load(&g_peer_n);
    nt_conf(z, 1);
    assert(nt_drain_ipc(dg, dl, 4) == 2);
    nt_cfg.generation = 2;
    g_conf_via[0] = x;
    notify_again_by(nt_conf_again);
    notify_tcp_reload();
    notify_retransmit_due(now += 10);
    assert(nt_drain_ipc(dg, dl, 4) == 1 && ((const struct sockaddr_in *)&((udp_ipc_t *)dg[0].b)->client_addr)->sin_addr.s_addr == inet_addr(udp[1]));
    assert((i = nl_dial(3000)) >= 0 && g_nd[i].m.addr[3] == 81 && atomic_load(&g_peer_n) == conns + 1);
    nl_request(i);
    nl_answer(i, PB_OK);
    wait_idle();
    nt_cfg.generation = 3;
    g_conf_later = true;
    notify_retransmit_due(now += 10);
    assert(nt_drain_ipc(dg, dl, 4) == 0);
    g_conf_later = false;
    notify_retransmit_due(now += 10);
    assert(nt_drain_ipc(dg, dl, 4) == 1);
    nt_cfg.generation = 4;
    g_conf_n = 1;
    notify_retransmit_due(now += 10);
    notify_retransmit_due(now += 10);
    assert(nt_drain_ipc(dg, dl, 4) == 0 && nl_dial(20) == -1 && atomic_load(&g_peer_n) == conns + 1);
    nt_teardown();
    /* the next NOTIFY of the zone goes over TLS (the settings of a database zone, without a reload): the one before goes on over UDP no more */
    z = nt_conf_setup(udp, 1, 5);
    nt_conf(z, 3);
    assert(nt_drain_ipc(dg, dl, 4) == 1);
    g_conf_via[0] = x;
    nt_conf(z, 3);
    assert((i = nl_dial(3000)) >= 0);
    nl_request(i);
    nl_answer(i, PB_OK);
    wait_idle();
    notify_retransmit_due(now += 10);
    assert(nt_drain_ipc(dg, dl, 4) == 0);
    nt_teardown();
    /* the time of a NOTIFY is for the handshake too */
    nt_tcp_timeout = 1;
    z = nt_conf_setup(one, 1, 0);
    g_conf_via[0] = x;
    nt_conf(z, 2);
    assert((i = nl_dial(3000)) >= 0 && nt_flight(0));      /* (nt_flight() waits for 6 s, a handshake may take 12) */
    nl_closed(i);
    nt_tcp_timeout = 0;
    notify_retransmit_due(time(NULL));
    nt_teardown();
    nl_down();
    g_notify_test_ahead_ms += 120000;
    notify_retransmit_due(time(NULL));
    peers_reset();
    printf("  -> a reload that gives a target another way passed.\n");
}

/* What waits for something else than a place of its target holds up nobody: neither the zones that have not been notified yet (they can be what it waits for: a table that is full), nor the others of its target */
static bool nt_serve_all(int *next, int want) {            /* so many exchanges are answered, however long the host takes, and then no more come */
    uint8_t req[1024];
    int n = 0;
    for (int idle = 0; idle < (n < want || notify_tcp_in_flight() != 0 ? 3000 : 60); idle++) {
        for (; *next < atomic_load(&g_peer_n); ++*next, n++, idle = 0) {
            assert(peer_wait(*next) >= 0);
            peer_serve(*next, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
        }
        usleep(3000);
        notify_retransmit_due(time(NULL));
    }
    if (n != want) printf("  %d exchanges, not %d\n", n, want);
    return n == want;
}
static void test_notify_put_off(void) {
    printf("[TEST] NOTIFY: what waits for something else holds up nobody...\n");
    static const char *const slow[] = { "192.0.2.97" }, *const udp[] = { "198.51.100.97" }, *const over[] = { "192.0.2.98" };
    static const peer_via_t x = { .way = PEER_TLS, .tls = "x" };
    zone_db_entry_t *z = nt_conf_setup(slow, 1, 0);
    int next = atomic_load(&g_peer_n);
    g_notify_test_stands_ms = dns_mono_ms();
    for (int i = 0; i < 44; i++) nt_conf(z, i);
    for (int i = 0; i < 4; i++) assert(peer_wait(next + i) >= 0);         /* (they are on their way before the reload) */
    assert(notify_tcp_in_flight() == 4 && !notify_room(time(NULL)));      /* (40 wait for the target, which is slow and not late: the zones that come wait too) */
    nt_cfg.generation = 2;
    g_conf_later = true;
    notify_again_by(nt_conf_again);
    notify_tcp_reload();
    assert(notify_room(time(NULL)));                       /* 40 zones that cannot be looked at now */
    assert(nt_serve_all(&next, 4) && notify_room(time(NULL)));
    g_conf_later = false;
    g_conf_off = 7;
    g_notify_test_ahead_ms += 1001;
    assert(nt_serve_all(&next, 39));                       /* one of them is put off again, alone */
    g_conf_off = -1;
    nt_conf(z, 7);                                         /* its zone changes: the new one takes its place */
    assert(nt_serve_all(&next, 1));
    g_notify_test_ahead_ms += 1001;
    assert(nt_serve_all(&next, 0) && notify_tcp_in_flight() == 0);
    g_notify_test_stands_ms = 0;
    nt_teardown();
    /* karidns-tls does not run: its targets take nothing of notify-rate, which the others need */
    nt_dgram_t dg[4];
    size_t dl[4];
    z = nt_conf_setup(over, 1, 0);
    nt_cfg.notify_rate = 1;
    g_conf_via[0] = x;
    nt_drain_ipc(dg, dl, 4);
    const time_t before = time(NULL);
    while (time(NULL) == before) usleep(1000);             /* (a second in which nothing has been sent yet) */
    const time_t t0 = time(NULL);
    const int conns = atomic_load(&g_peer_n);
    for (int i = 0; i < 8; i++) nt_conf(z, i);
    assert(nt_flight(0));
    g_conf_ip = udp;
    g_conf_via[0] = (peer_via_t){ .way = PEER_PLAIN };
    nt_conf(z, 20);
    const int out = nt_drain_ipc(dg, dl, 4);
    if (time(NULL) == t0) assert(out == 1);                /* (another second has a share of its own) */
    assert(atomic_load(&g_peer_n) == conns);
    nt_drain_pending();                                    /* (nobody answers that one: it would go over TCP after a second) */
    nl_up();                                               /* it runs again: they go */
    nt_cfg.notify_rate = 100000;
    g_conf_ip = over;
    g_conf_via[0] = x;
    g_notify_test_ahead_ms += 1100;
    nt_conf(z, 8);                                         /* (which reads notify-rate again) */
    int back = 0;
    for (int k = 0; k < 30 && back < 9; k++) {             /* (a place that is not free in time puts the target off for a second) */
        back += nl_answer_all((int[16]){ 0 }, 16);
        g_notify_test_ahead_ms += 1100;
        notify_retransmit_due(time(NULL));
    }
    if (back != 9) printf("  %d exchanges, not 9\n", back);
    assert(back == 9 && nl_answer_all((int[16]){ 0 }, 16) == 0);
    nl_down();
    nt_teardown();
    /* karidns-tls ends while an answer is waited for: that says nothing about the target, and the NOTIFY goes out again, once.  (Not each time: it could be the answer of this target that ends it) */
    static const char *const lost[] = { "192.0.2.99" };
    z = nt_conf_setup(lost, 1, 0);
    g_conf_via[0] = x;
    nl_up();
    for (int k = 0; k < 3; k++) {
        int i = -1;
        if (k == 0) nt_conf(z, 30);
        else notify_retransmit_due(time(NULL));
        i = nl_dial(k < 2 ? 3000 : 50);
        if ((i >= 0) != (k < 2)) printf("  round %d: place %d, in flight %d\n", k, i, notify_tcp_in_flight());
        assert((i >= 0) == (k < 2));
        if (k < 2) nl_request(i);
        nl_down();
        notify_retransmit_due(time(NULL));
        g_notify_test_ahead_ms += 1100;
        nl_up();
    }
    /* the target cannot be reached: the log says how it was tried */
    g_log_tls_failed = 0;
    atomic_store(&g_broker_on, 0);
    nt_conf(z, 31);
    assert(nt_flight(0) && g_log_tls_failed == 1);
    atomic_store(&g_broker_on, 1);
    nl_down();
    nt_teardown();
    g_notify_test_ahead_ms += 120000;
    notify_retransmit_due(time(NULL));
    nt_drain_pending();
    peers_reset();
    printf("  -> what waits for something else passed.\n");
}

/* The same without a reload: a database zone, or a secondary by what its primary says, gets other settings.  The zone is in memory, or only its directory entry is (round 1) */
static zdir_elem_t *g_set_el;
static bool nt_set_again(const char *view, const char *zone) {
    if (strcmp(zone, "tcp.example.") != 0) return nt_conf_again(view, zone);
    if (g_set_el) notify_send_nonresident(g_set_el, "default");
    else send_notify_to_all(g_again_z);
    return true;
}
static void nt_set(zone_db_entry_t *z, zdir_elem_t *el, uint32_t num, const peer_via_t *via) {      /* the settings with this number: the target is reached like this */
    static zone_ext_shared_t sh[2];
    static zone_config_t zc[2];
    const int k = num & 1;
    nt_an[0].via = g_conf_via[0] = *via;
    sh[k].ext = *nt_zone.ext;
    sh[k].ext.num = num;
    zc[k] = nt_zone;
    zc[k].ext = &sh[k].ext;
    atomic_store(&z->dbcfg, &zc[k]);
    atomic_store(&el->sh, &sh[k]);
}
static void test_notify_settings_way(void) {
    printf("[TEST] NOTIFY: settings of a zone that give a target another way, without a reload...\n");
    static const char *const udp[] = { "198.51.100.91" }, *const tcp[2][1] = { { "192.0.2.92" }, { "192.0.2.93" } }, *const two[2][1] = { { "192.0.2.94" }, { "192.0.2.95" } };
    static const peer_via_t x = { .way = PEER_TLS, .tls = "x" }, plain = { .way = PEER_PLAIN };
    nt_dgram_t dg[4];
    size_t dl[4];
    uint8_t req[1024];
    int i;
    nl_up();
    notify_again_by(nt_set_again);
    for (int round = 0; round < 2; round++) {
        for (int part = 0; part < 3; part++) {             /* 0: it waits for its next message over UDP; 1: in the list for TCP; 2: the first of its two attempts is on its way */
            zone_db_entry_t *const z = nt_conf_setup(part == 0 ? udp : part == 1 ? tcp[round] : two[round], 1, part == 0 ? 5 : 0);
            zref_t zr;
            time_t now = time(NULL) + 100;
            assert(zref_find_exact(snapshot_find_view(atomic_load(&g_zone_db_active), "default"), "tcp.example.", &zr) && zr.el && zr.entry == z);
            g_set_el = round ? zr.el : NULL;
            const uint8_t src = z->source;
            z->source = ZONE_SRC_DB;
            nt_set(z, zr.el, 5, &plain);
            if (round) atomic_store((_Atomic(zone_db_entry_t *) *)&zr.el->entry, NULL);
            nt_drain_ipc(dg, dl, 4);
            const int first = atomic_load(&g_peer_n);
            for (i = 0; part == 1 && i < 4; i++) nt_conf(z, i);      /* (they take the places of the target.  No zone has these names: the settings that the sender sees are not those of the lookup) */
            for (i = 0; part == 1 && i < 4; i++) assert(peer_wait(first + i) >= 0);
            assert(nt_set_again("default", "tcp.example."));
            if (part == 0) {
                assert(nt_drain_ipc(dg, dl, 4) == 1);
                notify_retransmit_due(now += 10);          /* the same settings: it goes on */
                assert(nt_drain_ipc(dg, dl, 4) == 1);
            } else {
                assert(nt_flight(part == 1 ? 4 : 1) && peer_wait(first + (part == 1 ? 3 : 0)) >= 0);
            }
            const int plain_n = atomic_load(&g_peer_n);
            nt_set(z, zr.el, 6, &x);
            for (i = 0; part == 1 && i < 4; i++) peer_serve(first + i, PB_OK, &nt_key, &nt_wrong, req, sizeof(req));
            if (part == 2) close(atomic_exchange(&g_peer_fd[first], -2));
            if (part) assert(nt_flight(0));
            notify_retransmit_due(now += 10);
            assert((i = nl_dial(3000)) >= 0 && strcmp(g_nd[i].m.profile, "x") == 0 && g_nd[i].m.addr[3] == atoi(strrchr(nt_an[0].ip, '.') + 1));
            nl_request(i);
            nl_answer(i, PB_OK);
            wait_idle();
            for (i = 0; i < 3; i++) notify_retransmit_due(now += 10);
            const int out = nt_drain_ipc(dg, dl, 4), conns = atomic_load(&g_peer_n) - plain_n;      /* (the connection for karidns-tls is one of them) */
            if (out != 0 || conns != 1 || !g_peer_opts[plain_n].for_tls) printf("  round %d, part %d: %d datagrams and %d connections to a target with a tls\n", round, part, out, conns);
            assert(out == 0 && conns == 1 && g_peer_opts[plain_n].for_tls && nl_dial(20) == -1);
            atomic_store((_Atomic(zone_db_entry_t *) *)&zr.el->entry, z);
            atomic_store(&zr.el->sh, NULL);
            atomic_store(&z->dbcfg, NULL);
            z->source = src;
            nt_teardown();
        }
    }
    g_set_el = NULL;
    nl_down();
    g_notify_test_ahead_ms += 120000;
    notify_retransmit_due(time(NULL));
    peers_reset();
    printf("  -> settings that give a target another way passed.\n");
}

static void test_notify_tls(void) {
    printf("[TEST] NOTIFY over TLS: its list, its places, and a karidns-tls that cannot be asked...\n");
    static tls_profile_t prof[2];
    static const char *const X = "192.0.2.60", *const Y = "192.0.2.68";
    int zones[64];
    nt_ipc_open();
    nt_drain_pending();
    peers_reset();
    backend_start();
    g_tls_cli.n = TLS_PEER_PLACES;
    test_peer_tls();
    test_notify_reload_way();
    test_notify_settings_way();
    test_notify_put_off();
    strcpy(prof[0].name, "x");
    strcpy(prof[1].name, "y");
#define NL_CFG(n_) do { nt_cfg.tls_profiles = prof; nt_cfg.tls_profile_count = 2; for (int i_ = 0; i_ < (n_); i_++) nt_an[i_].via = (peer_via_t){ .way = PEER_TLS, .tls = "x" }; } while (0)
    nt_dgram_t dg[4];
    size_t dl[4];

    /* signed, over TLS from the start, nothing over UDP; one try, also in the network of the tcp-only statement; an answer that does not verify, and a peer that is refused, are the end of it */
    nl_up();
    zone_db_entry_t *z = nt_setup(&X, 1, true, true, 0);
    NL_CFG(1);
    g_log_over_tls = 0;
    for (int k = 0; k < 3; k++) {
        send_notify_to_all(z);
        const int i = nl_dial(3000);
        assert(i >= 32 && strcmp(g_nd[i].m.profile, "x") == 0 && memcmp(g_nd[i].m.addr, "\xc0\x00\x02\x3c", 4) == 0 && g_nd[i].m.check == TLS_CHECK_NONE);      /* (a place for NOTIFYs) */
        if (k < 2) {
            nl_request(i);
            assert(tsig_verify_packet(g_nd[i].req, g_nd[i].len, &nt_key, NULL, 0, NULL, 0, false, (uint8_t[64]){0}, &(size_t){0}) == 0);
            nl_answer(i, k == 0 ? PB_OK_SIGNED : PB_BADSIG);
        } else {
            nl_end(i, TLS_E_EXPIRED);
        }
        wait_idle();
        notify_retransmit_due(time(NULL));
        assert(nl_dial(50) == -1 && atomic_load(&g_peer_n) == k + 1 && nt_drain_ipc(dg, dl, 4) == 0);
    }
    assert(nt_counts(z, 3, 1) && g_log_over_tls == 1 && g_peer_opts[0].for_tls == 1 && g_peer_opts[0].has_src == 1);
    /* an answer that is longer than any to a NOTIFY */
    send_notify_to_all(z);
    int i = nl_dial(3000);
    nl_request(i);
    static uint8_t big[5000];
    assert(tls_pf_data(&g_nf, (uint32_t)i, big, sizeof(big)) == 1);
    nl_ring();
    nl_closed(i);
    wait_idle();
    assert(nt_counts(z, 4, 1));

    /* karidns-tls has other settings (a reload): nothing was asked.  The NOTIFY goes back, is tried again a second later, and the target is not blamed for it */
    nt_teardown();
    z = nt_setup(&X, 1, true, false, 0);
    NL_CFG(1);
    notify_retransmit_due(time(NULL));
    g_notify_test_ahead_ms += 120000;                      /* (the target of before is forgotten) */
    notify_retransmit_due(time(NULL));
    nt_notify_zones(z, X, 0, 6);
    for (int round = 0; round < 13; round++) {             /* (more than ASKS times 3; not a multiple of 3: 6 zones, 4 at a time) */
        assert(nt_flight(4));                              /* a target that has not answered yet: 4, and always the same */
        int at[4];
        for (int k = 0; k < 4; k++) assert((at[k] = nl_dial(3000)) >= 0);
        assert(nl_dial(5) == -1);
        for (int k = 0; k < 4; k++) nl_end(at[k], TLS_E_SETTINGS);
        assert(nt_flight(0));
        notify_retransmit_due(time(NULL));
        assert(notify_tcp_in_flight() == 0);               /* not at once */
        g_notify_test_ahead_ms += 3400;                    /* (13 times: 44 s; longer than STALL each time) */
        notify_retransmit_due(time(NULL));
    }
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, X, 6, 40);                          /* 42 wait, and karidns-tls is the reason: the zones of the others do not wait for that */
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, X, 0, 4);                           /* newer ones of the 4 zones that are in flight wait: when an older one comes back it is dropped */
    int at[16];
    for (int k = 0; k < 4; k++) assert((at[k] = nl_dial(3000)) >= 0);
    nl_end(at[0], TLS_E_SETTINGS);
    for (int k = 1; k < 4; k++) {
        nl_request(at[k]);
        assert(nl_zone(at[k]) < 4);                        /* (what came back is the next again) */
        nl_answer(at[k], PB_OK);
    }
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    assert(nt_flight(12));                                 /* it has answered: 12 of the 16 */
    int n = nl_answer_all(zones, 64);
    assert(n == 46);                                       /* 42 that waited, and the 4 newer ones */

    /* a target that has failed three times: the next 3 of its 4 are the questions that decide whether it is quiet (one at a time then).  Those that were not asked do not count */
    static const char *const W = "192.0.2.66";
    nt_notify_zones(z, W, 0, 3);
    for (int k = 0; k < 3; k++) assert((at[k] = nl_dial(3000)) >= 0);
    for (int k = 0; k < 3; k++) nl_end(at[k], TLS_E_TIME);
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    nt_notify_zones(z, W, 10, 10);
    for (int round = 0; round < 3; round++) {
        assert(nt_flight(4));
        for (int k = 0; k < 4; k++) assert((at[k] = nl_dial(3000)) >= 0);
        for (int k = 0; k < 4; k++) nl_end(at[k], TLS_E_SETTINGS);
        assert(nt_flight(0));
        notify_retransmit_due(time(NULL));
        g_notify_test_ahead_ms += 6000;
        notify_retransmit_due(time(NULL));
    }
    n = nl_answer_all(zones, 64);
    assert(n == 10);
    /* one that comes back to an empty list, and another behind it */
    nt_notify_zones(z, W, 30, 1);
    assert((i = nl_dial(3000)) >= 0);
    nl_end(i, TLS_E_SETTINGS);
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    nt_notify_zones(z, W, 31, 1);
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    n = nl_answer_all(zones, 64);
    assert(n == 2 && zones[0] + zones[1] == 61);
    /* the first of two has failed and the other was not asked: nothing is open, so the target is not late 3 s later.  (The next 4 are no questions then, and there are 3 when nobody answers them) */
    static const char *const V = "192.0.2.67";
    nt_notify_zones(z, V, 0, 1);
    assert((at[0] = nl_dial(3000)) >= 0);
    g_notify_test_ahead_ms += 5;                           /* (the clock of the lists stands: the second one begins later) */
    nt_notify_zones(z, V, 1, 1);
    assert((at[1] = nl_dial(3000)) >= 0);
    nl_end(at[0], TLS_E_TIME);
    assert(nt_flight(1));
    notify_retransmit_due(time(NULL));
    nl_end(at[1], TLS_E_SETTINGS);
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    g_notify_test_ahead_ms += 3500;
    nt_notify_zones(z, V, 10, 10);
    assert(nt_flight(4));
    g_notify_test_ahead_ms += 3500;
    notify_retransmit_due(time(NULL));
    assert(nt_flight(7));
    n = nl_answer_all(zones, 64);
    assert(n == 11);

    /* karidns-tls is away: after a minute the target counts as quiet, and it is asked again as soon as there is one */
    nl_down();
    nt_notify_zones(z, X, 100, 20);
    assert(nt_flight(0));
    const int conns = atomic_load(&g_peer_n);
    for (int k = 0; k < 8; k++) {
        g_notify_test_ahead_ms += 10000;
        notify_retransmit_due(time(NULL));
        assert(nt_flight(0));
    }
    assert(atomic_load(&g_peer_n) == conns);               /* (no place: no connection is opened) */
    g_log_not_sent = 0;
    nt_notify_zones(z, X, 1000, 1024);                     /* its list is full: what is more is left out, and nobody waits */
    assert(g_log_not_sent == 1 && notify_room(time(NULL)));
    nl_up();
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    assert(nt_flight(1) && (i = nl_dial(3000)) >= 0);      /* one at a time, until it is seen that it works */
    nl_request(i);
    assert(nl_zone(i) >= 100 && nl_zone(i) < 120);         /* those that waited are still there */
    nl_answer(i, PB_OK);
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    assert(nt_flight(12));
    n = nl_answer_all(zones, 64);
    if (n != 1023) printf("  %d\n", n);
    assert(n == 1023);

    /* five targets that say nothing have 12 places in all; the other 4 are for one that has answered, and plain TCP is not held up by any of them */
    nt_teardown();
    static const char *const many[] = { "192.0.2.71", "192.0.2.72", "192.0.2.73", "192.0.2.74", "192.0.2.75" };
    z = nt_setup(many, 5, true, false, 0);
    NL_CFG(5);
    for (int k = 0; k < 6; k++) {
        char name[24];
        snprintf(name, sizeof(name), "z%d.example.", k);
        z->domain = nt_zone.domain = name;
        send_notify_to_all(z);
    }
    z->domain = nt_zone.domain = "tcp.example.";
    assert(notify_tcp_in_flight() == 12 && (i = nl_dial(3000)) >= 0);      /* (never more, not for a moment either) */
    nl_end(i, TLS_E_TIME);
    assert(nt_flight(11));
    notify_retransmit_due(time(NULL));
    assert(nt_flight(12));                                 /* (at once: nobody was started who could not get a place) */
    nt_teardown();
    z = nt_setup(&X, 1, true, false, 0);
    NL_CFG(1);
    nt_notify_zones(z, X, 0, 8);
    assert(nt_flight(16));
    nt_an[0].via = (peer_via_t){ .way = PEER_PLAIN };
    nt_notify_zones(z, Y, 0, 2);
    assert(nt_flight(18));
    for (int k = 0; k < 16; k++) assert((at[k] = nl_dial(3000)) >= 0);
    assert(nl_dial(20) == -1);
    int healthy = 0;
    for (int k = 0; k < 16; k++)
        if (g_nd[at[k]].m.addr[3] == 60) {
            nl_request(at[k]);
            nl_answer(at[k], PB_OK);
            healthy++;
        }
    assert(healthy == 4 && nt_flight(14));
    notify_retransmit_due(time(NULL));
    assert(nt_flight(18));                                 /* the last 4 of it */
    /* the same address and port with another tls statement, or in clear text, is another target */
    nt_an[0].via = (peer_via_t){ .way = PEER_PLAIN };
    nt_an[0].ip = (char *)(uintptr_t)many[0];
    nt_notify_zones(z, many[0], 50, 1);
    assert(nt_flight(19));

    link_down(g_nl);                                       /* (those in TLS end as not asked) */
    int next = g_nl_closed;
    peers_close_until_idle(&next);
    link_rig_free(&g_nr);
    nt_teardown();
    g_notify_test_ahead_ms += 11 * 60 * 1000;
    for (int k = 0; k < 4; k++) {
        notify_retransmit_due(time(NULL));
        wait_idle();
        g_notify_test_ahead_ms += 11 * 60 * 1000;
    }
    nt_drain_pending();
    nt_ipc_close();
    printf("  -> NOTIFY over TLS passed.\n");
}
