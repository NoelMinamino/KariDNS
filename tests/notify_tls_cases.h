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
    for (int i; (i = nl_dial(300)) >= 0; n++) {
        nl_request(i);
        if (n < max) zones[n] = nl_zone(i);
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
    for (int round = 0; round < 12; round++) {             /* (more than ASKS times 3) */
        assert(nt_flight(4));                              /* a target that has not answered yet: 4, and always the same */
        int at[4];
        for (int k = 0; k < 4; k++) assert((at[k] = nl_dial(3000)) >= 0);
        assert(nl_dial(5) == -1);
        for (int k = 0; k < 4; k++) nl_end(at[k], TLS_E_SETTINGS);
        assert(nt_flight(0));
        notify_retransmit_due(time(NULL));
        assert(notify_tcp_in_flight() == 0);               /* not at once */
        g_notify_test_ahead_ms += 3400;                    /* (12 times: 41 s; longer than STALL each time) */
        notify_retransmit_due(time(NULL));
    }
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, X, 6, 40);                          /* 42 wait, and karidns-tls is the reason: the zones of the others do not wait for that */
    assert(notify_room(time(NULL)));
    nt_notify_zones(z, X, 0, 1);                           /* a newer one of a zone that is in flight waits: when the older one comes back it is dropped */
    int at[16];
    for (int k = 0; k < 4; k++) assert((at[k] = nl_dial(3000)) >= 0);
    nl_end(at[0], TLS_E_SETTINGS);
    for (int k = 1; k < 4; k++) {
        nl_request(at[k]);
        nl_answer(at[k], PB_OK);
    }
    assert(nt_flight(0));
    notify_retransmit_due(time(NULL));
    g_notify_test_ahead_ms += 1100;
    notify_retransmit_due(time(NULL));
    assert(nt_flight(12));                                 /* it has answered: 12 of the 16 */
    int n = nl_answer_all(zones, 64);
    assert(n == 43);                                       /* 46 zones, 3 answered above, none twice */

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
    assert(nt_flight(12));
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
