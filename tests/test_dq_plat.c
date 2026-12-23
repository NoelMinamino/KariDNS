/* Unit test of the clock of the client tools and of the bounded wait on it (tools/common/dq_plat.c, dq_close.c), on every platform: the CI job of Windows runs it too
 * (tests/run_ci_dnsqps.sh), where the clock is another one.  Nothing is set up before the clock is read, as in dag: once its unit came from dq_net_init(), which dag
 * does not call, so that the time stood still on Windows and dag never ended when a TLS server did not close. */
#include "../tools/common/dq_plat.h"
#include "../tools/common/dq_close.h"
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static int g_fail, g_checks;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* two ends of a TCP connection over the loopback (Windows has no socketpair()) */
static bool tcp_pair(dq_sock_t s[2]) {
    struct sockaddr_in a;
    socklen_t l = sizeof a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dq_sock_t ls = socket(AF_INET, SOCK_STREAM, 0);
    s[0] = socket(AF_INET, SOCK_STREAM, 0);
    s[1] = DQ_BADSOCK;
    if (ls != DQ_BADSOCK && s[0] != DQ_BADSOCK && bind(ls, (struct sockaddr *)&a, sizeof a) == 0 && listen(ls, 1) == 0 && getsockname(ls, (struct sockaddr *)&a, &l) == 0 &&
        connect(s[0], (struct sockaddr *)&a, sizeof a) == 0)
        s[1] = accept(ls, NULL, NULL);
    if (ls != DQ_BADSOCK) dq_sock_close(ls);
    return s[1] != DQ_BADSOCK;
}

/* the first read of the clock, in several threads at the same time (the workers of dag --replay) */
static void *clock_thread(void *p) {
    uint64_t *d = p, t0 = dq_now_ns();
    dq_sleep_us(50000);
    *d = dq_now_ns() - t0;
    return NULL;
}

int main(void) {
    pthread_t th[4];
    uint64_t d[4] = { 0 };
    bool up[4];
    for (int i = 0; i < 4; i++) CHECK(up[i] = pthread_create(&th[i], NULL, clock_thread, &d[i]) == 0);
    for (int i = 0; i < 4; i++) {
        if (up[i]) pthread_join(th[i], NULL);
        CHECK(d[i] >= 40000000 && d[i] < 20000000000u);   /* (a sleep of 50 ms: nanoseconds, and not another unit) */
    }
    uint64_t t = dq_now_ns();
    bool back = false;
    for (int i = 0; i < 100000; i++) {
        uint64_t n = dq_now_ns();
        if (n < t) back = true;
        t = n;
    }
    CHECK(!back);

    CHECK(dq_net_init() == 0);
    /* a peer that never closes: the wait ends at its bound (a clock that stands still: never) */
    dq_sock_t a[2], b[2], mem[2];
    dq_closing_t k;
    dq_closing_init(&k, mem, 2);
    bool ok = tcp_pair(a);
    CHECK(ok);
    if (ok) {
        dq_closing_add(&k, a[0]);
        t = dq_now_ns();
        dq_closing_end(&k, t + 200000000);
        t = dq_now_ns() - t;
        CHECK(k.n == 0 && t >= 200000000 && t < 20000000000u);
        dq_sock_close(a[1]);
    }
    /* one that closes: at once */
    ok = tcp_pair(b);
    CHECK(ok);
    if (ok) {
        dq_closing_add(&k, b[0]);
        dq_sock_close(b[1]);
        t = dq_now_ns();
        dq_closing_end(&k, t + 60000000000u);
        CHECK(k.n == 0 && dq_now_ns() - t < 20000000000u);
    }
    if (g_fail) printf("dq_plat unit test: %d of %d checks failed\n", g_fail, g_checks);
    else printf("dq_plat unit test: all %d checks passed\n", g_checks);
    return g_fail != 0;
}
