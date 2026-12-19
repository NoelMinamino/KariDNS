/*
 * guard_probe.c - a program zone plugin for tests/run_program_zone_guarded_test.sh (0.8 A2): it tells, from the inside, how the manager started it.
 *
 *   guard_probe EVDIR [DELAY_MS]
 *
 * It reads the plugin protocol (docs/KariDNS_how_to_use_type_program_zone.md): the line "QUERY <udp|tcp> <address>", a 2-octet length and the query; it answers
 * with a 2-octet length and the response.  The first label of the name asked for chooses what it does:
 *
 *   info    answers a TXT record "nofile=N nproc=N core=N as=N sid=N pgid=N pid=N nnp=N uid=N gid=N euid=N" (what getrlimit(2), getsid(2) and
 *           procctl(PROC_NO_NEW_PRIVS_STATUS) say in this process)
 *   fork    forks a child that forks again, setsid()s and sleeps (a daemon that nothing of the plugin's own names any more), writes the daemon's pid to
 *           EVDIR/daemon.<uid>.pid, and answers TXT "forked"
 *   hang    never answers (reads nothing more, sleeps)
 *   slow    answers TXT "slow" after DELAY_MS (default 300) milliseconds
 *   crash   exits at once
 *   other   answers A 192.0.2.1
 *
 * Plain C, no library but libc; compiled by the test (a build without cc skips it).
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/procctl.h>
#endif

static int rd(uint8_t *b, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(STDIN_FILENO, b + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static void wr(const uint8_t *b, size_t n) {
    size_t done = 0;
    while (done < n) {
        ssize_t w = write(STDOUT_FILENO, b + done, n - done);
        if (w <= 0) _exit(3);
        done += (size_t)w;
    }
}

/* the reply: the query's header and question, QR + AA, one answer (name pointer, type, IN, TTL 0, rdata) */
static void answer(const uint8_t *q, size_t ql, uint16_t type, const uint8_t *rdata, size_t rl) {
    uint8_t out[2 + 600];
    size_t qend = 12;
    while (qend < ql && q[qend] != 0) qend += (size_t)q[qend] + 1;
    qend += 5;                                          /* the root label, QTYPE, QCLASS */
    if (qend > ql || qend + 12 + rl > 590) _exit(4);
    uint8_t *m = out + 2;
    memcpy(m, q, qend);
    m[2] = 0x84;
    m[3] = 0;
    m[4] = 0; m[5] = 1;                                 /* QDCOUNT 1 */
    m[6] = 0; m[7] = 1;                                 /* ANCOUNT 1 */
    m[8] = m[9] = m[10] = m[11] = 0;
    size_t n = qend;
    m[n++] = 0xC0; m[n++] = 0x0C;
    m[n++] = (uint8_t)(type >> 8); m[n++] = (uint8_t)type;
    m[n++] = 0; m[n++] = 1;
    memset(m + n, 0, 4);                                /* TTL 0 */
    n += 4;
    m[n++] = (uint8_t)(rl >> 8); m[n++] = (uint8_t)rl;
    memcpy(m + n, rdata, rl);
    n += rl;
    out[0] = (uint8_t)(n >> 8); out[1] = (uint8_t)n;
    wr(out, n + 2);
}

static void answer_txt(const uint8_t *q, size_t ql, const char *text) {
    uint8_t rd_[256];
    size_t tl = strlen(text);
    if (tl > 255) tl = 255;
    rd_[0] = (uint8_t)tl;
    memcpy(rd_ + 1, text, tl);
    answer(q, ql, 16, rd_, tl + 1);
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *evdir = argv[1];
    const int delay_ms = argc > 2 ? atoi(argv[2]) : 300;
    for (;;) {
        uint8_t c, hdr[2], q[512];
        do {
            if (rd(&c, 1) != 0) return 0;
        } while (c != '\n');                            /* "QUERY udp 127.0.0.1" */
        if (rd(hdr, 2) != 0) return 0;
        const size_t ql = ((size_t)hdr[0] << 8) | hdr[1];
        if (ql < 13 || ql > sizeof(q) || rd(q, ql) != 0) return 0;
        char label[64];
        memset(label, 0, sizeof(label));
        memcpy(label, q + 13, q[12] < sizeof(label) - 1 ? q[12] : sizeof(label) - 1);
        if (strcmp(label, "info") == 0) {
            struct rlimit nf, np, co, as;
            getrlimit(RLIMIT_NOFILE, &nf);
            getrlimit(RLIMIT_NPROC, &np);
            getrlimit(RLIMIT_CORE, &co);
            getrlimit(RLIMIT_AS, &as);
            int nnp = -1;
#if defined(__FreeBSD__) && defined(PROC_NO_NEW_PRIVS_STATUS)
            if (procctl(P_PID, 0, PROC_NO_NEW_PRIVS_STATUS, &nnp) != 0) nnp = -2;
#endif
            char t[240];
            snprintf(t, sizeof(t), "nofile=%lld nproc=%lld core=%lld as=%lld sid=%d pgid=%d pid=%d nnp=%d uid=%d gid=%d euid=%d", (long long)nf.rlim_cur,
                     (long long)np.rlim_cur, (long long)co.rlim_cur, (long long)as.rlim_cur, (int)getsid(0), (int)getpgrp(), (int)getpid(), nnp,
                     (int)getuid(), (int)getgid(), (int)geteuid());
            answer_txt(q, ql, t);
        } else if (strcmp(label, "fork") == 0) {
            pid_t p = fork();
            if (p == 0) {
                if (fork() != 0) _exit(0);              /* the child ends: its child is re-parented, in the group of the plugin */
                setsid();                               /* ... and leaves it: a group kill cannot reach it, only its uid names it */
                char path[512];
                snprintf(path, sizeof(path), "%s/daemon.%d.pid", evdir, (int)getuid());
                FILE *f = fopen(path, "w");
                if (f) {
                    fprintf(f, "%d\n", (int)getpid());
                    fclose(f);
                }
                for (;;) sleep(1000);
            }
            if (p > 0) waitpid(p, NULL, 0);
            answer_txt(q, ql, "forked");
        } else if (strcmp(label, "hang") == 0) {
            for (;;) sleep(1000);
        } else if (strcmp(label, "slow") == 0) {
            struct timespec ts = { delay_ms / 1000, (long)(delay_ms % 1000) * 1000000L };
            nanosleep(&ts, NULL);
            answer_txt(q, ql, "slow");
        } else if (strcmp(label, "crash") == 0) {
            _exit(5);
        } else {
            static const uint8_t a[4] = { 192, 0, 2, 1 };
            answer(q, ql, 1, a, 4);
        }
    }
}
