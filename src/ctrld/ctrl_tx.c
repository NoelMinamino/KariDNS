/*
 * karidns-ctrl-tx - the egress helper of the remote control channel (docs/kdctl1-spec.md 14.2).  Started by the manager beside `karidns-ctrl serve`, never by hand.
 *
 *   karidns-ctrl-tx --link N --socks 46 --uid N --gid N --manager-pid N
 *
 * A send with a destination is not possible in capability mode, so the process that holds the keys cannot answer.  It writes records to a pipe, and this program sends
 * them.  It holds no key, links no crypto library and does not trust what it reads: the guards are in ctl_txrec.c.  It begins as root, because chroot() needs that, and
 * gives root up before it reads anything.  --socks: the family of each UDP socket (it has no right to ask for their names).
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "../lib/dns_parent_watch.h"
#include "ctl_txrec.h"

#define EMPTY_DIR "/var/empty"
#define SAY_EVERY (60 * CTL_SEC)

typedef struct {
    unsigned nsock;
    uint8_t family[CTL_TX_SOCKS];
    uid_t uid;
    gid_t gid;
    pid_t manager;
} tx_args_t;

typedef struct {
    tx_args_t a;
    int kq;
    bool have_set;
    ctl_set_t set;
    ctl_set_rd_t set_rd;
    ctl_txrec_rd_t rec_rd;
    ctl_txguard_t guard;
    uint64_t sent, failed, dropped[CTL_TXG_COUNT];
    int last_errno;                              /* of the last send that failed */
    uint64_t said, said_at;                      /* the sum of what was dropped or failed when it was last said, and when */
} tx_t;

static void tx_log(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void tx_log(int prio, const char *fmt, ...) {
    char b[400];
    va_list ap;
    int n = snprintf(b, sizeof(b), "<%d>[CTRL] egress helper: ", prio);
    va_start(ap, fmt);
    n += vsnprintf(b + n, sizeof(b) - (size_t)n - 1, fmt, ap);
    va_end(ap);
    if ((size_t)n > sizeof(b) - 2) n = (int)sizeof(b) - 2;
    b[n++] = '\n';
    (void)!write(STDERR_FILENO, b, (size_t)n);   /* one write: a line is not mixed with another one */
}

static uint64_t mono_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * CTL_SEC + (uint64_t)t.tv_nsec / 1000;
}

/* === start ================================================================================================================================================ */

/* 1..INT_MAX, or 0 */
static int number(const char *s) {
    char *end = NULL;
    errno = 0;
    const long v = strtol(s, &end, 10);
    return errno == 0 && end != s && *end == '\0' && v > 0 && v <= INT_MAX ? (int)v : 0;
}

/* 0, or the exit status.  The version comes first: what the other arguments and the descriptors mean depends on it */
static int parse_args(int argc, char **argv, tx_args_t *a) {
    int uid = 0, gid = 0;
    memset(a, 0, sizeof(*a));
    if (argc < 3 || strcmp(argv[1], "--link") != 0 || !number(argv[2])) return CTL_EXIT_USAGE;
    if (number(argv[2]) != CTL_LINK_VERSION) return CTL_EXIT_LINK;
    for (int i = 3; i + 1 < argc; i += 2) {
        const char *const k = argv[i], *const v = argv[i + 1];
        if (strcmp(k, "--socks") == 0) {
            for (a->nsock = 0; a->nsock < CTL_TX_SOCKS && (v[a->nsock] == '4' || v[a->nsock] == '6'); a->nsock++) a->family[a->nsock] = (uint8_t)(v[a->nsock] - '0');
            if (v[a->nsock]) return CTL_EXIT_USAGE;
        } else if (strcmp(k, "--uid") == 0) {
            uid = number(v);
        } else if (strcmp(k, "--gid") == 0) {
            gid = number(v);
        } else if (strcmp(k, "--manager-pid") == 0) {
            a->manager = number(v);
        } else {
            return CTL_EXIT_USAGE;
        }
    }
    a->uid = (uid_t)uid;
    a->gid = (gid_t)gid;
    return argc % 2 == 1 && a->nsock && uid && gid && a->manager ? 0 : CTL_EXIT_USAGE;
}

static bool failed(const char *what) {
    tx_log(LOG_ERR, "%s: %s", what, strerror(errno));
    return false;
}

/* The directory it is locked into belongs to root, nobody else can write there, and nothing is in it */
static bool empty_dir_ok(void) {
    struct stat st;
    DIR *const d = opendir(EMPTY_DIR);
    if (!d || fstat(dirfd(d), &st) != 0) {
        if (d) closedir(d);
        return failed("cannot open " EMPTY_DIR);
    }
    unsigned n = 0;
    while (readdir(d)) n++;
    closedir(d);
    if (st.st_uid == 0 && !(st.st_mode & 022) && n <= 2) return true;
    tx_log(LOG_ERR, EMPTY_DIR " must belong to root, must not be writable by others and must be empty");
    return false;
}

/* From here on: no file system, no way back to root, no new process and no new descriptor but the kqueue.  What the manager limits before the exec is limited again:
 * this program is outside capability mode, and its own limits are all that holds it */
static bool give_up_root(const tx_args_t *a) {
#ifdef KARIDNS_CTRL_TEST
    if (geteuid() != 0) {
        tx_log(LOG_WARNING, "a test build that was not started as root: it is not locked into an empty directory");
        return true;
    }
#endif
    static const struct { int what; rlim_t v; const char *name; } LIMIT[] = {
        { RLIMIT_CORE, 0, "RLIMIT_CORE" }, { RLIMIT_NPROC, 0, "RLIMIT_NPROC" }, { RLIMIT_FSIZE, 0, "RLIMIT_FSIZE" },
    };
    if (!empty_dir_ok()) return false;
    (void)mono_us();                             /* on a virtual machine the first call opens /dev/pvclock, which is not there afterwards */
    if (chdir(EMPTY_DIR) != 0 || chroot(EMPTY_DIR) != 0 || chdir("/") != 0) return failed("chroot(" EMPTY_DIR ")");
    if (setgroups(1, &a->gid) != 0 || setgid(a->gid) != 0 || setuid(a->uid) != 0) return failed("the change of user");
    if (setuid(0) == 0 || seteuid(0) == 0 || geteuid() != a->uid || getuid() != a->uid || getegid() != a->gid || getgid() != a->gid) {
        tx_log(LOG_ERR, "root was not given up");
        return false;
    }
    for (size_t i = 0; i < sizeof(LIMIT) / sizeof(LIMIT[0]); i++) {
        const struct rlimit r = { LIMIT[i].v, LIMIT[i].v };
        if (setrlimit(LIMIT[i].what, &r) != 0) return failed(LIMIT[i].name);
    }
    const struct rlimit fds = { CTL_TXFD_UDP + a->nsock + 1, CTL_TXFD_UDP + a->nsock + 1 };       /* one more: the kqueue */
    if (setrlimit(RLIMIT_NOFILE, &fds) != 0) return failed("RLIMIT_NOFILE");
    int on = PROC_NO_NEW_PRIVS_ENABLE;
    if (procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &on) != 0) return failed("PROC_NO_NEW_PRIVS_CTL");
    return true;
}

/* === work ================================================================================================================================================= */

/* 0, or the exit status */
static int send_one(tx_t *t, const ctl_txrec_t *r, const uint8_t *payload, uint64_t mono) {
    struct sockaddr_storage ss;
    socklen_t sl;
    if (r->sock >= t->a.nsock) {
        t->dropped[CTL_TXG_ADDRESS]++;
        return 0;
    }
    const int why = ctl_txguard(&t->guard, &t->set, t->a.family[r->sock], r, payload, mono);
    if (why != CTL_TXG_SEND) {
        t->dropped[why]++;
        return 0;
    }
    memset(&ss, 0, sizeof(ss));
    if (r->to.family == 4) {
        struct sockaddr_in *const a = (struct sockaddr_in *)(void *)&ss;
        a->sin_family = AF_INET;
        a->sin_port = htons(r->to.port);
        memcpy(&a->sin_addr, r->to.addr, 4);
        sl = sizeof(*a);
    } else {
        struct sockaddr_in6 *const a = (struct sockaddr_in6 *)(void *)&ss;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(r->to.port);
        memcpy(&a->sin6_addr, r->to.addr, 16);
        sl = sizeof(*a);
    }
    if (sendto(CTL_TXFD_UDP + r->sock, payload, r->len, MSG_DONTWAIT | MSG_NOSIGNAL, (const struct sockaddr *)&ss, sl) == (ssize_t)r->len) {
        t->sent++;
        return 0;
    }
    /* The address decides about most errors, and an authenticated peer chooses the address: such an error must never end this process.  What is wrong with the socket
     * itself does */
    t->failed++;
    t->last_errno = errno;
    if (errno != EBADF && errno != ENOTSOCK && errno != EISCONN && errno != ENOTCAPABLE) return 0;
    tx_log(LOG_ERR, "UDP socket %u cannot be used: %s", (unsigned)r->sock, strerror(errno));
    return CTL_EXIT_SOCKET;
}

/* what waits in the record pipe, at most one buffer: the other events get their turn */
static int records(tx_t *t) {
    static uint8_t b[65536];
    const ssize_t got = read(CTL_TXFD_RECORDS, b, sizeof(b));
    if (got == 0) return CTL_EXIT_PARTNER;
    if (got < 0) return errno == EAGAIN || errno == EINTR ? 0 : (failed("the record pipe"), 1);
    const uint64_t mono = mono_us();
    for (size_t at = 0; at < (size_t)got;) {
        size_t n;
        uint8_t *const p = ctl_txrec_room(&t->rec_rd, &n);
        if (n > (size_t)got - at) n = (size_t)got - at;
        memcpy(p, b + at, n);
        at += n;
        const int whole = ctl_txrec_took(&t->rec_rd, n);
        if (whole < 0) {
            tx_log(LOG_ERR, "a record of karidns-ctrl is not valid");
            return 1;
        }
        if (!whole) continue;
        if (t->rec_rd.rec.kind == CTL_TX_FLUSH) {
            /* every record before it has been sent or dropped, because they are taken in their order */
            if (write(CTL_TXFD_FLUSHED, "F", 1) != 1) return errno == EPIPE ? CTL_EXIT_PARTNER : (failed("the flush pipe"), 1);
            continue;
        }
        const int rc = send_one(t, &t->rec_rd.rec, t->rec_rd.b + CTL_TXREC_HDR, mono);
        if (rc) return rc;
    }
    return 0;
}

/* every configuration set that waits */
static int sets(tx_t *t) {
    for (;;) {
        size_t n;
        uint8_t *const p = ctl_set_room(&t->set_rd, &n);
        const ssize_t got = read(CTL_TXFD_SET, p, n);
        if (got == 0) return CTL_EXIT_PARTNER;                           /* the manager is gone */
        if (got < 0) return errno == EAGAIN || errno == EINTR ? 0 : (failed("the configuration pipe"), 1);
        const int whole = ctl_set_took(&t->set_rd, (size_t)got, &t->set);
        if (whole < 0) {
            tx_log(LOG_ERR, "a configuration set of the manager is not valid");
            return 1;
        }
        if (!whole) continue;
        t->have_set = true;
        ctl_txguard_init(&t->guard, &t->set, mono_us());
    }
}

/* what was dropped, once a minute at most and only when there is something new.  A guard that drops means a mistake in karidns-ctrl, or somebody who has taken it over */
static void say_drops(tx_t *t, uint64_t mono) {
    uint64_t guards = 0;
    for (int i = CTL_TXG_SEND + 1; i < CTL_TXG_COUNT; i++) guards += t->dropped[i];
    if (guards + t->failed == t->said || (t->said_at && mono - t->said_at < SAY_EVERY)) return;
    t->said = guards + t->failed;
    t->said_at = mono;
    tx_log(guards ? LOG_WARNING : LOG_NOTICE, "sent %llu; not sent: %llu type, %llu destination, %llu outside allow-from, %llu handshake rate, %llu rate, %llu refused by the system (%s)", (unsigned long long)t->sent,
           (unsigned long long)t->dropped[CTL_TXG_TYPE], (unsigned long long)t->dropped[CTL_TXG_ADDRESS], (unsigned long long)t->dropped[CTL_TXG_ALLOW], (unsigned long long)t->dropped[CTL_TXG_HS_RATE],
           (unsigned long long)t->dropped[CTL_TXG_RATE], (unsigned long long)t->failed, t->failed ? strerror(t->last_errno) : "none");
}

#ifdef KARIDNS_CTRL_TEST
/* K2 of docs/kdctl1-spec.md 18.1: what a helper that was taken over could do to the shared socket.  SIGUSR1: connect(); SIGUSR2: and at once connect() with AF_UNSPEC */
static void test_connect(const tx_t *t, bool undo) {
    struct sockaddr_in a4 = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 a6 = { .sin6_family = AF_INET6, .sin6_port = htons(9), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    const struct sockaddr none = { .sa_family = AF_UNSPEC };
    const bool v4 = t->a.family[0] == 4;
    int rc = connect(CTL_TXFD_UDP, v4 ? (struct sockaddr *)(void *)&a4 : (struct sockaddr *)(void *)&a6, v4 ? sizeof(a4) : sizeof(a6));
    if (undo) (void)connect(CTL_TXFD_UDP, &none, sizeof(none));
    tx_log(LOG_WARNING, "test: connect() on the shared socket: %s", rc == 0 ? "done" : strerror(errno));
}
#endif

/* the exit status */
static int run(tx_t *t) {
    struct kevent ev[8];
    int n = 0;
    t->kq = kqueue();
    if (t->kq < 0) return failed("kqueue"), 1;
    EV_SET(&ev[n++], CTL_TXFD_SET, EVFILT_READ, EV_ADD, 0, 0, NULL);
    EV_SET(&ev[n++], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
#ifdef KARIDNS_CTRL_TEST
    EV_SET(&ev[n++], SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
    EV_SET(&ev[n++], SIGUSR2, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
#endif
    signal(SIGTERM, SIG_IGN);                    /* the kqueue sees it all the same; from here on, not before: one that comes earlier ends the process */
    if (kevent(t->kq, ev, n, NULL, 0, NULL) != 0 || !dns_parent_watch(t->kq, t->a.manager, NULL)) return failed("kevent"), 1;
    for (;;) {
        const struct timespec wait = { 30, 0 };
        bool rec = false;
        n = kevent(t->kq, NULL, 0, ev, 8, &wait);
        if (n < 0 && errno != EINTR) return failed("kevent"), 1;
        for (int i = 0; i < n; i++) {
            if (ev[i].filter == EVFILT_PROC) return CTL_EXIT_PARTNER;
            if (ev[i].filter == EVFILT_SIGNAL) {
#ifdef KARIDNS_CTRL_TEST
                if (ev[i].ident == SIGUSR1 || ev[i].ident == SIGUSR2) {
                    test_connect(t, ev[i].ident == SIGUSR2);
                    continue;
                }
#endif
                return 0;
            }
            if (ev[i].ident == CTL_TXFD_SET) {
                const bool first = !t->have_set;
                const int rc = sets(t);
                if (rc) return rc;
                EV_SET(&ev[i], CTL_TXFD_RECORDS, EVFILT_READ, EV_ADD, 0, 0, NULL);
                if (first && t->have_set && kevent(t->kq, &ev[i], 1, NULL, 0, NULL) != 0) return failed("kevent"), 1;      /* no record is looked at before the first set */
            } else {
                rec = true;
            }
        }
        if (rec) {                               /* after the sets: a narrower allow-from holds for the records that wait */
            const int rc = records(t);
            if (rc) return rc;
        }
        say_drops(t, mono_us());
    }
}

#ifdef KARIDNS_UNIT_TEST
int ctrl_tx_main(int argc, char **argv);
int ctrl_tx_main(int argc, char **argv) {
#else
int main(int argc, char **argv) {
#endif
    static tx_t t;
    const int bad = parse_args(argc, argv, &t.a);
    if (bad == CTL_EXIT_USAGE) fprintf(stderr, "karidns-ctrl-tx is started by karidns (options { remote-control { ... }; }), not by hand\n");
    if (bad) return bad;
    static const int IGNORE[] = { SIGPIPE, SIGHUP, SIGINT, SIGUSR1, SIGUSR2 };
    for (size_t i = 0; i < sizeof(IGNORE) / sizeof(IGNORE[0]); i++) signal(IGNORE[i], SIG_IGN);
    (void)strerror(ENOENT);                      /* the message catalogue is looked for once, while there is a file system */
    for (int fd = CTL_TXFD_SET; fd < CTL_TXFD_UDP + (int)t.a.nsock; fd++) if (fcntl(fd, F_GETFD) < 0) return failed("a descriptor is missing"), 1;
    return give_up_root(&t.a) ? run(&t) : 1;
}
