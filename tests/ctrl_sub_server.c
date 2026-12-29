/*
 * ctrl_sub_server.c - in place of the server for `karidns-ctrl serve` that takes zones from other servers (tests/run_replicate_ctrl_test.sh; docs/kdctl1-spec.md 14.11): the manager, which
 * starts it with its descriptors, hands over the sockets and starts it again when it has ended, and the Backend, which holds the zones.  In memory only.
 *
 *   ctrl_sub_server STATE-DIR PROGRAM FILE FEED[:ORDER][,FEED[:ORDER] ...] NAME=ADDRESS#PORT ...
 *
 * It keeps the rules of KCA1 and ends with status 1 when the other side does not.  Every zone is read to its end and hashed; one that is not what its id says is counted, and never held.
 * ORDER: the upstreams of this feed, for example 10 for the second one and then the first one; all of them in their order, if it is not there.
 * FILE.FEED is replaced after each change: "manifest ID" and a line "NAME ID" for each zone that is held, sorted.  On standard output, as it happens:
 *   start PID / end STATUS                  of PROGRAM
 * and with the name of the feed in front of each line:
 *   manifest ID zones N                     one is in force
 *   same ID                                 every zone of it is held
 *   gone N                                  zones that it does not have are not held any more
 *   zone NAME OCTETS / wrong NAME / broke NAME / fresh / link UPSTREAM STATE TEXT
 * SIGUSR1: every socket is replaced by a new one.  SIGUSR2: it closes the connection, the second time it breaks its rules instead.  SIGTERM ends both, and so does the end of the process that has started this one.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ctl_kca.h"
#include "ctl_txrec.h"
#include "dns_krm.h"
#include "dns_zone_krs.h"

/* the parser of the configuration is linked for what dns_zone_krs.c needs, and reads nothing here */
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable);
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)path;
    (void)flags;
    (void)mode;
    (void)writable;
    return -1;
}

static void die(const char *what) {
    fprintf(stderr, "ctrl_sub_server: %s (%s)\n", what, strerror(errno));
    exit(1);
}
#define MUST(c) do { if (!(c)) die(#c); } while (0)

typedef struct { uint8_t name[255]; uint16_t len; bool listed, present, held, asked; uint8_t want[48], id[48]; } zone_t;
static const char *FILE_OUT;
static ctl_kca_up_t UP[4];
static unsigned NUP;
/* a feed that is taken */
typedef struct {
    const char *feed;
    uint32_t number;
    ctl_kca_up_t up[4];
    unsigned nup;
    zone_t *z;
    size_t nz;
    struct { bool open; uint8_t object; unsigned bucket; uint32_t number; uint8_t name[255]; uint16_t len; } n[CTL_KCA_NEEDS];
    unsigned open;
    /* manifests */
    bool have, pending, same;
    krm_root_t root, pend;
    uint8_t id[48], pend_id[48];
    struct { uint8_t *p; size_t n; bool got; } k[KRM_BUCKETS], kp[KRM_BUCKETS];
    uint64_t retry, wait;
    /* the object that comes */
    uint8_t object, oid[48];
    int need;                                    /* in n[]; -1: a manifest */
    bool begun;
    uint64_t token;
    uint8_t name[256];
    uint16_t name_len;
    uint8_t *mem;
    size_t len;
    krs_reader_t *krs;
    krs_rc_t rc;
} feed_t;
static feed_t F[4];
static unsigned NF;
static feed_t *S;                                /* the one that it is about now */

/* the connection */
static int g_rd = -1, g_wr = -1, g_ups = -1;
static pid_t g_pid;
static uint8_t *g_in, *g_out;
static size_t g_nin, g_nout, g_cap;
static bool g_first;
static uint32_t g_need;
static uint64_t g_token;

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
static void hex(const uint8_t *p, char out[97]) { for (int i = 0; i < 48; i++) snprintf(out + 2 * i, 3, "%02x", p[i]); }
static const char *text(const uint8_t *w) {
    static char t[1100];
    size_t n = 0;
    for (; *w; w += 1 + *w) {
        for (int i = 1; i <= *w; i++) n += (size_t)snprintf(t + n, sizeof(t) - n, w[i] > 0x20 && w[i] < 0x7f && w[i] != '.' ? "%c" : "\\%03u", w[i]);
        t[n++] = '.';
    }
    t[n] = '\0';
    return n ? t : ".";
}
static int by_name(const void *pa, const void *pb) {
    const zone_t *const a = pa, *const b = pb;
    const int c = memcmp(a->name, b->name, a->len < b->len ? a->len : b->len);
    return c ? c : (int)a->len - (int)b->len;
}
static zone_t *zone_at(const uint8_t *name, size_t len) {
    zone_t k = { .len = (uint16_t)len };
    memcpy(k.name, name, len);
    return S->nz ? bsearch(&k, S->z, S->nz, sizeof(*S->z), by_name) : NULL;
}

static void store(void) {
    char to[1000], tmp[1100], h[97];
    snprintf(to, sizeof(to), "%s.%s", FILE_OUT, S->feed);
    snprintf(tmp, sizeof(tmp), "%s.new", to);
    FILE *const f = fopen(tmp, "w");
    MUST(f);
    hex(S->id, h);
    fprintf(f, "manifest %s\n", S->have ? h : "none");
    for (size_t i = 0; i < S->nz; i++) if (S->z[i].held) hex(S->z[i].id, h), fprintf(f, "%s %s\n", text(S->z[i].name), h);
    MUST(fclose(f) == 0 && rename(tmp, to) == 0);
}

/* === to the other side ==================================================================================================================================== */

static uint8_t *tail(size_t n) {
    if (g_nout + n > g_cap) MUST((g_out = realloc(g_out, g_cap = 2 * (g_nout + n))) != NULL);
    return g_out + g_nout;
}
static void flush(void) {
    while (g_nout && g_wr >= 0) {
        const ssize_t k = write(g_wr, g_out, g_nout);
        if (k <= 0) return;                      /* (that it has ended is seen when it is read) */
        memmove(g_out, g_out + k, g_nout - (size_t)k);
        g_nout -= (size_t)k;
    }
}
static void state(void) { g_nout += ctl_kca_put_state(tail(100), S->number, S->have ? S->id : NULL, S->have ? 0 : CTL_AGE_NONE); }

/* a bucket, or a zone */
static void ask(unsigned bucket, const uint8_t *want, const zone_t *z) {
    const uint8_t object = z ? CTL_KCA_ZONE : CTL_KCA_BUCKET;
    unsigned i = 0;
    while (S->n[i].open) i++;
    S->n[i].open = true;
    S->n[i].object = object;
    S->n[i].bucket = bucket;
    if (z) memcpy(S->n[i].name, z->name, S->n[i].len = z->len);
    S->n[i].number = ++g_need;
    S->open++;
    g_nout += ctl_kca_put_need(tail(CTL_KCA_HDR + 400), g_need, S->number, object, want, z && z->held ? z->id : NULL, z ? z->name : NULL, z ? z->len : 0);
}

static void in_force(void) {
    size_t gone = 0, listed = 0;
    char h[97];
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        const bool there = krm_root_has(&S->pend, i);
        if (!there || S->kp[i].got) {
            free(S->k[i].p);
            S->k[i] = S->kp[i];
            S->kp[i].p = NULL;
            S->kp[i].got = false;
        }
    }
    S->root = S->pend;
    memcpy(S->id, S->pend_id, 48);
    S->have = true;
    S->pending = S->same = false;
    for (size_t i = 0; i < S->nz; i++) S->z[i].listed = false;
    const size_t old = S->nz;
    size_t cap = S->nz;
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        krm_bucket_t b;
        krm_entry_t e;
        const char *why;
        if (!krm_root_has(&S->root, i)) continue;
        MUST(krm_bucket_open(&b, i, S->k[i].p, S->k[i].n, &why));
        while (krm_bucket_next(&b, &e)) {
            zone_t k = { .len = e.name_len };
            memcpy(k.name, e.name, e.name_len);
            zone_t *z = old ? bsearch(&k, S->z, old, sizeof(*S->z), by_name) : NULL;
            if (!z) {
                if (S->nz == cap) MUST((S->z = realloc(S->z, (cap = 2 * cap + 64) * sizeof(*S->z))) != NULL);
                z = &S->z[S->nz++];
                *z = k;
            }
            z->listed = true;
            z->present = e.state == KRM_PRESENT;
            memcpy(z->want, e.id, 48);
            listed++;
        }
    }
    size_t n = 0;
    for (size_t i = 0; i < S->nz; i++) {
        if (S->z[i].listed) S->z[n++] = S->z[i];
        else gone += S->z[i].held;
    }
    S->nz = n;
    if (S->nz) qsort(S->z, S->nz, sizeof(*S->z), by_name);
    hex(S->id, h);
    printf("%s manifest %s zones %zu\n", S->feed, h, listed);
    if (gone) printf("%s gone %zu\n", S->feed, gone);
    state();
    store();
}
/* Everything that is missing and not asked for yet */
static void want(void) {
    if (now() < S->retry || g_rd < 0) return;
    if (S->pending) {
        bool all = true;
        for (unsigned i = 0; i < KRM_BUCKETS; i++) {
            bool asked = false;
            if (!krm_root_has(&S->pend, i) || S->kp[i].got || (S->have && krm_root_has(&S->root, i) && memcmp(S->root.id[i], S->pend.id[i], 48) == 0)) continue;
            all = false;
            for (unsigned k = 0; k < CTL_KCA_NEEDS && !asked; k++) asked = S->n[k].open && S->n[k].object == CTL_KCA_BUCKET && S->n[k].bucket == i;
            if (!asked && S->open < CTL_KCA_NEEDS) ask(i, S->pend.id[i], NULL);
        }
        if (all) in_force();
    }
    if (!S->have || S->open > CTL_KCA_NEEDS / 2) return;
    size_t missing = 0;
    for (size_t i = 0; i < S->nz; i++) {
        zone_t *const z = &S->z[i];
        if (!z->present || (z->held && memcmp(z->id, z->want, 48) == 0)) continue;
        missing++;
        if (z->asked || S->open >= CTL_KCA_NEEDS) continue;
        z->asked = true;
        ask(0, z->want, z);
    }
    if (!missing && !S->same) {
        char h[97];
        hex(S->id, h);
        printf("%s same %s\n", S->feed, h);
    }
    S->same = !missing;
}
static void later(void) {
    S->wait = S->wait == 0 ? 1000 : S->wait * 2 < 60000 ? S->wait * 2 : 60000;
    S->retry = now() + S->wait;
}

/* === from the other side ====================================================================================================================================== */

static uint8_t whole(void) {
    uint8_t id[48];
    const char *why;
    if (S->object == CTL_KCA_ROOT) {
        MUST(krm_manifest_id(S->mem, S->len, id) && memcmp(id, S->oid, 48) == 0 && krm_root_decode(&S->pend, S->mem, S->len, &why));
        memcpy(S->pend_id, id, 48);
        for (unsigned i = 0; i < KRM_BUCKETS; i++) free(S->kp[i].p), S->kp[i].p = NULL, S->kp[i].got = false;
        S->pending = true;
        S->retry = S->wait = 0;
        return CTL_KCA_TAKEN;
    }
    if (S->object == CTL_KCA_BUCKET) {
        const unsigned i = S->n[S->need].bucket;
        MUST(krm_bucket_id(S->mem, S->len, id) && memcmp(id, S->oid, 48) == 0);
        if (!S->pending || memcmp(S->pend.id[i], id, 48) != 0) return CTL_KCA_LATER;
        free(S->kp[i].p);
        S->kp[i].p = S->mem;
        S->kp[i].n = S->len;
        S->kp[i].got = true;
        S->mem = NULL;
        S->wait = 0;
        return CTL_KCA_TAKEN;
    }
    if (S->object == CTL_KCA_CHANGES) return CTL_KCA_LATER;              /* (this one cannot make a manifest of them: the root comes) */
    if (S->object == CTL_KCA_TIMES) return CTL_KCA_TAKEN;
    zone_t *const z = zone_at(S->name, S->name_len);
    if (S->rc != KRS_MORE || krs_reader_finish(S->krs, id) != KRS_OK || memcmp(id, S->oid, 48) != 0) {
        printf("%s wrong %s\n", S->feed, text(S->name));
        later();
        return CTL_KCA_WRONG;
    }
    if (!z) return CTL_KCA_LATER;
    z->held = true;
    memcpy(z->id, id, 48);
    S->wait = 0;
    printf("%s zone %s %zu\n", S->feed, text(S->name), S->len);
    store();
    return CTL_KCA_TAKEN;
}
static void need_end(int i) {
    zone_t *const z = S->n[i].object == CTL_KCA_ZONE ? zone_at(S->n[i].name, S->n[i].len) : NULL;
    if (z) z->asked = false;
    S->n[i].open = false;
    S->open--;
}
static int need_of(uint32_t number) {
    int i = 0;
    while (i < CTL_KCA_NEEDS && !(S->n[i].open && S->n[i].number == number)) i++;
    if (i == CTL_KCA_NEEDS) die("a need that there is not");
    return i;
}
static void frame(const ctl_kca_t *f) {
    krs_item_t it;
    const bool of = f->type == CTL_KCA_DATA || f->type == CTL_KCA_END;                       /* (these have the token only) */
    unsigned i = 0;
    if (f->type == CTL_KCA_HELLO) {
        g_first = false;
        return;
    }
    while (i < NF && !(of ? F[i].begun && F[i].token == f->token : F[i].number == f->sub)) i++;
    if (i == NF) die("a frame for no feed that is taken");
    S = &F[i];
    switch (f->type) {
        case CTL_KCA_BEGIN:
            if (S->begun || f->token != ++g_token) die("a BEGIN that may not come now");
            S->begun = true;
            S->token = f->token;
            S->object = f->object;
            memcpy(S->oid, f->id, 48);
            S->len = 0;
            S->need = f->need ? need_of(f->need) : -1;
            if (f->need && S->n[S->need].object != f->object) die("another object than the need has");
            memcpy(S->name, f->zone ? f->zone : (const uint8_t *)"", f->zone ? f->zone_len : 1);
            S->name_len = f->zone_len;
            if (f->object != CTL_KCA_ZONE) return;
            krs_reader_free(S->krs);
            MUST((S->krs = krs_reader_new(false)) != NULL);
            S->rc = KRS_MORE;
            return;
        case CTL_KCA_DATA:
            if (!S->begun) die("DATA that may not come now");
            if (S->object == CTL_KCA_ZONE) {
                if (S->rc == KRS_MORE) krs_reader_feed(S->krs, f->data, f->len);
                while (S->rc == KRS_MORE && (S->rc = krs_reader_next(S->krs, &it)) == KRS_OK) S->rc = KRS_MORE;
            } else {
                MUST((S->mem = realloc(S->mem, S->len + f->len)) != NULL);
                memcpy(S->mem + S->len, f->data, f->len);
            }
            S->len += f->len;
            return;
        case CTL_KCA_END:
            if (!S->begun) die("an END that may not come now");
            S->begun = false;
            if (f->state == CTL_KCA_OK) {
                const uint8_t result = whole();
                g_nout += ctl_kca_put_done(tail(64), S->token, result);
            } else {
                printf("%s broke %s\n", S->feed, S->name_len ? text(S->name) : "-");
                later();
            }
            if (S->need >= 0) need_end(S->need);
            S->need = -1;
            return;
        case CTL_KCA_NOT_THERE:
            need_end(need_of(f->need));
            later();
            return;
        case CTL_KCA_FRESH: printf("%s fresh\n", S->feed); return;
        default: printf("%s link %u %u %.*s\n", S->feed, f->up, f->state, (int)f->len, (const char *)f->data); return;
    }
}

/* === the manager ================================================================================================================================================== */

static int udp_to(const ctl_addr_t *a) {
    const int size = 1 << 20;
    struct sockaddr_in s = { .sin_family = AF_INET, .sin_port = htons(a->port), .sin_len = sizeof(s) };
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    memcpy(&s.sin_addr, a->addr, 4);
    MUST(fd >= 0 && connect(fd, (struct sockaddr *)&s, sizeof(s)) == 0);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    return fd;
}
static void sockets(void) {
    for (unsigned i = 0; i < NUP; i++) {
        const ctl_upmsg_t m = { .to = UP[i].addr };
        uint8_t b[CTL_UPMSG_LEN];
        union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
        struct iovec v = { b, sizeof(b) };
        struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof(c) };
        const int fd = udp_to(&UP[i].addr);
        memset(&c, 0, sizeof(c));
        c.h.cmsg_len = CMSG_LEN(sizeof(int));
        c.h.cmsg_level = SOL_SOCKET;
        c.h.cmsg_type = SCM_RIGHTS;
        memcpy(CMSG_DATA(&c.h), &fd, sizeof(fd));
        ctl_upmsg_put(b, &m);
        MUST(sendmsg(g_ups, &h, 0) == (ssize_t)sizeof(b));
        close(fd);
    }
}
static int g_drain[3] = { -1, -1, -1 };          /* what the program writes for others */
static int g_hold[8], g_nhold;                   /* the other ends of what it reads */

static void start(const char *dir, const char *program) {
    int set[2], rec[2], fl[2], ask_[2], ans[2], wnt[2], zones[2], need[2], got[2], ups[2];
    char link[10], pid[20], addr[40], admin[200];
    uint8_t b[CTL_SET_MAX];
    while (g_nhold) close(g_hold[--g_nhold]);
    MUST(pipe2(set, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(rec, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(fl, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(ask_, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(ans, O_NONBLOCK | O_CLOEXEC) == 0 &&
         pipe2(wnt, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(zones, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(need, O_NONBLOCK | O_CLOEXEC) == 0 && pipe2(got, O_NONBLOCK | O_CLOEXEC) == 0 &&
         socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ups) == 0);
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    snprintf(admin, sizeof(admin), "%s/adm.sock", dir);
    snprintf(un.sun_path, sizeof(un.sun_path), "%s", admin);
    (void)unlink(admin);
    const int adm = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in in = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof(in);
    MUST(bind(adm, (struct sockaddr *)&un, sizeof(un)) == 0 && listen(adm, 4) == 0 && bind(udp, (struct sockaddr *)&in, sizeof(in)) == 0 && getsockname(udp, (struct sockaddr *)&in, &l) == 0);
    const ctl_set_t s = { .ceiling = 0xff, .rate = 100000000, .dgrams = ctl_set_dgrams(100000000) };
    const size_t n = ctl_set_put(b, &s);
    MUST(write(set[1], b, n) == (ssize_t)n);
    snprintf(link, sizeof(link), "%d", CTL_LINK_VERSION);
    snprintf(pid, sizeof(pid), "%d", (int)getpid());
    snprintf(addr, sizeof(addr), "127.0.0.1#%u", ntohs(in.sin_port));
    fflush(NULL);
    g_pid = fork();
    MUST(g_pid >= 0);
    if (g_pid == 0) {
        const int fd[] = { set[0], adm, rec[1], fl[0], ans[0], ask_[1], zones[0], wnt[1], need[0], got[1], ups[1], udp };
        int hi[12];
        for (int i = 0; i < 12; i++) hi[i] = fcntl(fd[i], F_DUPFD, 60);
        for (int i = 0; i < 12; i++) dup2(hi[i], CTL_FD_SET + i);
        const int nul = open("/dev/null", O_RDWR);
        dup2(nul, 0);
        dup2(nul, 1);
        closefrom(CTL_FD_SET + 12);
        execl(program, program, "serve", "--link", link, "--name", "replica", "--state-dir", dir, "--addr", addr, "--manager-pid", pid, (char *)NULL);
        _exit(127);
    }
    printf("start %d\n", (int)g_pid);
    close(set[0]), close(adm), close(rec[1]), close(fl[0]), close(ans[0]), close(ask_[1]), close(zones[0]), close(wnt[1]), close(need[0]), close(got[1]), close(ups[1]), close(udp);
    g_hold[g_nhold++] = set[1];
    g_hold[g_nhold++] = fl[1];
    g_hold[g_nhold++] = ans[1];
    g_hold[g_nhold++] = zones[1];
    g_hold[g_nhold++] = g_drain[0] = rec[0];
    g_hold[g_nhold++] = g_drain[1] = ask_[0];
    g_hold[g_nhold++] = g_drain[2] = wnt[0];
    g_rd = got[0];
    g_wr = need[1];
    g_ups = ups[0];
    sockets();
    /* the connection begins: what is held stays, and everything is asked for again */
    g_nin = g_nout = 0;
    g_first = true;
    g_token = 0;
    g_nout += ctl_kca_put_hello(tail(100));
    for (S = F; S < F + NF; S++) {
        S->begun = S->pending = false;
        S->need = -1;
        S->open = 0;
        S->retry = S->wait = 0;
        memset(S->n, 0, sizeof(S->n));
        for (size_t i = 0; i < S->nz; i++) S->z[i].asked = false;
        for (unsigned i = 0; i < KRM_BUCKETS; i++) S->kp[i].got = false;
        g_nout += ctl_kca_put_sub(tail(CTL_KCA_SUB_MAX), S->number, S->feed, S->up, S->nup);
    }
    g_nout += ctl_kca_put_subs(tail(100), NF);
    for (S = F; S < F + NF; S++) state();
}
static void ended(void) {
    int st = 0;
    (void)waitpid(g_pid, &st, 0);
    printf("end %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st));
    close(g_rd);
    if (g_wr >= 0) close(g_wr);
    close(g_ups);
    g_rd = -1;
}

static volatile sig_atomic_t g_term, g_new, g_break;
static void on_signal(int sig) {
    if (sig == SIGUSR1) g_new = 1;
    else if (sig == SIGUSR2) g_break = 1;
    else g_term = 1;
}

int main(int argc, char **argv) {
    static uint8_t junk[65536];
    if (argc < 6 || argc > 9) die("usage: ctrl_sub_server STATE-DIR PROGRAM FILE FEED NAME=ADDRESS#PORT ...");
    FILE_OUT = argv[3];
    for (int i = 5; i < argc; i++) {
        char *const eq = strchr(argv[i], '='), *const hash = strchr(argv[i], '#');
        if (!eq || !hash) die("an upstream is NAME=ADDRESS#PORT");
        *eq = *hash = '\0';
        snprintf(UP[NUP].name, sizeof(UP[0].name), "%s", argv[i]);
        UP[NUP].addr.family = 4;
        UP[NUP].addr.port = (uint16_t)atoi(hash + 1);
        MUST(inet_pton(AF_INET, eq + 1, UP[NUP++].addr.addr) == 1);
    }
    for (char *p = strtok(argv[4], ","); p; p = strtok(NULL, ",")) {
        char *const order = strchr(p, ':');
        if (NF == sizeof(F) / sizeof(F[0])) die("too many feeds");
        S = &F[NF++];
        S->feed = p;
        S->number = NF;
        S->need = -1;
        for (unsigned i = 0; order ? order[1 + i] : i < NUP; i++) {
            const unsigned k = order ? (unsigned)(order[1 + i] - '0') : i;
            if (k >= NUP || S->nup == NUP) die("the order of a feed names an upstream that there is not");
            S->up[S->nup++] = UP[k];
        }
        if (order) *order = '\0';
    }
    if (!NF) die("no feed");
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGUSR1, on_signal);
    signal(SIGUSR2, on_signal);
    MUST((g_in = malloc(2 * CTL_KCA_MAX)) != NULL);
    for (S = F; S < F + NF; S++) store();
    start(argv[1], argv[2]);
    const pid_t parent = getppid();
    while (!g_term && getppid() == parent) {     /* (nobody is left who would end it) */
        struct pollfd p[5] = { { .fd = g_rd, .events = POLLIN }, { .fd = g_nout ? g_wr : -1, .events = POLLOUT }, { .fd = g_drain[0], .events = POLLIN }, { .fd = g_drain[1], .events = POLLIN }, { .fd = g_drain[2], .events = POLLIN } };
        (void)poll(p, 5, 100);
        for (int i = 0; i < 3; i++) if (p[2 + i].revents && read(g_drain[i], junk, sizeof(junk)) == 0) g_drain[i] = -1;
        if (g_new) {
            g_new = 0;
            sockets();
        }
        if (g_break) {
            static bool again;
            g_break = 0;
            if (again) (void)!write(g_wr, "no frame of this kind", 21);
            else close(g_wr), g_wr = -1;
            again = true;
        }
        const ssize_t n = read(g_rd, g_in + g_nin, 2 * CTL_KCA_MAX - g_nin);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
            ended();
            for (S = F; S < F + NF; S++) if (S->begun) printf("%s cut %s\n", S->feed, S->name_len ? text(S->name) : "-");
            usleep(300000);
            if (!g_term) start(argv[1], argv[2]);
            continue;
        }
        if (n > 0) g_nin += (size_t)n;
        size_t used = 0;
        ctl_kca_t f;
        for (int k; (k = ctl_kca_next(g_in + used, g_nin - used, CTL_KCA_DAEMON, g_first, &f)) != 0; used += (size_t)k) {
            if (k < 0) die("what comes is no frame");
            frame(&f);
        }
        memmove(g_in, g_in + used, g_nin - used);
        g_nin -= used;
        for (S = F; S < F + NF; S++) want();
        flush();
    }
    kill(g_pid, SIGTERM);
    ended();
    return 0;
}
