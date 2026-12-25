/* dnsswarm: the readiness of the sockets (dnsswarm_loop.h) */
#include "dnsswarm_loop.h"
#include <stdlib.h>
#include <string.h>

#if !defined(SW_LOOP_POLL) && (defined(__FreeBSD__) || defined(__APPLE__))
#define LOOP_KQUEUE 1
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>
#elif !defined(SW_LOOP_POLL) && defined(__linux__)
#define LOOP_EPOLL 1
#include <sys/epoll.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <poll.h>
#endif

#define EVMAX 256

#if defined(LOOP_KQUEUE)
const char *const sw_loop_name = "kqueue";
struct sw_loop { int fd; };

sw_loop_t *sw_loop_new(void) {
    sw_loop_t *l = malloc(sizeof *l);
    if (l && (l->fd = kqueue()) < 0) { free(l); l = NULL; }
    return l;
}

void sw_loop_free(sw_loop_t *l) { if (l) { close(l->fd); free(l); } }

int sw_loop_add(sw_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
    struct kevent k;
    EV_SET(&k, (uintptr_t)s, write ? EVFILT_WRITE : EVFILT_READ, EV_ADD, 0, 0, (void *)(uintptr_t)id);
    return kevent(l->fd, &k, 1, NULL, 0, NULL) < 0 ? -1 : 0;
}

int sw_loop_to_read(sw_loop_t *l, dq_sock_t s, uint32_t id) {
    struct kevent k[2];
    EV_SET(&k[0], (uintptr_t)s, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    EV_SET(&k[1], (uintptr_t)s, EVFILT_READ, EV_ADD, 0, 0, (void *)(uintptr_t)id);
    return kevent(l->fd, k, 2, NULL, 0, NULL) < 0 ? -1 : 0;
}

void sw_loop_close(sw_loop_t *l, dq_sock_t s, uint32_t id) { (void)l; (void)id; close(s); }   /* (the kernel takes a closed socket out) */

int sw_loop_wait(sw_loop_t *l, sw_ev_t *ev, int max, uint64_t wait_us) {
    struct kevent k[EVMAX];
    struct timespec ts = { .tv_sec = (time_t)(wait_us / 1000000), .tv_nsec = (long)(wait_us % 1000000) * 1000 };
    int n = kevent(l->fd, NULL, 0, k, max < EVMAX ? max : EVMAX, &ts);
    for (int i = 0; i < n; i++) ev[i].id = (uint32_t)(uintptr_t)k[i].udata;
    return n > 0 ? n : 0;
}

#elif defined(LOOP_EPOLL)
const char *const sw_loop_name = "epoll";
struct sw_loop { int fd; };

sw_loop_t *sw_loop_new(void) {
    sw_loop_t *l = malloc(sizeof *l);
    if (l && (l->fd = epoll_create1(EPOLL_CLOEXEC)) < 0) { free(l); l = NULL; }
    return l;
}

void sw_loop_free(sw_loop_t *l) { if (l) { close(l->fd); free(l); } }

int sw_loop_add(sw_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
    struct epoll_event e = { .events = write ? EPOLLOUT : EPOLLIN, .data.u32 = id };
    return epoll_ctl(l->fd, EPOLL_CTL_ADD, s, &e);
}

int sw_loop_to_read(sw_loop_t *l, dq_sock_t s, uint32_t id) {
    struct epoll_event e = { .events = EPOLLIN, .data.u32 = id };
    return epoll_ctl(l->fd, EPOLL_CTL_MOD, s, &e);
}

void sw_loop_close(sw_loop_t *l, dq_sock_t s, uint32_t id) { (void)l; (void)id; close(s); }   /* (the kernel takes a closed socket out) */

int sw_loop_wait(sw_loop_t *l, sw_ev_t *ev, int max, uint64_t wait_us) {
    struct epoll_event e[EVMAX];
    /* whole milliseconds, rounded down: the last part of a wait is spun, or every arrival would be up to 1 ms late */
    int n = epoll_wait(l->fd, e, max < EVMAX ? max : EVMAX, (int)(wait_us / 1000));
    for (int i = 0; i < n; i++) ev[i].id = e[i].data.u32;
    return n > 0 ? n : 0;
}

#else
#ifdef _WIN32
const char *const sw_loop_name = "WSAPoll";
typedef WSAPOLLFD pfd_t;
#define POLL(p, n, ms) WSAPoll(p, (ULONG)(n), ms)
#else
const char *const sw_loop_name = "poll";
typedef struct pollfd pfd_t;
#define POLL(p, n, ms) poll(p, (nfds_t)(n), ms)
#endif
/* at: by the low 16 bits of an id, the index in p and id plus one (0: not in the set), so that a socket is found without a search */
struct sw_loop { pfd_t *p; uint32_t *id, *at; unsigned n, cap, atcap, next; };
#define ID_SLOT(id) ((id) & 0xFFFFu)

sw_loop_t *sw_loop_new(void) { return calloc(1, sizeof(sw_loop_t)); }

void sw_loop_free(sw_loop_t *l) { if (l) { free(l->p); free(l->id); free(l->at); free(l); } }

static unsigned at_id(const sw_loop_t *l, uint32_t id) {   /* n = not there */
    unsigned i = ID_SLOT(id) < l->atcap ? l->at[ID_SLOT(id)] : 0;
    return i && l->id[i - 1] == id ? i - 1 : l->n;
}

int sw_loop_add(sw_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
    if (ID_SLOT(id) >= l->atcap) {
        unsigned c = l->atcap ? l->atcap : 64;
        while (c <= ID_SLOT(id)) c *= 2;   /* (65536 at most) */
        uint32_t *a = realloc(l->at, c * sizeof *a);
        if (!a) return -1;
        memset(a + l->atcap, 0, (c - l->atcap) * sizeof *a);
        l->at = a;
        l->atcap = c;
    }
    if (l->at[ID_SLOT(id)]) return -1;   /* (in use: the caller's mistake) */
    if (l->n == l->cap) {
        unsigned c = l->cap ? l->cap * 2 : 64;
        pfd_t *p = realloc(l->p, c * sizeof *p);
        if (!p) return -1;
        l->p = p;
        uint32_t *d = realloc(l->id, c * sizeof *d);
        if (!d) return -1;
        l->id = d;
        l->cap = c;
    }
    l->p[l->n].fd = s;
    l->p[l->n].events = write ? POLLOUT : POLLIN;
    l->p[l->n].revents = 0;
    l->id[l->n++] = id;
    l->at[ID_SLOT(id)] = l->n;
    return 0;
}

int sw_loop_to_read(sw_loop_t *l, dq_sock_t s, uint32_t id) {
    unsigned i = at_id(l, id);
    if (i == l->n || l->p[i].fd != s) return -1;
    l->p[i].events = POLLIN;
    return 0;
}

void sw_loop_close(sw_loop_t *l, dq_sock_t s, uint32_t id) {
    unsigned i = at_id(l, id);
    if (i < l->n) {   /* the last one takes its place */
        l->n--;
        l->p[i] = l->p[l->n];
        l->id[i] = l->id[l->n];
        l->at[ID_SLOT(l->id[i])] = i + 1;
        l->at[ID_SLOT(id)] = 0;   /* (after the line above: it may be the last one itself) */
    }
    dq_sock_close(s);
}

int sw_loop_wait(sw_loop_t *l, sw_ev_t *ev, int max, uint64_t wait_us) {
    if (!l->n) {   /* (WSAPoll refuses an empty set) */
        if (wait_us) dq_sleep_us((unsigned)(wait_us > 1000000 ? 1000000 : wait_us));
        return 0;
    }
    if (POLL(l->p, l->n, (int)(wait_us / 1000)) <= 0) return 0;
    int n = 0;
    for (unsigned k = 0; k < l->n && n < max; k++) {   /* from where the last look ended: every socket gets its turn */
        unsigned i = (l->next + k) % l->n;
        if (l->p[i].revents) { ev[n++].id = l->id[i]; if (n == max) l->next = i + 1; }
    }
    return n;
}
#endif
