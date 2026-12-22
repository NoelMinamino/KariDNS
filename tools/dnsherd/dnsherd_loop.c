/* dnsherd: the readiness of the sockets (dnsherd_loop.h) */
#include "dnsherd_loop.h"
#include <stdlib.h>

#if !defined(HD_LOOP_POLL) && (defined(__FreeBSD__) || defined(__APPLE__))
#define LOOP_KQUEUE 1
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>
#elif !defined(HD_LOOP_POLL) && defined(__linux__)
#define LOOP_EPOLL 1
#include <sys/epoll.h>
#include <unistd.h>
#elif !defined(_WIN32)
#include <poll.h>
#endif

#define EVMAX 256

#if defined(LOOP_KQUEUE)
const char *const hd_loop_name = "kqueue";
struct hd_loop { int fd; };

hd_loop_t *hd_loop_new(void) {
    hd_loop_t *l = malloc(sizeof *l);
    if (l && (l->fd = kqueue()) < 0) { free(l); l = NULL; }
    return l;
}

void hd_loop_free(hd_loop_t *l) { if (l) { close(l->fd); free(l); } }

int hd_loop_add(hd_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
    struct kevent k;
    EV_SET(&k, (uintptr_t)s, write ? EVFILT_WRITE : EVFILT_READ, EV_ADD, 0, 0, (void *)(uintptr_t)id);
    return kevent(l->fd, &k, 1, NULL, 0, NULL) < 0 ? -1 : 0;
}

int hd_loop_to_read(hd_loop_t *l, dq_sock_t s, uint32_t id) {
    struct kevent k[2];
    EV_SET(&k[0], (uintptr_t)s, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    EV_SET(&k[1], (uintptr_t)s, EVFILT_READ, EV_ADD, 0, 0, (void *)(uintptr_t)id);
    return kevent(l->fd, k, 2, NULL, 0, NULL) < 0 ? -1 : 0;
}

void hd_loop_close(hd_loop_t *l, dq_sock_t s, uint32_t id) { (void)l; (void)id; close(s); }   /* (the kernel takes a closed socket out) */

int hd_loop_wait(hd_loop_t *l, hd_ev_t *ev, int max, uint64_t wait_us) {
    struct kevent k[EVMAX];
    struct timespec ts = { .tv_sec = (time_t)(wait_us / 1000000), .tv_nsec = (long)(wait_us % 1000000) * 1000 };
    int n = kevent(l->fd, NULL, 0, k, max < EVMAX ? max : EVMAX, &ts);
    for (int i = 0; i < n; i++) ev[i].id = (uint32_t)(uintptr_t)k[i].udata;
    return n > 0 ? n : 0;
}

#elif defined(LOOP_EPOLL)
const char *const hd_loop_name = "epoll";
struct hd_loop { int fd; };

hd_loop_t *hd_loop_new(void) {
    hd_loop_t *l = malloc(sizeof *l);
    if (l && (l->fd = epoll_create1(EPOLL_CLOEXEC)) < 0) { free(l); l = NULL; }
    return l;
}

void hd_loop_free(hd_loop_t *l) { if (l) { close(l->fd); free(l); } }

int hd_loop_add(hd_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
    struct epoll_event e = { .events = write ? EPOLLOUT : EPOLLIN, .data.u32 = id };
    return epoll_ctl(l->fd, EPOLL_CTL_ADD, s, &e);
}

int hd_loop_to_read(hd_loop_t *l, dq_sock_t s, uint32_t id) {
    struct epoll_event e = { .events = EPOLLIN, .data.u32 = id };
    return epoll_ctl(l->fd, EPOLL_CTL_MOD, s, &e);
}

void hd_loop_close(hd_loop_t *l, dq_sock_t s, uint32_t id) { (void)l; (void)id; close(s); }   /* (the kernel takes a closed socket out) */

int hd_loop_wait(hd_loop_t *l, hd_ev_t *ev, int max, uint64_t wait_us) {
    struct epoll_event e[EVMAX];
    /* whole milliseconds, rounded down: the last part of a wait is spun, or every arrival would be up to 1 ms late */
    int n = epoll_wait(l->fd, e, max < EVMAX ? max : EVMAX, (int)(wait_us / 1000));
    for (int i = 0; i < n; i++) ev[i].id = e[i].data.u32;
    return n > 0 ? n : 0;
}

#else
#ifdef _WIN32
const char *const hd_loop_name = "WSAPoll";
typedef WSAPOLLFD pfd_t;
#define POLL(p, n, ms) WSAPoll(p, (ULONG)(n), ms)
#else
const char *const hd_loop_name = "poll";
typedef struct pollfd pfd_t;
#define POLL(p, n, ms) poll(p, (nfds_t)(n), ms)
#endif
struct hd_loop { pfd_t *p; uint32_t *id; unsigned n, cap, next; };

hd_loop_t *hd_loop_new(void) { return calloc(1, sizeof(hd_loop_t)); }

void hd_loop_free(hd_loop_t *l) { if (l) { free(l->p); free(l->id); free(l); } }

static unsigned at_id(const hd_loop_t *l, uint32_t id) {
    unsigned i = 0;
    while (i < l->n && l->id[i] != id) i++;
    return i;
}

int hd_loop_add(hd_loop_t *l, dq_sock_t s, bool write, uint32_t id) {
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
    return 0;
}

int hd_loop_to_read(hd_loop_t *l, dq_sock_t s, uint32_t id) {
    unsigned i = at_id(l, id);
    if (i == l->n || l->p[i].fd != s) return -1;
    l->p[i].events = POLLIN;
    return 0;
}

void hd_loop_close(hd_loop_t *l, dq_sock_t s, uint32_t id) {
    unsigned i = at_id(l, id);
    if (i < l->n) { l->n--; l->p[i] = l->p[l->n]; l->id[i] = l->id[l->n]; }
    dq_sock_close(s);
}

int hd_loop_wait(hd_loop_t *l, hd_ev_t *ev, int max, uint64_t wait_us) {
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
