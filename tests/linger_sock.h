#ifndef LINGER_SOCK_H
#define LINGER_SOCK_H
/*
 * linger_sock.h - a descriptor whose last close() waits: what a process that has been taken over would send to the manager (SCM_RIGHTS).
 *
 * A connected TCP socket with SO_LINGER and data that its peer does not read: close() (of the last reference, also the one inside recvmsg() for a descriptor there
 * was no room for) sleeps until the data is taken or the time is over.  listen() and accept() are enough to make one, so a sandbox does not stop it.
 */
#include <assert.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* For a test in one process: the linger, and the limit that says whether a close() took it.  A close() that waits takes all of the linger, so half of it tells the two apart; the limit is no
 * statement about the speed, and a slow host does not come near it. */
#define LINGER_SEC 30
#define LINGER_LIMIT_MS (LINGER_SEC * 1000L / 2)

/* A listener for the other ends (the connections are never accepted, so nothing is read; keep it open: with it they are gone, and no close() waits) */
static inline int linger_peer(int *port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof(a);
    const int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), sz = 4096;
    assert(l >= 0 && setsockopt(l, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) == 0);
    assert(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 8) == 0 && getsockname(l, (struct sockaddr *)&a, &al) == 0);
    *port = ntohs(a.sin_port);
    return l;
}

/* The socket, connected to that port */
static inline int linger_sock(int seconds, int port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)port);
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof(a)) != 0) {
        perror("linger_sock");
        abort();
    }
    static const char junk[65536];
    int fl = fcntl(c, F_GETFL, 0);
    assert(fl >= 0 && fcntl(c, F_SETFL, fl | O_NONBLOCK) == 0);
    while (send(c, junk, sizeof(junk), MSG_NOSIGNAL) > 0) {}         /* until both buffers are full */
    assert(fcntl(c, F_SETFL, fl) == 0);                              /* (a non-blocking socket does not wait in close()) */
    struct linger lg = { 1, seconds };
    assert(setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) == 0);
    return c;
}

/* One octet with the descriptor fd on the unix socket s; the caller's fd is closed either way, without waiting when it did not go */
static inline bool linger_send(int s, int fd) {
    char x = 0;
    struct iovec iov = { &x, 1 };
    union { struct cmsghdr h; char c[CMSG_SPACE(sizeof(int))]; } u;
    memset(&u, 0, sizeof(u));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = u.c;
    mh.msg_controllen = sizeof(u.c);
    struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    const bool ok = sendmsg(s, &mh, MSG_NOSIGNAL | MSG_DONTWAIT) == 1;
    if (!ok) {
        struct linger lg = { 0, 0 };
        (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    }
    close(fd);
    return ok;
}

static inline long linger_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
#endif
