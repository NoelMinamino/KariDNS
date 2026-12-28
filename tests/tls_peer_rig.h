/*
 * tls_peer_rig.h - the link to karidns-tls --role client as the manager makes it, for test_tls_peer.c (both sides by hand) and test_tls_client.c (with the real client role).  The Backend's end of it comes
 * through tls_link_recv(), and the test is kd-tls.  The includer has dns_tls_link.h and dns_tls_peer.h.
 */
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_ctl;                          /* the manager's end */
static uint32_t g_epoch;
static tls_shm_t g_shm;

typedef struct {
  tls_peer_mem_t *mem;
  int chan, bell, xbell[TLS_PEER_PLACES];
} link_rig_t;                              /* what karidns-tls gets of one link */

static void dgram_pair(int p[2], int sz) {
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, p) != 0) abort();
  for (int i = 0; i < 2; i++)
    if (setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0 || setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0) abort();
}

static void send_fds(int sock, const void *m, size_t len, const int *fds, int n) {
  struct iovec iov = { (void *)(uintptr_t)m, len };
  union { struct cmsghdr h; char c[CMSG_SPACE(TLS_LINK_FDS_MAX * sizeof(int))]; } u;
  memset(&u, 0, sizeof(u));
  struct msghdr h = { .msg_iov = &iov, .msg_iovlen = 1 };
  if (n > 0) {
    h.msg_control = u.c;
    h.msg_controllen = (socklen_t)CMSG_SPACE(sizeof(int) * (size_t)n);
    u.h.cmsg_level = SOL_SOCKET;
    u.h.cmsg_type = SCM_RIGHTS;
    u.h.cmsg_len = (socklen_t)CMSG_LEN(sizeof(int) * (size_t)n);
    memcpy(CMSG_DATA(&u.h), fds, sizeof(int) * (size_t)n);
  }
  if (sendmsg(sock, &h, 0) != (ssize_t)len) abort();
}

/* A start of karidns-tls: *r is its part, the result the Backend's.  NULL: the Backend did not take it */
static tls_link_t *link_start(link_rig_t *r) {
  int fd[TLS_LINK_FDS_MAX], chan[2];
  fd[TLS_LINK_MEM] = memfd_create("test", MFD_CLOEXEC);
  if (fd[TLS_LINK_MEM] < 0 || ftruncate(fd[TLS_LINK_MEM], (off_t)sizeof(tls_peer_mem_t)) != 0) abort();
  r->mem = mmap(NULL, sizeof(tls_peer_mem_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd[TLS_LINK_MEM], 0);
  if (r->mem == MAP_FAILED) abort();
  dgram_pair(chan, 200000);
  fd[TLS_LINK_CHAN] = chan[0];
  r->chan = chan[1];
  fd[TLS_LINK_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  fd[TLS_LINK_PEER_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  r->bell = dup(fd[TLS_LINK_PEER_BELL]);
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {
    fd[TLS_LINK_XBELL + i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    r->xbell[i] = dup(fd[TLS_LINK_XBELL + i]);
    if (r->xbell[i] < 0) abort();
  }
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LINK, ++g_epoch, 0 };
  send_fds(g_ctl, &m, sizeof(m), fd, TLS_LINK_XBELL + (int)g_tls_cli.n);
  for (int i = 0; i < TLS_LINK_XBELL + (int)g_tls_cli.n; i++) close(fd[i]);
  tls_link_t *l = NULL;
  uint32_t epoch;
  if (tls_link_recv(&g_tls_cli, &l, &epoch) != TLS_CTL_LINK) return NULL;
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {      /* (as kd-tls does) */
    struct kevent ev;
    EV_SET(&ev, l->fd[TLS_LINK_XBELL + i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(tls_peers_kq_of(i), &ev, 1, NULL, 0, NULL) != 0) abort();
  }
  return l;
}

static void link_rig_free(link_rig_t *r) {
  munmap(r->mem, sizeof(*r->mem));
  if (r->chan >= 0) close(r->chan);
  close(r->bell);
  for (uint32_t i = 0; i < g_tls_cli.n; i++) close(r->xbell[i]);
}

static void link_down(tls_link_t *l) {
  tls_peers_down(l);
  tls_link_put(l);
}

/* The Backend's end of the socket pair and the kqueues of the places, as at the start of the server */
static void backend_start(void) {
  int p[2];
  dgram_pair(p, 200000);
  g_ctl = p[0];
  g_tls_cli.ctl_fd = p[1];
  g_tls_cli.shm = &g_shm;
  g_tls_cli.wanted = true;
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) {
    struct kevent ev;
    const int kq = kqueue();
    EV_SET(&ev, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kq < 0 || kevent(kq, &ev, 1, NULL, 0, NULL) != 0) abort();
    tls_peers_kq(i, kq);
  }
}
