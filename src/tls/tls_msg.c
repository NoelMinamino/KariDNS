/* tls_msg.c - see tls_msg.h.  No allocation */
#include "tls_msg.h"

#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <errno.h>
#include <unistd.h>

#define FDS_MAX 60                         /* of the largest message, that of a link (TLS_LINK_FDS_MAX), and some more */

int tls_recv_fds(int sock, void *msg, size_t len, int *fds, int maxfd) {
  struct iovec iov = { msg, len };
  union {
    struct cmsghdr h;
    char buf[CMSG_SPACE(sizeof(int) * FDS_MAX)];       /* (what does not fit is closed by the kernel, which says MSG_CTRUNC) */
  } u;
  struct msghdr m;
  memset(&m, 0, sizeof(m));
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = u.buf;
  m.msg_controllen = sizeof(u.buf);
  ssize_t n;
  do {
    n = recvmsg(sock, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n < 0) return -1;                    /* (ECONNRESET: the other end is gone.  0 octets are a datagram like any other, not an end) */
  bool bad = (size_t)n != len || (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0;
  int got = 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
    const size_t k = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    for (size_t i = 0; i < k; i++) {
      int fd;
      memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof(fd));
      if (got < maxfd) {
        fds[got++] = fd;
      } else {
        close(fd);
        bad = true;
      }
    }
  }
  if (!bad) return got;
  while (got > 0) close(fds[--got]);
  return -2;
}
