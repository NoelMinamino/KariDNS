#ifndef DNS_PORTABLE_H
#define DNS_PORTABLE_H

/*
 * dns_portable.h - calls that macOS does not have, for programs that are made for FreeBSD and Linux and whose tests run on macOS too (karidns-ctrl, karictl).
 */

#include <fcntl.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* a socket that does not wait and that no program after an exec has; -1: errno */
static inline int kari_socket_nonblock(int family, int type) {
#if defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
  return socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#else
  const int fd = socket(family, type, 0);
  if (fd < 0 || (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0)) return fd;
  close(fd);
  return -1;
#endif
}

static inline int kari_fdatasync(int fd) {
#ifdef __APPLE__
  return fsync(fd);
#else
  return fdatasync(fd);
#endif
}

/* a memset() that the compiler does not leave out */
static inline void kari_wipe(void *p, size_t n) {
#ifdef __APPLE__
  volatile unsigned char *b = p;
  while (n--) *b++ = 0;
#else
  explicit_bzero(p, n);
#endif
}

#endif /* DNS_PORTABLE_H */
