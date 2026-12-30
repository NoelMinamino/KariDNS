/* tests/t3/t3_clock.c - a wall clock that jumps, for one server of the distribution test (0.8 B3, T3).
 *
 * A library for LD_PRELOAD: time(), gettimeofday() and clock_gettime() of the wall clocks say so many seconds more as stand in the file T3_CLOCK (8 octets, int64_t, of this machine).  The file is
 * mapped before the program starts, so it holds in the sandbox and in every process that is forked, and the test changes it while they run.  The monotonic clocks, and the clock of the host, stay as
 * they are.  Nothing of it is in any build of KariDNS.  The programs that the server starts (karidns-ctrl, karidns-dbloader) get an empty environment, so they keep the clock of the host. */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const int64_t none;
static const volatile int64_t *shift = &none;
static int (*real_clock)(clockid_t, struct timespec *);

__attribute__((constructor)) static void start(void) {
  real_clock = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_NEXT, "clock_gettime");
  const char *const f = getenv("T3_CLOCK");
  const int fd = f ? open(f, O_RDONLY | O_CLOEXEC) : -1;
  if (fd < 0) return;
  void *const p = mmap(NULL, sizeof(int64_t), PROT_READ, MAP_SHARED, fd, 0);
  close(fd);
  if (p != MAP_FAILED) shift = p;
}

static int is_wall(clockid_t c) {
  switch (c) {
  case CLOCK_REALTIME:
#ifdef CLOCK_REALTIME_PRECISE
  case CLOCK_REALTIME_PRECISE:
#endif
#ifdef CLOCK_REALTIME_FAST
  case CLOCK_REALTIME_FAST:
#endif
#ifdef CLOCK_SECOND
  case CLOCK_SECOND:
#endif
    return 1;
  default:
    return 0;
  }
}

int clock_gettime(clockid_t c, struct timespec *t) {
  if (!real_clock) start();
  const int r = real_clock(c, t);
  if (r == 0 && is_wall(c)) t->tv_sec += *shift;
  return r;
}

time_t time(time_t *t) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
  if (t) *t = ts.tv_sec;
  return ts.tv_sec;
}

int gettimeofday(struct timeval *restrict t, struct timezone *restrict z) {
  struct timespec ts;
  (void)z;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1;
  if (t) { t->tv_sec = ts.tv_sec; t->tv_usec = ts.tv_nsec / 1000; }
  return 0;
}
