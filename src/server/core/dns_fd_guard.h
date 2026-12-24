#ifndef DNS_FD_GUARD_H
#define DNS_FD_GUARD_H

/*
 * dns_fd_guard.h - recv(), read() and close() on a unix socket that somebody else writes to, without waiting for what that somebody put into it (0.8).
 *
 * A unix socket can carry descriptors.  Those the reader did not ask for are closed by the kernel, inside its recv(), and those that lie unread inside the close() of the socket.  Such a
 * close() can be the last one of a TCP socket with SO_LINGER, which waits for its peer (FreeBSD soclose()), and with it the thread waits.  The reader cannot refuse descriptors, and what
 * it could do with one that it has received depends on the rights that the sender left on it.  A pipe does not have the problem; this is for the sockets that have to stay sockets: the
 * control socket, the streams of karidns-dbloader, the connection to a dnstap collector.
 *
 * The wait can be interrupted, and the interrupted close() is completed.  So a timer of the thread sends it a signal every FDG_MS while it is in one of these calls; one signal, pending until
 * the thread is back from the kernel, ends all waits of the call.  Otherwise the calls do what they always did: a non-blocking recv() or read() is over long before the timer.  A blocking
 * recv() returns with EINTR after FDG_MS: its caller looks at the time itself.
 *
 * What it does not do:
 *   - The call can still take a tick of that timer: 5 ms with the usual kern.hz of 1000, 10 to 20 ms with 100 (many virtual machines).  So the thread can be made slower, but not be stopped.
 *   - Only a wait that a signal ends is cut short.  A close() that does not listen to signals (some file systems) waits as it did.
 *   - The exit of the process is not covered: the kernel removes the timers first and closes the descriptors then.  What lies unread in a socket at that moment has to be closed before
 *     (control_drop_clients()), or the process needs another SIGKILL (the shutdown of the manager repeats it).
 *
 * A timer is no descriptor and no I/O; the system calls are open in capability mode (Rule 2 of the Backend's sandbox is not touched).  They are called by number because the functions of
 * librt would put that library into every program.  If no timer can be made the calls are the plain ones (said once).
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <pthread_np.h>
#include <sys/syscall.h>
#endif

#define FDG_MS 5                           /* (rounded up to the ticks of the kernel) */
#define FDG_SIGNAL SIGURG                  /* (nothing else uses it, and without a handler it is ignored) */

#ifdef __FreeBSD__
static inline void fdg_nop(int sig) { (void)sig; }

static _Thread_local int fdg_timer;        /* 0: not made yet, -1: cannot be made, else its number + 1 (of this thread, in this file) */

static inline bool fdg_make(void) {
  struct sigaction sa;
  struct sigevent ev;
  sigset_t set;
  int id = -1;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = fdg_nop;                 /* (no SA_RESTART: the signal has to end the wait) */
  sigemptyset(&sa.sa_mask);
  sigemptyset(&set);
  sigaddset(&set, FDG_SIGNAL);
  memset(&ev, 0, sizeof(ev));
  ev.sigev_notify = SIGEV_THREAD_ID;
  ev.sigev_signo = FDG_SIGNAL;
  ev.sigev_notify_thread_id = pthread_getthreadid_np();
  if (sigaction(FDG_SIGNAL, &sa, NULL) == 0 && pthread_sigmask(SIG_UNBLOCK, &set, NULL) == 0 && syscall(SYS_ktimer_create, CLOCK_MONOTONIC, &ev, &id) == 0) {
    fdg_timer = id + 1;
    return true;
  }
  syslog(LOG_WARNING, "[Sandbox] no timer for a thread that reads a unix socket: %s; a descriptor sent to it could hold it up", strerror(errno));
  fdg_timer = -1;
  return false;
}

static inline bool fdg_set(bool on) {
  const struct timespec t = { 0, on ? FDG_MS * 1000000L : 0 };
  const struct itimerspec its = { t, t };
  return syscall(SYS_ktimer_settime, fdg_timer - 1, 0, &its, NULL) == 0;
}

static inline bool fdg_begin(void) {
  if (fdg_timer < 0) return false;
  if (fdg_timer > 0 && fdg_set(true)) return true;
  return fdg_make() && fdg_set(true);      /* (the first call of the thread, or the thread of a new process: a timer does not go through fork()) */
}

static inline void fdg_end(bool armed) {
  const int e = errno;
  if (armed) (void)fdg_set(false);
  errno = e;
}
#else
static inline bool fdg_begin(void) { return false; }
static inline void fdg_end(bool armed) { (void)armed; }
#endif

static inline ssize_t fdg_recv(int fd, void *buf, size_t n, int flags) {
  const bool a = fdg_begin();
  const ssize_t r = recv(fd, buf, n, flags);
  fdg_end(a);
  return r;
}

static inline ssize_t fdg_read(int fd, void *buf, size_t n) {
  const bool a = fdg_begin();
  const ssize_t r = read(fd, buf, n);
  fdg_end(a);
  return r;
}

/* (closed also when it returns EINTR) */
static inline void fdg_close(int fd) {
  const bool a = fdg_begin();
  (void)close(fd);
  fdg_end(a);
}

#endif /* DNS_FD_GUARD_H */
