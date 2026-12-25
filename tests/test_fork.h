#ifndef TEST_FORK_H
#define TEST_FORK_H

/* test_fork.h - fork() for a test program.  Its child waits for something that only the parent can do, so it must not outlive the parent: not when a check calls abort(), and not when a time limit or a
 * signal ends the test.  FreeBSD kills it then (procctl(2), PROC_PDEATHSIG_CTL) */

#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/procctl.h>
#endif

static inline pid_t test_fork(void) {
  const pid_t parent = getpid(), p = fork();
#ifdef __FreeBSD__
  if (p == 0) {
    int sig = SIGKILL;
    (void)procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &sig);
  }
#endif
  if (p == 0 && getppid() != parent) _exit(99);      /* (it had gone before) */
  return p;
}

#endif /* TEST_FORK_H */
