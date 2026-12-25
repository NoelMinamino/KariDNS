#ifndef DNS_PARENT_WATCH_H
#define DNS_PARENT_WATCH_H

/*
 * dns_parent_watch.h - for a program that the manager starts (dns_child_sup.c hands it "--manager-pid N"): it must not outlive the manager.  FreeBSD (kqueue).
 */

#include <errno.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/event.h>
#include <unistd.h>

/* The end of the process `manager` comes on kq as an event with filter EVFILT_PROC.  Before cap_enter().  false: it cannot be watched, or it has ended already (errno; ESRCH):
 * the program ends.
 * The order matters: a manager that ended before the watch began is not seen by it, and its number may be another process by now; but then this process has another parent. */
static inline bool dns_parent_watch(int kq, pid_t manager, void *udata) {
  struct kevent ev;
  EV_SET(&ev, (uintptr_t)manager, EVFILT_PROC, EV_ADD | EV_CLEAR, NOTE_EXIT, 0, udata);
  if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) return false;
  if (getppid() == manager) return true;
  errno = ESRCH;
  return false;
}

#endif /* DNS_PARENT_WATCH_H */
