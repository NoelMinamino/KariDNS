/* slow_fsync.c - LD_PRELOAD library of run_db_slow_disk_test.sh, run_store_start_test.sh and run_db_signer_restart_test.sh.  The file SLOW_FSYNC has two or three ints (mapped at the start, before a sandbox; the test changes them while the program runs):
 *   the milliseconds that every fsync() and fdatasync() takes longer; below 0: none is made, whatever the disk does (a test that is about time and not about the disk)
 *   not 0: a write to a file waits while the file is being synced, as on UFS (kern_fsync() holds the lock of the vnode)
 *   not 0: every fsync() fails with EIO, after its time */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int zero[3];
static volatile int *conf = zero;
#define NLOCK 1024
static pthread_mutex_t lock[NLOCK];                          /* by descriptor: the server syncs and writes a file through the same one (an fstat() for the inode is a violation of the sandbox, which ends the server) */

__attribute__((constructor)) static void slow_fsync_init(void) {
    for (int i = 0; i < NLOCK; i++) pthread_mutex_init(&lock[i], NULL);
    const char *f = getenv("SLOW_FSYNC");
    const int fd = f ? open(f, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) return;
    void *p = mmap(NULL, sizeof(zero), PROT_READ, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) conf = p;
    close(fd);
}
/* the lock of the file, NULL: none (not wanted) */
static pthread_mutex_t *file_lock(int fd) {
    if (conf[1] == 0 || fd < 0 || fd >= NLOCK) return NULL;
    pthread_mutex_lock(&lock[fd]);
    return &lock[fd];
}
#define REAL(name) static __typeof__(name) *real; if (!real) real = (__typeof__(name) *)dlsym(RTLD_NEXT, #name)
static int slow_sync(int fd, int (*real)(int)) {
    pthread_mutex_t *l = file_lock(fd);
    const int m = conf[0];
    if (m < 0) {
        if (l) pthread_mutex_unlock(l);
        return 0;
    }
    if (m > 0) {
        struct timespec t = { m / 1000, (long)(m % 1000) * 1000000L };
        nanosleep(&t, NULL);
    }
    const int bad = conf[2];
    const int r = bad ? -1 : real(fd);
    if (l) pthread_mutex_unlock(l);
    if (bad) errno = EIO;
    return r;
}
int fsync(int fd) { REAL(fsync); return slow_sync(fd, real); }
int fdatasync(int fd) { REAL(fdatasync); return slow_sync(fd, real); }
#define HELD(call) do { pthread_mutex_t *l = file_lock(fd); const ssize_t r = call; if (l) pthread_mutex_unlock(l); return r; } while (0)
ssize_t write(int fd, const void *b, size_t n) { REAL(write); HELD(real(fd, b, n)); }
ssize_t pwrite(int fd, const void *b, size_t n, off_t o) { REAL(pwrite); HELD(real(fd, b, n, o)); }
ssize_t writev(int fd, const struct iovec *v, int n) { REAL(writev); HELD(real(fd, v, n)); }
ssize_t pwritev(int fd, const struct iovec *v, int n, off_t o) { REAL(pwritev); HELD(real(fd, v, n, o)); }
