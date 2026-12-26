/* slow_fsync.c - LD_PRELOAD library of run_db_slow_disk_test.sh: every fsync() and fdatasync() takes as many milliseconds longer as the first int of the file SLOW_FSYNC says (mapped at the start, before a
 * sandbox; the test changes it while the program runs). */
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static int zero;
static volatile int *ms = &zero;

__attribute__((constructor)) static void slow_fsync_init(void) {
    const char *f = getenv("SLOW_FSYNC");
    const int fd = f ? open(f, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) return;
    void *p = mmap(NULL, sizeof(int), PROT_READ, MAP_SHARED, fd, 0);
    if (p != MAP_FAILED) ms = p;
    close(fd);
}
static void wait_ms(void) {
    const int m = *ms;
    if (m <= 0) return;
    struct timespec t = { m / 1000, (long)(m % 1000) * 1000000L };
    nanosleep(&t, NULL);
}
int fsync(int fd) {
    static int (*real)(int);
    if (!real) real = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    wait_ms();
    return real(fd);
}
int fdatasync(int fd) {
    static int (*real)(int);
    if (!real) real = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    wait_ms();
    return real(fd);
}
