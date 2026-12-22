/* the platform glue of the client tools (dq_plat.h) */
#include "dq_plat.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#ifdef __linux__
#include <sched.h>
#endif
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/cpuset.h>
#include <pthread_np.h>
#endif
#endif

#ifdef _WIN32
unsigned dq_fd_limit(void) { return 16384; }   /* Winsock sockets are not descriptors of a table of fixed size */
#else
unsigned dq_fd_limit(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return 1024;
    if (rl.rlim_cur < rl.rlim_max) {   /* the soft limit is what a shell set; the tool may go up to the hard one (macOS: kern.maxfilesperproc caps it, then the old limit stays) */
        struct rlimit up = rl;
        up.rlim_cur = rl.rlim_max;
        if (up.rlim_cur > (rlim_t)1048576) up.rlim_cur = (rlim_t)1048576;
#ifdef __APPLE__   /* (the limit macOS accepts is kern.maxfilesperproc, not the hard limit: that one may be RLIM_INFINITY) */
        int mx = 0;
        size_t ml = sizeof mx;
        if (sysctlbyname("kern.maxfilesperproc", &mx, &ml, NULL, 0) == 0 && mx > 0 && up.rlim_cur > (rlim_t)mx) up.rlim_cur = (rlim_t)mx;
#endif
        if (setrlimit(RLIMIT_NOFILE, &up) == 0) rl = up;
    }
    return rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > (rlim_t)1048576 ? 1048576u : (unsigned)rl.rlim_cur;
}
#endif

#ifdef _WIN32
static LARGE_INTEGER g_qpc_freq;

int dq_net_init(void) {
    WSADATA wd;
    QueryPerformanceFrequency(&g_qpc_freq);
    return WSAStartup(MAKEWORD(2, 2), &wd) == 0 ? 0 : -1;
}

uint64_t dq_now_ns(void) {
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return (uint64_t)((double)c.QuadPart * 1e9 / (double)g_qpc_freq.QuadPart);
}

void dq_sleep_us(unsigned us) { Sleep(us < 1000 ? 1 : us / 1000); }

unsigned dq_ncpus(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? si.dwNumberOfProcessors : 1;
}

int dq_pin_thread(unsigned nth) {
    DWORD_PTR m = ((DWORD_PTR)1) << (nth % (8 * sizeof(DWORD_PTR)));
    return SetThreadAffinityMask(GetCurrentThread(), m) ? 0 : -1;
}
#else
int dq_net_init(void) { return 0; }

uint64_t dq_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

void dq_sleep_us(unsigned us) {
    struct timespec ts = { .tv_sec = us / 1000000, .tv_nsec = (long)(us % 1000000) * 1000 };
    nanosleep(&ts, NULL);
}

#if defined(__linux__)
unsigned dq_ncpus(void) {
    cpu_set_t s;
    if (sched_getaffinity(0, sizeof s, &s) == 0) {
        int n = CPU_COUNT(&s);
        if (n > 0) return (unsigned)n;
    }
    return 1;
}

int dq_pin_thread(unsigned nth) {
    cpu_set_t allowed, one;
    if (sched_getaffinity(0, sizeof allowed, &allowed) != 0) return -1;
    int n = CPU_COUNT(&allowed);
    if (n <= 0) return -1;
    unsigned want = nth % (unsigned)n, seen = 0;
    for (int i = 0; i < CPU_SETSIZE; i++) {
        if (!CPU_ISSET(i, &allowed)) continue;
        if (seen++ != want) continue;
        CPU_ZERO(&one);
        CPU_SET(i, &one);
        return pthread_setaffinity_np(pthread_self(), sizeof one, &one) == 0 ? 0 : -1;
    }
    return -1;
}
#elif defined(__FreeBSD__)
unsigned dq_ncpus(void) {
    cpuset_t s;
    if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof s, &s) == 0) {
        unsigned n = 0;
        for (int i = 0; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &s)) n++;
        if (n) return n;
    }
    return 1;
}

int dq_pin_thread(unsigned nth) {
    cpuset_t allowed, one;
    if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof allowed, &allowed) != 0) return -1;
    unsigned n = 0;
    for (int i = 0; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &allowed)) n++;
    if (n == 0) return -1;
    unsigned want = nth % n, seen = 0;
    for (int i = 0; i < CPU_SETSIZE; i++) {
        if (!CPU_ISSET(i, &allowed)) continue;
        if (seen++ != want) continue;
        CPU_ZERO(&one);
        CPU_SET(i, &one);
        return pthread_setaffinity_np(pthread_self(), sizeof one, &one) == 0 ? 0 : -1;
    }
    return -1;
}
#else
unsigned dq_ncpus(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (unsigned)n : 1;
}

int dq_pin_thread(unsigned nth) {   /* macOS has no thread affinity */
    (void)nth;
    return -1;
}
#endif
#endif

#ifdef _WIN32
int dq_sock_nonblock(dq_sock_t s) { u_long on = 1; return ioctlsocket(s, FIONBIO, &on); }
void dq_sock_close(dq_sock_t s) { closesocket(s); }
bool dq_sock_would_block(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
bool dq_sock_in_progress(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
int dq_sock_errno(void) { return WSAGetLastError(); }
const char *dq_sock_strerror(int e, char *buf, size_t n) {
    if (!FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)e, 0, buf, (DWORD)n, NULL)) snprintf(buf, n, "error %d", e);
    size_t l = strlen(buf);
    while (l && (buf[l - 1] == '\r' || buf[l - 1] == '\n' || buf[l - 1] == ' ')) buf[--l] = '\0';
    return buf;
}
#else
int dq_sock_nonblock(dq_sock_t s) {
    int fl = fcntl(s, F_GETFL, 0);
    return fl < 0 ? -1 : fcntl(s, F_SETFL, fl | O_NONBLOCK);
}
void dq_sock_close(dq_sock_t s) { close(s); }
bool dq_sock_would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
bool dq_sock_in_progress(void) { return errno == EINPROGRESS || errno == EINTR; }
int dq_sock_errno(void) { return errno; }
const char *dq_sock_strerror(int e, char *buf, size_t n) { (void)buf; (void)n; return strerror(e); }
#endif
