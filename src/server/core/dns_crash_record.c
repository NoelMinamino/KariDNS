/* dns_crash_record.c - the crash record of the server's processes (0.8 B4; see dns_crash_record.h) */
#include "dns_crash_record.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <link.h>
#include <pthread.h>
#include <stdalign.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <pthread_np.h>
#include <sys/sysctl.h>
#include <sys/thr.h>
#endif

#include "dns_thread_name.h"

/* The stack walk reads words that belong to any frame of the thread, the red zones of the sanitizers included */
#if defined(__clang__) || defined(__GNUC__)
#define CREC_RAW_READ __attribute__((no_sanitize("address", "thread", "undefined")))
#else
#define CREC_RAW_READ
#endif

static const int g_sigs[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP };
#define CREC_NSIGS (sizeof(g_sigs) / sizeof(g_sigs[0]))

static crash_slot_t *g_slots;                    /* CREC_SLOTS, shared; NULL: none */
/* of this process, set before it has a second thread and before the handlers are on */
static crash_slot_t *g_slot;
static char g_role[16];
static crec_seg_t g_segs[CREC_SEGS_MAX];
static int g_nsegs;
static uintptr_t g_page = 4096;
static uintptr_t g_guard;                        /* octets at the low end of a stack that the kernel keeps unmapped (FreeBSD: security.bsd.stack_guard_page) */

/* of a thread: thread-local storage of the program itself, so the handler reaches it without a call, and the alternate stack goes with the thread */
static _Thread_local struct {
  char name[24];
  uintptr_t lo, hi;                              /* its stack; 0: not known */
} t_self;
static _Thread_local alignas(16) unsigned char t_altstack[CREC_ALTSTACK];

/* ---- names ---- */

const char *crec_sig_name(int sig) {
  switch (sig) {
    case SIGSEGV: return "SIGSEGV";
    case SIGBUS: return "SIGBUS";
    case SIGILL: return "SIGILL";
    case SIGFPE: return "SIGFPE";
    case SIGABRT: return "SIGABRT";
    case SIGTRAP: return "SIGTRAP";
    default: return "?";
  }
}

const char *crec_code_name(int sig, int code) {
  static const struct { int sig, code; const char *name; } t[] = {
    { 0, SI_USER, "SI_USER: sent by kill(2)" },
#ifdef SI_LWP
    { 0, SI_LWP, "SI_LWP: sent by thr_kill(2), as abort(3) does" },
#endif
#ifdef SI_KERNEL
    { 0, SI_KERNEL, "SI_KERNEL" },
#endif
    { SIGSEGV, SEGV_MAPERR, "SEGV_MAPERR: address not mapped" },
    { SIGSEGV, SEGV_ACCERR, "SEGV_ACCERR: access not permitted" },
    { SIGBUS, BUS_ADRALN, "BUS_ADRALN" }, { SIGBUS, BUS_ADRERR, "BUS_ADRERR" }, { SIGBUS, BUS_OBJERR, "BUS_OBJERR" },
    { SIGILL, ILL_ILLOPC, "ILL_ILLOPC" }, { SIGILL, ILL_ILLOPN, "ILL_ILLOPN" }, { SIGILL, ILL_PRVOPC, "ILL_PRVOPC" },
    { SIGFPE, FPE_INTDIV, "FPE_INTDIV" }, { SIGFPE, FPE_INTOVF, "FPE_INTOVF" }, { SIGFPE, FPE_FLTINV, "FPE_FLTINV" },
    { SIGTRAP, TRAP_BRKPT, "TRAP_BRKPT" }, { SIGTRAP, TRAP_TRACE, "TRAP_TRACE" },
#ifdef TRAP_CAP
    { SIGTRAP, TRAP_CAP, "TRAP_CAP: Capsicum violation" },
#endif
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
    if (t[i].code == code && (t[i].sig == sig || t[i].sig == 0)) return t[i].name;
  return "?";
}

/* ---- the registers of the CPU ---- */

#if defined(__FreeBSD__) && defined(__amd64__)
#define CREC_REGS_AMD64
#define R(name) (uint64_t)uc->uc_mcontext.mc_##name
#elif defined(__linux__) && defined(__x86_64__)
#define CREC_REGS_AMD64
#define R(name) (uint64_t)uc->uc_mcontext.gregs[CREC_GREG_##name]
#define CREC_GREG_rip REG_RIP
#define CREC_GREG_rsp REG_RSP
#define CREC_GREG_rbp REG_RBP
#define CREC_GREG_rflags REG_EFL
#define CREC_GREG_rax REG_RAX
#define CREC_GREG_rbx REG_RBX
#define CREC_GREG_rcx REG_RCX
#define CREC_GREG_rdx REG_RDX
#define CREC_GREG_rsi REG_RSI
#define CREC_GREG_rdi REG_RDI
#define CREC_GREG_r8 REG_R8
#define CREC_GREG_r9 REG_R9
#define CREC_GREG_r10 REG_R10
#define CREC_GREG_r11 REG_R11
#define CREC_GREG_r12 REG_R12
#define CREC_GREG_r13 REG_R13
#define CREC_GREG_r14 REG_R14
#define CREC_GREG_r15 REG_R15
#endif

#ifdef CREC_REGS_AMD64
static const char *const g_reg_names[] = { "rip", "rsp", "rbp", "rflags", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
#elif defined(__aarch64__)
static const char *const g_reg_names[] = { "elr", "sp", "lr", "spsr", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
                                           "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29" };
#else
static const char *const g_reg_names[] = { NULL };
#endif

const char *crec_reg_name(uint32_t i) { return i < sizeof(g_reg_names) / sizeof(g_reg_names[0]) ? g_reg_names[i] : NULL; }

/* The registers in the order of g_reg_names; the link register in *lr (0: the CPU keeps return addresses on the stack only) */
static uint32_t read_regs(const ucontext_t *uc, uint64_t *r, uint64_t *pc, uint64_t *sp, uint64_t *lr) {
  uint32_t n = 0;
  *lr = 0;
#ifdef CREC_REGS_AMD64
  const uint64_t v[] = { R(rip), R(rsp), R(rbp), R(rflags), R(rax), R(rbx), R(rcx), R(rdx), R(rsi), R(rdi), R(r8), R(r9), R(r10), R(r11), R(r12), R(r13), R(r14), R(r15) };
  for (; n < sizeof(v) / sizeof(v[0]); n++) r[n] = v[n];
  *pc = v[0];
  *sp = v[1];
#elif defined(__FreeBSD__) && defined(__aarch64__)
  const struct gpregs *g = &uc->uc_mcontext.mc_gpregs;
  r[n++] = (uint64_t)g->gp_elr;
  r[n++] = (uint64_t)g->gp_sp;
  r[n++] = (uint64_t)g->gp_lr;
  r[n++] = (uint64_t)g->gp_spsr;
  for (int i = 0; i < 30; i++) r[n++] = (uint64_t)g->gp_x[i];
  *pc = r[0];
  *sp = r[1];
  *lr = r[2];
#elif defined(__linux__) && defined(__aarch64__)
  r[n++] = uc->uc_mcontext.pc;
  r[n++] = uc->uc_mcontext.sp;
  r[n++] = uc->uc_mcontext.regs[30];
  r[n++] = uc->uc_mcontext.pstate;
  for (int i = 0; i < 30; i++) r[n++] = uc->uc_mcontext.regs[i];
  *pc = r[0];
  *sp = r[1];
  *lr = r[2];
#else
  (void)uc;
  (void)r;
  *pc = 0;
  *sp = 0;
#endif
  return n;
}

/* ---- modules ---- */

/* (async-signal-safe: used by the handler) */
static void copy_text(char *dst, size_t cap, const char *src) {
  size_t i = 0;
  for (; i + 1 < cap && src[i]; i++) dst[i] = src[i];
  dst[i] = '\0';
}

/* (async-signal-safe) */
bool crec_lookup(const crec_seg_t *segs, int nsegs, uint64_t a, crec_loc_t *out) {
  for (int i = 0; i < nsegs; i++) {
    if (a < segs[i].lo || a >= segs[i].hi) continue;
    copy_text(out->mod, sizeof(out->mod), segs[i].mod);
    out->off = a - segs[i].base;
    return true;
  }
  out->mod[0] = '\0';
  out->off = a;
  return false;
}

static int note_module(struct dl_phdr_info *info, size_t size, void *arg) {
  (void)size;
  (void)arg;
  const char *name = info->dlpi_name && info->dlpi_name[0] ? info->dlpi_name : "main";
  const char *slash = strrchr(name, '/');
  for (int i = 0; i < info->dlpi_phnum && g_nsegs < CREC_SEGS_MAX; i++) {
    if (info->dlpi_phdr[i].p_type != PT_LOAD || !(info->dlpi_phdr[i].p_flags & PF_X)) continue;
    crec_seg_t *s = &g_segs[g_nsegs++];
    s->base = info->dlpi_addr;
    s->lo = s->base + info->dlpi_phdr[i].p_vaddr;
    s->hi = s->lo + info->dlpi_phdr[i].p_memsz;
    copy_text(s->mod, sizeof(s->mod), slash ? slash + 1 : name);
  }
  return 0;
}

void crec_snapshot_modules(void) {
  g_nsegs = 0;
  dl_iterate_phdr(note_module, NULL);
}

int crec_modules(const crec_seg_t **segs) {
  *segs = g_segs;
  return g_nsegs;
}

/* ---- the handler: async-signal-safe functions only ---- */

/* The counts in the slot are written through a volatile pointer: a fault in the middle of the walk leaves what was found before it */
static void push_code_addr(crash_slot_t *s, const crec_seg_t *segs, int nsegs, uint64_t a) {
  const uint32_t n = s->nstack;
  if (n < CREC_STACK_MAX && crec_lookup(segs, nsegs, a, &s->stack[n])) *(volatile uint32_t *)&s->nstack = n + 1;
}

/* (aarch64: a build that signs its return addresses (-mbranch-protection=pac-ret) has the signature in the upper bits of the saved ones.  Such a word
 * points into no segment and is left out: the record then has the pc, unsigned words and what else looks like code) */
CREC_RAW_READ void crec_scan_stack(crash_slot_t *s, const crec_seg_t *segs, int nsegs, uintptr_t sp, uintptr_t lo, uintptr_t hi) {
  if (lo == 0 || hi <= lo) return;                                      /* (a thread whose stack is not known) */
  if (sp < lo) sp = lo;                                                 /* a stack overflow: the frames start at the low end */
  if (sp >= hi) return;                                                 /* (before the rounding: it wraps at the top of the address space) */
  sp = (sp + sizeof(uintptr_t) - 1) & ~(uintptr_t)(sizeof(uintptr_t) - 1);
  if (sp >= hi) return;                                                 /* (an end that is not aligned) */
  if (hi - sp > CREC_SCAN_MAX) hi = sp + CREC_SCAN_MAX;
  for (; hi - sp >= sizeof(uintptr_t) && s->nstack < CREC_STACK_MAX; sp += sizeof(uintptr_t))
    push_code_addr(s, segs, nsegs, *(const volatile uintptr_t *)sp);
}

uintptr_t crec_stack_low(uintptr_t addr, uintptr_t lo, uintptr_t hi, uintptr_t page) {
  return addr >= lo && addr < hi ? (addr | (page - 1)) + 1 : lo;
}

bool crec_claim(crash_slot_t *s) {
  uint32_t empty = CREC_EMPTY;
  return atomic_compare_exchange_strong_explicit(&s->state, &empty, CREC_WRITING, memory_order_acq_rel, memory_order_acquire);
}

void crec_wait_complete(crash_slot_t *s, int ms) {
  for (int i = 0; i < ms && atomic_load_explicit(&s->state, memory_order_acquire) != CREC_COMPLETE; i++) {
    const struct timespec nap = { 0, 1000000L };
    nanosleep(&nap, NULL);
  }
}

static int64_t self_tid(void) {
#ifdef __FreeBSD__
  long tid = 0;
  thr_self(&tid);
  return tid;
#else
  return syscall(SYS_gettid);
#endif
}

/* The signal again, with its default action.  Returning from the handler is not enough: the system call of a Capsicum violation would just return an
 * error, and the process would go on */
static void die_again(int sig) {
  struct sigaction dfl;
  memset(&dfl, 0, sizeof(dfl));
  dfl.sa_handler = SIG_DFL;
  sigaction(sig, &dfl, NULL);
#ifdef __FreeBSD__
  thr_kill(self_tid(), sig);
#else
  raise(sig);
#endif
  sigset_t one;
  sigemptyset(&one);
  sigaddset(&one, sig);
  sigprocmask(SIG_UNBLOCK, &one, NULL);                                 /* (every signal is blocked in the handler: it is delivered here) */
  _exit(128 + sig);
}

static void crash_handler(int sig, siginfo_t *si, void *ctx) {
  crash_slot_t *s = g_slot;
  if (!crec_claim(s)) {
    /* another thread crashed first.  The process ends with the first signal that is sent again: not before that thread has written its record */
    crec_wait_complete(s, CREC_WAIT_MS);
    die_again(sig);
  }
  uint64_t pc, sp, lr;
  s->nstack = 0;
  s->magic = CREC_MAGIC;
  s->version = CREC_VERSION;
  s->pid = (int32_t)getpid();
  s->tid = self_tid();
  s->when = (int64_t)time(NULL);
  copy_text(s->role, sizeof(s->role), g_role);
  copy_text(s->thread, sizeof(s->thread), t_self.name[0] ? t_self.name : "?");
  copy_text(s->server, sizeof(s->server), KARIDNS_VERSION);
  s->sig = sig;
  s->code = si->si_code;
  s->err = si->si_errno;
  s->sysno = -1;
#if defined(TRAP_CAP) && defined(si_syscall)
  if (sig == SIGTRAP && si->si_code == TRAP_CAP) s->sysno = si->si_syscall;
#endif
  s->addr = (uint64_t)(uintptr_t)si->si_addr;
  s->nregs = read_regs(ctx, s->regs, &pc, &sp, &lr);
  crec_lookup(g_segs, g_nsegs, pc, &s->pc);
  atomic_store_explicit(&s->state, CREC_CORE_DONE, memory_order_release);
  /* from here on a fault ends the process at once (every signal is blocked), with the core above whole */
  if (lr) push_code_addr(s, g_segs, g_nsegs, lr);
  const uintptr_t lo = sig == SIGSEGV || sig == SIGBUS ? crec_stack_low((uintptr_t)si->si_addr, t_self.lo, t_self.hi, g_page) : t_self.lo;
  crec_scan_stack(s, g_segs, g_nsegs, (uintptr_t)sp, lo, t_self.hi);
  atomic_store_explicit(&s->state, CREC_COMPLETE, memory_order_release);
  die_again(sig);
}

/* ---- a child ---- */

void crec_thread_start(const char *name) {
  pthread_attr_t a;
  void *lo = NULL;
  size_t size = 0;
  copy_text(t_self.name, sizeof(t_self.name), name);
#ifdef __FreeBSD__
  if (pthread_attr_init(&a) == 0) {
    if (pthread_attr_get_np(pthread_self(), &a) == 0 && pthread_attr_getstack(&a, &lo, &size) == 0) {
      t_self.lo = (uintptr_t)lo;
      t_self.hi = t_self.lo + size;
    }
    pthread_attr_destroy(&a);
  }
#else
  if (pthread_getattr_np(pthread_self(), &a) == 0) {
    if (pthread_attr_getstack(&a, &lo, &size) == 0) {
      t_self.lo = (uintptr_t)lo;
      t_self.hi = t_self.lo + size;
    }
    pthread_attr_destroy(&a);
  }
#endif
  if (t_self.hi - t_self.lo > g_guard) t_self.lo += g_guard;
  /* an alternate stack that is there already stays: the runtime of AddressSanitizer makes one for each thread and unmaps whatever is set at its end */
  stack_t old, ss;
  if (sigaltstack(NULL, &old) == 0 && !(old.ss_flags & SS_DISABLE)) return;
  memset(&ss, 0, sizeof(ss));
  ss.ss_sp = (void *)t_altstack;
  ss.ss_size = sizeof(t_altstack);
  sigaltstack(&ss, NULL);
}

void crec_install(crash_slot_t *s, const char *role) {
  struct sigaction sa;
  g_slot = s;
  copy_text(g_role, sizeof(g_role), role);
  crec_snapshot_modules();
  const long page = sysconf(_SC_PAGESIZE);
  if (page > 0) g_page = (uintptr_t)page;
#ifdef __FreeBSD__
  int pages = 0;
  size_t len = sizeof(pages);
  if (sysctlbyname("security.bsd.stack_guard_page", &pages, &len, NULL, 0) == 0 && pages > 0) g_guard = (uintptr_t)pages * g_page;
#endif
  g_dns_thread_hook = crec_thread_start;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = crash_handler;
  sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
  sigfillset(&sa.sa_mask);
  for (size_t i = 0; i < CREC_NSIGS; i++) sigaction(g_sigs[i], &sa, NULL);
}

void crash_record_child(int slot, const char *role) {
  crash_slot_t *s = crash_record_slot(slot);
#ifndef SANITIZER_BUILD
  if (s) crec_install(s, role);
#else
  (void)s;
  (void)role;
#endif
}

/* ---- the manager ---- */

bool crash_record_init(void) {
  if (g_slots) return true;
  void *p = mmap(NULL, sizeof(crash_slot_t) * CREC_SLOTS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  if (p == MAP_FAILED) return false;
  g_slots = p;                                                          /* (zero filled: CREC_EMPTY) */
  return true;
}

crash_slot_t *crash_record_slot(int idx) { return g_slots && idx >= 0 && idx < CREC_SLOTS ? &g_slots[idx] : NULL; }

/* A text of a child: ended, and printable ASCII only */
static void clean_text(char *t, size_t cap) {
  t[cap - 1] = '\0';
  for (; *t; t++)
    if (*t < 0x20 || *t > 0x7e) *t = '?';
}

crec_state_t crash_record_take(crash_slot_t *slot, crash_slot_t *out) {
  if (!slot) return CREC_EMPTY;
  const uint32_t st = atomic_load_explicit(&slot->state, memory_order_acquire);
  if (st == CREC_EMPTY) return CREC_EMPTY;
  memcpy((void *)out, (const void *)slot, sizeof(*out));                /* checked in the copy: nobody writes to that one */
  memset((void *)slot, 0, sizeof(*slot));
  atomic_store_explicit(&slot->state, CREC_EMPTY, memory_order_release);
  if ((st != CREC_CORE_DONE && st != CREC_COMPLETE) || out->magic != CREC_MAGIC || out->version != CREC_VERSION) return CREC_WRITING;
  clean_text(out->role, sizeof(out->role));
  clean_text(out->thread, sizeof(out->thread));
  clean_text(out->server, sizeof(out->server));
  clean_text(out->pc.mod, sizeof(out->pc.mod));
  if (out->nregs > CREC_REGS_MAX) out->nregs = CREC_REGS_MAX;
  if (out->nstack > CREC_STACK_MAX) out->nstack = CREC_STACK_MAX;
  for (uint32_t i = 0; i < out->nstack; i++) clean_text(out->stack[i].mod, sizeof(out->stack[i].mod));
  return (crec_state_t)st;
}

typedef struct {
  char *p;
  size_t cap, n;
} text_t;

__attribute__((format(printf, 2, 3))) static void add(text_t *t, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int k = vsnprintf(t->p + t->n, t->cap - t->n, fmt, ap);
  va_end(ap);
  if (k > 0) t->n += (size_t)k < t->cap - t->n ? (size_t)k : t->cap - t->n - 1;
}

static void loc_text(const crec_loc_t *l, char *buf, size_t cap) {
  if (l->mod[0]) snprintf(buf, cap, "%s+0x%" PRIx64, l->mod, l->off);
  else snprintf(buf, cap, "0x%" PRIx64 " (in no module)", l->off);
}

size_t crec_format(const crash_slot_t *r, crec_state_t st, const char *how, char *buf, size_t cap) {
  text_t t = { buf, cap, 0 };
  char when[40] = "?", loc[CREC_MOD_NAME + 40];
  const time_t w = (time_t)r->when;
  struct tm tm;
  if (gmtime_r(&w, &tm)) strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", &tm);
  buf[0] = '\0';
  add(&t, "KariDNS crash record, format %u\n", (unsigned)r->version);
  add(&t, "server:     KariDNS %s\n", r->server);
  add(&t, "time:       %s\n", when);
  add(&t, "process:    %s, pid %d\n", r->role, (int)r->pid);
  add(&t, "thread:     %s, tid %" PRId64 "\n", r->thread, r->tid);
  add(&t, "end:        %s\n", how);
  add(&t, "signal:     %d (%s)\n", (int)r->sig, crec_sig_name(r->sig));
  add(&t, "si_code:    %d (%s)\n", (int)r->code, crec_code_name(r->sig, r->code));
  add(&t, "si_errno:   %d\n", (int)r->err);
  if (r->sysno >= 0) add(&t, "si_syscall: %d (sys/syscall.h)\n", (int)r->sysno);
  add(&t, "si_addr:    0x%" PRIx64 "\n", r->addr);
  loc_text(&r->pc, loc, sizeof(loc));
  add(&t, "pc:         %s\n", loc);
  add(&t, "registers:\n");
  for (uint32_t i = 0; i < r->nregs && crec_reg_name(i); i++) add(&t, "  %-7s 0x%016" PRIx64 "\n", crec_reg_name(i), r->regs[i]);
  add(&t, "code addresses on the stack, innermost first (also old ones that are no caller any more; addr2line -e <module> <offset>)%s:\n",
      st == CREC_COMPLETE ? "" : ", cut short by a fault");
  for (uint32_t i = 0; i < r->nstack; i++) {
    loc_text(&r->stack[i], loc, sizeof(loc));
    add(&t, "  #%-2u %s\n", (unsigned)i, loc);
  }
  return t.n;
}

void crec_summary(const crash_slot_t *r, char *buf, size_t cap) {
  char loc[CREC_MOD_NAME + 40];
  loc_text(&r->pc, loc, sizeof(loc));
  snprintf(buf, cap, "signal %d (%s), si_code %d (%s), at %s, thread %s", (int)r->sig, crec_sig_name(r->sig), (int)r->code, crec_code_name(r->sig, r->code), loc, r->thread);
}

bool crash_record_write(int dirfd, const char *text, size_t len) {
  char tmp[48], from[32], to[32];
  snprintf(tmp, sizeof(tmp), CREC_FILE ".tmp.%d", (int)getpid());
  unlinkat(dirfd, tmp, 0);                                              /* (left by a process with this pid that did not get to the rename) */
  const int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  bool ok = fchmod(fd, 0600) == 0;
  for (size_t done = 0; ok && done < len;) {
    const ssize_t k = write(fd, text + done, len - done);
    if (k > 0) done += (size_t)k;
    else if (k == 0 || errno != EINTR) ok = false;
  }
  ok = ok && fsync(fd) == 0;
  int e = errno;
  close(fd);
  if (ok) {
    for (int i = CREC_FILES_KEPT - 1; i > 0; i--) {
      if (i > 1) snprintf(from, sizeof(from), CREC_FILE ".%d", i - 1);
      else snprintf(from, sizeof(from), CREC_FILE);
      snprintf(to, sizeof(to), CREC_FILE ".%d", i);
      renameat(dirfd, from, dirfd, to);                                 /* (ENOENT: not that many yet) */
    }
    ok = renameat(dirfd, tmp, dirfd, CREC_FILE) == 0;
    e = errno;
  }
  if (!ok) unlinkat(dirfd, tmp, 0);
  errno = e;
  return ok;
}
