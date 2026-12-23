#ifndef DNS_CRASH_RECORD_H
#define DNS_CRASH_RECORD_H

/*
 * dns_crash_record.h - what a process of the server was doing when it crashed (0.8 B4).
 *
 * A sandboxed process leaves no core on a default FreeBSD host (kern.capmode_coredump and kern.sugid_coredump are 0).  So the signal handler of a
 * child writes a small record into shared memory that the manager made before the forks: no file, no descriptor, no allocation, no lock (Capsicum
 * rule 2).  The manager reads it once waitpid() has returned the child, and writes it as text to a file of mode 0600.
 *
 * The record is written in two steps, because the second one may fault itself: the core (signal, address, registers, module + offset of the PC), then
 * the words of the stack that point into code.  Of the stack nothing else is kept, so no data of the server gets into the file that way; the
 * registers and the fault address are kept as they were.
 *
 * The manager treats a record as hostile input: a compromised child can write anything into the shared memory.
 */

#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define CREC_MAGIC 0x4b444352u         /* "KDCR" */
#define CREC_VERSION 1
#define CREC_MOD_NAME 48
#define CREC_STACK_MAX 32              /* code addresses kept from the stack */
#define CREC_REGS_MAX 36
#define CREC_SEGS_MAX 128              /* executable segments of the process (one per loaded library, as a rule) */
#define CREC_SCAN_MAX (256u * 1024u)   /* octets of the stack that are looked at */
#define CREC_ALTSTACK (32u * 1024u)
#define CREC_WAIT_MS 200               /* a thread that crashes while another one writes the record waits this long for it */
#define CREC_TEXT_MAX 8192             /* room for the longest text of crec_format() */
#define CREC_FILE "karidns.crash"
#define CREC_FILES_KEPT 10             /* karidns.crash and karidns.crash.1 .. .9 */

/* The slots: one per process, so that two processes that crash together do not share one */
#define CREC_SLOT_BROKER 0
#define CREC_SLOT_BACKEND 1
#define CREC_SLOT_ROUTER 2             /* + the number of the router */
#define CREC_SLOTS (CREC_SLOT_ROUTER + 8)

typedef enum { CREC_EMPTY = 0, CREC_WRITING, CREC_CORE_DONE, CREC_COMPLETE } crec_state_t;

typedef struct {
  char mod[CREC_MOD_NAME];             /* the base name of the module; "" = the address is in no module */
  uint64_t off;                        /* from its load address, as addr2line(1) wants it; the address itself when mod is "" */
} crec_loc_t;

typedef struct {
  _Atomic uint32_t state;              /* crec_state_t */
  uint32_t magic, version;
  /* the core */
  int32_t pid;
  int64_t tid;
  int64_t when;                        /* time(2) */
  char role[16];
  char thread[24];
  char server[32];                     /* the KariDNS version */
  int32_t sig, code, err;              /* si_signo, si_code, si_errno */
  int32_t sysno;                       /* the system call of a Capsicum violation (TRAP_CAP); -1: none */
  uint64_t addr;                       /* si_addr */
  crec_loc_t pc;
  uint32_t nregs;
  uint64_t regs[CREC_REGS_MAX];        /* in the order of crec_reg_name() */
  /* the second step */
  uint32_t nstack;
  crec_loc_t stack[CREC_STACK_MAX];
} crash_slot_t;

/* ---- the manager ---- */

/* The shared slots; before the first fork.  false (errno set): there are none, and every function below does nothing */
bool crash_record_init(void);
crash_slot_t *crash_record_slot(int idx);
/* Copies the record of a dead child out of its slot and empties the slot.  CREC_EMPTY: no record; CREC_WRITING: the handler ended before the core was
 * whole (nothing in *out is to be used); else what *out holds, with every text and count made safe */
crec_state_t crash_record_take(crash_slot_t *slot, crash_slot_t *out);
/* The record as text.  how: the end of the process as the manager saw it.  Returns the length */
size_t crec_format(const crash_slot_t *r, crec_state_t st, const char *how, char *buf, size_t cap);
/* One line for the log: the signal, si_code, the place and the thread */
void crec_summary(const crash_slot_t *r, char *buf, size_t cap);
/* Writes text to CREC_FILE in the open directory dirfd (mode 0600, never through a symbolic link, whole or not at all); the files before it move
 * to .1, .2 ...  false: errno */
bool crash_record_write(int dirfd, const char *text, size_t len);

/* ---- a child ---- */

/* After the fork, while the process has one thread and is outside the sandbox: notes the loaded modules, installs the handlers, and from then on every
 * thread that names itself (dns_thread_name.h) gets its alternate signal stack.  A build with a sanitizer keeps the handlers of the sanitizer */
void crash_record_child(int slot, const char *role);

/* ---- the parts, for the unit test ---- */

typedef struct {
  uint64_t lo, hi, base;
  char mod[CREC_MOD_NAME];
} crec_seg_t;

const char *crec_sig_name(int sig);
const char *crec_code_name(int sig, int code);
const char *crec_reg_name(uint32_t i);           /* NULL: this CPU has no such register */
bool crec_lookup(const crec_seg_t *segs, int nsegs, uint64_t a, crec_loc_t *out);
void crec_snapshot_modules(void);
int crec_modules(const crec_seg_t **segs);
/* The words from sp (or from lo when sp is below it: a stack overflow) up to hi, at most CREC_SCAN_MAX octets, that point into a segment */
void crec_scan_stack(crash_slot_t *s, const crec_seg_t *segs, int nsegs, uintptr_t sp, uintptr_t lo, uintptr_t hi);
/* The low end of what can be read of the stack [lo, hi) after a fault at addr: a page of the stack that faults is its guard, and what is above it is mapped */
uintptr_t crec_stack_low(uintptr_t addr, uintptr_t lo, uintptr_t hi, uintptr_t page);
bool crec_claim(crash_slot_t *s);                /* EMPTY -> WRITING; false: another thread has it */
void crec_wait_complete(crash_slot_t *s, int ms);
void crec_thread_start(const char *name);        /* the calling thread: its name, its stack, its alternate signal stack */
void crec_install(crash_slot_t *s, const char *role);

#endif
