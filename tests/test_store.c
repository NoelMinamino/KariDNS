/*
 * test_store.c - the zone store (dns_store.c, 0.7 WP1).
 *
 * Cases: the primitives (CRC-32C vector, SipHash against the project's SipHash-2-4, checksum64), put / find / replace / delete,
 * case-insensitive lookups, long names (nx), views, the source index, cursors, iteration, MAP and COPY mode, 100k zones (1M with
 * KARIDNS_STORE_BIG=1), group commit policies, journal rotation, generation growth while eight readers look up (the TSan case),
 * damage (image checksum, zt cell, name, both superblock copies, a torn journal tail, a foreign file), repair, quarantine,
 * a disk-full simulation (RLIMIT_FSIZE), and the kill -9 loop: a child process does mutations against one store and is killed at a random
 * moment or at a random internal crash point, the parent reopens the store and compares it to the model of the child's operations:
 * the state has to be the state after n operations for some n between the last acknowledged commit and the last operation begun.
 *
 * Environment: KARIDNS_STORE_TESTDIR (where the stores are made, default "."), KARIDNS_STORE_BIG=1 (1M zones),
 * KARIDNS_STORE_KILL_ITERS (kill -9 iterations, default 200).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dns_store.h"
#include "dns_epoch_rcu.h"
#include "dns_siphash.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#if defined(__FreeBSD__)
#include <sys/capsicum.h>
#endif
#include <time.h>
#include <unistd.h>

#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if defined(__SANITIZE_THREAD__) || __has_feature(thread_sanitizer)
#define UNDER_TSAN 1
#else
#define UNDER_TSAN 0
#endif
#if defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer)
#define UNDER_ASAN 1
#else
#define UNDER_ASAN 0
#endif

/* dns_epoch_rcu.c needs the worker table and the logger of the server; this test has no workers and ignores the log lines */
_Atomic(worker_ctx_t *) g_worker_ctxs = ATOMIC_VAR_INIT(NULL);
_Atomic int g_worker_count = ATOMIC_VAR_INIT(0);
void kdns_syslog(int prio, const char *fmt, ...) {
  (void)prio;
  (void)fmt;
}

static int g_checks, g_failed;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); fflush(stdout); } } while (0)
#define CHECK_EQ(a, b) do { long long _a = (long long)(a), _b = (long long)(b); g_checks++; if (_a != _b) { g_failed++; \
    printf("  [FAIL] %s:%d: %s == %s (%lld vs %lld)\n", __FILE__, __LINE__, #a, #b, _a, _b); fflush(stdout); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static char g_base[512];

/* ------------------------------------------------------------------------------------------------------------------ */
/* helpers                                                                                                              */
/* ------------------------------------------------------------------------------------------------------------------ */

static uint64_t mix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ull;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
  return x ^ (x >> 31);
}
static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
static uint64_t now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}
/* Waits for what a background thread brings about (a spill, a checkpoint, the first run of a writer thread): it is a state to wait for with a bound, never a fixed number of calls or a
 * fixed time.  On a loaded host (4 busy loops on 4 cores) those threads are not scheduled for seconds; a bound this long does not delay a run that is fast. */
#define LOAD_WAIT_MS 20000
/* r = expr, again (after `step`, a statement, and 1 ms) while it says -ENOSPC and the bound has not passed: a refusal that the background thread ends (the delta of the index is full while its
 * spill is behind, the journal has no room before a checkpoint cut it).  Any other result ends the wait at once and is the caller's to check: no other error is masked. */
#define RETRY_NOSPC(r, expr, step) do { const uint64_t rn_t0 = now_ms(); \
    for (;;) { (r) = (expr); if ((r) != -ENOSPC || now_ms() - rn_t0 >= LOAD_WAIT_MS) break; step; usleep(1000); } } while (0)

static void rm_rf(const char *path) {
  struct stat st;
  if (lstat(path, &st) != 0) return;
  if (S_ISDIR(st.st_mode)) {
    DIR *d = opendir(path);
    if (d) {
      struct dirent *de;
      while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char sub[1024];
        snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        rm_rf(sub);
      }
      closedir(d);
    }
    rmdir(path);
  } else {
    unlink(path);
  }
}

/* a fresh empty directory under the base; returns its path (static per call slot) and opens dirfd */
typedef struct { char path[600]; int fd; } tdir_t;
static int g_dir_seq;
static void tdir_new(tdir_t *d, const char *tag) {
  snprintf(d->path, sizeof(d->path), "%s/%s.%d", g_base, tag, g_dir_seq++);
  rm_rf(d->path);
  if (mkdir(d->path, 0700) != 0) { perror("mkdir"); exit(2); }
  d->fd = open(d->path, O_RDONLY | O_DIRECTORY);
  if (d->fd < 0) { perror("open dir"); exit(2); }
}
static void tdir_free(tdir_t *d) {
  if (d->fd >= 0) close(d->fd);
  rm_rf(d->path);
  d->fd = -1;
}
static void fpath(const tdir_t *d, const char *name, char *out, size_t n) { snprintf(out, n, "%s/%s", d->path, name); }

static uint64_t g_priv_max;                                  /* (0.7: the bound of the private memory of the tables for the stores of small_opts(): 0 = the default; the kpriv cases set a small one) */
static void small_opts(store_opts_t *o) {
  store_opts_default(o);
  o->tables_private_max = g_priv_max;
  o->create = true;
  o->seg_size = 1u << 20;
  o->mode = STORE_MODE_MAP;
  o->boot_id = 42;
  o->hash_seed[0] = 0x0123456789abcdefull;
  o->hash_seed[1] = 0xfedcba9876543210ull;
  o->sync_policy = STORE_SYNC_BATCH;
}

/* the newest journal file of a store directory whose size is more than min_size (0: none).  A commit switches the file (0.7): the generations run into the hundreds, and the old ones are
 * deleted, so the directory is read, not a range of numbers */
static uint32_t jrn_newest_gen(const char *dir, off_t min_size) {
  DIR *dp = opendir(dir);
  if (!dp) return 0;
  uint32_t best = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    unsigned g;
    char tail;
    if (sscanf(de->d_name, "jrn.%u%c", &g, &tail) != 1 || g <= best) continue;
    char p[1024];
    struct stat sb;
    snprintf(p, sizeof(p), "%s/%s", dir, de->d_name);
    if (stat(p, &sb) == 0 && sb.st_size > min_size) best = g;
  }
  closedir(dp);
  return best;
}

/* ---- names and images: deterministic functions of (i, version) ---- */

static void name_of(uint32_t i, char *buf, size_t n) {
  if (i % 7 == 3) snprintf(buf, n, "z%07u.long-label-that-pushes-the-name-over-34-octets.example.test", i);
  else snprintf(buf, n, "z%07u.example.test", i);
}
static size_t img_len(uint32_t i, uint64_t ver) { return 96 + (size_t)(mix64(((uint64_t)i << 20) ^ ver) % 1100); }
static void img_fill(uint8_t *b, size_t n, uint32_t i, uint64_t ver) {
  memset(b, 0, 16);
  memcpy(b, &i, 4);
  memcpy(b + 8, &ver, 8);
  uint64_t x = mix64(((uint64_t)i << 32) ^ ver);
  for (size_t k = 16; k < n; k++) {
    if ((k & 7) == 0) x = mix64(x);
    b[k] = (uint8_t)(x >> ((k & 7) * 8));
  }
}
/* does b hold the image of zone i in some version?  returns false when not; *ver receives the version */
static bool img_ok(const uint8_t *b, size_t n, uint32_t i, uint64_t *ver) {
  if (n < 16) return false;
  uint32_t ii;
  uint64_t v;
  memcpy(&ii, b, 4);
  memcpy(&v, b + 8, 8);
  if (ii != i || img_len(i, v) != n) return false;
  uint8_t *ref = malloc(n);
  if (!ref) return false;
  img_fill(ref, n, i, v);
  bool ok = memcmp(ref, b, n) == 0;
  free(ref);
  if (ok && ver) *ver = v;
  return ok;
}

static store_meta_t meta_of(uint32_t i, uint64_t ver) {
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.source_id = (int64_t)i + 1;
  m.source = (uint16_t)(i % 4);
  m.flags = (uint16_t)((ver >> 3) & 0x2f);
  m.serial = (uint32_t)ver;
  m.settings = i % 100;
  m.stamp_gen = ver;
  m.stamp_time = ver * 3;
  for (int k = 0; k < STORE_DIGEST_LEN; k++) m.digest[k] = (uint8_t)(ver + (uint64_t)k);
  return m;
}
static int put_i(store_t *s, uint16_t view, uint32_t i, uint64_t ver, uint32_t *zid) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  size_t n = img_len(i, ver);
  uint8_t *img = malloc(n);
  img_fill(img, n, i, ver);
  store_meta_t m = meta_of(i, ver);
  int r = store_put(s, view, nm, strlen(nm), &m, img, n, zid);
  free(img);
  return r;
}
static uint32_t find_i(store_t *s, uint16_t view, uint32_t i) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  store_read_lock();
  uint32_t z = store_find(s, view, nm, strlen(nm));
  store_read_unlock();
  return z;
}
/* verify zone i is stored in the version ver (ver == UINT64_MAX: any version) */
static bool g_verbose;
static bool verify_i(store_t *s, uint16_t view, uint32_t i, uint64_t ver) {
  store_read_lock();
  char nm[160];
  name_of(i, nm, sizeof(nm));
  uint32_t z = store_find(s, view, nm, strlen(nm));
  bool ok = false;
  const char *why = "not found";
  if (z != STORE_NONE) {
    store_zone_t zi;
    store_img_t im;
    int r1 = store_zone_get(s, z, &zi), r2 = -1;
    why = "zone_get";
    if (r1 == 0 && strcmp(zi.name, nm) == 0 && zi.state == STORE_STATE_STORED && (r2 = store_image_read(s, z, &im)) == 0) {
      uint64_t v = 0;
      ok = img_ok(im.data, im.len, i, &v) && (ver == UINT64_MAX || v == ver) && zi.serial == (uint32_t)v && zi.stamp_gen == v &&
           ((uintptr_t)im.data % STORE_IMAGE_ALIGN) == 0 && im.serial == (uint32_t)v && zi.view == view;
      if (!ok) {
        why = "content / fields";
        if (g_verbose) { uint32_t ii; uint64_t vv; memcpy(&ii, im.data, 4); memcpy(&vv, (const uint8_t *)im.data + 8, 8); uint8_t *ref = malloc(im.len); img_fill(ref, im.len, i, ver == UINT64_MAX ? vv : ver); size_t d = 0; while (d < im.len && ref[d] == ((const uint8_t *)im.data)[d]) d++; printf("    ii=%u vv=%llu img_len(i,vv)=%zu len=%zu first diff at %zu\n", ii, (unsigned long long)vv, img_len(i, vv), im.len, d); free(ref); }
        if (g_verbose) printf("    img_ok %d v=%llu want=%llu serial %u/%u stamp %llu aligned %d imserial %u view %u/%u len %zu\n", (int)img_ok(im.data, im.len, i, NULL), (unsigned long long)v, (unsigned long long)ver, zi.serial, (uint32_t)v, (unsigned long long)zi.stamp_gen, (int)(((uintptr_t)im.data % STORE_IMAGE_ALIGN) == 0), im.serial, zi.view, view, im.len);
      }
      store_img_release(s, &im);
    } else if (r1 == 0) {
      why = r2 < 0 ? "image_read" : "name / state";
    }
  }
  if (!ok && g_verbose) printf("    verify_i(%u): %s (zone %s)\n", i, why, z == STORE_NONE ? "not found" : "found");
  store_read_unlock();
  return ok;
}

static void check_consistent(store_t *s, const char *what) {
  store_check_report_t rep;
  int r = store_check(s, &rep);
  if (r != 0) printf("  store_check (%s): %" PRIu64 " errors, first: %s\n", what, rep.errors, rep.first_error);
  CHECK_EQ(r, 0);
}

static int write_at(const char *path, off_t off, const void *buf, size_t n) {
  int fd = open(path, O_RDWR);
  if (fd < 0) return -1;
  ssize_t w = pwrite(fd, buf, n, off);
  close(fd);
  return w == (ssize_t)n ? 0 : -1;
}
static int read_at(const char *path, off_t off, void *buf, size_t n) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  ssize_t w = pread(fd, buf, n, off);
  close(fd);
  return w == (ssize_t)n ? 0 : -1;
}
static void flip_byte(const char *path, off_t off) {
  uint8_t b;
  if (read_at(path, off, &b, 1) != 0) { CHECK(0); return; }
  b ^= 0x5a;
  CHECK_EQ(write_at(path, off, &b, 1), 0);
}
/* a byte of a table changes in the store's memory (the tables are private memory: the file is the checkpoint's copy) */
static void mem_flip(store_t *s, int which, uint64_t off) {
  uint64_t w = store_test_peek(s, which, off & ~7ull);
  w ^= 0x5aull << (8 * (off & 7));
  store_test_poke(s, which, off & ~7ull, w);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* cases                                                                                                                */
/* ------------------------------------------------------------------------------------------------------------------ */

static void test_primitives(void) {
  printf("[primitives]\n");
  CHECK_EQ(store_test_crc32c(0, "123456789", 9), 0xE3069283u);          /* the CRC-32C check value */
  CHECK_EQ(store_test_crc32c(store_test_crc32c(0, "12345", 5), "6789", 4), 0xE3069283u);
  uint8_t zero[32] = { 0 };
  CHECK_EQ(store_test_crc32c(0, zero, 32), 0x8A9136AAu);                /* 32 zero bytes (RFC 3720 B.4) */
  /* the SipHash round function against the project's SipHash-2-4; the store itself uses 1-3 */
  uint8_t key[16], msg[80];
  for (int i = 0; i < 16; i++) key[i] = (uint8_t)i;
  for (int i = 0; i < 80; i++) msg[i] = (uint8_t)(i * 7 + 3);
  uint64_t k[2];
  dns_siphash_key_from_bytes(key, k);
  for (size_t len = 0; len <= 80; len++)
    CHECK(store_test_siphash(2, 4, key, msg, len) == dns_siphash24(msg, len, k));
  CHECK(store_test_siphash(1, 3, key, msg, 20) != store_test_siphash(2, 4, key, msg, 20));
  CHECK(store_test_siphash(1, 3, key, msg, 20) != store_test_siphash(1, 3, key, msg, 21));
  /* checksum64: every single bit flip of a 101-byte buffer changes it; length matters */
  uint8_t buf[101];
  for (int i = 0; i < 101; i++) buf[i] = (uint8_t)(i * 31 + 5);
  uint64_t base = store_test_sum64(buf, sizeof(buf));
  int same = 0;
  for (int bit = 0; bit < 101 * 8; bit++) {
    buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
    if (store_test_sum64(buf, sizeof(buf)) == base) same++;
    buf[bit / 8] ^= (uint8_t)(1u << (bit % 8));
  }
  CHECK_EQ(same, 0);
  CHECK(store_test_sum64(buf, 100) != base);
  CHECK(store_test_sum64(buf, 0) != store_test_sum64(buf, 1));
  CHECK_EQ(store_name_labels("", 0), 0);
  CHECK_EQ(store_name_labels("com", 3), 1);
  CHECK_EQ(store_name_labels("a.b.example.test", 16), 4);
  CHECK_EQ(store_name_labels("a\\.b.test", 9), 2);
}

static void test_basic(int mode) {
  printf("[basic, mode %s]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "basic");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.mode, mode);
  CHECK(st.recovery.created);
  CHECK_EQ(st.zones_stored, 0);
  CHECK_EQ(store_view_id(s, "default"), -ENOENT);
  int v0 = store_view_add(s, "default"), v1 = store_view_add(s, "external");
  CHECK_EQ(v0, 0);
  CHECK_EQ(v1, 1);
  CHECK_EQ(store_view_add(s, "default"), 0);                            /* idempotent */
  CHECK_EQ(store_view_id(s, "external"), 1);
  CHECK(strcmp(store_view_name(s, 1), "external") == 0);
  CHECK(store_view_name(s, 5) == NULL);

  /* put / find / case / replace / delete */
  uint32_t z0 = STORE_NONE, z1 = STORE_NONE;
  CHECK_EQ(put_i(s, 0, 1, 100, &z0), 0);
  CHECK_EQ(put_i(s, 1, 1, 101, &z1), 0);                                /* the same name in another view */
  CHECK(z0 != STORE_NONE && z1 != STORE_NONE && z0 != z1);
  CHECK_EQ(find_i(s, 0, 1), z0);
  CHECK_EQ(find_i(s, 1, 1), z1);
  CHECK_EQ(find_i(s, 0, 2), STORE_NONE);
  store_read_lock();
  CHECK_EQ(store_find(s, 0, "Z0000001.EXAMPLE.Test", 21), z0);          /* case-insensitive */
  CHECK_EQ(store_find(s, 0, "z0000001.example.tes", 20), STORE_NONE);
  CHECK_EQ(store_find(s, 0, "z0000001.example.testt", 22), STORE_NONE);
  store_zone_t zi;
  CHECK_EQ(store_zone_get(s, z0, &zi), 0);
  CHECK(strcmp(zi.name, "z0000001.example.test") == 0);
  CHECK_EQ(zi.state, STORE_STATE_STORED);
  CHECK_EQ(zi.serial, 100);
  CHECK_EQ(zi.source_id, 2);
  CHECK_EQ(zi.source, 1);
  CHECK_EQ(zi.settings, 1);
  CHECK_EQ(zi.stamp_gen, 100);
  CHECK_EQ(zi.stamp_time, 300);
  CHECK_EQ(zi.digest[0], 100);
  CHECK_EQ(zi.img_len, img_len(1, 100));
  CHECK_EQ(zi.view, 0);
  CHECK(zi.loc != 0);
  CHECK_EQ(store_zone_get(s, 99999, &zi), -ENOENT);
  CHECK_EQ(store_find_source(s, 1, 2, 0), z0);
  CHECK_EQ(store_find_source(s, 1, 2, 1), z1);
  CHECK_EQ(store_find_source(s, 1, 3, 0), STORE_NONE);
  CHECK_EQ(store_find_source(s, 2, 2, 0), STORE_NONE);
  store_read_unlock();
  CHECK(verify_i(s, 0, 1, 100));
  CHECK(verify_i(s, 1, 1, 101));

  uint32_t zr;
  CHECK_EQ(put_i(s, 0, 1, 200, &zr), 0);                                /* replace: same zid */
  CHECK_EQ(zr, z0);
  CHECK(verify_i(s, 0, 1, 200));
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, 2);
  CHECK_EQ(st.replaces, 1);
  CHECK(st.seg_live_bytes < st.seg_used_bytes);                          /* the replaced record is dead */
  store_read_lock();
  store_img_t im;
  CHECK_EQ(store_image_read(s, z0, &im), 0);
  CHECK(im.prev_loc != 0);                                              /* the version before is chained */
  store_img_release(s, &im);
  store_read_unlock();

  /* long names through nx, 255 octets, the empty name, bad arguments */
  char longn[256];
  memset(longn, 'a', sizeof(longn));
  for (int k = 63; k < 255; k += 64) longn[k] = '.';
  store_meta_t m = meta_of(7, 7);
  m.source_id = 0;
  uint8_t img[200];
  img_fill(img, sizeof(img), 7, 7);
  uint32_t zl = STORE_NONE, ze = STORE_NONE;
  CHECK_EQ(store_put(s, 0, longn, 255, &m, img, sizeof(img), &zl), 0);
  CHECK_EQ(store_put(s, 0, longn, 256, &m, img, sizeof(img), NULL), -EINVAL);
  CHECK_EQ(store_put(s, 0, "", 0, &m, img, sizeof(img), &ze), 0);       /* the root */
  CHECK_EQ(store_put(s, 9, "x", 1, &m, img, sizeof(img), NULL), -EINVAL);      /* no such view */
  CHECK_EQ(store_put(s, 0, "x", 1, &m, img, 0, NULL), -EINVAL);
  store_read_lock();
  CHECK_EQ(store_find(s, 0, longn, 255), zl);
  longn[100] = 'A';                                                       /* case folding inside nx */
  CHECK_EQ(store_find(s, 0, longn, 255), zl);
  longn[254] = 'b';
  CHECK_EQ(store_find(s, 0, longn, 255), STORE_NONE);
  CHECK_EQ(store_find(s, 0, "", 0), ze);
  CHECK_EQ(store_zone_get(s, zl, &zi), 0);
  CHECK_EQ(zi.klen, 255);
  CHECK_EQ(zi.name[0], 'a');
  CHECK_EQ(zi.name[63], '.');
  store_read_unlock();
  store_stats(s, &st);
  CHECK(st.nx_used >= 255);

  /* KNOWN: no image; a stored image is released */
  uint32_t zk;
  m = meta_of(1, 300);
  CHECK_EQ(store_set_known(s, 0, "z0000001.example.test", 21, &m, &zk), 0);
  CHECK_EQ(zk, z0);
  store_read_lock();
  CHECK_EQ(store_zone_get(s, z0, &zi), 0);
  CHECK_EQ(zi.state, STORE_STATE_KNOWN);
  CHECK_EQ(zi.img_len, 0);
  CHECK_EQ(store_image_read(s, z0, &im), -ENOENT);
  store_read_unlock();
  CHECK_EQ(store_set_flags(s, z0, STORE_F_NOTIFY_DUE | STORE_F_REJECTED_NEW, 0), 0);
  store_stats(s, &st);
  CHECK_EQ(st.zones_known, 1);
  CHECK_EQ(st.zones_rejected, 1);
  CHECK_EQ(st.views[0].rejected, 1);
  CHECK_EQ(store_set_flags(s, z0, 0, STORE_F_REJECTED_NEW), 0);
  store_stats(s, &st);
  CHECK_EQ(st.zones_rejected, 0);
  CHECK_EQ(store_set_flags(s, 5000, 1, 0), -ENOENT);
  /* 0.7 WP7b: the stamp and the flags in one write (the reconcile's "the database has another version"): the zone keeps its state, serial and digest */
  CHECK_EQ(store_set_stamp(s, z0, 7, 70, STORE_F_STALE | STORE_F_REJECTED_NEW, 0), 0);
  store_read_lock();
  CHECK_EQ(store_zone_get(s, z0, &zi), 0);
  CHECK_EQ(zi.stamp_gen, 7);
  CHECK_EQ(zi.stamp_time, 70);
  CHECK_EQ(zi.state, STORE_STATE_KNOWN);
  CHECK_EQ(zi.flags & (STORE_F_STALE | STORE_F_REJECTED_NEW), STORE_F_STALE | STORE_F_REJECTED_NEW);
  store_read_unlock();
  store_stats(s, &st);
  CHECK_EQ(st.zones_rejected, 1);
  CHECK_EQ(st.views[0].rejected, 1);
  CHECK_EQ(store_set_stamp(s, z0, 8, 80, 0, STORE_F_STALE | STORE_F_REJECTED_NEW), 0);
  store_read_lock();
  CHECK_EQ(store_zone_get(s, z0, &zi), 0);
  CHECK_EQ(zi.stamp_gen, 8);
  CHECK_EQ(zi.flags & (STORE_F_STALE | STORE_F_REJECTED_NEW), 0);
  store_read_unlock();
  store_stats(s, &st);
  CHECK_EQ(st.zones_rejected, 0);
  CHECK_EQ(store_set_stamp(s, 5000, 1, 1, 0, 0), -ENOENT);
  check_consistent(s, "basic 1");

  /* the source key belongs to one zone */
  m = meta_of(50, 5);
  m.source_id = 2;                                                       /* z0 owns (source 1, id 2, view 0): source = 50 % 4 = 2, so use 1 */
  m.source = 1;
  CHECK_EQ(store_put(s, 0, "other.example.test", 18, &m, img, sizeof(img), NULL), -EEXIST);
  m.source_id = 777;
  uint32_t zo;
  CHECK_EQ(store_put(s, 0, "other.example.test", 18, &m, img, sizeof(img), &zo), 0);
  CHECK_EQ(store_find_source(s, 1, 777, 0), zo);
  m.source_id = 778;                                                     /* the same zone gets another source id */
  CHECK_EQ(store_put(s, 0, "other.example.test", 18, &m, img, sizeof(img), NULL), 0);
  CHECK_EQ(store_find_source(s, 1, 777, 0), STORE_NONE);
  CHECK_EQ(store_find_source(s, 1, 778, 0), zo);
  m.source_id = 0;
  CHECK_EQ(store_put(s, 0, "other.example.test", 18, &m, img, sizeof(img), NULL), 0);
  CHECK_EQ(store_find_source(s, 1, 778, 0), STORE_NONE);

  /* delete: by zid and by name; the zid is recycled */
  CHECK_EQ(store_delete(s, zo), 0);
  CHECK_EQ(store_delete(s, zo), -ENOENT);
  CHECK_EQ(find_i(s, 0, 1), z0);
  CHECK_EQ(store_delete_name(s, 1, "z0000001.example.test", 21), 0);
  CHECK_EQ(store_delete_name(s, 1, "z0000001.example.test", 21), -ENOENT);
  CHECK_EQ(find_i(s, 1, 1), STORE_NONE);
  uint32_t zn;
  CHECK_EQ(put_i(s, 1, 2, 5, &zn), 0);
  CHECK_EQ(zn, z1);                                                      /* LIFO reuse of the freed zid */
  check_consistent(s, "basic 2");

  /* depth counters */
  CHECK(store_view_depth_count(s, 0, 3) >= 1);
  CHECK(store_view_depth_max(s, 0) >= 4);
  CHECK_EQ(store_view_depth_count(s, 31, 3), 0);

  /* iteration by zid */
  uint32_t cur = 0, cnt = 0;
  int ir;
  while ((ir = store_iter(s, &cur, &zi)) == 1) cnt++;
  CHECK_EQ(ir, 0);
  store_stats(s, &st);
  CHECK_EQ(cnt, st.zones_known + st.zones_stored);

  /* cursors and identities */
  bool valid = true;
  uint64_t cv = 0;
  uint8_t ident[STORE_IDENT_MAX];
  size_t il = 0;
  CHECK_EQ(store_get_cursor(s, 3, &valid, &cv, ident, &il), 0);
  CHECK(!valid);
  CHECK_EQ(store_set_cursor(s, 3, 12345, "db-ident-1", 10), 0);
  CHECK_EQ(store_get_cursor(s, 3, &valid, &cv, ident, &il), 0);
  CHECK(valid && cv == 12345 && il == 10 && memcmp(ident, "db-ident-1", 10) == 0);
  CHECK_EQ(store_set_cursor(s, 99, 1, NULL, 0), -EINVAL);
  CHECK_EQ(store_set_cursor(s, 3, 1, NULL, STORE_IDENT_MAX + 1), -EINVAL);

  /* clean close and reopen: everything is there, nothing to replay */
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean);
    CHECK(!st.recovery.created);
    CHECK_EQ(st.recovery.records_replayed, 0);
    CHECK(!st.recovery.rebuilt);
    CHECK(verify_i(s, 0, 1, UINT64_MAX) == false);                       /* z1 is KNOWN now */
    CHECK(verify_i(s, 1, 2, 5));
    CHECK_EQ(store_view_id(s, "external"), 1);
    CHECK_EQ(store_get_cursor(s, 3, &valid, &cv, ident, &il), 0);
    CHECK(valid && cv == 12345 && il == 10);
    uint32_t zz = find_i(s, 0, 1);
    CHECK(zz != STORE_NONE);
    check_consistent(s, "basic reopen");
    store_seg_info_t si;
    CHECK_EQ(store_seg_info(s, 1, &si), 0);
    CHECK(si.used > 64 && si.live <= si.used);
    CHECK_EQ(store_seg_info(s, 77, &si), -ENOENT);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 100k zones (1M with KARIDNS_STORE_BIG=1) */
static void test_scale(uint32_t n, bool reserve, int mode) {
  printf("[scale %u zones%s, %s]\n", n, reserve ? " (reserved)" : "", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "scale");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.seg_size = 8u << 20;
  o.sync_policy = STORE_SYNC_NONE;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  uint64_t t0 = now_ms();
  CHECK_EQ(store_view_add(s, "default"), 0);
  if (reserve) CHECK_EQ(store_reserve(s, n), 0);
  store_stats_t st;
  store_stats(s, &st);
  uint64_t g0 = st.growths;
  bool ok = true;
  for (uint32_t i = 0; i < n && ok; i++) ok = put_i(s, 0, i, 1, NULL) == 0;
  CHECK(ok);
  uint64_t t1 = now_ms();
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, n);
  if (reserve) CHECK_EQ(st.growths, g0);
  else CHECK(st.growths >= 1);
  printf("  put %u: %" PRIu64 " ms (%.1f us/zone), growths %" PRIu64 ", ix %" PRIu64 " slots, journal checkpoints %" PRIu64 ", segments %u\n", n,
         t1 - t0, n ? 1000.0 * (double)(t1 - t0) / n : 0.0, st.growths, st.ix_slots, st.checkpoints, st.seg_count);
  /* every zone is found, in lower and upper case */
  int miss = 0;
  store_read_lock();
  for (uint32_t i = 0; i < n; i++) {
    char nm[160];
    name_of(i, nm, sizeof(nm));
    size_t l = strlen(nm);
    uint32_t z = store_find(s, 0, nm, l);
    for (size_t k = 0; k < l; k++) if (nm[k] >= 'a' && nm[k] <= 'z' && (k & 1)) nm[k] = (char)(nm[k] - 32);
    if (z == STORE_NONE || store_find(s, 0, nm, l) != z) miss++;
    if (i % 4999 == 0) { store_read_unlock(); store_read_lock(); }
  }
  store_read_unlock();
  CHECK_EQ(miss, 0);
  uint64_t t2 = now_ms();
  printf("  find (2x) %u: %" PRIu64 " ms (%.0f ns per lookup)\n", n, t2 - t1, n ? 1e6 * (double)(t2 - t1) / (2.0 * n) : 0.0);
  /* misses */
  store_read_lock();
  int false_hits = 0;
  for (uint32_t i = 0; i < 20000; i++) {
    char nm[80];
    snprintf(nm, sizeof(nm), "nonexistent-%u.example.test", i);
    if (store_find(s, 0, nm, strlen(nm)) != STORE_NONE) false_hits++;
  }
  store_read_unlock();
  CHECK_EQ(false_hits, 0);
  /* replace 10 %, delete 10 %, put them back differently */
  for (uint32_t i = 0; i < n; i += 10) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  for (uint32_t i = 5; i < n; i += 10) {
    char nm[160];
    name_of(i, nm, sizeof(nm));
    CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
  }
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, n - (n + 4) / 10);
  int bad = 0;
  for (uint32_t i = 0; i < n; i += 97) {
    uint32_t z = find_i(s, 0, i);
    if (i % 10 == 5) { if (z != STORE_NONE) bad++; }
    else if (!verify_i(s, 0, i, i % 10 == 0 ? 2 : 1)) bad++;
  }
  CHECK_EQ(bad, 0);
  for (uint32_t i = 5; i < n; i += 10) CHECK_EQ(put_i(s, 0, i, 3, NULL), 0);
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, n);
  /* a restart in between (clean) and a full check */
  CHECK_EQ(store_close(s), 0);
  uint64_t t3 = now_ms();
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    printf("  clean open: %" PRIu64 " us, check follows\n", st.recovery.open_us);
    CHECK_EQ(st.zones_stored, n);
    CHECK(verify_i(s, 0, n / 2, UINT64_MAX));
    uint64_t t4 = now_ms();
    check_consistent(s, "scale");
    printf("  full check %" PRIu64 " ms (close %" PRIu64 " ms)\n", now_ms() - t4, t4 - t3);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* group commit policy, journal rotation, bounded size */
static void test_commit_and_rotation(void) {
  printf("[commit policy, checkpoint, journal rotation]\n");
  tdir_t d;
  tdir_new(&d, "rot");
  store_opts_t o;
  small_opts(&o);
  o.journal_max_bytes = 200000;
  o.sync_policy = STORE_SYNC_BATCH;
  o.sync_interval_ms = 300;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_stats_t st;
  CHECK_EQ(put_i(s, 0, 1, 1, NULL), 0);
  store_stats(s, &st);
  CHECK(st.committed_lsn < st.lsn);                                      /* not yet synced: a group */
  CHECK_EQ(store_commit(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.committed_lsn, st.lsn);
  CHECK_EQ(put_i(s, 0, 2, 1, NULL), 0);
  store_stats(s, &st);
  CHECK(st.committed_lsn < st.lsn);
  usleep(450 * 1000);
  CHECK_EQ(store_tick(s), 0);                                            /* the time-driven commit */
  store_stats(s, &st);
  CHECK_EQ(st.committed_lsn, st.lsn);
  /* with the flusher the journal is cut by size in the background: while the writers go on it may grow past the bound by what they write during one checkpoint (how
   * long that is depends on the disk); when they stop it is cut back below the bound */
  uint64_t maxj = 0;
  for (uint32_t i = 0; i < 6000; i++) {
    CHECK_EQ(put_i(s, 0, i % 500, 10 + i, NULL), 0);
    store_stats(s, &st);
    if (st.journal_bytes > maxj) maxj = st.journal_bytes;
  }
  for (int w = 0; w < 3000; w++) {
    store_stats(s, &st);
    if (st.journal_bytes < 200000) break;
    usleep(10000);
  }
  printf("  with the flusher the journal grew to %" PRIu64 " bytes at most (bound %u), %" PRIu64 " bytes when the writes ended\n", maxj, 200000u, st.journal_bytes);
  CHECK(st.journal_bytes < 200000);
  CHECK(st.flusher);
  CHECK_EQ(store_close(s), 0);
  /* the journal stays bounded: many mutations, the journal is rotated by size.  Without the flusher the writer makes the checkpoint after its call: the bound holds after every call */
  atomic_store(&store_test_no_flusher, true);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  atomic_store(&store_test_no_flusher, false);
  if (!s) { tdir_free(&d); return; }
  store_stats(s, &st);
  CHECK(!st.flusher);
  uint64_t cp0 = st.checkpoints;
  maxj = 0;
  for (uint32_t i = 0; i < 6000; i++) {
    CHECK_EQ(put_i(s, 0, i % 500, 10 + i, NULL), 0);
    store_stats(s, &st);
    if (st.journal_bytes > maxj) maxj = st.journal_bytes;
  }
  store_stats(s, &st);
  CHECK(st.checkpoints > cp0 + 3);
  CHECK(maxj < 200000 + 4096);
  CHECK_EQ(st.ckpt_lsn <= st.lsn, 1);
  char p[700];
  struct stat sb;
  fpath(&d, "jrn.1", p, sizeof(p));
  CHECK(stat(p, &sb) != 0);                                              /* old journals are removed */
  snprintf(p, sizeof(p), "%s/jrn.%u", d.path, st.journal_gen);
  CHECK(stat(p, &sb) == 0 && (uint64_t)sb.st_size == st.journal_bytes);
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.ckpt_lsn, st.lsn);
  CHECK(st.last_checkpoint_unix > 0);
  check_consistent(s, "rotation");
  CHECK_EQ(store_close(s), 0);
  /* STORE_SYNC_EVERY: every call is durable when it returns */
  o.sync_policy = STORE_SYNC_EVERY;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(put_i(s, 0, 7, 99, NULL), 0);
    store_stats(s, &st);
    CHECK_EQ(st.committed_lsn, st.lsn);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* growth by churn: tombstones are cleaned by a rebuild, the index stays small */
static void test_churn(void) {
  printf("[churn]\n");
  tdir_t d;
  tdir_new(&d, "churn");
  store_opts_t o;
  small_opts(&o);
  o.sync_policy = STORE_SYNC_NONE;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 300; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  for (uint32_t round = 0; round < 40; round++) {
    for (uint32_t i = 0; i < 300; i++) {
      char nm[160];
      uint32_t k = 100000 + round * 300 + i;
      name_of(k, nm, sizeof(nm));
      store_meta_t m = meta_of(k, 1);
      uint8_t img[120];
      img_fill(img, sizeof(img), k, 1);
      CHECK_EQ(store_put(s, 0, nm, strlen(nm), &m, img, sizeof(img), NULL), 0);
      CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
    }
  }
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, 300);
  CHECK(st.ix_slots <= 4096 * 2);                                        /* tombstones did not make it grow without bound */
  CHECK(st.ix_used * 2 <= st.ix_slots);
  CHECK(st.growths >= 1);
  CHECK(st.zt_records <= 1000);                                          /* zids are recycled */
  check_consistent(s, "churn");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- concurrent readers while the writer grows the index ---- */

#define NSTABLE 1500
#define NVOL 4000
typedef struct {
  store_t *s;
  _Atomic int stop;
  _Atomic long errors;
  _Atomic long errk[16];
  _Atomic uint64_t lookups;
  _Atomic uint64_t latest[NSTABLE];       /* newest version the writer has completed */
} conc_t;
typedef struct { conc_t *c; int id; } rarg_t;
#define ERRK(k) do { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[(k)], 1); } while (0)

/* KARIDNS_STORE_LONG=1: the soak variants of the cases below (the default run is the one CI runs, a minute; the long one is for a local soak) */
static bool store_long(void) {
  const char *v = getenv("KARIDNS_STORE_LONG");
  return v && v[0] == '1';
}

static void *reader_main(void *arg) {
  rarg_t *a = arg;
  conc_t *c = a->c;
  store_t *s = c->s;
  const bool soak = store_long();
  uint64_t rounds = 0;
  uint64_t seen[NSTABLE];
  memset(seen, 0, sizeof(seen));
  uint64_t rng = (uint64_t)a->id * 7919 + 1;
  uint8_t *copy = malloc(2048);
  while (!atomic_load(&c->stop)) {
    /* the default run lets the readers give way now and then: eight threads that never stop make every step of the one writer (a grace period, a growth of the index) wait for a CPU, and the
     * case takes minutes on a host with few of them; what is looked at (a lookup against a growth, a replace, a delete) is the same */
    if (!soak && (++rounds & 63) == 0) sched_yield();
    rng = mix64(rng);
    uint32_t i;
    bool stable = (rng & 3) != 0;
    char nm[160];
    if (stable) i = (uint32_t)((rng >> 8) % NSTABLE);
    else i = NSTABLE + (uint32_t)((rng >> 8) % NVOL);
    name_of(i, nm, sizeof(nm));
    size_t l = strlen(nm);
    if ((rng >> 40) & 1) for (size_t k = 0; k < l; k++) if (nm[k] >= 'a' && nm[k] <= 'z') nm[k] = (char)(nm[k] - 32);
    store_read_lock();
    uint32_t z = store_find(s, 0, nm, l);
    atomic_fetch_add_explicit(&c->lookups, 1, memory_order_relaxed);
    if (stable) {
      if (z == STORE_NONE) { ERRK(0); store_read_unlock(); continue; }
      store_zone_t zi;
      int r = store_zone_get(s, z, &zi);
      char lc[160];
      name_of(i, lc, sizeof(lc));
      if (r != 0 || strcmp(zi.name, lc) != 0 || zi.state != STORE_STATE_STORED) ERRK(1);
      store_img_t im;
      r = store_image_read(s, z, &im);
      if (r != 0) ERRK(2);
      else {
        uint64_t v;
        if (!img_ok(im.data, im.len, i, &v)) ERRK(3);
        else {
          if (v < seen[i]) ERRK(4);               /* versions never go back */
          seen[i] = v;
        }
        memcpy(copy, im.data, im.len < 2048 ? im.len : 2048);
        store_img_release(s, &im);
      }
    } else if (z != STORE_NONE) {
      store_zone_t zi;
      int r = store_zone_get(s, z, &zi);
      if (r == 0) {
        store_img_t im;
        if (store_image_read(s, z, &im) == 0) {
          uint64_t v;
          char lc[160];
          name_of(i, lc, sizeof(lc));
          /* the zid may have been recycled for another name between the two calls: then the name differs */
          if (strcmp(zi.name, lc) == 0 && !img_ok(im.data, im.len, i, &v)) {
            /* the same zid can also have been reused for another zone between zone_get and image_read */
            uint32_t other;
            memcpy(&other, im.data, 4);
            if (other == i) ERRK(5);
          }
          store_img_release(s, &im);
        }
      } else if (r != -ENOENT) ERRK(6);
    }
    store_read_unlock();
    /* a miss must stay a miss */
    char nm2[80];
    snprintf(nm2, sizeof(nm2), "never-%d-%u.example.test", a->id, (unsigned)(rng & 0xff));
    store_read_lock();
    if (store_find(s, 0, nm2, strlen(nm2)) != STORE_NONE) ERRK(7);
    store_read_unlock();
  }
  free(copy);
  return NULL;
}

static void test_concurrent(int mode) {
  printf("[8 readers + 1 writer, generation growth, %s]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "conc");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.sync_policy = STORE_SYNC_NONE;
  o.journal_max_bytes = 4u << 20;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  static conc_t c;
  memset(&c, 0, sizeof(c));
  c.s = s;
  for (uint32_t i = 0; i < NSTABLE; i++) { CHECK_EQ(put_i(s, 0, i, 1, NULL), 0); atomic_store(&c.latest[i], 1); }
  store_stats_t st0, st1;
  store_stats(s, &st0);
  pthread_t th[8];
  rarg_t ra[8];
  for (int t = 0; t < 8; t++) { ra[t].c = &c; ra[t].id = t; pthread_create(&th[t], NULL, reader_main, &ra[t]); }
  uint32_t wops = UNDER_TSAN ? 12000 : 40000;
  if (UNDER_ASAN) wops = 25000;
  uint64_t rng = 99;
  bool vol[NVOL];
  memset(vol, 0, sizeof(vol));
  for (uint32_t k = 0; k < wops; k++) {
    rng = mix64(rng);
    uint32_t sel = (uint32_t)(rng % 100);
    if (sel < 30) {
      uint32_t i = (uint32_t)((rng >> 8) % NSTABLE);
      uint64_t v = atomic_load(&c.latest[i]) + 1;
      CHECK_EQ(put_i(s, 0, i, v, NULL), 0);
      atomic_store(&c.latest[i], v);
    } else if (sel < 75) {
      uint32_t j = (uint32_t)((rng >> 8) % NVOL);
      if (!vol[j]) { CHECK_EQ(put_i(s, 0, NSTABLE + j, k + 1, NULL), 0); vol[j] = true; }
      else if ((rng >> 50) & 1) { CHECK_EQ(put_i(s, 0, NSTABLE + j, k + 1, NULL), 0); }
      else {
        char nm[160];
        name_of(NSTABLE + j, nm, sizeof(nm));
        CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
        vol[j] = false;
      }
    } else if (sel < 85) {
      uint32_t j = (uint32_t)((rng >> 8) % NVOL);
      if (vol[j]) {
        char nm[160];
        name_of(NSTABLE + j, nm, sizeof(nm));
        store_meta_t m = meta_of(NSTABLE + j, k);
        CHECK_EQ(store_set_known(s, 0, nm, strlen(nm), &m, NULL), 0);
        vol[j] = true;
      }
    }
    if (k % 3000 == 2999) { CHECK_EQ(store_checkpoint(s), 0); }
    if (k % 500 == 499) { CHECK_EQ(store_commit(s), 0); }
  }
  atomic_store(&c.stop, 1);
  for (int t = 0; t < 8; t++) pthread_join(th[t], NULL);
  store_stats(s, &st1);
  printf("  %" PRIu64 " lookups by 8 readers, %" PRIu64 " growths during the run, ix slots %" PRIu64 ", errors %ld\n", atomic_load(&c.lookups),
         st1.growths - st0.growths, st1.ix_slots, atomic_load(&c.errors));
  if (atomic_load(&c.errors)) { for (int k = 0; k < 16; k++) if (atomic_load(&c.errk[k])) printf("    error kind %d: %ld\n", k, atomic_load(&c.errk[k])); }
  CHECK_EQ(atomic_load(&c.errors), 0);
  CHECK(st1.growths > st0.growths);
  CHECK(atomic_load(&c.lookups) > 1000);
  check_consistent(s, "concurrent");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- damage ---- */

#define ZT_HDR 16384
static void test_damage_cells(void) {
  printf("[damage: image checksum, zt cell, name, sx]\n");
  tdir_t d;
  tdir_new(&d, "dmg");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint32_t za = STORE_NONE, zb = STORE_NONE, zc = STORE_NONE, zdd = STORE_NONE;
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(put_i(s, 0, i, 1, i == 10 ? &za : i == 11 ? &zb : i == 12 ? &zc : i == 13 ? &zdd : NULL), 0);
  CHECK_EQ(store_commit(s), 0);
  store_zone_t zi;
  store_img_t im;
  CHECK_EQ(store_zone_get(s, za, &zi), 0);
  /* an image byte flips in the segment file: the checksum catches it, the zt cell is fine */
  uint32_t sn = (uint32_t)(zi.loc >> 36);
  uint64_t off = (zi.loc & ((1ull << 36) - 1)) * 64;
  char p[700], nm[32];
  snprintf(nm, sizeof(nm), "seg.%u", sn);
  fpath(&d, nm, p, sizeof(p));
  flip_byte(p, (off_t)(off + 64 + 32 + 10));
  store_read_lock();
  CHECK_EQ(store_image_read(s, za, &im), -EBADMSG);
  CHECK(store_image_read(s, zb, &im) == 0);
  store_img_release(s, &im);
  store_read_unlock();
  CHECK(!verify_i(s, 0, 10, 1));
  CHECK(verify_i(s, 0, 11, 1));
  /* the caller sets the zone back to KNOWN: that is the way out */
  store_meta_t m = meta_of(10, 1);
  char n10[160];
  name_of(10, n10, sizeof(n10));
  CHECK_EQ(store_set_known(s, 0, n10, strlen(n10), &m, NULL), 0);
  CHECK_EQ(put_i(s, 0, 10, 2, NULL), 0);
  CHECK(verify_i(s, 0, 10, 2));
  /* the header of the record is damaged: magic */
  CHECK_EQ(store_zone_get(s, zb, &zi), 0);
  sn = (uint32_t)(zi.loc >> 36);
  off = (zi.loc & ((1ull << 36) - 1)) * 64;
  snprintf(nm, sizeof(nm), "seg.%u", sn);
  fpath(&d, nm, p, sizeof(p));
  flip_byte(p, (off_t)off);
  store_read_lock();
  CHECK_EQ(store_image_read(s, zb, &im), -EBADMSG);
  store_read_unlock();
  CHECK_EQ(put_i(s, 0, 11, 2, NULL), 0);
  /* a damaged zt cell (a byte of img_len): the zone is invisible to zone_get / iteration / image_read, no crash */
  fpath(&d, "zt.1", p, sizeof(p));
  mem_flip(s, 0, (uint64_t)zc * 64 + 9);
  store_read_lock();
  CHECK_EQ(store_zone_get(s, zc, &zi), -EBADMSG);
  CHECK_EQ(store_image_read(s, zc, &im), -EBADMSG);
  CHECK(store_find(s, 0, "z0000012.example.test", 21) == zc);          /* the name still matches ... */
  CHECK_EQ(store_zone_get(s, zc, &zi), -EBADMSG);                       /* ... but the cell cannot be used */
  uint32_t cur = 0, seen_bad = 0, seen_ok = 0;
  int r;
  while ((r = store_iter(s, &cur, &zi)) != 0) { if (r < 0) { seen_bad++; CHECK_EQ(zi.zid, zc); } else seen_ok++; }
  store_read_unlock();
  CHECK_EQ(seen_bad, 1);
  CHECK_EQ(seen_ok, 49);
  CHECK_EQ(put_i(s, 0, 12, 5, NULL), -EBADMSG);                         /* cannot be replaced either */
  CHECK_EQ(store_delete(s, zc), -EBADMSG);
  /* a damaged name byte: invisible by name */
  mem_flip(s, 0, (uint64_t)zdd * 64 + 30 + 3);
  store_read_lock();
  CHECK_EQ(store_find(s, 0, "z0000013.example.test", 21), STORE_NONE);
  CHECK_EQ(store_zone_get(s, zdd, &zi), -EBADMSG);
  store_read_unlock();
  store_check_report_t rep;
  CHECK(store_check(s, &rep) != 0);                                     /* the full check sees the damage */
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static void test_repair(void) {
  printf("[repair and rebuild]\n");
  tdir_t d;
  tdir_new(&d, "repair");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint32_t zc = STORE_NONE, zd = STORE_NONE;
  for (uint32_t i = 0; i < 300; i++) CHECK_EQ(put_i(s, 0, i, 1, i == 12 ? &zc : i == 13 ? &zd : NULL), 0);
  for (uint32_t i = 100; i < 120; i++) { char nm[160]; name_of(i, nm, sizeof(nm)); CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0); }
  char p[700];
  fpath(&d, "zt.1", p, sizeof(p));
  mem_flip(s, 0, (uint64_t)zc * 64 + 9);                 /* damaged cell */
  mem_flip(s, 0, (uint64_t)zd * 64 + 31);                /* damaged name -> CRC */
  store_check_report_t rep;
  CHECK(store_check(s, &rep) != 0);
  CHECK(rep.errors >= 2);
  CHECK_EQ(store_repair(s), 0);
  check_consistent(s, "after repair");
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.zones_stored, 300 - 20 - 2);
  CHECK(st.state & STORE_ST_REPAIRED);
  CHECK_EQ(find_i(s, 0, 12), STORE_NONE);
  CHECK_EQ(find_i(s, 0, 13), STORE_NONE);
  CHECK(verify_i(s, 0, 14, 1));
  CHECK_EQ(put_i(s, 0, 12, 2, NULL), 0);                                 /* fetched again */
  CHECK(verify_i(s, 0, 12, 2));
  CHECK_EQ(store_close(s), 0);
  /* force_rebuild at open */
  o.create = false;
  o.force_rebuild = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.rebuilt);
    CHECK_EQ(st.zones_stored, 300 - 20 - 1);
    check_consistent(s, "force_rebuild");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

static int read_u64_at(const char *path, off_t off, uint64_t *v) { return read_at(path, off, v, 8); }

static void test_superblock_damage(void) {
  printf("[damage: superblock copies, torn journal, foreign file, quarantine]\n");
  tdir_t d;
  tdir_new(&d, "sb");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_view_add(s, "other");
  for (uint32_t i = 0; i < 400; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_set_cursor(s, 1, 77, "x", 1), 0);
  CHECK_EQ(store_close(s), 0);

  char pa[700], pb[700];
  fpath(&d, "super.a", pa, sizeof(pa));
  fpath(&d, "super.b", pb, sizeof(pb));
  uint64_t sa = 0, sbq = 0;
  CHECK_EQ(read_u64_at(pa, 16, &sa), 0);
  CHECK_EQ(read_u64_at(pb, 16, &sbq), 0);
  uint64_t la = 0, lb = 0;                                                /* the last record each copy holds (sb_t ckpt_lsn) */
  CHECK_EQ(read_u64_at(pa, 72, &la), 0);
  CHECK_EQ(read_u64_at(pb, 72, &lb), 0);
  const char *newer = sa > sbq ? pa : pb, *older = sa > sbq ? pb : pa;
  /* 1. the NEWER copy is damaged: the older one plus the longer journal chain give the same store */
  flip_byte(newer, 100);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.recovery.used_older_super);
    /* every record after the older copy, which is not always the one of the creation: the flusher may make a checkpoint while the zones are put, by its interval for one (flake 166) */
    CHECK_EQ(st.recovery.records_replayed, sa > sbq ? la - lb : lb - la);
    CHECK_EQ(st.zones_stored, 400);
    CHECK(verify_i(s, 0, 399, 1));
    bool valid;
    uint64_t cv;
    CHECK_EQ(store_get_cursor(s, 1, &valid, &cv, NULL, NULL), 0);
    CHECK(valid && cv == 77);
    CHECK_EQ(store_view_id(s, "other"), 1);
    check_consistent(s, "older superblock");
    for (uint32_t i = 400; i < 450; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    CHECK_EQ(store_close(s), 0);
  }
  /* 2. the OLDER copy is damaged: no loss */
  uint64_t s1 = 0, s2 = 0;
  CHECK_EQ(read_u64_at(pa, 16, &s1), 0);
  CHECK_EQ(read_u64_at(pb, 16, &s2), 0);
  older = s1 < s2 ? pa : pb;
  flip_byte(older, 5000);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.zones_stored, 450);
    check_consistent(s, "older damaged");
    CHECK_EQ(store_close(s), 0);
  }
  /* 3. a torn journal tail after an unclean stop (a child that does not close the store) */
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *c = NULL;
    if (store_open(d.fd, &o, &c) != 0) _exit(3);
    /* (no growth and no checkpoint after the puts: the index is made big enough and the checkpoint the growth asks for is made first, so the last record is the last one of the newest journal) */
    if (store_reserve(c, 2000) != 0 || store_checkpoint(c) != 0) _exit(5);
    for (uint32_t i = 450; i < 700; i++) if (put_i(c, 0, i, 1, NULL) != 0) _exit(4);
    _exit(0);                                                            /* no close, no commit */
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  /* find the newest journal and cut it in the middle of a record */
  char jp[700];
  uint32_t best = 0;
  best = jrn_newest_gen(d.path, 64);                                    /* (not the next journal, made ahead and empty, nor one with a header only) */
  snprintf(jp, sizeof(jp), "%s/jrn.%u", d.path, best);
  struct stat jst;
  CHECK_EQ(stat(jp, &jst), 0);
  CHECK(jst.st_size > 1000);
  CHECK_EQ(truncate(jp, jst.st_size - 37), 0);                           /* the last record is torn: its cells landed, its journal record did not */
  o.boot_id = 43;                                                        /* a lost journal tail is what a power loss looks like: another boot */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.was_clean);
    CHECK(st.recovery.journal_torn);
    CHECK(st.recovery.rebuilt);                                          /* the cells are ahead of the journal: derived tables are rebuilt */
    CHECK_EQ(st.zones_stored, 699);                                      /* the zone of the lost record is not in the rebuilt tables: its cell lies beyond the
                                                                          * high-water mark that the journal gave */
    CHECK_EQ(st.recovery.rebuilt_zones, st.zones_known + st.zones_stored);   /* (live zones, not the slots up to the high-water mark) */
    if (g_verbose) for (uint32_t i = 0; i < 700; i++) if (find_i(s, 0, i) == STORE_NONE) printf("    missing zone %u\n", i);
    CHECK(verify_i(s, 0, 698, 1));
    CHECK_EQ(find_i(s, 0, 699), STORE_NONE);
    check_consistent(s, "torn journal");
    CHECK_EQ(store_close(s), 0);
  }
  /* 4. a foreign / truncated table file: the store cannot be opened (both copies name it), then the quarantine path */
  fpath(&d, "zt.1", jp, sizeof(jp));
  CHECK_EQ(truncate(jp, 100), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), -EBADMSG);
  CHECK(s == NULL);
  int moved = store_quarantine(d.fd, NULL, 0);
  CHECK(moved >= 6);
  o.create = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.recovery.created);
    CHECK_EQ(st.zones_stored, 0);
    CHECK_EQ(store_close(s), 0);
  }
  /* 5. both superblock copies damaged */
  fpath(&d, "super.a", pa, sizeof(pa));
  fpath(&d, "super.b", pb, sizeof(pb));
  flip_byte(pa, 200);
  flip_byte(pb, 200);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), -EBADMSG);
  /* 6. nothing there, create not set */
  tdir_t e;
  tdir_new(&e, "none");
  CHECK_EQ(store_open(e.fd, &o, &s), -ENOENT);
  tdir_free(&e);
  tdir_free(&d);
}

/* ---- the kill -9 loop ---- */

#define KNZ 1500
typedef struct { uint8_t exists, known; uint16_t flags; uint64_t ver; } mz_t;
typedef struct { mz_t z[KNZ]; bool cursor_valid; uint64_t cursor; } model_t;

enum { OP_PUT, OP_DEL, OP_KNOWN, OP_FLAGS, OP_CURSOR, OP_CKPT, OP_NONE, OP_COMPACT, OP_SCRUB, OP_KNOWN_N };
static int g_kill_mode;                  /* 1: the cleaner, the nx pass and the scrub are operations of the loop too (they change no zone); 2: groups of zones made known in one call (store_set_known_n(): all or none of a group is there) */
static int op_kind(uint64_t K, uint32_t *i) {
  uint64_t r = mix64(K * 0x9e3779b97f4a7c15ull + 12345);
  *i = (uint32_t)((r >> 16) % KNZ);
  uint32_t p = (uint32_t)(r % 100);
  if (g_kill_mode == 2) {
    if (p < 25) return OP_PUT;
    if (p < 35) return OP_DEL;
    if (p < 75) return OP_KNOWN_N;
    if (p < 82) return OP_KNOWN;
    if (p < 90) return OP_FLAGS;
    if (p < 95) return OP_CURSOR;
    if (p < 97) return OP_CKPT;
    return OP_NONE;
  }
  if (g_kill_mode == 1) {
    if (p < 40) return OP_PUT;
    if (p < 52) return OP_DEL;
    if (p < 58) return OP_KNOWN;
    if (p < 64) return OP_FLAGS;
    if (p < 67) return OP_CURSOR;
    if (p < 69) return OP_CKPT;
    if (p < 95) return OP_COMPACT;
    if (p < 98) return OP_SCRUB;
    return OP_NONE;
  }
  if (p < 58) return OP_PUT;
  if (p < 72) return OP_DEL;
  if (p < 82) return OP_KNOWN;
  if (p < 91) return OP_FLAGS;
  if (p < 96) return OP_CURSOR;
  if (p < 98) return OP_CKPT;
  return OP_NONE;
}
static uint16_t op_flags(uint64_t K) { return (uint16_t)((mix64(K) >> 7) & 0x3f); }
/* the zones of a group of OP_KNOWN_N: 2 to 10 of the same view, one of them twice now and then */
static unsigned kn_group(uint64_t K, uint32_t i, uint32_t *idx) {
  unsigned g = 2 + (unsigned)((mix64(K ^ 0x55) >> 9) % 9);
  for (unsigned j = 0; j < g; j++) idx[j] = (i + 2 * 5 * j) % KNZ;
  if (K % 3 == 0) idx[g - 1] = idx[0];
  return g;
}

static int store_do_op(store_t *s, uint64_t K) {
  uint32_t i;
  int k = op_kind(K, &i);
  uint16_t view = (uint16_t)(i & 1);
  char nm[160];
  name_of(i, nm, sizeof(nm));
  store_meta_t m = meta_of(i, K);
  m.flags = op_flags(K);
  switch (k) {
  case OP_PUT: {
    size_t n = img_len(i, K);
    uint8_t *img = malloc(n);
    img_fill(img, n, i, K);
    int r = store_put(s, view, nm, strlen(nm), &m, img, n, NULL);
    free(img);
    return r;
  }
  case OP_DEL: { int r = store_delete_name(s, view, nm, strlen(nm)); return r == -ENOENT ? 0 : r; }
  case OP_KNOWN: return store_set_known(s, view, nm, strlen(nm), &m, NULL);
  case OP_KNOWN_N: {
    uint32_t idx[16];
    unsigned g = kn_group(K, i, idx);
    char names[16][160];
    store_meta_t metas[16];
    store_known_t in[16];
    int res[16];
    for (unsigned j = 0; j < g; j++) {
      name_of(idx[j], names[j], sizeof(names[j]));
      metas[j] = meta_of(idx[j], K);
      metas[j].flags = op_flags(K);
      in[j].name = names[j];
      in[j].len = strlen(names[j]);
      in[j].meta = &metas[j];
    }
    int r = store_set_known_n(s, view, in, g, res, NULL);
    for (unsigned j = 0; j < g && r == 0; j++) if (res[j] != 0) r = res[j];
    return r;
  }
  case OP_FLAGS: {
    uint32_t z = find_i(s, view, i);
    if (z == STORE_NONE) return 0;
    uint16_t f = op_flags(K);
    return store_set_flags(s, z, f, (uint16_t)(0x3f & ~f));
  }
  case OP_CURSOR: return store_set_cursor(s, 3, K, &K, 8);
  case OP_CKPT: return store_checkpoint(s);
  case OP_COMPACT: return store_compact(s, (uint64_t)(32u + (K & 7) * 16) << 10, (K & 1) != 0, NULL);
  case OP_SCRUB: return store_scrub_run(s, NULL);
  default: return 0;
  }
}
/* parts: how many entries of a group (OP_KNOWN_N) are applied (UINT32_MAX: all; the other operations are whole) */
static void model_do_op_part(model_t *m, uint64_t K, unsigned parts) {
  uint32_t i;
  int k = op_kind(K, &i);
  mz_t *z = &m->z[i];
  switch (k) {
  case OP_PUT: z->exists = 1; z->known = 0; z->ver = K; z->flags = op_flags(K); break;
  case OP_DEL: memset(z, 0, sizeof(*z)); break;
  case OP_KNOWN: z->exists = 1; z->known = 1; z->ver = K; z->flags = op_flags(K); break;
  case OP_KNOWN_N: {
    uint32_t idx[16];
    unsigned g = kn_group(K, i, idx);
    for (unsigned j = 0; j < g && j < parts; j++) { mz_t *y = &m->z[idx[j]]; y->exists = 1; y->known = 1; y->ver = K; y->flags = op_flags(K); }
    break;
  }
  case OP_FLAGS: if (z->exists) z->flags = op_flags(K); break;
  case OP_CURSOR: m->cursor_valid = true; m->cursor = K; break;
  default: break;
  }
}
static void model_do_op(model_t *m, uint64_t K) { model_do_op_part(m, K, UINT32_MAX); }
/* the entries of operation K (a group: its size; otherwise 1) */
static unsigned model_op_parts(uint64_t K) {
  uint32_t i, idx[16];
  return op_kind(K, &i) == OP_KNOWN_N ? kn_group(K, i, idx) : 1;
}
/* compare the store with the model; verbose = print the first difference */
static bool model_matches(store_t *s, const model_t *m, bool verbose) {
  uint64_t cnt = 0;
  store_read_lock();
  for (uint32_t i = 0; i < KNZ; i++) {
    const mz_t *z = &m->z[i];
    uint16_t view = (uint16_t)(i & 1);
    char nm[160];
    name_of(i, nm, sizeof(nm));
    uint32_t zid = store_find(s, view, nm, strlen(nm));
    if (!z->exists) {
      if (zid != STORE_NONE) { if (verbose) printf("    zone %u exists but should not\n", i); store_read_unlock(); return false; }
      continue;
    }
    cnt++;
    store_zone_t zi;
    if (zid == STORE_NONE || store_zone_get(s, zid, &zi) != 0) { if (verbose) printf("    zone %u missing\n", i); store_read_unlock(); return false; }
    bool ok = zi.state == (z->known ? STORE_STATE_KNOWN : STORE_STATE_STORED) && zi.serial == (uint32_t)z->ver && zi.stamp_gen == z->ver &&
              zi.flags == z->flags && zi.source_id == (int64_t)i + 1 && store_find_source(s, (uint16_t)(i % 4), (int64_t)i + 1, view) == zid;
    if (ok && !z->known) {
      store_img_t im;
      uint64_t v;
      ok = store_image_read(s, zid, &im) == 0;
      if (ok) { ok = img_ok(im.data, im.len, i, &v) && v == z->ver; store_img_release(s, &im); }
    }
    if (!ok) { if (verbose) printf("    zone %u differs (state %d ver %" PRIu64 " vs %" PRIu64 " flags %x vs %x)\n", i, zi.state, zi.stamp_gen, z->ver, zi.flags, z->flags); store_read_unlock(); return false; }
  }
  store_read_unlock();
  store_stats_t st;
  store_stats(s, &st);
  if (st.zones_known + st.zones_stored != cnt) { if (verbose) printf("    count %" PRIu64 " vs %" PRIu64 "\n", st.zones_known + st.zones_stored, cnt); return false; }
  bool valid;
  uint64_t cv;
  uint8_t id[STORE_IDENT_MAX];
  size_t il;
  store_get_cursor(s, 3, &valid, &cv, id, &il);
  if (valid != m->cursor_valid || (valid && (cv != m->cursor || il != 8 || memcmp(id, &cv, 8) != 0))) { if (verbose) printf("    cursor\n"); return false; }
  return true;
}
/* adopt what the store holds as the model (after a repair path that lost the prefix property) */
static bool model_from_store(store_t *s, model_t *m) {
  memset(m, 0, sizeof(*m));
  store_read_lock();
  for (uint32_t i = 0; i < KNZ; i++) {
    uint16_t view = (uint16_t)(i & 1);
    char nm[160];
    name_of(i, nm, sizeof(nm));
    uint32_t zid = store_find(s, view, nm, strlen(nm));
    if (zid == STORE_NONE) continue;
    store_zone_t zi;
    if (store_zone_get(s, zid, &zi) != 0) continue;
    m->z[i].exists = 1;
    m->z[i].known = zi.state == STORE_STATE_KNOWN;
    m->z[i].ver = zi.stamp_gen;
    m->z[i].flags = zi.flags;
  }
  store_read_unlock();
  bool valid;
  uint64_t cv;
  store_get_cursor(s, 3, &valid, &cv, NULL, NULL);
  m->cursor_valid = valid;
  m->cursor = cv;
  return true;
}

typedef struct { _Atomic uint64_t begun, done, acked, dcur; } shm_t;      /* dcur: mode 6, the cursor of source 7 that a deferring thread's commit made durable */

/* modes 3 and 4 of the kill loop (0.7 fix A): a step of a checkpoint that runs outside the writer mutex (3: a thread checkpoints all the time, the flush of the tables is made slow) or of a
 * growth of the index built outside it (4: the build waits before it takes the mutex, so that the writers' changes pile up in its log) is reached while the operations go on, and the child is
 * killed at the n-th time one step is reached (g_hk_step: 1..5 a checkpoint step (5: between two runs of its write of the tables), 11..13 a growth step (13: after a round of its catch-up with no lock); 0: not by a hook) */
static _Atomic int g_hk_step, g_hk_n;
static void hk_kill(int step) {
  if (atomic_load(&g_hk_step) == step && atomic_fetch_sub(&g_hk_n, 1) == 1) kill(getpid(), SIGKILL);
}
static void hk_ckpt(int step) {
  if (step == 2 || step == 5) usleep(300);           /* (5: the writers change pages while the checkpoint copies them) */
  hk_kill(step);
}
static void hk_regrow(int step) {
  if (step == 1) usleep(3000);
  if (step == 3) usleep(500);                         /* (3: after a round of the catch-up with no lock: the writers log more meanwhile) */
  hk_kill(10 + step);
}
static void hk_commit(int step) { hk_kill(20 + step); }
/* mode 6 (0.7, the journal ring): the leader's rounds are slowed now and then and killed at their steps (31: a round begins, 32: a span was written); a second thread makes
 * no-op calls (they wait for the records before them) and deferred ones with a settle; the main thread's calls are acknowledged when they return (rule A): after kill -9 every
 * call that returned is there */
static void hk_jw(store_t *s, int step) {
  (void)s;
  if (step == 1 && (mix64(now_us()) & 7) == 0) usleep((useconds_t)(mix64(now_us() ^ 0x77) % 400));
  hk_kill(30 + step);
}
static _Atomic bool g_noop_stop;
static void *noop_main(void *arg) {
  store_t *s = arg;
  uint64_t k = 0;
  while (!atomic_load(&g_noop_stop)) {
    k++;
    const bool df = (k & 15) == 0 && store_defer(s, true) == 0;
    for (int j = 0; j < 8; j++) {
      const uint32_t z = (uint32_t)(mix64(k * 131 + (uint64_t)j) % 64);
      const int r = store_set_flags(s, z, 0, 0);                         /* (no change: no record of its own; it waits for those it came after) */
      if (r != 0 && r != -ENOENT) _exit(16);
    }
    if (df) { if (store_settle(s) != 0) _exit(17); (void)store_defer(s, false); }
    usleep(200);
  }
  return NULL;
}
/* mode 6: a thread whose calls do not wait (the ingest thread's way): cursors of source 7, a commit every eight of them (the batch end), whose value is then durable */
static shm_t *g_kshm;
static void *dwriter_main(void *arg) {
  store_t *s = arg;
  bool v = false;
  uint64_t k = 0;
  (void)store_get_cursor(s, 7, &v, &k, NULL, NULL);
  if (store_defer(s, true) != 0) _exit(18);
  while (!atomic_load(&g_noop_stop)) {
    k++;
    if (store_set_cursor(s, 7, k, "d", 1) != 0) _exit(19);
    if ((k & 7) == 0) {
      if (store_commit(s) != 0) _exit(20);
      atomic_store(&g_kshm->dcur, k);
    }
    usleep(300);
  }
  return NULL;
}
static void *ckthr_main(void *arg) {
  store_t *s = arg;
  for (;;) {
    (void)store_checkpoint(s);
    usleep(300);
  }
  return NULL;
}

static void child_main(const char *path, shm_t *shm, uint64_t K0, uint64_t count, uint64_t boot, long countdown) {
  int fd = open(path, O_RDONLY | O_DIRECTORY);
  if (fd < 0) _exit(10);
  store_opts_t o;
  small_opts(&o);
  o.create = false;
  o.boot_id = boot;
  o.seg_size = 256u << 10;
  o.journal_max_bytes = 96u << 10;
  o.sync_policy = STORE_SYNC_BATCH;
  o.sync_interval_ms = 5;
  o.checkpoint_interval_ms = 20;
  o.scrub_interval_s = UINT32_MAX;
  if (g_kill_mode == 1) { o.compact_rate = UINT64_MAX; o.nx_reclaim_min = 256; }
  store_test_crash_countdown = countdown;
  if (g_kill_mode == 3) atomic_store(&store_test_ckpt_hook, hk_ckpt);
  if (g_kill_mode == 4) {
    atomic_store(&store_test_regrow_hook, hk_regrow);
    atomic_store(&store_test_rg_tail, 0);             /* (every logged change is made in the rounds with no lock, but what the writers add during the last one) */
  }
  if (g_kill_mode == 5) atomic_store(&store_test_commit_hook, hk_commit);
  if (g_kill_mode == 6) store_test_jw_hook = hk_jw;
  store_t *s = NULL;
  if (store_open(fd, &o, &s) != 0) _exit(11);
  if (g_kill_mode == 6) {
    pthread_t th;
    g_kshm = shm;
    if (pthread_create(&th, NULL, noop_main, s) != 0 || pthread_create(&th, NULL, ckthr_main, s) != 0 || pthread_create(&th, NULL, dwriter_main, s) != 0) _exit(15);
  }
  if (g_kill_mode == 3) {
    pthread_t th;
    if (pthread_create(&th, NULL, ckthr_main, s) != 0) _exit(14);
    pthread_detach(th);
  }
  for (uint64_t K = K0; K < K0 + count; K++) {
    atomic_store(&shm->begun, K + 1);
    if (store_do_op(s, K) != 0) _exit(12);
    atomic_store(&shm->done, K + 1);
    if (g_kill_mode == 6) atomic_store(&shm->acked, K + 1);               /* (rule A: returned = in the kernel, no commit needed for kill -9) */
    if ((K & 7) == 7) {
      if (store_commit(s) != 0) _exit(13);
      atomic_store(&shm->acked, K + 1);
    }
  }
  _exit(0);                                                              /* leaves the store unclean, like a crash */
}

static void test_kill_loop(int iters, int mode) {
  g_kill_mode = mode;
  printf("[kill -9 loop%s: %d iterations]\n", mode == 1 ? " with the cleaner, the nx pass and the scrub" : mode == 2 ? " with groups of zones made known in one record (store_set_known_n)" :
         mode == 3 ? " with a thread that checkpoints all the time (a fuzzy checkpoint killed at its steps)" : mode == 4 ? " with growths of the index built outside the mutex (killed at their steps)" :
         mode == 5 ? " with commits that switch the journal file (killed at their steps)" : mode == 6 ? " with the journal ring (a call is there once it returned; the leader killed at its steps)" : "", iters);
  int hk_kills = 0;
  tdir_t d;
  tdir_new(&d, "kill");
  shm_t *shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  CHECK(shm != MAP_FAILED);
  if (shm == MAP_FAILED) { tdir_free(&d); return; }
  model_t *model = calloc(1, sizeof(*model)), *tmp = calloc(1, sizeof(*tmp)), *tmp2 = calloc(1, sizeof(*tmp2)), *tmp3 = calloc(1, sizeof(*tmp3));
  uint64_t K0 = 0, boot = 42, rng = 20261114;
  int fresh = 0, crashed = 0, countdown_hits = 0, tampered = 0, older = 0, torn = 0, exact = 0, replayed_total = 0, lost_ops = 0, with_free = 0, part_groups = 0, gen_rebuilds = 0;
  uint32_t max_segs = 0;
  for (int it = 0; it < iters; it++) {
    if (it % (mode == 4 ? 2 : 25) == 0) {                             /* (mode 4: a new store often, so that the index grows from its smallest size again) */
      /* a new store: the first iterations grow the index through several generations */
      tdir_free(&d);
      tdir_new(&d, "kill");
      store_opts_t o;
      small_opts(&o);
      o.boot_id = boot;
      o.scrub_interval_s = UINT32_MAX;
      if (mode == 1) o.seg_size = 64u << 10;                           /* (the cleaner needs segments that are not the open one: the segment size is that of the store's creation) */
      store_t *s = NULL;
      if (store_open(d.fd, &o, &s) != 0) { CHECK(0); break; }
      store_view_add(s, "v0");
      store_view_add(s, "v1");
      store_close(s);
      memset(model, 0, sizeof(*model));
      fresh++;
    }
    rng = mix64(rng);
    bool use_countdown = (rng & 1) != 0;
    long cd = use_countdown ? 1 + (long)((rng >> 8) % 24000) : 0;
    atomic_store(&g_hk_step, 0);
    if (mode >= 3 && use_countdown && ((rng >> 5) & 1)) {             /* (half of the planned kills at a step of the new code instead of a crash point) */
      atomic_store(&g_hk_step, mode == 3 ? 1 + (int)((rng >> 8) % 5) : mode == 4 ? 11 + (int)((rng >> 8) % 3) : mode == 6 ? 31 + (int)((rng >> 8) % 2) : 21 + (int)((rng >> 8) % 3));
      atomic_store(&g_hk_n, 1 + (int)((rng >> 12) % (mode == 3 ? 12 : mode == 4 ? 2 : mode == 6 ? 300 : 40)));
      cd = 0;
      hk_kills++;
    }
    uint64_t count = 700 + (rng >> 40) % 400;
    atomic_store(&shm->begun, K0);
    atomic_store(&shm->done, K0);
    atomic_store(&shm->acked, K0);
    atomic_store(&shm->dcur, 0);
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) { CHECK(0); break; }
    if (pid == 0) child_main(d.path, shm, K0, count, boot, cd);
    if (!use_countdown) {
      usleep((useconds_t)((rng >> 20) % 60000));
      kill(pid, SIGKILL);
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    bool killed = WIFSIGNALED(stt);
    if (WIFEXITED(stt) && WEXITSTATUS(stt) != 0) { printf("  child failed with %d at iteration %d\n", WEXITSTATUS(stt), it); CHECK(0); break; }
    if (killed) crashed++;
    if (killed && use_countdown) countdown_hits++;
    uint64_t acked = atomic_load(&shm->acked), begun = atomic_load(&shm->begun), done = atomic_load(&shm->done);
    if (begun < K0) begun = K0;
    if (acked < K0) acked = K0;

    /* power-loss variant: lose the tail of the newest journal and come back with another boot id */
    bool tamper = (it % 7 == 6);
    if (tamper) {
      uint32_t best = 0;
      char jp[700];
      best = jrn_newest_gen(d.path, 64);                                /* (not the next journal, made ahead and empty, nor one with a header only) */
      snprintf(jp, sizeof(jp), "%s/jrn.%u", d.path, best);
      struct stat jst;
      if (best && stat(jp, &jst) == 0 && jst.st_size > 200) {
        off_t cut = 64 + (off_t)((rng >> 12) % (uint64_t)(jst.st_size - 64));
        CHECK_EQ(truncate(jp, cut), 0);
        boot++;
        tampered++;
      } else tamper = false;
    }
    store_opts_t o;
    small_opts(&o);
    o.create = false;
    o.boot_id = boot;
    o.seg_size = 256u << 10;
    o.scrub_interval_s = UINT32_MAX;
    store_t *s = NULL;
    int r = store_open(d.fd, &o, &s);
    if (r != 0) { printf("  iteration %d: open failed %d\n", it, r); CHECK(0); break; }
    if (mode == 6 && !tamper && atomic_load(&shm->dcur)) {                          /* (the deferred thread's commit: its cursor is durable after kill -9; the power-loss variant cuts durable bytes, as for acked) */
      bool v = false;
      uint64_t c7 = 0;
      CHECK(store_get_cursor(s, 7, &v, &c7, NULL, NULL) == 0 && v && c7 >= atomic_load(&shm->dcur));
    }
    store_stats_t st;
    store_stats(s, &st);
    if (st.recovery.used_older_super) older++;
    if (st.recovery.journal_torn) torn++;
    if (st.seg_free_numbers) with_free++;                              /* (segments were cleaned and removed before this open) */
    if (st.seg_count > max_segs) max_segs = st.seg_count;
    replayed_total += (int)st.recovery.records_replayed;
    store_check_report_t rep;
    int cr = store_check(s, &rep);
    if (cr != 0) { printf("  iteration %d: store_check: %s\n", it, rep.first_error); CHECK(0); store_close(s); break; }
    if (tamper) {
      CHECK(st.recovery.rebuilt || st.recovery.was_clean);
      model_from_store(s, model);
      K0 = begun;                                                       /* absolute ops: the generator needs no state */
    } else {
      CHECK(!st.recovery.rebuilt || st.recovery.gen_replays > 0);        /* (a kill between a growth of the index and the next checkpoint: the new generation's file holds nothing yet, the open rebuilds the derived tables) */
      if (st.recovery.gen_replays) gen_rebuilds++;
      /* the state must be the model after n ops, acked <= n <= begun, or (mode 2) after n ops and the first entries of op n: store_set_known_n() writes a group as more than one record
       * when an entry needs the index (or a table) to grow first, or names a zone pending in the group, and a kill between those records keeps the first ones (each record is whole or
       * not there; the call is not one unit, see dns_store.h) */
      memcpy(tmp, model, sizeof(*tmp));
      for (uint64_t K = K0; K < acked; K++) model_do_op(tmp, K);
      uint64_t found = UINT64_MAX;
      unsigned found_part = 0;
      for (uint64_t n = acked; n <= begun && found == UINT64_MAX; n++) {
        if (model_matches(s, tmp, false)) { found = n; break; }
        if (n == begun) break;
        const unsigned np = model_op_parts(n);
        if (np > 1) memcpy(tmp3, tmp, sizeof(*tmp3));
        model_do_op(tmp, n);
        for (unsigned j = 1; j < np && found == UINT64_MAX; j++) {
          memcpy(tmp2, tmp3, sizeof(*tmp2));
          model_do_op_part(tmp2, n, j);
          if (memcmp(tmp2, tmp, sizeof(*tmp2)) == 0) continue;          /* (the rest of the group changes nothing: a zone of the group twice) */
          if (model_matches(s, tmp2, false)) { found = n; found_part = j; }
        }
      }
      if (found_part) part_groups++;
      if (found == UINT64_MAX) {
        printf("  iteration %d: no prefix matches (K0=%" PRIu64 " acked=%" PRIu64 " done=%" PRIu64 " begun=%" PRIu64 ", killed=%d, countdown=%ld)\n", it, K0, acked, done, begun, killed, cd);
        /* print the difference against the model at 'begun' and at 'acked' */
        memcpy(tmp, model, sizeof(*tmp));
        for (uint64_t K = K0; K < acked; K++) model_do_op(tmp, K);
        model_matches(s, tmp, true);
        CHECK(0);
        store_close(s);
        break;
      }
      CHECK(found >= acked && found <= begun);
      if (found == begun || found == done) exact++;
      lost_ops += (int)(begun - found);
      /* rebuild the model at `found` */
      memcpy(tmp, model, sizeof(*tmp));
      for (uint64_t K = K0; K < found; K++) model_do_op(tmp, K);
      if (found_part) model_do_op_part(tmp, found, found_part);        /* (the next child runs op `found` again, whole: its entries are absolute values) */
      memcpy(model, tmp, sizeof(*model));
      K0 = found;
    }
    /* the store must be usable: a few more writes through the normal path, then a clean close */
    CHECK_EQ(put_i(s, 0, KNZ + 5, 1, NULL) + put_i(s, 1, KNZ + 6, 1, NULL), 0);
    CHECK_EQ(store_delete_name(s, 0, "z0001505.example.test", 21), 0);
    CHECK_EQ(store_delete_name(s, 1, "z0001506.example.test", 21), 0);
    CHECK_EQ(store_close(s), 0);
  }
  printf("  %d stores, %d children killed (%d at a crash point), %d journal tails cut (rebuild path), %d older-superblock opens, %d torn tails,\n"
         "  %d replayed records in total, %d exact-end matches, %d begun-but-lost operations; %d opens found removed segments (%u segment numbers at the most)\n",
         fresh, crashed, countdown_hits, tampered, older, torn, replayed_total, exact, lost_ops, with_free, max_segs);
  if (mode >= 3) printf("  %d kills planned at a step of a %s\n", hk_kills, mode == 3 ? "checkpoint" : mode == 4 ? "growth" : mode == 6 ? "leader of the journal ring" : "commit that switches the journal file");
  if (gen_rebuilds) printf("  %d recoveries rebuilt the derived tables after a growth of the index that no checkpoint had written\n", gen_rebuilds);
  if (mode == 2) printf("  %d recoveries found a group of entries applied in part (a kill between the records of one call)\n", part_groups);
  atomic_store(&g_hk_step, 0);
  free(model);
  free(tmp);
  free(tmp2);
  free(tmp3);
  munmap(shm, sizeof(*shm));
  tdir_free(&d);
  g_kill_mode = 0;
}

/* disk full: RLIMIT_FSIZE makes appends and journal writes fail with EFBIG */
static void test_disk_full(void) {
  printf("[disk full (RLIMIT_FSIZE), writes refused]\n");
  tdir_t d;
  tdir_new(&d, "full");
  store_opts_t o;
  small_opts(&o);
  o.create = true;
  o.no_degrade = true;
  CHECK_EQ(1, 1);
  {
    store_t *s = NULL;
    o.mode = STORE_MODE_COPY;
    o.seg_size = 8u << 20;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); return; }
    store_view_add(s, "default");
    store_close(s);
  }
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    signal(SIGXFSZ, SIG_IGN);
    store_opts_t c = o;
    c.create = false;
    c.sync_policy = STORE_SYNC_NONE;
    store_t *s = NULL;
    if (store_open(d.fd, &c, &s) != 0) _exit(20);
    struct rlimit rl = { 1500u << 10, RLIM_INFINITY };                       /* no file may grow beyond 1.5 MB */
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) _exit(21);
    uint32_t okn = 0, fails = 0;
    int firstfail = 0;
    static bool stored[4000];
    for (uint32_t i = 0; i < 4000; i++) {
      int r = put_i(s, 0, i, 1, NULL);
      if (r == 0) { okn++; stored[i] = true; }
      else { fails++; if (!firstfail) firstfail = r; if (r != -EFBIG && r != -ENOSPC) _exit(22); }
    }
    if (okn == 0 || fails == 0) _exit(23);
    store_stats_t st;
    store_stats(s, &st);
    if (!(st.state & STORE_ST_DEGRADED_NOSPC) || st.write_errors == 0) _exit(24);
    /* the zones that were stored are all readable, and the store is consistent */
    for (uint32_t i = 0; i < 4000; i++) if (stored[i] && !verify_i(s, 0, i, 1)) _exit(25);
    store_check_report_t rep;
    if (store_check(s, &rep) != 0) _exit(26);
    if (st.zones_stored != okn) _exit(27);
    /* reads keep working; deletes (journal only) may work or fail, not corrupt */
    (void)store_delete_name(s, 0, "z0000000.example.test", 21);
    rl.rlim_cur = RLIM_INFINITY;
    setrlimit(RLIMIT_FSIZE, &rl);
    { int pr = put_i(s, 0, 99999, 1, NULL); if (pr != 0) { printf("    put after the limit: %d\n", pr); fflush(stdout); _exit(28); } }                       /* space is back: the next write succeeds and clears the flag */
    store_stats(s, &st);
    if (st.state & STORE_ST_DEGRADED_NOSPC) _exit(29);
    if (store_check(s, &rep) != 0) _exit(30);
    printf("  %u stored before the limit, %u refused (first: %d)\n", okn, fails, firstfail);
    fflush(stdout);
    _exit(store_close(s) == 0 ? 0 : 31);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt));
  CHECK_EQ(WEXITSTATUS(stt), 0);
  store_t *s = NULL;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    check_consistent(s, "after disk full");
    CHECK(verify_i(s, 0, 99999, 1));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* the cursor and view table survive an unclean stop through the journal */
static void test_unclean_small(void) {
  printf("[unclean stop: views, cursors, flags through the journal]\n");
  tdir_t d;
  tdir_new(&d, "unclean");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_close(s), 0);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_opts_t c = o;
    c.create = false;
    store_t *x = NULL;
    if (store_open(d.fd, &c, &x) != 0) _exit(2);
    if (store_view_add(x, "alpha") != 0 || store_view_add(x, "beta") != 1) _exit(3);
    if (store_set_cursor(x, 5, 4242, "ident", 5) != 0) _exit(4);
    uint32_t z;
    if (put_i(x, 1, 5, 9, &z) != 0) _exit(5);
    if (store_set_flags(x, z, STORE_F_NOTIFY_DUE, 0) != 0) _exit(6);
    _exit(0);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.was_clean);
    CHECK_EQ(st.recovery.records_replayed, 5);
    CHECK_EQ(st.nviews, 2);
    CHECK_EQ(store_view_id(s, "beta"), 1);
    bool valid;
    uint64_t cv;
    uint8_t id[STORE_IDENT_MAX];
    size_t il;
    CHECK_EQ(store_get_cursor(s, 5, &valid, &cv, id, &il), 0);
    CHECK(valid && cv == 4242 && il == 5 && memcmp(id, "ident", 5) == 0);
    CHECK(verify_i(s, 1, 5, 9));
    store_read_lock();
    store_zone_t zi;
    CHECK_EQ(store_zone_get(s, find_i(s, 1, 5), &zi), 0);
    CHECK_EQ(zi.flags & STORE_F_NOTIFY_DUE, STORE_F_NOTIFY_DUE);
    store_read_unlock();
    check_consistent(s, "unclean small");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

static void test_views_full(void) {
  printf("[view table full]\n");
  tdir_t d;
  tdir_new(&d, "views");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  for (int i = 0; i < STORE_MAX_VIEWS; i++) {
    char nm[32];
    snprintf(nm, sizeof(nm), "view%d", i);
    CHECK_EQ(store_view_add(s, nm), i);
  }
  CHECK_EQ(store_view_add(s, "one-too-many"), -ENOSPC);
  CHECK_EQ(store_view_add(s, ""), -EINVAL);
  CHECK_EQ(put_i(s, 31, 1, 1, NULL), 0);
  CHECK(verify_i(s, 31, 1, 1));
  check_consistent(s, "32 views");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the review of S1 + S2: hostile superblock and journal, visibility of a new record, reuse of a zone id, growth, clean stop  */
/* ------------------------------------------------------------------------------------------------------------------ */

/* the layout of the superblock (sb_t of dns_store.c): the offsets of the fields that a forged copy changes */
enum {
  SB_BYTES = 65536, SBO_SEQ = 16, SBO_CRC = 60, SBO_JRN_GEN = 96, SBO_IX_GEN = 100, SBO_NVIEWS = 108, SBO_ZT_CAP = 112, SBO_IX_SLOTS = 120,
  SBO_SX_SLOTS = 128, SBO_SEG_SIZE = 136, SBO_NX_CAP = 144, SBO_RSV = 152, SBO_VIEWS = 208, SBO_SRC = 2256, SBO_V = 7376
};
/* counter slots (V_* of dns_store.c) */
enum { VI_HWM = 0, VI_FREE_HEAD = 1, VI_FREE_COUNT = 2, VI_NX_USED = 3, VI_NSEGS = 9, VI_CUR_SEG = 10, VI_IMG_BYTES = 14, VI_SEG1_USED = 32 + 256 + 2048 + 2 };

/* change `n` bytes at `off` of a superblock copy and make its CRC right again: a forged copy that the CRC does not catch */
static void sb_forge(const char *path, size_t off, const void *val, size_t n) {
  uint8_t *b = malloc(SB_BYTES);
  if (!b || read_at(path, 0, b, SB_BYTES) != 0) { CHECK(0); free(b); return; }
  memcpy(b + off, val, n);
  memset(b + SBO_CRC, 0, 4);
  uint32_t crc = store_test_crc32c(0, b, SB_BYTES);
  memcpy(b + SBO_CRC, &crc, 4);
  CHECK_EQ(write_at(path, 0, b, SB_BYTES), 0);
  free(b);
}
static void sb_forge_u64(const char *path, size_t off, uint64_t v) { sb_forge(path, off, &v, 8); }
static void sb_forge_u32(const char *path, size_t off, uint32_t v) { sb_forge(path, off, &v, 4); }

static void log_cb(void *ctx, int level, const char *msg);
static int log_count(int level, const char *needle);
static void log_clear(void);

/* 0.8: the process is killed while it makes the store, at the n-th step (CRASH_POINT); true: it was, false: the creation has fewer steps (the child ended by itself: the store was made and left open) */
static bool cut_creation(const char *path, long n) {
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    const int fd = open(path, O_RDONLY | O_DIRECTORY);
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    atomic_store(&store_test_no_flusher, true);                          /* (the steps are those of this thread) */
    store_test_crash_countdown = n;
    if (fd < 0 || store_open(fd, &o, &s) != 0) _exit(10);
    _exit(0);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK((WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) || (WIFEXITED(status) && WEXITSTATUS(status) == 0));
  return WIFSIGNALED(status);
}
/* the store in d opens as an empty one, with no word about damage, and works: created (or, when the cut came after the first checkpoint, not) */
static void cut_opens(tdir_t *d, const char *what, int *made) {
  store_opts_t o;
  small_opts(&o);
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  const int r = store_open(d->fd, &o, &s);
  if (r != 0 || !s) { printf("  [FAIL] %s: open %d\n", what, r); g_failed++; return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(log_count(-1, "no usable superblock"), 0);
  CHECK_EQ(st.zones_stored + st.zones_known, 0);
  CHECK(st.recovery.created || !log_count(5, "it is made again"));
  if (st.recovery.created && log_count(5, "the last start was cut off while it made the store, before anything was stored in it: it is made again")) (*made)++;
  CHECK_EQ(store_view_add(s, "default"), 0);
  for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d->fd, &o, &s), 0);
  if (!s) return;
  for (uint32_t i = 0; i < 40; i++) CHECK(verify_i(s, 0, i, 1));
  check_consistent(s, what);
  CHECK_EQ(store_close(s), 0);
}
/* The creation of a store is cut off at each of its steps: the next start makes it again, also when that one was cut off too.  Before 0.8 a cut between the first superblock copy and the first checkpoint left two
 * good copies that name tables the files do not hold yet: "damaged", and the files went to aside.N. */
static void test_creation_cut(void) {
  printf("[the creation of a store is cut off at every step]\n");
  int made = 0;
  long n = 1;
  char what[80];
  for (;; n++) {
    tdir_t d;
    tdir_new(&d, "cut");
    const bool cut = cut_creation(d.path, n);
    snprintf(what, sizeof(what), "cut at step %ld", n);
    if (cut) cut_opens(&d, what, &made);
    tdir_free(&d);
    if (!cut || n > 200) break;
  }
  printf("  %ld steps, %d of them left an unfinished store that was made again\n", n - 1, made);
  CHECK(n - 1 >= 6 && n <= 200);
  CHECK(made >= 3);
  const long steps = n - 1;
  for (long a = 1; a <= steps; a++) {                                     /* twice: the start that makes it again is cut off as well */
    tdir_t d;
    tdir_new(&d, "cut2");
    CHECK(cut_creation(d.path, a));
    for (long b = 1; b <= steps; b += 2) (void)cut_creation(d.path, b);
    snprintf(what, sizeof(what), "cut at step %ld, and again", a);
    cut_opens(&d, what, &made);
    tdir_free(&d);
  }
}

/* ---- the proof that a store was never used (THE INVARIANT at creation_state() of dns_store.c) ----
 * One life of a store, its directory copied at many moments: at every step of the creation, and later with zones in the journal alone, after checkpoints, a clean stop, a second start.  (The calls return when their
 * records are in the kernel, so a copy is what kill -9 leaves.)  Then the files of different moments are put together: what the disk, a backup or an operator can make of a store. */
#define CP_MAX 48
static char g_cp_live[700], g_cp_dir[CP_MAX][700];
static int g_cp_n;
static void cp_file(const char *from, const char *to) {      /* (holes stay holes: err.ring is 14 MB of them) */
  static uint8_t buf[65536], zero[65536];
  const int a = open(from, O_RDONLY), b = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  struct stat st;
  CHECK(a >= 0 && b >= 0 && fstat(a, &st) == 0);
  if (a >= 0 && b >= 0) {
    ssize_t n;
    off_t o = 0;
    for (; (n = pread(a, buf, sizeof(buf), o)) > 0; o += n)
      if (memcmp(buf, zero, (size_t)n) != 0) CHECK(pwrite(b, buf, (size_t)n, o) == n);
    CHECK(ftruncate(b, o) == 0);
  }
  if (a >= 0) close(a);
  if (b >= 0) close(b);
}
static void cp_dir(const char *from, const char *to) {
  rm_rf(to);
  CHECK_EQ(mkdir(to, 0700), 0);
  DIR *d = opendir(from);
  CHECK(d != NULL);
  if (!d) return;
  for (const struct dirent *e; (e = readdir(d)) != NULL;) {
    char a[1000], b[1000];
    struct stat st;
    snprintf(a, sizeof(a), "%s/%s", from, e->d_name);
    snprintf(b, sizeof(b), "%s/%s", to, e->d_name);
    if (stat(a, &st) == 0 && S_ISREG(st.st_mode)) cp_file(a, b);
  }
  closedir(d);
}
static void cp_snap(void) {
  if (g_cp_n >= CP_MAX) { CHECK(g_cp_n < CP_MAX); return; }
  snprintf(g_cp_dir[g_cp_n], sizeof(g_cp_dir[0]), "%s/moment.%d", g_base, g_cp_n);
  cp_dir(g_cp_live, g_cp_dir[g_cp_n]);
  g_cp_n++;
}
static uint64_t cp_seq(const char *dir, const char *super) {      /* (0: no such copy) */
  char p[1000];
  uint64_t q = 0;
  struct stat st;
  snprintf(p, sizeof(p), "%s/%s", dir, super);
  return stat(p, &st) == 0 && st.st_size == SB_BYTES && read_u64_at(p, SBO_SEQ, &q) == 0 ? q : 0;
}
/* every file of a is in b with the same bytes (but the scratch of an index build, which every open removes) */
static bool cp_same(const char *a, const char *b) {
  DIR *d = opendir(a);
  bool same = d != NULL;
  for (const struct dirent *e; d && same && (e = readdir(d)) != NULL;) {
    if (e->d_name[0] == '.' || strncmp(e->d_name, "ixr.", 4) == 0) continue;
    static uint8_t x[65536], y[65536];
    char p[1000], q[1000];
    snprintf(p, sizeof(p), "%s/%s", a, e->d_name);
    snprintf(q, sizeof(q), "%s/%s", b, e->d_name);
    struct stat sa, sb;
    if (stat(p, &sa) != 0 || stat(q, &sb) != 0) { same = false; break; }
    if (S_ISDIR(sa.st_mode)) continue;
    const int fa = open(p, O_RDONLY), fb = open(q, O_RDONLY);
    same = fa >= 0 && fb >= 0 && sa.st_size == sb.st_size;
    for (off_t o = 0; same && o < sa.st_size; o += (off_t)sizeof(x)) {
      const ssize_t n = pread(fa, x, sizeof(x), o), m = pread(fb, y, sizeof(y), o);
      same = n > 0 && n == m && memcmp(x, y, (size_t)n) == 0;
    }
    if (!same) printf("  (%s changed)\n", e->d_name);
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
  }
  if (d) closedir(d);
  return same;
}
typedef struct { int r, zones, created, again, died; } cp_res_t;
/* the directory is opened by a process of its own (files that do not belong together may do anything to it), as before 0.8 or as now: the zones it brings back, whole */
static cp_res_t cp_open(const char *dir, bool as_07) {
  cp_res_t *sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0), res = { 0, 0, 0, 0, 1 };
  CHECK(sh != MAP_FAILED);
  if (sh == MAP_FAILED) return res;
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    const int fd = open(dir, O_RDONLY | O_DIRECTORY);
    store_opts_t o;
    small_opts(&o);
    o.log = log_cb;
    log_clear();
    atomic_store(&store_test_no_flusher, true);
    atomic_store(&store_test_open_as_07, as_07);
    store_t *s = NULL;
    sh->r = store_open(fd, &o, &s);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      sh->created = st.recovery.created;
      sh->again = log_count(5, "it is made again");
      for (uint32_t i = 0; i < 80; i++) sh->zones += verify_i(s, 0, i, UINT64_MAX);
      (void)store_close(s);
    }
    _exit(0);
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  res = *sh;
  res.died = !(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  munmap(sh, sizeof(*sh));
  return res;
}
static void cp_append(const char *dir, const char *name, off_t at, size_t n) {      /* n bytes that are not zero at `at` (n 0: the file is there) */
  char p[1000];
  snprintf(p, sizeof(p), "%s/%s", dir, name);
  const int fd = open(p, O_WRONLY | O_CREAT, 0600);
  CHECK(fd >= 0);
  uint8_t b[256];
  memset(b, 0x41, sizeof(b));
  if (n) CHECK(pwrite(fd, b, n, at) == (ssize_t)n);
  if (fd >= 0) close(fd);
}
/* one start of the server (core_start() of dns_db_store.c): the open, one quarantine when the store is damaged, the open again.  Then the zones 0..39 are put when the store is empty, or counted, and the store is
 * closed.  The zones, or -1: no store in this run */
static int cp_start(const char *dir, char *why, size_t whylen) {
  const int fd = open(dir, O_RDONLY | O_DIRECTORY);
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  int n = -1;
  why[0] = '\0';
  int r = store_open(fd, &o, &s);
  if (r == -EBADMSG && store_quarantine(fd, why, whylen) >= 0) r = store_open(fd, &o, &s);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    n = 0;
    if (st.zones_stored == 0) {
      CHECK_EQ(store_view_add(s, "default"), 0);
      for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    }
    for (uint32_t i = 0; i < 40; i++) n += verify_i(s, 0, i, 1);
    if (st.zones_stored != 0) CHECK_EQ(st.recovery.used_older_super, 0);  /* (both copies can be read, at every start) */
    if (st.zones_stored == 0 && st.recovery.created == 0) n = -2;         /* (a store that lost its zones without being made anew) */
    CHECK_EQ(store_close(s), 0);
  }
  close(fd);
  return n;
}
static int cp_asides(const char *dir) {
  int n = 0;
  DIR *d = opendir(dir);
  for (const struct dirent *e; d && (e = readdir(d)) != NULL;) n += strncmp(e->d_name, "aside.", 6) == 0;
  if (d) closedir(d);
  return n;
}
static void cp_zeros(const char *dir, const char *name, off_t size) {
  char p[1000];
  snprintf(p, sizeof(p), "%s/%s", dir, name);
  const int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  CHECK(fd >= 0 && ftruncate(fd, size) == 0);
  if (fd >= 0) close(fd);
}
/* What the first start makes of odd files the next ones can live with: three starts each.  The zones put at the first are there at the second and third, and no start after the first makes another aside.N. */
static void test_odd_files_starts(void) {
  printf("[odd files in the directory of the store: three starts each]\n");
  char longn[NAME_MAX + 1], seg70[80], t[700], why[NAME_MAX + 100];
  memset(longn, 'x', NAME_MAX);
  longn[NAME_MAX] = '\0';
  memcpy(longn, "jrn.", 4);
  memset(seg70, 'y', sizeof(seg70));
  seg70[74] = '\0';
  memcpy(seg70, "seg.", 4);
  snprintf(t, sizeof(t), "%s/odd", g_base);
  static const char *const what[] = { "both superblock files: 1 MiB of zeros", "super.a: 1 MiB of zeros", "super.b: 1 MiB of zeros", "a superblock file of 64 KiB + 1 of zeros", "both of 64 KiB of zeros", "both of 100 bytes of zeros",
    "a segment name of 74 characters", "a journal name of NAME_MAX characters", "a directory seg.old", "zt.1.bak with data", "a segment that cannot be moved", "a segment that cannot be moved, beside a store's files" };
  const int asides[] = { 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1 };
  for (int c = 0; c < (int)(sizeof(what) / sizeof(what[0])); c++) {
    rm_rf(t);
    CHECK_EQ(mkdir(t, 0700), 0);
    const bool stuck = c >= 10;
    char p[1000];
    switch (c) {
    case 0: cp_zeros(t, "super.a", 1 << 20); cp_zeros(t, "super.b", 1 << 20); break;
    case 1: cp_zeros(t, "super.a", 1 << 20); break;
    case 2: cp_zeros(t, "super.b", 1 << 20); break;
    case 3: cp_zeros(t, "super.a", SB_BYTES + 1); break;
    case 4: cp_zeros(t, "super.a", SB_BYTES); cp_zeros(t, "super.b", SB_BYTES); break;
    case 5: cp_zeros(t, "super.a", 100); cp_zeros(t, "super.b", 100); break;
    case 6: cp_append(t, seg70, 0, 10); break;
    case 7: cp_append(t, longn, 0, 100); break;
    case 8: snprintf(p, sizeof(p), "%s/seg.old", t); CHECK_EQ(mkdir(p, 0700), 0); break;
    case 9: cp_append(t, "zt.1.bak", 20000, 10); break;
    case 11: cp_append(t, "zt.1", 20000, 10); /* FALLTHROUGH */
    default: cp_append(t, "seg.7", 0, 10); atomic_store(&store_test_rename_fail, "seg.7"); break;
    }
    int z[3], a[3];
    for (int k = 0; k < 3; k++) {
      z[k] = cp_start(t, why, sizeof(why));
      a[k] = cp_asides(t);
      if (stuck) CHECK(strcmp(why, "seg.7: Device busy") == 0 || strncmp(why, "seg.7: ", 7) == 0);
    }
    const int want = stuck ? -1 : 40;
    if (z[0] != want || z[1] != want || z[2] != want || a[0] != asides[c] || a[1] != a[0] || a[2] != a[0]) {
      printf("  [FAIL] %s: zones %d %d %d (want %d), aside.N %d %d %d (want %d)\n", what[c], z[0], z[1], z[2], want, a[0], a[1], a[2], asides[c]);
      g_failed++;
    }
    if (stuck) {                                                          /* (the file goes, as the line of the log says: the next start makes the store) */
      atomic_store(&store_test_rename_fail, NULL);
      snprintf(p, sizeof(p), "%s/seg.7", t);
      CHECK_EQ(unlink(p), 0);
      CHECK_EQ(cp_start(t, why, sizeof(why)), 40);
      CHECK_EQ(cp_start(t, why, sizeof(why)), 40);
      CHECK_EQ(cp_asides(t), asides[c]);
    }
  }
  rm_rf(t);
}
static void test_creation_proof(void) {
  printf("[a store is made again only when nothing was ever in it]\n");
  g_cp_n = 0;
  tdir_t d;
  tdir_new(&d, "life");
  snprintf(g_cp_live, sizeof(g_cp_live), "%s", d.path);
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  atomic_store(&store_test_no_flusher, true);
  store_test_crash_hook = cp_snap;                                        /* the steps of the creation */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  store_test_crash_hook = NULL;
  if (!s) { atomic_store(&store_test_no_flusher, false); tdir_free(&d); return; }
  const int ncreate = g_cp_n;
  CHECK_EQ(store_view_add(s, "default"), 0);
  cp_snap();
  for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  const int mjournal = g_cp_n;                                            /* 40 zones in the journal and the segment alone (copies: seq 3 and 2) */
  cp_snap();
  CHECK_EQ(store_checkpoint(s), 0);
  const int mck1 = g_cp_n;
  cp_snap();
  for (uint32_t i = 40; i < 50; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_checkpoint(s), 0);
  cp_snap();
  for (uint32_t i = 50; i < 60; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_checkpoint(s), 0);
  const int mck3 = g_cp_n;
  cp_snap();
  for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  cp_snap();
  CHECK_EQ(store_close(s), 0);
  const int mclean = g_cp_n;
  cp_snap();
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    cp_snap();
    for (uint32_t i = 60; i < 70; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    cp_snap();
    CHECK_EQ(store_close(s), 0);
    cp_snap();
  }
  atomic_store(&store_test_no_flusher, false);
  int m1 = -1, m12 = -1;                                                  /* the first moment with copy 0 of the creation alone, and with both */
  for (int k = 0; k < ncreate; k++) {
    if (m1 < 0 && cp_seq(g_cp_dir[k], "super.a") == 1 && cp_seq(g_cp_dir[k], "super.b") == 0) m1 = k;
    if (m12 < 0 && cp_seq(g_cp_dir[k], "super.a") == 1 && cp_seq(g_cp_dir[k], "super.b") == 2) m12 = k;
  }
  CHECK(ncreate >= 6 && m1 >= 0 && m12 >= 0);
  char t[700], t2[700], a[1000], b[1000];
  snprintf(t, sizeof(t), "%s/mix", g_base);
  snprintf(t2, sizeof(t2), "%s/mix2", g_base);
  if (m1 < 0 || m12 < 0) goto out;

  /* 1. a store in use whose copy 0 is the one of its creation again: every zone comes back, as before 0.8 */
  const struct { const char *what; int m, zones; uint64_t seq_b; } used[4] = {
    { "the zones are in the journal alone (copy 1: seq 2)", mjournal, 40, 2 }, { "after a checkpoint (seq 4)", mck1, 40, 4 }, { "after three (seq 6)", mck3, 60, 6 }, { "after a clean stop", mclean, 60, 0 } };
  for (int c = 0; c < 4; c++) {
    cp_dir(g_cp_dir[used[c].m], t);
    snprintf(a, sizeof(a), "%s/super.a", g_cp_dir[m1]);
    snprintf(b, sizeof(b), "%s/super.a", t);
    if (c < 3) CHECK_EQ(cp_seq(t, "super.b"), used[c].seq_b);
    cp_file(a, b);
    CHECK_EQ(cp_seq(t, "super.a"), 1);
    cp_dir(t, t2);
    const cp_res_t old = cp_open(t2, true), now = cp_open(t, false);
    printf("  copy 0 is old, %s: %d zones (before 0.8: %d)\n", used[c].what, now.zones, old.zones);
    CHECK_EQ(old.zones, used[c].zones);
    CHECK_EQ(now.zones, used[c].zones);
    CHECK(!now.created && !now.again && !now.died);
  }

  /* 2. an unfinished creation, and one condition of the proof broken: not made again, nothing in it changed, -EBADMSG as before 0.8 (the caller moves the files aside) */
  cp_dir(g_cp_dir[m12], t);
  cp_res_t r = cp_open(t, false);
  CHECK(r.r == 0 && r.created && r.again && !r.died);
  cp_dir(g_cp_dir[m1], t);
  r = cp_open(t, false);
  CHECK(r.r == 0 && r.created && r.again && !r.died);
  int broken = 0;
  for (int c = 0;; c++) {
    cp_dir(g_cp_dir[m12], t);
    snprintf(a, sizeof(a), "%s/super.a", t);
    snprintf(b, sizeof(b), "%s/super.b", t);
    const char *what = NULL;
    switch (c) {
    case 0: what = "copy 0: sequence 2"; sb_forge_u64(a, SBO_SEQ, 2); break;
    case 1: what = "copy 0: sequence 3"; sb_forge_u64(a, SBO_SEQ, 3); break;
    case 2: what = "copy 0: a flag"; sb_forge_u32(a, 56, 1); break;
    case 3: what = "copy 0: a position in the journal"; sb_forge_u64(a, 72, 1); break;
    case 4: what = "copy 0: journal generation 2"; sb_forge_u32(a, SBO_JRN_GEN, 2); break;
    case 5: what = "copy 0: index generation 2"; sb_forge_u32(a, SBO_IX_GEN, 2); break;
    case 6: what = "copy 0: source index generation 2"; sb_forge_u32(a, SBO_IX_GEN + 4, 2); break;
    case 7: what = "copy 0: a view"; sb_forge_u32(a, SBO_NVIEWS, 1); break;
    case 8: what = "copy 0: a view's name"; sb_forge(a, SBO_VIEWS + 80, "v", 1); break;
    case 9: what = "copy 0: a cursor"; sb_forge_u64(a, SBO_SRC, 7); break;
    case 10: what = "copy 0: a record in use"; sb_forge_u64(a, SBO_V + 8 * VI_HWM, 1); break;
    case 11: what = "copy 0: a segment"; sb_forge_u64(a, SBO_V + 8 * VI_NSEGS, 1); break;
    case 12: what = "copy 0: bytes in a segment"; sb_forge_u64(a, SBO_V + 8 * VI_SEG1_USED, 64); break;
    case 13: what = "copy 0: a zone of a view"; sb_forge_u64(a, SBO_V + 8 * 33, 1); break;
    case 14: what = "copy 0 cannot be read"; flip_byte(a, 100); break;
    case 15: what = "copy 1: sequence 4"; sb_forge_u64(b, SBO_SEQ, 4); break;
    case 16: what = "copy 1: a zone"; sb_forge_u64(b, SBO_V + 8 * 12, 1); break;
    case 17: what = "copy 1: another store"; sb_forge(b, 24, "another store's!", 16); break;
    case 18: what = "copy 1 cannot be read"; flip_byte(b, 100); break;
    case 19: what = "copy 1: half a file"; CHECK_EQ(truncate(b, SB_BYTES / 2), 0); break;
    case 20: what = "a byte behind the header of the journal"; cp_append(t, "jrn.1", 64, 1); break;
    case 21: what = "a record in the second journal"; cp_append(t, "jrn.2", 64, 100); break;
    case 22: what = "a later journal, empty"; cp_append(t, "jrn.9", 0, 0); break;
    case 23: what = "a segment file, empty"; cp_append(t, "seg.1", 0, 0); break;
    case 24: what = "a segment file"; cp_append(t, "seg.31", 64, 200); break;
    case 25: what = "a cell in zt"; cp_append(t, "zt.1", 16384 + 70000, 1); break;
    case 26: what = "a cell in zc"; cp_append(t, "zc.1", 16384, 1); break;
    case 27: what = "a name in nx"; cp_append(t, "nx.1", 16384 + 5, 1); break;
    case 28: what = "a slot in ix"; cp_append(t, "ix.1", 16384 + 8191, 1); break;
    case 29: what = "a slot in sx"; cp_append(t, "sx.1", 16384 + 8, 1); break;
    case 30: what = "a second generation of ix"; cp_append(t, "ix.2", 0, 0); break;
    case 31: what = "an error text"; cp_append(t, "err.ring", 0, 8); break;
    case 32: what = "settings"; cp_append(t, "settings.dat", 0, 8); break;
    case 33: what = "a hot list"; cp_append(t, "hot.list", 0, 8); break;
    case 34: what = "scratch of an index build"; cp_append(t, "ixr.0", 0, 8); break;
    case 35: what = "a journal that is no file"; snprintf(a, sizeof(a), "%s/jrn.2", t); (void)unlink(a); CHECK_EQ(mkdir(a, 0700), 0); break;
    case 37: what = "a journal that is a FIFO"; snprintf(a, sizeof(a), "%s/jrn.2", t); (void)unlink(a); CHECK_EQ(mkfifo(a, 0600), 0); break;
    case 36: what = "a table too large to be a new one"; snprintf(a, sizeof(a), "%s/ix.1", t); CHECK_EQ(truncate(a, 65 << 20), 0); break;
    default: break;
    }
    if (!what) break;
    broken++;
    const bool plain = c != 35 && c != 37;                                /* (the copy has plain files only) */
    if (plain) cp_dir(t, t2);
    r = cp_open(t, false);
    if (r.r != -EBADMSG || r.created || r.again || r.died || (plain && !cp_same(t2, t))) {
      printf("  [FAIL] %s: open %d, created %d, died %d\n", what, r.r, r.created, r.died);
      g_failed++;
    }
    if (plain) {
      const cp_res_t old = cp_open(t2, true);
      if (old.r != -EBADMSG) { printf("  [FAIL] %s: before 0.8 the open gave %d\n", what, old.r); g_failed++; }
    }
  }
  CHECK_EQ(broken, 38);
  /* ... and what a cut can leave besides: copy 1 never written but of its size (a power loss), both so, the journal of the first checkpoint, tables that were extended */
  for (int c = 0; c < 4; c++) {
    cp_dir(g_cp_dir[c == 0 ? m1 : m12], t);
    snprintf(a, sizeof(a), "%s/super.a", t);
    snprintf(b, sizeof(b), "%s/super.b", t);
    if (c <= 1) { CHECK_EQ(truncate(b, 0), 0); CHECK_EQ(truncate(b, SB_BYTES), 0); }
    if (c == 1) { CHECK_EQ(truncate(a, 0), 0); CHECK_EQ(truncate(a, SB_BYTES), 0); }
    if (c == 2) { snprintf(a, sizeof(a), "%s/jrn.1", t); snprintf(b, sizeof(b), "%s/jrn.2", t); cp_file(a, b); }
    if (c == 3) { snprintf(a, sizeof(a), "%s/zt.1", t); CHECK_EQ(truncate(a, 16384 + (1 << 20)), 0); }
    r = cp_open(t, false);
    CHECK(r.r == 0 && r.created && !r.died && r.again == (c != 1));
  }

  /* 3. no superblock, and files that hold zones: not an empty directory.  The files stay, the caller can move them aside; then the store is made */
  cp_dir(g_cp_dir[mjournal], t);
  snprintf(a, sizeof(a), "%s/super.a", t);
  snprintf(b, sizeof(b), "%s/super.b", t);
  CHECK(unlink(a) == 0 && unlink(b) == 0);
  cp_dir(t, t2);
  r = cp_open(t, false);
  CHECK(r.r == -EBADMSG && !r.died);
  CHECK(cp_same(t2, t));
  const int tfd = open(t, O_RDONLY | O_DIRECTORY);
  CHECK(store_quarantine(tfd, NULL, 0) > 0);
  close(tfd);
  r = cp_open(t, false);
  CHECK(r.r == 0 && r.created && !r.again);
  o.create = false;
  cp_dir(g_cp_dir[m12], t);
  const int cfd = open(t, O_RDONLY | O_DIRECTORY);
  s = NULL;
  CHECK_EQ(store_open(cfd, &o, &s), -ENOENT);                             /* (a caller that makes no store gets none) */
  close(cfd);
  CHECK(cp_same(g_cp_dir[m12], t));

  /* 4. any mix of the files of different moments: never fewer zones than the open of before 0.8 brings back, and a store that is made anew had no segment and no record */
  static char names[128][64];
  int nn = 0;
  for (int k = 0; k < g_cp_n; k++) {
    DIR *dd = opendir(g_cp_dir[k]);
    for (const struct dirent *e; dd && (e = readdir(dd)) != NULL;) {
      int i = 0;
      while (i < nn && strcmp(names[i], e->d_name) != 0) i++;
      if (e->d_name[0] != '.' && i == nn && nn < 128) snprintf(names[nn++], 64, "%s", e->d_name);
    }
    if (dd) closedir(dd);
  }
  const char *ev = getenv("KARIDNS_STORE_MIX_ITERS"), *es = getenv("KARIDNS_STORE_MIX_SEED");
  const int iters = ev ? atoi(ev) : UNDER_TSAN ? 40 : 200;
  uint64_t x = es ? strtoull(es, NULL, 0) : (uint64_t)time(NULL) * 1000003u + (uint64_t)getpid();
  printf("  %d moments, %d files, %d mixes, seed %" PRIu64 "\n", g_cp_n, nn, iters, x);
  int n_made = 0, n_open = 0, n_bad = 0, n_fewer = 0, n_more = 0, n_died = 0;
#define CP_RND(n) (x = x * 6364136223846793005ull + 1442695040888963407ull, (int)((x >> 33) % (uint64_t)(n)))
  for (int it = 0; it < iters; it++) {
    const int base = CP_RND(g_cp_n), odds = 1 + CP_RND(8);                /* (most files of one moment and some of others, or all mixed) */
    const bool old0 = CP_RND(2) == 0;                                     /* (half of them with a copy 0 of the creation) */
    char desc[1200];
    int dl = snprintf(desc, sizeof(desc), "base %d:", base);
    bool data = false;
    rm_rf(t);
    CHECK_EQ(mkdir(t, 0700), 0);
    for (int i = 0; i < nn; i++) {
      int m = CP_RND(odds) == 0 ? CP_RND(g_cp_n) : base;
      if (old0 && strcmp(names[i], "super.a") == 0) m = m12;
      struct stat st;
      snprintf(a, sizeof(a), "%s/%s", g_cp_dir[m], names[i]);
      snprintf(b, sizeof(b), "%s/%s", t, names[i]);
      if (stat(a, &st) != 0) continue;
      cp_file(a, b);
      if (strncmp(names[i], "seg.", 4) == 0 || (strncmp(names[i], "jrn.", 4) == 0 && st.st_size > 64)) data = true;
      if (m != base && dl < 1100) dl += snprintf(desc + dl, sizeof(desc) - (size_t)dl, " %s=%d", names[i], m);
    }
    cp_dir(t, t2);
    const cp_res_t old = cp_open(t2, true), now = cp_open(t, false);
    n_made += now.created;
    n_bad += now.r == -EBADMSG;
    n_open += now.r == 0 && !now.created;
    n_more += now.zones > old.zones;
    n_died += now.died;
    if (now.zones < old.zones || (now.created && data) || (now.died && !old.died)) {
      printf("  [FAIL] %s: %d zones (open %d, created %d, died %d), before 0.8 %d (open %d, died %d)\n", desc, now.zones, now.r, now.created, now.died, old.zones, old.r, old.died);
      n_fewer++;
    }
  }
#undef CP_RND
  printf("  %d opened, %d made anew, %d refused, %d died; %d with more zones than before 0.8, %d with fewer\n", n_open, n_made, n_bad, n_died, n_more, n_fewer);
  g_failed += n_fewer;
  CHECK_EQ(n_fewer, 0);
out:
  for (int k = 0; k < g_cp_n; k++) rm_rf(g_cp_dir[k]);
  rm_rf(t);
  rm_rf(t2);
  tdir_free(&d);
}

/* M2: a field of the superblock that is used as a size, a count or an index is bounded before it is used.  A copy that is wrong that way is not taken (the other
 * copy is, and the journal chain that goes with it); both wrong: -EBADMSG (the caller quarantines).  ASan has to stay quiet. */
static void test_forged_superblock(void) {
  printf("[forged superblock copies (CRC right, a field wrong)]\n");
  struct { const char *what; size_t off; uint64_t val; int n; } cases[] = {
    { "ix slots 2^62", SBO_IX_SLOTS, 1ull << 62, 8 },
    { "ix slots 2^61 (the size computation wraps to 0)", SBO_IX_SLOTS, 1ull << 61, 8 },
    { "ix slots 2^61 + 1 (wraps to 8)", SBO_IX_SLOTS, (1ull << 61) + 1, 8 },
    { "sx slots all ones", SBO_SX_SLOTS, ~0ull, 8 },
    { "sx slots 0", SBO_SX_SLOTS, 0, 8 },
    { "ix generation 0", SBO_IX_GEN, 0, 4 },
    { "journal generation 0", SBO_JRN_GEN, 0, 4 },
    { "segment size 0", SBO_SEG_SIZE, 0, 8 },
    { "segment size 2^60", SBO_SEG_SIZE, 1ull << 60, 8 },
    { "zt capacity 2^60", SBO_ZT_CAP, 1ull << 60, 8 },
    { "nx capacity all ones", SBO_NX_CAP, ~0ull, 8 },
    { "views count 33", SBO_NVIEWS, 33, 4 },
    { "identity length 4 GiB", SBO_SRC + 3 * 80 + 12, 0xffffffffu, 4 },
    { "current segment 2^31", SBO_V + 8 * VI_CUR_SEG, 0x7fffffffull, 8 },
    { "segment count 5000", SBO_V + 8 * VI_NSEGS, 5000, 8 },
    { "segment 1 used 2^60", SBO_V + 8 * VI_SEG1_USED, 1ull << 60, 8 },
    { "high-water mark beyond the table", SBO_V + 8 * VI_HWM, 1ull << 40, 8 },
    { "free list head beyond the table", SBO_V + 8 * VI_FREE_HEAD, 0x12345678ull, 8 },
    { "name bytes used 2^45", SBO_V + 8 * VI_NX_USED, 1ull << 45, 8 },
    { "a counter of 2^64 - 1", SBO_V + 8 * VI_IMG_BYTES, ~0ull, 8 },
  };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    tdir_t d;
    tdir_new(&d, "forge");
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    store_view_add(s, "default");
    for (uint32_t i = 0; i < 50; i++) put_i(s, 0, i, 1, NULL);
    CHECK_EQ(store_set_cursor(s, 3, 9, "ident", 5), 0);
    CHECK_EQ(store_close(s), 0);
    char pa[700], pb[700];
    fpath(&d, "super.a", pa, sizeof(pa));
    fpath(&d, "super.b", pb, sizeof(pb));
    uint64_t sa = 0, sbq = 0;
    CHECK_EQ(read_u64_at(pa, SBO_SEQ, &sa), 0);
    CHECK_EQ(read_u64_at(pb, SBO_SEQ, &sbq), 0);
    const char *newer = sa > sbq ? pa : pb;
    if (cases[c].n == 4) sb_forge_u32(newer, cases[c].off, (uint32_t)cases[c].val); else sb_forge_u64(newer, cases[c].off, cases[c].val);
    o.create = false;
    int r = store_open(d.fd, &o, &s);
    if (r != 0 || !s) {
      printf("  [FAIL] %s: the older copy was not taken (open %d)\n", cases[c].what, r);
      g_failed++;
    } else {
      store_stats_t st;
      store_stats(s, &st);
      if (!st.recovery.used_older_super) { printf("  [FAIL] %s: the forged copy was taken\n", cases[c].what); g_failed++; }
      CHECK_EQ(st.zones_stored, 50);
      CHECK(verify_i(s, 0, 49, 1));
      bool valid;
      uint64_t cv;
      uint8_t id[STORE_IDENT_MAX];
      size_t il;
      CHECK_EQ(store_get_cursor(s, 3, &valid, &cv, id, &il), 0);
      CHECK(valid && cv == 9 && il == 5);
      check_consistent(s, cases[c].what);
      CHECK_EQ(put_i(s, 0, 500, 1, NULL), 0);
      CHECK_EQ(store_close(s), 0);
    }
    /* both copies the same wrong: nothing to open */
    for (int k = 0; k < 2; k++) {
      const char *p = k ? pb : pa;
      if (cases[c].n == 4) sb_forge_u32(p, cases[c].off, (uint32_t)cases[c].val); else sb_forge_u64(p, cases[c].off, cases[c].val);
    }
    s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), -EBADMSG);
    CHECK(s == NULL);
    tdir_free(&d);
  }
  /* the name of a view without its terminating zero (a forged copy; the older one has it) */
  {
    tdir_t d;
    tdir_new(&d, "forge");
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    store_view_add(s, "default");
    CHECK_EQ(put_i(s, 0, 1, 1, NULL), 0);
    CHECK_EQ(store_close(s), 0);
    char pa[700], pb[700];
    fpath(&d, "super.a", pa, sizeof(pa));
    fpath(&d, "super.b", pb, sizeof(pb));
    uint64_t sa = 0, sbq = 0;
    CHECK_EQ(read_u64_at(pa, SBO_SEQ, &sa), 0);
    CHECK_EQ(read_u64_at(pb, SBO_SEQ, &sbq), 0);
    uint8_t name[64];
    memset(name, 'A', sizeof(name));
    sb_forge(sa > sbq ? pa : pb, SBO_VIEWS, name, sizeof(name));
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      CHECK(st.recovery.used_older_super);
      CHECK_EQ(strlen(st.views[0].name), 7);
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* the control: a field that nothing reads (the reserved words) forged the same way is no reason to refuse the copy */
  {
    tdir_t d;
    tdir_new(&d, "forge");
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    CHECK_EQ(store_close(s), 0);
    char pa[700], pb[700];
    fpath(&d, "super.a", pa, sizeof(pa));
    fpath(&d, "super.b", pb, sizeof(pb));
    sb_forge_u64(pa, SBO_RSV, 5);
    sb_forge_u64(pb, SBO_RSV, 5);
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) CHECK_EQ(store_close(s), 0);
    tdir_free(&d);
  }
}

/* a journal record that the CRC passes: ops are built by hand */
typedef struct { uint8_t b[2048]; size_t n; uint32_t nops; } fj_t;
static void fj_op(fj_t *j, uint16_t type, const void *pay, size_t pl) {
  size_t padded = (pl + 7) & ~(size_t)7;
  memset(j->b + j->n, 0, 8 + padded);
  memcpy(j->b + j->n, &type, 2);
  uint32_t l = (uint32_t)padded;
  memcpy(j->b + j->n + 4, &l, 4);
  memcpy(j->b + j->n + 8, pay, pl);
  j->n += 8 + padded;
  j->nops++;
}
static void fj_v(fj_t *j, uint32_t fid, uint64_t val) {
  uint8_t p[24];
  memset(p, 0, sizeof(p));
  uint32_t n = 1;
  memcpy(p, &n, 4);
  memcpy(p + 8, &fid, 4);
  memcpy(p + 16, &val, 8);
  fj_op(j, 5, p, sizeof(p));
}
/* append the record (24 byte header + ops) to the journal file `path` as the record with sequence number lsn */
static void fj_append(const char *path, fj_t *j, uint64_t lsn) {
  uint8_t *rec = malloc(24 + j->n);
  if (!rec) { CHECK(0); return; }
  uint32_t magic = 0x4a52454bu, len = (uint32_t)(24 + j->n), crc = 0, nops = j->nops;
  memcpy(rec, &magic, 4);
  memcpy(rec + 4, &len, 4);
  memcpy(rec + 8, &crc, 4);
  memcpy(rec + 12, &nops, 4);
  memcpy(rec + 16, &lsn, 8);
  memcpy(rec + 24, j->b, j->n);
  crc = store_test_crc32c(0, rec, len);
  memcpy(rec + 8, &crc, 4);
  struct stat st;
  if (stat(path, &st) != 0) { CHECK(0); free(rec); return; }
  CHECK_EQ(write_at(path, st.st_size, rec, len), 0);
  free(rec);
}

/* M2: journal records that carry values which are used as indexes or sizes; the record is valid (CRC, sequence), its content is not.  The replay refuses the values,
 * asks for the rebuild, and the store goes on as it was. */
static void test_forged_journal(void) {
  printf("[forged journal records]\n");
  struct { const char *what; int kind; } cases[] = {
    { "current segment", 0 }, { "segment used", 1 }, { "generation switch with 2^62 slots", 2 }, { "generation switch to a file that is not there", 3 },
    { "a view id of 77", 4 }, { "a source of 99 and an identity of 200 bytes", 5 }, { "free list head, high-water mark, segment count", 6 } };
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    tdir_t d;
    tdir_new(&d, "forgej");
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    store_view_add(s, "default");
    for (uint32_t i = 0; i < 20; i++) put_i(s, 0, i, 1, NULL);
    store_stats_t st0;
    store_stats(s, &st0);
    CHECK_EQ(store_close(s), 0);
    char jp[700];
    uint32_t best = 0;
    best = jrn_newest_gen(d.path, -1);
    snprintf(jp, sizeof(jp), "%s/jrn.%u", d.path, best);
    fj_t j;
    memset(&j, 0, sizeof(j));
    switch (cases[c].kind) {
    case 0: fj_v(&j, VI_CUR_SEG, 99999); break;
    case 1: fj_v(&j, VI_SEG1_USED, 1ull << 60); break;
    case 2: { uint8_t p[16]; uint32_t w = 0, g = 7; uint64_t ns = 1ull << 62; memcpy(p, &w, 4); memcpy(p + 4, &g, 4); memcpy(p + 8, &ns, 8); fj_op(&j, 8, p, 16); break; }
    case 3: { uint8_t p[16]; uint32_t w = 1, g = 9; uint64_t ns = 4096; memcpy(p, &w, 4); memcpy(p + 4, &g, 4); memcpy(p + 8, &ns, 8); fj_op(&j, 8, p, 16); break; }
    case 4: { uint8_t p[8 + 64]; memset(p, 0, sizeof(p)); uint32_t id = 77; memcpy(p, &id, 4); memcpy(p + 8, "evil", 4); fj_op(&j, 6, p, sizeof(p)); break; }
    case 5: { uint8_t p[24 + 64]; memset(p, 0xaa, sizeof(p)); uint32_t src = 99, valid = 1, il = 200; uint64_t cur = 5; memcpy(p, &src, 4); memcpy(p + 4, &valid, 4); memcpy(p + 8, &cur, 8); memcpy(p + 16, &il, 4); fj_op(&j, 7, p, sizeof(p)); break; }
    case 6: fj_v(&j, VI_FREE_HEAD, 0x7ffffff0ull); fj_v(&j, VI_HWM, 1ull << 40); fj_v(&j, VI_NSEGS, 4000); break;
    }
    fj_append(jp, &j, st0.lsn + 1);
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      CHECK_EQ(st.recovery.records_replayed, 1);
      CHECK(st.recovery.rebuilt);                                        /* (the values were refused: the open asked for the rebuild) */
      CHECK_EQ(st.zones_stored, 20);
      CHECK(st.seg_count <= 4);
      CHECK_EQ(st.nviews, 1);
      CHECK(verify_i(s, 0, 19, 1));
      check_consistent(s, cases[c].what);
      CHECK_EQ(put_i(s, 0, 200, 1, NULL), 0);
      CHECK(verify_i(s, 0, 200, 1));
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* L5: the head of the free list names a zone that is alive (a forged counter array, CRC right): it is not taken for a free cell, the list is dropped */
static void test_free_list_head(void) {
  printf("[a free list head that is not a free cell]\n");
  tdir_t d;
  tdir_new(&d, "freehead");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 30; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  uint32_t live = find_i(s, 0, 5);
  CHECK(live != STORE_NONE);
  CHECK_EQ(store_close(s), 0);
  char pa[700], pb[700];
  fpath(&d, "super.a", pa, sizeof(pa));
  fpath(&d, "super.b", pb, sizeof(pb));
  for (int k = 0; k < 2; k++) {
    sb_forge_u64(k ? pb : pa, SBO_V + 8 * VI_FREE_HEAD, live);
    sb_forge_u64(k ? pb : pa, SBO_V + 8 * VI_FREE_COUNT, 3);
  }
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    uint32_t z = STORE_NONE;
    CHECK_EQ(put_i(s, 0, 100, 1, &z), 0);
    CHECK(z != live);                                                    /* (it was taken for a free cell and overwritten before) */
    CHECK(verify_i(s, 0, 5, 1));
    CHECK(verify_i(s, 0, 100, 1));
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.zones_free, 0);
    CHECK_EQ(st.zones_stored, 31);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* L1: a reader that finds a zone sees its image, also in the moment before the counters of the record are applied (a new segment, the used bytes of the segment) */
static store_t *g_vis_store;
static uint32_t g_vis_i;
static int g_vis_calls, g_vis_bad;
static void vis_hook(store_t *s) {
  if (s != g_vis_store || g_vis_i == UINT32_MAX) return;
  char nm[160];
  name_of(g_vis_i, nm, sizeof(nm));
  g_vis_calls++;
  store_read_lock();
  uint32_t z = store_find(s, 0, nm, strlen(nm));
  store_img_t im;
  store_zone_t zi;
  if (z == STORE_NONE || store_zone_get(s, z, &zi) != 0 || store_image_read(s, z, &im) != 0) {
    g_vis_bad++;
  } else {
    uint64_t v;
    if (!img_ok(im.data, im.len, g_vis_i, &v)) g_vis_bad++;
    store_img_release(s, &im);
  }
  store_read_unlock();
}
static void test_visibility(void) {
  printf("[a new record is readable before its counters are applied]\n");
  for (int mode = STORE_MODE_MAP; mode <= STORE_MODE_COPY; mode++) {
    tdir_t d;
    tdir_new(&d, "vis");
    store_opts_t o;
    small_opts(&o);
    o.mode = mode;
    o.seg_size = 65536;                                                  /* (a new segment every ~90 records) */
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    store_view_add(s, "default");
    g_vis_store = s;
    g_vis_calls = g_vis_bad = 0;
    store_test_before_counters = vis_hook;
    for (uint32_t i = 0; i < 400; i++) {
      g_vis_i = i;
      CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
      g_vis_i = UINT32_MAX;
    }
    store_test_before_counters = NULL;
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.seg_count >= 4);
    CHECK_EQ(g_vis_calls, 400);
    CHECK_EQ(g_vis_bad, 0);
    CHECK_EQ(store_close(s), 0);
    tdir_free(&d);
  }
}

/* 0.7 S3 (WP6): a query worker never sleeps for the store.  A cell whose sequence counter is odd (a writer in the middle of it, or one that a crash left so) is waited for by a thread that
 * may sleep (yield, sleep, give up after 500 ms) and by a thread that may not (store_reader_nosleep(): a bounded spin, then the lookup finds nothing and says "busy"). */
static void test_reader_nosleep(void) {
  printf("[a reader that must not sleep gives up on a cell that is being written]\n");
  tdir_t d;
  tdir_new(&d, "nosleep");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  char nm[160];
  name_of(4, nm, sizeof(nm));
  uint32_t z = find_i(s, 0, 4);
  CHECK(z != STORE_NONE);
  /* the candidates of the index: the zone id, not verified */
  uint32_t cand[4];
  unsigned nc = store_find_cand(s, 0, nm, strlen(nm), cand, 4);
  CHECK(nc >= 1 && cand[0] == z);
  CHECK(store_zid_is(s, z, 0, nm, strlen(nm)));
  CHECK(!store_zid_is(s, z, 1, nm, strlen(nm)));                        /* (another view) */
  /* the sequence counter of the zc cell (bytes 60..63) is made odd */
  const uint64_t w7 = store_test_peek(s, 1, (uint64_t)z * 64 + 56) & 0xffffffffull;
  store_test_poke(s, 1, (uint64_t)z * 64 + 56, w7 | (1ull << 32));
  store_reader_nosleep(true);
  (void)store_reader_busy_take();
  store_zone_t zz;
  long us = LONG_MAX;
  for (int again = 0; again < 5; again++) {                             /* (the shortest of them: a host that stops in one says nothing about the lookups) */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    store_read_lock();
    uint32_t r = store_find(s, 0, nm, strlen(nm));
    int gr = store_zone_get(s, z, &zz);
    bool is = store_zid_is(s, z, 0, nm, strlen(nm));
    store_read_unlock();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    const long one = (long)((t1.tv_sec - t0.tv_sec) * 1000000L + (t1.tv_nsec - t0.tv_nsec) / 1000L);
    if (one < us) us = one;
    CHECK_EQ(r, STORE_NONE);
    CHECK(gr == -EBADMSG && !is);
    CHECK(store_reader_busy_take());                                    /* (the lookup says it gave up) */
    CHECK(!store_reader_busy_take());                                   /* (and the flag is taken) */
  }
  CHECK(us < 100000);                                                   /* (three looks: a spin each, not the 500 ms of a thread that may wait) */
  printf("  three lookups of the cell that is being written: %ld us at the least\n", us);
  /* the writer is done: the same calls see the zone */
  store_test_poke(s, 1, (uint64_t)z * 64 + 56, w7);
  store_read_lock();
  CHECK_EQ(store_find(s, 0, nm, strlen(nm)), z);
  CHECK_EQ(store_zone_get(s, z, &zz), 0);
  store_read_unlock();
  CHECK(!store_reader_busy_take());
  store_reader_nosleep(false);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* 0.7: the no-fault mode of a query worker (store_reader_nofault()): a page of the tables that is not resident ends the lookup with store_reader_cold(), nothing of it is read; resident pages
 * are read as before and remembered (the per-thread cache); mincore(2) works in capability mode (the Backend's sandbox) */
static void test_reader_nofault(void) {
  printf("[a worker's lookup never waits for a page of the tables that is not resident]\n");
  tdir_t d;
  tdir_new(&d, "nofault");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  char nm[160];
  name_of(4, nm, sizeof(nm));
  const uint32_t z = find_i(s, 0, 4);
  CHECK(z != STORE_NONE);
  uint32_t cand[4];
  store_zone_t zz;
  /* the mode is off: as before, nothing is said */
  CHECK(!store_reader_nofault(false));
  CHECK(store_find_cand(s, 0, nm, strlen(nm), cand, 4) >= 1 && cand[0] == z);
  CHECK(!store_reader_cold());
  /* on (flake 103): the worker never calls mincore(): it reads one bit of the generation's residency bitmap.  A clear bit is "cold" (the hand-off, nothing of the slot read); a store thread's
   * walk in its record mode sets it, and the same lookup reads the slot then; the residency thread's sweep sets the bits of what is resident without anybody asking */
  uint64_t m0, c0, n0, m1, c1, n1;
  store_residency_counts_t r0, r1;
  CHECK(store_reader_nofault_init());
  atomic_store(&store_test_res_hold, true);
  usleep(150000);                                                        /* (the thread finishes a slice it may be in) */
  store_nofault_counts(&m0, &c0, &n0);
  store_residency_counts(&r0);
  CHECK(r0.ix_seeded > 0 || r0.ix_swept > 0 || r0.ix_recorded > 0);       /* (the open seeded the bitmap, or the sweep or a walk set bits) */
  (void)store_reader_nofault(true);
  store_read_lock();
  const unsigned got = store_find_cand(s, 0, nm, strlen(nm), cand, 4);
  store_read_unlock();
  if (store_reader_cold()) CHECK_EQ(got, 0u);                            /* (cold: nothing of it was read, the caller hands the name off) */
  else CHECK(got >= 1 && cand[0] == z);                                  /* (warm: the seed found the page resident) */
  store_nofault_counts(&m1, &c1, &n1);
  CHECK_EQ(m1, m0);                                                      /* (no mincore on the worker's path) */
  CHECK(c1 + n1 > c0 + n0);
  /* a store thread's read in its record mode sets the bit of what it read: the worker's lookup reads it then, still without a system call */
  (void)store_reader_nofault(false);
  CHECK(!store_reader_record(true));
  store_read_lock();
  CHECK(store_find_cand(s, 0, nm, strlen(nm), cand, 4) >= 1 && cand[0] == z);
  store_read_unlock();
  CHECK(store_reader_record(false));
  store_residency_counts(&r1);
  CHECK(r1.ix_recorded >= r0.ix_recorded);                               /* (0 when the bit was set already) */
  store_nofault_counts(&m0, &c0, &n0);
  (void)store_reader_nofault(true);
  store_read_lock();
  CHECK(store_find_cand(s, 0, nm, strlen(nm), cand, 4) >= 1 && cand[0] == z);
  CHECK(store_zid_is(s, z, 0, nm, strlen(nm)));
  CHECK_EQ(store_zone_get(s, z, &zz), 0);
  store_read_unlock();
  CHECK(!store_reader_cold());
  store_nofault_counts(&m1, &c1, &n1);
  CHECK(c1 > c0);
  CHECK_EQ(m1, m0);
  /* the image table's ring is bounded: asks beyond it are dropped and counted, nothing waits */
  store_residency_counts(&r0);
  for (uintptr_t k = 0; k < 5000; k++) store_test_residency_ask((uintptr_t)1 << 30 | k);
  store_residency_counts(&r1);
  CHECK(r1.dropped > r0.dropped);
  CHECK(store_residency_drain() > 0);
  /* the sweep: the residency thread looks at every page of the index (a budget of pages a second, a pass at most once a second) and sets the bits of the resident ones; a zone written
   * while it was held is found by a worker's first lookup once a pass has gone by, with no walk */
  CHECK_EQ(put_i(s, 0, 11, 1, NULL), 0);
  name_of(11, nm, sizeof(nm));
  const uint32_t z11 = find_i(s, 0, 11);
  store_residency_counts(&r0);
  atomic_store(&store_test_res_hold, false);
  bool swept = false;
  for (int k = 0; k < 400 && !swept; k++) {
    usleep(10000);
    store_residency_counts(&r1);
    swept = k >= 120 && r1.ix_swept > r0.ix_swept;                        /* (1.2 s: a pass that started after the write) */
  }
  CHECK(swept);
  store_nofault_counts(&m0, &c0, &n0);
  (void)store_reader_nofault(true);
  store_read_lock();
  CHECK(store_find_cand(s, 0, nm, strlen(nm), cand, 4) >= 1 && cand[0] == z11);
  store_read_unlock();
  CHECK(!store_reader_cold());
  name_of(4, nm, sizeof(nm));
  store_nofault_counts(&m0, &c0, &n0);
  /* every page taken for not resident: the name index gives up at once and says so (the caller, dns_db_store.c dir_find(), answers zref.cold, not "no such zone");
   * the zone cells are not looked at (0.7 gate: the lookup reads them a few microseconds after the index; checking them cost the warm queries more than their rare fault) */
  atomic_store(&store_test_cold_pct, 100u);
  (void)store_reader_nofault(true);
  store_read_lock();
  CHECK_EQ(store_find_cand(s, 0, nm, strlen(nm), cand, 4), 0u);
  store_read_unlock();
  CHECK(store_reader_cold());
  (void)store_reader_nofault(true);                                     /* (setting the mode clears the flag) */
  CHECK(!store_reader_cold());
  store_read_lock();
  CHECK(store_zid_is(s, z, 0, nm, strlen(nm)));
  store_read_unlock();
  CHECK(!store_reader_cold());
  (void)store_reader_nofault(true);
  store_read_lock();
  CHECK_EQ(store_zone_get(s, z, &zz), 0);
  store_read_unlock();
  CHECK(!store_reader_cold());
  store_nofault_counts(&m1, &c1, &n1);
  CHECK(n1 >= n0 + 1);
  /* the mode off again: the same calls read the pages (the faults a thread that may wait takes), the flag is clear */
  (void)store_reader_nofault(false);
  CHECK(!store_reader_cold());
  store_read_lock();
  CHECK(store_find_cand(s, 0, nm, strlen(nm), cand, 4) >= 1 && cand[0] == z);
  CHECK(store_zid_is(s, z, 0, nm, strlen(nm)));
  CHECK_EQ(store_zone_get(s, z, &zz), 0);
  store_read_unlock();
  CHECK(!store_reader_cold());
  atomic_store(&store_test_cold_pct, 0u);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
#if defined(__FreeBSD__)
  /* mincore(2) in capability mode (the Backend runs in it): allowed, and it tells resident from not resident (a page of an anonymous mapping that was touched, one that was not) */
  {
    const size_t pg = (size_t)getpagesize();
    char *m = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    CHECK(m != MAP_FAILED);
    if (m != MAP_FAILED) {
      m[0] = 1;                                                         /* (the first page is touched, the second is not) */
      pid_t p = fork();
      if (p == 0) {
        char v[2] = { 0, 0 };
        if (cap_enter() != 0) _exit(2);
        if (mincore(m, 2 * pg, v) != 0) _exit(3);
        _exit((v[0] & 1) && !(v[1] & 1) ? 0 : 4);
      }
      int st = -1;
      CHECK(p > 0 && waitpid(p, &st, 0) == p);
      CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
      if (!(WIFEXITED(st) && WEXITSTATUS(st) == 0)) printf("  mincore in capability mode: child status %d (2: cap_enter, 3: mincore failed, 4: wrong residency)\n", st);
      munmap(m, 2 * pg);
    }
  }
#endif
}

/* the stop of the server (store_stop_commits()): a commit is refused and says so, also one that is on its way (after the fsync() it is in); the clean checkpoint makes everything durable all the same */
static _Atomic(store_t *) g_stopc;
static void stopc_hook(int step) {
  if (step == 1 && atomic_load(&g_stopc)) store_stop_commits(atomic_load(&g_stopc));      /* (the journal has been switched, nothing is synced yet) */
}
static _Atomic uint32_t g_so_seen, g_so_before;                          /* bits: what was synced; what was synced before the kept journal */
static void sync_order_hook(int what) {
  if (what == 3) atomic_store(&g_so_before, atomic_load(&g_so_seen));
  atomic_fetch_or(&g_so_seen, 1u << what);
}
static void test_stop_commits(void) {
  printf("[a stop: no commit is waited for but the last checkpoint]\n");
  tdir_t d;
  tdir_new(&d, "stopc");
  store_opts_t o;
  small_opts(&o);
  o.sync_policy = STORE_SYNC_BATCH;
  for (int k = 0; k < 3; k++) {                                          /* 1, 2: the stop comes while a commit runs; 2: a checkpoint that is not the clean one comes first */
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) break;
    store_view_add(s, "default");
    CHECK_EQ(put_i(s, 0, (uint32_t)(10 * k), 1, NULL), 0);
    CHECK_EQ(store_commit(s), 0);
    CHECK_EQ(put_i(s, 0, (uint32_t)(10 * k + 1), 1, NULL), 0);
    store_stats_t s0, s1;
    store_stats(s, &s0);
    if (k) {
      atomic_store(&g_stopc, s);
      atomic_store(&store_test_commit_hook, stopc_hook);
    } else {
      store_stop_commits(s);
    }
    int r = store_commit(s);
    for (int i = 0; i < 100 && k && r == 0; i++) {                       /* (the periodic commit was quicker, or the journal was not switched: again) */
      CHECK_EQ(put_i(s, 0, (uint32_t)(10 * k + 1), 1, NULL), 0);
      r = store_commit(s);
    }
    CHECK_EQ(r, -ECANCELED);
    atomic_store(&store_test_commit_hook, NULL);
    atomic_store(&g_stopc, NULL);
    CHECK_EQ(put_i(s, 0, (uint32_t)(10 * k + 2), 1, NULL), 0);           /* (writes go on) */
    CHECK_EQ(store_commit(s), -ECANCELED);
    store_stats(s, &s1);
    CHECK_EQ(s1.write_errors, s0.write_errors);                          /* (no error of the disk) */
    atomic_store(&g_so_seen, 0);
    atomic_store(&g_so_before, 0);
    atomic_store(&store_test_sync_hook, sync_order_hook);
    if (k == 2) CHECK_EQ(store_checkpoint(s), 0);
    CHECK_EQ(store_checkpoint_clean(s), 0);
    atomic_store(&store_test_sync_hook, NULL);
    if (k) {                                                             /* (the journal of the commit that was left is synced after the images its records point at: a power cut between the two loses nothing) */
      CHECK(atomic_load(&g_so_seen) & (1u << 3));
      CHECK_EQ(atomic_load(&g_so_before), (1u << 1) | (1u << 2));
    }
    CHECK_EQ(store_close(s), 0);
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) break;
    store_stats(s, &s1);
    CHECK(s1.recovery.was_clean);
    for (uint32_t i = 0; i < 3; i++) CHECK(verify_i(s, 0, (uint32_t)(10 * k) + i, 1));
    CHECK_EQ(put_i(s, 0, (uint32_t)(10 * k + 3), 1, NULL), 0);
    CHECK_EQ(store_commit(s), 0);                                        /* (the next start commits as ever) */
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}
/* the grace period of every delete so far is over: this process has other readers than the test, for a moment each (the residency thread looks at the pages of the store in read sections).  Bounded */
static void grace_over(void) { CHECK(rcu_writer_try_wait(rcu_writer_advance_epoch(), 60000)); }

/* L6: a zone id that a delete frees is not reused while a reader that could have found the zone is still in its read section */
static void test_reuse_after_grace(void) {
  printf("[a zone id is reused after the grace period]\n");
  tdir_t d;
  tdir_new(&d, "reuse");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  uint32_t a = find_i(s, 0, 4);
  /* no reader: the next zone takes the cell at once */
  CHECK_EQ(store_delete(s, a), 0);
  grace_over();
  uint32_t z0 = STORE_NONE;
  CHECK_EQ(put_i(s, 0, 20, 1, &z0), 0);
  CHECK_EQ(z0, a);
  /* a reader in its section: the cell stays out of reach until it is done */
  store_read_lock();
  CHECK_EQ(store_delete(s, z0), 0);
  uint32_t z1 = STORE_NONE, z2 = STORE_NONE;
  CHECK_EQ(put_i(s, 0, 21, 1, &z1), 0);
  CHECK(z1 != z0);
  CHECK_EQ(put_i(s, 0, 22, 1, &z2), 0);
  CHECK(z2 != z0 && z2 != z1);
  store_read_unlock();
  grace_over();
  uint32_t z3 = STORE_NONE;
  CHECK_EQ(put_i(s, 0, 23, 1, &z3), 0);
  CHECK_EQ(z3, z0);                                                      /* the reader is gone: the cell is free to use */
  check_consistent(s, "reuse");
  CHECK(verify_i(s, 0, 21, 1) && verify_i(s, 0, 22, 1) && verify_i(s, 0, 23, 1));
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* L4: the sync after the journal record of a generation switch fails: the journal names the new generation, so the live index is the new one too (and a replay of
 * what was left gives the same store) */
/* 0.7 fix A: a growth no longer syncs inside the writer's call; the checkpoint that follows it does, without the mutex.  When that sync fails the growth stays (its record is in the
 * journal and the memory follows it), the error is counted, the journal before the switch is kept open and synced by the next checkpoint, and nothing is lost: the next open (no close)
 * names the same generation and every zone.  Without a flusher thread the writer makes the due checkpoint after its call: deterministic here. */
static void test_growth_sync_fails(void) {
  printf("[an index growth whose checkpoint sync fails]\n");
  tdir_t d;
  tdir_new(&d, "growfail");
  store_opts_t o;
  small_opts(&o);
  o.sync_policy = STORE_SYNC_NONE;
  o.checkpoint_interval_ms = UINT32_MAX;
  int pfd[2];
  CHECK_EQ(pipe(pfd), 0);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    atomic_store(&store_test_no_flusher, true);
    store_t *c = NULL;
    if (store_open(d.fd, &o, &c) != 0) _exit(2);
    store_view_add(c, "default");
    int rc = 0;
    uint32_t n = 0;
    for (uint32_t i = 0; i < 5000; i++) {
      store_test_fail_commit = 1;                                        /* (every checkpoint after a growth fails its sync: the superblocks stay, the journal chain grows) */
      rc = put_i(c, 0, i, 1, NULL);
      store_test_fail_commit = 0;
      if (rc != 0) break;
      n++;
    }
    /* a growth of the index that a put started is built on a thread of its own (no flusher does not stop that) and may put its generation in after the last put: wait for it, or the
     * generation read here is older than the one its journal record names (store_reserve() waits for a build that runs, and with 0 zones does nothing else) */
    if (store_reserve(c, 0) != 0) _exit(4);
    store_stats_t st;
    store_stats(c, &st);
    uint64_t out[6] = { (uint64_t)(int64_t)rc, st.ix_gen, st.zones_stored, n, st.write_errors, st.growths };
    if (write(pfd[1], out, sizeof(out)) != (ssize_t)sizeof(out)) _exit(3);
    _exit(0);                                                            /* no close: what the journal holds is what the next open has */
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  uint64_t got[6] = { 0, 0, 0, 0, 0, 0 };
  close(pfd[1]);                                                       /* (the child's end: a child that died early gives EOF here, not a hang) */
  CHECK(read(pfd[0], got, sizeof(got)) == (ssize_t)sizeof(got));
  close(pfd[0]);
  printf("  %" PRIu64 " puts, %" PRIu64 " growths, %" PRIu64 " failed syncs, index generation %" PRIu64 "\n", got[3], got[5], got[4], got[1]);
  CHECK_EQ((int64_t)got[0], 0);                                          /* (no put was refused: the sync is not the writer's) */
  CHECK_EQ(got[3], 5000);
  CHECK(got[1] >= 2);                                                    /* (... and the live index is a new generation) */
  CHECK(got[4] > 0);                                                     /* (the failures were counted) */
  o.create = false;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.recovery.gen_replays > 0 && st.recovery.rebuilt);          /* (no checkpoint wrote the new generations: the open rebuilt the derived tables from zt) */
    CHECK(st.ix_gen > got[1]);
    CHECK_EQ(st.zones_stored, got[2]);
    check_consistent(s, "growth sync");
    for (uint32_t i = 0; i < got[3]; i += 97) CHECK(verify_i(s, 0, i, 1));
    CHECK_EQ(put_i(s, 0, 9000, 1, NULL), 0);
    CHECK_EQ(store_close(s), 0);
  }
  /* with the flusher: its commit fails in the background (counted, tried again after a pause), the writer's call does not see it; the next commit makes everything durable */
  o.sync_policy = STORE_SYNC_BATCH;
  o.sync_interval_ms = 20;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    const uint64_t e0 = st.write_errors;
    store_test_fail_commit = 1;
    CHECK_EQ(put_i(s, 0, 9001, 1, NULL), 0);
    for (int w = 0; w < 3000; w++) { store_stats(s, &st); if (st.write_errors > e0) break; usleep(1000); }
    CHECK(st.write_errors > e0);                                         /* (the flusher's commit failed) */
    CHECK(st.committed_lsn < st.lsn);
    CHECK_EQ(store_commit(s), 0);
    store_stats(s, &st);
    CHECK_EQ(st.committed_lsn, st.lsn);
    CHECK(verify_i(s, 0, 9001, 1));
    CHECK_EQ(store_close(s), 0);
  }
  store_test_fail_commit = 0;
  tdir_free(&d);
}

/* New zones (from *next, below limit) until a build of the next index begins (3/8 of the slots in use), then a wait for at_hook() (the build is at
 * the hook of its step 1) with no more zones.  The writers used to go on putting meanwhile, and the old index reached one half while the build was
 * still being made on a loaded runner (its files, the pass over zt: no CPU for it): the growth was then made inside the mutex and the build dropped,
 * which is not what these tests look at (CI flake row 11, test_store regrow got[6]).  0: at the hook; 1: no build, or it did not get there in 20 s;
 * -1: a put failed. */
static int fill_to_build(store_t *s, uint32_t *next, uint32_t limit, bool (*at_hook)(void)) {
  store_stats_t st;
  for (;;) {
    if (at_hook()) return 0;
    if (*next >= limit) return 1;
    store_stats(s, &st);
    if (st.ix_used * 8 > st.ix_slots * 3) {
      for (int w = 0; w < 20000; w++) {
        if (at_hook()) return 0;
        usleep(1000);
      }
      return 1;
    }
    if (put_i(s, 0, (*next)++, 1, NULL) != 0) return -1;
  }
}

/* A clean checkpoint made while a growth is built outside the mutex (the stop of a server) drops that build (0.7: its writes competed with the checkpoint's at the stop, and its record
 * after the checkpoint cleared the clean flag): the flag stays set.  A straggler that writes after it clears the flag, as any writer, and the growth that is due begins again and is
 * put in (the open after a reboot then rebuilds, as after every unclean stop). */
static store_t *g_cg_store;
static _Atomic int g_cg_done, g_cg_want, g_cg_idle;
static void cg_hook(int step) {
  if (step == 1 && atomic_load(&g_cg_done) == 0) {
    atomic_store(&g_cg_want, 1);                                         /* (the writer stops first: no put may clear the flag before the growth's record) */
    for (int w = 0; w < 5000 && !atomic_load(&g_cg_idle); w++) usleep(1000);
    atomic_store(&g_cg_done, store_checkpoint_clean(g_cg_store) == 0 ? 1 : -1);
  }
}
static bool cg_wants(void) { return atomic_load(&g_cg_want) != 0; }
static void test_clean_then_growth(void) {
  printf("[a growth built outside the mutex after a clean checkpoint]\n");
  tdir_t d;
  tdir_new(&d, "cleangrow");
  store_opts_t o;
  small_opts(&o);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *s = NULL;
    if (store_open(d.fd, &o, &s) != 0) _exit(2);
    store_view_add(s, "default");
    g_cg_store = s;
    atomic_store(&store_test_regrow_hook, cg_hook);
    uint32_t i = 0;
    if (fill_to_build(s, &i, 20000, cg_wants) < 0) _exit(3);           /* (until a build begins and its hook asks for the clean checkpoint) */
    atomic_store(&g_cg_idle, 1);
    for (int w = 0; w < 10000 && atomic_load(&g_cg_done) == 0; w++) usleep(1000);
    if (atomic_load(&g_cg_done) != 1) _exit(4);
    atomic_store(&store_test_regrow_hook, NULL);
    store_stats_t st;
    store_stats(s, &st);
    for (int w = 0; w < 5000 && st.index_build_active; w++) { usleep(1000); store_stats(s, &st); }
    if (st.index_build_active || st.growths_background != 0) _exit(5);  /* (the build that ran at the clean checkpoint was dropped, not put in) */
    if (!st.clean_flag) _exit(6);                                        /* (and nothing changed the store after the checkpoint) */
    const uint64_t g0 = st.growths;
    for (uint32_t k = 0; k < 20000 && st.growths == g0; k++) {          /* (a straggler: its put clears the flag; the growth that is due begins again and is put in) */
      if (put_i(s, 0, i++, 1, NULL) != 0) _exit(3);
      if ((k & 63) == 0) store_stats(s, &st);
    }
    for (int w = 0; w < 5000 && st.growths == g0; w++) { usleep(1000); store_stats(s, &st); }
    if (st.growths == g0) _exit(7);
    if (st.clean_flag) _exit(8);
    _exit(i > 255 ? 0 : 9);                                              /* no close */
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  if (WIFEXITED(stt) && WEXITSTATUS(stt) != 0) printf("  child exit %d\n", WEXITSTATUS(stt));
  if (WIFSIGNALED(stt)) printf("  child killed by signal %d\n", WTERMSIG(stt));
  o.create = false;
  o.boot_id = 77;                                                        /* (the host was rebooted) */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.was_clean);
    CHECK(st.recovery.rebuilt);
    check_consistent(s, "clean then growth");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7 fix A: no writer waits for the disk inside the writer mutex.  A checkpoint whose flush of the tables is held (in the hook) and a growth of the index whose build is held
 * before it takes the mutex: puts, groups, deletes, stamp changes and store_commit() all end while it is held (the hook lets go only when they have; no bound in time on a call, which
 * a loaded VM does not keep); afterwards the checkpoint names its position, the new index holds every change made during the build, and a reopen (after kill -9) has all of it. */
static _Atomic int g_slow_step;          /* the hook of that step holds (ckpt 1..4, growth 11..12) */
static _Atomic bool g_in_slow, g_slow_release, g_slow_gave_up;
static void slow_at(int step) {
  if (step != atomic_load(&g_slow_step)) return;
  atomic_store(&g_in_slow, true);
  for (int w = 0; w < 60000 && !atomic_load(&g_slow_release); w++) usleep(1000);
  if (!atomic_load(&g_slow_release)) atomic_store(&g_slow_gave_up, true);   /* (the writer did not come back: one of its calls waits for this step) */
  atomic_store(&g_in_slow, false);
  atomic_store(&g_slow_step, 0);
}
static void slow_ckpt(int step) { slow_at(step); }
static void slow_regrow(int step) { slow_at(10 + step); }
static bool in_slow(void) { return atomic_load(&g_in_slow); }
static void *ckpt_call(void *arg) {
  (void)store_checkpoint(arg);
  return NULL;
}
static int put_src(store_t *s, uint32_t i, uint64_t ver, int64_t src) {      /* zone i with another source id (a renamed domain id) */
  char nm[160];
  name_of(i, nm, sizeof(nm));
  size_t n = img_len(i, ver);
  uint8_t *img = malloc(n);
  img_fill(img, n, i, ver);
  store_meta_t m = meta_of(i, ver);
  m.source_id = src;
  int r = store_put(s, 0, nm, strlen(nm), &m, img, n, NULL);
  free(img);
  return r;
}
static void test_no_wait_in_lock(int mode) {
  printf("[no wait for the disk inside the writer mutex: a slow checkpoint flush, a slow growth build (%s)]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "nowait");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  int pfd[2];
  CHECK_EQ(pipe(pfd), 0);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *s = NULL;
    if (store_open(d.fd, &o, &s) != 0) _exit(2);
    store_view_add(s, "default");
    for (uint32_t i = 0; i < 300; i++) if (put_i(s, 0, i, 1, NULL) != 0) _exit(3);
    uint64_t out[10] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    /* 1. a checkpoint that is held in its flush (step 2) */
    atomic_store(&store_test_ckpt_hook, slow_ckpt);
    atomic_store(&g_slow_step, 2);
    pthread_t th;
    if (pthread_create(&th, NULL, ckpt_call, s) != 0) _exit(4);
    for (int w = 0; w < 2000 && !atomic_load(&g_in_slow); w++) usleep(1000);
    if (!atomic_load(&g_in_slow)) _exit(5);
    store_stats_t st;
    store_stats(s, &st);
    const uint64_t ck_before = st.checkpoints;
    /* in_hold: calls that ended while the flush was still held, read right after each call.  The loop stops at the first call that ends after the hook gave up */
    uint64_t worst = 0, ops = 0, in_hold = 0;
    for (uint32_t i = 0; i < 300 && atomic_load(&g_in_slow); i++) {
      uint64_t t0 = now_us();
      if (put_i(s, 0, i, 2, NULL) != 0) _exit(6);
      if (i % 50 == 49 && store_commit(s) != 0) _exit(7);              /* (the baton is free while the tables are flushed) */
      uint64_t dt = now_us() - t0;
      if (dt > worst) worst = dt;
      ops++;
      if (atomic_load(&g_in_slow)) in_hold++;
    }
    atomic_store(&g_slow_release, true);
    pthread_join(th, NULL);
    out[8] = atomic_load(&g_slow_gave_up);
    store_stats(s, &st);
    out[0] = worst;
    out[1] = in_hold;
    out[2] = ops - in_hold;
    out[3] = st.checkpoints > ck_before && st.ckpt_lsn < st.lsn;          /* (the checkpoint ended at its position: the puts made during its flush come after it) */
    atomic_store(&store_test_ckpt_hook, NULL);
    /* 2. a growth whose build waits (step 1) before it takes the mutex: new zones until the build begins, then changes of every kind during the wait */
    atomic_store(&g_slow_release, false);
    atomic_store(&g_slow_gave_up, false);
    atomic_store(&store_test_regrow_hook, slow_regrow);
    atomic_store(&g_slow_step, 11);
    store_stats(s, &st);
    const uint64_t bg0 = st.growths_background, g0 = st.growths;
    uint32_t next = 300;
    const int fr = fill_to_build(s, &next, 90000, in_slow);
    if (fr < 0) _exit(8);
    if (fr > 0) {
      store_stats(s, &st);
      printf("  regrow: no build at its hook: growths %" PRIu64 " (before %" PRIu64 "), background %" PRIu64 ", ix_used %" PRIu64 " of %" PRIu64 " slots, %u zones\n", (uint64_t)st.growths, g0,
             (uint64_t)st.growths_background, (uint64_t)st.ix_used, (uint64_t)st.ix_slots, next);
      fflush(stdout);
      _exit(9);
    }
    store_stats(s, &st);
    const uint64_t room = (st.ix_slots / 2 - st.ix_used) / 3;          /* (stay below one half of the old index: no growth inside the mutex) */
    worst = 0;
    ops = 0;
    for (uint64_t k = 0; k < room && atomic_load(&g_in_slow); k++) {
      uint64_t t0 = now_us();
      int r = 0;
      switch (k % 4) {
      case 0: r = put_i(s, 0, next++, 1, NULL); break;                                  /* a new zone */
      case 1: { char nm[160]; name_of((uint32_t)(k % 300), nm, sizeof(nm)); r = store_delete_name(s, 0, nm, strlen(nm)); if (r == -ENOENT) r = 0; break; }   /* a zone goes */
      case 2: r = put_src(s, 100000 + (uint32_t)k, 1, 0); break;                        /* a new zone without a source id */
      default: r = put_src(s, 100000 + (uint32_t)k - 1, 3, 900000 + (int64_t)k); break;  /* ... gets a source id */
      }
      if (r != 0) _exit(10);
      uint64_t dt = now_us() - t0;
      if (dt > worst) worst = dt;
      ops++;
    }
    atomic_store(&g_slow_release, true);
    for (int w = 0; w < 5000 && atomic_load(&g_slow_step) != 0; w++) usleep(1000);
    out[9] = atomic_load(&g_slow_gave_up);
    /* store_stats() reads growths (n_growths) before growths_background (n_growths_bg), and the build adds to them in that order under the mutex: a snapshot taken
     * while it publishes can hold the new background count with the old growth count (CI 14.4: growths 0, background 1).  Wait (5 s) for both, not for the second only */
    for (int w = 0; w < 5000; w++) {
      store_stats(s, &st);
      if (st.growths_background > bg0 && st.growths >= g0 + (st.growths_background - bg0)) break;
      usleep(1000);
    }
    out[4] = worst;
    out[5] = ops;
    out[6] = st.growths_background > bg0 && st.growths == g0 + (st.growths_background - bg0);
    if (!out[6]) {
      printf("  regrow: growths %" PRIu64 " (before %" PRIu64 "), background %" PRIu64 " (before %" PRIu64 "), ix_used %" PRIu64 " of %" PRIu64 " slots, %" PRIu64 " puts in the wait\n", (uint64_t)st.growths, g0, (uint64_t)st.growths_background, bg0, (uint64_t)st.ix_used, (uint64_t)st.ix_slots, ops);
      fflush(stdout);                                                    /* (the child ends with _exit(): a line left in the buffer of a redirected stdout was never printed) */
    }
    atomic_store(&store_test_regrow_hook, NULL);
    /* every zone is where the model says: by name and by source id */
    bool ok = true;
    for (uint64_t k = 0; k < room && ok; k++) {
      const uint32_t i = (uint32_t)(k % 300);
      if (k % 4 == 1) ok = find_i(s, 0, i) == STORE_NONE;
      if (ok && k % 4 == 3) {
        const uint32_t z = find_i(s, 0, 100000 + (uint32_t)k - 1);
        ok = z != STORE_NONE && store_find_source(s, (uint16_t)((100000 + k - 1) % 4), 900000 + (int64_t)k, 0) == z;
      }
      if (ok && k % 4 == 2) ok = find_i(s, 0, 100000 + (uint32_t)k) != STORE_NONE;
    }
    for (uint32_t i = 300; i < next && ok; i++) ok = find_i(s, 0, i) != STORE_NONE;
    store_check_report_t rep;
    out[7] = ok && store_check(s, &rep) == 0;
    if (!out[7] && store_check(s, &rep) != 0) printf("  store_check: %s\n", rep.first_error);
    out[7] |= (uint64_t)next << 8;
    if (write(pfd[1], out, sizeof(out)) != (ssize_t)sizeof(out)) _exit(11);
    _exit(0);                                                            /* no close: the journal has it all */
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  if (!WIFEXITED(stt) || WEXITSTATUS(stt) != 0) printf("  child exit %d\n", WIFEXITED(stt) ? WEXITSTATUS(stt) : -1);
  uint64_t got[10] = { 0 };
  close(pfd[1]);                                                       /* (the child's end: a child that died early gives EOF here, not a hang) */
  CHECK(read(pfd[0], got, sizeof(got)) == (ssize_t)sizeof(got));
  close(pfd[0]);
  printf("  checkpoint flush held: %" PRIu64 " writer calls meanwhile, the slowest %" PRIu64 " us; growth build held: %" PRIu64 " calls, the slowest %" PRIu64 " us\n", got[1], got[0], got[5], got[4]);
  CHECK(got[1] > 0 && got[5] > 0);
  CHECK_EQ(got[2], 0);                                                  /* (every call ended while the flush was held) */
  CHECK_EQ(got[8], 0);                                                  /* (none waited for the held flush, */
  CHECK_EQ(got[9], 0);                                                  /*  none for the held build) */
  CHECK(got[3] == 1);
  CHECK(got[6] == 1);                                                    /* (the build was put in: no growth inside the mutex) */
  CHECK((got[7] & 0xff) == 1);
  const uint32_t next = (uint32_t)(got[7] >> 8);
  o.create = false;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.rebuilt || st.recovery.gen_replays > 0);          /* (the growth was put in after the last checkpoint: its file holds nothing, the open rebuilt the derived tables) */
    check_consistent(s, "no wait, reopen");
    for (uint32_t i = 300; i < next; i += 7) CHECK(find_i(s, 0, i) != STORE_NONE);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7: the bound of the journal and a close during a fuzzy checkpoint.  A checkpoint whose flush is made slow (1 s in the hook, as a disk slower than the writes) while one writer puts
 * zones as fast as it can: the journal goes past journal_max_bytes (the checkpoint in progress cannot cut it) but never past 2 x journal_max_bytes plus one call; the call that reaches
 * the bound waits at its end, with the writer mutex released (the wait and the slow flush are seen from their hooks: no bound in time, which a loaded VM does not keep), until the
 * checkpoint is done; the next call cuts the journal; one WARNING.  Then a close
 * while a fuzzy checkpoint sleeps in its flush leaves that checkpoint (logged) instead of finishing it, and the reopen finds the clean state with every zone. */
static _Atomic int g_jb_step, g_jb_ms;
static _Atomic bool g_jb_in, g_jb_entered, g_jb_flush_locked;
static store_t *_Atomic g_jb_s;          /* the store whose slow flush is looked at (NULL: none) */
static _Atomic unsigned g_jb_waits;
/* store_journal_wait() is about to wait.  With the writer mutex held the checkpoint it waits for could not end, so the run ends here */
static void jb_wait_hook(store_t *s) {
  atomic_fetch_add(&g_jb_waits, 1);
  if (!store_test_writer_free(s)) {
    printf("  [FAIL] %s:%d: store_journal_wait() waits with the writer mutex held\n", __FILE__, __LINE__);
    fflush(stdout);
    _exit(1);
  }
}
static void jb_hook(int step) {
  if (step != atomic_load(&g_jb_step)) return;
  atomic_store(&g_jb_step, 0);
  atomic_store(&g_jb_in, true);
  atomic_store(&g_jb_entered, true);
  store_t *const s = atomic_load(&g_jb_s);
  if (s && !store_test_writer_free(s)) atomic_store(&g_jb_flush_locked, true);
  usleep((useconds_t)atomic_load(&g_jb_ms) * 1000u);
  atomic_store(&g_jb_in, false);
}
/* 0.7: a commit switches the journal file (the writers append to a file that no sync holds).  The files of the chain are deleted once neither superblock names them, also when there are
 * hundreds; a file a checkpoint left before it deleted the old ones is found by the next open and deleted; what was written is there after a reopen */
static unsigned jrn_count(const char *dir) {
  DIR *dp = opendir(dir);
  if (!dp) return 0;
  unsigned n = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) n += strncmp(de->d_name, "jrn.", 4) == 0;
  closedir(dp);
  return n;
}
static void pw_delete_hook(store_t *s) {                     /* (between the record written ahead and the mutex: the zone goes) */
  char nm[160];
  name_of(5, nm, sizeof(nm));
  (void)store_delete_name(s, 0, nm, strlen(nm));
}
/* ---- 0.7: the tables in private memory, written by the checkpoint ---- */
static _Atomic bool g_pt_stop;
static _Atomic uint32_t g_pt_k;
static void pt_hook(int step) {
  if (step == 5) usleep(200);                                            /* (between two runs of the write of the tables: the writer changes pages meanwhile) */
}
static void *pt_writer(void *arg) {
  store_t *s = arg;
  for (uint32_t k = 0; !atomic_load(&g_pt_stop); k++) {
    if (put_i(s, 0, k % 400, 2 + k / 400, NULL) != 0) break;
    atomic_store(&g_pt_k, k + 1);
  }
  return NULL;
}
static void test_private_tables(void) {
  printf("[the tables in private memory: the checkpoint writes the changed pages]\n");
  tdir_t d;
  tdir_new(&d, "priv");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 400; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.table_private_bytes > 0);
  CHECK_EQ(store_reserve(s, 0), 0);                                     /* (a growth of the index built outside the mutex may still be on its way: its generation would come after the checkpoint) */
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));                                      /* (the writers were out: the files are the memory) */
  store_stats(s, &st);
  /* the changed pages were written by a checkpoint since the puts: this clean one, or the fuzzy one the growth of the index during the puts asked for (ck_want,
   * rg_build() -> bg_signal()), which the checkpoint thread may begin while store_reserve() waits (it did on a FreeBSD VM, a KVM guest, every time: the clean one then
   * had nothing to write and its last_bytes was 0; under TSan it also ended before the stats above were read, and the pages it wrote were not given back yet).
   * The store was opened empty just before the puts: the checkpoints since then wrote table bytes, and the files are the memory (checked above) */
  CHECK(st.checkpoint_table_bytes > 0);
  if (st.checkpoint_table_bytes == 0)
    printf("  private %llu, table bytes written %llu (last %llu)\n", (unsigned long long)st.table_private_bytes, (unsigned long long)st.checkpoint_table_bytes,
           (unsigned long long)st.checkpoint_table_last_bytes);
  /* fuzzy checkpoints while a writer changes the pages they copy: a clean checkpoint after them leaves the files equal to the memory (no page that changed was lost) */
  atomic_store(&store_test_ckpt_hook, pt_hook);
  atomic_store(&g_pt_stop, false);
  pthread_t th;
  CHECK_EQ(pthread_create(&th, NULL, pt_writer, s), 0);
  int n_ck = 0;
  /* 30 checkpoints, and on until the writer thread has changed pages at least once (a loaded host may not schedule it for a while: bounded) */
  for (const uint64_t t0 = now_ms(); (n_ck < 30 || atomic_load(&g_pt_k) == 0) && now_ms() - t0 < LOAD_WAIT_MS; n_ck++) {
    CHECK_EQ(store_checkpoint(s), 0);
    if (n_ck >= 30) usleep(1000);
  }
  atomic_store(&g_pt_stop, true);
  pthread_join(th, NULL);
  atomic_store(&store_test_ckpt_hook, NULL);
  const uint32_t K = atomic_load(&g_pt_k);
  CHECK(K > 0);
  CHECK_EQ(store_reserve(s, 0), 0);
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));
  /* a write of the tables fails: the checkpoint gives its pages back and the next one writes them */
  CHECK_EQ(put_i(s, 0, 7, 99, NULL), 0);
  store_test_fail_ckwrite = 1;
  CHECK(store_checkpoint(s) < 0);
  store_test_fail_ckwrite = 0;
  CHECK(!store_test_files_match(s));
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK(store_test_files_match(s));
  store_stats(s, &st);
  printf("  %u puts during %d checkpoints, %" PRIu64 " private bytes, %" PRIu64 " bytes written by checkpoints\n", K, n_ck, st.table_private_bytes, st.checkpoint_table_bytes);
  CHECK_EQ(store_close(s), 0);
  /* the open: no page is private before a writer changes one */
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK_EQ(st.table_private_bytes, 0);
    for (uint32_t i = 0; i < 400; i++) {
      uint32_t last = UINT32_MAX;                                        /* (the last put of zone i by the writer) */
      for (uint32_t k = i; k < K; k += 400) last = k;
      CHECK(verify_i(s, 0, i, i == 7 ? 99 : last == UINT32_MAX ? 1 : 2 + last / 400));
    }
    check_consistent(s, "private tables");
    CHECK_EQ(put_i(s, 0, 500, 1, NULL), 0);
    store_stats(s, &st);
    CHECK(st.table_private_bytes > 0);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

static void test_commit_switch(void) {
  printf("[a commit switches the journal file; the old files go]\n");
  tdir_t d;
  tdir_new(&d, "jsw");
  store_opts_t o;
  small_opts(&o);
  o.sync_interval_ms = 2;
  o.journal_max_bytes = 64u << 10;
  o.checkpoint_interval_ms = 50;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  unsigned most = 0;
  for (uint32_t i = 0; i < 3000; i++) {
    CHECK_EQ(put_i(s, 0, i % 700, 1 + i / 700, NULL), 0);
    if ((i & 15) == 15) { CHECK_EQ(store_commit(s), 0); usleep(500); }
    if ((i & 255) == 0) { const unsigned c = jrn_count(d.path); if (c > most) most = c; }
  }
  store_stats_t st;
  store_stats(s, &st);
  printf("  %" PRIu64 " commits switched the file, %" PRIu64 " checkpoints, at most %u journal files, journal %" PRIu64 " bytes\n", st.journal_commit_switches, st.checkpoints, most,
         st.journal_bytes);
  CHECK(st.journal_commit_switches >= 20);
  CHECK(st.checkpoints >= 2);
  CHECK(st.journal_bytes <= 2 * o.journal_max_bytes + 4096);   /* (the size is the chain's since the checkpoint, every file of it) */
  printf("  %" PRIu64 " image records written before the writer mutex, %" PRIu64 " written again\n", st.image_prewrites, st.image_prewrite_misses);
  CHECK(st.image_prewrites >= 2000);                            /* (every put of a zone that is there: 3000 puts of 700 zones) */
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK_EQ(store_checkpoint(s), 0);                              /* (nothing written between the two: no commit switches) */
  CHECK(jrn_count(d.path) <= 4);                                 /* (the chains of the two superblocks and the file made ahead) */
  store_stats(s, &st);
  const uint32_t gen = st.journal_gen;
  CHECK_EQ(store_close(s), 0);
  /* a file of an old chain that a crash left (the checkpoint had not deleted it yet) */
  char p[700];
  snprintf(p, sizeof(p), "%s/jrn.%u", d.path, gen > 40 ? gen - 40 : 1);
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  CHECK(fd >= 0 && write(fd, "junk", 4) == 4);
  if (fd >= 0) close(fd);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  struct stat sb;
  CHECK(gen <= 40 || stat(p, &sb) != 0);                         /* (the open's checkpoint deleted it) */
  bool all = true;
  for (uint32_t i = 0; i < 700; i++) all = all && verify_i(s, 0, i, 1 + (2999 - ((2999 - i) % 700)) / 700);
  CHECK(all);
  /* the zone is deleted between the record written ahead and the change: the change makes the zone again and writes its record inside the mutex */
  store_stats(s, &st);
  const uint64_t miss0 = st.image_prewrite_misses;
  atomic_store(&store_test_prewrite_hook, pw_delete_hook);
  CHECK_EQ(put_i(s, 0, 5, 99, NULL), 0);
  atomic_store(&store_test_prewrite_hook, NULL);
  store_stats(s, &st);
  CHECK_EQ(st.image_prewrite_misses, miss0 + 1);
  CHECK(verify_i(s, 0, 5, 99));
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(verify_i(s, 0, 5, 99) && verify_i(s, 0, 6, 1 + (2999 - ((2999 - 6) % 700)) / 700));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7: a growth built outside the mutex catches up with its log in rounds with no lock, and makes only the rest inside it.  The changes come at the two places where they can: before
 * the first round (the build was waiting) and during a round (the hook after the first round writes more); with no tail every logged change but the last round's is made with no
 * lock (two rounds), with the built-in tail (4096) the few changes are all made inside the mutex (no round).  Either way the new index holds every change, before and after a reopen. */
static store_t *g_gc_store;
static _Atomic int g_gc_rounds, g_gc_go, g_gc_idle, g_gc_bad;
static _Atomic uint32_t g_gc_next;
static int gc_delete(store_t *s, uint32_t i) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  return store_delete_name(s, 0, nm, strlen(nm));
}
static void gc_hook(int step) {
  store_t *s = g_gc_store;
  if (step == 1) {
    atomic_store(&g_gc_go, 1);                                            /* (the main thread stops writing: the changes of the test are the hook's alone) */
    for (int w = 0; w < 5000 && !atomic_load(&g_gc_idle); w++) usleep(1000);
    for (int k = 0; k < 40; k++) if (put_i(s, 0, atomic_fetch_add(&g_gc_next, 1), 1, NULL) != 0) atomic_store(&g_gc_bad, 1);
    if (gc_delete(s, 5) != 0 || put_src(s, 6, 3, 777) != 0) atomic_store(&g_gc_bad, 2);
  } else if (step == 3 && atomic_fetch_add(&g_gc_rounds, 1) == 0) {     /* (logged while the build catches up: the next round or the rest inside the mutex makes them) */
    for (int k = 0; k < 10; k++) if (put_i(s, 0, atomic_fetch_add(&g_gc_next, 1), 1, NULL) != 0) atomic_store(&g_gc_bad, 3);
    if (gc_delete(s, 7) != 0 || put_src(s, 8, 3, 778) != 0) atomic_store(&g_gc_bad, 4);
  }
}
static bool gc_go(void) { return atomic_load(&g_gc_go) != 0; }
static bool gc_model_ok(store_t *s, uint32_t next, bool round_writes) {      /* (round_writes: the hook after the first round made its changes) */
  for (uint32_t i = 0; i < next; i++) {
    const bool gone = i == 5 || (round_writes && i == 7);
    if (gone ? find_i(s, 0, i) != STORE_NONE : !verify_i(s, 0, i, i == 6 || (round_writes && i == 8) ? 3 : 1)) { printf("  zone %u not as the model says\n", i); return false; }
  }
  return store_find_source(s, 6 % 4, 777, 0) == find_i(s, 0, 6) && store_find_source(s, 6 % 4, 7, 0) == STORE_NONE &&
         (round_writes ? store_find_source(s, 8 % 4, 778, 0) == find_i(s, 0, 8) && store_find_source(s, 7 % 4, 8, 0) == STORE_NONE
                       : store_find_source(s, 8 % 4, 9, 0) == find_i(s, 0, 8));
}
static void test_growth_catchup(void) {
  printf("[a growth built outside the mutex catches up with its log in rounds with no lock]\n");
  for (int run = 0; run < 2; run++) {
    tdir_t d;
    tdir_new(&d, "gcatch");
    store_opts_t o;
    small_opts(&o);
    o.checkpoint_interval_ms = UINT32_MAX;
    o.scrub_interval_s = UINT32_MAX;
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); return; }
    CHECK_EQ(store_view_add(s, "default"), 0);
    g_gc_store = s;
    atomic_store(&g_gc_rounds, 0);
    atomic_store(&g_gc_go, 0);
    atomic_store(&g_gc_idle, 0);
    atomic_store(&g_gc_bad, 0);
    atomic_store(&g_gc_next, 0);
    atomic_store(&store_test_rg_tail, run == 0 ? 0 : -1);
    atomic_store(&store_test_regrow_hook, gc_hook);
    store_stats_t st;
    {
      uint32_t nx = 0;
      CHECK_EQ(fill_to_build(s, &nx, 5000, gc_go), 0);                 /* (the main thread stops at the build: the changes of the test are the hook's alone) */
      atomic_store(&g_gc_next, nx);
    }
    atomic_store(&g_gc_idle, 1);
    store_stats(s, &st);
    for (int w = 0; w < 5000 && (st.growths_background == 0 || st.growths < st.growths_background); w++) { usleep(1000); store_stats(s, &st); }   /* (both counters: see the regrow case) */
    atomic_store(&store_test_regrow_hook, NULL);
    atomic_store(&store_test_rg_tail, -1);
    CHECK_EQ(st.growths_background, 1);
    CHECK_EQ(st.growths, st.growths_background);
    CHECK_EQ(atomic_load(&g_gc_bad), 0);
    CHECK_EQ(atomic_load(&g_gc_rounds), run == 0 ? 2 : 0);
    const uint32_t next = atomic_load(&g_gc_next);
    CHECK(next > 300);
    CHECK(gc_model_ok(s, next, run == 0));
    check_consistent(s, "after the catch-up");
    CHECK_EQ(store_close(s), 0);
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      CHECK(gc_model_ok(s, next, run == 0));
      check_consistent(s, "reopened after the catch-up");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* 0.7: a retired index generation is released (munmap, close) after the writer mutex is given up, not inside it (20 to 60 ms holds at 10M zones) */
static _Atomic int g_rf_n, g_rf_locked;
static void rf_hook(store_t *s) {
  atomic_fetch_add(&g_rf_n, 1);
  if (!store_test_writer_free(s)) atomic_fetch_add(&g_rf_locked, 1);
}
static void test_retire_after_unlock(void) {
  printf("[a retired index generation is released after the writer mutex]\n");
  tdir_t d;
  tdir_new(&d, "rfree");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  atomic_store(&store_test_no_flusher, true);                            /* (no other thread takes the mutex while the hook looks at it) */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(store_view_add(s, "default"), 0);
    atomic_store(&g_rf_n, 0);
    atomic_store(&g_rf_locked, 0);
    store_test_retire_free = rf_hook;
    store_stats_t st;
    uint32_t i = 0;
    for (store_stats(s, &st); st.growths == 0 && i < 5000; i++) { CHECK_EQ(put_i(s, 0, i, 1, NULL), 0); store_stats(s, &st); }
    for (int w = 0; w < 5000 && st.growths_background != st.growths; w++) { usleep(1000); store_stats(s, &st); }    /* (a build on its thread: it has ended) */
    for (uint32_t k = 0; k < 50 && atomic_load(&g_rf_n) == 0; k++) { CHECK_EQ(put_i(s, 0, i++, 1, NULL), 0); usleep(1000); }
    store_test_retire_free = NULL;
    CHECK(st.growths >= 1);
    CHECK(atomic_load(&g_rf_n) >= 1);
    CHECK_EQ(atomic_load(&g_rf_locked), 0);
    check_consistent(s, "after the release");
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_no_flusher, false);
  tdir_free(&d);
}

/* 0.7 round 10: the growth of the index at a first fill.
 * (1) a reserve (store_reserve()) whose build is dropped by another writer's growth inside the mutex is made again, not counted as made (round 9: the first fill of 10M zones went
 *     through 17 growths);
 * (2) the bulk producer waits for a running build past 7/16 of the index (store_index_wait()) with no lock held, instead of filling the old index to one half and growing it inside the
 *     mutex; below 7/16 it does not wait; a build that does not end is given up on once (the bound), and the next build is waited for again. */
static _Atomic int g_ix_state, g_ix_hits, g_ix_ret;
static void ix_hook(int step) {                                          /* the first build to be built holds at its step 1 (the bigger index is built, nothing put in) until state 2 */
  if (step != 1 || atomic_fetch_add(&g_ix_hits, 1) != 0) return;
  atomic_store(&g_ix_state, 1);
  while (atomic_load(&g_ix_state) != 2) usleep(500);
}
static void *ix_reserve_thread(void *arg) { atomic_store(&g_ix_ret, store_reserve(arg, 50000)); return NULL; }
static void test_reserve_survives_growth(void) {
  printf("[a reserve whose build another writer's growth drops is made again]\n");
  tdir_t d;
  tdir_new(&d, "rsvgrow");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  atomic_store(&g_ix_state, 0);
  atomic_store(&g_ix_hits, 0);
  atomic_store(&g_ix_ret, -1);
  atomic_store(&store_test_regrow_hook, ix_hook);
  pthread_t th;
  CHECK_EQ(pthread_create(&th, NULL, ix_reserve_thread, s), 0);
  for (int w = 0; w < 5000 && atomic_load(&g_ix_state) != 1; w++) usleep(1000);
  CHECK_EQ(atomic_load(&g_ix_state), 1);                                 /* (the reserve's build is made and waits: no other build can begin) */
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.ix_slots, 1024);
  uint32_t n = 0;
  for (store_stats(s, &st); st.growths == 0 && n < 5000; n++) { CHECK_EQ(put_i(s, 0, n, 1, NULL), 0); store_stats(s, &st); }
  CHECK_EQ(st.growths, 1);                                               /* (the index filled up to one half: the growth inside the mutex dropped the reserve's build) */
  CHECK_EQ(st.growths_background, 0);
  atomic_store(&g_ix_state, 2);
  pthread_join(th, NULL);
  atomic_store(&store_test_regrow_hook, NULL);
  CHECK_EQ(atomic_load(&g_ix_ret), 0);
  CHECK_EQ(atomic_load(&g_ix_hits), 2);                                  /* (it was built again) */
  store_stats(s, &st);
  CHECK(st.ix_slots >= 50000 * 8 / 3 + 16);                              /* (the reserve is there: round 9 left the index at the size of the growth inside the mutex) */
  CHECK(st.sx_slots >= 50000 * 8 / 3 + 16);
  CHECK_EQ(st.growths_background, 1);
  CHECK_EQ(st.growths, 2);
  for (uint32_t i = 0; i < n; i++) CHECK(verify_i(s, 0, i, 1));
  check_consistent(s, "after the reserve made again");
  /* the store is big enough now: more zones than the first fill had grow nothing */
  for (uint32_t i = n; i < 30000; i++) if (put_i(s, 0, i, 1, NULL) != 0) { CHECK(false); break; }
  store_stats(s, &st);
  CHECK_EQ(st.growths, 2);
  CHECK_EQ(store_reserve(s, 50000), 0);                                  /* (a reserve that is there needs no build) */
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static _Atomic uint64_t g_ix_call_us;   /* the time the waiting call took, measured around it (the wait it counts is inside) */
static void *ix_wait_thread(void *arg) { const uint64_t t0 = now_ms(); const int r = store_index_wait(arg) ? 1 : 2; atomic_store(&g_ix_call_us, (now_ms() - t0 + 1) * 1000); atomic_store(&g_ix_ret, r); return NULL; }
static void test_index_wait(void) {
  printf("[the producer waits for the build of the next index past 7/16 of the index instead of growing it inside the mutex]\n");
  for (int run = 0; run < 2; run++) {                                    /* run 1: the wait is bounded, the build ends later */
    tdir_t d;
    tdir_new(&d, "ixwait");
    store_opts_t o;
    small_opts(&o);
    o.checkpoint_interval_ms = UINT32_MAX;
    o.scrub_interval_s = UINT32_MAX;
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); return; }
    CHECK_EQ(store_view_add(s, "default"), 0);
    CHECK_EQ(store_index_wait(s), 0);                                    /* (no build) */
    atomic_store(&g_ix_state, 0);
    atomic_store(&g_ix_hits, 0);
    atomic_store(&g_ix_ret, 0);
    atomic_store(&store_test_regrow_hook, ix_hook);
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.ix_slots, 1024);
    uint32_t n = 0;
    for (; n < 384; n++) CHECK_EQ(put_i(s, 0, n, 1, NULL), 0);          /* (3/8: 384 entries in use, the 385th starts the build) */
    CHECK_EQ(put_i(s, 0, n++, 1, NULL), 0);
    for (int w = 0; w < 5000 && atomic_load(&g_ix_state) != 1; w++) usleep(1000);
    CHECK_EQ(atomic_load(&g_ix_state), 1);                               /* (the build is made and waits) */
    for (; n < 448; n++) CHECK_EQ(put_i(s, 0, n, 1, NULL), 0);          /* (7/16: 448 entries) */
    CHECK_EQ(store_index_wait(s), 0);                                    /* (a build runs, the index is not past 7/16: no wait) */
    CHECK_EQ(put_i(s, 0, n++, 1, NULL), 0);                             /* (the 449th entry) */
    if (run == 1) atomic_store(&store_test_rg_wait_ms, 100);
    atomic_store(&g_ix_ret, 0);
    pthread_t th;
    CHECK_EQ(pthread_create(&th, NULL, ix_wait_thread, s), 0);
    if (run == 0) {
      usleep(100000);
      CHECK_EQ(atomic_load(&g_ix_ret), 0);                               /* (it waits) */
      CHECK_EQ(put_i(s, 0, n++, 1, NULL), 0);                           /* (the writer mutex is free: a write goes through, and a lookup) */
      CHECK(find_i(s, 0, 3) != STORE_NONE);
      CHECK_EQ(atomic_load(&g_ix_ret), 0);
      atomic_store(&g_ix_state, 2);                                      /* (the build goes on: it is not dropped) */
      pthread_join(th, NULL);
      CHECK_EQ(atomic_load(&g_ix_ret), 1);
      for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.growths_background == 1 && st.growths >= 1) break; usleep(1000); }
      CHECK_EQ(st.growths_background, 1);
      CHECK_EQ(st.growths, 1);                                           /* (no growth inside the mutex) */
      CHECK_EQ(st.index_waits, 1);
      {                                                                  /* (counted, within the call: the thread may start late on a loaded host, so not >= the 100 ms the main thread slept) */
        const bool iw_ok = st.index_wait_us > 0 && st.index_wait_us <= atomic_load(&g_ix_call_us);
        if (!iw_ok) printf("  index_wait_us %llu, call %llu us\n", (unsigned long long)st.index_wait_us, (unsigned long long)atomic_load(&g_ix_call_us));
        CHECK(iw_ok);
      }
      CHECK_EQ(st.index_wait_giveups, 0);
      CHECK(st.ix_slots > 1024);
    } else {
      pthread_join(th, NULL);                                            /* (the bound: 100 ms, the build is still held) */
      CHECK_EQ(atomic_load(&g_ix_ret), 1);
      store_stats(s, &st);
      CHECK_EQ(st.index_waits, 1);
      CHECK_EQ(st.index_wait_giveups, 1);
      CHECK(st.index_wait_max_us >= 100000 && st.index_wait_max_us < 5000000);
      CHECK_EQ(store_index_wait(s), 0);                                  /* (given up on: no second wait for this build) */
      CHECK_EQ(put_i(s, 0, n++, 1, NULL), 0);
      CHECK_EQ(store_index_wait(s), 0);
      atomic_store(&g_ix_state, 2);
      for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.growths_background == 1 && st.growths >= 1) break; usleep(1000); }
      CHECK_EQ(st.growths_background, 1);
      CHECK_EQ(st.growths, 1);
      CHECK_EQ(st.index_waits, 1);
      atomic_store(&store_test_rg_wait_ms, -1);
    }
    atomic_store(&store_test_regrow_hook, NULL);
    for (uint32_t i = 0; i < n; i++) CHECK(verify_i(s, 0, i, 1));
    check_consistent(s, "after the wait");
    CHECK_EQ(store_close(s), 0);
    tdir_free(&d);
  }
}

/* 0.7 round 12: the first fill (the manifest pass of a store that reserved its index) raises the size at which a checkpoint is forced, and the bound of the journal, to 4 x journal_max_bytes while
 * the free space allows (store_journal_boost()); the end of the fill brings it back and the journal that grew is cut at once, not at the next write.  A small disk keeps the normal size, and a disk
 * that fills during the fill takes the raise back.  A crash during the fill replays the larger journal and loses nothing.  journal_max_bytes is 256 KiB here: the raise needs 128 times that
 * free (32 MiB), more than the floor that the writes need (jr_floor(): 8 MiB and what a checkpoint may still allocate), so that "small" can still take records. */
#define JBO_MAX (256u << 10)
#define JBO_BIG (1ll << 40)
#define JBO_SMALL (24ll << 20)
static _Atomic int64_t g_jbo_free;
static int64_t jbo_fs_free(void) { return atomic_load(&g_jbo_free); }
/* puts (new versions of the zones 0..149, from put k0 on) until the journal holds `bytes` or a checkpoint cut it (*cut); returns the number of the next put */
static uint32_t jbo_fill(store_t *s, uint32_t k0, uint64_t bytes, bool *cut) {
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t c0 = st.checkpoints;
  uint32_t k = k0;
  *cut = false;
  while (k < k0 + 60000) {
    if (put_i(s, 0, k % 150, 1 + k / 150, NULL) != 0) { CHECK(!"put"); break; }
    k++;
    (void)store_journal_wait(s, 2);                                      /* (as the reconcile thread does between its groups) */
    store_stats(s, &st);
    if (st.checkpoints > c0) { *cut = true; break; }
    if (st.journal_bytes >= bytes) break;
  }
  return k;
}
static bool jbo_verify(store_t *s, uint32_t k) {                         /* every zone in the version of its last put among the first k */
  bool ok = true;
  for (uint32_t i = 0; i < 150; i++) {
    uint64_t ver = 0;
    for (uint32_t j = i; j < k; j += 150) ver = 1 + j / 150;
    if (ver && !verify_i(s, 0, i, ver)) ok = false;
  }
  return ok;
}
static void test_journal_boost(void) {
  printf("[a bulk fill raises the size at which a checkpoint is forced and the bound of the journal; its end brings them back and cuts the journal]\n");
  tdir_t d;
  tdir_new(&d, "jboost");
  store_opts_t o;
  small_opts(&o);
  o.journal_max_bytes = JBO_MAX;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  log_clear();
  atomic_store(&g_jbo_free, JBO_BIG);
  store_test_fs_free = jbo_fs_free;
  atomic_store(&store_test_jr_floor, (int64_t)(8ll << 20));                /* (the floor of a UFS store: a copy-on-write file system adds 16 MiB, more than "small" leaves) */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { store_test_fs_free = NULL; atomic_store(&store_test_jr_floor, -1); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_reserve(s, 3000), 0);                                   /* (no growth of the index during the test: a growth asks for a checkpoint) */
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t base = st.checkpoints;
  CHECK(st.flusher);
  CHECK_EQ(st.journal_max_bytes, JBO_MAX);
  CHECK_EQ(st.journal_bound_bytes, 2 * JBO_MAX);
  CHECK_EQ(st.journal_boost, 0);
  CHECK_EQ(st.journal_boosts, 0);
  store_journal_boost(NULL, true);                                       /* (no store: nothing) */
  store_journal_boost(s, false);                                         /* (not raised: nothing, no log) */
  CHECK_EQ(log_count(-1, "bulk fill"), 0);
  /* 1. raised: 4 x, the bound 2 x that; the journal passes 2 x the normal size, the bound of the normal one, with no checkpoint and no wait; a checkpoint is forced at the raised size */
  store_journal_boost(s, true);
  store_journal_boost(s, true);                                          /* (idempotent: one raise, one log line) */
  store_stats(s, &st);
  CHECK_EQ(st.journal_max_bytes, 4 * JBO_MAX);
  CHECK_EQ(st.journal_bound_bytes, 8 * JBO_MAX);
  CHECK_EQ(st.journal_boost, 1);
  CHECK_EQ(st.journal_boosts, 1);
  CHECK_EQ(log_count(6, "a bulk fill begins: a checkpoint is forced at 1024 KiB of journal"), 1);
  bool cut = false;
  uint32_t k = jbo_fill(s, 0, 5 * JBO_MAX / 2, &cut);
  store_stats(s, &st);
  if (cut || st.journal_bytes < 5 * JBO_MAX / 2 || st.checkpoints != base) printf("  (step 1: cut %d, journal %" PRIu64 " bytes, journal_max %" PRIu64 ", checkpoints %" PRIu64 " (base %" PRIu64 "), growths %" PRIu64 ", ix_used %" PRIu64 " of %" PRIu64 " slots, space estimate %lld, %u puts)\n", (int)cut, (uint64_t)st.journal_bytes, (uint64_t)st.journal_max_bytes, (uint64_t)st.checkpoints, base, (uint64_t)st.growths, (uint64_t)st.ix_used, (uint64_t)st.ix_slots, (long long)st.space_estimate_bytes, k);
  CHECK(!cut);
  CHECK(st.journal_bytes >= 5 * JBO_MAX / 2);                            /* (past 2 x the normal size: with the normal one the writes would have waited here) */
  CHECK_EQ(st.checkpoints, base);
  CHECK_EQ(st.journal_limit_waits, 0);
  k = jbo_fill(s, k, 8 * JBO_MAX, &cut);                                 /* (on to the raised size: the writer that reaches it begins the checkpoint) */
  store_stats(s, &st);
  CHECK(cut);
  CHECK(st.journal_peak_bytes >= 4 * JBO_MAX && st.journal_peak_bytes <= 8 * JBO_MAX + 4096);
  for (int w = 0; w < 60000 && st.checkpoints < base + 1; w++) { usleep(1000); store_stats(s, &st); }
  CHECK(st.checkpoints >= base + 1);
  CHECK_EQ(store_checkpoint(s), 0);                                      /* (waits for the checkpoint in progress and cuts what the writes of step 1 added meanwhile: a slow one (ZFS, ASan, a loaded host) let them run on past 4 x, and one still running at step 2 held the cut that step 2 waits for) */
  /* 2. the end of the fill: the journal is between the two sizes, the checkpoint that cuts it is made at once (the flusher is woken), the sizes are the normal ones */
  k = jbo_fill(s, k, 3 * JBO_MAX / 2, &cut);
  store_stats(s, &st);
  CHECK(!cut);
  CHECK(st.journal_bytes >= 3 * JBO_MAX / 2 && st.journal_bytes < 4 * JBO_MAX);
  const uint64_t c1 = st.checkpoints;
  log_clear();
  const uint64_t t0 = now_ms();
  store_journal_boost(s, false);
  store_stats(s, &st);
  CHECK_EQ(st.journal_max_bytes, JBO_MAX);
  CHECK_EQ(st.journal_bound_bytes, 2 * JBO_MAX);
  CHECK_EQ(st.journal_boost, 0);
  CHECK_EQ(st.journal_boosts, 1);
  CHECK_EQ(log_count(6, "the bulk fill is over: a checkpoint is forced at 256 KiB of journal again"), 1);
  for (int w = 0; w < 60000 && (st.checkpoints == c1 || st.journal_bytes >= JBO_MAX); w++) { usleep(1000); store_stats(s, &st); }
  printf("  the journal of %u KiB was cut %" PRIu64 " ms after the end of the fill\n", (unsigned)(3 * JBO_MAX / 2 >> 10), now_ms() - t0);
  CHECK(st.checkpoints > c1);
  CHECK(st.journal_bytes < JBO_MAX);
  store_journal_boost(s, false);                                         /* (idempotent) */
  CHECK_EQ(log_count(6, "the bulk fill is over"), 1);
  /* 3. a small disk keeps the normal size (the raise is asked for, and logged as not in force); the checkpoint is forced at 256 KiB */
  atomic_store(&g_jbo_free, JBO_SMALL);
  CHECK_EQ(store_checkpoint(s), 0);                                      /* (the probe) */
  log_clear();
  store_journal_boost(s, true);
  store_stats(s, &st);
  CHECK_EQ(st.journal_boost, 1);
  CHECK_EQ(st.journal_boosts, 2);
  CHECK_EQ(st.journal_max_bytes, JBO_MAX);                               /* (not in force) */
  CHECK_EQ(log_count(6, "the free space is too small"), 1);
  k = jbo_fill(s, k, 3 * JBO_MAX, &cut);
  CHECK(cut);
  /* 4. the disk has room again: the raise is in force; the disk fills up: the raise is taken back by itself (the next checkpoint probes) */
  atomic_store(&g_jbo_free, JBO_BIG);
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.journal_max_bytes, 4 * JBO_MAX);
  CHECK_EQ(st.journal_bound_bytes, 8 * JBO_MAX);
  atomic_store(&g_jbo_free, JBO_SMALL);
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.journal_max_bytes, JBO_MAX);
  CHECK_EQ(st.journal_boost, 1);                                         /* (still asked for) */
  store_journal_boost(s, false);
  store_stats(s, &st);
  CHECK_EQ(st.journal_boost, 0);
  CHECK(jbo_verify(s, k));
  check_consistent(s, "journal boost");
  CHECK_EQ(store_close(s), 0);
  store_test_fs_free = NULL;
  atomic_store(&store_test_jr_floor, -1);
  tdir_free(&d);
}

/* a crash (the process ends with no close) while the fill holds the larger bound: the journal that grew past the normal size is replayed, in full, and every zone is there */
static void test_journal_boost_crash(void) {
  printf("[a crash during the bulk fill replays the larger journal and loses nothing]\n");
  tdir_t d;
  tdir_new(&d, "jboostc");
  store_opts_t o;
  small_opts(&o);
  o.journal_max_bytes = JBO_MAX;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  atomic_store(&g_jbo_free, JBO_BIG);
  store_test_fs_free = jbo_fs_free;
  int pp[2];
  CHECK_EQ(pipe(pp), 0);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *x = NULL;
    if (store_open(d.fd, &o, &x) != 0) _exit(2);
    if (store_view_add(x, "default") != 0 || store_reserve(x, 3000) != 0 || store_checkpoint(x) != 0) _exit(3);
    store_stats_t cs;
    store_stats(x, &cs);
    const uint64_t base = cs.checkpoints;
    store_journal_boost(x, true);
    bool cut = true;
    const uint32_t k = jbo_fill(x, 0, 3 * JBO_MAX, &cut);
    store_stats(x, &cs);
    if (cut || cs.journal_bytes < 3 * JBO_MAX || cs.checkpoints != base) {
      printf("  (step 4 of the child: cut %d, journal %" PRIu64 " bytes, checkpoints %" PRIu64 " (base %" PRIu64 "), growths %" PRIu64 ", ix_used %" PRIu64 " of %" PRIu64 " slots, %u puts)\n", (int)cut, (uint64_t)cs.journal_bytes, (uint64_t)cs.checkpoints, base, (uint64_t)cs.growths, (uint64_t)cs.ix_used, (uint64_t)cs.ix_slots, k);
      fflush(stdout);
      _exit(4);
    }   /* (three times the size at which the normal bound forces a checkpoint, and none was made) */
    if (store_commit(x) != 0) _exit(5);
    if (write(pp[1], &k, sizeof(k)) != (ssize_t)sizeof(k)) _exit(6);
    _exit(0);                                                            /* (no close: the state a crash leaves) */
  }
  uint32_t k = 0;
  close(pp[1]);                                                       /* (the child's end: a child that died early gives EOF here, not a hang) */
  CHECK(read(pp[0], &k, sizeof(k)) == (ssize_t)sizeof(k));
  close(pp[0]);
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  if (!(WIFEXITED(stt) && WEXITSTATUS(stt) == 0)) printf("  (the child ended with status %d)\n", WIFEXITED(stt) ? WEXITSTATUS(stt) : -1);
  o.create = false;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.was_clean);
    CHECK(!st.recovery.rebuilt);
    printf("  %u puts, %" PRIu64 " records replayed, the open took %" PRIu64 " us\n", k, st.recovery.records_replayed, st.recovery.open_us);
    CHECK(st.recovery.records_replayed >= k);                            /* (the journal was not cut: every put since the checkpoint is a record) */
    CHECK_EQ(st.journal_boost, 0);                                       /* (the flag is the fill's, not the store's: the next process starts at the normal size) */
    CHECK_EQ(st.journal_max_bytes, JBO_MAX);
    CHECK(jbo_verify(s, k));
    check_consistent(s, "journal boost crash");
    CHECK_EQ(store_close(s), 0);
  }
  store_test_fs_free = NULL;
  tdir_free(&d);
}

/* A checkpoint that the flusher found due (here: after a growth, which asks for one) and that waited for the checkpoint flags while another checkpoint was made (store_checkpoint()) is
 * not made when that one took its reason away: due is asked again under the writer mutex, "something was written since" is no reason of its own.  It was: the extra checkpoint
 * cut the journal of a bulk fill at a fraction of its raised size (jboost and its crash variant, after store_reserve() + store_checkpoint(), on loaded CI VMs). */
static _Atomic int g_fdue_state;                                         /* 0 idle, 1 the flusher waits in the hook, 2 released, 3 its st_ckpt() returned */
static _Atomic bool g_fdue_armed;
static void fdue_hook(int step) {
  if (step == 1 && atomic_exchange(&g_fdue_armed, false)) {
    atomic_store(&g_fdue_state, 1);
    for (int w = 0; w < 20000 && atomic_load(&g_fdue_state) == 1; w++) usleep(1000);   /* (released by the test, at most 20 s) */
  } else if (step == 2 && atomic_load(&g_fdue_state) == 2) {
    atomic_store(&g_fdue_state, 3);
  }
}
static void test_ckpt_due_again(void) {
  printf("[a checkpoint the flusher found due is not made when another checkpoint took its reason away meanwhile]\n");
  tdir_t d;
  tdir_new(&d, "ckdue");
  store_opts_t o;
  small_opts(&o);
  o.journal_max_bytes = 64u << 20;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_checkpoint(s), 0);
  atomic_store(&g_fdue_state, 0);
  atomic_store(&g_fdue_armed, true);
  atomic_store(&store_test_fl_ckpt_hook, fdue_hook);
  CHECK_EQ(store_reserve(s, 3000), 0);                                   /* (a growth of the index: a checkpoint is wanted, the flusher is woken) */
  for (int w = 0; w < 10000 && atomic_load(&g_fdue_state) != 1; w++) usleep(1000);
  store_stats_t st;
  store_stats(s, &st);
  if (atomic_load(&g_fdue_state) != 1) printf("  (the flusher found no checkpoint due: state %d, growths %" PRIu64 ", checkpoints %" PRIu64 ")\n", atomic_load(&g_fdue_state), (uint64_t)st.growths, (uint64_t)st.checkpoints);
  CHECK_EQ(atomic_load(&g_fdue_state), 1);
  CHECK(st.growths >= 1);
  CHECK_EQ(store_checkpoint(s), 0);                                      /* (the flusher waits before it asks for the flags: this one is made first and names the new index) */
  store_stats(s, &st);
  const uint64_t base = st.checkpoints;
  CHECK_EQ(put_i(s, 0, 0, 1, NULL), 0);                                  /* (written since: what the flusher's checkpoint used to test) */
  atomic_store(&g_fdue_state, 2);
  for (int w = 0; w < 10000 && atomic_load(&g_fdue_state) != 3; w++) usleep(1000);
  store_stats(s, &st);
  if (atomic_load(&g_fdue_state) != 3 || st.checkpoints != base)
    printf("  (state %d, checkpoints %" PRIu64 " (base %" PRIu64 "), journal %" PRIu64 " bytes of %" PRIu64 ")\n", atomic_load(&g_fdue_state), (uint64_t)st.checkpoints, base, (uint64_t)st.journal_bytes, (uint64_t)st.journal_max_bytes);
  CHECK_EQ(atomic_load(&g_fdue_state), 3);
  CHECK_EQ(st.checkpoints, base);
  atomic_store(&store_test_fl_ckpt_hook, NULL);
  CHECK(verify_i(s, 0, 0, 1));
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static void test_journal_bound(int mode) {
  printf("[the journal stays below 2 x journal_max_bytes while a checkpoint is slow; a close leaves a fuzzy checkpoint (%s)]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "jbound");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.journal_max_bytes = 64u << 10;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.journal_bound_bytes, 2 * o.journal_max_bytes);
  CHECK(st.flusher);
  /* 1. the first fuzzy checkpoint (begun by the put that fills the journal) sleeps 1 s in its flush */
  atomic_store(&g_jb_entered, false);
  atomic_store(&g_jb_ms, 1000);
  atomic_store(&g_jb_step, 2);
  atomic_store(&g_jb_flush_locked, false);
  atomic_store(&g_jb_waits, 0);
  atomic_store(&g_jb_s, s);
  atomic_store(&store_test_ckpt_hook, jb_hook);
  atomic_store(&store_test_jwait_hook, jb_wait_hook);
  uint64_t peak = 0;
  uint32_t i = 0;
  bool cut = false;
  for (; i < 100000 && !cut; i++) {
    if (put_i(s, 0, i, 1, NULL) != 0) { CHECK(!"put"); break; }
    (void)store_journal_wait(s, 2);                                     /* (as the reconcile thread does between its groups) */
    store_stats(s, &st);
    if (st.journal_bytes > peak) peak = st.journal_bytes;
    cut = atomic_load(&g_jb_entered) && !atomic_load(&g_jb_in) && st.journal_limit_waits > 0 && st.journal_bytes < o.journal_max_bytes;   /* (waited, the flush ended, the next checkpoint cut it) */
  }
  atomic_store(&store_test_jwait_hook, NULL);
  atomic_store(&g_jb_s, NULL);
  store_stats(s, &st);
  printf("  %u puts; journal peak %" PRIu64 " bytes (bound %" PRIu64 "), %" PRIu64 " wait(s), the longest %" PRIu64 " us; writer mutex held at most %" PRIu64 " us (%s)\n", i, st.journal_peak_bytes,
         st.journal_bound_bytes, st.journal_limit_waits, st.journal_limit_wait_max_us, st.lock_hold_max_us, st.lock_hold_max_site ? st.lock_hold_max_site : "-");
  CHECK(cut);
  CHECK(peak >= o.journal_max_bytes);                                     /* (the slow checkpoint did not cut it) */
  CHECK(st.journal_peak_bytes >= peak && st.journal_peak_bytes <= st.journal_bound_bytes + 4096);   /* (one put is far less than 4 KiB of records) */
  CHECK(st.journal_limit_waits >= 1);
  CHECK(st.journal_limit_wait_max_us > 0 && st.journal_limit_wait_us >= st.journal_limit_wait_max_us);
  CHECK(atomic_load(&g_jb_waits) >= 1);                                 /* (the wait was seen, and each time without the writer mutex: else the run ends in the hook) */
  CHECK(!atomic_load(&g_jb_flush_locked));                              /* (nor did the slow flush hold it) */
  CHECK(st.lock_hold_max_site != NULL && st.lock_hold_max_site[0] != 0);              /* (the function of the longest hold is named: store.lock.writer_hold_max_site) */
  CHECK(st.checkpoint_max_us >= 900000);                                  /* (the slow one) */
  CHECK_EQ(log_count(4, "2 x journal_max_bytes"), 1);                   /* (at most one a minute) */
  CHECK_EQ(store_close(s), 0);
  /* 2. a close while a fuzzy checkpoint sleeps in its flush (the hook returns after 1 s; the flush then stops before its first piece).  A journal limit that is far away and a
   * checkpoint by the interval: no put waits, the close comes while the flusher's checkpoint is in the hook */
  o.create = false;
  o.journal_max_bytes = 64u << 20;
  o.checkpoint_interval_ms = 100;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_ckpt_hook, NULL); tdir_free(&d); return; }
  for (uint32_t k = 0; k < 500; k++, i++)
    if (put_i(s, 0, i, 1, NULL) != 0) { CHECK(!"put 2"); break; }
  atomic_store(&g_jb_entered, false);
  atomic_store(&g_jb_step, 2);
  for (int w = 0; w < 60000 && !atomic_load(&g_jb_entered); w++) usleep(1000);
  CHECK(atomic_load(&g_jb_in));
  const uint32_t n = i;
  log_clear();
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_ckpt_hook, NULL);
  CHECK_EQ(log_count(6, "was left for the clean checkpoint that follows"), 1);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean);
    CHECK_EQ(st.recovery.records_replayed, 0);
    CHECK(!st.recovery.rebuilt);
    for (uint32_t k = 0; k < n; k += 13) CHECK(find_i(s, 0, k) != STORE_NONE);
    CHECK(find_i(s, 0, n - 1) != STORE_NONE);
    check_consistent(s, "journal bound, reopen");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* M4: a clean checkpoint says "clean" on disk without closing the store: the next open reads no journal and, after a reboot, does not rebuild; a change after it clears the
 * flag first (so the next open after a reboot rebuilds, as after any unclean stop) */
static void test_clean_checkpoint(void) {
  printf("[a clean checkpoint without close]\n");
  tdir_t d;
  tdir_new(&d, "clean");
  store_opts_t o;
  small_opts(&o);
  for (int round = 0; round < 2; round++) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      store_opts_t c = o;
      store_t *x = NULL;
      if (store_open(d.fd, &c, &x) != 0) _exit(2);
      if (round == 0) {
        store_view_add(x, "default");
        for (uint32_t i = 0; i < 100; i++) if (put_i(x, 0, i, 1, NULL) != 0) _exit(3);
      }
      if (store_checkpoint_clean(x) != 0) _exit(4);
      if (round == 1 && put_i(x, 0, 500, 1, NULL) != 0) _exit(5);       /* a straggler after the clean checkpoint */
      _exit(0);
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
    o.create = false;
    o.boot_id = 100 + (uint64_t)round;                                   /* (the host was rebooted) */
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) continue;
    store_stats_t st;
    store_stats(s, &st);
    if (round == 0) {
      CHECK(st.recovery.was_clean);                                      /* the stop that did not close is clean */
      CHECK_EQ(st.recovery.records_replayed, 0);
      CHECK(!st.recovery.rebuilt);
      CHECK_EQ(st.zones_stored, 100);
    } else {
      CHECK(!st.recovery.was_clean);                                     /* the put after the checkpoint cleared the flag: unclean, another boot: the tables are rebuilt */
      CHECK(st.recovery.rebuilt);
      CHECK_EQ(st.zones_stored, 101);
      CHECK(verify_i(s, 0, 500, 1));
    }
    check_consistent(s, "clean checkpoint");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* In a child that ends without a close: the checkpoint thread stops where it would begin one.  Without it a child that is slow to end (ThreadSanitizer waits a second in _exit()) makes the checkpoint
 * that a growth of its index asks for; both superblocks name the tables it grew then, and zc.1 cut short by the test is damage, which the open refuses rightly. */
static void no_fl_ckpt_hook(int step) { while (step == 1) pause(); }
/* 0.7 review: zt grows and the growth of zc after it fails (a disk that fills up between the two).  The put is refused; the checkpoints after it (here the one of the close) must not name a
 * capacity that zc.1 does not hold: the next open found no usable superblock before (both refused by adopt_sb()), and the store was moved aside. */
static void test_zc_grow_fail(void) {
  printf("[zt grows, zc cannot: the store still opens]\n");
  tdir_t d;
  tdir_new(&d, "zcgrow");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t cap0 = st.zt_capacity;
  atomic_store(&store_test_zc_grow_fail, true);
  uint32_t n = 0;
  int r = 0;
  for (; n < 2000000; n++)
    if ((r = put_i(s, 0, n, 1, NULL)) != 0) break;
  printf("  %u zones stored, then %d (capacity %llu)\n", n, r, (unsigned long long)cap0);
  CHECK(r == -ENOSPC && n > 0);
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_zc_grow_fail, false);                     /* (the disk stays full up to the close: zc gets no blocks ahead either) */
  s = NULL;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK_EQ(st.zones_stored, n);
    CHECK(verify_i(s, 0, 0, 1) && verify_i(s, 0, n - 1, 1));
    CHECK_EQ(put_i(s, 0, n, 1, NULL), 0);                               /* (and it grows when there is room again) */
    check_consistent(s, "after a failed growth of zc");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);

  /* (0.7 review R2 store#1) replay where zt grows and zc fails leaves V_HWM > st_zc_cap(s) and triggers rebuild_locked():
   * rebuild_locked() must clamp hwm to min(st_zt_cap, st_zc_cap) instead of writing zc's PROT_NONE range. */
  tdir_new(&d, "zcgrowrb");
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_view_add(s, "default");
    store_stats(s, &st);
    const uint64_t c0 = st.zt_capacity;
    char zcp[PATH_MAX];
    fpath(&d, "zc.1", zcp, sizeof(zcp));
    struct stat zcst;
    CHECK_EQ(stat(zcp, &zcst), 0);                    /* record initial c0-cell size before ahead-allocation can extend zc.1 */
    for (uint32_t i = 0; i < c0; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    CHECK_EQ(store_checkpoint_clean(s), 0);
    CHECK_EQ(store_close(s), 0);
    /* child opens store, writes one zone beyond c0 into the journal (no checkpoint), and exits abruptly */
    pid_t pid = fork();
    if (pid == 0) {
      atomic_store(&store_test_fl_ckpt_hook, no_fl_ckpt_hook);
      store_t *cs = NULL;
      o.create = false;
      if (store_open(d.fd, &o, &cs) != 0 || !cs) _exit(2);
      if (put_i(cs, 0, (uint32_t)c0, 1, NULL) != 0) _exit(3);
      _exit(0);
    }
    int status = 0;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    /* shrink zc.1 back to its pre-growth size so replay sees zt.1 > zc.1 while zc.1 growth fails */
    CHECK_EQ(truncate(zcp, zcst.st_size), 0);
    atomic_store(&store_test_zc_grow_fail, true);
    s = NULL;
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    atomic_store(&store_test_zc_grow_fail, false);
    if (s) {
      store_stats(s, &st);
      CHECK(st.recovery.rebuilt);
      CHECK_EQ(st.zt_capacity, c0);
      CHECK_EQ(st.zones_stored, c0);
      CHECK(verify_i(s, 0, 0, 1) && verify_i(s, 0, (uint32_t)(c0 - 1), 1));
      check_consistent(s, "after replay rebuild with zc shorter than zt");
      CHECK_EQ(store_close(s), 0);
    }
  }
  tdir_free(&d);
}

/* ------------------------------------------------------------------------------------------------------------------ */

/* 0.7 review fixes (S3+S4): store_stats() reads the index generation, so it is a reader (L1); the NONSTORE records have a counter of their own (L8); a writer that fails changes nothing (the hook the
 * Backend's tests use to fail a write) */
static bool g_stats_in_section;
static void in_stats_hook(void) {
  /* a thread in a read section holds the grace period of what is retired after it started: an epoch that is advanced now is not safe yet.  Outside a section it is. */
  uint64_t ep = rcu_writer_advance_epoch();
  g_stats_in_section = !rcu_writer_is_safe(ep);
}

static int fault_enospc_set_stamp(const char *op, uint32_t zid) {
  (void)zid;
  return strcmp(op, "set_stamp") == 0 ? -ENOSPC : 0;
}

static void test_review_fixes(void) {
  printf("[store_stats() is a reader; the NONSTORE counter; a failed writer changes nothing]\n");
  tdir_t d;
  tdir_new(&d, "review");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 6; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  /* L1 */
  store_stats_t ss;
  g_stats_in_section = false;
  store_test_in_stats = in_stats_hook;
  store_stats(s, &ss);
  store_test_in_stats = NULL;
  CHECK(g_stats_in_section);
  /* L8: records that make the memory of a zone of the heap directory (a secondary, a catalog consumer) are counted apart; known + stored still count them */
  uint32_t z1 = STORE_NONE, z2 = STORE_NONE;
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.flags = STORE_F_NONSTORE;
  m.source = 0;
  CHECK_EQ(store_set_known(s, 0, "ns1.sec.test", 12, &m, &z1), 0);
  CHECK_EQ(store_set_known(s, 0, "ns2.sec.test", 12, &m, &z2), 0);
  store_stats(s, &ss);
  CHECK_EQ(ss.zones_nonstore, 2);
  CHECK_EQ(ss.zones_known, 2);
  CHECK_EQ(ss.zones_stored, 6);
  check_consistent(s, "nonstore 2");
  CHECK_EQ(store_set_flags(s, z1, 0, STORE_F_NONSTORE), 0);                 /* (a secondary that became a primary's record: the counter follows the flag) */
  store_stats(s, &ss);
  CHECK_EQ(ss.zones_nonstore, 1);
  CHECK_EQ(store_set_flags(s, z1, STORE_F_NONSTORE, 0), 0);
  CHECK_EQ(store_delete(s, z2), 0);
  store_stats(s, &ss);
  CHECK_EQ(ss.zones_nonstore, 1);
  check_consistent(s, "nonstore 1");
  /* the counter is in the journal and the superblock: a reopen without a clean stop (the journal is replayed) and with one (the superblock) says the same */
  CHECK_EQ(store_close(s), 0);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &ss);
    CHECK_EQ(ss.zones_nonstore, 1);
    check_consistent(s, "nonstore reopen");
    /* a writer that fails changes nothing and says why; the others work */
    uint32_t z = find_i(s, 0, 3);
    store_zone_t before, after;
    CHECK_EQ(store_zone_get(s, z, &before), 0);
    store_test_write_fault = fault_enospc_set_stamp;
    CHECK_EQ(store_set_stamp(s, z, 77, 88, STORE_F_STALE, 0), -ENOSPC);
    CHECK_EQ(store_set_flags(s, z, STORE_F_STALE, 0), 0);
    store_test_write_fault = NULL;
    CHECK_EQ(store_zone_get(s, z, &after), 0);
    CHECK(after.stamp_gen == before.stamp_gen && after.stamp_time == before.stamp_time && (after.flags & STORE_F_STALE));
    check_consistent(s, "fault");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ================================================================================================================== */
/* 0.7 WP9 (S6): the cleaner, disk full, the scrub, nx, the open                                                        */
/* ================================================================================================================== */

/* the log lines of the store, kept */
typedef struct { int level; char msg[512]; } logline_t;
static logline_t g_logs[256];
static int g_nlogs;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static void log_cb(void *ctx, int level, const char *msg) {
  (void)ctx;
  pthread_mutex_lock(&g_log_mu);
  if (g_nlogs < 256) { g_logs[g_nlogs].level = level; snprintf(g_logs[g_nlogs].msg, sizeof(g_logs[g_nlogs].msg), "%s", msg); g_nlogs++; }
  pthread_mutex_unlock(&g_log_mu);
}
static int log_count(int level, const char *needle) {
  int n = 0;
  pthread_mutex_lock(&g_log_mu);
  for (int i = 0; i < g_nlogs; i++) if ((level < 0 || g_logs[i].level == level) && strstr(g_logs[i].msg, needle)) n++;
  pthread_mutex_unlock(&g_log_mu);
  return n;
}
static void log_clear(void) {
  pthread_mutex_lock(&g_log_mu);
  g_nlogs = 0;
  pthread_mutex_unlock(&g_log_mu);
}

static int count_files(const tdir_t *d, const char *prefix) {
  int n = 0;
  DIR *dp = opendir(d->path);
  if (!dp) return -1;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) if (strncmp(de->d_name, prefix, strlen(prefix)) == 0) n++;
  closedir(dp);
  return n;
}
static bool file_exists(const tdir_t *d, const char *name) {
  char p[700];
  struct stat st;
  fpath(d, name, p, sizeof(p));
  return stat(p, &st) == 0;
}
/* what the directory occupies on disk (blocks), the base of the "disk" the space tests make up */
static const char *g_fake_dir;
static int64_t g_fake_cap;
static int64_t dir_usage(const char *path) {
  int64_t used = 0;
  DIR *dp = opendir(path);
  if (!dp) return 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    if (de->d_name[0] == '.') continue;
    char p[1100];
    struct stat st;
    snprintf(p, sizeof(p), "%s/%s", path, de->d_name);
    if (stat(p, &st) == 0 && S_ISREG(st.st_mode)) used += (int64_t)st.st_size;      /* (the logical size: on ZFS st_blocks lags behind the writes until the transaction group is synced, and compression shrinks it; the sparse files of the store have a constant size that the base cancels) */
  }
  closedir(dp);
  return used;
}
static int64_t fake_fs_free(void) {
  int64_t f = g_fake_cap - dir_usage(g_fake_dir);
  return f < 0 ? 0 : f;
}

static void cmp_zone_fields(const store_zone_t *a, const store_zone_t *b, const char *what) {
  bool ok = a->zid == b->zid && a->state == b->state && a->klen == b->klen && a->view == b->view && a->flags == b->flags && a->source == b->source && a->img_len == b->img_len &&
            a->serial == b->serial && a->settings == b->settings && a->source_id == b->source_id && a->stamp_gen == b->stamp_gen && a->stamp_time == b->stamp_time &&
            memcmp(a->digest, b->digest, STORE_DIGEST_LEN) == 0 && strcmp(a->name, b->name) == 0;
  if (!ok) printf("  zone %s: fields differ (%s)\n", a->name, what);
  CHECK(ok);
}

/* a store with `n` zones, most of them replaced a few times and some deleted: the early segments are mostly dead.  ver[i] = the version a zone has now (0 = deleted). */
static void fill_dead(store_t *s, uint32_t n, uint64_t *ver) {
  for (uint32_t i = 0; i < n; i++) { CHECK_EQ(put_i(s, 0, i, 1, NULL), 0); ver[i] = 1; }
  for (uint32_t i = 0; i < n; i++) if (i % 3 != 0) { CHECK_EQ(put_i(s, 0, i, 2, NULL), 0); ver[i] = 2; }
  for (uint32_t i = 0; i < n; i++) if (i % 5 != 0) { CHECK_EQ(put_i(s, 0, i, 3, NULL), 0); ver[i] = 3; }
  for (uint32_t i = 0; i < n; i++) {
    if (i % 11 == 0) { char nm[160]; name_of(i, nm, sizeof(nm)); CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0); ver[i] = 0; }
  }
}

typedef struct { store_zone_t z; uint8_t *img; size_t len; } snap_t;
static snap_t *snapshot_zones(store_t *s, uint32_t n, const uint64_t *ver) {
  snap_t *sn = calloc(n, sizeof(*sn));
  for (uint32_t i = 0; i < n; i++) {
    if (!ver[i]) continue;
    store_read_lock();
    uint32_t z = find_i(s, 0, i);
    store_img_t im;
    if (z != STORE_NONE && store_zone_get(s, z, &sn[i].z) == 0 && sn[i].z.state == STORE_STATE_STORED && store_image_read(s, z, &im) == 0) {
      sn[i].img = malloc(im.len);
      memcpy(sn[i].img, im.data, im.len);
      sn[i].len = im.len;
      store_img_release(s, &im);
    } else CHECK(0);
    store_read_unlock();
  }
  return sn;
}
/* every zone as it was: same zone id, same fields (not the place), same image bytes */
static void verify_snapshot(store_t *s, uint32_t n, const uint64_t *ver, const snap_t *sn, const char *what) {
  for (uint32_t i = 0; i < n; i++) {
    store_read_lock();
    uint32_t z = find_i(s, 0, i);
    if (!ver[i]) { CHECK_EQ(z, STORE_NONE); store_read_unlock(); continue; }
    store_zone_t zi;
    store_img_t im;
    CHECK(z == sn[i].z.zid);
    if (z != STORE_NONE && store_zone_get(s, z, &zi) == 0) {
      store_zone_t a = zi, b = sn[i].z;
      a.loc = b.loc = 0;
      cmp_zone_fields(&a, &b, what);
      if (store_image_read(s, z, &im) == 0) {
        CHECK(im.len == sn[i].len && memcmp(im.data, sn[i].img, im.len) == 0);
        store_img_release(s, &im);
      } else { printf("  zone %u: no image (%s)\n", i, what); CHECK(0); }
    } else { printf("  zone %u missing (%s)\n", i, what); CHECK(0); }
    store_read_unlock();
  }
}
static void free_snapshot(snap_t *sn, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) free(sn[i].img);
  free(sn);
}

static void test_compact(int mode) {
  printf("[cleaner: %s mode]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "compact");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 500 };
  uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  fill_dead(s, N, ver);
  CHECK_EQ(store_commit(s), 0);
  store_stats_t st0, st1, st2;
  store_stats(s, &st0);
  int files0 = count_files(&d, "seg.");
  uint64_t dead0 = st0.seg_used_bytes - st0.seg_live_bytes;
  CHECK(st0.compact_candidates >= 3);
  CHECK(st0.compact_dead_bytes > st0.seg_used_bytes / 2);
  snap_t *sn = snapshot_zones(s, N, ver);
  store_compact_report_t rep, tot;
  memset(&tot, 0, sizeof(tot));
  for (int k = 0; k < 40; k++) {
    CHECK_EQ(store_compact(s, 0, true, &rep), 0);
    tot.moved_records += rep.moved_records;
    tot.moved_bytes += rep.moved_bytes;
    tot.segs_freed += rep.segs_freed;
    tot.bad_records += rep.bad_records;
    if (!rep.moved_records && !rep.segs_freed) break;
  }
  store_stats(s, &st1);
  int files1 = count_files(&d, "seg.");
  printf("  %" PRIu64 " records (%" PRIu64 " bytes) moved, %u segments freed: %d -> %d segment files, dead %" PRIu64 " -> %" PRIu64 " of %" PRIu64 " -> %" PRIu64 " bytes\n", tot.moved_records,
         tot.moved_bytes, tot.segs_freed, files0, files1, dead0, st1.seg_used_bytes - st1.seg_live_bytes, st0.seg_used_bytes, st1.seg_used_bytes);
  CHECK(tot.moved_records > 0);
  CHECK(tot.segs_freed >= 2);
  CHECK_EQ(tot.bad_records, 0);
  CHECK(files1 < files0);
  CHECK(st1.seg_used_bytes < st0.seg_used_bytes);
  CHECK((st1.seg_used_bytes - st1.seg_live_bytes) * 100 / st1.seg_used_bytes < dead0 * 100 / st0.seg_used_bytes);
  CHECK_EQ(st1.seg_live_bytes, st0.seg_live_bytes);                         /* what was live is live: moved, not changed */
  CHECK_EQ(st1.zones_stored, st0.zones_stored);
  CHECK(st1.compact_segs_freed == tot.segs_freed && st1.compact_moved_records == tot.moved_records);
  CHECK_EQ(st1.seg_draining, 0);
  CHECK(st1.seg_free_numbers >= 1);
  verify_snapshot(s, N, ver, sn, "after the cleaner");
  check_consistent(s, "after the cleaner");
  /* the freed segment numbers are used again: new zones do not raise the number of segments */
  for (uint32_t i = N; i < N + 150; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_stats(s, &st2);
  CHECK(st2.seg_count <= st1.seg_count);
  check_consistent(s, "numbers reused");
  CHECK_EQ(store_close(s), 0);
  /* a clean reopen, then a reopen of a store that was not closed */
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    verify_snapshot(s, N, ver, sn, "after a reopen");
    check_consistent(s, "reopen");
    store_stats(s, &st2);
    CHECK(!st2.recovery.rebuilt);
    CHECK_EQ(store_close(s), 0);
  }
  free_snapshot(sn, N);
  tdir_free(&d);
}

/* 0.7 review (store#4): the cleaner (COPY mode) cannot get the buffer for a record of its victim (no memory; an I/O error is the same): no record is taken for damaged, every zone keeps its
 * image, the cleaning stops and is made later; with memory again it works */
static void test_compact_nomem(void) {
  printf("[cleaner: no memory for the buffer of a record: nothing is taken for damaged]\n");
  tdir_t d;
  tdir_new(&d, "compactnm");
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_COPY;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 500 };
  uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  fill_dead(s, N, ver);
  CHECK_EQ(store_commit(s), 0);
  store_stats_t st0, st1;
  store_stats(s, &st0);
  snap_t *sn = snapshot_zones(s, N, ver);
  store_compact_report_t rep;
  atomic_store(&store_test_cl_nomem, true);
  CHECK_EQ(store_compact(s, 0, true, &rep), -ENOMEM);                         /* (the error of the read is the cleaner's answer: the victim is tried again later) */
  CHECK_EQ(rep.bad_records, 0);
  atomic_store(&store_test_cl_nomem, false);
  store_stats(s, &st1);
  CHECK_EQ(st1.zones_stored, st0.zones_stored);                              /* (no zone was made KNOWN: their images are there) */
  CHECK_EQ(st1.zones_known, st0.zones_known);
  verify_snapshot(s, N, ver, sn, "after the cleaner without memory");
  check_consistent(s, "after the cleaner without memory");
  uint64_t moved = 0;
  for (int k = 0; k < 40; k++) {                                             /* (memory again: the victims are cleaned; the one that failed waits a minute: a forced compact goes on with the others) */
    memset(&rep, 0, sizeof(rep));
    CHECK_EQ(store_compact(s, 0, true, &rep), 0);
    CHECK_EQ(rep.bad_records, 0);
    moved += rep.moved_records;
    if (!rep.moved_records && !rep.segs_freed) break;
  }
  CHECK(moved > 0);
  verify_snapshot(s, N, ver, sn, "after the cleaner");
  check_consistent(s, "after the cleaner");
  CHECK_EQ(store_close(s), 0);
  free_snapshot(sn, N);
  tdir_free(&d);
}

/* an image that an attached zone holds (MAP mode) pins its segment: the segment is not cleaned, not removed; one that is pinned after the cleaner has emptied it is not removed either */
static store_t *g_pin_store;
static store_img_t g_pin_img;
static uint32_t g_pin_seg, g_pin_zone;
static bool g_pin_taken;
static void pin_hook(store_t *s, uint32_t victim) {
  if (g_pin_taken) return;
  uint32_t cur = 0;
  store_zone_t zi;
  int r;
  store_read_lock();
  while ((r = store_iter(s, &cur, &zi)) != 0) {
    if (r < 0 || zi.state != STORE_STATE_STORED || (uint32_t)(zi.loc >> 36) != victim) continue;
    if (store_image_read(s, zi.zid, &g_pin_img) == 0) { g_pin_taken = true; g_pin_seg = victim; g_pin_zone = zi.zid; break; }
  }
  store_read_unlock();
}
static void test_compact_pinned(void) {
  printf("[cleaner: a segment that an attached image points into (MAP)]\n");
  tdir_t d;
  tdir_new(&d, "pin");
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_MAP;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 400 };
  uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  fill_dead(s, N, ver);
  CHECK_EQ(store_commit(s), 0);
  snap_t *sn = snapshot_zones(s, N, ver);
  /* 1. zone 15 is held: it is never replaced (15 % 3 == 0 and % 5 == 0), so its record lies in the first segment, which is almost all dead.  That segment is not cleaned while it is held. */
  uint32_t z15 = find_i(s, 0, 15);
  store_zone_t zi;
  CHECK_EQ(store_zone_get(s, z15, &zi), 0);
  uint32_t seg15 = (uint32_t)(zi.loc >> 36);
  store_read_lock();
  store_img_t held;
  CHECK_EQ(store_image_read(s, z15, &held), 0);
  store_read_unlock();
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.seg_pinned >= 1);
  CHECK(st.compact_candidates >= 2);
  char nm[32];
  snprintf(nm, sizeof(nm), "seg.%u", seg15);
  for (int k = 0; k < 10; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  CHECK(file_exists(&d, nm));
  CHECK_EQ(store_zone_get(s, z15, &zi), 0);
  CHECK_EQ((uint32_t)(zi.loc >> 36), seg15);                              /* not moved: its segment is pinned */
  CHECK(held.len == sn[15].len && memcmp(held.data, sn[15].img, held.len) == 0);
  verify_snapshot(s, N, ver, sn, "while a segment is pinned");
  check_consistent(s, "pinned");
  store_stats(s, &st);
  uint64_t freed_pinned = st.compact_segs_freed;
  store_img_release(s, &held);
  for (int k = 0; k < 10; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  store_stats(s, &st);
  CHECK(st.compact_segs_freed > freed_pinned);
  CHECK_EQ(store_zone_get(s, z15, &zi), 0);
  CHECK((uint32_t)(zi.loc >> 36) != seg15);                               /* cleaned and removed once it was let go */
  verify_snapshot(s, N, ver, sn, "after the pin ended");
  /* 2. the image is taken while the cleaner works on the segment: the segment is empty afterwards, and stays until the image is released */
  for (uint32_t i = 0; i < N; i++) if (ver[i]) { CHECK_EQ(put_i(s, 0, i, 9, NULL), 0); ver[i] = 9; }       /* (everything is dead again: the next segments are mostly dead) */
  for (uint32_t i = 0; i < N; i++) if (ver[i] && i % 4 != 0) { CHECK_EQ(put_i(s, 0, i, 10, NULL), 0); ver[i] = 10; }
  free_snapshot(sn, N);
  sn = snapshot_zones(s, N, ver);
  g_pin_taken = false;
  g_pin_store = s;
  store_test_cleaner_step = pin_hook;
  store_stats(s, &st);
  uint64_t freed0 = st.compact_segs_freed;
  CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  store_test_cleaner_step = NULL;
  CHECK(g_pin_taken);
  if (g_pin_taken) {
    char pn[32];
    snprintf(pn, sizeof(pn), "seg.%u", g_pin_seg);
    store_stats(s, &st);
    CHECK(st.compact_moved_records > 0);
    for (int k = 0; k < 5; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
    CHECK(file_exists(&d, pn));                                          /* emptied, and still there: the image is held */
    store_stats(s, &st);
    CHECK(st.seg_draining >= 1);
    CHECK(st.seg_pinned >= 1);
    CHECK(st.compact_pinned_skips >= 1);
    uint64_t freed_before_release = st.compact_segs_freed;
    uint32_t zz = g_pin_zone;
    const uint8_t *before = g_pin_img.data;
    CHECK(((uintptr_t)before % STORE_IMAGE_ALIGN) == 0);
    store_zone_t cz;
    CHECK_EQ(store_zone_get(s, zz, &cz), 0);
    CHECK((uint32_t)(cz.loc >> 36) != g_pin_seg);                         /* the zone itself is at another place now */
    uint64_t v = 0;
    CHECK(img_ok(g_pin_img.data, g_pin_img.len, (uint32_t)(((const uint32_t *)g_pin_img.data)[0]), &v));     /* the held bytes are intact */
    store_img_release(s, &g_pin_img);
    for (int k = 0; k < 5; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
    store_stats(s, &st);
    CHECK(st.compact_segs_freed > freed_before_release);
    CHECK(st.compact_segs_freed > freed0);
    CHECK_EQ(st.seg_draining, 0);
  }
  verify_snapshot(s, N, ver, sn, "after the pinned segment was removed");
  check_consistent(s, "pinned 2");
  free_snapshot(sn, N);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* 0.7 (CI flake row 53): store_put_stage() writes the image of the next put ahead of the caller's lock.  The put of the same name, meta and image goes on from the written record (stage_used, no second
 * write); a put that is another one drops the stage and writes its own (stage_mismatches); no put at all (store_put_unstage(), stage_unused) and a caller that gave the stage up because its lock stayed
 * taken (store_put_stage_giveup(), stage_fallbacks) release ap_mu: the next put of any thread passes.  The store stays consistent through all of them. */
static void test_stage(void) {
  printf("[stage: an image written ahead of the caller's lock]\n");
  tdir_t d;
  tdir_new(&d, "stage");
  store_opts_t o;
  small_opts(&o);
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  char nm[160];
  name_of(7, nm, sizeof(nm));
  const size_t nlen = strlen(nm);
  store_stats_t a, b;
  store_stats(s, &a);
  size_t n2 = img_len(7, 2), n3 = img_len(7, 3);
  uint8_t *i2 = malloc(n2), *i3 = malloc(n3);
  img_fill(i2, n2, 7, 2);
  img_fill(i3, n3, 7, 3);
  const store_meta_t m2 = meta_of(7, 2), m3 = meta_of(7, 3);
  CHECK(!store_put_staged());
  /* a stage and the put it is for */
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m2, i2, n2), 1);
  CHECK(store_put_staged());
  CHECK_EQ(store_put(s, 0, nm, nlen, &m2, i2, n2, NULL), 0);
  CHECK(!store_put_staged());
  store_stats(s, &b);
  CHECK(b.stage_staged == a.stage_staged + 1 && b.stage_used == a.stage_used + 1 && b.stage_mismatches == a.stage_mismatches && b.stage_unused == a.stage_unused);
  CHECK(b.image_prewrites == a.image_prewrites + 1 && b.image_prewrite_misses == a.image_prewrite_misses);      /* (the put did not write the image again) */
  /* a stage for one meta and a put with another: the stage is dropped, the put writes its own */
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m2, i2, n2), 1);
  CHECK_EQ(store_put(s, 0, nm, nlen, &m3, i3, n3, NULL), 0);
  CHECK(!store_put_staged());
  store_stats(s, &a);
  CHECK(a.stage_mismatches == b.stage_mismatches + 1 && a.stage_used == b.stage_used);
  /* a stage for another name: dropped too */
  char nm2[160];
  name_of(8, nm2, sizeof(nm2));
  const store_meta_t m83 = meta_of(8, 3);
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m3, i3, n3), 1);
  CHECK_EQ(store_put(s, 0, nm2, strlen(nm2), &m83, i3, n3, NULL), 0);
  store_stats(s, &b);
  CHECK(b.stage_mismatches == a.stage_mismatches + 1);
  /* no put follows: unstage; a second stage while one is pending is refused (no stage is made twice) */
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m3, i3, n3), 1);
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m3, i3, n3), 0);
  store_put_unstage();
  CHECK(!store_put_staged());
  store_put_unstage();                                                                                  /* (nothing staged: nothing happens) */
  CHECK_EQ(put_i(s, 0, 9, 4, NULL), 0);                                                                 /* (ap_mu is free) */
  /* the caller gave the stage up on its lock */
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m3, i3, n3), 1);
  store_put_stage_giveup();
  store_put_stage_giveup();                                                                             /* (no stage: nothing counted) */
  CHECK(!store_put_staged());
  CHECK_EQ(store_put(s, 0, nm, nlen, &m3, i3, n3, NULL), 0);
  store_stats(s, &a);
  CHECK(a.stage_unused == b.stage_unused + 2 && a.stage_fallbacks == b.stage_fallbacks + 1 && a.stage_staged == b.stage_staged + 2);
  /* no stage for a zone that is not there (the record is made inside the mutex), a name that is too long or an image of no bytes */
  CHECK_EQ(store_put_stage(s, 0, "new.zone.test", 13, &m2, i2, n2), 0);
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, &m2, i2, 0), 0);
  CHECK_EQ(store_put_stage(s, 0, nm, STORE_NAME_MAX + 1, &m2, i2, n2), 0);
  CHECK_EQ(store_put_stage(s, 0, nm, nlen, NULL, i2, n2), 0);
  CHECK_EQ(store_put_stage(NULL, 0, nm, nlen, &m2, i2, n2), 0);
  CHECK(!store_put_staged());
  check_consistent(s, "stage");
  free(i2);
  free(i3);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* a store whose zones are all replaced again and again has one big open segment that is almost all dead: it is closed and cleaned (a segment of 8 MiB, 200 zones, 150 rounds) */
/* late: the thread that makes the next segment's file ahead is held (the hook, site 2) until the writer has filled the first segment and made the second itself, as a loaded host or a
 * slow disk can hold it: the segment numbers are then 3 with one free, deterministically (without the hook the thread is usually in time: 2) */
static _Atomic int g_open_seg_release, g_open_seg_held;
static void open_seg_hold_hook(store_t *s, int site) {
  (void)s;
  if (site != 2) return;
  atomic_store(&g_open_seg_held, 1);
  for (int i = 0; i < 20000 && !atomic_load(&g_open_seg_release); i++) usleep(1000);
}
static void test_compact_open_segment(bool late) {
  printf("[cleaner: the open segment is the dead one%s]\n", late ? ", the next segment made ahead too late" : "");
  tdir_t d;
  tdir_new(&d, "copen");
  store_opts_t o;
  small_opts(&o);
  o.seg_size = 8u << 20;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  if (late) {
    atomic_store(&g_open_seg_release, 0);
    atomic_store(&g_open_seg_held, 0);
    atomic_store(&store_test_ahead_hook, open_seg_hold_hook);
  }
  bool waited_hold = false;
  for (int round = 1; round <= 60; round++) {
    for (uint32_t i = 0; i < 200; i++) CHECK_EQ(put_i(s, 0, i, (uint64_t)round, NULL), 0);
    if (late && !waited_hold) {
      store_stats_t mid;
      store_stats(s, &mid);
      if (mid.seg_used_bytes >= o.seg_size / 2) {
        /* Wait until kd-flseg has claimed the next segment number (PRE_BUSY) and entered the hook before the first segment fills. */
        for (int w = 0; w < 5000 && !atomic_load(&g_open_seg_held); w++) usleep(1000);
        waited_hold = true;
      }
    }
  }
  store_stats_t st;
  store_stats(s, &st);
  if (late) {
    if (!(st.seg_count == 3 && st.seg_free_numbers == 1))
      printf("  (late: seg_count=%u seg_free_numbers=%u held=%d)\n", st.seg_count, st.seg_free_numbers, atomic_load(&g_open_seg_held));
    CHECK(st.seg_count == 3 && st.seg_free_numbers == 1);
    atomic_store(&g_open_seg_release, 1);
    atomic_store(&store_test_ahead_hook, NULL);
  }
  /* The segments in use: 1 or 2 (about 9 MB written into segments of 8 MiB).  Not seg_count: it is the highest segment number made, and the thread that makes the next segment's file
   * ahead (seg_pre_make(), asked at half full) may still hold number 2 when the first segment is full; seg_place() then takes number 3 and leaves 2 free (flake row 120: seg_count
   * 3, one free number, on a loaded host).  The number does not matter to the cleaner or the readers; what the test is about is the data in one or two segments. */
  const uint32_t in_use = st.seg_count - st.seg_free_numbers;
  if (st.seg_count > 2) printf("  (segment numbers %u, free numbers %u: the next segment was being made ahead when the first one was full)\n", st.seg_count, st.seg_free_numbers);
  CHECK(st.seg_count <= 3 && (in_use == 2 || in_use == 1));
  uint64_t used0 = st.seg_used_bytes;
  CHECK(st.seg_used_bytes > 4u << 20);
  for (int k = 0; k < 4; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  store_stats(s, &st);
  printf("  segments used %" PRIu64 " -> %" PRIu64 " bytes, live %" PRIu64 ", freed %" PRIu64 "\n", used0, st.seg_used_bytes, st.seg_live_bytes, st.compact_segs_freed);
  CHECK(st.seg_used_bytes < used0 / 4);
  CHECK(st.compact_segs_freed >= 1);
  for (uint32_t i = 0; i < 200; i++) CHECK(verify_i(s, 0, i, 60));
  check_consistent(s, "open segment cleaned");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* the tick does it by itself, at a rate */
static void test_compact_tick(void) {
  printf("[cleaner: by itself from the tick]\n");
  tdir_t d;
  tdir_new(&d, "ctick");
  store_opts_t o;
  small_opts(&o);
  o.seg_size = 64u << 10;
  o.scrub_interval_s = UINT32_MAX;
  o.checkpoint_interval_ms = 10;
  o.compact_rate = 256u << 10;                                          /* 256 KiB a second */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 400 };
  uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  fill_dead(s, N, ver);
  store_stats_t st;
  store_stats(s, &st);
  uint64_t freed0 = st.compact_segs_freed, used0 = st.seg_used_bytes;
  uint64_t t0 = now_ms();
  while (now_ms() - t0 < 15000) {
    CHECK_EQ(store_tick(s), 0);
    store_stats(s, &st);
    if (st.compact_segs_freed >= freed0 + 3 && st.seg_draining == 0 && st.compact_candidates == 0) break;
    usleep(20000);
  }
  store_stats(s, &st);
  printf("  %" PRIu64 " segments freed in %" PRIu64 " ms by the tick, %" PRIu64 " bytes moved, used %" PRIu64 " -> %" PRIu64 "\n", st.compact_segs_freed - freed0, now_ms() - t0, st.compact_moved_bytes,
         used0, st.seg_used_bytes);
  CHECK(st.compact_segs_freed >= freed0 + 3);
  CHECK(st.seg_used_bytes < used0);
  for (uint32_t i = 0; i < N; i++) if (ver[i]) CHECK(verify_i(s, 0, i, ver[i]));
  check_consistent(s, "tick");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* long names: the space of deleted zones comes back */
static void test_nx_reclaim(void) {
  printf("[nx: the names of deleted zones are given back]\n");
  tdir_t d;
  tdir_new(&d, "nx");
  store_opts_t o;
  small_opts(&o);
  o.nx_reclaim_min = 4096;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 600 };
  uint32_t idx[N];
  for (uint32_t k = 0; k < N; k++) { idx[k] = 3 + 7 * k; CHECK_EQ(put_i(s, 0, idx[k], 1, NULL), 0); }       /* (every i % 7 == 3 has a name of 68 octets) */
  store_stats_t st0, st1;
  store_stats(s, &st0);
  CHECK_EQ(st0.nx_dead, 0);
  CHECK(st0.nx_used >= N * 60);
  for (uint32_t k = 0; k < N; k++) {
    if (k % 4 == 0) continue;
    char nm[160];
    name_of(idx[k], nm, sizeof(nm));
    CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
  }
  store_stats(s, &st0);
  CHECK(st0.nx_dead * 2 > st0.nx_used);
  store_compact_report_t rep;
  CHECK_EQ(store_compact(s, 0, false, &rep), 0);
  store_stats(s, &st1);
  printf("  nx %" PRIu64 " used / %" PRIu64 " dead -> %" PRIu64 " / %" PRIu64 " (%" PRIu64 " bytes given back)\n", st0.nx_used, st0.nx_dead, st1.nx_used, st1.nx_dead, rep.nx_reclaimed);
  CHECK_EQ(st1.nx_dead, 0);
  CHECK_EQ(rep.nx_reclaimed, st0.nx_dead);
  CHECK_EQ(st1.nx_used, st0.nx_used - st0.nx_dead);
  CHECK_EQ(st1.nx_reclaims, 1);
  store_read_lock();
  for (uint32_t k = 0; k < N; k++) {
    if (k % 4 != 0) { CHECK_EQ(find_i(s, 0, idx[k]), STORE_NONE); continue; }
    uint32_t z = find_i(s, 0, idx[k]);
    store_zone_t zi;
    char nm[160];
    name_of(idx[k], nm, sizeof(nm));
    CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && strcmp(zi.name, nm) == 0);
  }
  store_read_unlock();
  for (uint32_t k = 0; k < N; k += 4) CHECK(verify_i(s, 0, idx[k], 1));
  check_consistent(s, "nx reclaimed");
  /* new long names go after the live ones; a reopen and a rebuild see the same */
  for (uint32_t k = 0; k < 50; k++) CHECK_EQ(put_i(s, 0, 3 + 7 * (N + k), 1, NULL), 0);
  check_consistent(s, "nx after new names");
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  o.force_rebuild = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (uint32_t k = 0; k < N; k += 4) CHECK(verify_i(s, 0, idx[k], 1));
    check_consistent(s, "nx rebuilt");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ---- the cleaner and eight readers, writers, attach / detach cycles (the TSan case) ---- */

typedef struct {
  store_t *s;
  _Atomic int stop;
  _Atomic long lookups, held, errors;
  _Atomic long errk[8];
  uint32_t n;
  int mode;
} cc_t;
static void *cc_reader(void *arg) {
  cc_t *c = arg;
  uint64_t rng = 0x1234567ull + (uint64_t)(uintptr_t)&rng;
  store_img_t held[4];
  uint32_t held_i[4];
  int nheld = 0;
  while (!atomic_load(&c->stop)) {
    rng = mix64(rng);
    uint32_t i = (uint32_t)(rng % c->n);
    store_read_lock();
    char nm[160];
    name_of(i, nm, sizeof(nm));
    uint32_t z = store_find(c->s, 0, nm, strlen(nm));
    if (z != STORE_NONE) {
      store_zone_t zi;
      int r = store_zone_get(c->s, z, &zi);
      if (r == 0) {
        if (strcmp(zi.name, nm) != 0 && zi.zid == z) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[0], 1); }      /* (the zone id may have been reused for another zone: then find() would not have found it) */
        if (zi.state == STORE_STATE_STORED) {
          store_img_t im;
          r = store_image_read(c->s, z, &im);
          if (r == 0) {
            uint64_t v;
            if (!img_ok(im.data, im.len, i, &v)) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[1], 1); }
            if (c->mode == STORE_MODE_MAP && (rng >> 40) % 8 == 0 && nheld < 4) { held[nheld] = im; held_i[nheld++] = i; atomic_fetch_add(&c->held, 1); }
            else store_img_release(c->s, &im);
          } else if (r == -EBADMSG) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[2], 1); }
        }
      } else if (r == -EBADMSG) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[3], 1); }
    }
    atomic_fetch_add(&c->lookups, 1);
    store_read_unlock();
    if ((rng >> 33) % 8 == 0) sched_yield();
    if (nheld && (rng >> 20) % 4 == 0) {              /* detach: the held image is still what it was, and is let go */
      nheld--;
      uint64_t v;
      if (!img_ok(held[nheld].data, held[nheld].len, held_i[nheld], &v)) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[4], 1); }
      store_img_release(c->s, &held[nheld]);
    }
  }
  while (nheld--) store_img_release(c->s, &held[nheld]);
  return NULL;
}
static void *cc_cleaner(void *arg) {
  cc_t *c = arg;
  while (!atomic_load(&c->stop)) {
    if (store_compact(c->s, 64u << 10, true, NULL) != 0) { atomic_fetch_add(&c->errors, 1); atomic_fetch_add(&c->errk[5], 1); }
    (void)store_tick(c->s);
    usleep(2000);
  }
  return NULL;
}
static void test_compact_conc(int mode) {
  printf("[cleaner + readers + a writer + attach / detach, %s]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "cconc");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.nx_reclaim_min = 2048;
  o.scrub_interval_s = UINT32_MAX;
  o.sync_policy = STORE_SYNC_NONE;
  o.checkpoint_interval_ms = 50;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 400 };
  static uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  for (uint32_t i = 0; i < N; i++) { CHECK_EQ(put_i(s, 0, i, 1, NULL), 0); ver[i] = 1; }
  cc_t c;
  memset(&c, 0, sizeof(c));
  c.s = s;
  c.n = N;
  c.mode = mode;
  pthread_t rt[4], ct;
  for (int t = 0; t < 4; t++) pthread_create(&rt[t], NULL, cc_reader, &c);
  pthread_create(&ct, NULL, cc_cleaner, &c);
  uint64_t t0 = now_ms(), rng = 77, k = 0, wops = UNDER_TSAN ? 4000 : 8000;
  while ((k < wops || now_ms() - t0 < 1500) && now_ms() - t0 < 90000) {          /* (a number of writes, not a time: on a loaded host the readers would starve the writer) */
    rng = mix64(rng);
    uint32_t i = (uint32_t)((rng >> 8) % N);
    uint32_t sel = (uint32_t)(rng % 100);
    k++;
    if (sel < 70) { CHECK_EQ(put_i(s, 0, i, k + 1, NULL), 0); ver[i] = k + 1; }
    else if (sel < 85) {
      char nm[160];
      name_of(i, nm, sizeof(nm));
      CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), ver[i] ? 0 : -ENOENT);
      ver[i] = 0;
    } else if (sel < 92) {
      char nm[160];
      name_of(i, nm, sizeof(nm));
      store_meta_t m = meta_of(i, k + 1);
      CHECK_EQ(store_set_known(s, 0, nm, strlen(nm), &m, NULL), 0);
      ver[i] = k + 1;                                                       /* (known: no image) */
    } else {
      (void)store_commit(s);
    }
  }
  atomic_store(&c.stop, 1);
  for (int t = 0; t < 4; t++) pthread_join(rt[t], NULL);
  pthread_join(ct, NULL);
  store_stats_t st;
  store_stats(s, &st);
  printf("  %ld lookups, %ld images held, %" PRIu64 " writes, cleaner: %" PRIu64 " records moved, %" PRIu64 " segments freed, nx %" PRIu64 " reclaims; errors %ld\n", atomic_load(&c.lookups),
         atomic_load(&c.held), k, st.compact_moved_records, st.compact_segs_freed, st.nx_reclaims, atomic_load(&c.errors));
  for (int e = 0; e < 8; e++) if (atomic_load(&c.errk[e])) printf("    error kind %d: %ld\n", e, atomic_load(&c.errk[e]));
  CHECK_EQ(atomic_load(&c.errors), 0);
  CHECK(st.compact_moved_records > 0);
  CHECK(st.compact_segs_freed > 0);
  CHECK(atomic_load(&c.lookups) > 1000);
  for (int e = 0; e < 5; e++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  check_consistent(s, "cleaner under load");
  /* the writer's model is the truth (versions as written; a KNOWN zone was last written by set_known) */
  for (uint32_t i = 0; i < N; i++) {
    uint32_t z = find_i(s, 0, i);
    if (!ver[i]) { CHECK_EQ(z, STORE_NONE); continue; }
    store_zone_t zi;
    store_read_lock();
    CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.stamp_gen == ver[i]);
    if (z != STORE_NONE && zi.state == STORE_STATE_STORED) CHECK(verify_i(s, 0, i, ver[i]));
    store_read_unlock();
  }
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- free space: the cleaner makes room, then the KNOWN fallback ---- */

static void test_space(int mode) {
  printf("[space: the reserve, the cleaner in a hurry, the fallback without an image, the way back (%s)]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "space");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.journal_max_bytes = 64u << 10;                                      /* (the journal is part of what the disk holds: it is cut often) */
  log_clear();
  store_t *s = NULL;
  atomic_store(&store_test_no_flusher, true);                            /* (the free space is measured at the checkpoints: made by the writer after its call, in the order of the puts, not by the flusher at its own time) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  atomic_store(&store_test_no_flusher, false);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_checkpoint(s);
  int64_t base = dir_usage(d.path);
  g_fake_dir = d.path;
  g_fake_cap = base + (1800u << 10);
  store_test_fs_free = fake_fs_free;
  atomic_store(&store_test_jr_floor, 0);                                 /* (0.7: the journal's own floor, jr_floor(), is tested in test_jr_space(); here the thresholds of the reserve alone) */
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.reserve_bytes, 256u << 10);
  /* 1. every round replaces every zone: 300 zones of about 800 bytes, 240 KB a round; the "disk" holds 1800 KB less the reserve.  The cleaner makes the room each time, nothing is refused. */
  enum { M = 300 };
  uint64_t v = 0;
  for (int round = 1; round <= 30; round++) {
    for (uint32_t i = 0; i < M; i++) {
      v = (uint64_t)round;
      int r = put_i(s, 0, i, v, NULL);
      if (r != 0) { printf("  round %d zone %u: put %d\n", round, i, r); CHECK_EQ(r, 0); round = 99; break; }
    }
  }
  store_stats(s, &st);
  printf("  30 rounds of %d zones: %" PRIu64 " segments freed, %" PRIu64 " bytes moved, degraded puts %" PRIu64 ", ENOSPC events %" PRIu64 ", free now %" PRIu64 "\n", M, st.compact_segs_freed, st.compact_moved_bytes,
         st.degraded_puts, st.enospc_events, st.fs_free_bytes);
  CHECK(st.compact_segs_freed >= 5);
  CHECK_EQ(st.degraded_puts, 0);
  CHECK(st.enospc_events > 0);
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC));
  CHECK(st.space_level < 2);                                             /* (not degraded; "low" is what the free space was at the last checkpoint, which runs on the flusher now: about 400 KB of 1800 KB free is low) */
  for (uint32_t i = 0; i < M; i++) CHECK(verify_i(s, 0, i, 30));
  check_consistent(s, "space 1");
  CHECK_EQ(log_count(3, "no room"), 0);
  /* 2. distinct zones: nothing to clean, the disk fills up: the zones are kept without an image (the put succeeds), the ERROR is said once */
  log_clear();
  uint32_t first_known = 0;
  uint32_t nz = 0;
  for (uint32_t i = 1000; i < 1000 + 3000; i++) {
    CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    nz++;
    store_zone_t zi;
    store_read_lock();
    uint32_t z = find_i(s, 0, i);
    if (z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.state == STORE_STATE_KNOWN && !first_known) first_known = i;
    store_read_unlock();
    if (first_known && i > first_known + 40) break;
  }
  store_stats(s, &st);
  printf("  the first zone kept without an image: %u (after %u puts); degraded puts %" PRIu64 ", free %" PRIu64 " of reserve %" PRIu64 "\n", first_known, nz, st.degraded_puts, st.fs_free_bytes, st.reserve_bytes);
  CHECK(first_known != 0);
  CHECK(st.degraded_puts >= 20);
  CHECK(st.enospc_events >= st.degraded_puts);
  CHECK_EQ(log_count(3, "no room for zone images"), 1);                    /* once: the degraded state began (degraded_begin() says it) */
  /* the state now: still degraded, or it ended since the last degraded put (room can come back between the puts and this read, see below: CI flake row 106, 26 degraded
   * puts and the state over at this store_stats()); then the end was said and every mark of the state went with it */
  for (int k = 0; k < 20; k++) {                                         /* (an end that runs on another thread now: its marks and its line are not one step; up to 2 s for them) */
    const bool deg = (st.state & STORE_ST_DEGRADED_NOSPC) && st.space_level == 2 && st.degraded_since_unix != 0;
    const bool ended = !(st.state & STORE_ST_DEGRADED_NOSPC) && st.space_level != 2 && st.degraded_since_unix == 0 && log_count(5, "there is room again") >= 1;
    if (deg || ended) break;
    usleep(100000);
    store_stats(s, &st);
  }
  if (st.state & STORE_ST_DEGRADED_NOSPC) {
    CHECK_EQ(st.space_level, 2);
    CHECK(st.degraded_since_unix != 0);
  } else {
    printf("  (the room came back before the check: free %" PRIu64 ")\n", st.fs_free_bytes);
    CHECK(log_count(5, "there is room again") >= 1);
    CHECK(st.space_level != 2);
    CHECK_EQ(st.degraded_since_unix, 0);
  }
  /* the zones before it are stored and served; every zone after it has its record (name, version), without an image or, when room came back meanwhile, with its image whole.  (Room
   * can come back between two puts: the journal files that a checkpoint cut are deleted, and the estimate of the free space is read again after a second or a megabyte, so on a
   * slow machine a later zone may fit again: what must not happen is a record with a wrong version or an image that is not the zone's.) */
  for (uint32_t i = 1000; i < first_known; i++) CHECK(verify_i(s, 0, i, 1));
  unsigned after_known = 0;
  for (uint32_t i = first_known; i < first_known + 40; i++) {
    store_zone_t zi;
    uint32_t z = find_i(s, 0, i);
    const bool rec = z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.serial == 1 && zi.stamp_gen == 1;
    CHECK(rec && ((zi.state == STORE_STATE_KNOWN && zi.img_len == 0) || (zi.state == STORE_STATE_STORED && verify_i(s, 0, i, 1))));
    after_known += rec && zi.state == STORE_STATE_KNOWN;
  }
  CHECK(after_known >= 20);                                               /* (most of them: the disk stays full) */
  /* a changed zone that is stored keeps its record and its image: the put is refused, and the store is (still) degraded */
  /* (the "disk" is made full again first: room may have come back meanwhile, as said above, and the put would store the image: CI flake row 20, free 304872 of a
   * reserve of 262144 when the put was made.  Half of the reserve free, and the estimate read now) */
  g_fake_cap = dir_usage(d.path) + (int64_t)(256u << 10) / 2;
  store_test_probe(s);
  store_stats_t before;
  store_stats(s, &before);
  CHECK_EQ(put_i(s, 0, 1005, 7, NULL), -ENOSPC);
  {
    store_zone_t zi;
    memset(&zi, 0, sizeof(zi));
    uint32_t z = find_i(s, 0, 1005);
    const bool got = z != STORE_NONE && store_zone_get(s, z, &zi) == 0;
    const bool kept = got && zi.state == STORE_STATE_STORED && zi.stamp_gen == 1 && zi.serial == 1 && verify_i(s, 0, 1005, 1);
    CHECK(kept);
    if (!kept) {
      store_stats(s, &st);
      printf("  zone 1005 after the put of version 7: %s, state %u, img_len %u, stamp_gen %" PRIu64 ", serial %u; free %" PRIu64 " of reserve %" PRIu64 ", degraded puts %" PRIu64 "\n",
             got ? "found" : "not found", (unsigned)zi.state, (unsigned)zi.img_len, (uint64_t)zi.stamp_gen, (unsigned)zi.serial, st.fs_free_bytes, st.reserve_bytes, st.degraded_puts);
    }
  }
  store_stats(s, &st);
  CHECK_EQ(st.seg_live_bytes, before.seg_live_bytes);
  CHECK_EQ(st.degraded_puts, before.degraded_puts + 1);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  check_consistent(s, "space 2");
  /* the recorded versions survive a restart */
  CHECK_EQ(store_close(s), 0);
  store_test_fs_free = NULL;
  o.create = false;
  atomic_store(&store_test_no_flusher, true);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  atomic_store(&store_test_no_flusher, false);
  if (!s) { tdir_free(&d); return; }
  g_fake_cap = dir_usage(d.path) + (int64_t)(256u << 10) / 2;           /* (the reopen starts a new journal, so the files are smaller now: the "disk" is made full again, half of the reserve free) */
  store_test_fs_free = fake_fs_free;
  check_consistent(s, "space reopen");
  {
    store_zone_t zi;
    uint32_t z = find_i(s, 0, first_known);
    CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.state == STORE_STATE_KNOWN);
    CHECK(verify_i(s, 0, 1005, 1));                                     /* (the image that the refused put left) */
  }
  /* the disk is still full: the first put of the new session is kept without an image (the checkpoint reads the free space; the new store would otherwise believe what it read at its open) */
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK_EQ(put_i(s, 0, 5000, 1, NULL), 0);
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, 1);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  /* while it lasts the line comes again from the tick, with nothing refused: every 10 minutes (here every ms, by the hook) */
  log_clear();
  atomic_store(&store_test_full_say_ms, 0);
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK_EQ(log_count(3, "no room for zone images"), 0);
  atomic_store(&store_test_full_say_ms, 1);
  for (int k = 0; k < 100 && log_count(3, "no room for zone images") < 2; k++) {
    store_tick(s);
    usleep(100000);
  }
  atomic_store(&store_test_full_say_ms, 0);
  store_stats(s, &st);
  printf("  the line of the full store: %d time(s) more with nothing refused\n", log_count(3, "no room for zone images"));
  CHECK(log_count(3, "no room for zone images") >= 2);
  CHECK(log_count(3, "Changes of the database are not taken until there is room; zones go on answering with what they have") >= 2);
  CHECK_EQ(st.degraded_puts, 1);
  /* 3. the way back: zones are deleted (the room comes from the cleaner), then a zone is stored again and the state ends */
  log_clear();
  unsigned ndel = 0;
  for (uint32_t i = 1000; i < first_known; i++) {
    if (i % 4 == 0) continue;
    char nm[160];
    name_of(i, nm, sizeof(nm));
    int dr;
    RETRY_NOSPC(dr, store_delete_name(s, 0, nm, strlen(nm)), CHECK_EQ(store_checkpoint(s), 0));     /* (the room comes from the cleaner and the checkpoints that cut the journal: on a loaded host they lag) */
    CHECK_EQ(dr, 0);
    if (dr) break;
    if (++ndel % 100 == 0) CHECK_EQ(store_checkpoint(s), 0);            /* (0.7: a delete's record needs room on the full disk too, and the journal is checked against the free
                                                                         * space before the record is taken: the checkpoints cut the journal files, as the flusher's would) */
  }
  for (int k = 0; k < 6; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
  CHECK_EQ(put_i(s, 0, first_known, 2, NULL), 0);
  store_stats(s, &st);
  CHECK(verify_i(s, 0, first_known, 2));
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC));
  CHECK_EQ(st.space_level, 0);
  CHECK(log_count(5, "there is room again") >= 1);
  CHECK_EQ(st.degraded_since_unix, 0);
  check_consistent(s, "space 3");
  /* 4. full again within the minute and over again: the beginning is not said a second time, and then neither is the end */
  log_clear();
  g_fake_cap = dir_usage(d.path) + (int64_t)(256u << 10) / 2;
  CHECK_EQ(store_checkpoint(s), 0);
  (void)put_i(s, 0, 5001, 1, NULL);
  store_stats(s, &st);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  CHECK_EQ(log_count(3, "no room for zone images"), 0);
  g_fake_cap = dir_usage(d.path) + (int64_t)(64u << 20);
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK_EQ(put_i(s, 0, 5002, 1, NULL), 0);
  store_stats(s, &st);
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC));
  CHECK_EQ(log_count(5, "there is room again"), 0);
  store_test_fs_free = NULL;
  atomic_store(&store_test_jr_floor, -1);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static _Atomic int g_fault_left;
static int fault_append(uint64_t reclen) {
  (void)reclen;
  return atomic_fetch_sub(&g_fault_left, 1) > 0 ? -ENOSPC : 0;
}
static void test_append_fault(void) {
  printf("[space: an append that fails at the write]\n");
  tdir_t d;
  tdir_new(&d, "afault");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  /* the write fails twice (the put and its retry after the cleaner): the zone keeps the image it has; a zone that has none is kept without one */
  atomic_store(&g_fault_left, 2);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_i(s, 0, 5, 2, NULL), -ENOSPC);
  store_test_append_fault = NULL;
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, 1);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  store_zone_t zi;
  uint32_t z = find_i(s, 0, 5);
  CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.state == STORE_STATE_STORED && zi.stamp_gen == 1);
  CHECK(verify_i(s, 0, 5, 1));
  CHECK(verify_i(s, 0, 6, 1));
  usleep(1100000);                                                       /* (the cleaner is tried again after a second) */
  atomic_store(&g_fault_left, 2);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_i(s, 0, 30, 1, NULL), 0);
  store_test_append_fault = NULL;
  {
    const uint32_t zn = find_i(s, 0, 30);
    CHECK(zn != STORE_NONE && store_zone_get(s, zn, &zi) == 0 && zi.state == STORE_STATE_KNOWN && zi.stamp_gen == 1);
  }
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, 2);
  /* a delete or a flag does not end it; an image that is stored does */
  CHECK_EQ(store_set_flags(s, z, STORE_F_NOTIFY_DUE, 0), 0);
  store_stats(s, &st);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  CHECK_EQ(put_i(s, 0, 5, 3, NULL), 0);
  store_stats(s, &st);
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC));
  CHECK(verify_i(s, 0, 5, 3));
  /* one failure only: the cleaner has nothing to free, the retry works (the cleaner is tried again after a second) */
  usleep(1100000);
  atomic_store(&g_fault_left, 1);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_i(s, 0, 7, 2, NULL), 0);
  store_test_append_fault = NULL;
  CHECK(verify_i(s, 0, 7, 2));
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, 2);
  check_consistent(s, "append fault");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* 0.7: store_put_ex(STORE_PUT_NO_DEGRADE) and store_set_digest() */
static int fault_set_digest(const char *op, uint32_t zid) {
  (void)zid;
  return strcmp(op, "set_digest") == 0 ? -EIO : 0;
}
static int put_ex_i(store_t *s, uint16_t view, uint32_t i, uint64_t ver, unsigned fl, uint32_t *zid) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  size_t n = img_len(i, ver);
  uint8_t *img = malloc(n);
  img_fill(img, n, i, ver);
  store_meta_t m = meta_of(i, ver);
  m.source_id = 0;
  int r = store_put_ex(s, view, nm, strlen(nm), &m, img, n, fl, zid);
  free(img);
  return r;
}
static void test_xfr_writers(void) {
  printf("[0.7 secondaries: store_put_ex(NO_DEGRADE) keeps the old record on a full disk; store_set_digest() by name, serial-checked]\n");
  tdir_t d;
  tdir_new(&d, "xfrw");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_ex_i(s, 0, i, 1, STORE_PUT_NO_DEGRADE, NULL), 0);
  store_stats_t st0, st;
  store_stats(s, &st0);
  /* 1. the disk fills up between the free-space check and the write, twice (the put and its retry after the cleaner): -ENOSPC, the old record and its image stay, not degraded */
  atomic_store(&g_fault_left, 2);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_ex_i(s, 0, 5, 2, STORE_PUT_NO_DEGRADE, NULL), -ENOSPC);
  store_test_append_fault = NULL;
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, st0.degraded_puts);
  CHECK(st.enospc_events > st0.enospc_events);
  CHECK(st.space_level < 2);
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC) || st.degraded_since_unix == 0);
  CHECK(verify_i(s, 0, 5, 1));
  CHECK_EQ(st.zones_stored, 20);
  /* a new zone that does not fit is not made at all */
  usleep(1100000);                                                          /* (the cleaner is tried again after a second) */
  atomic_store(&g_fault_left, 2);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_ex_i(s, 0, 50, 1, STORE_PUT_NO_DEGRADE, NULL), -ENOSPC);
  store_test_append_fault = NULL;
  CHECK(find_i(s, 0, 50) == STORE_NONE);
  check_consistent(s, "put_ex nospc");
  /* the same fault without the flag: the image stays too, and the store is degraded */
  usleep(1100000);
  atomic_store(&g_fault_left, 2);
  store_test_append_fault = fault_append;
  CHECK_EQ(put_ex_i(s, 0, 6, 2, 0, NULL), -ENOSPC);
  store_test_append_fault = NULL;
  store_stats(s, &st);
  CHECK_EQ(st.degraded_puts, st0.degraded_puts + 1);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  CHECK(verify_i(s, 0, 6, 1));
  CHECK_EQ(put_ex_i(s, 0, 6, 3, STORE_PUT_NO_DEGRADE, NULL), 0);         /* (room again: stored, the state ends) */
  CHECK(verify_i(s, 0, 6, 3));
  /* 2. store_set_digest(): digest, settings and flags change; the image, the stamp, the state stay */
  char nm[160];
  name_of(7, nm, sizeof(nm));
  uint8_t dg[STORE_DIGEST_LEN];
  for (int k = 0; k < STORE_DIGEST_LEN; k++) dg[k] = (uint8_t)(0xA0 + k);
  store_zone_t b, a;
  uint32_t z7 = find_i(s, 0, 7);
  CHECK_EQ(store_zone_get(s, z7, &b), 0);
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial, 4242, dg, STORE_F_XFR, 0), 0);
  CHECK_EQ(store_zone_get(s, z7, &a), 0);
  CHECK(memcmp(a.digest, dg, STORE_DIGEST_LEN) == 0 && a.settings == 4242 && (a.flags & STORE_F_XFR) && a.stamp_gen == b.stamp_gen && a.stamp_time == b.stamp_time && a.loc == b.loc &&
        a.state == STORE_STATE_STORED);
  CHECK(verify_i(s, 0, 7, 1));
  /* the name is folded */
  char up[160];
  snprintf(up, sizeof(up), "%s", nm);
  for (char *p = up; *p; p++) if (*p >= 'a' && *p <= 'z') *p = (char)(*p - 32);
  dg[0] = 0x11;
  CHECK_EQ(store_set_digest(s, 0, up, strlen(up), b.serial, 4242, dg, 0, STORE_F_XFR), 0);
  CHECK_EQ(store_zone_get(s, z7, &a), 0);
  CHECK(a.digest[0] == 0x11 && !(a.flags & STORE_F_XFR));
  /* another serial: -ESTALE, nothing changed; no such zone: -ENOENT; a fault: nothing changed */
  dg[0] = 0x22;
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial + 1, 1, dg, 0, 0), -ESTALE);
  CHECK_EQ(store_set_digest(s, 0, "nosuch.example.test", 19, 1, 1, dg, 0, 0), -ENOENT);
  CHECK_EQ(store_set_digest(s, 3, nm, strlen(nm), 1, 1, dg, 0, 0), -EINVAL);
  store_test_write_fault = fault_set_digest;
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial, 1, dg, 0, 0), -EIO);
  store_test_write_fault = NULL;
  CHECK_EQ(store_zone_get(s, z7, &a), 0);
  CHECK(a.digest[0] == 0x11 && a.settings == 4242);
  /* the REJECTED_NEW counter follows the flags it sets */
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial, 4242, dg, STORE_F_REJECTED_NEW, 0), 0);
  store_stats(s, &st);
  CHECK_EQ(st.zones_rejected, 1);
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial, 4242, dg, 0, STORE_F_REJECTED_NEW), 0);
  check_consistent(s, "set_digest");
  /* 3. M3: a zone id kept from a lookup, the zone deleted, the id given to another zone: a set_digest by the old name finds nothing and does not touch the other zone */
  uint32_t z9 = find_i(s, 0, 9);
  CHECK_EQ(store_delete(s, z9), 0);
  for (int k = 0; k < 200 && find_i(s, 0, 9) == STORE_NONE; k++) {          /* (the id comes back after the grace period of the delete) */
    uint32_t nz = STORE_NONE;
    CHECK_EQ(put_ex_i(s, 0, 300 + (uint32_t)k, 1, 0, &nz), 0);
    if (nz == z9) break;
    usleep(1000);
  }
  store_zone_t o9;
  const bool reused = store_zone_get(s, z9, &o9) == 0 && o9.state != STORE_STATE_FREE;
  CHECK(reused);
  name_of(9, nm, sizeof(nm));
  dg[0] = 0x33;
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), 1, 7, dg, STORE_F_XFR, 0), -ENOENT);
  store_zone_t o9b;
  CHECK_EQ(store_zone_get(s, z9, &o9b), 0);
  CHECK(reused && memcmp(o9b.digest, o9.digest, STORE_DIGEST_LEN) == 0 && o9b.settings == o9.settings && o9b.flags == o9.flags);
  /* 4. replay: the digest is in the journal (a reopen without a clean stop) */
  name_of(7, nm, sizeof(nm));
  dg[0] = 0x44;
  CHECK_EQ(store_set_digest(s, 0, nm, strlen(nm), b.serial, 99, dg, STORE_F_XFR, 0), 0);
  CHECK_EQ(store_commit(s), 0);
  check_consistent(s, "set_digest 2");
  CHECK_EQ(store_close(s), 0);
  s = NULL;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(store_zone_get(s, find_i(s, 0, 7), &a), 0);
    CHECK(a.digest[0] == 0x44 && a.settings == 99 && (a.flags & STORE_F_XFR));
    CHECK(verify_i(s, 0, 7, 1));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
  /* 5. kill -9 at every crash point of a store_set_digest() and a store_put_ex(): after the replay the record is the old one or the new one, whole */
  int runs = 0, olds = 0, news = 0, bad = 0;
  for (int which = 0; which < 2; which++) {
    for (long c = 1; c < 200 && !bad; c++) {
      tdir_t kd;
      tdir_new(&kd, "xfrk");
      store_opts_t ko;
      small_opts(&ko);
      ko.sync_policy = STORE_SYNC_EVERY;
      fflush(stdout);
      pid_t pid = fork();
      if (pid == 0) {
        store_t *ks = NULL;
        if (store_open(kd.fd, &ko, &ks) != 0) _exit(3);
        store_view_add(ks, "default");
        if (put_ex_i(ks, 0, 1, 1, STORE_PUT_NO_DEGRADE, NULL) != 0) _exit(4);
        char kn[160];
        name_of(1, kn, sizeof(kn));
        uint8_t kdg[STORE_DIGEST_LEN];
        memset(kdg, 0x5A, sizeof(kdg));
        store_test_crash_countdown = c;
        int r = which == 0 ? store_set_digest(ks, 0, kn, strlen(kn), 1, 77, kdg, STORE_F_XFR, 0) : put_ex_i(ks, 0, 1, 2, STORE_PUT_NO_DEGRADE, NULL);
        store_test_crash_countdown = 0;
        _exit(r == 0 ? 0 : 5);
      }
      int stt = 0;
      waitpid(pid, &stt, 0);
      const bool killed = WIFSIGNALED(stt);
      if (!killed) CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
      ko.create = false;
      store_t *ks = NULL;
      CHECK_EQ(store_open(kd.fd, &ko, &ks), 0);
      if (ks) {
        store_zone_t kz;
        const uint32_t z = find_i(ks, 0, 1);
        const bool got = z != STORE_NONE && store_zone_get(ks, z, &kz) == 0;
        if (!got) bad++;
        else if (which == 0) {
          const bool isnew = kz.digest[0] == 0x5A && kz.settings == 77 && (kz.flags & STORE_F_XFR);
          const bool isold = kz.digest[0] == (uint8_t)1 && kz.settings == 1 % 100 && !(kz.flags & STORE_F_XFR);
          if (!(isnew || isold) || !verify_i(ks, 0, 1, 1)) bad++;
          if (isnew) news++; else olds++;
        } else {
          if (verify_i(ks, 0, 1, 2)) news++;
          else if (verify_i(ks, 0, 1, 1)) olds++;
          else bad++;
        }
        check_consistent(ks, "xfr kill");
        CHECK_EQ(store_close(ks), 0);
      }
      tdir_free(&kd);
      runs++;
      if (!killed) break;
    }
  }
  printf("  kill -9 at each crash point (set_digest, put_ex): %d runs, %d old, %d new\n", runs, olds, news);
  CHECK_EQ(bad, 0);
  CHECK(olds > 0 && news > 0);
}

/* 0.7 (#203 review): a secondary's image that is larger than a segment gets a segment of its own (seg_place()), is stored with
 * store_put_ex(NO_DEGRADE) between small ones, read back whole and after a reopen; and kill -9 at every crash point of the put of its next version (as large) leaves the old version or the
 * new one, whole, with a consistent store.  (The 2 GiB limit is the caller's, dns_xfr_store.c put_image(): test_xfr_store.) */
static int put_big(store_t *s, uint32_t i, uint64_t ver, size_t n) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  uint8_t *img = malloc(n);
  if (!img) return -ENOMEM;
  img_fill(img, n, i, ver);
  store_meta_t m = meta_of(i, ver);
  m.source_id = 0;
  m.flags |= STORE_F_XFR;
  const int r = store_put_ex(s, 0, nm, strlen(nm), &m, img, n, STORE_PUT_NO_DEGRADE, NULL);
  free(img);
  return r;
}
/* 1: zone i holds version ver of n octets; 0: another version (of its own length); -1: neither (damaged, missing) */
static int big_is(store_t *s, uint32_t i, uint64_t ver, size_t n) {
  const uint32_t z = find_i(s, 0, i);
  store_img_t im;
  int res = -1;
  store_read_lock();
  if (z != STORE_NONE && store_image_read(s, z, &im) == 0) {
    uint64_t v = 0;
    if (im.len >= 16) memcpy(&v, (const uint8_t *)im.data + 8, 8);
    const size_t want = v == ver ? n : v == ver - 1 ? n - 4096 : 0;
    uint8_t *ref = want && want == im.len ? malloc(want) : NULL;
    if (ref) {
      img_fill(ref, want, i, v);
      if (memcmp(ref, im.data, want) == 0) res = v == ver ? 1 : 0;
      free(ref);
    }
    store_img_release(s, &im);
  }
  store_read_unlock();
  return res;
}
static void test_xfr_big(void) {
  printf("[0.7 secondaries: an image larger than a segment (a segment of its own); kill -9 at every crash point of the put of its next version]\n");
  tdir_t d;
  tdir_new(&d, "xfrbig");
  store_opts_t o;
  small_opts(&o);                                                          /* (segments of 1 MiB) */
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  const size_t big = (3u << 20) + 4096;
  CHECK_EQ(put_ex_i(s, 0, 1, 1, STORE_PUT_NO_DEGRADE, NULL), 0);
  CHECK_EQ(put_big(s, 2, 2, big), 0);
  CHECK_EQ(put_ex_i(s, 0, 3, 1, STORE_PUT_NO_DEGRADE, NULL), 0);
  CHECK(verify_i(s, 0, 1, 1) && verify_i(s, 0, 3, 1));
  CHECK_EQ(big_is(s, 2, 2, big), 1);
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.seg_count >= 2);                                                /* (the small ones' segment and the big one's own) */
  check_consistent(s, "big");
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(big_is(s, 2, 2, big), 1);
    CHECK(verify_i(s, 0, 1, 1) && verify_i(s, 0, 3, 1));
    check_consistent(s, "big reopen");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
  int runs = 0, olds = 0, news = 0, bad = 0;
  for (long c = 1; c < 400 && !bad; c++) {
    tdir_t kd;
    tdir_new(&kd, "xfrbk");
    store_opts_t ko;
    small_opts(&ko);
    ko.sync_policy = STORE_SYNC_EVERY;
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      store_t *ks = NULL;
      if (store_open(kd.fd, &ko, &ks) != 0) _exit(3);
      store_view_add(ks, "default");
      if (put_big(ks, 2, 2, big - 4096) != 0) _exit(4);                    /* (version 1 of the test's pattern is ver - 1: 4 KiB shorter) */
      store_test_crash_countdown = c;
      const int r = put_big(ks, 2, 3, big);
      store_test_crash_countdown = 0;
      _exit(r == 0 ? 0 : 5);
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    const bool killed = WIFSIGNALED(stt);
    if (!killed) CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
    ko.create = false;
    store_t *ks = NULL;
    CHECK_EQ(store_open(kd.fd, &ko, &ks), 0);
    if (ks) {
      const int b = big_is(ks, 2, 3, big);
      if (b == 1) news++;
      else if (b == 0) olds++;
      else bad++;
      check_consistent(ks, "xfr big kill");
      CHECK_EQ(store_close(ks), 0);
    }
    tdir_free(&kd);
    runs++;
    if (!killed) break;
  }
  printf("  kill -9 at each crash point of the put of a %zu-octet image: %d runs, %d old, %d new\n", big, runs, olds, news);
  CHECK_EQ(bad, 0);
  CHECK(olds > 0 && news > 0);
}

/* a file system that really is small: KARIDNS_STORE_SMALLFS names a directory on one (a quota dataset, a tmpfs of a few megabytes) */
static void test_smallfs(const char *base) {
  printf("[space: a real small file system (%s)]\n", base);
  tdir_t d;
  snprintf(d.path, sizeof(d.path), "%s/smallfs.%d", base, (int)getpid());
  rm_rf(d.path);
  if (mkdir(d.path, 0700) != 0) { perror("mkdir smallfs"); CHECK(0); return; }
  d.fd = open(d.path, O_RDONLY | O_DIRECTORY);
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_AUTO;                                               /* (copy on ZFS) */
  o.seg_size = (uint64_t)(getenv("KARIDNS_STORE_SMALLFS_SEG") ? atoi(getenv("KARIDNS_STORE_SMALLFS_SEG")) : 1) << 20;       /* (MiB: the reserve is half of it) */
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.log = log_cb;
  o.checkpoint_interval_ms = 3000;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_stats_t st;
  store_stats(s, &st);
  printf("  file system: %s, %" PRIu64 " bytes, %" PRIu64 " free, mode %s, reserve %" PRIu64 "\n", st.fstype, st.fs_total_bytes, st.fs_free_bytes, st.mode == STORE_MODE_MAP ? "map" : "copy", st.reserve_bytes);
  /* replace the same zones again and again: the cleaner keeps up (the disk is a few times the zones) */
  enum { M = 1500 };
  uint64_t round_fail = 0;
  for (int round = 1; round <= (getenv("KARIDNS_STORE_SMALLFS_ROUNDS") ? atoi(getenv("KARIDNS_STORE_SMALLFS_ROUNDS")) : 40); round++)
    for (uint32_t i = 0; i < M; i++) {
      int r = put_i(s, 0, i, (uint64_t)round, NULL);
      if (r != 0) round_fail++;
    }
  store_stats(s, &st);
  printf("  rounds: %" PRIu64 " puts refused, %" PRIu64 " ENOSPC events, %" PRIu64 " degraded, %" PRIu64 " segments freed, free %" PRIu64 "\n", round_fail, st.enospc_events, st.degraded_puts, st.compact_segs_freed,
         st.fs_free_bytes);
  CHECK_EQ(round_fail, 0);
  CHECK_EQ(st.degraded_puts, 0);                                          /* the cleaner makes the room: nothing is kept without an image */
  CHECK(st.compact_segs_freed >= 1);
  /* distinct zones until the disk is full */
  uint32_t i = 100000, first_known = 0;
  for (; i < 100000 + 200000; i++) {
    int r = put_i(s, 0, i, 1, NULL);
    if (r != 0) { printf("  put of a new zone: %d\n", r); break; }
    store_stats(s, &st);
    if (st.degraded_puts >= 20) break;
    if ((i & 1023) == 0) { store_stats(s, &st); if (st.degraded_puts && !first_known) first_known = i; if (g_verbose) printf("    %u zones, free %" PRIu64 ", degraded %" PRIu64 "\n", i - 100000, st.fs_free_bytes, st.degraded_puts); }
  }
  store_stats(s, &st);
  printf("  full after %u distinct zones: degraded puts %" PRIu64 ", ENOSPC %" PRIu64 ", free %" PRIu64 ", state %s, store %" PRIu64 " bytes\n", i - 100000, st.degraded_puts, st.enospc_events, st.fs_free_bytes,
         st.space_level == 2 ? "degraded" : "ok", st.store_bytes);
  CHECK(st.degraded_puts >= 20);
  CHECK(st.state & STORE_ST_DEGRADED_NOSPC);
  CHECK(log_count(3, "no room for zone images") >= 1);
  /* still consistent, still serving; delete half, clean, store again */
  check_consistent(s, "smallfs full");
  uint32_t last = i;
  for (uint32_t k = 100000; k < last; k += 2) {
    char nm[160];
    name_of(k, nm, sizeof(nm));
    (void)store_delete_name(s, 0, nm, strlen(nm));
  }
  bool back = false;
  for (int tries = 0; tries < 60 && !back; tries++) {         /* (a file system gives the space of a removed file back after a moment: ZFS at the end of its transaction group) */
    for (int k = 0; k < 4; k++) CHECK_EQ(store_compact(s, 0, true, NULL), 0);
    int r = put_i(s, 0, 4000000, 1 + (uint64_t)tries, NULL);
    CHECK_EQ(r, 0);
    back = verify_i(s, 0, 4000000, 1 + (uint64_t)tries);
    if (!back) usleep(500000);
  }
  CHECK(back);
  store_stats(s, &st);
  CHECK(!(st.state & STORE_ST_DEGRADED_NOSPC));
  printf("  after deleting half and cleaning: free %" PRIu64 ", state ok, %" PRIu64 " segments freed in all\n", st.fs_free_bytes, st.compact_segs_freed);
  check_consistent(s, "smallfs back");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- the scrub ---- */

static int scrub_validate(const void *img, size_t len, char *why, size_t n) {
  uint32_t i;
  if (len < 4) return -1;
  memcpy(&i, img, 4);
  if (i == 7) { snprintf(why, n, "zone 7 is refused by the test"); return -1; }
  if (i == 9) { snprintf(why, n, "out of memory"); return -2; }       /* (0.7 review: no memory for the check is no verdict: zone 9 keeps its image) */
  return 0;
}
/* (round 3, store#2) the scrub's hook: the zone is deleted once, after its cell was read */
static uint32_t g_scrub_del_zid;
static int g_scrub_del_done;
static void scrub_del_hook(store_t *s, uint32_t z) {
  if (z != g_scrub_del_zid || g_scrub_del_done) return;
  g_scrub_del_done = 1;
  store_read_unlock();                                  /* (the scrub's read section: a writer may wait for the readers) */
  if (store_delete(s, z) != 0) g_scrub_del_done = 2;
  store_read_lock();
}
/* (round 3 review nit b, L3) writers in the middle of a change of zone g_mw_zid's index slot (a tombstone) while its cell is unchanged */
static store_t *g_mw_s;
static uint32_t g_mw_zid;
static uint64_t g_mw_off, g_mw_val;
static int g_mw_first, g_mw_second;
static _Atomic int g_mw_written;
static pthread_t g_mw_thr;
static bool g_mw_started;
static _Atomic int g_mw_waits;                         /* (round 3 review Low 3) the scrub found the slot changed and waits for the writer mutex: the first writer may finish */
static void mw_written(void) { atomic_store(&g_mw_written, 1); }
static bool mw_scrub_waits(void) { return atomic_load(&g_mw_waits) != 0; }
static void scrub_mw_wait_hook(store_t *s, uint32_t z) {
  (void)s;
  if (z == g_mw_zid) atomic_store(&g_mw_waits, 1);
}
/* the first writer keeps its change until the scrub has seen it and waits for the mutex (a handshake, at most 10 s: a scrub that stalls longer than a fixed hold looked at the restored slot and
 * never waited); the second holds its change 150 ms */
static void *mw_thread(void *arg) {
  const bool first = arg != NULL;
  store_test_midwrite(g_mw_s, 3, g_mw_off, g_mw_val | 0xffffffffull, first ? 10000 : 150, first ? mw_scrub_waits : NULL, mw_written);
  return NULL;
}
static bool mw_start(bool first) {
  atomic_store(&g_mw_written, 0);
  if (pthread_create(&g_mw_thr, NULL, mw_thread, first ? (void *)1 : NULL) != 0) return false;
  g_mw_started = true;
  return true;
}
/* the scrub read the cell: the first writer is in the middle of its change when the scrub looks the zone up */
static void scrub_mw_hook(store_t *s, uint32_t z) {
  (void)s;
  if (z != g_mw_zid || g_mw_first) return;
  store_read_unlock();
  if (mw_start(true)) {
    for (int i = 0; i < 2000 && !atomic_load(&g_mw_written); i++) usleep(1000);
    g_mw_first = 1;
    usleep(200000);                                     /* (round 3 review Low 3: a scrub that stalls here, as a loaded host makes it: longer than the fixed hold of 150 ms that the first writer had) */
  }
  store_read_lock();
}
/* the scrub waited for the first writer: a second one starts; whether it is in the middle of its change before the scrub looks again (it is when the scrub does not hold the writer mutex: 2) */
static void scrub_mw_recheck_hook(store_t *s, uint32_t z) {
  (void)s;
  if (z != g_mw_zid || g_mw_second) return;
  store_read_unlock();
  pthread_join(g_mw_thr, NULL);
  g_mw_started = false;
  g_mw_second = 1;
  if (mw_start(false)) {
    for (int i = 0; i < 300 && !atomic_load(&g_mw_written); i++) usleep(1000);
    if (atomic_load(&g_mw_written)) g_mw_second = 2;
  }
  store_read_lock();
}
static void test_scrub(int mode) {
  printf("[scrub: damaged image, structure check, damaged cell, index that does not lead to its zone (%s)]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "scrub");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.scrub_interval_s = UINT32_MAX;
  o.validate = scrub_validate;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  enum { N = 120 };
  for (uint32_t i = 0; i < N; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_commit(s), 0);
  store_scrub_report_t rep;
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(rep.zones, N);
  CHECK_EQ(rep.bad_cells, 0);
  CHECK_EQ(rep.bad_index, 0);
  CHECK_EQ(rep.images, N);                                              /* every zone is read */
  CHECK_EQ(rep.bad_images, 1);                                          /* zone 7: the structure check of the test refuses it */
  {
    store_zone_t zi;
    uint32_t z = find_i(s, 0, 7);
    CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.state == STORE_STATE_KNOWN && zi.stamp_gen == 1 && zi.serial == 1 && zi.source_id == 8);
    CHECK(verify_i(s, 0, 9, 1));                                        /* (the check of zone 9 had no memory: its image stays) */
  }
  CHECK_EQ(log_count(4, "zone '"), 1);
  /* a byte of an image flips */
  store_zone_t zi;
  uint32_t za = find_i(s, 0, 20);
  CHECK_EQ(store_zone_get(s, za, &zi), 0);
  char p[700], nm[32];
  snprintf(nm, sizeof(nm), "seg.%u", (unsigned)(zi.loc >> 36));
  fpath(&d, nm, p, sizeof(p));
  flip_byte(p, (off_t)((zi.loc & ((1ull << 36) - 1)) * 64 + 64 + 32 + 21));
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(rep.bad_images, 1);                                          /* (zone 7 is a KNOWN zone now: no image to refuse) -> only zone 20 */
  CHECK_EQ(find_i(s, 0, 20) != STORE_NONE, 1);
  CHECK(store_zone_get(s, find_i(s, 0, 20), &zi) == 0 && zi.state == STORE_STATE_KNOWN);
  CHECK(verify_i(s, 0, 21, 1));
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.scrub_passes, 2);
  CHECK_EQ(st.scrub_bad_images, 2);
  check_consistent(s, "scrub images");
  /* a damaged cell: the repair at the end of the pass drops the zone */
  uint32_t zc = find_i(s, 0, 30);
  fpath(&d, "zt.1", p, sizeof(p));
  mem_flip(s, 0, (uint64_t)zc * 64 + 9);
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(rep.bad_cells, 1);
  CHECK(rep.repaired);
  CHECK_EQ(find_i(s, 0, 30), STORE_NONE);
  CHECK(verify_i(s, 0, 31, 1));
  check_consistent(s, "scrub cell");
  /* an index entry that does not lead to its zone: the slot is a tombstone (the zone cannot be found by name) */
  store_stats(s, &st);
  uint32_t zx = find_i(s, 0, 40);
  bool hit = false;
  for (uint64_t k = 0; k < st.ix_slots && !hit; k++) {
    uint64_t v = store_test_peek(s, 3, k * 8);
    if ((uint32_t)v == zx) { store_test_poke(s, 3, k * 8, v | 0xffffffffull); hit = true; }
  }
  CHECK(hit);
  CHECK_EQ(find_i(s, 0, 40), STORE_NONE);
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(rep.bad_index, 1);
  CHECK(rep.repaired);
  CHECK(find_i(s, 0, 40) == zx);
  check_consistent(s, "scrub index");
  /* (round 3, store#2) a zone deleted between the scrub's read of its cell and its index lookups is no broken index: no repair (before: counted, and store_repair() rebuilt the tables) */
  g_scrub_del_zid = find_i(s, 0, 50);
  g_scrub_del_done = 0;
  CHECK(g_scrub_del_zid != STORE_NONE);
  atomic_store(&store_test_scrub_hook, scrub_del_hook);
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  atomic_store(&store_test_scrub_hook, NULL);
  CHECK_EQ(g_scrub_del_done, 1);
  CHECK_MSG(rep.bad_index == 0 && rep.bad_cells == 0 && !rep.repaired, "a concurrent delete: bad_index %llu, bad_cells %llu, repaired %d", (unsigned long long)rep.bad_index,
            (unsigned long long)rep.bad_cells, rep.repaired);
  CHECK_EQ(find_i(s, 0, 50), STORE_NONE);
  CHECK(verify_i(s, 0, 51, 1));
  check_consistent(s, "scrub and a delete");
  /* (round 3 review nit b, L3) the cell is unchanged and the index slot is in the middle of a writer's change: the scrub waits for the writer and looks again holding the writer mutex.  A second
   * writer that comes between the wait and the look (before: the look was made without the mutex) is not taken for a broken index either: no repair */
  {
    store_stats(s, &st);
    g_mw_s = s;
    g_mw_zid = find_i(s, 0, 60);
    g_mw_off = UINT64_MAX;
    for (uint64_t k = 0; k < st.ix_slots && g_mw_off == UINT64_MAX; k++) {
      uint64_t v = store_test_peek(s, 3, k * 8);
      if ((uint32_t)v == g_mw_zid) { g_mw_off = k * 8; g_mw_val = v; }
    }
    CHECK(g_mw_zid != STORE_NONE && g_mw_off != UINT64_MAX);
    g_mw_first = g_mw_second = 0;
    g_mw_started = false;
    atomic_store(&g_mw_waits, 0);
    atomic_store(&store_test_scrub_hook, scrub_mw_hook);
    atomic_store(&store_test_scrub_wait_hook, scrub_mw_wait_hook);
    atomic_store(&store_test_scrub_recheck_hook, scrub_mw_recheck_hook);
    CHECK_EQ(store_scrub_run(s, &rep), 0);
    atomic_store(&store_test_scrub_hook, NULL);
    atomic_store(&store_test_scrub_wait_hook, NULL);
    atomic_store(&store_test_scrub_recheck_hook, NULL);
    if (g_mw_started) pthread_join(g_mw_thr, NULL);
    CHECK_MSG(g_mw_first == 1 && atomic_load(&g_mw_waits) == 1 && g_mw_second >= 1 && rep.bad_index == 0 && rep.bad_cells == 0 && !rep.repaired,
              "writers in the middle of a change: first %d, the scrub waited for it %d, second %d (2: before the scrub looked again); bad_index %llu, repaired %d", g_mw_first,
              atomic_load(&g_mw_waits), g_mw_second, (unsigned long long)rep.bad_index, rep.repaired);
    CHECK(find_i(s, 0, 60) == g_mw_zid && store_test_peek(s, 3, g_mw_off) == g_mw_val);
    check_consistent(s, "scrub and writers in the middle of a change");
  }
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static void test_scrub_tick(void) {
  printf("[scrub: started by the interval, at a rate]\n");
  tdir_t d;
  tdir_new(&d, "scrubt");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = 1;
  o.scrub_rate = 128u << 10;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  const uint32_t N = store_long() ? 1500 : 800;                          /* (the rate is a bucket of 128 KiB a second: 800 zones are 4 s, enough for "not over in a moment" below) */
  for (uint32_t i = 0; i < N; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);          /* about a megabyte of images: 8 s at 128 KiB a second */
  store_stats_t st;
  uint64_t t0 = now_ms();
  bool saw_running = false;
  while (now_ms() - t0 < 30000) {
    (void)store_tick(s);
    store_stats(s, &st);
    if (st.scrub_running && st.scrub_progress_pct > 0 && st.scrub_progress_pct < 100) saw_running = true;
    if (st.scrub_passes >= 1) break;
    usleep(100000);
  }
  uint64_t took = now_ms() - t0;
  printf("  the first pass started after the interval and ended after %" PRIu64 " ms (%" PRIu64 " zones, %" PRIu64 " bytes read)\n", took, st.scrub_zones_checked, st.scrub_bytes_checked);
  CHECK(st.scrub_passes >= 1);
  CHECK(saw_running);
  CHECK(took >= 3000);                                                    /* the rate: a megabyte at 128 KiB a second is not over in a moment */
  CHECK_EQ(st.scrub_zones_checked, N);
  CHECK_EQ(st.scrub_bad_images + st.scrub_bad_cells + st.scrub_bad_index, 0);
  CHECK(st.scrub_last_end_unix >= st.scrub_last_start_unix && st.scrub_last_start_unix > 0);
  CHECK_EQ(store_close(s), 0);
  /* the time of the last pass is in the superblock: a reopen does not scrub at once */
  o.scrub_interval_s = 3600;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (int k = 0; k < 5; k++) { (void)store_tick(s); usleep(20000); }
    store_stats(s, &st);
    CHECK_EQ(st.scrub_passes, 0);
    CHECK(!st.scrub_running);
    store_scrub_start(s);
    store_stats(s, &st);
    CHECK(st.scrub_running);
    store_scrub_stop(s);
    store_stats(s, &st);
    CHECK(!st.scrub_running);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ---- ZFS: the record size of the dataset (the test is run by the integration test on datasets of 128K and 16K) ---- */

static void test_zfs_dir(const char *base, bool expect_warn, const char *what) {
  printf("[ZFS record size: %s (%s)]\n", what, base);
  tdir_t d;
  snprintf(d.path, sizeof(d.path), "%s/zfsrs.%d", base, (int)getpid());
  rm_rf(d.path);
  if (mkdir(d.path, 0700) != 0) { perror("mkdir"); CHECK(0); return; }
  d.fd = open(d.path, O_RDONLY | O_DIRECTORY);
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_AUTO;
  o.log = log_cb;
  o.scrub_interval_s = UINT32_MAX;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_stats_t st;
  store_stats(s, &st);
  printf("  file system %s, st_blksize %u, mode %s, warning %d\n", st.fstype, st.fs_blksize, st.mode == STORE_MODE_COPY ? "copy" : "map", (int)st.fs_recordsize_warn);
  CHECK(strcmp(st.fstype, "zfs") == 0);
  CHECK_EQ(st.mode, STORE_MODE_COPY);                                     /* auto: COPY on ZFS */
  CHECK_EQ((int)st.fs_recordsize_warn, expect_warn ? 1 : 0);
  CHECK_EQ(log_count(4, "record size"), expect_warn ? 1 : 0);
  if (expect_warn) CHECK(log_count(4, "recordsize=16K") == 1 && st.fs_blksize > 32768);
  else CHECK(st.fs_blksize <= 32768);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- the open: ix before the first answer, zt in the background; the journal cap ---- */

static _Atomic int g_ra_cnt;
static void ra_count_page(void) { atomic_fetch_add(&g_ra_cnt, 1); }

static void test_open_defaults(void) {
  printf("[open: the defaults, ix read before the answer, zt read-ahead]\n");
  tdir_t d;
  tdir_new(&d, "opendef");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 3000; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.journal_max_bytes, 100u << 20);                             /* the cap: about a second of replay */
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  atomic_store(&g_ra_cnt, 0);
  store_test_ra_page = ra_count_page;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (int k = 0; k < 500 && (store_stats(s, &st), !st.zt_readahead_done); k++) usleep(2000);
    CHECK(st.zt_readahead_done);
    store_test_ra_page = NULL;
    CHECK(atomic_load(&g_ra_cnt) >= 2 * (3000 * 64) / 4096);                 /* (the read-ahead touches the pages of zc as it does those of zt) */
    printf("  open %" PRIu64 " us (ix read %" PRIu64 " us), zt read ahead %" PRIu64 " us\n", st.recovery.open_us, st.ix_read_us, st.zt_readahead_us);
    CHECK(verify_i(s, 0, 100, 1));
    CHECK_EQ(store_close(s), 0);                                           /* (joins the thread) */
  }
  o.no_readahead = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.zt_readahead_done);
    CHECK_EQ(st.zt_readahead_us, 0);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ---- err.ring and the NOTIFY-due scan ---- */

typedef struct { store_t *s; _Atomic int stop; _Atomic long bad; } errc_t;
static void *err_writer(void *a) {
  errc_t *c = a;
  char t[64];
  for (uint32_t k = 0; k < 20000; k++) { snprintf(t, sizeof(t), "text %u", k); store_err_put(c->s, k % 50, 0, k, t); }
  atomic_store(&c->stop, 1);
  return NULL;
}
static void *err_reader(void *a) {
  errc_t *c = a;
  while (!atomic_load(&c->stop)) {
    for (uint32_t z = 0; z < 50; z++) {
      store_err_t e;
      if (store_err_get(c->s, z, &e) == 0) {
        unsigned k = 0;
        if (e.zid != z || sscanf(e.text, "text %u", &k) != 1 || k % 50 != z || e.stamp_gen != k) atomic_fetch_add(&c->bad, 1);
      }
    }
  }
  return NULL;
}
static void test_err_ring(void) {
  printf("[err.ring and the NOTIFY-due scan]\n");
  tdir_t d;
  tdir_new(&d, "errring");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_err_t e;
  CHECK_EQ(store_err_get(s, 7, &e), -ENOENT);
  CHECK_EQ(store_err_put(s, 7, 0, 11, "the body of zone 7 was refused: a record is not valid"), 0);
  CHECK_EQ(store_err_put(s, 8, 0, 12, "another"), 0);
  CHECK_EQ(store_err_put(s, 7, 0, 13, "newer text for 7"), 0);
  CHECK_EQ(store_err_get(s, 7, &e), 0);
  CHECK(e.zid == 7 && e.stamp_gen == 13 && strcmp(e.text, "newer text for 7") == 0 && e.seq == 3 && e.time > 1000000000ull);
  CHECK_EQ(store_err_get(s, 8, &e), 0);
  CHECK(e.stamp_gen == 12 && strcmp(e.text, "another") == 0);
  char longt[400];
  memset(longt, 'x', sizeof(longt) - 1);
  longt[sizeof(longt) - 1] = 0;
  CHECK_EQ(store_err_put(s, 9, 0, 1, longt), 0);
  CHECK_EQ(store_err_get(s, 9, &e), 0);
  CHECK_EQ(strlen(e.text), STORE_ERR_TEXT - 1);                          /* cut, NUL-terminated */
  CHECK_EQ(store_err_total(s), 4);
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.err_total, 4);
  /* the ring wraps: after 70000 more texts the first ones are gone, the last 65536 are there */
  for (uint32_t k = 0; k < 70000; k++) { char t[40]; snprintf(t, sizeof(t), "w%u", k); CHECK_EQ(store_err_put(s, 1000 + k % 7, 0, k, t), 0); }
  CHECK_EQ(store_err_get(s, 8, &e), -ENOENT);
  CHECK_EQ(store_err_get(s, 1000 + 69999 % 7, &e), 0);
  CHECK(e.stamp_gen == 69999);
  CHECK_EQ(store_err_total(s), 70004);
  /* clear: the text of the zone is gone; a zone that has none costs no entry */
  uint64_t before_clear = store_err_total(s);
  CHECK_EQ(store_err_clear(s, 424242), 0);
  CHECK_EQ(store_err_total(s), before_clear);
  CHECK_EQ(store_err_put(s, 31, 0, 1, "text of 31"), 0);
  CHECK_EQ(store_err_get(s, 31, &e), 0);
  CHECK_EQ(store_err_clear(s, 31), 0);
  CHECK_EQ(store_err_get(s, 31, &e), -ENOENT);
  CHECK_EQ(store_err_put(s, 31, 0, 2, "again"), 0);
  CHECK_EQ(store_err_get(s, 31, &e), 0);
  CHECK(strcmp(e.text, "again") == 0 && e.stamp_gen == 2);
  CHECK_EQ(store_err_put(s, 32, 0, 3, "text of 32, cleared after the restart"), 0);
  CHECK_EQ(store_close(s), 0);
  /* it survives a clean close and an open */
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(store_err_total(s) >= 70004);
    CHECK_EQ(store_err_get(s, 1000, &e), 0);
    CHECK_EQ(store_err_get(s, 32, &e), 0);
    CHECK_EQ(store_err_clear(s, 32), 0);                                  /* (the bitmap of zones with texts is made again at the open) */
    CHECK_EQ(store_err_get(s, 32, &e), -ENOENT);
    CHECK_EQ(store_err_put(s, 5, 0, 5, "after the reopen"), 0);
    CHECK_EQ(store_err_get(s, 5, &e), 0);
    CHECK(e.seq > 70005);
    /* a writer and readers at once (TSan); the zone ids the readers look at have no text of the earlier steps (a lookup is not slow any more: the readers see them at once) */
    CHECK_EQ(store_err_clear(s, 5), 0);
    CHECK_EQ(store_err_clear(s, 31), 0);
    errc_t c;
    memset(&c, 0, sizeof(c));
    c.s = s;
    pthread_t wt, rt[3];
    for (int i = 0; i < 3; i++) pthread_create(&rt[i], NULL, err_reader, &c);
    pthread_create(&wt, NULL, err_writer, &c);
    pthread_join(wt, NULL);
    for (int i = 0; i < 3; i++) pthread_join(rt[i], NULL);
    CHECK_EQ(atomic_load(&c.bad), 0);
    CHECK_EQ(store_close(s), 0);
  }
  /* a ring file that is not ours is made empty, not trusted */
  {
    char p[700];
    fpath(&d, "err.ring", p, sizeof(p));
    flip_byte(p, 3);
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      CHECK_EQ(store_err_total(s), 0);
      CHECK_EQ(store_err_get(s, 5, &e), -ENOENT);
      CHECK_EQ(store_close(s), 0);
    }
  }
  /* NOTIFY due: a flag of zt, found by a scan, journaled (kill -9 keeps it) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    uint32_t zid[40];
    for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, &zid[i]), 0);
    for (uint32_t i = 0; i < 40; i += 5) CHECK_EQ(store_set_flags(s, zid[i], STORE_F_NOTIFY_DUE, 0), 0);
    uint32_t cur = 0, n = 0;
    store_zone_t zi;
    store_read_lock();
    while (store_flag_next(s, &cur, STORE_F_NOTIFY_DUE, &zi) == 1) { CHECK(zi.zid == zid[(n * 5)]); n++; }
    store_read_unlock();
    CHECK_EQ(n, 8);
    CHECK_EQ(store_set_flags(s, zid[10], 0, STORE_F_NOTIFY_DUE), 0);
    cur = 0;
    n = 0;
    store_read_lock();
    while (store_flag_next(s, &cur, STORE_F_NOTIFY_DUE, &zi) == 1) n++;
    store_read_unlock();
    CHECK_EQ(n, 7);
    CHECK_EQ(store_close(s), 0);
  }
  /* after an unclean stop */
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_opts_t c = o;
    store_t *x = NULL;
    if (store_open(d.fd, &c, &x) != 0) _exit(2);
    store_zone_t z2;
    uint32_t cur = 0, k = 0;
    store_read_lock();
    if (store_flag_next(x, &cur, STORE_F_NOTIFY_DUE, &z2) == 1) k = z2.zid;
    store_read_unlock();
    if (k == 0 && cur == 0) _exit(3);
    if (store_set_flags(x, k, 0, STORE_F_NOTIFY_DUE) != 0) _exit(4);
    _exit(0);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    uint32_t cur = 0, n = 0;
    store_zone_t zi;
    store_read_lock();
    while (store_flag_next(s, &cur, STORE_F_NOTIFY_DUE, &zi) == 1) n++;
    store_read_unlock();
    CHECK_EQ(n, 6);                                                      /* 7, one cleared by the child that was killed without a close: the journal had it */
    check_consistent(s, "notify flag");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* the clean open at a size: KARIDNS_STORE_OPENBENCH=<zones> (10M zones of 1.2 KB need 14 GB and some minutes) */
static void test_open_bench(uint64_t n) {
  printf("[open at %" PRIu64 " zones]\n", n);
  tdir_t d;
  tdir_new(&d, "openbench");
  store_opts_t o;
  small_opts(&o);
  o.seg_size = 256u << 20;
  o.scrub_interval_s = UINT32_MAX;
  o.expected_zones = n;
  o.max_zones = (uint32_t)(n + n / 8 + 1000);
  o.sync_policy = STORE_SYNC_NONE;
  o.journal_max_bytes = 256u << 20;
  o.checkpoint_interval_ms = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint64_t t0 = now_ms();
  uint8_t *img = malloc(1200);
  for (uint64_t i = 0; i < n; i++) {
    char nm[64];
    int nl = snprintf(nm, sizeof(nm), "z%09" PRIu64 ".example.test", i);
    store_meta_t m = meta_of((uint32_t)(i & 0xffffffffu), 1);
    m.source_id = (int64_t)i + 1;
    img_fill(img, 1100, (uint32_t)(i & 0xffffffffu), 1);
    if (store_put(s, 0, nm, (size_t)nl, &m, img, 1100, NULL) != 0) { CHECK(0); break; }
    if (i % 1000000 == 999999) { printf("  %" PRIu64 " zones in %" PRIu64 " s\n", i + 1, (now_ms() - t0) / 1000); fflush(stdout); }
  }
  free(img);
  printf("  filled in %" PRIu64 " s\n", (now_ms() - t0) / 1000);
  CHECK_EQ(store_close(s), 0);
  /* a cold cache: KARIDNS_STORE_OPENBENCH_EVICT=<GiB> writes a file that long (and removes it), which pushes the store out of the page cache (posix_fadvise does not on UFS) */
  if (getenv("KARIDNS_STORE_OPENBENCH_EVICT")) {
    uint64_t gib = strtoull(getenv("KARIDNS_STORE_OPENBENCH_EVICT"), NULL, 10);
    char ep[700];
    fpath(&d, "evict.bin", ep, sizeof(ep));
    int efd = open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    uint8_t *eb = malloc(1u << 20);
    if (efd >= 0 && eb) {
      for (size_t k = 0; k < (1u << 20); k += 8) { uint64_t x = mix64(k + 1); memcpy(eb + k, &x, 8); }
      uint64_t te = now_ms();
      for (uint64_t k = 0; k < gib * 1024; k++) { eb[0] = (uint8_t)k; if (write(efd, eb, 1u << 20) != (ssize_t)(1u << 20)) break; }
      fsync(efd);
      close(efd);
      printf("  %" PRIu64 " GiB written to push the store out of the page cache (%" PRIu64 " s)\n", gib, (now_ms() - te) / 1000);
    }
    free(eb);
    unlink(ep);
  }
  o.create = false;
  o.expected_zones = 0;
  for (int pass = 0; pass < 2; pass++) {
    uint64_t t1 = now_ms();
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    uint64_t opened = now_ms() - t1;
    if (!s) break;
    store_stats_t st;
    store_stats(s, &st);
    printf("  clean open (%s cache): %" PRIu64 " ms to the answer (open_us %" PRIu64 ", of it ix read %" PRIu64 " us)", pass ? "warm" : "first", opened, st.recovery.open_us, st.ix_read_us);
    for (int k = 0; k < 20000 && (store_stats(s, &st), !st.zt_readahead_done); k++) usleep(1000);
    printf(", zt read-ahead %" PRIu64 " ms in the background\n", st.zt_readahead_us / 1000);
    char nm[64];
    snprintf(nm, sizeof(nm), "z%09" PRIu64 ".example.test", n / 2);
    store_read_lock();
    CHECK(store_find(s, 0, nm, strlen(nm)) != STORE_NONE);
    store_read_unlock();
    CHECK_EQ(store_close(s), 0);
  }
  /* an unclean stop: a child opens the store, puts a zone and dies without closing; the open that follows replays the journal */
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *c = NULL;
    store_opts_t co = o;
    co.no_readahead = true;
    if (store_open(d.fd, &co, &c) != 0) _exit(3);
    for (uint32_t i = 0; i < 1000; i++) if (put_i(c, 0, 900000000u + i, 1, NULL) != 0) _exit(4);
    _exit(0);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  uint64_t t2 = now_ms();
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    printf("  open after an unclean stop: %" PRIu64 " ms (replayed %" PRIu64 " records, rebuilt %d)\n", now_ms() - t2, st.recovery.records_replayed, (int)st.recovery.rebuilt);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ---- the review of S5 + S6 (2026-11-15): the err.ring lookup is not a scan (M1), a text has the tag of its zone and a delete forgets it (L1), a zone of a damaged image is told to its owner (M2),
 *      the close waits for the read-ahead (L4) ---- */

static double mono_s(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_err_index(void) {
  printf("[err.ring: a lookup is a table, not a scan; the tag and the stamp of a text; a delete forgets the text]\n");
  tdir_t d;
  tdir_new(&d, "errix");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  o.no_readahead = true;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  store_err_t e;
  CHECK_EQ(store_err_put(s, 40, 0xABCDEF, 77, "tagged"), 0);
  CHECK_EQ(store_err_put(s, 41, 0x1FFFFFF, 78, "the tag has 24 bits"), 0);
  CHECK_EQ(store_err_get(s, 40, &e), 0);
  CHECK(e.tag == 0xABCDEF && e.stamp_gen == 77 && strcmp(e.text, "tagged") == 0);
  CHECK_EQ(store_err_get(s, 41, &e), 0);
  CHECK(e.tag == 0xFFFFFF);
  /* a ring of distinct zone ids that has wrapped: the lookups of zone ids that have no text, and of the oldest and the newest ones, are not scans (before: 65536 entries read for every miss) */
  enum { N = 70000 };
  for (uint32_t k = 0; k < N; k++) CHECK_EQ(store_err_put(s, 100000 + k, k & 0xFFFFFF, k, "x"), 0);
  long bad = 0;
  double dt = 1e9;
  for (int again = 0; again < 3 && dt >= 1.0; again++) {                /* (the shortest of them: a host that stops in one says nothing about the lookups) */
    const double t0 = mono_s();
    for (uint32_t i = 0; i < 20000; i++)
      if (store_err_get(s, 5000000 + i, &e) != -ENOENT) bad++;
    for (uint32_t k = N - 2000; k < N; k++)
      if (store_err_get(s, 100000 + k, &e) != 0 || e.stamp_gen != k || e.tag != (k & 0xFFFFFF)) bad++;
    const double one = mono_s() - t0;
    if (one < dt) dt = one;
  }
  CHECK_EQ(bad, 0);
  printf("  22000 lookups: %.3f s\n", dt);
  CHECK(dt < 1.0);
  CHECK_EQ(store_err_get(s, 100000 + (N - 65536) - 1, &e), -ENOENT);                       /* (the ring wrapped over it) */
  CHECK_EQ(store_err_get(s, 100000 + (N - 65536), &e), 0);
  CHECK_EQ(store_err_get(s, 40, &e), -ENOENT);
  /* one zone id with many texts: the newest, and the others are not hidden by the chain */
  for (uint32_t k = 0; k < 3000; k++) { char t[32]; snprintf(t, sizeof(t), "t%u", k); CHECK_EQ(store_err_put(s, 7, 7, 900000 + k, t), 0); }
  CHECK_EQ(store_err_get(s, 7, &e), 0);
  CHECK(e.stamp_gen == 902999 && strcmp(e.text, "t2999") == 0);
  CHECK_EQ(store_err_get(s, 100000 + N - 1, &e), 0);
  /* a delete of the zone forgets its text: the id is reused, and the text must not show under the next zone that gets it */
  uint32_t zid = STORE_NONE, zid2 = STORE_NONE;
  CHECK_EQ(put_i(s, 0, 1, 1, &zid), 0);
  CHECK_EQ(store_err_put(s, zid, 5, 1, "the body of the zone was refused"), 0);
  CHECK_EQ(store_err_get(s, zid, &e), 0);
  CHECK_EQ(store_delete(s, zid), 0);
  CHECK_EQ(store_err_get(s, zid, &e), -ENOENT);                                            /* (before: the text stayed for the zone that got the id) */
  CHECK_EQ(put_i(s, 0, 2, 1, &zid2), 0);
  CHECK_EQ(store_err_get(s, zid2, &e), -ENOENT);
  CHECK_EQ(store_err_put(s, zid2, 6, 2, "text of the second zone"), 0);
  char nm[160];
  name_of(2, nm, sizeof(nm));
  CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);                                    /* (the other way to delete) */
  CHECK_EQ(store_err_get(s, zid2, &e), -ENOENT);
  CHECK_EQ(store_close(s), 0);
  /* the cleared state is in the file: the open makes the table from the ring, newest entry first wins */
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(store_err_get(s, zid, &e), -ENOENT);
    CHECK_EQ(store_err_get(s, zid2, &e), -ENOENT);
    CHECK_EQ(store_err_get(s, 7, &e), 0);
    CHECK(e.stamp_gen == 902999 && e.tag == 7);
    CHECK_EQ(store_err_get(s, 100000 + N - 1, &e), 0);
    CHECK(e.stamp_gen == N - 1);
    CHECK_EQ(store_err_get(s, 100000 + (N - 65536) - 1, &e), -ENOENT);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

static int g_bad_calls, g_bad_tries_ret;
static uint32_t g_bad_zid[64];
static store_t *g_bad_store;
static int bad_image_hook(uint32_t zid, void *ud) {
  (void)ud;
  if (g_bad_calls < 64) g_bad_zid[g_bad_calls] = zid;
  g_bad_calls++;
  (void)store_commit(g_bad_store);                      /* (the writer mutex: nothing of the store is held when the hook is called, or this would never return) */
  return g_bad_tries_ret > 0 ? (g_bad_tries_ret--, 1) : 0;
}

static void test_bad_image_hook(void) {
  printf("[a damaged image is told to the owner by the tick, with no lock held: the scrub and the cleaner]\n");
  tdir_t d;
  tdir_new(&d, "badimg");
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_MAP;
  o.scrub_interval_s = UINT32_MAX;
  o.no_readahead = true;
  o.bad_image = bad_image_hook;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  g_bad_store = s;
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_commit(s), 0);
  store_zone_t zi;
  uint32_t za = find_i(s, 0, 20);
  CHECK_EQ(store_zone_get(s, za, &zi), 0);
  char p[700], nm[32];
  snprintf(nm, sizeof(nm), "seg.%u", (unsigned)(zi.loc >> 36));
  fpath(&d, nm, p, sizeof(p));
  flip_byte(p, (off_t)((zi.loc & ((1ull << 36) - 1)) * 64 + 64 + 32 + 21));
  g_bad_calls = 0;
  g_bad_tries_ret = 1;                                                     /* (the owner says "not now" once: the tick asks again) */
  store_scrub_report_t rep;
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(rep.bad_images, 1);
  CHECK_EQ(g_bad_calls, 1);
  CHECK(g_bad_zid[0] == za);
  CHECK(store_zone_get(s, za, &zi) == 0 && zi.state == STORE_STATE_KNOWN);
  CHECK_EQ(store_tick(s), 0);
  CHECK_EQ(g_bad_calls, 2);                                                /* (asked again) */
  CHECK(g_bad_zid[1] == za);
  CHECK_EQ(store_tick(s), 0);
  CHECK_EQ(g_bad_calls, 2);                                                /* (done: not asked again) */
  CHECK_EQ(store_scrub_run(s, &rep), 0);
  CHECK_EQ(g_bad_calls, 2);                                                /* (a KNOWN zone has no image to find damaged) */
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);

  /* the cleaner: a record that fails its checksum when it is moved makes the zone KNOWN, and the owner is told */
  tdir_new(&d, "badimgc");
  small_opts(&o);
  o.mode = STORE_MODE_MAP;
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.no_readahead = true;
  o.bad_image = bad_image_hook;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  g_bad_store = s;
  store_view_add(s, "default");
  enum { N = 500 };
  uint64_t ver[N];
  memset(ver, 0, sizeof(ver));
  fill_dead(s, N, ver);
  CHECK_EQ(store_commit(s), 0);
  uint32_t damaged[64], nd = 0;
  for (uint32_t i = 0; i < N && nd < 20; i++) {
    if (!ver[i] || i % 7 != 1) continue;
    uint32_t z = find_i(s, 0, i);
    if (z == STORE_NONE || store_zone_get(s, z, &zi) != 0 || zi.state != STORE_STATE_STORED) continue;
    snprintf(nm, sizeof(nm), "seg.%u", (unsigned)(zi.loc >> 36));
    fpath(&d, nm, p, sizeof(p));
    flip_byte(p, (off_t)((zi.loc & ((1ull << 36) - 1)) * 64 + 64 + 32 + 21));
    damaged[nd++] = z;
  }
  CHECK(nd >= 10);
  g_bad_calls = 0;
  g_bad_tries_ret = 0;
  store_compact_report_t crep, ctot;
  memset(&ctot, 0, sizeof(ctot));
  for (int k = 0; k < 40; k++) {
    CHECK_EQ(store_compact(s, 0, true, &crep), 0);
    ctot.bad_records += crep.bad_records;
    if (!crep.moved_records && !crep.segs_freed && !crep.bad_records) break;
  }
  CHECK(ctot.bad_records > 0);
  CHECK_EQ(g_bad_calls, (int)ctot.bad_records);                            /* (each zone the cleaner found damaged was handed over, once) */
  bool all_listed = true;
  for (int c = 0; c < g_bad_calls && c < 64; c++) {
    bool in = false;
    for (uint32_t k = 0; k < nd; k++) in = in || damaged[k] == g_bad_zid[c];
    all_listed = all_listed && in && store_zone_get(s, g_bad_zid[c], &zi) == 0 && zi.state == STORE_STATE_KNOWN;
  }
  CHECK(all_listed);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static _Atomic int g_ra_calls;
static void ra_slow_page(void) {
  atomic_fetch_add(&g_ra_calls, 1);
  usleep(300000);
}
static void test_readahead_close(void) {
  printf("[the close waits for the read-ahead thread, however slow a page is]\n");
  tdir_t d;
  tdir_new(&d, "ra");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  o.no_readahead = true;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 1600; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);          /* (a table of 25 pages) */
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  o.no_readahead = false;
  atomic_store(&g_ra_calls, 0);
  store_test_ra_page = ra_slow_page;                                                  /* (a page that waits for the disk: 0.3 s each, 25 of them) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    /* (the thread is in its pass over the pages when the close comes: wait for its first page, up to 5 s; a fixed 0.1 s was not always enough on a busy
     * host, the 8-CPU Xeon test server 2026-11-27: 2 of 5 runs with test_store running beside another one) */
    for (int w = 0; w < 500 && atomic_load(&g_ra_calls) == 0; w++) usleep(10000);
    const int before = atomic_load(&g_ra_calls);
    double t0 = mono_s();
    CHECK_EQ(store_close(s), 0);                                                       /* (before: gave up after 5 s with the thread still running over the unmapped table; the stop flag was looked at every 1 MiB) */
    double dt = mono_s() - t0;
    const int at_close = atomic_load(&g_ra_calls);
    usleep(1000000);
    CHECK_EQ(atomic_load(&g_ra_calls), at_close);                                      /* (the thread is gone when the close returns) */
    printf("  close %.2f s, %d pages read\n", dt, at_close);
    CHECK(at_close >= 1);                                                              /* (the close came while the thread read) */
    CHECK(at_close - before <= 3);                                                     /* (the close waited for the page at hand, not for the pass: counted, not timed) */
    CHECK(at_close < 25);
  }
  store_test_ra_page = NULL;
  tdir_free(&d);
}

/* ---- 0.7 fix 7 / 8: store_image_resident() and hot.list ---- */

/* mincore() says "resident" for a page that was written through a descriptor and has not been touched through the mapping only on file systems whose pages are the VM object's (UFS).  ZFS keeps them in the ARC: the
 * answer is "no" for them until they are touched, and the server uses COPY mode there (store-mode auto).  The checks that say "yes" are made where the file system can say it; those that say "no" always. */
static bool fs_reports_written_pages(const tdir_t *d) {
  struct statfs sfs;
  return fstatfs(d->fd, &sfs) != 0 || strcmp(sfs.f_fstypename, "zfs") != 0;
}

static bool resident_of(store_t *s, uint32_t zid) {
  store_zone_t z;
  store_read_lock();
  bool ok = store_zone_get(s, zid, &z) == 0 && store_image_resident(s, &z);
  store_read_unlock();
  return ok;
}

/* fix B: make the chunk of the zone's record as if the residency thread had not looked at it for long (a clear bit is asked about only then: a chunk looked at in the last second is not
 * looked at again for it, the store thread's read sets the bit); MAP mode (COPY has no bitmaps: nothing happens) */
static void age_chunk_of(store_t *s, uint32_t zid) {
  store_zone_t z;
  store_read_lock();
  const bool ok = store_zone_get(s, zid, &z) == 0;
  store_read_unlock();
  if (ok) (void)store_test_seg_bit(s, (uint32_t)(z.loc >> 36), ((z.loc & ((1ull << 36) - 1)) * 64) >> 12, 3);
}

/* Residency is a hint: memory pressure on a CI VM can evict a page between the write (or the open) and the question.  The test checks the store, not the page cache: it makes the record resident first
 * (an image read checksums every byte of the record through the mapping, which faults its pages in) and asks then; a page that left again in between is read once more (a few tries, never another answer). */
static bool resident_touched(store_t *s, uint32_t zid) {
  bool ok = false;
  for (int t = 0; t < 50 && !ok; t++) {
    store_img_t im;
    store_read_lock();
    if (store_image_read(s, zid, &im) == 0) store_img_release(s, &im);
    store_read_unlock();
    age_chunk_of(s, zid);
    (void)resident_of(s, zid);                                          /* (flake 103: the chunks of pages the residency bitmap does not vouch for are asked about ...) */
    (void)store_residency_drain();                                      /* (... and answered by mincore(): here, or by the residency thread meanwhile) */
    ok = resident_of(s, zid);
    if (!ok) usleep(2000);
  }
  return ok;
}

/* 0.7 fix B: the image pages have a bitmap a segment; a bit has no age (before fix B an entry was trusted for 0.5 to 1 s, and a zone attached again later parked though its page was mapped).
 * The bit is set by an ask's answer, a store thread's read in its record mode, the residency thread's first look at the used part of a segment (the seed); only a look that finds the page gone
 * clears it.  The worker's look calls no mincore(). */
static void img_page_of(store_t *s, uint32_t zid, uint32_t *sn, uint64_t *page, uint64_t *last) {
  store_zone_t z;
  store_read_lock();
  CHECK_EQ(store_zone_get(s, zid, &z), 0);
  store_read_unlock();
  const uint64_t off = (z.loc & ((1ull << 36) - 1)) * 64;
  *sn = (uint32_t)(z.loc >> 36);
  *page = off >> 12;
  *last = (off + 64u + z.klen + z.img_len) >> 12;                       /* (a bound: the record's header and key are small) */
}
static void img_read(store_t *s, uint32_t zid) {                         /* (a reader that is not in the record mode: the pages are mapped, no bit is set) */
  store_img_t im;
  store_read_lock();
  if (store_image_read(s, zid, &im) == 0) store_img_release(s, &im);
  store_read_unlock();
}
static void img_bits(store_t *s, uint32_t zid, int set) {
  uint32_t sn;
  uint64_t p, last;
  img_page_of(s, zid, &sn, &p, &last);
  for (; p <= last; p++) (void)store_test_seg_bit(s, sn, p, set);
}
static void test_image_residency_bits(void) {
  printf("[image residency bitmaps (fix B)]\n");
  tdir_t d;
  tdir_new(&d, "imgres");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint32_t zid[16];
  for (uint32_t i = 0; i < 16; i++) CHECK_EQ(put_i(s, 0, i, 1, &zid[i]), 0);
  atomic_store(&store_test_res_hold, true);
  usleep(150000);                                                        /* (the thread finishes a slice it may be in) */
  store_residency_counts_t r0, r1, r2;
  uint64_t m0, c0, n0, m1, c1, n1;
  /* a clear bit: not resident, counted, asked about (its chunk not looked at in the last second); no mincore() on the asking thread */
  img_bits(s, zid[1], 0);
  age_chunk_of(s, zid[1]);
  store_residency_counts(&r0);
  store_nofault_counts(&m0, &c0, &n0);
  CHECK(!resident_of(s, zid[1]));
  store_residency_counts(&r1);
  store_nofault_counts(&m1, &c1, &n1);
  CHECK_EQ(m1, m0);
  CHECK(r1.miss > r0.miss);
  CHECK(r1.asked > r0.asked);
  CHECK(r1.entries >= 256u);                                              /* (a segment of 1 MiB: 256 pages) */
  /* the page mapped by a read that notes nothing (another thread, fault-around): the ask's answer sets the bit (res_refreshed) */
  bool set = false;
  for (int t = 0; t < 50 && !set; t++) {
    img_read(s, zid[1]);
    img_bits(s, zid[1], 0);
    age_chunk_of(s, zid[1]);
    store_residency_counts(&r0);
    (void)resident_of(s, zid[1]);
    (void)store_residency_drain();
    store_residency_counts(&r1);
    set = resident_of(s, zid[1]) && r1.refreshed > r0.refreshed;
    if (!set) usleep(2000);
  }
  CHECK(set);
  /* a set bit is trusted while its chunk was looked at within 2 s: 1.25 s after the look it still is (before fix B: a second), and the chunk is asked about once, with no park, so that a
   * chunk in use stays trusted whatever a pass of the sweep takes ... (the time of the look is set by the test: no sleep, no margin) */
  img_bits(s, zid[1], 4 + 5);
  store_residency_counts(&r0);
  store_nofault_counts(&m0, &c0, &n0);
  CHECK(resident_of(s, zid[1]));
  store_residency_counts(&r2);
  CHECK(resident_of(s, zid[1]));
  store_residency_counts(&r1);
  store_nofault_counts(&m1, &c1, &n1);
  CHECK(r1.hit > r0.hit);
  CHECK(r2.asked > r0.asked);
  CHECK_EQ(r1.asked, r2.asked);                                           /* (one ask a chunk until it is looked at) */
  CHECK_EQ(m1, m0);
  /* ... and with no look (the residency thread is held) it is not trusted 2.5 s after the look: "stale", the zone is the store threads' (the bound of a page that left memory meanwhile) */
  img_bits(s, zid[1], 4 + 10);
  store_residency_counts(&r0);
  CHECK(!resident_of(s, zid[1]));
  store_residency_counts(&r1);
  CHECK(r1.stale > r0.stale);
  CHECK_EQ(r1.asked, r0.asked);                                           /* (asked already) */
  /* the look the ask was for makes it trusted again; a chunk made old by the test (as after a long pass) is asked about once and trusted after its look */
  set = false;
  for (int t = 0; t < 50 && !set; t++) {
    img_read(s, zid[1]);
    (void)resident_of(s, zid[1]);
    (void)store_residency_drain();
    set = resident_of(s, zid[1]);
    if (!set) usleep(2000);
  }
  CHECK(set);
  {
    uint32_t sn1;
    uint64_t p1, l1;
    img_page_of(s, zid[1], &sn1, &p1, &l1);
    CHECK_EQ(store_test_seg_bit(s, sn1, p1, 3), 0);
    store_residency_counts(&r0);
    CHECK(!resident_of(s, zid[1]));
    CHECK(!resident_of(s, zid[1]));
    store_residency_counts(&r1);
    CHECK(r1.stale > r0.stale);
    CHECK_EQ(r1.asked, r0.asked + 1);
    CHECK(store_residency_drain() >= 1);
    set = false;
    for (int t = 0; t < 50 && !set; t++) {
      img_read(s, zid[1]);
      (void)resident_of(s, zid[1]);
      (void)store_residency_drain();
      set = resident_of(s, zid[1]);
      if (!set) usleep(2000);
    }
    CHECK(set);
  }
  /* a store thread's read in its record mode sets the bits of what it read (res_recorded), with no ask */
  img_bits(s, zid[2], 0);
  store_residency_counts(&r0);
  CHECK(!store_reader_record(true));
  img_read(s, zid[2]);
  CHECK(store_reader_record(false));
  store_residency_counts(&r1);
  CHECK(r1.recorded > r0.recorded);
  CHECK(resident_of(s, zid[2]));
  /* asks of a slot with no store, of segment 0, of a page past a bitmap: nothing is looked at, nothing breaks (the ring emptied first: the read above asks about its chunk when that
   * was looked at more than a second ago, wherever zid[2] lies) */
  (void)store_residency_drain();
  store_residency_counts(&r0);
  store_nofault_counts(&m0, &c0, &n0);
  store_test_residency_ask((uintptr_t)7 << 61 | (uintptr_t)1 << 50);
  store_test_residency_ask((uintptr_t)0 << 61 | (uintptr_t)0 << 50 | 3u);
  store_test_residency_ask((uintptr_t)0 << 61 | (uintptr_t)1 << 50 | ((uintptr_t)1 << 40));
  CHECK_EQ(store_residency_drain(), 3u);
  store_residency_counts(&r1);
  store_nofault_counts(&m1, &c1, &n1);
  CHECK_EQ(m1, m0);
  CHECK_EQ(r1.refreshed, r0.refreshed);
  CHECK_EQ(r1.swept, r0.swept);
  /* the sweep (one pass on this thread, store_test_residency_sweep(): the residency thread stays held, no timing): a bit set for a page that is not mapped (a page of the segment past its
   * records that the kernel calls not resident) is cleared and counted gone; the bit of a mapped page stays */
  uint32_t sn;
  uint64_t p, last, hole = 0;
  img_page_of(s, zid[3], &sn, &p, &last);
  for (uint64_t q = 255; q > last + 1 && !hole; q--)
    if (store_test_seg_bit(s, sn, q, 2) == 0) hole = q;
  store_residency_counts(&r0);
  if (hole) {
    CHECK_EQ(store_test_seg_bit(s, sn, hole, 1), 0);
    (void)store_test_seg_bit(s, sn, hole, 3);
    CHECK(store_test_residency_sweep() > 0);
    CHECK_EQ(store_test_seg_bit(s, sn, hole, -1), 0);
    store_residency_counts(&r1);
    CHECK(r1.gone > r0.gone);
    uint32_t sn1;
    uint64_t p1, l1;
    img_page_of(s, zid[1], &sn1, &p1, &l1);
    CHECK(store_test_seg_bit(s, sn1, p1, 2) != 1 || store_test_seg_bit(s, sn1, p1, -1) == 1);     /* (the bit of a page the kernel calls mapped stays) */
    /* page reclaim: 16 or more bits of trusted chunks found gone in a second (and at least one in 1,024 of the set bits of the trusted chunks looked at) withdraw the trust for a while (res_pressed_s, the residency
     * thread's count once a second: it runs while held).  Gone bits of chunks nobody trusted do not count: first the same holes in chunks not looked at for long */
    unsigned holes = 0;
    for (uint64_t q = 255; q > last + 1 && holes < 20; q--)
      if (store_test_seg_bit(s, sn, q, 2) == 0 && store_test_seg_bit(s, sn, q, 1) == 0) {
        (void)store_test_seg_bit(s, sn, q, 3);
        holes++;
      }
    if (holes >= 16) {
      store_residency_counts(&r0);
      CHECK(store_test_residency_sweep() > 0);
      usleep(2200000);                                                   /* (two counts of the residency thread) */
      store_residency_counts(&r1);
      CHECK(r1.gone >= r0.gone + 16);
      CHECK_EQ(r1.pressed_s, r0.pressed_s);
      CHECK(!store_test_res_pressed());
      holes = 0;
      for (uint64_t q = 255; q > last + 1 && holes < 20; q--)
        if (store_test_seg_bit(s, sn, q, 2) == 0 && store_test_seg_bit(s, sn, q, 1) == 0) {
          (void)store_test_seg_bit(s, sn, q, 4 + 5);                    /* (looked at 1.25 s ago: trusted, and not so lately that the sweep skips it) */
          holes++;
        }
      CHECK(holes >= 16);
      store_residency_counts(&r0);
      CHECK(store_test_residency_sweep() > 0);
      bool pressed = false;
      for (int k = 0; k < 1000 && !pressed; k++) {                     /* (the thread's next count, within about a second; 10 s at most on a loaded host) */
        usleep(10000);
        store_residency_counts(&r1);
        pressed = r1.pressed_s > r0.pressed_s;
      }
      CHECK(pressed);
      CHECK(!resident_of(s, zid[1]));                                    /* (no bit is trusted while pressed: the store threads attach) */
      for (int k = 0; k < 2500 && store_test_res_pressed(); k++) usleep(10000);     /* (ten seconds without pages leaving: trusted again) */
      CHECK(!store_test_res_pressed());
    }
  } else {
    printf("  (every page of the segment is mapped here: the clearing of a bit is not checked)\n");
    (void)store_test_seg_bit(s, sn, p, 3);
    CHECK(store_test_residency_sweep() > 0);
    store_residency_counts(&r1);
  }
  CHECK(r1.swept > r0.swept);
  /* the seed finds a mapped page whose bit is clear with nobody asking (the first look at the used part of a segment after the open), and the zone is resident for the workers then */
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_open_segments(s);
    /* (the seed's look can report the page not resident although it is mapped: right after the open the store's threads change the process's map, and FreeBSD's kern_mincore() then
     * writes "not resident" for pages it had found mapped (dns_store.c, st_mc_confirm(); seen in most runs on ZFS, where the open maps more).  Only a "not resident" for a set bit is
     * asked about again; a clear bit stays clear, which costs a park in the server and a try here: memory pressure can also take the page away between the read and the look.  After the
     * first look the seed is done, and a bit set on another page of the chunk of 64 pages, which the test makes as if not looked at for long, makes the sweep look at the chunk again) */
    uint32_t sn4;
    uint64_t p4, l4;
    img_page_of(s, zid[4], &sn4, &p4, &l4);
    bool found = false;
    for (int t = 0; t < 50 && !found; t++) {
      img_read(s, zid[4]);                                               /* (mapped, no bit: nothing has looked yet) */
      if (t) {
        (void)store_test_seg_bit(s, sn4, p4, 0);
        (void)store_test_seg_bit(s, sn4, p4 ^ 1u, 1);
        (void)store_test_seg_bit(s, sn4, p4, 3);
      }
      store_residency_counts(&r0);
      const uint64_t sw = store_test_residency_sweep();
      store_residency_counts(&r1);
      found = r1.found > r0.found;
      if (!found)
        printf("  (try %d: the sweep looked at %llu pages, found %llu, gone %llu; page %llu of segment %u: kernel %d, bit %d)\n", t, (unsigned long long)sw,
               (unsigned long long)(r1.found - r0.found), (unsigned long long)(r1.gone - r0.gone), (unsigned long long)p4, sn4, store_test_seg_bit(s, sn4, p4, 2), store_test_seg_bit(s, sn4, p4, -1));
    }
    CHECK(found);
    CHECK(resident_touched(s, zid[4]));
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_res_hold, false);
  tdir_free(&d);
}

/* fix B review (S2): a store that has no place in the residency thread's registry (more stores open than it looks after) would keep bits nobody clears: its index gets no bitmap (a no-fault
 * lookup reads the slots as before 0.7) and store_image_resident() says no, also after a store thread's read */
/* FreeBSD's kern_mincore() writes "not resident" for mapped pages when the process's map changes during the call (dns_store.c, st_mc_confirm()).  A thread maps and unmaps memory beside
 * the residency sweep (a server's allocator and the store's own mappings do that all the time): the sweep must not clear the bit of a page that stays mapped, and count it gone.  Before
 * the fix the sweep counted such pages "gone" here in most rounds. */
static atomic_bool g_mc_stop;
static void *mc_churn_main(void *a) {
  (void)a;
  while (!atomic_load(&g_mc_stop)) {
    void *p = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (p != MAP_FAILED) munmap(p, 65536);
    usleep(20);
  }
  return NULL;
}
static void test_image_residency_mincore_restart(void) {
  printf("[image residency: mincore() beside a thread that changes the map (FreeBSD kern_mincore() restarts)]\n");
  tdir_t d;
  tdir_new(&d, "mcrestart");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint32_t zid[16];
  for (uint32_t i = 0; i < 16; i++) CHECK_EQ(put_i(s, 0, i, 1, &zid[i]), 0);
  atomic_store(&store_test_res_hold, true);
  usleep(150000);
  uint32_t sn;
  uint64_t p0, last;
  img_page_of(s, zid[15], &sn, &p0, &last);
  for (uint32_t i = 0; i < 16; i++) img_read(s, zid[i]);                 /* (the used pages mapped in this process) */
  (void)store_test_residency_sweep();                                   /* (the seed, done before the thread starts) */
  /* the bits of the pages the kernel calls mapped are set by the test, not left to the seed: the seed's look sets a bit only for a page it found mapped, and that look itself can meet a
   * change of the map (the store's threads after the open) and report the pages not resident: only a set bit is asked about again (st_mc_confirm()); a clear one costs a park */
  unsigned mapped = 0;
  bool map_at[256] = { false };
  CHECK(last < 256);
  for (uint64_t q = 0; q <= last && q < 256; q++)
    if (store_test_seg_bit(s, sn, q, 2) == 1) {
      (void)store_test_seg_bit(s, sn, q, 1);
      map_at[q] = true;
      mapped++;
    }
  CHECK(mapped >= 1);
  store_residency_counts_t r0, r1;
  store_residency_counts(&r0);
  atomic_store(&g_mc_stop, false);
  pthread_t th;
  CHECK_EQ(pthread_create(&th, NULL, mc_churn_main, NULL), 0);
  for (int k = 0; k < 400; k++) {
    for (uint64_t q = 0; q <= last && q < 256; q++)
      if (map_at[q]) (void)store_test_seg_bit(s, sn, q, 1);                 /* (the bits of the mapped pages set again: every round asks about each of them) */
    for (uint64_t q = 0; q <= last; q += 64) (void)store_test_seg_bit(s, sn, q, 3);     /* (every chunk as if not looked at for long: the sweep looks at all of them) */
    (void)store_test_residency_sweep();
    usleep(16000);                                                       /* (a slice of the residency thread a tick, as it runs: the re-checks stay within their calls of a second) */
  }
  atomic_store(&g_mc_stop, true);
  pthread_join(th, NULL);
  store_residency_counts(&r1);
  unsigned kept = 0;
  for (uint64_t q = 0; q <= last && q < 256; q++) kept += map_at[q] && store_test_seg_bit(s, sn, q, -1) == 1;
  printf("  %u mapped pages with their bits set; 400 sweeps beside the thread: %llu looked at, %llu counted gone, %llu answers corrected (res_mincore_retry), bits set after: %u\n", mapped,
         (unsigned long long)(r1.swept - r0.swept), (unsigned long long)(r1.gone - r0.gone), (unsigned long long)(r1.mc_retry - r0.mc_retry), kept);
  CHECK(r1.swept > r0.swept);
  CHECK_EQ(r1.gone, r0.gone);                                           /* (no page that stayed mapped is counted gone) */
  CHECK(kept >= mapped);
  /* the re-checks are bounded (16,384 one-page calls a second): bits set for pages that are not mapped (the segment past its records) and asked about over and over use the calls up, and
   * past them a page is taken for gone unchecked (res_mincore_capped), its bit cleared */
  unsigned holes = 0;
  bool hole_at[256] = { false };
  for (uint64_t q = last + 2; q < 256; q++) holes += hole_at[q] = store_test_seg_bit(s, sn, q, 2) == 0;
  if (holes >= 32) {
    store_residency_counts(&r0);
    for (int k = 0; k < 2000; k++) {
      for (uint64_t q = 0; q < 256; q++)
        if (hole_at[q]) (void)store_test_seg_bit(s, sn, q, 1);
      for (uint64_t q = 0; q < 256; q += 64) (void)store_test_seg_bit(s, sn, q, 3);
      (void)store_test_residency_sweep();
      store_residency_counts(&r1);
      if (r1.mc_capped > r0.mc_capped) break;
    }
    printf("  %u pages not mapped with their bits set, asked about until the cap: %llu taken for gone unchecked, %llu gone in all\n", holes, (unsigned long long)(r1.mc_capped - r0.mc_capped),
           (unsigned long long)(r1.gone - r0.gone));
    CHECK(r1.mc_capped > r0.mc_capped);
    for (uint64_t q = 0; q < 256; q++)
      if (hole_at[q]) CHECK_EQ(store_test_seg_bit(s, sn, q, -1), 0);   /* (a page past the cap is cleared all the same) */
  } else {
    printf("  (fewer than 32 pages of the segment are not mapped here: the cap is not checked)\n");
  }
  atomic_store(&store_test_res_hold, false);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

static void test_image_residency_no_slot(void) {
  printf("[image residency: a store the residency thread does not look after]\n");
  enum { NS = 9 };
  tdir_t d[NS];
  store_t *st[NS] = { 0 };
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  for (int k = 0; k < NS; k++) {
    char nm[32];
    snprintf(nm, sizeof(nm), "noslot%d", k);
    tdir_new(&d[k], nm);
    CHECK_EQ(store_open(d[k].fd, &o, &st[k]), 0);
    if (st[k]) store_view_add(st[k], "default");
  }
  store_t *s = st[NS - 1];                                               /* (the registry has 8 places: one store at most is open in the tests before this one) */
  if (s) {
    uint32_t z;
    CHECK_EQ(put_i(s, 0, 5, 1, &z), 0);
    CHECK(!store_reader_record(true));
    img_read(s, z);
    CHECK(store_reader_record(false));
    CHECK(!resident_of(s, z));
    char nm[160];
    uint32_t cand[4];
    name_of(5, nm, sizeof(nm));
    (void)store_reader_nofault(true);
    store_read_lock();
    const unsigned got = store_find_cand(s, 0, nm, strlen(nm), cand, 4);
    store_read_unlock();
    CHECK(!store_reader_cold());                                         /* (no bitmap: the slot is read) */
    (void)store_reader_nofault(false);
    CHECK(got >= 1 && cand[0] == z);
  }
  for (int k = 0; k < NS; k++) {
    if (st[k]) CHECK_EQ(store_close(st[k]), 0);
    tdir_free(&d[k]);
  }
}

static void test_resident(int mode) {
  printf("[store_image_resident: %s mode]\n", mode == STORE_MODE_MAP ? "map" : "copy");
  tdir_t d;
  tdir_new(&d, "resident");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  uint32_t zid[40];
  for (uint32_t i = 0; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, &zid[i]), 0);
  /* a record that was written is in the page cache (and its segment is open) in MAP mode; COPY mode never says yes (a read with pread can block) */
  const bool yes_ok = fs_reports_written_pages(&d);
  if (yes_ok || mode != STORE_MODE_MAP)
    for (uint32_t i = 0; i < 40; i += 7) CHECK_EQ(resident_touched(s, zid[i]), mode == STORE_MODE_MAP);
  /* flake 103: a store thread's image read in its record mode sets the bits of the record's pages; the worker trusts them once their chunk was looked at lately: the read asked for that look
   * when the chunk had not had one in the last second (on a file system whose written pages are not mapped, ZFS, nothing looked at it yet), and the look is the residency thread's (here the
   * test's drain, the thread being held).  The worker's question itself calls no mincore() */
  {
    atomic_store(&store_test_res_hold, true);
    usleep(150000);
    uint64_t m0, c0, n0, m1, c1, n1;
    CHECK(!store_reader_record(true));
    store_img_t im;
    store_read_lock();
    CHECK_EQ(store_image_read(s, zid[3], &im), 0);
    store_img_release(s, &im);
    store_read_unlock();
    CHECK(store_reader_record(false));
    (void)store_residency_drain();
    store_nofault_counts(&m0, &c0, &n0);
    CHECK_EQ(resident_of(s, zid[3]), mode == STORE_MODE_MAP);
    store_nofault_counts(&m1, &c1, &n1);
    CHECK_EQ(m1, m0);
    atomic_store(&store_test_res_hold, false);
  }
  /* a zone with no image (known), and a zone id that is free, are not resident */
  {
    char nm[160];
    uint32_t kz = STORE_NONE;
    name_of(1, nm, sizeof(nm));
    store_meta_t m = meta_of(1, 2);
    CHECK_EQ(store_set_known(s, 0, nm, strlen(nm), &m, &kz), 0);
    CHECK(kz == zid[1]);
  }
  CHECK(!resident_of(s, zid[1]));
  {
    store_zone_t z;
    store_read_lock();
    CHECK_EQ(store_zone_get(s, zid[2], &z), 0);
    store_zone_t bad = z;
    bad.loc = 0;
    CHECK(!store_image_resident(s, &bad));                               /* (no record) */
    bad = z;
    bad.loc = (z.loc & ((1ull << 36) - 1)) | (7ull << 36);              /* (a segment that does not exist) */
    CHECK(!store_image_resident(s, &bad));
    bad = z;
    bad.loc = (z.loc & ((1ull << 36) - 1));                              /* (segment 0) */
    CHECK(!store_image_resident(s, &bad));
    bad = z;
    bad.img_len = 4u << 20;                                              /* (a record of many pages, or past the mapping) */
    CHECK(!store_image_resident(s, &bad));
    store_read_unlock();
  }
  CHECK_EQ(store_close(s), 0);
  /* after a reopen no segment is open: the answer is no until something (here the image read) opens it; then it is yes in MAP mode */
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(!resident_of(s, zid[2]));                                      /* (no segment is open yet) */
    store_open_segments(s);
    if (yes_ok || mode != STORE_MODE_MAP) CHECK_EQ(resident_touched(s, zid[2]), mode == STORE_MODE_MAP);       /* (opened: the pages written before the close are in the page cache) */
    store_img_t im;
    store_read_lock();
    CHECK_EQ(store_image_read(s, zid[2], &im), 0);
    store_img_release(s, &im);
    store_read_unlock();
    if (yes_ok || mode != STORE_MODE_MAP) CHECK_EQ(resident_touched(s, zid[2]), mode == STORE_MODE_MAP);       /* (after the read: the page cache may have let the pages go again since, resident_touched() reads them in again) */
    if (mode == STORE_MODE_MAP) {
      /* the pages leave the page cache (as far as the system lets a test make it): the answer follows, whichever it is, and never crashes */
      store_zone_t z;
      store_read_lock();
      CHECK_EQ(store_zone_get(s, zid[2], &z), 0);
      store_read_unlock();
      char sp[700];
      fpath(&d, "seg.1", sp, sizeof(sp));
      int fd = open(sp, O_RDWR);
      if (fd >= 0) {
        (void)fsync(fd);
        (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
        close(fd);
      }
      (void)resident_of(s, zid[2]);
    }
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7 (Round 6): COPY mode reads a record through the reading thread's buffer (store_image_read()): images of a size that fits the first buffer, one that makes it grow, and one past the
 * largest buffer (read into its own buffer directly) read back the same, with the buffer and without it (store_test_rbuf_off), and from a thread that ends (its buffer is freed: ASan) */
typedef struct {
  store_t *s;
  const uint32_t *zid;
  const size_t *len;
  int n, bad;
} rbuf_arg_t;
static int rbuf_read_all(store_t *s, const uint32_t *zid, const size_t *len, int n) {
  int bad = 0;
  for (int k = 0; k < n; k++) {
    store_img_t im;
    store_read_lock();
    const int r = store_image_read(s, zid[k], &im);
    store_read_unlock();
    if (r != 0) {
      bad++;
      continue;
    }
    const uint8_t *p = im.data;
    bool same = im.len == len[k];
    for (size_t o = 0; same && o < len[k]; o++) same = p[o] == (uint8_t)(o * 7u + (size_t)k);
    bad += !same;
    store_img_release(s, &im);
  }
  return bad;
}
static void *rbuf_thread(void *arg) {
  rbuf_arg_t *a = arg;
  a->bad = rbuf_read_all(a->s, a->zid, a->len, a->n);
  return NULL;
}
static void test_rbuf(void) {
  printf("[COPY reads through the thread's buffer]\n");
  tdir_t d;
  tdir_new(&d, "rbuf");
  store_opts_t o;
  small_opts(&o);
  o.mode = STORE_MODE_COPY;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  const size_t len[4] = { 1000, 100000, 300000, 1500000 };      /* (fits 64 KiB; grows it to 128 KiB; grows it again; past 1 MiB: direct) */
  uint32_t zid[4];
  for (int k = 0; k < 4; k++) {
    uint8_t *img = malloc(len[k]);
    for (size_t x = 0; x < len[k]; x++) img[x] = (uint8_t)(x * 7u + (size_t)k);
    char nm[32];
    snprintf(nm, sizeof(nm), "rbuf%d.example", k);
    store_meta_t m = meta_of((uint32_t)k, 1);
    CHECK_EQ(store_put(s, 0, nm, strlen(nm), &m, img, len[k], &zid[k]), 0);
    free(img);
  }
  CHECK_EQ(store_commit(s), 0);
  CHECK_EQ(rbuf_read_all(s, zid, len, 4), 0);
  CHECK_EQ(rbuf_read_all(s, zid, len, 4), 0);                    /* (the buffer reused) */
  atomic_store(&store_test_rbuf_off, 1);
  CHECK_EQ(rbuf_read_all(s, zid, len, 4), 0);
  atomic_store(&store_test_rbuf_off, 0);
  rbuf_arg_t a = { s, zid, len, 4, -1 };
  pthread_t th;
  CHECK_EQ(pthread_create(&th, NULL, rbuf_thread, &a), 0);
  pthread_join(th, NULL);
  CHECK_EQ(a.bad, 0);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* 0.7 attach-align (seg_align_pos()): with a record size forced (store_test_align_rs), no record that need not cross a record boundary crosses one unless skipping to the boundary would
 * skip more than half a record; images read back the same after the cleaner moved them and after a reopen; the counters count the moves and the skipped bytes; the bytes skipped are dead
 * bytes of their segment; no alignment (UINT32_MAX) moves nothing.  Returns the records that cross a boundary they need not cross. */
static uint64_t align_scan(store_t *s, uint32_t n, const uint64_t *ver, uint64_t rs, bool aligned_store, const char *what) {
  uint64_t cross = 0, bad = 0, aligned = 0;
  for (uint32_t i = 0; i < n; i++) {
    if (!ver[i]) continue;
    CHECK(verify_i(s, 0, i, ver[i]));
    store_read_lock();
    const uint32_t z = find_i(s, 0, i);
    store_zone_t zi;
    const bool got = z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.state == STORE_STATE_STORED;
    store_read_unlock();
    CHECK(got);
    if (!got) continue;
    const uint64_t off = (zi.loc & ((1ull << 36) - 1)) * 64, rlen = (64u + (((uint64_t)zi.klen + 15u) & ~15ull) + zi.img_len + 63u) & ~63ull;
    const uint64_t o = off % rs;
    aligned += o == 0;
    if ((o + rlen + rs - 1) / rs > (rlen + rs - 1) / rs) {
      cross++;
      if (aligned_store && o >= rs / 2) bad++;              /* (the end before it was at o: the boundary was at most half a record away, so the record should have started there) */
    }
  }
  printf("  %s: record size %" PRIu64 ": %" PRIu64 " records at a boundary, %" PRIu64 " cross one they need not cross (%" PRIu64 " that should not)\n", what, rs, aligned, cross, bad);
  CHECK_EQ(bad, 0);
  return cross;
}
static void test_align(void) {
  printf("[images aligned to the record size (COPY mode on ZFS)]\n");
  const uint32_t sizes[3] = { 1024, 4096, UINT32_MAX };
  uint64_t cross_off = 0, cross_on = 0;
  for (int k = 0; k < 3; k++) {
    tdir_t d;
    tdir_new(&d, "align");
    store_opts_t o;
    small_opts(&o);
    o.mode = STORE_MODE_COPY;
    o.seg_size = 256u << 10;
    o.compact_rate = UINT64_MAX;
    o.scrub_interval_s = UINT32_MAX;
    atomic_store(&store_test_align_rs, sizes[k]);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { atomic_store(&store_test_align_rs, 0); tdir_free(&d); return; }
    store_view_add(s, "default");
    enum { N = 600 };
    uint64_t ver[N];
    memset(ver, 0, sizeof(ver));
    fill_dead(s, N, ver);                           /* (new zones, and replacements: the record written before the mutex, st_prewrite(), and the one inside it) */
    CHECK_EQ(store_commit(s), 0);
    store_stats_t st;
    store_stats(s, &st);
    const uint64_t rs = sizes[k] == UINT32_MAX ? 4096 : sizes[k];
    printf("  align_bytes %u, pads %" PRIu64 ", pad bytes %" PRIu64 ", prewrites %" PRIu64 ", used %" PRIu64 ", live %" PRIu64 "\n", st.align_rs, st.align_pads, st.align_pad_bytes,
           st.image_prewrites, st.seg_used_bytes, st.seg_live_bytes);
    if (sizes[k] == UINT32_MAX) {
      CHECK_EQ(st.align_rs, 0);
      CHECK_EQ(st.align_pads, 0);
      cross_off = align_scan(s, N, ver, rs, false, "not aligned");
      CHECK(cross_off > 0);
    } else {
      CHECK_EQ(st.align_rs, sizes[k]);
      CHECK(st.align_pads > 0);
      CHECK(st.align_pad_bytes > 0 && st.align_pad_bytes < st.align_pads * (rs / 2 + 1));
      CHECK(st.image_prewrites > 0);
      CHECK(st.seg_used_bytes - st.seg_live_bytes >= st.align_pad_bytes);       /* (the skipped bytes are dead bytes) */
      const uint64_t c = align_scan(s, N, ver, rs, true, "written");
      if (sizes[k] == 4096) cross_on = c;
      store_compact_report_t rep;
      uint64_t moved = 0;
      for (int it = 0; it < 40; it++) {
        CHECK_EQ(store_compact(s, 0, true, &rep), 0);
        CHECK_EQ(rep.bad_records, 0);
        moved += rep.moved_records;
        if (!rep.moved_records && !rep.segs_freed) break;
      }
      CHECK(moved > 0);
      (void)align_scan(s, N, ver, rs, true, "after the cleaner");
      check_consistent(s, "aligned, after the cleaner");
    }
    CHECK_EQ(store_close(s), 0);
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      (void)align_scan(s, N, ver, rs, sizes[k] != UINT32_MAX, "after a reopen");
      check_consistent(s, "aligned, reopen");
      CHECK_EQ(store_close(s), 0);
    }
    atomic_store(&store_test_align_rs, 0);
    tdir_free(&d);
  }
  CHECK(cross_on < cross_off);

  /* `store-align no` (no_align) wins over the record size; a store written so and opened again with the alignment on keeps its records where they are (they are read as before), the
   * zones written again and the records the cleaner moves are aligned */
  {
    tdir_t d;
    tdir_new(&d, "alignexist");
    store_opts_t o;
    small_opts(&o);
    o.mode = STORE_MODE_COPY;
    o.seg_size = 256u << 10;
    o.compact_rate = UINT64_MAX;
    o.scrub_interval_s = UINT32_MAX;
    o.no_align = true;
    atomic_store(&store_test_align_rs, 4096);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    enum { N = 600 };
    uint64_t ver[N];
    memset(ver, 0, sizeof(ver));
    uint64_t c0 = 0, c1 = 0, c2 = 0;
    if (s) {
      store_view_add(s, "default");
      fill_dead(s, N, ver);
      CHECK_EQ(store_commit(s), 0);
      store_stats_t st;
      store_stats(s, &st);
      CHECK(st.align_rs == 0 && st.align_pads == 0);
      c0 = align_scan(s, N, ver, 4096, false, "store-align no");
      CHECK(c0 > 0);
      CHECK_EQ(store_close(s), 0);
    }
    o.create = false;
    o.no_align = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      CHECK(st.align_rs == 4096 && st.align_pads == 0);
      c1 = align_scan(s, N, ver, 4096, false, "reopened with the alignment on, nothing written");
      CHECK_EQ(c1, c0);                                                      /* (the records stay where they are) */
      for (uint32_t i = 0; i < N; i++)
        if (ver[i] && i % 2 == 0) { CHECK_EQ(put_i(s, 0, i, 4, NULL), 0); ver[i] = 4; }
      CHECK_EQ(store_commit(s), 0);
      store_compact_report_t rep;
      for (int it = 0; it < 40; it++) {
        CHECK_EQ(store_compact(s, 0, true, &rep), 0);
        if (!rep.moved_records && !rep.segs_freed) break;
      }
      store_stats(s, &st);
      c2 = align_scan(s, N, ver, 4096, false, "half written again, then the cleaner");
      printf("  existing store: %" PRIu64 " -> %" PRIu64 " -> %" PRIu64 " records cross a boundary they need not cross, %" PRIu64 " pads\n", c0, c1, c2, st.align_pads);
      CHECK(st.align_pads > 0 && c2 < c1);
      check_consistent(s, "existing store aligned");
      CHECK_EQ(store_close(s), 0);
    }
    atomic_store(&store_test_align_rs, 0);
    tdir_free(&d);
  }
}

static void test_hot_list(void) {
  printf("[hot.list: write, read, and what is not trusted]\n");
  tdir_t d, d2;
  tdir_new(&d, "hot");
  tdir_new(&d2, "hot2");
  store_opts_t o;
  small_opts(&o);
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL, *s2 = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  CHECK_EQ(store_open(d2.fd, &o, &s2), 0);
  if (!s || !s2) { tdir_free(&d); tdir_free(&d2); return; }
  uint32_t *ids = NULL;
  size_t n = 99;
  CHECK_EQ(store_hot_read(s, &ids, &n), -ENOENT);                       /* (no file: a first start) */
  CHECK(ids == NULL && n == 0);
  CHECK_EQ(store_hot_write(s, NULL, 0), 0);                             /* (an empty list: no file, no error) */
  CHECK_EQ(store_hot_read(s, &ids, &n), -ENOENT);
  CHECK(ids == NULL && n == 0);
  enum { N = 5000 };
  uint32_t *w = malloc(N * sizeof(*w));
  for (uint32_t i = 0; i < N; i++) w[i] = (i * 2654435761u) % 1000003u;
  CHECK_EQ(store_hot_write(s, w, N), 0);
  CHECK_EQ(store_hot_read(s, &ids, &n), 0);
  CHECK(n == N && ids && memcmp(ids, w, N * sizeof(*w)) == 0);           /* (the order is the list's) */
  free(ids);
  ids = NULL;
  CHECK_EQ(store_hot_write(s, w, 3), 0);                                /* (a shorter list replaces it: the file is cut) */
  CHECK_EQ(store_hot_read(s, &ids, &n), 0);
  CHECK(n == 3 && ids && memcmp(ids, w, 3 * sizeof(*w)) == 0);
  free(ids);
  ids = NULL;
  CHECK_EQ(store_hot_write(s, w, STORE_HOT_MAX + 1), -EINVAL);
  CHECK_EQ(store_hot_write(s, NULL, 1), -EINVAL);
  CHECK_EQ(store_hot_write(NULL, w, 1), -EINVAL);
  CHECK_EQ(store_hot_write(s, w, N), 0);
  char hp[700], hp2[700];
  fpath(&d, "hot.list", hp, sizeof(hp));
  fpath(&d2, "hot.list", hp2, sizeof(hp2));
  /* the list of another store (another uuid) is not trusted */
  {
    uint8_t buf[48 + N * 4];
    CHECK_EQ(read_at(hp, 0, buf, sizeof(buf)), 0);
    int fd = open(hp2, O_RDWR | O_CREAT, 0600);
    CHECK(fd >= 0 && write(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf));
    if (fd >= 0) close(fd);
    CHECK_EQ(store_hot_read(s2, &ids, &n), -EBADMSG);
    CHECK(ids == NULL && n == 0);
  }
  /* a byte of the header, of the ids, a file that is too short or too long, an unfinished write (the header is written last): none is trusted */
  const off_t spots[] = { 0, 9, 20, 30, 40, 48, 48 + 4000 };
  for (size_t k = 0; k < sizeof(spots) / sizeof(spots[0]); k++) {
    flip_byte(hp, spots[k]);
    CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
    CHECK(ids == NULL && n == 0);
    flip_byte(hp, spots[k]);                                            /* (back) */
    CHECK_EQ(store_hot_read(s, &ids, &n), 0);
    free(ids);
    ids = NULL;
  }
  CHECK_EQ(truncate(hp, 48 + 100), 0);
  CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
  CHECK_EQ(truncate(hp, 20), 0);
  CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
  CHECK_EQ(store_hot_write(s, w, N), 0);
  {
    uint8_t zero[48];
    memset(zero, 0, sizeof(zero));
    CHECK_EQ(write_at(hp, 0, zero, sizeof(zero)), 0);                   /* (the state of a write that did not finish) */
    CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
  }
  /* 0.7: hot.list is written in place with no fsync, so a crash can leave any mix of the old file and the new one on disk: only the old or the new list is taken.
   * Old list A (N ids), new list B (N other ids): B's header on A's ids, A's header on B's ids, and B's header with A's length (a cut that did not reach the disk) */
  {
    uint32_t *b = malloc(N * sizeof(*b));
    for (uint32_t i = 0; i < N; i++) b[i] = w[i] ^ 0x5a5a5u;
    static uint8_t fa[48 + N * 4], fb[48 + N * 4];
    CHECK_EQ(store_hot_write(s, w, N), 0);
    CHECK_EQ(read_at(hp, 0, fa, sizeof(fa)), 0);
    CHECK_EQ(store_hot_write(s, b, N), 0);
    CHECK_EQ(read_at(hp, 0, fb, sizeof(fb)), 0);
    CHECK_EQ(store_hot_read(s, &ids, &n), 0);                           /* (the new one) */
    CHECK(n == N && ids && memcmp(ids, b, N * sizeof(*b)) == 0);
    free(ids);
    ids = NULL;
    CHECK_EQ(write_at(hp, 48, fa + 48, N * 4), 0);                      /* (B's header, A's ids) */
    CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
    CHECK(ids == NULL && n == 0);
    CHECK_EQ(write_at(hp, 0, fa, 48), 0);                               /* (all of A: the old one) */
    CHECK_EQ(store_hot_read(s, &ids, &n), 0);
    CHECK(n == N && ids && memcmp(ids, w, N * sizeof(*w)) == 0);
    free(ids);
    ids = NULL;
    CHECK_EQ(write_at(hp, 48, fb + 48, N * 4), 0);                      /* (A's header, B's ids) */
    CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
    CHECK_EQ(store_hot_write(s, b, 3), 0);                              /* (B cut to 3 ids, but the file keeps the length of A) */
    CHECK_EQ(write_at(hp, 48 + 3 * 4, fa + 48 + 3 * 4, (N - 3) * 4), 0);
    CHECK_EQ(store_hot_read(s, &ids, &n), -EBADMSG);
    CHECK_EQ(store_hot_write(s, b, 3), 0);
    CHECK_EQ(store_hot_read(s, &ids, &n), 0);
    CHECK(n == 3 && ids && memcmp(ids, b, 3 * sizeof(*b)) == 0);
    free(ids);
    ids = NULL;
    CHECK_EQ(store_hot_write(s, NULL, 0), 0);                           /* (an empty list removes the file, twice is fine) */
    CHECK_EQ(store_hot_write(s, NULL, 0), 0);
    CHECK_EQ(store_hot_read(s, &ids, &n), -ENOENT);
    free(b);
  }
  free(w);
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(store_close(s2), 0);
  tdir_free(&d);
  tdir_free(&d2);
}

/* ---- 0.7 M2: group commit (store_set_known_n()) ---- */

/* an entry of a group: a name and the meta of zone i, with some of the traps of a manifest pass (a source id that another zone owns, none, a source number that changed) */
typedef struct { char nm[200]; store_meta_t m; } gk_t;
static void gk_make(gk_t *e, uint64_t K, uint32_t npool) {
  uint64_t r = mix64(K * 0x9e3779b97f4a7c15ull + 777);
  uint32_t i = (uint32_t)(r % npool);
  name_of(i, e->nm, sizeof(e->nm));
  e->m = meta_of(i, K);
  uint32_t p = (uint32_t)((r >> 20) % 100);
  if (p < 7) e->m.source_id = (int64_t)((r >> 32) % npool) + 1;          /* an id that another zone owns: a rename (-EEXIST), or the zone's own */
  else if (p < 10) e->m.source_id = 0;
  else if (p < 13) e->m.source = (uint16_t)((e->m.source + 1) % 4);
  e->m.flags = (uint16_t)((r >> 40) & 0x3f);
}

/* the same zone table: the records by zone id (names, states, flags, stamps, sources) and the counters of the views */
static bool same_tables(store_t *a, store_t *b, const char *what) {
  bool ok = true;
  uint32_t ca = 0, cb = 0;
  store_zone_t za, zb;
  store_read_lock();
  for (;;) {
    int ra = store_iter(a, &ca, &za), rb = store_iter(b, &cb, &zb);
    if (ra != rb) { printf("    %s: the tables end at different zones\n", what); ok = false; break; }
    if (ra <= 0) break;
    if (za.zid != zb.zid || za.view != zb.view || strcmp(za.name, zb.name) != 0 || za.state != zb.state || za.flags != zb.flags || za.serial != zb.serial || za.settings != zb.settings ||
        za.stamp_gen != zb.stamp_gen || za.stamp_time != zb.stamp_time || za.source_id != zb.source_id || za.source != zb.source || memcmp(za.digest, zb.digest, STORE_DIGEST_LEN) != 0) {
      printf("    %s: zone %u (%s) differs\n", what, za.zid, za.name);
      ok = false;
      break;
    }
    if (store_find(a, za.view, za.name, strlen(za.name)) != store_find(b, zb.view, zb.name, strlen(zb.name)) ||
        (za.source_id && store_find_source(a, za.source, za.source_id, za.view) != store_find_source(b, zb.source, zb.source_id, zb.view))) {
      printf("    %s: the indexes lead to different zones for %s\n", what, za.name);
      ok = false;
      break;
    }
  }
  store_read_unlock();
  store_stats_t sa, sb;
  store_stats(a, &sa);
  store_stats(b, &sb);
  if (sa.zones_known != sb.zones_known || sa.zones_stored != sb.zones_stored || sa.zones_rejected != sb.zones_rejected || sa.zones_nonstore != sb.zones_nonstore || sa.zones_free != sb.zones_free ||
      sa.zt_records != sb.zt_records || sa.nx_used != sb.nx_used || sa.ix_live != sb.ix_live || sa.sx_live != sb.sx_live || sa.nviews != sb.nviews) {
    printf("    %s: the counters differ: known %" PRIu64 "/%" PRIu64 " stored %" PRIu64 "/%" PRIu64 " free %" PRIu64 "/%" PRIu64 " hwm %" PRIu64 "/%" PRIu64 " ix_live %" PRIu64 "/%" PRIu64 " sx_live %" PRIu64 "/%" PRIu64 "\n",
           what, sa.zones_known, sb.zones_known, sa.zones_stored, sb.zones_stored, sa.zones_free, sb.zones_free, sa.zt_records, sb.zt_records, sa.ix_live, sb.ix_live, sa.sx_live, sb.sx_live);
    ok = false;
  }
  for (uint32_t v = 0; v < sa.nviews && v < STORE_MAX_VIEWS; v++)
    if (sa.views[v].known != sb.views[v].known || sa.views[v].stored != sb.views[v].stored || sa.views[v].rejected != sb.views[v].rejected) { printf("    %s: the counters of view %u differ\n", what, v); ok = false; }
  for (unsigned labels = 1; labels < 8; labels++)
    for (uint16_t v = 0; v < 2; v++)
      if (store_view_depth_count(a, v, labels) != store_view_depth_count(b, v, labels)) { printf("    %s: the depth counters differ (view %u, %u labels)\n", what, v, labels); ok = false; }
  return ok;
}

static void test_group_commit(int mode) {
  printf("[group commit: store_set_known_n() against store_set_known(), %s]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t da, db;
  tdir_new(&da, "gca");
  tdir_new(&db, "gcb");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.scrub_interval_s = UINT32_MAX;
  store_t *a = NULL, *b = NULL;
  atomic_store(&store_test_no_flusher, true);                            /* (the journal sizes are compared below: the checkpoints by size are made by the writer after its call, at the same points in both stores) */
  CHECK_EQ(store_open(da.fd, &o, &a), 0);
  CHECK_EQ(store_open(db.fd, &o, &b), 0);
  atomic_store(&store_test_no_flusher, false);
  if (!a || !b) { tdir_free(&da); tdir_free(&db); return; }
  store_view_add(a, "v0"); store_view_add(a, "v1");
  store_view_add(b, "v0"); store_view_add(b, "v1");
  /* the same start: stored zones (their images), some deleted (a free list) */
  for (uint32_t i = 0; i < 160; i++) { CHECK_EQ(put_i(a, (uint16_t)(i & 1), i, 1, NULL), 0); CHECK_EQ(put_i(b, (uint16_t)(i & 1), i, 1, NULL), 0); }
  for (uint32_t i = 0; i < 160; i += 5) {
    char nm[160];
    name_of(i, nm, sizeof(nm));
    CHECK_EQ(store_delete_name(a, (uint16_t)(i & 1), nm, strlen(nm)), 0);
    CHECK_EQ(store_delete_name(b, (uint16_t)(i & 1), nm, strlen(nm)), 0);
  }
  const uint32_t pool = 420;                                   /* (more names than zones: new, replaced, a name taken over) */
  uint64_t K = 100, groups = 0, entries = 0, errs = 0, ok_n = 0;
  uint64_t rng = 99;
  gk_t *e = malloc(sizeof(*e) * 200);
  store_known_t in[200];
  int res[200];
  uint32_t zb[200];
  while (entries < 6000) {
    rng = mix64(rng);
    unsigned n = 1 + (unsigned)(rng % 150);                    /* (above 64: the call splits it) */
    uint16_t view = (uint16_t)((rng >> 33) & 1);
    for (unsigned j = 0; j < n; j++) {
      gk_make(&e[j], K++, pool);
      if (((rng >> (8 + j % 20)) & 7) == 0 && j > 0) e[j] = e[j - 1 - (unsigned)((rng >> 50) % j)];      /* the same name, or the same source id, twice in a call */
      in[j].name = e[j].nm;
      in[j].len = strlen(e[j].nm);
      in[j].meta = &e[j].m;
    }
    CHECK_EQ(store_set_known_n(b, view, in, n, res, zb), 0);
    for (unsigned j = 0; j < n; j++) {
      uint32_t za = STORE_NONE;
      int ra = store_set_known(a, view, e[j].nm, strlen(e[j].nm), &e[j].m, &za);
      if (ra != res[j] || (ra == 0 && za != zb[j])) { printf("    group %" PRIu64 " entry %u: %d / zone %u, the group says %d / zone %u; name %s source %u id %lld view %u\n", groups, j, ra, za, res[j], zb[j], e[j].nm, e[j].m.source, (long long)e[j].m.source_id, view);
        for (unsigned q = 0; q < j; q++) if (e[q].m.source_id == e[j].m.source_id || strcmp(e[q].nm, e[j].nm) == 0) printf("      earlier entry %u: name %s source %u id %lld  (res %d)\n", q, e[q].nm, e[q].m.source, (long long)e[q].m.source_id, res[q]);
        CHECK(0); }
      if (ra < 0) errs++; else ok_n++;
    }
    groups++;
    entries += n;
  }
  printf("  %" PRIu64 " groups, %" PRIu64 " entries: %" PRIu64 " recorded, %" PRIu64 " refused (the source id of another zone)\n", groups, entries, ok_n, errs);
  CHECK(errs > 50 && ok_n > 3000);
  CHECK(same_tables(a, b, "after the calls"));
  check_consistent(a, "per entry");
  check_consistent(b, "group");
  store_stats_t sa, sb;
  store_stats(a, &sa);
  store_stats(b, &sb);
  CHECK(sb.group_records > 0 && sb.group_records < sb.group_entries && sb.group_entries >= ok_n);
  CHECK(sb.lsn < sa.lsn / 4);                                                      /* (a record a group, not one an entry; the sizes of the current journal files do not compare: a checkpoint after a growth cuts them when it is due) */
  printf("  journal: %" PRIu64 " records / %" PRIu64 " bytes for the group, %" PRIu64 " / %" PRIu64 " one entry at a time (%" PRIu64 " group records for %" PRIu64 " entries)\n",
         sb.lsn, sb.journal_bytes, sa.lsn, sa.journal_bytes, sb.group_records, sb.group_entries);
  /* the group store, closed and opened again, is the same tables */
  CHECK_EQ(store_close(b), 0);
  o.create = false;
  CHECK_EQ(store_open(db.fd, &o, &b), 0);
  if (b) {
    CHECK(same_tables(a, b, "after a clean restart"));
    CHECK_EQ(store_close(b), 0);
  }
  CHECK_EQ(store_close(a), 0);
  free(e);
  tdir_free(&da);
  tdir_free(&db);

  /* an entry that fails does not take the others with it: a name that is too long, a source number that does not exist, a view the store does not have, no name, bad arguments */
  store_opts_t o2;
  small_opts(&o2);
  o2.mode = mode;
  tdir_t dc;
  tdir_new(&dc, "gcc");
  store_t *c = NULL;
  CHECK_EQ(store_open(dc.fd, &o2, &c), 0);
  if (c) {
    store_view_add(c, "v0");
    gk_t g3[5];
    store_known_t i3[5];
    int r3[5];
    uint32_t z3[5];
    for (unsigned j = 0; j < 5; j++) { gk_make(&g3[j], 5000 + j * 11, 1000); i3[j].name = g3[j].nm; i3[j].len = strlen(g3[j].nm); i3[j].meta = &g3[j].m; }
    char longname[300];
    memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    i3[2].name = longname;
    i3[2].len = strlen(longname);                                              /* (over 255 octets) */
    g3[3].m.source = 99;                                                       /* (no such source number) */
    CHECK_EQ(store_set_known_n(c, 0, i3, 5, r3, z3), 0);
    CHECK_EQ(r3[0], 0); CHECK_EQ(r3[1], 0); CHECK_EQ(r3[2], -EINVAL); CHECK_EQ(r3[3], -EINVAL); CHECK_EQ(r3[4], 0);
    CHECK(z3[2] == STORE_NONE && z3[3] == STORE_NONE && z3[0] != STORE_NONE && z3[4] != STORE_NONE);
    CHECK_EQ(store_set_known_n(c, 7, i3, 1, r3, z3), 0);                       /* (a view the store does not have: the entry is refused) */
    CHECK_EQ(r3[0], -EINVAL);
    CHECK_EQ(store_set_known_n(c, 0, i3, 0, r3, z3), -EINVAL);                 /* (nothing to do is a call that is wrong) */
    CHECK_EQ(store_set_known_n(c, 0, i3, 1, NULL, z3), -EINVAL);
    CHECK_EQ(store_set_known_n(NULL, 0, i3, 1, r3, z3), -EINVAL);
    i3[1].name = NULL;
    CHECK_EQ(store_set_known_n(c, 0, i3 + 1, 1, r3, NULL), 0);                 /* (no zid wanted; an entry without a name is refused) */
    CHECK_EQ(r3[0], -EINVAL);
    check_consistent(c, "failures");
    CHECK_EQ(store_close(c), 0);
  }
  tdir_free(&dc);
}

/* the record of a group is the record of a single call: one entry per call, in both ways, writes the same journal bytes (the format did not change), and a group is one record that a torn tail drops whole */
static int jrn_newest(const tdir_t *d, char *jp, size_t n) {
  uint32_t best = 0;
  best = jrn_newest_gen(d->path, 64);                                   /* (not the next journal, made ahead and empty, nor one with a header only) */
  snprintf(jp, n, "%s/jrn.%u", d->path, best);
  return best != 0;
}
static bool file_tail_equal(const char *p, const char *q, off_t from) {
  struct stat sp, sq;
  if (stat(p, &sp) != 0 || stat(q, &sq) != 0 || sp.st_size != sq.st_size) return false;
  size_t n = (size_t)(sp.st_size - from);
  uint8_t *x = malloc(n), *y = malloc(n);
  bool ok = x && y && read_at(p, from, x, n) == 0 && read_at(q, from, y, n) == 0 && memcmp(x, y, n) == 0;
  free(x);
  free(y);
  return ok;
}

static void gj_hold_build(int step) { if (step == 1) usleep(5000000); }       /* (a build of the index outside the mutex does not end while the group is written) */
static void test_group_journal(void) {
  printf("[group commit: the journal record, a torn record, kill -9]\n");
  /* 1. a group of one is the record of store_set_known() */
  {
    tdir_t da, db;
    tdir_new(&da, "gja");
    tdir_new(&db, "gjb");
    store_opts_t o;
    small_opts(&o);
    store_t *a = NULL, *b = NULL;
    atomic_store(&store_test_no_flusher, true);                            /* (the newest journals are compared byte for byte: a commit of the flusher switches the journal file on its own 100 ms clock, in each store at another record; flake 138) */
    CHECK_EQ(store_open(da.fd, &o, &a), 0);
    CHECK_EQ(store_open(db.fd, &o, &b), 0);
    atomic_store(&store_test_no_flusher, false);
    if (a && b) {
      store_view_add(a, "v0"); store_view_add(b, "v0");
      for (uint32_t i = 0; i < 40; i++) {
        gk_t g;
        gk_make(&g, 300 + i, 90);
        store_known_t in = { g.nm, strlen(g.nm), &g.m };
        int r;
        (void)store_set_known(a, 0, g.nm, strlen(g.nm), &g.m, NULL);
        CHECK_EQ(store_set_known_n(b, 0, &in, 1, &r, NULL), 0);
      }
      store_stats_t sa, sb;
      store_stats(a, &sa);
      store_stats(b, &sb);
      CHECK_EQ(sa.lsn, sb.lsn);
      char pa[700], pb[700];
      CHECK(jrn_newest(&da, pa, sizeof(pa)) && jrn_newest(&db, pb, sizeof(pb)));
      CHECK(file_tail_equal(pa, pb, 64));                                         /* (past the file header of the journal, which holds the store's uuid: every record) */
      CHECK(same_tables(a, b, "groups of one"));
      store_close(a);
      store_close(b);
    }
    tdir_free(&da);
    tdir_free(&db);
  }
  /* 2. kill -9 after a group (no close): the replay applies the whole record; a torn tail (the power fails in the write) drops the whole group, none of its zones is there, the zones before it are */
  for (int torn = 0; torn < 2; torn++) {
    tdir_t d;
    tdir_new(&d, "gjk");
    store_opts_t o;
    small_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    store_view_add(s, "v0");
    store_close(s);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      store_t *c = NULL;
      if (store_open(d.fd, &o, &c) != 0) _exit(3);
      for (uint32_t i = 0; i < 10; i++) { store_meta_t m = meta_of(i, 1); char nm[160]; name_of(i, nm, sizeof(nm)); if (store_set_known(c, 0, nm, strlen(nm), &m, NULL) != 0) _exit(4); }
      gk_t g[STORE_GROUP_MAX];                                                 /* (a full group: one record) */
      store_known_t in[STORE_GROUP_MAX];
      int r[STORE_GROUP_MAX];
      for (unsigned j = 0; j < STORE_GROUP_MAX; j++) {
        name_of(100 + j, g[j].nm, sizeof(g[j].nm));
        g[j].m = meta_of(100 + j, 1);
        in[j].name = g[j].nm; in[j].len = strlen(g[j].nm); in[j].meta = &g[j].m;
      }
      if (store_set_known_n(c, 0, in, STORE_GROUP_MAX, r, NULL) != 0) _exit(5);
      for (unsigned j = 0; j < STORE_GROUP_MAX; j++) if (r[j] != 0) _exit(6);
      _exit(0);                                                               /* no close, no commit: the record is in the kernel */
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
    char jp[700];
    CHECK(jrn_newest(&d, jp, sizeof(jp)));
    struct stat jst;
    CHECK_EQ(stat(jp, &jst), 0);
    if (torn) {
      CHECK_EQ(truncate(jp, jst.st_size - 29), 0);                            /* the last record is the group: it is cut in the middle of its last op */
      o.boot_id = 43;                                                         /* (a lost tail is a power loss: another boot, the tables are rebuilt from zt, which has the cells of the group ahead of the journal) */
    }
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      int found = 0;
      for (uint32_t j = 0; j < STORE_GROUP_MAX; j++) { char nm[160]; name_of(100 + j, nm, sizeof(nm)); store_read_lock(); if (store_find(s, 0, nm, strlen(nm)) != STORE_NONE) found++; store_read_unlock(); }
      if (torn) {
        CHECK(st.recovery.journal_torn);
        for (uint32_t i = 0; i < 10; i++) { char nm[160]; name_of(i, nm, sizeof(nm)); store_read_lock(); CHECK(store_find(s, 0, nm, strlen(nm)) != STORE_NONE); store_read_unlock(); }
        CHECK_EQ(found, 0);                                                   /* none of the group: it was one record */
        CHECK_EQ(st.zones_known, 10);
      } else {
        CHECK(!st.recovery.rebuilt);
        CHECK(st.recovery.records_replayed >= 11);                            /* (the ten singles and the group) */
        CHECK_EQ(found, STORE_GROUP_MAX);
        CHECK_EQ(st.zones_known, 10 + STORE_GROUP_MAX);
      }
      check_consistent(s, torn ? "torn group" : "replayed group");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* 3. a group that the index growth splits: the entries past one half of the index wait for the growth (the build outside the mutex is held back here), so the call (64 entries) writes the first
   * entries as records of up to STORE_GROUP_MAX, the growth as the next, the rest after it.  kill -9 at every crash point of the call: after the replay the group's zones are a prefix of the entries in the
   * order of the call (each record whole or not there), and some kills keep only the first record (the call is not one unit: what the kill -9 loop's model allows) */
  {
    int parts = 0, whole = 0, none = 0, bad = 0, runs = 0;
    for (long c = 1; c < 400 && !bad; c++) {
      tdir_t d;
      tdir_new(&d, "gjs");
      store_opts_t o;
      small_opts(&o);
      o.sync_policy = STORE_SYNC_NONE;
      o.checkpoint_interval_ms = UINT32_MAX;
      fflush(stdout);
      pid_t pid = fork();
      if (pid == 0) {
        atomic_store(&store_test_no_flusher, true);
        atomic_store(&store_test_regrow_hook, gj_hold_build);
        store_t *s = NULL;
        if (store_open(d.fd, &o, &s) != 0) _exit(3);
        store_view_add(s, "v0");
        for (uint32_t i = 0; i < 500; i++) { store_meta_t m = meta_of(i, 1); char nm[160]; name_of(i, nm, sizeof(nm)); if (store_set_known(s, 0, nm, strlen(nm), &m, NULL) != 0) _exit(4); }
        gk_t g[64];
        store_known_t in[64];
        int r[64];
        for (unsigned j = 0; j < 64; j++) {
          name_of(1000 + j, g[j].nm, sizeof(g[j].nm));
          g[j].m = meta_of(1000 + j, 1);
          in[j].name = g[j].nm; in[j].len = strlen(g[j].nm); in[j].meta = &g[j].m;
        }
        store_test_crash_countdown = c;
        if (store_set_known_n(s, 0, in, 64, r, NULL) != 0) _exit(5);
        store_test_crash_countdown = 0;
        for (unsigned j = 0; j < 64; j++) if (r[j] != 0) _exit(6);
        _exit(0);
      }
      int stt = 0;
      waitpid(pid, &stt, 0);
      const bool killed = WIFSIGNALED(stt);
      if (!killed) CHECK(WIFEXITED(stt) && WEXITSTATUS(stt) == 0);
      o.create = false;
      store_t *s = NULL;
      CHECK_EQ(store_open(d.fd, &o, &s), 0);
      if (s) {
        unsigned found = 0;
        bool prefix = true;
        store_read_lock();
        for (unsigned j = 0; j < 64; j++) {
          char nm[160];
          name_of(1000 + j, nm, sizeof(nm));
          const bool there = store_find(s, 0, nm, strlen(nm)) != STORE_NONE;
          if (there && found != j) prefix = false;
          if (there) found++;
        }
        store_read_unlock();
        store_stats_t st;
        store_stats(s, &st);
        if (!prefix || st.zones_known != 500 + found || (st.recovery.rebuilt && !st.recovery.gen_replays)) {
          bad++;
          printf("  crash point %ld: found %u (prefix %d), %" PRIu64 " known, rebuilt %d, generation switches replayed %u\n", c, found, (int)prefix, st.zones_known, (int)st.recovery.rebuilt, st.recovery.gen_replays);
        }
        if (found == 64) whole++;
        else if (found == 0) none++;
        else parts++;
        check_consistent(s, "split group");
        CHECK_EQ(store_close(s), 0);
      }
      tdir_free(&d);
      runs++;
      if (!killed) break;                                                     /* (the countdown is past the call's crash points) */
    }
    printf("  a group split by the index growth, killed at each of %d crash points: %d whole, %d none, %d in part (a prefix)\n", runs, whole, none, parts);
    CHECK_EQ(bad, 0);
    CHECK(whole > 0 && none > 0);                                         /* (0.7: the records of a call are written after it, in one span: a kill keeps them all or none, but across a switch of the journal file) */
  }
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* 0.7: the journal ring (the record is written after the writer mutex)            */
/* ------------------------------------------------------------------------------------------------------------------ */

/* the leader's hook: while g_jh_hold is set, a leader that begins a round waits there (its records are applied and not in the kernel: the window the ring opens); a kill at
 * the n-th time a step is reached (1: a round begins, 2: a span was written) */
static _Atomic int g_jh_hold, g_jh_in, g_jh_kill_step, g_jh_kill_n, g_jh_sleep_us;
static void jh_hook(store_t *s, int step) {
  (void)s;
  if (atomic_load(&g_jh_kill_step) == step && atomic_fetch_sub(&g_jh_kill_n, 1) == 1) kill(getpid(), SIGKILL);
  if (step == 1 && atomic_load(&g_jh_sleep_us)) usleep((useconds_t)(mix64(now_us()) % (uint64_t)atomic_load(&g_jh_sleep_us)));
  if (step != 1 || !atomic_load(&g_jh_hold)) return;
  atomic_store(&g_jh_in, 1);
  while (atomic_load(&g_jh_hold)) usleep(300);
  atomic_store(&g_jh_in, 0);
}
static bool jh_wait_in(void) {
  for (int w = 0; w < 5000 && !atomic_load(&g_jh_in); w++) usleep(1000);
  return atomic_load(&g_jh_in) != 0;
}
/* the leader's write fails g_jf_n times (-1: every time) with g_jf_err */
static _Atomic int g_jf_n, g_jf_err;
static int jf_fault(uint64_t pos, uint64_t len) {
  (void)pos;
  (void)len;
  const int n = atomic_load(&g_jf_n);
  if (n == 0) return 0;
  if (n > 0) atomic_fetch_sub(&g_jf_n, 1);
  return atomic_load(&g_jf_err);
}
static void jr_hooks_off(void) {
  store_test_jw_hook = NULL;
  store_test_jw_fault = NULL;
  atomic_store(&g_jh_hold, 0);
  atomic_store(&g_jh_kill_step, 0);
  atomic_store(&g_jh_sleep_us, 0);
  atomic_store(&g_jf_n, 0);
}
/* a call on a thread of its own */
typedef struct jr_call { int (*fn)(struct jr_call *); store_t *s; uint32_t a; uint64_t b; int r; _Atomic int done, flag; pthread_t th; } jr_call_t;
static void *jr_call_main(void *arg) {
  jr_call_t *c = arg;
  c->r = c->fn(c);
  atomic_store(&c->done, 1);
  return NULL;
}
static bool jr_start(jr_call_t *c) { atomic_store(&c->done, 0); return pthread_create(&c->th, NULL, jr_call_main, c) == 0; }
static int jc_put(jr_call_t *c) { return put_i(c->s, 0, c->a, c->b, NULL); }
static int jc_noop(jr_call_t *c) { return store_set_flags(c->s, c->a, 0, 0); }
static int jc_flag(jr_call_t *c) { return store_set_flags(c->s, c->a, STORE_F_REJECTED_NEW, 0); }
static int jc_commit(jr_call_t *c) { return store_commit(c->s); }
static int jc_ckpt(jr_call_t *c) { return store_checkpoint(c->s); }
static int jc_close(jr_call_t *c) { return store_close(c->s); }
static int jc_jwait(jr_call_t *c) { (void)store_journal_wait(c->s, 1); return 0; }
static int jc_fill(jr_call_t *c) {                                        /* (b zones from a, deferred, then a settle) */
  int r = store_defer(c->s, true);
  for (uint64_t k = 0; k < c->b && r == 0; k++) r = put_i(c->s, 0, c->a + (uint32_t)k, 1, NULL);
  if (r == 0) r = store_settle(c->s);
  (void)store_defer(c->s, false);
  return r;
}
static int jc_defer_nosettle(jr_call_t *c) {                               /* (the bytes are left to the flusher and to whoever waits next) */
  int r = store_defer(c->s, true);
  if (r == 0) r = put_i(c->s, 0, c->a, 1, NULL);
  (void)store_defer(c->s, false);
  return r;
}
static store_t *jr_open_o(tdir_t *d, bool create, uint64_t boot, store_opts_t *o) {
  store_t *s = NULL;
  o->create = create;
  o->boot_id = boot;
  if (store_open(d->fd, o, &s) != 0) return NULL;
  if (create) store_view_add(s, "default");
  return s;
}
static store_t *jr_open(tdir_t *d, bool create, uint64_t boot) {
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  return jr_open_o(d, create, boot, &o);
}

/* (A, B2; 4.2 tests 2 and 4) A call returns only after the ring is written up to its unlock: its own record, and every record it planned on.  A no-op call of another thread made
 * after a record was applied (and before it is written) waits for it; store_commit() waits for a held leader; readers see the record before it is written; after the commit the
 * state survives a power loss (another boot id: the rebuild path). */
static void test_jr_ack(void) {
  printf("[journal ring: a call returns after its bytes and the bytes it planned on are written; a commit waits for a held leader]\n");
  tdir_t d;
  tdir_new(&d, "jrack");
  store_t *s = jr_open(&d, true, 42);
  CHECK(s != NULL);
  if (!s) { tdir_free(&d); return; }
  for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  const uint32_t z5 = find_i(s, 0, 5);
  store_test_jw_hook = jh_hook;
  atomic_store(&g_jh_hold, 1);
  jr_call_t a = { .fn = jc_put, .s = s, .a = 100, .b = 1 }, b = { .fn = jc_noop, .s = s, .a = z5 }, c = { .fn = jc_commit, .s = s };
  CHECK(jr_start(&a));
  CHECK(jh_wait_in());                                                     /* (the put is applied: its leader waits in the hook) */
  CHECK(find_i(s, 0, 100) != STORE_NONE);                                  /* (readers see it before it is written) */
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.ring_unwritten_bytes > 0);
  CHECK(jr_start(&b));
  CHECK(jr_start(&c));
  usleep(100000);
  CHECK(!atomic_load(&a.done) && !atomic_load(&b.done) && !atomic_load(&c.done));    /* (the no-op call and the commit wait for the record they came after) */
  atomic_store(&g_jh_hold, 0);
  pthread_join(a.th, NULL);
  pthread_join(b.th, NULL);
  pthread_join(c.th, NULL);
  CHECK_EQ(a.r, 0);
  CHECK_EQ(b.r, 0);
  CHECK_EQ(c.r, 0);
  store_stats(s, &st);
  CHECK_EQ(st.ring_unwritten_bytes, 0);
  CHECK(st.leader_writes > 0 && st.committed_lsn == st.lsn);
  jr_hooks_off();
  CHECK_EQ(store_close(s), 0);
  /* a commit made while its leader was held, then a crash with another boot (a power loss): the open rebuilds and the committed zones are there */
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    store_t *c = jr_open(&d, false, 42);
    if (!c) _exit(2);
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t p = { .fn = jc_put, .s = c, .a = 500, .b = 1 }, cm = { .fn = jc_commit, .s = c };
    if (!jr_start(&p) || !jh_wait_in() || !jr_start(&cm)) _exit(3);
    usleep(50000);
    if (atomic_load(&cm.done)) _exit(4);                                   /* (the commit waits for the held write) */
    atomic_store(&g_jh_hold, 0);
    pthread_join(p.th, NULL);
    pthread_join(cm.th, NULL);
    if (p.r != 0 || cm.r != 0) _exit(5);
    kill(getpid(), SIGKILL);
    _exit(6);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFSIGNALED(stt));
  store_t *s2 = jr_open(&d, false, 77);                                    /* (another boot: the rebuild path, after the commit's sync) */
  CHECK(s2 != NULL);
  if (s2) {
    store_stats_t st2;
    store_stats(s2, &st2);
    CHECK(st2.recovery.rebuilt);
    CHECK(verify_i(s2, 0, 500, 1) && verify_i(s2, 0, 100, 1));
    for (uint32_t i = 0; i < 20; i++) CHECK(verify_i(s2, 0, i, 1));
    check_consistent(s2, "ack reopen");
    CHECK_EQ(store_close(s2), 0);
  }
  tdir_free(&d);
}

/* (4.2 test 3) kill -9 right after a call returned, for every writer's way out of the mutex: with no flusher (no background leader writes behind the call), the change is
 * there after the reopen, and the replay is exact (same boot, no rebuild but after an index growth's OP_GEN). */
enum { JK_PUT, JK_KNOWN, JK_KNOWN_N, JK_DELETE, JK_DELETE_NAME, JK_FLAGS, JK_STAMP, JK_CURSOR, JK_VIEW, JK_RESERVE, JK_COMPACT, JK_REPAIR, JK_TICK, JK_SCRUB, JK_NX, JK_N };
static const char *const jk_names[JK_N] = { "store_put", "store_set_known", "store_set_known_n", "store_delete", "store_delete_name", "store_set_flags", "store_set_stamp",
                                             "store_set_cursor", "store_view_add", "store_reserve", "store_compact", "store_repair", "store_tick (cleaner, segment removal)",
                                             "store_scrub_run", "store_compact (the nx pass)" };
static store_opts_t jk_opts(void) {
  store_opts_t o;
  small_opts(&o);
  o.seg_size = 64u << 10;                                                  /* (several segments: the cleaner and the removal have work) */
  o.compact_rate = UINT64_MAX;
  o.nx_reclaim_min = 1;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  return o;
}
/* the parent's part before the call (acknowledged, closed): what the call then changes */
static void jk_prep(store_t *s, int k) {
  if (k == JK_COMPACT || k == JK_TICK)
    for (uint32_t i = 0; i < 120; i++) { char nm[160]; name_of(i, nm, sizeof(nm)); (void)store_delete_name(s, 0, nm, strlen(nm)); }    /* (dead segments) */
  if (k == JK_NX)
    for (uint32_t i = 3; i < 200; i += 7) { char nm[160]; name_of(i, nm, sizeof(nm)); (void)store_delete_name(s, 0, nm, strlen(nm)); }  /* (holes in nx: long names gone) */
}
static int jk_call(store_t *s, int k) {
  char nm[160];
  store_meta_t m;
  switch (k) {
  case JK_PUT: return put_i(s, 0, 200, 3, NULL);
  case JK_KNOWN: name_of(201, nm, sizeof(nm)); m = meta_of(201, 1); return store_set_known(s, 0, nm, strlen(nm), &m, NULL);
  case JK_KNOWN_N: {
    char n4[4][160];
    store_meta_t m4[4];
    store_known_t in[4];
    int res[4];
    for (int j = 0; j < 4; j++) { name_of(202 + (uint32_t)j, n4[j], sizeof(n4[j])); m4[j] = meta_of(202 + (uint32_t)j, 1); in[j].name = n4[j]; in[j].len = strlen(n4[j]); in[j].meta = &m4[j]; }
    int r = store_set_known_n(s, 0, in, 4, res, NULL);
    for (int j = 0; j < 4 && r == 0; j++) r = res[j];
    return r;
  }
  case JK_DELETE: return store_delete(s, find_i(s, 0, 130));
  case JK_DELETE_NAME: name_of(131, nm, sizeof(nm)); return store_delete_name(s, 0, nm, strlen(nm));
  case JK_FLAGS: return store_set_flags(s, find_i(s, 0, 136), STORE_F_REJECTED_NEW, 0);
  case JK_STAMP: return store_set_stamp(s, find_i(s, 0, 137), 99, 990, 0, 0);
  case JK_CURSOR: return store_set_cursor(s, 1, 1234, "id", 2);
  case JK_VIEW: return store_view_add(s, "v9") >= 0 ? 0 : -1;
  case JK_RESERVE: return store_reserve(s, 5000);
  case JK_COMPACT: return store_compact(s, 0, true, NULL);
  case JK_REPAIR: mem_flip(s, 0, (uint64_t)find_i(s, 0, 138) * 64 + 24); return store_repair(s);    /* (a damaged cell: the repair drops the zone) */
  case JK_TICK: {
    int r = store_tick(s);                                                 /* (the cleaner and the marking of the empty segments) */
    if (r == 0) r = store_checkpoint(s);
    if (r == 0) r = store_tick(s);                                         /* (their removal) */
    return r;
  }
  case JK_SCRUB: {
    store_zone_t zi;
    if (store_zone_get(s, find_i(s, 0, 139), &zi) != 0) return -1;
    char p[64];
    snprintf(p, sizeof(p), "seg.%u", (unsigned)(zi.loc >> 36));
    const int fd = openat(store_test_dirfd_of(s), p, O_RDWR);
    if (fd < 0) return -1;
    uint8_t b;
    const off_t off = (off_t)((zi.loc & ((1ull << 36) - 1)) * 64 + 64 + 32 + 21);
    if (pread(fd, &b, 1, off) != 1) { close(fd); return -1; }
    b ^= 0x5a;
    if (pwrite(fd, &b, 1, off) != 1) { close(fd); return -1; }
    close(fd);
    return store_scrub_run(s, NULL);                                       /* (the damaged image: the zone becomes KNOWN, a record) */
  }
  default: return store_compact(s, 0, false, NULL);                         /* JK_NX: the nx pass moves the names down */
  }
}
static bool jk_check(store_t *s, int k, const store_stats_t *before) {
  store_zone_t zi;
  store_stats_t st;
  store_stats(s, &st);
  switch (k) {
  case JK_PUT: return verify_i(s, 0, 200, 3);
  case JK_KNOWN: return find_i(s, 0, 201) != STORE_NONE;
  case JK_KNOWN_N: for (uint32_t j = 0; j < 4; j++) if (find_i(s, 0, 202 + j) == STORE_NONE) return false; return true;
  case JK_DELETE: return find_i(s, 0, 130) == STORE_NONE;
  case JK_DELETE_NAME: return find_i(s, 0, 131) == STORE_NONE;
  case JK_FLAGS: return store_zone_get(s, find_i(s, 0, 136), &zi) == 0 && (zi.flags & STORE_F_REJECTED_NEW);
  case JK_STAMP: return store_zone_get(s, find_i(s, 0, 137), &zi) == 0 && zi.stamp_gen == 99;
  case JK_CURSOR: { bool v = false; uint64_t cur = 0; return store_get_cursor(s, 1, &v, &cur, NULL, NULL) == 0 && v && cur == 1234; }
  case JK_VIEW: return store_view_id(s, "v9") >= 0;
  case JK_RESERVE: return st.ix_slots >= 5000 || st.recovery.gen_replays > 0;   /* (its OP_GEN record: replayed, the open rebuilt the index at its own size) */
  case JK_COMPACT: case JK_TICK: return st.seg_free_numbers > before->seg_free_numbers;    /* (segments were removed by records that survived) */
  case JK_REPAIR: return find_i(s, 0, 138) == STORE_NONE;                 /* (the repair dropped the damaged zone; its checkpoint is on disk) */
  case JK_SCRUB: return store_zone_get(s, find_i(s, 0, 139), &zi) == 0 && zi.state == STORE_STATE_KNOWN;
  default: return st.nx_dead < before->nx_dead;                           /* JK_NX: the holes are gone */
  }
}
static void test_jr_kill_after_return(void) {
  printf("[journal ring: kill -9 right after each writer call returned: the change is there]\n");
  for (int k = 0; k < JK_N; k++) {
    tdir_t d;
    tdir_new(&d, "jrkr");
    store_opts_t o = jk_opts();
    store_t *s = jr_open_o(&d, true, 42, &o);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); continue; }
    for (uint32_t i = 0; i < 200; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    jk_prep(s, k);
    CHECK_EQ(store_close(s), 0);
    s = jr_open_o(&d, false, 42, &o);
    store_stats_t before;
    memset(&before, 0, sizeof(before));
    if (s) { store_stats(s, &before); CHECK_EQ(store_close(s), 0); }
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      atomic_store(&store_test_no_flusher, true);
      store_t *c = jr_open_o(&d, false, 42, &o);
      if (!c) _exit(2);
      if (jk_call(c, k) != 0) _exit(3);
      kill(getpid(), SIGKILL);
      _exit(4);
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    if (!WIFSIGNALED(stt)) printf("  %s: the child ended with %d\n", jk_names[k], WIFEXITED(stt) ? WEXITSTATUS(stt) : -1);
    CHECK(WIFSIGNALED(stt));
    s = jr_open_o(&d, false, 42, &o);
    CHECK(s != NULL);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      const bool ok = jk_check(s, k, &before);
      if (!ok) printf("  %s: the change is not there after kill -9\n", jk_names[k]);
      CHECK(ok);
      CHECK(!st.recovery.rebuilt || st.recovery.gen_replays > 0 || k == JK_REPAIR);
      check_consistent(s, jk_names[k]);
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* (4.2 tests 5, 6, 16, 18 and the no-flusher case of 4.1) the write of the journal fails: ENOSPC -> nospace (only the flusher, or the tick without one, writes again; every other
 * wait and every new record fails at once; the stop gets through), EIO -> three tries, then failed (no records, no table page, no clean checkpoint; the reopen replays the
 * written prefix); a write that fails once is written again whole (the state stays ok). */
static void test_jr_states(bool flusher) {
  printf("[journal ring: ENOSPC (nospace, the retry), EIO (failed), a transient error (%s)]\n", flusher ? "flusher" : "no flusher");
  /* 1. ENOSPC: the retry passes when the room comes back */
  {
    tdir_t d;
    tdir_new(&d, "jrnospc");
    atomic_store(&store_test_no_flusher, !flusher);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_no_flusher, false);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    store_test_jw_fault = jf_fault;
    atomic_store(&g_jf_err, ENOSPC);
    atomic_store(&g_jf_n, -1);
    CHECK_EQ(put_i(s, 0, 100, 1, NULL), -ENOSPC);                          /* (its own leader met the error: the outcome is unknown, the record is applied) */
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.journal_state, STORE_JOURNAL_NOSPACE);
    uint64_t t0 = now_us();
    CHECK_EQ(put_i(s, 0, 101, 1, NULL), -ENOSPC);                          /* (at once: no wait at the admission) */
    CHECK(find_i(s, 0, 101) == STORE_NONE);
    CHECK_EQ(store_commit(s), -ENOSPC);
    CHECK(store_checkpoint(s) < 0);
    CHECK(now_us() - t0 < 30000000);                                       /* (a wait for the room would not end: it comes below) */
    atomic_store(&g_jf_n, 0);                                              /* the room comes back */
    for (int w = 0; w < 5000; w++) {
      if (!flusher) (void)store_tick(s);
      store_stats(s, &st);
      if (st.journal_state == STORE_JOURNAL_OK && st.ring_unwritten_bytes == 0) break;   /* (the retry has written what waited; the flusher may append a record of its own (a commit, a file switch) first: the ring is empty again a moment later) */
      usleep(1000);
    }
    CHECK_EQ(st.journal_state, STORE_JOURNAL_OK);
    CHECK_EQ(st.ring_unwritten_bytes, 0);
    CHECK_EQ(put_i(s, 0, 102, 1, NULL), 0);
    CHECK_EQ(store_commit(s), 0);
    check_consistent(s, "nospace, back");
    jr_hooks_off();
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    CHECK(s != NULL);
    if (s) {
      CHECK(verify_i(s, 0, 100, 1) && verify_i(s, 0, 102, 1));            /* (the record of the call that got -ENOSPC was written by the retry) */
      check_consistent(s, "nospace reopen");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* 2. ENOSPC that lasts: the stop gets through (no clean checkpoint), the reopen replays the written prefix */
  {
    tdir_t d;
    tdir_new(&d, "jrnospc2");
    atomic_store(&store_test_no_flusher, !flusher);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_no_flusher, false);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    store_test_jw_fault = jf_fault;
    atomic_store(&g_jf_err, ENOSPC);
    atomic_store(&g_jf_n, -1);
    CHECK_EQ(put_i(s, 0, 100, 1, NULL), -ENOSPC);
    uint64_t t0 = now_us();
    CHECK(store_close(s) != 0 || true);                                    /* (the clean checkpoint cannot be made: logged) */
    CHECK(now_us() - t0 < 5000000);
    jr_hooks_off();
    s = jr_open(&d, false, 42);
    CHECK(s != NULL);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      CHECK(!st.recovery.rebuilt);
      CHECK(find_i(s, 0, 100) == STORE_NONE);                              /* (never written) */
      for (uint32_t i = 0; i < 20; i++) CHECK(verify_i(s, 0, i, 1));
      check_consistent(s, "nospace stop");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* 3. EIO: failed; the writers that take the mutex themselves get -EIO too; no clean checkpoint; the reopen replays the written prefix */
  {
    tdir_t d;
    tdir_new(&d, "jreio");
    atomic_store(&store_test_no_flusher, !flusher);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_no_flusher, false);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    log_clear();
    store_test_jw_fault = jf_fault;
    atomic_store(&g_jf_err, EIO);
    atomic_store(&g_jf_n, -1);
    CHECK_EQ(put_i(s, 0, 100, 1, NULL), -EIO);
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.journal_state, STORE_JOURNAL_FAILED);
    CHECK_EQ(st.journal_error, EIO);
    CHECK(st.journal_failed_unix != 0 && st.leader_retries >= 3);
    CHECK_EQ(put_i(s, 0, 101, 1, NULL), -EIO);
    CHECK(store_compact(s, 0, true, NULL) < 0);
    CHECK(store_repair(s) < 0);
    CHECK(store_reserve(s, 50000) < 0);
    CHECK(store_checkpoint(s) < 0);
    CHECK_EQ(store_commit(s), -EIO);
    CHECK(store_close(s) != 0 || true);
    jr_hooks_off();
    s = jr_open(&d, false, 42);
    CHECK(s != NULL);
    if (s) {
      store_stats(s, &st);
      CHECK(!st.recovery.rebuilt);
      CHECK(find_i(s, 0, 100) == STORE_NONE);
      for (uint32_t i = 0; i < 20; i++) CHECK(verify_i(s, 0, i, 1));
      check_consistent(s, "failed reopen");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* 4. one failed write (a span that is written again whole): the state stays ok */
  {
    tdir_t d;
    tdir_new(&d, "jrretry");
    store_t *s = jr_open(&d, true, 42);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    store_test_jw_fault = jf_fault;
    atomic_store(&g_jf_err, EIO);
    atomic_store(&g_jf_n, 1);
    for (uint32_t i = 0; i < 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.journal_state, STORE_JOURNAL_OK);
    CHECK(st.leader_retries >= 1);
    jr_hooks_off();
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    if (s) {
      for (uint32_t i = 0; i < 20; i++) CHECK(verify_i(s, 0, i, 1));
      check_consistent(s, "retry reopen");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* (4.2 test 9, rule T, and its negative control) A checkpoint copies a page while a record that changed it is applied and not written (its leader is held): with rule T the
 * copy waits (store.journal.ck_waits), and a kill -9 there leaves the table files as the journal says; without it (store_test_no_rule_t) the copied page reaches the file with the
 * change of a record the journal does not hold, and the reopen finds the counters wrong: the test sees the bug the rule prevents. */
static _Atomic int g_rt_at, g_rt_go;
static void rt_ckpt_hook(int step) {
  if (step != 2) return;
  atomic_store(&g_rt_at, 1);
  while (!atomic_load(&g_rt_go)) usleep(300);
}
static int jc_del(jr_call_t *c) { char nm[160]; name_of(c->a, nm, sizeof(nm)); return store_delete_name(c->s, 0, nm, strlen(nm)); }
/* the record > P of each variant: 0 zt (the flags of zone 63), 1 ix (zone 5 deleted: its name slot), 2 sx (a new zone with a source id and a long name: its source slot, its
 * name slot, its cell and its name in nx), 3 nx (zone 10, a long name, deleted: the name's bytes become dead in nx).  (A change of a zone's source id alone keeps every structure
 * consistent when all its pages are copied: no check can tell it from a call that was applied, so the variant is a new zone.) */
static const char *const rt_names[4] = { "zt", "ix", "sx", "nx" };
static bool jr_rule_t_run(bool rule, int variant) {
  tdir_t d;
  tdir_new(&d, rule ? "jrrt" : "jrrt0");
  store_t *s = jr_open(&d, true, 42);
  if (!s) { tdir_free(&d); return false; }
  for (uint32_t i = 0; i < 64; i++) (void)put_i(s, 0, i, 1, NULL);        /* (zone ids 0..63: the first page of zt) */
  (void)store_checkpoint(s);
  (void)store_close(s);
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    atomic_store(&store_test_no_flusher, true);                            /* (no background leader: the record stays unwritten while its own leader is held) */
    store_t *c = jr_open(&d, false, 42);
    if (!c) _exit(2);
    if (put_i(c, 0, 62, 2, NULL) != 0) _exit(3);                          /* (the first page of zt is dirty for the next checkpoint) */
    for (uint32_t k = 0; k < 60; k++) if (put_i(c, 0, 300 + k * 7, 1, NULL) != 0) _exit(3);       /* (and the pages of ix, sx and nx: new zones, long names) */
    atomic_store(&store_test_no_rule_t, !rule);
    atomic_store(&store_test_ckpt_hook, rt_ckpt_hook);
    jr_call_t ck = { .fn = jc_ckpt, .s = c };
    if (!jr_start(&ck)) _exit(4);
    for (int w = 0; w < 5000 && !atomic_load(&g_rt_at); w++) usleep(1000);
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t fl = { .fn = jc_flag, .s = c, .a = find_i(c, 0, 63) };       /* (a record > P that changes zone 63: same page, last written before the previous checkpoint) */
    if (variant == 1) fl = (jr_call_t){ .fn = jc_del, .s = c, .a = 5 };
    if (variant == 2) fl = (jr_call_t){ .fn = jc_put, .s = c, .a = 2003, .b = 1 };     /* (a new zone: its name and source slots, its cell) */
    if (variant == 3) fl = (jr_call_t){ .fn = jc_del, .s = c, .a = 10 };
    if (!jr_start(&fl)) _exit(5);
    if (!jh_wait_in()) _exit(6);
    atomic_store(&g_rt_go, 1);                                             /* the checkpoint copies the page now */
    store_stats_t st;
    for (int w = 0; w < 3000; w++) { store_stats(c, &st); if (st.checkpoint_journal_waits > 0) break; usleep(1000); }
    if (!rule) usleep(300000);                                             /* (without the rule the page is written: give it the time) */
    kill(getpid(), SIGKILL);
    _exit(7);
  }
  int stt = 0;
  waitpid(pid, &stt, 0);
  CHECK(WIFSIGNALED(stt));
  s = jr_open(&d, false, 42);
  bool consistent = false;
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    store_check_report_t rep;
    store_zone_t zi;
    bool absent = true;                                                   /* (R's record was never written: its change must not be there) */
    if (variant == 0) absent = store_zone_get(s, find_i(s, 0, 63), &zi) == 0 && !(zi.flags & STORE_F_REJECTED_NEW);
    if (variant == 1) absent = find_i(s, 0, 5) != STORE_NONE;
    if (variant == 2) absent = find_i(s, 0, 2003) == STORE_NONE && store_find_source(s, 2003 % 4, 2004, 0) == STORE_NONE;
    if (variant == 3) absent = find_i(s, 0, 10) != STORE_NONE;
    consistent = store_check(s, &rep) == 0 && !st.recovery.rebuilt && absent;
    if (!consistent && rule) printf("  rule T on (%s): store_check: %s\n", rt_names[variant], rep.first_error);
    store_close(s);
  }
  tdir_free(&d);
  return consistent;
}
static void test_jr_rule_t(void) {
  printf("[journal ring: rule T, a checkpoint's copy waits for the journal; and without it the files get ahead of the journal (negative control)]\n");
  for (int v = 0; v < 4; v++) {
    CHECK(jr_rule_t_run(true, v));
    const bool without = jr_rule_t_run(false, v);
    printf("  %s: the rule kept the files exact; without it the reopen %s\n", rt_names[v], without ? "found nothing wrong (the negative control did not show the bug)" : "found the files ahead of the journal");
    CHECK(!without);
  }
}

/* (4.2 tests 1, 7, 8, 11) switches with only a header; a small ring: records across its wrap, the ring full (the admission and the drain inside the mutex), a record too big
 * for it; the close and store_journal_wait() while the leader is held */
static void test_jr_ring(void) {
  printf("[journal ring: header-only switches, a small ring (wrap, full, too big), the close and the journal bound while the leader is held]\n");
  /* 1. header-only switches */
  {
    tdir_t d;
    tdir_new(&d, "jrhdr");
    store_t *s = jr_open(&d, true, 42);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    CHECK_EQ(store_checkpoint(s), 0);
    CHECK_EQ(store_checkpoint(s), 0);
    CHECK_EQ(store_checkpoint_clean(s), 0);
    CHECK_EQ(store_checkpoint_clean(s), 0);
    store_test_jw_hook = jh_hook;                                          /* a checkpoint whose only bytes are the header of its file: it waits for them */
    atomic_store(&g_jh_hold, 1);
    jr_call_t ck = { .fn = jc_ckpt, .s = s };
    CHECK(jr_start(&ck));
    CHECK(jh_wait_in());
    usleep(50000);
    CHECK(!atomic_load(&ck.done));
    atomic_store(&g_jh_hold, 0);
    pthread_join(ck.th, NULL);
    CHECK_EQ(ck.r, 0);
    jr_hooks_off();
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    CHECK(s != NULL);
    if (s) { check_consistent(s, "header-only"); CHECK_EQ(store_close(s), 0); }
    /* kill -9 at the leader's steps while checkpoints switch the journal */
    for (int step = 1; step <= 2; step++)
      for (int n = 1; n <= 4; n++) {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
          store_t *c = jr_open(&d, false, 42);
          if (!c) _exit(2);
          store_test_jw_hook = jh_hook;
          atomic_store(&g_jh_kill_n, n);
          atomic_store(&g_jh_kill_step, step);
          for (int k = 0; k < 8; k++) { (void)store_checkpoint(c); (void)put_i(c, 0, (uint32_t)(300 + k), 1, NULL); }
          kill(getpid(), SIGKILL);
          _exit(3);
        }
        waitpid(pid, NULL, 0);
        s = jr_open(&d, false, 42);
        CHECK(s != NULL);
        if (s) {
          store_stats_t st;
          store_stats(s, &st);
          CHECK(!st.recovery.rebuilt);
          check_consistent(s, "kill at a header");
          CHECK_EQ(store_close(s), 0);
        }
      }
    tdir_free(&d);
  }
  /* 2. a small ring */
  {
    tdir_t d;
    tdir_new(&d, "jrsmall");
    atomic_store(&store_test_jr_cap, 64u << 10);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_jr_cap, 0);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 2000; i++) CHECK_EQ(put_i(s, 0, i % 500, 1 + i / 500, NULL), 0);    /* (about 1.5 MB of records through 64 KiB: many wraps) */
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.leader_bytes > (256u << 10));
    /* the ring full while the leader is held: the next writers wait before the mutex (admission), then inside it (drain) */
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t a = { .fn = jc_put, .s = s, .a = 600, .b = 1 }, fill = { .fn = jc_fill, .s = s, .a = 601, .b = 200 };
    CHECK(jr_start(&a));
    CHECK(jh_wait_in());
    store_stats(s, &st);
    const uint64_t rw0 = st.ring_waits;
    CHECK(jr_start(&fill));
    for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.ring_waits > rw0) break; usleep(1000); }
    CHECK(st.ring_waits > rw0 && !atomic_load(&fill.done));                /* (the ring is full of deferred records: the next call waits before the mutex) */
    atomic_store(&g_jh_hold, 0);
    pthread_join(a.th, NULL);
    pthread_join(fill.th, NULL);
    CHECK_EQ(fill.r, 0);
    jr_hooks_off();
    store_stats(s, &st);
    CHECK(st.ring_waits + st.ring_full_in_lock > 0);
    CHECK(st.ring_peak_bytes <= (64u << 10));
    /* a record bigger than half the ring is refused before anything is applied */
    {
      char n32[32][160];
      store_meta_t m32[32];
      store_known_t in[32];
      int res[32];
      for (int j = 0; j < 32; j++) { name_of(3000 + (uint32_t)j * 7 + 3, n32[j], sizeof(n32[j])); m32[j] = meta_of(3000 + (uint32_t)j * 7 + 3, 1); in[j].name = n32[j]; in[j].len = strlen(n32[j]); in[j].meta = &m32[j]; }
      CHECK_EQ(store_set_known_n(s, 0, in, 32, res, NULL), 0);
      int bad = 0;
      for (int j = 0; j < 32; j++) bad += res[j] != 0;
      CHECK_EQ(bad, 0);                                                    /* (32 long names fit: about 12 KB) */
    }
    check_consistent(s, "small ring");
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    if (s) {
      for (uint32_t i = 0; i < 500; i++) CHECK(verify_i(s, 0, i, 4));
      for (uint32_t k = 0; k < 201; k++) if (!verify_i(s, 0, 600 + k, 1)) { printf("  small ring: zone %u (found %d)\n", 600 + k, (int)(find_i(s, 0, 600 + k) != STORE_NONE)); CHECK(0); break; }
      check_consistent(s, "small ring reopen");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* 3. the close and store_journal_wait() while the leader is held: both wait for it, neither deadlocks */
  {
    tdir_t d;
    tdir_new(&d, "jrclose");
    store_opts_t o;
    small_opts(&o);
    o.scrub_interval_s = UINT32_MAX;
    o.journal_max_bytes = 16u << 10;
    store_t *s = jr_open_o(&d, true, 42, &o);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 300; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t a = { .fn = jc_put, .s = s, .a = 900, .b = 1 }, jw = { .fn = jc_jwait, .s = s };
    CHECK(jr_start(&a));
    CHECK(jh_wait_in());
    CHECK(jr_start(&jw));
    usleep(100000);
    atomic_store(&g_jh_hold, 0);
    for (int w = 0; w < 10000 && !(atomic_load(&jw.done) && atomic_load(&a.done)); w++) usleep(1000);
    CHECK(atomic_load(&jw.done) && atomic_load(&a.done));
    pthread_join(a.th, NULL);
    pthread_join(jw.th, NULL);
    atomic_store(&g_jh_hold, 1);
    jr_call_t b = { .fn = jc_defer_nosettle, .s = s, .a = 901 };           /* (a deferred call: it returns at once, the flusher leads its write and is held in the hook) */
    CHECK(jr_start(&b));
    pthread_join(b.th, NULL);
    CHECK_EQ(b.r, 0);
    CHECK(jh_wait_in());
    jr_call_t cl = { .fn = jc_close, .s = s };
    CHECK(jr_start(&cl));
    usleep(100000);
    CHECK(!atomic_load(&cl.done));                                         /* (the close drains the ring: it waits for the held write) */
    atomic_store(&g_jh_hold, 0);
    pthread_join(cl.th, NULL);
    CHECK_EQ(cl.r, 0);
    jr_hooks_off();
    s = jr_open(&d, false, 42);
    if (s) {
      CHECK(verify_i(s, 0, 900, 1) && verify_i(s, 0, 901, 1));
      check_consistent(s, "close while held");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* (4.2 tests 13, 15, 17) the journal's floor on the free space: images are refused below the reserve + jr_floor() (the degraded mode records zones), records below jr_floor()
 * (-ENOSPC before anything is applied); a refusal that more room ends passes at once (the probe again); a checkpoint of an overwrite on UFS does not raise the floor; the probe is
 * made by the writers while the flusher is held in a commit. */
static _Atomic int g_jr_probes;
static int64_t g_jr_free;
static int64_t jr_fs_free(void) { atomic_fetch_add(&g_jr_probes, 1); return g_jr_free; }
static int64_t jr_fs_total(void) { return 64ll << 20; }               /* (64 MiB: the floor is capped at 8 MiB, the slack) */
static _Atomic int g_cm_hold;
static void jr_commit_hold(int step) { if (step == 2) while (atomic_load(&g_cm_hold)) usleep(500); }
static void test_jr_space(void) {
  printf("[journal ring: the journal's floor on the free space, the probe outside the mutex]\n");
  tdir_t d;
  tdir_new(&d, "jrspace");
  store_t *s = jr_open(&d, true, 42);
  CHECK(s != NULL);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t floor = 8ull << 20, reserve = st.reserve_bytes;
  store_test_fs_total = jr_fs_total;
  store_test_fs_free = jr_fs_free;
  g_jr_free = (int64_t)(reserve + floor + (4u << 20));
  usleep(1100000);                                                         /* (the next call probes: a second since the last) */
  CHECK_EQ(put_i(s, 0, 1, 1, NULL), 0);
  CHECK(verify_i(s, 0, 1, 1));
  g_jr_free = (int64_t)(floor + (256u << 10));                             /* below the reserve + floor: images refused, the zone is kept without one */
  usleep(1100000);
  CHECK_EQ(put_i(s, 0, 2, 1, NULL), 0);
  store_zone_t zi;
  CHECK(store_zone_get(s, find_i(s, 0, 2), &zi) == 0 && zi.state == STORE_STATE_KNOWN);
  g_jr_free = 64u << 10;                                                   /* below the floor: no record */
  usleep(1100000);
  CHECK_EQ(put_i(s, 0, 3, 1, NULL), -ENOSPC);
  CHECK(find_i(s, 0, 3) == STORE_NONE);                                    /* (refused before the apply) */
  store_stats(s, &st);
  CHECK_EQ(st.journal_state, STORE_JOURNAL_OK);
  usleep(150000);                                                          /* (the probe inside the mutex is made at most every 100 ms) */
  g_jr_free = 1ll << 34;                                                   /* more room: the refusal probes again and the call passes at once */
  CHECK_EQ(put_i(s, 0, 4, 1, NULL), 0);
  CHECK(verify_i(s, 0, 4, 1));
  /* a checkpoint that overwrites (no growth) on a file system that is not copy-on-write takes no room: the floor does not move, the images are stored */
  if (strcmp(st.fstype, "zfs") != 0) {
    for (uint32_t i = 10; i < 600; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    CHECK_EQ(store_checkpoint(s), 0);
    for (uint32_t i = 10; i < 600; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);       /* (every page dirty again: an overwrite of what the files hold) */
    g_jr_free = (int64_t)(reserve + floor + (512u << 10));                 /* (less than the dirty pages) */
    usleep(1100000);
    CHECK_EQ(store_checkpoint(s), 0);
    store_stats(s, &st);
    const uint64_t deg0 = st.degraded_puts;
    CHECK_EQ(put_i(s, 0, 700, 1, NULL), 0);
    store_stats(s, &st);
    CHECK_EQ(st.degraded_puts, deg0);
    CHECK(verify_i(s, 0, 700, 1));
  }
  /* the probe while the flusher is held in a commit */
  g_jr_free = 1ll << 34;
  atomic_store(&store_test_commit_hook, jr_commit_hold);
  atomic_store(&g_cm_hold, 1);
  usleep(300000);                                                          /* (the flusher's next commit stops in the hook) */
  const int p0 = atomic_load(&g_jr_probes);
  for (int k = 0; k < 30; k++) { CHECK_EQ(put_i(s, 0, (uint32_t)(800 + k), 1, NULL), 0); usleep(50000); }
  CHECK(atomic_load(&g_jr_probes) > p0);
  atomic_store(&g_cm_hold, 0);
  atomic_store(&store_test_commit_hook, NULL);
  store_test_fs_free = NULL;
  store_test_fs_total = NULL;
  check_consistent(s, "space");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* (4.2 tests 10, 19) two stores in one process (the deferral of a thread is per store), STORE_SYNC_EVERY, the deferral without a flusher (refused), the slots (taken, freed by
 * store_defer(false) before a thread ends) */
static int jc_defer_put(jr_call_t *c) {
  int r = store_defer(c->s, true);
  if (r != 0) return r;
  r = put_i(c->s, 0, c->a, 1, NULL);
  if (r == 0) r = store_settle(c->s);
  (void)store_defer(c->s, false);
  return r;
}
static int jc_defer_hold(jr_call_t *c) {                                   /* (takes a slot and keeps it until c->flag is cleared) */
  int r = store_defer(c->s, true);
  atomic_store(&c->done, 2);
  while (atomic_load(&c->flag)) usleep(500);
  (void)store_defer(c->s, false);
  return r;
}
static void test_jr_multi(void) {
  printf("[journal ring: two stores, deferral per store and its slots, STORE_SYNC_EVERY, no flusher]\n");
  tdir_t da, db;
  tdir_new(&da, "jrma");
  tdir_new(&db, "jrmb");
  store_t *a = jr_open(&da, true, 42), *b = jr_open(&db, true, 42);
  CHECK(a && b);
  if (!a || !b) { if (a) store_close(a); if (b) store_close(b); tdir_free(&da); tdir_free(&db); return; }
  /* a thread that defers on a: its call on b waits (the leader of b is held: the call does not return before it) */
  CHECK_EQ(store_defer(a, true), 0);
  CHECK_EQ(put_i(a, 0, 1, 1, NULL), 0);
  store_test_jw_hook = jh_hook;
  atomic_store(&g_jh_hold, 1);
  jr_call_t hb = { .fn = jc_put, .s = b, .a = 2, .b = 1 };
  CHECK(jr_start(&hb));
  CHECK(jh_wait_in());
  jr_call_t nb = { .fn = jc_put, .s = b, .a = 3, .b = 1 };
  CHECK(jr_start(&nb));
  usleep(50000);
  CHECK(!atomic_load(&nb.done));
  atomic_store(&g_jh_hold, 0);
  pthread_join(hb.th, NULL);
  pthread_join(nb.th, NULL);
  jr_hooks_off();
  CHECK_EQ(store_settle(a), 0);
  CHECK_EQ(store_defer(a, false), 0);
  /* the slots: 32 threads hold one, one more gets -EBUSY (counted); one that leaves frees its slot */
  jr_call_t hold[32];
  for (int k = 0; k < 32; k++) {
    hold[k] = (jr_call_t){ .fn = jc_defer_hold, .s = a };
    atomic_store(&hold[k].flag, 1);
    CHECK(jr_start(&hold[k]));
    for (int w = 0; w < 2000 && atomic_load(&hold[k].done) != 2; w++) usleep(500);
  }
  CHECK_EQ(store_defer(a, true), -EBUSY);
  atomic_store(&hold[0].flag, 0);
  pthread_join(hold[0].th, NULL);
  CHECK_EQ(hold[0].r, 0);
  jr_call_t dp = { .fn = jc_defer_put, .s = a, .a = 10 };
  CHECK(jr_start(&dp));
  pthread_join(dp.th, NULL);
  CHECK_EQ(dp.r, 0);
  for (int k = 1; k < 32; k++) { atomic_store(&hold[k].flag, 0); pthread_join(hold[k].th, NULL); }
  CHECK(verify_i(a, 0, 10, 1));
  CHECK_EQ(store_close(a), 0);
  CHECK_EQ(store_close(b), 0);
  tdir_free(&da);
  tdir_free(&db);
  /* no flusher: deferral is refused (no background leader), the calls wait */
  {
    tdir_t d;
    tdir_new(&d, "jrnf");
    atomic_store(&store_test_no_flusher, true);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_no_flusher, false);
    if (s) {
      CHECK_EQ(store_defer(s, true), -EAGAIN);
      CHECK_EQ(put_i(s, 0, 1, 1, NULL), 0);
      store_stats_t st;
      store_stats(s, &st);
      CHECK_EQ(st.ring_unwritten_bytes, 0);
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  /* STORE_SYNC_EVERY: a call returns after its record and its sync; a power loss keeps it */
  {
    tdir_t d;
    tdir_new(&d, "jrevery");
    store_opts_t o;
    small_opts(&o);
    o.sync_policy = STORE_SYNC_EVERY;
    o.checkpoint_interval_ms = UINT32_MAX;
    o.scrub_interval_s = UINT32_MAX;
    store_t *s = jr_open_o(&d, true, 42, &o);
    if (s) {
      for (uint32_t i = 0; i < 30; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
      store_stats_t st;
      store_stats(s, &st);
      CHECK_EQ(st.committed_lsn, st.lsn);
      CHECK_EQ(store_close(s), 0);
      s = jr_open_o(&d, false, 77, &o);
      if (s) { for (uint32_t i = 0; i < 30; i++) CHECK(verify_i(s, 0, i, 1)); check_consistent(s, "every"); CHECK_EQ(store_close(s), 0); }
    }
    tdir_free(&d);
  }
}

/* (4.2 test 7, the rest) the extents of the ring all in use: the next writer waits before the mutex; a record that takes exactly the room that is left is reserved without a wait,
 * and the next one waits for the leader */
static uint64_t jr_unwritten(store_t *s) { store_stats_t st; store_stats(s, &st); return st.ring_unwritten_bytes; }
/* a zone made known whose name is exactly len bytes (labels of at most 63) */
static int jr_known_len(store_t *s, uint32_t id, size_t len) {
  char nm[300];
  int n = snprintf(nm, sizeof(nm), "k%06u", id);
  const int r = (int)len - n - 5, k = (r + 60) / 61;                     /* (the bytes of the labels and their dots before ".test") */
  for (int i = 0; i < k; i++) {
    const int lab = (r - k) / k + (i < (r - k) % k ? 1 : 0);
    nm[n++] = '.';
    memset(nm + n, 'a', (size_t)lab);
    n += lab;
  }
  memcpy(nm + n, ".test", 6);
  n += 5;
  if ((size_t)n != len) return -EINVAL;
  store_meta_t m = meta_of(900000 + id, 1);
  return store_set_known(s, 0, nm, len, &m, NULL);
}
static int jr_group(store_t *s, uint32_t base) {                           /* (32 zones with long names of one length: the record has the same size for every base) */
  char nm[32][160];
  store_meta_t m[32];
  store_known_t in[32];
  int res[32];
  for (int j = 0; j < 32; j++) { const uint32_t i = base + (uint32_t)j * 7; name_of(i, nm[j], sizeof(nm[j])); m[j] = meta_of(i, 1); in[j].name = nm[j]; in[j].len = strlen(nm[j]); in[j].meta = &m[j]; }
  int r = store_set_known_n(s, 0, in, 32, res, NULL);
  for (int j = 0; j < 32 && r == 0; j++) r = res[j];
  return r;
}
static void test_jr_edges(void) {
  printf("[journal ring: the extents all in use; a record that fits the room exactly]\n");
  /* 1. the extents: four at the most (test knob); the leader is held, a commit switches the journal (its wait holds one more extent): the next writer waits before the mutex */
  {
    tdir_t d;
    tdir_new(&d, "jrext");
    atomic_store(&store_test_jx_cap, 4);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_jx_cap, 0);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    CHECK_EQ(store_commit(s), 0);                                          /* (a commit makes the next journal file ahead: the next commit switches to it) */
    CHECK_EQ(put_i(s, 0, 11, 1, NULL), 0);
    store_stats_t st;
    store_stats(s, &st);
    const uint64_t sw0 = st.journal_commit_switches, w0 = st.ring_waits;
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t a = { .fn = jc_put, .s = s, .a = 100, .b = 1 }, c = { .fn = jc_commit, .s = s }, b = { .fn = jc_put, .s = s, .a = 101, .b = 1 };
    CHECK(jr_start(&a));
    CHECK(jh_wait_in());
    CHECK(jr_start(&c));
    for (int w = 0; w < 3000; w++) { store_stats(s, &st); if (st.journal_commit_switches > sw0) break; usleep(1000); }
    CHECK(st.journal_commit_switches > sw0);                               /* (the commit switched: a second extent waits behind the held write) */
    CHECK(jr_start(&b));
    usleep(100000);
    store_stats(s, &st);
    CHECK(!atomic_load(&b.done) && st.ring_waits > w0);                    /* (no room among the extents: the writer waits before the mutex) */
    atomic_store(&g_jh_hold, 0);
    pthread_join(a.th, NULL);
    pthread_join(c.th, NULL);
    pthread_join(b.th, NULL);
    CHECK(a.r == 0 && c.r == 0 && b.r == 0);
    jr_hooks_off();
    check_consistent(s, "extents");
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    if (s) { CHECK(verify_i(s, 0, 100, 1) && verify_i(s, 0, 101, 1)); check_consistent(s, "extents reopen"); CHECK_EQ(store_close(s), 0); }
    tdir_free(&d);
  }
  /* 2. the exact fit: a 32 KiB ring (the admission's margin is an eighth of it), the leader held; deferred calls fill it until exactly the size of a group record is left (the last
   * ones are zones made known with names of a chosen length: their records grow by 8 bytes for 8 more bytes of name), the group is reserved with no wait and fills the ring, the
   * next call waits for the leader */
  {
    tdir_t d;
    tdir_new(&d, "jrexact");
    const uint64_t cap = 32u << 10;
    atomic_store(&store_test_jr_cap, cap);
    store_t *s = jr_open(&d, true, 42);
    atomic_store(&store_test_jr_cap, 0);
    CHECK(s != NULL);
    if (!s) { tdir_free(&d); return; }
    store_test_jw_hook = jh_hook;
    atomic_store(&g_jh_hold, 1);
    jr_call_t a = { .fn = jc_put, .s = s, .a = 1, .b = 1 };
    CHECK(jr_start(&a));
    CHECK(jh_wait_in());
    CHECK_EQ(store_defer(s, true), 0);                                     /* (this thread's calls do not wait: the ring fills while the leader is held) */
    uint64_t u = jr_unwritten(s);
    CHECK_EQ(jr_group(s, 1003), 0);                                        /* the size of a group record */
    const uint64_t L = jr_unwritten(s) - u;
    if (!(L >= cap / 8 && L <= cap / 4)) printf("  the group record is %llu bytes\n", (unsigned long long)L);
    CHECK(L >= cap / 8 && L <= cap / 4);
    uint32_t id = 0;
    u = jr_unwritten(s);
    CHECK_EQ(jr_known_len(s, id++, 80), 0);
    const uint64_t r80 = jr_unwritten(s) - u;
    u = jr_unwritten(s);
    CHECK_EQ(jr_known_len(s, id++, 88), 0);
    const uint64_t r88 = jr_unwritten(s) - u;
    if (r88 - r80 != 8) printf("  name records: %llu, %llu bytes\n", (unsigned long long)r80, (unsigned long long)r88);
    CHECK(r88 - r80 == 8);
    uint32_t z = 10;
    /* name records of 40 .. 248 bytes: sizes ra .. ra + rw (8 more for 8 more bytes) */
    const uint64_t ra = r80 - 40, rw = 208;
    while (cap - jr_unwritten(s) > L + 6 * (ra + rw) + 1500) CHECK_EQ(put_i(s, 0, z++, 1, NULL), 0);
    uint64_t x = cap - jr_unwritten(s) - L;                                /* (what must be taken before the group: k name records of sizes in [ra, ra + rw]) */
    const uint64_t k = (x + ra + rw - 1) / (ra + rw);
    CHECK(k >= 1 && k * ra <= x && x <= k * (ra + rw) && (x & 7) == 0);
    uint64_t rem = x - k * ra;
    for (uint64_t j = 0; j < k; j++) {
      const uint64_t extra = rem > rw ? rw : rem;
      rem -= extra;
      CHECK_EQ(jr_known_len(s, id++, (size_t)(40 + extra)), 0);
    }
    CHECK_EQ(cap - jr_unwritten(s), L);                                    /* exactly the group's room is left */
    store_stats_t st;
    store_stats(s, &st);
    const uint64_t w0 = st.ring_waits, f0 = st.ring_full_in_lock;
    CHECK_EQ(jr_group(s, 3003), 0);                                        /* it fits: no wait */
    store_stats(s, &st);
    CHECK_EQ(st.ring_unwritten_bytes, cap);
    CHECK(st.ring_waits == w0 && st.ring_full_in_lock == f0);
    (void)store_defer(s, false);
    jr_call_t b = { .fn = jc_put, .s = s, .a = 5000, .b = 1 };
    CHECK(jr_start(&b));
    usleep(100000);
    CHECK(!atomic_load(&b.done));                                          /* (the ring is full: the next call waits for the leader) */
    atomic_store(&g_jh_hold, 0);
    pthread_join(a.th, NULL);
    pthread_join(b.th, NULL);
    CHECK(a.r == 0 && b.r == 0);
    jr_hooks_off();
    check_consistent(s, "exact fit");
    CHECK_EQ(store_close(s), 0);
    s = jr_open(&d, false, 42);
    if (s) {
      CHECK(find_i(s, 0, 3003) != STORE_NONE && verify_i(s, 0, 5000, 1));
      check_consistent(s, "exact fit reopen");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* (4.2 test 17, the estimate) the free space the store reckons with is the file system's less what the ring holds and has not written yet */
static void test_jr_estimate(void) {
  printf("[journal ring: the estimate of the free space is statfs less the ring's unwritten bytes]\n");
  tdir_t d;
  tdir_new(&d, "jrest");
  store_t *s = jr_open(&d, true, 42);
  CHECK(s != NULL);
  if (!s) { tdir_free(&d); return; }
  store_test_fs_total = jr_fs_total;
  store_test_fs_free = jr_fs_free;
  g_jr_free = 1ll << 33;
  store_test_jw_hook = jh_hook;
  atomic_store(&g_jh_hold, 1);
  jr_call_t a = { .fn = jc_put, .s = s, .a = 1, .b = 1 };
  CHECK(jr_start(&a));
  CHECK(jh_wait_in());
  CHECK_EQ(store_defer(s, true), 0);
  for (uint32_t i = 10; i < 40; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_test_probe(s);
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.ring_unwritten_bytes > 0);
  CHECK_EQ(st.space_estimate_bytes, (int64_t)((1ull << 33) - st.ring_unwritten_bytes));
  (void)store_defer(s, false);
  atomic_store(&g_jh_hold, 0);
  pthread_join(a.th, NULL);
  jr_hooks_off();
  CHECK_EQ(store_commit(s), 0);
  store_test_probe(s);
  store_stats(s, &st);
  CHECK_EQ(st.space_estimate_bytes, (int64_t)(1ull << 33));                /* (all written: statfs itself) */
  store_test_fs_free = NULL;
  store_test_fs_total = NULL;
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* (4.2 test 18) a write that put half of its span in the file and failed is written again whole at the same offset: the journal file is byte for byte that of a store that did the
 * same calls with no fault */
static void test_jr_partial(void) {
  printf("[journal ring: a span half written, then written again whole: the journal file is the same bytes]\n");
  tdir_t da, db;
  tdir_new(&da, "jrpa");
  tdir_new(&db, "jrpb");
  atomic_store(&store_test_no_flusher, true);                              /* (no commit switches the journal on its own time: both stores have one file of records) */
  store_t *a = jr_open(&da, true, 42), *b = jr_open(&db, true, 42);
  atomic_store(&store_test_no_flusher, false);
  CHECK(a && b);
  if (!a || !b) { if (a) store_close(a); if (b) store_close(b); tdir_free(&da); tdir_free(&db); return; }
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(put_i(b, 0, i, 1, NULL), 0);
  store_test_jw_fault = jf_fault;
  for (uint32_t i = 0; i < 50; i++) {
    if (i == 20) { atomic_store(&g_jf_err, -1); atomic_store(&g_jf_n, 1); }     /* (the span of zone 20's record: half reaches the file, the write fails, the retry writes it all) */
    CHECK_EQ(put_i(a, 0, i, 1, NULL), 0);
  }
  jr_hooks_off();
  store_stats_t st;
  store_stats(a, &st);
  CHECK(st.leader_retries >= 1 && st.journal_state == STORE_JOURNAL_OK);
  CHECK_EQ(store_commit(a), 0);
  CHECK_EQ(store_commit(b), 0);
  char pa[700], pb[700];
  CHECK(jrn_newest(&da, pa, sizeof(pa)) && jrn_newest(&db, pb, sizeof(pb)));
  CHECK(file_tail_equal(pa, pb, 64));                                      /* (past the file header, which holds the store's uuid) */
  CHECK_EQ(store_close(a), 0);
  CHECK_EQ(store_close(b), 0);
  tdir_free(&da);
  tdir_free(&db);
}

/* (review defect 1) the flusher does not spin in JW_NOSPACE (it retries at most every 20 ms) nor in JW_FAILED (once a second), while records wait for a commit that is not made */
static void test_jr_flusher_states(void) {
  printf("[journal ring: the flusher's loop in the states nospace and failed]\n");
  tdir_t d;
  tdir_new(&d, "jrfl");
  store_t *s = jr_open(&d, true, 42);
  CHECK(s != NULL);
  if (!s) { tdir_free(&d); return; }
  for (uint32_t i = 0; i < 10; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  store_test_jw_fault = jf_fault;
  atomic_store(&g_jf_err, ENOSPC);
  atomic_store(&g_jf_n, -1);
  CHECK_EQ(put_i(s, 0, 100, 1, NULL), -ENOSPC);
  /* (the rounds are counted against the time that passed, not the time that was asked for: on a busy host a sleep of 1.5 s takes longer, and the rounds of that time are no spin.  Twice the rate of the waits,
   * as the other threads of the flusher wake this one, and a few for the change of the state; a loop that does not wait makes thousands) */
  uint64_t l0 = atomic_load(&store_test_fl_loops), tm0 = now_ms();
  usleep(500000);
  uint64_t l1 = atomic_load(&store_test_fl_loops), tm = now_ms() - tm0;
  printf("  nospace: %llu rounds of the flusher in %llu ms\n", (unsigned long long)(l1 - l0), (unsigned long long)tm);
  CHECK(l1 - l0 <= 10 + 2 * tm / 20);
  atomic_store(&g_jf_err, EIO);                                            /* (the retry meets EIO: three tries, then failed) */
  store_stats_t st;
  for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.journal_state == STORE_JOURNAL_FAILED) break; usleep(1000); }
  CHECK_EQ(st.journal_state, STORE_JOURNAL_FAILED);
  l0 = atomic_load(&store_test_fl_loops);
  tm0 = now_ms();
  usleep(1500000);
  l1 = atomic_load(&store_test_fl_loops);
  tm = now_ms() - tm0;
  printf("  failed: %llu rounds of the flusher in %llu ms\n", (unsigned long long)(l1 - l0), (unsigned long long)tm);
  CHECK(l1 - l0 <= 10 + 2 * tm / 1000);
  jr_hooks_off();
  (void)store_close(s);
  tdir_free(&d);
}

/* (review defect 2, N8) a segment whose removal record is in the ring when the journal cannot be written keeps its file, marked; once the journal is written again a later pass
 * removes the file */
static void test_jr_seg_pending(void) {
  printf("[journal ring: a segment's file waits for its record, then goes]\n");
  tdir_t d;
  tdir_new(&d, "jrsegp");
  store_opts_t o;
  small_opts(&o);
  o.seg_size = 64u << 10;
  o.compact_rate = UINT64_MAX;
  o.compact_min_dead_pct = 100;                                            /* (no victim for the cleaner: only the removal of the empty segment) */
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = jr_open_o(&d, true, 42, &o);
  CHECK(s != NULL);
  if (!s) { tdir_free(&d); return; }
  for (uint32_t i = 0; i < 200; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  for (uint32_t i = 0; i < 120; i++) { char nm[160]; name_of(i, nm, sizeof(nm)); CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0); }   /* (the first segment holds only dead records) */
  char p1[700];
  fpath(&d, "seg.1", p1, sizeof(p1));
  struct stat sb;
  CHECK_EQ(stat(p1, &sb), 0);
  CHECK_EQ(store_tick(s), 0);                                              /* (the segment is draining) */
  CHECK_EQ(store_checkpoint(s), 0);                                        /* (a checkpoint after the drain: it may go now) */
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t fr0 = st.compact_segs_freed;
  store_test_jw_fault = jf_fault;
  atomic_store(&g_jf_err, ENOSPC);
  atomic_store(&g_jf_n, -1);
  (void)store_tick(s);                                                     /* the removal's record is reserved; its write meets ENOSPC: the file stays */
  store_stats(s, &st);
  CHECK_EQ(st.journal_state, STORE_JOURNAL_NOSPACE);
  CHECK_EQ(stat(p1, &sb), 0);
  CHECK_EQ(st.compact_segs_freed, fr0);
  atomic_store(&g_jf_n, 0);                                                /* the room comes back: the flusher's retry writes the record */
  for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.journal_state == STORE_JOURNAL_OK) break; usleep(1000); }
  CHECK_EQ(st.journal_state, STORE_JOURNAL_OK);
  jr_hooks_off();
  (void)store_tick(s);                                                     /* a later pass: the file goes */
  store_stats(s, &st);
  CHECK(stat(p1, &sb) != 0 || st.compact_segs_freed > fr0);
  CHECK(st.compact_segs_freed > fr0);
  for (uint32_t i = 120; i < 200; i++) CHECK(verify_i(s, 0, i, 1));
  check_consistent(s, "segment pending");
  CHECK_EQ(store_close(s), 0);
  s = jr_open_o(&d, false, 42, &o);
  if (s) { for (uint32_t i = 120; i < 200; i++) CHECK(verify_i(s, 0, i, 1)); check_consistent(s, "segment pending reopen"); CHECK_EQ(store_close(s), 0); }
  tdir_free(&d);
}

/* (review: test_jr_multi) a thread that defers on store a waits for its call on store b; (4.2 test 19) after the flusher stopped (the first step of a close) a deferring thread's
 * calls wait */
typedef struct { store_t *a, *b; _Atomic int done; int r; pthread_t th; } jr_two_t;
static void *jr_two_main(void *arg) {
  jr_two_t *t = arg;
  int r = store_defer(t->a, true);
  if (r == 0) r = put_i(t->a, 0, 50, 1, NULL);                             /* (on a: no wait) */
  if (r == 0) r = put_i(t->b, 0, 51, 1, NULL);                             /* (on b: it waits for its record) */
  (void)store_settle(t->a);
  (void)store_defer(t->a, false);
  t->r = r;
  atomic_store(&t->done, 1);
  return NULL;
}
static int jc_defer_one(jr_call_t *c) {
  int r = store_defer(c->s, true);
  atomic_store(&c->flag, r == 0 ? 1 : -1);
  while (atomic_load(&c->flag) == 1) usleep(300);                          /* (the test stops the flusher meanwhile) */
  if (r == 0) r = put_i(c->s, 0, c->a, 1, NULL);
  (void)store_defer(c->s, false);
  return r;
}
static void test_jr_defer_more(void) {
  printf("[journal ring: deferral is per store; it ends with the flusher]\n");
  tdir_t da, db;
  tdir_new(&da, "jrda");
  tdir_new(&db, "jrdb");
  store_t *a = jr_open(&da, true, 42), *b = jr_open(&db, true, 42);
  CHECK(a && b);
  if (!a || !b) { if (a) store_close(a); if (b) store_close(b); tdir_free(&da); tdir_free(&db); return; }
  store_test_jw_hook = jh_hook;
  atomic_store(&g_jh_hold, 1);
  jr_call_t hb = { .fn = jc_put, .s = b, .a = 2, .b = 1 };
  CHECK(jr_start(&hb));
  CHECK(jh_wait_in());                                                     /* (b's leader is held) */
  jr_two_t t = { .a = a, .b = b };
  CHECK_EQ(pthread_create(&t.th, NULL, jr_two_main, &t), 0);
  usleep(150000);
  CHECK(!atomic_load(&t.done));                                            /* (deferring on a does not defer on b) */
  atomic_store(&g_jh_hold, 0);
  pthread_join(hb.th, NULL);
  pthread_join(t.th, NULL);
  CHECK_EQ(t.r, 0);
  CHECK(verify_i(a, 0, 50, 1) && verify_i(b, 0, 51, 1));
  /* deferral ends with the flusher */
  jr_call_t x = { .fn = jc_defer_one, .s = a, .a = 60 };
  CHECK(jr_start(&x));
  for (int w = 0; w < 3000 && atomic_load(&x.flag) == 0; w++) usleep(1000);
  CHECK_EQ(atomic_load(&x.flag), 1);
  store_test_stop_flusher(a);
  atomic_store(&g_jh_hold, 1);
  jr_call_t ha = { .fn = jc_put, .s = a, .a = 61, .b = 1 };
  CHECK(jr_start(&ha));
  CHECK(jh_wait_in());
  atomic_store(&x.flag, 2);                                                /* (its put now: the flusher is gone, the call waits for the held leader) */
  usleep(150000);
  CHECK(!atomic_load(&x.done));
  atomic_store(&g_jh_hold, 0);
  pthread_join(ha.th, NULL);
  pthread_join(x.th, NULL);
  CHECK_EQ(x.r, 0);
  store_stats_t st;
  store_stats(a, &st);
  CHECK(!st.flusher && st.ring_unwritten_bytes == 0);
  jr_hooks_off();
  CHECK_EQ(store_close(a), 0);
  CHECK_EQ(store_close(b), 0);
  tdir_free(&da);
  tdir_free(&db);
}

/* (review: test_group_journal) a group of 64 entries is two records; spans of 200 bytes cut them; kill -9 after each span: after the replay the group's zones are a prefix of the
 * entries (the records that are whole), and some kills keep the first record only */
static void test_jr_group_torn(void) {
  printf("[journal ring: a group whose records are cut by the spans of the write, kill -9 after each span]\n");
  int parts = 0, whole = 0, none = 0, bad = 0;
  for (int n = 1; n < 400 && !bad; n++) {
    tdir_t d;
    tdir_new(&d, "jrgt");
    store_t *s = jr_open(&d, true, 42);
    if (!s) { tdir_free(&d); break; }
    for (uint32_t i = 0; i < 100; i++) (void)put_i(s, 0, i, 1, NULL);
    (void)store_close(s);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
      atomic_store(&store_test_no_flusher, true);
      store_t *c = jr_open(&d, false, 42);
      if (!c) _exit(2);
      gk_t g[64];
      store_known_t in[64];
      int r[64];
      for (unsigned j = 0; j < 64; j++) { name_of(1000 + j, g[j].nm, sizeof(g[j].nm)); g[j].m = meta_of(1000 + j, 1); in[j].name = g[j].nm; in[j].len = strlen(g[j].nm); in[j].meta = &g[j].m; }
      atomic_store(&store_test_jw_run, 200);
      store_test_jw_hook = jh_hook;
      atomic_store(&g_jh_kill_n, n);
      atomic_store(&g_jh_kill_step, 2);
      if (store_set_known_n(c, 0, in, 64, r, NULL) != 0) _exit(3);
      _exit(0);                                                            /* (past the last span) */
    }
    int stt = 0;
    waitpid(pid, &stt, 0);
    const bool killed = WIFSIGNALED(stt);
    s = jr_open(&d, false, 42);
    if (s) {
      unsigned found = 0;
      bool prefix = true;
      for (uint32_t j = 0; j < 64; j++) {
        const bool f = find_i(s, 0, 1000 + j) != STORE_NONE;
        if (f && found != j) prefix = false;
        if (f) found++;
      }
      if (!prefix) { bad++; printf("  span %d: the group's zones are not a prefix\n", n); }
      if (found == 64) whole++; else if (found == 0) none++; else parts++;
      store_check_report_t rep;
      if (store_check(s, &rep) != 0) { bad++; printf("  span %d: store_check: %s\n", n, rep.first_error); }
      store_close(s);
    }
    tdir_free(&d);
    if (!killed) break;
  }
  printf("  %d whole, %d none, %d in part (a prefix)\n", whole, none, parts);
  CHECK_EQ(bad, 0);
  CHECK(parts > 0 && whole > 0 && none > 0);
}

/* ---- 0.7 round 15: the blocks of the tables and the next segment are made ahead by threads of their own ---- */

static pthread_t g_ah_main;
static _Atomic int g_ah_in1, g_ah_in2, g_ah_in3, g_ah_held;                       /* entries of the hook at its sites 1, 2 and 3 */
static _Atomic int g_ah_slow1, g_ah_slow2;                             /* the thread's hook waits (until released) at site 1 / 2 */
static _Atomic bool g_ah_release;
static void ah_hook(store_t *s, int site) {
  (void)s;
  if (site == 3) { atomic_fetch_add(&g_ah_in3, 1); return; }          /* (inside the writer mutex: counted, never slow: the fallback is the old behaviour) */
  if (pthread_equal(pthread_self(), g_ah_main)) return;                /* (the test's own thread: store_reserve()) */
  atomic_fetch_add(site == 1 ? &g_ah_in1 : &g_ah_in2, 1);
  if (atomic_load(site == 1 ? &g_ah_slow1 : &g_ah_slow2)) {
    atomic_fetch_add(&g_ah_held, 1);
    for (int i = 0; i < 60000 && !atomic_load(&g_ah_release); i++) usleep(1000);        /* (a disk that stalls: until the test lets go, 60 s at most) */
  }
}
static unsigned seg_files(const char *dir, uint32_t *highest) {
  DIR *dp = opendir(dir);
  if (!dp) return 0;
  unsigned n = 0;
  uint32_t hi = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    unsigned g;
    char tail;
    if (sscanf(de->d_name, "seg.%u%c", &g, &tail) != 1) continue;
    n++;
    if (g > hi) hi = g;
  }
  closedir(dp);
  if (highest) *highest = hi;
  return n;
}
#define AH_ZONES 700u
/* the zone ids the tests above write: version v of zone i % AH_ZONES (a put number k writes zone k % AH_ZONES in version 1 + k / AH_ZONES) */
static bool ah_verify_all(store_t *s, uint32_t puts) {
  bool all = true;
  for (uint32_t i = 0; i < AH_ZONES && i < puts; i++) all = all && verify_i(s, 0, i, 1 + (puts - 1 - ((puts - 1 - i) % AH_ZONES)) / AH_ZONES);
  return all;
}
static bool ah_wait_stat(store_t *s, store_stats_t *st, int ms, bool (*pred)(const store_stats_t *)) {
  for (int k = 0; k < ms; k++) {
    store_stats(s, st);
    if (pred(st)) return true;
    usleep(1000);
  }
  return false;
}
static bool ah_p_ready(const store_stats_t *st) { return st->segment_ready == 1; }
static bool ah_p_alloc(const store_stats_t *st) { return st->ahead_allocs >= 1; }
static bool ah_p_thread(const store_stats_t *st) { return st->ahead_thread_max_us >= 1000; }
static bool ah_p_unwritten0(const store_stats_t *st) { return st->ring_unwritten_bytes == 0; }
static bool ah_p_committed(const store_stats_t *st) { return st->committed_lsn >= st->lsn; }

/* A posix_fallocate() that waits (a disk that stalls: 0.5 to 11 s on UFS) stood in the commit thread, which makes the periodic commits and leads the ring for the deferred records.  The hook holds
 * the thread of the blocks ahead in the allocation: the commit thread goes on (the periodic commit makes the records durable, the deferred records are written), and the checkpoint and the
 * writers do not wait for it. */
static void test_ahead_tables(void) {
  printf("[the blocks of the tables are allocated by a thread of its own: a slow allocation stalls neither the commits nor the ring]\n");
  tdir_t d;
  tdir_new(&d, "ahtab");
  store_opts_t o;
  small_opts(&o);
  o.sync_interval_ms = 5;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  g_ah_main = pthread_self();
  atomic_store(&g_ah_in1, 0);
  atomic_store(&g_ah_slow1, 1);
  atomic_store(&g_ah_release, false);
  atomic_store(&store_test_ahead_hook, ah_hook);
  uint32_t k = 0;
  store_stats_t st;
  for (; k < 60000 && atomic_load(&g_ah_in1) == 0; k++) {             /* (zones until the thread stands in its allocation) */
    CHECK_EQ(put_i(s, 0, k, 1, NULL), 0);
    if ((k & 255) == 255) usleep(2000);
  }
  CHECK(atomic_load(&g_ah_in1) > 0);
  printf("  the thread is in the allocation after %u zones\n", k);
  /* the periodic commit: no store_commit(), the records become durable in the time of the sync interval */
  CHECK_EQ(put_i(s, 0, k, 1, NULL), 0);
  k++;
  const uint64_t t0 = now_us();
  CHECK(ah_wait_stat(s, &st, 10000, ah_p_committed));
  const uint64_t commit_us = now_us() - t0;
  printf("  the periodic commit took %" PRIu64 " us while the allocation waited\n", commit_us);
  CHECK(commit_us < 9000000);                                          /* (the hold lasts up to 60 s: a commit that waits for it is far past this; a loaded host and a slow disk are not) */
  /* the ring: the records of a thread that does not wait for them are written by the background leader (the commit thread) */
  if (store_defer(s, true) == 0) {
    CHECK_EQ(put_i(s, 0, k, 1, NULL), 0);
    k++;
    const uint64_t t1 = now_us();
    CHECK(ah_wait_stat(s, &st, 10000, ah_p_unwritten0));
    printf("  the deferred record was written after %" PRIu64 " us\n", now_us() - t1);
    CHECK(now_us() - t1 < 9000000);
    CHECK_EQ(store_settle(s), 0);
    (void)store_defer(s, false);
  } else {
    CHECK(false);                                                      /* (a store with a flusher accepts the deferral) */
  }
  store_stats(s, &st);
  CHECK(st.ahead_busy_kicks > 0);                                      /* (the commit thread asked while the thread stood in its allocation, and went on) */
  CHECK_EQ(store_checkpoint(s), 0);                                    /* (a checkpoint does not wait for the allocation either: it extends the files itself) */
  atomic_store(&g_ah_release, true);
  CHECK(ah_wait_stat(s, &st, 30000, ah_p_alloc));
  CHECK(ah_wait_stat(s, &st, 30000, ah_p_thread));
  CHECK(st.ahead_alloc_max_us >= 1000);                                /* (the time of the wait is in the longest allocation) */
  CHECK(st.ahead_thread_max_us >= 1000);                               /* (the thread's own longest round, with no store_reserve() in it) */
  CHECK(st.ahead_unallocated_growths >= 1);                            /* (a growth found its blocks not allocated yet: the checkpoint took them) */
  atomic_store(&g_ah_slow1, 0);
  for (uint32_t i = 0; i < k; i += 97) CHECK(verify_i(s, 0, i, 1));
  store_check_report_t rep;
  CHECK_EQ(store_check(s, &rep), 0);
  CHECK_EQ(store_close(s), 0);                                         /* (the thread is joined: the hook is gone after it) */
  atomic_store(&store_test_ahead_hook, NULL);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (uint32_t i = 0; i < k; i += 97) CHECK(verify_i(s, 0, i, 1));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* The file of the next segment is made by a thread once the open segment is half full; seg_place() takes it.  With the thread held in its file (a slow disk) the segment fills and the writer makes the
 * file itself (the fallback, counted), without taking the number the thread is making; the writers go on meanwhile: no file is made inside the mutex while a precreated one waits. */
static void test_ahead_segments(int mode) {
  printf("[the next segment is made ahead (%s): taken, the fallback when none is ready, a slow disk under the thread]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "ahseg");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.sync_interval_ms = 5;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  g_ah_main = pthread_self();
  atomic_store(&g_ah_in2, 0);
  atomic_store(&g_ah_in3, 0);
  atomic_store(&g_ah_slow2, 0);
  atomic_store(&g_ah_release, false);
  atomic_store(&store_test_ahead_hook, ah_hook);
  uint32_t k = 0;
  store_stats_t st;
  store_stats(s, &st);
  /* 1. the first segment of the empty store is made ahead too (the thread's round after the open: waited for, not raced); each of the next ones is taken: the puts stop at the half of the
   * open segment, where the thread is asked, until the file is there (a loaded host may make the thread late: it is waited for, not raced), then go on to the roll */
  CHECK(ah_wait_stat(s, &st, 30000, ah_p_ready));
  CHECK_EQ(st.seg_count, 0);                                                          /* (made, not taken: no counter names it yet) */
  CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
  k++;
  store_stats(s, &st);
  CHECK_EQ(st.segment_inline_creates, 0);                                             /* (the first image took the file made ahead) */
  CHECK_EQ(st.segment_precreated, 1);
  for (int roll = 0; roll < 5; roll++) {
    store_stats(s, &st);
    const uint32_t seg0 = st.seg_count;
    const uint64_t pre_before = st.segment_precreated;
    store_seg_info_t si;
    for (uint32_t n = 0; n < 200000 && (store_seg_info(s, seg0, &si) != 0 || si.used < o.seg_size / 2 + 4096); n++, k++) CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
    CHECK(ah_wait_stat(s, &st, 30000, ah_p_ready));
    for (uint32_t n = 0; n < 200000 && st.seg_count == seg0; n++, k++) {
      CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
      if ((k & 15) == 0) store_stats(s, &st);
    }
    store_stats(s, &st);
    CHECK_EQ(st.seg_count, seg0 + 1);
    CHECK_EQ(st.segment_precreated, pre_before + 1);                                   /* (this one came from ahead) */
  }
  store_stats(s, &st);
  printf("  %u segments: %" PRIu64 " taken from ahead, %" PRIu64 " made inside the mutex (the longest %" PRIu64 " us), the thread's longest file %" PRIu64 " us\n", st.seg_count, st.segment_precreated,
         st.segment_inline_creates, st.segment_inline_create_max_us, st.segment_precreate_max_us);
  CHECK_EQ(st.seg_count, 6);
  CHECK_EQ(st.segment_precreated + st.segment_inline_creates, st.seg_count);          /* (every segment was made one way or the other) */
  CHECK_EQ((uint64_t)atomic_load(&g_ah_in3), st.segment_inline_creates);               /* (the hook inside the mutex saw each file made there) */
  CHECK_EQ(st.segment_inline_creates, 0);                                             /* (the first segment too was made ahead) */
  CHECK_EQ(st.segment_precreated, 6);
  CHECK_EQ(st.segment_precreate_errors, 0);
  /* 2. the thread is held in its file: the writers go on, the segment fills, the writer makes the file itself and leaves the number the thread has */
  atomic_store(&g_ah_held, 0);
  atomic_store(&g_ah_slow2, 1);
  for (int w = 0; w < 40000 && atomic_load(&g_ah_held) == 0; w++) {                    /* (the thread is asked at the half of a segment: it stands in the hook, with its number chosen and no file made) */
    CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
    k++;
    if ((k & 15) == 0) usleep(300);
  }
  CHECK(atomic_load(&g_ah_held) > 0);
  store_stats(s, &st);
  const uint64_t pre0 = st.segment_precreated, inl0 = st.segment_inline_creates;
  const uint32_t segs0 = st.seg_count;
  CHECK_EQ(st.segment_ready, 0);
  const uint64_t t0 = now_us();
  uint32_t during = 0;
  while (st.seg_count == segs0 && k < 120000) {                                        /* (the writers go on while the thread is held; the segment fills up and rolls) */
    CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
    k++;
    during++;
    if ((k & 15) == 0) store_stats(s, &st);
  }
  const uint64_t span_us = now_us() - t0;
  store_stats(s, &st);
  printf("  %u puts in %" PRIu64 " us while the thread was held, then the segment rolled: %" PRIu64 " made inside the mutex\n", during, span_us, st.segment_inline_creates - inl0);
  CHECK(st.seg_count > segs0);
  CHECK_EQ(st.segment_inline_creates, inl0 + 1);                                       /* (the fallback: none was ready) */
  CHECK_EQ(st.segment_precreated, pre0);
  CHECK(span_us < 120000000);
  CHECK_EQ(st.segment_ready, 0);
  atomic_store(&g_ah_release, true);
  CHECK(ah_wait_stat(s, &st, 30000, ah_p_ready));                                       /* (the thread finishes the file it holds) */
  /* 3. that file has a number the writer skipped: it is taken at the next roll, and the numbers are all different */
  const uint32_t segs1 = st.seg_count;
  atomic_store(&g_ah_slow2, 0);
  const uint64_t pre1 = st.segment_precreated;
  uint32_t safety = 0;
  while (st.segment_precreated == pre1 && safety++ < 60000) {
    CHECK_EQ(put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL), 0);
    k++;
    if ((k & 15) == 0) { usleep(200); store_stats(s, &st); }
  }
  store_stats(s, &st);
  CHECK(st.segment_precreated > pre1);
  CHECK(st.seg_count >= segs1);
  CHECK(ah_verify_all(s, k));
  store_check_report_t rep;
  CHECK_EQ(store_check(s, &rep), 0);
  uint32_t hi = 0;
  const unsigned nfiles = seg_files(d.path, &hi);
  CHECK(nfiles >= st.seg_count - 1);
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_ahead_hook, NULL);
  /* a clean close removes the file that waits: nothing but the segments the store names is left, and a reopen reads all */
  uint32_t hi2 = 0;
  const unsigned nfiles2 = seg_files(d.path, &hi2);
  printf("  files before the close %u (highest %u), after %u (highest %u)\n", nfiles, hi, nfiles2, hi2);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(hi2 <= st.seg_count);
    CHECK(ah_verify_all(s, k));
    CHECK_EQ(store_check(s, &rep), 0);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* kill -9 while a segment file is made ahead and unused: the file is not named by any counter; the replay never opens it, the next segment of that number truncates it, and a clean close removes
 * the one that waits.  (The kill loops reach the crash points inside the thread too: every mode has a flusher and rolls its segments of 256 KiB.) */
static void test_ahead_crash(int mode) {
  printf("[kill -9 with a segment file made ahead and not used (%s): ignored by the replay, truncated when its number is made]\n", mode == STORE_MODE_MAP ? "MAP" : "COPY");
  tdir_t d;
  tdir_new(&d, "ahcr");
  store_opts_t o;
  small_opts(&o);
  o.mode = mode;
  o.seg_size = 256u << 10;
  o.sync_interval_ms = 5;
  o.scrub_interval_s = UINT32_MAX;
  const pid_t pid = fork();
  if (pid == 0) {
    int fd = open(d.path, O_RDONLY | O_DIRECTORY);
    store_t *s = NULL;
    if (fd < 0 || store_open(fd, &o, &s) != 0) _exit(10);
    store_view_add(s, "default");
    store_stats_t st;
    uint32_t k = 0;
    for (;;) {
      if (put_i(s, 0, k % AH_ZONES, 1 + k / AH_ZONES, NULL) != 0) _exit(11);
      k++;
      if ((k & 7) == 0) {
        if (store_commit(s) != 0) _exit(12);
        store_stats(s, &st);
        /* the file of the next number waits, unused.  "Ready" alone is not that: when the thread is late, the writer makes the next number itself and the one that then
         * waits is a free number below the highest */
        uint32_t top = 0;
        if (st.seg_count >= 2 && st.segment_ready == 1 && seg_files(d.path, &top) && top == st.seg_count + 1) kill(getpid(), SIGKILL);
        usleep(200);
      }
      if (k > 200000) _exit(13);
    }
  }
  CHECK(pid > 0);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  uint32_t hi = 0;
  const unsigned before = seg_files(d.path, &hi);
  store_t *s = NULL;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  printf("  after the kill: %u segment files (highest %u), the store names %u\n", before, hi, st.seg_count);
  CHECK(hi == st.seg_count + 1);                                       /* (the file nobody names) */
  CHECK(!st.recovery.was_clean);
  store_check_report_t rep;
  CHECK_EQ(store_check(s, &rep), 0);
  uint32_t nz = 0;
  for (uint32_t i = 0; i < AH_ZONES; i++) {
    if (find_i(s, 0, i) == STORE_NONE) continue;
    nz++;
    CHECK(verify_i(s, 0, i, UINT64_MAX));
  }
  CHECK(nz > 0);
  /* the store goes on: the number of the stale file is made again (by the thread or inside the mutex), the file is truncated, nothing of it is read as data */
  uint32_t k = 1000000;
  const uint32_t segs0 = st.seg_count;
  while (st.seg_count < segs0 + 3 && k < 1000000 + 200000) {
    CHECK_EQ(put_i(s, 0, k % AH_ZONES, 7 + (k - 1000000) / AH_ZONES, NULL), 0);
    k++;
    if ((k & 15) == 0) { usleep(200); store_stats(s, &st); }
  }
  CHECK(st.seg_count >= segs0 + 3);
  for (uint32_t i = 0; i < AH_ZONES; i++) {
    if (find_i(s, 0, i) != STORE_NONE) CHECK(verify_i(s, 0, i, UINT64_MAX));
  }
  CHECK_EQ(store_check(s, &rep), 0);
  CHECK_EQ(store_close(s), 0);
  const unsigned after = seg_files(d.path, &hi);
  CHECK(hi <= st.seg_count + 0u);                                      /* (the file that waited at the close is gone) */
  printf("  after the close: %u segment files (highest %u), the store names %u\n", after, hi, st.seg_count);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(store_check(s, &rep), 0);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ================================================================================================================== */
/* 0.7: the unlogged bulk fill of an empty store ("THE BULK FILL" in dns_store.c)                                       */
/* ================================================================================================================== */

static int known_i(store_t *s, uint16_t view, uint32_t i, uint64_t ver) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  store_meta_t m = meta_of(i, ver);
  return store_set_known(s, view, nm, strlen(nm), &m, NULL);
}
/* zone i is there with its name: STORED with an image that checks out (some version), or KNOWN (no image, its source id); *state: which */
static bool there_i(store_t *s, uint16_t view, uint32_t i, uint8_t *state) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  store_read_lock();
  const uint32_t z = store_find(s, view, nm, strlen(nm));
  store_zone_t zi;
  const bool ok = z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && strcmp(zi.name, nm) == 0;
  store_read_unlock();
  if (!ok) return false;
  if (state) *state = zi.state;
  if (zi.state == STORE_STATE_KNOWN) return zi.loc == 0 && zi.img_len == 0 && zi.source_id == (int64_t)i + 1;
  return verify_i(s, view, i, UINT64_MAX);
}
static void bulk_opts(store_opts_t *o) {
  small_opts(o);
  o->checkpoint_interval_ms = 200;                     /* (a logged fill would make checkpoints by the interval and by the journal's size) */
  o->journal_max_bytes = 64u << 10;
  o->sync_interval_ms = 20;
  o->scrub_interval_s = UINT32_MAX;
  o->bulk_ckpt_bytes = UINT64_MAX / 4;                 /* (no bulk checkpoint by the bytes or the time unless the case asks for one) */
  o->bulk_ckpt_interval_ms = UINT32_MAX;
}
static bool wait_stat(store_t *s, uint64_t (*get)(const store_stats_t *), uint64_t want, int ms) {
  store_stats_t st;
  for (int w = 0; w < ms; w++) {
    store_stats(s, &st);
    if (get(&st) >= want) return true;
    usleep(1000);
  }
  return false;
}
static uint64_t get_bulk_ck(const store_stats_t *st) { return st->bulk_checkpoints; }
static uint64_t get_bulk_presyncs(const store_stats_t *st) { return st->bulk_presyncs; }

static uint64_t fsync_probe_ms(void) {
  char p[600];
  snprintf(p, sizeof p, "%s/probe.%d", g_base, (int)getpid());
  const uint64_t t0 = now_ms();
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd >= 0) { char b[4096] = { 1 }; if (write(fd, b, sizeof b) < 0) {} fsync(fd); close(fd); unlink(p); }
  return now_ms() - t0;
}
/* A bulk checkpoint is a flush of several files, each with an fsync(): on a loaded disk one fsync() took 3.3 to 3.8 s here (a 4 KiB file, probed when the wait failed; iostat: 1.2 s a write and 2.3 s a cache
 * flush on the SSD after the kill loops before this case), CI VMs stall for 3 s as well, and a checkpoint made 4.5 s + more than 5.7 s: 10 s was too short (flake row 61).  The wait is for a
 * state that the checkpoint thread reaches, so it is long (60 s) and a failure prints the state of the store and the disk's fsync() time. */
#define CK_WAIT_MS 60000
static bool wait_ckpt(store_t *s, uint64_t (*get)(const store_stats_t *), uint64_t want) {
  if (wait_stat(s, get, want, CK_WAIT_MS)) return true;
  char dbuf[1024];
  store_stats_t st;
  store_test_bulk_dump(s, dbuf, sizeof dbuf);
  store_stats(s, &st);
  printf("  bulk checkpoint wait failed (%d s): %s; checkpoints %llu, bulk %llu; fsync() of a 4 KiB file now %llu ms\n", CK_WAIT_MS / 1000, dbuf, (unsigned long long)st.checkpoints, (unsigned long long)st.bulk_checkpoints, (unsigned long long)fsync_probe_ms());
  return false;
}
#define CK_WAIT(s, get, want) CHECK(wait_ckpt((s), (get), (want)))
static bool reads_wait_yes(void) { return true; }
static void test_bulk_basic(void) {
  printf("[a bulk fill: no journal record, no commit, no checkpoint by size or interval; bulk checkpoints in the body fill only, by the segment bytes; its end logs again]\n");
  tdir_t d;
  tdir_new(&d, "bulk");
  store_opts_t o;
  bulk_opts(&o);
  o.bulk_ckpt_bytes = 256u << 10;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  store_stats_t st;
  CHECK_EQ(store_bulk(s), 0);
  CHECK_EQ(store_bulk(NULL), 0);
  CHECK_EQ(store_bulk_begin(NULL), -EINVAL);
  store_bulk_phase(s, STORE_BULK_BODY);                                   /* (no fill: nothing) */
  CHECK_EQ(store_bulk(s), 0);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);                                         /* (no fill: nothing) */
  CHECK_EQ(store_bulk_begin(s), 0);
  CHECK_EQ(store_bulk_begin(s), 0);                                       /* (idempotent) */
  CHECK_EQ(store_bulk(s), 1);
  store_bulk_phase(s, STORE_BULK_PASS);
  store_bulk_phase(s, 99);                                                /* (not a phase: nothing) */
  store_stats(s, &st);
  CHECK_EQ(st.bulk_active, 1);
  CHECK_EQ(st.bulk_fills, 1);
  CHECK(st.bulk_since_unix > 0);
  CHECK_EQ(st.bulk_next_bytes, 0);                                        /* (a pass runs: no bulk checkpoint) */
  CHECK_EQ(log_count(6, "an unlogged bulk fill of the empty store begins"), 1);
  const uint64_t jb0 = st.journal_bytes_written, ck0 = st.checkpoints, cm0 = st.commits, lsn0 = st.lsn;
  /* 1. the pass: the zones are listed (KNOWN) and some bodies come; nothing is logged, committed or checkpointed although the journal limit and the interval are small */
  for (uint32_t i = 0; i < 600; i++) CHECK_EQ(known_i(s, 0, i, 1), 0);
  for (uint32_t i = 0; i < 600; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  CHECK_EQ(store_commit(s), 0);
  usleep(500000);
  store_stats(s, &st);
  CHECK_EQ(st.journal_bytes_written, jb0);
  CHECK_EQ(st.lsn, lsn0);
  CHECK_EQ(st.commits, cm0);
  CHECK_EQ(st.checkpoints, ck0);
  CHECK(st.bulk_unlogged_records >= 1200 && st.bulk_unlogged_records <= 1204);                 /* (and the growths of the index: their GEN records) */
  CHECK_EQ(st.bulk_checkpoints, 0);
  CHECK(st.seg_used_bytes > (256u << 10));                                /* (past the bytes of a bulk checkpoint: none while the pass runs) */
  CHECK_EQ(store_compact(s, 0, true, NULL), -EBUSY);
  CHECK_EQ(store_scrub_run(s, NULL), -EBUSY);
  CHECK_EQ(store_journal_wait(s, 1), 0);
  for (uint32_t i = 0; i < 600; i++) CHECK(verify_i(s, 0, i, 2));
  /* (0.7 first-fill latency: the segments past half the bulk checkpoint bytes are synced early, at a turn of the checkpoint thread.  The count goes up after the fsync() of the segments, which waits for the
   * disk like the bulk checkpoint's (io_hold=1 in the dump of a failed wait): 3 s was too short on a loaded disk, the presync came 0.2 to 1.8 s later (test_store bulk, beside kill loops)) */
  CK_WAIT(s, get_bulk_presyncs, 1);
  store_stats(s, &st);
  CHECK(st.bulk_presyncs >= 1 && st.checkpoints == ck0);                  /* (a presync is no checkpoint) */
  /* 2. the body fill: a bulk checkpoint at once (the segments are past 256 KiB), the next one at twice the bytes of that one */
  store_set_ck_slow_fn(s, reads_wait_yes);                                /* (0.7 first-fill latency: reads wait: the bulk checkpoint writes its tables at the slow rate) */
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK_EQ(store_bulk(s), 2);
  CK_WAIT(s, get_bulk_ck, 1);
  store_stats(s, &st);
  CHECK_EQ(st.bulk_checkpoints, 1);
  CHECK(st.checkpoint_slow_bytes > 0);                                    /* (its table bytes were written at the slow rate) */
  for (int w = 0; w < 500 && store_ck_running(s); w++) usleep(10000);   /* (the count goes up inside the checkpoint, before its end clears the mark: a bounded wait) */
  CHECK(!store_ck_running(s) && !store_ck_running(NULL));
  store_set_ck_slow_fn(s, NULL);
  store_set_ck_slow_fn(NULL, NULL);
  CHECK_EQ(st.checkpoints, ck0 + 1);
  {                                                                       /* the state a failed wait prints: whole in its buffer (the last field is there) */
    char dbuf[1024];
    store_test_bulk_dump(s, dbuf, sizeof dbuf);
    CHECK(strncmp(dbuf, "bulk=", 5) == 0 && strstr(dbuf, " fl_on=") != NULL);
  }
  const uint64_t seg1 = store_test_seg_bytes(s);
  CHECK(st.bulk_next_bytes >= 2 * seg1 - 4096 && st.bulk_next_bytes >= seg1 + (256u << 10));
  CHECK(st.journal_bytes_written <= jb0 + 64);                            /* (the header of the journal file the checkpoint switched to) */
  for (int w = 0; w < 10000 && log_count(6, "bulk checkpoint 1 of the fill") == 0; w++) usleep(1000);     /* (the checkpoint thread counts it, then says it: CI 2026-11-25) */
  CHECK_EQ(log_count(6, "bulk checkpoint 1 of the fill"), 1);
  uint32_t k = 600;
  for (uint64_t seg = store_test_seg_bytes(s); seg < st.bulk_next_bytes && k < 20000; seg = store_test_seg_bytes(s)) CHECK_EQ(put_i(s, 0, k++, 2, NULL), 0);
  CK_WAIT(s, get_bulk_ck, 2);
  usleep(300000);
  store_stats(s, &st);
  CHECK_EQ(st.bulk_checkpoints, 2);                                       /* (no more: the segments have not doubled again) */
  CHECK_EQ(st.lsn, lsn0);
  CHECK_EQ(store_bulk_begin(s), 0);                                       /* (a pass of a fill that goes on: it stays, the phase is the pass's) */
  store_stats(s, &st);
  CHECK_EQ(st.bulk_next_bytes, 0);
  CHECK_EQ(st.bulk_fills, 1);
  store_bulk_phase(s, STORE_BULK_PASSED);
  check_consistent(s, "bulk fill");
  /* 3. the end: the writers log again, one checkpoint writes the tables and clears the flag */
  const uint64_t ck2 = st.checkpoints;
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  store_stats(s, &st);
  CHECK_EQ(store_bulk(s), 0);
  CHECK_EQ(st.bulk_active, 0);
  CHECK(st.bulk_ended_unix > 0);
  /* (one checkpoint ends the fill; the store logs again from here, and a checkpoint of the 200 ms interval may follow it at once when the end took longer:
   * the coverage build, CI 2026-11-27 "6 vs 5".  So the end's own line is counted, not every checkpoint; it comes right after the flag the wait reads) */
  CHECK(st.checkpoints >= ck2 + 1);
  for (int w = 0; w < 10000 && log_count(6, "the end of the bulk fill is on disk") == 0; w++) usleep(1000);
  CHECK_EQ(log_count(6, "the end of the bulk fill is on disk"), 1);
  CHECK_EQ(log_count(6, "the unlogged bulk fill is over"), 1);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  const uint64_t jb1 = st.journal_bytes_written, un = st.bulk_unlogged_records;
  for (uint32_t i = 0; i < 100; i++) CHECK_EQ(put_i(s, 0, i, 3, NULL), 0);
  store_stats(s, &st);
  CHECK(st.journal_bytes_written > jb1 + 100 * 128);
  CHECK(st.lsn >= lsn0 + 100);
  CHECK_EQ(st.bulk_unlogged_records, un);
  CHECK_EQ(store_bulk_begin(s), -EEXIST);                                 /* (the store holds zone records: a fill stays logged) */
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));                                       /* (the tables and the index generations made during the fill are on disk, whole) */
  check_consistent(s, "bulk fill ended");
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean);
    CHECK(!st.recovery.bulk_resumed);
    CHECK_EQ(store_bulk(s), 0);
    for (uint32_t i = 0; i < k; i++) CHECK(verify_i(s, 0, i, i < 100 ? 3 : 2));
    check_consistent(s, "bulk fill reopened");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* the crash cases: a child fills, the parent reopens */
enum { BK_PREFILL = 0, BK_AFTER_CK, BK_FINAL, BK_AFTER_END, BK_CLEAN_CRASH };
static store_t *g_bk_s;
static _Atomic int g_bk_hook_mode;
static void bk_hook(int step) {
  const int m = atomic_load(&g_bk_hook_mode);
  if (m == 1 && step == 2) {                           /* (the bulk checkpoint's position is taken, its copy of the tables not yet: these cells are copied with images past the segments' counters of P) */
    atomic_store(&g_bk_hook_mode, 0);
    for (uint32_t i = 100; i < 110; i++) (void)put_i(g_bk_s, 0, i, 3, NULL);
    for (uint32_t k = 0; k < 20; k++) (void)put_i(g_bk_s, 0, 1004 + 7 * k, 3, NULL);     /* (new zones: their ids are past the high-water mark of P, the rebuild does not look at them) */
  } else if (m == 2 && step == 3) {                    /* (the final checkpoint wrote its tables, not its superblock) */
    kill(getpid(), SIGKILL);
  }
}
static void bk_child(const tdir_t *d, const store_opts_t *o, int mode) {
  store_t *s = NULL;
  if (store_open(d->fd, o, &s) != 0) _exit(10);
  g_bk_s = s;
  if (store_view_add(s, "default") != 0 || store_bulk_begin(s) != 0) _exit(11);
  store_bulk_phase(s, STORE_BULK_PASS);
  if (store_set_cursor(s, 0, 7, "id", 2) != 0) _exit(12);
  for (uint32_t i = 0; i < 200; i++) if (known_i(s, 0, i, 1) != 0) _exit(13);
  store_bulk_phase(s, STORE_BULK_BODY);
  for (uint32_t i = 0; i < 100; i++) if (put_i(s, 0, i, 2, NULL) != 0) _exit(14);
  if (mode == BK_PREFILL) kill(getpid(), SIGKILL);
  if (mode == BK_CLEAN_CRASH) {
    if (store_checkpoint_clean(s) != 0) _exit(15);
    for (uint32_t i = 300; i < 350; i++) if (put_i(s, 0, i, 4, NULL) != 0) _exit(16);
    kill(getpid(), SIGKILL);
  }
  atomic_store(&g_bk_hook_mode, mode == BK_AFTER_CK ? 1 : 0);
  atomic_store(&store_test_ckpt_hook, bk_hook);
  if (store_checkpoint(s) != 0) _exit(17);                              /* (during a fill: a bulk checkpoint) */
  atomic_store(&store_test_ckpt_hook, NULL);
  store_stats_t st;
  store_stats(s, &st);
  if (st.bulk_checkpoints != 1 || atomic_load(&g_bk_hook_mode) != 0) _exit(18);
  for (uint32_t i = 300; i < 350; i++) if (put_i(s, 0, i, 4, NULL) != 0) _exit(19);
  if (mode == BK_AFTER_CK) kill(getpid(), SIGKILL);
  store_bulk_phase(s, STORE_BULK_PASSED);
  if (mode == BK_FINAL) {
    atomic_store(&g_bk_hook_mode, 2);
    atomic_store(&store_test_ckpt_hook, bk_hook);
    (void)store_bulk_end(s, STORE_BULK_END_WAIT);
    _exit(20);
  }
  if (store_bulk_end(s, STORE_BULK_END_WAIT) != 0) _exit(21);
  for (uint32_t i = 350; i < 400; i++) if (put_i(s, 0, i, 5, NULL) != 0) _exit(22);
  if (store_commit(s) != 0) _exit(23);
  kill(getpid(), SIGKILL);
}
static void test_bulk_crash(int mode) {
  static const char *const what[] = { "before the first bulk checkpoint: back to the start of the fill", "after a bulk checkpoint: rebuilt, images past the segments are KNOWN",
                                      "during the checkpoint at the end: back to the last bulk checkpoint", "after the end: the usual replay", "after a clean checkpoint of the fill and unlogged changes" };
  printf("[kill -9 in a bulk fill, %s]\n", what[mode]);
  tdir_t d;
  tdir_new(&d, "bulkc");
  store_opts_t o;
  bulk_opts(&o);
  o.no_readahead = true;
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) bk_child(&d, &o, mode);
  CHECK(pid > 0);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  if (!WIFSIGNALED(status)) printf("  (the child ended with status %d)\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
  o.create = false;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(!st.recovery.was_clean);
  printf("  open: rebuilt %d, %" PRIu64 " replayed, %" PRIu64 " zones known, %" PRIu64 " stored, %" PRIu64 " made KNOWN, %" PRIu64 " dropped, %" PRIu64 " us\n", (int)st.recovery.rebuilt,
         st.recovery.records_replayed, st.zones_known, st.zones_stored, st.recovery.bulk_known, st.recovery.dropped_zones, st.recovery.open_us);
  check_consistent(s, "after the kill");
  uint8_t sta = 0;
  if (mode == BK_AFTER_END) {
    CHECK(!st.recovery.bulk_recovered);
    CHECK_EQ(store_bulk(s), 0);
    CHECK(!st.recovery.rebuilt && st.recovery.records_replayed <= 50);     /* (the usual open: the journal is replayed, no rebuild; a checkpoint the flusher made after the end may already hold some of the 50 puts, so not all of them need replaying: the checks below say every one is there) */
    for (uint32_t i = 0; i < 100; i++) CHECK(verify_i(s, 0, i, 2));
    for (uint32_t i = 100; i < 200; i++) CHECK(there_i(s, 0, i, NULL));
    for (uint32_t i = 300; i < 350; i++) CHECK(verify_i(s, 0, i, 4));
    for (uint32_t i = 350; i < 400; i++) CHECK(verify_i(s, 0, i, 5));
  } else {
    CHECK(st.recovery.bulk_recovered && st.recovery.bulk_resumed && st.recovery.rebuilt);
    CHECK_EQ(st.bulk_recoveries, 1);
    CHECK_EQ(st.recovery.records_replayed, 0);
    CHECK_EQ(store_bulk(s), 1);                                           /* (the fill goes on; its pass has to be made again) */
    CHECK_EQ(log_count(4, "a bulk fill was cut off"), 1);
    bool valid = false;
    uint64_t cur = 0;
    CHECK_EQ(store_get_cursor(s, 0, &valid, &cur, NULL, NULL), 0);
    if (mode == BK_PREFILL) {
      CHECK_EQ(st.zones_known + st.zones_stored, 0);                      /* (the start of the fill: the store was empty) */
      CHECK(!valid);
    } else {
      CHECK(valid && cur == 7);                                           /* (the store keeps it; the caller drops it, db_store_start()) */
      for (uint32_t i = 0; i < 100; i++) CHECK(verify_i(s, 0, i, 2));
      for (uint32_t i = 110; i < 200; i++) CHECK(there_i(s, 0, i, &sta) && sta == STORE_STATE_KNOWN);
      uint32_t late = 0, newer = 0, conv = 0;
      for (uint32_t i = 300; i < 350; i++) late += find_i(s, 0, i) != STORE_NONE;
      for (uint32_t k = 0; k < 20; k++) newer += find_i(s, 0, 1004 + 7 * k) != STORE_NONE;
      for (uint32_t i = 100; i < 110; i++) {
        CHECK(there_i(s, 0, i, &sta));
        store_read_lock();
        store_zone_t zi;
        const uint32_t z = find_i(s, 0, i);
        if (z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && sta == STORE_STATE_KNOWN && zi.stamp_gen == 3) conv++;     /* (the new stamp, no image) */
        store_read_unlock();
      }
      printf("  replaced after the position of the bulk checkpoint: %u of 10 made KNOWN with their new stamp; new zones then: %u of 20; put after it: %u of 50\n", conv, newer, late);
      if (mode == BK_AFTER_CK) {
        CHECK_EQ(conv, 10);                                               /* (their cells are on pages of P: copied, with images past the segments' counters) */
        CHECK(st.recovery.bulk_known >= 10);
        CHECK_EQ(newer, 0);                                               /* (past the high-water mark of P) */
        CHECK_EQ(late, 0);                                                /* (not copied by any checkpoint) */
      } else if (mode == BK_CLEAN_CRASH) {
        CHECK_EQ(late, 0);
        CHECK_EQ(conv, 0);
      } else {
        for (uint32_t i = 300; i < 350; i++) if (find_i(s, 0, i) != STORE_NONE) CHECK(there_i(s, 0, i, &sta) && sta == STORE_STATE_KNOWN);
      }
    }
    /* the fill goes on, unlogged, and ends */
    const uint64_t jb = st.journal_bytes_written;
    for (uint32_t i = 0; i < 200; i++) CHECK_EQ(put_i(s, 0, i, 6, NULL), 0);
    store_stats(s, &st);
    CHECK_EQ(st.journal_bytes_written, jb);
    CHECK(st.bulk_unlogged_records >= 200);
    store_bulk_phase(s, STORE_BULK_PASSED);
    CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
    for (uint32_t i = 0; i < 200; i++) CHECK(verify_i(s, 0, i, 6));
  }
  check_consistent(s, "the fill went on");
  const bool cut = mode != BK_AFTER_END;
  CHECK_EQ(store_bulk_cut(s), cut);                                       /* (the cursors are to be dropped by the caller ...) */
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean && !st.recovery.rebuilt);
    CHECK_EQ(store_bulk(s), 0);
    CHECK_EQ(store_bulk_cut(s), cut);                                     /* (... also after a stop and a start that did not do it, such as one with no database block) */
    CHECK_EQ(st.bulk_cut, cut ? 1 : 0);
    store_bulk_cut_done(s);
    check_consistent(s, "reopened");
    CHECK_EQ(store_close(s), 0);
  }
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(!store_bulk_cut(s));                                            /* (done: the marker went with the next checkpoint) */
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* a clean stop in the middle of a fill: the next open needs no rebuild and goes on with it (unlogged); the end of the pass is kept */
static void test_bulk_clean_stop(void) {
  printf("[a clean stop during a bulk fill keeps it: no rebuild at the open, the fill goes on unlogged]\n");
  tdir_t d;
  tdir_new(&d, "bulks");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  for (uint32_t i = 0; i < 300; i++) CHECK_EQ(known_i(s, 0, i, 1), 0);
  store_bulk_phase(s, STORE_BULK_PASSED);
  for (uint32_t i = 0; i < 150; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.recovery.was_clean && !st.recovery.rebuilt);
  CHECK(st.recovery.bulk_resumed && !st.recovery.bulk_recovered);
  CHECK_EQ(st.bulk_resumed, 1);
  CHECK_EQ(st.bulk_recoveries, 0);
  CHECK_EQ(store_bulk(s), 2);                                             /* (the pass had ended: the fill only waits for its bodies) */
  for (uint32_t i = 0; i < 150; i++) CHECK(verify_i(s, 0, i, 2));
  for (uint32_t i = 150; i < 300; i++) CHECK(there_i(s, 0, i, NULL));
  const uint64_t jb = st.journal_bytes_written, lsn = st.lsn;
  for (uint32_t i = 150; i < 300; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  store_stats(s, &st);
  CHECK_EQ(st.journal_bytes_written, jb);
  CHECK_EQ(st.lsn, lsn);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  check_consistent(s, "clean stop in a fill");
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (uint32_t i = 0; i < 300; i++) CHECK(verify_i(s, 0, i, 2));
    CHECK_EQ(store_bulk(s), 0);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* kill -9 at random crash points of a bulk fill with bulk checkpoints (and its end): every open works, the store is consistent, and every zone it names has its name and its image or none */
static void test_bulk_kill_loop(int iters) {
  printf("[kill -9 at random crash points of a bulk fill, %d times]\n", iters);
  tdir_t d;
  tdir_new(&d, "bulkk");
  store_opts_t o;
  bulk_opts(&o);
  o.no_readahead = true;
  o.bulk_ckpt_bytes = 128u << 10;
  uint64_t seed = 0x5eedull;
  int kills = 0, ends = 0;
  for (int it = 0; it < iters; it++) {
    seed = mix64(seed + (uint64_t)it);
    const long countdown = 1 + (long)(seed % 6000);
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
      store_t *s = NULL;
      if (store_open(d.fd, &o, &s) != 0) _exit(10);
      if (store_view_add(s, "default") != 0) _exit(11);
      if (store_bulk(s) == 0 && store_bulk_begin(s) != 0) _exit(12);
      store_bulk_phase(s, STORE_BULK_BODY);
      store_test_crash_countdown = countdown;
      for (uint32_t k = 0; k < 4000; k++) {
        const uint32_t i = (uint32_t)(mix64(seed ^ k) % 1500);
        const int r = (k % 5 == 4) ? known_i(s, 0, i, 100 + (uint64_t)it) : put_i(s, 0, i, 100 + (uint64_t)it, NULL);
        if (r != 0) _exit(13);
        if (k % 300 == 299 && store_checkpoint(s) != 0) _exit(14);
        if (k == 200 && it % 3 == 2) { store_bulk_phase(s, STORE_BULK_PASSED); if (store_bulk_end(s, STORE_BULK_END_WAIT) != 0) _exit(15); }
      }
      store_test_crash_countdown = 0;
      _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (WIFSIGNALED(status)) kills++;
    else CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    store_t *s = NULL;
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    o.create = true;
    if (!s) break;
    store_stats_t st;
    store_stats(s, &st);
    check_consistent(s, "bulk kill loop");
    uint32_t bad = 0;
    for (uint32_t i = 0; i < 1500; i++)
      if (find_i(s, 0, i) != STORE_NONE && !there_i(s, 0, i, NULL)) bad++;
    CHECK_EQ(bad, 0);
    const bool over = store_bulk(s) == 0;
    CHECK_EQ(store_close(s), 0);
    if (over) {                                        /* (the fill ended before the kill, or the kill was after its end: the next round fills a new store) */
      ends++;
      tdir_free(&d);
      tdir_new(&d, "bulkk");
    }
  }
  printf("  %d kills, %d opens found the fill over\n", kills, ends);
  CHECK(kills > iters / 2);
  tdir_free(&d);
}

/* The nx rule for every fuzzy checkpoint: a zt cell changed after P on a page marked at P is copied with its new value; its long name went to a page of nx first
 * marked after P.  After a power loss that took the journal past P, the open rebuilds from the tables: the cell has its name (written by the rule), not bytes that were never written. */
static void nxh_hook(int step) {
  if (step == 2 && g_bk_s) {
    store_t *s = g_bk_s;
    g_bk_s = NULL;
    for (uint32_t k = 0; k < 5; k++) (void)known_i(s, 0, 3 + 7 * k, 9);     /* (long names; the cells of zones deleted before P: below its high-water mark, on a page marked at P) */
  }
}
static bool nxh_deleted(uint32_t i) { return i == 0 || i == 1 || i == 2 || i == 4 || i == 5; }
static void test_bulk_nx_rule(void) {
  printf("[the nx rule: a fuzzy checkpoint writes the names of the cells it copies; after a power loss the rebuild keeps them]\n");
  tdir_t d;
  tdir_new(&d, "bulknx");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  o.no_readahead = true;
  int pp[2];
  CHECK_EQ(pipe(pp), 0);
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    store_t *s = NULL;
    if (store_open(d.fd, &o, &s) != 0) _exit(10);
    if (store_view_add(s, "default") != 0) _exit(11);
    for (uint32_t i = 0; i < 20; i++) if (i % 7 != 3 && put_i(s, 0, i, 1, NULL) != 0) _exit(12);   /* (short names only: nx holds nothing at P) */
    if (store_checkpoint(s) != 0) _exit(13);
    for (uint32_t i = 0; i < 20; i++) if (nxh_deleted(i)) { char nm[160]; name_of(i, nm, sizeof(nm)); if (store_delete_name(s, 0, nm, strlen(nm)) != 0) _exit(14); }   /* (free cells; the page of zt is marked at P) */
    usleep(20000);
    g_bk_s = s;
    atomic_store(&store_test_ckpt_hook, nxh_hook);
    if (store_checkpoint(s) != 0) _exit(15);
    atomic_store(&store_test_ckpt_hook, NULL);
    if (store_commit(s) != 0) _exit(16);
    const char ok = 1;
    if (write(pp[1], &ok, 1) != 1) _exit(17);
    _exit(0);                                                            /* (no close) */
  }
  char ok = 0;
  close(pp[1]);                                                       /* (the child's end: a child that died early gives EOF here, not a hang) */
  CHECK(read(pp[0], &ok, 1) == 1 && ok == 1);
  close(pp[0]);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  if (!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) printf("  (the child ended with status %d, signal %d)\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
  /* the power loss: no record past the checkpoint reached the disk (every journal file keeps its header only) */
  DIR *dp = opendir(d.path);
  struct dirent *de;
  while (dp && (de = readdir(dp)) != NULL) {
    unsigned g;
    char tail;
    if (sscanf(de->d_name, "jrn.%u%c", &g, &tail) != 1) continue;
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", d.path, de->d_name);
    struct stat sb;
    if (stat(p, &sb) == 0 && sb.st_size > 64) CHECK_EQ(truncate(p, 64), 0);
  }
  if (dp) closedir(dp);
  o.create = false;
  o.boot_id = 43;                                                        /* (another boot) */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.recovery.rebuilt);
  CHECK_EQ(st.recovery.records_replayed, 0);
  uint32_t kept = 0;
  uint8_t sta = 0;
  for (uint32_t k = 0; k < 5; k++)
    if (find_i(s, 0, 3 + 7 * k) != STORE_NONE) { kept++; CHECK(there_i(s, 0, 3 + 7 * k, &sta) && sta == STORE_STATE_KNOWN); }
  printf("  %u of 5 zones whose cells the checkpoint copied after its position kept with their long names, %" PRIu64 " dropped\n", kept, st.recovery.dropped_zones);
  CHECK_EQ(kept, 5);
  for (uint32_t i = 0; i < 20; i++) {
    if (nxh_deleted(i)) CHECK(find_i(s, 0, i) == STORE_NONE);
    else if (i % 7 != 3) CHECK(verify_i(s, 0, i, 1));
  }
  check_consistent(s, "nx rule");
  for (uint32_t i = 100; i < 140; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);      /* (new long names go behind the kept ones) */
  for (uint32_t k = 0; k < 5; k++) CHECK(there_i(s, 0, 3 + 7 * k, NULL));
  for (uint32_t i = 100; i < 140; i++) CHECK(verify_i(s, 0, i, 1));
  check_consistent(s, "nx rule, then more names");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* A fuzzy checkpoint copies zt and zc in lockstep, pair by pair under the cells' sequence counters (ck_write_cells()): a writer that changes both cells of its zones all the time (a new stamp: zc,
 * and the CRC in zt) while the checkpoints run leaves no torn pair in the files.  The open that has nothing to replay (a bulk fill cut off; a power loss that took the journal past the last
 * checkpoint) rebuilds from those files and drops no zone.  Copied one table after the other, the pairs changed between the copy of zt and the copy of zc failed their CRC and were dropped. */
/* The end of a fill whose checkpoint fails (THE BULK FILL, E): the end stays pending, the checkpoint is made again by the due work until it is on disk, and meanwhile no segment is removed (the
 * on-disk bulk checkpoint still names them) nor cleaned; a kill before the retry opens at the last bulk checkpoint. */
static void be_fill(store_t *s, uint32_t n) {
  for (uint32_t i = 0; i < n; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  for (uint32_t i = 0; i < n; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);      /* (the first segments are dead now: a removal would be due) */
}
static void test_bulk_end_retry(void) {
  printf("[the end of a bulk fill whose checkpoint fails: pending, tried again, no segment removed before it is on disk; a kill before the retry]\n");
  tdir_t d;
  tdir_new(&d, "bulke");
  store_opts_t o;
  bulk_opts(&o);
  o.seg_size = 64u << 10;
  o.no_readahead = true;
  o.log = log_cb;
  log_clear();
  atomic_store(&store_test_no_flusher, true);                            /* (the retry is the due work of the calls and the ticks: the test sees each step) */
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_no_flusher, false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  be_fill(s, 300);
  CHECK_EQ(store_checkpoint(s), 0);                                       /* (a bulk checkpoint: the cells of the dead segments' zones are on disk with their first images) */
  store_bulk_phase(s, STORE_BULK_PASSED);
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t freed0 = st.compact_segs_freed, ck0 = st.checkpoints, tb0 = st.checkpoint_table_bytes;
  const unsigned files0 = seg_files(d.path, NULL);
  atomic_store(&store_test_bulk_end_ms, 100);                            /* (the first back-off: 100 ms, doubling) */
  CHECK_EQ(st.bulk_active, 2);
  CHECK(st.fill_since_unix > 0 && st.fill_point_unix >= st.fill_since_unix);     /* (0.8: the figures of store_fill_words(): a crash goes back to the bulk checkpoint above) */
  CHECK_EQ(st.fill_point_stored, 300);
  CHECK_EQ(st.bulk_end_error, 0);
  /* 1. no room for what the end writes: nothing is written, the end waits for a back-off */
  atomic_store(&g_jbo_free, 0);
  store_test_fs_free = jbo_fs_free;
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), -ENOSPC);
  store_stats(s, &st);
  CHECK_EQ(store_bulk(s), 0);
  CHECK(store_bulk_pending(s));
  CHECK_EQ(st.bulk_end_pending, 1);
  CHECK_EQ(st.checkpoints, ck0);
  CHECK_EQ(st.checkpoint_table_bytes, tb0);                               /* (not one page) */
  CHECK_EQ(st.bulk_end_error, ENOSPC);                                    /* (0.8: why, what it needs, and one WARNING with both) */
  CHECK(st.bulk_end_need_bytes >= 8u << 20);
  CHECK_EQ(st.bulk_end_tries, 1);
  CHECK(st.fill_since_unix > 0);
  CHECK_EQ(st.fill_point_stored, 300);
  CHECK_EQ(log_count(4, "(store.full) store: the first fill is not on disk, 0 min after its end: the checkpoint that ends it needs about "), 1);
  CHECK_EQ(log_count(-1, "goes back to a point with 300 zone(s) stored"), 1);
  store_test_fs_free = NULL;
  store_test_probe(s);
  /* 2. room, and the write fails: tried again only after the back-off (doubled: 200 ms) */
  usleep(150000);
  atomic_store(&store_test_fail_ckwrite, 1);
  CHECK_EQ(store_tick(s), 0);                                             /* (the back-off of the no-room try is over: this try fails) */
  CHECK_EQ(atomic_load(&store_test_fail_ckwrite), 0);
  store_stats(s, &st);
  CHECK_EQ(st.bulk_end_pending, 1);
  CHECK_EQ(st.checkpoints, ck0);
  CHECK_EQ(st.bulk_end_error, EIO);
  CHECK_EQ(st.bulk_end_need_bytes, 0);
  CHECK_EQ(log_count(3, "(store.write) store: the first fill is not on disk"), 1);     /* (another trouble: said at once) */
  CHECK_EQ(store_compact(s, 0, true, NULL), -EBUSY);
  CHECK_EQ(store_scrub_run(s, NULL), -EBUSY);
  CHECK_EQ(store_bulk_begin(s), -EEXIST);
  atomic_store(&store_test_fail_ckwrite, 1);
  CHECK_EQ(store_tick(s), 0);                                             /* (within the back-off: no try; the maintenance of the tick removes nothing) */
  CHECK_EQ(atomic_load(&store_test_fail_ckwrite), 1);
  usleep(250000);
  CHECK_EQ(store_tick(s), 0);                                             /* (after it: the try fails again) */
  CHECK_EQ(atomic_load(&store_test_fail_ckwrite), 0);
  CHECK_EQ(log_count(3, "(store.write) store: the first fill is not on disk"), 1);     /* (the same trouble within ten minutes: no line a try) */
  usleep(450000);
  atomic_store(&store_test_bulk_end_say_ms, 1);
  atomic_store(&store_test_fail_ckwrite, 1);
  CHECK_EQ(store_tick(s), 0);
  atomic_store(&store_test_bulk_end_say_ms, 0);
  CHECK_EQ(atomic_load(&store_test_fail_ckwrite), 0);
  CHECK_EQ(log_count(3, "(store.write) store: the first fill is not on disk"), 2);     /* (0.8: and said again while it lasts, once that time is over) */
  store_stats(s, &st);
  CHECK_EQ(st.bulk_end_pending, 1);
  CHECK_EQ(st.compact_segs_freed, freed0);
  CHECK(st.seg_draining > 0);                                             /* (segments with nothing live: a removal would be due, and none was made) */
  CHECK_EQ(seg_files(d.path, NULL), files0);
  usleep(850000);                                                         /* (the back-off: 800 ms now) */
  CHECK_EQ(put_i(s, 0, 0, 3, NULL), 0);                                  /* (a logged write: its due work tries again, and the end is on disk) */
  store_stats(s, &st);
  CHECK_EQ(st.bulk_end_pending, 0);
  CHECK(!store_bulk_pending(s));
  CHECK_EQ(st.bulk_end_error, 0);
  CHECK_EQ(st.fill_since_unix, 0);
  CHECK_EQ(st.fill_point_unix, 0);
  CHECK_EQ(st.bulk_end_tries, 4);
  CHECK(st.checkpoints > ck0);
  for (int k = 0; k < 4; k++) { CHECK_EQ(store_tick(s), 0); CHECK_EQ(store_checkpoint(s), 0); }
  store_stats(s, &st);
  printf("  after the end: %" PRIu64 " segments removed (%u wait)\n", st.compact_segs_freed - freed0, st.seg_draining);
  CHECK(st.compact_segs_freed > freed0);                                  /* (now the dead segments go) */
  check_consistent(s, "bulk end retried");
  CHECK_EQ(store_close(s), 0);
  /* a kill before the retry: the store opens at the bulk checkpoint, consistent, with every zone */
  tdir_t d2;
  tdir_new(&d2, "bulke2");
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    store_t *x = NULL;
    if (store_open(d2.fd, &o, &x) != 0 || store_view_add(x, "default") != 0 || store_bulk_begin(x) != 0) _exit(10);
    for (uint32_t i = 0; i < 300; i++) if (put_i(x, 0, i, 1, NULL) != 0) _exit(11);
    if (store_checkpoint(x) != 0) _exit(12);
    for (uint32_t i = 0; i < 300; i++) if (put_i(x, 0, i, 2, NULL) != 0) _exit(13);
    store_bulk_phase(x, STORE_BULK_PASSED);
    atomic_store(&store_test_fail_ckwrite, 1);
    if (store_bulk_end(x, STORE_BULK_END_WAIT) >= 0 || !store_bulk_pending(x)) _exit(14);
    kill(getpid(), SIGKILL);                                              /* (before any retry) */
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
  o.create = false;
  CHECK_EQ(store_open(d2.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    printf("  open after the kill: bulk resumed %d, cut %d, rebuilt %d, %" PRIu64 " dropped, %" PRIu64 " made KNOWN\n", (int)st.recovery.bulk_resumed, (int)st.recovery.bulk_recovered,
           (int)st.recovery.rebuilt, st.recovery.dropped_zones, st.recovery.bulk_known);
    uint32_t there = 0;
    for (uint32_t i = 0; i < 300; i++) there += there_i(s, 0, i, NULL);
    CHECK_EQ(there, 300);
    check_consistent(s, "kill while the end was pending");
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_no_flusher, false);
  atomic_store(&store_test_bulk_end_ms, 0);
  tdir_free(&d2);
  tdir_free(&d);
}

/* a store whose zones are all gone (a purge) still holds their segments: a fill of it stays logged (the cleaner must run, and the doubling rule would count the dead bytes) */
static void test_bulk_dead_store(void) {
  printf("[a store with no zone record but segments of zones that are gone does not begin an unlogged fill]\n");
  tdir_t d;
  tdir_new(&d, "bulkd");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  for (uint32_t i = 0; i < 50; i++) { char nm[160]; name_of(i, nm, sizeof(nm)); CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0); }
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.zones_known + st.zones_stored, 0);
  CHECK(st.seg_used_bytes > 0);
  CHECK_EQ(store_bulk_begin(s), -EEXIST);
  CHECK_EQ(store_bulk(s), 0);
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  store_stats(s, &st);
  CHECK_EQ(st.bulk_unlogged_records, 0);                                  /* (the refill is logged) */
  check_consistent(s, "dead store");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* The rebuild takes a long name from nx only when all of it is a name: a page of nx whose tail did not reach the disk (zeros past the 26 bytes the cell holds) drops the zone, it does not
 * give it a name with zero bytes */
static void test_rebuild_torn_name(void) {
  printf("[the rebuild drops a zone whose long name in nx has a torn tail, and keeps the others]\n");
  tdir_t d;
  tdir_new(&d, "tornnm");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(put_i(s, 0, 3, 1, NULL), 0);                                   /* (the first long name: nx offset 0, about 70 bytes) */
  CHECK_EQ(put_i(s, 0, 10, 1, NULL), 0);                                  /* (the second one, after it) */
  CHECK_EQ(put_i(s, 0, 1, 1, NULL), 0);
  for (uint64_t off = 32; off < 64; off += 8) store_test_poke(s, 2, off, 0);     /* (bytes 32..63 of the first name: zeros, its first 26 bytes stay) */
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  o.force_rebuild = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.recovery.rebuilt);
  CHECK_EQ(st.recovery.dropped_zones, 1);
  CHECK(find_i(s, 0, 3) == STORE_NONE);
  CHECK(verify_i(s, 0, 10, 1));
  CHECK(verify_i(s, 0, 1, 1));
  uint32_t cur = 0;
  store_zone_t z;
  int more;
  store_read_lock();
  while ((more = store_iter(s, &cur, &z)) != 0) if (more > 0) CHECK_EQ(strlen(z.name), z.klen);   /* (no zone has a name with a zero byte) */
  store_read_unlock();
  check_consistent(s, "torn long name");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* Every name the writers accept survives a rebuild (the way in and the rebuild agree: only a zero byte is refused, check_name_args()): escapes, \DDD, a label of 63 octets and one longer,
 * 8-bit bytes, all of them long names in nx */
static void test_rebuild_names(void) {
  printf("[every name the writers accept survives a rebuild; a name with a zero byte is refused at the write]\n");
  static const char *const names[] = {
    "a\\032b\\.c.long-label-with-escapes-to-pass-34-octets.example.test",
    "\\255\\000\\001x.long-label-for-ddd-escapes-in-the-name.example.test",
    "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij123.example.test",
    "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij.example.test",
    "\xc3\xa9t\xc3\xa9-an-8-bit-label-long-enough-for-nx.example.test",
    "trailing-dot-is-kept-as-it-was-written-by-the-writer.example.test.",
  };
  const size_t nn = sizeof(names) / sizeof(names[0]);
  tdir_t d;
  tdir_new(&d, "rbnames");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  uint8_t img[200];
  for (size_t i = 0; i < nn; i++) {
    store_meta_t m = meta_of((uint32_t)i, 1);
    memset(img, (int)i + 1, sizeof(img));
    CHECK_EQ(store_put(s, 0, names[i], strlen(names[i]), &m, img, sizeof(img), NULL), 0);
  }
  {
    static const char zn[] = "with-a-zero\0byte-in-the-middle-of-its-name.example.test";
    store_meta_t m = meta_of(99, 1);
    CHECK_EQ(store_put(s, 0, zn, sizeof(zn) - 1, &m, img, sizeof(img), NULL), -EINVAL);
    CHECK_EQ(store_set_known(s, 0, zn, sizeof(zn) - 1, &m, NULL), -EINVAL);
    store_stats_t st;
    store_stats(s, &st);
    CHECK_EQ(st.names_refused, 2);
  }
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  o.force_rebuild = true;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.recovery.rebuilt);
  CHECK_EQ(st.recovery.dropped_zones, 0);
  for (size_t i = 0; i < nn; i++) {
    store_read_lock();
    const uint32_t z = store_find(s, 0, names[i], strlen(names[i]));
    store_zone_t zi;
    CHECK(z != STORE_NONE && store_zone_get(s, z, &zi) == 0 && zi.klen == strlen(names[i]) && zi.state == STORE_STATE_STORED);
    store_read_unlock();
  }
  check_consistent(s, "names after a rebuild");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

#define TP_ZONES 128u
static store_t *g_tp_s;
static _Atomic bool g_tp_stop;
static uint32_t g_tp_zid[TP_ZONES];
static void *tp_writer(void *arg) {
  (void)arg;
  for (uint64_t gen = 10; !atomic_load(&g_tp_stop); gen++)
    for (uint32_t i = 0; i < TP_ZONES && !atomic_load(&g_tp_stop); i++) (void)store_set_stamp(g_tp_s, g_tp_zid[i], gen, gen * 3, 0, 0);
  return NULL;
}
static void test_torn_pairs(bool bulk) {
  printf("[a fuzzy checkpoint never tears a zt / zc pair: a writer changes both cells all the time, and the rebuild with nothing to replay drops no zone (%s)]\n",
         bulk ? "a bulk fill cut off" : "a power loss past the last checkpoint");
  tdir_t d;
  tdir_new(&d, "pairs");
  store_opts_t o;
  bulk_opts(&o);
  o.no_readahead = true;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.journal_max_bytes = 100u << 20;
  int pp[2];
  CHECK_EQ(pipe(pp), 0);
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    store_t *s = NULL;
    if (store_open(d.fd, &o, &s) != 0 || store_view_add(s, "default") != 0) _exit(10);
    if (bulk && store_bulk_begin(s) != 0) _exit(11);
    store_bulk_phase(s, STORE_BULK_BODY);
    for (uint32_t i = 0; i < TP_ZONES; i++) {
      if (known_i(s, 0, i, 1) != 0) _exit(12);
      if ((g_tp_zid[i] = find_i(s, 0, i)) == STORE_NONE) _exit(13);
    }
    if (store_checkpoint(s) != 0) _exit(14);
    g_tp_s = s;
    atomic_store(&g_tp_stop, false);
    pthread_t th;
    if (pthread_create(&th, NULL, tp_writer, NULL) != 0) _exit(15);
    for (int k = 0; k < 30; k++) {
      if (store_checkpoint(s) != 0) _exit(16);                          /* (during a fill: a bulk checkpoint; else a fuzzy one) */
      usleep(2000);
    }
    atomic_store(&g_tp_stop, true);
    pthread_join(th, NULL);
    if (!bulk && store_commit(s) != 0) _exit(17);
    const char ok = 1;
    if (write(pp[1], &ok, 1) != 1) _exit(18);
    if (bulk) kill(getpid(), SIGKILL);
    _exit(0);                                                            /* (no close) */
  }
  char ok = 0;
  close(pp[1]);                                                       /* (the child's end: a child that died early gives EOF here, not a hang) */
  CHECK(read(pp[0], &ok, 1) == 1 && ok == 1);
  close(pp[0]);
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(bulk ? (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) : (WIFEXITED(status) && WEXITSTATUS(status) == 0));
  if (!(bulk ? (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) : (WIFEXITED(status) && WEXITSTATUS(status) == 0))) printf("  (the child ended with status %d, signal %d)\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1, WIFSIGNALED(status) ? WTERMSIG(status) : 0);
  if (!bulk) {                                                           /* (the power loss: no record past the last checkpoint reached the disk) */
    DIR *dp = opendir(d.path);
    struct dirent *de;
    while (dp && (de = readdir(dp)) != NULL) {
      unsigned g;
      char tail;
      if (sscanf(de->d_name, "jrn.%u%c", &g, &tail) != 1) continue;
      char p[1024];
      snprintf(p, sizeof(p), "%s/%s", d.path, de->d_name);
      struct stat sb;
      if (stat(p, &sb) == 0 && sb.st_size > 64) CHECK_EQ(truncate(p, 64), 0);
    }
    if (dp) closedir(dp);
    o.boot_id = 43;                                                      /* (another boot) */
  }
  o.create = false;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  printf("  open: rebuilt %d, %" PRIu64 " replayed, %" PRIu64 " live zones, %" PRIu64 " dropped\n", (int)st.recovery.rebuilt, st.recovery.records_replayed, st.recovery.rebuilt_zones,
         st.recovery.dropped_zones);
  CHECK(st.recovery.rebuilt);
  CHECK_EQ(st.recovery.records_replayed, 0);
  CHECK_EQ(st.recovery.dropped_zones, 0);
  CHECK_EQ(st.recovery.rebuilt_zones, TP_ZONES);                        /* (the live zones, not the slots up to the high-water mark) */
  uint32_t there = 0;
  uint8_t sta = 0;
  for (uint32_t i = 0; i < TP_ZONES; i++) there += there_i(s, 0, i, &sta) && sta == STORE_STATE_KNOWN;
  CHECK_EQ(there, TP_ZONES);
  check_consistent(s, "torn pairs");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* 0.7: no address space for the reservations of the tables (ulimit -v: mmap fails with ENOMEM) is not damage: the open fails with ENOMEM, nothing is moved aside, and the open after it finds the store */
static int dir_count(const tdir_t *d) {
  int n = 0;
  DIR *dp = opendir(d->path);
  if (!dp) return -1;
  while (readdir(dp)) n++;
  closedir(dp);
  return n;
}
static void test_open_enomem(void) {
  printf("[an ENOMEM of the reservations of the tables does not move the store aside]\n");
  tdir_t d;
  tdir_new(&d, "enomem");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  for (uint32_t i = 1; i <= 20; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_close(s), 0);
  const int before = dir_count(&d);
  struct stat sa, sb;
  char pa[700], pb[700];
  fpath(&d, "super.a", pa, sizeof(pa));
  fpath(&d, "super.b", pb, sizeof(pb));
  CHECK_EQ(stat(pa, &sa), 0);
  CHECK_EQ(stat(pb, &sb), 0);
  for (long n = 1; n <= 3; n++) {                                         /* (the reservation of zt, of zc, of nx) */
    atomic_store(&store_test_fail_map, n);
    s = NULL;
    o.create = true;
    CHECK_EQ(store_open(d.fd, &o, &s), -ENOMEM);
    CHECK(s == NULL);
    atomic_store(&store_test_fail_map, 0);
    CHECK_EQ(dir_count(&d), before);                                      /* (no quarantine directory, no file gone) */
    struct stat a2, b2;
    CHECK_EQ(stat(pa, &a2), 0);
    CHECK_EQ(stat(pb, &b2), 0);
    CHECK_EQ(a2.st_size, sa.st_size);
    CHECK_EQ(b2.st_size, sb.st_size);
  }
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(!st.recovery.created);
    for (uint32_t i = 1; i <= 20; i++) CHECK(verify_i(s, 0, i, 1));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7: the address space of the tables is reserved by the RAM (store_reserve_zones()), or by `store-max-zones`; a table that reaches it refuses the write (-ENOMEM, loud, counted, no harm to the
 * zones that are in), and the next start reserves twice what the files hold */
static void test_reserve_sizing(void) {
  printf("[the address space reserved for the tables: by the RAM, by the option, and at least twice what the files hold]\n");
  CHECK_EQ(store_reserve_zones(0, 0), 1u << 25);                                   /* (the RAM is not known: the old reservation) */
  CHECK_EQ(store_reserve_zones(100ull << 20, 0), 1u << 20);                         /* (small: the lower bound) */
  CHECK_EQ(store_reserve_zones(256ull << 20, 0), 1u << 20);
  CHECK_EQ(store_reserve_zones(512ull << 20, 0), 1u << 21);                         /* 512 MB: 2M zones, zt + zc 256 MB, nx 64 MB */
  CHECK_EQ(store_reserve_zones((512ull << 20) - (8ull << 20), 0), 1u << 21);        /* (the RAM the kernel reports is a little less than the module size: rounded up) */
  CHECK_EQ(store_reserve_zones(1000ull << 20, 0), 1u << 22);
  CHECK_EQ(store_reserve_zones(1ull << 30, 0), 1u << 22);
  CHECK_EQ(store_reserve_zones(16ull << 30, 0), 1u << 25);                          /* 16 GB: at the upper bound, more than 10M zones */
  CHECK_EQ(store_reserve_zones(1ull << 40, 0), 1u << 25);
  CHECK_EQ(store_reserve_zones(512ull << 20, 5000), 5000);                          /* the option wins, whatever the RAM */
  CHECK_EQ(store_reserve_zones(0, 100000000u), 100000000u);                         /* (the 1-billion-record plan: 100M zones on a 16 GB host) */
  tdir_t d;
  tdir_new(&d, "resv_size");
  store_opts_t o;
  small_opts(&o);
  o.physmem = 512ull << 20;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.reserve_zones, 1u << 21);
  CHECK_EQ(st.reserve_nx_bytes, (1u << 21) * 32ull);
  CHECK_EQ(st.reserve_zones_used, 0);
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  o.physmem = 16ull << 30;                                                          /* (the next start has more RAM: the reservation follows) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK_EQ(st.reserve_zones, 1u << 25);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
  tdir_new(&d, "resv_opt");
  small_opts(&o);
  o.physmem = 16ull << 30;
  o.max_zones = 3000;                                                               /* (the option wins over the RAM) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    const uint64_t pg = (uint64_t)getpagesize();                                    /* (round 3, store#3: the reserves are whole pages) */
    CHECK_EQ(st.reserve_zones, ((3000 * 64 + pg - 1) & ~(pg - 1)) / 64);
    CHECK_EQ(st.reserve_nx_bytes, (3000 * 32 + pg - 1) & ~(pg - 1));
    CHECK_EQ(store_close(s), 0);
  }
  o.create = false;                                                                 /* (a store that was made small: the files hold a growth step already, the start reserves twice that) */
  o.max_zones = 0;
  o.physmem = 0;                                                                    /* (hw.physmem of this host) */
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.reserve_zones >= 1u << 20);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

static void reserve_name(char *nm, size_t n, int i, bool lng) {
  if (lng) snprintf(nm, n, "long-name-of-a-zone-that-goes-to-nx-%06d.example.test", i);
  else snprintf(nm, n, "z%06d.example.test", i);
}
/* mz: store-max-zones.  (round 3, store#3) a value that is not a whole number of pages of zt / zc (64 bytes a zone) or nx (32): the reserves are whole pages, and the last growth is a growth, not an
 * mmap() of 0 bytes (-EINVAL instead of the refusal with its log and counter) */
static void test_reserve_ceiling(bool lng, uint32_t mz) {
  printf("[a table at its reserved address space (%s, store-max-zones %u): the write is refused, loudly; the next start has room]\n", lng ? "long names, nx" : "zones, zt and zc", mz);
  const uint64_t pg = (uint64_t)getpagesize();
  const uint32_t rz = (uint32_t)((((uint64_t)mz * 64 + pg - 1) & ~(pg - 1)) / 64);       /* (the zones the rounded reserve holds) */
  const uint64_t rnx = ((uint64_t)mz * 32 + pg - 1) & ~(pg - 1);
  tdir_t d;
  tdir_new(&d, lng ? "resv_nx" : "resv_zt");
  store_opts_t o;
  small_opts(&o);
  o.max_zones = mz;
  o.log = log_cb;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.scrub_interval_s = UINT32_MAX;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  {
    char want[96];
    snprintf(want, sizeof(want), "address space reserved for the tables: %u zones (store-max-zones)", rz);      /* (round 3 review: the zones of the rounded reserve) */
    CHECK(log_count(6, want) == 1);
  }
  uint8_t img[100];
  memset(img, 7, sizeof(img));
  int ok = 0, refused = 0;
  for (int i = 0; i < 1100; i++) {
    char nm[96];
    reserve_name(nm, sizeof(nm), i, lng);
    store_meta_t m = meta_of((uint32_t)i + 1, 1);
    int r = store_put(s, 0, nm, strlen(nm), &m, img, sizeof(img), NULL);
    if (r == 0) ok++;
    else { CHECK_EQ(r, -ENOMEM); refused++; }
  }
  printf("  %d stored, %d refused\n", ok, refused);
  CHECK(refused > 0);
  CHECK(ok > 400);
  CHECK_MSG(lng ? ok < (int)rz : ok == (int)rz, "%d stored, the reserve holds %u zones", ok, rz);
  CHECK_EQ(ok + refused, 1100);
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.reserve_refused >= (uint64_t)refused);
  CHECK_EQ(st.reserve_zones, rz);
  CHECK_EQ(st.reserve_nx_bytes, rnx);
  CHECK_EQ(st.degraded_puts, 0);                                                    /* (no disk-full state: nothing is made KNOWN, the cleaner does not run) */
  CHECK_EQ(st.state & STORE_ST_DEGRADED_NOSPC, 0);
  CHECK(log_count(3, "store-max-zones") == 1);                                      /* (one ERROR a minute, not one for every zone) */
  CHECK(log_count(3, lng ? "table of long names" : "table of zones") == 1);
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK(log_count(4, "over 80 %") >= 1);
  CHECK(log_count(4, "store-max-zones") >= 1);
  for (int i = 0; i < ok; i++) {                                                    /* the zones that are in are all there */
    char nm[96];
    reserve_name(nm, sizeof(nm), i, lng);
    store_read_lock();
    CHECK(store_find(s, 0, nm, strlen(nm)) != STORE_NONE);
    store_read_unlock();
  }
  CHECK_EQ(store_close(s), 0);
  o.create = false;                                                                 /* the same option: the next start reserves at least twice what the files hold */
  log_clear();
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.reserve_zones >= 2048);
    CHECK(st.reserve_nx_bytes >= 2 * 32768);
    for (int i = ok; i < 1100; i++) {
      char nm[96];
      reserve_name(nm, sizeof(nm), i, lng);
      store_meta_t m = meta_of((uint32_t)i + 1, 1);
      CHECK_EQ(store_put(s, 0, nm, strlen(nm), &m, img, sizeof(img), NULL), 0);
    }
    for (int i = 0; i < 1100; i++) {
      char nm[96];
      reserve_name(nm, sizeof(nm), i, lng);
      store_read_lock();
      CHECK(store_find(s, 0, nm, strlen(nm)) != STORE_NONE);
      store_read_unlock();
    }
    CHECK_EQ(store_close(s), 0);
  }
  /* a store that holds more than the option reserves opens (it is the files that count) */
  o.max_zones = mz;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.reserve_zones >= 2 * 1100);
    CHECK_EQ(st.reserve_zones_used, 1100);
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* ---- 0.7: the private memory of the tables is bounded (the 100M-zone first fill was killed by the kernel at 13.5 GB of private table pages) ---- */
static uint64_t pr_ver(uint32_t i) { return i % 7 == 0 ? 4 : i % 5 == 0 ? 3 : i % 3 == 0 ? 2 : 1; }
static uint64_t pr_tab(const store_stats_t *st) { return st->table_private_bytes - st->table_private_index_bytes; }
/* The bound is kept by a checkpoint that the writers' calls bring due and a background thread makes: between two checkpoints the foreground puts may pass it (by the pages of a few calls, and on a
 * loaded host by more while the thread waits to run).  Wait (bounded) until the figure `get` reads from the stats is within `limit`, the stats read again; the sample is what it settles at. */
static bool priv_settle(store_t *s, store_stats_t *st, uint64_t (*get)(const store_stats_t *), uint64_t limit) {
  for (const uint64_t t0 = now_ms(); get(st) > limit && now_ms() - t0 < LOAD_WAIT_MS;) {
    usleep(1000);
    store_stats(s, st);
  }
  return get(st) <= limit;
}
static uint64_t pr_all(const store_stats_t *st) { return st->table_private_bytes; }
static void test_priv_release(void) {
  printf("[a checkpoint maps the pages it wrote from their files again: the private memory of the tables goes back to the page cache]\n");
  tdir_t d;
  tdir_new(&d, "prel");
  store_opts_t o;
  small_opts(&o);
  o.tables_private_max = UINT64_MAX;                                     /* (no checkpoint for the bound: the calls below make them) */
  o.checkpoint_interval_ms = UINT32_MAX;
  o.journal_max_bytes = 64u << 20;
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 3000; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_reserve(s, 0), 0);                                     /* (a growth of the index built outside the mutex is in before the checkpoint) */
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t p0 = st.table_private_bytes;
  const uint64_t rel0 = st.table_released_bytes;                        /* (the checkpoints a growth asked for (ck_want) may have given pages back already: slow builds) */
  CHECK(p0 + rel0 > 3000u * 128u);
  CHECK_EQ(st.table_private_max, UINT64_MAX);
  CHECK_EQ(store_checkpoint(s), 0);                                     /* (fuzzy: written, then given back) */
  store_stats(s, &st);
  printf("  3000 zones: %" PRIu64 " private bytes before the checkpoint, %" PRIu64 " after it, %" PRIu64 " given back, longest step %" PRIu64 " us\n", p0, st.table_private_bytes,
         st.table_released_bytes, st.table_release_max_us);
  CHECK_EQ(st.table_private_bytes, 0);
  CHECK_EQ(st.table_private_index_bytes, 0);
  CHECK(p0 == 0 || st.table_released_bytes > rel0);                     /* (p0 == 0: the checkpoint that the growth asked for gave every page back before the sample, a loaded host's order, and this one had nothing to give) */
  CHECK(store_test_files_match(s));
  for (uint32_t i = 0; i < 3000; i++) CHECK(verify_i(s, 0, i, 1));       /* (read from the pages of the files) */
  /* a store into a page given back makes a private copy again; the next checkpoint writes it and gives it back */
  for (uint32_t i = 0; i < 3000; i += 3) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  store_stats(s, &st);
  CHECK(st.table_private_bytes > 0);
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.table_private_bytes, 0);
  CHECK(store_test_files_match(s));
  /* a run that cannot be mapped from its file again (the fault leaves it unmapped, the worst a failed MAP_FIXED can do): it is made again from the file, and from then on the tables keep their
   * private pages (no checkpoint for the bound either) until the next start */
  for (uint32_t i = 0; i < 3000; i += 5) CHECK_EQ(put_i(s, 0, i, 3, NULL), 0);
  store_test_fail_release = 1;
  CHECK_EQ(store_checkpoint(s), 0);
  store_test_fail_release = 0;
  store_stats(s, &st);
  CHECK_EQ(st.table_release_errors, 1);
  CHECK_EQ(log_count(3, "could not be mapped from its file again"), 1);
  CHECK(st.table_private_bytes > 0);
  for (uint32_t i = 0; i < 3000; i += 7) CHECK_EQ(put_i(s, 0, i, 4, NULL), 0);
  const uint64_t rel = st.table_released_bytes;
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.table_released_bytes, rel);
  CHECK_EQ(st.table_release_errors, 1);
  CHECK(st.table_private_bytes > 0);
  for (uint32_t i = 0; i < 3000; i++) CHECK(verify_i(s, 0, i, pr_ver(i)));
  check_consistent(s, "pages given back");
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK_EQ(st.table_private_bytes, 0);
    CHECK_EQ(st.table_release_errors, 0);
    for (uint32_t i = 0; i < 3000; i++) CHECK(verify_i(s, 0, i, pr_ver(i)));
    check_consistent(s, "pages given back, reopened");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}
/* The bound: a checkpoint is due when the private pages grew by tables_private_max since the last one gave its pages back.  No flusher: the checkpoint is the writer's call that finds it due,
 * so the private pages of zt / zc / nx never pass the bound by more than one call's pages (before 0.7's fix they grew by 128 bytes a zone for the whole session) */
static void test_priv_bound(void) {
  printf("[the private memory of the tables stays within tables_private_max: checkpoints for the bound]\n");
  const uint64_t B = 256u << 10;
  tdir_t d;
  tdir_new(&d, "pbnd");
  store_opts_t o;
  small_opts(&o);
  o.tables_private_max = B;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.journal_max_bytes = 64u << 20;                                       /* (no checkpoint by the journal's size) */
  atomic_store(&store_test_no_flusher, true);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_no_flusher, false); tdir_free(&d); return; }
  store_view_add(s, "default");
  store_stats_t st;
  uint64_t mtab = 0, mall = 0;
  const uint32_t N = 30000;
  for (uint32_t i = 0; i < N; i++) {
    CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
    if (i % 8) continue;
    store_stats(s, &st);
    if (pr_tab(&st) > mtab) mtab = pr_tab(&st);
    if (st.table_private_bytes > mall) mall = st.table_private_bytes;
  }
  store_stats(s, &st);
  printf("  %u zones (%u KiB of zt and zc): at most %" PRIu64 " KiB private in zt / zc / nx, %" PRIu64 " KiB in all; %" PRIu64 " checkpoints for the bound, %" PRIu64 " KiB given back\n", N,
         N * 128u >> 10, mtab >> 10, mall >> 10, st.table_private_checkpoints, st.table_released_bytes >> 10);
  CHECK_EQ(st.table_private_max, B);
  CHECK(st.table_private_checkpoints >= 5);
  CHECK(mtab <= B + (64u << 10));
  CHECK(mall <= B + (st.ix_slots + st.sx_slots) * 8 + (64u << 10));      /* (a generation made by a growth is private whole until the next checkpoint writes it) */
  CHECK_EQ(st.table_release_errors, 0);
  for (uint32_t i = 0; i < N; i++) CHECK(verify_i(s, 0, i, 1));
  check_consistent(s, "bound");
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_no_flusher, false);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (uint32_t i = 0; i < N; i++) CHECK(verify_i(s, 0, i, 1));
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}
/* A bulk fill: the manifest pass gets bulk checkpoints for the bound (it had none: 100M KNOWN records were 13.5 GB), which do not take ix / sx; the pass puts its entries into the index delta
 * (0.7), so no generation is private during it; the build after it makes them as files; the end gives back the rest */
static void test_priv_bulk(void) {
  printf("[a bulk fill: checkpoints for the bound during the pass (not ix / sx), ix / sx given back after it]\n");
  const uint64_t B = 256u << 10;
  tdir_t d;
  tdir_new(&d, "pblk");
  store_opts_t o;
  bulk_opts(&o);
  o.tables_private_max = B;
  atomic_store(&store_test_no_flusher, true);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_no_flusher, false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  const uint32_t N = 30000;
  CHECK_EQ(store_reserve(s, N), 0);                                     /* (as db_recon_begin() does: zt / zc; the index delta takes the pass) */
  store_stats_t st;
  uint64_t mtab = 0;
  for (uint32_t i = 0; i < N; i++) {
    int kr;
    RETRY_NOSPC(kr, known_i(s, 0, i, 1), (void)0);                       /* (-ENOSPC: the memtable of the index delta is full and its spill thread is behind: the next pass would list the zone again; wait for the spill) */
    CHECK_EQ(kr, 0);
    if (kr) break;
    if (i % 8) continue;
    store_stats(s, &st);
    const bool ok_tab = priv_settle(s, &st, pr_tab, B + (64u << 10));
    if (pr_tab(&st) > mtab) mtab = pr_tab(&st);
    if (!ok_tab) { CHECK(pr_tab(&st) <= B + (64u << 10)); break; }
  }
  store_stats(s, &st);
  const uint64_t ck_pass = st.bulk_checkpoints, ixb = st.table_private_index_bytes;
  printf("  pass of %u zones: %" PRIu64 " bulk checkpoints, at most %" PRIu64 " KiB private in zt / zc / nx, %" PRIu64 " KiB in ix / sx\n", N, ck_pass, mtab >> 10, ixb >> 10);
  CHECK(ck_pass >= 5);
  CHECK_EQ(st.table_private_checkpoints, ck_pass);
  CHECK(mtab <= B + (64u << 10));
  CHECK_EQ(ixb, 0);                                                     /* (0.7, the index delta: the pass inserts into no generation; before, the reserved one was private whole) */
  CHECK_EQ(st.index_delta_active, 1);
  /* the body fill: the next call finds the index generations over the bound; that checkpoint writes them and gives them back */
  store_bulk_phase(s, STORE_BULK_BODY);
  uint64_t mall = 0;
  for (uint32_t i = 0; i < N; i++) {
    CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
    if (i % 8) continue;
    store_stats(s, &st);
    if (i > 0) {
      const bool ok_all = priv_settle(s, &st, pr_all, B + (64u << 10));
      if (st.table_private_bytes > mall) mall = st.table_private_bytes;
      if (!ok_all) { CHECK(st.table_private_bytes <= B + (64u << 10)); break; }
    }
  }
  store_stats(s, &st);
  printf("  body fill: at most %" PRIu64 " KiB private in all after the first put, %" PRIu64 " KiB in ix / sx now, %" PRIu64 " bulk checkpoints\n", mall >> 10, st.table_private_index_bytes >> 10,
         st.bulk_checkpoints);
  CHECK(st.bulk_checkpoints > ck_pass);
  CHECK(st.table_private_index_bytes < (64u << 10));
  CHECK(mall <= B + (64u << 10));
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  store_stats(s, &st);
  CHECK(st.table_private_bytes < (64u << 10));
  CHECK_EQ(st.table_release_errors, 0);
  for (uint32_t i = 0; i < N; i++) CHECK(verify_i(s, 0, i, 2));
  check_consistent(s, "bulk with the bound");
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_no_flusher, false);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    for (uint32_t i = 0; i < N; i++) CHECK(verify_i(s, 0, i, 2));
    check_consistent(s, "bulk with the bound, reopened");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}
/* Lock-free readers while the pages they read are given back again and again: every read is right (zones 0..1999 are never changed; a writer and the checkpoints change and release the pages
 * around them) */
static _Atomic bool g_pc_stop;
static _Atomic uint64_t g_pc_bad, g_pc_reads;
static void *pc_reader(void *arg) {
  store_t *s = arg;
  for (uint32_t k = 0; !atomic_load(&g_pc_stop); k++) {
    const uint32_t i = (k * 7919u) % 2000;
    if (!verify_i(s, 0, i, 1)) atomic_fetch_add(&g_pc_bad, 1);
    atomic_fetch_add(&g_pc_reads, 1);
  }
  return NULL;
}
static void *pc_ckpt(void *arg) {
  store_t *s = arg;
  while (!atomic_load(&g_pc_stop)) { (void)store_checkpoint(s); usleep(2000); }
  return NULL;
}
static void test_priv_conc(void) {
  printf("[lock-free readers while the pages they read are given back to the page cache]\n");
  tdir_t d;
  tdir_new(&d, "pconc");
  store_opts_t o;
  small_opts(&o);
  o.tables_private_max = 64u << 10;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_view_add(s, "default");
  for (uint32_t i = 0; i < 2000; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  atomic_store(&g_pc_stop, false);
  atomic_store(&g_pc_bad, 0);
  atomic_store(&g_pc_reads, 0);
  pthread_t rd[2], ck;
  for (int t = 0; t < 2; t++) CHECK_EQ(pthread_create(&rd[t], NULL, pc_reader, s), 0);
  CHECK_EQ(pthread_create(&ck, NULL, pc_ckpt, s), 0);
  const uint32_t W = UNDER_TSAN ? 6000 : 30000;
  for (uint32_t k = 0; k < W; k++) CHECK_EQ(put_i(s, 0, 2000 + (k * 31u) % 4000, 2 + k / 4000, NULL), 0);
  atomic_store(&g_pc_stop, true);
  for (int t = 0; t < 2; t++) pthread_join(rd[t], NULL);
  pthread_join(ck, NULL);
  store_stats_t st;
  store_stats(s, &st);
  printf("  %" PRIu64 " reads, %" PRIu64 " wrong; %" PRIu64 " KiB given back, %" PRIu64 " checkpoints for the bound, longest step %" PRIu64 " us\n", atomic_load(&g_pc_reads),
         atomic_load(&g_pc_bad), st.table_released_bytes >> 10, st.table_private_checkpoints, st.table_release_max_us);
  CHECK_EQ(atomic_load(&g_pc_bad), 0);
  CHECK(atomic_load(&g_pc_reads) > 0);
  CHECK(st.table_released_bytes > 0);
  CHECK_EQ(st.table_release_errors, 0);
  check_consistent(s, "readers during releases");
  CHECK_EQ(store_checkpoint_clean(s), 0);
  CHECK(store_test_files_match(s));
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* 0.7: the index delta of a bulk pass and the file builder                     */
/* ------------------------------------------------------------------------------------------------------------------ */

/* a zone of a pass, made as the pass makes it: the producer gives the spill a short time between its writes when the frozen memtables wait (store_index_wait(), dns_db_recon.c) */
static int known_w(store_t *s, uint32_t i, uint64_t ver) {
  const int r = known_i(s, 0, i, ver);
  (void)store_index_wait(s);
  return r;
}
/* tiny structures so that every path runs at small sizes: memtables of 4 KiB (64 zones a spill), runs merged two at a time, a builder window of 64 slots (buckets, carries, the wrap) */
static void ix_knobs(bool on) {
  atomic_store(&store_test_dx_mem_bytes, on ? 4096u : 0u);
  atomic_store(&store_test_dx_fan, on ? 2u : 0u);
  atomic_store(&store_test_fb_window, on ? 64u : 0u);
}
/* the scratch files of the delta and the builder in a store directory */
static int ix_scratch(const tdir_t *d) {
  DIR *dp = opendir(d->path);
  if (!dp) return -1;
  int n = 0;
  struct dirent *de;
  while ((de = readdir(dp)) != NULL)
    if (!strncmp(de->d_name, "ixr.", 4) || !strncmp(de->d_name, "ixb.", 4) || !strncmp(de->d_name, "sxb.", 4)) n++;
  closedir(dp);
  return n;
}
static bool ix_scratch_gone(const tdir_t *d) {
  for (int w = 0; w < 10000; w++) {                   /* (the spill thread of a retired delta removes its runs: a bounded wait) */
    if (ix_scratch(d) == 0) return true;
    usleep(1000);
  }
  printf("  scratch files left: %d\n", ix_scratch(d));
  return false;
}
static uint64_t get_dx_done(const store_stats_t *st) { return !st->index_delta_active; }
static uint64_t get_dx_built(const store_stats_t *st) { return !st->index_delta_active && st->index_builds >= 1; }
static uint64_t get_dx_settled(const store_stats_t *st) { return st->index_delta_frozen == 0; }
static bool ix_wait(store_t *s, uint64_t (*get)(const store_stats_t *), const char *what) {
  if (wait_stat(s, get, 1, 60000)) return true;
  store_stats_t st;
  store_stats(s, &st);
  printf("  wait for %s failed: delta active %u frozen %u runs %llu spills %llu errors %llu, builds %llu\n", what, st.index_delta_active, st.index_delta_frozen,
         (unsigned long long)st.index_delta_runs, (unsigned long long)st.index_delta_spills, (unsigned long long)st.index_delta_spill_errors, (unsigned long long)st.index_builds);
  return false;
}
/* zone i (KNOWN or STORED) is reachable by its name, its source key and among the candidates of the query path */
static bool ix_reach(store_t *s, uint32_t i) {
  char nm[160];
  name_of(i, nm, sizeof(nm));
  store_read_lock();
  const uint32_t z = store_find(s, 0, nm, strlen(nm));
  const uint32_t zs = store_find_source(s, (uint16_t)(i % 4), (int64_t)i + 1, 0);
  uint32_t c[16];
  const unsigned nc = store_find_cand(s, 0, nm, strlen(nm), c, 16);
  bool in = false;
  for (unsigned k = 0; k < nc; k++) in |= c[k] == z;
  store_zone_t zi;                                      /* (a found zone reads back whole: a lookup during a pass, a build or after a rebuild has no error path) */
  const bool ok = z != STORE_NONE && zs == z && in && store_zid_is(s, z, 0, nm, strlen(nm)) && store_zone_get(s, z, &zi) == 0 && strcmp(zi.name, nm) == 0;
  store_read_unlock();
  return ok;
}
static uint32_t ix_unreached(store_t *s, uint32_t a, uint32_t b) {
  uint32_t bad = 0;
  for (uint32_t i = a; i < b; i++) bad += !ix_reach(s, i);
  return bad;
}
static int known_name(store_t *s, const char *nm, int64_t src) {
  store_meta_t m = meta_of(0, 1);
  m.source_id = src;
  m.source = 0;
  return store_set_known(s, 0, nm, strlen(nm), &m, NULL);
}

/* the fence search of a run: every edge (the first and the last fence, equal hashes, 0 and UINT64_MAX), and random arrays against a linear scan */
static void test_fence_search(void) {
  printf("[the fence search of a run: edges and random arrays against a linear scan]\n");
  const uint64_t f[] = { 0, 5, 5, 9, UINT64_MAX };
  CHECK_EQ(store_test_fence_lb(f, 5, 0), 0);
  CHECK_EQ(store_test_fence_lb(f, 5, 5), 1);
  CHECK_EQ(store_test_fence_lb(f, 5, 6), 3);
  CHECK_EQ(store_test_fence_lb(f, 5, 9), 3);
  CHECK_EQ(store_test_fence_lb(f, 5, 10), 4);
  CHECK_EQ(store_test_fence_lb(f, 5, UINT64_MAX), 4);
  const uint64_t one[] = { 1000 };
  CHECK_EQ(store_test_fence_lb(one, 1, 0), 0);
  CHECK_EQ(store_test_fence_lb(one, 1, 1000), 0);
  CHECK_EQ(store_test_fence_lb(one, 1, 1001), 1);
  const uint64_t low[] = { 0, 0, 0, 1 };              /* (the interpolated guess is far from the answer: the doubling steps) */
  CHECK_EQ(store_test_fence_lb(low, 4, UINT64_MAX), 4);
  CHECK_EQ(store_test_fence_lb(low, 4, 1), 3);
  const uint64_t high[] = { UINT64_MAX - 3, UINT64_MAX - 2, UINT64_MAX - 1, UINT64_MAX };
  CHECK_EQ(store_test_fence_lb(high, 4, 1), 0);
  CHECK_EQ(store_test_fence_lb(high, 4, UINT64_MAX - 1), 2);
  uint64_t a[300];
  unsigned bad = 0;
  for (unsigned it = 0; it < 2000; it++) {
    const unsigned n = 1 + (unsigned)(mix64(it) % 300);
    uint64_t x = mix64(it * 7 + 1) >> (mix64(it) % 60);
    for (unsigned k = 0; k < n; k++) { a[k] = x; x += mix64(it ^ k) % 3 == 0 ? 0 : mix64(k + it) >> (it % 50 + 2); if (x < a[k]) x = a[k]; }
    for (unsigned q = 0; q < 8; q++) {
      const uint64_t h = q < 2 ? a[mix64(q + it) % n] : q == 2 ? 0 : q == 3 ? UINT64_MAX : mix64(it * 31 + q);
      uint64_t want = 0;
      while (want < n && a[want] < h) want++;
      bad += store_test_fence_lb(a, n, h) != want;
    }
  }
  CHECK_EQ(bad, 0);
}

/* A pass with the delta: every zone it lists is found (by name, by source, among the candidates) while it runs, with spills, merges and the Bloom filter; a miss is not; deletes, a reused
 * zone id and a name that moves to another zone need nothing of the delta.  Then the one build of the file builder (buckets, carries, the wrap): the same answers, the counters of a
 * rebuild, no scratch file, the generations on disk as in memory; a reopen trusts them. */
static void test_dx_pass(void) {
  printf("[a pass with the index delta: lookups during it (memtables, runs, merges, Bloom), deletes and reused ids; then the file builder]\n");
  ix_knobs(true);
  tdir_t d;
  tdir_new(&d, "dxpass");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.index_delta_active, 1);
  CHECK_EQ(st.index_delta_bytes, 0);                  /* (no memtable before the first insert) */
  const uint64_t slots0 = st.ix_slots;
  CHECK_EQ(store_reserve(s, 3000), 0);                /* (no index reserve with a delta: zt / zc only) */
  store_stats(s, &st);
  CHECK_EQ(st.ix_slots, slots0);
  const uint32_t N = 3000;
  store_known_t kn[32];
  char names[32][160];
  store_meta_t metas[32];
  for (uint32_t i = 0; i < N; ) {                     /* (in groups, as the pass does: room for the pending hints of a group) */
    unsigned k = 0;
    for (; k < 32 && i < N; k++, i++) {
      name_of(i, names[k], sizeof(names[k]));
      metas[k] = meta_of(i, 1);
      kn[k].name = names[k];
      kn[k].len = strlen(names[k]);
      kn[k].meta = &metas[k];
    }
    int res[32];
    CHECK_EQ(store_set_known_n(s, 0, kn, k, res, NULL), 0);
    (void)store_index_wait(s);
    for (unsigned q = 0; q < k; q++) CHECK_EQ(res[q], 0);
  }
  CHECK(ix_wait(s, get_dx_settled, "the spills"));
  store_stats(s, &st);
  printf("  %llu spills, %llu merges, %llu runs with %llu entries, Bloom %llu bytes, delta %llu bytes (peak %llu)\n", (unsigned long long)st.index_delta_spills, (unsigned long long)st.index_delta_merges,
         (unsigned long long)st.index_delta_runs, (unsigned long long)st.index_delta_run_entries, (unsigned long long)st.index_delta_bloom_bytes, (unsigned long long)st.index_delta_bytes,
         (unsigned long long)st.index_delta_peak_bytes);
  CHECK(st.index_delta_spills >= 20);
  CHECK(st.index_delta_merges >= 5);
  CHECK(st.index_delta_runs >= 1 && st.index_delta_runs <= 12);
  CHECK(st.index_delta_bloom_bytes >= 4096);
  CHECK_EQ(st.ix_slots, slots0);                      /* (no growth during the pass) */
  CHECK_EQ(st.index_waits, 0);
  CHECK_EQ(st.index_delta_full, 0);
  CHECK(ix_scratch(&d) >= 1);
  CHECK_EQ(ix_unreached(s, 0, N), 0);
  CHECK_EQ(find_i(s, 0, N + 5), STORE_NONE);          /* (misses: the Bloom filter rules the runs out, or they are verified away) */
  uint32_t miss = 0;
  for (uint32_t i = N; i < N + 500; i++) miss += find_i(s, 0, i) != STORE_NONE || store_find_source(s, (uint16_t)(i % 4), (int64_t)i + 1, 0) != STORE_NONE;
  CHECK_EQ(miss, 0);
  check_consistent(s, "delta pass");
  /* deletes, the same name again (a new zone id, or the old one after its grace period), a source id that moves to a new name, a reused id under another name */
  for (uint32_t i = 0; i < 100; i++) {
    char nm[160];
    name_of(i, nm, sizeof(nm));
    CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
  }
  for (uint32_t i = 0; i < 100; i++) CHECK_EQ(find_i(s, 0, i), STORE_NONE);
  for (uint32_t i = 0; i < 100; i++) CHECK_EQ(store_find_source(s, (uint16_t)(i % 4), (int64_t)i + 1, 0), STORE_NONE);
  for (uint32_t i = 0; i < 50; i++) CHECK_EQ(known_w(s, i, 2), 0);
  CHECK_EQ(ix_unreached(s, 0, 50), 0);
  CHECK_EQ(known_name(s, "moved-160.example.test", 165), -EEXIST);        /* (the source key of zone 164, alive, in the delta: taken) */
  CHECK_EQ(known_name(s, "fresh-70.example.test", 9000001), 0);
  store_read_lock();
  const uint32_t zf = store_find(s, 0, "fresh-70.example.test", 21);
  store_read_unlock();
  CHECK(zf != STORE_NONE);
  CHECK_EQ(store_find_source(s, 0, 9000001, 0), zf);
  for (uint32_t i = 50; i < 100; i++) CHECK_EQ(find_i(s, 0, i), STORE_NONE);   /* (their hints lead to ids that are free or another zone's now) */
  check_consistent(s, "delta pass, deletes and reuse");
  /* the end of the pass: one build replaces the delta */
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_built, "the build"));        /* (the delta goes inside the mutex at the publish; the build is counted after it, once the old generations are dropped: CI 14.4 2026-11-26 read 0 builds between) */
  store_stats(s, &st);
  printf("  build: %llu builds, %llu buckets, %llu carries, %llu bytes written, peak %llu bytes, %llu us; ix %llu slots, %llu live\n", (unsigned long long)st.index_builds,
         (unsigned long long)st.index_build_buckets, (unsigned long long)st.index_build_carries, (unsigned long long)st.index_build_written_bytes, (unsigned long long)st.index_build_peak_bytes,
         (unsigned long long)st.index_build_max_us, (unsigned long long)st.ix_slots, (unsigned long long)st.ix_live);
  CHECK(st.index_builds >= 1);
  CHECK(st.index_build_buckets >= 2);
  CHECK(st.index_build_carries >= 1);
  CHECK(st.ix_slots >= 4 * (N - 50));
  CHECK_EQ(st.ix_live, N - 50 + 1);
  CHECK_EQ(st.ix_used, st.ix_live);
  CHECK(st.table_private_index_bytes < st.ix_slots * 8);                  /* (the new generations are the files' pages: never a generation in private memory) */
  CHECK_EQ(ix_unreached(s, 100, N), 0);
  CHECK_EQ(ix_unreached(s, 0, 50), 0);
  for (uint32_t i = 50; i < 100; i++) CHECK_EQ(find_i(s, 0, i), STORE_NONE);
  CHECK(ix_scratch_gone(&d));
  check_consistent(s, "after the build");
  /* the checkpoint writes the pages the catch-up changed and syncs the generation files */
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK(store_test_files_match(s));
  store_bulk_phase(s, STORE_BULK_PASS);               /* (a second pass: a new delta on the new generations, and its build) */
  store_stats(s, &st);
  CHECK_EQ(st.index_delta_active, 1);
  for (uint32_t i = N; i < N + 200; i++) CHECK_EQ(known_w(s, i, 1), 0);
  CHECK_EQ(ix_unreached(s, N, N + 200), 0);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);  /* (with a delta: its build first, then the checkpoint that ends the fill) */
  store_stats(s, &st);
  CHECK_EQ(st.index_delta_active, 0);
  CHECK_EQ(store_bulk(s), 0);
  CHECK_EQ(st.bulk_end_pending, 0);
  CHECK_EQ(ix_unreached(s, 100, N + 200), 0);
  CHECK(ix_scratch_gone(&d));
  CHECK(store_test_files_match(s));
  check_consistent(s, "fill over");
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean && !st.recovery.rebuilt);                  /* (the built generations are trusted) */
    CHECK_EQ(ix_unreached(s, 100, N + 200), 0);
    check_consistent(s, "reopened");
    CHECK_EQ(store_close(s), 0);
  }
  ix_knobs(false);
  tdir_free(&d);
}

/* (round 3, store#1) the Bloom filter of the delta at its bound: past its count of keys a spill adds the run's keys to the filter in force.  Before, every spill past the count made a new filter of the
 * same capped size and put every key of every run into it again (about 300 rebuilds of a 64 MiB filter over a 200M-hint fill at memory-limit 2G). */
static void test_dx_bloom_cap(void) {
  printf("[the delta's Bloom filter at its bound: made once, not again at every spill]\n");
  ix_knobs(true);
  atomic_store(&store_test_dx_bloom_cap, 4096u);      /* (3276 keys: the 6000 hints of the pass are far past it) */
  tdir_t d;
  tdir_new(&d, "dxbloom");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_dx_bloom_cap, 0u); ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  const uint64_t b0 = atomic_load(&store_test_dbloom_builds);
  const uint32_t N = 3000;
  for (uint32_t i = 0; i < N; i++) CHECK_EQ(known_w(s, i, 1), 0);
  CHECK(ix_wait(s, get_dx_settled, "the spills"));
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t builds = atomic_load(&store_test_dbloom_builds) - b0;
  printf("  %llu spills, %llu merges, Bloom %llu bytes, %llu filters made\n", (unsigned long long)st.index_delta_spills, (unsigned long long)st.index_delta_merges,
         (unsigned long long)st.index_delta_bloom_bytes, (unsigned long long)builds);
  CHECK(st.index_delta_spills >= 20);
  CHECK_EQ(st.index_delta_bloom_bytes, 4096);
  CHECK_MSG(builds <= 2, "%llu filters made for %llu spills", (unsigned long long)builds, (unsigned long long)st.index_delta_spills);
  CHECK_EQ(ix_unreached(s, 0, N), 0);                 /* (every zone is found: the bits of every run are in the one filter) */
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(store_close(s), 0);
  atomic_store(&store_test_dx_bloom_cap, 0u);
  ix_knobs(false);
  tdir_free(&d);
}

/* store_bulk_end() during a pass with a delta: put off to the build (the fill ends with it); an end only if the passes had ended is dropped by a pass that begins meanwhile; a clean stop
 * during a pass writes no ix / sx (SBF_BULK_CK): the open rebuilds them with the file builder and the fill goes on (Q4) */
static _Atomic int g_ix_hold;
static void ix_hold_hook(int step) {
  if (step != 1) return;
  while (atomic_load(&g_ix_hold) == 1) usleep(1000);
}
/* A delta that a build replaces while its spill thread is in a merge: the merge goes on reading its inputs' mappings, and the delta of the next pass makes runs of its
 * own meanwhile.  Before the names were reserved for the whole store (store_t.dx_slots), the new delta took ixr.0 again (each delta had its own map of names) and opened
 * it with O_TRUNC under the old merge: SIGBUS in dent_cmp (CI FreeBSD 14.4 2026-11-26, test_dx_conc).  Now the name of a run that any delta holds is never begun again:
 * store.index.delta.name_clashes stays 0, and every zone is found after both passes. */
static _Atomic int g_merge_hold, g_merge_held;
static void dx_merge_hold_hook(store_t *s, int step) {
  (void)s;
  if (step != STORE_DXS_MERGE_BEGUN || !atomic_exchange(&g_merge_hold, 0)) return;   /* (the first merge only) */
  atomic_store(&g_merge_held, 1);
  for (int w = 0; w < 60000 && atomic_load(&g_merge_held) == 1; w++) usleep(1000);
}
static uint32_t dx_known_range(store_t *s, uint32_t a, uint32_t b) {
  uint32_t refused = 0;
  store_known_t kn[32];
  char names[32][160];
  store_meta_t metas[32];
  for (uint32_t i = a; i < b; ) {
    unsigned k = 0;
    for (; k < 32 && i < b; k++, i++) {
      name_of(i, names[k], sizeof(names[k]));
      metas[k] = meta_of(i, 1);
      kn[k].name = names[k];
      kn[k].len = strlen(names[k]);
      kn[k].meta = &metas[k];
    }
    int res[32];
    CHECK_EQ(store_set_known_n(s, 0, kn, k, res, NULL), 0);
    (void)store_index_wait(s);
    for (unsigned q = 0; q < k; q++) refused += res[q] != 0;
  }
  return refused;
}
static void test_dx_name_reuse(void) {
  printf("[a delta replaced while its spill thread merges: the next pass's delta never begins a run under a name the old merge still reads]\n");
  ix_knobs(true);
  tdir_t d;
  tdir_new(&d, "dxname");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  atomic_store(&g_merge_held, 0);
  atomic_store(&g_merge_hold, 1);
  atomic_store(&store_test_dx_hook, dx_merge_hold_hook);
  uint32_t n1 = 0, refused = 0;
  while (n1 < 3000 && atomic_load(&g_merge_held) == 0) { refused += dx_known_range(s, n1, n1 + 100); n1 += 100; }
  for (int w = 0; w < 10000 && atomic_load(&g_merge_held) == 0; w++) usleep(1000);
  CHECK_EQ(atomic_load(&g_merge_held), 1);                                         /* (the old delta's merge waits with its inputs taken) */
  store_bulk_phase(s, STORE_BULK_PASSED);                                           /* (the build replaces the delta: dead, its thread still in the merge) */
  CHECK(ix_wait(s, get_dx_done, "the build of the first pass"));
  store_bulk_phase(s, STORE_BULK_PASS);                                             /* (the next pass: a new delta with a spill thread of its own) */
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t sp0 = st.index_delta_spills;
  uint32_t n2 = n1;
  for (int round = 0; round < 30; round++) {
    refused += dx_known_range(s, n2, n2 + 100);
    n2 += 100;
    store_stats(s, &st);
    if (st.index_delta_spills > sp0) break;
  }
  CHECK(st.index_delta_spills > sp0);                                               /* (the new delta wrote a run while the old merge still read) */
  atomic_store(&g_merge_held, 2);                                                   /* (the old merge reads on, then the old delta is cleaned up) */
  CHECK(ix_wait(s, get_dx_settled, "the spills of the second pass"));
  atomic_store(&store_test_dx_hook, NULL);
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_built, "the build of the second pass"));
  store_stats(s, &st);
  printf("  first pass %u zones, second %u; %llu spills, %llu merges, %llu name clashes\n", n1, n2 - n1, (unsigned long long)st.index_delta_spills,
         (unsigned long long)st.index_delta_merges, (unsigned long long)st.index_delta_name_clashes);
  CHECK_EQ(st.index_delta_name_clashes, 0);
  CHECK_EQ(refused, 0);                                                             /* (each memtable holds about 200 hints: the 100 zones after the hold fit) */
  CHECK_EQ(ix_unreached(s, 0, n2), 0);
  check_consistent(s, "a delta replaced during its merge");
  CHECK_EQ(store_close(s), 0);
  ix_knobs(false);
  tdir_free(&d);
}

static void test_dx_end_and_stop(void) {
  printf("[the end of a fill and a clean stop during a pass with a delta]\n");
  ix_knobs(true);
  tdir_t d;
  tdir_new(&d, "dxend");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  for (uint32_t i = 0; i < 800; i++) CHECK_EQ(known_w(s, i, 1), 0);
  /* 1. a clean stop in the pass */
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.recovery.was_clean && st.recovery.rebuilt && st.recovery.bulk_resumed && !st.recovery.bulk_recovered);
  CHECK_EQ(st.recovery.rebuilt_zones, 800);
  CHECK(st.index_build_written_bytes > 0);            /* (the rebuild of the open: the file builder) */
  CHECK_EQ(store_bulk(s), 1);
  CHECK_EQ(ix_unreached(s, 0, 800), 0);
  check_consistent(s, "clean stop in a pass");
  /* 2. an end only if the passes had ended, and a pass that begins before the build is done: the fill goes on, with a new delta */
  store_bulk_phase(s, STORE_BULK_PASS);
  for (uint32_t i = 800; i < 1000; i++) CHECK_EQ(known_w(s, i, 1), 0);
  atomic_store(&g_ix_hold, 1);
  atomic_store(&store_test_regrow_hook, ix_hold_hook);
  store_bulk_phase(s, STORE_BULK_PASSED);              /* (the build begins and waits after its scan) */
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_IF_PASSED), 0);
  CHECK_EQ(store_bulk(s), 2);                          /* (put off: the build ends it) */
  for (uint32_t i = 2000; i < 2050; i++) CHECK_EQ(known_w(s, i, 1), 0);   /* (after the build's scan: its catch-up puts them in) */
  {
    char nm[160];
    name_of(5, nm, sizeof(nm));
    CHECK_EQ(store_delete_name(s, 0, nm, strlen(nm)), 0);
  }
  store_bulk_phase(s, STORE_BULK_PASS);
  atomic_store(&g_ix_hold, 0);
  for (int w = 0; w < 60000; w++) {                   /* (the build ends; a new delta takes the pass) */
    store_stats(s, &st);
    if (st.index_deltas >= 2) break;
    usleep(1000);
  }
  atomic_store(&store_test_regrow_hook, NULL);
  store_stats(s, &st);
  CHECK(st.index_deltas >= 2);                         /* (the pass after the clean stop, and the one that began during the build) */
  CHECK_EQ(st.index_delta_active, 1);
  CHECK_EQ(store_bulk(s), 1);                          /* (not ended: a pass began) */
  for (uint32_t i = 1000; i < 1100; i++) CHECK_EQ(known_w(s, i, 1), 0);
  CHECK_EQ(ix_unreached(s, 0, 5) + ix_unreached(s, 6, 1100) + ix_unreached(s, 2000, 2050), 0);
  CHECK_EQ(find_i(s, 0, 5), STORE_NONE);
  /* 3. an end without the wait: the build makes it, then the checkpoint thread */
  CHECK_EQ(store_bulk_end(s, 0), 0);
  for (int w = 0; w < 60000 && (store_bulk(s) != 0 || store_bulk_pending(s)); w++) usleep(1000);
  CHECK_EQ(store_bulk(s), 0);
  CHECK(!store_bulk_pending(s));
  store_stats(s, &st);
  CHECK_EQ(st.index_delta_active, 0);
  CHECK_EQ(ix_unreached(s, 0, 5) + ix_unreached(s, 6, 1100) + ix_unreached(s, 2000, 2050), 0);
  CHECK_EQ(find_i(s, 0, 5), STORE_NONE);
  check_consistent(s, "ended by the build");
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(!st.recovery.rebuilt);
    CHECK_EQ(ix_unreached(s, 0, 5) + ix_unreached(s, 6, 1100) + ix_unreached(s, 2000, 2050), 0);
    CHECK_EQ(find_i(s, 0, 5), STORE_NONE);
    CHECK_EQ(store_close(s), 0);
  }
  ix_knobs(false);
  tdir_free(&d);
}

/* kill -9 at every step of a spill, a merge and the build, after the build before a checkpoint names the new generations, and in the checkpoint that syncs them: every open works, the store
 * is consistent, the zones of the last bulk checkpoint are there, no scratch file is left */
static _Atomic int g_ix_kill_step;
static void ix_kill_hook(store_t *s, int step) {
  (void)s;
  if (step == atomic_load(&g_ix_kill_step)) kill(getpid(), SIGKILL);
}
static void ix_kill_ck_hook(int step) {
  if (step == 3) kill(getpid(), SIGKILL);              /* (the checkpoint wrote and synced its tables, the generation files too, not its superblock) */
}
enum { IXK_AFTER_PUBLISH = 100, IXK_IN_CHECKPOINT };
static void ix_kill_child(const tdir_t *d, const store_opts_t *o, int step) {
  store_t *s = NULL;
  if (store_open(d->fd, o, &s) != 0) _exit(10);
  if (store_view_add(s, "default") != 0 || store_bulk_begin(s) != 0) _exit(11);
  store_bulk_phase(s, STORE_BULK_PASS);
  for (uint32_t i = 0; i < 600; i++) if (known_w(s, i, 1) != 0) _exit(12);
  store_bulk_phase(s, STORE_BULK_BODY);
  for (int w = 0; w < 60000; w++) {
    store_stats_t st;
    store_stats(s, &st);
    if (!st.index_delta_active && !st.index_build_active) break;   /* (the first build has ended: its FBS_PUBLISHED comes after dv is cleared, and must not reach the hook set below) */
    usleep(1000);
  }
  for (uint32_t i = 0; i < 100; i++) if (put_i(s, 0, i, 2, NULL) != 0) _exit(13);
  if (store_checkpoint(s) != 0) _exit(14);             /* (a bulk checkpoint: the open goes back to here) */
  atomic_store(&g_ix_kill_step, step);
  atomic_store(&store_test_dx_hook, ix_kill_hook);
  store_bulk_phase(s, STORE_BULK_PASS);
  for (uint32_t i = 600; i < 1800; i++) if (known_w(s, i, 1) != 0) _exit(15);
  for (int w = 0; w < 5000; w++) {                     /* (the spills and merges of this pass) */
    store_stats_t st;
    store_stats(s, &st);
    if (st.index_delta_frozen == 0) break;
    usleep(1000);
  }
  store_bulk_phase(s, STORE_BULK_PASSED);
  for (int w = 0; w < 60000; w++) {
    store_stats_t st;
    store_stats(s, &st);
    if (!st.index_delta_active && !st.index_build_active) break;   /* (as ix_build_idle(): the delta is cleared inside the publish, before FBS_PUBLISHED; rg_live drops after it.  Waiting for dv alone let the child reach _exit(20) first on a slow VM, CI flakes row 89) */
    usleep(1000);
  }
  if (step == IXK_AFTER_PUBLISH) kill(getpid(), SIGKILL);
  if (step == IXK_IN_CHECKPOINT) {
    atomic_store(&store_test_ckpt_hook, ix_kill_ck_hook);
    (void)store_checkpoint(s);
  }
  _exit(20);                                           /* (the step was not reached) */
}
static void test_dx_kill(void) {
  printf("[kill -9 at every step of a spill, a merge and the build of the delta, and after it]\n");
  static const int steps[] = { STORE_DXS_SPILL_SORTED, STORE_DXS_SPILL_WRITTEN, STORE_DXS_SPILL_PUBLISHED, STORE_DXS_MERGE_WRITTEN, STORE_DXS_MERGE_PUBLISHED, STORE_FBS_SCANNED,
                               STORE_FBS_PLACED, STORE_FBS_MAPPED, STORE_FBS_CAUGHT_UP, STORE_FBS_PUBLISHED, IXK_AFTER_PUBLISH, IXK_IN_CHECKPOINT };
  ix_knobs(true);
  for (unsigned k = 0; k < sizeof(steps) / sizeof(steps[0]); k++) {
    tdir_t d;
    tdir_new(&d, "dxkill");
    store_opts_t o;
    bulk_opts(&o);
    o.no_readahead = true;
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) ix_kill_child(&d, &o, steps[k]);
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    const bool killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    if (!killed) printf("  step %d: the child ended with status %d (exit %d)\n", steps[k], status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    CHECK(killed);
    store_t *s = NULL;
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.recovery.rebuilt && st.recovery.bulk_resumed);
    CHECK_EQ(ix_scratch(&d), 0);
    check_consistent(s, "kill in the delta or the build");
    uint32_t bad = 0, kept = 0;
    for (uint32_t i = 0; i < 600; i++) bad += !ix_reach(s, i);                  /* (the bulk checkpoint's zones) */
    for (uint32_t i = 0; i < 100; i++) bad += !verify_i(s, 0, i, 2);
    for (uint32_t i = 600; i < 1800; i++) if (find_i(s, 0, i) != STORE_NONE) { kept++; bad += !ix_reach(s, i); }
    CHECK_EQ(bad, 0);
    printf("  step %d: rebuilt %llu zones, %u of the second pass kept, %llu us\n", steps[k], (unsigned long long)st.recovery.rebuilt_zones, kept, (unsigned long long)st.recovery.open_us);
    store_bulk_phase(s, STORE_BULK_PASS);                                        /* (the fill goes on) */
    for (uint32_t i = 600; i < 1800; i++) CHECK_EQ(known_w(s, i, 1), 0);
    CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
    CHECK_EQ(ix_unreached(s, 0, 1800), 0);
    check_consistent(s, "the fill ended after the kill");
    CHECK_EQ(store_close(s), 0);
    CHECK_EQ(ix_scratch(&d), 0);
    tdir_free(&d);
  }
  atomic_store(&store_test_dx_hook, NULL);
  atomic_store(&store_test_ckpt_hook, NULL);
  ix_knobs(false);
}

/* Growth through the builder (a logged store, Q2): the build outside the mutex makes its generations as files, so the private index memory does not grow by a generation; a big index that
 * fills to 3/4 before the build ends is grown inside the mutex by the builder too (Q3); the rebuild drops duplicates as it places them */
static store_t *g_ix_s;
static _Atomic uint64_t g_ix_priv0, g_ix_priv1;
static _Atomic int g_ix_seen;
static void ix_priv_hook(int step) {
  if (step != 1 || !g_ix_s) return;
  store_stats_t st;
  store_stats(g_ix_s, &st);
  if (!atomic_load(&g_ix_seen)) {                     /* (the new generations are mapped, the catch-up not made: their pages are the page cache's) */
    atomic_store(&g_ix_priv1, st.table_private_index_bytes);
    atomic_store(&g_ix_seen, 1);
  }
  while (atomic_load(&g_ix_hold) == 1) usleep(1000);
}
/* no build of ix / sx runs (a build that the writers began may end after the call that began it: a checkpoint before its end does not hold the generation it puts in) */
static bool ix_build_idle(store_t *s) {
  store_stats_t st;
  for (int w = 0; w < 60000; w++) {
    store_stats(s, &st);
    if (!st.index_build_active) return true;
    usleep(1000);
  }
  printf("  a build of the index still runs after 60 s (builds %llu, in the mutex %llu)\n", (unsigned long long)st.index_builds, (unsigned long long)st.index_builds_in_lock);
  return false;
}
static void test_fb_growth(void) {
  printf("[growth through the file builder: no generation in private memory, the growth inside the mutex at 3/4 for a big index, the duplicates of a rebuild]\n");
  atomic_store(&store_test_fb_window, 256u);
  atomic_store(&store_test_rg_small, 4096u);         /* (every index is "big": the growth inside the mutex is the builder's too, at 3/4) */
  tdir_t d;
  tdir_new(&d, "fbgrow");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_checkpoint(s), 0);
  store_stats_t st;
  store_stats(s, &st);
  atomic_store(&g_ix_priv0, st.table_private_index_bytes);
  g_ix_s = s;
  atomic_store(&g_ix_seen, 0);
  atomic_store(&g_ix_hold, 0);
  atomic_store(&store_test_regrow_hook, ix_priv_hook);
  /* The puts stop once the build has begun, and the test waits for its hook: before, they went on until the hook fired, so on a loaded runner
   * (the build thread late to reach step 1) the index passed 3/4 and the builder grew it inside the mutex first; the bigger generations were
   * then private at the hook (CI flake row 82: 57344 bytes at 1154 zones; 16384 at 545 zones when the build runs at once, a FreeBSD VM) */
  uint32_t n = 0;
  for (; n < 20000 && !atomic_load(&g_ix_seen); n++) {
    CHECK_EQ(known_i(s, 0, n, 1), 0);
    store_stats(s, &st);
    if (st.index_build_active) { n++; break; }
  }
  for (int w = 0; w < 20000 && !atomic_load(&g_ix_seen); w++) usleep(1000);
  for (int w = 0; w < 60000; w++) {
    store_stats(s, &st);
    if (st.index_builds >= 1) break;
    usleep(1000);
  }
  store_stats(s, &st);
  CHECK(atomic_load(&g_ix_seen) == 1);
  CHECK(st.index_builds >= 1);
  CHECK(atomic_load(&g_ix_priv1) <= atomic_load(&g_ix_priv0) + 2 * 1024 * 8);   /* (C: at most the pages of the old generations that the writers changed; before, the new ones were anonymous whole) */
  printf("  growth at %u zones: private index bytes %llu before the build, %llu with the new generations mapped\n", n, (unsigned long long)atomic_load(&g_ix_priv0),
         (unsigned long long)atomic_load(&g_ix_priv1));
  for (uint32_t i = n; i < n + 2000; i++) CHECK_EQ(known_i(s, 0, i, 1), 0);
  n += 2000;
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  CHECK(ix_build_idle(s));                            /* (CI 2026-11-25: the build of the last growth put its generation in after the checkpoint: the files did not match) */
  check_consistent(s, "growth by the builder");
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK(store_test_files_match(s));
  /* a big index that fills to 3/4 while the build outside the mutex waits: grown inside it by the builder */
  atomic_store(&g_ix_seen, 1);
  atomic_store(&g_ix_hold, 1);
  const uint64_t inlock0 = st.index_builds_in_lock;
  for (uint32_t k = 0; k < 200000; k++) {
    CHECK_EQ(known_i(s, 0, n++, 1), 0);
    if ((k & 255) == 0) {
      store_stats(s, &st);
      if (st.index_builds_in_lock > inlock0) break;
    }
  }
  store_stats(s, &st);
  CHECK(st.index_builds_in_lock > inlock0);
  atomic_store(&g_ix_hold, 0);
  CHECK(ix_build_idle(s));                            /* (the build that waited ends: dropped, its files gone) */
  atomic_store(&store_test_regrow_hook, NULL);
  atomic_store(&store_test_rg_small, 0);
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  check_consistent(s, "grown inside the mutex");
  /* the rebuild's duplicates: a second cell with the name of zone 5, and one with the source key of zone 9 */
  uint32_t z5 = find_i(s, 0, 5), z9 = find_i(s, 0, 9), z20 = find_i(s, 0, 20), z30 = find_i(s, 0, 30);
  CHECK_EQ(store_test_forge_dup(s, z5, z20, false), 0);
  CHECK_EQ(store_test_forge_dup(s, z9, z30, true), 0);
  CHECK_EQ(store_repair(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.recovery.dropped_zones, 2);
  CHECK_EQ(find_i(s, 0, 5), z5);
  CHECK_EQ(store_find_source(s, 9 % 4, 10, 0), z9);
  CHECK_EQ(find_i(s, 0, 20), STORE_NONE);
  CHECK_EQ(find_i(s, 0, 30), STORE_NONE);
  check_consistent(s, "rebuild with duplicates");
  CHECK_EQ(store_close(s), 0);
  g_ix_s = NULL;
  CHECK_EQ(ix_scratch(&d), 0);
  atomic_store(&store_test_fb_window, 0u);
  tdir_free(&d);
}

/* errors: a run that cannot be written (the memtable stays and answers; tried again), a bucket or a generation that cannot be written (the build fails; the tick begins it again) */
static int g_ix_fault_what;
static int ix_fault(int what) { return what == g_ix_fault_what ? -ENOSPC : 0; }
static void test_dx_faults(void) {
  printf("[a failed write of a run, a bucket, a generation: no wrong answer, counted, tried again]\n");
  ix_knobs(true);
  tdir_t d;
  tdir_new(&d, "dxfault");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  g_ix_fault_what = 1;
  atomic_store(&store_test_ix_fault, ix_fault);
  uint32_t n = 0, refused = 0;
  for (; n < 4000; n++) refused += known_i(s, 0, n, 1) == -ENOSPC;          /* (no wait: the spill cannot write, the memtables fill and the writes past them are refused) */
  store_stats_t st;
  for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.index_delta_spill_errors >= 1) break; usleep(1000); }
  store_stats(s, &st);
  printf("  %llu failed spills, %u zones refused (the memtable full with %u frozen)\n", (unsigned long long)st.index_delta_spill_errors, refused, st.index_delta_frozen);
  CHECK(st.index_delta_spill_errors >= 1);
  CHECK_EQ(st.index_delta_full, refused);
  CHECK(refused > 0);
  for (uint32_t i = 0; i < n; i++) {                 /* (a refused zone is not there; every other one is) */
    const bool there = find_i(s, 0, i) != STORE_NONE;
    if (there) CHECK(ix_reach(s, i));
  }
  check_consistent(s, "failed spills");
  atomic_store(&store_test_ix_fault, NULL);
  CHECK(ix_wait(s, get_dx_settled, "the spills after the fault"));
  for (uint32_t i = 0; i < n; i++) if (find_i(s, 0, i) == STORE_NONE) CHECK_EQ(known_w(s, i, 1), 0);
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  /* the build: a bucket, then a generation that cannot be written */
  for (int what = 2; what <= 3; what++) {
    g_ix_fault_what = what;
    atomic_store(&store_test_ix_fault, ix_fault);
    const uint64_t e0 = st.write_errors;
    store_bulk_phase(s, STORE_BULK_BODY);
    for (int w = 0; w < 5000; w++) { store_stats(s, &st); if (st.write_errors > e0) break; usleep(1000); }
    store_stats(s, &st);
    CHECK(st.write_errors > e0);
    CHECK_EQ(st.index_delta_active, 1);                /* (the delta stays and answers) */
    CHECK_EQ(ix_unreached(s, 0, n), 0);
    atomic_store(&store_test_ix_fault, NULL);
    for (int w = 0; w < 60000; w++) {                 /* (the tick begins it again a second later) */
      (void)store_tick(s);
      store_stats(s, &st);
      if (!st.index_delta_active) break;
      usleep(1000);
    }
    CHECK_EQ(st.index_delta_active, 0);
    CHECK_EQ(ix_unreached(s, 0, n), 0);
    check_consistent(s, "the build after a failed write");
    store_bulk_phase(s, STORE_BULK_PASS);
    for (uint32_t i = n; i < n + 100; i++) CHECK_EQ(known_w(s, i, 1), 0);
    n += 100;
  }
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  ix_knobs(false);
  tdir_free(&d);
}

/* 0.7 review (store#3): the buffer of a new run cannot be allocated: the spill fails and is tried again, and the file of the run that is there (slot 0) stays (rw_end() unlinked the file of slot 0:
 * the run's slot was set after the allocations) */
static int rw_nomem_fault(int what) { return what == 4 ? -ENOMEM : 0; }
static void test_dx_run_nomem(void) {
  printf("[the buffer of a run cannot be allocated: the spill fails, the file of the other run stays]\n");
  atomic_store(&store_test_dx_mem_bytes, 4096u);                  /* (small memtables; the default fan: no merge of two runs) */
  tdir_t d;
  tdir_new(&d, "dxnomem");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_dx_mem_bytes, 0u); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  store_stats_t st;
  uint32_t n = 0;
  for (store_stats(s, &st); st.index_delta_runs == 0 && n < 4000; store_stats(s, &st)) {
    CHECK_EQ(known_w(s, n, 1), 0);
    n++;
    if (n % 16 == 0) (void)ix_wait(s, get_dx_settled, "a spill");
  }
  CHECK(ix_wait(s, get_dx_settled, "the first run"));
  store_stats(s, &st);
  struct stat sb;
  CHECK(st.index_delta_runs == 1 && fstatat(d.fd, "ixr.0", &sb, 0) == 0);
  atomic_store(&store_test_ix_fault, rw_nomem_fault);
  const uint64_t e0 = st.index_delta_spill_errors;
  for (uint32_t i = 0; i < 4000 && st.index_delta_spill_errors == e0; i++, store_stats(s, &st)) (void)known_i(s, 0, n + i, 1);
  for (int w = 0; w < 5000 && st.index_delta_spill_errors == e0; w++) { usleep(1000); store_stats(s, &st); }
  CHECK(st.index_delta_spill_errors > e0);
  CHECK(fstatat(d.fd, "ixr.0", &sb, 0) == 0);                     /* (the run that is there keeps its file) */
  atomic_store(&store_test_ix_fault, NULL);
  CHECK(ix_wait(s, get_dx_settled, "the spills after the fault"));
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  check_consistent(s, "a run that could not be allocated");
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  atomic_store(&store_test_dx_mem_bytes, 0u);
  tdir_free(&d);
}

/* A small VPS (UFS, 512 MB to 1 GB, under ~100 domains): a first fill of 100 zones makes no run, no bucket, one window; its delta is one small memtable and no Bloom filter */
/* 0.7 "THE RESIDENT TABLES": above the budget the ticker deactivates the clean file pages the store maps (zt, zc, nx, ix, sx, the runs of a delta), never a private page; below it nothing */
static uint64_t get_tb_sweeps(const store_stats_t *st) { return st->table_cold_sweeps; }
static void test_table_residency(void) {
  printf("[the resident tables: the budget by the RAM or the option, the sweep above it skips private pages and covers the runs of a delta, the data stays]\n");
  tdir_t d;
  tdir_new(&d, "tbres");
  store_opts_t o;
  small_opts(&o);
  o.tables_private_max = UINT64_MAX;
  o.checkpoint_interval_ms = UINT32_MAX;
  o.physmem = 16ull << 30;
  o.mem_limit = 2ull << 30;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  for (uint32_t i = 0; i < 3000; i++) CHECK_EQ(put_i(s, 0, i, 1, NULL), 0);
  CHECK_EQ(store_tick(s), 0);
  store_stats_t st;
  store_stats(s, &st);
  CHECK_EQ(st.table_budget_bytes, (16ull << 30) - (2ull << 30) - (4ull << 30));    /* (the RAM less the memory-limit and a quarter of the RAM) */
  CHECK(st.table_mapped_bytes >= 3000u * 128u);
  CHECK_EQ(st.table_cold_sweeps, 0);                                                /* (far below the budget: left alone) */
  store_set_mem_limit(s, 15ull << 30);                                              /* (a memory-limit near the RAM: an eighth of the RAM at least) */
  CHECK_EQ(store_tick(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.table_budget_bytes, 2ull << 30);
  CHECK_EQ(store_close(s), 0);
  /* a budget below what is mapped (the option): the sweep runs; the private pages (written, no checkpoint yet) are skipped */
  o.create = false;
  o.table_mem = 1;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  for (uint32_t i = 0; i < 3000; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  store_stats(s, &st);
  const uint64_t priv = st.table_private_bytes;
  CHECK(priv > 0);
  CHECK_EQ(store_tick(s), 0);
  store_stats(s, &st);
  CHECK_EQ(st.table_budget_bytes, 1);
  CHECK_EQ(st.table_cold_sweeps, 1);
  printf("  mapped %" PRIu64 " bytes, %" PRIu64 " private, %" PRIu64 " deactivated in the first sweep\n", st.table_mapped_bytes, priv, st.table_cold_bytes);
  CHECK(st.table_cold_bytes + priv <= st.table_mapped_bytes + 4u * 65536u);         /* (no private page; a sweep sees each part once at most here) */
  CHECK_EQ(store_checkpoint(s), 0);                                                 /* (the pages are given back: clean, so the next sweeps take them) */
  const uint64_t c0 = st.table_cold_bytes;
  for (int k = 0; k < 4; k++) CHECK_EQ(store_tick(s), 0);
  store_stats(s, &st);
  CHECK(st.table_cold_bytes > c0);
  for (uint32_t i = 0; i < 3000; i++) CHECK(verify_i(s, 0, i, 2));                  /* (a deactivated page is read again from the file) */
  check_consistent(s, "tables deactivated");
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
  /* a pass with the index delta: its runs are swept too, and every zone is still found */
  ix_knobs(true);
  tdir_new(&d, "tbdx");
  bulk_opts(&o);
  o.table_mem = 1;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  const uint32_t N = 3000;
  store_known_t kn[32];
  char names[32][160];
  store_meta_t metas[32];
  for (uint32_t i = 0; i < N; ) {
    unsigned k = 0;
    for (; k < 32 && i < N; k++, i++) {
      name_of(i, names[k], sizeof(names[k]));
      metas[k] = meta_of(i, 1);
      kn[k].name = names[k];
      kn[k].len = strlen(names[k]);
      kn[k].meta = &metas[k];
    }
    int res[32];
    CHECK_EQ(store_set_known_n(s, 0, kn, k, res, NULL), 0);
    (void)store_index_wait(s);
  }
  CHECK(ix_wait(s, get_dx_settled, "the spills"));
  store_stats(s, &st);
  CHECK(st.index_delta_runs >= 1);
  const uint64_t sw0 = st.table_cold_sweeps;
  for (int k = 0; k < 8; k++) CHECK_EQ(store_tick(s), 0);
  CHECK(ix_wait(s, get_tb_sweeps, "a sweep"));
  store_stats(s, &st);
  printf("  delta pass: %llu runs, mapped %" PRIu64 " bytes, %" PRIu64 " deactivated in %" PRIu64 " sweeps\n", (unsigned long long)st.index_delta_runs, st.table_mapped_bytes, st.table_cold_bytes,
         st.table_cold_sweeps - sw0);
  CHECK(st.table_cold_sweeps > sw0);
  CHECK_EQ(ix_unreached(s, 0, N), 0);
  check_consistent(s, "tables and runs deactivated");
  CHECK_EQ(store_close(s), 0);
  ix_knobs(false);
  tdir_free(&d);
}

static void test_dx_small(void) {
  printf("[a first fill of 100 zones with the defaults of a small VPS: one small memtable, no run, no bucket]\n");
  tdir_t d;
  tdir_new(&d, "dxsmall");
  store_opts_t o;
  bulk_opts(&o);
  o.tables_private_max = 0;
  o.physmem = 1ull << 30;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  CHECK_EQ(store_reserve(s, 100), 0);
  for (uint32_t i = 0; i < 100; i++) CHECK_EQ(known_w(s, i, 1), 0);
  store_stats_t st;
  store_stats(s, &st);
  printf("  delta %llu bytes (peak %llu), %llu spills\n", (unsigned long long)st.index_delta_bytes, (unsigned long long)st.index_delta_peak_bytes, (unsigned long long)st.index_delta_spills);
  CHECK(st.index_delta_peak_bytes <= 8192);           /* (before: the reserve of 1024 slots in ix and in sx, 16 KiB of anonymous index) */
  CHECK_EQ(st.index_delta_spills, 0);
  CHECK_EQ(st.index_delta_bloom_bytes, 0);
  for (uint32_t i = 0; i < 100; i++) CHECK_EQ(put_i(s, 0, i, 2, NULL), 0);
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_done, "the build"));
  store_stats(s, &st);
  printf("  build: peak %llu bytes, %llu written, %llu buckets; ix %llu slots\n", (unsigned long long)st.index_build_peak_bytes, (unsigned long long)st.index_build_written_bytes,
         (unsigned long long)st.index_build_buckets, (unsigned long long)st.ix_slots);
  CHECK_EQ(st.index_build_buckets, 0);
  CHECK_EQ(st.index_build_carries, 0);
  CHECK(st.index_build_peak_bytes <= 2 * 8192);
  CHECK_EQ(ix_unreached(s, 0, 100), 0);
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  for (uint32_t i = 0; i < 100; i++) CHECK(verify_i(s, 0, i, 2));
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  tdir_free(&d);
}

/* the builder's carry into the next window and the wrap at the end of the table: hashes that crowd the last slots and a window border, against a table made by plain linear probing */
static uint64_t t_pos(uint64_t h, uint64_t n) { return (uint64_t)(((unsigned __int128)h * n) >> 64); }
static uint64_t t_val(uint64_t h, uint32_t z) { const uint32_t t = (uint32_t)h ? (uint32_t)h : 1u; return ((uint64_t)t << 32) | z; }
static void test_fb_wrap(void) {
  printf("[the file builder: entries carried past a window, the wrap of the last one, a table that is one window]\n");
  tdir_t d;
  tdir_new(&d, "fbwrap");
  store_opts_t o;
  small_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  enum { NS = 1024, NE = 300 };
  uint64_t h[NE], out[NS], ref[NS];
  uint32_t z[NE];
  for (unsigned i = 0; i < NE; i++) {
    z[i] = i + 1;
    if (i < 120) h[i] = UINT64_MAX - ((uint64_t)i << 44) - (mix64(i) & 0xfffff);            /* (homes in the last 8 slots: they wrap to slot 0 and on) */
    else if (i < 220) h[i] = ((uint64_t)63 << 54) + (mix64(i) & 0xffffffffffull);           /* (home 63: the end of the first window of 64 slots) */
    else h[i] = mix64(i * 977);
  }
  memset(ref, 0, sizeof(ref));
  for (unsigned i = 0; i < NE; i++)
    for (uint64_t p = t_pos(h[i], NS);; p = (p + 1) % NS)
      if (!ref[p]) { ref[p] = t_val(h[i], z[i]); break; }
  for (int pass = 0; pass < 2; pass++) {               /* (windows of 64 slots: buckets, carries, the wrap; then one window: the wrap inside it) */
    memset(out, 0xee, sizeof(out));
    CHECK_EQ(store_test_fb_place(s, h, z, NE, NS, pass ? NS : 64, out), 0);
    unsigned used = 0, found = 0, same = 0;
    for (unsigned k = 0; k < NS; k++) { used += out[k] != 0; same += (out[k] != 0) == (ref[k] != 0); }
    for (unsigned i = 0; i < NE; i++)
      for (uint64_t p = t_pos(h[i], NS), m = 0; m < NS && out[p]; p = (p + 1) % NS, m++)
        if (out[p] == t_val(h[i], z[i])) { found++; break; }
    CHECK_EQ(used, NE);
    CHECK_EQ(found, NE);
    CHECK_EQ(same, NS);                                /* (the same slots in use as plain linear probing: the clusters are the same) */
    CHECK(out[0] != 0 && out[NS - 1] != 0);
  }
  store_stats_t st;
  store_stats(s, &st);
  CHECK(st.index_build_carries >= 100);
  CHECK(st.index_build_buckets >= 2);
  CHECK_EQ(ix_scratch(&d), 0);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* the delta and the builder within the memory-limit the server gives (an eighth of it): memory-limit 8 MiB, a pass of 20000 zones and its build */
static void test_dx_budget(void) {
  printf("[the index delta and the builder within an eighth of memory-limit: 8 MiB, 20000 zones]\n");
  tdir_t d;
  tdir_new(&d, "dxbudget");
  store_opts_t o;
  bulk_opts(&o);
  o.mem_limit = 64u << 20;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  store_set_mem_limit(s, 8u << 20);                    /* (a reload: from now on 1 MiB for the delta and the builder) */
  const uint64_t B = (8u << 20) / 8;
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  const uint32_t N = 20000;
  CHECK_EQ(store_reserve(s, N), 0);
  for (uint32_t i = 0; i < N; i++) CHECK_EQ(known_w(s, i, 1), 0);
  CHECK(ix_wait(s, get_dx_settled, "the spills"));
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_done, "the build"));
  store_stats_t st;
  store_stats(s, &st);
  printf("  delta peak %llu bytes (%llu spills, %llu merges, Bloom %llu), build peak %llu bytes (%llu buckets); bound %llu\n", (unsigned long long)st.index_delta_peak_bytes,
         (unsigned long long)st.index_delta_spills, (unsigned long long)st.index_delta_merges, (unsigned long long)st.index_delta_bloom_bytes, (unsigned long long)st.index_build_peak_bytes,
         (unsigned long long)st.index_build_buckets, (unsigned long long)B);
  CHECK(st.index_delta_peak_bytes + st.index_build_peak_bytes <= B);
  CHECK(st.index_delta_spills >= 10);
  CHECK(st.index_build_buckets >= 2);
  CHECK_EQ(st.index_delta_full, 0);
  CHECK_EQ(ix_unreached(s, 0, N), 0);
  check_consistent(s, "within the budget");
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  tdir_free(&d);
}

/* The spill held (a disk that stalls) under the budget of memory-limit 4m: the memtables fill and the delta refuses zones (-ENOSPC).  Every zone it took is there, during the pass, after a
 * clean stop and the open (its rebuild), and the refused ones are not; after a kill -9 the fill goes back to its last bulk checkpoint (the zones of the body phase before it are there) */
static _Atomic int g_dx_hold;
static void dx_hold_hook(store_t *s, int step) {
  (void)s;
  if (step == STORE_DXS_SPILL_SORTED) while (atomic_load(&g_dx_hold)) usleep(1000);
}
static uint32_t ix_hold_fill(store_t *s, uint32_t from, uint32_t n, uint8_t *took) {
  uint32_t refused = 0;
  for (uint32_t i = from; i < from + n; i++) {
    const int r = known_i(s, 0, i, 1);
    took[i] = r == 0;
    if (r == -ENOSPC) refused++;
    else CHECK_EQ(r, 0);
  }
  return refused;
}
static void test_dx_hold(void) {
  printf("[the spill held under memory-limit 4m: refused zones, the zones taken survive a clean stop; a kill -9 goes back to the last bulk checkpoint]\n");
  enum { NH = 12000 };
  static uint8_t took[2 * NH];
  for (int variant = 0; variant < 2; variant++) {
    tdir_t d;
    tdir_new(&d, "dxhold");
    store_opts_t o;
    bulk_opts(&o);
    o.mem_limit = 4u << 20;
    o.no_readahead = true;
    fflush(stdout);
    const pid_t pid = variant ? fork() : 0;
    if (pid == 0) {
      store_t *s = NULL;
      if (store_open(d.fd, &o, &s) != 0) { if (variant) _exit(10); CHECK(0); tdir_free(&d); continue; }
      store_view_add(s, "default");
      store_bulk_begin(s);
      store_bulk_phase(s, STORE_BULK_PASS);
      for (uint32_t i = 0; i < 500; i++) (void)known_w(s, i, 1);
      store_bulk_phase(s, STORE_BULK_BODY);              /* (a build, then images and a bulk checkpoint: the durable point of a crash) */
      for (int w = 0; w < 60000; w++) { store_stats_t st; store_stats(s, &st); if (!st.index_delta_active) break; usleep(1000); }
      for (uint32_t i = 0; i < 500; i++) (void)put_i(s, 0, i, 2, NULL);
      if (store_checkpoint(s) != 0 && variant) _exit(11);
      atomic_store(&g_dx_hold, 1);
      atomic_store(&store_test_dx_hook, dx_hold_hook);
      store_bulk_phase(s, STORE_BULK_PASS);
      const uint32_t refused = ix_hold_fill(s, NH, NH, took);
      store_stats_t st;
      store_stats(s, &st);
      if (!variant) {
        printf("  %u of %u zones refused with the spill held (store.index.delta.full %llu, %u memtables frozen)\n", refused, (unsigned)NH, (unsigned long long)st.index_delta_full, st.index_delta_frozen);
        CHECK(refused > 0);
        CHECK_EQ(st.index_delta_full, refused);
        uint32_t bad = 0;
        for (uint32_t i = NH; i < 2 * NH; i++) bad += (find_i(s, 0, i) != STORE_NONE) != took[i];
        CHECK_EQ(bad, 0);
      }
      atomic_store(&g_dx_hold, 0);
      if (variant) kill(getpid(), SIGKILL);
      atomic_store(&store_test_dx_hook, NULL);
      CHECK(ix_wait(s, get_dx_settled, "the spills"));
      CHECK_EQ(store_close(s), 0);
      o.create = false;
      CHECK_EQ(store_open(d.fd, &o, &s), 0);
      if (s) {
        store_stats(s, &st);
        uint32_t bad = 0, kept = 0;
        for (uint32_t i = NH; i < 2 * NH; i++) { const bool there = find_i(s, 0, i) != STORE_NONE; kept += there; bad += there != took[i]; }
        for (uint32_t i = 0; i < 500; i++) bad += !verify_i(s, 0, i, 2);
        printf("  clean stop: the open rebuilt %d, %u zones of the pass there, %llu known + %llu stored, %u wrong\n", (int)st.recovery.rebuilt, kept, (unsigned long long)st.zones_known,
               (unsigned long long)st.zones_stored, bad);
        CHECK_EQ(bad, 0);
        CHECK_EQ(st.zones_stored, 500);
        check_consistent(s, "the spill held, a clean stop");
        CHECK_EQ(store_close(s), 0);
      }
      tdir_free(&d);
      continue;
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    store_t *s = NULL;
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      uint32_t bad = 0;
      for (uint32_t i = 0; i < 500; i++) bad += !verify_i(s, 0, i, 2);           /* (the bulk checkpoint's images) */
      printf("  kill -9: bulk recovered %d, %llu known + %llu stored, %u of the checkpoint's 500 zones wrong\n", (int)st.recovery.bulk_recovered, (unsigned long long)st.zones_known,
             (unsigned long long)st.zones_stored, bad);
      CHECK(st.recovery.bulk_recovered);
      CHECK_EQ(bad, 0);
      CHECK_EQ(st.zones_stored, 500);
      check_consistent(s, "the spill held, kill -9");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
  atomic_store(&store_test_dx_hook, NULL);
  atomic_store(&g_dx_hold, 0);
}

/* The stop of the server (db_store_stop()): store_checkpoint_clean(), then _exit() with the store open.  The build of a delta that ends after that clean checkpoint must not make the store
 * unclean on disk: the next start of an unlogged fill would take it for a crash and go back to the last bulk checkpoint (CI and the 8-CPU Xeon test server: a restart found a filled store empty) */
static void test_dx_clean_exit(void) {
  printf("[a clean checkpoint, then the build of the delta ends, then _exit(): the next open finds the fill as the clean stop left it]\n");
  tdir_t d;
  tdir_new(&d, "dxclean");
  store_opts_t o;
  bulk_opts(&o);
  o.no_readahead = true;
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    store_t *s = NULL;
    if (store_open(d.fd, &o, &s) != 0) _exit(10);
    if (store_view_add(s, "default") != 0 || store_bulk_begin(s) != 0) _exit(11);
    store_bulk_phase(s, STORE_BULK_PASS);
    for (uint32_t i = 0; i < 3000; i++) if (known_w(s, i, 1) != 0) _exit(12);
    atomic_store(&g_ix_hold, 1);
    atomic_store(&store_test_regrow_hook, ix_hold_hook);
    store_bulk_phase(s, STORE_BULK_PASSED);              /* (the build begins and waits after its scan) */
    for (uint32_t i = 0; i < 1000; i++) if (put_i(s, 0, i, 2, NULL) != 0) _exit(13);
    if (store_checkpoint_clean(s) != 0) _exit(14);       /* (the stop: a delta is there, the superblock says SBF_BULK_CK | SBF_CLEAN) */
    atomic_store(&g_ix_hold, 0);
    for (int w = 0; w < 60000; w++) {                    /* (the build ends and puts its generations in after the clean checkpoint) */
      store_stats_t st;
      store_stats(s, &st);
      if (!st.index_delta_active) break;
      usleep(1000);
    }
    _exit(0);                                             /* (backend_exit(): the store is not closed) */
  }
  int status = 0;
  CHECK(waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  atomic_store(&store_test_regrow_hook, NULL);
  atomic_store(&g_ix_hold, 0);
  store_t *s = NULL;
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    printf("  open: clean %d, bulk recovered %d, rebuilt %d, %llu stored + %llu known\n", (int)st.recovery.was_clean, (int)st.recovery.bulk_recovered, (int)st.recovery.rebuilt,
           (unsigned long long)st.zones_stored, (unsigned long long)st.zones_known);
    CHECK(st.recovery.was_clean && !st.recovery.bulk_recovered);
    CHECK_EQ(st.zones_stored, 1000);
    CHECK_EQ(st.zones_known, 2000);
    uint32_t bad = 0;
    for (uint32_t i = 0; i < 1000; i++) bad += !verify_i(s, 0, i, 2);
    CHECK_EQ(bad, 0);
    CHECK_EQ(ix_unreached(s, 1000, 3000), 0);
    check_consistent(s, "clean checkpoint, then the build");
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

/* 0.7 review (store#2): the stop of the server in the body fill with a bulk checkpoint due (the segments are past its bytes): store_checkpoint_clean(), a while with the store open (the flusher
 * runs on), then _exit().  The next open must find the clean stop: a bulk checkpoint the flusher made after the clean one would write the superblock unclean, and the open would take the fill for
 * one a crash cut off (back to that checkpoint, the cursors dropped) */
static void test_bulk_clean_stop_due(void) {
  printf("[a clean checkpoint in the body fill with a bulk checkpoint due, the store left open: the next open finds the clean stop]\n");
  for (int round = 0; round < 2; round++) {
    tdir_t d;
    tdir_new(&d, round ? "bkcleanb" : "bkcleana");
    store_opts_t o;
    bulk_opts(&o);
    o.bulk_ckpt_bytes = 256u << 10;
    o.no_readahead = true;
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
      store_t *s = NULL;
      if (store_open(d.fd, &o, &s) != 0) _exit(10);
      if (store_view_add(s, "default") != 0 || store_bulk_begin(s) != 0) _exit(11);
      store_bulk_phase(s, STORE_BULK_PASS);
      for (uint32_t i = 0; i < 1200; i++) if (known_i(s, 0, i, 1) != 0) _exit(12);
      for (uint32_t i = 0; i < 1200; i++) if (put_i(s, 0, i, 2, NULL) != 0) _exit(13);      /* (past the bytes of a bulk checkpoint: none while the pass runs) */
      store_bulk_phase(s, STORE_BULK_PASSED);              /* (the body fill: a bulk checkpoint is due at once) */
      if (round == 1) {                                    /* (round 1: the first bulk checkpoint is made, and the segments go past the next one's bytes) */
        store_stats_t st;
        if (!wait_stat(s, get_bulk_ck, 1, CK_WAIT_MS)) _exit(14);
        for (int w = 0; w < 5000 && store_ck_running(s); w++) usleep(1000);
        store_stats(s, &st);
        for (uint32_t k = 1200; store_test_seg_bytes(s) < st.bulk_next_bytes && k < 40000; k++) if (put_i(s, 0, k, 2, NULL) != 0) _exit(15);
      }
      if (store_checkpoint_clean(s) != 0) _exit(16);       /* (the stop) */
      usleep(500000);                                      /* (the flusher runs on: the store is not closed, backend_exit()) */
      _exit(0);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    store_t *s = NULL;
    o.create = false;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      printf("  round %d: open: clean %d, bulk recovered %d, resumed %d, rebuilt %d, %llu stored\n", round, (int)st.recovery.was_clean, (int)st.recovery.bulk_recovered,
             (int)st.recovery.bulk_resumed, (int)st.recovery.rebuilt, (unsigned long long)st.zones_stored);
      CHECK(st.recovery.was_clean && !st.recovery.bulk_recovered && !store_bulk_cut(s));
      CHECK(st.zones_stored >= 1200);
      check_consistent(s, "clean stop with a bulk checkpoint due");
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
  }
}

/* The growth inside the writer mutex, for sure (no build is begun on a thread of its own): a small index grows at one half in memory, a big one at 3/4 with the file builder (Q3) */
static void test_regrow_inlock(void) {
  printf("[the growth inside the writer mutex: a small index at one half (memory), a big one at 3/4 (the file builder)]\n");
  tdir_t d;
  tdir_new(&d, "regrow");
  store_opts_t o;
  small_opts(&o);
  o.checkpoint_interval_ms = UINT32_MAX;
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  atomic_store(&store_test_no_rg_spawn, true);
  store_stats_t st;
  uint32_t n = 0;
  for (; n < 50000; n++) {                             /* (a small index: the growths are made inside the mutex at one half, in memory) */
    CHECK_EQ(known_i(s, 0, n, 1), 0);
    if ((n & 127) == 0) { store_stats(s, &st); if (st.growths >= 2) break; }
  }
  store_stats(s, &st);
  CHECK(st.growths >= 2);
  CHECK_EQ(st.growths_background, 0);
  CHECK_EQ(st.index_builds_in_lock, 0);
  CHECK(st.ix_used * 2 <= st.ix_slots);
  const uint64_t g0 = st.growths;
  atomic_store(&store_test_rg_small, 4096u);            /* (every index is big now: not before 3/4, and with the builder) */
  for (uint32_t k = 0; k < 200000; k++, n++) {
    CHECK_EQ(known_i(s, 0, n, 1), 0);
    if ((k & 127) == 0) { store_stats(s, &st); if (st.index_builds_in_lock >= 1) break; }
  }
  store_stats(s, &st);
  printf("  %u zones: %llu growths (%llu with the file builder inside the mutex), ix %llu slots, %llu used\n", n, (unsigned long long)st.growths, (unsigned long long)st.index_builds_in_lock,
         (unsigned long long)st.ix_slots, (unsigned long long)st.ix_used);
  CHECK(st.index_builds_in_lock >= 1);
  CHECK(st.growths > g0);
  CHECK_EQ(st.growths_background, 0);
  atomic_store(&store_test_no_rg_spawn, false);
  atomic_store(&store_test_rg_small, 0);
  CHECK_EQ(ix_unreached(s, 0, n), 0);
  check_consistent(s, "grown inside the mutex");
  CHECK_EQ(store_checkpoint(s), 0);
  CHECK(store_test_files_match(s));
  CHECK_EQ(store_close(s), 0);
  o.create = false;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats(s, &st);
    CHECK(st.recovery.was_clean && !st.recovery.rebuilt);
    CHECK_EQ(ix_unreached(s, 0, n), 0);
    CHECK_EQ(store_close(s), 0);
  }
  CHECK_EQ(ix_scratch(&d), 0);
  tdir_free(&d);
}

/* store_bulk_end(WAIT) with a delta while the checkpoint thread's end-of-fill checkpoint is slow (its flush held 11 s, longer than the 10 s the call waited before): one checkpoint ends
 * the fill, the call does not force a second one (CI 2026-11-25: 6 checkpoints, not 5) */
static _Atomic int g_ck_slow;
static void ck_slow_hook(int step) {
  if (step == 2 && atomic_exchange(&g_ck_slow, 0)) usleep(11000000);
}
static void test_bulk_end_slow(void) {
  printf("[the end of a fill with a delta and a slow checkpoint: one checkpoint, not two]\n");
  tdir_t d;
  tdir_new(&d, "bkslow");
  store_opts_t o;
  bulk_opts(&o);
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  for (uint32_t i = 0; i < 300; i++) CHECK_EQ(known_w(s, i, 1), 0);
  store_stats_t st;
  store_stats(s, &st);
  const uint64_t ck0 = st.checkpoints;
  atomic_store(&g_ck_slow, 1);
  atomic_store(&store_test_ckpt_hook, ck_slow_hook);
  const uint64_t t0 = now_ms();
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);  /* (with the delta of the pass: its build, then the checkpoint thread's end of the fill) */
  const uint64_t ms = now_ms() - t0;
  atomic_store(&store_test_ckpt_hook, NULL);
  store_stats(s, &st);
  printf("  the end took %llu ms, %llu checkpoint(s)\n", (unsigned long long)ms, (unsigned long long)(st.checkpoints - ck0));
  CHECK(ms >= 11000);                                   /* (the call waited for the slow one) */
  CHECK_EQ(atomic_load(&g_ck_slow), 0);
  CHECK_EQ(st.checkpoints, ck0 + 1);
  CHECK_EQ(store_bulk(s), 0);
  CHECK_EQ(st.bulk_end_pending, 0);
  CHECK_EQ(log_count(6, "the unlogged bulk fill is over"), 1);
  CHECK_EQ(ix_unreached(s, 0, 300), 0);
  CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* the builder with buckets larger than one read (a bucket is read in pieces of whole entries) and more than one window: 40000 zones in windows of 32768 slots */
static void test_fb_buckets(void) {
  printf("[the file builder with buckets of several reads: 40000 zones, windows of 32768 slots]\n");
  atomic_store(&store_test_fb_window, 32768u);
  tdir_t d;
  tdir_new(&d, "fbbkt");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { atomic_store(&store_test_fb_window, 0u); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  const uint32_t N = 40000;
  CHECK_EQ(store_reserve(s, N), 0);
  for (uint32_t i = 0; i < N; i++) CHECK_EQ(known_w(s, i, 1), 0);
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_done, "the build"));
  store_stats_t st;
  store_stats(s, &st);
  printf("  %llu buckets, %llu bytes written, ix %llu slots\n", (unsigned long long)st.index_build_buckets, (unsigned long long)st.index_build_written_bytes, (unsigned long long)st.ix_slots);
  CHECK(st.index_build_buckets >= 8);
  CHECK(st.index_build_written_bytes > (st.ix_slots + st.sx_slots) * 8);         /* (the windows and the buckets: 12 B an entry) */
  CHECK_EQ(ix_unreached(s, 0, N), 0);
  check_consistent(s, "buckets of several reads");
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(store_close(s), 0);
  CHECK_EQ(ix_scratch(&d), 0);
  atomic_store(&store_test_fb_window, 0u);
  tdir_free(&d);
}

/* TSan: readers in tight loops (store_find, store_find_cand, store_find_source) while the pass spills and merges, the build puts its generations in and the delta is retired; two writers */
typedef struct { store_t *s; _Atomic uint32_t *hi; _Atomic bool *stop; uint64_t bad, looks; } ixr_t;
static void *ix_reader(void *arg) {
  ixr_t *r = arg;
  uint64_t x = (uint64_t)(uintptr_t)arg;
  while (!atomic_load(r->stop)) {
    const uint32_t hi = atomic_load(r->hi);
    if (!hi) continue;
    x = mix64(x);
    const uint32_t i = (uint32_t)(x % hi);
    r->bad += !ix_reach(r->s, i);
    r->looks++;
  }
  return NULL;
}
typedef struct { store_t *s; _Atomic bool *stop; int err; } ixw_t;
static void *ix_churn(void *arg) {                     /* (a second writer: zones 500000.. made and deleted again and again) */
  ixw_t *w = arg;
  for (uint32_t k = 0; !atomic_load(w->stop); k++) {
    const uint32_t i = 500000 + (k % 300);
    char nm[160];
    name_of(i, nm, sizeof(nm));
    int r = (k / 300) % 2 == 0 ? known_w(w->s, i, 1) : store_delete_name(w->s, 0, nm, strlen(nm));
    if (r != 0 && r != -ENOENT && r != -EEXIST) w->err = r;
    usleep(20);                                       /* (a writer of the server holds the mutex for a call, then lets the others in) */
  }
  return NULL;
}
static void test_dx_conc(void) {
  printf("[readers in tight loops during spills, merges, the build and the retire of the delta; two writers]\n");
  ix_knobs(true);
  tdir_t d;
  tdir_new(&d, "dxconc");
  store_opts_t o;
  bulk_opts(&o);
  store_t *s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (!s) { ix_knobs(false); tdir_free(&d); return; }
  CHECK_EQ(store_view_add(s, "default"), 0);
  CHECK_EQ(store_bulk_begin(s), 0);
  store_bulk_phase(s, STORE_BULK_PASS);
  _Atomic uint32_t hi = 0;
  _Atomic bool stop = false;
  ixr_t rd[2] = { { s, &hi, &stop, 0, 0 }, { s, &hi, &stop, 0, 0 } };
  ixw_t wr = { s, &stop, 0 };
  pthread_t th[3];
  for (int k = 0; k < 2; k++) pthread_create(&th[k], NULL, ix_reader, &rd[k]);
  pthread_create(&th[2], NULL, ix_churn, &wr);
  const uint32_t N = UNDER_TSAN ? 2000 : 6000;
  for (uint32_t i = 0; i < N; i++) {
    CHECK_EQ(known_w(s, i, 1), 0);
    atomic_store(&hi, i + 1);
    if (i == N / 2) store_bulk_phase(s, STORE_BULK_BODY);            /* (a build in the middle; the next pass gets a new delta) */
    if (i == N / 2 + 200) store_bulk_phase(s, STORE_BULK_PASS);
  }
  store_bulk_phase(s, STORE_BULK_PASSED);
  CHECK(ix_wait(s, get_dx_done, "the build"));
  for (int w = 0; w < 300; w++) usleep(1000);
  atomic_store(&stop, true);
  for (int k = 0; k < 3; k++) pthread_join(th[k], NULL);
  printf("  %llu + %llu lookups\n", (unsigned long long)rd[0].looks, (unsigned long long)rd[1].looks);
  CHECK_EQ(rd[0].bad + rd[1].bad, 0);
  CHECK(rd[0].looks > 0 && rd[1].looks > 0);
  CHECK_EQ(wr.err, 0);
  CHECK_EQ(ix_unreached(s, 0, N), 0);
  check_consistent(s, "concurrent delta");
  CHECK_EQ(store_bulk_end(s, STORE_BULK_END_WAIT), 0);
  CHECK_EQ(store_close(s), 0);
  ix_knobs(false);
  tdir_free(&d);
}

/* ================================================================================================================== */
/* 0.8: THE CHECKPOINT OF THE START behind the open (store_opts_t.start_behind)                                         */
/* ================================================================================================================== */

/* the n-th write or sync of the process kills it, before it is made (0: off).  Not with a sanitizer, whose own functions of these names are needed, and not on macOS: there the crash points are what is counted */
static _Atomic long g_io_kill;
static _Atomic int g_io_err;                               /* ... every write and sync fails with this errno (0: off) */
#if !UNDER_ASAN && !UNDER_TSAN && !defined(__APPLE__)
#define IO_STEPS 1
#include <dlfcn.h>
#include <sys/uio.h>
static void io_step(void) {
  if (atomic_load_explicit(&g_io_kill, memory_order_relaxed) <= 0) return;
  if (atomic_fetch_sub(&g_io_kill, 1) == 1) kill(getpid(), SIGKILL);
}
#define IO_REAL(name) static __typeof__(name) *_Atomic real_; if (!atomic_load_explicit(&real_, memory_order_acquire)) atomic_store_explicit(&real_, (__typeof__(name) *)dlsym(RTLD_NEXT, #name), memory_order_release)
/* the writes and syncs of files of the store, by name, while g_tr_on (test_start_order()) */
static struct { bool sync; char name[24]; } g_tr[4096];
static char g_trdir[700];
static int g_ntr;
static _Atomic bool g_tr_on;
static pthread_mutex_t g_trmu = PTHREAD_MUTEX_INITIALIZER;
static void io_trace(int fd, bool sync);
#define IO_FAIL() do { const int e_ = atomic_load_explicit(&g_io_err, memory_order_relaxed); if (e_) { errno = e_; return -1; } } while (0)
static void sh_sync(int fd);                               /* (what is durable: "a power loss" below) */
int fsync(int fd) {
  IO_REAL(fsync);
  io_step();
  IO_FAIL();
  io_trace(fd, true);
  const int r = real_(fd);
  if (r == 0) sh_sync(fd);
  return r;
}
ssize_t pwrite(int fd, const void *b, size_t n, off_t o) { IO_REAL(pwrite); io_step(); IO_FAIL(); io_trace(fd, false); return real_(fd, b, n, o); }
ssize_t pwritev(int fd, const struct iovec *v, int n, off_t o) { IO_REAL(pwritev); io_step(); IO_FAIL(); return real_(fd, v, n, o); }
int ftruncate(int fd, off_t o) { IO_REAL(ftruncate); io_step(); return real_(fd, o); }
int unlinkat(int fd, const char *p, int fl) {
  IO_REAL(unlinkat);
  struct stat st;
  if (atomic_load_explicit(&g_io_kill, memory_order_relaxed) > 0 && fstatat(fd, p, &st, AT_SYMLINK_NOFOLLOW) == 0) io_step();      /* (a file that is not there is no step) */
  return real_(fd, p, fl);
}
#else
#define IO_STEPS 0
static struct { bool sync; char name[24]; } g_tr[1];
static char g_trdir[700];
static int g_ntr;
static _Atomic bool g_tr_on;
#endif

#define SB_N 300u
static _Atomic int g_sb_step;                              /* the last step of the thread (1: it has the locks, 2: the checkpoint is made) */
static _Atomic bool g_sb_hold;                             /* it stays at step 1 */
static void sb_hook(store_t *s, int step) {
  (void)s;
  atomic_store(&g_sb_step, step);
  for (int i = 0; step == 1 && atomic_load(&g_sb_hold) && i < 60000; i++) usleep(1000);
}
static void sb_opts(store_opts_t *o) {
  small_opts(o);
  o->create = false;
  o->sync_policy = STORE_SYNC_BATCH;
  o->checkpoint_interval_ms = UINT32_MAX;
  o->scrub_interval_s = UINT32_MAX;
  o->start_behind = true;
}
/* a store with SB_N zones in version 1 or 2 (the odd ones, after the last checkpoint), two views and a cursor; clean: closed, else its process ends as in a crash */
static bool g_sb_fill;                                       /* ... and so many more that the open segment is more than half full: the next one would be made ahead */
static void sb_make(const char *path, bool clean) {
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    const int fd = open(path, O_RDONLY | O_DIRECTORY);
    store_opts_t o;
    sb_opts(&o);
    o.create = true;
    o.start_behind = false;
    store_t *s = NULL;
    if (fd < 0 || store_open(fd, &o, &s) != 0 || store_view_add(s, "default") != 0 || store_view_add(s, "other") != 1) _exit(10);
    for (uint32_t i = 0; i < SB_N; i++) if (put_i(s, 0, i, 1, NULL) != 0) _exit(11);
    store_seg_info_t si = { 0 };
    for (uint32_t i = 1000; g_sb_fill && (store_seg_info(s, 1, &si) != 0 || si.used < o.seg_size * 6 / 10); i++) if (put_i(s, 0, i, 1, NULL) != 0) _exit(16);
    if (store_checkpoint(s) != 0) _exit(12);
    for (uint32_t i = 1; i < SB_N; i += 2) if (put_i(s, 0, i, 2, NULL) != 0) _exit(13);
    if (store_set_cursor(s, 3, 77, "id", 2) != 0 || store_commit(s) != 0) _exit(14);
    _exit(clean && store_close(s) != 0 ? 15 : 0);
  }
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
}
/* the zones, the views and the cursor are those of sb_make(); a zone below nput may have version 5 (the writes of the test) */
static bool sb_whole(store_t *s, uint32_t nput) {
  bool ok = store_view_id(s, "default") == 0 && store_view_id(s, "other") == 1, v = false;
  uint64_t c = 0;
  char id[STORE_IDENT_MAX];
  size_t il = 0;
  ok = store_get_cursor(s, 3, &v, &c, id, &il) == 0 && v && c == 77 && il == 2 && ok;
  for (uint32_t i = 0; i < SB_N && ok; i++) ok = verify_i(s, 0, i, 1 + (i & 1)) || (i < nput && verify_i(s, 0, i, 5));
  return ok;
}
/* the names, the sizes and the bytes of what is in the directory */
static uint64_t dir_sum(const char *path) {
  uint64_t sum = 0;
  DIR *d = opendir(path);
  for (struct dirent *e; d && (e = readdir(d)) != NULL;) {
    char p[1024];
    snprintf(p, sizeof(p), "%s/%s", path, e->d_name);
    const int fd = e->d_name[0] == '.' ? -1 : open(p, O_RDONLY);
    if (fd < 0) continue;
    uint64_t h = 1469598103934665603ull;
    for (const char *c = e->d_name; *c; c++) h = (h ^ (uint8_t)*c) * 1099511628211ull;
    static uint64_t buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) for (size_t k = 0; k < ((size_t)n + 7) / 8; k++) h = (h ^ buf[k]) * 1099511628211ull + (uint64_t)n;
    close(fd);
    sum += h;
  }
  if (d) closedir(d);
  return sum;
}
typedef struct { store_t *s; int kind, r; _Atomic bool done; pthread_t t; } sb_w_t;
static void *sb_writer(void *arg) {
  sb_w_t *w = arg;
  store_t *s = w->s;
  switch (w->kind) {
  case 0: w->r = put_i(s, 0, 4, 5, NULL); break;
  case 1: w->r = store_set_cursor(s, 4, 5, "x", 1); break;
  case 2: w->r = store_view_add(s, "third"); break;
  case 3: w->r = store_set_flags(s, find_i(s, 0, 6), STORE_F_STALE, 0); break;
  case 4: w->r = store_checkpoint(s); break;
  case 5: {
    char nm[160];
    name_of(SB_N - 1, nm, sizeof(nm));
    w->r = store_delete_name(s, 0, nm, strlen(nm));
    break;
  }
  default: store_start_wait(s); w->r = 0; break;
  }
  atomic_store(&w->done, true);
  return NULL;
}
enum { SB_W = 7 };
/* The open returns while the checkpoint has not begun to write; the store is read; no writer gets through and no byte of the directory changes; then every writer is done.  With the old order (the open makes the checkpoint) the
 * hook of the thread is never called, and the first check fails */
static void test_start_behind(bool clean) {
  printf("[the checkpoint of the start is behind the open: %s]\n", clean ? "after a clean stop" : "after a crash");
  tdir_t d;
  tdir_new(&d, "sbeh");
  sb_make(d.path, clean);
  store_opts_t o;
  sb_opts(&o);
  store_t *s = NULL;
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, true);
  atomic_store(&store_test_start_hook, sb_hook);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  for (int i = 0; i < 2000 && atomic_load(&g_sb_step) == 0; i++) usleep(1000);
  CHECK(s && atomic_load(&g_sb_step) == 1 && store_start_pending(s));
  if (s && atomic_load(&g_sb_step) == 1) {
    const uint64_t sum = dir_sum(d.path);
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.zones_stored == SB_N && st.recovery.was_clean == clean && !st.recovery.rebuilt && (clean || st.recovery.records_replayed > SB_N / 2 - 1));
    const uint64_t t0 = now_ms();
    CHECK(sb_whole(s, 0));
    CHECK(store_view_add(s, "default") == 0 && store_view_add(s, "other") == 1);          /* (views that are there: no wait) */
    CHECK_EQ(store_bulk_begin(s), -EEXIST);
    CHECK_EQ(store_tick(s), 0);
    CHECK(store_scrub_run(s, NULL) == -EBUSY && store_compact(s, UINT64_MAX, false, NULL) == -EBUSY);
    CHECK(now_ms() - t0 < 5000);
    static sb_w_t w[SB_W];
    memset(w, 0, sizeof(w));
    for (int k = 0; k < SB_W; k++) { w[k].s = s; w[k].kind = k; CHECK_EQ(pthread_create(&w[k].t, NULL, sb_writer, &w[k]), 0); }
    usleep(1300000);                                         /* (the timed rounds of the flusher's threads are a second apart) */
    for (int k = 0; k < SB_W; k++) CHECK(!atomic_load(&w[k].done));
    CHECK(dir_sum(d.path) == sum);
    CHECK(sb_whole(s, 0));
    atomic_store(&g_sb_hold, false);
    for (int k = 0; k < SB_W; k++) CHECK_EQ(pthread_join(w[k].t, NULL), 0);
    CHECK(w[0].r == 0 && w[1].r == 0 && w[2].r == 2 && w[3].r == 0 && w[4].r == 0 && w[5].r == 0 && w[6].r == 0);
    CHECK(!store_start_pending(s) && atomic_load(&g_sb_step) == 2);
    CHECK(verify_i(s, 0, 4, 5) && find_i(s, 0, SB_N - 1) == STORE_NONE && store_view_id(s, "third") == 2);
    CHECK_EQ(store_commit(s), 0);
    check_consistent(s, "start behind");
  }
  atomic_store(&g_sb_hold, false);
  if (s) CHECK_EQ(store_close(s), 0);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.recovery.was_clean && verify_i(s, 0, 4, 5) && find_i(s, 0, SB_N - 1) == STORE_NONE && store_view_id(s, "third") == 2);
    CHECK_EQ(store_close(s), 0);
  }
  /* a store that is made: the open does it all */
  tdir_free(&d);
  tdir_new(&d, "sbnew");
  o.create = true;
  atomic_store(&g_sb_step, 0);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  CHECK(s && !store_start_pending(s) && atomic_load(&g_sb_step) == 0);
  if (s) CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
  /* one that is rebuilt (killed, another boot since), and one whose bulk fill goes on: the same */
  tdir_new(&d, "sbreb");
  sb_make(d.path, false);
  o.create = false;
  o.boot_id = 43;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  CHECK(s && !store_start_pending(s) && atomic_load(&g_sb_step) == 0 && sb_whole(s, 0));
  if (s) CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
  tdir_new(&d, "sbbulk");
  o.create = true;
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) { CHECK(store_view_add(s, "default") == 0 && store_bulk_begin(s) == 0); CHECK_EQ(store_close(s), 0); }
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  CHECK(s && store_bulk(s) == 1 && !store_start_pending(s) && atomic_load(&g_sb_step) == 0);
  if (s) CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
  atomic_store(&store_test_start_hook, NULL);
}

/* The checkpoint fails after the open returned: the store is read, every write is refused at once, also the one that waited; the next start has all of it */
static void test_start_fails(bool clean) {
  if (clean && !IO_STEPS) return;                            /* (after a clean stop no page is written: only a sync can fail) */
  printf("[the checkpoint of the start fails: %s]\n", clean ? "after a clean stop" : "after a crash");
  tdir_t d;
  tdir_new(&d, "sbfail");
  g_sb_fill = true;
  sb_make(d.path, clean);
  g_sb_fill = false;
  store_opts_t o;
  sb_opts(&o);
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, true);
  atomic_store(&store_test_start_hook, sb_hook);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  for (int i = 0; i < 2000 && atomic_load(&g_sb_step) == 0; i++) usleep(1000);
  CHECK(s && atomic_load(&g_sb_step) == 1);
  if (s) {
    if (clean) atomic_store(&g_io_err, EIO);
    else atomic_store(&store_test_fail_ckwrite, 1);
    static sb_w_t w;
    memset(&w, 0, sizeof(w));
    w.s = s;
    CHECK_EQ(pthread_create(&w.t, NULL, sb_writer, &w), 0);
    usleep(50000);
    CHECK(!atomic_load(&w.done));
    atomic_store(&g_sb_hold, false);
    CHECK_EQ(pthread_join(w.t, NULL), 0);
    CHECK_EQ(w.r, -EIO);
    CHECK(!store_start_pending(s));
    const uint64_t t0 = now_ms();
    CHECK_EQ(put_i(s, 0, 8, 5, NULL), -EIO);
    CHECK_EQ(store_set_cursor(s, 4, 5, "x", 1), -EIO);
    CHECK(now_ms() - t0 < 2000);
    CHECK_EQ(log_count(3, "the checkpoint of the start failed"), 1);
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.journal_state == STORE_JOURNAL_FAILED && st.journal_failed_unix != 0);
    CHECK(sb_whole(s, 0));
    (void)store_tick(s);
    CHECK(sb_whole(s, 0));
    CHECK_EQ(store_commit(s), -EIO);                         /* (also with nothing to commit: the loader hears that its batch was not recorded) */
    atomic_store(&g_io_err, 0);                              /* (the disk works again: nothing is written all the same, no segment made ahead, no blocks, no journal file) */
    const uint64_t sum = dir_sum(d.path);
    usleep(2300000);
    CHECK_EQ(put_i(s, 0, 8, 5, NULL), -EIO);
    CHECK_EQ(store_checkpoint(s), -EIO);
    CHECK(dir_sum(d.path) == sum);
    CHECK(store_close(s) < 0);                               /* (no clean checkpoint) */
  }
  atomic_store(&g_io_err, 0);
  atomic_store(&store_test_fail_ckwrite, 0);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(sb_whole(s, 0));
    CHECK_EQ(put_i(s, 0, 8, 5, NULL), 0);
    check_consistent(s, "after a failed checkpoint of the start");
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_start_hook, NULL);
  tdir_free(&d);
}

/* A file that the first checkpoint must sync cannot be opened (EMFILE, once): it is not taken for one that is gone.  The checkpoint fails and writes nothing; the next start has all of it.  nth: 1: settings.dat, 2: the
 * segment, 3: the journal file */
static void test_start_no_fd(long nth, bool behind) {
  printf("[file %ld of the first sync cannot be opened, %s]\n", nth, behind ? "behind the answers" : "inside the open");
  tdir_t d;
  tdir_new(&d, "sbfd");
  sb_make(d.path, false);
  store_opts_t o;
  sb_opts(&o);
  o.start_behind = behind;
  store_t *s = NULL;
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, true);
  atomic_store(&store_test_start_hook, sb_hook);
  uint64_t sum = dir_sum(d.path);
  if (!behind) atomic_store(&store_test_fail_open, nth);
  CHECK_EQ(store_open(d.fd, &o, &s), behind ? 0 : -EMFILE);
  if (behind && s) {
    for (int i = 0; i < 2000 && atomic_load(&g_sb_step) == 0; i++) usleep(1000);
    CHECK_EQ(atomic_load(&g_sb_step), 1);
    sum = dir_sum(d.path);
    atomic_store(&store_test_fail_open, nth);
    atomic_store(&g_sb_hold, false);
    CHECK_EQ(put_i(s, 0, 8, 5, NULL), -EIO);
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.journal_state == STORE_JOURNAL_FAILED && sb_whole(s, 0));
  }
  CHECK_EQ(atomic_load(&store_test_fail_open), 0);
  CHECK(dir_sum(d.path) == sum);                             /* (no table page, no superblock) */
  if (s) (void)store_close(s);
  atomic_store(&store_test_fail_open, 0);
  atomic_store(&g_sb_hold, false);
  s = NULL;
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK(sb_whole(s, 0));
    CHECK_EQ(put_i(s, 0, 8, 5, NULL), 0);
    check_consistent(s, "after a file of the first sync could not be opened");
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_start_hook, NULL);
  tdir_free(&d);
}

/* The disk is full at the start: the store is read, a change gets -ENOSPC at once, also the one that waited; the checkpoint is tried again, and when there is room every change is taken.  m: bit 0: after a clean stop;
 * bit 1: the store stops while the disk is full */
static void test_start_full(int m) {
  if (!IO_STEPS) return;
  printf("[the disk is full at the start: %s%s]\n", m & 1 ? "after a clean stop" : "after a crash", m & 2 ? ", a stop meanwhile" : "");
  tdir_t d;
  tdir_new(&d, "sbfull");
  sb_make(d.path, m & 1);
  store_opts_t o;
  sb_opts(&o);
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  atomic_store(&store_test_start_nap_ms, 20);
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, true);
  atomic_store(&store_test_start_hook, sb_hook);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  for (int i = 0; i < 2000 && atomic_load(&g_sb_step) == 0; i++) usleep(1000);
  CHECK(s && atomic_load(&g_sb_step) == 1);
  if (s) {
    atomic_store(&g_io_err, ENOSPC);
    static sb_w_t w;
    memset(&w, 0, sizeof(w));
    w.s = s;
    CHECK_EQ(pthread_create(&w.t, NULL, sb_writer, &w), 0);
    usleep(50000);
    CHECK(!atomic_load(&w.done));
    atomic_store(&g_sb_hold, false);
    CHECK_EQ(pthread_join(w.t, NULL), 0);
    CHECK_EQ(w.r, -ENOSPC);
    const uint64_t t0 = now_ms();
    for (int k = 0; k < 20; k++) {
      CHECK_EQ(put_i(s, 0, 8, 5, NULL), -ENOSPC);
      CHECK_EQ(store_set_cursor(s, 4, 5, "x", 1), -ENOSPC);
      usleep(10000);
    }
    CHECK(now_ms() - t0 < 5000);
    store_start_wait(s);                                     /* (nobody waits for room) */
    CHECK(store_start_pending(s) && sb_whole(s, 0));
    store_stats_t st;
    store_stats(s, &st);
    CHECK(st.journal_state == STORE_JOURNAL_NOSPACE && st.journal_failed_unix == 0);
    CHECK(log_count(4, "the journal cannot be written: no space") == 1 && log_count(3, "failed") == 0);
    if (m & 2) {
      store_stop_commits(s);
      CHECK(store_checkpoint_clean(s) < 0);
      if (m & 1) atomic_store(&g_io_err, 0);                 /* (room again just before the close) */
      CHECK((store_close(s) == 0) == ((m & 1) != 0));
      s = NULL;
      atomic_store(&g_io_err, 0);
    } else {
      atomic_store(&g_io_err, 0);
      for (int i = 0; i < 40000 && store_start_pending(s); i++) usleep(1000);
      CHECK(!store_start_pending(s) && log_count(5, "the journal is written again") == 1);
      store_stats(s, &st);
      CHECK_EQ(st.journal_state, STORE_JOURNAL_OK);
      CHECK_EQ(put_i(s, 0, 8, 5, NULL), 0);
      CHECK_EQ(store_commit(s), 0);
      check_consistent(s, "room again after a start on a full disk");
      CHECK(sb_whole(s, 10));
      CHECK_EQ(store_close(s), 0);
      s = NULL;
    }
  }
  atomic_store(&store_test_start_hook, NULL);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    store_stats_t st;
    store_stats(s, &st);
    CHECK(sb_whole(s, 10) && !st.recovery.rebuilt && (m == 2 || st.recovery.was_clean) && (m & 2 || verify_i(s, 0, 8, 5)));
    check_consistent(s, "the start after a full disk");
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_start_nap_ms, 0);
  tdir_free(&d);
}

static void *sb_release(void *arg) {
  usleep(200000);
  (void)arg;
  atomic_store(&g_sb_hold, false);
  return NULL;
}
/* a stop, and a close, while it runs: it is left, the writer that waits is refused, and the clean checkpoint is whole */
static void test_start_stop(void) {
  printf("[a stop and a close during the checkpoint of the start]\n");
  for (int m = 0; m < 4; m++) {                              /* (bit 0: after a clean stop; bit 1: a close with no stop before it) */
    tdir_t d;
    tdir_new(&d, "sbstop");
    sb_make(d.path, m & 1);
    store_opts_t o;
    sb_opts(&o);
    store_t *s = NULL;
    atomic_store(&g_sb_step, 0);
    atomic_store(&g_sb_hold, true);
    atomic_store(&store_test_start_hook, sb_hook);
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) { tdir_free(&d); continue; }
    pthread_t rel;
    static sb_w_t w;
    memset(&w, 0, sizeof(w));
    w.s = s;
    CHECK_EQ(pthread_create(&rel, NULL, sb_release, NULL), 0);
    if (!(m & 2)) {
      CHECK_EQ(pthread_create(&w.t, NULL, sb_writer, &w), 0);
      usleep(50000);
      store_stop_commits(s);
      CHECK_EQ(pthread_join(w.t, NULL), 0);
      CHECK_EQ(w.r, -ECANCELED);
      CHECK(store_start_pending(s) && sb_whole(s, 0));       /* (left: no session was begun) */
      const uint64_t sum = dir_sum(d.path);
      CHECK_EQ(put_i(s, 0, 8, 5, NULL), -ECANCELED);
      CHECK_EQ(store_set_cursor(s, 4, 5, "x", 1), -ECANCELED);
      CHECK_EQ(store_checkpoint(s), -ECANCELED);
      CHECK(store_commit(s) < 0);
      CHECK(dir_sum(d.path) == sum);                          /* (not an octet, nor of the image, which is written ahead of its record) */
      CHECK_EQ(store_checkpoint_clean(s), 0);
      CHECK(!store_start_pending(s));
      if (m == 0) CHECK_EQ(put_i(s, 0, 8, 5, NULL), 0);      /* (a straggler after the clean checkpoint: as after any) */
    }
    CHECK_EQ(store_close(s), 0);
    CHECK_EQ(pthread_join(rel, NULL), 0);
    s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (s) {
      store_stats_t st;
      store_stats(s, &st);
      CHECK(st.recovery.was_clean && !st.recovery.rebuilt && sb_whole(s, 10));
      check_consistent(s, "a stop during the start");
      CHECK_EQ(store_close(s), 0);
    }
    atomic_store(&store_test_start_hook, NULL);
    tdir_free(&d);
  }
}

/* kill -9 before each write and each sync of a start and of the first writes after it (io), or at each crash point: the next start has a whole store, with every write that a commit acknowledged.  Every third time that
 * start is killed at the same step too, and every fifth time the host was started anew meanwhile (the derived tables are made again) */
static int sb_child(const char *path, long n, bool io, uint64_t boot, _Atomic uint32_t *acked) {
  fflush(stdout);
  const pid_t pid = fork();
  if (pid == 0) {
    const int fd = open(path, O_RDONLY | O_DIRECTORY);
    store_opts_t o;
    sb_opts(&o);
    o.boot_id = boot;
    store_t *s = NULL;
    if (io) atomic_store(&g_io_kill, n);
    else store_test_crash_countdown = n;
    if (fd < 0 || store_open(fd, &o, &s) != 0) _exit(10);
    if (!sb_whole(s, 8)) _exit(11);
    for (uint32_t i = 0; i < 8; i++) {
      if (put_i(s, 0, i, 5, NULL) != 0) _exit(12);
      if (store_commit(s) != 0) _exit(13);
      if (acked) atomic_store(acked, i + 1);
    }
    if (store_checkpoint(s) != 0) _exit(14);
    if (UNDER_TSAN) (void)store_close(s);                      /* (else the thread of the start, which has ended, is a leak) */
    _exit(0);
  }
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid);
  if (WIFEXITED(st) && WEXITSTATUS(st) != 0) { printf("  the start that was to be killed at step %ld ended with %d\n", n, WEXITSTATUS(st)); g_failed++; }
  return WIFSIGNALED(st) ? 1 : 0;
}
static void test_start_kill(bool clean, bool io) {
  _Atomic uint32_t *const acked = mmap(NULL, sizeof(*acked), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  CHECK(acked != MAP_FAILED);
  if (acked == MAP_FAILED) return;
  int kills = 0, part = 0;
  long n = 1;
  const long all = store_long() ? 2000 : 48;                  /* (each step up to here, then every seventh) */
  for (; n < 2000; n += n < all ? 1 : 7) {
    tdir_t d;
    tdir_new(&d, "sbkill");
    sb_make(d.path, clean);
    atomic_store(acked, 0);
    const int k = sb_child(d.path, n, io, 42, acked);
    kills += k;
    uint32_t a = atomic_load(acked);
    if (k && n % 3 == 0) {
      atomic_store(acked, 0);
      (void)sb_child(d.path, n, io, 42, acked);
      if (atomic_load(acked) > a) a = atomic_load(acked);
    }
    if (a) part++;
    store_opts_t o;
    sb_opts(&o);
    o.boot_id = n % 5 == 0 ? 43 : 42;
    store_t *s = NULL;
    const int r = store_open(d.fd, &o, &s);
    bool ok = r == 0 && s && sb_whole(s, 8);
    for (uint32_t i = 0; ok && i < a; i++) ok = verify_i(s, 0, i, 5);
    if (!ok) { printf("  [FAIL] killed at step %ld (%u writes acknowledged): open %d, or not whole\n", n, a, r); g_failed++; }
    g_checks++;
    if (s) {
      check_consistent(s, "a kill in the start");
      CHECK_EQ(put_i(s, 0, 9, 1 + 1, NULL), 0);
      CHECK_EQ(store_close(s), 0);
    }
    tdir_free(&d);
    if (!k) break;
  }
  printf("[kill -9 in the start behind the open, %s, before each %s: %d kills, %d of them after a write was acknowledged]\n", clean ? "after a clean stop" : "after a crash", io ? "write and sync" : "crash point", kills, part);
  CHECK(n < 2000 && kills >= 6 && part > 0);
  munmap((void *)acked, sizeof(*acked));
}

/* ---- a power loss (0.8) ----
 * Every successful fsync() of the process keeps what is durable then: the bytes of a file, the names of the directory (sh_sync()).  A store that was closed, or whose process ended without a close, is started once or
 * twice on the same boot, and each process is killed before a random write, sync, truncate or unlink: of the start, of the first writes, of a checkpoint that runs beside them, or of the one of a close.  (In the last
 * parts every write and sync of the last start fails instead.)  Then the power goes: the image has what was durable, and of what was written since each page of 4 KiB, each name and each removal with a chance of 0, 10, 50,
 * 90 or 100 percent.  It is opened as after a boot: every acknowledged write, the cursor and every zone have to be there.  A zone whose last write was not acknowledged may lose its image, not be gone.
 * A seed fixes the choices, not the times of the threads: a fault shows in a share of the runs, not always in the same one.  KARIDNS_STORE_POWER_RUNS: the runs of the first part (the others a half), KARIDNS_STORE_POWER_SEED:
 * the first seed */
#if IO_STEPS
static char g_sh[700], g_shdir[700];                       /* where the durable bytes are kept, and of which directory ("": nothing is kept) */
static pthread_mutex_t g_shmu = PTHREAD_MUTEX_INITIALIZER;
static void io_trace(int fd, bool sync) {
  struct stat st, s2;
  if (!atomic_load(&g_tr_on) || fstat(fd, &st) != 0) return;
  pthread_mutex_lock(&g_trmu);
  if (g_ntr < (int)(sizeof(g_tr) / sizeof(g_tr[0]))) {
    g_tr[g_ntr].sync = sync;
    snprintf(g_tr[g_ntr].name, sizeof(g_tr[0].name), "%s", S_ISDIR(st.st_mode) ? "." : "?");
    DIR *d = S_ISDIR(st.st_mode) ? NULL : opendir(g_trdir);
    for (struct dirent *e; d && (e = readdir(d)) != NULL;)
      if (fstatat(dirfd(d), e->d_name, &s2, 0) == 0 && s2.st_ino == st.st_ino) snprintf(g_tr[g_ntr].name, sizeof(g_tr[0].name), "%.23s", e->d_name);
    if (d) closedir(d);
    g_ntr++;
  }
  pthread_mutex_unlock(&g_trmu);
}
static void sh_copy(const char *from, const char *to) {
  const int a = open(from, O_RDONLY), b = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  static char buf[65536];
  for (ssize_t n; a >= 0 && b >= 0 && (n = read(a, buf, sizeof(buf))) > 0;) if (write(b, buf, (size_t)n) != n) abort();
  if (a >= 0) close(a);
  if (b >= 0) close(b);
}
static void sh_sync(int fd) {
  struct stat st, s2;
  if (!g_sh[0] || fstat(fd, &st) != 0) return;
  char p[1024], q[1024];
  pthread_mutex_lock(&g_shmu);
  DIR *d = opendir(g_shdir);
  if (d && S_ISDIR(st.st_mode)) {
    snprintf(q, sizeof(q), "%s/list.new", g_sh);
    FILE *f = fopen(q, "w");
    for (struct dirent *e; f && (e = readdir(d)) != NULL;) {
      snprintf(p, sizeof(p), "%s/%s", g_shdir, e->d_name);
      if (e->d_name[0] == '.' || lstat(p, &s2) != 0) continue;
      fprintf(f, "%llu %s\n", (unsigned long long)s2.st_ino, e->d_name);
      snprintf(q, sizeof(q), "%s/cur.%llu", g_sh, (unsigned long long)s2.st_ino);
      (void)!link(p, q);
    }
    if (f) fclose(f);
    snprintf(q, sizeof(q), "%s/list.new", g_sh);
    snprintf(p, sizeof(p), "%s/list", g_sh);
    (void)rename(q, p);
  } else if (d) {
    snprintf(q, sizeof(q), "%s/cur.%llu", g_sh, (unsigned long long)st.st_ino);      /* (a link of the file: it may have lost its name) */
    bool have = lstat(q, &s2) == 0;
    for (struct dirent *e; !have && (e = readdir(d)) != NULL;) {
      snprintf(p, sizeof(p), "%s/%s", g_shdir, e->d_name);
      if (lstat(p, &s2) == 0 && s2.st_ino == st.st_ino) have = link(p, q) == 0;
    }
    if (have) {
      snprintf(p, sizeof(p), "%s/syn.new", g_sh);
      sh_copy(q, p);
      snprintf(q, sizeof(q), "%s/syn.%llu", g_sh, (unsigned long long)st.st_ino);
      (void)rename(p, q);
    }
  }
  if (d) closedir(d);
  pthread_mutex_unlock(&g_shmu);
}
/* one file of the image: its durable bytes, and each page that was written since with a chance of pct */
static void sh_mix(uint64_t ino, const char *cur, const char *to, int pct) {
  char p[1024];
  snprintf(p, sizeof(p), "%s/syn.%llu", g_sh, (unsigned long long)ino);
  const int a = open(p, O_RDONLY), c = open(cur, O_RDONLY), b = open(to, O_RDWR | O_CREAT | O_TRUNC, 0600);
  struct stat sa = { 0 }, sc = { 0 };
  if (a >= 0) fstat(a, &sa);
  if (c >= 0) fstat(c, &sc);
  const off_t n = c >= 0 && (pct == 100 || rand() % 100 < (a < 0 ? pct : 50)) ? sc.st_size : sa.st_size;
  for (off_t o = 0; o < n; o += 4096) {
    char x[4096] = { 0 }, y[4096] = { 0 };
    if (a >= 0) (void)!pread(a, x, sizeof(x), o);
    if (c >= 0 && o < sc.st_size) (void)!pread(c, y, sizeof(y), o);
    else memcpy(y, x, sizeof(y));
    const size_t k = n - o < 4096 ? (size_t)(n - o) : sizeof(x);
    if (write(b, memcmp(x, y, sizeof(x)) != 0 && rand() % 100 < pct ? y : x, k) != (ssize_t)k) abort();
  }
  if (a >= 0) close(a);
  if (c >= 0) close(c);
  close(b);
}
static void sh_image(const char *out, int pct) {
  char p[1024], q[1024], line[600], nm[500];
  unsigned long long ino;
  struct stat s2;
  mkdir(out, 0700);
  snprintf(p, sizeof(p), "%s/list", g_sh);
  FILE *f = fopen(p, "r");
  while (f && fgets(line, sizeof(line), f)) {
    if (sscanf(line, "%llu %499s", &ino, nm) != 2) continue;
    snprintf(q, sizeof(q), "%s/%s", g_shdir, nm);
    if (!(lstat(q, &s2) == 0 && s2.st_ino == ino) && rand() % 100 < pct) continue;      /* (removed, or made anew, and that is on the disk) */
    snprintf(p, sizeof(p), "%s/cur.%llu", g_sh, ino);
    snprintf(q, sizeof(q), "%s/%s", out, nm);
    sh_mix(ino, p, q, pct);
  }
  if (f) fclose(f);
  DIR *d = opendir(g_shdir);                                          /* (the names made since) */
  for (struct dirent *e; d && (e = readdir(d)) != NULL;) {
    if (e->d_name[0] == '.' || rand() % 100 >= pct) continue;
    snprintf(p, sizeof(p), "%s/%s", g_shdir, e->d_name);
    snprintf(q, sizeof(q), "%s/%s", out, e->d_name);
    if (access(q, F_OK) != 0 && lstat(p, &s2) == 0) sh_mix(s2.st_ino, p, q, pct);
  }
  if (d) closedir(d);
}
enum { PW_SHIFT = 40 };                                    /* zones beyond SB_N that are written again and again: the segments fill, and the cleaner has work */
typedef struct {
  _Atomic uint32_t acked;                                  /* the zones below have version 5, and that was acknowledged */
  _Atomic uint32_t cur;                                    /* the zone that was being written last (of this start) */
  _Atomic bool started;                                    /* the checkpoint of this start was over: what it replayed is durable, with its images */
  _Atomic bool open_puts;                                  /* zones got a version since that nobody committed */
} pw_shm_t;
/* zones that are whole get another version, which nobody commits */
static void pw_puts(store_t *s, pw_shm_t *m) {
  atomic_store(&m->open_puts, true);
  for (uint32_t i = 8; i < 48; i++) if (put_i(s, 0, i, 9, NULL) != 0) _exit(15);
}
static void pw_child(const char *path, bool behind, int err, long step, bool brief, long late, pw_shm_t *m) {
  const int fd = open(path, O_RDONLY | O_DIRECTORY);
  store_opts_t o;
  sb_opts(&o);
  o.start_behind = behind;
  if (brief) o.sync_interval_ms = 3600000;                   /* (no commit but the one of a checkpoint) */
  else o.checkpoint_interval_ms = 30;
  store_t *s = NULL;
  if (err) { atomic_store(&g_io_err, err); alarm(20); }
  else if (!late) atomic_store(&g_io_kill, step);
  if (store_open(fd, &o, &s) != 0) _exit(err ? 0 : 10);
  if (err) {
    usleep(1000 * (100 + (useconds_t)(rand() % 1500)));
    for (uint32_t i = 0; i < 4; i++) (void)put_i(s, 0, i, 5, NULL);
    (void)store_tick(s);
    for (uint32_t i = 0; i < SB_N; i++) if (!verify_i(s, 0, i, UINT64_MAX)) _exit(11);
    kill(getpid(), SIGKILL);
  }
  store_start_wait(s);
  atomic_store(&m->started, true);
  for (uint32_t i = 0; i < 8 && !brief; i++) {
    atomic_store(&m->cur, i);
    if (put_i(s, 0, i, 5, NULL) != 0) _exit(12);
    for (uint32_t x = 0; x < 12; x++) if (put_i(s, 0, SB_N + (i * 12 + x) % PW_SHIFT, 3 + i, NULL) != 0) _exit(13);
    if (i % 3 == 1) (void)store_compact(s, UINT64_MAX, false, NULL);
    if (store_commit(s) != 0) _exit(14);
    if (atomic_load(&m->acked) < i + 1) atomic_store(&m->acked, i + 1);
  }
  /* ... and then a checkpoint takes them: a fuzzy one, or that of the close */
  pw_puts(s, m);
  if (late) atomic_store(&g_io_kill, late);
  if (step % 2) (void)store_checkpoint(s);
  (void)store_close(s);
  _exit(0);
}
static bool pw_whole(const char *dir, pw_shm_t *m, const char **why) {
  const uint32_t acked = atomic_load(&m->acked), cur = atomic_load(&m->cur);
  const bool images = atomic_load(&m->started) && !atomic_load(&m->open_puts);
  const int fd = open(dir, O_RDONLY | O_DIRECTORY);
  store_opts_t o;
  sb_opts(&o);
  o.boot_id = 43;
  store_t *s = NULL;
  bool ok = store_open(fd, &o, &s) == 0 && s, v = false;
  uint64_t c = 0;
  *why = "it does not open";
  for (uint32_t i = 0; ok && i < SB_N; i++) {
    *why = "an acknowledged write";
    if (i < acked) ok = verify_i(s, 0, i, 5);
    else { *why = "a zone is gone"; ok = find_i(s, 0, i) != STORE_NONE; }
    if (ok && images && i != cur) { *why = "an image that the start had taken over"; ok = verify_i(s, 0, i, UINT64_MAX); }
  }
  if (ok) { *why = "the cursor"; ok = store_get_cursor(s, 3, &v, &c, NULL, NULL) == 0 && v && c == 77; }
  if (ok) { *why = "store_check"; store_check_report_t rep; ok = store_check(s, &rep) == 0 || strstr(rep.first_error, "image read"); }      /* (an image that was not acknowledged) */
  if (s) (void)store_close(s);
  close(fd);
  return ok;
}
static void test_power_loss(bool behind, int err, int runs) {
  const char *const from = getenv("KARIDNS_STORE_POWER_SEED");
  pw_shm_t *const m = mmap(NULL, sizeof(*m), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  CHECK(m != MAP_FAILED);
  if (m == MAP_FAILED) return;
  int bad = 0, kills = 0, wrote = 0;
  for (int k = 0; k < runs; k++) {
    const unsigned seed = (unsigned)k + (from ? (unsigned)atoi(from) : 0);
    srand(seed * 7919u + (unsigned)err * 3u + 1u);
    tdir_t d, sh, im;
    tdir_new(&d, "pwd");
    tdir_new(&sh, "pws");
    tdir_new(&im, "pwi");
    snprintf(g_shdir, sizeof(g_shdir), "%s", d.path);
    snprintf(g_sh, sizeof(g_sh), "%s", sh.path);
    const bool clean = rand() % 4 == 0;
    sb_make(d.path, clean);
    atomic_store(&m->acked, 0);
    if (!clean && rand() % 2) {                              /* (the process that ends without a close leaves changes that it did not commit) */
      fflush(stdout);
      const pid_t pid = fork();
      if (pid == 0) {
        const int fd = open(d.path, O_RDONLY | O_DIRECTORY);
        store_opts_t o;
        sb_opts(&o);
        o.start_behind = false;
        o.sync_interval_ms = 3600000;
        store_t *s = NULL;
        if (store_open(fd, &o, &s) != 0) _exit(10);
        pw_puts(s, m);
        _exit(0);
      }
      int st = 0;
      CHECK(waitpid(pid, &st, 0) == pid && st == 0);
    }
    const int starts = 1 + (rand() % 4 != 0);
    for (int n = 0; n < starts; n++) {
      const bool last = n == starts - 1;
      const bool brief = rand() % 2;
      const long step = 1 + rand() % (n ? 24 : brief ? 220 : 90), late = brief && last && rand() % 2 ? 1 + rand() % 18 : 0;      /* (late: in the checkpoint at the end) */
      atomic_store(&m->started, false);
      atomic_store(&m->open_puts, false);
      atomic_store(&m->cur, UINT32_MAX);
      const unsigned r = (unsigned)rand();
      fflush(stdout);
      const pid_t pid = fork();
      if (pid == 0) { srand(r); pw_child(d.path, behind, last ? err : 0, step, brief, late, m); }
      int st = 0;
      CHECK(waitpid(pid, &st, 0) == pid);
      if (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) kills++;
      else if (st != 0) { printf("  [FAIL] seed %u, start %d ended with %x\n", seed, n, st); g_failed++; }
    }
    wrote += atomic_load(&m->acked) != 0;
    const int pct = (const int[]){ 0, 100, 50, 10, 90 }[rand() % 5];
    char out[700];
    snprintf(out, sizeof(out), "%s/x", im.path);
    sh_image(out, pct);
    g_sh[0] = '\0';
    const char *why;
    g_checks++;
    if (!pw_whole(out, m, &why)) {
      bad++;
      if (bad <= 5) printf("  [FAIL] seed %u (%s, %d start(s), %d percent of what was not synced, %u acknowledged): %s\n", seed, clean ? "closed" : "ended without a close", starts, pct, atomic_load(&m->acked), why);
    }
    tdir_free(&d);
    tdir_free(&sh);
    rm_rf(out);
    tdir_free(&im);
  }
  printf("[a power loss after a kill -9, %s%s: %d runs, %d kills, %d after a write was acknowledged, %d stores that are not whole]\n", behind ? "the checkpoint of the start behind the open" : "in the open",
         err == EIO ? ", EIO in the last start" : err == ENOSPC ? ", a full disk in the last start" : "", runs, kills, wrote, bad);
  g_failed += bad;
  munmap((void *)m, sizeof(*m));
}
#else
static void test_power_loss(bool behind, int err, int runs) { (void)behind; (void)err; (void)runs; }
#endif

/* The same as an order: before the first page of a table, the start syncs what the process before it left: the superblock copy that is in force, settings.dat, the segments and the journal files, and the directory between
 * them (replay_sync()).  By the thread, in the open, or, when a stop comes during the start, by the clean checkpoint */
static void test_start_order(int how) {
  if (!IO_STEPS) return;
  static const char *const names[] = { "behind the open", "in the open", "left by a stop: the clean checkpoint" };
  printf("[what an earlier process did not sync is synced before the tables are written: %s]\n", names[how]);
  tdir_t d;
  tdir_new(&d, "sbord");
  sb_make(d.path, false);
  char p[700];
  snprintf(p, sizeof(p), "%s/settings.dat", d.path);
  const int f = open(p, O_WRONLY | O_CREAT, 0600);
  CHECK(f >= 0 && write(f, "text", 4) == 4 && close(f) == 0);
  store_opts_t o;
  sb_opts(&o);
  o.start_behind = how != 1;
  store_t *s = NULL;
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, how == 2);
  atomic_store(&store_test_start_hook, sb_hook);
  g_ntr = 0;
  snprintf(g_trdir, sizeof(g_trdir), "%s", d.path);
  atomic_store(&g_tr_on, true);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s && how == 2) {
    store_stop_commits(s);
    atomic_store(&g_sb_hold, false);
    CHECK_EQ(store_checkpoint_clean(s), 0);
  }
  store_start_wait(s);
  atomic_store(&g_tr_on, false);
  int table = -1, dirs = -1, last_seg = -1, first_jrn = -1, njrn = 0, super = -1, sets = -1;
  for (int i = 0; i < g_ntr && table < 0; i++) {
    const char *const n = g_tr[i].name;
    if (!g_tr[i].sync) {
      if (strncmp(n, "zt.", 3) == 0 || strncmp(n, "zc.", 3) == 0 || strncmp(n, "nx.", 3) == 0 || strncmp(n, "ix.", 3) == 0 || strncmp(n, "sx.", 3) == 0) table = i;
      continue;
    }
    if (strcmp(n, ".") == 0) { if (last_seg >= 0 && first_jrn < 0) dirs = i; }
    else if (strncmp(n, "seg.", 4) == 0) last_seg = i;
    else if (strncmp(n, "jrn.", 4) == 0) { if (first_jrn < 0) first_jrn = i; njrn++; }
    else if (strncmp(n, "super.", 6) == 0) super = i;
    else if (strcmp(n, "settings.dat") == 0) sets = i;
  }
  CHECK(super >= 0 && sets >= 0 && last_seg >= 0 && dirs > last_seg && first_jrn > dirs && njrn >= 2 && table > first_jrn);      /* (the journal that was replayed, and the one of this session) */
  if (g_failed) for (int i = 0; i < g_ntr && i < 40; i++) printf("    %s %s\n", g_tr[i].sync ? "sync " : "write", g_tr[i].name);
  atomic_store(&store_test_start_hook, NULL);
  if (s) CHECK_EQ(store_close(s), 0);
  tdir_free(&d);
}

/* ---- the thread of the checkpoint of the start, and what an operator is told ---- */
static void test_start_told(void) {
  printf("[the checkpoint of the start that takes long is said, and its thread is joined]\n");
  tdir_t d;
  tdir_new(&d, "sbtold");
  sb_make(d.path, true);
  store_opts_t o;
  sb_opts(&o);
  o.log = log_cb;
  log_clear();
  store_t *s = NULL;
  atomic_store(&store_test_start_say_ms, 200);
  atomic_store(&g_sb_step, 0);
  atomic_store(&g_sb_hold, true);
  atomic_store(&store_test_start_hook, sb_hook);
  CHECK_EQ(store_open(d.fd, &o, &s), 0);
  if (s) {
    CHECK_EQ(store_tick(s), 0);
    CHECK_EQ(log_count(4, "has been running for"), 0);
    usleep(300000);
    for (int i = 0; i < 5; i++) CHECK_EQ(store_tick(s), 0);
    CHECK_EQ(log_count(4, "has been running for"), 1);
    store_stats_t st;
    store_stats(s, &st);
    CHECK(store_start_running_ms(s) >= 300 && st.start_running_ms >= 300);
    usleep(1200000);
    for (int i = 0; i < 5; i++) CHECK_EQ(store_tick(s), 0);
    CHECK_EQ(log_count(4, "has been running for"), 2);
    atomic_store(&g_sb_hold, false);
    store_start_wait(s);
    CHECK(store_start_running_ms(s) == -1);
    for (int i = 0; i < 2000 && store_test_start_joinable(s); i++) usleep(1000);
    CHECK(!store_test_start_joinable(s));                     /* (by the commit thread, not at the close) */
    store_stats(s, &st);
    CHECK(st.start_running_ms == 0 && log_count(5, "the checkpoint of the start took") == 1);
    CHECK_EQ(store_close(s), 0);
  }
  atomic_store(&store_test_start_say_ms, 0);
  atomic_store(&store_test_start_hook, NULL);
  tdir_free(&d);
}

/* readers and writers while it runs (for TSan), and an open and close at once */
static _Atomic bool g_sb_stop;
static _Atomic int g_sb_nr;
static void *sb_reader(void *arg) {
  store_t *s = arg;
  const bool ticker = atomic_fetch_add(&g_sb_nr, 1) == 0;      /* (one thread ticks, as in the server) */
  uint64_t bad = 0;
  for (uint32_t i = 0; !atomic_load(&g_sb_stop); i = (i + 1) % SB_N) {
    if (i >= 8 && !verify_i(s, 0, i, 1 + (i & 1))) bad++;
    if (i % 32 == 0) {
      store_stats_t st;
      store_stats(s, &st);
      bool v = false;
      uint64_t c = 0;
      if (store_get_cursor(s, 3, &v, &c, NULL, NULL) != 0 || !v || c != 77) bad++;
      if (store_view_add(s, "other") != 1) bad++;
      if (ticker) (void)store_tick(s);
    }
  }
  return (void *)(uintptr_t)bad;
}
static void test_start_conc(void) {
  const int rounds = UNDER_TSAN || UNDER_ASAN ? 12 : 40;
  printf("[readers and writers during the checkpoint of the start: %d starts]\n", rounds);
  tdir_t d;
  tdir_new(&d, "sbconc");
  sb_make(d.path, false);
  for (int k = 0; k < rounds; k++) {
    store_opts_t o;
    sb_opts(&o);
    store_t *s = NULL;
    CHECK_EQ(store_open(d.fd, &o, &s), 0);
    if (!s) break;
    if (k % 4 != 3) {
      pthread_t r[3];
      atomic_store(&g_sb_stop, false);
      atomic_store(&g_sb_nr, 0);
      for (int i = 0; i < 3; i++) CHECK_EQ(pthread_create(&r[i], NULL, sb_reader, s), 0);
      for (uint32_t i = 0; i < 8; i++) CHECK_EQ(put_i(s, 0, i, 5, NULL), 0);
      CHECK_EQ(store_commit(s), 0);
      usleep(20000);
      atomic_store(&g_sb_stop, true);
      for (int i = 0; i < 3; i++) {
        void *bad = NULL;
        CHECK_EQ(pthread_join(r[i], &bad), 0);
        CHECK(bad == NULL);
      }
    }
    CHECK_EQ(store_close(s), 0);
  }
  tdir_free(&d);
}

int main(void) {
  const char *base = getenv("KARIDNS_STORE_TESTDIR");
  snprintf(g_base, sizeof(g_base), "%s/store_test.%d", base && *base ? base : ".", (int)getpid());
  rm_rf(g_base);
  if (mkdir(g_base, 0700) != 0) { perror("mkdir base"); return 2; }
  bool big = getenv("KARIDNS_STORE_BIG") && getenv("KARIDNS_STORE_BIG")[0] == '1';
  int iters = store_long() ? 200 : 75;                    /* (every 25 iterations the loop starts on a new store: three stores of kills in the default run) */
  if (getenv("KARIDNS_STORE_KILL_ITERS")) iters = atoi(getenv("KARIDNS_STORE_KILL_ITERS"));
  if (UNDER_TSAN && !getenv("KARIDNS_STORE_KILL_ITERS")) iters = 25;
  uint32_t n = UNDER_ASAN || UNDER_TSAN ? 100000 : 100000;
  setvbuf(stdout, NULL, _IOLBF, 0);
  printf("test_store: base %s\n", g_base);

  g_verbose = getenv("KARIDNS_STORE_VERBOSE") != NULL;
  const char *cases = getenv("KARIDNS_STORE_CASES");      /* comma-less filter: run only the cases whose tag occurs in it */
#define WANT(tag) (!cases || strstr(cases, tag))
  if (WANT("prim")) test_primitives();
  if (WANT("basic")) { test_basic(STORE_MODE_MAP); test_basic(STORE_MODE_COPY); }
  if (WANT("views")) test_views_full();
  if (WANT("commit")) test_commit_and_rotation();
  if (WANT("churn")) test_churn();
  if (WANT("unclean")) test_unclean_small();
  if (WANT("scale")) {
    test_scale(n, false, STORE_MODE_MAP);
    test_scale(n / 4, true, STORE_MODE_COPY);
    if (big) test_scale(1000000, true, STORE_MODE_MAP);
  }
  if (WANT("scalecopy")) { test_scale(n / 4, false, STORE_MODE_COPY); test_scale(n / 4, true, STORE_MODE_MAP); }
  if (WANT("damage")) test_damage_cells();
  if (WANT("repair")) test_repair();
  if (WANT("super")) { test_superblock_damage(); test_creation_cut(); test_creation_proof(); test_odd_files_starts(); }
  if (WANT("start")) {
    test_start_behind(true); test_start_behind(false);
    test_start_fails(true); test_start_fails(false);
    for (long n = 1; n <= 3; n++) { test_start_no_fd(n, true); test_start_no_fd(n, false); }
    for (int m = 0; m < 4; m++) test_start_full(m);
    test_start_stop();
    test_start_told();
    for (int how = 0; how < 3; how++) test_start_order(how);
    test_start_kill(true, false); test_start_kill(false, false);
    if (IO_STEPS) { test_start_kill(true, true); test_start_kill(false, true); }
    test_start_conc();
  }
  if (WANT("start") || WANT("power")) {
    const int runs = getenv("KARIDNS_STORE_POWER_RUNS") ? atoi(getenv("KARIDNS_STORE_POWER_RUNS")) : store_long() ? 400 : 120;
    test_power_loss(true, 0, runs);
    test_power_loss(false, 0, runs / 2);
    test_power_loss(true, EIO, runs / 4);
    test_power_loss(true, ENOSPC, runs / 4);
  }
  if (WANT("forge")) { test_forged_superblock(); test_forged_journal(); test_free_list_head(); }
  if (WANT("vis")) test_visibility();
  if (WANT("reuse")) test_reuse_after_grace();
  if (WANT("stopc")) test_stop_commits();
  if (WANT("nosleep")) test_reader_nosleep();
  if (WANT("nofault")) test_reader_nofault();
  if (WANT("review")) test_review_fixes();
  if (WANT("growfail")) test_growth_sync_fails();
  if (WANT("cleanck")) { test_clean_checkpoint(); test_clean_then_growth(); }
  if (WANT("zcgrow")) test_zc_grow_fail();
  if (WANT("full")) test_disk_full();
  if (WANT("stage")) test_stage();
  if (WANT("compact")) { test_compact(STORE_MODE_MAP); test_compact(STORE_MODE_COPY); test_compact_nomem(); test_compact_pinned(); test_compact_tick(); test_compact_open_segment(false); test_compact_open_segment(true); test_nx_reclaim(); }
  if (WANT("space")) { test_space(STORE_MODE_MAP); test_space(STORE_MODE_COPY); test_append_fault(); }
  if (WANT("xfrw")) test_xfr_writers();
  if (WANT("xfrbig")) test_xfr_big();
  if (WANT("scrub")) { test_scrub(STORE_MODE_MAP); test_scrub(STORE_MODE_COPY); test_scrub_tick(); }
  if (WANT("opendef")) test_open_defaults();
  if (WANT("errring")) { test_err_ring(); test_err_index(); }
  if (WANT("badimg")) test_bad_image_hook();
  if (WANT("raclose")) test_readahead_close();
  if (WANT("resident")) { test_resident(STORE_MODE_MAP); test_resident(STORE_MODE_COPY); test_image_residency_bits(); test_image_residency_no_slot(); test_hot_list(); }
  else if (WANT("imgbits")) test_image_residency_bits();               /* (the image bitmaps alone: loops of the test under load) */
  if (WANT("resident") || WANT("mcrestart")) test_image_residency_mincore_restart();
  if (WANT("rbuf")) test_rbuf();
  if (WANT("align")) test_align();
  if (WANT("smallfs") && getenv("KARIDNS_STORE_SMALLFS")) test_smallfs(getenv("KARIDNS_STORE_SMALLFS"));
  if (WANT("zfs") && getenv("KARIDNS_STORE_ZFS_128K")) test_zfs_dir(getenv("KARIDNS_STORE_ZFS_128K"), true, "128K dataset");
  if (WANT("zfs") && getenv("KARIDNS_STORE_ZFS_16K")) test_zfs_dir(getenv("KARIDNS_STORE_ZFS_16K"), false, "16K dataset");
  if (WANT("openbench") && getenv("KARIDNS_STORE_OPENBENCH")) test_open_bench(strtoull(getenv("KARIDNS_STORE_OPENBENCH"), NULL, 10));
  if (WANT("group")) { test_group_commit(STORE_MODE_MAP); test_group_commit(STORE_MODE_COPY); test_group_journal(); }
  if (WANT("kill")) test_kill_loop(iters, 0);
  if (WANT("kgrp")) test_kill_loop(UNDER_TSAN ? 25 : 50, 2);
  if (WANT("nowait")) { test_no_wait_in_lock(STORE_MODE_MAP); test_no_wait_in_lock(STORE_MODE_COPY); test_growth_catchup(); test_retire_after_unlock(); }
  if (WANT("ixwait")) { test_reserve_survives_growth(); test_index_wait(); }
  if (WANT("jbound")) { test_journal_bound(STORE_MODE_MAP); test_journal_bound(STORE_MODE_COPY); }
  if (WANT("jboost")) { test_journal_boost(); test_journal_boost_crash(); test_ckpt_due_again(); }
  if (WANT("kfz")) test_kill_loop(UNDER_TSAN ? 25 : 50, 3);
  if (WANT("kgrow")) test_kill_loop(UNDER_TSAN ? 20 : 50, 4);
  if (WANT("ahead")) { test_ahead_tables(); test_ahead_segments(STORE_MODE_MAP); test_ahead_segments(STORE_MODE_COPY); test_ahead_crash(STORE_MODE_MAP); test_ahead_crash(STORE_MODE_COPY); }
  if (WANT("kjsw")) { test_kill_loop(UNDER_TSAN ? 20 : 50, 5); test_commit_switch(); }
  if (WANT("kjr")) test_kill_loop(UNDER_TSAN ? 20 : 60, 6);
  if (WANT("jring")) { test_jr_ack(); test_jr_kill_after_return(); test_jr_states(true); test_jr_states(false); test_jr_rule_t(); test_jr_ring(); test_jr_space(); test_jr_multi(); test_jr_edges(); test_jr_estimate(); test_jr_partial(); test_jr_flusher_states(); test_jr_seg_pending(); test_jr_defer_more(); test_jr_group_torn(); }
  if (WANT("priv")) { test_private_tables(); test_priv_release(); test_priv_bound(); test_priv_bulk(); test_priv_conc(); }
  if (WANT("kpriv")) {                                    /* (0.7: the kill -9 loops with a bound so small that nearly every checkpoint is one for the bound and gives its pages back) */
    g_priv_max = 64u << 10;
    test_kill_loop(UNDER_TSAN ? 20 : 50, 3);
    test_bulk_kill_loop(UNDER_TSAN ? 8 : 24);
    g_priv_max = 0;
  }
  if (WANT("bulk")) {
    test_bulk_basic();
    for (int m = BK_PREFILL; m <= BK_CLEAN_CRASH; m++) test_bulk_crash(m);
    test_bulk_clean_stop();
    test_bulk_clean_stop_due();
    test_bulk_nx_rule();
    test_bulk_kill_loop(UNDER_TSAN ? 8 : 24);
  }
  if (WANT("bulk")) { test_bulk_end_retry(); test_bulk_dead_store(); }
  if (WANT("bulk") || WANT("repair")) { test_rebuild_torn_name(); test_rebuild_names(); }
  if (WANT("repair") || WANT("enomem")) test_open_enomem();
  if (WANT("ixsx")) {                                    /* (0.7: the index delta of a bulk pass and the file builder) */
    test_fence_search();
    test_dx_pass();
    test_dx_bloom_cap();
    test_dx_name_reuse();
    test_dx_end_and_stop();
    test_dx_small();
    test_fb_buckets();
    test_dx_budget();
    test_dx_hold();
    test_dx_clean_exit();
    test_bulk_end_slow();
    test_fb_wrap();
    test_fb_growth();
    test_regrow_inlock();
    test_dx_faults();
    test_dx_run_nomem();
    test_dx_kill();
  }
  if (WANT("ixsx") || WANT("conc")) test_dx_conc();
  if (WANT("reserve")) { test_reserve_sizing(); test_reserve_ceiling(false, 1024); test_reserve_ceiling(true, 1024); test_reserve_ceiling(false, 1000); test_reserve_ceiling(true, 1000); }
  if (WANT("resident")) test_table_residency();
  if (WANT("bulk") || WANT("pairs")) { test_torn_pairs(true); test_torn_pairs(false); }
  if (WANT("clk")) {
    int citers = getenv("KARIDNS_STORE_KILLC_ITERS") ? atoi(getenv("KARIDNS_STORE_KILLC_ITERS")) : (UNDER_TSAN ? 25 : store_long() ? 100 : 50);
    test_kill_loop(citers, 1);
  }
  if (WANT("cconc")) { test_compact_conc(STORE_MODE_MAP); test_compact_conc(STORE_MODE_COPY); }
  if (WANT("conc")) { test_concurrent(STORE_MODE_MAP); test_concurrent(STORE_MODE_COPY); }
#undef WANT

  rm_rf(g_base);
  printf("\ntest_store: %d checks, %d failed\n", g_checks, g_failed);
  return g_failed ? 1 : 0;
}
