/*
 * dns_db_store.c - the zone store in the server: the directory, write-through of installed zones, attach of zones that are out of memory (see dns_db_store.h).
 */
#include "dns_db_store.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#if defined(__FreeBSD__)
#include <malloc_np.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#endif
#include <openssl/sha.h>

#include "dns_db_ingest.h"
#include "dns_db_recon.h"
#include "dns_db_stream.h"
#include "dns_epoch_rcu.h"
#include "dns_log.h"
#include "dns_park.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_store_status.h"
#include "dns_utils.h"
#include "dns_said_once.h"
#include "dns_zone_image.h"
#include "dns_xfr_store.h"

#define DBS_NAME_MAX 258          /* a store name (at most STORE_NAME_MAX) with its dot and NUL: the canonical name of a zref_t */
_Static_assert(DBS_NAME_MAX >= STORE_NAME_MAX + 3, "DBS_NAME_MAX");
_Static_assert(ZREF_NAME_SIZE >= STORE_NAME_MAX + 3, "ZREF_NAME_SIZE");
#define DBS_CFGID 8                        /* 0.7 WP7b: bytes of the cursor's identity that are the hash of the view's configuration; the loader's own identity follows (at most STORE_IDENT_MAX - 8 bytes) */
#define DBS_GUARD_PCT 20u                  /* decision D7: the sweep of a pass deletes nothing when it would delete more than this share of the view's zones ... */
#define DBS_GUARD_MIN 1000u                /* ... and more than this many */


/* ------------------------------------------------------------------------------------------------------------- */
/* the directory                                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

static struct {
  int dirfd, lockfd;
} g_dir = { -1, -1 };

int db_store_dir_fd(void) { return g_dir.dirfd; }

void db_store_frontend_close(void) {
  if (g_dir.dirfd >= 0) close(g_dir.dirfd);
  if (g_dir.lockfd >= 0) close(g_dir.lockfd);
  g_dir.dirfd = g_dir.lockfd = -1;
}

/* The lock file.  The directory belongs to the user the server runs as (or to root), so that user can put anything under the name "lock" before the start: a hard link to
 * a file of root's (the start, as root, would give it to the run user), a FIFO (opening it would wait for ever), a link, a file of another user.  Nothing that is there is
 * trusted: it is opened without following a link and without waiting (O_NOFOLLOW, O_NONBLOCK), and used only when it is a plain file with one name that belongs to root
 * or to the run user; anything else loses the name (unlinkat() of the name only: what a hard link points to is not touched) and the file is made again with O_EXCL, which
 * cannot open what exists.  Only a file that this call made, or one that passed the checks above, is given to the run user (fchown() on the descriptor that was checked).
 * Returns the descriptor, or -1 with `why` filled. */
static int lock_file_open(int dfd, bool privileged, uid_t uid, gid_t gid, char *why, size_t whylen, const char *path) {
  for (int attempt = 0; attempt < 4; attempt++) {
    const int fl = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
    bool made = true;
    int fd = openat(dfd, "lock", fl | O_CREAT | O_EXCL, 0600);
    if (fd < 0 && errno == EEXIST) {
      made = false;
      fd = openat(dfd, "lock", fl);
      if (fd < 0 && errno == ENOENT) continue;                          /* (it went away between the two calls) */
    }
    if (fd >= 0) {
      struct stat st;
      uid_t owner_ok = privileged ? 0 : geteuid();
      bool fine = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
                  (made || st.st_uid == owner_ok || (privileged && uid != (uid_t)-1 && st.st_uid == uid));
      if (fine) {
        if (privileged && (uid != (uid_t)-1 || gid != (gid_t)-1) && (st.st_uid != uid || st.st_gid != gid) && fchown(fd, uid, gid) != 0) {
          snprintf(why, whylen, "cannot give the lock file in %s to the user the server runs as: %s", path, strerror(errno));
          close(fd);
          return -1;
        }
        return fd;
      }
      close(fd);
    } else if (errno != ELOOP && errno != ENXIO && errno != EMLINK) {
      snprintf(why, whylen, "cannot open the lock file in %s: %s", path, strerror(errno));
      return -1;
    }
    /* something that is not ours is under the name: the name goes, a new file is made */
    syslog(LOG_WARNING, "[Store] the lock file in %s is not a plain file of root or of the user the server runs as (a link, a FIFO, another owner); it is replaced", path);
    if (unlinkat(dfd, "lock", 0) != 0 && errno != ENOENT) {
      snprintf(why, whylen, "cannot replace the lock file in %s: %s", path, strerror(errno));
      return -1;
    }
  }
  snprintf(why, whylen, "cannot make the lock file in %s (something keeps taking its name)", path);
  return -1;
}

static bool frontend_open_path(const char *path, bool dflt, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen, int *level);

bool db_store_frontend_open(const database_config_t *db, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen) {
  if (msg && msglen) msg[0] = '\0';
  db_store_frontend_close();
  bool dflt = false;
  const char *path = db_store_dir_of(db, &dflt);
  if (!path) return true;                                       /* no database block, or `store none;` */
  return frontend_open_path(path, dflt, privileged, uid, gid, msg, msglen, NULL);
}

bool db_store_frontend_open_cfg(const server_config_t *cfg, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen, int *level) {
  if (msg && msglen) msg[0] = '\0';
  if (level) *level = LOG_NOTICE;
  db_store_frontend_close();
  bool dflt = false, soft = false;
  const char *path = db_store_dir_cfg(cfg, &dflt, &soft);
  if (!path) return true;                                       /* no store wanted, or `store none;` / `zone-store none;` */
  if (frontend_open_path(path, dflt, privileged, uid, gid, msg, msglen, level)) return true;
  if (!soft) return false;
  /* D1: a zone-store of a server without a database block that cannot be used is not fatal: the secondaries are kept in memory only, as before 0.7 */
  char why[512];
  snprintf(why, sizeof(why), "%s", msg ? msg : "");
  snprintf(msg, msglen, "the zone store is off: %s; the secondary zones are kept in memory only (no copies across restarts)", why);
  if (level) *level = LOG_ERR;
  return true;
}

bool db_store_default_prepare(const char *path, bool root, char *msg, size_t msglen, int *level) {
  char parent[PATH_MAX];
  int sdp = db_store_default_parent(path, root, parent, sizeof(parent));
  if (sdp == DB_SDP_EXISTS) return true;
  char fixed[PATH_MAX + 400];
  snprintf(fixed, sizeof(fixed), "make it as the package does (install -d -o root -m 0755 %s), give `store \"<directory>\";` in the database block (or `zone-store \"<directory>\";` in "
                                 "options) to keep the store elsewhere, or `store none;` to run without it", parent);
  if (level) *level = LOG_WARNING;          /* (audit L12: without the store a database that does not fit in memory is a Backend the kernel kills; a NOTICE was easy to miss) */
  if (sdp == DB_SDP_MISSING) {
    struct stat pst;
    snprintf(msg, msglen, "the zone store is off: its default directory %s needs %s, which %s; %s", path, parent,
             stat(parent, &pst) == 0 ? "is not a directory" : root ? "does not exist, nor does its parent" : "does not exist and is made only by a start as root", fixed);
    return false;
  }
  /* DB_SDP_MAKE: the Frontend as root, before the privileges are dropped and long before the Backend's capability mode (dns_server_core.c) */
  if (mkdir(parent, 0755) != 0 && errno != EEXIST) {
    snprintf(msg, msglen, "the zone store is off: its default directory %s needs %s, which does not exist and cannot be made (%s); %s", path, parent, strerror(errno), fixed);
    return false;
  }
  int pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  /* (re-audit Info: our own directory only, root's in a start as root, as the store directory's checks want an owner they trust; one that appeared between the
   * stat and the mkdir and belongs to another user is not taken over and chmod-ed) */
  if (pfd < 0 || fstat(pfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || ((st.st_mode & 07777) != 0755 && fchmod(pfd, 0755) != 0)) {    /* (the umask may have taken bits off) */
    snprintf(msg, msglen, "the zone store is off: its default directory %s needs %s, which could not be made a directory of ours of mode 0755 (%s); %s", path, parent,
             pfd < 0 ? strerror(errno) : "not a directory, owned by another user, or fchmod() failed", fixed);
    if (pfd >= 0) close(pfd);
    return false;
  }
  close(pfd);
  if (level) *level = LOG_NOTICE;
  snprintf(msg, msglen, "made %s (mode 0755) for the default zone store %s, as the package does", parent, path);
  return true;
}

static bool frontend_open_path(const char *path, bool dflt, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen, int *level) {
  int dfd = -1, lfd = -1;
  char why[320] = "";
  struct stat st;
  /* KARIDNS_NO_DEFAULT_STORE=1 (exported by tests/lib_proc.sh and tests/run_all_suite.sh): the default directory is not used, as if its parent did not exist, so
   * that a test whose database block names no store runs the same whether or not the host has /var/db/karidns; a store that is named is not affected */
  const char *nodef = getenv("KARIDNS_NO_DEFAULT_STORE");
  if (dflt && nodef && strcmp(nodef, "1") == 0) {
    snprintf(msg, msglen, "the zone store is off: KARIDNS_NO_DEFAULT_STORE=1 keeps it out of its default directory %s", path);
    return true;
  }
  if (dflt && !db_store_default_prepare(path, privileged && geteuid() == 0, msg, msglen, level)) return true;
  if (mkdir(path, 0700) != 0 && errno != EEXIST) {
    snprintf(why, sizeof(why), "cannot make the directory %s: %s", path, strerror(errno));
    goto bad;
  }
  /* the directory itself, not what a symbolic link in the last place points to; every check below is on this descriptor */
  dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dfd < 0) {
    snprintf(why, sizeof(why), "cannot open the directory %s: %s", path, strerror(errno));
    goto bad;
  }
  if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
    snprintf(why, sizeof(why), "%s is not a directory", path);
    goto bad;
  }
  if (privileged) {
    /* a directory that root or the user the server runs as owns, that nobody else can write in; it is handed to that user (the same rule as karicheck's) */
    char own[200];
    if (!store_dir_owner_ok(&st, true, uid, geteuid(), own, sizeof(own))) {
      snprintf(why, sizeof(why), "the directory %s %s", path, own);
      goto bad;
    }
    if ((uid != (uid_t)-1 || gid != (gid_t)-1) && fchown(dfd, uid, gid) != 0) {
      snprintf(why, sizeof(why), "cannot give the directory %s to the user the server runs as: %s", path, strerror(errno));
      goto bad;
    }
    if ((st.st_mode & 0777) != 0700 && fchmod(dfd, 0700) != 0) {
      snprintf(why, sizeof(why), "cannot set the mode of the directory %s: %s", path, strerror(errno));
      goto bad;
    }
  } else {
    char own[200];
    if (!store_dir_owner_ok(&st, false, (uid_t)-1, geteuid(), own, sizeof(own))) {
      snprintf(why, sizeof(why), "the directory %s %s", path, own);
      goto bad;
    }
    if ((st.st_mode & 077) != 0 && fchmod(dfd, 0700) != 0) {
      snprintf(why, sizeof(why), "the directory %s can be used by group or others and its mode cannot be changed: %s", path, strerror(errno));
      goto bad;
    }
  }
  /* one server per store: a lock file inside it, held for as long as the descriptor is open (the Backend inherits it) */
  lfd = lock_file_open(dfd, privileged, uid, gid, why, sizeof(why), path);
  if (lfd < 0) goto bad;
  if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
    snprintf(why, sizeof(why), errno == EWOULDBLOCK ? "the directory %s is in use by another server" : "cannot lock the directory %s: %s", path, strerror(errno));
    goto bad;
  }
  g_dir.dirfd = dfd;
  g_dir.lockfd = lfd;
  return true;
bad:
  if (dfd >= 0) close(dfd);
  if (lfd >= 0) close(lfd);
  if (dflt) {
    if (level) *level = LOG_WARNING;                  /* (audit L12) */
    snprintf(msg, msglen, "the zone store is off: %s (the default directory is not used; give `store \"<directory>\";` or `store none;`)", why);
    return true;
  }
  snprintf(msg, msglen, "database store: %s", why);
  return false;
}


/* ------------------------------------------------------------------------------------------------------------- */
/* state                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

#define DBS_MAX_ATTACH_THREADS 32
enum { ERRC_IMAGE = 0, ERRC_RECORD, ERRC_DELETE /* and the cursors */, ERRC_RENAME /* ren_delete() */, ERRC_N };      /* the classes of the errors of the store that are logged apart (note_error()) */
enum { DBS_HOT_NONE = 0, DBS_HOT_RUNNING, DBS_HOT_DONE, DBS_HOT_LIMIT, DBS_HOT_OFF };      /* the state of the background attach of hot.list */
#define HOT_THREADS_MAX 6                /* the threads of the hot list: 3/4 of the store threads, at most this many */
/* (HOT_YIELD_US, HOT_NAP_US: dns_db_store.h) */
#define HOT_BATCH DBREG_ATT_BATCH        /* zones a thread takes from the list at a time, and registers in one section of the registry's lock */
#define DBS_SET_CHUNK 1024u              /* settings ids per chunk */
#define DBS_SET_CHUNKS 1024u             /* ... and chunks: up to a million distinct settings texts */

static struct {
  _Atomic(store_t *) st;
  _Atomic bool attach_on;
  /* the thread that keeps the store's time (group commit, checkpoint) */
  pthread_t wthr;
  bool wthr_started;
  pthread_mutex_t wlock;
  pthread_cond_t wcv;
  bool wstop;
  /* attach threads */
  pthread_t athr[DBS_MAX_ATTACH_THREADS];
  int nathr;
  int akq;
  _Atomic bool astop;
  /* the deepest label count of the stored zones of each view (an upper bound; the depth skip of the lookup) */
  _Atomic uint16_t dmax[STORE_MAX_VIEWS];
  /* 0.7: the fewest labels of the stored zones of each view, plus one (0: not known yet, the lookup skips nothing; 65: the view has none): a lower bound, the other depth skip */
  _Atomic uint16_t dmin[STORE_MAX_VIEWS];
  _Atomic uint32_t view_gen;
  _Atomic int64_t room_next_ns;                  /* 0.7 WP7b: the next time an attach may make room under the hard line of memory-limit */
  _Atomic uint64_t cfgid[STORE_MAX_VIEWS];      /* 0.7 WP7b: the first 8 bytes of the hash of the view's configuration (view_identity()): the start of the identity kept with the cursor */
  /* counters */
  _Atomic uint64_t wt_queued, wt_inline, wt_put, wt_skipped, wt_deleted, wt_invalidated, wt_errors, wt_dropped;
  _Atomic uint64_t attach_ok, attach_stale, attach_missing, attach_damaged, attach_fallback, attach_resident, attach_busy;
  _Atomic uint64_t attached_bytes, versions_live;
  _Atomic uint64_t validated, validate_ns;       /* images checked by zone_image_validate() at an attach, and the time they took */
  _Atomic uint64_t build_n, build_ns;           /* 0.7: attaches by the store threads whose first half (attach_build(): read, check, entry) was timed (one in VAL_SAMPLE), and the time they took */
  _Atomic uint64_t pin_waits, pinned_peak;
  /* 0.7 fix 7 (the worker's attach): on only in MAP mode; what it did and why it did not */
  _Atomic bool nondb_writers;           /* 0.7: the configuration has secondary zones whose copies the store keeps: a first fill stays logged (db_recon_begin()) */
  _Atomic int64_t bulk_early_ms;        /* 0.7 first-fill latency: when the unlogged fill was begun at the start, before any pass (bulk_begin_early()); 0: not begun so, or a pass has begun since */
  _Atomic int64_t bulk_short_ms;        /* when a pass of the unlogged fill ended as one that is not complete, or before every view had one, the first since the last time every view had a complete one, or the last that brought a view further (db_recon_end(), bulk_end_check()); 0: none did */
  _Atomic uint32_t bulk_seen_ended, bulk_seen_pend;      /* ... of this fill: the views whose first pass ended, and dir_pending at the end of the last pass (db_recon_end()); 0 when a fill begins */
  _Atomic uint32_t dir_pending;         /* 0.7 fix 8: the views whose list of zones (the name index) is not complete: no valid cursor at the start, and no complete pass since; bit = the view's id in the store */
  pthread_mutex_t ident_mu;             /* whose the records of a view are, db_recon_sources_refresh(): move_gen: the configuration that gave the view another source than the loader was told before; batch_gen: the one the loader's batch is made with; mixed: no complete pass over the new source yet */
  uint64_t move_gen[STORE_MAX_VIEWS], batch_gen;
  bool mixed[STORE_MAX_VIEWS];
  _Atomic uint32_t list_half;           /* 0.8 B3, db_store_list_half(): the views whose list of zones is between two moments; bit = the view's id in the store */
  _Atomic uint32_t list_noname[STORE_MAX_VIEWS];      /* db_store_list_noname() */
  _Atomic bool wa_on;
  _Atomic uint64_t wa_ok, wa_cold, wa_over, wa_claim, wa_fail, wa_decline, wa_full, wa_adopted, wa_lost;
  _Atomic uint64_t wa_ns;               /* the time the worker attaches took */
  _Atomic uint64_t wa_max_ns, wa_slow;  /* the longest worker attach, and those of 1 ms or more (a page that had left memory: the worker waited for the disk, #376) */
  /* 0.7 fix 8 (hot.list) */
  _Atomic unsigned att_arena[DBS_MAX_ATTACH_THREADS];      /* the malloc arena of each attach thread, plus 1 (0: not known): arena_share() */
  pthread_t hthr[HOT_THREADS_MAX];
  int hot_nstarted;
  bool hthr_started;
  _Atomic bool hstop;
  _Atomic bool hot_limit;               /* a thread of the list met the high mark of memory-limit: they all stop */
  _Atomic bool hot_failed;              /* a thread of the list had no memory for its batch */
  _Atomic size_t hot_next;              /* the next place of hot_ids that a thread takes (a batch of HOT_BATCH) */
  _Atomic uint32_t hot_live, hot_nthr;  /* the threads that have not ended, and the threads that were started */
  _Atomic int64_t hot_t0_ns, hot_end_ns; /* the start of the attach of the list, and its end (0: still running) */
  bool hot_on;                          /* store-hot-list */
  _Atomic uint32_t hot_state;           /* DBS_HOT_* */
  _Atomic uint64_t hot_listed, hot_attached, hot_skipped, hot_written;
  uint32_t *hot_ids;                    /* the list that was read at the start (freed when the thread ends) */
  size_t hot_n;
  _Atomic uint64_t att_served;          /* the requests of the queries that the store threads have taken in hand (their image read): the list gives way only while this moves (hot_defer()) */
  _Atomic int64_t last_err_log_ns[ERRC_N];   /* when an error of the class was said last (note_error()) */
} G = { .wlock = PTHREAD_MUTEX_INITIALIZER, .ident_mu = PTHREAD_MUTEX_INITIALIZER, .akq = -1 };

/* G.wcv waits on the monotonic clock (the ticker's deadline): a step of the wall clock neither stalls the ticker nor makes it spin.  Made once, before the first use (core_start(), db_store_stop()) */
static pthread_once_t g_wcv_once = PTHREAD_ONCE_INIT;
static void wcv_init(void) {
  pthread_condattr_t a;
  pthread_condattr_init(&a);
  pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
  pthread_cond_init(&G.wcv, &a);
  pthread_condattr_destroy(&a);
}

bool db_store_enabled(void) { return atomic_load_explicit(&G.st, memory_order_acquire) != NULL; }

/* The order of the writers of the records.  A record's version stamp and its existence are changed by the ingest thread (a CHANGES entry, a manifest entry, a delete, the sweep of a pass) while a builder
 * thread installs a body (dir_put() copies the record's stamp to the version it writes); the check "the body is for the stamp the record has" and the install must not have another writer between
 * them.  Every writer of a record's stamp or existence holds this mutex for its whole step, and the commit of a fetched body holds it from the check to the end of the install (db_store_commit_begin() /
 * _end()).  It is taken by the same thread again (a put that deletes the old name of a renamed domain goes through dbreg_delete() to dir_del()), so a thread keeps a depth; it is taken before the lock of
 * the registry, the lock of the reconcile (RC.mu) and the writer lock of the store, and none of the three holds it while waiting for it. */
static pthread_mutex_t g_rec_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local unsigned t_rec_depth;
static _Thread_local bool t_put_refuse;        /* the commit of this thread was refused (db_store_commit_begin()): the store takes no version from it */
static _Atomic unsigned g_rec_waiters;         /* threads that found the mutex taken: the reconcile thread gives them a turn between its groups (db_recon_apply_n()) */
/* 0.7 fix A: every hold and every wait of the mutex is timed (store.lock.records_*): a hold that waits for the disk shows here */
static int64_t g_rec_t0;                       /* (g_rec_mu) when the holder took it */
static _Atomic uint64_t g_rec_holds, g_rec_slow, g_rec_hold_max_us, g_rec_wait_max_us;
/* the function that took the mutex (g_rec_mu; a static string: __func__) and the one of the longest hold (store.lock.records_hold_max_site): CI flake row 53 saw a hold of
 * 647 ms on a loaded host, and nothing said whose (the writer lock of the store names its site, this one did not) */
static const char *g_rec_site;
static _Atomic(const char *) g_rec_max_site;
static bool rec_max(_Atomic uint64_t *m, uint64_t v) {   /* true: v is the new maximum */
  uint64_t c = atomic_load_explicit(m, memory_order_relaxed);
  while (v > c) {
    if (atomic_compare_exchange_weak_explicit(m, &c, v, memory_order_relaxed, memory_order_relaxed)) return true;
  }
  return false;
}
/* 0.7, the journal ring (store_defer()): the store calls of a thread inside the records lock do not wait for their journal record; the thread waits for them when it leaves
 * the lock (store_settle() in rec_unlock(), with no lock held), so that the records lock is never held while the journal is written.  The ingest and the reconcile threads defer
 * for good (db_store_defer_thread()): their acknowledgement is the commit at the end of the batch (db_store_batch_end()), so that the ingest loop does not wait for the disk at all. */
static _Thread_local bool t_df_perm;                   /* this thread defers for good */
static _Thread_local store_t *t_df_st;                 /* the store this thread's rec_lock() scope deferred on */
static _Atomic uint64_t g_rec_fine[STORE_FINE_BUCKETS];   /* every hold (store.lock.records_hold_p999_us) */
static _Atomic uint64_t g_settle_errors;              /* settles that found the journal failed or full (the calls had returned 0) */
static _Atomic bool g_settle_failed;                   /* a settle failed since the last batch end */
void db_store_defer_thread(bool on) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  t_df_perm = on;
  if (st) (void)store_defer(st, on);                   /* (on: taken lazily by rec_lock() when the store comes later; off: before the thread ends, its slot is freed) */
}
#define rec_lock() rec_lock_at(__func__)
/* what a thread that took the mutex does next (the mutex is held): the depth, the deferral of its journal calls, the start of the hold and its site; w0: when it began to wait (0: it did not) */
static void rec_took(const char *site, int64_t w0) {
  t_rec_depth = 1;
  t_df_st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (t_df_st) (void)store_defer(t_df_st, true);      /* (idempotent for a thread that defers for good; -EAGAIN without a flusher: the calls then wait as before) */
  g_rec_t0 = dns_mono_ns();
  if (w0) rec_max(&g_rec_wait_max_us, (uint64_t)(g_rec_t0 - w0) / 1000u);
  g_rec_site = site;
}
static void rec_lock_at(const char *site) {
  if (t_rec_depth++ != 0) return;
  store_start_wait(atomic_load_explicit(&G.st, memory_order_acquire));      /* (0.8: the writers of the records wait for the checkpoint of the start here, with no lock held) */
  int64_t w0 = 0;
  if (pthread_mutex_trylock(&g_rec_mu) != 0) {
    w0 = dns_mono_ns();
    atomic_fetch_add_explicit(&g_rec_waiters, 1, memory_order_relaxed);
    pthread_mutex_lock(&g_rec_mu);
    atomic_fetch_sub_explicit(&g_rec_waiters, 1, memory_order_relaxed);
  }
  rec_took(site, w0);
}
/* The records lock for a thread that holds the lock of the writers of images (a staged image, store_put_stage()): such a thread must not wait long for the lock, since a holder of it may wait for
 * the writers' lock (dir_put() under rec_lock() calls store_put()).  It waits at most REC_STAGE_WAIT_MS by the monotonic clock, as a waiter (g_rec_waiters: the reconcile thread gives it a turn
 * between its groups), and when the lock stays taken it gives the stage up (the put then writes the image itself, inside the lock) and waits as rec_lock() does.  The wait is a poll (trylock, then
 * a nap of REC_STAGE_POLL_US): FreeBSD 15.1 has no pthread_mutex_clocklock(), and pthread_mutex_timedlock() takes a deadline of the realtime clock, which a step back of the clock (NTP) would stretch
 * to the size of the step while the thread holds ap_mu and an io_hold; nanosleep() and the deadline here are CLOCK_MONOTONIC. */
#define REC_STAGE_WAIT_MS 2
#define REC_STAGE_POLL_US 50
static void rec_lock_staged(const char *site) {
  if (t_rec_depth == 0) {
    int64_t w0 = 0;
    bool got = pthread_mutex_trylock(&g_rec_mu) == 0;
    if (!got) {
      w0 = dns_mono_ns();
      const int64_t dl = w0 + (int64_t)REC_STAGE_WAIT_MS * 1000000;
      atomic_fetch_add_explicit(&g_rec_waiters, 1, memory_order_relaxed);
      do {
        const struct timespec nap = { 0, REC_STAGE_POLL_US * 1000L };
        nanosleep(&nap, NULL);
        got = pthread_mutex_trylock(&g_rec_mu) == 0;
      } while (!got && dns_mono_ns() < dl);
      if (got) atomic_fetch_sub_explicit(&g_rec_waiters, 1, memory_order_relaxed);
    }
    if (got) {
      rec_took(site, w0);
      return;
    }
    /* the lock stayed taken: the stage is given up and the wait goes on as rec_lock() waits (still a waiter), and the wait counts from the first try (records_wait_max_us) */
    store_put_stage_giveup();                          /* (counted: store.writes.stage_fallbacks) */
    if (!w0) {                                         /* (cannot be: the first trylock failed) */
      w0 = dns_mono_ns();
      atomic_fetch_add_explicit(&g_rec_waiters, 1, memory_order_relaxed);
    }
    pthread_mutex_lock(&g_rec_mu);
    atomic_fetch_sub_explicit(&g_rec_waiters, 1, memory_order_relaxed);
    rec_took(site, w0);
    return;
  }
  store_put_stage_giveup();                            /* (a nested thread has no stage: nothing counted) */
  rec_lock_at(site);
}
static void rec_unlock(void) {
  if (--t_rec_depth != 0) return;
  const uint64_t h = (uint64_t)(dns_mono_ns() - g_rec_t0) / 1000u;
  atomic_fetch_add_explicit(&g_rec_holds, 1, memory_order_relaxed);
  if (h >= 1000) atomic_fetch_add_explicit(&g_rec_slow, 1, memory_order_relaxed);
  if (rec_max(&g_rec_hold_max_us, h)) atomic_store_explicit(&g_rec_max_site, g_rec_site, memory_order_relaxed);   /* (still under the mutex: a hold and its site go together) */
  atomic_fetch_add_explicit(&g_rec_fine[store_fine_bucket_us(h)], 1, memory_order_relaxed);
  pthread_mutex_unlock(&g_rec_mu);
  store_t *st = t_df_st;
  t_df_st = NULL;
  if (st && !t_df_perm) {                              /* (rule A for this thread's calls of the scope: their records are in the kernel when it goes on) */
    if (store_settle(st) < 0) {                        /* (the calls returned 0 but their records may be lost: the next batch end fails, so the loader does not go past them) */
      atomic_fetch_add_explicit(&g_settle_errors, 1, memory_order_relaxed);
      atomic_store_explicit(&g_settle_failed, true, memory_order_release);
    }
    (void)store_defer(st, false);
  }
}

#ifdef KARIDNS_UNIT_TEST
static pthread_t g_test_hold_th;
static _Atomic bool g_test_hold_has, g_test_hold_in;
static _Atomic bool g_test_hold_release;
static void *test_hold_main(void *arg) {
  dns_thread_name("kd-testhold");
  (void)arg;
  rec_lock();
  atomic_store(&g_test_hold_in, true);
  for (int i = 0; i < 30000 && !atomic_load(&g_test_hold_release); i++) usleep(1000);      /* (the test releases it; 30 s at most) */
  rec_unlock();
  return NULL;
}
void db_store_test_rec_hold_start(void) {
  atomic_store(&g_test_hold_release, false);
  atomic_store(&g_test_hold_in, false);
  if (pthread_create(&g_test_hold_th, NULL, test_hold_main, NULL) != 0) return;
  atomic_store(&g_test_hold_has, true);
  while (!atomic_load(&g_test_hold_in)) usleep(1000);
}
void db_store_test_rec_hold_release_join(void) {
  atomic_store(&g_test_hold_release, true);
  if (atomic_exchange(&g_test_hold_has, false)) pthread_join(g_test_hold_th, NULL);
}
#endif

/* 0.7 signer-wait, since the start (store.recon.signer.*): versions held for karidns-signer while a signed one keeps serving, of those the ones that only the version in memory keeps (the record has no
 * image), and versions served although the signer has not signed them (STORE_F_SIGNER_UNSIGNED: no signed version was here) */
static _Atomic uint64_t g_sig_held_n, g_sig_held_mem, g_sig_unsigned;
static _Atomic uint64_t g_sig_carried;         /* 0.7 signer-wait (d): holds of before a start that the loader's first batch confirmed (store.recon.signer.carried) */
/* A version that the loader sent to be held for the signer is served as it is: the Backend has no signed version of the zone (a zone new to it, or one whose image is gone and that is not in memory).
 * Availability first: the zone is served, and the operator is told loudly, once a zone for a hold (the record's flag is set once; the next held version of a zone that is flagged already says nothing),
 * at most SIG_WARN_MAX lines a minute (a batch of a thousand new zones of the signer names the first few, and the next line after the minute says how many it left out).  The caller holds g_rec_mu. */
#define SIG_WARN_MAX 8
static int64_t g_sig_warn_t0;                  /* (g_rec_mu) the start of the minute */
static unsigned g_sig_warn_n;                  /* (g_rec_mu) lines in it */
static uint64_t g_sig_warn_quiet;              /* (g_rec_mu) zones it did not name */
static void sig_unsigned_note(const char *view, const char *zone) {
  atomic_fetch_add_explicit(&g_sig_unsigned, 1, memory_order_relaxed);
  const int64_t now = dns_mono_ns();
  if (g_sig_warn_t0 == 0 || now - g_sig_warn_t0 >= 60000000000ll) {
    if (g_sig_warn_quiet)
      syslog(LOG_WARNING, "[Store] signer-wait: %llu more zone(s) were served with a version karidns-signer has not signed yet in the last minute (not named; see store.recon.signer.unsigned)",
             (unsigned long long)g_sig_warn_quiet);
    g_sig_warn_t0 = now;
    g_sig_warn_n = 0;
    g_sig_warn_quiet = 0;
  }
  if (g_sig_warn_n >= SIG_WARN_MAX) {
    g_sig_warn_quiet++;
    return;
  }
  g_sig_warn_n++;
  syslog(LOG_WARNING, "[Store] zone '%s' (view '%s'): signer-wait: the version the database has waits for karidns-signer, but no signed version of the zone is here to keep serving (none in memory, no image "
         "in the zone store); it is served as it is, a version the signer has not signed yet", zone, view);
}

/* (without the store the same counter and the same lines, under the same mutex: the store's rec_lock() works without a store) */
void db_signer_unsigned_note(const char *view, const char *zone) {
  rec_lock();
  sig_unsigned_note(view, zone);
  rec_unlock();
}

void db_signer_count(bool held_mem, bool carried) {
  if (held_mem) {
    atomic_fetch_add_explicit(&g_sig_held_n, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_sig_held_mem, 1, memory_order_relaxed);
  }
  if (carried) atomic_fetch_add_explicit(&g_sig_carried, 1, memory_order_relaxed);
}
#ifdef KARIDNS_UNIT_TEST
void (*db_store_test_commit_hook)(int where, const char *zone);
_Atomic bool db_store_test_validate_oom;   /* the check of an image at an attach has no memory (zone_image_validate() -2) */
_Atomic int db_store_test_attach_cause, db_store_test_attach_calls;
_Atomic int db_store_test_ho_fail[DBHO_N];
static bool ho_test_fail(int step) {
  return atomic_load_explicit(&db_store_test_ho_fail[step], memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&db_store_test_ho_fail[step], 1, memory_order_relaxed) > 0;
}
#define HO_FAIL(step) ho_test_fail(step)
#else
#define HO_FAIL(step) false
#endif
store_t *db_store_handle(void) { return atomic_load_explicit(&G.st, memory_order_acquire); }
void db_store_mem_limit_sync(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (st) store_set_mem_limit(st, dbreg_cache_limit());
}
uint64_t db_store_journal_wait(unsigned factor) { return store_journal_wait(atomic_load_explicit(&G.st, memory_order_acquire), factor); }
bool db_store_journal_wait_slice(unsigned factor, store_jwait_t *w, unsigned slice_ms) { return store_journal_wait_slice(atomic_load_explicit(&G.st, memory_order_acquire), factor, w, slice_ms); }
uint64_t db_store_index_wait(void) { return store_index_wait(atomic_load_explicit(&G.st, memory_order_acquire)); }

/* the zones the list has attached in a second, from its start until now (until its end, when it has ended) */
static uint64_t hot_rate(uint64_t attached) {
  const int64_t t0 = atomic_load(&G.hot_t0_ns), te = atomic_load(&G.hot_end_ns);
  const int64_t el = t0 ? (te ? te : dns_mono_ns()) - t0 : 0;
  return el > 0 ? (uint64_t)((double)attached * 1e9 / (double)el) : 0;
}

void db_store_counters(db_store_counters_t *o) {
  o->wt_queued = atomic_load(&G.wt_queued);
  o->wt_inline = atomic_load(&G.wt_inline);
  o->wt_put = atomic_load(&G.wt_put);
  o->wt_skipped = atomic_load(&G.wt_skipped);
  o->wt_deleted = atomic_load(&G.wt_deleted);
  o->wt_invalidated = atomic_load(&G.wt_invalidated);
  o->wt_errors = atomic_load(&G.wt_errors);
  o->wt_dropped = atomic_load(&G.wt_dropped);
  o->attach_ok = atomic_load(&G.attach_ok);
  o->attach_stale = atomic_load(&G.attach_stale);
  o->attach_missing = atomic_load(&G.attach_missing);
  o->attach_damaged = atomic_load(&G.attach_damaged);
  o->attach_fallback = atomic_load(&G.attach_fallback);
  o->attach_resident = atomic_load(&G.attach_resident);
  o->attach_busy = atomic_load(&G.attach_busy);
  o->attached_bytes = atomic_load(&G.attached_bytes);
  o->versions_live = atomic_load(&G.versions_live);
  o->validated = atomic_load(&G.validated);
  o->validate_ns = atomic_load(&G.validate_ns);
  o->pin_waits = atomic_load(&G.pin_waits);
  o->pinned_peak = atomic_load(&G.pinned_peak);
  o->wa_ok = atomic_load(&G.wa_ok);
  o->wa_cold = atomic_load(&G.wa_cold);
  o->wa_over = atomic_load(&G.wa_over);
  o->wa_claim = atomic_load(&G.wa_claim);
  o->wa_fail = atomic_load(&G.wa_fail);
  o->wa_decline = atomic_load(&G.wa_decline);
  o->wa_full = atomic_load(&G.wa_full);
  o->wa_adopted = atomic_load(&G.wa_adopted);
  o->wa_lost = atomic_load(&G.wa_lost);
  o->wa_ns = atomic_load(&G.wa_ns);
  o->wa_max_ns = atomic_load(&G.wa_max_ns);
  o->wa_slow = atomic_load(&G.wa_slow);
  o->hot_state = atomic_load(&G.hot_state);
  o->hot_listed = atomic_load(&G.hot_listed);
  o->hot_attached = atomic_load(&G.hot_attached);
  o->hot_skipped = atomic_load(&G.hot_skipped);
  o->hot_written = atomic_load(&G.hot_written);
  o->hot_threads = atomic_load(&G.hot_nthr);
  o->hot_per_s = hot_rate(o->hot_attached);
}

/* the store's name of a zone of the registry: no trailing dot (the registry's key keeps it); false: the root zone or too long */
static bool store_name(const char *zone, char *out, size_t cap, size_t *len) {
  size_t n = strlen(zone);
  n = dns_name_len_no_root(zone, n);   /* ("a\." ends in a label byte) */
  if (n == 0 || n >= cap || n > STORE_NAME_MAX) return false;
  memcpy(out, zone, n);
  out[n] = '\0';
  *len = n;
  return true;
}

static void store_log_cb(void *ctx, int level, const char *msg) {
  (void)ctx;
  syslog(level == 3 ? LOG_ERR : level == 4 ? LOG_WARNING : level == 5 ? LOG_NOTICE : level == 7 ? LOG_DEBUG : LOG_INFO, "[Store] %s", msg);
}

/* what the record of a zone says (dns_db_store.c, "the order of the writes").  rec_np(): the database wants a secondary or catalog zone; rec_memory(): the zone is one, and the record is only the memory of it */
static inline bool rec_np(uint16_t flags) { return !(flags & STORE_F_NONSTORE) != !(flags & STORE_F_KIND_CHG); }
static inline bool rec_memory(uint16_t flags) { return (flags & (STORE_F_NONSTORE | STORE_F_KIND_CHG)) == STORE_F_NONSTORE; }

/* is the line of an entry that could not be recorded due (*last: when it was said)?  While the store is full the loader sends its batch again and again: once in ten minutes then */
bool db_store_entry_line(_Atomic int64_t *last) { return dns_said_once_per(last, dns_mono_ms(), db_store_full() ? 600000 : 0); }
static void note_error(int errc, const char *what, const char *name, int rc) {
  atomic_fetch_add(&G.wt_errors, 1);
  if (dns_said_once_per(&G.last_err_log_ns[errc], dns_mono_ns(), rc == -ENOSPC || rc == -EDQUOT ? 600000000000ll : 60000000000ll))      /* (at most one line a minute of each class, for a full disk one in ten: it fails every zone, and the writes are made again) */
    syslog(LOG_ERR, "[Store] (store.write) %s '%s' could not be written to the store: %s", what, name, strerror(rc < 0 ? -rc : rc));
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the settings of the zones: the interned texts by id, kept in settings.dat (a zone's record names its settings by id)   */
/* ------------------------------------------------------------------------------------------------------------- */

/* A record of the store holds the id of the settings of the zone, and a zone that is not in memory has to be answered (allow-query) and attached (its entry's settings) with
 * the loader stopped: the texts live in a file of their own in the store's directory, appended when a settings text is first used and made durable before a record names it,
 * and are read at the start.  Config-sized (one text per distinct settings of the zones, as the interned objects in the heap are today).  File: records of
 * u32 magic, u32 length, u32 crc32c, then the key of the interned object (profile name, NUL, profile text, NUL, zone text); a torn tail is cut at the next start. */
#define DBS_SET_MAGIC 0x4B534554u        /* "KSET" */
static struct {
  pthread_mutex_t lock;
  int fd;
  off_t end;
  bool fresh;                                              /* the file was empty at the start: its directory entry is synced with the first text (set_sync()) */
  _Atomic uint32_t n;                                      /* the ids in use are 1..n: written under the lock (or by the start, single threaded), read without it by set_get() */
  _Atomic(_Atomic(zone_ext_shared_t *) *) chunk[DBS_SET_CHUNKS];
} SET = { .lock = PTHREAD_MUTEX_INITIALIZER, .fd = -1 };
/* (SET.lock) the text that was just written is durable, and the name of the file with the first one: a start without a text waits for no disk (0.8; best effort, the texts are re-sent by the database otherwise) */
static bool set_sync(void) {
  if (fsync(SET.fd) != 0) return false;
  if (SET.fresh) (void)fsync(g_dir.dirfd);
  SET.fresh = false;
  return true;
}

static uint32_t set_crc(const uint8_t *p, size_t n) {            /* CRC-32C, bitwise (the texts are short and few) */
  uint32_t c = 0xFFFFFFFFu;
  for (size_t i = 0; i < n; i++) {
    c ^= p[i];
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0x82F63B78u & (uint32_t)-(int32_t)(c & 1u));
  }
  return ~c;
}

/* 0.7 P4 (secondary store R1, D5): the settings that primaries sent with secondary zones (Extended AXFR version 3) are records of settings.dat too, of a second kind (the key of
 * dns_xfr_state.h xfr_rx_key_split()), whose ids the copies of the secondaries name in their state.  They take ids of the same space as the texts of the database zones, so they are
 * capped: at most 1/8 of the ids and 16 MiB of records; beyond that a received text is not kept (xfr.rx_capped, a WARNING once) and the zone asks for the whole zone at the first refresh
 * after a restart (R2).  Kept in memory: where each record is (24 octets a text) and a hash index of their keys, so that one text is written once; the text itself is read from the file
 * and parsed when a restore asks for it (a text that the zones no longer use costs no memory).  The slot of such an id in SET.chunk stays empty: set_get() never returns one. */
#define DBS_SET_REC_MAX (1u << 20)       /* the longest key a record of settings.dat has: the start reads no longer one (and cuts the file there), so neither writer writes one */
/* (review D-4: db_store_rx_settings_id() writes only keys that xfr_rx_key_split() takes, a text of at most XFR_RX_TEXT_MAX octets, so its records are within the cap; dir_settings_id() checks it) */
_Static_assert(2 + sizeof(XFR_RX_MARK) - 1 + XFR_RX_TEXT_MAX <= DBS_SET_REC_MAX, "a received settings text must fit a record that the start of settings.dat reads");
#define DBS_RX_IDS_MAX ((DBS_SET_CHUNKS * DBS_SET_CHUNK) / 8u)
#define DBS_RX_BYTES_MAX (16ull << 20)
typedef struct { off_t off; uint32_t len, id; uint64_t h; } rxrec_t;
static struct {
  rxrec_t *r;                                              /* the usable texts, in id order (appended) */
  uint32_t n, cap;
  uint32_t *ix;                                            /* open addressing by hash: index + 1 into r */
  uint32_t ixcap;
  uint32_t ids;                                            /* the ids of this kind in the file (an unusable record counts as well) */
  uint64_t bytes;                                          /* ... and their octets */
  _Atomic uint64_t capped;
  _Atomic bool capped_logged;
} RX;
#if defined(KARIDNS_UNIT_TEST) || defined(KARIDNS_TEST_EVICT)
int64_t db_store_test_rx_cap_ids = -1;                     /* the cap on the ids of received texts (-1: DBS_RX_IDS_MAX) */
#endif

static uint64_t rx_hash(const void *p, size_t n) {
  const uint8_t *b = p;
  uint64_t h = 0xcbf29ce484222325ull;
  for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 0x100000001b3ull; }
  return h;
}
/* SET.lock held (or the start, single threaded) */
static bool rx_add(off_t off, uint32_t len, uint32_t id, uint64_t h) {
  if (RX.n == RX.cap) {
    const uint32_t nc = RX.cap ? RX.cap * 2 : 64;
    rxrec_t *nr = realloc(RX.r, (size_t)nc * sizeof(*nr));
    if (!nr) return false;
    RX.r = nr;
    RX.cap = nc;
  }
  if ((RX.n + 1) * 2 > RX.ixcap) {
    const uint32_t nc = RX.ixcap ? RX.ixcap * 2 : 128;
    uint32_t *ni = calloc(nc, sizeof(*ni));
    if (!ni) return false;
    for (uint32_t i = 0; i < RX.n; i++) {
      uint32_t j = (uint32_t)(RX.r[i].h & (nc - 1));
      while (ni[j]) j = (j + 1) & (nc - 1);
      ni[j] = i + 1;
    }
    free(RX.ix);
    RX.ix = ni;
    RX.ixcap = nc;
  }
  RX.r[RX.n] = (rxrec_t){ off, len, id, h };
  uint32_t j = (uint32_t)(h & (RX.ixcap - 1));
  while (RX.ix[j]) j = (j + 1) & (RX.ixcap - 1);
  RX.ix[j] = ++RX.n;
  return true;
}
/* the key of record i read back (12 octets of header, then the key) and checked as the start checked it; a malloc'ed copy of the key, or NULL (gone, damaged, no memory) */
static uint8_t *rx_read(const rxrec_t *r) {
  uint8_t *buf = malloc(12 + (size_t)r->len);
  if (!buf) return NULL;
  uint32_t h[3] = { 0, 0, 0 };
  const bool got = SET.fd >= 0 && pread(SET.fd, buf, 12 + (size_t)r->len, r->off) == (ssize_t)(12 + r->len);
  if (got) memcpy(h, buf, 12);
  if (!got || h[0] != DBS_SET_MAGIC || h[1] != r->len || set_crc(buf + 12, r->len) != h[2]) {
    free(buf);
    return NULL;
  }
  memmove(buf, buf + 12, r->len);
  return buf;
}
/* the id of a received text already in the file (SET.lock held); 0: none */
static uint32_t rx_find_key(const char *key, size_t klen, uint64_t h) {
  if (!RX.ixcap) return 0;
  for (uint32_t j = (uint32_t)(h & (RX.ixcap - 1)); RX.ix[j]; j = (j + 1) & (RX.ixcap - 1)) {
    const rxrec_t *r = &RX.r[RX.ix[j] - 1];
    if (r->h != h || r->len != klen) continue;
    uint8_t *b = rx_read(r);
    const bool same = b && memcmp(b, key, klen) == 0;
    free(b);
    if (same) return r->id;
  }
  return 0;
}
static uint64_t rx_cap_ids(void) {
#if defined(KARIDNS_UNIT_TEST) || defined(KARIDNS_TEST_EVICT)
  if (db_store_test_rx_cap_ids >= 0) return (uint64_t)db_store_test_rx_cap_ids;
#endif
  return DBS_RX_IDS_MAX;
}

uint32_t db_store_rx_settings_id(zone_ext_shared_t *sh) {
  if (!sh) return 0;
  uint32_t id = atomic_load_explicit(&sh->store_id, memory_order_acquire);
  if (id || !sh->key || xfr_rx_key_split(sh->key, sh->key_len, NULL, NULL) != 1) return id;
  const uint64_t h = rx_hash(sh->key, sh->key_len);
  bool capped = false;
  pthread_mutex_lock(&SET.lock);
  id = atomic_load_explicit(&sh->store_id, memory_order_relaxed);
  if (!id && SET.fd >= 0) id = rx_find_key(sh->key, sh->key_len, h);
  if (!id && SET.fd >= 0) {
    const uint64_t rl = 12 + (uint64_t)sh->key_len;
    if ((uint64_t)RX.ids + 1 > rx_cap_ids() || RX.bytes + rl > DBS_RX_BYTES_MAX || SET.n + 1 >= DBS_SET_CHUNKS * DBS_SET_CHUNK) {
      capped = true;
    } else {
      uint8_t *buf = malloc((size_t)rl);
      if (buf) {
        const uint32_t hd[3] = { DBS_SET_MAGIC, (uint32_t)sh->key_len, set_crc((const uint8_t *)sh->key, sh->key_len) };
        memcpy(buf, hd, 12);
        memcpy(buf + 12, sh->key, sh->key_len);
        /* (made durable before a copy names it, as the texts of the database zones; the record is in the index only when it is on disk) */
        if (pwrite(SET.fd, buf, (size_t)rl, SET.end) == (ssize_t)rl && set_sync() && rx_add(SET.end, (uint32_t)sh->key_len, SET.n + 1, h)) {
          SET.end += (off_t)rl;
          SET.n++;
          RX.ids++;
          RX.bytes += rl;
          id = SET.n;
        } else if (ftruncate(SET.fd, SET.end) != 0) {
          syslog(LOG_WARNING, "[Store] settings.dat: the failed record cannot be cut: %s", strerror(errno));
        }
        free(buf);
      }
    }
  }
  if (id) atomic_store_explicit(&sh->store_id, id, memory_order_release);
  pthread_mutex_unlock(&SET.lock);
  if (capped) {
    atomic_fetch_add_explicit(&RX.capped, 1, memory_order_relaxed);
    if (!atomic_exchange_explicit(&RX.capped_logged, true, memory_order_relaxed))
      syslog(LOG_WARNING, "[Store] settings.dat holds as many settings received from primaries as it may (%u texts, %llu MiB; the rest of its ids are kept for the database zones): the settings "
                          "of the secondaries that get new ones are not kept, and such a zone asks its primary for the whole zone at the first refresh after a restart (xfr.rx_capped)",
             (unsigned)rx_cap_ids(), (unsigned long long)(DBS_RX_BYTES_MAX >> 20));
  }
  return id;
}

zone_ext_shared_t *db_store_rx_settings_get(uint32_t id) {
  if (!id) return NULL;
  rxrec_t r;
  bool found = false;
  pthread_mutex_lock(&SET.lock);
  for (uint32_t lo = 0, hi = RX.n; lo < hi;) {            /* (in id order) */
    const uint32_t mid = lo + (hi - lo) / 2;
    if (RX.r[mid].id == id) {
      r = RX.r[mid];
      found = true;
      break;
    }
    if (RX.r[mid].id < id) lo = mid + 1;
    else hi = mid;
  }
  uint8_t *key = found ? rx_read(&r) : NULL;
  pthread_mutex_unlock(&SET.lock);
  if (!key) return NULL;
  const char *text = NULL;
  size_t tl = 0;
  zone_ext_shared_t *sh = NULL;
  char err[200];
  if (xfr_rx_key_split(key, r.len, &text, &tl) == 1) sh = zone_rx_settings_parse_ex(text, tl, err, sizeof(err));
  free(key);
  if (sh) atomic_store_explicit(&sh->store_id, id, memory_order_release);   /* (the key is the same text: the next refresh's write finds the id without a lookup) */
  return sh;
}

void db_store_rx_stats(uint64_t *texts, uint64_t *bytes, uint64_t *capped) {
  pthread_mutex_lock(&SET.lock);
  *texts = RX.ids;
  *bytes = RX.bytes;
  pthread_mutex_unlock(&SET.lock);
  *capped = atomic_load_explicit(&RX.capped, memory_order_relaxed);
}

/* (no lock: SET.n is read relaxed, as a bound only.  The slot of an id is stored with release before n counts the id (set_put_slot(), then n), and read with acquire below: a stale n
 * returns NULL, and the caller then reads the zone from the database, attach_build()) */
static zone_ext_shared_t *set_get(uint32_t id) {
  if (id == 0 || id > atomic_load_explicit(&SET.n, memory_order_relaxed)) return NULL;
  uint32_t c = (id - 1) / DBS_SET_CHUNK;
  _Atomic(zone_ext_shared_t *) *ch = atomic_load_explicit(&SET.chunk[c], memory_order_acquire);
  return ch ? atomic_load_explicit(&ch[(id - 1) % DBS_SET_CHUNK], memory_order_acquire) : NULL;
}

/* the object of a stored key: parsed again as the ingest parses what the loader sends, and interned */
static zone_ext_shared_t *set_rebuild(const uint8_t *key, size_t klen) {
  size_t pnlen = strnlen((const char *)key, klen);
  if (pnlen >= klen) return NULL;
  const char *ptext = (const char *)key + pnlen + 1;
  size_t ptlen = strnlen(ptext, klen - pnlen - 1);
  if (pnlen + 1 + ptlen + 1 > klen) return NULL;
  const char *ztext = ptext + ptlen + 1;
  size_t zlen = klen - (pnlen + 1 + ptlen + 1);
  char *merged = malloc(ptlen + 1 + zlen + 1);
  char *kc = malloc(klen + 1);
  if (!merged || !kc) {
    free(merged);
    free(kc);
    return NULL;
  }
  memcpy(merged, ptext, ptlen);
  merged[ptlen] = '\n';
  memcpy(merged + ptlen + 1, ztext, zlen);
  memcpy(kc, key, klen);
  kc[klen] = '\0';
  zone_ext_shared_t *sh = db_settings_find(kc, klen);
  if (sh) {
    free(merged);
    free(kc);
    return sh;
  }
  char err[200];
  sh = db_settings_parse(merged, ptlen + 1 + zlen, err, sizeof(err));
  free(merged);
  if (!sh) {
    free(kc);
    return NULL;
  }
  sh->key = kc;
  sh->key_len = klen;
  sh->hash = db_settings_hash(kc, klen);
  snprintf(sh->profile, sizeof(sh->profile), "%.*s", (int)(pnlen < sizeof(sh->profile) - 1 ? pnlen : sizeof(sh->profile) - 1), (const char *)key);
  return db_settings_intern(sh);
}

#ifdef KARIDNS_UNIT_TEST
int db_store_test_set_fail = 0;                              /* the n-th call of set_put_slot() fails (0: off): no room for the id */
#endif
static bool set_put_slot(uint32_t id, zone_ext_shared_t *sh) {
#ifdef KARIDNS_UNIT_TEST
  if (db_store_test_set_fail > 0 && --db_store_test_set_fail == 0) return false;
#endif
  uint32_t c = (id - 1) / DBS_SET_CHUNK;
  if (c >= DBS_SET_CHUNKS) return false;
  _Atomic(zone_ext_shared_t *) *ch = atomic_load_explicit(&SET.chunk[c], memory_order_relaxed);
  if (!ch) {
    ch = calloc(DBS_SET_CHUNK, sizeof(*ch));
    if (!ch) return false;
    atomic_store_explicit(&SET.chunk[c], ch, memory_order_release);
  }
  atomic_store_explicit(&ch[(id - 1) % DBS_SET_CHUNK], sh, memory_order_release);
  return true;
}

/* read the file at the start; a torn tail is cut.  The fd stays open for the appends.
 * Only a record that is really damaged (a torn end, a wrong checksum) is cut.  A record that cannot be loaded now (no memory, no room for its id) is not damaged: cutting it, and the records behind it, would give
 * its id (and the ids after it) to other texts at the next append, and the records of the zones that name the old ids would then carry the ACLs of another zone's settings.  So its id stays taken and unused
 * (a zone that names it is read from the database, which sends the settings again).  A read error leaves the file alone and ends its use (no new text is made durable). */
static void set_load(int dirfd) {
  SET.fd = openat(dirfd, "settings.dat", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (SET.fd < 0) {
    syslog(LOG_WARNING, "[Store] cannot open settings.dat (%s): zones whose settings are not known are read from the database", strerror(errno));
    return;
  }
  struct stat st;
  if (fstat(SET.fd, &st) != 0) goto io_error;
  SET.fresh = st.st_size == 0;
  off_t off = 0;
  for (;;) {
    uint32_t h[3];
    ssize_t hr = pread(SET.fd, h, sizeof(h), off);
    if (hr < 0) goto io_error;
    if (hr != (ssize_t)sizeof(h) || h[0] != DBS_SET_MAGIC || h[1] == 0 || h[1] > DBS_SET_REC_MAX || off + 12 + (off_t)h[1] > st.st_size) break;
    uint8_t *buf = malloc(h[1]);
    if (!buf) {                                    /* no memory for this text: its id stays unused */
      SET.n++;
      off += 12 + (off_t)h[1];
      continue;
    }
    ssize_t br = pread(SET.fd, buf, h[1], off + 12);
    if (br < 0) {
      free(buf);
      goto io_error;
    }
    if (br != (ssize_t)h[1] || set_crc(buf, h[1]) != h[2]) {
      free(buf);
      break;
    }
    const int rk = xfr_rx_key_split(buf, h[1], NULL, NULL);
    if (rk != 0) {                                 /* 0.7 P4 (R1): a text a primary sent; its place is kept, it is read when a restore names it.  Unusable (-1) or no memory: its id stays unused */
      SET.n++;
      RX.ids++;
      RX.bytes += 12 + (uint64_t)h[1];
      if (rk == 1) (void)rx_add(off, h[1], SET.n, rx_hash(buf, h[1]));
      free(buf);
      off += 12 + (off_t)h[1];
      continue;
    }
    zone_ext_shared_t *sh = set_rebuild(buf, h[1]);
    free(buf);
    SET.n++;
    if (sh && !set_put_slot(SET.n, sh)) {          /* (no room for the id: unused as well) */
      zone_ext_shared_unref(sh);
    } else if (sh) {
      sh->store_id = SET.n;
    }                                              /* (a text that does not parse any more, the parser having changed: the id stays unused, a zone that names it is read from the database) */
    off += 12 + (off_t)h[1];
  }
  if (off < st.st_size && ftruncate(SET.fd, off) != 0) syslog(LOG_WARNING, "[Store] settings.dat: the torn end cannot be cut: %s", strerror(errno));
  SET.end = off;
  return;
io_error:
  syslog(LOG_WARNING, "[Store] cannot read settings.dat (%s): it is left as it is and not used for new texts; zones whose settings are not known are read from the database", strerror(errno));
  close(SET.fd);
  SET.fd = -1;
}

/* the id of the settings (assigned and made durable when it has none yet); 0: none, or the id could not be made (the zone is then not put in the store) */
static uint32_t dir_settings_id(zone_ext_shared_t *sh) {
  if (!sh) return 0;
  uint32_t id = atomic_load_explicit(&sh->store_id, memory_order_acquire);
  if (id) return id;
  store_start_wait(atomic_load_explicit(&G.st, memory_order_acquire));      /* (0.8: the text may be written to settings.dat) */
  pthread_mutex_lock(&SET.lock);
  id = atomic_load_explicit(&sh->store_id, memory_order_relaxed);
  /* (0.7 P4: a key of a database zone that reads as a received text, which a profile name beginning with a NUL could make, is not written: the next start would take it for the other
   * kind; the zone is not stored with an id, as when none can be made) */
  if (!id && SET.fd >= 0 && sh->key && sh->key_len > 0 && sh->key_len <= DBS_SET_REC_MAX && SET.n + 1 < DBS_SET_CHUNKS * DBS_SET_CHUNK &&
      xfr_rx_key_split(sh->key, sh->key_len, NULL, NULL) == 0) {
    uint8_t *buf = malloc(12 + sh->key_len);
    if (buf) {
      uint32_t h[3] = { DBS_SET_MAGIC, (uint32_t)sh->key_len, set_crc((const uint8_t *)sh->key, sh->key_len) };
      memcpy(buf, h, 12);
      memcpy(buf + 12, sh->key, sh->key_len);
      if (pwrite(SET.fd, buf, 12 + sh->key_len, SET.end) == (ssize_t)(12 + sh->key_len) && set_sync() && set_put_slot(SET.n + 1, sh)) {
        zone_ext_shared_ref(sh);                       /* (the table's reference: the object lives as long as the process) */
        SET.end += (off_t)(12 + sh->key_len);
        SET.n++;
        id = SET.n;
        atomic_store_explicit(&sh->store_id, id, memory_order_release);
      } else if (ftruncate(SET.fd, SET.end) != 0) {
        syslog(LOG_WARNING, "[Store] settings.dat: the failed record cannot be cut: %s", strerror(errno));
      }
      free(buf);
    }
  }
  pthread_mutex_unlock(&SET.lock);
  return id;
}

/* 0.7 P3 (secondary store 3.3): the copy of a database secondary names the id of its settings, so that its restore needs neither the loader nor the database (4.4) */
uint32_t db_store_settings_id_of(const zone_db_entry_t *e) {
  if (!e || e->source != ZONE_SRC_DB) return 0;
  /* (the block is read in a section, where a swap of the settings cannot free it; the settings are held by a reference while a new id is made durable, which is file I/O and done outside) */
  zone_ext_shared_t *sh = NULL;
  uint32_t id = 0;
  rcu_aux_read_lock();
  const zone_config_t *c = atomic_load_explicit(&e->dbcfg, memory_order_acquire);
  if (c && c->ext_shared && c->ext) {
    zone_ext_shared_t *s = (zone_ext_shared_t *)(void *)c->ext;          /* (ext is the first member of zone_ext_shared_t) */
    id = atomic_load_explicit(&s->store_id, memory_order_acquire);
    if (!id) sh = zone_ext_shared_ref(s);
  }
  rcu_aux_read_unlock();
  if (sh) {
    id = dir_settings_id(sh);
    zone_ext_shared_unref(sh);
  }
  return id;
}
zone_ext_shared_t *db_store_settings_by_id(uint32_t id) { return set_get(id); }
bool db_store_name_ok(const char *zone) {
  char n[STORE_NAME_MAX + 2];
  size_t len;
  return zone && store_name(zone, n, sizeof(n), &len);
}
/* 4.4: the reconcile's memory of a secondary of the database view (recon_meta(): KNOWN, STORE_F_NONSTORE, the domains.id); the restore of a copy takes the domain id from it */
int db_store_copy_need(const char *view, const char *zone, int64_t *sid, bool *image) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char n[STORE_NAME_MAX + 2];
  size_t len;
  if (!st || !view || !store_name(zone, n, sizeof(n), &len)) return 0;
  const int vid = store_view_id(st, view);
  if (vid < 0 || vid == xfr_store_vid()) return 0;
  store_zone_t z;
  store_read_lock();
  const uint32_t zid = store_find(st, (uint16_t)vid, n, len);
  const int r = zid != STORE_NONE ? store_zone_get(st, zid, &z) : -ENOENT;
  store_read_unlock();
  if (r != 0) return r == -ENOENT ? 0 : -1;
  if (!((z.flags & STORE_F_NONSTORE) || z.state == STORE_STATE_KNOWN) || z.source_id == 0) return 0;
  *sid = z.source_id;
  *image = z.state == STORE_STATE_STORED && !(z.flags & STORE_F_KIND_CHG);      /* (the image of a zone that is to be a primary again is the older data, as none) */
  return 1;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the attach table: zid -> the registry's element of a zone of the store that is in memory                      */
/* ------------------------------------------------------------------------------------------------------------- */

/* Open addressing, lock-free for readers (the query path, in its read section), one writer at a time (the registry lock is held by every caller; the table has a mutex of its own
 * as well).  An element is put in after it is complete and taken out before it is retired, so a reader that has it may use it until it leaves its read section.  A table that
 * grows is replaced as a whole and the old one is freed after the grace period of the epoch RCU: inserts and removals publish no zone-database snapshot (design 4.1). */
typedef struct att_tab {
  size_t cap, mask;
  _Atomic(zdir_elem_t *) slot[];
} att_tab_t;
typedef struct att_retired {
  struct att_retired *next;
  att_tab_t *t;
  uint64_t epoch;
} att_retired_t;
typedef struct att_plog {
  zdir_elem_t *el;
  uint32_t zid;
  bool put;                          /* a put (false: a removal) */
} att_plog_t;
#define ATT_TOMB ((zdir_elem_t *)(uintptr_t)1)
#define ATT_MIN_CAP 1024u
#define ATT_PLOG_MAX (1u << 20)           /* the most a prepared growth logs (16 MB): a thread that cannot get its read section for so long gives the growth up */
#define ATT_PREP_MIN_CAP 65536u          /* a table of fewer slots is made again inside the lock (16,000 elements: well under a millisecond) */
#ifdef KARIDNS_UNIT_TEST
int db_store_test_attach_reserve_fail = 0;                   /* the n-th dir_attach_reserve() fails (0: off): the table cannot grow */
#endif
static struct {
  pthread_mutex_t lock;
  _Atomic(att_tab_t *) tab;
  _Atomic size_t live;               /* written under the lock; read without it (dir_attach_sample(), dir_counters()) as a count only: relaxed (nothing is published through it, the table is: AT.tab) */
  size_t used;                       /* used = live + tombstones (the lock) */
  size_t floor_cap;                  /* 0.7 M4: the smallest the table is made (att_presize()) */
  uint64_t tabgen;                   /* counts the tables that were put in */
  bool prep, prep_bad;               /* a bigger table is being made outside the lock (att_prep_thread()); the log of the writers could not be kept */
  bool plog_on;                      /* the writers log what they do: set by the thread when it is in its read section (an element logged before it could be freed under it) */
  bool stopping;                     /* the store is stopping: no growth is started */
  uint64_t pgen;                     /* tabgen when it was started */
  att_plog_t *plog;                  /* what the writers did meanwhile */
  size_t plog_n, plog_cap;
  att_retired_t *retired;
  _Atomic uint64_t puts, removes, grows, shrinks, grows_bg;      /* grows_bg: of grows, the ones that were prepared outside the lock */
} AT = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* tests: the log of a prepared growth cannot grow (the number of times), and the thread that makes the table calls this when it has copied the old one, before it takes the lock (where 0) */
_Atomic int db_store_test_plog_fail;
void (*_Atomic db_store_test_prep_hook)(int where);

static inline size_t att_hash(uint32_t zid) {
  uint64_t x = (uint64_t)zid * 0x9E3779B97F4A7C15ull;
  return (size_t)(x >> 32);
}

/* The zone id of an element, for the code that looks at elements that the registry may be re-keying (dbreg_commit_store() takes an element out of the table, gives it the id of its new record, and puts it back, or
 * does not when the zone is hidden; the thread that makes a bigger table reads it with no lock): a relaxed atomic read, and the registry's write is one too. */
static inline uint32_t att_zid(const zdir_elem_t *e) { return __atomic_load_n(&e->zid, __ATOMIC_RELAXED); }

static zdir_elem_t *dir_attach_get(uint32_t zid) {
  const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
  if (!t) return NULL;
  size_t i = att_hash(zid) & t->mask;
  for (;;) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_acquire);
    if (!e) return NULL;
    if (e != ATT_TOMB && att_zid(e) == zid) return e;
    i = (i + 1) & t->mask;
  }
}

static void att_retired_run_locked(bool force) {
  att_retired_t **pp = &AT.retired;
  while (*pp) {
    att_retired_t *r = *pp;
    if (force || rcu_writer_is_safe(r->epoch)) {
      *pp = r->next;
      free(r->t);
      free(r);
    } else {
      pp = &r->next;
    }
  }
}

/* the element of the zone id `zid` in the table `t`, or NULL */
static zdir_elem_t *att_find(const att_tab_t *t, uint32_t zid) {
  size_t i = att_hash(zid) & t->mask;
  for (;;) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_acquire);
    if (!e) return NULL;
    if (e != ATT_TOMB && att_zid(e) == zid) return e;
    i = (i + 1) & t->mask;
  }
}

/* the table `t` (the lock is held, or no reader has it yet) takes the element `el` under the zone id `zid`: false when a slot of the same zone id was replaced (no new element), true when it is new.  live / used:
 * the counts of `t`, kept by the caller. */
static bool att_put_into(att_tab_t *t, zdir_elem_t *el, uint32_t zid, size_t *live, size_t *used) {
  size_t i = att_hash(zid) & t->mask, tomb = (size_t)-1;
  for (;;) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
    if (!e) break;
    if (e == ATT_TOMB) {
      if (tomb == (size_t)-1) tomb = i;
    } else if (att_zid(e) == zid) {                              /* the same zone id: the element is replaced (or it is the same one) */
      atomic_store_explicit(&t->slot[i], el, memory_order_release);
      return false;
    }
    i = (i + 1) & t->mask;
  }
  if (tomb != (size_t)-1) i = tomb;
  else (*used)++;
  atomic_store_explicit(&t->slot[i], el, memory_order_release);
  (*live)++;
  return true;
}

/* the element `el` (the same pointer), put under `zid`, leaves the table `t`: true when it was there */
static bool att_del_from(att_tab_t *t, const zdir_elem_t *el, uint32_t zid, size_t *live) {
  size_t i = att_hash(zid) & t->mask;
  for (;;) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
    if (!e) return false;
    if (e == el) {
      atomic_store_explicit(&t->slot[i], ATT_TOMB, memory_order_release);
      (*live)--;
      return true;
    }
    i = (i + 1) & t->mask;
  }
}

/* a table of `cap` empty slots (a null pointer is all bits zero: the memory is not touched until it is used) */
static att_tab_t *att_tab_new(size_t cap) {
  att_tab_t *nt = calloc(1, sizeof(*nt) + cap * sizeof(_Atomic(zdir_elem_t *)));
  if (!nt) return NULL;
  nt->cap = cap;
  nt->mask = cap - 1;
  return nt;
}

/* The table `nt` becomes the table (the lock is held); `spare` is the node that the old table is retired with, made by the caller before it took the lock: nothing in here allocates, and nothing waits for a
 * grace period (a thread that makes a bigger table is in a read section and waits for this lock: a wait here for the grace period of its section would be the end of both).  The old table is freed after the
 * grace period of the readers that may have it.  The table is not counted in memory-limit (32 bytes a zone at the most, with the elements of the registry, which are not either: `karictl dbstatus` shows the
 * zone directory's own bytes). */
static void att_install_locked(att_tab_t *nt, size_t live, size_t used, att_retired_t *spare) {
  att_tab_t *old = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  atomic_store_explicit(&AT.tab, nt, memory_order_release);
  uint64_t ep = rcu_writer_advance_epoch();
  atomic_store_explicit(&AT.live, live, memory_order_relaxed);
  AT.used = used;
  AT.tabgen++;
  atomic_fetch_add_explicit(&AT.grows, 1, memory_order_relaxed);
  if (old) {
    spare->t = old;
    spare->epoch = ep;
    spare->next = AT.retired;
    AT.retired = spare;
  } else {
    free(spare);
  }
}

/* the table is made again with `want_cap` slots, inside the lock: the growth that nothing prepared (the first table, a shrink, a table that filled up while a prepared one was being made).  No memory for the
 * table or for the node that retires the old one: false, and the old table stays. */
static bool att_rehash_locked(size_t want_cap) {
  att_retired_t *spare = malloc(sizeof(*spare));
  att_tab_t *nt = spare ? att_tab_new(want_cap) : NULL;
  if (!nt) {
    free(spare);
    return false;
  }
  att_tab_t *old = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  size_t n = 0, u = 0;
  for (size_t i = 0; old && i < old->cap; i++) {
    zdir_elem_t *e = atomic_load_explicit(&old->slot[i], memory_order_relaxed);
    if (!e || e == ATT_TOMB) continue;
    (void)att_put_into(nt, e, att_zid(e), &n, &u);
  }
  att_install_locked(nt, n, u, spare);
  return true;
}

/* the size of a table for `live` elements: four slots each, at least the floor (the lock is held) */
static size_t att_cap_for(size_t live) {
  size_t cap = AT.floor_cap > ATT_MIN_CAP ? AT.floor_cap : ATT_MIN_CAP;
  while (cap < (live + 1) * 4) cap <<= 1;
  return cap;
}

/* what the writers do to the table while a bigger one is being made (att_prep_thread()), in the order they did it: the new table is brought up to date with this before it is put in.  A log of more than
 * ATT_PLOG_MAX (a very long copy), or one that cannot grow, drops the prepared table: the growth is made inside the lock, as it was.  The log starts only when the thread is in its read section (AT.plog_on):
 * an element that was logged before, then taken out and freed after a grace period that did not wait for the thread (it had no section yet), would be read by the replay of the log (a use after free). */
static void att_plog_locked(zdir_elem_t *el, uint32_t zid, bool put) {
  if (!AT.plog_on || AT.prep_bad) return;
  const bool inject = atomic_load_explicit(&db_store_test_plog_fail, memory_order_relaxed) > 0;            /* (tests: the log cannot grow) */
  if (inject) atomic_fetch_sub_explicit(&db_store_test_plog_fail, 1, memory_order_relaxed);
  if (inject || AT.plog_n == AT.plog_cap) {
    const size_t nc = AT.plog_cap ? AT.plog_cap * 2 : 1024;
    att_plog_t *nl = nc > ATT_PLOG_MAX || inject ? NULL : realloc(AT.plog, nc * sizeof(*nl));
    if (!nl) {
      AT.prep_bad = true;
      AT.plog_n = 0;
      return;
    }
    AT.plog = nl;
    AT.plog_cap = nc;
  }
  AT.plog[AT.plog_n].el = el;
  AT.plog[AT.plog_n].zid = zid;
  AT.plog[AT.plog_n].put = put;
  AT.plog_n++;
}

/* 0.7 M4: a table that grows with the zones was rehashed at every doubling inside the registry's lock: 500,000 zones took 50 to 100 ms in which every attach, and every query that waited for one, stood still.
 * The growth is now prepared outside the lock.  When the table is three eighths full (it is made again at one half) a thread is started; it makes the table of the next size (or of the same size, without the
 * tombstones that a steady attach and eviction leave) from the one that readers and writers use, in a read section (the elements and the table it reads are not freed meanwhile), and the writers go on and write what
 * they do to the old table in a log, from the time the thread is in that section (att_plog_locked()).  The elements are read with no lock while the registry may be re-keying one: an element is taken over only when the old table finds it under the id that was read (an element that
 * is taken out and put back under another id is in the log, and a hidden one only taken out).  At the end the thread takes the lock, does the logged puts and removals on the new table (a few thousand), under the ids
 * they were logged with, and puts it in: a swap of a pointer inside the lock, as the readers' side was and stays (they take no lock, and a reader that has the old table finishes on it).  A table that was made again
 * meanwhile (a growth inside the lock, a shrink), a log that could not be kept, or a store that is stopping makes the prepared one useless: it is dropped. */
static void *att_prep_thread(void *arg) {
  dns_thread_name("kd-attprep");
  (void)arg;
  void (*pre)(int) = atomic_load_explicit(&db_store_test_prep_hook, memory_order_acquire);
  if (pre) pre(1);                                                /* (tests: the thread has not entered its read section yet) */
  rcu_aux_read_lock();
  pthread_mutex_lock(&AT.lock);
  att_tab_t *old = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  const uint64_t gen = AT.pgen;
  size_t want = 0;
  if (old && AT.tabgen == gen && !AT.prep_bad && !AT.stopping) {
    want = att_cap_for(atomic_load_explicit(&AT.live, memory_order_relaxed));
    if (want < old->cap) want = old->cap;
    AT.plog_on = true;                                            /* (an element logged from here on was taken out after this read section began: it is not freed before the section ends) */
    AT.plog_n = 0;
  }
  pthread_mutex_unlock(&AT.lock);
  att_tab_t *nt = want ? att_tab_new(want) : NULL;
  att_retired_t *spare = nt ? malloc(sizeof(*spare)) : NULL;      /* (the node that the old table is retired with: made here, so that nothing is allocated or waited for inside the lock) */
  size_t live = 0, used = 0;
  if (nt && spare) {
    for (size_t i = 0; i < old->cap; i++) {
      zdir_elem_t *e = atomic_load_explicit(&old->slot[i], memory_order_acquire);
      if (!e || e == ATT_TOMB) continue;
      const uint32_t k = att_zid(e);
      if (att_find(old, k) == e) (void)att_put_into(nt, e, k, &live, &used);
    }
    void (*hook)(int) = atomic_load_explicit(&db_store_test_prep_hook, memory_order_acquire);
    if (hook) hook(0);
  }
  pthread_mutex_lock(&AT.lock);
  if (nt && spare && AT.tabgen == gen && !AT.prep_bad && !AT.stopping) {
    for (size_t k = 0; k < AT.plog_n; k++) {
      const att_plog_t *l = &AT.plog[k];
      if (l->put) (void)att_put_into(nt, l->el, l->zid, &live, &used);
      else (void)att_del_from(nt, l->el, l->zid, &live);
    }
    att_install_locked(nt, live, used, spare);
    atomic_fetch_add_explicit(&AT.grows_bg, 1, memory_order_relaxed);
    nt = NULL;
    spare = NULL;
  }
  free(nt);
  free(spare);
  AT.prep = false;
  AT.plog_on = false;
  AT.plog_n = 0;
  pthread_mutex_unlock(&AT.lock);
  rcu_aux_read_unlock();
  return NULL;
}

/* a thread is started to make the next table (the lock is held) */
static void att_prep_start_locked(void) {
  pthread_attr_t at;
  pthread_t th;
  if (AT.stopping || pthread_attr_init(&at) != 0) return;
  pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
  AT.prep = true;
  AT.prep_bad = false;
  AT.pgen = AT.tabgen;
  AT.plog_on = false;                                             /* (the thread starts the log once it is in its read section) */
  AT.plog_n = 0;
  if (pthread_create(&th, &at, att_prep_thread, NULL) != 0) AT.prep = false;       /* (no thread: the growth is made inside the lock when the table is half full) */
  pthread_attr_destroy(&at);
}

/* the store is stopping: no growth is started from here on (att_prep_wait() then waits for the one in progress) */
static void att_prep_stop(bool stopping) {
  pthread_mutex_lock(&AT.lock);
  AT.stopping = stopping;
  pthread_mutex_unlock(&AT.lock);
}

/* the end of a prepared growth is waited for (the stop of the store: nothing of the table is used after it) */
static void att_prep_wait(void) {
  for (int i = 0; i < 5000; i++) {
    pthread_mutex_lock(&AT.lock);
    const bool on = AT.prep;
    pthread_mutex_unlock(&AT.lock);
    if (!on) return;
    usleep(1000);
  }
}

/* the table has room for `n` (>= 1) more elements (the lock is held); false: no memory for a bigger one */
static bool att_room_locked(size_t n) {
  att_retired_run_locked(false);
  att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  if (!t || (AT.used + n) * 2 > t->cap) {                       /* load above 1/2 (tombstones count): a bigger table, or the same size without the tombstones */
    if (!att_rehash_locked(att_cap_for(atomic_load_explicit(&AT.live, memory_order_relaxed) + n - 1))) return false;
  } else if (!AT.prep && t->cap >= ATT_PREP_MIN_CAP && AT.used * 8 > t->cap * 3) {
    att_prep_start_locked();                                    /* (three eighths full, with the elements or the tombstones: the next table is made outside the lock) */
  }
  return true;
}

/* 0.7 M4: the table is made for `n` zones before they come.  The list of the last run says how many zones are coming; the floor keeps the table from being made smaller by the first detach.  The table is made
 * and its node allocated before the lock is taken (the memory is not touched: it is zero), and what the table holds by then (nothing, at the start of the server) is moved inside it. */
static void att_presize(size_t n) {
  pthread_mutex_lock(&AT.lock);
  const size_t cur = atomic_load_explicit(&AT.live, memory_order_relaxed);
  const size_t want = att_cap_for(n > cur ? n : cur);
  AT.floor_cap = want;
  att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  const bool need = !t || t->cap < want;
  pthread_mutex_unlock(&AT.lock);
  if (!need) return;
  att_tab_t *nt = att_tab_new(want);
  att_retired_t *spare = malloc(sizeof(*spare));
  if (nt && spare) {
    pthread_mutex_lock(&AT.lock);
    t = atomic_load_explicit(&AT.tab, memory_order_relaxed);
    if (!t || t->cap < want) {
      size_t live = 0, used = 0;
      for (size_t i = 0; t && i < t->cap; i++) {
        zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_relaxed);
        if (e && e != ATT_TOMB) (void)att_put_into(nt, e, att_zid(e), &live, &used);
      }
      att_install_locked(nt, live, used, spare);
      nt = NULL;
      spare = NULL;
    }
    pthread_mutex_unlock(&AT.lock);
  }
  free(nt);
  free(spare);
}

/* The registry makes the room before it changes anything (dbreg_commit_store()): an element that is registered with its entry and then cannot be put in the table is a zone that the caller frees the entry of,
 * under the registry's feet.  The registry lock is held by every caller of both, so the room is still there at the puts.  n: the elements that will be put (round 3 EXTRA-2: the zones of the store
 * that a reconfiguration or a catalog change shows again, reserved before any of them is changed). */
static bool dir_attach_reserve(size_t n) {
#ifdef KARIDNS_UNIT_TEST
  if (db_store_test_attach_reserve_fail > 0 && --db_store_test_attach_reserve_fail == 0) return false;
#endif
  pthread_mutex_lock(&AT.lock);
  bool ok = att_room_locked(n ? n : 1);
  pthread_mutex_unlock(&AT.lock);
  return ok;
}

static bool dir_attach_put(zdir_elem_t *el) {
  pthread_mutex_lock(&AT.lock);
  if (!att_room_locked(1)) {
    pthread_mutex_unlock(&AT.lock);
    return false;
  }
  att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  const uint32_t zid = att_zid(el);
  size_t live = atomic_load_explicit(&AT.live, memory_order_relaxed);
  if (att_put_into(t, el, zid, &live, &AT.used)) atomic_fetch_add_explicit(&AT.puts, 1, memory_order_relaxed);
  atomic_store_explicit(&AT.live, live, memory_order_relaxed);
  att_plog_locked(el, zid, true);
  pthread_mutex_unlock(&AT.lock);
  return true;
}

static void dir_attach_remove(const zdir_elem_t *el) {
  pthread_mutex_lock(&AT.lock);
  att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_relaxed);
  if (t) {
    const uint32_t zid = att_zid(el);
    size_t live = atomic_load_explicit(&AT.live, memory_order_relaxed);
    if (att_del_from(t, el, zid, &live)) {
      atomic_store_explicit(&AT.live, live, memory_order_relaxed);
      atomic_fetch_add_explicit(&AT.removes, 1, memory_order_relaxed);
      att_plog_locked((zdir_elem_t *)(uintptr_t)el, zid, false);
    }
    /* 0.7 store S5: after a mass detach the table is smaller again (1/8 full or less: a table of four times the live elements, the tombstones gone); the old one is freed after the grace period */
    if (t->cap > ATT_MIN_CAP && live * 8 <= t->cap) {
      const size_t cap = att_cap_for(live);
      if (cap < t->cap && att_rehash_locked(cap)) atomic_fetch_add_explicit(&AT.shrinks, 1, memory_order_relaxed);
    }
  }
  pthread_mutex_unlock(&AT.lock);
}

static size_t dir_attach_pos(const zdir_elem_t *el) {
  const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
  if (!t) return SIZE_MAX;
  for (size_t i = att_hash(att_zid(el)) & t->mask;; i = (i + 1) & t->mask) {
    const zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_acquire);
    if (!e || e == el) return e ? i : SIZE_MAX;
  }
}

static zdir_elem_t *dir_attach_next(size_t *pos) {
  const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
  while (t && *pos < t->cap) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[(*pos)++], memory_order_acquire);
    if (e && e != ATT_TOMB) return e;
  }
  return NULL;
}
/* An element of the attach table at a random place (the random number r), for the cache manager's samples (design 4.4): the first live slot from a random one.  The registry lock is held by the caller and by
 * every caller of dir_attach_reserve() / dir_attach_put() / dir_attach_remove(), so no element is put or taken out under it and no retired table is freed (att_retired_run_locked() runs only from
 * att_room_locked()).  The table itself can still be swapped by att_prep_thread(), which takes AT.lock and not the registry lock: `t` is the table loaded here (not freed before the next
 * att_room_locked()), and AT.live is a hint only (relaxed: it may already be the count of the next table, which has the same elements). */
static zdir_elem_t *dir_attach_sample(uint64_t r) {
  const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
  if (!t || atomic_load_explicit(&AT.live, memory_order_relaxed) == 0) return NULL;
  size_t i = (size_t)(r >> 11) & t->mask;
  for (size_t n = 0; n < t->cap; n++, i = (i + 1) & t->mask) {
    zdir_elem_t *e = atomic_load_explicit(&t->slot[i], memory_order_acquire);
    if (e && e != ATT_TOMB) return e;
  }
  return NULL;
}
static uint64_t dir_attach_tab_id(void) {
  const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
  return t ? ((uint64_t)(uintptr_t)t * 0x9e3779b97f4a7c15ull) ^ (uint64_t)t->cap : 0;
}

static size_t dir_attach_count(void) {
  pthread_mutex_lock(&AT.lock);
  size_t n = atomic_load_explicit(&AT.live, memory_order_relaxed);
  pthread_mutex_unlock(&AT.lock);
  return n;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the staging table: zid -> the staged element of a zone that a worker attached (0.7 fix 7)                      */
/* ------------------------------------------------------------------------------------------------------------- */

/* The worker's attach (worker_attach(), below) takes no lock: it publishes the zone for the lookup in this table, and a store thread registers the zone (the registry, the attach table above) a moment
 * later.  A fixed number of slots, never grown and never rehashed, so that a put is one compare-and-swap and nothing moves under a reader: a zid has STG_PROBE slots (the hash, then the next ones), a
 * lookup looks at all of them (a slot that was emptied does not end the probe), a put that finds them all taken is refused (the worker leaves the zone to the store threads).  Only the store thread that
 * registers a staged element takes it out.  The claim of the zone (park_att_claim()) is what keeps two workers from staging the same zone; a put still looks for the zone first. */
/* (test hooks of the worker's attach and its registration: in every build, so that the functions that read them are the same in the test programs and in karidns, and the coverage of the two merges) */
int db_store_test_stg_fail = 0;                              /* the n-th put into the staging table is refused (0: off) */
_Atomic bool db_store_test_not_resident;                   /* the worker's attach finds no image in the page cache (tests: a page cannot be made to leave it) */
_Atomic bool db_store_test_resident;                       /* the worker's attach finds the image in the page cache whatever mincore() says (tests: on ZFS, and any file system that does not report the pages that were written, mincore() says no) */
void (*_Atomic db_store_test_adopt_hook)(void);           /* called by a store thread before it registers a staged zone (tests: hold it, and change the zone meanwhile) */
_Atomic bool db_store_test_adopt_noview;                  /* the registration of a staged zone finds no view for the store's id (tests: the store is closing) */
void (*_Atomic db_store_test_batch_hook)(dbdir_rec_t *rec);   /* called for the record of every job of a batch of attaches just before the batch is registered (tests: change the record, as a writer of the store would) */
_Atomic bool db_store_test_hot_pending;                    /* the threads of hot.list see attach requests of queries that wait (tests: they are never starved by them) */
void (*_Atomic db_store_test_hot_hook)(uint32_t zid);     /* called by the threads of hot.list before each zone (tests: the order, and time) */
_Atomic bool db_store_test_hot_stuck;                      /* the threads of hot.list see attach requests that wait and are not served (tests: the list gives way once, not for the whole time) */
_Atomic uint64_t db_store_test_hot_naps;                   /* the naps the threads of hot.list took for the queries (tests) */
#define STG_CAP 16384u
#define STG_PROBE 8u
static _Atomic(zdir_elem_t *) g_stg[STG_CAP];

static zdir_elem_t *stg_get(uint32_t zid) {
  const size_t h = att_hash(zid);
  for (unsigned j = 0; j < STG_PROBE; j++) {
    zdir_elem_t *e = atomic_load_explicit(&g_stg[(h + j) & (STG_CAP - 1)], memory_order_acquire);
    if (e && e->zid == zid) return e;
  }
  return NULL;
}

static bool stg_put(zdir_elem_t *el) {
  if (db_store_test_stg_fail > 0 && --db_store_test_stg_fail == 0) return false;
  const size_t h = att_hash(el->zid);
  if (stg_get(el->zid)) return false;
  for (unsigned j = 0; j < STG_PROBE; j++) {
    _Atomic(zdir_elem_t *) *s = &g_stg[(h + j) & (STG_CAP - 1)];
    zdir_elem_t *none = NULL;
    if (atomic_load_explicit(s, memory_order_relaxed) == NULL && atomic_compare_exchange_strong_explicit(s, &none, el, memory_order_release, memory_order_relaxed)) return true;
  }
  return false;
}

static void stg_remove(const zdir_elem_t *el) {
  const size_t h = att_hash(el->zid);
  for (unsigned j = 0; j < STG_PROBE; j++) {
    _Atomic(zdir_elem_t *) *s = &g_stg[(h + j) & (STG_CAP - 1)];
    zdir_elem_t *e = (zdir_elem_t *)(uintptr_t)el;
    if (atomic_load_explicit(s, memory_order_relaxed) == e && atomic_compare_exchange_strong_explicit(s, &e, NULL, memory_order_release, memory_order_relaxed)) return;
  }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the lookup and what the registry asks of the store (the operations of g_dbdir)                                */
/* ------------------------------------------------------------------------------------------------------------- */

static int dir_view_sid(const char *view_name) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  return st ? store_view_id(st, view_name) : -1;
}
static uint32_t dir_view_gen(void) { return atomic_load_explicit(&G.view_gen, memory_order_relaxed); }
static unsigned dir_depth_max(int sid) {
  return sid >= 0 && sid < STORE_MAX_VIEWS ? atomic_load_explicit(&G.dmax[sid], memory_order_relaxed) : 0;
}
static unsigned dir_depth_min(int sid) {          /* (0.7: 0 when not known: the caller skips nothing) */
  const unsigned v = sid >= 0 && sid < STORE_MAX_VIEWS ? atomic_load_explicit(&G.dmin[sid], memory_order_relaxed) : 0;
  return v ? v - 1 : 0;
}
static zone_ext_shared_t *dir_settings(uint32_t id) { return set_get(id); }

/* G.dmax is the deepest label count of the stored zones of a view; 63 means "63 or more" (the store counts the deeper names in one bucket, and the depth skip of the lookup does not skip at 63).  A zone that is
 * put raises it, a delete may lower it (dmax_refresh() asks the store): both under one mutex, or a refresh that read the counters before a put would store a value below the one the put raised to (a zone
 * that the lookup then never asks the store for), and two ingest threads would lose each other's raise. */
static pthread_mutex_t g_dmax_mu = PTHREAD_MUTEX_INITIALIZER;
static void dmax_raise(int vid, unsigned labels) {
  if (vid < 0 || vid >= STORE_MAX_VIEWS) return;
  const uint16_t l = labels > 63 ? 63 : (uint16_t)labels;
  pthread_mutex_lock(&g_dmax_mu);
  if (l > atomic_load_explicit(&G.dmax[vid], memory_order_relaxed)) atomic_store_explicit(&G.dmax[vid], l, memory_order_relaxed);
  const uint16_t m = atomic_load_explicit(&G.dmin[vid], memory_order_relaxed);          /* (0.7: lowered by the same put, before the zone can be found; not known yet: stays unknown) */
  if (m != 0 && l + 1u < m) atomic_store_explicit(&G.dmin[vid], (uint16_t)(l + 1u), memory_order_relaxed);
  pthread_mutex_unlock(&g_dmax_mu);
}
static void dmax_refresh(store_t *st, int vid) {
  if (vid < 0 || vid >= STORE_MAX_VIEWS) return;
  pthread_mutex_lock(&g_dmax_mu);
  atomic_store_explicit(&G.dmax[vid], (uint16_t)store_view_depth_max(st, (uint16_t)vid), memory_order_relaxed);
  atomic_store_explicit(&G.dmin[vid], (uint16_t)(store_view_depth_min(st, (uint16_t)vid) + 1u), memory_order_relaxed);
  pthread_mutex_unlock(&g_dmax_mu);
}

/* the loader has sent the secondary and catalog zones that the store knew at the start, or they were refused (the ingest thread says it once, dns_db_ingest.c sec_settle()): bit 0.  The bits above it: the
 * generation of the last configuration in which a view takes zones of the database that took none before (0: the start).  One word, so that an ingest thread that has not seen that configuration cannot say it */
static _Atomic uint64_t g_sec_came;
uint64_t db_store_secondaries_gen(void) { return atomic_load_explicit(&g_sec_came, memory_order_acquire) >> 1; }
void db_store_secondaries_came(uint64_t gen) {
  uint64_t w = gen << 1;
  (void)atomic_compare_exchange_strong_explicit(&g_sec_came, &w, w | 1, memory_order_acq_rel, memory_order_relaxed);
}
static bool cfg_view_takes(const server_config_t *cfg, const char *name) {
  for (const view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next)
    if (!v->database_none && v->name && strcasecmp(v->name, name) == 0) return true;
  return false;
}
/* Before the configuration n (its generation is set) takes the place of o.  Only a view that the store has zones of counts */
void db_store_views_change(const server_config_t *o, const server_config_t *n) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const char *vn;
  for (int vid = 0; st && vid < STORE_MAX_VIEWS && (vn = store_view_name(st, vid)) != NULL; vid++)
    if (cfg_view_takes(n, vn) && !cfg_view_takes(o, vn)) {
      atomic_store_explicit(&g_sec_came, n->generation << 1, memory_order_release);
      return;
    }
}

/* One probe of the name index for (view sid, folded name).  A zone in memory is found through the attach table and verified by the name of its element; a zone that is not is verified in the
 * zone table.  A cell that was being written for longer than a worker may spin (store_reader_nosleep()) makes the answer "not known now" (out->busy). */
static bool dir_find(int sid, const char *fname, size_t len, zref_t *out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || sid < 0 || sid >= STORE_MAX_VIEWS || len > STORE_NAME_MAX) return false;
  (void)store_reader_busy_take();
  uint32_t cand[4];
  unsigned n = store_find_cand(st, (uint16_t)sid, fname, len, cand, 4);
  if (__builtin_expect(store_reader_cold(), 0)) goto cold;     /* (0.7: a page of the name index that is not in memory, in a worker's no-fault mode: not known without the disk) */
  for (unsigned i = 0; i < n; i++) {
    zdir_elem_t *el = dir_attach_get(cand[i]);
    if (!el) el = stg_get(cand[i]);                            /* (a zone that a worker attached and a store thread has not registered yet) */
    if (el) {
      if (el->sview == (uint16_t)sid && el->klen == len && dns_ascii_ncase_eq(el->name, fname, len)) {
        /* an element of the attach table whose entry is not there (yet, or any more): the zone is known and its data is not in memory.  The answer is that, not "no such zone": the worker parks the
         * query for it (a lookup that skipped the element sent a query or a NOTIFY in that window to REFUSED / no zone, and nothing waited) */
        out->el = el;
        out->entry = zdir_entry(el);
        out->zid = cand[i];
        out->sview = (int16_t)sid;
        return true;
      }
      continue;
    }
    if (!store_zid_is(st, cand[i], (uint16_t)sid, fname, len)) continue;
    store_zone_t z;
    if (store_zone_get(st, cand[i], &z) != 0) continue;
    /* a secondary or catalog zone of the database: a heap zone, which the lookup found before it came here.  After a start, or when its view is back, it may not be registered yet: until the loader has sent the secondaries once
     * (db_store_secondaries_came()) such a zone is known and not ready, and the query gets what not-ready-answer says.  (It was passed over: a zone of the store above it answered NXDOMAIN for its names, as long
     * as the database could not be read.)  Later, one without an entry is a zone whose settings were refused, which is no zone here */
    const bool heap_zone = (z.flags & STORE_F_NONSTORE) != 0;
    const bool rej = (z.flags & STORE_F_REJECTED_NEW) != 0;
    if (heap_zone && (rej ? rec_np(z.flags) : (atomic_load_explicit(&g_sec_came, memory_order_acquire) & 1))) continue;
    out->zid = z.zid;
    out->sview = (int16_t)sid;
    out->serial = z.serial;
    out->settings = z.settings;
    out->flags = z.flags;
    out->zstate = z.state == STORE_STATE_STORED && !heap_zone ? ZREF_ST_ABSENT : ZREF_ST_KNOWN;
    /* 0.8: the version that the database has was refused for its data, and there is no older one here.  (Not the settings of a secondary; nor a version that waits for the signer) */
    out->refused = rej && out->zstate == ZREF_ST_KNOWN && !rec_np(z.flags) && !(z.flags & STORE_F_SIGNER_HELD);
    memcpy(out->name, fname, len);
    out->name[len] = '.';
    out->name[len + 1] = '\0';
    return true;
  }
  if (__builtin_expect(store_reader_cold(), 0)) {
  cold:                                                          /* (a candidate's cell, or the index, is not in memory: no answer, "not known without the disk"; the worker hands the name to a store thread) */
    (void)store_reader_busy_take();
    out->cold = true;
    return true;
  }
  if (store_reader_busy_take()) {
    out->busy = true;
    memcpy(out->name, fname, len);
    out->name[len] = '.';
    out->name[len + 1] = '\0';
    return true;
  }
  return false;
}

static void rec_from_zone(const store_zone_t *z, dbdir_rec_t *o) {
  o->zid = z->zid;
  o->stamp_gen = z->stamp_gen;
  o->stamp_time = z->stamp_time;
  o->state = z->state;
  o->flags = z->flags;
  o->serial = z->serial;
  o->seq = z->seq;
  o->seq_set = true;
  o->settings = z->settings;
  o->source_id = z->source_id;
  memcpy(o->digest, z->digest, 32);
}

#ifdef KARIDNS_UNIT_TEST
_Atomic(const char *) db_store_test_rec_fault_zone;       /* dir_rec_get() cannot read the record of this zone (a damaged cell) */
#endif
static bool dir_rec_get(const char *view, const char *zone, dbdir_rec_t *o) {
#ifdef KARIDNS_UNIT_TEST
  {
    const char *fz = atomic_load_explicit(&db_store_test_rec_fault_zone, memory_order_acquire);
    if (fz && zone && strcmp(fz, zone) == 0) return false;
  }
#endif
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!st || !store_name(zone, name, sizeof(name), &nlen)) return false;
  bool ok = false;
  store_read_lock();
  int vid = store_view_id(st, view);
  uint32_t zid = vid >= 0 ? store_find(st, (uint16_t)vid, name, nlen) : STORE_NONE;
  store_zone_t z;
  if (zid != STORE_NONE && store_zone_get(st, zid, &z) == 0 && !rec_memory(z.flags)) {
    rec_from_zone(&z, o);
    ok = true;
  }
  store_read_unlock();
  return ok;
}

/* 0.7 M4: has the record stayed as it was read?  The registry asks this inside its lock where it used to read the record again by name (the search in the name index and the two cells: page faults on the mapped tables, on ZFS a copy out of the ARC, while the lock is held and every other attach waits) */
static bool dir_rec_unchanged(const dbdir_rec_t *r) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  return st && r->seq_set && store_zone_unchanged(st, r->zid, r->seq);
}

/* The same for a caller that holds the registry lock: the readers of the store wait for a cell that is being written, up to half a second, and sleep while they do; here they spin a little and give up (-1). */
static int dir_rec_get_nb(const char *view, const char *zone, dbdir_rec_t *o) {
  const bool was = store_reader_nosleep(true);
  const bool ok = dir_rec_get(view, zone, o);
  const bool busy = store_reader_busy_take();
  store_reader_nosleep(was);
  return busy ? -1 : ok ? 1 : 0;
}

static void view_identity(const database_config_t *db, const view_config_t *v, uint8_t out[32]);

/* a view that the store did not know when it was opened (the configuration was reloaded with a new view): its identity is noted as at the start, so that the next start trusts what is stored */
static bool view_identity_now(const char *view, uint8_t want[32], uint64_t *gen);
static void note_view_identity(store_t *st, int vid, const char *view) {
  uint8_t want[32];
  if (view_identity_now(view, want, NULL)) {
    uint64_t id8;
    memcpy(&id8, want, DBS_CFGID);
    atomic_store_explicit(&G.cfgid[vid], id8, memory_order_relaxed);
    (void)store_set_cursor(st, (uint16_t)vid, 0, want, DBS_CFGID);
    if (vid < 32) atomic_fetch_or(&G.dir_pending, 1u << vid);          /* (the store has no list of this view's zones yet: until a pass made it, db_store_start()) */
  }
}

/* the view's identity (view_identity()) by the configuration in force, and the generation of that; false: it takes no zones of a database */
static bool view_identity_now(const char *view, uint8_t want[32], uint64_t *gen) {
  bool ok = false;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  if (cfg && cfg->database.enabled) {
    for (const view_config_t *v = cfg->views; v; v = v->next) {
      if (v->name && strcmp(v->name, view) == 0 && !v->database_none) {
        view_identity(&cfg->database, v, want);
        if (gen) *gen = cfg->generation;
        ok = true;
        break;
      }
    }
  }
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return ok;
}

/* the id of the view in the store; the store gets the view when it has none (the configuration was reloaded with a new view).  < 0: no room */
static int view_ensure(store_t *st, const char *view) {
  int vid = store_view_id(st, view);
  if (vid >= 0) return vid;
  vid = store_view_add(st, view);
  if (vid < 0) {
    note_error(ERRC_RECORD, "the view", view, vid);
    return vid;
  }
  atomic_fetch_add(&G.view_gen, 1);
  note_view_identity(st, vid, view);
  return vid;
}

/* The flags of the store's record that the image says (the engine and the scan read them without the image). */
static uint16_t image_store_flags(const zone_image_t *img) {
  uint16_t flags = 0;
  if (img->flags & ZONE_IMAGE_F_ALIAS) flags |= STORE_F_ALIAS;
  if (img->flags & ZONE_IMAGE_F_WILDCARD) flags |= STORE_F_WILDCARD;
  if (img->n_nsec > 0 || img->n_n3chains > 0) flags |= STORE_F_PRESIGNED;
  return flags;
}

/* The record a put of img makes (the name, the view, the meta with the stamp of the record that is there) and whether the store has this version already.  The same for the put itself and for the stage
 * of its image before the records lock (db_store_commit_stage_img()).  0, or a negative errno; -ENOTSUP: not a zone the store can hold. */
typedef struct {
  char name[DBS_NAME_MAX];
  size_t nlen;
  int vid;
  store_meta_t m;
  bool same;
  bool stored;                   /* the record has an image of this zone (another version than this one, unless same) */
  bool known;                    /* the record has this version already, and no image of it */
  bool rec_only;                 /* the record has no image of any version, whatever domain it is of */
  uint16_t cflags;
  uint32_t zid;
} dir_put_t;
static int dir_put_prepare(store_t *st, const char *view, const char *zone, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, bool create, dir_put_t *pp) {
  char *const name = pp->name;
  size_t nlen;
  if (!store_name(zone, name, sizeof(pp->name), &nlen)) return -ENOTSUP;
  if (img->n_rrs == 0) return -ENOTSUP;
  const int vid = create ? view_ensure(st, view) : store_view_id(st, view);      /* (the stage before the lock makes no view: that is a write of the store, made inside the lock by the put) */
  if (vid < 0) return vid;
  const uint16_t flags = image_store_flags(img);
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.source_id = source_id;
  m.source = (uint16_t)vid;
  m.flags = flags;
  m.serial = serial;
  m.settings = settings;
  memcpy(m.digest, digest, STORE_DIGEST_LEN);
  /* the store has this version already (a restart that reads every zone again): nothing to write */
  store_zone_t cur;
  bool same = false, stored = false, known = false, rec_only = false;
  uint16_t cflags = 0;
  uint32_t zid = STORE_NONE;
  store_read_lock();
  zid = store_find(st, (uint16_t)vid, name, nlen);
  if (zid != STORE_NONE && store_zone_get(st, zid, &cur) == 0) {
    if (cur.source_id == source_id || cur.source_id == 0) {          /* 0.7 WP7b: the stamp the reconcile asked this version with stays with the record (the body carries none) */
      m.stamp_gen = cur.stamp_gen;
      m.stamp_time = cur.stamp_time;
      m.flags |= cur.flags & STORE_F_SIGNER_UNSIGNED;       /* (signer-wait: the version is one the signer has not signed yet; the next version that is not held clears it) */
    }
    /* (the digest is of what the database has, not of the image: the same rows give another image when a version of KariDNS that makes it otherwise wrote it.  0.7 kept an RR that the zone has twice; it is
     * written again when the zone is read, `karictl reload <zone> force`) */
    if (cur.state == STORE_STATE_STORED && cur.img_len == img->total_size && cur.serial == serial && cur.source_id == source_id && cur.settings == settings && memcmp(cur.digest, digest, STORE_DIGEST_LEN) == 0 &&
        cur.stamp_gen == m.stamp_gen && cur.stamp_time == m.stamp_time)
      same = true;
    stored = cur.state == STORE_STATE_STORED && (cur.source_id == source_id || cur.source_id == 0);
    rec_only = cur.state == STORE_STATE_KNOWN;
    known = rec_only && cur.serial == serial && cur.source_id == source_id && memcmp(cur.digest, digest, STORE_DIGEST_LEN) == 0;
    cflags = cur.flags;
  }
  store_read_unlock();
  pp->nlen = nlen;
  pp->vid = vid;
  memcpy(&pp->m, &m, sizeof(m));                          /* (a copy of the bytes, the padding too: store_put_ex() compares the meta of a stage with the one of the put by memcmp()) */
  pp->same = same;
  pp->stored = stored;
  pp->known = known;
  pp->rec_only = rec_only;
  pp->cflags = cflags;
  pp->zid = zid;
  return 0;
}

/* An image goes to the store (0.7 M3: the loader built it, the stream thread validated it; there is no entry for a zone that a bulk fetch brings).  *zid: the zone's id.
 * 0, or a negative errno; -ENOTSUP: not a zone the store can hold (the root zone, a name too long, no records). */
static void force_fetch_clear(uint32_t zid);

static int dir_put_img_locked(const char *view, const char *zone, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid_out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return -ENODEV;
  if (t_put_refuse) return -ECANCELED;                     /* (the commit was refused: the body is not for the record's stamp any more, db_store_commit_begin()) */
  dir_put_t pp;
  const int pr = dir_put_prepare(st, view, zone, img, source_id, serial, digest, settings, true, &pp);
  if (pr != 0) return pr;
  const char *const name = pp.name;
  const size_t nlen = pp.nlen;
  const int vid = pp.vid;
  store_meta_t m;
  memcpy(&m, &pp.m, sizeof(m));
  const bool same = pp.same;
  const uint16_t cflags = pp.cflags;
  uint32_t zid = pp.zid;
  if (same) {
    atomic_fetch_add(&G.wt_skipped, 1);
    const uint16_t over = STORE_F_STALE | STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | STORE_F_NONSTORE | STORE_F_KIND_CHG;
    const int fr = cflags & over ? store_set_flags(st, zid, 0, over) : 0;       /* (the body that was asked for is this version) */
    if (fr < 0) {                                          /* (the record still says that its image is old, or no primary's: not stored, and written again) */
      note_error(ERRC_RECORD, "the record of zone", zone, fr);
      return fr;
    }
    if (cflags & STORE_F_NONSTORE) xfr_store_db_primary_stored(view, zone);
    *zid_out = zid;
    return 0;
  }
  const unsigned labels = store_name_labels(name, nlen);
  dmax_raise(vid, labels);                                  /* (before the zone is in the index: the lookup must ask for it the moment it can be found; again below, after a delete's refresh) */
  int r = store_put(st, (uint16_t)vid, name, nlen, &m, img, img->total_size, &zid);
  if (r == -EEXIST && source_id != 0) {                    /* the domain id is another zone of the store (a renamed domain): that one goes, the new name is put */
    /* The old name goes through the registry (dbreg_delete()), not the store alone: the zone may be attached under the old name, and its element and entry would stay (counted resident, reachable by the
     * attach table) with no record behind them.  The registry's lock is not held here (dbreg_commit_store() calls the store before it takes it). */
    char oldname[STORE_NAME_MAX + 2];
    oldname[0] = '\0';
    store_zone_t oz;
    store_read_lock();
    uint32_t old = store_find_source(st, m.source, source_id, (uint16_t)vid);
    if (old != STORE_NONE && store_zone_get(st, old, &oz) == 0) snprintf(oldname, sizeof(oldname), "%s.", oz.name);
    store_read_unlock();
    if (oldname[0] && dbreg_delete(view, oldname, source_id) > 0) r = store_put(st, (uint16_t)vid, name, nlen, &m, img, img->total_size, &zid);
    else if (old != STORE_NONE && !oldname[0] && store_delete(st, old) == 0) { force_fetch_clear(old); r = store_put(st, (uint16_t)vid, name, nlen, &m, img, img->total_size, &zid); }       /* (a record whose name cannot be read) */
  }
  if (r == 0) {
    dmax_raise(vid, labels);
    atomic_fetch_add(&G.wt_put, 1);
    if (!pp.stored || (cflags & STORE_F_NONSTORE)) xfr_store_db_primary_stored(view, zone);      /* (the image of a record that was a secondary's is the one of before it was) */
    *zid_out = zid;
    return 0;
  }
  /* the image that is there is the older version: the record says so (a change of the database did already; a body that came without one, or a write of a batch, did not), and a restart asks for the body */
  if (pp.stored && !(cflags & STORE_F_STALE)) (void)store_set_flags(st, pp.zid, STORE_F_STALE, 0);
  /* a zone that has only its record is served from memory, and may leave it: the record gets the version (no image), as that of a zone that a full store keeps without one, so that the same version read again is
   * no change of the zone (NOTIFY).  (A disk that does not take that either: the record stays as it was) */
  if (pp.rec_only && !pp.known && !(cflags & (STORE_F_NONSTORE | STORE_F_KIND_CHG)) && (r == -EIO || r == -ENOSPC)) (void)store_set_known(st, (uint16_t)vid, name, nlen, &m, NULL);
  note_error(ERRC_IMAGE, "the image of zone", zone, r);
  return r;
}


/* 0.7 (CI flake row 53): the image of a commit is written to the store BEFORE the records lock is taken (store_put_stage(), dns_store.c).  Inside the lock that write waited on UFS, under parallel I/O,
 * for the vnode lock of the segment or for a buffer, 25 to 125 ms at a time here and 647 ms in the CI failure (every slow hold of the lock was it), and every other thread that waits for the lock waited
 * behind it (in store mode the ingest thread commits its own bodies too, so the gain is for the other waiters: the reconcile thread, the lookups' answers, the other builders).  The builder calls one of
 * these before db_store_commit_begin(); the put that follows inside the step finds the record written (the same meta, name and image: otherwise it writes it itself, as before), and
 * db_store_commit_end() gives the stage up when no put followed (a refused commit, a zone that is in memory, a version the store has).  The window is the write and the wait for the lock (at most
 * REC_STAGE_WAIT_MS), during which the thread holds ap_mu (the other writers of images wait) and an io_hold.  No stage inside a records lock or with one pending, and none for a view the store does not
 * have yet (the put makes it inside the lock). */
static void commit_stage_img(store_t *st, const char *view, const char *zone, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings) {
  dir_put_t pp;
  if (dir_put_prepare(st, view, zone, img, source_id, serial, digest, settings, false, &pp) != 0 || pp.same) return;
  (void)store_put_stage(st, (uint16_t)pp.vid, pp.name, pp.nlen, &pp.m, img, img->total_size);
}

/* a body that goes to the store as it is (the call of dbreg_commit_store_only()) */
void db_store_commit_stage_img(const char *view, const char *zone, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !img || t_rec_depth != 0 || store_put_staged()) return;
  commit_stage_img(st, view, zone, img, source_id, serial, digest, dir_settings_id(shared));
}

/* the version of the entry (the call of dir_put_locked(): the version is pinned while its image is read) */
void db_store_commit_stage_entry(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32]) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !entry || t_rec_depth != 0 || store_put_staged()) return;
  zone_version_t *v = NULL;
  bool pinned = false;
  rcu_aux_read_lock();
  v = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  if (v && v->image && v->image->n_rrs > 0 && atomic_load_explicit(&entry->serial, memory_order_relaxed) == serial) {
    atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
    pinned = true;
  }
  rcu_aux_read_unlock();
  if (!pinned) return;
  commit_stage_img(st, view, zone, v->image, source_id, serial, digest, db_store_settings_id_of(entry));
  atomic_fetch_sub_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
}

/* The version of the entry goes to the store (the install of the loader's zone has made the entry and published its version; the registry commit follows).  *zid: the zone's id.
 * 0, or a negative errno; -ENOTSUP: not a zone the store can hold (the root zone, a name too long, no records, another serial by now). */
static int dir_put_locked(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid_out) {
  if (!atomic_load_explicit(&G.st, memory_order_acquire)) return -ENODEV;
  if (t_put_refuse) return -ECANCELED;
  /* the version is pinned while it is copied (a dynamic UPDATE or a newer install may replace it meanwhile) */
  zone_version_t *v = NULL;
  int rc = -ENOTSUP;
  rcu_aux_read_lock();
  v = atomic_load_explicit(&entry->rcu.active, memory_order_acquire);
  if (v && v->image && v->image->n_rrs > 0 && atomic_load_explicit(&entry->serial, memory_order_relaxed) == serial) {
    atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
    rc = 0;
  }
  rcu_aux_read_unlock();
  if (rc != 0) return rc;
  rc = dir_put_img_locked(view, zone, v->image, source_id, serial, digest, settings, zid_out);
  atomic_fetch_sub_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
  return rc;
}

/* the image-only form: for the registry's store-only commit of a body nobody waits for (dbdir_ops_t.put_image) */
static int dir_put_img(const char *view, const char *zone, const zone_image_t *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid_out) {
  rec_lock();
  int r = dir_put_img_locked(view, zone, img, source_id, serial, digest, settings, zid_out);
  rec_unlock();
  return r;
}

static int dir_put(const char *view, const char *zone, zone_db_entry_t *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32], uint32_t settings, uint32_t *zid_out) {
  rec_lock();
  int r = dir_put_locked(view, zone, entry, source_id, serial, digest, settings, zid_out);
  rec_unlock();
  return r;
}

static int dir_del_locked(const char *view, const char *zone, int64_t source_id, bool *had) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char name[DBS_NAME_MAX];
  size_t nlen;
  *had = false;
  if (!st || !store_name(zone, name, sizeof(name), &nlen)) return 0;
  store_zone_t cur;
  int vid;
  uint32_t zid = STORE_NONE;
  store_read_lock();
  vid = store_view_id(st, view);
  if (vid >= 0) zid = store_find(st, (uint16_t)vid, name, nlen);
  int gr = zid != STORE_NONE ? store_zone_get(st, zid, &cur) : -ENOENT;
  store_read_unlock();
  if (gr != 0 && gr != -EBADMSG) return 0;
  if (gr == 0 && source_id != 0 && cur.source_id != 0 && cur.source_id != source_id) return 0;      /* (another source id owns the name) */
  int r = store_delete(st, zid);
  if (r == 0) {
    force_fetch_clear(zid);
    *had = true;
    atomic_fetch_add(&G.wt_deleted, 1);
    dmax_refresh(st, vid);
  } else if (r != -ENOENT) {
    note_error(ERRC_DELETE, "the delete of zone", zone, r);
  }
  return r;
}

static int dir_del(const char *view, const char *zone, int64_t source_id, bool *had) {
  rec_lock();
  int r = dir_del_locked(view, zone, source_id, had);
  rec_unlock();
  return r;
}

/* the record loses its image (it is damaged, or the version is not trusted): the zone is read from the database again.  The name finds the record also when its cell cannot be read. */
static void set_known_by_name_locked(const char *view, const char *zone, int64_t source_id, uint32_t serial) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!st || !store_name(zone, name, sizeof(name), &nlen)) return;
  int vid = store_view_id(st, view);
  uint32_t zid = STORE_NONE;
  store_read_lock();
  if (vid >= 0) zid = store_find(st, (uint16_t)vid, name, nlen);
  store_read_unlock();
  if (zid == STORE_NONE) return;
  store_meta_t m;
  memset(&m, 0, sizeof(m));
  m.source_id = source_id;
  m.source = (uint16_t)vid;
  m.serial = serial;
  if (store_set_known(st, (uint16_t)vid, name, nlen, &m, NULL) == 0) atomic_fetch_add(&G.wt_invalidated, 1);
}

static void ref_read_note(uint32_t zid);
static void dir_note_flags(uint32_t zid, uint16_t set, uint16_t clear) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (st && (set & STORE_F_REJECTED_NEW)) ref_read_note(zid);
  if (st) (void)store_set_flags(st, zid, set, clear);
}

static uint64_t dir_counters(int what) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return 0;
  store_stats_t ss;
  store_stats(st, &ss);
  /* 0.7 (2.2): the secondaries' copies (the reserved view) are no zones of the database: their figures are taken out */
  const int xv = xfr_store_vid();
  if (xv >= 0 && xv < STORE_MAX_VIEWS) {
    ss.zones_known -= ss.views[xv].known <= ss.zones_known ? ss.views[xv].known : ss.zones_known;
    ss.zones_stored -= ss.views[xv].stored <= ss.zones_stored ? ss.views[xv].stored : ss.zones_stored;
  }
  switch (what) {
  case 0: return ss.zones_known + ss.zones_stored > ss.zones_nonstore ? ss.zones_known + ss.zones_stored - ss.zones_nonstore : 0;      /* (the records of the database's secondary and catalog zones are the memory of a zone that the heap directory holds: counted there) */
  case 1: return ss.zones_stored;
  case 2: return ss.zones_known;
  case 3: return ss.zones_rejected;
  case 4: return atomic_load_explicit(&AT.live, memory_order_relaxed);
  case 5: {                                                  /* slots of the attach table (read inside a section: a retired table is freed once no section can see it) */
    rcu_aux_read_lock();
    const att_tab_t *t = atomic_load_explicit(&AT.tab, memory_order_acquire);
    const uint64_t cap = t ? t->cap : 0;
    rcu_aux_read_unlock();
    return cap;
  }
  case 6: return atomic_load_explicit(&AT.grows, memory_order_relaxed);
  case 7: return atomic_load_explicit(&AT.shrinks, memory_order_relaxed);
  case 8: return atomic_load_explicit(&AT.grows_bg, memory_order_relaxed);
  case 9: { pthread_mutex_lock(&AT.lock); const uint64_t p = AT.prep ? 1 : 0; pthread_mutex_unlock(&AT.lock); return p; }         /* a bigger table is being made */
  default: return 0;
  }
}

/* design 6.7: the texts of rejected zones, by zone id, in err.ring of the store (dbreg_err_set_sink(), dns_server_internal.h) */
static void err_sink_put(uint32_t zid, uint32_t tag, uint64_t stamp, const char *text) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (st && zid != STORE_NONE) (void)store_err_put(st, zid, tag, stamp, text);
}
/* a zone id is reused after a delete (and a text can be left from before a crash): the text is the zone's only when the name tag and the version stamp are the ones it was put with */
static bool err_sink_get(uint32_t zid, uint32_t tag, uint64_t stamp, char *out, size_t cap) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_err_t e;
  if (!st || zid == STORE_NONE || !cap || store_err_get(st, zid, &e) != 0) return false;
  if (e.tag != (tag & 0xFFFFFFu) || e.stamp_gen != stamp) return false;
  snprintf(out, cap, "%s", e.text);
  return true;
}
static void err_sink_clear(uint32_t zid) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (st && zid != STORE_NONE) (void)store_err_clear(st, zid);
}
static const dbreg_err_sink_t g_err_sink = { err_sink_put, err_sink_get, err_sink_clear };

/* the figures `karictl store` has of the server's tables (dns_store_status.h) */
static bool extra_status_cb(store_extra_t *x) {
  zone_entry_pool_stats_t ep;
  zone_entry_pool_stats(&ep);
  dbreg_cache_stats_t cs;
  dbreg_cache_stats(&cs);
  x->pool_used = ep.used;
  x->pool_slabs = ep.slabs;
  x->pool_slab_bytes = ep.slab_bytes;
  x->pool_slot_bytes = ep.slot_bytes;
  x->pool_free_slots = ep.free_slots;
  x->attach_slots = dir_counters(5);
  x->attach_grows = dir_counters(6);
  x->attach_shrinks = dir_counters(7);
  dbreg_fold_stats(&x->folded, &x->fold_rows, &x->fold_replaced);
  size_t n = 0;
  dbreg_err_stats(&n, &x->err_noted, &x->err_dropped);
  x->err_texts = n;
  x->sampled_detaches = cs.sampled;
  x->detach_lock_yields = cs.evict_yields;
  x->wa_ok = atomic_load(&G.wa_ok);
  x->wa_cold = atomic_load(&G.wa_cold);
  x->wa_over = atomic_load(&G.wa_over);
  x->wa_claim = atomic_load(&G.wa_claim);
  x->wa_fail = atomic_load(&G.wa_fail);
  x->wa_decline = atomic_load(&G.wa_decline);
  x->wa_full = atomic_load(&G.wa_full);
  x->wa_adopted = atomic_load(&G.wa_adopted);
  x->wa_lost = atomic_load(&G.wa_lost);
  x->wa_ns = atomic_load(&G.wa_ns);
  x->wa_max_ns = atomic_load(&G.wa_max_ns);
  x->wa_slow = atomic_load(&G.wa_slow);
  x->build_n = atomic_load(&G.build_n);
  x->build_ns = atomic_load(&G.build_ns);
  x->hot_state = atomic_load(&G.hot_state);
  x->hot_listed = atomic_load(&G.hot_listed);
  x->hot_attached = atomic_load(&G.hot_attached);
  x->hot_skipped = atomic_load(&G.hot_skipped);
  x->hot_written = atomic_load(&G.hot_written);
  x->hot_threads = atomic_load(&G.hot_nthr);
  x->hot_per_s = hot_rate(x->hot_attached);
  park_attach_counts(&x->att_shed, &x->att_newest, &x->att_queued);
  park_fg_counts(&x->att_fg_waiting, &x->att_bg_requests, &x->att_fg_drift);
  store_nofault_counts(&x->cold_mincore, &x->cold_cached, &x->cold_pages);
  store_mincore_times(&x->cold_mc_max_us, &x->cold_mc_slow1, &x->cold_mc_slow100);
  store_residency_counts(&x->res);
  park_cold_counts(&x->cold_asked, &x->cold_stale, &x->cold_shed_admit);
  x->cold_dead = park_cold_dead_count();
  x->cold_rejoin = park_cold_rejoin_count();
  db_store_cold_counts(&x->cold_walks, &x->cold_found);
  return true;
}

/* 0.7 (secondary store 11): `karictl store` xfr.* */
static bool xfr_status_cb(store_xfr_t *x) {
  xfr_store_counters(x);
  return true;
}

static bool worker_attach(const view_snapshot_t *vs, const zref_t *pel, int widx);       /* (0.7 fix 7, below) */

/* the view and the name (with its trailing dot) of the zone that has this id now */
static bool dir_zid_name(uint32_t zid, char *view, size_t vcap, char *zone, size_t zcap) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return false;
  store_zone_t z;
  store_read_lock();
  const bool ok = store_zone_get(st, zid, &z) == 0;
  const char *vn = ok ? store_view_name(st, z.view) : NULL;
  if (vn) snprintf(view, vcap, "%s", vn);
  store_read_unlock();
  if (!vn) return false;
  snprintf(zone, zcap, "%s.", strcmp(z.name, ".") == 0 ? "" : z.name);
  return true;
}
static const dbdir_ops_t g_ops = {
  .view_sid = dir_view_sid,
  .view_gen = dir_view_gen,
  .depth_max = dir_depth_max,
  .depth_min = dir_depth_min,
  .find = dir_find,
  .settings = dir_settings,
  .settings_id = dir_settings_id,
  .rec_get = dir_rec_get,
  .rec_get_nb = dir_rec_get_nb,
  .rec_unchanged = dir_rec_unchanged,
  .put = dir_put,
  .put_image = dir_put_img,
  .zid_name = dir_zid_name,
  .del = dir_del,
  .note_flags = dir_note_flags,
  .attach_reserve = dir_attach_reserve,
  .attach_put = dir_attach_put,
  .attach_remove = dir_attach_remove,
  .attach_count = dir_attach_count,
  .attach_get = dir_attach_get,
  .attach_pos = dir_attach_pos,
  .attach_next = dir_attach_next,
  .attach_sample = dir_attach_sample,
  .attach_tab_id = dir_attach_tab_id,
  .counters = dir_counters,
  .worker_attach = worker_attach,
};

/* tests that set an absolute memory-limit and count the zones it takes out of memory (test_db_store.c S5, CI flake "s5 copy"): the zones get the limit less the bytes of the store's tables
 * (tables_charge()), which grow with the writes of the test and fall at a checkpoint, so under load the effective limit fell to a tenth of the one set (cache_lim_eff()) and the round took out nearly
 * every zone, the hot one with them.  While this is set the ticker charges nothing and the zones get the limit as set. */
#ifdef KARIDNS_UNIT_TEST
_Atomic bool db_store_test_no_tables_charge;
#define TABLES_CHARGE_ON() (!atomic_load_explicit(&db_store_test_no_tables_charge, memory_order_relaxed))
#else
#define TABLES_CHARGE_ON() true
#endif
/* 0.7: the store's tables are private memory (store.tables.private_bytes), counted in memory-limit (dbreg_cache_set_fixed()); a WARNING (once an hour at most) when they take half of the
 * limit or more: the zones get what is left, at least a tenth of the limit */
static void tables_charge(uint64_t priv, int64_t now_ms, _Atomic int64_t *warned_ms) {
  dbreg_cache_set_fixed(priv);
  const uint64_t lim = dbreg_cache_limit();
  if (!lim || priv < lim / 2 || !dns_said_once_per(warned_ms, now_ms, 3600000)) return;
  syslog(LOG_WARNING, "[DB] the tables of the zone store hold %" PRIu64 " MB of memory, counted in memory-limit (%" PRIu64 " MB): the zones in memory get %" PRIu64 " MB; raise memory-limit "
         "by the size of the tables (about 200 bytes a zone) (store.tables.private_bytes)", priv >> 20, lim >> 20, (priv + lim / 10 < lim ? lim - priv : lim / 10) >> 20);
}

/* 0.7, the unlogged bulk fill (store_bulk_begin()): it ends once the passes of every view ended complete (STORE_BULK_PASSED, db_recon_end()) and the fill is over in every view, seen at two ticks in a
 * row: no pass runs, no body of the fill is in flight, and no zone waits for its body (known_now == 0), or the scan of the wanted bodies is over, after it has gone through the store once in this run,
 * with nothing more to ask for (db_ingest_fill_scan(): the KNOWN records left are the ones the fill does not fetch, refused or not stored; after a restart the scan begins only with the loader, so the
 * fill does not end before it), or it has found only zones of views whose database cannot be read for a minute (db_ingest_fill_away()).  The end itself is the checkpoint thread's (store_bulk_end() does not wait), and only while no pass began meanwhile (STORE_BULK_END_IF_PASSED).
 * A pass that ended as one that is not complete (a zone whose name cannot be read: every pass ends so until somebody repairs it; or an error of the database in the middle of the listing), or before every view had a complete one (the database of another cannot be opened), keeps the fill for the next
 * pass for a minute, and for as long as the bodies of what it listed come (it is looked at every 100 ms then, BULK_LOOK_MS: a database that is written all the time gets a pass after the other, and a look once a second could
 * find one running each time, for as long as the two kept their step).  Then the fill ends in the same way: what the next passes bring is logged, and no zone stays without a journal for longer.  Ticker thread only */
#define BULK_EARLY_MAX_MS (10 * 60 * 1000)
#define BULK_SHORT_MAX_MS (60 * 1000)
#ifdef KARIDNS_UNIT_TEST
_Atomic int64_t db_store_test_bulk_early_max_ms;           /* (tests: a shorter bound than BULK_EARLY_MAX_MS; 0 = the constant) */
#define BULK_EARLY_BOUND() (atomic_load_explicit(&db_store_test_bulk_early_max_ms, memory_order_relaxed) > 0 ? atomic_load_explicit(&db_store_test_bulk_early_max_ms, memory_order_relaxed) : BULK_EARLY_MAX_MS)
_Atomic int64_t db_store_test_bulk_short_max_ms;           /* (... and than BULK_SHORT_MAX_MS) */
_Atomic int64_t db_store_test_tick_ms;                     /* (... when the last tick looked for the end of the fill) */
#define BULK_SHORT_BOUND() (atomic_load_explicit(&db_store_test_bulk_short_max_ms, memory_order_relaxed) > 0 ? atomic_load_explicit(&db_store_test_bulk_short_max_ms, memory_order_relaxed) : BULK_SHORT_MAX_MS)
#else
#define BULK_EARLY_BOUND() BULK_EARLY_MAX_MS
#define BULK_SHORT_BOUND() BULK_SHORT_MAX_MS
#endif
#define BULK_LOOK_MS 100
/* is the end waited for between two passes that are not complete? */
static bool bulk_looks(store_t *st) { return st && store_bulk(st) == 1 && atomic_load_explicit(&G.bulk_short_ms, memory_order_relaxed) != 0; }
/* tick: the call of once a second; else one of those between (bulk_looks()), which only adds to what the ticks saw */
static void bulk_end_check(store_t *st, bool tick) {
  {                                                          /* (0.7 first-fill latency: a fill begun at the start whose first pass never began: the database cannot be read, no loader came) */
    const int64_t e = atomic_load_explicit(&G.bulk_early_ms, memory_order_relaxed);
    if (e && store_bulk(st) == 1 && dns_mono_ns() / 1000000 - e >= (int64_t)BULK_EARLY_BOUND()) {
      syslog(LOG_NOTICE, "[Store] no pass of the database began in %d minutes since the start: the unlogged first fill is given up, the store keeps its journal (the fill goes on logged when the loader comes)",
             BULK_EARLY_MAX_MS / 60000);
      atomic_store_explicit(&G.bulk_early_ms, 0, memory_order_relaxed);
      (void)store_bulk_end(st, 0);
    }
  }
  static bool armed;
  static bool asked;                                         /* (0.7: with an index delta the end waits for its build: the call is repeated, the line said once) */
  static unsigned quiet;
  static int64_t quiet_ms;                                   /* (the two times that nothing is on are most of a second apart at least) */
  static int how0;
  db_recon_status_t r;
  db_recon_status(&r);                                       /* (first: the end of a pass writes the two below before it is no longer active) */
  const int how = store_bulk(st);
  if (how == 0) atomic_store_explicit(&G.bulk_short_ms, 0, memory_order_relaxed);
  const int64_t from = how == 1 ? atomic_load_explicit(&G.bulk_short_ms, memory_order_relaxed) : 0;      /* (1: the passes have not all ended complete) */
  if (how != how0 || (how != 2 && from == 0)) {
    how0 = how;
    armed = false;
    asked = false;
    if (how != 2 && from == 0) return;
  }
  if (how == 1 && r.active) return;                          /* (the next pass; what was seen before it counts: while a name cannot be read and the database is written all the time a pass follows the other, with less than the time of two looks between them) */
  bool scan_on = false;
  const uint64_t idle = db_ingest_fill_scan(&scan_on);     /* (not `since the passes ended': the scan of a small database was over before this saw the end, and with one refused zone the fill never ended) */
  if (!armed) {
    armed = true;
    quiet = 0;
  }
  const bool away = db_ingest_fill_away();                   /* (the fill of the other views does not wait without a journal for a database that may be away for hours; its own zones, and a body that such a database never sends and that is waited for, come logged) */
  if (r.active || (!away && (r.in_flight > 0 || (r.known_now > 0 && (scan_on || idle == 0))))) {
    if (tick) quiet = 0;                                     /* (just after a pass the scan is on for a moment, each time) */
    return;
  }
  const int64_t now_ms = dns_mono_ns() / 1000000;
  if (quiet == 0 || tick || now_ms - quiet_ms >= 900) {
    quiet++;
    quiet_ms = now_ms;
  }
  if (quiet < 2) return;
  if (how == 1 && dns_mono_ns() / 1000000 - from < (int64_t)BULK_SHORT_BOUND()) return;
  if (!asked && how == 1) syslog(LOG_NOTICE, "[Store] the first fill has every zone that could be listed, and not every view was listed completely: it does not wait for that without a journal, the store keeps its journal again");
  else if (!asked) syslog(LOG_INFO, "[Store] the first fill is over (%llu zone(s) without a body that the fill does not fetch): the store keeps its journal again", (unsigned long long)r.known_now);
  asked = true;
  (void)store_bulk_end(st, how == 1 ? 0 : STORE_BULK_END_IF_PASSED);
  armed = false;
}

/* the time of the store: group commit and checkpoint, once a second */
static void *ticker_thread(void *arg) {
  dns_thread_name("kd-ticker");
  (void)arg;
  rcu_aux_thread_pin();
  _Atomic int64_t warned_ms = 0;
  int64_t next_ns = dns_mono_ns() + 1000000000;             /* (the next tick) */
  pthread_mutex_lock(&G.wlock);
  while (!G.wstop) {
    store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
    int64_t at = next_ns;
    if (bulk_looks(st) && dns_mono_ns() + (int64_t)BULK_LOOK_MS * 1000000 < at) at = dns_mono_ns() + (int64_t)BULK_LOOK_MS * 1000000;
    const struct timespec ts = { .tv_sec = (time_t)(at / 1000000000), .tv_nsec = (long)(at % 1000000000) };      /* (G.wcv's clock, wcv_init()) */
    (void)pthread_cond_timedwait(&G.wcv, &G.wlock, &ts);
    if (G.wstop) break;
    st = atomic_load_explicit(&G.st, memory_order_acquire);
    if (dns_mono_ns() < next_ns) {
      if (bulk_looks(st)) {
        pthread_mutex_unlock(&G.wlock);
        bulk_end_check(st, false);
        pthread_mutex_lock(&G.wlock);
      }
      continue;
    }
    if (st) {
      pthread_mutex_unlock(&G.wlock);
      (void)store_tick(st);
      db_store_mem_limit_sync();
      bulk_end_check(st, true);
#ifdef KARIDNS_UNIT_TEST
      atomic_store(&db_store_test_tick_ms, dns_mono_ns() / 1000000);
#endif
      store_stats_t ss;
      store_stats(st, &ss);
      if (TABLES_CHARGE_ON()) tables_charge(ss.table_private_bytes + ss.ring_bytes + ss.index_delta_bytes + ss.index_build_bytes, dns_mono_ns() / 1000000, &warned_ms);      /* (0.7: the journal ring is the store's memory too, D4; and the index delta of a pass and the builder's window) */
      pthread_mutex_lock(&G.wlock);
    }
    next_ns = dns_mono_ns() + 1000000000;
  }
  pthread_mutex_unlock(&G.wlock);
  return NULL;
}

/* (after the reconcile thread applied the whole batch: sync_all() in the ingest thread; the commit waits for the ring up to the batch's last record, then syncs) */
static _Atomic uint64_t g_batch_store_errors;
static _Atomic int g_batch_store_last;
int db_store_batch_end(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return 0;
  int r = store_commit(st);
  if (r == -ECANCELED) return r;                       /* (the server stops, db_store_stop(): the loader is not told that the batch was taken, and reads it again at the next start) */
                                                       /* what the batch wrote to the store is made durable (group commit); the acknowledgement of the deferred calls */
  if (atomic_exchange_explicit(&g_settle_failed, false, memory_order_acq_rel) && r == 0) r = -EIO;
  atomic_store_explicit(&g_batch_store_last, r, memory_order_relaxed);
  if (r < 0) {
    const uint64_t n = atomic_fetch_add_explicit(&g_batch_store_errors, 1, memory_order_relaxed) + 1;
    syslog(LOG_ERR, "[Store] (store.write) the end of a batch could not make its records durable: %s (%llu such batches); the store's cursor stays where it was durable, the next start reads "
                    "the changes again (store.journal.state, karictl dbstatus)", strerror(-r), (unsigned long long)n);
  }
  return r;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* attach                                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

typedef struct {
  const store_t *st;
  store_img_t img;
  size_t bytes;
} imgref_t;

static void imgref_free(void *p) {
  imgref_t *r = p;
  atomic_fetch_sub(&G.attached_bytes, r->bytes);
  atomic_fetch_sub(&G.versions_live, 1);
  store_img_release(r->st, &r->img);
  free(r);
}

/* the attach did not work (the record or the image cannot be used, the zone is not the store's to attach): the queries that wait for it are given the park-timeout again and the zone
 * is read from the database.  Only here does a stored zone go to the database.  The workers told are the ones that asked (the claim of the zone: sview, zid; every worker without one). */
/* B1: the claim of a zone id is taken by the store thread that is done with the zone.  The zone id of a record can have been given to another zone since the first worker made the claim (the zone
 * was deleted, a new one took the id): the workers of the claim then include queries for a zone that is gone, which the wake by the new zone's name does not reach (their key is another one) and which
 * would wait for their park-timeout.  The claim keeps the name key of the zone its first worker waited for (park_att_claim_tag()); a key that is not the key of the zone the record holds now says it, and
 * att_gone_wake() sends the workers of the claim the zone id too (park_wake_queue_zid()): the queries that wait for the id and are still waiting after the wake by name ask for the fetch of their own
 * zone, which the database answers as for any zone that was deleted (a failure at once, not the park-timeout).  The wake by the id comes after the wake by name in each worker's ring, so the queries for
 * the new zone are not asked about again.  No claim, or a claim without a key (a worker that attaches by itself), is as before. */
static uint32_t att_take(const char *view, const char *zone, uint16_t sview, uint32_t zid, bool *gone) {
  uint64_t tag = 0;
  const uint32_t ws = park_att_take_tag(sview, zid, &tag);
  *gone = tag != 0 && tag != park_name_key(view, zone);
  return ws;
}

static void att_gone_wake(uint16_t sview, uint32_t zid, uint32_t ws, bool gone) {
  if (gone) park_wake_queue_zid(sview, zid, ws);
}

static void attach_fallback(const char *view, const char *zone, uint16_t sview, uint32_t zid, bool nowait) {
  bool gone = false;
  const uint32_t ws = zid != STORE_NONE ? att_take(view, zone, sview, zid, &gone) : PARK_ATT_ALL;
  if (nowait && ws == PARK_ATT_ALL) return;                  /* (R2 db-store#2: a background/quiet attach that no query claimed must not request a query fetch or broadcast PARK_ATT_ALL) */
  atomic_fetch_add(&G.attach_fallback, 1);
  if (park_fetch_request_any(view, zone, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL)) park_wake_queue_retry(view, zone, ws, true);
  else park_wake_queue_ask(view, zone, ws);                  /* (every shared slot is taken: the workers that asked ask from their own rings, and the queries stay parked until their park-timeout; no SERVFAIL for a busy moment) */
  att_gone_wake(sview, zid, ws, gone);
}

/* the zone is in memory: the workers that asked (the claim of the zone) are woken.  A zone that nobody asked for through a claim (a background attach: a CNAME or glue target, a sibling) has none, and
 * nobody waits for it: no key is sent (it would go to every worker, tens of thousands a second in an attach burst). */
static void attach_wake(const char *view, const char *zone, uint16_t sview, uint32_t zid, bool nowait) {
  bool gone;
  const uint32_t ws = att_take(view, zone, sview, zid, &gone);
  if (nowait && ws == PARK_ATT_ALL) return;
  park_wake_queue_mask(view, zone, ws, false);
  att_gone_wake(sview, zid, ws, gone);
}

static uint32_t clamp_ttl(uint32_t v) { return v > 2147483647u ? 2147483647u : v; }

/* Design 6.4: the answers of a zone do not depend on which zones happen to be in memory.  The glue of a name server that lives in another zone of the view (the target of an NS, MX or SRV
 * record outside this zone) is taken from that zone when it is in memory (append_glue_records()); a zone that is only stored would leave the first answer without it.  So the attach of a
 * zone attaches, in the same job and before its queries are woken, the stored zones that its name server, mail and service targets are in (one level: those are attached without looking at
 * their own targets; at most SIB_MAX of them, the first ones in the order of the zone).  The targets are read from the image before the entry is committed (the image is the attach's own
 * until then: nothing is held, no lock is taken for it); the stored zones they are in are looked up after. */
#define SIB_MAX 8
#define SIB_TARGETS 48
typedef struct {
  int n;
  char t[SIB_TARGETS][DBS_NAME_MAX];
} sib_targets_t;
/* the flags of an attach */
enum {
  ATTF_SIB = 1u,                  /* the stored zones of the zone's name server targets are attached too, before its queries are woken */
  ATTF_BG = 2u,                   /* nobody waits (a CNAME or glue target): the zone is marked to go first when memory-limit needs room */
  ATTF_QUIET = 4u                 /* nobody waits, and the zone is not marked (the hot list): no wake-up, and no read from the database when the attach does not work */
};
static void attach_zone_x(const char *view, const char *zone, uint32_t zid, unsigned fl);

static void sib_collect(const zone_image_t *img, const char *zone, sib_targets_t *out) {
  out->n = 0;
  char tg[DNS_NAME_TEXT_SIZE];
  for (uint32_t i = 0; i < img->n_rrs && out->n < SIB_TARGETS; i++) {
    const uint16_t ty = zone_image_rr_type(img, i);
    if ((ty != 2 && ty != 15 && ty != 33) || zone_image_rr_target(img, i, tg, sizeof(tg)) != 0 || domain_name_is_at_or_below(tg, zone) || strlen(tg) >= DBS_NAME_MAX) continue;
    bool dup = false;
    for (int k = 0; k < out->n && !dup; k++) dup = domain_names_match_ci(out->t[k], tg);
    if (!dup) snprintf(out->t[out->n++], DBS_NAME_MAX, "%s", tg);
  }
}

static void sib_attach(const char *view, const sib_targets_t *tg) {
  if (tg->n == 0) return;
  static _Thread_local char names[SIB_MAX][DBS_NAME_MAX], holders[SIB_MAX][KARIDNS_VIEW_NAME_MAX];
  uint32_t zids[SIB_MAX];
  int n = 0;
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  view_snapshot_t *vs = snap ? snapshot_find_view(snap, view) : NULL;
  for (int i = 0; vs && i < tg->n && n < SIB_MAX; i++) {
    zref_t z;
    zref_clear(&z);
    if (!zref_find_suffix(vs, tg->t[i], &z) || z.entry || z.el || z.busy || z.zid == ZREF_NOZID || z.zstate != ZREF_ST_ABSENT) continue;
    bool same = false;
    for (int k = 0; k < n && !same; k++) same = domain_names_match_ci(names[k], zref_name(&z));
    if (same) continue;
    snprintf(names[n], sizeof(names[0]), "%s", zref_name(&z));
    snprintf(holders[n], sizeof(holders[0]), "%s", z.hview ? z.hview : view);
    zids[n] = z.zid;
    n++;
  }
  rcu_aux_read_unlock();
  for (int k = 0; k < n; k++) attach_zone_x(holders[k], names[k], zids[k], ATTF_BG);               /* (nobody waits for a sibling: it goes first when memory-limit needs room) */
}

void db_store_attach_zone(const char *view, const char *zone) { attach_zone_x(view, zone, STORE_NONE, ATTF_SIB); }
#ifdef KARIDNS_UNIT_TEST
_Atomic uint32_t db_store_test_stale_zid;
void db_store_test_attach_zid(const char *view, const char *zone, uint32_t zid) { attach_zone_x(view, zone, zid, ATTF_QUIET); }
#endif

void db_store_ma_inputs(ma_in_t *in) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return;
  store_stats_t ss;
  store_stats(st, &ss);
  in->store_mode = ss.mode == STORE_MODE_COPY ? MA_STORE_COPY : MA_STORE_MAP;
  in->tables_private_max = ss.table_private_max;              /* (0.7.x: memory-limit counts the private table pages up to this bound) */
  /* (0.7, secondary store 2.2: the secondaries' copies in the reserved view are no zones of the database: a restored copy is a heap version, counted where the secondary's version is) */
  const int xv = xfr_store_vid();
  in->stored_zones = ss.zones_stored;
  if (xv >= 0 && xv < STORE_MAX_VIEWS) in->stored_zones -= ss.views[xv].stored <= in->stored_zones ? ss.views[xv].stored : in->stored_zones;
  in->stored_image_bytes = 0;
  for (uint32_t i = 0; i < ss.nviews && i < STORE_MAX_VIEWS; i++)
    if ((int)i != xv) in->stored_image_bytes += ss.views[i].image_bytes;
}

bool db_store_scrub_running(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return false;
  store_stats_t ss;
  store_stats(st, &ss);
  return ss.scrub_running;
}

/* 0.7 fix 8: is the list of the zones of a database view still being made (a first fill whose first pass has not ended)?  A query for a zone that the pass has not listed yet is refused as for any name
 * the server does not serve; warm-before-serve holds the queries meanwhile. */
bool db_store_directory_wait(void) { return atomic_load_explicit(&G.dir_pending, memory_order_acquire) != 0; }

/* the same for one view (its id in the store, zref_view_sid()): the list of its zones is not complete, so a name that no stored zone covers may still be a zone that the pass has not listed (0.7, the by-name lookup) */
bool db_store_view_pending(int sid) { return sid >= 0 && sid < 32 && (atomic_load_explicit(&G.dir_pending, memory_order_acquire) & (1u << sid)) != 0; }

unsigned db_store_pending_views(char *out, size_t cap) {
  if (out && cap) out[0] = '\0';
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return 0;
  const uint32_t pend = atomic_load_explicit(&G.dir_pending, memory_order_acquire);
  unsigned n = 0;
  size_t len = 0;
  rcu_aux_read_lock();
  server_config_t *cfg = acquire_config_snapshot();
  if (cfg && cfg->database.enabled) {
    for (const view_config_t *v = cfg->views; v; v = v->next) {
      if (!v->name || v->database_none) continue;                         /* (a view that takes no zones of a database, or one the configuration no longer has: its bit, if any, does not count) */
      const int vid = store_view_id(st, v->name);
      if (vid >= 0 && !(vid < 32 && (pend & (1u << vid)))) continue;     /* (a view the store does not know yet, one that a reload added, counts: its first pass is still to come) */
      n++;
      if (out && cap && len + 1 < cap) len += (size_t)snprintf(out + len, cap - len, "%s%s", len ? ", " : "", v->name);
    }
  }
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  if (out && cap && len >= cap) out[cap - 1] = '\0';
  return n;
}

bool db_store_filling(void) {
  db_recon_status_t r;
  db_recon_status(&r);
  return r.known_now > 0 && (r.active || r.in_flight > 0);
}

/* An attach brings a zone into memory, so it has to respect the hard line of memory-limit as a fetch does (a fetch waits for room, the wait queue of the ingest thread): the store thread takes the coldest zones
 * out of memory when the database zones are above the hard line, at most once in a millisecond for all of them (32 zones each time), and attaches in any case (an attach is not made to wait: a zone that is stored is answered, and the cache manager
 * brings the zones back under the limit).  Without this a burst of queries for cold zones (or transfers) attached every zone it asked for faster than the manager's rounds took them out (4.5 MB resident under a limit of 1 MB). */
static void attach_make_room(void) {
  if (!dbreg_cache_limit() || !dbreg_cache_over_limit()) return;
  const int64_t now = dns_mono_ns();
  int64_t next = atomic_load_explicit(&G.room_next_ns, memory_order_relaxed);
  if (now < next || !atomic_compare_exchange_strong_explicit(&G.room_next_ns, &next, now + 1000000, memory_order_relaxed, memory_order_relaxed)) return;
  (void)dbreg_cache_make_room(32, NULL);
}

#ifdef KARIDNS_UNIT_TEST
void (*_Atomic db_store_test_build_hook)(uint32_t zid);
#endif
/* what the first half of an attach has made */
typedef struct {
  zone_db_entry_t *entry;         /* the entry, with the image installed as its version (not registered) */
  zone_ext_shared_t *sh;          /* a reference of the zone's settings that the caller gives back */
  sib_targets_t *sib;             /* the name server targets that are outside the zone (malloc; the caller frees it) */
  zone_image_soa_t nums;
  int cause;                      /* STORE_ATT_ERR_*, why not */
  const char *why;
  char detail[700];               /* what the check of the image said (two names fit) */
  bool damaged;                   /* ... of the image against the record that was read before it: attach_fail() looks whether they belong together */
} att_built_t;
enum { ATB_OK = 0, ATB_FAIL = -1, ATB_DECLINE = -2 };

/* Do any of the targets lie in a stored zone that is not in memory (the lookup of sib_attach())?  vs: the view of the lookup. */
static bool sib_pending(const view_snapshot_t *vs, const sib_targets_t *tg) {
  for (int i = 0; i < tg->n; i++) {
    zref_t z;
    zref_clear(&z);
    if (!zref_find_suffix(vs, tg->t[i], &z) || z.entry || z.el || z.busy || z.zid == ZREF_NOZID || z.zstate != ZREF_ST_ABSENT) continue;
    return true;
  }
  return false;
}

#define VAL_SAMPLE 8u                      /* the validations whose time is counted: one in this many */
/* The first half of an attach, for the store threads and the worker: the image of the record `sz` (zone id `zid`) is read and validated, the entry made.  Nothing of the registry is touched.
 * wview: the caller is a worker (in its read section; the store's read lock is not taken, nothing is logged for a failure): a zone that has stored zones of its name server targets that are not in
 * memory is declined (ATB_DECLINE: the store threads attach those first, so that the first answer has the glue), as a zone whose image cannot be used is (ATB_FAIL; the store threads look at it again
 * and say why).  On a failure everything that was made is given back, but the settings reference and the list of targets (the caller's). */
static int attach_build(const char *view, const char *zone, uint32_t zid, const store_zone_t *sz, unsigned fl, const view_snapshot_t *wview, att_built_t *b) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  memset(b, 0, sizeof(*b));
  b->cause = STORE_ATT_ERR_OTHER;
  b->why = "";
  store_img_t img;
  bool have_img = false;
  zone_version_t *ver = NULL;
  imgref_t *ref = NULL;
  zone_db_entry_t *entry = NULL;
  int rc = ATB_FAIL;
  if (sz->state != STORE_STATE_STORED) {                      /* known, no image */
    atomic_fetch_add(&G.attach_missing, 1);
    b->why = "missing";
    return rc;
  }
#ifdef KARIDNS_UNIT_TEST
  if (atomic_load_explicit(&db_store_test_attach_cause, memory_order_relaxed) != 0) {
    atomic_fetch_add_explicit(&db_store_test_attach_calls, 1, memory_order_relaxed);
    b->cause = atomic_load_explicit(&db_store_test_attach_cause, memory_order_relaxed);
    b->why = "test";
    return rc;
  }
#endif
  static _Thread_local unsigned bld_n;
  const bool btimed = !wview && (bld_n++ % VAL_SAMPLE) == 0;
  const int64_t tb0 = btimed ? dns_mono_ns() : 0;
#ifdef KARIDNS_UNIT_TEST
  void (*rh)(uint32_t) = atomic_load_explicit(&db_store_test_build_hook, memory_order_acquire);
  if (rh && !wview) rh(zid);
#endif
  if (!wview) store_read_lock();
  int r = store_image_read(st, zid, &img);
  if (!wview) store_read_unlock();
  have_img = r == 0;
  if (r != 0) {
    if (r == -ENOENT) {
      atomic_fetch_add(&G.attach_missing, 1);
      b->why = "missing";
    } else if (r == -EBADMSG) {
      b->damaged = true;
      b->cause = STORE_ATT_ERR_CHECKSUM;
      b->why = "damaged";
    } else {
      b->cause = r == -ENOMEM ? STORE_ATT_ERR_MEMORY : STORE_ATT_ERR_IO;
      b->why = "read";
    }
    return rc;
  }
  /* the image: the store's checksum detects damage, not a forgery (it is not keyed), and what the engine serves must be an image that zone_image_validate() accepts (the
   * offsets it follows are all checked there): every attach validates the image it read, the first read of a record and every later one (an image is about a kilobyte for the
   * zones this store is for; the time is counted, db_store_counters_t.validate_ns).  The apex name too (the validator does not know the zone). */
  const zone_image_t *zi = img.data;
  if (img.len < sizeof(zone_image_t) || ((uintptr_t)img.data & 7u) != 0 || zi->magic != ZONE_IMAGE_MAGIC || zi->version != ZONE_IMAGE_VERSION || zi->total_size != img.len) {
    b->damaged = true;
    b->cause = STORE_ATT_ERR_INVALID;
    b->why = "not an image";
    goto fail;
  }
  {
    char vw[700] = "";
    /* the time of the validations is counted for one in VAL_SAMPLE of them (scaled): where the clock is a system call (a virtual machine without a TSC clock) two readings were a tenth of all the CPU an attach took */
    static _Thread_local unsigned val_n;
    const bool timed = (val_n++ % VAL_SAMPLE) == 0;
    const int64_t tv0 = timed ? dns_mono_ns() : 0;
    int vr = zone_image_validate(img.data, img.len, vw, sizeof(vw));
    /* the rules of the zone and of every source of a zone (RFC 9276 iterations are in the structure check; the owners under the apex, the RRs, the SOA, ALIAS and singleton rules): an image that an older build wrote,
     * or that was stored before a rule was made, is looked at as an image that comes from the loader now.  The limits of the configuration follow below, when the settings of the zone are known. */
    if (vr == 0) {
      const zone_image_policy_t pol = { zone, sz->serial, UINT64_MAX, 0, 0, 0, true, (zi->flags & ZONE_IMAGE_F_TINYDNS) != 0, false };
      vr = zone_image_check_policy(img.data, img.len, &pol, vw, sizeof(vw));
    }
    if (timed) atomic_fetch_add(&G.validate_ns, (uint64_t)(dns_mono_ns() - tv0) * VAL_SAMPLE);
    atomic_fetch_add(&G.validated, 1);
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load_explicit(&db_store_test_validate_oom, memory_order_relaxed)) vr = -2;
#endif
    if (vr == -2) {                                           /* (no memory for the check: no verdict on the image, which is not damaged; the zone is read from the database this time and the record stays) */
      b->cause = STORE_ATT_ERR_MEMORY;
      b->why = "memory";
      goto fail;
    }
    if (vr != 0) {
      b->damaged = true;
      b->cause = STORE_ATT_ERR_INVALID;
      b->why = "the image is not valid";
      snprintf(b->detail, sizeof(b->detail), "%s", vw);
      goto fail;
    }
  }
  {
    uint32_t apex = zone_image_find_name(zi, zone);
    uint32_t soa = zone_image_apex_soa(zi);
    if (apex == ZONE_IMAGE_NONE || apex != zi->apex_name || soa == ZONE_IMAGE_NONE || zone_image_soa(zi, soa, NULL, 0, NULL, 0, &b->nums) != 0 || b->nums.serial != sz->serial) {
      b->damaged = true;
      b->cause = STORE_ATT_ERR_INVALID;
      b->why = "the image is not the zone's";
      goto fail;
    }
  }
  if (fl & ATTF_SIB) {                                        /* (the targets are read from the image before the entry is committed: after it the image may be taken out of memory) */
    b->sib = malloc(sizeof(*b->sib));
    if (b->sib) sib_collect(zi, zone, b->sib);
    if (wview && b->sib && sib_pending(wview, b->sib)) {
      rc = ATB_DECLINE;
      goto fail;
    }
  }
  if (sz->settings) {
    b->sh = dir_settings(sz->settings);
    if (!b->sh) {                                             /* (the settings text of the record is not known: the zone is read from the database, which sends it) */
      b->why = "settings";
      goto fail;
    }
    zone_ext_shared_ref(b->sh);
  }
  /* max-records, max-records-per-type, max-types-per-name and max-zone-ttl as they are now: the image was checked against the limits that were in force when its body came, and a limit that was tightened since (a
   * reload) or an image from an older build must not attach unchecked.  A zone over a limit is read from the database again (the record becomes KNOWN), where the body is refused with the reason and the record is marked
   * refused, as the zone would be at a first load. */
  const int lg = zone_limits_gate_settings(view, zone, b->sh, zi, "the attach of the stored zone");
  if (lg == -2) {                                             /* (no memory for the check, where the gate tells it apart: no verdict, as above) */
    b->cause = STORE_ATT_ERR_MEMORY;
    b->why = "memory";
    goto fail;
  }
  if (lg != 0) {
    b->damaged = true;
    b->cause = STORE_ATT_ERR_INVALID;
    b->why = "the image is over a limit of the configuration";
    goto fail;
  }
  entry = db_ingest_new_entry(view, zone, b->sh);
  if (!entry) {
    b->cause = STORE_ATT_ERR_MEMORY;
    b->why = "memory";
    goto fail;
  }
  ref = malloc(sizeof(*ref));
  if (!ref) {
    b->cause = STORE_ATT_ERR_MEMORY;
    b->why = "memory";
    goto fail;
  }
  {
    /* what the version counts for the image: the mapped bytes, or the buffer the store read (the allocator's size) */
    size_t bytes = img.len;
    if (img.priv_) bytes = dns_alloc_size(img.priv_, (size_t)((64u + (((size_t)sz->klen + 15u) & ~(size_t)15u) + img.len + 63u) & ~63u));
    ref->st = st;
    ref->img = img;
    ref->bytes = bytes;
    ver = zone_version_new_ext((zone_image_t *)(uintptr_t)img.data, bytes, imgref_free, ref);
  }
  if (!ver) {
    free(ref);
    ref = NULL;
    b->cause = STORE_ATT_ERR_MEMORY;
    b->why = "memory";
    goto fail;
  }
  have_img = false;                                          /* the version owns the image from here (imgref_free() gives it back) */
  atomic_fetch_add(&G.attached_bytes, ref->bytes);
  atomic_fetch_add(&G.versions_live, 1);
  atomic_store_explicit(&entry->serial, b->nums.serial, memory_order_relaxed);
  atomic_store_explicit(&entry->refresh, clamp_ttl(b->nums.refresh), memory_order_relaxed);
  atomic_store_explicit(&entry->retry, clamp_ttl(b->nums.retry), memory_order_relaxed);
  atomic_store_explicit(&entry->expire, clamp_ttl(b->nums.expire), memory_order_relaxed);
  /* (the entry is new: nobody can reach it before it is registered or staged, so its writer lock is not taken, and a light entry never makes the lock's block (libthr makes it at the first lock; ~112 octets for every attached zone)) */
  zone_install_version(entry, ver, NULL, false);
  b->entry = entry;
  if (btimed) {
    atomic_fetch_add_explicit(&G.build_ns, (uint64_t)(dns_mono_ns() - tb0), memory_order_relaxed);
    atomic_fetch_add_explicit(&G.build_n, 1, memory_order_relaxed);
  }
  return ATB_OK;
fail:
  if (have_img) store_img_release(st, &img);
  if (entry) free_zone_db_entry(entry);
  return rc;
}

/* an attach that did not work: why is logged and counted, a damaged record is set back to "known" (the next look takes the fetch path at once), the zone is read from the database for the queries that
 * wait for it (a quiet attach has none: nothing is asked of the database) */
static _Thread_local int t_att_cause;                      /* the last attach of this thread: STORE_ATT_ERR_*, or ATT_NOT_TRIED (another thread is on the zone, its cell is being written); for db_store_bring() */
#define ATT_NOT_TRIED (-1)
static void attach_core(const char *view, const char *zone, uint16_t sview, uint32_t zid, const store_zone_t *sz, int64_t t0, unsigned fl, int tries);
static bool sz_is_zone(const store_zone_t *sz, uint16_t sview, const char *name, size_t nlen);
/* The record is read first and the image after it, each whole: a new version that is stored between the two is an image that does not fit the record, and as good as any.  So the record is read again, in one step with its
 * writers.  The same as before: the image is damaged, and the record loses it.  Another one: nothing is wrong, *again is the record now (true: to be tried with it). */
static bool attach_damaged(const char *view, const char *zone, uint32_t zid, const store_zone_t *sz, const att_built_t *b, store_zone_t *again) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  bool changed = false, gone = false;
  if (store_start_pending(st)) {                       /* (0.8: the record cannot be changed yet, and the queries wait for this thread: read from the database, and marked by the next attach that fails) */
    syslog(LOG_WARNING, "[Store] (store.damaged) the record of zone '%s' (view '%s') cannot be used (%s); the zone is read from the database again", zone, view, b->why);
    return false;
  }
  rec_lock();
  store_read_lock();
  const int r = store_zone_get(st, zid, again);
  store_read_unlock();
  if (r == -ENOENT || (r == 0 && !sz_is_zone(again, sz->view, sz->name, sz->klen))) gone = true;      /* (deleted meanwhile, or the zone id is another zone's) */
  else if (r == 0)
    changed = again->state != sz->state || again->loc != sz->loc || again->source_id != sz->source_id || again->serial != sz->serial || again->settings != sz->settings ||
              memcmp(again->digest, sz->digest, sizeof(again->digest)) != 0;
  if (!changed && !gone) set_known_by_name_locked(view, zone, sz->source_id, sz->serial);      /* (the next look takes the fetch path at once, not an attach that fails again) */
  rec_unlock();
  if (changed || gone) return changed;
  atomic_fetch_add(&G.attach_damaged, 1);
  if (b->detail[0]) syslog(LOG_WARNING, "[Store] (store.damaged) the image of zone '%s' (view '%s') is not valid: %s", zone, view, b->detail);
  syslog(LOG_WARNING, "[Store] (store.damaged) the record of zone '%s' (view '%s') cannot be used (%s); the zone is read from the database again", zone, view, b->why);
  return false;
}
static void attach_fail(const char *view, const char *zone, uint16_t sview, uint32_t zid, const store_zone_t *sz, int64_t t0, unsigned fl, int tries, att_built_t *b) {
  t_att_cause = b->cause;
  zone_ext_shared_unref(b->sh);
  free(b->sib);
  if (b->damaged) {
    store_zone_t again;
    if (attach_damaged(view, zone, zid, sz, b, &again) && tries < 2) {
      attach_core(view, zone, sview, zid, &again, t0, fl, tries + 1);
      return;
    }
  }
  logev_post(LOGC_DATABASE, 2, NULL, 0, "[Store] zone '%s' (view '%s') not attached from the store: %s%s", zone, view, b->why, (fl & ATTF_QUIET) ? "" : "; fetched from the database");
  store_status_note_attach(0, b->cause);
  if (!(fl & ATTF_QUIET)) attach_fallback(view, zone, sview, zid, (fl & (ATTF_BG | ATTF_QUIET)) != 0);
}

/* the record read by a zone id is the zone of this view and name (round 3 db-store#1: a freed cell is reused after the grace period, by any zone; the view and the length of the name were compared,
 * and a zone whose name has the same length was taken for this one: its image failed the apex check, "damaged") */
static bool sz_is_zone(const store_zone_t *sz, uint16_t sview, const char *name, size_t nlen) {
  return !(sz->flags & STORE_F_NONSTORE) && sz->view == sview && sz->klen == nlen && dns_ascii_ncase_eq(sz->name, name, nlen);
}

/* What follows the registry's answer `c` (DBREG_ATT_*) for the attach of a zone whose entry b->entry was made (attach_build()) and offered to the registry (dbreg_attach_store(), or one item of
 * dbreg_attach_store_n()): the entry is the registry's when it started, and otherwise freed here; the zone is told (the queries that wait are woken).  The settings reference and the list of
 * targets of b are given back.  sz: the record the entry was made from. */
static void attach_finish(const char *view, const char *zone, uint16_t sview, uint32_t zid, const store_zone_t *sz, int64_t t0, unsigned fl, int tries, int c, att_built_t *b) {
  const bool nowait = (fl & (ATTF_BG | ATTF_QUIET)) != 0;
  if (c != DBREG_ATT_STARTED) {
    free_zone_db_entry(b->entry);                            /* never registered; its version (and the image) go with it */
    zone_ext_shared_unref(b->sh);
    free(b->sib);
    if (c == DBREG_ATT_RESIDENT) {                           /* (another attach or a fetch was first) */
      atomic_fetch_add(&G.attach_resident, 1);
      attach_wake(view, zone, sview, zid, nowait);
    } else if (c == DBREG_ATT_STALE && tries < 2) {           /* a newer version, a delete or a cell that was being written came after the record was read: read it again */
      store_zone_t again;
      uint32_t rzid = zid;
#ifdef KARIDNS_UNIT_TEST
      if (atomic_load_explicit(&db_store_test_stale_zid, memory_order_relaxed)) rzid = atomic_load_explicit(&db_store_test_stale_zid, memory_order_relaxed);
#endif
      store_read_lock();
      const int rr = store_zone_get(atomic_load_explicit(&G.st, memory_order_acquire), rzid, &again);
      store_read_unlock();
      if (rr == 0 && sz_is_zone(&again, sz->view, sz->name, sz->klen)) attach_core(view, zone, sview, rzid, &again, t0, fl, tries + 1);
      else if (!(fl & ATTF_QUIET)) attach_fallback(view, zone, sview, zid, nowait);
    } else if (c == DBREG_ATT_BUSY) {
      /* a fetch (or another attach) of the zone is on its way and wakes the queries that wait when it is done.  They were parked for the attach deadline, though: they are
       * given the park-timeout (a retry key), or they would be answered "not ready" at 200 ms behind a cold read that takes longer */
      atomic_fetch_add(&G.attach_busy, 1);
      bool gone;
      const uint32_t ws = att_take(view, zone, sview, zid, &gone);
      if (nowait && ws == PARK_ATT_ALL) return;              /* (a hot-list or background attach that no query claimed: no worker waits for it, as in attach_wake()) */
      park_wake_queue_retry(view, zone, ws, false);
      att_gone_wake(sview, zid, ws, gone);
    } else {
      atomic_fetch_add(&G.attach_stale, 1);
      if (!(fl & ATTF_QUIET)) attach_fallback(view, zone, sview, zid, nowait);
      store_status_note_attach(0, STORE_ATT_ERR_OTHER);
    }
    return;
  }
  zone_ext_shared_unref(b->sh);
  atomic_fetch_add(&G.attach_ok, 1);
  const int64_t took = dns_mono_ns() - t0;                       /* (one reading of the clock: where it is a system call, it is the dearest thing a small attach does)  */
  store_status_note_attach((uint64_t)took, STORE_ATT_OK);
  logev_post(LOGC_DATABASE, 2, NULL, 0, "[Store] zone '%s' (view '%s'), serial %u attached from the store in %lld us", zone, view, sz->serial, (long long)(took / 1000));
  if (b->sib) {
    sib_attach(view, b->sib);                                /* (before the queries are woken: their first answer has the glue of the zones it depends on) */
    free(b->sib);
  }
  attach_wake(view, zone, sview, zid, nowait);
}

/* The attach of the zone `zone` of the view `view` whose record `sz` (zone id `zid`) the caller has read: the image is read and validated, the entry made (attach_build()), and the registry takes it in one
 * section of its lock (dbreg_attach_store()); then the stored zones of its name server targets, and the queries that wait for the zone (the workers that asked) are woken.
 * fl: ATTF_*. */
static void attach_core(const char *view, const char *zone, uint16_t sview, uint32_t zid, const store_zone_t *sz, int64_t t0, unsigned fl, int tries) {
  const bool bg = (fl & ATTF_BG) != 0, nowait = (fl & (ATTF_BG | ATTF_QUIET)) != 0;
  /* the zone may be in memory already (another attach, a fetch, a worker's attach that is not registered yet): nothing to read then */
  {
    rcu_aux_read_lock();
    const zdir_elem_t *el = dir_attach_get(zid);
    const bool res = (el && zdir_entry(el) != NULL) || stg_get(zid) != NULL;
    rcu_aux_read_unlock();
    if (res) {
      atomic_fetch_add(&G.attach_resident, 1);
      attach_wake(view, zone, sview, zid, nowait);
      return;
    }
  }
  att_built_t b;
  if (attach_build(view, zone, zid, sz, fl, NULL, &b) != ATB_OK) {
    attach_fail(view, zone, sview, zid, sz, t0, fl, tries, &b);
    return;
  }
  /* The commit checks, under the registry's lock and in the same section that makes the zone's element, that nothing has the zone: a fetch or another attach that is on its way, a zone that is in memory.  The record was read
   * before the lock; a newer version that was stored after that is committed by its own install (which replaces this entry), or finds the zone's element and waits for it. */
  dbdir_rec_t rec;
  rec_from_zone(sz, &rec);
  const int c = dbreg_attach_store(view, zone, &rec, b.entry, bg, NULL, NULL);
  attach_finish(view, zone, sview, zid, sz, t0, fl, tries, c, &b);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 fix 7: the worker's attach                                                                                 */
/* ------------------------------------------------------------------------------------------------------------- */

/* A query for a zone of the store that is not in memory used to wait for a store thread: the worker parks it, asks through a ring, the thread reads the image, makes the entry, takes the registry's lock
 * and wakes the worker, which looks the query up again (8 to 16 ms at 200,000 first touches a second, the rings full).  Now a worker that finds the zone's image in the page cache does the whole of it
 * itself, in the read section it is in, and answers at once:
 *   - MAP mode and the segment's residency bitmap say the pages of the record are resident (store_image_resident(): no system call on the worker, flake 103 and fix B); COPY mode (ZFS: pread blocks) and an image that is not resident are the store threads', as before;
 *   - the zone's claim (park_att_claim(), the one that keeps the workers from asking twice) is taken: a worker that does not get it joins the claim of the other and parks, as before;
 *   - the image is read and validated and the entry made (attach_build(), what a store thread does: the checksum, zone_image_validate()); a zone whose name server targets are stored zones that are not in
 *     memory is left to the store threads (they attach those first, for the glue of the first answer), and so is anything above the hard line of memory-limit (they make room);
 *   - the entry is published for the lookup in the staging table (a compare-and-swap) as a staged element, and the zone is queued for registration: a store thread registers it (dbreg_attach_store(),
 *     the one section of the registry's lock) and takes the staged element out (adopt_job()).  The worker takes no lock of the registry, and no store thread is waited for.  A registry operation that
 *     comes before the registration (a new version, a delete) does not see the zone: the registration finds the record changed or the zone in memory, and drops the staged element; the queries that were
 *     answered meanwhile were answered by the version the record had (as a query in a read section that a writer passes).
 * What this does that "a worker never sleeps and never allocates" does not allow, and why it is kept: it allocates (the entry, the version, the staged element: a few hundred bytes from the allocator's thread
 * cache, no system call) and takes the entry pool's lock (a few instructions).  The residual risk is that a page can leave the page cache between its last look (the residency thread's look at its chunk: at most 2 s before, store_image_resident()) and the first touch (the cache is under pressure):
 * the worker then reads that page from the disk, once, as it does when a lookup touches a page of the tables (the name index, the zone table) that was evicted.  That risk is the one MAP mode has on
 * every lookup, bounded by what is touched here (a record of about a kilobyte, one or two pages), and it is the reason COPY mode does not do this at all (docs/karidns.md, "The zone store"). */
static bool worker_attach(const view_snapshot_t *vs, const zref_t *pel, int widx) {
  if (!atomic_load_explicit(&G.wa_on, memory_order_relaxed)) return false;
  if (!vs->name || pel->el || pel->busy || (pel->hview && strcmp(pel->hview, vs->name) != 0) || pel->zstate != ZREF_ST_ABSENT || pel->zid == ZREF_NOZID || pel->sview < 0) return false;
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return false;
  /* (the entry's settings are looked up in auxiliary read sections (db_ingest_new_entry()): the worker is in its own read section, which covers them without a slot of the table of auxiliary readers
   * (rcu_aux_read_lock()); no slot is pinned for the worker, 126 of them could not all have one) */
  const int64_t t0 = dns_mono_ns();
  const uint16_t sview = (uint16_t)pel->sview;
  store_zone_t sz;
  if (store_zone_get(st, pel->zid, &sz) != 0 || sz.state != STORE_STATE_STORED || (sz.flags & STORE_F_NONSTORE) || sz.view != sview || (size_t)sz.klen + 1 != strlen(pel->name) ||
      !dns_ascii_ncase_eq(sz.name, pel->name, sz.klen))
    return false;
  bool resident = store_image_resident(st, &sz);
  if (atomic_load_explicit(&db_store_test_resident, memory_order_relaxed)) resident = true;
  if (atomic_load_explicit(&db_store_test_not_resident, memory_order_relaxed)) resident = false;
  if (!resident) {                                            /* (not in the page cache, or COPY mode) */
    atomic_fetch_add_explicit(&G.wa_cold, 1, memory_order_relaxed);
    return false;
  }
  if (dbreg_cache_over_limit()) {                             /* (the store threads make room first) */
    atomic_fetch_add_explicit(&G.wa_over, 1, memory_order_relaxed);
    return false;
  }
  if (!park_attach_room(widx)) {
    atomic_fetch_add_explicit(&G.wa_full, 1, memory_order_relaxed);
    return false;
  }
  if (park_att_claim(sview, pel->zid, widx) != 1) {           /* (another worker, or a store thread, is on the zone: this query joins it) */
    atomic_fetch_add_explicit(&G.wa_claim, 1, memory_order_relaxed);
    return false;
  }
  att_built_t b;
  const int r = attach_build(vs->name, pel->name, pel->zid, &sz, ATTF_SIB, vs, &b);
  zone_ext_shared_unref(b.sh);
  free(b.sib);
  if (r != ATB_OK) {                                          /* (the store threads look at it again, and say why) */
    atomic_fetch_add_explicit(r == ATB_DECLINE ? &G.wa_decline : &G.wa_fail, 1, memory_order_relaxed);
    (void)park_att_leave(sview, pel->zid, widx);
    return false;
  }
  dbdir_rec_t rec;
  rec_from_zone(&sz, &rec);
  zdir_elem_t *s = dbreg_staged_new(pel->name, sview, &rec, b.entry);
  if (!s || !stg_put(s)) {
    if (s) dbreg_staged_free(s);
    free_zone_db_entry(b.entry);
    atomic_fetch_add_explicit(&G.wa_full, 1, memory_order_relaxed);
    (void)park_att_leave(sview, pel->zid, widx);
    return false;
  }
  (void)park_attach_adopt(widx, sview, pel->zid);             /* (room was made sure of above: only this worker pushes to its ring) */
  const uint32_t ws = park_att_take(sview, pel->zid);        /* the workers that joined while this one worked: their queries are looked up again */
  const uint64_t ns = (uint64_t)(dns_mono_ns() - t0);
  atomic_fetch_add_explicit(&G.wa_ok, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&G.wa_ns, ns, memory_order_relaxed);
  if (ns >= 1000000u) atomic_fetch_add_explicit(&G.wa_slow, 1, memory_order_relaxed);
  uint64_t mx = atomic_load_explicit(&G.wa_max_ns, memory_order_relaxed);
  while (ns > mx && !atomic_compare_exchange_weak_explicit(&G.wa_max_ns, &mx, ns, memory_order_relaxed, memory_order_relaxed)) {}
  store_status_note_attach(ns, STORE_ATT_OK);
  const uint32_t others = ws == PARK_ATT_ALL ? 0 : (widx < 15 ? ws & ~(1u << widx) : ws);
  if (others) {
    park_wake_queue_mask(vs->name, pel->name, others, false);
    park_wake_flush();
  }
  return true;
}

/* A staged element that has been registered (taken out of the staging table) is freed after the grace period of the readers that may have found it.  It holds no reference of the entry (the
 * registry has the entry), so the entry can be taken out of memory at once; only the element waits here, in the order of its epochs, and is freed by the next registration or at the stop. */
typedef struct stg_ret {
  struct stg_ret *next;
  zdir_elem_t *s;
  uint64_t epoch;
} stg_ret_t;
static struct {
  pthread_mutex_t lock;
  stg_ret_t *head, *tail;
} STGR = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void stgr_run(bool force) {
  pthread_mutex_lock(&STGR.lock);
  while (STGR.head && (force || rcu_writer_is_safe(STGR.head->epoch))) {
    stg_ret_t *r = STGR.head;
    STGR.head = r->next;
    if (!STGR.head) STGR.tail = NULL;
    dbreg_staged_free(r->s);
    free(r);
  }
  pthread_mutex_unlock(&STGR.lock);
}

static void stgr_push(zdir_elem_t *s) {
  stg_ret_t *r = malloc(sizeof(*r));
  const uint64_t ep = rcu_writer_advance_epoch();
  if (!r) {                                                   /* (no memory for the node: the grace period is waited for here; a reader that stays: leaked) */
    if (rcu_writer_wait_or_leak(ep, 60000, "a staged zone element")) dbreg_staged_free(s);
    return;
  }
  r->s = s;
  r->epoch = ep;
  r->next = NULL;
  pthread_mutex_lock(&STGR.lock);
  if (STGR.tail) STGR.tail->next = r;
  else STGR.head = r;
  STGR.tail = r;
  pthread_mutex_unlock(&STGR.lock);
}

static void stg_remove_cb(void *s) { stg_remove(s); }

/* The registration of a staged zone, by a store thread (the request of the worker's ring that has PARK_ATT_ADOPT): the same section of the registry's lock as an attach, with the record the staged
 * element holds.  Whatever the outcome the staged element goes out of the table (a reader that has it is done with it after the grace period).  Nobody is woken: the worker that staged the zone
 * answered, and the workers that joined its claim were woken by it. */
static void adopt_job(uint16_t sview, uint32_t zid) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  {
    void (*hook)(void) = atomic_load_explicit(&db_store_test_adopt_hook, memory_order_acquire);
    if (hook) hook();
  }
  stgr_run(false);
  rcu_aux_read_lock();
  zdir_elem_t *s = stg_get(zid);
  const char *view = st ? store_view_name(st, sview) : NULL;
  if (atomic_load_explicit(&db_store_test_adopt_noview, memory_order_relaxed)) view = NULL;
  if (!s || !view) {
    rcu_aux_read_unlock();
    if (s) {                                                  /* the store is closing, or the view id is not one (B2): the staged element would stay in the table for ever (and hold its entry) and the zone id could not be staged again.  Nobody is left to wake: the worker that staged it answered, took the claim of the zone and woke the workers that had joined it (worker_attach()) */
      stg_remove(s);
      atomic_fetch_add_explicit(&G.wa_lost, 1, memory_order_relaxed);
      dbreg_staged_retire(s, true);
    }
    return;
  }
  zone_db_entry_t *entry = zdir_entry(s);
  dbdir_rec_t rec;
  dbreg_staged_rec(s, &rec);
  /* the staged element leaves the staging table inside the registry's lock section (stg_remove_cb(), after the zone is in the attach table): a worker that looks the zone up between the registration
   * and a later removal could find an element whose entry the cache manager has evicted and retired meanwhile (an eviction takes the same lock) */
  const int c = dbreg_attach_store(view, s->name, &rec, entry, false, stg_remove_cb, s);
  rcu_aux_read_unlock();
  if (c == DBREG_ATT_STARTED) {
    atomic_fetch_add(&G.attach_ok, 1);
    atomic_fetch_add_explicit(&G.wa_adopted, 1, memory_order_relaxed);
    stgr_push(s);
  } else {                                                    /* in memory already, changed since, or gone: the entry that the worker answered from is not the registry's */
    atomic_fetch_add_explicit(&G.wa_lost, 1, memory_order_relaxed);
    dbreg_staged_retire(s, true);
  }
}

/* An attach by the zone's name (the engine's background attach of a CNAME or glue target, a transfer thread, the sibling of a zone): the record is looked up by name, or, with `zid`, read
 * by id */
static void attach_zone_x(const char *view, const char *zone, uint32_t zid, unsigned fl) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) {
    park_wake_queue_all(view, zone, true);
    return;
  }
  const int64_t t0 = dns_mono_ns();
  attach_make_room();
  char name[DBS_NAME_MAX];
  size_t nlen = 0;
  store_zone_t sz;
  int r = -ENOENT;
  uint16_t sview = 0;
  if (store_name(zone, name, sizeof(name), &nlen)) {
    store_read_lock();
    int vid = store_view_id(st, view);
    if (vid >= 0) {
      sview = (uint16_t)vid;
      if (zid == STORE_NONE) zid = store_find(st, sview, name, nlen);
      r = zid == STORE_NONE ? -ENOENT : store_zone_get(st, zid, &sz);
    }
    store_read_unlock();
  }
  if (r == 0 && !sz_is_zone(&sz, sview, name, nlen)) r = -ENOENT;        /* (the zone id is another zone's now, or the zone is a secondary) */
  if (r != 0) {
    atomic_fetch_add(&G.attach_missing, 1);
    const bool dmg = r == -EBADMSG;
    t_att_cause = dmg ? STORE_ATT_ERR_RECORD : STORE_ATT_ERR_OTHER;
    if (dmg) atomic_fetch_add(&G.attach_damaged, 1);
    logev_post(LOGC_DATABASE, 2, NULL, 0, "[Store] zone '%s' (view '%s') not attached from the store: %s%s", zone, view, dmg ? "damaged" : "missing", (fl & ATTF_QUIET) ? "" : "; fetched from the database");
    store_status_note_attach(0, dmg ? STORE_ATT_ERR_RECORD : STORE_ATT_ERR_OTHER);
    if (!(fl & ATTF_QUIET)) attach_fallback(view, zone, sview, zid, (fl & (ATTF_BG | ATTF_QUIET)) != 0);
    return;
  }
  attach_core(view, zone, sview, zid, &sz, t0, fl, 0);
}

/* 0.7 M4: the attach of several zones in one section of the registry's lock.  A burst of first queries on a ZFS store (COPY mode: no attach by a worker) sends tens of thousands of attach requests a
 * second to the store threads; each of them took the registry's lock for its own registration, 2 to 4 microseconds of work behind a contended mutex, and a thread that waits for it sleeps and is woken
 * (measured at 10 million zones: 96 microseconds waiting for every 4 of work, 8 threads: 37,000 attaches a second, the store threads idle but for that wait).  A thread now makes the entries of the
 * requests it finds waiting (up to ATT_BATCH), then registers them in one section of the lock (dbreg_attach_store_n()), then tells the queries.  The first request of a batch waits for the entries of the
 * others to be made (tens of microseconds each); a thread that finds one request registers it at once, as before. */
#define ATT_BATCH 16
#define ATT_BATCH_US 300                 /* the oldest job of a batch is registered when it is this old */
typedef struct {
  store_zone_t sz;               /* the record the entry was made from */
  att_built_t b;                 /* the entry (attach_build()) */
  dbdir_rec_t rec;
  char view[KARIDNS_VIEW_NAME_MAX];
  char zone[STORE_NAME_MAX + 2];
  int64_t t0;
  unsigned fl;                   /* ATTF_* */
} att_job_t;

/* the entries of jobs[0..n) are registered together; each job's zone is then told as an attach of one zone tells it (attach_finish()).  The number of zones that the registry took. */
static size_t attach_batch_run(att_job_t *jobs, size_t n, dbreg_att_item_t *ri) {
  void (*hook)(dbdir_rec_t *) = atomic_load_explicit(&db_store_test_batch_hook, memory_order_acquire);
  for (size_t i = 0; i < n; i++) {
    att_job_t *j = &jobs[i];
    rec_from_zone(&j->sz, &j->rec);
    if (hook) hook(&j->rec);
    ri[i].view = j->view;
    ri[i].name = j->zone;
    ri[i].rec = &j->rec;
    ri[i].entry = j->b.entry;
    ri[i].bg = (j->fl & ATTF_BG) != 0;
  }
  dbreg_attach_store_n(ri, n);
  size_t ok = 0;
  for (size_t i = 0; i < n; i++) {
    att_job_t *j = &jobs[i];
    ok += ri[i].result == DBREG_ATT_STARTED;
    attach_finish(j->view, j->zone, j->sz.view, j->sz.zid, &j->sz, j->t0, j->fl, 0, ri[i].result, &j->b);
  }
  return ok;
}

/* A request of a worker for the zone with the id `zid` of the view `sview` (the worker's lookup named it, and nothing else: 8 bytes): the record gives the names.  The first half of the attach: the
 * record is read and the entry made.  true: the entry is in *j, to be registered (attach_batch_run()); false: there is nothing more to do (the zone is gone, in memory, or its image cannot be used: told). */
static bool attach_job_prep(const park_attach_req_t *q, att_job_t *j) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return false;
  j->t0 = dns_mono_ns();
  j->fl = ATTF_SIB;
  const char *vn;
  store_read_lock();
  const int r = store_zone_get(st, q->zid, &j->sz);
  vn = r == 0 && j->sz.view == q->sview ? store_view_name(st, q->sview) : NULL;
  if (vn) snprintf(j->view, sizeof(j->view), "%s", vn);
  store_read_unlock();
  if (!vn) {                                                 /* the zone is gone, its record cannot be read, or the id is another view's now: there is no name to wake by.  The workers of the claim are told the id: the queries that wait for it ask for the fetch of their own zones (a zone the database has no more ends at once: the fetch finds nothing, as for any zone that was deleted meanwhile) */
    park_wake_queue_zid(q->sview, q->zid, park_att_take(q->sview, q->zid));
    atomic_fetch_add(&G.attach_missing, 1);
    store_status_note_attach(0, r == -EBADMSG ? STORE_ATT_ERR_RECORD : STORE_ATT_ERR_OTHER);
    return false;
  }
  attach_make_room();
  snprintf(j->zone, sizeof(j->zone), "%s.", j->sz.name);
  /* the zone may be in memory already (another attach, a fetch, a worker's attach that is not registered yet): nothing to read then */
  {
    rcu_aux_read_lock();
    const zdir_elem_t *el = dir_attach_get(q->zid);
    const bool res = (el && zdir_entry(el) != NULL) || stg_get(q->zid) != NULL;
    rcu_aux_read_unlock();
    if (res) {
      atomic_fetch_add(&G.attach_resident, 1);
      attach_wake(j->view, j->zone, q->sview, q->zid, false);
      return false;
    }
  }
  if (attach_build(j->view, j->zone, q->zid, &j->sz, j->fl, NULL, &j->b) != ATB_OK) {
    attach_fail(j->view, j->zone, q->sview, q->zid, &j->sz, j->t0, j->fl, 0, &j->b);
    return false;
  }
  return true;
}

/* 0.7: the hand-off of a cold name (dns_park.h park_cold_ask()): a worker's lookup of the name met a page of the tables that is not in memory and parked the query by the name.  This thread walks
 * the name (zref_store_walk(): the faults are taken here, on as many store threads as there are requests) and wakes the name in that worker's ring; the query runs again on the pages that came in, and
 * a zone that is not attached is then asked for by its id as for any query (the claim, the batch, the shed).  Counted: the walks, the walks that found a zone. */
static _Atomic uint64_t g_cold_walks, g_cold_found;
#ifdef KARIDNS_TEST_EVICT
static uint32_t g_test_cold_walk_us;                          /* TEST ONLY (karidns-evict): KARIDNS_TEST_COLD_WALK_US, a walk that waits as for the disk (read at the store's open, before the store threads start) */
static uint32_t g_test_bg_attach_us;                          /* TEST ONLY (karidns-evict): KARIDNS_TEST_BG_ATTACH_US, a background attach (priority 2) that waits as for the disk: its requests stay pending (run_db_firstfill_latency_test.sh phase 6) */
static void test_nap_us(uint32_t us) {
  struct timespec ts = { .tv_sec = us / 1000000u, .tv_nsec = (long)(us % 1000000u) * 1000L };
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}
#endif
static void cold_job(const park_attach_req_t *q) {
#ifdef KARIDNS_TEST_EVICT
  if (g_test_cold_walk_us) test_nap_us(g_test_cold_walk_us);
#endif
  zref_t z;
  rcu_aux_read_lock();
  const bool found = zref_store_walk((int)q->sview, q->zone, &z);
  rcu_aux_read_unlock();
  atomic_fetch_add_explicit(&g_cold_walks, 1, memory_order_relaxed);
  if (found) {
    atomic_fetch_add_explicit(&g_cold_found, 1, memory_order_relaxed);
    /* a stored zone that is not in memory is attached here too, in the same job: the query that runs again finds it in memory, instead of asking for the attach and waiting in the queue a second time
     * (measured with walks of 2 ms on 2 store threads: two rounds answered about half the ceiling under 3x and 10x) */
    if (!z.el && z.zid != ZREF_NOZID && z.zstate == ZREF_ST_ABSENT && !(z.flags & STORE_F_NONSTORE)) {
      store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
      char vn[KARIDNS_VIEW_NAME_MAX];
      bool have = false;
      if (st) {
        store_read_lock();
        const char *n = store_view_name(st, (uint16_t)q->sview);
        if (n) {
          snprintf(vn, sizeof(vn), "%s", n);
          have = true;
        }
        store_read_unlock();
      }
      if (have) attach_zone_x(vn, z.name, z.zid, ATTF_SIB);
    }
  }
  park_wake_queue_one(q->worker, q->view, q->zone, false);
}
void db_store_cold_counts(uint64_t *walks, uint64_t *found) {
  *walks = atomic_load_explicit(&g_cold_walks, memory_order_relaxed);
  *found = atomic_load_explicit(&g_cold_found, memory_order_relaxed);
}

/* An attach request by the zone's name (the engine's background attach of a CNAME or glue target, a transfer thread, the sibling of a zone) */
static void attach_job(const park_attach_req_t *q, unsigned fl) {
#ifdef KARIDNS_TEST_EVICT
  if (q->prio == 2 && g_test_bg_attach_us) test_nap_us(g_test_bg_attach_us);
#endif
  attach_zone_x(q->view, q->zone, STORE_NONE, ATTF_SIB | fl | (q->prio == 2 /* park_attach_request_bg() */ ? ATTF_BG : 0));
}

/* what a store thread does when it is awake: the requests that wait, in batches (ATT_BATCH) for the registration; true: there was one */
static bool attach_drain(att_job_t *jobs, dbreg_att_item_t *ri) {
  park_attach_req_t q;
  bool any = false;
  size_t n = 0;
  while (park_attach_next(&q)) {
    any = true;
    (void)store_reader_record(true);                           /* (flake 103: the pages this request reads are noted in the residency bitmaps, the workers' look at them) */
    if (q.adopt || q.by_name || q.cold) {                      /* (another kind of job, and a slow one: what is made waits for it no longer) */
      if (n) {
        const int64_t bt0 = jobs[0].t0;
        (void)attach_batch_run(jobs, n, ri);
        park_attach_note_work(false, (uint32_t)n, dns_mono_ns() - bt0);
        n = 0;
      }
      const int64_t jt0 = dns_mono_ns();
      if (q.adopt) {
        adopt_job(q.sview, q.zid);
        park_attach_note_work(false, 1, dns_mono_ns() - jt0);
      } else if (q.cold) {
        cold_job(&q);
        park_attach_note_work(true, 1, dns_mono_ns() - jt0);
      } else {
        attach_job(&q, 0);
        if (q.prio < KDB_FETCH_PRIO_BACKGROUND) park_attach_note_work(false, 1, dns_mono_ns() - jt0);
      }
    } else if (attach_job_prep(&q, &jobs[n])) {
      n++;
      /* The queries of the first jobs wait while the others are made (a read of an image that is not in the cache takes milliseconds, and the attach deadline of a query is 200 ms): a batch is only what is
       * there already and can be made in a moment: it goes when it is full, when nothing else waits, and when the first job is ATT_BATCH_US old. */
      if (n == ATT_BATCH || !park_attach_pending() || dns_mono_ns() - jobs[0].t0 > ATT_BATCH_US * 1000ll) {
        const int64_t bt0 = jobs[0].t0;
        (void)attach_batch_run(jobs, n, ri);
        park_attach_note_work(false, (uint32_t)n, dns_mono_ns() - bt0);
        n = 0;
      }
    }
    atomic_fetch_add_explicit(&G.att_served, 1, memory_order_relaxed);     /* (the request is in hand: its image is read, which is where a store thread waits when the cache is cold) */
  }
  if (n) {
    const int64_t bt0 = jobs[0].t0;
    (void)attach_batch_run(jobs, n, ri);
    park_attach_note_work(false, (uint32_t)n, dns_mono_ns() - bt0);
  }
  (void)store_reader_record(false);
  return any;
}

#if defined(__FreeBSD__)
static void *attach_thread(void *arg) {
  dns_thread_started("kd-attach");
  unsigned ar = 0;
  size_t arl = sizeof(ar);
  if (mallctl("thread.arena", &ar, &arl, NULL, 0) == 0) atomic_store_explicit(&G.att_arena[(uintptr_t)arg], ar + 1, memory_order_release);
  rcu_aux_thread_pin();
  att_job_t jobs[ATT_BATCH];
  dbreg_att_item_t ri[ATT_BATCH];
  while (!atomic_load_explicit(&G.astop, memory_order_acquire)) {
    if (attach_drain(jobs, ri)) park_wake_flush();
    if (park_attach_sleep_prepare()) continue;
    if (park_fg_drift_check(dns_mono_ns() / 1000000))                 /* (plan A C8: nothing is pending and the count of waited-for attaches stayed above 0 for 10 s: a bug, said once, store.attach.fg_drift) */
      syslog(LOG_WARNING, "[Store] the count of attach requests that queries wait for stays above 0 with none pending (store.attach.fg_drift): the fill and the checkpoints are held for nothing; please report it");
    struct kevent ev;
    struct timespec to = { 0, 200000000L };
    (void)kevent(G.akq, NULL, 0, &ev, 1, &to);
    park_attach_sleep_done();
  }
  return NULL;
}
#else
static void *attach_thread(void *arg) {
  (void)arg;
  dns_thread_started("kd-attach");
  att_job_t jobs[ATT_BATCH];
  dbreg_att_item_t ri[ATT_BATCH];
  while (!atomic_load_explicit(&G.astop, memory_order_acquire)) {
    if (attach_drain(jobs, ri)) park_wake_flush();
    struct timespec nap = { 0, 1000000L };
    nanosleep(&nap, NULL);
  }
  return NULL;
}
#endif

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.7 fix 8: hot.list                                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

/* At a clean stop the zones that are in memory and have answered a query since they came are written to hot.list of the store (the ids, the most used first, at most STORE_HOT_MAX and what memory-limit can hold); the next start reads it and threads of their own attach the
 * zones in that order, in the background, while the queries are served: a restart with the page cache of the old run kept answers from memory almost at once, and one with a cold page cache reads the
 * images the queries are going to want in the order they are going to want them.  0.7 M4: there are several threads (three quarters of the store threads, at most six) with no rate cap, and they give the
 * queries only a moment (hot_defer()): a restart on ZFS (COPY mode, where a worker cannot attach a zone itself) has its first second of queries for the hottest zones, and one thread that waited while any
 * query waited, at 20,000 zones a second, was starved by exactly that rush.  They stop at the high mark of memory-limit (the zones they attached are the hottest ones: nothing is taken out for the rest of
 * the list).  `store-hot-list no;` turns both off. */

static int hot_cmp(const void *a, const void *b) {         /* the highest score first, the zone id decides a tie */
  const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? 1 : x > y ? -1 : 0;
}

/* the list of the zones in memory, written (a clean stop) */
static void hot_write(store_t *st) {
  size_t cap = dir_attach_count() + 4096;
  if (cap > STORE_HOT_MAX) cap = STORE_HOT_MAX;
  if (dbreg_cache_limit() && cap > dbreg_cache_limit() / 1024) cap = (size_t)(dbreg_cache_limit() / 1024);        /* (what memory-limit can hold, at a kilobyte a zone at the least: the bound the start puts on the list) */
  uint64_t *sc = malloc(cap * sizeof(*sc));
  uint32_t *ids = malloc(cap * sizeof(*ids));
  if (!sc || !ids) {
    free(sc);
    free(ids);
    return;
  }
  size_t n = dbreg_hot_collect(sc, cap);
  qsort(sc, n, sizeof(*sc), hot_cmp);
  for (size_t i = 0; i < n; i++) ids[i] = (uint32_t)sc[i];
  const int r = store_hot_write(st, ids, n);
  if (r == 0) {
    atomic_store(&G.hot_written, n);
    syslog(LOG_INFO, "[Store] hot.list: %zu zone(s) in memory written for the next start", n);
  } else {
    syslog(LOG_WARNING, "[Store] hot.list cannot be written (%s); the next start attaches zones when they are asked for", strerror(-r));
  }
  free(sc);
  free(ids);
}

/* The zones of the list are taken in batches of HOT_BATCH, in the order of the list, by the threads of the hot list (three quarters of the store threads, at most HOT_THREADS_MAX: the others are the
 * queries'); a thread reads the records and the images of its batch, makes the entries, and registers them in one section of the registry's lock (dbreg_attach_store_n()).  The zones it attaches are the
 * ones the queries are going to ask for first, and a query that asks for one of them before the thread has it is answered by the attach of its own request (the zone that is in memory when the thread
 * comes to it is skipped).  A zone attached for nobody has no queries to wake, and no read from the database when it does not work (ATTF_QUIET).
 * The zones ids[0..n) of the list: skipped (in memory already, deleted, not stored) or attached; an attach that did not work is counted and logged as any attach is. */
static void hot_attach_batch(store_t *st, const uint32_t *ids, size_t n, att_job_t *it, dbreg_att_item_t *ri) {
  size_t m = 0;
  const int64_t t0 = dns_mono_ns();
  void (*hook)(uint32_t) = atomic_load_explicit(&db_store_test_hot_hook, memory_order_acquire);
  for (size_t i = 0; i < n; i++) {
    const uint32_t zid = ids[i];
    if (hook) hook(zid);
    if (dbreg_cache_limit() && dbreg_cache_over_high(0)) {      /* (the high mark of memory-limit counts the entries that are made and not registered yet: it is looked at for every zone, so that the threads go no further than one zone each past it) */
      atomic_store(&G.hot_limit, true);
      break;
    }
    att_job_t *h = &it[m];
    const char *vn = NULL;
    store_read_lock();
    const int r = store_zone_get(st, zid, &h->sz);
    if (r == 0) vn = store_view_name(st, h->sz.view);
    if (vn) snprintf(h->view, sizeof(h->view), "%s", vn);
    store_read_unlock();
    /* (0.7, 2.2: a secondary's copy is no zone of a database view, whatever a list says: a zone id the database used once is the store's to give to a copy later) */
    bool ok = vn && h->sz.state == STORE_STATE_STORED && !(h->sz.flags & (STORE_F_NONSTORE | STORE_F_XFR)) && (int)h->sz.view != xfr_store_vid() && !view_database_none(vn);
    if (ok) {
      rcu_aux_read_lock();
      const zdir_elem_t *el = dir_attach_get(zid);
      ok = !((el && zdir_entry(el) != NULL) || stg_get(zid) != NULL);
      rcu_aux_read_unlock();
    }
    if (!ok) {
      atomic_fetch_add(&G.hot_skipped, 1);
      continue;
    }
    snprintf(h->zone, sizeof(h->zone), "%s.", h->sz.name);
    h->t0 = t0;
    h->fl = ATTF_SIB | ATTF_QUIET;
    if (attach_build(h->view, h->zone, zid, &h->sz, ATTF_SIB, NULL, &h->b) != ATB_OK) {
      attach_fail(h->view, h->zone, h->sz.view, zid, &h->sz, t0, ATTF_QUIET, 0, &h->b);
      atomic_fetch_add(&G.hot_skipped, 1);                     /* (it could not be attached: logged, counted as an attach that failed) */
      continue;
    }
    m++;
  }
  if (m) {
    const size_t ok = attach_batch_run(it, m, ri);              /* (what was made is registered, also when the limit stopped the batch) */
    atomic_fetch_add(&G.hot_attached, ok);
    atomic_fetch_add(&G.hot_skipped, m - ok);                   /* (in memory when it came to the registry: another attach or a fetch was first) */
  }
  park_wake_flush();
}

/* the thread of the list that leaves last says how it ended */
static void hot_finish(void) {
  atomic_store(&G.hot_end_ns, dns_mono_ns());
  const bool lim = atomic_load(&G.hot_limit), failed = atomic_load(&G.hot_failed);
  atomic_store(&G.hot_state, failed ? DBS_HOT_NONE : lim ? DBS_HOT_LIMIT : DBS_HOT_DONE);
  if (failed) syslog(LOG_WARNING, "[Store] hot.list: a thread of the list had no memory for its batch and ended; %llu zone(s) were attached", (unsigned long long)atomic_load(&G.hot_attached));
  else if (!atomic_load_explicit(&G.hstop, memory_order_acquire))
    syslog(LOG_NOTICE, "[Store] hot.list: %llu zone(s) attached in the background by %u thread(s), %llu skipped (in memory already, or not stored)%s", (unsigned long long)atomic_load(&G.hot_attached),
           (unsigned)atomic_load(&G.hot_nthr), (unsigned long long)atomic_load(&G.hot_skipped), lim ? "; stopped at the high mark of memory-limit" : "");
}

/* The queries come first, but the list is never starved by them (the starvation of 0.6.2: it waited for as long as any request waited, and in the rush of first queries after a restart one always did):
 * before a batch a thread gives the requests that wait up to HOT_YIELD_US, in naps, and then goes on whether they have been taken or not.  Measured at 10 million zones on ZFS, restart with the cache
 * warm, 400,000 queries a second from the start: six threads without the nap reach the steady rate in 4 s and 4.8 % of the queries that wait for a store thread wait more than 16 ms; with it 0.5 %. */
static bool hot_requests_wait(void) { return atomic_load_explicit(&db_store_test_hot_pending, memory_order_relaxed) || atomic_load_explicit(&db_store_test_hot_stuck, memory_order_relaxed) || park_attach_pending(); }
/* 0.7 fix D: the list gives way only while the requests are being served (G.att_served moves: a store thread took one in hand during the nap).  Where the requests wait because the store threads wait for
 * the disk (a restart on ZFS with a cold ARC: every image is a read of the pool), a nap of the list does not help one of them: it takes the list's own reads, which warm the same ARC, off the pool for as long
 * as the naps last, and with every batch of 32 zones napping for the whole 0.4 ms the rate of the list fell from 90,000 to 9,000 zones a second (measured on the build host: two stable rates, with the same store). */
static void hot_defer(void) {
  uint64_t seen = atomic_load_explicit(&G.att_served, memory_order_relaxed);
  for (int w = 0; w < HOT_YIELD_US && hot_requests_wait(); w += HOT_NAP_US) {
    struct timespec nap = { 0, HOT_NAP_US * 1000L };
    atomic_fetch_add_explicit(&db_store_test_hot_naps, 1, memory_order_relaxed);
    nanosleep(&nap, NULL);
    const uint64_t now = atomic_load_explicit(&G.att_served, memory_order_relaxed);
    if (now == seen && !atomic_load_explicit(&db_store_test_hot_pending, memory_order_relaxed)) break;    /* (nothing was served meanwhile: the requests wait for the disk, not for a thread) */
    seen = now;
  }
}

/* 0.8: a thread of the list allocates in the arena of an attach thread (one each while there are enough).  It ends when the list is done, and jemalloc would give it an arena of its own: the memory of the zones
 * that leave from there is never allocated from again, a part of it stays dirty for good, because no thread is there to let it decay, and the rest counts in the resident size until the kernel wants it (measured
 * with 220,000 zones and queries for others: 240 MB more than after a start without a list).  Where this does not work the thread keeps the arena it has. */
static void arena_share(unsigned k) {
#if defined(__FreeBSD__)
  for (int i = 0; i < G.nathr; i++) {
    unsigned ar = atomic_load_explicit(&G.att_arena[(k + (unsigned)i) % (unsigned)G.nathr], memory_order_acquire);
    if (ar == 0) continue;
    ar--;
    (void)mallctl("thread.arena", NULL, NULL, &ar, sizeof(ar));
    return;
  }
#else
  (void)k;
#endif
}
#ifdef KARIDNS_UNIT_TEST
/* is `arena` one of an attach thread? */
bool db_store_test_att_arena(unsigned arena) {
  for (int i = 0; i < DBS_MAX_ATTACH_THREADS; i++)
    if (atomic_load(&G.att_arena[i]) == arena + 1) return true;
  return false;
}
#endif

static void *hot_thread(void *arg) {
  dns_thread_started("kd-hot");
  arena_share((unsigned)(uintptr_t)arg);                      /* (before its first allocation) */
  rcu_aux_thread_pin();
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  att_job_t *it = malloc(HOT_BATCH * sizeof(*it));
  dbreg_att_item_t *ri = malloc(HOT_BATCH * sizeof(*ri));
  if (!it || !ri) atomic_store(&G.hot_failed, true);
  while (st && it && ri && !atomic_load_explicit(&G.hstop, memory_order_acquire) && !atomic_load_explicit(&G.hot_limit, memory_order_relaxed)) {
    if (dbreg_cache_limit() && dbreg_cache_over_high(0)) {
      atomic_store(&G.hot_limit, true);
      break;
    }
    hot_defer();
    const size_t b = atomic_fetch_add(&G.hot_next, HOT_BATCH);
    if (b >= G.hot_n) break;
    const size_t e = b + HOT_BATCH < G.hot_n ? b + HOT_BATCH : G.hot_n;
    hot_attach_batch(st, G.hot_ids + b, e - b, it, ri);
  }
  free(it);
  free(ri);
  if (atomic_fetch_sub(&G.hot_live, 1) == 1) hot_finish();
  return NULL;
}

static pthread_mutex_t G_hot_mu = PTHREAD_MUTEX_INITIALIZER;      /* hot_ids, hot_n, hthr, hot_nstarted, hthr_started: the start against the stop */
/* The background attach of hot.list (read at the start by db_store_start()); the server calls it when it is ready to serve (the privileges are dropped), a test when it wants it. */
static void hot_start_locked(void) {
  if (!G.hot_ids || G.hot_n == 0 || G.hthr_started || !atomic_load(&G.attach_on)) return;
  int n = G.nathr * 3 / 4;
  if (n > HOT_THREADS_MAX) n = HOT_THREADS_MAX;
  if (n < 1) n = 1;
  {
    size_t coming = G.hot_n;                                  /* the zones the list will bring: with memory-limit no more than the limit holds (a zone is a kilobyte or more) */
    if (dbreg_cache_limit() && coming > dbreg_cache_limit() / 1024) coming = (size_t)(dbreg_cache_limit() / 1024);
    att_presize(coming);
  }
  atomic_store(&G.hstop, false);
  atomic_store(&G.hot_limit, false);
  atomic_store(&G.hot_failed, false);
  atomic_store(&G.hot_next, 0);
  atomic_store(&G.hot_end_ns, 0);
  atomic_store(&G.hot_t0_ns, dns_mono_ns());
  atomic_store(&G.hot_state, DBS_HOT_RUNNING);
  atomic_store(&G.hot_live, 1);                               /* (this function's own count: the list cannot end before the last thread is started) */
  int started = 0;
  for (int i = 0; i < n; i++) {
    atomic_fetch_add(&G.hot_live, 1);
    if (pthread_create(&G.hthr[started], NULL, hot_thread, (void *)(uintptr_t)started) != 0) {
      atomic_fetch_sub(&G.hot_live, 1);
      break;
    }
    dns_thread_set_namef(G.hthr[started], "kd-hot", (unsigned)started);
    started++;
  }
  atomic_store(&G.hot_nthr, (uint32_t)started);
  G.hot_nstarted = started;
  G.hthr_started = started > 0;
  if (atomic_fetch_sub(&G.hot_live, 1) != 1) return;
  if (started > 0) hot_finish();                              /* (every thread has ended already) */
  else atomic_store(&G.hot_state, DBS_HOT_NONE);
}
/* (a stop can come while the server starts: the control thread's db_store_stop() waits here for the threads that are being made and joins them, and after it none is made) */
void db_store_hot_start(void) {
  pthread_mutex_lock(&G_hot_mu);
  hot_start_locked();
  pthread_mutex_unlock(&G_hot_mu);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* start and stop                                                                                                 */
/* ------------------------------------------------------------------------------------------------------------- */

static void evict_hook(int reason) {
  store_status_note_detach_why(reason == DBREG_EVICT_LIMIT ? STORE_DET_LIMIT : reason == DBREG_EVICT_ROOM ? STORE_DET_ROOM : STORE_DET_OTHER);
}

/* The scrub or the cleaner found the image of a zone damaged and made the zone KNOWN in the store (the tick calls this with no lock of the store held): a zone that is attached in MAP mode serves the damaged
 * pages.  It is taken out of memory (the record is KNOWN: the next query reads it from the database again).  A zone whose data is a copy or was built from a body (a fetch, an UPDATE) is not affected. */
static bool image_is_store_map(const zone_version_t *v) {
  return v && v->image_free == imgref_free && v->image_ref && ((const imgref_t *)v->image_ref)->img.priv_ == NULL;       /* (COPY: a private buffer, which the damage does not reach) */
}
static int bad_image_hook(uint32_t zid, void *ud) {
  (void)ud;
  return dbreg_store_image_lost(zid, image_is_store_map);
}

/* 0.7: the store was full (zones were kept without an image) and room is back (the tick, no lock of the store held): the ingest thread's scan of the wanted bodies starts again, as when
 * the reconcile finds bodies it wants; without it those zones waited for a reload, or for a query each */
static void room_again_hook(void *ud) {
  if (ud) db_recon_want();
  xfr_store_room_again();
}

/* (the control thread, outside any section of its own: the attach table it reads is freed once no section can see it, as in zdetail_fn()) */
static bool attached_fn(uint32_t zid) {
  rcu_aux_read_lock();
  const bool att = dir_attach_get(zid) != NULL;
  rcu_aux_read_unlock();
  return att;
}
/* karictl store zone: where a zone is on its way to memory (read only: the element, its state, the staging table, the claims of the attach and of the fetch) */
static void zdetail_fn(uint16_t sview, uint32_t zid, const char *view, const char *name, store_zdetail_t *o) {
  rcu_aux_read_lock();
  const zdir_elem_t *el = dir_attach_get(zid);
  o->elem = el != NULL;
  o->resident = el != NULL && zdir_entry(el) != NULL;
  o->elem_state = el ? (int)atomic_load_explicit((const _Atomic uint8_t *)&el->state, memory_order_acquire) : -1;
  o->staged = stg_get(zid) != NULL;
  rcu_aux_read_unlock();
  o->att_claim = park_att_peek(sview, zid, &o->att_set, &o->att_req);
  char zn[STORE_NAME_MAX + 2];
  snprintf(zn, sizeof(zn), "%s.", name);
  o->fetch_claim = park_claim_held(park_claim_key(view, zn));
}
static uint64_t attached_count_fn(void) { return (uint64_t)dir_attach_count(); }

/* what identifies the database a view reads, so that a store that was filled from another one is not trusted: a hash of the driver and the source */
static void view_identity(const database_config_t *db, const view_config_t *v, uint8_t out[32]) {
  bool sqlite = db->driver && strcmp(db->driver, "sqlite3") == 0;
  const char *src = sqlite ? (v->database_file ? v->database_file : db->database_file) : (v->database_schema ? v->database_schema : db->schema);
  SHA256_CTX c;
  SHA256_Init(&c);
  static const char sep = 0;
  const char *parts[4] = { db->driver ? db->driver : "", src ? src : "", sqlite ? "" : (db->conninfo_file ? db->conninfo_file : ""), v->name ? v->name : "" };
  for (int i = 0; i < 4; i++) {
    SHA256_Update(&c, parts[i], strlen(parts[i]));
    SHA256_Update(&c, &sep, 1);
  }
  SHA256_Final(out, &c);
}

/* the zones of the view that the store holds go (the store was filled from another database) */
static void purge_view(store_t *st, int vid) {
  uint32_t cursor = 0, n_del = 0;
  for (;;) {
    uint32_t zids[512];
    size_t nz = 0;
    int more = 0;
    store_read_lock();
    store_zone_t z;
    while (nz < 512 && (more = store_iter(st, &cursor, &z)) != 0) {
      if (more > 0 && z.view == (uint16_t)vid) zids[nz++] = z.zid;
    }
    store_read_unlock();
    for (size_t i = 0; i < nz; i++)
      if (store_delete(st, zids[i]) == 0) { force_fetch_clear(zids[i]); n_del++; }
    if (more == 0) break;
  }
  if (n_del) syslog(LOG_WARNING, "[Store] the store held %u zone(s) of view %d that were read from another database: they are dropped", (unsigned)n_del, vid);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the reconcile: the loader's manifest and changes against the store (0.7 WP7b)                                  */
/* ------------------------------------------------------------------------------------------------------------- */

/* a bitmap over zone ids that grows as needed (1 bit per zone: 1.25 MB at 10,000,000) */
typedef struct { uint64_t *w; size_t nw; } bits_t;
static bool bits_grow(bits_t *b, uint32_t zid) {
  size_t need = (size_t)zid / 64 + 1;
  if (need <= b->nw) return true;
  size_t nn = b->nw ? b->nw : 1024;
  while (nn < need) nn *= 2;
  uint64_t *nw = realloc(b->w, nn * sizeof(*nw));
  if (!nw) return false;
  memset(nw + b->nw, 0, (nn - b->nw) * sizeof(*nw));
  b->w = nw;
  b->nw = nn;
  return true;
}
static bool bits_set(bits_t *b, uint32_t zid) {
  if (zid == STORE_NONE) return true;
  if (!bits_grow(b, zid)) return false;
  b->w[zid / 64] |= 1ull << (zid % 64);
  return true;
}
static void bits_clear(bits_t *b, uint32_t zid) {
  if (zid == STORE_NONE || (size_t)zid / 64 >= b->nw) return;
  b->w[zid / 64] &= ~(1ull << (zid % 64));
}
static bool bits_get(const bits_t *b, uint32_t zid) { return (size_t)zid / 64 < b->nw && (b->w[zid / 64] >> (zid % 64) & 1); }
static void bits_free(bits_t *b) {
  free(b->w);
  b->w = NULL;
  b->nw = 0;
}

/* A zone whose name the store cannot hold (the root zone: the store's names have no trailing dot, so it would be the empty name) has no record.  The
 * Backend remembers it here (config-sized: a handful of zones) so that it is fetched and served as a zone of the heap directory, as before the store.  The loader's stamp tells a new
 * version.  A pseudo zone id (UN_ZID_BASE + id) names it to the scan and its retry. */
#define UN_ZID_BASE 0xF0000000u
typedef struct un_zone {
  char view[STORE_VIEW_NAME_MAX + 1];
  char *name;                    /* canonical, with the trailing dot */
  int64_t sid;
  bool stamped, has_serial, done, seen;
  bool have, ref;                /* as a bit of RC.np_have, of RC.sec_ref */
  bool held;                     /* as a bit of RC.sec_hold (db_recon_hold()) */
  bool np;                       /* a secondary or catalog zone */
  uint64_t own_gen;              /* as a bit of g_own: the change of the source (src_entry()) that was in force when it was listed */
  uint64_t gen, time;
  uint32_t serial, id;
} un_zone_t;

/* The state of the reconcile.  Three threads use it: the reconcile thread (dns_db_recon.c rt_main(): db_recon_begin(), _entry_n(), _end(), _abort(), the one writer of the pass), the ingest thread
 * (db_recon_lookup(): lk_mark(), the records the store cannot name) and the control thread (db_recon_status(): karictl store, dbstatus).  0.7 review: every field is written under RC.mu and read
 * under it by every thread (the pass's fields are copied under it where a long step follows: the sweep, the apply of a page), with two exceptions: lk_any is atomic, the hint that lets lk_has()
 * skip the lock, and the bits of RC.seen, which only the reconcile thread writes or reads, are read by it without the lock in the sweep (rc_listed(): once per zone of the view).  tests/test_db_store.c recon_status_during_pass() reads the state from another thread during passes, under ThreadSanitizer (test_db_store-tsan). */
static struct {
  pthread_mutex_t mu;
  /* the pass */
  bool active, force;
  int vid;
  char view[STORE_VIEW_NAME_MAX + 1];
  bits_t seen;
  bits_t lk;                        /* the records that a lookup's answer made or changed during the pass (db_recon_lookup(), the ingest thread, under mu): newer than the page the loader read earlier, and not unlisted (the sweep) */
  _Atomic bool lk_any;
  bool failed;                      /* an entry of this pass could not be recorded (or its bit could not be set): the pass sweeps nothing and keeps no cursor */
  int64_t t0_ns;
  /* the secondary and catalog records that the scan has asked for since the start (the zone loads once a run unless it changes) */
  bits_t np_done;
  bits_t sec_hold;                 /* the zones whose settings were refused, or whose body or settings could not be had and are asked for at a time of their own (db_recon_hold()): the scan passes them over */
  bits_t np_have;                  /* 0.8: ... whose settings were taken as the record wants them (db_recon_took()); cleared with np_done */
  bits_t sec_ref;                  /* 0.8: of the zones of sec_hold: refused, not only put off */
  bits_t ref_read;                 /* 0.8: the refused primaries without a version that were read since the start: the scan asks for the others once (what refused them may be over: a tinydns end, an older KariDNS) */
  bits_t rec_fail;                 /* 0.8: the last entry of the zone could not be recorded: the record is not what the database has (db_store_served()) */
  bits_t wr_hold;                  /* the zones whose version the store did not take (db_recon_write_hold()): the scan passes them over until a write works */
  /* signer-wait: the records held for the signer (DBR_HELD) since the loader connected (db_recon_held_reset()) */
  bits_t sig_held;
  /* 0.7 signer-wait: the records whose body a forced entry asked for (a reload of the zone with `force`, an entry of `reload -force`): the operator wants the version as it is, so the fetch of it
   * is installed even when the loader marks it as one that waits for the signer (db_store_fetch_forced_take()); the bit goes with that fetch */
  bits_t force_fetch;
  /* 0.7 signer-wait (d): the holds of an earlier loader are kept until this one's first batch said which zones wait (db_recon_held_carry() .. _end()); carry_n: the holds it confirmed */
  bool carry;
  size_t carry_n;
  /* the mass-delete guard: the views whose sweep is held back */
  bool held[STORE_MAX_VIEWS];
  /* the zones the store cannot name (the root zone, a text name over 255 bytes): no record, a list of their own (under mu) */
  un_zone_t *un;
  size_t un_n, un_cap;
  uint32_t un_seq;
  db_recon_status_t s;
} RC = { .mu = PTHREAD_MUTEX_INITIALIZER };

_Atomic int db_store_test_bits_fail;
static void rc_lock(void) { pthread_mutex_lock(&RC.mu); }
static void rc_unlock(void) { pthread_mutex_unlock(&RC.mu); }

/* ---- the zones the store cannot name (RC.un; every function takes RC.mu itself unless it says _locked) ---- */
static _Atomic uint32_t UN_CNT;

static int un_find_locked(const char *view, int64_t sid, const char *name) {
  for (size_t i = 0; i < RC.un_n; i++) {
    const un_zone_t *u = &RC.un[i];
    if (strcmp(u->view, view) != 0) continue;
    if ((sid != 0 && u->sid == sid) || (name && strcasecmp(u->name, name) == 0)) return (int)i;
  }
  return -1;
}

static void un_drop_locked(size_t i) {
  free(RC.un[i].name);
  RC.un[i] = RC.un[--RC.un_n];
  atomic_store_explicit(&UN_CNT, (uint32_t)RC.un_n, memory_order_relaxed);
}

static bool ren_delete(const char *view, const char *old, int64_t sid);
static int reg_delete(const char *view, const char *name, int64_t sid);
static void list_mark(store_t *st, int vid, const char *view);

/* The zone of the source id (or the name) leaves the heap directory: the registry deletes it (its element) and then it is forgotten.  1: it was there and is gone (its name in old);
 * 0: there is none; -1: the registry's delete failed (no memory for its queue): the zone stays served and remembered, so that the next pass or change deletes it (review: it was
 * forgotten first and the failure ignored, which left it served with no entry that knew of it, as D-2 in un_sweep()).  report: the failure is counted and logged here (ren_delete());
 * else the caller reports it.  The registry is called under the mutex of the records' existence, not under RC.mu, as un_sweep() does. */
static int un_remove(const char *view, int64_t sid, const char *name, char *old, size_t cap, bool report) {
  if (atomic_load_explicit(&UN_CNT, memory_order_relaxed) == 0) return 0;
  rec_lock();
  rc_lock();
  const int i = un_find_locked(view, sid, name);
  uint32_t id = 0;
  if (i >= 0) {
    snprintf(old, cap, "%s", RC.un[i].name);
    id = RC.un[i].id;
  }
  rc_unlock();
  int r = 0;
  if (i >= 0) {
    const bool ok = report ? ren_delete(view, old, sid) : reg_delete(view, old, sid) >= 0;
    if (ok) {
      rc_lock();
      for (size_t k = 0; k < RC.un_n; k++)
        if (RC.un[k].id == id) {
          un_drop_locked(k);
          break;
        }
      rc_unlock();
    }
    r = ok ? 1 : -1;
  }
  rec_unlock();
  return r;
}

static uint64_t un_count_view(const char *view) {
  if (atomic_load_explicit(&UN_CNT, memory_order_relaxed) == 0) return 0;
  uint64_t n = 0;
  rc_lock();
  for (size_t i = 0; i < RC.un_n; i++)
    if (strcmp(RC.un[i].view, view) == 0) n++;
  rc_unlock();
  return n;
}

static uint64_t src_entry(int vid, uint32_t zid, bool *listed, bool set);
static void un_mark(const char *view) {
  rc_lock();
  for (size_t i = 0; i < RC.un_n; i++)
    if (strcmp(RC.un[i].view, view) == 0) RC.un[i].seen = false;
  rc_unlock();
}

_Atomic int db_store_test_un_delete_fail, db_store_test_ren_delete_fail;
/* tests: true for the n-th call while *n counts down from n (0: off), as a registry's delete without memory fails */
static bool test_fail_nth(_Atomic int *n) {
  return atomic_load_explicit(n, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(n, 1, memory_order_relaxed) == 1;
}

/* review DB L-3: the old name of a zone that a pass's entry renames goes through the registry (its record and its element).  false: the delete failed (the store could not
 * delete the record, or the registry had no memory for its queue): the old record and its zone stay, the failure is counted with the store's errors and logged (at most
 * once in five seconds, as note_error()), and the caller fails the entry, so that the pass neither sweeps nor keeps a cursor and the next pass renames it again */
/* the registry's delete of an old name or of a zone of the heap directory (dbreg_delete()); tests: the n-th fails (db_store_test_ren_delete_fail) */
static int reg_delete(const char *view, const char *name, int64_t sid) {
  return test_fail_nth(&db_store_test_ren_delete_fail) ? -1 : dbreg_delete(view, name, sid);
}

static bool ren_delete(const char *view, const char *old, int64_t sid) {
  if (reg_delete(view, old, sid) >= 0) return true;
  atomic_fetch_add(&G.wt_errors, 1);
  if (dns_said_once_per(&G.last_err_log_ns[ERRC_RENAME], dns_mono_ns(), 5000000000ll))
    syslog(LOG_ERR, "[Store] (store.write) view '%s': the old name '%s' of a renamed zone could not be deleted; it stays, the entry fails and the next pass renames the zone again", view, old);
  return false;
}

/* the end of a complete pass: the zones the pass did not list are gone from the database.  As the sweep of the records (db_recon_end()): a zone is forgotten only once the registry
 * has deleted it (or had nothing of it: a zone that was never served); a delete that fails (no memory for the registry's queue) keeps the entry and counts in *nfail, and the caller
 * keeps no cursor, so that the next pass tries again.  The entries are taken in the order of their ids, each once (a failed one is not taken again by this sweep); the registry is
 * called under the mutex of the records' existence, as the sweep of the records does, and not under RC.mu. */
static uint64_t un_sweep(const char *view, uint64_t *nfail) {
  uint64_t n = 0;
  for (uint32_t next = 0;;) {                               /* (next: the lowest id not looked at yet) */
    char old[1026];
    int64_t sid = 0;
    uint32_t id = 0;
    bool got = false;
    rec_lock();
    rc_lock();
    for (size_t i = 0; i < RC.un_n; i++)
      if (!RC.un[i].seen && RC.un[i].id >= next && (!got || RC.un[i].id < id) && strcmp(RC.un[i].view, view) == 0) {
        snprintf(old, sizeof(old), "%s", RC.un[i].name);
        sid = RC.un[i].sid;
        id = RC.un[i].id;
        got = true;
      }
    rc_unlock();
    if (!got) {
      rec_unlock();
      break;
    }
    int dr = -1;                                            /* (tests: the n-th delete of a sweep fails, as the registry's does without memory) */
    if (!test_fail_nth(&db_store_test_un_delete_fail)) dr = dbreg_delete(view, old, sid);
    if (dr >= 0) {
      rc_lock();
      for (size_t i = 0; i < RC.un_n; i++)
        if (RC.un[i].id == id) {
          un_drop_locked(i);
          break;
        }
      rc_unlock();
      if (dr > 0) n++;
    } else {
      (*nfail)++;
    }
    rec_unlock();
    if (id == UINT32_MAX) break;
    next = id + 1;
  }
  return n;
}

/* An entry of a zone the store cannot name: the Backend remembers it (a new version is asked for like a secondary zone's body) and the body is installed as a zone of the heap directory.
 * The result is the one of a record: NEW (a first sight), CHANGED (another version), RENAMED, PENDING (asked for, not here yet), SAME. */
static int un_apply(const char *view, const db_recon_entry_t *e) {
  /* the heap directory keys a name by at most 255 bytes of text too (its klen is a byte): a longer name (only escapes make one) cannot be served at all and is refused as before */
  if (strlen(e->name) > STORE_NAME_MAX + 1 || strlen(view) > STORE_VIEW_NAME_MAX) return DBR_UNSTORABLE;
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char old[1026], oldrec[1026];
  old[0] = oldrec[0] = '\0';
  if (e->source_id != 0 && st) {                            /* a zone that had a name the store could hold: its record goes (the zone is made again under the new name) */
    int vid = view_ensure(st, view);
    if (vid >= 0) {
      store_zone_t rs;
      store_read_lock();
      uint32_t zs = store_find_source(st, (uint16_t)vid, e->source_id, (uint16_t)vid);
      bool has = zs != STORE_NONE && store_zone_get(st, zs, &rs) == 0;
      store_read_unlock();
      if (has) snprintf(oldrec, sizeof(oldrec), "%s.", rs.name);
    }
  }
  /* review DB L-3: a delete that fails keeps the old record (and its zone); the entry fails (ren_delete(); recon_decide_locked() does the same for a rename between
   * names the store holds) */
  if (oldrec[0] && !ren_delete(view, oldrec, e->source_id)) return DBR_ERROR;
  /* A zone of the heap directory renamed to another name of the heap directory: its old element goes before the entry takes the new name.  (Review: the entry was renamed
   * first and the delete's result discarded: a failure left the old name served with no entry that knew of it.)  A failure keeps the entry as it is and fails this entry, so
   * that the next pass renames it.  (The caller holds the mutex of the records' existence: nothing changes the entries between this look and the one below.) */
  {
    char prev[1026];
    prev[0] = '\0';
    rc_lock();
    const int pi = un_find_locked(view, e->source_id, e->name);
    if (pi >= 0 && strcasecmp(RC.un[pi].name, e->name) != 0) snprintf(prev, sizeof(prev), "%s", RC.un[pi].name);
    rc_unlock();
    if (prev[0] && !ren_delete(view, prev, e->source_id)) return DBR_ERROR;
  }
  const bool np = e->kind != KDB_ZK_PRIMARY;
  const uint64_t src = src_entry(st ? store_view_id(st, view) : -1, STORE_NONE, NULL, false);
  int res;
  bool is_new = false;
  char *nn = strdup(e->name);
  if (!nn) return DBR_ERROR;                                /* (no memory: not a refusal of the zone; the pass must not sweep what it could not look at) */
  rc_lock();
  int i = un_find_locked(view, e->source_id, e->name);
  if (i < 0) {
    if (RC.un_n == RC.un_cap) {
      size_t nc = RC.un_cap ? RC.un_cap * 2 : 8;
      un_zone_t *nu = realloc(RC.un, nc * sizeof(*nu));
      if (!nu) {
        rc_unlock();
        free(nn);
        return DBR_ERROR;
      }
      RC.un = nu;
      RC.un_cap = nc;
    }
    un_zone_t *u = &RC.un[RC.un_n++];
    memset(u, 0, sizeof(*u));
    snprintf(u->view, sizeof(u->view), "%s", view);
    u->name = nn;
    nn = NULL;
    u->sid = e->source_id;
    u->np = np;
    u->id = RC.un_seq++;
    u->stamped = e->stamped;
    u->gen = e->gen;
    u->time = e->time;
    u->has_serial = e->has_serial;
    u->serial = e->serial;
    u->own_gen = src;
    u->seen = true;
    atomic_store_explicit(&UN_CNT, (uint32_t)RC.un_n, memory_order_relaxed);
    res = DBR_NEW;
    is_new = true;
  } else {
    un_zone_t *u = &RC.un[i];
    u->seen = true;
    if (strcmp(u->name, e->name) != 0) {                    /* the domain has another name now (or another domain has the name) */
      if (strcasecmp(u->name, e->name) != 0) snprintf(old, sizeof(old), "%s", u->name);
      free(u->name);
      u->name = nn;
      nn = NULL;
    }
    u->sid = e->source_id;
    const bool other = src && u->own_gen != src;
    if (src) u->own_gen = src;
    const bool same = !e->force && !other && !old[0] && u->np == np && ((e->stamped && u->stamped && u->gen == e->gen && u->time == e->time) ||
                                               (!e->stamped && e->has_serial && !u->stamped && u->has_serial && u->serial == e->serial));
    if (same) {
      res = u->done ? DBR_SAME : DBR_PENDING;
    } else {
      u->np = np;
      u->stamped = e->stamped;
      u->gen = e->gen;
      u->time = e->time;
      u->has_serial = e->has_serial;
      u->serial = e->serial;
      u->done = u->held = u->have = false;
      res = old[0] ? DBR_RENAMED : DBR_CHANGED;
    }
  }
  rc_unlock();
  free(nn);                                                 /* (old: the name whose element went above) */
  if (is_new && st && store_view_id(st, view) >= 0) list_mark(st, store_view_id(st, view), view);
  if (is_new)
    syslog(LOG_NOTICE, "[Store] zone '%s' (view '%s') cannot be kept in the zone store (the root zone): it is a zone of the heap directory, like a secondary zone, read from "
                       "the database at every start (the cursor of the view is not kept while the view has such a zone)", e->name, view);
  return res;
}

void db_recon_note_fetch(int what, uint64_t n) {
  rc_lock();
  if (what == DBR_FETCHED) RC.s.fetched += n;
  else if (what == DBR_FETCH_FAILED) RC.s.fetch_failed += n;
  else if (what == DBR_IN_FLIGHT) RC.s.in_flight = n;
  rc_unlock();
}

static void (*_Atomic g_recon_status_fn)(db_recon_status_t *);
void db_recon_set_status_fn(void (*fn)(db_recon_status_t *out)) { atomic_store_explicit(&g_recon_status_fn, fn, memory_order_release); }

void db_recon_status(db_recon_status_t *out) {
  rc_lock();
  *out = RC.s;
  out->active = RC.active;
  if (RC.active) {
    snprintf(out->view, sizeof(out->view), "%s", RC.view);
    out->duration_ms = (uint64_t)((dns_mono_ns() - RC.t0_ns) / 1000000);
  }
  unsigned gv = 0;
  for (int i = 0; i < STORE_MAX_VIEWS; i++) gv += RC.held[i] ? 1 : 0;
  out->guard_views = gv;
  out->nonstore = RC.un_n;
  rc_unlock();
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  out->known_now = 0;
  if (st) {
    store_stats_t *ss = malloc(sizeof(*ss));
    if (ss) {
      store_read_lock();
      store_stats(st, ss);
      store_read_unlock();
      out->known_now = ss->zones_known;
      out->rt_group_records = ss->group_records;
      out->rt_group_entries = ss->group_entries;
      free(ss);
    }
  }
  out->signer_held = atomic_load_explicit(&g_sig_held_n, memory_order_relaxed);
  out->signer_held_mem = atomic_load_explicit(&g_sig_held_mem, memory_order_relaxed);
  out->signer_unsigned = atomic_load_explicit(&g_sig_unsigned, memory_order_relaxed);
  out->signer_carried = atomic_load_explicit(&g_sig_carried, memory_order_relaxed);
  out->rec_holds = atomic_load_explicit(&g_rec_holds, memory_order_relaxed);
  out->rec_holds_slow = atomic_load_explicit(&g_rec_slow, memory_order_relaxed);
  out->rec_hold_max_us = atomic_load_explicit(&g_rec_hold_max_us, memory_order_relaxed);
  out->rec_wait_max_us = atomic_load_explicit(&g_rec_wait_max_us, memory_order_relaxed);
  out->rec_hold_max_site = atomic_load_explicit(&g_rec_max_site, memory_order_relaxed);
  for (unsigned k = 0; k < STORE_FINE_BUCKETS; k++) out->rec_hold_fine[k] = atomic_load_explicit(&g_rec_fine[k], memory_order_relaxed);
  out->settle_errors = atomic_load_explicit(&g_settle_errors, memory_order_relaxed);
  out->batch_store_errors = atomic_load_explicit(&g_batch_store_errors, memory_order_relaxed);
  out->batch_store_last = atomic_load_explicit(&g_batch_store_last, memory_order_relaxed);
  void (*fn)(db_recon_status_t *) = atomic_load_explicit(&g_recon_status_fn, memory_order_acquire);
  if (fn) fn(out);                                          /* (the reconcile thread's own figures) */
}

/* The loader is about to get the configuration: the identity that goes with the cursors from here on is that of the source it is told.  A view that said "database none;" at the start has none yet, and
 * a reconfiguration can give a view another source: with the old one kept, the next start would take what was read since for the zones of another database, and drop them.
 * Is the source another one than the store was filled from, its records are of both until a pass over the new one is complete (G.mixed).  The kept identity is no source's meanwhile (k_mixed): no
 * cursor is taken, so the loader lists every zone, also when the source before comes back; and a start drops the records.  The pass writes the new identity (view_identity_write()).
 * A stamp or a serial says nothing across two databases (karidns_ext.*.sql gives every zone that is there the stamp 0, 0), so until the source of now has listed a zone (g_own) its entry is never the version
 * of the record: every zone is read once, and the image of before serves until then.
 * A pass, or a cursor, counts only when the loader made its batch with the configuration of the change or a later one (G.move_gen, G.batch_gen): one of the source before may still run.
 * Not in a read section: it writes to the store.  G.ident_mu: what is looked at and what is written are one step, for this thread and the one that ends a pass. */
static const uint8_t k_mixed[DBS_CFGID];
static bits_t g_own;                                      /* (G.ident_mu; of every view.  No memory for a bit: the zone is read once more at the next pass) */
void db_recon_sources_refresh(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int xvid = xfr_store_vid();
  for (int vid = 0; st && vid < STORE_MAX_VIEWS; vid++) {
    const char *const view = store_view_name(st, vid);
    uint8_t want[32], have[STORE_IDENT_MAX];
    uint64_t gen = 0;
    if (!view) break;
    if (vid == xvid || !view_identity_now(view, want, &gen)) continue;
    uint64_t id8, cursor = 0;
    memcpy(&id8, want, DBS_CFGID);
    size_t hl = 0;
    bool valid = false;
    pthread_mutex_lock(&G.ident_mu);
    const bool changed = atomic_load_explicit(&G.cfgid[vid], memory_order_relaxed) != id8;      /* (what the loader was told before) */
    if (changed) {
      G.move_gen[vid] = gen;
      atomic_store_explicit(&G.cfgid[vid], id8, memory_order_relaxed);
      bits_free(&g_own);
    }
    const bool kept = store_get_cursor(st, (uint16_t)vid, &valid, &cursor, have, &hl) == 0 && valid && hl >= DBS_CFGID;
    if (changed && (!kept || memcmp(have, want, DBS_CFGID) != 0)) G.mixed[vid] = true;
    if (changed && (G.mixed[vid] || hl == DBS_CFGID)) atomic_fetch_or(&G.dir_pending, 1u << vid);          /* (its list of zones is another database's, or is not complete: until a pass made it, db_store_start()) */
    if (G.mixed[vid] && (!kept || hl != DBS_CFGID || memcmp(have, k_mixed, DBS_CFGID) != 0)) {
      const int r = store_set_cursor(st, (uint16_t)vid, 0, k_mixed, DBS_CFGID);
      if (r < 0) note_error(ERRC_DELETE, "the cursor of view", view, r);
    }
    pthread_mutex_unlock(&G.ident_mu);
  }
}

/* the loader begins a batch that it makes with the CONFIG of this generation (0: it does not say it: the newest) */
void db_recon_batch_config(uint64_t gen) {
  pthread_mutex_lock(&G.ident_mu);
  G.batch_gen = gen ? gen : UINT64_MAX;
  pthread_mutex_unlock(&G.ident_mu);
}
static bool source_before_locked(int vid) { return G.batch_gen < G.move_gen[vid]; }
static bool source_before(int vid) {
  pthread_mutex_lock(&G.ident_mu);
  const bool r = source_before_locked(vid);
  pthread_mutex_unlock(&G.ident_mu);
  return r;
}

bool db_recon_mixed(const char *view) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = st ? store_view_id(st, view) : -1;
  pthread_mutex_lock(&G.ident_mu);
  const bool r = vid >= 0 && G.mixed[vid];
  pthread_mutex_unlock(&G.ident_mu);
  return r;
}
/* an entry of the source of now for a view that is mixed: the generation of the change, else 0.  *listed (may be NULL): that source has listed the record zid before; set: it has now */
static uint64_t src_entry(int vid, uint32_t zid, bool *listed, bool set) {
  pthread_mutex_lock(&G.ident_mu);
  const uint64_t gen = vid >= 0 && G.mixed[vid] && !source_before_locked(vid) ? G.move_gen[vid] : 0;
  if (listed) *listed = bits_get(&g_own, zid);
  if (gen && set) (void)bits_set(&g_own, zid);
  pthread_mutex_unlock(&G.ident_mu);
  return gen;
}

/* the configuration's part of the identity alone, with no cursor: the next start, or the next CONFIG, finds whose the records are, and the loader lists every zone.  settle: a complete pass ended, so that the
 * records are the new source's (also when it gives no cursor: no change log, a zone that the store cannot name); else not while they are of two */
static void view_identity_write(store_t *st, int vid, const char *view, bool settle) {
  uint8_t id[DBS_CFGID];
  pthread_mutex_lock(&G.ident_mu);
  if (!source_before_locked(vid) && G.mixed[vid] == settle) {
    const uint64_t id8 = atomic_load_explicit(&G.cfgid[vid], memory_order_relaxed);
    memcpy(id, &id8, DBS_CFGID);
    const int r = store_set_cursor(st, (uint16_t)vid, 0, id, DBS_CFGID);
    if (r < 0) note_error(ERRC_DELETE, "the cursor of view", view, r);
    else G.mixed[vid] = false;
  }
  pthread_mutex_unlock(&G.ident_mu);
}

/* the store's cursor of a view, for the CONFIG message: the loader's own part of the identity follows the configuration's DBS_CFGID bytes */
bool db_recon_cursor_get(const char *view, uint64_t *cursor, uint8_t *ident, size_t *ident_len) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view) return false;
  int vid = store_view_id(st, view);
  if (vid < 0 || vid >= STORE_MAX_VIEWS) return false;
  uint8_t want[32];
  if (!view_identity_now(view, want, NULL)) return false;
  pthread_mutex_lock(&G.ident_mu);
  const bool mixed = G.mixed[vid];                          /* (also when the store did not take the mark) */
  pthread_mutex_unlock(&G.ident_mu);
  if (mixed) return false;
  bool valid = false;
  uint8_t have[STORE_IDENT_MAX];
  size_t hl = 0;
  if (store_get_cursor(st, (uint16_t)vid, &valid, cursor, have, &hl) != 0 || !valid || hl <= DBS_CFGID || hl > STORE_IDENT_MAX) return false;
  if (memcmp(have, want, DBS_CFGID) != 0) return false;      /* (the store was not filled for this configuration) */
  memcpy(ident, have + DBS_CFGID, hl - DBS_CFGID);
  *ident_len = hl - DBS_CFGID;
  return true;
}

/* 0.8 B3.  The changes that the loader reads are recorded one after the other: a crash or a loader that ends between them leaves a list of zones that the database never had, and a server that takes the
 * feed would delete what is missing in it.  So that is on the disk before the first of them, in the journal like every record, and goes when the last one is recorded, or with a complete pass.  (A pass
 * that is cut off has only added zones.)  It is kept as the cursor of a source of its own.  A view with a zone that has no record (RC.un) has it on the disk all the time: after a restart the list lacks
 * that zone until the loader has named it again. */
_Static_assert(STORE_MAX_SOURCES >= 2 * STORE_MAX_VIEWS, "each view has a source for its mark");
static void list_mark(store_t *st, int vid, const char *view) {
  const uint64_t want = (atomic_load_explicit(&G.list_half, memory_order_relaxed) >> vid & 1) || un_count_view(view) > 0;
  bool valid = false;
  uint64_t have = 0;
  if (store_get_cursor(st, (uint16_t)(STORE_MAX_VIEWS + vid), &valid, &have, NULL, NULL) == 0 && (valid ? have : 0) == want) return;
  const int r = store_set_cursor(st, (uint16_t)(STORE_MAX_VIEWS + vid), want, NULL, 0);
  if (r < 0) note_error(ERRC_DELETE, "the state of the list of view", view, r);
}
void db_store_list_half(const char *view, bool half) {
  store_t *const st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = st && view ? store_view_id(st, view) : -1;
  if (vid < 0 || vid >= STORE_MAX_VIEWS) return;
  if (half) atomic_fetch_or(&G.list_half, 1u << vid);
  else atomic_fetch_and(&G.list_half, ~(1u << vid));
  list_mark(st, vid, view);
}

void db_store_list_noname(const char *view, uint32_t n) {
  store_t *const st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = st && view ? store_view_id(st, view) : -1;
  if (vid >= 0 && vid < STORE_MAX_VIEWS) atomic_store(&G.list_noname[vid], n);
}

void db_recon_cursor_put(const char *view, uint64_t cursor, const uint8_t *ident, size_t ident_len) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view) return;
  int vid = store_view_id(st, view);
  if (vid < 0 || vid >= STORE_MAX_VIEWS) return;
  rc_lock();
  bool held = RC.held[vid];
  rc_unlock();
  if (held) return;                                         /* (a restart then makes a pass again and finds the same) */
  if (un_count_view(view) > 0) return;                        /* (a zone the store cannot name has no record: only a pass or the changes since the old cursor bring it back at the next start) */
  uint8_t buf[STORE_IDENT_MAX];
  pthread_mutex_lock(&G.ident_mu);
  if (source_before_locked(vid) || G.mixed[vid]) {          /* (a cursor of the source before, or the records are of two: only a complete pass ends that) */
    pthread_mutex_unlock(&G.ident_mu);
    return;
  }
  uint64_t id8 = atomic_load_explicit(&G.cfgid[vid], memory_order_relaxed);
  memcpy(buf, &id8, DBS_CFGID);
  size_t il = ident_len > STORE_IDENT_MAX - DBS_CFGID ? STORE_IDENT_MAX - DBS_CFGID : ident_len;      /* (a longer identity is cut: it never equals the loader's again, which makes a pass at every start) */
  if (il) memcpy(buf + DBS_CFGID, ident, il);
  const int r = store_set_cursor(st, (uint16_t)vid, cursor, buf, DBS_CFGID + il);
  pthread_mutex_unlock(&G.ident_mu);
  if (r < 0) {
    note_error(ERRC_DELETE, "the cursor of view", view, r);
  } else {
    rc_lock();
    RC.s.cursors++;
    rc_unlock();
  }
}

/* One entry (design 5.3, 5.4).  See dns_db_store.h for the rules.  The step (what the record is, what it becomes) is one step for the writers of the records (g_rec_mu).  It has two halves: the look
 * (the name in the store's form, the records of the entry's name and of its source id) and the decision (what the record becomes); db_recon_apply_n() puts a record that is new, and nothing
 * else, into a group between the two (0.7 M2) */
typedef struct {
  char name[DBS_NAME_MAX];
  size_t nlen;
  int vid;
  uint32_t zs, zn;               /* the record of the entry's source id, of its name */
  store_zone_t rs;               /* ... the first, when it could be read */
  bool has_s;
} rc_look_t;
#define RC_CONT (-1000)          /* recon_look_locked(): nothing is decided yet */

/* *vid: the id of the view in the store, -1 until it is known (the caller keeps it over the entries of a call) */
static int recon_look_locked(store_t *st, const char *view, int *vid, const db_recon_entry_t *e, uint32_t *zid_out, rc_look_t *lk) {
  if (zid_out) *zid_out = STORE_NONE;
  if (!st || !view || !e || !e->name) return DBR_ERROR;
  if (!store_name(e->name, lk->name, sizeof(lk->name), &lk->nlen)) return un_apply(view, e);        /* (a zone of the heap directory: see un_apply()) */
  if (e->source_id != 0) {                                  /* a zone that had a name the store could not hold: it is a zone of the store now (its heap element goes) */
    char uold[1026];
    /* (review: a failed delete keeps the heap zone and its entry, and fails this entry: the next pass makes the change again) */
    if (un_remove(view, e->source_id, NULL, uold, sizeof(uold), true) < 0) return DBR_ERROR;
  }
  if (*vid < 0) *vid = view_ensure(st, view);
  if (*vid < 0) return DBR_ERROR;
  lk->vid = *vid;
  lk->zs = lk->zn = STORE_NONE;
  lk->has_s = false;
  store_read_lock();
  if (e->source_id != 0) lk->zs = store_find_source(st, (uint16_t)*vid, e->source_id, (uint16_t)*vid);
  lk->zn = store_find(st, (uint16_t)*vid, lk->name, lk->nlen);
  if (lk->zs != STORE_NONE) lk->has_s = store_zone_get(st, lk->zs, &lk->rs) == 0;
  store_read_unlock();
  return RC_CONT;
}

static void recon_meta(store_meta_t *m, const db_recon_entry_t *e, int vid) {
  memset(m, 0, sizeof(*m));
  m->source_id = e->source_id;
  m->source = (uint16_t)vid;
  m->flags = e->kind != KDB_ZK_PRIMARY ? STORE_F_NONSTORE : e->hold ? STORE_F_SIGNER_UNSIGNED : 0;      /* (a record that is made for a held version: nothing signed is here, it is read as it is) */
  m->stamp_gen = e->stamped ? e->gen : 0;
  m->stamp_time = e->stamped ? e->time : 0;
}

/* np_done: the secondary and catalog records the scan has asked for (db_recon_scan(), the ingest thread); under RC.mu, as the reconcile thread clears a bit when a record changes */
static void hold_clear(uint32_t zid) {
  rc_lock();
  bits_clear(&RC.sec_hold, zid);
  rc_unlock();
}
/* ... and a zone that changed is read whatever became of the version before */
static void hold_clear_changed(uint32_t zid) {
  rc_lock();
  bits_clear(&RC.sec_hold, zid);
  bits_clear(&RC.wr_hold, zid);
  rc_unlock();
}
/* an entry of the loader could not be recorded, as the disk has no room for a record either: the loader is told, and sends it again (BATCH_RESULT tag 7) */
static _Atomic bool g_rec_noroom;
static void rec_noroom_note(int r) {
  if (r == -ENOSPC || r == -EDQUOT) atomic_store_explicit(&g_rec_noroom, true, memory_order_release);
}
bool db_recon_noroom_take(void) { return atomic_exchange_explicit(&g_rec_noroom, false, memory_order_acq_rel); }
static void rec_fail_mark(uint32_t zid, bool on) {
  if (zid == STORE_NONE) return;
  rc_lock();
  if (on) (void)bits_set(&RC.rec_fail, zid);
  else bits_clear(&RC.rec_fail, zid);
  rc_unlock();
}
static void ref_read_note(uint32_t zid) {
  rc_lock();
  (void)bits_set(&RC.ref_read, zid);
  rc_unlock();
}
static void np_clear(uint32_t zid) {
  rc_lock();
  bits_clear(&RC.np_done, zid);
  bits_clear(&RC.np_have, zid);
  rc_unlock();
}

/* sig_held: the records that an entry with KDB_EF_HOLD held for the signer since the loader connected (the reconcile thread, under RC.mu).  The scan of the wanted bodies passes them.  A record
 * with STORE_F_SIGNER_HELD whose bit is not set was held for a loader before this one (the loader or the server was started again): it keeps its version while the carry is on (0.7, the first
 * batch of the new loader says which zones still wait: sig_held_now()), and after it the scan asks for its body, so the version is read as it is.  (Out of memory for a bit: the zone is read as
 * it is.) */
static void sig_held_mark(uint32_t zid) {
  rc_lock();
  (void)bits_set(&RC.sig_held, zid);
  rc_unlock();
}
void db_recon_held_reset(void) {
  rc_lock();
  bits_free(&RC.sig_held);
  RC.carry = false;
  rc_unlock();
}

void db_recon_held_carry(void) {
  rc_lock();
  bits_free(&RC.sig_held);
  RC.carry = true;
  RC.carry_n = 0;
  rc_unlock();
}

size_t db_recon_held_carry_end(void) {
  rc_lock();
  const size_t n = RC.carry ? RC.carry_n : 0;
  RC.carry = false;
  rc_unlock();
  return n;
}

/* is the record held for the signer now: by this loader (sig_held), or, until its first batch has said which zones wait, by the one before (the carry) */
static bool sig_held_now(uint32_t zid) {
  rc_lock();
  const bool b = RC.carry || bits_get(&RC.sig_held, zid);
  rc_unlock();
  return b;
}

/* a record held before this loader connected that it has not held again yet, while the carry is on */
static bool sig_carried(uint32_t zid) {
  rc_lock();
  const bool b = RC.carry && !bits_get(&RC.sig_held, zid);
  rc_unlock();
  return b;
}

/* a hold of this loader on a record that was held before it connected (the carry is on and the record's bit is not set yet): the hold is carried over the start */
static void sig_carry_note(uint32_t zid) {
  rc_lock();
  const bool c = RC.carry && !bits_get(&RC.sig_held, zid);
  if (c) RC.carry_n++;
  rc_unlock();
  if (c) atomic_fetch_add_explicit(&g_sig_carried, 1, memory_order_relaxed);
}

/* The reconcile thread applies the entries of a pass (db_recon_entry_n()) while the ingest thread applies the answers of the lookups (db_recon_lookup()): an entry of the pass was read by the loader some time before it
 * is applied, an answer is read by the loader when it is asked for, so an answer that was applied during the pass is the newer.  The records the answers made are marked (RC.lk); the entry of the pass leaves such a record as it is,
 * and the sweep does not take it for unlisted (the zone exists in the database: the loader found it). */
static _Thread_local bool t_pass_apply;
static bool lk_has(uint32_t zid) {
  if (zid == STORE_NONE || !atomic_load_explicit(&RC.lk_any, memory_order_acquire)) return false;
  rc_lock();
  const bool b = bits_get(&RC.lk, zid);
  rc_unlock();
  return b;
}
/* the sweep: did the pass list the record, or did a lookup's answer make it.  It runs for every zone of the view under store_read_lock() (10^9
 * at the largest), so it takes RC.mu only where another thread writes: RC.seen is the reconcile thread's alone (db_recon_begin() / _entry_n() /
 * _end() / _abort() write it, under RC.mu, and nothing else reads it), and the sweep runs on that thread, so it reads its own bits without the
 * lock; RC.lk is written by the ingest thread (lk_mark()), so lk_has() looks at it under RC.mu, and only when lk_any says a lookup marked one. */
static bool rc_listed(uint32_t zid) { return bits_get(&RC.seen, zid) || lk_has(zid); }
static void lk_mark(const char *view, uint32_t zid) {
  rc_lock();
  if (RC.active && zid != STORE_NONE && strcmp(view, RC.view) == 0 && bits_set(&RC.lk, zid)) atomic_store_explicit(&RC.lk_any, true, memory_order_release);
  rc_unlock();
}

/* signer-wait: is a signed version here to keep serving while the held one waits for the signer?  The image of the record (it is attached again whenever the zone leaves memory, so nothing is pinned
 * for it: a small server's memory-limit is not filled with the zones that wait), or else the version of the zone in memory, which is then held there (*mem, dbreg_signer_hold()).  Without either the
 * held version is read as it is (recon_decide_locked()). */
static bool recon_hold_keeps(const char *view, const char *dname, const store_zone_t *rs, bool *mem) {
  *mem = false;
  if (rs->flags & STORE_F_NONSTORE) return false;           /* (a secondary answers, not the image) */
  if (rs->state == STORE_STATE_STORED) return true;
  *mem = dbreg_signer_hold(view, dname, true);
  return *mem;
}

bool db_store_fetch_forced_take(const char *view, const char *zone) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone) return false;
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!store_name(zone, name, sizeof(name), &nlen)) return false;
  bool forced = false;
  rec_lock();
  const int vid = view_ensure(st, view);
  uint32_t zid = STORE_NONE;
  if (vid >= 0) {
    store_read_lock();
    zid = store_find(st, (uint16_t)vid, name, nlen);
    store_read_unlock();
  }
  if (zid != STORE_NONE) {
    rc_lock();
    forced = bits_get(&RC.force_fetch, zid);
    if (forced) bits_clear(&RC.force_fetch, zid);
    rc_unlock();
  }
  rec_unlock();
  return forced;
}

static void force_fetch_clear(uint32_t zid) {
  if (zid == STORE_NONE) return;
  rc_lock();
  bits_clear(&RC.force_fetch, zid);
  rc_unlock();
}

bool db_store_fetch_hold(const char *view, const char *zone, const db_stamp_t *expect) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone || !expect) return false;
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!store_name(zone, name, sizeof(name), &nlen)) return false;
  bool held = false;
  rec_lock();
  const int vid = view_ensure(st, view);
  store_zone_t rs;
  uint32_t zid = STORE_NONE;
  bool have = false;
  if (vid >= 0) {
    store_read_lock();
    zid = store_find(st, (uint16_t)vid, name, nlen);
    have = zid != STORE_NONE && store_zone_get(st, zid, &rs) == 0;
    store_read_unlock();
  }
  if (have && !(rs.flags & STORE_F_NONSTORE) && rs.stamp_gen == expect->gen && rs.stamp_time == expect->time) {
    char dname[DBS_NAME_MAX + 1];
    snprintf(dname, sizeof(dname), "%s.", name);
    bool mem = false;
    if (rs.flags & STORE_F_KIND_CHG) {
      held = rs.state == STORE_STATE_STORED;                 /* (asked for as a secondary, and it is a primary again: the entry that says so says what is held) */
    } else if (recon_hold_keeps(view, dname, &rs, &mem)) {
      const bool was = (rs.flags & STORE_F_SIGNER_HELD) != 0;
      if (store_set_stamp(st, zid, rs.stamp_gen, rs.stamp_time, STORE_F_SIGNER_HELD, STORE_F_STALE | STORE_F_REJECTED_NEW) == 0) {
        sig_held_mark(zid);
        if (!was) {
          atomic_fetch_add_explicit(&g_sig_held_n, 1, memory_order_relaxed);
          if (rs.state != STORE_STATE_STORED) atomic_fetch_add_explicit(&g_sig_held_mem, 1, memory_order_relaxed);
        }
        held = true;
      } else if (mem && !was) {
        (void)dbreg_signer_hold(view, dname, false);
      }
    }
  }
  rec_unlock();
  return held;
}

/* the secondary's copy of the zone `name` (no trailing dot), XFR_COPY_* */
static int db_copy_state_of(const char *view, const char *name) {
  char dn[DBS_NAME_MAX + 1];
  snprintf(dn, sizeof(dn), "%s.", name);
  return xfr_store_db_copy_state(view, dn);
}

static int recon_decide_locked(store_t *st, const char *view, const db_recon_entry_t *e, rc_look_t *lk, uint32_t *zid_out) {
  const char *name = lk->name;
  const size_t nlen = lk->nlen;
  const int vid = lk->vid;
  uint32_t zs = lk->zs;
  const uint32_t zn = lk->zn;
  const store_zone_t rs = lk->rs;
  bool has_s = lk->has_s;
  const bool np = e->kind != KDB_ZK_PRIMARY;
  bool renamed = false;
  if (zs != STORE_NONE && zs != zn) {                       /* the domain has another name now: the old name goes (its element too), the zone is made under the new one */
    if (has_s) {
      char old[STORE_NAME_MAX + 2];
      snprintf(old, sizeof(old), "%s.", rs.name);
      /* review DB L-3 (as D-2 in un_sweep()): a delete that fails keeps the old record; the entry fails here (ren_delete()).  The result was discarded, and only
       * the store_set_known() below failing on the old record's source id (-EEXIST) kept the pass from going on as if it had been renamed */
      if (!ren_delete(view, old, e->source_id)) {
        if (zid_out) *zid_out = zs;                         /* (the record is still there: a pass counts it as listed, it is not for the sweep) */
        return DBR_ERROR;
      }
    } else {
      int dr = store_delete(st, zs);
      if (dr == 0) force_fetch_clear(zs);
      if (dr < 0 && dr != -ENOENT) {
        if (zid_out) *zid_out = zs;                         /* (the record is still there: a pass counts it as listed, it is not for the sweep) */
        return DBR_ERROR;
      }
    }
    renamed = true;
    zs = STORE_NONE;
    has_s = false;
  }
  store_meta_t m;
  recon_meta(&m, e, vid);
  uint32_t zid = STORE_NONE;
  int res = DBR_SAME;
  int r = 0;
  char dname[DBS_NAME_MAX + 1];                             /* signer-wait: the name as the registry has it (with the trailing dot) */
  dname[0] = '\0';
  if (e->hold || (has_s && (rs.flags & STORE_F_SIGNER_HELD))) snprintf(dname, sizeof(dname), "%s.", name);
  const bool was_unsigned = has_s && (rs.flags & STORE_F_SIGNER_UNSIGNED) != 0;
  bool mark_unsigned = false, mem = false;
  if (!has_s) {                                             /* a zone that is new, or whose name another domain held: a record without an image */
    r = store_set_known(st, (uint16_t)vid, name, nlen, &m, &zid);
    res = renamed ? DBR_RENAMED : DBR_NEW;
    if (r == 0) dmax_raise(vid, store_name_labels(name, nlen));
    mark_unsigned = r == 0 && e->hold && !np;               /* (recon_meta() marked the record: a held version with nothing signed here) */
  } else {
    zid = rs.zid;
    const bool known = rs.state == STORE_STATE_KNOWN, stale = (rs.flags & STORE_F_STALE) != 0, rej = (rs.flags & STORE_F_REJECTED_NEW) != 0;
    const bool hidden = (rs.flags & STORE_F_NONSTORE) != 0, stored = rs.state == STORE_STATE_STORED;
    const bool back = !np && !hidden && (rs.flags & STORE_F_KIND_CHG);      /* a primary that was to become a secondary, and is not any more: nothing was done yet, it is the primary it was, with another version */
    const bool kind_eq = rec_np(rs.flags) == np || back;
    const uint16_t kclr = back ? STORE_F_KIND_CHG : 0;
    bool listed;
    const bool other = src_entry(vid, zid, &listed, false) != 0 && !listed;      /* (db_recon_sources_refresh(): the record may be another database's) */
    const bool stamp_eq = !other && !back && e->stamped && rs.stamp_gen == e->gen && rs.stamp_time == e->time;
    /* the version of the record: the same stamp, or for an entry without one (a plain pass: no karidns_zone_state, or no change log) the serial of an image the record has */
    const bool same = e->stamped ? stamp_eq : (!other && !back && e->has_serial && rs.state == STORE_STATE_STORED && rs.serial == e->serial);
    const bool held = (rs.flags & STORE_F_SIGNER_HELD) != 0;
    /* 0.8: a zone's generation only goes up in one database.  One that does not (or another time with the same one, or none at all) is of a database that was exchanged or set back, and the generation of
     * the image says nothing about its versions any more (STORE_F_IMG_OTHER, db_store_served()).  An exchanged database whose generation is above the record's needs no mark: every version it will be asked about
     * is above the image's as well */
    const uint16_t fo = stored && !stamp_eq && (!e->stamped || e->gen <= rs.stamp_gen) ? STORE_F_IMG_OTHER : 0;
    if (t_pass_apply && lk_has(zid)) {                      /* the record is what a lookup's answer made during this pass: newer than this entry's page, which stays unapplied */
      res = DBR_SAME;
    } else if (e->kind == KDB_ZK_SECONDARY && stored && !hidden) {
      /* a stored primary became a secondary: the record stays the primary's, with its image, and the zone goes on answering from it (in memory or not) until its settings are here and the secondary has a
       * copy of the data (db_store_handover_open(), db_store_handover_done()).  Only the new stamp and the change are recorded, STALE: the settings are asked for as the body of a changed primary is.  An entry that
       * says the same again finds it asked for, or refused.  (A catalog consumer has no use for the data: below.) */
      const bool asked = kind_eq && !e->force && !other && (e->stamped ? stamp_eq : !rej && rs.stamp_gen == 0 && rs.stamp_time == 0);
      if (asked) {
        res = rej ? DBR_KEPT : DBR_PENDING;
      } else {
        r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, STORE_F_STALE | STORE_F_KIND_CHG | fo, STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | STORE_F_SIGNER_UNSIGNED);
        res = DBR_CHANGED;
        if (held && r == 0) (void)dbreg_signer_hold(view, dname, false);      /* (the signer has no part in a secondary) */
      }
    } else if (!kind_eq && e->kind == KDB_ZK_SECONDARY && stored) {
      /* ... was to become a primary again, and is a secondary still */
      r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, fo, STORE_F_KIND_CHG | STORE_F_STALE | STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | STORE_F_SIGNER_UNSIGNED);
      res = DBR_CHANGED;
    } else if (!kind_eq && !np && stored && db_copy_state_of(view, name) != XFR_COPY_TRANSFER) {
      /* ... is a primary again before the copy of the secondary was stored (db_store_handover_open()): the secondary goes on answering, and the record keeps the data the zone had, which is what a restart without a
       * copy answers with, until the body of the new version is here.  (Once a transfer was stored that data is the older one: below, or the write of that copy takes it away, db_store_handover_done().) */
      r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, STORE_F_KIND_CHG | STORE_F_STALE | fo | (e->hold ? STORE_F_SIGNER_UNSIGNED : 0),
                          STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | (e->hold ? 0 : STORE_F_SIGNER_UNSIGNED));
      res = DBR_CHANGED;
      mark_unsigned = r == 0 && e->hold && !was_unsigned;
    } else if (!kind_eq || (stored && e->kind == KDB_ZK_CATALOG)) {      /* a primary became a secondary or the other way: the zone is made again (its image is not the new kind's; a consumer keeps none) */
      r = store_set_known(st, (uint16_t)vid, name, nlen, &m, &zid);
      res = DBR_CHANGED;
      mark_unsigned = r == 0 && e->hold && !np && !was_unsigned;
      if (held) (void)dbreg_signer_hold(view, dname, false);      /* (the record is made again: nothing is held) */
    } else if (np) {                                        /* a secondary or catalog zone: the record is only the memory of it */
      if (!e->force && stamp_eq) {
        res = rej || db_recon_held(zid) ? DBR_KEPT : DBR_SAME;      /* (held: settings that the Backend refused leave no mark in the record) */
      } else {
        r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, 0, STORE_F_REJECTED_NEW);
        res = DBR_CHANGED;
      }
    } else if (held && !e->hold && !e->force && sig_carried(zid) && recon_hold_keeps(view, dname, &rs, &mem)) {
      /* 0.7 signer-wait (d): held before this loader connected (or before the server started again), and its first batch has not said yet whether the zone still waits: an entry without the flag
       * (a manifest pass, the drain of a start) does not let go of it.  Its stamp is recorded, the body is not asked for; the batch's entry with KDB_EF_HOLD confirms the hold, the end of the
       * batch lets go of it otherwise (db_recon_held_carry_end(): the scan then asks for the body, which is read as it is). */
      if (!stamp_eq) r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, STORE_F_SIGNER_HELD | fo, STORE_F_STALE | STORE_F_REJECTED_NEW);
      res = DBR_HELD;
    } else if (e->hold && !e->force && !(same && !held) && recon_hold_keeps(view, dname, &rs, &mem)) {
      /* signer-wait (KDB_EF_HOLD): a signed version keeps serving, the image or the version in memory (whatever the record says: a KNOWN record whose image the scrub, the cleaner or a degraded
       * store took while the zone is in memory, a STALE record whose newer body is not here yet, a refused version).  Another version is recorded (its stamp, STORE_F_SIGNER_HELD; the stale or refused
       * mark is for a stamp the record no longer has) but not asked for, and the version in memory is held there (dbreg_signer_hold(): not taken out, and the scan and a fetch do not replace it): the
       * loader sends the zone again without the flag when the signer has signed it (a reload) or the zone is no longer the signer's, and a loader that connects again keeps the holds until its
       * first batch has said which zones still wait (0.7, db_recon_held_carry(): the database's signer state decides, the others are read as they are).  The same version as the record's (not
       * held) is nothing to wait for: the branches below.  A held record that the hold names again is not written: the same stamp, or an entry without one (a source without a change log
       * lists every zone at every change, and its pass names the waiting zones each time: a stamp of 0 was written, and a journal record made and the counters moved, at every pass). */
      const bool again = held && (stamp_eq || !e->stamped);
      if (!again) r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, STORE_F_SIGNER_HELD | fo, STORE_F_STALE | STORE_F_REJECTED_NEW | kclr);
      res = DBR_HELD;
      if (r == 0) {
        if (held) sig_carry_note(zid);                     /* (a hold of before the start that this loader says again) */
        sig_held_mark(zid);
        if (!again) {
          atomic_fetch_add_explicit(&g_sig_held_n, 1, memory_order_relaxed);
          if (rs.state != STORE_STATE_STORED) atomic_fetch_add_explicit(&g_sig_held_mem, 1, memory_order_relaxed);
        }
      } else if (mem && !held) {
        (void)dbreg_signer_hold(view, dname, false);    /* (the record is as it was: nothing is held) */
      }
    } else if (!e->force && e->stamped && stamp_eq && !held) {
      res = rej ? DBR_KEPT : (known || stale) ? DBR_PENDING : DBR_SAME;
    } else if (!e->force && !e->stamped && same && !held) {
      res = rej ? DBR_KEPT : stale ? DBR_PENDING : DBR_SAME;
    } else if (!e->force && !back && !e->stamped && !e->has_serial && (known || stale) && !rej && !held) {          /* (a zone without a version stamp is always asked for: it already is; a held
                                                                                                         * one that an entry without the flag releases is the branch below, which lets the hold go) */
      res = DBR_PENDING;
      mark_unsigned = e->hold && !was_unsigned && store_set_flags(st, zid, STORE_F_SIGNER_UNSIGNED, 0) == 0;      /* (held, and nothing signed to keep: see below) */
    } else {
      /* another version: the stamp is recorded, the body is asked for; the image (if any) keeps serving until then (a held version too: the loader released it, and the version in memory is let go).
       * A held version comes here when nothing signed is here to keep (no image, nothing in memory): it is read as it is and marked (STORE_F_SIGNER_UNSIGNED, said once: availability first); a
       * version that is not held (the signer's, or no signer's) clears the mark. */
      r = store_set_stamp(st, zid, m.stamp_gen, m.stamp_time, (known ? 0 : STORE_F_STALE) | fo | (e->hold ? STORE_F_SIGNER_UNSIGNED : 0),
                          STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | kclr | (e->hold ? 0 : STORE_F_SIGNER_UNSIGNED));
      res = DBR_CHANGED;
      if (held) (void)dbreg_signer_hold(view, dname, false);
      mark_unsigned = e->hold && !was_unsigned && r == 0;
    }
  }
  if (mark_unsigned) sig_unsigned_note(view, dname);
  if (r < 0) {
    note_error(ERRC_RECORD, "the record of zone", e->name, r);
    rec_noroom_note(r);
    if (zid_out && zid != STORE_NONE) *zid_out = zid;       /* (a record that exists but could not be changed was listed by the database: the pass must not sweep it) */
    rec_fail_mark(zid, true);
    return DBR_ERROR;
  }
  rec_fail_mark(zid, false);
  (void)src_entry(vid, zid, NULL, true);
  if (res == DBR_NEW || res == DBR_CHANGED || res == DBR_RENAMED) hold_clear_changed(zid);      /* (after the write: the scan reads the record before the bit) */
  if (np && (res == DBR_NEW || res == DBR_CHANGED || res == DBR_RENAMED)) np_clear(zid);
  if (!np && zid != STORE_NONE && (res == DBR_NEW || res == DBR_CHANGED || res == DBR_RENAMED || res == DBR_PENDING)) {      /* (a body is asked for: a forced one is read as it is) */
    rc_lock();
    if (e->force || (t_pass_apply && RC.active && RC.force)) (void)bits_set(&RC.force_fetch, zid);
    else if (res == DBR_NEW) bits_clear(&RC.force_fetch, zid);
    rc_unlock();
  }
  if (zid_out) *zid_out = zid;
  return res;
}

static int recon_apply_locked(const char *view, const db_recon_entry_t *e, uint32_t *zid_out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  rc_look_t lk;
  int vid = -1;
  int r = recon_look_locked(st, view, &vid, e, zid_out, &lk);
  return r != RC_CONT ? r : recon_decide_locked(st, view, e, &lk, zid_out);
}

int db_recon_apply(const char *view, const db_recon_entry_t *e, uint32_t *zid_out) {
  rec_lock();
  int r = recon_apply_locked(view, e, zid_out);
  rec_unlock();
  return r;
}

/* ---- 0.7 M2: a group of entries, one journal record (store_set_known_n()) ----
 *
 * The entries that make a record that is NEW (no record of the name, none of the source id: the whole first fill) are kept, in the order they come, and written as one group by
 * store_set_known_n().  Every other entry (a record exists: the stamp is compared, a rename, a name taken over) first writes the group and then goes the way of db_recon_apply(), so the order
 * of the effects is the order of the entries and an entry decides from the records its predecessors left.  An entry that has the name or the source id of one waiting in the group writes the group
 * before it looks (its look would not see the record that waits).  The result of an entry that waits is known when the group is written. */
#define RG_MAX STORE_GROUP_MAX                  /* (one call of store_set_known_n(): one hold of the writer mutex) */
typedef struct {
  unsigned n;
  store_known_t in[RG_MAX];
  store_meta_t meta[RG_MAX];
  char name[RG_MAX][DBS_NAME_MAX];
  size_t at[RG_MAX];             /* the index of the entry in the call */
  uint64_t nh[RG_MAX];           /* a hash of the name (names that differ only in case are one name) */
  int64_t src[RG_MAX];
  bool force[RG_MAX];
  int vid;
} rc_group_t;

static uint64_t rg_hash(const char *s) {
  uint64_t h = 1469598103934665603ull;
  for (; *s; s++) h = (h ^ (uint64_t)(unsigned char)(*s >= 'A' && *s <= 'Z' ? *s + 32 : *s)) * 1099511628211ull;
  return h;
}

static void rg_flush(store_t *st, const char *view, rc_group_t *g, int *res, uint32_t *zid) {
  if (g->n == 0) return;
  int sr[RG_MAX];
  uint32_t sz[RG_MAX];
  if (store_set_known_n(st, (uint16_t)g->vid, g->in, g->n, sr, sz) < 0) {
    for (unsigned i = 0; i < g->n; i++) sr[i] = -EINVAL, sz[i] = STORE_NONE;
  }
  for (unsigned i = 0; i < g->n; i++) {
    const size_t k = g->at[i];
    if (sr[i] < 0) {
      note_error(ERRC_RECORD, "the record of zone", g->name[i], sr[i]);
      rec_noroom_note(sr[i]);
      res[k] = DBR_ERROR;                                   /* (zid[k] stays STORE_NONE: a record that was new and was not made) */
      continue;
    }
    rec_fail_mark(sz[i], false);
    (void)src_entry(g->vid, sz[i], NULL, true);
    dmax_raise(g->vid, store_name_labels(g->name[i], g->in[i].len));
    hold_clear_changed(sz[i]);
    if (g->meta[i].flags & STORE_F_NONSTORE) np_clear(sz[i]);
    else if (sz[i] != STORE_NONE) {
      rc_lock();
      if (g->force[i] || (t_pass_apply && RC.active && RC.force)) (void)bits_set(&RC.force_fetch, sz[i]);
      else bits_clear(&RC.force_fetch, sz[i]);
      rc_unlock();
    }
    if (g->meta[i].flags & STORE_F_SIGNER_UNSIGNED) {           /* (a new zone of the signer: read as it is, recon_meta()) */
      char dn[DBS_NAME_MAX + 1];
      snprintf(dn, sizeof(dn), "%s.", g->name[i]);
      sig_unsigned_note(view, dn);
    }
    res[k] = DBR_NEW;
    zid[k] = sz[i];
  }
  g->n = 0;
}

static void rg_add(rc_group_t *g, const rc_look_t *lk, const db_recon_entry_t *e, size_t at) {
  const unsigned i = g->n++;
  memcpy(g->name[i], lk->name, lk->nlen + 1);
  recon_meta(&g->meta[i], e, lk->vid);
  g->in[i].name = g->name[i];
  g->in[i].len = lk->nlen;
  g->in[i].meta = &g->meta[i];
  g->at[i] = at;
  g->nh[i] = rg_hash(e->name);
  g->src[i] = e->source_id;
  g->force[i] = e->force;
  g->vid = lk->vid;
}

static bool rg_clash(const rc_group_t *g, const db_recon_entry_t *e) {
  const uint64_t h = rg_hash(e->name);
  for (unsigned i = 0; i < g->n; i++)
    if (g->nh[i] == h || (e->source_id != 0 && g->src[i] == e->source_id)) return true;
  return false;
}

void db_recon_apply_n(const char *view, const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid) {
  rc_group_t *g = malloc(sizeof(*g));                       /* (some 30 KB: not on the stack of every caller) */
  int vid = -1;
  size_t done = 0;
  while (done < n) {
    const size_t end = n - done > RG_MAX ? done + RG_MAX : n;
    rec_lock();                                             /* one hold of the mutex for a group: a thread that waits for it (the commit of a body, a lookup's answer) is not kept for a whole page */
    store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
    if (g) g->n = 0;
    for (size_t i = done; i < end; i++) {
      res[i] = DBR_ERROR;
      zid[i] = STORE_NONE;
      if (!g || !st) {                                      /* no memory for the group: one entry at a time, as before */
        res[i] = recon_apply_locked(view, &e[i], &zid[i]);
        continue;
      }
      if (e[i].name && g->n && rg_clash(g, &e[i])) rg_flush(st, view, g, res, zid);
      rc_look_t lk;
      int r = recon_look_locked(st, view, &vid, &e[i], &zid[i], &lk);
      if (r != RC_CONT) {
        res[i] = r;
        continue;
      }
      if (lk.zs == STORE_NONE && lk.zn == STORE_NONE) {     /* a new record: it waits for the group */
        rg_add(g, &lk, &e[i], i);
        continue;
      }
      rg_flush(st, view, g, res, zid);
      res[i] = recon_decide_locked(st, view, &e[i], &lk, &zid[i]);
    }
    if (g && st) rg_flush(st, view, g, res, zid);
    rec_unlock();
    done = end;
    if (done < n && atomic_load_explicit(&g_rec_waiters, memory_order_relaxed) != 0) {
      struct timespec ts = { 0, 50000 };                    /* somebody waits for the mutex (the ingest thread: the answer of a lookup, the commit of a body): the mutex is not fair, so give it the turn */
      nanosleep(&ts, NULL);
    }
  }
  free(g);
}

static void rc_count(int res, bool in_pass) {
  rc_lock();
  if (in_pass) RC.s.entries++;
  switch (res) {
  case DBR_NEW: if (in_pass) RC.s.created++; break;
  case DBR_CHANGED: if (in_pass) RC.s.changed++; break;
  case DBR_RENAMED: if (in_pass) RC.s.renamed++; break;
  case DBR_PENDING: if (in_pass) RC.s.pending++; break;
  case DBR_KEPT: if (in_pass) RC.s.kept++; break;
  case DBR_SAME: if (in_pass) RC.s.same++; break;
  default: break;
  }
  if (res == DBR_NEW || res == DBR_CHANGED || res == DBR_RENAMED) RC.s.wanted++;
  if (!in_pass && res >= 0) RC.s.change_upserts++;
  rc_unlock();
}

static void rc_count_n(const int *res, size_t n, bool in_pass) {
  uint64_t cr = 0, ch = 0, rn = 0, pe = 0, kp = 0, sm = 0, up = 0;
  for (size_t i = 0; i < n; i++) {
    switch (res[i]) {
    case DBR_NEW: cr++; break;
    case DBR_CHANGED: ch++; break;
    case DBR_RENAMED: rn++; break;
    case DBR_PENDING: pe++; break;
    case DBR_KEPT: kp++; break;
    case DBR_SAME: sm++; break;
    default: break;
    }
    if (res[i] >= 0) up++;
  }
  rc_lock();
  if (in_pass) {
    RC.s.entries += n;
    RC.s.created += cr;
    RC.s.changed += ch;
    RC.s.renamed += rn;
    RC.s.pending += pe;
    RC.s.kept += kp;
    RC.s.same += sm;
  } else {
    RC.s.change_upserts += up;
  }
  RC.s.wanted += cr + ch + rn;
  rc_unlock();
}

int db_recon_change(const char *view, const db_recon_entry_t *e, uint32_t *zid) {
  int r = db_recon_apply(view, e, zid);
  rc_count(r, false);
  return r;
}

/* the answer of a lookup (the ingest thread): as a CHANGES upsert, and the record is marked for the pass that may be going on (see lk_mark()); the mark is made under the mutex of the writers, so the sweep, which
 * deletes under it, sees the record or the mark */
int db_recon_lookup(const char *view, const db_recon_entry_t *e, uint32_t *zid) {
  uint32_t z = STORE_NONE;
  rec_lock();
  int r = recon_apply_locked(view, e, &z);
  if (r >= 0) lk_mark(view, z);
  rec_unlock();
  rc_count(r, false);
  if (zid) *zid = z;
  return r;
}

void db_recon_change_n(const char *view, const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid) {
  db_recon_apply_n(view, e, n, res, zid);
  rc_count_n(res, n, false);
}

bool db_recon_begin(const char *view, uint64_t estimate, bool force, char *why, size_t whylen) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) {
    snprintf(why, whylen, "there is no zone store");
    return false;
  }
  int vid = view_ensure(st, view);
  if (vid < 0) {
    snprintf(why, whylen, "the zone store has no room for the view (%s)", strerror(-vid));
    return false;
  }
  {
    char pv[STORE_VIEW_NAME_MAX + 1];
    rc_lock();
    const bool was = RC.active;
    snprintf(pv, sizeof(pv), "%s", RC.view);
    rc_unlock();
    if (was) syslog(LOG_WARNING, "[Store] the pass of view '%s' did not end; it is dropped", pv);
  }
  store_stats_t *ss = malloc(sizeof(*ss));
  uint64_t have = 0;
  if (ss) {
    store_read_lock();
    store_stats(st, ss);
    store_read_unlock();
    have = ss->zt_records;
    free(ss);
  }
  /* (a first fill: the tables and the indexes are made big enough in one step, so that a 10M-zone fill does not grow them (and does not hold the writer mutex for the pass of a growth: round 9);
   * the estimate is the loader's claim, and a hostile loader must not make the Backend reserve gigabytes for a handful of zones.  So it is bounded by what the store can hold (the address
   * space of zt / zc: 1 << 25 records) and by what memory-limit can give the two indexes: 8 bytes a slot, 8/3 slots a zone, in ix and in sx = 43 bytes a zone, a quarter of memory-limit
   * at the most (10M zones: 430 MB, 11 percent of 3840M).  Beyond that the tables grow by themselves, with the pass waiting for the build, store_index_wait()) */
  const uint64_t lim = dbreg_cache_limit();
  store_set_mem_limit(st, lim);                             /* (0.7: the index delta of the pass sizes itself from memory-limit: in force before its first insert) */
  uint64_t cap = (1ull << 25) - 1;
  if (lim && lim / 4 / 43 < cap) cap = lim / 4 / 43;
  const uint64_t want = estimate < cap ? estimate : cap;
  /* (0.7, the unlogged bulk fill: the first fill of a store that holds no zone record in any view keeps no journal (store_bulk_begin(), "THE BULK FILL" in dns_store.c); it begins before the
   * reserve, so that the checkpoint that makes it durable does not write the reserved index.  A fill that goes on (a pass that failed or was cut off, a restart in the middle of it) stays one) */
  /* A configuration whose secondaries keep their copies in this store does not begin one: a transfer stored during the fill would be acknowledged and not durable (dns_xfr_store.c ends a fill
   * before it writes, as a guard).  The phase is set under the store's writer mutex, which store_bulk_end() takes too: a fill that the ticker ended meanwhile is seen by store_bulk() after it */
  atomic_store_explicit(&G.bulk_early_ms, 0, memory_order_relaxed);      /* (a pass began: a fill begun at the start is this pass's fill now, bulk_end_check() ends it as any) */
  bool unlogged = store_bulk(st) != 0;
  if (!unlogged && want > have && have == 0) {
    if (atomic_load_explicit(&G.nondb_writers, memory_order_relaxed)) syslog(LOG_INFO, "[Store] view '%s': the first fill keeps its journal: secondary zones of the configuration keep their copies in the store", view);
    else if (store_bulk_begin(st) == 0) {
      unlogged = true;
      atomic_store_explicit(&G.bulk_seen_ended, 0, memory_order_relaxed);
      atomic_store_explicit(&G.bulk_seen_pend, 0, memory_order_relaxed);
    }
  }
  if (unlogged) {
    store_bulk_phase(st, STORE_BULK_PASS);
    unlogged = store_bulk(st) != 0;
  }
  const bool bulk = want > have && store_reserve(st, want) == 0;
  if (unlogged && want > have && have == 0 && !bulk) {      /* (no reserve: the fill is not a bulk fill, as before) */
    (void)store_bulk_end(st, 0);
    unlogged = false;
  }
  /* (a bulk fill of a store that is not empty: the checkpoints of the pass write the whole reserved index, so the journal may grow to a larger size before one is forced (round 12).  Ended by
   * db_recon_end() and db_recon_abort(); a pass that this one drops (above) is ended here: the flag is set or cleared by what this pass needs.  An unlogged fill has no journal to raise) */
  store_journal_boost(st, bulk && !unlogged);
  un_mark(view);
  rc_lock();
  bits_free(&RC.seen);
  bits_free(&RC.lk);
  atomic_store_explicit(&RC.lk_any, false, memory_order_relaxed);
  RC.active = true;
  RC.force = force;
  RC.failed = false;
  RC.vid = vid;
  snprintf(RC.view, sizeof(RC.view), "%s", view);
  RC.t0_ns = dns_mono_ns();
  struct timespec rt;
  clock_gettime(CLOCK_REALTIME, &rt);
  db_recon_status_t *s = &RC.s;
  s->started_unix = (uint64_t)rt.tv_sec;
  s->duration_ms = 0;
  s->estimate = estimate;
  s->entries = s->created = s->same = s->changed = s->renamed = s->pending = s->kept = s->skipped = 0;
  s->swept = s->unlisted = s->total = 0;
  s->passes++;
  snprintf(s->view, sizeof(s->view), "%s", view);
  (void)bits_grow(&RC.seen, (uint32_t)(have + want + 4096));
  rc_unlock();
  return true;
}

void (*_Atomic db_recon_test_entry_hook)(void);

/* The entries of one page of a pass (0.7 M2): one group commit (db_recon_apply_n()), the counters under one hold of RC.mu.
 * A zone the database lists is seen, whatever became of its record: one that could not be recorded (a full disk, an I/O error) and one whose bit could not be set (no memory) must not be swept as
 * unlisted at the end of the pass.  Either failure also ends the pass without a sweep and without a cursor (db_recon_end()): the next pass has to make it good. */
static bool rc_active(void) {
  rc_lock();
  const bool a = RC.active;
  rc_unlock();
  return a;
}

void db_recon_entry_n(const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid) {
  char view[STORE_VIEW_NAME_MAX + 1];
  rc_lock();
  const bool active = RC.active;
  snprintf(view, sizeof(view), "%s", RC.view);               /* (the apply below takes the store's locks and the registry's: not under RC.mu, lock order at the top of the file) */
  rc_unlock();
  if (!active) {
    for (size_t i = 0; i < n; i++) res[i] = DBR_ERROR, zid[i] = STORE_NONE;
    return;
  }
  void (*hook)(void) = atomic_load_explicit(&db_recon_test_entry_hook, memory_order_relaxed);
  if (hook)
    for (size_t i = 0; i < n; i++) hook();                           /* (tests: an entry of a pass that takes time) */
  t_pass_apply = true;
  db_recon_apply_n(view, e, n, res, zid);
  t_pass_apply = false;
  rc_lock();
  for (size_t i = 0; i < n; i++) {
    bool seen_ok = bits_set(&RC.seen, zid[i]);
    if (atomic_load_explicit(&db_store_test_bits_fail, memory_order_relaxed) > 0 && atomic_fetch_sub_explicit(&db_store_test_bits_fail, 1, memory_order_relaxed) == 1) seen_ok = false;      /* (tests: the bit of the n-th entry of a pass could not be set: no memory) */
    if (!seen_ok || res[i] == DBR_ERROR) RC.failed = true;
  }
  rc_unlock();
  rc_count_n(res, n, true);
}

int db_recon_entry(const db_recon_entry_t *e, uint32_t *zid_out) {
  if (!rc_active()) return DBR_ERROR;
  int r;
  uint32_t zid = STORE_NONE;
  db_recon_entry_n(e, 1, &r, &zid);
  if (zid_out) *zid_out = zid;
  return r;
}

void db_recon_abort(void) {
  rc_lock();
  const bool was = RC.active;
  if (was) {
    syslog(LOG_WARNING, "[Store] the pass of view '%s' was cut off (the loader's stream ended); nothing is swept, the next pass starts again", RC.view);
    RC.active = false;
    bits_free(&RC.seen);
    bits_free(&RC.lk);
    atomic_store_explicit(&RC.lk_any, false, memory_order_relaxed);
  }
  rc_unlock();
  if (was) {
    store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
    store_journal_boost(st, false);                         /* (the pass that raised the bound of the journal is over; the lock of the pass is not held) */
    store_bulk_phase(st, STORE_BULK_BODY);                  /* (an unlogged fill goes on: its next pass has to end complete before it can end) */
  }
}

/* the zones of the view in the store, a few thousand at a time (the read section does not last for a pass over ten million zones) */
#define RC_CHUNK 4096u
#define RC_VICTIMS 128u
typedef struct { char zone[STORE_NAME_MAX + 2]; int64_t sid; uint32_t zid; } rc_victim_t;

void db_recon_end(bool complete, uint64_t n_skipped, bool cursor_valid, uint64_t cursor, const uint8_t *ident, size_t ident_len, db_recon_end_t *out) {
  memset(out, 0, sizeof(*out));
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return;
  /* (the pass's fields, copied under RC.mu: the sweep below holds the store's locks and the registry's) */
  char view[STORE_VIEW_NAME_MAX + 1];
  rc_lock();
  const bool active = RC.active;
  const int vid = RC.vid;
  snprintf(view, sizeof(view), "%s", RC.view);
  const bool force = RC.force;
  const int64_t t0_ns = RC.t0_ns;
  const bool pass_failed = RC.failed;
  if (active) RC.s.skipped = n_skipped;
  rc_unlock();
  if (!active) return;
  store_journal_boost(st, false);                           /* (the entries are in: a first fill is over, the journal goes back to its size; the sweep and the cursor follow) */
  out->duration_ms = (uint64_t)((dns_mono_ns() - t0_ns) / 1000000);
  if (complete && !pass_failed && vid >= 0 && vid < 32 && !source_before(vid)) atomic_fetch_and(&G.dir_pending, ~(1u << vid));         /* (every zone of the view is listed in the name index now, whatever the sweep does) */
  if (!complete) {
    syslog(LOG_WARNING, "[Store] view '%s': the list of the zones is not complete (the database could not be read to its end, or a zone has a name that cannot be read: the loader says which): no zone is deleted, no cursor is kept", view);
    goto done;
  }
  if (pass_failed) {
    static _Atomic int64_t said;
    if (db_store_entry_line(&said)) syslog(LOG_ERR, "[Store] (store.write) view '%s': an entry of the pass could not be recorded in the store (disk full, an I/O error, or no memory): NOTHING IS SWEPT and no cursor is kept; the zones keep being served and the next pass (at the next start, or `karictl reload`) starts again", view);
    out->failed = true;
    goto done;
  }
  /* the zones of the view that the pass did not list */
  uint64_t total = 0, unlisted = 0;
  uint32_t cur = 0;
  store_zone_t z;
  for (bool end = false; !end;) {
    store_read_lock();
    for (unsigned n = 0; n < RC_CHUNK; n++) {
      int more = store_iter(st, &cur, &z);
      if (more == 0) {
        end = true;
        break;
      }
      if (more < 0 || z.view != (uint16_t)vid) continue;
      total++;
      if (!rc_listed(z.zid)) unlisted++;
    }
    store_read_unlock();
  }
  out->total = total;
  out->unlisted = unlisted;
  const bool guard = unlisted > DBS_GUARD_MIN && unlisted * 100u > total * DBS_GUARD_PCT && !force;
  rc_lock();
  RC.s.total = total;
  RC.s.unlisted = unlisted;
  rc_unlock();
  if (guard) {
    out->held = true;
    struct timespec rt;
    clock_gettime(CLOCK_REALTIME, &rt);
    rc_lock();
    RC.held[vid] = true;
    snprintf(RC.s.guard_view, sizeof(RC.s.guard_view), "%s", view);
    RC.s.guard_unlisted = unlisted;
    RC.s.guard_total = total;
    RC.s.guard_unix = (uint64_t)rt.tv_sec;
    rc_unlock();
    /* the hold survives a restart: the cursor of the view is made invalid (only the configuration's hash stays, as after a purge), so the next start does not trust the zones it has but makes a pass; that
     * pass finds the same and holds again, until `karictl reload -force` deletes the zones or the source is repaired.  Not when the view got another source (G.mixed): the next start drops the old one's */
    view_identity_write(st, vid, view, false);
    syslog(LOG_ERR, "[Store] (store.delete-guard) view '%s': the pass over the database lists %llu zone(s) fewer than the %llu the Backend holds for it (more than %u percent, and more than %u): NOTHING IS DELETED, the "
                    "zones keep being served and the cursor is not advanced. If the database is right, `karictl reload -force` deletes them; if not, repair the source",
           view, (unsigned long long)unlisted, (unsigned long long)total, DBS_GUARD_PCT, DBS_GUARD_MIN);
    goto done;
  }
  rc_lock();
  RC.held[vid] = false;                                     /* (a pass that finds nothing alarming, or that the operator asked for, lets go of an old hold) */
  rc_unlock();
  if (unlisted > 0) {
    uint64_t deleted = 0, nfail = 0;
    rc_victim_t *vic = malloc(RC_VICTIMS * sizeof(*vic));
    if (!vic) nfail = unlisted;
    if (vic) {
      cur = 0;
      for (bool end = false; !end;) {
        unsigned nv = 0;
        store_read_lock();
        while (nv < RC_VICTIMS) {
          int more = store_iter(st, &cur, &z);
          if (more == 0) {
            end = true;
            break;
          }
          if (more < 0 || z.view != (uint16_t)vid || rc_listed(z.zid)) continue;
          snprintf(vic[nv].zone, sizeof(vic[nv].zone), "%s.", z.name);
          vic[nv].sid = z.source_id;
          vic[nv].zid = z.zid;
          nv++;
        }
        store_read_unlock();
        for (unsigned i = 0; i < nv; i++) {
          rec_lock();                                     /* every writer of a record's existence holds the mutex for its step (the commit of a body, a lookup's answer, a CHANGES entry run on other threads now): the lookup's mark is looked at again under it */
          int dr = lk_has(vic[i].zid) ? 0 : dbreg_delete(view, vic[i].zone, vic[i].sid);
          rec_unlock();
          if (dr > 0) deleted++;
          else if (dr < 0) nfail++;                       /* (the store could not delete it: it stays, and is listed by no database: the next pass tries again) */
        }
      }
      free(vic);
    }
    out->swept = true;
    out->deleted = deleted;
    if (nfail) {
      out->failed = true;
      syslog(LOG_ERR, "[Store] (store.write) view '%s': %llu zone(s) the database no longer lists could not be deleted from the store (disk full, an I/O error, or no memory): they stay, and the cursor is not kept so that the next pass deletes them", view, (unsigned long long)nfail);
    }
    rc_lock();
    RC.s.swept = deleted;
    rc_unlock();
    syslog(LOG_NOTICE, "[Store] view '%s': %llu zone(s) the database no longer lists were deleted (%llu of %llu)%s", view, (unsigned long long)deleted, (unsigned long long)unlisted,
           (unsigned long long)total, force ? " (a pass the operator asked for)" : "");
    dmax_refresh(st, vid);
  }
  {                                                         /* the zones the store cannot name that the pass did not list */
    uint64_t ufail = 0;
    uint64_t ud = un_sweep(view, &ufail);
    if (ufail) {
      out->failed = true;
      syslog(LOG_ERR, "[Store] (store.write) view '%s': %llu zone(s) of the heap directory (names the store cannot hold) that the database no longer lists could not be deleted (no memory): they stay, "
                      "and the cursor is not kept so that the next pass deletes them", view, (unsigned long long)ufail);
    }
    if (ud) {
      out->swept = true;
      out->deleted += ud;
      rc_lock();
      RC.s.swept += ud;
      rc_unlock();
      syslog(LOG_NOTICE, "[Store] view '%s': %llu zone(s) of the heap directory (names the store cannot hold) that the database no longer lists were deleted", view, (unsigned long long)ud);
    }
  }
  if (!out->failed) view_identity_write(st, vid, view, true);
  if (!out->failed && !source_before(vid)) db_store_list_half(view, false);
  if (cursor_valid && !out->failed) db_recon_cursor_put(view, cursor, ident, ident_len);
done:;
  const bool passed = complete && !out->failed && atomic_load_explicit(&G.dir_pending, memory_order_acquire) == 0;
  store_bulk_phase(st, passed ? STORE_BULK_PASSED : STORE_BULK_BODY);      /* (an unlogged fill: it ends when every view has had its complete pass and the bodies are in, bulk_end_check(); a pass after which that is not so keeps
                                                            * it for the next one, for a minute: it was not complete, or its sweep failed, or another view was never listed, as one whose database cannot be opened) */
  if (passed) atomic_store_explicit(&G.bulk_short_ms, 0, memory_order_relaxed);
  else if (store_bulk(st) == 1) {
    /* (the minute begins anew when a view's first pass ended, or a view had its first complete one: the next view may be listed only now.  Not at every pass: while a name cannot be read there is one at every change) */
    const uint32_t ended = atomic_load_explicit(&G.bulk_seen_ended, memory_order_relaxed), pend0 = atomic_load_explicit(&G.bulk_seen_pend, memory_order_relaxed);      /* (the ends of the passes come one after the other) */
    const uint32_t pend = atomic_load_explicit(&G.dir_pending, memory_order_acquire), me = vid >= 0 && vid < 32 ? 1u << vid : 0;
    if (atomic_load_explicit(&G.bulk_short_ms, memory_order_relaxed) == 0 || (me & ~ended) || (pend0 & ~pend)) atomic_store_explicit(&G.bulk_short_ms, dns_mono_ns() / 1000000, memory_order_relaxed);
    atomic_store_explicit(&G.bulk_seen_ended, ended | me, memory_order_relaxed);
    atomic_store_explicit(&G.bulk_seen_pend, pend, memory_order_relaxed);
  }
  rc_lock();
  RC.active = false;
  RC.s.duration_ms = out->duration_ms;
  bits_free(&RC.seen);
  bits_free(&RC.lk);
  atomic_store_explicit(&RC.lk_any, false, memory_order_relaxed);
  rc_unlock();
}

static int recon_delete_locked(const char *view, int64_t source_id, const char *name) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view) return 0;
  char zone[1026], uold[1026];
  zone[0] = '\0';
  /* a zone of the heap directory (a name the store cannot hold): un_remove() deletes it from the registry and forgets it only then; one that was never served is forgotten
   * too and counts as deleted.  (Review: it was forgotten first and a failed delete counted as deleted: the zone stayed served and nothing knew of it.)  A failure keeps it and
   * is -1: the caller logs it and keeps no cursor, so that the delete is made again. */
  const int ur = un_remove(view, source_id, name && *name ? name : NULL, uold, sizeof(uold), false);
  if (ur != 0) {
    rc_lock();
    if (ur > 0) RC.s.change_deletes++;
    rc_unlock();
    return ur;
  }
  if (name && *name) {
    snprintf(zone, sizeof(zone), "%s", name);
  } else if (source_id != 0) {                              /* the loader does not have the name (the row is gone): the source index has it */
    int vid = store_view_id(st, view);
    store_zone_t z;
    store_read_lock();
    uint32_t zid = vid >= 0 ? store_find_source(st, (uint16_t)vid, source_id, (uint16_t)vid) : STORE_NONE;
    bool ok = zid != STORE_NONE && store_zone_get(st, zid, &z) == 0;
    store_read_unlock();
    if (ok) snprintf(zone, sizeof(zone), "%s.", z.name);
  }
  int r = zone[0] ? dbreg_delete(view, zone, source_id) : 0;
  rc_lock();
  if (r > 0) RC.s.change_deletes++;
  rc_unlock();
  if (r < 0 && db_store_full()) rec_noroom_note(-ENOSPC);   /* (the registry does not say why the store refused) */
  return r > 0 ? 1 : r < 0 ? -1 : 0;
}

/* the views whose database cannot be read now: the scan passes their records and leaves them as they are (the ingest thread's, as the scan is: dns_db_ingest.c dbv_away(), dbv_back()) */
static uint32_t g_scan_off;                                /* a bit for each view of the store */
_Static_assert(STORE_MAX_VIEWS <= 32, "g_scan_off has a bit for each view");
static bool ho_look(store_t *st, const char *view, const char *zone, store_zone_t *z);
static uint32_t g_scan_out;
static bool scan_off(int vid) { return vid >= 0 && vid < STORE_MAX_VIEWS && ((g_scan_off | g_scan_out) >> vid & 1); }
void db_recon_scan_pause(const char *view, bool on) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  for (int vid = 0; st && vid < STORE_MAX_VIEWS; vid++) {
    const char *const vn = store_view_name(st, vid);
    if (!vn) return;
    if (strcasecmp(vn, view) != 0) continue;             /* (as the ingest thread compares the names of the views) */
    if (on) g_scan_off |= 1u << vid;
    else g_scan_off &= ~(1u << vid);
  }
}

/* the views of the store that take no zones from the database now (not in karidns.conf, or `database none;`): the scan passes their records too.  It took them as asked for before, and the secondaries of a view
 * that was missing at the start were never registered when it came back.  true: a view takes zones that did not before (the scan has to go again) */
bool db_recon_scan_views(const char (*names)[KARIDNS_VIEW_NAME_MAX], const uint8_t *db, uint32_t n) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  uint32_t out = 0;
  for (int vid = 0; st && vid < STORE_MAX_VIEWS; vid++) {
    const char *const vn = store_view_name(st, vid);
    if (!vn) break;
    uint32_t i = 0;
    while (i < n && (!db[i] || strcasecmp(names[i], vn) != 0)) i++;
    if (i == n) out |= 1u << vid;
  }
  const bool back = (g_scan_out & ~out) != 0;
  g_scan_out = out;
  return back;
}

/* Is the zone asked for while the store has no room for images (db_store_full())?  A secondary or catalog zone is (its settings: it lives in memory alone), also a primary that is to become one, and the root zone.  A primary
 * is not: it answers with the version it has until there is room */
bool db_store_full_takes(const char *view, const char *zone) {
  store_zone_t z;
  if (ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) return rec_np(z.flags);
  return !db_store_name_ok(zone);                            /* (the root zone is a zone of the heap directory) */
}

int db_recon_scan(uint32_t *cursor, unsigned budget, bool full, db_scan_item_t *out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return 0;
  store_zone_t z;
  int rc = 2;
  store_read_lock();
  while (budget--) {
    int more = store_iter(st, cursor, &z);
    if (more == 0) {
      rc = 0;
      if (atomic_load_explicit(&UN_CNT, memory_order_relaxed) == 0) break;
      rc_lock();                                            /* (the zones the store cannot name come after the records: their body is wanted once a run, like a secondary zone's) */
      for (size_t i = 0; i < RC.un_n; i++) {
        un_zone_t *u = &RC.un[i];
        if (u->done || u->held || strlen(u->name) >= sizeof(out->zone) || scan_off(store_view_id(st, u->view))) continue;
        snprintf(out->view, sizeof(out->view), "%s", u->view);
        snprintf(out->zone, sizeof(out->zone), "%s", u->name);
        out->source_id = u->sid;
        out->zid = UN_ZID_BASE + u->id;
        out->nonstore = true;
        out->stamp_gen = u->gen;
        out->stamp_time = u->time;
        u->done = true;
        rc = 1;
        break;
      }
      rc_unlock();
      break;
    }
    if (more < 0) continue;
    if ((int)z.view == xfr_store_vid() || (z.flags & STORE_F_XFR)) continue;     /* (0.7, 2.2 W6: a secondary's copy is no zone of a database view: never asked of the loader) */
    if (scan_off(z.view)) continue;
    const bool np = rec_memory(z.flags);                     /* (a primary that is to become a secondary is asked for as one whose version changed) */
    bool want;
    const char *vn = store_view_name(st, z.view);
    if (np) {
      /* (the reconcile thread clears the bit of np_done when a record changes, after it wrote the change: the bit is set first, then the record is read again, so a change that cleared the bit before is in what is read and one that comes after clears it again) */
      rc_lock();
      want = vn && !bits_get(&RC.sec_hold, z.zid) && !bits_get(&RC.np_done, z.zid) && bits_set(&RC.np_done, z.zid);      /* (held: asked for at its time, or not before something changes; the bit of np_done is not taken) */
      rc_unlock();
      if (want) {
        store_zone_t z2;
        if (store_zone_get(st, z.zid, &z2) == 0) {
          z = z2;
        } else {
          np_clear(z.zid);                                  /* (the record is gone or cannot be read: asked for again if it comes back) */
          want = false;
        }
      }
    }
    else if (z.flags & STORE_F_REJECTED_NEW) want = (z.flags & STORE_F_REJ_LIMIT) || (z.state == STORE_STATE_KNOWN && !rec_np(z.flags) && !(z.flags & STORE_F_SIGNER_HELD));      /* (over a limit: it is held, below, until the configuration changes.  0.8: without a version it is read once after a start, ref_read below) */
    else if ((z.flags & STORE_F_SIGNER_HELD) && sig_held_now(z.zid)) want = false;      /* (held for this loader, or for the one before until this one has said which zones wait: the image or the version in memory keeps serving, KNOWN or not; a query for a zone that has neither reads it, and says so: db_store_signer_commit()) */
    else want = z.state == STORE_STATE_KNOWN || (z.flags & (STORE_F_STALE | STORE_F_SIGNER_HELD)) != 0;      /* (a held record of an earlier loader is read as it is) */
    if (full && !np && !rec_np(z.flags)) want = false;      /* (the body of a primary waits for the room) */
    if (want && !np) {
      rc_lock();
      want = !bits_get(&RC.sec_hold, z.zid) && !bits_get(&RC.wr_hold, z.zid);
      if (want && vn && (z.flags & STORE_F_REJECTED_NEW) && !(z.flags & STORE_F_REJ_LIMIT)) want = !bits_get(&RC.ref_read, z.zid) && bits_set(&RC.ref_read, z.zid);
      rc_unlock();
    }
    if (!want || !vn) continue;
    snprintf(out->view, sizeof(out->view), "%s", vn);
    snprintf(out->zone, sizeof(out->zone), "%s.", z.name);
    out->source_id = z.source_id;
    out->zid = z.zid;
    out->nonstore = np;
    out->stamp_gen = z.stamp_gen;
    out->stamp_time = z.stamp_time;
    rc = 1;
    break;
  }
  store_read_unlock();
  return rc;
}

int db_recon_delete(const char *view, int64_t source_id, const char *name) {
  rec_lock();
  int r = recon_delete_locked(view, source_id, name);
  rec_unlock();
  return r;
}

void db_recon_scan_retry(uint32_t zid) {
  if (zid >= UN_ZID_BASE && zid != STORE_NONE) {
    rc_lock();
    for (size_t i = 0; i < RC.un_n; i++)
      if (RC.un[i].id == zid - UN_ZID_BASE) RC.un[i].done = false;
    rc_unlock();
    return;
  }
  np_clear(zid);
  rc_lock();
  bits_clear(&RC.ref_read, zid);
  rc_unlock();
}

/* ---- a fetched body is installed only for the stamp it was asked for ---- */

/* the record of the zone, whatever its kind */
static bool ho_look(store_t *st, const char *view, const char *zone, store_zone_t *z) {
#ifdef KARIDNS_UNIT_TEST
  const char *fz = atomic_load_explicit(&db_store_test_rec_fault_zone, memory_order_acquire);
  if (fz && zone && strcmp(fz, zone) == 0) return false;
#endif
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!st || !view || !store_name(zone, name, sizeof(name), &nlen)) return false;
  store_read_lock();
  const int vid = store_view_id(st, view);
  const uint32_t zid = vid >= 0 ? store_find(st, (uint16_t)vid, name, nlen) : STORE_NONE;
  const bool ok = zid != STORE_NONE && store_zone_get(st, zid, z) == 0;
  store_read_unlock();
  return ok;
}

bool db_store_zone_serial(const char *view, const char *zone, uint32_t *serial) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone) return false;
  store_zone_t z;
  if (!ho_look(st, view, zone, &z) || z.img_len == 0) return false;
  *serial = z.serial;
  return true;
}

/* What the Backend's entry for the zone asks for: the store's record, or the entry of a zone the store cannot name (RC.un). */
bool db_store_zone_stamp(const char *view, const char *zone, db_stamp_t *out, int64_t *sid) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone) return false;
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!store_name(zone, name, sizeof(name), &nlen)) {
    bool ok = false;
    if (atomic_load_explicit(&UN_CNT, memory_order_relaxed) == 0) return false;
    rc_lock();
    const int i = un_find_locked(view, 0, zone);
    if (i >= 0) {
      out->gen = RC.un[i].gen;
      out->time = RC.un[i].time;
      out->np = RC.un[i].np;
      if (sid) *sid = RC.un[i].sid;
      ok = true;
    }
    rc_unlock();
    return ok;
  }
  store_zone_t z;
  if (!ho_look(st, view, zone, &z)) return false;
  out->gen = z.stamp_gen;
  out->time = z.stamp_time;
  out->np = rec_np(z.flags);
  if (sid) *sid = z.source_id;
  return true;
}

/* ---- 0.8: which version of a zone does the server answer from (SERVED_ASK) ---- */

void db_recon_took(const char *view, const char *zone, const db_stamp_t *asked) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone) return;
  rec_lock();                                               /* (no writer of the record between the look and the bit) */
  if (!db_store_name_ok(zone)) {
    rc_lock();
    const int i = un_find_locked(view, 0, zone);
    if (i >= 0 && RC.un[i].gen == asked->gen && RC.un[i].time == asked->time) RC.un[i].have = true;
    rc_unlock();
  } else {
    store_zone_t z;
    if (ho_look(st, view, zone, &z) && rec_memory(z.flags) && z.stamp_gen == asked->gen && z.stamp_time == asked->time) {
      rc_lock();
      (void)bits_set(&RC.np_have, z.zid);
      rc_unlock();
    }
  }
  rec_unlock();
}

/* Is a version (gen, time) the one that is asked about, or a newer one?  Without a stamp in the question: whatever the record wants */
static bool sv_at_least(uint64_t gen, uint64_t time, const db_served_ask_t *a) { return !a->stamped || gen > a->gen || (gen == a->gen && time == a->time); }

/* The record z (in the caller's read section).  Installed is
 *   - a record with an image that wants no other body (not STALE, held, refused): the image is the record's version;
 *   - an image of its own generation G' with asked <= G' < the record's: a newer change waits (its body is on its way, held for the signer, or was refused), and what was asked for came before it.  Such an image
 *     can be a version that the signer has not signed only when somebody asked for that (`reload <zone> force`, `signer-wait no`), or when there was nothing signed to keep.  It counts all the same: the question is
 *     whether the server has left the versions before the one that is asked about, and what the database had after it holds the DNSKEY RRset of that signature, or a later one.  The generations are compared
 *     within one database only (STORE_F_IMG_OTHER).
 * Everything else is `not yet`, held or refused: a doubt is never an answer. */
static int sv_record(store_t *st, const store_zone_t *z, const db_served_ask_t *a) {
  const bool asked = sv_at_least(z->stamp_gen, z->stamp_time, a);
  rc_lock();
  const bool fail = bits_get(&RC.rec_fail, z->zid), have = bits_get(&RC.np_have, z->zid), ref = bits_get(&RC.sec_hold, z->zid) && bits_get(&RC.sec_ref, z->zid);
  rc_unlock();
  if (fail || !asked) return KDB_SV_PENDING;                /* (the record is of an older version than the one asked about, or says it could not be written) */
  const uint16_t over = STORE_F_STALE | STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | STORE_F_KIND_CHG;
  if (rec_memory(z->flags)) return ref || (z->flags & STORE_F_REJECTED_NEW) ? KDB_SV_REFUSED : have ? KDB_SV_SERVED : KDB_SV_PENDING;
  if (z->state == STORE_STATE_STORED && !(z->flags & over)) return KDB_SV_SERVED;
  uint64_t ig = 0;
  if (z->state == STORE_STATE_STORED && a->stamped && !a->force && a->gen != 0 && !(z->flags & (STORE_F_IMG_OTHER | STORE_F_KIND_CHG | STORE_F_NONSTORE)) &&
      store_image_stamp(st, z->zid, &ig) == 0 && ig >= a->gen && ig < z->stamp_gen)
    return KDB_SV_SERVED;
  if (ref || (z->flags & STORE_F_REJECTED_NEW)) return KDB_SV_REFUSED;
  if (z->flags & STORE_F_SIGNER_HELD) return KDB_SV_HELD;
  return KDB_SV_PENDING;
}

/* the reason of a refusal (outside the read section) */
static void sv_why(const char *view, const char *zone, uint32_t zid, uint64_t gen, uint64_t time, char *why, size_t whylen) {
  if (!dbreg_err_get_version(view, zone, zid, gen, time, why, whylen) || !why[0]) snprintf(why, whylen, "the server refused this version (its log says why)");
}

int db_store_served(const char *view, const db_served_ask_t *a, char *why, size_t whylen) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char name[DBS_NAME_MAX], dname[DBS_NAME_MAX + 1];
  size_t nlen;
  why[0] = '\0';
  if (!st) return KDB_SV_PENDING;
  if (!store_name(a->name, name, sizeof(name), &nlen)) {
    int s = KDB_SV_NONE;
    uint64_t gen = 0, time = 0;
    rc_lock();
    const int i = un_find_locked(view, a->source_id, NULL);
    if (i >= 0) {
      const un_zone_t *const u = &RC.un[i];
      gen = u->gen;
      time = u->time;
      s = !sv_at_least(gen, time, a) ? KDB_SV_PENDING : u->have ? KDB_SV_SERVED : u->held && u->ref ? KDB_SV_REFUSED : KDB_SV_PENDING;
    }
    rc_unlock();
    if (s == KDB_SV_REFUSED) sv_why(view, a->name, STORE_NONE, gen, time, why, whylen);
    return s;
  }
  store_zone_t z;
  int s = KDB_SV_NONE;
  store_read_lock();
  const int vid = store_view_id(st, view);
  const uint32_t zid = vid >= 0 ? store_find(st, (uint16_t)vid, name, nlen) : STORE_NONE;
  if (zid != STORE_NONE) s = store_zone_get(st, zid, &z) != 0 ? KDB_SV_PENDING : z.source_id != a->source_id ? KDB_SV_NONE : sv_record(st, &z, a);
  store_read_unlock();
  if (s != KDB_SV_REFUSED) return s;
  snprintf(dname, sizeof(dname), "%s.", name);
  sv_why(view, dname, zid, z.stamp_gen, z.stamp_time, why, whylen);
  return s;
}

/* (*pos: a zone id, or from UN_ZID_BASE on the id of an entry of RC.un) */
bool db_store_unserved(const char *view, uint32_t *pos, unsigned budget, db_unserved_t *out, unsigned max, unsigned *n) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  *n = 0;
  if (!st || !max) return false;
  bool more = true;
  const db_served_ask_t any = { .stamped = false };
  store_read_lock();
  const int vid = store_view_id(st, view);
  while (vid >= 0 && *pos < UN_ZID_BASE && *n < max && budget) {
    store_zone_t z;
    budget--;
    const int it = store_iter(st, pos, &z);
    if (it == 0) {
      *pos = UN_ZID_BASE;
      break;
    }
    if (it > 0 && ((int)z.view != vid || (z.flags & STORE_F_XFR))) continue;
    if (it < 0) continue;                                   /* (a cell that cannot be read names no zone; the scrub finds it) */
    const int s = sv_record(st, &z, &any);
    if (s == KDB_SV_SERVED) continue;
    db_unserved_t *const o = &out[*n];
    memset(o, 0, sizeof(*o));
    snprintf(o->name, sizeof(o->name), "%s.", z.name);
    o->source_id = z.source_id;
    o->zid = z.zid;
    o->gen = z.stamp_gen;
    o->time = z.stamp_time;
    o->state = s;
    (*n)++;
  }
  store_read_unlock();
  if (vid < 0) return true;                                 /* (the first pass of the view makes it: before that nothing is known of its zones; the same place again) */
  if (*pos >= UN_ZID_BASE && *n < max) {
    more = false;
    rc_lock();
    for (;;) {                                              /* (in the order of their ids: an entry that goes moves the last one into its place) */
      const un_zone_t *b = NULL;
      for (size_t i = 0; i < RC.un_n; i++)
        if (RC.un[i].id >= *pos - UN_ZID_BASE && strcasecmp(RC.un[i].view, view) == 0 && !RC.un[i].have && (!b || RC.un[i].id < b->id)) b = &RC.un[i];
      if (!b) break;
      if (*n == max) {
        more = true;
        break;
      }
      db_unserved_t *const o = &out[*n];
      memset(o, 0, sizeof(*o));
      snprintf(o->name, sizeof(o->name), "%s", b->name);
      o->source_id = b->sid;
      o->zid = STORE_NONE;
      o->gen = b->gen;
      o->time = b->time;
      o->state = b->held && b->ref ? KDB_SV_REFUSED : KDB_SV_PENDING;
      (*n)++;
      *pos = UN_ZID_BASE + b->id + 1;
    }
    rc_unlock();
  }
  for (unsigned i = 0; i < *n; i++)
    if (out[i].state == KDB_SV_REFUSED) sv_why(view, out[i].name, out[i].zid, out[i].gen, out[i].time, out[i].why, sizeof(out[i].why));
  return more;
}

/* The commit of a body (the install into the entry has been made; what follows is dbreg_commit(): the version goes to the store with the record's stamp, the registry takes the zone) is one step with
 * the writers of the stamp.  expect: what it was asked for (NULL: no condition, the body is a batch's).  The record having another stamp or being of the other kind (the database changed the zone again after the request: the
 * CHANGES entry marked the record wanted) or none (the zone was deleted) takes nothing from this body: DBC_STALE, DBC_GONE.  Always followed by db_store_commit_end(); until then the store takes no version
 * from this thread after a refusal (dbreg_commit() of a zone that is in memory still has to follow, for the registry of the entry that was updated), and the writers of the records wait. */
int db_store_commit_begin(const char *view, const char *zone, const db_stamp_t *expect) {
#ifdef KARIDNS_UNIT_TEST
  if (db_store_test_commit_hook) db_store_test_commit_hook(0, zone);      /* (before the step: another writer may come in) */
#endif
  if (store_put_staged()) rec_lock_staged(__func__);        /* (a staged image: the lock is tried, never waited for, with the writers' lock held) */
  else rec_lock();
  int rc = DBC_OK;
  if (expect) {
    db_stamp_t cur;
    if (!db_store_zone_stamp(view, zone, &cur, NULL)) rc = DBC_GONE;
    else if (!db_store_stamp_same(&cur, expect)) rc = DBC_STALE;
  }
  t_put_refuse = rc != DBC_OK;
#ifdef KARIDNS_UNIT_TEST
  if (db_store_test_commit_hook) db_store_test_commit_hook(1, zone);      /* (inside the step: another writer waits) */
#endif
  return rc;
}

void db_store_commit_end(void) {
  t_put_refuse = false;
  store_put_unstage();                                       /* (no put followed: the stage is given up) */
  rec_unlock();
}

/* tests: this thread is inside the records lock (the hook of the write of a staged image checks that it is not) */
bool db_store_rec_held(void) { return t_rec_depth != 0; }

bool db_store_signer_keeps(const char *view, const char *zone) {
  dbdir_rec_t r;
  return dir_rec_get(view, zone, &r) && (r.flags & STORE_F_SIGNER_HELD) && sig_held_now(r.zid);
}

void db_store_signer_commit(const char *view, const char *zone) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  dbdir_rec_t r;
  if (!st || !dir_rec_get(view, zone, &r) || !(r.flags & STORE_F_SIGNER_HELD) || (r.flags & STORE_F_SIGNER_UNSIGNED) || !sig_held_now(r.zid)) return;
  rec_lock();                                               /* (the caller's commit holds it: a depth) */
  if (store_set_flags(st, r.zid, STORE_F_SIGNER_UNSIGNED, 0) == 0) sig_unsigned_note(view, zone);
  rec_unlock();
}

/* After an answer was used or dropped: is the zone still wanted (the scan of the wanted bodies asks again)?  asked: what it was asked for; got: the entry that its use left (NULL: dropped).  A record that is KNOWN or
 * STALE and not refused is; after an answer that was used only when the record is not `got` (the use made the record current, so a record that still wants a body has another stamp, or is of the other kind: asking
 * again for the same one would not end).  A zone the store cannot name is made wanted again by the scan (the stamp of its entry is the one that changed). */
bool db_store_wanted_again(const char *view, const char *zone, const db_stamp_t *asked, const db_stamp_t *got) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !view || !zone) return false;
  char name[DBS_NAME_MAX];
  size_t nlen;
  if (!store_name(zone, name, sizeof(name), &nlen)) {
    bool ok = false;
    if (atomic_load_explicit(&UN_CNT, memory_order_relaxed) == 0) return false;
    rec_lock();
    rc_lock();
    const int i = un_find_locked(view, 0, zone);
    const db_stamp_t cur = i < 0 ? (db_stamp_t){ 0 } : (db_stamp_t){ RC.un[i].gen, RC.un[i].time, RC.un[i].np };
    if (i >= 0 && !(got && asked && db_store_stamp_same(&cur, asked))) {
      RC.un[i].done = false;
      ok = true;
    }
    rc_unlock();
    rec_unlock();
    return ok;
  }
  store_zone_t z;
  if (!ho_look(st, view, zone, &z)) return false;
  const db_stamp_t cur = { z.stamp_gen, z.stamp_time, rec_np(z.flags) }, *const was = got ? got : asked;
  if (rec_memory(z.flags)) {                                 /* (a secondary or catalog zone: the scan has passed it, so it is let go for the scan when its record is not the one the settings were asked for) */
    if (!was || db_store_stamp_same(&cur, was)) return false;
    np_clear(z.zid);
    return true;
  }
  if ((got || cur.np) && was && db_store_stamp_same(&cur, was)) return false;
  return (z.state == STORE_STATE_KNOWN || (z.flags & STORE_F_STALE)) && !(z.flags & STORE_F_REJECTED_NEW);
}

/* the settings of a zone were refused, its version is over a limit of the configuration, or it cannot be had or used now: the scan does not ask for them.  The bit goes when the record changes (recon_decide_locked()), with
 * db_recon_unhold(), and for all zones when the configuration changes or a loader connects, for those of the view when a pass begins (db_recon_unhold_all()).  Not set when the record has another stamp than the settings were asked for with:
 * STORE_NONE. */
static _Atomic bool g_hold_any;                          /* a zone is held, or was since the last db_recon_unhold_all() of all views */
int db_recon_hold(const char *view, const char *zone, const db_stamp_t *want, bool refused, uint32_t *zid) {
  *zid = STORE_NONE;
  const int gd = db_store_commit_begin(view, zone, want);
  if (gd == DBC_OK) {
    store_zone_t z;
    if (ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) {
      rc_lock();
      if (!refused) bits_clear(&RC.sec_ref, z.zid);
      else (void)bits_set(&RC.sec_ref, z.zid);
      if (bits_set(&RC.sec_hold, z.zid)) {
        *zid = z.zid;
        atomic_store_explicit(&g_hold_any, true, memory_order_relaxed);
      }
      rc_unlock();
    } else if (!db_store_name_ok(zone)) {                  /* (the root zone: its entry is not a record) */
      rc_lock();
      const int i = un_find_locked(view, 0, zone);
      if (i >= 0) {
        RC.un[i].held = RC.un[i].done = true;
        RC.un[i].ref = refused;
        *zid = UN_ZID_BASE + RC.un[i].id;
        atomic_store_explicit(&g_hold_any, true, memory_order_relaxed);
      }
      rc_unlock();
    }
  }
  db_store_commit_end();
  return gd;
}
/* the entry of a zone the store cannot name, by its pseudo zone id (NULL: none); under RC.mu */
static un_zone_t *un_by_zid_locked(uint32_t zid) {
  for (size_t i = 0; zid != STORE_NONE && zid >= UN_ZID_BASE && i < RC.un_n; i++)
    if (RC.un[i].id == zid - UN_ZID_BASE) return &RC.un[i];
  return NULL;
}
void db_recon_unhold(uint32_t zid) {
  rc_lock();
  un_zone_t *const u = un_by_zid_locked(zid);
  if (u) u->held = false;
  else bits_clear(&RC.sec_hold, zid);
  rc_unlock();
}
void db_recon_unhold_zone(const char *view, const char *zone) {
  store_zone_t z;
  if (!atomic_load_explicit(&g_hold_any, memory_order_relaxed)) return;
  if (ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) {
    hold_clear(z.zid);
  } else if (!db_store_name_ok(zone)) {
    rc_lock();
    const int i = un_find_locked(view, 0, zone);
    if (i >= 0) RC.un[i].held = false;
    rc_unlock();
  }
}
bool db_recon_held(uint32_t zid) {
  rc_lock();
  const un_zone_t *const u = un_by_zid_locked(zid);
  const bool h = u ? u->held : zid != STORE_NONE && bits_get(&RC.sec_hold, zid);
  rc_unlock();
  return h;
}
bool db_recon_unhold_all(const char *view) {
  if (!(view ? atomic_load_explicit(&g_hold_any, memory_order_relaxed) : atomic_exchange_explicit(&g_hold_any, false, memory_order_relaxed))) return false;
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = view && st ? store_view_id(st, view) : -1;
  bool any = !view;
  store_read_lock();
  rc_lock();
  /* (the ingest thread's, which is the only one that holds zones.  With a view it reads the cell of each held zone: the locks are let go after each 4,096 zone ids, so that a hundred thousand refused zones keep nobody
   * waiting.  g_hold_any stays set until the call for all views: without a held zone the walk is one of the words of the bitmap, at a pass) */
  for (size_t w = 0; w < RC.sec_hold.nw; w++) {
    if (w && w % 64 == 0) {
      rc_unlock();
      store_read_unlock();
      store_read_lock();
      rc_lock();
      if (w >= RC.sec_hold.nw) break;
    }
    uint64_t free = RC.sec_hold.w[w];
    for (uint64_t left = view ? free : 0; left; left &= left - 1) {      /* (of one view: the zones of the others stay) */
      const unsigned b = (unsigned)__builtin_ctzll(left);
      store_zone_t z;
      if (st && store_zone_get(st, (uint32_t)(w * 64 + b), &z) == 0 && (int)z.view != vid) free &= ~(UINT64_C(1) << b);
    }
    if (w < RC.np_done.nw) RC.np_done.w[w] &= ~free;         /* (a secondary is asked for once a run: those that were held are asked for again) */
    RC.sec_hold.w[w] &= ~free;
    any = any || free != 0;
  }
  for (size_t i = 0; i < RC.un_n; i++)
    if (RC.un[i].held && (!view || strcasecmp(RC.un[i].view, view) == 0)) {
      RC.un[i].held = RC.un[i].done = false;
      any = true;
    }
  rc_unlock();
  store_read_unlock();
  return any;
}

/* ---- the zones whose version the store did not take (a disk that fails) ----
 * Each is still wanted: it answers from memory and may leave it, and with a disk that stays bad every scan read all of them again, for writes that failed.  So the scan passes them over.  The ingest thread lets one
 * of them go at a time (the probe) and all of them once a write worked (dns_db_ingest.c wr_run()).  A zone that the database changes is let go at once (hold_clear_changed()); the queries' own reads do not look here. */
/* (inside the commit of the version, so the record is the one it was for.)  false: no record, or no memory for the bit */
bool db_recon_write_hold(const char *view, const char *zone) {
  store_zone_t z;
  if (!ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z) || rec_memory(z.flags)) return false;
  rc_lock();
  const bool ok = bits_set(&RC.wr_hold, z.zid);
  rc_unlock();
  return ok;
}
bool db_recon_write_held(const char *view, const char *zone) {
  store_zone_t z;
  if (!ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) return false;
  rc_lock();
  const bool h = bits_get(&RC.wr_hold, z.zid);
  rc_unlock();
  return h;
}
void db_recon_write_release(void) {
  rc_lock();
  bits_free(&RC.wr_hold);
  rc_unlock();
}
/* the next of them from *cursor on that is still wanted is let go: 1; 0: there is none any more; 2: not found yet, to be called again */
int db_recon_write_probe(uint32_t *cursor) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return 0;
  int rc = 0;
  store_read_lock();
  rc_lock();
  const size_t nw = RC.wr_hold.nw;
  if (*cursor / 64 >= nw) *cursor = 0;
  const size_t w0 = *cursor / 64;
  const uint64_t from = ~UINT64_C(0) << (*cursor % 64);      /* (of the first word: what comes before the cursor is looked at last, so that each of them has its turn) */
  unsigned looked = 0;
  for (size_t k = 0; nw != 0 && k <= nw && rc == 0; k++) {
    const size_t w = (w0 + k) % nw;
    const uint64_t part = k == 0 ? from : k == nw ? ~from : ~UINT64_C(0);
    for (uint64_t left = RC.wr_hold.w[w] & part; left && rc == 0; left &= left - 1) {
      const uint32_t zid = (uint32_t)(w * 64 + (unsigned)__builtin_ctzll(left));
      store_zone_t z;
      bits_clear(&RC.wr_hold, zid);
      *cursor = zid + 1;
      if (store_zone_get(st, zid, &z) == 0 && (z.state == STORE_STATE_KNOWN || (z.flags & STORE_F_STALE)) && !(z.flags & (STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD))) rc = 1;
      else if (++looked >= 1024) rc = 2;
    }
  }
  rc_unlock();
  store_read_unlock();
  return rc;
}
/* how many images the store took since the start */
uint64_t db_store_images_put(void) { return atomic_load_explicit(&G.wt_put, memory_order_relaxed); }

/* is a body (or the settings) of the zone wanted whatever the scan has passed: no verdict on it, and no hold of the signer */
bool db_store_zone_wanted(const char *view, const char *zone) {
  store_zone_t z;
  if (!db_store_name_ok(zone)) {                             /* (the root zone has no record that says what is here: asked for, as a secondary) */
    rc_lock();
    const bool un = un_find_locked(view, 0, zone) >= 0;
    rc_unlock();
    return un;
  }
  if (!ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) return false;
  if (rec_memory(z.flags)) return true;
  return (z.state == STORE_STATE_KNOWN || (z.flags & STORE_F_STALE)) && !(z.flags & (STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD));
}

/* ---- a stored primary of the database becomes a secondary: the order of the writes ----
 *
 * Its record P (the database view) has the image of the primary; the secondary's copy C (the reserved view, dns_xfr_store.c) is another record, so no write changes both.  Two rules hold whatever write fails and
 * wherever the process ends: (a) a restart answers with some data of the zone; (b) once the data of a transfer is in C, a restart never answers with the image of P.
 *
 *   P STORED                      the primary.  C is not written (no secondary is in the registry, dns_xfr_store.c copy_writer()), a restart serves P.  A C of an earlier life that could not be deleted is deleted before OPEN
 *                                 (xfr_store_db_copy_clear()), or the change waits
 *   ... + KIND_CHG (+ STALE)      the database has a secondary: nothing else changes until its settings are here.  No body of a primary that was asked for before is used (db_stamp_t.np)
 *   P STORED + NONSTORE           (db_store_handover_open(), before the commit of the secondary) no query finds P, it keeps the image.  C is written: the copy of the primary's data, or the first transfer
 *                                 when that write failed.  A restart: with C, C is restored; without C, P is a primary again (db_store_handover_undo()) and its change is made again
 *   P KNOWN  + NONSTORE           (db_store_handover_done(), after a write of C that worked) the memory of a secondary.  A restart restores C
 *
 * And back (SLAVE -> NATIVE): the secondary goes on answering, also after a restart (db_store_copy_need()), until the body of the primary is in P:
 *
 *   P STORED + NONSTORE + KIND_CHG (+ STALE)   the change to a secondary was not over: C is written and a restart chooses as above; DONE makes P KNOWN
 *   P KNOWN                       C has the data
 *
 * P STORED is the newer data then: the secondary leaves the registry with that commit (dbreg_commit_store()), and C goes (dns_xfr_store.c db_copy_current()).  So one rule for both ways: a restart answers from P
 * when it is STORED without NONSTORE, else from C, else from the image of P, and neither goes before the other is stored.  A write of P that fails is made again (dns_db_ingest.c again_run()); C stays until it
 * works, whatever deletes copies: the GC, and the end of a transfer whose entry was replaced meanwhile (dns_xfr_store.c db_copy_wanted()).
 *
 * An image of P goes only for a newer one: a put on a full store leaves it (dns_store.c put_stored_locked()).  A run that keeps no copies (no reserved view, no restore thread) never makes DONE, and its start takes
 * back every OPEN (xfr_store_undo_kept()).  A catalog consumer keeps no data: its record is KNOWN + NONSTORE at once (recon_decide_locked(); DONE in the commit of one that is not recorded yet).
 *
 * A write that fails leaves the state before it: OPEN: no secondary is made; C: the next refresh writes it (its timers are in memory, no loader is needed); DONE: the write of C after it makes it again, and a restart does. */
int db_store_handover_state(const char *view, const char *zone) {
  store_zone_t z;
  if (!ho_look(atomic_load_explicit(&G.st, memory_order_acquire), view, zone, &z)) return HOS_NONE;
  if (z.flags & STORE_F_NONSTORE) return z.state == STORE_STATE_STORED ? HOS_KEPT : HOS_NONE;
  return z.state == STORE_STATE_STORED ? HOS_PRIMARY : HOS_NOIMAGE;
}

/* 1: it is in memory; 0: there is no data to bring, or its image cannot be used (the secondary starts without a copy); -1: not now (no memory, another thread is on the zone).  Only another thread is waited for, a
 * few milliseconds: the caller serves the fetches of the queries.  last: a read error is for good too. */
int db_store_bring(const char *view, const char *zone, bool last) {
  for (int i = 0; i < 10; i++) {
    if (dbreg_lookup_entry(view, zone)) return 1;
    if (i > 0) {
      const struct timespec nap = { 0, 2000000L };
      nanosleep(&nap, NULL);
    }
    dbdir_rec_t r;
    if (!dir_rec_get(view, zone, &r)) return -1;
    if (r.state != STORE_STATE_STORED) return 0;
    t_att_cause = ATT_NOT_TRIED;
    attach_zone_x(view, zone, STORE_NONE, ATTF_QUIET);
    if (dbreg_lookup_entry(view, zone)) return 1;
    if (t_att_cause == STORE_ATT_ERR_MEMORY || (t_att_cause == STORE_ATT_ERR_IO && !last)) return -1;
    if (t_att_cause != ATT_NOT_TRIED && dir_rec_unchanged(&r)) return 0;      /* (a missing settings text, a read error that lasts; a damaged image made the record KNOWN, which is seen above) */
  }
  return dbreg_lookup_entry(view, zone) ? 1 : -1;
}

/* the loader refused the version that the record asks for (inside db_store_commit_begin() .. _end(), after DBC_OK).  Also in the record of a secondary or catalog zone, which rec_get() does not show: it had no mark, was not
 * counted, and a reload by name found nothing to read.  Good settings take it away (db_store_handover_open()), and so does another version */
void db_store_mark_refused(const char *view, const char *zone, uint16_t set, uint16_t clear) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_zone_t z;
  if (!ho_look(st, view, zone, &z)) return;
  if (set & STORE_F_REJECTED_NEW) ref_read_note(z.zid);
  (void)store_set_flags(st, z.zid, set, clear);
}

/* inside db_store_commit_begin() .. _end() (or with the records lock taken here): the record is marked.  *made: it was not before.  false: it could not be written */
bool db_store_handover_open(const char *view, const char *zone, bool *made) {
  *made = false;
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_zone_t z;
  int r = 0;
  rec_lock();
  const bool have = ho_look(st, view, zone, &z);
  if (have && rec_memory(z.flags)) {
    if (z.flags & STORE_F_REJECTED_NEW) (void)store_set_flags(st, z.zid, 0, STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT);      /* (a secondary whose settings were refused, and are good now with the same stamp: a reload read them) */
  } else if (have) {
    r = HO_FAIL(DBHO_OPEN) ? -EIO : store_set_stamp(st, z.zid, z.stamp_gen, z.stamp_time, STORE_F_NONSTORE,
                                                    STORE_F_KIND_CHG | STORE_F_STALE | STORE_F_REJECTED_NEW | STORE_F_SIGNER_HELD | STORE_F_SIGNER_UNSIGNED);
    if (r == 0) {
      *made = !(z.flags & STORE_F_NONSTORE);                 /* (else it was to become a primary again, and is a secondary still) */
      rc_lock();
      (void)bits_set(&RC.np_done, z.zid);                    /* (its settings have just been read: the scan does not ask for them once more) */
      (void)bits_set(&RC.np_have, z.zid);
      rc_unlock();
    }
  }
  rec_unlock();
  if (r < 0) note_error(ERRC_RECORD, "the record of a primary that becomes a secondary, zone", zone, r);
  return r >= 0;
}

/* the record is a primary's again: the commit did not work, or a restart found no copy.  false: it could not be written */
bool db_store_handover_undo(const char *view, const char *zone, int np) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_zone_t z;
  int r = 0;
  rec_lock();
  if (ho_look(st, view, zone, &z) && (z.flags & STORE_F_NONSTORE)) {
    const uint16_t chg = (np < 0 ? rec_np(z.flags) : np != 0) ? STORE_F_KIND_CHG : 0;
    r = HO_FAIL(DBHO_UNDO) ? -EIO : store_set_stamp(st, z.zid, z.stamp_gen, z.stamp_time, chg | (z.state == STORE_STATE_STORED ? STORE_F_STALE : 0), STORE_F_NONSTORE | (chg ^ STORE_F_KIND_CHG));
  }
  rec_unlock();
  if (r < 0) note_error(ERRC_RECORD, "the record of a primary that did not become a secondary, zone", zone, r);
  return r >= 0;
}

/* the secondary's copy is in the store: the image of the primary goes (also when the zone is to be a primary again: the body is asked for still).  A record that is a primary's, or is gone, is left alone.  false: it could not be written */
bool db_store_handover_done(const char *view, const char *zone) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  char name[DBS_NAME_MAX];
  size_t nlen;
  store_zone_t z;
  int r = 0;
  if (!st || !store_name(zone, name, sizeof(name), &nlen)) return true;
  rec_lock();
  if (ho_look(st, view, zone, &z) && z.state == STORE_STATE_STORED && (z.flags & STORE_F_NONSTORE)) {
    store_meta_t m;
    memset(&m, 0, sizeof(m));
    m.source_id = z.source_id;
    m.source = z.source;
    m.stamp_gen = z.stamp_gen;
    m.stamp_time = z.stamp_time;
    m.flags = (z.flags & STORE_F_KIND_CHG) ? z.flags & (STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT | STORE_F_SIGNER_UNSIGNED) : STORE_F_NONSTORE | (z.flags & (STORE_F_REJECTED_NEW | STORE_F_REJ_LIMIT));      /* (settings that were refused since stay refused) */
    uint32_t zid = STORE_NONE;
    r = HO_FAIL(DBHO_DONE) ? -EIO : store_set_known(st, z.view, name, nlen, &m, &zid);
  }
  rec_unlock();
  if (r < 0) note_error(ERRC_RECORD, "the record of a primary that became a secondary, zone", zone, r);
  return r >= 0;
}

static bool recon_status_cb(store_recon_t *o) {
  db_recon_status(o);
  return true;
}

/* 0.7 (secondary store 10): the core of the store, with or without a database block: open (quarantine, create), the rights of the directory, settings.dat, the ticker, the reserved view
 * of the secondaries' copies and their restore thread, the status binding.  NULL: no store (logged; the server runs without one), or with *refused set: the start is refused */
static store_t *core_start(const server_config_t *cfg, const char **made_out, bool *refused) {
  (void)refused;                                             /* (set on FreeBSD only: the rights of the directory) */
  const database_config_t *db = &cfg->database;
  const bool dbz = db->enabled;
  store_opts_t o;
  store_opts_default(&o);
  if (dbz) {
    o.mode = db->store_mode == 1 ? STORE_MODE_MAP : db->store_mode == 2 ? STORE_MODE_COPY : STORE_MODE_AUTO;
    o.scrub_interval_s = db->store_scrub_interval;           /* 0.7 S6 (WP9): the scrub of the store: its interval, and the structure check it makes of every image it reads */
    o.seg_size = db->store_segment_size;                     /* (0 = 256 MiB) */
    o.max_zones = db->store_max_zones;                       /* (0 = by the RAM) */
    o.table_mem = db->store_table_memory;                    /* (0 = by the RAM, tb_budget()) */
    o.no_align = !db->store_align;                           /* (0.7 attach-align: `store-align no`) */
  }
  o.validate = zone_image_validate;
  o.bad_image = bad_image_hook;                             /* a zone whose image the scrub or the cleaner found damaged is taken out of memory */
  o.room_again = room_again_hook;                           /* the store has room again: the zones it kept without an image are fetched again */
  o.room_again_ctx = dbz ? &G : NULL;
  o.create = true;
  o.start_behind = true;                                    /* 0.8: the zones of the store are answered after the replay of its journal, not after the checkpoint behind it */
  o.log = store_log_cb;
#ifdef KARIDNS_TEST_EVICT
  {
    /* TEST ONLY (karidns-evict, make evict; never a production build): another boot after an unclean stop, the rebuild of the derived tables (tests/run_secondary_store_test.sh) */
    const char *bid = getenv("KARIDNS_TEST_STORE_BOOT_ID");
    if (bid && *bid) o.boot_id = strtoull(bid, NULL, 10);
    /* ... and the cadence of the bulk checkpoints of a first fill (tests/run_db_store_bulk_test.sh: a fill of a few hundred MB makes several) */
    const char *bb = getenv("KARIDNS_TEST_STORE_BULK_BYTES"), *bm = getenv("KARIDNS_TEST_STORE_BULK_MS");
    if (bb && *bb) o.bulk_ckpt_bytes = strtoull(bb, NULL, 10);
    if (bm && *bm) o.bulk_ckpt_interval_ms = (uint32_t)strtoul(bm, NULL, 10);
    /* ... and pages of the tables that a worker's no-fault lookup takes for not resident (tests/run_db_cold_page_test.sh: the hand-off of cold names on a store that fits in memory) */
    const char *cp = getenv("KARIDNS_TEST_COLD_PCT");
    if (cp && *cp) atomic_store_explicit(&store_test_cold_pct, (uint32_t)strtoul(cp, NULL, 10), memory_order_relaxed);
    const char *cw = getenv("KARIDNS_TEST_COLD_WALK_US");      /* (... and walks that take this long: a ceiling of the walks that a short test can pass) */
    if (cw && *cw) g_test_cold_walk_us = (uint32_t)strtoul(cw, NULL, 10);
    const char *ms = getenv("KARIDNS_TEST_MINCORE_STALL_MS"), *me = getenv("KARIDNS_TEST_MINCORE_STALL_EVERY_MS");   /* (... and mincore calls held as by a busy pmap mutex: flake 103) */
    if (me && *me) atomic_store_explicit(&store_test_mincore_stall_every_ms, (uint32_t)strtoul(me, NULL, 10), memory_order_relaxed);
    if (ms && *ms) atomic_store_explicit(&store_test_mincore_stall_ms, (uint32_t)strtoul(ms, NULL, 10), memory_order_relaxed);
    const char *ba = getenv("KARIDNS_TEST_BG_ATTACH_US");      /* (... and background attaches that take this long: their requests stay pending, plan A C8) */
    if (ba && *ba) g_test_bg_attach_us = (uint32_t)strtoul(ba, NULL, 10);
  }
#endif
  o.mem_limit = dbreg_cache_limit();                        /* (0.7: the index delta of a first fill and the build of ix / sx stay within an eighth of memory-limit.  At the first start the limit is not
                                                             * resolved yet (0): db_ingest_start() gives it to the store at once, db_store_mem_limit_sync(); the cache thread follows a reload) */
  store_t *st = NULL;
  bool quarantined = false;
  char why[NAME_MAX + 256] = "";                             /* why there is no store, when the errno does not say it */
  int r = store_open(g_dir.dirfd, &o, &st);
  if (r == -EBADMSG) {                                       /* damaged or of another format: it is moved aside and made again (the database refills it; the secondaries' copies are lost, W3) */
    syslog(LOG_WARNING, "[Store] (store.open) the store in the directory cannot be opened (damaged or of another format); it is moved aside and made again%s", dbz ? " from the database" : "");
    char qw[NAME_MAX + 100];
    if (store_quarantine(g_dir.dirfd, qw, sizeof(qw)) < 0) {  /* (once: a store that stays unusable is said below with the reason, and the server goes on without it) */
      snprintf(why, sizeof(why), "it is damaged and cannot be moved aside (%s): correct that by hand (move or remove the file) and restart", qw);
    } else {                                                 /* (it returns the number of files it moved: before 0.7 this compared with 0, and a quarantine that moved files never reopened) */
      quarantined = true;
      r = store_open(g_dir.dirfd, &o, &st);
      if (r != 0) snprintf(why, sizeof(why), "%s, also after its files were moved aside", strerror(-r));
    }
  }
  if (r != 0 || !st) {
    syslog(LOG_ERR, "[Store] (store.open) cannot open the store: %s; %s", why[0] ? why : strerror(-r), dbz ? "the zones are read from the database only" : "the secondary zones are kept in memory only");
    xfr_store_core_off();
    return NULL;
  }
#if defined(__FreeBSD__)
  {
    /* design 2.1: lookup, create, read, write, seek (pread / pwrite), mmap, fsync, ftruncate, fstat, fstatfs, unlinkat; files opened beneath it get these rights */
    cap_rights_t rights;
    cap_rights_init(&rights, CAP_LOOKUP, CAP_CREATE, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_MMAP_RW, CAP_FSYNC, CAP_FTRUNCATE, CAP_FSTAT,
                    CAP_FSTATFS, CAP_UNLINKAT);
    if (cap_rights_limit(g_dir.dirfd, &rights) != 0 && errno != ENOSYS) {
      /* review 2026-11-23 A-L2: it used to go on with the directory's full rights (create, write, mmap and unlink beneath it, the strongest descriptor in the
       * sandbox).  Every descriptor of its kind is fail-closed: the start is refused (db_store_start() false: the Backend stops) */
      syslog(LOG_CRIT, "[Store] (start.sandbox) cannot limit the rights of the store directory: %s; the start is refused", strerror(errno));
      (void)store_close(st);
      *refused = true;
      return NULL;
    }
  }
#endif
  store_open_segments(st);                                   /* (0.7 fix 7: the worker's attach looks at pages of segments that are open) */
  store_set_ck_slow_fn(st, park_fg_waiting);                /* (0.7 first-fill latency, W2: a bulk checkpoint writes slowly while attaches of queries wait; plan A C8: only those a query waits for, not the engine's background ones) */
  set_load(g_dir.dirfd);                                     /* the settings texts: a zone that is not in memory is answered and attached with them */
  store_stats_t ss;
  store_stats(st, &ss);
  *made_out = !ss.recovery.created ? NULL : quarantined ? "" : " (first use)";     /* (quarantined, or store.new was said: "first use" would contradict that line) */
  if (ss.recovery.created && !quarantined) {
    /* 0.8: a store that is made anew looks the same whether this is the first start or its file system is not mounted: the server has no memory of a store but the store.  So it is said at every
     * such start when something relies on the store: secondaries whose copies it keeps (counted before the restore thread runs, which clears their marks), or a database block with a directory
     * the operator named (the default directory is used when it can be, a NOTICE says so) */
    bool dflt = false;
    const char *dpath = db_store_dir_cfg(cfg, &dflt, NULL);
    const uint64_t nsec = atomic_load_explicit(&g_xfr_pending, memory_order_relaxed);
    char sec[128] = "";
    if (nsec > 0) snprintf(sec, sizeof(sec), "%" PRIu64 " secondary zone(s) of the configuration start without a stored copy", nsec);
    if (nsec > 0 || (dbz && !dflt)) {
      *made_out = "";
      syslog(LOG_WARNING, "[Store] (store.new) the zone store in %s is new and empty: %s%s%s. This is normal at the first start; if there was a store before, stop the server and check that its file system is "
             "mounted and that the directory was not removed or renamed", dpath ? dpath : "?", sec, nsec > 0 && dbz ? ", and " : "", dbz ? "every zone of the database is read and stored (a first fill)" : "");
    }
  }
  /* D8: the reserved view before the views of the database, so that 32 of those and the reserved one never meet silently */
  (void)xfr_store_core_start(st, quarantined);
  atomic_store(&G.st, st);
  store_status_bind(st);
  store_status_set_extra_fn(extra_status_cb);
  store_status_set_xfr_fn(xfr_status_cb);
  (void)pthread_once(&g_wcv_once, wcv_init);
  G.wstop = false;
  if (pthread_create(&G.wthr, NULL, ticker_thread, NULL) == 0) G.wthr_started = true;
  else syslog(LOG_ERR, "[Store] the store's ticker thread cannot be started; the writers make the due commits and checkpoints");
  return st;
}

/* 0.7 first-fill latency: the unlogged first fill (store_bulk_begin()) of a store that is empty is begun when the store opens for a database, before any query is served.  Before, it began with
 * the first pass, and only while the store held no zone record: under queries from the start the lookups of the first seconds record zones (db_recon_lookup()) before the pass begins, and the
 * whole fill ran logged (the 8-CPU Xeon test server, PostgreSQL 10M zones under 2500 queries a second: 2.5 GB of journal, about 45 checkpoints of up to 33 s, and the attaches of queries stalled in them).  A crash goes
 * back to the checkpoint that began it, as for any unlogged fill: what came after (the zones the lookups recorded too) is read again (store_bulk_cut()).  It ends as a fill begun by a pass does
 * (bulk_end_check()), at a clean stop it is kept for the next start, and when no pass begins in BULK_EARLY_MAX_MS (no loader comes, the database cannot be read) it is given up and the store
 * keeps its journal.  Not with secondaries whose copies the store keeps (nondb_writers): a copy written in an unlogged fill would not be durable (dns_xfr_store.c ends the fill before it writes
 * one, xs_unbulk(), so a copy is never written half; it is transferred again after a crash). */
#ifdef KARIDNS_UNIT_TEST
_Atomic bool db_store_test_no_early_bulk;                  /* (tests of other things on an empty store, written without passes: the store keeps its journal from the start) */
#endif
static void bulk_begin_early(store_t *st) {
  if (atomic_load_explicit(&G.nondb_writers, memory_order_relaxed)) return;
#ifdef KARIDNS_UNIT_TEST
  if (atomic_load_explicit(&db_store_test_no_early_bulk, memory_order_relaxed)) return;
#endif
  /* (a fill that a stop left before its passes ended goes on, and is given up the same way when no pass comes) */
  if (store_bulk(st) == 1 || (!store_bulk(st) && store_bulk_begin(st) == 0)) atomic_store_explicit(&G.bulk_early_ms, dns_mono_ns() / 1000000, memory_order_relaxed);
}

bool db_store_ck_running(void) { return store_ck_running(atomic_load_explicit(&G.st, memory_order_acquire)); }
bool db_store_no_changes(char *buf, size_t cap) {
  const store_t *const st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int64_t ms = store_start_running_ms(st);
  if (ms >= 1000) snprintf(buf, cap, "the zone store takes no changes yet: the checkpoint of its start has run for %lld s (is its disk slow?)", (long long)(ms / 1000));
  else if (store_journal_failed(st)) snprintf(buf, cap, "the zone store takes no changes: a write to its disk failed; see to the disk and restart the server");
  else return false;
  return true;
}
bool db_store_full(void) { return store_space_degraded(atomic_load_explicit(&G.st, memory_order_acquire)); }

/* a loader without the store protocol makes no pass (its startup batch installs the zones as before 0.7): the fill begun at the start is ended, and the end is on disk before the batch writes */
void db_store_bulk_early_cancel(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st || !atomic_load_explicit(&G.bulk_early_ms, memory_order_relaxed) || store_bulk(st) != 1) return;
  atomic_store_explicit(&G.bulk_early_ms, 0, memory_order_relaxed);
  (void)store_bulk_end(st, STORE_BULK_END_WAIT);
}

static bool store_start(const server_config_t *cfg) {
  atomic_store_explicit(&g_sec_came, 0, memory_order_release);
  g_scan_out = 0;                                            /* (no ingest thread yet) */
  if (g_dir.dirfd < 0) {                                     /* (no store: the secondaries made restore-pending by the initial load run without a restore) */
    xfr_store_core_off();
    return true;
  }
  const char *made = NULL;                                   /* the store was made anew: what the lines below add (core_start()) */
  bool refused = false;
  store_t *st = core_start(cfg, &made, &refused);
  if (refused) return false;
  if (st && cfg->database.enabled && !xfr_store_active()) xfr_store_undo_kept(st);      /* (no restore thread looks at them) */
  {                                                          /* (0.7: secondaries whose copies this store keeps: a first fill keeps its journal, db_recon_begin()) */
    bool sec = xfr_store_active() && cfg_has_replicate(cfg);
    for (const view_config_t *v = cfg->views; v && !sec && xfr_store_active(); v = v->next)
      for (const zone_config_t *z = v->zones; z && !sec; z = z->next) sec = zone_kind_from_type(z->type) == ZONE_KIND_SECONDARY;
    atomic_store_explicit(&G.nondb_writers, sec, memory_order_relaxed);
  }
  if (!st || !cfg->database.enabled) {
    if (st) {
      syslog(LOG_NOTICE, "[Store] the zone store is on for the copies of the secondary zones (no database block)%s%s", made ? ": created" : "", made ? made : "");
      /* (0.7: a first fill that a stop cut off, with no database left to finish it: the store keeps its journal again.  A fill that a crash cut off keeps SBF_BULK_CUT: the next start with the
       * database drops the cursors then, store_bulk_cut()) */
      if (store_bulk(st)) (void)store_bulk_end(st, 0);
    }
    return true;
  }
  const bool bulk_cut = store_bulk_cut(st);                  /* (0.7: an unlogged first fill was cut off by a crash, at this open or before one with no database block: the cursors are dropped below) */
  const database_config_t *db = &cfg->database;
  if (!G.wthr_started) return false;                         /* (the ticker keeps the store's time for the database zones: a start without it is refused, as before) */
  const int xvid = xfr_store_vid();
  for (const view_config_t *v = cfg->views; v; v = v->next) {
    if (!v->name) continue;
    if (v->database_none) continue;                                  /* (its records wait for the time when the line is gone.  Of which database they are is not looked at: the configuration does not say it now, a view with a source of its own lost that line with this one) */
    int vid = store_view_add(st, v->name);
    if (vid < 0) {
      syslog(LOG_ERR, "[Store] no room for view '%s' in the store (%d at most); its zones are read from the database only", v->name, STORE_MAX_VIEWS);
      continue;
    }
    uint8_t want[32], have[STORE_IDENT_MAX];
    size_t hl = 0;
    bool valid = false;
    uint64_t cursor = 0;
    view_identity(db, v, want);
    {
      uint64_t id8;
      memcpy(&id8, want, DBS_CFGID);
      atomic_store_explicit(&G.cfgid[vid], id8, memory_order_relaxed);
    }
    {                                                                   /* (what the last run of the server left: db_store_list_half()) */
      bool half = false;
      uint64_t is = 0;
      if (store_get_cursor(st, (uint16_t)(STORE_MAX_VIEWS + vid), &half, &is, NULL, NULL) == 0 && half && is) atomic_fetch_or(&G.list_half, 1u << vid);
    }

    /* the identity kept with the cursor: the first DBS_CFGID bytes are the hash of the view's configuration (an older store has the whole hash: its first bytes are the same), the rest
     * is the loader's identity of its database (db_recon_cursor_put()) */
    if (store_get_cursor(st, (uint16_t)vid, &valid, &cursor, have, &hl) != 0 || !valid || hl < DBS_CFGID || memcmp(have, want, DBS_CFGID) != 0) {
      purge_view(st, vid);
      (void)store_set_cursor(st, (uint16_t)vid, 0, want, DBS_CFGID);
      if (vid < 32) atomic_fetch_or(&G.dir_pending, 1u << vid);          /* (the store has no list of this view's zones: a first fill; a pass has to make it) */
    } else if ((bulk_cut || hl <= DBS_CFGID) && vid < 32) {
      /* (its cursor is dropped below; or it holds the configuration's part only: no complete pass made a cursor since the first fill began (a stop or a crash cut the pass off), and the loader
       * lists every zone again, db_recon_cursor_get().  Until the pass is over a zone the store does not name is looked up by name) */
      atomic_fetch_or(&G.dir_pending, 1u << vid);
    }
  }
  if (bulk_cut) {
    /* The store went back to the last bulk checkpoint of a first fill: a cursor may already be past zones that the rebuild had to drop, so the cursor of every view the store holds is
     * dropped, the configured ones and the others (a view that comes back later must not trust it either); the configuration's part stays, as for a held view, and the loader lists every zone
     * again (THE BULK FILL in dns_store.c).  The marker goes only when every drop was recorded: a drop that failed is made again at the next start. */
    bool dropped = true;
    for (uint32_t vid = 0; vid < STORE_MAX_VIEWS && store_view_name(st, (int)vid); vid++) {
      if ((int)vid == xvid) continue;
      uint8_t have[STORE_IDENT_MAX];
      size_t hl = 0;
      bool valid = false;
      uint64_t cursor = 0;
      if (store_get_cursor(st, (uint16_t)vid, &valid, &cursor, have, &hl) != 0 || !valid || hl <= DBS_CFGID) continue;      /* (no cursor of the loader in it) */
      const int cr = store_set_cursor(st, (uint16_t)vid, 0, have, DBS_CFGID);
      if (cr < 0) {
        dropped = false;
        syslog(LOG_ERR, "[Store] view '%s': its cursor could not be dropped after the first fill was cut off (%s); the next start drops it", store_view_name(st, (int)vid), strerror(-cr));
      }
    }
    if (dropped) store_bulk_cut_done(st);                    /* (the marker goes with the next checkpoint, which holds the dropped cursors) */
  }
  for (int vid = 0; vid < STORE_MAX_VIEWS; vid++)
    if (vid != xvid) dmax_refresh(st, vid);                  /* (2.2: the reserved view is no directory of the query path) */
  bulk_begin_early(st);
  atomic_fetch_add(&G.view_gen, 1);
  store_status_set_attached_fn(attached_fn);
  store_status_set_zdetail_fn(zdetail_fn);
  store_status_set_attached_count_fn(attached_count_fn);
  store_status_set_recon_fn(recon_status_cb);
  dbreg_err_set_sink(&g_err_sink);                           /* design 6.7: the rejection texts of zones that have a record go to err.ring */
  dbreg_set_evict_hook(evict_hook);
#if defined(__FreeBSD__)
  G.akq = kqueue();
  if (G.akq >= 0) {
    struct kevent ev;
    EV_SET(&ev, PARK_ATTACH_IDENT, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(G.akq, &ev, 1, NULL, 0, NULL) != 0) {
      close(G.akq);
      G.akq = -1;
    }
  }
  if (G.akq < 0) {
    syslog(LOG_ERR, "[Store] no kqueue for the attach threads; zones are read from the database only");
    return true;
  }
  park_attach_set_notify(G.akq);
#endif
  int n = db->store_threads ? (int)db->store_threads : KARIDNS_DB_STORE_THREADS_DEFAULT;
  if (n > DBS_MAX_ATTACH_THREADS) n = DBS_MAX_ATTACH_THREADS;
  atomic_store(&G.astop, false);
  att_prep_stop(false);
  for (int i = 0; i < n; i++) {
    atomic_store(&G.att_arena[G.nathr], 0);
    if (pthread_create(&G.athr[G.nathr], NULL, attach_thread, (void *)(uintptr_t)G.nathr) != 0) break;
    dns_thread_set_namef(G.athr[G.nathr], "kd-attach", (unsigned)G.nathr);
    G.nathr++;
  }
  if (G.nathr == 0) {
    syslog(LOG_ERR, "[Store] no attach thread could be started; zones are read from the database only");
    return true;
  }
  park_attach_set_threads((uint32_t)G.nathr);
  atomic_store(&G.attach_on, true);
  /* 0.7 fix 7: the worker attaches a zone whose image is in the page cache; only the MAP mode has a page cache to ask (COPY reads with pread) */
  {
    store_stats_t ms;
    store_stats(st, &ms);
    atomic_store(&G.wa_on, ms.mode == STORE_MODE_MAP);
  }
  /* 0.7 fix 8: the list of the zones that were in memory at the last clean stop (db_store_hot_start() attaches them) */
  G.hot_on = db->store_hot_list;
  atomic_store(&G.hot_state, db->store_hot_list ? DBS_HOT_NONE : DBS_HOT_OFF);
  if (db->store_hot_list) {
    size_t hn = 0;
    uint32_t *hids = NULL;
    const int hr = store_hot_read(st, &hids, &hn);
    if (hr == 0 && hn > 0) {
      G.hot_ids = hids;
      G.hot_n = hn;
      atomic_store(&G.hot_listed, hn);
      syslog(LOG_NOTICE, "[Store] hot.list: %zu zone(s) were in memory at the last clean stop; they are attached in the background, after the queries", hn);
    } else if (hr != 0 && hr != -ENOENT) {
      syslog(LOG_WARNING, "[Store] hot.list is not used (%s)", hr == -EBADMSG ? "damaged, or the list of another store" : strerror(-hr));
    }
  }
  atomic_store_explicit(&g_dbdir, &g_ops, memory_order_release);         /* from here the store is the directory of the database zones (zref_find_suffix()) */
  store_stats_t ss;
  store_stats(st, &ss);
  syslog(LOG_NOTICE, "[Store] the zone store is on: %s mode, %llu zone(s) stored, %llu known, %d attach thread(s)%s", ss.mode == STORE_MODE_MAP ? "map" : "copy",
         (unsigned long long)ss.zones_stored, (unsigned long long)ss.zones_known, G.nathr, ss.recovery.was_clean ? "" : ", the last stop was not clean");
  if (made) {
    bool dflt = false;
    struct stat dst;
    const char *dpath = db_store_dir_cfg(cfg, &dflt, NULL);         /* (the directory the Frontend opened: options { zone-store } too, not only database { store }) */
    const unsigned dmode = fstat(g_dir.dirfd, &dst) == 0 ? (unsigned)(dst.st_mode & 0777) : 0;
    syslog(LOG_NOTICE, "[Store] the zone store was created%s in %s%s: directory mode %04o (the user the server runs as), %s mode; it is the directory of the database zones: it keeps the zone images, and a zone that is not in memory costs no heap (about as much disk as the zones take in memory; it can be deleted while the server is stopped); `store none;` in the database block turns it off", made, dpath ? dpath : "?",
           dflt ? " (the default directory)" : "", dmode, ss.mode == STORE_MODE_MAP ? "map" : "copy");
  }
  return true;
}

bool db_store_start(const server_config_t *cfg) {
  if (!cfg) return true;
  if (!store_start(cfg)) return false;
  xfr_store_replicas_start(cfg);                             /* 0.8 B3: now it is known which names the database has */
  return true;
}

void db_store_stop(void) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  if (!st) return;
  /* (0.7: the time of each part of the stop: the Manager kills a Backend that has not ended in SHUTDOWN_KILL_MS, and a kill before the clean checkpoint is a crash of the store (an unlogged first
   * fill goes back to its last bulk checkpoint; run_db_store_test 2026-11-25: a stop of 10.1 s and an empty store at the next start).  Said when the stop takes a second or more) */
  const int64_t t0 = dns_mono_ns();
  store_stop_commits(st);                                     /* (0.8: with an fsync() of seconds the clean checkpoint below waited for one commit after the other of the batches and bodies that still came) */
  xfr_store_stop();                                           /* 0.7 (secondary store 10): the restore thread first */
  pthread_mutex_lock(&G_hot_mu);
  atomic_store(&G.hstop, true);                               /* 0.7 fix 8: the background attach of hot.list ends first */
  for (int i = 0; G.hthr_started && i < G.hot_nstarted; i++) pthread_join(G.hthr[i], NULL);
  G.hthr_started = false;
  G.hot_nstarted = 0;
  free(G.hot_ids);
  G.hot_ids = NULL;
  G.hot_n = 0;
  pthread_mutex_unlock(&G_hot_mu);
  att_prep_stop(true);                                        /* 0.7 M4: no growth of the attach table is started from here on */
  atomic_store(&G.attach_on, false);
  atomic_store(&G.astop, true);
#if defined(__FreeBSD__)
  if (G.akq >= 0) {
    struct kevent t;
    EV_SET(&t, PARK_ATTACH_IDENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    (void)kevent(G.akq, &t, 1, NULL, 0, NULL);
  }
#endif
  for (int i = 0; i < G.nathr; i++) pthread_join(G.athr[i], NULL);
  G.nathr = 0;
  park_attach_set_threads(0);
  const int64_t t1 = dns_mono_ns();
  att_prep_wait();                                            /* (the threads that register zones are gone: the growth that was in progress is done before the store goes) */
  (void)rcu_writer_wait_until_safe(rcu_writer_advance_epoch(), 5000);          /* (the staged elements that were registered are freed when the readers that may have found them have left) */
  stgr_run(false);
  (void)pthread_once(&g_wcv_once, wcv_init);
  pthread_mutex_lock(&G.wlock);
  G.wstop = true;
  pthread_cond_broadcast(&G.wcv);
  pthread_mutex_unlock(&G.wlock);
  if (G.wthr_started) pthread_join(G.wthr, NULL);
  G.wthr_started = false;
  const int64_t t2 = dns_mono_ns();
  /* a clean stop: the flag says so on disk, so the next start does not log an unclean stop and (after a reboot) does not rebuild the tables.  The store stays open, as
   * workers may still look; a write after this (a straggler) clears the flag again before it changes anything.  First: the Manager's kill (SHUTDOWN_KILL_MS) must not come
   * before it. */
  int r = store_checkpoint_clean(st);
  if (r < 0) syslog(LOG_WARNING, "[Store] the clean checkpoint at the stop failed: %s; the next start recovers from the journal", strerror(-r));
  const int64_t t3 = dns_mono_ns();
  if (G.hot_on) hot_write(st);                                /* 0.7 fix 8: what is in memory, the most used first, for the next start (the attach threads are gone: nothing registers a zone meanwhile); a hint, written with no fsync (store_hot_write()) */
  const int64_t t4 = dns_mono_ns();
  if (t4 - t0 >= 1000000000ll)
    syslog(LOG_NOTICE, "[Store] the stop took %lld ms: the attach threads %lld ms, the ticker %lld ms, the clean checkpoint %lld ms, hot.list %lld ms", (long long)((t4 - t0) / 1000000),
           (long long)((t1 - t0) / 1000000), (long long)((t2 - t1) / 1000000), (long long)((t3 - t2) / 1000000), (long long)((t4 - t3) / 1000000));
}

/* ------------------------------------------------------------------------------------------------------------- */
/* 0.8 B3: the zones of the store for the feeds                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

bool db_store_view_ident(const char *view, uint64_t *id) {
  uint8_t want[32];
  if (!view_identity_now(view, want, NULL)) return false;
  memcpy(id, want, sizeof(*id));
  return true;
}

const char *db_store_list_state(const char *view) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = st ? store_view_id(st, view) : -1;
  uint64_t id;
  if (!db_store_view_ident(view, &id)) return "the view takes no zones from the database now";
  if (vid < 0 || vid >= 32) return "the zone store has no list of the view's zones yet";
  pthread_mutex_lock(&G.ident_mu);
  const bool other = atomic_load_explicit(&G.cfgid[vid], memory_order_relaxed) != id || G.mixed[vid] || source_before_locked(vid);
  pthread_mutex_unlock(&G.ident_mu);
  if (other) return "the view has got another source, and not all of its zones are listed yet";
  const bool half = atomic_load_explicit(&G.list_half, memory_order_acquire) >> vid & 1;
  if (!half && !db_store_view_pending(vid)) return NULL;
  const uint32_t n = atomic_load(&G.list_noname[vid]);
  if (n) {
    static _Thread_local char why[120];
    snprintf(why, sizeof(why), "the name of %u%s domain%s in the database cannot be read, so nobody knows which zones have changed", n, n >= KDB_NONAME_MAX ? " or more" : "", n == 1 ? "" : "s");
    return why;
  }
  return half ? "not all changes of the database are recorded yet" : "the list of the database's zones is not complete yet";
}

static void feed_of(const store_zone_t *z, db_store_feed_t *out) {
  const bool change = (z->flags & STORE_F_KIND_CHG) != 0, other = (z->flags & STORE_F_NONSTORE) != 0;
  snprintf(out->name, sizeof(out->name), "%s.", z->name);
  out->there = other != change ? -1 : !other && z->state == STORE_STATE_STORED;      /* (a primary that is to be a secondary is none any more; a secondary that is to be a primary has no data yet) */
  out->key = out->there == 1 ? dbreg_feed_key(z->digest) : z->flags & STORE_F_REJECTED_NEW ? DBREG_FEED_NEVER : 0;
  out->loc = z->loc;
  out->settings = z->settings;
}

/* the zones without a record come behind the others: the next one from the pseudo zone id *cursor on.  Its data is in memory or nowhere, so what is said here is said of one that is not in memory */
static void un_feed(const un_zone_t *u, db_store_feed_t *out) {
  size_t n = 0;
  for (; u->name[n] && n < sizeof(out->name) - 1; n++) out->name[n] = (char)(u->name[n] >= 'A' && u->name[n] <= 'Z' ? u->name[n] | 0x20 : u->name[n]);
  out->name[n] = '\0';
  out->there = u->np ? -1 : 0;
  out->key = u->held ? DBREG_FEED_NEVER : 0;
  out->loc = 0;
  out->settings = 0;
}
static int un_feed_next(const char *view, uint32_t *cursor, db_store_feed_t *out) {
  const un_zone_t *next = NULL;
  rc_lock();
  for (size_t i = 0; i < RC.un_n; i++) {
    const un_zone_t *const u = &RC.un[i];
    if (!u->np && strcasecmp(u->view, view) == 0 && UN_ZID_BASE + u->id >= *cursor && (!next || u->id < next->id)) next = u;
  }
  if (next) {
    un_feed(next, out);
    *cursor = UN_ZID_BASE + next->id + 1;
  }
  rc_unlock();
  return next != NULL;
}

int db_store_feed_next(const char *view, uint32_t *cursor, db_store_feed_t *out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  const int vid = st ? store_view_id(st, view) : -1;
  store_zone_t z;
  int r = vid < 0 ? 0 : 1;
  out->there = -1;
  if (r && *cursor >= UN_ZID_BASE) return un_feed_next(view, cursor, out);
  while (r > 0 && out->there < 0) {
    store_read_lock();
    for (int n = 0; n < 256 && out->there < 0 && (r = store_iter(st, cursor, &z)) > 0; n++)      /* (not longer in one read section) */
      if (z.view == (uint16_t)vid) feed_of(&z, out);
    store_read_unlock();
  }
  if (r || vid < 0) return r;
  *cursor = UN_ZID_BASE;
  return un_feed_next(view, cursor, out);
}

bool db_store_feed_one(const char *view, const char *zone, db_store_feed_t *out) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_zone_t z;
  if (st && !db_store_name_ok(zone)) {
    rc_lock();
    const int i = un_find_locked(view, 0, zone);
    if (i >= 0) un_feed(&RC.un[i], out);
    rc_unlock();
    return i >= 0;
  }
  if (!st || !ho_look(st, view, zone, &z)) return false;
  feed_of(&z, out);
  return true;
}

int db_store_feed_body(const char *view, const char *zone, store_img_t *img) {
  store_t *st = atomic_load_explicit(&G.st, memory_order_acquire);
  store_zone_t z;
  char why[96];
  if (!st || !ho_look(st, view, zone, &z)) return -ENOENT;
  store_read_lock();
  const int r = store_image_read(st, z.zid, img);
  store_read_unlock();
  if (r != 0) return r;
  const zone_image_t *const zi = img->data;
  if (img->len >= sizeof(*zi) && ((uintptr_t)img->data & 7u) == 0 && zi->magic == ZONE_IMAGE_MAGIC && zi->version == ZONE_IMAGE_VERSION && zi->total_size == img->len) {
    int v = zone_image_validate(img->data, img->len, why, sizeof(why));
    const uint32_t apex = v == 0 ? zone_image_find_name(zi, zone) : ZONE_IMAGE_NONE;
    if (apex != ZONE_IMAGE_NONE && apex == zi->apex_name) {      /* (the zone id may have got another zone meanwhile) */
      const zone_image_policy_t pol = { zone, z.serial, UINT64_MAX, 0, 0, 0, true, (zi->flags & ZONE_IMAGE_F_TINYDNS) != 0, false };
      if ((v = zone_image_check_policy(img->data, img->len, &pol, why, sizeof(why))) == 0) return 0;      /* (as an attach: what an older version stored and this one refuses is given to nobody) */
    }
    if (v == -2) {
      db_store_feed_release(img);
      return -ENOMEM;
    }
  }
  db_store_feed_release(img);
  return -EBADMSG;                                          /* (an attach says it in the log, and has the zone read again) */
}

void db_store_feed_release(store_img_t *img) { store_img_release(atomic_load_explicit(&G.st, memory_order_acquire), img); }
