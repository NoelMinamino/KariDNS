#ifndef DNS_STORE_H
#define DNS_STORE_H

/*
 * dns_store - the zone store of KariDNS 0.7 (this is WP1 of the schedule).
 *
 * The store is a directory of files (the Frontend opens it and hands the directory fd to the Backend; everything below is
 * `openat`, `pread`, `pwrite`, `mmap` on files beneath that fd):
 *   super.a / super.b   the superblock, two copies written alternately (newer valid one wins)
 *   zt.1 zc.1 nx.1      zone table (64 B per zone, hot part), zone table (64 B, cold part), long names; grow in place
 *   ix.<g>  sx.<g>      name index (view, name) -> zid and source index (source, domain id, view) -> zid; a new generation
 *                       file replaces them when they have to grow
 *   seg.<n>             image segments: append-only records (64 B header + name + image), checksummed
 *   jrn.<g>             the redo journal (see the long comment at the top of dns_store.c)
 *
 * What a caller has to know:
 *
 *  Threads.  One writer thread at a time (every writer function takes the store's writer mutex, so a second thread is safe but
 *  serialised); any number of lock-free readers.  No writer call waits for the disk inside the mutex (0.7 fix A): the fsync of the
 *  journal and the segments (the commit), the msync of the tables (the checkpoint) and the build of a bigger index run outside it, on the
 *  store's flusher thread and on a thread of its own for a growth (both started by the store; see the comment at the top of dns_store.c).  Reader functions (store_find, store_find_source, store_zone_get,
 *  store_image_read, store_iter) must be called inside an RCU read section of the project's epoch RCU (dns_epoch_rcu.h):
 *    - a worker thread is already in one while it handles a query (rcu_reader_enter / rcu_reader_exit with its worker_ctx_t);
 *    - any other thread (store threads, the control thread, tests) brackets the calls with store_read_lock() / store_read_unlock()
 *      (rcu_aux_read_lock / rcu_aux_read_unlock: they nest).
 *  The read section protects the index generation that a lookup walks: when a generation is replaced the old mapping is
 *  retired through rcu_writer_advance_epoch() and unmapped by the writer once rcu_writer_is_safe() says no reader can still be
 *  inside it (checked at every writer call and at close).  Do not call a writer function from inside a read section and wait
 *  for the grace period there.  store_close() waits (bounded) for the readers; stop them before closing.
 *  An image returned by store_image_read() in MAP mode points into the mapped segment; it stays valid until
 *  store_img_release() (a reference count on the segment), also after the read section ended.
 *
 *  Return values.  Functions return 0 / a count on success and a negative errno on failure (-EINVAL, -ENOENT, -EEXIST, -ENOSPC,
 *  -EFBIG, -EIO, -EBADMSG for damaged data).  Lookup functions
 *  return STORE_NONE when there is nothing.
 *
 *  Names.  A name is the canonical text of the registry key: lower case, no trailing dot, 0..255 octets.  The store folds ASCII
 *  A-Z to a-z on every call (a query name may come in mixed case) and keeps the folded form.  The zone id (zid, u32) is dense and
 *  recycled: a zid is only meaningful while the zone exists; store_zone_get() returns the name, so a caller that kept a zid
 *  over a delete can tell that it was reused.
 *
 *  Capsicum.  Everything is done through the directory fd: openat (O_CREAT, O_TRUNC; O_RESOLVE_BENEATH when available), pread, pwrite,
 *  pwritev, mmap (rw shared for the tables, ro for segments), msync, madvise, mincore, fsync, fsync, ftruncate, posix_fallocate, fstat, fstatfs,
 *  unlinkat (the cleaner removes segments, the open removes old generations and the scratch files of the index delta and of the builder by name); renameat and mkdirat (and readdir) only in store_quarantine(), which the Frontend runs before it hands the fd over.
 *  The store starts a detached thread for the zt read-ahead after the open, the flusher thread (commits and checkpoints) and, while an index
 *  grows, a detached thread that builds the bigger index (0.7: with the file builder), and during a pass of an unlogged first fill the spill thread of its index delta
 *  (its runs: files ixr.N mapped read only); store_close() waits for all of them.
 *  So the rights to limit the fd to: CAP_LOOKUP, CAP_CREATE, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_MMAP_RW, CAP_FSYNC, CAP_FTRUNCATE,
 *  CAP_FALLOCATE, CAP_FSTAT, CAP_FSTATFS, CAP_UNLINKAT.  The boot id (opts.boot_id) must be passed in: sysctl is not available there.
 *
 *  Durability.  A writer call is applied and visible to readers when it returns (0.7: and to readers before its journal record is in the kernel: the record is written after
 *  the writer mutex, see "The journal ring" in dns_store.c; a kill -9 in that window loses the change, which the call had not returned yet).  It is recoverable after kill -9 at once; it
 *  is durable against power loss after the next commit: store_commit() (a "batch end"), the periodic commit of the policy in
 *  store_opts_t (every sync_interval_ms, made by the flusher thread), or a checkpoint.  A commit that fails in the background is
 *  counted (write_errors, STORE_ST_DEGRADED_NOSPC for a full disk) and tried again; store_commit() and STORE_SYNC_EVERY return its error.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define STORE_NONE            0xFFFFFFFFu   /* "no zone" for zids */
#define STORE_FORMAT_VERSION  1u
#define STORE_MAX_VIEWS       32            /* store view ids 0..31 */
#define STORE_VIEW_NAME_MAX   63
#define STORE_MAX_SOURCES     64            /* source ids 0..63 (cursor table) */
#define STORE_IDENT_MAX       64            /* database identity bytes kept with a cursor */
#define STORE_NAME_MAX        255
#define STORE_DIGEST_LEN      32
#define STORE_MAX_SEGS        1024
#define STORE_IMAGE_ALIGN     16            /* image data (MAP or COPY) is aligned to this */

/* zone states (zt.state) */
enum { STORE_STATE_FREE = 0, STORE_STATE_KNOWN = 1, STORE_STATE_STORED = 2 };

/* zt.flags (the store keeps them for the caller; it counts only REJECTED_NEW) */
#define STORE_F_PRESIGNED     0x0001u
#define STORE_F_ALIAS         0x0002u
#define STORE_F_WILDCARD      0x0004u
#define STORE_F_NOTIFY_DUE    0x0008u
#define STORE_F_REJECTED_NEW  0x0010u
#define STORE_F_UPDATED_PIN   0x0020u
#define STORE_F_NONSTORE      0x0040u   /* 0.7 WP7b: a secondary or catalog zone of the database: the record only remembers the zone for the reconcile (it is a heap zone, never stored; after a start, until the loader has sent the secondaries, a query that finds only the record finds a zone that is not ready) */
#define STORE_F_STALE         0x0080u   /* 0.7 WP7b: the database has another version of the zone than the image (the record's stamp is the wanted one): the body is fetched in the background; the image keeps serving meanwhile */
#define STORE_F_XFR           0x0100u   /* 0.7: a secondary's copy (the reserved view `_karidns-xfr`); the digest is the secondary state (dns_xfr_store.h) */
#define STORE_F_SIGNER_HELD   0x0200u   /* 0.7: signer-wait: the database has another version (the record's stamp) that waits for karidns-signer; the image keeps serving and the body is not asked for until the loader releases the zone, or a loader connects again (dns_db_store.c) */
#define STORE_F_KIND_CHG      0x0800u   /* 0.7: the database wants the other kind than STORE_F_NONSTORE says, and the change is not made yet: a primary with its image that is to become a secondary and answers until then, or (with STORE_F_NONSTORE) a secondary that is to become a primary and answers until the primary's body is here (dns_db_store.c, "the order of the writes") */
#define STORE_F_REJ_LIMIT     0x1000u   /* 0.7: with STORE_F_REJECTED_NEW: refused over a limit of karidns.conf, not for what the version is: asked for once more when the configuration changes, and after a start (dbreg_reject_flags()) */
#define STORE_F_SIGNER_UNSIGNED 0x0400u /* 0.7: signer-wait: the version of the record came to be held for karidns-signer (KDB_EF_HOLD) but the Backend had no signed version of the zone to keep (no image, nothing in memory): it is served as it is (availability first) and said so (a WARNING, karictl dbstatus, store.recon.signer.unsigned); cleared by the next version that is not held (dns_db_store.c) */

#define STORE_F_IMG_OTHER     0x2000u   /* 0.8: the generation in the image's record header is of another count than the record's: the database was exchanged or set back (its generation of the zone went down, or it has none), so the two cannot be compared (db_store_served()); goes with the next image */

/* access mode of the images */
enum { STORE_MODE_AUTO = 0, STORE_MODE_MAP = 1, STORE_MODE_COPY = 2 };
/* journal sync policy */
enum {
  STORE_SYNC_BATCH = 0,   /* default: fsync at store_commit() and at least every sync_interval_ms */
  STORE_SYNC_EVERY = 1,   /* every writer call is committed before it returns */
  STORE_SYNC_NONE  = 2    /* only checkpoints and close sync (bulk loads, tests) */
};

/* store_stats_t.state bits */
#define STORE_ST_DEGRADED_NOSPC 0x1u  /* no room: the last write failed with ENOSPC / EFBIG / EDQUOT, or the store is degraded (new and changed zones are kept as records without an image, see store_put()); cleared by the next write that works, in the degraded state by the next image that is stored */
#define STORE_ST_REPAIRED       0x2u  /* the last open had to rebuild the derived tables */
/* 0.7, the journal ring: the state of the write of the journal (store_stats_t.journal_state) */
#define STORE_JOURNAL_OK        0     /* records are written as they come */
#define STORE_JOURNAL_NOSPACE   1     /* a write met ENOSPC: new records and every wait fail with -ENOSPC until the flusher's retry passes (the file system has room again) */
#define STORE_JOURNAL_FAILED    2     /* a write failed (EIO): the store takes no more records, writes no table page and no clean checkpoint; a restart replays the written prefix */
/* the eighth-of-an-octave histogram of times (0.7; store.lock.*_p*_us, store.attach / store.cold): 0 .. 7 us one each, then eight buckets per power of two up to 2^24 - 1 us, more */
#define STORE_FINE_BUCKETS 177
unsigned store_fine_bucket_us(uint64_t us);

typedef struct store store_t;

typedef struct store_opts {
  int      mode;                  /* STORE_MODE_AUTO (fstatfs f_fstypename "zfs" -> COPY, else MAP), MAP or COPY */
  bool     create;                /* create the store when the directory holds none */
  uint32_t max_zones;             /* address space reserved for zt / zc (records) = the most zones the store holds until the next start (`store-max-zones`); 0 = by the RAM (store_reserve_zones()).  Not a limit of the files: a start reserves at least twice what they hold. */
  uint64_t nx_max;                /* address space reserved for nx (bytes); 0 = 32 bytes for every zone of max_zones */
  uint64_t physmem;               /* the RAM in bytes that max_zones = 0 is derived from; 0 = hw.physmem (tests) */
  uint64_t seg_size;              /* nominal segment size (bytes); 0 = 256 MiB; the minimum is 64 KiB (tests) */
  uint64_t expected_zones;        /* pre-size the tables (first fill); 0 = grow on demand */
  int      sync_policy;           /* STORE_SYNC_* */
  uint32_t sync_interval_ms;      /* STORE_SYNC_BATCH: longest time a writer call stays uncommitted; 0 = 100 */
  uint32_t checkpoint_interval_ms;/* 0 = 30000 (D6); UINT32_MAX = only by journal size and explicit calls */
  uint64_t journal_max_bytes;     /* a checkpoint is forced when the journal reaches this size; 0 = 100 MiB (a replay of that is about a second) */
  uint64_t boot_id;               /* identifies this boot of the host (kern.boottime seconds); 0 = look it up, and if that is
                                   * not possible assume the worst.  After an unclean stop under a different boot id the open
                                   * rebuilds the derived tables after the replay (page cache lost -> pages may be ahead of the
                                   * journal); under the same boot id the journal replay alone is exact. */
  uint64_t hash_seed[2];          /* both 0 = random (created stores only); tests pin it */
  bool     force_rebuild;         /* rebuild ix / sx / free list / counters at open (tests, repair) */
  void   (*log)(void *ctx, int level, const char *msg);  /* optional: 3 = error, 4 = warning, 5 = notice, 6 = info, 7 = debug */
  void    *log_ctx;
  /* 0.7 WP9 (S6): the cleaner, the disk-full behaviour, the scrub.  Every field is "0 = the default". */
  bool     no_degrade;            /* a write that finds no room is refused (-ENOSPC) instead of being kept as a record without an image (KNOWN): tests */
  uint64_t reserve_bytes;         /* free bytes of the file system that only the cleaner may use: ordinary appends refuse (ENOSPC) below this; 0 = seg_size / 2, at least 256 KiB, at most 128 MiB */
  uint64_t compact_rate;          /* bytes per second the cleaner moves (a token bucket); 0 = 16 MiB; UINT64_MAX = no limit */
  uint32_t compact_min_dead_pct;  /* a segment is cleaned when at least this share of it is dead; 0 = 50 */
  uint64_t nx_reclaim_min;        /* dead bytes of long names that make the space worth reclaiming (and at least half of nx); 0 = 4 MiB */
  uint32_t scrub_interval_s;      /* seconds between the starts of two scrubs; 0 = a week, UINT32_MAX = never (karictl can still start one) */
  uint64_t scrub_rate;            /* bytes per second the scrub reads; 0 = 16 MiB */
  /* the structure check of an image (zone_image_validate()); the scrub calls it for every image it reads.  NULL = the checksum only.  0 valid, -2 out of memory (no verdict: the image
   * is not taken for damaged), anything else not valid */
  int    (*validate)(const void *image, size_t len, char *why, size_t whylen);
  /* 0.8: the open of a store that exists returns after the replay of the journal, and a thread makes the checkpoint that begins the session ("THE CHECKPOINT OF THE START" in dns_store.c): the store is read
   * at once, and the writers wait for its end.  false: the open makes it, as it always does for a store that is made, was rebuilt, or whose bulk fill goes on */
  bool     start_behind;
  bool     no_readahead;          /* do not start the thread that reads zt into memory after the open (tests) */
  bool     no_align;              /* do not place images at the record boundaries of the file system (`store-align no`; 0.7 attach-align: COPY mode on ZFS aligns by default) */
  /* The scrub and the cleaner make the zone of a damaged image KNOWN in the store; a zone that is attached in memory (MAP mode: its image is the mapped pages) keeps serving them.  The zone id is
   * queued under the writer mutex and handed to this function by the tick (and at the end of a scrub pass or a compact call) with no lock of the store held: ud is bad_image_ctx.  It returns 0 (done, or
   * nothing to do) or 1 (not now: asked again at the next tick, a bounded number of times).  NULL: nothing is queued. */
  int    (*bad_image)(uint32_t zid, void *ud);
  void    *bad_image_ctx;
  /* 0.7: the store was degraded (no room for images: new and changed zones were kept KNOWN) and room is back: the owner fetches the zones without an image again.  Called by the tick with no lock
   * of the store held, once for each end of the degraded state (store.space.room_again); ud is room_again_ctx.  NULL: nothing is called. */
  void   (*room_again)(void *ud);
  void    *room_again_ctx;
  /* 0.7, the bulk fill (store_bulk_begin()): a bulk checkpoint is made in the body fill when the segments have doubled since the last one and grew by at least bulk_ckpt_bytes (0 = 4 GiB),
   * or when bulk_ckpt_interval_ms passed since the last one and the segments grew (0 = 15 min).  Tests and the test build of the server set them. */
  uint64_t bulk_ckpt_bytes;
  uint32_t bulk_ckpt_interval_ms;
  /* 0.7: the bound of the private memory of the tables (store.tables.private_bytes, "The tables in private memory" in dns_store.c): a checkpoint is made when the private pages of the tables it
   * writes grew by this much since the last one gave its pages back (also during the manifest pass of a bulk fill), and every checkpoint maps the pages it wrote from their files again.
   * 0 = the RAM / 32 (physmem), at least 64 MiB and at most 1 GiB; UINT64_MAX = no checkpoint for it (the pages are still given back). */
  uint64_t tables_private_max;
  /* 0.7: the memory-limit the server applies (database { memory-limit }; 0 = none given): the index delta of a first fill and the builder of ix / sx stay within an eighth of it (with none given:
   * within tables_private_max).  store_set_mem_limit() changes it (a reload) */
  uint64_t mem_limit;
  /* 0.7: the file pages of the tables, the index generations and the delta's runs that the store keeps mapped are deactivated a slice at a time once they pass this (bytes; "THE RESIDENT
   * TABLES" in dns_store.c; `store-table-memory`); 0 = the RAM less the memory-limit and a quarter of the RAM */
  uint64_t table_mem;
} store_opts_t;

/* The zones the tables are reserved room for: `opt` (store-max-zones) when not 0, else the RAM (physmem / 256 bytes, a power of two, 1M .. 2^25; physmem 0 = unknown: 2^25). */
uint32_t store_reserve_zones(uint64_t physmem, uint32_t opt);

void store_set_mem_limit(store_t *s, uint64_t bytes);

/* defaults of every field above (mode AUTO, create false, ...) */
void store_opts_default(store_opts_t *o);

/* What the open found and did. */
typedef struct store_recovery {
  bool     created;               /* a new store was made */
  bool     was_clean;             /* the previous session ended with store_close() */
  bool     used_older_super;      /* the newer superblock copy was damaged */
  bool     rebuilt;               /* derived tables were rebuilt (see store_opts_t.boot_id) */
  uint32_t journals_read;         /* journal files read */
  uint64_t records_replayed;      /* journal records applied (LSN after the checkpoint) */
  uint64_t replay_from_lsn;
  uint64_t replay_to_lsn;
  bool     journal_torn;          /* the replay stopped at a torn or CRC-bad record (normal after kill -9 mid-write) */
  uint64_t rebuilt_zones;         /* live zones (KNOWN or STORED) the rebuild kept; free and dropped cells are not counted */
  uint64_t dropped_zones;         /* ... of which dropped (CRC, bounds, duplicate name) */
  uint64_t open_us;               /* time of the whole open */
  uint32_t gen_replays;           /* index generations (OP_GEN) the replay switched to: their files hold what a checkpoint wrote, so the derived tables were rebuilt (0.7, private tables) */
  bool     bulk_resumed;          /* 0.7: the superblock said that a bulk fill was going on: it goes on (store_bulk()) */
  bool     bulk_recovered;        /* ... and the store had not been closed: the fill was cut off, nothing was replayed, the store is back at its last bulk checkpoint (the caller lists every zone again) */
  uint64_t bulk_known;            /* ... zones whose image was past the durable end of its segment: kept as KNOWN (their name, source id and stamp), fetched again */
} store_recovery_t;

/* Zone metadata the caller supplies (everything the store keeps besides the name and the image). */
typedef struct store_meta {
  int64_t  source_id;             /* domain id in the source database; 0 = none (not in the source index) */
  uint16_t source;                /* source number 0..STORE_MAX_SOURCES-1 */
  uint16_t flags;                 /* STORE_F_* */
  uint32_t serial;                /* SOA serial of the stored version */
  uint32_t settings;              /* id of the interned settings text */
  uint64_t stamp_gen;             /* version stamp (design 5.2) */
  uint64_t stamp_time;
  uint8_t  digest[STORE_DIGEST_LEN];
} store_meta_t;

/* zt + zc of one zone (store_zone_get / store_iter) */
typedef struct store_zone {
  uint32_t zid;
  uint32_t seq;                   /* the sequence word of the cell pair at the read (store_zone_unchanged()); 0 when the zone was not read by store_zone_get() */
  uint8_t  state;                 /* STORE_STATE_* */
  uint8_t  klen;
  uint16_t view;
  uint16_t flags;
  uint16_t source;
  uint32_t img_len;               /* bytes of the image (0 for KNOWN) */
  uint32_t serial;
  uint32_t settings;
  uint64_t loc;                   /* image record: segment << 36 | byte offset / 64; 0 for KNOWN */
  int64_t  source_id;
  uint64_t stamp_gen;
  uint64_t stamp_time;
  uint8_t  digest[STORE_DIGEST_LEN];
  char     name[STORE_NAME_MAX + 1];  /* NUL-terminated */
} store_zone_t;

/* One image read (store_image_read).  Fields from the 64 B record header; data/len are the image. */
typedef struct store_img {
  const void *data;               /* STORE_IMAGE_ALIGN-aligned; MAP: inside the mapped segment (read only); COPY: heap copy */
  size_t   len;
  uint32_t zid;
  uint16_t view;
  uint16_t kind;                  /* 0 = zone image */
  uint32_t flags;
  uint32_t serial;
  uint32_t settings;
  uint64_t stamp_gen;
  uint64_t prev_loc;              /* the record of the version before (0 = none); IXFR history later */
  uint64_t loc;
  uint64_t checksum;              /* checksum64 that was verified */
  void    *priv_;                 /* private: reference to release */
  uint32_t seg_;
} store_img_t;

typedef struct store_view_stats {
  char     name[STORE_VIEW_NAME_MAX + 1];
  uint64_t known, stored, rejected;
  uint64_t image_bytes;           /* record bytes of the stored images of this view */
} store_view_stats_t;

/* 0.7: the holds of the writer mutex of 1 ms or more that one function made (store.lock.site.*); the first STORE_LOCK_SITES functions that had one are kept */
#define STORE_LOCK_SITES 24
typedef struct store_lock_site {
  const char *site;               /* the function (a static string) */
  uint64_t slow, over_10ms, over_100ms;   /* its holds of 1 ms or more, 10 ms or more, 100 ms or more */
  uint64_t slow_us, max_us;       /* the time of its holds of 1 ms or more, its longest hold */
} store_lock_site_t;

/* Design section 9.1; every figure is a counter kept at the change, store_stats() is O(views). */
typedef struct store_stats {
  uint32_t format;
  int      mode;                  /* STORE_MODE_MAP / COPY (resolved) */
  char     fstype[16];
  uint8_t  uuid[16];
  uint32_t state;                 /* STORE_ST_* */
  bool     clean_flag;            /* the newest superblock on disk says "clean stop"; false during a running session (the open clears it durably) */
  uint64_t zones_known, zones_stored, zones_rejected, zones_nonstore, zones_free;   /* zones_nonstore: the records with STORE_F_NONSTORE (a subset of known + stored) */
  uint64_t zt_records;            /* high-water mark: records in use incl. free ones */
  uint64_t zt_capacity;           /* records the files can hold now */
  uint64_t nx_used, nx_dead;
  uint32_t ix_gen, sx_gen;
  uint64_t ix_slots, ix_used, ix_live, sx_slots, sx_used, sx_live;
  uint32_t seg_count;
  uint64_t seg_used_bytes;        /* bytes appended to all segments */
  uint64_t seg_live_bytes;        /* ... of which records still referenced */
  uint64_t lsn, ckpt_lsn, committed_lsn;
  uint64_t journal_bytes;         /* size of the current journal */
  uint32_t journal_gen;
  uint64_t checkpoints, last_checkpoint_unix, last_checkpoint_us;
  uint64_t commits;
  uint64_t puts, replaces, deletes, growths;
  uint64_t group_records, group_entries;   /* 0.7 M2: journal records written by store_set_known_n() and the entries they carried (one record per group) */
  uint64_t write_errors;
  store_recovery_t recovery;
  uint32_t nviews;
  store_view_stats_t views[STORE_MAX_VIEWS];
  /* ---- 0.7 WP9 ---- */
  uint64_t journal_max_bytes;     /* the size at which a checkpoint is forced (in force now: 4 x the option during a bulk fill, store_journal_boost()) */
  uint32_t seg_free_numbers;      /* numbers of segments that were cleaned and removed (they are used again) */
  uint32_t seg_draining;          /* segments with no live record that wait for a checkpoint, a grace period, the end of the references */
  uint32_t seg_pinned;            /* segments that an attached zone's image (MAP mode) points into: not cleaned, not removed */
  /* the cleaner */
  uint64_t compact_runs, compact_moved_records, compact_moved_bytes, compact_segs_freed, compact_bad_records, compact_pinned_skips, compact_incomplete;
  uint64_t compact_last_unix;
  uint64_t compact_rate;          /* bytes per second, UINT64_MAX = no limit */
  uint32_t compact_candidates;    /* segments that are dead enough to be cleaned now (not the open one) */
  uint64_t compact_dead_bytes;    /* dead bytes of all segments but the open one: what the cleaner could win */
  uint64_t nx_reclaims, nx_reclaimed_bytes;
  /* disk space (the file system of the store, measured at every checkpoint and every second while the store is busy) */
  uint64_t fs_total_bytes, fs_free_bytes, fs_checked_unix;
  uint64_t reserve_bytes;
  uint32_t fs_blksize;            /* st_blksize of the table file: on ZFS the dataset's recordsize */
  bool     fs_recordsize_warn;    /* ZFS with a record size above 32 KiB */
  uint32_t align_rs;              /* 0.7 attach-align: the record size images are aligned to (COPY mode on ZFS), 0 = not aligned */
  uint64_t align_pads, align_pad_bytes;   /* records placed at the next record boundary since the open, and the bytes skipped for them */
  uint32_t space_level;           /* 0 = ok, 1 = low (a WARNING was said), 2 = degraded: new images are not stored */
  uint64_t store_bytes;           /* what the store occupies: segments, tables, indexes, journal */
  uint64_t growth_bytes_per_hour; /* the growth of the last hour (0 = not known or shrinking) */
  uint64_t full_in_hours;         /* at that growth the file system is full in this many hours (0 = not known) */
  uint64_t degraded_puts, enospc_events, degraded_since_unix;
  uint64_t room_again;            /* 0.7: the degraded state ended and the owner was told (opts.room_again) */
  /* the scrub */
  uint32_t scrub_interval_s;      /* UINT32_MAX = never */
  bool     scrub_running;
  uint32_t scrub_progress_pct;
  uint64_t scrub_passes, scrub_last_start_unix, scrub_last_end_unix, scrub_zones_checked, scrub_bytes_checked;
  uint64_t scrub_bad_images, scrub_bad_cells, scrub_bad_index, scrub_io_errors;
  /* the open */
  uint64_t ix_read_us;            /* the read of ix before the first answer */
  uint64_t zt_readahead_us;       /* the read-ahead of zt in the background (0 while it runs) */
  bool     zt_readahead_done;
  uint64_t err_total;             /* texts put into err.ring since it was made */
  /* ---- 0.7 fix A: no I/O inside the writer mutex ---- */
  uint64_t lock_holds;            /* holds of the writer mutex since the open */
  uint64_t lock_holds_slow;       /* ... of 1 ms or more */
  uint64_t lock_hold_max_us;      /* the longest one */
  const char *lock_hold_max_site;  /* the function that held it (a static string; NULL: no hold yet) */
  store_lock_site_t lock_sites[STORE_LOCK_SITES];   /* 0.7: the holds of 1 ms or more by function, in the order the functions first had one */
  uint32_t lock_nsites;
  uint64_t growths_background;    /* index growths that were built outside the mutex (the others: in it, when the index filled up before the build ended) */
  bool     flusher;               /* the flusher thread runs (false: the writers make the due commits and checkpoints themselves, after the mutex) */
  /* ---- 0.7: the flush of a checkpoint converges; the bound of the journal ---- */
  uint64_t checkpoint_max_us;     /* the longest checkpoint since the open */
  uint64_t checkpoints_cancelled; /* fuzzy checkpoints that a close left (its clean checkpoint flushed everything instead) */
  uint64_t journal_peak_bytes;    /* the largest size a journal file reached since the open */
  uint64_t journal_bound_bytes;   /* the bound: 2 x journal_max_bytes in force (the writers wait at it for the checkpoint in progress) */
  uint64_t journal_limit_waits;   /* writer calls that waited at their end for a checkpoint because the journal was at the bound */
  uint64_t journal_limit_wait_us, journal_limit_wait_max_us;   /* the total and the longest of those waits */
  uint64_t journal_boost;           /* 1 while a bulk fill asks for the larger bound (store_journal_boost(); journal_max_bytes says whether it is in force: the free space may be too small) */
  uint64_t journal_boosts;          /* the times it was asked for */
  uint64_t index_waits;             /* store_index_wait() calls that waited for the build of the next index (0.7 round 10) */
  uint64_t index_wait_us, index_wait_max_us;   /* the total and the longest of those waits */
  uint64_t index_wait_giveups;      /* waits that ended at their bound with the build still running (the growth inside the writer mutex is the last resort) */
  /* ---- 0.7: the index delta of a bulk pass and the file builder (dns_store.c: THE INDEX DELTA, THE FILE BUILDER) ---- */
  uint32_t index_delta_active;      /* 1 while a pass of an unlogged fill puts its new index entries into the delta (no index growth until its build) */
  uint32_t index_delta_frozen;      /* memtables that wait for their spill */
  uint64_t index_deltas;            /* deltas begun since the open */
  uint64_t index_delta_bytes;       /* its anonymous memory now: memtables, Bloom filter, fences, a spill's sort buffer (counted in memory-limit) */
  uint64_t index_delta_peak_bytes;  /* ... the most since the open */
  uint64_t index_delta_bloom_bytes; /* the Bloom filter of its runs (the last one made) */
  uint64_t index_delta_runs, index_delta_run_entries;   /* its runs (files beneath the store directory, in the page cache) and their entries */
  uint64_t index_delta_spills, index_delta_spill_us, index_delta_merges;   /* memtables written as runs (their total time), merges of runs */
  uint64_t index_delta_scratch_bytes;   /* bytes the spills and merges wrote */
  uint64_t index_delta_spill_errors;    /* writes of a run that failed (the memtable stayed in memory; tried again) */
  uint64_t index_delta_name_clashes;    /* 0.7: a run file name that was still there when a run was begun (unlinked first, so no mapping of it is cut; each one is a bug of the name reservation, store_t.dx_slots) */
  uint64_t index_delta_full;        /* changes refused because the memtable was full and the spill behind (-ENOSPC: the zone is listed again by the next pass) */
  uint64_t index_delta_waits;       /* store_index_wait() calls that gave the spill a short time */
  uint64_t index_builds, index_build_us, index_build_max_us;   /* builds of ix / sx outside the writer mutex by the file builder: number, total and longest time */
  uint32_t index_build_active;      /* 1 while a build of ix / sx runs (outside the writer mutex) */
  uint64_t index_builds_in_lock;    /* growths of a big index inside the writer mutex (at 3/4: the build outside it did not end in time) */
  uint64_t index_build_bytes, index_build_peak_bytes;   /* the builder's anonymous memory (its window and bucket buffers): now, the most */
  uint64_t index_build_written_bytes;   /* bytes it wrote (windows of the generation files, buckets) */
  uint64_t index_build_buckets, index_build_carries;   /* bucket files it made; entries carried into the next window */
  uint64_t journal_commit_switches; /* the journal file switched by a commit (0.7: the writers append to a file that no sync holds) */
  uint64_t stage_staged, stage_used, stage_mismatches, stage_unused, stage_fallbacks;   /* store_put_stage(): images written ahead of the caller's lock; used by the put; dropped because the put was another (it wrote its own inside); given up with no put, of which because the caller's lock stayed taken */
  uint64_t image_prewrites;         /* image records store_put() wrote before the writer mutex and the change took (0.7) */
  uint64_t image_prewrite_misses;   /* ... that the change wrote again inside the mutex (the zone, its record or the open segment changed in between) */
  /* ---- 0.7 round 15: the allocations ahead are not the commit thread's and not the writer mutex's ---- */
  uint64_t ahead_allocs, ahead_alloc_us, ahead_alloc_max_us;   /* posix_fallocate() calls of the blocks ahead of the tables (the thread of its own; store_reserve() too): their number, total and longest time */
  uint64_t ahead_thread_max_us;     /* the longest round of the thread of the blocks ahead (what it waited for the disk; the allocation of store_reserve() is not in it) */
  uint64_t ahead_errors;            /* ... that failed with ENOSPC or EIO (the checkpoint that extends the file meets the same error) */
  uint64_t ahead_busy_kicks;        /* the commit thread asked while the thread was still in its round before (the work lags behind: before round 15 the commit thread waited here) */
  uint64_t ahead_unallocated_growths;   /* growths of a table that found its blocks not allocated yet (the checkpoint allocates them) */
  uint64_t segment_precreated;      /* segments taken from the file made ahead (no file was made inside the writer mutex) */
  uint64_t segment_inline_creates;  /* segments whose file was made inside the writer mutex (none was ready: the first one, a fill faster than the disk, a failure) */
  uint64_t segment_precreate_errors; /* files that the thread could not make ahead */
  uint64_t segment_precreate_us, segment_precreate_max_us;   /* the time the thread took to make the files ahead (outside every lock): total and longest */
  uint64_t segment_inline_create_max_us;   /* the longest file made inside the writer mutex */
  uint32_t segment_ready;           /* 1: a file is made ahead and waits */
  /* ---- 0.7: the tables in private memory, written by the checkpoint ---- */
  uint64_t table_private_bytes;     /* pages of zt, zc, nx, ix, sx that the writers changed and no checkpoint gave back yet: private memory of the process (counted in memory-limit) */
  uint64_t table_private_index_bytes;   /* ... of them, those of the ix / sx generations (a generation made in this session is private whole until a checkpoint wrote it) */
  uint64_t table_budget_bytes;      /* 0.7: the budget of the mapped file pages (store_opts_t.table_mem, or by the RAM): above it the ticker deactivates them */
  uint64_t table_mapped_bytes;      /* ... what the store maps now: zt, zc, nx, ix, sx and the runs of an index delta */
  uint64_t table_cold_bytes;        /* ... the bytes deactivated (madvise MADV_DONTNEED) since the open */
  uint64_t table_cold_sweeps;       /* ... the ticks that swept */
  uint64_t table_private_max;       /* the bound in force (store_opts_t.tables_private_max, or the one derived from the RAM) */
  uint64_t table_released_bytes;    /* bytes of written pages that checkpoints mapped from their files again (the kernel may drop them) */
  uint64_t table_release_max_us;    /* the longest hold of the writer mutex by one step of that (at most ST_REL_STEP pages) */
  uint64_t table_private_checkpoints;   /* checkpoints begun because the private pages reached the bound */
  uint64_t table_release_errors;    /* runs that could not be mapped from their file again (the tables keep their private pages until the next start) */
  uint64_t checkpoint_table_bytes;  /* bytes of the tables that checkpoints wrote since the open */
  uint64_t checkpoint_table_last_bytes; /* ... the last one */
  uint64_t checkpoint_paced_us;     /* the time fuzzy checkpoints waited to stay under their write rate (ck_pace()) */
  uint64_t checkpoint_slow_bytes, checkpoint_slow_paced_us;   /* 0.7 first-fill latency: table bytes bulk checkpoints wrote at the slow rate because reads waited, and the time they waited at it (ck_pace()) */
  /* ---- 0.7: the journal ring (the record is written after the writer mutex) ---- */
  int      journal_state;           /* STORE_JOURNAL_* */
  int      journal_error;           /* the errno of the last write that failed (0: none since the state was ok) */
  uint64_t start_running_ms;        /* 0.8: the checkpoint of the start runs, for so long (0: it does not) */
  uint64_t journal_failed_unix;     /* when the state became STORE_JOURNAL_FAILED (0: never) */
  uint64_t ring_bytes;              /* the ring's memory in use: the pages it has touched (at most 64 MiB; counted in memory-limit) */
  uint64_t ring_unwritten_bytes;    /* reserved and not yet in the kernel, now */
  uint64_t ring_peak_bytes;         /* ... the most since the open */
  uint64_t ring_waits, ring_wait_max_us;   /* writer calls that waited before the writer mutex for room in the ring, and the longest wait */
  uint64_t ring_full_in_lock;       /* reservations that found the ring full inside the mutex and wrote it there */
  uint64_t leader_writes, leader_bytes, leader_write_max_us;   /* the pwrite() calls of the leaders, their bytes, the longest one */
  uint64_t leader_retries;          /* writes tried again after an error */
  uint64_t checkpoint_journal_waits;  /* runs of table pages a checkpoint held until the journal was written up to them (rule T) */
  int64_t  space_estimate_bytes;    /* the free space the store reckons with: the last probe less every byte reserved since (-1: unknown) */
  uint64_t space_reprobe_in_lock;   /* probes made inside the writer mutex to confirm a refusal (nearly full: at most every 100 ms) */
  uint64_t defer_busy;              /* store_defer() found no free slot (the calls of that thread waited then) */
  uint64_t lock_hold_fine[STORE_FINE_BUCKETS];   /* every hold of the writer mutex (store.lock.writer_hold_p50_us, _p99_us, _p999_us) */
  uint64_t journal_bytes_written;   /* bytes the leaders wrote to the journal files since the open (the records and the file headers) */
  /* ---- 0.7: the bulk fill (store_bulk_begin(), "THE BULK FILL" in dns_store.c) ---- */
  uint32_t bulk_active;             /* 1 while the writers log nothing; 2: and a pass of the fill ended complete (its end is the caller's next step) */
  uint64_t bulk_fills;              /* bulk fills begun since the open (store_bulk_begin()) */
  uint64_t bulk_resumed;            /* opens that found one going on (a clean stop or a crash in the middle of it): 0 or 1 */
  uint64_t bulk_recoveries;         /* ... of them the ones after a crash: 0 or 1 */
  uint64_t bulk_checkpoints;        /* bulk checkpoints made (the durable points of the body fill) */
  uint64_t bulk_presyncs, bulk_presync_max_us;   /* 0.7 first-fill latency: early syncs of the segments of an unlogged fill (every 128 MiB written), and the longest (bulk_presync()) */
  uint64_t bulk_unlogged_records;   /* writer records applied without a journal record */
  uint64_t bulk_since_unix;         /* when the fill began or was resumed (0: none) */
  uint64_t bulk_ended_unix;         /* when the last one ended (store_bulk_end(); 0: none in this session) */
  uint64_t bulk_next_bytes;         /* the segment bytes at which the next bulk checkpoint is due (0: none is due by bytes, a pass runs) */
  uint32_t bulk_end_pending;        /* 1: the fill is over and the checkpoint that clears the flag on disk is not done yet (it is tried again) */
  uint32_t bulk_cut;                /* 1: a fill was cut off and the cursors of the views were not dropped yet (store_bulk_cut()) */
  /* 0.8: the first fill in the words of an operator (store_fill_words(), dns_store_status.h).  All 0 when no fill runs and the end of the last one is on disk */
  uint64_t fill_since_unix;         /* the first fill is not on disk yet: since when (its begin, or the start of the server that went on with it) */
  uint64_t fill_point_unix, fill_point_stored;   /* ... what a crash goes back to now: the time of the last superblock of the fill, and the zones stored then */
  int      bulk_end_error;          /* the fill is over and its last checkpoint cannot be written: the errno of the last try (0: none failed) */
  uint64_t bulk_end_need_bytes;     /* ... and what it needs, when that is known and there is no room for it */
  uint64_t bulk_end_tries;          /* tries that failed or found no room, since the open */
  uint64_t names_refused;           /* writer calls refused because the name holds a zero byte (no writer of the server makes one; the rebuild would take it for a lost page of nx) */
  uint64_t reserve_zones;           /* 0.7: the zones the tables are reserved room for (until the next start) */
  uint64_t reserve_nx_bytes;        /* ... and the bytes of the table of the long names */
  uint64_t reserve_zones_used;      /* the zones the table holds (the high-water mark of the ids) */
  uint64_t reserve_nx_used;         /* the bytes of long names in nx */
  uint64_t reserve_refused;         /* writes refused because a table was at its reservation: the zone is served from the database (a secondary's copy: not stored); `store-max-zones` raises it at the next start */
} store_stats_t;

/* What one store_compact() did. */
typedef struct store_compact_report {
  uint64_t moved_records, moved_bytes;
  uint32_t segs_emptied;          /* segments that have no live record now */
  uint32_t segs_freed;            /* segments removed (their files are gone) */
  uint64_t nx_reclaimed;          /* bytes of nx given back */
  uint32_t bad_records;           /* live records that failed their checksum: the zone became KNOWN */
} store_compact_report_t;

/* What one scrub pass found. */
typedef struct store_scrub_report {
  uint64_t zones, images, bytes;
  uint64_t bad_images;            /* checksum or structure: the zone became KNOWN */
  uint64_t bad_cells;             /* the table record is damaged: dropped by the repair at the end of the pass */
  uint64_t bad_index;             /* a zone that its index entry does not lead to: the repair rebuilt the indexes */
  uint64_t io_errors;
  bool     repaired;
} store_scrub_report_t;

typedef struct store_seg_info {
  uint32_t num;
  uint64_t used, live, file_size; /* appended bytes, referenced bytes */
} store_seg_info_t;

typedef struct store_check_report {
  uint64_t zones;                 /* non-free records seen */
  uint64_t errors;                /* inconsistencies found (0 = consistent) */
  char     first_error[160];
} store_check_report_t;

/* ---- open / close ---- */

/* Open (or create, opts->create) the store in the directory dirfd.  dirfd stays owned by the caller (it must outlive the store).
 * Recovery from the journal happens here; the result is in store_stats().recovery.  -EBADMSG: both superblock copies are
 * damaged or the store is of another format (see store_quarantine()). */
int  store_open(int dirfd, const store_opts_t *opts, store_t **out);
/* Clean stop: commit, checkpoint with the clean flag, close.  Waits (bounded) for readers of retired generations. */
int  store_close(store_t *s);
/* Move every file of a store that cannot be opened into a new sub-directory "aside.<n>" of dirfd (the caller then creates a new
 * store and fills it from the database, design 2.4).  The number of files moved, or -errno with the reason in why (the first file that could not be moved; the others were). */
int  store_quarantine(int dirfd, char *why, size_t whylen);

/* ---- views ---- */
/* id of the view named name, or -ENOENT.  Lock-free. */
int  store_view_id(const store_t *s, const char *name);
/* id of the view, created when it does not exist yet (writer; journaled).  -ENOSPC when STORE_MAX_VIEWS are in use. */
int  store_view_add(store_t *s, const char *name);
/* name of view id (NULL when none); valid until store_close. */
const char *store_view_name(const store_t *s, int view);

/* ---- lookup: lock-free, inside an RCU read section (see top) ---- */
void     store_read_lock(void);     /* for threads that are not workers; nests */
void     store_read_unlock(void);
/* zid of (view, name) or STORE_NONE.  Case-insensitive; the name is verified against zt / nx, so a damaged index entry makes a
 * zone invisible, never wrong. */
uint32_t store_find(const store_t *s, uint16_t view, const char *name, size_t len);
/* The query path's two-step lookup (0.7 S3).  store_find_cand(): the zids whose index slot has the tag of (view, name), in probe order, at most `max`, NOT verified against the
 * zone table (the name must be folded: lower case); usually 0 or 1.  The caller verifies a candidate against what it holds (the name of an attached zone's element in the heap) or,
 * for a zone that is not in memory, with store_zid_is() (the zone table's name, under the cell's sequence counter).  A damaged slot makes a zone invisible, never wrong. */
unsigned store_find_cand(const store_t *s, uint16_t view, const char *fname, size_t len, uint32_t *zids, unsigned max);
bool     store_zid_is(const store_t *s, uint32_t zid, uint16_t view, const char *name, size_t len);
/* A thread that must never yield or sleep (a query worker) calls store_reader_nosleep(true) once: the readers of this file then spin a bounded time on a cell that is being
 * written and give up (the lookup finds nothing, store_zone_get() says -EBADMSG) instead of yielding and sleeping up to 500 ms.  store_reader_busy_take() says (and clears) that
 * this thread gave up since the last call: the answer of the lookup is then "not known now", and the caller takes the slow path (parks the query for a store thread, which does
 * not mind sleeping) rather than treating the zone as absent or damaged. */
bool     store_reader_nosleep(bool on);          /* the mode before the call */
bool     store_reader_busy_take(void);
/* 0.7: a query worker turns this on around its first lookup of a query (dns_server_core.c): the readers of the tables (the ix slots of store_find_cand(), the zt / zc cells of
 * store_zid_is() and store_zone_get(), a long name in nx) read no page that is not in memory (mincore(2)); a lookup that would have waited for the disk gives up, and
 * store_reader_cold() says so until the mode is set again (each call clears it).  The answer of such a lookup is "not known without the disk": the worker hands the name to a
 * store thread and parks the query, it never treats the name as having no zone. */
bool     store_reader_nofault(bool on);          /* the mode before the call */
bool     store_reader_nofault_init(void);        /* a worker at its start (kept for the callers: since flake 103 the no-fault lookups read the index bitmap and need nothing made per thread) */
bool     store_reader_cold(void);
void     store_nofault_counts(uint64_t *mincore_calls, uint64_t *cached, uint64_t *cold);   /* mincore calls (the residency thread and the seeds), index slots a no-fault lookup read (bit set), lookups that met a clear bit (handed off) */
void     store_mincore_times(uint64_t *max_us, uint64_t *slow_1ms, uint64_t *slow_100ms);  /* the residency thread's mincore calls: the longest (us, since the start), how many took >= 1 ms, >= 100 ms */
/* flake 103 (dns_store.c): the workers never call mincore().  The name index has a residency bitmap a generation (seeded by its publisher and store_open(), swept by one residency thread at a
 * budget, set by the store threads in their record mode); the images of the worker's attach have a bitmap a segment (0.7 fix B: seeded and swept by the residency thread, set by the store threads'
 * reads and by the residency thread's looks at the chunks the workers ask about; only a look that finds the page gone clears a bit, and a worker trusts it while its chunk of 64 pages was looked
 * at within 2 s). */
typedef struct {
  uint64_t hit, stale, miss;          /* images: the worker attach's looks at a page whose bit was set and whose chunk was looked at within 2 s; set, but the chunk not looked at lately; clear (the last two:
                                        * the chunk asked about, the zone left to the store threads) */
  uint64_t asked, dropped;             /* images: asks put on the ring (one a chunk at a time); asks dropped (the ring was full) */
  uint64_t refreshed, gone, recorded;  /* images: bits the residency thread set for an ask; bits cleared by a look that found the page gone (it left while the bit said resident); bits the store threads set */
  uint64_t swept, found;               /* images: pages the residency thread looked at (sweep, seed and asks); bits the sweep and the seed set */
  uint64_t entries;                    /* images: the pages the bitmaps of the open segments cover (0: none) */
  uint64_t cpu_us;                     /* the residency thread's CPU time (us, the thread that runs now; 0 before its first round) */
  uint64_t pressed_s;                  /* images: seconds no bit was trusted (the store threads attached) because looks found pages that had left memory */
  uint64_t ask_looks, ask_skipped;     /* images: asks the residency thread looked at (a chunk of 64 pages each); refresh asks left to the sweep (over their share of the budget) */
  uint64_t mc_retry;                   /* answers of mincore() a one-page look corrected (a mapped page reported not resident: the call met a change of the process's map, FreeBSD's kern_mincore()) and calls tried again after ENOMEM */
  uint64_t mc_capped;                  /* pages taken for gone unchecked because the re-checks had used their 16,384 one-page calls of the second */
  uint64_t trusted_set, trusted_gone;  /* images: set bits of chunks that were trusted when looked at (within 2 s), and those found standing for a page that had left (page reclaim) */
  uint64_t ix_seeds, ix_seed_us_last, ix_seed_us_max;              /* index bitmap: the seeds made (a publish, a store_open()), the time of the last one and of the longest (us) */
  uint64_t ix_swept, ix_found, ix_gone, ix_seeded, ix_recorded;   /* index bitmap: pages the sweeps looked at; bits they set; bits they cleared (a page that left while trusted); bits the seeds set; bits the store threads set */
} store_residency_counts_t;
void     store_residency_counts(store_residency_counts_t *c);
unsigned store_residency_drain(void);           /* tests: answer the asks on the ring now (0 when the residency thread is at it, or nothing is asked) */
void     store_test_residency_ask(uintptr_t pg); /* tests: a worker's ask, encoded as dns_store.c's ST_RES_ASK(slot, segment, page) (the ring's bound) */
bool     store_reader_record(bool on);          /* a store thread around a request: note what it reads; the mode before the call */
/* zid by (source, domain id, view) from the source index, or STORE_NONE */
uint32_t store_find_source(const store_t *s, uint16_t source, int64_t domain_id, uint16_t view);
/* zt + zc fields of a zone.  0, -ENOENT (free / out of range), -EBADMSG (CRC of the record wrong: a damaged zone; a
 * record that is being replaced is read again until it is consistent). */
int      store_zone_get(const store_t *s, uint32_t zid, store_zone_t *out);
/* Has the zone's cell pair stayed as store_zone_get() read it (z->seq)?  Every write of the cells (a put, a delete, a state change, a rename) advances the sequence word, so true means that
 * the zone id still holds the record that was read, with the name, the version, the digest and the location.  It reads one word of the cell that the read touched a moment ago (no search in the
 * name index, no CRC): a caller that holds a lock can ask this where it would have read the record again.  false: changed, being written, or not a zone. */
bool     store_zone_unchanged(const store_t *s, uint32_t zid, uint32_t seq);
/* Read the image of a STORED zone and verify its checksum64 (and the header against zt).  -ENOENT: not stored; -EBADMSG: damaged
 * (the caller sets the zone back to KNOWN and fetches it again).  Release with store_img_release(). */
int      store_image_read(const store_t *s, uint32_t zid, store_img_t *img);
void     store_img_release(const store_t *s, store_img_t *img);
/* the version stamp of the zone's image (its record header alone is read, not checked with the image's checksum): 0, -ENOENT (no image), -EBADMSG (no such record there) or a read error */
int      store_image_stamp(const store_t *s, uint32_t zid, uint64_t *gen);
/* Iterate by zid (design D13).  *cursor starts at 0.  Returns 1 and fills *out with the next non-free zone and advances the
 * cursor; 0 at the end; -EBADMSG for a damaged record (out->zid says which, the cursor has advanced past it). */
int      store_iter(const store_t *s, uint32_t *cursor, store_zone_t *out);
/* number of labels of a canonical name (the depth key of the "depth skip"), escapes (\.) respected */
unsigned store_name_labels(const char *name, size_t len);
/* zones of the view whose name has exactly `labels` labels (labels >= 63 share the last bucket) and the deepest label count with
 * zones (0 = none): the suffix walk of the query path starts there. */
uint64_t store_view_depth_count(const store_t *s, uint16_t view, unsigned labels);
unsigned store_view_depth_max(const store_t *s, uint16_t view);
unsigned store_view_depth_min(const store_t *s, uint16_t view);   /* 0.7: the fewest labels a stored zone of the view has; 64: none */

/* ---- writer (one thread; every call takes the writer mutex) ---- */
/* Insert or replace the zone (view, name) with a STORED image: append the record to the open segment, then one journal record
 * covers zt / zc / nx / ix / sx / counters, then the cells are written (readers see the zone atomically through the index slot,
 * or through the record CRC for a replace).  *zid (optional) receives the zone id.
 * -EEXIST: meta->source_id of another zone has the same (source, domain id, view) (rename: delete the old zone first).
 * No room for the image (the free space is below opts.reserve_bytes, or the write fails with ENOSPC / EFBIG / EDQUOT): the cleaner runs at once and the put is tried again; if that
 * does not help the store is degraded (design 3.5) and, unless opts.no_degrade: a zone of the same domain id that has an image keeps its record and the image as they were, and the
 * call returns -ENOSPC; one that has none is stored as in store_set_known(), its record with the new stamp and no image, and the call returns 0.  The caller sees the state with store_zone_get() (STORE_STATE_KNOWN); it is stored again by the next put when room is back.
 * -ENOSPC is returned too when even the record cannot be made (a table that cannot grow), and with opts.no_degrade. */
int  store_put(store_t *s, uint16_t view, const char *name, size_t len, const store_meta_t *meta,
               const void *image, size_t image_len, uint32_t *zid);
/* 0.7 (a secondary's copy): store_put() with per-call flags.  STORE_PUT_NO_DEGRADE: when there is no room (after the cleaner ran and the put was tried
 * again) the call returns -ENOSPC and the zone's record (and its old image) stay as they were, and a zone without a record gets none (no KNOWN fallback); the store is not marked degraded by the call (the disk-full
 * counters count it).  store_put() == store_put_ex(..., 0, ...). */
#define STORE_PUT_NO_DEGRADE 0x1u
int  store_put_ex(store_t *s, uint16_t view, const char *name, size_t len, const store_meta_t *meta,
                  const void *image, size_t image_len, unsigned flags, uint32_t *zid);
/* 0.7 (CI flake row 53): the image of a put written ahead of the caller's own lock.  store_put_stage() does what store_put_ex() does first: takes the lock of the writers of images and writes the
 * record at the end of the open segment (st_prewrite()), but keeps the lock, and the record, for the NEXT store_put_ex() of this thread; that call finds the stage (the same store, view, name,
 * meta and image: anything else and the stage is dropped and the put goes the old way) and goes on from the written record.  The thread holds the writers' lock between the two calls: it must
 * not wait for any lock that a holder of it can wait for (db_store_commit_begin() tries the records lock a few times and drops the stage when it does not get it), and it calls store_put_unstage()
 * when no put follows (db_store_commit_end()).  Nothing is staged (0) for a zone that has no record yet, a full segment, or an error: the put then goes the old way.  1: staged.
 * store_put_staged(): this thread has a stage.  A test hook, store_test_prewrite_hook, runs after the write of a staged record too. */
int  store_put_stage(store_t *s, uint16_t view, const char *name, size_t len, const store_meta_t *meta, const void *image, size_t image_len);
void store_put_unstage(void);        /* no put followed (counted: stage_unused) */
void store_put_stage_giveup(void);   /* the caller's lock stayed taken: the stage is given up and the put writes inside (stage_unused and stage_fallbacks) */
bool store_put_staged(void);
/* 0.7: the digest, the settings id and the flags (set, then clear) of the zone (view, name), only if its serial is expect_serial: the zone is looked up again under the writer mutex (a zone id
 * kept from a lookup may have been freed and given to another zone).  The image, the stamp and the state stay.  0; -ENOENT: no such zone; -ESTALE: it has another serial (replaced meanwhile). */
int  store_set_digest(store_t *s, uint16_t view, const char *name, size_t len, uint32_t expect_serial, uint32_t settings,
                      const uint8_t digest[STORE_DIGEST_LEN], uint16_t set, uint16_t clear);
/* The zone exists with name and stamp but without an image (state KNOWN); a stored image of the zone is released. */
int  store_set_known(store_t *s, uint16_t view, const char *name, size_t len, const store_meta_t *meta, uint32_t *zid);
/* 0.7 M2, group commit: n entries of one view as n calls of store_set_known(), in order, but the journal record and the commit decision are one per group of up to STORE_GROUP_MAX entries, and the
 * writer mutex is held once for the call (so a caller passes at most STORE_GROUP_MAX entries: the apply of a group is CPU work inside the mutex, 15 to 45 ms for 64 entries at 10M zones).  res[i] is
 * what the call for entry i would have returned (0, or -errno: that entry is not recorded, the others are), zid[i] (optional) its zone id.  Every op of the record is a full cell value (the journal format is
 * the one of a single call), so after kill -9 the group is there whole or not at all (one CRC), and a replay needs nothing new.  An entry that has the name or the source id of one pending in the group, or
 * that needs a table to grow, ends the group first: the effect is that of the calls one after the other (the slot a pending entry claimed in the name index is probed past).  The return value is 0, or -EINVAL for bad arguments. */
#define STORE_GROUP_MAX 32              /* entries of one group record (64 before 0.7's writer-hold fixes) */
typedef struct { const char *name; size_t len; const store_meta_t *meta; } store_known_t;
int  store_set_known_n(store_t *s, uint16_t view, const store_known_t *in, size_t n, int *res, uint32_t *zid);
/* 0.7, deferral: on (true) the calls of this thread on this store return after the apply without waiting for their journal record to be in the kernel (the flusher writes it,
 * store_settle() or a commit waits for it); off clears the thread's slot (before the thread ends: thread ids are reused).  -EAGAIN without a flusher or after the store began to
 * stop (the calls wait then), -EBUSY when the slots are taken.  store_settle(): the records of this thread's deferred calls are in the kernel (0), or the journal's error. */
int  store_defer(store_t *s, bool on);
int  store_settle(store_t *s);
int  store_delete(store_t *s, uint32_t zid);
int  store_delete_name(store_t *s, uint16_t view, const char *name, size_t len);
/* change zt.flags (set, then clear bits) without touching the image (NOTIFY_DUE, REJECTED_NEW, ...) */
int  store_set_flags(store_t *s, uint32_t zid, uint16_t set, uint16_t clear);
/* the stamp (zc) and the flags of a zone in one write: 0.7 WP7b, the reconcile records which version of the zone the database has */
int  store_set_stamp(store_t *s, uint32_t zid, uint64_t gen, uint64_t time, uint16_t set, uint16_t clear);
/* change-log cursor and database identity of a source (kept in the superblock; durable with the next commit) */
int  store_set_cursor(store_t *s, uint16_t source, uint64_t cursor, const void *ident, size_t ident_len);
/* valid = false: no cursor was ever stored.  ident (STORE_IDENT_MAX bytes) / *ident_len optional. */
int  store_get_cursor(store_t *s, uint16_t source, bool *valid, uint64_t *cursor, void *ident, size_t *ident_len);
/* announce the number of zones of a first fill: sizes zt / zc / ix / sx once (a checkpoint barrier) */
int  store_reserve(store_t *s, uint64_t zones);
/* group commit point: fsync the segments written and the journal.  After it every writer call made before is durable.  It waits for the disk without the writer mutex
 * (writers go on meanwhile); concurrent callers share one sync. */
int  store_commit(store_t *s);
/* The server stops: its last checkpoint (store_checkpoint_clean()) makes everything durable that is written, so the commits before it only make it wait for the disk.  From here on a commit returns -ECANCELED, one
 * that runs too, after the fsync() it is in: nobody is told that something is durable which is not.  (Not the commit inside a checkpoint, nor with STORE_SYNC_EVERY.) */
void store_stop_commits(store_t *s);
/* 0.8 (store_opts_t.start_behind): the checkpoint of the start is not on disk yet: a write would wait for it, or (no room for it; a stop) be refused.  store_start_wait(): waits for the end of its first try, with no
 * lock held */
bool store_start_pending(const store_t *s);
bool store_journal_failed(const store_t *s);           /* STORE_JOURNAL_FAILED */
int64_t store_start_running_ms(const store_t *s);      /* that checkpoint runs, for so long; -1: it does not */
void store_start_wait(store_t *s);
/* 0.7: the bound of the journal.  A writer that holds no lock of its own (the caller's locks: a thread that waits for one of them would wait with it) calls this between its writes:
 * while the journal is at factor x journal_max_bytes or more, it wakes the flusher and waits until the journal was switched or a checkpoint ended (one that failed too), and returns
 * the microseconds it waited (0: no wait).  The bulk writer (the reconcile thread of a pass) uses 2, the thread that also answers lookups 4: the journal stays below 2 x
 * journal_max_bytes while the disk keeps up with the checkpoints, and below 4 x in any case (store.journal.limit_waits counts the waits).  The store's own calls never wait for it. */
uint64_t store_journal_wait(store_t *s, unsigned factor);
/* 0.7 first-fill latency: the same wait in slices of slice_ms (0: to the end), for a thread that has other work between them (the ingest thread: the requests of queries).  w is the wait (zeroed
 * before the first slice); true: it goes on, call again; false: no wait, or it is over (counted once, w->us the microseconds from its first slice). */
typedef struct { bool on, waited, warn; uint64_t t0, ends, lim, us; } store_jwait_t;
bool store_journal_wait_slice(store_t *s, unsigned factor, store_jwait_t *w, unsigned slice_ms);
/* 0.7 first-fill latency (W2): fn says that reads wait (the attaches of queries): a bulk checkpoint then writes its tables at a slow rate (store.checkpoint.slow_*); store_ck_running(): a checkpoint runs (no lock) */
void store_set_ck_slow_fn(store_t *s, bool (*fn)(void));
bool store_ck_running(const store_t *s);
/* 0.7: the store is degraded (no room for images: a new or changed zone is kept without one; no lock) */
bool store_space_degraded(const store_t *s);

/* 0.7: the bulk producer of new zones (the reconcile thread of a pass), holding no lock, calls this between its groups: while a build of the next index generation runs (it begins at
 * 3/8 of the index) and the index is past 7/16, it waits for the build to end instead of filling the old index to one half, where the growth would be made inside the writer mutex (the
 * build dropped, every zone put in again: seconds at millions of zones).  Bounded (30 s): a build that does not end is given up on once, with a WARNING, and the pass goes on.  Returns
 * the microseconds waited (0: no wait).  A transfer, a dynamic update and the thread that answers lookups do not call it: their zones come slowly, and they must not wait. */
uint64_t store_index_wait(store_t *s);
/* 0.7 round 12: a bulk fill (the manifest pass that reserved the index, db_recon_begin()) raises the size at which a checkpoint is forced, and with it the bound of the journal, to 4 x journal_max_bytes
 * while the free space allows (an eighth of it must cover the journal at the hard bound); `on` false ends it and wakes the flusher: the checkpoint that cuts the journal is due at once.  Idempotent.
 * The caller ends it on every path that ends the fill (the end of the pass, a pass cut off, a pass dropped by the next one).  Counters: journal_boost (set now), journal_boosts (times asked for),
 * journal_max_bytes (the size in force). */
void store_journal_boost(store_t *s, bool on);
/* 0.7, the unlogged bulk fill ("THE BULK FILL" in dns_store.c).  store_bulk_begin(): the first fill of a store that holds no zone record and no segment bytes begins: a superblock that says so is
 * made durable (a checkpoint with the writers kept out), and from then on every writer applies its changes without a journal record, no commit syncs anything and no checkpoint is made by the
 * journal's size or by checkpoint_interval_ms; the cleaner and the scrub do not run.  0, -EEXIST (the store holds zone records or segment bytes: the fill stays logged), or the error of the
 * checkpoint.  Idempotent.
 * store_bulk_phase(): what the fill does now: STORE_BULK_PASS (a pass lists the zones: no bulk checkpoint), STORE_BULK_BODY (no pass runs: the bodies are fetched; bulk checkpoints are made by
 * the segment bytes and the time, opts.bulk_ckpt_*), STORE_BULK_PASSED (the same, and the passes of the fill ended complete: kept in the superblock).  No effect when no bulk fill runs.
 * store_bulk_end(): the fill is over: the writers log again, and the end is pending until a checkpoint (the writers go on) has written every table whole and a superblock without the flag; the
 * checkpoint thread makes it and tries it again after a failure.  STORE_BULK_END_WAIT: the caller makes it now and gets its result (0: on disk); STORE_BULK_END_IF_PASSED: only while the fill is
 * in STORE_BULK_PASSED (a pass that began meanwhile keeps it).  While the end is pending the cleaner, the removal of segments and the scrub stay off, and a crash goes back to the last bulk
 * checkpoint as during the fill.  A clean stop keeps the fill: the next open goes on with it (no rebuild).  store_bulk(): 0 (none), 1, 2 (PASSED); store_bulk_pending(): the fill runs, or its
 * end is not on disk yet.  store_bulk_cut(): an open found a fill that a crash cut off and the caller has not dropped the cursors of its views since (kept in the superblock until
 * store_bulk_cut_done()). */
#define STORE_BULK_PASS   1
#define STORE_BULK_BODY   2
#define STORE_BULK_PASSED 3
#define STORE_BULK_END_WAIT      1u
#define STORE_BULK_END_IF_PASSED 2u
int  store_bulk_begin(store_t *s);
void store_bulk_phase(store_t *s, int phase);
int  store_bulk_end(store_t *s, unsigned how);
int  store_bulk(const store_t *s);
bool store_bulk_pending(const store_t *s);
bool store_bulk_cut(const store_t *s);
void store_bulk_cut_done(store_t *s);
/* the time-driven part: the commit and the checkpoint that are due (the flusher thread makes them by itself; without it the tick does), and (0.7 WP9) the work of the
 * background: the cleaner (at opts.compact_rate), the removal of the segments it emptied, the nx pass, the free-space check, the scrub (at opts.scrub_rate).  Call about once per
 * second from the store's thread, which is not inside a read section; a call takes up to about 300 ms when there is work. */
int  store_tick(store_t *s);
/* start a new journal, flush the files, write the other superblock copy with the checkpoint LSN, remove what no superblock names any more (design 3.4 with a journal).
 * The flush runs without the writer mutex (a fuzzy checkpoint: see the top of dns_store.c); the call returns when the superblock is on disk. */
int  store_checkpoint(store_t *s);
/* The same, with the clean flag: what store_close() does, but the store stays open and usable (a server that stops while its workers may still look).  The next
 * writer call clears the flag again, durably, before it changes anything. */
int  store_checkpoint_clean(store_t *s);
/* Rebuild the derived tables (ix, sx, free list, counters, live bytes) from one sequential pass over zt and drop cells that are
 * damaged (CRC, impossible fields, an image location outside its segment) or duplicate a name or a source key, then checkpoint.
 * Heavy (O(zones), blocks the writer; readers continue on the old tables).  This is what the open does after a power loss,
 * and what a scrub calls: a zone whose zt cell is damaged is invisible and cannot be changed (-EBADMSG) until it is dropped
 * here; the caller then fetches it again.  (An image that fails its checksum is different: its zt cell is fine, and
 * store_set_known() releases it.) */
int  store_repair(store_t *s);

/* ---- 0.7 WP9: the cleaner, the scrub (design 3.2, 2.4) ---- */
/* The cleaner moves the live records of the segments that are mostly dead into the open segment (the journal makes each move one record: a crash leaves the old or the new location,
 * never both, never none) and then removes the empty segments.  It runs by itself from store_tick() (low priority, a bounded rate: opts.compact_rate); this call runs it now.
 * It also gives back the space of long names that were deleted (nx).  A segment is removed only when (a) a checkpoint after the last move is on disk, (b) every reader that could
 * still hold the old location has left its read section, and (c) no image that was read from it is held (MAP mode: store_img_release() not called yet): the segment is "pinned"
 * until then; in COPY mode nothing points into a segment.
 * max_bytes: stop after that many bytes were moved (0 = no limit).  finish: also make the checkpoint and remove the segments that are empty now (otherwise that happens at the
 * next checkpoint and tick).  Returns 0 or a negative errno; *rep (optional) says what happened. */
int  store_compact(store_t *s, uint64_t max_bytes, bool finish, store_compact_report_t *rep);
/* The scrub (design 2.4): every zone record is read; table record (CRC), index reachability, and for a stored zone the image (checksum, and opts.validate's structure check).
 * A bad image makes its zone KNOWN, so that it is read from the database again; damaged table records and index entries that do not lead to their zone are repaired
 * by store_repair() at the end of the pass.  store_scrub_run() does a whole pass now (no rate limit; blocks); the tick starts one by itself every opts.scrub_interval_s and runs it
 * in slices at opts.scrub_rate.  start / stop: for the operator (karictl store scrub). */
int  store_scrub_run(store_t *s, store_scrub_report_t *rep);
/* The operator's "clean now" (karictl store compact): the tick runs the cleaner without its rate limit until no segment is dead enough, then makes the checkpoint and removes the empty
 * segments.  Returns at once. */
void store_compact_request(store_t *s);
void store_scrub_start(store_t *s);
void store_scrub_stop(store_t *s);

/* ---- 0.7 S6: the error ring and the NOTIFY-due scan (design 6.6, 6.7) ---- */
/* `err.ring`: the last STORE_ERR_ENTRIES texts of zones that were refused or failed (rejection of a body, a failed install, ...), a fixed file of 14 MB (sparse until it is used) that
 * is written in place and wrapped; it is not journaled (a crash may lose the last entries) and it never holds the Backend's heap.  An entry says which zone id, which version stamp,
 * when, and why.  A zone id is reused after a delete: the caller checks the name (store_zone_get()) and the stamp before it shows a text.  Any thread may put and get. */
#define STORE_ERR_ENTRIES 65536u
#define STORE_ERR_TEXT    192            /* bytes of a text, the NUL included; longer texts are cut */
typedef struct store_err {
  uint64_t seq;                          /* 1, 2, 3 ... in the order they were put */
  uint32_t zid;
  uint32_t tag;                          /* 24 bits the caller chose (a hash of the zone's name): a zone id is reused after a delete, and the caller compares the tag before it shows the text */
  uint64_t stamp_gen;
  uint64_t time;                         /* unix time */
  char     text[STORE_ERR_TEXT];
} store_err_t;
int  store_err_put(store_t *s, uint32_t zid, uint32_t tag, uint64_t stamp_gen, const char *text);
/* the newest entry of the zone id that is still in the ring: 0, or -ENOENT (none, or it was overwritten).  O(1): a table of the zone ids that have an entry (made from the ring at the open), no scan;
 * the ring's own mutex is the only lock it takes, so the caller may hold any other.  A delete of the zone id forgets its text (store_delete()). */
int  store_err_get(const store_t *s, uint32_t zid, store_err_t *out);
/* forget the zone's text (a version of the zone was registered): a later store_err_get() of the zone id says -ENOENT until a new text is put (a record with an empty text hides the older ones) */
int  store_err_clear(store_t *s, uint32_t zid);
/* how many entries were ever put (the ring holds the last STORE_ERR_ENTRIES of them) */
uint64_t store_err_total(const store_t *s);
/* Next zone (by zid, from *cursor, which starts at 0) that has `flag` set in zt.flags, e.g. STORE_F_NOTIFY_DUE: 1 and *out filled, 0 at the end, -EBADMSG for a damaged record as
 * store_iter().  The flag itself is set and cleared with store_set_flags() (journaled: a NOTIFY that was due at a crash is due after the restart). */
int  store_flag_next(const store_t *s, uint32_t *cursor, uint16_t flag, store_zone_t *out);

/* ---- statistics, verification ---- */
void store_stats(const store_t *s, store_stats_t *out);                 /* O(views), no lock */
int  store_seg_info(const store_t *s, uint32_t num, store_seg_info_t *out);  /* num 1..seg_count */
/* Page-cache residency estimate: mincore() on up to `pages` random pages of the appended part of the segments (MAP mode; -ENOTSUP in
 * COPY mode, -errno when mincore() is refused, e.g. in a sandbox).  *sampled pages looked at, *resident of them in memory.  Bounded, no lock. */
int  store_resident_sample(const store_t *s, unsigned pages, uint64_t seed, uint64_t *sampled, uint64_t *resident);
/* 0.7 fix 7: are all pages of the stored image of this record in the page cache (mincore() on the record's range)?  MAP mode only; false in COPY mode, for a segment that is not open, or when the
 * record is too big to look at.  No lock, no open, no read: a worker may call it. */
bool store_image_resident(const store_t *s, const store_zone_t *z);
/* 0.7 fix 7: open (map) every segment now; store_image_resident() says no for a segment that is not open */
void store_open_segments(const store_t *s);
/* 0.7 fix 8: hot.list.  store_hot_write(): the zone ids (the most used first, at most STORE_HOT_MAX) are written to hot.list of the store's directory (not trusted by a reader until complete).
 * store_hot_read(): the list of this store (the uuid must be its own, the checksums right), malloc'ed, *n may be 0; -ENOENT when there is none, -EBADMSG when it is not trusted. */
#define STORE_HOT_MAX (4u << 20)
int  store_hot_write(store_t *s, const uint32_t *zids, size_t n);
int  store_hot_read(const store_t *s, uint32_t **zids, size_t *n);
/* Full consistency check (O(zones), takes the writer mutex): every record valid, every zone reachable through ix / sx, counters
 * and live bytes equal the recount, the free list intact, no duplicate names.  For tests, `karictl store verify`, the scrub. */
int  store_check(store_t *s, store_check_report_t *rep);

/* ---- test support ---- */
/* in every build (0 / NULL = off): called by a checkpoint after each of its steps outside the writer mutex (1: the journal was switched, 2: the journal before the switch is durable,
 * 3: the tables are written, 4: the superblock is written, 5: after each run of table pages written), and by a growth of the index built outside the mutex (1: the bigger index is built, 2: it was put in,
 * 3: after each round of its catch-up of the logged changes, with no lock held); tests make a step slow, or kill the process there */
extern void (*_Atomic store_test_ckpt_hook)(int step);
extern void (*_Atomic store_test_regrow_hook)(int step);
/* ... and by a commit (0.7): 1: the journal was switched to the file made ahead (writer mutex held), 2: the file before is synced (not closed yet), 3: the next file is made ahead */
extern void (*_Atomic store_test_commit_hook)(int step);
/* ... and before each sync of a commit's first part: 1: a segment, 2: the directory, 3: the journal file that an earlier commit kept */
extern void (*_Atomic store_test_sync_hook)(int what);
/* ... and by store_put() after it wrote the record before the writer mutex (no lock held but the writers of images'): a test changes the zone there */
extern void (*_Atomic store_test_prewrite_hook)(store_t *s);
/* the stores opened while this is set start no flusher thread (the writers make the due commits and checkpoints after the mutex) */
extern _Atomic bool store_test_no_flusher;
extern void (*_Atomic store_test_start_hook)(store_t *s, int step);      /* unit tests: the thread of the checkpoint of the start: 1: before each try, 2: after it (the writer mutex is held at both) */
bool store_test_start_joinable(const store_t *s);
extern _Atomic uint32_t store_test_start_say_ms;    /* ... how long it has run when that is said (0: 10 s), and a sixth of the time to the next line */
extern _Atomic uint32_t store_test_start_nap_ms;    /* ... and the first wait before it tries again on a full disk (0: 1 s) */
/* the record size the stores opened while this is set align their images to (0.7 attach-align): 0 = by the file system (ZFS in COPY mode), UINT32_MAX = no alignment */
extern _Atomic uint32_t store_test_align_rs;
extern _Atomic uint32_t store_test_cold_pct;    /* 0.7 tests: the share (percent) of the pages a no-fault lookup takes for not resident (store_reader_nofault()) */
extern _Atomic bool store_test_res_hold;        /* flake 103 tests: the residency thread takes no ask (the test drains the ring itself: store_residency_drain()) */
extern _Atomic uint32_t store_test_mincore_stall_ms, store_test_mincore_stall_every_ms;   /* flake 103 tests: every mincore(2) of the store inside a window of stall_ms that starts every every_ms (default 4000) waits to its end (a held pmap mutex) */
/* COPY mode reads a record into the image's buffer directly, not through the reading thread's buffer (0.7, store_image_read()) */
extern _Atomic int store_test_rbuf_off;
#ifdef KARIDNS_UNIT_TEST
/* called by store_journal_wait() before each of its waits (bg_mu held): a test sees that the waiter does not hold the writer mutex (store_test_writer_free()) */
extern void (*_Atomic store_test_jwait_hook)(store_t *s);
/* SIGKILL the process at the n-th crash point (0 = off); the points lie between every step of a write sequence (in every thread of the store) */
extern _Atomic long store_test_crash_countdown;
extern void (*store_test_crash_hook)(void);           /* called at every crash point before the countdown (a test copies the files there) */
extern const char *_Atomic store_test_rename_fail;
extern _Atomic bool store_test_open_as_07;            /* the open makes a store anew as it did before 0.8: when there is no superblock, whatever else is there (to compare with) */
/* called by the writer between the ops of a journal record that publish a zone (cells, indexes) and the counters op of the same record: the window in which a reader can see a new zone before the counters of its segment (0 = off) */
extern void (*store_test_before_counters)(store_t *s);
/* the logged index changes a growth's build makes inside the writer mutex at most (-1: the built-in 4096); the rest it makes in rounds with no lock */
extern _Atomic long store_test_rg_tail;
/* the longest wait of store_index_wait() in milliseconds (-1: the built-in 30000) */
extern _Atomic long store_test_rg_wait_ms;
/* a commit fails with -EIO at the n-th one (0 = off): a failed fsync */
extern _Atomic long store_test_fail_commit;
/* the n-th write of a run of table pages by a checkpoint fails with -EIO (0 = off) */
extern _Atomic long store_test_fail_ckwrite;
extern _Atomic long store_test_fail_map;
/* the n-th mapping of a run of written table pages from its file again (ck_release()) fails with ENOMEM and leaves the run unmapped, the worst a failed MAP_FIXED can do (0 = off) */
extern _Atomic long store_test_fail_release;
/* the n-th file that the first checkpoint opens to sync what a killed server left (settings.dat, the segments, the journal files) fails with EMFILE (0 = off) */
extern _Atomic long store_test_fail_open;
/* a growth of the table zc fails with ENOSPC (the growth of zt before it works: a disk that fills up between the two) */
extern _Atomic bool store_test_zc_grow_fail;
extern _Atomic bool store_test_cl_nomem;     /* the cleaner (COPY mode) has no memory for the buffer of a record of its victim */
/* the bytes of the table files (zt, zc, nx, the current ix and sx) equal the memory of the store: true after a checkpoint with the writers kept out (store_checkpoint_clean()) */
bool store_test_files_match(store_t *s);
/* fix B: the residency bit of page `page` of segment sn (MAP mode): its value before the call (-1: no such bitmap); set 1 sets it, 0 clears it, -1 only reads it; 2: mincore()'s answer for the page instead (1 mapped and resident); 3: its chunk is made as if not looked at for a long time (returns 0) */
int store_test_seg_bit(store_t *s, uint32_t sn, uint64_t page, int set);
/* fix B: one pass of the image sweep on the calling thread (with store_test_res_hold set, the residency thread makes none); the pages it looked at */
uint64_t store_test_residency_sweep(void);
bool store_test_res_pressed(void);              /* fix B: no image bit is trusted now (page reclaim seen by the residency thread) */
/* a hold of the writer mutex by the function `site` that lasted `us` microseconds (its start is set back): the counters of the holds as for a real one */
void store_test_hold(store_t *s, const char *site, uint64_t us);
/* is the writer mutex not held by the calling thread?  and: called before each retired index generation or segment is released (its memory unmapped, its descriptor closed) */
bool store_test_writer_free(store_t *s);
/* round 3 review L3: a writer in the middle of a change: holding the writer mutex, the word changes to v, written() is called, and once until() is true (NULL: never), at most ms milliseconds
 * later, the word is what it was */
void store_test_midwrite(store_t *s, int which, uint64_t off, uint64_t v, uint32_t ms, bool (*until)(void), void (*written)(void));
extern void (*store_test_retire_free)(store_t *s);
/* the journal ring: the leader's write of [pos, pos + len) fails with the errno this returns (0: it is written); a hook at the leader's steps (1: a round begins, 2: a span was
 * written); the rule-T wait of the checkpoint is left out (the negative control of the tests); the ring's size for the stores opened while it is set (0: 64 MiB) */
extern int (*_Atomic store_test_jw_fault)(uint64_t pos, uint64_t len);
extern void (*_Atomic store_test_jw_hook)(store_t *s, int step);
extern _Atomic bool store_test_no_rule_t;
extern _Atomic uint64_t store_test_jr_cap;
/* the extents of the ring that may be in use for the stores opened while it is set (3 .. 256; 0: 256); a probe of the free space now */
extern _Atomic uint32_t store_test_jx_cap;
void store_test_probe(store_t *s);
/* the rounds of the flusher's commit loop (a loop that spins shows here); the flusher stopped as the first step of a close does (the store stays usable: the writers make the due work) */
extern _Atomic uint64_t store_test_fl_loops;
/* the flusher's checkpoint thread: 1: it found a checkpoint due (ckpt_due()) and has not asked for the flags yet, 2: its st_ckpt() returned */
extern void (*_Atomic store_test_fl_ckpt_hook)(int step);
/* the longest span the leader writes at once (0: 4 MiB): a small one cuts records in the middle (the torn tails of the tests) */
extern _Atomic uint32_t store_test_jw_run;
void store_test_stop_flusher(store_t *s);
int store_test_dirfd_of(store_t *s);
/* a word (byte offset off, a multiple of 8) of the memory of a table: 0 zt, 1 zc, 2 nx, 3 the current ix, 4 the current sx (the tables are private memory since 0.7: a test that damages a cell
 * does it here, not in the file); poke marks it for the next checkpoint */
uint64_t store_test_peek(store_t *s, int which, uint64_t off);
void store_test_poke(store_t *s, int which, uint64_t off, uint64_t v);
/* a writer (store_put, store_set_known, store_delete, store_set_flags, store_set_stamp, store_set_digest, store_set_cursor; `op` is its name without the store_ prefix) returns the errno this returns (not 0) before it changes anything: a full disk, an I/O error (NULL = off) */
extern int (*store_test_write_fault)(const char *op, uint32_t zid);
/* called by store_stats() after it has read the index generation (the window in which a writer may retire it) */
extern void (*store_test_in_stats)(void);
/* the free bytes of the store's file system, as the test wants them (a negative value = ask the file system) */
extern int64_t (*store_test_fs_free)(void);
/* ... and its size (NULL: 1 GiB at least); the floor the journal keeps free (-1: jr_floor(), the default; >= 0: that many bytes) */
extern int64_t (*_Atomic store_test_fs_total)(void);
extern _Atomic int64_t store_test_jr_floor;
/* called at the start of every slice of the cleaner (writer mutex held) with the segment it is emptying: a test takes a reference of an image there (store_image_read does not need the mutex) */
extern void (*store_test_cleaner_step)(store_t *s, uint32_t victim);
/* 0.7 round 15, the allocations ahead: called with no lock held before the posix_fallocate() of the blocks ahead of the tables (site 1), before the thread of the segment ahead makes its file (2), and
 * inside the writer mutex before seg_create() makes a segment file (3): a test makes the disk slow there (NULL = off) */
extern void (*_Atomic store_test_ahead_hook)(store_t *s, int site);
/* called by the read-ahead thread before every page it reads (NULL = off): a test makes the read-ahead slow, and shows that store_close() waits for it */
extern void (*store_test_ra_page)(void);
uint64_t store_test_siphash(unsigned c, unsigned d, const uint8_t key[16], const uint8_t *in, size_t len);
uint32_t store_test_crc32c(uint32_t crc, const void *p, size_t n);
uint64_t store_test_sum64(const void *p, size_t n);
/* path of a store file (for damage tests), written into buf */
/* 0.7, the bulk fill: the segment bytes the bulk checkpoints count (the sum of the segments' used bytes) */
uint64_t store_test_seg_bytes(store_t *s);
/* the memory-limit the store applies now (store_opts_t.mem_limit, store_set_mem_limit()) */
uint64_t store_test_mem_limit(store_t *s);
void store_test_bulk_dump(store_t *s, char *buf, size_t n);
/* the first back-off of the checkpoint that ends a bulk fill after a failure (0: 1 s; it doubles up to 5 min) */
extern _Atomic uint32_t store_test_bulk_end_ms;
extern _Atomic uint32_t store_test_bulk_end_say_ms;   /* tests: ... and the line about it is said again after this time (0: 10 minutes) */
extern _Atomic uint32_t store_test_full_say_ms;   /* tests: the ERROR of a full store is repeated after this time (0: 10 minutes) */
/* 0.7, the index delta and the file builder (THE INDEX DELTA in dns_store.c): the memtable bytes (0: the default), the runs merged at once (0: 8), the builder's window in slots (0: 64 MiB / 8),
 * the index size up to which a growth inside the mutex is made at one half in anonymous memory (0: 64 MiB); the steps of a spill, a merge and a build (a test kills the process there); a write
 * of a run (1), a bucket (2) or a generation (3) fails with the -errno that the fault returns (0: none), and a non-zero answer for 4 makes the buffer of a run fail to be allocated (-ENOMEM);
 * the fence search of a run */
extern _Atomic uint64_t store_test_dx_mem_bytes;
extern _Atomic unsigned store_test_dx_fan;
extern _Atomic uint64_t store_test_fb_window;
extern _Atomic uint64_t store_test_rg_small;
extern _Atomic bool store_test_no_rg_spawn;
extern void (*_Atomic store_test_dx_hook)(store_t *s, int step);
extern int (*_Atomic store_test_ix_fault)(int what);
/* round 3: the bound of the delta's Bloom filter in bytes (0: the default) and the filters made so far (store#1); a hook of the scrub between the read of a cell and its index lookups (store#2) */
extern _Atomic uint64_t store_test_dx_bloom_cap;
extern _Atomic uint64_t store_test_dbloom_builds;
extern void (*_Atomic store_test_scrub_hook)(store_t *s, uint32_t zid);
extern void (*_Atomic store_test_scrub_recheck_hook)(store_t *s, uint32_t zid);   /* round 3 review L3: the scrub waited for the writer and looks the zone up again next */
extern void (*_Atomic store_test_scrub_wait_hook)(store_t *s, uint32_t zid);      /* round 3 review Low 3: the scrub found the index broken, the cell unchanged; it waits for the writer mutex next */
enum { STORE_DXS_SPILL_SORTED = 1, STORE_DXS_SPILL_WRITTEN, STORE_DXS_SPILL_PUBLISHED, STORE_DXS_MERGE_WRITTEN, STORE_DXS_MERGE_PUBLISHED, STORE_FBS_SCANNED, STORE_FBS_PLACED,
       STORE_FBS_MAPPED, STORE_FBS_CAUGHT_UP, STORE_FBS_PUBLISHED, STORE_DXS_MERGE_BEGUN };
uint64_t store_test_fence_lb(const uint64_t *f, uint64_t n, uint64_t h);
int store_test_forge_dup(store_t *s, uint32_t from, uint32_t to, bool source);
int store_test_fb_place(store_t *s, const uint64_t *h, const uint32_t *z, size_t n, uint64_t nslots, uint64_t window, uint64_t *out);
#endif
#if defined(KARIDNS_UNIT_TEST) || defined(KARIDNS_TEST_EVICT)
/* an append of an image record fails with the errno this returns (not 0) before it writes anything: the disk fills up between the free-space check and the write.  Also in the test build
 * of the server (karidns-evict: tests/run_secondary_store_test.sh check 8, KARIDNS_TEST_XFR_PUT_FAIL), never in a release build */
extern int (*store_test_append_fault)(uint64_t reclen);
#endif

#endif /* DNS_STORE_H */
