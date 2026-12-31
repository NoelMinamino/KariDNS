#ifndef DNS_DB_STORE_H
#define DNS_DB_STORE_H

#include "dns_mem_advice.h"

/*
 * dns_db_store - the zone store in the server (0.7 store S2 and S3).
 *
 * dns_store.c is the store itself (files, index, journal).  This module is what the server does with it:
 *
 *   - The directory.  The process that starts the server (the "Frontend" side of the privilege separation: it runs as root and has not forked the
 *     Backend yet) opens or makes the store directory, checks who owns it and who can write to it, takes an exclusive lock on it (one server per
 *     store) and hands the descriptor to the Backend by fork().  The Backend limits the rights of the descriptor (cap_rights_limit()) and the
 *     store opens its files beneath it (openat(), also in capability mode).  `database { store "<dir>" | none; }` names the directory; without it
 *     the default /var/db/karidns/store is used when /var/db/karidns exists (0.7.x, audit L12: a start as root makes /var/db/karidns, root 0755, as the
 *     package does, when /var/db exists; the server runs without a store, with a WARNING, when it cannot make or use it); an explicit directory that cannot be used refuses the start.
 *
 *   - S3: the store is the directory of the database zones.  db_store_start() installs the operations of g_dbdir (dns_server_internal.h): the lookup of
 *     the query path asks the store's name index at every suffix after the heap directory, a zone that is in memory (attached) has a registry element that
 *     the attach table of this module reaches by the zone id, a zone that is not in memory costs no heap at all.  What the registry asks of the store (a
 *     zone's record, its put and delete, the settings by id) is here too.  Without a store (`store none;`, the directory unusable, the store cannot be
 *     opened) g_dbdir stays NULL and every database zone is a zone of the heap directory, as before 0.7.
 *
 *   - Write-through.  The install of a zone (the ingest thread: dbreg_commit()) copies the version into the store before the zone is registered
 *     (dbdir_ops_t.put): the record's zid is the zone's id in the attach table.  A zone that the database deletes is deleted from the store with its element.
 *
 *   - Attach.  A query for a zone whose record is stored and that is not in memory is not fetched from the loader: the worker parks it with the attach deadline
 *     (200 ms) and asks the store threads; a store thread reads the image (MAP: a pointer into the mapped segment; COPY: a buffer), checks it (the store's
 *     checksum, the whole structure: zone_image_validate(), at every attach - the checksum is not keyed and detects damage, not a forgery; the apex name),
 *     makes the entry like an install does (zone_install_version(), dbreg_attach_store(): the element and the commit in one section of the registry's lock) and wakes the
 *     parked queries.  A record that is missing, stale or damaged falls back to the fetch (the queries that wait are given the park-timeout again).  The version
 *     of an attached zone counts for memory-limit with its image: the mapped bytes (MAP) or the buffer (COPY), the same number when the version is counted and when it
 *     is given back.  Detaching is the eviction of the cache manager (the record stays in the store); a MAP version keeps its segment mapped until the version is
 *     freed, after its grace period (zone_version_free() -> image_free()).
 *
 *   - Settings.  The interned settings text of a zone (its allow-query, allow-transfer, ... ) gets an id that the record names; the texts are in settings.dat
 *     in the store's directory, so that a zone that is not in memory can be answered and attached with the loader stopped.
 *
 * Threads: one ticker (the store's group commit and checkpoint), `store-threads` attach threads, and whoever calls the functions below (the ingest threads write,
 * the workers look).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "dns_config_parser.h"
#include "dns_store.h"
#include "dns_store_status.h"


/* ---- the directory (the process that forks the Backend) ---- */

/* Open (make) the store directory the configuration names, before the Backend is forked.  privileged: the process is root; uid / gid: the user the server will
 * run as (the directory is handed to it; -1 = no change).  true: the start goes on, with the store (db_store_dir_fd() >= 0) or without (off by configuration, the
 * default directory is not usable: msg then says why, for the log); false: the directory the configuration names cannot be used (msg says why): refuse the start.
 * A configuration without a database block does nothing. */
bool db_store_frontend_open(const database_config_t *db, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen);
/* the descriptor of the store directory (-1: no store); closed by db_store_frontend_close() in the process that does not use it (the manager after the fork) */
int db_store_dir_fd(void);
void db_store_frontend_close(void);
/* (db_store_dir_of(), db_store_dir_cfg(), db_store_wanted(): dns_config_parser.h, shared with karicheck) */
/* db_store_frontend_open() for the whole configuration (db_store_dir_cfg()); *level: the syslog level of msg (LOG_ERR for a soft failure, the start goes on) */
bool db_store_frontend_open_cfg(const server_config_t *cfg, bool privileged, uid_t uid, gid_t gid, char *msg, size_t msglen, int *level);
/* 0.7.x (audit L12): the parent of the default store directory `path` (db_store_default_parent()): true when it exists, or `root` made it (root, 0755; msg then says so,
 * *level LOG_NOTICE); false: the default store is off, msg says why and how to fix it, *level LOG_WARNING.  Called by the Frontend before the privileges are dropped. */
bool db_store_default_prepare(const char *path, bool root, char *msg, size_t msglen, int *level);

/* ---- the Backend ---- */

/* Open the store on the descriptor the process inherited, make the views, check that the store belongs to the configured databases, start the threads.  Before
 * enter_capsicum_sandbox().  true: running with the store, or without one (no directory handed over; a store that cannot be opened is logged and not used: the zones are
 * read from the database as before).  false: out of memory or a thread that does not start. */
bool db_store_start(const server_config_t *cfg);    /* (0.7: also without a database block: the core of the store for the secondaries' copies, dns_xfr_store.h) */
/* Stop the threads after they have done what is queued, checkpoint the store.  The Backend calls it at its end; the store stays open (workers may still look). */
void db_store_stop(void);
bool db_store_enabled(void);
/* the store applies memory-limit as the database side resolved it (dbreg_cache_limit()): db_ingest_start() calls it once the limit is known (the store opens before it is: it
 * depends on whether the store could be used) and the cache thread after every look at the configuration, so a reload is followed at once; the ticker does it every second too */
void db_store_mem_limit_sync(void);
/* 0.7 fix 8: start the background attach of the zones of hot.list (read by db_store_start(): the zones that were in memory at the last clean stop, the most used first).  The server calls it when it serves;
 * the thread waits for the attach requests of queries, takes at most 20,000 zones a second and stops at the high mark of memory-limit.  db_store_stop() ends it and writes the list of the zones in memory. */
void db_store_hot_start(void);
store_t *db_store_handle(void);
/* 0.7: the bound of the store's journal (store_journal_wait()), for a thread that holds none of this module's locks: the reconcile thread between the groups of a pass
 * (factor 2), the ingest thread once per pass of its loop (factor 4: it also answers the lookups, so it waits only where the bulk writer did not keep the journal down).
 * The microseconds waited (0: none, no store). */
uint64_t db_store_journal_wait(unsigned factor);
/* 0.7 first-fill latency: the same in slices (store_journal_wait_slice()): the ingest thread sends the requests of queries between them */
bool db_store_journal_wait_slice(unsigned factor, store_jwait_t *w, unsigned slice_ms);
/* 0.7 first-fill latency: a loader without the store protocol: the unlogged first fill begun when the store opened (bulk_begin_early()) is ended, on disk */
void db_store_bulk_early_cancel(void);
/* 0.7 first-fill latency (W2): a checkpoint of the store runs now (no lock; the ingest thread holds the fill to its old share meanwhile) */
bool db_store_ck_running(void);
/* 0.7: the store has no room for images (degraded: a body that comes is kept without one); the fill does not ask for bodies then (bulk_take()) */
bool db_store_full(void);
/* 0.8: does the store take no change now, and why: a text for the answers to an operator in buf (true), or nothing (false).  Not for a full disk: changes are served from memory then */
bool db_store_no_changes(char *buf, size_t cap);
/* 0.7: the wait for the build of the next index (store_index_wait()), for the reconcile thread between the groups of a pass (no lock held): a first fill adds zones faster than the build puts them in, and the growth inside the writer mutex that followed held it for seconds.  The microseconds waited (0: none, no store). */
uint64_t db_store_index_wait(void);

/* ---- the ingest threads ---- */

/* a batch ended: what it wrote to the store is made durable (group commit) */
int  db_store_batch_end(void);         /* (the commit's result: 0, or -errno; 0.7: it is also the acknowledgement of the deferred calls of the ingest and the reconcile threads) */
/* 0.7: this thread's store calls do not wait for their journal record (the ingest and the reconcile thread; off before the thread ends) */
void db_store_defer_thread(bool on);

/* ---- 0.7 WP7b: the loader's manifest and change entries against the store (the ingest thread; store design 5.3, 5.4) ----
 *
 * The loader keeps no table of the zones; it lists them (a pass: MANIFEST_BEGIN, pages, MANIFEST_END) or says which changed (CHANGES).  What the Backend does with an entry:
 *   - a zone it does not know: a record in the state KNOWN (the name index is complete after the pass; the body is fetched in the background, or when a query asks for it);
 *   - a zone whose version stamp (generation, changed_at of karidns_zone_state; the serial for a source without stamps; a zone without a state row is always asked for) is not the
 *     record's: the stamp is recorded and the record is marked STORE_F_STALE (its image keeps serving until the new body is installed); a zone the record has no image for stays KNOWN;
 *   - the same stamp: nothing.  A version that was refused (STORE_F_REJECTED_NEW) with this stamp is not asked for again; one over a limit of the configuration (STORE_F_REJ_LIMIT) is, when the configuration changes
 *     and at every pass of its view;
 *   - a zone whose id has another name (a rename) loses the old name; a name that another id holds is taken over;
 *   - a zone whose name the store cannot hold (the root zone) has no record: the Backend remembers it in a small list of its own (db_recon_apply()), fetches it like a
 *     secondary zone and serves it from the heap directory; it is logged once (NOTICE), counted (nonstore), and while a view has one its cursor is not kept (the next start lists the zones again);
 *   - a secondary or catalog zone is a KNOWN record with STORE_F_NONSTORE: it is a zone of the heap directory (never stored; a query finds the record only after a start, db_store_secondaries_came()), and the record only makes the next
 *     start load it again; a primary with its image that becomes a secondary, and a secondary that becomes a primary, keep what they are until the change is made (STORE_F_KIND_CHG).
 * A pass marks one bit per zone id; at its end (complete) the zones of the view that the pass did not list are deleted (the sweep), unless that would delete more than 20 percent of the
 * view's zones and more than 1,000 (decision D7, the mass-delete guard): then nothing is deleted, ERROR is logged and `karictl reload -force` (a pass that the operator asked for) deletes them.
 * The cursor and the identity of the database are kept in the superblock per view: the first 8 bytes of the identity are the hash of the view's configuration (the store was not filled from
 * another database), the rest is the loader's own identity. */
typedef struct {
  int64_t source_id;
  const char *name;              /* canonical, with the trailing dot */
  uint8_t kind;                  /* KDB_ZK_* (0 primary) */
  bool stamped;                  /* the stamp is real (the zone has a karidns_zone_state row) */
  uint64_t gen, time;
  bool has_serial;               /* a source without stamps: the SOA serial */
  uint32_t serial;
  bool force;                    /* the body is wanted whatever the stamp says (a reload of the zone) */
  bool hold;                     /* signer-wait (KDB_EF_HOLD): a zone the store has a body of keeps it; the new stamp is recorded with STORE_F_SIGNER_HELD and the body is not asked for (DBR_HELD) */
} db_recon_entry_t;
/* the result of an entry */
enum { DBR_UNSTORABLE = -2 /* a name the store cannot hold and the heap directory cannot key either (over 255 bytes of text, which only escapes make): the zone is not loaded */, DBR_ERROR = -1, DBR_SAME = 0, DBR_NEW, DBR_CHANGED, DBR_RENAMED, DBR_PENDING /* already asked for, not here yet */, DBR_KEPT /* refused with this stamp: not asked for again, but for a reload of the zone by name */, DBR_HELD /* signer-wait: the image keeps serving, the version waits for the signer */ };
/* apply one entry (a pass entry also sets the zone's bit); *zid receives the record's zone id (STORE_NONE: none); the view's name as the registry knows it */
int db_recon_apply(const char *view, const db_recon_entry_t *e, uint32_t *zid);
/* a CHANGES upsert: db_recon_apply() and the count */
int db_recon_change(const char *view, const db_recon_entry_t *e, uint32_t *zid);
/* the answer of a by-name lookup (the ingest thread): as db_recon_change(), and the record is marked for the pass that is going on: it is newer than the page the loader read before, so an entry of the pass does not change it and the sweep does not delete it (dns_db_store.c, lk_mark()) */
int db_recon_lookup(const char *view, const db_recon_entry_t *e, uint32_t *zid);
/* 0.7 M2: n entries (any n) as n calls of db_recon_apply() / db_recon_change() / db_recon_entry(), in order: res[i] and zid[i] are what the call for entry i returns (res: DBR_*) and gives back.  The records that
 * are new are written in groups of up to 32 (STORE_GROUP_MAX), one journal record, one hold of the mutex of the writers of the records and one decision of the commit policy for a group (store_set_known_n()); an entry
 * of a record that exists, a rename or an entry that has the name or the source id of one that waits in the group writes the group first, so the effect is that of the calls one after the other.  The
 * counters of a pass are counted once per call. */
void db_recon_apply_n(const char *view, const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid);
void db_recon_change_n(const char *view, const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid);
/* signer-wait: the records held for the signer by an earlier loader (STORE_F_SIGNER_HELD) are wanted by the scan again, so their version is read as it is (and the carry below ends) */
void db_recon_held_reset(void);
/* 0.7 signer-wait (d): a loader connected (HELLO).  The records held for the signer by an earlier loader (or before the server started again) keep their signed version serving: an entry
 * without KDB_EF_HOLD (a manifest pass, the drain of a start) records its stamp but does not ask for the body, and the scan does not ask for it, until db_recon_held_carry_end() (the first batch
 * of the loader said which zones still wait: an entry with KDB_EF_HOLD confirms a hold, BATCH_END KDB_BEF_SIGNER_SET ends it).  The end lets go of the holds that were not confirmed (the scan
 * asks for their bodies: read as they are) and returns how many holds this loader confirmed. */
void db_recon_held_carry(void);
size_t db_recon_held_carry_end(void);
/* 0.7 signer-wait without the store (the heap directory): a version that waits for the signer is served as it is (nothing signed was in memory: a fetch read it, or the loader sent it to a
 * server that had none): counted in store.recon.signer.unsigned and said, rate-limited, as the store does it.  db_signer_count(): a version in memory was held (signer.held, .held_in_memory),
 * a hold made before the loader started again was confirmed (signer.carried). */
void db_signer_unsigned_note(const char *view, const char *zone);
void db_signer_count(bool held_mem, bool carried);
void db_recon_entry_n(const db_recon_entry_t *e, size_t n, int *res, uint32_t *zid);
/* a pass over one view's source: false (why says why) when the store has no room for the view; force: the operator asked for this pass (the guard does not hold it back) */
bool db_recon_begin(const char *view, uint64_t estimate, bool force, char *why, size_t whylen);
/* one entry of the pass */
int db_recon_entry(const db_recon_entry_t *e, uint32_t *zid);
typedef struct { bool swept, held, failed; uint64_t total, unlisted, deleted; uint64_t duration_ms; } db_recon_end_t;
/* MANIFEST_END.  complete: every page was sent (else nothing is swept and no cursor is kept).  The cursor and the identity are made durable, not when the guard holds the sweep back (the view's cursor is made invalid then, so
 * that a restart makes a pass again and holds again), and not when an entry of the pass could not be recorded or a delete of the sweep failed (out->failed: nothing, or not everything, was swept) */
void db_recon_end(bool complete, uint64_t n_skipped, bool cursor_valid, uint64_t cursor, const uint8_t *ident, size_t ident_len, db_recon_end_t *out);
/* the stream ended in the middle of a pass: forget it (no sweep) */
void db_recon_abort(void);
/* a CHANGES delete: the zone of the source id (or of the name, when the loader has it) is deleted; 1 when something was deleted, 0 when there was nothing to delete, -1 when the store could not delete it (the zone stays: the caller does not keep its cursor, so that the delete is made again) */
int db_recon_delete(const char *view, int64_t source_id, const char *name);
/* before the CONFIG message is made (not in a read section): a view that has another source than the store was filled from gives no cursor from here on, until a pass over the new one is complete */
void db_recon_sources_refresh(void);
/* the loader begins a batch that it makes with the CONFIG of this generation (0: not known): with an older one than that of the change, the end of a pass, and a cursor, are of the source before */
void db_recon_batch_config(uint64_t gen);
/* the cursor of a view: false when the store has none for the loader (a first fill, another source).  ident: STORE_IDENT_MAX bytes */
bool db_recon_cursor_get(const char *view, uint64_t *cursor, uint8_t *ident, size_t *ident_len);
/* make the cursor durable (the entries it covers are recorded); a view whose guard holds a sweep back keeps no cursor (db_recon_end() made it invalid), so that a restart makes a pass again */
void db_recon_cursor_put(const char *view, uint64_t cursor, const uint8_t *ident, size_t ident_len);
/* a zone whose body is wanted (the background fetch): the records KNOWN or STALE that were not refused, the secondary and catalog records once per run.  *cursor: the zone id to continue at;
 * budget: how many zones to look at.  full: the store has no room for images, only the zones that db_store_full_takes().  1: an item; 0: the end of the store (cursor at the end); 2: the budget is used up without an item */
typedef struct { char view[STORE_VIEW_NAME_MAX + 1]; char zone[STORE_NAME_MAX + 2]; int64_t source_id; uint32_t zid; bool nonstore; uint64_t stamp_gen, stamp_time; } db_scan_item_t;
int db_recon_scan(uint32_t *cursor, unsigned budget, bool full, db_scan_item_t *out);
/* is the zone asked for while the store is full?  A secondary or catalog zone is (its settings), also a primary that is to become one, and the root zone; any other primary waits for the room */
bool db_store_full_takes(const char *view, const char *zone);
/* an entry of the loader could not be recorded since the last call, as the disk has no room for a record: the loader is told to send the batch again (BATCH_RESULT tag 7) */
bool db_recon_noroom_take(void);
/* is the line about an entry that could not be recorded due?  *last: when it was said; while the store is full once in ten minutes */
bool db_store_entry_line(_Atomic int64_t *last);
/* the scan passes the records of this view (on) until it is let go: its database cannot be read now.  The thread of the scan calls it */
void db_recon_scan_pause(const char *view, bool on);
/* the views of the CONFIG and which of them take zones from the database: the scan leaves out the records of the others.  true: one takes them that did not before */
bool db_recon_scan_views(const char (*names)[KARIDNS_VIEW_NAME_MAX], const uint8_t *db, uint32_t n);
/* the fetch of a secondary or catalog zone failed: it is wanted again at the next pass of the scan */
void db_recon_scan_retry(uint32_t zid);
/* what the Backend's entry for a zone asks the loader for: the version stamp, and np: the settings of a secondary or catalog zone, not the body of a primary.  An answer is used only while the entry is the one it was asked for (db_store_stamp_same()) */
typedef struct { uint64_t gen, time; bool np; } db_stamp_t;
static inline bool db_store_stamp_same(const db_stamp_t *a, const db_stamp_t *b) { return a->gen == b->gen && a->time == b->time && a->np == b->np; }
/* a zone whose settings were refused, or whose request failed and is made again at a time of its own: passed over by the scan until its record changes or it is let go */
int db_recon_hold(const char *view, const char *zone, const db_stamp_t *want, bool refused, uint32_t *zid);      /* refused: it was refused (else it is only put off).  DBC_OK: held, as *zid (STORE_NONE: no memory for it); else the zone is gone or wants something else now */
bool db_recon_held(uint32_t zid);
void db_recon_unhold(uint32_t zid);
void db_recon_unhold_zone(const char *view, const char *zone);
bool db_recon_write_hold(const char *view, const char *zone);      /* the store did not take its version: the scan passes it over (false: not held) */
bool db_recon_write_held(const char *view, const char *zone);
void db_recon_write_release(void);                /* ... all of them are asked for again */
int db_recon_write_probe(uint32_t *cursor);       /* ... one of them is; 0: there is none, 2: call again */
uint64_t db_store_images_put(void);
bool db_recon_mixed(const char *view);            /* its records may be another database's: it got another source, and no complete pass since */
bool db_recon_unhold_all(const char *view);       /* of the view (NULL: of all); true: there were some */
/* the figures of the reconcile (karictl store / dbstatus) */
typedef store_recon_t db_recon_status_t;        /* (dns_store_status.h: the report asks for it through a function) */
void db_recon_status(db_recon_status_t *out);
void db_recon_note_fetch(int what, uint64_t n);   /* DBR_FETCHED, DBR_FETCH_FAILED, DBR_IN_FLIGHT (a gauge) */
/* the reconcile thread (dns_db_recon.c) adds its own figures (store.recon.busy_pct ...) to what db_recon_status() gives; NULL: none */
void db_recon_set_status_fn(void (*fn)(db_recon_status_t *out));
enum { DBR_FETCHED = 0, DBR_FETCH_FAILED, DBR_IN_FLIGHT };

/* ---- a fetched body is installed only for the stamp it was asked for ----
 *
 * The ingest thread (a CHANGES entry, a manifest entry, a delete, the sweep of a pass) and the builder threads (the install of a body) both write the record of a zone.  The body of a fetch is for the
 * stamp the record had when the request was made; a record that has another stamp now (the database changed the zone again: the zone is wanted again) or none (the zone was deleted) must take nothing
 * from it, and the check and the install may not have a writer of the stamp between them (the version that is put gets the record's stamp: an old body would be installed under the newer stamp, and a
 * deleted zone would come back).  Every writer of a record's stamp or existence holds one mutex for its step; the commit of a fetched body holds it from the check to the end of the install. */
/* 0.7 signer-wait: a body of the fetch stream that the loader marks KDB_ZF_SIGNER_WAIT while the record of the zone has the stamp *expect: the record is held for the signer, as a CHANGES entry with
 * KDB_EF_HOLD holds it, when a signed version is here (the image, or the version in memory); true: held, the body is not installed.  false: nothing signed is here (or no such record): the body is
 * read as it is. */
bool db_store_fetch_hold(const char *view, const char *zone, const db_stamp_t *expect);
/* ... unless a forced entry asked for that body (`karictl reload <zone> force`, `reload -force`: the operator wants the version as it is): true once for such a record (the mark is taken) */
bool db_store_fetch_forced_take(const char *view, const char *zone);
/* what the Backend's entry for the zone asks for (the store's record, or the entry of a zone the store cannot name); *sid (may be NULL): its domain id.  false: there is no such entry (an unknown or deleted zone) */
bool db_store_zone_stamp(const char *view, const char *zone, db_stamp_t *out, int64_t *sid);
/* 0.8 A10: the SOA serial of the version of the zone that the store holds (an image): false when it has none.  The loader that makes a catalog zone goes on from it (FETCH_REQ tag 10). */
bool db_store_zone_serial(const char *view, const char *zone, uint32_t *serial);
/* 0.8: does the server answer from the version of the zone (source_id, name) that the loader asks about, or from a newer one (KDB_SV_*)?  From the records and the images alone, so nothing is remembered and nothing
 * is lost with a restart.  gen, time: the version (stamped); without one: the version the record wants.  force: a body read again whatever its stamp (only a record that wants nothing any more is an answer).
 * why: the reason of KDB_SV_REFUSED.  Called by the ingest thread when the entries that came before the question are recorded */
typedef struct { int64_t source_id; const char *name; bool stamped, force; uint64_t gen, time; } db_served_ask_t;
int db_store_served(const char *view, const db_served_ask_t *a, char *why, size_t whylen);
/* the zones of the view whose wanted version is not installed, from *pos on (0: the first), at most max of them and at most budget records looked at.  true: there are more records, from *pos on; *n: the zones found */
typedef struct { char name[1026]; int64_t source_id; uint32_t zid; uint64_t gen, time; int state; char why[200]; } db_unserved_t;
bool db_store_unserved(const char *view, uint32_t *pos, unsigned budget, db_unserved_t *out, unsigned max, unsigned *n);
/* the settings of a secondary or catalog zone, or the body of a zone the store cannot name, were taken as they were asked for with this stamp */
void db_recon_took(const char *view, const char *zone, const db_stamp_t *asked);
enum { DBC_OK = 0, DBC_STALE /* the entry has another stamp than the body was asked for, or is of the other kind */, DBC_GONE /* the entry is gone */ };
/* Start the commit of a body (after the install into the zone's entry, before dbreg_commit()); expect: the stamp it was asked for, NULL for a body that has no condition.  Always followed by db_store_commit_end()
 * on the same thread.  After DBC_STALE or DBC_GONE the store takes no version from this thread (dbreg_commit() of a zone that is in memory, whose entry was updated, still registers it; the caller does not
 * commit a new entry, and does not commit anything for DBC_GONE). */
int db_store_commit_begin(const char *view, const char *zone, const db_stamp_t *expect);
void db_store_commit_end(void);
/* 0.7 (CI flake row 53): before db_store_commit_begin(), the write of the image that the commit's put makes (so that the wait for the file system is not inside the records lock): the body as it goes to the
 * store (zone_image_t, the call of dbreg_commit_store_only()) or the version of the entry (the call of dbreg_commit()).  Nothing when no put can follow; db_store_commit_end() gives up a stage that no put used. */
struct zone_db_entry_s;
struct zone_image_s;
void db_store_commit_stage_img(const char *view, const char *zone, const struct zone_image_s *img, int64_t source_id, uint32_t serial, const uint8_t digest[32], zone_ext_shared_t *shared);
void db_store_commit_stage_entry(const char *view, const char *zone, struct zone_db_entry_s *entry, int64_t source_id, uint32_t serial, const uint8_t digest[32]);
bool db_store_rec_held(void);   /* tests: this thread is inside the records lock */
/* 0.7 signer-wait.  db_store_signer_keeps(): the zone's record is held for the signer by this loader (STORE_F_SIGNER_HELD since the loader connected): the version in memory is the one the hold keeps,
 * and a fetched body does not replace it.  db_store_signer_commit(), inside db_store_commit_begin() .. _end() after DBC_OK: the body is committed for a held record anyway (nothing signed was here to
 * keep: a query asked for a zone that had no image and no version in memory): the record is marked STORE_F_SIGNER_UNSIGNED and a WARNING says so (rate-limited, once for a hold). */
bool db_store_signer_keeps(const char *view, const char *zone);
void db_store_signer_commit(const char *view, const char *zone);
/* asked: what the answer was asked for (NULL: there was no entry); got: the entry that the use of the answer left (NULL: it was dropped).  Is the zone wanted, so that the scan of the wanted bodies has to ask for it again?  A record
 * that is KNOWN or STALE and not refused is, unless it is still the one of `got`; a secondary or catalog zone is when its record is another one now */
bool db_store_zone_wanted(const char *view, const char *zone);      /* a body or settings are wanted now, whatever the scan has passed */
bool db_store_wanted_again(const char *view, const char *zone, const db_stamp_t *asked, const db_stamp_t *got);
/* a stored primary becomes a secondary (dns_db_store.c, "the order of the writes"): the zone is brought into memory for the copy of its data (1: it is, 0: there is no data that can be used, -1: not now); the record
 * is marked before the commit and keeps the image (open), is a primary's again (undo), or loses the image once the secondary's copy is stored (done) */
enum { HOS_NONE = 0 /* no record, or the memory of a secondary */, HOS_NOIMAGE /* the record of a primary without an image */, HOS_PRIMARY /* ... with its image */, HOS_KEPT /* the record of a secondary that still has the image of the primary it was */ };
int db_store_handover_state(const char *view, const char *zone);
int db_store_bring(const char *view, const char *zone, bool last);
bool db_store_handover_open(const char *view, const char *zone, bool *made);
void db_store_mark_refused(const char *view, const char *zone, uint16_t set, uint16_t clear);      /* the loader refused what the record asks for; set, clear: STORE_F_REJECTED_NEW, STORE_F_REJ_LIMIT */
bool db_store_handover_undo(const char *view, const char *zone, int np);      /* np: what the record asks for then, 1 the settings of a secondary, 0 a body, -1 what it asks for now */
bool db_store_handover_done(const char *view, const char *zone);
#ifdef KARIDNS_UNIT_TEST
/* called by db_store_commit_begin(): where 0 before the step (no mutex held: another writer may come in), 1 inside it (every other writer of a record waits) */
/* the writes of the record of a primary that becomes a secondary: so many of the next ones of a step fail (-EIO).  OPEN: the record is marked before the commit; DONE: it becomes the memory of a secondary; UNDO: it is a primary's again */
enum { DBHO_OPEN = 0, DBHO_DONE, DBHO_UNDO, DBHO_N };
extern _Atomic int db_store_test_ho_fail[DBHO_N];
/* every attach by a store thread or the ingest thread fails with this cause (STORE_ATT_ERR_*; 0: off), and is counted */
extern _Atomic int db_store_test_attach_cause, db_store_test_attach_calls;
extern void (*db_store_test_commit_hook)(int where, const char *zone);
/* a thread of the test takes the records lock and keeps it until the test releases it (CI flake row 53: a staged commit that finds the lock taken for more than REC_STAGE_WAIT_MS gives its stage up); _start returns when it holds it, _release_join lets it go and joins it */
void db_store_test_rec_hold_start(void);
void db_store_test_rec_hold_release_join(void);
#endif

/* ---- 0.7 P3: what dns_xfr_store.c needs of the database for the copies of the database secondaries ---- */
struct zone_db_entry_s;
/* the id in settings.dat of the settings of a database zone's entry (made durable when it has none yet); 0: no settings, no id could be made, or not a database zone */
uint32_t db_store_settings_id_of(const struct zone_db_entry_s *e);
/* the settings of an id of settings.dat (borrowed: the table keeps its reference for the life of the process); NULL: no such id, or its text could not be loaded */
zone_ext_shared_t *db_store_settings_by_id(uint32_t id);
/* ---- 0.7 P4 (secondary store R1, D5): the settings a primary sent with a secondary zone, kept in settings.dat as a second kind of text ----
 * the id of sh (a zone_rx_settings_parse() result with its key): found, or appended and made durable; 0: none (no key, no settings.dat, the cap of received texts is reached: R2) */
uint32_t db_store_rx_settings_id(zone_ext_shared_t *sh);
/* the received text of an id, read from settings.dat and parsed again (hostile: checked as the start checks the file, then the restricted parser): a new reference (refs 1), or NULL
 * (no such id, another kind, damaged, not accepted) */
zone_ext_shared_t *db_store_rx_settings_get(uint32_t id);
/* the received texts in settings.dat (ids, octets of their records) and the texts not kept because of the cap */
void db_store_rx_stats(uint64_t *texts, uint64_t *bytes, uint64_t *capped);
#if defined(KARIDNS_UNIT_TEST) || defined(KARIDNS_TEST_EVICT)
extern int64_t db_store_test_rx_cap_ids;     /* the cap on the ids of received texts (-1: 1/8 of the ids); the test build (karidns-evict) takes it from KARIDNS_TEST_XFR_RX_CAP */
#endif
/* does the zone need the secondary's copy: has its record in the database view no image to answer from after a restart?  1: that of a secondary or catalog consumer (STORE_F_NONSTORE), or one without a body (KNOWN:
 * a secondary that is to become a primary, or a primary whose version the store could not take); *sid is its domains.id, *image: it still has the image of the primary it was, and is not to be a primary again.  0: it has, or there is no such record.
 * -1: the record cannot be read now: nothing is deleted for it */
int db_store_copy_need(const char *view, const char *zone, int64_t *sid, bool *image);
/* can the store name the zone in a database view (not the root, not longer than STORE_NAME_MAX)?  A name it cannot is a zone of the heap directory only (un_apply()): its copy is not kept (W12) */
bool db_store_name_ok(const char *zone);

/* ---- 0.8 B3: the zones of the store for the feeds (publish-feed; dns_db_repl.c).  Not in a read section ---- */
/* the identity of the view's source by the configuration in force: false: the view takes no zones from a database.  Also without a store */
bool db_store_view_ident(const char *view, uint64_t *id);
/* NULL: the store has the whole list of the zones of this view, made from the source that the configuration in force names; else why not */
const char *db_store_list_state(const char *view);
/* Changes of the database begin to be recorded for the view (true), or all of them are (false).  Kept across a restart */
void db_store_list_half(const char *view, bool half);
/* So many domains of the view's database have a name that cannot be read (KDB_NONAME_MAX: or more), as the loader said last: while there is one the list cannot be whole */
void db_store_list_noname(const char *view, uint32_t n);
typedef struct {
  char name[STORE_NAME_MAX + 2];                    /* with its trailing dot */
  int there;                                        /* 1: it has data; 0: its name is known, and its data has not come, or was refused; -1: not a primary zone */
  uint64_t key;                                     /* as dbreg_feed_look() has it */
  uint64_t loc;                                     /* where the data is: in this order it is read fastest */
  uint32_t settings;                                /* for db_store_settings_by_id() */
} db_store_feed_t;
/* The next primary zone of the view from *cursor (0: the first); also those that the store cannot name.  1; 0: there is none any more; -EBADMSG: a record that cannot be read, and the cursor is past it */
int db_store_feed_next(const char *view, uint32_t *cursor, db_store_feed_t *out);
/* one zone; false: there is no record that can be read */
bool db_store_feed_one(const char *view, const char *zone, db_store_feed_t *out);
/* The data of a zone, checked as for an attach (the structure, the zone's own name).  0 and *img: db_store_feed_release() has to follow; a negative errno */
int db_store_feed_body(const char *view, const char *zone, store_img_t *img);
void db_store_feed_release(store_img_t *img);

/* ---- attach (the store threads) ---- */

/* the attach of one request, on the calling thread (what a store thread does with every request; a test calls it too; the zone with its trailing dot) */
void db_store_attach_zone(const char *view, const char *zone);
/* 0.7 D6: what the store tells the memory advice (dns_mem_advice.h): its mode and the size of the images it holds (the size of a zone is measured, not assumed); nothing is changed when there is no store */
void db_store_ma_inputs(ma_in_t *in);
bool db_store_scrub_running(void);      /* 0.7.x (audit L18): a scrub pass reads the store (its page faults are not the traffic's) */
/* a first fill is going on: the reconcile has zones without an image and a pass or the background fetch of their bodies is running.  The server's own notices about the traffic ("memory-limit is too small") wait for it. */
bool db_store_filling(void);
/* 0.7 fix 8: a first fill whose first pass (the list of the zones) has not ended: the store does not know every zone yet (warm-before-serve holds the queries until it does) */
bool db_store_directory_wait(void);
/* the loader has sent the secondary and catalog zones that the store knew at the start (the ingest thread): until then a query that finds only the record of one finds a zone that is not ready.  It is so again from
 * db_store_views_change() on, when a view takes zones of the database that took none before (the thread that loads the configuration, before it publishes n).  db_store_secondaries_gen(): the generation of the last
 * such configuration (0: none); came(gen) does nothing when there is a later one */
void db_store_views_change(const server_config_t *o, const server_config_t *n);
uint64_t db_store_secondaries_gen(void);
void db_store_secondaries_came(uint64_t gen);
void db_store_cold_counts(uint64_t *walks, uint64_t *found);   /* 0.7: the store threads' walks of cold names (dns_park.h park_cold_ask()), and those that found a zone */
/* the background attach of hot.list: before each batch a thread lets the attach requests of queries that wait go first for at most HOT_YIELD_US, in naps of HOT_NAP_US (dns_db_store.c hot_defer(); the tests read the ratio) */
#define HOT_YIELD_US 400
#define HOT_NAP_US 50
/* ... of one view (its id in the store, zref_view_sid(); a view that has none: false) */
bool db_store_view_pending(int sid);
/* 0.8 K6: how many views that take zones from the database in the configuration in force still wait for the first pass of the store (a bit of db_store_directory_wait() that belongs to a view the configuration
 * has dropped, or set to "database none;", does not count: nothing clears it; a view of the configuration that the store has not registered yet does count).  out (may be NULL, cap 0) gets their names separated by ", ", cut at cap.  Any thread. */
unsigned db_store_pending_views(char *out, size_t cap);
/* in every build (dns_db_store.c: the coverage of the test programs and of karidns merges) */
extern int db_store_test_stg_fail;
extern _Atomic bool db_store_test_not_resident;
extern _Atomic bool db_store_test_resident;
extern void (*_Atomic db_store_test_adopt_hook)(void);
extern _Atomic bool db_store_test_adopt_noview;
extern void (*_Atomic db_recon_test_entry_hook)(void);   /* called at every entry of a manifest pass (tests: an entry that takes time) */
extern _Atomic int db_store_test_bits_fail;               /* the bit of the n-th entry of a pass cannot be set (0: off) */
extern _Atomic int db_store_test_un_delete_fail;          /* the n-th delete of a sweep of the zones the store cannot name fails (0: off) */
extern _Atomic int db_store_test_ren_delete_fail;         /* the n-th registry delete of an old name (a renamed zone) or of a zone of the heap directory (an entry, a change's delete) fails (0: off) */
extern _Atomic int db_store_test_plog_fail;                       /* the log of a growth of the attach table that is being prepared cannot grow (the number of times) */
extern void (*_Atomic db_store_test_prep_hook)(int where);       /* the thread that prepares the growth of the attach table calls this when it starts, before its read section (where 1), and after it has copied the table, before it takes the lock (where 0) */
struct dbdir_rec;
extern void (*_Atomic db_store_test_batch_hook)(struct dbdir_rec *rec);   /* called for the record of every job of a batch of attaches just before the batch is registered */
extern _Atomic bool db_store_test_hot_pending;                    /* the threads of hot.list see attach requests of queries that wait (tests: they are never starved by them) */
extern void (*_Atomic db_store_test_hot_hook)(uint32_t zid);   /* called by the threads of hot.list before each zone (tests: the order, and time) */
extern _Atomic bool db_store_test_hot_stuck;                   /* the threads of hot.list see attach requests that wait and are not served (tests: the list gives way once, not for the whole time) */
extern _Atomic uint64_t db_store_test_hot_naps;                /* the naps the threads of hot.list took for the queries (tests) */
#ifdef KARIDNS_UNIT_TEST
extern int db_store_test_set_fail;                      /* the n-th set_put_slot() of the settings table fails (0: off) */
extern int db_store_test_attach_reserve_fail;           /* the n-th reserve of room in the attach table fails (0: off) */
extern _Atomic(const char *) db_store_test_rec_fault_zone;   /* the store cannot read the record of this zone (name with its trailing dot; NULL: off): a damaged cell */
extern void (*_Atomic db_store_test_build_hook)(uint32_t zid);   /* an attach (not a worker's) has read the record of the zone and is about to read its image (tests: a new version comes between the two) */
extern _Atomic uint32_t db_store_test_stale_zid;        /* round 3 db-store#1: the record read again after a STALE attach is the one of this zone id (0: off): as if the cell had been reused meanwhile */
void db_store_test_attach_zid(const char *view, const char *zone, uint32_t zid);      /* round 3 db-store#1: the attach of a zone by name with the zone id the caller read (quiet: no fetch) */
#endif

/* ---- 0.7 store S5 (design 6.7): the texts of rejected zones ----
 * The server keeps the text of the last rejection of a zone in a ring of 512 texts in memory (dbreg_err_note() / dbreg_err_get(), dns_server_internal.h): a rejected zone of the store has no registry
 * element for it.  When the store keeps the texts in a file (err.ring, by zone id) it installs three functions once, after db_store_start(), with
 *     static const dbreg_err_sink_t sink = { put, get, clear };  dbreg_err_set_sink(&sink);
 * put(zid, text): record the text of the zone's last rejection (the ring in memory has it too); get(zid, out, cap): the text, false when there is none; clear(zid): forget it (a version of the
 * zone was registered).  The server calls them without a lock held, from the thread that rejects or registers, and asks the sink only for a zone the memory ring does not have (a zone whose text
 * was pushed out, or a rejection from before a restart).  A zone with no record (zid 0xFFFFFFFF) is never given to the sink. */

/* ---- counters (tests; `karictl store` has the counters of dns_store_status.h) ---- */
typedef struct {
  uint64_t wt_queued, wt_inline, wt_put, wt_skipped, wt_deleted, wt_invalidated, wt_errors, wt_dropped;     /* wt_put: versions written; wt_skipped: the store had the version; wt_deleted; wt_invalidated: records set back to "known" */
  uint64_t attach_ok, attach_stale, attach_missing, attach_damaged, attach_fallback, attach_resident, attach_busy;
  uint64_t attached_bytes;       /* image bytes counted for the versions that were attached and are not freed yet */
  uint64_t versions_live;        /* attached versions not freed yet (their images are not given back) */
  uint64_t validated, validate_ns;   /* images checked by zone_image_validate() at an attach, and the nanoseconds that took */
  uint64_t pin_waits;            /* (unused since S3) */
  uint64_t pinned_peak;          /* (unused since S3) */
  /* 0.7 fix 7, the worker's attach: ok = attached and answered on the worker; the others are why not (cold: the pages are not in the page cache or the mode is COPY; over: above the hard line of memory-limit; claim: another
   * worker or a store thread has the zone; fail: the image or the entry could not be made (the store threads try and fall back); decline: a name server zone of the zone has to be attached too, or a view shared by in-view; full: the staging table or
   * the ring was full); adopted / lost: the staged zones that a store thread registered / found already in memory, changed or gone */
  uint64_t wa_ok, wa_cold, wa_over, wa_claim, wa_fail, wa_decline, wa_full, wa_adopted, wa_lost, wa_ns, wa_max_ns, wa_slow;
  /* 0.7 fix 8, hot.list: state 0 none, 1 attaching, 2 done, 3 stopped at the high mark of memory-limit, 4 off; listed: the ids that were read at the start; attached / skipped: the zones it attached / that were in memory or not stored; written: the ids written at the last stop */
  uint64_t hot_state, hot_listed, hot_attached, hot_skipped, hot_written;
  uint64_t hot_threads, hot_per_s;   /* 0.7 M4: the threads of the list, and the zones a second they attached (from the start of the list to now, or to its end) */
} db_store_counters_t;
void db_store_counters(db_store_counters_t *out);

#endif /* DNS_DB_STORE_H */
