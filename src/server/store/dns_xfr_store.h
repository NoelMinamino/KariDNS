#ifndef DNS_XFR_STORE_H
#define DNS_XFR_STORE_H

/*
 * dns_xfr_store - the secondaries keep what they transferred in the zone store (0.7).
 *
 * What is stored: the frozen image of a secondary's active version and the 32-byte secondary state (dns_xfr_state.h) in the record's digest, in the reserved store view
 * `_karidns-xfr` (KARIDNS_XFR_STORE_VIEW) under the key "<tag><k>.<zone>".  Who: configuration secondaries (`zone { type slave; }`, with or without `file`), catalog zones
 * that are secondaries, and their members (RFC 9432).  Database secondaries (B7b) are P3 and are not stored here yet.
 *
 * Writes (3.1): the end of every refresh (the transfer thread, holding the entry's is_transferring, no lock): a transfer puts image + state in one store_put_ex(NO_DEGRADE)
 * (the old copy survives a full disk); an up-to-date answer writes the state alone when the record already holds the copy of this serial, else the whole image (M2); a failure
 * writes the attempt time and the failure bit only.  After every write the entry is checked again: a record of an entry that left meanwhile is deleted (M6).
 *
 * Start (4): every secondary entry is made with restore_pending (the tick does not refresh it); the restore thread (`xfr-restore`, started by the store core before the sandbox)
 * installs the stored copy under the entry's writer lock when the entry has no version, or when the copy wins against the version of its `file` (D7), sets the serial and the
 * timers (the expire clock is not reset by a restart: RFC 1034 §4.3.5, RFC 7314), and clears the bit.  Every snapshot rebuild only asks the thread for a pass (M4 d); the pass
 * restores the new entries and deletes the copies of the zones that left (the diff GC over the zone ids of the reserved view, M6/R3).
 *
 * Lock order: the store is never called with an entry's writer lock held, nor inside an RCU read section that a store writer could wait for (the version to put is pinned with
 * xfr_refs).  Capsicum: everything is beneath the store's directory descriptor (no new open, Rule 2).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "dns_config_parser.h"
#include "dns_store.h"
#include "dns_store_status.h"
#include "dns_xfr_state.h"

struct zone_db_entry_s;

/* ---- the store core (dns_db_store.c) ---- */
/* the supervisor, before the initial load of the configuration: a store is configured, so the secondaries are made restore-pending (cleared by the core start when it does not run) */
void xfr_store_want(bool on);
/* the core start: the reserved view (allocated before the views of the database), the restore thread.  quarantined: the store was moved aside (W3: the ERROR
 * line names the secondaries that start without their copy).  false: no copies (every pending bit is cleared; the server runs as before) */
bool xfr_store_core_start(store_t *st, bool quarantined);
/* the store did not open, or there is none: the pending bits are cleared, the secondaries run in memory only */
void xfr_store_core_off(void);
/* the main thread waits for the first restore pass up to budget_ms before it lets the workers serve (D4); the rest goes on in the background */
void xfr_store_wait_start(unsigned budget_ms);
/* stop the restore thread (db_store_stop(), before the store's checkpoint) */
void xfr_store_stop(void);
/* the store view of the copies (-1: none) */
int  xfr_store_vid(void);
bool xfr_store_active(void);
/* 2.2: two configured views whose names have one store tag: the later view's secondaries are not persisted (a WARNING once).  Called by every pass of the restore thread; returns the number of views left out */
int  xfr_store_config_check(const server_config_t *cfg);

/* ---- P3: the database secondaries (SLAVE kind 4, CONSUMER kind 5; 3.3, 4.4, 5) ----
 * Their copies are records `<tag>d.<zone>` of the reserved view, written by the end of every refresh like the others, with the id of the zone's settings (settings.dat) in the record and the
 * domains.id in the identity.  The restore thread's start gives every stored `d` copy to the ingest thread as a restore job (db_ingest_xfr_restore_post()); the job makes the entry from the
 * copy when the reconcile's record of the zone agrees (xfr_store_db_restore()), and job_execute_secondary() restores the copy into an entry it makes.  The DB delete paths ask for a pass
 * (g_xfr_ops->db_gone); its GC deletes a `d` copy whose zone the registry no longer has, once every restore job of the start has run (R3). */
/* the ingest thread: one restore job is done (the last one opens the GC of the `d` copies) */
void xfr_store_db_job_done(void);
/* the stored `d` copy of (view, zone): its kind, the id of its settings and its identity; false: none (or not STORED, or not of a database kind) */
bool xfr_store_db_copy(const char *view, const char *zone, int *kind, uint32_t *settings, uint64_t *identity);
/* what the `d` copy of (view, zone) has: the data of the primary the zone was (no transfer came since), or the data of a transfer (also a copy that cannot be used or read: it is not known to be the older data) */
enum { XFR_COPY_NONE = 0, XFR_COPY_PRIMARY, XFR_COPY_TRANSFER };
int xfr_store_db_copy_state(const char *view, const char *zone);
/* a stored primary becomes a secondary (the ingest thread, before its record is marked): the copy it may have of an earlier life goes.  false: it could not be deleted */
bool xfr_store_db_copy_clear(const char *view, const char *zone);
/* does the published snapshot have every secondary and catalog consumer of the database (the ingest thread)?  Until it does no copy of a member is deleted in a view that takes zones of the database */
void xfr_store_db_known(bool known);
/* the image of a primary was stored for a record that had none: the GC looks at the copy the zone may have */
void xfr_store_db_primary_stored(const char *view, const char *zone);
/* no copies are kept in this run (xfr_store_active() is false): the records that keep the image of a primary that was becoming a secondary are primaries again */
void xfr_store_undo_kept(store_t *st);
/* delete the `d` copy of (view, zone) when it is still the copy of this identity (the row went while the server was stopped) */
void xfr_store_db_copy_drop(const char *view, const char *zone, uint64_t identity);
/* restore the copy into a new entry of a database secondary before it is registered (the ingest thread; the entry's xfr_db_sid is set); true: installed */
bool xfr_store_db_restore(struct zone_db_entry_s *e);
/* round 3 (P1-B): the copy of the primary's data that a database secondary starts with after a type change is stored as its copy (XFR_SF_ANY_SERIAL), after the commit (the ingest
 * thread); no store: nothing */
void xfr_store_db_handover(struct zone_db_entry_s *e);
void xfr_store_db_handover_claimed(struct zone_db_entry_s *e);      /* ... the caller holds is_transferring of the entry, and keeps it */

/* ---- 0.8 B3: the zones of the feeds of other servers (dns_repl_sub.c; ZONE_SRC_REPLICA) ----
 * Their copies are records `<tag>r.<zone>`, and each feed has one `<tag>s.<feed>` with the time of the whole feed (dns_xfr_state.h).  Only the thread kd-repl-in writes and deletes them, but for the sweep of the restore
 * thread at the start: the copies of views that take no feed, and of names that the configuration or the database has.
 * What has to be true at every moment: a copy without XFR_SF_STILL has the version that its feed, by its identity, called the present one at the time in the record of this feed.
 * The start: db_store_start() reads the records and makes an entry for each copy before the first query; the restore thread installs them, like those of the secondaries. */
/* the end of db_store_start(), on each of its ways out */
void xfr_store_replicas_start(const server_config_t *cfg);
/* copies can be written now, and every one of the start has been tried once */
bool xfr_store_replicas_on(void);
bool xfr_store_replicas_tried(void);
/* every stored copy of a secondary was tried, those of the database and of the members of catalogs too, or there are none in this run: what has no version now needs a transfer */
bool xfr_store_secondaries_tried(void);
/* the records of the feeds that the start found: *n of them, valid from xfr_store_replicas_tried() on, for one caller */
/* the manifest that was in force last, as far as another one has to be compared with it after a start: the beginning of its id, and when it was last known to be the present one then (0: not known).  All zero: none */
#define XFR_REPL_LIST 8
typedef struct { uint8_t id[XFR_REPL_LIST]; time_t ok; } xfr_repl_list_t;
typedef struct { uint32_t tag; time_t last_ok; xfr_repl_list_t list; char feed[64]; } xfr_repl_sub_t;
xfr_repl_sub_t *xfr_store_replica_subs(size_t *n);
/* what there is of the zone.  mine: by its identity the copy is of the feed that has the entry (or the entry has none).  useless: the restore could not use the image (a limit, another version of KariDNS): it stays for a
 * start that can, so what is said of it has to be true all the same.  false: nothing */
typedef struct { bool image, still, mine, useless; uint32_t serial; time_t last_ok; } xfr_repl_copy_t;
bool xfr_store_replica_look(struct zone_db_entry_s *e, xfr_repl_copy_t *o);
/* the version that the entry serves, with its last_successful_transfer; 0 or a negative errno: the copy is as it was (-EFBIG: this version has no room in a store) */
int  xfr_store_replica_put(struct zone_db_entry_s *e, bool still);
/* the copy that is there, if it has this serial: the feed of the entry, the time, XFR_SF_STILL */
int  xfr_store_replica_mark(struct zone_db_entry_s *e, uint32_t serial, time_t last_ok, bool still);
/* the time of a feed, and its manifest (NULL: none); 0: the record goes */
int  xfr_store_replica_sub(const char *view, const char *feed, time_t last_ok, const xfr_repl_list_t *list);
/* The only place that deletes a copy of such a zone, and not without asking.  goes(): as in replica_change_t, asked with the lock of the registry when a replica of this name is served; none is: nothing has to be asked.
 * 1: there is none any more; 0: it stays; a negative errno: it could not be deleted.  Not durable before xfr_store_replica_commit() */
int  xfr_store_replica_delete(const char *view, const char *zone, bool (*goes)(void *ud, const char *name, bool local), void *ud);
int  xfr_store_replica_commit(void);
/* The copies of views that take no feed any more, and those of names that the configuration or the database has now, go: the restore thread does this at the start, and the thread of the feeds when a reload came before it
 * knew the zones of the start (the configuration of this generation was that of the start) */
uint64_t xfr_store_replicas_gen(void);
void xfr_store_replicas_sweep(void);
/* the store has room again since this was asked last */
bool xfr_store_replica_room(void);
void xfr_store_room_again(void);                    /* (the store's tick) */
/* once more for a copy that found no memory at the start.  true: the entry has its version */
bool xfr_store_replica_restore(struct zone_db_entry_s *e);

/* ---- the control channel ---- */
/* zonestatus of a secondary: the `Store:` and `Last-refresh` lines (and `Expired:` when it is) appended to out (a NUL-terminated text); the length written */
size_t xfr_store_zonestatus(struct zone_db_entry_s *e, const server_config_t *cfg, char *out, size_t cap);

/* ---- the expired secondaries (D9; the control thread's tick) ---- */
/* the tick's walk: begin, one call per secondary that has a primary, end (the summary, the hourly lines, the gauge) */
void xfr_expiry_begin(time_t now);
void xfr_expiry_entry(struct zone_db_entry_s *e, const server_config_t *cfg, time_t now);
void xfr_expiry_end(time_t now);
/* the tick's 30 s safety net (R2'): true when entries wait for a restore and the restore thread made no progress for 30 s (the tick then clears every bit it meets) */
bool xfr_restore_stuck(void);
void xfr_restore_note_timeouts(uint64_t n);
/* the wait (ms) before the restore thread's next pass after a pass that put its GC off because the snapshot changed (deferred); 0 when it did not (*cnt is the count of the
 * fast tries, kept by the thread): after the fast tries the wait is longer but never a stop (R3 xfr-features#2).  Exported for the unit test. */
unsigned xfr_gc_defer_wait_ms(bool deferred, unsigned *cnt);

/* ---- counters (karictl store: xfr.*, secondary.*) ---- */
typedef store_xfr_t xfr_store_counters_t;           /* (dns_store_status.h) */
void xfr_store_counters(xfr_store_counters_t *out);
/* the gauges of the tick's last walk (karictl status): the expired secondaries, those answered from stale data, those answered SERVFAIL */
void xfr_store_expired(uint64_t *expired, uint64_t *stale, uint64_t *servfail);

#ifdef KARIDNS_UNIT_TEST
/* tests: the restore thread calls this before every entry it restores (a test holds it there, or stops it); the queue's walk is asked for again */
extern void (*_Atomic xfr_store_test_restore_hook)(struct zone_db_entry_s *e);
/* tests: the restore of the zone of this name (absolute, as the entry's domain) reads its copy as if no memory were left (-ENOMEM) */
extern const char *_Atomic xfr_store_test_read_enomem;
/* tests: the time the item in work may take beyond the safety net's 30 s (what the restore thread sets from the size of the image it reads) */
void xfr_store_test_item_allow(int64_t ms);
size_t xfr_store_test_late(void);                                    /* so many decisions of the restore, and deletes of copies that left, wait for that end */
bool xfr_store_test_put_off(void);                                   /* a write waits for the end of the checkpoint of the start, or of a fill, or the pass that makes it is not over */
void xfr_store_test_zs_add(uint32_t zid);                             /* a copy that a test wrote itself is one the GC knows */
size_t xfr_store_test_gone(void);                                    /* how many lists of zones that left are kept */
pthread_mutex_t *xfr_store_test_copy_lock(const char *key, size_t klen);      /* the lock of a copy, not taken */
/* tests: a pass calls this after its walk and restores, before the GC decides whether to defer (a test publishes snapshots there, as a stream of database deltas does) */
extern void (*_Atomic xfr_store_test_pass_hook)(void);
extern void (*_Atomic xfr_store_test_gc_hook)(const char *key);       /* the GC is about to delete this copy, or to look at it (one of a database secondary) */
/* tests: so many of the next writes of a copy find no room (-ENOSPC) */
extern _Atomic int xfr_store_test_put_fail;
/* tests: so many of the next deletes of a record of this module fail */
extern _Atomic int xfr_store_test_del_fail;
/* the looks of xfr_store_db_primary_stored() at the index of the store */
extern _Atomic uint64_t xfr_store_test_stored_looks, xfr_store_test_gone_asks;
#endif

#endif /* DNS_XFR_STORE_H */
