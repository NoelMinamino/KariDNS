#ifndef DNS_DB_INGEST_H
#define DNS_DB_INGEST_H

/*
 * dns_db_ingest.h - the Backend side of the database loader link: the db ingest thread (beta design 1.3, 1.5, 4;
 * milestones B4a, B4b).
 *
 * One thread owns the KDB1 stream.  Its I/O is read() / write() on the stream descriptor, recvmsg() on the control
 * descriptor (the supervisor hands over a new stream after every loader restart, SCM_RIGHTS) and kevent() on its own
 * kqueue; all descriptors exist before cap_enter() and are limited to those rights (Backend sandbox rule: no open, no
 * connect, no sendto).  Everything the loader sends is untrusted input (dns_db_stream.h).
 *
 * The thread runs the whole protocol: HELLO -> CONFIG -> INVENTORY_REQ -> INVENTORY (the registry of DB zones,
 * chunked) -> batches.  Each zone of a batch is built by dns_db_install.c, published into its zone entry, entered in
 * the registry (snapshot_apply_db_delta() makes new zones visible once per batch and at least once per second) and
 * answered with ZONE_RESULT; BATCH_END is answered with BATCH_RESULT.  With `ingest-threads` N > 1, N builder threads
 * parse and publish complete zones while the stream thread keeps reading (at most N zones in flight).
 *
 * 0.7 M2: the pages of a manifest pass (the store protocol) are not decoded or recorded by this thread: it checks that a page is legal in the state of the stream and hands it to the reconcile thread
 * (dns_db_recon.h), which applies the pass in groups; every other frame of the stream waits until that thread has applied what it was given.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dns_server_internal.h"
#include "dns_mem_advice.h"

/* Limit the rights of the two descriptors and start the thread (and the builder threads).  Call before
 * enter_capsicum_sandbox().  stream_fd may be -1 (the loader is not connected yet); ctrl_fd is the Backend end of
 * pair C.  false: could not start. */
bool db_ingest_start(int stream_fd, int ctrl_fd, int fetch_fd);
/* 0.7.x: the memory-limit in force for a database block: the size written, 0 for `memory-limit unlimited` or (not written) without the zone store, else the default,
 * `auto` or `<N>%` from the RAM that db_ingest_start() read (dns_mem_advice.h, ma_limit_resolve(); `out` says which, may be NULL).  Before db_ingest_start() the RAM is
 * not known: 1 GB is assumed. */
uint64_t db_ingest_memory_limit(const server_config_t *cfg, ma_limit_t *out);
/* D1a: fetch_fd is the Backend end of the second stream (design 6.1), -1 without one.  The thread also reads the fetch requests the workers push
 * (dns_park.h) and sends them to the loader on it; what comes back wakes the parked queries. */

/* A new configuration was published: tell the loader (CONFIG with the new generation).  No-op while the thread is
 * not running.  Called by the control thread; never blocks. */
void db_ingest_config_changed(void);
/* 0.7 M2: the debug level changed (karictl trace / notrace): tell the loader (DEBUG).  No-op while the thread is not running; never blocks. */
void db_ingest_debug_changed(void);

/* D1a step 7 (database { warm-before-serve }): should the workers still wait before they read their sockets?  True from the start until the loader's hot
 * list has been read, or the configured time is up, whichever comes first (always false without the option).  The query sockets stay unread meanwhile, so the
 * kernel queues the UDP datagrams and the TCP connections wait in the listen queue (a client retries as it does for any slow server; no SERVFAIL is sent, a
 * resolver would hold that against the server); the control channel is not held.  Any thread; no lock. */
bool db_ingest_hold_queries(void);
uint64_t db_ingest_ram(void);           /* 0.7.x: the RAM the memory figures are computed from (hw.physmem read before the sandbox; 0 = not known) */
/* 0.7: does the loader answer a lookup of a name (FETCH_REQ mode KDB_FETCH_LOOKUP: which zone of the view encloses it?) and is the store protocol on?  A query for a name that no stored zone covers, while a view's first
 * pass has not listed every zone, is parked for a lookup only when this is true; otherwise it is refused at once.  Any thread; no lock. */
bool db_ingest_lookup_ready(void);
bool db_ingest_lookup_wanted(void);     /* the loader looks names up, or did and is away: a query for a name that no zone covers waits (0.7) */
/* 0.8 K6: the state of the initial load of the database (dns_wire.h KARIDNS_DB_STATE_*): starting from the start of the ingest thread until the loader's startup batch has ended and (store protocol) no view waits for
 * the first pass of the store; ready after that, once per start of the Backend (a zone store that held every view at the start is ready at once).  Any thread; no lock. */
typedef struct {
    int state;                 /* KARIDNS_DB_STATE_NONE (no database block), _STARTING, _READY */
    int64_t ms;                /* starting: the time so far; ready: the length of the start (the monotonic clock) */
    uint64_t unread;           /* the zones the store lists that have no body yet (0 without the zone store) */
    uint64_t dropped;          /* ordinary queries not answered during the start (so far, or in all) */
    int64_t wall0, wall1;      /* the wall-clock time of the begin and the end (0: not yet), shown only */
    bool batch_ended;          /* the loader's startup batch has ended */
    unsigned pending_views;    /* views that take zones from the database whose first pass of the store has not listed every zone */
    char pending[160];         /* their names, separated by ", " (cut at the size) */
} db_start_info_t;
void db_ingest_start_info(db_start_info_t *out);
bool db_ingest_starting(void);
/* the lookups' counters (dns_store_status.h, `store.lookup.*`): fills *out, true.  Any thread; no lock. */
struct store_lookup;
struct store_fill;
bool db_ingest_lookup_stats(struct store_lookup *out);
/* 0.7 M3: the zone images (store.fill.*) */
bool db_ingest_fill_stats(struct store_fill *out);
/* 0.7, the end of an unlogged first fill (dns_db_store.c bulk_end_check()): is the scan of the wanted bodies running now (*on), and how many times did it end with nothing more to ask
 * for (no failure to try again, no second round asked for) since the start (the return value).  Any thread; no lock. */
uint64_t db_ingest_fill_scan(bool *on);
/* for a minute the scan has found only zones whose database cannot be read */
bool db_ingest_fill_away(void);
/* tests: a smaller bound of the lookup queue and of the wait queue (0: the constants of dns_db_ingest.c) */
extern _Atomic uint32_t db_ingest_test_lq_max, db_ingest_test_wq_max;
extern _Atomic bool db_ingest_test_recon_poll_off;     /* tests: recon_poll() leaves the protocol error of the reconcile thread to the stream thread */

/* `karictl dbstatus [zone [view]]`: text for the control channel (design 5.2).  Returns the length written to out
 * (always NUL terminated), or 0 when the configuration has no database block.  Control thread. */
size_t db_ingest_status(const char *zone, const char *view, char *out, size_t cap);

/* ---- karictl reload (B6a, design 5.2, D5) ------------------------------------------------------------------------
 * The control thread never waits for the loader.  It hands a request to the ingest thread through a lock-free ring
 * (db_ingest_reload), parks the client, and gets the answer back through a second ring plus an EVFILT_USER event on
 * g_control_kq (ident DB_INGEST_CTL_EVENT); it times the parked client out itself (db-reload-timeout).  Both rings are
 * single producer, single consumer; there is no mutex. */
#define DB_INGEST_CTL_EVENT 3

typedef struct { uint64_t id; bool ok; char text[200]; } db_reload_result_t;

/* Is the ingest thread running (a database block is configured)? */
bool db_ingest_enabled(void);
/* 0.8: the zones that wait for karidns-signer, of every view, as the loader said last (dbstatus names them) */
uint32_t db_ingest_signer_waiting(void);
/* 0.7 store S2: a new entry for a primary zone of the database (the attach in dns_db_store.c makes its entry like an install does); NULL: out of memory */
zone_db_entry_t *db_ingest_new_entry(const char *view, const char *zone, zone_ext_shared_t *shared);
/* all: RELOAD_REQ scope all (the caller has reloaded the configuration already).  Otherwise one zone of the view
 * `view` (a view name).  Returns the request id (> 0), or 0 when the thread is not running or the ring is full.
 * Control thread only. */
uint64_t db_ingest_reload(bool all, const char *view, const char *zone, bool force);
/* The client of that request is gone or timed out: forget the request.  Control thread only. */
void db_ingest_reload_cancel(uint64_t id);
/* One answer, if there is one (call until false after a DB_INGEST_CTL_EVENT).  Control thread only. */
bool db_ingest_reload_result(db_reload_result_t *out);
/* D1a step 7 (design 7, 12-6): a zone transfer thread (not a worker, not the ingest thread) waits for the zone of the directory element `el` (view `view`) to be
 * in memory: it asks the ingest thread for it (park_fetch_request_any(); the request waits for a place, a token and room like a query's, in the same queue, and is made again every
 * 100 ms while the zone is out of memory and nothing is on its way) and polls the element.  The wait ends after `database { transfer-fetch-timeout }`.  Returns the
 * entry of the zone held with xfr_entry_hold() (the caller gives it back with xfr_entry_release(); the zone is not taken out of memory meanwhile), or NULL: the time
 * is up, the fetch failed or the zone has no usable version (the caller answers SERVFAIL).  A zone this wait brought into memory is marked evict-next.  `el`
 * must stay valid meanwhile (the caller holds a retained snapshot). */
zone_db_entry_t *db_ingest_xfr_await(zdir_elem_t *el, const char *view);
/* 0.7 store S3: the same for a zone of the store that is not in memory (the zone with its trailing dot): the entry held with xfr_entry_hold(), or NULL when it did not come in time */
zone_db_entry_t *db_ingest_xfr_await_zone(const char *zone, const char *view);
/* ... for a feed (dns_db_repl.c), which nobody waits for: the loader reads it when it has nothing more urgent */
zone_db_entry_t *db_ingest_feed_await_zone(const char *zone, const char *view);

/* 0.8 B3 (the feeds): NULL: what the server knows of the database zones of this view is whole: every zone of its source is known by name, and no batch is half done.  Else why not.  *token:
 * another value after every batch */
const char *db_ingest_list_state(const char *view, uint64_t *token);

/* 0.7 P3: the restore of the stored copy of a database secondary (zone with its trailing dot) as a job of the ingest thread, serialized with the
 * loader's jobs of the same zone (no zone gets two entries).  Any thread; the job may be posted before the ingest thread runs (it runs them at its start).  false: no memory */
bool db_ingest_xfr_restore_post(const char *view, const char *zone);
#ifdef KARIDNS_UNIT_TEST
/* tests: called by the ingest thread before every restore job (a test holds the jobs there: R3) */
extern void (*_Atomic db_ingest_test_xfr_job_hook)(const char *zone);
extern _Atomic uint64_t db_ingest_test_warm_scan_hot;   /* review B2: the part of it that the hot items cost (the cold queue's moves are not in it) */
extern _Atomic uint64_t db_ingest_test_warm_scan;    /* round 3 ingest-stream#1 and review M2: the items of the warm list its takes looked at or moved besides the one taken */
struct zone_db_entry_s;
extern void (*_Atomic db_ingest_test_handover_hook)(struct zone_db_entry_s *old);   /* round 3 EXTRA-1: called between the copy of a primary's data and the commit of the secondary */
extern void (*_Atomic db_ingest_test_handover_done_hook)(struct zone_db_entry_s *ne);   /* called after the commit of the secondary and the write of its copy, before the record of the stored primary is changed (no lock held) */
extern _Atomic uint32_t db_ingest_test_again_max;       /* the places of the list of the zones whose version the store did not take (0: as in production, 4096) */
extern _Atomic uint32_t db_ingest_test_later_max;       /* the places of the list of the zones that are asked for again at a time of their own (0: as in production, 4096) */
extern _Atomic uint32_t db_ingest_test_wr_ms, db_ingest_test_wr_gap_ms;      /* the first pause before one of the zones that a failing disk did not take is asked for, and the least time between two releases of all of them (0: as in production, 60 s each) */
extern void (*_Atomic db_ingest_test_sec_look_hook)(struct zone_db_entry_s *e);   /* called when the settings of a secondary or catalog zone are applied, or the body of a primary is installed, after its entry was looked up and before it is used (no lock held) */
uint32_t db_ingest_test_bulk_mem_limit(uint64_t lim, uint64_t avg, bool over);   /* the most bodies of the background fetch on their way under memory-limit */
extern void (*_Atomic db_ingest_test_turn_hook)(int where);   /* the ingest thread calls it in every pass, before each of the two places where it judges the time limits of the loader (0, 1) */
extern _Atomic uint64_t db_ingest_test_handover_busy;    /* round 3 EXTRA-1: the commits of a secondary that the old entry refused for now (DBREG_COMMIT_BUSY) */
#endif

/* Which view a command about the zone means: view_arg if given, else the only view that takes zones from the database.
 * Several views and none named: true with an empty out (B6b: `reload <zone>` then asks every view that takes database
 * zones, and the answer names each).  false with a reason in err otherwise. */
bool db_ingest_pick_view(const char *view_arg, char *out, size_t cap, char *err, size_t errlen);

#endif /* DNS_DB_INGEST_H */
