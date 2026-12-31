#ifndef DNS_SNAPSHOT_RCU_H
#define DNS_SNAPSHOT_RCU_H

#include "dns_server_internal.h"

typedef struct {
  zone_db_entry_t *entry;
  zone_config_t *zcfg;         /* NULL: a member of a catalog zone (entry is not NULL then) */
  const char *view_name;
} zone_lookup_result_t;

typedef enum {
    RELOAD_OK = 0,
    RELOAD_ERR_FILE_READ = -1,
    RELOAD_ERR_PARSE = -2,
    RELOAD_ERR_MISSING_SOA = -3,
} reload_result_t;

extern _Atomic(zone_db_snapshot_t *) g_zone_db_active;
/* counts the snapshots published by rebuild_zone_db_snapshot() (a reconfiguration, a catalog's member set), not those of snapshot_apply_db_delta(): the GC of the
 * secondaries' copies defers only for a rebuild that happened while its pass ran (pass_run()) */
extern _Atomic uint64_t g_zone_db_rebuild_gen;
#ifdef KARIDNS_UNIT_TEST
bool snapshot_test_publish_copy(void);
#endif
zone_db_snapshot_t *acquire_zone_snapshot(void);
void retain_zone_snapshot(zone_db_snapshot_t *snap);
zone_db_snapshot_t *acquire_retained_zone_snapshot(void);
void release_zone_snapshot(zone_db_snapshot_t *snap);
zone_config_t *find_zone_config_in_view(server_config_t *cfg,
                                        const char *view_name,
                                        const char *domain);
int lookup_zone_across_views(zone_db_snapshot_t *snap, server_config_t *cfg,
                             const char *domain, const char *view_name,
                             zone_lookup_result_t *result);
zone_db_entry_t *snapshot_get_zone(zone_db_snapshot_t *snap, const char *domain); /* tests only: first match across views */
zone_db_entry_t *snapshot_get_zone_in_view(zone_db_snapshot_t *snap, const char *view_name, const char *domain);
view_snapshot_t *snapshot_find_view(zone_db_snapshot_t *snap, const char *view_name);
zone_db_entry_t *find_zone_exact_in_view(view_snapshot_t *view, const char *domain);
zone_db_entry_t *find_zone_in_view(view_snapshot_t *view, const char *qname);
zone_db_entry_t *find_zone_for_query(view_snapshot_t *view, const char *qname, uint16_t qtype);
void free_zone_db_entry(zone_db_entry_t *entry);
/* R1 (0.7): one reclaim thread per process frees the retired snapshots in order.  gc_start_pending() starts it when snapshots are queued and
 * it does not run (every publication; the control thread's tick tries again after a failed start, gc_has_unstarted()).  zdir_gc_queued():
 * the retired snapshots that are not freed yet. */
void gc_start_pending(void);
bool gc_has_unstarted(void);
size_t zdir_gc_queued(void);
void gc_snapshot_detach_only(void); /* the Backend, right after fork: its reclaim thread is detached and lives as long as the process */
void gc_snapshot_wait_idle(void); /* the process manager calls it before every fork(): the reclaim thread has drained the queue and is joined */
/* What waits to be freed, for karictl status / stats (read on the control thread) */
typedef struct {
  uint64_t snapshots_waiting;     /* retired zone-db snapshots not freed yet */
  uint64_t oldest_age_ms;         /* how long the oldest of them has waited (0 when none) */
  uint64_t zone_retire_waiting;   /* retired zone versions and objects on the retire stack (zone_retire_process()) */
  uint64_t warnings;              /* warnings written about a snapshot that waited longer than 60 s */
} gc_reclaim_stats_t;
void gc_reclaim_stats(gc_reclaim_stats_t *out);
zone_db_entry_t *create_new_zone_entry(const char *domain, const char *view_name);
/* 0.7 store S5: the core of an entry alone, in a slot of the entry pool; the extension (zone_x_need()) is made when something needs it */
zone_db_entry_t *create_light_zone_entry(const char *domain, const char *view_name);
typedef struct {
  uint64_t slot_bytes, slab_bytes, slabs, used, free_slots, allocs, frees, slab_new, slab_gone, fallback;
} zone_entry_pool_stats_t;
void zone_entry_pool_stats(zone_entry_pool_stats_t *out);

reload_result_t reload_master_zone(zone_db_entry_t *entry, zone_config_t *zcfg);
/* The members of a catalog zone, made from the version with this publish_order; 0.8 B3: zone_x_t.catalog_made says it when all of them are there.  members: as with the next one */
zone_db_snapshot_t *rebuild_catalog_members(const char *view, zone_db_entry_t *catalog, const zone_config_t *cfg, catalog_member_id_t *members, int n, uint64_t order);
/* That version is broken, and the members of the one before stay: it was looked at too, if there was one */
void catalog_made_broken(zone_db_entry_t *catalog, uint64_t order);
zone_db_snapshot_t *rebuild_zone_db_snapshot(
    server_config_t *active_config, 
    const char *catalog_view_name,
    zone_db_entry_t *catalog_entry_to_update,
    const zone_config_t *catalog_cfg,
    catalog_member_id_t *new_desired_members, int new_desired_count);
/* The place of (domain, unique_id) in a list of catalog members, -1: not there; the table is made by the other one (none, out of memory: the list is looked through), and the caller frees both */
int catalog_member_index(const catalog_member_id_t *list, int count, const int *ht, const int *chain, size_t hsize, const char *domain, const char *unique_id);
void catalog_member_hash_build(const catalog_member_id_t *list, int count, int **ht, int **chain, size_t *hsize);
int rebuild_zone_db_from_config(server_config_t *config, bool skip_unchanged);
int rebuild_zone_db_from_config_ext(server_config_t *config, bool skip_unchanged, char *failed, size_t failed_sz);
/* 0.8: the same for a configuration that is not in force yet: it is called twice when nothing can fail any more, before (false) and after (true) the snapshot is published, and puts config in force the second
 * time.  rules_change: the configuration in force has another text (server_config_t.rules_gen); then the files of the zones that stay are read before as well.  -1: neither the zones nor the rules
 * have changed, config is the caller's */
typedef void (*config_in_force_t)(server_config_t *config, bool published);
int rebuild_zone_db_in_force(server_config_t *config, bool skip_unchanged, char *failed, size_t failed_sz, config_in_force_t in_force, bool rules_change);
void zone_arena_clear_data_pools(zone_arena_t *arena);


void free_zone_db_snapshot(zone_db_snapshot_t *snap);

/* ---- 0.8 B3: the zones of the feeds of other servers (ZONE_SRC_REPLICA; dns_repl_sub.c, the only caller) ---- */
/* The entry of such a zone, without data and in no snapshot yet; free_zone_db_entry() as long as that is so.  NULL: no memory */
zone_db_entry_t *replica_entry_new(const server_config_t *cfg, const char *view, const char *name, const char *feed);
/* Another feed has the zone from now on.  NULL: none has it, and it is held over */
void replica_entry_feed(zone_db_entry_t *e, const char *feed);
/* Who has a name in a view, when it is not free */
typedef enum { REPLICA_NAME_FREE = 0, REPLICA_NAME_CONFIG, REPLICA_NAME_DB, REPLICA_NAME_MEMBER, REPLICA_NAME_REPLICA } replica_holder_t;
typedef struct {
  const char *view;
  const char *const *look;                 /* the replicas that can go.  Each goes when goes() says so, which is asked with the registry lock held, directly before the change */
  size_t nlook;
  bool *left;                              /* of nlook: it is not there any more */
  bool (*goes)(void *ud, const char *name, bool local);      /* local: the configuration has the name in this view, or the database has it and can answer */
  void *ud;
  zone_db_entry_t *const *add;             /* new entries.  One whose name is free is the snapshot's afterwards; the others stay the caller's */
  size_t nadd;
  uint8_t *held;                           /* of nadd: replica_holder_t; REPLICA_NAME_FREE: it is there now */
} replica_change_t;
/* All of it in one snapshot, or nothing.  0: done; 1: not now, the snapshot is not that of the configuration in force; -1: no memory */
int snapshot_apply_replicas(const replica_change_t *c);
/* Has the configuration the name of this replica, or the database, so that the replica has to go (`local` of goes())? */
bool replica_is_local(const char *view, const char *name);
/* Can the stored copy of this replica go?  A replica of this name that is served: when goes() says so (as above).  None: yes for the caller that had it (goes is there), and for the sweep of the start
 * (NULL) when the view takes no feed or the name is local */
bool replica_copy_goes(const char *view, const char *name, bool (*goes)(void *ud, const char *name, bool local), void *ud);
/* Set when something else than a manifest or a reload can have changed who has a name: a zone of the database came over a replica, or what had a name that a feed lists is gone.  The caller looks at all of
 * its zones then, and takes it back */
extern _Atomic bool g_replica_recheck;
/* the replica of this name that the view has.  locked: the caller has the lock of the registry; else the entry is good for a comparison only */
const zone_db_entry_t *replica_of_name(const char *view, const char *name, bool locked);

#ifdef KARIDNS_UNIT_TEST
void abort_rebuild_snapshot(zone_db_snapshot_t *new_snap, const char *reason);
#endif

#endif /* DNS_SNAPSHOT_RCU_H */
