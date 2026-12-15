#ifndef DNS_CATALOG_ZONE_H
#define DNS_CATALOG_ZONE_H

#include "dns_server_internal.h"

uint32_t calc_catalog_member_hash(const char *domain, const char *unique_id);
void free_catalog_member_ids(catalog_member_id_t *arr, int count);
zone_db_entry_t *find_catalog_parent_in_snapshot(view_snapshot_t *view, const char *catalog_domain);
void remove_member_from_catalog_bookkeeping(zone_db_entry_t *catalog_entry, const char *unique_id, const char *domain);
void catalog_process_membership(zone_db_entry_t *catalog_entry, const zone_config_t *catalog_cfg, const char *view_name);

/* D17-1: a zone of the database wins over a catalog member of its name.  g_catalog_skipped: not 0: a member was not made (or was taken out) because of it; a database zone that leaves then
 * sets g_catalog_recheck, and the control thread's tick processes the catalogs again, so that the member is made.  A reconfiguration that changes "database none;" of a view sets it too. */
extern _Atomic uint64_t g_catalog_skipped;
extern _Atomic bool g_catalog_recheck;
bool catalog_member_blocked(const char *catalog, const char *view, const char *name, bool locked);   /* (locked: the caller holds g_zone_db_rebuild_lock) */
void catalog_recheck_tick(void);

#ifdef KARIDNS_UNIT_TEST
void free_catalog_desired_list(catalog_member_id_t *list, int count);
#endif

#endif /* DNS_CATALOG_ZONE_H */
