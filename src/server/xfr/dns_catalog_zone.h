#ifndef DNS_CATALOG_ZONE_H
#define DNS_CATALOG_ZONE_H

#include "dns_server_internal.h"

uint32_t calc_catalog_member_hash(const char *domain, const char *unique_id);
void free_catalog_member_ids(catalog_member_id_t *arr, int count);
zone_db_entry_t *find_catalog_parent_in_snapshot(view_snapshot_t *view, const char *catalog_domain);
void remove_member_from_catalog_bookkeeping(zone_db_entry_t *catalog_entry, const char *unique_id, const char *domain);
void catalog_process_membership(zone_db_entry_t *catalog_entry, const zone_config_t *catalog_cfg, const char *view_name);
void catalog_process_membership_of(zone_db_entry_t *catalog_entry, zone_version_t *next, const zone_config_t *catalog_cfg, const char *view_name);

/* 0.8 A10: is the zone image a catalog zone a consumer can use (RFC 9432 4, 5.1)?  The loader makes one from the database (ZONE_BEGIN flag KDB_ZF_CATALOG_PRODUCED) and the Backend, which treats
 * the loader as hostile, refuses a broken one and keeps the version it has.  The same rules catalog_process_membership() applies to a catalog it consumes: exactly one `version` TXT RR, "2";
 * an NS RRset at the apex; every member node (<label>.zones.<catalog>) has exactly one PTR RR (§4.1); no two nodes name the same member (§5.1); at most one `coo` PTR RR of a node (§4.3.1).
 * catalog_domain: the canonical absolute name of the zone.  0: usable, *members = the member nodes; else a reason in why (a text with no octets of the image in it). */
int catalog_image_check(const zone_image_t *img, const char *catalog_domain, char *why, size_t whylen, uint32_t *members);

/* D17-1: a zone of the database wins over a catalog member of its name.  g_catalog_skipped: not 0: a member was not made (or was taken out) because of it; a database zone that leaves then
 * sets g_catalog_recheck, and the control thread's tick processes the catalogs again, so that the member is made.  A reconfiguration that changes "database none;" of a view sets it too.
 * 0.8 B3: the same for a zone of another server's feed, which keeps its name against a member (between the two the first one has it). */
extern _Atomic uint64_t g_catalog_skipped;
extern _Atomic bool g_catalog_recheck;
bool catalog_member_blocked(const char *catalog, const char *view, const char *name, bool locked);   /* (locked: the caller holds g_zone_db_rebuild_lock) */
void catalog_recheck_tick(void);
bool catalog_recheck_pending(void);      /* that is still to be done, or under way: a member can be missing in the snapshot (0.8 B3) */

#ifdef KARIDNS_UNIT_TEST
void free_catalog_desired_list(catalog_member_id_t *list, int count);
#endif

#endif /* DNS_CATALOG_ZONE_H */
