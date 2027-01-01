#define OPENSSL_SUPPRESS_DEPRECATED 1
/* review catalog_zone [16]: the header declares the test hooks only under KARIDNS_UNIT_TEST, so they are static otherwise */
#ifdef KARIDNS_UNIT_TEST
#define STATIC_TEST
#else
#define STATIC_TEST static
#endif
#include "dns_catalog_zone.h"
#include "dns_snapshot_rcu.h"
#include "dns_zone_image.h"
#include "dns_log.h"

uint32_t calc_catalog_member_hash(const char *domain, const char *unique_id) {
  uint32_t hash = calc_fnv1a_str(domain);
  if (unique_id) {
    for (const char *p = unique_id; *p; p++) {
      hash ^= (uint8_t)*p;
      hash *= 16777619u;
    }
  }
  return hash;
}

void free_catalog_member_ids(catalog_member_id_t *arr, int count) {
  if (!arr) return;
  for (int i = 0; i < count; i++) {
    if (arr[i].groups) {
      for (int j = 0; j < arr[i].group_count; j++) {
        free(arr[i].groups[j]);
      }
      free(arr[i].groups);
    }
  }
  free(arr);
}

zone_db_entry_t *find_catalog_parent_in_snapshot(view_snapshot_t *view, const char *catalog_domain) {
    return find_zone_exact_in_view(view, catalog_domain);
}

void remove_member_from_catalog_bookkeeping(zone_db_entry_t *catalog_entry, const char *unique_id, const char *domain) {
    zone_x_t *cx = catalog_entry ? zone_x(catalog_entry) : NULL;
    if (!cx || !cx->catalog_members) return;
    for (int i = 0; i < cx->catalog_member_count; i++) {
        if (strcasecmp(cx->catalog_members[i].domain, domain) == 0 && 
            strcmp(cx->catalog_members[i].unique_id, unique_id) == 0) {
            
            // Explicitly free the dynamically allocated `groups` strings of the targeted element
            if (cx->catalog_members[i].groups) {
                for (int g = 0; g < cx->catalog_members[i].group_count; g++) {
                    free(cx->catalog_members[i].groups[g]);
                }
                free(cx->catalog_members[i].groups);
            }
            
            // Shift the remaining elements forward
            int elements_after = cx->catalog_member_count - i - 1;
            if (elements_after > 0) {
                memmove(&cx->catalog_members[i], 
                        &cx->catalog_members[i + 1], 
                        elements_after * sizeof(catalog_member_id_t));
            }
            cx->catalog_member_count--;
            break;
        }
    }
}

/* 名前 (正規形) を絶対名にして out に入れる。入りきらなければ false (ゾーン名は 255 文字まで)。 */
static bool normalize_domain_fqdn_local(const char *in, char *out, size_t out_cap) {
    size_t len = strlen(in);
    bool add_dot = len > 0 && dns_name_len_no_root(in, len) == len;
    if (len + (add_dot ? 1 : 0) + 1 > out_cap) {
        if (out_cap > 0) out[0] = '\0';
        return false;
    }
    memcpy(out, in, len);
    if (add_dot) out[len++] = '.';
    out[len] = '\0';
    return true;
}

STATIC_TEST void free_catalog_desired_list(catalog_member_id_t *list, int count) {
    free_catalog_member_ids(list, count); /* review catalog_zone [15]: one implementation */
}

/* RFC 9432 §4.1: a member node is exactly one label (<unique-N>) directly below
 * "zones.<catalog>". PTR records deeper in the tree (e.g. the "coo" property at
 * coo.<unique-N>.zones.<catalog>) are properties, not members. */
/* qsort() of pointers to members by their zone name, ignoring case (the duplicate check) */
static int catalog_member_cmp(const void *a, const void *b) {
    const catalog_member_id_t *x = *(const catalog_member_id_t *const *)a;
    const catalog_member_id_t *y = *(const catalog_member_id_t *const *)b;
    return strcasecmp(x->domain, y->domain);
}

/* qsort() of the group strings (char *) */
static int catalog_group_cmp(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static bool catalog_prefix_is_single_label(const char *name, size_t prefix_len) {
    if (prefix_len == 0) return false;
    if (dns_char_is_escaped(name, prefix_len)) return false; /* 続く ".zones." の '.' がラベルの一部 */
    for (size_t i = 0; i < prefix_len; i++) {
        if (name[i] == '\\') { i++; continue; }  /* skip escaped character */
        if (name[i] == '.') return false;
    }
    return true;
}

/* The first character-string of a TXT RR of the image (what the zone file text calls rdata[0]); false if the RDATA has none. */
static bool catalog_txt_first(const zone_image_t *img, uint32_t rr, char *buf, size_t cap) {
    const uint8_t *rd = zone_image_rr_rdata(img, rr);
    uint16_t len = zone_image_rr_rdlen(img, rr);
    if (len < 1 || (size_t)rd[0] + 1 > len || (size_t)rd[0] + 1 > cap) return false;
    memcpy(buf, rd + 1, rd[0]);
    buf[rd[0]] = '\0';
    return true;
}

/* number of RRs of `type` at `name` (any spelling); *first_rr = the first of them */
static int catalog_count(const zone_image_t *img, const char *name, uint16_t type, uint32_t *first_rr) {
    int n = 0;
    uint32_t id = zone_image_find_name(img, name);
    if (first_rr) *first_rr = ZONE_IMAGE_NONE;
    if (id == ZONE_IMAGE_NONE) return 0;
    for (uint32_t k = zone_image_rrset_next(img, id, type, zone_image_name_first_rr(img, id)); k != ZONE_IMAGE_NONE;
         k = zone_image_rrset_next(img, id, type, k + 1)) {
        if (n++ == 0 && first_rr) *first_rr = k;
    }
    return n;
}

/* 0.8 A10: see dns_catalog_zone.h */
static int catalog_name_cmp(const void *a, const void *b) {
    return strcasecmp(*(char *const *)a, *(char *const *)b);
}

int catalog_image_check(const zone_image_t *img, const char *catalog_domain, char *why, size_t whylen, uint32_t *members) {
    if (members) *members = 0;
    if (whylen) why[0] = '\0';
#define CAT_BAD(...) do { snprintf(why, whylen, __VA_ARGS__); goto bad; } while (0)
    char **targets = NULL;
    size_t nt = 0;
    char version_txt[DNS_NAME_TEXT_SIZE + 16], suffix[DNS_NAME_TEXT_SIZE + 16];
    snprintf(version_txt, sizeof(version_txt), "version.%s", catalog_domain);
    uint32_t vrr;
    const int vcount = catalog_count(img, version_txt, 16, &vrr);
    if (vcount != 1) CAT_BAD("%d version TXT records (RFC 9432 4.2.1 requires exactly 1)", vcount);
    char v[8];
    if (!catalog_txt_first(img, vrr, v, sizeof(v)) || strcmp(v, "2") != 0) CAT_BAD("the version TXT record is not \"2\" (RFC 9432 4.2.1)");
    if (catalog_count(img, catalog_domain, 2, NULL) < 1) CAT_BAD("no NS record at the apex (RFC 9432 4)");
    snprintf(suffix, sizeof(suffix), ".zones.%s", catalog_domain);
    const size_t suffix_len = strlen(suffix);
    uint32_t n_ptr = 0;
    for (uint32_t seq = 0; seq < img->n_rrs; seq++) {                       /* the member nodes: a PTR directly below zones.<catalog> (RFC 9432 4.1) */
        const uint32_t rr = zone_image_seq_rr(img, seq);
        if (zone_image_rr_type(img, rr) != 12) continue;
        const char *rn = zone_image_name_text(img, zone_image_rr_name(img, rr));
        const size_t nl = strlen(rn);
        if (nl > suffix_len && strcasecmp(rn + nl - suffix_len, suffix) == 0 && catalog_prefix_is_single_label(rn, nl - suffix_len)) n_ptr++;
    }
    targets = calloc(n_ptr ? n_ptr : 1, sizeof(*targets));
    if (!targets) CAT_BAD("out of memory");
    for (uint32_t seq = 0; seq < img->n_rrs; seq++) {
        const uint32_t rr = zone_image_seq_rr(img, seq);
        if (zone_image_rr_type(img, rr) != 12) continue;
        const uint32_t nid = zone_image_rr_name(img, rr);
        const char *rn = zone_image_name_text(img, nid);
        const size_t nl = strlen(rn);
        if (!(nl > suffix_len && strcasecmp(rn + nl - suffix_len, suffix) == 0 && catalog_prefix_is_single_label(rn, nl - suffix_len))) continue;
        if (zone_image_rrset_next(img, nid, 12, zone_image_name_first_rr(img, nid)) != rr) continue;       /* (a node is looked at once, at its first PTR) */
        if (catalog_count(img, rn, 12, NULL) > 1) CAT_BAD("a member node has more than one PTR record (RFC 9432 4.1 requires exactly 1)");
        char coo_name[DNS_NAME_TEXT_SIZE + 24];
        snprintf(coo_name, sizeof(coo_name), "coo.%s", rn);
        if (catalog_count(img, coo_name, 12, NULL) > 1) CAT_BAD("a member node has more than one coo PTR record (RFC 9432 4.3.1)");
        char tgt[DNS_NAME_TEXT_SIZE];
        if (zone_image_rr_target(img, rr, tgt, sizeof(tgt)) != 0) CAT_BAD("a member PTR record has no readable target");
        if (nt >= n_ptr || !(targets[nt] = strdup(tgt))) CAT_BAD("out of memory");
        nt++;
    }
    if (nt > 1) qsort(targets, nt, sizeof(*targets), catalog_name_cmp);
    for (size_t i = 0; i + 1 < nt; i++)
        if (strcasecmp(targets[i], targets[i + 1]) == 0) CAT_BAD("a member zone is named by more than one node (RFC 9432 5.1)");
    if (members) *members = (uint32_t)nt;
    for (size_t i = 0; i < nt; i++) free(targets[i]);
    free(targets);
    return 0;
bad:
    for (size_t i = 0; i < nt; i++) free(targets[i]);
    free(targets);
    return -1;
#undef CAT_BAD
}

_Atomic uint64_t g_catalog_skipped;
_Atomic bool g_catalog_recheck;
static _Atomic bool g_catalog_rechecking;
static _Thread_local bool t_recheck;     /* catalog_recheck_tick(): the members that are passed over were said when the catalog came */

/* does the view serve a catalog member of this name that has data? */
static bool catalog_member_answers(const char *view, const char *name) {
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    view_snapshot_t *vs = snapshot_find_view(snap, view);
    zone_db_entry_t *e = vs ? zdir_entry(zdir_find_exact(vs, name)) : NULL;
    const zone_version_t *v = e && e->is_catalog_member ? atomic_load_explicit(&e->rcu.active, memory_order_acquire) : NULL;
    const bool has = v && v->image;
    release_zone_snapshot(snap);
    return has;
}

/* D17-1: a database zone of this name is in the way of the member (with the WARNING), or a zone of a feed.  A database zone that has no version yet leaves a member that answers where it is, until its body
 * comes. */
bool catalog_member_blocked(const char *catalog, const char *view, const char *name, bool locked) {
    const int own = dbreg_own_zone(view, name, locked);
    const bool feed = own == DBREG_OWN_NONE && replica_of_name(view, name, locked);      /* (0.8 B3: between a feed and a catalog the first one keeps the name) */
    if ((own == DBREG_OWN_NONE && !feed) || (own == DBREG_OWN_KNOWN && !locked && catalog_member_answers(view, name))) return false;
    /* (the first one: a delete of the zone since the look above found 0 here and asked for nothing, so it is looked at again) */
    if (atomic_fetch_add(&g_catalog_skipped, 1) == 0 && dbreg_own_zone(view, name, locked) == DBREG_OWN_NONE && !replica_of_name(view, name, locked)) return false;
    syslog(t_recheck ? LOG_DEBUG : LOG_WARNING, "[Catalog] Zone '%s' lists member '%s', which is a zone of %s (view '%s'): %s is served, the member is not made",
           catalog, name, feed ? "another server's feed" : "the database of this server", view ? view : "", feed ? "that one" : "the database zone");
    return true;
}

static void catalog_recheck_one(zone_db_entry_t *e, const zone_config_t *zcfg, const char *view) {
    uint64_t order;
    do {                                  /* (a transfer may bring a new version, and apply its members, between the read of the old one and its change: the newest is applied last) */
        order = atomic_load_explicit(&e->publish_order, memory_order_acquire);
        catalog_process_membership(e, zcfg, view);
    } while (atomic_load_explicit(&e->publish_order, memory_order_acquire) != order);
}

/* (in this order: the tick says that it works before it takes the request back) */
bool catalog_recheck_pending(void) { return atomic_load(&g_catalog_recheck) || atomic_load(&g_catalog_rechecking); }

/* The control thread, once a second: a database zone left whose name a catalog may list.  Nothing is done when nothing asked for it. */
void catalog_recheck_tick(void) {
    if (!atomic_load_explicit(&g_catalog_recheck, memory_order_relaxed)) return;
    atomic_store(&g_catalog_rechecking, true);
    atomic_store(&g_catalog_recheck, false);
    uint64_t skipped = atomic_load(&g_catalog_skipped);
    t_recheck = true;
    rcu_aux_read_lock();
    server_config_t *cfg = acquire_config_snapshot();
    zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
    for (view_config_t *v = cfg ? cfg->views : NULL; v; v = v->next)
        for (zone_config_t *z = v->zones; z; z = z->next) {
            zone_db_entry_t *e = z->is_catalog ? snapshot_get_zone_in_view(snap, v->name, z->domain) : NULL;
            if (e) catalog_recheck_one(e, z, v->name);
        }
    for (size_t i = 0; snap && i < snap->view_count; i++) {             /* the catalog consumers of the database */
        size_t n = 0;
        zdir_elem_t *const *tick = zdir_tick_list(&snap->views[i], &n);
        for (size_t k = 0; k < n; k++) {
            zone_db_entry_t *e = zdir_entry(tick[k]);
            const zone_config_t *zcfg = e && e->source == ZONE_SRC_DB && view_owns_elem(tick[k]) ? zone_entry_config(cfg, e) : NULL;
            if (zcfg && zcfg->is_catalog) catalog_recheck_one(e, zcfg, zone_vname(e));
        }
    }
    release_zone_snapshot(snap);
    release_config_snapshot(cfg);
    rcu_aux_read_unlock();
    t_recheck = false;
    (void)atomic_compare_exchange_strong(&g_catalog_skipped, &skipped, 0);       /* no member was passed over any more, here or by another thread meanwhile */
    atomic_store(&g_catalog_rechecking, false);
}

/* MADE: the members are those of the version with this publish_order (rebuild_catalog_members() has said so); BROKEN: this version cannot be used, and those that are there stay; NO_MEMORY: nothing
 * has changed, and it is tried again; NOTHING: there is no version, or it is not for this view any more */
typedef enum { CATALOG_MADE, CATALOG_BROKEN, CATALOG_NO_MEMORY, CATALOG_NOTHING } catalog_rc_t;
static catalog_rc_t catalog_members_make(zone_db_entry_t *catalog_entry, zone_version_t *next, const zone_config_t *catalog_cfg, const char *view_name, uint64_t order);

void catalog_process_membership(zone_db_entry_t *catalog_entry, const zone_config_t *catalog_cfg, const char *view_name) {
    catalog_process_membership_of(catalog_entry, NULL, catalog_cfg, view_name);
}

/* next: a version of the catalog zone that is not published yet (the caller's, the control thread): only what it does not list any more goes.  NULL: the published one, and all of it */
void catalog_process_membership_of(zone_db_entry_t *catalog_entry, zone_version_t *next, const zone_config_t *catalog_cfg, const char *view_name) {
    if (!catalog_entry || !catalog_cfg) return;
    /* (read before the version: a publication between the two makes the mark one of an older version, never the other way round.  0, of no version: when only what `next` does not list goes, its members are
     * not made yet, and nobody may say which there are until they are) */
    const uint64_t order = next ? 0 : atomic_load_explicit(&catalog_entry->publish_order, memory_order_seq_cst);
    const catalog_rc_t rc = catalog_members_make(catalog_entry, next, catalog_cfg, view_name, order);
    if (rc == CATALOG_BROKEN && !next) catalog_made_broken(catalog_entry, order);
    if (rc == CATALOG_NO_MEMORY) atomic_store(&g_catalog_recheck, true);      /* (the next tick tries again) */
}

static catalog_rc_t catalog_members_make(zone_db_entry_t *catalog_entry, zone_version_t *next, const zone_config_t *catalog_cfg, const char *view_name, uint64_t order) {
    if (catalog_entry->source == ZONE_SRC_DB && dbreg_config_hides(view_name, catalog_entry->domain)) return CATALOG_NOTHING;      /* (a consumer of the database that is not served any more: a transfer of it ended) */

    /* 制御スレッドと受信転送スレッドから呼ばれる。arena の走査中に UPDATE などの
     * writer がこの arena を standby として再利用しないよう、読み取り区間に入れる。
     * 区間は rebuild_zone_db_snapshot() の前で抜ける (ロック待ちを区間に含めない)。*/
    rcu_aux_read_lock();
    zone_version_t *arena = next ? next : atomic_load_explicit(&catalog_entry->rcu.active, memory_order_acquire);
    const zone_image_t *img = arena ? arena->image : NULL;
    if (!img) {
        rcu_aux_read_unlock();
        return CATALOG_NOTHING;
    }

    // Verify version.<catalog_zone>. TXT "2"
    char version_txt[DNS_NAME_TEXT_SIZE + 16]; /* review catalog_zone [4]: room for "version." + the longest zone name text */
    snprintf(version_txt, sizeof(version_txt), "version.%s", catalog_entry->domain);
    bool found_version = false;
    {
        /* RFC 9432 §4.1, §5.1: the catalog zone has exactly one version TXT RR; several make the catalog zone broken even if one says "2" */
        uint32_t vrr;
        int vcount = catalog_count(img, version_txt, 16, &vrr);
        if (vcount > 1) {
            syslog(LOG_ERR, "[Catalog] (catalog.broken) Zone '%s': '%s' has %d TXT records (RFC 9432 requires exactly 1); catalog zone is broken and will NOT be processed",
                   catalog_entry->domain, version_txt, vcount);
            rcu_aux_read_unlock();
            return CATALOG_BROKEN;
        }
        char v[8];
        found_version = vcount == 1 && catalog_txt_first(img, vrr, v, sizeof(v)) && strcmp(v, "2") == 0;
    }

    if (!found_version) {
        syslog(LOG_ERR, "[Catalog] (catalog.broken) Zone '%s' is missing '%s TXT \"2\"', aborting catalog update", catalog_entry->domain, version_txt);
        rcu_aux_read_unlock();
        return CATALOG_BROKEN;
    }

    // Build desired members list
    char suffix[DNS_NAME_TEXT_SIZE + 16];
    snprintf(suffix, sizeof(suffix), ".zones.%s", catalog_entry->domain);
    size_t suffix_len = strlen(suffix);

    /* review catalog_zone [11]: size the list to the member PTRs (one cheap pass) instead of one slot of about 784 bytes per RR of the zone */
    uint32_t n_member_ptr = 0;
    for (uint32_t seq = 0; seq < img->n_rrs; seq++) {
        uint32_t rr = zone_image_seq_rr(img, seq);
        if (zone_image_rr_type(img, rr) != 12) continue;
        const char *rr_name = zone_image_name_text(img, zone_image_rr_name(img, rr));
        size_t name_len = strlen(rr_name);
        if (name_len > suffix_len && strcasecmp(rr_name + name_len - suffix_len, suffix) == 0 &&
            catalog_prefix_is_single_label(rr_name, name_len - suffix_len))
            n_member_ptr++;
    }
    catalog_member_id_t *new_desired = calloc(n_member_ptr ? n_member_ptr : 1, sizeof(catalog_member_id_t));
    if (!new_desired) {
        syslog(LOG_ERR, "[Catalog] Zone '%s': out of memory building member list", catalog_entry->domain);
        rcu_aux_read_unlock();
        return CATALOG_NO_MEMORY;
    }
    int new_desired_count = 0;

    server_config_t *cfg = acquire_config_snapshot();
    for (uint32_t seq = 0; seq < img->n_rrs; seq++) {
        uint32_t rr = zone_image_seq_rr(img, seq);
        if (zone_image_rr_type(img, rr) == 12) { // PTR
            const char *rr_name = zone_image_name_text(img, zone_image_rr_name(img, rr));
            size_t name_len = strlen(rr_name);
            if (name_len > suffix_len && strcasecmp(rr_name + name_len - suffix_len, suffix) == 0 &&
                catalog_prefix_is_single_label(rr_name, name_len - suffix_len)) {
                char target[DNS_NAME_TEXT_SIZE];
                if (zone_image_rr_target(img, rr, target, sizeof(target)) == 0) {
                    char norm_target[256];
                    if (!normalize_domain_fqdn_local(target, norm_target, sizeof(norm_target))) {
                        syslog(LOG_WARNING, "[Catalog] Zone '%s': member name too long. Skipping.", catalog_entry->domain);
                        continue;
                    }
                    
                    // Collision check with static config
                    zone_config_t *zcfg = find_zone_config_in_view(cfg, view_name, norm_target);
                    if (zcfg) {
                        syslog(LOG_WARNING, "[Catalog] Zone '%s' generated member '%s' which collides with static config. Skipping.", catalog_entry->domain, norm_target);
                        continue;
                    }
                    if (catalog_member_blocked(catalog_entry->domain, view_name, norm_target, false)) continue;
                    
                    // Extract unique_id
                    size_t prefix_len = name_len - suffix_len;
                    if (prefix_len < sizeof(new_desired[new_desired_count].unique_id)) {
                        strncpy(new_desired[new_desired_count].unique_id, rr_name, prefix_len);
                        new_desired[new_desired_count].unique_id[prefix_len] = '\0';
                        strncpy(new_desired[new_desired_count].domain, norm_target, sizeof(new_desired[new_desired_count].domain) - 1);
                        new_desired[new_desired_count].domain[sizeof(new_desired[new_desired_count].domain) - 1] = '\0';
                        new_desired_count++;
                    }
                }
            }
        }
    }
    release_config_snapshot(cfg);
    if (next) {                               /* (the list of the entry belongs to the thread that processes this catalog zone, a primary one) */
        const zone_x_t *const x = zone_xr(catalog_entry);
        int *tab = NULL, *chain = NULL, kept = 0;
        size_t size = 0;
        catalog_member_hash_build(x->catalog_members, x->catalog_member_count, &tab, &chain, &size);
        for (int i = 0; i < new_desired_count; i++)
            if (catalog_member_index(x->catalog_members, x->catalog_member_count, tab, chain, size, new_desired[i].domain, new_desired[i].unique_id) >= 0) new_desired[kept++] = new_desired[i];
        new_desired_count = kept;
        free(tab);
        free(chain);
    }

    // RFC 9432 §5.1: 壊れたカタログゾーンの検出
    // (1) 同一 <unique-N> に複数のPTRレコードが存在しないか
    bool catalog_broken = false;
    for (uint32_t seq = 0; seq < img->n_rrs && !catalog_broken; seq++) {
        uint32_t rr = zone_image_seq_rr(img, seq);
        if (zone_image_rr_type(img, rr) != 12) continue;
        const char *rr_name = zone_image_name_text(img, zone_image_rr_name(img, rr));
        size_t name_len = strlen(rr_name);
        if (name_len <= suffix_len ||
            strcasecmp(rr_name + name_len - suffix_len, suffix) != 0 ||
            !catalog_prefix_is_single_label(rr_name, name_len - suffix_len))
            continue;
        /* review catalog_zone [13]: count a name once, at its first PTR (k PTRs on one name were counted k times) */
        uint32_t nid = zone_image_rr_name(img, rr);
        if (zone_image_rrset_next(img, nid, 12, zone_image_name_first_rr(img, nid)) != rr) continue;
        int count_for_this_name = catalog_count(img, rr_name, 12, NULL);
        if (count_for_this_name > 1) {
            syslog(LOG_ERR, "[Catalog] (catalog.broken) Zone '%s': member node '%s' has %d PTR records (RFC 9432 requires exactly 1); catalog zone is broken and will NOT be processed",
                   catalog_entry->domain, rr_name, count_for_this_name);
            catalog_broken = true;
        }
    }

    // (2) 異なる<unique-N>が同一ターゲットを指していないか
    // review catalog_zone [12]: sort pointers to the members by name and compare neighbours (O(n log n); the pairwise
    // comparison was O(n^2) for catalogs of tens of thousands of members). The list itself keeps its order.
    if (!catalog_broken && new_desired_count > 1) {
        const catalog_member_id_t **by_name = malloc((size_t)new_desired_count * sizeof(*by_name));
        if (!by_name) {
            syslog(LOG_ERR, "[Catalog] Zone '%s': out of memory checking the member names", catalog_entry->domain);
            free_catalog_desired_list(new_desired, new_desired_count);
            rcu_aux_read_unlock();
            return CATALOG_NO_MEMORY;
        }
        for (int a = 0; a < new_desired_count; a++) by_name[a] = &new_desired[a];
        qsort(by_name, (size_t)new_desired_count, sizeof(*by_name), catalog_member_cmp);
        for (int a = 0; a + 1 < new_desired_count; a++) {
            if (strcasecmp(by_name[a]->domain, by_name[a + 1]->domain) == 0) {
                syslog(LOG_ERR, "[Catalog] (catalog.broken) Zone '%s': member zone '%s' is referenced by both '%s' and '%s' labels; catalog zone is broken and will NOT be processed",
                       catalog_entry->domain, by_name[a]->domain, by_name[a]->unique_id, by_name[a + 1]->unique_id);
                catalog_broken = true;
                break;
            }
        }
        free(by_name);
    }

    if (catalog_broken) {
        free_catalog_desired_list(new_desired, new_desired_count);
        rcu_aux_read_unlock();
        return CATALOG_BROKEN; // カタログゾーン全体の更新を中止(既存の状態を維持)
    }

    for (int d = 0; d < new_desired_count; d++) {
        char group_name[512];
        snprintf(group_name, sizeof(group_name), "group.%s.zones.%s", new_desired[d].unique_id, catalog_entry->domain);
        
        uint32_t grp_first = ZONE_IMAGE_NONE;
        int grp_count = catalog_count(img, group_name, 16, &grp_first);
        
        if (grp_count > 0) {
            new_desired[d].groups = calloc(grp_count, sizeof(char *));
            if (!new_desired[d].groups) {
                syslog(LOG_ERR, "[Catalog] Zone '%s': out of memory building group list for member '%s'", catalog_entry->domain, new_desired[d].domain);
                free_catalog_desired_list(new_desired, new_desired_count);
                rcu_aux_read_unlock();
                return CATALOG_NO_MEMORY;
            }
            new_desired[d].group_count = 0;
            uint32_t gid = zone_image_rr_name(img, grp_first);
            for (uint32_t i = grp_first; i != ZONE_IMAGE_NONE; i = zone_image_rrset_next(img, gid, 16, i + 1)) {
                {
                    char gtxt[256];
                    if (catalog_txt_first(img, i, gtxt, sizeof(gtxt))) {
                        char *g = strdup(gtxt);
                        if (!g) {
                            syslog(LOG_ERR, "[Catalog] Zone '%s': out of memory duplicating group string", catalog_entry->domain);
                            free_catalog_desired_list(new_desired, new_desired_count);
                            rcu_aux_read_unlock();
                            return CATALOG_NO_MEMORY;
                        }
                        new_desired[d].groups[new_desired[d].group_count++] = g;
                    }
                }
            }
            /* review catalog_zone [14]: qsort instead of the O(g^2) exchange sort (same order: byte-wise strcmp) */
            if (new_desired[d].group_count > 1)
                qsort(new_desired[d].groups, (size_t)new_desired[d].group_count, sizeof(char *), catalog_group_cmp);
        }
        char coo_name[512];
        snprintf(coo_name, sizeof(coo_name), "coo.%s.zones.%s", new_desired[d].unique_id, catalog_entry->domain);
        
        char coo_rdata[DNS_NAME_TEXT_SIZE] = {0};
        uint32_t coo_first = ZONE_IMAGE_NONE;
        int coo_count = catalog_count(img, coo_name, 12, &coo_first);
        if (coo_count > 0) {
            uint32_t cid = zone_image_rr_name(img, coo_first);
            for (uint32_t i = coo_first; i != ZONE_IMAGE_NONE; i = zone_image_rrset_next(img, cid, 12, i + 1)) {
                char tgt[DNS_NAME_TEXT_SIZE];
                if (zone_image_rr_target(img, i, tgt, sizeof(tgt)) == 0) strlcpy(coo_rdata, tgt, sizeof(coo_rdata));
            }
        }
        
        if (coo_count == 1) {
            /* review catalog_zone [6]: a target that does not fit coo_target is dropped (empty), not silently cut */
            if (!normalize_domain_fqdn_local(coo_rdata, new_desired[d].coo_target, sizeof(new_desired[d].coo_target)))
                syslog(LOG_WARNING, "[Catalog] Zone '%s': coo target of member '%s' is too long. Ignoring it.", catalog_entry->domain, new_desired[d].domain);
        } else if (coo_count > 1) {
            syslog(LOG_ERR, "[Catalog] (catalog.broken) Multiple coo PTR records found for member '%s' in catalog '%s'; catalog zone is broken and will NOT be processed", new_desired[d].domain, catalog_entry->domain);
            free_catalog_desired_list(new_desired, new_desired_count);
            rcu_aux_read_unlock();
            return CATALOG_BROKEN;
        } else {
            new_desired[d].coo_target[0] = '\0';
        }
    }

    if (new_desired_count > 0) {
        catalog_member_id_t *shrunk = calloc(new_desired_count, sizeof(catalog_member_id_t));
        if (!shrunk) {
            syslog(LOG_ERR, "[Catalog] Zone '%s': out of memory finalizing member list", catalog_entry->domain);
            free_catalog_desired_list(new_desired, new_desired_count);
            rcu_aux_read_unlock();
            return CATALOG_NO_MEMORY;
        }
        for (int i = 0; i < new_desired_count; i++) shrunk[i] = new_desired[i];
        free(new_desired);
        new_desired = shrunk;
    } else {
        free(new_desired);
        new_desired = NULL;
    }

    rcu_aux_read_unlock();
    /* the list (and the group strings in it) belongs to rebuild_zone_db_snapshot() from here: the entry keeps it on success and the rebuild frees it on a NULL return */
    zone_db_snapshot_t *new_snap = rebuild_catalog_members(view_name, catalog_entry, catalog_cfg, new_desired, new_desired_count, order);
    if (!new_snap && catalog_entry->source == ZONE_SRC_DB && dbreg_config_hides(view_name, catalog_entry->domain)) return CATALOG_NOTHING;      /* (it was hidden meanwhile) */
    if (!new_snap) {
        syslog(LOG_ERR, "[Catalog] Failed to rebuild zone DB snapshot; catalog membership update skipped for '%s'", catalog_entry->domain);
        return CATALOG_NO_MEMORY;
    }
    syslog(LOG_INFO, "[Catalog] Processed membership for '%s', desired members: %d", catalog_entry->domain, new_desired_count);
    return CATALOG_MADE;
}
