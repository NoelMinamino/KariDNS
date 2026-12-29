/* dns_db_repl.c - see dns_db_repl.h */
#include "dns_db_repl.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "dns_db_ingest.h"
#include "dns_db_store.h"
#include "dns_xfr_store.h"

#define WALK_PIECE 512                     /* zones; the registry lock is held for one piece */

/* What a piece has found.  It is said when the lock is free again, because the one who hears it takes memory for it, and once in a while makes a table of all zones anew.  Of the thread of the feeds */
typedef struct {
  const char *view;
  int left, n;
  struct {
    int what;
    uint64_t key;
    char name[258];                        /* (the text of a name in the registry has 256 octets at most) */
  } z[WALK_PIECE];
} piece_t;

static bool reg_zone(void *ud, const char *view, const dbreg_zone_t *z) {
  piece_t *const p = ud;
  uint64_t key;
  if (p->left-- == 0) return false;
  if (strcasecmp(view, p->view) != 0) return true;
  const int r = dbreg_feed_look(z, &key);
  if (r < 0) return true;
  p->z[p->n].what = r;
  p->z[p->n].key = key;
  strlcpy(p->z[p->n++].name, z->name, sizeof(p->z[0].name));
  return true;
}

/* first the registry, which knows better what is in memory, then the records of the store */
static int walk(repl_db_cursor_t *cur, const char *view, repl_db_fn fn, void *ud) {
  static piece_t p;
  if (!cur->reg_done) {
    p.view = view;
    p.left = WALK_PIECE;
    p.n = 0;
    cur->reg_done = dbreg_walk(&cur->reg, reg_zone, &p);
    for (int i = 0; i < p.n; i++) fn(ud, p.z[i].name, p.z[i].what, p.z[i].key, 0);
    return 1;
  }
  for (int i = 0; i < WALK_PIECE; i++) {
    db_store_feed_t z;
    const int r = db_store_feed_next(view, &cur->zid, &z);
    if (r <= 0) return r == 0 ? 0 : -1;
    fn(ud, z.name, z.there == 1, z.key, z.loc);
  }
  return 1;
}

static int one(const char *view, const char *zone, uint64_t *key, zone_ext_shared_t **sh) {
  db_store_feed_t z;
  const int r = dbreg_feed_one(view, zone, key, sh);
  if (r >= 0 || !db_store_feed_one(view, zone, &z)) return r;
  *key = z.key;
  if (z.there == 1 && z.settings && (*sh = db_store_settings_by_id(z.settings)) != NULL) zone_ext_shared_ref(*sh);
  return z.there == 1 && z.settings && !*sh ? 0 : z.there;      /* (settings that cannot be read: the zone does not answer either) */
}

/* the version in memory of an entry that is held */
static bool version_take(repl_db_body_t *b) {
  rcu_aux_read_lock();
  zone_version_t *const v = atomic_load_explicit(&b->entry->rcu.active, memory_order_acquire);
  const bool ok = !b->entry->is_secondary && v && v->image && v->image->n_rrs > 0;
  if (ok) {
    atomic_fetch_add_explicit(&v->xfr_refs, 1, memory_order_acq_rel);
    b->ver = v;
    b->img = v->image;
  }
  rcu_aux_read_unlock();
  return ok;
}

static void drop(repl_db_body_t *b) {
  if (b->ver) atomic_fetch_sub_explicit(&b->ver->xfr_refs, 1, memory_order_acq_rel);
  if (b->entry) xfr_entry_release(b->entry);
  if (b->stored) db_store_feed_release(b->stored);
  free(b->stored);
  memset(b, 0, sizeof(*b));
}

static int body(const char *view, const char *zone, repl_db_body_t *b) {
  memset(b, 0, sizeof(*b));
  b->entry = dbreg_pin_entry(view, zone);
  if (!b->entry && db_store_enabled() && db_store_name_ok(zone)) {      /* read without making it a zone in memory: nobody asks for it */
    store_img_t *const im = malloc(sizeof(*im));
    const int r = im ? db_store_feed_body(view, zone, im) : -ENOMEM;
    if (r == 0) {
      b->stored = im;
      b->img = im->data;
      return 1;
    }
    free(im);
    return r == -ENOMEM ? -1 : 0;
  }
  if (!b->entry) b->entry = db_ingest_feed_await_zone(zone, view);      /* (without the store: the loader reads it) */
  /* (settings are in force that came with a version which is still being installed: the one that is there is of before) */
  const bool later = b->entry && atomic_load_explicit(&zone_xr(b->entry)->data_follows, memory_order_acquire);
  if (b->entry && !later && version_take(b)) return 1;
  const bool here = b->entry != NULL && !later;
  drop(b);
  return here ? 0 : -1;
}

static zone_db_entry_t *secondary(const char *view, const char *zone) {
  zone_db_entry_t *const e = dbreg_pin_entry(view, zone);
  if (!e || (e->is_secondary && e->source == ZONE_SRC_DB)) return e;
  xfr_entry_release(e);
  return NULL;
}

const repl_db_ops_t g_repl_db_ops = { db_ingest_list_state, walk, one, body, drop, secondary, xfr_store_secondaries_tried };
