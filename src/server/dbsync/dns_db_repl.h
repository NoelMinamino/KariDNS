#ifndef DNS_DB_REPL_H
#define DNS_DB_REPL_H

/*
 * dns_db_repl.h - the zones of the database for the feeds (publish-feed, 0.8 B3): what dns_repl_pub.c asks of the registry, the zone store and the ingest thread, in one table of functions
 * (as dbdir_ops_t: its unit test has a database of its own).  Of the thread of the feeds; none of them is called in a read section.
 */

#include "../core/dns_server_internal.h"

/* where a walk over the zones of a view is; zero: at its start */
typedef struct {
  dbreg_cursor_t reg;
  bool reg_done;
  uint32_t zid;                            /* of the store */
} repl_db_cursor_t;
/* there: it has data that answers; else its name is known, and no more.  key: as dbreg_feed_look() has it; loc: the data is read fastest in this order */
typedef void (*repl_db_fn)(void *ud, const char *zone, bool there, uint64_t key, uint64_t loc);

typedef struct {
  const zone_image_t *img;
  zone_db_entry_t *entry;                  /* held; NULL: it was read from the store */
  zone_version_t *ver;
  void *stored;                            /* store_img_t */
} repl_db_body_t;

typedef struct repl_db_ops {
  /* NULL: every primary zone that the database has in the view is known; else why not.  *token: another value when something may have changed */
  const char *(*state)(const char *view, uint64_t *token);
  /* A piece of the walk over the primary zones of the view; a zone can come twice, and the first word on it counts.  1: there are more; 0: that were all; -1: a record cannot be read, so this
   * walk says nothing about the zones that did not come */
  int (*walk)(repl_db_cursor_t *cur, const char *view, repl_db_fn fn, void *ud);
  /* One zone.  1: it has data; 0: its name is known; -1: the database has no such primary zone.  *sh: a reference of its settings, NULL: none */
  int (*one)(const char *view, const char *zone, uint64_t *key, zone_ext_shared_t **sh);
  /* Its data.  1: drop() has to follow; 0: it has none that can be used; -1: not now */
  int (*body)(const char *view, const char *zone, repl_db_body_t *b);
  void (*drop)(repl_db_body_t *b);
} repl_db_ops_t;

extern const repl_db_ops_t g_repl_db_ops;

#endif /* DNS_DB_REPL_H */
