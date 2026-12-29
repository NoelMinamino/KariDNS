#ifndef DNS_REPL_MANIFEST_H
#define DNS_REPL_MANIFEST_H

/*
 * dns_repl_manifest.h - what a server that takes a feed (replicate) knows of it, and the one decision that depends on it: may this zone go?
 *
 * A manifest (docs/krs1-spec.md 8) is whole or it is not there.  repl_manifest_t can only be made by repl_pending_done(), and that only when the root has the id that was asked for and every
 * bucket the id that this root names, each checked by krm_bucket_open().  So whoever has one may say that a name is not in it.
 *
 * No I/O, no lock and no clock: the thread of dns_repl_sub.c and the unit test call it alike.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dns_krm.h"

typedef struct repl_manifest_s repl_manifest_t;      /* never changes */
typedef struct repl_pending_s repl_pending_t;        /* a root, and those of its buckets that have come */
typedef enum { REPL_OK = 0, REPL_WRONG, REPL_NO_MEMORY, REPL_MANY } repl_rc_t;      /* WRONG: it is not what its id says, or malformed; MANY: more zones than are allowed */

/* The root with this id.  Buckets that `now` (the manifest that is in force) or `older` (a root that this one replaces) has under the same id are taken over; both can be NULL, and stay as
 * they are.  Not REPL_OK: *out is NULL, and why says it */
repl_rc_t repl_pending_new(const uint8_t id[KRM_ID_LEN], const uint8_t *root, size_t len, const repl_manifest_t *now, const repl_pending_t *older, repl_pending_t **out, const char **why);
void repl_pending_free(repl_pending_t *p);
const uint8_t *repl_pending_id(const repl_pending_t *p);
/* The first bucket from `from` on that is missing, and its id; -1: there is none */
int repl_pending_missing(const repl_pending_t *p, unsigned from, const uint8_t **id);
/* The octets of a bucket (they are copied).  One that is there already, or that the root does not have, is REPL_WRONG.  REPL_MANY, before any memory is taken for it: the manifest would name more
 * than `most` zones, or all buckets that are held, whatever they belong to, more than twice as many: that is room for every feed with all of its zones changed at once */
repl_rc_t repl_pending_bucket(repl_pending_t *p, unsigned bucket, const uint8_t *buf, size_t len, uint64_t most, const char **why);
/* The manifest, when no bucket is missing; p is gone then.  NULL: some are missing, and p stays */
repl_manifest_t *repl_pending_done(repl_pending_t *p);

void repl_manifest_free(repl_manifest_t *m);
const uint8_t *repl_manifest_id(const repl_manifest_t *m);
uint64_t repl_manifest_count(const repl_manifest_t *m);      /* its zones, the unavailable ones too */
/* The zone with this name (wire form, lower case).  1: it is there, and *e (NULL: not wanted) points into m; 0: it is not; -1: that cannot be said, the hash function failed */
int repl_manifest_find(const repl_manifest_t *m, const uint8_t *name, size_t len, krm_entry_t *e);
/* The same when the bucket of the name is known (krm_bucket_of()): no hash, so it can always be said */
bool repl_manifest_at(const repl_manifest_t *m, unsigned bucket, const uint8_t *name, size_t len, krm_entry_t *e);
typedef struct { unsigned bucket; uint32_t i; } repl_cursor_t;
/* All zones, one after the other, from a cursor of zeros on; c->bucket is then the bucket of the zone.  false: that were all */
bool repl_manifest_next(const repl_manifest_t *m, repl_cursor_t *c, krm_entry_t *e);

/* ---- the decision ---- */

#define REPL_SUBS_MAX 16

/* What a feed of the view says about one name */
typedef struct {
  uint32_t sub;                            /* its number */
  bool known;                              /* it has had a manifest in force since the start of the Backend */
  bool lists;                              /* ... and the present one has the name */
  bool spoke;                              /* since the zone is held over: a manifest came into force, or FRESH was said of the one that is */
} repl_voice_t;

typedef struct {
  bool frozen;                             /* the copies of the start are not all tried yet, or a reload runs.  The rebuild of a reload itself does not say this */
  bool local;                              /* the configuration has the name in this view, or the database has it and can answer */
  bool data;                               /* the replica has a version that is not expired */
  bool young;                              /* the start was less than REPL_YOUNG_MS ago */
  uint32_t owner;                          /* the sub that the zone belongs to; 0: held over */
  unsigned n;                              /* the feeds that the configuration has in this view now, in its order; 0: none, or the view is gone */
  repl_voice_t v[REPL_SUBS_MAX];
} repl_case_t;
#define REPL_YOUNG_MS 60000

typedef enum { REPL_KEEP = 0, REPL_HAND_OVER, REPL_GO } repl_fate_t;
typedef enum { REPL_GO_LOCAL = 1, REPL_GO_NO_FEED, REPL_GO_NOT_LISTED, REPL_GO_NOBODY } repl_reason_t;

/* The table of the plan, 4.1: the only place that says that a replica zone goes.  *to: with REPL_HAND_OVER the sub that has it from now on; *why: with REPL_GO.
 * An owner that is not among the feeds is as none: its statement is gone, and the caller has not said so yet */
repl_fate_t repl_fate(const repl_case_t *c, uint32_t *to, repl_reason_t *why);

#endif
