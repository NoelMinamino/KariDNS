#ifndef DNS_REPL_LINK_H
#define DNS_REPL_LINK_H

/*
 * dns_repl_link.h - what the two threads of the feeds know of each other, and what they say of themselves (0.8 B3; docs/kdctl1-spec.md 13.5, "The age").
 *
 * kd-repl-in (dns_repl_sub.c) takes feeds, kd-repl (dns_repl_pub.c) gives feeds.  A server that does both with the same zones is a relay: kd-repl asks here which zones a feed that was taken
 * has.  Neither thread waits for the other, and neither reads the memory of the other: what goes from one to the other is a manifest that never changes, and numbers.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "ctl_age.h"
#include "dns_repl_manifest.h"

/* ---- a relay: dns_repl_sub.c has these, kd-repl calls them ---- */

typedef struct {
  const repl_manifest_t *manifest;         /* in force; it stays until repl_relay_drop() */
  uint64_t state;                          /* another one each time when the manifest, or the time of a zone against the others, is another one */
  ctl_when_t confirmed;                    /* by dns_mono_ms(): when the server where the zones begin was last known to have this manifest.  A zone whose zone_x_t.replica_confirmed is earlier is
                                            * older than the feed */
} repl_relay_t;

/* What the `replicate` with this feed has in this view.  false: no manifest has come into force since the start, and nobody may be told which zones there are.
 * Every name of the manifest has to be given on.  A zone is there only when its entry is a replica of this feed (ZONE_SRC_REPLICA, zone_x_t.replica_feed), with a version that may be served
 * and that is the one that the manifest names; else it is unavailable, and never left out: a name that a relay leaves out is deleted by everybody behind it, and an older version than that of
 * the manifest would be taken for the present one.  The manifest has a counter of its references, and the call may come from any thread */
bool repl_relay_get(const char *view, const char *feed, repl_relay_t *out);
void repl_relay_drop(repl_relay_t *r);

/* ---- karictl replstatus: each thread fills its own, once a second at most; the control thread only copies ---- */

#define REPL_STATUS_MAX 16                 /* feeds that are given, and that are taken: so many each */
#define REPL_WHY_MAX 240
/* OK: everything that the feed has is here, or was given out.  BEHIND: something is missing, and is being worked at.  STALE: the time runs, because nobody confirms the zones.
 * NO_LIST: there is no whole set yet.  REFUSED: as OK, but names of the feed are something else here */
typedef enum { REPL_ST_OK = 0, REPL_ST_BEHIND, REPL_ST_STALE, REPL_ST_NO_LIST, REPL_ST_REFUSED } repl_status_state_t;
typedef struct {
  char view[64], feed[64];
  repl_status_state_t state;
  char why[REPL_WHY_MAX];                  /* for people: printable ASCII; empty: there is nothing to say */
  uint64_t zones, missing, unavailable, refused, held;       /* of the manifest; without the version that it names; without one at the upstream, or here; something else has the name; held over */
  uint32_t age;                            /* seconds, CTL_AGE_NONE: nobody has confirmed it */
  /* of a feed that is taken */
  char upstream[64];                       /* the one in use */
  uint8_t up, nup;
  time_t expires;                          /* the first zone that will expire if nobody confirms it any more, and its name; 0: none */
  char first[256];
  /* of a feed that is given */
  bool relay;
  time_t whole;                            /* when its last whole set was said; 0: never */
} repl_status_t;

/* How many were written.  The control thread; never waits for the thread of the feeds */
size_t repl_sub_status(repl_status_t out[REPL_STATUS_MAX]);
size_t repl_pub_status(repl_status_t out[REPL_STATUS_MAX]);

#endif /* DNS_REPL_LINK_H */
