#ifndef CTRL_AGES_H
#define CTRL_AGES_H

/*
 * ctrl_ages.h - the zones that are older than their feed (docs/kdctl1-spec.md 13.5, "The age"): a list of names, each with the moment when its version was last known to be the present one.  The
 * server that gives the feed makes it of what the Backend says, the one that takes the feed reads it from the pages of REPL_EXPIRE.  A list that is made does not change any more.
 *
 * Moments are those of ctl_age.h, by the clock of ctl_now_t.  No I/O here.
 */

#include "ctl_age.h"
#include "ctl_keys.h"

#define AGES_NAME_MAX 255
#define AGES_KEPT 4                              /* lists of a feed: the present one, and some that a peer can be reading */
#define AGES_ROOM (32u << 20)                    /* octets of all those that are older than the second one of their feed */
#define AGES_PAUSE (60 * CTL_SEC)                /* from one list to the next, while the manifest stays the same */
#define AGES_ENTRY_MAX (AGES_NAME_MAX + 4)       /* of ENTRIES: name, age (4) */

/* the clock of ctl_now_t in milliseconds */
static inline int64_t ages_ms(uint64_t mono) { return (int64_t)(mono / CTL_MSEC); }

typedef struct {
    uint8_t *b;                                  /* the entries: moment (8), length (1), name */
    size_t len, cap;
    size_t *at;                                  /* where each one begins */
    size_t n, max;
} ages_t;

void ages_free(ages_t *a);
size_t ages_octets(const ages_t *a);             /* of memory */
/* One more behind the last one.  1: it is there; 0: it does not come behind the last one in the order of KRM1; -1: no memory */
int ages_add(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when);
/* The entries of a page of REPL_EXPIRE that was asked for at `asked` (ages_ms()).  1; 0: that is no such page (an entry that is none, out of order, without an age); -1: no memory */
int ages_read(ages_t *a, const uint8_t *p, size_t len, int64_t asked);
/* false: this zone is not in the list */
bool ages_find(const ages_t *a, const uint8_t *name, size_t len, ctl_when_t *when);
/* the first one behind this name; a->n: there is none */
size_t ages_behind(const ages_t *a, const uint8_t *name, size_t len);
/* The entries from *i on as ENTRIES, as many as cap octets hold; *i: the next one then.  Their number of octets.  now: ages_ms() */
size_t ages_write(const ages_t *a, size_t *i, int64_t now, uint8_t *out, size_t cap);
/* the name of entry i */
const uint8_t *ages_name(const ages_t *a, size_t i, size_t *len);

/* What the Backend has said since the last list: in the order in which it came, and the last word on a name counts */
typedef struct {
    ages_t said;                                 /* (not in the order of names; CTL_WHEN_NEVER: the zone is not older any more) */
} ages_news_t;
bool ages_say(ages_news_t *w, const uint8_t *name, size_t len, ctl_when_t when);         /* false: no memory */
/* The list `was` with that, as a new one; the news are used up.  false: no memory, and everything is as it was */
bool ages_merge(const ages_t *was, ages_news_t *w, ages_t *out);

#endif
