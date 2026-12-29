#ifndef CTRL_AGES_H
#define CTRL_AGES_H

/*
 * ctrl_ages.h - the zones that are older than their feed (docs/kdctl1-spec.md 13.5, "The age"): a list of names, each with the moment when its version was last known to be the present one.  The
 * server that gives the feed makes it of what the Backend says, the one that takes the feed reads it from the pages of REPL_EXPIRE.
 *
 * A list is in pieces of 16 KiB, in the order of KRM1, and pieces have a counter: a copy has the same ones until one of the two changes, so the lists that are kept for peers that still read
 * them cost little more than what is different in them.  Nothing is ever moved into a buffer of twice the size.  1,000,000 zones with names of 60 octets: 69 octets each, 67 MiB when the list
 * was read from another server, up to twice that when it has grown in any order.
 *
 * Moments are those of ctl_age.h, by the clock of ctl_now_t.  No I/O here.
 */

#include "ctl_age.h"
#include "ctl_keys.h"

#define AGES_NAME_MAX 255
#define AGES_PAUSE (60 * CTL_SEC)                /* from one list to the next, while the manifest stays the same */
#define AGES_KEEP (60 * CTL_SEC)                 /* so long a list stays after each page of it that a peer has asked for */
#define AGES_UNREAD (30 * CTL_SEC)               /* ... and after the next one took its place, when nobody has asked for one: a peer asks for the first page as soon as it has heard the number */
#ifndef AGES_ROOM                                /* (a unit test has a smaller one) */
#define AGES_ROOM (64u << 20)                    /* octets of all the pieces that only those lists have: above it those go that nobody reads, and then the one that was not read for the longest time */
#endif
#ifndef AGES_SLICE
#define AGES_SLICE 2000                          /* zones of what the Backend says that go into a list in one turn */
#endif

/* the clock of ctl_now_t in milliseconds */
static inline int64_t ages_ms(uint64_t mono) { return (int64_t)(mono / CTL_MSEC); }

#define AGES_PIECE 16384
typedef struct {
    uint32_t refs, len, n, last;                 /* octets and entries; where the last one begins */
    uint8_t b[AGES_PIECE - 16];                  /* the entries: moment (8), length (1), name */
} ages_piece_t;
typedef struct {
    ages_piece_t **p;                            /* none is empty */
    size_t np, max;
    size_t n;                                    /* entries */
} ages_t;
typedef struct { size_t piece; uint32_t at; } ages_at_t;                /* a place in a list; all zero: its beginning */

void ages_free(ages_t *a);
/* of memory; a piece that others have too counts for its part */
size_t ages_octets(const ages_t *a);
/* out: the same list.  false: no memory */
bool ages_copy(const ages_t *a, ages_t *out);
/* One more behind the last one.  1: it is there; 0: it does not come behind the last one in the order of KRM1; -1: no memory */
int ages_add(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when);
/* The entries of a page of REPL_EXPIRE that was asked for at `asked` (ages_ms()).  1; 0: that is no such page (an entry that is none, out of order, without an age); -1: no memory */
int ages_read(ages_t *a, const uint8_t *p, size_t len, int64_t asked);
/* the zone with this moment, whether it is there already or not; CTL_WHEN_NEVER: it is not there any more.  false: no memory, and the list is as it was */
bool ages_set(ages_t *a, const uint8_t *name, size_t len, ctl_when_t when);
/* false: this zone is not in the list */
bool ages_find(const ages_t *a, const uint8_t *name, size_t len, ctl_when_t *when);
/* the first one behind this name */
ages_at_t ages_behind(const ages_t *a, const uint8_t *name, size_t len);
static inline bool ages_end(const ages_t *a, ages_at_t i) { return i.piece == a->np; }
/* the name of the entry there, and the place of the next one */
const uint8_t *ages_next(const ages_t *a, ages_at_t *i, size_t *len, ctl_when_t *when);
/* the name of the last one; the list is not empty */
const uint8_t *ages_last(const ages_t *a, size_t *len);
/* The entries from *i on as ENTRIES, as many as cap octets hold; *i: the next one then.  Their number of octets.  now: ages_ms().  *last: the name of the last one of them, NULL: there was none */
size_t ages_write(const ages_t *a, ages_at_t *i, int64_t now, uint8_t *out, size_t cap, const uint8_t **last, size_t *last_len);

/* What the Backend has said of single zones: it waits in the order in which it came, until it goes into a list */
typedef struct {
    ages_t said;                                 /* (not in the order of names; CTL_WHEN_NEVER: the zone is not older any more) */
    ages_at_t at;                                /* the next one of it */
    size_t done;                                 /* so many went into a list */
} ages_news_t;
static inline size_t ages_wait(const ages_news_t *w) { return w->said.n - w->done; }
bool ages_say(ages_news_t *w, const uint8_t *name, size_t len, ctl_when_t when);         /* false: no memory */
void ages_news_free(ages_news_t *w);
/* `most` of them at the most go into the list.  false: no memory */
bool ages_take(ages_t *a, ages_news_t *w, size_t most);

#endif
