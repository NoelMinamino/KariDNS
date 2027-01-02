/*
 * ctrl_repl.c - the feeds of `karidns-ctrl serve`.  See ctrl_repl.h.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "ctrl_ages.h"
#include "ctrl_repl.h"
#include "ctrl_state.h"

#define CHUNK CTL_CHUNK_DEFAULT
#define IN_SIZE (2 * CTL_KCR_MAX)
#define ENTRY_FIX (2 * CTL_HASH_LEN)             /* of a plan, behind the name: the id that is wanted, and the one that the peer has */
#define ANSWER_FIX (CTL_HASH_LEN + 4)            /* of the answer, behind the name: the id, and how old this version is */
#define ANY_PEER UINT32_MAX

/* a batch in the spool */
typedef struct {
    uint32_t number;                             /* its file; 0: free (but not while refs is not 0) */
    uint16_t feeds;                              /* those that it can be fetched for: every zone in it was in the manifest of the feed when ... */
    uint64_t at[CTL_KCR_FEEDS];                  /* ... that was looked at (feed_files_t.clock), and none has left it since */
    bool exact;                                  /* every zone of the plan is in it, in the version that the manifest had */
    uint8_t key[CTL_HASH_LEN];                   /* of the plan */
    ctl_bulk_desc_t d;
    uint8_t *zones;                              /* CTL_T_ZONES of the answer, with zeros for the ages: these are made anew each time, from ... */
    size_t zones_len;
    ctl_when_t *when;                            /* ... when each version was last known to be the present one ... */
    uint32_t of;                                 /* ... in this feed (ctrl_feed_t.number): another one can have the same version from a server that knows less */
    uint32_t *hash;                              /* of their names, in ascending order */
    unsigned nhash;
    unsigned peer;                               /* who has ordered it */
    uint64_t used;                               /* when it was made or fetched last */
    int fd;                                      /* -1: nobody fetches it */
    unsigned refs;
} batch_t;

/* a batch that is waited for.  First the zones of its plan are looked up, which takes a turn for every 64 KiB of buckets */
typedef struct {
    uint64_t order;                              /* 0: free */
    unsigned feed;
    uint32_t born;                               /* ctrl_feed_t.number: the place can have another feed by now */
    uint8_t key[CTL_HASH_LEN];
    uint8_t *zone;                               /* those entries of the plan that are taken, with the id that the manifest has, and none that the peer has */
    size_t len;
    uint8_t *all;                                /* behind them, in the same piece of memory: the entries as the peer has sent them, `plan` octets */
    size_t plan, at;                             /* those up to `at` were looked up */
    bool reading;                                /* ... and that goes on */
    bool more;                                   /* some that are there have no room in the batch */
    uint64_t octets;                             /* of the streams of the zones that are taken */
    unsigned peer;                               /* who came first */
} job_t;

/* a call that waits, at the index that it has in ctl_rpc_t */
typedef struct {
    enum { W_NONE = 0, W_HEAD, W_PLAN, W_BUCKETS } kind;
    char feed[CTL_NAME_LEN];
    uint8_t id[KRM_ID_LEN];                      /* W_HEAD: what the peer has; zero: nothing */
    uint64_t since, until, order;                /* W_HEAD, both; W_PLAN: of the job, W_BUCKETS: as they came */
    uint8_t *ids;                                /* W_BUCKETS: the nids that are wanted; else NULL */
    size_t nids;
} waiting_t;

/* an object that a peer fetches */
typedef struct fetch {
    ctrl_repl_t *r;
    struct fetch *next;
    char peer[CTL_NAME_LEN];
    uint64_t until;                              /* not 0: it has ended, and holds its place until then */
    uint32_t born;                               /* ctrl_feed_t.number: the feed that it was given for */
    batch_t *batch;                              /* else NULL, and the object is in mem */
    uint8_t *mem;
    size_t len;
    uint64_t list;                               /* the list of the feeds that was in force when it was looked whether the peer may have it */
} fetch_t;

/* why a feed cannot be given out completely.  since: 0 = that is not so, or it was said */
typedef struct {
    bool full;                                   /* its batches find no room in the spool ... */
    uint64_t full_since, full_last;              /* ... for the first and the last time */
    unsigned used, left;                         /* MiB then: in the spool, and left in its file system */
    bool unfit;                                  /* as ctrl_feed_t.unfit */
    unsigned nlarge;                             /* zones that are too large for a batch */
    uint64_t large_since;                        /* when there was one more */
    uint64_t unfit_since;                        /* its zones are more than a manifest can hold */
    bool said;
} trouble_t;

/* how old the zones of a feed are (13.5, "The age").  What is said of a set that is not whole yet holds from its manifest on, and an age never before the older zones that were said in front of it
 * are in the list: else a peer would take them to be as young as the feed.  Until then the last age stands, and gets older.  All zero: every zone of the feed begins at this server */
typedef struct { bool aged; ctl_when_t when; } age_t;                    /* aged: the zones do not begin here; when: of those that are in no list */
typedef struct {
    age_t now, next, cut_age;                    /* in force; the last one that was said, with `staged`; the one that belongs to the list that is made */
    bool staged;
    ages_news_t news;                            /* of single zones, since the last list */
    uint64_t number;                             /* of the present list; 0: every zone is as the feed */
    ages_t zones;
    bool read;                                   /* somebody has asked for a page of it */
    uint64_t made;                               /* when it was made */
    bool working;                                /* the next one is made: what was said goes into it, a slice in a turn */
    ages_t work;
    size_t cut;                                  /* ... so many of the news; the others are of a set that is not whole yet */
    struct old_list { struct old_list *next; uint64_t number, used; bool read; ages_t zones; } *old;      /* those before it, which peers may still read; used: the last page of it, with `read`, else when it became an old one */
} feed_age_t;

/* A difference that the server has: from the version of a zone before to the present one */
typedef struct diff {
    struct diff *next;
    uint8_t from[CTL_HASH_LEN], to[CTL_HASH_LEN];
    uint64_t size;
    uint8_t name_len, name[];
} diff_t;
#define DIFF_CHAINS 1024

struct ctrl_repl {
    ctl_crypto_t *c;
    ctl_resp_t *resp;
    int in, out, spool;
    bool greeted, over;
    const char *why;
    uint8_t *ib;
    size_t ilen;
    bool again;                                  /* this turn has left something to do: an answer to be sent, a batch that can be begun */
    uint64_t later;                              /* a manifest waits for a descriptor: not before then; 0: none does */
    uint64_t empty;                              /* the last moment when everything that had come was looked at, and there was nothing more in the pipe: what is looked at now was said after it.  An age counts from it: it can
                                                  * have waited in the pipe, or here because a manifest was being made, for as long as this process stood still.  At first: when this process began */
    int fd_max;                                  /* a transfer gets no descriptor from this one on */
    /* the feeds by number, and the list that is coming */
    ctrl_feed_t feed[CTL_KCR_FEEDS];
    trouble_t trouble[CTL_KCR_FEEDS];
    feed_age_t age[CTL_KCR_FEEDS];
    diff_t **diff[CTL_KCR_FEEDS];                /* DIFF_CHAINS each, by the hash of the name; NULL: there was none yet */
    uint64_t age_number;                         /* of the last list of any feed: they begin anywhere, so that one of an earlier karidns-ctrl is not taken for one of these */
    feed_files_t tables;
    unsigned nfeeds, npend;
    uint8_t *pend[CTL_KCR_FEEDS];                /* the FEED frames */
    uint64_t list;                               /* how many lists there were */
    ctrl_bulk_type_t type[REPL_TYPES];
    waiting_t wait[CTL_CALLS];
    job_t job[REPL_JOBS];
    unsigned turn;                               /* the place whose plan was read on last */
    uint64_t orders;
    batch_t batch[REPL_BATCHES];
    uint32_t files;
    uint64_t spooled;                            /* octets of all batches */
    fetch_t *fetches;
    uint64_t token;                              /* of the last WANT */
    /* the batch that is made */
    struct {
        job_t *j;                                /* NULL: none */
        size_t at;                               /* the next entry of the job */
        bool asked, begun, cancelled, exact;     /* asked: there was a WANT, and its END has not come */
        bool full, large;                        /* why it fails: the spool is full; the zone alone is too large */
        uint16_t fail;                           /* CTL_ST_*: it ends with this */
        bool left;                               /* a zone that is in it has left the feed */
        const uint8_t *name;                     /* of the zone that was asked for */
        size_t name_len;
        int fd;
        uint32_t number;
        uint64_t written, looked;                /* octets of the file, and how many there were when the file system was looked at */
        z_stream z;
        bool packing;                            /* z is in use */
        ctl_bulk_sum_t sum;
        ctl_hasher_t *id;
        uint8_t *zones;
        size_t zones_len;
        unsigned nzones;
        ctl_when_t when[REPL_ZONES], begin;      /* as in batch_t; that of the zone that comes */
    } b;
    uint8_t zbuf[65536];
};

static void broken(ctrl_repl_t *r, const char *why) {
    if (r->over) return;
    r->over = true;
    r->why = why;
}

bool ctrl_repl_over(const ctrl_repl_t *r, const char **why) {
    *why = r->why;
    return r->over;
}

/* A few hundred octets at most wait in this pipe, because the next WANT comes after the END of the last one: when it is full, nobody reads it */
static void put(ctrl_repl_t *r, const uint8_t *p, size_t n) {
    ssize_t k;
    if (r->over) return;
    while ((k = write(r->out, p, n)) < 0 && errno == EINTR) { }
    if (k != (ssize_t)n) broken(r, k < 0 && errno == EPIPE ? NULL : "it does not read what is asked for");
}

static void finish(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    r->again = true;
    ctl_rpc_finish(&r->resp->rpc, k, mono, status, tlv, len);
}

/* === the spool ================================================================================================================================================ */

static void file_name(uint32_t number, char out[16]) { snprintf(out, 16, "%u", (unsigned)number); }

static void file_remove(const ctrl_repl_t *r, uint32_t number) {
    char n[16];
    file_name(number, n);
    (void)unlinkat(r->spool, n, 0);
}

/* The file goes at once; whoever fetches it has it open */
static void batch_drop(ctrl_repl_t *r, batch_t *b) {
    file_remove(r, b->number);
    r->spooled -= b->d.total_len;
    b->number = 0;
    b->feeds = 0;
    free(b->zones);
    free(b->hash);
    free(b->when);
    b->zones = NULL;
    b->hash = NULL;
    b->when = NULL;
}

/* The one that was not fetched for the longest time; peer: of those that this one has ordered.  NULL: all are being fetched */
static batch_t *batch_oldest(ctrl_repl_t *r, unsigned peer) {
    batch_t *o = NULL;
    for (int i = 0; i < REPL_BATCHES; i++) {
        batch_t *const b = &r->batch[i];
        if (b->number && b->refs == 0 && (peer == ANY_PEER || b->peer == peer) && (!o || b->used < o->used)) o = b;
    }
    return o;
}

static uint64_t spooled_by(const ctrl_repl_t *r, unsigned peer) {
    uint64_t n = 0;
    for (int i = 0; i < REPL_BATCHES; i++) if (r->batch[i].number && r->batch[i].peer == peer) n += r->batch[i].d.total_len;
    return n;
}

/* does the file system have enough for others?  *mib: what it has */
static bool space_left(const ctrl_repl_t *r, unsigned *mib) {
    struct statfs s;
    *mib = 0;
    if (fstatfs(r->spool, &s) != 0) return false;
    const uint64_t tenth = (uint64_t)s.f_blocks * s.f_bsize / 10, left = s.f_bavail > 0 ? (uint64_t)s.f_bavail * s.f_bsize : 0;      /* (UFS: negative, when root has used the reserve) */
    *mib = (unsigned)(left >> 20);
    return left > (tenth > REPL_SPOOL_FREE ? tenth : REPL_SPOOL_FREE) && (s.f_files == 0 || s.f_ffree > 1024);
}

/* Is there room for n octets more of the batch that is made?  Others go for it: first those of the same peer, which can have half of the spool */
static bool spool_room(ctrl_repl_t *r, size_t n) {
    const unsigned peer = r->b.j->peer;
    batch_t *o;
    unsigned mib;
    r->b.large = r->b.written + n > REPL_SPOOL_MAX / 2;
    while (!r->b.large && spooled_by(r, peer) + r->b.written + n > REPL_SPOOL_MAX / 2) {
        if (!(o = batch_oldest(r, peer))) return false;      /* (this peer fetches as much as it may: that is its own matter) */
        batch_drop(r, o);
    }
    if (r->b.large) return false;
    while (r->spooled + r->tables.octets + r->b.written + n > REPL_SPOOL_MAX) {
        if (!(o = batch_oldest(r, ANY_PEER))) return !(r->b.full = true);
        batch_drop(r, o);
    }
    if (r->b.written && r->b.written - r->b.looked < REPL_ALONE) return true;
    r->b.looked = r->b.written;
    while (!space_left(r, &mib)) {
        if (!(o = batch_oldest(r, ANY_PEER))) return !(r->b.full = true);
        batch_drop(r, o);
    }
    return true;
}

/* ... for a file of a feed: batches go for it, because they can be made again */
static bool table_room(void *arg, size_t n) {
    ctrl_repl_t *const r = arg;
    batch_t *o;
    unsigned mib;
    while (r->spooled + r->tables.octets + r->b.written + n > REPL_SPOOL_MAX || !space_left(r, &mib)) {
        if (!(o = batch_oldest(r, ANY_PEER))) return false;
        batch_drop(r, o);
    }
    return true;
}

/* === the feeds ============================================================================================================================================== */

/* the feed, if there is one and this peer may have it */
static ctrl_feed_t *feed_for(ctrl_repl_t *r, const char *name, const char *peer) {
    for (unsigned i = 0; i < r->nfeeds; i++) if (strcmp(r->feed[i].name, name) == 0) return feed_has_peer(&r->feed[i], peer) ? &r->feed[i] : NULL;
    return NULL;
}

static void age_end(feed_age_t *a) {
    ages_news_free(&a->news);
    ages_free(&a->zones);
    ages_free(&a->work);
    for (struct old_list *o; (o = a->old) != NULL; free(o)) {
        a->old = o->next;
        ages_free(&o->zones);
    }
    memset(a, 0, sizeof(*a));
}

static void age_is(ctrl_repl_t *r, unsigned i, age_t is) {
    r->age[i].now = is;
    r->feed[i].unsaid = is.aged && is.when == CTL_WHEN_NEVER;
}

/* The last age that was said, when nothing is in front of it any more */
static void age_hold(ctrl_repl_t *r, unsigned i) {
    feed_age_t *const a = &r->age[i];
    if (!a->staged || a->working || ages_wait(&a->news)) return;
    a->staged = false;
    age_is(r, i, a->next);
}

static void old_free(struct old_list **o) {
    struct old_list *const x = *o;
    *o = x->next;
    ages_free(&x->zones);
    free(x);
}

/* The lists before the present one go after a time.  When the next one goes */
static uint64_t ages_old(ctrl_repl_t *r, uint64_t mono) {
    uint64_t next = UINT64_MAX;
    for (unsigned i = 0; i < CTL_KCR_FEEDS; i++) for (struct old_list **o = &r->age[i].old; *o;) {
        const uint64_t end = (*o)->used + ((*o)->read ? AGES_KEEP : AGES_UNREAD);
        if (mono >= end) {
            old_free(o);
            continue;
        }
        if (end < next) next = end;
        o = &(*o)->next;
    }
    return next;
}

/* a goes before b: one that nobody reads, unless it is so new that somebody may be about to; then the one that was not read for a longer time */
static bool old_first(const struct old_list *a, const struct old_list *b, uint64_t mono) {
    const bool x = !a->read && mono >= a->used + 5 * CTL_SEC, y = !b->read && mono >= b->used + 5 * CTL_SEC;
    return x != y ? x : a->used < b->used;
}

/* ... or when all of them together have too much that is in no other list */
static void ages_room(ctrl_repl_t *r, uint64_t mono) {
    size_t all = 0;
    for (unsigned i = 0; i < CTL_KCR_FEEDS; i++) for (const struct old_list *o = r->age[i].old; o; o = o->next) all += ages_octets(&o->zones);
    while (all > AGES_ROOM) {
        struct old_list **least = NULL;
        for (unsigned i = 0; i < CTL_KCR_FEEDS; i++) for (struct old_list **o = &r->age[i].old; *o; o = &(*o)->next) if (!least || old_first(*o, *least, mono)) least = o;
        if (!least) return;
        const size_t n = ages_octets(&(*least)->zones);
        old_free(least);
        all -= n < all ? n : all;                /* (what it had with others is a larger part of theirs now: that is for the next time) */
    }
}

/* What was said of single zones goes into the next list, a slice at a time.  true: that is all, or there is no memory */
static bool ages_make(ctrl_repl_t *r, unsigned i, bool all) {
    feed_age_t *const a = &r->age[i];
    if (!a->working && ages_wait(&a->news) == 0) return true;
    if (!a->working && !ages_copy(&a->zones, &a->work)) return broken(r, "no memory"), true;
    if (!a->working || all) {
        a->cut = ages_wait(&a->news);
        if (a->staged) a->cut_age = a->next;
        else if (!a->working) a->cut_age = a->now;
        a->staged = false;
    }
    a->working = true;
    const size_t n = a->cut < AGES_SLICE ? a->cut : AGES_SLICE;
    if (!ages_take(&a->work, &a->news, n)) return broken(r, "no memory"), true;
    a->cut -= n;
    return a->cut == 0;
}

/* It takes the place of the present one, which stays for those who read it: one page comes after the other */
static void ages_ready(ctrl_repl_t *r, unsigned i, uint64_t mono) {
    feed_age_t *const a = &r->age[i];
    if (!a->working || r->over) return;
    a->working = false;
    a->made = mono;
    age_is(r, i, a->cut_age);
    if (a->number) {
        struct old_list *const o = malloc(sizeof(*o));
        if (!o) return broken(r, "no memory");
        *o = (struct old_list){ .next = a->old, .number = a->number, .used = mono, .read = a->read, .zones = a->zones };
        a->old = o;
    } else {
        ages_free(&a->zones);
    }
    a->read = false;
    a->zones = a->work;
    a->work = (ages_t){ .n = 0 };
    a->number = a->zones.n ? ++r->age_number : 0;
    ages_room(r, mono);
}

/* the length of the name in wire form at p, which has an end */
static size_t name_end(const uint8_t *p) {
    size_t n = 0;
    while (p[n]) n += 1u + p[n];
    return n + 1;
}
static uint32_t name_hash(const uint8_t *p, size_t n) {
    uint32_t h = 2166136261u;
    while (n--) h = (h ^ *p++) * 16777619u;
    return h;
}
static diff_t **diff_at(ctrl_repl_t *r, unsigned i, const uint8_t *name, size_t len) {
    diff_t **d = &r->diff[i][name_hash(name, len) % DIFF_CHAINS];
    while (*d && !((*d)->name_len == len && memcmp((*d)->name, name, len) == 0)) d = &(*d)->next;
    return d;
}

/* There is none for this zone any more */
static void diff_drop(ctrl_repl_t *r, unsigned i, const uint8_t *name, size_t len) {
    if (!r->diff[i]) return;
    diff_t **const at = diff_at(r, i, name, len), *const d = *at;
    if (!d) return;
    *at = d->next;
    free(d);
}

/* false: no memory */
static bool diff_take(ctrl_repl_t *r, const ctl_kcr_t *f) {
    diff_drop(r, f->feed, f->zone, f->zone_len);
    if (f->size == 0 || f->size > REPL_DIFF_MAX) return true;
    if (!r->diff[f->feed] && !(r->diff[f->feed] = calloc(DIFF_CHAINS, sizeof(diff_t *)))) return false;
    diff_t *const d = malloc(sizeof(*d) + f->zone_len);
    if (!d) return false;
    *d = (diff_t){ .size = f->size, .name_len = (uint8_t)f->zone_len };
    memcpy(d->from, f->has, CTL_HASH_LEN);
    memcpy(d->to, f->id, CTL_HASH_LEN);
    memcpy(d->name, f->zone, f->zone_len);
    *diff_at(r, f->feed, f->zone, f->zone_len) = d;                      /* (the end of its chain) */
    return true;
}

static void diffs_end(ctrl_repl_t *r, unsigned i) {
    for (unsigned c = 0; r->diff[i] && c < DIFF_CHAINS; c++) for (diff_t *d; (d = r->diff[i][c]) != NULL;) {
        r->diff[i][c] = d->next;
        free(d);
    }
    free(r->diff[i]);
    r->diff[i] = NULL;
}

/* The feed with this number is gone, and what was fetched of it alone */
static void feed_end(ctrl_repl_t *r, unsigned i) {
    feed_free(&r->feed[i]);
    age_end(&r->age[i]);
    diffs_end(r, i);
    r->trouble[i] = (trouble_t){ .full = false };
    for (int b = 0; b < REPL_BATCHES; b++) {
        if (!(r->batch[b].feeds >> i & 1)) continue;
        r->batch[b].feeds &= (uint16_t)~(1u << i);
        if (!r->batch[b].feeds) batch_drop(r, &r->batch[b]);
    }
}

static int hash_cmp(const void *a, const void *b) {
    const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}
/* is the zone among those of an answer? */
static bool zones_have(const uint8_t *z, size_t len, const uint8_t *name, size_t name_len) {
    for (size_t at = 0, n; at < len; at += n + ANSWER_FIX) {
        n = name_end(z + at);
        if (n == name_len && memcmp(z + at, name, n) == 0) return true;
    }
    return false;
}

/* the entry of a plan at p: its length; 0: it is none */
static size_t entry_len(const uint8_t *p, size_t avail, size_t *name_len) {
    size_t n = 0;
    while (n < avail && n < 255 && p[n] && p[n] <= 63) n += 1u + p[n];
    if (n >= avail || n >= 255 || p[n]) return 0;
    *name_len = n + 1;
    return avail - *name_len >= ENTRY_FIX ? *name_len + ENTRY_FIX : 0;
}

/* The plan is looked up from its beginning */
static void plan_again(job_t *j) {
    j->at = j->len = 0;
    j->octets = 0;
    j->more = false;
    j->reading = true;
}

/* A zone leaves the feed: what has it is given out for this feed no more, also not to a peer that knows its id.  A plan that is still looked up begins again: a batch for another feed can have all that was
 * found in the manifest before.  One that waits for its batch keeps its place, and the zone gets zeros for an id: it is not asked for any more (build_go_on()), and when the server is at it, the batch goes */
static void zone_left(void *arg, uint32_t feed, const uint8_t *name, size_t name_len) {
    ctrl_repl_t *const r = arg;
    const uint32_t h = name_hash(name, name_len);
    unsigned i = 0;
    while (i < r->nfeeds && r->feed[i].number != feed) i++;
    if (r->b.j && r->b.j->born == feed && r->b.zones && zones_have(r->b.zones, r->b.zones_len, name, name_len)) r->b.left = true;
    for (job_t *j = r->job; j < r->job + REPL_JOBS; j++) {
        size_t at = 0, n = 0, l = 0;
        if (!j->order || j->born != feed) continue;
        while (at < j->len && !((l = entry_len(j->zone + at, j->len - at, &n)) && n == name_len && memcmp(j->zone + at, name, n) == 0)) at += l;
        if (at == j->len) continue;
        if (j->reading) plan_again(j);
        else memset(j->zone + at + n, 0, CTL_HASH_LEN);
    }
    for (batch_t *b = r->batch; b < r->batch + REPL_BATCHES; b++) {
        if (!(b->feeds >> i & 1) || !bsearch(&h, b->hash, b->nhash, sizeof(h), hash_cmp) || !zones_have(b->zones, b->zones_len, name, name_len)) continue;
        b->feeds &= (uint16_t)~(1u << i);
        if (!b->feeds) batch_drop(r, b);
    }
}

/* The list is whole: it takes the place of the one before.  A feed that has the same number, name and definition goes on.  Of every other one nothing is left when the first peer of the new
 * list is served: a new definition can have fewer zones, and other ones */
static void feeds_take(ctrl_repl_t *r, unsigned n) {
    if (n != r->npend) return broken(r, "a list of feeds that is not whole");
    for (unsigned i = 0; i < CTL_KCR_FEEDS && !r->over; i++) {
        ctrl_feed_t *const f = &r->feed[i];
        ctl_kcr_t k = { .name = "" };
        if (i < n) (void)ctl_kcr_next(r->pend[i], CTL_KCR_MAX, CTL_KCR_BACKEND, false, &k);      /* (it was right when it came, and says its own length) */
        if (f->used && (strcmp(f->name, k.name) != 0 || f->def != k.def)) feed_end(r, i);
        if (i < n && ((!f->used && !feed_start(f, k.name, k.def, &r->tables)) || !feed_peers(f, &k))) broken(r, "no memory");
        free(r->pend[i]);
        r->pend[i] = NULL;
    }
    r->nfeeds = r->over ? 0 : n;
    r->npend = 0;
    r->list++;
}

static void feed_frame(ctrl_repl_t *r, const ctl_kcr_t *f, const uint8_t *p, size_t len) {
    if (f->feed != r->npend) return broken(r, "the feeds are out of order");
    if (!(r->pend[r->npend] = malloc(len))) return broken(r, "no memory");
    memcpy(r->pend[r->npend++], p, len);
}

/* === a batch is made (13.5) =================================================================================================================================== */

static void build_fail(ctrl_repl_t *r, uint16_t status) { if (!r->b.fail) r->b.fail = status; }

/* octets of the object */
static void build_write(ctrl_repl_t *r, const uint8_t *p, size_t n) {
    if (r->b.fail || n == 0) return;
    if (!spool_room(r, n)) return build_fail(r, CTL_ST_BUSY);
    if (ctl_bulk_sum_add(&r->b.sum, p, n) != CTL_OK) return build_fail(r, CTL_ST_FAILED);
    r->b.written += n;
    while (n) {
        const ssize_t k = write(r->b.fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) {
            r->b.full = true;                    /* (the disk) */
            return build_fail(r, CTL_ST_BUSY);
        }
        p += k;
        n -= (size_t)k;
    }
}

/* octets of its content */
static void build_pack(ctrl_repl_t *r, const uint8_t *p, size_t n, bool last) {
    int z;
    if (r->b.fail) return;
    if (n && ctl_hasher_add(r->b.id, p, n) != CTL_OK) return build_fail(r, CTL_ST_FAILED);
    r->b.z.next_in = (Bytef *)(uintptr_t)p;
    r->b.z.avail_in = (uInt)n;
    do {
        r->b.z.next_out = r->zbuf;
        r->b.z.avail_out = sizeof(r->zbuf);
        z = deflate(&r->b.z, last ? Z_FINISH : Z_NO_FLUSH);
        if (z == Z_STREAM_ERROR) return build_fail(r, CTL_ST_FAILED);
        build_write(r, r->zbuf, sizeof(r->zbuf) - r->b.z.avail_out);
    } while (!r->b.fail && (last ? z != Z_STREAM_END : r->b.z.avail_out == 0));
}

static void build_clear(ctrl_repl_t *r) {
    if (r->b.packing) deflateEnd(&r->b.z);
    if (r->b.fd >= 0) close(r->b.fd);
    (void)ctl_bulk_sum_end(&r->b.sum, NULL);
    ctl_hasher_final(r->b.id, NULL);
    free(r->b.zones);
    if (r->b.j) {
        free(r->b.j->zone);
        memset(r->b.j, 0, sizeof(*r->b.j));
    }
    memset(&r->b, 0, sizeof(r->b));
    r->b.fd = -1;
}

static void build_start(ctrl_repl_t *r, job_t *j) {
    static const uint8_t h[OBJ_HDR] = { 'K', 'R', 'O', '1', REPL_OBJ_BATCH >> 8, REPL_OBJ_BATCH, 1, 0 };
    char n[16];
    r->b.j = j;
    r->b.exact = true;
    r->b.zones = malloc(j->len);                 /* (an entry of the answer is shorter than one of the plan) */
    r->b.id = ctl_hasher_new(r->c);
    const bool sum = ctl_bulk_sum_start(&r->b.sum, r->c, CHUNK) == CTL_OK;
    r->b.packing = deflateInit(&r->b.z, 1) == Z_OK;
    if (++r->files == 0) r->files = 1;
    r->b.number = r->files;
    file_name(r->b.number, n);
    r->b.fd = openat(r->spool, n, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (r->b.fd < 0 || !r->b.zones || !r->b.id || !sum || !r->b.packing) return build_fail(r, CTL_ST_BUSY);
    build_write(r, h, sizeof(h));
}

/* Those that have left the feed are not asked for */
static void build_skip(ctrl_repl_t *r) {
    const job_t *const j = r->b.j;
    size_t n, l;
    while (r->b.at < j->len && (l = entry_len(j->zone + r->b.at, j->len - r->b.at, &n)) && ctl_is_zero(j->zone + r->b.at + n, CTL_HASH_LEN)) {
        r->b.at += l;
        r->b.exact = false;
    }
}

static void build_want(ctrl_repl_t *r) {
    uint8_t b[CTL_KCR_WANT_MAX];
    r->b.name = r->b.j->zone + r->b.at;
    r->b.at += entry_len(r->b.name, r->b.j->len - r->b.at, &r->b.name_len);
    const uint8_t *const want = r->b.name + r->b.name_len;
    r->b.asked = true;
    r->b.begun = false;
    put(r, b, ctl_kcr_put_want(b, ++r->token, (uint16_t)r->b.j->feed, r->b.name, r->b.name_len, want, want + CTL_HASH_LEN));
}

/* BEGIN, DATA, END: of the zone that was asked for, in this order.  A zone that is not there has only an END */
static void build_frame(ctrl_repl_t *r, const ctl_kcr_t *f, uint64_t mono) {
    uint8_t t[16 + CTL_HASH_LEN] = { 0 };
    const bool ok = f->type == CTL_KCR_END && f->state == CTL_KCR_OK;
    if (!r->b.asked || f->token != r->token || (f->type == CTL_KCR_BEGIN && (r->b.begun || (f->kind != CTL_KCR_WHOLE && ctl_is_zero(r->b.name + r->b.name_len + CTL_HASH_LEN, CTL_HASH_LEN)))) || ((f->type == CTL_KCR_DATA || ok) && !r->b.begun)) return broken(r, "a zone that was not asked for");
    if (f->type == CTL_KCR_BEGIN) {              /* name, kind (1) 0 KRS1, 1 KRD1, reserved (3) */
        r->b.begun = true;
        r->b.begin = ctl_when(ages_ms(mono), f->age);
        t[0] = f->kind;
        build_pack(r, r->b.name, r->b.name_len, false);
        build_pack(r, t, 4, false);
        return;
    }
    if (f->type == CTL_KCR_DATA) {               /* pieces: length (4), octets */
        ctl_put32(t, (uint32_t)f->len);
        build_pack(r, t, 4, false);
        build_pack(r, f->data, f->len, false);
        return;
    }
    r->b.asked = false;
    if (!ok || memcmp(f->id, r->b.name + r->b.name_len, CTL_HASH_LEN) != 0) r->b.exact = false;
    if (!r->b.begun) return;
    if (ctl_is_zero(r->b.name + r->b.name_len, CTL_HASH_LEN)) r->b.left = true;      /* (it has left the feed since it was asked for) */
    t[4] = !ok;                                  /* 0 (4), state (1), reserved (3), size (8), content id (48) */
    if (ok && r->b.zones) {
        ctl_put64(t + 8, f->size);
        memcpy(t + 16, f->id, CTL_HASH_LEN);
        memcpy(r->b.zones + r->b.zones_len, r->b.name, r->b.name_len);
        memcpy(r->b.zones + r->b.zones_len + r->b.name_len, f->id, CTL_HASH_LEN);
        ctl_put32(r->b.zones + r->b.zones_len + r->b.name_len + CTL_HASH_LEN, 0);
        r->b.zones_len += r->b.name_len + ANSWER_FIX;
        r->b.when[r->b.nzones++] = r->b.begin;
    }
    build_pack(r, t, sizeof(t), false);
}

/* b NULL: nothing of the plan is there any more; that is an answer too */
static void plan_answer(ctrl_repl_t *r, unsigned i, uint64_t mono, uint16_t status, const batch_t *b) {
    ctl_call_t *const k = &r->resp->rpc.call[i];
    static uint8_t t[CTL_RPC_REQ_MAX];
    size_t n = 0;
    r->wait[i].kind = W_NONE;
    const char *const peer = r->resp->peer[k->peer].name;
    const ctrl_feed_t *const f = feed_for(r, r->wait[i].feed, peer);
    if (!f) status = CTL_ST_NOT_FOUND;
    if (status == CTL_ST_OK && b && feed_serves(f, peer)) {
        (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_BATCH, b->d.object_id, CTL_HASH_LEN);
        (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_ZONES, b->zones, b->zones_len);
        uint8_t *const z = t + n - b->zones_len;
        for (size_t at = 0, i = 0; at < b->zones_len; at += ANSWER_FIX) {
            at += name_end(z + at);
            ctl_put32(z + at + CTL_HASH_LEN, f->number == b->of ? ctl_age(ages_ms(mono), b->when[i]) : CTL_AGE_NONE);
            i++;
        }
    }
    finish(r, k, mono, status, t, n);
}

/* What was made becomes a batch.  NULL: it is none */
static batch_t *build_keep(ctrl_repl_t *r, uint64_t mono) {
    batch_t *b = NULL;
    if (r->b.left) build_fail(r, CTL_ST_BUSY);   /* (it is asked for again, without that zone) */
    if (r->b.fail || r->b.zones_len == 0) return NULL;
    build_pack(r, NULL, 0, true);
    for (int i = 0; i < REPL_BATCHES && !b; i++) if (!r->batch[i].number && !r->batch[i].refs) b = &r->batch[i];
    if (!b && (b = batch_oldest(r, ANY_PEER))) batch_drop(r, b);
    const unsigned n = r->b.nzones;
    uint32_t *const hash = malloc(n * sizeof(*hash));
    ctl_when_t *const when = malloc(n * sizeof(*when));
    if (!b || !hash || !when) build_fail(r, CTL_ST_BUSY);
    if (r->b.fail) {
        free(hash);
        free(when);
        return NULL;
    }
    *b = (batch_t){ .feeds = (uint16_t)(1u << r->b.j->feed), .exact = r->b.exact, .peer = r->b.j->peer, .of = r->b.j->born, .used = mono, .fd = -1, .d = { .object_type = REPL_OBJ_BATCH } };
    const int h = ctl_hasher_final(r->b.id, b->d.object_id), s = ctl_bulk_sum_end(&r->b.sum, &b->d);
    r->b.id = NULL;
    if (h != CTL_OK || s != CTL_OK) {
        free(hash);
        free(when);
        b->feeds = 0;
        build_fail(r, CTL_ST_FAILED);
        return NULL;
    }
    b->at[r->b.j->feed] = ++r->tables.clock;
    memcpy(when, r->b.when, n * sizeof(*when));
    b->when = when;
    b->hash = hash;
    for (size_t at = 0; at < r->b.zones_len; at += name_end(r->b.zones + at) + ANSWER_FIX) hash[b->nhash++] = name_hash(r->b.zones + at, name_end(r->b.zones + at));
    qsort(hash, n, sizeof(*hash), hash_cmp);
    b->number = r->b.number;
    b->zones = r->b.zones;
    b->zones_len = r->b.zones_len;
    r->b.zones = NULL;
    memcpy(b->key, r->b.j->key, sizeof(b->key));
    r->spooled += b->d.total_len;
    return b;
}

/* is the feed of the job still there? */
static bool job_feed(const ctrl_repl_t *r, const job_t *j) { return j->feed < r->nfeeds && r->feed[j->feed].number == j->born; }

/* What the administrator may have to hear of it.  The feed is still that of the job */
static void build_trouble(ctrl_repl_t *r, uint64_t mono, bool made) {
    const job_t *const j = r->b.j;
    trouble_t *const t = &r->trouble[j->feed];
    size_t name_len;
    if (made) {
        t->full = false;
        t->full_since = 0;
    } else if (r->b.full) {
        if (!t->full) t->full_since = mono;
        t->full = true;
        t->full_last = mono;
        (void)space_left(r, &t->left);
        t->used = (unsigned)((r->spooled + r->tables.octets) >> 20);
    } else if (r->b.large && entry_len(j->zone, j->len, &name_len) == j->len && !feed_large(&r->feed[j->feed], j->zone, name_len, j->zone + name_len)) {
        broken(r, "no memory");
    }
}

/* None of the zones that were put into the batch can be read now, and there are others in the plan, which had no room beside them: the plan is read again without the first ones */
static void plan_rest(job_t *j) {
    size_t to = 0, tried = 0, name_len = 0, l;
    for (size_t at = 0; at < j->plan; at += l) {
        uint8_t *const p = j->all + at;
        l = entry_len(p, j->plan - at, &name_len);
        if (tried < j->len && memcmp(j->zone + tried, p, name_len) == 0) {      /* (both are in the same order, and no name begins with another whole one) */
            tried += l;
            continue;
        }
        memmove(j->all + to, p, l);
        to += l;
    }
    j->plan = to;
    plan_again(j);
}

/* Everybody who waits for the batch hears what has become of it.  An answer without a batch says that nothing of the plan is there: so not before every zone of it was asked for */
static void build_end(ctrl_repl_t *r, uint64_t mono) {
    r->again = true;
    const batch_t *const b = build_keep(r, mono);
    job_t *const j = r->b.j;
    const bool rest = !b && !r->b.fail && j->more;
    if (!b) file_remove(r, r->b.number);
    if (job_feed(r, j)) build_trouble(r, mono, b != NULL);
    for (unsigned i = 0; i < CTL_CALLS; i++) {
        if (r->wait[i].kind != W_PLAN || r->wait[i].order != j->order) continue;
        if (!rest) plan_answer(r, i, mono, r->b.fail ? r->b.fail : CTL_ST_OK, b);
        else if (r->resp->rpc.call[i].peer != j->peer) plan_answer(r, i, mono, CTL_ST_BUSY, NULL);      /* (its plan can have other zones beside these: it asks again) */
    }
    if (rest) {
        plan_rest(j);
        r->b.j = NULL;                           /* (it goes on) */
    }
    build_clear(r);
}

static bool waited_for(const ctrl_repl_t *r, const job_t *j) {
    for (int i = 0; i < CTL_CALLS; i++) if (r->wait[i].kind == W_PLAN && r->wait[i].order == j->order) return true;
    return false;
}

static void build_go_on(ctrl_repl_t *r, uint64_t mono) {
    if (!r->b.j) {
        job_t *j = NULL;
        for (int i = 0; i < REPL_JOBS; i++) if (r->job[i].order && !r->job[i].reading && (!j || r->job[i].order < j->order)) j = &r->job[i];
        if (!j) return;
        build_start(r, j);
    }
    const job_t *const j = r->b.j;
    if (!r->b.asked) build_skip(r);
    if (!job_feed(r, j)) build_fail(r, CTL_ST_NOT_FOUND);                /* the feed is gone */
    if (!waited_for(r, j)) build_fail(r, CTL_ST_TIMEOUT);                /* nobody will hear of it */
    if (r->b.asked) {
        uint8_t b[CTL_KCR_HDR + 8];
        if (r->b.fail && !r->b.cancelled) put(r, b, ctl_kcr_put_cancel(b, r->token));
        r->b.cancelled = r->b.fail != 0;
    } else if (r->b.fail || r->b.at == j->len) {
        build_end(r, mono);
    } else {
        build_want(r);
    }
}

/* === the requests ================================================================================================================================================= */

/* How old the present manifest is, and with `list` the number of the list of those of its zones that are older: both hold for the manifest that is in force now, as f->id does */
#define NOW_ROOM (2 * CTL_TLV_HDR + 4 + 8)
/* 0 is said only by a server where the zones begin, and whoever hears it takes what this one has, always */
static uint32_t age_out(const feed_age_t *a, uint64_t mono, ctl_when_t when) {
    const uint32_t age = ctl_age(ages_ms(mono), when);
    return a->now.aged && !age ? 1 : age;
}
static void age_put(const ctrl_repl_t *r, const ctrl_feed_t *f, uint64_t mono, bool list, uint8_t *t, size_t cap, size_t *n) {
    const feed_age_t *const a = &r->age[f - r->feed];
    uint8_t no[8];
    if (a->now.aged) (void)ctl_tlv_put_u32(t, cap, n, CTL_T_AGE, age_out(a, mono, a->now.when));
    if (!list || !a->number) return;
    ctl_put64(no, a->number);
    (void)ctl_tlv_put(t, cap, n, CTL_T_TIMES, no, 8);
}

/* What has changed in the feed since this manifest, as many steps as an answer holds, at out.  false: this peer cannot go on by changes */
#define CHANGES_FRONT (CTL_TLV_HDR + KRM_ID_LEN + CTL_TLV_HDR)
#define CHANGES_ROOM (CTL_RPC_REQ_MAX - CTL_ENV_LEN - CHANGES_FRONT - NOW_ROOM)
static bool steps(const ctrl_feed_t *f, const char *peer, const uint8_t from[KRM_ID_LEN], uint8_t *out, size_t *len, uint8_t to[KRM_ID_LEN], uint32_t *left, ctl_when_t *until) {
    return feed_serves(f, peer) && feed_changes(f, peer, from, out, CHANGES_ROOM, len, to, left, until);
}

static void head_answer(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, ctrl_feed_t *f) {
    uint8_t t[2 * CTL_TLV_HDR + CTL_HASH_LEN + 4 + NOW_ROOM];
    size_t n = 0;
    const uint64_t waited = mono - r->wait[k - r->resp->rpc.call].since;
    if (f && feed_serves(f, r->resp->peer[k->peer].name)) {              /* (else it has no whole set yet, for this peer) */
        static uint8_t way[CHANGES_ROOM];
        const uint8_t *const has = r->wait[k - r->resp->rpc.call].id;
        uint8_t to[KRM_ID_LEN];
        size_t wn;
        uint32_t left;
        ctl_when_t until;
        feed_named(f, r->resp->peer[k->peer].name, memcmp(has, f->id, KRM_ID_LEN) != 0 && !steps(f, r->resp->peer[k->peer].name, has, way, &wn, to, &left, &until), mono);
        (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, f->id, KRM_ID_LEN);
        if (waited >= CTL_MSEC) (void)ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_WAIT, (uint32_t)(waited / CTL_MSEC));       /* (REPL_WAIT_MAX and a turn at most) */
        age_put(r, f, mono, true, t, sizeof(t), &n);
    }
    r->wait[k - r->resp->rpc.call].kind = W_NONE;
    finish(r, k, mono, f ? CTL_ST_OK : CTL_ST_NOT_FOUND, t, n);
}

static bool head_news(const ctrl_repl_t *r, const ctl_call_t *k, const waiting_t *w, const ctrl_feed_t *f) {
    return feed_serves(f, r->resp->peer[k->peer].name) && memcmp(w->id, f->id, KRM_ID_LEN) != 0;
}

static void head(ctrl_repl_t *r, ctl_call_t *k, ctl_now_t now, ctrl_feed_t *f, const uint8_t *body, size_t len) {
    waiting_t *const w = &r->wait[k - r->resp->rpc.call];
    ctl_tlv_t t;
    unsigned n = 0;
    uint32_t ms = ctl_tlv_find(body, len, CTL_T_WAIT, &t) ? ctl_get32(t.val) : 0;
    if (ms > REPL_WAIT_MAX) ms = REPL_WAIT_MAX;
    *w = (waiting_t){ .since = now.mono, .until = now.mono + ms * CTL_MSEC };
    memcpy(w->feed, f->name, sizeof(w->feed));
    if (ctl_tlv_find(body, len, CTL_T_MANIFEST, &t)) memcpy(w->id, t.val, KRM_ID_LEN);
    feed_heard(f, r->resp->peer[k->peer].name, w->id, now.mono);
    for (unsigned i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *const o = &r->resp->rpc.call[i];
        if (r->wait[i].kind != W_HEAD || o->peer != k->peer) continue;
        if (strcmp(r->wait[i].feed, f->name) == 0) head_answer(r, o, now.mono, f);      /* the same peer asks again, perhaps after a restart: the one before is not needed any more */
        else n++;
    }
    if (ms == 0 || head_news(r, k, w, f)) return head_answer(r, k, now.mono, f);
    if (n >= REPL_WAITS) return finish(r, k, now.mono, CTL_ST_BUSY, NULL, 0);
    w->kind = W_HEAD;
}

/* As many steps as fit.  An answer that ends at the present manifest says of it what REPL_HEAD does, and so confirms it; one that ends before says how much is left, and
 * when the manifest to which it leads was last the present one, or known to be: that is how new it is, and no word on the present one */
static void changes(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, ctrl_feed_t *f, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX];           /* (as resp_max of the operation) */
    const size_t front = CHANGES_FRONT;
    const char *const peer = r->resp->peer[k->peer].name;
    uint8_t to[KRM_ID_LEN];
    uint32_t left;
    ctl_when_t until;
    size_t n, o = 0;
    ctl_tlv_t from;
    if (!ctl_tlv_find(body, len, CTL_T_MANIFEST, &from)) return finish(r, k, mono, CTL_ST_BAD_REQUEST, NULL, 0);
    feed_heard(f, peer, from.val, mono);
    if (!steps(f, peer, from.val, t + front, &n, to, &left, &until)) return finish(r, k, mono, CTL_ST_PRECONDITION, NULL, 0);
    (void)ctl_tlv_put(t, sizeof(t), &o, CTL_T_MANIFEST, to, sizeof(to));
    ctl_put16(t + o, CTL_T_ZONES);
    ctl_put32(t + o + 2, (uint32_t)n);
    o = front + n;
    const bool end = memcmp(to, f->id, KRM_ID_LEN) == 0;
    if (end || until == CTL_WHEN_NEVER) age_put(r, f, mono, end, t, sizeof(t), &o);
    else (void)ctl_tlv_put_u32(t, sizeof(t), &o, CTL_T_AGE, age_out(&r->age[f - r->feed], mono, until));
    if (!end) (void)ctl_tlv_put_u32(t, sizeof(t), &o, CTL_T_LEFT, left ? left : 1);      /* (0 would say that this is the end) */
    finish(r, k, mono, CTL_ST_OK, t, o);
}

/* A page of a list: at most 64 KiB, and found by a search in halves, so it is answered at once */
static void expire(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, const ctrl_feed_t *f, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX];           /* (as resp_max of the operation) */
    feed_age_t *const a = &r->age[f - r->feed];
    const size_t front = CTL_TLV_HDR + 8 + CTL_TLV_HDR, cap = REPL_PAGE - front - CTL_TLV_HDR - AGES_NAME_MAX;
    ctl_tlv_t no, from;
    struct old_list *old = a->old;
    size_t o = 0, ln = 0;
    ages_at_t i = { 0, 0 };
    const bool more = ctl_tlv_find(body, len, CTL_T_CURSOR, &from);
    if (!ctl_tlv_find(body, len, CTL_T_TIMES, &no) || ctl_is_zero(no.val, 8) || (more && !ctl_zone_name_ok(from.val, from.len))) return finish(r, k, mono, CTL_ST_BAD_REQUEST, NULL, 0);
    const uint64_t number = ctl_get64(no.val);
    while (old && old->number != number) old = old->next;
    if ((!old && a->number != number) || !feed_serves(f, r->resp->peer[k->peer].name)) return finish(r, k, mono, CTL_ST_PRECONDITION, NULL, 0);
    if (old) old->used = mono, old->read = true;
    else a->read = true;
    const ages_t *const z = old ? &old->zones : &a->zones;
    const uint8_t *last;
    if (more) i = ages_behind(z, from.val, from.len);
    const size_t n = ages_write(z, &i, ages_ms(mono), t + front, cap, &last, &ln);
    (void)ctl_tlv_put(t, sizeof(t), &o, CTL_T_TIMES, no.val, 8);
    ctl_put16(t + o, CTL_T_ENTRIES);
    ctl_put32(t + o + 2, (uint32_t)n);
    o = front + n;
    if (!ages_end(z, i)) (void)ctl_tlv_put(t, sizeof(t), &o, CTL_T_CURSOR, last, ln);
    finish(r, k, mono, CTL_ST_OK, t, o);
}

/* a bucket of the feed cannot be read: CTL_ERR_BUSY is over soon, and with a damaged file nothing is right any more */
static uint16_t unread(ctrl_repl_t *r, int rc) {
    if (rc != CTL_ERR_BUSY) broken(r, "a file in the spool is damaged");
    return CTL_ST_BUSY;
}

/* Are these the entries of a plan: at least one, 500 at most, each name once and in the order of KRM1? */
static bool plan_ok(const uint8_t *p, size_t len) {
    const uint8_t *last = NULL;
    size_t last_len = 0, name_len = 0, n = 0;
    for (size_t at = 0, l; at < len; at += l) {
        l = entry_len(p + at, len - at, &name_len);
        if (l == 0 || ++n > REPL_ZONES) return false;
        const int c = last ? memcmp(last, p + at, last_len < name_len ? last_len : name_len) : -1;
        if (c > 0 || (c == 0 && last_len >= name_len)) return false;
        last = p + at;
        last_len = name_len;
    }
    return n > 0;
}

/* The next entries of a plan, about 64 KiB of buckets.  Those that go into the batch are copied to j->zone.  The others are left out: what is not in the manifest any more, and what has no room,
 * which is asked for again.  CTL_ST_OK: go on until none is left; else it is over, because only with CTL_ST_OK what is left out is known to be so.
 *
 * What the peer says that it wants decides nothing: a batch has the version that the server has when it is made.  What it has counts only when it is the version that the server has a difference
 * from.  So two plans with the same names, and the same ones of them as differences, are the same one, and nobody has a batch made again and again by saying something else there.
 *
 * Between two pieces another manifest can come into force.  That does no harm: every zone was looked up in a whole one, a batch says of each zone which version it has, and the peer takes no
 * deletion from a plan or a batch, only from a manifest.  When a zone that was found has left the feed with it, the plan begins again (zone_left()) */
static uint16_t plan_read(ctrl_repl_t *r, job_t *j) {
    ctrl_feed_t *const f = &r->feed[j->feed];
    size_t name_len, read = 0;
    for (size_t l; j->at < j->plan && read < CTL_KCR_DATA_MAX; j->at += l) {
        const uint8_t *const p = j->all + j->at;
        krm_entry_t e;
        l = entry_len(p, j->plan - j->at, &name_len);
        const unsigned was = f->cached;
        const int is = feed_find(f, p, name_len, &e);
        if (is < 0) return unread(r, is);
        read += f->cached != was ? f->bucket[f->cached - 1].len : 128;
        if (!is || e.state != KRM_PRESENT) continue;
        const diff_t *const d = r->diff[j->feed] ? *diff_at(r, j->feed, p, name_len) : NULL;
        const bool diff = d && memcmp(d->to, e.id, KRM_ID_LEN) == 0 && memcmp(d->from, p + name_len + CTL_HASH_LEN, CTL_HASH_LEN) == 0;
        const uint64_t size = diff ? d->size : e.size;
        const bool alone = size > REPL_ALONE;
        if (j->octets && (alone || j->octets + size > REPL_BATCH_MAX)) {
            j->more = true;
            continue;
        }
        memcpy(j->zone + j->len, p, name_len);
        memcpy(j->zone + j->len + name_len, e.id, KRM_ID_LEN);
        if (diff) memcpy(j->zone + j->len + name_len + KRM_ID_LEN, d->from, CTL_HASH_LEN);
        else memset(j->zone + j->len + name_len + KRM_ID_LEN, 0, CTL_HASH_LEN);
        j->len += l;
        j->octets = alone ? REPL_BATCH_MAX : j->octets + size;
    }
    return CTL_ST_OK;
}

/* one of a peer at a time, until its batch is there or was given up */
static bool plan_busy(const ctrl_repl_t *r, unsigned peer) {
    for (int i = 0; i < REPL_JOBS; i++) if (r->job[i].order && r->job[i].peer == peer) return true;
    for (int i = 0; i < CTL_CALLS; i++) if (r->wait[i].kind == W_PLAN && r->resp->rpc.call[i].peer == peer) return true;
    return false;
}

/* A batch that is there and has what the manifest of this feed has now.  One with something else in it only for whom it was made for, or came later into its feed than the peer */
static batch_t *batch_find(ctrl_repl_t *r, const uint8_t key[CTL_HASH_LEN], const ctrl_feed_t *f, const char *peer) {
    const unsigned feed = (unsigned)(f - r->feed);
    for (batch_t *b = r->batch; b < r->batch + REPL_BATCHES; b++)
        if (b->number && memcmp(b->key, key, CTL_HASH_LEN) == 0 && (b->exact || (b->feeds >> feed & 1 && feed_served(f, peer, b->at[feed])))) return b;
    return NULL;
}

static void job_end(job_t *j) {
    free(j->zone);
    memset(j, 0, sizeof(*j));
}

/* The zones of a plan are known: there is a batch with them, or somebody waits for it already, or it is made */
static void plan_known(ctrl_repl_t *r, job_t *j, unsigned i, uint64_t mono) {
    ctrl_feed_t *const f = &r->feed[j->feed];
    const char *const peer = r->resp->peer[r->resp->rpc.call[i].peer].name;
    const ctl_iov_t v[] = { { "KDCTL-v1 plan", 13 }, { j->zone, j->len } };
    j->reading = false;
    if (j->len == 0 || ctl_hash(r->c, v, 2, j->key) != CTL_OK) {
        const uint16_t status = j->len ? CTL_ST_FAILED : CTL_ST_OK;
        job_end(j);
        return plan_answer(r, i, mono, status, NULL);
    }
    batch_t *const b = batch_find(r, j->key, f, peer);
    if (b) {
        if (b->exact) b->at[j->feed] = ++r->tables.clock;
        b->feeds |= (uint16_t)(1u << j->feed);
        b->used = mono;
        job_end(j);
        return plan_answer(r, i, mono, CTL_ST_OK, b);
    }
    for (job_t *o = r->job; o < r->job + REPL_JOBS; o++) {
        if (o == j || !o->order || o->reading || o->feed != j->feed || o->born != j->born || memcmp(o->key, j->key, sizeof(j->key)) != 0) continue;
        r->wait[i].order = o->order;
        return job_end(j);
    }
}

/* A piece of a plan that is read; nothing while another manifest of its feed is made */
static void plan_go_on(ctrl_repl_t *r, job_t *j, uint64_t mono) {
    unsigned i = 0;
    while (i < CTL_CALLS && !(r->wait[i].kind == W_PLAN && r->wait[i].order == j->order)) i++;
    if (job_feed(r, j) && r->feed[j->feed].making && i < CTL_CALLS) return;
    const uint16_t status = i == CTL_CALLS || !job_feed(r, j) ? CTL_ST_NOT_FOUND : plan_read(r, j);
    if (status != CTL_ST_OK) {
        job_end(j);
        if (i < CTL_CALLS) plan_answer(r, i, mono, status, NULL);
    } else if (j->at == j->plan) {
        plan_known(r, j, i, mono);
    }
}

/* ... of the one that has not had its turn for the longest time.  true: there can be more */
static bool plans_go_on(ctrl_repl_t *r, uint64_t mono) {
    bool more = false;
    for (int k = 0; k < REPL_JOBS && !more; k++) {
        r->turn = (r->turn + 1) % REPL_JOBS;
        job_t *const j = &r->job[r->turn];
        if (!j->order || !j->reading) continue;
        const size_t at = j->at;
        plan_go_on(r, j, mono);
        more = !j->reading || j->at != at;       /* (else it waits for its manifest) */
    }
    return more;
}

static void plan(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, const ctrl_feed_t *f, const uint8_t *body, size_t len) {
    const unsigned i = (unsigned)(k - r->resp->rpc.call);
    uint8_t *zone = NULL;
    ctl_tlv_t t;
    job_t *j = NULL;
    uint16_t no = CTL_ST_OK;
    for (int x = 0; x < REPL_JOBS && !j; x++) if (!r->job[x].order) j = &r->job[x];
    if (!ctl_tlv_find(body, len, CTL_T_ZONES, &t) || !plan_ok(t.val, t.len)) no = CTL_ST_BAD_REQUEST;
    else if (plan_busy(r, k->peer)) no = CTL_ST_BUSY;
    r->wait[i] = (waiting_t){ .kind = W_NONE };
    memcpy(r->wait[i].feed, f->name, sizeof(r->wait[i].feed));
    if (no != CTL_ST_OK || !feed_serves(f, r->resp->peer[k->peer].name)) return plan_answer(r, i, mono, no, NULL);      /* (no zone of the plan is there for this peer) */
    if (!j || !(zone = malloc(2 * t.len))) return plan_answer(r, i, mono, CTL_ST_BUSY, NULL);
    memcpy(zone + t.len, t.val, t.len);
    *j = (job_t){ .order = ++r->orders, .feed = (unsigned)(f - r->feed), .born = f->number, .zone = zone, .all = zone + t.len, .reading = true, .plan = t.len, .peer = k->peer };
    r->wait[i].kind = W_PLAN;
    r->wait[i].order = j->order;
    r->again = true;
    plan_go_on(r, j, mono);
}

/* === buckets, many in one answer ================================================================================================================================== */

static void buckets_answer(ctrl_repl_t *r, unsigned i, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    waiting_t *const w = &r->wait[i];
    free(w->ids);
    w->ids = NULL;
    w->kind = W_NONE;
    finish(r, &r->resp->rpc.call[i], mono, status, tlv, len);
}

/* Each once: else one small bucket after the other could be read from the disk again and again for one answer */
static bool buckets_ok(const uint8_t *p, size_t len) {
    if (len == 0 || len % KRM_ID_LEN || len / KRM_ID_LEN > REPL_BUCKETS) return false;
    for (size_t a = KRM_ID_LEN; a < len; a += KRM_ID_LEN) for (size_t b = 0; b < a; b += KRM_ID_LEN) if (memcmp(p + a, p + b, KRM_ID_LEN) == 0) return false;
    return true;
}

/* A peer has two of them at a time, and one is answered in a turn, so that the work of a turn is that for one answer, as with a plan: 64 KiB of buckets, each read once */
static void buckets(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, const ctrl_feed_t *f, const uint8_t *body, size_t len) {
    const unsigned i = (unsigned)(k - r->resp->rpc.call);
    unsigned n = 0;
    ctl_tlv_t t;
    for (unsigned o = 0; o < CTL_CALLS; o++) n += r->wait[o].kind == W_BUCKETS && r->resp->rpc.call[o].peer == k->peer;
    r->wait[i] = (waiting_t){ .kind = W_NONE };
    if (!ctl_tlv_find(body, len, CTL_T_BUCKETS, &t) || !buckets_ok(t.val, t.len)) return finish(r, k, mono, CTL_ST_BAD_REQUEST, NULL, 0);
    uint8_t *const ids = n < REPL_FETCHES ? malloc(t.len) : NULL;
    if (!ids) return finish(r, k, mono, CTL_ST_BUSY, NULL, 0);
    memcpy(ids, t.val, t.len);
    r->wait[i] = (waiting_t){ .kind = W_BUCKETS, .order = ++r->orders, .ids = ids, .nids = t.len / KRM_ID_LEN };
    memcpy(r->wait[i].feed, f->name, sizeof(r->wait[i].feed));
    r->again = true;
}

/* The one that came first gets its answer: the buckets in the order in which they were asked for, each with its length in front, as many as there is room for.  The length 0: it is not in the
 * manifest, or has no room in an answer at all, and BULK_GET says which.  true: there are others */
static bool buckets_go_on(ctrl_repl_t *r, uint64_t mono) {
    static uint8_t t[CTL_RPC_REQ_MAX];           /* (as resp_max of the operation) */
    const size_t cap = sizeof(t) - CTL_ENV_LEN;
    unsigned i = CTL_CALLS, more = 0;
    for (unsigned o = 0; o < CTL_CALLS; o++) {
        if (r->wait[o].kind != W_BUCKETS) continue;
        more++;
        if (i == CTL_CALLS || r->wait[o].order < r->wait[i].order) i = o;
    }
    if (i == CTL_CALLS) return false;
    const waiting_t *const w = &r->wait[i];
    const char *const peer = r->resp->peer[r->resp->rpc.call[i].peer].name;
    ctrl_feed_t *const f = feed_for(r, w->feed, peer);
    size_t n = CTL_TLV_HDR;
    if (!f || !feed_serves(f, peer)) {
        buckets_answer(r, i, mono, CTL_ST_NOT_FOUND, NULL, 0);
        return more > 1;
    }
    int rc = f->making ? CTL_ERR_BUSY : 0;
    feed_fetches(f, peer, false, mono);
    for (size_t k = 0; k < w->nids && rc == 0; k++) {
        uint32_t len = feed_bucket_len(f, peer, w->ids + k * KRM_ID_LEN);
        if (len > cap - CTL_TLV_HDR - 4) len = 0;
        if (cap - n < 4 + (size_t)len) break;
        const uint8_t *const p = len ? feed_bucket(f, peer, w->ids + k * KRM_ID_LEN, &len, &rc) : NULL;
        if (rc != 0) break;
        ctl_put32(t + n, len);
        if (p) memcpy(t + n + 4, p, len);
        n += 4 + (size_t)len;
    }
    if (rc != 0) {
        buckets_answer(r, i, mono, f->making ? CTL_ST_BUSY : unread(r, rc), NULL, 0);
        return more > 1;
    }
    ctl_put16(t, CTL_T_BUCKETS);
    ctl_put32(t + 2, (uint32_t)(n - CTL_TLV_HDR));
    buckets_answer(r, i, mono, CTL_ST_OK, t, n);
    return more > 1;
}

void ctrl_repl_exec(ctrl_repl_t *r, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len) {
    char name[CTL_NAME_LEN] = "";
    ctl_tlv_t t;
    if (!ctl_tlv_find(body, len, CTL_T_FEED, &t)) return finish(r, k, now.mono, CTL_ST_BAD_REQUEST, NULL, 0);
    memcpy(name, t.val, t.len);
    ctrl_feed_t *const f = feed_for(r, name, r->resp->peer[k->peer].name);
    if (!f) return finish(r, k, now.mono, CTL_ST_NOT_FOUND, NULL, 0);    /* one that is not there, and one that is not for this peer: the same answer */
    if (k->op->op == CTL_OP_REPL_HEAD) head(r, k, now, f, body, len);
    else if (k->op->op == CTL_OP_REPL_CHANGES) changes(r, k, now.mono, f, body, len);
    else if (k->op->op == CTL_OP_REPL_BUCKETS) buckets(r, k, now.mono, f, body, len);
    else if (k->op->op == CTL_OP_REPL_EXPIRE) expire(r, k, now.mono, f, body, len);
    else plan(r, k, now.mono, f, body, len);
}

/* The calls that wait: some have their answer now, and some have nobody any more who would hear it */
static uint64_t waits_look(ctrl_repl_t *r, uint64_t mono) {
    uint64_t next = UINT64_MAX;
    for (unsigned i = 0; i < CTL_CALLS; i++) {
        waiting_t *const w = &r->wait[i];
        ctl_call_t *const k = &r->resp->rpc.call[i];
        if (w->kind == W_NONE) continue;
        if (!k->s || k->answered) {
            buckets_answer(r, i, mono, CTL_ST_TIMEOUT, NULL, 0);
            continue;
        }
        if (w->kind != W_HEAD) continue;
        ctrl_feed_t *const f = feed_for(r, w->feed, r->resp->peer[k->peer].name);
        if (!f || mono >= w->until || head_news(r, k, w, f)) head_answer(r, k, mono, f);
        else if (w->until < next) next = w->until;
    }
    return next;
}

/* === the objects ================================================================================================================================================== */

static bool may_fetch(const ctrl_repl_t *r, const fetch_t *x) {
    for (unsigned i = 0; i < r->nfeeds; i++) if (r->feed[i].number == x->born) return feed_serves(&r->feed[i], x->peer);
    return false;
}

/* A peer that has lost the feed gets nothing more, also not the rest of what it is fetching */
static int obj_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    fetch_t *const x = arg;
    if (x->list != x->r->list && !may_fetch(x->r, x)) return CTL_ERR;
    x->list = x->r->list;
    if (!x->batch) {
        memcpy(p, x->mem + off, n);
        return CTL_OK;
    }
    return pread(x->batch->fd, p, n, (off_t)off) == (ssize_t)n ? CTL_OK : CTL_ERR_IO;
}

static uint64_t mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * CTL_SEC + (uint64_t)ts.tv_nsec / 1000;
}

static void fetch_free(fetch_t *x) {
    fetch_t **p = &x->r->fetches;
    while (*p != x) p = &(*p)->next;
    *p = x->next;
    free(x->mem);
    free(x);
}

/* A peer has two places, and what it fetches keeps no more than half of the spool from others, as what it has ordered.  batch: NULL for a root or a bucket */
static fetch_t *fetch_new(ctrl_repl_t *r, const char *peer, uint32_t born, batch_t *batch) {
    const uint64_t mono = mono_now();
    uint64_t octets = batch ? batch->d.total_len : 0;
    unsigned n = 0;
    for (fetch_t *x = r->fetches, *next; x; x = next) {
        next = x->next;
        if (x->until && x->until <= mono) {
            fetch_free(x);
        } else if (strcmp(x->peer, peer) == 0) {
            n++;
            if (x->batch && x->batch != batch) octets += x->batch->d.total_len;
        }
    }
    fetch_t *const x = n < REPL_FETCHES && octets <= REPL_SPOOL_MAX / 2 ? calloc(1, sizeof(*x)) : NULL;
    if (!x) return NULL;
    x->r = r;
    x->list = r->list;
    x->born = born;
    x->batch = batch;
    snprintf(x->peer, sizeof(x->peer), "%s", peer);
    x->next = r->fetches;
    r->fetches = x;
    return x;
}

/* A root or a bucket is packed and hashed before its first octet leaves.  Whoever does not take it holds the place for a second more, so that nobody has that done all the time */
static void obj_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    fetch_t *const x = obj;
    batch_t *const b = x->batch;
    (void)arg;
    (void)resume;
    if (b && --b->refs == 0) {
        close(b->fd);
        b->fd = -1;
    }
    if (b || result == CTL_BULK_COMPLETE) return fetch_free(x);
    free(x->mem);
    x->mem = NULL;
    x->until = mono_now() + REPL_UNREAD;
}

/* n octets at p, packed at out, which has room for len of them; 0: that does not make them smaller.  Most buckets are small, and a window of 32 KiB costs more than all the rest */
static size_t pack(uint8_t *out, const uint8_t *p, size_t len) {
    z_stream z = { .next_in = (Bytef *)(uintptr_t)p, .avail_in = (uInt)len, .next_out = out, .avail_out = (uInt)len };
    int bits = 9;
    while (bits < 15 && (size_t)1 << bits < len) bits++;
    if (deflateInit2(&z, 1, Z_DEFLATED, bits, bits > 10 ? bits - 7 : 3, Z_DEFAULT_STRATEGY) != Z_OK) return 0;
    const bool whole = deflate(&z, Z_FINISH) == Z_STREAM_END;
    const size_t n = z.total_out;
    deflateEnd(&z);
    return whole && n < len ? n : 0;
}

/* A root or a bucket: packed when that makes it smaller */
static bool obj_make(fetch_t *x, uint16_t type, const uint8_t *p, size_t len) {
    if (!(x->mem = malloc(OBJ_HDR + len))) return false;
    size_t n = pack(x->mem + OBJ_HDR, p, len);
    const bool packed = n != 0;
    if (!packed) {
        memcpy(x->mem + OBJ_HDR, p, len);
        n = len;
    }
    memcpy(x->mem, "KRO1", 4);
    ctl_put16(x->mem + 4, type);
    x->mem[6] = packed;
    x->mem[7] = 0;
    x->len = OBJ_HDR + n;
    return true;
}

static int table_open(ctrl_repl_t *r, uint16_t type, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    const uint8_t *p = NULL;
    uint32_t len = 0, born = 0;
    int rc = 0, bad = 0;
    for (unsigned i = 0; i < r->nfeeds && !p; i++) {
        ctrl_feed_t *const f = &r->feed[i];
        if (!feed_serves(f, peer)) continue;
        born = f->number;
        p = type == REPL_OBJ_BUCKET ? feed_bucket(f, peer, id, &len, &rc) : feed_root(f, peer, id, &len);
        if (p) feed_fetches(f, peer, type == REPL_OBJ_ROOT, mono_now());
        if (rc < 0) bad = rc;
    }
    if (!p && bad) {
        (void)unread(r, bad);
        return CTL_ERR_BUSY;
    }
    if (!p) return CTL_ERR_NOT_FOUND;
    fetch_t *const x = fetch_new(r, peer, born, NULL);
    if (!x) return CTL_ERR_BUSY;
    *io = (ctl_bulk_io_t){ obj_read, NULL, x };
    if (d->chunk_size > CHUNK) d->chunk_size = CHUNK;
    const bool made = obj_make(x, type, p, len);
    d->total_len = x->len;
    if (!made || ctl_bulk_describe(r->c, io, d) != CTL_OK) {
        fetch_free(x);
        return CTL_ERR_BUSY;
    }
    *obj = x;
    return CTL_OK;
}

static int root_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) { return table_open(arg, REPL_OBJ_ROOT, peer, id, d, io, obj); }
static int bucket_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) { return table_open(arg, REPL_OBJ_BUCKET, peer, id, d, io, obj); }

/* The hashes of a batch are those of chunks of 64 KiB: a peer that takes only smaller ones is told so (ctrl_bulk_reg.c) */
static int batch_open(void *arg, const char *peer, const uint8_t id[CTL_HASH_LEN], ctl_bulk_desc_t *d, ctl_bulk_io_t *io, void **obj) {
    ctrl_repl_t *const r = arg;
    batch_t *b = NULL;
    uint32_t born = 0;
    /* (two can have the same content and be there for other feeds; and one that is older than the time of the peer in its feed can have what this peer never could see, until its own plan finds it) */
    for (batch_t *o = r->batch; o < r->batch + REPL_BATCHES && !b; o++) {
        if (!o->number || memcmp(o->d.object_id, id, CTL_HASH_LEN) != 0) continue;
        for (unsigned i = 0; i < r->nfeeds && !b; i++) if (o->feeds >> i & 1 && feed_served(&r->feed[i], peer, o->at[i])) b = o, born = r->feed[i].number;
    }
    if (!b) return CTL_ERR_NOT_FOUND;
    fetch_t *const x = fetch_new(r, peer, born, b);
    if (!x) return CTL_ERR_BUSY;
    if (b->refs == 0) {
        char n[16];
        file_name(b->number, n);
        b->fd = openat(r->spool, n, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (b->fd >= r->fd_max) {                /* (the lowest free one is given out, so nearly all of them are taken) */
            close(b->fd);
            b->fd = -1;
        }
        if (b->fd < 0) {
            fetch_free(x);
            return CTL_ERR_BUSY;
        }
    }
    b->used = mono_now();
    b->refs++;
    const uint64_t start = d->start_chunk;
    *d = b->d;
    d->start_chunk = start;
    *io = (ctl_bulk_io_t){ obj_read, NULL, x };
    *obj = x;
    return CTL_OK;
}

/* === the pipe ======================================================================================================================================================= */

/* Something is said for the next manifest: until now the present one was that, or it was as long as this server knows */
static void feed_until(ctrl_repl_t *r, unsigned i, uint64_t mono) {
    ctrl_feed_t *const f = &r->feed[i];
    const age_t *const now = &r->age[i].now;
    if (f->until == CTL_WHEN_NEVER) f->until = now->aged ? ctl_when_most(now->when, ages_ms(mono)) : ages_ms(mono);
}

/* mono: it was said after this moment; read: it is read now */
static void frame(ctrl_repl_t *r, const ctl_kcr_t *f, const uint8_t *p, size_t len, uint64_t mono, uint64_t read) {
    feed_age_t *const a = f->feed < CTL_KCR_FEEDS ? &r->age[f->feed] : NULL;           /* (only for the types that have a feed) */
    switch (f->type) {
        case CTL_KCR_HELLO:
            if (f->version != CTL_KCR_VERSION) broken(r, "it speaks another version");
            r->greeted = true;
            break;
        case CTL_KCR_FEED: feed_frame(r, f, p, len); break;
        case CTL_KCR_FEEDS_ARE: feeds_take(r, f->feed); break;
        case CTL_KCR_ZONE:
        case CTL_KCR_GONE:
            if (f->feed < r->nfeeds) feed_until(r, f->feed, mono);
            if (f->feed >= r->nfeeds) broken(r, "a zone of a feed that is not there");
            else if (!feed_say(&r->feed[f->feed], f->zone, f->zone_len, f->type == CTL_KCR_GONE ? FEED_GONE : f->state, f->serial, f->size, f->id)) broken(r, "no memory");
            else diff_drop(r, f->feed, f->zone, f->zone_len);
            if (r->over) break;
            if ((f->type == CTL_KCR_GONE || f->state != KRM_PRESENT) && (a->number || a->working || ages_wait(&a->news)) && !ages_say(&a->news, f->zone, f->zone_len, CTL_WHEN_NEVER)) broken(r, "no memory");
            break;
        case CTL_KCR_COMPLETE:
            if (f->feed >= r->nfeeds) broken(r, "a feed that is not there");
            else feed_whole(&r->feed[f->feed]);
            break;
        case CTL_KCR_AGE:
            if (f->feed >= r->nfeeds) return broken(r, "the age of a feed that is not there");
            a->next = (age_t){ f->age != 0, ctl_when_marked(ages_ms(read), ages_ms(mono), f->age, f->mark, CTL_MARK32) };
            a->staged = true;
            if (r->feed[f->feed].open) break;    /* (it holds with the set that it belongs to) */
            if (f->age == CTL_AGE_NONE) {        /* nobody knows it any more: that has to wait for nothing */
                a->cut_age = a->next;
                age_is(r, f->feed, a->next);
            }
            age_hold(r, f->feed);
            break;
        case CTL_KCR_OLD:
            if (f->feed >= r->nfeeds) broken(r, "a zone of a feed that is not there");
            else if (!ages_say(&a->news, f->zone, f->zone_len, f->state ? ctl_when(ages_ms(mono), f->age) : CTL_WHEN_NEVER)) broken(r, "no memory");
            break;
        case CTL_KCR_DIFF:
            if (f->feed >= r->nfeeds) broken(r, "a zone of a feed that is not there");
            else if (!diff_take(r, f)) broken(r, "no memory");
            break;
        default: build_frame(r, f, mono); break;
    }
}

void ctrl_repl_read(ctrl_repl_t *r) {
    if (r->over || r->ilen == IN_SIZE) return;
    const ssize_t n = read(r->in, r->ib + r->ilen, IN_SIZE - r->ilen);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n <= 0) return broken(r, NULL);
    r->ilen += (size_t)n;
}

static ctrl_feed_t *making(ctrl_repl_t *r) {
    for (unsigned i = 0; i < r->nfeeds; i++) if (r->feed[i].making) return &r->feed[i];
    return NULL;
}

/* A piece of the work that has come over the pipe.  true: there can be more */
static bool work(ctrl_repl_t *r, uint64_t mono) {
    size_t used = 0;
    bool changed;
    const uint64_t said = r->empty ? r->empty : mono;
    int n = 1;
    ctrl_feed_t *const m = making(r);
    if (m) {                                     /* what is said meanwhile belongs to the next manifest, and waits */
        const unsigned i = (unsigned)(m - r->feed);
        if (mono < r->later) return false;
        if (!ages_make(r, i, true)) return true;
        if (r->over) return false;
        feed_until(r, i, mono);
        const int rc = feed_make(m, &changed);
        r->later = rc == CTL_ERR_BUSY ? mono + REPL_AGAIN : 0;
        if (rc != CTL_OK && rc != CTL_ERR_BUSY) broken(r, "no manifest can be made of its zones, a file in the spool is damaged, or there is no memory");
        if (!r->over && !m->making) {
            ages_ready(r, i, mono);
            age_hold(r, i);
        }
        return !r->over && !r->later;
    }
    for (unsigned i = 0; i < r->nfeeds; i++) feed_redo(&r->feed[i]);
    while (!r->over && used < CTL_KCR_DATA_MAX && !making(r)) {
        ctl_kcr_t f;
        n = ctl_kcr_next(r->ib + used, r->ilen - used, CTL_KCR_BACKEND, !r->greeted, &f);
        if (n == 0) break;
        if (n < 0) {
            broken(r, "what it sent of its zones is no frame");
            break;
        }
        frame(r, &f, r->ib + used, (size_t)n, said, mono);
        used += (size_t)n;
    }
    memmove(r->ib, r->ib + used, r->ilen - used);
    r->ilen -= used;
    return used > 0;
}

/* Once in each turn, and there is one every second at least (CHECK_US in ctrl_serve.c) */
static void pipe_look(ctrl_repl_t *r, uint64_t mono) {
    struct pollfd p = { .fd = r->in, .events = POLLIN };
    if (!r->over && !making(r) && r->ilen == 0 && poll(&p, 1, 0) == 0) r->empty = mono;
}

uint64_t ctrl_repl_turn(ctrl_repl_t *r, ctl_now_t now) {
    if (r->over) return UINT64_MAX;
    r->again = false;
    const bool more = work(r, now.mono) || (making(r) && !r->later);
    uint64_t next = waits_look(r, now.mono);
    const uint64_t old = ages_old(r, now.mono);
    if (old < next) next = old;
    for (unsigned i = 0; i < r->nfeeds; i++) {
        const uint64_t look = feed_look(&r->feed[i], now.mono);
        if (look < next) next = look;
    }
    if (r->later && r->later < next) next = r->later;
    if (!r->over && plans_go_on(r, now.mono)) r->again = true;
    if (!r->over && buckets_go_on(r, now.mono)) r->again = true;
    if (!r->over) build_go_on(r, now.mono);
    for (unsigned i = 0; i < r->nfeeds && !r->over; i++) {               /* single zones, without a new manifest */
        const feed_age_t *const a = &r->age[i];
        if (r->feed[i].making || (!a->working && r->feed[i].open)) continue;
        age_hold(r, i);                          /* (one that has come while the list was made) */
        if (!a->working && !ages_wait(&a->news)) continue;
        if (!a->working && a->made && now.mono < a->made + AGES_PAUSE) {
            if (a->made + AGES_PAUSE < next) next = a->made + AGES_PAUSE;
        } else if (ages_make(r, i, false)) {
            ages_ready(r, i, now.mono);
        } else {
            r->again = true;
        }
    }
    for (unsigned i = 0; i < r->nfeeds; i++) {
        trouble_t *const t = &r->trouble[i];
        const unsigned n = r->feed[i].nlarge;
        if (n > t->nlarge) t->large_since = now.mono;
        if (n == 0) t->large_since = 0;
        t->nlarge = n;
        if (t->large_since && t->large_since + REPL_LATE < next) next = t->large_since + REPL_LATE;
        if (r->feed[i].unfit && !t->unfit) t->unfit_since = now.mono;
        if (!r->feed[i].unfit) t->unfit_since = 0;
        t->unfit = r->feed[i].unfit;
        if (t->unfit_since && t->unfit_since + REPL_LATE < next) next = t->unfit_since + REPL_LATE;
    }
    pipe_look(r, now.mono);
    return more || r->again ? now.mono : next;
}

/* === for the administrator ============================================================================================================================================ */

static void name_text(const uint8_t *w, char out[1024]) {
    size_t n = 0;
    while (*w) {
        for (unsigned k = *w++; k > 0; k--, w++) {
            const bool plain = (*w >= 'a' && *w <= 'z') || (*w >= '0' && *w <= '9') || *w == '-' || *w == '_';
            n += (size_t)snprintf(out + n, 1024 - n, plain ? "%c" : "\\%03u", *w);
        }
        out[n++] = '.';
    }
    snprintf(out + n, 1024 - n, "%s", n ? "" : ".");
}

/* A spool that is full is known only when somebody asks for a batch, so it lasts from one refusal to another; a zone that is too large stays so by itself */
int ctrl_repl_says(ctrl_repl_t *r, ctl_now_t now, char *out, size_t cap) {
    for (unsigned i = 0; i < r->nfeeds; i++) {
        const ctrl_feed_t *const f = &r->feed[i];
        trouble_t *const t = &r->trouble[i];
        const bool full = t->full_since && t->full_last - t->full_since >= REPL_LATE, large = t->large_since && now.mono - t->large_since >= REPL_LATE;
        const bool unfit = t->unfit_since && now.mono - t->unfit_since >= REPL_LATE;
        if (full || large || unfit) {
            char what[1024 + 100], zone[1024], more[32] = "";
            if (unfit) {
                t->unfit_since = 0;
                snprintf(what, sizeof(what), "it has more zones than a manifest can hold (one of its %u buckets would have more than %u octets, which happens above about 10 million zones): divide them between feeds",
                         KRM_BUCKETS, KRM_BUCKET_MAX);
            } else if (full) {
                t->full_since = 0;
                snprintf(what, sizeof(what), "the spool is full (%u MiB of %u MiB, and its file system has %u MiB left): make room in the file system of the state directory", t->used,
                         (unsigned)(REPL_SPOOL_MAX >> 20), t->left);
            } else {
                t->large_since = 0;
                name_text(f->large[0].name, zone);
                if (f->nlarge > 1) snprintf(more, sizeof(more), " (and %u more)", f->nlarge - 1);
                snprintf(what, sizeof(what), "zone '%s' is larger than the limit of %u MiB, packed%s", zone, (unsigned)(REPL_SPOOL_MAX >> 21), more);
            }
            t->said = true;
            snprintf(out, cap, "feed '%s' cannot be given out completely for %u s: %s.  Peers keep what they have", f->name, (unsigned)(REPL_LATE / CTL_SEC), what);
            return REPL_LATE_LINE;
        }
        if (t->said && !t->full && !t->nlarge && !t->unfit) {
            t->said = false;
            snprintf(out, cap, "feed '%s' can be given out completely again", f->name);
            return REPL_WELL_LINE;
        }
    }
    return REPL_QUIET;
}

static uint64_t ago(uint64_t mono, uint64_t t) { return t ? (mono - t) / CTL_SEC : UINT64_MAX; }
bool ctrl_repl_row(const ctrl_repl_t *r, unsigned *i, ctl_now_t now, ctrl_repl_row_t *out) {
    unsigned k = (*i)++;
    for (unsigned n = 0; n < r->nfeeds; k -= r->feed[n++].npeers) {
        const ctrl_feed_t *const f = &r->feed[n];
        if (k >= f->npeers) continue;
        const feed_peer_t *const p = &f->peers[k];
        const bool right = p->asked && f->have && memcmp(p->has, f->id, KRM_ID_LEN) == 0;
        *out = (ctrl_repl_row_t){ .feed = f->name, .peer = p->name, .asked = ago(now.mono, p->asked), .right = right ? 0 : ago(now.mono, p->right) };
        for (const fetch_t *x = r->fetches; x; x = x->next) out->fetches += !x->until && x->born == f->number && strcmp(x->peer, p->name) == 0;
        out->state = !feed_serves(f, p->name) ? REPL_PEER_NO_LIST : !p->asked ? REPL_PEER_NEVER : now.mono - p->asked >= REPL_SILENT ? REPL_PEER_SILENT : right ? REPL_PEER_OK : REPL_PEER_BEHIND;
        return true;
    }
    return false;
}

/* === the start ========================================================================================================================================================= */

/* true: an empty directory `spool`, and r->spool */
static bool spool_open(ctrl_repl_t *r, int dir) {
    cap_rights_t c;
    if (mkdirat(dir, "spool", 0700) != 0 && errno != EEXIST) return false;
    r->spool = openat(dir, "spool", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    char *const names = r->spool < 0 ? NULL : st_list(r->spool);
    if (!names) return false;
    for (const char *n = names; *n; n += strlen(n) + 1) (void)unlinkat(r->spool, n, 0);
    free(names);
    cap_rights_init(&c, CAP_LOOKUP, CAP_CREATE, CAP_READ, CAP_WRITE, CAP_SEEK, CAP_UNLINKAT, CAP_FSTATFS);
    return cap_rights_limit(r->spool, &c) == 0 || errno == ENOSYS;
}

ctrl_repl_t *ctrl_repl_open(ctl_crypto_t *c, int dir, int in, int out, ctrl_bulk_reg_t *bulk) {
    static const struct { uint16_t type; int (*open)(void *, const char *, const uint8_t *, ctl_bulk_desc_t *, ctl_bulk_io_t *, void **); } T[REPL_TYPES] = {
        { REPL_OBJ_ROOT, root_open }, { REPL_OBJ_BUCKET, bucket_open }, { REPL_OBJ_BATCH, batch_open } };
    uint8_t b[CTL_KCR_HDR + 4];
    ctrl_repl_t *const r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    r->c = c;
    r->in = in;
    r->out = out;
    r->spool = r->b.fd = -1;
    struct rlimit fds;
    r->fd_max = getrlimit(RLIMIT_NOFILE, &fds) == 0 && fds.rlim_cur < INT_MAX ? (int)fds.rlim_cur - REPL_FDS : INT_MAX;
    r->tables = (feed_files_t){ .dir = -1, .room = table_room, .left = zone_left, .arg = r };
    for (int i = 0; i < REPL_BATCHES; i++) r->batch[i].fd = -1;
    bool ok = (r->ib = malloc(IN_SIZE)) != NULL && ctl_rand((uint8_t *)&r->age_number, sizeof(r->age_number)) == CTL_OK && spool_open(r, dir);
    r->age_number >>= 1;                         /* (never 0 again) */
    for (int i = 0; ok && i < REPL_TYPES; i++) {
        r->type[i] = (ctrl_bulk_type_t){ .type = T[i].type, .right_get = CTL_R_BULK_GET, .get_open = T[i].open, .end = obj_end, .arg = r };
        ok = ctrl_bulk_register(bulk, &r->type[i]);
    }
    if (!ok) {
        ctrl_repl_free(r);
        return NULL;
    }
    r->tables.dir = r->spool;
    put(r, b, ctl_kcr_put_hello(b));
    return r;
}

void ctrl_repl_attach(ctrl_repl_t *r, ctl_resp_t *resp) { r->resp = resp; }
void ctrl_repl_began(ctrl_repl_t *r, uint64_t mono) { r->empty = mono; }

/* After ctl_resp_free(), which ends the sessions and with them every transfer */
void ctrl_repl_free(ctrl_repl_t *r) {
    if (!r) return;
    build_clear(r);
    while (r->fetches) fetch_free(r->fetches);   /* (those that only hold their place) */
    for (int i = 0; i < REPL_BATCHES; i++) {
        free(r->batch[i].zones);
        free(r->batch[i].hash);
        free(r->batch[i].when);
    }
    for (int i = 0; i < REPL_JOBS; i++) free(r->job[i].zone);
    for (int i = 0; i < CTL_CALLS; i++) free(r->wait[i].ids);
    for (int i = 0; i < CTL_KCR_FEEDS; i++) {
        feed_free(&r->feed[i]);
        age_end(&r->age[i]);
        diffs_end(r, (unsigned)i);
        free(r->pend[i]);
    }
    if (r->spool >= 0) close(r->spool);
    free(r->ib);
    free(r);
}
