#ifndef CTRL_FEED_H
#define CTRL_FEED_H

/*
 * ctrl_feed.h - a feed as karidns-ctrl knows it: its peers, the manifest of its last whole set (KRM1, docs/krs1-spec.md 8), and what has changed from one manifest to the next.
 *
 * The caller says what the server says of the zones; that waits until the server says that the set is whole, and then a new manifest is made of it, a piece at a time.  Until that is
 * there the old one is in force: a set that is not whole is never seen from outside.
 *
 * A small feed is in memory.  Of a larger one the buckets, and what is said of their zones meanwhile, are in files of the spool, one of them open at a time (a manifest of 1,000,000 zones
 * has 92 MB).  When there is no room for a file it stays in memory: a full disk takes no zone out of a feed.
 *
 * A peer that cannot go on by changes fetches a manifest whole, and by the time it has the last bucket the feed can have had many others.  So what is replaced of that one is kept for it: until it
 * has not asked for anything for a while, or can go on by changes.  While all of them do that nothing is kept.
 */

#include "ctl_keys.h"
#include "ctl_kcr.h"
#include "../lib/dns_krm.h"

#define FEED_LOG 4096                            /* changes, and the manifests between them */
#define FEED_GONE 2                              /* the state of a change (docs/kdctl1-spec.md 13.5), beside those of KRM1 */
#define FEED_CHANGE_MAX KRM_ENTRY_MAX
#define FEED_MEM (256u << 10)                    /* octets of a feed that stay in memory */
#define FEED_PIECE 1024                          /* of a bucket, and with more than FEED_MEM of all: they go to its file */
#define FEED_KEEP (64u << 20)                    /* octets that are kept in memory for those who fetch, of all feeds */
#define FEED_BEGIN (10 * CTL_SEC)                /* a peer has heard of a manifest that it can only fetch whole: so long until it begins ... */
#define FEED_NEXT (60 * CTL_SEC)                 /* ... and so long from one question to the next */

/* the files of the feeds */
typedef struct {
    int dir;                                     /* -1: there are none */
    bool (*room)(void *arg, size_t n);           /* may n octets more be written? */
    void (*left)(void *arg, uint32_t feed, const uint8_t *name, size_t name_len);      /* the zone is in the next manifest of the feed with this number no more */
    void *arg;
    uint64_t clock;                              /* one more each time somebody writes down when something was: what came first */
    uint64_t octets;                             /* in the files of all feeds */
    uint32_t feeds;                              /* that there were: a part of the names of the files */
    size_t kept;                                 /* octets in memory for those who fetch */
} feed_files_t;

typedef struct {
    uint8_t *b, *news;                           /* KRB1 of the last manifest, NULL when it is in a file; what was said since then, as changes one after the other */
    uint32_t len, nlen, ncap;
    uint32_t nfile;                              /* so many octets of what was said are in a file, in front of news */
    bool again;                                  /* it is made again even when nothing was said */
    uint64_t born;                               /* the first manifest that has it (ctrl_feed_t.made) */
} feed_bucket_t;

/* a root or a bucket that is not in the present manifest any more */
typedef struct feed_kept {
    struct feed_kept *next;
    bool root;
    uint8_t id[KRM_ID_LEN];
    uint8_t *b;                                  /* NULL: it is in the file with this number */
    uint32_t len, file;
    uint64_t born, gone;                         /* the first manifest that had it, and the first one that had not */
} feed_kept_t;

/* a version of a zone that no batch can hold */
typedef struct {
    uint8_t id[KRM_ID_LEN], name[255];
    uint8_t name_len;
} feed_large_t;

typedef struct {
    uint8_t *e;                                  /* a change; or the id of the manifest that all those before it lead to */
    uint16_t len;
    bool mark;
    ctl_when_t until;                            /* mark: when the manifest before this one was last known to be the present one */
} feed_log_t;

/* fresh: it was not among the peers before.  The manifest that is in force then can have zones that have left the feed with the same reload, so this peer hears of none before the next whole
 * set */
typedef struct {
    char name[CTL_NAME_LEN];
    bool fresh;
    uint64_t since;                              /* feed_files_t.clock when it was fresh no more ... */
    uint64_t logged;                             /* ... and the place of the manifest of that time among all entries of the log */
    /* for the administrator: when it has asked REPL_HEAD the last time, 0: never; which manifest it had then; when it had the present one the last time, 0: never */
    uint64_t asked, right;
    uint8_t has[KRM_ID_LEN];
    uint64_t fills, until;                       /* the manifest that it fetches whole (ctrl_feed_t.made), 0: none; and until when that holds */
} feed_peer_t;

typedef struct {
    bool used;
    char name[CTL_NAME_LEN];
    uint64_t def;                                /* its definition: another one is another feed */
    feed_peer_t *peers;
    unsigned npeers;
    bool admit;                                  /* the manifest that is made is that of a whole set that was said after the last list of peers */
    bool have;                                   /* there is a manifest */
    bool unsaid;                                 /* nobody knows how old its zones are: nothing of it is given out */
    uint8_t id[KRM_ID_LEN];
    uint8_t *root;                               /* its octets */
    size_t root_len;
    bool making;                                 /* a new one is being made: feed_make() goes on, and nothing may be said meanwhile */
    bool open, redo;                             /* something was said since the last whole set; a bucket is to be made again */
    bool unfit;                                  /* the last whole set has more zones than a manifest can hold: there is none, until a set comes that fits */
    unsigned next;                               /* the bucket that comes next */
    krm_root_t *work;
    feed_bucket_t *bucket;                       /* KRM_BUCKETS */
    feed_files_t *files;
    uint32_t number;                             /* in the names of its files; no other feed has it, as long as karidns-ctrl lives */
    size_t held;                                 /* octets of the buckets, and of what was said, that are in memory */
    uint64_t made;                               /* how many manifests there were */
    ctl_when_t until;                            /* the caller says it before feed_make(), as soon as another one is to come: feed_log_t.until of that; CTL_WHEN_NEVER: not yet, and so after each one */
    feed_kept_t *kept;
    bool look;                                   /* somebody may need less of it than before */
    uint32_t kepts;                              /* how many there ever were: a part of the names of the files */
    uint8_t *cache;                              /* the bucket that was read last from a file ... */
    unsigned cached;                             /* ... this one, + 1; 0: none */
    feed_large_t *large;
    unsigned nlarge;
    feed_log_t *log;                             /* a ring of FEED_LOG */
    unsigned log_at, log_n;                      /* the next place, and how many are there */
    uint64_t logged;                             /* how many there ever were */
} ctrl_feed_t;

/* An empty feed without a manifest; files: for all feeds, and longer there than they.  false: no memory */
bool feed_start(ctrl_feed_t *f, const char *name, uint64_t def, feed_files_t *files);
void feed_free(ctrl_feed_t *f);
/* the peers of a FEED frame.  false: no memory */
bool feed_peers(ctrl_feed_t *f, const ctl_kcr_t *frame);
bool feed_has_peer(const ctrl_feed_t *f, const char *peer);
/* It has asked for news, and has this manifest (zero: none) */
void feed_heard(ctrl_feed_t *f, const char *peer, const uint8_t has[KRM_ID_LEN], uint64_t mono);
/* ... and there is a manifest that this peer may see.  Everything that a peer gets of the content of a feed has to ask this */
bool feed_serves(const ctrl_feed_t *f, const char *peer);
/* ... and this has been so since before `at` (feed_files_t.clock) */
bool feed_served(const ctrl_feed_t *f, const char *peer, uint64_t at);
/* What the server says of a zone (FEED_GONE: it has left the feed).  The name has been checked (ctl_kcr_next()).  false: no memory */
bool feed_say(ctrl_feed_t *f, const uint8_t *name, uint16_t name_len, uint8_t state, uint32_t serial, uint64_t size, const uint8_t *id);
/* The set is whole */
void feed_whole(ctrl_feed_t *f);
/* While f->making: some of the work, about 64 KiB of buckets.  CTL_OK (also when the set turns out to be f->unfit, and then f->have is false); CTL_ERR_BUSY: no file can be opened now, and
 * nothing is lost: the same call again, later; CTL_ERR: no memory, or a file that is damaged.  *changed: there is a manifest, and another one than before */
int feed_make(ctrl_feed_t *f, bool *changed);
/* No batch can hold the zone with this id: it is unavailable in the manifests from the next one on, until it has another id.  f->large has those for which that holds.  false: no memory */
bool feed_large(ctrl_feed_t *f, const uint8_t *name, size_t name_len, const uint8_t id[KRM_ID_LEN]);
/* A manifest that has to be made for that is begun, when nothing stands against it */
void feed_redo(ctrl_feed_t *f);
/* The zone in the manifest; e is good until the next call with this feed.  1: it is there; 0: it is not; CTL_ERR_BUSY: that cannot be read now (no memory, no descriptor; or f->making: some
 * buckets are those of the next manifest already); CTL_ERR: the file is damaged */
int feed_find(ctrl_feed_t *f, const uint8_t *name, size_t name_len, krm_entry_t *e);
/* The octets of the bucket with this id, as long: of the present manifest, or of the one that this peer fetches.  NULL: there is none (*rc: 0), or as with feed_find() */
const uint8_t *feed_bucket(ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN], uint32_t *len, int *rc);
/* ... and how long it is, without reading it; 0: there is none.  Not while f->making */
uint32_t feed_bucket_len(const ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN]);
/* the same of a root */
const uint8_t *feed_root(const ctrl_feed_t *f, const char *peer, const uint8_t id[KRM_ID_LEN], uint32_t *len);
/* This peer has heard of the present manifest.  whole: it cannot go on by changes; else what was kept for it goes */
void feed_named(ctrl_feed_t *f, const char *peer, bool whole, uint64_t mono);
/* It gets a root or a bucket.  With the present root it begins to fetch that manifest, also when there was a way by changes: its server can have refused them */
void feed_fetches(ctrl_feed_t *f, const char *peer, bool root, uint64_t mono);
/* What nobody needs any more goes.  When there is something to do again; UINT64_MAX: never */
uint64_t feed_look(ctrl_feed_t *f, uint64_t mono);
/* The changes from the manifest `from` to a later one, *to, as many as fit cap; *left: how many there are from that one to the present one.  false: they are not known any more, or `from` is older
 * than what this peer may see, or those to the next manifest alone do not fit.
 * *until: with *left, when *to was last known to be the present one; else CTL_WHEN_NEVER */
bool feed_changes(const ctrl_feed_t *f, const char *peer, const uint8_t from[KRM_ID_LEN], uint8_t *out, size_t cap, size_t *len, uint8_t to[KRM_ID_LEN], uint32_t *left, ctl_when_t *until);
/* A change, as KRM1 has an entry: name, state, and unless it is gone or unavailable serial (4), size (8), id (48).  Its octets; e->state can be FEED_GONE */
size_t feed_change_put(uint8_t out[FEED_CHANGE_MAX], const krm_entry_t *e);
/* 0: malformed, or longer than avail */
size_t feed_change_get(const uint8_t *p, size_t avail, krm_entry_t *e);

#endif
