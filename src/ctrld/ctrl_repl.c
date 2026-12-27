/*
 * ctrl_repl.c - the feeds of `karidns-ctrl serve`.  See ctrl_repl.h.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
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

#include "ctrl_repl.h"
#include "ctrl_state.h"

#define CHUNK CTL_CHUNK_DEFAULT
#define OBJ_HDR 8                                /* "KRO1", type (2), codec (1), reserved (1) */
#define IN_SIZE (2 * CTL_KCR_MAX)
#define ENTRY_FIX (2 * CTL_HASH_LEN)             /* of a plan, behind the name: the id that is wanted, and the one that the peer has */
#define ANY_PEER UINT32_MAX

/* a batch in the spool */
typedef struct {
    uint32_t number;                             /* its file; 0: free (but not while refs is not 0) */
    uint16_t feeds;                              /* those that it can be fetched for */
    bool exact;                                  /* every zone in it has the id that was wanted */
    uint8_t key[CTL_HASH_LEN];                   /* of the plan */
    ctl_bulk_desc_t d;
    uint8_t *zones;                              /* CTL_T_ZONES of the answer */
    size_t zones_len;
    unsigned peer;                               /* who has ordered it */
    uint64_t used;                               /* when it was made or fetched last */
    int fd;                                      /* -1: nobody fetches it */
    unsigned refs;
} batch_t;

/* a batch that is waited for */
typedef struct {
    uint64_t order;                              /* 0: free */
    unsigned feed;
    uint32_t born;                               /* ctrl_feed_t.number: the place can have another feed by now */
    uint8_t key[CTL_HASH_LEN];
    uint8_t *zone;                               /* the entries that were taken, as in the plan */
    size_t len;
    unsigned peer;                               /* who came first */
} job_t;

/* a call that waits, at the index that it has in ctl_rpc_t */
typedef struct {
    enum { W_NONE = 0, W_HEAD, W_PLAN } kind;
    char feed[CTL_NAME_LEN];
    uint8_t id[KRM_ID_LEN];                      /* W_HEAD: what the peer has; zero: nothing */
    uint64_t until, order;                       /* W_HEAD; W_PLAN: of the job */
} waiting_t;

/* an object that a peer fetches */
typedef struct fetch {
    ctrl_repl_t *r;
    struct fetch *next;
    char peer[CTL_NAME_LEN];
    uint32_t born;                               /* of a root or bucket: ctrl_feed_t.number */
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
    int fd_max;                                  /* a transfer gets no descriptor from this one on */
    /* the feeds by number, and the list that is coming */
    ctrl_feed_t feed[CTL_KCR_FEEDS];
    trouble_t trouble[CTL_KCR_FEEDS];
    feed_files_t tables;
    unsigned nfeeds, npend;
    uint8_t *pend[CTL_KCR_FEEDS];                /* the FEED frames */
    uint64_t list;                               /* how many lists there were */
    ctrl_bulk_type_t type[REPL_TYPES];
    waiting_t wait[CTL_CALLS];
    job_t job[REPL_JOBS];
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
    b->zones = NULL;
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

/* The feed with this number is gone, and what was fetched of it alone */
static void feed_end(ctrl_repl_t *r, unsigned i) {
    feed_free(&r->feed[i]);
    r->trouble[i] = (trouble_t){ .full = false };
    for (int b = 0; b < REPL_BATCHES; b++) {
        if (!(r->batch[b].feeds >> i & 1)) continue;
        r->batch[b].feeds &= (uint16_t)~(1u << i);
        if (!r->batch[b].feeds) batch_drop(r, &r->batch[b]);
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

/* the entry of a plan at p: its length; 0: it is none */
static size_t entry_len(const uint8_t *p, size_t avail, size_t *name_len) {
    size_t n = 0;
    while (n < avail && n < 255 && p[n] && p[n] <= 63) n += 1u + p[n];
    if (n >= avail || n >= 255 || p[n]) return 0;
    *name_len = n + 1;
    return avail - *name_len >= ENTRY_FIX ? *name_len + ENTRY_FIX : 0;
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
static void build_frame(ctrl_repl_t *r, const ctl_kcr_t *f) {
    uint8_t t[16 + CTL_HASH_LEN] = { 0 };
    const bool ok = f->type == CTL_KCR_END && f->state == CTL_KCR_OK;
    if (!r->b.asked || f->token != r->token || (f->type == CTL_KCR_BEGIN && r->b.begun) || ((f->type == CTL_KCR_DATA || ok) && !r->b.begun)) return broken(r, "a zone that was not asked for");
    if (f->type == CTL_KCR_BEGIN) {              /* name, kind (1) 0 KRS1, reserved (3) */
        r->b.begun = true;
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
    t[4] = !ok;                                  /* 0 (4), state (1), reserved (3), size (8), content id (48) */
    if (ok && r->b.zones) {
        ctl_put64(t + 8, f->size);
        memcpy(t + 16, f->id, CTL_HASH_LEN);
        memcpy(r->b.zones + r->b.zones_len, r->b.name, r->b.name_len);
        memcpy(r->b.zones + r->b.zones_len + r->b.name_len, f->id, CTL_HASH_LEN);
        r->b.zones_len += r->b.name_len + CTL_HASH_LEN;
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
    }
    finish(r, k, mono, status, t, n);
}

/* What was made becomes a batch.  NULL: it is none */
static batch_t *build_keep(ctrl_repl_t *r, uint64_t mono) {
    batch_t *b = NULL;
    if (r->b.fail || r->b.zones_len == 0) return NULL;
    build_pack(r, NULL, 0, true);
    for (int i = 0; i < REPL_BATCHES && !b; i++) if (!r->batch[i].number && !r->batch[i].refs) b = &r->batch[i];
    if (!b && (b = batch_oldest(r, ANY_PEER))) batch_drop(r, b);
    if (!b) build_fail(r, CTL_ST_BUSY);
    if (r->b.fail) return NULL;
    *b = (batch_t){ .feeds = (uint16_t)(1u << r->b.j->feed), .exact = r->b.exact, .peer = r->b.j->peer, .used = mono, .fd = -1, .d = { .object_type = REPL_OBJ_BATCH } };
    const int h = ctl_hasher_final(r->b.id, b->d.object_id), s = ctl_bulk_sum_end(&r->b.sum, &b->d);
    r->b.id = NULL;
    if (h != CTL_OK || s != CTL_OK) {
        build_fail(r, CTL_ST_FAILED);
        return NULL;
    }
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

/* Everybody who waits for the batch hears what has become of it */
static void build_end(ctrl_repl_t *r, uint64_t mono) {
    r->again = true;
    const batch_t *const b = build_keep(r, mono);
    if (!b) file_remove(r, r->b.number);
    if (job_feed(r, r->b.j)) build_trouble(r, mono, b != NULL);
    for (unsigned i = 0; i < CTL_CALLS; i++) if (r->wait[i].kind == W_PLAN && r->wait[i].order == r->b.j->order) plan_answer(r, i, mono, r->b.fail ? r->b.fail : CTL_ST_OK, b);
    build_clear(r);
}

static bool waited_for(const ctrl_repl_t *r, const job_t *j) {
    for (int i = 0; i < CTL_CALLS; i++) if (r->wait[i].kind == W_PLAN && r->wait[i].order == j->order) return true;
    return false;
}

static void build_go_on(ctrl_repl_t *r, uint64_t mono) {
    if (!r->b.j) {
        job_t *j = NULL;
        for (int i = 0; i < REPL_JOBS; i++) if (r->job[i].order && (!j || r->job[i].order < j->order)) j = &r->job[i];
        if (!j) return;
        build_start(r, j);
    }
    const job_t *const j = r->b.j;
    if (!job_feed(r, j)) build_fail(r, CTL_ST_NOT_FOUND);                /* the feed is gone */
    if (!waited_for(r, j)) build_fail(r, CTL_ST_TIMEOUT);                /* nobody will hear of it */
    if (r->b.asked) {
        uint8_t b[CTL_KCR_HDR + 8];
        if (r->b.fail && !r->b.cancelled) put(r, b, ctl_kcr_put_token(b, CTL_KCR_CANCEL, r->token));
        r->b.cancelled = r->b.fail != 0;
    } else if (r->b.fail || r->b.at == j->len) {
        build_end(r, mono);
    } else {
        build_want(r);
    }
}

/* === the requests ================================================================================================================================================= */

static void head_answer(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, const ctrl_feed_t *f) {
    uint8_t t[CTL_TLV_HDR + CTL_HASH_LEN];
    size_t n = 0;
    if (f && feed_serves(f, r->resp->peer[k->peer].name)) (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, f->id, KRM_ID_LEN);      /* (none: it has no whole set yet, for this peer) */
    r->wait[k - r->resp->rpc.call].kind = W_NONE;
    finish(r, k, mono, f ? CTL_ST_OK : CTL_ST_NOT_FOUND, t, n);
}

static bool head_news(const ctrl_repl_t *r, const ctl_call_t *k, const waiting_t *w, const ctrl_feed_t *f) {
    return feed_serves(f, r->resp->peer[k->peer].name) && memcmp(w->id, f->id, KRM_ID_LEN) != 0;
}

static void head(ctrl_repl_t *r, ctl_call_t *k, ctl_now_t now, const ctrl_feed_t *f, const uint8_t *body, size_t len) {
    waiting_t *const w = &r->wait[k - r->resp->rpc.call];
    ctl_tlv_t t;
    unsigned n = 0;
    uint32_t ms = ctl_tlv_find(body, len, CTL_T_WAIT, &t) ? ctl_get32(t.val) : 0;
    if (ms > REPL_WAIT_MAX) ms = REPL_WAIT_MAX;
    *w = (waiting_t){ .until = now.mono + ms * CTL_MSEC };
    memcpy(w->feed, f->name, sizeof(w->feed));
    if (ctl_tlv_find(body, len, CTL_T_MANIFEST, &t)) memcpy(w->id, t.val, KRM_ID_LEN);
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

static void changes(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, const ctrl_feed_t *f, const uint8_t *body, size_t len) {
    static uint8_t t[CTL_RPC_REQ_MAX];           /* (as resp_max of the operation) */
    const size_t front = CTL_TLV_HDR + KRM_ID_LEN + CTL_TLV_HDR;
    uint8_t to[KRM_ID_LEN];
    size_t n, o = 0;
    ctl_tlv_t from;
    if (!ctl_tlv_find(body, len, CTL_T_MANIFEST, &from)) return finish(r, k, mono, CTL_ST_BAD_REQUEST, NULL, 0);
    if (!feed_serves(f, r->resp->peer[k->peer].name) || !feed_changes(f, from.val, t + front, sizeof(t) - CTL_ENV_LEN - front, &n, to)) return finish(r, k, mono, CTL_ST_PRECONDITION, NULL, 0);
    (void)ctl_tlv_put(t, sizeof(t), &o, CTL_T_MANIFEST, to, sizeof(to));
    ctl_put16(t + o, CTL_T_ZONES);
    ctl_put32(t + o + 2, (uint32_t)n);
    finish(r, k, mono, CTL_ST_OK, t, front + n);
}

/* a bucket of the feed cannot be read: CTL_ERR_BUSY is over soon, and with a damaged file nothing is right any more */
static uint16_t unread(ctrl_repl_t *r, int rc) {
    if (rc != CTL_ERR_BUSY) broken(r, "a file in the spool is damaged");
    return CTL_ST_BUSY;
}

/* The entries of a plan: at least one, 500 at most, each name once and in the order of KRM1.  Those that go into the batch are copied to out (as long as the plan).  The others are left
 * out: what is not in the manifest any more, and what has no room, which is asked for again.  A status: only with CTL_ST_OK what is left out is known to be so */
static uint16_t plan_read(ctrl_repl_t *r, ctrl_feed_t *f, const uint8_t *p, size_t len, uint8_t *out, size_t *olen) {
    const uint8_t *last = NULL;
    size_t last_len = 0, name_len = 0, n = 0;
    uint64_t octets = 0;
    *olen = 0;
    for (size_t at = 0, l; at < len; at += l) {
        krm_entry_t e;
        l = entry_len(p + at, len - at, &name_len);
        if (l == 0 || ++n > REPL_ZONES) return CTL_ST_BAD_REQUEST;
        const int c = last ? memcmp(last, p + at, last_len < name_len ? last_len : name_len) : -1;
        if (c > 0 || (c == 0 && last_len >= name_len)) return CTL_ST_BAD_REQUEST;
        last = p + at;
        last_len = name_len;
        const int is = feed_find(f, p + at, name_len, &e);
        if (is < 0) return unread(r, is);
        if (!is || e.state != KRM_PRESENT) continue;
        const bool alone = e.size > REPL_ALONE;
        if (octets && (alone || octets + e.size > REPL_BATCH_MAX)) continue;
        memcpy(out + *olen, p + at, l);
        *olen += l;
        octets = alone ? REPL_BATCH_MAX : octets + e.size;
    }
    return n > 0 ? CTL_ST_OK : CTL_ST_BAD_REQUEST;
}

/* one of a peer at a time, until its batch is there or was given up */
static bool plan_busy(const ctrl_repl_t *r, unsigned peer) {
    for (int i = 0; i < REPL_JOBS; i++) if (r->job[i].order && r->job[i].peer == peer) return true;
    for (int i = 0; i < CTL_CALLS; i++) if (r->wait[i].kind == W_PLAN && r->resp->rpc.call[i].peer == peer) return true;
    return false;
}

/* has the manifest of the feed every zone of the batch, and in this version? */
static bool batch_fits(const batch_t *b, ctrl_feed_t *f) {
    for (size_t at = 0; at < b->zones_len;) {
        const uint8_t *const name = b->zones + at;
        krm_entry_t e;
        size_t n = 0;
        while (name[n]) n += 1u + name[n];
        n++;
        if (feed_find(f, name, n, &e) <= 0 || e.state != KRM_PRESENT || memcmp(e.id, name + n, CTL_HASH_LEN) != 0) return false;      /* (one that cannot be read now: the batch is made again) */
        at += n + CTL_HASH_LEN;
    }
    return true;
}

/* A batch that is there.  The zones of another feed may have changed meanwhile, so only what is exactly the plan is shared between feeds; and whoever made it, a peer gets only what the manifest
 * of its own feed has now */
static batch_t *batch_find(ctrl_repl_t *r, const uint8_t key[CTL_HASH_LEN], ctrl_feed_t *f) {
    const unsigned feed = (unsigned)(f - r->feed);
    for (int i = 0; i < REPL_BATCHES; i++) {
        batch_t *const b = &r->batch[i];
        if (b->number && memcmp(b->key, key, CTL_HASH_LEN) == 0 && (b->exact || b->feeds >> feed & 1) && batch_fits(b, f)) return b;
    }
    return NULL;
}

static void plan(ctrl_repl_t *r, ctl_call_t *k, uint64_t mono, ctrl_feed_t *f, const uint8_t *body, size_t len) {
    const unsigned i = (unsigned)(k - r->resp->rpc.call), feed = (unsigned)(f - r->feed);
    uint8_t key[CTL_HASH_LEN], *zone = NULL;
    ctl_tlv_t t;
    job_t *j = NULL, *place = NULL;
    size_t n = 0;
    uint16_t no = CTL_ST_OK;
    if (!ctl_tlv_find(body, len, CTL_T_ZONES, &t)) no = CTL_ST_BAD_REQUEST;
    else if (plan_busy(r, k->peer) || !(zone = malloc(t.len + 1))) no = CTL_ST_BUSY;
    else no = plan_read(r, f, t.val, t.len, zone, &n);
    if (!feed_serves(f, r->resp->peer[k->peer].name)) n = 0;      /* (no zone of the plan is there for this peer) */
    const ctl_iov_t v[] = { { "KDCTL-v1 plan", 13 }, { zone, n } };
    if (no == CTL_ST_OK && ctl_hash(r->c, v, 2, key) != CTL_OK) no = CTL_ST_FAILED;
    r->wait[i] = (waiting_t){ .kind = W_NONE };
    memcpy(r->wait[i].feed, f->name, sizeof(r->wait[i].feed));
    batch_t *const b = no == CTL_ST_OK && n ? batch_find(r, key, f) : NULL;
    if (b) {
        b->feeds |= (uint16_t)(1u << feed);
        b->used = mono;
    }
    for (int x = 0; x < REPL_JOBS; x++) {
        job_t *const o = &r->job[x];
        if (!o->order) place = o;
        else if (no == CTL_ST_OK && o->feed == feed && o->born == f->number && memcmp(o->key, key, sizeof(key)) == 0) j = o;
    }
    if (no == CTL_ST_OK && n && !b && !j && !place) no = CTL_ST_BUSY;
    if (no != CTL_ST_OK || n == 0 || b) {
        free(zone);
        return plan_answer(r, i, mono, no, b);
    }
    if (!j) {
        j = place;
        *j = (job_t){ .order = ++r->orders, .feed = feed, .born = f->number, .zone = zone, .len = n, .peer = k->peer };
        memcpy(j->key, key, sizeof(key));
        zone = NULL;
    }
    free(zone);
    r->wait[i].kind = W_PLAN;
    r->wait[i].order = j->order;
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
            w->kind = W_NONE;
            finish(r, k, mono, CTL_ST_TIMEOUT, NULL, 0);
            continue;
        }
        if (w->kind != W_HEAD) continue;
        const ctrl_feed_t *const f = feed_for(r, w->feed, r->resp->peer[k->peer].name);
        if (!f || mono >= w->until || head_news(r, k, w, f)) head_answer(r, k, mono, f);
        else if (w->until < next) next = w->until;
    }
    return next;
}

/* === the objects ================================================================================================================================================== */

static bool may_fetch(ctrl_repl_t *r, const fetch_t *x) {
    for (unsigned i = 0; i < r->nfeeds; i++)
        if ((x->batch ? x->batch->feeds >> i & 1 : r->feed[i].number == x->born) && feed_serves(&r->feed[i], x->peer)) return true;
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

static fetch_t *fetch_new(ctrl_repl_t *r, const char *peer) {
    unsigned n = 0;
    for (const fetch_t *x = r->fetches; x; x = x->next) n += strcmp(x->peer, peer) == 0;
    fetch_t *const x = n < REPL_FETCHES ? calloc(1, sizeof(*x)) : NULL;
    if (!x) return NULL;
    x->r = r;
    x->list = r->list;
    snprintf(x->peer, sizeof(x->peer), "%s", peer);
    x->next = r->fetches;
    r->fetches = x;
    return x;
}

static void fetch_free(fetch_t *x) {
    fetch_t **p = &x->r->fetches;
    while (*p != x) p = &(*p)->next;
    *p = x->next;
    free(x->mem);
    free(x);
}

static void obj_end(void *arg, void *obj, ctl_bulk_result_t result, uint64_t resume) {
    fetch_t *const x = obj;
    batch_t *const b = x->batch;
    (void)arg;
    (void)result;
    (void)resume;
    if (b && --b->refs == 0) {
        close(b->fd);
        b->fd = -1;
    }
    fetch_free(x);
}

/* A root or a bucket: packed when that makes it smaller */
static bool obj_make(fetch_t *x, uint16_t type, const uint8_t *p, size_t len) {
    uLongf n = compressBound((uLong)len);
    if (!(x->mem = malloc(OBJ_HDR + (n > len ? n : len)))) return false;
    const bool packed = compress2(x->mem + OBJ_HDR, &n, p, (uLong)len, 1) == Z_OK && n < len;
    if (!packed) {
        memcpy(x->mem + OBJ_HDR, p, len);
        n = (uLongf)len;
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
        if (type == REPL_OBJ_BUCKET) p = feed_bucket(f, id, &len, &rc);
        else if (memcmp(f->id, id, KRM_ID_LEN) == 0) p = f->root, len = (uint32_t)f->root_len;
        if (rc < 0) bad = rc;
    }
    if (!p && bad) {
        (void)unread(r, bad);
        return CTL_ERR_BUSY;
    }
    if (!p) return CTL_ERR_NOT_FOUND;
    fetch_t *const x = fetch_new(r, peer);
    if (!x) return CTL_ERR_BUSY;
    x->born = born;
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
    batch_t *b = r->batch;
    while (b < r->batch + REPL_BATCHES && !(b->number && memcmp(b->d.object_id, id, CTL_HASH_LEN) == 0)) b++;
    if (b == r->batch + REPL_BATCHES) return CTL_ERR_NOT_FOUND;
    fetch_t *const x = fetch_new(r, peer);
    if (!x) return CTL_ERR_BUSY;
    x->batch = b;
    if (!may_fetch(r, x)) {
        fetch_free(x);
        return CTL_ERR_NOT_FOUND;
    }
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
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    b->used = (uint64_t)ts.tv_sec * CTL_SEC + (uint64_t)ts.tv_nsec / 1000;
    b->refs++;
    const uint64_t start = d->start_chunk;
    *d = b->d;
    d->start_chunk = start;
    *io = (ctl_bulk_io_t){ obj_read, NULL, x };
    *obj = x;
    return CTL_OK;
}

/* === the pipe ======================================================================================================================================================= */

static void frame(ctrl_repl_t *r, const ctl_kcr_t *f, const uint8_t *p, size_t len) {
    switch (f->type) {
        case CTL_KCR_HELLO:
            if (f->version != CTL_KCR_VERSION) broken(r, "it speaks another version");
            r->greeted = true;
            break;
        case CTL_KCR_FEED: feed_frame(r, f, p, len); break;
        case CTL_KCR_FEEDS_ARE: feeds_take(r, f->feed); break;
        case CTL_KCR_ZONE:
        case CTL_KCR_GONE:
            if (f->feed >= r->nfeeds) broken(r, "a zone of a feed that is not there");
            else if (!feed_say(&r->feed[f->feed], f->zone, f->zone_len, f->type == CTL_KCR_GONE ? FEED_GONE : f->state, f->serial, f->size, f->id)) broken(r, "no memory");
            break;
        case CTL_KCR_COMPLETE:
            if (f->feed >= r->nfeeds) broken(r, "a feed that is not there");
            else feed_whole(&r->feed[f->feed]);
            break;
        default: build_frame(r, f); break;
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
    ctrl_feed_t *const m = making(r);
    if (m) {                                     /* what is said meanwhile belongs to the next manifest, and waits */
        if (mono < r->later) return false;
        const int rc = feed_make(m, &changed);
        r->later = rc == CTL_ERR_BUSY ? mono + REPL_AGAIN : 0;
        if (rc != CTL_OK && rc != CTL_ERR_BUSY) broken(r, "no manifest can be made of its zones, a file in the spool is damaged, or there is no memory");
        return !r->over && !r->later;
    }
    for (unsigned i = 0; i < r->nfeeds; i++) feed_redo(&r->feed[i]);
    while (!r->over && used < CTL_KCR_DATA_MAX && !making(r)) {
        ctl_kcr_t f;
        const int n = ctl_kcr_next(r->ib + used, r->ilen - used, CTL_KCR_BACKEND, !r->greeted, &f);
        if (n == 0) break;
        if (n < 0) {
            broken(r, "what it sent of its zones is no frame");
            break;
        }
        frame(r, &f, r->ib + used, (size_t)n);
        used += (size_t)n;
    }
    memmove(r->ib, r->ib + used, r->ilen - used);
    r->ilen -= used;
    return used > 0;
}

uint64_t ctrl_repl_turn(ctrl_repl_t *r, ctl_now_t now) {
    if (r->over) return UINT64_MAX;
    r->again = false;
    const bool more = work(r, now.mono) || (making(r) && !r->later);
    uint64_t next = waits_look(r, now.mono);
    if (r->later && r->later < next) next = r->later;
    if (!r->over) build_go_on(r, now.mono);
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
    r->tables = (feed_files_t){ .dir = -1, .room = table_room, .arg = r };
    for (int i = 0; i < REPL_BATCHES; i++) r->batch[i].fd = -1;
    bool ok = (r->ib = malloc(IN_SIZE)) != NULL && spool_open(r, dir);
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

/* After ctl_resp_free(), which ends the sessions and with them every transfer */
void ctrl_repl_free(ctrl_repl_t *r) {
    if (!r) return;
    build_clear(r);
    for (int i = 0; i < REPL_BATCHES; i++) free(r->batch[i].zones);
    for (int i = 0; i < REPL_JOBS; i++) free(r->job[i].zone);
    for (int i = 0; i < CTL_KCR_FEEDS; i++) {
        feed_free(&r->feed[i]);
        free(r->pend[i]);
    }
    if (r->spool >= 0) close(r->spool);
    free(r->ib);
    free(r);
}
