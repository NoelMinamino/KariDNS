/*
 * ctrl_sub.c - the zones that this server takes from the feeds of others.  See ctrl_sub.h.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "../lib/dns_krm.h"
#include "ctl_bulk.h"
#include "ctl_rpc.h"
#include "ctl_txrec.h"
#include "ctrl_ages.h"
#include "ctrl_obj.h"
#include "ctrl_sub.h"
#include "ctrl_up.h"

#define CHUNK CTL_CHUNK_DEFAULT
#define PEERS (CTL_KCA_SUBS * CTL_KCA_UPSTREAMS)
#define SUBS_MOST (4 * CTL_KCA_SUBS)             /* with those that are gone and have an END left to be written */
#define IN_SIZE 65536
#define TURN_OCTETS (1u << 20)                   /* unpacked in one turn, over all subs */
#define PIECE_COST 64                            /* ... and a piece costs as much as so many octets, however short it is */
/* what one peer may have at an upstream at a time (13.5) */
#define HEADS 6                                  /* REPL_HEAD that wait */
#define FETCHES 2
#define WAIT_US (30 * CTL_SEC)                   /* of a REPL_HEAD: so often FRESH comes */
#define ANSWER_US (15 * CTL_SEC)                 /* beyond WAIT, until an answer is not awaited any more */
#define BUCKETS 128                              /* of a REPL_BUCKETS */
#define PLAN_US (600 * CTL_SEC)                  /* a batch of 512 MiB is packed in this time */
#define PLAN_ENTRIES (CTL_RPC_REQ_MAX - CTL_ENV_LEN - 2 * CTL_TLV_HDR - CTL_NAME_LEN)    /* octets of the entries of a REPL_PLAN */
#define BATCH_MAX (512ull << 20)                 /* packed */
#define LEAVE_US (60 * CTL_SEC)                  /* nothing is heard of the upstream: the next one */
#define LACK_US (120 * CTL_SEC)                  /* something that its manifest names is needed, and nothing of it comes: the next one */
#ifndef SHUN_US                                  /* (the test build has a shorter one) */
#define SHUN_US (600 * CTL_SEC)                  /* ... and so long this one is not used again */
#endif
#define NEEDED_US (70 * CTL_SEC)                 /* the server asks again for what it could not have, after 60 s at most: as long as that it is still needed */
#define SMALL_US (60 * CTL_SEC)                  /* a manifest or a bucket has to be here in this time, and a second more for each 64 KiB: else it is not on its way */
#define PART_US (60 * CTL_SEC)                   /* nothing of the manifest that is fetched has come for so long: it is given up, and the present one is asked for */
#define SAY_US (10 * CTL_SEC)                    /* so long there may be no session before it is said */
#define FRONT_US (60 * CTL_SEC)                  /* the ones in front of the one that is in use are asked this often */
#define ROOT_MIN (5 * CTL_SEC)                   /* a manifest that the server did not take comes again after this, and then after twice as long each time */
#define STREAM_US (10 * CTL_MSEC)                /* the stream of the transfer before is not over yet, or there is no memory */
#ifndef AGES_MOST                                /* (the test build has a smaller one) */
#define AGES_MOST (128u << 20)                   /* octets of a list of zones that are older than their feed: 1,000,000 of them with names of 60 octets have 67 MiB */
#endif
#define STILL_US (120 * CTL_SEC)                 /* the time that the upstream in use says of its zones has not gone on for so long: is there one that knows more? */
#define PAUSE_MIN CTL_SEC
#define PAUSE_MAX (60 * CTL_SEC)
#define VAIN 3                                   /* transfers one after the other without a chunk: that is enough */
#define SKIP_MAX (16u << 20)                     /* octets of a zone that nobody wants to its end: a batch with others behind it has no more */

/* an upstream: a connection, and what this peer has under way there */
typedef struct {
    ctrl_up_t *u;                                /* NULL: free */
    bool wanted;
    unsigned heads, fetches, plans, buckets, others;
    uint64_t chunk_at;                           /* when a chunk came from there the last time, for any feed */
} peer_t;

/* a request that waits for its answer */
typedef struct {
    peer_t *at;                                  /* NULL: there is none */
    uint16_t op;
    uint32_t stream;
    uint8_t id[CTL_REQID_LEN];
    uint64_t until, since;
} ask_t;

/* an object that is fetched.  A transfer that breaks off goes on where it was, also in another session */
typedef struct {
    enum { F_NONE = 0, F_WANT, F_RUN, F_WHOLE, F_GONE } state;           /* WHOLE: every chunk was right; GONE: it cannot be had */
    peer_t *at;
    uint16_t type;
    uint8_t id[CTL_HASH_LEN];
    uint64_t max;                                /* packed */
    obj_in_t *in;                                /* where the chunks go */
    ctl_bulk_t b;
    ctl_bulk_kept_t kept;
    uint64_t from;                               /* chunks that were there when the transfer began */
    uint64_t began, chunk_at;                    /* when it was asked for; when a chunk of it came the last time, 0: none has */
    uint64_t again, pause;
    unsigned vain;
    uint16_t status;                             /* how the last transfer of it ended */
} fetch_t;

/* a manifest or a bucket, held whole */
typedef struct {
    fetch_t f;
    obj_in_t in;
    uint8_t *mem;
    size_t len, cap, max;
    bool right;                                  /* the content is here, and has the id that was asked for */
    bool whole;                                  /* ... and the transfer has ended: one that is let go of before that keeps its place at the upstream for a while */
} small_t;

typedef struct {
    enum { N_FREE = 0, N_OPEN, N_TAKEN, N_NOT_THERE } state;             /* TAKEN: something is under way for it; NOT_THERE: that is to be said */
    uint32_t number;
    uint8_t object, zone_len;
    bool alone;                                  /* a bucket that does not come in an answer with others: by BULK_GET */
    uint64_t order;                              /* as they came */
    uint8_t want[CTL_KCA_ID], has[CTL_KCA_ID], zone[CTL_KCA_NAME_MAX];
    uint8_t of[CTL_KCA_ID];                      /* the manifest that was in force when it came: `want` is the version of that one */
} need_t;

/* buckets that are asked for together, and the answer, from which one after the other is taken */
typedef struct {
    ask_t ask;
    need_t *need[BUCKETS];                       /* in the order of the question */
    unsigned n, at;                              /* at: the next one that is read; those before it are not in its hands any more */
    uint8_t *mem;                                /* NULL: there is no answer */
    size_t len, off;
    uint64_t came;
    small_t one;                                 /* the one that goes to the server, for this need; NULL: there is none */
    need_t *one_need;
} many_t;

/* what an answer to REPL_HEAD says of the feed */
typedef struct {
    bool any;                                    /* there was one with a manifest, from this upstream */
    bool step;                                   /* it is not the present one, but a step on the way there, and `when` is the last moment when it was that: this confirms nothing */
    uint8_t id[CTL_KCA_ID];
    uint32_t age;
    int64_t at;                                  /* it was so old at this moment, or a little later */
    ctl_when_t when;                             /* its zones were known to be the present ones, but for those of ... */
    uint64_t times;                              /* ... the list with this number; 0: there is none */
} says_t;

/* the object that is on its way to the server */
typedef struct {
    enum { O_NONE = 0, O_BEGIN, O_OPEN, O_END, O_DONE } state;           /* BEGIN, END: this frame is to be written; OPEN: octets; DONE: the server has the word */
    uint64_t token;
    uint8_t object, end;                         /* end: the status of the END */
    uint8_t kind;                                /* of a zone: CTL_KCA_WHOLE, CTL_KCA_KRD1 */
    bool ended;                                  /* it is all here, and the BEGIN was not written yet */
    bool left;                                   /* it came from an upstream that is not the one in use any more: what the server says of it is no word on this one */
    bool stated;                                 /* a STATE has come since its BEGIN */
    int result;                                  /* the DONE that came before the END; -1: none */
    need_t *need;                                /* NULL: a manifest */
    const small_t *src;                          /* NULL: a zone of the batch, or a list of ages */
    ctl_when_t when;                             /* of a zone: how old it is, and whether it is in the list; of a manifest: when it was last known to be the present one */
    bool listed;
    size_t at;                                   /* so much of src was written */
    uint8_t id[CTL_KCA_ID];
    uint8_t *data;                               /* the octets of the next DATA of a zone */
    size_t ndata;
    bool full;                                   /* it can be written */
} out_t;

enum { P_HEAD, P_PLAN, P_BUCKETS, P_ROOT, P_FETCH, P_KINDS };                       /* what a sub can have to wait for at an upstream */

typedef struct {
    uint32_t number;
    bool gone;                                   /* it is not in the list any more: only the END of its object is left */
    char feed[CTL_NAME_LEN];
    unsigned nup, cur;                           /* cur: the upstream that is in use, or tried */
    ctl_kca_up_t to[CTL_KCA_UPSTREAMS];
    peer_t *up[CTL_KCA_UPSTREAMS];               /* up to cur, or all with `still`: no connection is needed to the others */
    uint64_t served[P_KINDS];                    /* when its last turn began (P_HEAD: ended), for each kind: the one who has waited longest is next */
    /* the manifest */
    bool stated;                                 /* there was a STATE */
    uint8_t in_force[CTL_KCA_ID], base[CTL_KCA_ID];                      /* of the last STATE; what REPL_HEAD says */
    ask_t head;
    uint8_t head_id[CTL_KCA_ID];
    uint64_t head_at, head_wait, head_pause;
    /* ASKED: for what has changed; OUT: on its way to the server; AGAIN: that did not take it, and it comes again at root_at */
    enum { R_NONE = 0, R_ASKED, R_COMING, R_READY, R_OUT, R_AGAIN } root_is;
    ask_t changes;
    uint8_t root_id[CTL_KCA_ID], root_from[CTL_KCA_ID];                  /* ... the manifest that the upstream has named, zeros: none, this is the next step; and the one that they start from */
    small_t root;
    bool root_diff;                              /* it is not a root, but the changes from the one in force, which nobody has checked: the server does */
    uint32_t behind;                             /* so many changes come behind the manifest that they lead to: the next step follows at once */
    uint64_t behind_since, behind_said;          /* since when the present one was not reached; when that was put into words */
    bool taken, part_lost;                       /* the server has taken the one with the id `base`, and has not said yet that it is in force; a part of it cannot be had */
    uint64_t part_at, part_order;                /* when the last part of it came; the needs that came after this one are for it */
    bool no_way;                                 /* there is none by changes from the manifest in force, or the server does not take it */
    uint64_t root_at, root_pause;
    /* how old it is (13.5, "The age") */
    ctl_when_t have;                             /* what the server has: of the last STATE, or a FRESH since then */
    ctl_when_t reach;                            /* ... and how far the manifest in force goes, which can be further than what was confirmed: only to compare with what others have */
    uint8_t had[CTL_KCA_HAD];                    /* the server has no manifest since its start, and this is the beginning of the id of the one before; zeros: not known */
    ctl_when_t said;                             /* the latest `when` of the upstream in use, with whatever answer */
    bool leads;                                  /* REPL_CHANGES is asked for one thing only: do the changes of this upstream lead on from the manifest in force?  By its age alone it is not to be used */
    says_t leads_to;                             /* ... and this is what it has said */
    /* the last step that did not lead to the end, and the last manifest that REPL_HEAD has named; both stay when there is another upstream.  With a step whose end is not known REPL_HEAD is asked beside
     * the steps, for nothing else */
    says_t part, named;
    ask_t goal;
    bool goal_later;                             /* `named` is of an answer to that, for the last step: it was asked when the step was here already, and is later */
    bool takes;                                  /* what the upstream in use has may take the place of that: before, nothing is asked of it but its manifest */
    says_t says, led;                            /* the last answer of the upstream in use; the one that has led to the last root */
    uint8_t own[CTL_KCA_ID];                     /* the last manifest in force that came from this upstream, or was its present one: its changes lead forward from there.  Zeros: none did */
    bool confirmed;                              /* the server has had a FRESH for `says` */
    ctl_when_t when;                             /* of the zones of the manifest in force that are in no list; CTL_WHEN_NEVER: that is not known yet */
    bool sure;                                   /* ... and it is what the upstream in use has said of just this manifest */
    ctl_when_t went;                             /* the latest `when` of the upstream in use that was later than the one before ... */
    uint64_t went_at;                            /* ... and when it was said */
    bool still;                                  /* it has not gone on for STILL_US: the others are asked too, also those behind it */
    ctl_when_t lost[CTL_KCA_UPSTREAMS];          /* one that was left for that: its `went` then */
    ages_t old, page;                            /* the list of the upstream in use; the one that is read, page by page */
    uint64_t old_no, page_no;                    /* their numbers */
    ask_t expire;
    uint64_t old_at, old_pause;                  /* when a page is asked for again */
    uint64_t old_since;                          /* since when there is none that is whole; 0: there is one, or none is needed */
    ages_t times;                                /* the list, on its way to the server ... */
    ages_at_t times_pos;
    int64_t times_ms;                            /* ... with the ages of this moment, which is that of its BEGIN */
    uint64_t times_no, times_at, times_pause;
    bool told, marks;                            /* ... that has the present one, for the manifest in force; that has one that is not empty */
    /* the upstreams in front of the one in use */
    bool fronting;
    says_t front_says;
    unsigned front;                              /* the one that is asked */
    uint64_t front_at;
    ask_t front_ask;
    bool front_leads;                            /* it is REPL_CHANGES, and only to know whether they lead on from the manifest in force (as `leads`) */
    small_t front_root;
    /* needs */
    need_t need[CTL_KCA_NEEDS];
    unsigned nneeds, not_there, open[CTL_KCA_ZONE + 1];                  /* in all; those that are NOT_THERE; those that are OPEN, for each kind of object */
    uint64_t orders;
    many_t many[FETCHES];
    uint64_t many_at, many_pause;
    small_t bucket[FETCHES];
    need_t *bucket_need[FETCHES];
    ask_t plan, again;                           /* again: the same one, asked while there is no answer */
    uint64_t plan_at, plan_pause, again_at, again_pause;
    need_t *planned[CTL_KCA_NEEDS];              /* in the order of KRM1; NULL: it is on its way, or has ended */
    bool listed[CTL_KCA_NEEDS];                  /* the upstream says that it is in the batch, with this id */
    uint8_t planned_id[CTL_KCA_NEEDS][CTL_KCA_ID];
    ctl_when_t planned_when[CTL_KCA_NEEDS];      /* ... that was last known to be the present one then; CTL_WHEN_NEVER: the server there does not know that */
    bool plan_aged;                              /* it is known of each of them */
    unsigned nplanned, batch_at;                 /* batch_at: the next one that can come */
    fetch_t batch;
    batch_in_t zones;
    enum { Z_NONE = 0, Z_OUT, Z_SKIP } zone_is;  /* the zone that is read out of it: it goes to the server, or nobody wants the rest */
    bool batch_over, batch_gave;                 /* its content was read to the end; one zone at least has come out of it */
    uint64_t skipped;                            /* octets of the zone that nobody wants */
    out_t out;
    /* which upstream */
    uint64_t looked;                             /* the last look at both clocks */
    bool on_way, held_up;                        /* what stopped them then: an object was on its way; it was not the upstream that held it up */
    uint64_t quiet;                              /* so long nothing was heard: no FRESH, no DONE 0, no chunk */
    bool owed;                                   /* something is needed that the manifest names */
    uint64_t lack, needed_at;                    /* ... and so long nothing of it was taken here; when there was a need the last time */
    uint64_t idle, chunk;                        /* so long there was no chunk of what is under way; when the last one came */
    bool refused;                                /* the server has not taken its manifest */
    uint64_t shunned[CTL_KCA_UPSTREAMS], silent[CTL_KCA_UPSTREAMS];       /* until when: it did not give what its manifest names, 0: it has since; nothing was heard of it */
    char alone[CTL_KCA_TEXT_MAX + 1];            /* the last one that was left for that, until when, and why */
    uint64_t alone_until;
    char late[CTL_KCA_TEXT_MAX + 1];             /* it gives nothing, and there is no other one to go to: this is said until it does */
    char trouble[CTL_KCA_TEXT_MAX + 1];          /* what the one in use said instead of a manifest */
    char slow[80];                               /* how far behind it this server is */
    char lacks[100];                             /* what it did not give, and what it said */
    /* what is to be said */
    bool fresh;
    uint8_t fresh_id[CTL_KCA_ID];
    ctl_when_t fresh_when;
    struct link { uint8_t up, state; char text[CTL_KCA_TEXT_MAX + 1]; } link, linked;
    bool link_due;
} sub_t;

/* a SUB of the list that is coming */
typedef struct {
    uint32_t number;
    char feed[CTL_NAME_LEN];
    unsigned nup;
    ctl_kca_up_t up[CTL_KCA_UPSTREAMS];
} coming_t;

struct ctrl_subs {
    ctl_crypto_t *c;
    ctrl_ups_t e;
    int in, out, ups;
    void (*watch)(void *arg, int fd);
    void *arg;
    bool greeted, over;
    const char *why;
    uint8_t *ib, *ob;
    size_t ilen, olen, oat;
    ctl_now_t now;
    uint64_t next;                               /* when the next turn is due */
    size_t left;                                 /* of TURN_OCTETS */
    bool moved;                                  /* something has gone on, so more may be possible now */
    uint64_t token, serves;
    struct { ctl_addr_t to; int fd; } sock[PEERS];
    unsigned nsock;
    peer_t peer[PEERS];
    sub_t *sub[SUBS_MOST];
    unsigned nsub, turn, first;                  /* turn: whose frame was the last one; first: who begins a turn, another one each time, because one alone can use up all of it */
    uint32_t last_sub;                           /* the largest number that there was */
    coming_t *coming;
    unsigned ncoming;
};

static void broken(ctrl_subs_t *s, const char *why) {
    if (s->over) return;
    s->over = true;
    s->why = why;
}

bool ctrl_subs_over(const ctrl_subs_t *s, const char **why) {
    *why = s->why;
    return s->over;
}

bool ctrl_subs_unused(const ctrl_subs_t *s) { return s->over && !s->why && !s->greeted; }

/* has this time come?  If not, a turn is due then */
static bool due(ctrl_subs_t *s, uint64_t t) {
    if (s->now.mono >= t) return true;
    if (t < s->next) s->next = t;
    return false;
}

static uint64_t longer(uint64_t pause) { return pause == 0 ? PAUSE_MIN : pause * 2 < PAUSE_MAX ? pause * 2 : PAUSE_MAX; }

/* === what the server hears of an upstream ======================================================================================================================== */

static void link_say(sub_t *x, uint8_t state, const char *text) {
    x->link = (struct link){ .up = (uint8_t)x->cur, .state = state };
    snprintf(x->link.text, sizeof(x->link.text), "%s", text);
    x->link_due = x->link.up != x->linked.up || x->link.state != x->linked.state || strcmp(x->link.text, x->linked.text) != 0;
}

static const char STILL[] = "it has not heard of the server where the zones begin for 2 minutes or more, and no other upstream has";
static void in_use(sub_t *x, uint64_t mono) {
    x->trouble[0] = '\0';
    x->silent[x->cur] = 0;
    if (x->still) return link_say(x, 0, STILL);
    link_say(x, x->late[0] == '\0', x->late[0] ? x->late : x->slow[0] ? x->slow : x->cur > 0 && mono < x->alone_until ? x->alone : "in use");
}

static void trouble(sub_t *x, const char *text) {
    snprintf(x->trouble, sizeof(x->trouble), "%s", text);
    link_say(x, 0, text);
}

/* === requests ========================================================================================================================================================= */

static ctl_conn_t *conn_of(const peer_t *p) { return ctrl_up_conn(p->u); }

/* Nothing more is wanted of it, and nothing more is said on it */
static void stream_end(ctl_conn_t *c, uint32_t stream) {
    ctl_stream_t *const st = c ? ctl_stream_find(c, stream) : NULL;
    if (!st) return;
    ctl_stream_reset(c, st, CTL_ST_BUSY);
    ctl_stream_stop(c, st, CTL_ST_BUSY);
    ctl_stream_sweep(c, st);
}

static unsigned *ask_count(const ask_t *a) { return a->op == CTL_OP_REPL_PLAN ? &a->at->plans : a->op == CTL_OP_REPL_BUCKETS ? &a->at->buckets : a->op == CTL_OP_REPL_CHANGES || a->op == CTL_OP_REPL_EXPIRE ? &a->at->others : &a->at->heads; }

static void ask_free(ask_t *a) {
    --*ask_count(a);
    a->at = NULL;
}

/* Whatever comes is not wanted any more */
static void ask_drop(ask_t *a) {
    if (!a->at) return;
    stream_end(conn_of(a->at), a->stream);
    ask_free(a);
}

static bool ask(ctrl_subs_t *s, ask_t *a, peer_t *p, uint16_t op, const uint8_t *tlv, size_t len, uint64_t time) {
    ctl_conn_t *const c = conn_of(p);
    *a = (ask_t){ .op = op, .until = s->now.mono + time, .since = s->now.mono };
    if (!c || ctl_rand(a->id, sizeof(a->id)) != CTL_OK || ctl_rpc_send(c, s->now.mono, op, a->id, (uint32_t)(time / CTL_MSEC), tlv, len, &a->stream) != CTL_OK) return false;
    a->at = p;
    ++*ask_count(a);
    return true;
}

/* The answer to a: 0 not yet; 1 it is in *e and *body, until answer_done(), which has to follow; -1 there will be none, and a is free */
static int answer(ctrl_subs_t *s, ask_t *a, ctl_env_t *e, const uint8_t **body) {
    ctl_conn_t *const c = conn_of(a->at);
    uint16_t status;
    if (!c) return 0;                            /* (the session ends in the next turn: session_over()) */
    const int rc = ctl_rpc_recv(c, a->stream, e, body, &status);
    if (rc == 0 && !due(s, a->until)) return 0;
    s->moved = true;
    if (rc == 1 && e->op == a->op && memcmp(e->request_id, a->id, sizeof(a->id)) == 0 && !(e->flags & CTL_RPC_MORE)) return 1;
    ask_drop(a);
    return -1;
}

static void answer_done(ask_t *a, const ctl_env_t *e) {
    ctl_rpc_recv_done(conn_of(a->at), a->stream, e);
    ask_free(a);
}

/* === transfers ====================================================================================================================================================== */

static int chunk_take(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    fetch_t *const f = arg;
    if (!obj_room(f->in)) return CTL_ERR_AGAIN;
    return obj_give(f->in, off, p, n, f->b.d.total_len) ? CTL_OK : CTL_ERR;
}

static void fetch_start(ctrl_subs_t *s, fetch_t *f, peer_t *p, uint16_t type, const uint8_t id[CTL_HASH_LEN], uint64_t max, obj_in_t *in) {
    memset(f, 0, sizeof(*f));
    f->state = F_WANT;
    f->at = p;
    f->type = type;
    f->max = max;
    f->in = in;
    f->began = s->now.mono;
    memcpy(f->id, id, CTL_HASH_LEN);
    s->moved = true;
}

static void fetch_begin(ctrl_subs_t *s, fetch_t *f) {
    const ctl_bulk_io_t io = { NULL, chunk_take, f };
    ctl_bulk_desc_t want = { .object_type = f->type, .chunk_size = CHUNK };
    memcpy(want.object_id, f->id, CTL_HASH_LEN);
    f->from = f->kept.have;
    if (ctl_bulk_get_on(&f->b, s->c, conn_of(f->at), s->now.mono, &want, &f->kept, f->max, &io) != CTL_OK) {
        f->again = s->now.mono + STREAM_US;
        return;
    }
    f->state = F_RUN;
    f->at->fetches++;
}

/* The transfer is let go of, and what it has brought is kept */
static void fetch_stop(fetch_t *f) {
    if (f->state != F_RUN) return;
    const bool runs = f->b.result == CTL_BULK_RUNNING;
    if (f->b.hashed > f->from) f->pause = f->vain = 0;
    ctl_bulk_keep(&f->b, &f->kept);
    ctl_bulk_free(&f->b);
    if (runs) stream_end(conn_of(f->at), f->b.stream);
    f->at->fetches--;
    f->state = F_WANT;
}

static void fetch_drop(fetch_t *f) {
    fetch_stop(f);
    ctl_bulk_kept_free(&f->kept);
    f->state = F_NONE;
}

static void fetch_pump(ctrl_subs_t *s, fetch_t *f) {
    if (f->state != F_RUN) return;
    const uint64_t before = f->b.hashed;
    const ctl_bulk_result_t r = ctl_bulk_pump(&f->b, s->now.mono);
    if (f->b.hashed != before) {
        s->moved = true;
        f->chunk_at = f->at->chunk_at = s->now.mono;
    }
    if (r == CTL_BULK_RUNNING) return;
    const uint16_t status = f->status = f->b.status;
    fetch_stop(f);
    s->moved = true;
    f->again = s->now.mono;
    if (r == CTL_BULK_COMPLETE) f->state = F_WHOLE;
    if (r != CTL_BULK_ABORTED) return;
    if (status == CTL_ST_BUSY) {                 /* later, and not gone: also when it was the server here that had no time for it */
        f->pause = longer(f->pause);
        f->again += f->pause;
    } else if ((status != CTL_ST_FAILED && status != CTL_ST_TIMEOUT) || ++f->vain >= VAIN) {
        f->state = F_GONE;
    }
}

/* Is it coming?  A manifest and a bucket have a time for that, or an octet now and then would do */
static bool fetch_comes(const ctrl_subs_t *s, const fetch_t *f) {
    return f->state == F_RUN && (f->type == REPL_OBJ_BATCH || s->now.mono - f->began < SMALL_US + f->b.d.total_len / CHUNK * CTL_SEC);
}

/* === manifests and buckets ============================================================================================================================================ */

static void small_drop(small_t *m) {
    fetch_drop(&m->f);
    obj_free(&m->in);
    free(m->mem);
    m->mem = NULL;
    m->len = m->cap = 0;
    m->right = m->whole = false;
}

static void small_start(ctrl_subs_t *s, small_t *m, peer_t *p, uint16_t type, const uint8_t id[CTL_HASH_LEN]) {
    small_drop(m);
    m->max = type == REPL_OBJ_ROOT ? KRM_ROOT_MAX : KRM_BUCKET_MAX;
    fetch_start(s, &m->f, p, type, id, OBJ_HDR + m->max, &m->in);
    if (!obj_start(&m->in, type, CHUNK)) m->f.state = F_GONE;
}

/* Room for more: memory is taken as octets come, whatever the object says of its size.  One octet more than the most, to see one that is too long */
static bool small_room(small_t *m) {
    if (m->len < m->cap) return true;
    const size_t cap = m->cap == 0 ? 4096 : m->cap * 2 < m->max + 1 ? m->cap * 2 : m->max + 1;
    uint8_t *const p = cap > m->cap ? realloc(m->mem, cap) : NULL;
    if (!p) return false;
    m->mem = p;
    m->cap = cap;
    return true;
}

static bool small_right(const small_t *m) {
    uint8_t id[KRM_ID_LEN];
    if (m->len == 0 || m->len > m->max) return false;
    return (m->f.type == REPL_OBJ_ROOT ? krm_manifest_id(m->mem, m->len, id) : krm_bucket_id(m->mem, m->len, id)) && memcmp(id, m->f.id, sizeof(id)) == 0;
}

/* 0: it is still coming; 1: it is whole, and what its id says; -1: there will be none */
static int small_go_on(ctrl_subs_t *s, small_t *m) {
    for (;;) {
        int n;
        fetch_pump(s, &m->f);
        if (m->right) {
            if (!m->whole && m->f.state == F_RUN) return 0;
            return m->whole = true;
        }
        if (m->f.state == F_NONE || m->f.state == F_GONE) return -1;
        do {
            if (!s->left) return 0;
            if (!small_room(m)) {
                n = OBJ_BAD;
                break;
            }
            const size_t room = m->cap - m->len;
            n = obj_pull(&m->in, m->mem + m->len, room < s->left ? room : s->left);
            if (n > 0) {
                m->len += (size_t)n;
                s->left -= (size_t)n;
            }
        } while (n > 0);
        if (n == OBJ_END && small_right(m)) {
            m->right = true;
            continue;                            /* (the end of the transfer can be here too) */
        }
        if (n != OBJ_DRY || m->f.state == F_WHOLE) {                     /* it is wrong, too long or cut off, or there is no memory */
            fetch_drop(&m->f);
            return -1;
        }
        if (m->f.state != F_RUN || !m->f.b.held) return 0;
    }
}

/* why it did not come */
static const char *fetch_no(const fetch_t *f) { return f->state != F_GONE && !f->pause ? "not what the id says, or cut off" : f->status == CTL_ST_TIMEOUT ? "nothing comes" : ctl_status_name(f->status); }

/* === needs ================================================================================================================================================================ */

static need_t *need_find(sub_t *x, uint32_t number) {
    for (unsigned i = 0; i < CTL_KCA_NEEDS; i++) if (x->need[i].state != N_FREE && x->need[i].number == number) return &x->need[i];
    return NULL;
}

/* A bucket of the manifest that was taken last cannot be had.  One of a manifest before that is no loss, and is not there any more as a rule */
static void part_loss(sub_t *x, const need_t *n) { x->part_lost = x->part_lost || (n->object == CTL_KCA_BUCKET && n->order > x->part_order); }

/* FREE: the server has the END or the NOT_THERE of it */
static void need_is(sub_t *x, need_t *n, int state) {
    x->open[n->object] += (state == N_OPEN) - (n->state == N_OPEN);
    x->not_there += (state == N_NOT_THERE) - (n->state == N_NOT_THERE);
    x->nneeds += (n->state == N_FREE) - (state == N_FREE);
    if (state == N_NOT_THERE) part_loss(x, n);
    n->state = state;
}

/* The first bucket that is wanted and that nobody fetches */
static need_t *need_bucket(sub_t *x, bool alone) {
    need_t *b = NULL;
    for (unsigned i = 0; x->open[CTL_KCA_BUCKET] && i < CTL_KCA_NEEDS; i++) {
        need_t *const n = &x->need[i];
        if (n->state == N_OPEN && n->object == CTL_KCA_BUCKET && n->alone == alone && (!b || n->order < b->order)) b = n;
    }
    return b;
}

/* === the object on its way to the server ======================================================================================================================================= */

static void out_start(ctrl_subs_t *s, sub_t *x, uint8_t object, const uint8_t id[CTL_KCA_ID], need_t *n, const small_t *src) {
    uint8_t *const data = x->out.data;
    x->out = (out_t){ .state = O_BEGIN, .object = object, .result = -1, .need = n, .src = src, .data = data };
    memcpy(x->out.id, id, CTL_KCA_ID);
    s->moved = true;
}

/* It will be whole, or is it already */
static bool out_whole(const out_t *o) { return o->state == O_DONE || (o->state == O_END && o->end == CTL_KCA_OK); }

/* What is left of it does not come.  The server does not know of it, or gets an END */
static void out_break(sub_t *x) {
    out_t *const o = &x->out;
    if (o->state == O_BEGIN) {
        o->state = O_NONE;
        if (o->need) need_is(x, o->need, N_NOT_THERE);
    } else if (o->state == O_OPEN) {
        o->state = O_END;
        o->end = CTL_KCA_BROKEN;
        o->full = false;
    }
}

/* What it did not give, for the administrator */
static void lacks(sub_t *x, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void lacks(sub_t *x, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(x->lacks, sizeof(x->lacks), fmt, ap);
    va_end(ap);
}

/* Something that was needed has come, and the server has read it to its end.  A zone is not the list of the ages, without which nothing is ever confirmed */
static void given(sub_t *x, uint64_t mono) {
    if (x->says.any && x->old_no != x->says.times) return in_use(x, mono);
    x->lack = 0;
    x->owed = x->nneeds > 1;                     /* (this one counts still) */
    x->shunned[x->cur] = 0;
    x->late[0] = '\0';
    in_use(x, mono);
}

/* The last word on a list of times.  After every STATE the list comes again, also after one that has crossed it: the server has said that because it has a zone now that this list was not for.  That can be a
 * list without any name too */
static void times_over(ctrl_subs_t *s, sub_t *x, int result) {
    ages_free(&x->times);
    if (result == CTL_KCA_TAKEN) {
        x->marks = x->times_no != 0 || x->out.stated;
        x->told = !x->out.left && !x->out.stated && x->times_no == x->old_no && memcmp(x->out.id, x->in_force, CTL_KCA_ID) == 0;
        x->times_pause = 0;
    } else {
        x->times_pause = x->times_pause == 0 ? ROOT_MIN : x->times_pause * 2 < PAUSE_MAX ? x->times_pause * 2 : PAUSE_MAX;
    }
    x->times_at = s->now.mono + x->times_pause;
}

/* The manifest with this id is fetched itself, and then its buckets */
static void root_whole(ctrl_subs_t *s, sub_t *x, const uint8_t id[CTL_KCA_ID]) {
    x->root_diff = false;
    x->root_is = R_COMING;
    small_start(s, &x->root, x->up[x->cur], REPL_OBJ_ROOT, id);
}

/* The last word on a manifest */
static void root_over(ctrl_subs_t *s, sub_t *x, int result) {
    if (x->root_is != R_OUT) return;
    x->root_is = R_NONE;
    if (x->out.left && result != CTL_KCA_TAKEN) return small_drop(&x->root);
    if (x->root_diff && result > CTL_KCA_TAKEN) {                        /* they do not lead there, or not from what the server has now: that says nothing about the manifest, and the present one comes whole */
        x->no_way = true;
        x->behind = 0;
        if (x->says.any && memcmp(x->says.id, x->in_force, CTL_KCA_ID) != 0) return root_whole(s, x, x->says.id);
        return small_drop(&x->root);
    }
    if (result >= 0) {                           /* REPL_HEAD asks with this id from now on: so a newer one comes at once, and this one not again and again */
        memcpy(x->base, x->out.id, CTL_KCA_ID);
        x->head_at = 0;
        x->head_pause = 0;
    }
    x->refused = result > CTL_KCA_TAKEN && (result != CTL_KCA_LATER || x->root_pause);        /* ("not now" is the trouble of this server, if it is not so again) */
    if (result > CTL_KCA_TAKEN) {
        x->root_pause = x->root_pause == 0 ? ROOT_MIN : x->root_pause * 2 < PAUSE_MAX ? x->root_pause * 2 : PAUSE_MAX;
        x->root_at = s->now.mono + x->root_pause;
        x->root_is = R_AGAIN;
        return;
    }
    if (result == CTL_KCA_TAKEN) {
        x->root_pause = 0;
        x->taken = true;
        x->part_lost = false;
        x->part_at = s->now.mono;
        x->part_order = x->orders;
    }
    small_drop(&x->root);
}

/* The last word on the object: result: that of the DONE, -1: there was none */
static void out_over(ctrl_subs_t *s, sub_t *x, int result) {
    need_t *const n = x->out.need;
    x->out.state = O_NONE;
    s->moved = true;
    if (x->gone) return;
    const bool counts = result >= 0 && !x->out.left;
    if (counts && result == CTL_KCA_TAKEN) x->quiet = 0;
    if (x->out.object == CTL_KCA_TIMES) return times_over(s, x, result);
    if (!n) return root_over(s, x, result);
    if (x->out.object == CTL_KCA_BUCKET) {
        if (result == CTL_KCA_TAKEN) x->part_at = s->now.mono;
        else part_loss(x, n);
    }
    if (counts && result == CTL_KCA_WRONG) lacks(x, "%s that is not what the id says", x->out.object == CTL_KCA_ZONE ? "a zone" : "a part of its manifest");
    else if (counts && result == CTL_KCA_MISFIT) lacks(x, "a difference from a version that this server does not have");     /* (it asks for the whole zone now) */
    else if (counts) given(x, s->now.mono);
    for (int i = 0; i < FETCHES; i++) {
        if (x->bucket_need[i] != n) continue;
        small_drop(&x->bucket[i]);
        x->bucket_need[i] = NULL;
    }
    for (int i = 0; i < FETCHES; i++) {
        if (x->many[i].one_need != n) continue;
        small_drop(&x->many[i].one);
        x->many[i].one_need = NULL;
    }
    need_is(x, n, N_FREE);
}

/* The next frame of it at b; 0: there is none now */
static size_t out_frame(ctrl_subs_t *s, sub_t *x, uint8_t *b) {
    out_t *const o = &x->out;
    const need_t *const d = o->need;
    size_t n = 0;
    if (o->state == O_BEGIN) {
        o->state = o->ended ? O_END : O_OPEN;
        o->token = ++s->token;
        const bool list = o->object == CTL_KCA_ROOT || o->object == CTL_KCA_CHANGES;
        ctl_kca_zone_t z = { .kind = o->kind, .listed = o->listed, .age = ctl_age(ages_ms(s->now.mono), o->when) };
        if (z.age == CTL_AGE_NONE && !list) z.age = CTL_AGE_MAX;          /* (zone_begin() has seen to it that it is known) */
        x->times_ms = ages_ms(s->now.mono);
        return ctl_kca_put_begin(b, o->token, x->number, d ? d->number : 0, o->object, list || o->object == CTL_KCA_ZONE ? &z : NULL, o->id, o->object == CTL_KCA_ZONE ? d->zone : NULL, d ? d->zone_len : 0);
    }
    if (o->state == O_OPEN && o->src) {
        const size_t left = o->src->len - o->at;
        n = left < CTL_KCA_DATA_MAX ? left : CTL_KCA_DATA_MAX;
        memcpy(b + CTL_KCA_HDR + 8, o->src->mem + o->at, n);
        o->at += n;
        if (left == n) o->state = O_END;
    } else if (o->state == O_OPEN && o->object == CTL_KCA_TIMES) {
        const uint8_t *last;
        size_t len;
        n = ages_write(&x->times, &x->times_pos, x->times_ms, b + CTL_KCA_HDR + 8, CTL_KCA_DATA_MAX, &last, &len);
        if (ages_end(&x->times, x->times_pos)) o->state = O_END;
    } else if (o->full || (o->state == O_END && o->end == CTL_KCA_OK)) {
        n = o->ndata;
        memcpy(b + CTL_KCA_HDR + 8, o->data, n);
        o->ndata = 0;
        o->full = false;
    }
    if (n) return ctl_kca_put_data(b, o->token, n);
    if (o->state != O_END) return 0;
    if (o->end == CTL_KCA_OK && !x->gone) o->state = O_DONE;
    else out_over(s, x, o->result);
    return ctl_kca_put_end(b, o->token, o->end);
}

static void out_done(ctrl_subs_t *s, sub_t *x, uint8_t result) {
    out_t *const o = &x->out;
    if (o->state == O_DONE) return out_over(s, x, result);
    if (x->zone_is == Z_OUT && o->object == CTL_KCA_ZONE) x->zone_is = Z_SKIP;               /* it has seen enough of it */
    o->state = O_END;
    o->end = CTL_KCA_BROKEN;
    o->full = false;
    o->result = result;
    s->moved = true;
}

/* === zones ==================================================================================================================================================================== */

/* in the order of KRM1 */
static int zone_cmp(const need_t *a, const need_t *b) {
    const int c = memcmp(a->zone, b->zone, a->zone_len < b->zone_len ? a->zone_len : b->zone_len);
    return c ? c : (a->zone_len > b->zone_len) - (a->zone_len < b->zone_len);
}
static int plan_cmp(const void *a, const void *b) {
    const need_t *const x = *(need_t *const *)a, *const y = *(need_t *const *)b;
    const int c = zone_cmp(x, y);
    return c ? c : (x->order > y->order) - (x->order < y->order);
}

/* Nothing more comes of the plan.  there: what is left of it is asked for again; else the server hears that it is not there */
static void plan_end(ctrl_subs_t *s, sub_t *x, bool there) {
    ask_drop(&x->plan);
    ask_drop(&x->again);
    fetch_drop(&x->batch);
    batch_free(&x->zones);
    for (unsigned i = 0; i < x->nplanned; i++) if (x->planned[i]) need_is(x, x->planned[i], there ? N_OPEN : N_NOT_THERE);
    x->nplanned = 0;
    s->moved = true;
}

/* REPL_PLAN with the zones that are planned */
static bool plan_send(ctrl_subs_t *s, sub_t *x, ask_t *a, unsigned m, uint64_t time) {
    static uint8_t t[CTL_RPC_REQ_MAX];
    size_t n = 0, front;
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_FEED, x->feed, strlen(x->feed));
    front = n += CTL_TLV_HDR;
    for (unsigned i = 0; i < m; i++) {
        const need_t *const d = x->planned[i];
        memcpy(t + n, d->zone, d->zone_len);
        memcpy(t + n + d->zone_len, d->want, CTL_KCA_ID);
        memcpy(t + n + d->zone_len + CTL_KCA_ID, d->has, CTL_KCA_ID);
        n += d->zone_len + 2u * CTL_KCA_ID;
    }
    ctl_put16(t + front - CTL_TLV_HDR, CTL_T_ZONES);
    ctl_put32(t + front - 4, (uint32_t)(n - front));
    return ask(s, a, x->up[x->cur], CTL_OP_REPL_PLAN, t, n, time);
}

static void plan_ask(ctrl_subs_t *s, sub_t *x) {
    size_t n = 0;
    unsigned k = 0, m = 0;
    for (unsigned i = 0; i < CTL_KCA_NEEDS; i++) if (x->need[i].state == N_OPEN && x->need[i].object == CTL_KCA_ZONE) x->planned[k++] = &x->need[i];
    qsort(x->planned, k, sizeof(x->planned[0]), plan_cmp);
    for (unsigned i = 0; i < k; i++) {
        need_t *const d = x->planned[i];
        if (m && zone_cmp(x->planned[m - 1], d) == 0) continue;          /* (another need for the same zone: the next plan) */
        if (n + d->zone_len + 2 * CTL_KCA_ID > PLAN_ENTRIES) break;
        n += d->zone_len + 2u * CTL_KCA_ID;
        x->listed[m] = false;
        x->planned[m++] = d;
    }
    if (!plan_send(s, x, &x->plan, m, PLAN_US)) {
        x->plan_pause = longer(x->plan_pause);
        x->plan_at = s->now.mono + x->plan_pause;
        return;
    }
    x->nplanned = m;
    x->again_at = s->now.mono + LACK_US;
    x->again_pause = 0;
    for (unsigned i = 0; i < m; i++) need_is(x, x->planned[i], N_TAKEN);
}

/* From `at` on: the place of this zone in the plan; nplanned: it is not there */
static unsigned plan_place(const sub_t *x, unsigned at, const uint8_t *zone, size_t len) {
    while (at < x->nplanned && !(x->planned[at] && x->planned[at]->zone_len == len && memcmp(x->planned[at]->zone, zone, len) == 0)) at++;
    return at;
}

/* What the upstream says that is in the batch: zones of the plan, in its order, with their ids, and how old these versions are.  That counts from the moment of the question; and where all zones
 * begin at the upstream the version that it has is the present one */
static bool plan_list(sub_t *x, const uint8_t *p, size_t len, uint64_t asked) {
    unsigned at = 0;
    const uint32_t least = x->says.any && x->says.age == 0 ? 0 : CTL_AGE_NONE;
    x->plan_aged = true;
    for (size_t i = 0, l; i < len; i += l + CTL_KCA_ID + 4) {
        for (l = 0; i + l < len && l < CTL_KCA_NAME_MAX && p[i + l]; l += 1u + p[i + l]) { }
        l++;
        if (i + l + CTL_KCA_ID + 4 > len || (at = plan_place(x, at, p + i, l)) == x->nplanned) return false;
        const uint32_t age = ctl_get32(p + i + l + CTL_KCA_ID);
        x->listed[at] = true;
        x->planned_when[at] = ctl_when(ages_ms(asked), age == CTL_AGE_NONE ? least : age);
        x->plan_aged = x->plan_aged && x->planned_when[at] != CTL_WHEN_NEVER;
        memcpy(x->planned_id[at++], p + i + l, CTL_KCA_ID);
    }
    return len > 0;
}

/* The answer to the plan: 1, and *a is where it came; 0: not yet; -1: there is none.  After LACK_US it is asked for a second time, beside the first one: an upstream that packs a large zone
 * throws its work away when nobody waits any more, and says BUSY meanwhile; one that has lost the first one answers the second */
static int plan_answer(ctrl_subs_t *s, sub_t *x, ask_t **a, ctl_env_t *e, const uint8_t **body) {
    int r = answer(s, *a = &x->plan, e, body);
    if (r != 0) return r;
    if (!x->again.at) {
        if (!due(s, x->again_at) || plan_send(s, x, &x->again, x->nplanned, LACK_US)) return 0;
    } else {
        r = answer(s, *a = &x->again, e, body);
        if (r == 0 || (r > 0 && e->status != CTL_ST_BUSY)) return r;
        if (r > 0) answer_done(&x->again, e);
    }
    x->again_pause = longer(x->again_pause);
    x->again_at = s->now.mono + x->again_pause;
    return 0;
}
static void plan_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    ctl_tlv_t batch, zones;
    ask_t *a;
    const int r = x->plan.at ? plan_answer(s, x, &a, &e, &body) : 0;
    if (r == 0) return;
    if (r < 0) {
        lacks(x, "zones: nothing comes");
        return plan_end(s, x, false);
    }
    const bool busy = e.status == CTL_ST_BUSY;   /* later, and not gone */
    const bool none = e.status == CTL_ST_OK && !ctl_tlv_find(body, e.body_len, CTL_T_BATCH, &batch);
    const bool some = e.status == CTL_ST_OK && !none && ctl_tlv_find(body, e.body_len, CTL_T_ZONES, &zones) && plan_list(x, zones.val, zones.len, a->since);
    if (some) fetch_start(s, &x->batch, x->plan.at, REPL_OBJ_BATCH, batch.val, BATCH_MAX, &x->zones.in);
    if (!some) lacks(x, "zones: %s", e.status == CTL_ST_OK ? "it does not have one, or cannot read it" : ctl_status_name(e.status));
    answer_done(a, &e);
    ask_drop(&x->plan);
    ask_drop(&x->again);
    x->plan_pause = busy ? longer(x->plan_pause) : 0;
    x->plan_at = s->now.mono + x->plan_pause;
    x->batch_over = x->batch_gave = false;
    x->batch_at = 0;
    if (none) {                                  /* nothing of what it took from the plan, and it always takes the first one: the others may only have found no room beside that */
        need_is(x, x->planned[0], N_NOT_THERE);
        x->planned[0] = NULL;
        return plan_end(s, x, true);
    }
    if (!some || !batch_start(&x->zones, s->c, CHUNK)) plan_end(s, x, busy);
}

/* Nothing more comes out of the batch.  When it had something, what is left is asked for again at once; else the server is told, which waits before it tries again */
static void batch_end(ctrl_subs_t *s, sub_t *x) {
    if (x->zone_is == Z_OUT) out_break(x);
    x->zone_is = Z_NONE;
    plan_end(s, x, x->batch_gave);
}

/* No manifest from before this moment may take the place of what is here */
static ctl_when_t here(const sub_t *x) { return ctl_when_later(x->have, x->reach); }

/* It is known how old each zone of the manifest in force is */
static bool ages_ready(const sub_t *x) { return x->sure && x->when != CTL_WHEN_NEVER && x->old_no == x->says.times; }

/* A zone begins in the batch.  It has the age that came with it; the word on the manifest in force counts too, when it is the version of that one.  Without both nobody knows how old it is, and it
 * waits for the next manifest.  false: it is none of the plan, or not in its order, or a difference from a version that the plan has not named */
static bool zone_begin(ctrl_subs_t *s, sub_t *x, const uint8_t *zone, size_t len, uint8_t kind) {
    const unsigned i = plan_place(x, x->batch_at, zone, len);
    if (i == x->nplanned || (kind == CTL_KCA_KRD1 && ctl_is_zero(x->planned[i]->has, CTL_KCA_ID))) return false;
    x->batch_at = i + 1;
    x->skipped = 0;
    x->zone_is = Z_SKIP;
    if (!x->listed[i]) return true;              /* (it could not be read to its end there) */
    need_t *const d = x->planned[i];
    ctl_when_t when = x->when;
    const bool old = ages_find(&x->old, zone, len, &when);
    if (!ages_ready(x) || memcmp(d->want, x->planned_id[i], CTL_KCA_ID) != 0 || memcmp(d->of, x->in_force, CTL_KCA_ID) != 0) when = CTL_WHEN_NEVER;
    /* (a zone can be known to be younger than the manifest here.  It is not said to be: after a start the server takes no manifest from before the newest of its zones, and that could be every one that
     * there still is.  The next FRESH says how young it is) */
    when = ctl_when_later(when, ctl_when_most(x->planned_when[i], here(x)));
    if (when == CTL_WHEN_NEVER) {
        need_is(x, d, N_NOT_THERE);
        x->planned[i] = NULL;
        return true;
    }
    x->zone_is = Z_OUT;
    out_start(s, x, CTL_KCA_ZONE, x->planned_id[i], d, NULL);
    x->out.kind = kind;
    x->out.when = when;
    x->out.listed = old;
    x->planned[i] = NULL;
    return x->batch_gave = true;
}

static void zone_end(ctrl_subs_t *s, sub_t *x) {
    out_t *const o = &x->out;
    const uint8_t *id;
    if (x->zone_is == Z_OUT) {
        o->end = batch_tail(&x->zones, &id) && memcmp(id, o->id, CTL_KCA_ID) == 0 ? CTL_KCA_OK : CTL_KCA_BROKEN;
        if (o->state == O_OPEN) o->state = O_END;
        else o->ended = true;
    }
    x->zone_is = Z_NONE;
    s->moved = true;
}

/* The next piece of the batch.  0: not now; 1: go on; -1: it is of no use any more */
static int batch_piece(ctrl_subs_t *s, sub_t *x) {
    out_t *const o = &x->out;
    static uint8_t rest[CHUNK];                  /* what nobody wants */
    const bool skip = x->zone_is != Z_OUT;
    size_t n = 0;
    if (!s->left || (x->zone_is == Z_NONE && (o->state != O_NONE || x->root_is == R_READY || !(x->plan_aged || ages_ready(x)))) || (!skip && o->full)) return 0;
    switch (batch_next(&x->zones, skip ? rest : o->data + o->ndata, skip ? CHUNK : CHUNK - o->ndata, &n, x->batch.id)) {
        case BATCH_ZONE: return zone_begin(s, x, x->zones.b, n, x->zones.kind) ? 1 : -1;
        case BATCH_TAIL: zone_end(s, x); return 1;
        case BATCH_END: x->batch_over = true; return 0;
        case BATCH_DRY: return x->batch.state == F_WHOLE ? -1 : 0;       /* it is cut off, or more has to come */
        case BATCH_DATA: break;
        default: return -1;
    }
    s->left -= n + PIECE_COST < s->left ? n + PIECE_COST : s->left;
    if (skip) return (x->skipped += n) > SKIP_MAX ? -1 : 1;
    o->ndata += n;
    o->full = o->ndata == CHUNK;
    return 1;
}

static void batch_go_on(ctrl_subs_t *s, sub_t *x) {
    while (x->batch.state != F_NONE) {
        int r = 1;
        fetch_pump(s, &x->batch);
        if (x->batch_over && x->batch.state == F_RUN) return;            /* (what is left is the word that it was right) */
        if (x->batch.pause || x->batch.state == F_GONE) lacks(x, "zones: %s", fetch_no(&x->batch));
        if (x->batch_over || x->batch.state == F_GONE) return batch_end(s, x);
        while (r > 0) r = batch_piece(s, x);
        if (r < 0) {
            lacks(x, "zones: not what the id says, or cut off");
            return batch_end(s, x);
        }
        if (!x->batch_over && !(x->batch.state == F_RUN && x->batch.b.held && obj_room(&x->zones.in))) return;
    }
}

/* Nothing more is read of this answer, or there was none.  Those that are left are wanted as before; alone: one by one */
static void many_end(ctrl_subs_t *s, sub_t *x, many_t *m, bool alone) {
    ask_drop(&m->ask);
    for (; m->at < m->n; m->at++) {
        m->need[m->at]->alone = alone;
        need_is(x, m->need[m->at], N_OPEN);
    }
    free(m->mem);
    m->mem = NULL;
    m->n = m->at = 0;
    s->moved = true;
}

static void many_ask(ctrl_subs_t *s, sub_t *x) {
    uint8_t t[2 * CTL_TLV_HDR + CTL_NAME_LEN + BUCKETS * CTL_KCA_ID];
    size_t n = 0, front;
    many_t *m = x->many;
    need_t *d;
    while (m->ask.at || m->mem) m++;             /* (there is one: wants()) */
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_FEED, x->feed, strlen(x->feed));
    front = n += CTL_TLV_HDR;
    for (m->n = m->at = 0; m->n < BUCKETS && (d = need_bucket(x, false)); n += CTL_KCA_ID) {
        memcpy(t + n, d->want, CTL_KCA_ID);
        need_is(x, d, N_TAKEN);
        m->need[m->n++] = d;
    }
    ctl_put16(t + front - CTL_TLV_HDR, CTL_T_BUCKETS);
    ctl_put32(t + front - 4, (uint32_t)(n - front));
    if (ask(s, &m->ask, x->up[x->cur], CTL_OP_REPL_BUCKETS, t, n, SMALL_US)) return;
    many_end(s, x, m, false);
    x->many_pause = longer(x->many_pause);
    x->many_at = s->now.mono + x->many_pause;
}

/* The answer is here, or there is none: BUSY means later.  With anything else, and with one that has nothing in it, each of them is asked for by itself, and that says what is wrong */
static void many_came(ctrl_subs_t *s, sub_t *x, many_t *m) {
    ctl_env_t e;
    const uint8_t *body;
    ctl_tlv_t t;
    peer_t *const p = m->ask.at;
    const int r = answer(s, &m->ask, &e, &body);
    if (r == 0) return;
    const bool busy = r > 0 && e.status == CTL_ST_BUSY;
    x->many_pause = busy ? longer(x->many_pause) : 0;
    x->many_at = s->now.mono + x->many_pause;
    if (r > 0 && e.status == CTL_ST_OK && ctl_tlv_find(body, e.body_len, CTL_T_BUCKETS, &t) && t.len >= 4 && (m->mem = malloc(t.len)) != NULL) {
        memcpy(m->mem, t.val, m->len = t.len);
        m->off = 0;
        m->came = p->chunk_at = s->now.mono;
    }
    if (busy) lacks(x, "a part of its manifest: busy");
    if (r > 0) answer_done(&m->ask, &e);
    if (!m->mem) many_end(s, x, m, !busy);
}

/* The next one of the answer: only one that has the id that is wanted, which is that of the root, is used.  false: there is none any more */
static bool many_next(sub_t *x, many_t *m) {
    uint8_t id[KRM_ID_LEN];
    while (m->at < m->n && m->len - m->off >= 4) {
        need_t *const d = m->need[m->at];
        const uint8_t *const p = m->mem + m->off + 4;
        const size_t len = ctl_get32(p - 4);
        if (len > m->len - m->off - 4) return false;
        m->off += 4 + len;
        m->at++;
        if (len && len <= KRM_BUCKET_MAX && krm_bucket_id(p, len, id) && memcmp(id, d->want, sizeof(id)) == 0 && (m->one.mem = malloc(len)) != NULL) {
            memcpy(m->one.mem, p, m->one.len = m->one.cap = len);
            m->one_need = d;
            return true;
        }
        d->alone = true;                         /* it is not in an answer, or not what the id says */
        need_is(x, d, N_OPEN);
    }
    return false;
}

static void many_go_on(ctrl_subs_t *s, sub_t *x) {
    for (int i = 0; i < FETCHES; i++) {
        many_t *const m = &x->many[i];
        if (m->ask.at) many_came(s, x, m);
        if (m->mem && !m->one_need && !many_next(x, m)) many_end(s, x, m, m->at == 0);
        if (m->one_need && x->out.state == O_NONE && x->root_is != R_READY) out_start(s, x, CTL_KCA_BUCKET, m->one_need->want, m->one_need, &m->one);
    }
}

static void buckets_go_on(ctrl_subs_t *s, sub_t *x) {
    for (int i = 0; i < FETCHES; i++) {
        small_t *const m = &x->bucket[i];
        need_t *n = x->bucket_need[i];
        if (!n && x->takes && (n = need_bucket(x, true))) {
            x->bucket_need[i] = n;
            need_is(x, n, N_TAKEN);
            small_start(s, m, x->up[x->cur], REPL_OBJ_BUCKET, n->want);
        }
        if (!n) continue;
        const int r = small_go_on(s, m);
        if (r > 0 && x->out.state == O_NONE && x->root_is != R_READY) out_start(s, x, CTL_KCA_BUCKET, m->f.id, n, m);
        if (r < 0 || m->f.pause) lacks(x, "a part of its manifest: %s", fetch_no(&m->f));
        if (r >= 0) continue;
        small_drop(m);
        x->bucket_need[i] = NULL;
        need_is(x, n, N_NOT_THERE);
        s->moved = true;
    }
}

/* === manifests ==================================================================================================================================================================== */

/* The answer was no news and came before its time: not again at once */
static void head_vain(ctrl_subs_t *s, sub_t *x) {
    x->head_pause = longer(x->head_pause);
    if (x->head_pause > WAIT_US) x->head_pause = WAIT_US;
    x->head_at = s->now.mono + x->head_pause;
}

/* REPL_CHANGES from the manifest in force */
static bool changes_send(ctrl_subs_t *s, ask_t *a, peer_t *p, const sub_t *x) {
    uint8_t t[2 * CTL_TLV_HDR + CTL_NAME_LEN + CTL_KCA_ID];
    size_t n = 0;
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_FEED, x->feed, strlen(x->feed));
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, x->in_force, CTL_KCA_ID);
    return ask(s, a, p, CTL_OP_REPL_CHANGES, t, n, ANSWER_US);
}
/* What has changed since the manifest that is in force here: that is much less than a root and its buckets, as a rule.  id: the one that the upstream has named; NULL: none, it is the next step.
 * false: there is none in force, or it cannot be asked */
static bool changes_ask(ctrl_subs_t *s, sub_t *x, const uint8_t *id) {
    if (x->no_way || ctl_is_zero(x->in_force, CTL_KCA_ID)) return false;
    if (id) memcpy(x->root_id, id, CTL_KCA_ID);
    else memset(x->root_id, 0, CTL_KCA_ID);
    memcpy(x->root_from, x->in_force, CTL_KCA_ID);
    if (!changes_send(s, &x->changes, x->up[x->cur], x)) return false;
    x->root_is = R_ASKED;
    return true;
}

/* The upstream has another manifest than the one of the question */
static void root_new(ctrl_subs_t *s, sub_t *x, const uint8_t id[CTL_KCA_ID]) {
    x->head_at = 0;
    if (x->root_is == R_AGAIN && memcmp(x->root.f.id, id, CTL_KCA_ID) == 0) {                /* the server has said that it is ready to try it again */
        x->root_is = R_READY;
        return;
    }
    x->root_pause = 0;
    if (!changes_ask(s, x, id)) root_whole(s, x, id);
}

/* REPL_HEAD: the feed, the manifest that is known, and how long it may wait */
static bool head_ask(ctrl_subs_t *s, ask_t *a, peer_t *p, const sub_t *x, const uint8_t id[CTL_KCA_ID], uint32_t ms) {
    uint8_t t[3 * CTL_TLV_HDR + CTL_NAME_LEN + CTL_KCA_ID + 4];
    size_t n = 0;
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_FEED, x->feed, strlen(x->feed));
    if (!ctl_is_zero(id, CTL_KCA_ID)) (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, CTL_KCA_ID);
    (void)ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_WAIT, ms);
    return ask(s, a, p, CTL_OP_REPL_HEAD, t, n, ms * CTL_MSEC + ANSWER_US);
}

/* An upstream lets six of them wait.  With n > 6 feeds from one they take turns, and each is asked for about once in WAIT_US.  The times are such that a place becomes free every
 * WAIT_US / n at the latest, also when the news of a feed have ended a wait: this one ends in the first gap that is longer */
static uint64_t head_time(const ctrl_subs_t *s, const peer_t *p) {
    uint64_t end = s->now.mono, step;
    unsigned n = 0;
    for (unsigned i = 0; i < s->nsub; i++) n += !s->sub[i]->gone && s->sub[i]->up[s->sub[i]->cur] == p;
    if (n <= HEADS) return WAIT_US;
    step = WAIT_US / n;
    for (;;) {
        uint64_t next = UINT64_MAX;              /* the end that comes after `end` */
        for (unsigned i = 0; i < s->nsub; i++) {
            const sub_t *const x = s->sub[i];
            const uint64_t t = x->head.since + x->head_wait;
            if (x->head.at == p && t > end && t < next) next = t;
        }
        if (next - end > step) return end + step - s->now.mono;
        end = next;
    }
}

static void head_begin(ctrl_subs_t *s, sub_t *x) {
    peer_t *const p = x->up[x->cur];
    static const uint8_t none[CTL_KCA_ID];
    const uint32_t ms = (uint32_t)(head_time(s, p) / CTL_MSEC);
    x->head_wait = ms * CTL_MSEC;
    memcpy(x->head_id, x->base, CTL_KCA_ID);
    /* One that was not used before is not told what is here: so it says at once what it has, also when that is the same, and one that has nothing yet answers when it has.  Nor is one from which there
     * is no way by changes: it keeps the manifest that it names then, until that is here whole */
    if (!head_ask(s, &x->head, p, x, !x->takes || x->no_way ? none : x->base, ms)) head_vain(s, x);
}

/* The answer to a REPL_HEAD that was asked at `asked` and has waited there; the age counts from the end of that.  false: there is no manifest in it.  Zeros are no id: they mean that nothing is known, and so does an age that is none */
static bool head_says(const ctl_env_t *e, const uint8_t *body, uint64_t asked, uint64_t mono, says_t *y) {
    ctl_tlv_t t;
    const uint64_t waited = ctl_tlv_find(body, e->body_len, CTL_T_WAIT, &t) ? ctl_get32(t.val) * CTL_MSEC : 0;
    const uint64_t at = waited < mono - asked ? asked + waited : mono;
    *y = (says_t){ .any = false };
    if (e->status != CTL_ST_OK || !ctl_tlv_find(body, e->body_len, CTL_T_MANIFEST, &t) || ctl_is_zero(t.val, CTL_KCA_ID)) return false;
    memcpy(y->id, t.val, CTL_KCA_ID);
    y->age = ctl_tlv_find(body, e->body_len, CTL_T_AGE, &t) ? ctl_get32(t.val) : 0;
    y->at = ages_ms(at);
    y->when = ctl_when(y->at, y->age);
    y->times = ctl_tlv_find(body, e->body_len, CTL_T_TIMES, &t) ? ctl_get64(t.val) : 0;
    return y->any = y->age != CTL_AGE_NONE;
}

/* Is the manifest that REPL_HEAD has named later than the last step?  When it was asked before that, the step can have led past it: then the moments say it */
static bool goal_known(const sub_t *x) { return x->named.any && (x->goal_later || ctl_when_after(x->named.when, x->part.when, CTL_WHEN_SLACK)); }

/* May this manifest take the place of what is here (13.5)?  using: it is that of the upstream in use, which is only not to go back: what it said before can be a little older than what is here.
 * What is here can be a step on the way to a manifest that is known.  Whoever has that one has what is missing, whenever it was confirmed, and also when it has never had the one of the step: a relay
 * takes several changes of the origin at once */
static bool head_takes(const sub_t *x, const says_t *y, bool using) {
    const bool bare = ctl_is_zero(x->in_force, CTL_KCA_ID);
    if (y->any && x->part.any && memcmp(x->part.id, x->in_force, CTL_KCA_ID) == 0 && goal_known(x) && memcmp(y->id, x->named.id, CTL_KCA_ID) == 0) return true;
    const bool same = bare ? !ctl_is_zero(x->had, CTL_KCA_HAD) && memcmp(y->id, x->had, CTL_KCA_HAD) == 0 : memcmp(y->id, x->in_force, CTL_KCA_ID) == 0;       /* (after a start too: its zones are here, or are missing) */
    return ctl_when_takes(y->at, y->age, same, bare || using, using ? ctl_when_most(here(x), x->said) : here(x));
}

/* The moments of two servers can seem to be 3 s apart and be the same, or the other way round.  In that room the changes say which of two manifests is the later one: when those of this upstream lead
 * from the one in force to another one, it had that too, and has gone on.  Further back than that they are not asked: a feed can be again as it was before */
static bool head_may_lead(const sub_t *x, const says_t *y) {
    return y->any && !ctl_is_zero(x->in_force, CTL_KCA_ID) && memcmp(y->id, x->in_force, CTL_KCA_ID) != 0 && ctl_when_takes(y->at, y->age, false, true, here(x));
}

/* ... of one of the others, while there is one in use.  Its other manifest only by that rule.  The same one, which can bring nothing back: when it was not confirmed much earlier than here, or its
 * server has lost the one where the zones begin; but while the one in use has lost that too, only when it knows more, or everybody would go round and round */
static bool other_takes(const sub_t *x, unsigned k, const says_t *y) {
    if (!head_takes(x, y, false)) return false;
    if (y->age && !ctl_when_after(y->when, x->lost[k], CTL_WHEN_SLACK)) return false;            /* (it still hears of nothing) */
    return y->age == 0 || ctl_when_after(y->when, here(x), x->still ? CTL_WHEN_SLACK : -(int64_t)(STILL_US / CTL_MSEC));
}

/* what an answer to REPL_HEAD says in place of a manifest */
static const char *head_no(uint16_t status) {
    switch (status) {
        case CTL_ST_OK: return "it has no whole manifest of this feed yet";
        case CTL_ST_NOT_FOUND: return "it has no feed of this name for this server";
        case CTL_ST_DENIED: return "this server does not have the right bulk-get there";
        default: return ctl_status_name(status);
    }
}

/* The list is not that of an answer any more, or is not needed */
static void ages_drop(sub_t *x) {
    ask_drop(&x->expire);
    ages_free(&x->page);
    ages_free(&x->old);
    x->page_no = x->old_no = 0;
    x->old_at = x->old_pause = x->old_since = 0;
}

/* The next page of the list with the number of the last answer */
static bool ages_ask(ctrl_subs_t *s, sub_t *x) {
    uint8_t t[3 * CTL_TLV_HDR + CTL_NAME_LEN + 8 + AGES_NAME_MAX], no[8];
    size_t n = 0, len;
    ctl_put64(no, x->page_no);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_FEED, x->feed, strlen(x->feed));
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_TIMES, no, 8);
    if (x->page.n) {
        const uint8_t *const last = ages_last(&x->page, &len);
        (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_CURSOR, last, len);
    }
    return conn_of(x->up[x->cur]) && ask(s, &x->expire, x->up[x->cur], CTL_OP_REPL_EXPIRE, t, n, ANSWER_US);
}

/* 1: the list is whole; 0: there is more; -1: it cannot be had; -2: it is too large */
static int ages_page(sub_t *x, const ctl_env_t *e, const uint8_t *body, uint64_t asked) {
    ctl_tlv_t no, z, last;
    size_t len;
    if (e->status != CTL_ST_OK) return -1;
    if (!ctl_tlv_find(body, e->body_len, CTL_T_TIMES, &no) || ctl_get64(no.val) != x->page_no || !ctl_tlv_find(body, e->body_len, CTL_T_ENTRIES, &z)) return -1;
    if (ages_read(&x->page, z.val, z.len, ages_ms(asked)) != 1) return -1;
    if (ages_octets(&x->page) > AGES_MOST) return -2;
    if (!ctl_tlv_find(body, e->body_len, CTL_T_CURSOR, &last)) return 1;
    if (z.len == 0) return -1;
    const uint8_t *const p = ages_last(&x->page, &len);
    return last.len == len && memcmp(last.val, p, len) == 0 ? 0 : -1;
}

/* The list that belongs to the last answer.  Until it is here nothing is confirmed, and no zone is given to the server, because it would not know how old it is */
static void ages_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    if (!x->takes || !x->says.any || x->old_no == x->says.times) return;
    if (x->says.times == 0) {
        ages_drop(x);
        x->told = false;
        s->moved = true;
        return;
    }
    if (!x->owed) x->lack = 0;                   /* it is something that is needed, as a zone */
    x->owed = true;
    if (x->page_no != x->says.times) {           /* (the list before it is of no use any more, and would only take memory) */
        ask_drop(&x->expire);
        ages_free(&x->page);
        ages_free(&x->old);
        x->old_no = 0;
        x->page_no = x->says.times;
        x->old_at = x->old_pause = 0;
    }
    if (!x->old_since) x->old_since = s->now.mono;
    if (!x->expire.at) {
        if (due(s, x->old_at) && !ages_ask(s, x) && conn_of(x->up[x->cur])) x->old_at = s->now.mono + CTL_SEC;
        return;
    }
    const uint64_t asked = x->expire.since;
    int r = answer(s, &x->expire, &e, &body);
    if (r == 0) return;
    const bool some = r > 0;
    r = some ? ages_page(x, &e, body, asked) : -1;
    if (r == -2) lacks(x, "the ages of its zones: the list has more than %u MiB", AGES_MOST >> 20);
    else if (r < 0) lacks(x, "the ages of its zones: %s", !some ? "nothing comes" : e.status == CTL_ST_OK ? "what comes is no list of them" : ctl_status_name(e.status));
    if (some) answer_done(&x->expire, &e);
    if (r >= 0) {                                /* (as a manifest: a list that comes in drops is none, nor is one that breaks off again and again) */
        x->quiet = 0;
        if (r > 0 || s->now.mono - x->old_since < SMALL_US + x->page.np / 4 * CTL_SEC) x->lack = 0;
        else lacks(x, "the ages of its zones: they come too slowly");
        x->old_pause = 0;
        s->moved = true;
    } else {
        ages_free(&x->page);
        x->old_pause = longer(x->old_pause);
        x->old_at = s->now.mono + x->old_pause;
    }
    if (r <= 0) return;
    ages_free(&x->old);
    x->old = x->page;
    x->old_no = x->page_no;
    x->page = (ages_t){ .n = 0 };
    x->page_no = 0;
    x->old_since = 0;
    x->told = false;
    x->owed = x->nneeds > 0;
}

/* The server gets the list, and then the word that its zones are the present ones, as soon as the manifest of the last answer is in force there */
static void fresh_go_on(ctrl_subs_t *s, sub_t *x) {
    if (!x->takes || !x->says.any || x->confirmed || x->old_no != x->says.times || memcmp(x->says.id, x->in_force, CTL_KCA_ID) != 0) return;
    if (!x->told && (x->old_no || x->marks)) {
        if (x->out.state != O_NONE || x->root_is == R_READY || !due(s, x->times_at)) return;
        if (!ages_copy(&x->old, &x->times)) {
            x->times_at = s->now.mono + CTL_SEC;
            return;
        }
        x->times_pos = (ages_at_t){ 0, 0 };
        x->times_no = x->old_no;
        out_start(s, x, CTL_KCA_TIMES, x->in_force, NULL, NULL);
        return;
    }
    x->confirmed = x->fresh = true;
    memcpy(x->own, x->in_force, CTL_KCA_ID);
    x->times_pause = 0;
    memcpy(x->fresh_id, x->says.id, CTL_KCA_ID);
    x->fresh_when = x->when = x->sure ? ctl_when_later(x->when, x->says.when) : x->says.when;        /* (both are of this manifest) */
    x->sure = true;
    x->have = ctl_when_later(x->have, x->says.when);
    s->moved = true;
}

static void peers_match(ctrl_subs_t *s);
static bool answer_open(const sub_t *x);
static bool parts_come(ctrl_subs_t *s, const sub_t *x);
static void front_end(sub_t *x);
static void use(ctrl_subs_t *s, sub_t *x, unsigned k);
static unsigned next_up(const ctrl_subs_t *s, const sub_t *x, bool heard);

/* What it has is older than what is here.  Another one that is not known to be like that is tried at once; else this one is asked again, and left after a minute.  When it was in use until now,
 * nothing more of what it has is taken: it can have begun again with an older state */
static void head_older(ctrl_subs_t *s, sub_t *x) {
    static const char WHY[] = "it has an older state than this server";
    const bool used = x->takes;
    trouble(x, WHY);
    x->silent[x->cur] = s->now.mono + FRONT_US;
    const unsigned k = next_up(s, x, true), was = x->cur;
    s->moved = true;
    if (k != was || used) use(s, x, k);
    if (k != was) return;
    trouble(x, WHY);
    head_vain(s, x);
}

/* The time that the upstream in use says of its zones goes on, or it does not: then it has lost the server where they begin, or somebody between them has.  It gives its list all the same, and
 * would do so until every zone here has expired.  So the others are asked, those behind it too, and the first one that knows more is used.  While there is none everything stays as it is: to
 * change between servers that have all lost the same one helps nobody */
static void still_look(ctrl_subs_t *s, sub_t *x, const says_t *y, bool first) {
    if (first || y->age == 0 || ctl_when_after(y->when, x->went, CTL_WHEN_SLACK)) {
        x->went = y->when;
        x->went_at = s->now.mono;
        if (!x->still) return;
        front_end(x);
        x->still = false;
    } else if (!x->still && s->now.mono - x->went_at >= STILL_US - CTL_SEC) {         /* (the fourth answer is a moment before it) */
        front_end(x);
        x->still = true;
        x->front_at = s->now.mono;
    } else {
        return;
    }
    s->moved = true;
    peers_match(s);
}

/* Not at the end yet: it is said when that lasts, and then how far it is */
static void behind_look(const ctrl_subs_t *s, sub_t *x) {
    const uint64_t mono = s->now.mono;
    if (!x->behind) {
        x->behind_since = x->behind_said = 0;
        x->slow[0] = '\0';
        return;
    }
    if (!x->behind_since) x->behind_since = mono;
    if (mono - x->behind_since < SAY_US || (x->behind_said && mono - x->behind_said < SAY_US)) return;
    x->behind_said = mono;
    snprintf(x->slow, sizeof(x->slow), "in use, and behind: %u changes are still to come", (unsigned)x->behind);
}

/* The end of the steps, when it was not known: when this upstream is gone, any other one that has it can be used */
static void goal_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    says_t y;
    if (!x->goal.at) return;
    const uint64_t since = x->goal.since;
    if (answer(s, &x->goal, &e, &body) <= 0) return;
    if (head_says(&e, body, since, s->now.mono, &y)) {
        x->named = y;
        x->goal_later = true;
    }
    answer_done(&x->goal, &e);
}

/* What has changed since the manifest in force: a step to a later one, whether that is the one that was named, one before it or one behind it, and it goes to the server as one object.  Of a step in
 * the changes of one server nothing is older than before, so no age is compared for it, and it confirms nothing.  But an answer that ends at the present manifest says so, and how old that is, as one
 * to REPL_HEAD does.  With everything else there is no way by changes: the present manifest comes itself */
static void changes_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    ctl_tlv_t to, zones, left;
    says_t y;
    if (!x->changes.at) return;
    const uint64_t since = x->changes.since;
    const int r = answer(s, &x->changes, &e, &body);
    if (r == 0) return;
    const bool any = r > 0 && e.status == CTL_ST_OK && ctl_tlv_find(body, e.body_len, CTL_T_MANIFEST, &to) && !ctl_is_zero(to.val, CTL_KCA_ID) && ctl_tlv_find(body, e.body_len, CTL_T_ZONES, &zones);
    const uint32_t behind = any && ctl_tlv_find(body, e.body_len, CTL_T_LEFT, &left) ? ctl_get32(left.val) : 0;
    const bool aged = any && head_says(&e, body, since, s->now.mono, &y), end = aged && !behind, stays = any && memcmp(to.val, x->root_from, CTL_KCA_ID) == 0;
    x->root_is = R_NONE;
    if (x->leads) {
        x->leads = false;
        if (!any || stays || zones.len == 0) {
            if (r > 0) answer_done(&x->changes, &e);
            return head_older(s, x);
        }
        x->takes = true;                         /* it is used, with what it has said before the question: the changes are the first step */
        x->said = x->leads_to.when;
        still_look(s, x, &x->leads_to, true);
    }
    if (end && !head_takes(x, &y, true)) {
        answer_done(&x->changes, &e);
        return head_older(s, x);
    }
    /* (a feed can be again as it was.  An upstream that has seen it only the first time finds the manifest in force there in its changes, and they lead through all that came after it: back, and forward
     * again.  Such a step is older than what is here, or nobody knows how old it is.  One to the end has been looked at above) */
    const bool own = memcmp(x->root_from, x->own, CTL_KCA_ID) == 0;
    const bool back = any && behind && !(aged && ctl_when_after(y.when, here(x), own ? -CTL_WHEN_SLACK - 1 : CTL_WHEN_SLACK));
    uint8_t *const mem = any && !stays && !back && zones.len > 0 ? malloc(CTL_KCA_ID + zones.len) : NULL;
    if (mem) {
        small_drop(&x->root);
        memcpy(mem, x->root_from, CTL_KCA_ID);
        memcpy(mem + CTL_KCA_ID, zones.val, zones.len);
        x->root.mem = mem;
        x->root.len = CTL_KCA_ID + zones.len;
        x->root.right = x->root.whole = true;
        memcpy(x->root.f.id, to.val, CTL_HASH_LEN);
        x->root_diff = true;
        x->root_is = R_READY;
        x->head_pause = 0;
        s->moved = true;
    }
    if (aged) x->said = ctl_when_later(x->said, y.when);
    x->behind = mem ? behind : 0;
    behind_look(s, x);
    if (end && (mem || (stays && zones.len == 0))) {
        x->says = x->led = x->named = y;
        ask_drop(&x->goal);                      /* (its answer would be of before) */
        x->confirmed = false;
        still_look(s, x, &y, false);
    } else if (mem && aged) {
        y.step = true;
        x->led = x->part = y;
        x->goal_later = false;
        ask_drop(&x->goal);
        if (!goal_known(x)) (void)head_ask(s, &x->goal, x->up[x->cur], x, x->in_force, 0);       /* (little beside a step, which has 64 KiB) */
    }
    if (mem || end) in_use(x, s->now.mono);
    if (r > 0) answer_done(&x->changes, &e);
    if (mem) return;
    if (end && stays && zones.len == 0) return head_vain(s, x);          /* (it has named another one, and that is not there any more) */
    x->no_way = true;
    if (!ctl_is_zero(x->root_id, CTL_KCA_ID)) root_whole(s, x, x->root_id);
    else x->head_at = 0;                         /* (nobody has named one) */
}

static void head_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    says_t y;
    const uint64_t since = x->head.since;
    const bool busy = x->root_is == R_READY || x->root_is == R_OUT;       /* (one that comes again: its answer can wait) */
    const int r = x->head.at && !busy ? answer(s, &x->head, &e, &body) : 0;
    if (r == 0) return;
    x->served[P_HEAD] = ++s->serves;
    const bool first = !x->takes, waited = s->now.mono - since >= x->head_wait - x->head_wait / 10;
    bool news = false;
    if (r < 0) {
        trouble(x, "no answer to REPL_HEAD");
        return head_vain(s, x);
    }
    if (!head_says(&e, body, since, s->now.mono, &y)) {
        trouble(x, head_no(e.status));
    } else if (!head_takes(x, &y, x->takes)) {
        answer_done(&x->head, &e);
        if (x->takes || !head_may_lead(x, &y) || !changes_ask(s, x, y.id)) return head_older(s, x);
        x->leads = true;
        x->leads_to = y;
        return;
    } else {
        news = memcmp(y.id, x->head_id, CTL_KCA_ID) != 0;
        x->takes = true;
        x->says = x->named = y;
        x->said = ctl_when_later(x->said, y.when);
        x->confirmed = false;
        if (!news && !x->owed && memcmp(y.id, x->in_force, CTL_KCA_ID) == 0) x->late[0] = '\0';
        still_look(s, x, &y, first);
        in_use(x, s->now.mono);
        if (news) {
            x->led = y;
            root_new(s, x, y.id);                /* (head_pause stays until this manifest is here) */
        } else {
            x->quiet = 0;
        }
    }
    answer_done(&x->head, &e);
    if (news) return;
    if (!waited && !(first && x->takes)) return head_vain(s, x);
    x->head_pause = 0;
    x->head_at = 0;
}

static void root_go_on(ctrl_subs_t *s, sub_t *x) {
    goal_go_on(s, x);
    changes_go_on(s, x);
    /* the next step, as soon as the last one is in force.  When that has taken so long that the present manifest was asked for (parts_come()), this question ends: an answer with news would bring the
     * changes once more beside those that are under way, and nobody would take these */
    if (x->behind && x->root_is == R_NONE && x->takes && conn_of(x->up[x->cur]) && memcmp(x->base, x->in_force, CTL_KCA_ID) == 0 && !answer_open(x)) {
        ask_drop(&x->head);
        if (!changes_ask(s, x, NULL)) x->behind = 0;
    }
    if (x->root_is == R_COMING) {
        const int r = small_go_on(s, &x->root);
        if (r > 0) {
            x->root_is = R_READY;
            x->head_pause = 0;
        }
        if (r < 0) {                             /* a newer one has come meanwhile, or it is not what its id says */
            x->quiet += s->now.mono - x->root.f.began;                 /* (it was not on its way) */
            small_drop(&x->root);
            x->root_is = R_NONE;
            snprintf(x->trouble, sizeof(x->trouble), "its manifest cannot be had, or is not what its id says");
            head_vain(s, x);
        }
    } else {
        fetch_pump(s, &x->root.f);               /* (the word that it was right) */
    }
    if (x->root_is == R_AGAIN && due(s, x->root_at)) x->root_is = R_READY;
    if (x->root_is != R_READY || x->out.state != O_NONE) return;
    x->root_is = R_OUT;
    out_start(s, x, x->root_diff ? CTL_KCA_CHANGES : CTL_KCA_ROOT, x->root.f.id, NULL, &x->root);
    x->out.when = x->led.any && memcmp(x->led.id, x->root.f.id, CTL_KCA_ID) == 0 ? x->led.when : CTL_WHEN_NEVER;
}

/* === which upstream =================================================================================================================================================================== */

static void peers_match(ctrl_subs_t *s);

static void front_end(sub_t *x) {
    ask_drop(&x->front_ask);
    small_drop(&x->front_root);
    x->fronting = x->front_leads = false;
}

/* Everything that is under way at the upstream in use ends, but what the server has the last word on */
static void leave(ctrl_subs_t *s, sub_t *x) {
    out_break(x);
    x->out.left = true;
    ask_drop(&x->head);
    ask_drop(&x->changes);
    ask_drop(&x->goal);
    ages_drop(x);
    x->takes = x->told = x->still = x->sure = x->leads = false;  /* (another upstream can have another list with the same manifest) */
    x->said = CTL_WHEN_NEVER;
    x->says = x->led = (says_t){ .any = false };
    memset(x->own, 0, CTL_KCA_ID);
    fetch_drop(&x->root.f);
    if (x->root_is == R_AGAIN) memcpy(x->base, x->in_force, CTL_KCA_ID);                    /* (the next one is not asked with a manifest that the server has not taken) */
    if (!(x->root_is == R_OUT && out_whole(&x->out))) {
        small_drop(&x->root);
        x->root_is = R_NONE;
    }
    x->zone_is = Z_NONE;
    plan_end(s, x, false);
    for (int i = 0; i < FETCHES; i++) {
        need_t *const n = x->bucket_need[i];
        if (n && n->state == N_TAKEN && !(x->out.state != O_NONE && x->out.need == n)) need_is(x, n, N_NOT_THERE);
        small_drop(&x->bucket[i]);
        x->bucket_need[i] = NULL;
    }
    for (int i = 0; i < FETCHES; i++) {
        many_t *const m = &x->many[i];
        many_end(s, x, m, false);
        if (m->one_need && m->one_need->state == N_TAKEN && !(x->out.state != O_NONE && x->out.need == m->one_need)) need_is(x, m->one_need, N_NOT_THERE);
        small_drop(&m->one);
        m->one_need = NULL;
    }
    for (unsigned i = 0; i < CTL_KCA_NEEDS; i++) if (x->need[i].state == N_OPEN) need_is(x, &x->need[i], N_NOT_THERE);
    x->head_at = x->plan_at = x->many_at = 0;
    x->head_pause = x->plan_pause = x->many_pause = x->root_pause = 0;
    x->quiet = x->lack = 0;
    x->owed = x->refused = x->no_way = x->taken = false;
    x->behind = 0;
    behind_look(s, x);
    x->trouble[0] = x->lacks[0] = x->late[0] = '\0';
}

static void use(ctrl_subs_t *s, sub_t *x, unsigned k) {
    leave(s, x);
    front_end(x);
    x->cur = k;
    x->lost[k] = CTL_WHEN_NEVER;
    x->front_at = s->now.mono + FRONT_US;
    peers_match(s);
}

/* One in front has given a manifest: the one of the last STATE, or the one in front_root.  It is the one in use again */
static void front_use(ctrl_subs_t *s, sub_t *x) {
    small_t m = { .mem = NULL };
    if (x->front_root.whole) {
        m.mem = x->front_root.mem;
        m.len = x->front_root.len;
        m.right = m.whole = true;
        m.f.type = REPL_OBJ_ROOT;
        memcpy(m.f.id, x->front_root.f.id, CTL_HASH_LEN);
        x->front_root.mem = NULL;
    }
    if (x->still) x->lost[x->cur] = x->went;
    use(s, x, x->front);
    x->takes = true;
    x->says = x->led = x->front_says;
    x->said = x->says.when;
    x->went = x->says.when;
    x->went_at = s->now.mono;
    x->confirmed = false;
    in_use(x, s->now.mono);
    if (m.whole && x->root_is == R_OUT) {        /* (the server is about to say something of the one before: this one comes with the next answer) */
        free(m.mem);
    } else if (m.whole) {
        small_drop(&x->root);
        x->root = m;
        x->root_diff = false;
        x->root_is = R_READY;
    }
}

/* The ones in front, and with x->still all others, one after the other, once a minute, until one of them gives a manifest.  One that gave nothing else is not used while the one in use gives what is needed: a transfer
 * that takes longer than SHUN_US would never end */
static void front_go_on(ctrl_subs_t *s, sub_t *x) {
    ctl_env_t e;
    const uint8_t *body;
    if (x->cur == 0 && !x->still) return;
    if (!x->fronting) {
        if (!due(s, x->front_at)) return;
        x->fronting = true;
        x->front = 0;
        x->front_at = s->now.mono + FRONT_US;
    }
    for (; x->front < (x->still ? x->nup : x->cur); x->front++) {
        if (x->front == x->cur) continue;
        peer_t *const p = x->up[x->front];
        if (s->now.mono < x->shunned[x->front] || (x->shunned[x->front] && x->owed && !x->late[0])) continue;
        if (x->front_root.f.state == F_NONE) {
            if (!x->front_ask.at) {
                if (head_ask(s, &x->front_ask, p, x, x->in_force, 0)) return;
                continue;
            }
            const int r = answer(s, &x->front_ask, &e, &body);
            if (r == 0) return;
            if (x->front_leads) {                /* its age says nothing, and its changes do: then it is asked as the one in use, and this once more */
                ctl_tlv_t zones;
                x->front_leads = false;
                const bool leads = r > 0 && e.status == CTL_ST_OK && ctl_tlv_find(body, e.body_len, CTL_T_ZONES, &zones) && zones.len > 0;
                if (r > 0) answer_done(&x->front_ask, &e);
                if (leads) return use(s, x, x->front);
                continue;
            }
            if (r < 0) continue;
            const bool any = head_says(&e, body, x->front_ask.since, s->now.mono, &x->front_says), some = any && other_takes(x, x->front, &x->front_says), same = some && memcmp(x->front_says.id, x->in_force, CTL_KCA_ID) == 0;
            if (some && !same) small_start(s, &x->front_root, p, REPL_OBJ_ROOT, x->front_says.id);
            answer_done(&x->front_ask, &e);
            if (same) return front_use(s, x);
            if (any && !some && head_may_lead(x, &x->front_says) && changes_send(s, &x->front_ask, p, x)) {
                x->front_leads = true;
                return;
            }
            if (!some) continue;
        }
        const int r = small_go_on(s, &x->front_root);
        if (r > 0 && other_takes(x, x->front, &x->front_says)) return front_use(s, x);          /* (what is here can have become newer in the meantime) */
        if (r == 0 && !due(s, x->front_root.f.began + SMALL_US)) return;
        small_drop(&x->front_root);
    }
    x->fronting = false;
}

/* It is the turn of the server here: the pipe is full, or it has the word on an object */
static bool server_turn(const ctrl_subs_t *s, const sub_t *x) {
    const out_t *const o = &x->out;
    return ctrl_subs_waiting(s) || (o->state != O_NONE && !(o->state == O_OPEN && !o->src && !o->full && o->object != CTL_KCA_TIMES));
}

/* It waits for a place that other feeds of this server have there, and those go on */
static bool behind_others(const ctrl_subs_t *s, const sub_t *x) {
    const peer_t *const p = x->up[x->cur];
    unsigned own = 0, want = 0;
    if (!p->chunk_at || s->now.mono - p->chunk_at >= LEAVE_US) return false;                /* (none has: also on a host that was started less than that ago) */
    const fetch_t *const f[] = { &x->batch, &x->bucket[0].f, &x->bucket[1].f, &x->root.f };
    for (unsigned i = 0; i < 4; i++) {
        own += f[i]->state == F_RUN;
        want += f[i]->state == F_WANT && s->now.mono >= f[i]->again;
    }
    for (int i = 0; i < FETCHES; i++) own += x->many[i].ask.at != NULL;
    return own == 0 && ((want && p->fetches >= FETCHES) || (x->nplanned == 0 && x->open[CTL_KCA_ZONE] && p->plans) || (x->open[CTL_KCA_BUCKET] && p->buckets >= FETCHES));
}

/* The next one after a failure of the one in use; cur: there is none that is better.  heard: the one in use has answered */
static unsigned next_up(const ctrl_subs_t *s, const sub_t *x, bool heard) {
    for (int pass = 0; pass < (heard ? 1 : 3); pass++) for (unsigned i = 1; i < x->nup; i++) {      /* none of both; it was heard of; any */
        const unsigned k = (x->cur + i) % x->nup;
        if ((pass > 0 || s->now.mono >= x->shunned[k]) && (pass > 1 || s->now.mono >= x->silent[k])) return k;
    }
    return x->cur;
}

/* It answers, and does not give what its manifest names, or the server does not take that */
static void give_up(ctrl_subs_t *s, sub_t *x) {
    char t[CTL_KCA_TEXT_MAX + 1];
    if (x->refused) snprintf(t, sizeof(t), "this server did not take its manifest");
    else snprintf(t, sizeof(t), "it gives its manifest, but not what is in it: %s", x->lacks[0] ? x->lacks : "nothing comes");
    link_say(x, 0, t);
    s->moved = true;
    x->shunned[x->cur] = s->now.mono + SHUN_US;
    const unsigned k = next_up(s, x, true);
    if (k != x->cur) {
        char at[24] = "";
        struct tm tm;
        const time_t until = (time_t)((s->now.wall + SHUN_US) / CTL_SEC);
        if (gmtime_r(&until, &tm)) (void)strftime(at, sizeof(at), "%Y-%m-%d %H:%M:%S", &tm);
        x->alone_until = x->shunned[x->cur];
        (void)snprintf(x->alone, sizeof(x->alone), "%s is left alone until %s UTC: %s", x->to[x->cur].name, at, t);
        return use(s, x, k);
    }
    memcpy(x->late, t, sizeof(x->late));         /* it stays, and what is under way goes on */
    x->refused = false;
    x->lack = 0;
}

/* Two clocks for the upstream in use: quiet, since something was heard of it, and lack, since something that is needed was given.  Both stand still while it is not the upstream that is
 * waited for */
static void clock_go_on(ctrl_subs_t *s, sub_t *x) {
    if (!x->stated) return;
    const uint64_t passed = s->now.mono - x->looked;
    const fetch_t *const f[] = { &x->batch, &x->bucket[0].f, &x->bucket[1].f, &x->root.f };
    ctrl_up_t *const u = x->up[x->cur]->u;
    uint64_t chunk = 0;
    x->looked = s->now.mono;
    if (!x->on_way) x->quiet += passed;
    if (!x->held_up) {
        x->lack += passed;
        x->idle += passed;
    }
    const bool alive = ctrl_up_alive(u, s->now.mono);
    x->on_way = server_turn(s, x) || behind_others(s, x);
    x->held_up = x->on_way || !alive || !x->takes;                       /* (one that is not there, or has only what is older, has the other clock) */
    for (unsigned i = 0; i < 4; i++) {
        const bool comes = fetch_comes(s, f[i]);
        x->on_way = x->on_way || comes;
        if (i < 3 && f[i]->state != F_NONE && f[i]->state != F_GONE && (comes || f[i]->type == REPL_OBJ_BATCH) && f[i]->chunk_at > chunk) chunk = f[i]->chunk_at;
    }
    for (int i = 0; i < FETCHES; i++) {
        const many_t *const m = &x->many[i];
        x->on_way = x->on_way || (m->ask.at && s->now.mono - m->ask.since < SMALL_US);
        if ((m->mem || m->one_need) && m->came > chunk) chunk = m->came;
    }
    x->on_way = (x->on_way || parts_come(s, x)) && alive;
    if (x->nneeds || x->old_no != x->says.times) x->needed_at = s->now.mono;
    if (s->now.mono - x->needed_at >= NEEDED_US) x->owed = false;
    /* A chunk counts as long as its object can still be right: when that ends without a DONE, it was nothing */
    if (!chunk) x->idle = x->lack;
    else if (chunk != x->chunk) x->idle = s->now.mono - chunk;
    x->chunk = chunk;
    const uint64_t lack = x->idle < x->lack ? x->idle : x->lack;
    if (x->refused || (x->owed && lack >= LACK_US)) return give_up(s, x);
    if (x->owed && !x->held_up) (void)due(s, s->now.mono + LACK_US - lack);
    const bool down = !ctrl_up_conn(u);
    const char *const why = down ? ctrl_up_why(u) : x->trouble;
    if (down && x->quiet >= SAY_US && why[0]) link_say(x, 0, why);
    if (x->quiet >= LEAVE_US) {
        link_say(x, 0, why[0] ? why : "nothing has come for 60 s");
        s->moved = true;
        x->quiet = 0;
        x->silent[x->cur] = s->now.mono + SHUN_US;
        if (x->nup > 1) return use(s, x, next_up(s, x, false));          /* (the only one: what is under way goes on when it is back) */
    }
    if (!x->on_way) (void)due(s, s->now.mono + (x->quiet < SAY_US ? SAY_US : LEAVE_US) - x->quiet);
}

/* === the list of the server =============================================================================================================================================================== */

static void sub_free(sub_t *x) {
    free(x->out.data);
    free(x);
}

/* It is gone, and so is everything of it but an END that the server has to get */
static void sub_end(ctrl_subs_t *s, sub_t *x) {
    leave(s, x);
    small_drop(&x->root);
    ages_free(&x->times);
    front_end(x);
    x->gone = true;
    x->fresh = x->link_due = false;
    x->not_there = 0;
    if (x->out.state == O_DONE) x->out.state = O_NONE;
}

static sub_t *sub_find(ctrl_subs_t *s, uint32_t number) {
    for (unsigned i = 0; i < s->nsub; i++) if (!s->sub[i]->gone && s->sub[i]->number == number) return s->sub[i];
    return NULL;
}

/* the connection to this upstream, which is made if there is none.  NULL: no memory */
static peer_t *peer_get(ctrl_subs_t *s, const ctl_kca_up_t *to) {
    peer_t *place = NULL;
    for (unsigned i = PEERS; i-- > 0;) {
        if (!s->peer[i].u) place = &s->peer[i];
        else if (ctrl_up_is(s->peer[i].u, to->name, &to->addr)) return &s->peer[i];
    }
    if (!place) return NULL;                     /* (there are as many as there can be: only with those that go now) */
    place->u = ctrl_up_new(&s->e, to->name, &to->addr);
    for (unsigned i = 0; place->u && i < s->nsock; i++) if (ctl_addr_eq(&s->sock[i].to, &to->addr)) ctrl_up_socket(place->u, s->sock[i].fd, s->now.mono);
    return place->u ? place : NULL;
}

/* The connections that are needed: to the upstream in use and to those in front of it, and with x->still to all.  The others end */
static void peers_match(ctrl_subs_t *s) {
    for (unsigned i = 0; i < PEERS; i++) s->peer[i].wanted = false;
    for (int make = 0; make < 2 && !s->over; make++) {                   /* what is there first, so that there are places for the new ones */
        for (unsigned i = 0; i < s->nsub; i++) {
            sub_t *const x = s->sub[i];
            for (unsigned k = 0; k < x->nup && !x->gone; k++) {
                const bool need = k <= x->cur || x->still;
                peer_t *p = NULL;
                if (need && make) p = peer_get(s, &x->to[k]);
                for (unsigned j = 0; j < PEERS && need && !make; j++) if (s->peer[j].u && ctrl_up_is(s->peer[j].u, x->to[k].name, &x->to[k].addr)) p = &s->peer[j];
                if (p) p->wanted = true;
                else if (need && make) return broken(s, "no memory");
                x->up[k] = p;
            }
        }
        for (unsigned i = 0; i < PEERS; i++) {
            if (!s->peer[i].u || s->peer[i].wanted) continue;
            ctrl_up_free(s->peer[i].u, s->now.mono);
            s->peer[i] = (peer_t){ .u = NULL };
        }
    }
}

/* The upstreams of a sub that stays.  What is under way goes on if the one in use is still there */
static void sub_change(ctrl_subs_t *s, sub_t *x, const coming_t *c) {
    if (x->nup == c->nup && memcmp(x->to, c->up, sizeof(x->to)) == 0) return;
    const ctl_kca_up_t now = x->to[x->cur];
    unsigned k = 0;
    while (k < c->nup && !(strcmp(c->up[k].name, now.name) == 0 && ctl_addr_eq(&c->up[k].addr, &now.addr))) k++;
    front_end(x);
    if (k == c->nup) leave(s, x);
    x->cur = k == c->nup ? 0 : k;
    x->nup = c->nup;
    memcpy(x->to, c->up, sizeof(x->to));
    x->front_at = s->now.mono + FRONT_US;
    x->alone_until = 0;
    memset(x->shunned, 0, sizeof(x->shunned));
    memset(x->silent, 0, sizeof(x->silent));
    for (unsigned i = 0; i < CTL_KCA_UPSTREAMS; i++) x->lost[i] = CTL_WHEN_NEVER;
    x->link_due = false;
    x->linked.up = UINT8_MAX;                    /* (the numbers have changed: it is said again with the next answer) */
}

static bool sub_new(ctrl_subs_t *s, const coming_t *c) {
    sub_t *const x = s->nsub < SUBS_MOST ? calloc(1, sizeof(*x)) : NULL;
    if (!x || !(x->out.data = malloc(CHUNK))) {
        free(x);
        return false;
    }
    x->number = c->number;
    memcpy(x->feed, c->feed, sizeof(x->feed));
    x->nup = c->nup;
    memcpy(x->to, c->up, sizeof(x->to));
    x->linked.up = UINT8_MAX;
    x->have = x->when = x->reach = x->said = CTL_WHEN_NEVER;
    for (unsigned i = 0; i < CTL_KCA_UPSTREAMS; i++) x->lost[i] = CTL_WHEN_NEVER;
    s->sub[s->nsub++] = x;
    return true;
}

static void subs_take(ctrl_subs_t *s, uint32_t n) {
    uint32_t last = s->last_sub;
    if (n != s->ncoming) return broken(s, "a list of feeds that is not whole");
    for (unsigned i = 0; i < s->nsub; i++) {
        unsigned k = 0;
        while (k < n && s->coming[k].number != s->sub[i]->number) k++;
        if (k == n && !s->sub[i]->gone) sub_end(s, s->sub[i]);
    }
    for (unsigned i = 0; i < n; i++) {
        const coming_t *const c = &s->coming[i];
        sub_t *const x = sub_find(s, c->number);
        if (x && strcmp(x->feed, c->feed) != 0) return broken(s, "a feed with the number of another one");
        if (x) {
            sub_change(s, x, c);
            continue;
        }
        if (c->number <= s->last_sub) return broken(s, "a feed with a number that was used before");
        if (c->number > last) last = c->number;
        if (!sub_new(s, c)) return broken(s, "no memory, or too many feeds that are gone and were not read to their end");
    }
    s->last_sub = last;
    s->ncoming = 0;
    peers_match(s);
}

static void sub_frame(ctrl_subs_t *s, const ctl_kca_t *f) {
    if (s->ncoming == CTL_KCA_SUBS) return broken(s, "too many feeds");
    for (unsigned i = 0; i < s->ncoming; i++) if (s->coming[i].number == f->sub) return broken(s, "a feed that is in the list twice");
    coming_t *const c = &s->coming[s->ncoming++];
    memset(c, 0, sizeof(*c));
    c->number = f->sub;
    memcpy(c->feed, f->feed, sizeof(c->feed));
    c->nup = f->nup;
    for (unsigned i = 0; i < f->nup; i++) ctl_kca_up(f, i, &c->up[i]);
}

static void state_frame(ctrl_subs_t *s, sub_t *x, const uint8_t *id, uint32_t age, uint32_t mark) {
    if (!x->stated) x->looked = s->now.mono;
    if (memcmp(x->in_force, id, CTL_KCA_ID) != 0) {
        x->no_way = false;
        if (memcmp(x->part.id, id, CTL_KCA_ID) != 0) x->part.any = false;           /* (the same manifest can come again, much later and with another end) */
    }
    x->taken = false;
    x->stated = true;
    memcpy(x->in_force, id, CTL_KCA_ID);
    x->have = ctl_when_marked(ages_ms(s->now.mono), ages_ms(s->now.mono), age, mark, CTL_MARK24);          /* (neither too late nor too early: both would be wrong here) */
    const says_t *const y = x->says.any && memcmp(x->says.id, id, CTL_KCA_ID) == 0 ? &x->says : x->led.any && memcmp(x->led.id, id, CTL_KCA_ID) == 0 ? &x->led : NULL;
    x->sure = y && !y->step;
    x->when = x->sure ? y->when : CTL_WHEN_NEVER;
    if (y) memcpy(x->own, id, CTL_KCA_ID);
    if (y) x->reach = ctl_when_later(x->reach, y->when);
    if (x->out.state > O_BEGIN) x->out.stated = true;
    x->told = x->confirmed = x->fresh = false;   /* another manifest: the marks of its zones, and the word that they are the present ones, once more */
    x->times_at = x->times_pause = 0;
    if (memcmp(x->base, id, CTL_KCA_ID) == 0) return;
    memcpy(x->base, id, CTL_KCA_ID);
    ask_drop(&x->head);                          /* (the upstream lets go of it when the new one comes) */
    x->head_at = 0;
    x->head_pause = 0;
}

static void need_frame(ctrl_subs_t *s, sub_t *x, const ctl_kca_t *f) {
    need_t *n = x->need;
    if (x->nneeds == CTL_KCA_NEEDS) return broken(s, "more needs than there may be");
    if (need_find(x, f->need)) return broken(s, "a need with the number of another one");
    while (n->state != N_FREE) n++;
    *n = (need_t){ .state = N_FREE, .number = f->need, .object = f->object, .zone_len = (uint8_t)f->zone_len, .order = ++x->orders };
    memcpy(n->want, f->id, CTL_KCA_ID);
    memcpy(n->has, f->has, CTL_KCA_ID);
    memcpy(n->of, x->in_force, CTL_KCA_ID);
    if (f->zone) memcpy(n->zone, f->zone, f->zone_len);
    need_is(x, n, N_OPEN);
    if (!x->owed) x->lack = 0;
    x->owed = true;
    x->needed_at = s->now.mono;
}

/* A DONE for an object that has ended with an END 1, or of a sub that is gone, has crossed that */
static void done_frame(ctrl_subs_t *s, const ctl_kca_t *f) {
    if (f->token == 0 || f->token > s->token) return broken(s, "an object that there was not");
    for (unsigned i = 0; i < s->nsub; i++) if (s->sub[i]->out.state >= O_OPEN && s->sub[i]->out.token == f->token) return out_done(s, s->sub[i], f->state);
}

static void frame(ctrl_subs_t *s, const ctl_kca_t *f) {
    switch (f->type) {
        case CTL_KCA_HELLO:
            if (f->version != CTL_KCA_VERSION) broken(s, "it speaks another version");
            s->greeted = true;
            return;
        case CTL_KCA_SUB: return sub_frame(s, f);
        case CTL_KCA_SUBS_ARE: return subs_take(s, f->sub);
        case CTL_KCA_DONE: return done_frame(s, f);
        default: break;                          /* STATE, NEED: ctl_kca_next() lets nothing else through */
    }
    sub_t *const x = sub_find(s, f->sub);
    if (!x) return broken(s, "a feed that is not there");
    if (f->type == CTL_KCA_STATE) {
        static const uint8_t none[CTL_KCA_ID];
        memcpy(x->had, f->had ? f->id : none, CTL_KCA_HAD);
        state_frame(s, x, f->had ? none : f->id, f->age, f->mark);
    }
    else need_frame(s, x, f);
}

/* === the pipes ============================================================================================================================================================================ */

void ctrl_subs_read(ctrl_subs_t *s) {
    if (s->over || s->ilen == IN_SIZE) return;
    const ssize_t n = read(s->in, s->ib + s->ilen, IN_SIZE - s->ilen);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n <= 0) return broken(s, NULL);
    s->ilen += (size_t)n;
}

static void frames_in(ctrl_subs_t *s) {
    size_t used = 0;
    while (!s->over) {
        ctl_kca_t f;
        const int n = ctl_kca_next(s->ib + used, s->ilen - used, CTL_KCA_BACKEND, !s->greeted, &f);
        if (n == 0) break;
        if (n < 0) return broken(s, "what it sent of the zones of others is no frame");
        frame(s, &f);
        used += (size_t)n;
    }
    memmove(s->ib, s->ib + used, s->ilen - used);
    s->ilen -= used;
}

/* The next frame of a sub at s->ob; 0: there is none now */
static size_t frame_next(ctrl_subs_t *s, sub_t *x) {
    if (x->not_there) {
        need_t *n = x->need;
        while (n->state != N_NOT_THERE) n++;
        need_is(x, n, N_FREE);
        return ctl_kca_put_not_there(s->ob, n->number, x->number);
    }
    if (x->fresh) {
        x->fresh = false;
        const size_t n = ctl_kca_put_fresh(s->ob, x->number, x->fresh_id, ctl_age(ages_ms(s->now.mono), x->fresh_when));
        ctl_kca_put_mark(s->ob, ages_ms(s->now.mono), x->fresh_when);
        return n;
    }
    if (x->link_due) {
        x->link_due = false;
        x->linked = x->link;
        return ctl_kca_put_link(s->ob, x->number, x->link.up, x->link.state, x->link.text);
    }
    return out_frame(s, x, s->ob);
}

/* false: the pipe is full, or has ended */
static bool out_write(ctrl_subs_t *s) {
    while (s->oat < s->olen) {
        const ssize_t n = write(s->out, s->ob + s->oat, s->olen - s->oat);
        if (n >= 0) {
            s->oat += (size_t)n;
            continue;
        }
        if (errno == EINTR) continue;
        if (errno != EAGAIN) broken(s, errno == EPIPE ? NULL : "the pipe for the zones of others cannot be written");
        return false;
    }
    s->oat = s->olen = 0;
    return true;
}

bool ctrl_subs_waiting(const ctrl_subs_t *s) { return s->oat < s->olen; }

/* one frame of each sub in turn */
static void frames_out(ctrl_subs_t *s) {
    while (out_write(s)) {
        for (unsigned i = 0; i < s->nsub && s->olen == 0; i++) {
            s->turn = (s->turn + 1) % s->nsub;
            s->olen = frame_next(s, s->sub[s->turn]);
        }
        if (s->olen == 0) return;
        s->moved = true;
    }
}

/* === the sockets ================================================================================================================================================================================ */

/* One message: the socket for an address, in place of the one before, or that there is none any more */
static bool sock_take(ctrl_subs_t *s, const ctl_upmsg_t *m, int fd) {
    unsigned i = 0;
    while (i < s->nsock && !ctl_addr_eq(&s->sock[i].to, &m->to)) i++;
    if (m->gone != (fd < 0) || i == PEERS) {     /* (the manager has no more addresses than there can be) */
        if (fd >= 0) close(fd);
        return false;
    }
    for (unsigned j = 0; j < PEERS; j++) if (s->peer[j].u && ctrl_up_is(s->peer[j].u, NULL, &m->to)) ctrl_up_socket(s->peer[j].u, fd, s->now.mono);
    if (i < s->nsock) close(s->sock[i].fd);
    if (fd >= 0) {
        s->nsock += i == s->nsock;
        s->sock[i].to = m->to;
        s->sock[i].fd = fd;
        s->watch(s->arg, fd);
    } else if (i < s->nsock) {
        s->sock[i] = s->sock[--s->nsock];
    }
    return true;
}

bool ctrl_subs_sockets(ctrl_subs_t *s, ctl_now_t now) {
    s->now = now;
    for (;;) {
        uint8_t b[CTL_UPMSG_LEN + 1];
        union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } c;
        struct iovec v = { b, sizeof(b) };
        struct msghdr m = { .msg_iov = &v, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof(c) };
        ctl_upmsg_t u;
        int fd = -1;
        const ssize_t n = recvmsg(s->ups, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) return true;
        if (n <= 0) return false;
        const struct cmsghdr *const h = CMSG_FIRSTHDR(&m);
        if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(sizeof(int))) memcpy(&fd, CMSG_DATA(h), sizeof(fd));
        if (ctl_upmsg_get(b, (size_t)n, &u) != CTL_OK) {
            if (fd >= 0) close(fd);
            return false;
        }
        if (!sock_take(s, &u, fd)) return false;
    }
}

bool ctrl_subs_dgram(ctrl_subs_t *s, int fd, ctl_now_t now) {
    uint8_t d[CTL_DGRAM_RX_MAX + 1];             /* one more than the longest: a longer datagram has a wrong length too */
    unsigned i = 0;
    while (i < s->nsock && s->sock[i].fd != fd) i++;
    if (i == s->nsock) return false;
    for (int k = 0; k < CTL_GOV_BATCH; k++) {
        const ssize_t n = recv(fd, d, sizeof(d), MSG_DONTWAIT);
        if (n < 0 && errno == EAGAIN) break;
        if (n <= 0) continue;                    /* an ICMP error, which anybody can send */
        for (unsigned j = 0; j < PEERS; j++) if (s->peer[j].u && ctrl_up_is(s->peer[j].u, NULL, &s->sock[i].to)) ctrl_up_datagram(s->peer[j].u, now, d, (size_t)n);
    }
    return true;
}

/* === a turn ========================================================================================================================================================================================== */

/* The session of an upstream ends, or another one takes its place.  Transfers go on in the next one, and requests are made again */
static void session_over(void *arg, ctrl_up_t *u) {
    ctrl_subs_t *const s = arg;
    peer_t *p = s->peer;
    while (p->u != u) p++;
    for (unsigned i = 0; i < s->nsub; i++) {
        sub_t *const x = s->sub[i];
        fetch_t *const f[] = { &x->root.f, &x->front_root.f, &x->bucket[0].f, &x->bucket[1].f, &x->batch };
        for (unsigned k = 0; k < sizeof(f) / sizeof(f[0]); k++) if (f[k]->at == p) fetch_stop(f[k]);
        if (x->front_ask.at == p) {
            ask_drop(&x->front_ask);
            x->front_leads = false;
        }
        if (x->head.at == p) ask_drop(&x->head);
        if (x->goal.at == p) ask_drop(&x->goal);
        if (x->expire.at == p) ask_drop(&x->expire);                     /* (it goes on behind the last page) */
        if (x->changes.at == p) {
            ask_drop(&x->changes);
            x->leads = false;
            x->root_is = R_NONE;                 /* (when there is a session again it goes on from the manifest in force) */
            x->head_at = 0;
        }
        if (x->plan.at == p) plan_end(s, x, true);
        for (int k = 0; k < FETCHES; k++) if (x->many[k].ask.at == p) many_end(s, x, &x->many[k], false);
    }
}

static bool fetch_waits(ctrl_subs_t *s, const fetch_t *f, const peer_t *p) { return f->state == F_WANT && f->at == p && obj_room(f->in) && due(s, f->again); }

static fetch_t *wants_fetch(ctrl_subs_t *s, sub_t *x, const peer_t *p, int kind) {
    if (kind == P_ROOT) {
        if (!x->root.right && fetch_waits(s, &x->root.f, p)) return &x->root.f;
        return !x->front_root.right && fetch_waits(s, &x->front_root.f, p) ? &x->front_root.f : NULL;
    }
    for (int i = 0; i < FETCHES; i++) if (!x->bucket[i].right && fetch_waits(s, &x->bucket[i].f, p)) return &x->bucket[i].f;
    return !x->batch_over && fetch_waits(s, &x->batch, p) ? &x->batch : NULL;
}

/* The server has a manifest, and the rest of it is on its way: the upstream keeps that for as long as it is asked for.  With the next one before that is in force nothing would ever be, when the feed
 * changes more often than a manifest can be fetched.  Not when a part of it cannot be had, or nothing comes any more */
static bool parts_come(ctrl_subs_t *s, const sub_t *x) {
    const uint64_t at = x->part_at > x->chunk ? x->part_at : x->chunk;
    return x->taken && !x->part_lost && !due(s, at + PART_US);
}

/* The last answer has not led to a FRESH yet, and it will soon.  A newer one would come with another list, and with a feed that changes all the time nothing would ever be confirmed */
static bool answer_open(const sub_t *x) {
    if (!x->takes || !x->says.any) return false;
    return x->old_no != x->says.times ? !x->old_pause : !x->confirmed && !x->times_pause && memcmp(x->says.id, x->in_force, CTL_KCA_ID) == 0;
}

static bool wants(ctrl_subs_t *s, sub_t *x, const peer_t *p, int kind) {
    if (x->gone) return false;
    if (kind == P_ROOT || kind == P_FETCH) return wants_fetch(s, x, p, kind) != NULL;
    if (x->up[x->cur] != p) return false;
    if (kind == P_HEAD) return x->stated && !x->head.at && !(x->behind && memcmp(x->base, x->in_force, CTL_KCA_ID) == 0) && !answer_open(x) && (x->root_is == R_NONE || x->root_is == R_AGAIN) && due(s, x->head_at) && !parts_come(s, x);
    if (kind == P_BUCKETS) {
        int i = 0;
        while (i < FETCHES && (x->many[i].ask.at || x->many[i].mem)) i++;
        return i < FETCHES && x->takes && need_bucket(x, false) && due(s, x->many_at);
    }
    return x->takes && x->nplanned == 0 && x->open[CTL_KCA_ZONE] && due(s, x->plan_at);
}

/* Who has waited longest for this at p */
static sub_t *first(ctrl_subs_t *s, const peer_t *p, int kind) {
    sub_t *b = NULL;
    for (unsigned i = 0; i < s->nsub; i++) {
        sub_t *const x = s->sub[i];
        if (wants(s, x, p, kind) && (!b || x->served[kind] < b->served[kind])) b = x;
    }
    if (b) {
        b->served[kind] = ++s->serves;
        s->moved = true;
    }
    return b;
}

static void peer_go_on(ctrl_subs_t *s, peer_t *p) {
    sub_t *x;
    if (!conn_of(p)) return;
    while (p->heads < HEADS && (x = first(s, p, P_HEAD))) head_begin(s, x);
    while (p->plans == 0 && (x = first(s, p, P_PLAN))) plan_ask(s, x);
    while (p->buckets < FETCHES && (x = first(s, p, P_BUCKETS))) many_ask(s, x);
    for (int kind = P_ROOT; kind <= P_FETCH; kind++) while (p->fetches < FETCHES && (x = first(s, p, kind))) fetch_begin(s, wants_fetch(s, x, p, kind));
}

static void sub_go_on(ctrl_subs_t *s, sub_t *x) {
    head_go_on(s, x);
    plan_go_on(s, x);
    root_go_on(s, x);
    ages_go_on(s, x);
    fresh_go_on(s, x);
    many_go_on(s, x);
    buckets_go_on(s, x);
    batch_go_on(s, x);
    front_go_on(s, x);
    clock_go_on(s, x);
}

uint64_t ctrl_subs_turn(ctrl_subs_t *s, ctl_now_t now) {
    if (s->over) return UINT64_MAX;
    s->now = now;
    s->next = UINT64_MAX;
    s->left = TURN_OCTETS;
    s->first++;
    frames_in(s);
    for (unsigned i = 0; i < PEERS; i++) if (s->peer[i].u) ctrl_up_turn(s->peer[i].u, now);
    do {
        s->moved = false;
        for (unsigned i = 0; i < PEERS; i++) if (s->peer[i].u) peer_go_on(s, &s->peer[i]);
        for (unsigned i = 0; i < s->nsub && !s->over; i++) {
            sub_t *const x = s->sub[(s->first + i) % s->nsub];
            if (!x->gone) sub_go_on(s, x);
        }
        frames_out(s);
    } while (s->moved && s->left && !s->over);
    if (s->over) return UINT64_MAX;
    for (unsigned i = 0; i < s->nsub;) {
        if (s->sub[i]->gone && s->sub[i]->out.state == O_NONE) {
            sub_free(s->sub[i]);
            s->sub[i] = s->sub[--s->nsub];
        } else {
            i++;
        }
    }
    if (s->moved || !s->left) s->next = now.mono;
    for (unsigned i = 0; i < PEERS; i++) if (s->peer[i].u) (void)due(s, ctrl_up_flush(s->peer[i].u, now.mono));
    return s->next;
}

/* === the start =============================================================================================================================================================================================== */

ctrl_subs_t *ctrl_subs_open(ctl_crypto_t *c, int dir, int in, int out, int ups, void (*watch)(void *arg, int fd), void *arg) {
    ctrl_subs_t *const s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->c = c;
    s->in = in;
    s->out = out;
    s->ups = ups;
    s->watch = watch;
    s->arg = arg;
    s->ib = malloc(IN_SIZE);
    s->ob = malloc(CTL_KCA_MAX);
    s->coming = calloc(CTL_KCA_SUBS, sizeof(*s->coming));
    ctrl_ups_open(&s->e, c, dir);
    if (!s->ib || !s->ob || !s->coming) {
        ctrl_subs_free(s);
        return NULL;
    }
    s->e.ended = session_over;
    s->e.arg = s;
    s->olen = ctl_kca_put_hello(s->ob);
    return s;
}

void ctrl_subs_free(ctrl_subs_t *s) {
    if (!s) return;
    for (unsigned i = 0; i < s->nsub; i++) {
        sub_end(s, s->sub[i]);
        sub_free(s->sub[i]);
    }
    for (unsigned i = 0; i < PEERS; i++) if (s->peer[i].u) ctrl_up_free(s->peer[i].u, s->now.mono);
    for (unsigned i = 0; i < s->nsock; i++) close(s->sock[i].fd);
    ctrl_ups_close(&s->e);
    free(s->coming);
    free(s->ib);
    free(s->ob);
    free(s);
}
