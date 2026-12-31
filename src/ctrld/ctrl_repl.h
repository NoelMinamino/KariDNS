#ifndef CTRL_REPL_H
#define CTRL_REPL_H

/*
 * ctrl_repl.h - the feeds of `karidns-ctrl serve`: what the server says of its zones (KCR1, docs/kdctl1-spec.md 14.10) becomes manifests, and what the peers ask for (REPL_HEAD,
 * REPL_CHANGES, REPL_PLAN, and the objects of 13.5) is answered from them.  Zones go out in batches, which are made one at a time in the directory `spool`.
 *
 * Nothing here takes long: one turn of the loop reads, packs and hashes about 64 KiB.  No kqueue here, and nothing is logged: ctrl_serve.c does both.
 *
 * The spool has the batches and the files of large feeds.  A batch that finds no room is tried again when a peer asks again.  A zone that is alone too large for one is unavailable in the
 * manifests, so that nobody asks for it, until it has another version.
 */

#include "ctrl_bulk_reg.h"
#include "ctrl_feed.h"
#include "ctrl_obj.h"
#include "ctl_hs.h"

#define REPL_TYPES 3
#define REPL_JOBS 8                              /* batches that are waited for */
#define REPL_FDS 16                              /* descriptors that no transfer takes: for the files of the feeds, the batch that is made, `peers` and karictl */
#define REPL_AGAIN (100 * CTL_MSEC)              /* when there is none all the same, a manifest is gone on with after this */
#define REPL_BATCHES 256                         /* that are there */
#define REPL_ZONES 500                           /* of a plan */
#define REPL_BATCH_MAX (16u << 20)               /* octets of the streams of a batch */
#define REPL_ALONE (1u << 20)                    /* a zone with a longer stream is a batch of its own */
#define REPL_WAITS 6                             /* REPL_HEAD of a peer that wait */
#define REPL_WAIT_MAX 60000                      /* milliseconds */
#define REPL_BUCKETS 128                         /* of a REPL_BUCKETS */
#define REPL_FETCHES 2                           /* objects that a peer fetches at the same time, over all its sessions */
#define REPL_UNREAD (1 * CTL_SEC)                /* a root or a bucket that was not read to its end holds its place so long */
#ifndef REPL_SPOOL_MAX                           /* (a unit test has a smaller one) */
#define REPL_SPOOL_MAX (1ull << 30)              /* octets of all batches; a peer can have ordered half of them, and fetch half of them at a time */
#endif
#define REPL_SPOOL_FREE (64ull << 20)            /* so much of the file system stays free, or a tenth of it */
#ifndef REPL_PAGE                                /* (a unit test has a smaller one) */
#define REPL_PAGE (CTL_RPC_REQ_MAX - CTL_ENV_LEN)        /* octets of an answer to REPL_EXPIRE */
#endif
#ifndef REPL_LATE
#define REPL_LATE (60 * CTL_SEC)                 /* so long a feed cannot be given out completely: that is said, once for each reason (as REPL_LATE_MS in the server) */
#endif

typedef struct ctrl_repl ctrl_repl_t;

/* Before the sandbox: the spool below the state directory `dir` is made and emptied, and the types of the objects are registered.  NULL: errno */
ctrl_repl_t *ctrl_repl_open(ctl_crypto_t *c, int dir, int in, int out, ctrl_bulk_reg_t *bulk);
void ctrl_repl_free(ctrl_repl_t *r);
/* After ctl_resp_new(): where the calls are, and the names of the peers */
void ctrl_repl_attach(ctrl_repl_t *r, ctl_resp_t *resp);
/* The server writes at once, also while this process is still reading its keys and its spool: what it has said was said after this moment */
void ctrl_repl_began(ctrl_repl_t *r, uint64_t mono);
/* one of the operations with CTL_OPF_FEED: it is answered here, at once or by a later ctrl_repl_turn() */
void ctrl_repl_exec(ctrl_repl_t *r, ctl_call_t *k, ctl_now_t now, const uint8_t *body, size_t len);
/* the pipe has something */
void ctrl_repl_read(ctrl_repl_t *r);
/* Once in a turn: goes on with what is under way.  When the next call is due: now.mono, when there is more to do or an answer to be sent */
uint64_t ctrl_repl_turn(ctrl_repl_t *r, ctl_now_t now);
/* A line for the administrator, of ctrl.feed.incomplete (REPL_LATE) or that it is over (REPL_WELL).  REPL_QUIET: there is none (any more) */
enum { REPL_QUIET = 0, REPL_LATE_LINE, REPL_WELL_LINE };
int ctrl_repl_says(ctrl_repl_t *r, ctl_now_t now, char *out, size_t cap);
/* How the peers stand with the feeds, for `karictl remote feeds` */
typedef enum { REPL_PEER_OK = 0, REPL_PEER_BEHIND, REPL_PEER_SILENT, REPL_PEER_NEVER, REPL_PEER_NO_LIST } ctrl_repl_state_t;
#define REPL_SILENT (120 * CTL_SEC)              /* a peer asks every 30 s, and one that has pauses at least every 90 s */
typedef struct {
    const char *feed, *peer;
    ctrl_repl_state_t state;                     /* it has the present list; another one, or none; it was not heard of for REPL_SILENT; not since the start; there is none for it */
    uint64_t asked, right;                       /* seconds since it has asked, and since it had the present list; UINT64_MAX: never */
    unsigned fetches;                            /* objects that it gets now */
} ctrl_repl_row_t;
/* The one behind *i, which begins with 0; false: there is none any more */
bool ctrl_repl_row(const ctrl_repl_t *r, unsigned *i, ctl_now_t now, ctrl_repl_row_t *out);
/* The connection has ended, and does not come back; *why: how the server broke the rules, or NULL */
bool ctrl_repl_over(const ctrl_repl_t *r, const char **why);

#endif
