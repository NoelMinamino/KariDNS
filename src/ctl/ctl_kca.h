#ifndef CTL_KCA_H
#define CTL_KCA_H

/*
 * ctl_kca.h - KCA1, how the zones that this server takes from the feeds of others come from karidns-ctrl to its Backend (docs/kdctl1-spec.md 14.11): two pipes of their own, a stream of
 * frames in each direction.  The Backend decides what is missing and what goes; karidns-ctrl fetches what it names.  Pure code for both ends: neither trusts the other, so everything that
 * a frame can say wrongly by itself is refused here, once for both.
 *
 *   frame      "KCA1" || type (1) || reserved (3) || length of the body (4) || body
 *   HELLO      both, the first frame and only the first: version (2), reserved (2)
 *   SUB        Backend: sub (4), upstreams (1), reserved (3), feed (64), then each upstream: profile (64), family (1) 4 or 6, reserved (1), port (2), address (16)
 *   SUBS       Backend: how many there are (4).  The list is whole now: a sub that is not in it is gone
 *   STATE      Backend: sub (4), age (4), id of the manifest that is in force, or 0 (48), reserved (4).  The age (ctl_age.h) is that of what this server has, also after a start from its
 *              stored copies, without a manifest; CTL_AGE_NONE: it has nothing.  The first three of the reserved octets: ctl_when_mark(), CTL_MARK24.  1 in the last octet of the frame: no manifest is in force, and the first 8 octets of the id are those of the one that
 *              was, before the start; the others are 0
 *   NEED       Backend: need (4), sub (4), object (1), reserved (3), id wanted (48), the one that is held or 0 (48), name
 *   BEGIN      karidns-ctrl: token (8), sub (4), need (4), object (1), kind (1), listed (1), reserved (1), id (48), age (4), reserved (4), name.  Kind 1: the zone comes as KRD1, the difference
 *              from the version that is held.  The age is that of this version of a zone, listed 1: it is in the list of the last TIMES.  For ROOT and CHANGES how long
 *              ago the manifest was last known to be the present one, CTL_AGE_NONE: not known; it confirms nothing.  For everything else CTL_AGE_NONE and 0
 *   DATA       karidns-ctrl: token (8), 1 to 65,536 octets, unpacked
 *   END        karidns-ctrl: token (8), status (1), reserved (3)
 *   DONE       Backend: token (8), result (1), reserved (3)
 *   NOT_THERE  karidns-ctrl: need (4), sub (4)
 *   FRESH      karidns-ctrl: sub (4), age (4), id of a manifest (48), mark (4), ctl_when_mark(), CTL_MARK32.  The zones that the last TIMES of this sub does not name were confirmed so long ago
 *   LINK       karidns-ctrl: sub (4), upstream (1), state (1), reserved (2), a text of at most 200 printable ASCII characters
 *
 * Three objects come without a need, because nobody asks for them.  ROOT: a manifest.  CHANGES: how the one that is in force becomes the one with the id of BEGIN: the id of the former (48),
 * then the ZONES of a REPL_CHANGES (13.5).  TIMES: the zones that are older than the feed: the ENTRIES of REPL_EXPIRE, all pages, and the id is that of the manifest in force.
 * It takes the place of the one before; without octets it says that there are none.
 *
 * The numbers of subs and needs come from the Backend, tokens from karidns-ctrl.  0 is none of them, and no number is used again on a connection: what is still under way for a sub or a need
 * that is gone can never be taken for another one.
 *
 * The name (wire form, lower case) is there for a zone, and for nothing else.
 */

#include "ctl_age.h"
#include "ctl_wire.h"

#define CTL_KCA_VERSION 2
#define CTL_KCA_HDR 12
#define CTL_KCA_DATA_MAX 65536
#define CTL_KCA_SUBS 16                          /* at a time */
#define CTL_KCA_UPSTREAMS 4
#define CTL_KCA_NEEDS 500                        /* of a sub that are open at a time */
#define CTL_KCA_TEXT_MAX 200
#define CTL_KCA_NAME_MAX 255
#define CTL_KCA_ID 48
typedef struct { uint8_t kind; bool listed; uint32_t age; } ctl_kca_zone_t;      /* what BEGIN says of a zone */
#define CTL_KCA_MAX (CTL_KCA_HDR + 8 + CTL_KCA_DATA_MAX)                 /* the longest frame of karidns-ctrl */
#define CTL_KCA_UP_LEN (CTL_NAME_LEN + 20)
#define CTL_KCA_SUB_MAX (CTL_KCA_HDR + 8 + CTL_NAME_LEN + CTL_KCA_UPSTREAMS * CTL_KCA_UP_LEN)      /* ... and of the Backend */

enum { CTL_KCA_HELLO = 1, CTL_KCA_SUB, CTL_KCA_SUBS_ARE, CTL_KCA_STATE, CTL_KCA_NEED, CTL_KCA_BEGIN, CTL_KCA_DATA, CTL_KCA_END, CTL_KCA_DONE, CTL_KCA_NOT_THERE, CTL_KCA_FRESH, CTL_KCA_LINK };
enum { CTL_KCA_ROOT = 1, CTL_KCA_BUCKET, CTL_KCA_ZONE, CTL_KCA_CHANGES, CTL_KCA_TIMES };      /* the objects */
enum { CTL_KCA_WHOLE = 0, CTL_KCA_KRD1 = 1 };    /* BEGIN: the kind of a zone */
enum { CTL_KCA_OK = 0, CTL_KCA_BROKEN = 1 };     /* END: all of it was sent; it broke off */
/* DONE: it was taken; it is not what its id says; a rule of this server refuses it; not now; the difference is not one
 * from the version that is held.  Each of them ends the need */
enum { CTL_KCA_TAKEN = 0, CTL_KCA_WRONG = 1, CTL_KCA_REFUSED = 2, CTL_KCA_LATER = 3, CTL_KCA_MISFIT = 4 };
#define CTL_KCA_HAD 8
typedef enum { CTL_KCA_DAEMON, CTL_KCA_BACKEND } ctl_kca_side_t;

typedef struct {
    char name[CTL_NAME_LEN];                     /* of its profile */
    ctl_addr_t addr;
} ctl_kca_up_t;

typedef struct {
    uint8_t type;
    uint16_t version;                            /* HELLO */
    uint32_t sub;                                /* its number; SUBS_ARE: how many */
    uint32_t need;                               /* BEGIN: 0 for what nobody asks for */
    uint32_t age;                                /* STATE, FRESH, BEGIN */
    uint32_t mark;                               /* STATE, FRESH */
    uint8_t nup;                                 /* SUB; ctl_kca_up() */
    char feed[CTL_NAME_LEN];                     /* SUB */
    const uint8_t *ups;
    uint8_t object;                              /* CTL_KCA_ROOT ... */
    uint8_t kind;                                /* BEGIN */
    bool listed;                                 /* BEGIN */
    bool had;                                    /* STATE: the id is not in force, and only CTL_KCA_HAD octets of it */
    uint8_t state;                               /* END, DONE: the status or the result; LINK: 1 it is in use, 0 it does not answer */
    uint8_t up;                                  /* LINK */
    uint64_t token;
    const uint8_t *id, *has;                     /* 48 octets, in the buffer */
    const uint8_t *zone;                         /* NULL: there is none */
    uint16_t zone_len;
    const uint8_t *data;                         /* DATA; LINK: the text, without an end */
    size_t len;
} ctl_kca_t;

/* The frame at the start of b, written by `from`.  > 0: its length, and *f, which points into b; 0: more octets are needed; CTL_ERR: this is no frame, or not one that may come now:
 * the connection has to end.  first: none has come yet */
int ctl_kca_next(const uint8_t *b, size_t len, ctl_kca_side_t from, bool first, ctl_kca_t *f);
/* the i-th upstream of a SUB, i < nup */
void ctl_kca_up(const ctl_kca_t *f, unsigned i, ctl_kca_up_t *out);

/* The octets of the frame at out, which has room for the longest of its side.  zone NULL: none (it goes with CTL_KCA_ZONE only) */
size_t ctl_kca_put_hello(uint8_t *out);
/* 0: a name or an address that is none, or no or too many upstreams */
size_t ctl_kca_put_sub(uint8_t *out, uint32_t sub, const char *feed, const ctl_kca_up_t *up, unsigned n);
size_t ctl_kca_put_subs(uint8_t *out, uint32_t subs);
/* id NULL: no manifest is in force */
size_t ctl_kca_put_state(uint8_t *out, uint32_t sub, const uint8_t *id, uint32_t age);
/* ... and this one was in force before the start: the first octets of its id, not all of them 0 */
size_t ctl_kca_put_had(uint8_t *out, uint32_t sub, const uint8_t id[CTL_KCA_HAD], uint32_t age);
size_t ctl_kca_put_need(uint8_t *out, uint32_t need, uint32_t sub, uint8_t object, const uint8_t want[CTL_KCA_ID], const uint8_t *has, const uint8_t *zone, size_t zone_len);
/* z: for a zone, else NULL */
size_t ctl_kca_put_begin(uint8_t *out, uint64_t token, uint32_t sub, uint32_t need, uint8_t object, const ctl_kca_zone_t *z, const uint8_t id[CTL_KCA_ID], const uint8_t *zone, size_t zone_len);
/* The CTL_KCA_HDR + 8 octets in front of len octets of data, which the writer puts behind them; returns the length of the whole frame */
size_t ctl_kca_put_data(uint8_t *out, uint64_t token, size_t len);
size_t ctl_kca_put_end(uint8_t *out, uint64_t token, uint8_t status);
size_t ctl_kca_put_done(uint8_t *out, uint64_t token, uint8_t result);
size_t ctl_kca_put_not_there(uint8_t *out, uint32_t need, uint32_t sub);
/* age: not CTL_AGE_NONE */
size_t ctl_kca_put_fresh(uint8_t *out, uint32_t sub, const uint8_t id[CTL_KCA_ID], uint32_t age);
/* A STATE or FRESH that was made with the age of this moment gets the mark of it */
void ctl_kca_put_mark(uint8_t *frame, int64_t now_ms, ctl_when_t when);
/* a character that is not printable becomes '?', and what is too long is cut */
size_t ctl_kca_put_link(uint8_t *out, uint32_t sub, uint8_t up, uint8_t state, const char *text);

#endif
