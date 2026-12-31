#ifndef CTL_KCR_H
#define CTL_KCR_H

/*
 * ctl_kcr.h - KCR1, how the zones of the feeds come from the Backend of the server to karidns-ctrl (docs/kdctl1-spec.md 14.10): two pipes beside those of KCW1, a stream of frames in
 * each direction.  Pure code for both ends: neither trusts the other, so everything that a frame can say wrongly by itself is refused here, once for both.
 *
 *   frame     "KCR1" || type (1) || reserved (3) || length of the body (4) || body
 *   HELLO     both, the first frame and only the first: version (2), reserved (2)
 *   FEED      Backend: number (2), peers (2), definition (8), name (64), then each peer (64).  The feeds are numbered 0, 1, 2 ...  Another definition is another feed, whatever its name
 *             and number: nothing that was said of the one before holds for it
 *   FEEDS     Backend: how many feeds there are (2), reserved (2).  The list is whole now: a feed that is not in it is gone
 *   ZONE      Backend: feed (2), state (1), reserved (1), serial (4), size (8), content id (48), name.  The last four of an unavailable zone: 0 and the name
 *   GONE      Backend: feed (2), reserved (2), name
 *   COMPLETE  Backend: feed (2), reserved (2).  What was said of this feed until here is a whole set
 *   BEGIN     Backend: token (8), kind (1), reserved (3), age (4) of the version that is given.  The octets of this stream follow, as DATA: KRS1, or with kind 1 KRD1, the difference from the version that the peer has
 *   DATA      Backend: token (8), 1 to 65,536 octets
 *   END       Backend: token (8), status (1), reserved (3), size (8), content id (48).  Without CTL_KCR_OK the last two are 0.  The size is that of the stream that was sent, the id that of the
 *             zone: with kind 1 the size of the difference, and the id of the version that it makes
 *   WANT      karidns-ctrl: token (8), feed (2), reserved (6), the content id it wants (48), the one that the peer has or 0 (48), name
 *   CANCEL    karidns-ctrl: token (8)
 *   AGE       Backend: feed (2), reserved (2), age (4), mark (4), ctl_when_mark(), CTL_MARK32.  The zones of the feed that OLD does not name were confirmed so long ago; without this frame it is 0 (13.5).  It goes on from there
 *   OLD       Backend: feed (2), state (1), reserved (1), age (4), name.  State 1: this zone was confirmed so long ago; 0: it is as all others again, and the age is 0
 *   DIFF      Backend: feed (2), reserved (2), content id of the version before (48), that of the present one (48), size (8), name: there is a difference between the two, of so many octets.
 *             It holds until the next ZONE or GONE of this zone, or a DIFF with size 0 and ids of 0: there is none any more
 *
 * An age: ctl_age.h.  AGE and OLD of a set stand behind its last ZONE and GONE and in front of its COMPLETE; outside a set they hold at once.  GONE, and a ZONE that is unavailable, end the OLD of a zone.
 * Names are domain names in wire form, lower case (docs/krs1-spec.md 2).
 */

#include "ctl_age.h"
#include "ctl_wire.h"

#define CTL_KCR_VERSION 2
#define CTL_KCR_HDR 12
#define CTL_KCR_DATA_MAX 65536
#define CTL_KCR_FEEDS 16
#define CTL_KCR_PEERS 64
#define CTL_KCR_NAME_MAX 255
#define CTL_KCR_MAX (CTL_KCR_HDR + 8 + CTL_KCR_DATA_MAX)                 /* the longest frame of the Backend */
#define CTL_KCR_WANT_MAX (CTL_KCR_HDR + 112 + CTL_KCR_NAME_MAX)          /* ... and of karidns-ctrl */
#define CTL_KCR_ID 48

enum { CTL_KCR_HELLO = 1, CTL_KCR_FEED, CTL_KCR_FEEDS_ARE, CTL_KCR_ZONE, CTL_KCR_GONE, CTL_KCR_COMPLETE, CTL_KCR_BEGIN, CTL_KCR_DATA, CTL_KCR_END, CTL_KCR_WANT, CTL_KCR_CANCEL,
       CTL_KCR_AGE, CTL_KCR_OLD, CTL_KCR_DIFF };
enum { CTL_KCR_WHOLE = 0, CTL_KCR_KRD1 = 1 };    /* BEGIN: the kind of the stream, as in a batch (13.5) */
enum { CTL_KCR_OK = 0, CTL_KCR_NOT_THERE = 1, CTL_KCR_FAILED = 2 };      /* END: the zone is not in the feed or unavailable; it could not be written */
typedef enum { CTL_KCR_DAEMON, CTL_KCR_BACKEND } ctl_kcr_side_t;

typedef struct {
    uint8_t type;
    uint16_t version;                            /* HELLO */
    uint16_t feed;                               /* its number; FEEDS_ARE: how many */
    uint16_t npeers;                             /* FEED; ctl_kcr_peer() */
    char name[CTL_NAME_LEN];                     /* FEED */
    uint64_t def;                                /* FEED: its definition, what decides which zones it has */
    const uint8_t *peers;
    uint8_t state;                               /* ZONE: 0 there, 1 unavailable; END: CTL_KCR_OK ...; OLD: 1 it is, 0 no longer */
    uint8_t kind;                                /* BEGIN */
    uint32_t serial;
    uint32_t age;                                /* AGE, OLD, BEGIN */
    uint32_t mark;                               /* AGE */
    uint64_t size, token;
    const uint8_t *id, *has;                     /* ZONE, END, WANT, DIFF: 48 octets; WANT, DIFF: the version of the peer, the one before */
    const uint8_t *zone;                         /* ZONE, GONE, WANT, OLD, DIFF: in the buffer */
    uint16_t zone_len;
    const uint8_t *data;                         /* DATA */
    size_t len;
} ctl_kcr_t;

/* The frame at the start of b, written by `from`.  > 0: its length, and *f, which points into b; 0: more octets are needed; CTL_ERR: this is no frame, or not one that may come now:
 * the connection has to end.  first: none has come yet */
int ctl_kcr_next(const uint8_t *b, size_t len, ctl_kcr_side_t from, bool first, ctl_kcr_t *f);
/* the i-th peer of a FEED, i < npeers */
void ctl_kcr_peer(const ctl_kcr_t *f, unsigned i, char out[CTL_NAME_LEN]);

/* The octets of the frame at out, which has room for the longest of its kind */
size_t ctl_kcr_put_hello(uint8_t *out);
/* 0: a name that is none, or too many peers */
size_t ctl_kcr_put_feed(uint8_t *out, uint16_t feed, uint64_t def, const char *name, char *const *peers, unsigned n);
size_t ctl_kcr_put_feeds(uint8_t *out, uint16_t feeds);
/* id NULL: the zone is unavailable */
size_t ctl_kcr_put_zone(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len, uint32_t serial, uint64_t size, const uint8_t *id);
size_t ctl_kcr_put_gone(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len);
size_t ctl_kcr_put_complete(uint8_t *out, uint16_t feed);
/* age: how old this version of the zone is (13.5), CTL_AGE_NONE: that is not known */
size_t ctl_kcr_put_begin(uint8_t *out, uint64_t token, uint8_t kind, uint32_t age);
size_t ctl_kcr_put_cancel(uint8_t *out, uint64_t token);
/* The CTL_KCR_HDR + 8 octets in front of len octets of data, which the writer puts behind them */
size_t ctl_kcr_put_data(uint8_t *out, uint64_t token, size_t len);
size_t ctl_kcr_put_end(uint8_t *out, uint64_t token, uint8_t status, uint64_t size, const uint8_t *id);
size_t ctl_kcr_put_want(uint8_t *out, uint64_t token, uint16_t feed, const uint8_t *zone, size_t zone_len, const uint8_t want[CTL_KCR_ID], const uint8_t *has);
size_t ctl_kcr_put_age(uint8_t *out, uint16_t feed, uint32_t age);
/* ... of a feed whose zones do not begin here: 1 at least, with its mark */
size_t ctl_kcr_put_age_at(uint8_t *out, uint16_t feed, int64_t now_ms, ctl_when_t when);
/* age CTL_AGE_NONE: the zone is as all others again */
size_t ctl_kcr_put_old(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len, uint32_t age);
/* size 0: there is none any more, and the ids are not looked at */
size_t ctl_kcr_put_diff(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len, const uint8_t from[CTL_KCR_ID], const uint8_t to[CTL_KCR_ID], uint64_t size);

#endif
