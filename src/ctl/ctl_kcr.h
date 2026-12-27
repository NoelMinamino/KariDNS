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
 *   BEGIN     Backend: token (8).  The octets of this stream follow, as DATA
 *   DATA      Backend: token (8), 1 to 65,536 octets
 *   END       Backend: token (8), status (1), reserved (3), size (8), content id (48).  Without CTL_KCR_OK the last two are 0
 *   WANT      karidns-ctrl: token (8), feed (2), reserved (6), the content id it wants (48), the one that the peer has or 0 (48), name
 *   CANCEL    karidns-ctrl: token (8)
 *
 * Names are domain names in wire form, lower case (docs/krs1-spec.md 2).
 */

#include "ctl_wire.h"

#define CTL_KCR_VERSION 1
#define CTL_KCR_HDR 12
#define CTL_KCR_DATA_MAX 65536
#define CTL_KCR_FEEDS 16
#define CTL_KCR_PEERS 64
#define CTL_KCR_NAME_MAX 255
#define CTL_KCR_MAX (CTL_KCR_HDR + 8 + CTL_KCR_DATA_MAX)                 /* the longest frame of the Backend */
#define CTL_KCR_WANT_MAX (CTL_KCR_HDR + 112 + CTL_KCR_NAME_MAX)          /* ... and of karidns-ctrl */
#define CTL_KCR_ID 48

enum { CTL_KCR_HELLO = 1, CTL_KCR_FEED, CTL_KCR_FEEDS_ARE, CTL_KCR_ZONE, CTL_KCR_GONE, CTL_KCR_COMPLETE, CTL_KCR_BEGIN, CTL_KCR_DATA, CTL_KCR_END, CTL_KCR_WANT, CTL_KCR_CANCEL };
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
    uint8_t state;                               /* ZONE: 0 there, 1 unavailable; END: CTL_KCR_OK ... */
    uint32_t serial;
    uint64_t size, token;
    const uint8_t *id, *has;                     /* ZONE, END, WANT: 48 octets; WANT */
    const uint8_t *zone;                         /* ZONE, GONE, WANT: in the buffer */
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
size_t ctl_kcr_put_token(uint8_t *out, uint8_t type, uint64_t token);    /* BEGIN, CANCEL */
/* The CTL_KCR_HDR + 8 octets in front of len octets of data, which the writer puts behind them */
size_t ctl_kcr_put_data(uint8_t *out, uint64_t token, size_t len);
size_t ctl_kcr_put_end(uint8_t *out, uint64_t token, uint8_t status, uint64_t size, const uint8_t *id);
size_t ctl_kcr_put_want(uint8_t *out, uint64_t token, uint16_t feed, const uint8_t *zone, size_t zone_len, const uint8_t want[CTL_KCR_ID], const uint8_t *has);

#endif
