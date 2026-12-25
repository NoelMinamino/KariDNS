#ifndef CTL_KCW_H
#define CTL_KCW_H

/*
 * ctl_kcw.h - KCW1, what karidns-ctrl and the Backend of the server say to each other (docs/kdctl1-spec.md 14.7): two pipes, a stream of frames in each
 * direction.  Pure code for both ends: neither trusts the other, so everything that a frame can say wrongly is refused here, once for both.
 *
 *   frame     "KCW1" || type (1) || reserved (3) || length of the body (4) || body
 *   HELLO     both, the first frame and only the first: version (2), reserved (2), ceiling (4; the Backend's, 0 from karidns-ctrl)
 *   CEILING   Backend: ceiling (4), after a reload
 *   REQUEST   karidns-ctrl: peer (64), rights (4), reserved (4), envelope of 12.2 (40), TLVs
 *   RESPONSE  Backend: envelope (40), TLVs
 *
 * The request_id of the inner envelope is the token of the call: slot (4) || seq (8) || 0 (4).  The Backend gives it back and does not look at it.  The
 * types 16 to 31 are reserved for bulk transfers; like every other type they are an error in this version.
 */

#include "ctl_rpc.h"

#define CTL_KCW_VERSION 1
#define CTL_KCW_HDR 12
#define CTL_KCW_HELLO_LEN (CTL_KCW_HDR + 8)
#define CTL_KCW_CEILING_LEN (CTL_KCW_HDR + 4)
#define CTL_KCW_REQ_HDR (CTL_KCW_HDR + 72 + CTL_ENV_LEN)                 /* a REQUEST without TLVs */
#define CTL_KCW_RESP_HDR (CTL_KCW_HDR + CTL_ENV_LEN)
#define CTL_KCW_REQ_MAX 8192                     /* whole frames */
#define CTL_KCW_RESP_MAX (CTL_KCW_HDR + 262144)  /* 262144: the largest resp_max of an operation of the Backend */

enum { CTL_KCW_HELLO = 1, CTL_KCW_CEILING = 2, CTL_KCW_REQUEST = 3, CTL_KCW_RESPONSE = 4 };
typedef enum { CTL_KCW_DAEMON, CTL_KCW_BACKEND } ctl_kcw_side_t;

typedef struct {
    uint8_t type;
    uint16_t version;                            /* HELLO */
    uint32_t ceiling;                            /* HELLO, CEILING */
    char peer[CTL_NAME_LEN];                     /* REQUEST */
    uint32_t rights;                             /* REQUEST: of the peer, within the ceiling that karidns-ctrl knows */
    ctl_env_t env;                               /* REQUEST, RESPONSE */
    const uint8_t *tlv;                          /* env.body_len octets that have passed ctl_tlv_check(), in the buffer */
} ctl_kcw_t;

/* The frame at the start of b, written by `from`.  > 0: its length, and *f; 0: more octets are needed; CTL_ERR: this is no frame, or not one that may come now, and there is no
 * way to find the next one: the connection has to end.  first: none has come yet */
int ctl_kcw_next(const uint8_t *b, size_t len, ctl_kcw_side_t from, bool first, ctl_kcw_t *f);

size_t ctl_kcw_put_hello(uint8_t out[CTL_KCW_HELLO_LEN], uint32_t ceiling);
size_t ctl_kcw_put_ceiling(uint8_t out[CTL_KCW_CEILING_LEN], uint32_t ceiling);
/* the octets written; 0: more than CTL_KCW_REQ_MAX or cap */
size_t ctl_kcw_put_request(uint8_t *out, size_t cap, const char *peer, uint32_t rights, uint16_t op, uint32_t deadline_ms, const uint8_t token[CTL_REQID_LEN], const uint8_t *tlv, size_t len);
/* The CTL_KCW_RESP_HDR octets before the len octets of TLVs of an answer, which the writer has put behind them already */
void ctl_kcw_put_response(uint8_t out[CTL_KCW_RESP_HDR], uint16_t op, uint16_t status, const uint8_t token[CTL_REQID_LEN], size_t len);

void ctl_kcw_token_put(uint8_t out[CTL_REQID_LEN], uint32_t slot, uint64_t seq);
/* false: not a token (the last four octets) */
bool ctl_kcw_token_get(const uint8_t in[CTL_REQID_LEN], uint32_t *slot, uint64_t *seq);

#endif
