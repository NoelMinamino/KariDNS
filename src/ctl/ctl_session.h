#ifndef CTL_SESSION_H
#define CTL_SESSION_H

/*
 * ctl_session.h - sessions: packet protection, the replay window, limits and the responder's table (docs/kdctl1-spec.md 5.5, 6.4, 7.4).
 */

#include "ctl_keys.h"
#include "ctl_stream.h"

#define CTL_SESSIONS 64
#define CTL_SESSIONS_KEPT 16                     /* the last places, for peers without a session */
#define CTL_UNCONFIRMED_PEER 2
#define CTL_CONFIRMED_PEER 4
_Static_assert(CTL_POOL_PEER_SESSIONS > CTL_UNCONFIRMED_PEER + CTL_CONFIRMED_PEER, "credit is kept for all sessions of a peer and one more that replaces one");
#define CTL_WINDOW 4096                          /* packets */
#define CTL_WINDOW_WORDS 128

/* RFC 6479: a ring of words, so that moving the window costs no shift */
typedef struct {
    uint64_t w[CTL_WINDOW_WORDS];
    uint64_t next;                               /* the largest number seen, plus 1 */
} ctl_window_t;
bool ctl_window_new(const ctl_window_t *w, uint64_t pn);                   /* not seen, and not older than the window */
void ctl_window_mark(ctl_window_t *w, uint64_t pn);

typedef enum { CTL_S_UNCONFIRMED = 1, CTL_S_CONFIRMED = 2 } ctl_state_t;

typedef struct {
    ctl_state_t state;
    bool initiator;
    bool enroll;                                 /* accepts ENROLL_CONFIRM only (9.2) */
    bool enroll_over;                            /* the window has closed with enroll_result; the session goes at die_at */
    uint16_t enroll_result;
    uint64_t die_at;                             /* 0: no such time */
    unsigned peer;
    int locator;                                 /* the responder's index of the locator, that is, of the pair of keys; -1 for enrollment */
    uint32_t my_index, peer_index;
    ctl_addr_t remote, local;
    uint8_t tx_key[CTL_KEY_LEN], tx_iv[CTL_IV_LEN], rx_key[CTL_KEY_LEN], rx_iv[CTL_IV_LEN];
    uint8_t exp[CTL_HASH_LEN];                   /* EXP, for rotation (10.1) */
    ctl_window_t window;
    uint64_t tx_pn, rx_count, auth_failures;
    ctl_bucket_t fail;
    uint64_t created, last_rx, last_used;
    uint8_t *next_key;                           /* the NEXT_KEY part of HELLO, signed once per session (10.2) */
    size_t next_key_len;
    ctl_conn_t conn;
} ctl_session_t;

/* Takes over the keys of its role from t.  t NULL: ctl_session_keys() brings them before the first packet; until then the session only holds its memory
 * and its credit. */
int ctl_session_init(ctl_session_t *s, bool initiator, unsigned peer, ctl_pool_t *pool, const ctl_traffic_t *t, const ctl_params_t *mine, const ctl_params_t *theirs, uint64_t mono, uint64_t rtt, uint64_t granularity);
void ctl_session_keys(ctl_session_t *s, const ctl_traffic_t *t);
void ctl_session_free(ctl_session_t *s);         /* cleanses the keys */

typedef enum {
    CTL_RX_DROP = 0,                             /* not for this session, not authentic, or seen before: silence */
    CTL_RX_OK,
    CTL_RX_CONFIRMED,                            /* the first valid packet of an UNCONFIRMED session */
    CTL_RX_END                                   /* the session is over; a CLOSE may be left to send (ctl_session_tx) */
} ctl_rx_t;
/* a DATA datagram whose header names this session, in the order of checks of 7.4 */
ctl_rx_t ctl_session_rx(ctl_crypto_t *c, ctl_session_t *s, uint64_t mono, const ctl_addr_t *src, const uint8_t *d, size_t len);
/* the next datagram to s->remote in out[CTL_DGRAM_MAX]; 0: nothing to send */
size_t ctl_session_tx(ctl_crypto_t *c, ctl_session_t *s, uint64_t mono, uint8_t *out);
bool ctl_session_rekey_due(const ctl_session_t *s, uint64_t mono);        /* start a new handshake (6.4) */
bool ctl_session_expired(const ctl_session_t *s, uint64_t mono);

/* --- the responder's table --------------------------------------------------------------------------------------------------------------------- */
typedef struct {
    ctl_session_t *s[CTL_SESSIONS];
    uint64_t full;                               /* handshakes dropped for want of a place */
    void (*ended)(void *arg, ctl_session_t *s);  /* before a session of the table is freed, whatever the reason: the last moment for what points to it.  Changes nothing here */
    void *arg;
} ctl_sesstab_t;

ctl_session_t *ctl_sesstab_find(const ctl_sesstab_t *t, uint32_t index);
unsigned ctl_sesstab_count(const ctl_sesstab_t *t, int peer, int state);   /* peer -1: all; state 0: both */
/* The place for a new UNCONFIRMED session of this peer, or CTL_ERR_LIMIT (S10).  Nothing is changed: *replaces is the place of the session
 * that ctl_sesstab_put() removes, or -1.  A session of another peer is never removed. */
int ctl_sesstab_plan(ctl_sesstab_t *t, unsigned peer, int *replaces);
void ctl_sesstab_put(ctl_sesstab_t *t, int place, int replaces, ctl_session_t *s);
/* after CTL_RX_CONFIRMED: above 4 CONFIRMED sessions the least recently used one of the peer goes */
void ctl_sesstab_confirmed(ctl_sesstab_t *t, const ctl_session_t *s);
void ctl_sesstab_drop(ctl_sesstab_t *t, int place);
/* every session of the peer (-1: any) on this locator (-1: any), but not `keep` */
unsigned ctl_sesstab_drop_all(ctl_sesstab_t *t, int peer, int locator, const ctl_session_t *keep);

#endif
