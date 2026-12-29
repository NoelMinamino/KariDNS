#ifndef CTL_HS_H
#define CTL_HS_H

/*
 * ctl_hs.h - handshake, enrollment and rotation: the initiator, and the responder with its peers, sessions and replay state
 * (docs/kdctl1-spec.md 7, 9, 10).
 *
 * Nothing here does I/O: datagrams go out through a callback, durable writes through callbacks that return only when the data is safe.
 */

#include "ctl_budget.h"
#include "ctl_reasm.h"
#include "ctl_replay.h"
#include "ctl_rpc.h"
#include "ctl_session.h"

typedef void (*ctl_send_fn)(void *arg, const ctl_addr_t *to, const ctl_addr_t *from, const uint8_t *d, size_t len);

/* === the initiator (7.1, 9.2) ============================================================================================================ */

#define CTL_RESEND (1 * CTL_SEC)                 /* the same datagrams once more */

/* what was derived for one (ct, x_R) */
typedef struct {
    bool ready;
    uint8_t prk[CTL_HASH_LEN], th2[CTL_HASH_LEN], key[CTL_KEY_LEN], iv[CTL_IV_LEN];
} ctl_pair_t;

typedef struct {
    bool used, resent;
    uint64_t ts, sent;                           /* the timestamp, and when it was sent (monotonic) */
    uint8_t hs_id[CTL_HSID_LEN];
    ctl_eph_t eph;
    ctl_params_t params;
    uint8_t th1[CTL_HASH_LEN], sig_i[CTL_SIG_LEN];
    uint8_t dgram[CTL_FRAG_MAX][CTL_DGRAM_MAX];
    ctl_cand_t cand;
    ctl_pair_t pair[CTL_PAIRS];
    unsigned verified;                           /* signature checks spent on it */
} ctl_attempt_t;

typedef struct {
    ctl_crypto_t *c;
    bool enroll;
    const ctl_sigkey_t *self;
    ctl_sigkey_t server;                         /* HS: a copy of the known key; EN: what EN2 brought, valid after success */
    uint8_t locator[CTL_LOCATOR_LEN];
    ctl_ftk_t ftk;
    ctl_enroll_keys_t en;
    uint8_t fpr_r[CTL_FPR_LEN];
    uint8_t name_i[CTL_NAME_LEN];
    ctl_addr_t remote, local;
    uint64_t last_sent;                          /* the largest timestamp used so far; the caller loads it */
    int (*save_last_sent)(void *arg, uint64_t ts, uint64_t *mono);       /* durable; *mono: the time after that, a slow disk takes seconds */
    ctl_send_fn send;
    void *arg;
    ctl_attempt_t *att[2];                       /* the newest first: an answer to either is accepted */
    unsigned attempts;
    uint64_t next_attempt;
    uint64_t hs2_bad, dropped;                   /* one counter for every failure of an answer (6.5) */
    /* after success */
    bool done;
    ctl_params_t mine, theirs;
    ctl_traffic_t traffic;
    uint64_t rtt;                                /* 0 when the message had been sent twice */
    uint8_t new_locator[CTL_LOCATOR_LEN];        /* EN2 */
    char server_name[CTL_NAME_LEN];
} ctl_init_t;

int ctl_init_connect(ctl_init_t *i, ctl_crypto_t *c, const ctl_sigkey_t *self, const uint8_t server_pk[CTL_PK_LEN], const uint8_t locator[CTL_LOCATOR_LEN]);
/* the code as it was typed; name: the suggestion for the server's log (9.2) */
int ctl_init_enroll(ctl_init_t *i, ctl_crypto_t *c, const ctl_sigkey_t *self, const char *code, const char *name);
/* Sends what is due: the first attempt, the same bytes after 1 s, a new attempt 3, 6 and 12 s after the last one.  CTL_ERR_LIMIT: last_sent is
 * more than W ahead of the clock, by *ahead; nothing is sent (7.1 step 2).  CTL_ERR_IO: last_sent could not be stored. */
int ctl_init_tick(ctl_init_t *i, ctl_now_t now, uint64_t *ahead);
uint64_t ctl_init_deadline(const ctl_init_t *i);
/* a datagram from the server; 1: i->done, and ctl_init_session() can be called */
int ctl_init_datagram(ctl_init_t *i, ctl_now_t now, const ctl_addr_t *src, const uint8_t *d, size_t len);
/* the session, with a PING queued that confirms the keys to the responder */
int ctl_init_session(ctl_init_t *i, ctl_session_t *s, ctl_now_t now, uint64_t granularity);
void ctl_init_free(ctl_init_t *i);

/* rotation from the peer's side: the TLVs of KEY_ROTATE (10.1), and the check of NEXT_KEY in the answer to HELLO (10.2) */
#define CTL_ROTATE_TLVS (3 * CTL_TLV_HDR + CTL_PK_LEN + 2 * CTL_SIG_LEN)
int ctl_rotate_request(ctl_crypto_t *c, const ctl_session_t *s, const ctl_sigkey_t *old_key, const ctl_sigkey_t *new_key, const uint8_t h_server[CTL_HASH_LEN], uint8_t out[CTL_ROTATE_TLVS]);
/* 1: next and locator are filled; 0: there is no NEXT_KEY; CTL_ERR: it is not genuine */
int ctl_next_key_check(ctl_crypto_t *c, const ctl_session_t *s, const ctl_sigkey_t *server, const uint8_t h_self[CTL_HASH_LEN], const uint8_t *tlv, size_t len, ctl_sigkey_t *next, uint8_t locator[CTL_LOCATOR_LEN]);

/* === the responder ======================================================================================================================== */

enum { CTL_LOG_CRIT = 0, CTL_LOG_ERROR = 1, CTL_LOG_WARNING = 2, CTL_LOG_NOTICE = 3 };

typedef struct {
    ctl_send_fn send;
    bool (*may_send)(void *arg);                                 /* is there room for a datagram of a session?  false: none is made now, and the caller comes with ctl_resp_tick() when there is; NULL: always */
    bool (*allowed)(void *arg, const ctl_addr_t *src);           /* allow-from (S3); NULL: everyone */
    /* save_peers / save_server MUST write to a temp file + fsync + atomic rename (and fsync dir):
     * returning an error MUST mean the previous on-disk file is still intact (never report failure
     * after the new file has already replaced the old one, e.g. on post-rename dir fsync). */
    int (*save_peers)(void *arg);                                /* writes r->peer, r->loc, r->revoked, durably */
    int (*save_server)(void *arg, const uint8_t *seed, const uint8_t *next);      /* server.key; next NULL: none */
    ctl_replay_write_fn write_replay;
    ctl_exec_fn exec;                                            /* the operations of the server process */
    void (*bulk)(void *arg, ctl_session_t *s, ctl_now_t now);    /* bulk streams, after each packet and at least once a second; NULL: every transfer is refused */
    void (*session_end)(void *arg, ctl_session_t *s);            /* it is freed next, whatever ends it: every transfer of it has to be freed now.  No call of ctl_resp_*() from here */
    void (*log)(void *arg, int level, const char *text);
    void *arg;
} ctl_resp_cb_t;

enum { CTL_KEY_NONE = 0, CTL_KEY_ACTIVE = 1, CTL_KEY_PENDING = 2 };
#define CTL_PENDING_TTL (7ULL * 86400 * CTL_SEC)

typedef struct {
    bool used;
    char name[CTL_NAME_LEN];
    uint32_t rights;
    uint8_t state[2];                            /* CTL_KEY_* */
    uint64_t since[2];                           /* wall clock: when a PENDING key was stored */
    ctl_sigkey_t key[2];
    bool next_acked;                             /* it has confirmed the server's NEXT key */
    ctl_peer_budget_t budget;
} ctl_peer_t;

/* a locator names a pair of keys */
typedef struct {
    bool used;
    uint8_t locator[CTL_LOCATOR_LEN];
    uint16_t peer;
    uint8_t key;                                 /* of the peer: 0 or 1 */
    uint8_t server;                              /* 0 the current key, 1 NEXT */
    int replay;                                  /* its record */
    uint64_t met;                                /* wall clock of the last answered handshake since the start; 0: none */
    ctl_ftk_t ftk;
    ctl_loc_budget_t budget;
} ctl_loc_t;

typedef struct {
    bool open, bound, confirmed;
    const char *refused;                         /* a client had the right code and a key that cannot be enrolled: why (9.3).  It hears nothing */
    char name[CTL_NAME_LEN];                     /* from root; the suggestion of the client is in `suggested` */
    char suggested[CTL_NAME_LEN];
    uint32_t rights;
    bool expect;                                 /* a fingerprint was given in advance (9.4) */
    bool expect_key;                             /* ... or the whole key, as its hash */
    uint8_t fpr[CTL_FPR_LEN], h_pk[CTL_HASH_LEN];
    uint64_t until, last_ts;
    ctl_enroll_keys_t keys;
    ctl_sigkey_t key;                            /* once bound */
    uint8_t locator[CTL_LOCATOR_LEN];
    ctl_addr_t from;
    ctl_loc_budget_t budget;
    ctl_peer_budget_t calls;                     /* of its sessions, which have no peer yet: the requests (12.4a) */
} ctl_window_enroll_t;

/* why a datagram was dropped: the step of 7.2 */
enum {
    CTL_D_FORMAT = 0, CTL_D_LOCATOR, CTL_D_ADDRESS, CTL_D_TIME, CTL_D_BUDGET, CTL_D_TAG, CTL_D_SLOT, CTL_D_BODY, CTL_D_VERIFY_BUDGET, CTL_D_SIGNATURE,
    CTL_D_LIMIT, CTL_D_SHARE, CTL_D_STORAGE, CTL_D_DATA, CTL_D_COUNT
};

#define CTL_LOC_HASH 1024
#define CTL_REVOKED_MAX 16384
#define CTL_ENROLL_MINUTES 10
#define CTL_UNSAVED 16                           /* peers that are out, and it is not stored; what is beyond is stored all the same */
typedef struct {
    ctl_crypto_t *c;
    ctl_resp_cb_t cb;
    char name[CTL_NAME_LEN];
    uint8_t seed[2][CTL_SIGSEED_LEN];
    ctl_sigkey_t server[2];
    bool have_next;
    uint32_t ceiling;                            /* permissions-ceiling (12.4): ctl_resp_policy() */
    uint64_t granularity;
    ctl_budget_t budget;
    ctl_reasm_t reasm;
    ctl_replay_t replay;
    ctl_sesstab_t sess;
    ctl_pool_t pool;
    ctl_rpc_t rpc;
    ctl_peer_t peer[CTL_PEERS];
    ctl_loc_t loc[CTL_LOCATORS];
    uint16_t loc_hash[CTL_LOC_HASH];             /* index + 1 */
    uint64_t hash_key[2];
    uint8_t (*revoked)[CTL_HASH_LEN];            /* the oldest first, at most CTL_REVOKED_MAX */
    unsigned nrevoked;
    bool unsaved;                                /* `peers` could not be written when a peer was revoked or removed: the file still has it */
    struct { char name[CTL_NAME_LEN]; bool revoked; } unsaved_peer[CTL_UNSAVED];      /* which; they stay when another change has stored it, for the one who repeats the command, until a peer of that name is enrolled */
    unsigned nunsaved;
    ctl_window_enroll_t win;
    uint64_t storage_logged, full_logged, verify_logged;      /* when it was said last, monotonic; 0: never */
    uint64_t next_expiry;                        /* the next look at PENDING keys */
    uint64_t drops[CTL_D_COUNT], handshakes;
} ctl_resp_t;

/* A new responder; next NULL: no NEXT key.  Then ctl_resp_load_peer() for each entry of `peers`, ctl_resp_load_revoked(), and at last
 * ctl_resp_load_replay().  CTL_ERR_NO_PQ: this libcrypto cannot do it. */
int ctl_resp_new(ctl_resp_t **out, ctl_crypto_t *c, const ctl_resp_cb_t *cb, const char *name, const uint8_t seed[CTL_SIGSEED_LEN], const uint8_t *next, uint64_t bulk_bits, uint64_t granularity, ctl_now_t now);
void ctl_resp_free(ctl_resp_t *r);

typedef struct {
    const char *name;
    uint32_t rights;
    bool next_acked;
    struct { uint8_t state; uint64_t since; const uint8_t *pk; } key[2];
    struct { bool used; uint8_t key, server; const uint8_t *locator; } loc[CTL_LOCATORS_PER_PEER];
} ctl_peer_load_t;
int ctl_resp_load_peer(ctl_resp_t *r, const ctl_peer_load_t *p, ctl_now_t now);     /* the peer's index */
/* a full list loses its oldest hash, with a WARNING */
int ctl_resp_load_revoked(ctl_resp_t *r, const uint8_t h_pk[CTL_HASH_LEN]);
unsigned ctl_resp_load_replay(ctl_resp_t *r, const uint8_t *file, size_t len, ctl_now_t now);     /* how many locators went into recovery */

void ctl_resp_datagram(ctl_resp_t *r, ctl_now_t now, const ctl_addr_t *src, const ctl_addr_t *dst, const uint8_t *d, size_t len);
/* everything that time brings: retransmissions, answers that are ready, ends of sessions, windows and PENDING keys; returns when to call again */
uint64_t ctl_resp_tick(ctl_resp_t *r, ctl_now_t now);

/* --- what root asks for on the local socket (9, 10).  Names that do not exist: CTL_ERR_NOT_FOUND ----------------------------------------------- */
/* CTL_ERR_BUSY: a window is open.  CTL_ERR: the name is taken or not valid, or no place is left. */
int ctl_resp_enroll(ctl_resp_t *r, ctl_now_t now, const char *name, uint32_t rights, unsigned minutes, const uint8_t *expect_fpr, const uint8_t *expect_pk, char code[CTL_CODE_TEXT]);
/* CTL_ERR_NOT_FOUND: no window waits for this name and fingerprint.  CTL_ERR_IO: it could not be stored, and the window stays open.  CTL_ERR: another
 * peer has the key by now, or it was revoked; the window is closed. */
int ctl_resp_approve(ctl_resp_t *r, ctl_now_t now, const char *name, const uint8_t fpr[CTL_FPR_LEN]);
int ctl_resp_cancel(ctl_resp_t *r, ctl_now_t now);
/* CTL_ERR_IO: the peer is gone from memory, but a restart would bring it back.  The same name again stores it: CTL_OK then */
int ctl_resp_revoke(ctl_resp_t *r, const char *name);
/* The same without a word about its keys: with a new code they can be enrolled again.  Not when somebody else may have one of them */
int ctl_resp_remove(ctl_resp_t *r, const char *name);
/* CTL_ERR_BUSY: a peer has a PENDING key.  CTL_ERR_IO: `peers` or server.key could not be written, and there is no NEXT. */
int ctl_resp_rotate_server(ctl_resp_t *r, bool drop_pending);
/* CTL_ERR_BUSY: an enrollment window is open.  CTL_ERR_LIMIT: *unconfirmed peers have not confirmed NEXT, and force is not set. */
int ctl_resp_rotate_finish(ctl_resp_t *r, ctl_now_t now, bool force, unsigned *unconfirmed);
int ctl_resp_find_peer(const ctl_resp_t *r, const char *name);
/* A new permissions-ceiling, or cb.allowed() has a new answer.  What has become narrower holds for open sessions as well: one from an address that is not allowed any more ends without
 * an octet, one that has lost a right with CLOSE.  How many ended */
unsigned ctl_resp_policy(ctl_resp_t *r, ctl_now_t now, uint32_t ceiling);

#endif
