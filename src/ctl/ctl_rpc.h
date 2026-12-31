#ifndef CTL_RPC_H
#define CTL_RPC_H

/*
 * ctl_rpc.h - the control RPC: operations, admission, idempotence, and both ends of a request (docs/kdctl1-spec.md 12).
 *
 * The responder runs an operation through one callback.  It answers with ctl_rpc_finish(), at once or later; the request's bytes stay in the
 * receive memory until then or until the operation has started, so credit follows the work.
 */

#include "ctl_session.h"

/* --- operations (12.3) ----------------------------------------------------------------------------------------------------------------- */
enum {
    CTL_OP_HELLO = 0x0001, CTL_OP_RESULT = 0x0002, CTL_OP_STATUS = 0x0101, CTL_OP_ZONESTATUS = 0x0102, CTL_OP_OBSERVATORY = 0x0103,
    CTL_OP_STATS = 0x0104, CTL_OP_OBSPAGE = 0x0105, CTL_OP_DBSTATUS = 0x0106, CTL_OP_STORE = 0x0107, CTL_OP_IPCSTATS = 0x0108,
    CTL_OP_PLUGINS = 0x0109, CTL_OP_REPLSTATUS = 0x010a, CTL_OP_RELOAD = 0x0201, CTL_OP_RELOAD_ZONE = 0x0202, CTL_OP_RECONFIG = 0x0203, CTL_OP_NOTIFY = 0x0204,
    CTL_OP_RETRANSFER = 0x0205, CTL_OP_ROLLBACK = 0x0206, CTL_OP_KEY_ROTATE = 0x0301, CTL_OP_KEY_NEXT_ACK = 0x0302,
    CTL_OP_ENROLL_CONFIRM = 0x0303, CTL_OP_REPL_HEAD = 0x0401, CTL_OP_REPL_CHANGES = 0x0402, CTL_OP_REPL_PLAN = 0x0403, CTL_OP_REPL_BUCKETS = 0x0404,
    CTL_OP_REPL_EXPIRE = 0x0405
};

/* rights (12.4) */
enum { CTL_R_READ = 1, CTL_R_RELOAD = 2, CTL_R_RELOAD_ZONE = 4, CTL_R_RECONFIG = 8, CTL_R_NOTIFY = 16, CTL_R_RETRANSFER = 32, CTL_R_ROLLBACK = 64, CTL_R_BULK_GET = 128 };
#define CTL_R_ALL 0xff
uint32_t ctl_right_from_name(const char *name);  /* 0: unknown */
const char *ctl_right_name(uint32_t right);      /* one bit; NULL: unknown */

enum {
    CTL_OPF_CHANGES = 1,                         /* changes state: goes through the idempotence table */
    CTL_OPF_ALONE = 2,                           /* one at a time over all peers */
    CTL_OPF_BACKEND = 4,                         /* takes one of the 32 places of the server process */
    CTL_OPF_FEED = 8                             /* of the distribution of zones: karidns-ctrl answers it, and `karidns-ctrl call` does not have it */
};
typedef struct {
    uint16_t op;
    uint8_t right;                               /* 0: any peer */
    uint8_t flags;
    uint32_t resp_max;                           /* memory for the answer, taken before the operation runs */
    const char *name;
} ctl_op_t;
const ctl_op_t *ctl_op_find(uint16_t op);
const ctl_op_t *ctl_op_by_name(const char *name);

/* --- responder ----------------------------------------------------------------------------------------------------------------------------- */
#define CTL_CALLS_PEER 8
#define CTL_CALLS (CTL_SESSIONS * CTL_CALLS_PEER)
#define CTL_BACKEND_PLACES 32
#define CTL_IDEM_ENTRIES 64
#define CTL_IDEM_RESULT 176
#define CTL_IDEM_LIFE (600 * CTL_SEC)

typedef struct {
    uint8_t id[CTL_REQID_LEN], hash[CTL_HASH_LEN];
    uint64_t ended;
    uint16_t op, status;
    uint8_t state;                               /* 0 free, 1 running, 2 done */
    uint8_t acked;
    uint8_t len;
    uint8_t reserved;
    uint8_t result[CTL_IDEM_RESULT];
} ctl_idem_t;

typedef struct {
    bool used;
    bool waiting;                                /* for a place of the server process; not started */
    bool running;
    bool answered;
    bool late;                                   /* the answer was TIMEOUT, and the operation still ran */
    bool counts;                                 /* as one of the peer's 8 requests in progress */
    unsigned peer;
    ctl_session_t *s;                            /* NULL: nobody waits for the answer any more */
    uint32_t stream;
    const ctl_op_t *op;
    int idem;                                    /* entry in the peer's table, or -1 */
    uint64_t deadline, seq;
    uint8_t id[CTL_REQID_LEN];
} ctl_call_t;

/* body: the TLVs, checked with ctl_tlv_check(); valid until the callback returns.  The callback MUST NOT free or drop call->s (nor revoke its peer): the
 * caller goes on with the session and its stream.  To end a session from here, let it end later, for example with ctl_session_t.die_at. */
typedef void (*ctl_exec_fn)(void *arg, ctl_call_t *call, ctl_now_t now, const uint8_t *body, size_t len);

typedef struct {
    ctl_crypto_t *c;
    ctl_exec_fn exec;
    void *arg;
    uint8_t instance[16];
    ctl_call_t call[CTL_CALLS];
    ctl_idem_t *idem[CTL_PEERS + 1];             /* 64 entries each, allocated with the first state-changing request */
    uint8_t places[CTL_PEERS + 1];               /* of the server process, held by each peer */
    uint64_t served[CTL_PEERS + 1];
    unsigned backend;
    uint64_t seq;
} ctl_rpc_t;

int ctl_rpc_init(ctl_rpc_t *r, ctl_crypto_t *c, ctl_exec_fn exec, void *arg);
void ctl_rpc_free(ctl_rpc_t *r);
/* makes the session tell this table when answers are acknowledged; right after ctl_session_init() */
void ctl_rpc_attach(ctl_rpc_t *r, ctl_session_t *s);
/* takes every complete request of the session.  rights: the peer's rights AND the ceiling. */
void ctl_rpc_serve(ctl_rpc_t *r, ctl_session_t *s, ctl_peer_budget_t *b, uint32_t rights, ctl_now_t now);
/* gives free places of the server process to the waiting peers that hold the fewest (12.4a), and ends what is over its deadline */
void ctl_rpc_tick(ctl_rpc_t *r, ctl_now_t now);
void ctl_rpc_finish(ctl_rpc_t *r, ctl_call_t *call, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len);
/* one IN_PROGRESS answer with MORE, before the final one */
void ctl_rpc_progress(ctl_rpc_t *r, ctl_call_t *call, uint64_t mono);
void ctl_rpc_forget_peer(ctl_rpc_t *r, unsigned peer);                     /* its table goes (revocation, end of an enrollment) */
unsigned ctl_rpc_in_progress(const ctl_rpc_t *r, unsigned peer);
/* Makes the TLVs fit into the 176 bytes of an entry; the new length (12.5).  Only TEXT is cut, between two UTF-8 characters.  If the others alone are too
 * long, DETAIL_CODE and NEW_LOCATOR are kept whole and the rest is left out; 0 if even these two do not fit, which takes a code of more than 148 bytes. */
size_t ctl_rpc_shorten(const uint8_t *tlv, size_t len, uint8_t out[CTL_IDEM_RESULT]);

/* --- initiator --------------------------------------------------------------------------------------------------------------------------------- */
/* a request on a new stream; CTL_ERR_BUSY: all streams are in use, or no memory */
int ctl_rpc_send(ctl_conn_t *c, uint64_t mono, uint16_t op, const uint8_t id[CTL_REQID_LEN], uint32_t deadline_ms, const uint8_t *tlv, size_t len, uint32_t *stream);
/* 1: a whole answer in *e and *body (e->body_len bytes), until ctl_rpc_recv_done(); 0: not yet; CTL_ERR: the stream was reset (*status, a code
 * of 12.6, given once) or the answer is not valid (BAD_REQUEST).
 * Checked here: the envelope, the TLVs, and that nothing but FIN follows an answer without MORE.  Left to the caller, which knows what it asked: that e->op
 * and e->request_id are those of the request, and e->status.  An answer to something else, like CTL_ERR with BAD_REQUEST, means a broken server: the
 * caller uses nothing of it and ends the stream with ctl_stream_reset() and ctl_stream_stop(), or the session. */
int ctl_rpc_recv(ctl_conn_t *c, uint32_t stream, ctl_env_t *e, const uint8_t **body, uint16_t *status);
void ctl_rpc_recv_done(ctl_conn_t *c, uint32_t stream, const ctl_env_t *e);

#endif
