/*
 * ctl_rpc.c - the control RPC (docs/kdctl1-spec.md 12).  See ctl_rpc.h.
 */
#include <openssl/rand.h>
#include <stdlib.h>

#include "ctl_rpc.h"

_Static_assert(sizeof(ctl_idem_t) == 256, "12.5: 256 bytes per entry");

enum { IDEM_FREE = 0, IDEM_RUNNING = 1, IDEM_DONE = 2 };

#define SMALL CTL_POOL_SMALL
#define KIB 1024u
#define READS CTL_OPF_BACKEND
#define CHANGES (CTL_OPF_BACKEND | CTL_OPF_CHANGES)

/* The local-only commands of 12.3 have no number, so they cannot be asked for. */
static const ctl_op_t OPS[] = {
    { CTL_OP_HELLO, 0, 0, 16 * KIB, "hello" },                           /* NEXT_KEY makes it 12 KiB */
    { CTL_OP_RESULT, 0, 0, SMALL, "result" },
    { CTL_OP_STATUS, CTL_R_READ, READS, SMALL, "status" },
    { CTL_OP_ZONESTATUS, CTL_R_READ, READS, SMALL, "zonestatus" },
    { CTL_OP_OBSERVATORY, CTL_R_READ, READS, SMALL, "observatory" },
    { CTL_OP_STATS, CTL_R_READ, READS, 64 * KIB, "stats" },
    { CTL_OP_OBSPAGE, CTL_R_READ, READS, 256 * KIB, "obspage" },
    { CTL_OP_DBSTATUS, CTL_R_READ, READS, 64 * KIB, "dbstatus" },
    { CTL_OP_STORE, CTL_R_READ, READS, 64 * KIB, "store" },
    { CTL_OP_IPCSTATS, CTL_R_READ, READS, 64 * KIB, "ipcstats" },
    { CTL_OP_PLUGINS, CTL_R_READ, READS, 64 * KIB, "plugins" },
    { CTL_OP_RELOAD, CTL_R_RELOAD, CHANGES | CTL_OPF_ALONE, SMALL, "reload" },
    { CTL_OP_RELOAD_ZONE, CTL_R_RELOAD_ZONE, CHANGES, SMALL, "reload-zone" },
    { CTL_OP_RECONFIG, CTL_R_RECONFIG, CHANGES | CTL_OPF_ALONE, SMALL, "reconfig" },
    { CTL_OP_NOTIFY, CTL_R_NOTIFY, CHANGES, SMALL, "notify" },
    { CTL_OP_RETRANSFER, CTL_R_RETRANSFER, CHANGES, SMALL, "retransfer" },
    { CTL_OP_ROLLBACK, CTL_R_ROLLBACK, CHANGES, SMALL, "rollback" },
    { CTL_OP_KEY_ROTATE, 0, CTL_OPF_CHANGES, SMALL, "key-rotate" },
    { CTL_OP_KEY_NEXT_ACK, 0, CTL_OPF_CHANGES, SMALL, "key-next-ack" },
    { CTL_OP_ENROLL_CONFIRM, 0, 0, SMALL, "enroll-confirm" },            /* asking again gives the state of the window, not a stored answer */
};
#define NOPS (sizeof(OPS) / sizeof(OPS[0]))

static const char *const RIGHTS[] = { "read", "reload", "reload-zone", "reconfig", "notify", "retransfer", "rollback" };
#define NRIGHTS (sizeof(RIGHTS) / sizeof(RIGHTS[0]))

uint32_t ctl_right_from_name(const char *name) {
    for (size_t i = 0; i < NRIGHTS; i++) if (strcmp(name, RIGHTS[i]) == 0) return 1u << i;
    return 0;
}

const char *ctl_right_name(uint32_t right) {
    for (size_t i = 0; i < NRIGHTS; i++) if (right == 1u << i) return RIGHTS[i];
    return NULL;
}

const ctl_op_t *ctl_op_find(uint16_t op) {
    for (size_t i = 0; i < NOPS; i++) if (OPS[i].op == op) return &OPS[i];
    return NULL;
}

const ctl_op_t *ctl_op_by_name(const char *name) {
    for (size_t i = 0; i < NOPS; i++) if (strcmp(OPS[i].name, name) == 0) return &OPS[i];
    return NULL;
}

/* --- the idempotence table (12.5) -------------------------------------------------------------------------------------------------------- */

static bool idem_dead(const ctl_idem_t *e, uint64_t mono) { return e->state == IDEM_FREE || (e->state == IDEM_DONE && mono > e->ended && mono - e->ended >= CTL_IDEM_LIFE); }

static int idem_find(const ctl_rpc_t *r, unsigned peer, const uint8_t *id, uint64_t mono) {
    const ctl_idem_t *t = r->idem[peer];
    for (int i = 0; t && i < CTL_IDEM_ENTRIES; i++) if (!idem_dead(&t[i], mono) && memcmp(t[i].id, id, CTL_REQID_LEN) == 0) return i;
    return -1;
}

/* a free entry, else the oldest one whose answer the client has; -1: BUSY */
static int idem_place(ctl_rpc_t *r, unsigned peer, uint64_t mono) {
    if (!r->idem[peer]) r->idem[peer] = calloc(CTL_IDEM_ENTRIES, sizeof(ctl_idem_t));
    const ctl_idem_t *t = r->idem[peer];
    int at = -1;
    for (int i = 0; t && i < CTL_IDEM_ENTRIES; i++) {
        if (idem_dead(&t[i], mono)) return i;
        if (t[i].state == IDEM_DONE && t[i].acked && (at < 0 || t[i].ended < t[at].ended)) at = i;
    }
    return at;
}

/* H(request): the operation and its TLVs without IF_INSTANCE, which a client adds when it repeats a request */
static int request_hash(ctl_rpc_t *r, uint16_t op, const uint8_t *body, size_t len, uint8_t out[CTL_HASH_LEN]) {
    uint8_t o[2];
    ctl_put16(o, op);
    size_t cut = len, after = len;
    ctl_tlv_t t;
    if (ctl_tlv_find(body, len, CTL_T_IF_INSTANCE, &t)) {
        cut = (size_t)(t.val - body) - CTL_TLV_HDR;
        after = cut + CTL_TLV_HDR + t.len;
    }
    const ctl_iov_t v[] = { { o, 2 }, { body, cut }, { body + after, len - after } };
    return ctl_hash(r->c, v, 3, out);
}

/* bytes of the TLVs that are kept whole: all but TEXT, or only the two that 12.5 promises */
static size_t whole_len(const uint8_t *tlv, size_t len, bool two) {
    size_t off = 0, n = 0;
    ctl_tlv_t t;
    while (ctl_tlv_next(tlv, len, &off, &t) == 1) if (two ? t.tag == CTL_T_DETAIL_CODE || t.tag == CTL_T_NEW_LOCATOR : t.tag != CTL_T_TEXT) n += CTL_TLV_HDR + t.len;
    return n;
}

size_t ctl_rpc_shorten(const uint8_t *tlv, size_t len, uint8_t out[CTL_IDEM_RESULT]) {
    size_t off = 0, o = 0, others = whole_len(tlv, len, false);
    ctl_tlv_t t;
    /* No operation of 12.3 has more than an entry holds.  If one had, a half TLV would be worse than none, so whole ones go. */
    const bool two = others > CTL_IDEM_RESULT;
    if (two) others = whole_len(tlv, len, true);
    if (others > CTL_IDEM_RESULT) return 0;
    while (ctl_tlv_next(tlv, len, &off, &t) == 1) {
        size_t n = t.len;
        if (two && t.tag != CTL_T_TEXT && t.tag != CTL_T_DETAIL_CODE && t.tag != CTL_T_NEW_LOCATOR) continue;
        if (t.tag == CTL_T_TEXT) {
            if (CTL_IDEM_RESULT - others < CTL_TLV_HDR) continue;
            const size_t most = CTL_IDEM_RESULT - others - CTL_TLV_HDR;
            if (n > most) for (n = most; n > 0 && (t.val[n] & 0xC0) == 0x80;) n--;      /* t.val[n] would be the first byte left out */
        }
        ctl_tlv_put(out, CTL_IDEM_RESULT, &o, t.tag, t.val, n);
    }
    return o;
}

/* --- calls ----------------------------------------------------------------------------------------------------------------------------------- */

static ctl_call_t *call_of(ctl_rpc_t *r, const ctl_session_t *s, uint32_t stream) {
    for (int i = 0; i < CTL_CALLS; i++) if (r->call[i].used && r->call[i].s == s && r->call[i].stream == stream) return &r->call[i];
    return NULL;
}

unsigned ctl_rpc_in_progress(const ctl_rpc_t *r, unsigned peer) {
    unsigned n = 0;
    for (int i = 0; i < CTL_CALLS; i++) n += r->call[i].used && r->call[i].counts && r->call[i].peer == peer;
    return n;
}

static bool alone_busy(const ctl_rpc_t *r) {
    for (int i = 0; i < CTL_CALLS; i++) if (r->call[i].used && r->call[i].op->flags & CTL_OPF_ALONE && (r->call[i].waiting || r->call[i].running)) return true;
    return false;
}

/* the operation never ran, so its id is not remembered */
static void idem_drop(ctl_rpc_t *r, ctl_call_t *k) {
    if (k->idem >= 0) r->idem[k->peer][k->idem].state = IDEM_FREE;
    k->idem = -1;
}

static void call_settle(ctl_call_t *k) {
    if (!k->s && !k->waiting && !k->running) k->used = false;
}

static void on_tx_end(void *arg, ctl_conn_t *c, uint32_t id, bool acked) {
    ctl_rpc_t *r = arg;
    for (int i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *k = &r->call[i];
        if (!k->used || !k->s || &k->s->conn != c || k->stream != id) continue;
        k->s = NULL;
        if (k->waiting) {
            k->waiting = false;
            idem_drop(r, k);
        }
        if (acked && !k->late && k->idem >= 0) r->idem[k->peer][k->idem].acked = 1;
        call_settle(k);
        return;
    }
}

void ctl_rpc_attach(ctl_rpc_t *r, ctl_session_t *s) {
    s->conn.tx_end = on_tx_end;
    s->conn.arg = r;
}

int ctl_rpc_init(ctl_rpc_t *r, ctl_crypto_t *c, ctl_exec_fn exec, void *arg) {
    memset(r, 0, sizeof(*r));
    r->c = c;
    r->exec = exec;
    r->arg = arg;
    return ctl_rand(r->instance, sizeof(r->instance));
}

void ctl_rpc_free(ctl_rpc_t *r) {
    for (int i = 0; i <= CTL_PEERS; i++) free(r->idem[i]);
    memset(r, 0, sizeof(*r));
}

void ctl_rpc_forget_peer(ctl_rpc_t *r, unsigned peer) {
    for (int i = 0; i < CTL_CALLS; i++) if (r->call[i].used && r->call[i].peer == peer) r->call[i].idem = -1;
    free(r->idem[peer]);
    r->idem[peer] = NULL;
}

/* one answer in the memory that was reserved for it */
static void put_answer(ctl_session_t *s, ctl_stream_t *st, uint64_t mono, uint16_t op, const uint8_t *id, uint16_t status, const uint8_t *tlv, size_t len, bool more) {
    uint8_t env[CTL_ENV_LEN];
    ctl_env_t e = { .kind = CTL_RPC_RESPONSE, .op = op, .status = status, .flags = more ? CTL_RPC_MORE : 0, .body_len = (uint32_t)len };
    if (CTL_ENV_LEN + len > ctl_stream_room(st)) {
        e.status = CTL_ST_TOO_LARGE;
        e.body_len = 0;
        len = 0;
    }
    memcpy(e.request_id, id, CTL_REQID_LEN);
    ctl_env_put(env, &e);
    ctl_stream_write(&s->conn, st, mono, env, sizeof(env), len == 0 && !more);
    if (len) ctl_stream_write(&s->conn, st, mono, tlv, len, !more);
}

static void request_consumed(ctl_session_t *s, ctl_stream_t *st) {
    ctl_stream_consume(&s->conn, st, st->rx_ready);
    ctl_stream_announce(&s->conn, st, false);                            /* after every message, whatever its size (11.5) */
}

static void call_answer(ctl_call_t *k, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    ctl_stream_t *st = k->s ? ctl_stream_find(&k->s->conn, k->stream) : NULL;
    k->answered = true;
    if (st) put_answer(k->s, st, mono, k->op->op, k->id, status, tlv, len, false);
}

void ctl_rpc_finish(ctl_rpc_t *r, ctl_call_t *k, uint64_t mono, uint16_t status, const uint8_t *tlv, size_t len) {
    uint8_t cut[CTL_IDEM_RESULT];
    if (!k->running) return;
    k->running = false;
    if (k->op->flags & CTL_OPF_BACKEND) {
        r->backend--;
        r->places[k->peer]--;
    }
    if (k->op->flags & CTL_OPF_CHANGES) {
        len = ctl_rpc_shorten(tlv, len, cut);                            /* before the first answer, so that a repeated one is the same */
        tlv = cut;
        if (status == CTL_ST_BUSY) idem_drop(r, k);                      /* it was not executed, and comes again with the same id (12.4a) */
        if (k->idem >= 0) {
            ctl_idem_t *e = &r->idem[k->peer][k->idem];
            e->state = IDEM_DONE;
            e->status = status;
            e->ended = mono;
            e->len = (uint8_t)len;
            memcpy(e->result, cut, len);
        }
    }
    if (!k->answered) call_answer(k, mono, status, tlv, len);
    call_settle(k);
}

void ctl_rpc_progress(ctl_rpc_t *r, ctl_call_t *k, uint64_t mono) {
    (void)r;
    ctl_stream_t *st = k->s && !k->answered ? ctl_stream_find(&k->s->conn, k->stream) : NULL;
    if (st) put_answer(k->s, st, mono, k->op->op, k->id, CTL_ST_IN_PROGRESS, NULL, 0, true);
}

/* starts the operation; its request leaves the receive memory when the callback returns */
static void start(ctl_rpc_t *r, ctl_call_t *k, ctl_now_t now) {
    ctl_session_t *s = k->s;
    const uint32_t id = k->stream;
    ctl_stream_t *st = ctl_stream_find(&s->conn, id);
    k->waiting = false;
    k->running = true;
    if (k->op->flags & CTL_OPF_BACKEND) {
        r->backend++;
        r->places[k->peer]++;
        r->served[k->peer] = ++r->seq;
    }
    r->exec(r->arg, k, now, ctl_stream_data(st) + CTL_ENV_LEN, st->rx_ready - CTL_ENV_LEN);
    request_consumed(s, st);
}

/* --- admission --------------------------------------------------------------------------------------------------------------------------------- */

/* an answer without a call: nothing of it is remembered */
static void refuse(ctl_session_t *s, ctl_stream_t *st, uint64_t mono, const ctl_env_t *e, uint16_t status, const uint8_t *tlv, size_t len) {
    put_answer(s, st, mono, e->op, e->request_id, status, tlv, len, false);
    request_consumed(s, st);
}

static ctl_call_t *call_new(ctl_rpc_t *r, ctl_session_t *s, uint32_t stream, const ctl_op_t *op, const ctl_env_t *e, uint64_t mono) {
    ctl_call_t *k = r->call;
    while (k < r->call + CTL_CALLS && k->used) k++;
    if (k == r->call + CTL_CALLS) return NULL;
    *k = (ctl_call_t){ .used = true, .peer = s->peer, .s = s, .stream = stream, .op = op, .idem = -1, .seq = ++r->seq, .deadline = mono + e->deadline_ms * CTL_MSEC };
    memcpy(k->id, e->request_id, CTL_REQID_LEN);
    return k;
}

/* the outcome of an earlier request */
static void result(ctl_rpc_t *r, ctl_session_t *s, ctl_stream_t *st, uint64_t mono, const ctl_env_t *e, const uint8_t *body, size_t len) {
    ctl_tlv_t t;
    if (!ctl_tlv_find(body, len, CTL_T_QUERY_REQUEST_ID, &t)) {
        refuse(s, st, mono, e, CTL_ST_BAD_REQUEST, NULL, 0);
        return;
    }
    const int i = idem_find(r, s->peer, t.val, mono);
    const ctl_idem_t *x = i < 0 ? NULL : &r->idem[s->peer][i];
    if (!x) refuse(s, st, mono, e, CTL_ST_NOT_FOUND, NULL, 0);
    else if (x->state == IDEM_RUNNING) refuse(s, st, mono, e, CTL_ST_IN_PROGRESS, NULL, 0);
    else refuse(s, st, mono, e, x->status, x->result, x->len);
}

/* a request_id that was seen before: true when it has been answered here */
static bool repeated(ctl_rpc_t *r, ctl_session_t *s, ctl_stream_t *st, uint64_t mono, const ctl_op_t *op, const ctl_env_t *e, const uint8_t hash[CTL_HASH_LEN]) {
    const int i = idem_find(r, s->peer, e->request_id, mono);
    if (i < 0) return false;
    const ctl_idem_t *x = &r->idem[s->peer][i];
    if (memcmp(x->hash, hash, CTL_HASH_LEN) != 0) {
        refuse(s, st, mono, e, CTL_ST_BAD_REQUEST, NULL, 0);
    } else if (x->state == IDEM_RUNNING) {
        refuse(s, st, mono, e, CTL_ST_IN_PROGRESS, NULL, 0);
    } else {
        ctl_call_t *k = call_new(r, s, st->id, op, e, mono);             /* to learn when this answer is acknowledged */
        if (k) {
            k->idem = i;
            k->answered = true;
        }
        refuse(s, st, mono, e, x->status, x->result, x->len);
    }
    return true;
}

static void serve_one(ctl_rpc_t *r, ctl_session_t *s, ctl_stream_t *st, ctl_peer_budget_t *b, uint32_t rights, ctl_now_t now) {
    const uint64_t mono = now.mono;
    const uint8_t *msg = ctl_stream_data(st);
    ctl_env_t e;
    if (st->rx_ready < CTL_ENV_LEN || ctl_env_get(msg, &e) != CTL_OK || e.kind != CTL_RPC_REQUEST || e.body_len != st->rx_ready - CTL_ENV_LEN) {
        ctl_stream_reset(&s->conn, st, CTL_ST_BAD_REQUEST);              /* there is no request_id that an answer could name */
        request_consumed(s, st);
        ctl_stream_sweep(&s->conn, st);
        return;
    }
    if (ctl_stream_reserve(&s->conn, st, SMALL) != CTL_OK) return;       /* not even BUSY can be said: the request waits, unconsumed (11.5) */
    const uint8_t *body = msg + CTL_ENV_LEN;
    const size_t len = e.body_len;
    const ctl_op_t *op = ctl_op_find(e.op);
    uint8_t hash[CTL_HASH_LEN];
    ctl_tlv_t t;
    uint16_t no = CTL_ST_OK;
    if (!ctl_budget_rpc(b, mono)) no = CTL_ST_BUSY;
    else if (s->enroll != (e.op == CTL_OP_ENROLL_CONFIRM)) no = CTL_ST_DENIED;
    else if (!op) no = CTL_ST_UNKNOWN_OP;
    else if (op->right & ~rights) no = CTL_ST_DENIED;
    else if (ctl_tlv_check(body, len) != CTL_OK) no = CTL_ST_BAD_REQUEST;
    else if (ctl_tlv_find(body, len, CTL_T_IF_INSTANCE, &t) && memcmp(t.val, r->instance, sizeof(r->instance)) != 0) no = CTL_ST_INSTANCE_CHANGED;
    if (no != CTL_ST_OK) {
        refuse(s, st, mono, &e, no, NULL, 0);
        return;
    }
    if (op->op == CTL_OP_RESULT) {
        result(r, s, st, mono, &e, body, len);
        return;
    }
    const bool changes = op->flags & CTL_OPF_CHANGES;
    if (changes && request_hash(r, e.op, body, len, hash) != CTL_OK) {
        refuse(s, st, mono, &e, CTL_ST_FAILED, NULL, 0);
        return;
    }
    if (changes && repeated(r, s, st, mono, op, &e, hash)) return;
    if (ctl_rpc_in_progress(r, s->peer) >= CTL_CALLS_PEER || (op->flags & CTL_OPF_ALONE && alone_busy(r))) no = CTL_ST_BUSY;
    if (no == CTL_ST_OK && op->resp_max > SMALL) {
        ctl_stream_unreserve(&s->conn, st);
        if (ctl_stream_reserve(&s->conn, st, op->resp_max) != CTL_OK) {
            no = CTL_ST_BUSY;
            if (ctl_stream_reserve(&s->conn, st, SMALL) != CTL_OK) return;      /* only when malloc() fails */
        }
    }
    const int at = no == CTL_ST_OK && changes ? idem_place(r, s->peer, mono) : -1;
    ctl_call_t *k = no == CTL_ST_OK && (at >= 0 || !changes) ? call_new(r, s, st->id, op, &e, mono) : NULL;
    if (!k) {
        refuse(s, st, mono, &e, CTL_ST_BUSY, NULL, 0);                   /* and nothing is kept of it */
        return;
    }
    k->counts = true;
    k->idem = at;
    if (at >= 0) {
        ctl_idem_t *x = &r->idem[s->peer][at];
        /* an acknowledged answer that is being sent once more must not mark the new entry */
        for (int i = 0; i < CTL_CALLS; i++) if (&r->call[i] != k && r->call[i].used && r->call[i].peer == s->peer && r->call[i].idem == at) r->call[i].idem = -1;
        memset(x, 0, sizeof(*x));
        memcpy(x->id, e.request_id, CTL_REQID_LEN);
        memcpy(x->hash, hash, CTL_HASH_LEN);
        x->op = e.op;
        x->state = IDEM_RUNNING;
    }
    if (op->flags & CTL_OPF_BACKEND) k->waiting = true;
    else start(r, k, now);
}

void ctl_rpc_serve(ctl_rpc_t *r, ctl_session_t *s, ctl_peer_budget_t *b, uint32_t rights, ctl_now_t now) {
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *st = &s->conn.st[i];
        if (!st->used || ctl_stream_is_mine(&s->conn, st->id) || ctl_stream_is_bulk(st->id) || st->discard || st->rx_reset || st->reset) continue;
        if (st->tx_fin || st->rx_base || !ctl_stream_ended(st) || call_of(r, s, st->id)) continue;
        serve_one(r, s, st, b, rights, now);
    }
}

void ctl_rpc_tick(ctl_rpc_t *r, ctl_now_t now) {
    for (int i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *k = &r->call[i];
        if (!k->used || k->answered || now.mono < k->deadline || !(k->waiting || k->running)) continue;
        ctl_session_t *s = k->s;
        ctl_stream_t *st = s ? ctl_stream_find(&s->conn, k->stream) : NULL;
        if (k->waiting) {                                                /* it never started: BUSY, and it may come again with the same id */
            k->waiting = false;
            idem_drop(r, k);
            call_answer(k, now.mono, CTL_ST_BUSY, NULL, 0);
            if (st) request_consumed(s, st);
        } else {
            k->late = true;
            call_answer(k, now.mono, CTL_ST_TIMEOUT, NULL, 0);           /* the outcome is unknown; the operation goes on */
        }
        call_settle(k);
    }
    while (r->backend < CTL_BACKEND_PLACES) {
        ctl_call_t *best = NULL;
        for (int i = 0; i < CTL_CALLS; i++) {
            ctl_call_t *k = &r->call[i];
            if (!k->used || !k->waiting) continue;
            if (best) {
                const int d = (int)r->places[k->peer] - (int)r->places[best->peer];
                if (d > 0) continue;
                if (d == 0 && r->served[k->peer] > r->served[best->peer]) continue;
                if (d == 0 && r->served[k->peer] == r->served[best->peer] && k->seq > best->seq) continue;
            }
            best = k;
        }
        if (!best) return;
        start(r, best, now);
    }
}

/* --- initiator ---------------------------------------------------------------------------------------------------------------------------------- */

int ctl_rpc_send(ctl_conn_t *c, uint64_t mono, uint16_t op, const uint8_t id[CTL_REQID_LEN], uint32_t deadline_ms, const uint8_t *tlv, size_t len, uint32_t *stream) {
    uint8_t env[CTL_ENV_LEN];
    ctl_env_t e = { .kind = CTL_RPC_REQUEST, .op = op, .body_len = (uint32_t)len, .deadline_ms = deadline_ms };
    if (len > CTL_RPC_REQ_MAX - CTL_ENV_LEN || deadline_ms < CTL_DEADLINE_MIN || deadline_ms > CTL_DEADLINE_MAX) return CTL_ERR;
    ctl_stream_t *st = ctl_stream_open(c, mono, false);
    if (!st) return CTL_ERR_BUSY;
    memcpy(e.request_id, id, CTL_REQID_LEN);
    ctl_env_put(env, &e);
    *stream = st->id;
    if (ctl_stream_reserve(c, st, (uint32_t)(CTL_ENV_LEN + len)) != CTL_OK) {
        ctl_stream_reset(c, st, CTL_ST_BUSY);
        ctl_stream_stop(c, st, CTL_ST_BUSY);
        return CTL_ERR_BUSY;
    }
    ctl_stream_write(c, st, mono, env, sizeof(env), len == 0);
    if (len) ctl_stream_write(c, st, mono, tlv, len, true);
    return CTL_OK;
}

int ctl_rpc_recv(ctl_conn_t *c, uint32_t stream, ctl_env_t *e, const uint8_t **body, uint16_t *status) {
    ctl_stream_t *st = ctl_stream_find(c, stream);
    *status = CTL_ST_FAILED;
    if (!st || st->rx_reset || st->discard) {
        if (st && st->rx_reset) {
            *status = st->rx_code;
            st->rx_told = true;
            ctl_stream_sweep(c, st);
        }
        return CTL_ERR;
    }
    *status = CTL_ST_BAD_REQUEST;
    if (st->rx_ready < CTL_ENV_LEN) return ctl_stream_ended(st) ? CTL_ERR : 0;
    const uint8_t *m = ctl_stream_data(st);
    if (ctl_env_get(m, e) != CTL_OK || e->kind != CTL_RPC_RESPONSE) return CTL_ERR;
    if (st->rx_ready < CTL_ENV_LEN + e->body_len) return ctl_stream_ended(st) ? CTL_ERR : 0;
    if (!(e->flags & CTL_RPC_MORE)) {                                    /* the last answer: the FIN comes right after it (12.2) */
        if (st->rx_ready > CTL_ENV_LEN + e->body_len) return CTL_ERR;
        if (!ctl_stream_ended(st)) return 0;
    }
    *body = m + CTL_ENV_LEN;
    *status = e->status;
    return ctl_tlv_check(*body, e->body_len) == CTL_OK ? 1 : CTL_ERR;
}

void ctl_rpc_recv_done(ctl_conn_t *c, uint32_t stream, const ctl_env_t *e) {
    ctl_stream_t *st = ctl_stream_find(c, stream);
    if (!st) return;
    ctl_stream_consume(c, st, CTL_ENV_LEN + e->body_len);
    ctl_stream_announce(c, st, (e->flags & CTL_RPC_MORE) != 0);
    ctl_stream_sweep(c, st);
}
