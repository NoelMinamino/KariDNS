/*
 * ctrl_call.c - `karidns-ctrl call`: requests as JSON lines on standard input, answers as JSON lines on standard output (docs/karidns-ctrl.md, the contract for programs;
 * docs/kdctl1-spec.md 12).
 *
 * The whole input is checked before the first datagram leaves, so a caller never has to find out which half of it ran.  A request whose outcome is not known is never repeated here
 * when it changes something: the caller is told ("lost", "timeout") and decides.
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "../lib/dns_json.h"
#include "ctrl_client.h"

#define INPUT_MAX 1048576
#define LINES_MAX 1024
#define LINE_MAX_LEN 65536
#define ID_MAX 64
#define ROWS_ALL_MAX 100000                      /* "all" of obspage */
#define ANSWER_MAX (16u << 20)                   /* one line of output: 1 MiB of TLVs, escaped */
#define WAIT_FIRST (100 * CTL_MSEC)              /* after BUSY; twice as long each time */
#define WAIT_LAST (2 * CTL_SEC)

enum { R_WAITS = 0, R_SENT, R_DONE };
typedef struct {
    char id[4 * ID_MAX + 1];
    const ctl_op_t *op;
    uint8_t *tlv;                                /* the request without its cursor */
    size_t len;
    uint8_t req[CTL_REQID_LEN];
    int state;
    uint32_t stream;
    uint64_t next, wait;                         /* not before; and how long after the next BUSY */
    bool sent;                                   /* at least once: it may have been executed */
    bool busy;                                   /* the last answer was BUSY: it was not executed */
    bool all;                                    /* obspage: follow next_cursor */
    uint32_t limit, rows;                        /* of `all` */
    uint8_t *cursor;                             /* where `all` goes on */
    size_t cursor_len;
    unsigned still;                              /* pages in a row without a row and with the cursor before */
} req_t;

typedef struct {
    client_t cl;
    req_t *r;
    int n, done;
    bool not_ok, any_session, stdout_gone;
} run_t;

/* === the input ================================================================================================================================================================================== */

static bool complain(int line, const char *what, const char *which) {
    cl_say("line %d: %s%s%s", line, what, which ? ": " : "", which ? which : "");
    return false;
}

static bool put(req_t *q, uint16_t tag, const void *v, size_t n) {
    uint8_t *const p = realloc(q->tlv, q->len + CTL_TLV_HDR + n);
    if (!p) return false;
    q->tlv = p;
    return ctl_tlv_put(p, q->len + CTL_TLV_HDR + n, &q->len, tag, v, n) == CTL_OK;
}

static bool put32(req_t *q, uint16_t tag, uint32_t v) {
    uint8_t b[4];
    ctl_put32(b, v);
    return put(q, tag, b, 4);
}

/* the operations that may have a member, as bits of `group` */
enum { G_ZONE = 1, G_CHANGE = 2, G_PAGE = 4, G_RELOAD_ZONE = 8, G_ROLLBACK = 16, G_RESULT = 32, G_ANY = 64 };
static unsigned group_of(uint16_t op) {
    switch (op) {
    case CTL_OP_ZONESTATUS: case CTL_OP_OBSERVATORY: case CTL_OP_STATS: case CTL_OP_PLUGINS: return G_ANY | G_ZONE;
    case CTL_OP_RELOAD_ZONE: return G_ANY | G_ZONE | G_CHANGE | G_RELOAD_ZONE;
    case CTL_OP_ROLLBACK: return G_ANY | G_ZONE | G_CHANGE | G_ROLLBACK;
    case CTL_OP_NOTIFY: case CTL_OP_RETRANSFER: return G_ANY | G_ZONE | G_CHANGE;
    case CTL_OP_OBSPAGE: return G_ANY | G_PAGE;
    case CTL_OP_RESULT: return G_ANY | G_RESULT;
    default: return G_ANY;
    }
}

static const struct { const char *name; cj_type_t type; unsigned group; } MEMBER[] = {
    { "id", CJ_STRING, G_ANY }, { "op", CJ_STRING, G_ANY }, { "zone", CJ_STRING, G_ZONE }, { "view", CJ_STRING, G_ZONE }, { "force", CJ_BOOL, G_RELOAD_ZONE }, { "local", CJ_BOOL, G_ROLLBACK },
    { "if_serial", CJ_NUMBER, G_CHANGE }, { "pattern", CJ_STRING, G_PAGE }, { "limit", CJ_NUMBER, G_PAGE }, { "cursor", CJ_STRING, G_PAGE }, { "all", CJ_BOOL, G_PAGE }, { "request_id", CJ_STRING, G_ANY },
    { "if_instance", CJ_STRING, G_ANY }, { "query_request_id", CJ_STRING, G_RESULT },
};

/* one line as a request */
static bool request_get(run_t *u, int line, const cj_doc_t *d, req_t *q) {
    const cj_member_t *const id = cj_get(d, -1, "id"), *const op = cj_get(d, -1, "op");
    if (!id || id->type != CJ_STRING || !op || op->type != CJ_STRING) return complain(line, "\"id\" and \"op\" have to be there, as strings", NULL);
    size_t chars = 0;
    for (size_t i = 0; i < id->len; i += dns_json_utf8_len(id->str + i, id->len - i)) chars++;
    if (chars < 1 || chars > ID_MAX) return complain(line, "\"id\" has 1 to 64 characters", NULL);
    memcpy(q->id, id->str, id->len);
    for (int i = 0; i < u->n; i++) if (strcmp(u->r[i].id, q->id) == 0) return complain(line, "this \"id\" was used on an earlier line", NULL);
    q->op = ctl_op_by_name(op->str);
    if (!q->op || q->op->op == CTL_OP_KEY_ROTATE || q->op->op == CTL_OP_KEY_NEXT_ACK || q->op->op == CTL_OP_ENROLL_CONFIRM || q->op->flags & CTL_OPF_FEED) return complain(line, "an operation that `call` does not have", NULL);
    const unsigned group = group_of(q->op->op);
    const bool changes = q->op->flags & CTL_OPF_CHANGES;
    uint32_t options = 0;
    for (int i = 0; i < d->n; i++) {
        const cj_member_t *const m = &d->m[i];
        size_t k = 0;
        while (k < sizeof(MEMBER) / sizeof(MEMBER[0]) && strcmp(MEMBER[k].name, m->key) != 0) k++;
        if (m->in >= 0 || k == sizeof(MEMBER) / sizeof(MEMBER[0])) return complain(line, "a member that is not known", NULL);      /* (not said which: it is the caller's text, and goes to a log) */
        if (strcmp(m->key, "force") == 0 && q->op->op == CTL_OP_RELOAD) return complain(line, "`reload` has no force from afar; use karictl on the server", NULL);
        if (!(MEMBER[k].group & group)) return complain(line, "a member that this operation does not have", MEMBER[k].name);
        if (MEMBER[k].type != m->type) return complain(line, "a member of the wrong type", MEMBER[k].name);
        if (m->type == CJ_BOOL && m->on && (strcmp(m->key, "force") == 0 || strcmp(m->key, "local") == 0)) options = 1;
    }
    const cj_member_t *m;
    uint8_t b[1200];
    if ((m = cj_get(d, -1, "zone"))) {
        if (m->len < 1 || m->len > 1004 || !put(q, CTL_T_ZONE, m->str, m->len)) return complain(line, "\"zone\" has 1 to 1004 octets", NULL);
    } else if (group & G_ZONE && q->op->op != CTL_OP_STATS && q->op->op != CTL_OP_PLUGINS) {
        return complain(line, "this operation needs a \"zone\"", NULL);
    }
    if ((m = cj_get(d, -1, "view")) && (m->len < 1 || m->len > 63 || !put(q, CTL_T_VIEW, m->str, m->len))) return complain(line, "\"view\" has 1 to 63 octets", NULL);
    if (options && !put32(q, CTL_T_OPTIONS, options)) return complain(line, "out of memory", NULL);
    if ((m = cj_get(d, -1, "if_serial")) && (m->num > UINT32_MAX || !put32(q, CTL_T_IF_SERIAL, (uint32_t)m->num))) return complain(line, "\"if_serial\" is a number up to 4294967295", NULL);
    if ((m = cj_get(d, -1, "pattern")) && (m->len > 255 || !put(q, CTL_T_PATTERN, m->str, m->len))) return complain(line, "\"pattern\" has 255 octets at most", NULL);
    m = cj_get(d, -1, "all");
    q->all = m && m->on;
    q->limit = q->all ? ROWS_ALL_MAX : 0;
    if ((m = cj_get(d, -1, "limit"))) {
        if (m->num < 1 || m->num > ROWS_ALL_MAX) return complain(line, "\"limit\" is a number from 1 to 100000", NULL);
        q->limit = (uint32_t)m->num;
    }
    if ((m = cj_get(d, -1, "cursor"))) {
        const long n = cj_unbase64(m->str, m->len, b, 1100);
        if (n < 1) return complain(line, "\"cursor\" is not the next_cursor of an answer", NULL);
        q->cursor = malloc((size_t)n);
        if (!q->cursor) return complain(line, "out of memory", NULL);
        memcpy(q->cursor, b, (size_t)n);
        q->cursor_len = (size_t)n;
    }
    if ((m = cj_get(d, -1, "query_request_id"))) {
        if (!cj_unhex(m->str, b, 16) || !put(q, CTL_T_QUERY_REQUEST_ID, b, 16)) return complain(line, "\"query_request_id\" has 32 hexadecimal digits", NULL);
    } else if (group & G_RESULT) {
        return complain(line, "`result` needs a \"query_request_id\"", NULL);
    }
    const cj_member_t *const inst = cj_get(d, -1, "if_instance");
    if (inst && (!cj_unhex(inst->str, b, 16) || !put(q, CTL_T_IF_INSTANCE, b, 16))) return complain(line, "\"if_instance\" has 32 hexadecimal digits", NULL);
    if ((m = cj_get(d, -1, "request_id"))) {
        if (!cj_unhex(m->str, q->req, sizeof(q->req))) return complain(line, "\"request_id\" has 32 hexadecimal digits", NULL);
        /* after a restart of karidns-ctrl on the server its table is empty, and the request would run again (12.5) */
        if (changes && !inst) return complain(line, "\"request_id\" of a request that changes something needs \"if_instance\" beside it", NULL);
    } else if (ctl_rand(q->req, sizeof(q->req)) != CTL_OK) {
        return complain(line, "no random numbers", NULL);
    }
    return true;
}

static void req_free(req_t *q) {
    free(q->tlv);
    free(q->cursor);
}

/* standard input as a whole; false: said */
static bool input_read(run_t *u) {
    char *const b = malloc(INPUT_MAX + 1);
    size_t n = 0;
    ssize_t k = b ? 1 : -1;
    while (k > 0 && n <= INPUT_MAX) {
        k = read(STDIN_FILENO, b + n, INPUT_MAX + 1 - n);
        if (k < 0 && errno == EINTR) k = 1;
        else if (k > 0) n += (size_t)k;
    }
    bool ok = k == 0;
    if (!ok) cl_say("standard input: %s", k < 0 ? strerror(errno) : "more than 1 MiB");
    int line = 0;
    for (size_t at = 0; ok && at < n;) {
        const char *const nl = memchr(b + at, '\n', n - at);
        const size_t len = nl ? (size_t)(nl - (b + at)) : n - at;
        char err[200];
        cj_doc_t d;
        line++;
        if (len > LINE_MAX_LEN) ok = complain(line, "longer than 64 KiB", NULL);
        else if (u->n == LINES_MAX) ok = complain(line, "more than 1,024 requests", NULL);
        if (!ok) break;
        ok = cj_parse(&d, b + at, len, err, sizeof(err)) || complain(line, err, NULL);
        req_t *const r = ok ? realloc(u->r, (size_t)(u->n + 1) * sizeof(*r)) : NULL;
        if (r) {
            u->r = r;
            memset(&r[u->n], 0, sizeof(*r));
            ok = request_get(u, line, &d, &r[u->n]);
            u->n++;                              /* (counted in any case: it is freed with the others) */
        } else {
            ok = false;
        }
        cj_free(&d);
        at += len + 1;
    }
    if (ok && u->n == 0) {
        cl_say("standard input has no request: one JSON object per line is expected");
        ok = false;
    }
    free(b);
    return ok;
}

/* === the output ===================================================================================================================================================================================== */

static const char *const LOCAL_NO_ANSWER = "no-answer", *const LOCAL_LOST = "lost";

static const char *status_word(uint16_t st) { return st == CTL_ST_OK ? "ok" : ctl_status_name(st); }

static const char *status_text(uint16_t st) {
    switch (st) {
    case CTL_ST_DENIED: return "this host does not have the right, or permissions-ceiling of the server does not allow it";
    case CTL_ST_UNKNOWN_OP: return "the server does not know this operation";
    case CTL_ST_BUSY: return "the server had no room for the request until the time was up; it was not executed";
    case CTL_ST_TIMEOUT: return "the operation took longer than the time limit; its outcome is not known";
    case CTL_ST_INSTANCE_CHANGED: return "karidns-ctrl was started again on the server; look at the state before you repeat this";
    case CTL_ST_BACKEND_DOWN: return "the DNS process does not answer the control channel";
    default: return NULL;
    }
}

static void line_open(const run_t *u, const req_t *q, const char *status, cj_out_t *o) {
    cj_out_init(o, ANSWER_MAX);
    cj_open(o, NULL, '{');
    cj_str(o, "id", q->id, strlen(q->id));
    cj_str(o, "op", q->op->name, strlen(q->op->name));
    cj_str(o, "status", status, strlen(status));
    cj_hex(o, "request_id", q->req, sizeof(q->req));
    if (u->cl.hello) cj_hex(o, "instance", u->cl.instance, sizeof(u->cl.instance));
}

/* Whole lines, each as soon as it is there.  When nobody reads any more, what is under way still ends as it should; there is only nobody to tell */
static void line_write(run_t *u, cj_out_t *o) {
    cj_close(o, '}');
    cj_raw(o, "\n");
    if (!u->stdout_gone && !cl_out(&u->cl, STDOUT_FILENO, o->p, o->len)) u->stdout_gone = u->not_ok = true;
    cj_out_free(o);
}

/* a line without an answer of the server */
static void line_local(run_t *u, req_t *q, const char *status, const char *text) {
    cj_out_t o;
    line_open(u, q, status, &o);
    cj_str(&o, "text", text, strlen(text));
    line_write(u, &o);
    q->state = R_DONE;
    u->done++;
    u->not_ok = true;
}

/* a name of a member that comes from the server */
static bool name_ok(const uint8_t *s, size_t n) {
    for (size_t i = 0; i < n; i++) if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-')) return false;
    return n >= 1 && n <= 64;
}

/* the NAMED_* TLVs of b[0..len) as members; false: a name that is not one, or that comes twice */
static bool named(const uint8_t *b, size_t len, cj_out_t *o) {
    size_t off = 0;
    ctl_tlv_t t;
    while (ctl_tlv_next(b, len, &off, &t) == 1) {
        const uint8_t *name, *v;
        size_t nl, vl;
        char key[65];
        if (t.tag < CTL_T_NAMED_U64 || t.tag > CTL_T_NAMED_BOOL) continue;
        ctl_tlv_named(&t, &name, &nl, &v, &vl);
        if (!name_ok(name, nl)) return false;
        size_t before = 0;
        ctl_tlv_t e;
        while (ctl_tlv_next(b, len, &before, &e) == 1 && e.val != t.val) {
            const uint8_t *en, *ev;
            size_t el, evl;
            if (e.tag < CTL_T_NAMED_U64 || e.tag > CTL_T_NAMED_BOOL) continue;
            ctl_tlv_named(&e, &en, &el, &ev, &evl);
            if (el == nl && memcmp(en, name, nl) == 0) return false;
        }
        memcpy(key, name, nl);
        key[nl] = '\0';
        if (t.tag == CTL_T_NAMED_U64) cj_u64(o, key, ctl_get64(v));
        else if (t.tag == CTL_T_NAMED_I64) cj_i64(o, key, (int64_t)ctl_get64(v));
        else if (t.tag == CTL_T_NAMED_BOOL) cj_bool(o, key, v[0]);
        else cj_str(o, key, (const char *)v, vl);
    }
    return true;
}

/* "data" of an answer; false: it is not valid.  *rows: how many it has */
static bool data(const uint8_t *b, size_t len, cj_out_t *o, uint32_t *rows, bool with_cursor) {
    size_t off = 0;
    ctl_tlv_t t;
    bool some = false;
    *rows = 0;
    while (ctl_tlv_next(b, len, &off, &t) == 1) {
        some |= (t.tag >= CTL_T_NAMED_U64 && t.tag <= CTL_T_NAMED_BOOL) || t.tag == CTL_T_RECORD || (t.tag == CTL_T_CURSOR && with_cursor);
        *rows += t.tag == CTL_T_RECORD;
    }
    if (!some) return true;
    cj_open(o, "data", '{');
    if (!named(b, len, o)) return false;
    if (*rows) {
        cj_open(o, "rows", '[');
        for (off = 0; ctl_tlv_next(b, len, &off, &t) == 1;) {
            if (t.tag != CTL_T_RECORD) continue;
            cj_open(o, NULL, '{');
            if (!named(t.val, t.len, o)) return false;
            cj_close(o, '}');
        }
        cj_close(o, ']');
    }
    if (with_cursor && ctl_tlv_find(b, len, CTL_T_CURSOR, &t)) cj_base64(o, "next_cursor", t.val, t.len);
    cj_close(o, '}');
    return true;
}

static void line_answer(run_t *u, req_t *q, uint16_t st, const uint8_t *b, size_t len, bool more, bool with_cursor, uint32_t *rows) {
    cj_out_t o;
    ctl_tlv_t t;
    line_open(u, q, status_word(st), &o);
    if (more) cj_bool(&o, "more", true);
    if (ctl_tlv_find(b, len, CTL_T_DETAIL_CODE, &t)) cj_str(&o, "code", (const char *)t.val, t.len);
    if (ctl_tlv_find(b, len, CTL_T_TEXT, &t)) cj_str(&o, "text", (const char *)t.val, t.len);
    else if (status_text(st)) cj_str(&o, "text", status_text(st), strlen(status_text(st)));
    if (!data(b, len, &o, rows, with_cursor) || o.bad) {
        cj_out_free(&o);
        return line_local(u, q, "failed", "the answer of the server is not valid");
    }
    line_write(u, &o);
    if (more) return;
    q->state = R_DONE;
    u->done++;
    if (st != CTL_ST_OK) u->not_ok = true;
}

/* === the requests ====================================================================================================================================================================================== */

/* the TLVs that go out now: those of the line, and for obspage where it goes on and how many rows are wanted */
static bool send_one(run_t *u, req_t *q, uint64_t mono) {
    uint8_t b[4096 + 1200];
    size_t n = q->len;
    if (n > 4096) return false;                  /* (no line can make so many: zone, view, pattern) */
    if (n) memcpy(b, q->tlv, n);
    if (q->cursor) ctl_tlv_put(b, sizeof(b), &n, CTL_T_CURSOR, q->cursor, q->cursor_len);
    if (q->limit) ctl_tlv_put_u32(b, sizeof(b), &n, CTL_T_LIMIT, q->limit - q->rows);
    const uint64_t ms = mono < u->cl.end ? (u->cl.end - mono) / CTL_MSEC : 0;
    const uint32_t deadline = ms < CTL_DEADLINE_MIN ? CTL_DEADLINE_MIN : ms > CTL_DEADLINE_MAX ? CTL_DEADLINE_MAX : (uint32_t)ms;
    if (ctl_rpc_send(&u->cl.s.conn, mono, q->op->op, q->req, deadline, b, n, &q->stream) != CTL_OK) return false;
    q->state = R_SENT;
    q->sent = true;
    q->busy = false;
    return true;
}

/* one page of `all`: true, another one is to be asked for, or it was said why not.  The server looks at a part of its zones for each page, so one without a row is not the end: that is a page
 * without a cursor.  Such a page is not written */
static bool page_next(run_t *u, req_t *q, const uint8_t *b, size_t len) {
    ctl_tlv_t t;
    uint32_t rows = 0;
    size_t off = 0;
    while (ctl_tlv_next(b, len, &off, &t) == 1) rows += t.tag == CTL_T_RECORD;
    if (!ctl_tlv_find(b, len, CTL_T_CURSOR, &t) || rows >= q->limit - q->rows) return false;
    q->still = rows == 0 && q->cursor && t.len == q->cursor_len && memcmp(t.val, q->cursor, t.len) == 0 ? q->still + 1 : 0;
    uint8_t *const c = malloc(t.len);
    if (q->still > 2 || !c || ctl_rand(q->req, sizeof(q->req)) != CTL_OK) {
        free(c);
        line_local(u, q, "failed", q->still > 2 ? "the list of the server does not go on" : "out of memory");
        return true;
    }
    memcpy(c, t.val, t.len);
    free(q->cursor);
    q->cursor = c;
    q->cursor_len = t.len;
    if (rows) line_answer(u, q, CTL_ST_OK, b, len, true, false, &rows);
    if (q->state == R_DONE) return true;         /* the page was not valid, and that was said */
    q->rows += rows;
    q->state = R_WAITS;
    q->sent = false;
    return true;
}

static void answer(run_t *u, req_t *q, uint16_t st, const uint8_t *b, size_t len) {
    const uint64_t mono = cl_now().mono;
    uint32_t rows;
    if (st == CTL_ST_BUSY && mono + q->wait < u->cl.end) {               /* not executed: the same request once more, a little later */
        q->state = R_WAITS;
        q->busy = true;
        q->next = mono + q->wait;
        q->wait = q->wait * 2 > WAIT_LAST ? WAIT_LAST : q->wait * 2;
        return;
    }
    if (st == CTL_ST_OK && q->all && page_next(u, q, b, len)) return;
    line_answer(u, q, st, b, len, false, true, &rows);
}

/* the answers that have come */
static void answers(run_t *u) {
    for (int i = 0; i < u->n && u->cl.up; i++) {
        req_t *const q = &u->r[i];
        ctl_env_t e;
        const uint8_t *b;
        uint16_t st;
        if (q->state != R_SENT) continue;
        const int rc = ctl_rpc_recv(&u->cl.s.conn, q->stream, &e, &b, &st);
        if (rc == 0) continue;
        if (rc < 0) {
            answer(u, q, st, NULL, 0);
            continue;
        }
        if (e.op != q->op->op || memcmp(e.request_id, q->req, sizeof(q->req)) != 0) {
            ctl_stream_t *const s = ctl_stream_find(&u->cl.s.conn, q->stream);
            if (s) {
                ctl_stream_reset(&u->cl.s.conn, s, CTL_ST_BAD_REQUEST);
                ctl_stream_stop(&u->cl.s.conn, s, CTL_ST_BAD_REQUEST);
            }
            line_local(u, q, "failed", "the answer of the server is not valid");
            continue;
        }
        if (!(e.flags & CTL_RPC_MORE)) answer(u, q, st, b, e.body_len);
        ctl_rpc_recv_done(&u->cl.s.conn, q->stream, &e);
    }
}

/* The session is over.  What was on its way and changes something is lost; what only reads may be asked again */
static void session_lost(run_t *u, bool again) {
    for (int i = 0; i < u->n; i++) {
        req_t *const q = &u->r[i];
        if (q->state != R_SENT) continue;
        if (again && !(q->op->flags & CTL_OPF_CHANGES)) q->state = R_WAITS;
        else line_local(u, q, LOCAL_LOST, "the session ended after the request had been sent; its outcome is not known");
    }
}

/* sends what may go now, 8 at a time (12.4a); returns when the next one is due */
static uint64_t send_due(run_t *u) {
    const uint64_t mono = cl_now().mono;
    uint64_t next = u->cl.end;
    int under_way = 0;
    for (int i = 0; i < u->n; i++) under_way += u->r[i].state == R_SENT;
    for (int i = 0; i < u->n && under_way < CTL_CALLS_PEER; i++) {
        req_t *const q = &u->r[i];
        if (q->state != R_WAITS) continue;
        if (q->next > mono) {
            if (q->next < next) next = q->next;
            continue;
        }
        if (!send_one(u, q, mono)) return mono + 10 * CTL_MSEC;          /* a stream has to end first */
        under_way++;
    }
    return next;
}

static void work(run_t *u) {
    bool second = false;
    while (u->done < u->n && cl_now().mono < u->cl.end) {
        const uint64_t next = send_due(u);
        const bool alive = cl_pump(&u->cl, next);
        if (alive) {
            answers(u);
            continue;
        }
        session_lost(u, !second);
        if (second || u->done == u->n) break;
        second = true;                           /* one more session, for what was not sent or only reads */
        if (cl_session(&u->cl) != CL_OK || cl_hello(&u->cl) != CL_OK) break;
    }
    session_lost(u, false);
    for (int i = 0; i < u->n; i++) {
        req_t *const q = &u->r[i];
        if (q->state != R_WAITS) continue;
        if (q->busy) line_local(u, q, status_word(CTL_ST_BUSY), status_text(CTL_ST_BUSY));
        else if (q->sent) line_local(u, q, LOCAL_LOST, "the session ended before the answer came; the request changes nothing and can be repeated");
        else line_local(u, q, LOCAL_NO_ANSWER, "not sent: the time was up, or there was no session any more");
    }
}

int cl_cmd_call(const char *state_dir, const char *name, int profile_fd, int out_fd, unsigned timeout_s) {
    static run_t u;
    memset(&u, 0, sizeof(u));
    signal(SIGPIPE, SIG_IGN);
    int rc = cl_open(&u.cl, state_dir, timeout_s);
    u.cl.out_fd = out_fd;
    if (rc == CL_OK) rc = cl_key_load(&u.cl, false);
    if (rc == CL_OK) rc = name ? cl_profile_disk(&u.cl, name) : cl_profile_fd(&u.cl, profile_fd);
    if (rc == CL_OK && !input_read(&u)) rc = CL_LOCAL;
    for (int i = 0; i < u.n; i++) u.r[i].wait = WAIT_FIRST;
    if (rc == CL_OK) rc = cl_connect(&u.cl);
    if (rc == CL_OK) rc = cl_sandbox(&u.cl);
    if (rc == CL_OK) rc = cl_session(&u.cl);
    if (rc == CL_OK) rc = cl_hello(&u.cl);
    if (rc == CL_OK) {
        work(&u);
        rc = u.not_ok ? CL_NOT_OK : CL_OK;
    } else if (rc == CL_NO_ANSWER) {
        for (int i = 0; i < u.n; i++) line_local(&u, &u.r[i], LOCAL_NO_ANSWER, "no session with the server; nothing was sent");
    }
    cl_free(&u.cl);
    for (int i = 0; i < u.n; i++) req_free(&u.r[i]);
    free(u.r);
    return rc;
}
