/*
 * ctrl_kcw.c - karidns-ctrl's end of the connection to the Backend (docs/kdctl1-spec.md 14.7).  See ctrl_kcw.h.
 */
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

#include "ctrl_kcw.h"

bool ctrl_kcw_open(ctrl_kcw_t *k, int in, int out) {
    memset(k, 0, sizeof(*k));
    k->in = in;
    k->out = out;
    k->ib = malloc(CTL_KCW_RESP_MAX);
    k->ob = malloc(CTRL_KCW_OUT);
    if (!k->ib || !k->ob) return false;
    k->olen = ctl_kcw_put_hello(k->ob, 0);
    return true;
}

void ctrl_kcw_free(ctrl_kcw_t *k) {
    free(k->ib);
    free(k->ob);
    memset(k, 0, sizeof(*k));
    k->over = true;
}

/* Nobody answers any more.  What only reads did not happen for the peer; what changes the server may have happened: TIMEOUT says that nobody knows.  Every call gives its place back */
static void end(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now, const char *why) {
    k->up = false;
    k->over = true;
    k->why = why;
    for (int i = 0; i < CTL_CALLS; i++) {
        ctl_call_t *const c = &r->call[i];
        if (c->used && c->running && c->op->flags & CTL_OPF_BACKEND) ctl_rpc_finish(r, c, now.mono, c->op->flags & CTL_OPF_CHANGES ? CTL_ST_TIMEOUT : CTL_ST_BACKEND_DOWN, NULL, 0);
    }
}

void ctrl_kcw_exec(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_call_t *call, ctl_now_t now, const char *peer, uint32_t rights, const uint8_t *tlv, size_t len) {
    uint8_t token[CTL_REQID_LEN];
    uint64_t ms = call->deadline > now.mono ? (call->deadline - now.mono) / CTL_MSEC : 0;
    if (!k->up) return ctl_rpc_finish(r, call, now.mono, CTL_ST_BACKEND_DOWN, NULL, 0);
    if (len > CTL_KCW_REQ_MAX - CTL_KCW_REQ_HDR) return ctl_rpc_finish(r, call, now.mono, CTL_ST_TOO_LARGE, NULL, 0);
    if (ms < CTL_DEADLINE_MIN) ms = CTL_DEADLINE_MIN;
    if (ms > CTL_DEADLINE_MAX) ms = CTL_DEADLINE_MAX;
    if (k->olen + CTL_KCW_REQ_HDR + len > CTRL_KCW_OUT) {
        memmove(k->ob, k->ob + k->oat, k->olen - k->oat);
        k->olen -= k->oat;
        k->oat = 0;
    }
    ctl_kcw_token_put(token, (uint32_t)(call - r->call), call->seq);
    const size_t n = ctl_kcw_put_request(k->ob + k->olen, CTRL_KCW_OUT - k->olen, peer, rights, call->op->op, (uint32_t)ms, token, tlv, len);
    if (n == 0) return ctl_rpc_finish(r, call, now.mono, CTL_ST_BUSY, NULL, 0);
    k->olen += n;
}

void ctrl_kcw_write(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now) {
    while (ctrl_kcw_waiting(k)) {
        const ssize_t n = write(k->out, k->ob + k->oat, k->olen - k->oat);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return;
        if (n <= 0) return end(k, r, now, NULL);
        k->oat += (size_t)n;
    }
    k->oat = k->olen = 0;
}

/* The call that this answer is for: it runs, it is the same one still, and it asked the Backend for this */
static ctl_call_t *call_of(ctl_rpc_t *r, const ctl_env_t *e) {
    uint32_t slot;
    uint64_t seq;
    if (!ctl_kcw_token_get(e->request_id, &slot, &seq) || slot >= CTL_CALLS) return NULL;
    ctl_call_t *const c = &r->call[slot];
    return c->used && c->running && c->seq == seq && c->op->op == e->op && c->op->flags & CTL_OPF_BACKEND ? c : NULL;
}

/* NULL, or how the frame breaks the rules */
static const char *frame(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now, const ctl_kcw_t *f) {
    if (f->type == CTL_KCW_HELLO && f->version != CTL_KCW_VERSION) return "it speaks another version";
    if (f->type != CTL_KCW_RESPONSE) {
        k->up = true;
        k->ceiling = f->ceiling;
        return NULL;
    }
    ctl_call_t *const c = call_of(r, &f->env);
    if (!c) {
        k->strays++;
        return NULL;
    }
    if (CTL_ENV_LEN + (size_t)f->env.body_len > c->op->resp_max) return "an answer is too long";
    if (k->more && f->env.status == CTL_ST_OK) {
        static uint8_t b[CTL_KCW_RESP_MAX];
        size_t n = f->env.body_len;
        memcpy(b, f->tlv, n);
        k->more(k->arg, f->env.op, b, c->op->resp_max - CTL_ENV_LEN, &n);
        ctl_rpc_finish(r, c, now.mono, CTL_ST_OK, b, n);
        return NULL;
    }
    ctl_rpc_finish(r, c, now.mono, f->env.status, f->tlv, f->env.body_len);      /* (also when the peer has got TIMEOUT meanwhile: the place is free) */
    return NULL;
}

void ctrl_kcw_read(ctrl_kcw_t *k, ctl_rpc_t *r, ctl_now_t now) {
    size_t used = 0;
    if (k->over) return;
    const ssize_t got = read(k->in, k->ib + k->ilen, CTL_KCW_RESP_MAX - k->ilen);      /* (there is always room: a whole frame does not stay) */
    if (got < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (got <= 0) return end(k, r, now, NULL);
    k->ilen += (size_t)got;
    for (;;) {
        ctl_kcw_t f;
        const int n = ctl_kcw_next(k->ib + used, k->ilen - used, CTL_KCW_BACKEND, !k->up, &f);
        if (n == 0) break;
        const char *const bad = n < 0 ? "what it sent is no answer" : frame(k, r, now, &f);
        if (bad) return end(k, r, now, bad);
        used += (size_t)n;
    }
    memmove(k->ib, k->ib + used, k->ilen - used);
    k->ilen -= used;
}
