/*
 * ctrl_bulk_reg.c - the bulk transfers of `karidns-ctrl serve` (docs/kdctl1-spec.md 13).  See ctrl_bulk_reg.h.
 */
#include <stdlib.h>

#include "ctrl_bulk_reg.h"

static const ctrl_bulk_type_t *type_find(const ctrl_bulk_reg_t *g, uint16_t type) {
    for (unsigned i = 0; i < g->ntypes; i++) if (g->type[i]->type == type) return g->type[i];
    return NULL;
}

bool ctrl_bulk_register(ctrl_bulk_reg_t *g, const ctrl_bulk_type_t *t) {
    if (g->ntypes == CTRL_BULK_TYPES || type_find(g, t->type)) return false;
    g->type[g->ntypes++] = t;
    return true;
}

/* The transfer leaves the table before anybody hears of it */
static void xfer_end(ctrl_bulk_reg_t *g, unsigned i) {
    ctrl_bulk_xfer_t *const x = g->x[i];
    const ctl_bulk_result_t r = x->b.result == CTL_BULK_RUNNING ? CTL_BULK_ABORTED : x->b.result;
    g->x[i] = g->x[--g->n];
    g->x[g->n] = NULL;
    ctl_bulk_free(&x->b);
    x->t->end(x->t->arg, x->obj, r, x->b.resume);
    free(x);
}

void ctrl_bulk_session_end(ctrl_bulk_reg_t *g, const ctl_session_t *s) {
    for (unsigned i = 0; i < g->n;) {
        if (g->x[i]->s != s) {
            i++;
            continue;
        }
        g->x[i]->b.result = CTL_BULK_ABORTED;
        g->x[i]->b.resume = ctl_bulk_resume(&g->x[i]->b);
        xfer_end(g, i);
    }
}

static uint16_t refusal(int rc) { return rc == CTL_ERR_NOT_FOUND ? CTL_ST_NOT_FOUND : rc == CTL_ERR_BUSY ? CTL_ST_BUSY : CTL_ST_FAILED; }

/* Opens the object and starts the transfer.  CTL_ST_OK, or the reason of the refusal */
static uint16_t xfer_start(ctrl_bulk_reg_t *g, ctl_session_t *s, ctl_stream_t *st, const char *peer, uint32_t rights, ctl_now_t now, bool get, ctl_bulk_desc_t *d) {
    const ctrl_bulk_type_t *const t = type_find(g, d->object_type);
    if (!t || (get ? !t->get_open : !t->put_open)) return CTL_ST_NOT_FOUND;
    if ((get ? t->right_get : t->right_put) & ~rights) return CTL_ST_DENIED;
    if (!get && d->total_len > t->total_max) return CTL_ST_TOO_LARGE;
    if (g->n == CTRL_BULK_XFERS) return CTL_ST_BUSY;      /* (ctl_stream.c refuses a third stream of a session, so there is room for all) */
    ctrl_bulk_xfer_t *const x = calloc(1, sizeof(*x));
    if (!x) return CTL_ST_BUSY;
    ctl_bulk_io_t io = { NULL, NULL, NULL };
    const uint32_t most = d->chunk_size;
    int rc = get ? t->get_open(t->arg, peer, d->object_id, d, &io, &x->obj) : t->put_open(t->arg, peer, d, &io, &x->obj, &d->start_chunk);
    if (rc != CTL_OK) {
        free(x);
        return refusal(rc);
    }
    uint16_t no = CTL_ST_BUSY;
    if (get && d->chunk_size > most) {           /* the peer takes no chunk of this size */
        no = CTL_ST_TOO_LARGE;
        rc = CTL_ERR;
    } else {
        rc = get ? ctl_bulk_give(&x->b, g->c, &s->conn, st, now.mono, d, &io) : ctl_bulk_take(&x->b, g->c, &s->conn, st, now.mono, d, t->total_max, &io);
        if (rc == CTL_ERR) no = CTL_ST_BAD_REQUEST;      /* a start_chunk beyond the end */
    }
    if (rc != CTL_OK) {
        t->end(t->arg, x->obj, CTL_BULK_ABORTED, 0);
        free(x);
        return no;
    }
    x->s = s;
    x->t = t;
    g->x[g->n++] = x;
    return CTL_ST_OK;
}

/* a stream that the peer has opened and nobody has looked at yet */
static bool fresh(const ctl_session_t *s, const ctl_stream_t *st) {
    return st->used && ctl_stream_is_bulk(st->id) && !ctl_stream_is_mine(&s->conn, st->id) && !st->discard && !st->reset && !st->rx_reset && !st->tx_fin && !st->rx_base;
}

static void pump(ctrl_bulk_reg_t *g, const ctl_session_t *s, ctl_now_t now) {
    for (unsigned i = 0; i < g->n;) {
        if (g->x[i]->s != s || ctl_bulk_pump(&g->x[i]->b, now.mono) == CTL_BULK_RUNNING) i++;
        else xfer_end(g, i);
    }
}

void ctrl_bulk_serve(ctrl_bulk_reg_t *g, ctl_session_t *s, const char *peer, uint32_t rights, ctl_now_t now) {
    pump(g, s, now);                             /* (first: one that ends here makes room for one that begins) */
    for (int i = 0; i < CTL_STREAMS; i++) {
        ctl_stream_t *const st = &s->conn.st[i];
        uint8_t type;
        ctl_bulk_desc_t d;
        const int r = fresh(s, st) ? ctl_bulk_first(&s->conn, st, &type, &d) : 0;
        if (r < 0) {
            ctl_stream_reset(&s->conn, st, CTL_ST_BAD_REQUEST);
            ctl_stream_stop(&s->conn, st, CTL_ST_BAD_REQUEST);
        }
        if (r <= 0) continue;
        const uint16_t no = xfer_start(g, s, st, peer, rights, now, type == CTL_B_GET, &d);
        if (no != CTL_ST_OK) ctl_bulk_refuse(&s->conn, st, now.mono, type, no, 0);
    }
    pump(g, s, now);
}
