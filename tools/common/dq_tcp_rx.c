/* the bytes of a DNS TCP stream cut into messages (dq_tcp_rx.h); it holds network input */
#include "dq_tcp_rx.h"
#include <stdlib.h>
#include <string.h>

void dq_tcp_rx_init(dq_tcp_rx_t *r) { memset(r, 0, sizeof *r); }

void dq_tcp_rx_free(dq_tcp_rx_t *r) {
    free(r->buf);
    memset(r, 0, sizeof *r);
}

uint8_t *dq_tcp_rx_space(dq_tcp_rx_t *r, size_t *avail) {
    if (r->pos == r->len) {
        r->pos = r->len = 0;
    } else if (r->pos > 0 && r->cap - r->len < DQ_TCP_READ) {
        memmove(r->buf, r->buf + r->pos, r->len - r->pos);
        r->len -= r->pos;
        r->pos = 0;
    }
    if (r->cap - r->len < DQ_TCP_READ) {   /* (the buffer holds one unfinished message at most, 2 + 65535 octets, and the read) */
        size_t nc = r->cap ? r->cap * 2 : 2 * DQ_TCP_READ;
        uint8_t *nb = realloc(r->buf, nc);
        if (!nb) return NULL;
        r->buf = nb;
        r->cap = nc;
    }
    *avail = r->cap - r->len;
    return r->buf + r->len;
}

void dq_tcp_rx_commit(dq_tcp_rx_t *r, size_t n) { r->len += n; }

int dq_tcp_rx_next(dq_tcp_rx_t *r, const uint8_t **msg, size_t *mlen) {
    size_t av = r->len - r->pos;
    if (av < 2) return 0;
    const uint8_t *p = r->buf + r->pos;
    size_t l = ((size_t)p[0] << 8) | p[1];
    if (av < 2 + l) return 0;
    *msg = p + 2;
    *mlen = l;
    r->pos += 2 + l;
    return 1;
}

bool dq_tcp_rx_partial(const dq_tcp_rx_t *r) { return r->len > r->pos; }
