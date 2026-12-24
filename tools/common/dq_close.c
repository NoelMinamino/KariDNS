/* the end of a TLS connection (dq_close.h) */
#include "dq_close.h"
#ifdef _WIN32
#ifndef SHUT_WR
#define SHUT_WR SD_SEND
#endif
#else
#include <poll.h>
#endif

#define READS 16          /* of one socket in a turn: a server that never stops sending does not hold the others */
#define TURN_MS 5         /* the longest wait for one socket before all of them are looked at again */

void dq_closing_init(dq_closing_t *c, dq_sock_t *mem, unsigned room) {
    c->s = mem;
    c->room = c->keep = room;
    c->head = c->n = 0;
}

/* reads what has come (Linux answers unread data with a reset at the close); true = there is nothing more to wait for */
static bool read_out(dq_sock_t s) {
    char b[4096];
    for (int k = 0; k < READS; k++) {
        int r = (int)recv(s, b, sizeof b, 0);
        if (r <= 0) return r == 0 || !dq_sock_would_block();
    }
    return false;
}

void dq_closing_add(dq_closing_t *c, dq_sock_t s) {
    if (c->keep == 0) { dq_sock_close(s); return; }
    if (c->n >= c->keep) {
        read_out(c->s[c->head]);
        dq_sock_close(c->s[c->head]);
        c->head = (c->head + 1) % c->room;
        c->n--;
    }
    dq_sock_nonblock(s);
    shutdown(s, SHUT_WR);
    c->s[(c->head + c->n++) % c->room] = s;
}

static void wait_readable(dq_sock_t s, int ms) {
#ifdef _WIN32
    WSAPOLLFD p = { s, POLLIN, 0 };
    WSAPoll(&p, 1, ms);
#else
    struct pollfd p = { s, POLLIN, 0 };
    poll(&p, 1, ms);
#endif
}

void dq_closing_end(dq_closing_t *c, uint64_t until_ns) {
    while (c->n) {
        uint64_t now = dq_now_ns();
        bool over = now >= until_ns;
        unsigned left = 0;
        for (unsigned i = 0; i < c->n; i++) {
            dq_sock_t s = c->s[(c->head + i) % c->room];
            if (read_out(s) || over) dq_sock_close(s);
            else c->s[(c->head + left++) % c->room] = s;
        }
        c->n = left;
        if (left) wait_readable(c->s[c->head], TURN_MS);
    }
}
