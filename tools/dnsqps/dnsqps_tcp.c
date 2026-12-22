/* dnsqps: DNS over TCP (RFC 7766; the framing is RFC 1035 4.2.2: a message is a two-octet length and that many octets).
 *   the message assembler (dq_tcp_rx_*): the bytes of a stream cut into messages; it holds network input and has a libFuzzer harness
 *   the connection path (dq_io_tcp): a connection per channel, a query per connection (+tcp, dig's default: RFC 7766 6.2.3 lets the server close after the
 *   answer) or connections that stay and carry many queries, pipelined (+tcp +keepopen, --pipeline N: RFC 7766 6.2.1.1 lets a client send queries without
 *   waiting for the answers; the answers may come in any order, the ID tells which is which)
 *   the TCP reflector (--reflect ADDR:PORT +tcp, --null-target +tcp)
 * Written for this tool; no code of dnsperf. */
#include "dnsqps.h"
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define dq_close closesocket
#define would_block() (WSAGetLastError() == WSAEWOULDBLOCK)
#define in_progress() (WSAGetLastError() == WSAEWOULDBLOCK)
static int set_nonblock(dq_sock_t s) { u_long on = 1; return ioctlsocket(s, FIONBIO, &on); }
typedef WSAPOLLFD dq_pollfd;
#define dq_pollfn(p, n, ms) WSAPoll((p), (ULONG)(n), (ms))
#define DQ_SENDFLAGS 0
#define DQ_ERRNO() WSAGetLastError()
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#define dq_close close
#define would_block() (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
#define in_progress() (errno == EINPROGRESS || errno == EINTR)
static int set_nonblock(dq_sock_t s) { int fl = fcntl(s, F_GETFL, 0); return fl < 0 ? -1 : fcntl(s, F_SETFL, fl | O_NONBLOCK); }
typedef struct pollfd dq_pollfd;
#define dq_pollfn(p, n, ms) poll((p), (nfds_t)(n), (ms))
#define DQ_ERRNO() errno
#ifdef MSG_NOSIGNAL
#define DQ_SENDFLAGS MSG_NOSIGNAL
#else
#define DQ_SENDFLAGS 0
#endif
#endif

/* ---------------------------------------------------------------- the messages of a stream */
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

/* the text of a socket error: strerror() for errno, the Winsock message for a WSA code */
static const char *sockerr(int e, char *buf, size_t n) {
#ifdef _WIN32
    if (!FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)e, 0, buf, (DWORD)n, NULL)) snprintf(buf, n, "error %d", e);
    for (char *p = buf; *p; p++) if (*p == '\r' || *p == '\n') *p = ' ';
    return buf;
#else
    (void)buf; (void)n;
    return strerror(e);
#endif
}

/* ---------------------------------------------------------------- the connections */
enum { TS_IDLE = 0, TS_CONNECTING, TS_READY };

typedef struct {
    dq_sock_t s;
    uint8_t st;
    bool queued;                /* on the stack of the connections to start now */
    bool answered;              /* an answer came on this connection (a server that accepts and closes does not get an immediate new one) */
    bool eof;                   /* the server closed it: when the answers that are buffered are given out, it is closed here */
    unsigned fails;             /* connects, and connections that gave no answer, that failed in a row */
    uint64_t t_conn, retry_at, t_prog;   /* t_prog: the last answer, or the first query into an empty pipeline */
    dq_tcp_rx_t rx;
    uint8_t *tx;
    size_t txlen, txoff, txcap; /* the queries written but not yet taken by the kernel */
} tconn_t;

typedef struct {
    tconn_t *c;
    dq_pollfd *pf;
    uint32_t *idle;             /* the connections to start now */
    uint32_t *dropq;            /* the connections that were closed since the last look: their outstanding queries are given up at the next call (the answers that were just given out are the worker's to take first) */
    unsigned ndrop;
    unsigned n, nidle, nconnecting, nready, batch, pipe;   /* pipe: the queries outstanding per connection */
    bool keep, backlog;
    struct sockaddr_storage dst;
    socklen_t dlen;
    char bind[64];
    uint64_t timeout_ns, last_scan, t_ready;   /* t_ready: the last time a connection was up */
    bool dead;                  /* no connection for a whole timeout: the run cannot go on */
    uint8_t *rxbuf;
    dq_counts_t cnt;            /* connects, failures, resets, closes, short reads, malformed lengths */
    int last_errno;
    /* what the worker knows of each channel (the queries outstanding on it are its ID slots), and how to tell it that a connection took its queries with it */
    dq_chan_t *chans;
    void (*drop)(void *ctx, unsigned chan);
    void *drop_ctx;
} tcpio_t;

#define TX_HIGH 65536u          /* a connection with more than this unsent is not offered another query */

static unsigned inflight_of(const tcpio_t *io, unsigned i) { return io->chans ? io->chans[i].inflight : 0; }

static void pf_set(tcpio_t *io, unsigned i, dq_sock_t fd, short ev) {
    io->pf[i].fd = fd;
    io->pf[i].events = ev;
    io->pf[i].revents = 0;
}

static void conn_queue(tcpio_t *io, unsigned i) {
    tconn_t *c = &io->c[i];
    if (c->queued) return;
    c->queued = true;
    io->idle[io->nidle++] = i;
}

/* the connection is over (the socket is closed, the buffers are empty); it is started again at once, or at retry_at.  The queries that were outstanding on it
 * will not be answered: the worker is told (at the next call, see service()) and counts them lost then, not after the timeout */
static void conn_close(tcpio_t *io, unsigned i, uint64_t retry_at) {
    tconn_t *c = &io->c[i];
    if (c->s != DQ_BADSOCK) dq_close(c->s);
    c->s = DQ_BADSOCK;
    if (c->st == TS_CONNECTING) io->nconnecting--;
    if (c->st == TS_READY) {
        io->nready--;
        io->dropq[io->ndrop++] = i;
    }
    c->st = TS_IDLE;
    c->eof = false;
    c->txlen = c->txoff = 0;
    c->rx.pos = c->rx.len = 0;
    c->retry_at = retry_at;
    pf_set(io, i, DQ_BADSOCK, 0);
    if (retry_at == 0) conn_queue(io, i);   /* (otherwise the periodic scan queues it when it is time) */
}

/* the wait before the next try of a connection that did not work: 5 ms, doubling, 1.3 s at most */
static uint64_t backoff_ns(unsigned *fails) {
    uint64_t back = (uint64_t)5000000 << (*fails < 8 ? *fails : 8);
    (*fails)++;
    return back;
}

static void conn_failed(tcpio_t *io, unsigned i, uint64_t now) {
    io->cnt.connect_fails++;
    conn_close(io, i, now + backoff_ns(&io->c[i].fails));
}

/* a connection that the server ended (FIN or RST): at once again when it had given answers, after the wait of a failure when it had not (a server that accepts and
 * closes, or resets, would get a reconnect storm) */
static void conn_ended(tcpio_t *io, unsigned i, uint64_t now) {
    tconn_t *c = &io->c[i];
    bool answered = c->answered;
    if (answered) conn_close(io, i, 0);
    else conn_close(io, i, now + backoff_ns(&c->fails));
    c->answered = false;
}

static void conn_start(tcpio_t *io, unsigned i, uint64_t now) {
    tconn_t *c = &io->c[i];
    dq_sock_t s = socket(io->dst.ss_family, SOCK_STREAM, 0);
    if (s == DQ_BADSOCK) { io->last_errno = DQ_ERRNO(); conn_failed(io, i, now); return; }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);   /* (a query is a few dozen octets: not held back to be joined with the next) */
#ifdef SO_NOSIGPIPE
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
    if (set_nonblock(s) < 0) { dq_close(s); conn_failed(io, i, now); return; }
    if (io->bind[0]) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = io->dst.ss_family;
        hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
        int ok = getaddrinfo(io->bind, "0", &hints, &res) == 0 && res && bind(s, res->ai_addr, (socklen_t)res->ai_addrlen) == 0;
        if (res) freeaddrinfo(res);
        if (!ok) { io->last_errno = DQ_ERRNO(); dq_close(s); conn_failed(io, i, now); return; }
    }
    if (connect(s, (struct sockaddr *)&io->dst, io->dlen) < 0 && !in_progress()) {
        io->last_errno = DQ_ERRNO();
        dq_close(s);
        conn_failed(io, i, now);
        return;
    }
    c->s = s;
    c->st = TS_CONNECTING;
    c->t_conn = now;
    c->answered = false;
    io->nconnecting++;
    pf_set(io, i, s, POLLOUT);
}

/* the connect of connection i has finished one way or the other */
static void conn_done(tcpio_t *io, unsigned i, uint64_t now) {
    tconn_t *c = &io->c[i];
    int err = 0;
    socklen_t el = sizeof err;
    if (getsockopt(c->s, SOL_SOCKET, SO_ERROR, (char *)&err, &el) != 0) err = DQ_ERRNO();
    if (err != 0) {
        io->last_errno = err;
        conn_failed(io, i, now);
        return;
    }
    c->st = TS_READY;
    io->nconnecting--;
    io->nready++;
    io->cnt.connects++;
    uint64_t d = now > c->t_conn ? now - c->t_conn : 0;
    io->cnt.conn_sum_ns += d;
    io->cnt.conn_cnt++;
    if (d > io->cnt.conn_max_ns) io->cnt.conn_max_ns = d;
    pf_set(io, i, c->s, POLLIN);
}

/* starts the connections that are due, and every 10 ms looks for the ones whose wait after a failure is over, for the connects that hang and for the
 * connections that have been given queries and have not answered for a whole timeout */
static void service(tcpio_t *io, uint64_t now) {
    for (unsigned k = 0; k < io->ndrop; k++)
        if (io->drop && inflight_of(io, io->dropq[k])) io->drop(io->drop_ctx, io->dropq[k]);
    io->ndrop = 0;
    if (io->nready) io->t_ready = now;
    else if (now - io->t_ready > io->timeout_ns) io->dead = true;   /* (a server that is gone, or does not take connections any more) */
    if (now - io->last_scan >= 10000000) {
        io->last_scan = now;
        for (unsigned i = 0; i < io->n; i++) {
            tconn_t *c = &io->c[i];
            if (c->st == TS_IDLE && !c->queued && now >= c->retry_at) conn_queue(io, i);
            else if (c->st == TS_CONNECTING && now - c->t_conn > io->timeout_ns) { io->last_errno = ETIMEDOUT; conn_failed(io, i, now); }
            else if (c->st == TS_READY && inflight_of(io, i) && now - c->t_prog > io->timeout_ns) conn_close(io, i, 0);   /* nothing came for a whole timeout: the queries are lost, the connection is not used again */
        }
    }
    unsigned budget = 256;   /* (a connect is a system call: a thousand at once would hold the loop) */
    while (io->nidle && budget--) {
        unsigned i = io->idle[--io->nidle];
        io->c[i].queued = false;
        conn_start(io, i, now);
    }
}

static bool conn_ready(const tcpio_t *io, unsigned i) {
    const tconn_t *c = &io->c[i];
    return c->st == TS_READY && !c->eof && inflight_of(io, i) < io->pipe && c->txlen - c->txoff < TX_HIGH;
}

static int tcp_pick(dq_io_t *p, unsigned start) {
    tcpio_t *io = (tcpio_t *)p;
    if (io->dead) return -2;   /* the worker stops sending */
    for (unsigned k = 0; k < io->n; k++) {
        unsigned i = (start + k) % io->n;
        if (conn_ready(io, i)) return (int)i;
    }
    return -1;
}

static void tcp_bind(dq_io_t *p, dq_chan_t *chans, void (*drop)(void *ctx, unsigned chan), void *ctx) {
    tcpio_t *io = (tcpio_t *)p;
    io->chans = chans;
    io->drop = drop;
    io->drop_ctx = ctx;
}

/* writes what is queued; 0 = ok (or the rest waits for POLLOUT), -1 = the connection is gone */
static int conn_flush(tcpio_t *io, unsigned i) {
    tconn_t *c = &io->c[i];
    while (c->txoff < c->txlen) {
        int r = (int)send(c->s, (const char *)c->tx + c->txoff, (size_t)(c->txlen - c->txoff), DQ_SENDFLAGS);
        if (r < 0) {
            if (would_block()) { io->pf[i].events = POLLIN | POLLOUT; return 0; }
            return -1;
        }
        c->txoff += (size_t)r;
    }
    c->txoff = c->txlen = 0;
    io->pf[i].events = POLLIN;
    return 0;
}

static int tcp_send(dq_io_t *p, unsigned chan, const dq_tx_t *pk, unsigned n) {
    tcpio_t *io = (tcpio_t *)p;
    tconn_t *c = &io->c[chan];
    if (!conn_ready(io, chan)) return 0;
    size_t b0 = c->txlen;   /* where this batch starts in the queue: the bytes before it are earlier batches */
    unsigned room = io->pipe - inflight_of(io, chan);
    if (n > room) n = room;
    size_t need = 0;
    for (unsigned k = 0; k < n; k++) need += 2 + (size_t)pk[k].len;
    if (c->txlen + need > c->txcap) {
        size_t nc = c->txcap ? c->txcap : 4096;
        while (nc < c->txlen + need) nc *= 2;
        uint8_t *nb = realloc(c->tx, nc);
        if (!nb) return 0;
        c->tx = nb;
        c->txcap = nc;
    }
    for (unsigned k = 0; k < n; k++) {   /* RFC 1035 4.2.2: the length, then the message */
        c->tx[c->txlen++] = (uint8_t)(pk[k].len >> 8);
        c->tx[c->txlen++] = (uint8_t)pk[k].len;
        memcpy(c->tx + c->txlen, pk[k].buf, pk[k].len);
        c->txlen += pk[k].len;
    }
    if (conn_flush(io, chan) < 0) {   /* the peer is gone */
        bool left = c->txoff > b0;     /* some bytes of this batch were written before the error: the server may have them (and answer, or see a second copy if they were sent again): they count as sent, and as lost when the connection's queries are given up */
        io->cnt.resets++;
        conn_ended(io, chan, dq_now_ns());
        return left ? (int)n : 0;
    }
    if (inflight_of(io, chan) == 0) c->t_prog = dq_now_ns();
    return (int)n;
}

/* the complete messages of connection i, to out[*got ..]: one place for the read and for the backlog (a call that was full leaves messages in the buffer) */
static void conn_deliver(tcpio_t *io, unsigned i, dq_rx_t *out, unsigned *got, unsigned max) {
    tconn_t *c = &io->c[i];
    const uint8_t *m;
    size_t ml;
    bool answered = false;
    while (*got < max && dq_tcp_rx_next(&c->rx, &m, &ml)) {
        if (ml < 12) { io->cnt.malformed++; continue; }   /* not even a header: skipped, the framing is not lost */
        size_t cp = ml < DQ_RXMAX ? ml : DQ_RXMAX;       /* (an answer beyond DQ_RXMAX octets is looked at by its first DQ_RXMAX; wire says how long it was) */
        uint8_t *b = io->rxbuf + (size_t)*got * DQ_RXMAX;
        memcpy(b, m, cp);
        out[*got].buf = b;
        out[*got].len = (uint16_t)cp;
        out[*got].wire = ml > DQ_RXMAX ? (uint16_t)ml : 0;
        out[*got].chan = (uint16_t)i;
        (*got)++;
        answered = true;
    }
    if (answered) {
        c->answered = true;
        c->fails = 0;
        c->t_prog = dq_now_ns();
    }
    if (*got == max) io->backlog = true;   /* (more may be buffered: they are looked for before the next wait) */
    if (c->eof) {   /* the server closed it: when everything it had sent is given out, it is over (the FIN is a close that came after answers, or not) */
        if (*got < max) conn_ended(io, i, dq_now_ns());
    } else if (answered && !io->keep) {
        conn_close(io, i, 0);   /* one query per connection: this one is done */
    }
}

/* reads what connection i has */
static void conn_read(tcpio_t *io, unsigned i, dq_rx_t *out, unsigned *got, unsigned max) {
    tconn_t *c = &io->c[i];
    size_t av;
    uint8_t *sp = dq_tcp_rx_space(&c->rx, &av);
    if (!sp) { conn_close(io, i, 0); return; }
    int r = (int)recv(c->s, (char *)sp, av, 0);
    if (r < 0) {
        if (would_block()) return;
        io->cnt.resets++;
        conn_ended(io, i, dq_now_ns());
        return;
    }
    if (r == 0) {   /* the server closed: RFC 7766 6.2.3 allows it after any answer; what is buffered is given out first */
        if (dq_tcp_rx_partial(&c->rx)) io->cnt.short_reads++;
        io->cnt.server_closes++;
        c->eof = true;
        pf_set(io, i, DQ_BADSOCK, 0);   /* (nothing more to wait for on it) */
        conn_deliver(io, i, out, got, max);
        return;
    }
    dq_tcp_rx_commit(&c->rx, (size_t)r);
    conn_deliver(io, i, out, got, max);
}

/* complete answers still buffered on connections after a call that was full */
static void drain_backlog(tcpio_t *io, dq_rx_t *out, unsigned *got, unsigned max) {
    io->backlog = false;
    for (unsigned i = 0; i < io->n && *got < max; i++) {
        tconn_t *c = &io->c[i];
        if (c->st != TS_READY) continue;
        conn_deliver(io, i, out, got, max);
    }
}

static int tcp_recv(dq_io_t *p, dq_rx_t *out, unsigned max, unsigned wait_us) {
    tcpio_t *io = (tcpio_t *)p;
    uint64_t now = dq_now_ns();
    service(io, now);
    unsigned got = 0;
    if (io->backlog) drain_backlog(io, out, &got, max);
    if (got) return (int)got;
    int k;
#if defined(__linux__) || defined(__FreeBSD__)
    if (wait_us >= DQ_IDLE_MIN_US) {   /* the wait in nanoseconds, as the UDP path does: a worker whose next send slot is 50 us or more away sleeps for it (an answer wakes it at once); it used to spin, a whole CPU per thread at 10 kqps */
        struct timespec ts = { .tv_sec = wait_us / 1000000, .tv_nsec = (long)(wait_us % 1000000) * 1000 };
        k = ppoll(io->pf, io->n, &ts, NULL);
    } else {
        k = ppoll(io->pf, io->n, &(struct timespec){ 0, 0 }, NULL);
    }
#else
    int ms = wait_us >= 1000 ? (int)((wait_us + 999) / 1000) : 0;   /* (poll() counts in milliseconds; a shorter wait is a look and no wait) */
    k = dq_pollfn(io->pf, io->n, ms);
#endif
    if (k <= 0) return 0;
    now = dq_now_ns();
    for (unsigned i = 0; i < io->n && k > 0; i++) {
        short ev = io->pf[i].revents;
        if (!ev) continue;
        k--;
        tconn_t *c = &io->c[i];
        if (c->st == TS_CONNECTING) {
            conn_done(io, i, now);
            continue;
        }
        if (ev & POLLOUT) {
            if (conn_flush(io, i) < 0) { io->cnt.resets++; conn_ended(io, i, now); continue; }
        }
        if (ev & (POLLIN | POLLERR | POLLHUP)) conn_read(io, i, out, &got, max);
    }
    return (int)got;
}

static void tcp_stats(dq_io_t *p, dq_counts_t *c) {
    tcpio_t *io = (tcpio_t *)p;
    c->connects += io->cnt.connects;
    c->connect_fails += io->cnt.connect_fails;
    c->resets += io->cnt.resets;
    c->server_closes += io->cnt.server_closes;
    c->short_reads += io->cnt.short_reads;
    c->conn_sum_ns += io->cnt.conn_sum_ns;
    c->conn_cnt += io->cnt.conn_cnt;
    if (io->cnt.conn_max_ns > c->conn_max_ns) c->conn_max_ns = io->cnt.conn_max_ns;
    c->malformed += io->cnt.malformed;
    memset(&io->cnt, 0, sizeof io->cnt);
}

static void tcp_close(dq_io_t *p) {
    tcpio_t *io = (tcpio_t *)p;
    if (io->c) {
        for (unsigned i = 0; i < io->n; i++) {
            if (io->c[i].s != DQ_BADSOCK) dq_close(io->c[i].s);
            dq_tcp_rx_free(&io->c[i].rx);
            free(io->c[i].tx);
        }
        free(io->c);
    }
    free(io->pf);
    free(io->idle);
    free(io->dropq);
    free(io->rxbuf);
    free(io);
}

static int tcp_open(dq_io_t **out, const dq_cfg_t *c, dq_target_t *tg, unsigned worker, unsigned nchan, char *err, size_t errlen) {
    (void)worker;
    tcpio_t *io = calloc(1, sizeof *io);
    if (!io) { snprintf(err, errlen, "out of memory"); return -1; }
    io->n = nchan;
    io->batch = c->batch;
    io->keep = c->qo.keepopen;
    io->pipe = io->keep ? c->pipeline : 1;
    io->dst = tg->dst;
    io->dlen = tg->dlen;
    snprintf(io->bind, sizeof io->bind, "%s", c->bind);
    io->timeout_ns = (uint64_t)(c->timeout * 1e9);
    io->c = calloc(nchan, sizeof *io->c);
    io->pf = calloc(nchan, sizeof *io->pf);
    io->idle = malloc(sizeof(uint32_t) * nchan);
    io->dropq = malloc(sizeof(uint32_t) * nchan);
    io->rxbuf = malloc((size_t)c->batch * DQ_RXMAX);
    if (!io->c || !io->pf || !io->idle || !io->dropq || !io->rxbuf) { snprintf(err, errlen, "out of memory"); tcp_close((dq_io_t *)io); return -1; }
    for (unsigned i = 0; i < nchan; i++) {
        io->c[i].s = DQ_BADSOCK;
        dq_tcp_rx_init(&io->c[i].rx);
        pf_set(io, i, DQ_BADSOCK, 0);
        conn_queue(io, i);
    }
    /* connect them all before the run starts (the time counted is the run's: the connects of the one-query-per-connection mode go on during it) */
    uint64_t t0 = dq_now_ns();
    io->t_ready = t0;
    for (;;) {
        uint64_t now = dq_now_ns();
        service(io, now);
        if (io->nconnecting == 0 && io->nidle == 0) break;
        if (now - t0 > io->timeout_ns) break;
        int k = dq_pollfn(io->pf, io->n, 20);
        now = dq_now_ns();
        for (unsigned i = 0; i < io->n && k > 0; i++) {
            if (!io->pf[i].revents) continue;
            k--;
            if (io->c[i].st == TS_CONNECTING) conn_done(io, i, now);
        }
    }
    if (io->cnt.connects == 0) {
        char eb[256];
        snprintf(err, errlen, "cannot connect to the server over TCP: %s (%u attempt(s) failed)", io->last_errno ? sockerr(io->last_errno, eb, sizeof eb) : "no answer in time", (unsigned)io->cnt.connect_fails);
        tcp_close((dq_io_t *)io);
        return -1;
    }
    memset(&io->cnt, 0, sizeof io->cnt);   /* the connects before the start are not the run's */
    io->t_ready = dq_now_ns();
    *out = (dq_io_t *)io;
    return 0;
}

const dq_io_ops_t dq_io_tcp = { "tcp", tcp_open, tcp_send, tcp_recv, tcp_close, NULL, NULL, tcp_pick, tcp_stats, tcp_bind };


/* ---------------------------------------------------------------- the TCP reflector */
int dq_reflect_tcp_socket(const char *addr, int port, dq_sock_t *out, int *bound_port, char *err, size_t errlen) {
    struct addrinfo hints, *res = NULL;
    char ps[8], eb[256];
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(addr, ps, &hints, &res) != 0 || !res) { snprintf(err, errlen, "'%.60s' is not an address", addr); return -1; }
    dq_sock_t s = socket(res->ai_family, SOCK_STREAM, 0);
    if (s == DQ_BADSOCK) { freeaddrinfo(res); snprintf(err, errlen, "socket() failed: %s", sockerr(DQ_ERRNO(), eb, sizeof eb)); return -1; }
#ifndef _WIN32
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
    if (bind(s, res->ai_addr, (socklen_t)res->ai_addrlen) < 0 || listen(s, 1024) < 0) {
        snprintf(err, errlen, "cannot listen on %.60s port %d: %s", addr, port, sockerr(DQ_ERRNO(), eb, sizeof eb));
        freeaddrinfo(res);
        dq_close(s);
        return -1;
    }
    freeaddrinfo(res);
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    getsockname(s, (struct sockaddr *)&ss, &sl);
    *bound_port = ntohs(ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&ss)->sin6_port : ((struct sockaddr_in *)&ss)->sin_port);
    set_nonblock(s);
    *out = s;
    return 0;
}

typedef struct { dq_sock_t s; dq_tcp_rx_t rx; unsigned answered; } rconn_t;

/* answers one message of a connection (QR set, as the UDP reflector does); false: the connection is to be closed */
static bool rconn_answer(rconn_t *rc, uint8_t *m, size_t ml) {
    if (ml < 12) return true;
    m[2] |= 0x80;
    uint8_t hdr[2] = { (uint8_t)(ml >> 8), (uint8_t)ml };
    /* the answer goes out in one write when it can; the rest of a short write is waited for a moment (this is a test tool: one thread, small answers) */
    uint8_t *buf = malloc(2 + ml);
    if (!buf) return false;
    memcpy(buf, hdr, 2);
    memcpy(buf + 2, m, ml);
    size_t off = 0;
    for (int tries = 0; off < 2 + ml && tries < 100; ) {
        int r = (int)send(rc->s, (const char *)buf + off, 2 + ml - off, DQ_SENDFLAGS);
        if (r > 0) { off += (size_t)r; continue; }
        if (r < 0 && would_block()) {
            dq_pollfd pf = { rc->s, POLLOUT, 0 };
            dq_pollfn(&pf, 1, 20);
            tries++;
            continue;
        }
        break;
    }
    free(buf);
    return off == 2 + ml;
}

void dq_reflect_tcp_loop(dq_sock_t ls, const atomic_bool *stop, unsigned close_after) {
    unsigned cap = 64, n = 0;
    rconn_t *cs = calloc(cap, sizeof *cs);
    dq_pollfd *pf = calloc((size_t)cap + 1, sizeof *pf);
    if (!cs || !pf) { free(cs); free(pf); return; }
    while (!atomic_load_explicit(stop, memory_order_relaxed)) {
        pf[0].fd = ls; pf[0].events = POLLIN; pf[0].revents = 0;
        for (unsigned i = 0; i < n; i++) { pf[i + 1].fd = cs[i].s; pf[i + 1].events = POLLIN; pf[i + 1].revents = 0; }
        if (dq_pollfn(pf, n + 1, 100) <= 0) continue;
        if (pf[0].revents) {   /* new connections */
            for (;;) {
                dq_sock_t s = accept(ls, NULL, NULL);
                if (s == DQ_BADSOCK) break;
                if (n == cap) {
                    unsigned nc = cap * 2;
                    rconn_t *ncs = realloc(cs, (size_t)nc * sizeof *cs);
                    if (!ncs) { dq_close(s); break; }
                    cs = ncs;
                    dq_pollfd *npf = realloc(pf, ((size_t)nc + 1) * sizeof *pf);
                    if (!npf) { dq_close(s); break; }
                    pf = npf;
                    memset(cs + cap, 0, (size_t)(nc - cap) * sizeof *cs);   /* (the new entries are read before they are written) */
                    memset(pf + cap + 1, 0, (size_t)(nc - cap) * sizeof *pf);
                    cap = nc;
                }
                set_nonblock(s);
#ifdef SO_NOSIGPIPE
                int one = 1;
                setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
                cs[n].s = s;
                cs[n].answered = 0;
                dq_tcp_rx_init(&cs[n].rx);
                pf[n + 1].fd = s;
                pf[n + 1].events = POLLIN;
                pf[n + 1].revents = 0;   /* (this round's poll() did not look at it) */
                n++;
            }
        }
        for (unsigned i = 0; i < n; ) {
            bool dead = false;
            if (i + 1 < cap + 1 && pf[i + 1].revents && pf[i + 1].fd == cs[i].s) {
                size_t av;
                uint8_t *sp = dq_tcp_rx_space(&cs[i].rx, &av);
                int r = sp ? (int)recv(cs[i].s, (char *)sp, av, 0) : -1;
                if (r > 0) {
                    dq_tcp_rx_commit(&cs[i].rx, (size_t)r);
                    const uint8_t *m;
                    size_t ml;
                    while (!dead && dq_tcp_rx_next(&cs[i].rx, &m, &ml)) {
                        uint8_t tmp[65536];
                        memcpy(tmp, m, ml);
                        if (!rconn_answer(&cs[i], tmp, ml)) dead = true;
                        else if (ml >= 12 && close_after && ++cs[i].answered >= close_after) dead = true;
                    }
                } else if (r == 0 || !would_block()) {
                    dead = true;
                }
            }
            if (dead) {
                dq_close(cs[i].s);
                dq_tcp_rx_free(&cs[i].rx);
                cs[i] = cs[n - 1];
                n--;
                /* (the entry moved here is looked at in the next round: its pollfd is stale) */
                for (unsigned k = i; k < n; k++) pf[k + 1].revents = 0;
            } else {
                i++;
            }
        }
    }
    for (unsigned i = 0; i < n; i++) { dq_close(cs[i].s); dq_tcp_rx_free(&cs[i].rx); }
    free(cs);
    free(pf);
}
