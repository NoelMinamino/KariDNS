/* dnsqps: DNS over TCP (RFC 7766; the framing is RFC 1035 4.2.2: a message is a two-octet length and that many octets).
 *   the message assembler (dq_tcp_rx_*): the bytes of a stream cut into messages; it holds network input and has a libFuzzer harness
 *   the connection path (dq_io_tcp): a connection per channel, a query per connection (+tcp, dig's default: RFC 7766 6.2.3 lets the server close after the
 *   answer) or connections that stay and carry many queries, pipelined (+tcp +keepopen, --pipeline N: RFC 7766 6.2.1.1 lets a client send queries without
 *   waiting for the answers; the answers may come in any order, the ID tells which is which)
 *   DNS over TLS (dq_io_tls, --tls; RFC 7858): the same connections with a handshake after the connect and dnsqps_tls.c between them and the socket.  A handshake is
 *   done in steps as the socket allows; the steps of one call are bounded in time, so that many handshakes do not hold up the answers of the other connections
 *   the TCP reflector (--reflect ADDR:PORT +tcp, --null-target +tcp)
 * Written for this tool; no code of dnsperf. */
#include "dnsqps.h"
#include "dnsqps_tls.h"
#include "dq_close.h"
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
#define DQ_EADDRNOTAVAIL WSAEADDRNOTAVAIL
#define DQ_EADDRINUSE WSAEADDRINUSE
#define DQ_ETIMEDOUT WSAETIMEDOUT
#define DQ_EACCES WSAEACCES
#define DQ_EPERM WSAEACCES
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#define dq_close close
#define DQ_EADDRNOTAVAIL EADDRNOTAVAIL
#define DQ_EADDRINUSE EADDRINUSE
#define DQ_ETIMEDOUT ETIMEDOUT
#define DQ_EACCES EACCES
#define DQ_EPERM EPERM
#define would_block() (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
#define in_progress() (errno == EINPROGRESS || errno == EINTR)
static int set_nonblock(dq_sock_t s) { int fl = fcntl(s, F_GETFL, 0); return fl < 0 ? -1 : fcntl(s, F_SETFL, fl | O_NONBLOCK); }
typedef struct pollfd dq_pollfd;
#define dq_pollfn(p, n, ms) poll((p), (nfds_t)(n), (ms))
#ifdef MSG_NOSIGNAL
#define DQ_SENDFLAGS MSG_NOSIGNAL
#else
#define DQ_SENDFLAGS 0
#endif
#endif

/* ---------------------------------------------------------------- the connections */
enum { TS_IDLE = 0, TS_CONNECTING, TS_HANDSHAKE, TS_READY };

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
    unsigned nsent;             /* the queries it was given (--queries-per-conn) */
    bool last;                  /* on the list of the connections that may have had their last answer (doneq) */
    bool held;                  /* a call was full when it was looked at: complete messages may be left in rx */
    dq_tlsc_t *tls;             /* NULL: plain TCP */
    uint64_t t_tcp;             /* when the TCP connection was up and the handshake began */
    bool more;                  /* TLS: a read stopped with octets left in the TLS layer, which poll() does not report */
    bool rd_wout, wr_rd;        /* TLS: the read waits for POLLOUT; the write waits for POLLIN */
} tconn_t;

typedef struct {
    tconn_t *c;
    dq_pollfd *pf;
    uint32_t *idle;             /* the connections to start now */
    uint32_t *dropq;            /* the connections that were closed since the last look: their outstanding queries are given up at the next call (the answers that were just given out are the worker's to take first) */
    unsigned ndrop;
    uint32_t *doneq;            /* the connections that had all their queries (--queries-per-conn) and brought something since the last look: closed at the next call when none is outstanding */
    unsigned ndone;
    unsigned n, nidle, nconnecting, nready, batch, pipe;   /* pipe: the queries outstanding per connection; nconnecting: the handshakes too */
    uint64_t qpc;               /* --queries-per-conn: a connection is closed after so many (0 = never) */
    dq_tls_t *tls;              /* NULL: plain TCP */
    unsigned turn;              /* TLS: the connection the next look at the sockets starts with */
    unsigned rturn;             /* the connection the next look at the backlog starts with: the one after that which filled a call */
    uint64_t t_look;            /* the last look at the sockets */
    bool drained;               /* the last call gave out the backlog and did not look at the sockets */
    char tls_desc[256];         /* what the first handshake agreed on */
    bool keep, backlog;
    dq_closing_t closing;       /* TLS: the sockets of ended connections (dq_close.h) */
    double port_share;          /* half of this thread's share of the source ports (0: not known, or connections do not end as a matter of course): port_used() */
    uint64_t port_wait_ns, port_t0, port_cur, port_prev;
    struct sockaddr_storage dst;
    socklen_t dlen;
    char bind[64];
    uint64_t timeout_ns, last_scan, t_ready;   /* t_ready: the last time a connection was up */
    bool dead;                  /* no connection for a whole timeout: the run cannot go on */
    uint8_t *rxbuf;
    dq_counts_t cnt;            /* connects, failures, resets, closes, short reads, malformed lengths */
    int last_errno;
    bool last_tls;              /* the last connection failed in TLS: dq_tls_errstr() says why, not last_errno */
    /* what the worker knows of each channel (the queries outstanding on it are its ID slots), and how to tell it that a connection took its queries with it */
    dq_chan_t *chans;
    void (*drop)(void *ctx, unsigned chan);
    void *drop_ctx;
} tcpio_t;

#define TX_HIGH 65536u          /* a connection with more than this unsent is not offered another query */

#define TLS_READS 8             /* the reads of one connection in one call: a server that never stops sending does not hold the loop */
#define TLS_HS_NS 1000000u      /* the time for handshake steps in one call (a step is up to a signature check, tens to hundreds of microseconds) */
#define TLS_LOOK_NS 1000000u    /* TLS: the sockets are looked at this often while there is a backlog: one connection that never stops sending keeps a backlog for ever */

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

/* what to wait for on a connection that is up */
static void ready_events(tcpio_t *io, unsigned i) {
    const tconn_t *c = &io->c[i];
    io->pf[i].events = (c->txoff < c->txlen && !c->wr_rd) || c->rd_wout ? POLLIN | POLLOUT : POLLIN;
}

/* TLS: how many sockets of ended connections a worker keeps (dq_close.h; 0 = none).  Only where connections end as a matter of course; as many as it has connections, so that each is kept
 * for about the life of a connection, and some more for a worker with few of them, whose connections live for a fraction of a millisecond */
unsigned dq_tcp_old_socks(const dq_cfg_t *c) { return c->qo.tls && (!c->qo.keepopen || c->queries_per_conn) ? c->sockets + 64 : 0; }

/* ---------------------------------------------------------------- the source ports of this host: a connection that this side ends keeps its port for the time of TIME_WAIT */
#ifdef KARIDNS_UNIT_TEST
int dq_test_connect_errno;      /* every connect fails with it */
unsigned dq_test_ports;         /* so many source ports, a TIME_WAIT of 60 s */
#endif

static bool port_room(const struct sockaddr_storage *dst, unsigned *ports, double *wait_s) {
#ifdef KARIDNS_UNIT_TEST
    if (dq_test_ports) { *ports = dq_test_ports; *wait_s = 60; return true; }
#endif
    return dq_port_room(dst, ports, wait_s);
}

uint64_t dq_tcp_port_rate(const struct sockaddr_storage *dst) {
    unsigned ports;
    double w;
    return port_room(dst, &ports, &w) ? (uint64_t)(ports / w) : 0;
}

/* a connection of ours ended.  When this thread's share of the ports is half used up the user is told, once: a kernel without a free port fails the connect, and Linux gets slow long
 * before that, without an error (it looks for a free port one by one) */
static void port_used(tcpio_t *io, uint64_t now) {
    if (!io->port_share) return;
    if (now - io->port_t0 >= io->port_wait_ns) {   /* two windows: what is still in TIME_WAIT is this one and the rest of the one before */
        io->port_prev = now - io->port_t0 >= 2 * io->port_wait_ns ? 0 : io->port_cur;
        io->port_cur = 0;
        io->port_t0 = now;
    }
    io->port_cur++;
    double held = io->port_cur + io->port_prev * (1.0 - (double)(now - io->port_t0) / (double)io->port_wait_ns);
    if (held < io->port_share || io->cnt.ports_short) return;
    io->cnt.ports_short = 1;
    static atomic_flag told = ATOMIC_FLAG_INIT;
    if (atomic_flag_test_and_set(&told)) return;
    fprintf(stderr, "dnsqps: warning: the source ports of this host are running short: a closed connection keeps its port for %.0f s (TIME_WAIT), so that about %" PRIu64 " new connections a second to one "
                    "server can be kept up; beyond that they fail, or get slow without an error (docs/dnsqps.md)\n", (double)io->port_wait_ns / 1e9, dq_tcp_port_rate(&io->dst));
}

/* what to look for on this host when a connection cannot be started with this code */
static const char *local_hint(int e) {
    if (e == DQ_EADDRNOTAVAIL || e == DQ_EADDRINUSE) return "no source port is free: closed connections keep theirs in TIME_WAIT; docs/dnsqps.md";
    if (e == DQ_EACCES || e == DQ_EPERM) return "a packet filter or another rule of this host forbids it";
    return "no descriptor or no buffer is free";
}

/* a socket(), bind() or connect() that failed at once */
static void start_failed(tcpio_t *io, int e) {
    io->last_errno = e;
    io->last_tls = false;
    if (!dq_sock_local_trouble(e)) return;
    io->cnt.local_errors++;
    static atomic_flag told = ATOMIC_FLAG_INIT;
    if (atomic_flag_test_and_set(&told)) return;
    char eb[256];
    fprintf(stderr, "dnsqps: a connection could not be started: this host's trouble, not the server's: %s (%s)\n", dq_sock_strerror(e, eb, sizeof eb), local_hint(e));
}

/* the connection is over (the socket is closed, the buffers are empty); it is started again at once, or at retry_at.  The queries that were outstanding on it
 * will not be answered: the worker is told (at the next call, see service()) and counts them lost then, not after the timeout */
static void conn_close(tcpio_t *io, unsigned i, uint64_t retry_at) {
    tconn_t *c = &io->c[i];
    bool answers = dq_tls_end(c->tls) && !c->eof;   /* the server has yet to send its close_notify */
    c->tls = NULL;
    c->more = c->rd_wout = c->wr_rd = false;
    c->nsent = 0;
    c->held = false;
    if (c->st == TS_READY && !c->eof) port_used(io, dq_now_ns());
    if (answers && io->closing.keep) dq_closing_add(&io->closing, c->s);
    else if (c->s != DQ_BADSOCK) dq_close(c->s);
    c->s = DQ_BADSOCK;
    if (c->st == TS_CONNECTING || c->st == TS_HANDSHAKE) io->nconnecting--;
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

/* a handshake that did not work (refused by one side, cut off, or not finished in time) */
static void tls_failed(tcpio_t *io, unsigned i, uint64_t now) {
    io->cnt.tls_errors++;
    io->last_tls = true;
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
    if (s == DQ_BADSOCK) { start_failed(io, dq_sock_errno()); conn_failed(io, i, now); return; }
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
        if (!ok) { start_failed(io, dq_sock_errno()); dq_close(s); conn_failed(io, i, now); return; }
    }
#ifdef KARIDNS_UNIT_TEST
    if (dq_test_connect_errno) { start_failed(io, dq_test_connect_errno); dq_close(s); conn_failed(io, i, now); return; }
#endif
    if (connect(s, (struct sockaddr *)&io->dst, io->dlen) < 0 && !in_progress()) {
        start_failed(io, dq_sock_errno());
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

/* the connection can take queries */
static void conn_up(tcpio_t *io, unsigned i) {
    io->c[i].st = TS_READY;
    io->nconnecting--;
    io->nready++;
    pf_set(io, i, io->c[i].s, POLLIN);
}

/* one step of the handshake of connection i */
static void conn_handshake(tcpio_t *io, unsigned i) {
    tconn_t *c = &io->c[i];
    int r = dq_tls_handshake(c->tls);
    if (r == DQ_TLS_WANT_READ || r == DQ_TLS_WANT_WRITE) {
        io->pf[i].events = r == DQ_TLS_WANT_READ ? POLLIN : POLLOUT;
        return;
    }
    uint64_t now = dq_now_ns();
    if (r != 1) { tls_failed(io, i, now); return; }
    uint64_t d = now > c->t_tcp ? now - c->t_tcp : 0;
    io->cnt.tls_handshakes++;
    if (dq_tls_resumed(c->tls)) {
        io->cnt.tls_resumed++;
        io->cnt.tls_res_sum_ns += d;
    } else {
        io->cnt.tls_full_sum_ns += d;
    }
    if (d > io->cnt.tls_max_ns) io->cnt.tls_max_ns = d;
    if (!io->tls_desc[0]) dq_tls_describe(c->tls, io->tls_desc, sizeof io->tls_desc);
    conn_up(io, i);
}

/* the connect of connection i has finished one way or the other */
static void conn_done(tcpio_t *io, unsigned i, uint64_t now) {
    tconn_t *c = &io->c[i];
    int err = 0;
    socklen_t el = sizeof err;
    if (getsockopt(c->s, SOL_SOCKET, SO_ERROR, (char *)&err, &el) != 0) err = dq_sock_errno();
    if (err != 0) {
        io->last_errno = err;
        io->last_tls = false;
        conn_failed(io, i, now);
        return;
    }
    io->cnt.connects++;
    uint64_t d = now > c->t_conn ? now - c->t_conn : 0;
    io->cnt.conn_sum_ns += d;
    io->cnt.conn_cnt++;
    if (d > io->cnt.conn_max_ns) io->cnt.conn_max_ns = d;
    if (!io->tls) { conn_up(io, i); return; }
    c->tls = dq_tls_start(io->tls, c->s);
    if (!c->tls) { tls_failed(io, i, now); return; }
    c->st = TS_HANDSHAKE;
    c->t_tcp = now;
    pf_set(io, i, c->s, POLLOUT);   /* (the ClientHello goes out at the next look, within the time for handshake steps) */
}

/* starts the connections that are due, and every 10 ms looks for the ones whose wait after a failure is over, for the connects that hang and for the
 * connections that have been given queries and have not answered for a whole timeout */
static void service(tcpio_t *io, uint64_t now) {
    for (unsigned k = 0; k < io->ndone; k++) {   /* (what is outstanding is known here: the worker has matched the answers of the last call, and a second answer or a stray one is none) */
        unsigned i = io->doneq[k];
        io->c[i].last = false;
        if (io->c[i].st == TS_READY && io->c[i].nsent >= io->qpc && !inflight_of(io, i)) conn_close(io, i, 0);
    }
    io->ndone = 0;
    if (io->nready) io->t_ready = now;
    else if (now - io->t_ready > io->timeout_ns) io->dead = true;   /* (a server that is gone, or does not take connections any more) */
    if (now - io->last_scan >= 10000000) {
        io->last_scan = now;
        for (unsigned i = 0; i < io->n; i++) {
            tconn_t *c = &io->c[i];
            if (c->st == TS_IDLE && !c->queued && now >= c->retry_at) conn_queue(io, i);
            else if (c->st == TS_CONNECTING && now - c->t_conn > io->timeout_ns) { io->last_errno = DQ_ETIMEDOUT; io->last_tls = false; conn_failed(io, i, now); }
            else if (c->st == TS_HANDSHAKE && now - c->t_conn > io->timeout_ns) { tls_failed(io, i, now); io->last_errno = DQ_ETIMEDOUT; io->last_tls = false; }
            else if (c->st == TS_READY && io->qpc && c->nsent >= io->qpc && !inflight_of(io, i)) conn_close(io, i, 0);   /* (its queries are done, one of them without an answer) */
            else if (c->st == TS_READY && inflight_of(io, i) && now - c->t_prog > io->timeout_ns) conn_close(io, i, 0);   /* nothing came for a whole timeout: the queries are lost, the connection is not used again */
        }
    }
    /* after the closes above and before a connection is started again: the queries of the new one are not those that went with the old one */
    for (unsigned k = 0; k < io->ndrop; k++)
        if (io->drop && inflight_of(io, io->dropq[k])) io->drop(io->drop_ctx, io->dropq[k]);
    io->ndrop = 0;
    unsigned budget = 256;   /* (a connect is a system call: a thousand at once would hold the loop) */
    while (io->nidle && budget--) {
        unsigned i = io->idle[--io->nidle];
        io->c[i].queued = false;
        conn_start(io, i, now);
    }
}

static bool conn_ready(const tcpio_t *io, unsigned i) {
    const tconn_t *c = &io->c[i];
    return c->st == TS_READY && !c->eof && inflight_of(io, i) < io->pipe && (!io->qpc || c->nsent < io->qpc) && c->txlen - c->txoff < TX_HIGH;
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

/* the socket calls of a connection, with TLS or without: octets, or one of the DQ_TLS_ values */
static int conn_put(tconn_t *c, const uint8_t *p, size_t n) {
    if (c->tls) return dq_tls_write(c->tls, p, n);
    int r = (int)send(c->s, (const char *)p, n, DQ_SENDFLAGS);
    return r >= 0 ? r : would_block() ? DQ_TLS_WANT_WRITE : DQ_TLS_RESET;
}

static int conn_get(tconn_t *c, uint8_t *p, size_t n) {
    if (c->tls) return dq_tls_read(c->tls, p, n);
    int r = (int)recv(c->s, (char *)p, n, 0);
    return r >= 0 ? r : would_block() ? DQ_TLS_WANT_READ : DQ_TLS_RESET;
}

/* a connection in use that broke: by a TLS error, or by a reset */
static void conn_broke(tcpio_t *io, unsigned i, int why, uint64_t now) {
    if (why == DQ_TLS_ERR) io->cnt.tls_errors++;
    else io->cnt.resets++;
    conn_ended(io, i, now);
}

/* writes what is queued; 0 = ok (or the rest waits for the socket), else why the connection is gone (DQ_TLS_RESET, DQ_TLS_ERR) */
static int conn_flush(tcpio_t *io, unsigned i) {
    tconn_t *c = &io->c[i];
    while (c->txoff < c->txlen) {
        int r = conn_put(c, c->tx + c->txoff, c->txlen - c->txoff);
        c->wr_rd = r == DQ_TLS_WANT_READ;
        if (r == DQ_TLS_WANT_READ || r == DQ_TLS_WANT_WRITE) { ready_events(io, i); return 0; }
        if (r < 0 || (r == 0 && c->tls)) return r == DQ_TLS_ERR ? r : DQ_TLS_RESET;
        c->txoff += (size_t)r;
    }
    c->txoff = c->txlen = 0;
    ready_events(io, i);
    return 0;
}

static int tcp_send(dq_io_t *p, unsigned chan, const dq_tx_t *pk, unsigned n) {
    tcpio_t *io = (tcpio_t *)p;
    tconn_t *c = &io->c[chan];
    if (!conn_ready(io, chan)) return 0;
    size_t b0 = c->txlen;   /* where this batch starts in the queue: the bytes before it are earlier batches */
    unsigned room = io->pipe - inflight_of(io, chan);
    if (n > room) n = room;
    if (io->qpc && n > io->qpc - c->nsent) n = (unsigned)(io->qpc - c->nsent);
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
    int gone = conn_flush(io, chan);
    if (gone < 0) {   /* the peer is gone */
        bool left = c->txoff > b0;     /* some bytes of this batch were written before the error: the server may have them (and answer, or see a second copy if they were sent again): they count as sent, and as lost when the connection's queries are given up */
        conn_broke(io, chan, gone, dq_now_ns());
        return left ? (int)n : 0;
    }
    if (inflight_of(io, chan) == 0) c->t_prog = dq_now_ns();
    c->nsent += n;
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
    c->held = *got == max;
    if (c->held) {   /* (more may be buffered: they are looked for before the next wait) */
        io->backlog = true;
        if (answered) io->rturn = i + 1;
    }
    if (c->eof) {   /* the server closed it: when everything it had sent is given out, it is over (the FIN is a close that came after answers, or not) */
        if (*got < max) conn_ended(io, i, dq_now_ns());
    } else if (answered && !io->keep) {
        conn_close(io, i, 0);   /* one query per connection: this one is done */
    } else if (answered && io->qpc && c->nsent >= io->qpc && !c->last) {   /* the last of --queries-per-conn, perhaps: see service() */
        c->last = true;
        io->doneq[io->ndone++] = i;
    }
}

/* reads what connection i has, once; true: it may have more (TLS) */
static bool conn_read_one(tcpio_t *io, unsigned i, dq_rx_t *out, unsigned *got, unsigned max) {
    tconn_t *c = &io->c[i];
    size_t av;
    uint8_t *sp = dq_tcp_rx_space(&c->rx, &av);
    if (!sp) { conn_close(io, i, 0); return false; }
    int r = conn_get(c, sp, av);
    if (r < 0) {
        c->rd_wout = r == DQ_TLS_WANT_WRITE;
        if (r == DQ_TLS_WANT_READ || r == DQ_TLS_WANT_WRITE) ready_events(io, i);
        else conn_broke(io, i, r, dq_now_ns());
        return false;
    }
    c->rd_wout = false;
    if (r == 0) {   /* the server closed: RFC 7766 6.2.3 allows it after any answer; what is buffered is given out first */
        if (dq_tcp_rx_partial(&c->rx)) io->cnt.short_reads++;
        io->cnt.server_closes++;
        c->eof = true;
        pf_set(io, i, DQ_BADSOCK, 0);   /* (nothing more to wait for on it) */
        conn_deliver(io, i, out, got, max);
        return false;
    }
    dq_tcp_rx_commit(&c->rx, (size_t)r);
    conn_deliver(io, i, out, got, max);
    return c->tls && dq_tls_pending(c->tls);   /* (NULL when the last answer closed the connection) */
}

/* reads what connection i has.  Over TLS until nothing is left in the TLS layer: poll() tells only of the socket, and an answer that stayed there would wait for the
 * next one.  When the call is full, or after TLS_READS, the rest is for the next call (backlog) */
static void conn_read(tcpio_t *io, unsigned i, dq_rx_t *out, unsigned *got, unsigned max) {
    tconn_t *c = &io->c[i];
    c->more = false;
    for (unsigned k = 0; conn_read_one(io, i, out, got, max); k++) {
        if (*got < max && k + 1 < TLS_READS) continue;
        c->more = io->backlog = true;
        return;
    }
}

/* complete answers still buffered on connections after a call that was full; the connection after that which filled the call is the first of the next one */
static void drain_backlog(tcpio_t *io, dq_rx_t *out, unsigned *got, unsigned max) {
    io->backlog = false;
    unsigned first = io->rturn % io->n;
    for (unsigned j = 0; j < io->n && *got < max; j++) {
        unsigned i = first + j < io->n ? first + j : first + j - io->n;
        tconn_t *c = &io->c[i];
        if (c->st != TS_READY) continue;
        conn_deliver(io, i, out, got, max);
        if (c->more) {   /* (never after a close: it clears the flag) */
            if (*got < max) conn_read(io, i, out, got, max);
            else io->backlog = true;
        }
    }
}

static int tcp_recv(dq_io_t *p, dq_rx_t *out, unsigned max, unsigned wait_us) {
    tcpio_t *io = (tcpio_t *)p;
    uint64_t now = dq_now_ns();
    service(io, now);
    unsigned got = 0;
    /* over TLS the backlog may never end (a read of it takes more from the socket): then every other call looks at the sockets once TLS_LOOK_NS is over, for the handshakes and
     * the other connections */
    bool look = io->tls && io->drained && now - io->t_look >= TLS_LOOK_NS;
    io->drained = false;
    if (io->backlog && !look) {
        io->drained = true;
        drain_backlog(io, out, &got, max);
    }
    if (got) return (int)got;
    if (io->backlog) wait_us = 0;   /* (there was no answer in what the TLS layer held, and there is more of it) */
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
    now = dq_now_ns();
    io->t_look = now;
    if (k <= 0) return 0;
    /* with TLS a call may leave handshakes for the next one: it starts where this one stopped, so that every connection has its turn */
    unsigned first = io->tls ? io->turn % io->n : 0;
    uint64_t hs_end = now + TLS_HS_NS;
    bool hs_left = false;
    for (unsigned j = 0; j < io->n && k > 0; j++) {
        unsigned i = first + j < io->n ? first + j : first + j - io->n;
        short ev = io->pf[i].revents;
        if (!ev) continue;
        k--;
        tconn_t *c = &io->c[i];
        if (c->st == TS_CONNECTING) {
            conn_done(io, i, now);
            continue;
        }
        if (c->st == TS_HANDSHAKE) {
            if (hs_left) continue;
            conn_handshake(io, i);
            if (dq_now_ns() >= hs_end) { hs_left = true; io->turn = i + 1; }
            continue;
        }
        if ((ev & POLLOUT) || c->wr_rd) {
            int gone = conn_flush(io, i);
            if (gone < 0) { conn_broke(io, i, gone, now); continue; }
        }
        if (c->held || c->more) continue;   /* (in the backlog: what it has is given out before more is read) */
        if ((ev & (POLLIN | POLLERR | POLLHUP)) || c->rd_wout) conn_read(io, i, out, &got, max);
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
    c->local_errors += io->cnt.local_errors;
    c->ports_short += io->cnt.ports_short;
    c->tls_handshakes += io->cnt.tls_handshakes;
    c->tls_resumed += io->cnt.tls_resumed;
    c->tls_errors += io->cnt.tls_errors;
    c->tls_full_sum_ns += io->cnt.tls_full_sum_ns;
    c->tls_res_sum_ns += io->cnt.tls_res_sum_ns;
    if (io->cnt.tls_max_ns > c->tls_max_ns) c->tls_max_ns = io->cnt.tls_max_ns;
    memset(&io->cnt, 0, sizeof io->cnt);
}

/* the end of a run (dq_io_ops_t.finish): every connection over TLS is ended as in the run, the open ones and those in a handshake too; then the server's closes are waited for.  What
 * is closed without that is left behind at the server on FreeBSD, and the next run at the same server hangs on it (dq_close.h).  Plain TCP: a FIN without data is answered by no reset */
static void tcp_finish(dq_io_t *p, uint64_t until) {
    tcpio_t *io = (tcpio_t *)p;
    if (!io->tls) return;
    io->closing.keep = io->closing.room;
    for (unsigned i = 0; i < io->n; i++) {
        tconn_t *c = &io->c[i];
        dq_tls_end(c->tls);
        c->tls = NULL;
        if (c->s != DQ_BADSOCK) dq_closing_add(&io->closing, c->s);
        c->s = DQ_BADSOCK;
    }
    if (until) dq_closing_end(&io->closing, until);
}

/* why the last connection failed (dq_io_ops_t.why) */
static void tcp_why(dq_io_t *p, char *buf, size_t n) {
    const tcpio_t *io = (const tcpio_t *)p;
    char eb[256];
    buf[0] = '\0';
    if (io->last_tls) snprintf(buf, n, "%s", dq_tls_errstr(io->tls));
    else if (io->last_errno && dq_sock_local_trouble(io->last_errno)) snprintf(buf, n, "%s (this host's trouble, not the server's: %s)", dq_sock_strerror(io->last_errno, eb, sizeof eb), local_hint(io->last_errno));
    else if (io->last_errno) snprintf(buf, n, "%s", dq_sock_strerror(io->last_errno, eb, sizeof eb));
}

static void tcp_close(dq_io_t *p) {
    tcpio_t *io = (tcpio_t *)p;
    if (io->c) {
        for (unsigned i = 0; i < io->n; i++) {
            dq_tls_end(io->c[i].tls);
            if (io->c[i].s != DQ_BADSOCK) dq_close(io->c[i].s);
            dq_tcp_rx_free(&io->c[i].rx);
            free(io->c[i].tx);
        }
        free(io->c);
    }
    dq_closing_end(&io->closing, 0);
    free(io->closing.s);
    if (io->tls) dq_tls_free(io->tls);
    free(io->pf);
    free(io->idle);
    free(io->dropq);
    free(io->doneq);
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
    io->qpc = io->keep ? c->queries_per_conn : 0;
    io->dst = tg->dst;
    io->dlen = tg->dlen;
    snprintf(io->bind, sizeof io->bind, "%s", c->bind);
    io->timeout_ns = (uint64_t)(c->timeout * 1e9);
    io->c = calloc(nchan, sizeof *io->c);
    io->pf = calloc(nchan, sizeof *io->pf);
    io->idle = malloc(sizeof(uint32_t) * nchan);
    io->dropq = malloc(sizeof(uint32_t) * nchan);
    io->doneq = malloc(sizeof(uint32_t) * nchan);
    io->rxbuf = malloc((size_t)c->batch * DQ_RXMAX);
    unsigned old = dq_tcp_old_socks(c);
    dq_closing_init(&io->closing, c->qo.tls ? malloc(sizeof(dq_sock_t) * (nchan + old)) : NULL, nchan + old);   /* (room for the open ones too, at the end of the run) */
    io->closing.keep = old;
    if (!io->c || !io->pf || !io->idle || !io->dropq || !io->doneq || !io->rxbuf || (c->qo.tls && !io->closing.s)) { snprintf(err, errlen, "out of memory"); tcp_close((dq_io_t *)io); return -1; }
    for (unsigned i = 0; i < nchan; i++) io->c[i].s = DQ_BADSOCK;
    if (c->qo.tls && !(io->tls = dq_tls_new(c, nchan, err, errlen))) { tcp_close((dq_io_t *)io); return -1; }
    for (unsigned i = 0; i < nchan; i++) {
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
            else if (io->c[i].st == TS_HANDSHAKE) conn_handshake(io, i);
            else if (io->tls && io->c[i].st == TS_READY) {   /* the tickets of TLS 1.3 come after the handshake: they are read, or poll() would return at once from now on (no answer can come yet) */
                unsigned none = 0;
                conn_read(io, i, NULL, &none, 0);
            }
        }
    }
    if (io->tls && io->cnt.connects && io->cnt.tls_handshakes == 0) {
        const char *why = dq_tls_errstr(io->tls);
        snprintf(err, errlen, "no TLS session with the server: %s", why[0] ? why : "the handshake was not finished in time");
        tcp_close((dq_io_t *)io);
        return -1;
    }
    if (io->cnt.connects == 0) {
        char why[320];
        tcp_why((dq_io_t *)io, why, sizeof why);
        snprintf(err, errlen, "cannot connect to the server over TCP: %.240s (%u attempt(s) failed)", why[0] ? why : "no answer in time", (unsigned)io->cnt.connect_fails);
        tcp_close((dq_io_t *)io);
        return -1;
    }
    memset(&io->cnt, 0, sizeof io->cnt);   /* the connects before the start are not the run's */
    unsigned ports;
    double wait_s;
    if ((!io->keep || io->qpc) && port_room(&io->dst, &ports, &wait_s)) {
        io->port_share = ports / 2.0 / (c->threads ? c->threads : 1);
        io->port_wait_ns = (uint64_t)(wait_s * 1e9);
        io->port_t0 = dq_now_ns();
    }
    io->t_ready = dq_now_ns();
    *out = (dq_io_t *)io;
    return 0;
}

/* the status line of a TLS run: what the first connection agreed on */
static bool tls_describe(dq_io_t *p, char *buf, size_t n) {
    snprintf(buf, n, "%s", ((const tcpio_t *)p)->tls_desc);
    return true;
}

const dq_io_ops_t dq_io_tcp = { "tcp", tcp_open, tcp_send, tcp_recv, tcp_close, NULL, NULL, tcp_pick, tcp_stats, tcp_bind, tcp_finish, tcp_why };
const dq_io_ops_t dq_io_tls = { "tls", tcp_open, tcp_send, tcp_recv, tcp_close, NULL, tls_describe, tcp_pick, tcp_stats, tcp_bind, tcp_finish, tcp_why };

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
    if (s == DQ_BADSOCK) { snprintf(err, errlen, "socket() failed: %s", dq_sock_strerror(dq_sock_errno(), eb, sizeof eb)); freeaddrinfo(res); return -1; }
    int one = 1;
#ifndef _WIN32
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);   /* (accepted sockets take it over) */
    if (bind(s, res->ai_addr, (socklen_t)res->ai_addrlen) < 0 || listen(s, 1024) < 0) {
        snprintf(err, errlen, "cannot listen on %.60s port %d: %s", addr, port, dq_sock_strerror(dq_sock_errno(), eb, sizeof eb));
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

/* writes the answers to a connection; false: it is to be closed.  The rest of a short write is waited for a moment (this is a test tool: one thread, small answers) */
static bool rconn_write(dq_sock_t s, const uint8_t *buf, size_t n) {
    size_t off = 0;
    for (int tries = 0; off < n && tries < 100; ) {
        int r = (int)send(s, (const char *)buf + off, n - off, DQ_SENDFLAGS);
        if (r > 0) { off += (size_t)r; continue; }
        if (r < 0 && would_block()) {
            dq_pollfd pf = { s, POLLOUT, 0 };
            dq_pollfn(&pf, 1, 20);
            tries++;
            continue;
        }
        break;
    }
    return off == n;
}

void dq_reflect_tcp_loop(dq_sock_t ls, const atomic_bool *stop, unsigned close_after) {
    unsigned cap = 64, n = 0;
    rconn_t *cs = calloc(cap, sizeof *cs);
    dq_pollfd *pf = calloc((size_t)cap + 1, sizeof *pf);
    const size_t outcap = 2 * (2 + 65535);
    uint8_t *out = malloc(outcap);   /* the answers to what one read brought */
    if (!cs || !pf || !out) { free(cs); free(pf); free(out); return; }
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
                    /* one write for all of them (RFC 7766 8): an answer in a write of its own is held back until the one before is acknowledged, 40 ms (Nagle), or,
                     * with TCP_NODELAY, costs a segment each */
                    size_t on = 0;
                    while (!dead && dq_tcp_rx_next(&cs[i].rx, &m, &ml)) {
                        if (ml < 12) continue;
                        if (on + 2 + ml > outcap) {
                            if (!rconn_write(cs[i].s, out, on)) dead = true;
                            on = 0;
                            if (dead) break;
                        }
                        out[on] = (uint8_t)(ml >> 8);
                        out[on + 1] = (uint8_t)ml;
                        memcpy(out + on + 2, m, ml);
                        out[on + 4] |= 0x80;   /* QR, as the UDP reflector does */
                        on += 2 + ml;
                        if (close_after && ++cs[i].answered >= close_after) dead = true;
                    }
                    if (on && !rconn_write(cs[i].s, out, on)) dead = true;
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
    free(out);
}
