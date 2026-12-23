/* libFuzzer harness: the bytes dnsqps reads from a TCP connection (RFC 7766).
 *   1. the stream assembler (a two-octet length and that many octets, RFC 1035 4.2.2) fed in chunks of any size, and the answer parser on every message
 *   2. the connection code itself (the source file is included, so its static functions run): the input is written into a connected socket pair as what a
 *      server sends, and read by tcp_recv() with a small -B, so that the read, the delivery, the backlog of messages that did not fit a call, the compaction of the
 *      buffer, the server's close with answers still buffered, and the accounting of the outstanding queries are all reached with pending messages
 *   3. the same with TLS between them (--tls): the TLS layer (dnsqps_tls.c, whose input OpenSSL parses) is a small one of this harness, which has the traits that
 *      matter to the connection code: a handshake in steps, octets taken from the socket that poll() does not know of, records of any size, a read that waits for the
 *      socket to be writable and a write that waits for it to be readable, an error in the stream
 * The first octets of the input choose the chunk size, the mode and -B; the checks are the sanitizers and the invariants below. */
#include "../../tools/dnsqps/dnsqps_tcp.c"
#include <sys/socket.h>

struct dq_tls { int unused; };
struct dq_tlsc {
    dq_sock_t s;
    unsigned steps, rec, turns;    /* the handshake steps left; the octets of a record; the calls so far */
    bool odd, bad;                 /* odd: some calls wait for the other direction; bad: the stream breaks at the first octet 0xEE of a record */
    uint8_t buf[16384];
    size_t at, len;
};
static struct dq_tlsc g_tls;

dq_tls_t *dq_tls_new(const dq_cfg_t *c, unsigned nchan, char *err, size_t errlen) { (void)c; (void)nchan; (void)err; (void)errlen; return NULL; }
void dq_tls_free(dq_tls_t *t) { (void)t; }
const char *dq_tls_errstr(const dq_tls_t *t) { (void)t; return ""; }
dq_tlsc_t *dq_tls_start(dq_tls_t *t, dq_sock_t s) { (void)t; (void)s; return NULL; }
bool dq_tls_resumed(const dq_tlsc_t *c) { return c->odd; }
void dq_tls_describe(const dq_tlsc_t *c, char *buf, size_t n) { (void)c; snprintf(buf, n, "simulated"); }
bool dq_tls_end(dq_tlsc_t *c) { (void)c; return false; }
bool dq_tls_pending(const dq_tlsc_t *c) { return c->at < c->len; }
int dq_tls_handshake(dq_tlsc_t *c) {
    if (c->steps == 0) return c->bad && c->rec == 7 ? DQ_TLS_ERR : 1;
    c->steps--;
    return DQ_TLS_WANT_WRITE;      /* (the socket pair is writable: the next step comes at once) */
}
int dq_tls_read(dq_tlsc_t *c, void *p, size_t n) {
    if (c->odd && ++c->turns % 5 == 0) return DQ_TLS_WANT_WRITE;
    if (c->at == c->len) {
        ssize_t r = recv(c->s, c->buf, sizeof c->buf, 0);
        if (r < 0) return would_block() ? DQ_TLS_WANT_READ : DQ_TLS_RESET;
        if (r == 0) return DQ_TLS_CLOSED;
        c->at = 0;
        c->len = (size_t)r;
    }
    if (c->bad && c->buf[c->at] == 0xEE) return DQ_TLS_ERR;
    size_t l = c->len - c->at < c->rec ? c->len - c->at : c->rec;
    if (l > n) l = n;
    memcpy(p, c->buf + c->at, l);
    c->at += l;
    return (int)l;
}
int dq_tls_write(dq_tlsc_t *c, const void *p, size_t n) {
    if (c->odd && ++c->turns % 3 == 0) return DQ_TLS_WANT_READ;
    ssize_t r = send(c->s, p, n > c->rec ? c->rec : n, DQ_SENDFLAGS);
    return r >= 0 ? (int)r : would_block() ? DQ_TLS_WANT_WRITE : DQ_TLS_RESET;
}

static void drop_noop(void *ctx, unsigned chan) { (void)chan; (*(unsigned *)ctx)++; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3) return 0;
    size_t chunk = (size_t)(data[0] % 61) + 1;
    bool keep = data[1] & 1, eof = (data[1] & 2) != 0, tls = (data[1] & 4) != 0, shake = tls && (data[1] & 8), sends = (data[1] & 64) != 0;
    unsigned qpc = data[1] & 128 ? 2 : 0;
    unsigned maxb = (unsigned)(data[2] % 4) + 1;
    memset(&g_tls, 0, offsetof(struct dq_tlsc, buf));
    g_tls.at = g_tls.len = 0;
    g_tls.rec = (unsigned)(data[2] >> 2) * 40u + 1;
    g_tls.steps = data[0] % 4;
    g_tls.odd = (data[1] & 16) != 0;
    g_tls.bad = (data[1] & 32) != 0;
    data += 3;
    size -= 3;

    /* 1. the assembler */
    dq_tcp_rx_t rx;
    dq_tcp_rx_init(&rx);
    size_t fed = 0, taken = 0;
    while (fed < size) {
        size_t n = size - fed < chunk ? size - fed : chunk, av;
        uint8_t *sp = dq_tcp_rx_space(&rx, &av);
        if (!sp) break;
        if (n > av) n = av;
        memcpy(sp, data + fed, n);
        dq_tcp_rx_commit(&rx, n);
        fed += n;
        const uint8_t *m;
        size_t ml;
        while (dq_tcp_rx_next(&rx, &m, &ml)) {
            taken += 2 + ml;
            if (ml >= 12) {
                dq_resp_t r;
                dq_resp_parse(m, ml, &r);
            }
        }
    }
    if (taken > fed) abort();                               /* more consumed than fed */
    if ((taken < fed) != dq_tcp_rx_partial(&rx)) abort();   /* what is left is an unfinished message, and only that */
    dq_tcp_rx_free(&rx);

    /* 2. the connection code against a socket pair */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return 0;
    set_nonblock(sv[0]);
    set_nonblock(sv[1]);
    tcpio_t io;
    memset(&io, 0, sizeof io);
    tconn_t cn;
    memset(&cn, 0, sizeof cn);
    dq_pollfd pf;
    uint32_t dq[1] = { 0 }, done[1] = { 0 }, idle[1] = { 0 };
    dq_chan_t ch;
    memset(&ch, 0, sizeof ch);
    ch.inflight = 3;   /* (some queries are outstanding: a close gives them up) */
    unsigned drops = 0;
    uint8_t rbuf[4 * DQ_RXMAX];
    io.c = &cn;
    io.pf = &pf;
    io.dropq = dq;
    io.doneq = done;
    io.idle = idle;
    io.n = 1;
    io.pipe = 8;
    io.keep = keep;
    io.qpc = keep ? qpc : 0;
    dq_tls_t tl = { 0 };
    io.tls = tls ? &tl : NULL;
    io.rxbuf = rbuf;
    io.chans = &ch;
    io.drop = drop_noop;
    io.drop_ctx = &drops;
    io.timeout_ns = 1000000000;
    io.nready = 1;
    io.last_scan = dq_now_ns();   /* (the periodic scan does not close a connection that has been quiet since the start of the program) */
    cn.t_prog = io.last_scan;
    io.t_ready = io.last_scan;
    dq_tcp_rx_init(&cn.rx);
    cn.s = sv[0];
    cn.st = TS_READY;
    pf_set(&io, 0, sv[0], POLLIN);
    if (tls) {
        cn.tls = &g_tls;
        g_tls.s = sv[0];
    }
    if (shake) {
        cn.st = TS_HANDSHAKE;
        cn.t_conn = cn.t_tcp = io.last_scan;
        io.nready = 0;
        io.nconnecting = 1;
        pf.events = POLLOUT;
    }
    size_t off = 0;
    for (int round = 0; round < 64; round++) {
        if (off < size) {   /* a piece of what the server sends (the socket buffer takes it, or part of it) */
            size_t n = size - off < chunk * 7 ? size - off : chunk * 7;
            ssize_t w = send(sv[1], data + off, n, 0);
            if (w > 0) off += (size_t)w;
        } else if (eof && sv[1] >= 0) {
            close(sv[1]);   /* the server closes, with whatever it sent still unread */
            sv[1] = -1;
        }
        if (sends && round % 3 == 0) {
            uint8_t qb[64] = { 0 };
            dq_tx_t tx[2] = { { qb, sizeof qb }, { qb, 40 } };
            int n = tcp_send((dq_io_t *)&io, 0, tx, 2);
            if (n < 0 || n > 2) abort();
            ch.inflight += (unsigned)n;
            char sink[512];
            while (sv[1] >= 0 && recv(sv[1], sink, sizeof sink, 0) > 0) { }
        }
        dq_rx_t out[4];
        int g = tcp_recv((dq_io_t *)&io, out, maxb, 0);
        if (g < 0 || (unsigned)g > maxb) abort();
        for (int i = 0; i < g; i++) {
            if (out[i].len > DQ_RXMAX || out[i].len < 12 || out[i].chan != 0) abort();
            if (out[i].wire && out[i].wire <= out[i].len) abort();
            dq_resp_t r;
            if (dq_resp_parse(out[i].buf, out[i].len, &r) >= 0 && (r.id & 3) == 0 && ch.inflight) ch.inflight--;   /* (some of them are answers to a query, as the worker finds) */
        }
        if (cn.st == TS_HANDSHAKE) continue;
        if (cn.st != TS_READY) break;   /* the connection ended (and would be made again) */
        if (tls && !cn.eof && dq_tls_pending(&g_tls) && !(cn.more && io.backlog) && !cn.rd_wout) abort();   /* octets in the TLS layer that nobody will look for: poll() says nothing of them */
        if (off >= size && g == 0 && !io.backlog && !cn.rd_wout) break;
    }
    if (cn.s != DQ_BADSOCK) dq_close(cn.s);
    if (sv[1] >= 0) close(sv[1]);
    dq_tcp_rx_free(&cn.rx);
    free(cn.tx);
    (void)drops;
    return 0;
}
