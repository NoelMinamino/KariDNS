/* libFuzzer harness: the bytes dnsqps reads from a TCP connection (RFC 7766).
 *   1. the stream assembler (a two-octet length and that many octets, RFC 1035 4.2.2) fed in chunks of any size, and the answer parser on every message
 *   2. the connection code itself (the source file is included, so its static functions run): the input is written into a connected socket pair as what a
 *      server sends, and read by tcp_recv() with a small -B, so that the read, the delivery, the backlog of messages that did not fit a call, the compaction of the
 *      buffer, the server's close with answers still buffered, and the accounting of the outstanding queries are all reached with pending messages
 * The first octets of the input choose the chunk size, the mode and -B; the checks are the sanitizers and the invariants below. */
#include "../../tools/dnsqps/dnsqps_tcp.c"
#include <sys/socket.h>

static void drop_noop(void *ctx, unsigned chan) { (void)chan; (*(unsigned *)ctx)++; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 3) return 0;
    size_t chunk = (size_t)(data[0] % 61) + 1;
    bool keep = data[1] & 1, eof = (data[1] & 2) != 0;
    unsigned maxb = (unsigned)(data[2] % 4) + 1;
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
    uint32_t dq[1] = { 0 }, idle[1] = { 0 };
    dq_chan_t ch;
    memset(&ch, 0, sizeof ch);
    ch.inflight = 3;   /* (some queries are outstanding: a close gives them up) */
    unsigned drops = 0;
    uint8_t rbuf[4 * DQ_RXMAX];
    io.c = &cn;
    io.pf = &pf;
    io.dropq = dq;
    io.idle = idle;
    io.n = 1;
    io.pipe = 8;
    io.keep = keep;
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
        dq_rx_t out[4];
        int g = tcp_recv((dq_io_t *)&io, out, maxb, 0);
        if (g < 0 || (unsigned)g > maxb) abort();
        for (int i = 0; i < g; i++) {
            if (out[i].len > DQ_RXMAX || out[i].len < 12 || out[i].chan != 0) abort();
            if (out[i].wire && out[i].wire <= out[i].len) abort();
            dq_resp_t r;
            dq_resp_parse(out[i].buf, out[i].len, &r);
        }
        if (cn.st != TS_READY) break;   /* the connection ended (and would be made again) */
        if (off >= size && g == 0 && !io.backlog) break;
    }
    if (cn.s != DQ_BADSOCK) dq_close(cn.s);
    if (sv[1] >= 0) close(sv[1]);
    dq_tcp_rx_free(&cn.rx);
    free(cn.tx);
    (void)drops;
    return 0;
}
