/* the agent and the controller of the client tools (dq_agent.h).
 * Everything that arrives is untrusted: the length, the number of lines, the characters of a key, every number (decimal digits; a count at most 2^58, so
 * that the sums of 17 senders cannot overflow; a sum of ns or octets any 64-bit value, added saturating: dq_msg_sum()), the text of an ERR (printable()
 * before it is shown), the histogram (bucket indexes in rising order).
 * With a key both sides authenticate every message after the HELLO, the RUN with its options and the RESULT included (HMAC-SHA256, RFC 2104, bound
 * to the other side's fresh nonce, the direction and a sequence number: dq_conn_t; OpenSSL, which the tools link already).  Nothing is encrypted: the
 * control port belongs on a private network.  The agent waits for several RUNs at once, each for 5 s at most, so a peer that says nothing cannot keep a
 * controller out. */
#include "dq_agent.h"
#include "dq_text.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#ifndef _WIN32
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#endif

#define PROTO_V 2   /* the v of HELLO and RUN */
#define POLL_BURST 32   /* messages taken from one agent at a look: one that never stops sending does not keep the controller from its deadline and stop flag */

/* 1 = ready, 0 = timeout or interrupted */
static int wait_sock(dq_sock_t s, bool write, int ms) {
#ifdef _WIN32
    WSAPOLLFD pf = { s, write ? POLLOUT : POLLIN, 0 };
    return WSAPoll(&pf, 1, ms) > 0;
#else
    struct pollfd pf = { s, write ? POLLOUT : POLLIN, 0 };
    return poll(&pf, 1, ms) > 0;
#endif
}

/* ---------------------------------------------------------------- messages */
static void mset(char *err, size_t n, const char *s) { if (err && n) snprintf(err, n, "%s", s); }

int dq_msg_parse(char *buf, size_t len, dq_msg_t *m, char *err, size_t errlen) {
    memset(m, 0, sizeof *m);
    if (len == 0 || len > DQ_MSG_MAX) { mset(err, errlen, "bad message length"); return -1; }
    if (memchr(buf, '\0', len)) { mset(err, errlen, "a NUL in a message"); return -1; }
    buf[len] = '\0';
    char *p = buf, *end = buf + len;
    bool first = true;
    while (p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        char *le = nl ? nl : end;
        if (le == p) { mset(err, errlen, "an empty line"); return -1; }
        *le = '\0';
        if (first) {
            size_t l = (size_t)(le - p);
            if (l > 15) { mset(err, errlen, "bad verb"); return -1; }
            for (char *q = p; q < le; q++)
                if (*q < 'A' || *q > 'Z') { mset(err, errlen, "bad verb"); return -1; }
            m->verb = p;
            first = false;
        } else {
            char *eq = strchr(p, '=');
            if (!eq || eq == p || eq - p > 32) { mset(err, errlen, "bad line"); return -1; }
            for (char *q = p; q < eq; q++)
                if (!((*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') || *q == '_' || *q == '.' || *q == '-')) { mset(err, errlen, "bad key"); return -1; }
            if (m->n >= DQ_MSG_MAXKV) { mset(err, errlen, "too many lines"); return -1; }
            *eq = '\0';
            m->k[m->n] = p;
            m->v[m->n] = eq + 1;
            m->n++;
        }
        p = le + 1;
    }
    return 0;
}

const char *dq_msg_get(const dq_msg_t *m, const char *key) {
    for (unsigned i = 0; i < m->n; i++)
        if (!strcmp(m->k[i], key)) return m->v[i];
    return NULL;
}

bool dq_str_u64(const char *s, uint64_t lim, uint64_t *out) {
    if (*s < '0' || *s > '9') return false;
    uint64_t x = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return false;
        uint64_t d = (uint64_t)(*s - '0');
        if (x > (lim - d) / 10) return false;
        x = x * 10 + d;
    }
    *out = x;
    return true;
}

static bool str_u64(const char *s, uint64_t *out) { return dq_str_u64(s, DQ_NUM_LIM, out); }

bool dq_msg_u64(const dq_msg_t *m, const char *key, uint64_t *out) {
    const char *v = dq_msg_get(m, key);
    return v && str_u64(v, out);
}

/* tools#1: a sum of nanoseconds or octets (lat_sum, hsum, t_conn_sum, sent_bytes, recv_bytes) is not a count: it grows past 2^58 within
 * the run lengths -l allows (2 Mqps at 2 ms adds 4e12 ns a second: 2^58 in 20 hours), and the agent was failed for it.  Any 64-bit value
 * is taken; the controller adds such sums with dq_sat_add() */
bool dq_msg_sum(const dq_msg_t *m, const char *key, uint64_t *out) {
    const char *v = dq_msg_get(m, key);
    return v && dq_str_u64(v, UINT64_MAX, out);
}

/* tools#2: a text an agent sent (the I/O path name, the reason of an ERR) goes to the terminal: every byte but printable ASCII is a '?',
 * so that an agent (or the path to it) cannot send escape sequences */
static void printable(char *s) {
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || (unsigned char)*s >= 0x7f) *s = '?';
}

static bool msgb_put(dq_msgb_t *b, const char *s, size_t n) {
    if (b->ovf || b->len + n > 4 + DQ_MSG_MAX) { b->ovf = true; return false; }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    return true;
}

bool dq_msgb_init(dq_msgb_t *b, const char *verb) {
    b->p = malloc(4 + DQ_MSG_MAX);
    b->len = 4;
    b->ovf = false;
    if (!b->p) { b->ovf = true; return false; }
    return msgb_put(b, verb, strlen(verb)) && msgb_put(b, "\n", 1);
}

bool dq_msgb_kv(dq_msgb_t *b, const char *key, const char *val) {
    if (strchr(key, '=') || strchr(key, '\n') || strchr(val, '\n') || !*key) { b->ovf = true; return false; }
    return msgb_put(b, key, strlen(key)) && msgb_put(b, "=", 1) && msgb_put(b, val, strlen(val)) && msgb_put(b, "\n", 1);
}

bool dq_msgb_u64(dq_msgb_t *b, const char *key, uint64_t v) {
    char t[24];
    snprintf(t, sizeof t, "%" PRIu64, v);
    return dq_msgb_kv(b, key, t);
}

bool dq_msgb_hist(dq_msgb_t *b, const char *key, const dq_hist_t *h) {
    const size_t cap = DQ_HBUCKETS * 26;   /* "975:" + 20 digits + "," */
    char *s = malloc(cap);
    bool ok = s && dq_hist_encode(h, s, cap) != (size_t)-1 && dq_msgb_kv(b, key, s);
    free(s);
    if (!ok) b->ovf = true;
    return ok;
}

void dq_msgb_free(dq_msgb_t *b) { free(b->p); b->p = NULL; }

/* ---------------------------------------------------------------- a connection */
void dq_conn_init(dq_conn_t *c, dq_sock_t s) {
    memset(c, 0, sizeof *c);
    c->s = s;
}

void dq_conn_close(dq_conn_t *c) {
    if (c->s != DQ_BADSOCK) dq_sock_close(c->s);
    c->s = DQ_BADSOCK;
    free(c->buf);
    c->buf = NULL;
}

void dq_conn_auth(dq_conn_t *c, const char *key, size_t klen, bool agent_side, const char *send_nonce, const char *recv_nonce) {
    c->key = key;
    c->klen = klen;
    c->agent_side = agent_side;
    c->sauth = klen && send_nonce;
    c->rauth = klen && recv_nonce;
    snprintf(c->snonce, sizeof c->snonce, "%s", send_nonce ? send_nonce : "");
    snprintf(c->rnonce, sizeof c->rnonce, "%s", recv_nonce ? recv_nonce : "");
    c->sseq = c->rseq = 0;
}

static void hex(const uint8_t *p, size_t n, char *out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[p[i] >> 4]; out[2 * i + 1] = d[p[i] & 15]; }
    out[2 * n] = '\0';
}

/* the MAC of a message body (dq_conn_t); 0 = ok */
static int conn_mac(const dq_conn_t *c, bool sending, const char *body, size_t blen, char out[65]) {
    const char *dir = c->agent_side == sending ? "a2c" : "c2a";
    char head[128];
    int hl = snprintf(head, sizeof head, "%s %s %s %" PRIu64 "\n", c->tag ? c->tag : DQ_MAC_TAG, dir, sending ? c->snonce : c->rnonce, sending ? c->sseq : c->rseq);
    if (hl < 0 || (size_t)hl >= sizeof head) return -1;
    char *data = malloc((size_t)hl + blen);
    if (!data) return -1;
    memcpy(data, head, (size_t)hl);
    memcpy(data + hl, body, blen);
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned ml = 0;
    unsigned char *r = HMAC(EVP_sha256(), c->key, (int)c->klen, (const unsigned char *)data, (size_t)hl + blen, mac, &ml);
    free(data);
    if (!r || ml < 32) return -1;
    hex(mac, 32, out);
    return 0;
}

int dq_conn_send(dq_conn_t *c, dq_msgb_t *b, unsigned timeout_ms) {
    if (b->ovf || b->len <= 4 || c->s == DQ_BADSOCK) return -1;
    if (c->sauth) {
        char mac[65];
        if (conn_mac(c, true, b->p + 4, b->len - 4, mac) < 0 || !dq_msgb_kv(b, "mac", mac)) return -1;
        c->sseq++;
    }
    size_t pl = b->len - 4;
    b->p[0] = (char)(pl >> 24); b->p[1] = (char)(pl >> 16); b->p[2] = (char)(pl >> 8); b->p[3] = (char)pl;
    uint64_t end = dq_now_ns() + (uint64_t)timeout_ms * 1000000ull;
    size_t off = 0;
    while (off < b->len) {
        int r = (int)send(c->s, b->p + off, b->len - off, 0);
        if (r > 0) { off += (size_t)r; continue; }
        if (r < 0 && !dq_sock_would_block()) return -1;
        uint64_t now = dq_now_ns();
        if (now >= end) return -1;
        wait_sock(c->s, true, (int)((end - now) / 1000000 + 1));
    }
    return 0;
}

int dq_conn_recv(dq_conn_t *c, unsigned wait_ms, dq_msg_t *m, char *err, size_t errlen) {
    if (c->done) {   /* the message of the last call is no longer needed */
        c->hgot = 0;
        c->pgot = 0;
        c->done = false;
    }
    uint64_t end = dq_now_ns() + (uint64_t)wait_ms * 1000000ull;
    for (;;) {
        int r;
        if (c->hgot < 4) {
            r = (int)recv(c->s, (char *)c->hdr + c->hgot, 4 - c->hgot, 0);
        } else {
            r = (int)recv(c->s, c->buf + c->pgot, c->plen - c->pgot, 0);
        }
        if (r > 0) {
            if (c->hgot < 4) {
                c->hgot += (unsigned)r;
                if (c->hgot == 4) {
                    c->plen = ((uint32_t)c->hdr[0] << 24) | ((uint32_t)c->hdr[1] << 16) | ((uint32_t)c->hdr[2] << 8) | c->hdr[3];
                    if (c->plen == 0 || c->plen > DQ_MSG_MAX) { mset(err, errlen, "bad message length"); return -1; }
                    if (!c->buf && !(c->buf = malloc(DQ_MSG_MAX + 1))) { mset(err, errlen, "out of memory"); return -1; }
                }
            } else {
                c->pgot += (size_t)r;
                if (c->pgot == c->plen) {
                    c->done = true;
                    if (!c->rauth) return dq_msg_parse(c->buf, c->plen, m, err, errlen) < 0 ? -1 : 1;
                    /* the last line is mac=<64 hex>\n, over the lines before it (dq_conn_t) */
                    const size_t tl = 4 + 64 + 1;
                    char want[65];
                    bool ok = c->plen > tl && c->buf[c->plen - tl - 1] == '\n' && memcmp(c->buf + c->plen - tl, "mac=", 4) == 0 &&
                              c->buf[c->plen - 1] == '\n' && conn_mac(c, false, c->buf, c->plen - tl, want) == 0 &&
                              CRYPTO_memcmp(c->buf + c->plen - tl + 4, want, 64) == 0;
                    if (!ok) {   /* say what the peer said, if it is an ERR, but take nothing of it */
                        const char *w = NULL;
                        if (dq_msg_parse(c->buf, c->plen, m, NULL, 0) == 0 && !strcmp(m->verb, "ERR")) w = dq_msg_get(m, "msg");
                        if (err && errlen) {
                            snprintf(err, errlen, "a message that is not authenticated%s%.120s", w ? ": ERR " : "", w ? w : "");
                            printable(err);
                        }
                        return -1;
                    }
                    c->rseq++;
                    return dq_msg_parse(c->buf, c->plen - tl, m, err, errlen) < 0 ? -1 : 1;
                }
            }
            continue;
        }
        if (r == 0) { mset(err, errlen, "connection closed"); return -1; }
        if (!dq_sock_would_block()) { mset(err, errlen, "receive error"); return -1; }
        uint64_t now = dq_now_ns();
        if (now >= end) return 0;
        wait_sock(c->s, false, (int)((end - now) / 1000000 + 1));
    }
}

/* ---------------------------------------------------------------- the options */
void dq_args_free(dq_args_t *a) {
    for (int i = 0; i < a->n; i++) free(a->t[i]);
    a->n = 0;
}

int dq_args_add(dq_args_t *a, const char *s, char *err, size_t errlen) {
    if (a->n >= DQ_MAXTOK || strchr(s, '\n') || !(a->t[a->n] = strdup(s))) { mset(err, errlen, "too many options to send, or a newline in one"); return -1; }
    a->n++;
    return 0;
}

uint64_t dq_share(uint64_t total, unsigned k, unsigned i) { return total / k + (i < total % k ? 1 : 0); }

bool dq_tok_is(const char *t, const char *name) {
    size_t l = strlen(name);
    return !strncmp(t, name, l) && (t[l] == '\0' || t[l] == '=');
}

/* ---------------------------------------------------------------- authentication */
static int key_load(const char *path, char *key, size_t cap, size_t *klen, char *err, size_t errlen) {
    FILE *f = fopen(path, "rb");
    if (!f) { snprintf(err, errlen, "cannot read the key file %.100s", path); return -1; }
    size_t n = fread(key, 1, cap, f);
    fclose(f);
    while (n && (key[n - 1] == '\n' || key[n - 1] == '\r' || key[n - 1] == ' ' || key[n - 1] == '\t')) n--;
    if (n < 16 || n >= cap) { snprintf(err, errlen, "the key in %.100s must be 16 to %d characters", path, (int)cap - 1); return -1; }
    *klen = n;
    return 0;
}

/* a fresh nonce: 16 random octets as 32 hex digits; 0 = ok */
static int new_nonce(char out[33]) {
    uint8_t nb[16];
    if (RAND_bytes(nb, sizeof nb) != 1) return -1;
    hex(nb, sizeof nb, out);
    return 0;
}

static bool is_nonce(const char *s) {
    if (!s || strlen(s) != 32) return false;
    for (; *s; s++)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f'))) return false;
    return true;
}

/* ---------------------------------------------------------------- sockets */
static dq_sock_t tcp_connect(const char *hostport, double timeout_s, const atomic_bool *stop, char *err, size_t errlen) {
    char host[256];
    int port;
    if (!dq_hostport_strict(hostport, host, sizeof host, &port)) { snprintf(err, errlen, "bad agent address '%.60s'", hostport); return DQ_BADSOCK; }
    struct addrinfo hints, *res = NULL;
    char ps[8];
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) { snprintf(err, errlen, "cannot resolve '%.100s'", host); return DQ_BADSOCK; }
    dq_sock_t s = socket(res->ai_family, SOCK_STREAM, 0);
    if (s == DQ_BADSOCK || dq_sock_nonblock(s) < 0) { snprintf(err, errlen, "socket() failed"); freeaddrinfo(res); return DQ_BADSOCK; }
    char eb[160];
    int rc = connect(s, res->ai_addr, (socklen_t)res->ai_addrlen), e = dq_sock_errno();
    bool on_way = rc < 0 && dq_sock_in_progress();
    freeaddrinfo(res);
    if (rc < 0 && !on_way) { snprintf(err, errlen, "cannot connect to %.100s: %s", hostport, dq_sock_strerror(e, eb, sizeof eb)); dq_sock_close(s); return DQ_BADSOCK; }
    if (rc < 0) {
        /* in steps: a signal that comes before poll() (while the name is looked up, or just now) only sets *stop, it does not wake a poll() that begins after it */
        uint64_t end = dq_now_ns() + (uint64_t)(timeout_s * 1e9);
        while (!wait_sock(s, true, 100)) {
            bool stopped = atomic_load(stop);
            if (!stopped && dq_now_ns() < end) continue;
            if (stopped) snprintf(err, errlen, "interrupted");
            else snprintf(err, errlen, "no connection to %.100s within %.0f s", hostport, timeout_s);
            dq_sock_close(s);
            return DQ_BADSOCK;
        }
        int soerr = 0;
        socklen_t sl = sizeof soerr;
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl);
        if (soerr) { snprintf(err, errlen, "cannot connect to %.100s: %s", hostport, dq_sock_strerror(soerr, eb, sizeof eb)); dq_sock_close(s); return DQ_BADSOCK; }
    }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    return s;
}

static dq_sock_t tcp_listen(const char *hostport, char *err, size_t errlen) {
    char host[256];
    int port;
    if (!dq_hostport_strict(hostport, host, sizeof host, &port)) { snprintf(err, errlen, "bad --agent address '%.60s'", hostport); return DQ_BADSOCK; }
    struct addrinfo hints, *res = NULL;
    char ps[8];
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;
    snprintf(ps, sizeof ps, "%d", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0 || !res) { snprintf(err, errlen, "--agent: '%.100s' is not an address", host); return DQ_BADSOCK; }
    dq_sock_t s = socket(res->ai_family, SOCK_STREAM, 0);
    if (s == DQ_BADSOCK) { snprintf(err, errlen, "socket() failed"); freeaddrinfo(res); return DQ_BADSOCK; }
#ifndef _WIN32
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
    if (bind(s, res->ai_addr, (socklen_t)res->ai_addrlen) < 0 || listen(s, 4) < 0 || dq_sock_nonblock(s) < 0) {
        char eb[160];
        snprintf(err, errlen, "cannot listen on %.100s: %s", hostport, dq_sock_strerror(dq_sock_errno(), eb, sizeof eb));
        freeaddrinfo(res);
        dq_sock_close(s);
        return DQ_BADSOCK;
    }
    freeaddrinfo(res);
    return s;
}

/* ---------------------------------------------------------------- the agent */
typedef struct {
    dq_conn_t *conn;
    dq_msg_t msg;
    uint64_t last_prog;
    double wait_s;
    const atomic_bool *stop;
} agent_ctx_t;

static int agent_ready(void *p) {
    agent_ctx_t *a = p;
    dq_msgb_t b;
    char err[100];
    if (!dq_msgb_init(&b, "READY")) return -1;
    int rc = dq_conn_send(a->conn, &b, 5000);
    dq_msgb_free(&b);
    if (rc < 0) return -1;
    uint64_t end = dq_now_ns() + (uint64_t)(a->wait_s * 2e9);
    while (dq_now_ns() < end && !atomic_load(a->stop)) {
        int g = dq_conn_recv(a->conn, 200, &a->msg, err, sizeof err);
        if (g < 0) return -1;
        if (g == 1) return !strcmp(a->msg.verb, "GO") ? 0 : -1;   /* ABORT, or anything else */
    }
    return -1;
}

static int agent_tick(void *p, dq_livesum_t *live) {
    agent_ctx_t *a = p;
    char err[100];
    int g = dq_conn_recv(a->conn, 0, &a->msg, err, sizeof err);
    if (g != 0) return 1;   /* ABORT, a stray message or the controller is gone: stop the load */
    uint64_t now = dq_now_ns();
    if (now - a->last_prog >= 1000000000ull) {
        dq_msgb_t b;
        a->last_prog = now;
        if (!dq_msgb_init(&b, "PROG")) return 1;
        dq_msgb_u64(&b, "sent", live->sent); dq_msgb_u64(&b, "done", live->done); dq_msgb_u64(&b, "lost", live->lost);
        dq_msgb_u64(&b, "lat_sum", live->lat_sum); dq_msgb_u64(&b, "lat_cnt", live->lat_cnt);
        if (live->hist) { dq_msgb_u64(&b, "wire", live->wire); dq_msgb_hist(&b, "hb", live->hist); }
        int rc = dq_conn_send(a->conn, &b, 2000);
        dq_msgb_free(&b);
        if (rc < 0) return 1;
    }
    return 0;
}

static void send_err(dq_conn_t *c, const char *msg) {
    dq_msgb_t b;
    if (!dq_msgb_init(&b, "ERR")) return;
    dq_msgb_kv(&b, "msg", msg);
    dq_conn_send(c, &b, 2000);
    dq_msgb_free(&b);
}

/* A connection that has had its HELLO and waits for its RUN (T3-L2: several at once, each with a short deadline, so a peer that says nothing
 * cannot keep the controller out) */
#define PRE_MAX 8
#define PRE_DEADLINE_NS 5000000000ull
typedef struct {
    bool used;
    dq_conn_t conn;
    char key[256];
    size_t klen;
    char nonce[33];
    uint64_t deadline;
} pre_t;

static void pre_close(pre_t *p) {
    if (!p->used) return;
    dq_conn_close(&p->conn);
    OPENSSL_cleanse(p->key, sizeof p->key);
    p->used = false;
}

/* a new connection: its key (read each time: a changed key file applies to the next controller), the HELLO with a fresh nonce; 0 = waiting for its RUN */
static int pre_start(const dq_srv_t *v, pre_t *p, dq_sock_t cs) {
    char err[300];
    memset(p, 0, sizeof *p);
    p->used = true;
    dq_conn_init(&p->conn, cs);
    p->conn.tag = v->tag;
    if (v->keyfile[0] && key_load(v->keyfile, p->key, sizeof p->key, &p->klen, err, sizeof err) < 0) { send_err(&p->conn, err); pre_close(p); return -1; }
    if (new_nonce(p->nonce) < 0) { pre_close(p); return -1; }
    dq_msgb_t b;
    if (!dq_msgb_init(&b, "HELLO")) { pre_close(p); return -1; }
    dq_msgb_u64(&b, "v", PROTO_V);
    if (v->say_tool) dq_msgb_kv(&b, "tool", v->tool);
    dq_msgb_kv(&b, "nonce", p->nonce);
    dq_msgb_kv(&b, "auth", p->klen ? "1" : "0");
    int rc = dq_conn_send(&p->conn, &b, 2000);
    dq_msgb_free(&b);
    if (rc < 0) { pre_close(p); return -1; }
    /* the controller's messages are bound to this nonce; this side signs once the RUN gave the controller's */
    dq_conn_auth(&p->conn, p->key, p->klen, true, NULL, p->nonce);
    p->deadline = dq_now_ns() + PRE_DEADLINE_NS;
    return 0;
}

/* the listening socket and the connections waiting for their RUN: 1 = something to read (or a deadline to look at), 0 = nothing within ms */
static int wait_pre(dq_sock_t ls, const pre_t *pre, int ms) {
#ifdef _WIN32
    WSAPOLLFD pf[PRE_MAX + 1];
#else
    struct pollfd pf[PRE_MAX + 1];
#endif
    unsigned n = 0;
    pf[n].fd = ls; pf[n].events = POLLIN; pf[n].revents = 0; n++;
    for (unsigned i = 0; i < PRE_MAX; i++)
        if (pre[i].used) { pf[n].fd = pre[i].conn.s; pf[n].events = POLLIN; pf[n].revents = 0; n++; }
#ifdef _WIN32
    return WSAPoll(pf, n, ms) > 0;
#else
    return poll(pf, n, ms) > 0;
#endif
}

/* the RUN of a waiting connection (m, verified when there is a key): checks it, runs the load, sends the result.  The connection is closed at the end */
static void agent_run(const dq_srv_t *v, pre_t *p, const dq_msg_t *m, const atomic_bool *quit, atomic_bool *stop) {
    dq_conn_t *cn = &p->conn;
    char err[300];
    agent_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.conn = cn;
    ctx.wait_s = v->timeout;
    ctx.stop = stop;
    ctx.msg = *m;
    uint64_t ver = 0;
    if (strcmp(ctx.msg.verb, "RUN") || !dq_msg_u64(&ctx.msg, "v", &ver) || ver != PROTO_V) { send_err(cn, "expected RUN v=2"); pre_close(p); return; }
    if (p->klen) {
        const char *cn_nonce = dq_msg_get(&ctx.msg, "cnonce");
        if (!is_nonce(cn_nonce)) { send_err(cn, "expected a controller nonce"); pre_close(p); return; }
        dq_conn_auth(cn, p->key, p->klen, true, cn_nonce, p->nonce);   /* from here on this side signs (a2c, the controller's nonce) */
        cn->rseq = 1;                                                     /* (the RUN was message 0 of the controller) */
    }
    char *toks[DQ_MAXTOK];
    int nt = 0;
    for (unsigned i = 0; i < ctx.msg.n; i++)
        if (!strcmp(ctx.msg.k[i], "arg")) {
            if (nt >= DQ_MAXTOK) { send_err(cn, "too many options"); pre_close(p); return; }
            toks[nt++] = ctx.msg.v[i];
        }
    dq_run_hooks_t hk = { agent_ready, agent_tick, &ctx };
    dq_msgb_t rb;
    if (!dq_msgb_init(&rb, "RESULT")) { send_err(cn, "out of memory"); pre_close(p); return; }
    atomic_store(stop, false);   /* (what is left of the last run) */
    if (atomic_load(quit)) atomic_store(stop, true);   /* a signal sets quit, then stop: one that came before the line above is not lost */
    if (v->run(v->app, toks, nt, cn->s, &hk, &rb, err, sizeof err) < 0) send_err(cn, err);
    else if (!atomic_load(stop)) dq_conn_send(cn, &rb, 5000);   /* (aborted: no result) */
    dq_msgb_free(&rb);
    pre_close(p);
}

int dq_srv_loop(const dq_srv_t *v, const atomic_bool *quit, atomic_bool *stop) {
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    char err[300];
    dq_sock_t ls = tcp_listen(v->addr, err, sizeof err);
    if (ls == DQ_BADSOCK) { fprintf(stderr, "%s: %s\n", v->tool, err); return 2; }
    fprintf(stderr, "%s: agent listening on %s%s\n", v->tool, v->addr, v->keyfile[0] ? " (key required)" : " (no key: keep this port on a private network)");
    static pre_t pre[PRE_MAX];
    while (!atomic_load(quit)) {
        wait_pre(ls, pre, 200);
        /* T3-L2: a new connection gets its HELLO at once, beside the others that wait; when all places are taken the oldest gives way */
        dq_sock_t cs = accept(ls, NULL, NULL);
        if (cs != DQ_BADSOCK) {
            int one = 1;
            if (dq_sock_nonblock(cs) < 0) {
                dq_sock_close(cs);
            } else {
                setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
                unsigned slot = 0;
                for (unsigned i = 0; i < PRE_MAX; i++) {
                    if (!pre[i].used) { slot = i; break; }
                    if (pre[i].deadline < pre[slot].deadline) slot = i;
                }
                pre_close(&pre[slot]);
                pre_start(v, &pre[slot], cs);
            }
        }
        uint64_t now = dq_now_ns();
        for (unsigned i = 0; i < PRE_MAX; i++) {
            pre_t *p = &pre[i];
            if (!p->used) continue;
            dq_msg_t m;
            int g = dq_conn_recv(&p->conn, 0, &m, err, sizeof err);
            if (g == 0) {
                if (now >= p->deadline) pre_close(p);   /* no RUN in time: the place is free again */
                continue;
            }
            if (g < 0) {
                if (strncmp(err, "a message that is not authenticated", 35) == 0) send_err(&p->conn, "authentication failed");
                pre_close(p);
                continue;
            }
            /* a RUN (authenticated when there is a key): the others waiting are let go, this one runs */
            for (unsigned j = 0; j < PRE_MAX; j++)
                if (j != i) pre_close(&pre[j]);
            agent_run(v, p, &m, quit, stop);
            break;
        }
    }
    for (unsigned i = 0; i < PRE_MAX; i++) pre_close(&pre[i]);
    dq_sock_close(ls);
    return 0;
}

/* ---------------------------------------------------------------- the controller */
static void fail_agent(dq_ctl_t *x, dq_peer_t *a, const char *why) {
    a->failed = true;
    snprintf(a->why, sizeof a->why, "%s", why);
    printable(a->why);   /* (the msg of an agent's ERR) */
    if (!x->fail[0]) snprintf(x->fail, sizeof x->fail, "agent %.100s: %.140s", a->name, a->why);
}

/* one look at every agent's connection; a PROG, READY or RESULT is taken, anything else fails the agent */
void dq_ctl_poll(dq_ctl_t *x, unsigned wait_ms) {
    bool waited = false;
    for (unsigned i = 0; i < x->n; i++) {
        dq_peer_t *a = &x->ag[i];
        dq_msg_t m;
        char err[120];
        if (a->failed || a->got_result) continue;
        unsigned w = waited ? 0 : wait_ms;   /* the wait is spent once, on the first agent that is still being waited for */
        waited = true;
        for (unsigned k = 0; k < POLL_BURST; k++) {
            int g = dq_conn_recv(&a->conn, w, &m, err, sizeof err);
            w = 0;
            if (g == 0) break;
            if (g < 0) { fail_agent(x, a, err); break; }
            if (!strcmp(m.verb, "READY") && !a->ready) { a->ready = true; }
            else if (!strcmp(m.verb, "PROG") && a->ready) {
                dq_livesum_t p = { 0 };
                if (!dq_msg_u64(&m, "sent", &p.sent) || !dq_msg_u64(&m, "done", &p.done) || !dq_msg_u64(&m, "lost", &p.lost) ||
                    !dq_msg_sum(&m, "lat_sum", &p.lat_sum) || !dq_msg_u64(&m, "lat_cnt", &p.lat_cnt)) { fail_agent(x, a, "bad progress message"); break; }
                const char *hb = dq_msg_get(&m, "hb");
                if (hb) {
                    if (!a->hist && !(a->hist = malloc(sizeof *a->hist))) { fail_agent(x, a, "out of memory"); break; }
                    dq_hist_init(a->hist);
                    if (!dq_hist_decode(a->hist, hb) || !dq_msg_u64(&m, "wire", &p.wire)) { fail_agent(x, a, "bad progress message"); break; }
                }
                a->prog = p;
            } else if (!strcmp(m.verb, "RESULT") && a->ready) {
                if (x->result(x->app, i, &m, err, sizeof err) < 0) { fail_agent(x, a, err); break; }
                a->got_result = true;
                break;
            } else if (!strcmp(m.verb, "ERR")) {
                const char *w = dq_msg_get(&m, "msg");
                fail_agent(x, a, w ? w : "refused the run");
                break;
            } else { fail_agent(x, a, "unexpected message"); break; }
        }
    }
    if (!waited && wait_ms) dq_sleep_us(wait_ms * 1000);
}

static void ctl_send_all(dq_ctl_t *x, const char *verb) {
    for (unsigned i = 0; i < x->n; i++) {
        dq_msgb_t b;
        if (x->ag[i].failed || x->ag[i].conn.s == DQ_BADSOCK || !dq_msgb_init(&b, verb)) continue;
        dq_conn_send(&x->ag[i].conn, &b, 2000);
        dq_msgb_free(&b);
    }
}

int dq_ctl_ready(void *p) {
    dq_ctl_t *x = p;
    uint64_t end = dq_now_ns() + (uint64_t)(x->timeout * 1e9);
    for (;;) {
        dq_ctl_poll(x, 50);
        if (atomic_load(x->stop)) {   /* interrupted before GO: nothing is started */
            if (!x->fail[0]) snprintf(x->fail, sizeof x->fail, "interrupted");
            return -1;
        }
        unsigned nready = 0;
        for (unsigned i = 0; i < x->n; i++) {
            if (x->ag[i].failed) return -1;
            if (x->ag[i].ready) nready++;
        }
        if (nready == x->n) break;
        if (dq_now_ns() >= end) {
            for (unsigned i = 0; i < x->n; i++)
                if (!x->ag[i].ready) { fail_agent(x, &x->ag[i], "not ready in time"); break; }
            return -1;
        }
    }
    ctl_send_all(x, "GO");
    x->went = true;
    return 0;
}

int dq_ctl_tick(void *p, dq_livesum_t *live) {
    dq_ctl_t *x = p;
    dq_ctl_poll(x, 0);
    for (unsigned i = 0; i < x->n; i++) {
        if (x->ag[i].failed) return 1;
        live->sent += x->ag[i].prog.sent;
        live->done += x->ag[i].prog.done;
        live->lost += x->ag[i].prog.lost;
        live->wire += x->ag[i].prog.wire;
        live->lat_sum = dq_sat_add(live->lat_sum, x->ag[i].prog.lat_sum);
        live->lat_cnt += x->ag[i].prog.lat_cnt;
        if (live->hist && x->ag[i].hist) dq_hist_merge(live->hist, x->ag[i].hist);
    }
    return 0;
}

int dq_ctl_init(dq_ctl_t *x, const char *agents) {
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    x->n = 0;
    x->fail[0] = '\0';
    x->went = false;
    x->klen = 0;
    x->ag = calloc(DQ_MAXAGENTS, sizeof *x->ag);
    if (!x->ag) { fprintf(stderr, "%s: out of memory\n", x->tool); return -1; }
    for (const char *s = agents; s && x->n < DQ_MAXAGENTS; ) {
        const char *comma = strchr(s, ',');
        dq_peer_t *a = &x->ag[x->n++];
        snprintf(a->name, sizeof a->name, "%.*s", (int)(comma ? (size_t)(comma - s) : strlen(s)), s);
        dq_conn_init(&a->conn, DQ_BADSOCK);
        s = comma ? comma + 1 : NULL;
    }
    return 0;
}

/* connect, hello, run with one agent */
static int ctl_open(dq_ctl_t *x, unsigned i) {
    dq_peer_t *a = &x->ag[i];
    char err[300];
    dq_sock_t s = tcp_connect(a->name, x->timeout, x->stop, err, sizeof err);
    if (s == DQ_BADSOCK && atomic_load(x->stop)) { fprintf(stderr, "%s: aborted: interrupted\n", x->tool); return -1; }
    if (s == DQ_BADSOCK) { fprintf(stderr, "%s: agent %s: %s\n", x->tool, a->name, err); return -1; }
    dq_conn_init(&a->conn, s);
    a->conn.tag = x->tag;
    if (x->check && x->check(x->app, s, err, sizeof err) < 0) { fprintf(stderr, "%s: agent %s: %s\n", x->tool, a->name, err); return -1; }
    dq_msg_t m;
    int g = 0;
    uint64_t end = dq_now_ns() + (uint64_t)(x->timeout * 1e9);
    while (g == 0 && dq_now_ns() < end && !atomic_load(x->stop)) g = dq_conn_recv(&a->conn, 100, &m, err, sizeof err);
    if (g == 0 && atomic_load(x->stop)) { fprintf(stderr, "%s: aborted: interrupted\n", x->tool); return -1; }   /* an interrupt before GO: nothing was started */
    uint64_t ver = 0;
    const char *nonce;
    if (g != 1 || strcmp(m.verb, "HELLO") || !dq_msg_u64(&m, "v", &ver) || ver != PROTO_V || !is_nonce(nonce = dq_msg_get(&m, "nonce"))) {
        fprintf(stderr, "%s: agent %s: no valid HELLO%s%s\n", x->tool, a->name, g < 0 ? ": " : "", g < 0 ? err : "");
        return -1;
    }
    const char *tool = dq_msg_get(&m, "tool");
    if (x->say_tool ? !tool || strcmp(tool, x->tool) : tool != NULL) { fprintf(stderr, "%s: agent %s is not a %s agent\n", x->tool, a->name, x->tool); return -1; }
    const char *auth = dq_msg_get(&m, "auth");
    bool agent_auth = auth && !strcmp(auth, "1");
    if (agent_auth && !x->klen) { fprintf(stderr, "%s: agent %s wants a key: give --agent-key FILE\n", x->tool, a->name); return -1; }
    /* T3-L1: with a key the agent must authenticate itself too, or anyone could stand in for it (and send a result) */
    if (x->klen && !agent_auth) { fprintf(stderr, "%s: agent %s has no key: start it with the same --agent-key FILE\n", x->tool, a->name); return -1; }
    char cnonce[33] = "";
    if (x->klen) {
        char anonce[33];
        snprintf(anonce, sizeof anonce, "%s", nonce);
        if (new_nonce(cnonce) < 0) { fprintf(stderr, "%s: no random nonce\n", x->tool); return -1; }
        dq_conn_auth(&a->conn, x->key, x->klen, false, anonce, cnonce);   /* sent: bound to the agent's nonce; received: to ours */
    }
    dq_args_t args = { .n = 0 };
    if (x->args(x->app, i, &args, err, sizeof err) < 0) { fprintf(stderr, "%s: %s\n", x->tool, err); return -1; }
    dq_msgb_t b;
    bool ok = dq_msgb_init(&b, "RUN") && dq_msgb_u64(&b, "v", PROTO_V);
    if (x->klen) ok = ok && dq_msgb_kv(&b, "cnonce", cnonce);
    for (int j = 0; ok && j < args.n; j++) ok = dq_msgb_kv(&b, "arg", args.t[j]);
    dq_args_free(&args);
    int rc = ok ? dq_conn_send(&a->conn, &b, 5000) : -1;
    dq_msgb_free(&b);
    if (rc < 0) { fprintf(stderr, "%s: agent %s: cannot send the run\n", x->tool, a->name); return -1; }
    return 0;
}

int dq_ctl_start(dq_ctl_t *x, const char *keyfile) {
    char err[300];
    if (keyfile[0] && key_load(keyfile, x->key, sizeof x->key, &x->klen, err, sizeof err) < 0) { fprintf(stderr, "%s: %s\n", x->tool, err); return -1; }
    for (unsigned i = 0; i < x->n; i++)   /* the agents start their set-up while the others are still being asked */
        if (ctl_open(x, i) < 0) return -1;
    return 0;
}

bool dq_ctl_complete(const dq_ctl_t *x) {
    for (unsigned i = 0; i < x->n; i++)
        if (!x->ag[i].got_result) return false;
    return true;
}

int dq_ctl_wait(dq_ctl_t *x, double seconds) {
    uint64_t end = dq_now_ns() + (uint64_t)(seconds * 1e9);
    while (!dq_ctl_complete(x) && !x->fail[0]) {
        if (atomic_load(x->stop)) {   /* SIGINT / SIGTERM: the agents are still sending; they are told to stop (dq_ctl_abort) */
            snprintf(x->fail, sizeof x->fail, "interrupted");
            break;
        }
        if (dq_now_ns() >= end) {
            for (unsigned i = 0; i < x->n; i++)
                if (!x->ag[i].got_result) { fail_agent(x, &x->ag[i], "no result in time"); break; }
            break;
        }
        dq_ctl_poll(x, 100);
    }
    return x->fail[0] ? -1 : 0;
}

int dq_ctl_abort(dq_ctl_t *x) {
    ctl_send_all(x, "ABORT");
    fprintf(stderr, "%s: aborted: %s\n", x->tool, x->fail[0] ? x->fail : "the local run did not start");
    return x->went ? 3 : 2;
}

void dq_ctl_free(dq_ctl_t *x) {
    for (unsigned i = 0; i < x->n; i++) {
        dq_conn_close(&x->ag[i].conn);
        free(x->ag[i].hist);
    }
    free(x->ag);
    x->ag = NULL;
    x->n = 0;
    OPENSSL_cleanse(x->key, sizeof x->key);
}
