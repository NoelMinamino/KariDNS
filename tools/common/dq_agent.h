/* one load generator drives others: the agent and the controller of the client tools (dnsqps, dnsherd).
 * One process (the controller, --agents) drives others (--agent ADDR:PORT) over TCP: the agents take the run parameters, set up, say READY, wait for GO, run,
 * and send the result, which the controller adds to its own.  A control message is a 4-byte big-endian length (1 .. DQ_MSG_MAX) and that many bytes of
 * lines: the first line is the verb, the others are key=value.  What the options are and what a result holds is the tool's: it gives the functions of
 * dq_srv_t (agent) and dq_ctl_t (controller).  Everything that arrives is untrusted.
 *
 *   agent       HELLO v nonce auth [tool]          ->
 *   controller                                     <-  RUN v [cnonce] arg*        (ABORT at any time)
 *   agent       READY  (or ERR msg)                ->
 *   controller                                     <-  GO
 *   agent       PROG sent done lost lat_sum lat_cnt [hb] once a second, then RESULT  -> */
#ifndef DQ_AGENT_H
#define DQ_AGENT_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dq_hist.h"
#include "dq_plat.h"

#define DQ_MAXAGENTS 16

/* ---------------------------------------------------------------- the engine's hooks */
typedef struct {
    uint64_t sent, done, lost, lat_sum, lat_cnt;
    uint64_t wire;     /* the messages sent, for a tool whose lookups take several (with hist only) */
    dq_hist_t *hist;   /* the latencies so far, for a tool whose interval lines show percentiles (NULL: not used) */
} dq_livesum_t;
typedef struct {
    int (*ready)(void *ctx);                         /* the setup is done: 0 = start now, -1 = drop the run */
    int (*tick)(void *ctx, dq_livesum_t *live);      /* every ~10 ms while it runs; live = this process's totals, which the hook may add to; 1 = stop */
    void *ctx;
} dq_run_hooks_t;

/* ---------------------------------------------------------------- messages */
#define DQ_MSG_MAX   262144u
#define DQ_MSG_MAXKV 600
#define DQ_MAXTOK    400
#define DQ_NUM_LIM   ((uint64_t)1 << 58)
typedef struct { char *verb; unsigned n; char *k[DQ_MSG_MAXKV], *v[DQ_MSG_MAXKV]; } dq_msg_t;
/* buf holds len bytes and has room for one more (a NUL is put after them); it is cut up in place.  0 = ok */
int dq_msg_parse(char *buf, size_t len, dq_msg_t *m, char *err, size_t errlen);
const char *dq_msg_get(const dq_msg_t *m, const char *key);
bool dq_str_u64(const char *s, uint64_t lim, uint64_t *out);          /* decimal digits only, at most lim */
bool dq_msg_u64(const dq_msg_t *m, const char *key, uint64_t *out);   /* decimal digits only, at most 2^58 */
bool dq_msg_sum(const dq_msg_t *m, const char *key, uint64_t *out);   /* a sum of ns or octets: decimal digits, any 64-bit value (tools#1) */
typedef struct { char *p; size_t len; bool ovf; } dq_msgb_t;           /* p: 4 bytes of length, then the lines */
bool dq_msgb_init(dq_msgb_t *b, const char *verb);
bool dq_msgb_kv(dq_msgb_t *b, const char *key, const char *val);
bool dq_msgb_u64(dq_msgb_t *b, const char *key, uint64_t v);
bool dq_msgb_hist(dq_msgb_t *b, const char *key, const dq_hist_t *h);  /* the buckets of a histogram (dq_hist_encode) */
void dq_msgb_free(dq_msgb_t *b);

/* ---------------------------------------------------------------- a connection */
#define DQ_MAC_TAG "dnsqps-agent-v2"
/* With a key (T3-L1) every message after the HELLO carries, as its last line, mac=HMAC-SHA256(key, "TAG DIR NONCE SEQ\n" + the lines before it): TAG
 * names the tool and the version of the protocol, DIR is c2a or a2c (a message cannot be sent back), NONCE the other side's fresh nonce (the controller's
 * messages are bound to the agent's nonce and the agent's to the controller's: no replay from another session), SEQ the number of the message in that
 * direction (none dropped, reordered or repeated).  sauth / rauth: sign what is sent, verify what is received. */
typedef struct {
    dq_sock_t s; uint8_t hdr[4]; unsigned hgot; uint32_t plen; size_t pgot; char *buf; bool done;
    const char *tag;   /* NULL = DQ_MAC_TAG */
    const char *key; size_t klen; bool agent_side, sauth, rauth;
    char snonce[33], rnonce[33];
    uint64_t sseq, rseq;
} dq_conn_t;
/* the key of the connection (kept by the caller), and the nonce each direction is bound to (NULL: that direction is not authenticated) */
void dq_conn_auth(dq_conn_t *c, const char *key, size_t klen, bool agent_side, const char *send_nonce, const char *recv_nonce);
void dq_conn_init(dq_conn_t *c, dq_sock_t s);
void dq_conn_close(dq_conn_t *c);
int dq_conn_send(dq_conn_t *c, dq_msgb_t *b, unsigned timeout_ms);                       /* 0 = sent, -1 = error or timeout */
int dq_conn_recv(dq_conn_t *c, unsigned wait_ms, dq_msg_t *m, char *err, size_t errlen);   /* 1 = a message (valid until the next call), 0 = not yet, -1 = closed or bad */

/* ---------------------------------------------------------------- the options a controller sends */
typedef struct { char *t[DQ_MAXTOK]; int n; } dq_args_t;
int dq_args_add(dq_args_t *a, const char *s, char *err, size_t errlen);   /* 0 = ok */
void dq_args_free(dq_args_t *a);
uint64_t dq_share(uint64_t total, unsigned k, unsigned i);   /* the share of sender i of k: the shares add up to total */
bool dq_tok_is(const char *t, const char *name);             /* "--name" or "--name=value" */

/* ---------------------------------------------------------------- the agent */
typedef struct {
    const char *tool;      /* the name of the program: starts its lines on stderr */
    const char *tag;       /* of the MACs (NULL = DQ_MAC_TAG) */
    bool say_tool;         /* the HELLO names the tool, and a controller of another tool goes away */
    const char *addr;      /* ADDR:PORT to listen on */
    const char *keyfile;   /* "" = no key */
    double timeout;        /* seconds; the wait for GO is twice that */
    /* one run: the options the controller sent, the control connection's socket, the hooks for the engine; adds the result to res.  0 = ran, -1 = refused or
     * the setup failed (err goes to the controller) */
    int (*run)(void *app, char **toks, int nt, dq_sock_t ctl, const dq_run_hooks_t *hk, dq_msgb_t *res, char *err, size_t errlen);
    void *app;
} dq_srv_t;
/* serves controllers, one at a time, until *quit; *stop is set to stop the run going on (then no result is sent).  To leave during a run set *quit first, then
 * *stop: *stop is cleared when a run starts.  Returns the exit status */
int dq_srv_loop(const dq_srv_t *v, const atomic_bool *quit, atomic_bool *stop);

/* ---------------------------------------------------------------- the controller */
typedef struct {
    char name[512];   /* one entry of --agents */
    dq_conn_t conn;
    bool ready, got_result, failed;
    dq_livesum_t prog;
    dq_hist_t *hist;  /* of the last PROG with one */
    char why[200];
} dq_peer_t;

typedef struct {
    /* set by the caller */
    const char *tool, *tag;
    bool say_tool;          /* the HELLO of an agent must name the tool */
    double timeout;         /* --agent-timeout: connect, HELLO, READY */
    int (*args)(void *app, unsigned i, dq_args_t *a, char *err, size_t errlen);              /* the options of agent i; 0 = ok */
    int (*check)(void *app, dq_sock_t s, char *err, size_t errlen);                          /* a new connection: 0 = ok (NULL: not asked) */
    int (*result)(void *app, unsigned i, const dq_msg_t *m, char *err, size_t errlen);       /* the RESULT of agent i; 0 = taken */
    void *app;
    atomic_bool *stop;      /* the controller's stop flag (SIGINT, SIGTERM) */
    /* the module's */
    dq_peer_t *ag;
    unsigned n;
    char fail[260];         /* why the run is dropped, "" = it goes on */
    bool went;              /* GO was sent */
    char key[256];
    size_t klen;
} dq_ctl_t;
int dq_ctl_init(dq_ctl_t *x, const char *agents);           /* agents: "H:P,H:P" (at most DQ_MAXAGENTS are taken); -1 = out of memory */
int dq_ctl_start(dq_ctl_t *x, const char *keyfile);         /* connect, HELLO, RUN with every agent; -1 = failed, the reason was printed */
int dq_ctl_ready(void *x);                                  /* dq_run_hooks_t.ready: waits for every READY, then sends GO */
int dq_ctl_tick(void *x, dq_livesum_t *live);               /* dq_run_hooks_t.tick: adds the progress of the agents */
void dq_ctl_poll(dq_ctl_t *x, unsigned wait_ms);            /* takes what the agents sent */
bool dq_ctl_complete(const dq_ctl_t *x);                    /* every agent sent its result */
int dq_ctl_wait(dq_ctl_t *x, double seconds);               /* waits for the results; -1 = failed (x->fail) */
int dq_ctl_abort(dq_ctl_t *x);                              /* tells the agents to stop, prints x->fail; the exit status (3 after GO, else 2) */
void dq_ctl_free(dq_ctl_t *x);

#endif
