/* dnsherd: what one client does with one lookup: which server it asks, when it asks again, over what, with which EDNS size and cookie.  A state machine
 * without I/O: the caller (dnsherd_io.c, tests/test_dnsherd.c) gives it the time and what arrived, and does what it returns. */
#ifndef DNSHERD_CLIENT_H
#define DNSHERD_CLIENT_H

#include "dnsherd_msg.h"
#include "dns_cookie_wire.h"

#define HD_MAXSRV 16

/* the counters of a run; every one is a number of events.  A lookup is what a client was asked for; a query is one message on the wire. */
#define HD_COUNTS(X) \
    X(lookups) X(ok) X(failed) X(abandoned) X(overrun)              /* ok: answered by a server; overrun: not started, too many outstanding */ \
    X(hit) X(neg_hit)                                               /* answered from the cache of a forwarder */ \
    X(udp) X(tcp) X(answers) X(timeouts) X(net_errors) X(local_errors) X(stray) X(malformed)   /* stray: not an answer to the query, or a bad cookie */ \
    X(retries) X(truncated) X(edns_fallbacks) X(badcookies) X(dead_marks) \
    X(noerror) X(nxdomain) X(servfail) X(refused) X(other_rcode)    /* of the answers that were taken or made the client try elsewhere */ \
    X(sent_bytes) X(recv_bytes)
typedef struct {
#define X(n) uint64_t n;
    HD_COUNTS(X)
#undef X
    struct { uint64_t queries, answers, timeouts, rtt_ns; } srv[HD_MAXSRV];   /* rtt_ns: the sum over the answers */
} hd_counts_t;

enum { HD_SEL_RTT = 0, HD_SEL_RR, HD_SEL_RANDOM };

typedef struct {
    unsigned nsrv;
    int select;                /* HD_SEL_* */
    uint64_t timeout_ns;       /* of the first try; each further try waits backoff times as long, max_timeout_ns at most */
    uint64_t max_timeout_ns;
    double backoff;
    unsigned tries;            /* per lookup, over all servers; the redo over TCP, with less EDNS or with a new cookie is not a try */
    unsigned dead_after;       /* timeouts in a row after which a server is left alone ... */
    uint64_t reprobe_ns;       /* ... for this long, then one lookup asks it again */
    bool edns, cookies, tcp_only, rd;
    uint16_t bufsize;          /* the first step of the ladder: this size, 512 octets, no EDNS */
    unsigned edns_timeouts;    /* timeouts in a row that move a server one step down */
    uint64_t edns_hold_ns;     /* how long the step is remembered */
} hd_ccfg_t;

/* what one client knows of one server */
typedef struct {
    uint64_t srtt_ns;          /* 0 = not known yet */
    uint64_t dead_until;       /* 0 = alive */
    uint64_t edns_until;       /* the step is forgotten then (0 = at the top) */
    uint64_t cc_renew;         /* the client cookie is replaced then (0 = none yet) */
    uint8_t fails, step, step_timeouts;
    uint8_t sc_len;            /* the server cookie, 0 = none */
    bool capable;              /* it sent a server cookie: its UDP answers must have one (RFC 7873 5.3) */
    uint8_t cc[8], sc[32];
} hd_srv_t;

typedef struct {
    hd_srv_t *srv;             /* nsrv of them, the caller's */
    unsigned rr;
} hd_client_t;

/* what the clients of one thread share */
typedef struct { const hd_ccfg_t *cfg; hd_counts_t *ct; uint64_t rng; } hd_mach_t;

typedef struct {
    uint8_t name[255], nlen;
    uint16_t qtype, id;
    bool dobit, cd;
    /* the try going on */
    uint8_t srv, step;
    bool tcp, cookie_sent;
    uint8_t cc[8];             /* the client cookie it was sent with: a renewed one does not make its answer a stray (RFC 7873 7.1) */
    uint64_t begun, deadline;
    /* the lookup */
    unsigned tries, redos, badcookies;
    uint32_t tried;            /* bit per server */
} hd_lookup_t;

/* what to do next */
enum { HD_WAIT = 0,            /* go on waiting until l->deadline */
       HD_SEND,                /* a new query: hd_lookup_query() from a new socket to server l->srv, over TCP when l->tcp; hd_lookup_sent() once it is out */
       HD_OK, HD_FAIL };       /* the lookup is over */

void hd_client_init(hd_mach_t *m, hd_client_t *c, hd_srv_t *srv);
/* l->name, nlen, qtype, dobit and cd are set */
int hd_lookup_start(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now);
size_t hd_lookup_query(const hd_mach_t *m, const hd_client_t *c, hd_lookup_t *l, uint8_t *out, size_t cap);
void hd_lookup_sent(hd_mach_t *m, const hd_lookup_t *l, size_t bytes);
int hd_lookup_answer(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now, const uint8_t *p, size_t n);
int hd_lookup_timeout(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now);
/* the network said no: a port or host unreachable, a refused or closed connection */
int hd_lookup_neterr(hd_mach_t *m, hd_client_t *c, hd_lookup_t *l, uint64_t now);

#endif
