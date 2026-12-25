/* dnsswarm: DNS messages as octets: the query of a client, and what a client reads of an answer (untrusted input).  No I/O, no state. */
#ifndef DNSSWARM_MSG_H
#define DNSSWARM_MSG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SW_QMAX     512   /* the largest query: 12 + 255 + 4 + the OPT record with a COOKIE option (11 + 44) fits */
#define SW_MAXCHAIN 16    /* CNAME records followed in an answer and in the cache */

#define SW_RC_FORMERR 1
#define SW_RC_SERVFAIL 2
#define SW_RC_NXDOMAIN 3
#define SW_RC_NOTIMP 4
#define SW_RC_REFUSED 5
#define SW_RC_BADVERS 16

typedef struct {
    uint16_t id, qtype, bufsize;
    const uint8_t *name;      /* wire form */
    size_t nlen;
    bool rd, cd, edns, dobit; /* dobit counts with edns only */
    const uint8_t *opt;       /* the options of the OPT record (optlen 0: none) */
    size_t optlen;
} sw_query_t;
/* the message (class IN); its length, 0 when it does not fit */
size_t sw_query_build(uint8_t *out, size_t cap, const sw_query_t *q);

typedef struct {
    uint16_t id, rcode;           /* rcode with the extended bits of the OPT record (RFC 6891 6.1.3) */
    uint16_t qd, an, ns, ar;
    bool tc, opt;                 /* opt: one OPT record */
    bool bad;                     /* the records are cut or malformed (what a TC answer may be) */
    size_t opt_off, opt_len;      /* the RDATA of the OPT record */
    size_t an_off, ns_off;        /* where the answer and the authority sections start (0 with bad) */
} sw_resp_t;
/* -1 = not an answer (shorter than a header, or QR clear); 0 = r is filled */
int sw_resp_parse(const uint8_t *p, size_t n, sw_resp_t *r);
/* the answer is to this question: one question, the same name (any case), type and class; an error answer may come without one (RFC 1035 4.1.1: a server
 * that could not read the query) */
bool sw_resp_is_for(const uint8_t *p, size_t n, const sw_resp_t *r, const uint8_t *name, size_t nlen, uint16_t qtype);

enum {
    SW_ANS_NONE = 0,   /* nothing to keep: a referral, an empty answer without SOA, an ANY query */
    SW_ANS_DATA,       /* the RRset is there (after the CNAMEs) */
    SW_ANS_NXDOMAIN,   /* RFC 2308 2.1: the last name does not exist */
    SW_ANS_NODATA,     /* RFC 2308 2.2: the last name has no such type */
    SW_ANS_ALIAS       /* the answer ends at an alias whose target the server does not know */
};
/* what an answer (that sw_resp_parse() took) says about the name asked for: a chain of CNAMEs name[0] -> name[1] ... (n of them), then the end of it at name[n] */
typedef struct {
    int kind;
    unsigned n;
    uint8_t name[SW_MAXCHAIN + 1][255];   /* wire form, lower case */
    uint8_t nlen[SW_MAXCHAIN + 1];
    uint32_t cttl[SW_MAXCHAIN];           /* of the CNAMEs */
    uint32_t ttl;                         /* DATA: the lowest of the RRset; negative: the lower of the TTL and MINIMUM of the zone's SOA (RFC 2308 5), 0 without one */
} sw_ans_t;
void sw_resp_answer(const uint8_t *p, size_t n, const sw_resp_t *r, const uint8_t *name, size_t nlen, uint16_t qtype, sw_ans_t *a);

/* the name at off, its pointers followed, in wire form and lower case; the length, 0 = malformed.  *next (when given): the offset after the name */
size_t sw_name_read(const uint8_t *p, size_t n, size_t off, uint8_t out[255], size_t *next);
/* a wire-form name in lower case */
void sw_name_lower(uint8_t *out, const uint8_t *in, size_t n);

#endif
