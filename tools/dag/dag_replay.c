#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>
#include <errno.h>
#include <ctype.h>
#include <sys/types.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <io.h>
#define close(s) closesocket(s)
#ifndef MSG_WAITALL
#define MSG_WAITALL 0
#endif

/* Winsock API casting wrappers for uint8_t* buffers to avoid signedness warnings */
#define send(s, b, l, f) send((s), (const char *)(b), (int)(l), (f))
#define recv(s, b, l, f) recv((s), (char *)(b), (int)(l), (f))
#define sendto(s, b, l, f, to, tolen) sendto((s), (const char *)(b), (int)(l), (f), (to), (int)(tolen))
#define recvfrom(s, b, l, f, from, fromlen) recvfrom((s), (char *)(b), (int)(l), (f), (from), (int *)(fromlen))
#ifndef strcasecmp
#define strcasecmp _stricmp
#endif
#ifndef strncasecmp
#define strncasecmp _strnicmp
#endif
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <strings.h>
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>

#include "dag_replay.h"
#include "dag_plus_opts.h"
#include "dag_pcap_l4.h"
#include "dag_tcp_reassembly.h"
#include "dns_json.h"

#include "dag_http.h"
#include "dag_tls.h"
#include "dag_send.h"
#include "dag_xfr_scan.h"
#include "dns_wire.h"
#include <stdatomic.h>


#define REPLAY_QUEUE_CAPACITY 1024
#define MAX_REPLAY_PACKET_LEN 4096

typedef struct {
    uint8_t pkt[MAX_REPLAY_PACKET_LEN];
    size_t pkt_len;
    uint64_t seq;
    char transport[16];
    bool has_recorded_resp;
    uint8_t recorded_resp[MAX_REPLAY_PACKET_LEN];
    size_t recorded_resp_len;
} replay_task_t;

typedef struct {
    replay_task_t tasks[REPLAY_QUEUE_CAPACITY];
    size_t head;
    size_t tail;
    size_t count;
    bool done;
    pthread_mutex_t lock;
    pthread_cond_t not_empty;
    pthread_cond_t not_full;
} replay_queue_t;

typedef struct {
    uint64_t queries_sent;
    uint64_t responses_received;
    uint64_t timeouts;
    uint64_t rcode_counts[16];
    double total_rtt_ms;
} server_stats_t;

typedef struct {
    uint64_t total_compared;
    uint64_t identical;
    uint64_t question_mismatches;
    uint64_t rcode_mismatches;
    uint64_t flags_mismatches;
    uint64_t ancount_mismatches;
    uint64_t rrset_mismatches;
    uint64_t glue_missing_diffs;
    uint64_t edns_diffs;
    uint64_t dnssec_rrsig_diffs;
    uint64_t dnssec_nsec_diffs;
    uint64_t cname_chain_diffs;
    uint64_t form_only;              /* of identical: the bytes differ (order, compression, case of names, ID) */
    uint64_t one_side_silent;        /* of the mismatches: only one side answered */
    /* what the mismatches are, on top of the counters above, never instead of them: mismatches = known_only + ttl_only + the others */
    uint64_t known_only;
    uint64_t ttl_only;
    uint64_t known[KNOWN_BIND_COUNT];
    uint64_t ttl_diffs;
    /* pairs that were not compared; not in total_compared */
    uint64_t incomparable_silent;    /* neither side answered */
    uint64_t incomparable_malformed; /* an answer that cannot be read */
    uint64_t incomparable_nomem;     /* the comparison ran out of memory: says nothing about the answers */
} diff_stats_t;

typedef struct {
    char input_path[512];
    char server1_host[128];
    int server1_port;
    char server1_transport[16];
    char server2_host[128];
    int server2_port;
    char server2_transport[16];
    bool has_server2;
    int rate_qps;
    int num_workers;
    bool do_diff;
    bool compare_recorded;
    bool output_json;
    char transport[16];
    bool transport_explicit;
    int max_queries;
    bool ignore_ttl;
    int timeout_ms;
    int stop_after;
    bool dnssec;
    char output_diff_path[512];
    FILE *diff_fp;
    const char *tls_ca_file;    /* +tls-ca=FILE (the argv string) */
    bool tls_default_store;     /* +tls-ca */
    const char *tls_hostname;   /* +tls-hostname=NAME: the name the certificate must carry (default: the server's) */
} replay_options_t;

typedef struct {
    replay_queue_t *queue;
    const replay_options_t *opts;
    server_stats_t s1_stats;
    server_stats_t s2_stats;
    diff_stats_t diff_stats;
    pthread_mutex_t stats_lock;
    /* the thread that reads the input only */
    uint64_t skipped_update;
    uint64_t skipped_notify;
    uint64_t skipped_other;
    uint64_t no_recorded_response;
} worker_shared_t;

/* Only an ordinary query (OPCODE QUERY, RFC 1035 4.1.1) is ever sent again.  An UPDATE (RFC 2136) of the capture would change a zone of the live
 * server, a NOTIFY (RFC 1996) would start a transfer; no other opcode asks for anything that can be compared.  True: counted, not to be sent. */
static bool replay_skip_opcode(worker_shared_t *ws, const uint8_t *dns) {
    unsigned opcode = (dns[2] >> 3) & 0x0F;
    if (opcode == 0) return false;
    if (opcode == 5) ws->skipped_update++;
    else if (opcode == 4) ws->skipped_notify++;
    else ws->skipped_other++;
    return true;
}

static inline uint32_t pcap_read_u32(const uint8_t *p, bool is_le) {
    if (is_le) {
        return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    } else {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | ((uint32_t)p[3]);
    }
}

bool parse_pcap_packet_ex(const uint8_t *data, size_t len, uint32_t linktype,
                          uint8_t *out_dns, size_t *out_dns_len,
                          char *out_transport, size_t out_transport_len) {
    if (!data || len < 14 || !out_dns || !out_dns_len) return false;
    if (out_transport && out_transport_len > 0) out_transport[0] = '\0';

    pcap_l4_info_t l4;
    if (!pcap_extract_l4(data, len, linktype, &l4)) return false;
    if (l4.l4_proto != 17 && l4.l4_proto != 6) return false;

    const uint8_t *dns_data = NULL;
    size_t dns_len = 0;

    if (l4.l4_proto == 17) {
        if (l4.l4_payload_len < 12) return false;
        dns_data = l4.l4_payload;
        dns_len = l4.l4_payload_len;
        if (out_transport && out_transport_len > 0) {
            strncpy(out_transport, "udp", out_transport_len - 1);
            out_transport[out_transport_len - 1] = '\0';
        }
    } else {
        if (l4.l4_payload_len < 2) return false;
        uint16_t tcp_dns_len = ((uint16_t)l4.l4_payload[0] << 8) | l4.l4_payload[1];
        if (2 + (size_t)tcp_dns_len > l4.l4_payload_len) {
            dns_len = l4.l4_payload_len - 2;
        } else {
            dns_len = tcp_dns_len;
        }
        dns_data = l4.l4_payload + 2;
        if (out_transport && out_transport_len > 0) {
            strncpy(out_transport, "tcp", out_transport_len - 1);
            out_transport[out_transport_len - 1] = '\0';
        }
    }

    if (dns_len < 12 || dns_len > MAX_REPLAY_PACKET_LEN) return false;
    if ((dns_data[2] & 0x80) != 0) return false; // QR=0 only
    /* a query without a question has nothing to compare; another opcode is passed on whatever its QDCOUNT (0 in a DSO message, RFC 8490 5.4):
     * the caller counts it (replay_skip_opcode()) */
    if ((dns_data[2] & 0x78) == 0 && dns_data[4] == 0 && dns_data[5] == 0) return false;

    memcpy(out_dns, dns_data, dns_len);
    *out_dns_len = dns_len;
    return true;
}

bool parse_pcap_packet(const uint8_t *data, size_t len, uint32_t linktype, uint8_t *out_dns, size_t *out_dns_len) {
    return parse_pcap_packet_ex(data, len, linktype, out_dns, out_dns_len, NULL, 0);
}

/* A record in the form the comparison uses: the owner in wire format, uncompressed and in lower case (RFC 4343), and the whole RDATA.  rdata points
 * into the message, or to `owned` when the RDATA holds names: those are written out too, so that two messages that differ in compression (RFC 1035
 * 4.1.4) compare equal, and in lower case for the types whose canonical form has them so (RFC 4034 6.2 as corrected by RFC 6840 5.1: not NSEC). */
typedef enum { RR_SAME = 0, RR_TTL, RR_ONLY } rr_mark_t;   /* in both messages / in both with another TTL / in this message only */

typedef struct {
    uint16_t class_code;
    uint16_t type;
    uint32_t ttl;
    rr_mark_t mark;
    size_t name_len;
    uint8_t name[255];
    size_t rdlen;
    const uint8_t *rdata;
    uint8_t *owned;
} replay_rr_t;

typedef struct {
    replay_rr_t *rr;   /* as many as the message holds: no limit but the size of the message */
    size_t n;
} replay_section_t;

typedef struct {
    bool present;
    uint16_t udp_payload_size;
    uint8_t ext_rcode;
    uint8_t version;
    bool do_bit;
    bool has_cookie;
    bool has_ecs;
    const uint8_t *ecs;     /* the option data, in the message */
    size_t ecs_len;
    const uint8_t *opts;    /* the RDATA of the OPT record, in the message */
    size_t opts_len;
} replay_edns_t;

enum { SEC_ANSWER = 0, SEC_AUTHORITY, SEC_ADDITIONAL, SEC_COUNT };

typedef struct {
    uint16_t qtype, qclass;              /* of the only question, else 0 */
    size_t qname_len;                    /* the same */
    uint8_t qname[255];
    replay_section_t sec[SEC_COUNT];
    unsigned opt_count;                  /* OPT records in all sections */
    replay_edns_t edns;
} replay_msg_t;

typedef enum { PARSE_OK = 0, PARSE_MALFORMED, PARSE_NOMEM } parse_status_t;

static inline uint16_t rd_u16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

/* The name at offset, uncompressed and (downcase) in lower case, to out[0..cap); read by expand_wire_name_to_buffer() (dns_wire.c: at most 128
 * compression pointers and 255 octets per name).  Its length, 0: not a name.  *next_offset: after it. */
static size_t replay_name(const uint8_t *pkt, size_t pkt_len, size_t offset, size_t *next_offset, uint8_t *out, size_t cap, bool downcase) {
    char text[DNS_NAME_TEXT_SIZE];
    size_t next = 0;
    if (expand_wire_name_to_buffer(pkt, pkt_len, offset, &next, text, sizeof(text)) < 0) return 0;
    long n = write_uncompressed_name_ext(out, 0, cap, text, downcase);
    if (n <= 0) return 0;
    *next_offset = next;
    return (size_t)n;
}

/* The RDATA pkt[off .. off + rdlen) of rr: as it is, or a copy with its names (dns_rdata_name_row()) written out, in lower case only for the types
 * with DNS_RDN_DOWNCASE.  A name that is missing or cannot be read makes the message malformed. */
static parse_status_t replay_rdata(const uint8_t *pkt, size_t off, size_t rdlen, replay_rr_t *rr) {
    const size_t end = off + rdlen;
    rr->rdata = pkt + off;
    rr->rdlen = rdlen;
    const dns_rdata_name_layout_t *row = dns_rdata_name_row(rr->type);
    if (!row) return PARSE_OK;
    const size_t lead = dns_rdata_names_off(row, pkt + off, rdlen);
    if (lead == (size_t)-1 && rr->type == 38 && rdlen > 0 && pkt[off] == 0) return PARSE_OK;   /* A6 with prefix length 0: no name (RFC 2874 3.1.1) */
    if (lead == (size_t)-1 || lead >= rdlen) return PARSE_MALFORMED;

    const size_t cap = rdlen + (size_t)row->nnames * 255;
    uint8_t *buf = malloc(cap);
    if (!buf) return PARSE_NOMEM;
    memcpy(buf, pkt + off, lead);
    size_t w = lead, p = off + lead;
    for (unsigned k = 0; k < row->nnames; k++) {
        size_t next = 0;
        /* (a pointer may lead anywhere before the end of the RDATA: the names of a message are compressed to what comes before them) */
        size_t n = replay_name(pkt, end, p, &next, buf + w, cap - w, (row->flags & DNS_RDN_DOWNCASE) != 0);
        if (n == 0) {
            free(buf);
            return PARSE_MALFORMED;
        }
        w += n;
        p = next;
    }
    memcpy(buf + w, pkt + p, end - p);
    rr->owned = buf;
    rr->rdata = buf;
    rr->rdlen = w + (end - p);
    return PARSE_OK;
}

/* false: the options do not fill the RDATA exactly (RFC 6891 6.1.2) */
static bool parse_opt_record(const uint8_t *rd, size_t rdlen, uint16_t class_code, uint32_t ttl, replay_edns_t *e) {
    memset(e, 0, sizeof(*e));
    e->present = true;
    e->udp_payload_size = class_code;
    e->ext_rcode = (uint8_t)(ttl >> 24);
    e->version = (uint8_t)(ttl >> 16);
    e->do_bit = (ttl & 0x8000) != 0;
    e->opts = rd;
    e->opts_len = rdlen;
    size_t o = 0;
    while (o + 4 <= rdlen) {
        uint16_t code = rd_u16(rd + o);
        size_t len = rd_u16(rd + o + 2);
        o += 4;
        if (o + len > rdlen) return false;
        if (code == 10 /* COOKIE */) {
            e->has_cookie = true;
        } else if (code == 8 /* ECS */) {
            e->has_ecs = true;
            e->ecs = rd + o;
            e->ecs_len = len;
        }
        o += len;
    }
    return o == rdlen;
}

/* The records of section s of the message, *offset moved past them.  The OPT record of the additional section goes to m->edns, not into the
 * section; a second one anywhere in the message, or one whose owner is not the root, is malformed (RFC 6891 6.1.1, 6.1.2). */
static parse_status_t parse_section_rrs(const uint8_t *pkt, size_t pkt_len, size_t *offset, int s, replay_msg_t *m) {
    const uint16_t count = rd_u16(pkt + 6 + 2 * s);
    replay_section_t *sec = &m->sec[s];
    size_t cur = *offset;
    if (count == 0) return PARSE_OK;
    if (count > (pkt_len - cur) / 11) return PARSE_MALFORMED;   /* (a record has 11 octets at the least: this bounds the allocation too) */
    sec->rr = calloc(count, sizeof(*sec->rr));
    if (!sec->rr) return PARSE_NOMEM;

    for (uint16_t i = 0; i < count; i++) {
        replay_rr_t *rr = &sec->rr[sec->n];
        rr->name_len = replay_name(pkt, pkt_len, cur, &cur, rr->name, sizeof(rr->name), true);
        if (rr->name_len == 0 || cur + 10 > pkt_len) return PARSE_MALFORMED;
        rr->type = rd_u16(pkt + cur);
        rr->class_code = rd_u16(pkt + cur + 2);
        rr->ttl = pcap_read_u32(pkt + cur + 4, false);
        size_t rdlen = rd_u16(pkt + cur + 8);
        cur += 10;
        if (cur + rdlen > pkt_len) return PARSE_MALFORMED;
        if (rr->type == 41 /* OPT */ && (++m->opt_count > 1 || rr->name_len != 1)) return PARSE_MALFORMED;
        if (rr->type == 41 && s == SEC_ADDITIONAL) {
            if (!parse_opt_record(pkt + cur, rdlen, rr->class_code, rr->ttl, &m->edns)) return PARSE_MALFORMED;
        } else {
            parse_status_t p = replay_rdata(pkt, cur, rdlen, rr);
            if (p != PARSE_OK) return p;
            sec->n++;
        }
        cur += rdlen;
    }
    *offset = cur;
    return PARSE_OK;
}

static void replay_msg_free(replay_msg_t *m) {
    for (int s = 0; s < SEC_COUNT; s++) {
        for (size_t i = 0; i < m->sec[s].n; i++) free(m->sec[s].rr[i].owned);
        free(m->sec[s].rr);
    }
}

/* The offset after the question section, 0 when it cannot be read or ends before its last question. */
static size_t parse_questions(const uint8_t *pkt, size_t pkt_len, replay_msg_t *m) {
    const uint16_t qd = rd_u16(pkt + 4);
    size_t off = 12;
    for (uint16_t i = 0; i < qd; i++) {
        uint8_t name[255];
        const size_t n = replay_name(pkt, pkt_len, off, &off, name, sizeof(name), true);
        if (n == 0 || off + 4 > pkt_len) return 0;
        if (qd == 1) {
            memcpy(m->qname, name, n);
            m->qname_len = n;
            m->qtype = rd_u16(pkt + off);
            m->qclass = rd_u16(pkt + off + 2);
        }
        off += 4;
    }
    return off;
}

/* The same questions (count, name without case, type, class) in the same order?  parse_questions() read both sections before. */
static bool questions_equal(const uint8_t *p1, size_t l1, const uint8_t *p2, size_t l2) {
    const uint16_t qd = rd_u16(p1 + 4);
    if (qd != rd_u16(p2 + 4)) return false;
    size_t o1 = 12, o2 = 12;
    for (uint16_t i = 0; i < qd; i++) {
        uint8_t n1[255], n2[255];
        const size_t n = replay_name(p1, l1, o1, &o1, n1, sizeof(n1), true);
        if (n != replay_name(p2, l2, o2, &o2, n2, sizeof(n2), true) || memcmp(n1, n2, n) != 0 || memcmp(p1 + o1, p2 + o2, 4) != 0) return false;
        o1 += 4;
        o2 += 4;
    }
    return true;
}

static int compare_replay_rr(const void *p1, const void *p2) {
    const replay_rr_t *r1 = (const replay_rr_t *)p1;
    const replay_rr_t *r2 = (const replay_rr_t *)p2;

    if (r1->class_code != r2->class_code) return (int)r1->class_code - (int)r2->class_code;
    if (r1->type != r2->type) return (int)r1->type - (int)r2->type;
    if (r1->name_len != r2->name_len) return r1->name_len < r2->name_len ? -1 : 1;
    int c = memcmp(r1->name, r2->name, r1->name_len);
    if (c != 0) return c;
    if (r1->rdlen != r2->rdlen) return r1->rdlen < r2->rdlen ? -1 : 1;
    return r1->rdlen ? memcmp(r1->rdata, r2->rdata, r1->rdlen) : 0;
}

/* Sorts the two sections and marks every record of both (rr_mark_t).  True when they hold the same records. */
static bool mark_sections(replay_section_t *a, replay_section_t *b, bool ignore_ttl) {
    if (a->n) qsort(a->rr, a->n, sizeof(replay_rr_t), compare_replay_rr);
    if (b->n) qsort(b->rr, b->n, sizeof(replay_rr_t), compare_replay_rr);
    bool same = true;
    size_t i = 0, j = 0;
    while (i < a->n || j < b->n) {
        int c = i >= a->n ? 1 : (j >= b->n ? -1 : compare_replay_rr(&a->rr[i], &b->rr[j]));
        if (c == 0) {
            if (!ignore_ttl && a->rr[i].ttl != b->rr[j].ttl) {
                a->rr[i].mark = b->rr[j].mark = RR_TTL;
                same = false;
            }
            i++;
            j++;
        } else {
            if (c < 0) a->rr[i++].mark = RR_ONLY;
            else b->rr[j++].mark = RR_ONLY;
            same = false;
        }
    }
    return same;
}

static size_t count_marks(const replay_section_t *s, rr_mark_t mark) {
    size_t n = 0;
    for (size_t i = 0; i < s->n; i++) n += s->rr[i].mark == mark;
    return n;
}

static bool has_type(const replay_section_t *s, uint16_t type) {
    for (size_t i = 0; i < s->n; i++) if (s->rr[i].type == type) return true;
    return false;
}

/* The type of the record, or the type an RRSIG covers (RFC 4034 3.1.1) */
static uint16_t data_type(const replay_rr_t *rr) {
    return rr->type == 46 && rr->rdlen >= 2 ? rd_u16(rr->rdata) : rr->type;
}

/* Is the owner of rr the target of an NS record of the authority section (only_here: of one that the other message does not have)? */
static bool is_ns_target(const replay_rr_t *rr, const replay_section_t *auth, bool only_here) {
    for (size_t i = 0; i < auth->n; i++) {
        const replay_rr_t *ns = &auth->rr[i];
        if (ns->type == 2 && (!only_here || ns->mark == RR_ONLY) && ns->rdlen == rr->name_len && memcmp(ns->rdata, rr->name, rr->name_len) == 0) return true;
    }
    return false;
}

/* Has the section an address record (A, AAAA, or an RRSIG of one), of the owner of `of` unless that is NULL? */
static bool is_address(const replay_rr_t *rr) { return data_type(rr) == 1 || data_type(rr) == 28; }
static bool has_address(const replay_section_t *s, const replay_rr_t *of) {
    for (size_t i = 0; i < s->n; i++) {
        const replay_rr_t *rr = &s->rr[i];
        if (is_address(rr) && (!of || (rr->name_len == of->name_len && memcmp(rr->name, of->name, of->name_len) == 0))) return true;
    }
    return false;
}

/* DIFF_DNSSEC_* and DIFF_GLUE_MISSING of the records of section `sec` of m that the other message o does not have the same */
static uint32_t marked_record_flags(const replay_msg_t *m, const replay_msg_t *o, int sec) {
    uint32_t flags = 0;
    for (size_t i = 0; i < m->sec[sec].n; i++) {
        const replay_rr_t *rr = &m->sec[sec].rr[i];
        if (rr->mark == RR_SAME) continue;
        if (rr->type == 46 /* RRSIG */) flags |= DIFF_DNSSEC_RRSIG;
        else if (rr->type == 47 /* NSEC */ || rr->type == 50 /* NSEC3 */) flags |= DIFF_DNSSEC_NSEC;
        else if (sec == SEC_ADDITIONAL && !(flags & DIFF_GLUE_MISSING) && (rr->type == 1 /* A */ || rr->type == 28 /* AAAA */) &&
                 (is_ns_target(rr, &m->sec[SEC_AUTHORITY], false) || is_ns_target(rr, &o->sec[SEC_AUTHORITY], false))) flags |= DIFF_GLUE_MISSING;
    }
    return flags;
}

/* The next EDNS option at *off that the comparison has no rule of its own for (COOKIE and ECS do); skip_ede: nor EDE.  NULL at the end. */
static const uint8_t *edns_next_other(const replay_edns_t *e, size_t *off, bool skip_ede, size_t *len) {
    while (*off + 4 <= e->opts_len) {
        const uint8_t *opt = e->opts + *off;
        uint16_t code = rd_u16(opt);
        *len = 4 + (size_t)rd_u16(opt + 2);   /* (within the RDATA: parse_opt_record()) */
        *off += *len;
        if (code != 10 && code != 8 && !(skip_ede && code == 15)) return opt;
    }
    return NULL;
}

static bool edns_others_equal(const replay_edns_t *e1, const replay_edns_t *e2, bool skip_ede) {
    size_t o1 = 0, o2 = 0;
    for (;;) {
        size_t l1 = 0, l2 = 0;
        const uint8_t *p1 = edns_next_other(e1, &o1, skip_ede, &l1);
        const uint8_t *p2 = edns_next_other(e2, &o2, skip_ede, &l2);
        if (!p1 || !p2) return p1 == p2;
        if (l1 != l2 || memcmp(p1, p2, l1) != 0) return false;
    }
}

/* *benign: the difference is only in what KNOWN_BIND_EDNS stands for (the payload size, an EDE, a COOKIE) */
static uint32_t compare_edns(const replay_edns_t *e1, const replay_edns_t *e2, bool *benign) {
    *benign = false;
    if (e1->present != e2->present) return DIFF_EDNS;
    if (!e1->present) return 0;

    bool core = e1->ext_rcode == e2->ext_rcode && e1->version == e2->version && e1->do_bit == e2->do_bit &&
                e1->has_ecs == e2->has_ecs && e1->ecs_len == e2->ecs_len &&
                (e1->ecs_len == 0 || memcmp(e1->ecs, e2->ecs, e1->ecs_len) == 0);
    if (core && e1->udp_payload_size == e2->udp_payload_size && e1->has_cookie == e2->has_cookie && edns_others_equal(e1, e2, false)) return 0;
    *benign = core && edns_others_equal(e1, e2, true);
    return DIFF_EDNS | (e1->ext_rcode != e2->ext_rcode ? DIFF_RCODE : 0);
}

/* Has this section nothing that the other message lacks (marks of mark_sections())? */
static bool is_subset(const replay_section_t *s) {
    return count_marks(s, RR_ONLY) == 0 && count_marks(s, RR_TTL) == 0;
}

/* Is the answer the one record HINFO "RFC8482" "" of RFC 8482 4.2, of the name and the class of the question? */
static bool is_rfc8482_hinfo(const replay_msg_t *m) {
    static const uint8_t hinfo[] = { 7, 'R', 'F', 'C', '8', '4', '8', '2', 0 };
    const replay_section_t *a = &m->sec[SEC_ANSWER];
    const replay_rr_t *rr = a->rr;
    return a->n == 1 && rr->type == 13 && rr->class_code == m->qclass && rr->name_len == m->qname_len && memcmp(rr->name, m->qname, m->qname_len) == 0 &&
           rr->rdlen == sizeof(hinfo) && memcmp(rr->rdata, hinfo, sizeof(hinfo)) == 0;
}

/* Is m a minimal answer to an ANY question that the records of o answer in full?  RFC 8482: the HINFO record (4.2), nothing with TC=1 (4.4), or one
 * RRset of the name and its RRSIGs (4.1): then o has all of that RRset the same, and other types besides. */
static bool is_minimal_any(const replay_msg_t *m, uint8_t flags, const replay_msg_t *o) {
    const replay_section_t *a = &m->sec[SEC_ANSWER], *full = &o->sec[SEC_ANSWER];
    if (full->n == 0) return false;
    if (a->n == 0) return (flags & 0x02) != 0;
    if (is_rfc8482_hinfo(m)) return true;
    const uint16_t type = data_type(&a->rr[0]);
    if (!is_subset(a)) return false;
    for (size_t i = 0; i < a->n; i++) if (data_type(&a->rr[i]) != type) return false;
    for (size_t i = 0; i < full->n; i++) if (full->rr[i].mark == RR_ONLY && data_type(&full->rr[i]) == type) return false;
    return true;
}

/* One message has no record of the section, the other has nothing but NS records (and their RRSIGs) */
static bool is_minimal_authority(const replay_section_t *a, const replay_section_t *b) {
    if ((a->n == 0) == (b->n == 0)) return false;
    const replay_section_t *full = a->n ? a : b;
    for (size_t i = 0; i < full->n; i++) if (data_type(&full->rr[i]) != 2) return false;
    return true;
}

/* One message has all additional records of the other and, besides, only addresses (and their RRSIGs): all there are (the other has none), or all of
 * name servers whose NS record the other left out as well.  Some addresses of a name without the rest (A without AAAA) are no minimal response. */
static bool is_minimal_additional(const replay_msg_t *m1, const replay_msg_t *m2) {
    const replay_section_t *a = &m1->sec[SEC_ADDITIONAL], *b = &m2->sec[SEC_ADDITIONAL];
    size_t only_a = count_marks(a, RR_ONLY), only_b = count_marks(b, RR_ONLY);
    if (count_marks(a, RR_TTL) != 0 || (only_a == 0) == (only_b == 0)) return false;
    const replay_section_t *more = only_a ? a : b, *less = only_a ? b : a;
    const replay_section_t *auth = &(only_a ? m1 : m2)->sec[SEC_AUTHORITY];
    const bool none = !has_address(less, NULL);
    for (size_t i = 0; i < more->n; i++) {
        const replay_rr_t *rr = &more->rr[i];
        if (rr->mark != RR_ONLY) continue;
        if (!is_address(rr) || (!none && (!is_ns_target(rr, auth, true) || has_address(less, rr)))) return false;
    }
    return true;
}

/* Does the answer end in a CNAME without a record of the type asked for?  The rest of the message then says where to go on (a delegation, RFC 1034
 * 4.3.2 step 3): its NS records and glue are part of the answer, no extra that minimal-responses leaves out. */
static bool is_open_cname(const replay_msg_t *m) {
    const replay_section_t *a = &m->sec[SEC_ANSWER];
    return m->qtype != 5 && m->qtype != 255 && has_type(a, 5) && !has_type(a, m->qtype);
}

/* The names of the set bits of `flags`, "[A] [B] " */
typedef struct { uint32_t flag; const char *name; } flag_name_t;
static void flag_names(const flag_name_t *tab, size_t n, uint32_t flags, char *out, size_t cap) {
    size_t pos = 0;
    out[0] = '\0';
    for (size_t i = 0; i < n && pos < cap; i++) {
        if (flags & tab[i].flag) pos += (size_t)snprintf(out + pos, cap - pos, "[%s] ", tab[i].name);
    }
}

static const flag_name_t k_known_flags[] = {
    {KNOWN_BIND_AUTHORITY, "MINIMAL_AUTHORITY"}, {KNOWN_BIND_ADDITIONAL, "MINIMAL_ADDITIONAL"}, {KNOWN_BIND_ANY, "MINIMAL_ANY"},
    {KNOWN_BIND_EDNS, "EDNS_DEFAULTS"},
};

/* nothing is said about the answers: neither a match nor a mismatch */
static void diff_incomparable(diff_result_t *d, uint32_t flags, const char *what) {
    d->match = false;
    d->incomparable = true;
    d->diff_flags |= flags;
    snprintf(d->diff_desc, sizeof(d->diff_desc), "%s", what);
}

/* The comparison of two messages whose headers are there: d->diff_flags has the differences of the headers; adds those of the sections and of
 * EDNS, and sets known_flags, known_only and ttl_only. */
static void diff_sections(const uint8_t *resp1, size_t len1, const uint8_t *resp2, size_t len2, bool ignore_ttl,
                          replay_msg_t *m1, replay_msg_t *m2, diff_result_t *d) {
    static const struct { uint32_t rrset, count; const char *malformed; } k_sec[SEC_COUNT] = {
        { DIFF_ANSWER_RRSET, DIFF_ANCOUNT, "Malformed answer section" },
        { DIFF_AUTH_RRSET, DIFF_NSCOUNT, "Malformed authority section" },
        { DIFF_ADD_RRSET, DIFF_ARCOUNT, "Malformed additional section" },
    };
    size_t off1 = parse_questions(resp1, len1, m1);
    size_t off2 = parse_questions(resp2, len2, m2);
    if (off1 == 0 || off2 == 0) {
        diff_incomparable(d, DIFF_ANSWER_RRSET, "Malformed question section");
        return;
    }
    for (int s = 0; s < SEC_COUNT; s++) {
        parse_status_t p1 = parse_section_rrs(resp1, len1, &off1, s, m1);
        parse_status_t p2 = parse_section_rrs(resp2, len2, &off2, s, m2);
        if (p1 == PARSE_MALFORMED || p2 == PARSE_MALFORMED) {
            diff_incomparable(d, k_sec[s].rrset, k_sec[s].malformed);
            return;
        }
        if (p1 == PARSE_NOMEM || p2 == PARSE_NOMEM) {
            diff_incomparable(d, 0, "Memory allocation failed");
            d->out_of_memory = true;
            return;
        }
    }
    if (off1 != len1 || off2 != len2) {
        diff_incomparable(d, 0, "Malformed message: octets after the last record");
        return;
    }

    if (!questions_equal(resp1, len1, resp2, len2)) d->diff_flags |= DIFF_QUESTION;
    uint32_t header = d->diff_flags & (DIFF_RCODE | DIFF_FLAGS | DIFF_QUESTION);
    bool edns_benign = false;
    uint32_t edns = compare_edns(&m1->edns, &m2->edns, &edns_benign);
    uint32_t sec_flags[SEC_COUNT];
    size_t ttl = 0, only = 0;
    for (int s = 0; s < SEC_COUNT; s++) {
        sec_flags[s] = 0;
        if (!mark_sections(&m1->sec[s], &m2->sec[s], ignore_ttl)) {
            sec_flags[s] = k_sec[s].rrset | marked_record_flags(m1, m2, s) | marked_record_flags(m2, m1, s) | (d->diff_flags & k_sec[s].count);
            ttl += count_marks(&m1->sec[s], RR_TTL);
            only += count_marks(&m1->sec[s], RR_ONLY) + count_marks(&m2->sec[s], RR_ONLY);
        }
        d->diff_flags |= sec_flags[s];
    }
    if (sec_flags[SEC_ANSWER] && (has_type(&m1->sec[SEC_ANSWER], 5) || has_type(&m2->sec[SEC_ANSWER], 5))) {
        sec_flags[SEC_ANSWER] |= DIFF_CNAME_CHAIN;
        d->diff_flags |= DIFF_CNAME_CHAIN;
    }
    d->diff_flags |= edns;

    /* What the different defaults of BIND 9.20 and KariDNS explain (docs/dag_replay.md).  This never takes a difference out of diff_flags. */
    uint32_t rest = header | edns | sec_flags[SEC_ANSWER] | sec_flags[SEC_AUTHORITY] | sec_flags[SEC_ADDITIONAL];
    const uint8_t f1 = resp1[2] & 0x06, f2 = resp2[2] & 0x06;
    if (edns_benign) {
        d->known_flags |= KNOWN_BIND_EDNS;
        rest &= ~DIFF_EDNS;
    }
    if ((resp1[3] & 0x0F) == 0 && (resp2[3] & 0x0F) == 0 && !(edns & DIFF_RCODE)) {
        const replay_section_t *ans1 = &m1->sec[SEC_ANSWER], *ans2 = &m2->sec[SEC_ANSWER];
        bool any = false, authority = false, additional = false;
        if (m1->qtype == 255 && m2->qtype == 255 && sec_flags[SEC_ANSWER]) {
            const bool min1 = is_minimal_any(m1, f1, m2), min2 = is_minimal_any(m2, f2, m1);
            any = min1 != min2;
            const replay_msg_t *min = min1 ? m1 : m2;
            if (any && !((min1 ? f2 : f1) & 0x02)) {
                /* the empty minimal answer has TC=1; it and the HINFO record may have AA=0 (KariDNS), the full answer may not */
                const bool empty = min->sec[SEC_ANSWER].n == 0;
                const uint8_t may = (empty ? 0x02 : 0) | ((empty || is_rfc8482_hinfo(min)) && !((min1 ? f1 : f2) & 0x04) ? 0x04 : 0);
                if (!((f1 ^ f2) & ~may)) header &= ~DIFF_FLAGS;
            }
            authority = any && is_subset(&min->sec[SEC_AUTHORITY]);
            additional = any && is_subset(&min->sec[SEC_ADDITIONAL]);
        }
        if (any || (ans1->n > 0 && ans2->n > 0 && !is_open_cname(m1) && !is_open_cname(m2))) {
            if (is_minimal_authority(&m1->sec[SEC_AUTHORITY], &m2->sec[SEC_AUTHORITY])) {
                d->known_flags |= KNOWN_BIND_AUTHORITY;
                authority = true;
            }
            if (is_minimal_additional(m1, m2)) {
                d->known_flags |= KNOWN_BIND_ADDITIONAL;
                additional = true;
            }
        }
        if (any) d->known_flags |= KNOWN_BIND_ANY;
        rest = header | (edns_benign ? 0 : edns) | (any ? 0 : sec_flags[SEC_ANSWER]) | (authority ? 0 : sec_flags[SEC_AUTHORITY]) |
               (additional ? 0 : sec_flags[SEC_ADDITIONAL]);
    }
    d->known_only = d->diff_flags != 0 && rest == 0;
    d->ttl_diff = ttl > 0;
    d->ttl_only = ttl > 0 && only == 0 && header == 0 && edns == 0;
}

void diff_dns_responses(const uint8_t *resp1, size_t len1, const uint8_t *resp2, size_t len2, bool ignore_ttl, diff_result_t *out_diff) {
    if (!out_diff) return;
    memset(out_diff, 0, sizeof(*out_diff));

    if (!resp1 || !resp2 || len1 < 12 || len2 < 12) {
        /* nothing to compare with, also when both are missing: never a match */
        diff_incomparable(out_diff, DIFF_RCODE, "Length mismatch (truncated < 12 bytes or NULL)");
    } else {   /* (the same octets on both sides too: when they cannot be read they agree on nothing) */
        if ((resp1[3] & 0x0F) != (resp2[3] & 0x0F)) out_diff->diff_flags |= DIFF_RCODE;
        if ((resp1[2] & 0x06) != (resp2[2] & 0x06)) out_diff->diff_flags |= DIFF_FLAGS;   /* AA (0x04) | TC (0x02) */
        if (rd_u16(resp1 + 6) != rd_u16(resp2 + 6)) out_diff->diff_flags |= DIFF_ANCOUNT;
        if (rd_u16(resp1 + 8) != rd_u16(resp2 + 8)) out_diff->diff_flags |= DIFF_NSCOUNT;
        if (rd_u16(resp1 + 10) != rd_u16(resp2 + 10)) out_diff->diff_flags |= DIFF_ARCOUNT;

        replay_msg_t m1, m2;
        memset(&m1, 0, sizeof(m1));
        memset(&m2, 0, sizeof(m2));
        diff_sections(resp1, len1, resp2, len2, ignore_ttl, &m1, &m2, out_diff);
        replay_msg_free(&m1);
        replay_msg_free(&m2);

        if (!out_diff->incomparable) {
            out_diff->match = out_diff->diff_flags == 0;
            out_diff->form_only = out_diff->match && (len1 != len2 || memcmp(resp1, resp2, len1) != 0);
            if (out_diff->match) {
                snprintf(out_diff->diff_desc, sizeof(out_diff->diff_desc), "Identical");
            } else {
                static const flag_name_t k_diff_flags[] = {
                    {DIFF_RCODE, "RCODE"}, {DIFF_FLAGS, "FLAGS"}, {DIFF_ANCOUNT, "ANCOUNT"},
                    {DIFF_NSCOUNT, "NSCOUNT"}, {DIFF_ARCOUNT, "ARCOUNT"}, {DIFF_ANSWER_RRSET, "ANSWER"},
                    {DIFF_AUTH_RRSET, "AUTH"}, {DIFF_ADD_RRSET, "ADDITIONAL"}, {DIFF_GLUE_MISSING, "GLUE_MISSING"},
                    {DIFF_EDNS, "EDNS"}, {DIFF_DNSSEC_RRSIG, "DNSSEC_RRSIG"}, {DIFF_DNSSEC_NSEC, "DNSSEC_NSEC"},
                    {DIFF_CNAME_CHAIN, "CNAME_CHAIN"}, {DIFF_QUESTION, "QUESTION"},
                };
                char names[256];
                flag_names(k_diff_flags, sizeof(k_diff_flags) / sizeof(k_diff_flags[0]), out_diff->diff_flags, names, sizeof(names));
                snprintf(out_diff->diff_desc, sizeof(out_diff->diff_desc), "Diff: %s", names);
            }
        }
    }

    out_diff->rcode_match = !(out_diff->diff_flags & DIFF_RCODE);
    out_diff->flags_match = !(out_diff->diff_flags & DIFF_FLAGS);
    out_diff->ancount_match = !(out_diff->diff_flags & DIFF_ANCOUNT);
    out_diff->rrset_match = !(out_diff->diff_flags & (DIFF_ANSWER_RRSET | DIFF_AUTH_RRSET | DIFF_ADD_RRSET));
    out_diff->glue_missing = (out_diff->diff_flags & DIFF_GLUE_MISSING) != 0;
    out_diff->edns_diff = (out_diff->diff_flags & DIFF_EDNS) != 0;
    out_diff->dnssec_rrsig_diff = (out_diff->diff_flags & DIFF_DNSSEC_RRSIG) != 0;
    out_diff->dnssec_nsec_diff = (out_diff->diff_flags & DIFF_DNSSEC_NSEC) != 0;
    out_diff->cname_chain_diff = (out_diff->diff_flags & DIFF_CNAME_CHAIN) != 0;
}

static inline void replay_sleep_us(uint32_t us) {
    if (us == 0) return;
#ifdef _WIN32
    Sleep((DWORD)((us + 999) / 1000));
#else
    usleep((useconds_t)us);
#endif
}

static inline void set_replay_socket_timeouts(int sock, int timeout_ms) {
    if (timeout_ms <= 0) timeout_ms = 2000;
#ifdef _WIN32
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

/* server (IP リテラルまたはホスト名) と port を sockaddr に解決する。失敗時 false。 */
static bool replay_resolve(const char *server, int port, bool stream,
                           struct sockaddr_storage *ss, socklen_t *slen) {
    memset(ss, 0, sizeof(*ss));
    *slen = 0;
    struct sockaddr_in *sin = (struct sockaddr_in *)ss;
    if (inet_pton(AF_INET, server, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        *slen = sizeof(*sin);
        return true;
    }
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
    if (inet_pton(AF_INET6, server, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        *slen = sizeof(*sin6);
        return true;
    }
    struct addrinfo *res = NULL;
    (void)stream;
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    bool ok = false;
    if (dag_host_addresses(server, pbuf, AF_UNSPEC, &res) == 0 && res != NULL && res->ai_addrlen <= sizeof(*ss)) {
        memcpy(ss, res->ai_addr, res->ai_addrlen);
        *slen = (socklen_t)res->ai_addrlen;
        ok = true;
    }
    if (res) freeaddrinfo(res);
    return ok;
}

static void replay_warn_too_large(const char *server, int port, const char *tr, size_t len, size_t cap);
static bool replay_rest_of_transfer(int fd, SSL *ssl, const uint8_t *pkt, size_t pkt_len, const uint8_t *first, size_t first_len, const char *server, int port, int timeout_ms);

static ssize_t replay_exchange_posix(const char *server, int port, bool use_tcp,
                                     const uint8_t *pkt, size_t pkt_len,
                                     uint8_t *resp, size_t resp_cap, int timeout_ms) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (!replay_resolve(server, port > 0 ? port : 53, use_tcp, &ss, &slen)) return -1;

    if (pkt_len < 12) return -1;
    if (!use_tcp) {
        int fd = socket(ss.ss_family, SOCK_DGRAM, 0);
        if (fd < 0) return -1;
        set_replay_socket_timeouts(fd, timeout_ms);

        /* T2-L2: a connected socket takes datagrams from the server's address and port only, and the answer must carry the
         * query's ID (RFC 5452 §9.1): another datagram is not taken for the answer (a few are let pass, then it is a failure) */
        if (connect(fd, (struct sockaddr *)&ss, slen) != 0 || send(fd, pkt, pkt_len, 0) != (ssize_t)pkt_len) {
            close(fd);
            return -1;
        }
        ssize_t received = -1;
        for (int tries = 0; tries < 8; tries++) {
#ifdef _WIN32
            received = recv(fd, resp, resp_cap, 0);
            if (received < 0 && WSAGetLastError() == WSAEMSGSIZE) {
                /* dag#5: a datagram larger than resp_cap fails here, resp holds its first resp_cap octets: a failure, said once, as on POSIX */
                if (resp_cap >= 2 && resp[0] == pkt[0] && resp[1] == pkt[1]) replay_warn_too_large(server, port, "UDP", 0, resp_cap);
                break;
            }
#else
            /* dag#5: a datagram larger than the buffer is cut by recv() without a word; MSG_TRUNC (POSIX recvmsg) tells.  Such an answer
             * is a failure, said once, as over TCP and TLS: it was compared cut before */
            struct iovec iov = { resp, resp_cap };
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            received = recvmsg(fd, &mh, 0);
            if (received >= 12 && (mh.msg_flags & MSG_TRUNC) && resp[0] == pkt[0] && resp[1] == pkt[1]) {
                replay_warn_too_large(server, port, "UDP", 0, resp_cap);   /* (0: the size of a cut datagram is not known) */
                received = -1;
                break;
            }
#endif
            if (received < 0) break;
            if (received >= 12 && resp[0] == pkt[0] && resp[1] == pkt[1]) break;
            received = -1;
        }
        close(fd);
        return received;
    } else {
        int fd = socket(ss.ss_family, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        set_replay_socket_timeouts(fd, timeout_ms);
        dag_tcp_nodelay(fd);

        if (connect(fd, (struct sockaddr *)&ss, slen) != 0) {
            close(fd);
            return -1;
        }
        uint8_t len_prefix[2] = { (uint8_t)(pkt_len >> 8), (uint8_t)(pkt_len & 0xFF) };
        if (!dag_send_joined(fd, NULL, len_prefix, 2, pkt, pkt_len)) {
            close(fd);
            return -1;
        }
        uint8_t rlen_buf[2];
        size_t got_len = 0;
        while (got_len < 2) {
            ssize_t n = recv(fd, rlen_buf + got_len, 2 - got_len, 0);
            if (n <= 0) {
                close(fd);
                return -1;
            }
            got_len += (size_t)n;
        }
        size_t expected_len = ((size_t)rlen_buf[0] << 8) | rlen_buf[1];
        /* T2-L2: an answer larger than the buffer is a failure, said once; it was compared cut before */
        if (expected_len > resp_cap) {
            replay_warn_too_large(server, port, "TCP", expected_len, resp_cap);
            close(fd);
            return -1;
        }
        size_t total = 0;
        while (total < expected_len) {
            ssize_t r = recv(fd, resp + total, expected_len - total, 0);
            if (r <= 0) break;
            total += (size_t)r;
        }
        const bool whole = total == expected_len && replay_rest_of_transfer(fd, NULL, pkt, pkt_len, resp, total, server, port, timeout_ms);
        close(fd);
        return whole ? (ssize_t)total : -1;   /* (a cut answer is not an answer) */
    }
}

typedef enum { REPLAY_TR_UDP, REPLAY_TR_TCP, REPLAY_TR_TLS, REPLAY_TR_DOH } replay_transport_t;

static replay_transport_t replay_transport_kind(const char *transport) {
    if (transport && strcasecmp(transport, "tcp") == 0) return REPLAY_TR_TCP;
    if (transport && (strcasecmp(transport, "tls") == 0 || strcasecmp(transport, "dot") == 0)) return REPLAY_TR_TLS;
    if (transport && (strcasecmp(transport, "doh") == 0 || strcasecmp(transport, "https") == 0)) return REPLAY_TR_DOH;
    return REPLAY_TR_UDP;
}

static bool replay_transport_valid(const char *transport) {
    return strcasecmp(transport, "udp") == 0 || strcasecmp(transport, "tcp") == 0 ||
           strcasecmp(transport, "tls") == 0 || strcasecmp(transport, "dot") == 0 ||
           strcasecmp(transport, "doh") == 0 || strcasecmp(transport, "https") == 0;
}

/* --server1/--server2 にポートを書かなかった場合の既定ポート (RFC 7858 §3.1: 853, RFC 8484: 443) */
static int replay_default_port(replay_transport_t kind) {
    return kind == REPLAY_TR_TLS ? 853 : (kind == REPLAY_TR_DOH ? 443 : 53);
}

/* ワーカー起動前に1回だけ作る (以後は各スレッドが SSL_new するだけなのでスレッド安全)。
 * dag 本体の DoT/DoH 実装はグローバルな接続キャッシュを使うため、並列ワーカーからは呼ばない。
 * T2-L1: 証明書の検証は dag の +tls / +https と同じ (dag_tls.h): +tls-ca[=FILE] で検証し (+tls-hostname= で名前を指定)、
 * 指定がなければ検証しない旨を警告する。比較ツールなので、検証しない応答は経路上で差し替えられ得る。 */
static SSL_CTX *g_replay_ssl_ctx = NULL;
static bool g_replay_tls_verify;
static const char *g_replay_tls_hostname;

static bool replay_init_tls(const replay_options_t *o) {
    if (g_replay_ssl_ctx) return true;
    g_replay_ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!g_replay_ssl_ctx) return false;
    if (!dag_tls_ctx_verify(g_replay_ssl_ctx, o->tls_ca_file, o->tls_default_store)) {
        SSL_CTX_free(g_replay_ssl_ctx);
        g_replay_ssl_ctx = NULL;
        return false;
    }
    g_replay_tls_verify = o->tls_ca_file || o->tls_default_store;
    g_replay_tls_hostname = o->tls_hostname;
    if (!g_replay_tls_verify) {
        fprintf(stderr, "[WARNING] TLS certificate verification is disabled for the tls / doh servers (opportunistic TLS): "
                        "an answer can be replaced on the path. Use +tls-ca[=file] to verify the server certificate.\n");
    }
    return true;
}

/* a message said once for the whole run (the workers run in parallel) */
static bool replay_once(atomic_flag *f) { return !atomic_flag_test_and_set(f); }

static void replay_warn_too_large(const char *server, int port, const char *tr, size_t len, size_t cap) {
    static atomic_flag told = ATOMIC_FLAG_INIT;
    if (replay_once(&told)) {
        char size[40] = "";
        if (len) snprintf(size, sizeof(size), " of %zu bytes", len);
        fprintf(stderr, "[WARNING] a %s answer%s from %s:%d is larger than the %zu-byte replay buffer: such answers "
                        "count as failed, they are not compared cut (said once)\n", tr, size, server, port, cap);
    }
}

static int ssl_read_exact(SSL *ssl, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int r = SSL_read(ssl, buf + off, (int)(len - off));
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

/* What the rest of one transfer may take in all: --timeout-ms holds for each read alone, and a server can go on for ever without a last SOA */
#define REPLAY_XFR_TIMEOUTS 60
#define REPLAY_XFR_OCTETS ((uint64_t)1 << 30)

static int64_t replay_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Why a read of a stream brought nothing (r: what it returned), in the words of a live transfer (dag_transport.c, which --replay is not linked with) */
static const char *replay_read_failure(SSL *ssl, int r) {
#ifdef _WIN32
    const int e = WSAGetLastError();
    const bool timed_out = e == WSAETIMEDOUT || e == WSAEWOULDBLOCK, reset = e == WSAECONNRESET || e == WSAECONNABORTED;
#else
    const int e = errno;
    const bool timed_out = e == EAGAIN || e == EWOULDBLOCK, reset = e == ECONNRESET;
#endif
    if (ssl) {
        const int why = SSL_get_error(ssl, r);
        ERR_clear_error();
        if (why == SSL_ERROR_ZERO_RETURN || why == SSL_ERROR_SSL || (why == SSL_ERROR_SYSCALL && e == 0)) return "end of file";
        if (why == SSL_ERROR_WANT_READ || why == SSL_ERROR_WANT_WRITE) return "timed out";
    } else if (r == 0) {
        return "end of file";
    }
    return timed_out ? "timed out" : reset ? "connection reset" : "read error";
}

/* len octets of a stream before the time `end`: 0, or -1 (a read brought nothing: *why), -2 (it is later than `end`) */
static int replay_read_until(int fd, SSL *ssl, uint8_t *buf, size_t len, int64_t end, const char **why) {
    for (size_t off = 0; off < len; ) {
        if (replay_now_ms() >= end) return -2;
#ifdef _WIN32
        WSASetLastError(0);
#endif
        errno = 0;
        const ssize_t r = ssl ? SSL_read(ssl, buf + off, (int)(len - off)) : recv(fd, (void *)(buf + off), len - off, 0);
        if (r <= 0) {
            *why = replay_read_failure(ssl, (int)r);
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}

/* A zone transfer (AXFR, IXFR) has more messages than its first one, the only one that is compared: they are read to the last SOA.  False: the stream ended before it (said once), and
 * the first message is no answer.  True as well for any other query, and for an answer without records (a refusal is an answer). */
static bool replay_rest_of_transfer(int fd, SSL *ssl, const uint8_t *pkt, size_t pkt_len, const uint8_t *first, size_t first_len, const char *server, int port, int timeout_ms) {
    size_t off = 0, mname = 0, rname = 0, next = 0;
    if (pkt_len < 12 || first_len < 12 || skip_wire_name(pkt, pkt_len, 12, &off) != 0 || off + 4 > pkt_len || pkt[off] != 0 || (pkt[off + 1] != 252 && pkt[off + 1] != 251)) return true;
    if ((first[3] & 0x0F) != 0 || (first[6] == 0 && first[7] == 0)) return true;
    axfr_state_t st = { .is_axfr = true, .is_ixfr = pkt[off + 1] == 251 };
    /* IXFR: the serial of the request is that of the SOA in its authority section (RFC 1995 section 3) */
    if (st.is_ixfr && skip_wire_name(pkt, pkt_len, off + 4, &next) == 0 && skip_wire_name(pkt, pkt_len, next + 10, &mname) == 0 && skip_wire_name(pkt, pkt_len, mname, &rname) == 0 &&
        rname + 4 <= pkt_len)
        st.req_serial = ((uint32_t)pkt[rname] << 24) | ((uint32_t)pkt[rname + 1] << 16) | ((uint32_t)pkt[rname + 2] << 8) | pkt[rname + 3];
    axfr_scan_message(&st, first, first_len);
    if (st.axfr_complete) return true;
    uint8_t *m = malloc(65535);
    const int64_t end = replay_now_ms() + (int64_t)timeout_ms * REPLAY_XFR_TIMEOUTS;
    uint64_t octets = 0;
    int rc = 0;
    const char *why = NULL;
    while (m && fd >= 0 && !st.axfr_complete) {
        uint8_t lb[2];
        const unsigned before = st.rr_count;
        if ((rc = replay_read_until(fd, ssl, lb, 2, end, &why)) != 0) break;
        const size_t len = ((size_t)lb[0] << 8) | lb[1];
        if ((octets += len) > REPLAY_XFR_OCTETS) { rc = -2; break; }
        if ((rc = replay_read_until(fd, ssl, m, len, end, &why)) != 0) break;
        axfr_scan_message(&st, m, len);
        if (st.rr_count == before) break;   /* (no record: dig takes that for a transfer that failed) */
    }
    if (!why) why = !m ? "out of memory" : fd < 0 ? "one message over HTTPS, not the whole zone" : "a message without records";
    free(m);
    static atomic_flag told = ATOMIC_FLAG_INIT, told_long = ATOMIC_FLAG_INIT;
    if (rc == -2 && replay_once(&told_long))
        fprintf(stderr, "[WARNING] a zone transfer from %s:%d was given up: no last SOA within %lld ms (%d times --timeout-ms) or %d MiB: such transfers count as failed (said once)\n", server, port,
                (long long)timeout_ms * REPLAY_XFR_TIMEOUTS, REPLAY_XFR_TIMEOUTS, (int)(REPLAY_XFR_OCTETS >> 20));
    else if (rc != -2 && !st.axfr_complete && replay_once(&told)) {
        char waited[64] = "";
        if (strcmp(why, "timed out") == 0) snprintf(waited, sizeof(waited), ": nothing for %d ms, --timeout-ms", timeout_ms);
        fprintf(stderr, "[WARNING] a zone transfer from %s:%d ended before its last SOA (%s%s): such transfers count as failed (said once)\n", server, port, why, waited);
    }
    return st.axfr_complete;
}

/* DNS over TLS (RFC 7858) / DNS over HTTPS (RFC 8484, POST /dns-query) で1クエリを送受信する。
 * 接続はクエリごとに張って閉じる (スレッド間で状態を共有しない)。 */
static ssize_t replay_exchange_tls(const char *server, int port, bool doh,
                                   const uint8_t *pkt, size_t pkt_len,
                                   uint8_t *resp, size_t resp_cap, int timeout_ms) {
    if (!g_replay_ssl_ctx || pkt_len > 65535) return -1;
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (!replay_resolve(server, port, true, &ss, &slen)) return -1;
    int fd = socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_replay_socket_timeouts(fd, timeout_ms);
    dag_tcp_nodelay(fd);
    if (connect(fd, (struct sockaddr *)&ss, slen) != 0) {
        close(fd);
        return -1;
    }

    ssize_t result = -1;
    SSL *ssl = SSL_new(g_replay_ssl_ctx);
    if (!ssl) {
        close(fd);
        return -1;
    }
    SSL_set_fd(ssl, (int)fd);
    /* RFC 6066 SNI (not for an address); with +tls-ca the name (or address) the certificate must carry */
    if (!dag_tls_ssl_peer(ssl, g_replay_tls_hostname ? g_replay_tls_hostname : server, g_replay_tls_verify, doh)) {
        static atomic_flag unnamed = ATOMIC_FLAG_INIT;
        if (replay_once(&unnamed)) fprintf(stderr, "[ERROR] TLS peer certificate verification for %s:%d is not possible: there is no name to verify (such answers count as failed; said once)\n", server, port);
        goto done;
    }
    if (!doh) {
        SSL_set_alpn_protos(ssl, (const unsigned char *)"\x03" "dot", 4);  // RFC 7858 §3.1
    } else {
        SSL_set_alpn_protos(ssl, (const unsigned char *)"\x08" "http/1.1", 9);
    }
    if (SSL_connect(ssl) != 1 || (g_replay_tls_verify && SSL_get_verify_result(ssl) != X509_V_OK)) {
        static atomic_flag told = ATOMIC_FLAG_INIT;
        long vr = SSL_get_verify_result(ssl);
        if (g_replay_tls_verify && vr != X509_V_OK && replay_once(&told)) {
            fprintf(stderr, "[ERROR] TLS peer certificate verification for %s:%d failed: %s (such answers count as failed; said once)\n",
                    server, port, X509_verify_cert_error_string(vr));
        }
        goto done;
    }

    if (!doh) {
        uint8_t len_prefix[2] = { (uint8_t)(pkt_len >> 8), (uint8_t)(pkt_len & 0xFF) };
        if (!dag_send_joined(fd, ssl, len_prefix, 2, pkt, pkt_len)) goto done;
        uint8_t rlen_buf[2];
        if (ssl_read_exact(ssl, rlen_buf, 2) != 0) goto done;
        size_t rlen = ((size_t)rlen_buf[0] << 8) | rlen_buf[1];
        if (rlen > resp_cap) { replay_warn_too_large(server, port, "TLS", rlen, resp_cap); goto done; }
        if (ssl_read_exact(ssl, resp, rlen) != 0) goto done;
        if (!replay_rest_of_transfer(fd, ssl, pkt, pkt_len, resp, rlen, server, port, timeout_ms)) goto done;
        result = (ssize_t)rlen;
    } else {
        char hdr[512];
        int hlen = snprintf(hdr, sizeof(hdr),
                            "POST /dns-query HTTP/1.1\r\n"
                            "Host: %s\r\n"
                            "Content-Type: application/dns-message\r\n"
                            "Accept: application/dns-message\r\n"
                            "Content-Length: %zu\r\n"
                            "User-Agent: KariDNS-dag-replay\r\n"
                            "Connection: close\r\n\r\n",
                            server, pkt_len);
        if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) goto done;
        if (!dag_send_joined(fd, ssl, hdr, (size_t)hlen, pkt, pkt_len)) goto done;
        uint8_t *http_buf = malloc(65535 + 4096);
        if (!http_buf) goto done;
        size_t http_len = 0;
        const size_t http_cap = 65535 + 4096;
        bool clean_eof = false;
        for (;;) {
            if (http_len >= http_cap) break;
            int r = SSL_read(ssl, http_buf + http_len, (int)(http_cap - http_len));
            if (r <= 0) {
                clean_eof = SSL_get_error(ssl, r) == SSL_ERROR_ZERO_RETURN;   /* a timeout or an error is a failure */
                break;
            }
            http_len += (size_t)r;
            ssize_t dl = decode_http_response_body_partial(http_buf, http_len, resp, resp_cap);
            if (dl >= 0) {
                result = dl;
                break;
            }
        }
        if (result < 0 && http_len > 0 && clean_eof) {
            /* closed cleanly without Content-Length or chunked framing: the body ends at the close (RFC 9112 section 6.3, item 8) */
            ssize_t dl = decode_http_response_body(http_buf, http_len, resp, resp_cap);
            if (dl >= 0) result = dl;
        }
        free(http_buf);
        /* (one message is all that HTTP brings: a transfer that does not end in it is not whole) */
        if (result > 0 && !replay_rest_of_transfer(-1, NULL, pkt, pkt_len, resp, (size_t)result, server, port, timeout_ms)) result = -1;
    }

done:
    dag_tls_end(ssl, fd);
    return result;
}

static ssize_t replay_exchange(const char *server, int port, const char *transport,
                               const uint8_t *pkt, size_t pkt_len,
                               uint8_t *resp, size_t resp_cap, int timeout_ms) {
    replay_transport_t kind = replay_transport_kind(transport);
    if (port <= 0) port = replay_default_port(kind);
    if (kind == REPLAY_TR_TLS || kind == REPLAY_TR_DOH) {
        return replay_exchange_tls(server, port, kind == REPLAY_TR_DOH, pkt, pkt_len, resp, resp_cap, timeout_ms);
    }
    return replay_exchange_posix(server, port, kind == REPLAY_TR_TCP, pkt, pkt_len, resp, resp_cap, timeout_ms);
}

static void *replay_worker_func(void *arg) {
    worker_shared_t *ws = (worker_shared_t *)arg;
    replay_queue_t *q = ws->queue;
    const replay_options_t *opts = ws->opts;

    while (1) {
        replay_task_t task;
        pthread_mutex_lock(&q->lock);
        while (q->count == 0 && !q->done) {
            pthread_cond_wait(&q->not_empty, &q->lock);
        }
        if (q->count == 0 && q->done) {
            pthread_mutex_unlock(&q->lock);
            break;
        }
        if (opts->stop_after > 0) {
            pthread_mutex_lock(&ws->stats_lock);
            uint64_t diff_cnt = ws->diff_stats.total_compared - ws->diff_stats.identical;
            pthread_mutex_unlock(&ws->stats_lock);
            if (diff_cnt >= (uint64_t)opts->stop_after) {
                q->count = 0;
                q->done = true;
                pthread_cond_broadcast(&q->not_empty);
                pthread_cond_broadcast(&q->not_full);
                pthread_mutex_unlock(&q->lock);
                break;
            }
        }
        task = q->tasks[q->head];
        q->head = (q->head + 1) % REPLAY_QUEUE_CAPACITY;
        q->count--;
        pthread_cond_signal(&q->not_full);
        pthread_mutex_unlock(&q->lock);

        const char *t1 = opts->server1_transport[0] ? opts->server1_transport :
                         (opts->transport_explicit ? opts->transport :
                          (task.transport[0] ? task.transport : opts->transport));
        int tmo = opts->timeout_ms > 0 ? opts->timeout_ms : 2000;

        // Server 1 query
        uint8_t resp1[4096];
        struct timespec ts1_start, ts1_end;
        clock_gettime(CLOCK_MONOTONIC, &ts1_start);
        ssize_t r1 = replay_exchange(opts->server1_host, opts->server1_port, t1,
                                     task.pkt, task.pkt_len, resp1, sizeof(resp1), tmo);
        clock_gettime(CLOCK_MONOTONIC, &ts1_end);
        double rtt1_ms = (ts1_end.tv_sec - ts1_start.tv_sec) * 1000.0 +
                         (ts1_end.tv_nsec - ts1_start.tv_nsec) / 1000000.0;

        uint8_t resp2[4096];
        ssize_t r2 = -1;
        double rtt2_ms = 0.0;
        if (opts->has_server2) {
            const char *t2 = opts->server2_transport[0] ? opts->server2_transport :
                             (opts->transport_explicit ? opts->transport :
                              (task.transport[0] ? task.transport : opts->transport));
            struct timespec ts2_start, ts2_end;
            clock_gettime(CLOCK_MONOTONIC, &ts2_start);
            r2 = replay_exchange(opts->server2_host, opts->server2_port, t2,
                                 task.pkt, task.pkt_len, resp2, sizeof(resp2), tmo);
            clock_gettime(CLOCK_MONOTONIC, &ts2_end);
            rtt2_ms = (ts2_end.tv_sec - ts2_start.tv_sec) * 1000.0 +
                      (ts2_end.tv_nsec - ts2_start.tv_nsec) / 1000000.0;
        } else if (opts->compare_recorded && task.has_recorded_resp) {
            size_t cp = task.recorded_resp_len > sizeof(resp2) ? sizeof(resp2) : task.recorded_resp_len;
            memcpy(resp2, task.recorded_resp, cp);
            r2 = (ssize_t)cp;
            rtt2_ms = 0.0;
        }

        diff_result_t diff;
        memset(&diff, 0, sizeof(diff));
        bool one_side_silent = false;
        if (opts->has_server2 || opts->compare_recorded) {
            if (r1 > 0 && r2 > 0) {
                diff_dns_responses(resp1, (size_t)r1, resp2, (size_t)r2, opts->ignore_ttl, &diff);
            } else if (r1 <= 0 && r2 <= 0) {
                diff.incomparable = true;   /* two servers that do not answer do not agree on anything */
                snprintf(diff.diff_desc, sizeof(diff.diff_desc), "No answer from either server");
            } else {
                one_side_silent = true;
                diff.diff_flags |= DIFF_RCODE;
                snprintf(diff.diff_desc, sizeof(diff.diff_desc), "Reachability mismatch: Live=%s Recorded/S2=%s",
                         r1 > 0 ? "OK" : "TIMEOUT", r2 > 0 ? "OK" : (opts->compare_recorded ? "N/A" : "TIMEOUT"));
            }
        }

        pthread_mutex_lock(&ws->stats_lock);
        ws->s1_stats.queries_sent++;
        if (r1 > 0) {
            ws->s1_stats.responses_received++;
            ws->s1_stats.total_rtt_ms += rtt1_ms;
            if (r1 >= 4) {
                uint8_t rcode = resp1[3] & 0x0F;
                ws->s1_stats.rcode_counts[rcode]++;
            }
        } else {
            ws->s1_stats.timeouts++;
        }

        if (opts->has_server2 || opts->compare_recorded) {
            ws->s2_stats.queries_sent++;
            if (r2 > 0) {
                ws->s2_stats.responses_received++;
                ws->s2_stats.total_rtt_ms += rtt2_ms;
                if (r2 >= 4) {
                    uint8_t rcode = resp2[3] & 0x0F;
                    ws->s2_stats.rcode_counts[rcode]++;
                }
            } else {
                ws->s2_stats.timeouts++;
            }

            diff_stats_t *ds = &ws->diff_stats;
            const bool to_stderr = !opts->diff_fp && !opts->output_json &&
                                   ds->total_compared + ds->incomparable_silent + ds->incomparable_malformed + ds->incomparable_nomem < 10;
            if (diff.incomparable) {
                if (r1 <= 0) ds->incomparable_silent++;
                else if (diff.out_of_memory) ds->incomparable_nomem++;
                else ds->incomparable_malformed++;
                if (opts->diff_fp) {
                    fprintf(opts->diff_fp, "[INCOMPARABLE #%lu] %s\n", (unsigned long)task.seq, diff.diff_desc);
                    fflush(opts->diff_fp);
                } else if (to_stderr) {
                    fprintf(stderr, "[INCOMPARABLE #%lu] %s\n", (unsigned long)task.seq, diff.diff_desc);
                }
            } else if (diff.match) {
                ds->total_compared++;
                ds->identical++;
                if (diff.form_only) ds->form_only++;
            } else {
                ds->total_compared++;
                if (one_side_silent) ds->one_side_silent++;
                if (diff.known_only) ds->known_only++;
                if (diff.ttl_only) ds->ttl_only++;
                if (diff.ttl_diff) ds->ttl_diffs++;
                for (int k = 0; k < KNOWN_BIND_COUNT; k++) if (diff.known_flags & (1U << k)) ds->known[k]++;
                if (diff.diff_flags & DIFF_QUESTION) ds->question_mismatches++;
                if (diff.diff_flags & DIFF_RCODE) ws->diff_stats.rcode_mismatches++;
                if (diff.diff_flags & DIFF_FLAGS) ws->diff_stats.flags_mismatches++;
                if (diff.diff_flags & (DIFF_ANCOUNT | DIFF_NSCOUNT | DIFF_ARCOUNT)) ws->diff_stats.ancount_mismatches++;
                if (diff.diff_flags & (DIFF_ANSWER_RRSET | DIFF_AUTH_RRSET | DIFF_ADD_RRSET)) ws->diff_stats.rrset_mismatches++;
                if (diff.diff_flags & DIFF_GLUE_MISSING) ws->diff_stats.glue_missing_diffs++;
                if (diff.diff_flags & DIFF_EDNS) ws->diff_stats.edns_diffs++;
                if (diff.diff_flags & DIFF_DNSSEC_RRSIG) ws->diff_stats.dnssec_rrsig_diffs++;
                if (diff.diff_flags & DIFF_DNSSEC_NSEC) ws->diff_stats.dnssec_nsec_diffs++;
                if (diff.diff_flags & DIFF_CNAME_CHAIN) ws->diff_stats.cname_chain_diffs++;

                if (ws->opts->diff_fp) {
                    char known[128];
                    flag_names(k_known_flags, KNOWN_BIND_COUNT, diff.known_flags, known, sizeof(known));
                    fprintf(ws->opts->diff_fp, "[DIFF #%lu] %s (flags=0x%04x) class=%s%s%s\n",
                            (unsigned long)task.seq, diff.diff_desc, diff.diff_flags,
                            diff.known_only ? "known-bind" : (diff.ttl_only ? "ttl-only" : "unexplained"), known[0] ? " " : "", known);
                    fflush(ws->opts->diff_fp);
                } else if (to_stderr) {
                    fprintf(stderr, "[DIFF #%lu] %s\n", (unsigned long)task.seq, diff.diff_desc);
                }

                if (opts->stop_after > 0) {
                    uint64_t diff_cnt = ws->diff_stats.total_compared - ws->diff_stats.identical;
                    if (diff_cnt >= (uint64_t)opts->stop_after) {
                        pthread_mutex_unlock(&ws->stats_lock);
                        pthread_mutex_lock(&q->lock);
                        q->count = 0;
                        q->done = true;
                        pthread_cond_broadcast(&q->not_empty);
                        pthread_cond_broadcast(&q->not_full);
                        pthread_mutex_unlock(&q->lock);
                        pthread_mutex_lock(&ws->stats_lock);
                    }
                }
            }
        }
        pthread_mutex_unlock(&ws->stats_lock);
    }
    dag_tls_end_all();
    return NULL;
}

/* ポート省略時は 0 (= トランスポートの既定ポート: udp/tcp 53, tls 853, doh 443) */
/* "1-65535" の10進数だけを受け付ける */
static bool parse_port_str(const char *s, size_t len, int *out_port) {
    if (len == 0 || len > 5) return false;
    long v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10 + (s[i] - '0');
    }
    if (v < 1 || v > 65535) return false;
    *out_port = (int)v;
    return true;
}

/* --server1 / --server2 の値を host と port に分ける。受け付ける形式:
 *   host, host:port, host#port            (IPv4 アドレスまたはホスト名)
 *   2001:db8::1, [2001:db8::1],
 *   [2001:db8::1]:port, 2001:db8::1#port  (IPv6。RFC 3986 §3.2.2 の角括弧表記と dig/BIND の '#')
 * ':' が2つ以上あって角括弧も '#' も無ければ、全体をポート無しの IPv6 アドレスとみなす。
 * '%' は IPv6 のゾーン ID (fe80::1%em0, RFC 6874) なのでポート区切りには使わない。
 * ポート省略時は *out_port = 0 (トランスポートの既定ポート)。書式・ポート値が不正なら false。 */
static bool parse_host_port(const char *arg, char *out_host, size_t host_cap, int *out_port) {
    *out_port = 0;
    if (!arg || !*arg || host_cap == 0) return false;
    const char *host = arg;
    size_t hlen = 0;
    const char *port = NULL;
    size_t plen = 0;

    if (arg[0] == '[') {
        const char *rb = strchr(arg, ']');
        if (!rb || rb == arg + 1) return false;
        host = arg + 1;
        hlen = (size_t)(rb - host);
        if (rb[1] == ':' || rb[1] == '#') {
            port = rb + 2;
            plen = strlen(port);
        } else if (rb[1] != '\0') {
            return false;
        }
    } else {
        const char *hash = strchr(arg, '#');
        const char *colon = strchr(arg, ':');
        if (hash) {
            hlen = (size_t)(hash - arg);
            port = hash + 1;
            plen = strlen(port);
        } else if (colon && !strchr(colon + 1, ':')) {
            hlen = (size_t)(colon - arg);          /* host:port (only one ':') */
            port = colon + 1;
            plen = strlen(port);
        } else {
            hlen = strlen(arg);                    /* no port, or a bare IPv6 address */
        }
    }
    if (hlen == 0 || hlen >= host_cap) return false;
    if (port && !parse_port_str(port, plen, out_port)) return false;
    memcpy(out_host, host, hlen);
    out_host[hlen] = '\0';
    return true;
}

static bool enqueue_task_full(replay_queue_t *q, const uint8_t *pkt, size_t len, uint64_t seq,
                              const char *transport,
                              const uint8_t *recorded_resp, size_t recorded_resp_len) {
    if (!pkt || len == 0 || len > MAX_REPLAY_PACKET_LEN) return false;
    pthread_mutex_lock(&q->lock);
    while (q->count >= REPLAY_QUEUE_CAPACITY && !q->done) {
        pthread_cond_wait(&q->not_full, &q->lock);
    }
    if (q->done) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }
    replay_task_t *t = &q->tasks[q->tail];
    memcpy(t->pkt, pkt, len);
    t->pkt_len = len;
    t->seq = seq;
    if (transport && transport[0]) {
        strncpy(t->transport, transport, sizeof(t->transport) - 1);
        t->transport[sizeof(t->transport) - 1] = '\0';
    } else {
        t->transport[0] = '\0';
    }
    if (recorded_resp && recorded_resp_len > 0) {
        size_t cp = recorded_resp_len > sizeof(t->recorded_resp) ? sizeof(t->recorded_resp) : recorded_resp_len;
        memcpy(t->recorded_resp, recorded_resp, cp);
        t->recorded_resp_len = cp;
        t->has_recorded_resp = true;
    } else {
        t->recorded_resp_len = 0;
        t->has_recorded_resp = false;
    }
    q->tail = (q->tail + 1) % REPLAY_QUEUE_CAPACITY;
    q->count++;
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
    return true;
}

static bool enqueue_task(replay_queue_t *q, const uint8_t *pkt, size_t len, uint64_t seq, const char *transport) {
    return enqueue_task_full(q, pkt, len, seq, transport, NULL, 0);
}

#define PAIR_TABLE_SIZE 4096

typedef struct {
    bool in_use;
    uint8_t addr_key[32];
    uint16_t port_key[2];
    uint16_t txid;
    uint8_t protocol;
    bool has_query;
    uint8_t query_wire[MAX_REPLAY_PACKET_LEN];
    size_t query_wire_len;
    char query_transport[16];
    bool has_response;
    uint8_t response_wire[MAX_REPLAY_PACKET_LEN];
    size_t response_wire_len;
} dns_pair_slot_t;

typedef struct {
    dns_pair_slot_t slots[PAIR_TABLE_SIZE];
    size_t next_evict;
    uint64_t evicted;
} dns_pair_table_t;

static uint32_t hash_pair_key(const uint8_t *addr_key, const uint16_t *port_key, uint16_t txid, uint8_t proto) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < 32; i++) {
        h ^= addr_key[i];
        h *= 16777619u;
    }
    h ^= (uint8_t)(port_key[0] >> 8); h *= 16777619u;
    h ^= (uint8_t)(port_key[0] & 0xFF); h *= 16777619u;
    h ^= (uint8_t)(port_key[1] >> 8); h *= 16777619u;
    h ^= (uint8_t)(port_key[1] & 0xFF); h *= 16777619u;
    h ^= (uint8_t)(txid >> 8); h *= 16777619u;
    h ^= (uint8_t)(txid & 0xFF); h *= 16777619u;
    h ^= proto; h *= 16777619u;
    return h;
}

static bool dns_pair_table_feed_wire(dns_pair_table_t *table,
                                     const uint8_t *addr_key, const uint16_t *port_key,
                                     uint8_t protocol, const char *transport,
                                     const uint8_t *wire, size_t wire_len,
                                     replay_queue_t *queue, uint64_t *seq_ptr,
                                     const replay_options_t *opts, worker_shared_t *ws) {
    if (!table || !wire || wire_len < 12 || wire_len > MAX_REPLAY_PACKET_LEN) return true;

    uint16_t txid = ((uint16_t)wire[0] << 8) | wire[1];
    bool is_response = (wire[2] & 0x80) != 0;
    if (is_response ? (wire[2] & 0x78) != 0 : replay_skip_opcode(ws, wire)) return true;

    uint32_t h = hash_pair_key(addr_key, port_key, txid, protocol);
    size_t start_slot = h % PAIR_TABLE_SIZE;
    dns_pair_slot_t *slot = NULL;
    dns_pair_slot_t *empty_slot = NULL;

    for (size_t i = 0; i < PAIR_TABLE_SIZE; i++) {
        size_t idx = (start_slot + i) % PAIR_TABLE_SIZE;
        dns_pair_slot_t *s = &table->slots[idx];
        if (s->in_use) {
            if (s->protocol == protocol && s->txid == txid &&
                s->port_key[0] == port_key[0] && s->port_key[1] == port_key[1] &&
                memcmp(s->addr_key, addr_key, 32) == 0) {
                slot = s;
                break;
            }
        } else if (!empty_slot) {
            empty_slot = s;
        }
    }

    if (!slot) {
        if (!empty_slot) {
            /* R2 dag#4: evict round-robin instead of permanently dropping all later packets once unmatched entries fill the table */
            slot = &table->slots[table->next_evict % PAIR_TABLE_SIZE];
            table->next_evict = (table->next_evict + 1) % PAIR_TABLE_SIZE;
            if (table->evicted == 0) {
                fprintf(stderr, ";; Warning: --compare-recorded pair table full (%d unmatched entries); evicting entries round-robin\n", PAIR_TABLE_SIZE);
            }
            table->evicted++;
            if (slot->has_query) ws->no_recorded_response++;   /* (a slot in use never has both: the pair leaves the table) */
            memset(slot, 0, sizeof(*slot));
        } else {
            slot = empty_slot;
        }
        slot->in_use = true;
        memcpy(slot->addr_key, addr_key, 32);
        slot->port_key[0] = port_key[0];
        slot->port_key[1] = port_key[1];
        slot->txid = txid;
        slot->protocol = protocol;
    }

    if (is_response) {
        memcpy(slot->response_wire, wire, wire_len);
        slot->response_wire_len = wire_len;
        slot->has_response = true;
    } else {
        uint16_t qdcount = ((uint16_t)wire[4] << 8) | wire[5];
        if (qdcount > 0) {
            memcpy(slot->query_wire, wire, wire_len);
            slot->query_wire_len = wire_len;
            if (transport && transport[0]) {
                strncpy(slot->query_transport, transport, sizeof(slot->query_transport) - 1);
                slot->query_transport[sizeof(slot->query_transport) - 1] = '\0';
            } else {
                slot->query_transport[0] = '\0';
            }
            slot->has_query = true;
        }
    }

    if (slot->has_query && slot->has_response) {
        (*seq_ptr)++;
        uint64_t cur_seq = *seq_ptr;
        uint8_t q_wire[MAX_REPLAY_PACKET_LEN];
        size_t q_len = slot->query_wire_len;
        memcpy(q_wire, slot->query_wire, q_len);
        char q_trans[16];
        strncpy(q_trans, slot->query_transport, sizeof(q_trans) - 1);
        q_trans[sizeof(q_trans) - 1] = '\0';
        uint8_t r_wire[MAX_REPLAY_PACKET_LEN];
        size_t r_len = slot->response_wire_len;
        memcpy(r_wire, slot->response_wire, r_len);

        memset(slot, 0, sizeof(*slot));

        if (!enqueue_task_full(queue, q_wire, q_len, cur_seq, q_trans, r_wire, r_len)) {
            return false;
        }
        if (opts->max_queries > 0 && (int)cur_seq >= opts->max_queries) {
            return false;
        }
        if (opts->stop_after > 0) {
            pthread_mutex_lock(&ws->stats_lock);
            uint64_t diff_cnt = ws->diff_stats.total_compared - ws->diff_stats.identical;
            pthread_mutex_unlock(&ws->stats_lock);
            if (diff_cnt >= (uint64_t)opts->stop_after) {
                pthread_mutex_lock(&queue->lock);
                queue->count = 0;
                queue->done = true;
                pthread_cond_broadcast(&queue->not_empty);
                pthread_cond_broadcast(&queue->not_full);
                pthread_mutex_unlock(&queue->lock);
                return false;
            }
        }
        if (opts->rate_qps > 0) {
            uint32_t rate_delay_us = (uint32_t)(1000000 / opts->rate_qps);
            replay_sleep_us(rate_delay_us);
        }
    }
    return true;
}

/* The queries still in the table have no response: added to *missing_count, which has the evicted ones. */
static void dns_pair_table_flush_incomplete(dns_pair_table_t *table, uint64_t *missing_count) {
    for (size_t i = 0; i < PAIR_TABLE_SIZE; i++) {
        dns_pair_slot_t *s = &table->slots[i];
        if (s->in_use) {
            if (s->has_query && !s->has_response) {
                (*missing_count)++;
            }
            memset(s, 0, sizeof(*s));
        }
    }
}

typedef struct {
    dns_pair_table_t *pairs;
    replay_queue_t *queue;
    uint64_t *seq_ptr;
    const replay_options_t *opts;
    worker_shared_t *ws;
} tcp_reasm_cb_ctx_t;

static void tcp_reasm_dns_cb(void *user_ctx, uint32_t stream_id, int direction,
                             const uint8_t *addr_key, const uint16_t *port_key,
                             const uint8_t *dns_msg, size_t dns_msg_len) {
    (void)stream_id;
    (void)direction;
    tcp_reasm_cb_ctx_t *ctx = (tcp_reasm_cb_ctx_t *)user_ctx;
    if (!ctx) return;
    dns_pair_table_feed_wire(ctx->pairs, addr_key, port_key, 6 /* IPPROTO_TCP */,
                             "tcp", dns_msg, dns_msg_len,
                             ctx->queue, ctx->seq_ptr, ctx->opts, ctx->ws);
}

static size_t build_text_query(const char *qname, uint16_t qtype, bool dnssec_ok, uint8_t *buf, size_t cap) {
    if (cap < 64) return 0;
    memset(buf, 0, 12);
    buf[0] = (uint8_t)(rand() & 0xFF);
    buf[1] = (uint8_t)(rand() & 0xFF);
    buf[2] = 0x01; // RD = 1
    buf[5] = 1;    // QDCOUNT = 1
    if (dnssec_ok) {
        buf[11] = 1; // ARCOUNT = 1 (EDNS OPT)
    }

    size_t off = 12;
    /* T2-L3: RFC 1035 §2.3.4: a label is 1 to 63 octets and the name at most 255; "a..b", ".a" or a 64-octet label is not a
     * name (0: the caller skips the line and says so).  "." alone is the root, and one trailing dot ends the name. */
    const char *p = strcmp(qname, ".") == 0 ? "" : qname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lablen = dot ? (size_t)(dot - p) : strlen(p);
        if (lablen == 0 || lablen > 63) return 0;
        if (off + 1 + lablen >= cap) return 0;
        buf[off++] = (uint8_t)lablen;
        memcpy(buf + off, p, lablen);
        off += lablen;
        if (!dot) break;
        p = dot + 1;
    }
    if (off >= cap || off - 12 + 1 > 255) return 0;
    buf[off++] = 0; // Root label

    if (off + 4 > cap) return 0;
    buf[off++] = (uint8_t)(qtype >> 8);
    buf[off++] = (uint8_t)(qtype & 0xFF);
    buf[off++] = 0x00; // IN class
    buf[off++] = 0x01;

    if (dnssec_ok) {
        if (off + 11 > cap) return 0;
        buf[off++] = 0x00; // Root name for OPT
        buf[off++] = 0x00; // Type OPT (41) high
        buf[off++] = 0x29; // Type OPT (41) low
        buf[off++] = 0x10; // UDP payload size (4096) high
        buf[off++] = 0x00; // UDP payload size low
        buf[off++] = 0x00; // Extended RCODE (0)
        buf[off++] = 0x00; // EDNS Version (0)
        buf[off++] = 0x80; // Flags: DO (DNSSEC OK) bit = 1 (0x8000)
        buf[off++] = 0x00; // Flags low
        buf[off++] = 0x00; // RDLENGTH high (0)
        buf[off++] = 0x00; // RDLENGTH low (0)
    }

    return off;
}

/* The options of --replay that take a value (their value may look like "+x"; dag_plus_opts.h leaves it alone). */
static int replay_arg_consume(int argc, char **argv, int i) {
    static const char *const with_value[] = {
        "--replay", "--server1", "--server2", "--server1-transport", "--server2-transport", "--rate", "--rate-limit", "--workers",
        "--concurrency", "--timeout-ms", "--stop-after", "--output-diff", "--output", "--output-format", "--transport", "--max-queries",
    };
    if (i + 1 >= argc) return 1;
    for (size_t k = 0; k < sizeof(with_value) / sizeof(with_value[0]); k++)
        if (strcmp(argv[i], with_value[k]) == 0) return 2;
    return 1;
}

#ifndef _WIN32
__attribute__((noinline))
#endif
static int run_replay_mode_args(int argc, char **argv) {
    replay_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.server1_port = 0;   /* 0 = transport default (53 / 853 / 443) */
    opts.server2_port = 0;
    opts.num_workers = 1;
    strncpy(opts.transport, "udp", sizeof(opts.transport) - 1);

    int idx = 0;
    while (idx < argc) {
        if (strcmp(argv[idx], "--replay") == 0) {
            if (idx + 1 < argc) {
                strncpy(opts.input_path, argv[++idx], sizeof(opts.input_path) - 1);
            }
        } else if (strcmp(argv[idx], "--server1") == 0) {
            if (idx + 1 < argc) {
                if (!parse_host_port(argv[idx + 1], opts.server1_host, sizeof(opts.server1_host), &opts.server1_port)) {
                    fprintf(stderr, "[ERROR] Invalid --server1 '%s' (expected host, host:port, [IPv6]:port or host#port)\n",
                            argv[idx + 1]);
                    return 1;
                }
                idx++;
            }
        } else if (strcmp(argv[idx], "--server2") == 0) {
            if (idx + 1 < argc) {
                if (!parse_host_port(argv[idx + 1], opts.server2_host, sizeof(opts.server2_host), &opts.server2_port)) {
                    fprintf(stderr, "[ERROR] Invalid --server2 '%s' (expected host, host:port, [IPv6]:port or host#port)\n",
                            argv[idx + 1]);
                    return 1;
                }
                idx++;
                opts.has_server2 = true;
                opts.do_diff = true;
            }
        } else if (strcmp(argv[idx], "--compare-recorded") == 0) {
            opts.compare_recorded = true;
            opts.do_diff = true;
        } else if (strcmp(argv[idx], "--server1-transport") == 0) {
            if (idx + 1 < argc) {
                strncpy(opts.server1_transport, argv[++idx], sizeof(opts.server1_transport) - 1);
            }
        } else if (strcmp(argv[idx], "--server2-transport") == 0) {
            if (idx + 1 < argc) {
                strncpy(opts.server2_transport, argv[++idx], sizeof(opts.server2_transport) - 1);
            }
        } else if (strcmp(argv[idx], "--rate") == 0 || strcmp(argv[idx], "--rate-limit") == 0) {
            if (idx + 1 < argc) {
                opts.rate_qps = atoi(argv[++idx]);
            }
        } else if (strcmp(argv[idx], "--workers") == 0 || strcmp(argv[idx], "--concurrency") == 0) {
            if (idx + 1 < argc) {
                opts.num_workers = atoi(argv[++idx]);
                if (opts.num_workers < 1) opts.num_workers = 1;
                if (opts.num_workers > 64) opts.num_workers = 64;
            }
        } else if (strcmp(argv[idx], "--diff") == 0) {
            opts.do_diff = true;
        } else if (strcmp(argv[idx], "--ignore-ttl") == 0) {
            opts.ignore_ttl = true;
        } else if (strcmp(argv[idx], "--timeout-ms") == 0) {
            if (idx + 1 < argc) {
                opts.timeout_ms = atoi(argv[++idx]);
            }
        } else if (strcmp(argv[idx], "--stop-after") == 0) {
            if (idx + 1 < argc) {
                opts.stop_after = atoi(argv[++idx]);
            }
        } else if (strcmp(argv[idx], "--output-diff") == 0) {
            if (idx + 1 < argc) {
                strncpy(opts.output_diff_path, argv[++idx], sizeof(opts.output_diff_path) - 1);
            }
        } else if (strcmp(argv[idx], "--output") == 0 || strcmp(argv[idx], "--output-format") == 0) {
            if (idx + 1 < argc) {
                idx++;
                if (strcasecmp(argv[idx], "json") == 0) opts.output_json = true;
            }
        } else if (strcmp(argv[idx], "--transport") == 0) {
            if (idx + 1 < argc) {
                strncpy(opts.transport, argv[++idx], sizeof(opts.transport) - 1);
                opts.transport_explicit = true;
            }
        } else if (strcmp(argv[idx], "--max-queries") == 0) {
            if (idx + 1 < argc) {
                opts.max_queries = atoi(argv[++idx]);
            }
        } else if (strcmp(argv[idx], "+dnssec") == 0 || strcmp(argv[idx], "+do") == 0) {
            opts.dnssec = true;
        } else if (strcmp(argv[idx], "+nodnssec") == 0 || strcmp(argv[idx], "+nodo") == 0) {
            opts.dnssec = false;
        } else if (dag_tls_value_missing(argv[idx])) {
            return 1;
        } else if (strncmp(argv[idx], "+tls-ca=", 8) == 0 && argv[idx][8]) {   /* T2-L1: as dag's +tls / +https */
            opts.tls_ca_file = argv[idx] + 8;
        } else if (strcmp(argv[idx], "+tls-ca") == 0 || strcmp(argv[idx], "+tls-ca=") == 0) {
            opts.tls_default_store = true;
        } else if (strcmp(argv[idx], "+notls-ca") == 0) {
            opts.tls_default_store = false;
            opts.tls_ca_file = NULL;
            opts.tls_hostname = NULL;
        } else if (strncmp(argv[idx], "+tls-hostname=", 14) == 0) {
            opts.tls_hostname = argv[idx] + 14;
        }
        idx++;
    }

    if (!opts.input_path[0] || !opts.server1_host[0]) {
        fprintf(stderr, "Usage: dag --replay <traffic_file> --server1 <host[:port]> [--server2 <host[:port]>] "
                        "[--compare-recorded] [--rate <qps>] [--workers <N>] [--diff] [--output <text|json>] "
                        "[--transport <udp|tcp|tls|doh>] [--max-queries <N>] [--ignore-ttl] "
                        "[--timeout-ms <N>] [--stop-after <N>] [--output-diff <file>] "
                        "[--server1-transport <transport>] [--server2-transport <transport>] "
                        "[+tls-ca[=file]] [+tls-hostname=name]\n");
        return 1;
    }

    if (opts.compare_recorded && opts.has_server2) {
        fprintf(stderr, "[ERROR] --compare-recorded and --server2 cannot be specified together. "
                        "Choose either comparing two live servers or comparing with recorded responses.\n");
        return 1;
    }

    /* +tls-ca and +tls-hostname ask for a verified certificate, so they mean TLS here as they do for a query of dag (and of dig): the transport of the servers that were given none */
    const bool tls_asked = opts.tls_default_store || opts.tls_ca_file || opts.tls_hostname;
    if (tls_asked) {
        opts.tls_default_store = true;
        if (!opts.transport_explicit) {
            snprintf(opts.transport, sizeof(opts.transport), "tls");
            opts.transport_explicit = true;
        }
    }
    const char *tr_opts[3] = { opts.transport, opts.server1_transport, opts.server2_transport };
    bool need_tls = false;
    for (int i = 0; i < 3; i++) {
        if (!tr_opts[i][0]) continue;
        if (!replay_transport_valid(tr_opts[i])) {
            fprintf(stderr, "[ERROR] Unknown transport '%s' (expected udp, tcp, tls or doh)\n", tr_opts[i]);
            return 1;
        }
        replay_transport_t k = replay_transport_kind(tr_opts[i]);
        if (k == REPLAY_TR_TLS || k == REPLAY_TR_DOH) need_tls = true;
    }
    if (tls_asked) {   /* a transport that was asked for and has no certificate to verify */
        const char *used[2] = { opts.server1_transport[0] ? opts.server1_transport : opts.transport, opts.server2_transport[0] ? opts.server2_transport : opts.transport };
        for (int i = 0; i < (opts.has_server2 ? 2 : 1); i++) {
            replay_transport_t k = replay_transport_kind(used[i]);
            if (k != REPLAY_TR_TLS && k != REPLAY_TR_DOH) fprintf(stderr, "[WARNING] The queries to server %d go over %s: +tls-ca and +tls-hostname verify nothing there.\n", i + 1, used[i]);
        }
    }
    if (need_tls && !replay_init_tls(&opts)) {
        fprintf(stderr, "[ERROR] Failed to initialize TLS\n");
        return 1;
    }
    /* 表示用: ポート省略時はそのサーバのトランスポートの既定ポート */
    const char *s1_tr = opts.server1_transport[0] ? opts.server1_transport : opts.transport;
    const char *s2_tr = opts.server2_transport[0] ? opts.server2_transport : opts.transport;
    int s1_port_disp = opts.server1_port > 0 ? opts.server1_port : replay_default_port(replay_transport_kind(s1_tr));
    int s2_port_disp = opts.server2_port > 0 ? opts.server2_port : replay_default_port(replay_transport_kind(s2_tr));
    /* host:port, IPv6 は [addr]:port */
    char s1_target[160], s2_target[160];
    snprintf(s1_target, sizeof(s1_target), strchr(opts.server1_host, ':') ? "[%s]:%d" : "%s:%d",
             opts.server1_host, s1_port_disp);
    snprintf(s2_target, sizeof(s2_target), strchr(opts.server2_host, ':') ? "[%s]:%d" : "%s:%d",
             opts.server2_host, s2_port_disp);

    if (opts.output_diff_path[0]) {
        if (strcmp(opts.output_diff_path, "-") == 0) {
            opts.diff_fp = stdout;
        } else {
            opts.diff_fp = fopen(opts.output_diff_path, "w");
            if (!opts.diff_fp) {
                fprintf(stderr, "[WARNING] Cannot open diff output file %s: %s\n",
                        opts.output_diff_path, strerror(errno));
            }
        }
    }

    FILE *fp = fopen(opts.input_path, "rb");
    if (!fp) {
        fprintf(stderr, "[ERROR] Cannot open replay input file: %s (%s)\n", opts.input_path, strerror(errno));
        if (opts.diff_fp && opts.diff_fp != stdout) fclose(opts.diff_fp);
        return 1;
    }
    {   /* T2-L4: pcapng (Section Header Block type 0x0A0D0D0A, the same in both byte orders) */
        uint8_t m[4];
        bool ng = fread(m, 1, 4, fp) == 4 && m[0] == 0x0a && m[1] == 0x0d && m[2] == 0x0d && m[3] == 0x0a;
        fseek(fp, 0, SEEK_SET);
        if (ng) {
            fprintf(stderr, "[ERROR] %s is a pcapng file, which --replay does not read: convert it to pcap first "
                            "(editcap -F pcap in.pcapng out.pcap)\n", opts.input_path);
            fclose(fp);
            if (opts.diff_fp && opts.diff_fp != stdout) fclose(opts.diff_fp);
            return 1;
        }
    }

    replay_queue_t *queue = calloc(1, sizeof(replay_queue_t));
    if (!queue) {
        fprintf(stderr, "[ERROR] Failed to allocate replay queue\n");
        fclose(fp);
        if (opts.diff_fp && opts.diff_fp != stdout) fclose(opts.diff_fp);
        return 1;
    }
    pthread_mutex_init(&queue->lock, NULL);
    pthread_cond_init(&queue->not_empty, NULL);
    pthread_cond_init(&queue->not_full, NULL);

    worker_shared_t ws;
    memset(&ws, 0, sizeof(ws));
    ws.queue = queue;
    ws.opts = &opts;
    pthread_mutex_init(&ws.stats_lock, NULL);

    uint8_t *io_buf = malloc(65536);
    /* --compare-recorded: the queries that wait for their response, the TCP streams of a pcap.  Without them every message would be dropped */
    dns_pair_table_t *pairs = opts.compare_recorded ? calloc(1, sizeof(*pairs)) : NULL;
    tcp_reasm_table_t *tcp_reasm = opts.compare_recorded ? tcp_reasm_create(4096, 256 * 1024) : NULL;
    if (!io_buf || (opts.compare_recorded && (!pairs || !tcp_reasm))) {
        fprintf(stderr, "[ERROR] Failed to allocate the replay buffers\n");
        free(io_buf);
        free(pairs);
        tcp_reasm_destroy(tcp_reasm);
        pthread_mutex_destroy(&queue->lock);
        pthread_cond_destroy(&queue->not_empty);
        pthread_cond_destroy(&queue->not_full);
        pthread_mutex_destroy(&ws.stats_lock);
        free(queue);
        fclose(fp);
        if (opts.diff_fp && opts.diff_fp != stdout) fclose(opts.diff_fp);
        return 1;
    }

    pthread_t threads[64];
    for (int i = 0; i < opts.num_workers; i++) {
        pthread_create(&threads[i], NULL, replay_worker_func, &ws);
    }

    // Detect format from header
    uint8_t magic[4];
    size_t nread = fread(magic, 1, 4, fp);
    fseek(fp, 0, SEEK_SET);

    uint64_t seq = 0;
    uint32_t rate_delay_us = (opts.rate_qps > 0) ? (uint32_t)(1000000 / opts.rate_qps) : 0;

    /* T2-L4: the pcap magic in either byte order, microsecond (a1b2c3d4) or nanosecond (a1b23c4d) time stamps: the record layout
     * is the same and the time stamps are not used, so both are read.  pcapng (its Section Header Block starts 0a0d0d0a) is another
     * format: refused before anything is sent (see the open above), never read as a text query list (that sent garbage queries) */
    bool pcap_be = nread == 4 && magic[0] == 0xa1 && magic[1] == 0xb2 &&
                   ((magic[2] == 0xc3 && magic[3] == 0xd4) || (magic[2] == 0x3c && magic[3] == 0x4d));
    bool pcap_le = nread == 4 && magic[3] == 0xa1 && magic[2] == 0xb2 &&
                   ((magic[1] == 0xc3 && magic[0] == 0xd4) || (magic[1] == 0x3c && magic[0] == 0x4d));
    if (pcap_be || pcap_le) {
        // PCAP File
        bool is_le = pcap_le;
        uint8_t pcap_hdr[24];
        if (fread(pcap_hdr, 1, 24, fp) == 24) {
            uint32_t linktype = pcap_read_u32(pcap_hdr + 20, is_le);

            if (opts.compare_recorded) {
                tcp_reasm_cb_ctx_t cbctx;
                memset(&cbctx, 0, sizeof(cbctx));
                cbctx.pairs = pairs;
                cbctx.queue = queue;
                cbctx.seq_ptr = &seq;
                cbctx.opts = &opts;
                cbctx.ws = &ws;

                uint8_t rec_hdr[16];
                while (fread(rec_hdr, 1, 16, fp) == 16) {
                    uint32_t incl_len = pcap_read_u32(rec_hdr + 8, is_le);
                    if (incl_len > 65536) break;
                    if (fread(io_buf, 1, incl_len, fp) != incl_len) break;

                    pcap_l4_info_t l4;
                    if (!pcap_extract_l4(io_buf, incl_len, linktype, &l4)) continue;

                    if (l4.l4_proto == 17 /* UDP */) {
                        if (l4.l4_payload_len >= 12) {
                            uint8_t addr_key[32];
                            uint16_t port_key[2];
                            int dir = 0;
                            pcap_canonicalize_endpoints(l4.src_addr, l4.src_port, l4.dst_addr, l4.dst_port,
                                                        addr_key, port_key, &dir);
                            if (!dns_pair_table_feed_wire(pairs, addr_key, port_key, 17 /* UDP */,
                                                         "udp", l4.l4_payload, l4.l4_payload_len,
                                                         queue, &seq, &opts, &ws)) {
                                break;
                            }
                        }
                    } else if (l4.l4_proto == 6 /* TCP */) {
                        tcp_reasm_feed(tcp_reasm, &l4, (tcp_reasm_message_cb)tcp_reasm_dns_cb, &cbctx);
                        if (opts.max_queries > 0 && (int)seq >= opts.max_queries) break;
                        if (opts.stop_after > 0) {
                            pthread_mutex_lock(&ws.stats_lock);
                            uint64_t diff_cnt = ws.diff_stats.total_compared - ws.diff_stats.identical;
                            pthread_mutex_unlock(&ws.stats_lock);
                            if (diff_cnt >= (uint64_t)opts.stop_after) {
                                pthread_mutex_lock(&queue->lock);
                                queue->count = 0;
                                queue->done = true;
                                pthread_cond_broadcast(&queue->not_empty);
                                pthread_cond_broadcast(&queue->not_full);
                                pthread_mutex_unlock(&queue->lock);
                                break;
                            }
                        }
                    }
                }

                dns_pair_table_flush_incomplete(pairs, &ws.no_recorded_response);
                tcp_reasm_stats_t rs;
                tcp_reasm_get_stats(tcp_reasm, &rs);
                if (rs.short_frames || rs.ooo_dropped || rs.overflow_evicted) {
                    fprintf(stderr, "[WARNING] TCP reassembly gave up part of the capture: %lu frame(s) shorter than a DNS header skipped, "
                                    "%lu out-of-order segment(s) not kept, %lu stream(s) over the buffer limit dropped. "
                                    "Messages in them are not compared.\n",
                            (unsigned long)rs.short_frames, (unsigned long)rs.ooo_dropped, (unsigned long)rs.overflow_evicted);
                }
            } else {
                uint8_t rec_hdr[16];
                uint8_t dns_wire[MAX_REPLAY_PACKET_LEN];
                size_t dns_len = 0;

                while (fread(rec_hdr, 1, 16, fp) == 16) {
                    uint32_t incl_len = pcap_read_u32(rec_hdr + 8, is_le);
                    if (incl_len > 65536) break;
                    if (fread(io_buf, 1, incl_len, fp) != incl_len) break;

                    char pkt_transport[16] = "";
                    if (parse_pcap_packet_ex(io_buf, incl_len, linktype, dns_wire, &dns_len, pkt_transport, sizeof(pkt_transport))) {
                        if (replay_skip_opcode(&ws, dns_wire)) continue;
                        seq++;
                        if (!enqueue_task(queue, dns_wire, dns_len, seq, pkt_transport)) {
                            break;
                        }
                        if (opts.max_queries > 0 && (int)seq >= opts.max_queries) break;
                        if (opts.stop_after > 0) {
                            pthread_mutex_lock(&ws.stats_lock);
                            uint64_t diff_cnt = ws.diff_stats.total_compared - ws.diff_stats.identical;
                            pthread_mutex_unlock(&ws.stats_lock);
                            if (diff_cnt >= (uint64_t)opts.stop_after) {
                                pthread_mutex_lock(&queue->lock);
                                queue->count = 0;
                                queue->done = true;
                                pthread_cond_broadcast(&queue->not_empty);
                                pthread_cond_broadcast(&queue->not_full);
                                pthread_mutex_unlock(&queue->lock);
                                break;
                            }
                        }
                        if (rate_delay_us > 0) replay_sleep_us(rate_delay_us);
                    }
                }
            }
        }
    } else if (nread == 4 && (
               (magic[0] == 0 && magic[1] == 0 && magic[2] == 0 && magic[3] == 0) ||
               (strrchr(opts.input_path, '.') && (
                   strcasecmp(strrchr(opts.input_path, '.'), ".dnstap") == 0 ||
                   strcasecmp(strrchr(opts.input_path, '.'), ".fstrm") == 0)))) {
        // dnstap Frame Streams
        if (opts.compare_recorded) {
            uint8_t frame_hdr[8];

            while (fread(frame_hdr, 1, 4, fp) == 4) {
                uint32_t len = ((uint32_t)frame_hdr[0] << 24) | ((uint32_t)frame_hdr[1] << 16) |
                               ((uint32_t)frame_hdr[2] << 8) | frame_hdr[3];
                if (len == 0) { // Control frame
                    if (fread(frame_hdr + 4, 1, 4, fp) != 4) break;
                    uint32_t clen = ((uint32_t)frame_hdr[4] << 24) | ((uint32_t)frame_hdr[5] << 16) |
                                    ((uint32_t)frame_hdr[6] << 8) | frame_hdr[7];
                    if (clen > 65536) break;
                    if (fread(io_buf, 1, clen, fp) != clen) break;
                    continue;
                }
                if (len > 65536) break;
                if (fread(io_buf, 1, len, fp) != len) break;

                dnstap_frame_info_t dinfo;
                if (parse_dnstap_data_frame_full(io_buf, len, &dinfo)) {
                    if (dinfo.has_wire) {
                        uint8_t addr_key[32];
                        memset(addr_key, 0, sizeof(addr_key));
                        memcpy(addr_key, dinfo.client_addr, 16);
                        uint16_t port_key[2] = { dinfo.client_port, 0 };
                        const char *trans = (dinfo.protocol == 6) ? "tcp" : "udp";
                        if (!dns_pair_table_feed_wire(pairs, addr_key, port_key, dinfo.protocol,
                                                     trans, dinfo.wire, dinfo.wire_len,
                                                     queue, &seq, &opts, &ws)) {
                            break;
                        }
                    }
                }
            }

            dns_pair_table_flush_incomplete(pairs, &ws.no_recorded_response);
        } else {
            uint8_t frame_hdr[8];
            uint8_t dns_wire[MAX_REPLAY_PACKET_LEN];
            size_t dns_len = 0;

            while (fread(frame_hdr, 1, 4, fp) == 4) {
                uint32_t len = ((uint32_t)frame_hdr[0] << 24) | ((uint32_t)frame_hdr[1] << 16) |
                               ((uint32_t)frame_hdr[2] << 8) | frame_hdr[3];
                if (len == 0) { // Control frame
                    if (fread(frame_hdr + 4, 1, 4, fp) != 4) break;
                    uint32_t clen = ((uint32_t)frame_hdr[4] << 24) | ((uint32_t)frame_hdr[5] << 16) |
                                    ((uint32_t)frame_hdr[6] << 8) | frame_hdr[7];
                    if (clen > 65536) break;
                    if (fread(io_buf, 1, clen, fp) != clen) break;
                    continue;
                }
                if (len > 65536) break;
                if (fread(io_buf, 1, len, fp) != len) break;

                char frame_transport[16] = "";
                if (parse_dnstap_data_frame_ex(io_buf, len, dns_wire, &dns_len, frame_transport, sizeof(frame_transport))) {
                    if (replay_skip_opcode(&ws, dns_wire)) continue;
                    seq++;
                    if (!enqueue_task(queue, dns_wire, dns_len, seq, frame_transport)) {
                        break;
                    }
                    if (opts.max_queries > 0 && (int)seq >= opts.max_queries) break;
                    if (opts.stop_after > 0) {
                        pthread_mutex_lock(&ws.stats_lock);
                        uint64_t diff_cnt = ws.diff_stats.total_compared - ws.diff_stats.identical;
                        pthread_mutex_unlock(&ws.stats_lock);
                        if (diff_cnt >= (uint64_t)opts.stop_after) {
                            pthread_mutex_lock(&queue->lock);
                            queue->count = 0;
                            queue->done = true;
                            pthread_cond_broadcast(&queue->not_empty);
                            pthread_cond_broadcast(&queue->not_full);
                            pthread_mutex_unlock(&queue->lock);
                            break;
                        }
                    }
                    if (rate_delay_us > 0) replay_sleep_us(rate_delay_us);
                }
            }
        }
    } else {
        // Text queries: line by line "qname [qtype]"
        if (opts.compare_recorded) {
            fprintf(stderr, "[ERROR] --compare-recorded cannot be used with text query files "
                            "(no recorded responses available). Please provide a .pcap or .dnstap file.\n");
            fclose(fp);
            if (opts.diff_fp && opts.diff_fp != stdout) fclose(opts.diff_fp);
            pthread_mutex_lock(&queue->lock);
            queue->done = true;
            pthread_cond_broadcast(&queue->not_empty);
            pthread_cond_broadcast(&queue->not_full);
            pthread_mutex_unlock(&queue->lock);
            for (int i = 0; i < opts.num_workers; i++) {
                pthread_join(threads[i], NULL);
            }
            pthread_mutex_destroy(&queue->lock);
            pthread_cond_destroy(&queue->not_empty);
            pthread_cond_destroy(&queue->not_full);
            pthread_mutex_destroy(&ws.stats_lock);
            free(queue);
            free(io_buf);
            free(pairs);
            tcp_reasm_destroy(tcp_reasm);
            return 1;
        }

        char line[1024];
        uint8_t dns_wire[MAX_REPLAY_PACKET_LEN];
        unsigned long lineno = 0;
        while (fgets(line, sizeof(line), fp)) {
            lineno++;
            char *p = line;
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p || *p == '#' || *p == ';') continue;
            char *nl = strchr(p, '\n');
            if (nl) *nl = '\0';

            char qname[256] = "";
            char qtype_str[64] = "A";
            int matched = sscanf(p, "%255s %63s", qname, qtype_str);
            if (matched >= 1) {
                uint16_t qtype = get_type_code(qtype_str);
                if (qtype == 0) qtype = 1;
                bool line_dnssec = opts.dnssec;
                if (strstr(p, "+dnssec") != NULL || strstr(p, "+do") != NULL) {
                    line_dnssec = true;
                } else if (strstr(p, "+nodnssec") != NULL || strstr(p, "+nodo") != NULL) {
                    line_dnssec = false;
                }
                char line_transport[16] = "";
                if (strstr(p, "+tcp") != NULL) {
                    strncpy(line_transport, "tcp", sizeof(line_transport) - 1);
                } else if (strstr(p, "+udp") != NULL) {
                    strncpy(line_transport, "udp", sizeof(line_transport) - 1);
                }
                size_t wlen = build_text_query(qname, qtype, line_dnssec, dns_wire, sizeof(dns_wire));
                if (wlen == 0) {
                    fprintf(stderr, "[WARNING] %s line %lu: '%.80s' is not a query name (labels of 1 to 63 octets, "
                                    "at most 255 in all: RFC 1035 2.3.4); line skipped\n", opts.input_path, lineno, qname);
                } else {
                    seq++;
                    if (!enqueue_task(queue, dns_wire, wlen, seq, line_transport)) {
                        break;
                    }
                    if (opts.max_queries > 0 && (int)seq >= opts.max_queries) break;
                    if (opts.stop_after > 0) {
                        pthread_mutex_lock(&ws.stats_lock);
                        uint64_t diff_cnt = ws.diff_stats.total_compared - ws.diff_stats.identical;
                        pthread_mutex_unlock(&ws.stats_lock);
                        if (diff_cnt >= (uint64_t)opts.stop_after) {
                            pthread_mutex_lock(&queue->lock);
                            queue->count = 0;
                            queue->done = true;
                            pthread_cond_broadcast(&queue->not_empty);
                            pthread_cond_broadcast(&queue->not_full);
                            pthread_mutex_unlock(&queue->lock);
                            break;
                        }
                    }
                    if (rate_delay_us > 0) replay_sleep_us(rate_delay_us);
                }
            }
        }
    }
    fclose(fp);
    free(pairs);
    tcp_reasm_destroy(tcp_reasm);

    if (ws.no_recorded_response > 0) {
        fprintf(stderr, "[WARNING] %lu query(ies) had no recorded response in capture "
                        "(incomplete capture, timeout, or a response over %d bytes). Excluding from comparison.\n",
                (unsigned long)ws.no_recorded_response, MAX_REPLAY_PACKET_LEN);
    }
    const uint64_t skipped = ws.skipped_update + ws.skipped_notify + ws.skipped_other;
    if (skipped > 0) {
        fprintf(stderr, "[WARNING] %lu message(s) of the capture are not ordinary queries (UPDATE %lu, NOTIFY %lu, other opcodes %lu): "
                        "not sent, --replay never changes the server.\n",
                (unsigned long)skipped, (unsigned long)ws.skipped_update, (unsigned long)ws.skipped_notify, (unsigned long)ws.skipped_other);
    }

    // Notify workers of completion
    pthread_mutex_lock(&queue->lock);
    queue->done = true;
    pthread_cond_broadcast(&queue->not_empty);
    pthread_cond_broadcast(&queue->not_full);
    pthread_mutex_unlock(&queue->lock);

    for (int i = 0; i < opts.num_workers; i++) {
        pthread_join(threads[i], NULL);
    }

    double avg_rtt1 = (ws.s1_stats.responses_received > 0) ?
                      (ws.s1_stats.total_rtt_ms / ws.s1_stats.responses_received) : 0.0;
    double avg_rtt2 = (ws.s2_stats.responses_received > 0) ?
                      (ws.s2_stats.total_rtt_ms / ws.s2_stats.responses_received) : 0.0;

    const diff_stats_t *ds = &ws.diff_stats;
    const uint64_t incomparable = ds->incomparable_silent + ds->incomparable_malformed + ds->incomparable_nomem;
    const uint64_t mismatched = ds->total_compared - ds->identical;
    const uint64_t unexplained = mismatched - ds->known_only - ds->ttl_only;
    const bool compared = opts.has_server2 || opts.compare_recorded;
    if (ds->incomparable_nomem > 0) {
        fprintf(stderr, "[ERROR] Out of memory: %lu pair(s) of answers were not compared.\n", (unsigned long)ds->incomparable_nomem);
    }
    if (compared && ds->total_compared == 0) {
        fprintf(stderr, "[WARNING] No pair of answers was compared: this run does not show that they agree.\n");
    }

    unsigned long total_queries_count = (unsigned long)seq;
    if (opts.stop_after > 0 && (opts.has_server2 || opts.compare_recorded)) {
        total_queries_count = (unsigned long)(ds->total_compared + incomparable);
    }

    const char *s2_label_text = opts.compare_recorded ? "Recorded (from capture)" : "Server 2";
    const char *s2_label_json = opts.compare_recorded ? "recorded" : "server2";

    if (opts.output_json) {
        printf("{\n");
        printf("  \"total_queries\": %lu,\n", total_queries_count);
        printf("  \"skipped_non_query\": { \"total\": %lu, \"update\": %lu, \"notify\": %lu, \"other\": %lu },\n",
               (unsigned long)skipped, (unsigned long)ws.skipped_update, (unsigned long)ws.skipped_notify, (unsigned long)ws.skipped_other);
        printf("  \"server1\": {\n");
        printf("    \"target\": "); dns_json_fput_octets(stdout, s1_target); printf(",\n");
        printf("    \"sent\": %lu,\n", (unsigned long)ws.s1_stats.queries_sent);
        printf("    \"received\": %lu,\n", (unsigned long)ws.s1_stats.responses_received);
        printf("    \"timeouts\": %lu,\n", (unsigned long)ws.s1_stats.timeouts);
        printf("    \"avg_rtt_ms\": %.2f,\n", avg_rtt1);
        printf("    \"noerror\": %lu,\n", (unsigned long)ws.s1_stats.rcode_counts[0]);
        printf("    \"nxdomain\": %lu,\n", (unsigned long)ws.s1_stats.rcode_counts[3]);
        printf("    \"servfail\": %lu\n", (unsigned long)ws.s1_stats.rcode_counts[2]);
        printf("  }");
        if (opts.has_server2 || opts.compare_recorded) {
            printf(",\n  \"%s\": {\n", s2_label_json);
            if (opts.compare_recorded) {
                printf("    \"source\": "); dns_json_fput_octets(stdout, opts.input_path); printf(",\n");
                printf("    \"queries_without_response\": %lu,\n", (unsigned long)ws.no_recorded_response);
            } else {
                printf("    \"target\": "); dns_json_fput_octets(stdout, s2_target); printf(",\n");
            }
            printf("    \"sent\": %lu,\n", (unsigned long)ws.s2_stats.queries_sent);
            printf("    \"received\": %lu,\n", (unsigned long)ws.s2_stats.responses_received);
            printf("    \"timeouts\": %lu,\n", (unsigned long)ws.s2_stats.timeouts);
            printf("    \"avg_rtt_ms\": %.2f,\n", avg_rtt2);
            printf("    \"noerror\": %lu,\n", (unsigned long)ws.s2_stats.rcode_counts[0]);
            printf("    \"nxdomain\": %lu,\n", (unsigned long)ws.s2_stats.rcode_counts[3]);
            printf("    \"servfail\": %lu\n", (unsigned long)ws.s2_stats.rcode_counts[2]);
            printf("  },\n");
            printf("  \"diff\": {\n");
            printf("    \"compared\": %lu,\n", (unsigned long)ws.diff_stats.total_compared);
            printf("    \"identical\": %lu,\n", (unsigned long)ws.diff_stats.identical);
            printf("    \"identical_queries\": %lu,\n", (unsigned long)ws.diff_stats.identical);
            printf("    \"mismatched_queries\": %lu,\n", (unsigned long)(ws.diff_stats.total_compared - ws.diff_stats.identical));
            printf("    \"question_mismatches\": %lu,\n", (unsigned long)ds->question_mismatches);
            printf("    \"rcode_mismatches\": %lu,\n", (unsigned long)ws.diff_stats.rcode_mismatches);
            printf("    \"flags_mismatches\": %lu,\n", (unsigned long)ws.diff_stats.flags_mismatches);
            printf("    \"ancount_mismatches\": %lu,\n", (unsigned long)ws.diff_stats.ancount_mismatches);
            printf("    \"rrset_mismatches\": %lu,\n", (unsigned long)ws.diff_stats.rrset_mismatches);
            printf("    \"glue_missing_diffs\": %lu,\n", (unsigned long)ws.diff_stats.glue_missing_diffs);
            printf("    \"edns_diffs\": %lu,\n", (unsigned long)ws.diff_stats.edns_diffs);
            printf("    \"dnssec_rrsig_diffs\": %lu,\n", (unsigned long)ws.diff_stats.dnssec_rrsig_diffs);
            printf("    \"dnssec_nsec_diffs\": %lu,\n", (unsigned long)ws.diff_stats.dnssec_nsec_diffs);
            printf("    \"cname_chain_diffs\": %lu,\n", (unsigned long)ws.diff_stats.cname_chain_diffs);
            printf("    \"one_side_no_answer\": %lu,\n", (unsigned long)ds->one_side_silent);
            printf("    \"identical_other_form\": %lu,\n", (unsigned long)ds->form_only);
            printf("    \"incomparable\": { \"total\": %lu, \"no_answer\": %lu, \"malformed\": %lu, \"out_of_memory\": %lu },\n",
                   (unsigned long)incomparable, (unsigned long)ds->incomparable_silent, (unsigned long)ds->incomparable_malformed,
                   (unsigned long)ds->incomparable_nomem);
            printf("    \"classification\": {\n");
            printf("      \"known_bind_only\": %lu,\n", (unsigned long)ds->known_only);
            printf("      \"ttl_only\": %lu,\n", (unsigned long)ds->ttl_only);
            printf("      \"unexplained\": %lu,\n", (unsigned long)unexplained);
            printf("      \"minimal_authority\": %lu,\n", (unsigned long)ds->known[0]);
            printf("      \"minimal_additional\": %lu,\n", (unsigned long)ds->known[1]);
            printf("      \"minimal_any\": %lu,\n", (unsigned long)ds->known[2]);
            printf("      \"edns_defaults\": %lu,\n", (unsigned long)ds->known[3]);
            printf("      \"ttl_diffs\": %lu\n", (unsigned long)ds->ttl_diffs);
            printf("    }\n");
            printf("  }\n");
        } else {
            printf("\n");
        }
        printf("}\n");
    } else {
        printf("\n================ DNS Replay Summary ================\n");
        printf("Total Queries Replayed: %lu\n", total_queries_count);
        printf("Skipped (not a query):  %lu (UPDATE=%lu NOTIFY=%lu other=%lu)\n", (unsigned long)skipped,
               (unsigned long)ws.skipped_update, (unsigned long)ws.skipped_notify, (unsigned long)ws.skipped_other);
        printf("Transport:              %s\n", opts.transport);
        printf("Workers:                %d\n", opts.num_workers);
        printf("\n--- Server 1 (%s) ---\n", s1_target);
        printf("  Server 1: %lu responses\n", (unsigned long)ws.s1_stats.responses_received);
        printf("  Sent:     %lu\n", (unsigned long)ws.s1_stats.queries_sent);
        printf("  Received: %lu\n", (unsigned long)ws.s1_stats.responses_received);
        printf("  Timeouts: %lu\n", (unsigned long)ws.s1_stats.timeouts);
        printf("  Avg RTT:  %.2f ms\n", avg_rtt1);
        printf("  RCODEs:   NOERROR=%lu NXDOMAIN=%lu SERVFAIL=%lu REFUSED=%lu\n",
               (unsigned long)ws.s1_stats.rcode_counts[0], (unsigned long)ws.s1_stats.rcode_counts[3],
               (unsigned long)ws.s1_stats.rcode_counts[2], (unsigned long)ws.s1_stats.rcode_counts[5]);

        if (opts.has_server2 || opts.compare_recorded) {
            if (opts.compare_recorded) {
                printf("\n--- %s ---\n", s2_label_text);
                printf("  Source:   %s\n", opts.input_path);
                printf("  Queries without a recorded response: %lu (not sent)\n", (unsigned long)ws.no_recorded_response);
            } else {
                printf("\n--- %s (%s) ---\n", s2_label_text, s2_target);
            }
            printf("  Responses: %lu\n", (unsigned long)ws.s2_stats.responses_received);
            printf("  Sent/Pairs: %lu\n", (unsigned long)ws.s2_stats.queries_sent);
            printf("  Received:  %lu\n", (unsigned long)ws.s2_stats.responses_received);
            printf("  Timeouts:  %lu\n", (unsigned long)ws.s2_stats.timeouts);
            if (!opts.compare_recorded) {
                printf("  Avg RTT:   %.2f ms\n", avg_rtt2);
            }
            printf("  RCODEs:    NOERROR=%lu NXDOMAIN=%lu SERVFAIL=%lu REFUSED=%lu\n",
                   (unsigned long)ws.s2_stats.rcode_counts[0], (unsigned long)ws.s2_stats.rcode_counts[3],
                   (unsigned long)ws.s2_stats.rcode_counts[2], (unsigned long)ws.s2_stats.rcode_counts[5]);

            printf("\n--- Differential Comparison ---\n");
            printf("  Compared:           %lu\n", (unsigned long)ws.diff_stats.total_compared);
            printf("  Identical responses: %lu (%.1f%%)\n", (unsigned long)ws.diff_stats.identical,
                   ws.diff_stats.total_compared > 0 ? (100.0 * ws.diff_stats.identical / ws.diff_stats.total_compared) : 0.0);
            printf("  Mismatched responses: %lu\n", (unsigned long)(ws.diff_stats.total_compared - ws.diff_stats.identical));
            printf("  Question Mismatches: %lu\n", (unsigned long)ds->question_mismatches);
            printf("  RCODE Mismatches:   %lu\n", (unsigned long)ws.diff_stats.rcode_mismatches);
            printf("  Flags Mismatches:   %lu\n", (unsigned long)ws.diff_stats.flags_mismatches);
            printf("  ANCOUNT Mismatches: %lu\n", (unsigned long)ws.diff_stats.ancount_mismatches);
            printf("  RRset Mismatches:   %lu\n", (unsigned long)ws.diff_stats.rrset_mismatches);
            printf("  Glue Missing:       %lu\n", (unsigned long)ws.diff_stats.glue_missing_diffs);
            printf("  EDNS Diffs:         %lu\n", (unsigned long)ws.diff_stats.edns_diffs);
            printf("  DNSSEC RRSIG Diffs: %lu\n", (unsigned long)ws.diff_stats.dnssec_rrsig_diffs);
            printf("  DNSSEC NSEC Diffs:  %lu\n", (unsigned long)ws.diff_stats.dnssec_nsec_diffs);
            printf("  CNAME Chain Diffs:  %lu\n", (unsigned long)ws.diff_stats.cname_chain_diffs);
            printf("  One Side Silent:    %lu\n", (unsigned long)ds->one_side_silent);
            printf("  Incomparable pairs: %lu (no answer from either side=%lu, malformed answer=%lu, out of memory=%lu)\n",
                   (unsigned long)incomparable, (unsigned long)ds->incomparable_silent, (unsigned long)ds->incomparable_malformed,
                   (unsigned long)ds->incomparable_nomem);
            printf("\n--- Classification of the mismatches (all of them are counted above) ---\n");
            printf("  Known BIND/KariDNS default differences only: %lu\n", (unsigned long)ds->known_only);
            printf("  TTL only:           %lu\n", (unsigned long)ds->ttl_only);
            printf("  Unexplained:        %lu\n", (unsigned long)unexplained);
            printf("  Responses with a known difference: minimal authority=%lu, minimal additional=%lu, minimal ANY=%lu, EDNS defaults=%lu\n",
                   (unsigned long)ds->known[0], (unsigned long)ds->known[1], (unsigned long)ds->known[2], (unsigned long)ds->known[3]);
            printf("  Responses with a TTL difference: %lu\n", (unsigned long)ds->ttl_diffs);
            printf("  Identical in another form (order, compression, case): %lu\n", (unsigned long)ds->form_only);
        }
        printf("====================================================\n");
    }

    if (opts.diff_fp && opts.diff_fp != stdout) {
        fclose(opts.diff_fp);
        opts.diff_fp = NULL;
    }

    pthread_mutex_destroy(&queue->lock);
    pthread_cond_destroy(&queue->not_empty);
    pthread_cond_destroy(&queue->not_full);
    pthread_mutex_destroy(&ws.stats_lock);
    free(queue);
    free(io_buf);
    if (g_replay_ssl_ctx) {
        SSL_CTX_free(g_replay_ssl_ctx);
        g_replay_ssl_ctx = NULL;
    }

#ifdef _WIN32
    WSACleanup();
#endif

    /* 比較モードで不一致か、比較できなかった組があれば 1 (CI で失敗として扱えるように) */
    return (compared && (mismatched > 0 || incomparable > 0)) ? 1 : 0;
}

/* --replay takes dig's spelling of the +options too (+do, +tls-ca=file; abbreviations and aliases, see dag_plus_opts.h). */
int run_replay_mode(int argc, char **argv) {
    char **av = malloc(((size_t)argc + 1) * sizeof(*av));
    if (!av) return 1;
    for (int i = 0; i < argc; i++) av[i] = argv[i];
    av[argc] = NULL;
    char *pool = dag_canon_plus_argv(argc, av, replay_arg_consume);
    int rc = run_replay_mode_args(argc, av);
    free(pool);
    free(av);
    return rc;
}
