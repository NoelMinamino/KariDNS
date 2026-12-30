/*
 * dag - DNS Anomaly Generator (test client / protocol fuzzer)
 *
 * Usage:
 *   dag <name> <type> @<server>[,<server>...] [-p <port>] [+tcp] [+ldnsz]
 *       [+edns] [+dnssec] [+nsid] [+cookie[=hex]] [+nocookie] [+subnet=addr[/prefix]]
 *       [--break <kind>[=<param>] ...]
 *
 * <server> accepts IPv4/IPv6 literals or FQDNs (resolved via getaddrinfo()),
 * and a comma-separated list to query multiple servers in a single run, e.g.
 * @192.0.2.1,198.51.100.1,203.0.113.1
 *
 * Builds a DNS query, sends it over UDP/TCP, and pretty-prints the response
 * with a hexdump. Supports intentional packet malformation via --break.
 */
#include "dag_internal.h"
#include "dag_tls.h"
#include "dag_idn.h"
#include "dag_output_yaml.h"
#include "dag_batch.h"
#include "dag_axfr_client.h"
#include "dag_trace.h"
#include "dag_iter.h"
#include "dag_tsig_client.h"
#include "dag_edns_client.h"
#include "dag_transport.h"
#include "dag_plus_opts.h"
#include "karidns_tool_linkage.h"
#include "dns_dnssec_key.h"   /* dns_dnssec_key_id_bind(): the key id of the DNSKEY comments */
#include <stddef.h>   /* offsetof: PLUS_BOOL_OPTS */
#ifdef _WIN32
#include <shellapi.h>   /* CommandLineToArgvW: the arguments in UTF-8 (main) */
#endif
#ifndef _WIN32
#include "dns_log.h"
#undef syslog   /* dag calls no syslog() of its own; dns_log.h is here for klog_set_hook() */

/* The wire code dag shares with the server (dns_wire.c) gives syslog(3) what it cannot parse ("RR from wire: ..."): from dag such lines would
 * reach the host's system log whenever a server sends a malformed answer, where dig writes nothing.  dag reports the same defects in its own
 * output (the message parser: "Got bad packet", "Message parser reports malformed message packet"; "(malformed)" in an RDATA), so the lines are
 * dropped.  (On Windows the shared code's syslog() is a no-op already.) */
static void dag_klog_drop(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
    (void)cat;
    (void)prio;
    (void)fmt;
    (void)ap;
    (void)saved_errno;
}
#endif



bool g_dag_suppress_stdout = false;
size_t g_dag_pseudo_opt_off = SIZE_MAX; /* print_response(): offset of the OPT pseudo-RR */
uint16_t g_dag_rdata_class = 1;          /* class of the record being formatted (CH A has its own layout) */
bool g_dag_show_stray_opt = false;     /* print_response(): print other OPT records as records */
/* ========================================================================
 * 1. Arena (dag only ever bump-allocates scratch strings; never freed)
 * ==================================================================== */
#define DAG_ARENA_SIZE (256 * 1024)
#define MAX_DAG_SERVERS 32

#define MAX_DAG_RESULT_ROWS 4096

static server_result_t *g_results = NULL;
static int g_result_cap = 0;
static int g_result_inited = 0; // rows whose resp_buf is valid (a copy or NULL): rows past g_server_count are reused, their copy freed then
int g_server_count = 0; // Number of registered rows
static bool g_rows_of_list = false; // they are of a list of servers (@A,B)

/* The message of a row: a copy of exactly n octets (a zone transfer keeps one row per message, up to MAX_DAG_RESULT_ROWS: a 64 KiB
 * buffer in every row made 4096 messages 270 MB, dag#4).  false (resp_len 0) when out of memory: said once, as the callers go on
 * (the row is counted, shown without its message). */
bool result_row_set_resp(server_result_t *row, const uint8_t *resp, size_t n) {
    static bool warned = false;
    free(row->resp_buf);
    row->resp_buf = NULL;
    row->resp_len = 0;
    if (n == 0) return true;
    if (!(row->resp_buf = malloc(n))) {
        if (!warned) {
            warned = true;
            fprintf(stderr, ";; warning: out of memory keeping a response; its row is shown without the message\n");
        }
        return false;
    }
    memcpy(row->resp_buf, resp, n);
    row->resp_len = (ssize_t)n;
    return true;
}

void free_result_rows(void) {
    for (int i = 0; i < g_result_inited; i++) free(g_results[i].resp_buf);
    free(g_results);
    g_results = NULL;
    g_result_cap = g_result_inited = g_server_count = 0;
}

server_result_t *alloc_result_row(void) {
    if (g_server_count >= MAX_DAG_RESULT_ROWS) {
        static bool warned = false;
        if (!warned) {
            fprintf(stderr, ";; warning: result row limit (%d) reached; further messages will not be recorded\n", MAX_DAG_RESULT_ROWS);
            warned = true;
        }
        return NULL;
    }
    if (g_server_count >= g_result_cap) {
        int new_cap = g_result_cap == 0 ? 64 : g_result_cap * 2;
        if (new_cap > MAX_DAG_RESULT_ROWS) new_cap = MAX_DAG_RESULT_ROWS;
        server_result_t *tmp = realloc(g_results, sizeof(server_result_t) * new_cap);
        if (!tmp) {
            fprintf(stderr, ";; warning: out of memory allocating result rows\n");
            return NULL;
        }
        g_results = tmp;
        g_result_cap = new_cap;
    }
    server_result_t *row = &g_results[g_server_count];
    if (g_server_count < g_result_inited) free(row->resp_buf);   /* a row used before (a search-list candidate, an uncommitted row) */
    else g_result_inited = g_server_count + 1;
    memset(row, 0, sizeof(*row));
    return row;
}
static bool g_want_allcompare = false;
char g_last_server_ip[INET6_ADDRSTRLEN + 1] = {0};
zone_arena_t g_dag_arena;
static char *g_dag_plus_pool;   /* the canonical +option strings of the command line (see dag_plus_opts.h); lives as long as argv */

void reset_dag_arena(void) {
    zone_arena_destroy(&g_dag_arena);
    zone_arena_init(&g_dag_arena);
}

/* ========================================================================
 * 2. EDE strings / basic helpers
 * ==================================================================== */
const char *get_ede_error_string(uint16_t code) {
    switch (code) {
        case 0: return "Other";
        case 1: return "Unsupported DNSKEY Algorithm";
        case 2: return "Unsupported DS Digest Type";
        case 3: return "Stale Answer";
        case 4: return "Forged Answer";
        case 5: return "DNSSEC Indeterminate";
        case 6: return "DNSSEC Bogus";
        case 7: return "Signature Expired";
        case 8: return "Signature Not Yet Valid";
        case 9: return "DNSKEY Missing";
        case 10: return "RRSIGs Missing";
        case 11: return "No Zone Key Bit Set";
        case 12: return "NSEC Missing";
        case 13: return "Cached Error";
        case 14: return "Not Ready";
        case 15: return "Blocked";
        case 16: return "Censored";
        case 17: return "Filtered";
        case 18: return "Prohibited";
        case 19: return "Stale NXDOMAIN Answer";
        case 20: return "Not Authoritative";
        case 21: return "Not Supported";
        case 22: return "No Reachable Authority";
        case 23: return "Network Error";
        case 24: return "Invalid Data";
        /* 25-29: the IANA EDE registry (RFC 8914 section 5.2); dig 9.20.31 names them with these strings,
         * earlier 9.20 releases print them by number */
        case 25: return "Signature Expired before Valid";
        case 26: return "Too Early";
        case 27: return "Unsupported NSEC3 Iterations Value";
        case 28: return "Unable to conform to policy";
        case 29: return "Synthesized";
        case DNS_EDE_NEW_DELEGATION_ONLY: return "New Delegation Only";     /* (draft-ietf-deleg-13 8.1) */
        /* later codes are printed by number ("; EDE: 30: (text)") */
        default: return NULL;
    }
}

bool resolve_qtype(const char *s, uint16_t *out_type) {
    if (!s) return false;
    char upper_s[32];
    size_t len = strlen(s);
    if (len < sizeof(upper_s)) {
        for (size_t i = 0; i < len; i++) {
            upper_s[i] = (char)toupper((unsigned char)s[i]);
        }
        upper_s[len] = '\0';
        // dig互換: TYPE<n> (0-65535) をサポート
        if (strncmp(upper_s, "TYPE", 4) == 0 && isdigit((unsigned char)upper_s[4])) {
            char *endptr = NULL;
            long val = strtol(upper_s + 4, &endptr, 10);
            if (*endptr == '\0' && val >= 0 && val <= 65535) {
                if (out_type) *out_type = (uint16_t)val;
                return true;
            }
        }
        uint16_t t = get_type_code(upper_s);
        if (t != 0) {
            if (out_type) *out_type = t;
            return true;
        }
    } else {
        if (strncasecmp(s, "TYPE", 4) == 0 && isdigit((unsigned char)s[4])) {
            char *endptr = NULL;
            long val = strtol(s + 4, &endptr, 10);
            if (*endptr == '\0' && val >= 0 && val <= 65535) {
                if (out_type) *out_type = (uint16_t)val;
                return true;
            }
        }
        uint16_t t = get_type_code(s);
        if (t != 0) {
            if (out_type) *out_type = t;
            return true;
        }
    }
    // IXFR等の特殊構文処理は残す
    if (strncasecmp(s, "IXFR=", 5) == 0) {
        if (out_type) *out_type = 251; // IXFR
        return true;
    }
    return false;
}

KARIDNS_TOOL_FN bool is_known_qtype(const char *s) {
    return resolve_qtype(s, NULL);
}

/* X-49: like dig, "TYPE<n>" is a type only for n <= 65535 (RFC 3597 §5); "TYPE65536" is a domain name */
KARIDNS_TOOL_FN bool is_qtype_syntax_or_known(const char *s) {
    if (!s) return false;
    return is_known_qtype(s);
}

int parse_qtype(const char *s) {
    uint16_t t = 0;
    if (resolve_qtype(s, &t)) return (int)t;
    fprintf(stderr, "dag: unknown query type '%s'\n", s);
    return -1;
}

KARIDNS_TOOL_FN void print_ldnsz_payload(const uint8_t *buf, size_t len) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        printf(";; deflateInit2 failed\n");
        return;
    }
    strm.next_in = (uint8_t *)buf;
    strm.avail_in = len;
    size_t out_cap = deflateBound(&strm, len);
    uint8_t *out_buf = malloc(out_cap);
    if (!out_buf) { deflateEnd(&strm); return; }
    strm.next_out = out_buf;
    strm.avail_out = out_cap;
    if (deflate(&strm, Z_FINISH) != Z_STREAM_END) {
        printf(";; compression did not complete\n");
        free(out_buf);
        deflateEnd(&strm);
        return;
    }
    size_t comp_len = out_cap - strm.avail_out;
    deflateEnd(&strm);

    static const char b64url_table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (size_t i = 0; i < comp_len; i += 3) {
        uint32_t val = out_buf[i] << 16;
        if (i + 1 < comp_len) val |= out_buf[i + 1] << 8;
        if (i + 2 < comp_len) val |= out_buf[i + 2];

        printf("%c", b64url_table[(val >> 18) & 0x3F]);
        printf("%c", b64url_table[(val >> 12) & 0x3F]);
        if (i + 1 < comp_len) printf("%c", b64url_table[(val >> 6) & 0x3F]);
        if (i + 2 < comp_len) printf("%c", b64url_table[val & 0x3F]);
    }
    free(out_buf);
}

void hexdump(const uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i % 16 == 0) printf("%04zx  ", i);
        printf("%02x ", buf[i]);
        if (i % 16 == 7) printf(" ");
        if (i % 16 == 15 || i + 1 == len) {
            size_t pad = 15 - (i % 16);
            for (size_t j = 0; j < pad; j++) printf("   ");
            if ((i % 16) < 7) printf(" ");
            printf(" |");
            size_t row_start = i - (i % 16);
            for (size_t j = row_start; j <= i; j++) {
                unsigned char c = buf[j];
                printf("%c", (c >= 0x20 && c < 0x7f) ? c : '.');
            }
            printf("|\n");
        }
    }
}

/* ========================================================================
 * 3. Response formatting helpers
 * ==================================================================== */

const char *format_ttl_units(uint32_t ttl, char *buf, size_t buf_size) {
    if (ttl == 0) {
        snprintf(buf, buf_size, "0s");
        return buf;
    }
    uint32_t w = ttl / 604800; ttl %= 604800;
    uint32_t d = ttl / 86400;  ttl %= 86400;
    uint32_t h = ttl / 3600;   ttl %= 3600;
    uint32_t m = ttl / 60;     ttl %= 60;
    uint32_t s = ttl;
    size_t off = 0;
    if (w) off += snprintf(buf + off, buf_size - off, "%uw", w);
    if (d) off += snprintf(buf + off, buf_size - off, "%ud", d);
    if (h) off += snprintf(buf + off, buf_size - off, "%uh", h);
    if (m) off += snprintf(buf + off, buf_size - off, "%um", m);
    if (s) off += snprintf(buf + off, buf_size - off, "%us", s);
    return buf;
}




/* ========================================================================
 * 7. Response pretty-printing (dig-style)
 * ==================================================================== */
const char *rcode_name(uint16_t rcode) {
    // Note: RCODEs 6 (YXDOMAIN), 7 (YXRRSET), 8 (NXRRSET) are only meaningful in
    // RFC 2136 DNS UPDATE responses (opcode_name(opcode) == "UPDATE"). In normal 
    // QUERY responses, they are undefined. We unconditionally return their UPDATE
    // names here since they rarely appear otherwise.
    switch (rcode) {
        case 0: return "NOERROR"; case 1: return "FORMERR"; case 2: return "SERVFAIL";
        case 3: return "NXDOMAIN"; case 4: return "NOTIMP"; case 5: return "REFUSED";
        case 6: return "YXDOMAIN"; case 7: return "YXRRSET"; case 8: return "NXRRSET";
        case 9: return "NOTAUTH"; case 10: return "NOTZONE";
        /* dig 9.20 (BIND dns_rcode_totext): 11-15 are RESERVEDn, the extended RCODE 16 is BADVERS,
         * 23 BADCOOKIE, other values "?N". TSIG error names are for the TSIG RR only (tsig_rcode_name()). */
        case 11: case 12: case 13: case 14: case 15: {
            static _Thread_local char rbuf[32];
            snprintf(rbuf, sizeof(rbuf), "RESERVED%u", (unsigned int)rcode);
            return rbuf;
        }
        case 16: return "BADVERS"; case 23: return "BADCOOKIE";
        default: {
            static _Thread_local char buf[32];
            snprintf(buf, sizeof(buf), "?%u", (unsigned int)rcode);
            return buf;
        }
    }
}

/* TSIG RR の Error フィールド (RFC 8945 §3; 16 は BADSIG, RFC 6895 §2.3) */
const char *tsig_rcode_name(uint16_t error) {
    const char *n = dns_tsig_error_name(error);
    return n ? n : rcode_name(error);
}

/* tsig_verify_packet() の結果を dig と同じ文で出す (";; Couldn't verify signature: <isc_result_totext>")。
 * サーバが TSIG の Error を立てて返した応答 (RFC 8945 §5.3.2 の BADSIG/BADKEY、§5.2.3 の BADTIME) は
 * "tsig indicates error"、こちらで MAC や鍵が合わなければ "tsig verify failure"、時刻のずれは
 * "clocks are unsynchronized"、TSIG がなければ "expected a TSIG or SIG(0)"。 */
static const display_opts_t *g_discard_dopt;   /* the options of the query being executed, see below */
void print_tsig_verify_error(int err, const uint8_t *resp, size_t n) {
    if (err == 0) return;
    const char *why;
    tsig_rr_t rr;
    if (err == -1) why = "expected a TSIG or SIG(0)";
    else if (err == TSIG_VERIFY_FORMERR) why = "FORMERR";
    else if (resp && tsig_parse_rr(resp, n, &rr) > 0 && rr.error != 0) why = "tsig indicates error";
    else if (err == 18) why = "clocks are unsynchronized";
    else why = "tsig verify failure";
    FILE *out = g_discard_dopt && g_discard_dopt->yaml ? stderr : stdout;   /* (dig +yaml says nothing: it is not YAML) */
    fprintf(out, ";; Couldn't verify signature: %s\n", why);
    fflush(out);
}

/* BIND の dns_ttl_totext(verbose) と同じ表記: "2 weeks", "1 day 1 hour 1 minute 1 second", "0 seconds"。
 * dig は EDNS EXPIRE (RFC 7314) の値をこの形で括弧内/YAML コメントに出す。 */
const char *format_duration_text(uint32_t secs, char *buf, size_t buf_size) {
    static const struct { uint32_t len; const char *unit; } units[] = {
        { 604800, "week" }, { 86400, "day" }, { 3600, "hour" }, { 60, "minute" }, { 1, "second" }
    };
    size_t used = 0;
    if (buf_size == 0) return buf;
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(units) / sizeof(units[0]); i++) {
        uint32_t n = secs / units[i].len;
        secs %= units[i].len;
        if (n == 0) continue;
        int w = snprintf(buf + used, buf_size - used, "%s%u %s%s", used ? " " : "", n, units[i].unit, n == 1 ? "" : "s");
        if (w < 0 || (size_t)w >= buf_size - used) break;
        used += (size_t)w;
    }
    if (used == 0) snprintf(buf, buf_size, "0 seconds");
    return buf;
}

const char *opcode_name(uint8_t opcode) {
    switch (opcode) {
        case 0: return "QUERY"; case 1: return "IQUERY"; case 2: return "STATUS";
        case 4: return "NOTIFY"; case 5: return "UPDATE";
        default: { /* dig: RESERVED3, RESERVED6 ... */
            static _Thread_local char buf[32];
            snprintf(buf, sizeof(buf), "RESERVED%u", (unsigned int)opcode);
            return buf;
        }
    }
}

KARIDNS_TOOL_FN int parse_opcode_value(const char *s) {
    if (!s || !*s) return -1;
    if (strcasecmp(s, "QUERY") == 0) return 0;
    if (strcasecmp(s, "IQUERY") == 0) return 1;
    if (strcasecmp(s, "STATUS") == 0) return 2;
    if (strcasecmp(s, "NOTIFY") == 0) return 4;
    if (strcasecmp(s, "UPDATE") == 0) return 5;
    static const char reserved[] = "RESERVED";   /* dig's names of the others: RESERVED3, RESERVED6 ... RESERVED15 */
    const bool named = strncasecmp(s, reserved, sizeof(reserved) - 1) == 0;
    const char *num = named ? s + sizeof(reserved) - 1 : s;
    char *endp;
    long val = strtol(num, &endp, 10);
    if (endp != num && *endp == '\0' && val >= 0 && val <= 15 && (!named || val == 3 || val >= 6)) return (int)val;
    return -1;
}

// dag.c: get_type_str(dns_wire.c, arena依存)を使わず、dag内で完結させる。
// format_type_name is now in dns_utils.h

KARIDNS_TOOL_FN double loc_decode_precsize(uint8_t b) {
    uint8_t mantissa = b >> 4;
    uint8_t exponent = b & 0x0F;
    double cm = mantissa * pow(10, exponent);
    return cm / 100.0;
}

KARIDNS_TOOL_FN void format_loc_prec(double val, char *buf, size_t len) {
    if (val == (long)val) {
        snprintf(buf, len, "%.0fm", val);
    } else {
        snprintf(buf, len, "%.2fm", val);
    }
}

KARIDNS_TOOL_FN void format_time_comment(uint32_t sec, char *buf, size_t len) {
    if (sec == 0) { snprintf(buf, len, " (0 seconds)"); return; }
    if (sec % 604800 == 0) {
        uint32_t w = sec / 604800;
        snprintf(buf, len, " (%u %s)", w, w == 1 ? "week" : "weeks");
    } else if (sec % 86400 == 0) {
        uint32_t d = sec / 86400;
        snprintf(buf, len, " (%u %s)", d, d == 1 ? "day" : "days");
    } else if (sec % 3600 == 0) {
        uint32_t h = sec / 3600;
        snprintf(buf, len, " (%u %s)", h, h == 1 ? "hour" : "hours");
    } else if (sec % 60 == 0) {
        uint32_t m = sec / 60;
        snprintf(buf, len, " (%u %s)", m, m == 1 ? "minute" : "minutes");
    } else {
        snprintf(buf, len, " (%u %s)", sec, sec == 1 ? "second" : "seconds");
    }
}

KARIDNS_TOOL_FN void loc_format_coord(uint32_t wire_val, bool is_lat, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    int64_t signed_val = (int64_t)wire_val - 0x80000000LL;
    char dir = is_lat ? (signed_val < 0 ? 'S' : 'N') : (signed_val < 0 ? 'W' : 'E');
    double total_sec = fabs((double)signed_val) / 1000.0;
    int deg = (int)(total_sec / 3600.0);
    int min = (int)(fmod(total_sec, 3600.0) / 60.0);
    double sec = fmod(total_sec, 60.0);
    snprintf(out, out_cap, "%d %d %.3f %c", deg, min, sec, dir);
}

KARIDNS_TOOL_FN const char *cert_type_name(uint16_t type, char *buf, size_t buf_size) {
    const char *m = dns_cert_type_mnemonic(type);   /* RFC 4398 2.1, the names dig writes (dns_wire.c) */
    if (m) return m;
    snprintf(buf, buf_size, "%u", type);
    return buf;
}

KARIDNS_TOOL_FN void decode_type_bitmap(const uint8_t *bitmap, size_t bitmap_len, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    size_t pos = 0, out_len = 0;
    out[0] = '\0';
    while (pos + 2 <= bitmap_len) {
        uint8_t window = bitmap[pos];
        uint8_t block_len = bitmap[pos + 1];
        pos += 2;
        if (pos + block_len > bitmap_len) break;
        for (int byte_idx = 0; byte_idx < block_len; byte_idx++) {
            uint8_t b = bitmap[pos + byte_idx];
            for (int bit = 0; bit < 8; bit++) {
                if (b & (0x80 >> bit)) {
                    uint16_t type_code = (window << 8) | (byte_idx * 8 + bit);
                    char tbuf[32];
                    const char *tname = format_type_name(type_code, tbuf, sizeof(tbuf));
                    if (out_len >= out_cap) return;
                    int n = snprintf(out + out_len, out_cap - out_len, "%s%s",
                                      (out_len > 0) ? " " : "", tname);
                    if (n < 0 || (size_t)n >= out_cap - out_len) return;
                    out_len += (size_t)n;
                }
            }
        }
        pos += block_len;
    }
}

KARIDNS_TOOL_FN char *base64_encode_alloc(const uint8_t *data, size_t len, int *out_len) {
    size_t cap = 4 * ((len + 2) / 3) + 1;
    char *buf = malloc(cap);
    if (!buf) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    int n = EVP_EncodeBlock((unsigned char *)buf, data, (int)len);
    if (out_len) *out_len = n;
    return buf;
}

typedef struct {
    char *buf;        /* Destination buffer, or NULL for stdout */
    size_t buf_cap;   /* Buffer capacity (when buf != NULL) */
    size_t *pos;      /* Current write position (when buf != NULL) */
} rdata_sink_t;

KARIDNS_TOOL_FN void sink_printf(rdata_sink_t *sink, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    if (sink->buf) {
        if (sink->buf_cap > 0 && sink->pos && *sink->pos < sink->buf_cap - 1) {
            int n = vsnprintf(sink->buf + *sink->pos, sink->buf_cap - *sink->pos, fmt, args);
            if (n > 0) {
                if ((size_t)n >= sink->buf_cap - *sink->pos) {
                    *sink->pos = sink->buf_cap - 1;
                } else {
                    *sink->pos += (size_t)n;
                }
            }
        }
    } else {
        if (!g_dag_suppress_stdout) {
            vprintf(fmt, args);
        }
    }
    va_end(args);
}

/* RFC 1035 section 5.1 presentation of a <character-string>: enclosed in double quotes, '"' and '\\' are
 * backslash-escaped, printable ASCII is printed as is and every other octet as \DDD where DDD is the DECIMAL value
 * (dig prints 0x7f as \127; the octal "\177" this code used to emit reads back as a different byte). One helper serves
 * every type that prints text (TXT, SPF, AVC, NINFO, CAA, HINFO, X25, ISDN, GPOS, NAPTR). */
KARIDNS_TOOL_FN void sink_char_string(rdata_sink_t *sink, const uint8_t *s, size_t len) {
    sink_printf(sink, "\"");
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];
        if (c == '"' || c == '\\') sink_printf(sink, "\\%c", c);
        else if (c >= 0x20 && c < 0x7f) sink_printf(sink, "%c", c);
        else sink_printf(sink, "\\%03u", (unsigned)c);
    }
    sink_printf(sink, "\"");
}

/* Splits the next length-prefixed <character-string> off [p, end); NULL when it does not fit. */
KARIDNS_TOOL_FN const uint8_t *next_char_string(const uint8_t *p, const uint8_t *end, const uint8_t **str, size_t *len) {
    if (p >= end) return NULL;
    size_t l = *p++;
    if ((size_t)(end - p) < l) return NULL;
    *str = p;
    *len = l;
    return p + l;
}

KARIDNS_TOOL_FN void sink_split_b64(rdata_sink_t *sink, const char *b64, int len, int split_width) {
    if (split_width > 0 && len > split_width) {
        for (int i = 0; i < len; i += split_width) {
            if (i > 0) sink_printf(sink, " ");
            sink_printf(sink, "%.*s", (len - i) < split_width ? (len - i) : split_width, b64 + i);
        }
    } else {
        sink_printf(sink, "%.*s", len, b64);
    }
}

KARIDNS_TOOL_FN void sink_split_hex(rdata_sink_t *sink, const uint8_t *data, size_t len, int split_width) {
    int sw = (split_width > 0) ? (split_width / 2) : 0;
    for (size_t i = 0; i < len; i++) {
        if (sw > 0 && i > 0 && (i % sw) == 0) sink_printf(sink, " ");
        sink_printf(sink, "%02X", data[i]);
    }
}

KARIDNS_TOOL_FN void sink_multiline_hex(rdata_sink_t *sink, const uint8_t *data, size_t len, int split_width) {
    if (len == 0) {
        sink_printf(sink, "\t\t\t\t )\n");
        return;
    }
    int sw = (split_width > 0) ? (split_width / 2) : 22;
    if (sw <= 0) sw = 22;
    for (size_t i = 0; i < len; ) {
        sink_printf(sink, "\t\t\t\t");
        size_t chunk = (len - i) < (size_t)sw ? (len - i) : (size_t)sw;
        for (size_t j = 0; j < chunk; j++) sink_printf(sink, "%02X", data[i + j]);
        i += chunk;
        if (i < len) sink_printf(sink, "\n");
        else sink_printf(sink, " )");
    }
}

KARIDNS_TOOL_FN void sink_multiline_b64(rdata_sink_t *sink, const char *b64, int len, int split_width) {
    if (len == 0) {
        sink_printf(sink, "\t\t\t\t )\n");
        return;
    }
    int sw = (split_width > 0) ? split_width : 44;
    if (sw <= 0) sw = 44;
    for (int i = 0; i < len; ) {
        sink_printf(sink, "\t\t\t\t");
        int chunk = (len - i) < sw ? (len - i) : sw;
        sink_printf(sink, "%.*s", chunk, b64 + i);
        i += chunk;
        if (i < len) sink_printf(sink, "\n");
        else sink_printf(sink, " )");
    }
}

/* +multiline の不透明データ (dig と同じ): "( " に続けて最初の 22 オクテットを同じ行に置き、残りは字下げした行、
 * 最後に " )"。RFC 3597 汎用形式、EID、NIMLOC など。 */
KARIDNS_TOOL_FN void sink_multiline_hex_inline(rdata_sink_t *sink, const uint8_t *data, size_t len, int split_width) {
    size_t sw = (split_width > 0) ? (size_t)split_width / 2 : 22;
    if (sw == 0) sw = 22;
    sink_printf(sink, "( ");
    for (size_t i = 0; i < len; ) {
        if (i > 0) sink_printf(sink, "\n\t\t\t\t");
        size_t chunk = (len - i) < sw ? (len - i) : sw;
        for (size_t j = 0; j < chunk; j++) sink_printf(sink, "%02X", data[i + j]);
        i += chunk;
    }
    sink_printf(sink, " )");
}

/* X-40: DHCID/OPENPGPKEY の +multiline (dig と同じ): "( " の直後に最初の base64、続きは RDATA の列まで字下げ、最後に " )" */
KARIDNS_TOOL_FN void sink_multiline_b64_paren(rdata_sink_t *sink, const char *b64, int len, int split_width) {
    int sw = (split_width > 0) ? split_width : 44;
    sink_printf(sink, "( ");
    for (int i = 0; i < len; ) {
        if (i > 0) sink_printf(sink, "\n\t\t\t\t");
        int chunk = (len - i) < sw ? (len - i) : sw;
        sink_printf(sink, "%.*s", chunk, b64 + i);
        i += chunk;
    }
    sink_printf(sink, " )");
}

/* RFC 3597 §5 汎用形式 "\# <rdlen> <hex>" (+multiline では dig と同じく括弧で囲む) */
KARIDNS_TOOL_FN void sink_generic_rdata(rdata_sink_t *sink, const uint8_t *data, uint16_t rdlen, const display_opts_t *dopt) {
    sink_printf(sink, "\\# %u", rdlen);
    if (rdlen == 0) return;
    sink_printf(sink, " ");
    if (dopt && !dopt->yaml && dopt->multiline) {
        sink_multiline_hex_inline(sink, data, rdlen, dopt->split_width);
    } else {
        sink_split_hex(sink, data, rdlen, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
    }
}

/* HHIT/BRID の +multiline (dig と同じ): " (" の直後から base64 を 44 文字ずつ */
KARIDNS_TOOL_FN void sink_multiline_b64_inline(rdata_sink_t *sink, const char *b64, int len, int split_width) {
    int sw = (split_width > 0) ? split_width : 44;
    sink_printf(sink, " (");
    for (int i = 0; i < len; ) {
        if (i > 0) sink_printf(sink, "\n\t\t\t\t");
        int chunk = (len - i) < sw ? (len - i) : sw;
        sink_printf(sink, "%.*s", chunk, b64 + i);
        i += chunk;
    }
    sink_printf(sink, " )");
}

/* DNSKEY/CDNSKEY/KEY/RKEY. 鍵の注釈は dig (BIND 9.20 generic_totext_key()) と同じ: DNSKEY/CDNSKEY は "; KSK;" / "; revoked KSK;" / "; ZSK;" を付け、
 * KEY/RKEY は付けない。alg は BIND の名前 (なければ番号)、253 / 254 は鍵の先頭の名前 / OID (dns_dnssec_alg_comment())。key id は
 * dst_region_computeid() (RFC 4034 付録 B の和: アルゴリズム 1 も B.1 ではない)。+multiline では +norrcomments を明示しない限り注釈を出す
 * (dig の +multiline は +rrcomments を含む)。+nocrypto は鍵の代わりに "[key id = N]" を同じ位置に置く。 */
KARIDNS_TOOL_FN void sink_dnskey_like(rdata_sink_t *sink, const uint8_t *rdata, size_t rdlen, const display_opts_t *dopt,
                                      bool zone_key) {
    if (rdlen < 4) { sink_printf(sink, "(malformed)"); return; }
    uint16_t flags = (rdata[0]<<8)|rdata[1];
    uint8_t protocol = rdata[2];
    uint8_t algorithm = rdata[3];
    uint16_t keyid = dns_dnssec_key_id_bind(rdata, rdlen);
    char alg_name[1024];
    dns_dnssec_alg_comment(algorithm, rdata + 4, rdlen - 4, alg_name, sizeof(alg_name));
    const char *keyinfo = (flags & 0x01) ? ((flags & 0x80) ? "revoked KSK" : "KSK") : "ZSK";
    const bool text = dopt && !dopt->yaml;
    const bool multiline = text && dopt->multiline;
    const bool comments = text && (multiline ? (dopt->rrcomments_set ? dopt->rrcomments : true) : dopt->rrcomments);
    char comment[1200];
    if (zone_key) snprintf(comment, sizeof(comment), " ; %s; alg = %s ; key id = %u", keyinfo, alg_name, keyid);
    else snprintf(comment, sizeof(comment), "; alg = %s ; key id = %u", alg_name, keyid);

    if (text && !dopt->show_crypto) {
        if (multiline) sink_printf(sink, "%u %u %u (\n\t\t\t\t[key id = %u]%s)", flags, protocol, algorithm, keyid, comments ? "\n\t\t\t\t" : " ");
        else sink_printf(sink, "%u %u %u [key id = %u]%s", flags, protocol, algorithm, keyid, comments ? " " : "");
        if (comments) sink_printf(sink, "%s", comment);
        return;
    }

    int n = 0;
    char *b64 = base64_encode_alloc(&rdata[4], rdlen - 4, &n);
    if (!b64) { sink_printf(sink, "(oom)"); return; }

    if (multiline) {
        sink_printf(sink, "%u %u %u (\n", flags, protocol, algorithm);
        if (!comments) {
            sink_multiline_b64(sink, b64, n, dopt->split_width);
        } else {
            int sw = (dopt->split_width > 0) ? dopt->split_width : 44;
            for (int i = 0; i < n; ) {
                int chunk = (n - i) < sw ? (n - i) : sw;
                sink_printf(sink, "\t\t\t\t%.*s\n", chunk, b64 + i);
                i += chunk;
            }
            sink_printf(sink, "\t\t\t\t)%s", comment);
        }
    } else {
        sink_printf(sink, "%u %u %u ", flags, protocol, algorithm);
        sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
        if (comments) sink_printf(sink, " %s", comment);
    }
    free(b64);
}

KARIDNS_TOOL_FN void sink_ds_like(rdata_sink_t *sink, const uint8_t *rdata, size_t rdlen, const display_opts_t *dopt) {
    if (rdlen < 4) { sink_printf(sink, "(malformed)"); return; }
    uint16_t keytag = (rdata[0]<<8)|rdata[1];
    uint8_t algorithm = rdata[2];
    uint8_t digest_type = rdata[3];

    if (dopt && !dopt->yaml && !dopt->show_crypto) {
        sink_printf(sink, "%u %u %u [omitted]", keytag, algorithm, digest_type);
        return;
    }

    if (dopt && !dopt->yaml && dopt->multiline) {
        sink_printf(sink, "%u %u %u (\n", keytag, algorithm, digest_type);
        sink_multiline_hex(sink, &rdata[4], rdlen - 4, dopt->split_width);
    } else {
        sink_printf(sink, "%u %u %u ", keytag, algorithm, digest_type);
        sink_split_hex(sink, &rdata[4], rdlen - 4, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
    }
}

KARIDNS_TOOL_FN void format_rrsig_time(uint32_t t, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    time_t tt = (time_t)t;
    struct tm tm_buf;
    gmtime_r(&tt, &tm_buf);
    strftime(out, out_cap, "%Y%m%d%H%M%S", &tm_buf);
}

KARIDNS_TOOL_FN void sink_nsec3_params(rdata_sink_t *sink, const uint8_t *rdata, size_t rdlen, bool with_hash, const display_opts_t *dopt) {
    if (rdlen < 5) { sink_printf(sink, "(malformed)"); return; }
    uint8_t hash_alg = rdata[0];
    uint8_t flags = rdata[1];
    uint16_t iterations = (rdata[2]<<8)|rdata[3];
    uint8_t salt_len = rdata[4];
    if ((size_t)(5 + salt_len) > rdlen) { sink_printf(sink, "(malformed)"); return; }
    char salt_hex[512] = "-";
    if (salt_len > 0) {
        size_t p2 = 0;
        for (int i = 0; i < salt_len; i++) p2 += snprintf(salt_hex + p2, sizeof(salt_hex) - p2, "%02X", rdata[5 + i]);
    }

    if (with_hash) { // NSEC3 specific
        if ((size_t)(5 + salt_len + 1) > rdlen) { sink_printf(sink, " (malformed)"); return; }
        size_t pos = 5 + salt_len;
        uint8_t hash_len = rdata[pos++];
        if (pos + hash_len > rdlen) { sink_printf(sink, " (malformed)"); return; }
        char hash_b32[128];
        dns_base32hex_encode(&rdata[pos], hash_len, hash_b32, sizeof(hash_b32));
        pos += hash_len;
        char types_buf[512];
        decode_type_bitmap(&rdata[pos], rdlen - pos, types_buf, sizeof(types_buf));
        if (dopt && !dopt->yaml && dopt->multiline) {
            sink_printf(sink, "%u %u %u %s (\n\t\t\t\t%s\n\t\t\t\t%s )", hash_alg, flags, iterations, salt_hex, hash_b32, types_buf);
        } else {
            sink_printf(sink, "%u %u %u %s %s%s%s", hash_alg, flags, iterations, salt_hex, hash_b32, types_buf[0] ? " " : "", types_buf);   /* (no blank before an empty bit map, as dig) */
        }
    } else {
        sink_printf(sink, "%u %u %u %s", hash_alg, flags, iterations, salt_hex);
    }
}

/* RFC 9460 section 7.1.1 / appendix A.1: the alpn-ids are a comma-separated list, a ',' or '\' inside an id escaped with '\', and that
 * list is then one character-string.  As dig 9.20 (BIND svcb_64.c, checked against dig 9.20.30): ',' -> "\\,", '\' -> "\\\\", '"' -> "\"",
 * a space, a control byte and every byte from 0x7f as \DDD (decimal), the rest as is. */
KARIDNS_TOOL_FN void sink_svcparam_alpn(rdata_sink_t *sink, const uint8_t *value, uint16_t value_len) {
    sink_printf(sink, "alpn=\"");
    size_t pos = 0;
    bool first = true;
    while (pos < value_len) {
        uint8_t len = value[pos++];
        if (pos + len > value_len) break;
        if (!first) sink_printf(sink, ",");
        for (size_t i = pos; i < pos + len; i++) {
            unsigned char c = value[i];
            if (c == ',') sink_printf(sink, "\\\\,");
            else if (c == '\\') sink_printf(sink, "\\\\\\\\");
            else if (c == '"') sink_printf(sink, "\\\"");
            else if (c > 0x20 && c < 0x7f) sink_printf(sink, "%c", c);
            else sink_printf(sink, "\\%03u", (unsigned)c);
        }
        pos += len;
        first = false;
    }
    sink_printf(sink, "\"");
}

KARIDNS_TOOL_FN void sink_svcparam_ipvXhint(rdata_sink_t *sink, const uint8_t *value, uint16_t value_len, bool is_v6) {
    /* RFC 9460 section 7.1/7.3: ipv4hint/ipv6hint values are comma-separated IP addresses, printed unquoted
     * (dig: "ipv4hint=192.0.2.1", not "ipv4hint=\"192.0.2.1\""). */
    sink_printf(sink, "%s=", is_v6 ? "ipv6hint" : "ipv4hint");
    size_t addr_size = is_v6 ? 16 : 4;
    size_t pos = 0;
    bool first = true;
    while (pos + addr_size <= value_len) {
        char buf[64];
        inet_ntop(is_v6 ? AF_INET6 : AF_INET, &value[pos], buf, sizeof(buf));
        if (!first) sink_printf(sink, ",");
        sink_printf(sink, "%s", buf);
        pos += addr_size;
        first = false;
    }
}

KARIDNS_TOOL_FN void sink_svcparams(rdata_sink_t *sink, const uint8_t *rdata, size_t offset, size_t rdlen) {
    while (offset + 4 <= rdlen) {
        uint16_t key = (rdata[offset]<<8)|rdata[offset+1];
        uint16_t vlen = (rdata[offset+2]<<8)|rdata[offset+3];
        offset += 4;
        if (offset + vlen > rdlen) break;
        sink_printf(sink, " ");
        const uint8_t *value = &rdata[offset];
        switch (key) {
            case 0: { // mandatory (RFC 9460 §8)
                sink_printf(sink, "mandatory=");
                for (size_t i = 0; i + 2 <= vlen; i += 2) {
                    uint16_t mkey = (value[i]<<8)|value[i+1];
                    const char *mk_name = (mkey == 1) ? "alpn" : (mkey == 2) ? "no-default-alpn" :
                                          (mkey == 3) ? "port" : (mkey == 4) ? "ipv4hint" :
                                          (mkey == 5) ? "ech" : (mkey == 6) ? "ipv6hint" : NULL;
                    if (mk_name) {
                        sink_printf(sink, "%s%s", (i > 0) ? "," : "", mk_name);
                    } else {
                        sink_printf(sink, "%skey%u", (i > 0) ? "," : "", mkey);
                    }
                }
                break;
            }
            case 1: sink_svcparam_alpn(sink, value, vlen); break;
            case 2: sink_printf(sink, "no-default-alpn"); break;
            case 3: { // port
                uint16_t port = (vlen>=2) ? ((value[0]<<8)|value[1]) : 0;
                sink_printf(sink, "port=%u", port);
                break;
            }
            case 4: sink_svcparam_ipvXhint(sink, value, vlen, false); break;
            case 5: { // ech: BIND generic_totext_in_svcb() writes base64 without quotes, and a key without a value as its name alone
                if (vlen == 0) {
                    sink_printf(sink, "ech");
                    break;
                }
                int n = 0;
                char *b64 = base64_encode_alloc(value, vlen, &n);
                if (b64) {
                    sink_printf(sink, "ech=%.*s", n, b64);
                    free(b64);
                }
                break;
            }
            case 6: sink_svcparam_ipvXhint(sink, value, vlen, true); break;
            case 7: // dohpath / key7 (RFC 9460 / RFC 9461 / RFC 9462)
            default: { // unknown / generic keyNNN (RFC 9460 §2.1 character-string value)
                /* dig 9.20 writes dohpath as key7 (it has the name only for reading) and a key without a value as the key alone */
                if (vlen == 0) {
                    sink_printf(sink, "key%u", key);
                    break;
                }
                sink_printf(sink, "key%u=\"", key);
                for (uint16_t i = 0; i < vlen; i++) {
                    if (value[i] == '"' || value[i] == '\\') {
                        sink_printf(sink, "\\%c", value[i]);
                    } else if (value[i] >= 32 && value[i] <= 126) {
                        sink_printf(sink, "%c", value[i]);
                    } else {
                        sink_printf(sink, "\\%03u", value[i]);
                    }
                }
                sink_printf(sink, "\"");
                break;
            }
        }
        offset += vlen;
    }
}

/* 表示用の名前展開。共有の正規形 (dns_label_to_text: '.' '\' と 0x21-0x7E 外だけをエスケープ) に加えて、
 * dig (BIND dns_name_totext) と同じく '"' '(' ')' ';' '@' '$' の前にも '\' を置く (X-14)。
 * 正規形は比較やハッシュに使うので変えず、表示する箇所だけがこれを使う。 */
int dag_expand_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *next, zone_arena_t *arena, char **out) {
    char canon[DNS_NAME_TEXT_SIZE];
    if (expand_wire_name_to_buffer(pkt, pkt_len, off, next, canon, sizeof(canon)) < 0) return -1;
    char disp[DNS_NAME_TEXT_SIZE];
    size_t w = 0;
    for (size_t i = 0; canon[i] != '\0'; i++) {
        if (w + 3 > sizeof(disp)) return -1;
        if (canon[i] == '\\') {
            /* 既存のエスケープ (\. \\ \DDD) はそのまま写す */
            size_t n = (canon[i + 1] >= '0' && canon[i + 1] <= '9') ? 4 : 2;
            if (w + n + 1 > sizeof(disp)) return -1;
            for (size_t k = 0; k < n && canon[i + k] != '\0'; k++) disp[w++] = canon[i + k];
            i += n - 1;
            continue;
        }
        if (strchr("\"();@$", canon[i])) disp[w++] = '\\';
        disp[w++] = canon[i];
    }
    disp[w] = '\0';
    char *dst = arena_alloc(arena, w + 1);
    if (!dst) return -1;
    memcpy(dst, disp, w + 1);
    if (out) *out = dst;
    return 0;
}

KARIDNS_TOOL_FN void format_rdata_common(const uint8_t *pkt, size_t pkt_len, uint16_t type,
                                size_t abs_offset, uint16_t rdlen,
                                rdata_sink_t *sink, const display_opts_t *dopt) {
    if (abs_offset + rdlen > pkt_len) {
        sink_printf(sink, "(truncated RDATA)");
        return;
    }
    if (dopt && dopt->force_unknown_format) {
        sink_generic_rdata(sink, &pkt[abs_offset], rdlen, dopt);
        return;
    }

    switch (type) {
        case 1: { // A
            if (g_dag_rdata_class == 3) {
                /* Chaosnet A (class CH, as BIND ch/a_1.c prints it): a domain name and a 16-bit address in octal */
                char *name = NULL; size_t next;
                if (rdlen >= 3 && dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &name) == 0 &&
                    next + 2 == abs_offset + rdlen) {
                    sink_printf(sink, "%s %o", name, (unsigned)((pkt[next] << 8) | pkt[next + 1]));
                    return;
                }
                break;
            }
            if (rdlen == 4) {
                sink_printf(sink, "%d.%d.%d.%d",
                            pkt[abs_offset], pkt[abs_offset+1], pkt[abs_offset+2], pkt[abs_offset+3]);
            } else {
                sink_printf(sink, "(malformed A, rdlen=%u)", rdlen);
            }
            return;
        }
        case 28: { // AAAA
            if (rdlen == 16) {
                if (dopt && !dopt->yaml && dopt->expandaaaa) {
                    for (int g = 0; g < 8; g++) {
                        uint16_t val = (pkt[abs_offset + g * 2] << 8) | pkt[abs_offset + g * 2 + 1];
                        sink_printf(sink, "%s%04x", (g > 0) ? ":" : "", val);
                    }
                } else {
                    char buf[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, &pkt[abs_offset], buf, sizeof(buf));
                    sink_printf(sink, "%s", buf);
                }
            } else {
                sink_printf(sink, "(malformed AAAA, rdlen=%u)", rdlen);
            }
            return;
        }
        case 2: case 3: case 4: case 5: case 7: case 8: case 9: case 12: case 23: case 39: { // NS, MD, MF, CNAME, MB, MG, MR, PTR, NSAP-PTR, DNAME
            char *name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &name) == 0 &&
                next <= abs_offset + rdlen) {
                sink_printf(sink, "%s", name);
            } else {
                sink_printf(sink, "(unparsable name)");
            }
            return;
        }
        case 15: { // MX
            if (rdlen < 3) { sink_printf(sink, "(malformed MX)"); return; }
            uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
            char *name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset + 2, &next, &g_dag_arena, &name) == 0 &&
                next <= abs_offset + rdlen) {
                sink_printf(sink, "%u %s", pref, name);
            } else {
                sink_printf(sink, "%u (unparsable name)", pref);
            }
            return;
        }
        case 6: { // SOA
            char *mname = NULL, *rname = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &mname) != 0) {
                sink_printf(sink, "(unparsable SOA)");
                return;
            }
            size_t after_mname = next;
            if (dag_expand_name(pkt, pkt_len, after_mname, &next, &g_dag_arena, &rname) != 0 ||
                next > abs_offset + rdlen) {
                sink_printf(sink, "(unparsable SOA)");
                return;
            }
            size_t nums_off = next;
            if (nums_off + 20 > pkt_len || nums_off + 20 > abs_offset + rdlen) {
                sink_printf(sink, "(truncated SOA)");
                return;
            }
            uint32_t serial  = ((uint32_t)pkt[nums_off]<<24)|((uint32_t)pkt[nums_off+1]<<16)|((uint32_t)pkt[nums_off+2]<<8)|pkt[nums_off+3];
            uint32_t refresh = ((uint32_t)pkt[nums_off+4]<<24)|((uint32_t)pkt[nums_off+5]<<16)|((uint32_t)pkt[nums_off+6]<<8)|pkt[nums_off+7];
            uint32_t retry   = ((uint32_t)pkt[nums_off+8]<<24)|((uint32_t)pkt[nums_off+9]<<16)|((uint32_t)pkt[nums_off+10]<<8)|pkt[nums_off+11];
            uint32_t expire  = ((uint32_t)pkt[nums_off+12]<<24)|((uint32_t)pkt[nums_off+13]<<16)|((uint32_t)pkt[nums_off+14]<<8)|pkt[nums_off+15];
            uint32_t minimum = ((uint32_t)pkt[nums_off+16]<<24)|((uint32_t)pkt[nums_off+17]<<16)|((uint32_t)pkt[nums_off+18]<<8)|pkt[nums_off+19];
            if (dopt && !dopt->yaml && dopt->multiline && dopt->rrcomments_set && !dopt->rrcomments) {
                /* dig +multiline +norrcomments: one value per line, ")" right after the last one */
                sink_printf(sink, "%s %s (\n\t\t\t\t%u\n\t\t\t\t%u\n\t\t\t\t%u\n\t\t\t\t%u\n\t\t\t\t%u)",
                            mname, rname, serial, refresh, retry, expire, minimum);
            } else if (dopt && !dopt->yaml && dopt->multiline) {
                char t_ref[32], t_ret[32], t_exp[32], t_min[32];
                format_time_comment(refresh, t_ref, sizeof(t_ref));
                format_time_comment(retry, t_ret, sizeof(t_ret));
                format_time_comment(expire, t_exp, sizeof(t_exp));
                format_time_comment(minimum, t_min, sizeof(t_min));
                /* X-40: BIND soa_6.c の "%-10lu ; " と同じ (値を 10 桁で左詰め) */
                sink_printf(sink, "%s %s (\n", mname, rname);
                sink_printf(sink, "\t\t\t\t%-10u ; serial\n", serial);
                sink_printf(sink, "\t\t\t\t%-10u ; refresh%s\n", refresh, t_ref);
                sink_printf(sink, "\t\t\t\t%-10u ; retry%s\n", retry, t_ret);
                sink_printf(sink, "\t\t\t\t%-10u ; expire%s\n", expire, t_exp);
                sink_printf(sink, "\t\t\t\t%-10u ; minimum%s\n", minimum, t_min);
                sink_printf(sink, "\t\t\t\t)");
            } else {
                sink_printf(sink, "%s %s %u %u %u %u %u", mname, rname, serial, refresh, retry, expire, minimum);
            }
            return;
        }
        case 56: // NINFO — display identical to TXT
        case 261: case 262: // RESINFO (RFC 9606), WALLET — display identical to TXT (BIND generic_totext_txt)
        case 16: case 99: case 258: { // TXT, SPF, AVC
            size_t p = abs_offset, end = abs_offset + rdlen;
            bool first = true;
            while (p < end) {
                uint8_t slen = pkt[p++];
                if (p + slen > end) break;
                if (!first) sink_printf(sink, " ");
                first = false;
                sink_char_string(sink, &pkt[p], slen);
                p += slen;
            }
            return;
        }
        case 11: { // WKS
            if (rdlen >= 5) {
                sink_printf(sink, "%d.%d.%d.%d %u",
                            pkt[abs_offset], pkt[abs_offset+1], pkt[abs_offset+2], pkt[abs_offset+3], pkt[abs_offset+4]);
                for (uint16_t i = 5; i < rdlen; i++) {
                    uint8_t b = pkt[abs_offset+i];
                    for (int bit = 0; bit < 8; bit++) {
                        if (b & (0x80 >> bit)) {
                            sink_printf(sink, " %d", (i - 5) * 8 + bit);
                        }
                    }
                }
                return;
            }
            break;
        }
        case 13: { // HINFO
            const uint8_t *cpu, *os;
            size_t cpu_len, os_len;
            const uint8_t *p = &pkt[abs_offset];
            const uint8_t *end = p + rdlen;
            p = next_char_string(p, end, &cpu, &cpu_len);
            if (p) p = next_char_string(p, end, &os, &os_len);
            if (p) {
                sink_char_string(sink, cpu, cpu_len);
                sink_printf(sink, " ");
                sink_char_string(sink, os, os_len);
                return;
            }
            break;
        }
        case 14: { // MINFO
            char *rmailbx = NULL, *emailbx = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &rmailbx) == 0 &&
                dag_expand_name(pkt, pkt_len, next, &next, &g_dag_arena, &emailbx) == 0 &&
                next <= abs_offset + rdlen) {
                sink_printf(sink, "%s %s", rmailbx, emailbx);
                return;
            }
            break;
        }
        case 40: { // SINK (draft-ietf-dnsind-kitchen-sink): meaning, coding, subcoding (1 octet each) + base64 data
            if (rdlen < 3) { sink_printf(sink, "(malformed SINK)"); return; }
            uint8_t meaning = pkt[abs_offset], coding = pkt[abs_offset + 1], subcoding = pkt[abs_offset + 2];
            int n = 0;
            char *b64 = base64_encode_alloc(&pkt[abs_offset + 3], rdlen - 3, &n);
            if (dopt && !dopt->yaml && dopt->multiline && b64 && n > 0) {
                sink_printf(sink, "%u %u %u (\n", meaning, coding, subcoding);
                sink_multiline_b64(sink, b64, n, dopt->split_width);
            } else {
                sink_printf(sink, "%u %u %u %s", meaning, coding, subcoding, (b64 && n > 0) ? b64 : "");
            }
            free(b64);
            return;
        }
        case 17: case 18: case 19: case 20: case 22: case 26: { // RP, AFSDB, X25, ISDN, NSAP, PX
            if (type == 17) { // RP
                char *mbox = NULL, *txt = NULL; size_t next;
                if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &mbox) == 0 &&
                    dag_expand_name(pkt, pkt_len, next, &next, &g_dag_arena, &txt) == 0 &&
                    next <= abs_offset + rdlen) {
                    sink_printf(sink, "%s %s", mbox, txt);
                    return;
                }
            } else if (type == 18) { // AFSDB
                if (rdlen >= 2) {
                    uint16_t sub = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                    char *name = NULL; size_t next;
                    if (dag_expand_name(pkt, pkt_len, abs_offset + 2, &next, &g_dag_arena, &name) == 0 &&
                        next <= abs_offset + rdlen) {
                        sink_printf(sink, "%u %s", sub, name);
                        return;
                    }
                }
            } else if (type == 19) { // X25
                const uint8_t *psdn; size_t psdn_len;
                const uint8_t *p = &pkt[abs_offset];
                const uint8_t *end = p + rdlen;
                p = next_char_string(p, end, &psdn, &psdn_len);
                if (p) {
                    sink_char_string(sink, psdn, psdn_len);
                    return;
                }
            } else if (type == 20) { // ISDN
                const uint8_t *isdn_addr, *sub_addr; size_t isdn_len, sub_len;
                const uint8_t *p = &pkt[abs_offset];
                const uint8_t *end = p + rdlen;
                p = next_char_string(p, end, &isdn_addr, &isdn_len);
                if (p) {
                    if (p < end) {
                        p = next_char_string(p, end, &sub_addr, &sub_len);
                        if (p) {
                            sink_char_string(sink, isdn_addr, isdn_len);
                            sink_printf(sink, " ");
                            sink_char_string(sink, sub_addr, sub_len);
                            return;
                        }
                    } else {
                        sink_char_string(sink, isdn_addr, isdn_len);
                        return;
                    }
                }
            } else if (type == 22) { // NSAP
                sink_printf(sink, "0x");
                for (size_t i = 0; i < rdlen; i++) sink_printf(sink, "%02x", pkt[abs_offset + i]);
                return;
            } else if (type == 26) { // PX
                if (rdlen >= 2) {
                    uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
                    char *map822 = NULL, *mapx400 = NULL; size_t next;
                    if (dag_expand_name(pkt, pkt_len, abs_offset + 2, &next, &g_dag_arena, &map822) == 0 &&
                        dag_expand_name(pkt, pkt_len, next, &next, &g_dag_arena, &mapx400) == 0 &&
                        next <= abs_offset + rdlen) {
                        sink_printf(sink, "%u %s %s", pref, map822, mapx400);
                        return;
                    }
                }
            }
            break;
        }
        case 21: case 36: case 107: { // RT / KX / LP
            if (rdlen >= 2) {
                uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
                char *name = NULL; size_t next;
                if (dag_expand_name(pkt, pkt_len, abs_offset + 2, &next, &g_dag_arena, &name) == 0 &&
                    next <= abs_offset + rdlen) {
                    sink_printf(sink, "%u %s", pref, name);
                    return;
                }
            }
            break;
        }
        case 27: { // GPOS
            const uint8_t *p = &pkt[abs_offset], *end = p + rdlen;
            const uint8_t *lat, *lon, *alt; size_t lat_len, lon_len, alt_len;
            p = next_char_string(p, end, &lat, &lat_len);
            if (p) p = next_char_string(p, end, &lon, &lon_len);
            if (p) p = next_char_string(p, end, &alt, &alt_len);
            if (p) {
                sink_char_string(sink, lat, lat_len); sink_printf(sink, " ");
                sink_char_string(sink, lon, lon_len); sink_printf(sink, " ");
                sink_char_string(sink, alt, alt_len);
                return;
            }
            break;
        }
        case 29: { // LOC
            if (rdlen == 16 && pkt[abs_offset] == 0) {
                uint8_t size_b = pkt[abs_offset + 1], hp_b = pkt[abs_offset + 2], vp_b = pkt[abs_offset + 3];
                uint32_t lat_wire = ((uint32_t)pkt[abs_offset + 4]<<24)|((uint32_t)pkt[abs_offset + 5]<<16)|((uint32_t)pkt[abs_offset + 6]<<8)|pkt[abs_offset + 7];
                uint32_t lon_wire = ((uint32_t)pkt[abs_offset + 8]<<24)|((uint32_t)pkt[abs_offset + 9]<<16)|((uint32_t)pkt[abs_offset + 10]<<8)|pkt[abs_offset + 11];
                uint32_t alt_wire = ((uint32_t)pkt[abs_offset + 12]<<24)|((uint32_t)pkt[abs_offset + 13]<<16)|((uint32_t)pkt[abs_offset + 14]<<8)|pkt[abs_offset + 15];
                double alt_m = ((int64_t)alt_wire - 10000000LL) / 100.0;
                char lat_buf[64], lon_buf[64];
                loc_format_coord(lat_wire, true, lat_buf, sizeof(lat_buf));
                loc_format_coord(lon_wire, false, lon_buf, sizeof(lon_buf));
                char s_buf[32], hp_buf[32], vp_buf[32];
                format_loc_prec(loc_decode_precsize(size_b), s_buf, sizeof(s_buf));
                format_loc_prec(loc_decode_precsize(hp_b), hp_buf, sizeof(hp_buf));
                format_loc_prec(loc_decode_precsize(vp_b), vp_buf, sizeof(vp_buf));
                sink_printf(sink, "%s %s %.2fm %s %s %s", lat_buf, lon_buf, alt_m, s_buf, hp_buf, vp_buf);
                return;
            }
            break;
        }
        case 33: { // SRV
            if (rdlen >= 6) {
                uint16_t prio = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                uint16_t weight = (pkt[abs_offset+2]<<8)|pkt[abs_offset+3];
                uint16_t port = (pkt[abs_offset+4]<<8)|pkt[abs_offset+5];
                char *name = NULL; size_t next;
                if (dag_expand_name(pkt, pkt_len, abs_offset + 6, &next, &g_dag_arena, &name) == 0 &&
                    next <= abs_offset + rdlen) {
                    sink_printf(sink, "%u %u %u %s", prio, weight, port, name);
                    return;
                }
            }
            break;
        }
        case 35: { // NAPTR
            if (rdlen >= 4) {
                uint16_t order = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
                uint16_t pref = (pkt[abs_offset + 2] << 8) | pkt[abs_offset + 3];
                const uint8_t *flags, *svcs, *regexp; size_t flags_len, svcs_len, regexp_len;
                const uint8_t *p = &pkt[abs_offset + 4];
                const uint8_t *end = &pkt[abs_offset + rdlen];
                p = next_char_string(p, end, &flags, &flags_len);
                if (p) p = next_char_string(p, end, &svcs, &svcs_len);
                if (p) p = next_char_string(p, end, &regexp, &regexp_len);
                if (p) {
                    char *repl = NULL; size_t next;
                    if (dag_expand_name(pkt, pkt_len, p - pkt, &next, &g_dag_arena, &repl) == 0 &&
                        next <= abs_offset + rdlen) {
                        sink_printf(sink, "%u %u ", order, pref);
                        sink_char_string(sink, flags, flags_len); sink_printf(sink, " ");
                        sink_char_string(sink, svcs, svcs_len); sink_printf(sink, " ");
                        sink_char_string(sink, regexp, regexp_len);   /* a "\\1" back-reference is shown as "\\\\1" (re-readable) */
                        sink_printf(sink, " %s", repl);
                        return;
                    }
                }
            }
            break;
        }
        case 37: { // CERT
            if (rdlen >= 5) {
                uint16_t ctype = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
                uint16_t keytag = (pkt[abs_offset + 2] << 8) | pkt[abs_offset + 3];
                uint8_t alg = pkt[abs_offset + 4];
                char cbuf[32];
                const char *cname = cert_type_name(ctype, cbuf, sizeof(cbuf));
                char abuf[8];
                const char *aname = dns_secalg_mnemonic(alg);   /* dig writes the algorithm by name (RFC 4398 2.2) */
                if (!aname) {
                    snprintf(abuf, sizeof(abuf), "%u", alg);
                    aname = abuf;
                }
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_printf(sink, "%s %u %s (\n", cname, keytag, aname);
                    if (rdlen > 5) {
                        int n = 0;
                        char *b64 = base64_encode_alloc(&pkt[abs_offset + 5], rdlen - 5, &n);
                        if (b64) {
                            sink_multiline_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                            free(b64);
                        } else {
                            sink_printf(sink, "\t\t\t\t)");
                        }
                    } else {
                        sink_printf(sink, "\t\t\t\t)");
                    }
                } else {
                    sink_printf(sink, "%s %u %s", cname, keytag, aname);
                    if (rdlen > 5) {
                        int n = 0;
                        char *b64 = base64_encode_alloc(&pkt[abs_offset + 5], rdlen - 5, &n);
                        if (b64) {
                            sink_printf(sink, " ");
                            sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                            free(b64);
                        }
                    }
                }
                return;
            }
            break;
        }
        case 42: { // APL
            size_t p = 0;
            bool first = true;
            while (p + 4 <= rdlen) {
                uint16_t afi = (pkt[abs_offset + p]<<8)|pkt[abs_offset + p + 1];
                uint8_t prefix = pkt[abs_offset + p + 2];
                uint8_t n_len = pkt[abs_offset + p + 3];
                bool negate = (n_len & 0x80) != 0;
                uint8_t afdlength = n_len & 0x7F;
                p += 4;
                if (p + afdlength > rdlen) break;

                uint8_t max_len = (afi == 1) ? 4 : (afi == 2) ? 16 : 0;
                bool afd_invalid = (max_len == 0 || afdlength > max_len);
                uint8_t addr[16] = {0};
                size_t copy_len = (afdlength > sizeof(addr)) ? sizeof(addr) : afdlength;
                memcpy(addr, &pkt[abs_offset + p], copy_len);
                p += afdlength;

                if (afd_invalid) {
                    if (!first) sink_printf(sink, " ");
                    sink_printf(sink, "[APL afdlength=%u invalid for AFI=%u]", afdlength, afi);
                    first = false;
                    continue;
                }

                char addr_str[64] = "?";
                if (afi == 1) inet_ntop(AF_INET, addr, addr_str, sizeof(addr_str));
                else if (afi == 2) inet_ntop(AF_INET6, addr, addr_str, sizeof(addr_str));
                if (!first) sink_printf(sink, " ");
                first = false;
                sink_printf(sink, "%s%u:%s/%u", negate ? "!" : "", afi, addr_str, prefix);
            }
            return;
        }
        case 44: { // SSHFP
            if (rdlen >= 2) {
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_printf(sink, "%u %u (\n", pkt[abs_offset], pkt[abs_offset + 1]);
                    sink_multiline_hex(sink, &pkt[abs_offset + 2], rdlen - 2, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                } else {
                    sink_printf(sink, "%u %u ", pkt[abs_offset], pkt[abs_offset + 1]);
                    sink_split_hex(sink, &pkt[abs_offset + 2], rdlen - 2, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                }
                return;
            }
            break;
        }
        case 45: { // IPSECKEY
            if (rdlen >= 3) {
                uint8_t prec = pkt[abs_offset];
                uint8_t gw_type = pkt[abs_offset + 1];
                uint8_t alg = pkt[abs_offset + 2];
                char gw_buf[256] = ".";
                const uint8_t *p = &pkt[abs_offset + 3];
                const uint8_t *end = &pkt[abs_offset + rdlen];
                if (gw_type == 0) {
                    snprintf(gw_buf, sizeof(gw_buf), ".");
                } else if (gw_type == 1) {
                    if (p + 4 <= end) {
                        snprintf(gw_buf, sizeof(gw_buf), "%d.%d.%d.%d", p[0], p[1], p[2], p[3]);
                        p += 4;
                    }
                } else if (gw_type == 2) {
                    if (p + 16 <= end) {
                        inet_ntop(AF_INET6, p, gw_buf, sizeof(gw_buf));
                        p += 16;
                    }
                } else if (gw_type == 3) {
                    char *gw = NULL; size_t next;
                    if (dag_expand_name(pkt, pkt_len, p - pkt, &next, &g_dag_arena, &gw) == 0 &&
                        next <= abs_offset + rdlen) {
                        snprintf(gw_buf, sizeof(gw_buf), "%s", gw);
                        p = &pkt[next];
                    }
                }
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_printf(sink, "( %u %u %u %s\n", prec, gw_type, alg, gw_buf);
                    if (p < end) {
                        int n = 0;
                        char *b64 = base64_encode_alloc(p, end - p, &n);
                        if (b64) {
                            sink_multiline_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                            free(b64);
                        } else {
                            sink_printf(sink, "\t\t\t\t)");
                        }
                    } else {
                        sink_printf(sink, "\t\t\t\t)");
                    }
                } else {
                    sink_printf(sink, "%u %u %u %s", prec, gw_type, alg, gw_buf);
                    if (p < end) {
                        int n = 0;
                        char *b64 = base64_encode_alloc(p, end - p, &n);
                        if (b64) {
                            sink_printf(sink, " ");
                            sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                            free(b64);
                        }
                    }
                }
                return;
            }
            break;
        }
        case 49: { // DHCID
            if (rdlen > 0) {
                int n = 0;
                char *b64 = base64_encode_alloc(&pkt[abs_offset], rdlen, &n);
                if (b64) {
                    if (dopt && !dopt->yaml && dopt->multiline) {
                        sink_multiline_b64_paren(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                        if (rdlen >= 3) {
                            uint16_t id_type = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                            uint8_t d_type = pkt[abs_offset+2];
                            sink_printf(sink, " ; %u %u %u", id_type, d_type, (unsigned int)(rdlen - 3));
                        }
                    } else {
                        sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                    }
                    free(b64);
                }
                return;
            }
            break;
        }
        case 61: { // OPENPGPKEY
            if (rdlen > 0) {
                int n = 0;
                char *b64 = base64_encode_alloc(&pkt[abs_offset], rdlen, &n);
                if (b64) {
                    if (dopt && !dopt->yaml && dopt->multiline) {
                        sink_multiline_b64_paren(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                    } else {
                        sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                    }
                    free(b64);
                }
                return;
            }
            break;
        }
        case 51: { // NSEC3PARAM
            sink_nsec3_params(sink, &pkt[abs_offset], rdlen, false, dopt);
            return;
        }
        case 50: { // NSEC3
            sink_nsec3_params(sink, &pkt[abs_offset], rdlen, true, dopt);
            return;
        }
        case 52: case 53: { // TLSA / SMIMEA
            if (rdlen >= 3) {
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_printf(sink, "%u %u %u (\n", pkt[abs_offset], pkt[abs_offset + 1], pkt[abs_offset + 2]);
                    sink_multiline_hex(sink, &pkt[abs_offset + 3], rdlen - 3, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                } else {
                    sink_printf(sink, "%u %u %u ", pkt[abs_offset], pkt[abs_offset + 1], pkt[abs_offset + 2]);
                    sink_split_hex(sink, &pkt[abs_offset + 3], rdlen - 3, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                }
                return;
            }
            break;
        }
        case 55: { // HIP
            if (rdlen >= 4) {
                uint8_t hit_len = pkt[abs_offset];
                uint8_t pk_algorithm = pkt[abs_offset+1];
                uint16_t pk_len = (pkt[abs_offset+2]<<8)|pkt[abs_offset+3];
                size_t p_off = 4;
                if (p_off + hit_len + pk_len <= rdlen) {
                    char hit_hex[512] = "";
                    size_t hp = 0;
                    for (int i = 0; i < hit_len && hp + 2 < sizeof(hit_hex); i++) {
                        hp += snprintf(hit_hex + hp, sizeof(hit_hex) - hp, "%02X", pkt[abs_offset + p_off + i]);
                    }
                    p_off += hit_len;

                    int n = 0;
                    char *b64 = base64_encode_alloc(&pkt[abs_offset + p_off], pk_len, &n);
                    if (b64) {
                        p_off += pk_len;
                        if (dopt && !dopt->yaml && dopt->multiline) {
                            sink_printf(sink, "( %u %s\n\t\t\t\t%.*s", pk_algorithm, hit_hex, n, b64);
                            while (p_off < rdlen) {
                                char *rvs_name = NULL; size_t next;
                                if (dag_expand_name(pkt, pkt_len, abs_offset + p_off, &next, &g_dag_arena, &rvs_name) != 0 ||
                                    next > abs_offset + rdlen) break;
                                sink_printf(sink, "\n\t\t\t\t%s", rvs_name ? rvs_name : ".");
                                p_off = next - abs_offset;
                            }
                            sink_printf(sink, " )");
                        } else {
                            sink_printf(sink, "%u %s %.*s", pk_algorithm, hit_hex, n, b64);
                            while (p_off < rdlen) {
                                char *rvs_name = NULL; size_t next;
                                if (dag_expand_name(pkt, pkt_len, abs_offset + p_off, &next, &g_dag_arena, &rvs_name) != 0 ||
                                    next > abs_offset + rdlen) break;
                                sink_printf(sink, " %s", rvs_name ? rvs_name : ".");
                                p_off = next - abs_offset;
                            }
                        }
                        free(b64);
                        return;
                    }
                }
            }
            break;
        }
        case 64: case 65: { // SVCB / HTTPS
            if (rdlen >= 2) {
                uint16_t priority = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                char target[256]; size_t next;
                if (extract_wire_name_to_buffer(pkt, pkt_len, abs_offset + 2, &next, target, sizeof(target)) == 0 &&
                    next >= abs_offset + 2 && next <= abs_offset + rdlen) {
                    sink_printf(sink, "%u %s", priority, (target[0] == '\0' || strcmp(target, ".") == 0) ? "." : target);
                    sink_svcparams(sink, &pkt[abs_offset], next - abs_offset, rdlen);
                    return;
                }
            }
            break;
        }
        case DNS_TYPE_DELEGPARAM: case DNS_TYPE_DELEG: { // draft-ietf-deleg-13 3
            char *t = dns_deleg_text_dup(&pkt[abs_offset], rdlen);
            if (t) {
                sink_printf(sink, "%s", t);
                free(t);
                return;
            }
            break;
        }
        case 66: { // DSYNC (RFC 9859)
            if (rdlen >= 5) {
                uint16_t target_type = (pkt[abs_offset] << 8) | pkt[abs_offset + 1];
                uint8_t scheme = pkt[abs_offset + 2];
                uint16_t port = (pkt[abs_offset + 3] << 8) | pkt[abs_offset + 4];
                char *target = NULL; size_t next;
                if (dag_expand_name(pkt, pkt_len, abs_offset + 5, &next, &g_dag_arena, &target) == 0 &&
                    next <= abs_offset + rdlen) {
                    char tbuf[32];
                    const char *tname = format_type_name(target_type, tbuf, sizeof(tbuf));
                    if (scheme == 1) {
                        sink_printf(sink, "%s NOTIFY %u %s", tname, port, target);
                    } else {
                        sink_printf(sink, "%s %u %u %s", tname, scheme, port, target);
                    }
                    return;
                }
            }
            break;
        }
        case 256: { // URI
            if (rdlen >= 4) {
                uint16_t prio = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                uint16_t weight = (pkt[abs_offset+2]<<8)|pkt[abs_offset+3];
                /* RFC 7553 section 4.5: the target is one character-string (escaped as dig 9.20: '"' '\', \DDD) */
                sink_printf(sink, "%u %u ", prio, weight);
                sink_char_string(sink, &pkt[abs_offset + 4], rdlen - 4);
                return;
            }
            break;
        }
        case 24: case 46: { // SIG, RRSIG
            if (rdlen >= 18) {
                uint16_t cov = (pkt[abs_offset]<<8)|pkt[abs_offset+1];
                uint8_t alg = pkt[abs_offset+2];
                uint8_t labels = pkt[abs_offset+3];
                uint32_t orig_ttl = ((uint32_t)pkt[abs_offset+4]<<24)|((uint32_t)pkt[abs_offset+5]<<16)|((uint32_t)pkt[abs_offset+6]<<8)|pkt[abs_offset+7];
                uint32_t exp = ((uint32_t)pkt[abs_offset+8]<<24)|((uint32_t)pkt[abs_offset+9]<<16)|((uint32_t)pkt[abs_offset+10]<<8)|pkt[abs_offset+11];
                uint32_t incep = ((uint32_t)pkt[abs_offset+12]<<24)|((uint32_t)pkt[abs_offset+13]<<16)|((uint32_t)pkt[abs_offset+14]<<8)|pkt[abs_offset+15];
                uint16_t keytag = (pkt[abs_offset+16]<<8)|pkt[abs_offset+17];
                char *signer = NULL; size_t next;
                if (dag_expand_name(pkt, pkt_len, abs_offset + 18, &next, &g_dag_arena, &signer) == 0 &&
                    next <= abs_offset + rdlen) {
                    char cov_buf[32];
                    const char *cov_str = format_type_name(cov, cov_buf, sizeof(cov_buf));
                    if (cov == 0 || strncmp(cov_str, "TYPE", 4) == 0) {   /* a type without a name: BIND totext_rrsig() "TYPE%u", totext_sig() "%u" */
                        snprintf(cov_buf, sizeof(cov_buf), type == 46 ? "TYPE%u" : "%u", (unsigned)cov);
                        cov_str = cov_buf;
                    }
                    char exp_buf[32], incep_buf[32];
                    format_rrsig_time(exp, exp_buf, sizeof(exp_buf));
                    format_rrsig_time(incep, incep_buf, sizeof(incep_buf));
                    if (dopt && !dopt->yaml && !dopt->show_crypto) {
                        sink_printf(sink, "%s %u %u %u %s %s %u %s [ ... ]",
                                    cov_str,
                                    alg, labels, orig_ttl, exp_buf, incep_buf, keytag, signer);
                        return;
                    }
                    int n = 0;
                    char *b64 = (next < abs_offset + rdlen) ? base64_encode_alloc(&pkt[next], abs_offset + rdlen - next, &n) : NULL;
                    if (dopt && !dopt->yaml && dopt->multiline && type == 24) {
                        /* dig (BIND sig_24.c) breaks SIG after the expiration, RRSIG after the original TTL */
                        sink_printf(sink, "%s %u %u %u %s (\n\t\t\t\t%s %u %s\n",
                                    cov_str,
                                    alg, labels, orig_ttl, exp_buf, incep_buf, keytag, signer);
                        if (b64) {
                            sink_multiline_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                            free(b64);
                        } else {
                            sink_printf(sink, "\t\t\t\t)");
                        }
                    } else if (dopt && !dopt->yaml && dopt->multiline) {
                        sink_printf(sink, "%s %u %u %u (\n\t\t\t\t%s %s %u %s\n",
                                    cov_str,
                                    alg, labels, orig_ttl, exp_buf, incep_buf, keytag, signer);
                        if (b64) {
                            sink_multiline_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 44);
                            free(b64);
                        } else {
                            sink_printf(sink, "\t\t\t\t)");
                        }
                    } else {
                        sink_printf(sink, "%s %u %u %u %s %s %u %s",
                                    cov_str,
                                    alg, labels, orig_ttl, exp_buf, incep_buf, keytag, signer);
                        if (b64) {
                            sink_printf(sink, " ");
                            sink_split_b64(sink, b64, n, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                            free(b64);
                        }
                    }
                    return;
                }
            }
            break;
        }
        case 57: // RKEY — display identical to DNSKEY/KEY
        case 25: case 48: case 60: { // KEY, DNSKEY, CDNSKEY
            /* KEY of the key type "no key" (flags bits 0-1 both set, RFC 2535 3.1.2, rdlen == 4): dig 9.20 writes flags, protocol and algorithm only,
             * in every style (BIND generic_key_nokey(): KEY only, not DNSKEY / CDNSKEY / RKEY; rdlen > 4 is malformed and not silently stripped) */
            if (type == 25 && rdlen == 4 && (pkt[abs_offset] & 0xC0) == 0xC0) {
                sink_printf(sink, "%u %u %u", (unsigned)((pkt[abs_offset] << 8) | pkt[abs_offset + 1]), pkt[abs_offset + 2], pkt[abs_offset + 3]);
                return;
            }
            sink_dnskey_like(sink, &pkt[abs_offset], rdlen, dopt, type == 48 || type == 60);
            return;
        }
        case 43: case 59: case 32768: case 32769: { // DS, CDS, TA, DLV
            sink_ds_like(sink, &pkt[abs_offset], rdlen, dopt);
            return;
        }
        case 47: { // NSEC
            char *next_name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &next_name) == 0 &&
                next <= abs_offset + rdlen) {
                char types_buf[512];
                decode_type_bitmap(&pkt[next], abs_offset + rdlen - next, types_buf, sizeof(types_buf));
                sink_printf(sink, "%s%s%s", next_name, types_buf[0] ? " " : "", types_buf);
                return;
            }
            break;
        }
        case 62: { // CSYNC (RFC 7477)
            if (rdlen >= 6) {
                uint32_t serial = ((uint32_t)pkt[abs_offset]<<24)|((uint32_t)pkt[abs_offset+1]<<16)|((uint32_t)pkt[abs_offset+2]<<8)|pkt[abs_offset+3];
                uint16_t flags = (pkt[abs_offset+4]<<8)|pkt[abs_offset+5];
                char types_buf[512];
                decode_type_bitmap(&pkt[abs_offset+6], rdlen - 6, types_buf, sizeof(types_buf));
                sink_printf(sink, "%u %u%s%s", serial, flags, types_buf[0] ? " " : "", types_buf);   /* RFC 7477 2.1.1: the bit map may be empty */
                return;
            }
            break;
        }
        case 63: { // ZONEMD (RFC 8976)
            if (rdlen >= 6) {
                uint32_t serial = ((uint32_t)pkt[abs_offset]<<24)|((uint32_t)pkt[abs_offset+1]<<16)|((uint32_t)pkt[abs_offset+2]<<8)|pkt[abs_offset+3];
                uint8_t scheme = pkt[abs_offset+4];
                uint8_t hash_alg = pkt[abs_offset+5];
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_printf(sink, "%u %u %u (\n", serial, scheme, hash_alg);
                    sink_multiline_hex(sink, &pkt[abs_offset+6], rdlen - 6, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                } else {
                    sink_printf(sink, "%u %u %u ", serial, scheme, hash_alg);
                    sink_split_hex(sink, &pkt[abs_offset+6], rdlen - 6, (dopt && dopt->split_width > 0) ? dopt->split_width : 0);
                }
                return;
            }
            break;
        }
        case 250: { // TSIG
            char *alg_name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &next, &g_dag_arena, &alg_name) == 0 &&
                next + 6 <= abs_offset + rdlen) {
                uint64_t time_signed = ((uint64_t)pkt[next]<<40)|((uint64_t)pkt[next+1]<<32)|((uint64_t)pkt[next+2]<<24)|
                                       ((uint64_t)pkt[next+3]<<16)|((uint64_t)pkt[next+4]<<8)|pkt[next+5];
                next += 6;
                if (next + 2 <= abs_offset + rdlen) {
                    uint16_t fudge = (pkt[next]<<8)|pkt[next+1];
                    next += 2;
                    if (next + 2 <= abs_offset + rdlen) {
                        uint16_t mac_size = (pkt[next]<<8)|pkt[next+1];
                        next += 2;
                        if (next + mac_size + 6 <= abs_offset + rdlen) {
                            const uint8_t *mac_bytes = &pkt[next];
                            next += mac_size;
                            uint16_t orig_id = (pkt[next]<<8)|pkt[next+1];
                            uint16_t err = (pkt[next+2]<<8)|pkt[next+3];
                            uint16_t other_len = (pkt[next+4]<<8)|pkt[next+5];
                            next += 6;
                            if (next + other_len <= abs_offset + rdlen) {
                                int n = 0;
                                char *b64 = (mac_size > 0) ? base64_encode_alloc(mac_bytes, mac_size, &n) : NULL;
                                if (dopt && !dopt->yaml && dopt->multiline) {
                                    sink_printf(sink, "%s %llu %u %u (\n\t\t\t\t%.*s ) %u %s %u",
                                                alg_name, (unsigned long long)time_signed, fudge, mac_size,
                                                n, b64 ? b64 : "",
                                                orig_id, tsig_rcode_name(err), other_len);
                                    /* dig (BIND) always puts a space after Other Len, then the Other Data in hex */
                                    sink_printf(sink, " ");
                                    if (other_len > 0) {
                                        sink_split_hex(sink, &pkt[next], other_len, 0);
                                    }
                                } else {
                                    sink_printf(sink, "%s %llu %u %u%s%.*s %u %s %u",
                                                alg_name, (unsigned long long)time_signed, fudge, mac_size,
                                                n > 0 ? " " : "", n, b64 ? b64 : "",
                                                orig_id, tsig_rcode_name(err), other_len);
                                    /* dig (BIND) always puts a space after Other Len, then the Other Data in hex */
                                    sink_printf(sink, " ");
                                    if (other_len > 0) {
                                        sink_split_hex(sink, &pkt[next], other_len, 0);
                                    }
                                }
                                if (b64) free(b64);
                                return;
                            }
                        }
                    }
                }
            }
            break;
        }
        case 257: { // CAA (RFC 8659)
            if (rdlen >= 2) {
                uint8_t flags = pkt[abs_offset];
                uint8_t tag_len = pkt[abs_offset + 1];
                /* RFC 8659 section 4.1: the tag is at least one octet of ASCII letters and digits only.  BIND refuses another tag
                 * (dig 9.20: FORMERR); here such RDATA is shown in the generic form below, so no byte of it reaches the output raw. */
                bool tag_ok = tag_len > 0 && 2 + tag_len <= rdlen;
                for (uint8_t i = 0; tag_ok && i < tag_len; i++) {
                    uint8_t c = pkt[abs_offset + 2 + i];   /* (ASCII only: not isalnum(), which follows the locale) */
                    tag_ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
                }
                if (tag_ok) {
                    sink_printf(sink, "%u %.*s ", flags, tag_len, &pkt[abs_offset + 2]);
                    sink_char_string(sink, &pkt[abs_offset + 2 + tag_len], rdlen - 2 - tag_len);
                    return;
                }
            }
            break;
        }
        case 108: { // EUI48
            if (rdlen == 6) {
                sink_printf(sink, "%02x-%02x-%02x-%02x-%02x-%02x",
                            pkt[abs_offset], pkt[abs_offset+1], pkt[abs_offset+2],
                            pkt[abs_offset+3], pkt[abs_offset+4], pkt[abs_offset+5]);
                return;
            }
            break;
        }
        case 109: { // EUI64
            if (rdlen == 8) {
                sink_printf(sink, "%02x-%02x-%02x-%02x-%02x-%02x-%02x-%02x",
                            pkt[abs_offset], pkt[abs_offset+1], pkt[abs_offset+2],
                            pkt[abs_offset+3], pkt[abs_offset+4], pkt[abs_offset+5],
                            pkt[abs_offset+6], pkt[abs_offset+7]);
                return;
            }
            break;
        }
        case 104: { // NID
            if (rdlen == 10) {
                uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset+1];
                /* RFC 6742 2.3 / RFC 5952: the identifier is printed like an IPv6 address's low 64 bits -
                 * four ':'-separated hex groups WITHOUT leading zeros (dig: 14:4f01:0:1, not 000e:4f01:0000:0001). */
                sink_printf(sink, "%u %x:%x:%x:%x", pref,
                            ((unsigned)pkt[abs_offset+2] << 8) | pkt[abs_offset+3],
                            ((unsigned)pkt[abs_offset+4] << 8) | pkt[abs_offset+5],
                            ((unsigned)pkt[abs_offset+6] << 8) | pkt[abs_offset+7],
                            ((unsigned)pkt[abs_offset+8] << 8) | pkt[abs_offset+9]);
                return;
            }
            break;
        }
        case 105: { // L32
            if (rdlen == 6) {
                uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset+1];
                sink_printf(sink, "%u %d.%d.%d.%d", pref,
                            pkt[abs_offset+2], pkt[abs_offset+3], pkt[abs_offset+4], pkt[abs_offset+5]);
                return;
            }
            break;
        }
        case 106: { // L64
            if (rdlen == 10) {
                uint16_t pref = (pkt[abs_offset] << 8) | pkt[abs_offset+1];
                /* RFC 6742 2.4 / RFC 5952: same hextet-group-without-leading-zeros convention as NID above. */
                sink_printf(sink, "%u %x:%x:%x:%x", pref,
                            ((unsigned)pkt[abs_offset+2] << 8) | pkt[abs_offset+3],
                            ((unsigned)pkt[abs_offset+4] << 8) | pkt[abs_offset+5],
                            ((unsigned)pkt[abs_offset+6] << 8) | pkt[abs_offset+7],
                            ((unsigned)pkt[abs_offset+8] << 8) | pkt[abs_offset+9]);
                return;
            }
            break;
        }
        case 260: { // AMTRELAY
            if (rdlen >= 1) {
                /* RFC 8777 section 4.1: octet 0 = Precedence (all 8 bits); octet 1 = D bit (MSB) | Relay Type (7 bits) */
                uint8_t prec = pkt[abs_offset];
                if (rdlen < 2) {
                    sink_printf(sink, "%u 0 0 .", prec);
                    return;
                }
                uint8_t d_opt = (pkt[abs_offset + 1] & 0x80) != 0;
                uint8_t relay_type = pkt[abs_offset + 1] & 0x7F;
                if (relay_type > 3) break;               /* BIND totext_amtrelay(): not implemented, the RDATA is written as "\#" (dig 9.20.30) */
                const uint8_t *p = &pkt[abs_offset + 2];
                const uint8_t *end = &pkt[abs_offset + rdlen];
                sink_printf(sink, "%u %u %u ", prec, d_opt, relay_type);
                if (relay_type == 0) {
                    sink_printf(sink, ".");
                    return;
                } else if (relay_type == 1) {
                    if (p + 4 <= end) {
                        sink_printf(sink, "%d.%d.%d.%d", p[0], p[1], p[2], p[3]);
                        return;
                    }
                } else if (relay_type == 2) {
                    if (p + 16 <= end) {
                        char buf[INET6_ADDRSTRLEN];
                        inet_ntop(AF_INET6, p, buf, sizeof(buf));
                        sink_printf(sink, "%s", buf);
                        return;
                    }
                } else if (relay_type == 3) {
                    char *gw = NULL; size_t next;
                    if (dag_expand_name(pkt, pkt_len, p - pkt, &next, &g_dag_arena, &gw) == 0 &&
                        next <= abs_offset + rdlen) {
                        sink_printf(sink, "%s", gw);
                        return;
                    }
                }
            }
            break;
        }
        case 30: { // NXT (RFC 2535 §5.1): Next Domain Name + simple type bitmap
            // 名前部分 (非圧縮ドメイン名)
            char *nxt_name = NULL;
            size_t name_end;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &name_end, &g_dag_arena, &nxt_name) != 0 ||
                name_end > abs_offset + rdlen) {
                sink_printf(sink, "(malformed NXT)");
                return;
            }
            sink_printf(sink, "%s", nxt_name ? nxt_name : ".");
            // タイプビットマップ: ビット n = タイプ n (RFC 2535 §5.2 シンプル形式)
            size_t boff = name_end;
            size_t bend = abs_offset + rdlen;
            for (size_t i = boff; i < bend; i++) {
                uint8_t byte = pkt[i];
                for (int bit = 7; bit >= 0; bit--) {
                    if (byte & (1u << bit)) {
                        uint16_t tc = (uint16_t)((i - boff) * 8 + (7 - bit));
                        if (tc == 0) continue;
                        char tbuf[32];
                        sink_printf(sink, " %s", format_type_name(tc, tbuf, sizeof(tbuf)));
                    }
                }
            }
            return;
        }
        case 41: { // OPT printed as a record (stray OPT): dig shows no RDATA text when it is empty
            if (rdlen > 0) sink_generic_rdata(sink, &pkt[abs_offset], rdlen, dopt);
            return;
        }
        case 31: case 32: { // EID, NIMLOC (undocumented; presented as a bare hex string, no "\# len" prefix)
            if (dopt && !dopt->yaml && dopt->multiline && rdlen > 0) {
                sink_multiline_hex_inline(sink, &pkt[abs_offset], rdlen, dopt->split_width);
            } else {
                sink_split_hex(sink, &pkt[abs_offset], rdlen, 0);
            }
            return;
        }
        case 34: { // ATMA (ATM Forum af-dans-0152.000): format byte + address
            // dig と同じ表示 (BIND atma_34.c totext): format 0 (AESA) は残りのバイト列を hex、
            // format 1 (E.164) は '+' に続けて数字列。それ以外の format は汎用形式
            if (rdlen < 2) { sink_printf(sink, "(malformed ATMA)"); return; }
            if (pkt[abs_offset] == 0) {
                for (uint16_t k = 1; k < rdlen; k++) sink_printf(sink, "%02x", pkt[abs_offset + k]); // BIND は小文字
                return;
            }
            if (pkt[abs_offset] == 1) {
                bool digits_only = true;
                for (uint16_t k = 1; k < rdlen; k++)
                    if (pkt[abs_offset + k] < '0' || pkt[abs_offset + k] > '9') digits_only = false;
                if (digits_only) {
                    sink_printf(sink, "+%.*s", (int)(rdlen - 1), (const char *)&pkt[abs_offset + 1]);
                    return;
                }
            }
            break;
        }
        case 38: { // A6 (RFC 2874 §3): prefix-length + suffix + optional prefix name
            if (rdlen < 1) { sink_printf(sink, "(malformed A6)"); return; }
            uint8_t a6_plen = pkt[abs_offset];
            if (a6_plen > 128) { sink_printf(sink, "(malformed A6 prefix-length=%u)", a6_plen); return; }
            sink_printf(sink, "%u", a6_plen);
            size_t a6_suffix = (size_t)((128 - a6_plen + 7) / 8);
            if (a6_suffix > 0) {
                if (abs_offset + 1 + a6_suffix > abs_offset + rdlen) {
                    sink_printf(sink, " (truncated suffix)");
                    return;
                }
                // 下位バイトとして IPv6 アドレスを復元し inet_ntop で表示
                uint8_t a6_addr[16] = {0};
                memcpy(&a6_addr[16 - a6_suffix], &pkt[abs_offset + 1], a6_suffix);
                char a6_ipbuf[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, a6_addr, a6_ipbuf, sizeof(a6_ipbuf));
                sink_printf(sink, " %s", a6_ipbuf);
            }
            // プレフィックス名 (prefix_len > 0 のとき)
            if (a6_plen > 0) {
                size_t pfx_off = abs_offset + 1 + a6_suffix;
                if (pfx_off < abs_offset + rdlen) {
                    char *pfx_name = NULL;
                    size_t pfx_end;
                    if (dag_expand_name(pkt, pkt_len, pfx_off, &pfx_end, &g_dag_arena, &pfx_name) == 0 &&
                        pfx_end <= abs_offset + rdlen) {
                        sink_printf(sink, " %s", pfx_name ? pfx_name : ".");
                    }
                }
            }
            return;
        }
        case 259: { // DOA (RFC 7169 §4.4.2): Enterprise+Type+Location+MediaType+Data
            if (rdlen < 10) { sink_printf(sink, "(malformed DOA)"); return; }
            uint32_t doa_ent  = ((uint32_t)pkt[abs_offset]   << 24) | ((uint32_t)pkt[abs_offset+1] << 16) |
                                ((uint32_t)pkt[abs_offset+2]  <<  8) |  (uint32_t)pkt[abs_offset+3];
            uint32_t doa_type = ((uint32_t)pkt[abs_offset+4] << 24) | ((uint32_t)pkt[abs_offset+5] << 16) |
                                ((uint32_t)pkt[abs_offset+6]  <<  8) |  (uint32_t)pkt[abs_offset+7];
            uint8_t  doa_loc  = pkt[abs_offset + 8];
            uint8_t  mlen     = pkt[abs_offset + 9];
            if (abs_offset + 10 + mlen > abs_offset + rdlen) {
                sink_printf(sink, "(malformed DOA media-type)");
                return;
            }
            /* the media type is a character-string (RFC 7169 section 4.4.2), escaped as dig 9.20 does ('"' '\', \DDD): a '?' for other
             * bytes and a raw '"' made it ambiguous */
            sink_printf(sink, "%u %u %u ", doa_ent, doa_type, doa_loc);
            sink_char_string(sink, &pkt[abs_offset + 10], mlen);
            // DOA-DATA: base64 (データがある場合)
            size_t doa_data_off = abs_offset + 10 + mlen;
            size_t doa_data_len = (abs_offset + rdlen) - doa_data_off;
            if (doa_data_len > 0) {
                int b64_n = 0;
                char *b64 = base64_encode_alloc(&pkt[doa_data_off], doa_data_len, &b64_n);
                if (b64) {
                    sink_printf(sink, " ");
                    int sw = (dopt && dopt->split_width > 0) ? dopt->split_width : 0;
                    sink_split_b64(sink, b64, b64_n, sw);
                    free(b64);
                }
            }
            return;
        }
        case 58: { // TALINK: prev-name next-name
            if (rdlen < 2) { sink_printf(sink, "(malformed TALINK)"); return; }
            char *prev = NULL, *next = NULL;
            size_t n1, n2;
            if (dag_expand_name(pkt, pkt_len, abs_offset, &n1, &g_dag_arena, &prev) != 0 ||
                n1 > abs_offset + rdlen) {
                sink_printf(sink, "(malformed TALINK prev)"); return;
            }
            if (dag_expand_name(pkt, pkt_len, n1, &n2, &g_dag_arena, &next) != 0 ||
                n2 > abs_offset + rdlen) {
                sink_printf(sink, "(malformed TALINK next)"); return;
            }
            sink_printf(sink, "%s %s", prev ? prev : ".", next ? next : ".");
            return;
        }
        case 67: case 68: { // HHIT, BRID (RFC 9886) — opaque base64
            if (rdlen == 0) { sink_printf(sink, "(empty)"); return; }
            int b64_n = 0;
            char *b64 = base64_encode_alloc(&pkt[abs_offset], rdlen, &b64_n);
            if (b64) {
                if (dopt && !dopt->yaml && dopt->multiline) {
                    sink_multiline_b64_inline(sink, b64, b64_n, dopt->split_width);
                } else {
                    int sw = (dopt && dopt->split_width > 0) ? dopt->split_width : 0;
                    sink_split_b64(sink, b64, b64_n, sw);
                }
                free(b64);
            }
            return;
        }
        default:
            break;
    }

    // Fallback: RFC 3597 Generic Format "\# <rdlen> <hex>"
    sink_generic_rdata(sink, &pkt[abs_offset], rdlen, dopt);
}

void format_rdata_for_display(const uint8_t *pkt, size_t pkt_len, uint16_t type,
                                     size_t abs_offset, uint16_t rdlen,
                                     char *out, size_t out_cap, const display_opts_t *dopt) {
    if (!out || out_cap == 0) return;
    out[0] = '\0';
    size_t pos = 0;
    rdata_sink_t sink = { .buf = out, .buf_cap = out_cap, .pos = &pos };
    format_rdata_common(pkt, pkt_len, type, abs_offset, rdlen, &sink, dopt);
}

KARIDNS_TOOL_FN void print_rdata(const uint8_t *pkt, size_t pkt_len, uint16_t type,
                        size_t abs_offset, uint16_t rdlen, const display_opts_t *dopt) {
    rdata_sink_t sink = { .buf = NULL, .buf_cap = 0, .pos = NULL };
    format_rdata_common(pkt, pkt_len, type, abs_offset, rdlen, &sink, dopt);
}


KARIDNS_TOOL_FN uint32_t calc_wire_rr_hash(const char *name, uint16_t type, uint16_t klass, uint32_t ttl, const uint8_t *rdata, uint16_t rdlen) {
    uint32_t h = 2166136261u;
    for (int i = 0; name && name[i]; i++) {
        h ^= tolower((unsigned char)name[i]);
        h *= 16777619u;
    }
    h ^= (type >> 8); h *= 16777619u;
    h ^= (type & 0xFF); h *= 16777619u;
    h ^= (klass >> 8); h *= 16777619u;
    h ^= (klass & 0xFF); h *= 16777619u;

    if (g_want_allcompare) {
        h ^= (ttl >> 24) & 0xFF; h *= 16777619u;
        h ^= (ttl >> 16) & 0xFF; h *= 16777619u;
        h ^= (ttl >> 8)  & 0xFF; h *= 16777619u;
        h ^= (ttl & 0xFF);       h *= 16777619u;
    }

    for (uint16_t i = 0; i < rdlen; i++) {
        h ^= rdata[i];
        h *= 16777619u;
    }
    return h;
}

KARIDNS_TOOL_FN uint32_t calc_record_rr_hash(const char *name, uint16_t type, uint16_t klass, uint32_t ttl, const char *rdata_text) {
    uint32_t h = 2166136261u;
    for (int i = 0; name && name[i]; i++) {
        h ^= tolower((unsigned char)name[i]);
        h *= 16777619u;
    }
    h ^= (type >> 8); h *= 16777619u;
    h ^= (type & 0xFF); h *= 16777619u;
    h ^= (klass >> 8); h *= 16777619u;
    h ^= (klass & 0xFF); h *= 16777619u;

    if (g_want_allcompare) {
        h ^= (ttl >> 24) & 0xFF; h *= 16777619u;
        h ^= (ttl >> 16) & 0xFF; h *= 16777619u;
        h ^= (ttl >> 8)  & 0xFF; h *= 16777619u;
        h ^= (ttl & 0xFF);       h *= 16777619u;
    }

    for (int i = 0; rdata_text && rdata_text[i]; i++) {
        h ^= tolower((unsigned char)rdata_text[i]);
        h *= 16777619u;
    }
    return h;
}

void calculate_packet_hashes(const uint8_t *pkt, size_t pkt_len, uint32_t *wire_hash_out, uint32_t *record_hash_out) {
    uint32_t wire_hash = 0;
    uint32_t record_hash = 0;
    if (pkt_len >= 12) {
        uint16_t qdcount = (pkt[4] << 8) | pkt[5];
        uint16_t ancount = (pkt[6] << 8) | pkt[7];
        uint16_t nscount = (pkt[8] << 8) | pkt[9];
        uint16_t arcount = (pkt[10] << 8) | pkt[11];
        
        size_t offset = 12;
        for (int i = 0; i < qdcount; i++) {
            size_t next;
            if (skip_wire_name(pkt, pkt_len, offset, &next) != 0) break;
            offset = next + 4;
            if (offset > pkt_len) break;
        }
        
        int total_rr = ancount + nscount + arcount;
        for (int i = 0; i < total_rr; i++) {
            char *name = NULL;
            size_t next;
            if (expand_wire_name(pkt, pkt_len, offset, &next, &g_dag_arena, &name) != 0) break;
            if (next + 10 > pkt_len) break;
            uint16_t type = (pkt[next] << 8) | pkt[next+1];
            uint16_t klass = (pkt[next+2] << 8) | pkt[next+3];
            uint32_t ttl = ((uint32_t)pkt[next+4] << 24) | ((uint32_t)pkt[next+5] << 16) | ((uint32_t)pkt[next+6] << 8) | pkt[next+7];
            uint16_t rdlen = (pkt[next+8] << 8) | pkt[next+9];
            size_t rdata_start = next + 10;
            if (rdata_start + rdlen > pkt_len) break;
            
            if (type != 41) { // Skip OPT
                // 1. 生のワイヤフォーマット RDATA をハッシュ（圧縮の有無が反映される）
                wire_hash += calc_wire_rr_hash(name, type, klass, ttl, &pkt[rdata_start], rdlen);
                
                // 2. 展開された Canonical テキスト表現をハッシュ（出力レコード内容が反映される）
                static char rdata_raw[65536];
                format_rdata_for_display(pkt, pkt_len, type, rdata_start, rdlen, rdata_raw, sizeof(rdata_raw), NULL);
                record_hash += calc_record_rr_hash(name, type, klass, ttl, rdata_raw);
            }
            offset = rdata_start + rdlen;
        }
    }
    if (wire_hash_out) *wire_hash_out = wire_hash;
    if (record_hash_out) *record_hash_out = record_hash;
}

const char *format_class_name(uint16_t klass, char *buf, size_t buf_size) {
    switch (klass) {
        case 1: return "IN";
        case 3: return "CH";
        case 4: return "HS";
        case 254: return "NONE";
        case 255: return "ANY";
        default:
            snprintf(buf, buf_size, "CLASS%u", klass);
            return buf;
    }
}

KARIDNS_TOOL_FN const char *idn_to_ascii(const char *name, bool *allocated) {
    if (allocated) *allocated = false;
    /* dig: ASCII だけの名前は変換しない (大文字も xn-- のラベルも入力のまま送る) */
    bool non_ascii = false;
    for (const unsigned char *c = (const unsigned char *)name; *c; c++) {
        if (*c >= 0x80) { non_ascii = true; break; }
    }
    if (!non_ascii) return name;
#ifdef HAVE_LIBIDN2
    char *p = NULL;
    int rc = dag_idn_lookup(name, false, &p, NULL, NULL);
    int rc_utf8 = rc;
#ifndef _WIN32
    /* Windows: no second try in the locale's charset.  main() gives dag its arguments in UTF-8 there, and the ANSI code page read the octets of a
     * name with no IDNA2008 form as other characters (١٢٣.example became xn--7acd55abb.example where dig sends the UTF-8 octets) */
    if (rc != IDN2_OK) {
        rc = dag_idn_lookup(name, true, &p, NULL, NULL);
    }
#endif
    if (rc == IDN2_OK) {
        if (allocated) *allocated = true;
        return p;
    }
    /* (the reason of the UTF-8 attempt: the locale's usually only says the text is no UTF-8 of the locale) */
    fprintf(stderr, ";; IDN conversion failed: %s\n", idn2_strerror(rc_utf8));
#else
    static bool warned = false;
    if (!warned) {
        fprintf(stderr, ";; WARNING: this build of dag was compiled without libidn2; "
                        "IDN conversion for '%s' was skipped and the name will be sent as-is\n", name);
        warned = true;
    }
#endif
    return name;
}

KARIDNS_TOOL_FN const char *idn_to_unicode(const char *name, char *buf, size_t buf_size) {
#ifdef HAVE_LIBIDN2
    char *p;
    if (idn2_to_unicode_8z8z(name, &p, 0) == IDN2_OK) {
        snprintf(buf, buf_size, "%s", p);
        idn2_free(p);
        return buf;
    }
#endif
    snprintf(buf, buf_size, "%s", name);
    return buf;
}

/* X-40: dig の列揃え。BIND masterdump.c indent() と同じく、タブ幅 8 のタブで列 to まで進め、端数は空白で埋める。
 * すでに列を越えていれば空白 1 つ。戻り値は新しい列。 */
static unsigned dag_indent_to(unsigned col, unsigned to) {
    if (to < col + 1) to = col + 1;
    if (to / 8 > col / 8) {
        for (unsigned t = to / 8 - col / 8; t > 0; t--) printf("\t"); /* printf: g_dag_suppress_stdout に従う */
        col = (to / 8) * 8;
    }
    for (; col < to; col++) printf(" ");
    return to;
}

/* dig.c (9.20) が dns_master_stylecreate() に渡す列: TTL, CLASS, TYPE, RDATA。
 * +multiline か +nottlid +noclass は 24/24/24/32、+nottlid か +noclass の片方は 24/24/32/40、それ以外は 24/32/40/48。
 * 複数行の RDATA の続きの行は RDATA の列まで字下げする (+multiline では 32 = タブ 4 つ)。 */
static void dag_rr_columns(const display_opts_t *dopt, unsigned col[4]) {
    bool nottl = dopt && !dopt->ttlid, noclass = dopt && !dopt->show_class;
    bool ml = dopt && dopt->multiline;
    static const unsigned c_ml[4] = { 24, 24, 24, 32 }, c_one[4] = { 24, 24, 32, 40 }, c_def[4] = { 24, 32, 40, 48 };
    const unsigned *c = (ml || (nottl && noclass)) ? c_ml : (nottl || noclass) ? c_one : c_def;
    memcpy(col, c, sizeof(unsigned) * 4);
}

/* 質問セクションの行 (dig と同じく CLASS は +noclass でも出し、TTL は無い)。BIND は ";" を書いてから
 * 列 0 として名前を書く (message.c) ので、列は ";" を数えない。 */
static void dag_print_question_line(const char *name, const char *qcname, const char *qtname, const display_opts_t *dopt) {
    unsigned col[4];
    dag_rr_columns(dopt, col);
    printf(";%s", name);
    unsigned c = dag_indent_to((unsigned)strlen(name), col[1]);
    printf("%s", qcname);
    dag_indent_to(c + (unsigned)strlen(qcname), col[2]);
    printf("%s\n", qtname);
}

KARIDNS_TOOL_FN bool print_one_rr(const uint8_t *pkt, size_t pkt_len, size_t *offset, axfr_state_t *axfr_state, const display_opts_t *dopt) {
    char *name = NULL; size_t next;
    if (dag_expand_name(pkt, pkt_len, *offset, &next, &g_dag_arena, &name) != 0) return false;
    size_t hdr = next;
    if (hdr + 10 > pkt_len) return false;

    uint16_t type = (pkt[hdr] << 8) | pkt[hdr+1];
    uint16_t klass = (pkt[hdr+2] << 8) | pkt[hdr+3];
    uint32_t ttl = ((uint32_t)pkt[hdr+4]<<24)|((uint32_t)pkt[hdr+5]<<16)|((uint32_t)pkt[hdr+6]<<8)|pkt[hdr+7];
    uint16_t rdlen = (pkt[hdr+8] << 8) | pkt[hdr+9];
    size_t rdata_start = hdr + 10;
    if (rdata_start + rdlen > pkt_len) return false;

    if (type == 41 && (!g_dag_show_stray_opt || *offset == g_dag_pseudo_opt_off)) {
        *offset = rdata_start + rdlen;
        return true;
    }

    axfr_count_rr(axfr_state);
    if (type == 6) {
        check_axfr_soa(axfr_state, pkt, pkt_len, name, &pkt[hdr], rdlen);
        if (axfr_state && axfr_state->is_axfr && !axfr_state->is_ixfr && axfr_state->soa_seen_count > 1 && dopt && dopt->onesoa) {
            *offset = rdata_start + rdlen;
            return true;
        }
    }

    char tname_buf[32];
    char cname_buf[16];
    char idn_buf[512];
    const char *display_name = (dopt && dopt->idnout) ? idn_to_unicode(name, idn_buf, sizeof(idn_buf)) : name;

    const char *tname;
    const char *cname;
    if (dopt && dopt->force_unknown_format) {
        snprintf(tname_buf, sizeof(tname_buf), "TYPE%u", type);
        tname = tname_buf;
        snprintf(cname_buf, sizeof(cname_buf), "CLASS%u", klass);
        cname = cname_buf;
    } else {
        tname = format_type_name(type, tname_buf, sizeof(tname_buf));
        cname = format_class_name(klass, cname_buf, sizeof(cname_buf));
    }

    char ttl_str[32];
    if (dopt && dopt->ttlunits) {
        format_ttl_units(ttl, ttl_str, sizeof(ttl_str));
    } else {
        snprintf(ttl_str, sizeof(ttl_str), "%u", ttl);
    }

    bool show_c = (dopt == NULL || dopt->show_class);
    bool show_t = (dopt == NULL || dopt->ttlid);

    /* X-40: dig と同じタブ区切りの列 (dag_rr_columns()) */
    unsigned col[4];
    dag_rr_columns(dopt, col);
    printf("%s", display_name);
    unsigned c = (unsigned)strlen(display_name);
    if (show_t) {
        c = dag_indent_to(c, col[0]);
        printf("%s", ttl_str);
        c += (unsigned)strlen(ttl_str);
    }
    if (show_c) {
        c = dag_indent_to(c, col[1]);
        printf("%s", cname);
        c += (unsigned)strlen(cname);
    }
    c = dag_indent_to(c, col[2]);
    printf("%s", tname);
    dag_indent_to(c + (unsigned)strlen(tname), col[3]);

    g_dag_rdata_class = klass;
    print_rdata(pkt, pkt_len, type, rdata_start, rdlen, dopt);
    g_dag_rdata_class = 1;
    printf("\n");

    *offset = rdata_start + rdlen;
    return true;
}



KARIDNS_TOOL_FN void print_opt_extra_options(const uint8_t *pkt, size_t pkt_len,
                                     uint16_t qdcount, uint16_t ancount,
                                     uint16_t nscount, uint16_t arcount,
                                     const display_opts_t *dopt) {
    size_t scan_offset = 12;
    int total = qdcount + ancount + nscount + arcount;
    for (int i = 0; i < total; i++) {
        if (scan_offset >= pkt_len) return;
        bool is_opt = (i >= qdcount + ancount + nscount);
        size_t next;
        if (skip_wire_name(pkt, pkt_len, scan_offset, &next) != 0) return;
        scan_offset = next;
        if (i < qdcount) { scan_offset += 4; continue; }
        if (scan_offset + 10 > pkt_len) return;
        uint16_t rtype = (pkt[scan_offset] << 8) | pkt[scan_offset+1];
        uint16_t rdlen = (pkt[scan_offset+8] << 8) | pkt[scan_offset+9];
        size_t rdata_off = scan_offset + 10;
        if (is_opt && rtype == 41) {
            size_t p = rdata_off, end = rdata_off + rdlen;
            if (end > pkt_len) end = pkt_len;
            while (p + 4 <= end) {
                uint16_t code = (pkt[p] << 8) | pkt[p+1];
                uint16_t olen = (pkt[p+2] << 8) | pkt[p+3];
                p += 4;
                if (p + olen > end) break;
                decode_and_print_edns_option(pkt, p, code, olen, "; ", dopt);
                p += olen;
            }
            return;
        }
        scan_offset = rdata_off + rdlen;
    }
}


KARIDNS_TOOL_FN void format_edns_flags(bool dnssec_ok, bool compact_answers_ok, bool delegation_ext, char *buf, size_t buf_size) {
    buf[0] = '\0';
    if (dnssec_ok) strncat(buf, " do", buf_size - strlen(buf) - 1);
    if (compact_answers_ok) strncat(buf, " co", buf_size - strlen(buf) - 1);
    if (delegation_ext) strncat(buf, " de", buf_size - strlen(buf) - 1);
}

/* ADDITIONAL の最後の RR が TSIG (RFC 8945 §5.1) か SIG(0) (RFC 2931 §3.1, Type Covered 0) なら、その位置を
 * *rr_off に入れて "TSIG" / "SIG0" を返す。dig はこれを ADDITIONAL SECTION ではなく
 * ";; TSIG PSEUDOSECTION:" / ";; SIG0 PSEUDOSECTION:" として出す。 */
const char *find_sig_pseudo_rr(const uint8_t *pkt, size_t pkt_len, size_t offset, uint16_t arcount, size_t *rr_off) {
    size_t cur = offset;
    for (uint16_t i = 0; i < arcount; i++) {
        size_t next;
        if (skip_wire_name(pkt, pkt_len, cur, &next) != 0 || next + 10 > pkt_len) return NULL;
        uint16_t rtype = (pkt[next] << 8) | pkt[next + 1];
        uint16_t rdlen = (pkt[next + 8] << 8) | pkt[next + 9];
        if (next + 10 + rdlen > pkt_len) return NULL;
        if (i == arcount - 1) {
            if (rr_off) *rr_off = cur;
            if (rtype == 250) return "TSIG";
            if (rtype == 24 && rdlen >= 2 && pkt[next + 10] == 0 && pkt[next + 11] == 0) return "SIG0";
            return NULL;
        }
        cur = next + 10 + rdlen;
    }
    return NULL;
}

KARIDNS_TOOL_FN int count_non_opt_rrs(const uint8_t *pkt, size_t pkt_len, size_t offset, uint16_t arcount) {
    int count = 0;
    size_t cur = offset;
    size_t sig_off = 0;
    bool has_sig = find_sig_pseudo_rr(pkt, pkt_len, offset, arcount, &sig_off) != NULL;
    for (uint16_t i = 0; i < arcount; i++) {
        size_t next;
        if (skip_wire_name(pkt, pkt_len, cur, &next) != 0) break;
        if (next + 10 > pkt_len) break;
        uint16_t rtype = (pkt[next] << 8) | pkt[next + 1];
        uint16_t rdlen = (pkt[next + 8] << 8) | pkt[next + 9];
        bool pseudo_opt = (rtype == 41) && (!g_dag_show_stray_opt || cur == g_dag_pseudo_opt_off);
        if (!pseudo_opt && !(has_sig && cur == sig_off)) { // the OPT pseudo-RR and TSIG/SIG(0) are pseudosections
            count++;
        }
        cur = next + 10 + rdlen;
        if (cur > pkt_len) break;
    }
    return count;
}

/* ADDITIONAL の RR を出す。最後の TSIG/SIG(0) は後ろに疑似セクションとして出す (dig と同じ)。 */
/* 戻り値: -1 = RR の解析に失敗、1 = 見出しか疑似セクションを出した、0 = それ以外 */
static int print_additional_section(const uint8_t *pkt, size_t pkt_len, size_t *offset, uint16_t arcount,
                                     axfr_state_t *axfr_state, const display_opts_t *dopt, bool gap) {
    (void)axfr_state;
    int shown = 0;
    size_t sig_off = 0;
    const char *sig_label = find_sig_pseudo_rr(pkt, pkt_len, *offset, arcount, &sig_off);
    if (dopt->show_comments && dopt->show_additional && count_non_opt_rrs(pkt, pkt_len, *offset, arcount) > 0) {
        printf("%s;; ADDITIONAL SECTION:\n", gap ? "\n" : "");
        gap = true;
        shown = 1;
    }
    if (!dopt->show_additional) g_dag_suppress_stdout = true;
    for (int i = 0; i < arcount; i++) {
        if (sig_label && *offset == sig_off) {
            size_t next;
            if (skip_wire_name(pkt, pkt_len, *offset, &next) != 0 || next + 10 > pkt_len) break;
            *offset = next + 10 + ((pkt[next + 8] << 8) | pkt[next + 9]);
            continue;
        }
        if (!print_one_rr(pkt, pkt_len, offset, NULL, dopt)) {
            g_dag_suppress_stdout = false;
            return -1;
        }
    }
    if (sig_label) {
        if (dopt->show_comments && dopt->show_additional) {
            printf("%s;; %s PSEUDOSECTION:\n", gap ? "\n" : "", sig_label);
            shown = 1;
        }
        size_t po = sig_off;
        print_one_rr(pkt, pkt_len, &po, NULL, dopt);
    }
    g_dag_suppress_stdout = false;
    return shown;
}

KARIDNS_TOOL_FN void print_sent_query(const uint8_t *pkt, size_t pkt_len, const char *server, int port,
                                      bool use_tcp, const query_opts_t *qo, const display_opts_t *dopt_in) {
    if (pkt_len < 12) return;
    display_opts_t qdopt = *dopt_in;
    qdopt.msg_is_query = true;
    qdopt.query_auto_padding = qo && qo->want_padding;
    const display_opts_t *dopt = &qdopt;
    if (dopt->yaml) {
        /* dig +qr +yaml: 送信するクエリを宛先アドレス付きの RECURSIVE_QUERY / AUTH_QUERY として出す */
        if (server) {
            struct sockaddr_storage ss;
            socklen_t sl;
            int fam = AF_UNSPEC;
            if (resolve_server_addr(server, port, qo ? qo->pref_family : AF_UNSPEC, &ss, &sl, &fam, true)) {
                g_last_socket_family = fam;
            }
        }
        print_response_yaml(pkt, pkt_len, server, (uint16_t)port, use_tcp, dopt);
        return;
    }
    uint16_t qid = (pkt[0] << 8) | pkt[1];
    uint8_t flags1 = pkt[2], flags2 = pkt[3];
    uint8_t opcode = (flags1 >> 3) & 0x0F;
    bool aa = flags1 & 0x04, tc = flags1 & 0x02, rd = flags1 & 0x01;
    bool ra = flags2 & 0x80, ad = flags2 & 0x20, cd = flags2 & 0x10;
    uint16_t qdcount = (pkt[4] << 8) | pkt[5];
    uint16_t ancount = (pkt[6] << 8) | pkt[7];
    uint16_t nscount = (pkt[8] << 8) | pkt[9];
    uint16_t arcount = (pkt[10] << 8) | pkt[11];

    size_t offset = 12;
    uint16_t first_qtype = 0;
    for (int i = 0; i < qdcount; i++) {
        size_t next;
        if (skip_wire_name(pkt, pkt_len, offset, &next) != 0 || next + 4 > pkt_len) break;
        if (i == 0) first_qtype = (pkt[next] << 8) | pkt[next + 1];
        offset = next + 4;
    }

    /* dig はゾーン転送のクエリを転送の応答と同じ形 (RR だけ) で出す */
    if ((first_qtype == 252 || first_qtype == 251) && (dopt->xfr_comments || dopt->xfr_question)) {
        qdopt.show_comments = dopt->xfr_comments;
        qdopt.show_question = dopt->xfr_question;
    } else if (first_qtype == 252 || first_qtype == 251) {
        axfr_state_t qstate = {0};
        for (int i = 0; i < ancount + nscount + arcount; i++) {
            if (!print_one_rr(pkt, pkt_len, &offset, &qstate, dopt)) break;
        }
        if (dopt->show_stats) printf(";; QUERY SIZE: %zu\n\n", pkt_len);
        return;
    }

    /* 表示する部分は +[no]comments / +[no]question / ... に従う (dig +qr と同じ) */
    if (dopt->show_comments) {
        printf(";; Sending:\n");
        printf(";; ->>HEADER<<- opcode: %s, status: NOERROR, id: %u\n", opcode_name(opcode), qid);
        printf(";; flags:%s%s%s%s%s%s; QUERY: %u, ANSWER: %u, AUTHORITY: %u, ADDITIONAL: %u\n\n",
               aa ? " aa" : "", tc ? " tc" : "", rd ? " rd" : "",
               ra ? " ra" : "", ad ? " ad" : "", cd ? " cd" : "",
               qdcount, ancount, nscount, arcount);
        if (qo->want_opt) {
            char flags_buf[32];
            format_edns_flags(qo->dnssec_ok, qo->compact_answers_ok, qo->delegation_ext, flags_buf, sizeof(flags_buf));
            printf(";; OPT PSEUDOSECTION:\n");
            printf("; EDNS: version: %d, flags:%s; udp: %u\n", qo->edns_version, flags_buf, qo->udp_payload_size);
            print_opt_extra_options(pkt, pkt_len, qdcount, ancount, nscount, arcount, dopt);
        }
    }

    offset = 12;
    if (qdcount > 0) {
        if (dopt->show_question) {
            if (dopt->show_comments) printf(";; %s SECTION:\n", opcode == 5 ? "ZONE" : "QUESTION");
        }
        for (int i = 0; i < qdcount; i++) {
            char *name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, offset, &next, &g_dag_arena, &name) != 0) break;
            if (next + 4 > pkt_len) break;
            uint16_t qtype = (pkt[next] << 8) | pkt[next+1];
            uint16_t qclass = (pkt[next+2] << 8) | pkt[next+3];
            offset = next + 4;
            if (!dopt->show_question) continue;
            char qtname_buf[32];
            const char *qtname;
            char qcname_buf[16];
            const char *qcname;
            if (dopt->force_unknown_format) {
                snprintf(qtname_buf, sizeof(qtname_buf), "TYPE%u", qtype);
                qtname = qtname_buf;
                snprintf(qcname_buf, sizeof(qcname_buf), "CLASS%u", qclass);
                qcname = qcname_buf;
            } else {
                qtname = format_type_name(qtype, qtname_buf, sizeof(qtname_buf));
                qcname = format_class_name(qclass, qcname_buf, sizeof(qcname_buf));
            }
            char idn_buf[512];
            const char *display_name = dopt->idnout ? idn_to_unicode(name, idn_buf, sizeof(idn_buf)) : name;
            dag_print_question_line(display_name, qcname, qtname, dopt); /* X-40 */
        }
        if (dopt->show_question) printf("\n");
    }

    const char *sec_names[2] = { opcode == 5 ? "PREREQUISITE" : "ANSWER", opcode == 5 ? "UPDATE" : "AUTHORITY" };
    uint16_t sec_counts[2] = { ancount, nscount };
    bool sec_show[2] = { dopt->show_answer, dopt->show_authority };
    for (int s = 0; s < 2; s++) {
        if (sec_counts[s] == 0) continue;
        if (sec_show[s] && dopt->show_comments) printf(";; %s SECTION:\n", sec_names[s]);
        if (!sec_show[s]) g_dag_suppress_stdout = true;
        for (int i = 0; i < sec_counts[s]; i++) {
            if (!print_one_rr(pkt, pkt_len, &offset, NULL, dopt)) break;
        }
        g_dag_suppress_stdout = false;
        if (sec_show[s]) printf("\n");
    }

    if (arcount > 0) {
        size_t sig_off = 0;
        const char *sig_label = find_sig_pseudo_rr(pkt, pkt_len, offset, arcount, &sig_off);
        bool has_rrs = count_non_opt_rrs(pkt, pkt_len, offset, arcount) > 0;
        if (has_rrs && dopt->show_additional && dopt->show_comments) printf(";; ADDITIONAL SECTION:\n");
        if (!dopt->show_additional) g_dag_suppress_stdout = true;
        for (int i = 0; i < arcount; i++) {
            if (sig_label && offset == sig_off) {
                size_t next;
                if (skip_wire_name(pkt, pkt_len, offset, &next) != 0 || next + 10 > pkt_len) break;
                offset = next + 10 + ((pkt[next + 8] << 8) | pkt[next + 9]);
                continue;
            }
            if (!print_one_rr(pkt, pkt_len, &offset, NULL, dopt)) break;
        }
        if (has_rrs && dopt->show_additional) printf("\n");
        if (sig_label) {
            if (dopt->show_comments) printf(";; %s PSEUDOSECTION:\n", sig_label);
            size_t po = sig_off;
            print_one_rr(pkt, pkt_len, &po, NULL, dopt);
            printf("\n");
        }
        g_dag_suppress_stdout = false;
    }

    if (dopt->show_stats) printf(";; QUERY SIZE: %zu\n\n", pkt_len);
}

/* ------------------------------------------------------------------------
 * Message parsing with the same outcome as BIND's dns_message_parse() (dig 9.20), so that dag reports malformed
 * responses like dig (T-12):
 *   - names: a compression pointer must point backwards (RFC 1035 §4.1.4; loops and forward pointers are
 *     "bad compression pointer"), label types 01/10 are "bad label type", more than 255 octets is "name too long".
 *     These errors make the whole message unusable ("Got bad packet"), except running out of data.
 *   - running out of data, or RDATA that does not fit its type, stops the parse: the records before it are shown
 *     with "Message parser reports malformed message packet" and the rest counts as extra bytes.
 *   - a second OPT, an OPT outside ADDITIONAL, or a record whose class differs from the question's is malformed but
 *     the parse goes on.
 * ------------------------------------------------------------------------ */
enum { DAG_NAME_OK = 0, DAG_NAME_BADPTR, DAG_NAME_BADLABEL, DAG_NAME_TOOLONG, DAG_NAME_END, DAG_NAME_DISALLOWED, DAG_RD_FORMERR, DAG_RD_EXTRADATA,
       DAG_RD_RANGE, DAG_RD_NOTIMPL, DAG_RD_BADBITMAP, DAG_RD_SYNTAX, DAG_RD_BADOWNER };

static const char *dag_name_error_text(int e) {
    switch (e) {
        case DAG_NAME_BADPTR: return "bad compression pointer";
        case DAG_NAME_BADLABEL: return "bad label type";
        case DAG_NAME_TOOLONG: return "name too long";
        case DAG_NAME_DISALLOWED: return "disallowed (by application policy)";
        case DAG_RD_FORMERR: return "FORMERR";
        case DAG_RD_EXTRADATA: return "extra input data";
        case DAG_RD_RANGE: return "out of range";
        case DAG_RD_NOTIMPL: return "not implemented";
        case DAG_RD_BADBITMAP: return "bad bitmap";
        case DAG_RD_SYNTAX: return "syntax error";
        case DAG_RD_BADOWNER: return "bad owner name (check-names)";
        default: return "unexpected end of input";
    }
}

/* BIND 9.20.30 (CVE-2026-19630, GL #5932) bounds the work of decompression, and dig with it; each limit exceeded is
 * "bad compression pointer" (DNS_R_BADPOINTER):
 *   - at most DAG_NAME_MAXHOPS pointers while decompressing one name (DNS_NAME_MAXHOPS = DNS_NAME_MAXLABELS),
 *   - at most DAG_NAME_MAXINDIRECTS pointers in a row whose target is another pointer (DNS_NAME_MAXINDIRECTS; the
 *     count starts again at a pointer whose target is a label),
 *   - at most DAG_MSG_MAXHOPSPERBYTE pointers per octet of the message over all its names (DNS_MESSAGE_MAXHOPSPERBYTE,
 *     the budget of dns_message_parse()). */
#define DAG_NAME_MAXHOPS 128
#define DAG_NAME_MAXINDIRECTS 2
#define DAG_MSG_MAXHOPSPERBYTE 4

/* Name at off; labels before the first pointer must lie below lim. *next is the offset after the name. *budget is
 * what is left of the message's pointer budget. */
static int dag_check_name(const uint8_t *pkt, size_t len, size_t off, size_t lim, size_t *next, size_t *budget) {
    size_t pos = off, marker = off, total = 0;
    unsigned hops = 0, indirects = 0;
    bool jumped = false;
    for (;;) {
        size_t end = jumped ? len : lim;
        if (pos >= end) return DAG_NAME_END;
        uint8_t b = pkt[pos];
        if ((b & 0xC0) == 0xC0) {
            if (pos + 1 >= end) return DAG_NAME_END;
            if (hops++ >= DAG_NAME_MAXHOPS || *budget == 0) return DAG_NAME_BADPTR;
            (*budget)--;
            size_t ptr = ((size_t)(b & 0x3F) << 8) | pkt[pos + 1];
            if (ptr >= marker) return DAG_NAME_BADPTR;
            if (pkt[ptr] < 0xC0) indirects = 0;
            else if (++indirects > DAG_NAME_MAXINDIRECTS) return DAG_NAME_BADPTR;
            if (!jumped) *next = pos + 2;
            jumped = true;
            marker = ptr;
            pos = ptr;
            continue;
        }
        if (b & 0xC0) return DAG_NAME_BADLABEL;
        total += (size_t)b + 1;
        if (total > 255) return DAG_NAME_TOOLONG;
        if (b == 0) {
            if (!jumped) *next = pos + 1;
            return DAG_NAME_OK;
        }
        if (pos + 1 + b > end) return DAG_NAME_END;
        pos += 1 + (size_t)b;
    }
}

/* BIND 9.20 typemap_test() (rdata.c): the type bit maps of NSEC, NSEC3, CSYNC; DAG_NAME_OK or DAG_RD_FORMERR */
static int dag_typemap(const uint8_t *b, size_t n, bool allow_empty) {
    int last = -1;
    for (size_t i = 0; i < n;) {
        if (n - i < 2) return DAG_RD_FORMERR;
        const unsigned win = b[i], wl = b[i + 1];
        i += 2;
        if ((int)win <= last || wl < 1 || wl > 32 || n - i < wl || b[i + wl - 1] == 0) return DAG_RD_FORMERR;
        last = (int)win;
        i += wl;
    }
    return (!allow_empty && last < 0) ? DAG_RD_FORMERR : DAG_NAME_OK;
}

/* RDATA as BIND 9.20 dns_rdata_fromwire() reads it (the fromwire_*() functions of lib/dns/rdata; dig 9.20.30 measured: tests/run_dag_malformed_compat_test.sh):
 * DAG_NAME_OK, -1 for "unexpected end of input" (the message is malformed from there on), or the error that makes dig say "Got bad packet": a name
 * error, FORMERR, "extra input data" (octets after what the type reads), "out of range", "not implemented", "bad bitmap", "syntax error".  A type
 * BIND does not know, or a class-specific type in another class, is opaque. */
static int dag_check_rdata(const uint8_t *pkt, size_t len, uint16_t type, uint16_t klass, size_t r, size_t rend, size_t *budget) {
    size_t p = r, next = 0;
    const size_t n = rend - r;
    const uint8_t *d = pkt + r;
    int e;
#define DAG_NAME_AT(pos_) do { e = dag_check_name(pkt, len, (pos_), rend, &next, budget); \
        if (e == DAG_NAME_END) return -1; \
        if (e != DAG_NAME_OK) return e; \
        p = next; } while (0)
#define DAG_TXT() do { if (p >= rend || rend - p < 1 + (size_t)pkt[p]) return -1; p += 1 + (size_t)pkt[p]; } while (0)
#define DAG_NEED(k_) do { if (rend - p < (size_t)(k_)) return -1; p += (size_t)(k_); } while (0)
    /* the types of lib/dns/rdata/in_1 (and ch_3 / hs_4 A) exist in their class only */
    switch (type) {
    case 11: case 22: case 23: case 26: case 28: case 31: case 32: case 33: case 34: case 36: case 38: case 42: case 49: case 64: case 65:
        if (klass != 1) return DAG_NAME_OK;
        break;
    case 1:
        if (klass == 3) { DAG_NAME_AT(p); DAG_NEED(2); goto done; }   /* CH A: a name and a 16-bit address */
        if (klass != 1 && klass != 4) return DAG_NAME_OK;
        break;
    default:
        break;
    }
    switch (type) {
    case 1: DAG_NEED(4); break;
    case 28: DAG_NEED(16); break;
    case 104: case 105: case 106: case 108: case 109:       /* NID L32 L64 EUI48 EUI64: FORMERR for another length */
        return n == dns_rdata_fixed_len(type) ? DAG_NAME_OK : DAG_RD_FORMERR;
    case 16: case 99: case 56: case 258: case 261: case 262: /* TXT-like: generic_fromwire_txt() */
        do DAG_TXT(); while (p < rend);
        break;
    case 13: DAG_TXT(); DAG_TXT(); break;                    /* HINFO */
    case 20: DAG_TXT(); if (p < rend) DAG_TXT(); break;      /* ISDN */
    case 27: DAG_TXT(); DAG_TXT(); DAG_TXT(); break;         /* GPOS */
    case 19:                                                 /* X25: one string of 4 digits or more */
        if (n < 5 || d[0] != n - 1) return DAG_RD_FORMERR;
        for (size_t i = 1; i < n; i++)
            if (d[i] < '0' || d[i] > '9') return DAG_RD_FORMERR;
        p = rend;
        break;
    case 35: {                                               /* NAPTR */
        DAG_NEED(4);
        DAG_TXT(); DAG_TXT();
        const size_t rx = p;
        DAG_TXT();
        if (!dns_naptr_regexp_ok(pkt + rx)) return DAG_RD_SYNTAX;
        DAG_NAME_AT(p);
        break;
    }
    case DNS_TYPE_DELEGPARAM: case DNS_TYPE_DELEG:
        if (dns_deleg_check(d, n) != NULL) return DAG_RD_FORMERR;
        p = rend;
        break;
    case 64: case 65: {                                      /* SVCB, HTTPS: generic_fromwire_in_svcb() and svcb_validate() */
        DAG_NEED(2);
        DAG_NAME_AT(p);
        long last = -1;
        bool have_alpn = false;
        size_t mo = 0, ml = 0;                               /* the keys of mandatory still to be seen */
        unsigned mankey = 0;
        while (p < rend) {
            if (rend - p < 2) return -1;
            const unsigned key = (unsigned)((pkt[p] << 8) | pkt[p + 1]);
            p += 2;
            if ((long)key <= last) return DAG_RD_FORMERR;
            if (mankey != 0) {
                if (key > mankey) return DAG_RD_FORMERR;
                if (key == mankey) {
                    if (ml >= 2) { mankey = (unsigned)((pkt[mo] << 8) | pkt[mo + 1]); mo += 2; ml -= 2; }
                    else mankey = 0;
                }
            }
            if (key == 1) have_alpn = true;
            else if (key == 2 && !have_alpn) return DAG_RD_FORMERR;
            last = (long)key;
            if (rend - p < 2) return -1;
            const size_t vl = (size_t)((pkt[p] << 8) | pkt[p + 1]);
            p += 2;
            if (rend - p < vl) return -1;
            const uint8_t *v = pkt + p;
            if (key == 0) {                                  /* mandatory */
                if (vl < 2) return DAG_RD_FORMERR;
                mankey = (unsigned)((v[0] << 8) | v[1]);
                if (mankey == 0) return DAG_RD_FORMERR;
                mo = p + 2;
                ml = vl - 2;
            }
            switch (key) {
            case 0:                                          /* keylist: increasing */
                if (vl % 2 != 0) return DAG_RD_FORMERR;
                for (size_t i = 0; i + 4 <= vl; i += 2)
                    if (v[i] > v[i + 2] || (v[i] == v[i + 2] && v[i + 1] >= v[i + 3])) return DAG_RD_FORMERR;
                break;
            case 1:                                          /* alpn: one or more non-empty strings */
                if (vl == 0) return DAG_RD_FORMERR;
                for (size_t i = 0; i < vl;) {
                    const size_t l = (size_t)v[i] + 1;
                    if (l == 1 || l > vl - i) return DAG_RD_FORMERR;
                    i += l;
                }
                break;
            case 2: if (vl != 0) return DAG_RD_FORMERR; break;                         /* no-default-alpn: empty */
            case 3: if (vl != 2) return DAG_RD_FORMERR; break;                         /* port */
            case 4: if (vl == 0 || vl % 4 != 0) return DAG_RD_FORMERR; break;          /* ipv4hint */
            case 6: if (vl == 0 || vl % 16 != 0) return DAG_RD_FORMERR; break;         /* ipv6hint */
            case 7: if (!dns_svcb_dohpath_ok(v, vl)) return DAG_RD_FORMERR; break;     /* dohpath (RFC 9461 5) */
            default: break;                                  /* ech (5), ohttp, tls-supported-groups, unknown keys: as they are */
            }
            p += vl;
        }
        if (mankey != 0) return DAG_RD_FORMERR;              /* a mandatory key that is not there */
        break;
    }
    case 24: case 25: case 46: case 48: case 57: case 60: {
        /* SIG, KEY, RRSIG, DNSKEY, RKEY, CDNSKEY: BIND 9.20 fromwire_sig() / generic_fromwire_key() / fromwire_rrsig() with check_private()
         * (RFC 4034 appendix A.1.1: the key or signature of algorithm 253 starts with an uncompressed name, of 254 with a length octet
         * and an OID).  Running out of data is "malformed"; the others are dig's "Got bad packet: <reason>" (measured with dig 9.20.30).
         * The signer's name of an RRSIG / SIG may be compressed: dns_message_parse() decompresses every name of a message
         * (DNS_DECOMPRESS_ALWAYS); the private area never (check_private() reads it without a decompression context) */
        size_t q = p;
        if (type == 24 || type == 46) {
            if (rend - p < 18) return -1;
            q = p + 18;
            DAG_NAME_AT(q);
            if (type == 46) {   /* the Labels field does not count the root (RFC 4034 3.1.3; BIND: FORMERR, RFC 4035 5.3.1) */
                unsigned labels = 0;
                for (size_t s = q, hops = 0; hops < 256; hops++) {
                    if ((pkt[s] & 0xC0) == 0xC0) { s = ((size_t)(pkt[s] & 0x3F) << 8) | pkt[s + 1]; continue; }
                    labels++;
                    if (pkt[s] == 0) break;
                    s += 1 + (size_t)pkt[s];
                }
                if ((unsigned)pkt[r + 3] + 1 < labels) return DAG_RD_FORMERR;
            }
            q = p;
            if (q == rend) return type == 46 ? DAG_RD_FORMERR : -1;
        }
        dns_bind_wire_t bw = (type == 24 || type == 46) ? dns_dnssec_private_area_check(pkt[r + 2], pkt + q, rend - q)
                                                        : dns_dnssec_rdata_bind_check(type, pkt + r, rend - r, false, NULL);
        switch (bw) {
            case DNS_BW_OK: return DAG_NAME_OK;
            case DNS_BW_BADLABEL: return DAG_NAME_BADLABEL;
            case DNS_BW_DISALLOWED: return DAG_NAME_DISALLOWED;
            case DNS_BW_TOOLONG: return DAG_NAME_TOOLONG;
            case DNS_BW_FORMERR: return DAG_RD_FORMERR;
            case DNS_BW_EXTRADATA: return DAG_RD_EXTRADATA;
            default: return -1;
        }
    }
    case 43: case 59: case 32768: case 32769: {               /* DS CDS TA DLV: generic_fromwire_ds() */
        const size_t want = n >= 4 ? (d[3] == 1 ? 24 : d[3] == 2 ? 36 : d[3] == 4 ? 52 : 0) : 0;
        if (n < 5 || n < want) return -1;
        p = want ? r + want : rend;
        break;
    }
    case 44:                                                 /* SSHFP */
        if (n < 2) return -1;
        if ((d[1] == 1 && n != 22) || (d[1] == 2 && n != 34)) return DAG_RD_FORMERR;
        p = rend;
        break;
    case 52: case 53: if (n < 4) return -1; p = rend; break; /* TLSA SMIMEA: no size by matching type */
    case 63: {                                               /* ZONEMD */
        if (n < 18) return -1;
        const size_t want = d[5] == 1 ? 6 + 48 : d[5] == 2 ? 6 + 64 : 0;
        if (want && n < want) return -1;
        p = want ? r + want : rend;
        break;
    }
    case 50: {                                               /* NSEC3: every fault is FORMERR */
        if (n < 5 || n - 5 < d[4] || n - 5 - d[4] < 1) return DAG_RD_FORMERR;
        const size_t h = 5 + (size_t)d[4], hl = d[h];
        if ((d[0] == 1 && hl != 20) || hl < 1 || hl > 39 || n - h - 1 < hl) return DAG_RD_FORMERR;
        e = dag_typemap(d + h + 1 + hl, n - h - 1 - hl, true);
        if (e != DAG_NAME_OK) return e;
        p = rend;
        break;
    }
    case 51:                                                 /* NSEC3PARAM */
        if (n < 5 || n - 5 != d[4]) return DAG_RD_FORMERR;
        p = rend;
        break;
    case 47:                                                 /* NSEC: the next name, a bit map that is not empty */
        DAG_NAME_AT(p);
        e = dag_typemap(pkt + p, rend - p, false);
        if (e != DAG_NAME_OK) return e;
        p = rend;
        break;
    case 30:                                                 /* NXT: the next name, the bit map (RFC 2535 5.2) */
        DAG_NAME_AT(p);
        if (p < rend && ((pkt[p] & 0x80) || rend - p > 16 || pkt[rend - 1] == 0)) return DAG_RD_BADBITMAP;
        p = rend;
        break;
    case 62:                                                 /* CSYNC */
        if (n < 6) return -1;
        e = dag_typemap(d + 6, n - 6, true);
        if (e != DAG_NAME_OK) return e;
        p = rend;
        break;
    case 257:                                                /* CAA */
        if (n < 2) return -1;
        if (d[1] == 0 || n - 2 < d[1]) return DAG_RD_FORMERR;
        for (size_t i = 0; i < d[1]; i++) {
            const uint8_t c = d[2 + i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return DAG_RD_FORMERR;
        }
        p = rend;
        break;
    case 55: {                                               /* HIP */
        if (n < 4 || d[0] == 0) return DAG_RD_FORMERR;
        const size_t kl = (size_t)((d[2] << 8) | d[3]);
        if (kl == 0 || n - 4 < (size_t)d[0] + kl) return DAG_RD_FORMERR;
        p = r + 4 + d[0] + kl;
        while (p < rend) DAG_NAME_AT(p);
        break;
    }
    case 45:                                                 /* IPSECKEY */
        if (n < 3) return -1;
        switch (d[1]) {
        case 0: if (n < 4) return -1; p = rend; break;
        case 1: if (n < 8) return -1; p = rend; break;
        case 2: if (n < 20) return -1; p = rend; break;
        case 3: DAG_NEED(3); DAG_NAME_AT(p); if (p >= rend) return -1; p = rend; break;
        default: return DAG_RD_NOTIMPL;
        }
        break;
    case 260:                                                /* AMTRELAY */
        if (n < 2) return -1;
        switch (d[1] & 0x7F) {
        case 0: if (n != 2) return DAG_RD_FORMERR; p = rend; break;
        case 1: if (n != 6) return DAG_RD_FORMERR; p = rend; break;
        case 2: if (n != 18) return DAG_RD_FORMERR; p = rend; break;
        case 3: DAG_NEED(2); DAG_NAME_AT(p); break;
        default: p = rend; break;
        }
        break;
    case 42:                                                 /* APL */
        while (p < rend) {
            if (rend - p < 4) return -1;
            const unsigned afi = (unsigned)((pkt[p] << 8) | pkt[p + 1]), prefix = pkt[p + 2], al = pkt[p + 3] & 0x7F;
            p += 4;
            if (rend - p < al) return -1;
            if ((afi == 1 && (prefix > 32 || al > 4)) || (afi == 2 && (prefix > 128 || al > 16))) return DAG_RD_RANGE;
            if (al > 0 && pkt[p + al - 1] == 0) return DAG_RD_FORMERR;
            p += al;
        }
        break;
    case 29:                                                 /* LOC */
        if (n < 1) return -1;
        if (d[0] != 0) { p = rend; break; }
        if (n < 16) return -1;
        for (int i = 1; i <= 3; i++)
            if (d[i] != 0 && ((d[i] & 0xF) > 9 || (d[i] >> 4) > 9 || (d[i] >> 4) == 0)) return DAG_RD_RANGE;
        {
            const uint32_t lat = (uint32_t)d[4] << 24 | (uint32_t)d[5] << 16 | (uint32_t)d[6] << 8 | d[7];
            const uint32_t lon = (uint32_t)d[8] << 24 | (uint32_t)d[9] << 16 | (uint32_t)d[10] << 8 | d[11];
            if (lat < 0x80000000UL - 90UL * 3600000 || lat > 0x80000000UL + 90UL * 3600000) return DAG_RD_RANGE;
            if (lon < 0x80000000UL - 180UL * 3600000 || lon > 0x80000000UL + 180UL * 3600000) return DAG_RD_RANGE;
        }
        p = r + 16;
        break;
    case 11:                                                 /* WKS */
        if (n < 5) return -1;
        if (n > 8 * 1024 + 5) return DAG_RD_EXTRADATA;
        if (n > 5 && d[n - 1] == 0) return DAG_RD_FORMERR;
        p = rend;
        break;
    case 34:                                                 /* ATMA */
        if (n < 2) return -1;
        if (d[0] == 1)
            for (size_t i = 1; i < n; i++)
                if (d[i] < '0' || d[i] > '9') return DAG_RD_FORMERR;
        p = rend;
        break;
    case 38: {                                               /* A6 */
        if (n < 1) return -1;
        if (d[0] > 128) return DAG_RD_RANGE;
        p++;
        if (d[0] != 128) {
            const size_t oct = 16 - (size_t)d[0] / 8;
            if (rend - p < oct) return -1;
            if (pkt[p] & (uint8_t)~(0xFFu >> (d[0] % 8))) return DAG_RD_FORMERR;
            p += oct;
        }
        if (d[0] != 0) DAG_NAME_AT(p);
        break;
    }
    case 66: DAG_NEED(5); DAG_NAME_AT(p); break;             /* DSYNC */
    case 58: DAG_NAME_AT(p); DAG_NAME_AT(p); break;          /* TALINK */
    case 37: if (n < 6) return -1; p = rend; break;          /* CERT */
    case 256: if (n < 5) return -1; p = rend; break;         /* URI */
    case 40: if (n < 3) return -1; p = rend; break;          /* SINK */
    case 259:                                                /* DOA */
        if (n < 10 || d[9] > n - 10) return -1;
        p = rend;
        break;
    case 22: case 31: case 32: case 49: case 61: case 67: case 68:   /* NSAP EID NIMLOC DHCID OPENPGPKEY HHIT BRID: not empty */
        if (n < 1) return -1;
        p = rend;
        break;
    case 41:
        while (p < rend) {
            if (rend - p < 4) return -1;
            uint16_t olen = (pkt[p + 2] << 8) | pkt[p + 3];
            if (rend - p - 4 < olen) return -1;
            p += 4 + (size_t)olen;
        }
        break;
    default: {
        /* NS MD MF CNAME MB MG MR PTR DNAME / MX AFSDB RT KX LP / MINFO RP / SOA / SRV / PX / NSAP-PTR: the names BIND reads, the rows of dns_rdata_name_row() */
        const dns_rdata_name_layout_t *row = dns_rdata_name_row(type);
        if (!row || (row->flags & DNS_RDN_VARIABLE)) return DAG_NAME_OK;
        DAG_NEED(row->skip);
        for (unsigned k = 0; k < row->nnames; k++) DAG_NAME_AT(p);
        DAG_NEED(row->tail);                                 /* SOA: serial, refresh, retry, expire, minimum */
        break;
    }
    }
done:
#undef DAG_NAME_AT
#undef DAG_TXT
#undef DAG_NEED
    return (p == rend) ? DAG_NAME_OK : DAG_RD_EXTRADATA;    /* dns_rdata_fromwire(): what the type does not read is "extra input data" */
}

/* BIND 9.20 checkowner_nsec3() (nsec3_50.c), which getsection() applies to every NSEC3 RR of a message: the first label of the owner (at off, the name
 * was checked) decodes as base32hex without padding (isc_base32hexnp_decoderegion(): the bits after the last octet are 0) into at most 39 octets
 * (NSEC3_MAX_HASH_LENGTH); else "bad owner name (check-names)" */
static bool dag_nsec3_owner_ok(const uint8_t *pkt, size_t len, size_t off) {
    for (int hops = 0; off + 1 < len && (pkt[off] & 0xC0) == 0xC0 && hops < 128; hops++) off = ((size_t)(pkt[off] & 0x3F) << 8) | pkt[off + 1];
    if (off >= len || (pkt[off] & 0xC0) || len - off - 1 < pkt[off]) return false;
    return dns_nsec3_owner_label_ok(pkt + off + 1, pkt[off]);
}

void dag_parse_message(const uint8_t *pkt, size_t len, dag_parse_t *out) {
    memset(out, 0, sizeof(*out));
    out->opt_off = SIZE_MAX;
    if (len < 12) { out->fatal = "unexpected end of input"; return; }
    uint16_t counts[4] = { (uint16_t)((pkt[4] << 8) | pkt[5]), (uint16_t)((pkt[6] << 8) | pkt[7]),
                           (uint16_t)((pkt[8] << 8) | pkt[9]), (uint16_t)((pkt[10] << 8) | pkt[11]) };
    size_t pos = 12, next = 0;
    size_t budget = DAG_MSG_MAXHOPSPERBYTE * len;            /* dns_message_parse(): 4 pointers per octet of the message */
    uint16_t qclass = 0;
    for (int i = 0; i < counts[0]; i++) {
        int e = dag_check_name(pkt, len, pos, len, &next, &budget);
        if (e == DAG_NAME_END || (e == DAG_NAME_OK && len - next < 4)) {
            out->malformed = true;
            out->end = pos;
            return;
        }
        if (e != DAG_NAME_OK) { out->fatal = dag_name_error_text(e); return; }
        if (i == 0) qclass = (pkt[next + 2] << 8) | pkt[next + 3];
        pos = next + 4;
        out->count[0]++;
    }
    if (counts[0] > 1) out->malformed = true; /* BIND accepts a single question only */
    for (int s = 1; s < 4; s++) {
        for (int i = 0; i < counts[s]; i++) {
            size_t start = pos;
            int e = dag_check_name(pkt, len, pos, len, &next, &budget);
            if (e == DAG_NAME_END) { out->malformed = true; out->end = start; return; }
            if (e != DAG_NAME_OK) { out->fatal = dag_name_error_text(e); return; }
            if (len - next < 10) { out->malformed = true; out->end = next; return; }
            uint16_t type = (pkt[next] << 8) | pkt[next + 1];
            uint16_t klass = (pkt[next + 2] << 8) | pkt[next + 3];
            uint16_t rdlen = (pkt[next + 8] << 8) | pkt[next + 9];
            size_t r = next + 10;
            if (len - r < rdlen) { out->malformed = true; out->end = r; return; }
            e = dag_check_rdata(pkt, len, type, klass, r, r + rdlen, &budget);
            if (e < 0) { out->malformed = true; out->end = r; return; }
            if (e != DAG_NAME_OK) { out->fatal = dag_name_error_text(e); return; }
            if (type == 41) {
                /* RFC 6891 §6.1.1: one OPT, in ADDITIONAL, owned by the root */
                if (s == 3 && out->opt_off == SIZE_MAX && pkt[start] == 0) out->opt_off = start;
                else out->malformed = true;
            } else if (type != 250 && type != 24 && type != 249 && qclass != 0 && klass != qclass && klass != 255 && klass != 254) {
                out->malformed = true;   /* (BIND getsection(): TSIG, SIG(0) and TKEY may be of another class) */
            }
            if (type == 46 && rdlen >= 2) {
                /* BIND getsection(): "A signature can only cover a real rdata type": type 0 or a meta type (OPT, 128-255) is FORMERR, a malformed message */
                const unsigned cov = (unsigned)((pkt[r] << 8) | pkt[r + 1]);
                if (cov == 0 || cov == 41 || (cov >= 128 && cov <= 255)) out->malformed = true;
            }
            if (type == 50 && !dag_nsec3_owner_ok(pkt, len, start)) { out->fatal = dag_name_error_text(DAG_RD_BADOWNER); return; }
            pos = r + rdlen;
            out->count[s]++;
        }
    }
    out->end = pos;
}

/* dig のパケットダンプ: 1 行 16 オクテットを "xx " で並べ、57 桁目から ASCII */
static void dig_hexdump(const uint8_t *pkt, size_t len) {
    for (size_t i = 0; i < len; i += 16) {
        char line[128];
        int col = 0;
        for (size_t j = i; j < i + 16 && j < len; j++) col += snprintf(line + col, sizeof(line) - (size_t)col, "%02x ", pkt[j]);
        col += snprintf(line + col, sizeof(line) - (size_t)col, "%*s", 57 - col, "");
        /* (BIND 9.20 dighost.c hex_dump(): '!' to '}' as they are, the others (a space and '~' too) as '.') */
        for (size_t j = i; j < i + 16 && j < len; j++) line[col++] = (pkt[j] >= '!' && pkt[j] <= '}') ? (char)pkt[j] : '.';
        line[col] = '\0';
        printf("%s\n", line);
    }
}

/* 見出しより前に出す診断 (dig と同じ順)。メッセージを表示できないとき (Got bad packet) は true */
bool print_parse_diagnostics(const uint8_t *pkt, size_t len, const dag_parse_t *ps, int xfr_msg, bool header_only) {
    if (ps->fatal) {
        printf(";; Got bad packet: %s\n%zu bytes\n", ps->fatal, len);
        dig_hexdump(pkt, len);
        return true;
    }
    if (ps->malformed) printf(";; Warning: Message parser reports malformed message packet.\n");
    /* dig (recv_done()): of a zone transfer only the first message is checked (the others have no question section); otherwise not with
     * +header-only and not for an opcode other than QUERY.  xfr_msg: 0 no transfer, 1 its first message, 2 a later one */
    if (len >= 12 && pkt[4] == 0 && pkt[5] == 0 &&
        (xfr_msg ? xfr_msg == 1 : (!header_only && ((pkt[2] >> 3) & 0x0F) == 0)))
        printf(";; missing question section\n");
    return false;
}

/* g_dag_discard_dump: the display options of the query being executed (set by execute_query_spec()) */
static const display_opts_t *g_discard_dopt = NULL;
static bool g_discard_no_hexdump_response = false;

/* Hexdump of a message that dag received and discarded (the caller has printed the warning line already). Same
 * conditions as the hexdump of a normal response in run_test(): normal output format (not +short / +yaml), comments
 * shown, not +nohexdump. The heading has no network-controlled text. len is at most the receive buffer. */
static void dag_dump_discarded(const uint8_t *msg, size_t len, const char *proto, const char *server, int port) {
    const display_opts_t *d = g_discard_dopt;
    if (!d || d->yaml || d->short_mode || !d->show_comments || g_discard_no_hexdump_response) return;
    printf(";; Discarded response (%zu bytes, %s from %s#%d):\n", len, proto,
           g_last_server_ip[0] ? g_last_server_ip : server, port);
    hexdump(msg, len);
    printf("\n");
}

/* g_dag_answer_check for do_udp_exchange(): like dig 9.20, an answer without the QR bit is reported and used; an
 * answer with another opcode, or whose question differs from the one sent (name compared case-insensitively,
 * RFC 4343; RFC 5452 §9.1), is reported and ignored, and dag keeps waiting. Questions that cannot be parsed are
 * left to the message printer ("Got bad packet"). */
static bool dag_check_answer(const uint8_t *q, size_t qlen, const uint8_t *r, size_t rlen) {
    if (qlen < 12 || rlen < 12) return true;
    if (!(r[2] & 0x80)) printf(";; Warning: query response not set\n");
    uint8_t want_op = (q[2] >> 3) & 0x0F, got_op = (r[2] >> 3) & 0x0F;
    if (got_op != want_op) {
        printf(";; Warning: Opcode mismatch: expected %s, ", opcode_name(want_op));
        printf("got %s\n", opcode_name(got_op));
        return false;
    }
    if (((q[4] << 8) | q[5]) == 0 || any_structural_break(NULL)) return true;
    char qname[DNS_NAME_TEXT_SIZE], rname[DNS_NAME_TEXT_SIZE];
    size_t qnext, rnext;
    if (expand_wire_name_to_buffer(q, qlen, 12, &qnext, qname, sizeof(qname)) < 0 || qnext + 4 > qlen) return true;
    dag_parse_t ps;
    dag_parse_message(r, rlen, &ps);
    uint16_t rqd = (r[4] << 8) | r[5];
    if (ps.fatal || ps.count[0] < rqd) return true; /* reported by the message printer */
    size_t off = 12;
    for (uint16_t i = 0; i < rqd; i++) {
        size_t name_off = off;
        if (expand_wire_name_to_buffer(r, rlen, off, &rnext, rname, sizeof(rname)) < 0 || rnext + 4 > rlen) return true;
        off = rnext + 4;
        if (strcasecmp(qname, rname) == 0 && memcmp(q + qnext, r + rnext, 4) == 0) continue;
        if (ps.malformed) printf(";; Warning: Message parser reports malformed message packet.\n");
        char *disp = NULL;
        size_t dummy;
        if (dag_expand_name(r, rlen, name_off, &dummy, &g_dag_arena, &disp) != 0) disp = rname;
        size_t dl = strlen(disp);
        if (dl > 1) dl = dns_name_len_no_root(disp, dl);
        char tbuf[32], cbuf[32];
        printf(";; ;; Question section mismatch: got %.*s/%s/%s\n", (int)dl, disp,
               format_type_name((r[rnext] << 8) | r[rnext + 1], tbuf, sizeof(tbuf)),
               format_class_name((r[rnext + 2] << 8) | r[rnext + 3], cbuf, sizeof(cbuf)));
        return false;
    }
    return true;
}

void print_response(const uint8_t *pkt, size_t pkt_len, axfr_state_t *axfr_state, const display_opts_t *dopt) {
    dag_parse_t ps;
    dag_parse_message(pkt, pkt_len, &ps);
    if (!dopt->parse_diag_done && print_parse_diagnostics(pkt, pkt_len, &ps, axfr_state && axfr_state->is_axfr ? (axfr_state->rr_count > 0 ? 2 : 1) : 0, dopt->query_header_only)) return;
    if (ps.fatal) return;
    size_t extra_bytes = pkt_len - ps.end;
    uint16_t qid = (pkt[0] << 8) | pkt[1];
    uint8_t flags1 = pkt[2], flags2 = pkt[3];
    uint8_t opcode = (flags1 >> 3) & 0x0F;
    bool qr = flags1 & 0x80, aa = flags1 & 0x04, tc = flags1 & 0x02, rd = flags1 & 0x01;
    bool ra = flags2 & 0x80, ad = flags2 & 0x20, cd = flags2 & 0x10;
    uint8_t rcode = flags2 & 0x0F;
    uint16_t qdcount = (pkt[4] << 8) | pkt[5];
    uint16_t ancount = (pkt[6] << 8) | pkt[7];
    uint16_t nscount = (pkt[8] << 8) | pkt[9];
    uint16_t arcount = (pkt[10] << 8) | pkt[11];

    edns_info_t edns;
    parse_edns_opt(pkt, pkt_len, qdcount, ancount, nscount, arcount, &edns);

    uint16_t full_rcode = edns.present ? (((uint16_t)edns.ext_rcode << 4) | rcode) : rcode;

    display_opts_t xfr_dopt;
    if (axfr_state && axfr_state->is_axfr && (dopt->xfr_comments || dopt->xfr_question)) {
        xfr_dopt = *dopt;   /* header and question were asked for: the message is shown as any other */
        xfr_dopt.show_comments = dopt->xfr_comments;
        xfr_dopt.show_question = dopt->xfr_question;
        dopt = &xfr_dopt;
    } else if (axfr_state && axfr_state->is_axfr) {
        /* dig と同じく、ゾーン転送の応答は RR だけを並べる。 */
        size_t offset = 12;
        for (int i = 0; i < ps.count[0]; i++) {
            size_t next;
            if (skip_wire_name(pkt, pkt_len, offset, &next) != 0 || next + 4 > pkt_len) return;
            offset = next + 4;
        }
        if (!dopt->show_answer) axfr_scan_message(axfr_state, pkt, pkt_len);
        for (int i = 0; i < ps.count[1] + ps.count[2] + ps.count[3]; i++) {
            const bool in_answer = i < ps.count[1];
            if (in_answer ? dopt->show_answer : i < ps.count[1] + ps.count[2] ? dopt->show_authority : dopt->show_additional) {
                if (!print_one_rr(pkt, pkt_len, &offset, in_answer ? axfr_state : NULL, dopt)) break;
            } else {
                size_t next;
                if (skip_wire_name(pkt, pkt_len, offset, &next) != 0 || next + 10 > pkt_len) break;
                offset = next + 10 + (size_t)((pkt[next + 8] << 8) | pkt[next + 9]);
            }
        }
        /* (what ends the transfer without its last SOA: axfr_judge_message(), of the caller) */
        return;
    }

    /* OPT records other than the pseudo-RR (a second one, one outside ADDITIONAL) are printed as records */
    g_dag_pseudo_opt_off = ps.opt_off;
    g_dag_show_stray_opt = true;
    bool has_opt = edns.present && ps.opt_off != SIZE_MAX;
    if (dopt->show_comments) {
        if (has_opt && edns.has_cookie && dopt->has_expected_client_cookie) {
            if (memcmp(dopt->expected_client_cookie, edns.client_cookie, 8) != 0) {
                printf(";; Warning: Client COOKIE mismatch\n\n");
            }
        }
        printf(";; Got answer:\n");
        printf(";; ->>HEADER<<- opcode: %s, status: %s, id: %u\n", opcode_name(opcode), rcode_name(full_rcode), qid);
        printf(";; flags:%s%s%s%s%s%s%s;%s QUERY: %u, ANSWER: %u, AUTHORITY: %u, ADDITIONAL: %u\n",
               qr ? " qr" : "", aa ? " aa" : "", tc ? " tc" : "", rd ? " rd" : "",
               ra ? " ra" : "", ad ? " ad" : "", cd ? " cd" : "",
               (flags2 & 0x40) ? " MBZ: 0x4;" : "",
               qdcount, ancount, nscount, arcount);
        if (!ra && rd) {
            printf(";; WARNING: recursion requested but not available\n");
        }
        if (extra_bytes > 0) {
            printf(";; WARNING: Message has %zu extra bytes at end\n", extra_bytes);
        }
    }

    bool gap = true; /* 次のセクション見出しの前に空行を置くか */
    bool any_section = false; /* コメント付きでセクションを 1 つ以上出した */
    if (has_opt && dopt->show_comments) {
        printf("\n;; OPT PSEUDOSECTION:\n");
        gap = false; /* dig: the first section header after the OPT pseudosection has no blank line before it */
        char flags_buf[32];
        format_edns_flags(edns.dnssec_ok, edns.compact_answers_ok, edns.delegation_ext, flags_buf, sizeof(flags_buf));
        printf("; EDNS: version: %d, flags:%s; udp: %d\n", edns.version, flags_buf, edns.udp_payload_size);
        /* dig と同じく、オプションは COOKIE/EDE も含めて受信した順に出す。拡張 RCODE は status に含める */
        print_opt_extra_options(pkt, pkt_len, qdcount, ancount, nscount, arcount, dopt);
    }

    size_t offset = 12;
    if (ps.count[0] > 0) {
        if (dopt->show_comments && dopt->show_question) { printf("%s;; QUESTION SECTION:\n", gap ? "\n" : ""); gap = true; any_section = true; }
        for (int i = 0; i < ps.count[0]; i++) {
            char *name = NULL; size_t next;
            if (dag_expand_name(pkt, pkt_len, offset, &next, &g_dag_arena, &name) != 0 || next + 4 > pkt_len) break;
            uint16_t qtype = (pkt[next] << 8) | pkt[next+1];
            uint16_t qclass = (pkt[next+2] << 8) | pkt[next+3];
            offset = next + 4;
            if (!dopt->show_question) continue;
            char qtname_buf[32];
            const char *qtname;
            char qcname_buf[16];
            const char *qcname;
            if (dopt->force_unknown_format) {
                snprintf(qtname_buf, sizeof(qtname_buf), "TYPE%u", qtype);
                qtname = qtname_buf;
                snprintf(qcname_buf, sizeof(qcname_buf), "CLASS%u", qclass);
                qcname = qcname_buf;
            } else {
                qtname = format_type_name(qtype, qtname_buf, sizeof(qtname_buf));
                qcname = format_class_name(qclass, qcname_buf, sizeof(qcname_buf));
            }
            char idn_buf[512];
            const char *display_name = dopt->idnout ? idn_to_unicode(name, idn_buf, sizeof(idn_buf)) : name;
            dag_print_question_line(display_name, qcname, qtname, dopt); /* X-40 */
        }
    }

    const char *sec_names[2] = { "ANSWER", "AUTHORITY" };
    bool sec_show[2] = { dopt->show_answer, dopt->show_authority };
    for (int s = 0; s < 2; s++) {
        if (ps.count[s + 1] == 0) continue;
        if (dopt->show_comments && sec_show[s]) {
            printf("%s;; %s SECTION:\n", gap ? "\n" : "", sec_names[s]);
            gap = true;
            any_section = true;
        }
        if (!sec_show[s]) g_dag_suppress_stdout = true;
        for (int i = 0; i < ps.count[s + 1]; i++) {
            if (!print_one_rr(pkt, pkt_len, &offset, s == 0 ? axfr_state : NULL, dopt)) break;
        }
        g_dag_suppress_stdout = false;
    }
    if (ps.count[3] > 0) {
        int shown = print_additional_section(pkt, pkt_len, &offset, ps.count[3], axfr_state, dopt, gap);
        if (shown > 0) any_section = true;
    }
    g_dag_pseudo_opt_off = SIZE_MAX;
    g_dag_show_stray_opt = false;
    /* dig: the header and every section shown with comments end with an empty line, so the last one is followed by one */
    if (any_section || (dopt->show_comments && gap)) printf("\n");
}

/* ========================================================================
 * 8. main
 * ==================================================================== */


size_t parse_hex_string(const char *hex, uint8_t *out, size_t out_cap) {
    size_t r = hex_decode(hex, out, out_cap);
    if (r == (size_t)-1) return 0;
    return r;
}

// AAAAレコードのアドレスからRFC 6052 Well-Known PrefixまたはNSPを検出し、
// 見つかった場合はプレフィックス文字列とプレフィックス長を返す。見つからなければ false。
KARIDNS_TOOL_FN bool detect_dns64_prefix_from_aaaa(const uint8_t *addr16, char *out_pstr, size_t out_cap, int *out_plen) {
    const uint8_t *b = addr16;
    int plen = 0;
    if (b[12] == 0xC0 && b[13] == 0x00 && b[14] == 0x00 && (b[15] == 0xAA || b[15] == 0xAB)) plen = 96;
    else if (b[8] == 0x00 && b[9] == 0xC0 && b[10] == 0x00 && b[11] == 0x00 && (b[12] == 0xAA || b[12] == 0xAB)) plen = 64;
    else if (b[8] == 0x00 && b[7] == 0xC0 && b[9] == 0x00 && b[10] == 0x00 && (b[11] == 0xAA || b[11] == 0xAB)) plen = 56;
    else if (b[8] == 0x00 && b[6] == 0xC0 && b[7] == 0x00 && b[9] == 0x00 && (b[10] == 0xAA || b[10] == 0xAB)) plen = 48;
    else if (b[8] == 0x00 && b[5] == 0xC0 && b[6] == 0x00 && b[7] == 0x00 && (b[9] == 0xAA || b[9] == 0xAB)) plen = 40;
    else if (b[4] == 0xC0 && b[5] == 0x00 && b[6] == 0x00 && (b[7] == 0xAA || b[7] == 0xAB)) plen = 32;
    if (plen == 0) return false;

    struct in6_addr pref_addr;
    memcpy(&pref_addr, addr16, 16);
    for (int bit = plen; bit < 128; bit++) {
        pref_addr.s6_addr[bit / 8] &= ~(1 << (7 - (bit % 8)));
    }
    inet_ntop(AF_INET6, &pref_addr, out_pstr, out_cap);
    *out_plen = plen;
    return true;
}


KARIDNS_TOOL_FN void run_dns64prefix_check(const char *server, int port, const query_opts_t *qo, bool use_tcp,
                                   bool no_hexdump_query, bool no_hexdump_response,
                                   const display_opts_t *dopt) {
    (void)no_hexdump_query; (void)no_hexdump_response;
    uint8_t qbuf[512];
    query_opts_t q = *qo;
    q.check_dns64prefix = false;
    uint8_t req_mac[64];
    size_t req_mac_len = 0;
    size_t qlen = build_and_sign_query(qbuf, sizeof(qbuf), "ipv4only.arpa", 28 /* AAAA */, &q, req_mac, &req_mac_len);
    uint8_t resp[65535];
    ssize_t n = do_dns_exchange_auto(server, port, &q, qbuf, qlen, resp, sizeof(resp), q.timeout_sec, use_tcp);
    if (n < 12) {
        return;
    }

    if (q.want_tsig) {
        uint8_t dummy_mac[64]; size_t dummy_mac_len = 0;
        int terr = tsig_verify_packet(resp, (size_t)n, &q.tsig_key, req_mac, req_mac_len, NULL, 0, false, dummy_mac, &dummy_mac_len);
        print_tsig_verify_error(terr, resp, (size_t)n);
        fflush(stdout);
    }

    int qdcount = (resp[4] << 8) | resp[5];
    int ancount = (resp[6] << 8) | resp[7];
    size_t offset = 12;
    for (int i = 0; i < qdcount; i++) {
        char *dummy;
        if (expand_wire_name(resp, (size_t)n, offset, &offset, &g_dag_arena, &dummy) != 0) return;
        offset += 4;
    }

    if (dopt->yaml) {
        print_response_yaml_dns64(resp, (size_t)n, server, port, use_tcp);
    }

    for (int i = 0; i < ancount; i++) {
        dns_record_t rec; uint16_t type;
        if (parse_resource_record(resp, (size_t)n, &offset, &g_dag_arena, &rec, &type) != 0) break;
        if (type == 28 && rec.rdata_count > 0) {
            struct in6_addr in6;
            if (inet_pton(AF_INET6, rec.rdata[0], &in6) == 1) {
                char pstr[INET6_ADDRSTRLEN];
                int plen = 0;
                if (detect_dns64_prefix_from_aaaa(in6.s6_addr, pstr, sizeof(pstr), &plen)) {
                    if (dopt->yaml) {
                        printf("    %s/%d\n", pstr, plen);
                    } else if (dopt->short_mode) {
                        printf("%s/%d\n", pstr, plen);
                    } else {
                        printf("\n%s/%d\n", pstr, plen);
                    }
                    break;
                }
            }
        }
    }
}

/* 拡張 RCODE を含めた 12 ビットの RCODE (RFC 6891 §6.1.3)。OPT がなければヘッダの 4 ビット */
static uint16_t response_full_rcode(const uint8_t *resp, size_t n) {
    if (n < 12) return 0;
    edns_info_t e;
    parse_edns_opt(resp, n, (resp[4] << 8) | resp[5], (resp[6] << 8) | resp[7], (resp[8] << 8) | resp[9],
                   (resp[10] << 8) | resp[11], &e);
    return e.present ? (uint16_t)(((uint16_t)e.ext_rcode << 4) | (resp[3] & 0x0F)) : (uint16_t)(resp[3] & 0x0F);
}

static void print_lookup_preamble(const query_opts_t *qo, const display_opts_t *dopt, const char *qname,
                                  const char *qtype_s, const char *server, int port, bool use_tcp,
                                  const uint8_t *pkt, size_t pkt_len, bool no_hexdump_query);
static void print_lookup_stats(const display_opts_t *dopt, const query_opts_t *qo, long long elapsed_usec,
                               const char *server, int port, bool use_tcp, bool is_xfr,
                               unsigned total_records, int msg_count, size_t total_bytes, bool tsig_warning);

/* +showbadvers / +showbadcookie: 再送の前に捨てる応答を、dig と同じく 1 回分の問い合わせとして
 * (見出し・応答・統計) 出す。dig はこの応答の COOKIE に状態を付けない。 */
static void show_discarded_answer(const uint8_t *resp, size_t n, axfr_state_t *axfr_state, const query_opts_t *qo,
                                  const display_opts_t *dopt, const char *qname, const char *qtype_s,
                                  const char *server, int port, bool use_tcp, const uint8_t *pkt, size_t pkt_len,
                                  bool no_hexdump_query, bool *preamble_done, const struct timespec *start_ts) {
    if (dopt->short_mode || dopt->yaml) return;
    if (!*preamble_done) {
        print_lookup_preamble(qo, dopt, qname, qtype_s, server, port, use_tcp, pkt, pkt_len, no_hexdump_query);
        *preamble_done = true;
    }
    display_opts_t d = *dopt;
    d.has_expected_client_cookie = false;
    d.msg_is_query = true; /* no cookie status */
    print_response(resp, n, axfr_state, &d);
    if (dopt->show_stats) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long usec = (now.tv_sec - start_ts->tv_sec) * 1000000LL + (now.tv_nsec - start_ts->tv_nsec) / 1000LL;
        print_lookup_stats(dopt, qo, usec, server, port, use_tcp, false, 0, 1, n, false);
    }
}

/* ";; Query time" から ";; MSG SIZE" / ";; XFR size" までの統計と、その後の空行 (dig と同じ) */
static void print_lookup_stats(const display_opts_t *dopt, const query_opts_t *qo, long long elapsed_usec,
                               const char *server, int port, bool use_tcp, bool is_xfr,
                               unsigned total_records, int msg_count, size_t total_bytes, bool tsig_warning) {
    time_t now = time(NULL);
    char time_buf[64];
    /* dig: "Tue Oct 06 06:49:22 UTC 2026" (zero-padded day) */
    strftime(time_buf, sizeof(time_buf), "%a %b %d %H:%M:%S %Z %Y", localtime(&now));
    const char *proto_name = "UDP";
    if (qo->use_doh) {
        proto_name = (qo->doh_method == DOH_GET) ? (qo->doh_tls ? "HTTPS-GET" : "HTTP-GET") : (qo->doh_tls ? "HTTPS" : "HTTP");
    } else if (qo->use_tls) {
        proto_name = "TLS";
    } else if (use_tcp) {
        proto_name = "TCP";
    }
    if (dopt->time_unit_usec) {
        printf(";; Query time: %lld usec\n", elapsed_usec);
    } else {
        printf(";; Query time: %lld msec\n", elapsed_usec / 1000LL);
    }
    printf(";; SERVER: %s#%d(%s) (%s)\n", (g_last_server_ip[0] ? g_last_server_ip : server), port, server, proto_name);
    printf(";; WHEN: %s\n", time_buf);
    if (is_xfr) {
        printf(";; XFR size: %u records (messages %d, bytes %zu)\n", total_records, msg_count, total_bytes);
    } else {
        printf(";; MSG SIZE  rcvd: %zu\n", total_bytes);
    }
    if (tsig_warning) {
        printf(";; WARNING -- Some TSIG could not be validated\n");
    }
    printf("\n");
}

/* A second @ is added to the servers, it does not take the place of the first (dig: set_nameserver(), getaddresses()); they are asked in order, each the next one when the one before
 * does not answer.  Such a list is one string here with '\x1f' between the servers.  The strings made for it are kept to the end of the run, each once however often it is asked for */
static const char *keep_server_string(const char *a, size_t alen, const char *sep, const char *b) {
    typedef struct kept { struct kept *next; char s[]; } kept_t;
    static kept_t *all;
    const size_t len = alen + strlen(sep) + strlen(b);
    kept_t *k = malloc(sizeof(*k) + len + 1);
    if (!k) { perror("malloc"); exit(10); }
    memcpy(k->s, a, alen);
    snprintf(k->s + alen, len - alen + 1, "%s%s", sep, b);
    for (const kept_t *old = all; old; old = old->next)
        if (strcmp(old->s, k->s) == 0) { free(k); return old->s; }
    k->next = all;
    all = k;
    return k->s;
}

/* The index-th server of the list, NULL past its end; a server by itself is a list of one */
static const char *dag_server_part(const char *list, int index) {
    const char *p = list;
    for (int i = 0; i < index; i++) {
        p = strchr(p, '\x1f');
        if (!p) return NULL;
        p++;
    }
    const size_t len = strcspn(p, "\x1f");
    return p[len] == '\0' ? p : keep_server_string(p, len, "", "");
}

/* A name or an address as dig takes it after @.  The forms only dag has (a list to compare, a port) still take the place of the servers before them */
static bool plain_server(const char *s) {
    const char *colon = strchr(s, ':');
    return *s != '\0' && *s != '[' && !strpbrk(s, ",# \t") && (!colon || strchr(colon + 1, ':'));
}

/* An IPv4 address (also in its mapped form): with -6 or an IPv6 -b dig passes it over */
static bool is_ipv4_server(const char *s) {
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, s, &a4) == 1 || (inet_pton(AF_INET6, s, &a6) == 1 && IN6_IS_ADDR_V4MAPPED(&a6));
}

/* An address that cannot be asked when the run is held to family (-4, -6, -b); a name is looked up in it instead */
static bool is_other_family_server(const char *s, int family) {
    struct in6_addr a6;
    if (family == AF_INET6) return is_ipv4_server(s);
    return inet_pton(AF_INET6, s, &a6) == 1 && !IN6_IS_ADDR_V4MAPPED(&a6);
}

/* The family of a -b value, "address" or "address#port"; AF_UNSPEC: it is no address */
static int bind_family(const char *value) {
    char addr[64] = "";
    const size_t len = strcspn(value, "#");
    struct in_addr a4;
    struct in6_addr a6;
    if (len < sizeof(addr)) memcpy(addr, value, len);
    if (inet_pton(AF_INET, addr, &a4) == 1) return AF_INET;
    return inet_pton(AF_INET6, addr, &a6) == 1 ? AF_INET6 : AF_UNSPEC;
}

static void say_skipped_server(const char *s) {
    printf(";; Skipping mapped address '%s%s'\n", strchr(s, ':') ? "" : "::ffff:", s);
}

static const char *split_server_entry(char *tok, int port, int *srv_port, bool quiet);

/* A comma list (@A,B,C: dag's own, every one of them is asked) without the addresses of the other family, NULL when none is left; say: each one passed over is said */
static const char *comma_list_of_family(const char *list, int family, bool say) {
    const char *left = NULL;
    for (const char *p = list, *end; *p; p = *end ? end + 1 : end) {
        end = p + strcspn(p, ",");
        const char *entry = keep_server_string(p, (size_t)(end - p), "", "");
        char name[256];
        snprintf(name, sizeof(name), "%s", entry + strspn(entry, " \t"));
        name[strcspn(name, " \t")] = '\0';
        int port;
        const char *addr = split_server_entry(name, 0, &port, true);
        if (!is_other_family_server(addr, family)) left = left ? keep_server_string(left, strlen(left), ",", entry) : entry;
        else if (say) say_skipped_server(addr);
    }
    return left;
}

/* The servers of the list that -4 (family AF_INET) or -6 leaves, NULL when none is left.  say (-6): those passed over before the first one that is left, as dig says them */
static const char *servers_of_family(const char *list, int family, bool say) {
    if (strchr(list, ',')) return comma_list_of_family(list, family, say);
    const char *left = NULL, *one;
    for (int i = 0; (one = dag_server_part(list, i)) != NULL; i++) {
        if (!is_other_family_server(one, family)) left = left ? keep_server_string(left, strlen(left), "\x1f", one) : one;
        else if (say && !left) say_skipped_server(one);
    }
    return left;
}

/* The next address of the server asked, else the next server of the list */
static bool next_server(const char *list, int *part, const char **server, int pref_family) {
    if (dag_server_next_address(*server, pref_family)) return true;
    const char *next = dag_server_part(list, *part + 1);
    if (!next) return false;
    (*part)++;
    *server = next;
    dag_server_first_address();
    return true;
}

/* "; <<>> dag <<>> ..." の見出し (+cmd)。
qo->no_cmd_banner は検索リストの 2 番目以降の候補
 * (+qr のとき dig は見出しを 1 回だけ出す)。qo->cmd_banner_style は 2 番目以降のクエリ (dig は見出しを
 * 最初のクエリにだけ出し、-f の 2 行目以降は "; <<>>" 行だけ、コマンドラインの 2 番目以降は出さない)。
 * 通常の問い合わせと +trace (dag_trace.c) が使う。 */
void dag_print_cmd_banner(const query_opts_t *qo, const display_opts_t *dopt, const char *qname,
                          const char *qtype_s, const char *server, int port, bool use_tcp) {
    if (dopt->short_mode || dopt->yaml) return;
    if (dopt->show_cmd && !qo->no_cmd_banner && qo->cmd_banner_style != CMD_BANNER_NONE) {
        bool line_only = (qo->cmd_banner_style == CMD_BANNER_LINE);
        if (!line_only) printf("\n"); /* dig starts the banner with an empty line */
        const char *disp_qname = qo->orig_qname ? qo->orig_qname : qname;
        const char *disp_qtype = qo->orig_qtype_s ? qo->orig_qtype_s : (qtype_s ? qtype_s : "");
        if (qo->server_explicit) {
            const char *list = qo->server_set ? qo->server_set : server, *one;
            int found_cnt = 0;   /* dig: the addresses of the last @ only; a comma list (dag's own) has all of them */
            const bool compare = strchr(list, ',') != NULL;
            printf("; <<>> dag <<>> %s%s%s", disp_qname, disp_qtype[0] ? " " : "", disp_qtype);
            for (int i = 0; (one = dag_server_part(list, i)) != NULL; i++) {
                printf(" @%s", one);
                found_cnt = (compare ? found_cnt : 0) + get_server_addr_count(one, port, qo->pref_family);
            }
            printf("%s\n", use_tcp ? " (tcp)" : "");
            if (!line_only) printf("; (%d server%s found)\n", found_cnt, found_cnt == 1 ? "" : "s");
        } else {
            if (disp_qtype[0]) {
                printf("; <<>> dag <<>> %s %s%s\n", disp_qname, disp_qtype, use_tcp ? " (tcp)" : "");
            } else {
                printf("; <<>> dag <<>> %s%s\n", disp_qname, use_tcp ? " (tcp)" : "");
            }
        }
        if (!line_only) printf(";; global options: +cmd\n");
    }
}

/* 見出しと、送信したクエリの 16 進ダンプ */
static void print_lookup_preamble(const query_opts_t *qo, const display_opts_t *dopt, const char *qname,
                                  const char *qtype_s, const char *server, int port, bool use_tcp,
                                  const uint8_t *pkt, size_t pkt_len, bool no_hexdump_query) {
    if (dopt->short_mode || dopt->yaml) return;
    dag_print_cmd_banner(qo, dopt, qname, qtype_s, server, port, use_tcp);
    if (!no_hexdump_query) {
        printf("Query (%zu bytes):\n", pkt_len);
        hexdump(pkt, pkt_len);
        printf("\n");
    }
}

/* X-43: TCP の応答の検査 (dig 9.20 dighost.c recv_done() と同じ結果。RFC 5452 §9.1)。UDP では合わない応答を
 * 捨てて待ち続けるが、TCP の dig は次のとおり:
 *   12 オクテット未満 -> ";; ERROR: short (< header size) message" を出し、この問い合わせをやめる (終了コード 0)
 *   ID が違う    -> ";; ERROR: ID mismatch: expected ID N, got M" を出し、この問い合わせをやめる (終了コード 0)
 *   質問が違う   -> dag_check_answer() の表示だけで、この問い合わせをやめる
 *   opcode が違う -> 警告を出し、同じ接続の次のメッセージを待つ。接続が閉じれば ";; communications error ...:
 *                   end of file" でこの試行は失敗
 * 戻り値: 0 = resp (長さ n) は使える応答、1 = 問い合わせをやめる、-1 = この試行は失敗。 */
static int dag_tcp_check_answer(int sock, const uint8_t *pkt, size_t pkt_len, uint8_t *resp, size_t resp_cap,
                                ssize_t *n, const char *server, int port, uint16_t expected_id) {
    if (has_break(BRK_QR_BIT, NULL, NULL) || has_break(BRK_TOO_SHORT, NULL, NULL)) return 0; /* as for UDP */
    for (;;) {
        if (*n < 12) {
            printf(";; ERROR: short (< header size) message\n");
            dag_dump_discarded(resp, (size_t)*n, "TCP", server, port);
            return 1;
        }
        uint16_t resp_id = (uint16_t)((resp[0] << 8) | resp[1]);
        if (resp_id != expected_id) {
            printf(";; ERROR: ID mismatch: expected ID %u, got %u\n", expected_id, resp_id);
            dag_dump_discarded(resp, (size_t)*n, "TCP", server, port);
            return 1;
        }
        if (dag_check_answer(pkt, pkt_len, resp, (size_t)*n)) return 0;
        dag_dump_discarded(resp, (size_t)*n, "TCP", server, port);
        if (((pkt[2] >> 3) & 0x0F) == ((resp[2] >> 3) & 0x0F)) return 1; /* question mismatch */
        errno = 0;
#ifdef _WIN32
        WSASetLastError(0);
#endif
        *n = sock >= 0 ? do_tcp_recv_response(sock, resp, resp_cap) : -1;
        if (*n <= 0) {
            bool timed_out = dag_sockerr_is_timeout(dag_sockerr());
            printf(";; communications error to %s#%d: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port,
                   timed_out ? "timed out" : "end of file");
            return -1;
        }
    }
}

/* The next message of a transfer (dig recv_done()): 0 = it is in resp, 1 = dig ends the lookup with it (the reason is printed; exit status 0), -1 = the stream has ended before the
 * transfer had (g_dag_recv_error).  A message with another opcode is passed over.  Another ID is only a warning, of the caller. */
static int axfr_next_message(int tcp_sock, const query_opts_t *qo, const uint8_t *pkt, size_t pkt_len, uint8_t *resp, size_t resp_cap, ssize_t *n) {
    for (;;) {
        g_dag_recv_error = NULL;
        *n = do_axfr_recv_next(tcp_sock, qo, resp, resp_cap);
        if (*n < 0) return -1;
        if (*n < 12) {
            printf(";; ERROR: short (< header size) message\n");
            return 1;
        }
        if (has_break(BRK_QR_BIT, NULL, NULL) || has_break(BRK_TOO_SHORT, NULL, NULL) || dag_check_answer(pkt, pkt_len, resp, (size_t)*n)) return 0;
        if (((pkt[2] >> 3) & 0x0F) == ((resp[2] >> 3) & 0x0F)) return 1;   /* question mismatch */
    }
}

/* dig (LOOKUP_LIMIT): a name is asked again at most 64 times - a repeat over TCP, TLS or HTTPS or after a connection that was not made, a retry after an answer
 * (TC, BADCOOKIE, BADVERS), the next name of the search list; a UDP query that timed out is not counted - and then the whole run ends.  The status: 9 when there
 * was no connection, else 1.  So +tries=4294967295 ends */
#define DAG_LOOKUP_LIMIT 64
static int g_lookups;
static void dag_another_lookup(void) {
    if (++g_lookups <= DAG_LOOKUP_LIMIT) return;
    fflush(stdout);
    fprintf(stderr, "dag: too many lookups\n");
    exit(g_dag_no_connection ? 9 : 1);
}

KARIDNS_TOOL_FN int run_test(const char *test_name, const char *qname, const char *qtype_s, const char *server, int port,
                    bool use_tcp, bool norecurse,
                    bool adflag, bool cdflag, bool aaflag, bool tcflag, bool zflag,
                    bool no_hexdump_query, bool no_hexdump_response,
                    query_opts_t *qo, const char *hex_payload, const display_opts_t *dopt) {
    const char *const server_set = server;   /* (several @: the one asked is server from here on) */
    int server_part = 0;
    server = dag_server_part(server_set, 0);
    qo->server_set = server_set;

    zone_arena_destroy(&g_dag_arena);
    zone_arena_init(&g_dag_arena);

    if (test_name) {
        printf("=========================================================\n");
        printf(">>> TEST: %s\n", test_name);
        printf("=========================================================\n");
    }

    uint16_t qtype = 0;
    display_opts_t effective_dopt = *dopt;
    if (qo->want_cookie) {
        effective_dopt.has_expected_client_cookie = true;
        memcpy(effective_dopt.expected_client_cookie, qo->client_cookie, 8);
    }
    if (qo->check_dns64prefix) {
        effective_dopt.check_dns64prefix = true;
    }
    dopt = &effective_dopt;
    if (strncasecmp(qtype_s, "IXFR=", 5) == 0) {
        qtype = 251;
        qo->is_ixfr = true;
        qo->ixfr_serial = strtoul(qtype_s + 5, NULL, 10);
    } else {
        int parsed_t = parse_qtype(qtype_s);
        if (parsed_t < 0) return -1;
        qtype = (uint16_t)parsed_t;
        if (qtype == 251) {
            qo->is_ixfr = true;
            qo->ixfr_serial = 0; // シリアル指定なし時は 0 (全転送/差分開始シリアル)
        }
    }

    uint8_t pkt[65535];
    size_t pkt_len = 0;

    uint8_t request_mac[64];
    size_t request_mac_len = 0;

    /* ヘッダーのフラグは署名の前に入れる。署名後に書き換えると TSIG の MAC が合わず、
     * BADVERS/BADCOOKIE の再送で作り直したクエリとも食い違う (X-36)。 */
    if (norecurse) qo->rd_flag = false;
    if (qtype == 252 || qtype == 251) qo->rd_flag = false; /* dig は AXFR/IXFR を RD=0 で送る (+rec でも) */
    if (adflag) qo->ad_flag = true;
    if (cdflag) qo->cd_flag = true;
    if (aaflag) qo->aa_flag = true;
    if (tcflag) qo->tc_flag = true;
    if (zflag) qo->z_flag = true;

    if (hex_payload) {
        pkt_len = parse_hex_string(hex_payload, pkt, sizeof(pkt));
        if (pkt_len == 0 || pkt_len > sizeof(pkt)) {
            fprintf(stderr, "Error: Invalid, empty, or oversized hex payload (max %zu bytes)\n", sizeof(pkt));
            return 1;
        }
        if (pkt_len >= 4) {
            if (norecurse) pkt[2] &= ~0x01; // Clear RD bit
            if (adflag) pkt[3] |= 0x20;     // Set AD bit
            if (cdflag) pkt[3] |= 0x10;     // Set CD bit
            if (aaflag) pkt[2] |= 0x04;     // Set AA bit
            if (tcflag) pkt[2] |= 0x02;     // Set TC bit
            if (zflag) pkt[3] |= 0x40;      // Set Z bit
        }
        if (qo->want_tsig) {
            qo->tsig_key.fuzztime = qo->fuzztime;
            if (tsig_sign_packet(pkt, &pkt_len, sizeof(pkt), &qo->tsig_key, 0, request_mac, &request_mac_len, NULL, 0, false) != 0) {
                fprintf(stderr, "Error: tsig_sign_packet failed\n");
                return 1;
            }
        }
    } else {
        pkt_len = build_and_sign_query(pkt, sizeof(pkt), qname, qtype, qo, request_mac, &request_mac_len);
        if (pkt_len == 0 && !has_break(BRK_TOO_SHORT, NULL, NULL) && !qo->header_only) {
            return 1;
        }
    }

    long short_len = 3;
    if (has_break(BRK_TOO_SHORT, &short_len, NULL)) {
        if (short_len < 0) short_len = 3;
        if (pkt_len > (size_t)short_len) pkt_len = (size_t)short_len;
    }

    server_result_t *sres = NULL;
    bool retry_tcp = false;
    bool tc_retried = false;
    int xfr_attempts = 0;      /* the attempts of a transfer that was cut: it is asked for again as long as +tries allows, then at the next address, as in dig */
    bool xfr_retry = false;
    bool xfr_begun = false;    /* a record of a transfer that was cut has come (and been printed): the rest is not looked for at another address, two transfers in one output are no zone */
    bool preamble_carry = false;
    const bool show_notes = !dopt->short_mode && !dopt->yaml && (qtype == 252 || qtype == 251 ? dopt->xfr_comments : dopt->show_comments);   /* the remarks between two attempts, as in dig */
    dag_server_first_address();

    bool repeat = false;   /* the next attempt asks the same address again (dig: a new lookup) */
    do {
        retry_tcp = false;
        xfr_retry = false;
        struct timespec start_ts;
        clock_gettime(CLOCK_MONOTONIC, &start_ts);
        clock_gettime(CLOCK_REALTIME, &g_dag_query_time);
        
        axfr_state_t axfr_state = {0};
        axfr_state.is_axfr = (qtype == 252 || qtype == 251);
        axfr_state.is_ixfr = (qtype == 251);
        axfr_state.req_serial = qo->ixfr_serial;


        /* dig と同じく、コマンド行の見出しと (dag 独自の) クエリのダンプは最初に何かを表示する時点で出す:
         * +qr なら送信時、そうでなければ応答の表示時。BADVERS/BADCOOKIE の再送メッセージはその前に出る。
         * 検索リストの途中の候補 (NXDOMAIN で次へ進む) は +showsearch でなければ何も表示しない (D-14)。 */
        bool preamble_done = preamble_carry;
        preamble_carry = false;
        if (dopt->show_query_message) {
            if (!preamble_done) print_lookup_preamble(qo, dopt, qname, qtype_s, server, port, use_tcp, pkt, pkt_len, no_hexdump_query);
            preamble_done = true;
            print_sent_query(pkt, pkt_len, server, port, use_tcp, qo, dopt);
        }

        query_opts_t eff_qo = *qo;
        if (axfr_state.is_axfr) {
            eff_qo.keep_tcp_open = true;
        }

        static uint8_t resp[65535];
        ssize_t n = -1;
        int attempts = xfr_attempts;
        int max_tries = (qo->tries < 1) ? 1 : qo->tries;
        
        int tcp_sock = -1;
        /* X-44: dig +yaml prints none of the ";;" transport diagnostics (ignored answers, timeouts); a lookup that
         * fails ends with a DIG_ERROR document instead */
        bool saved_suppress = g_dag_suppress_stdout;
        if (dopt->yaml) g_dag_suppress_stdout = true;
        /* dig: the first address of the first server has all of +tries, each one after it has one */
        while (attempts < max_tries || (!xfr_begun && next_server(server_set, &server_part, &server, eff_qo.pref_family) && (attempts = max_tries - 1, true))) {
            attempts++;
            if (repeat && (use_tcp || eff_qo.use_tls || eff_qo.use_doh || g_dag_no_connection)) dag_another_lookup();
            repeat = attempts < max_tries;
            g_dag_no_connection = false;
            bool tcp_eof_reported = false; /* X-43: dig prints no "retrying" line after a TCP end of file */
            g_dag_recv_error = NULL;
            if (eff_qo.use_doh) {
                n = do_doh_exchange(server, port, &eff_qo, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
                if (n > 0) break;
            } else if (eff_qo.use_tls) {
                n = do_tls_exchange(server, port, &eff_qo, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
                if (n > 0) break;
            } else if (use_tcp) {
                int check_sock = -1;
                if (eff_qo.keep_tcp_open) {
                    n = do_tcp_exchange(server, port, &eff_qo, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
                    check_sock = g_cached_conn.sock;
                } else {
                    tcp_sock = do_tcp_send_request(server, port, &eff_qo, pkt, pkt_len, eff_qo.timeout_sec);
                    if (tcp_sock >= 0) n = do_tcp_recv_response(tcp_sock, resp, sizeof(resp));
                    check_sock = tcp_sock;
                }
                if (n > 0) {
                    /* the ID of the message actually sent (a hex payload carries its own ID), as do_udp_exchange() */
                    uint16_t expected_id = pkt_len >= 2 ? (uint16_t)((pkt[0] << 8) | pkt[1]) : 0;
                    int verdict = dag_tcp_check_answer(check_sock, pkt, pkt_len, resp, sizeof(resp), &n, server, port,
                                                       expected_id);
                    if (verdict == 0) break; // connected and got the first message
                    if (verdict == 1) {      // dig cancels the lookup without further output (X-43)
                        if (tcp_sock >= 0) close(tcp_sock);
                        if (eff_qo.keep_tcp_open) close_cached_tcp();
                        g_dag_suppress_stdout = saved_suppress;
                        return 0;
                    }
                    tcp_eof_reported = true;  // the attempt failed; the reason is already printed
                }
                if (tcp_sock >= 0) close(tcp_sock);
                tcp_sock = -1;
                if (eff_qo.keep_tcp_open) close_cached_tcp();
                n = -1;
            } else {
                n = do_udp_exchange(server, port, &eff_qo, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
                if (n >= 0) break;
                if (n == DAG_EXCHANGE_TIMEOUT) {
                    /* dig 9.20 reports every attempt that timed out */
                    printf(";; communications error to %s#%d: timed out\n", g_last_server_ip[0] ? g_last_server_ip : server, port);
                    continue;
                }
            }
            if (g_dag_recv_error && !tcp_eof_reported) {   /* the connection was there and ended without the answer */
                printf(";; communications error to %s#%d: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port, g_dag_recv_error);
                tcp_eof_reported = true;
            }
            if (attempts < max_tries && !tcp_eof_reported) {
                if (!dopt->short_mode) printf(";; connection timed out; retrying...\n");
            }
        }
        g_dag_suppress_stdout = saved_suppress;

        /* RFC 7873 §5.3: a client that sent a cookie retries a BADCOOKIE answer with the new Server Cookie and, if
         * that is answered with BADCOOKIE again, over TCP (dig: "BADCOOKIE, retrying." / "... retrying in TCP mode.").
         * Not for a --hex packet (nor BADVERS below): the retry is a query built from the name and type, which is not the packet
         * given; the answer is shown as it is (dag#1). */
        for (int bc_round = 0; n >= 12 && !hex_payload && eff_qo.retry_on_badcookie && eff_qo.want_cookie && bc_round < 2; bc_round++) {
            edns_info_t bc_edns;
            parse_edns_opt(resp, n, (resp[4] << 8) | resp[5], (resp[6] << 8) | resp[7], (resp[8] << 8) | resp[9],
                           (resp[10] << 8) | resp[11], &bc_edns);
            if (response_full_rcode(resp, (size_t)n) != 23 || !bc_edns.has_cookie || bc_edns.server_cookie_len == 0) break;
            if (!dag_badcookie_retry_allowed(use_tcp, eff_qo.use_tls, eff_qo.use_doh)) break;   /* a zone transfer, +tcp, DoT and DoH are not retried, as in dig */
            /* not for a zone transfer (as BADVERS below): printing the discarded answer as a transfer would end it with
             * "; Transfer failed." and mark the retried transfer as failed */
            if (dopt->show_badcookie_msg && !axfr_state.is_axfr) {
                show_discarded_answer(resp, (size_t)n, &axfr_state, qo, dopt, qname, qtype_s, server, port, use_tcp,
                                      pkt, pkt_len, no_hexdump_query, &preamble_done, &start_ts);
            }
            if (show_notes) printf(";; BADCOOKIE, retrying%s.\n", bc_round ? " in TCP mode" : "");
            dag_another_lookup();
            if (bc_round) use_tcp = true;
            eff_qo.server_cookie_len = bc_edns.server_cookie_len;
            memcpy(eff_qo.server_cookie, bc_edns.server_cookie, bc_edns.server_cookie_len);
            pkt_len = build_and_sign_query(pkt, sizeof(pkt), qname, qtype, &eff_qo, request_mac, &request_mac_len);
            /* dig は再送を新しい問い合わせとして送る: +keepopen でなければ前の TCP 接続は使わない */
            if (!qo->keep_tcp_open) close_cached_tcp();
            n = do_dns_exchange_by_transport(server, port, &eff_qo, use_tcp, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
        }

        if (n >= 12 && !hex_payload && eff_qo.edns_negotiation && eff_qo.want_opt) {
            uint16_t bv_rcode = response_full_rcode(resp, (size_t)n);
            if (bv_rcode == 16 && eff_qo.edns_version > 0) {
                /* dig はゾーン転送の BADVERS を表示せずに再送する */
                if (!axfr_state.is_axfr) {
                    if (dopt->show_badvers_msg) {
                        show_discarded_answer(resp, (size_t)n, &axfr_state, qo, dopt, qname, qtype_s, server, port, use_tcp,
                                              pkt, pkt_len, no_hexdump_query, &preamble_done, &start_ts);
                    }
                    if (show_notes) printf(";; BADVERS, retrying with EDNS version %d.\n", eff_qo.edns_version - 1);
                }
                eff_qo.edns_version -= 1;
                dag_another_lookup();
                pkt_len = build_and_sign_query(pkt, sizeof(pkt), qname, qtype, &eff_qo, request_mac, &request_mac_len);
                /* dig は再送を新しい問い合わせとして送る: +keepopen でなければ前の TCP 接続は使わない */
                if (!qo->keep_tcp_open) close_cached_tcp();
                n = do_dns_exchange_by_transport(server, port, &eff_qo, use_tcp, pkt, pkt_len, resp, sizeof(resp), eff_qo.timeout_sec);
            }
        }

        /* 検索リストの途中の候補: NXDOMAIN なら呼び出し元が次の候補へ進む。dig と同様に +showsearch でなければ
         * この応答は表示しない。呼び出し元が RCODE を見られるよう結果行だけ残す。 */
        if (n >= 12 && qo->search_more && !dopt->showsearch && (resp[3] & 0x0F) == 3) {
            sres = alloc_result_row();
            if (sres) {
                sres->rcode = 3;
                result_row_set_resp(sres, resp, (size_t)n);
                g_server_count++;
            }
            if (tcp_sock >= 0) close(tcp_sock);
            return 0;
        }
        /* dig +nofail: a SERVFAIL is not the answer as long as there is another address, which gets the attempts that are left */
        if (n >= 12 && qo->nofail && (resp[3] & 0x0F) == 2 && (dag_server_part(server_set, 1) || get_server_addr_count(server, port, eff_qo.pref_family) > 1)) {
            char from[sizeof(g_last_server_ip)];
            memcpy(from, g_last_server_ip, sizeof(from));
            const bool next = next_server(server_set, &server_part, &server, eff_qo.pref_family);
            if (show_notes) printf(";; Got SERVFAIL reply from %s%s\n", from, next ? ", trying next server" : "");
            if (next) {
                if (tcp_sock >= 0) close(tcp_sock);
                close_cached_tcp();
                preamble_carry = preamble_done;
                xfr_attempts = attempts - 1;
                xfr_retry = true;
                repeat = false;   /* (the next address, not the same again) */
                continue;
            }
        }
        if (n <= 0) {
            if (!preamble_done) {
                print_lookup_preamble(qo, dopt, qname, qtype_s, server, port, use_tcp, pkt, pkt_len, no_hexdump_query);
                preamble_done = true;
            }
            if (dopt->yaml) {
                printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n"); /* dig 9.20 (X-44) */
            } else {
                printf(";; no servers could be reached\n");
            }
            sres = alloc_result_row();
            if (sres) {
                sres->rcode = 2; // SERVFAIL
                sres->resp_len = 0;
                if (port != 53) {
                    snprintf(sres->server_ip, sizeof(sres->server_ip), "%s#%d", (g_last_server_ip[0] ? g_last_server_ip : server), port);
                } else {
                    snprintf(sres->server_ip, sizeof(sres->server_ip), "%s", (g_last_server_ip[0] ? g_last_server_ip : server));
                }
                snprintf(sres->proto, sizeof(sres->proto), "%s", use_tcp ? "TCP" : "UDP");
                g_server_count++;
            }
            if (tcp_sock >= 0) close(tcp_sock);
            return 9;
        }

        struct timespec end_ts;
        clock_gettime(CLOCK_MONOTONIC, &end_ts);
        clock_gettime(CLOCK_REALTIME, &g_dag_response_time);
        long long elapsed_usec = (end_ts.tv_sec - start_ts.tv_sec) * 1000000LL + (end_ts.tv_nsec - start_ts.tv_nsec) / 1000LL;
        long elapsed_ms = (long)(elapsed_usec / 1000LL);

        int msg_index = 1;
        int total_records = 0;
        size_t total_bytes = 0;
        bool had_tsig_fail = false;
        bool last_msg_had_tsig = false, last_msg_no_tsig = false;
        int unsigned_msg_count = 0;
        uint8_t unsigned_accum[262144];
        size_t unsigned_accum_len = 0;
        
        int start_index = g_server_count;
        bool bad_packet = false;
        /* a transfer over a stream: it ends with its last SOA or with a message that dig takes for its end, and it is cut in every other case */
        const bool xfr_stream = axfr_state.is_axfr && (use_tcp || eff_qo.use_tls || eff_qo.use_doh);
        const char *xfr_cut = NULL;
        bool xfr_id_told = false;
        uint8_t sent_mac[64];
        const size_t sent_mac_len = request_mac_len;
        memcpy(sent_mac, request_mac, sizeof(sent_mac));
        sres = alloc_result_row();

        do {
            if (n >= 2) {
                uint16_t resp_id = (resp[0] << 8) | resp[1];
                /* the ID of the message actually sent (a --hex payload carries its own ID) */
                uint16_t expected_id = pkt_len >= 2 ? (uint16_t)((pkt[0] << 8) | pkt[1]) : 0;
                if (resp_id != expected_id && msg_index > 1) {
                    if (!xfr_id_told && !dopt->yaml) printf(";; WARNING: ID mismatch: expected ID %u, got %u\n", expected_id, resp_id);   /* (dig: once) */
                    xfr_id_told = true;
                } else if (resp_id != expected_id) {
                    fprintf(stderr, ";; Warning: ID mismatch: expected %u, got %u\n", expected_id, resp_id);
                }
            }
            reset_dag_arena();
            total_bytes += (size_t)n;
            if (n >= 12) {
                total_records += (resp[6] << 8) | resp[7];
            }
            if (sres && n >= 12) {
                sres->rcode = resp[3] & 0x0F;
                sres->qdcount = (resp[4] << 8) | resp[5];
                sres->ancount = (resp[6] << 8) | resp[7];
                sres->nscount = (resp[8] << 8) | resp[9];
                sres->arcount = (resp[10] << 8) | resp[11];
                sres->qr = resp[2] & 0x80; sres->aa = resp[2] & 0x04; sres->tc = resp[2] & 0x02; sres->rd = resp[2] & 0x01;
                sres->ra = resp[3] & 0x80; sres->ad = resp[3] & 0x20; sres->cd = resp[3] & 0x10;
                sres->msg_index = msg_index;
                sres->msg_total = 0;

                result_row_set_resp(sres, resp, (size_t)n);
                calculate_packet_hashes(resp, n, &sres->semantic_hash, &sres->record_hash);
                if (port != 53) {
                    snprintf(sres->server_ip, sizeof(sres->server_ip), "%s#%d", (g_last_server_ip[0] ? g_last_server_ip : server), port);
                } else {
                    snprintf(sres->server_ip, sizeof(sres->server_ip), "%s", (g_last_server_ip[0] ? g_last_server_ip : server));
                }
                snprintf(sres->proto, sizeof(sres->proto), "%s", use_tcp ? "TCP" : "UDP");
            }
            
            if (qo->want_tsig) {
                uint8_t resp_mac[64];
                size_t resp_mac_len = 0;
                int err = tsig_verify_packet(resp, (size_t)n, &qo->tsig_key, request_mac, request_mac_len,
                                             unsigned_accum, unsigned_accum_len, (msg_index > 1),
                                             resp_mac, &resp_mac_len);
                last_msg_no_tsig = err == -1;
                if (err == 0) {
                    if (resp_mac_len > 0 && resp_mac_len <= sizeof(request_mac)) {
                        memcpy(request_mac, resp_mac, resp_mac_len);
                        request_mac_len = resp_mac_len;
                    }
                    unsigned_accum_len = 0;
                    unsigned_msg_count = 0;
                    last_msg_had_tsig = true;
                } else if (err == -1 && axfr_state.is_axfr && msg_index > 1) {
                    // RFC 2845 §4.4 / RFC 8945 §5.4: Intermediate AXFR messages MAY omit TSIG
                    last_msg_had_tsig = false;
                    unsigned_msg_count++;
                    if (unsigned_msg_count > 99) {
                        had_tsig_fail = true;
                        fprintf(stderr, ";; WARNING: too many consecutive unsigned intermediate messages (%d > 99, RFC 8945 violation)\n", unsigned_msg_count);
                    }
                    if (unsigned_accum_len + (size_t)n <= sizeof(unsigned_accum)) {
                        memcpy(unsigned_accum + unsigned_accum_len, resp, (size_t)n);
                        unsigned_accum_len += (size_t)n;
                    } else {
                        had_tsig_fail = true;
                        fprintf(stderr, ";; WARNING: unsigned intermediate message buffer overflow, cannot verify final TSIG\n");
                    }
                } else {
                    had_tsig_fail = true;
                    last_msg_had_tsig = false;
                    /* RFC 8945 §5.2 (FORMERR: TSIG が複数・最後でない・MAC Size が範囲外, §5.2.2.1) */
                    print_tsig_verify_error(err, resp, (size_t)n);
                }
            }

            /* dig は解析の警告 (malformed / missing question section) を見出しの前に出し、
             * 解析できないメッセージ (Got bad packet) では見出しも統計も出さない (T-12)。+short でも同じ (X-44)。
             * +yaml では警告を出さず、解析できないメッセージは何も表示しない (print_response_yaml()) */
            display_opts_t resp_dopt = *dopt;
            if (!preamble_done && !dopt->yaml && !axfr_state.is_axfr) {
                dag_parse_t ps0;
                dag_parse_message(resp, (size_t)n, &ps0);
                if (print_parse_diagnostics(resp, (size_t)n, &ps0, 0, dopt->query_header_only)) {
                    bad_packet = true;
                    break;
                }
                resp_dopt.parse_diag_done = true;
            }

            /* 見出しは署名の検証結果の後、最初の応答の前 (dig と同じ順) */
            if (!preamble_done) {
                print_lookup_preamble(qo, dopt, qname, qtype_s, server, port, use_tcp, pkt, pkt_len, no_hexdump_query);
                preamble_done = true;
            }

            const bool xfr_first = axfr_state.rr_count == 0;
            /* a truncated UDP answer that is asked again over TCP: it keeps its row, and without comments (+short, +nocomments, +noall) it is
             * not shown, as dig: nothing would set its records apart from those of the answer */
            const bool retry_follows = !use_tcp && !tc_retried && !eff_qo.ignore_tc && n >= 4 && (resp[2] & 0x02) != 0;
            if (!dopt->short_mode) {
                if (!dopt->yaml && !no_hexdump_response && dopt->show_comments) {
                    const char *resp_proto = "UDP";
                    if (qo->use_doh) {
                        resp_proto = (qo->doh_method == DOH_GET) ? (qo->doh_tls ? "HTTPS-GET" : "HTTP-GET") : (qo->doh_tls ? "HTTPS" : "HTTP");
                    } else if (qo->use_tls) {
                        resp_proto = "TLS";
                    } else if (use_tcp) {
                        resp_proto = "TCP";
                    }
                    if (use_tcp && (qtype == 252 || qtype == 251)) {
                        printf("Response message %d (%zd bytes, %s):\n", msg_index, n, resp_proto);
                    } else {
                        printf("Response (%zd bytes, %s):\n", n, resp_proto);
                    }
                    hexdump(resp, (size_t)n);
                    printf("\n");
                }
                if (dopt->yaml && axfr_state.is_axfr && ((resp[6] << 8) | resp[7]) == 0) {
                    /* dig +yaml: 失敗した転送はヘッダだけを出して "; Transfer failed." */
                    display_opts_t fail_dopt = *dopt;
                    fail_dopt.show_answer = fail_dopt.show_authority = fail_dopt.show_additional = false;
                    fail_dopt.show_comments = dopt->xfr_comments;
                    fail_dopt.show_question = dopt->xfr_question;
                    print_response_yaml(resp, (size_t)n, server, port, use_tcp, &fail_dopt);
                } else if (dopt->yaml && axfr_state.is_axfr) {
                    /* dig +yaml は転送の応答を RR だけで出す (OPT 疑似セクションと質問は出さない) */
                    display_opts_t xfr_dopt = *dopt;
                    xfr_dopt.show_comments = dopt->xfr_comments;
                    xfr_dopt.show_question = dopt->xfr_question;
                    if (dopt->onesoa && !axfr_state.is_ixfr) xfr_dopt.yaml_soas = xfr_first ? 1 : 2;
                    axfr_scan_message(&axfr_state, resp, (size_t)n);   /* the end of the transfer (the other output modes find it while printing) */
                    print_response_yaml(resp, (size_t)n, server, port, use_tcp, &xfr_dopt);
                } else if (dopt->yaml) {
                    print_response_yaml(resp, (size_t)n, server, port, use_tcp, dopt);
                } else if (dopt->show_comments || !retry_follows) {
                    print_response(resp, (size_t)n, &axfr_state, &resp_dopt);
                }
            } else {
                /* X-44: like dig +short, only the answers that parsed (a malformed RR and what follows it are not
                 * shown; the warning was printed above) */
                dag_parse_t short_ps;
                dag_parse_message(resp, (size_t)n, &short_ps);
                if (axfr_state.is_axfr) print_parse_diagnostics(resp, (size_t)n, &short_ps, xfr_first ? 1 : 2, dopt->query_header_only);   /* (of another answer: above) */
                uint16_t ancount = short_ps.count[1];
                size_t off = 12;
                uint16_t qdcount = short_ps.count[0];
                for (int k=0; k<qdcount; k++) {
                    size_t nxt; if(skip_wire_name(resp, n, off, &nxt)==0) off = nxt + 4;
                }
                for (int k=0; k<ancount; k++) {
                    char *name = NULL;
                    size_t nxt; if(expand_wire_name(resp, n, off, &nxt, &g_dag_arena, &name)==0) {
                        uint16_t type = (resp[nxt]<<8)|resp[nxt+1];
                        uint32_t ttl = ((uint32_t)resp[nxt+4]<<24)|((uint32_t)resp[nxt+5]<<16)|((uint32_t)resp[nxt+6]<<8)|resp[nxt+7];
                        uint16_t rdlen = (resp[nxt+8]<<8)|resp[nxt+9];
                        axfr_count_rr(&axfr_state);
                        if (type == 6) check_axfr_soa(&axfr_state, resp, n, name, &resp[nxt], rdlen);   /* (dig +short: +onesoa counts for nothing) */
                        if (!dopt->show_answer || retry_follows) {
                            off = nxt + 10 + rdlen;
                            continue;
                        }
                        if (dopt->explicit_ttlid) {
                            if (dopt->ttlunits) {
                                char ttl_str[32];
                                format_ttl_units(ttl, ttl_str, sizeof(ttl_str));
                                printf("%s ", ttl_str);
                            } else {
                                printf("%u ", ttl);
                            }
                        }
                        print_rdata(resp, n, type, nxt+10, rdlen, dopt);
                        if (dopt->identify) {
                            printf(" from server %s in %ld ms.", (g_last_server_ip[0] ? g_last_server_ip : server), elapsed_ms);
                        }
                        printf("\n");
                        off = nxt+10+rdlen;
                    } else break;
                }
            }


            if (axfr_state.is_axfr && (xfr_stream || response_full_rcode(resp, (size_t)n) != 0)) axfr_judge_message(&axfr_state, resp, (size_t)n, xfr_first && xfr_stream);
            if (xfr_stream && dopt->yaml) {   /* (dig +yaml says nothing, and the records before look like a zone) */
                dag_parse_t yaml_ps;
                dag_parse_message(resp, (size_t)n, &yaml_ps);
                if (yaml_ps.fatal) fprintf(stderr, ";; Got bad packet: %s: the zone transfer has ended before its last SOA\n", yaml_ps.fatal);
            }
            bool has_more = xfr_stream && !axfr_state.axfr_complete;

            if (has_more) {
                if (sres) g_server_count++;
                g_dag_suppress_stdout = saved_suppress || dopt->yaml;   /* (X-44: as for the first message) */
                const int next = axfr_next_message(tcp_sock, &eff_qo, pkt, pkt_len, resp, sizeof(resp), &n);
                g_dag_suppress_stdout = saved_suppress;
                if (next != 0) {
                    sres = NULL;
                    if (next < 0) xfr_cut = g_dag_recv_error ? g_dag_recv_error : "end of file";
                    else {
                        axfr_state.failed = true;
                        if (dopt->yaml) fprintf(stderr, ";; A message that is too short or has another question: the zone transfer has ended before its last SOA\n");
                    }
                    break;
                }
                if (msg_index < INT_MAX) msg_index++;   /* (no limit but the user's, as in dig: a message takes no memory once MAX_DAG_RESULT_ROWS are kept) */
                sres = alloc_result_row();
            } else {
                break;
            }
        } while (true);

        if (tcp_sock >= 0) {
            close(tcp_sock);
            tcp_sock = -1;
        }
        if ((!qo->keep_tcp_open || xfr_cut || axfr_state.failed) && axfr_state.is_axfr) {
            close_cached_tcp();
        }
        if (xfr_cut) {
            if (!dopt->yaml)
                printf(";; communications error to %s#%d: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port, xfr_cut);
            xfr_begun |= axfr_state.rr_count > 0;
            if (attempts < max_tries || (!xfr_begun && next_server(server_set, &server_part, &server, eff_qo.pref_family))) {
                preamble_carry = preamble_done;
                g_server_count = start_index;   /* (the rows of the attempt that was cut) */
                xfr_attempts = attempts < max_tries ? attempts : max_tries - 1;
                xfr_retry = true;
                memcpy(request_mac, sent_mac, sizeof(sent_mac));
                request_mac_len = sent_mac_len;
                continue;
            }
            if (dopt->yaml) printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n");
            else printf(";; no servers could be reached\n");
        }

        if (qo->want_tsig && axfr_state.is_axfr && axfr_state.axfr_complete && !axfr_state.failed) {
            if (!last_msg_had_tsig) {
                had_tsig_fail = true;
                if (last_msg_no_tsig) fprintf(stderr, ";; WARNING: final AXFR message MUST contain TSIG but none was found (RFC 8945 §5.4 violation)\n");
            }
        }

        if (sres) g_server_count++;

        clock_gettime(CLOCK_MONOTONIC, &end_ts);
        elapsed_usec = (end_ts.tv_sec - start_ts.tv_sec) * 1000000LL + (end_ts.tv_nsec - start_ts.tv_nsec) / 1000LL;
        elapsed_ms = (long)(elapsed_usec / 1000LL);

        if (g_results && g_server_count > 0 && start_index < g_server_count) {
            for (int i = start_index; i < g_server_count; i++) {
                g_results[i].elapsed_ms = elapsed_ms;
                g_results[i].msg_total = (msg_index > 1) ? msg_index : 0;
            }
        }

        if (!dopt->short_mode && !dopt->yaml && dopt->show_stats && !axfr_state.failed && !xfr_cut && !bad_packet
            && (dopt->show_comments || use_tcp || tc_retried || eff_qo.ignore_tc || n < 4 || !(resp[2] & 0x02))) {   /* (as above) */
            print_lookup_stats(dopt, qo, elapsed_usec, server, port, use_tcp, qtype == 252 || qtype == 251,
                               xfr_stream ? axfr_state.rr_count : (unsigned)total_records, msg_index, total_bytes, qo->want_tsig && had_tsig_fail);
        }
        if (tcp_sock >= 0) close(tcp_sock);
        if (xfr_cut) return 9;

        /* Intentional difference from dig: the truncated UDP answer is printed and recorded (comparison table,
         * +ldnsz) before the TCP retry (RFC 7766 §5), so the transport fallback can be inspected. */
        bool is_truncated = (!use_tcp && n >= 4 && (resp[2] & 0x02) != 0);
        if (is_truncated && !tc_retried) {
            if (eff_qo.ignore_tc) {
                if (!dopt->short_mode && !dopt->yaml && dopt->show_comments) {
                    fprintf(stderr, "\n;; Truncated response received, but +ignore specified; not retrying in TCP mode.\n");
                }
            } else {
                if (!dopt->short_mode && !dopt->yaml && dopt->show_comments) {   /* (dig: nothing with +nocomments / +noall) */
                    printf("\n;; Truncated, retrying in TCP mode.\n");
                }
                use_tcp = true;
                retry_tcp = true;
                tc_retried = true;
                repeat = true;
            }
        }
    } while (retry_tcp || xfr_retry);

    if (qo->check_dns64prefix) {
        run_dns64prefix_check(server, port, qo, use_tcp, no_hexdump_query, no_hexdump_response, dopt);
    }

    return 0;
}

/* 比較してよい行か: 同じ質問 (QNAME は大文字小文字を区別しない、QTYPE、QCLASS) への、同じ番号のメッセージ */
static bool results_comparable(const server_result_t *a, const server_result_t *b) {
    if (a->msg_index != b->msg_index) return false;
    if (a->resp_len < 12 || b->resp_len < 12 || a->qdcount != 1 || b->qdcount != 1) return false;
    size_t ao = 12, bo = 12;
    char *an = NULL, *bn = NULL;
    if (expand_wire_name(a->resp_buf, (size_t)a->resp_len, ao, &ao, &g_dag_arena, &an) != 0) return false;
    if (expand_wire_name(b->resp_buf, (size_t)b->resp_len, bo, &bo, &g_dag_arena, &bn) != 0) return false;
    if (ao + 4 > (size_t)a->resp_len || bo + 4 > (size_t)b->resp_len) return false;
    return strcasecmp(an, bn) == 0 && memcmp(a->resp_buf + ao, b->resp_buf + bo, 4) == 0;
}

/* show_table: +trace / +trace2 / +nssearch / +search の行はそれぞれ別の質問への応答なので、
 * 比較表は出さない (dig も出さない)。+ldnsz の URL は全行を使う。 */
KARIDNS_TOOL_FN void print_multi_server_summary(bool use_ldnsz, bool is_yaml, bool short_mode, bool show_comments, bool is_trace, bool show_table) {
    if (is_yaml || g_server_count == 0) return;

    /* the responses there are to compare.  The further messages of a transfer are parts of one response: each row has its own message number and
     * would be its own base, so a transfer from one server has nothing to compare (dig prints no table).  A truncated answer and its TCP retry are two */
    int responses = 0;
    for (int i = 0; i < g_server_count; i++)
        if (g_results[i].msg_index <= 1) responses++;

    /* one server: the table is a remark of dag's (dig has none), so +short, +nocomments and +noall leave it out; a list is asked for to be compared */
    if (responses > 1 && show_table && (g_rows_of_list || (!short_mode && show_comments))) {

    int max_server_len = 18;
    for (int i = 0; i < g_server_count; i++) {
        int len = strlen(g_results[i].server_ip);
        if (g_results[i].msg_total > 1) {
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s (msg %d/%d)", g_results[i].server_ip, g_results[i].msg_index, g_results[i].msg_total);
            len = strlen(tmp);
        }
        if (len > max_server_len) {
            max_server_len = len;
        }
    }

    printf("\n;; === MULTI-SERVER COMPARISON SUMMARY ===\n");
    
    // 2. ヘッダの出力 ( %-*s を使って動的幅を指定 )
    printf("%-*s | %-5s | %-7s | %3s | %3s | %3s | %-*s | %-6s | %s\n", 
           max_server_len, "SERVER", "PROTO", "RCODE", "ANS", "AUT", "ADD", 
           g_want_allcompare ? 13 : 10,
           g_want_allcompare ? "SEM_HASH(+TTL)" : "SEM_HASH", "TIME", "MATCH STATUS");
    
    // 3. 区切り線の出力 ( max_server_len の分だけ '-' を出力 )
    for (int i = 0; i < max_server_len; i++) printf("-");
    if (g_want_allcompare) {
        printf("-+-------+---------+-----+-----+-----+---------------+--------+------------------------\n");
    } else {
        printf("-+-------+---------+-----+-----+-----+------------+--------+------------------------\n");
    }

    for (int i = 0; i < g_server_count; i++) {
        server_result_t *r = &g_results[i];
        /* 基準は同じ質問への最初の完全な (TC=0) 応答。TC=0 の応答が無ければ (TCP でも TC=1 など) 同じ質問への
         * 最初の応答。-f で別々の名前を問い合わせた行どうしは比べない */
        server_result_t *base = NULL, *first = NULL;
        for (int j = 0; j < g_server_count && !base; j++) {
            if (g_results[j].resp_len > 0 && (&g_results[j] == r || results_comparable(&g_results[j], r))) {
                if (!first) first = &g_results[j];
                if (!g_results[j].tc) base = &g_results[j];
            }
        }
        if (!base) base = first ? first : r;

        const char *status_str = "";
        if (r == base) {
            status_str = "[BASE]";
        } else {
            // クエリID (2バイト) を除外してバイナリ比較
            if (r->resp_len == base->resp_len && r->resp_len >= 2 && 
                memcmp(r->resp_buf + 2, base->resp_buf + 2, r->resp_len - 2) == 0) {
                status_str = "MATCH_EXACT";
            } else if (r->rcode == base->rcode && (r->semantic_hash == base->semantic_hash || r->record_hash == base->record_hash)) {
                status_str = "MATCH_SEMANTIC";
            } else {
                status_str = "[DIFF]";
            }
        }

        // 4. データ行の出力 ( %-*s を使って動的幅を指定 )
        char label[128];
        if (r->msg_total > 1) {
            snprintf(label, sizeof(label), "%s (msg %d/%d)", r->server_ip, r->msg_index, r->msg_total);
        } else {
            snprintf(label, sizeof(label), "%s", r->server_ip);
        }
        char hash_str[32];
        snprintf(hash_str, sizeof(hash_str), "0x%08X", r->semantic_hash);
        printf("%-*s | %-5s | %-7s | %3d | %3d | %3d | %-*s | %4ldms | %s\n",
               max_server_len, label, r->proto, rcode_name(r->rcode),
               r->ancount, r->nscount, r->arcount,
               g_want_allcompare ? 13 : 10, hash_str,
               r->elapsed_ms, status_str);
    }
    
    // 5. フッター区切り線の出力
    for (int i = 0; i < max_server_len; i++) printf("-");
    if (g_want_allcompare) {
        printf("-+-------+---------+-----+-----+-----+---------------+--------+------------------------\n");
    } else {
        printf("-+-------+---------+-----+-----+-----+------------+--------+------------------------\n");
    }
    }
    
    // URL出力 (+ldnsz が指定された場合のみ)
    if (use_ldnsz) {
        if (is_trace || g_server_count > 1) {
            if (is_trace) {
                printf(";; View trace in browser:\n;; https://ldns.jp/trace/#c=");
            } else {
                printf(";; Compare details in browser:\n;; https://ldns.jp/diff/#c=");
            }
            for (int i = 0; i < g_server_count; i++) {
                server_result_t *r = &g_results[i];
                printf("%s", (i > 0) ? "," : "");
                bool is_ipv6 = (strchr(r->server_ip, ':') != NULL && r->server_ip[0] != '[');
                if (is_ipv6) {
                    printf("[%s]", r->server_ip);
                } else {
                    printf("%s", r->server_ip);
                }
                if (r->msg_total > 1) printf("/%d-%d", r->msg_index, r->msg_total);
                printf("|%s|%ld:", r->proto, r->elapsed_ms);
                print_ldnsz_payload(r->resp_buf, r->resp_len);
            }
        } else {
            printf(";; View details in browser:\n;; https://ldns.jp/#dnsz=");
            print_ldnsz_payload(g_results[0].resp_buf, g_results[0].resp_len);
        }
        printf("\n");
    }
}

/* End of one query of several (command-line tuples, batch-file lines): print its multi-server summary, unless
 * +nofail failover over a server list already did, and start the next one with an empty result table. */
void finish_query_tuple(const query_spec_t *s) {
    bool used_nofail = s->qo.nofail && !s->test_all && !s->do_trace && !s->do_trace2 && !s->do_nssearch &&
                       s->server_arg && strchr(s->server_arg, ',') != NULL;
    if (!used_nofail)
        print_multi_server_summary(s->use_ldnsz, s->dopt.yaml, s->dopt.short_mode, s->dopt.show_comments, s->do_trace || s->do_trace2,
                                   !(s->do_trace || s->do_trace2 || s->do_nssearch));
    g_server_count = 0;
    g_rows_of_list = false;
}


KARIDNS_TOOL_FN void usage(const char *prog) {
    (void)prog;
    printf(
        "Usage:  dag [@server] [-p port] [domain] [type] [options]\n"
        "\n"
        "Query & Target Arguments:\n"
        "  domain                       Domain name to query (default: '.')\n"
        "  type                         Record type (default: 'NS' for root '.', 'A' otherwise)\n"
        "                               (Use IXFR=serial for incremental zone transfer)\n"
        "  @server[:port]               Target server IPv4/IPv6 address or FQDN (default: system resolver)\n"
        "                               Supports direct port specification (e.g. @127.0.0.1:10053 or @[::1]:5353)\n"
        "                               Accepts comma-separated list to query multiple servers (e.g. @192.0.2.1,198.51.100.1:5353,203.0.113.1)\n"
        "  -p <port>                    Port number (default: 53)\n"
        "  -x <addr>                    Shortcut for reverse DNS lookups (IPv4/IPv6)\n"
        "  -c <class>                   Specify query class (IN, CH, HS, etc.) [default: IN]\n"
        "  -q <name>                    Explicitly specify query name\n"
        "  -t <type>                    Explicitly specify query type\n"
        "  -y [alg:]name:secret         Specify TSIG key in base64 format (e.g. -y hmac-sha256:keyname:secret==)\n"
        "  +tsig=[alg:]name:secret      Specify TSIG key (+tsig alternative for -y)\n"
        "  -k <keyfile>                 Load TSIG key or BIND SIG(0) (.private) keyfile\n"
        "  +sig0-pkey=<file>            Specify SIG(0) private key file (PEM or BIND .private format)\n"
        "  +sig0-name=<name>            Specify Signer's Name for SIG(0) record\n"
        "  +sig0-alg=<N>                Override DNSSEC algorithm number for SIG(0) (8, 13, 14, 15, 18; default: auto)\n"
        "  +sig0-keytag=<N>             Override Key Tag for SIG(0) record (default: auto)\n"
        "  +[no]sig0                    Enable/disable SIG(0) transaction signing\n"
        "  -4 / -6                      Force IPv4 or IPv6 query transport\n"
        "  -b <addr>[#port]             Bind source IP address and port; its family only, as with -4 / -6\n"
        "  -f <file>                    Batch mode (read queries from file)\n"
        "  -r                           Do not read ~/.digrc\n"
        "  -m                           Enable memory allocation debugging\n"
        "  -u                           Display query times in microseconds (usec)\n"
        "  -h, --help                   Display this help message and exit\n"
        "  -v, --version                Display version information and exit\n"
        "\n"
        "The +options follow dig 9.20: a keyword may be abbreviated (+shor = +short, +ti=5 = +timeout=5, +com = +comments,\n"
        "+co = +coflag, +do = +dnssec), \"no\" may be in any case, and a value given to an option without one is ignored\n"
        "(+short=1 = +short). Options only dag has (+glue, +hexdump, +udp, +trace2, ...) take their exact spelling.\n"
        "  Example: dag example.com A @127.0.0.1 +noall +ans +shor\n"
        "\n"
        "Transport & Protocol Options:\n"
        "  +[no]tcp                     Use TCP transport (+[no]vc)\n"
        "  +udp                         Force UDP transport (opposite of +tcp)\n"
        "  +[no]tls                     Use DNS-over-TLS (DoT) [default port: 853]\n"
        "  +[no]tls-ca[=file]           Verify the server's certificate (system store or CA file); implies DoT, or with +https DoH\n"
        "  +tls-certfile=file           Load client TLS certificate chain from file; implies +tls-ca, needs +tls-keyfile\n"
        "  +tls-keyfile=file            Load client TLS private key from file; implies +tls-ca, needs +tls-certfile\n"
        "  +tls-hostname=host           The name in the SNI and in the server's certificate; implies +tls-ca\n"
        "  +[no]https[=endpoint]        Use DNS-over-HTTPS (DoH) mode (+http) [default endpoint: /dns-query, port: 443]\n"
        "  +[no]https-get[=endpoint]    Use GET method instead of POST for DoH\n"
        "  +[no]https-post[=endpoint]   Use POST method for DoH\n"
        "  +[no]http-plain[=endpoint]   Use plain HTTP DNS mode, no TLS [default endpoint: /dns-query, port: 80]\n"
        "  +[no]http-plain-get[=ep]     Use GET method for plain HTTP (+http-get)\n"
        "  +[no]http-plain-post[=ep]    Use POST method for plain HTTP (+http-post)\n"
        "  +[no]http[=endpoint]         Abbreviation of +https, as in dig 9.20 (plain HTTP is +http-plain)\n"
        "  +[no]http-get[=endpoint]     Alias for +http-plain-get\n"
        "  +[no]http-post[=endpoint]    Alias for +http-plain-post\n"
        "  +[no]proxy[=spec]            Inject PROXYv2 transport header ahead of any TLS handshake (e.g. +proxy=192.0.2.1#1234-192.0.2.2#53)\n"
        "  +[no]proxy-plain[=spec]      Alias for +proxy (retained for dig/kdig compatibility); behaves identically\n"
        "  +[no]keepalive               Send EDNS TCP keepalive option (RFC 7828; also over UDP, like dig)\n"
        "  +[no]keepopen                Keep TCP socket open between consecutive queries (RFC 7766)\n"
        "  +[no]dns64prefix             Query IPv4-only prefix from ipv4only.arpa (RFC 7050)\n"
        "  +timeout=N, +time=N          Query timeout in seconds [5]\n"
        "  +tries=N / +retry=N          Number of query attempts [1]\n"
        "  +[no]rec, +[no]recurse      Set / clear RD (Recursion Desired) bit (+[no]rdflag) [on; off for ANY unless given]\n"
        "  +[no]adflag                  Set / clear AD (Authenticated Data) bit in query\n"
        "  +[no]cdflag                  Set / clear CD (Checking Disabled) bit in query\n"
        "  +[no]aaflag                  Set / clear AA (Authoritative Answer) bit in query (+[no]aaonly)\n"
        "  +[no]tcflag                  Set / clear TC (Truncated) bit in query\n"
        "  +[no]raflag                  Set / clear RA (Recursion Available) bit in query\n"
        "  +[no]zflag                   Set / clear Z (Reserved) bit in query\n"
        "  +opcode=N, +noopcode         Override DNS Opcode in query header (0=QUERY, 2=STATUS, 5=UPDATE, etc.); +noopcode resets it\n"
        "  +qid=N                       Explicitly specify DNS query ID (0-65535)\n"
        "  +[no]ignore                  Ignore TC flag and do not retry via TCP\n"
        "  +tcp-mss=N                   Force TCP Maximum Segment Size (MSS) to N bytes\n"
        "  +tcp-window=N                Force TCP Receive/Send Window Size to N bytes\n"
        "  +[no]fail                    Do not try next server if SERVFAIL is received\n"
        "  +[no]trace                   Trace delegation hierarchy down from root servers (honors +tcp; falls back to TCP on truncated responses;\n"
        "                               ignores ADDITIONAL section unless +glue is given; implies +noadditional,\n"
        "                               +dnssec and +authority like dig (later options override them);\n"
        "                               stops at a CNAME answer like dig, +trace2 follows it)\n"
        "  +[no]trace2[=brief|normal|verbose]\n"
        "                               Resolve iteratively like a full resolver (BIND/Unbound) without any local resolver:\n"
        "                               primes from built-in root hints (or @server), resolves glueless NS names itself.\n"
        "                               normal: one-line summary per NS-name sub-resolution; verbose: show every sub query;\n"
        "                               brief: main delegation path only. -p applies to every hop. Implies +noadditional\n"
        "  +[no]qmin / +qmin=a|ns|off   QNAME minimisation for +trace2 (RFC 9156). a: probe with A (default when enabled),\n"
        "                               ns: probe with NS (RFC 7816 style) [default: off]\n"
        "  +roothints=FILE              Root hints file (named.root format) for +trace2 priming\n"
        "  +trace2-maxqueries=N         Abort +trace2 after N queries in total [default: 200]\n"
        "  +[no]nssearch                Search all authoritative nameservers for zone (honors +tcp; falls back to TCP; uses +noglue by default)\n"
        "  +[no]glue                    Use Glue records (A/AAAA) from ADDITIONAL section for +trace / +nssearch\n"
        "                               (+noglue: ignore ADDITIONAL and resolve NS names via resolver) [default: +noglue]\n"
        "  +glue=all|indomain           all: same as +glue; indomain: trust only glue whose NS target is under the\n"
        "                               NS owner (BIND named 9.18.41/9.20.15+ strict glue), resolve the rest\n"
        "                               +trace2: default = +glue (glue within the referring zone's bailiwick);\n"
        "                               out-of-bailiwick glue is always ignored and reported\n"
        "  +[no]search / +[no]defname   Use search list defined in /etc/resolv.conf\n"
        "  +domain=domain               Set default search domain\n"
        "  +ndots=N                     Set search NDOTS threshold\n"
        "\n"
        "EDNS0 Extension Options:\n"
        "  +[no]edns[=N]                Send EDNS with version N (+noedns: no OPT record) [on, 0; like dig]\n"
        "                               (UPDATE and NOTIFY messages get no OPT unless an EDNS option is given)\n"
        "  +bufsize=N                   Set EDNS0 advertised UDP buffer size [1232]\n"
        "  +[no]dnssec                  Request DNSSEC records by setting DO (DNSSEC OK) bit (+[no]do)\n"
        "  +[no]cookie[=hex]            Send EDNS COOKIE option with optional client/server cookie hex [on; like dig]\n"
        "  +[no]badcookie               On BADCOOKIE retry with the returned server cookie, then over TCP (RFC 7873)\n"
        "  +[no]showbadcookie           Display diagnostic message when BADCOOKIE retry occurs\n"
        "  +subnet=addr[/prefix]        Send EDNS Client Subnet (ECS) option (e.g. +subnet=192.0.2.0/24)\n"
        "  +[no]nsid                    Request Name Server Identifier (NSID) option (RFC 5001)\n"
        "  +padding[=N]                 Add EDNS padding option with block size N (RFC 7830/8467)\n"
        "  +ednsopt=code[:hex]          Send custom EDNS option by code and hex payload (e.g. +ednsopt=65001:0102)\n"
        "  +noednsopt                   Clear all configured custom EDNS options\n"
        "  +ednsflags=N                 Set raw EDNS Z flag bits in OPT record\n"
        "  +[no]coflag                  Set Compact Answers OK (CO) flag bit in OPT record (+[no]co)\n"
        "  +[no]deflag                  Set the Delegation Extensions (DE) flag bit in OPT record: the client knows DELEG; +trace then follows DELEG\n"
        "  +[no]ednsnegotiation         Enable/disable EDNS version negotiation fallback on BADVERS\n"
        "  +[no]showbadvers             Display diagnostic message when BADVERS fallback occurs\n"
        "\n"
        "Display & Formatting Options:\n"
        "  +[no]short                   Display concise short-form answer data only\n"
        "  +[no]multiline, +[no]multi   Display multiline format for SOA, DNSKEY, and RRSIG records\n"
        "  +[no]yaml                    Output parsed response in structured YAML format\n"
        "  +[no]ttlunits                Display TTL values in human-readable time units (w/d/h/m/s)\n"
        "  +[no]class                   Display / suppress CLASS field in resource records\n"
        "  +[no]ttlid                   Display / suppress TTL field in resource records\n"
        "  +[no]unknownformat           Format record RDATA using RFC 3597 unknown type syntax (\\#)\n"
        "  +[no]crypto                  Display / suppress cryptographic key fields in DNSKEY/DS\n"
        "  +[no]rrcomments              Display key comments (on by default with +multiline, like dig)\n"
        "  +[no]comments                Toggle comment banners and section header comments\n"
        "  +[no]cmd                     Toggle command line header banner (; <<>> dag <<>> ...)\n"
        "  +[no]stats                   Toggle query timing and server statistics section\n"
        "  +[no]question                Toggle QUESTION section display\n"
        "  +[no]answer                  Toggle ANSWER section display\n"
        "  +[no]authority               Toggle AUTHORITY section display\n"
        "  +[no]additional              Toggle ADDITIONAL section display\n"
        "  +[no]all                     Set or clear all display flags at once (including the hex dumps)\n"
        "  +[no]qr                      Display outgoing query packet representation before sending\n"
        "  +[no]identify                Display responding server IP in short-mode responses\n"
        "  +[no]idn                     Convert Internationalized Domain Names (IDN) (+[no]idnin / +[no]idnout)\n"
        "  +[no]onesoa                  Display only the first SOA record during AXFR transfers\n"
        "  +[no]expandaaaa              Display IPv6 AAAA addresses in fully expanded 8-field format\n"
        "  +[no]split=N                 Split long hex and base64 fields into N-character chunks [56]\n"
        "  +[no]besteffort              Accepted for dig compatibility (malformed answers are shown like dig)\n"
        "  +[no]expire                  Send the EDNS EXPIRE option (RFC 7314)\n"
        "  +[no]showsearch              Also print the NXDOMAIN lookups of search list processing\n"
        "\n"
        "Dynamic DNS Update Options (RFC 2136):\n"
        "  --update-add <RR>            Add resource record (e.g. --update-add 'host.example.com 300 IN A 192.0.2.1')\n"
        "  --update-del <name> [type]   Delete RRset or all records on name (e.g. --update-del 'host.example.com A')\n"
        "  --update-del-exact <RR>      Delete specific RR matching full RDATA (e.g. --update-del-exact 'host.example.com 300 IN A 192.0.2.1')\n"
        "  --prereq-yxdomain <name>     Prerequisite: Domain name must exist (in use)\n"
        "  --prereq-nxdomain <name>     Prerequisite: Domain name must NOT exist (not in use)\n"
        "  --prereq-yxrrset <name> <type> [rdata]\n"
        "                               Prerequisite: RRset must exist (optionally matching specified RDATA value)\n"
        "  --prereq-nxrrset <name> <type>\n"
        "                               Prerequisite: RRset must NOT exist\n"
        "  --prereq=<expr>              Specify prerequisite expression (e.g. --prereq='yxdomain:host.example.com')\n"
        "  The RDATA of --update-add, --update-del-exact and --prereq-yxrrset may use the RFC 3597 generic form\n"
        "  \"\\# <length> <hex>\" for any type (e.g. 'host.example.com 300 IN TYPE65534 \\# 0').\n"
        "  Example:\n"
        "    dag example.com SOA @127.0.0.1 -k /etc/rndc.key --update-add 'web.example.com 3600 IN A 192.0.2.80'\n"
        "    dag example.com SOA @127.0.0.1 +qr --update-add 'web.example.com 300 IN TXT \\# 4 03610062'\n"
        "\n"
        "KariDNS / dag Unique Features & Protocol Fuzzing:\n"
        "  +[no]ldnsz                   Print ldns.jp inspection URLs for the wire-format query/response\n"
        "                               (diff URL for several servers, trace viewer URL with +trace)\n"
        "                               Example: dag example.com A @127.0.0.1 +ldnsz\n"
        "  +[no]allcompare              Include TTLs in the multi-server semantic comparison (SEM_HASH(+TTL))\n"
        "                               Example: dag example.com A @192.0.2.1,198.51.100.1,203.0.113.1 +allcompare\n"
        "  +mqtype=TYPE[,TYPE...]       Send Multiple QTYPE EDNS option (RFC 10029)\n"
        "                               Example: dag example.com A @127.0.0.1 +mqtype=A,AAAA,HTTPS\n"
        "  +[no]header-only             Send DNS query packet without a QUESTION section\n"
        "  +[no]hexdump                 Show/suppress raw packet hex dumps for query and response\n"
        "  +[no]hexdump-query           Show/suppress raw query packet hex dump\n"
        "  +[no]hexdump-response        Show/suppress raw response (and discarded response) hex dump\n"
        "  +fuzztime[=N]                [TEST-ONLY] Override TSIG time_signed with a fixed\n"
        "                               timestamp (default 1646972129) instead of current time,\n"
        "                               for reproducible TSIG MAC testing. Do not use against\n"
        "                               production TSIG keys.\n"
        "  --hex=<hex> | --hex <hex>    Send raw hex payload directly as DNS query packet\n"
        "                               Example: dag @127.0.0.1 --hex '000101000001000000000000076578616d706c6503636f6d0000010001'\n"
        "  --break <kind>[=<param>]     Inject deliberate protocol anomalies / mutations into query packet\n"
        "                               Examples:\n"
        "                                 dag example.com A @127.0.0.1 --break oversized-qname\n"
        "                                 dag example.com A @127.0.0.1 --break compression-loop\n"
        "                                 dag example.com A @127.0.0.1 --break too-short=2\n"
        "                                 dag example.com A @127.0.0.1 --break all\n"
        "  --break-help                 Display list of all supported --break anomaly mutation kinds\n"
    );
}

KARIDNS_TOOL_FN bool make_reverse_name(const char *ip_str, char *out_name, size_t out_len) {
    struct in6_addr a6;
    char *ptr = out_name;
    if (inet_pton(AF_INET6, ip_str, &a6) == 1) {
        uint8_t *p = a6.s6_addr;
        for (int i = 15; i >= 0; i--) {
            int n = snprintf(ptr, out_len - (ptr - out_name), "%x.%x.", p[i] & 0x0F, p[i] >> 4);
            if (n < 0 || (size_t)n >= out_len - (ptr - out_name)) return false;
            ptr += n;
        }
        int n = snprintf(ptr, out_len - (ptr - out_name), "ip6.arpa");
        return n >= 0 && (size_t)n < out_len - (ptr - out_name);
    }
    /* anything else: dig reverses what stands between the dots, whatever it is ("1.2", "0/26.2.0.192" of RFC 2317, get_reverse()) */
    if (*ip_str == '\0') return false;
    for (const char *end = ip_str + strlen(ip_str);;) {
        const char *start = end;
        while (start > ip_str && start[-1] != '.') start--;
        int n = snprintf(ptr, out_len - (ptr - out_name), "%.*s.", (int)(end - start), start);
        if (n < 0 || (size_t)n >= out_len - (ptr - out_name)) return false;
        ptr += n;
        if (start == ip_str) break;
        end = start - 1;
    }
    int n = snprintf(ptr, out_len - (ptr - out_name), "in-addr.arpa");
    return n >= 0 && (size_t)n < out_len - (ptr - out_name);
}


/*
 * /etc/resolv.conf (Windows: GetNetworkParams) から最初の nameserver を読み取って返す。
 * 見つからなければパブリックDNS (1.1.1.1) または 127.0.0.1 をフォールバックとして使用。
 */

/* family: AF_UNSPEC, or the one -4 / -6 / -b asks for.  With no nameserver of it: localhost of that family, as dig.  *listed: the system's list names the one returned */
static const char *get_system_resolver_family(int family, bool *listed) {
    static char resolver[256];
    if (listed) *listed = false;
#ifdef _WIN32
    FIXED_INFO *pFixedInfo = NULL;
    ULONG ulOutBufLen = sizeof(FIXED_INFO);
    pFixedInfo = (FIXED_INFO *)malloc(ulOutBufLen);
    if (pFixedInfo) {
        if (GetNetworkParams(pFixedInfo, &ulOutBufLen) == ERROR_BUFFER_OVERFLOW) {
            free(pFixedInfo);
            pFixedInfo = (FIXED_INFO *)malloc(ulOutBufLen);
        }
        if (pFixedInfo && GetNetworkParams(pFixedInfo, &ulOutBufLen) == NO_ERROR) {
            IP_ADDR_STRING *pIPAddr = &pFixedInfo->DnsServerList;
            while (pIPAddr) {
                if (family != AF_INET6 && pIPAddr->IpAddress.String[0] != '\0' &&   /* (GetNetworkParams() lists IPv4 servers only) */
                    strcmp(pIPAddr->IpAddress.String, "0.0.0.0") != 0) {
                    snprintf(resolver, sizeof(resolver), "%s", pIPAddr->IpAddress.String);
                    free(pFixedInfo);
                    if (listed) *listed = true;
                    return resolver;
                }
                pIPAddr = pIPAddr->Next;
            }
        }
        if (pFixedInfo) free(pFixedInfo);
    }
    snprintf(resolver, sizeof(resolver), "%s", family == AF_INET6 ? "::1" : "1.1.1.1");
    return resolver;
#else
    const char *localhost = family == AF_INET6 ? "::1" : "127.0.0.1";
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) {
        snprintf(resolver, sizeof(resolver), "%s", localhost);
        return resolver;
    }
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || *p == '\n') continue;
        if (strncmp(p, "nameserver", 10) == 0 && (p[10] == ' ' || p[10] == '\t')) {
            p += 10;
            while (*p == ' ' || *p == '\t') p++;
            char *end = p + strlen(p) - 1;
            while (end > p && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t')) *end-- = '\0';
            if (family != AF_UNSPEC && (strchr(p, ':') ? AF_INET6 : AF_INET) != family) continue;
            snprintf(resolver, sizeof(resolver), "%s", p);
            fclose(fp);
            if (listed) *listed = true;
            return resolver;
        }
    }
    fclose(fp);
    snprintf(resolver, sizeof(resolver), "%s", localhost);
    return resolver;
#endif
}

const char *dag_system_resolver(int family) { return get_system_resolver_family(family, NULL); }

KARIDNS_TOOL_FN int get_system_search_domains(char domains[][256], int max_domains) {
#ifdef _WIN32
    (void)domains; (void)max_domains;
    return 0;
#else
    int count = 0;
    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == ';' || *p == '\n') continue;
        if ((strncmp(p, "search", 6) == 0 && (p[6] == ' ' || p[6] == '\t')) ||
            (strncmp(p, "domain", 6) == 0 && (p[6] == ' ' || p[6] == '\t'))) {
            count = 0; // search と domain は相互排他で最後のインスタンスが有効
            p += 6;
            char *tok = strtok(p, " \t\r\n");
            while (tok && count < max_domains) {
                snprintf(domains[count++], 256, "%s", tok);
                tok = strtok(NULL, " \t\r\n");
            }
        }
    }
    fclose(fp);
    return count;
#endif
}

KARIDNS_TOOL_FN int run_single_job(const char *qname, const char *qtype_s, const char *server_arg, int port,
                          bool use_tcp, bool force_udp, bool test_all, bool norecurse,
                          bool adflag, bool cdflag, bool aaflag, bool tcflag, bool zflag,
                          bool no_hexdump_query, bool no_hexdump_response,
                          query_opts_t qo, const char *hex_payload, const display_opts_t *dopt);


KARIDNS_TOOL_FN_INLINE void add_search_candidate(char candidates[8][512], int *count, const char *prefix, const char *suffix) {
    if (!count || *count >= 8) return;
    int written;
    if (suffix && *suffix) {
        written = snprintf(candidates[*count], sizeof(candidates[0]), "%s.%s", prefix, suffix);
    } else {
        written = snprintf(candidates[*count], sizeof(candidates[0]), "%s", prefix);
    }
    if (written < 0 || (size_t)written >= sizeof(candidates[0])) {
        fprintf(stderr, ";; warning: search-list candidate exceeds maximum buffer size, skipping\n");
        return;
    }
    (*count)++;
}

/* One entry of an @ list: NAME, NAME:PORT, NAME#PORT, [IPv6] or [IPv6]:PORT.  Returns the name (in tok, which is changed) */
static const char *split_server_entry(char *tok, int port, int *srv_port, bool quiet) {
    *srv_port = port; // -p のデフォルト値
    char *hash = strchr(tok, '#');
    if (hash) {
        *hash = '\0';
        char *endptr;
        long p = strtol(hash + 1, &endptr, 10);
        if (*endptr == '\0' && p > 0 && p <= 65535) {
            *srv_port = (int)p;
        } else {
            if (!quiet) fprintf(stderr, "warning: invalid port '%s' for server '%s'; using default %d\n", hash + 1, tok, port);
        }
    } else if (tok[0] == '[') {
        // [IPv6]:port 記法
        char *close = strchr(tok, ']');
        if (close) {
            *close = '\0';
            tok++; // '[' をスキップ
            if (close[1] == ':' && close[2] != '\0') {
                char *endptr;
                long p = strtol(close + 2, &endptr, 10);
                if (*endptr == '\0' && p > 0 && p <= 65535) {
                    *srv_port = (int)p;
                } else {
                    if (!quiet) fprintf(stderr, "warning: invalid port '%s' for server '%s'; using default %d\n", close + 2, tok, port);
                }
            }
        } else {
            if (!quiet) fprintf(stderr, "warning: unclosed IPv6 bracket in server entry '%s'\n", tok);
        }
    } else {
        // IPv4/FQDN: 最後の ':' をポート区切りとして扱う
        char *first_colon = strchr(tok, ':');
        if (first_colon && !strchr(first_colon + 1, ':')) {
            // ':' が1つだけ → IPv4:port
            *first_colon = '\0';
            char *endptr;
            long p = strtol(first_colon + 1, &endptr, 10);
            if (*endptr == '\0' && p > 0 && p <= 65535) {
                *srv_port = (int)p;
            } else {
                if (!quiet) fprintf(stderr, "warning: invalid port '%s' for server '%s'; using default %d\n", first_colon + 1, tok, port);
            }
        }
    }
    return tok;
}

KARIDNS_TOOL_FN int run_single_job(const char *qname, const char *qtype_s, const char *server_arg, int port,
                          bool use_tcp, bool force_udp, bool test_all, bool norecurse,
                          bool adflag, bool cdflag, bool aaflag, bool tcflag, bool zflag,
                          bool no_hexdump_query, bool no_hexdump_response,
                          query_opts_t qo, const char *hex_payload, const display_opts_t *dopt) {
    char search_candidates[8][512];
    int candidate_count = 0;

    size_t qname_len = strlen(qname);
    bool is_absolute = dns_name_len_no_root(qname, qname_len) != qname_len;   /* ("a\." is relative: its dot is escaped) */
    int num_dots = 0, labels = 1;
    for (const char *p = qname; *p; p++) {
        if (*p == '.') num_dots++, labels++;
        else if (*p == '\\' && p[1] && *++p == '.') num_dots++;   /* (dig counts an escaped dot as a dot, but it ends no label) */
    }
    int req_ndots = (qo.ndots >= 0) ? qo.ndots : 1;
    if (qo.use_search_list && !is_absolute) {
        if (num_dots < req_ndots) {
            /* 1. サーチドメインを先に追加 */
            if (qo.search_domain && *qo.search_domain) {
                add_search_candidate(search_candidates, &candidate_count, qname, qo.search_domain);
            } else {
                char domains[4][256];
                int count = get_system_search_domains(domains, 4);
                for (int i = 0; i < count && candidate_count < 6; i++) {
                    add_search_candidate(search_candidates, &candidate_count, qname, domains[i]);
                }
            }
            /* 2. 生のドメイン (qname) を最後に追加 */
            add_search_candidate(search_candidates, &candidate_count, qname, NULL);
        } else {
            /* 1. 生のドメイン (qname) を先に追加 */
            add_search_candidate(search_candidates, &candidate_count, qname, NULL);
            /* 2. dig goes on with the search list only for a name of at most ndots labels (next_origin()); with ndots dots or more, that is
             *    a name with an escaped dot (a\.b) only */
            if (labels <= req_ndots) {
                if (qo.search_domain && *qo.search_domain) {
                    add_search_candidate(search_candidates, &candidate_count, qname, qo.search_domain);
                } else {
                    char domains[4][256];
                    int count = get_system_search_domains(domains, 4);
                    for (int i = 0; i < count && candidate_count < 6; i++) {
                        add_search_candidate(search_candidates, &candidate_count, qname, domains[i]);
                    }
                }
            }
        }
    } else {
        add_search_candidate(search_candidates, &candidate_count, qname, NULL);
    }

    if (!server_arg) return 1;
    char *server_list_buf = strdup(server_arg);
    if (!server_list_buf) { perror("strdup"); return 1; }
    const char *servers[MAX_DAG_SERVERS];
    int server_ports[MAX_DAG_SERVERS];
    int server_count = 0;
    {
        char *save = NULL;
        char *tok = strtok_r(server_list_buf, ",", &save);
        while (tok) {
            while (*tok == ' ' || *tok == '\t') tok++;
            char *end = tok + strlen(tok);
            while (end > tok && isspace((unsigned char)end[-1])) {
                *--end = '\0';
            }

            if (*tok == '\0') {
                fprintf(stderr, "warning: skipping empty server entry\n");
            } else if (server_count >= MAX_DAG_SERVERS) {
                fprintf(stderr, "warning: too many servers specified, only the first %d will be used\n", MAX_DAG_SERVERS);
                break;
            } else {
                int srv_port = 0;
                const char *name = split_server_entry(tok, port, &srv_port, false);
                servers[server_count] = name;
                server_ports[server_count] = srv_port;
                server_count++;
            }
            tok = strtok_r(NULL, ",", &save);
        }
    }
    if (server_count > 1) g_rows_of_list = true;
    if (server_count == 0) {
        fprintf(stderr, "Server must start with '@', e.g. @192.0.2.1 or @192.0.2.1:10053,192.0.2.2\n");
        free(server_list_buf);
        return 1;
    }

    // AXFR, IXFRまたはANYの場合は自動的にTCPモードに昇格（+udpが明示されていない場合、BIND 9 dig / RFC 8482 / RFC 1995準拠）
    uint16_t xfr_any_t = 0;   /* (TYPE252 / TYPE251 / TYPE255 too: dig parses them to the same types, dns_rdatatype_fromtext()) */
    if ((strncasecmp(qtype_s, "IXFR", 4) == 0 || (resolve_qtype(qtype_s, &xfr_any_t) && (xfr_any_t == 251 || xfr_any_t == 252 || xfr_any_t == 255))) && !force_udp) {
        use_tcp = true;
    }

    for (int i = 0; i < g_break_count; i++) {
        if (is_tcp_only_break(g_breaks[i].kind) && !use_tcp) {
            fprintf(stderr, "error: this --break kind requires --tcp\n");
            free(server_list_buf);
            return 1;
        }
    }
    if (candidate_count == 0) {
        fprintf(stderr, ";; No valid search candidates remaining\n");
        free(server_list_buf);
        return 1;
    }
    qo.query_id = (uint16_t)(arc4random() & 0xFFFF);

    int last_overall_rc = 0;
    bool has_any_success = false;
    for (int ci = 0; ci < candidate_count; ci++) {
        const char *cur_qname = search_candidates[ci];
        int cand_row_start = g_server_count;
        if (ci > 0) dag_another_lookup();   /* (the answer before it came: the status of one too many is 1) */
        qo.search_more = (ci < candidate_count - 1);
        qo.no_cmd_banner = (ci > 0 && dopt->show_query_message);

        if (qo.nofail && server_count > 1 && !test_all) {
            for (int si = 0; si < server_count; si++) {
                const char *server = servers[si];
                int srv_port = server_ports[si];
                bool is_last = (si == server_count - 1);
                if (si > 0) g_lookups = 0;

                int rc = run_test(NULL, cur_qname, qtype_s, server, srv_port, use_tcp, norecurse,
                                  adflag, cdflag, aaflag, tcflag, zflag,
                                  no_hexdump_query, no_hexdump_response, &qo, hex_payload, dopt);
                last_overall_rc = rc;
                if (rc == 0) has_any_success = true;

                uint8_t last_rcode = 2; // Default to SERVFAIL if no response
                if (g_server_count > 0) {
                    last_rcode = g_results[g_server_count - 1].rcode;
                }

                if (rc == 0 && last_rcode != 2) {
                    break;
                }
                if (!is_last) {
                    fprintf(stderr, ";; Server %s failed (SERVFAIL or no response), trying next server...\n", server);
                }
            }
        } else {
            for (int si = 0; si < server_count; si++) {
                const char *server = servers[si];
                int srv_port = server_ports[si];
                if (si > 0) g_lookups = 0;

                if (server_count > 1 && !dopt->yaml) {   /* (+yaml: a document) */
                    printf("\n;; ===============================================\n");
                    printf(";; Server: %s\n", server);
                    printf(";; ===============================================\n");
                }

                if (test_all) {
                    if (strcmp(cur_qname, ".") == 0) cur_qname = "example.com";
                    struct {
                        const char *name; break_kind_t kind; long param; bool tcp;
                        bool cdflag; bool zflag; bool aaflag; bool tcflag;
                        int padding; int edns_code;
                    } all_tests[] = {
                        {"Compression Loop", BRK_COMPRESSION_LOOP, 0, false, false,false,false,false, -1, -1},
                        {"Compression Forward", BRK_COMPRESSION_FORWARD, 0, false, false,false,false,false, -1, -1},
                        {"Label Too Long", BRK_LABEL_TOO_LONG, 100, false, false,false,false,false, -1, -1},
                        {"Reserved Length Bits", BRK_RESERVED_LENGTH_BITS, 0, false, false,false,false,false, -1, -1},
                        {"Oversized QNAME", BRK_OVERSIZED_QNAME, 0, false, false,false,false,false, -1, -1},
                        {"Override QDCOUNT", BRK_QDCOUNT, 2, false, false,false,false,false, -1, -1},
                        {"Truncated Question", BRK_TRUNCATED_QUESTION, 0, false, false,false,false,false, -1, -1},
                        {"Fake OPT RDLEN", BRK_OPT_RDLEN, 500, false, false,false,false,false, -1, -1},
                        {"Override ARCOUNT", BRK_ARCOUNT, 10, false, false,false,false,false, -1, -1},
                        {"Override OPCODE", BRK_OPCODE, 15, false, false,false,false,false, -1, -1},
                        {"Set QR Bit", BRK_QR_BIT, 0, false, false,false,false,false, -1, -1},
                        {"Notify No Question", BRK_NOTIFY_NO_QUESTION, 0, false, false,false,false,false, -1, -1},
                        {"Too Short Packet", BRK_TOO_SHORT, 0, false, false,false,false,false, -1, -1},
                        {"TCP Length Overclaim", BRK_TCP_LENGTH_OVERCLAIM, 50, true, false,false,false,false, -1, -1},
                        {"TCP Zero Length", BRK_TCP_ZERO_LENGTH, 0, true, false,false,false,false, -1, -1},
                        {"TCP Idle Hold", BRK_TCP_IDLE_HOLD, 2, true, false,false,false,false, -1, -1},
                        {"Bogus EDNS Option", BRK_NONE, 0, false, false,false,false,false, -1, 65535},
                        {"Z-Flag Set", BRK_NONE, 0, false, false,true,false,false, -1, -1},
                        {"AA-Flag Set", BRK_NONE, 0, false, false,false,true,false, -1, -1},
                        {"CD-Flag Set", BRK_NONE, 0, false, true,false,false,false, -1, -1},
                        {"TC-Flag Set", BRK_NONE, 0, false, false,false,false,true, -1, -1},
                        {"Massive Padding", BRK_NONE, 0, false, false,false,false,false, 2000, -1},
                    };

                    qo.timeout_sec = 1;
                    qo.time_default = false;
                    qo.tries = 1;

                    for (size_t t = 0; t < sizeof(all_tests)/sizeof(all_tests[0]); t++) {
                        g_break_count = 0;
                        if (all_tests[t].kind != BRK_NONE) {
                            g_breaks[0].kind = all_tests[t].kind;
                            g_breaks[0].param = all_tests[t].param;
                            g_breaks[0].has_param = true;
                            g_break_count = 1;
                        }
                        
                        query_opts_t t_qo = qo;
                        t_qo.search_more = false;
                        if (all_tests[t].edns_code >= 0) {
                            t_qo.want_opt = true;
                            t_qo.custom_edns_opts[0].code = all_tests[t].edns_code;
                            t_qo.custom_edns_opts[0].len = 4;
                            t_qo.custom_edns_opts[0].data[0] = 0xDE;
                            t_qo.custom_edns_opts[0].data[1] = 0xAD;
                            t_qo.custom_edns_opts[0].data[2] = 0xBE;
                            t_qo.custom_edns_opts[0].data[3] = 0xEF;
                            t_qo.custom_edns_opt_count = 1;
                        }
                        if (all_tests[t].padding >= 0) {
                            t_qo.want_opt = true;
                            t_qo.want_padding = true;
                            t_qo.padding_size = all_tests[t].padding;
                        }

                        run_test(all_tests[t].name, cur_qname, qtype_s, server, srv_port,
                                 use_tcp || all_tests[t].tcp, norecurse,
                                 adflag, all_tests[t].cdflag, all_tests[t].aaflag, all_tests[t].tcflag, all_tests[t].zflag,
                                 no_hexdump_query, no_hexdump_response,
                                 &t_qo, hex_payload, dopt);
                    }

                } else {
                    int rc = run_test(NULL, cur_qname, qtype_s, server, srv_port, use_tcp, norecurse,
                                      adflag, cdflag, aaflag, tcflag, zflag,
                                      no_hexdump_query, no_hexdump_response, &qo, hex_payload, dopt);
                    last_overall_rc = rc;
                    if (rc == 0) has_any_success = true;
                    if (rc != 0 && server_count == 1 && candidate_count == 1) { free(server_list_buf); return rc; }
                }
            }
        }

        // RFC 1536: NXDOMAIN (rcode 3) が返った場合のみ次のサーチドメイン候補へフォールバック
        uint8_t last_rcode = 0;
        if (g_server_count > 0) {
            last_rcode = g_results[g_server_count - 1].rcode;
        }
        if (last_rcode != 3 /* NXDOMAIN */ || ci == candidate_count - 1) {
            break;
        }
        /* 次の候補へ進む。dig と同様に、同じサーバから受け取ったサーバ Cookie を次の問い合わせに付ける
         * (RFC 7873 §5.3)。比較表は最後に問い合わせた名前の応答どうしで作る */
        if (server_count == 1 && qo.want_cookie && g_server_count > cand_row_start) {
            const server_result_t *last = &g_results[g_server_count - 1];
            if (last->resp_len >= 12) {
                edns_info_t ck;
                parse_edns_opt(last->resp_buf, (size_t)last->resp_len, (last->resp_buf[4] << 8) | last->resp_buf[5],
                               (last->resp_buf[6] << 8) | last->resp_buf[7], (last->resp_buf[8] << 8) | last->resp_buf[9],
                               (last->resp_buf[10] << 8) | last->resp_buf[11], &ck);
                if (ck.present && ck.has_cookie && ck.server_cookie_len >= 8 && ck.server_cookie_len <= sizeof(qo.server_cookie) &&
                    memcmp(ck.client_cookie, qo.client_cookie, 8) == 0) {
                    memcpy(qo.server_cookie, ck.server_cookie, ck.server_cookie_len);
                    qo.server_cookie_len = ck.server_cookie_len;
                }
            }
        }
        g_server_count = cand_row_start;
    }
    
    if (server_count > 1 && has_any_success) {
        last_overall_rc = 0;
    }

    free(server_list_buf);
    return last_overall_rc;
}




void init_query_spec(query_spec_t *spec) {
    memset(spec, 0, sizeof(*spec));
    spec->port = 53;
    spec->dopt.show_question = true;
    spec->dopt.show_answer = true;
    spec->dopt.show_authority = true;
    spec->dopt.show_additional = true;
    spec->dopt.show_comments = true;
    spec->dopt.show_stats = true;
    spec->dopt.show_cmd = true;
    spec->dopt.short_mode = false;
    spec->dopt.multiline = false;
    spec->dopt.yaml = false;
    spec->dopt.ttlid = true;
    spec->dopt.explicit_ttlid = false;
    spec->dopt.expire = false;
    spec->dopt.showsearch = false;
    spec->dopt.idnout = false;
    spec->dopt.time_unit_usec = false;
    spec->dopt.besteffort = false;
    spec->dopt.show_class = true;
    spec->dopt.show_crypto = true;
    spec->dopt.show_query_message = false;
    spec->dopt.rrcomments = false;
    spec->dopt.onesoa = false;
    spec->dopt.show_badcookie_msg = false;
    spec->dopt.show_badvers_msg = false;
    spec->dopt.split_width = 56;
    spec->dopt.force_unknown_format = false;
    spec->dopt.ttlunits = false;

    spec->qo.qclass = 1;
    spec->qo.udp_payload_size = 1232;
    spec->qo.timeout_sec = 5;
    spec->qo.time_default = true;
    spec->qo.tries = 1;
    spec->qo.pref_family = AF_UNSPEC;
    spec->qo.bind_addr[0] = '\0';
    spec->qo.bind_port = 0;
    spec->qo.retry_on_badcookie = true;
    spec->qo.edns_negotiation = true;
    spec->qo.edns_default = true;     /* dig: +edns=0 +bufsize=1232 */
    spec->qo.cookie_default = true;   /* dig: +cookie */
    spec->qo.rd_flag = true;
    spec->trace2.verbosity = TRACE2_NORMAL;
    spec->trace2.qmin = TRACE2_QMIN_OFF;
    spec->adflag = true;
    spec->qo.ad_flag = true;
    spec->qo.opcode_override = -1;
    spec->qo.qid_override = -1;
    spec->qo.ndots = -1;
    spec->qo.tcp_mss = 0;
    spec->qo.tcp_window = 0;
    spec->qo.use_glue = false;
}

KARIDNS_TOOL_FN bool is_known_qclass_str(const char *s, uint16_t *out_class) {
    if (!s) return false;
    if (strcasecmp(s, "IN") == 0) {
        if (out_class) *out_class = 1;
        return true;
    }
    if (strcasecmp(s, "CH") == 0 || strcasecmp(s, "CHAOS") == 0) {
        if (out_class) *out_class = 3;
        return true;
    }
    if (strcasecmp(s, "HS") == 0 || strcasecmp(s, "HESIOD") == 0) {
        if (out_class) *out_class = 4;
        return true;
    }
    if (strcasecmp(s, "ANY") == 0) {   /* (as a word of the line it is the type: types are looked at first) */
        if (out_class) *out_class = 255;
        return true;
    }
    if (strcasecmp(s, "NONE") == 0) {
        if (out_class) *out_class = 254;
        return true;
    }
    if (strcasecmp(s, "RESERVED0") == 0) {
        if (out_class) *out_class = 0;
        return true;
    }
    /* X-49: "CLASS<n>" (RFC 3597 §5) only with decimal digits and n <= 65535, as dig parses it; anything else
     * (CLASS70000, CLASS1x) is a domain name (it was truncated to 16 bits before) */
    if (strncasecmp(s, "CLASS", 5) == 0 && isdigit((unsigned char)s[5])) {
        unsigned long v = 0;
        for (const char *p = s + 5; *p; p++) {
            if (!isdigit((unsigned char)*p)) return false;
            v = v * 10 + (unsigned long)(*p - '0');
            if (v > 65535) return false;
        }
        if (out_class) *out_class = (uint16_t)v;
        return true;
    }
    return false;
}

// 2引数（オプション名 + 値1個）を消費するオプションの一覧（Single Source of Truth）
static const char *TWO_ARG_OPTIONS[] = {
    "-p", "-c", "-t", "-b", "-k", "-y", "-q", "-x", "-f",
    "--hex", "--break",
    "--update-add", "--update-del", "--update-del-exact",
    "--prereq-nxdomain", "--prereq-yxdomain",
    NULL
};

KARIDNS_TOOL_FN int get_arg_consume_count(int argc, char **argv, int i) {
    if (i >= argc) return 0;
    if (i + 1 >= argc) return 1;
    const char *arg = argv[i];

    if (strcmp(arg, "--prereq-nxrrset") == 0) {
        if (strchr(argv[i + 1], ' ') != NULL) {
            return 2; // "name type" quoted in single token
        }
        if (i + 2 < argc && argv[i + 2][0] != '-' && argv[i + 2][0] != '+' && argv[i + 2][0] != '@') {
            return 3; // name type
        }
        return 2;
    }
    if (strcmp(arg, "--prereq-yxrrset") == 0) {
        if (strchr(argv[i + 1], ' ') != NULL) {
            return 2; // "name type [rdata]" quoted in single token
        }
        if (i + 2 < argc && argv[i + 2][0] != '-' && argv[i + 2][0] != '+' && argv[i + 2][0] != '@') {
            if (i + 3 < argc && argv[i + 3][0] != '-' && argv[i + 3][0] != '+' && argv[i + 3][0] != '@') {
                return 4; // name type rdata
            }
            return 3; // name type
        }
        return 2;
    }

    for (int k = 0; TWO_ARG_OPTIONS[k]; k++) {
        if (strcmp(arg, TWO_ARG_OPTIONS[k]) == 0) return 2;
    }
    return 1;
}

/* The number of arguments argv[i] takes (the option and its value); dag_batch.c and dag_replay.c use it to leave a value like "+x" of -q alone. */
int dag_arg_consume_count(int argc, char **argv, int i) { return get_arg_consume_count(argc, argv, i); }

void prescan_always_global_options(int argc, char **argv, query_spec_t *global_spec) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "+cmd") == 0) global_spec->dopt.show_cmd = true;
        else if (strcmp(argv[i], "+nocmd") == 0) global_spec->dopt.show_cmd = false;
        else if (strcmp(argv[i], "+short") == 0) global_spec->dopt.short_mode = true;
        else if (strcmp(argv[i], "+noshort") == 0) global_spec->dopt.short_mode = false;
        else if (strcmp(argv[i], "+yaml") == 0) global_spec->dopt.yaml = true;
        else if (strcmp(argv[i], "+noyaml") == 0) global_spec->dopt.yaml = false;
        else if (strcmp(argv[i], "+ldnsz") == 0) global_spec->use_ldnsz = true;
        else if (strcmp(argv[i], "+noldnsz") == 0) global_spec->use_ldnsz = false;
        else if (strcmp(argv[i], "-m") == 0) global_spec->qo.mem_debug = true;
        else if (strcmp(argv[i], "+allcompare") == 0) g_want_allcompare = true;
        else if (strcmp(argv[i], "+glue") == 0 || strcmp(argv[i], "+glue=all") == 0) {
            global_spec->qo.use_glue = true;
            global_spec->qo.glue_indomain = false;
            global_spec->qo.glue_specified = true;
        }
        else if (strcmp(argv[i], "+glue=indomain") == 0) {
            global_spec->qo.use_glue = true;
            global_spec->qo.glue_indomain = true;
            global_spec->qo.glue_specified = true;
        }
        else if (strcmp(argv[i], "+noglue") == 0) {
            global_spec->qo.use_glue = false;
            global_spec->qo.glue_indomain = false;
            global_spec->qo.glue_specified = true;
        }
        else if (strcmp(argv[i], "+search") == 0 || strcmp(argv[i], "+defname") == 0 || strncmp(argv[i], "+domain=", 8) == 0) {
            if (!global_spec->run_options_done) global_spec->qo.use_search_list = true;   /* (else the run has said it, perhaps +nosearch after it) */
            global_spec->qo.use_glue = false;
        }
    }
}

/* The +X / +noX options that only set one bool (no side effect). "+X" stores !inverted, "+noX" stores inverted:
 * +fail clears qo.nofail, +hexdump-query clears no_hexdump_query. Options that touch a second field or a
 * port/EDNS state (+multiline, +all, +dnssec, +tls, +ttlunits, ...) stay explicit in parse_query_arg_token. */
typedef struct {
    const char *name;   /* without the leading '+' */
    size_t offset;      /* of the bool in query_spec_t */
    bool inverted;
} plus_bool_opt_t;

static const plus_bool_opt_t PLUS_BOOL_OPTS[] = {
    {"ignore", offsetof(query_spec_t, qo.ignore_tc), false},
    {"fail", offsetof(query_spec_t, qo.nofail), true},
    {"ldnsz", offsetof(query_spec_t, use_ldnsz), false},
    {"answer", offsetof(query_spec_t, dopt.show_answer), false},
    {"authority", offsetof(query_spec_t, dopt.show_authority), false},
    {"additional", offsetof(query_spec_t, dopt.show_additional), false},
    {"question", offsetof(query_spec_t, dopt.show_question), false},
    {"comments", offsetof(query_spec_t, dopt.show_comments), false},
    {"stats", offsetof(query_spec_t, dopt.show_stats), false},
    {"identify", offsetof(query_spec_t, dopt.identify), false},
    {"expandaaaa", offsetof(query_spec_t, dopt.expandaaaa), false},
    {"nssearch", offsetof(query_spec_t, do_nssearch), false},
    {"class", offsetof(query_spec_t, dopt.show_class), false},
    {"crypto", offsetof(query_spec_t, dopt.show_crypto), false},
    {"besteffort", offsetof(query_spec_t, dopt.besteffort), false},
    {"showbadcookie", offsetof(query_spec_t, dopt.show_badcookie_msg), false},
    {"ednsnegotiation", offsetof(query_spec_t, qo.edns_negotiation), false},
    {"showbadvers", offsetof(query_spec_t, dopt.show_badvers_msg), false},
    {"qr", offsetof(query_spec_t, dopt.show_query_message), false},
    {"onesoa", offsetof(query_spec_t, dopt.onesoa), false},
    {"unknownformat", offsetof(query_spec_t, dopt.force_unknown_format), false},
    {"idnin", offsetof(query_spec_t, qo.idnin), false},
    {"idnout", offsetof(query_spec_t, dopt.idnout), false},
    {"raflag", offsetof(query_spec_t, qo.ra_flag), false},
    {"keepopen", offsetof(query_spec_t, qo.keep_tcp_open), false},
    {"hexdump-query", offsetof(query_spec_t, no_hexdump_query), true},
    {"hexdump-response", offsetof(query_spec_t, no_hexdump_response), true},
};

/* The type of a query was given.  dig then hides header and question of a transfer, but for a +comments or +question before the first name; an option after the type counts again
 * ("+all x AXFR" shows records, "x AXFR +all" everything) */
static void xfr_type_given(query_spec_t *spec) {
    uint16_t t = 0;
    if (strncasecmp(spec->qtype_s, "IXFR", 4) == 0 || (resolve_qtype(spec->qtype_s, &t) && (t == 251 || t == 252))) {
        spec->dopt.xfr_comments = spec->plus_comments;
        spec->dopt.xfr_question = spec->plus_question;
    }
}

/* Apply arg ("+X" or "+noX", already canonical) when it is in PLUS_BOOL_OPTS; false when it is not. */
static bool apply_plus_bool_opt(const char *arg, query_spec_t *spec) {
    if (arg[0] != '+') return false;
    for (size_t k = 0; k < sizeof(PLUS_BOOL_OPTS) / sizeof(PLUS_BOOL_OPTS[0]); k++) {
        const plus_bool_opt_t *o = &PLUS_BOOL_OPTS[k];
        bool on;
        if (strcmp(arg + 1, o->name) == 0) on = true;
        else if (strncmp(arg + 1, "no", 2) == 0 && strcmp(arg + 3, o->name) == 0) on = false;
        else continue;
        *(bool *)((char *)spec + o->offset) = (on != o->inverted);
        if (strcmp(o->name, "comments") == 0) {
            spec->dopt.xfr_comments = on;
            if (!spec->own_line) spec->plus_comments = on;
        } else if (strcmp(o->name, "question") == 0) {
            spec->dopt.xfr_question = on;
            if (!spec->own_line) spec->plus_question = on;
        }
        return true;
    }
    return false;
}

/* The transport of a query, as dig 9.20 finds it (bin/dig/dig.c plus_tls_options() and plus_option(), dighost.c dig_lookup_is_tls(), start_tcp(), setup_lookup()): the options only
 * set these states, and what they come to is decided from all of them:
 *   tcp_mode     every +[no]tls, +[no]tls-ca, +[no]tls-certfile, +[no]tls-keyfile, +[no]tls-hostname sets or clears it, +https and its kind set it, unless +[no]tcp was given: so the
 *                last of them decides between a stream and plain UDP ("+tls-ca +notls" and "+tls +notls-ca" are UDP queries)
 *   tls_ca_set   every +tls-* option asks for a verified certificate, and that alone is DNS over TLS, unless +https is given
 * Without a stream it is UDP; else TLS (also before +https, when +tls is given), HTTPS or plain HTTP, TCP. */
static void tls_opt(query_spec_t *spec, bool on, bool verify) {
    if (!spec->tcp_mode_set) spec->tcp_mode = on, spec->tcp_by_type = false;
    if (verify) spec->qo.tls_ca_set = true;
}

static void https_opt(query_spec_t *spec) {
    if (!spec->tcp_mode_set) spec->tcp_mode = true, spec->tcp_by_type = false;
    spec->qo.https_mode = true;
}

static void tcp_opt(query_spec_t *spec, bool on) {
    spec->tcp_mode = on;
    spec->tcp_mode_set = true;
    spec->tcp_by_type = false;
}

static void set_str(char **s, const char *v) {
    free(*s);
    *s = v ? strdup(v) : NULL;
}

void dag_resolve_transport(query_spec_t *spec) {
    query_opts_t *qo = &spec->qo;
    uint16_t t = 0;
    if (spec->qtype_s && strncasecmp(spec->qtype_s, "IXFR", 4) == 0) t = 251;
    else if (spec->qtype_s && !resolve_qtype(spec->qtype_s, &t)) t = 0;
    const bool tls = qo->tls_mode || (qo->tls_ca_set && !qo->https_mode);
    /* AXFR, IXFR and ANY go over a stream without +tcp too (dig: the type sets tcp_mode), not after +notcp; but an AXFR for which TLS or HTTP was asked is never sent over plain UDP */
    const bool stream = spec->tcp_mode || ((t == 251 || t == 252 || t == 255) && !spec->force_udp) || (t == 252 && (tls || qo->https_mode));
    qo->use_tls = stream && tls;
    qo->use_doh = stream && !tls && qo->https_mode;
    spec->use_tcp = qo->use_tcp = spec->tcp_mode && (spec->tcp_mode_set || !(qo->use_tls || qo->use_doh));   /* (with TLS and HTTP it says that +tcp was given) */
    if (!spec->port_set) spec->port = qo->use_tls ? 853 : qo->use_doh ? (qo->doh_tls ? 443 : 80) : 53;
}

/* "ixfr" or "TYPE251": dig takes the type with its serial only, "ixfr=N" */
static bool is_ixfr_without_serial(const char *s) {
    uint16_t t = 0;
    return resolve_qtype(s, &t) && t == 251 && strncasecmp(s, "IXFR=", 5) != 0;
}

/* The words of ~/.digrc stand before the command line's.  dig reads each line of it, and then the command line, as a list of its own: -t / -c close the reading of
 * bare words as type and class for that list alone */
static char **g_rc_argv;        /* the argv made of both */
static bool *g_rc_list_start;   /* [0 .. g_rc_end]: argv[i] is the first word of a list */
static int g_rc_end;            /* the command line's first word */

static bool dag_starts_list(char **argv, int i) {
    return argv == g_rc_argv && i <= g_rc_end && g_rc_list_start[i];
}

/* A type, by -t or as a word: the last one holds, as in dig */
static void dag_take_type(query_spec_t *spec, const char *type) {
    if (spec->qtype_given) fprintf(stderr, ";; Warning, extra type option\n");
    spec->qtype_s = type;
    spec->qtype_given = true;
    uint16_t t = 0;   /* dig: ixfr=N and any ask for a stream where they are read, whatever type comes after (+notcp leaves it) */
    if (resolve_qtype(type, &t) && (t == 251 || t == 255) && !spec->tcp_mode_set && !spec->tcp_mode) spec->tcp_mode = spec->tcp_by_type = true;
    xfr_type_given(spec);
}

static int parse_query_arg(int argc, char **argv, int i, query_spec_t *spec);
KARIDNS_TOOL_FN int parse_query_arg_token(int argc, char **argv, int i, query_spec_t *spec) {
    int n = parse_query_arg(argc, argv, i, spec);
    dag_resolve_transport(spec);
    return n;
}

/* +search, +defname, +showsearch, +ndots and +domain are of the whole run in dig too (dighost.c usesearch, showsearch, ndots, domainopt) */
static bool is_search_option(const char *arg) {
    return strcmp(arg, "+search") == 0 || strcmp(arg, "+nosearch") == 0 || strcmp(arg, "+defname") == 0 || strcmp(arg, "+nodefname") == 0 ||
           strcmp(arg, "+showsearch") == 0 || strcmp(arg, "+noshowsearch") == 0 || strncmp(arg, "+ndots=", 7) == 0 || strncmp(arg, "+domain=", 8) == 0;
}

/* first: +domain counts on the command line and on the first line of a batch file only, where dig sets its search list up */
static void take_search_option(const char *arg, query_spec_t *spec, bool first) {
    if (strcmp(arg, "+search") == 0 || strcmp(arg, "+defname") == 0) spec->qo.use_search_list = true;
    else if (strcmp(arg, "+nosearch") == 0 || strcmp(arg, "+nodefname") == 0) spec->qo.use_search_list = false;
    else if (strcmp(arg, "+showsearch") == 0) spec->dopt.showsearch = spec->qo.use_search_list = true;
    else if (strcmp(arg, "+noshowsearch") == 0) spec->dopt.showsearch = false;
    else if (strncmp(arg, "+ndots=", 7) == 0) spec->qo.ndots = atoi(arg + 7);
    else if (first) {
        free(spec->qo.search_domain);
        spec->qo.search_domain = strdup(arg + 8);
        spec->qo.use_search_list = true;
    }
}

/* -p, -4, -6, -b, -y, -k and -f are global variables in dig: they hold for every query, those before them on the line too, and the last one wins.  Those of one argument
 * list are taken in their order; -k beats -y wherever it stands.  A batch file's lines after the first have no say over the key (dig sets it up once) */
int dag_apply_run_options(int argc, char **argv, query_spec_t *spec, bool first, bool batch_line) {
    int last_y = 0, last_k = 0;
    spec->run_options_done = false;
    for (int i = 1; i < argc; ) {
        const int n = get_arg_consume_count(argc, argv, i);
        const int family = strcmp(argv[i], "-4") == 0 ? AF_INET : strcmp(argv[i], "-6") == 0 ? AF_INET6 : AF_UNSPEC;
        if (family != AF_UNSPEC && spec->qo.pref_family != AF_UNSPEC && spec->qo.pref_family != family) {
            if (batch_line) fprintf(stderr, "dag: can't find IPv%c networking\n", argv[i][1]);
            else fprintf(stderr, "dag: only one of -4 and -6 allowed\n");
            return -1;
        }
        if (family != AF_UNSPEC || strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "-b") == 0 || strcmp(argv[i], "-f") == 0) {
            if (parse_query_arg_token(argc, argv, i, spec) < 0) return -1;
        } else if (strcmp(argv[i], "-y") == 0) last_y = i;
        else if (strcmp(argv[i], "-k") == 0) last_k = i;
        else if (is_search_option(argv[i])) take_search_option(argv[i], spec, first);
        i += n > 0 ? n : 1;
    }
    if (first && spec->qo.search_domain) spec->qo.use_search_list = true;   /* (dig: with +domain the list is searched, whatever +nosearch says beside it) */
    if (first && last_y && parse_query_arg_token(argc, argv, last_y, spec) < 0) return -1;
    if (first && last_k && parse_query_arg_token(argc, argv, last_k, spec) < 0) return -1;
    spec->run_options_done = true;
    return 0;
}

static int parse_query_arg(int argc, char **argv, int i, query_spec_t *spec) {
    const char *arg = argv[i];

    if (spec->run_options_done) {
        if (strcmp(arg, "-4") == 0 || strcmp(arg, "-6") == 0) return 1;
        if (i + 1 < argc && (strcmp(arg, "-p") == 0 || strcmp(arg, "-b") == 0 || strcmp(arg, "-f") == 0 || strcmp(arg, "-y") == 0 || strcmp(arg, "-k") == 0))
            return 2;
    }

    if (strcmp(arg, "+cmd") == 0) {
        spec->dopt.show_cmd = true;
        return 1;
    } else if (strcmp(arg, "+nocmd") == 0) {
        spec->dopt.show_cmd = false;
        return 1;
    } else if (strcmp(arg, "+short") == 0) {
        spec->dopt.short_mode = true;
        spec->dopt.show_answer = true;   /* as dig: a +noall or +noanswer after it prints nothing */
        return 1;
    } else if (strcmp(arg, "+noshort") == 0) {
        spec->dopt.short_mode = false;
        return 1;
    } else if (strcmp(arg, "+yaml") == 0) {
        spec->dopt.yaml = true;
        return 1;
    } else if (strcmp(arg, "+noyaml") == 0) {
        spec->dopt.yaml = false;
        return 1;
    }

    if (arg[0] == '@') {
        spec->qo.server_explicit = true;
        if (spec->server_arg && plain_server(spec->server_arg) && plain_server(arg + 1)) {
            spec->server_arg = keep_server_string(spec->server_arg, strlen(spec->server_arg), "\x1f", arg + 1);
        } else {
            spec->server_arg = arg + 1;
        }
        return 1;
    }

    if (strcmp(arg, "--hex") == 0 && i + 1 < argc) {
        spec->hex_payload = argv[i + 1];
        spec->qname = "(hex)";
        spec->qtype_s = "ANY";
        return 2;
    }
    if (strncmp(arg, "--hex=", 6) == 0) {
        spec->hex_payload = arg + 6;
        spec->qname = "(hex)";
        spec->qtype_s = "ANY";
        return 1;
    }
    if (strcmp(arg, "-x") == 0 && i + 1 < argc) {
        if (!make_reverse_name(argv[i + 1], spec->rev_name, sizeof(spec->rev_name))) {
            fprintf(stderr, "Invalid IP address for -x\n");
            return -1;
        }
        spec->qname = spec->rev_name;
        if (!spec->qtype_given) spec->qtype_s = "PTR";   /* (dig: the type and class given before the first name stay) */
        if (!spec->qclass_given) spec->qo.qclass = 1;
        return 2;
    }
    if (strcmp(arg, "-c") == 0 && i + 1 < argc) {
        const char *c = argv[i + 1];
        uint16_t cls = 0;
        spec->type_class_closed = true;
        if (spec->qclass_given) fprintf(stderr, ";; Warning, extra class option\n");
        if (is_known_qclass_str(c, &cls)) {
            spec->qo.qclass = cls;
            spec->qclass_given = true;
        } else {
            fprintf(stderr, ";; Warning, ignoring invalid class %s\n", c);
        }
        return 2;
    }
    if (strcmp(arg, "-t") == 0 && i + 1 < argc) {
        spec->type_class_closed = true;
        const bool given = spec->qtype_given;
        if (is_qtype_syntax_or_known(argv[i + 1]) && !is_ixfr_without_serial(argv[i + 1])) dag_take_type(spec, argv[i + 1]);
        else fprintf(stderr, ";; Warning, ignoring invalid type %s\n", argv[i + 1]);   /* (dig: the type stays) */
        /* dig: -t in ~/.digrc (not IXFR=N) is the default type, not a type that was given: -x asks PTR, and a later type is no extra one */
        if (argv == g_rc_argv && i < g_rc_end && strncasecmp(argv[i + 1], "IXFR=", 5) != 0) spec->qtype_given = given;
        return 2;
    }
    if (strcmp(arg, "-q") == 0 && i + 1 < argc) {
        spec->qo.explicit_qname = argv[i + 1];
        return 2;
    }
    if (strcmp(arg, "-u") == 0) {
        spec->dopt.time_unit_usec = true;
        return 1;
    }
    if (strcmp(arg, "-m") == 0) {
        spec->qo.mem_debug = true;
        return 1;
    }
    if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
        usage(argv[0]);
        exit(0);
    }
    if (strcmp(arg, "-r") == 0) {
        /* Handled in pre-scan */
        return 1;
    }
    if (strcmp(arg, "-p") == 0 && i + 1 < argc) {
        char *endptr;
        long pval = strtol(argv[i + 1], &endptr, 10);
        if (*endptr == '\0' && pval >= 0 && pval <= 65535) { spec->port = (int)pval; spec->port_set = true; }
        return 2;
    }
    if (strcmp(arg, "-4") == 0) {
        spec->qo.pref_family = AF_INET;
        spec->qo.family_from_bind = false;
        return 1;
    }
    if (strcmp(arg, "-6") == 0) {
        spec->qo.pref_family = AF_INET6;
        spec->qo.family_from_bind = false;
        return 1;
    }
    if (strcmp(arg, "-b") == 0 && i + 1 < argc) {
        const char *b_arg = argv[i + 1];
        char *hash = strchr(b_arg, '#');
        if (hash) {
            int len = hash - b_arg;
            if (len >= (int)sizeof(spec->qo.bind_addr)) len = sizeof(spec->qo.bind_addr) - 1;
            memcpy(spec->qo.bind_addr, b_arg, len);
            spec->qo.bind_addr[len] = '\0';
            char *endptr;
            long bp = strtol(hash + 1, &endptr, 10);
            if (*endptr == '\0' && bp > 0 && bp <= 65535) spec->qo.bind_port = (int)bp;
        } else {
            snprintf(spec->qo.bind_addr, sizeof(spec->qo.bind_addr), "%s", b_arg);
            spec->qo.bind_port = 0;
        }
        const int family = bind_family(b_arg);   /* dig: the other family is off then, as with -4 / -6 */
        if (family != AF_UNSPEC && (spec->qo.pref_family == AF_UNSPEC || spec->qo.family_from_bind)) {
            spec->qo.pref_family = family;
            spec->qo.family_from_bind = true;
        }
        return 2;
    }
    if (strcmp(arg, "-f") == 0 && i + 1 < argc) {
        spec->batch_file = argv[i + 1];
        return 2;
    }
    if (strcmp(arg, "-y") == 0 && i + 1 < argc) {
        if (spec->qo.want_sig0 || spec->qo.sig0_specified) {
            fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
            return -1;
        }
        spec->qo.tsig_specified = true;
        char *tsig_str = strdup(argv[i + 1]);
        parse_tsig_str(tsig_str, &spec->qo);
        free(tsig_str);
        return 2;
    }
    if (strcmp(arg, "-k") == 0 && i + 1 < argc) {
        const char *keyfile = argv[i + 1];
        if (load_bind_sig0_private_key(keyfile, &spec->qo.sig0_key)) {
            if (spec->qo.want_tsig || spec->qo.tsig_specified) {
                fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
                return -1;
            }
            spec->qo.sig0_specified = true;
            spec->qo.want_sig0 = true;
            return 2;
        }
        if (spec->qo.want_sig0 || spec->qo.sig0_specified) {
            fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
            return -1;
        }
        spec->qo.tsig_specified = true;
        parse_tsig_keyfile(keyfile, &spec->qo);
        return 2;
    }
    if (strcmp(arg, "--update-add") == 0 && i + 1 < argc) {
        if (spec->qo.update_op_count < MAX_UPDATE_OPS) {
            spec->qo.update_ops[spec->qo.update_op_count].kind = UPDATE_OP_ADD;
            spec->qo.update_ops[spec->qo.update_op_count].raw = strdup(argv[i + 1]);
            spec->qo.update_op_count++;
        } else {
            fprintf(stderr, "warning: too many --update-add/--update-del options, ignoring '%s' (max %d)\n", argv[i + 1], MAX_UPDATE_OPS);
        }
        return 2;
    }
    if (strcmp(arg, "--update-del") == 0 && i + 1 < argc) {
        if (spec->qo.update_op_count < MAX_UPDATE_OPS) {
            spec->qo.update_ops[spec->qo.update_op_count].kind = UPDATE_OP_DEL;
            spec->qo.update_ops[spec->qo.update_op_count].raw = strdup(argv[i + 1]);
            spec->qo.update_op_count++;
        } else {
            fprintf(stderr, "warning: too many --update-add/--update-del options, ignoring '%s' (max %d)\n", argv[i + 1], MAX_UPDATE_OPS);
        }
        return 2;
    }
    if (strcmp(arg, "--update-del-exact") == 0 && i + 1 < argc) {
        if (spec->qo.update_op_count < MAX_UPDATE_OPS) {
            spec->qo.update_ops[spec->qo.update_op_count].kind = UPDATE_OP_DEL_EXACT;
            spec->qo.update_ops[spec->qo.update_op_count].raw = strdup(argv[i + 1]);
            spec->qo.update_op_count++;
        } else {
            fprintf(stderr, "warning: too many update options, ignoring '%s' (max %d)\n", argv[i + 1], MAX_UPDATE_OPS);
        }
        return 2;
    }
    if (strncmp(arg, "--prereq=", 9) == 0) {
        if (spec->qo.prereq_count >= MAX_PREREQS) {
            fprintf(stderr, "warning: too many --prereq options, ignoring '%s' (max %d)\n", arg, MAX_PREREQS);
        } else {
            char *spec_str = strdup(arg + 9);
            char *kind_str = strtok(spec_str, ":");
            char *name = strtok(NULL, ":");
            char *type_str = strtok(NULL, ":");
            char *rdata = strtok(NULL, "");
            prereq_kind_t kind = PREREQ_NXDOMAIN;
            bool needs_type = false;
            if (kind_str && strcasecmp(kind_str, "nxdomain") == 0) kind = PREREQ_NXDOMAIN;
            else if (kind_str && strcasecmp(kind_str, "yxdomain") == 0) kind = PREREQ_YXDOMAIN;
            else if (kind_str && strcasecmp(kind_str, "nxrrset") == 0) { kind = PREREQ_NXRRSET; needs_type = true; }
            else if (kind_str && strcasecmp(kind_str, "yxrrset") == 0) { kind = PREREQ_YXRRSET; needs_type = true; }
            else { fprintf(stderr, "error: unknown prereq kind '%s'\n", kind_str ? kind_str : "(null)"); free(spec_str); return -1; }

            if (!name || (needs_type && !type_str)) {
                fprintf(stderr, "error: --prereq=%s requires a name%s\n", kind_str, needs_type ? " and a type" : "");
                free(spec_str);
                return -1;
            }

            int p = spec->qo.prereq_count++;
            spec->qo.prereqs[p].kind = kind;
            snprintf(spec->qo.prereqs[p].name, sizeof(spec->qo.prereqs[p].name), "%s", name);
            snprintf(spec->qo.prereqs[p].type_str, sizeof(spec->qo.prereqs[p].type_str), "%s", needs_type ? type_str : "");
            spec->qo.prereqs[p].rdata = strdup(rdata ? rdata : "");
            free(spec_str);
        }
        return 1;
    }
    if (strcmp(arg, "--prereq-nxdomain") == 0 && i + 1 < argc) {
        if (spec->qo.prereq_count < MAX_PREREQS) {
            spec->qo.prereqs[spec->qo.prereq_count].kind = PREREQ_NXDOMAIN;
            snprintf(spec->qo.prereqs[spec->qo.prereq_count].name, sizeof(spec->qo.prereqs[0].name), "%s", argv[i + 1]);
            spec->qo.prereqs[spec->qo.prereq_count].type_str[0] = '\0';
            spec->qo.prereqs[spec->qo.prereq_count].rdata = NULL;
            spec->qo.prereq_count++;
        }
        return 2;
    }
    if (strcmp(arg, "--prereq-yxdomain") == 0 && i + 1 < argc) {
        if (spec->qo.prereq_count < MAX_PREREQS) {
            spec->qo.prereqs[spec->qo.prereq_count].kind = PREREQ_YXDOMAIN;
            snprintf(spec->qo.prereqs[spec->qo.prereq_count].name, sizeof(spec->qo.prereqs[0].name), "%s", argv[i + 1]);
            spec->qo.prereqs[spec->qo.prereq_count].type_str[0] = '\0';
            spec->qo.prereqs[spec->qo.prereq_count].rdata = NULL;
            spec->qo.prereq_count++;
        }
        return 2;
    }
    if (strcmp(arg, "--prereq-nxrrset") == 0 && i + 1 < argc) {
        if (spec->qo.prereq_count < MAX_PREREQS) {
            int p = spec->qo.prereq_count;
            spec->qo.prereqs[p].kind = PREREQ_NXRRSET;
            spec->qo.prereqs[p].rdata = NULL;
            if (strchr(argv[i + 1], ' ') != NULL) {
                char *buf = strdup(argv[i + 1]);
                char *name = strtok(buf, " ");
                char *type_str = strtok(NULL, " ");
                if (name && type_str) {
                    snprintf(spec->qo.prereqs[p].name, sizeof(spec->qo.prereqs[p].name), "%s", name);
                    snprintf(spec->qo.prereqs[p].type_str, sizeof(spec->qo.prereqs[p].type_str), "%s", type_str);
                    spec->qo.prereq_count++;
                }
                free(buf);
                return 2;
            } else if (i + 2 < argc && argv[i + 2][0] != '-' && argv[i + 2][0] != '+' && argv[i + 2][0] != '@') {
                snprintf(spec->qo.prereqs[p].name, sizeof(spec->qo.prereqs[p].name), "%s", argv[i + 1]);
                snprintf(spec->qo.prereqs[p].type_str, sizeof(spec->qo.prereqs[p].type_str), "%s", argv[i + 2]);
                spec->qo.prereq_count++;
                return 3;
            } else {
                fprintf(stderr, "error: --prereq-nxrrset requires <name> <type>\n");
                return -1;
            }
        }
        return get_arg_consume_count(argc, argv, i);
    }
    if (strcmp(arg, "--prereq-yxrrset") == 0 && i + 1 < argc) {
        if (spec->qo.prereq_count < MAX_PREREQS) {
            int p = spec->qo.prereq_count;
            spec->qo.prereqs[p].kind = PREREQ_YXRRSET;
            spec->qo.prereqs[p].rdata = NULL;
            if (strchr(argv[i + 1], ' ') != NULL) {
                char *buf = strdup(argv[i + 1]);
                char *name = strtok(buf, " ");
                char *type_str = strtok(NULL, " ");
                char *rdata = strtok(NULL, "");
                if (name && type_str) {
                    snprintf(spec->qo.prereqs[p].name, sizeof(spec->qo.prereqs[p].name), "%s", name);
                    snprintf(spec->qo.prereqs[p].type_str, sizeof(spec->qo.prereqs[p].type_str), "%s", type_str);
                    if (rdata) {
                        while (*rdata == ' ') rdata++;
                        spec->qo.prereqs[p].rdata = strdup(rdata);
                    }
                    spec->qo.prereq_count++;
                }
                free(buf);
                return 2;
            } else if (i + 2 < argc && argv[i + 2][0] != '-' && argv[i + 2][0] != '+' && argv[i + 2][0] != '@') {
                snprintf(spec->qo.prereqs[p].name, sizeof(spec->qo.prereqs[p].name), "%s", argv[i + 1]);
                snprintf(spec->qo.prereqs[p].type_str, sizeof(spec->qo.prereqs[p].type_str), "%s", argv[i + 2]);
                int consumed = 3;
                if (i + 3 < argc && argv[i + 3][0] != '-' && argv[i + 3][0] != '+' && argv[i + 3][0] != '@') {
                    spec->qo.prereqs[p].rdata = strdup(argv[i + 3]);
                    consumed = 4;
                }
                spec->qo.prereq_count++;
                return consumed;
            } else {
                fprintf(stderr, "error: --prereq-yxrrset requires <name> <type> [rdata]\n");
                return -1;
            }
        }
        return get_arg_consume_count(argc, argv, i);
    }
    if (strcmp(arg, "--break") == 0 && i + 1 < argc) {
        char *brk = argv[i + 1];
        if (strcmp(brk, "all") == 0) {
            spec->test_all = true;
        } else {
            parse_break_arg(brk);
        }
        return 2;
    }

    if (arg[0] == '-' || arg[0] == '+') {
        if (apply_plus_bool_opt(arg, spec)) return 1;
        if (strcmp(arg, "+tcp") == 0 || strcmp(arg, "--tcp") == 0 || strcmp(arg, "+vc") == 0) {
            tcp_opt(spec, true);
            spec->force_udp = false;
        } else if (strcmp(arg, "+novc") == 0 || strcmp(arg, "+notcp") == 0) {
            tcp_opt(spec, false);
            spec->force_udp = true;
        } else if (strcmp(arg, "+udp") == 0) {
            spec->force_udp = true;
            tcp_opt(spec, false);
        } else if (strcmp(arg, "+allcompare") == 0) {
            g_want_allcompare = true;
        } else if (strcmp(arg, "+noall") == 0) {
            /* hex dumps are display output too: "+noall +answer" prints only the answer, like dig (T-07) */
            spec->dopt.show_question = spec->dopt.show_answer = spec->dopt.show_authority =
                spec->dopt.show_additional = spec->dopt.show_comments = spec->dopt.show_stats =
                spec->dopt.show_cmd = spec->dopt.xfr_comments = spec->dopt.xfr_question = false;
            spec->no_hexdump_query = spec->no_hexdump_response = true;
        } else if (strcmp(arg, "+all") == 0) {
            spec->dopt.show_question = spec->dopt.show_answer = spec->dopt.show_authority =
                spec->dopt.show_additional = spec->dopt.show_comments = spec->dopt.show_stats =
                spec->dopt.show_cmd = spec->dopt.xfr_comments = spec->dopt.xfr_question = true;
            spec->no_hexdump_query = spec->no_hexdump_response = false;
        } else if (strcmp(arg, "+multiline") == 0 || strcmp(arg, "+multi") == 0) {
            spec->dopt.multiline = true;
            if (spec->dopt.split_width == 56) spec->dopt.split_width = 44;
        } else if (strcmp(arg, "+nomultiline") == 0 || strcmp(arg, "+nomulti") == 0) {
            spec->dopt.multiline = false;
            if (spec->dopt.split_width == 44) spec->dopt.split_width = 56;
        } else if (strcmp(arg, "+yaml") == 0) {
            spec->dopt.yaml = true;
        } else if (strcmp(arg, "+noyaml") == 0) {
            spec->dopt.yaml = false;
        } else if (strcmp(arg, "+trace") == 0) {
            spec->do_trace = true;
            /* BIND dig 同様、+trace は +noadditional を含意する (後続の +additional で上書き可) */
            spec->dopt.show_additional = false;
            /* X-45: dig 9.20 の +trace は +dnssec と +authority も含意する (後続の +nodnssec / +noauthority で
             * 上書き可。"+noall +answer +trace" でも委任の NS/DS が出る。実機で確認) */
            spec->qo.want_opt = true;
            spec->qo.dnssec_ok = true;
            spec->dopt.show_authority = true;
        } else if (strcmp(arg, "+notrace") == 0) {
            spec->do_trace = false;
        } else if (strcmp(arg, "+trace2") == 0 || strncmp(arg, "+trace2=", 8) == 0) {
            const char *mode = (arg[7] == '=') ? arg + 8 : "normal";
            if (strcmp(mode, "brief") == 0) spec->trace2.verbosity = TRACE2_BRIEF;
            else if (strcmp(mode, "normal") == 0) spec->trace2.verbosity = TRACE2_NORMAL;
            else if (strcmp(mode, "verbose") == 0) spec->trace2.verbosity = TRACE2_VERBOSE;
            else {
                fprintf(stderr, "dag: invalid +trace2 mode '%s' (expected 'brief', 'normal' or 'verbose')\n", mode);
                return -1;
            }
            spec->do_trace2 = true;
            /* +trace と同様に +noadditional を含意する (後続の +additional で上書き可) */
            spec->dopt.show_additional = false;
        } else if (strcmp(arg, "+notrace2") == 0) {
            spec->do_trace2 = false;
        } else if (strcmp(arg, "+qmin") == 0 || strcmp(arg, "+qmin=a") == 0) {
            spec->trace2.qmin = TRACE2_QMIN_A;
        } else if (strcmp(arg, "+qmin=ns") == 0) {
            spec->trace2.qmin = TRACE2_QMIN_NS;
        } else if (strcmp(arg, "+noqmin") == 0 || strcmp(arg, "+qmin=off") == 0) {
            spec->trace2.qmin = TRACE2_QMIN_OFF;
        } else if (strncmp(arg, "+qmin=", 6) == 0) {
            fprintf(stderr, "dag: invalid +qmin mode '%s' (expected 'a', 'ns' or 'off')\n", arg + 6);
            return -1;
        } else if (strncmp(arg, "+roothints=", 11) == 0) {
            if (arg[11] == '\0') {
                fprintf(stderr, "dag: +roothints requires a file name\n");
                return -1;
            }
            spec->trace2.roothints_file = arg + 11;
        } else if (strncmp(arg, "+trace2-maxqueries=", 19) == 0) {
            char *endp = NULL;
            long v = strtol(arg + 19, &endp, 10);
            if (!endp || *endp != '\0' || v < 1 || v > 100000) {
                fprintf(stderr, "dag: invalid +trace2-maxqueries value '%s' (1-100000)\n", arg + 19);
                return -1;
            }
            spec->trace2.max_queries = (int)v;
        } else if (strcmp(arg, "+glue") == 0 || strcmp(arg, "+glue=all") == 0) {
            spec->qo.use_glue = true;
            spec->qo.glue_indomain = false;
            spec->qo.glue_specified = true;
        } else if (strcmp(arg, "+glue=indomain") == 0) {
            spec->qo.use_glue = true;
            spec->qo.glue_indomain = true;
            spec->qo.glue_specified = true;
        } else if (strncmp(arg, "+glue=", 6) == 0) {
            fprintf(stderr, "dag: invalid +glue mode '%s' (expected 'all' or 'indomain')\n", arg + 6);
            return -1;
        } else if (strcmp(arg, "+noglue") == 0) {
            spec->qo.use_glue = false;
            spec->qo.glue_indomain = false;
            spec->qo.glue_specified = true;
        } else if (is_search_option(arg)) {
            if (!spec->run_options_done) take_search_option(arg, spec, true);   /* (else dag_apply_run_options() has taken them for the run) */
            if (strcmp(arg, "+search") == 0 || strcmp(arg, "+defname") == 0 || strncmp(arg, "+domain=", 8) == 0) spec->qo.use_glue = false;
        } else if (strcmp(arg, "+badcookie") == 0) {
            spec->qo.want_opt = true;
            spec->qo.want_cookie = true;
            spec->qo.retry_on_badcookie = true;
            bool all_zero = true;
            for (int k = 0; k < 8; k++) { if (spec->qo.client_cookie[k] != 0) { all_zero = false; break; } }
            if (all_zero) {
                for (int k = 0; k < 8; k++) spec->qo.client_cookie[k] = (uint8_t)(arc4random() & 0xFF);
            }
        } else if (strcmp(arg, "+nobadcookie") == 0) {
            spec->qo.retry_on_badcookie = false;
        } else if (strcmp(arg, "+rrcomments") == 0) {
            spec->dopt.rrcomments = true; spec->dopt.rrcomments_set = true;
        } else if (strcmp(arg, "+norrcomments") == 0) {
            spec->dopt.rrcomments = false; spec->dopt.rrcomments_set = true;
        } else if (strncmp(arg, "+split=", 7) == 0) {
            int w = atoi(arg + 7);
            if (w < 0) w = 0;
            if (arg[7]) spec->dopt.split_width = (w == 0) ? 0 : ((w + 3) / 4) * 4;   /* (dig: "+split=" is "+split") */
        } else if (strcmp(arg, "+split") == 0) {
            /* dig 9.20: +split without a value is a no-op (keeps current width and multiline default 44) */
        } else if (strcmp(arg, "+nosplit") == 0) {
            spec->dopt.split_width = 0;
        } else if (strcmp(arg, "+ttlunits") == 0) {
            spec->dopt.ttlunits = true; spec->dopt.ttlid = true; spec->dopt.explicit_ttlid = true;
        } else if (strcmp(arg, "+nottlunits") == 0) {
            spec->dopt.ttlunits = false;
        } else if (strcmp(arg, "+ttlid") == 0) {
            spec->dopt.ttlid = true; spec->dopt.explicit_ttlid = true;
        } else if (strcmp(arg, "+nottlid") == 0) {
            spec->dopt.ttlid = false; spec->dopt.explicit_ttlid = false;
        } else if (strcmp(arg, "+expire") == 0) {
            spec->dopt.expire = true;
            spec->qo.want_opt = true;
            spec->qo.want_expire_opt = true;
        } else if (strcmp(arg, "+noexpire") == 0) {
            spec->dopt.expire = false;
            spec->qo.want_expire_opt = false;
        } else if (strcmp(arg, "+idn") == 0) {
            spec->qo.idnin = true;
            spec->dopt.idnout = true;
        } else if (strcmp(arg, "+noidn") == 0) {
            spec->qo.idnin = false;
            spec->dopt.idnout = false;
        } else if (strcmp(arg, "--version") == 0 || strcmp(arg, "-v") == 0) {
            printf("KariDNS dag v%s\n", KARIDNS_VERSION);
            exit(0);
        } else if (strcmp(arg, "+norec") == 0 || strcmp(arg, "+norecurse") == 0 || strcmp(arg, "+nordflag") == 0) {
            spec->norecurse = true; spec->qo.rd_flag = false; spec->qo.rd_explicit = true;
        } else if (strcmp(arg, "+rec") == 0 || strcmp(arg, "+recurse") == 0 || strcmp(arg, "+rdflag") == 0) {
            spec->norecurse = false; spec->qo.rd_flag = true; spec->qo.rd_explicit = true;
        } else if (strcmp(arg, "+aaonly") == 0 || strcmp(arg, "+aaflag") == 0) {
            spec->aaflag = true; spec->qo.aa_flag = true;
        } else if (strcmp(arg, "+noaaonly") == 0 || strcmp(arg, "+noaaflag") == 0) {
            spec->aaflag = false; spec->qo.aa_flag = false;
        } else if (strcmp(arg, "+coflag") == 0 || strcmp(arg, "+co") == 0) {
            spec->qo.want_opt = true; spec->qo.compact_answers_ok = true;
        } else if (strcmp(arg, "+nocoflag") == 0 || strcmp(arg, "+noco") == 0) {
            spec->qo.compact_answers_ok = false;
        } else if (strcmp(arg, "+deflag") == 0) {
            spec->qo.want_opt = true; spec->qo.delegation_ext = true;
        } else if (strcmp(arg, "+nodeflag") == 0) {
            spec->qo.delegation_ext = false;
        } else if (strncmp(arg, "+ednsflags=", 11) == 0) {
            spec->qo.want_opt = true; spec->qo.ednsflags_z = (uint16_t)strtol(arg + 11, NULL, 0);
        } else if (strcmp(arg, "+ednsflags") == 0 || strcmp(arg, "+noednsflags") == 0) {
            spec->qo.ednsflags_z = 0;
        } else if (strncmp(arg, "+opcode=", 8) == 0) {
            spec->qo.opcode_override = parse_opcode_value(arg + 8);
        } else if (strcmp(arg, "+noopcode") == 0) {
            spec->qo.opcode_override = -1;
        } else if (strncmp(arg, "+qid=", 5) == 0) {
            spec->qo.qid_override = atoi(arg + 5);
        } else if (strcmp(arg, "+noqid") == 0) {
            spec->qo.qid_override = -1;
        } else if (strcmp(arg, "+header-only") == 0) {
            spec->qo.header_only = spec->dopt.query_header_only = true;
        } else if (strcmp(arg, "+noheader-only") == 0) {
            spec->qo.header_only = spec->dopt.query_header_only = false;
        } else if (strcmp(arg, "+keepalive") == 0) {
            spec->qo.want_opt = true; spec->qo.send_keepalive = true;
        } else if (strcmp(arg, "+nokeepalive") == 0) {
            spec->qo.send_keepalive = false;
        } else if (strncmp(arg, "+fuzztime=", 10) == 0) {
            spec->qo.fuzztime = arg[10] ? strtoll(arg + 10, NULL, 10) : 1646972129;   /* (dig: "+fuzztime=" is "+fuzztime") */
        } else if (strcmp(arg, "+fuzztime") == 0) {
            spec->qo.fuzztime = 1646972129;
        } else if (strcmp(arg, "+nofuzztime") == 0) {
            spec->qo.fuzztime = 0;
        } else if (strcmp(arg, "+dns64prefix") == 0) {
            spec->qo.want_opt = true; spec->qo.check_dns64prefix = true;
        } else if (strcmp(arg, "+nodns64prefix") == 0) {
            spec->qo.check_dns64prefix = false;
        } else if (strncmp(arg, "+proxy=", 7) == 0) {
            spec->qo.use_proxy = true; spec->qo.proxy_use_local_cmd = false;
            if (!parse_proxy_arg(arg + 7, &spec->qo)) {
                fprintf(stderr, "dag: invalid proxy specification '%s'\n", arg + 7);
                return -1;
            }
        } else if (strcmp(arg, "+proxy") == 0) {
            spec->qo.use_proxy = true; spec->qo.proxy_use_local_cmd = true;
        } else if (strcmp(arg, "+noproxy") == 0) {
            spec->qo.use_proxy = false;
        } else if (strncmp(arg, "+proxy-plain=", 13) == 0) {
            spec->qo.use_proxy = true; spec->qo.proxy_use_local_cmd = false;
            if (!parse_proxy_arg(arg + 13, &spec->qo)) {
                fprintf(stderr, "dag: invalid proxy specification '%s'\n", arg + 13);
                return -1;
            }
        } else if (strcmp(arg, "+proxy-plain") == 0) {
            spec->qo.use_proxy = true; spec->qo.proxy_use_local_cmd = true;
        } else if (strcmp(arg, "+noproxy-plain") == 0) {
            spec->qo.use_proxy = false;
        } else if (strcmp(arg, "+tls") == 0) {
            tls_opt(spec, true, false); spec->qo.tls_mode = true;
        } else if (strcmp(arg, "+notls") == 0) {
            tls_opt(spec, false, false); spec->qo.tls_mode = false;
        } else if (dag_tls_value_missing(arg)) {
            fprintf(stderr, "Usage:  dag [@server] [-p port] [name] [type] [options]\n");
            return -1;
        } else if (strncmp(arg, "+tls-ca=", 8) == 0 && arg[8]) {
            tls_opt(spec, true, true); set_str(&spec->qo.tls_ca_file, arg + 8);
        } else if (strcmp(arg, "+tls-ca") == 0 || strcmp(arg, "+tls-ca=") == 0) {
            tls_opt(spec, true, true);   /* (a file that was given before stays, as in dig) */
        } else if (strcmp(arg, "+notls-ca") == 0) {
            tls_opt(spec, false, false); spec->qo.tls_ca_set = false;
        } else if (strncmp(arg, "+tls-certfile=", 14) == 0) {
            tls_opt(spec, true, true); set_str(&spec->qo.tls_certfile, arg + 14);
        } else if (strncmp(arg, "+tls-keyfile=", 13) == 0) {
            tls_opt(spec, true, true); set_str(&spec->qo.tls_keyfile, arg + 13);
        } else if (strncmp(arg, "+tls-hostname=", 14) == 0) {
            tls_opt(spec, true, true); set_str(&spec->qo.tls_hostname, arg + 14);
        } else if (strcmp(arg, "+notls-certfile") == 0) {
            tls_opt(spec, false, false); set_str(&spec->qo.tls_certfile, NULL);
        } else if (strcmp(arg, "+notls-keyfile") == 0) {
            tls_opt(spec, false, false); set_str(&spec->qo.tls_keyfile, NULL);
        } else if (strcmp(arg, "+notls-hostname") == 0) {
            tls_opt(spec, false, false); set_str(&spec->qo.tls_hostname, NULL);
        } else if (strncmp(arg, "+https=", 7) == 0 || strncmp(arg, "+http=", 6) == 0) {
            /* +http is dig 9.20's abbreviation of +https (TLS); plain HTTP is +http-plain */
            const char *val = (arg[5] == 's') ? (arg + 7) : (arg + 6);
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = true; spec->qo.doh_path = strdup(val);
        } else if (strcmp(arg, "+https") == 0 || strcmp(arg, "+http") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = true; spec->qo.doh_path = strdup("/dns-query");
        } else if (strncmp(arg, "+https-get=", 11) == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_GET; spec->qo.doh_tls = true; spec->qo.doh_path = strdup(arg + 11);
        } else if (strcmp(arg, "+https-get") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_GET; spec->qo.doh_tls = true; spec->qo.doh_path = strdup("/dns-query");
        } else if (strncmp(arg, "+https-post=", 12) == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = true; spec->qo.doh_path = strdup(arg + 12);
        } else if (strcmp(arg, "+https-post") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = true; spec->qo.doh_path = strdup("/dns-query");
        } else if (strncmp(arg, "+http-plain=", 12) == 0) {
            const char *val = arg + 12;
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = false; spec->qo.doh_path = strdup(val);
        } else if (strcmp(arg, "+http-plain") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = false; spec->qo.doh_path = strdup("/dns-query");
        } else if (strncmp(arg, "+http-plain-get=", 16) == 0 || strncmp(arg, "+http-get=", 10) == 0) {
            const char *val = (strncmp(arg, "+http-plain-get=", 16) == 0) ? (arg + 16) : (arg + 10);
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_GET; spec->qo.doh_tls = false; spec->qo.doh_path = strdup(val);
        } else if (strcmp(arg, "+http-plain-get") == 0 || strcmp(arg, "+http-get") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_GET; spec->qo.doh_tls = false; spec->qo.doh_path = strdup("/dns-query");
        } else if (strncmp(arg, "+http-plain-post=", 17) == 0 || strncmp(arg, "+http-post=", 11) == 0) {
            const char *val = (strncmp(arg, "+http-plain-post=", 17) == 0) ? (arg + 17) : (arg + 11);
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = false; spec->qo.doh_path = strdup(val);
        } else if (strcmp(arg, "+http-plain-post") == 0 || strcmp(arg, "+http-post") == 0) {
            if (spec->qo.doh_path) free(spec->qo.doh_path);
            https_opt(spec); spec->qo.doh_method = DOH_POST; spec->qo.doh_tls = false; spec->qo.doh_path = strdup("/dns-query");
        } else if (strcmp(arg, "+nohttps") == 0 || strcmp(arg, "+nohttp-plain") == 0 || strcmp(arg, "+nohttp") == 0 ||
                   strcmp(arg, "+nohttps-get") == 0 || strcmp(arg, "+nohttps-post") == 0 ||
                   strcmp(arg, "+nohttp-plain-get") == 0 || strcmp(arg, "+nohttp-plain-post") == 0) {
            spec->qo.https_mode = false;   /* (tcp_mode stays, as in dig: "+https +nohttps" is a query over TCP) */
        } else if (strcmp(arg, "+nohexdump") == 0) {
            spec->no_hexdump_query = true;
            spec->no_hexdump_response = true;
        } else if (strcmp(arg, "+hexdump") == 0) {
            spec->no_hexdump_query = false;
            spec->no_hexdump_response = false;
        } else if (strcmp(arg, "+edns") == 0) {
            spec->qo.want_opt = true;
        } else if (strncmp(arg, "+edns=", 6) == 0) {
            spec->qo.want_opt = true;
            spec->qo.edns_version = (uint8_t)strtoul(arg + 6, NULL, 10);
        } else if (strcmp(arg, "+noedns") == 0) {
            spec->qo.want_opt = false;
            spec->qo.edns_default = false;
        } else if (strcmp(arg, "+dnssec") == 0 || strcmp(arg, "+do") == 0) {
            spec->qo.want_opt = true; spec->qo.dnssec_ok = true;
        } else if (strcmp(arg, "+nodo") == 0 || strcmp(arg, "+nodnssec") == 0) {
            spec->qo.dnssec_ok = false;
        } else if (strcmp(arg, "+nsid") == 0) {
            spec->qo.want_opt = true; spec->qo.want_nsid = true;
        } else if (strcmp(arg, "+nonsid") == 0) {
            spec->qo.want_nsid = false;
        } else if (strncmp(arg, "+bufsize=", 9) == 0) {
            char *endptr;
            long bsz = strtol(arg + 9, &endptr, 10);
            if (*endptr == '\0' && bsz >= 0 && bsz <= 65535) {
                spec->qo.want_opt = true; spec->qo.udp_payload_size = arg[9] ? (uint16_t)bsz : 1232;   /* (dig: "+bufsize=" is "+bufsize") */
            }
        } else if (strcmp(arg, "+bufsize") == 0) {
            spec->qo.want_opt = true;
            spec->qo.udp_payload_size = 1232;   /* dig 9.20: +bufsize without a value resets to default EDNS UDP size (1232) */
        } else if (strcmp(arg, "+adflag") == 0) {
            spec->adflag = true; spec->qo.ad_flag = true; spec->qo.ad_explicit = true;
        } else if (strcmp(arg, "+noadflag") == 0) {
            spec->adflag = false; spec->qo.ad_flag = false; spec->qo.ad_explicit = true;
        } else if (strcmp(arg, "+cdflag") == 0) {
            spec->cdflag = true; spec->qo.cd_flag = true;
        } else if (strcmp(arg, "+nocdflag") == 0) {
            spec->cdflag = false; spec->qo.cd_flag = false;
        } else if (strcmp(arg, "+tcflag") == 0) {
            spec->tcflag = true; spec->qo.tc_flag = true;
        } else if (strcmp(arg, "+notcflag") == 0) {
            spec->tcflag = false; spec->qo.tc_flag = false;
        } else if (strcmp(arg, "+zflag") == 0) {
            spec->zflag = true; spec->qo.z_flag = true;
        } else if (strcmp(arg, "+nozflag") == 0) {
            spec->zflag = false; spec->qo.z_flag = false;
        } else if (strncmp(arg, "+tcp-mss=", 9) == 0) {
            tcp_opt(spec, true);
            spec->qo.tcp_mss = atoi(arg + 9);
        } else if (strncmp(arg, "+tcp-window=", 12) == 0) {
            tcp_opt(spec, true);
            spec->qo.tcp_window = atoi(arg + 12);
        } else if (strncmp(arg, "+timeout=", 9) == 0 || strncmp(arg, "+time=", 6) == 0) {
            const char *val = (arg[5] == '=') ? arg + 6 : arg + 9;
            char *endptr;
            long to = strtol(val, &endptr, 10);
            if (*endptr == '\0' && to >= 0) {
                spec->qo.timeout_sec = to ? (int)to : 1;   /* (+time=0 is 1, as in dig) */
                spec->qo.time_default = false;
            }
        } else if (strncmp(arg, "+tries=", 7) == 0) {
            char *endptr;
            long tr = strtol(arg + 7, &endptr, 10);
            if (*endptr == '\0' && tr >= 0) spec->qo.tries = tr < INT_MAX ? (int)tr : INT_MAX;
        } else if (strncmp(arg, "+retry=", 7) == 0) {
            char *endptr;
            long tr = strtol(arg + 7, &endptr, 10);
            if (*endptr == '\0' && tr >= 0) spec->qo.tries = tr < INT_MAX ? (int)tr + 1 : INT_MAX;
        } else if (strncmp(arg, "+padding=", 9) == 0) {
            char *endptr;
            long pd = strtol(arg + 9, &endptr, 10);
            if (*endptr == '\0' && pd >= 0) {
                spec->qo.want_opt = true; spec->qo.want_padding = true;
                spec->qo.padding_size = (int)pd;
            }
        } else if (strcmp(arg, "+padding") == 0) {
            spec->qo.want_opt = true;
            spec->qo.want_padding = true;
            spec->qo.padding_size = 0;
        } else if (strcmp(arg, "+nopadding") == 0) {
            spec->qo.want_padding = false;
            spec->qo.padding_size = -1;
        } else if (strncmp(arg, "+mqtype=", 8) == 0) {
            spec->qo.want_opt = true;
            char *mqstr = strdup(arg + 8);
            if (mqstr) {
                char *token = strtok(mqstr, ",");
                uint16_t mqtypes[16];
                int mq_count = 0;
                while (token && mq_count < 16) {
                    int mq = parse_qtype(token);
                    if (mq >= 0) mqtypes[mq_count++] = (uint16_t)mq;
                    token = strtok(NULL, ",");
                }
                free(mqstr);

                int idx = -1;
                for (int i = 0; i < spec->qo.custom_edns_opt_count; i++) {
                    if (spec->qo.custom_edns_opts[i].code == 20) {
                        idx = i;
                        break;
                    }
                }
                if (idx == -1 && spec->qo.custom_edns_opt_count < 8) {
                    idx = spec->qo.custom_edns_opt_count++;
                    spec->qo.custom_edns_opts[idx].code = 20;
                    spec->qo.custom_edns_opts[idx].len = 0;
                }
                if (idx != -1) {
                    for (int m = 0; m < mq_count; m++) {
                        if ((size_t)spec->qo.custom_edns_opts[idx].len + 2 <= sizeof(spec->qo.custom_edns_opts[idx].data)) {
                            size_t cur_len = spec->qo.custom_edns_opts[idx].len;
                            spec->qo.custom_edns_opts[idx].data[cur_len] = (uint8_t)(mqtypes[m] >> 8);
                            spec->qo.custom_edns_opts[idx].data[cur_len + 1] = (uint8_t)(mqtypes[m] & 0xFF);
                            spec->qo.custom_edns_opts[idx].len += 2;
                        }
                    }
                }
            }
        } else if (strcmp(arg, "+nomqtype") == 0) {
            for (int i = 0; i < spec->qo.custom_edns_opt_count; i++) {
                if (spec->qo.custom_edns_opts[i].code == 20) {
                    for (int j = i; j < spec->qo.custom_edns_opt_count - 1; j++) {
                        spec->qo.custom_edns_opts[j] = spec->qo.custom_edns_opts[j + 1];
                    }
                    spec->qo.custom_edns_opt_count--;
                    break;
                }
            }
        } else if (strcmp(arg, "+noednsopt") == 0) {
            spec->qo.custom_edns_opt_count = 0;
        } else if (strncmp(arg, "+ednsopt=", 9) == 0) {
            spec->qo.want_opt = true;
            if (spec->qo.custom_edns_opt_count < 8) {
                const char *val = arg + 9;
                char *colon = strchr(val, ':');
                const int code = dag_edns_code(val, colon ? (size_t)(colon - val) : strlen(val));
                if (colon) {
                    spec->qo.custom_edns_opts[spec->qo.custom_edns_opt_count].code = (uint16_t)(code < 0 ? 0 : code);
                    const char *hex = colon + 1;
                    size_t dec_len = hex_decode(hex, spec->qo.custom_edns_opts[spec->qo.custom_edns_opt_count].data,
                                                sizeof(spec->qo.custom_edns_opts[0].data));
                    if (dec_len == (size_t)-1) {
                        fprintf(stderr, "error: +ednsopt hex payload exceeds buffer size or is invalid\n");
                        return -1;
                    }
                    spec->qo.custom_edns_opts[spec->qo.custom_edns_opt_count].len = (uint16_t)dec_len;
                } else {
                    spec->qo.custom_edns_opts[spec->qo.custom_edns_opt_count].code = (uint16_t)(code < 0 ? 0 : code);
                    spec->qo.custom_edns_opts[spec->qo.custom_edns_opt_count].len = 0;
                }
                spec->qo.custom_edns_opt_count++;
            }
        } else if (strncmp(arg, "+subnet=", 8) == 0) {
            if (parse_subnet_arg(arg + 8, &spec->qo)) { spec->qo.want_opt = true; spec->qo.want_subnet = true; }
        } else if (strcmp(arg, "+nosubnet") == 0) {
            spec->qo.want_subnet = false;
        } else if (strcmp(arg, "+cookie") == 0 || strncmp(arg, "+cookie=", 8) == 0) {
            spec->qo.want_opt = true; spec->qo.want_cookie = true;
            if (arg[7] == '=') {
                const char *hex = arg + 8;
                size_t hex_len = strlen(hex);
                if (hex_len > 64) hex_len = 64;
                uint8_t full[32]; size_t full_len = hex_len / 2;
                for (size_t j = 0; j < full_len; j++) {
                    unsigned int byte = 0;
                    if (sscanf(hex + j * 2, "%02x", &byte) == 1) {
                        full[j] = (uint8_t)byte;
                    } else {
                        full[j] = 0;
                    }
                }
                if (full_len >= 8) {
                    memcpy(spec->qo.client_cookie, full, 8);
                    if (full_len > 8) { spec->qo.server_cookie_len = full_len - 8; memcpy(spec->qo.server_cookie, full + 8, spec->qo.server_cookie_len); }
                } else {
                    memset(spec->qo.client_cookie, 0, 8);
                    memcpy(spec->qo.client_cookie, full, full_len);
                }
            } else {
                for (int k = 0; k < 8; k++) spec->qo.client_cookie[k] = (uint8_t)(arc4random() & 0xFF);
            }
        } else if (strcmp(arg, "+nocookie") == 0) {
            spec->qo.want_cookie = false;
            spec->qo.cookie_default = false;
        } else if (strncmp(arg, "+tsig=", 6) == 0) {
            if (spec->qo.want_sig0 || spec->qo.sig0_specified) {
                fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
                return -1;
            }
            spec->qo.tsig_specified = true;
            char *tsig_str = strdup(arg + 6);
            parse_tsig_str(tsig_str, &spec->qo);
            free(tsig_str);
        } else if (strncmp(arg, "+sig0-pkey=", 11) == 0) {
            if (spec->qo.want_tsig || spec->qo.tsig_specified) {
                fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
                return -1;
            }
            spec->qo.sig0_specified = true;
            const char *path = arg + 11;
            if (!load_sig0_pkey(path, &spec->qo.sig0_key)) {
                return -1;
            }
            spec->qo.want_sig0 = true;
        } else if (strncmp(arg, "+sig0-name=", 11) == 0) {
            if (spec->qo.sig0_key.signer_name) {
                free(spec->qo.sig0_key.signer_name);
                spec->qo.sig0_key.signer_name = NULL;
            }
            spec->qo.sig0_key.signer_name = strdup(arg + 11);
        } else if (strncmp(arg, "+sig0-alg=", 10) == 0) {
            uint8_t alg = 0;
            if (!parse_u8(arg + 10, &alg)) {
                fprintf(stderr, "error: invalid algorithm number '%s' for +sig0-alg (must be 0-255)\n", arg + 10);
                return -1;
            }
            spec->qo.sig0_key.algorithm = alg;
        } else if (strncmp(arg, "+sig0-keytag=", 13) == 0) {
            uint16_t keytag = 0;
            if (!parse_u16(arg + 13, &keytag)) {
                fprintf(stderr, "error: invalid key tag '%s' for +sig0-keytag (must be 0-65535)\n", arg + 13);
                return -1;
            }
            spec->qo.sig0_key.key_tag = keytag;
        } else if (strcmp(arg, "+sig0") == 0) {
            if (spec->qo.want_tsig || spec->qo.tsig_specified) {
                fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
                return -1;
            }
            spec->qo.sig0_specified = true;
            spec->qo.want_sig0 = true;
        } else if (strcmp(arg, "+nosig0") == 0) {
            spec->qo.want_sig0 = false;
        } else if (strcmp(arg, "--test-all") == 0) {
            spec->test_all = true;
        } else {
            fprintf(stderr, "Invalid option: %s\n", arg);
            fprintf(stderr, "Usage:  dag [@server] [-p port] [name] [type] [options]\n");
            return -1;
        }
        return 1;
    }

    // 位置引数: CLASS / TYPE / NAME (任意順序対応)
    uint16_t cls_val = 0;
    if (!spec->type_class_closed && is_ixfr_without_serial(arg)) {
        fprintf(stderr, ";; Warning, ixfr requires a serial number\n");   /* (dig: the word is passed over) */
    } else if (!spec->type_class_closed && is_qtype_syntax_or_known(arg)) {
        dag_take_type(spec, arg);
    } else if (!spec->type_class_closed && is_known_qclass_str(arg, &cls_val)) {
        if (spec->qclass_given) fprintf(stderr, ";; Warning, extra class option\n");
        spec->qo.qclass = cls_val;
        spec->qclass_given = true;
    } else {
        if (!spec->qname) {
            spec->qname = arg;
        } else if (!spec->qtype_s) {
            spec->qtype_s = arg;
            xfr_type_given(spec);
        }
    }
    return 1;
}

/* No query of a line goes out when one of its +tls-hostname, +tls-certfile or +tls-keyfile has no value, as in dig: the queries of a line are parsed one after the other, each after the one
 * before it was sent.  The message is printed */
bool dag_tls_line_ok(int argc, char **argv) {
    for (int i = 1; i < argc; ) {
        if (dag_tls_value_missing(argv[i])) {
            fprintf(stderr, "Usage:  dag [@server] [-p port] [name] [type] [options]\n");
            return false;
        }
        const int n = get_arg_consume_count(argc, argv, i);
        i += n > 0 ? n : 1;
    }
    return true;
}

/* The name after each @ of a line has an address, as in dig: else none of its queries is sent (the reason is printed; exit status 1).  A line of a batch file is passed over, and
 * the next one is read.  In a list (@A,B,C: only dag has these) one name with an address is enough: the others are servers that cannot be reached, each with its row in the comparison.
 * +trace2 looks a name up by itself, from the root. */
bool dag_servers_ok(int argc, char **argv, const query_spec_t *spec, bool batch_line) {
    /* dig: -4 and -6 wherever they stand; -b for the @ after it (a name is looked up where it is read).  A batch line's run has the command line's -b */
    int family = spec->qo.family_from_bind && !batch_line ? AF_UNSPEC : spec->qo.pref_family;
    if (spec->do_trace2) return true;
    for (int i = 1; i < argc; ) {
        if (strcmp(argv[i], "-4") == 0) family = AF_INET;
        else if (strcmp(argv[i], "-6") == 0) family = AF_INET6;
        else if (strncmp(argv[i], "+trace2", 7) == 0) return true;
        const int n = get_arg_consume_count(argc, argv, i);
        i += n > 0 ? n : 1;
    }
    for (int i = 1; i < argc; ) {
        if (strcmp(argv[i], "-b") == 0 && i + 1 < argc && bind_family(argv[i + 1]) != AF_UNSPEC) family = bind_family(argv[i + 1]);
        for (int say = 0; argv[i][0] == '@' && say < 2; say++) {   /* (looked up once: the second turn finds the answers of the first) */
            char *list = strdup(argv[i] + 1), *save = NULL;
            int bad = 0, good = 0;
            for (char *tok = list ? strtok_r(list, ", \t", &save) : NULL; tok && !good; tok = strtok_r(NULL, ", \t", &save)) {
                int port;
                const char *name = split_server_entry(tok, 0, &port, true);
                const char *why = *name ? server_lookup_error(name, family) : NULL;
                if (!why) good++;
                else bad++;
                if (say) fprintf(stderr, "%scouldn't get address for '%s': %s%s\n", batch_line ? "" : "dag: ", name, why, batch_line ? ": skipping lookup" : "");
            }
            free(list);
            if (good || !bad) break;
            if (say) return false;
        }
        const int n = get_arg_consume_count(argc, argv, i);
        i += n > 0 ? n : 1;
    }
    return true;
}

int dag_check_run_args(int argc, char **argv) {
    bool no4 = false, no6 = false;
    for (int i = 1; i < argc; ) {   /* dig reads -4 and -6 first: a -b before them is held to them too */
        if (strcmp(argv[i], "-4") == 0) no6 = true;
        else if (strcmp(argv[i], "-6") == 0) no4 = true;
        const int n = get_arg_consume_count(argc, argv, i);
        i += n > 0 ? n : 1;
    }
    const bool both = no4 && no6;   /* (dag_apply_run_options() refuses that) */
    for (int i = 1; i < argc; ) {
        const char *arg = argv[i], *value = i + 1 < argc ? argv[i + 1] : NULL;
        if (strcmp(arg, "-y") == 0 && value) {   /* dig: a name and a secret at least, else its usage */
            char *copy = strdup(value), *save = NULL;
            const bool two = copy && strtok_r(copy, ":", &save) && strtok_r(NULL, ":", &save);
            free(copy);
            if (!two) {
                fprintf(stderr, "Usage:  dag [@server] [-p port] [name] [type] [options]\n");
                return -1;
            }
        } else if (strcmp(arg, "-b") == 0 && value && !both) {   /* dig: an address, of a family -4 / -6 leaves */
            char addr[64] = "";
            const size_t len = strcspn(value, "#");
            struct in_addr a4;
            struct in6_addr a6;
            if (len < sizeof(addr)) memcpy(addr, value, len);
            if (!no6 && inet_pton(AF_INET6, addr, &a6) == 1) no4 = true;
            else if (!no4 && inet_pton(AF_INET, addr, &a4) == 1) no6 = true;
            else {
                fprintf(stderr, "dag: invalid address %s\n", value);
                return 1;
            }
        }
        const int n = get_arg_consume_count(argc, argv, i);
        i += n > 0 ? n : 1;
    }
    return 0;
}

int parse_arg_slice(int start, int end, int argc, char **argv, query_spec_t *spec) {
    for (int i = start; i < end; ) {
        if (dag_starts_list(argv, i)) spec->type_class_closed = false;
        int rc = parse_query_arg_token(argc, argv, i, spec);
        if (rc < 0) return -1;
        i += rc;
    }
    return 0;
}


void deep_copy_query_opts(query_opts_t *dst, const query_opts_t *src) {
    if (!dst || !src) return;
    *dst = *src;
    if (src->tls_ca_file) dst->tls_ca_file = strdup(src->tls_ca_file);
    if (src->tls_certfile) dst->tls_certfile = strdup(src->tls_certfile);
    if (src->tls_keyfile) dst->tls_keyfile = strdup(src->tls_keyfile);
    if (src->tls_hostname) dst->tls_hostname = strdup(src->tls_hostname);
    if (src->doh_path) dst->doh_path = strdup(src->doh_path);
    if (src->search_domain) dst->search_domain = strdup(src->search_domain);
    if (src->tsig_key.algorithm) dst->tsig_key.algorithm = strdup(src->tsig_key.algorithm);
    if (src->tsig_key.name) dst->tsig_key.name = strdup(src->tsig_key.name);
    if (src->sig0_key.signer_name) dst->sig0_key.signer_name = strdup(src->sig0_key.signer_name);
    if (src->sig0_key.pkey) {
        EVP_PKEY_up_ref(src->sig0_key.pkey);
        dst->sig0_key.pkey = src->sig0_key.pkey;
    }
    for (int i = 0; i < src->update_op_count; i++) {
        if (src->update_ops[i].raw) {
            dst->update_ops[i].raw = strdup(src->update_ops[i].raw);
        }
    }
    for (int i = 0; i < src->prereq_count; i++) {
        if (src->prereqs[i].rdata) dst->prereqs[i].rdata = strdup(src->prereqs[i].rdata);
    }
}

void free_query_opts(query_opts_t *qo) {
    if (!qo) return;
    if (qo->tls_ca_file) { free(qo->tls_ca_file); qo->tls_ca_file = NULL; }
    if (qo->tls_certfile) { free(qo->tls_certfile); qo->tls_certfile = NULL; }
    if (qo->tls_keyfile) { free(qo->tls_keyfile); qo->tls_keyfile = NULL; }
    if (qo->tls_hostname) { free(qo->tls_hostname); qo->tls_hostname = NULL; }
    if (qo->doh_path) { free(qo->doh_path); qo->doh_path = NULL; }
    if (qo->search_domain) { free(qo->search_domain); qo->search_domain = NULL; }
    if (qo->tsig_key.algorithm) { free((void *)qo->tsig_key.algorithm); qo->tsig_key.algorithm = NULL; }
    if (qo->tsig_key.name) { free((void *)qo->tsig_key.name); qo->tsig_key.name = NULL; }
    if (qo->sig0_key.pkey) { EVP_PKEY_free(qo->sig0_key.pkey); qo->sig0_key.pkey = NULL; }
    if (qo->sig0_key.signer_name) { free(qo->sig0_key.signer_name); qo->sig0_key.signer_name = NULL; }
    for (int i = 0; i < qo->update_op_count; i++) {
        if (qo->update_ops[i].raw) {
            free(qo->update_ops[i].raw);
            qo->update_ops[i].raw = NULL;
        }
    }
    for (int i = 0; i < qo->prereq_count; i++) {
        free(qo->prereqs[i].rdata);
        qo->prereqs[i].rdata = NULL;
    }
    qo->prereq_count = 0;
    qo->update_op_count = 0;
}



/* dig と同じ既定値を反映する: 明示的に +noedns / +nocookie されていなければ、
 * 通常の問い合わせに EDNS0 (udp_payload_size は既定 1232) と client cookie を付ける。
 * UPDATE (--update-* / --prereq-* / +opcode=UPDATE) と NOTIFY (+opcode=NOTIFY) には
 * 既定では付けない (nsupdate と同じ)。明示した EDNS オプションはそのまま有効。 */
KARIDNS_TOOL_FN bool dag_is_update_message(const query_opts_t *qo) {
    return qo->update_op_count > 0 || qo->prereq_count > 0 || qo->opcode_override == 5;
}

KARIDNS_TOOL_FN void dag_apply_dig_defaults(query_opts_t *qo) {
    bool update_or_notify = dag_is_update_message(qo) || qo->opcode_override == 4;
    if (update_or_notify) return;
    if (qo->edns_default) qo->want_opt = true;
    if (qo->cookie_default && qo->want_opt && !qo->want_cookie) {
        qo->want_cookie = true;
        bool all_zero = true;
        for (int k = 0; k < 8; k++) { if (qo->client_cookie[k] != 0) { all_zero = false; break; } }
        if (all_zero) {
            for (int k = 0; k < 8; k++) qo->client_cookie[k] = (uint8_t)(arc4random() & 0xFF);
        }
    }
}

/* A --hex packet is sent as it is: dag adds no OPT and no COOKIE to it.  What dag knows of the query (the client cookie an answer must
 * echo, RFC 7873 section 5.3; the EDNS fields +qr prints) is therefore read from the packet, not from the dig defaults or +cookie /
 * +bufsize, which never reach the wire: a random default cookie made every answer to a packet with a COOKIE a "Client COOKIE mismatch"
 * (UDP: dropped, then a timeout; TCP: "(bad)") (dag#1).  It is applied to a copy of the options for the --hex exchange alone: +trace and
 * +nssearch also build queries from names (the priming query, NS addresses, the SOA queries), and those keep the dig defaults. */
void dag_hex_query_opts(query_opts_t *qo, const char *hex_payload) {
    qo->want_opt = false;
    qo->want_cookie = false;
    qo->want_padding = false;   /* the packet carries no PADDING of dag's: +padding must not show query_auto_padding for it */
    uint8_t *pkt = malloc(65535);
    if (!pkt) return;
    size_t len = parse_hex_string(hex_payload, pkt, 65535);
    if (len >= 12) {
        edns_info_t e;
        (void)parse_edns_opt(pkt, len, (pkt[4] << 8) | pkt[5], (pkt[6] << 8) | pkt[7], (pkt[8] << 8) | pkt[9], (pkt[10] << 8) | pkt[11], &e);
        if (e.present) {   /* (what was read before a malformed part is what the server sees too) */
            qo->want_opt = true;
            qo->edns_version = e.version;
            qo->udp_payload_size = e.udp_payload_size;
            qo->dnssec_ok = e.dnssec_ok;
            qo->compact_answers_ok = e.compact_answers_ok;
            qo->delegation_ext = e.delegation_ext;
            if (e.has_cookie) {
                qo->want_cookie = true;
                memcpy(qo->client_cookie, e.client_cookie, 8);
            }
        }
    }
    free(pkt);
}

int execute_query_spec(query_spec_t *spec) {
    g_lookups = 0;   /* dig: the lookups of each name of the command line are counted by themselves */
    dag_resolve_transport(spec);
    dag_apply_dig_defaults(&spec->qo);
    /* RFC 2136 §2.2: in an UPDATE header everything between Opcode and RCODE (the bits of AA/TC/RD/
     * RA/Z/AD/CD in a query) is "Z: reserved, should be zero" (nsupdate sends them clear). The query
     * defaults (RD=1, AD=1 like dig) are therefore not applied to UPDATE unless given explicitly. */
    if (dag_is_update_message(&spec->qo)) {
        if (!spec->qo.rd_explicit) { spec->qo.rd_flag = false; spec->norecurse = true; }
        if (!spec->qo.ad_explicit) { spec->qo.ad_flag = false; spec->adflag = false; }
    }
    /* dig (BIND main fce5bf80, 2026-11-24, bin/dig/dig.c adjust_lookup_for_rdtype()): an ANY query is sent with RD=0 unless the RD bit was
     * set or cleared explicitly (+[no]recurse / +[no]rdflag, anywhere on the line or in ~/.digrc), as a resolver no longer answers a
     * recursive ANY.  +trace / +nssearch set it in dig (recurse_set) and keep their own handling here; a --hex packet keeps its own header. */
    uint16_t any_t = 0;
    if (!spec->hex_payload && spec->qtype_s && resolve_qtype(spec->qtype_s, &any_t) && any_t == 255 && !spec->qo.rd_explicit && !spec->do_trace && !spec->do_trace2 && !spec->do_nssearch) {
        spec->qo.rd_flag = false;
        spec->norecurse = true;
    }
    if ((spec->qo.want_tsig || spec->qo.tsig_specified) && (spec->qo.want_sig0 || spec->qo.sig0_specified)) {
        fprintf(stderr, "error: TSIG (-k/-y) and SIG(0) (+sig0-pkey) cannot be combined in this version of dag\n");
        return 1;
    }
    if (spec->qo.want_sig0 || spec->qo.sig0_specified) {
        if (!spec->qo.sig0_key.pkey) {
            fprintf(stderr, "error: SIG(0) requested (+sig0) but no private key specified (+sig0-pkey=file)\n");
            return 1;
        }
        if (!spec->qo.sig0_key.signer_name) {
            fprintf(stderr, "error: SIG(0) requires a signer name (+sig0-name=name)\n");
            return 1;
        }
    }

    spec->qo.orig_qname = spec->qname;
    spec->qo.orig_qtype_s = spec->qtype_s;

    if (spec->qo.explicit_qname) spec->qname = spec->qo.explicit_qname;
    if (!spec->qname) {
        spec->qname = ".";
        if (!spec->qtype_s) spec->qtype_s = "NS";
    } else {
        if (!spec->qtype_s) {
            if (strcmp(spec->qname, ".") == 0) spec->qtype_s = "NS";
            else spec->qtype_s = "A";
        }
    }

    static char resolv_server_buf[260];
    /* -4, -6 and -b hold also for a server given before them (a later line of a batch file, an @ before -b).  +trace2 is dag's own: it says what it cannot use */
    if (spec->server_arg && spec->qo.pref_family != AF_UNSPEC && !spec->do_trace2) {
        const bool six = spec->qo.pref_family == AF_INET6;
        const char *left = servers_of_family(spec->server_arg, spec->qo.pref_family, six && !spec->dopt.yaml);
        if (!left && six) {   /* (dig: nothing is asked, and that is no error) */
            if (!spec->dopt.yaml) printf(";; No acceptable nameservers\n");
            return 0;
        }
        if (!left) {   /* (dig: with only IPv6 servers left for an IPv4 run, nothing is asked: status 9) */
            dag_print_cmd_banner(&spec->qo, &spec->dopt, spec->qname, spec->qtype_s, spec->server_arg, spec->port, spec->use_tcp);
            if (spec->dopt.yaml) printf("- type: DIG_ERROR\n  message: |\n    no servers could be reached\n");
            else printf(";; no servers could be reached\n");
            return 9;
        }
        spec->server_arg = left;
    }
    if (!spec->server_arg) {
        bool listed = false;
        const char *sys_resolver = get_system_resolver_family(spec->qo.pref_family, &listed);
        snprintf(resolv_server_buf, sizeof(resolv_server_buf), "%s", sys_resolver);
        spec->server_arg = resolv_server_buf;
        /* dig: -6 leaves the IPv4 servers out of the system's list, -b keeps them and passes them over: with nothing but those, ::1 is not asked */
        if (!listed && spec->qo.pref_family == AF_INET6 && spec->qo.family_from_bind && !spec->do_trace2) {
            const char *other = get_system_resolver_family(AF_UNSPEC, &listed);
            if (listed) {
                if (!spec->dopt.yaml) {
                    say_skipped_server(other);
                    printf(";; No acceptable nameservers\n");
                }
                return 0;
            }
        }
    }

    const bool reverse = spec->qname == spec->rev_name;   /* (-x: the name is a whole one, dig does not search it) */
    bool q_allocated = false;
    if (spec->qo.idnin) spec->qname = (char *)idn_to_ascii(spec->qname, &q_allocated);

    int exit_code = 0;
    const char *const first_server = dag_server_part(spec->server_arg, 0);   /* (+trace, +trace2, +nssearch start from one server) */
    g_discard_dopt = &spec->dopt;
    g_discard_no_hexdump_response = spec->no_hexdump_response;
    if (spec->do_trace2) {
        if (spec->do_trace || spec->do_nssearch) {
            fprintf(stderr, "dag: +trace2 cannot be combined with +trace or +nssearch\n");
            exit_code = 1;
        } else if (spec->hex_payload) {
            fprintf(stderr, "dag: +trace2 does not support raw hex payloads\n");
            exit_code = 1;
        } else {
            exit_code = run_trace2_query(spec->qname, first_server, spec->qo.server_explicit, spec->qtype_s,
                                         spec->port, spec->use_tcp, spec->force_udp,
                                         spec->no_hexdump_query, spec->no_hexdump_response,
                                         &spec->qo, &spec->dopt, &spec->trace2);
        }
    } else if (spec->do_trace) {
        exit_code = run_trace_query(spec->qname, first_server, spec->qtype_s, spec->port, spec->use_tcp, spec->force_udp,
                                    spec->no_hexdump_query, spec->no_hexdump_response, &spec->qo, spec->hex_payload, &spec->dopt);
    } else if (spec->do_nssearch) {
        exit_code = run_nssearch(spec->qname, first_server, spec->port, spec->use_tcp, spec->force_udp,
                                 spec->no_hexdump_query, spec->no_hexdump_response, spec->qo, spec->hex_payload, &spec->dopt);
    } else {
        query_opts_t job_qo = spec->qo;
        if (spec->hex_payload) dag_hex_query_opts(&job_qo, spec->hex_payload);
        if (reverse) job_qo.use_search_list = false;
        exit_code = run_single_job(spec->qname, spec->qtype_s, spec->server_arg, spec->port, spec->use_tcp, spec->force_udp,
                                   spec->test_all, spec->norecurse,
                                   spec->adflag, spec->cdflag, spec->aaflag, spec->tcflag, spec->zflag,
                                   spec->no_hexdump_query, spec->no_hexdump_response, job_qo, spec->hex_payload, &spec->dopt);
    }

    g_discard_dopt = NULL;
#ifdef HAVE_LIBIDN2
    if (q_allocated) idn2_free((void *)spec->qname);
#endif

    return exit_code;
}

/* Splits argv[1..argc) into the global options (argv[1..*global_end)) and query tuples (a name with what follows it), as dig does for several queries on one
 * command line or one batch-file line: only a name (-x, -q, --hex) starts a query.  A type or class belongs to the name before it, and before the first name to
 * every query; after -t or -c a word is always a name.  Returns the number of tuples; queries[] has room for argc of them. */
int split_query_tuples(int argc, char **argv, arg_slice_t *queries, int *global_end) {
    int query_count = 0;
    bool closed = false;   /* (dig: open_type_class) */
    *global_end = argc;

    for (int i = 1; i < argc; ) {
        int count = get_arg_consume_count(argc, argv, i);
        const char *arg = argv[i];
        bool is_name_arg = false;
        if (dag_starts_list(argv, i)) closed = false;

        if (arg[0] == '@' || arg[0] == '-' || arg[0] == '+') {
            is_name_arg = strcmp(arg, "-x") == 0 || strcmp(arg, "-q") == 0 || strcmp(arg, "--hex") == 0 || strncmp(arg, "--hex=", 6) == 0;
            if (strcmp(arg, "-t") == 0 || strcmp(arg, "-c") == 0) closed = true;
        } else {
            // 位置引数
            is_name_arg = closed || (!is_known_qclass_str(arg, NULL) && !is_qtype_syntax_or_known(arg));
        }

        if (is_name_arg) {
            if (query_count == 0) *global_end = i;
            else queries[query_count - 1].end = i;
            queries[query_count].start = i;
            queries[query_count].end = argc;
            query_count++;
        }
        i += count > 0 ? count : 1;
    }
    return query_count;
}

#if defined(KARIDNS_COVERAGE_LINKAGE) && !defined(main)
/* Coverage builds: the tests #include this file with "#define main dag_main",
 * so the body below is named dag_main here as well; llvm-cov then merges the
 * counters of every binary that runs it (see karidns_tool_linkage.h). */
int dag_main(int argc, char **argv);
int main(int argc, char **argv) { return dag_main(argc, argv); }
#define main dag_main
#endif
/* The queries of the command line, for main() and, with -f, for execute_batch_spec(): base holds what the first line of the file set for the run */
typedef struct {
    int argc;
    char **argv;
    const arg_slice_t *queries;
    int query_count;
    query_spec_t *global_spec;
    bool any_trace, any_nssearch;
    bool finish_each;   /* every query prints its own summary (several queries, or a batch file after them) */
    dag_parsed_query_t *parsed;   /* query_count of them, made by read_cmdline_queries() */
} cmdline_queries_t;

/* All of them are read before the first is asked, as in dig: one that cannot be read, and none goes out */
static int read_cmdline_queries(void *ctx, const query_spec_t *base) {
    cmdline_queries_t *c = ctx;
    c->parsed = calloc((size_t)c->query_count, sizeof(*c->parsed));
    if (!c->parsed) { fprintf(stderr, "dag: out of memory\n"); return -1; }
    bool closed = base->type_class_closed;
    for (int q = 0; q < c->query_count; q++) {
        dag_parsed_query_t *p = &c->parsed[q];
        p->spec = *base;
        p->spec.batch_file = NULL;
        p->spec.own_line = true;
        p->spec.type_class_closed = closed;
        deep_copy_query_opts(&p->spec.qo, &base->qo);
        if (q > 0) p->spec.qo.cmd_banner_style = CMD_BANNER_NONE; /* dig: one banner for the command line */
        if (c->queries[q].start < c->queries[q].end) {
            if (parse_arg_slice(c->queries[q].start, c->queries[q].end, c->argc, c->argv, &p->spec) < 0) return -1;
            closed = p->spec.type_class_closed;
        } else {
            p->spec.qtype_s = NULL;   /* no name: ". NS", whatever type was given, as in dig */
        }
        p->break_count = g_break_count;
        memcpy(p->breaks, g_breaks, sizeof(p->breaks));
    }
    return 0;
}

static int ask_cmdline_queries(void *ctx) {
    cmdline_queries_t *c = ctx;
    query_spec_t *global_spec = c->global_spec;
    int last_exit_code = 0;
    for (int q = 0; q < c->query_count; q++) {
        query_spec_t *spec = &c->parsed[q].spec;
        g_break_count = c->parsed[q].break_count;
        memcpy(g_breaks, c->parsed[q].breaks, sizeof(c->parsed[q].breaks));
        if (spec->qo.mem_debug) global_spec->qo.mem_debug = true;
        if (spec->use_ldnsz) global_spec->use_ldnsz = true;
        if (spec->do_trace || spec->do_trace2) c->any_trace = true;
        if (spec->do_nssearch) c->any_nssearch = true;
        last_exit_code = dag_exit_after(last_exit_code, execute_query_spec(spec));
        if (c->finish_each) finish_query_tuple(spec);
    }
    return last_exit_code;
}

static void free_cmdline_queries(cmdline_queries_t *c) {
    for (int q = 0; c->parsed && q < c->query_count; q++) free_query_opts(&c->parsed[q].spec.qo);
    free(c->parsed);
    c->parsed = NULL;
}

/* An option that takes the next word as its value */
static bool dag_takes_value(const char *w) {
    for (int j = 0; TWO_ARG_OPTIONS[j] != NULL; j++) {
        if (strcmp(w, TWO_ARG_OPTIONS[j]) == 0) return true;
    }
    return strcmp(w, "--prereq-nxrrset") == 0 || strcmp(w, "--prereq-yxrrset") == 0;
}

/* dig takes no name from ~/.digrc: a bare word that is none of its types and classes, any bare word behind -t / -c, -q with its name and -x with its address are
 * passed over (and freed; dig 9.20 sends the PTR question of -x to the system's resolver, not to @server: not copied).  An option at a line's end has no value:
 * it takes none from the next line or the command line.  words[1 .. n - 1] are one line's; returns the new n, or -1 (said, all words freed) */
static int dag_rc_drop_names(int n, char **words) {
    int kept = 1;
    bool closed = false;
    for (int i = 1; i < n; ) {
        const char *w = words[i];
        if (i + 1 >= n && dag_takes_value(w)) {
            fprintf(stderr, "Invalid option: %s\n", w);
            fprintf(stderr, "Usage:  dag [@server] [-p port] [name] [type] [options]\n");
            for (int k = 1; k < kept; k++) free(words[k]);
            free(words[i]);
            return -1;
        }
        int count = get_arg_consume_count(n, words, i);
        if (count < 1) count = 1;
        if (count > n - i) count = n - i;
        if (strcmp(w, "-t") == 0 || strcmp(w, "-c") == 0) closed = true;
        const bool name = strcmp(w, "-q") == 0 || strncmp(w, "-x", 2) == 0 ||
                          (w[0] != '@' && w[0] != '-' && w[0] != '+' && (closed || (!is_known_qclass_str(w, NULL) && !is_qtype_syntax_or_known(w))));
        for (; count > 0; count--, i++) {
            if (name) free(words[i]);
            else words[kept++] = words[i];
        }
    }
    return kept;
}

int main(int argc, char **argv) {
#ifndef _WIN32
    // サーバーからのTCP切断時におけるSIGPIPEによるプロセス強制終了を防止
    signal(SIGPIPE, SIG_IGN);
    klog_set_hook(dag_klog_drop);   /* nothing of the shared code goes to the system log (dig writes none) */
#endif
    g_dag_answer_check = dag_check_answer; /* opcode / question checks of UDP answers (T-12) */
    g_dag_discard_dump = dag_dump_discarded;
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    srand((unsigned int)time(NULL) ^ (unsigned int)GetCurrentProcessId());
    /* The C runtime hands main() the arguments in the ANSI code page: 例え.test arrived as "??.test" and +idnin had nothing to convert.  dig
     * reads its arguments as UTF-8 (the locale of the shell), so take the UTF-16 command line and give dag each argument in UTF-8 (CP_UTF8). */
    {
        int wargc = 0;
        LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        char **u8 = (wargv && wargc == argc) ? calloc((size_t)wargc + 1, sizeof(*u8)) : NULL;
        if (u8) {
            int i;
            for (i = 0; i < wargc; i++) {
                int n = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
                if (n <= 0 || !(u8[i] = malloc((size_t)n)) || WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, u8[i], n, NULL, NULL) != n) break;
            }
            if (i == wargc) argv = u8;   /* kept for the life of the process, as the runtime's own argv */
        }
        if (wargv) LocalFree(wargv);
    }
#else
    srand((unsigned int)time(NULL) ^ (unsigned int)getpid());
#endif
    setlocale(LC_ALL, "");
    zone_arena_init(&g_dag_arena);
    if (argc >= 2 && strcmp(argv[1], "--replay") == 0) {
        return run_replay_mode(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "--break-help") == 0) { print_break_help(); return 0; }
    if (argc >= 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) { usage(argv[0]); return 0; }

    bool skip_digrc = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-r") == 0) { skip_digrc = true; break; }
    }
    if (!skip_digrc) {
        const char *home = getenv("HOME");
        if (home) {
            char digrc_path[PATH_MAX];
            snprintf(digrc_path, sizeof(digrc_path), "%s/.digrc", home);
            FILE *f = fopen(digrc_path, "r");
            if (f) {
                char line[1024];
                char **prepend_argv = NULL;
                int prepend_count = 0;
                while (fgets(line, sizeof(line), f)) {
                    char *p = line;
                    while (isspace((unsigned char)*p)) p++;
                    if (*p == '#' || *p == ';' || *p == '\0') continue;
                    char *saveptr = NULL;
                    char *tok = strtok_r(p, " \t\r\n", &saveptr);
                    char *words[sizeof(line) / 2 + 2];
                    int n = 1;
                    words[0] = argv[0];
                    while (tok) {
                        words[n] = strdup(tok);
                        if (!words[n++]) { fclose(f); exit(10); }
                        tok = strtok_r(NULL, " \t\r\n", &saveptr);
                    }
                    words[n] = NULL;
                    n = dag_rc_drop_names(n, words);
                    if (n < 0) {   /* dig: status 1, before anything is asked */
                        for (int k = 0; k < prepend_count; k++) free(prepend_argv[k]);
                        free(prepend_argv);
                        free(g_rc_list_start);
                        g_rc_list_start = NULL;
                        fclose(f);
                        exit(1);
                    }
                    if (n == 1) continue;
                    char **tmp = realloc(prepend_argv, sizeof(char*) * (size_t)(prepend_count + n - 1));
                    bool *starts = realloc(g_rc_list_start, sizeof(bool) * (size_t)(prepend_count + n + 1));   /* (+ argv[0], and the command line's first word) */
                    if (!tmp || !starts) { fclose(f); exit(10); }
                    prepend_argv = tmp;
                    g_rc_list_start = starts;
                    for (int k = 1; k < n; k++) {
                        g_rc_list_start[prepend_count + 1] = k == 1;
                        prepend_argv[prepend_count++] = words[k];
                    }
                }
                fclose(f);
                if (prepend_count > 0) {
                    int new_argc = 1 + prepend_count + (argc - 1);
                    char **new_argv = malloc(sizeof(char*) * (new_argc + 1));
                    if (!new_argv) exit(10);
                    new_argv[0] = argv[0];
                    for (int k = 0; k < prepend_count; k++) new_argv[1 + k] = prepend_argv[k];
                    for (int k = 1; k < argc; k++) new_argv[1 + prepend_count + (k - 1)] = argv[k];
                    new_argv[new_argc] = NULL;
                    argc = new_argc;
                    argv = new_argv;
                    g_rc_list_start[0] = false;
                    g_rc_list_start[prepend_count + 1] = true;
                    g_rc_end = prepend_count + 1;
                    g_rc_argv = new_argv;
                    /* argv and the specs point into both to the end of the process: kept, so that they are no leak.  volatile: the optimizer drops a plain
                     * static that is only written */
                    static char **volatile digrc_words, **volatile digrc_argv;
                    digrc_words = prepend_argv;
                    digrc_argv = new_argv;
                    (void)digrc_words, (void)digrc_argv;
                }
            }
        }
    }

    /* dig: a value that is not the number the option wants ends the run before any query */
    int bad_value = dag_check_values(argc, argv, get_arg_consume_count);
    if (!bad_value) bad_value = dag_check_run_args(argc, argv);
    if (bad_value) return bad_value < 0 ? 1 : bad_value;

    /* dig's spelling of the +options (abbreviations, aliases, +short=1): the parser and the prescan below read the full name */
    free(g_dag_plus_pool);
    g_dag_plus_pool = dag_canon_plus_argv(argc, argv, get_arg_consume_count);
    if (!dag_tls_line_ok(argc, argv)) return 1;

    query_spec_t global_spec;
    init_query_spec(&global_spec);

    // 全域グローバルオプションのプレスキャン
    prescan_always_global_options(argc, argv, &global_spec);

    /* -p, -4, -6, -b, -y, -k, -f: of the whole command line, for every query */
    if (dag_apply_run_options(argc, argv, &global_spec, true, false) < 0) {
        free_query_opts(&global_spec.qo);
        return 1;
    }

    // クエリタプルの境界検出 (Token Slicing)
    int global_end = 1;
    arg_slice_t *queries = calloc((size_t)argc + 1, sizeof(*queries));   /* (as many as there are words: dig has no limit) */
    if (!queries) { fprintf(stderr, "dag: out of memory\n"); free_query_opts(&global_spec.qo); return 1; }
    int query_count = split_query_tuples(argc, argv, queries, &global_end);

    // グローバル引数区間のパース
    if (parse_arg_slice(1, global_end, argc, argv, &global_spec) < 0 || !dag_servers_ok(argc, argv, &global_spec, false)) {
        free(queries);
        free_query_opts(&global_spec.qo);
        return 1;
    }

    cmdline_queries_t cmd = {
        .argc = argc, .argv = argv, .queries = queries, .query_count = query_count, .global_spec = &global_spec,
        .any_trace = global_spec.do_trace || global_spec.do_trace2, .any_nssearch = global_spec.do_nssearch,
    };
    int last_exit_code = 0;
    if (global_spec.batch_file) {
        /* the queries of the command line first, then the file's, as in dig; no default query when there is a file */
        cmd.finish_each = true;
        const dag_cmdline_t before = {read_cmdline_queries, ask_cmdline_queries, &cmd};
        last_exit_code = execute_batch_spec(&global_spec, query_count ? &before : NULL);
        print_multi_server_summary(global_spec.use_ldnsz, global_spec.dopt.yaml, global_spec.dopt.short_mode, global_spec.dopt.show_comments, global_spec.do_trace || global_spec.do_trace2,
                                   !(global_spec.do_trace || global_spec.do_trace2 || global_spec.do_nssearch));
    } else {
        // クエリタプルが0個の場合はデフォルトクエリを1個作成
        if (query_count == 0) {
            queries[0].start = 0;
            queries[0].end = 0;
            cmd.query_count = 1;
        }
        cmd.finish_each = cmd.query_count > 1;
        last_exit_code = read_cmdline_queries(&cmd, &global_spec) < 0 ? 1 : ask_cmdline_queries(&cmd);
        if (!cmd.finish_each) {
            bool used_nofail_failover = global_spec.qo.nofail && (!global_spec.test_all) && (!global_spec.do_trace) && (!global_spec.do_trace2) && (!global_spec.do_nssearch) && (global_spec.server_arg && strchr(global_spec.server_arg, ',') != NULL);
            if (!used_nofail_failover) {
                const query_spec_t *one = cmd.parsed ? &cmd.parsed[0].spec : &global_spec;   /* (what follows the name is in the query's own options) */
                print_multi_server_summary(global_spec.use_ldnsz, one->dopt.yaml, one->dopt.short_mode, one->dopt.show_comments, cmd.any_trace,
                                           !cmd.any_trace && !cmd.any_nssearch);
            }
        }
    }

#ifndef _WIN32
    if (global_spec.qo.mem_debug) {
        struct rusage ru;
        getrusage(RUSAGE_SELF, &ru);
        fprintf(stderr, ";; Memory usage: maxrss=%ld KB\n", (long)ru.ru_maxrss);
    }
#endif

    close_cached_tcp();
    zone_arena_destroy(&g_dag_arena);
    free_cmdline_queries(&cmd);
    free(queries);
    free_query_opts(&global_spec.qo);
    free_result_rows();
#ifdef _WIN32
    dag_tls_end_all();   /* (not at the exit: the sockets are gone then) */
    WSACleanup();
#endif
    return last_exit_code;
}
