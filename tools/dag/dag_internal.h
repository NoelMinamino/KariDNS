#ifndef DAG_INTERNAL_H
#define DAG_INTERNAL_H

#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <locale.h>
#include <limits.h>
#include <stdarg.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <io.h>
#define close(s) closesocket(s)
#ifndef MSG_WAITALL
#define MSG_WAITALL 0
#endif

/* Winsock API casting wrappers for uint8_t* buffers to avoid signedness warnings */
#define send(s, b, l, f) send((s), (const char *)(b), (int)(l), (f))
#define recv(s, b, l, f) recv((s), (char *)(b), (int)(l), (f))
#define sendto(s, b, l, f, to, tolen) sendto((s), (const char *)(b), (int)(l), (f), (to), (tolen))

/* Portable gmtime_r for Windows */
static inline struct tm *dag_gmtime_r(const time_t *timep, struct tm *result) {
    if (gmtime_s(result, timep) == 0) return result;
    return NULL;
}
#undef gmtime_r
#define gmtime_r dag_gmtime_r

/* Portable memmem for Windows */
static inline void *dag_memmem(const void *haystack, size_t haystacklen,
                               const void *needle, size_t needlelen) {
    if (!haystack || !needle || needlelen == 0 || haystacklen < needlelen) return NULL;
    const unsigned char *h = (const unsigned char *)haystack;
    const unsigned char *n = (const unsigned char *)needle;
    for (size_t i = 0; i <= haystacklen - needlelen; i++) {
        if (h[i] == n[0] && memcmp(&h[i], n, needlelen) == 0) {
            return (void *)&h[i];
        }
    }
    return NULL;
}
#undef memmem
#define memmem dag_memmem

#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <strings.h>
#include <signal.h>
#include <sys/wait.h>
#endif

#include <zlib.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <openssl/rand.h>
#include <openssl/pem.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>
#include <openssl/bn.h>
#ifdef HAVE_LIBIDN2
#include <idn2.h>
#endif

#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_zone_parser.h"
#include "dag_replay.h"

#if !defined(__FreeBSD__) && !defined(__OpenBSD__) && !defined(__NetBSD__) && !defined(__APPLE__)
#if defined(__linux__)
#include <sys/random.h>
#include <fcntl.h>
#endif

/* Portable strlcpy for Linux / non-BSD platforms */
static inline size_t dag_strlcpy(char *dst, const char *src, size_t siz) {
    char *d = dst;
    const char *s = src;
    size_t n = siz;

    if (n != 0) {
        while (--n != 0) {
            if ((*d++ = *s++) == '\0')
                break;
        }
    }
    if (n == 0) {
        if (siz != 0)
            *d = '\0';
        while (*s++)
            ;
    }
    return (s - src - 1);
}
#undef strlcpy
#define strlcpy dag_strlcpy

/* Portable arc4random for Linux / non-BSD platforms */
static inline uint32_t dag_arc4random(void) {
    uint32_t val = 0;
    if (RAND_bytes((unsigned char *)&val, sizeof(val)) == 1) {
        return val;
    }
#if defined(__linux__)
    if (getrandom(&val, sizeof(val), 0) == (ssize_t)sizeof(val)) {
        return val;
    }
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, &val, sizeof(val));
        close(fd);
        if (n == (ssize_t)sizeof(val)) return val;
    }
#endif
    static bool warned = false;
    if (!warned) {
        fprintf(stderr, ";; WARNING: all CSPRNG sources failed; falling back to a "
                        "non-cryptographic PRNG. Query IDs/cookies may be predictable.\n");
        warned = true;
    }
    return (uint32_t)rand();
}
#undef arc4random
#define arc4random dag_arc4random
#endif

const char *dag_strcasestr(const char *haystack, const char *needle);

extern bool g_dag_suppress_stdout;
extern size_t g_dag_pseudo_opt_off;
extern bool g_dag_show_stray_opt;
extern uint16_t g_dag_rdata_class;

/* The exit status of several queries (command line, -f) as in dig, which starts over with 0 when a server is reached and
 * sets 9 when none was or the answer was cut: the last query tells; any other failure stays. */
static inline int dag_exit_after(int so_far, int rc) { return so_far == 0 || so_far == 9 ? rc : so_far; }

/* dag_parse_message(): outcome of parsing a response the way BIND (dig) does */
typedef struct {
    const char *fatal;  /* "Got bad packet" reason (the message is not shown), NULL if parsed */
    bool malformed;     /* recoverable error: "Message parser reports malformed message packet" */
    size_t end;         /* parsing stopped here; the octets after it are "extra bytes" */
    uint16_t count[4];  /* records accepted per section (question, answer, authority, additional) */
    size_t opt_off;     /* offset of the OPT pseudo-RR, SIZE_MAX if none */
} dag_parse_t;
void dag_parse_message(const uint8_t *pkt, size_t len, dag_parse_t *out);
bool print_parse_diagnostics(const uint8_t *pkt, size_t len, const dag_parse_t *ps, int xfr_msg, bool header_only);
/* dig (bin/dig/dighost.c recv_done()) retries a BADCOOKIE only when the lookup is not in TCP mode; dig.c sets that mode for +tcp, +tls and +https */
static inline bool dag_badcookie_retry_allowed(bool use_tcp, bool use_tls, bool use_doh) { return !(use_tcp || use_tls || use_doh); }
/* (with _FORTIFY_SOURCE, as on Ubuntu, clang's <stdio.h> has a printf macro of its own) */
#undef printf
#define printf(...) do { if (!g_dag_suppress_stdout) { fprintf(stdout, __VA_ARGS__); } } while(0)

extern zone_arena_t g_dag_arena;
/* +yaml の query_time / response_time (CLOCK_REALTIME)。問い合わせの送信直前と応答の受信後に設定する */
extern struct timespec g_dag_query_time;
extern struct timespec g_dag_response_time;
extern char g_last_server_ip[INET6_ADDRSTRLEN + 1];
extern int g_last_socket_family;
/* do_udp_exchange(): further checks of an answer whose header and ID matched (QR, opcode, question; set by dag).
 * Returns false to ignore the answer and keep waiting. NULL in programs that do not set it. */
typedef bool (*dag_answer_check_fn)(const uint8_t *query, size_t query_len, const uint8_t *resp, size_t resp_len);
extern dag_answer_check_fn g_dag_answer_check;
/* Called (after the warning line) with the bytes of a message that dag received and then discarded (short message,
 * ID / question / opcode mismatch, client COOKIE mismatch). proto is "UDP" or "TCP"; server / port name the server.
 * dag.c prints the hexdump when the response hexdump is enabled. NULL in programs that do not set it. */
typedef void (*dag_discard_dump_fn)(const uint8_t *msg, size_t len, const char *proto, const char *server, int port);
extern dag_discard_dump_fn g_dag_discard_dump;
/* do_udp_exchange() return value for a timeout (dig: ";; communications error to ...: timed out") */
#define DAG_EXCHANGE_TIMEOUT (-2)

/* Types */
typedef enum {
    BRK_NONE = 0,
    BRK_COMPRESSION_LOOP,
    BRK_COMPRESSION_FORWARD,
    BRK_LABEL_TOO_LONG,
    BRK_RESERVED_LENGTH_BITS,
    BRK_OVERSIZED_QNAME,
    BRK_QDCOUNT,
    BRK_TRUNCATED_QUESTION,
    BRK_OPT_RDLEN,
    BRK_ARCOUNT,
    BRK_OPCODE,
    BRK_QR_BIT,
    BRK_NOTIFY_NO_QUESTION,
    BRK_TOO_SHORT,
    BRK_TCP_LENGTH_OVERCLAIM,
    BRK_TCP_ZERO_LENGTH,
    BRK_TCP_IDLE_HOLD,
    BRK_UPDATE_META_TYPE
} break_kind_t;

typedef struct {
    break_kind_t kind;
    long param;
    bool has_param;
} break_opt_t;

#define MAX_BREAKS 8

typedef enum {
    MATCH_BASE = 0,
    MATCH_EXACT,       // バイナリ完全一致 (クエリID除く)
    MATCH_SEMANTIC,    // ハッシュ一致 (順序やTTL違い)
    MATCH_DIFF         // 差異あり
} match_status_t;

typedef struct {
    char server_ip[64];
    char proto[8];
    uint8_t rcode;
    uint16_t qdcount, ancount, nscount, arcount;
    bool qr, aa, tc, rd, ra, ad, cd;
    ssize_t resp_len;
    uint8_t *resp_buf;      // the message, resp_len octets (malloc, result_row_set_resp(); NULL when none): not a 64 KiB array per row (dag#4)
    uint32_t semantic_hash; // 順不同ハッシュの合計値 (Wire format)
    uint32_t record_hash;   // 順不同レコードハッシュの合計値 (Canonical Text)
    long elapsed_ms;
    match_status_t match_status;
    int msg_index;
    int msg_total;
} server_result_t;

typedef enum { PREREQ_NXDOMAIN, PREREQ_YXDOMAIN, PREREQ_NXRRSET, PREREQ_YXRRSET } prereq_kind_t;
typedef enum { UPDATE_OP_ADD, UPDATE_OP_DEL, UPDATE_OP_DEL_EXACT } update_op_kind_t;

#define MAX_PREREQS 16
#define MAX_UPDATE_OPS 16

typedef struct {
    uint16_t qclass;
    bool want_opt;
    /* dig と同じ既定値: EDNS0 (bufsize 1232) と client cookie を送る。+noedns / +nocookie で false。
     * UPDATE / NOTIFY には既定では付けない (nsupdate と同じ)。dag_apply_dig_defaults() で解決する。 */
    bool edns_default;
    bool cookie_default;
    uint8_t edns_version;
    uint16_t udp_payload_size;
    bool dnssec_ok;
    bool compact_answers_ok;
    bool delegation_ext;      /* +deflag: DE (draft-ietf-dnsop-delext-14 2.3) */
    uint16_t ednsflags_z;

    bool want_nsid;
    bool want_expire_opt;

    bool want_cookie;
    uint8_t client_cookie[8];
    uint8_t server_cookie[32];
    size_t server_cookie_len;
    bool retry_on_badcookie;

    int pref_family;
    bool family_from_bind;   /* pref_family is that of -b, no -4 / -6 was given */
    char bind_addr[64];
    int bind_port;

    bool want_subnet;
    int subnet_family;      /* 1 = IPv4, 2 = IPv6 */
    uint8_t subnet_addr[16];
    int subnet_prefix;

    struct {
        uint16_t code;
        uint16_t len;
        uint8_t data[512];
    } custom_edns_opts[8];
    int custom_edns_opt_count;

    bool want_padding;
    int padding_size;

    int timeout_sec;
    bool time_default;   /* no +time was given: TCP, TLS and HTTPS wait 10 s then, as dig (timeout_sec is what UDP waits) */
    int tries;

    bool is_ixfr;
    uint32_t ixfr_serial;

    bool want_tsig;
    bool tsig_specified;
    tsig_key_t tsig_key;

    bool want_sig0;
    bool sig0_specified;
    sig0_key_t sig0_key;

    struct {
        update_op_kind_t kind;
        char *raw;
    } update_ops[MAX_UPDATE_OPS];
    int update_op_count;
    struct {
        prereq_kind_t kind;
        char name[256];
        char type_str[32];
        char *rdata;  /* strdup'ed, NULL: none; freed by free_query_opts.  Not size limited: RFC 3597 generic RDATA can be 128 KiB */
    } prereqs[MAX_PREREQS];
    int prereq_count;
    uint16_t query_id;
    int qid_override;
    int opcode_override;
    bool header_only;
    bool ra_flag;
    bool rd_flag;
    bool aa_flag;
    bool ad_flag;
    bool rd_explicit;   /* +[no]rec / +[no]recurse / +[no]rdflag was given */
    bool ad_explicit;   /* +[no]adflag was given */
    bool cd_flag;
    bool tc_flag;
    bool z_flag;
    bool send_keepalive;
    bool keep_tcp_open;
    bool use_tcp;
    bool edns_negotiation;
    int64_t fuzztime;
    const char *explicit_qname;
    const char *orig_qname;
    const char *orig_qtype_s;
    bool mem_debug;
    bool check_dns64prefix;
    bool server_explicit;
    const char *server_set;   /* the list the server asked is one of (several @: run_test()), for the banner; not owned */

    bool use_search_list;
    bool search_more;     /* 検索リストにまだ候補がある (NXDOMAIN なら次へ進む; +showsearch でなければ表示しない) */
    bool no_cmd_banner;   /* 見出し "; <<>> dag <<>>" を出さない (+qr の検索リストの 2 番目以降) */
    uint8_t cmd_banner_style; /* dig: 最初のクエリだけ完全な見出し。CMD_BANNER_LINE = -f の 2 行目以降 ("; <<>>" 行だけ)、
                                 CMD_BANNER_NONE = コマンドラインの 2 番目以降のクエリ (見出しなし) */
    char *search_domain;
    int ndots;

    bool idnin;
    bool ignore_tc;
    bool nofail;
    bool use_glue;
    bool glue_indomain; /* +glue=indomain: named 9.18.41/9.20.15+ strict glue (NS target under owner only) */
    bool glue_specified; /* +glue / +noglue が明示された (+trace2 は未指定時に bailiwick 内の glue を使う) */

    // PROXYv2
    bool use_proxy;
    bool proxy_use_local_cmd;
    int proxy_family;
    char proxy_src_addr[64];
    int proxy_src_port;
    char proxy_dst_addr[64];
    int proxy_dst_port;

    int tcp_mss;
    int tcp_window;

    // TLS (DoT)
    bool use_tls;               /* the query goes over DoT: made of the options by dag_resolve_transport() (dag.c) */
    bool tls_mode;              /* +[no]tls */
    bool tls_ca_set;            /* verify the certificate: +[no]tls-ca, and any other +tls-* option (dig 9.20 plus_tls_options()) */
    char *tls_ca_file;          /* NULL or "": the anchors of the system */
    char *tls_certfile;
    char *tls_keyfile;
    char *tls_hostname;

    // DoH
    bool use_doh;               /* the query goes over HTTP: dag_resolve_transport() */
    bool https_mode;            /* +[no]https, +[no]http-plain and their kind */
    enum { DOH_POST, DOH_GET } doh_method;
    bool doh_tls;
    char *doh_path;
} query_opts_t;

typedef struct {
    bool show_question;   // default true
    bool show_answer;     // default true
    bool show_authority;  // default true
    bool show_additional; // default true
    bool show_comments;   // default true (";; ->>HEADER<<-" 等)
    bool show_stats;      // default true
    bool show_cmd;        // default true (";; global options:" ヘッダ相当)
    bool short_mode;
    bool identify;
    bool multiline;
    bool yaml;
    bool ttlid;
    bool explicit_ttlid;
    bool expire;
    bool showsearch;
    bool idnout;

    bool time_unit_usec;
    bool besteffort;
    bool show_class;
    bool show_crypto;
    bool show_query_message;
    bool rrcomments;
    bool rrcomments_set;   /* +[no]rrcomments was given (otherwise +multiline shows key comments, like dig) */
    bool onesoa;
    bool xfr_comments, xfr_question;   /* a transfer shows header and question of its messages only when asked to, as dig: see xfr_type_given() */
    uint8_t yaml_soas;       /* the SOAs of an answer section that print_response_yaml() shows: 0 all, 1 the first (+onesoa), 2 none (+onesoa, a later message) */
    bool show_badcookie_msg;
    bool show_badvers_msg;
    bool expandaaaa;
    int split_width;
    bool force_unknown_format;
    bool ttlunits;
    bool has_expected_client_cookie;
    uint8_t expected_client_cookie[8];
    bool check_dns64prefix;
    /* 表示中のメッセージが dag の送ったクエリ (+qr) か。dig は自分のクエリの COOKIE に状態を付けず、
     * +padding で付けた PADDING を長さなしで表示する (レンダリング前のメッセージを表示するため)。 */
    bool msg_is_query;
    bool query_auto_padding;
    bool parse_diag_done;   /* run_test() already printed the parse diagnostics before the banner */
    bool query_header_only; /* +header-only: the query had no question section, so the answer has none either (no warning) */
} display_opts_t;

/* +trace2 (フルリゾルバ相当の反復解決) の設定 */
typedef enum { TRACE2_BRIEF = 0, TRACE2_NORMAL = 1, TRACE2_VERBOSE = 2 } trace2_verbosity_t;
typedef enum { TRACE2_QMIN_OFF = 0, TRACE2_QMIN_A = 1, TRACE2_QMIN_NS = 2 } trace2_qmin_t;

typedef struct {
    int verbosity;              /* trace2_verbosity_t */
    int qmin;                   /* trace2_qmin_t */
    const char *roothints_file; /* +roothints=FILE (NULL = 内蔵ヒント) */
    int max_queries;            /* +trace2-maxqueries=N (0 = 既定値) */
} trace2_opts_t;

typedef struct query_spec_s {
    const char *server_arg;
    int port;                   /* of -p (port_set), else the default of the transport: dag_resolve_transport() */
    bool port_set;
    bool tcp_mode, tcp_mode_set;   /* dig's lookup->tcp_mode: a stream, not UDP.  set: +[no]tcp was given, and the +[no]tls* and +https options leave it alone */
    bool tcp_by_type;           /* tcp_mode is on for a type (ANY, IXFR=N) alone: a later name of a batch line has neither */
    const char *batch_file;
    bool use_tcp;
    bool force_udp;
    bool use_ldnsz;
    bool do_trace;
    bool do_trace2;
    trace2_opts_t trace2;
    bool do_nssearch;
    bool norecurse;
    bool adflag;
    bool cdflag;
    bool aaflag;
    bool tcflag;
    bool zflag;
    bool test_all;
    bool no_hexdump_query;
    bool no_hexdump_response;
    const char *hex_payload;
    const char *qname;
    const char *qtype_s;
    bool own_line;              /* the options of one query or of a line of a batch file, not those before the first name (dig: not the default lookup) */
    bool plus_comments, plus_question;   /* the last +[no]comments, +[no]question before the first name (dig: pluscomm, plusquest) */
    char rev_name[128];
    bool run_options_done;            /* -p -4 -6 -b -y -k -f are already in (dag_apply_run_options()): the parser passes over them */
    bool qtype_given, qclass_given;   /* a type / class was given here or before the first name (dig: rdtypeset, rdclassset) */
    bool type_class_closed;           /* after -t or -c a word is a name, never a type or class, to the end of the command line / batch line, as in dig */
    query_opts_t qo;
    display_opts_t dopt;
} query_spec_t;

typedef struct {
    int sock;
    SSL *ssl;
    char server[256];
    int port;
    int pref_family;
    int family;
    char bind_addr[64];
    int bind_port;
    bool is_tls;
    char *key;   /* malloc'd:  the kind of exchange (TCP, DoT, DoH) and the TLS settings it was made with (dag_transport.c cache_key_fmt()) */
} tcp_conn_cache_t;

extern tcp_conn_cache_t g_cached_conn;

/* Functions shared between dag modules */
const char *format_ttl_units(uint32_t ttl, char *buf, size_t buf_size);
const char *format_class_name(uint16_t klass, char *buf, size_t buf_size);
const char *opcode_name(uint8_t opcode);
const char *rcode_name(uint16_t rcode);
const char *tsig_rcode_name(uint16_t error);
void print_tsig_verify_error(int err, const uint8_t *resp, size_t n);
int dag_expand_name(const uint8_t *pkt, size_t pkt_len, size_t off, size_t *next, zone_arena_t *arena, char **out);
/* the first name server of the system's list with an address of the family (AF_UNSPEC: any); localhost when it has none */
const char *dag_system_resolver(int family);
const char *find_sig_pseudo_rr(const uint8_t *pkt, size_t pkt_len, size_t offset, uint16_t arcount, size_t *rr_off);
const char *format_duration_text(uint32_t secs, char *buf, size_t buf_size);
/* "; <<>> dag <<>> ..." banner, "; (N servers found)", ";; global options: +cmd" (dig: printed when +cmd) */
void dag_print_cmd_banner(const query_opts_t *qo, const display_opts_t *dopt, const char *qname,
                          const char *qtype_s, const char *server, int port, bool use_tcp);
const char *get_ede_error_string(uint16_t code);
void format_rdata_for_display(const uint8_t *pkt, size_t pkt_len, uint16_t type,
                             size_t abs_offset, uint16_t rdlen,
                             char *out, size_t out_cap, const display_opts_t *dopt);
void decode_and_print_edns_option(const uint8_t *pkt, size_t p,
                                  uint16_t code, uint16_t olen,
                                  const char *indent,
                                  const display_opts_t *dopt);
void init_query_spec(query_spec_t *spec);
void deep_copy_query_opts(query_opts_t *dst, const query_opts_t *src);
void free_query_opts(query_opts_t *qo);
void prescan_always_global_options(int argc, char **argv, query_spec_t *global_spec);
int dag_arg_consume_count(int argc, char **argv, int i);
int parse_arg_slice(int start, int end, int argc, char **argv, query_spec_t *spec);
int execute_query_spec(query_spec_t *spec);
void finish_query_tuple(const query_spec_t *spec);
#define DAG_BATCH_WORDS 64   /* of a batch-file line, dag's name included */
/* A query that has been read and not yet asked: all of a command line or of a batch-file line are read before the first of them goes out, as in dig */
typedef struct {
    query_spec_t spec;
    break_opt_t breaks[MAX_BREAKS];   /* --break: what held when this query was read */
    int break_count;
} dag_parsed_query_t;
typedef struct {
    int start;
    int end;
} arg_slice_t;
int split_query_tuples(int argc, char **argv, arg_slice_t *queries, int *global_end);
/* The options dig has once for the whole run.  first: of the command line or of the first line of a batch file, so -y, -k and +domain count too.  -1: -4 with -6, or a bad key (the
 * message is printed) */
int dag_apply_run_options(int argc, char **argv, query_spec_t *spec, bool first, bool batch_line);
/* The -y and -b values dig cannot read: 0, 1 (dig: fatal()) or -1 (dig: usage, exit status 1 whatever came before); the message is printed */
int dag_check_run_args(int argc, char **argv);
extern bool g_dag_no_connection;   /* the last connection was not made (dag_transport.c) */
enum { CMD_BANNER_FULL = 0, CMD_BANNER_LINE = 1, CMD_BANNER_NONE = 2 };

/* Break helpers */
extern break_opt_t g_breaks[MAX_BREAKS];
extern int g_break_count;

bool has_break(break_kind_t kind, long *param_out, bool *has_param_out);
bool is_structural_break(break_kind_t k);
bool is_tcp_only_break(break_kind_t k);
bool any_structural_break(break_kind_t *which_out);
void parse_break_arg(const char *arg);
void print_break_help(void);

bool resolve_qtype(const char *s, uint16_t *out_type);
const char *dnssec_algo_name(uint8_t alg);
bool parse_subnet_arg(const char *arg, query_opts_t *qo);
uint16_t build_opt_record(uint8_t *pkt, size_t max_len, uint16_t offset,
                          const query_opts_t *qo, uint16_t *opt_rdlen_field_out);
size_t build_query_packet(uint8_t *pkt, size_t max_len,
                          const char *qname, uint16_t qtype,
                          const query_opts_t *qo);

/* Timing helpers */
static inline int timespec_diff_ms(const struct timespec *start, const struct timespec *end) {
    return (int)((end->tv_sec - start->tv_sec) * 1000 + (end->tv_nsec - start->tv_nsec) / 1000000);
}

void reset_dag_arena(void);
void hexdump(const uint8_t *buf, size_t len);
int parse_qtype(const char *s);
size_t parse_hex_string(const char *hex, uint8_t *out, size_t out_cap);
/* what dag expects of the answer to a --hex packet (EDNS fields, client cookie), read from the packet: for the --hex exchange only */
void dag_hex_query_opts(query_opts_t *qo, const char *hex_payload);
size_t build_and_sign_query(uint8_t *pkt, size_t max_len,
                           const char *qname, uint16_t qtype,
                           const query_opts_t *qo,
                           uint8_t *req_mac, size_t *req_mac_len);
/* Socket timing helpers */
static inline void set_socket_timeouts(int sock, int timeout_sec) {
    int tsec = timeout_sec > 0 ? timeout_sec : 5;
#ifdef _WIN32
    DWORD tv = (DWORD)(tsec * 1000);
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv = { .tv_sec = tsec, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

typedef struct axfr_state_s axfr_state_t;

void print_response(const uint8_t *pkt, size_t pkt_len, axfr_state_t *axfr_state, const display_opts_t *dopt);
bool dag_tls_line_ok(int argc, char **argv);
bool dag_servers_ok(int argc, char **argv, const query_spec_t *spec, bool batch_line);

extern int g_server_count;
server_result_t *alloc_result_row(void);
bool result_row_set_resp(server_result_t *row, const uint8_t *resp, size_t n);
void free_result_rows(void);
void calculate_packet_hashes(const uint8_t *pkt, size_t pkt_len, uint32_t *wire_hash_out, uint32_t *record_hash_out);

ssize_t do_tcp_recv_response(int sock, uint8_t *resp, size_t resp_cap);
ssize_t do_tls_recv_response(SSL *ssl, uint8_t *resp, size_t resp_cap);
ssize_t do_dns_exchange_auto(const char *server, int port, const query_opts_t *qo,
                             const uint8_t *pkt, size_t pkt_len,
                             uint8_t *resp, size_t resp_cap, int timeout_sec,
                             bool force_tcp);

#endif /* DAG_INTERNAL_H */
