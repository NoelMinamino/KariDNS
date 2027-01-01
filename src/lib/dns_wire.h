#ifndef DNS_WIRE_H
#define DNS_WIRE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "dns_deleg.h"
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include "dns_cidr.h"
#include "dns_dnssec_alg.h"

// ============================================================================
// 数値フィールド安全パースヘルパー (0-255, 0-65535 範囲検証付き)
// ============================================================================
/* A whole decimal number from 0 to max: digits only, so no sign, no blank, no other base and nothing after it (strtoul() alone takes " 5", "+5" and "-1"), and
 * no overflow.  *out is written only when it is one.  BIND's isc_parse_uint8/16/32 in base 10.  The programs' options, the configuration and the RDATA
 * fields below read their numbers with it; a number with a unit (4k, 1h, 30%) has a parser of its own where it is used. */
static inline bool dns_parse_uint(const char *s, uint64_t max, uint64_t *out) {
    if (!s || !*s) return false;
    uint64_t v = 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9') return false;
        const uint64_t d = (uint64_t)(*s - '0');
        if (v > max / 10 || d > max - v * 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

static inline bool parse_u8(const char *s, uint8_t *out) {
    uint64_t v;
    if (!dns_parse_uint(s, 255, &v)) return false;
    if (out) *out = (uint8_t)v;
    return true;
}

static inline bool parse_u16(const char *s, uint16_t *out) {
    uint64_t v;
    if (!dns_parse_uint(s, 65535, &v)) return false;
    if (out) *out = (uint16_t)v;
    return true;
}

static inline bool parse_u32(const char *s, uint32_t *out) {
    uint64_t v;
    if (!dns_parse_uint(s, UINT32_MAX, &v)) return false;
    if (out) *out = (uint32_t)v;
    return true;
}

/* WKS の PROTOCOL (RFC 1035 §3.4.2: マスターファイルでは名前か 10 進数)。名前は WKS の用途である
 * TCP と UDP (大文字小文字を区別しない、BIND と同じ) だけ。シリアライザと karicheck が共有する (K-03)。 */
static inline bool dns_wks_protocol_from_text(const char *s, uint8_t *out) {
    if (s && strcasecmp(s, "TCP") == 0) {
        if (out) *out = 6;
        return true;
    }
    if (s && strcasecmp(s, "UDP") == 0) {
        if (out) *out = 17;
        return true;
    }
    return parse_u8(s, out);
}

/* WKS のポート (RFC 1035 §3.4.2: 名前か 10 進数)。名前は固定表で引く (X-38)。シリアライザと karicheck が共有する。 */
bool dns_wks_port_from_text(const char *s, uint8_t proto, uint16_t *out);

// Forward declarations
struct evp_pkey_st;
typedef struct evp_pkey_st EVP_PKEY;

#define DNS_HEADER_SIZE 12

// ============================================================================
// ステータス構造体 (IPC用)
// ============================================================================
typedef struct {
    time_t boot_time;
    time_t last_configured_time;
    int num_zones;
    int xfers_running;
    int tcp_clients;
    int tcp_high_water;
    int worker_threads;
    char config_file[256];
    bool frontend_alive;
    bool query_logging;
    bool response_logging;
    uint64_t rrl_dropped;
    uint64_t rrl_slipped;
    uint64_t ede_proh;
    uint64_t ede_na;
    uint64_t ede_ns;
    uint64_t ede_oth;
    uint64_t dnstap_truncated;
    /* D-12: 動いている karidns 自身の値 (起動時に取得)。karictl のローカルの値ではない */
    char version[32];
    char hostname[256];
    char os_name[64];
    char os_release[64];
    char machine[64];
    int ncpus;
    /* D1a (design 8.1): the bytes the zone versions hold (image, glue, IXFR differences): of database zones and of the others, what is
     * served now and what was replaced but is not freed yet.  Read only (nothing limits them yet) */
    uint64_t db_bytes_resident;
    uint64_t db_bytes_retired;
    uint64_t other_bytes_resident;
    uint64_t other_bytes_retired;
    uint64_t db_bytes_previous;       /* the versions kept for `karictl rollback` (rollback-window), not served */
    uint64_t other_bytes_previous;
    /* 0.7: the debug level in force (karidns -d, karictl trace / notrace).  At the end, so the fields before keep their offsets; the structure
     * grows by 8 bytes (int + tail padding), and a karictl of another version sees a reply of another size (docs/karictl.md "status") */
    int debug_level;
    /* 0.7: dnstap messages recorded but not delivered to the collector, and the link (dns_dnstap.h dnstap_get_counters()).  Appended as
     * debug_level was: the structure grows again (32 bytes), so karictl and karidns of different versions refuse each other's reply */
    uint64_t dnstap_dropped_queue_full;
    uint64_t dnstap_dropped_not_connected;
    uint64_t dnstap_reconnects;
    int dnstap_link;   /* KARIDNS_DNSTAP_LINK_* */
    /* 0.7 (R1): what waits to be freed (dns_snapshot_rcu.h gc_reclaim_stats()): retired zone-db snapshots, the age of the oldest in ms,
     * the nodes of the zone-version retire stack, and the warnings about a snapshot held longer than 60 s.  Appended (32 bytes) */
    uint64_t reclaim_snapshots_waiting;
    uint64_t reclaim_oldest_age_ms;
    uint64_t reclaim_zone_versions_waiting;
    uint64_t reclaim_warnings;
    /* 0.7 (secondary store 4.5): the secondaries whose expire deadline has passed (the tick's last walk), and of them the ones answered from stale data (serve-stale, EDE 3) and the ones
     * answered SERVFAIL (EDE 24).  Appended (24 bytes) */
    uint64_t secondaries_expired;
    uint64_t secondaries_expired_stale;
    uint64_t secondaries_expired_servfail;
    /* 0.7 W6: ordinary queries not answered because the data of their answer was being loaded (options { not-ready-answer drop; }, g_not_ready_dropped_total).  Appended (8 bytes) */
    uint64_t not_ready_dropped;
    /* 0.8 K6: the initial load of the database (KARIDNS_DB_STATE_*): db_state; db_state_ms: starting = ms so far, ready = the length of the start; db_zones_unread: the zones the store lists that have no body yet (0 without
     * the zone store); db_start_dropped: ordinary queries not answered while the state was starting (so far, or in all once ready).  Appended (32 bytes): karictl and karidns of different builds refuse each other's reply */
    int32_t db_state;
    int32_t db_state_pad;                                   /* (no implicit padding: 0) */
    int64_t db_state_ms;
    uint64_t db_zones_unread;
    uint64_t db_start_dropped;
    /* 0.8: is the first fill of the zone store on disk (KARIDNS_FILL_*)?  store_fill_since: unix time, 0 when it is.  Appended (16 bytes) */
    int32_t store_fill;
    int32_t store_fill_pad;                                 /* (no implicit padding: 0) */
    int64_t store_fill_since;
    /* 0.8: dynamic updates over UDP and TCP (dns_update_queue.h): now, and since the start.  Appended (32 bytes) */
    uint32_t updates_waiting, updates_running;
    uint64_t updates_done, updates_dropped, updates_expired;
} karidns_status_t;

/* tls.down_why of `karictl tlsstats` (0.8 A3): why karidns-tls ended last.  The numbers stay as they are */
typedef enum {
    KARIDNS_TLS_DOWN_NEVER = 0,
    KARIDNS_TLS_DOWN_EXIT = 1, KARIDNS_TLS_DOWN_SIGNAL = 2,      /* down_detail: the exit status, the signal */
    KARIDNS_TLS_DOWN_BROKEN = 3, KARIDNS_TLS_DOWN_STILL = 4, KARIDNS_TLS_DOWN_LOST = 5,      /* it was killed: it broke a rule of its link, stood still, or the Backend could not take its end of the link */
    KARIDNS_TLS_DOWN_CANNOT_START = 6, KARIDNS_TLS_DOWN_VERSION = 7      /* no program ran; the one on disk was built for another server */
} karidns_tls_down_t;

#define KARIDNS_FILL_NONE    0   /* no zone store */
#define KARIDNS_FILL_ON_DISK 1   /* what is stored survives a crash (no first fill runs, and the end of the last one is on disk) */
#define KARIDNS_FILL_RUNS    2   /* the first fill runs without a journal */
#define KARIDNS_FILL_ENDS    3   /* it is over, the checkpoint that ends it is not on disk yet */
#define KARIDNS_FILL_BLOCKED 4   /* ... and it could not be written: no room, or an error */

#define KARIDNS_DB_STATE_NONE     0   /* no database { } block */
#define KARIDNS_DB_STATE_STARTING 1   /* the zones of the database are being loaded after the (re)start of the Backend */
#define KARIDNS_DB_STATE_READY    2

#define KARIDNS_DNSTAP_LINK_OFF  0   /* no dnstap block */
#define KARIDNS_DNSTAP_LINK_DOWN 1   /* configured, no collector connected */
#define KARIDNS_DNSTAP_LINK_UP   2

// ============================================================================
// 定数 (dns_server_core.c から移動)
// ============================================================================
/* The number of text fields of a record (dns_record_t.rdata[]).  A TXT-like RR with more character-strings, or one with a NUL in a string, is kept as its
 * RDATA octets (generic_data, review dns_wire.h [12]); the zone file parser cuts a string of more than 255 octets into 255-octet strings (RFC 1035 3.3.14),
 * a transfer carries the strings as they are. */
#define MAX_RDATA 48
#define COMPRESS_HASH_SIZE 4096
#define COMPRESS_HASH_MASK (COMPRESS_HASH_SIZE - 1)
#define MAX_PROBE_DEPTH 8
#define UDP_DEFAULT_MAX_RES_LEN 512

// ============================================================================
// 前方宣言 (zone_arena_t は dns_server_core.c 側で定義)
// ============================================================================
struct zone_arena_s;
typedef struct zone_arena_s zone_arena_t;

/* The size limits of a zone (BIND 9.20 max-records, max-records-per-type, max-types-per-name, max-zone-ttl); 0 = no limit.  See
 * zone_limits_effective() (dns_config_parser.h) and zone_arena_check_limits() (dns_zone_parser.h). */
typedef struct {
  uint64_t max_records;
  uint32_t max_per_type, max_types_per_name, max_zone_ttl;
} zone_limits_t;

void *arena_alloc(zone_arena_t *arena, size_t size);

// ============================================================================
// KariDNS 拡張定数 (Private Use 範囲: RFC 6895 / IANA DNS Parameters)
// ============================================================================
#define DNS_CLASS_KARIDNS_EXT           65302
/* B9a: PowerDNS's ALIAS and LUA records, TYPE 65401 / 65402 of CLASS IN (design 3.6b).  The Extended AXFR records below use the
 * same type numbers in CLASS 65302, so a record is told apart by the pair (type, class), never by the type alone. */
#define DNS_TYPE_PDNS_ALIAS             65401
#define DNS_TYPE_PDNS_LUA               65402
#define DNS_TYPE_KARIDNS_LOC_STATE      65401
#define DNS_TYPE_KARIDNS_ECS_STATE      65402
#define DNS_TYPE_KARIDNS_LOC_TAGDEF     65403
#define DNS_TYPE_KARIDNS_ECS_TAGDEF     65404
#define DNS_TYPE_KARIDNS_TINYDNS_LOCDEF 65405
#define DNS_TYPE_KARIDNS_TINYDNS_WRAP   65406
#define DNS_TYPE_KARIDNS_ECS_TRUSTED    65407
#define DNS_TYPE_KARIDNS_SETTINGS       65408   /* KARIDNS_EXT_VERSION 3: the zone settings text of the primary */
#define DNS_TYPE_KARIDNS_SOA_SET        65409   /* KARIDNS_EXT_VERSION 3: the apex SOA RRs travel in the body */

#define EDNS_OPTION_KARIDNS_EXT         65153
#define EDNS_OPTION_EXPIRE              9     /* RFC 7314 */
/* 2: TYPE 65405 (tinydns location) carries the prefix length in bits + 4-octet network.
 * 3 (B8t-2): every apex SOA RR of a zone with several or restricted SOAs travels in the body (TYPE 65409), and the zone
 *    settings of the primary travel in TYPE 65408.
 * A requester sends the version it speaks.  A primary answers version 2 and 3 requests with a stream of that version
 * (KARIDNS_EXT_VERSION_MIN is the oldest it still speaks); a secondary accepts the same two versions in the answer.  Any other
 * version falls back to a standard AXFR. */
#define KARIDNS_EXT_VERSION             3
#define KARIDNS_EXT_VERSION_MIN         2
/* v is evaluated twice: pass a plain variable, not an expression with side effects */
#define KARIDNS_EXT_VERSION_OK(v)       ((v) >= KARIDNS_EXT_VERSION_MIN && (v) <= KARIDNS_EXT_VERSION)

// ECS / Location サブネットタグ構造体
typedef struct {
  char *cidr;       /* "192.0.2.0/24" のような文字列のまま保持 */
  cidr_entry_t parsed;
} ecs_cidr_entry_t;

typedef struct ecs_tag_def_s {
  char *tag;
  ecs_cidr_entry_t *cidrs;
  int cidr_count;
} ecs_tag_def_t;

// ============================================================================
// 型定義 (dns_server_core.c から移動)
// ============================================================================

// DNSレコード構造体 (ゼロコピー指向)
typedef struct {
    char *name;
    char *ttl;
    char *class_str;
    uint16_t class_val;
    uint32_t line;              /* the line of the zone text the record starts on, in the file file_bufs[file_no] of the arena (0: not from a text); it lies in what was padding */
    char *type;
    uint16_t type_code;
    uint16_t file_no;
    uint32_t ttl_value;
    char **rdata;               /* rdata_count 個 (S5: 保存済みレコードは arena に必要な分だけ持つ。
                                   rdata_count == 0 のとき NULL 可。rdata_count 以降は読まない)。
                                   パース中や構造体のコピーに書き込むときは呼び出し側が配列を用意する
                                   (arena_record_alloc_rdata / DNS_RECORD_BIND_RDATA / dns_record_dup_rdata) */
    int rdata_count;
    uint16_t generic_len;
    uint8_t *generic_data;
    int next_record; // Index of next record with same hash, -1 if none
    time_t tinydns_ttd;         /* 0 = timestampなし(全ゾーン共通デフォルト)。
                                   tinydns形式でtimestampフィールドが指定された場合のみ非0 */
    bool tinydns_ttl_countdown; /* true なら「ttl=0 + timestamp」のカウントダウンTTLレコード */
    char tinydns_loc[2];        /* {0, 0} なら location制限なし */
    char *ecs_subnet_tag;       /* NULL = タグなし(常に表示)。arena確保文字列 */
    char *bind_location_tag;    /* NULL = タグなし(常に表示)。arena確保文字列 ($LOCATION用) */
    
    uint8_t *name_wire;         /* 事前構築オーナー名ワイヤー列 (NULL可) */
    uint16_t name_wire_len;
    
    bool is_cached;
    union {
        struct {
            struct in_addr addr;
        } a;
        struct {
            struct in6_addr addr;
        } aaaa;
        struct {
            char *mname;
            char *rname;
            uint8_t *mname_wire;
            uint16_t mname_wire_len;
            uint8_t *rname_wire;
            uint16_t rname_wire_len;
            uint32_t serial;
            uint32_t refresh;
            uint32_t retry;
            uint32_t expire;
            uint32_t minimum;
            uint8_t numbers_wire[20];
        } soa;
        struct {
            uint16_t pref;
            char *target;
            uint8_t *target_wire;
            uint16_t target_wire_len;
        } mx;
        struct {
            uint16_t type_covered;
            uint8_t algorithm;
            uint8_t labels;
            uint32_t orig_ttl;
            uint32_t sig_exp;
            uint32_t sig_inc;
            uint16_t key_tag;
            char *signer;
            uint8_t *signature;
            size_t signature_len;
        } rrsig;
        struct {
            uint16_t priority;
            uint16_t weight;
            uint16_t port;
            char *target;
            uint8_t *target_wire;
            uint16_t target_wire_len;
        } srv;
        struct {
            uint8_t *wire_data;
            uint16_t wire_len;
        } txt; // TXT, SPF, AVC, NINFO, RESINFO, WALLET
        struct {
            uint8_t *wire_name;
            uint16_t wire_name_len;
        } name; // NS, PTR, CNAME, DNAME, MD, MF, MB, MG, MR, NSAP-PTR
    } cache;
} dns_record_t;

/* S5: rdata は rdata_count 個ぶんの配列を指すだけなので、スタックなどに作るレコード (dns_record_t r; ...)
 * に r.rdata[i] = ... と書く前には配列を結び付ける。r は memset 等で 0 にした「後」に使う
 * (memset すると rdata が NULL に戻る)。MAX_RDATA 個まで書ける。 */
/* Macro rule (review dns_wire.h [11]): a statement macro that declares a variable named <r>_rdbuf_ in the block it is written in, so it can be used once per
 * record name and not as the only statement of an if / else; `r` is a plain variable name, evaluated twice. */
#define DNS_RECORD_BIND_RDATA(r) \
    char *r##_rdbuf_[MAX_RDATA]; \
    memset(r##_rdbuf_, 0, sizeof(r##_rdbuf_)); \
    (r).rdata = r##_rdbuf_

/* 構造体のコピー (*d = *s) は rdata の配列を共有する。コピーの rdata[i] を書き換える前に呼んで、
 * 元の配列を arena に複製して持たせる (読むだけなら不要)。0 = 成功、-1 = arena の確保に失敗 (rdata = NULL, rdata_count = 0 にする) */
int dns_record_dup_rdata(struct zone_arena_s *arena, dns_record_t *rec);

// Cache preparse function
void dns_record_preparse_cache(struct zone_arena_s *arena, dns_record_t *rec);

// 名前圧縮用ハッシュエントリ
typedef struct {
    uint32_t hash;
    uint16_t offset;
    uint16_t generation;
} compress_entry_t;

/* What a transfer remembers of the names it has written into the present message (compress_name(), dns_wire.c).  The octets of the message are the same with it and without.
 * up: the rest of a name behind its first label, with its hash and with what is written for it from now on: a pointer, or, behind 0x4000, where the table does not change any more, what was written the last time.
 * last: the two names written last: where, their hash, the rest they have (up[], -1: none), and whether a pointer can go to them */
#define COMPRESS_UP 16
typedef struct {
    struct { uint8_t len, out_len; uint8_t name[256], out[256]; uint32_t hash; } up[COMPRESS_UP];
    struct { uint16_t at, end; uint32_t hash; int8_t up; bool ptr; } last[2];
    uint8_t oldest;
} compress_seen_t;
void compress_seen_reset(compress_seen_t *seen);      /* for each new message */

// 名前圧縮コンテキスト
typedef struct {
    compress_entry_t table[COMPRESS_HASH_SIZE];
    uint16_t current_generation;
    bool keep_case;      /* a pointer goes only to a name written with the same letters (zone transfers, RFC 5936 §3.4); compress_ctx_init_packet() leaves it as it is */
    compress_seen_t *seen;   /* with keep_case: the memory of the transfer; NULL: none */
} compress_ctx_t;

// TSIG キー構造体
typedef struct tsig_key {
    char *name;
    char *algorithm;
    char *secret;
    uint8_t secret_decoded[256];
    size_t secret_decoded_len;
    int64_t fuzztime;
    struct tsig_key *next;
} tsig_key_t;

// SIG(0) 鍵構造体 (RFC 2931 / RFC 3007)
typedef struct sig0_key {
    char *signer_name;    // Signer's Name (鍵の所有者名, e.g. "update.example.com.")
    uint8_t algorithm;     // DNSSEC Algorithm Number (8=RSASHA256, 13=ECDSAP256SHA256, 15=ED25519, 18=MLDSA44 等)
    uint16_t key_tag;      // KEY RRのキータグ(compute_sig0_keytagで計算 or 手動指定)
    EVP_PKEY *pkey;        // OpenSSL 秘密鍵オブジェクト
    int64_t fuzztime;      // テスト用時刻固定機構 (--break / 決定論テスト用)
} sig0_key_t;

// Extended DNS Errors (RFC 8914) 最大パース数
// 異常系パケットやファジングテストで多数のEDEオプションが注入された場合でも
// 途中で切り落とさず確実に追尾・検証できるよう上限を64に設定している。
#define MAX_EDE_COUNT 64

typedef struct {
    uint16_t code;
    char text[256];
} parsed_ede_t;

typedef struct {
    bool present;
    bool delegation_ext;     /* the DE flag (draft-ietf-dnsop-delext-14 2.3): copied into the response, and the client takes Delegation Types in referrals.  (Here it fills a hole: no other field has moved for it) */
    uint16_t udp_payload_size;
    uint8_t ext_rcode;
    uint8_t version;
    bool dnssec_ok;
    bool compact_answers_ok;
    // 応答の OPT で通知する UDP ペイロードサイズ (udp-bufsize / zone-udp-bufsize)。
    // 0 なら既定の 1232。受信 OPT の解析では設定しない。
    uint16_t server_udp_size;
    
    // DNS Cookie
    bool has_cookie;
    bool has_malformed_cookie;
    uint8_t client_cookie[8];
    uint8_t server_cookie[32];
    uint16_t server_cookie_len;
    
    // Extended DNS Errors (EDE)
    uint16_t ede_count;
    parsed_ede_t ede_list[MAX_EDE_COUNT];
    
    // NSID and Keepalive
    bool has_nsid_query;
    bool has_keepalive_query;
    bool has_padding;            // 受信: Padding (RFC 7830, code 12)
    bool has_keepalive_nonzero;  // 受信: edns-tcp-keepalive に長さがある (RFC 7828 3.2.1: 問い合わせでは 0。FORMERR)
    bool has_opt_overrun;        // 受信: オプションの長さが OPT RDATA を越える、または 4 オクテット未満の端が残る (BIND は FORMERR)
    
    // Multiple QTYPEs (RFC 10029)
    bool has_mqtype_query;
    bool mqtype_query_duplicated;
    bool saw_invalid_mqtype_response_in_query;
    uint16_t mqtypes[16];
    uint16_t mqtype_count;
    uint16_t mqtype_wire_off;    // 受信: MQTYPE-Query の QT リストの位置 (要求の先頭から) と QTx の数 (17 個目以降も含む)
    uint16_t mqtype_wire_count;

    // EDNS Client Subnet (ECS, RFC 7871)
    bool has_ecs;
    bool has_malformed_ecs;     // 受信: 形式が不正な ECS (RFC 7871 §6)。has_ecs は false のまま
    uint16_t ecs_family;
    uint8_t ecs_source_prefix;
    uint8_t ecs_scope_prefix;
    uint8_t ecs_addr[16];

    // KariDNS Extended AXFR (Option 65153)
    bool has_karidns_ext;
    uint8_t karidns_ext_version;
    uint32_t karidns_ext_hash;

    // EDNS EXPIRE (RFC 7314)
    bool has_expire_query;      // 受信: 長さ 0 の EXPIRE (§2 問い合わせ)
    bool has_expire_value;      // 受信: 長さ 4 の EXPIRE (§3 応答)
    uint32_t expire_value;
    bool send_expire;           // 送信: 応答の OPT に EXPIRE を付ける (受信値は反映しない)
    uint32_t send_expire_value;
} edns_info_t;

/* Clear an edns_info_t for one query without writing the whole struct: ede_list (MAX_EDE_COUNT x 258 octets) is 16 KiB of the
 * 16.5 KiB, and nothing reads an entry at or after ede_count (parse_edns_opt() and add_ede() write an entry completely before
 * they count it).  Memory-wise this equals a memset of the whole struct for every field a reader can see. */
static inline void edns_info_reset(edns_info_t *e) {
    memset(e, 0, offsetof(edns_info_t, ede_list));
    memset((char *)e + offsetof(edns_info_t, has_nsid_query), 0, sizeof(*e) - offsetof(edns_info_t, has_nsid_query));
}

// ============================================================================
// 関数プロトタイプ
// ============================================================================

// 名前圧縮
void compress_ctx_init(compress_ctx_t *ctx);
void compress_ctx_init_packet(compress_ctx_t *ctx);
int compress_name(uint8_t *packet_buf, uint16_t *offset, const uint8_t *name, compress_ctx_t *ctx, size_t max_len);
/* packet_buf[0 .. buf_len) is what may be read: the name at start_offset must end inside it, else nothing is registered */
void register_wire_name_for_compression(const uint8_t *packet_buf, size_t buf_len, uint16_t start_offset, compress_ctx_t *ctx);

// ワイヤーフォーマット名前操作
int skip_wire_name(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset);
/* The serial of an SOA record read from a zone file: the text field, or the RDATA octets of the RFC 3597 "\#" form (mname, rname, serial). */
bool dns_record_soa_serial(const dns_record_t *r, uint32_t *serial);
/* IXFR 要求 (RFC 1995 §3) の Authority にあるクライアントの SOA から SERIAL を取り出す。q_end は質問セクションの
 * 直後。Answer は読み飛ばす。最初の Authority RR が SOA で SERIAL まで読めれば true。TCP と UDP の IXFR で共有する。*/
bool ixfr_request_client_serial(const uint8_t *req, size_t req_len, size_t q_end, uint32_t *serial);
/* RFC 4648 §7 base32hex (upper case, no padding; RFC 5155 §3.3). */
/* Returns the number of characters the whole text needs (without the NUL); the text was cut off when that is >= out_cap. */
size_t dns_base32hex_encode(const uint8_t *data, size_t len, char *out, size_t out_cap);
/* in[0..n), upper or lower case, to out[0..cap): the number of octets, or (size_t)-1: a character outside the alphabet, a length no number of octets has
 * (RFC 4648 section 6: 1, 3 or 6 characters past a group of 8), bits past the last octet that are not 0 (section 3.5), or more than cap octets. */
size_t dns_base32hex_decode(const char *in, size_t n, uint8_t *out, size_t cap);
int expand_wire_name(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset, zone_arena_t *arena, char **name_out);

// レコード型変換・解析
const char *get_type_str(uint16_t type, zone_arena_t *arena);
/* One RR of a DNS message (a zone transfer, an UPDATE, a response): the names in its RDATA may be compressed, as BIND 9.20 dns_message_parse()
 * reads every name of a message (DNS_DECOMPRESS_ALWAYS; RFC 3597 4: the receiver decompresses), and the record keeps them written out.
 * _flat: an RR that is in no message (the RDATA of "\#", a database row, a record of a zone image): a pointer in its RDATA has nothing to point
 * to and the types the decoder keeps as RDATA octets refuse it (RFC 3597 4). */
int parse_resource_record(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out);
int parse_resource_record_flat(const uint8_t *packet, size_t packet_len, size_t *offset, zone_arena_t *arena, dns_record_t *rec, uint16_t *type_out);
/* The RDATA msg[rdoff .. rdoff + rdlen) of an RR of type `type` in a message, with the names that parse_resource_record() keeps as octets written out
 * (RRSIG, NSEC, IPSECKEY, AMTRELAY, HIP, TALINK, SVCB, HTTPS, DSYNC, A6, NAPTR): msg + rdoff itself when none is compressed (no copy), else a copy in
 * the arena (*out_len its length).  NULL when a compressed name cannot be read (a pointer outside the message, a loop, more than 255 octets) or the
 * RDATA would be longer than 65535 octets, or out of memory. */
const uint8_t *dns_rdata_message_form(uint16_t type, const uint8_t *msg, size_t msg_len, size_t rdoff, size_t rdlen, zone_arena_t *arena, size_t *out_len);
/* The same without memory: the copy, when one is needed, is made in buf.  65535 octets are enough for every RDATA; NULL also when cap is not */
const uint8_t *dns_rdata_message_form_buf(uint16_t type, const uint8_t *msg, size_t msg_len, size_t rdoff, size_t rdlen, uint8_t *buf, size_t cap, size_t *out_len);
/* The RDATA size of a type whose RDATA has a fixed size (A 4, AAAA 16, NID 10, L32 6, L64 10, EUI48 6, EUI64 8: RFC 1035 3.4.1,
 * RFC 3596 2.2, RFC 6742 2.1-2.3, RFC 7043 3.1/4.1), else 0.  The one table for the checks of RDATA from outside:
 * dns_generic_rdata_check() ("\#", tinydns ':'), parse_resource_record() (AXFR/IXFR, UPDATE, the loader's own row check) and
 * zone_image_validate() (zone images from the loader and from the stores). */
size_t dns_rdata_fixed_len(uint16_t type);
/* The structure of the RDATA of a known type as BIND 9.20 dns_rdata_fromwire() (the fromwire_*() functions of lib/dns/rdata) takes it: the fixed
 * sizes above, the <character-string> counts (HINFO, X25, ISDN, GPOS, the TXT-like types), the digest / fingerprint / hash sizes of the known
 * DS, SSHFP and ZONEMD types, the CAA tag, the fixed parts of WKS, LOC, CERT, URI, CSYNC, SINK, DOA, TLSA, IPSECKEY, the types that may not be
 * empty, the bit maps of NSEC, NSEC3, CSYNC, NXT, WKS, the NAPTR regexp, and KEY, DNSKEY, RKEY, CDNSKEY, RRSIG and SIG
 * (dns_dnssec_rdata_bind_check()).  An unknown
 * type, digest type or algorithm is never refused.  DNS_RDF_OK, or the kind of fault with a static reason in *why
 * (karicheck maps the kind to its code).  The one check of RDATA from outside: dns_generic_rdata_check()
 * ("\#", tinydns ':'), parse_resource_record() (AXFR/IXFR, UPDATE, the loader's row check) and validate_zone_rdata() (zone
 * files, text records). */
typedef enum {
    DNS_RDF_OK = 0,
    DNS_RDF_FIXED_SIZE,     /* A, AAAA, NID, L32, L64, EUI48, EUI64 of another size */
    DNS_RDF_DS_DIGEST,      /* DS, CDS, TA, DLV */
    DNS_RDF_SSHFP_FP,
    DNS_RDF_CAA_TAG,
    DNS_RDF_HINFO,
    DNS_RDF_ZONEMD_DIGEST,
    DNS_RDF_SVCB_PARAMS,     /* SVCB, HTTPS: the target and the SvcParams (RFC 9460 2.2, 7, 8) */
    DNS_RDF_DELEG_INFOS,     /* DELEG, DELEGPARAM: the DelegInfos (dns_deleg.h) */
    DNS_RDF_OTHER
} dns_rdata_fault_t;
dns_rdata_fault_t dns_rdata_structure_check(uint16_t type, const uint8_t *rd, size_t len, const char **why);
/* The results of BIND 9.20's RDATA decoders that the checks below reproduce; dns_bind_wire_text() is BIND's text of each
 * (isc_result_totext(): "unexpected end of input", "bad label type", "disallowed (by application policy)", ...) */
typedef enum {
    DNS_BW_OK = 0,
    DNS_BW_END,          /* ISC_R_UNEXPECTEDEND */
    DNS_BW_BADLABEL,     /* DNS_R_BADLABELTYPE */
    DNS_BW_DISALLOWED,   /* DNS_R_DISALLOWED: a compression pointer where decompression is not permitted */
    DNS_BW_TOOLONG,      /* DNS_R_NAMETOOLONG */
    DNS_BW_FORMERR,      /* DNS_R_FORMERR */
    DNS_BW_EXTRADATA     /* DNS_R_EXTRADATA */
} dns_bind_wire_t;
typedef enum { DNS_BWP_FIXED, DNS_BWP_FLAGS, DNS_BWP_NOKEY, DNS_BWP_NAME, DNS_BWP_LABELS, DNS_BWP_AREA, DNS_BWP_PRIVATE } dns_bw_part_t;
const char *dns_bind_wire_text(dns_bind_wire_t r);
/* An uncompressed name at rd[*p] as BIND 9.20 dns_name_fromwire() reads it when decompression is not permitted (ptr_ends: a pointer
 * ends the name); *p moves past it, *labels is its label count with the root (0 when it ended in a pointer) */
dns_bind_wire_t dns_wire_name_bind(const uint8_t *rd, size_t len, size_t *p, unsigned *labels, bool ptr_ends);
/* RFC 4034 appendix A.1.1 as BIND 9.20 check_private(): the key / signature a[0..n) of algorithm 253 starts with an uncompressed
 * name, of 254 with a length octet and a BER encoded OID of that length (OpenSSL d2i_ASN1_OBJECT()); other algorithms: DNS_BW_OK.
 * No allocation (the UPDATE and transfer paths of the server use it). */
dns_bind_wire_t dns_dnssec_private_area_check(uint8_t alg, const uint8_t *a, size_t n);
/* BIND 9.20's decoder of KEY, DNSKEY, RKEY, CDNSKEY, RRSIG and SIG RDATA (sizes, the RKEY flags, the KEY of no key, the signer's name,
 * the RRSIG labels, an empty key or signature, the private algorithms); sig_ptr_ok lets a compressed SIG signer end at its pointer.
 * DNS_BW_OK for another type.  *part (may be NULL) says which part failed. */
dns_bind_wire_t dns_dnssec_rdata_bind_check(uint16_t type, const uint8_t *rd, size_t len, bool sig_ptr_ok, dns_bw_part_t *part);
/* true for a type that dns_rdata_structure_check() has a rule for (the other types: any RDATA is DNS_RDF_OK).  The text paths
 * (zone_text_rdata_check(), zone_record_rdata_fault()) skip the other types with it; an empty RDATA is no probe of it: an APL
 * of no items is valid (RFC 3123 4, re-audit L-2) */
bool dns_rdata_has_structure_rule(uint16_t type);
/* RFC 3597 5: NULL if rd[0..len) is valid RDATA for `type` (the decoder a secondary applies to it accepts it and the
 * record writes back as the same octets, no compression; a fixed-size type has its size), else a static reason.
 * Types without a decoder or a fixed size accept any octets.  The one rule for "\#" in a master file and for a
 * tinydns ':' line.  Not for the query path (allocates). */
const char *dns_generic_rdata_check(uint16_t type, const uint8_t *rd, size_t len);
/* RFC 3597 5: decode "\# <length> <hex>..." (tok[0] = "\#" or "#") into out (>= 65535 octets); *outlen = the octets.
 * NULL on success, else a static message.  Used by the zone parser and by dag's UPDATE operands. */
const char *dns_generic_rdata_parse(uint16_t type, char *const *tok, int ntok, uint8_t *out, size_t out_cap, size_t *outlen);

// TSIG
bool tsig_algorithm_is_supported(const char *alg);
/* TSIG アルゴリズム名 (hmac-sha256 等) に対応する OpenSSL のダイジェスト。未対応なら NULL。
 * (EVP_MD は struct evp_md_st の typedef。ヘッダに openssl を持ち込まないためタグ名で宣言する) */
const struct evp_md_st *tsig_algorithm_evp_md(const char *alg);

/* Capsicum(cap_enter)突入前に呼ぶこと。TSIGで使う全HMACアルゴリズムを一度実行し、
 * OpenSSLの遅延初期化(openssl.cnfのopen等)をcapability mode突入前に完了させる。
 * cap_enter後に初回のHMAC()が走ると ECAPMODE -> SIGTRAP でプロセスが落ちる。
 * 全アルゴリズムのHMAC計算に成功した場合のみ true (FIPS環境でMD5が使えない場合等は false)。 */
bool tsig_prewarm_crypto(void);
int const_time_memcmp(const void *a, const void *b, size_t len);
int tsig_sign_packet(uint8_t *packet, size_t *packet_len, size_t max_len, tsig_key_t *key, uint16_t tsig_error,
                     uint8_t *prior_mac, size_t *prior_mac_len,
                     const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                     bool is_subsequent);
/* 署名する TSIG の Time Signed と Fudge。NULL なら現在時刻と 300。
 * BADTIME の応答はクライアントの値を使う (RFC 8945 §5.2.3)。 */
typedef struct {
    uint64_t time_signed;
    uint16_t fudge;
} tsig_sign_times_t;
int tsig_sign_packet_ex(uint8_t *packet, size_t *packet_len, size_t max_len, tsig_key_t *key, uint16_t tsig_error,
                        uint8_t *prior_mac, size_t *prior_mac_len,
                        const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                        bool is_subsequent, const tsig_sign_times_t *times);
/* key_name / alg で tsig_error の TSIG RR を付けたときに増えるバイト数 (MAC は alg の最大長)。
 * 名前が不正なら 0。 */
size_t tsig_rr_wire_size(const char *key_name, const char *alg, uint16_t tsig_error);
// 注意: mac_out は最低 EVP_MAX_MD_SIZE (64) バイトを確保すること。
// mac_len_out には実際にコピーされたバイト数（<= EVP_MAX_MD_SIZE）が返る。
int tsig_verify_packet(const uint8_t *packet, size_t packet_len, tsig_key_t *key,
                       const uint8_t *prior_mac, size_t prior_mac_len,
                       const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                       bool is_subsequent,
                       uint8_t *mac_out /* >= EVP_MAX_MD_SIZE bytes */,
                       size_t *mac_len_out);
/* tsig_verify_packet() の戻り値: TSIG が解釈できない (複数、最後の RR でない、RDATA の欠け、
 * MAC Size が範囲外)。RFC 8945 §5.2、§5.2.2.1 により FORMERR。 */
#define TSIG_VERIFY_FORMERR (-2)
/* tsig_verify_packet_ex() が返す、検証したメッセージの TSIG の値 */
typedef struct {
    uint64_t time_signed;
    uint16_t fudge;
    uint16_t error;       /* TSIG の Error */
    bool truncated;       /* MAC Size がハッシュ長より短い (RFC 8945 §5.2.2.1 で許される切り詰め) */
} tsig_verify_info_t;
/* 戻り値: 0 = 検証成功、-1 = TSIG がない、TSIG_VERIFY_FORMERR、
 * 17 = 鍵名またはアルゴリズムが key と違う (BADKEY)、16 = MAC 不一致 (BADSIG)、18 = 時刻範囲外 (BADTIME)。
 * 18 のときも mac_out に検証できた MAC を返す (BADTIME の応答の署名に使う。RFC 8945 §5.3.2)。
 * 応答の検証 (prior_mac を渡した最初のメッセージ) で、MAC Size 0 の無署名エラー (RFC 8945 §5.3.2)
 * なら TSIG の Error (16/17) を返す。 */
int tsig_verify_packet_ex(const uint8_t *packet, size_t packet_len, tsig_key_t *key,
                          const uint8_t *prior_mac, size_t prior_mac_len,
                          const uint8_t *unsigned_intermediate_msgs, size_t unsigned_intermediate_msgs_len,
                          bool is_subsequent,
                          uint8_t *mac_out /* >= EVP_MAX_MD_SIZE bytes */,
                          size_t *mac_len_out, tsig_verify_info_t *info);
/* The requests that this thread verifies from here on came at that moment (0: now, as they are verified): a server that lets a signed request wait must not call it BADTIME for that (RFC 8945
 * 5.2.3 compares the time of the signature with the time the message was received) */
void tsig_received_at(time_t when);
/* TSIG が追加セクションの最後にただ 1 つあり、読めるときだけ true */
bool packet_has_tsig(const uint8_t *packet, size_t packet_len);

// SIG(0) & DNSKEY Tag
uint16_t compute_dnskey_tag(const uint8_t *rdata, size_t rdlen);
/* DNSSEC_ALG_MLDSA44 (algorithm 18, draft-westerbaan-dnssec-mldsa) and the MLDSA44_*_LEN sizes: dns_dnssec_alg.h */

/* the algorithms SIG(0) signs with: 8, 13, 14, 15, 18 */
uint16_t compute_sig0_keytag(const sig0_key_t *key);
int sig0_sign_packet(uint8_t *packet, size_t *packet_len, size_t max_len, sig0_key_t *key);
bool sig0_algorithm_supported(uint8_t algorithm);

// ============================================================================
// 名前の内部表現 (サーバー・karicheck 共通の正規テキスト形式)
//   ラベル中のオクテット '.' と '\' は "\." と "\\"、0x00-0x20 と 0x7F-0xFF は "\DDD"、
//   それ以外はそのまま。大文字小文字は保持し、絶対名は末尾にエスケープされない '.'、
//   ルートは "."。RFC 4343 §2.1 のエスケープ規則。この形では、DNS 名としての一致
//   (RFC 4343 §2: オクテット比較、ASCII 英字のみ大文字小文字を区別しない) が
//   文字列の strcasecmp の一致と同じになる (英字は必ずそのまま書かれるため)。
//   ゾーンパーサ、tinydns ローダー、クエリ名、XFR/UPDATE の受信名は全てこの形で作る。
// ============================================================================
// 255 オクテットの名前を全て \DDD で書いても収まる大きさ (RFC 1035 §2.3.4)
#define DNS_NAME_TEXT_SIZE 1025
// 1 ラベル (len オクテット) を正規形で out に書く。書いた文字数、入りきらなければ (size_t)-1。NUL は付けない。
size_t dns_label_to_text(const uint8_t *label, size_t len, char *out, size_t cap);
// v[0..n) の先頭にある UTF-8 の 1 文字 (RFC 3629 §4、BIND 9.20 isc_utf8_valid と同じ: 冗長形と U+10FFFF 超は不可、サロゲートは可) の
// オクテット数。ASCII は 1、正しい列でなければ 0。n は 1 以上。
size_t dns_utf8_seq_len(const uint8_t *v, size_t n);
// 表示形式の名前 (\X, \DDD を含んでよい) を正規形にする。末尾ドットの有無は入力に従う。
// 戻り値は strlen(out)。不正なエスケープ、空ラベル、63 オクテット超のラベル、
// 255 オクテット超の名前 (RFC 1035 §2.3.4)、バッファ不足なら (size_t)-1。
size_t dns_name_normalize(const char *in, char *out, size_t cap);
// 正規形の名前をゾーンファイルの 1 トークンとして書く。正規形がエスケープしない文字のうち
// ゾーンファイルの字句解析で意味を持つもの (RFC 1035 §5.1: ';' '"' '(' ')'、行頭の '$'、'@') にも
// '\' を付ける。戻り値は strlen(out)、入りきらなければ (size_t)-1。out の大きさは 2 * strlen(name) + 1 あれば足りる。
size_t dns_name_zone_token(const char *name, char *out, size_t cap);
/* A SvcParam of SVCB / HTTPS as one zone-file token (RFC 9460 2.1: key, or key=value with the value a char-string, bare or quoted, Appendix A)
 * in the canonical text form the zone parser keeps and the writers write as it is: the key, the key alone for an empty value; else
 * key=value, bare when every octet is printable and not special to the lexer, otherwise key="..." with \" \\ and \DDD (the qvpair form BIND
 * reads).  Refused (*why): a key that is not lower case letters, digits and '-' (BIND 9.20 refuses "ALPN"), a bad escape, a '"' inside the
 * value, an escape in the value of mandatory / no-default-alpn / port / ipv4hint / ipv6hint / ech / tls-supported-groups (RFC 9460 7.3; BIND: syntax error).
 * The keys that PowerDNS 5.1 writes by name and BIND 9.20 does not know become the key form BIND reads and writes: ohttp is key8 (RFC 9540 4),
 * tls-supported-groups=29,23 is key9="\000\029\000\023" (draft-ietf-tls-key-share-prediction-05 3.1; a list that is not numbers 0-65535 is
 * refused), and so in a mandatory list.  Returns strlen(out), or (size_t)-1.  4 * strlen(tok) + 3 octets of out are always enough. */
size_t dns_svcparam_canon(const char *tok, char *out, size_t cap, const char **why);
/* is s a SvcParam in exactly that canonical form? */
bool dns_svcparam_is_canon(const char *s);
/* A SvcParam in the canonical form as the PowerDNS 5.1 content writes it (RecordTextWriter::xfrSvcParamKeyVals): key8 as ohttp, key9 as
 * tls-supported-groups=<numbers> (PowerDNS reads a key9 value as that list, not as the wire form), key8 / key9 in mandatory by name; any other
 * as it is.  Returns strlen(out), or (size_t)-1 (no room, a key9 that is no list of 2-octet numbers).  5 * strlen(canon) + 32 is enough. */
size_t dns_svcparam_pdns(const char *canon, char *out, size_t cap);
/* true when the SvcParam token (as written) names ohttp or tls-supported-groups, as its key or in the list of mandatory: the names PowerDNS 5.1
 * writes and BIND 9.20 does not know (named-checkzone: syntax error).  A zone file must write key8 / key9 (the zone parser refuses the names unless
 * parse_context_t.pdns_svc_names) */
bool dns_svcparam_pdns_name(const char *tok);
/* The SVCB checks of BIND's check-svcb (on by default in named-checkzone 9.20; KariDNS applies them to a zone
 * file, "\#" included, not to the wire): an SVCB (not HTTPS) in AliasMode has no SvcParams (RFC 9460 2.4.2), and an SVCB of a DNS server (owner _dns.<name> or _<port>._dns.<name>,
 * RFC 9461 3) has alpn (RFC 9461 4.1), and dohpath when alpn names HTTP (RFC 9461 4.1, 5; h2, h3, h2c, http/1.x as BIND).  Not applied to
 * PowerDNS data (parse_context_t.no_check_svcb).  rd: the RDATA in wire form, owner: the owner in text.  NULL, or why it is refused (*alias: the AliasMode rule) */
const char *dns_svcb_bind_check(const char *owner, const uint8_t *rd, size_t len, bool *alias);
/* the value of the SvcParam dohpath (key 7) as BIND 9.20 validate_dohpath() (rdata.c) takes it (RFC 9461 5) */
bool dns_svcb_dohpath_ok(const uint8_t *v, size_t n);
/* The values of the SvcParams that BIND 9.20 does not know and takes as they are (svcb_64.c knows keys 0-7): ohttp (key 8) empty (RFC 9540 4),
 * tls-supported-groups (key 9) a non-empty list of 2-octet numbers without a repeat (draft-ietf-tls-key-share-prediction-05 3.1).  The zone loads
 * either way, as in BIND; karicheck warns (zone.svcb.param-value).  NULL, or why it breaks the rule.  rd: the SVCB / HTTPS RDATA in wire form */
const char *dns_svcb_registry_check(const uint8_t *rd, size_t len);
/* TLSA / SMIMEA RDATA whose data has the size of its matching type: 1 (SHA-256) 32 octets, 2 (SHA-512) 64 (RFC 6698 2.1.3), any other any.  BIND
 * 9.20 does not check it (the zone loads); karicheck warns (zone.tlsa.data-length) */
bool dns_tlsa_data_size_ok(const uint8_t *rd, size_t len);
/* The RCODE BIND 9.20 answers a request with RDATA its decoder refuses (dns_result_torcode() of the fromwire_*() result): 2 SERVFAIL for an
 * IPSECKEY gateway type above 3 ("not implemented") and an NXT bit map ("bad bitmap"), 5 REFUSED for a compressed name in the key or signature
 * of algorithm 253 ("disallowed"), else 1 FORMERR.  For RDATA dns_rdata_structure_check() refuses */
int dns_rdata_bind_rcode(uint16_t type, const uint8_t *rd, size_t len);
/* An RR type in text as BIND 9.20 reads the DSYNC RRtype (fromtext_dsync()): a mnemonic, TYPEnnn or a decimal number, 0-65535 */
bool dns_rrtype_from_text(const char *s, uint16_t *out);
/* the regexp field of a NAPTR (RFC 3403 4.1) as BIND 9.20 txt_valid_regex() and isc_regex_validate() take it: t is the <character-string>, its
 * length octet first (all of it inside the RDATA).  Empty, or "delim ERE delim replacement delim flags" with BIND's delimiters, the flag 'i' and
 * back references the ERE has groups for.  dag, the structure check of NAPTR RDATA (zone files, "\#", the wire) */
bool dns_naptr_regexp_ok(const uint8_t *t);
/* BIND 9.20 checkowner_nsec3(): the first label of an NSEC3 owner (c[0..n), without its length octet) is base32hex without padding, of at most
 * 39 octets decoded (RFC 5155 3: the owner is the hashed name).  _text: the owner as text */
bool dns_nsec3_owner_label_ok(const uint8_t *c, size_t n);
bool dns_nsec3_owner_text_ok(const char *owner);

/* The DNSSEC and CERT fields as BIND 9.20 reads them (dns_wire.c): a decimal number or the mnemonic of RFC 2535 7.1 / RFC 4034 A.1 /
 * A.2 / RFC 4398 2.1; the KEY flags also hexadecimal and mnemonics joined by '|' */
bool dns_keyflags_from_text(const char *s, uint16_t *out);
bool dns_secproto_from_text(const char *s, uint8_t *out);
bool dns_secalg_from_text(const char *s, uint8_t *out);
bool dns_dsdigest_from_text(const char *s, uint8_t *out);
bool dns_cert_type_from_text(const char *s, uint16_t *out);
/* the name BIND writes, NULL for a value without one */
const char *dns_secalg_mnemonic(uint8_t alg);
/* What "; alg = ..." of a KEY / DNSKEY / CDNSKEY / RKEY comment says, as BIND 9.20 generic_totext_key() writes it (dig +rrcomments,
 * dnssec-signzone): for algorithm 253 the name at the start of the key (RFC 4034 appendix A.1.1) without its final dot, for 254 the
 * OID at the start of the key as OpenSSL i2t_ASN1_OBJECT() writes it (its name when it has one), else (and for such a key that is
 * malformed) BIND's name of the algorithm or its number.  key / n: the octets after the algorithm.  Returns strlen(out).  Tools
 * only (OpenSSL allocates). */
size_t dns_dnssec_alg_comment(uint8_t alg, const uint8_t *key, size_t n, char *out, size_t cap);
const char *dns_cert_type_mnemonic(uint16_t type);

/* メッセージ中の TSIG RR (RFC 8945 §4.2) */
typedef struct {
    size_t rr_offset;               /* TSIG RR の先頭。ここまでが TSIG を除いたメッセージ */
    size_t timers_offset;           /* Time Signed の位置 */
    char key_name[DNS_NAME_TEXT_SIZE];
    char alg_name[DNS_NAME_TEXT_SIZE];
    uint64_t time_signed;
    uint16_t fudge;
    uint16_t mac_size;
    const uint8_t *mac;
    uint16_t orig_id;
    uint16_t error;
    uint16_t other_len;
    const uint8_t *other;
} tsig_rr_t;
/* TSIG RR を探して読む。0 = TSIG なし、1 = 読めた、-1 = 解釈できない TSIG (複数ある、追加セクションの
 * 最後の RR でない、CLASS が ANY でない、RDATA が欠けている。RFC 8945 §5.2 で FORMERR)。 */
int tsig_parse_rr(const uint8_t *packet, size_t packet_len, tsig_rr_t *out);

/* 圧縮ポインタをたどって名前を正規形 (上記) で buf に書く。buf は DNS_NAME_TEXT_SIZE あれば足りる。 */
int expand_wire_name_to_buffer(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset,
                               char *buf, size_t buf_size);
int extract_wire_name_to_buffer(const uint8_t *packet, size_t packet_len, size_t current_offset, size_t *next_offset, char *buf, size_t buf_size);
long write_uncompressed_name(uint8_t *buf, size_t offset, size_t max_len, const char *name);
// downcase=true なら RFC 4034 §6.2 の正規ワイヤ形式 (英字を小文字化)
long write_uncompressed_name_ext(uint8_t *buf, size_t offset, size_t max_len, const char *name, bool downcase);
/* the wire length of a name in text form, (size_t)-1 if it is not a name (also used by dns_tsig.c) */
size_t wire_name_length(const char *name);
/* step over a name of a message, -1 if it is cut or bad (defined in dns_wire.c, also used by dns_tsig.c) */
int skip_name_inplace(const uint8_t *packet, size_t packet_len, size_t *offset);
int write_dns_name_str(uint8_t *packet_buf, uint16_t *offset, const char *name, compress_ctx_t *ctx, size_t max_len);
int serialize_dns_record(uint8_t *res, size_t max_res_len, uint16_t *offset_ptr, const dns_record_t *rec, compress_ctx_t *comp_ctx, const char *owner_name, uint32_t override_ttl);
/* RFC 4034 §3.2: an RRSIG expiration / inception time, YYYYMMDDHHmmSS in UTC (a real date: no February 30) or 1-10 digits of seconds since
 * 1970 (a 32-bit value).  false for anything else; the value is kept modulo 2^32 (RFC 4034 §3.1.5). */
bool dns_dnssec_time_from_text(const char *str, uint32_t *out);
/* RFC 4034 §6.2 item 3 (RFC 6840 §5.1) の型について、非圧縮の RDATA 内のドメイン名を小文字にする */
void dns_canonical_downcase_rdata(uint16_t type, uint8_t *rd, size_t len);
/* rec の RDATA を正規形 (非圧縮、上の型の名前は小文字) で buf に書き、長さを返す。書けなければ -1。
 * テキスト形式 (ゾーンファイル) とワイヤ形式 (転送、UPDATE) のレコードを同じ形で比べるのに使う。 */
long dns_record_canonical_rdata(const dns_record_t *rec, uint8_t *buf, size_t cap);
uint32_t parse_ttl_value(const char *ttl_str);
/* The strict form of the same notation (BIND 9.20 ARM 3.5.3: seconds, or w/d/h/m/s units such as 1h30m): false when ttl_str is empty, has
 * a character that is neither a digit nor a unit, a unit without a number in front of it, or a total above max.  *out is only set on
 * success.  Zone files use this (max 2147483647 for a TTL: ARM 3.5.5.4 "0-2147483647"); parse_ttl_value() keeps its lenient
 * contract (3600 for bad text, clamp to 2147483647) for the SOA fields of transferred and database zones and for dag. */
bool parse_ttl_strict(const char *ttl_str, uint64_t max, uint32_t *out);
/* SOA serial from text, as BIND 9.20 reads it (digits only, 0..4294967295); *err: 0 ok, 1 not a number or empty, 2 out of range (may be NULL) */
bool parse_soa_serial_strict(const char *s, uint32_t *out, int *err);

/* R5-A: the one table of where domain names sit in the RDATA of the types the server reads names from (S5 Phase B started it for the
 * zone image).  A row says: `skip` octets of fixed fields, then `nnames` consecutive domain names, then `tail` fixed octets (SOA);
 * `flags` says what each walker may do with those names.  The walkers read the same row:
 *   dns_canonical_downcase_rdata()      DNS_RDN_DOWNCASE
 *   serialize_dns_record() / the zone image (dns_zone_image.c)   DNS_RDN_COMPRESS
 *   shift_ptrs() (dns_cookie_client.c)  DNS_RDN_DECOMPRESS
 *   dag_check_rdata() (tools/dag/dag.c)     DNS_RDN_BIND_WIRE
 * The four sets are different on purpose, each one has its own RFC text (a type is not "in" or "out" of a single list):
 *   DNS_RDN_COMPRESS    the names serialize_dns_record() compresses (RFC 1035 §4.1.4): only the "well-known" types of RFC 3597 §4, those
 *                       defined in RFC 1035 that hold names: NS MD MF CNAME MB MG MR PTR MX SOA MINFO.  Every other type is written
 *                       uncompressed (RFC 3597 §4: "servers MUST NOT compress domain names embedded in the RDATA of types that are
 *                       class-specific or not well-known"; RFC 2782 SRV, RFC 4034 §4.1.1 / §3.1.7 RRSIG / NSEC, RFC 6672 §2.1 DNAME).
 *   DNS_RDN_DECOMPRESS  RFC 3597 §4, what a receiver does: it MUST decompress the names of the well-known types (the set above) and SHOULD
 *                       also decompress RP AFSDB RT SIG PX NXT NAPTR SRV.  KX, DNAME, A6, RRSIG, NSEC are not in RFC 3597 §4's MUST/SHOULD
 *                       list, so shift_ptrs() does not move pointers in their RDATA.  (parse_resource_record() reads a message as BIND 9.20 does:
 *                       it decompresses the names of every type, dns_rdata_message_form().)
 *   DNS_RDN_DOWNCASE    RFC 4034 §6.2 item 3 (canonical form: the names in the RDATA are lower case) for NS MD MF CNAME SOA MB MG MR PTR
 *                       MINFO MX RP AFSDB RT SIG PX NXT NAPTR KX SRV DNAME A6 RRSIG, as RFC 6840 §5.1 corrects the list: HINFO holds
 *                       no name (it is not here) and NSEC's next domain name is NOT lowered (RRSIG's signer name is).  Types that are
 *                       not in the list keep their case (RFC 3597 §7): NSAP-PTR, LP (RFC 6742), TALINK, ...
 *   DNS_RDN_BIND_WIRE   the types whose RDATA layout BIND 9.20 (dns_rdata_fromwire()) enforces and dag reports as "malformed" like dig:
 *                       tools/dag/dag.c, T-12.  It is a fact about dig, not an RFC list (DNAME and KX are there, SIG PX NXT NSEC are not).
 *   DNS_RDN_VARIABLE    where the first name starts depends on the RDATA (NAPTR RFC 3403 §4.1: three <character-string>s; A6 RFC 2874
 *                       §3.1.1: prefix length, then a suffix of ceil((128 - prefix) / 8) octets): `skip` is 0 and dns_rdata_names_off() says
 *                       where.  dns_rdata_name_layout() leaves these rows out (its callers know only a fixed `skip`); dns_rdata_name_row()
 *                       returns every row.
 * Rows are sorted by `type` (bisected); tests/test_wire_helpers.c holds the same matrix by hand and compares all 65536 types with it. */
#define DNS_RDN_COMPRESS 0x01
#define DNS_RDN_DECOMPRESS 0x02
#define DNS_RDN_DOWNCASE 0x04
#define DNS_RDN_VARIABLE 0x08
#define DNS_RDN_BIND_WIRE 0x10
typedef struct {
    uint16_t type;
    uint8_t skip;     /* octets before the first name (0 for DNS_RDN_VARIABLE) */
    uint8_t nnames;   /* consecutive names (1 or 2) */
    uint8_t tail;     /* fixed octets after the names (SOA: serial, refresh, retry, expire, minimum: RFC 1035 §3.3.13) */
    uint8_t flags;    /* DNS_RDN_* */
} dns_rdata_name_layout_t;
/* The row of a type whose names start at a fixed `skip` (every row but DNS_RDN_VARIABLE), else NULL */
const dns_rdata_name_layout_t *dns_rdata_name_layout(uint16_t type);
/* The row of a type with names in its RDATA (DNS_RDN_VARIABLE rows too), else NULL */
const dns_rdata_name_layout_t *dns_rdata_name_row(uint16_t type);
/* The offset of the first name of RDATA rd[0..len) for the row (the row's `skip`, or what NAPTR / A6 compute from their leading fields).  (size_t)-1: the type
 * has no name in this RDATA (A6 with prefix length 0, RFC 2874 §3.1.1: the whole address is in the suffix) or the leading fields do not fit in len.  An
 * offset at or past len is returned as it is: the caller's name walk then fails, as it does for a missing name. */
size_t dns_rdata_names_off(const dns_rdata_name_layout_t *row, const uint8_t *rd, size_t len);

// EDNS
int parse_edns_opt(const uint8_t *req, size_t req_len,
                   uint16_t qdcount, uint16_t ancount, uint16_t nscount, uint16_t arcount,
                   edns_info_t *edns);
// msg (ヘッダの各カウントが有効な DNS メッセージ) の中から OPT RR を探す。
bool dns_find_opt_rr(const uint8_t *msg, size_t msg_len, size_t *opt_off, size_t *opt_len);
/* dns_type_for_route() of a query whose OPT has not been read yet: it is looked for only when the QTYPE is a Delegation Type */
bool dns_msg_has_de(const uint8_t *msg, size_t msg_len);
static inline uint16_t dns_route_type(const uint8_t *msg, size_t msg_len, uint16_t qtype) {
    return __builtin_expect(qtype >= 0xF000u, 0) && dns_type_is_delegation(qtype) ? dns_type_for_route(qtype, dns_msg_has_de(msg, msg_len)) : qtype;
}
// 応答を質問セクションまで切り詰める (AN/NS/AR を落とす) が、OPT RR があれば
// 質問の直後へ移して残す (RFC 6891 §7)。TC ビットは呼び出し側で立てる。戻り値は新しい長さ。
size_t dns_truncate_keep_opt(uint8_t *res, size_t res_len, size_t q_end);

// 応答ヘッダの 3〜4 バイト目 (フラグと RCODE) を req から作る。ID と OPCODE、RD、CD は問い合わせから
// 引き継ぎ、QR=1、AA は引数どおり、TC/RA/Z/AD は 0 (RFC 1035 §4.1.1、RFC 4035 §3.1.6)。
// カウント (4〜11 バイト目) は変更しない。
void dns_init_response_header(uint8_t *res, const uint8_t *req, uint8_t rcode, bool aa);
/* The question section of one request, walked once (dns_question_section_check()): ok is dns_question_section_ok(), echo is dns_error_qd_echo().
 * 0.7: the callers that answer one request with an error keep it and pass it on, so that a request of many questions is walked once, not once
 * for each check (a 65,531-octet TCP query of 10,920 questions was walked four times on the way to its FORMERR). */
typedef struct {
    bool ok;
    uint16_t echo;
    uint16_t n_read;     /* the questions read before the first bad one (all when ok) ... */
    size_t read_end;     /* ... and the offset after them: an error answer that echoes n_read questions copies up to here without walking them again */
} dns_qsection_t;
void dns_question_section_check(const uint8_t *req, size_t req_len, dns_qsection_t *out);
// OPT の VERSION がこのサーバーの実装 (0) を超える要求か (RFC 6891 §6.1.3)。
static inline bool edns_version_unsupported(const edns_info_t *edns) {
    return edns->present && edns->version > 0;
}
/* The EDNS errors that make a request a FORMERR, in the order the query path checks them (dns_query_engine.c process_query_body()); the AXFR / IXFR
 * dispatch of the TCP worker (dns_server_core.c) makes the same checks in the same order with these functions:
 *   the question section (FORMERR without OPT)
 *   edns_request_opt_check() (dns_edns_resp.h): the OPT RR cannot be used, or an option overruns its RDATA: FORMERR without OPT (RFC 6891 §6.1.1, §6.1.2)
 *   the TSIG (FORMERR / NOTAUTH, RFC 8945 §5.2)
 *   the EDNS version (BADVERS, edns_version_unsupported(), RFC 6891 §6.1.3)
 *   edns_request_option_check(): COOKIE (RFC 7873 §5.2.2), ECS (RFC 7871 §6, §7.2.1), edns-tcp-keepalive (RFC 7828 §3.2.1):
 *   FORMERR with OPT (RFC 6891 §7)
 *   edns_request_mqtype_check(): MQTYPE-Response in a request, MQTYPE-Query twice (RFC 10029 §3.3): FORMERR with OPT.  The query path checks the
 *   rest of an MQTYPE-Query later, with the opcode and the question; a transfer request (QTYPE AXFR / IXFR, not data) uses
 *   edns_request_xfr_mqtype_check(), which is edns_request_mqtype_check() and then any MQTYPE-Query at all (§3.3: "a non-data RRTYPE (e.g., ANY, AXFR)") */
typedef enum { EDNS_REQ_OK = 0, EDNS_REQ_OPT_UNUSABLE, EDNS_REQ_OPT_OVERRUN, EDNS_REQ_MQTYPE, EDNS_REQ_COOKIE, EDNS_REQ_ECS, EDNS_REQ_KEEPALIVE,
               EDNS_REQ_MQTYPE_XFR } edns_req_err_t;
edns_req_err_t edns_request_option_check(const edns_info_t *edns);
edns_req_err_t edns_request_mqtype_check(const edns_info_t *edns);
edns_req_err_t edns_request_xfr_mqtype_check(const edns_info_t *edns);
/* the reason, for the logs ("" for EDNS_REQ_OK) */
const char *edns_req_err_text(edns_req_err_t e);

/* ---- update-policy (BIND 9.20 lib/dns/ssu.c dns_ssutable_checkrules(), bin/named/zoneconf.c configure_zone_ssutable()).  The rules are read by the
 * configuration parser; the signer is the name of the TSIG key that signed the UPDATE.  Rule types: name, subdomain (zonesub is a subdomain rule
 * for the zone), wildcard, self, selfsub, selfwild; the others (krb5-*, ms-*, tcp-self, 6to4-self, external) need Kerberos, the transport
 * address or a helper program and are not read as rules (a grant is dropped, which can only deny more, a deny is an error). ---- */
enum { UPD_NAME = 0, UPD_SUBDOMAIN, UPD_WILDCARD, UPD_SELF, UPD_SELFSUB, UPD_SELFWILD };
/* A wildcard as BIND sees one (dns_name_iswildcard()): the first label is `*`.  `*` and `*.` are the wildcard under the root, which every name but the root is below (dns_name_matcheswildcard()).
 * The suffix is what follows, "" for the root */
static inline bool update_name_is_wildcard(const char *s) { return s[0] == '*' && (s[1] == '\0' || s[1] == '.'); }
static inline const char *update_wildcard_suffix(const char *s) { return s + (s[1] == '.' ? 2 : 1); }
#define UPD_RULES_MAX 64
#define UPD_TYPES_MAX 16
typedef struct {
    bool grant;
    uint8_t mtype;                  /* UPD_* */
    bool ident_wild;                /* the identity is a wildcard (update_name_is_wildcard()): any signer below its suffix */
    char identity[256];
    char name[256];                 /* the name a rule applies to (the zone for zonesub); for wildcard the *.suffix pattern */
    uint8_t ntypes;                 /* 0 = every type except NS, SOA and RRSIG; 255 in types = ANY */
    uint16_t types[UPD_TYPES_MAX];
} update_rule_t;
typedef struct {
    int count;
    update_rule_t rules[UPD_RULES_MAX];
} update_policy_t;
/* update_policy_allows(), update_result_t and process_update_sections*() (the server applies an UPDATE): dns_update_apply.h */

// ============================================================================
// Protocol Buffers Encoder (Minimal, Dependency-Free)
// ============================================================================
#define PB_WT_VARINT  0
#define PB_WT_FIXED64 1
#define PB_WT_LEN     2
#define PB_WT_FIXED32 5

size_t pb_encode_varint(uint8_t *out, size_t out_cap, uint64_t value);
size_t pb_encode_tag(uint8_t *out, size_t out_cap, uint32_t field_no, uint8_t wire_type);
size_t pb_encode_bytes_field(uint8_t *out, size_t out_cap, uint32_t field_no,
                              const uint8_t *data, size_t data_len);
size_t pb_encode_varint_field(uint8_t *out, size_t out_cap, uint32_t field_no, uint64_t value);
size_t pb_encode_fixed32_field(uint8_t *out, size_t out_cap, uint32_t field_no, uint32_t value);

// ============================================================================
// DNS Observatory Snapshot (POD for IPC transfer)
// ============================================================================
typedef struct {
    char domain[256];
    char view_name[64];
    bool is_secondary;
    uint32_t soa_serial;
    int slaves_configured;
    time_t last_notify_time;
    time_t last_transfer_time;
    uint64_t queries_total;
    uint64_t tcp_queries;
    uint64_t responses_noerror;
    uint64_t responses_nxdomain;
    uint64_t responses_nodata;
    uint64_t responses_servfail;
    uint64_t responses_refused;
    uint64_t edns_queries;
    uint64_t dnssec_do_queries;
    uint64_t ecs_queries;
    uint64_t rrl_dropped;
    uint64_t rrl_slipped;
    uint64_t notify_sent;
    uint64_t notify_ack;
    uint64_t axfr_success;
    uint64_t ixfr_success;
    uint64_t wirecache_hits;
    uint64_t wirecache_misses;
    bool wirecache_enabled;
    uint64_t wirecache_entries;
    uint64_t wirecache_bytes;
    char shared_views[128];   /* zone { in-view }: the views that share this zone with its owner view, "a, b" (""  = none) */
    uint64_t xfer_failed;     /* 0.6.1: refreshes of this secondary that failed at every primary asked (karictl stats, alerts) */
} zone_observatory_snapshot_t;

/* ---- karictl stats (0.6.1) ----
 * `stats` returns "OK " and one karidns_stats_total_t: the sums of the counters of every zone the server holds (one walk of the zone
 * directories, in the control thread) and the server-wide counters (responses of no zone, failed reloads).  `obspage <limit> <pattern|-> <cursor|->`
 * returns "OK <n> <cursor|->\n" and n zone_observatory_snapshot_t, the zones from the cursor on in the order of the zone tables (a cursor
 * is "<view>.<slot>.<table id>", found again in O(page); "-" = the end; "ERROR cursor is stale ..." when the tables were rebuilt). */
#define KARIDNS_STATS_RCODES 16
#define KARIDNS_OBSPAGE_MAX 5000      /* zones in one page */
#define KARIDNS_OBSPAGE_CURSOR_MAX 64 /* longest cursor text */
typedef struct {
    uint64_t zones;                              /* zones walked (each shared zone once) */
    uint64_t queries_total, tcp_queries;
    uint64_t responses_noerror, responses_nodata, responses_nxdomain, responses_servfail, responses_refused;   /* of the zones */
    uint64_t edns_queries, dnssec_do_queries, ecs_queries;
    uint64_t rrl_dropped, rrl_slipped;           /* of the zones (status has the server's) */
    uint64_t notify_sent, notify_ack, axfr_success, ixfr_success, xfer_failed;
    uint64_t wirecache_hits, wirecache_misses;
    uint64_t unzoned_responses[KARIDNS_STATS_RCODES];   /* responses to queries no zone answered (REFUSED, FORMERR, NOTIMP, ...), by RCODE */
    uint64_t reload_failures;                    /* configuration reloads that failed, or left zones unloaded, since the start */
    uint64_t alerts_active;                      /* alerts (server and zones) that are raised now */
    uint64_t alerts_zones;                       /* zones with an alerts block that the last check looked at */
    uint64_t alerts_check_us;                    /* how long the last check took (microseconds) */
    uint64_t alerts_build_us;                    /* how long the last build of the list of those zones took (when the configuration was read) */
    uint64_t transfers_out[2][3];                /* 0.8: requests for a transfer over TCP ([0]) and TLS ([1]): done, rejected, aborted (XFR_OUT_DONE ... of dns_axfr_ixfr.h) */
} karidns_stats_total_t;

/* ---- Extended AXFR records (KariDNS extension): the one encoder, shared by Extended AXFR out (dns_axfr_ixfr.c, from the
 * zone image or the IXFR history) and karidns-dbloader (dns_pdns_reader.c, from the parsed zone).
 *
 * The records have CLASS 65302 and TYPE 65401-65409, both in the private use range (RFC 6895 section 3.1, 3.2); their RDATA is
 * opaque to everybody else, so it is never compressed (RFC 3597 section 4).  All of them are owned by the zone apex.
 *   65401 LOC_STATE  RDATA = tag text (empty = no tag): the $LOCATION in force for the RRs that follow
 *   65402 ECS_STATE  the same for $ECS-SUBNET
 *   65403 LOC_TAGDEF, 65404 ECS_TAGDEF  pack_tag_def_rdata(): tag NUL, u16 n, n x (CIDR text NUL)
 *   65405 TINYDNS_LOCDEF  code(2) + prefix length in bits(1) + network(4)  (KARIDNS_EXT_VERSION 2)
 *   65406 TINYDNS_WRAP    see wrap_tinydns_wire()
 *   65407 ECS_TRUSTED     u8 n, n x (u8 length, address / prefix text)
 *   65408 SETTINGS        the zone settings of the primary as text (zone statement syntax, the statements of
 *                           db_settings_parse(); KARIDNS_EXT_VERSION 3), at most KARIDNS_SETTINGS_MAX octets
 *   65409 SOA_SET         u8 flags (bit 0: the opening and closing SOA is not zone data), u16 n: the number of apex SOA RRs
 *                           that follow in the body, each as a 65406 wrapper (KARIDNS_EXT_VERSION 3)
 * The sender emits, after the first SOA: the tag definitions, the trusted resolvers, the location definitions; then every RR
 * (a tinydns RR with a time stamp or a location as a 65406 wrapper), with the state records in front of the RR that changes
 * the tag in force; at the end the tags are reset; then the last SOA.
 * Version 3 (a zone with several or restricted apex SOA RRs): the opening and closing SOA is the reference SOA; right after the
 * opening SOA comes SOA_SET (n), and every apex SOA RR is a body RR, always as a 65406 wrapper (with its tinydns attributes, if
 * any, and the tags in force), so that the receiver does not take it for the end of the transfer and does not store the frame.
 * Version 3 may also carry one SETTINGS record after the opening SOA (or SOA_SET). */
#define KARIDNS_SETTINGS_MAX            32768u
#define KARIDNS_SOA_SET_MAX             4096u   /* the most apex SOA RRs one zone may have (the limit of the tinydns data parser's locations) */
/* I3: the most LOC_TAGDEF / ECS_TAGDEF records (each one definition) one transferred zone may carry, and the most CIDRs in all of
 * them (the style of the TINYDNS_LOCDEF limit, 4096 = the tinydns data parser's).  Enforced by parse_xfr_packet() on AXFR-in and on
 * the database loader's stream. */
#define XFR_TAGDEF_MAX                  4096
#define XFR_TAGDEF_CIDR_MAX             65536u
/* F-60: the most ECS trusted resolvers the ECS_TRUSTED records of one transferred zone may list (the same bound; TINYDNS_LOCDEF records are
 * bounded by XFR_TAGDEF_MAX) */
#define XFR_ECS_TRUSTED_MAX             4096
/* I2 (RFC 8945 §5.3.1): a TSIG-verifying client MUST accept up to 99 unsigned messages between two signed ones; more means the
 * primary does not sign often enough and the transfer is given up. */
#define XFR_TSIG_UNSIGNED_MAX           99
typedef int (*xext_emit_fn)(void *ud, const dns_record_t *rec);   /* write one RR into the message stream; < 0 = failure */

typedef struct {
    xext_emit_fn emit;
    void *ud;
    const char *zone;           /* owner of the records this encoder makes (the caller keeps it alive) */
    const char *cur_loc;        /* the tags in force (pointers into the caller's data); NULL = none */
    const char *cur_ecs;
    uint8_t *scratch;           /* RDATA of the definitions: allocated on first use (64 KiB), freed by xext_free() */
} xext_t;

void xext_init(xext_t *x, const char *zone, xext_emit_fn emit, void *ud);
void xext_free(xext_t *x);
/* write the state records that make (loc_tag, ecs_tag) the tags in force (none when they already are; tags compare
 * case-insensitively, as the zone file parser's tag matching does) */
int xext_select(xext_t *x, const char *loc_tag, const char *ecs_tag);
/* the end of a transfer: reset the tags that are still in force */
int xext_finish(xext_t *x);
int xext_emit_tagdef(xext_t *x, bool ecs, const ecs_tag_def_t *def);
int xext_emit_trusted(xext_t *x, char *const *list, int count);
int xext_emit_locdef(xext_t *x, const char code[2], uint8_t prefix_bits, const uint8_t network[4]);
/* version 3: SOA_SET (the frame SOA is not zone data; n apex SOA RRs follow as wrappers) and SETTINGS */
int xext_emit_soa_set(xext_t *x, uint16_t n);
int xext_emit_settings(xext_t *x, const char *text, size_t len);
/* TYPE 65401-65409 RDATA helpers */
size_t pack_tag_def_rdata(uint8_t *buf, size_t buf_cap, const ecs_tag_def_t *def);
/* Does the RR carry a tinydns attribute (location code or time stamp) that must travel as a 65406 wrapper? */
static inline bool xext_rr_is_tinydns(const char loc[2], int64_t ttd) { return loc[0] != 0 || loc[1] != 0 || ttd != 0; }
/* The 65406 wrapper of an RR (tinydns location, time stamp, countdown flag): RDATA = original TYPE(2) CLASS(2) TTL(4)
 * location(2) ttd(8, big endian) flags(1, bit0 countdown) RDLENGTH(2) RDATA; the RDATA is the one serialize_dns_record()
 * wrote, compressed against the RR's own owner name.  false when it does not fit wrap_buf_cap. */
bool wrap_tinydns_wire(const uint8_t *tmp_wire, uint16_t tmp_off, const char loc[2], int64_t tinydns_ttd, bool countdown,
                       const char *name, uint32_t ttl_value, dns_record_t *out_wrap, uint8_t *wrap_buf, size_t wrap_buf_cap);
bool wrap_tinydns_record(const dns_record_t *rec, dns_record_t *out_wrap, uint8_t *wrap_buf, size_t wrap_buf_cap);

// 最初の質問 (UPDATE ではゾーンセクション) の名前に圧縮ポインタがあるか (X-15)。メッセージ最初の名前の
// ポインタは前に現れた名前を指せない (RFC 1035 §4.1.4) ので、そのような要求は FORMERR にする。
bool wire_question_name_compressed(const uint8_t *buf, size_t len);

/* The number of questions an error answer (FORMERR, and the transfer errors of dns_axfr_ixfr.c) echoes for req: its qd_keep for dns_build_error_response().
 * As BIND 9.20 answers it (lib/ns/client.c ns_client_error() -> lib/dns/message.c dns_message_reply(msg, true), and with no question when that fails):
 * dns_message_parse() reads the whole question section first (getquestions()) and sets question_ok only when it is good, so a fault found later (a second
 * or unusable OPT, a malformed EDNS option or TSIG, a missing RR, QDCOUNT > 1 in ns_query_start(), the meta-type and transfer checks) leaves every question
 * echoed.  getquestions() refuses a second question of another name (compared without case) or class, the same type twice, and for NOTIFY and UPDATE the
 * class NONE or ANY; several types of one name are a good section.  dns_message_reply() echoes the questions of a QUERY or NOTIFY whose section is good and
 * none otherwise, the zone names an UPDATE has read up to the bad one (it clears from the prerequisite section), and nothing for any other opcode.
 * KariDNS: a first name with a compression pointer is not echoed (X-15, RFC 1035 §4.1.4). */
uint16_t dns_error_qd_echo(const uint8_t *req, size_t req_len);
/* Whether the question section of req is good by the rules of getquestions() above (any opcode; the NONE / ANY class rule is for NOTIFY and UPDATE; QDCOUNT 0
 * is a good, empty section; a first name with a compression pointer is not).  BIND answers a message whose section is bad with FORMERR from ns_client_error()
 * before it has looked at the OPT record (dns_message_parse() stops there): no OPT, so no EDE, whatever the opcode, the EDNS version or the TSIG.  false for
 * a message shorter than a header. */
/* A message of any opcode with more questions than this is a FORMERR and none of them is read (RFC 9619: a QUERY has one) */
#define DNS_MAX_QUESTIONS 64
bool dns_question_section_ok(const uint8_t *req, size_t req_len);

/* The shape of an AXFR / IXFR request (RFC 5936 §2.1, RFC 1995 §3).  xfr_request_shape() answers XFR_SHAPE_OK for a request a transfer may be started for, else
 * the first thing wrong with it (a reason for the log, xfr_shape_text(); the request is answered with FORMERR, RFC 5936 §2.2.1 note e).  A request is a transfer
 * request when: QR=0, OPCODE 0 (QUERY) and RCODE 0 (§2.1.1); exactly one question, complete and not compressed, of type AXFR (252) or IXFR (251); ANCOUNT 0;
 * NSCOUNT 0 (AXFR) or 1 (IXFR: the SOA of the client's version, RFC 1995 §3, with a serial); the Additional section holds at most one OPT RR (RFC 6891 §6.1.1:
 * the owner is the root and the options fill the RDATA exactly) and at most one TSIG (RFC 8945 §5.1) or SIG(0) (RFC 2931) RR, which is the last RR
 * (§2.1.5 allows ARCOUNT 0, 1 or 2); and the counted records end the message (no trailing octets).  The question type, the end of the question and the
 * IXFR serial are returned when the pointers are not NULL (and the shape is good).  A request longer than XFR_REQUEST_MAX_LEN is not a transfer request: the
 * TCP dispatch keeps the request for the transfer thread in a buffer of that size. */
#define XFR_REQUEST_MAX_LEN 4096
typedef enum {
    XFR_SHAPE_OK = 0,
    XFR_SHAPE_SHORT,        /* shorter than a header */
    XFR_SHAPE_TOO_LONG,     /* longer than XFR_REQUEST_MAX_LEN */
    XFR_SHAPE_RESPONSE,     /* QR=1 */
    XFR_SHAPE_OPCODE,       /* OPCODE is not QUERY */
    XFR_SHAPE_RCODE,        /* RCODE is not 0 */
    XFR_SHAPE_QDCOUNT,      /* QDCOUNT is not 1 */
    XFR_SHAPE_QUESTION,     /* the question is cut short, compressed or malformed */
    XFR_SHAPE_QTYPE,        /* the question is not AXFR or IXFR */
    XFR_SHAPE_ANCOUNT,      /* ANCOUNT is not 0 */
    XFR_SHAPE_NSCOUNT,      /* NSCOUNT is not 0 (AXFR) or 1 (IXFR) */
    XFR_SHAPE_IXFR_SOA,     /* the Authority record of an IXFR is not a SOA with a serial */
    XFR_SHAPE_ADDITIONAL,   /* a record of the Additional section is malformed or not allowed there (OPT, TSIG, SIG(0) only) */
    XFR_SHAPE_TRAILING      /* octets after the last counted record */
} xfr_shape_t;
xfr_shape_t xfr_request_shape(const uint8_t *req, size_t req_len, uint16_t *qtype, size_t *q_end, uint32_t *ixfr_serial);
const char *xfr_shape_text(xfr_shape_t s);

// ============================================================================
// 高速クエリQuestion部パースヘルパー (UDP/TCP共通)
// 圧縮ポインタを含む名前は不正として false を返す (X-15)
// ============================================================================
bool parse_query_question_fast(const uint8_t *buf, size_t len, char *qname, size_t qname_size,
                               uint16_t *qtype, uint16_t *qclass, size_t *question_end);

#endif // DNS_WIRE_H
